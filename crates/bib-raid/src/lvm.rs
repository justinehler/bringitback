//! Linux LVM2 physical volumes, volume groups and logical volumes.
//!
//! * **PV label**: `LABELONE` in one of the first four sectors, followed by the
//!   `LVM2 001` PV header (PV UUID, device size, data-area and metadata-area lists).
//! * **Metadata area**: an `mda_header` (` LVM2 x[5A%r0N*>` magic) whose `raw_locn`
//!   names the current copy of the volume-group text in a circular buffer.
//! * **Metadata text**: LVM's configuration syntax (`name = value`, `section { }`,
//!   `[lists]`), describing PVs (`pe_start`), extent size, and LV segments.
//!
//! Linear and striped segments are mapped (also across several PVs); `zero` segments
//! read as zeros; other segment types (RAID, mirror, thin, cache, snapshot) are reported
//! but not mapped. Missing PVs make the affected extents unreadable without hiding the
//! rest of the LV.

use std::collections::BTreeMap;
use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::engine::{Extent, LinearDevice, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember};
use crate::error::{RaidError, Result};
use crate::util::{crc32_raw, le32, le64, read_vec, text};

/// Label identifier.
pub const LABEL_ID: &[u8; 8] = b"LABELONE";
/// PV label type.
pub const LABEL_TYPE: &[u8; 8] = b"LVM2 001";
/// Metadata-area header magic.
pub const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
/// LVM's CRC seed.
pub const LVM_CRC_INIT: u32 = 0xF597_A6CF;

/// LVM's checksum (`calc_crc`).
pub fn lvm_crc(data: &[u8]) -> u32 {
    crc32_raw(LVM_CRC_INIT, data)
}

/// A physical volume label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalVolume {
    /// PV UUID (32 characters, no dashes).
    pub uuid: String,
    /// Device size recorded in the label.
    pub device_size: u64,
    /// Data areas (offset, size).
    pub data_areas: Vec<(u64, u64)>,
    /// Metadata areas (offset, size).
    pub metadata_areas: Vec<(u64, u64)>,
    /// Whether the label CRC matched.
    pub label_crc_ok: bool,
}

/// Reads the LVM2 PV label of `dev`.
pub fn read_pv_label(dev: &dyn BlockDevice) -> Option<PhysicalVolume> {
    for sector in 0..4u64 {
        let Ok(s) = read_vec(dev, sector * 512, 512) else {
            continue;
        };
        if s.get(..8)? != LABEL_ID || s.get(24..32)? != LABEL_TYPE {
            continue;
        }
        let crc_ok = le32(&s, 16) == Some(lvm_crc(s.get(20..)?));
        let off = le32(&s, 20)? as usize;
        let ph = s.get(off..)?;
        let uuid = text(ph.get(..32)?);
        let device_size = le64(ph, 32)?;
        let mut o = 40usize;
        let mut lists = [Vec::new(), Vec::new()];
        for list in &mut lists {
            for _ in 0..16 {
                let (Some(a), Some(b)) = (le64(ph, o), le64(ph, o + 8)) else {
                    break;
                };
                o += 16;
                if a == 0 && b == 0 {
                    break;
                }
                list.push((a, b));
            }
        }
        let [data_areas, metadata_areas] = lists;
        return Some(PhysicalVolume {
            uuid,
            device_size,
            data_areas,
            metadata_areas,
            label_crc_ok: crc_ok,
        });
    }
    None
}

/// Reads the current metadata text from the first usable metadata area of `pv`.
pub fn read_metadata_text(dev: &dyn BlockDevice, pv: &PhysicalVolume) -> Result<String> {
    let mut last = RaidError::NotFound;
    for &(start, size) in &pv.metadata_areas {
        match read_mda(dev, start, size) {
            Ok(t) => return Ok(t),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn read_mda(dev: &dyn BlockDevice, start: u64, size: u64) -> Result<String> {
    let h = read_vec(dev, start, 512)?;
    if h.get(4..20) != Some(MDA_MAGIC) {
        return Err(RaidError::Corrupt("bad metadata-area magic".into()));
    }
    if le32(&h, 0) != Some(lvm_crc(h.get(4..).unwrap_or_default())) {
        return Err(RaidError::Corrupt("metadata-area header checksum".into()));
    }
    let off = le64(&h, 40).unwrap_or(0);
    let len = le64(&h, 48).unwrap_or(0);
    let want_crc = le32(&h, 56).unwrap_or(0);
    if off == 0 || len == 0 || len > size || len > 16 << 20 {
        return Err(RaidError::NotFound);
    }
    // Circular buffer: text that runs past the end continues after the 512-byte header.
    let first = len.min(size.saturating_sub(off));
    let mut t = read_vec(dev, start + off, first as usize)?;
    if first < len {
        t.extend(read_vec(dev, start + 512, (len - first) as usize)?);
    }
    if lvm_crc(&t) != want_crc {
        return Err(RaidError::Corrupt("metadata text checksum".into()));
    }
    let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
    Ok(String::from_utf8_lossy(t.get(..end).unwrap_or_default()).into_owned())
}

// --------------------------------------------------------------- config text parser

/// A value in LVM metadata text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    /// Quoted string.
    Str(String),
    /// Integer.
    Int(i64),
    /// `[a, b, ...]`.
    List(Vec<ConfigValue>),
    /// `{ key = value ... }`.
    Section(Vec<(String, ConfigValue)>),
}

impl ConfigValue {
    /// Child `key` of a section.
    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        match self {
            Self::Section(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// Integer value.
    pub fn int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }
    /// String value.
    pub fn str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    /// Sections inside a section.
    pub fn sections(&self) -> Vec<(&str, &ConfigValue)> {
        match self {
            Self::Section(items) => items
                .iter()
                .filter(|(_, v)| matches!(v, Self::Section(_)))
                .map(|(k, v)| (k.as_str(), v))
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    Sym(char),
}

fn tokenize(s: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(&c) = it.peek() {
        match c {
            '#' => while it.next_if(|&c| c != '\n').is_some() {},
            c if c.is_whitespace() => {
                it.next();
            }
            '{' | '}' | '[' | ']' | '=' | ',' => {
                out.push(Tok::Sym(c));
                it.next();
            }
            '"' => {
                it.next();
                let mut v = String::new();
                loop {
                    match it.next() {
                        Some('\\') => {
                            if let Some(n) = it.next() {
                                v.push(n);
                            }
                        }
                        Some('"') => break,
                        Some(ch) => v.push(ch),
                        None => return Err(RaidError::Corrupt("unterminated string".into())),
                    }
                }
                out.push(Tok::Str(v));
            }
            c if c == '-' || c.is_ascii_digit() => {
                let mut v = String::new();
                while let Some(d) =
                    it.next_if(|d| d.is_ascii_alphanumeric() || *d == '-' || *d == '.')
                {
                    v.push(d);
                }
                match v.parse::<i64>() {
                    Ok(n) => out.push(Tok::Int(n)),
                    Err(_) => out.push(Tok::Ident(v)),
                }
            }
            _ => {
                let mut v = String::new();
                while let Some(d) = it.next_if(|d| d.is_alphanumeric() || "_-.+".contains(*d)) {
                    v.push(d);
                }
                if v.is_empty() {
                    return Err(RaidError::Corrupt(format!("unexpected character {c:?}")));
                }
                out.push(Tok::Ident(v));
            }
        }
        if out.len() > 1_000_000 {
            return Err(RaidError::Corrupt("metadata too large".into()));
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn items(&mut self, depth: u32, closing: bool) -> Result<Vec<(String, ConfigValue)>> {
        if depth > 64 {
            return Err(RaidError::Corrupt("metadata nested too deeply".into()));
        }
        let mut items = Vec::new();
        loop {
            match self.next() {
                None if !closing => return Ok(items),
                Some(Tok::Sym('}')) if closing => return Ok(items),
                Some(Tok::Ident(k)) => match self.next() {
                    Some(Tok::Sym('=')) => {
                        let v = self.value(depth)?;
                        items.push((k, v));
                    }
                    Some(Tok::Sym('{')) => {
                        let s = self.items(depth + 1, true)?;
                        items.push((k, ConfigValue::Section(s)));
                    }
                    t => return Err(RaidError::Corrupt(format!("after {k}: {t:?}"))),
                },
                t => return Err(RaidError::Corrupt(format!("unexpected token {t:?}"))),
            }
        }
    }

    fn value(&mut self, depth: u32) -> Result<ConfigValue> {
        if depth > 64 {
            return Err(RaidError::Corrupt("metadata nested too deeply".into()));
        }
        match self.next() {
            Some(Tok::Str(s)) => Ok(ConfigValue::Str(s)),
            Some(Tok::Int(i)) => Ok(ConfigValue::Int(i)),
            Some(Tok::Ident(s)) => Ok(ConfigValue::Str(s)),
            Some(Tok::Sym('[')) => {
                let mut v = Vec::new();
                loop {
                    match self.peek() {
                        Some(Tok::Sym(']')) => {
                            self.next();
                            return Ok(ConfigValue::List(v));
                        }
                        Some(Tok::Sym(',')) => {
                            self.next();
                        }
                        None => return Err(RaidError::Corrupt("unterminated list".into())),
                        _ => v.push(self.value(depth + 1)?),
                    }
                    if v.len() > 1 << 20 {
                        return Err(RaidError::Corrupt("list too long".into()));
                    }
                }
            }
            t => Err(RaidError::Corrupt(format!("expected a value, got {t:?}"))),
        }
    }
}

/// Parses LVM metadata text into a root section.
pub fn parse_config(text: &str) -> Result<ConfigValue> {
    let mut p = Parser {
        toks: tokenize(text)?,
        pos: 0,
    };
    Ok(ConfigValue::Section(p.items(0, false)?))
}

// ------------------------------------------------------------------- VG model

/// One stripe of a segment: PV name in the metadata and starting extent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripeRef {
    /// PV key in the metadata (`pv0`).
    pub pv: String,
    /// First physical extent.
    pub start_extent: u64,
}

/// One LV segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LvSegment {
    /// First logical extent.
    pub start_extent: u64,
    /// Number of extents.
    pub extent_count: u64,
    /// Segment type (`striped`, `zero`, `raid1`, ...).
    pub kind: String,
    /// Stripe size in bytes (striped with more than one stripe).
    pub stripe_size: u64,
    /// Stripes.
    pub stripes: Vec<StripeRef>,
}

/// A logical volume.
#[derive(Debug, Clone)]
pub struct LogicalVolume {
    /// LV name.
    pub name: String,
    /// LV UUID.
    pub uuid: String,
    /// Size in bytes.
    pub size: u64,
    /// Segments.
    pub segments: Vec<LvSegment>,
    /// The readable volume, or why it is not available.
    pub device: std::result::Result<Arc<LvmVolumeDevice>, String>,
}

/// A PV as described by the VG metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VgPv {
    /// Metadata key (`pv0`).
    pub key: String,
    /// PV UUID (with dashes, as in the metadata).
    pub uuid: String,
    /// First PE offset in bytes.
    pub pe_start: u64,
    /// Number of physical extents.
    pub pe_count: u64,
    /// Whether a device with this PV UUID was supplied.
    pub present: bool,
}

/// An assembled volume group.
#[derive(Debug, Clone)]
pub struct VolumeGroup {
    /// VG name.
    pub name: String,
    /// VG UUID.
    pub uuid: String,
    /// Metadata sequence number used.
    pub seqno: i64,
    /// Extent size in bytes.
    pub extent_size: u64,
    /// PVs.
    pub pvs: Vec<VgPv>,
    /// LVs.
    pub lvs: Vec<LogicalVolume>,
    /// Non-fatal problems.
    pub warnings: Vec<String>,
}

/// A readable logical volume.
pub type LvmVolumeDevice = LinearDevice;

fn norm_uuid(s: &str) -> String {
    s.chars().filter(|c| *c != '-').collect()
}

/// Scans `devs` for LVM2 PVs and assembles every volume group found (highest metadata
/// `seqno` wins; PVs are matched by UUID). Volume groups are keyed by their VG UUID
/// (`id`), not their name: two different VGs that happen to share a name (common when
/// disks from several machines are examined together) stay separate. Devices
/// carrying a PV UUID already seen (cloned disks, multipath) are reported and the
/// first one is used.
pub fn assemble_lvm(devs: &[Arc<dyn BlockDevice>]) -> Vec<VolumeGroup> {
    let mut by_uuid: BTreeMap<String, Arc<dyn BlockDevice>> = BTreeMap::new();
    let mut duplicates: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // VG key (UUID, or `name:<name>` without one) -> (seqno, name, metadata).
    let mut texts: BTreeMap<String, (i64, String, ConfigValue)> = BTreeMap::new();
    for d in devs {
        let Some(pv) = read_pv_label(&**d) else {
            continue;
        };
        let key = norm_uuid(&pv.uuid);
        if by_uuid.contains_key(&key) {
            duplicates.insert(key);
            continue;
        }
        by_uuid.insert(key, d.clone());
        let Ok(t) = read_metadata_text(&**d, &pv) else {
            continue;
        };
        let Ok(root) = parse_config(&t) else {
            continue;
        };
        for (name, vg) in root.sections() {
            let id = vg
                .get("id")
                .and_then(ConfigValue::str)
                .map(norm_uuid)
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| format!("name:{name}"));
            let seq = vg.get("seqno").and_then(ConfigValue::int).unwrap_or(0);
            let better = texts.get(&id).is_none_or(|(s, _, _)| seq > *s);
            if better {
                texts.insert(id, (seq, name.to_string(), vg.clone()));
            }
        }
    }
    let mut out: Vec<VolumeGroup> = texts
        .into_values()
        .map(|(seq, name, vg)| build_vg(&name, seq, &vg, &by_uuid))
        .collect();
    for vg in &mut out {
        for dup in &duplicates {
            if vg.pvs.iter().any(|p| norm_uuid(&p.uuid) == *dup) {
                vg.warnings.push(format!(
                    "duplicate PV UUID {dup} on several devices; using the first one"
                ));
            }
        }
    }
    let names: Vec<String> = out.iter().map(|v| v.name.clone()).collect();
    for vg in &mut out {
        if names.iter().filter(|n| **n == vg.name).count() > 1 {
            vg.warnings.push(format!(
                "another volume group is also named {:?} (told apart by UUID {})",
                vg.name, vg.uuid
            ));
        }
    }
    out
}

fn build_vg(
    name: &str,
    seqno: i64,
    vg: &ConfigValue,
    devs: &BTreeMap<String, Arc<dyn BlockDevice>>,
) -> VolumeGroup {
    let mut warnings = Vec::new();
    let sectors = |v: Option<&ConfigValue>| {
        v.and_then(ConfigValue::int)
            .and_then(|i| u64::try_from(i).ok())
            .map(|s| s.saturating_mul(512))
    };
    let extent_size = sectors(vg.get("extent_size")).unwrap_or(0);
    let mut pvs = Vec::new();
    if let Some(sec) = vg.get("physical_volumes") {
        for (key, pv) in sec.sections() {
            let uuid = pv
                .get("id")
                .and_then(ConfigValue::str)
                .unwrap_or("")
                .to_string();
            let present = devs.contains_key(&norm_uuid(&uuid));
            if !present {
                warnings.push(format!("PV {key} ({uuid}) is missing"));
            }
            pvs.push(VgPv {
                key: key.to_string(),
                uuid,
                pe_start: sectors(pv.get("pe_start")).unwrap_or(0),
                pe_count: pv
                    .get("pe_count")
                    .and_then(ConfigValue::int)
                    .and_then(|i| u64::try_from(i).ok())
                    .unwrap_or(0),
                present,
            });
        }
    }
    let mut lvs = Vec::new();
    if let Some(sec) = vg.get("logical_volumes") {
        for (lv_name, lv) in sec.sections() {
            let mut segments = Vec::new();
            for (_, seg) in lv.sections() {
                let num = |k: &str| {
                    seg.get(k)
                        .and_then(ConfigValue::int)
                        .and_then(|i| u64::try_from(i).ok())
                        .unwrap_or(0)
                };
                let mut stripes = Vec::new();
                if let Some(ConfigValue::List(items)) = seg.get("stripes") {
                    for pair in items.chunks(2) {
                        if let [ConfigValue::Str(pv), ConfigValue::Int(start)] = pair {
                            stripes.push(StripeRef {
                                pv: pv.clone(),
                                start_extent: u64::try_from(*start).unwrap_or(0),
                            });
                        }
                    }
                }
                segments.push(LvSegment {
                    start_extent: num("start_extent"),
                    extent_count: num("extent_count"),
                    kind: seg
                        .get("type")
                        .and_then(ConfigValue::str)
                        .unwrap_or("striped")
                        .to_string(),
                    stripe_size: num("stripe_size") * 512,
                    stripes,
                });
            }
            segments.sort_by_key(|s| s.start_extent);
            let size = segments
                .iter()
                .map(|s| s.extent_count)
                .sum::<u64>()
                .saturating_mul(extent_size);
            let device = map_lv(&segments, extent_size, &pvs, devs).map(Arc::new);
            if let Err(e) = &device {
                warnings.push(format!("LV {lv_name}: {e}"));
            }
            lvs.push(LogicalVolume {
                name: lv_name.to_string(),
                uuid: lv
                    .get("id")
                    .and_then(ConfigValue::str)
                    .unwrap_or("")
                    .to_string(),
                size,
                segments,
                device,
            });
        }
    }
    VolumeGroup {
        name: name.to_string(),
        uuid: vg
            .get("id")
            .and_then(ConfigValue::str)
            .unwrap_or("")
            .to_string(),
        seqno,
        extent_size,
        pvs,
        lvs,
        warnings,
    }
}

/// Builds the extent map of one LV.
fn map_lv(
    segments: &[LvSegment],
    extent: u64,
    pvs: &[VgPv],
    devs: &BTreeMap<String, Arc<dyn BlockDevice>>,
) -> std::result::Result<LvmVolumeDevice, String> {
    if extent == 0 {
        return Err("extent size is zero".into());
    }
    let mut out = Vec::new();
    for seg in segments {
        let logical = seg.start_extent.saturating_mul(extent);
        let len = seg.extent_count.saturating_mul(extent);
        match seg.kind.as_str() {
            "zero" => continue, // gaps read as zeros
            "striped" | "linear" => {}
            other => return Err(format!("segment type {other} is not supported")),
        }
        let resolve = |s: &StripeRef| -> (Option<Arc<dyn BlockDevice>>, u64) {
            let pv = pvs.iter().find(|p| p.key == s.pv);
            let dev = pv.and_then(|p| devs.get(&norm_uuid(&p.uuid))).cloned();
            let base = pv.map_or(0, |p| p.pe_start) + s.start_extent.saturating_mul(extent);
            (dev, base)
        };
        match seg.stripes.as_slice() {
            [] => return Err("segment without stripes".into()),
            [one] => {
                let (dev, base) = resolve(one);
                out.push(Extent {
                    logical,
                    len,
                    dev,
                    physical: base,
                });
            }
            many => {
                let n = many.len() as u64;
                let ss = seg.stripe_size;
                if ss == 0 {
                    return Err("invalid stripe size".into());
                }
                // A striped segment is RAID 0 over one slice of each PV.
                let per = len / n;
                let members: Vec<Option<RaidMember>> = many
                    .iter()
                    .map(resolve)
                    .map(|(dev, base)| {
                        dev.map(|d| RaidMember {
                            dev: d,
                            data_offset: base,
                            data_size: Some(per),
                        })
                    })
                    .collect();
                let geom = RaidGeometry::new(RaidLevel::Raid0, n as u32, ss).with_member_size(per);
                let dev: Option<Arc<dyn BlockDevice>> = match RaidArrayDevice::new(geom, members) {
                    Ok(d) => Some(Arc::new(d)),
                    // A missing PV makes the whole striped segment unreadable.
                    Err(RaidError::TooManyMissing { .. }) => None,
                    Err(e) => return Err(e.to_string()),
                };
                out.push(Extent {
                    logical,
                    len: geom.array_size(per).min(len),
                    dev,
                    physical: 0,
                });
            }
        }
    }
    LinearDevice::new(out).map_err(|e| e.to_string())
}
