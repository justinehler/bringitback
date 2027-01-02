//! Windows dynamic disks (Logical Disk Manager).
//!
//! Every dynamic disk carries a `PRIVHEAD` (sector 6 on MBR disks, or inside the LDM
//! metadata partition at the end of GPT disks) naming its disk GUID, the start of the
//! usable "logical disk" area and the 1 MiB LDM database. The database holds `TOCBLOCK`s,
//! the `VMDB` header and fixed-size `VBLK` records (fragmented records are stitched back
//! together) describing:
//!
//! * **volumes** (type 0x51): name, size, volume type (`gen` / `raid5`), component count;
//! * **components** (0x32): layout (1 = striped, 2 = concatenated, 3 = RAID-5), stripe
//!   size, column count, parent volume;
//! * **partitions** (0x33): start on the logical disk, offset within the volume, size,
//!   parent component, disk, column index;
//! * **disks** (0x34 / 0x44): disk GUID.
//!
//! Field offsets follow the Linux kernel's `block/partitions/ldm.c`. Simple and spanned
//! volumes become a [`LinearDevice`]; striped and RAID-5 components a
//! [`RaidArrayDevice`]; mirrored volumes (two components) a RAID 1 over the components.

use std::collections::BTreeMap;
use std::sync::Arc;

use bib_io::{BlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Extent, LinearDevice, ParityLayout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::util::{array, be16, be32, be64, read_vec, text, uuid_text};

/// `PRIVHEAD` magic.
pub const PRIVHEAD_MAGIC: &[u8; 8] = b"PRIVHEAD";
/// `TOCBLOCK` magic.
pub const TOCBLOCK_MAGIC: &[u8; 8] = b"TOCBLOCK";
/// `VMDB` magic.
pub const VMDB_MAGIC: &[u8; 4] = b"VMDB";
/// `VBLK` magic.
pub const VBLK_MAGIC: &[u8; 4] = b"VBLK";
/// Sector of the `VMDB` inside the database when no `TOCBLOCK` says otherwise.
pub const OFF_VMDB: u64 = 17;

/// GPT partition type of the LDM metadata partition
/// (`5808C8AA-7E8F-42E0-85D2-E1E90434CFB3`), in on-disk (mixed-endian) byte order.
pub const GPT_LDM_METADATA_TYPE: [u8; 16] = [
    0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3,
];
/// Most fragment slots (summed over every multi-VBLK record) kept while stitching a
/// database: a real 1 MiB LDM database holds at most a few thousand VBLKs.
const MAX_FRAGMENT_SLOTS: usize = 1 << 16;

const VBLK_FLAG_COMP_STRIPE: u8 = 0x10;
const VBLK_FLAG_PART_INDEX: u8 = 0x08;

/// A dynamic disk's private header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivHead {
    /// Disk GUID (lower case).
    pub disk_guid: String,
    /// Host GUID.
    pub host_guid: String,
    /// Disk group GUID.
    pub group_guid: String,
    /// Disk group name.
    pub group_name: String,
    /// Start of the logical disk area (sectors).
    pub logical_disk_start: u64,
    /// Size of the logical disk area (sectors).
    pub logical_disk_size: u64,
    /// Start of the LDM database (sectors).
    pub config_start: u64,
    /// Size of the LDM database (sectors).
    pub config_size: u64,
}

fn parse_privhead(b: &[u8]) -> Option<PrivHead> {
    if b.get(..8)? != PRIVHEAD_MAGIC {
        return None;
    }
    let major = be16(b, 0x0C)?;
    if major != 2 {
        return None;
    }
    let guid = |o: usize| text(b.get(o..o + 64).unwrap_or_default()).to_ascii_lowercase();
    Some(PrivHead {
        disk_guid: guid(0x30),
        host_guid: guid(0x70),
        group_guid: guid(0xB0),
        group_name: text(b.get(0xF0..0xF0 + 31)?),
        logical_disk_start: be64(b, 0x11B)?,
        logical_disk_size: be64(b, 0x123)?,
        config_start: be64(b, 0x12B)?,
        config_size: be64(b, 0x133)?,
    })
}

/// Finds the `PRIVHEAD` of `dev`: sector 6 (MBR dynamic disks), the last LBA of the
/// GPT LDM metadata partition (GPT dynamic disks), then the last 2 MiB.
pub fn read_privhead(dev: &dyn BlockDevice) -> Option<PrivHead> {
    if let Some(p) = read_vec(dev, 6 * 512, 512)
        .ok()
        .and_then(|b| parse_privhead(&b))
    {
        return Some(p);
    }
    if let Some(p) = gpt_privhead(dev) {
        return Some(p);
    }
    let sectors = dev.len() / 512;
    let tail = sectors.min(4096);
    let start = sectors - tail;
    let buf = read_vec(dev, start * 512, (tail * 512) as usize).ok()?;
    buf.as_chunks::<512>()
        .0
        .iter()
        .rev()
        .find_map(|s| parse_privhead(s))
}

/// Reads the `PRIVHEAD` from the last LBA of the GPT LDM metadata partition, trying
/// 512-byte and 4 KiB logical sectors.
fn gpt_privhead(dev: &dyn BlockDevice) -> Option<PrivHead> {
    [512u64, 4096].into_iter().find_map(|ss| {
        let last = gpt_ldm_metadata_last_lba(dev, ss)?;
        let b = read_vec(dev, last.checked_mul(ss)?, 512).ok()?;
        parse_privhead(&b)
    })
}

/// Last LBA of the first GPT partition typed as LDM metadata, for `ss`-byte sectors.
fn gpt_ldm_metadata_last_lba(dev: &dyn BlockDevice, ss: u64) -> Option<u64> {
    let h = read_vec(dev, ss, 512).ok()?;
    if h.get(..8)? != b"EFI PART" {
        return None;
    }
    let le32 = |o: usize| crate::util::le32(&h, o);
    let le64 = |o: usize| crate::util::le64(&h, o);
    let entries_lba = le64(72)?;
    let count = u64::from(le32(80)?).min(1024);
    let esize = u64::from(le32(84)?);
    if !(128..=4096).contains(&esize) {
        return None;
    }
    let table = read_vec(
        dev,
        entries_lba.checked_mul(ss)?,
        usize::try_from(count.checked_mul(esize)?).ok()?,
    )
    .ok()?;
    let sectors = dev.len() / ss;
    table
        .chunks_exact(usize::try_from(esize).ok()?)
        .find_map(|e| {
            if e.get(..16)? != GPT_LDM_METADATA_TYPE {
                return None;
            }
            let first = crate::util::le64(e, 32)?;
            let last = crate::util::le64(e, 40)?;
            (first <= last && last < sectors).then_some(last)
        })
}

/// One parsed `VBLK` record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Vblk {
    Volume {
        id: u64,
        name: String,
        vtype: String,
        size: u64,
        part_type: u8,
    },
    Component {
        id: u64,
        /// Component state string (`ACTIVE` when in sync).
        state: String,
        ctype: u8,
        parent: u64,
        chunk: u64,
        columns: u64,
    },
    Partition {
        id: u64,
        start: u64,
        vol_offset: u64,
        size: u64,
        parent: u64,
        disk: u64,
        index: Option<u8>,
    },
    Disk {
        id: u64,
        name: String,
        guid: String,
    },
}

/// `ldm_relative`: offset (relative to `base`) just past the length-prefixed field that
/// starts at `base + offset`.
fn rel(b: &[u8], base: usize, offset: usize) -> Option<usize> {
    let len = usize::from(*b.get(base + offset)?);
    let next = offset + len + 1;
    (base + next <= b.len()).then_some(next)
}

fn vnum(b: &[u8], pos: usize) -> Option<u64> {
    let n = usize::from(*b.get(pos)?);
    if n > 8 {
        return None;
    }
    Some(
        b.get(pos + 1..pos + 1 + n)?
            .iter()
            .fold(0u64, |a, &x| (a << 8) | u64::from(x)),
    )
}

fn vstr(b: &[u8], pos: usize) -> Option<String> {
    let n = usize::from(*b.get(pos)?);
    Some(String::from_utf8_lossy(b.get(pos + 1..pos + 1 + n)?).into_owned())
}

fn parse_vblk(b: &[u8]) -> Option<Vblk> {
    let flags = *b.get(0x12)?;
    let ty = *b.get(0x13)?;
    let r_objid = rel(b, 0x18, 0)?;
    let id = vnum(b, 0x18)?;
    let r_name = rel(b, 0x18, r_objid)?;
    let name = vstr(b, 0x18 + r_objid)?;
    match ty {
        0x32 => {
            let r_vstate = rel(b, 0x18, r_name)?;
            let r_child = rel(b, 0x1D, r_vstate)?;
            let r_parent = rel(b, 0x2D, r_child)?;
            let (chunk, columns) = if flags & VBLK_FLAG_COMP_STRIPE != 0 {
                let r_stripe = rel(b, 0x2E, r_parent)?;
                (vnum(b, 0x2E + r_parent)?, vnum(b, 0x2E + r_stripe)?)
            } else {
                (0, 0)
            };
            Some(Vblk::Component {
                id,
                state: vstr(b, 0x18 + r_name).unwrap_or_default(),
                ctype: *b.get(0x18 + r_vstate)?,
                parent: vnum(b, 0x2D + r_child)?,
                chunk,
                columns,
            })
        }
        0x33 => {
            let r_size = rel(b, 0x34, r_name)?;
            let r_parent = rel(b, 0x34, r_size)?;
            let r_diskid = rel(b, 0x34, r_parent)?;
            let index = if flags & VBLK_FLAG_PART_INDEX != 0 {
                Some(*b.get(0x35 + r_diskid)?)
            } else {
                None
            };
            Some(Vblk::Partition {
                id,
                start: be64(b, 0x24 + r_name)?,
                vol_offset: be64(b, 0x2C + r_name)?,
                size: vnum(b, 0x34 + r_name)?,
                parent: vnum(b, 0x34 + r_size)?,
                disk: vnum(b, 0x34 + r_parent)?,
                index,
            })
        }
        0x34 => Some(Vblk::Disk {
            id,
            name,
            guid: vstr(b, 0x18 + r_name)?.to_ascii_lowercase(),
        }),
        0x44 => Some(Vblk::Disk {
            id,
            name,
            guid: uuid_text(&array::<16>(b, 0x18 + r_name)?),
        }),
        0x51 => {
            let r_vtype = rel(b, 0x18, r_name)?;
            let r_ddl = rel(b, 0x18, r_vtype)?;
            let r_child = rel(b, 0x2D, r_ddl)?;
            let r_size = rel(b, 0x3D, r_child)?;
            Some(Vblk::Volume {
                id,
                name,
                vtype: vstr(b, 0x18 + r_name)?,
                size: vnum(b, 0x3D + r_child)?,
                part_type: *b.get(0x41 + r_size)?,
            })
        }
        _ => None,
    }
}

/// Fragments of one multi-VBLK record: count and parts by index.
type Fragments = (u16, Vec<Option<Vec<u8>>>);
/// A dynamic disk: its private header and device.
type DiskDev = (PrivHead, Arc<dyn BlockDevice>);

/// Reads every `VBLK` record of the database described by `ph`.
fn read_vblks(dev: &dyn BlockDevice, ph: &PrivHead) -> Result<Vec<Vblk>> {
    let base = ph.config_start;
    let mut vmdb_sector = base
        .checked_add(OFF_VMDB)
        .ok_or_else(|| RaidError::Corrupt("LDM VMDB sector overflow".into()))?;
    if let Some(toc_off) = base.checked_add(1).and_then(|s| s.checked_mul(512)) {
        if let Ok(t) = read_vec(dev, toc_off, 512) {
            if t.get(..8) == Some(TOCBLOCK_MAGIC)
                && text(t.get(0x24..0x2E).unwrap_or_default()) == "config"
            {
                if let Some(s) = be64(&t, 0x2E).filter(|&s| s > 0 && s < ph.config_size) {
                    vmdb_sector = base
                        .checked_add(s)
                        .ok_or_else(|| RaidError::Corrupt("LDM TOC VMDB sector overflow".into()))?;
                }
            }
        }
    }
    let vmdb_off = vmdb_sector
        .checked_mul(512)
        .ok_or_else(|| RaidError::Corrupt("LDM VMDB byte offset overflow".into()))?;
    let vmdb = read_vec(dev, vmdb_off, 512)?;
    if vmdb.get(..4) != Some(VMDB_MAGIC) {
        return Err(RaidError::Corrupt("VMDB not found".into()));
    }
    let last_seq = u64::from(be32(&vmdb, 4).unwrap_or(0));
    let vblk_size = u64::from(be32(&vmdb, 8).unwrap_or(0));
    let vblk_off = u64::from(be32(&vmdb, 0x0C).unwrap_or(0));
    if !(64..=512).contains(&vblk_size) || last_seq > 1 << 20 {
        return Err(RaidError::Corrupt("VMDB VBLK geometry".into()));
    }
    let end = vblk_size
        .checked_mul(last_seq)
        .ok_or_else(|| RaidError::Corrupt("LDM VBLK region size overflow".into()))?
        .min(ph.config_size.saturating_mul(512));
    let end_usize =
        usize::try_from(end).map_err(|_| RaidError::Corrupt("LDM VBLK region too large".into()))?;
    let region = read_vec(dev, vmdb_off, end_usize)?;
    // Each fragment slot needs its own VBLK: a record claiming more fragments than the
    // region holds, or a table growing past that (or a hard cap), is corrupt and would
    // otherwise allocate without bound.
    let vblk_count = usize::try_from(end.saturating_sub(vblk_off) / vblk_size).unwrap_or(0);
    let slot_cap = vblk_count.min(MAX_FRAGMENT_SLOTS);
    let mut slots_used = 0usize;
    let mut out = Vec::new();
    let mut frags: BTreeMap<u32, Fragments> = BTreeMap::new();
    let mut pos = vblk_off;
    while let Some(next_pos) = pos.checked_add(vblk_size).filter(|&p| p <= end) {
        let Some(v) = region.get(pos as usize..next_pos as usize) else {
            break;
        };
        pos = next_pos;
        if v.get(..4) != Some(VBLK_MAGIC) {
            continue;
        }
        let group = be32(v, 8).unwrap_or(0);
        let rec = be16(v, 0x0C).unwrap_or(0);
        let num = be16(v, 0x0E).unwrap_or(0);
        match num {
            0 => {}
            1 => out.extend(parse_vblk(v)),
            n => {
                let want = usize::from(n);
                if want > vblk_count || rec >= n {
                    continue;
                }
                let e = match frags.entry(group) {
                    std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                    std::collections::btree_map::Entry::Vacant(v) => {
                        if slots_used.saturating_add(want) > slot_cap {
                            continue;
                        }
                        slots_used += want;
                        v.insert((n, vec![None; want]))
                    }
                };
                if e.0 != n {
                    continue;
                }
                if let Some(slot) = e.1.get_mut(usize::from(rec)) {
                    *slot = Some(v.to_vec());
                }
            }
        }
    }
    for (_, (_, parts)) in frags {
        if parts.iter().any(Option::is_none) {
            continue;
        }
        let mut whole = Vec::new();
        for (i, p) in parts.into_iter().flatten().enumerate() {
            let from = if i == 0 { 0 } else { 16 };
            whole.extend_from_slice(p.get(from..).unwrap_or_default());
        }
        out.extend(parse_vblk(&whole));
    }
    Ok(out)
}

/// Kind of dynamic volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdmVolumeKind {
    /// One partition.
    Simple,
    /// Several partitions concatenated.
    Spanned,
    /// RAID 0.
    Striped,
    /// RAID 1 (two components).
    Mirrored,
    /// RAID 5.
    Raid5,
}

/// One dynamic volume.
#[derive(Debug, Clone)]
pub struct LdmVolume {
    /// Volume name (`Volume1`).
    pub name: String,
    /// Layout.
    pub kind: LdmVolumeKind,
    /// Size in bytes.
    pub size: u64,
    /// Partition type byte (0x07 NTFS, ...).
    pub partition_type: u8,
    /// The readable volume, or why it could not be assembled.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
}

/// One dynamic disk group.
#[derive(Debug, Clone)]
pub struct LdmDiskGroup {
    /// Group name.
    pub name: String,
    /// Group GUID.
    pub guid: String,
    /// Disks of the group: (name, GUID, present).
    pub disks: Vec<(String, String, bool)>,
    /// Volumes.
    pub volumes: Vec<LdmVolume>,
    /// Non-fatal problems.
    pub warnings: Vec<String>,
}

/// Assembles every dynamic disk group found on `devs`. Windows RAID-5 volumes are
/// read with left-symmetric parity (as Windows writes them, and as `libldm` maps
/// them to `raid5_ls`) unless [`assemble_ldm_with`] says otherwise.
pub fn assemble_ldm(devs: &[Arc<dyn BlockDevice>]) -> Vec<LdmDiskGroup> {
    assemble_ldm_with(devs, ParityLayout::LeftSymmetric)
}

/// [`assemble_ldm`] with an explicit RAID-5 parity layout.
pub fn assemble_ldm_with(devs: &[Arc<dyn BlockDevice>], raid5: ParityLayout) -> Vec<LdmDiskGroup> {
    let mut disks: BTreeMap<String, Vec<DiskDev>> = BTreeMap::new();
    for d in devs {
        if let Some(ph) = read_privhead(&**d) {
            disks
                .entry(ph.group_guid.clone())
                .or_default()
                .push((ph, d.clone()));
        }
    }
    let mut out = Vec::new();
    for (guid, members) in disks {
        let mut warnings = Vec::new();
        let mut records = Vec::new();
        for (ph, d) in &members {
            match read_vblks(&**d, ph) {
                Ok(r) if r.len() > records.len() => records = r,
                Ok(_) => {}
                Err(e) => warnings.push(format!("disk {}: {e}", ph.disk_guid)),
            }
        }
        let name = members
            .first()
            .map(|(p, _)| p.group_name.clone())
            .unwrap_or_default();
        out.push(build_group(name, guid, &members, &records, raid5, warnings));
    }
    out
}

fn build_group(
    name: String,
    guid: String,
    members: &[(PrivHead, Arc<dyn BlockDevice>)],
    records: &[Vblk],
    raid5: ParityLayout,
    mut warnings: Vec<String>,
) -> LdmDiskGroup {
    let mut disk_dev: DiskMap = BTreeMap::new();
    let mut disks = Vec::new();
    for r in records {
        if let Vblk::Disk { id, name, guid } = r {
            let m = members.iter().find(|(p, _)| &p.disk_guid == guid).cloned();
            disks.push((name.clone(), guid.clone(), m.is_some()));
            disk_dev.insert(*id, m);
        }
    }
    let mut volumes = Vec::new();
    for r in records {
        let Vblk::Volume {
            id,
            name,
            vtype,
            size,
            part_type,
        } = r
        else {
            continue;
        };
        let comps: Vec<&Vblk> = records
            .iter()
            .filter(|c| matches!(c, Vblk::Component { parent, .. } if parent == id))
            .collect();
        let built = build_volume(name, &comps, records, &disk_dev, raid5, &mut warnings);
        let (kind, device) = match built {
            Ok((k, d)) => (k, Ok(d)),
            Err(e) => (
                if vtype == "raid5" {
                    LdmVolumeKind::Raid5
                } else {
                    LdmVolumeKind::Simple
                },
                Err(e.to_string()),
            ),
        };
        volumes.push(LdmVolume {
            name: name.clone(),
            kind,
            size: size.saturating_mul(512),
            partition_type: *part_type,
            device,
        });
    }
    LdmDiskGroup {
        name,
        guid,
        disks,
        volumes,
        warnings,
    }
}

type DiskMap = BTreeMap<u64, Option<DiskDev>>;

/// Whether a component's state string says it is in sync (`ACTIVE`; an empty state
/// is taken as in sync for databases that do not record one).
fn component_in_sync(state: &str) -> bool {
    state.is_empty() || state.eq_ignore_ascii_case("ACTIVE")
}

fn build_volume(
    vol_name: &str,
    comps: &[&Vblk],
    records: &[Vblk],
    disks: &DiskMap,
    raid5: ParityLayout,
    warnings: &mut Vec<String>,
) -> Result<(LdmVolumeKind, Arc<dyn BlockDevice>)> {
    for c in comps {
        if let Vblk::Component { id, state, .. } = c {
            if !component_in_sync(state) {
                warnings.push(format!(
                    "volume {vol_name}: component {id} is {state:?} (stale or offline); \
                     it is read only when no in-sync copy can serve the data"
                ));
            }
        }
    }
    match comps {
        [] => Err(RaidError::Corrupt("volume without components".into())),
        [c] => build_component(c, records, disks, raid5),
        _ => {
            // Mirror: every component holds a full copy. In-sync components are read
            // first; stale or offline ones (and unbuildable ones) only as a fallback.
            let n = comps.len();
            let mut built: Vec<(bool, Arc<dyn BlockDevice>)> = Vec::new();
            for c in comps {
                let fresh = matches!(c, Vblk::Component { state, .. } if component_in_sync(state));
                match build_component(c, records, disks, raid5) {
                    Ok((_, d)) => built.push((fresh, d)),
                    Err(e) => warnings.push(format!(
                        "volume {vol_name}: mirror component unusable ({e})"
                    )),
                }
            }
            if built.is_empty() {
                return Err(RaidError::Corrupt(
                    "no mirror component could be assembled".into(),
                ));
            }
            built.sort_by_key(|(fresh, _)| !*fresh);
            let size = built.iter().map(|(_, d)| d.len()).min().unwrap_or(0);
            let mut members: Vec<Option<RaidMember>> = built
                .into_iter()
                .map(|(_, d)| Some(RaidMember::new(d, 0)))
                .collect();
            members.resize(n, None);
            let geom = RaidGeometry::new(RaidLevel::Raid1, n as u32, 0).with_member_size(size);
            Ok((
                LdmVolumeKind::Mirrored,
                Arc::new(RaidArrayDevice::new(geom, members)?),
            ))
        }
    }
}

fn build_component(
    comp: &Vblk,
    records: &[Vblk],
    disks: &DiskMap,
    raid5: ParityLayout,
) -> Result<(LdmVolumeKind, Arc<dyn BlockDevice>)> {
    let Vblk::Component {
        id,
        ctype,
        chunk,
        columns,
        ..
    } = comp
    else {
        return Err(RaidError::Corrupt("not a component".into()));
    };
    let mut parts: Vec<(u64, u64, u64, u64, Option<u8>)> = records
        .iter()
        .filter_map(|r| match r {
            Vblk::Partition {
                start,
                vol_offset,
                size,
                parent,
                disk,
                index,
                ..
            } if parent == id => Some((*start, *vol_offset, *size, *disk, *index)),
            _ => None,
        })
        .collect();
    let slice = |start: u64, size: u64, disk: u64| -> Option<Arc<dyn BlockDevice>> {
        let (ph, dev) = disks.get(&disk)?.as_ref()?;
        let off = ph.logical_disk_start.checked_add(start)?.checked_mul(512)?;
        Some(Arc::new(SliceBlockDevice::new(
            dev.clone(),
            off,
            size.checked_mul(512)?,
        )))
    };
    match ctype {
        // Concatenated: simple or spanned, ordered by offset within the volume.
        2 => {
            parts.sort_by_key(|p| p.1);
            let mut ext = Vec::with_capacity(parts.len());
            for &(start, vo, size, disk, _) in &parts {
                let logical = vo.checked_mul(512).ok_or_else(|| {
                    RaidError::Corrupt("LDM partition volume offset overflow".into())
                })?;
                let len = size
                    .checked_mul(512)
                    .ok_or_else(|| RaidError::Corrupt("LDM partition size overflow".into()))?;
                ext.push(Extent {
                    logical,
                    len,
                    dev: slice(start, size, disk),
                    physical: 0,
                });
            }
            let kind = if parts.len() > 1 {
                LdmVolumeKind::Spanned
            } else {
                LdmVolumeKind::Simple
            };
            Ok((kind, Arc::new(LinearDevice::new(ext)?)))
        }
        1 | 3 => {
            if !(1..=256).contains(columns) {
                return Err(RaidError::Corrupt(format!(
                    "LDM column count {columns} out of range 1..=256"
                )));
            }
            let n = *columns as usize;
            if parts.is_empty() {
                return Err(RaidError::Corrupt(
                    "LDM striped/RAID-5 component has no partitions".into(),
                ));
            }
            if parts.len() > n {
                return Err(RaidError::Corrupt(format!(
                    "LDM component has {} partitions for {n} columns",
                    parts.len()
                )));
            }
            let mut members: Vec<Option<RaidMember>> = vec![None; n];
            if parts.len() == n && parts.iter().all(|p| p.4.is_none()) {
                // Indexless database with every column present: preserve offset ordering.
                parts.sort_by_key(|p| p.1);
                for (slot, &(start, _, size, disk, _)) in members.iter_mut().zip(&parts) {
                    *slot = slice(start, size, disk).map(|d| RaidMember::new(d, 0));
                }
            } else {
                // Place each partition into its recorded slot only when 0-based vs 1-based
                // indexing is unambiguous; never guess and risk silently shifting slots.
                let mut raw_indices = Vec::with_capacity(parts.len());
                for p in &parts {
                    let Some(idx) = p.4 else {
                        return Err(RaidError::Corrupt(
                            "LDM striped/RAID-5 partition missing column index".into(),
                        ));
                    };
                    raw_indices.push(usize::from(idx));
                }
                let min_idx = raw_indices.iter().copied().min().unwrap_or(0);
                let max_idx = raw_indices.iter().copied().max().unwrap_or(0);
                let fits_zero_based = max_idx < n;
                let fits_one_based = min_idx >= 1 && max_idx <= n;
                let base = match (fits_zero_based, fits_one_based) {
                    (true, false) => 0usize,
                    (false, true) => 1usize,
                    (true, true) => {
                        return Err(RaidError::Corrupt(
                            "ambiguous LDM partition column indexing (could be 0-based or 1-based)"
                                .into(),
                        ));
                    }
                    (false, false) => {
                        return Err(RaidError::Corrupt(format!(
                            "LDM partition column index out of range for {n} columns"
                        )));
                    }
                };
                let mut seen = vec![false; n];
                for (p, raw_idx) in parts.iter().zip(raw_indices) {
                    let slot_idx = raw_idx - base;
                    let Some(used) = seen.get_mut(slot_idx) else {
                        return Err(RaidError::Corrupt(format!(
                            "LDM partition column index {raw_idx} out of range"
                        )));
                    };
                    if *used {
                        return Err(RaidError::Corrupt(format!(
                            "duplicate LDM partition column index {raw_idx}"
                        )));
                    }
                    *used = true;
                    if let Some(slot) = members.get_mut(slot_idx) {
                        *slot = slice(p.0, p.2, p.3).map(|d| RaidMember::new(d, 0));
                    }
                }
            }
            let mut size = u64::MAX;
            for p in &parts {
                let bytes =
                    p.2.checked_mul(512)
                        .ok_or_else(|| RaidError::Corrupt("LDM partition size overflow".into()))?;
                size = size.min(bytes);
            }
            if size == u64::MAX {
                size = 0;
            }
            let chunk_bytes = chunk
                .checked_mul(512)
                .ok_or_else(|| RaidError::Corrupt("LDM stripe chunk size overflow".into()))?;
            let (level, kind) = if *ctype == 1 {
                (RaidLevel::Raid0, LdmVolumeKind::Striped)
            } else {
                (RaidLevel::Raid5, LdmVolumeKind::Raid5)
            };
            let geom = RaidGeometry::new(level, n as u32, chunk_bytes)
                .with_parity(raid5)
                .with_member_size(size);
            Ok((kind, Arc::new(RaidArrayDevice::new(geom, members)?)))
        }
        other => Err(RaidError::Unsupported(format!(
            "LDM component type {other}"
        ))),
    }
}

// ------------------------------------------------------------------ test fixtures

/// Encoders for synthetic LDM databases (test fixtures only).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod testgen {
    use super::*;

    fn vn(v: u64) -> Vec<u8> {
        let bytes: Vec<u8> = v
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        let mut out = vec![bytes.len() as u8];
        out.extend(bytes);
        out
    }
    fn vs(s: &str) -> Vec<u8> {
        let mut out = vec![s.len() as u8];
        out.extend(s.as_bytes());
        out
    }

    fn record(ty: u8, flags: u8, body: Vec<u8>) -> Vec<u8> {
        let mut r = vec![0u8; 0x18];
        r[0x12] = flags;
        r[0x13] = ty;
        r[0x14..0x18].copy_from_slice(&(body.len() as u32).to_be_bytes());
        r.extend(body);
        r
    }

    pub(crate) fn disk(id: u64, name: &str, guid: &str) -> Vec<u8> {
        let mut b = vn(id);
        b.extend(vs(name));
        b.extend(vs(guid));
        b.extend(vs(""));
        record(0x34, 0, b)
    }

    pub(crate) fn volume(id: u64, name: &str, vtype: &str, children: u64, size: u64) -> Vec<u8> {
        let mut out = vn(id);
        out.extend(vs(name));
        out.extend(vs(vtype));
        out.extend(vs("0")); // "disable drive letter" string
        let ddl_end = out.len();
        out.resize(ddl_end + (0x2D - 0x18), 0); // volume state etc.
        out.extend(vn(children));
        let child_end = out.len();
        out.resize(child_end + (0x3D - 0x2D), 0);
        out.extend(vn(size));
        let size_end = out.len();
        out.resize(size_end + (0x41 - 0x3D), 0);
        out.push(0x07); // partition type
        out.extend([0x11u8; 16]); // volume GUID
        record(0x51, 0, out)
    }

    pub(crate) fn component(
        id: u64,
        parent: u64,
        ctype: u8,
        children: u64,
        chunk: u64,
        columns: u64,
    ) -> Vec<u8> {
        component_with_state(id, parent, ctype, children, chunk, columns, "ACTIVE")
    }

    pub(crate) fn component_with_state(
        id: u64,
        parent: u64,
        ctype: u8,
        children: u64,
        chunk: u64,
        columns: u64,
        state: &str,
    ) -> Vec<u8> {
        let mut out = vn(id);
        out.extend(vs(&format!("Volume{parent}-01")));
        out.extend(vs(state));
        let vstate_end = out.len();
        out.push(ctype); // at 0x18 + r_vstate
        out.resize(vstate_end + (0x1D - 0x18), 0);
        out.extend(vn(children));
        let child_end = out.len();
        out.resize(child_end + (0x2D - 0x1D), 0);
        out.extend(vn(parent));
        let flags = if ctype == 1 || ctype == 3 {
            let parent_end = out.len();
            out.resize(parent_end + (0x2E - 0x2D), 0);
            out.extend(vn(chunk));
            out.extend(vn(columns));
            VBLK_FLAG_COMP_STRIPE
        } else {
            0
        };
        record(0x32, flags, out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn partition(
        id: u64,
        start: u64,
        vol_offset: u64,
        size: u64,
        parent: u64,
        disk: u64,
        index: Option<u8>,
    ) -> Vec<u8> {
        let mut out = vn(id);
        out.extend(vs(&format!("Disk{disk}-{id:02}")));
        let name_end = out.len();
        out.resize(name_end + (0x24 - 0x18), 0);
        out.extend(start.to_be_bytes());
        out.extend(vol_offset.to_be_bytes());
        out.extend(vn(size));
        out.extend(vn(parent));
        out.extend(vn(disk));
        let flags = if let Some(i) = index {
            out.extend([1u8, i]);
            VBLK_FLAG_PART_INDEX
        } else {
            0
        };
        record(0x33, flags, out)
    }

    /// Writes PRIVHEAD (sector 6), TOCBLOCK and VMDB + VBLKs into `disk`.
    pub(crate) fn write_ldm(
        disk: &mut [u8],
        disk_guid: &str,
        group_guid: &str,
        logical_start: u64,
        config_start: u64,
        records: &[Vec<u8>],
    ) {
        let mut ph = vec![0u8; 512];
        ph[..8].copy_from_slice(PRIVHEAD_MAGIC);
        ph[0x0C..0x0E].copy_from_slice(&2u16.to_be_bytes());
        ph[0x0E..0x10].copy_from_slice(&12u16.to_be_bytes());
        ph[0x30..0x30 + disk_guid.len()].copy_from_slice(disk_guid.as_bytes());
        ph[0xB0..0xB0 + group_guid.len()].copy_from_slice(group_guid.as_bytes());
        ph[0xF0..0xF0 + 7].copy_from_slice(b"TestDg0");
        ph[0x11B..0x123].copy_from_slice(&logical_start.to_be_bytes());
        ph[0x123..0x12B].copy_from_slice(&(config_start - logical_start).to_be_bytes());
        ph[0x12B..0x133].copy_from_slice(&config_start.to_be_bytes());
        ph[0x133..0x13B].copy_from_slice(&2048u64.to_be_bytes());
        disk[6 * 512..7 * 512].copy_from_slice(&ph);
        let base = config_start as usize * 512;
        let toc = base + 512;
        disk[toc..toc + 8].copy_from_slice(TOCBLOCK_MAGIC);
        disk[toc + 0x24..toc + 0x2A].copy_from_slice(b"config");
        disk[toc + 0x2E..toc + 0x36].copy_from_slice(&OFF_VMDB.to_be_bytes());
        disk[toc + 0x36..toc + 0x3E].copy_from_slice(&1500u64.to_be_bytes());
        let vmdb = base + OFF_VMDB as usize * 512;
        let vblk_size = 128usize;
        // Records longer than one VBLK are fragmented.
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for (g, r) in records.iter().enumerate() {
            let payload = vblk_size - 16;
            let body = &r[16..];
            let n = body.len().div_ceil(payload).max(1);
            for k in 0..n {
                let mut v = vec![0u8; vblk_size];
                v[..4].copy_from_slice(VBLK_MAGIC);
                v[8..12].copy_from_slice(&(g as u32 + 1).to_be_bytes());
                v[0x0C..0x0E].copy_from_slice(&(k as u16).to_be_bytes());
                v[0x0E..0x10].copy_from_slice(&(n as u16).to_be_bytes());
                let chunk = &body[k * payload..((k + 1) * payload).min(body.len())];
                v[16..16 + chunk.len()].copy_from_slice(chunk);
                blocks.push(v);
            }
        }
        let first = 4usize; // vblk_offset 512 => 4 VBLKs of 128 bytes
        let last_seq = first + blocks.len();
        disk[vmdb..vmdb + 4].copy_from_slice(VMDB_MAGIC);
        disk[vmdb + 4..vmdb + 8].copy_from_slice(&(last_seq as u32).to_be_bytes());
        disk[vmdb + 8..vmdb + 12].copy_from_slice(&(vblk_size as u32).to_be_bytes());
        disk[vmdb + 12..vmdb + 16].copy_from_slice(&512u32.to_be_bytes());
        disk[vmdb + 0x12..vmdb + 0x14].copy_from_slice(&4u16.to_be_bytes());
        disk[vmdb + 0x14..vmdb + 0x16].copy_from_slice(&10u16.to_be_bytes());
        for (i, b) in blocks.iter().enumerate() {
            let o = vmdb + (first + i) * vblk_size;
            disk[o..o + vblk_size].copy_from_slice(b);
        }
    }
}
