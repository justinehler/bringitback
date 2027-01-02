//! Linux LVM2 physical volumes, volume groups and logical volumes.
//!
//! * **PV label**: `LABELONE` in one of the first four sectors, followed by the
//!   `LVM2 001` PV header (PV UUID, device size, data-area and metadata-area lists).
//! * **Metadata area**: an `mda_header` (` LVM2 x[5A%r0N*>` magic) whose `raw_locn`
//!   names the current copy of the volume-group text in a circular buffer.
//! * **Metadata text**: LVM's configuration syntax (`name = value`, `section { }`,
//!   `[lists]`), describing PVs (`pe_start`), extent size, and LV segments.
//!
//! Supported segment types:
//! * `linear` and `striped` (across one or several PVs) and `zero`.
//! * `thin-pool` + `thin` volumes (including thin snapshots and external origins),
//!   parsing the Linux kernel `dm-thin` on-disk superblock and two-level `dm-btree`.
//! * `raid0`, `raid0_meta`, `raid1`, `raid4`, `raid5` (`raid5_la`, `raid5_ra`,
//!   `raid5_ls`, `raid5_rs`), `raid6` (`raid6_zr`, `raid6_nr`, `raid6_nc`, `raid6_n_6`),
//!   `raid10`, and `mirror` (including degraded arrays with missing member PVs).
//!   Fixed-last-Q RAID6 takeover layouts (`raid6_ls_6`, `raid6_rs_6`, `raid6_la_6`,
//!   `raid6_ra_6`) return an explicit unsupported error instead of mis-mapping data.
//! * `snapshot` (classic LVM COW snapshots via the `dm-snap` persistent exception store).
//! * `cache` (exposes the origin LV, warning when `writeback` mode may hold un-flushed
//!   dirty blocks in the cache pool).
//!
//! Missing PVs make the affected extents unreadable without hiding the rest of the LV.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bib_io::checksum::{crc32c_update, CRC32_INIT};
use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::engine::{
    Extent, LinearDevice, ParityLayout, Raid10Layout, Raid6DdfLayout, RaidArrayDevice,
    RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::util::{array, crc32_raw, le32, le64, read_vec, text, MAX_READ};

/// Label identifier.
pub const LABEL_ID: &[u8; 8] = b"LABELONE";
/// PV label type.
pub const LABEL_TYPE: &[u8; 8] = b"LVM2 001";
/// Metadata-area header magic.
pub const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
/// LVM's CRC seed (PV label and MDA headers only; NOT `dm-thin`).
pub const LVM_CRC_INIT: u32 = 0xF597_A6CF;

/// `dm-thin` on-disk superblock magic (`27022010`, `0x019C_58BA`).
pub const DM_THIN_SUPERBLOCK_MAGIC: u64 = 27_022_010;
/// `dm-thin` superblock checksum XOR constant (`SUPERBLOCK_CSUM_XOR`).
pub const DM_THIN_SUPERBLOCK_CSUM_XOR: u32 = 160_774;
/// `dm-btree` node checksum XOR constant (`BTREE_CSUM_XOR`).
pub const DM_BTREE_CSUM_XOR: u32 = 121_107;
/// `dm-btree` node flag: internal node.
pub const DM_BTREE_INTERNAL_NODE: u32 = 1;
/// `dm-btree` node flag: leaf node.
pub const DM_BTREE_LEAF_NODE: u32 = 2;
/// `dm-thin` metadata block size in bytes (always 4096 = 8 sectors).
pub const DM_THIN_METADATA_BLOCK_SIZE: usize = 4096;

/// `dm-snap` persistent exception store magic (`0x70416E53`, ASCII `"SnAp"` in LE).
pub const DM_SNAP_MAGIC: u32 = 0x7041_6E53;
/// `dm-snap` persistent exception store disk format version.
pub const DM_SNAP_DISK_VERSION: u32 = 1;

/// Maximum `dm-btree` traversal depth (guards against corrupt/cyclic trees).
const DM_BTREE_MAX_DEPTH: usize = 16;
/// Maximum LV nesting depth during recursive assembly.
const MAX_LV_DEPTH: usize = 16;
/// Maximum exception entries loaded from a `dm-snap` COW store.
const MAX_SNAP_EXCEPTIONS: usize = 4_000_000;

/// LVM's checksum (`calc_crc`) for PV labels and MDA headers.
pub fn lvm_crc(data: &[u8]) -> u32 {
    crc32_raw(LVM_CRC_INIT, data)
}

/// Linux kernel `dm_bm_checksum`: Castagnoli CRC-32C seeded with `0xFFFF_FFFF`,
/// with **no** final inversion, XORed with `init_xor`.
pub fn dm_bm_checksum(data: &[u8], init_xor: u32) -> u32 {
    crc32c_update(CRC32_INIT, data) ^ init_xor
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
    if off < 512 || off >= size || len == 0 || len > size.saturating_sub(512) || len > 16 << 20 {
        return Err(RaidError::NotFound);
    }
    // Circular buffer: text that runs past the end continues after the 512-byte header.
    let first = len.min(size - off);
    let first_off = start
        .checked_add(off)
        .ok_or_else(|| RaidError::Corrupt("metadata-area offset overflow".into()))?;
    let mut t = read_vec(dev, first_off, first as usize)?;
    if first < len {
        let wrap_off = start
            .checked_add(512)
            .ok_or_else(|| RaidError::Corrupt("metadata-area wrap offset overflow".into()))?;
        t.extend(read_vec(dev, wrap_off, (len - first) as usize)?);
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
    /// List value.
    pub fn list(&self) -> Option<&[ConfigValue]> {
        match self {
            Self::List(items) => Some(items),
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
                    it.next_if(|d| d.is_ascii_alphanumeric() || *d == '-' || *d == '.' || *d == '_')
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

// --------------------------------------------------------------- dm-thin on-disk parser

/// Parsed `dm-thin` metadata superblock (block 0 of the `tmeta` LV).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinSuperblock {
    /// Superblock flags (bit 0 = `THIN_METADATA_NEEDS_CHECK_FLAG`).
    pub flags: u32,
    /// Pool metadata UUID (16 bytes).
    pub uuid: [u8; 16],
    /// On-disk format version (1 or 2).
    pub version: u32,
    /// Monotonic pool time counter.
    pub time: u32,
    /// Transaction ID.
    pub trans_id: u64,
    /// Metadata snapshot root block number (`0` if none held).
    pub held_root: u64,
    /// Root block number of the two-level data mapping B-tree.
    pub data_mapping_root: u64,
    /// Root block number of the `disk_device_details` B-tree.
    pub device_details_root: u64,
    /// Thin pool data block (chunk) size in 512-byte sectors.
    pub data_block_size: u32,
    /// Metadata block size in 512-byte sectors (always 8 = 4096 bytes).
    pub metadata_block_size: u32,
    /// Total 4096-byte metadata blocks in `tmeta`.
    pub metadata_nr_blocks: u64,
    /// Compatible feature flags.
    pub compat_flags: u32,
    /// Read-only compatible feature flags.
    pub compat_ro_flags: u32,
    /// Incompatible feature flags.
    pub incompat_flags: u32,
}

impl ThinSuperblock {
    /// Data block (chunk) size in bytes (`data_block_size * 512`).
    pub fn data_block_bytes(&self) -> u64 {
        u64::from(self.data_block_size).saturating_mul(512)
    }

    /// Metadata block size in bytes (`metadata_block_size * 512`).
    pub fn metadata_block_bytes(&self) -> u64 {
        u64::from(self.metadata_block_size).saturating_mul(512)
    }
}

/// Per-device metadata record stored in `dm-thin`'s `device_details_root` B-tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinDeviceDetails {
    /// Number of mapped data blocks belonging to this thin device.
    pub mapped_blocks: u64,
    /// Transaction ID when this thin device was created.
    pub transaction_id: u64,
    /// Pool time when created.
    pub creation_time: u32,
    /// Pool time when last snapshotted.
    pub snapshotted_time: u32,
}

/// Parses and validates the `dm-thin` superblock at block 0 of `tmeta`.
pub fn parse_thin_superblock(tmeta: &dyn BlockDevice) -> Result<ThinSuperblock> {
    let blk = read_vec(tmeta, 0, DM_THIN_METADATA_BLOCK_SIZE)?;
    let stored_csum = le32(&blk, 0).ok_or_else(|| RaidError::Corrupt("short thin sb".into()))?;
    let body = blk
        .get(4..DM_THIN_METADATA_BLOCK_SIZE)
        .ok_or_else(|| RaidError::Corrupt("short thin sb".into()))?;
    let calc_csum = dm_bm_checksum(body, DM_THIN_SUPERBLOCK_CSUM_XOR);
    if stored_csum != calc_csum {
        return Err(RaidError::Corrupt(format!(
            "dm-thin superblock checksum mismatch (stored {stored_csum:#x}, calc {calc_csum:#x})"
        )));
    }
    let flags = le32(&blk, 0x004).unwrap_or(0);
    let blocknr = le64(&blk, 0x008).unwrap_or(u64::MAX);
    if blocknr != 0 {
        return Err(RaidError::Corrupt(format!(
            "dm-thin superblock blocknr must be 0, got {blocknr}"
        )));
    }
    let uuid = array::<16>(&blk, 0x010).unwrap_or([0; 16]);
    let magic = le64(&blk, 0x020).unwrap_or(0);
    if magic != DM_THIN_SUPERBLOCK_MAGIC {
        return Err(RaidError::Corrupt(format!(
            "bad dm-thin superblock magic {magic:#x}"
        )));
    }
    let version = le32(&blk, 0x028).unwrap_or(0);
    if !(1..=2).contains(&version) {
        return Err(RaidError::Unsupported(format!(
            "unsupported dm-thin superblock version {version}"
        )));
    }
    let time = le32(&blk, 0x02C).unwrap_or(0);
    let trans_id = le64(&blk, 0x030).unwrap_or(0);
    let held_root = le64(&blk, 0x038).unwrap_or(0);
    let data_mapping_root = le64(&blk, 0x140).unwrap_or(0);
    let device_details_root = le64(&blk, 0x148).unwrap_or(0);
    let data_block_size = le32(&blk, 0x150).unwrap_or(0);
    let metadata_block_size = le32(&blk, 0x154).unwrap_or(0);
    let metadata_nr_blocks = le64(&blk, 0x158).unwrap_or(0);
    let compat_flags = le32(&blk, 0x160).unwrap_or(0);
    let compat_ro_flags = le32(&blk, 0x164).unwrap_or(0);
    let incompat_flags = le32(&blk, 0x168).unwrap_or(0);

    if data_block_size == 0 || u64::from(data_block_size).saturating_mul(512) > 1 << 30 {
        return Err(RaidError::Corrupt(format!(
            "invalid dm-thin data_block_size {data_block_size}"
        )));
    }
    if metadata_block_size != 8 {
        return Err(RaidError::Unsupported(format!(
            "unsupported dm-thin metadata_block_size {metadata_block_size} sectors"
        )));
    }
    Ok(ThinSuperblock {
        flags,
        uuid,
        version,
        time,
        trans_id,
        held_root,
        data_mapping_root,
        device_details_root,
        data_block_size,
        metadata_block_size,
        metadata_nr_blocks,
        compat_flags,
        compat_ro_flags,
        incompat_flags,
    })
}

/// Read-only bounded lookup in a `dm-btree` rooted at `root_block`.
fn dm_btree_lookup(
    tmeta: &dyn BlockDevice,
    metadata_nr_blocks: u64,
    root_block: u64,
    target_key: u64,
    expected_value_size: u32,
) -> Result<Option<Vec<u8>>> {
    if root_block == 0 {
        return Ok(None);
    }
    let mut blocknr = root_block;
    let mut visited = Vec::with_capacity(DM_BTREE_MAX_DEPTH);

    for _ in 0..DM_BTREE_MAX_DEPTH {
        if blocknr == 0 || (metadata_nr_blocks > 0 && blocknr >= metadata_nr_blocks) {
            return Err(RaidError::Corrupt(format!(
                "dm-btree block {blocknr} out of bounds (max {metadata_nr_blocks})"
            )));
        }
        if visited.contains(&blocknr) {
            return Err(RaidError::Corrupt(format!(
                "cycle detected in dm-btree at block {blocknr}"
            )));
        }
        visited.push(blocknr);

        let byte_off = blocknr
            .checked_mul(DM_THIN_METADATA_BLOCK_SIZE as u64)
            .ok_or_else(|| RaidError::Corrupt("dm-btree block offset overflow".into()))?;
        let blk = read_vec(tmeta, byte_off, DM_THIN_METADATA_BLOCK_SIZE)?;
        let stored_csum =
            le32(&blk, 0).ok_or_else(|| RaidError::Corrupt("short btree node".into()))?;
        let body = blk
            .get(4..DM_THIN_METADATA_BLOCK_SIZE)
            .ok_or_else(|| RaidError::Corrupt("short btree node".into()))?;
        let calc_csum = dm_bm_checksum(body, DM_BTREE_CSUM_XOR);
        if stored_csum != calc_csum {
            return Err(RaidError::Corrupt(format!(
                "dm-btree node {blocknr} checksum mismatch"
            )));
        }

        let flags = le32(&blk, 0x04).unwrap_or(0);
        let hdr_blocknr = le64(&blk, 0x08).unwrap_or(u64::MAX);
        if hdr_blocknr != blocknr {
            return Err(RaidError::Corrupt(format!(
                "dm-btree node blocknr mismatch: header {hdr_blocknr}, expected {blocknr}"
            )));
        }
        let nr_entries = le32(&blk, 0x10).unwrap_or(0) as usize;
        let max_entries = le32(&blk, 0x14).unwrap_or(0) as usize;
        let value_size = le32(&blk, 0x18).unwrap_or(0) as usize;

        if nr_entries > max_entries || value_size == 0 {
            return Err(RaidError::Corrupt(format!(
                "dm-btree node {blocknr} invalid counts nr={nr_entries} max={max_entries} vs={value_size}"
            )));
        }
        // Values array starts at `0x20 + max_entries * 8` (indexed by `max_entries`, NOT `nr_entries`).
        let keys_bytes = max_entries
            .checked_mul(8)
            .ok_or_else(|| RaidError::Corrupt("dm-btree keys overflow".into()))?;
        let value_base = 0x20usize
            .checked_add(keys_bytes)
            .ok_or_else(|| RaidError::Corrupt("dm-btree value_base overflow".into()))?;
        let values_bytes = max_entries
            .checked_mul(value_size)
            .ok_or_else(|| RaidError::Corrupt("dm-btree values overflow".into()))?;
        let total_used = value_base
            .checked_add(values_bytes)
            .ok_or_else(|| RaidError::Corrupt("dm-btree node size overflow".into()))?;
        if total_used > DM_THIN_METADATA_BLOCK_SIZE {
            return Err(RaidError::Corrupt(format!(
                "dm-btree node {blocknr} layout ({total_used}B) exceeds 4096B block"
            )));
        }

        let is_internal = flags & DM_BTREE_INTERNAL_NODE != 0;
        let is_leaf = flags & DM_BTREE_LEAF_NODE != 0;
        if is_internal == is_leaf {
            return Err(RaidError::Corrupt(format!(
                "dm-btree node {blocknr} has invalid flags {flags:#x}"
            )));
        }
        if nr_entries == 0 {
            return Ok(None);
        }

        // Binary search for largest index `i` with `keys[i] <= target_key`.
        let key_at = |idx: usize| -> Result<u64> {
            le64(&blk, 0x20 + idx * 8)
                .ok_or_else(|| RaidError::Corrupt("dm-btree key out of bounds".into()))
        };

        let first_key = key_at(0)?;
        if target_key < first_key {
            return Ok(None);
        }
        let mut lo = 0usize;
        let mut hi = nr_entries;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if key_at(mid)? <= target_key {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        if is_internal {
            if value_size != 8 {
                return Err(RaidError::Corrupt(format!(
                    "dm-btree internal node {blocknr} has value_size {value_size}, expected 8"
                )));
            }
            let val_off = value_base + lo * 8;
            blocknr = le64(&blk, val_off)
                .ok_or_else(|| RaidError::Corrupt("dm-btree child pointer out of bounds".into()))?;
        } else {
            if value_size != expected_value_size as usize {
                return Err(RaidError::Corrupt(format!(
                    "dm-btree leaf node {blocknr} has value_size {value_size}, expected {expected_value_size}"
                )));
            }
            if key_at(lo)? != target_key {
                return Ok(None);
            }
            let val_off = value_base + lo * value_size;
            let val_slice = blk
                .get(val_off..val_off + value_size)
                .ok_or_else(|| RaidError::Corrupt("dm-btree value out of bounds".into()))?;
            return Ok(Some(val_slice.to_vec()));
        }
    }

    Err(RaidError::Corrupt(format!(
        "dm-btree exceeded maximum depth ({DM_BTREE_MAX_DEPTH})"
    )))
}

/// Read-only `BlockDevice` representing one LVM2 thin-provisioned volume (or thin snapshot).
///
/// Translates logical reads through the `dm-thin` two-level `dm-btree` in `tmeta` into
/// physical chunks in `tdata`, returning zeros (or reading from an optional external
/// origin) for unmapped sparse blocks.
pub struct ThinVolumeDevice {
    tmeta: Arc<dyn BlockDevice>,
    tdata: Arc<dyn BlockDevice>,
    external_origin: Option<Arc<dyn BlockDevice>>,
    sb: ThinSuperblock,
    device_id: u64,
    dev_mapping_root: Option<u64>,
    details: Option<ThinDeviceDetails>,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for ThinVolumeDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThinVolumeDevice")
            .field("device_id", &self.device_id)
            .field("dev_mapping_root", &self.dev_mapping_root)
            .field("data_block_bytes", &self.sb.data_block_bytes())
            .field("len", &self.len)
            .finish()
    }
}

impl ThinVolumeDevice {
    /// Opens thin device `device_id` backed by `tmeta` and `tdata`, presenting `virtual_size`
    /// bytes (with an optional `external_origin` for unmapped blocks).
    pub fn open(
        tmeta: Arc<dyn BlockDevice>,
        tdata: Arc<dyn BlockDevice>,
        device_id: u64,
        virtual_size: u64,
        external_origin: Option<Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let sb = parse_thin_superblock(&*tmeta)?;
        let dev_mapping_root = match dm_btree_lookup(
            &*tmeta,
            sb.metadata_nr_blocks,
            sb.data_mapping_root,
            device_id,
            8,
        )? {
            Some(v) => le64(&v, 0),
            None => None,
        };
        let details = if sb.device_details_root != 0 {
            dm_btree_lookup(
                &*tmeta,
                sb.metadata_nr_blocks,
                sb.device_details_root,
                device_id,
                24,
            )?
            .map(|v| ThinDeviceDetails {
                mapped_blocks: le64(&v, 0).unwrap_or(0),
                transaction_id: le64(&v, 8).unwrap_or(0),
                creation_time: le32(&v, 16).unwrap_or(0),
                snapshotted_time: le32(&v, 20).unwrap_or(0),
            })
        } else {
            None
        };
        let block_size = tdata.block_size().max(512);
        Ok(Self {
            tmeta,
            tdata,
            external_origin,
            sb,
            device_id,
            dev_mapping_root,
            details,
            len: virtual_size,
            block_size,
        })
    }

    /// Parsed `dm-thin` pool superblock.
    pub fn superblock(&self) -> &ThinSuperblock {
        &self.sb
    }

    /// Thin device ID within the pool.
    pub fn device_id(&self) -> u64 {
        self.device_id
    }

    /// Optional device details read from `device_details_root`.
    pub fn details(&self) -> Option<ThinDeviceDetails> {
        self.details
    }

    /// Looks up logical `thin_block` -> `Some((data_block, mapping_time))` or `None` if sparse.
    pub fn lookup_block(&self, thin_block: u64) -> Result<Option<(u64, u32)>> {
        let Some(sub_root) = self.dev_mapping_root else {
            return Ok(None);
        };
        let Some(v) = dm_btree_lookup(
            &*self.tmeta,
            self.sb.metadata_nr_blocks,
            sub_root,
            thin_block,
            8,
        )?
        else {
            return Ok(None);
        };
        let packed = le64(&v, 0).unwrap_or(0);
        let data_block = packed >> 24;
        let mapping_time = (packed & 0x00FF_FFFF) as u32;
        Ok(Some((data_block, mapping_time)))
    }
}

impl BlockDevice for ThinVolumeDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let chunk_bytes = self.sb.data_block_bytes();
        if chunk_bytes == 0 {
            return Err(std::io::Error::other("dm-thin data block size is zero"));
        }
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let thin_block = pos / chunk_bytes;
            let off_in_block = pos % chunk_bytes;
            let n = ((chunk_bytes - off_in_block) as usize).min(want - done);
            let Some(part) = buf.get_mut(done..done + n) else {
                break;
            };
            match self
                .lookup_block(thin_block)
                .map_err(|e| std::io::Error::other(e.to_string()))?
            {
                Some((data_block, _time)) => {
                    let phys = data_block
                        .checked_mul(chunk_bytes)
                        .and_then(|b| b.checked_add(off_in_block))
                        .ok_or_else(|| std::io::Error::other("dm-thin physical offset overflow"))?;
                    self.tdata.read_exact_at(phys, part)?;
                }
                None => {
                    if let Some(orig) = &self.external_origin {
                        if pos < orig.len() {
                            let avail = ((orig.len() - pos) as usize).min(n);
                            if let Some(head) = part.get_mut(..avail) {
                                orig.read_exact_at(pos, head)?;
                            }
                            if let Some(tail) = part.get_mut(avail..) {
                                tail.fill(0);
                            }
                        } else {
                            part.fill(0);
                        }
                    } else {
                        part.fill(0);
                    }
                }
            }
            done += n;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

// --------------------------------------------------------------- dm-snap on-disk parser

/// Parsed `dm-snap` persistent exception store header (chunk 0 of the COW LV).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeader {
    /// Whether the snapshot is marked valid (`1` = valid, `0` = overflow/invalid).
    pub valid: u32,
    /// Disk format version (always `1`).
    pub version: u32,
    /// Chunk size in 512-byte sectors.
    pub chunk_size: u32,
}

impl SnapshotHeader {
    /// Snapshot chunk size in bytes (`chunk_size * 512`).
    pub fn chunk_bytes(&self) -> u64 {
        u64::from(self.chunk_size).saturating_mul(512)
    }
}

/// Parses and validates the `dm-snap` `disk_header` at byte 0 of `cow`.
pub fn parse_snapshot_header(cow: &dyn BlockDevice) -> Result<SnapshotHeader> {
    let hdr = read_vec(cow, 0, 16)?;
    let magic = le32(&hdr, 0).unwrap_or(0);
    if magic != DM_SNAP_MAGIC {
        return Err(RaidError::Corrupt(format!(
            "bad dm-snap magic {magic:#x} (expected {DM_SNAP_MAGIC:#x})"
        )));
    }
    let valid = le32(&hdr, 4).unwrap_or(0);
    if valid == 0 {
        return Err(RaidError::Corrupt(
            "dm-snap snapshot is marked invalid (COW overflow)".into(),
        ));
    }
    let version = le32(&hdr, 8).unwrap_or(0);
    if version != DM_SNAP_DISK_VERSION {
        return Err(RaidError::Unsupported(format!(
            "unsupported dm-snap version {version}"
        )));
    }
    let chunk_size = le32(&hdr, 12).unwrap_or(0);
    let chunk_bytes = u64::from(chunk_size).saturating_mul(512);
    if chunk_size == 0 || chunk_bytes > MAX_READ as u64 {
        return Err(RaidError::Corrupt(format!(
            "invalid dm-snap chunk_size {chunk_size} sectors"
        )));
    }
    Ok(SnapshotHeader {
        valid,
        version,
        chunk_size,
    })
}

/// Read-only `BlockDevice` representing a classic LVM2 COW snapshot (`dm-snap`).
///
/// Overlays modified chunks recorded in the persistent COW exception store on top of
/// the `origin` LV.
pub struct LvmSnapshotDevice {
    origin: Arc<dyn BlockDevice>,
    cow: Arc<dyn BlockDevice>,
    header: SnapshotHeader,
    exceptions: BTreeMap<u64, u64>,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for LvmSnapshotDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LvmSnapshotDevice")
            .field("header", &self.header)
            .field("exceptions", &self.exceptions.len())
            .field("len", &self.len)
            .finish()
    }
}

impl LvmSnapshotDevice {
    /// Opens a read-only `dm-snap` snapshot overlaying `cow` onto `origin`.
    pub fn open(origin: Arc<dyn BlockDevice>, cow: Arc<dyn BlockDevice>) -> Result<Self> {
        let header = parse_snapshot_header(&*cow)?;
        let chunk_bytes = header.chunk_bytes();
        let exceptions_per_area = chunk_bytes / 16;
        if exceptions_per_area == 0 {
            return Err(RaidError::Corrupt("dm-snap chunk too small".into()));
        }
        let stride = exceptions_per_area
            .checked_add(1)
            .ok_or_else(|| RaidError::Corrupt("dm-snap stride overflow".into()))?;
        let cow_len = cow.len();
        let mut exceptions = BTreeMap::new();
        let mut area = 0u64;

        'areas: while let Some(area_off) = area
            .checked_mul(stride)
            .and_then(|v| v.checked_add(1))
            .and_then(|c| c.checked_mul(chunk_bytes))
        {
            if area_off.saturating_add(chunk_bytes) > cow_len {
                break;
            }
            let buf = read_vec(&*cow, area_off, chunk_bytes as usize)?;
            for rec in buf.as_chunks::<16>().0 {
                let old_chunk = le64(rec, 0).unwrap_or(0);
                let new_chunk = le64(rec, 8).unwrap_or(0);
                // `new_chunk == 0` is the end-of-exception-list sentinel (chunk 0 is header).
                if new_chunk == 0 {
                    break 'areas;
                }
                exceptions.insert(old_chunk, new_chunk);
                if exceptions.len() > MAX_SNAP_EXCEPTIONS {
                    return Err(RaidError::Corrupt(format!(
                        "dm-snap exception table exceeds limit ({MAX_SNAP_EXCEPTIONS})"
                    )));
                }
            }
            area = match area.checked_add(1) {
                Some(next) => next,
                None => break,
            };
        }

        let len = origin.len();
        let block_size = origin.block_size().max(512);
        Ok(Self {
            origin,
            cow,
            header,
            exceptions,
            len,
            block_size,
        })
    }

    /// Parsed `dm-snap` header.
    pub fn header(&self) -> SnapshotHeader {
        self.header
    }

    /// Number of COW exception entries loaded.
    pub fn exception_count(&self) -> usize {
        self.exceptions.len()
    }
}

impl BlockDevice for LvmSnapshotDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let chunk_bytes = self.header.chunk_bytes();
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let chunk_idx = pos / chunk_bytes;
            let off_in_chunk = pos % chunk_bytes;
            let n = ((chunk_bytes - off_in_chunk) as usize).min(want - done);
            let Some(part) = buf.get_mut(done..done + n) else {
                break;
            };
            if let Some(&cow_chunk) = self.exceptions.get(&chunk_idx) {
                let phys = cow_chunk
                    .checked_mul(chunk_bytes)
                    .and_then(|b| b.checked_add(off_in_chunk))
                    .ok_or_else(|| std::io::Error::other("dm-snap COW offset overflow"))?;
                self.cow.read_exact_at(phys, part)?;
            } else {
                self.origin.read_exact_at(pos, part)?;
            }
            done += n;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

// ------------------------------------------------------------------- VG model

/// One stripe of a segment: PV (or sub-LV) name in the metadata and starting extent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripeRef {
    /// PV or sub-LV key in the metadata (`pv0`, `lv_rimage_0`, ...).
    pub pv: String,
    /// First physical or logical extent.
    pub start_extent: u64,
}

/// One LV segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LvSegment {
    /// First logical extent.
    pub start_extent: u64,
    /// Number of extents.
    pub extent_count: u64,
    /// Segment type (`striped`, `zero`, `thin-pool`, `thin`, `raid1`, `raid5`, `snapshot`, `cache`, ...).
    pub kind: String,
    /// Stripe size in bytes (striped or RAID with more than one stripe).
    pub stripe_size: u64,
    /// Stripes (PV references for linear/striped segments).
    pub stripes: Vec<StripeRef>,
    /// Chunk size in bytes (for `thin-pool`, `snapshot`, `cache-pool`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// Region size in bytes (for `raid*`, `mirror`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_size: Option<u64>,
    /// Number of RAID/mirror devices (`device_count` or `mirror_count`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_count: Option<u32>,
    /// Referenced `thin-pool` LV name (for `thin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thin_pool: Option<String>,
    /// Thin volume device ID (for `thin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u64>,
    /// Referenced metadata sub-LV name (`metadata` for `thin-pool` / `cache-pool`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_lv: Option<String>,
    /// Referenced data/pool sub-LV name (`pool` for `thin-pool`, `data` for `cache-pool`, `cache_pool` for `cache`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_lv: Option<String>,
    /// Referenced origin LV name (`origin` for `snapshot`/`cache`/`thin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_lv: Option<String>,
    /// Referenced external origin LV name (`external_origin` for `thin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_origin_lv: Option<String>,
    /// Referenced COW store LV name (`cow_store` for `snapshot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cow_store_lv: Option<String>,
    /// Cache mode (`writethrough`, `writeback`, `passthrough`) for `cache` / `cache-pool`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_mode: Option<String>,
    /// Optional mirror log sub-LV name (`mirror_log` for `mirror`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_log_lv: Option<String>,
    /// RAID 10 data copies (`data_copies`, default 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_copies: Option<u32>,
    /// RAID 10 layout format (`near`, `far`, `offset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raid10_format: Option<String>,
    /// Sub-LV references (`raids` for `raid*`, `mirrors` for `mirror`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_lvs: Vec<StripeRef>,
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
    /// Top-level user LVs (internal helper sub-LVs are omitted).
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
    let mut duplicates: BTreeSet<String> = BTreeSet::new();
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

/// Parsed LV metadata prior to recursive device resolution.
#[derive(Debug, Clone)]
struct ParsedLv {
    name: String,
    uuid: String,
    visible: Option<bool>,
    segments: Vec<LvSegment>,
}

/// Result of resolving one LV (including whether all its backing PV extents are missing).
#[derive(Debug, Clone)]
struct ResolvedLv {
    dev: Arc<LvmVolumeDevice>,
    all_missing: bool,
}

/// Parses a list of `("name", start_le, ...)` or `("name", ...)` references.
fn parse_ref_list(items: &[ConfigValue]) -> Vec<StripeRef> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(item) = items.get(i) {
        if let ConfigValue::Str(name) = item {
            if let Some(ConfigValue::Int(start)) = items.get(i + 1) {
                out.push(StripeRef {
                    pv: name.clone(),
                    start_extent: u64::try_from(*start).unwrap_or(0),
                });
                i += 2;
                continue;
            }
            out.push(StripeRef {
                pv: name.clone(),
                start_extent: 0,
            });
        }
        i += 1;
    }
    out
}

/// Maps an LVM2 `raid*` segment type string to `(RaidLevel, ParityLayout, Option<Raid6DdfLayout>)`.
fn parse_lvm_raid_kind(kind: &str) -> Option<(RaidLevel, ParityLayout, Option<Raid6DdfLayout>)> {
    Some(match kind {
        "raid0" | "raid0_meta" => (RaidLevel::Raid0, ParityLayout::LeftSymmetric, None),
        "raid1" => (RaidLevel::Raid1, ParityLayout::LeftSymmetric, None),
        "raid4" => (RaidLevel::Raid4, ParityLayout::ParityLast, None),
        "raid5" | "raid5_ls" => (RaidLevel::Raid5, ParityLayout::LeftSymmetric, None),
        "raid5_la" => (RaidLevel::Raid5, ParityLayout::LeftAsymmetric, None),
        "raid5_ra" => (RaidLevel::Raid5, ParityLayout::RightAsymmetric, None),
        "raid5_rs" => (RaidLevel::Raid5, ParityLayout::RightSymmetric, None),
        "raid6" | "raid6_zr" => (
            RaidLevel::Raid6,
            ParityLayout::RightAsymmetric,
            Some(Raid6DdfLayout::RotatingZeroRestart),
        ),
        "raid6_nr" => (
            RaidLevel::Raid6,
            ParityLayout::LeftAsymmetric,
            Some(Raid6DdfLayout::RotatingNRestart),
        ),
        "raid6_nc" => (
            RaidLevel::Raid6,
            ParityLayout::LeftSymmetric,
            Some(Raid6DdfLayout::RotatingNContinue),
        ),
        "raid6_n_6" => (RaidLevel::Raid6, ParityLayout::ParityLast, None),
        "raid10" => (RaidLevel::Raid10, ParityLayout::LeftSymmetric, None),
        _ => return None,
    })
}

/// Extracts data image (`rimage`) sub-LV references from a `raid*` segment's `sub_lvs`.
///
/// LVM2 RAID segments with metadata sub-LVs list `(rmeta_0, rimage_0, rmeta_1, rimage_1, ...)`.
/// Segments without metadata (`raid0`) list `(rimage_0, rimage_1, ...)` directly.
fn raid_image_refs(seg: &LvSegment) -> Vec<&StripeRef> {
    let refs = &seg.sub_lvs;
    if refs.is_empty() {
        return Vec::new();
    }
    let has_rmeta_pairs = seg
        .device_count
        .is_some_and(|dc| dc > 0 && refs.len() == (dc as usize) * 2)
        || ((refs.len() & 1) == 0
            && refs
                .iter()
                .step_by(2)
                .any(|r| r.pv.contains("_rmeta_") || r.pv.ends_with("_rmeta")));
    if has_rmeta_pairs {
        refs.iter().skip(1).step_by(2).collect()
    } else {
        refs.iter().collect()
    }
}

fn has_internal_suffix(name: &str) -> bool {
    name.ends_with("_tmeta")
        || name.ends_with("_tdata")
        || name.ends_with("_pmspare")
        || name.ends_with("_cmeta")
        || name.ends_with("_cdata")
        || name.ends_with("_corig")
        || name.ends_with("_mlog")
        || name.contains("_rimage_")
        || name.contains("_rmeta_")
        || name.contains("_mimage_")
}

fn parse_lv_section(lv_name: &str, lv: &ConfigValue) -> ParsedLv {
    let visible = lv.get("status").and_then(ConfigValue::list).map(|items| {
        items
            .iter()
            .any(|v| v.str().is_some_and(|s| s == "VISIBLE"))
    });
    let mut segments = Vec::new();
    for (_, seg) in lv.sections() {
        let num = |k: &str| {
            seg.get(k)
                .and_then(ConfigValue::int)
                .and_then(|i| u64::try_from(i).ok())
        };
        let sref = |k: &str| seg.get(k).and_then(ConfigValue::str).map(String::from);
        let stripes = seg
            .get("stripes")
            .and_then(ConfigValue::list)
            .map(parse_ref_list)
            .unwrap_or_default();
        let kind = sref("type").unwrap_or_else(|| "striped".to_string());
        let sub_lvs = if let Some(items) = seg.get("raids").and_then(ConfigValue::list) {
            parse_ref_list(items)
        } else if let Some(items) = seg.get("mirrors").and_then(ConfigValue::list) {
            parse_ref_list(items)
        } else {
            Vec::new()
        };
        let device_count = num("device_count")
            .or_else(|| num("mirror_count"))
            .and_then(|v| u32::try_from(v).ok());
        let pool_lv = sref("pool")
            .or_else(|| sref("data"))
            .or_else(|| sref("cache_pool"));
        let origin_lv = sref("origin");
        let external_origin_lv = sref("external_origin");

        segments.push(LvSegment {
            start_extent: num("start_extent").unwrap_or(0),
            extent_count: num("extent_count").unwrap_or(0),
            kind,
            stripe_size: num("stripe_size").unwrap_or(0).saturating_mul(512),
            stripes,
            chunk_size: num("chunk_size").map(|s| s.saturating_mul(512)),
            region_size: num("region_size").map(|s| s.saturating_mul(512)),
            device_count,
            thin_pool: sref("thin_pool"),
            device_id: num("device_id"),
            metadata_lv: sref("metadata"),
            pool_lv,
            origin_lv,
            external_origin_lv,
            cow_store_lv: sref("cow_store"),
            cache_mode: sref("cache_mode"),
            mirror_log_lv: sref("mirror_log"),
            data_copies: num("data_copies").and_then(|v| u32::try_from(v).ok()),
            raid10_format: sref("raid10_format"),
            sub_lvs,
        });
    }
    segments.sort_by_key(|s| s.start_extent);
    ParsedLv {
        name: lv_name.to_string(),
        uuid: lv
            .get("id")
            .and_then(ConfigValue::str)
            .unwrap_or("")
            .to_string(),
        visible,
        segments,
    }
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

    // Pass 1: parse all LV sections in VG metadata.
    let mut lv_order: Vec<String> = Vec::new();
    let mut parsed: BTreeMap<String, ParsedLv> = BTreeMap::new();
    if let Some(sec) = vg.get("logical_volumes") {
        for (lv_name, lv) in sec.sections() {
            lv_order.push(lv_name.to_string());
            parsed.insert(lv_name.to_string(), parse_lv_section(lv_name, lv));
        }
    }

    // Pass 2: identify internal helper sub-LVs and classic LVM2 hidden snapshot link LVs.
    let mut internal: BTreeSet<String> = BTreeSet::new();
    // Classic LVM2 creates a hidden `snapshot0` LV with `cow_store = "snap_name"` where
    // `snap_name` is VISIBLE and holds the raw COW bytes. Map `cow_name -> snapshot_link_name`.
    let mut snapshot_aliases: BTreeMap<String, String> = BTreeMap::new();

    for lv in parsed.values() {
        let is_pool_only = !lv.segments.is_empty()
            && lv
                .segments
                .iter()
                .all(|s| matches!(s.kind.as_str(), "thin-pool" | "cache-pool"));
        if is_pool_only {
            internal.insert(lv.name.clone());
        }
        if lv.visible == Some(false) && has_internal_suffix(&lv.name) {
            internal.insert(lv.name.clone());
        }
        for seg in &lv.segments {
            match seg.kind.as_str() {
                "thin-pool" | "cache-pool" => {
                    if let Some(m) = &seg.metadata_lv {
                        internal.insert(m.clone());
                    }
                    if let Some(p) = &seg.pool_lv {
                        internal.insert(p.clone());
                    }
                }
                "cache" => {
                    if let Some(o) = &seg.origin_lv {
                        internal.insert(o.clone());
                    }
                    if let Some(p) = &seg.pool_lv {
                        internal.insert(p.clone());
                    }
                }
                "mirror" => {
                    for r in &seg.sub_lvs {
                        internal.insert(r.pv.clone());
                    }
                    if let Some(log) = &seg.mirror_log_lv {
                        internal.insert(log.clone());
                    }
                }
                "snapshot" => {
                    if let Some(cow_name) = &seg.cow_store_lv {
                        let cow_exists = parsed.contains_key(cow_name) && cow_name != &lv.name;
                        let cow_is_visible = parsed
                            .get(cow_name)
                            .is_some_and(|c| c.visible == Some(true));
                        let is_lvm_snapshot_link =
                            lv.name.strip_prefix("snapshot").is_some_and(|rest| {
                                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                            });
                        if (is_lvm_snapshot_link && cow_exists)
                            || (lv.visible != Some(true) && cow_is_visible)
                        {
                            // Classic LVM2 layout: internal `snapshot<N>` link LV points
                            // `cow_store` at the user-named snapshot LV (real LVM2 puts
                            // `VISIBLE` on `snapshot0` and omits `VISIBLE` on `cow_store`).
                            // Expose under `cow_name` and hide `snapshot<N>`.
                            internal.insert(lv.name.clone());
                            snapshot_aliases.insert(cow_name.clone(), lv.name.clone());
                        } else {
                            // Direct snapshot LV layout: expose `lv.name`, hide `cow_store`.
                            internal.insert(cow_name.clone());
                        }
                    }
                }
                "raid6_ls_6" | "raid6_rs_6" | "raid6_la_6" | "raid6_ra_6" => {
                    for r in &seg.sub_lvs {
                        internal.insert(r.pv.clone());
                    }
                }
                k if parse_lvm_raid_kind(k).is_some() => {
                    for r in &seg.sub_lvs {
                        internal.insert(r.pv.clone());
                    }
                }
                _ => {}
            }
        }
    }

    // Pass 3: resolve every top-level user LV recursively (memoized).
    let mut cache: BTreeMap<String, std::result::Result<ResolvedLv, String>> = BTreeMap::new();
    let mut lvs = Vec::new();
    for lv_name in &lv_order {
        if internal.contains(lv_name) {
            continue;
        }
        let Some(lv_meta) = parsed.get(lv_name) else {
            continue;
        };
        // If this visible LV is the COW store of a hidden `snapshot0` link LV, resolve
        // the snapshot link LV instead so the user gets the overlaid snapshot volume.
        let target_name = snapshot_aliases
            .get(lv_name)
            .map(String::as_str)
            .unwrap_or(lv_name.as_str());
        let mut visiting = BTreeSet::new();
        let res = resolve_lv(
            target_name,
            &parsed,
            &mut cache,
            &mut visiting,
            0,
            extent_size,
            &pvs,
            devs,
            &mut warnings,
        );
        let segs_for_report = parsed
            .get(target_name)
            .map(|p| p.segments.clone())
            .unwrap_or_else(|| lv_meta.segments.clone());
        let declared_size = segs_for_report
            .iter()
            .map(|s| s.extent_count)
            .sum::<u64>()
            .saturating_mul(extent_size);
        let (size, device) = match res {
            Ok(resolved) => {
                let actual_len = resolved.dev.len();
                let sz = if segs_for_report.iter().any(|s| s.kind == "snapshot") {
                    actual_len
                } else {
                    declared_size.max(actual_len)
                };
                (sz, Ok(resolved.dev))
            }
            Err(e) => {
                warnings.push(format!("LV {lv_name}: {e}"));
                (declared_size, Err(e))
            }
        };
        lvs.push(LogicalVolume {
            name: lv_meta.name.clone(),
            uuid: lv_meta.uuid.clone(),
            size,
            segments: segs_for_report,
            device,
        });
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

#[allow(clippy::too_many_arguments)]
fn resolve_lv(
    lv_name: &str,
    parsed: &BTreeMap<String, ParsedLv>,
    cache: &mut BTreeMap<String, std::result::Result<ResolvedLv, String>>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
    extent: u64,
    pvs: &[VgPv],
    devs: &BTreeMap<String, Arc<dyn BlockDevice>>,
    warnings: &mut Vec<String>,
) -> std::result::Result<ResolvedLv, String> {
    if let Some(cached) = cache.get(lv_name) {
        return cached.clone();
    }
    if depth >= MAX_LV_DEPTH {
        return Err(format!("LV {lv_name} nesting exceeds maximum depth"));
    }
    if !visiting.insert(lv_name.to_string()) {
        return Err(format!("cyclic LV dependency involving {lv_name}"));
    }
    let res = match parsed.get(lv_name) {
        Some(lv) => map_lv(
            lv, parsed, cache, visiting, depth, extent, pvs, devs, warnings,
        ),
        None => Err(format!("referenced LV {lv_name:?} not found in VG")),
    };
    visiting.remove(lv_name);
    cache.insert(lv_name.to_string(), res.clone());
    res
}

/// Builds the extent map of one LV, recursively resolving any sub-LVs.
#[allow(clippy::too_many_arguments)]
fn map_lv(
    lv: &ParsedLv,
    parsed: &BTreeMap<String, ParsedLv>,
    cache: &mut BTreeMap<String, std::result::Result<ResolvedLv, String>>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
    extent: u64,
    pvs: &[VgPv],
    devs: &BTreeMap<String, Arc<dyn BlockDevice>>,
    warnings: &mut Vec<String>,
) -> std::result::Result<ResolvedLv, String> {
    if extent == 0 {
        return Err("extent size is zero".into());
    }
    let mut out = Vec::new();
    let mut any_present = false;
    let mut any_extent = false;
    let mut declared_end = 0u64;

    for seg in &lv.segments {
        let logical = seg.start_extent.saturating_mul(extent);
        let len = seg.extent_count.saturating_mul(extent);
        declared_end = declared_end.max(logical.saturating_add(len));

        match seg.kind.as_str() {
            "zero" => {
                any_present = true;
                continue; // gaps read as zeros
            }
            "striped" | "linear" => {
                let resolve_pv = |s: &StripeRef| -> std::result::Result<
                    (Option<Arc<dyn BlockDevice>>, u64),
                    String,
                > {
                    let pv = pvs.iter().find(|p| p.key == s.pv);
                    let dev = pv.and_then(|p| devs.get(&norm_uuid(&p.uuid))).cloned();
                    let pe_start = pv.map_or(0, |p| p.pe_start);
                    let ext_off = s
                        .start_extent
                        .checked_mul(extent)
                        .ok_or_else(|| format!("LV {}: stripe start extent overflows", lv.name))?;
                    let base = pe_start
                        .checked_add(ext_off)
                        .ok_or_else(|| format!("LV {}: physical offset overflows", lv.name))?;
                    Ok((dev, base))
                };
                match seg.stripes.as_slice() {
                    [] => return Err("segment without stripes".into()),
                    [one] => {
                        let (dev, base) = resolve_pv(one)?;
                        any_extent = true;
                        if dev.is_some() {
                            any_present = true;
                        }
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
                        let per = len / n;
                        let mut members: Vec<Option<RaidMember>> = Vec::with_capacity(many.len());
                        for sref in many {
                            let (dev, base) = resolve_pv(sref)?;
                            members.push(dev.map(|d| RaidMember {
                                dev: d,
                                data_offset: base,
                                data_size: Some(per),
                            }));
                        }
                        let geom =
                            RaidGeometry::new(RaidLevel::Raid0, n as u32, ss).with_member_size(per);
                        let dev: Option<Arc<dyn BlockDevice>> =
                            match RaidArrayDevice::new(geom, members) {
                                Ok(d) => {
                                    any_present = true;
                                    Some(Arc::new(d))
                                }
                                Err(RaidError::TooManyMissing { .. }) => None,
                                Err(e) => return Err(e.to_string()),
                            };
                        any_extent = true;
                        out.push(Extent {
                            logical,
                            len: geom.array_size(per).min(len),
                            dev,
                            physical: 0,
                        });
                    }
                }
            }
            "thin" => {
                let pool_name = seg
                    .thin_pool
                    .as_deref()
                    .ok_or_else(|| "thin segment missing thin_pool".to_string())?;
                let device_id = seg
                    .device_id
                    .ok_or_else(|| "thin segment missing device_id".to_string())?;
                let pool_lv = parsed
                    .get(pool_name)
                    .ok_or_else(|| format!("thin-pool LV {pool_name:?} not found"))?;
                let pool_seg = pool_lv
                    .segments
                    .iter()
                    .find(|s| s.kind == "thin-pool")
                    .ok_or_else(|| format!("LV {pool_name:?} has no thin-pool segment"))?;
                let tmeta_name = pool_seg
                    .metadata_lv
                    .as_deref()
                    .ok_or_else(|| format!("thin-pool {pool_name:?} missing metadata LV"))?;
                let tdata_name = pool_seg
                    .pool_lv
                    .as_deref()
                    .ok_or_else(|| format!("thin-pool {pool_name:?} missing pool data LV"))?;

                let tmeta = resolve_lv(
                    tmeta_name,
                    parsed,
                    cache,
                    visiting,
                    depth + 1,
                    extent,
                    pvs,
                    devs,
                    warnings,
                )?;
                if tmeta.all_missing {
                    return Err(format!("thin-pool metadata LV {tmeta_name:?} is missing"));
                }
                let tdata = resolve_lv(
                    tdata_name,
                    parsed,
                    cache,
                    visiting,
                    depth + 1,
                    extent,
                    pvs,
                    devs,
                    warnings,
                )?;
                if tdata.all_missing {
                    return Err(format!("thin-pool data LV {tdata_name:?} is missing"));
                }
                // External origin is optional: thin snapshots may carry both `origin` (another
                // thin LV whose mappings are already copied/shared in the dm-thin B-tree) and
                // `external_origin` (a read-only thick LV backing unmapped blocks).
                let ext_orig_name = seg.external_origin_lv.as_deref().or_else(|| {
                    seg.origin_lv.as_deref().filter(|o| {
                        parsed
                            .get(*o)
                            .is_some_and(|olv| !olv.segments.iter().any(|os| os.kind == "thin"))
                    })
                });
                let external_origin = if let Some(orig_name) = ext_orig_name {
                    match resolve_lv(
                        orig_name,
                        parsed,
                        cache,
                        visiting,
                        depth + 1,
                        extent,
                        pvs,
                        devs,
                        warnings,
                    ) {
                        Ok(orig) if !orig.all_missing => Some(orig.dev as Arc<dyn BlockDevice>),
                        _ => None,
                    }
                } else {
                    None
                };

                let thin_dev =
                    ThinVolumeDevice::open(tmeta.dev, tdata.dev, device_id, len, external_origin)
                        .map_err(|e| e.to_string())?;
                any_extent = true;
                any_present = true;
                out.push(Extent {
                    logical,
                    len,
                    dev: Some(Arc::new(thin_dev)),
                    physical: 0,
                });
            }
            "mirror" => {
                if seg.sub_lvs.is_empty() {
                    return Err("mirror segment has no mirror images".into());
                }
                let mut members: Vec<Option<RaidMember>> = Vec::with_capacity(seg.sub_lvs.len());
                for mref in &seg.sub_lvs {
                    let mem = match resolve_lv(
                        &mref.pv,
                        parsed,
                        cache,
                        visiting,
                        depth + 1,
                        extent,
                        pvs,
                        devs,
                        warnings,
                    ) {
                        Ok(r) if !r.all_missing => {
                            let off = mref.start_extent.saturating_mul(extent);
                            let avail = r.dev.len().saturating_sub(off);
                            Some(RaidMember {
                                dev: r.dev,
                                data_offset: off,
                                data_size: Some(len.min(avail)),
                            })
                        }
                        _ => None,
                    };
                    members.push(mem);
                }
                let geom = RaidGeometry::new(RaidLevel::Raid1, members.len() as u32, 0)
                    .with_member_size(len);
                let raid = RaidArrayDevice::new(geom, members).map_err(|e| e.to_string())?;
                let seg_len = raid.len().min(len);
                any_extent = true;
                any_present = true;
                out.push(Extent {
                    logical,
                    len: seg_len,
                    dev: Some(Arc::new(raid)),
                    physical: 0,
                });
            }
            "snapshot" => {
                let origin_name = seg
                    .origin_lv
                    .as_deref()
                    .ok_or_else(|| "snapshot segment missing origin".to_string())?;
                let cow_name = seg
                    .cow_store_lv
                    .as_deref()
                    .ok_or_else(|| "snapshot segment missing cow_store".to_string())?;
                let origin = resolve_lv(
                    origin_name,
                    parsed,
                    cache,
                    visiting,
                    depth + 1,
                    extent,
                    pvs,
                    devs,
                    warnings,
                )?;
                if origin.all_missing {
                    return Err(format!("snapshot origin LV {origin_name:?} is missing"));
                }
                let cow = resolve_lv(
                    cow_name,
                    parsed,
                    cache,
                    visiting,
                    depth + 1,
                    extent,
                    pvs,
                    devs,
                    warnings,
                )?;
                if cow.all_missing {
                    return Err(format!("snapshot COW store LV {cow_name:?} is missing"));
                }
                let snap =
                    LvmSnapshotDevice::open(origin.dev, cow.dev).map_err(|e| e.to_string())?;
                let snap_len = snap.len();
                declared_end = declared_end.max(logical.saturating_add(snap_len));
                any_extent = true;
                any_present = true;
                out.push(Extent {
                    logical,
                    len: snap_len,
                    dev: Some(Arc::new(snap)),
                    physical: 0,
                });
            }
            "cache" => {
                let origin_name = seg
                    .origin_lv
                    .as_deref()
                    .ok_or_else(|| "cache segment missing origin".to_string())?;
                let cache_pool_name = seg.pool_lv.as_deref();
                let mode = seg.cache_mode.as_deref().or_else(|| {
                    cache_pool_name
                        .and_then(|cp| parsed.get(cp))
                        .and_then(|cp_lv| cp_lv.segments.iter().find(|s| s.kind == "cache-pool"))
                        .and_then(|cp_seg| cp_seg.cache_mode.as_deref())
                });
                if mode == Some("writeback") {
                    warnings.push(format!(
                        "LV {}: cache pool {:?} uses writeback mode; dirty blocks in the cache pool are not replayed and origin data may be stale",
                        lv.name,
                        cache_pool_name.unwrap_or("unknown")
                    ));
                }
                let origin = resolve_lv(
                    origin_name,
                    parsed,
                    cache,
                    visiting,
                    depth + 1,
                    extent,
                    pvs,
                    devs,
                    warnings,
                )?;
                if origin.all_missing {
                    return Err(format!("cache origin LV {origin_name:?} is missing"));
                }
                let orig_len = if len > 0 {
                    len.min(origin.dev.len())
                } else {
                    origin.dev.len()
                };
                any_extent = true;
                any_present = true;
                out.push(Extent {
                    logical,
                    len: orig_len,
                    dev: Some(origin.dev),
                    physical: 0,
                });
            }
            "raid6_ls_6" | "raid6_rs_6" | "raid6_la_6" | "raid6_ra_6" => {
                return Err(format!(
                    "segment type {} (fixed-last-Q RAID6 takeover layout) is not supported",
                    seg.kind
                ));
            }
            k if parse_lvm_raid_kind(k).is_some() => {
                let Some((level, parity, raid6_ddf)) = parse_lvm_raid_kind(k) else {
                    return Err(format!("unsupported RAID kind {k}"));
                };
                let images = raid_image_refs(seg);
                let n = images.len() as u64;
                if n == 0 {
                    return Err(format!("RAID segment {k} has no image sub-LVs"));
                }
                let copies = u64::from(seg.data_copies.unwrap_or(2).max(1));
                let expected_per = match level {
                    RaidLevel::Raid1 => len,
                    RaidLevel::Raid0 => len / n,
                    RaidLevel::Raid4 | RaidLevel::Raid5 => {
                        if n <= 1 {
                            return Err("RAID 4/5 requires at least 2 images".into());
                        }
                        len / (n - 1)
                    }
                    RaidLevel::Raid6 => {
                        if n <= 2 {
                            return Err("RAID 6 requires at least 3 images".into());
                        }
                        len / (n - 2)
                    }
                    RaidLevel::Raid10 => len.saturating_mul(copies) / n,
                    RaidLevel::Linear => len,
                };
                let mut members: Vec<Option<RaidMember>> = Vec::with_capacity(images.len());
                for iref in &images {
                    let mem = match resolve_lv(
                        &iref.pv,
                        parsed,
                        cache,
                        visiting,
                        depth + 1,
                        extent,
                        pvs,
                        devs,
                        warnings,
                    ) {
                        Ok(r) if !r.all_missing => {
                            let off = iref.start_extent.saturating_mul(extent);
                            let avail = r.dev.len().saturating_sub(off);
                            let sz = if expected_per > 0 {
                                expected_per.min(avail)
                            } else {
                                avail
                            };
                            Some(RaidMember {
                                dev: r.dev,
                                data_offset: off,
                                data_size: Some(sz),
                            })
                        }
                        _ => None,
                    };
                    members.push(mem);
                }
                let chunk = if level == RaidLevel::Raid1 {
                    0
                } else if seg.stripe_size > 0 {
                    seg.stripe_size
                } else {
                    return Err(format!("RAID segment {k} missing stripe_size"));
                };
                let mut geom = RaidGeometry::new(level, n as u32, chunk).with_parity(parity);
                if let Some(ddf) = raid6_ddf {
                    geom = geom.with_raid6_ddf(ddf);
                }
                if level == RaidLevel::Raid10 {
                    let c = seg.data_copies.unwrap_or(2).max(1);
                    let r10 = match seg.raid10_format.as_deref() {
                        Some("far") => Raid10Layout {
                            near: 1,
                            far: c,
                            offset: false,
                        },
                        Some("offset") => Raid10Layout {
                            near: 1,
                            far: c,
                            offset: true,
                        },
                        _ => Raid10Layout {
                            near: c,
                            far: 1,
                            offset: false,
                        },
                    };
                    geom = geom.with_raid10(r10);
                }
                if expected_per > 0 {
                    geom = geom.with_member_size(expected_per);
                }
                let raid = RaidArrayDevice::new(geom, members).map_err(|e| e.to_string())?;
                let seg_len = raid.len().min(len);
                any_extent = true;
                any_present = true;
                out.push(Extent {
                    logical,
                    len: seg_len,
                    dev: Some(Arc::new(raid)),
                    physical: 0,
                });
            }
            other => return Err(format!("segment type {other} is not supported")),
        }
    }

    let dev = LinearDevice::new(out)
        .map_err(|e| e.to_string())?
        .with_len(declared_end);
    Ok(ResolvedLv {
        dev: Arc::new(dev),
        all_missing: any_extent && !any_present,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    const KIB: usize = 1024;
    const MIB: usize = 1024 * 1024;

    fn dashed(u: &str) -> String {
        format!(
            "{}-{}-{}-{}-{}-{}-{}",
            &u[..6],
            &u[6..10],
            &u[10..14],
            &u[14..18],
            &u[18..22],
            &u[22..26],
            &u[26..]
        )
    }

    fn build_pv(uuid: &str, text: &str, pe_data: &[u8]) -> Arc<dyn BlockDevice> {
        let pe_start = MIB;
        let mut d = vec![0u8; pe_start + pe_data.len()];
        let l = 512;
        d[l..l + 8].copy_from_slice(LABEL_ID);
        d[l + 8..l + 16].copy_from_slice(&1u64.to_le_bytes());
        d[l + 20..l + 24].copy_from_slice(&32u32.to_le_bytes());
        d[l + 24..l + 32].copy_from_slice(LABEL_TYPE);
        let ph = l + 32;
        d[ph..ph + 32].copy_from_slice(uuid.as_bytes());
        let total = d.len() as u64;
        d[ph + 32..ph + 40].copy_from_slice(&total.to_le_bytes());
        d[ph + 40..ph + 48].copy_from_slice(&(pe_start as u64).to_le_bytes());
        let mda_start = 4096usize;
        let mda_size = pe_start - mda_start;
        d[ph + 72..ph + 80].copy_from_slice(&(mda_start as u64).to_le_bytes());
        d[ph + 80..ph + 88].copy_from_slice(&(mda_size as u64).to_le_bytes());
        let crc = lvm_crc(&d[l + 20..l + 512]);
        d[l + 16..l + 20].copy_from_slice(&crc.to_le_bytes());

        let m = mda_start;
        d[m + 4..m + 20].copy_from_slice(MDA_MAGIC);
        d[m + 20..m + 24].copy_from_slice(&1u32.to_le_bytes());
        d[m + 24..m + 32].copy_from_slice(&(mda_start as u64).to_le_bytes());
        d[m + 32..m + 40].copy_from_slice(&(mda_size as u64).to_le_bytes());
        let t = text.as_bytes();
        let off = 512usize;
        d[m + 40..m + 48].copy_from_slice(&(off as u64).to_le_bytes());
        d[m + 48..m + 56].copy_from_slice(&(t.len() as u64).to_le_bytes());
        d[m + 56..m + 60].copy_from_slice(&lvm_crc(t).to_le_bytes());
        d[m + off..m + off + t.len()].copy_from_slice(t);
        let crc = lvm_crc(&d[m + 4..m + 512]);
        d[m..m + 4].copy_from_slice(&crc.to_le_bytes());
        d[pe_start..].copy_from_slice(pe_data);
        Arc::new(MemoryBlockDevice::new(d))
    }

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect()
    }

    fn read_all(dev: &dyn BlockDevice) -> Vec<u8> {
        let mut out = vec![0u8; dev.len() as usize];
        dev.read_exact_at(0, &mut out).unwrap();
        out
    }

    /// Writes a 4096B `dm-btree` node at `blocknr` inside `tmeta`.
    fn write_btree_node(
        tmeta: &mut [u8],
        blocknr: u64,
        flags: u32,
        max_entries: u32,
        value_size: u32,
        entries: &[(u64, &[u8])],
    ) {
        let base = (blocknr as usize) * DM_THIN_METADATA_BLOCK_SIZE;
        let blk = &mut tmeta[base..base + DM_THIN_METADATA_BLOCK_SIZE];
        blk.fill(0);
        blk[0x04..0x08].copy_from_slice(&flags.to_le_bytes());
        blk[0x08..0x10].copy_from_slice(&blocknr.to_le_bytes());
        blk[0x10..0x14].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        blk[0x14..0x18].copy_from_slice(&max_entries.to_le_bytes());
        blk[0x18..0x1C].copy_from_slice(&value_size.to_le_bytes());
        let value_base = 0x20 + (max_entries as usize) * 8;
        for (i, (k, v)) in entries.iter().enumerate() {
            assert_eq!(v.len(), value_size as usize);
            blk[0x20 + i * 8..0x20 + (i + 1) * 8].copy_from_slice(&k.to_le_bytes());
            let vo = value_base + i * (value_size as usize);
            blk[vo..vo + v.len()].copy_from_slice(v);
        }
        let csum = dm_bm_checksum(&blk[4..DM_THIN_METADATA_BLOCK_SIZE], DM_BTREE_CSUM_XOR);
        blk[0..4].copy_from_slice(&csum.to_le_bytes());
    }

    /// Writes a 4096B `dm-thin` superblock at block 0 of `tmeta`.
    fn write_thin_superblock(
        tmeta: &mut [u8],
        data_mapping_root: u64,
        device_details_root: u64,
        data_block_size_sectors: u32,
        metadata_nr_blocks: u64,
    ) {
        let blk = &mut tmeta[0..DM_THIN_METADATA_BLOCK_SIZE];
        blk.fill(0);
        blk[0x004..0x008].copy_from_slice(&0u32.to_le_bytes()); // flags
        blk[0x008..0x010].copy_from_slice(&0u64.to_le_bytes()); // blocknr == 0
        blk[0x010..0x020].copy_from_slice(&[0xAB; 16]); // uuid
        blk[0x020..0x028].copy_from_slice(&DM_THIN_SUPERBLOCK_MAGIC.to_le_bytes());
        blk[0x028..0x02C].copy_from_slice(&2u32.to_le_bytes()); // version = 2
        blk[0x02C..0x030].copy_from_slice(&42u32.to_le_bytes()); // time
        blk[0x030..0x038].copy_from_slice(&7u64.to_le_bytes()); // trans_id
        blk[0x140..0x148].copy_from_slice(&data_mapping_root.to_le_bytes());
        blk[0x148..0x150].copy_from_slice(&device_details_root.to_le_bytes());
        blk[0x150..0x154].copy_from_slice(&data_block_size_sectors.to_le_bytes());
        blk[0x154..0x158].copy_from_slice(&8u32.to_le_bytes()); // metadata_block_size = 8 sectors (4096B)
        blk[0x158..0x160].copy_from_slice(&metadata_nr_blocks.to_le_bytes());
        let csum = dm_bm_checksum(
            &blk[4..DM_THIN_METADATA_BLOCK_SIZE],
            DM_THIN_SUPERBLOCK_CSUM_XOR,
        );
        blk[0..4].copy_from_slice(&csum.to_le_bytes());
    }

    #[test]
    fn dm_thin_two_level_btree_sparse_and_snapshot() {
        let ext = 64 * KIB; // 128 sectors
        let chunk = 64 * KIB; // data_block_size = 128 sectors
        let pv_uuid = "THIN0011112222333344445555666677";

        // Build tmeta (1 extent = 64 KiB = 16 metadata blocks of 4 KiB).
        let mut tmeta = vec![0u8; ext];
        // Level 0 root (block 1): leaf mapping dev_id 1 -> block 2 (internal), dev_id 2 -> block 5 (snapshot).
        let dev1_root = 2u64.to_le_bytes();
        let dev2_root = 5u64.to_le_bytes();
        write_btree_node(
            &mut tmeta,
            1,
            DM_BTREE_LEAF_NODE,
            126, // intentionally >> nr_entries to test max_entries offset!
            8,
            &[(1, &dev1_root), (2, &dev2_root)],
        );

        // Level 1 for dev 1: internal node (block 2) -> two leaf nodes (block 3 for keys 0.., block 4 for keys 4..).
        let leaf_a = 3u64.to_le_bytes();
        let leaf_b = 4u64.to_le_bytes();
        write_btree_node(
            &mut tmeta,
            2,
            DM_BTREE_INTERNAL_NODE,
            252,
            8,
            &[(0, &leaf_a), (4, &leaf_b)],
        );
        // Leaf A (block 3): thin_block 0 -> data_block 2 (time 5), thin_block 2 -> data_block 0 (time 6).
        // thin_block 1 and 3 are sparse (unmapped -> zeros).
        let map_0 = ((2u64 << 24) | 5).to_le_bytes();
        let map_2 = 6u64.to_le_bytes(); // data_block 0, time 6
        write_btree_node(
            &mut tmeta,
            3,
            DM_BTREE_LEAF_NODE,
            252,
            8,
            &[(0, &map_0), (2, &map_2)],
        );
        // Leaf B (block 4): thin_block 4 -> data_block 3 (time 7).
        let map_4 = ((3u64 << 24) | 7).to_le_bytes();
        write_btree_node(&mut tmeta, 4, DM_BTREE_LEAF_NODE, 252, 8, &[(4, &map_4)]);

        // Level 1 for dev 2 (thin snapshot): shares Leaf A (block 3), overrides thin_block 4 in block 6!
        let leaf_b_snap = 6u64.to_le_bytes();
        write_btree_node(
            &mut tmeta,
            5,
            DM_BTREE_INTERNAL_NODE,
            252,
            8,
            &[(0, &leaf_a), (4, &leaf_b_snap)],
        );
        let map_4_snap = ((1u64 << 24) | 9).to_le_bytes();
        write_btree_node(
            &mut tmeta,
            6,
            DM_BTREE_LEAF_NODE,
            252,
            8,
            &[(4, &map_4_snap)],
        );

        // Device details B-tree (block 7, value_size = 24).
        let mut det1 = [0u8; 24];
        det1[0..8].copy_from_slice(&3u64.to_le_bytes()); // mapped_blocks
        det1[8..16].copy_from_slice(&1u64.to_le_bytes()); // trans_id
        det1[16..20].copy_from_slice(&5u32.to_le_bytes()); // creation_time
        det1[20..24].copy_from_slice(&8u32.to_le_bytes()); // snapshotted_time
        write_btree_node(&mut tmeta, 7, DM_BTREE_LEAF_NODE, 126, 24, &[(1, &det1)]);

        write_thin_superblock(&mut tmeta, 1, 7, 128, 16);

        // Build tdata (4 chunks of 64 KiB).
        let b0 = pattern(chunk, 100);
        let b1 = pattern(chunk, 101);
        let b2 = pattern(chunk, 102);
        let b3 = pattern(chunk, 103);
        let mut tdata = Vec::with_capacity(4 * chunk);
        tdata.extend_from_slice(&b0);
        tdata.extend_from_slice(&b1);
        tdata.extend_from_slice(&b2);
        tdata.extend_from_slice(&b3);

        // Put tmeta at PE 0, tdata at PE 1..5.
        let mut pe_data = vec![0u8; 8 * ext];
        pe_data[0..ext].copy_from_slice(&tmeta);
        pe_data[ext..5 * ext].copy_from_slice(&tdata);

        let vg_text = format!(
            r#"vgthin {{
id = "THINVG-1111-2222-3333-4444-5555-666666"
seqno = 1
extent_size = 128
physical_volumes {{
pv0 {{
id = "{pv}"
pe_start = 2048
pe_count = 8
}}
}}
logical_volumes {{
pool0_tmeta {{
id = "TMETA0-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "striped"
stripe_count = 1
stripes = ["pv0", 0]
}}
}}
pool0_tdata {{
id = "TDATA0-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 4
type = "striped"
stripe_count = 1
stripes = ["pv0", 1]
}}
}}
pool0 {{
id = "TPOOL0-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 4
type = "thin-pool"
metadata = "pool0_tmeta"
pool = "pool0_tdata"
chunk_size = 128
}}
}}
app_data {{
id = "THIN01-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 5
type = "thin"
thin_pool = "pool0"
device_id = 1
}}
}}
app_snap {{
id = "THIN02-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 5
type = "thin"
thin_pool = "pool0"
device_id = 2
origin = "app_data"
}}
}}
}}
}}"#,
            pv = dashed(pv_uuid)
        );

        let dev = build_pv(pv_uuid, &vg_text, &pe_data);
        let vgs = assemble_lvm(&[dev]);
        assert_eq!(vgs.len(), 1);
        let vg = &vgs[0];
        assert!(vg.warnings.is_empty(), "warnings: {:?}", vg.warnings);
        // Only the two user thin LVs should be exposed (pool0, _tmeta, _tdata are internal).
        let lv_names: Vec<&str> = vg.lvs.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(lv_names, vec!["app_data", "app_snap"]);

        let zeros = vec![0u8; chunk];
        let mut expected_data = Vec::new();
        expected_data.extend_from_slice(&b2); // block 0 -> data_block 2
        expected_data.extend_from_slice(&zeros); // block 1 -> sparse
        expected_data.extend_from_slice(&b0); // block 2 -> data_block 0
        expected_data.extend_from_slice(&zeros); // block 3 -> sparse
        expected_data.extend_from_slice(&b3); // block 4 -> data_block 3

        let mut expected_snap = Vec::new();
        expected_snap.extend_from_slice(&b2); // shared Leaf A
        expected_snap.extend_from_slice(&zeros);
        expected_snap.extend_from_slice(&b0);
        expected_snap.extend_from_slice(&zeros);
        expected_snap.extend_from_slice(&b1); // overridden block 4 -> data_block 1

        let app_dev = vg.lvs[0].device.as_ref().unwrap();
        assert_eq!(read_all(&**app_dev), expected_data);
        let snap_dev = vg.lvs[1].device.as_ref().unwrap();
        assert_eq!(read_all(&**snap_dev), expected_snap);

        // Also test unaligned cross-block reads directly on ThinVolumeDevice.
        let mut cross = vec![0u8; chunk + 1000];
        app_dev
            .read_exact_at(chunk as u64 - 500, &mut cross)
            .unwrap();
        assert_eq!(&cross, &expected_data[chunk - 500..2 * chunk + 500]);

        // Verify device details and bad-checksum rejection directly.
        let raw_tmeta: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(tmeta.clone()));
        let raw_tdata: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(tdata));
        let tv = ThinVolumeDevice::open(raw_tmeta, raw_tdata.clone(), 1, (5 * chunk) as u64, None)
            .unwrap();
        assert_eq!(tv.details().unwrap().mapped_blocks, 3);
        assert_eq!(tv.details().unwrap().snapshotted_time, 8);

        let mut corrupt_tmeta = tmeta;
        corrupt_tmeta[0x20] ^= 0xFF;
        assert!(ThinVolumeDevice::open(
            Arc::new(MemoryBlockDevice::new(corrupt_tmeta)),
            raw_tdata,
            1,
            (5 * chunk) as u64,
            None
        )
        .is_err());
    }

    #[test]
    fn dm_snap_cow_overlay_multi_area() {
        let ext = 64 * KIB;
        let chunk = 4 * KIB; // 8 sectors -> exceptions_per_area = 4096 / 16 = 256
        let pv_uuid = "SNAP0011112222333344445555666677";

        // Origin LV: 4 extents = 256 KiB = 64 chunks of 4 KiB.
        let origin_data = pattern(4 * ext, 200);
        // COW store LV: 2 extents = 128 KiB = 32 chunks of 4 KiB.
        let mut cow_data = vec![0u8; 2 * ext];
        // Chunk 0: disk_header.
        cow_data[0..4].copy_from_slice(&DM_SNAP_MAGIC.to_le_bytes());
        cow_data[4..8].copy_from_slice(&1u32.to_le_bytes()); // valid = 1
        cow_data[8..12].copy_from_slice(&DM_SNAP_DISK_VERSION.to_le_bytes());
        cow_data[12..16].copy_from_slice(&8u32.to_le_bytes()); // chunk_size = 8 sectors = 4 KiB

        // Area 0 exception table at chunk 1: map old_chunk 0 -> cow 2, old_chunk 5 -> cow 3, old_chunk 63 -> cow 4.
        let repl0 = pattern(chunk, 300);
        let repl5 = pattern(chunk, 305);
        let repl63 = pattern(chunk, 363);
        let area0 = chunk;
        let entries: [(u64, u64); 3] = [(0, 2), (5, 3), (63, 4)];
        for (i, (old_c, new_c)) in entries.iter().enumerate() {
            let o = area0 + i * 16;
            cow_data[o..o + 8].copy_from_slice(&old_c.to_le_bytes());
            cow_data[o + 8..o + 16].copy_from_slice(&new_c.to_le_bytes());
        }
        // Sentinel entry 3 is already zeroed (new_chunk == 0).
        cow_data[2 * chunk..3 * chunk].copy_from_slice(&repl0);
        cow_data[3 * chunk..4 * chunk].copy_from_slice(&repl5);
        cow_data[4 * chunk..5 * chunk].copy_from_slice(&repl63);

        let mut pe_data = vec![0u8; 6 * ext];
        pe_data[0..4 * ext].copy_from_slice(&origin_data);
        pe_data[4 * ext..6 * ext].copy_from_slice(&cow_data);

        let vg_text = format!(
            r#"vgsnap {{
id = "SNAPVG-1111-2222-3333-4444-5555-666666"
seqno = 2
extent_size = 128
physical_volumes {{
pv0 {{
id = "{pv}"
pe_start = 2048
pe_count = 6
}}
}}
logical_volumes {{
orig {{
id = "ORIG00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 4
type = "striped"
stripe_count = 1
stripes = ["pv0", 0]
}}
}}
snap1_cow {{
id = "SCOW00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "striped"
stripe_count = 1
stripes = ["pv0", 4]
}}
}}
snap1 {{
id = "SNAP01-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "snapshot"
chunk_size = 8
origin = "orig"
cow_store = "snap1_cow"
}}
}}
}}
}}"#,
            pv = dashed(pv_uuid)
        );

        let dev = build_pv(pv_uuid, &vg_text, &pe_data);
        let vgs = assemble_lvm(&[dev]);
        assert_eq!(vgs.len(), 1);
        let vg = &vgs[0];
        assert!(vg.warnings.is_empty(), "warnings: {:?}", vg.warnings);
        let lv_names: Vec<&str> = vg.lvs.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(lv_names, vec!["orig", "snap1"]);

        let mut expected_snap = origin_data.clone();
        expected_snap[0..chunk].copy_from_slice(&repl0);
        expected_snap[5 * chunk..6 * chunk].copy_from_slice(&repl5);
        expected_snap[63 * chunk..64 * chunk].copy_from_slice(&repl63);

        assert_eq!(read_all(&**vg.lvs[0].device.as_ref().unwrap()), origin_data);
        assert_eq!(vg.lvs[1].size, origin_data.len() as u64);
        assert_eq!(
            read_all(&**vg.lvs[1].device.as_ref().unwrap()),
            expected_snap
        );
    }

    #[test]
    fn lvm_raid5_full_and_degraded() {
        let ext = 64 * KIB;
        let stripe_size = 16 * KIB; // 32 sectors
        let pv0 = "RAID0011112222333344445555666677";
        let pv1 = "RAID0111112222333344445555666677";
        let pv2 = "RAID0211112222333344445555666677";

        // 3-disk RAID5 (left-symmetric): each rimage has 3 extents (192 KiB), logical LV has 6 extents (384 KiB).
        let per_disk = 3 * ext;
        let logical = pattern(6 * ext, 400);
        let stripes = per_disk / stripe_size;
        let mut rimages = vec![vec![0u8; per_disk]; 3];
        for s in 0..stripes {
            let p = 2 - (s % 3);
            let d0 = (p + 1) % 3;
            let d1 = (p + 2) % 3;
            let row = s * stripe_size..(s + 1) * stripe_size;
            let s0 = &logical[(s * 2) * stripe_size..(s * 2 + 1) * stripe_size];
            let s1 = &logical[(s * 2 + 1) * stripe_size..(s * 2 + 2) * stripe_size];
            rimages[d0][row.clone()].copy_from_slice(s0);
            rimages[d1][row.clone()].copy_from_slice(s1);
            for i in 0..stripe_size {
                rimages[p][s * stripe_size + i] = s0[i] ^ s1[i];
            }
        }

        // Each PV has 1 extent of rmeta at PE 0, and 3 extents of rimage at PE 1..4.
        let mut pe_datas = Vec::new();
        for img in &rimages {
            let mut pe = vec![0u8; 4 * ext];
            pe[ext..4 * ext].copy_from_slice(img);
            pe_datas.push(pe);
        }

        let vg_text = format!(
            r#"vgraid {{
id = "RAIDVG-1111-2222-3333-4444-5555-666666"
seqno = 3
extent_size = 128
physical_volumes {{
pv0 {{ id = "{p0}" pe_start = 2048 pe_count = 4 }}
pv1 {{ id = "{p1}" pe_start = 2048 pe_count = 4 }}
pv2 {{ id = "{p2}" pe_start = 2048 pe_count = 4 }}
}}
logical_volumes {{
r5_rmeta_0 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0", 0] }} }}
r5_rmeta_1 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv1", 0] }} }}
r5_rmeta_2 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv2", 0] }} }}
r5_rimage_0 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 3 type = "striped" stripes = ["pv0", 1] }} }}
r5_rimage_1 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 3 type = "striped" stripes = ["pv1", 1] }} }}
r5_rimage_2 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 3 type = "striped" stripes = ["pv2", 1] }} }}
r5 {{
id = "RAID05-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 6
type = "raid5_ls"
device_count = 3
region_size = 4096
stripe_size = 32
raids = [
"r5_rmeta_0", 0, "r5_rimage_0", 0,
"r5_rmeta_1", 0, "r5_rimage_1", 0,
"r5_rmeta_2", 0, "r5_rimage_2", 0
]
}}
}}
}}
}}"#,
            p0 = dashed(pv0),
            p1 = dashed(pv1),
            p2 = dashed(pv2),
        );

        let d0 = build_pv(pv0, &vg_text, &pe_datas[0]);
        let d1 = build_pv(pv1, &vg_text, &pe_datas[1]);
        let d2 = build_pv(pv2, &vg_text, &pe_datas[2]);

        // Full 3-disk RAID5.
        let vgs = assemble_lvm(&[d0.clone(), d1.clone(), d2.clone()]);
        assert_eq!(vgs.len(), 1);
        assert_eq!(vgs[0].lvs.len(), 1);
        assert_eq!(vgs[0].lvs[0].name, "r5");
        assert!(vgs[0].warnings.is_empty(), "{:?}", vgs[0].warnings);
        assert_eq!(read_all(&**vgs[0].lvs[0].device.as_ref().unwrap()), logical);

        // Degraded RAID5 (drop pv1): must reconstruct byte-for-byte via XOR parity!
        let deg_vgs = assemble_lvm(&[d0, d2]);
        assert_eq!(deg_vgs.len(), 1);
        assert_eq!(deg_vgs[0].lvs.len(), 1);
        assert!(deg_vgs[0].warnings.iter().any(|w| w.contains("missing")));
        assert_eq!(
            read_all(&**deg_vgs[0].lvs[0].device.as_ref().unwrap()),
            logical
        );
    }

    #[test]
    fn lvm_mirror_and_cache_writeback_warning() {
        let ext = 64 * KIB;
        let pv0 = "MIRR0011112222333344445555666677";
        let pv1 = "MIRR0111112222333344445555666677";
        let mirror_data = pattern(2 * ext, 500);
        let cache_origin_data = pattern(2 * ext, 501);

        let mut pe0 = vec![0u8; 5 * ext];
        pe0[0..2 * ext].copy_from_slice(&mirror_data);
        pe0[2 * ext..4 * ext].copy_from_slice(&cache_origin_data);
        let mut pe1 = vec![0u8; 3 * ext];
        pe1[0..2 * ext].copy_from_slice(&mirror_data);

        let vg_text = format!(
            r#"vgmc {{
id = "VGMC00-1111-2222-3333-4444-5555-666666"
seqno = 4
extent_size = 128
physical_volumes {{
pv0 {{ id = "{p0}" pe_start = 2048 pe_count = 5 }}
pv1 {{ id = "{p1}" pe_start = 2048 pe_count = 3 }}
}}
logical_volumes {{
mir_mimage_0 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 2 type = "striped" stripes = ["pv0", 0] }} }}
mir_mimage_1 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 2 type = "striped" stripes = ["pv1", 0] }} }}
mir_mlog {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv1", 2] }} }}
mir {{
id = "MIRR00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "mirror"
mirror_count = 2
mirror_log = "mir_mlog"
region_size = 1024
mirrors = ["mir_mimage_0", 0, "mir_mimage_1", 0]
}}
}}
fast_corig {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 2 type = "striped" stripes = ["pv0", 2] }} }}
cpool_cdata {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0", 4] }} }}
cpool_cmeta {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv1", 2] }} }}
cpool {{
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "cache-pool"
data = "cpool_cdata"
metadata = "cpool_cmeta"
cache_mode = "writeback"
}}
}}
fast {{
id = "CACH00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "cache"
cache_pool = "cpool"
origin = "fast_corig"
}}
}}
}}
}}"#,
            p0 = dashed(pv0),
            p1 = dashed(pv1),
        );

        let d0 = build_pv(pv0, &vg_text, &pe0);
        let d1 = build_pv(pv1, &vg_text, &pe1);

        let vgs = assemble_lvm(&[d0.clone(), d1]);
        assert_eq!(vgs.len(), 1);
        let vg = &vgs[0];
        let names: Vec<&str> = vg.lvs.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["mir", "fast"]);
        assert!(
            vg.warnings.iter().any(|w| w.contains("writeback")),
            "expected writeback warning, got {:?}",
            vg.warnings
        );
        assert_eq!(read_all(&**vg.lvs[0].device.as_ref().unwrap()), mirror_data);
        assert_eq!(
            read_all(&**vg.lvs[1].device.as_ref().unwrap()),
            cache_origin_data
        );

        // Degraded mirror (pv1 missing): mir still readable from pv0!
        let deg = assemble_lvm(&[d0]);
        let mir_lv = deg[0].lvs.iter().find(|l| l.name == "mir").unwrap();
        assert_eq!(read_all(&**mir_lv.device.as_ref().unwrap()), mirror_data);
    }

    #[test]
    fn dm_thin_rejects_cyclic_btree_and_dm_snap_spans_second_area() {
        // 1. Cyclic dm-thin B-tree: block 1 internal points back to block 1.
        let mut tmeta = vec![0u8; 4 * DM_THIN_METADATA_BLOCK_SIZE];
        let self_ptr = 1u64.to_le_bytes();
        write_btree_node(
            &mut tmeta,
            1,
            DM_BTREE_INTERNAL_NODE,
            252,
            8,
            &[(0, &self_ptr)],
        );
        write_thin_superblock(&mut tmeta, 1, 0, 128, 4);
        let res = ThinVolumeDevice::open(
            Arc::new(MemoryBlockDevice::new(tmeta)),
            Arc::new(MemoryBlockDevice::new(vec![0u8; 64 * KIB])),
            0,
            64 * KIB as u64,
            None,
        );
        assert!(res.is_err(), "cyclic dm-btree must fail cleanly");

        // 2. dm-snap with chunk_size = 1 sector (512B) -> exceptions_per_area = 512 / 16 = 32.
        // Area 0 is at chunk 1 (data chunks 2..=33), Area 1 is at chunk 34 (data chunk 35).
        let chunk = 512usize;
        let origin_data = pattern(40 * chunk, 600);
        let mut cow = vec![0u8; 40 * chunk];
        cow[0..4].copy_from_slice(&DM_SNAP_MAGIC.to_le_bytes());
        cow[4..8].copy_from_slice(&1u32.to_le_bytes());
        cow[8..12].copy_from_slice(&DM_SNAP_DISK_VERSION.to_le_bytes());
        cow[12..16].copy_from_slice(&1u32.to_le_bytes()); // 1 sector = 512B chunks
        let mut expected = origin_data.clone();
        // Fill all 32 entries of Area 0 (chunks 0..32 -> cow chunks 2..34).
        for i in 0..32u64 {
            let o = chunk + (i as usize) * 16;
            let new_c = 2 + i;
            cow[o..o + 8].copy_from_slice(&i.to_le_bytes());
            cow[o + 8..o + 16].copy_from_slice(&new_c.to_le_bytes());
            let repl = pattern(chunk, 700 + i);
            cow[(new_c as usize) * chunk..(new_c as usize + 1) * chunk].copy_from_slice(&repl);
            expected[(i as usize) * chunk..(i as usize + 1) * chunk].copy_from_slice(&repl);
        }
        // Entry 0 of Area 1 (at chunk 34): old_chunk 39 -> cow chunk 35.
        let area1 = 34 * chunk;
        cow[area1..area1 + 8].copy_from_slice(&39u64.to_le_bytes());
        cow[area1 + 8..area1 + 16].copy_from_slice(&35u64.to_le_bytes());
        let repl39 = pattern(chunk, 799);
        cow[35 * chunk..36 * chunk].copy_from_slice(&repl39);
        expected[39 * chunk..40 * chunk].copy_from_slice(&repl39);

        let snap = LvmSnapshotDevice::open(
            Arc::new(MemoryBlockDevice::new(origin_data)),
            Arc::new(MemoryBlockDevice::new(cow.clone())),
        )
        .unwrap();
        assert_eq!(snap.exception_count(), 33);
        assert_eq!(read_all(&snap), expected);

        // Invalidated COW (valid == 0) must be rejected.
        cow[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(LvmSnapshotDevice::open(
            Arc::new(MemoryBlockDevice::new(vec![0u8; 40 * chunk])),
            Arc::new(MemoryBlockDevice::new(cow)),
        )
        .is_err());
    }

    #[test]
    fn raid6_takeover_layouts_return_unsupported_error() {
        for takeover in ["raid6_ls_6", "raid6_rs_6", "raid6_la_6", "raid6_ra_6"] {
            assert!(
                parse_lvm_raid_kind(takeover).is_none(),
                "{takeover} must not map to a rotating-Q RAID6 layout"
            );
            let pv_uuid = "R6TK0011112222333344445555666677";
            let vg_text = format!(
                r#"vg_takeover {{
id = "VGTK00-1111-2222-3333-4444-5555-666666"
seqno = 1
extent_size = 128
physical_volumes {{
pv0 {{
id = "{pv}"
pe_start = 2048
pe_count = 4
}}
}}
logical_volumes {{
bad_r6 {{
id = "LVTK00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "{takeover}"
stripe_size = 128
device_count = 4
raids = ["r_0", 0, "r_1", 0, "r_2", 0, "r_3", 0]
}}
}}
}}
}}"#,
                pv = dashed(pv_uuid),
            );
            let dev = build_pv(pv_uuid, &vg_text, &vec![0u8; 4 * 64 * KIB]);
            let vgs = assemble_lvm(&[dev]);
            assert_eq!(vgs.len(), 1);
            let lv = vgs[0]
                .lvs
                .iter()
                .find(|l| l.name == "bad_r6")
                .expect("bad_r6 LV present");
            let err = lv.device.as_ref().unwrap_err();
            assert!(
                err.contains("not supported") && err.contains(takeover),
                "unexpected error for {takeover}: {err}"
            );
        }
        // True fixed-P/Q `raid6_n_6` and DDF rotating-Q variants map to exact kernel layouts.
        assert_eq!(
            parse_lvm_raid_kind("raid6_n_6"),
            Some((RaidLevel::Raid6, ParityLayout::ParityLast, None))
        );
        assert_eq!(
            parse_lvm_raid_kind("raid6"),
            Some((
                RaidLevel::Raid6,
                ParityLayout::RightAsymmetric,
                Some(Raid6DdfLayout::RotatingZeroRestart)
            ))
        );
        assert_eq!(
            parse_lvm_raid_kind("raid6_zr"),
            Some((
                RaidLevel::Raid6,
                ParityLayout::RightAsymmetric,
                Some(Raid6DdfLayout::RotatingZeroRestart)
            ))
        );
        assert_eq!(
            parse_lvm_raid_kind("raid6_nr"),
            Some((
                RaidLevel::Raid6,
                ParityLayout::LeftAsymmetric,
                Some(Raid6DdfLayout::RotatingNRestart)
            ))
        );
        assert_eq!(
            parse_lvm_raid_kind("raid6_nc"),
            Some((
                RaidLevel::Raid6,
                ParityLayout::LeftSymmetric,
                Some(Raid6DdfLayout::RotatingNContinue)
            ))
        );
    }

    #[test]
    fn thin_snapshot_with_both_origin_and_external_origin_reads_thick_backing() {
        let chunk = 64 * KIB;
        // Extent 0: pool0_tmeta (64 KiB)
        // Extent 1: pool0_tdata (64 KiB, 1 data block)
        // Extent 2..4: thick_base (128 KiB, 2 chunks)
        let mut tmeta = vec![0u8; chunk];
        let b0 = pattern(chunk, 91);
        let thick0 = pattern(chunk, 41);
        let thick1 = pattern(chunk, 42);

        // Device 1 (thin_base) and Device 2 (thin_snap) both map ONLY virtual block 0 -> data block 0.
        // Virtual block 1 is unmapped in dm-thin and MUST fall back to `thick_base` (`external_origin`)!
        let mut leaf_val = [0u8; 8];
        leaf_val.copy_from_slice(&(0u64 << 24).to_le_bytes()); // data_block 0
        write_btree_node(&mut tmeta, 2, DM_BTREE_LEAF_NODE, 252, 8, &[(0, &leaf_val)]);
        write_btree_node(
            &mut tmeta,
            1,
            DM_BTREE_LEAF_NODE,
            252,
            8,
            &[(1, &2u64.to_le_bytes()), (2, &2u64.to_le_bytes())],
        );
        write_thin_superblock(
            &mut tmeta,
            1,
            0,
            (chunk / 512) as u32,
            (chunk / DM_THIN_METADATA_BLOCK_SIZE) as u64,
        );

        let mut pe_data = Vec::new();
        pe_data.extend_from_slice(&tmeta);
        pe_data.extend_from_slice(&b0);
        pe_data.extend_from_slice(&thick0);
        pe_data.extend_from_slice(&thick1);

        let pv_uuid = "THEX0011112222333344445555666677";
        let vg_text = format!(
            r#"vg_thin_ext {{
id = "VGEX00-1111-2222-3333-4444-5555-666666"
seqno = 1
extent_size = 128
physical_volumes {{
pv0 {{
id = "{pv}"
pe_start = 2048
pe_count = 4
}}
}}
logical_volumes {{
pool0_tmeta {{
id = "TMEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "striped"
stripe_count = 1
stripes = ["pv0", 0]
}}
}}
pool0_tdata {{
id = "TDEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "striped"
stripe_count = 1
stripes = ["pv0", 1]
}}
}}
pool0 {{
id = "TPEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "thin-pool"
metadata = "pool0_tmeta"
pool = "pool0_tdata"
chunk_size = 128
}}
}}
thick_base {{
id = "TKEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "striped"
stripe_count = 1
stripes = ["pv0", 2]
}}
}}
thin_base {{
id = "TBEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "thin"
thin_pool = "pool0"
device_id = 1
external_origin = "thick_base"
}}
}}
thin_snap {{
id = "TSEX00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "thin"
thin_pool = "pool0"
device_id = 2
origin = "thin_base"
external_origin = "thick_base"
}}
}}
}}
}}"#,
            pv = dashed(pv_uuid),
        );

        let dev = build_pv(pv_uuid, &vg_text, &pe_data);
        let vgs = assemble_lvm(&[dev]);
        assert_eq!(vgs.len(), 1);
        let snap = vgs[0]
            .lvs
            .iter()
            .find(|l| l.name == "thin_snap")
            .expect("thin_snap LV");
        assert_eq!(snap.segments[0].origin_lv.as_deref(), Some("thin_base"));
        assert_eq!(
            snap.segments[0].external_origin_lv.as_deref(),
            Some("thick_base")
        );

        let mut expected = Vec::new();
        expected.extend_from_slice(&b0); // block 0 mapped in dm-thin
        expected.extend_from_slice(&thick1); // block 1 falls back to thick_base external_origin!
        assert_eq!(read_all(&**snap.device.as_ref().unwrap()), expected);
    }

    #[test]
    fn classic_lvm2_visible_snapshot0_aliases_under_cow_lv_name() {
        let pv_uuid = "PVSN0111112222333344445555666666";
        let ext = 16 * 1024usize;
        let orig0 = pattern(ext, 0x31);
        let orig1 = pattern(ext, 0x32);
        let old_chunk0 = pattern(4096, 0x99);

        // Extent 0..2: origin_vol; Extent 2..4: cow_snap (raw COW store)
        let mut cow = vec![0u8; ext * 2];
        cow[0..4].copy_from_slice(&DM_SNAP_MAGIC.to_le_bytes());
        cow[4..8].copy_from_slice(&1u32.to_le_bytes()); // valid
        cow[8..12].copy_from_slice(&1u32.to_le_bytes()); // version
        cow[12..16].copy_from_slice(&8u32.to_le_bytes()); // 8 sectors = 4096 B chunk
                                                          // Chunk 1 (offset 4096): exception table -> old_chunk=0, new_chunk=2
        cow[4096..4104].copy_from_slice(&0u64.to_le_bytes());
        cow[4104..4112].copy_from_slice(&2u64.to_le_bytes());
        // Chunk 2 (offset 8192): saved pre-overwrite data for chunk 0
        cow[8192..8192 + 4096].copy_from_slice(&old_chunk0);

        let mut pe_data = Vec::new();
        pe_data.extend_from_slice(&orig0);
        pe_data.extend_from_slice(&orig1);
        pe_data.extend_from_slice(&cow);

        // Matches real Linux lvm2 metadata where BOTH `cow_snap` and `snapshot0`
        // carry `status = ["READ", "WRITE", "VISIBLE"]`.
        let vg_text = format!(
            r#"vg_real_snap {{
id = "VGSN01-1111-2222-3333-4444-5555-666666"
seqno = 5
extent_size = 32
physical_volumes {{
pv0 {{
id = "{pv}"
dev_size = 4096
pe_start = 2048
pe_count = 4
}}
}}
logical_volumes {{
origin_vol {{
id = "ORIG01-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "striped"
stripe_count = 1
stripes = ["pv0", 0]
}}
}}
cow_snap {{
id = "COWS01-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "striped"
stripe_count = 1
stripes = ["pv0", 2]
}}
}}
snapshot0 {{
id = "LINK01-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 2
type = "snapshot"
chunk_size = 8
origin = "origin_vol"
cow_store = "cow_snap"
}}
}}
}}
}}"#,
            pv = dashed(pv_uuid),
        );

        let dev = build_pv(pv_uuid, &vg_text, &pe_data);
        let vgs = assemble_lvm(&[dev]);
        assert_eq!(vgs.len(), 1);
        let names: Vec<&str> = vgs[0].lvs.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["origin_vol", "cow_snap"]);
        let snap = vgs[0].lvs.iter().find(|l| l.name == "cow_snap").unwrap();
        let got = read_all(&**snap.device.as_ref().unwrap());
        assert_eq!(&got[..4096], &old_chunk0[..]);
        assert_eq!(&got[4096..ext], &orig0[4096..]);
    }

    /// Independent GF(2^8) multiplication (polynomial 0x11D) for RAID-6 reference tests.
    fn ref_gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut out = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                out ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1D;
            }
            b >>= 1;
        }
        out
    }

    fn ref_gf_pow2(exp: usize) -> u8 {
        let mut v = 1u8;
        for _ in 0..exp {
            v = ref_gf_mul(v, 2);
        }
        v
    }

    /// Reads `dev` via unaligned chunk-straddling slices to exercise the single-chunk
    /// reconstruction path in addition to full-stripe batched reads.
    fn read_unaligned(dev: &dyn BlockDevice) -> Vec<u8> {
        let len = dev.len() as usize;
        let mut out = vec![0u8; len];
        let mut pos = 0usize;
        let steps = [513usize, 1024, 4097, 777, 8191, 3333];
        let mut si = 0usize;
        while pos < len {
            let take = steps[si % steps.len()].min(len - pos);
            dev.read_exact_at(pos as u64, &mut out[pos..pos + take])
                .unwrap();
            pos += take;
            si += 1;
        }
        out
    }

    #[test]
    fn raid6_rotating_ddf_layouts_kernel_formulas() {
        // Independent Linux kernel `md/raid5.c:3070-3106` & `dm-raid.c:306-309` formulas
        // for N = 5 disks and 6 stripes (>= N), covering healthy, all 5 single-disk
        // failures, and all 10 pair failures across both batched and single-chunk paths.
        const N: usize = 5;
        const ND: usize = N - 2; // 3 data disks per stripe
        const STRIPES: usize = 6;
        let chunk = 4 * KIB; // 8 sectors
        let per_disk = STRIPES * chunk; // 24 KiB = 48 sectors (1 extent = 24 KiB)
        let ext = per_disk;
        let logical = pattern(STRIPES * ND * chunk, 0x600D_F00D);

        let pv_uuids = [
            "R6DDF000111122223333444455556660",
            "R6DDF000111122223333444455556661",
            "R6DDF000111122223333444455556662",
            "R6DDF000111122223333444455556663",
            "R6DDF000111122223333444455556664",
        ];

        for lvm_type in ["raid6", "raid6_zr", "raid6_nr", "raid6_nc", "raid6_n_6"] {
            let mut rimages = vec![vec![0u8; per_disk]; N];
            for s in 0..STRIPES {
                let (p, q, data_disks): (usize, usize, [usize; ND]) = match lvm_type {
                    "raid6" | "raid6_zr" => {
                        // ALGORITHM_ROTATING_ZERO_RESTART (8), ddf_layout = 1
                        let p = s % N;
                        let q = if p == N - 1 { 0 } else { p + 1 };
                        let mut d = [0usize; ND];
                        for (dd, slot) in d.iter_mut().enumerate() {
                            *slot = if p == N - 1 {
                                dd + 1
                            } else if dd >= p {
                                dd + 2
                            } else {
                                dd
                            };
                        }
                        (p, q, d)
                    }
                    "raid6_nr" => {
                        // ALGORITHM_ROTATING_N_RESTART (9), ddf_layout = 1
                        let p = N - 1 - ((s + 1) % N);
                        let q = if p == N - 1 { 0 } else { p + 1 };
                        let mut d = [0usize; ND];
                        for (dd, slot) in d.iter_mut().enumerate() {
                            *slot = if p == N - 1 {
                                dd + 1
                            } else if dd >= p {
                                dd + 2
                            } else {
                                dd
                            };
                        }
                        (p, q, d)
                    }
                    "raid6_nc" => {
                        // ALGORITHM_ROTATING_N_CONTINUE (10), ddf_layout = 1
                        let p = N - 1 - (s % N);
                        let q = (p + N - 1) % N;
                        let mut d = [0usize; ND];
                        for (dd, slot) in d.iter_mut().enumerate() {
                            *slot = (p + 1 + dd) % N;
                        }
                        (p, q, d)
                    }
                    "raid6_n_6" => (N - 2, N - 1, [0, 1, 2]),
                    _ => unreachable!(),
                };

                let row = s * chunk..(s + 1) * chunk;
                let mut p_buf = vec![0u8; chunk];
                let mut q_buf = vec![0u8; chunk];
                for (dd, &disk) in data_disks.iter().enumerate() {
                    let src = &logical[(s * ND + dd) * chunk..(s * ND + dd + 1) * chunk];
                    rimages[disk][row.clone()].copy_from_slice(src);
                    // For ddf_layout = 1 (zr/nr/nc) AND ParityLast (raid6_n_6 where
                    // disk == dd), the Q coefficient is g^(raw disk index).
                    let coeff = ref_gf_pow2(disk);
                    for i in 0..chunk {
                        p_buf[i] ^= src[i];
                        q_buf[i] ^= ref_gf_mul(src[i], coeff);
                    }
                }
                rimages[p][row.clone()].copy_from_slice(&p_buf);
                rimages[q][row].copy_from_slice(&q_buf);
            }

            let vg_text = format!(
                r#"vgr6 {{
id = "R6VG00-1111-2222-3333-4444-5555-666666"
seqno = 1
extent_size = {ext_sectors}
physical_volumes {{
pv0 {{ id = "{p0}" pe_start = 2048 pe_count = 2 }}
pv1 {{ id = "{p1}" pe_start = 2048 pe_count = 2 }}
pv2 {{ id = "{p2}" pe_start = 2048 pe_count = 2 }}
pv3 {{ id = "{p3}" pe_start = 2048 pe_count = 2 }}
pv4 {{ id = "{p4}" pe_start = 2048 pe_count = 2 }}
}}
logical_volumes {{
r6_rmeta_0 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0", 0] }} }}
r6_rmeta_1 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv1", 0] }} }}
r6_rmeta_2 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv2", 0] }} }}
r6_rmeta_3 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv3", 0] }} }}
r6_rmeta_4 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv4", 0] }} }}
r6_rimage_0 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv0", 1] }} }}
r6_rimage_1 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv1", 1] }} }}
r6_rimage_2 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv2", 1] }} }}
r6_rimage_3 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv3", 1] }} }}
r6_rimage_4 {{ status = ["READ", "WRITE"] segment1 {{ start_extent = 0 extent_count = 1 type = "striped" stripes = ["pv4", 1] }} }}
r6 {{
id = "R6LV00-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = {nd}
type = "{lvm_type}"
device_count = {N}
region_size = 4096
stripe_size = {chunk_sectors}
raids = [
"r6_rmeta_0", 0, "r6_rimage_0", 0,
"r6_rmeta_1", 0, "r6_rimage_1", 0,
"r6_rmeta_2", 0, "r6_rimage_2", 0,
"r6_rmeta_3", 0, "r6_rimage_3", 0,
"r6_rmeta_4", 0, "r6_rimage_4", 0
]
}}
}}
}}
}}"#,
                ext_sectors = ext / 512,
                chunk_sectors = chunk / 512,
                nd = ND,
                p0 = dashed(pv_uuids[0]),
                p1 = dashed(pv_uuids[1]),
                p2 = dashed(pv_uuids[2]),
                p3 = dashed(pv_uuids[3]),
                p4 = dashed(pv_uuids[4]),
            );

            let devs: Vec<Arc<dyn BlockDevice>> = (0..N)
                .map(|i| {
                    let mut pe = vec![0u8; 2 * ext];
                    pe[ext..2 * ext].copy_from_slice(&rimages[i]);
                    build_pv(pv_uuids[i], &vg_text, &pe)
                })
                .collect();

            // 1. Healthy (all 5 disks present)
            let vgs = assemble_lvm(&devs);
            assert_eq!(vgs.len(), 1, "{lvm_type} healthy vg count");
            let lv = vgs[0].lvs.iter().find(|l| l.name == "r6").unwrap();
            let dev = lv.device.as_ref().expect(lvm_type);
            assert_eq!(read_all(&**dev), logical, "{lvm_type} healthy full read");
            assert_eq!(
                read_unaligned(&**dev),
                logical,
                "{lvm_type} healthy unaligned read"
            );

            // 2. Every single disk missing (5 cases)
            for gone in 0..N {
                let subset: Vec<Arc<dyn BlockDevice>> = devs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != gone)
                    .map(|(_, d)| d.clone())
                    .collect();
                let vgs = assemble_lvm(&subset);
                let lv = vgs[0].lvs.iter().find(|l| l.name == "r6").unwrap();
                let dev = lv.device.as_ref().expect(lvm_type);
                assert_eq!(
                    read_all(&**dev),
                    logical,
                    "{lvm_type} missing disk {gone} batched read"
                );
                assert_eq!(
                    read_unaligned(&**dev),
                    logical,
                    "{lvm_type} missing disk {gone} single-chunk read"
                );
            }

            // 3. Every pair of disks missing (10 cases)
            for a in 0..N {
                for b in (a + 1)..N {
                    let subset: Vec<Arc<dyn BlockDevice>> = devs
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != a && *i != b)
                        .map(|(_, d)| d.clone())
                        .collect();
                    let vgs = assemble_lvm(&subset);
                    let lv = vgs[0].lvs.iter().find(|l| l.name == "r6").unwrap();
                    let dev = lv.device.as_ref().expect(lvm_type);
                    assert_eq!(
                        read_all(&**dev),
                        logical,
                        "{lvm_type} missing disks ({a}, {b}) batched read"
                    );
                    assert_eq!(
                        read_unaligned(&**dev),
                        logical,
                        "{lvm_type} missing disks ({a}, {b}) single-chunk read"
                    );
                }
            }
        }
    }

    #[test]
    fn lvm_mda_and_extent_overflows_return_errors_without_panic() {
        // 1. Crafted MDA header with valid CRC and off = u64::MAX (or off < 512) must fail cleanly.
        for bad_off in [u64::MAX, 16u64, (MIB - 4096) as u64] {
            let pv_uuid = "OVFMDA11112222333344445555666677";
            let dev = build_pv(pv_uuid, "vg {}\n", &vec![0u8; 64 * KIB]);
            let mut raw = vec![0u8; dev.len() as usize];
            dev.read_exact_at(0, &mut raw).unwrap();
            let m = 4096usize;
            raw[m + 40..m + 48].copy_from_slice(&bad_off.to_le_bytes());
            raw[m + 48..m + 56].copy_from_slice(&16u64.to_le_bytes());
            let crc = lvm_crc(&raw[m + 4..m + 512]);
            raw[m..m + 4].copy_from_slice(&crc.to_le_bytes());
            let bad_dev = MemoryBlockDevice::new(raw);
            let pv = read_pv_label(&bad_dev).unwrap();
            assert!(
                read_metadata_text(&bad_dev, &pv).is_err(),
                "bad MDA offset {bad_off} must return Err"
            );
        }

        // 2. Overflowing `pe_start + start_extent * extent` must fail cleanly without panic.
        let pv_uuid = "OVFEXT11112222333344445555666677";
        let vg_text = format!(
            r#"vg_ovf {{
id = "VGOVF0-1111-2222-3333-4444-5555-666666"
seqno = 1
extent_size = 8192
physical_volumes {{
pv0 {{
id = "{pv}"
pe_start = 2048
pe_count = 4
}}
}}
logical_volumes {{
ovf_lv {{
id = "LVOVF0-1111-2222-3333-4444-5555-666666"
status = ["READ", "WRITE", "VISIBLE"]
segment1 {{
start_extent = 0
extent_count = 1
type = "striped"
stripe_count = 1
stripes = ["pv0", 9223372036854775807]
}}
}}
}}
}}"#,
            pv = dashed(pv_uuid),
        );
        let dev = build_pv(pv_uuid, &vg_text, &vec![0u8; 64 * KIB]);
        let vgs = assemble_lvm(&[dev]);
        assert_eq!(vgs.len(), 1);
        let lv = vgs[0].lvs.iter().find(|l| l.name == "ovf_lv").unwrap();
        assert!(
            lv.device.is_err(),
            "overflowing stripe start_extent must fail cleanly"
        );
    }
}
