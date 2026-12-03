//! exFAT directory parsing: File / Stream Extension / File Name entry sets (live and
//! deleted), critical primary entries (allocation bitmap, up-case table, volume label),
//! set checksums, the up-case table and name hashes.

use crate::le::{u16_at, u32_at, u64_at, u8_at};

/// Size of a directory entry.
pub const ENTRY_SIZE: usize = 32;
/// `InUse` bit of the entry type.
pub const IN_USE: u8 = 0x80;
/// Entry types (with `InUse` set).
pub mod types {
    /// Allocation Bitmap.
    pub const BITMAP: u8 = 0x81;
    /// Up-case Table.
    pub const UPCASE: u8 = 0x82;
    /// Volume Label.
    pub const LABEL: u8 = 0x83;
    /// File.
    pub const FILE: u8 = 0x85;
    /// Volume GUID.
    pub const GUID: u8 = 0xA0;
    /// Stream Extension.
    pub const STREAM: u8 = 0xC0;
    /// File Name.
    pub const NAME: u8 = 0xC1;
}
/// File attribute: directory.
pub const ATTR_DIRECTORY: u16 = 0x10;
/// Stream flag: allocation possible.
pub const FLAG_ALLOCATION_POSSIBLE: u8 = 0x01;
/// Stream flag: contiguous, no FAT chain.
pub const FLAG_NO_FAT_CHAIN: u8 = 0x02;

/// The checksum of an entry set (`entries` = all its 32-byte slots), skipping the
/// `SetChecksum` field. Type bytes are hashed with `InUse` set, so a deleted set still
/// verifies.
pub fn set_checksum(entries: &[u8]) -> u16 {
    let mut sum = 0u16;
    for (i, &b) in entries.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        let b = if i % ENTRY_SIZE == 0 { b | IN_USE } else { b };
        sum = sum.rotate_right(1).wrapping_add(u16::from(b));
    }
    sum
}

/// The exFAT up-case table.
#[derive(Clone, PartialEq, Eq)]
pub struct Upcase {
    map: Vec<u16>,
    /// Checksum of the on-disk (compressed) table.
    pub checksum: u32,
}

impl std::fmt::Debug for Upcase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Upcase(checksum={:#010x})", self.checksum)
    }
}

/// Checksum of up-case table bytes.
pub fn table_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |s, &b| s.rotate_right(1).wrapping_add(u32::from(b)))
}

impl Upcase {
    /// Decodes an on-disk table (with `0xFFFF, count` identity runs).
    pub fn parse(bytes: &[u8]) -> Self {
        let mut map: Vec<u16> = (0..=u16::MAX).collect();
        let mut idx = 0usize;
        let mut it = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c));
        while let Some(v) = it.next() {
            if idx > usize::from(u16::MAX) {
                break;
            }
            if v == 0xFFFF {
                match it.next() {
                    Some(n) => idx = idx.saturating_add(usize::from(n)),
                    None => break,
                }
            } else {
                if let Some(m) = map.get_mut(idx) {
                    *m = v;
                }
                idx += 1;
            }
        }
        Self {
            map,
            checksum: table_checksum(bytes),
        }
    }

    /// A table derived from Unicode simple uppercasing of the BMP (used when the volume's
    /// table is unreadable).
    pub fn fallback() -> Self {
        let map = (0..=u16::MAX)
            .map(|u| {
                char::from_u32(u32::from(u))
                    .and_then(|c| {
                        let mut up = c.to_uppercase();
                        let first = up.next()?;
                        if up.next().is_some() {
                            return None;
                        }
                        u16::try_from(u32::from(first)).ok()
                    })
                    .unwrap_or(u)
            })
            .collect();
        Self { map, checksum: 0 }
    }

    /// Uppercases one UTF-16 code unit.
    pub fn up(&self, u: u16) -> u16 {
        self.map.get(usize::from(u)).copied().unwrap_or(u)
    }

    /// The exFAT name hash of `name` (UTF-16 code units).
    pub fn name_hash(&self, name: &[u16]) -> u16 {
        let mut h = 0u16;
        for &u in name {
            let c = self.up(u);
            for b in c.to_le_bytes() {
                h = h.rotate_right(1).wrapping_add(u16::from(b));
            }
        }
        h
    }
}

/// A File entry set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExEntrySet {
    /// Byte offset of the File entry within the directory data.
    pub offset: usize,
    /// Number of slots (File entry + secondaries).
    pub slots: usize,
    /// The set's `InUse` bits are cleared.
    pub deleted: bool,
    /// The stored set checksum matches.
    pub checksum_ok: bool,
    /// The name hash matches (when an up-case table was supplied).
    pub name_hash_ok: Option<bool>,
    /// File attributes.
    pub attributes: u16,
    /// UTF-16 name.
    pub name_units: Vec<u16>,
    /// Decoded name.
    pub name: String,
    /// Raw create timestamp.
    pub create_ts: u32,
    /// Raw modification timestamp.
    pub modify_ts: u32,
    /// Raw access timestamp.
    pub access_ts: u32,
    /// Create 10 ms increment.
    pub create_10ms: u8,
    /// Modify 10 ms increment.
    pub modify_10ms: u8,
    /// Create UTC offset byte.
    pub create_utc: u8,
    /// Modify UTC offset byte.
    pub modify_utc: u8,
    /// Access UTC offset byte.
    pub access_utc: u8,
    /// Stream extension general secondary flags.
    pub stream_flags: u8,
    /// First cluster.
    pub first_cluster: u32,
    /// Data length.
    pub data_length: u64,
    /// Valid data length.
    pub valid_data_length: u64,
}

impl ExEntrySet {
    /// Directory attribute set.
    pub fn is_dir(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
    }

    /// Stored contiguously without a FAT chain.
    pub fn no_fat_chain(&self) -> bool {
        self.stream_flags & FLAG_NO_FAT_CHAIN != 0
    }

    /// Creation time in ms (UTC when the offset is recorded).
    pub fn created(&self) -> Option<i64> {
        exfat_time(self.create_ts, self.create_10ms, self.create_utc)
    }

    /// Modification time in ms.
    pub fn modified(&self) -> Option<i64> {
        exfat_time(self.modify_ts, self.modify_10ms, self.modify_utc)
    }

    /// Access time in ms.
    pub fn accessed(&self) -> Option<i64> {
        exfat_time(self.access_ts, 0, self.access_utc)
    }
}

/// UTC offset in minutes of an exFAT offset byte, if valid.
pub fn utc_offset_minutes(b: u8) -> Option<i64> {
    if b & 0x80 == 0 {
        return None;
    }
    // Seven-bit two's complement, 15-minute units.
    let v = i64::from(b & 0x7F);
    let v = if v >= 64 { v - 128 } else { v };
    Some(v * 15)
}

/// Converts an exFAT timestamp to UTC ms.
pub fn exfat_time(ts: u32, tens_ms: u8, utc: u8) -> Option<i64> {
    if ts == 0 {
        return None;
    }
    let local = bib_fs::time::from_dos_datetime((ts >> 16) as u16, ts as u16, tens_ms)?;
    match utc_offset_minutes(utc) {
        Some(m) => local.checked_sub(m * 60_000),
        None => Some(local),
    }
}

/// A critical/benign primary entry of the root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExMeta {
    /// Allocation Bitmap.
    Bitmap {
        /// Which bitmap (bit 0 of `BitmapFlags`).
        index: u8,
        /// First cluster.
        first_cluster: u32,
        /// Length in bytes.
        length: u64,
    },
    /// Up-case Table.
    Upcase {
        /// Table checksum.
        checksum: u32,
        /// First cluster.
        first_cluster: u32,
        /// Length in bytes.
        length: u64,
    },
    /// Volume label.
    Label(String),
}

/// Parser options.
#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    /// Highest valid cluster.
    pub max_cluster: u32,
    /// Report deleted sets.
    pub include_deleted: bool,
    /// Require valid checksums and plausible fields (orphan sweeps).
    pub strict: bool,
}

/// What a directory buffer contained.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedExDir {
    /// File entry sets in on-disk order.
    pub sets: Vec<ExEntrySet>,
    /// Metadata entries.
    pub meta: Vec<ExMeta>,
    /// Byte offset of the end-of-directory marker.
    pub end_offset: Option<usize>,
    /// Slots that started an invalid set.
    pub invalid_slots: usize,
}

fn ts_ok(ts: u32) -> bool {
    ts == 0 || bib_fs::time::from_dos_datetime((ts >> 16) as u16, ts as u16, 0).is_some()
}

/// Tries to parse the entry set whose File entry is at `slot` of `buf`.
fn parse_set(
    buf: &[u8],
    slot: usize,
    opts: &ParseOptions,
    upcase: Option<&Upcase>,
) -> Option<ExEntrySet> {
    let off = slot * ENTRY_SIZE;
    let file = buf.get(off..off + ENTRY_SIZE)?;
    let t = u8_at(file, 0);
    let deleted = t & IN_USE == 0;
    let secondary = usize::from(u8_at(file, 1));
    if !(2..=18).contains(&secondary) {
        return None;
    }
    let total = secondary + 1;
    let all = buf.get(off..off + total * ENTRY_SIZE)?;
    let stream = all.get(ENTRY_SIZE..ENTRY_SIZE * 2)?;
    let want = |ty: u8| if deleted { ty & !IN_USE } else { ty };
    if u8_at(stream, 0) != want(types::STREAM) {
        return None;
    }
    let name_len = usize::from(u8_at(stream, 3));
    let name_slots = name_len.div_ceil(15);
    if name_len == 0 || name_slots + 1 > secondary {
        return None;
    }
    let mut units = Vec::with_capacity(name_len);
    for k in 0..name_slots {
        let s = all.get(ENTRY_SIZE * (2 + k)..ENTRY_SIZE * (3 + k))?;
        if u8_at(s, 0) != want(types::NAME) {
            return None;
        }
        for c in 0..15 {
            if units.len() < name_len {
                units.push(u16_at(s, 2 + c * 2));
            }
        }
    }
    // Remaining secondaries must be secondary entries of the same state.
    for k in (2 + name_slots)..total {
        let s = all.get(ENTRY_SIZE * k..ENTRY_SIZE * (k + 1))?;
        let ty = u8_at(s, 0);
        if ty & 0x40 == 0 || (ty & IN_USE == 0) != deleted {
            return None;
        }
    }
    let stored = u16_at(file, 2);
    let checksum_ok = set_checksum(all) == stored;
    let flags = u8_at(stream, 1);
    let first_cluster = u32_at(stream, 20);
    let data_length = u64_at(stream, 24);
    let valid_data_length = u64_at(stream, 8);
    let attributes = u16_at(file, 4);
    let fields_ok = (first_cluster == 0
        || (first_cluster >= 2 && first_cluster <= opts.max_cluster))
        && valid_data_length <= data_length
        && ts_ok(u32_at(file, 8))
        && ts_ok(u32_at(file, 12))
        && ts_ok(u32_at(file, 16))
        && !units.iter().any(|&u| u < 0x20);
    if (opts.strict || deleted) && !(checksum_ok && fields_ok) {
        return None;
    }
    if !fields_ok && !checksum_ok {
        return None;
    }
    let name_hash_ok = upcase.map(|u| u.name_hash(&units) == u16_at(stream, 4));
    Some(ExEntrySet {
        offset: off,
        slots: total,
        deleted,
        checksum_ok,
        name_hash_ok,
        attributes,
        name: String::from_utf16_lossy(&units),
        name_units: units,
        create_ts: u32_at(file, 8),
        modify_ts: u32_at(file, 12),
        access_ts: u32_at(file, 16),
        create_10ms: u8_at(file, 20),
        modify_10ms: u8_at(file, 21),
        create_utc: u8_at(file, 22),
        modify_utc: u8_at(file, 23),
        access_utc: u8_at(file, 24),
        stream_flags: flags,
        first_cluster,
        data_length,
        valid_data_length,
    })
}

/// Parses exFAT directory data.
pub fn parse_dir(buf: &[u8], opts: &ParseOptions, upcase: Option<&Upcase>) -> ParsedExDir {
    let mut out = ParsedExDir::default();
    let slots = buf.len() / ENTRY_SIZE;
    let mut i = 0usize;
    while i < slots {
        let off = i * ENTRY_SIZE;
        let Some(e) = buf.get(off..off + ENTRY_SIZE) else {
            break;
        };
        let t = u8_at(e, 0);
        if t == 0 {
            out.end_offset = Some(off);
            break;
        }
        match t {
            types::FILE => {}
            0x05 if opts.include_deleted => {}
            types::BITMAP if !opts.strict => {
                out.meta.push(ExMeta::Bitmap {
                    index: u8_at(e, 1) & 1,
                    first_cluster: u32_at(e, 20),
                    length: u64_at(e, 24),
                });
                i += 1;
                continue;
            }
            types::UPCASE if !opts.strict => {
                out.meta.push(ExMeta::Upcase {
                    checksum: u32_at(e, 4),
                    first_cluster: u32_at(e, 20),
                    length: u64_at(e, 24),
                });
                i += 1;
                continue;
            }
            types::LABEL if !opts.strict => {
                let n = usize::from(u8_at(e, 1)).min(11);
                let units: Vec<u16> = (0..n).map(|k| u16_at(e, 2 + k * 2)).collect();
                out.meta
                    .push(ExMeta::Label(String::from_utf16_lossy(&units)));
                i += 1;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        }
        match parse_set(buf, i, opts, upcase) {
            Some(set) => {
                i += set.slots;
                out.sets.push(set);
            }
            None => {
                out.invalid_slots += 1;
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn checksums_and_hashes() {
        let up = Upcase::fallback();
        let name: Vec<u16> = "café".encode_utf16().collect();
        let upper: Vec<u16> = "CAFÉ".encode_utf16().collect();
        assert_eq!(up.name_hash(&name), up.name_hash(&upper));
        // Compressed table: identity for 0..0x61, then 'A'..'Z', then identity.
        let mut raw: Vec<u16> = vec![0xFFFF, 0x61];
        raw.extend(0x41..=0x5Au16);
        raw.extend([0xFFFF, 0xFFFF - 0x7A]);
        let bytes: Vec<u8> = raw.iter().flat_map(|v| v.to_le_bytes()).collect();
        let t = Upcase::parse(&bytes);
        assert_eq!(t.up(u16::from(b'a')), u16::from(b'A'));
        assert_eq!(t.up(u16::from(b'z')), u16::from(b'Z'));
        assert_eq!(t.up(0xE9), 0xE9);
        assert_eq!(utc_offset_minutes(0x80 | 0x7C), Some(-60));
        assert_eq!(utc_offset_minutes(0x80 | 8), Some(120));
        assert_eq!(utc_offset_minutes(8), None);
        let mut set = [0u8; 96];
        set[0] = 0x85;
        set[32] = 0xC0;
        set[64] = 0xC1;
        let c = set_checksum(&set);
        set[0] = 0x05;
        set[32] = 0x40;
        set[64] = 0x41;
        assert_eq!(set_checksum(&set), c);
    }
}
