//! FAT12/16/32 directory parsing: 8.3 entries with NT case flags, VFAT long file names,
//! and deleted (`0xE5`) entries with their deleted long-name slots re-attached by
//! checksum.

use crate::le::{u16_at, u32_at, u8_at};

/// Size of a directory entry.
pub const ENTRY_SIZE: usize = 32;
/// First byte of a deleted entry.
pub const DELETED: u8 = 0xE5;
/// Attribute bits.
pub mod attr {
    /// Read-only.
    pub const READ_ONLY: u8 = 0x01;
    /// Hidden.
    pub const HIDDEN: u8 = 0x02;
    /// System.
    pub const SYSTEM: u8 = 0x04;
    /// Volume label.
    pub const VOLUME_ID: u8 = 0x08;
    /// Directory.
    pub const DIRECTORY: u8 = 0x10;
    /// Archive.
    pub const ARCHIVE: u8 = 0x20;
    /// Long-name slot (all four low bits).
    pub const LONG_NAME: u8 = 0x0F;
}
/// Maximum VFAT slots of one name (255 characters / 13).
pub const MAX_LFN_SLOTS: usize = 20;

/// Code page 437 for bytes 0x80..=0xFF (the OEM code page of most removable media).
const CP437: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ',
    'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ',
    'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕',
    '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦',
    '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐',
    '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', '≡', '±',
    '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{A0}',
];

/// Decodes OEM (code page 437) bytes.
pub fn decode_oem(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                char::from(b)
            } else {
                CP437.get(usize::from(b - 0x80)).copied().unwrap_or('?')
            }
        })
        .collect()
}

/// Encodes one character in code page 437, if representable.
pub fn encode_oem(c: char) -> Option<u8> {
    if c.is_ascii() {
        return Some(c as u8);
    }
    CP437
        .iter()
        .position(|&x| x == c)
        .and_then(|i| u8::try_from(i + 0x80).ok())
}

/// The VFAT checksum of an 11-byte short name.
pub fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |sum, &c| sum.rotate_right(1).wrapping_add(c))
}

/// A directory entry with its long name resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatDirEntry {
    /// Byte offset of the 8.3 slot within the directory data.
    pub slot_offset: usize,
    /// Byte offset of the first long-name slot, if a long name was attached.
    pub lfn_offset: Option<usize>,
    /// The raw 11-byte short name (first byte restored when known).
    pub short_raw: [u8; 11],
    /// Display form of the short name (`NAME.EXT`, case flags applied).
    pub short_name: String,
    /// The VFAT long name.
    pub long_name: Option<String>,
    /// Attribute byte.
    pub attributes: u8,
    /// NT reserved byte (case flags: 0x08 lowercase base, 0x10 lowercase extension).
    pub nt_flags: u8,
    /// `true` for a `0xE5` entry.
    pub deleted: bool,
    /// The deleted entry's first name character could not be determined.
    pub first_char_lost: bool,
    /// First cluster (high word included when the caller asked for it).
    pub first_cluster: u32,
    /// High word of the first cluster as stored.
    pub cluster_high: u16,
    /// File size in bytes.
    pub size: u32,
    /// Creation time, 10 ms units (0–199).
    pub create_10ms: u8,
    /// Creation time.
    pub create_time: u16,
    /// Creation date.
    pub create_date: u16,
    /// Last access date.
    pub access_date: u16,
    /// Modification time.
    pub modify_time: u16,
    /// Modification date.
    pub modify_date: u16,
}

impl FatDirEntry {
    /// The long name if any, else the short name.
    pub fn name(&self) -> &str {
        self.long_name.as_deref().unwrap_or(&self.short_name)
    }

    /// Directory attribute set.
    pub fn is_dir(&self) -> bool {
        self.attributes & attr::DIRECTORY != 0
    }

    /// `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.short_raw == *b".          " || self.short_raw == *b"..         "
    }

    /// Creation time in ms since the Unix epoch (wall clock read as UTC).
    pub fn created(&self) -> Option<i64> {
        (self.create_date != 0)
            .then(|| {
                bib_fs::time::from_dos_datetime(
                    self.create_date,
                    self.create_time,
                    self.create_10ms,
                )
            })
            .flatten()
    }

    /// Modification time in ms.
    pub fn modified(&self) -> Option<i64> {
        (self.modify_date != 0)
            .then(|| bib_fs::time::from_dos_datetime(self.modify_date, self.modify_time, 0))
            .flatten()
    }

    /// Last access date in ms.
    pub fn accessed(&self) -> Option<i64> {
        (self.access_date != 0)
            .then(|| bib_fs::time::from_dos_datetime(self.access_date, 0, 0))
            .flatten()
    }
}

/// Parser options.
#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    /// Include the high cluster word (FAT32).
    pub use_high_cluster: bool,
    /// Highest valid cluster number.
    pub max_cluster: u32,
    /// Report deleted entries.
    pub include_deleted: bool,
    /// Validate live entries as strictly as deleted ones (orphan sweeps).
    pub strict: bool,
}

/// What a directory buffer contained.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDir {
    /// Entries in on-disk order, including `.` and `..`.
    pub entries: Vec<FatDirEntry>,
    /// Live volume label entry.
    pub volume_label: Option<String>,
    /// Byte offset of the end-of-directory marker, if one was found.
    pub end_offset: Option<usize>,
    /// Slots rejected as invalid.
    pub invalid_slots: usize,
}

/// One long-name slot.
#[derive(Debug, Clone)]
struct LfnSlot {
    offset: usize,
    ordinal: u8,
    deleted: bool,
    checksum: u8,
    chars: [u16; 13],
}

fn lfn_slot(slot: &[u8], offset: usize) -> LfnSlot {
    let mut chars = [0u16; 13];
    let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (c, &p) in chars.iter_mut().zip(positions.iter()) {
        *c = u16_at(slot, p);
    }
    let b0 = u8_at(slot, 0);
    LfnSlot {
        offset,
        ordinal: b0,
        deleted: b0 == DELETED,
        checksum: u8_at(slot, 13),
        chars,
    }
}

/// Assembles name characters of slots ordered sequence 1 first.
fn assemble(slots: &[&LfnSlot]) -> Option<String> {
    let mut units = Vec::with_capacity(slots.len() * 13);
    'outer: for s in slots {
        for &c in &s.chars {
            if c == 0 {
                break 'outer;
            }
            units.push(c);
        }
    }
    while units.last() == Some(&0xFFFF) {
        units.pop();
    }
    if units.is_empty() || units.contains(&0xFFFF) {
        return None;
    }
    let s = String::from_utf16_lossy(&units);
    (!s.chars().any(|c| c < ' ')).then_some(s)
}

const FORBIDDEN: &[u8] = b"\"*+,./:;<=>?[\\]|";

/// `true` if `b` may appear in a stored 8.3 name.
fn valid_short_byte(b: u8) -> bool {
    b >= 0x20 && !FORBIDDEN.contains(&b)
}

/// Checks a short-name slot; `first_unknown` skips byte 0 (deleted entries).
fn valid_short_name(raw: &[u8; 11], first_unknown: bool) -> bool {
    for (i, &b) in raw.iter().enumerate() {
        if i == 0 && (first_unknown || b == 0x05) {
            continue;
        }
        if !valid_short_byte(b) {
            return false;
        }
    }
    // The base name cannot be blank, and spaces only pad the end of each part.
    let base = raw.get(..8).unwrap_or_default();
    let ext = raw.get(8..).unwrap_or_default();
    let padded = |part: &[u8], skip: usize| {
        let mut seen_space = false;
        for &b in part.iter().skip(skip) {
            if b == b' ' {
                seen_space = true;
            } else if seen_space {
                return false;
            }
        }
        true
    };
    if !first_unknown && raw.first() == Some(&b' ') {
        return false;
    }
    padded(base, usize::from(first_unknown)) && padded(ext, 0)
}

/// Validates the non-name fields of a slot.
fn plausible_fields(slot: &[u8], opts: &ParseOptions, strict: bool) -> bool {
    let a = u8_at(slot, 11);
    if a & 0xC0 != 0 && strict {
        return false;
    }
    if a & attr::VOLUME_ID != 0 && a & attr::DIRECTORY != 0 {
        return false;
    }
    let hi = if opts.use_high_cluster {
        u32::from(u16_at(slot, 20))
    } else {
        0
    };
    let cluster = (hi << 16) | u32::from(u16_at(slot, 26));
    if cluster == 1 || cluster > opts.max_cluster {
        return false;
    }
    if !strict {
        return true;
    }
    let size = u32_at(slot, 28);
    let is_dir = a & attr::DIRECTORY != 0;
    if is_dir && size != 0 {
        return false;
    }
    if !is_dir && size > 0 && cluster < 2 {
        return false;
    }
    let date_ok = |d: u16| d == 0 || bib_fs::time::from_dos_datetime(d, 0, 0).is_some();
    let time_ok = |t: u16| (t >> 11) < 24 && ((t >> 5) & 0x3F) < 60 && (t & 0x1F) < 30;
    date_ok(u16_at(slot, 16))
        && date_ok(u16_at(slot, 18))
        && date_ok(u16_at(slot, 24))
        && time_ok(u16_at(slot, 14))
        && time_ok(u16_at(slot, 22))
        && u8_at(slot, 13) < 200
}

/// Display form of a short name.
pub fn short_display(raw: &[u8; 11], nt_flags: u8) -> String {
    let mut base_bytes: Vec<u8> = raw.get(..8).unwrap_or_default().to_vec();
    if base_bytes.first() == Some(&0x05) {
        if let Some(b) = base_bytes.first_mut() {
            *b = DELETED;
        }
    }
    let mut base = decode_oem(&base_bytes).trim_end().to_string();
    let mut ext = decode_oem(raw.get(8..).unwrap_or_default())
        .trim_end()
        .to_string();
    if nt_flags & 0x08 != 0 {
        base = base.to_ascii_lowercase();
    }
    if nt_flags & 0x10 != 0 {
        ext = ext.to_ascii_lowercase();
    }
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Recovers the first byte of a deleted short name from its long-name checksum,
/// preferring the character the long name suggests.
fn recover_first_byte(raw: &[u8; 11], checksum: u8, long: Option<&str>) -> Option<u8> {
    let with = |b: u8| {
        let mut r = *raw;
        r[0] = b;
        lfn_checksum(&r) == checksum
    };
    if let Some(c) = long.and_then(|l| l.chars().find(|c| !matches!(c, '.' | ' '))) {
        let mut derived: Vec<u8> = Vec::new();
        for up in c.to_uppercase() {
            if up.is_ascii() {
                derived.push(up as u8);
            } else if let Some(b) = encode_oem(up) {
                derived.push(b);
            }
        }
        if let Some(b) = encode_oem(c) {
            derived.push(b);
        }
        derived.push(b'_');
        for b in derived {
            if b != DELETED && valid_short_byte(b) && with(b) {
                return Some(b);
            }
        }
    }
    let mut candidates = (0x21u8..=0xFF).filter(|&b| b != DELETED && valid_short_byte(b));
    let mut alnum = None;
    let mut other = None;
    for b in candidates.by_ref() {
        if with(b) {
            if b.is_ascii_alphanumeric() {
                alnum = alnum.or(Some(b));
            } else {
                other = other.or(Some(b));
            }
        }
    }
    alnum.or(other)
}

/// Placeholder for an unrecoverable first character of a deleted 8.3 name.
pub const LOST_CHAR: u8 = b'_';

/// Parses directory data (a whole directory or one cluster of it).
pub fn parse_dir(buf: &[u8], opts: &ParseOptions) -> ParsedDir {
    let mut out = ParsedDir::default();
    let mut pending: Vec<LfnSlot> = Vec::new();
    for (i, slot) in buf.as_chunks::<ENTRY_SIZE>().0.iter().enumerate() {
        let offset = i * ENTRY_SIZE;
        let b0 = u8_at(slot, 0);
        if b0 == 0 {
            out.end_offset = Some(offset);
            break;
        }
        let a = u8_at(slot, 11);
        let deleted = b0 == DELETED;
        if a & 0x3F == attr::LONG_NAME {
            if deleted && !opts.include_deleted {
                pending.clear();
                continue;
            }
            if pending.len() >= MAX_LFN_SLOTS * 2 {
                pending.remove(0);
            }
            pending.push(lfn_slot(slot, offset));
            continue;
        }
        let lfns = std::mem::take(&mut pending);
        if deleted && !opts.include_deleted {
            continue;
        }
        let Some(mut raw) = crate::le::arr::<11>(slot, 0) else {
            continue;
        };
        if a & attr::VOLUME_ID != 0 && a & attr::DIRECTORY == 0 {
            if !deleted && a & 0x3F != attr::LONG_NAME {
                out.volume_label = Some(decode_oem(&raw).trim_end().to_string());
            }
            continue;
        }
        let is_dot = raw == *b".          " || raw == *b"..         ";
        let strict = deleted || opts.strict;
        if !is_dot && (!valid_short_name(&raw, deleted) || !plausible_fields(slot, opts, strict)) {
            out.invalid_slots += 1;
            continue;
        }
        if is_dot && a & attr::DIRECTORY == 0 {
            out.invalid_slots += 1;
            continue;
        }
        let nt_flags = u8_at(slot, 12);
        let mut long_name = None;
        let mut lfn_offset = None;
        let mut first_char_lost = false;
        if !is_dot {
            // Long-name slots immediately preceding, sequence 1 last.
            let contiguous: Vec<&LfnSlot> = lfns
                .iter()
                .rev()
                .enumerate()
                .take_while(|(k, s)| s.offset + (k + 1) * ENTRY_SIZE == offset)
                .map(|(_, s)| s)
                .collect();
            if deleted {
                if let Some(first) = contiguous.first() {
                    let cs = first.checksum;
                    let slots: Vec<&LfnSlot> = contiguous
                        .iter()
                        .take_while(|s| s.deleted && s.checksum == cs)
                        .take(MAX_LFN_SLOTS)
                        .copied()
                        .collect();
                    // Stop at the slot holding the end of the name.
                    let mut used = Vec::new();
                    for s in slots {
                        used.push(s);
                        if s.chars.contains(&0) {
                            break;
                        }
                    }
                    let name = assemble(&used);
                    if let Some(b) = recover_first_byte(&raw, cs, name.as_deref()) {
                        raw[0] = b;
                        if name.is_some() {
                            long_name = name;
                            lfn_offset = used.last().map(|s| s.offset);
                        }
                    } else {
                        first_char_lost = true;
                    }
                } else {
                    first_char_lost = true;
                }
                if first_char_lost {
                    raw[0] = LOST_CHAR;
                }
            } else {
                let cs = lfn_checksum(&raw);
                let mut used = Vec::new();
                for (k, s) in contiguous.iter().enumerate() {
                    let seq = (k + 1) as u8;
                    if s.deleted || s.checksum != cs || s.ordinal & 0x1F != seq {
                        break;
                    }
                    used.push(*s);
                    if s.ordinal & 0x40 != 0 {
                        long_name = assemble(&used);
                        lfn_offset = Some(s.offset);
                        break;
                    }
                }
            }
        }
        let hi = u16_at(slot, 20);
        let cluster_high = if opts.use_high_cluster { hi } else { 0 };
        out.entries.push(FatDirEntry {
            slot_offset: offset,
            lfn_offset,
            short_name: if is_dot {
                decode_oem(&raw).trim_end().to_string()
            } else {
                short_display(&raw, nt_flags)
            },
            short_raw: raw,
            long_name,
            attributes: a,
            nt_flags,
            deleted,
            first_char_lost,
            first_cluster: (u32::from(cluster_high) << 16) | u32::from(u16_at(slot, 26)),
            cluster_high: hi,
            size: u32_at(slot, 28),
            create_10ms: u8_at(slot, 13),
            create_time: u16_at(slot, 14),
            create_date: u16_at(slot, 16),
            access_date: u16_at(slot, 18),
            modify_time: u16_at(slot, 22),
            modify_date: u16_at(slot, 24),
        });
    }
    out
}

/// A `.` / `..` pair at the start of a directory cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotPair {
    /// Cluster recorded in `.` (the directory itself).
    pub self_cluster: u32,
    /// Cluster recorded in `..` (0 for the root).
    pub parent_cluster: u32,
    /// The `.` slot is marked deleted.
    pub deleted: bool,
}

/// Recognizes a subdirectory's first cluster by its `.` and `..` entries (also when
/// their first bytes were overwritten with `0xE5`).
pub fn dot_pair(buf: &[u8], use_high_cluster: bool) -> Option<DotPair> {
    let a = buf.get(..ENTRY_SIZE)?;
    let b = buf.get(ENTRY_SIZE..ENTRY_SIZE * 2)?;
    let name_ok = |s: &[u8], dots: usize| {
        s.iter().take(11).enumerate().all(|(i, &c)| {
            if i == 0 {
                c == b'.' || c == DELETED
            } else if i < dots {
                c == b'.'
            } else {
                c == b' '
            }
        })
    };
    if !name_ok(a, 1) || !name_ok(b, 2) {
        return None;
    }
    if u8_at(a, 11) & 0x1F != attr::DIRECTORY || u8_at(b, 11) & 0x1F != attr::DIRECTORY {
        return None;
    }
    let cl = |s: &[u8]| {
        let hi = if use_high_cluster {
            u32::from(u16_at(s, 20))
        } else {
            0
        };
        (hi << 16) | u32::from(u16_at(s, 26))
    };
    let self_cluster = cl(a);
    if self_cluster < 2 || u32_at(a, 28) != 0 {
        return None;
    }
    Some(DotPair {
        self_cluster,
        parent_cluster: cl(b),
        deleted: u8_at(a, 0) == DELETED,
    })
}

/// How much `buf` looks like directory content: `(valid entries, invalid slots, end
/// marker seen)`. Used to decide whether an unchained cluster continues a directory.
pub fn directory_likeness(buf: &[u8], opts: &ParseOptions) -> (usize, usize, bool) {
    let strict = ParseOptions {
        strict: true,
        include_deleted: true,
        ..*opts
    };
    let p = parse_dir(buf, &strict);
    let valid = p.entries.iter().filter(|e| !e.is_dot()).count();
    (valid, p.invalid_slots, p.end_offset.is_some())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn lfn_slots(name: &str, short: &[u8; 11], deleted: bool) -> Vec<[u8; 32]> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let n = units.len().div_ceil(13);
        let cs = lfn_checksum(short);
        let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        let mut out = Vec::new();
        for seq in (1..=n).rev() {
            let mut s = [0u8; 32];
            s[0] = if deleted {
                DELETED
            } else {
                seq as u8 | if seq == n { 0x40 } else { 0 }
            };
            s[11] = 0x0F;
            s[13] = cs;
            for (k, &p) in positions.iter().enumerate() {
                let idx = (seq - 1) * 13 + k;
                let v = match idx.cmp(&units.len()) {
                    std::cmp::Ordering::Less => units[idx],
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 0xFFFF,
                };
                s[p..p + 2].copy_from_slice(&v.to_le_bytes());
            }
            out.push(s);
        }
        out
    }

    fn short_slot(short: &[u8; 11], a: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[..11].copy_from_slice(short);
        s[11] = a;
        s[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        s[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        s[28..32].copy_from_slice(&size.to_le_bytes());
        s[24..26].copy_from_slice(&(((2020 - 1980) << 9) | (5 << 5) | 17u16).to_le_bytes());
        s
    }

    fn opts() -> ParseOptions {
        ParseOptions {
            use_high_cluster: true,
            max_cluster: 100_000,
            include_deleted: true,
            strict: false,
        }
    }

    #[test]
    fn live_and_deleted_long_names() {
        let short = *b"HOLIDA~1JPG";
        let mut buf = Vec::new();
        for s in lfn_slots("Holiday photo from the beach.jpg", &short, false) {
            buf.extend_from_slice(&s);
        }
        buf.extend_from_slice(&short_slot(&short, 0x20, 70_000, 5000));
        // Deleted copy.
        for s in lfn_slots("Ünïcode résumé.txt", b"NICODE~1TXT", true) {
            buf.extend_from_slice(&s);
        }
        let mut del = short_slot(b"NICODE~1TXT", 0x20, 12, 100);
        del[0] = DELETED;
        buf.extend_from_slice(&del);
        // Deleted short-only entry: first char lost.
        let mut lost = short_slot(b"XREADME TXT", 0x20, 13, 10);
        lost[0] = DELETED;
        buf.extend_from_slice(&lost);
        // Lowercase case flags.
        let mut lc = short_slot(b"NOTES   TXT", 0x20, 14, 1);
        lc[12] = 0x18;
        buf.extend_from_slice(&lc);
        buf.extend_from_slice(&[0u8; 32]);
        buf.extend_from_slice(&short_slot(b"AFTEREND   ", 0x20, 15, 1));

        let p = parse_dir(&buf, &opts());
        assert_eq!(p.entries.len(), 4, "{p:#?}");
        assert_eq!(p.entries[0].name(), "Holiday photo from the beach.jpg");
        assert_eq!(p.entries[0].first_cluster, 70_000);
        assert!(!p.entries[0].deleted);
        assert_eq!(p.entries[1].name(), "Ünïcode résumé.txt");
        assert!(p.entries[1].deleted && !p.entries[1].first_char_lost);
        assert_eq!(p.entries[2].name(), "_README.TXT");
        assert!(p.entries[2].first_char_lost);
        assert_eq!(p.entries[3].name(), "notes.txt");
        assert!(p.end_offset.is_some());
    }

    #[test]
    fn dot_pairs() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&short_slot(b".          ", 0x10, 77, 0));
        buf.extend_from_slice(&short_slot(b"..         ", 0x10, 0, 0));
        assert_eq!(
            dot_pair(&buf, true),
            Some(DotPair {
                self_cluster: 77,
                parent_cluster: 0,
                deleted: false
            })
        );
        buf[0] = DELETED;
        assert!(dot_pair(&buf, true).unwrap().deleted);
        assert_eq!(dot_pair(&[0u8; 64], true), None);
    }
}
