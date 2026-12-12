//! ECMA-167 / UDF primitives: descriptor tags (checksum and CRC-ITU), OSTA
//! Compressed Unicode, timestamps, extent / allocation descriptors and regids.

use bib_fs::BlockDevice;
use bib_io::bytes::{display_bytes, le16, le32, le64, slice, u8_at, utf16_units};

/// Reads exactly `len` bytes at `off` of `dev`, or `None` (short device, I/O error or
/// a length above `max`).
pub(crate) fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize, max: usize) -> Option<Vec<u8>> {
    if len > max || off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// Descriptor tag identifiers.
pub mod tag {
    /// Primary Volume Descriptor.
    pub const PVD: u16 = 1;
    /// Anchor Volume Descriptor Pointer.
    pub const AVDP: u16 = 2;
    /// Volume Descriptor Pointer.
    pub const VDP: u16 = 3;
    /// Implementation Use Volume Descriptor.
    pub const IUVD: u16 = 4;
    /// Partition Descriptor.
    pub const PD: u16 = 5;
    /// Logical Volume Descriptor.
    pub const LVD: u16 = 6;
    /// Unallocated Space Descriptor.
    pub const USD: u16 = 7;
    /// Terminating Descriptor.
    pub const TD: u16 = 8;
    /// Logical Volume Integrity Descriptor.
    pub const LVID: u16 = 9;
    /// File Set Descriptor.
    pub const FSD: u16 = 256;
    /// File Identifier Descriptor.
    pub const FID: u16 = 257;
    /// Allocation Extent Descriptor.
    pub const AED: u16 = 258;
    /// File Entry.
    pub const FE: u16 = 261;
    /// Space Bitmap Descriptor.
    pub const SBD: u16 = 264;
    /// Extended File Entry.
    pub const EFE: u16 = 266;
}

/// CRC-ITU-T (CCITT, polynomial 0x1021, initial 0, unreflected) used by tags.
pub fn crc_itu(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// A parsed descriptor tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tag {
    /// Tag identifier.
    pub id: u16,
    /// Descriptor version (2 = NSR02, 3 = NSR03).
    pub version: u16,
    /// Serial number.
    pub serial: u16,
    /// CRC of the descriptor body.
    pub crc: u16,
    /// Bytes covered by the CRC (after the 16-byte tag).
    pub crc_len: u16,
    /// Location the descriptor claims to be recorded at.
    pub location: u32,
    /// Checksum byte verified.
    pub checksum_ok: bool,
    /// Body CRC verified (`false` also when the body is shorter than `crc_len`).
    pub crc_ok: bool,
}

/// Checksum byte of a tag: sum of bytes 0–3 and 5–15.
pub fn tag_checksum(b: &[u8]) -> u8 {
    (0..16)
        .filter(|&i| i != 4)
        .fold(0u8, |s, i| s.wrapping_add(u8_at(b, i)))
}

impl Tag {
    /// Parses the tag at the start of `b`.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        let crc_len = le16(b, 10);
        let crc = le16(b, 8);
        let body = b.get(16..16 + usize::from(crc_len));
        Some(Self {
            id: le16(b, 0),
            version: le16(b, 2),
            serial: le16(b, 6),
            crc,
            crc_len,
            location: le32(b, 12),
            checksum_ok: tag_checksum(b) == u8_at(b, 4),
            crc_ok: body.is_some_and(|x| crc_itu(x) == crc),
        })
    }

    /// Parses and requires `id`, a valid checksum and (when `loc` is given) the
    /// recorded location. The body CRC is reported but not required.
    pub fn expect(b: &[u8], id: u16, loc: Option<u32>) -> Option<Self> {
        let t = Self::parse(b)?;
        (t.id == id && t.checksum_ok && loc.is_none_or(|l| l == t.location)).then_some(t)
    }
}

/// Decodes OSTA Compressed Unicode (`d-characters`): compression id 8 / 254 is one
/// byte per character, 16 / 255 is UTF-16BE.
pub fn cs0(b: &[u8]) -> String {
    let Some((&id, rest)) = b.split_first() else {
        return String::new();
    };
    match id {
        8 | 254 => rest.iter().map(|&c| char::from(c)).collect(),
        16 | 255 => utf16_units(rest.chunks(2).filter(|c| c.len() == 2).map(|c| {
            u16::from_be_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })),
        _ => display_bytes(rest),
    }
}

/// Decodes a fixed-size `dstring` (the last byte holds the used length).
pub fn dstring(b: &[u8]) -> String {
    let Some(&len) = b.last() else {
        return String::new();
    };
    let used = usize::from(len).min(b.len().saturating_sub(1));
    cs0(b.get(..used).unwrap_or_default())
        .trim_end_matches(['\0', ' '])
        .to_string()
}

/// A 12-byte ECMA-167 timestamp → ms since the Unix epoch.
pub fn timestamp(b: &[u8], off: usize) -> Option<i64> {
    let tt = le16(b, off);
    let year = i64::from(le16(b, off + 2) as i16);
    let month = u32::from(u8_at(b, off + 4));
    let day = u32::from(u8_at(b, off + 5));
    if year == 0 && month == 0 {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let hour = i64::from(u8_at(b, off + 6));
    let minute = i64::from(u8_at(b, off + 7));
    let second = i64::from(u8_at(b, off + 8));
    let centi = i64::from(u8_at(b, off + 9));
    let hundreds_us = i64::from(u8_at(b, off + 10));
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Type 1 = local time with a signed 12-bit offset in minutes (-2047 = none).
    let mut tz = i64::from(tt & 0x0FFF);
    if tz & 0x800 != 0 {
        tz -= 0x1000;
    }
    if tt >> 12 != 1 || tz == -2047 {
        tz = 0;
    }
    let days = bib_fs::time::days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz * 60;
    secs.checked_mul(1000)?
        .checked_add(centi * 10 + hundreds_us / 10)
}

/// An entity identifier's 23-byte identifier string.
pub fn regid_ident(b: &[u8], off: usize) -> String {
    let s = slice(b, off + 1, 23);
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(s.get(..end).unwrap_or_default()).into_owned()
}

/// A logical block address within a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct LbAddr {
    /// Logical block number.
    pub lbn: u32,
    /// Partition reference number (index into the partition maps).
    pub part: u16,
}

impl LbAddr {
    /// Parses the 6 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        Self {
            lbn: le32(b, off),
            part: le16(b, off + 4),
        }
    }

    /// Packs into an id-friendly `u64`.
    pub fn key(&self) -> u64 {
        (u64::from(self.part) << 32) | u64::from(self.lbn)
    }
}

/// A `long_ad`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LongAd {
    /// Extent length in bytes (low 30 bits).
    pub len: u32,
    /// Extent type (high 2 bits).
    pub kind: u8,
    /// Location.
    pub loc: LbAddr,
}

impl LongAd {
    /// Parses the 16 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        let raw = le32(b, off);
        Self {
            len: raw & 0x3FFF_FFFF,
            kind: (raw >> 30) as u8,
            loc: LbAddr::parse(b, off + 4),
        }
    }
}

/// One allocation descriptor, normalised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ad {
    /// Bytes.
    pub len: u32,
    /// 0 recorded, 1 allocated-not-recorded, 2 not allocated, 3 continuation.
    pub kind: u8,
    /// Location.
    pub loc: LbAddr,
}

/// Allocation descriptor flavours (ICB tag flags bits 0–2).
pub mod ad_type {
    /// `short_ad`.
    pub const SHORT: u16 = 0;
    /// `long_ad`.
    pub const LONG: u16 = 1;
    /// `ext_ad`.
    pub const EXT: u16 = 2;
    /// Data embedded in the entry.
    pub const EMBEDDED: u16 = 3;
}

/// Parses packed allocation descriptors of `flavour`; `part` is the partition of
/// the containing entry (used by `short_ad`). Stops at a zero-length descriptor.
pub fn parse_ads(b: &[u8], flavour: u16, part: u16) -> Vec<Ad> {
    let size = match flavour {
        ad_type::SHORT => 8,
        ad_type::LONG => 16,
        ad_type::EXT => 20,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + size <= b.len() {
        let raw = le32(b, off);
        let len = raw & 0x3FFF_FFFF;
        let kind = (raw >> 30) as u8;
        if len == 0 {
            break;
        }
        let loc = match flavour {
            ad_type::SHORT => LbAddr {
                lbn: le32(b, off + 4),
                part,
            },
            ad_type::LONG => LbAddr::parse(b, off + 4),
            _ => LbAddr::parse(b, off + 12),
        };
        out.push(Ad { len, kind, loc });
        off += size;
    }
    out
}

/// A `u64` read helper re-exported for descriptor parsers.
pub fn u64_at(b: &[u8], off: usize) -> u64 {
    le64(b, off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_strings() {
        // CRC-16/XMODEM check value.
        assert_eq!(crc_itu(b"123456789"), 0x31C3);
        assert_eq!(cs0(&[8, b'a', b'b']), "ab");
        assert_eq!(cs0(&[16, 0x65, 0xE5, 0x67, 0x2C]), "日本");
        let mut d = [0u8; 32];
        d[0] = 8;
        d[1..4].copy_from_slice(b"VOL");
        d[31] = 4;
        assert_eq!(dstring(&d), "VOL");
        // 2024-01-02 03:04:05.12 at UTC+1 (type 1, +60 minutes).
        let mut t = [0u8; 12];
        t[0..2].copy_from_slice(&(0x1000u16 | 60).to_le_bytes());
        t[2..4].copy_from_slice(&2024u16.to_le_bytes());
        t[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 12]);
        assert_eq!(timestamp(&t, 0), Some(1_704_164_645_120 - 3_600_000));
    }
}
