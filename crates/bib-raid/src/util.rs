//! Bounds-checked field readers.

use bib_io::BlockDevice;

use crate::error::{RaidError, Result};

fn arr<const N: usize>(b: &[u8], o: usize) -> Option<[u8; N]> {
    b.get(o..o.checked_add(N)?)?.try_into().ok()
}

pub(crate) fn le16(b: &[u8], o: usize) -> Option<u16> {
    arr(b, o).map(u16::from_le_bytes)
}
pub(crate) fn le32(b: &[u8], o: usize) -> Option<u32> {
    arr(b, o).map(u32::from_le_bytes)
}
pub(crate) fn le64(b: &[u8], o: usize) -> Option<u64> {
    arr(b, o).map(u64::from_le_bytes)
}
pub(crate) fn be16(b: &[u8], o: usize) -> Option<u16> {
    arr(b, o).map(u16::from_be_bytes)
}
pub(crate) fn be32(b: &[u8], o: usize) -> Option<u32> {
    arr(b, o).map(u32::from_be_bytes)
}
pub(crate) fn be64(b: &[u8], o: usize) -> Option<u64> {
    arr(b, o).map(u64::from_be_bytes)
}
pub(crate) fn array<const N: usize>(b: &[u8], o: usize) -> Option<[u8; N]> {
    arr(b, o)
}

/// NUL-terminated text, trimmed.
pub(crate) fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default())
        .trim()
        .to_string()
}

/// RFC 4122 text of 16 bytes.
pub(crate) fn uuid_text(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h.get(0..8).unwrap_or_default(),
        h.get(8..12).unwrap_or_default(),
        h.get(12..16).unwrap_or_default(),
        h.get(16..20).unwrap_or_default(),
        h.get(20..32).unwrap_or_default()
    )
}

/// Largest single metadata read.
pub(crate) const MAX_READ: usize = 16 << 20;

/// Reads exactly `len` bytes at `off`.
pub(crate) fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize) -> Result<Vec<u8>> {
    if len > MAX_READ {
        return Err(RaidError::Corrupt(format!("metadata read of {len} bytes")));
    }
    let end = off
        .checked_add(len as u64)
        .ok_or_else(|| RaidError::Corrupt("offset overflow".into()))?;
    if end > dev.len() {
        return Err(RaidError::Corrupt(format!(
            "metadata at {off}+{len} lies beyond the device"
        )));
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v)?;
    Ok(v)
}

/// Reflected CRC-32 update (polynomial 0xEDB88320) without pre/post inversion.
pub(crate) fn crc32_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// CRC-32C (Castagnoli) update without pre/post inversion.
pub(crate) fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}
