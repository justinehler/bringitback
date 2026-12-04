//! Bounds-checked field readers.

use bib_io::BlockDevice;

use crate::error::{CryptoError, Result};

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

/// NUL-terminated ASCII text, trimmed.
pub(crate) fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default())
        .trim()
        .to_string()
}

/// UTF-16LE text up to the first NUL.
pub(crate) fn utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&u)
}

/// Largest single metadata read (bounds allocations driven by on-disk sizes).
pub(crate) const MAX_READ: usize = 64 << 20;

/// Reads exactly `len` bytes at `off`.
pub(crate) fn read_vec(dev: &dyn BlockDevice, off: u64, len: usize) -> Result<Vec<u8>> {
    if len > MAX_READ {
        return Err(CryptoError::Corrupt(format!(
            "metadata read of {len} bytes"
        )));
    }
    let end = off
        .checked_add(len as u64)
        .ok_or_else(|| CryptoError::Corrupt("offset overflow".into()))?;
    if end > dev.len() {
        return Err(CryptoError::Corrupt(format!(
            "metadata at {off}+{len} lies beyond the device ({} bytes)",
            dev.len()
        )));
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v)?;
    Ok(v)
}

/// Mixed-endian (Microsoft) GUID text.
pub(crate) fn guid_text(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}
