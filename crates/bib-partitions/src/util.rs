//! Bounds-checked field readers.

use crate::error::{PartitionError, Result};

pub(crate) fn slice<'a>(buf: &'a [u8], offset: usize, len: usize, ctx: &str) -> Result<&'a [u8]> {
    offset
        .checked_add(len)
        .and_then(|end| buf.get(offset..end))
        .ok_or_else(|| {
            PartitionError::Corrupt(format!(
                "truncated {ctx}: need {len} bytes at offset {offset}, have {}",
                buf.len()
            ))
        })
}

pub(crate) fn array<const N: usize>(buf: &[u8], offset: usize, ctx: &str) -> Result<[u8; N]> {
    let s = slice(buf, offset, N, ctx)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
}

pub(crate) fn u32_le(buf: &[u8], offset: usize, ctx: &str) -> Result<u32> {
    Ok(u32::from_le_bytes(array(buf, offset, ctx)?))
}

pub(crate) fn u64_le(buf: &[u8], offset: usize, ctx: &str) -> Result<u64> {
    Ok(u64::from_le_bytes(array(buf, offset, ctx)?))
}

pub(crate) fn u16_be(buf: &[u8], offset: usize, ctx: &str) -> Result<u16> {
    Ok(u16::from_be_bytes(array(buf, offset, ctx)?))
}

pub(crate) fn u32_be(buf: &[u8], offset: usize, ctx: &str) -> Result<u32> {
    Ok(u32::from_be_bytes(array(buf, offset, ctx)?))
}

/// NUL-terminated (or full-length) Latin-1/ASCII string.
pub(crate) fn c_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b.get(..end)
        .unwrap_or_default()
        .iter()
        .map(|&c| char::from(c))
        .collect()
}
