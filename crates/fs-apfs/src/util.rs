//! Bounds-checked little-endian field readers.

use crate::error::{Error, Result};

#[inline]
pub(crate) fn slice<'a>(
    buf: &'a [u8],
    offset: usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8]> {
    offset
        .checked_add(len)
        .and_then(|end| buf.get(offset..end))
        .ok_or(Error::Truncated {
            context,
            offset,
            len,
            available: buf.len(),
        })
}

#[inline]
pub(crate) fn array<const N: usize>(
    buf: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<[u8; N]> {
    let s = slice(buf, offset, N, context)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
}

#[inline]
pub(crate) fn u8_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u8> {
    Ok(array::<1>(buf, offset, context)?[0])
}

#[inline]
pub(crate) fn u16_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u16> {
    Ok(u16::from_le_bytes(array(buf, offset, context)?))
}

#[inline]
pub(crate) fn u32_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u32> {
    Ok(u32::from_le_bytes(array(buf, offset, context)?))
}

#[inline]
pub(crate) fn u64_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u64> {
    Ok(u64::from_le_bytes(array(buf, offset, context)?))
}

#[inline]
pub(crate) fn i32_at(buf: &[u8], offset: usize, context: &'static str) -> Result<i32> {
    Ok(i32::from_le_bytes(array(buf, offset, context)?))
}

#[inline]
pub(crate) fn i64_at(buf: &[u8], offset: usize, context: &'static str) -> Result<i64> {
    Ok(i64::from_le_bytes(array(buf, offset, context)?))
}

/// Decodes a NUL-terminated (or unterminated) UTF-8 name, replacing invalid sequences.
pub(crate) fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(bytes.get(..end).unwrap_or(bytes)).into_owned()
}

/// Rounds `v` up to a multiple of 8 without overflowing.
#[inline]
pub(crate) fn align8(v: usize) -> Option<usize> {
    v.checked_add(7).map(|x| x & !7)
}

/// Computes `block * block_size` as a byte offset, failing on overflow.
#[inline]
pub(crate) fn block_offset(block: u64, block_size: u32) -> Result<u64> {
    block
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| Error::corrupt(format!("block address {block} overflows")))
}
