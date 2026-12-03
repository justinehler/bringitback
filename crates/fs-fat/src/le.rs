//! Bounds-checked little-endian readers. Out-of-range reads return zero: callers check
//! buffer lengths up front, so a zero only ever appears for malformed input.

#[inline]
pub(crate) fn arr<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}

#[inline]
pub(crate) fn u8_at(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

#[inline]
pub(crate) fn u16_at(b: &[u8], off: usize) -> u16 {
    arr(b, off).map(u16::from_le_bytes).unwrap_or(0)
}

#[inline]
pub(crate) fn u32_at(b: &[u8], off: usize) -> u32 {
    arr(b, off).map(u32::from_le_bytes).unwrap_or(0)
}

#[inline]
pub(crate) fn u64_at(b: &[u8], off: usize) -> u64 {
    arr(b, off).map(u64::from_le_bytes).unwrap_or(0)
}

/// Reads as much of `[offset, offset + len)` as the device holds; the rest is zero.
/// Returns the buffer and the number of bytes actually read.
pub(crate) fn read_lenient(
    dev: &dyn bib_io::BlockDevice,
    offset: u64,
    len: usize,
) -> std::io::Result<(Vec<u8>, usize)> {
    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let Some(pos) = offset.checked_add(done as u64) else {
            break;
        };
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        let n = dev.read_at(pos, rest)?;
        if n == 0 {
            break;
        }
        done = done.saturating_add(n);
    }
    Ok((buf, done))
}

/// Reads `len` bytes at `offset`, `None` on any error or short read.
pub(crate) fn read_exact(
    dev: &dyn bib_io::BlockDevice,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    dev.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}
