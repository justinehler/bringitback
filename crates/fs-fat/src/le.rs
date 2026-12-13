//! Bounds-checked little-endian readers. Out-of-range reads return zero: callers check
//! buffer lengths up front, so a zero only ever appears for malformed input.

pub(crate) use bib_io::bytes::{
    array as arr, le16 as u16_at, le32 as u32_at, le64 as u64_at, u8_at,
};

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
