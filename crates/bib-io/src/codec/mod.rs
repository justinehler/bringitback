//! Pure-Rust, bounds-checked decompressors shared by the image readers and the
//! filesystem drivers.
//!
//! Every decoder treats its input as hostile: indices, copy distances and output sizes are
//! checked, and the output is bounded by a caller-supplied length, so damaged or
//! malicious data produces [`std::io::ErrorKind::InvalidData`] errors instead of panics
//! or unbounded allocations.
//!
//! | module      | format                                         | used by                   |
//! |-------------|------------------------------------------------|---------------------------|
//! | [`lzfse`]   | Apple LZFSE (`bvx-`, `bvx1`, `bvx2`, `bvxn`)    | DMG, APFS/HFS+ `decmpfs`  |
//! | [`lzvn`]    | Apple LZVN                                     | LZFSE `bvxn`, `decmpfs`   |
//! | [`lz4`]     | LZ4 block, frame and legacy frame              | AFF4, ZFS, bcachefs       |
//! | [`bzip2`]   | bzip2 (concatenated streams)                   | DMG `UDBZ`                |
//! | [`snappy`]  | Snappy raw block and framed stream             | AFF4                      |
//! | [`adc`]     | Apple Data Compression                         | DMG `UDCO`                |
//! | [`zstd`]    | Zstandard (bounded, via `ruzstd`)              | QCOW2, ZFS, Btrfs, bcachefs |
//!
//! The checksums the formats use live in [`crate::checksum`].

pub mod adc;
pub mod bzip2;
pub mod lz4;
pub mod lzfse;
pub mod lzvn;
pub mod snappy;
pub mod zstd;

use std::io;

pub(crate) type Error = io::Error;
pub(crate) type Result<T, E = io::Error> = std::result::Result<T, E>;

/// Constructor for "damaged data" errors, shared by the ported decoders.
pub(crate) trait CorruptExt {
    fn corrupt(msg: impl Into<String>) -> Self;
}

impl CorruptExt for io::Error {
    fn corrupt(msg: impl Into<String>) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, msg.into())
    }
}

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
        .ok_or_else(|| {
            Error::corrupt(format!(
                "{context}: {len} bytes at offset {offset} exceed the {}-byte input",
                buf.len()
            ))
        })
}

#[inline]
fn array<const N: usize>(buf: &[u8], offset: usize, context: &'static str) -> Result<[u8; N]> {
    let s = slice(buf, offset, N, context)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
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
pub(crate) fn i32_at(buf: &[u8], offset: usize, context: &'static str) -> Result<i32> {
    Ok(i32::from_le_bytes(array(buf, offset, context)?))
}

#[inline]
pub(crate) fn u64_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u64> {
    Ok(u64::from_le_bytes(array(buf, offset, context)?))
}
