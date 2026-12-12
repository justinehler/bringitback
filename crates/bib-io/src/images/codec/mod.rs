//! Pure, safe decompressors and checksums used by the image readers.
//!
//! Every decoder treats its input as hostile: indices, copy distances and output sizes are
//! checked, and the output is bounded by a caller-supplied expected length, so damaged or
//! malicious images produce [`std::io::ErrorKind::InvalidData`] errors instead of panics
//! or unbounded allocations.

pub(crate) mod adc;
pub(crate) mod bzip2;
pub(crate) mod lz4;
pub(crate) mod lzfse;
pub(crate) mod lzvn;
pub(crate) mod snappy;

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

/// Builds a reflected (LSB-first) CRC-32 lookup table.
#[allow(clippy::indexing_slicing)] // const evaluation: `i < 256` always.
const fn reflected_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// Builds a non-reflected (MSB-first) CRC-32 lookup table.
#[allow(clippy::indexing_slicing)] // const evaluation: `i < 256` always.
const fn msb_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = reflected_table(0x82F6_3B78);
static CRC32_MSB_TABLE: [u32; 256] = msb_table(0x04C1_1DB7);

/// Standard CRC-32 (zlib / UDIF checksum type 2); used to build test fixtures.
#[cfg(test)]
pub(crate) fn crc32(data: &[u8]) -> u32 {
    static TABLE: [u32; 256] = reflected_table(0xEDB8_8320);
    let mut crc = !0u32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    !crc
}

/// CRC-32C (Castagnoli), as used by VHDX headers, region tables and log entries.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = CRC32C_TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    !crc
}

/// Incremental MSB-first CRC-32 (polynomial `0x04C11DB7`), as used by bzip2 blocks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Crc32Msb(u32);

impl Crc32Msb {
    pub(crate) fn new() -> Self {
        Self(!0)
    }

    pub(crate) fn update_byte(&mut self, b: u8) {
        let idx = (((self.0 >> 24) ^ u32::from(b)) & 0xFF) as usize;
        self.0 = (self.0 << 8) ^ CRC32_MSB_TABLE.get(idx).copied().unwrap_or(0);
    }

    pub(crate) fn finish(self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let mut c = Crc32Msb::new();
        for &b in b"123456789" {
            c.update_byte(b);
        }
        // CRC-32/BZIP2 check value.
        assert_eq!(c.finish(), 0xFC89_1918);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
