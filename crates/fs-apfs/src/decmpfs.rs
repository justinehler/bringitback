//! Transparent file compression (`decmpfs`) as used by HFS+ and APFS.
//!
//! A compressed file has the `UF_COMPRESSED` BSD flag and a `com.apple.decmpfs` extended
//! attribute starting with a 16-byte header. Small files keep their compressed bytes
//! inline after the header; larger files store them in the `com.apple.ResourceFork`
//! attribute as independently compressed 64 KiB chunks.
//!
//! Supported: uncompressed (1, 9, 10), zlib (3, 4), LZVN (7, 8) and LZFSE (11, 12, via
//! the safe decoder in [`crate::lzfse`]). LZBITMAP (13, 14) is reported as unsupported.

use crate::error::{Error, Result};
use crate::util::{slice, u32_at, u64_at};

/// `'cmpf'` stored little-endian (bytes `"fpmc"`).
pub const DECMPFS_MAGIC: u32 = 0x636d_7066;
/// Size of `decmpfs_disk_header`.
pub const DECMPFS_HEADER_SIZE: usize = 16;
/// Uncompressed size of each chunk in a resource-fork stream.
pub const DECMPFS_CHUNK_SIZE: u64 = 0x10000;

/// Compression algorithm and storage location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Uncompressed data stored inline (types 1 and 9).
    UncompressedInline,
    /// Uncompressed data stored in the resource fork (type 10).
    UncompressedResource,
    /// zlib, inline (type 3).
    ZlibInline,
    /// zlib, resource fork (type 4).
    ZlibResource,
    /// LZVN, inline (type 7).
    LzvnInline,
    /// LZVN, resource fork (type 8).
    LzvnResource,
    /// LZFSE, inline (type 11).
    LzfseInline,
    /// LZFSE, resource fork (type 12).
    LzfseResource,
    /// Any other type.
    Other(u32),
}

impl Compression {
    /// Maps a `compression_type` value.
    pub fn from_type(t: u32) -> Self {
        match t {
            1 | 9 => Self::UncompressedInline,
            10 => Self::UncompressedResource,
            3 => Self::ZlibInline,
            4 => Self::ZlibResource,
            7 => Self::LzvnInline,
            8 => Self::LzvnResource,
            11 => Self::LzfseInline,
            12 => Self::LzfseResource,
            other => Self::Other(other),
        }
    }

    /// `true` if the compressed data lives in the resource fork.
    pub fn uses_resource_fork(&self) -> bool {
        matches!(
            self,
            Self::UncompressedResource
                | Self::ZlibResource
                | Self::LzvnResource
                | Self::LzfseResource
        )
    }
}

/// `decmpfs_disk_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecmpfsHeader {
    /// Raw `compression_type`.
    pub compression_type: u32,
    /// Size of the file once decompressed.
    pub uncompressed_size: u64,
}

impl DecmpfsHeader {
    /// Parses the header at the start of a `com.apple.decmpfs` attribute.
    pub fn parse(xattr: &[u8]) -> Result<Self> {
        const C: &str = "decmpfs header";
        let magic = u32_at(xattr, 0, C)?;
        if magic != DECMPFS_MAGIC {
            return Err(Error::BadMagic {
                context: C,
                expected: DECMPFS_MAGIC,
                found: magic,
            });
        }
        Ok(Self {
            compression_type: u32_at(xattr, 4, C)?,
            uncompressed_size: u64_at(xattr, 8, C)?,
        })
    }

    /// The compression algorithm.
    pub fn compression(&self) -> Compression {
        Compression::from_type(self.compression_type)
    }
}

/// Decodes one compressed unit (an inline payload or one resource-fork chunk) into
/// exactly `expected_len` bytes.
pub fn decode_unit(kind: Compression, src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let out = match kind {
        Compression::UncompressedInline | Compression::UncompressedResource => {
            // Type 9/10 payloads may carry a leading marker byte when sized one over.
            if src.len() == expected_len + 1 {
                src.get(1..).unwrap_or_default().to_vec()
            } else {
                src.to_vec()
            }
        }
        Compression::ZlibInline | Compression::ZlibResource => match src.first() {
            Some(&b) if b & 0x0f == 0x0f => src.get(1..).unwrap_or_default().to_vec(),
            Some(_) => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(src, expected_len)
                .map_err(|e| Error::corrupt(format!("zlib decompression failed: {e:?}")))?,
            None => Vec::new(),
        },
        Compression::LzvnInline | Compression::LzvnResource => match src.first() {
            Some(0x06) => src.get(1..).unwrap_or_default().to_vec(),
            Some(_) => lzvn_decode(src, expected_len)?,
            None => Vec::new(),
        },
        Compression::LzfseInline | Compression::LzfseResource => match src.first() {
            // A unit stored uncompressed: one marker byte, then the raw data (LZFSE
            // streams always begin with a `bvx` block magic).
            Some(&b) if b != b'b' && src.len() == expected_len + 1 => {
                src.get(1..).unwrap_or_default().to_vec()
            }
            Some(_) => crate::lzfse::decode(src, expected_len)?,
            None => Vec::new(),
        },
        Compression::Other(t) => {
            return Err(Error::Unsupported(format!("decmpfs compression type {t}")))
        }
    };
    if out.len() != expected_len {
        return Err(Error::corrupt(format!(
            "decompressed {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// Locations `(offset, length)` of the compressed chunks inside a resource fork.
pub fn resource_fork_chunks(
    kind: Compression,
    header_bytes: &[u8],
    rsrc_len: u64,
    chunk_count: usize,
) -> Result<Vec<(u64, u64)>> {
    const C: &str = "decmpfs resource fork";
    let mut out = Vec::with_capacity(chunk_count);
    match kind {
        Compression::ZlibResource => {
            // Classic resource-fork layout: big-endian header, then a little-endian
            // block table located at data_offset + 4.
            let data_off = u32::from_be_bytes(crate::util::array(header_bytes, 0, C)?) as usize;
            if data_off > 65_536 {
                return Err(Error::corrupt(format!(
                    "resource fork data offset {data_off} out of range"
                )));
            }
            let table = data_off
                .checked_add(4)
                .ok_or_else(|| Error::corrupt("resource fork offset overflow"))?;
            let count = u32_at(header_bytes, table, C)? as usize;
            if count != chunk_count {
                return Err(Error::corrupt(format!(
                    "resource fork has {count} chunks, expected {chunk_count}"
                )));
            }
            for i in 0..count {
                let base = table
                    .checked_add(4)
                    .and_then(|t| i.checked_mul(8).and_then(|o| t.checked_add(o)))
                    .ok_or_else(|| Error::corrupt("resource fork table overflow"))?;
                let off = u32_at(header_bytes, base, C)? as u64;
                let len = u32_at(header_bytes, base + 4, C)? as u64;
                out.push(((table as u64).saturating_add(off), len));
            }
        }
        Compression::LzvnResource
        | Compression::LzfseResource
        | Compression::UncompressedResource => {
            // Offset table: chunk_count + 1 little-endian u32 offsets from the fork start.
            let first = u32_at(header_bytes, 0, C)? as usize;
            if first != (chunk_count + 1) * 4 {
                return Err(Error::corrupt(format!(
                    "chunk table of {first} bytes, expected {}",
                    (chunk_count + 1) * 4
                )));
            }
            for i in 0..chunk_count {
                let a = u32_at(header_bytes, i * 4, C)? as u64;
                let b = u32_at(header_bytes, (i + 1) * 4, C)? as u64;
                if b < a {
                    return Err(Error::corrupt("chunk offsets decrease"));
                }
                out.push((a, b - a));
            }
        }
        _ => {
            return Err(Error::InvalidArgument(
                "not a resource-fork compression type".into(),
            ))
        }
    }
    for &(off, len) in &out {
        if off.saturating_add(len) > rsrc_len {
            return Err(Error::corrupt(
                "compressed chunk extends past resource fork",
            ));
        }
    }
    Ok(out)
}

/// Bytes of the resource fork needed to read the chunk table.
pub fn resource_fork_table_len(
    kind: Compression,
    chunk_count: usize,
    prefix: &[u8],
) -> Result<usize> {
    const MAX_TABLE_BYTES: usize = 32 << 20;
    let len = match kind {
        Compression::ZlibResource => {
            let data_off =
                u32::from_be_bytes(crate::util::array(prefix, 0, "resource fork header")?) as usize;
            if data_off > 65_536 {
                return Err(Error::corrupt(format!(
                    "resource fork data offset {data_off} out of range"
                )));
            }
            chunk_count
                .checked_mul(8)
                .and_then(|n| n.checked_add(8))
                .and_then(|n| n.checked_add(data_off))
                .ok_or_else(|| Error::corrupt("resource fork table size overflow"))?
        }
        _ => chunk_count
            .checked_add(1)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| Error::corrupt("resource fork table size overflow"))?,
    };
    if len > MAX_TABLE_BYTES {
        return Err(Error::LimitExceeded(format!(
            "resource fork chunk table {len} bytes exceeds limit"
        )));
    }
    Ok(len)
}

/// Decodes an LZVN stream into exactly `expected_len` bytes (or fewer, if the stream
/// ends early, which the caller treats as corruption).
pub fn lzvn_decode(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    let mut d_prev = 0usize;
    let byte = |pos: usize| -> Result<usize> {
        src.get(pos)
            .map(|&b| b as usize)
            .ok_or_else(|| Error::corrupt("LZVN stream truncated"))
    };
    loop {
        let op = byte(i)?;
        let (lit, mat, dist, oplen) = match op {
            0x06 => break, // end of stream
            0x0e | 0x16 => (0, 0, 0, 1),
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => {
                return Err(Error::corrupt(format!("undefined LZVN opcode {op:#04x}")))
            }
            0xe0 => (byte(i + 1)? + 16, 0, 0, 2),
            0xe1..=0xef => (op & 0x0f, 0, 0, 1),
            0xf0 => (0, byte(i + 1)? + 16, d_prev, 2),
            0xf1..=0xff => (0, op & 0x0f, d_prev, 1),
            0xa0..=0xbf => {
                let b1 = byte(i + 1)?;
                let b2 = byte(i + 2)?;
                let l = (op >> 3) & 3;
                let m = (((op & 7) << 2) | (b1 & 3)) + 3;
                let d = (b2 << 6) | (b1 >> 2);
                (l, m, d, 3)
            }
            _ => {
                let l = op >> 6;
                let m = ((op >> 3) & 7) + 3;
                match op & 7 {
                    6 => (l, m, d_prev, 1),
                    7 => (l, m, byte(i + 1)? | (byte(i + 2)? << 8), 3),
                    _ => (l, m, ((op & 7) << 8) | byte(i + 1)?, 2),
                }
            }
        };
        i += oplen;
        if lit > 0 {
            let lits = slice(src, i, lit, "LZVN literal")?;
            out.extend_from_slice(lits);
            i += lit;
        }
        if mat > 0 {
            if dist == 0 || dist > out.len() {
                return Err(Error::corrupt(format!(
                    "LZVN match distance {dist} invalid at output {}",
                    out.len()
                )));
            }
            let start = out.len() - dist;
            for k in 0..mat {
                let b = out.get(start + k).copied().unwrap_or(0);
                out.push(b);
            }
            d_prev = dist;
        }
        if out.len() > expected_len {
            return Err(Error::corrupt("LZVN output exceeds expected size"));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lzvn_literals_and_matches() {
        // sml_l 4 literals "abcd", sml_d: L=0 M=3+? D=4 ... then EOS.
        // 0xE4 "abcd" -> "abcd"
        // sml_d op = LL=00 MMM=001 (M=4) DDD=000, next byte D=4 -> copies "abcd"
        // sml_m 0xF2 -> 2 more bytes with D=4 -> "ab"
        let src = [
            0xE4,
            b'a',
            b'b',
            b'c',
            b'd',
            0b0000_1000,
            4,
            0xF2,
            0x06,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let out = lzvn_decode(&src, 10).unwrap();
        assert_eq!(&out, b"abcdabcdab");
        assert_eq!(
            decode_unit(Compression::LzvnInline, &src, 10).unwrap(),
            b"abcdabcdab"
        );
    }

    #[test]
    fn lzvn_rejects_garbage_without_panicking() {
        let mut x = 0x9E37_79B9u32;
        for len in 0..512 {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = lzvn_decode(&data, 4096);
            let _ = decode_unit(Compression::ZlibInline, &data, 4096);
        }
        assert!(lzvn_decode(&[0x70], 10).is_err());
        assert!(lzvn_decode(&[0b0000_1000, 9, 0x06], 10).is_err());
    }

    #[test]
    fn zlib_roundtrip() {
        let data: Vec<u8> = b"hello hello hello hello".repeat(100);
        let c = miniz_oxide::deflate::compress_to_vec_zlib(&data, 6);
        assert_eq!(
            decode_unit(Compression::ZlibInline, &c, data.len()).unwrap(),
            data
        );
        let mut raw = vec![0xffu8];
        raw.extend_from_slice(&data);
        assert_eq!(
            decode_unit(Compression::ZlibInline, &raw, data.len()).unwrap(),
            data
        );
    }
}
