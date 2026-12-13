//! Pure safe-Rust block decompression for every ZFS codec: LZJB, LZ4 (ZFS framing),
//! gzip-1…9 (zlib streams), ZLE and zstd (ZFS framing). The LZ4 block and zstd frame
//! decoders are the bounded ones of [`bib_io::codec`].
//!
//! Every decoder is bounded: it never produces more than the block's logical size and
//! returns an error (never panics) on malformed input.

use bib_io::codec::{lz4, zstd};

/// `enum zio_compress` values.
pub mod kind {
    /// Inherit (never valid on disk).
    pub const INHERIT: u8 = 0;
    /// "on" (resolved before writing).
    pub const ON: u8 = 1;
    /// Uncompressed.
    pub const OFF: u8 = 2;
    /// LZJB.
    pub const LZJB: u8 = 3;
    /// All-zero block (no data stored).
    pub const EMPTY: u8 = 4;
    /// gzip level 1 (levels 1–9 are 5–13).
    pub const GZIP_1: u8 = 5;
    /// gzip level 9.
    pub const GZIP_9: u8 = 13;
    /// Zero-length encoding.
    pub const ZLE: u8 = 14;
    /// LZ4.
    pub const LZ4: u8 = 15;
    /// Zstandard.
    pub const ZSTD: u8 = 16;
}

/// Display name of a compression algorithm.
pub fn name(k: u8) -> &'static str {
    match k {
        kind::INHERIT => "inherit",
        kind::ON => "on",
        kind::OFF => "off",
        kind::LZJB => "lzjb",
        kind::EMPTY => "empty",
        kind::GZIP_1..=kind::GZIP_9 => "gzip",
        kind::ZLE => "zle",
        kind::LZ4 => "lz4",
        kind::ZSTD => "zstd",
        _ => "unknown",
    }
}

/// `true` when blocks with this compression value are stored as-is.
pub fn is_uncompressed(k: u8) -> bool {
    matches!(k, kind::OFF | kind::INHERIT | kind::ON)
}

/// Decompresses one physical block `src` of algorithm `k` into exactly `lsize` bytes.
pub fn decompress(k: u8, src: &[u8], lsize: usize) -> Result<Vec<u8>, String> {
    let out = match k {
        kind::OFF | kind::INHERIT | kind::ON => {
            let mut v = src.get(..lsize.min(src.len())).unwrap_or_default().to_vec();
            v.resize(lsize, 0);
            return Ok(v);
        }
        kind::EMPTY => return Ok(vec![0; lsize]),
        kind::LZJB => lzjb_decompress(src, lsize)?,
        kind::GZIP_1..=kind::GZIP_9 => gzip_decompress(src, lsize)?,
        kind::ZLE => zle_decompress(src, lsize, 64)?,
        kind::LZ4 => lz4_zfs_decompress(src, lsize)?,
        kind::ZSTD => zstd_zfs_decompress(src, lsize)?,
        _ => return Err(format!("unsupported compression {k}")),
    };
    if out.len() < lsize {
        return Err(format!(
            "{} block decoded to {} of {lsize} bytes",
            name(k),
            out.len()
        ));
    }
    Ok(out)
}

const LZJB_MATCH_BITS: u32 = 6;
const LZJB_MATCH_MIN: usize = 3;
const LZJB_OFFSET_MASK: usize = (1 << (16 - LZJB_MATCH_BITS)) - 1;

/// LZJB decompression into `d_len` bytes.
pub fn lzjb_decompress(src: &[u8], d_len: usize) -> Result<Vec<u8>, String> {
    let mut dst: Vec<u8> = Vec::with_capacity(d_len);
    let mut s = 0usize;
    let mut copymap = 0u8;
    let mut copymask: u32 = 1 << 7;
    let next = |s: &mut usize| -> Result<u8, String> {
        let b = src.get(*s).copied().ok_or("lzjb: input exhausted")?;
        *s += 1;
        Ok(b)
    };
    while dst.len() < d_len {
        copymask <<= 1;
        if copymask == 1 << 8 {
            copymask = 1;
            copymap = next(&mut s)?;
        }
        if u32::from(copymap) & copymask != 0 {
            let b0 = next(&mut s)?;
            let b1 = next(&mut s)?;
            let mut mlen = usize::from(b0 >> (8 - LZJB_MATCH_BITS)) + LZJB_MATCH_MIN;
            let offset = ((usize::from(b0) << 8) | usize::from(b1)) & LZJB_OFFSET_MASK;
            let start = dst
                .len()
                .checked_sub(offset)
                .ok_or("lzjb: match before start")?;
            if offset == 0 {
                // ZFS copies from the current position (reads not-yet-written bytes as
                // whatever is there); treat as corruption.
                return Err("lzjb: zero offset".into());
            }
            mlen = mlen.min(d_len - dst.len());
            for i in 0..mlen {
                let b = dst.get(start + i).copied().ok_or("lzjb: bad match")?;
                dst.push(b);
            }
        } else {
            let b = next(&mut s)?;
            dst.push(b);
        }
    }
    Ok(dst)
}

/// ZFS LZ4: a 4-byte big-endian compressed length, then a raw LZ4 block.
pub fn lz4_zfs_decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>, String> {
    let hdr: [u8; 4] = src
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .ok_or("lz4: short block")?;
    let clen = u32::from_be_bytes(hdr) as usize;
    let body = src
        .get(4..4usize.saturating_add(clen))
        .ok_or("lz4: compressed length exceeds block")?;
    lz4::decode_block(body, lsize).map_err(|e| e.to_string())
}

/// gzip-N blocks are zlib streams (`compress2`).
pub fn gzip_decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>, String> {
    match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(src, lsize) {
        Ok(v) => Ok(v),
        Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => Ok(e.output),
        Err(e) => Err(format!("gzip: {:?}", e.status)),
    }
}

/// Zero-length encoding with threshold `n` (ZFS uses 64).
pub fn zle_decompress(src: &[u8], d_len: usize, n: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(d_len);
    let mut i = 0usize;
    while i < src.len() && out.len() < d_len {
        let len = 1 + usize::from(*src.get(i).ok_or("zle: input exhausted")?);
        i += 1;
        if len <= n {
            let lits = src.get(i..i + len).ok_or("zle: input exhausted")?;
            let take = len.min(d_len - out.len());
            out.extend_from_slice(lits.get(..take).unwrap_or_default());
            i += len;
        } else {
            let zeros = (len - n).min(d_len - out.len());
            out.resize(out.len() + zeros, 0);
        }
    }
    Ok(out)
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_ZSTD_WINDOW: u64 = 1 << 27;

/// ZFS zstd: an 8-byte header (big-endian compressed length, then version and level)
/// followed by a zstd frame, written by OpenZFS without the 4-byte frame magic.
pub fn zstd_zfs_decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>, String> {
    let clen = src
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or("zstd: short block")? as usize;
    let body = src
        .get(8..8usize.saturating_add(clen))
        .ok_or("zstd: compressed length exceeds block")?;
    let frame: Vec<u8> = if body.starts_with(&ZSTD_MAGIC) {
        body.to_vec()
    } else {
        let mut f = ZSTD_MAGIC.to_vec();
        f.extend_from_slice(body);
        f
    };
    // Output past `lsize` (none in a well-formed block) is cut off, not an error.
    let p = zstd::decode_partial(&frame, lsize.saturating_add(1), MAX_ZSTD_WINDOW);
    if !p.complete && p.data.len() <= lsize {
        return Err(format!("zstd: {}", p.error.unwrap_or_default()));
    }
    let mut out = p.data;
    out.truncate(lsize);
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn known_blocks() {
        // "abcabcabcabc": LZ4 (3 literals, then a 9-byte match at offset 3) in ZFS
        // framing, with padding after the block.
        let mut l = vec![0, 0, 0, 6, 0x35, b'a', b'b', b'c', 3, 0];
        l.resize(32, 0);
        assert_eq!(decompress(kind::LZ4, &l, 12).unwrap(), b"abcabcabcabc");
        // ZLE: two literals then 70 zeros.
        let zle = [1u8, b'x', b'y', 64 + 69];
        let mut want = b"xy".to_vec();
        want.resize(72, 0);
        assert_eq!(decompress(kind::ZLE, &zle, 72).unwrap(), want);
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        let g = miniz_oxide::deflate::compress_to_vec_zlib(&data, 6);
        assert_eq!(decompress(kind::GZIP_1 + 5, &g, data.len()).unwrap(), data);
        assert_eq!(decompress(kind::EMPTY, &[], 10).unwrap(), vec![0; 10]);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let g: Vec<u8> = (0..700u32).map(|i| (i * 131 + 7) as u8).collect();
        for k in 0..20u8 {
            let _ = decompress(k, &g, 4096);
            let _ = decompress(k, &g[..3], 4096);
            let _ = decompress(k, &[], 4096);
        }
        assert!(decompress(kind::LZ4, &[0, 0, 0, 2, 0x1F, 0], 64).is_err());
    }
}
