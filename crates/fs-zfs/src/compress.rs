//! Pure safe-Rust block decompression for every ZFS codec: LZJB, LZ4 (ZFS framing),
//! gzip-1…9 (zlib streams), ZLE and zstd (ZFS framing), plus small LZJB / LZ4 / ZLE
//! compressors used by test image generators.
//!
//! Every decoder is bounded: it never produces more than the block's logical size and
//! returns an error (never panics) on malformed input.

use std::io::Read;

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
const LZJB_MATCH_MAX: usize = (1 << LZJB_MATCH_BITS) + (LZJB_MATCH_MIN - 1);
const LZJB_OFFSET_MASK: usize = (1 << (16 - LZJB_MATCH_BITS)) - 1;
const LZJB_LEMPEL_SIZE: usize = 1024;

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

/// LZJB compression (ZFS's algorithm). Returns `None` when the output would not be
/// smaller than the input (ZFS then stores the block uncompressed).
pub fn lzjb_compress(src: &[u8]) -> Option<Vec<u8>> {
    let s_len = src.len();
    let mut dst: Vec<u8> = Vec::with_capacity(s_len);
    let mut lempel = vec![0usize; LZJB_LEMPEL_SIZE];
    let mut copymask: u32 = 1 << 7;
    let mut copymap_pos = 0usize;
    let mut s = 0usize;
    while s < s_len {
        copymask <<= 1;
        if copymask == 1 << 8 {
            if dst.len() + 1 + 2 * 8 >= s_len {
                return None;
            }
            copymask = 1;
            copymap_pos = dst.len();
            dst.push(0);
        }
        if s + LZJB_MATCH_MAX > s_len {
            dst.push(*src.get(s)?);
            s += 1;
            continue;
        }
        let b = |i: usize| usize::from(src.get(i).copied().unwrap_or(0));
        let mut hash = (b(s) << 16) + (b(s + 1) << 8) + b(s + 2);
        hash += hash >> 9;
        hash += hash >> 5;
        let hp = lempel.get_mut(hash & (LZJB_LEMPEL_SIZE - 1))?;
        let offset = s.wrapping_sub(*hp) & LZJB_OFFSET_MASK;
        *hp = s;
        if offset != 0 && offset <= s && src.get(s..s + 3) == src.get(s - offset..s - offset + 3) {
            let cpy = s - offset;
            let mut mlen = LZJB_MATCH_MIN;
            while mlen < LZJB_MATCH_MAX && src.get(s + mlen) == src.get(cpy + mlen) {
                mlen += 1;
            }
            if let Some(m) = dst.get_mut(copymap_pos) {
                *m |= copymask as u8;
            }
            dst.push((((mlen - LZJB_MATCH_MIN) << (8 - LZJB_MATCH_BITS)) | (offset >> 8)) as u8);
            dst.push(offset as u8);
            s += mlen;
        } else {
            dst.push(*src.get(s)?);
            s += 1;
        }
    }
    (dst.len() < s_len).then_some(dst)
}

/// Raw LZ4 block decompression, producing at most `max_out` bytes.
pub fn lz4_block_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(max_out);
    let mut i = 0usize;
    let byte = |i: &mut usize| -> Result<usize, String> {
        let b = src.get(*i).copied().ok_or("lz4: input exhausted")?;
        *i += 1;
        Ok(usize::from(b))
    };
    while i < src.len() {
        let token = byte(&mut i)?;
        let mut lit = token >> 4;
        if lit == 15 {
            loop {
                let b = byte(&mut i)?;
                lit = lit.checked_add(b).ok_or("lz4: overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        let lits = src
            .get(i..i.checked_add(lit).ok_or("lz4: overflow")?)
            .ok_or("lz4: literals past end")?;
        if out
            .len()
            .checked_add(lits.len())
            .is_none_or(|n| n > max_out)
        {
            return Err("lz4: output overflow".into());
        }
        out.extend_from_slice(lits);
        i += lit;
        if i >= src.len() {
            break;
        }
        let off = byte(&mut i)? | (byte(&mut i)? << 8);
        if off == 0 || off > out.len() {
            return Err("lz4: bad match offset".into());
        }
        let mut mlen = token & 15;
        if mlen == 15 {
            loop {
                let b = byte(&mut i)?;
                mlen = mlen.checked_add(b).ok_or("lz4: overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        mlen = mlen.checked_add(4).ok_or("lz4: overflow")?;
        if out.len().checked_add(mlen).is_none_or(|n| n > max_out) {
            return Err("lz4: output overflow".into());
        }
        let start = out.len() - off;
        for k in 0..mlen {
            let b = out.get(start + k).copied().ok_or("lz4: bad match")?;
            out.push(b);
        }
    }
    Ok(out)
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
    lz4_block_decompress(body, lsize)
}

/// Raw LZ4 block compression (greedy, spec-conformant end-of-block rules).
pub fn lz4_block_compress(src: &[u8]) -> Vec<u8> {
    fn put_len(out: &mut Vec<u8>, mut n: usize) {
        while n >= 255 {
            out.push(255);
            n -= 255;
        }
        out.push(n as u8);
    }
    fn seq(out: &mut Vec<u8>, lits: &[u8], m: Option<(usize, usize)>) {
        let ll = lits.len();
        let ml = m.map(|(_, l)| l - 4).unwrap_or(0);
        out.push(((ll.min(15) as u8) << 4) | (ml.min(15) as u8));
        if ll >= 15 {
            put_len(out, ll - 15);
        }
        out.extend_from_slice(lits);
        if let Some((off, _)) = m {
            out.extend_from_slice(&(off as u16).to_le_bytes());
            if ml >= 15 {
                put_len(out, ml - 15);
            }
        }
    }
    let n = src.len();
    let mut out = Vec::with_capacity(n / 2 + 16);
    let mut table = vec![usize::MAX; 1 << 14];
    let mut anchor = 0usize;
    let mut i = 0usize;
    let rd = |p: usize| -> u32 {
        src.get(p..p + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(0)
    };
    if n > 12 {
        let match_limit = n - 12;
        let end_limit = n - 5;
        while i <= match_limit {
            let v = rd(i);
            let h = (v.wrapping_mul(2_654_435_761) >> 18) as usize;
            let Some(slot) = table.get_mut(h) else {
                break;
            };
            let cand = *slot;
            *slot = i;
            if cand != usize::MAX && i - cand <= 65_535 && rd(cand) == v {
                let mut len = 4;
                while i + len < end_limit && src.get(cand + len) == src.get(i + len) {
                    len += 1;
                }
                seq(
                    &mut out,
                    src.get(anchor..i).unwrap_or_default(),
                    Some((i - cand, len)),
                );
                i += len;
                anchor = i;
            } else {
                i += 1;
            }
        }
    }
    seq(&mut out, src.get(anchor..).unwrap_or_default(), None);
    out
}

/// ZFS-framed LZ4 compression.
pub fn lz4_zfs_compress(src: &[u8]) -> Vec<u8> {
    let body = lz4_block_compress(src);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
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

/// ZLE compression with threshold `n` (test helper).
pub fn zle_compress(src: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        let zeros = src
            .get(i..)
            .unwrap_or_default()
            .iter()
            .take(256 - n)
            .take_while(|&&b| b == 0)
            .count();
        if zeros > 0 {
            out.push((zeros + n - 1) as u8);
            i += zeros;
        } else {
            let lits: Vec<u8> = src
                .get(i..)
                .unwrap_or_default()
                .iter()
                .take(n)
                .take_while(|&&b| b != 0)
                .copied()
                .collect();
            out.push((lits.len() - 1) as u8);
            out.extend_from_slice(&lits);
            i += lits.len();
        }
    }
    out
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
    let mut input = frame.as_slice();
    let dec =
        ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut input, MAX_ZSTD_WINDOW)
            .map_err(|e| format!("zstd: {e}"))?;
    let mut out = Vec::with_capacity(lsize);
    dec.take(lsize as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("zstd: {e}"))?;
    Ok(out)
}

/// Wraps a standard zstd frame in ZFS framing (magic stripped), for test generators.
pub fn zstd_zfs_frame(frame: &[u8], level: u8) -> Vec<u8> {
    let body = frame.strip_prefix(&ZSTD_MAGIC[..]).unwrap_or(frame);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    // Version 1.5.5 (10505) in the high 24 bits, level in the low 8.
    out.extend_from_slice(&((10_505u32 << 8) | u32::from(level)).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..4000u32 {
            v.extend_from_slice(
                format!("line {} of the zfs sample {}\n", i % 37, i % 5).as_bytes(),
            );
        }
        v.extend(std::iter::repeat_n(0u8, 3000));
        v.extend((0..997u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
        v
    }

    #[test]
    fn roundtrips() {
        let data = sample();
        let z = lzjb_compress(&data).unwrap();
        assert!(z.len() < data.len());
        assert_eq!(decompress(kind::LZJB, &z, data.len()).unwrap(), data);
        let l = lz4_zfs_compress(&data);
        assert!(l.len() < data.len());
        let mut padded = l.clone();
        padded.resize(l.len() + 100, 0);
        assert_eq!(decompress(kind::LZ4, &padded, data.len()).unwrap(), data);
        let g = miniz_oxide::deflate::compress_to_vec_zlib(&data, 6);
        assert_eq!(decompress(kind::GZIP_1 + 5, &g, data.len()).unwrap(), data);
        let zl = zle_compress(&data, 64);
        assert_eq!(decompress(kind::ZLE, &zl, data.len()).unwrap(), data);
        let frame = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let zs = zstd_zfs_frame(&frame, 3);
        assert_eq!(decompress(kind::ZSTD, &zs, data.len()).unwrap(), data);
        assert_eq!(decompress(kind::EMPTY, &[], 10).unwrap(), vec![0; 10]);
        for small in [&b""[..], b"a", b"abcdabcdabcdabcd", b"0123456789abc"] {
            let c = lz4_zfs_compress(small);
            assert_eq!(lz4_zfs_decompress(&c, small.len()).unwrap(), small);
        }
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
