//! Small LZJB / LZ4 / ZLE compressors and the ZFS zstd framing, used only by the
//! test image generator (the driver itself only decompresses).

const LZJB_MATCH_BITS: u32 = 6;
const LZJB_MATCH_MIN: usize = 3;
const LZJB_MATCH_MAX: usize = (1 << LZJB_MATCH_BITS) + (LZJB_MATCH_MIN - 1);
const LZJB_OFFSET_MASK: usize = (1 << (16 - LZJB_MATCH_BITS)) - 1;
const LZJB_LEMPEL_SIZE: usize = 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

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

/// Wraps a standard zstd frame in ZFS framing (magic stripped), for test generators.
pub fn zstd_zfs_frame(frame: &[u8], level: u8) -> Vec<u8> {
    let body = frame.strip_prefix(&ZSTD_MAGIC[..]).unwrap_or(frame);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    // Version 1.5.5 (10505) in the high 24 bits, level in the low 8.
    out.extend_from_slice(&((10_505u32 << 8) | u32::from(level)).to_be_bytes());
    out.extend_from_slice(body);
    out
}
