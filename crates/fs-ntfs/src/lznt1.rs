//! NTFS native compression (LZNT1) and reading compressed streams.
//!
//! A compressed stream is split into compression units (CUs) of
//! `cluster_size << compression_unit` bytes (16 clusters in practice). A CU whose
//! clusters are all allocated is stored raw; one that is entirely sparse reads as
//! zeros; otherwise its allocated clusters hold LZNT1 data: a sequence of chunks of up
//! to 4096 uncompressed bytes, each with a 2-byte header.

use bib_io::BlockDevice;

use crate::runs::DataRun;
use crate::util::{corrupt, Result};

/// Uncompressed size of an LZNT1 chunk.
const CHUNK: usize = 4096;
/// Largest compression unit accepted (2 MiB clusters × 16 would be 32 MiB; cap lower).
pub const MAX_CU_BYTES: u64 = 4 * 1024 * 1024;

/// Decompresses LZNT1 `input`, producing at most `limit` bytes. Damaged chunks end the
/// output early instead of failing.
pub fn decompress(input: &[u8], limit: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(limit.min(1 << 20));
    let mut pos = 0usize;
    while out.len() < limit {
        let Some(h) = input.get(pos..pos + 2) else {
            break;
        };
        let header = u16::from_le_bytes([
            h.first().copied().unwrap_or(0),
            h.get(1).copied().unwrap_or(0),
        ]);
        if header == 0 {
            break;
        }
        let size = usize::from(header & 0x0FFF) + 1; // payload bytes
        let Some(payload) = input.get(pos + 2..pos + 2 + size) else {
            break;
        };
        pos += 2 + size;
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            out.extend_from_slice(payload);
        } else if !decompress_chunk(payload, &mut out, chunk_start) {
            break;
        }
        // Every chunk but the last decompresses to exactly 4096 bytes.
        let produced = out.len() - chunk_start;
        if produced < CHUNK {
            out.resize(chunk_start + CHUNK, 0);
        }
    }
    out.truncate(limit);
    out
}

fn decompress_chunk(payload: &[u8], out: &mut Vec<u8>, start: usize) -> bool {
    let mut i = 0usize;
    while i < payload.len() {
        let Some(&flags) = payload.get(i) else {
            break;
        };
        i += 1;
        for bit in 0..8 {
            if i >= payload.len() {
                return true;
            }
            let pos = out.len() - start;
            if pos >= CHUNK {
                return true;
            }
            if flags & (1 << bit) == 0 {
                if let Some(&b) = payload.get(i) {
                    out.push(b);
                }
                i += 1;
            } else {
                let Some(t) = payload.get(i..i + 2) else {
                    return false;
                };
                let token = u16::from_le_bytes([
                    t.first().copied().unwrap_or(0),
                    t.get(1).copied().unwrap_or(0),
                ]);
                i += 2;
                if pos == 0 {
                    return false;
                }
                let mut length_mask: u16 = 0x0FFF;
                let mut offset_shift = 12u32;
                let mut p = pos - 1;
                while p >= 0x10 {
                    length_mask >>= 1;
                    offset_shift -= 1;
                    p >>= 1;
                }
                let back = usize::from(token >> offset_shift) + 1;
                let len = usize::from(token & length_mask) + 3;
                if back > pos {
                    return false;
                }
                for _ in 0..len {
                    if out.len() - start >= CHUNK {
                        break;
                    }
                    let Some(&b) = out.get(out.len() - back) else {
                        return false;
                    };
                    out.push(b);
                }
            }
        }
    }
    true
}

/// Reads `buf.len()` bytes at `offset` of a compressed stream of logical `size`, given
/// its runs. Returns the number of bytes read.
pub fn read_compressed(
    dev: &dyn BlockDevice,
    runs: &[DataRun],
    cluster_size: u32,
    compression_unit: u16,
    size: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize> {
    if offset >= size {
        return Ok(0);
    }
    let cs = u64::from(cluster_size);
    let cu_clusters = 1u64
        .checked_shl(u32::from(compression_unit))
        .filter(|&c| c.saturating_mul(cs) <= MAX_CU_BYTES)
        .ok_or_else(|| corrupt(format!("compression unit {compression_unit}")))?;
    let cu_bytes = cu_clusters * cs;
    let end = offset.saturating_add(buf.len() as u64).min(size);
    let total = usize::try_from(end - offset).map_err(|_| corrupt("read too large"))?;
    let mut done = 0usize;
    while done < total {
        let pos = offset + done as u64;
        let cu = pos / cu_bytes;
        let data = read_cu(dev, runs, cs, cu * cu_clusters, cu_clusters)?;
        let within = usize::try_from(pos - cu * cu_bytes).unwrap_or(0);
        let n = (cu_bytes as usize - within).min(total - done);
        let Some(dst) = buf.get_mut(done..done + n) else {
            break;
        };
        dst.fill(0);
        if let Some(src) = data.get(within..) {
            let m = src.len().min(n);
            if let (Some(d), Some(s)) = (dst.get_mut(..m), src.get(..m)) {
                d.copy_from_slice(s);
            }
        }
        done += n;
    }
    Ok(total)
}

/// Decodes one compression unit starting at `vcn`.
fn read_cu(
    dev: &dyn BlockDevice,
    runs: &[DataRun],
    cs: u64,
    vcn: u64,
    clusters: u64,
) -> Result<Vec<u8>> {
    let cu_end = vcn.saturating_add(clusters);
    let cu_bytes = usize::try_from(
        clusters
            .checked_mul(cs)
            .ok_or_else(|| corrupt("compression unit overflows"))?,
    )
    .map_err(|_| corrupt("compression unit too large"))?;
    let mut raw = Vec::new();
    let mut allocated = 0u64;
    for r in runs {
        if r.vcn >= cu_end {
            break;
        }
        let start = r.vcn.max(vcn);
        let stop = r.end_vcn().min(cu_end);
        if start >= stop {
            continue;
        }
        let Some(lcn) = r.lcn else {
            continue;
        };
        let n = (stop - start).min(clusters.saturating_sub(allocated));
        if n == 0 {
            break;
        }
        let phys = (lcn.saturating_add(start - r.vcn))
            .checked_mul(cs)
            .ok_or_else(|| corrupt("LCN overflow"))?;
        let add = usize::try_from(
            n.checked_mul(cs)
                .ok_or_else(|| corrupt("compression run overflows"))?,
        )
        .map_err(|_| corrupt("compression run too large"))?;
        let at = raw.len();
        if at.saturating_add(add) > cu_bytes {
            return Err(corrupt("overlapping runs exceed compression unit size"));
        }
        raw.resize(at + add, 0);
        if let Some(dst) = raw.get_mut(at..) {
            dev.read_exact_at(phys, dst)?;
        }
        allocated += n;
    }
    if allocated == 0 {
        Ok(vec![0u8; cu_bytes])
    } else if allocated >= clusters {
        Ok(raw)
    } else {
        Ok(decompress(&raw, cu_bytes))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_backreference() {
        // "abcabcabcabc": 3 literals, then a back-reference (offset 3, length 9).
        // At pos 3 the token uses 12 bits of length: (offset-1) << 12 | (len-3).
        let token: u16 = (2 << 12) | 6;
        let mut payload = vec![0b0000_1000u8, b'a', b'b', b'c'];
        payload.extend_from_slice(&token.to_le_bytes());
        let header: u16 = 0xB000 | (payload.len() as u16 - 1);
        let mut input = header.to_le_bytes().to_vec();
        input.extend_from_slice(&payload);
        let out = decompress(&input, 12);
        assert_eq!(&out, b"abcabcabcabc");
        // Uncompressed chunk followed by the end marker.
        let mut raw = (0x3000u16 | 4095).to_le_bytes().to_vec();
        raw.extend(std::iter::repeat_n(7u8, 4096));
        raw.extend_from_slice(&[0, 0]);
        assert_eq!(decompress(&raw, 10_000), vec![7u8; 4096]);
    }

    #[test]
    fn garbage_is_bounded() {
        let mut x = 0x1234_5678u32;
        let data: Vec<u8> = (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        assert!(decompress(&data, 65_536).len() <= 65_536);
    }
}
