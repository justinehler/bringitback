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

/// Decompresses LZNT1 `input`, producing at most `limit` bytes. The data ends at an
/// end marker (a zero chunk header) or where `input` ends between chunks (a single
/// zero byte left over is slack, not a chunk).
///
/// # Errors
///
/// [`BibFsError::Corrupt`](bib_fs::BibFsError::Corrupt) when a chunk is damaged (its
/// header or payload runs past the end of `input`, a back-reference points before the
/// start of the chunk, or an uncompressed chunk other than the last holds fewer than
/// 4096 bytes): its bytes are not known, so they are not returned as zeros.
pub fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(limit.min(1 << 20));
    let mut pos = 0usize;
    while out.len() < limit {
        let header = match input.get(pos..pos + 2) {
            Some(h) => u16::from_le_bytes([
                h.first().copied().unwrap_or(0),
                h.get(1).copied().unwrap_or(0),
            ]),
            None if input.get(pos).is_some_and(|&b| b != 0) => {
                return Err(corrupt(format!(
                    "LZNT1 data ends inside the chunk header at byte {pos}"
                )));
            }
            None => break,
        };
        if header == 0 {
            break;
        }
        let size = usize::from(header & 0x0FFF) + 1; // payload bytes
        let Some(payload) = input.get(pos + 2..pos + 2 + size) else {
            return Err(corrupt(format!(
                "LZNT1 chunk at byte {pos} runs past the compressed data"
            )));
        };
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            // An uncompressed chunk stores all 4096 bytes; only the last one of the
            // data may be shorter. A short one with more chunks after it is damage (a
            // compressed chunk whose flag was lost), not data to pad with zeros.
            let next = input.get(pos + 2 + size..pos + 4 + size);
            if size < CHUNK
                && chunk_start + size < limit
                && next.is_some_and(|h| h.iter().any(|&b| b != 0))
            {
                return Err(corrupt(format!(
                    "short uncompressed LZNT1 chunk at byte {pos} is followed by more chunks"
                )));
            }
            out.extend_from_slice(payload);
        } else if !decompress_chunk(payload, &mut out, chunk_start) {
            return Err(corrupt(format!("damaged LZNT1 chunk at byte {pos}")));
        }
        pos += 2 + size;
        // Every chunk but the last decompresses to exactly 4096 bytes.
        let produced = out.len() - chunk_start;
        if produced < CHUNK {
            out.resize(chunk_start + CHUNK, 0);
        }
    }
    out.truncate(limit);
    Ok(out)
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
/// its runs (sorted by VCN). Bytes at or past `initialized` (the valid data length)
/// read as zeros, as Windows returns them, instead of whatever stale data the
/// allocated clusters still hold. Returns the number of bytes read.
#[allow(clippy::too_many_arguments)]
pub fn read_compressed(
    dev: &dyn BlockDevice,
    runs: &[DataRun],
    cluster_size: u32,
    compression_unit: u16,
    size: u64,
    initialized: u64,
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
    let init = initialized.min(size);
    let mut done = 0usize;
    while done < total {
        let pos = offset + done as u64;
        let cu = pos / cu_bytes;
        let within = usize::try_from(pos - cu * cu_bytes).unwrap_or(0);
        let n = (cu_bytes as usize - within).min(total - done);
        let Some(dst) = buf.get_mut(done..done + n) else {
            break;
        };
        dst.fill(0);
        // Valid bytes of this piece: those before the initialized size.
        let valid = usize::try_from(init.saturating_sub(pos))
            .unwrap_or(usize::MAX)
            .min(n);
        if valid == 0 {
            done += n;
            continue;
        }
        let data = read_cu(dev, runs, cs, cu * cu_clusters, cu_clusters)?;
        if let Some(src) = data.get(within..) {
            let m = src.len().min(valid);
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
    // Clusters of the unit an explicit sparse run covers. A VCN no run maps at all
    // (e.g. a lost attribute-list extent) is not sparse: treating it as such would feed
    // a raw unit missing a run to the decompressor and return shifted data plus zeros.
    let mut sparse = 0u64;
    // Runs are sorted by VCN: skip straight to the first one ending after `vcn`
    // instead of rescanning from the start for every compression unit.
    let first = runs.partition_point(|r| r.end_vcn() <= vcn);
    for r in runs.get(first..).unwrap_or_default() {
        if r.vcn >= cu_end {
            break;
        }
        let start = r.vcn.max(vcn);
        let stop = r.end_vcn().min(cu_end);
        if start >= stop {
            continue;
        }
        let Some(lcn) = r.lcn else {
            sparse = sparse.saturating_add(stop - start);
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
    if allocated.saturating_add(sparse) < clusters {
        return Err(corrupt(format!(
            "compression unit at VCN {vcn}: {} of {clusters} clusters unmapped",
            clusters - allocated.saturating_add(sparse)
        )));
    }
    if allocated == 0 {
        Ok(vec![0u8; cu_bytes])
    } else if allocated >= clusters {
        Ok(raw)
    } else {
        decompress(&raw, cu_bytes)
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
        let out = decompress(&input, 12).unwrap();
        assert_eq!(&out, b"abcabcabcabc");
        // Uncompressed chunk followed by the end marker.
        let mut raw = (0x3000u16 | 4095).to_le_bytes().to_vec();
        raw.extend(std::iter::repeat_n(7u8, 4096));
        raw.extend_from_slice(&[0, 0]);
        assert_eq!(decompress(&raw, 10_000).unwrap(), vec![7u8; 4096]);
    }

    #[test]
    fn compressed_read_zero_fills_past_initialized_size() {
        // 512-byte clusters, 16-cluster (8 KiB) compression units, every CU stored
        // raw (fully allocated) in its own run; CU `i` holds byte `i`.
        let cs = 512u32;
        let cu = 16u64;
        let cus = 2000u64;
        let mut img = vec![0u8; (cus * cu) as usize * cs as usize];
        let runs: Vec<DataRun> = (0..cus)
            .map(|i| {
                let lcn = (cus - 1 - i) * cu; // reversed on disk
                let at = (lcn * u64::from(cs)) as usize;
                img[at..at + 8192].fill(i as u8);
                DataRun {
                    vcn: i * cu,
                    clusters: cu,
                    lcn: Some(lcn),
                }
            })
            .collect();
        let dev = bib_io::MemoryBlockDevice::new(img);
        let size = cus * 8192;
        let initialized = 8192 + 1000;

        let mut buf = vec![0xFFu8; 3 * 8192];
        let n = read_compressed(&dev, &runs, cs, 4, size, initialized, 0, &mut buf).unwrap();
        assert_eq!(n, buf.len());
        assert!(buf[..8192].iter().all(|&b| b == 0));
        assert!(buf[8192..9192].iter().all(|&b| b == 1));
        assert!(buf[9192..].iter().all(|&b| b == 0), "stale data past VDL");

        // Fully initialized: the last CU is found through the binary search.
        let mut last = vec![0u8; 8192];
        read_compressed(&dev, &runs, cs, 4, size, size, size - 8192, &mut last).unwrap();
        assert!(last.iter().all(|&b| b == (cus - 1) as u8));
        // Reads wholly past the initialized size never touch the disk.
        read_compressed(
            &dev,
            &runs,
            cs,
            4,
            size,
            initialized,
            size - 8192,
            &mut last,
        )
        .unwrap();
        assert!(last.iter().all(|&b| b == 0));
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
        if let Ok(out) = decompress(&data, 65_536) {
            assert!(out.len() <= 65_536);
        }
    }

    #[test]
    fn damaged_chunks_are_corrupt_not_zeros() {
        // A back-reference as the very first token of a chunk has nothing to copy.
        let token: u16 = 6;
        let mut payload = vec![0b0000_0001u8];
        payload.extend_from_slice(&token.to_le_bytes());
        let header: u16 = 0xB000 | (payload.len() as u16 - 1);
        let mut input = header.to_le_bytes().to_vec();
        input.extend_from_slice(&payload);
        assert!(matches!(
            decompress(&input, 4096),
            Err(bib_fs::BibFsError::Corrupt(_))
        ));
        // A header claiming more payload than there is.
        let mut short = (0xB000u16 | 100).to_le_bytes().to_vec();
        short.extend_from_slice(&[0u8; 10]);
        assert!(matches!(
            decompress(&short, 4096),
            Err(bib_fs::BibFsError::Corrupt(_))
        ));
        // Data ending between chunks is not damage.
        let mut ok = (0x3000u16 | 3).to_le_bytes().to_vec();
        ok.extend_from_slice(b"abcd");
        assert_eq!(&decompress(&ok, 4).unwrap(), b"abcd");
    }

    #[test]
    fn cut_headers_and_short_raw_chunks_are_damage() {
        let corrupt = |input: &[u8], limit: usize| {
            matches!(
                decompress(input, limit),
                Err(bib_fs::BibFsError::Corrupt(_))
            )
        };
        let mut full = (0x3000u16 | 4095).to_le_bytes().to_vec();
        full.extend(std::iter::repeat_n(5u8, 4096));
        // One byte of the next chunk's header left: the stream was cut, not ended.
        let mut cut = full.clone();
        cut.push(0x01);
        assert!(corrupt(&cut, 8192));
        assert!(corrupt(&[0x01], 4096));
        // A single zero byte is slack.
        let mut slack = full.clone();
        slack.push(0);
        assert_eq!(decompress(&slack, 8192).unwrap(), vec![5u8; 4096]);
        // A short uncompressed chunk (a compressed one whose flag was lost) with more
        // chunks after it would shift everything after it: damage, not zero padding.
        let mut short = (0x3000u16 | 99).to_le_bytes().to_vec();
        short.extend(std::iter::repeat_n(9u8, 100));
        let mut shifted = short.clone();
        shifted.extend_from_slice(&full);
        assert!(corrupt(&shifted, 8192));
        // ...unless the output ends inside it, or it is the last chunk.
        assert_eq!(decompress(&shifted, 100).unwrap(), vec![9u8; 100]);
        let mut last = full.clone();
        last.extend_from_slice(&short);
        last.extend_from_slice(&[0, 0, 0xAB]);
        let out = decompress(&last, 8192).unwrap();
        assert_eq!(&out[..4096], &[5u8; 4096][..]);
        assert_eq!(&out[4096..4196], &[9u8; 100][..]);
        assert!(out[4196..].iter().all(|&b| b == 0));
    }

    #[test]
    fn missing_runs_are_corrupt_not_sparse() {
        // 512-byte clusters, 16-cluster (8 KiB) units. Unit 0 is LZNT1-compressed into
        // one cluster followed by an explicit 15-cluster sparse run; unit 1 is stored
        // raw (fully allocated).
        let cs = 512u32;
        let mut img = vec![0u8; 64 * 512];
        // Two compressed 4 KiB chunks of 'z' (a literal, then a back-reference) fit in
        // one cluster.
        let mut c = Vec::new();
        for _ in 0..2 {
            // flags: literal, then a 4095-byte back-reference (offset 1).
            let token: u16 = 4095 - 3; // offset 1 (bits 0 at pos 1), max length 4095
            let mut payload = vec![0b0000_0010u8, b'z'];
            payload.extend_from_slice(&token.to_le_bytes());
            let header: u16 = 0xB000 | (payload.len() as u16 - 1);
            c.extend_from_slice(&header.to_le_bytes());
            c.extend_from_slice(&payload);
        }
        assert_eq!(decompress(&c, 8192).unwrap(), vec![b'z'; 8192]);
        img[..c.len()].copy_from_slice(&c);
        img[512..512 + 8192].fill(b'r'); // raw unit 1 at LCN 1..17
        let dev = bib_io::MemoryBlockDevice::new(img);
        let size = 2 * 8192;
        let good = vec![
            DataRun {
                vcn: 0,
                clusters: 1,
                lcn: Some(0),
            },
            DataRun {
                vcn: 1,
                clusters: 15,
                lcn: None,
            },
            DataRun {
                vcn: 16,
                clusters: 16,
                lcn: Some(1),
            },
        ];
        let mut buf = vec![0u8; size as usize];
        read_compressed(&dev, &good, cs, 4, size, size, 0, &mut buf).unwrap();
        assert!(buf[..8192].iter().all(|&b| b == b'z'));
        assert!(buf[8192..].iter().all(|&b| b == b'r'));

        // The compressed unit's sparse run is missing (a lost attribute-list extent):
        // the gap must not pass for sparse.
        let gap = vec![good[0], good[2]];
        assert!(matches!(
            read_compressed(&dev, &gap, cs, 4, size, size, 0, &mut buf[..8192]),
            Err(bib_fs::BibFsError::Corrupt(_))
        ));
        // A raw unit missing its second half must not be fed to the decompressor
        // (it used to come back as shifted plaintext and zeros, without an error).
        let half = vec![
            good[0],
            good[1],
            DataRun {
                vcn: 16,
                clusters: 8,
                lcn: Some(1),
            },
        ];
        assert!(matches!(
            read_compressed(&dev, &half, cs, 4, size, size, 8192, &mut buf[8192..]),
            Err(bib_fs::BibFsError::Corrupt(_))
        ));
        // A unit with no runs at all is missing, not a hole; an explicit sparse unit
        // still reads as zeros.
        assert!(matches!(
            read_compressed(&dev, &good[..2], cs, 4, size, size, 8192, &mut buf[8192..]),
            Err(bib_fs::BibFsError::Corrupt(_))
        ));
        let hole = vec![
            good[0],
            good[1],
            DataRun {
                vcn: 16,
                clusters: 16,
                lcn: None,
            },
        ];
        buf.fill(0xFF);
        read_compressed(&dev, &hole, cs, 4, size, size, 0, &mut buf).unwrap();
        assert!(buf[8192..].iter().all(|&b| b == 0));
    }
}
