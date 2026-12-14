//! Transparent-compression decoders for `EXTENT_DATA`: zlib, LZO and zstd.
//!
//! All decoders are pure safe Rust, bound their output to `max_out` bytes and never
//! panic on hostile input. On damaged input the bytes decoded so far are returned with
//! an error flag, so recovery can still salvage a prefix.

use bib_io::bytes::try_le32 as u32_at;
use bib_io::codec::zstd as zstd_codec;

use crate::structs::Compression;

/// Largest uncompressed size accepted for one extent (Btrfs itself caps compressed
/// extents at 128 KiB; inline extents at one sector).
pub const MAX_DECOMPRESSED: usize = 4 << 20;
/// Largest zstd window accepted (Btrfs writes at most 128 KiB windows).
const MAX_ZSTD_WINDOW: u64 = 8 << 20;

/// Result of decompressing one extent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Decoded bytes (possibly a prefix when `complete` is false).
    pub data: Vec<u8>,
    /// `false` when the input was damaged and decoding stopped early.
    pub complete: bool,
}

/// Decompresses `src` (algorithm `c`) to at most `max_out` bytes. `sectorsize` is the
/// LZO segment alignment.
pub fn decompress(c: Compression, src: &[u8], max_out: usize, sectorsize: u32) -> Decoded {
    let max_out = max_out.min(MAX_DECOMPRESSED);
    // Defence in depth: third-party decoders must not take the scan down.
    let r = std::panic::catch_unwind(|| match c {
        Compression::None => Decoded {
            data: src
                .get(..max_out.min(src.len()))
                .unwrap_or_default()
                .to_vec(),
            complete: true,
        },
        Compression::Zlib => zlib(src, max_out),
        Compression::Lzo => lzo_btrfs(src, max_out, sectorsize as usize),
        Compression::Zstd => zstd(src, max_out),
        Compression::Unknown(_) => Decoded {
            data: Vec::new(),
            complete: false,
        },
    });
    r.unwrap_or(Decoded {
        data: Vec::new(),
        complete: false,
    })
}

fn zlib(src: &[u8], max_out: usize) -> Decoded {
    match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(src, max_out) {
        Ok(data) => Decoded {
            data,
            complete: true,
        },
        Err(e) => {
            // Raw deflate without the zlib wrapper is accepted as a fallback.
            if let Ok(data) = miniz_oxide::inflate::decompress_to_vec_with_limit(src, max_out) {
                return Decoded {
                    data,
                    complete: true,
                };
            }
            let full = e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput;
            Decoded {
                data: e.output,
                complete: full,
            }
        }
    }
}

/// zstd via [`bib_io::codec::zstd`]: output beyond `max_out` (the extent's
/// `ram_bytes`) is cut off without making the extent incomplete.
fn zstd(src: &[u8], max_out: usize) -> Decoded {
    let p = zstd_codec::decode_partial(src, max_out.saturating_add(1), MAX_ZSTD_WINDOW);
    let mut data = p.data;
    let complete = p.complete || data.len() > max_out;
    data.truncate(max_out);
    Decoded { data, complete }
}

/// Btrfs LZO framing: a 4-byte total length, then segments of
/// `[len: u32 LE][LZO1X data]`, each decompressing to at most one sector; a segment
/// header never straddles a sector boundary (the gap is zero padding).
fn lzo_btrfs(src: &[u8], max_out: usize, sectorsize: usize) -> Decoded {
    let sector = if sectorsize >= 4096 && sectorsize.is_power_of_two() {
        sectorsize
    } else {
        4096
    };
    let mut out = Vec::new();
    let Some(total) = u32_at(src, 0) else {
        return Decoded {
            data: out,
            complete: false,
        };
    };
    let declared = total as usize;
    // The kernel rejects a header shorter than itself or longer than the extent
    // (`-EUCLEAN`): a zeroed or truncated extent must not look like a finished one.
    let mut complete = declared >= 4 && declared <= src.len();
    let total = declared.min(src.len());
    let mut pos = 4usize;
    while pos < total && out.len() < max_out {
        let room = sector - pos % sector;
        if room < 4 {
            pos += room;
            continue;
        }
        let Some(seg_len) = u32_at(src, pos) else {
            complete = false;
            break;
        };
        pos += 4;
        let seg_len = seg_len as usize;
        if seg_len == 0 {
            // A zero-length segment before the expected output length is reached
            // (the loop guard) means the rest of the extent was zeroed or truncated.
            complete = false;
            break;
        }
        let Some(seg) = src.get(pos..pos.saturating_add(seg_len)) else {
            complete = false;
            break;
        };
        let want = sector.min(max_out - out.len());
        match lzo1x_decompress(seg, want) {
            Ok(d) => out.extend_from_slice(&d),
            Err(partial) => {
                out.extend_from_slice(&partial);
                complete = false;
                break;
            }
        }
        pos += seg_len;
    }
    out.truncate(max_out);
    Decoded {
        data: out,
        complete,
    }
}

/// Decompresses one LZO1X stream (the format of `lzo1x_1_compress`) into at most
/// `max_out` bytes. On error the bytes decoded so far are returned in `Err`.
pub fn lzo1x_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, Vec<u8>> {
    let mut d = Lzo {
        src,
        ip: 0,
        out: Vec::with_capacity(max_out.min(1 << 20)),
        max_out,
    };
    match d.run() {
        Some(true) => Ok(d.out),
        _ => Err(d.out),
    }
}

struct Lzo<'a> {
    src: &'a [u8],
    ip: usize,
    out: Vec<u8>,
    max_out: usize,
}

enum Step {
    Literals(usize),
    Instruction,
}

impl Lzo<'_> {
    fn byte(&mut self) -> Option<usize> {
        let b = self.src.get(self.ip).copied()?;
        self.ip += 1;
        Some(usize::from(b))
    }

    fn le16(&mut self) -> Option<usize> {
        let lo = self.byte()?;
        let hi = self.byte()?;
        Some(lo | (hi << 8))
    }

    /// Length extension: each zero byte adds 255, then the final non-zero byte.
    fn ext(&mut self) -> Option<usize> {
        let mut n = 0usize;
        loop {
            let b = self.byte()?;
            if b != 0 {
                return n.checked_add(b);
            }
            n = n.checked_add(255)?;
            if n > 1 << 24 {
                return None;
            }
        }
    }

    fn literals(&mut self, n: usize) -> Option<()> {
        let s = self.src.get(self.ip..self.ip.checked_add(n)?)?;
        if self.out.len() + n > self.max_out {
            return None;
        }
        self.out.extend_from_slice(s);
        self.ip += n;
        Some(())
    }

    fn copy_match(&mut self, dist: usize, len: usize) -> Option<()> {
        if dist == 0 || dist > self.out.len() || self.out.len() + len > self.max_out {
            return None;
        }
        let start = self.out.len() - dist;
        for i in 0..len {
            let b = *self.out.get(start + i)?;
            self.out.push(b);
        }
        Some(())
    }

    /// `Some(true)` at a clean end-of-stream marker.
    fn run(&mut self) -> Option<bool> {
        let mut state = 0usize;
        let first = usize::from(*self.src.first()?);
        let mut step = if first > 17 {
            self.ip = 1;
            let t = first - 17;
            if t < 4 {
                state = t;
            }
            Step::Literals(t)
        } else {
            Step::Instruction
        };
        loop {
            if let Step::Literals(n) = step {
                self.literals(n)?;
                if n >= 4 {
                    state = 4;
                }
                step = Step::Instruction;
                continue;
            }
            let t = self.byte()?;
            let (dist, len, next);
            if t < 16 {
                if state == 0 {
                    let n = if t == 0 { 15 + self.ext()? } else { t };
                    step = Step::Literals(n + 3);
                    state = 4;
                    continue;
                } else if state != 4 {
                    next = t & 3;
                    dist = 1 + (t >> 2) + (self.byte()? << 2);
                    len = 2;
                } else {
                    next = t & 3;
                    dist = 1 + 0x800 + (t >> 2) + (self.byte()? << 2);
                    len = 3;
                }
            } else if t >= 64 {
                next = t & 3;
                dist = 1 + ((t >> 2) & 7) + (self.byte()? << 3);
                len = (t >> 5) + 1;
            } else if t >= 32 {
                let l = if t & 31 == 0 {
                    31 + self.ext()?
                } else {
                    t & 31
                };
                len = l + 2;
                let v = self.le16()?;
                dist = 1 + (v >> 2);
                next = v & 3;
            } else {
                let l = if t & 7 == 0 { 7 + self.ext()? } else { t & 7 };
                len = l + 2;
                let v = self.le16()?;
                let d = ((t & 8) << 11) + (v >> 2);
                if d == 0 {
                    return Some(len == 3);
                }
                dist = d + 0x4000;
                next = v & 3;
            }
            self.copy_match(dist, len)?;
            state = next;
            step = if next > 0 {
                Step::Literals(next)
            } else {
                Step::Instruction
            };
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A literal-only LZO1X stream (valid for any input of 19 bytes or more).
    pub(crate) fn lzo_literal_stream(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if data.len() <= 238 && !data.is_empty() && data.len() >= 4 {
            out.push(17 + data.len() as u8);
        } else {
            assert!(data.len() >= 19);
            out.push(0);
            let rest = data.len() - 18;
            let k = (rest - 1) / 255;
            out.extend(std::iter::repeat_n(0u8, k));
            out.push((rest - 255 * k) as u8);
        }
        out.extend_from_slice(data);
        out.extend_from_slice(&[0x11, 0, 0]);
        out
    }

    #[test]
    fn lzo_literals_and_matches() {
        for n in [4usize, 19, 200, 238, 239, 273, 274, 4096] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
            assert_eq!(
                lzo1x_decompress(&lzo_literal_stream(&data), 1 << 20).unwrap(),
                data,
                "n={n}"
            );
        }
        // "abcd" + M3 match (len 8, distance 4) + M2 match (len 3, distance 2) + end.
        let stream = [
            21,
            b'a',
            b'b',
            b'c',
            b'd',
            32 | 6,
            3 << 2,
            0,
            0x40 | (1 << 2),
            0,
            0x11,
            0,
            0,
        ];
        assert_eq!(
            lzo1x_decompress(&stream, 100).unwrap(),
            b"abcdabcdabcdcdc".to_vec()
        );
        // Truncated / hostile streams return errors, never panic.
        for cut in 0..stream.len() {
            let _ = lzo1x_decompress(&stream[..cut], 100);
        }
        assert!(lzo1x_decompress(&[0x20, 0, 0], 100).is_err());
        assert!(lzo1x_decompress(&stream, 5).is_err());
    }

    #[test]
    fn btrfs_lzo_framing() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 13) as u8).collect();
        let mut framed = vec![0u8; 4];
        for seg in data.chunks(4096) {
            let s = lzo_literal_stream(seg);
            let room = 4096 - framed.len() % 4096;
            if room < 4 {
                framed.extend(std::iter::repeat_n(0u8, room));
            }
            framed.extend_from_slice(&(s.len() as u32).to_le_bytes());
            framed.extend_from_slice(&s);
        }
        let total = framed.len() as u32;
        framed[..4].copy_from_slice(&total.to_le_bytes());
        let d = decompress(Compression::Lzo, &framed, data.len(), 4096);
        assert!(d.complete);
        assert_eq!(d.data, data);
    }

    /// Frames `data` the way Btrfs LZO does (4 KiB sectors).
    fn lzo_frame(data: &[u8]) -> Vec<u8> {
        let mut framed = vec![0u8; 4];
        for seg in data.chunks(4096) {
            let s = lzo_literal_stream(seg);
            let room = 4096 - framed.len() % 4096;
            if room < 4 {
                framed.extend(std::iter::repeat_n(0u8, room));
            }
            framed.extend_from_slice(&(s.len() as u32).to_le_bytes());
            framed.extend_from_slice(&s);
        }
        let total = framed.len() as u32;
        framed[..4].copy_from_slice(&total.to_le_bytes());
        framed
    }

    #[test]
    fn damaged_lzo_framing_is_incomplete() {
        let data: Vec<u8> = (0..12_288u32).map(|i| (i % 13) as u8).collect();
        let framed = lzo_frame(&data);
        assert!(decompress(Compression::Lzo, &framed, data.len(), 4096).complete);

        // A zero-length segment header (the rest of the extent zeroed) before the
        // expected output length is reached: a prefix, never a finished extent.
        let first = u32::from_le_bytes(framed[4..8].try_into().unwrap()) as usize;
        let mut zeroed = framed.clone();
        zeroed[8 + first..].fill(0);
        let d = decompress(Compression::Lzo, &zeroed, data.len(), 4096);
        assert!(!d.complete);
        assert_eq!(d.data, data[..4096]);

        // A fully zeroed extent (total length 0) and headers shorter than themselves.
        for total in [0u32, 1, 3] {
            let mut z = vec![0u8; framed.len()];
            z[..4].copy_from_slice(&total.to_le_bytes());
            let d = decompress(Compression::Lzo, &z, data.len(), 4096);
            assert!(!d.complete, "total={total}");
            assert!(d.data.is_empty());
        }

        // A declared length beyond the extent (truncated on disk) is incomplete even
        // when the cut lands exactly on a segment boundary.
        let cut = 8 + first;
        let d = decompress(Compression::Lzo, &framed[..cut], data.len(), 4096);
        assert!(!d.complete);

        // A legitimately short final extent (Btrfs compresses up to i_size, so the
        // stream may end before `ram_bytes`) still counts as complete.
        let short = &data[..5000];
        let d = decompress(Compression::Lzo, &lzo_frame(short), 8192, 4096);
        assert!(d.complete);
        assert_eq!(d.data, short);
    }

    #[test]
    fn damaged_zlib_and_zstd_are_incomplete() {
        let data: Vec<u8> = b"hello btrfs "
            .iter()
            .cycle()
            .take(50_000)
            .copied()
            .collect();
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&data, 6);
        let zs = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        for (c, enc) in [(Compression::Zlib, &z), (Compression::Zstd, &zs)] {
            // Truncated stream.
            let d = decompress(c, &enc[..enc.len() / 2], data.len(), 4096);
            assert!(!d.complete, "{c:?} truncated");
            // Zeroed extent.
            let d = decompress(c, &vec![0u8; enc.len()], data.len(), 4096);
            assert!(!d.complete, "{c:?} zeroed");
        }
        // zlib's Adler-32 trailer catches damage the deflate stream itself tolerates.
        let mut bad = z.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert!(!decompress(Compression::Zlib, &bad, data.len(), 4096).complete);
    }

    #[test]
    fn zlib_and_zstd() {
        let data: Vec<u8> = b"hello btrfs "
            .iter()
            .cycle()
            .take(50_000)
            .copied()
            .collect();
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&data, 6);
        let mut padded = z.clone();
        padded.resize(z.len() + 300, 0);
        let d = decompress(Compression::Zlib, &padded, data.len(), 4096);
        assert_eq!(d.data, data);
        let zs = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let d = decompress(Compression::Zstd, &zs, data.len(), 4096);
        assert!(d.complete);
        assert_eq!(d.data, data);
        // Output is bounded.
        assert_eq!(decompress(Compression::Zstd, &zs, 10, 4096).data.len(), 10);
        // Garbage is handled.
        let g: Vec<u8> = (0..500u32).map(|i| (i * 31) as u8).collect();
        for c in [
            Compression::Zlib,
            Compression::Zstd,
            Compression::Lzo,
            Compression::Unknown(9),
        ] {
            let _ = decompress(c, &g, 1 << 16, 4096);
        }
    }
}
