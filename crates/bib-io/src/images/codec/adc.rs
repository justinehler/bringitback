//! Apple Data Compression (ADC), DMG chunk type `0x80000004` (`UDCO` images).
//!
//! ADC is a byte-oriented LZ77 variant. Each opcode byte selects one of:
//!
//! * `1xxxxxxx`: `(x & 0x7F) + 1` literal bytes follow;
//! * `01xxxxxx hi lo`: copy `(x & 0x3F) + 4` bytes from `distance = (hi << 8 | lo) + 1`
//!   bytes back;
//! * `00xxxxyy lo`: copy `((x >> 2) & 0x0F) + 3` bytes from
//!   `distance = (yy << 8 | lo) + 1` bytes back.
//!
//! Copies may overlap the bytes they produce (run-length style).

use super::{CorruptExt, Error, Result};

/// Decodes an ADC stream. Decoding stops once `expected_len` bytes are produced or the
/// input ends; producing more than `expected_len` bytes is treated as corruption.
pub(crate) fn decode(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    let byte = |pos: usize| -> Result<usize> {
        src.get(pos)
            .map(|&b| usize::from(b))
            .ok_or_else(|| Error::corrupt("ADC stream truncated"))
    };
    while i < src.len() && out.len() < expected_len {
        let op = byte(i)?;
        if op & 0x80 != 0 {
            let n = (op & 0x7F) + 1;
            let lit = super::slice(src, i + 1, n, "ADC literal run")?;
            if out.len() + n > expected_len {
                return Err(Error::corrupt("ADC output exceeds the chunk size"));
            }
            out.extend_from_slice(lit);
            i += 1 + n;
            continue;
        }
        let (len, dist, oplen) = if op & 0x40 != 0 {
            ((op & 0x3F) + 4, ((byte(i + 1)? << 8) | byte(i + 2)?) + 1, 3)
        } else {
            (
                ((op >> 2) & 0x0F) + 3,
                (((op & 0x03) << 8) | byte(i + 1)?) + 1,
                2,
            )
        };
        if dist > out.len() {
            return Err(Error::corrupt(format!(
                "ADC match distance {dist} exceeds the {} bytes decoded so far",
                out.len()
            )));
        }
        if out.len() + len > expected_len {
            return Err(Error::corrupt("ADC output exceeds the chunk size"));
        }
        let start = out.len() - dist;
        for k in 0..len {
            let b = out.get(start + k).copied().unwrap_or(0);
            out.push(b);
        }
        i += oplen;
    }
    Ok(out)
}

/// A simple greedy ADC encoder, used to build test fixtures.
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut lits: Vec<u8> = Vec::new();
    let flush = |lits: &mut Vec<u8>, out: &mut Vec<u8>| {
        for chunk in lits.chunks(128) {
            out.push(0x80 | (chunk.len() as u8 - 1));
            out.extend_from_slice(chunk);
        }
        lits.clear();
    };
    let mut i = 0;
    while i < data.len() {
        // Find the longest match within 65536 bytes back.
        let mut best = (0usize, 0usize);
        let lo = i.saturating_sub(65536);
        for start in (lo..i).rev().take(512) {
            let mut l = 0;
            while i + l < data.len() && l < 67 && data[start + l] == data[i + l] {
                l += 1;
            }
            if l > best.0 {
                best = (l, i - start);
            }
        }
        let (len, dist) = best;
        if len >= 4 {
            flush(&mut lits, &mut out);
            let d = dist - 1;
            if len <= 18 && d < 1024 {
                out.push((((len - 3) as u8) << 2) | (d >> 8) as u8);
                out.push(d as u8);
            } else {
                out.push(0x40 | (len - 4) as u8);
                out.push((d >> 8) as u8);
                out.push(d as u8);
            }
            i += len;
        } else {
            lits.push(data[i]);
            i += 1;
        }
    }
    flush(&mut lits, &mut out);
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hand_built_stream() {
        // Literal "abc", then a 2-byte op copying 6 bytes from distance 3, then a 3-byte op
        // copying 4 bytes from distance 1.
        let src = [0x82, b'a', b'b', b'c', 0b0000_1100, 2, 0x40, 0, 0];
        assert_eq!(decode(&src, 13).unwrap(), b"abcabcabccccc");
        assert!(decode(&src, 8).is_err());
        assert!(decode(&[0x00, 0x00], 10).is_err()); // distance before start
        assert!(decode(&[0x85, 1, 2], 10).is_err()); // truncated literal run
    }

    #[test]
    fn encoder_round_trip_and_fuzz() {
        let data: Vec<u8> = (0..20_000u32)
            .map(|i| {
                if i % 1000 < 600 {
                    (i % 7) as u8
                } else {
                    (i * 31 % 251) as u8
                }
            })
            .collect();
        let enc = encode(&data);
        assert!(enc.len() < data.len());
        assert_eq!(decode(&enc, data.len()).unwrap(), data);
        let mut x = 0x1234_5678u32;
        for len in 0..300 {
            let junk: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = decode(&junk, 4096);
        }
    }
}
