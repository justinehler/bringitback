//! A safe, bounds-checked LZVN decoder (used inside LZFSE `bvxn` blocks).

use super::{slice, CorruptExt, Error, Result};

/// Decodes an LZVN stream into at most `expected_len` bytes (alias of
/// [`lzvn_decode`]); callers needing an exact size compare the length.
pub fn decode(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    lzvn_decode(src, expected_len)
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
    fn literals_and_matches() {
        // 0xE4 "abcd" -> "abcd"; sml_d (M=4, D=4) -> "abcd"; sml_m 0xF2 (M=2) -> "ab".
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
        assert_eq!(lzvn_decode(&src, 10).unwrap(), b"abcdabcdab");
        assert!(lzvn_decode(&src[..5], 10).is_err());
    }

    #[test]
    fn garbage_never_panics() {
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
        }
    }
}
