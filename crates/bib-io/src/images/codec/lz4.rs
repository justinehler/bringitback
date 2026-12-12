//! LZ4 block format decoder (AFF4 `https://code.google.com/p/lz4/` chunks).
//!
//! A block is a series of sequences. Each starts with a token byte: the high nibble is
//! the literal count and the low nibble the match length minus 4; a nibble of 15 is
//! extended by following bytes until one is not 255. The literals follow, then (except in
//! the last sequence) a 2-byte little-endian back-reference offset and the match
//! extension bytes. Matches may overlap the bytes they produce.

use super::{CorruptExt, Error, Result};

/// Reads an LZ4 length extension starting at `*i`, adding it to `base`.
fn extended(src: &[u8], i: &mut usize, mut base: usize, max: usize) -> Result<usize> {
    loop {
        let b = *src
            .get(*i)
            .ok_or_else(|| Error::corrupt("LZ4 length extension truncated"))?;
        *i += 1;
        base = base.saturating_add(usize::from(b));
        if base > max {
            return Err(Error::corrupt("LZ4 length exceeds the output size"));
        }
        if b != 255 {
            return Ok(base);
        }
    }
}

/// Decodes one LZ4 block into at most `max_len` bytes.
pub(crate) fn decode_block(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(max_len.min(src.len().saturating_mul(4)));
    let mut i = 0usize;
    if src.is_empty() {
        return Err(Error::corrupt("empty LZ4 block"));
    }
    while i < src.len() {
        let token = usize::from(src.get(i).copied().unwrap_or(0));
        i += 1;
        let mut lit = token >> 4;
        if lit == 15 {
            lit = extended(src, &mut i, lit, max_len)?;
        }
        let bytes = super::slice(src, i, lit, "LZ4 literals")?;
        if out.len() + lit > max_len {
            return Err(Error::corrupt("LZ4 output exceeds the chunk size"));
        }
        out.extend_from_slice(bytes);
        i += lit;
        if i == src.len() {
            break; // The last sequence carries literals only.
        }
        let offset = usize::from(super::u16_at(src, i, "LZ4 match offset")?);
        i += 2;
        let mut len = token & 15;
        if len == 15 {
            len = extended(src, &mut i, len, max_len)?;
        }
        let len = len + 4;
        if offset == 0 || offset > out.len() {
            return Err(Error::corrupt(format!(
                "LZ4 match offset {offset} outside the {} bytes decoded so far",
                out.len()
            )));
        }
        if out.len() + len > max_len {
            return Err(Error::corrupt("LZ4 output exceeds the chunk size"));
        }
        copy_back(&mut out, offset, len);
    }
    Ok(out)
}

/// Appends `len` bytes copied from `offset` bytes back (the ranges may overlap).
/// The caller has checked `1 <= offset <= out.len()`.
pub(crate) fn copy_back(out: &mut Vec<u8>, offset: usize, len: usize) {
    let start = out.len() - offset;
    if offset >= len {
        out.extend_from_within(start..start + len);
    } else {
        for k in 0..len {
            let b = out.get(start + k).copied().unwrap_or(0);
            out.push(b);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The deterministic text compressed into `testdata/sample.lz4block` by the reference
    /// `lz4` CLI (one block extracted from its frame).
    fn sample_text() -> Vec<u8> {
        let mut s = String::new();
        for i in 0..2000u32 {
            s.push_str(&format!(
                "line {i}: the quick brown fox jumps over {} lazy dogs\n",
                (i * i) % 97
            ));
        }
        s.into_bytes()
    }

    #[test]
    fn decodes_reference_lz4_block() {
        let block = include_bytes!("testdata/sample.lz4block");
        let text = sample_text();
        let n = text.len().min(65536);
        assert_eq!(decode_block(block, 65536).unwrap(), text[..n]);
        // Too small an output bound is an error, not a truncation.
        assert!(decode_block(block, 1000).is_err());
    }

    #[test]
    fn handcrafted_sequences() {
        // 1 literal 'a', then match offset 1 length 4+3 (run), then 2 literals.
        let block = [0x13, b'a', 1, 0, 0x20, b'x', b'y'];
        assert_eq!(decode_block(&block, 64).unwrap(), b"aaaaaaaaxy");
        // Extended literal length: 15 + 5 = 20 literals.
        let mut b = vec![0xF0, 5];
        b.extend_from_slice(&[7u8; 20]);
        assert_eq!(decode_block(&b, 64).unwrap(), vec![7u8; 20]);
    }

    #[test]
    fn hostile_blocks_fail_cleanly() {
        for bad in [
            &[][..],
            &[0x10][..],                  // literal truncated
            &[0x10, b'a', 0][..],         // offset truncated
            &[0x10, b'a', 0, 0][..],      // offset 0
            &[0x10, b'a', 5, 0][..],      // offset beyond output
            &[0xF0][..],                  // extension truncated
            &[0xF0, 255, 255, 255][..],   // extension truncated
            &[0x1F, b'a', 1, 0, 255][..], // match extension truncated
        ] {
            assert!(decode_block(bad, 1 << 20).is_err(), "{bad:?}");
        }
        // A run that would exceed the bound.
        assert!(decode_block(&[0x1F, b'a', 1, 0, 255, 255, 10], 300).is_err());
    }
}
