//! LZ4 decoders: the raw block format (AFF4 `https://code.google.com/p/lz4/` chunks,
//! ZFS and bcachefs extents) and the frame format ([`decode_frame`]: modern frames with
//! xxHash32 checks, legacy `lz4 -l` frames and skippable frames).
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
pub fn decode_block(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(max_len.min(src.len().saturating_mul(4)));
    decode_block_into(src, &mut out, max_len)?;
    Ok(out)
}

/// Decodes one LZ4 block, appending to `out`, which may already hold earlier output
/// that matches can refer back to (linked frame blocks, 64 KiB dictionary). Fails when
/// `out` would grow beyond `max_total` bytes. Returns the number of bytes appended.
pub fn decode_block_into(src: &[u8], out: &mut Vec<u8>, max_total: usize) -> Result<usize> {
    decode_block_with_base(src, out, 0, max_total)
}

/// Like [`decode_block_into`], but matches may only back-reference bytes at or after
/// `base` in `out` (preventing linked blocks in a concatenated frame from referencing an
/// earlier frame's output).
fn decode_block_with_base(
    src: &[u8],
    out: &mut Vec<u8>,
    base: usize,
    max_total: usize,
) -> Result<usize> {
    let start_len = out.len();
    let mut i = 0usize;
    if src.is_empty() {
        return Err(Error::corrupt("empty LZ4 block"));
    }
    while i < src.len() {
        let token = usize::from(src.get(i).copied().unwrap_or(0));
        i += 1;
        let mut lit = token >> 4;
        if lit == 15 {
            lit = extended(src, &mut i, lit, max_total)?;
        }
        let bytes = super::slice(src, i, lit, "LZ4 literals")?;
        if out.len().saturating_add(lit) > max_total {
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
            len = extended(src, &mut i, len, max_total)?;
        }
        let len = len + 4;
        let available = out.len().saturating_sub(base);
        if offset == 0 || offset > available {
            return Err(Error::corrupt(format!(
                "LZ4 match offset {offset} outside the {available} bytes decoded so far"
            )));
        }
        if out.len().saturating_add(len) > max_total {
            return Err(Error::corrupt("LZ4 output exceeds the chunk size"));
        }
        copy_back(out, offset, len);
    }
    Ok(out.len() - start_len)
}

/// Magic number of the LZ4 frame format.
pub const FRAME_MAGIC: u32 = 0x184D_2204;
/// Magic number of the legacy LZ4 frame format (`lz4 -l`, Linux kernel images).
pub const LEGACY_MAGIC: u32 = 0x184C_2102;
/// Largest block of the legacy format (8 MiB).
const LEGACY_BLOCK: usize = 8 << 20;

/// Decodes a complete LZ4 frame stream (one or more concatenated frames, skippable
/// frames skipped, legacy frames accepted) into at most `max_len` bytes. Frame-header,
/// block and content checksums (xxHash32) are verified when present.
pub fn decode_frame(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos < src.len() {
        frames += 1;
        if frames > 1 << 16 {
            return Err(Error::corrupt("too many LZ4 frames"));
        }
        let magic = super::u32_at(src, pos, "LZ4 frame magic")?;
        pos += 4;
        if magic == LEGACY_MAGIC {
            pos = legacy_frame(src, pos, &mut out, max_len)?;
        } else if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            let n = super::u32_at(src, pos, "LZ4 skippable frame")? as usize;
            pos = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(n))
                .filter(|&p| p <= src.len())
                .ok_or_else(|| Error::corrupt("LZ4 skippable frame truncated"))?;
        } else if magic == FRAME_MAGIC {
            pos = frame(src, pos, &mut out, max_len)?;
        } else if frames > 1
            && src
                .get(pos - 4..)
                .is_some_and(|r| r.iter().all(|&b| b == 0))
        {
            break; // zero padding after the last frame
        } else {
            return Err(Error::corrupt(format!("bad LZ4 frame magic {magic:#010x}")));
        }
    }
    Ok(out)
}

/// One modern frame starting after its magic at `pos`; returns the position after it.
fn frame(src: &[u8], mut pos: usize, out: &mut Vec<u8>, max_len: usize) -> Result<usize> {
    let flg = *src
        .get(pos)
        .ok_or_else(|| Error::corrupt("LZ4 frame descriptor truncated"))?;
    let bd = *src
        .get(pos + 1)
        .ok_or_else(|| Error::corrupt("LZ4 frame descriptor truncated"))?;
    if flg >> 6 != 1 {
        return Err(Error::corrupt(format!("LZ4 frame version {}", flg >> 6)));
    }
    let independent = flg & 0x20 != 0;
    let block_checksum = flg & 0x10 != 0;
    let has_size = flg & 0x08 != 0;
    let content_checksum = flg & 0x04 != 0;
    let has_dict = flg & 0x01 != 0;
    let block_max: usize = match (bd >> 4) & 7 {
        4 => 64 << 10,
        5 => 256 << 10,
        6 => 1 << 20,
        7 => 4 << 20,
        n => return Err(Error::corrupt(format!("LZ4 block maximum size code {n}"))),
    };
    let desc_len = 2 + if has_size { 8 } else { 0 } + if has_dict { 4 } else { 0 };
    let desc = super::slice(src, pos, desc_len, "LZ4 frame descriptor")?;
    let hc = *src
        .get(pos + desc_len)
        .ok_or_else(|| Error::corrupt("LZ4 frame header checksum truncated"))?;
    if ((crate::checksum::xxhash32(desc, 0) >> 8) & 0xFF) as u8 != hc {
        return Err(Error::corrupt("LZ4 frame header checksum mismatch"));
    }
    if has_dict {
        return Err(Error::corrupt(
            "LZ4 frames with an external dictionary are not supported",
        ));
    }
    let content_size = if has_size {
        Some(super::u64_at(src, pos + 2, "LZ4 content size")?)
    } else {
        None
    };
    pos += desc_len + 1;
    let frame_start = out.len();
    loop {
        let word = super::u32_at(src, pos, "LZ4 block size")?;
        pos += 4;
        if word == 0 {
            break; // end mark
        }
        let stored = word & 0x8000_0000 != 0;
        let n = (word & 0x7FFF_FFFF) as usize;
        if n > block_max {
            return Err(Error::corrupt(format!(
                "LZ4 block of {n} bytes exceeds the frame's {block_max}-byte maximum"
            )));
        }
        let data = super::slice(src, pos, n, "LZ4 block")?;
        pos += n;
        if block_checksum {
            let c = super::u32_at(src, pos, "LZ4 block checksum")?;
            pos += 4;
            if c != crate::checksum::xxhash32(data, 0) {
                return Err(Error::corrupt("LZ4 block checksum mismatch"));
            }
        }
        let limit = max_len.min(out.len().saturating_add(block_max));
        if stored {
            if out.len().saturating_add(n) > max_len {
                return Err(Error::corrupt("LZ4 output exceeds the limit"));
            }
            out.extend_from_slice(data);
        } else if independent {
            // Matches must stay inside the block: decode into a fresh buffer.
            let block = decode_block(data, limit.saturating_sub(out.len()))?;
            out.extend_from_slice(&block);
        } else {
            decode_block_with_base(data, out, frame_start, limit)?;
        }
    }
    let produced = (out.len() - frame_start) as u64;
    if content_size.is_some_and(|s| s != produced) {
        return Err(Error::corrupt(format!(
            "LZ4 frame decoded {produced} bytes, header says {}",
            content_size.unwrap_or(0)
        )));
    }
    if content_checksum {
        let c = super::u32_at(src, pos, "LZ4 content checksum")?;
        pos += 4;
        let content = out.get(frame_start..).unwrap_or_default();
        if c != crate::checksum::xxhash32(content, 0) {
            return Err(Error::corrupt("LZ4 content checksum mismatch"));
        }
    }
    Ok(pos)
}

/// A legacy frame starting after its magic at `pos`; returns the position after it.
fn legacy_frame(src: &[u8], mut pos: usize, out: &mut Vec<u8>, max_len: usize) -> Result<usize> {
    while pos + 4 <= src.len() {
        let n = super::u32_at(src, pos, "LZ4 legacy block size")?;
        if n == LEGACY_MAGIC || n == FRAME_MAGIC || n == 0 {
            break; // the next frame (or padding) starts here
        }
        pos += 4;
        let n = n as usize;
        if n > lz4_bound(LEGACY_BLOCK) {
            return Err(Error::corrupt(format!("LZ4 legacy block of {n} bytes")));
        }
        let data = super::slice(src, pos, n, "LZ4 legacy block")?;
        pos += n;
        let limit = max_len.min(out.len().saturating_add(LEGACY_BLOCK));
        let block = decode_block(data, limit.saturating_sub(out.len()))?;
        out.extend_from_slice(&block);
    }
    Ok(pos)
}

/// Worst-case compressed size of `n` input bytes.
fn lz4_bound(n: usize) -> usize {
    n + n / 255 + 16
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

    fn linked_frame(blocks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
        // Version 01, linked blocks (independent=0), max block 64 KiB.
        let desc = [0x40u8, 0x40u8];
        out.extend_from_slice(&desc);
        let hc = ((crate::checksum::xxhash32(&desc, 0) >> 8) & 0xFF) as u8;
        out.push(hc);
        for b in blocks {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    #[test]
    fn linked_blocks_cannot_back_reference_earlier_concatenated_frame() {
        // Valid intra-frame linked blocks: block 2 references block 1 within the same frame.
        let b1 = [0x40u8, b'a', b'b', b'c', b'd']; // 4 literals "abcd"
        let b2 = [0x00u8, 4, 0]; // 0 literals, match offset 4, len 4 -> "abcd"
        let intra = linked_frame(&[&b1, &b2]);
        assert_eq!(decode_frame(&intra, 1024).unwrap(), b"abcdabcd");

        // Valid concatenated linked frames where frame 2 only references its own bytes.
        let f2_ok = [0x10u8, b'z', 1, 0]; // 1 literal 'z', match offset 1, len 4 -> "zzzzz"
        let mut concat_ok = linked_frame(&[&b1]);
        concat_ok.extend_from_slice(&linked_frame(&[&f2_ok]));
        assert_eq!(decode_frame(&concat_ok, 1024).unwrap(), b"abcdzzzzz");

        // Corrupt concatenated linked frames: frame 2 tries to back-reference into frame 1.
        let mut cross_from_start = linked_frame(&[&b1]);
        cross_from_start.extend_from_slice(&linked_frame(&[&b2]));
        let err = decode_frame(&cross_from_start, 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Even after emitting 1 literal in frame 2, offset 2 reaches into frame 1 and fails.
        let f2_bad = [0x10u8, b'x', 2, 0];
        let mut cross_past_lit = linked_frame(&[&b1]);
        cross_past_lit.extend_from_slice(&linked_frame(&[&f2_bad]));
        let err = decode_frame(&cross_past_lit, 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
