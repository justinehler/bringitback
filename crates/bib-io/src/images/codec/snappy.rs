//! Snappy decoder: the raw block format (AFF4 `http://code.google.com/p/snappy/` chunks,
//! as written by Evimetry and pyaff4) and the framing format (`sNaPpY` stream).
//!
//! A raw block starts with the uncompressed length as a little-endian base-128 varint,
//! followed by elements whose tag byte's low two bits select a literal (`00`) or a copy
//! with a 1-, 2- or 4-byte offset (`01`, `10`, `11`).

use super::lz4::copy_back;
use super::{CorruptExt, Error, Result};

const STREAM_ID: &[u8; 10] = b"\xff\x06\x00\x00sNaPpY";

/// Decodes `src`, which is either a raw Snappy block or a framed Snappy stream, into at
/// most `max_len` bytes.
pub(crate) fn decode(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    if src.starts_with(STREAM_ID) {
        decode_framed(src, max_len)
    } else {
        decode_block(src, max_len)
    }
}

fn varint(src: &[u8], i: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    for shift in (0..35).step_by(7) {
        let b = *src
            .get(*i)
            .ok_or_else(|| Error::corrupt("Snappy length varint truncated"))?;
        *i += 1;
        v |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(Error::corrupt("Snappy length varint too long"))
}

/// Decodes one raw Snappy block into at most `max_len` bytes.
pub(crate) fn decode_block(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut i = 0usize;
    let declared = varint(src, &mut i)?;
    let declared = usize::try_from(declared)
        .ok()
        .filter(|&d| d <= max_len)
        .ok_or_else(|| {
            Error::corrupt(format!(
                "Snappy block declares {declared} bytes (limit {max_len})"
            ))
        })?;
    let mut out: Vec<u8> = Vec::with_capacity(declared);
    let byte = |pos: usize| -> Result<usize> {
        src.get(pos)
            .map(|&b| usize::from(b))
            .ok_or_else(|| Error::corrupt("Snappy element truncated"))
    };
    while i < src.len() {
        let tag = byte(i)?;
        i += 1;
        let (len, offset) = match tag & 3 {
            0 => {
                let mut len = tag >> 2;
                if len >= 60 {
                    let extra = len - 59;
                    let raw = super::slice(src, i, extra, "Snappy literal length")?;
                    len = raw
                        .iter()
                        .rev()
                        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
                    i += extra;
                }
                let len = len.saturating_add(1);
                if out.len().saturating_add(len) > declared {
                    return Err(Error::corrupt("Snappy literal overruns the block"));
                }
                out.extend_from_slice(super::slice(src, i, len, "Snappy literal")?);
                i += len;
                continue;
            }
            1 => {
                let len = 4 + ((tag >> 2) & 7);
                let off = ((tag >> 5) << 8) | byte(i)?;
                i += 1;
                (len, off)
            }
            2 => {
                let off = usize::from(super::u16_at(src, i, "Snappy copy offset")?);
                i += 2;
                (1 + (tag >> 2), off)
            }
            _ => {
                let off = super::u32_at(src, i, "Snappy copy offset")? as usize;
                i += 4;
                (1 + (tag >> 2), off)
            }
        };
        if offset == 0 || offset > out.len() {
            return Err(Error::corrupt(format!(
                "Snappy copy offset {offset} outside the {} bytes decoded so far",
                out.len()
            )));
        }
        if out.len() + len > declared {
            return Err(Error::corrupt("Snappy copy overruns the block"));
        }
        copy_back(&mut out, offset, len);
    }
    if out.len() != declared {
        return Err(Error::corrupt(format!(
            "Snappy block produced {} of its {declared} bytes",
            out.len()
        )));
    }
    Ok(out)
}

/// Decodes a framed Snappy stream (CRCs are not verified: the AFF4 container carries its
/// own hashes).
fn decode_framed(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        let head = super::slice(src, i, 4, "Snappy frame header")?;
        let kind = head.first().copied().unwrap_or(0);
        let len = head
            .get(1..4)
            .unwrap_or_default()
            .iter()
            .rev()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        let body = super::slice(src, i + 4, len, "Snappy frame")?;
        i += 4 + len;
        let room = max_len - out.len();
        match kind {
            0x00 => {
                let block = body
                    .get(4..)
                    .ok_or_else(|| Error::corrupt("Snappy frame without CRC"))?;
                out.extend(decode_block(block, room)?);
            }
            0x01 => {
                let data = body
                    .get(4..)
                    .ok_or_else(|| Error::corrupt("Snappy frame without CRC"))?;
                if data.len() > room {
                    return Err(Error::corrupt("Snappy stream exceeds the chunk size"));
                }
                out.extend_from_slice(data);
            }
            0xFF => {
                if body != STREAM_ID.get(4..).unwrap_or_default() {
                    return Err(Error::corrupt("bad Snappy stream identifier"));
                }
            }
            0x80..=0xFE => {} // padding and skippable chunks
            k => {
                return Err(Error::corrupt(format!(
                    "reserved unskippable Snappy chunk type {k:#04x}"
                )))
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn handcrafted_block() {
        // Length 11; literal "abc"; copy-1 len 4 off 3 ("abca"); copy-2 len 4 off 1 ("aaaa").
        let block = [11, 0x08, b'a', b'b', b'c', 0x01, 3, 0x0E, 1, 0];
        assert_eq!(decode_block(&block, 64).unwrap(), b"abcabcaaaaa");
        // Extended literal length (tag 60 => one length byte, value + 1).
        let mut b = vec![70, 60 << 2, 69];
        b.extend_from_slice(&[9u8; 70]);
        assert_eq!(decode_block(&b, 100).unwrap(), vec![9u8; 70]);
        // copy-4.
        let b4 = [5, 0x00, b'z', 0x0F, 1, 0, 0, 0];
        assert_eq!(decode_block(&b4, 64).unwrap(), b"zzzzz");
    }

    #[test]
    fn framed_stream() {
        let block = [3u8, 0x08, b'x', b'y', b'z'];
        let mut s = STREAM_ID.to_vec();
        s.extend_from_slice(&[0x00, (4 + block.len()) as u8, 0, 0, 0, 0, 0, 0]);
        s.extend_from_slice(&block);
        s.extend_from_slice(&[0x01, 6, 0, 0, 0, 0, 0, 0, b'!', b'?']);
        s.extend_from_slice(&[0xFE, 2, 0, 0, 0, 0]);
        assert_eq!(decode(&s, 64).unwrap(), b"xyz!?");
        // Unskippable reserved chunk.
        let mut bad = STREAM_ID.to_vec();
        bad.extend_from_slice(&[0x02, 0, 0, 0]);
        assert!(decode(&bad, 64).is_err());
        // Exceeding the bound.
        assert!(decode(&s, 4).is_err());
    }

    #[test]
    fn hostile_blocks_fail_cleanly() {
        for bad in [
            &[][..],
            &[0x80][..],                            // varint truncated
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1][..], // varint too long
            &[5, 0x08, b'a'][..],                   // literal truncated
            &[4, 0x01, 1][..],                      // copy before any output
            &[8, 0x00, b'a', 0x0D, 9][..],          // offset beyond output
            &[2, 0x00, b'a'][..],                   // short output
            &[1, 0x04, b'a', b'b'][..],             // literal overruns
            &[3, 0xF0][..],                         // extended length truncated
        ] {
            assert!(decode_block(bad, 1 << 20).is_err(), "{bad:?}");
        }
        // Declared length above the bound is refused before allocating.
        assert!(decode_block(&[0xFF, 0xFF, 0xFF, 0x7F], 1 << 20).is_err());
    }
}
