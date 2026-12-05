//! Decompression of bcachefs data extents: LZ4 (raw block), gzip (raw deflate) and
//! zstd (a 4-byte little-endian compressed length, then a zstd frame).

use std::io::Read;

use crate::values::compression;

const MAX_ZSTD_WINDOW: u64 = 1 << 27;

/// Raw LZ4 block decompression, producing at most `max_out` bytes.
pub fn lz4_block(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(max_out.min(1 << 24));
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
        if i >= src.len() || out.len() == max_out {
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

fn zstd(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let len = src
        .get(..4)
        .and_then(|h| <[u8; 4]>::try_from(h).ok())
        .map(u32::from_le_bytes)
        .ok_or("zstd: short extent")? as usize;
    let mut body = src
        .get(4..4usize.saturating_add(len))
        .ok_or("zstd: compressed length exceeds extent")?;
    let dec =
        ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut body, MAX_ZSTD_WINDOW)
            .map_err(|e| format!("zstd: {e}"))?;
    let mut out = Vec::new();
    dec.take(max_out as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("zstd: {e}"))?;
    Ok(out)
}

fn gzip(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    match miniz_oxide::inflate::decompress_to_vec_with_limit(src, max_out) {
        Ok(v) => Ok(v),
        Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => Ok(e.output),
        Err(_) => match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(src, max_out) {
            Ok(v) => Ok(v),
            Err(e) => Err(format!("gzip: {:?}", e.status)),
        },
    }
}

/// Decompresses an extent compressed with `codec` to at most `max_out` bytes.
pub fn decompress(codec: u8, src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    match codec {
        compression::NONE | compression::INCOMPRESSIBLE => Ok(src
            .get(..max_out.min(src.len()))
            .unwrap_or_default()
            .to_vec()),
        compression::LZ4 | compression::LZ4_OLD => lz4_block(src, max_out),
        compression::GZIP => gzip(src, max_out),
        compression::ZSTD => zstd(src, max_out),
        c => Err(format!("unknown compression type {c}")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codecs() {
        // "abcabcabcabc" as LZ4: 3 literals then a 9-byte match at offset 3.
        let lz = [0x35, b'a', b'b', b'c', 3, 0];
        assert_eq!(lz4_block(&lz, 64).unwrap(), b"abcabcabcabc");
        assert!(lz4_block(&lz, 5).is_err());
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        let d = miniz_oxide::deflate::compress_to_vec(&data, 6);
        assert_eq!(decompress(compression::GZIP, &d, 5000).unwrap(), data);
        assert!(decompress(9, &d, 10).is_err());
    }
}
