//! Decompression of bcachefs data extents: LZ4 (raw block), gzip (raw deflate) and
//! zstd (a 4-byte little-endian compressed length, then a zstd frame). LZ4 and zstd
//! are decoded by the bounded decoders of [`bib_io::codec`].

use bib_io::codec::{lz4, zstd};

use crate::values::compression;

/// Length of the LZ4 block at the start of `src` that produces `max_out` bytes.
///
/// bcachefs stores the block padded with zeros to whole sectors and decodes it with
/// `LZ4_decompress_safe_partial`, which stops once the expected output is complete.
/// Only the sequence lengths are walked here (no bytes are produced); the block itself
/// is decoded by [`lz4::decode_block`].
fn lz4_block_len(src: &[u8], max_out: usize) -> usize {
    let mut i = 0usize;
    let mut out = 0usize;
    let ext = |i: &mut usize, mut n: usize| loop {
        let Some(&b) = src.get(*i) else {
            return n;
        };
        *i += 1;
        n = n.saturating_add(usize::from(b));
        if b != 255 {
            return n;
        }
    };
    while let Some(&token) = src.get(i) {
        i += 1;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            lit = ext(&mut i, lit);
        }
        i = i.saturating_add(lit);
        out = out.saturating_add(lit);
        if i >= src.len() || out >= max_out {
            break;
        }
        i = i.saturating_add(2);
        let mut m = usize::from(token & 15);
        if m == 15 {
            m = ext(&mut i, m);
        }
        out = out.saturating_add(m.saturating_add(4));
        if out >= max_out {
            break;
        }
    }
    i.min(src.len())
}

fn zstd_extent(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let len = src
        .get(..4)
        .and_then(|h| <[u8; 4]>::try_from(h).ok())
        .map(u32::from_le_bytes)
        .ok_or("zstd: short extent")? as usize;
    let body = src
        .get(4..4usize.saturating_add(len))
        .ok_or("zstd: compressed length exceeds extent")?;
    zstd::decode(body, max_out).map_err(|e| e.to_string())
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
        compression::LZ4 | compression::LZ4_OLD => {
            let block = src.get(..lz4_block_len(src, max_out)).unwrap_or(src);
            lz4::decode_block(block, max_out).map_err(|e| e.to_string())
        }
        compression::GZIP => gzip(src, max_out),
        compression::ZSTD => zstd_extent(src, max_out),
        c => Err(format!("unknown compression type {c}")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn codecs() {
        // "abcabcabcabc" as LZ4: 3 literals then a 9-byte match at offset 3.
        let lz = [0x35, b'a', b'b', b'c', 3, 0];
        assert_eq!(
            decompress(compression::LZ4, &lz, 64).unwrap(),
            b"abcabcabcabc"
        );
        assert!(decompress(compression::LZ4, &lz, 5).is_err());
        // Sector padding after a complete block is ignored.
        let mut padded = lz.to_vec();
        padded.resize(512, 0);
        assert_eq!(
            decompress(compression::LZ4, &padded, 12).unwrap(),
            b"abcabcabcabc"
        );
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        let d = miniz_oxide::deflate::compress_to_vec(&data, 6);
        assert_eq!(decompress(compression::GZIP, &d, 5000).unwrap(), data);
        assert!(decompress(9, &d, 10).is_err());
        let z = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let mut framed = (z.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&z);
        framed.extend_from_slice(&[0u8; 7]);
        assert_eq!(decompress(compression::ZSTD, &framed, 5000).unwrap(), data);
        assert!(decompress(compression::ZSTD, &framed[..10], 5000).is_err());
    }
}
