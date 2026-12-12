//! A safe, bounds-checked bzip2 decompressor (DMG chunk type `0x80000006`, `UDBZ` images).
//!
//! Implements the complete format: stream header (`BZh1`..`BZh9`), concatenated streams,
//! per-block symbol maps, MTF-coded selectors, delta-coded Huffman tables, the
//! RUNA/RUNB zero-run coding, inverse move-to-front, the inverse Burrows–Wheeler
//! transform and the final run-length expansion. Block and stream CRCs are verified.
//! Deprecated "randomised" blocks (never produced by bzip2 ≥ 0.9.5) are rejected.

use super::{CorruptExt, Error, Result};
use crate::checksum::Crc32Bzip2 as Crc32Msb;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
const MAX_CODE_LEN: usize = 20;
const GROUP_SIZE: usize = 50;
const MAX_GROUPS: usize = 6;

fn corrupt(what: &str) -> Error {
    Error::corrupt(format!("bzip2: {what}"))
}

/// MSB-first bit reader.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<u32> {
        let byte = self
            .data
            .get(self.pos >> 3)
            .copied()
            .ok_or_else(|| corrupt("stream truncated"))?;
        let b = (byte >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(u32::from(b))
    }

    fn bits(&mut self, n: u32) -> Result<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }

    fn bits48(&mut self) -> Result<u64> {
        let hi = u64::from(self.bits(24)?);
        let lo = u64::from(self.bits(24)?);
        Ok((hi << 24) | lo)
    }

    fn align(&mut self) {
        self.pos = self.pos.saturating_add(7) & !7;
    }

    fn remaining_bytes(&self) -> &[u8] {
        self.data.get(self.pos >> 3..).unwrap_or_default()
    }
}

/// A canonical Huffman decoding table.
struct Huffman {
    max_len: usize,
    count: [u32; MAX_CODE_LEN + 1],
    first_code: [u32; MAX_CODE_LEN + 1],
    first_index: [u32; MAX_CODE_LEN + 1],
    perm: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u32; MAX_CODE_LEN + 1];
        let mut max_len = 0usize;
        for &l in lengths {
            let l = usize::from(l);
            let slot = count
                .get_mut(l)
                .ok_or_else(|| corrupt("code length out of range"))?;
            *slot += 1;
            max_len = max_len.max(l);
        }
        let mut perm = Vec::with_capacity(lengths.len());
        for len in 1..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if usize::from(l) == len {
                    perm.push(u16::try_from(sym).map_err(|_| corrupt("alphabet size"))?);
                }
            }
        }
        let mut first_code = [0u32; MAX_CODE_LEN + 1];
        let mut first_index = [0u32; MAX_CODE_LEN + 1];
        let (mut code, mut index) = (0u32, 0u32);
        for len in 1..=MAX_CODE_LEN {
            let c = count.get(len).copied().unwrap_or(0);
            if let (Some(fc), Some(fi)) = (first_code.get_mut(len), first_index.get_mut(len)) {
                *fc = code;
                *fi = index;
            }
            code = (code + c) << 1;
            index += c;
        }
        Ok(Self {
            max_len,
            count,
            first_code,
            first_index,
            perm,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | bits.bit()?;
            let count = self.count.get(len).copied().unwrap_or(0);
            let first = self.first_code.get(len).copied().unwrap_or(0);
            if count > 0 && code >= first && code - first < count {
                let idx = self.first_index.get(len).copied().unwrap_or(0) + (code - first);
                return self
                    .perm
                    .get(idx as usize)
                    .copied()
                    .ok_or_else(|| corrupt("Huffman symbol"));
            }
        }
        Err(corrupt("invalid Huffman code"))
    }
}

/// Output sink applying the final run-length decoding and the block CRC.
struct Rle1<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
    crc: Crc32Msb,
    last: Option<u8>,
    run: u32,
    expect_count: bool,
}

impl Rle1<'_> {
    fn emit(&mut self, b: u8) -> Result<()> {
        if self.out.len() >= self.limit {
            return Err(corrupt("output exceeds the expected size"));
        }
        self.out.push(b);
        self.crc.update_byte(b);
        Ok(())
    }

    fn push(&mut self, b: u8) -> Result<()> {
        if self.expect_count {
            let last = self.last.unwrap_or(0);
            for _ in 0..b {
                self.emit(last)?;
            }
            self.expect_count = false;
            self.run = 0;
            return Ok(());
        }
        self.emit(b)?;
        if self.last == Some(b) {
            self.run += 1;
        } else {
            self.last = Some(b);
            self.run = 1;
        }
        if self.run == 4 {
            self.expect_count = true;
        }
        Ok(())
    }
}

/// Decompresses one or more concatenated bzip2 streams. Output larger than
/// `expected_len` bytes is treated as corruption.
pub fn decode(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len.min(64 << 20));
    let mut bits = Bits { data: src, pos: 0 };
    let mut streams = 0usize;
    loop {
        let rest = bits.remaining_bytes();
        if streams > 0 && !rest.starts_with(b"BZh") {
            break; // trailing padding after the last stream
        }
        let level = match rest {
            [b'B', b'Z', b'h', l @ b'1'..=b'9', ..] => usize::from(l - b'0'),
            _ => return Err(corrupt("missing BZh stream header")),
        };
        bits.pos += 32;
        let max_block = level * 100_000;
        let mut combined = 0u32;
        loop {
            match bits.bits48()? {
                BLOCK_MAGIC => {
                    let stored = bits.bits(32)?;
                    let crc = decode_block(&mut bits, max_block, &mut out, expected_len)?;
                    if crc != stored {
                        return Err(corrupt("block CRC mismatch"));
                    }
                    combined = combined.rotate_left(1) ^ crc;
                }
                EOS_MAGIC => {
                    if bits.bits(32)? != combined {
                        return Err(corrupt("stream CRC mismatch"));
                    }
                    break;
                }
                _ => return Err(corrupt("bad block magic")),
            }
        }
        bits.align();
        streams += 1;
    }
    Ok(out)
}

fn decode_block(
    bits: &mut Bits<'_>,
    max_block: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<u32> {
    if bits.bit()? != 0 {
        return Err(Error::new(
            std::io::ErrorKind::Unsupported,
            "bzip2: randomised blocks are not supported",
        ));
    }
    let orig_ptr = bits.bits(24)? as usize;

    // Symbol map: which byte values occur in this block.
    let used = bits.bits(16)?;
    let mut seq_to_unseq: Vec<u8> = Vec::with_capacity(256);
    for i in 0..16u32 {
        if used & (0x8000 >> i) != 0 {
            let row = bits.bits(16)?;
            for j in 0..16u32 {
                if row & (0x8000 >> j) != 0 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    if seq_to_unseq.is_empty() {
        return Err(corrupt("empty symbol map"));
    }
    let n_in_use = seq_to_unseq.len();
    let alpha_size = n_in_use + 2;

    let n_groups = bits.bits(3)? as usize;
    if !(2..=MAX_GROUPS).contains(&n_groups) {
        return Err(corrupt("table count out of range"));
    }
    let n_selectors = bits.bits(15)? as usize;
    if n_selectors == 0 {
        return Err(corrupt("no selectors"));
    }
    let mut mtf_groups: Vec<u8> = (0..n_groups as u8).collect();
    let mut selectors: Vec<u8> = Vec::with_capacity(n_selectors);
    for _ in 0..n_selectors {
        let mut j = 0usize;
        while bits.bit()? == 1 {
            j += 1;
            if j >= n_groups {
                return Err(corrupt("selector out of range"));
            }
        }
        let v = mtf_groups.get(j).copied().unwrap_or(0);
        mtf_groups.copy_within(0..j, 1);
        if let Some(first) = mtf_groups.first_mut() {
            *first = v;
        }
        selectors.push(v);
    }

    let mut tables = Vec::with_capacity(n_groups);
    let mut lengths = vec![0u8; alpha_size];
    for _ in 0..n_groups {
        let mut cur = bits.bits(5)? as i32;
        for slot in lengths.iter_mut() {
            loop {
                if !(1..=MAX_CODE_LEN as i32).contains(&cur) {
                    return Err(corrupt("code length out of range"));
                }
                if bits.bit()? == 0 {
                    break;
                }
                if bits.bit()? == 0 {
                    cur += 1;
                } else {
                    cur -= 1;
                }
            }
            *slot = cur as u8;
        }
        tables.push(Huffman::new(&lengths)?);
    }

    // Huffman + RUNA/RUNB + inverse MTF into the BWT block.
    let eob = n_in_use + 1;
    let mut mtf: Vec<u8> = (0..=255u8).take(n_in_use).collect();
    let mut block: Vec<u8> = Vec::with_capacity(max_block.min(1 << 20));
    let mut counts = [0u32; 256];
    let (mut run_len, mut run_bit) = (0usize, 0u32);
    let mut selector_idx = 0usize;
    let mut left_in_group = 0usize;
    loop {
        if left_in_group == 0 {
            selector_idx += 1;
            left_in_group = GROUP_SIZE;
        }
        left_in_group -= 1;
        let table = selectors
            .get(selector_idx - 1)
            .and_then(|&s| tables.get(usize::from(s)))
            .ok_or_else(|| corrupt("ran out of selectors"))?;
        let sym = usize::from(table.decode(bits)?);
        if sym <= 1 {
            if run_bit > 20 {
                return Err(corrupt("zero run too long"));
            }
            run_len += (sym + 1) << run_bit;
            run_bit += 1;
            continue;
        }
        if run_len > 0 {
            let b = mtf
                .first()
                .and_then(|&m| seq_to_unseq.get(usize::from(m)))
                .copied()
                .unwrap_or(0);
            if block.len() + run_len > max_block {
                return Err(corrupt("block larger than declared"));
            }
            block.resize(block.len() + run_len, b);
            if let Some(c) = counts.get_mut(usize::from(b)) {
                *c += run_len as u32;
            }
            run_len = 0;
            run_bit = 0;
        }
        if sym == eob {
            break;
        }
        let idx = sym - 1;
        let v = *mtf
            .get(idx)
            .ok_or_else(|| corrupt("MTF index out of range"))?;
        mtf.copy_within(0..idx, 1);
        if let Some(first) = mtf.first_mut() {
            *first = v;
        }
        let b = seq_to_unseq.get(usize::from(v)).copied().unwrap_or(0);
        if block.len() >= max_block {
            return Err(corrupt("block larger than declared"));
        }
        block.push(b);
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c += 1;
        }
    }
    if orig_ptr >= block.len() {
        return Err(corrupt("origin pointer out of range"));
    }

    // Inverse BWT.
    let mut cftab = [0u32; 256];
    let mut sum = 0u32;
    for (slot, &c) in cftab.iter_mut().zip(counts.iter()) {
        *slot = sum;
        sum += c;
    }
    let mut next = vec![0u32; block.len()];
    for (i, &b) in block.iter().enumerate() {
        let slot = cftab
            .get_mut(usize::from(b))
            .ok_or_else(|| corrupt("BWT table"))?;
        let dst = next
            .get_mut(*slot as usize)
            .ok_or_else(|| corrupt("BWT table"))?;
        *dst = i as u32;
        *slot += 1;
    }
    let mut sink = Rle1 {
        out,
        limit,
        crc: Crc32Msb::new(),
        last: None,
        run: 0,
        expect_count: false,
    };
    let mut pos = next.get(orig_ptr).copied().unwrap_or(0) as usize;
    for _ in 0..block.len() {
        let b = *block.get(pos).ok_or_else(|| corrupt("BWT walk"))?;
        sink.push(b)?;
        pos = next.get(pos).copied().unwrap_or(0) as usize;
    }
    Ok(sink.crc.finish())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;

    /// The deterministic input compressed into `testdata/sample.bz2` (with
    /// `bzip2 -9`): text, long byte runs (exercising the RLE stages) and noise, padded
    /// with zeros to a whole number of 512-byte sectors (so it can be a DMG chunk).
    pub(crate) fn sample_input() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..400u32 {
            v.extend_from_slice(format!("line {i}: BringItBack bzip2 fixture\n").as_bytes());
        }
        v.extend(std::iter::repeat_n(0u8, 3000));
        v.extend(std::iter::repeat_n(b'Z', 257));
        let mut x = 0x2545_F491u32;
        for _ in 0..4000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v.push((x % 7) as u8 + b'a');
        }
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    #[test]
    fn decodes_reference_bzip2_output() {
        let data = sample_input();
        let compressed = include_bytes!("testdata/sample.bz2");
        assert_eq!(decode(compressed, data.len()).unwrap(), data);
        // Two concatenated streams.
        let mut two = compressed.to_vec();
        two.extend_from_slice(compressed);
        let out = decode(&two, data.len() * 2).unwrap();
        assert_eq!(&out[..data.len()], &data[..]);
        assert_eq!(&out[data.len()..], &data[..]);
        // Output limit enforced.
        assert!(decode(compressed, data.len() - 1).is_err());
    }

    #[test]
    fn damaged_streams_fail_cleanly() {
        let compressed = include_bytes!("testdata/sample.bz2");
        assert!(decode(&compressed[..compressed.len() / 2], 1 << 20).is_err());
        assert!(decode(b"BZh9", 10).is_err());
        assert!(decode(b"nope", 10).is_err());
        let mut x = 0x9E37_79B9u32;
        for i in 0..400usize {
            let mut c = compressed.to_vec();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let at = 4 + (x as usize % (c.len() - 4));
            c[at] ^= 1 << (i % 8);
            // Either a clean error or (if the flip hit padding) correct output.
            let _ = decode(&c, 1 << 20);
        }
    }
}
