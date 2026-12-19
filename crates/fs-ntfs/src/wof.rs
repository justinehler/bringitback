//! WOF (Windows Overlay Filter / CompactOS) system-compressed file decompression.
//!
//! CompactOS / WOF-compressed NTFS files consist of:
//! 1. An unnamed `$DATA` stream (sparse, zero-allocated) whose logical `real_size` is the
//!    file's uncompressed size `U`.
//! 2. A `$REPARSE_POINT` attribute (`0xC0`) with tag `IO_REPARSE_TAG_WOF` (`0x80000017`),
//!    `WofVersion == 1`, `WofProvider == 2` (`WOF_PROVIDER_FILE`), `FileProviderVersion == 1`,
//!    and `FileProviderCompressionAlgorithm` in `0..=3` (`XPRESS4K`, `LZX`, `XPRESS8K`,
//!    `XPRESS16K`).
//! 3. A named `$DATA` alternate data stream `"WofCompressedData"` on the same MFT record
//!    holding a chunk-end offset table (`N - 1` entries of 4 bytes when `U < 4 GiB`, or 8
//!    bytes when `U >= 4 GiB`, relative to the end of the chunk table) followed by `N`
//!    compressed (or verbatim uncompressed) chunks.
//!
//! This module implements pure-Rust `#![forbid(unsafe_code)]` decompressors for both
//! MS-XCA **XPRESS Huffman** (4 KiB / 8 KiB / 16 KiB chunks) and **LZX** (32 KiB chunks).

use crate::attr::WofAlgorithm;
use crate::util::{corrupt, slice, u16_at, u32_at, u64_at, u8_at, Result};

/// Alternate data stream name used by `wof.sys` for compressed payloads.
pub const WOF_STREAM_NAME: &str = "WofCompressedData";
/// Maximum uncompressed chunk size supported (32 KiB for LZX).
pub const MAX_WOF_CHUNK_SIZE: usize = 32 * 1024;
/// Virtual file size constant used by WIM/WOF LZX x86 `0xE8` translation.
pub const LZX_E8_FILESIZE: i32 = 12_000_000;
/// Maximum chunks allowed for a single file (prevents absurd offset-table math on corrupt sizes).
const MAX_CHUNKS: u64 = 1u64 << 30;

// ---------------------------------------------------------------------------
// Canonical Huffman decoder (shared by XPRESS Huffman and LZX)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HuffmanTable {
    max_bits: usize,
    counts: [u32; 17],
    first_code: [u32; 17],
    first_sym: [u32; 17],
    syms: Vec<u16>,
}

impl HuffmanTable {
    fn build(lengths: &[u8], max_bits: usize) -> Result<Self> {
        let max_bits = max_bits.min(16);
        let mut counts = [0u32; 17];
        let mut non_zero = 0u32;
        for &len in lengths {
            let l = usize::from(len);
            if l > max_bits {
                return Err(corrupt(format!(
                    "Huffman code length {l} exceeds {max_bits}"
                )));
            }
            if l > 0 {
                if let Some(c) = counts.get_mut(l) {
                    *c = c.saturating_add(1);
                }
                non_zero = non_zero.saturating_add(1);
            }
        }
        if non_zero == 0 {
            return Ok(Self {
                max_bits,
                counts,
                first_code: [0; 17],
                first_sym: [0; 17],
                syms: Vec::new(),
            });
        }
        // Validate Kraft sum (allow complete tree, or single-symbol tree of length 1).
        let mut kraft: u64 = 0;
        for l in 1..=max_bits {
            let c = u64::from(counts.get(l).copied().unwrap_or(0));
            kraft = kraft.saturating_add(c << (max_bits - l));
        }
        let full = 1u64 << max_bits;
        let single_sym_ok = non_zero == 1 && counts.get(1).copied().unwrap_or(0) == 1;
        if kraft != full && !single_sym_ok {
            return Err(corrupt("invalid canonical Huffman code lengths"));
        }

        let mut first_code = [0u32; 17];
        let mut first_sym = [0u32; 17];
        let mut code = 0u32;
        let mut sym_idx = 0u32;
        for l in 1..=max_bits {
            if let Some(fc) = first_code.get_mut(l) {
                *fc = code;
            }
            if let Some(fs) = first_sym.get_mut(l) {
                *fs = sym_idx;
            }
            let c = counts.get(l).copied().unwrap_or(0);
            code = (code + c) << 1;
            sym_idx += c;
        }

        let mut offsets = first_sym;
        let mut syms = vec![0u16; non_zero as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l == 0 {
                continue;
            }
            if let Some(o) = offsets.get_mut(l) {
                let idx = *o as usize;
                *o += 1;
                if let Some(slot) = syms.get_mut(idx) {
                    *slot = sym as u16;
                }
            }
        }

        Ok(Self {
            max_bits,
            counts,
            first_code,
            first_sym,
            syms,
        })
    }

    /// Decodes one symbol from the MSB-aligned top bits of `bits32`, returning
    /// `(symbol, code_len)`.
    fn decode_msb32(&self, bits32: u32) -> Result<(u16, u32)> {
        if self.syms.is_empty() {
            return Err(corrupt("empty Huffman table"));
        }
        for l in 1..=self.max_bits {
            let c = self.counts.get(l).copied().unwrap_or(0);
            if c == 0 {
                continue;
            }
            let fc = self.first_code.get(l).copied().unwrap_or(0);
            let candidate = bits32 >> (32 - l as u32);
            if candidate >= fc && candidate - fc < c {
                let fs = self.first_sym.get(l).copied().unwrap_or(0);
                let idx = (fs + (candidate - fc)) as usize;
                let sym = self
                    .syms
                    .get(idx)
                    .copied()
                    .ok_or_else(|| corrupt("Huffman symbol index out of range"))?;
                return Ok((sym, l as u32));
            }
        }
        Err(corrupt("unrecognized Huffman codeword"))
    }
}

// ---------------------------------------------------------------------------
// MS-XCA XPRESS Huffman decompressor (4K / 8K / 16K)
// ---------------------------------------------------------------------------

struct XpressBitStream<'a> {
    input: &'a [u8],
    pos: usize,
    bitbuf: u32,
    extra_bits: i32,
}

impl<'a> XpressBitStream<'a> {
    fn new(input: &'a [u8], start: usize) -> Self {
        let mut s = Self {
            input,
            pos: start,
            bitbuf: 0,
            extra_bits: 16,
        };
        let w0 = u32::from(s.read_u16_le_zero());
        let w1 = u32::from(s.read_u16_le_zero());
        s.bitbuf = (w0 << 16) | w1;
        s
    }

    fn read_u16_le_zero(&mut self) -> u16 {
        let v = u16_at(self.input, self.pos).unwrap_or(0);
        if self.pos + 2 <= self.input.len() {
            self.pos += 2;
        } else {
            self.pos = self.input.len();
        }
        v
    }

    fn peek_bits(&self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            self.bitbuf >> (32 - n)
        }
    }

    fn consume_bits(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.bitbuf = self.bitbuf.wrapping_shl(n);
        self.extra_bits -= n as i32;
        if self.extra_bits < 0 {
            let w = u32::from(self.read_u16_le_zero());
            self.bitbuf |= w << ((-self.extra_bits) as u32);
            self.extra_bits += 16;
        }
    }

    fn read_raw_u8(&mut self) -> Result<u8> {
        let b =
            u8_at(self.input, self.pos).ok_or_else(|| corrupt("XPRESS truncated length byte"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_raw_u16(&mut self) -> Result<u16> {
        let v =
            u16_at(self.input, self.pos).ok_or_else(|| corrupt("XPRESS truncated length u16"))?;
        self.pos += 2;
        Ok(v)
    }

    fn read_raw_u32(&mut self) -> Result<u32> {
        let v =
            u32_at(self.input, self.pos).ok_or_else(|| corrupt("XPRESS truncated length u32"))?;
        self.pos += 4;
        Ok(v)
    }
}

/// Decompresses one MS-XCA **XPRESS Huffman** chunk (`XPRESS4K`, `XPRESS8K`, `XPRESS16K`)
/// into exactly `expected_len` bytes.
pub fn decompress_xpress_huffman(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if expected_len > MAX_WOF_CHUNK_SIZE {
        return Err(corrupt(format!(
            "XPRESS chunk size {expected_len} exceeds {MAX_WOF_CHUNK_SIZE}"
        )));
    }
    if input.len() < 256 {
        return Err(corrupt("XPRESS Huffman chunk shorter than 256-byte table"));
    }
    let mut lengths = [0u8; 512];
    for i in 0..256 {
        let b = u8_at(input, i).unwrap_or(0);
        if let Some(lo) = lengths.get_mut(2 * i) {
            *lo = b & 0x0F;
        }
        if let Some(hi) = lengths.get_mut(2 * i + 1) {
            *hi = b >> 4;
        }
    }
    let table = HuffmanTable::build(&lengths, 15)?;
    let mut bs = XpressBitStream::new(input, 256);
    let mut out = Vec::with_capacity(expected_len);

    while out.len() < expected_len {
        let (sym, bits) = table.decode_msb32(bs.bitbuf)?;
        bs.consume_bits(bits);
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let s = sym - 256;
        let mut match_len = usize::from(s & 0x0F);
        let offset_bits = u32::from(s >> 4);
        if match_len == 15 {
            let b = bs.read_raw_u8()?;
            if b == 255 {
                let v = bs.read_raw_u16()?;
                if v == 0 {
                    let v32 = bs.read_raw_u32()?;
                    let m = usize::try_from(v32)
                        .map_err(|_| corrupt("XPRESS 32-bit match length overflow"))?;
                    if m < 15 {
                        return Err(corrupt("XPRESS extended match length < 15"));
                    }
                    match_len = m;
                } else {
                    if v < 15 {
                        return Err(corrupt("XPRESS extended match length < 15"));
                    }
                    match_len = usize::from(v);
                }
            } else {
                match_len = 15 + usize::from(b);
            }
        }
        match_len = match_len.saturating_add(3);

        let extra = bs.peek_bits(offset_bits) as usize;
        bs.consume_bits(offset_bits);
        let offset = (1usize << offset_bits) + extra;
        if offset == 0 || offset > out.len() {
            return Err(corrupt(
                "XPRESS back-reference points before start of chunk",
            ));
        }
        if out.len().saturating_add(match_len) > expected_len {
            return Err(corrupt("XPRESS match overflows expected chunk size"));
        }
        for _ in 0..match_len {
            let b = out
                .get(out.len() - offset)
                .copied()
                .ok_or_else(|| corrupt("XPRESS match copy out of bounds"))?;
            out.push(b);
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// WOF / WIM LZX (32 KiB) decompressor
// ---------------------------------------------------------------------------

const LZX_NUM_POS_SLOTS: usize = 30;
const LZX_MAIN_SYMS: usize = 256 + LZX_NUM_POS_SLOTS * 8; // 496
const LZX_LEN_SYMS: usize = 249;
const LZX_PRETREE_SYMS: usize = 20;
const LZX_ALIGNED_SYMS: usize = 8;

const LZX_BLOCK_VERBATIM: u32 = 1;
const LZX_BLOCK_ALIGNED: u32 = 2;
const LZX_BLOCK_UNCOMPRESSED: u32 = 3;

const fn lzx_extra_bits(slot: usize) -> u8 {
    if slot < 4 {
        0
    } else {
        ((slot / 2) - 1) as u8
    }
}

const LZX_POS_BASE: [u32; LZX_NUM_POS_SLOTS] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12_288, 16_384, 24_576,
];

struct LzxBitStream<'a> {
    input: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bits_left: u32,
}

impl<'a> LzxBitStream<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            bitbuf: 0,
            bits_left: 0,
        }
    }

    fn ensure(&mut self, need: u32) {
        while self.bits_left < need {
            let w = u16_at(self.input, self.pos).unwrap_or(0);
            if self.pos + 2 <= self.input.len() {
                self.pos += 2;
            } else {
                self.pos = self.input.len();
            }
            self.bitbuf |= u64::from(w) << (48 - self.bits_left);
            self.bits_left += 16;
        }
    }

    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        let val = (self.bitbuf >> (64 - n)) as u32;
        self.bitbuf = self.bitbuf.wrapping_shl(n);
        self.bits_left = self.bits_left.saturating_sub(n);
        val
    }

    fn peek_msb32(&mut self) -> u32 {
        self.ensure(16);
        (self.bitbuf >> 32) as u32
    }

    fn consume(&mut self, n: u32) {
        self.bitbuf = self.bitbuf.wrapping_shl(n);
        self.bits_left = self.bits_left.saturating_sub(n);
    }

    /// Re-aligns the bitstream for an LZX uncompressed block.
    ///
    /// Rewinds any whole unread 16-bit words buffered in `bitbuf`, discards the partial
    /// word (or an explicit 16-bit zero padding word when already aligned), and returns
    /// the byte cursor for reading raw `R0/R1/R2` + literal bytes.
    fn align_for_uncompressed(&mut self) -> Result<()> {
        self.ensure(16);
        let rem_mod16 = self.bits_left % 16;
        if rem_mod16 == 0 {
            // Already on a 16-bit boundary: LZX inserts a 16-bit zero padding word.
            self.consume(16);
        } else {
            self.consume(rem_mod16);
        }
        // Put back any remaining buffered whole 16-bit words into `self.pos`.
        let extra_bytes = (self.bits_left / 8) as usize;
        if extra_bytes > self.pos {
            return Err(corrupt("LZX bitstream rewind underflow"));
        }
        self.pos -= extra_bytes;
        self.bitbuf = 0;
        self.bits_left = 0;
        Ok(())
    }

    fn read_raw_u32_le(&mut self) -> Result<u32> {
        let v = u32_at(self.input, self.pos).ok_or_else(|| corrupt("LZX truncated raw u32"))?;
        self.pos += 4;
        Ok(v)
    }

    fn read_raw_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let s = slice(self.input, self.pos, len)
            .ok_or_else(|| corrupt("LZX truncated uncompressed block"))?;
        self.pos += len;
        Ok(s)
    }

    fn skip_raw_byte(&mut self) -> Result<()> {
        if self.pos >= self.input.len() {
            return Err(corrupt("LZX truncated uncompressed pad byte"));
        }
        self.pos += 1;
        Ok(())
    }
}

fn read_lzx_lens(bs: &mut LzxBitStream<'_>, lens: &mut [u8]) -> Result<()> {
    let mut pre_lens = [0u8; LZX_PRETREE_SYMS];
    for slot in &mut pre_lens {
        *slot = bs.read_bits(4) as u8;
    }
    let pretree = HuffmanTable::build(&pre_lens, 16)?;

    let mut i = 0usize;
    while i < lens.len() {
        let bits = bs.peek_msb32();
        let (sym, used) = pretree.decode_msb32(bits)?;
        bs.consume(used);
        match sym {
            0..=16 => {
                if let Some(slot) = lens.get_mut(i) {
                    let prev = i32::from(*slot);
                    *slot = ((prev - i32::from(sym) + 17) % 17) as u8;
                }
                i += 1;
            }
            17 => {
                let run = 4 + bs.read_bits(4) as usize;
                if i + run > lens.len() {
                    return Err(corrupt("LZX pretree zero-run overflows code lengths"));
                }
                if let Some(dst) = lens.get_mut(i..i + run) {
                    dst.fill(0);
                }
                i += run;
            }
            18 => {
                let run = 20 + bs.read_bits(5) as usize;
                if i + run > lens.len() {
                    return Err(corrupt("LZX pretree long zero-run overflows code lengths"));
                }
                if let Some(dst) = lens.get_mut(i..i + run) {
                    dst.fill(0);
                }
                i += run;
            }
            19 => {
                let run = 4 + bs.read_bits(1) as usize;
                if i + run > lens.len() {
                    return Err(corrupt("LZX pretree repeat-run overflows code lengths"));
                }
                let bits2 = bs.peek_msb32();
                let (sym2, used2) = pretree.decode_msb32(bits2)?;
                bs.consume(used2);
                if sym2 > 16 {
                    return Err(corrupt("LZX pretree repeat symbol out of range"));
                }
                let prev = i32::from(lens.get(i).copied().unwrap_or(0));
                let val = ((prev - i32::from(sym2) + 17) % 17) as u8;
                if let Some(dst) = lens.get_mut(i..i + run) {
                    dst.fill(val);
                }
                i += run;
            }
            _ => return Err(corrupt("LZX pretree symbol invalid")),
        }
    }
    Ok(())
}

/// Reverses the LZX x86 `0xE8` CALL instruction translation in place.
pub fn lzx_e8_postprocess(buf: &mut [u8], filesize: i32) {
    if buf.len() <= 10 || filesize <= 0 {
        return;
    }
    let limit = buf.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if buf.get(i).copied() == Some(0xE8) {
            if let Some(raw) = u32_at(buf, i + 1) {
                let abs = raw as i32;
                let cur = i as i32;
                if abs >= 0 && abs < filesize {
                    let rel = abs.wrapping_sub(cur);
                    if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                        dst.copy_from_slice(&rel.to_le_bytes());
                    }
                } else if abs >= -cur && abs < 0 {
                    let rel = abs.wrapping_add(filesize);
                    if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                        dst.copy_from_slice(&rel.to_le_bytes());
                    }
                }
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Applies the forward LZX x86 `0xE8` CALL instruction translation in place (inverse of
/// [`lzx_e8_postprocess`]).
pub fn lzx_e8_preprocess(buf: &mut [u8], filesize: i32) {
    if buf.len() <= 10 || filesize <= 0 {
        return;
    }
    let limit = buf.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if buf.get(i).copied() == Some(0xE8) {
            if let Some(raw) = u32_at(buf, i + 1) {
                let rel = raw as i32;
                let cur = i as i32;
                if rel >= -cur && rel < filesize - cur {
                    let abs = rel.wrapping_add(cur);
                    if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                        dst.copy_from_slice(&abs.to_le_bytes());
                    }
                } else if rel >= filesize - cur && rel < filesize {
                    let abs = rel.wrapping_sub(filesize);
                    if let Some(dst) = buf.get_mut(i + 1..i + 5) {
                        dst.copy_from_slice(&abs.to_le_bytes());
                    }
                }
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Decompresses one WOF / WIM **LZX** (32 KiB window) chunk into exactly `expected_len` bytes.
pub fn decompress_lzx(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if expected_len > MAX_WOF_CHUNK_SIZE {
        return Err(corrupt(format!(
            "LZX chunk size {expected_len} exceeds {MAX_WOF_CHUNK_SIZE}"
        )));
    }
    let mut bs = LzxBitStream::new(input);
    let mut out = Vec::with_capacity(expected_len);
    let mut r = [1u32, 1u32, 1u32];
    let mut main_lens = [0u8; LZX_MAIN_SYMS];
    let mut len_lens = [0u8; LZX_LEN_SYMS];
    let mut blocks = 0usize;

    while out.len() < expected_len {
        blocks += 1;
        if blocks > 1024 {
            return Err(corrupt("LZX chunk contains too many blocks"));
        }
        let block_type = bs.read_bits(3);
        let is_default = bs.read_bits(1);
        let remaining = expected_len - out.len();
        let block_size = if is_default == 1 {
            32_768usize.min(remaining)
        } else {
            bs.read_bits(16) as usize
        };
        if block_size == 0 || block_size > remaining {
            return Err(corrupt(format!(
                "LZX invalid block size {block_size} (remaining {remaining})"
            )));
        }

        match block_type {
            LZX_BLOCK_UNCOMPRESSED => {
                bs.align_for_uncompressed()?;
                r[0] = bs.read_raw_u32_le()?;
                r[1] = bs.read_raw_u32_le()?;
                r[2] = bs.read_raw_u32_le()?;
                if r[0] == 0 || r[1] == 0 || r[2] == 0 {
                    return Err(corrupt("LZX uncompressed block has zero repeat offset"));
                }
                let raw = bs.read_raw_slice(block_size)?;
                out.extend_from_slice(raw);
                if block_size % 2 == 1 {
                    bs.skip_raw_byte()?;
                }
            }
            LZX_BLOCK_VERBATIM | LZX_BLOCK_ALIGNED => {
                let aligned_tree = if block_type == LZX_BLOCK_ALIGNED {
                    let mut al = [0u8; LZX_ALIGNED_SYMS];
                    for slot in &mut al {
                        *slot = bs.read_bits(3) as u8;
                    }
                    Some(HuffmanTable::build(&al, 7)?)
                } else {
                    None
                };

                if let Some(lit_slice) = main_lens.get_mut(..256) {
                    read_lzx_lens(&mut bs, lit_slice)?;
                }
                if let Some(match_slice) = main_lens.get_mut(256..LZX_MAIN_SYMS) {
                    read_lzx_lens(&mut bs, match_slice)?;
                }
                read_lzx_lens(&mut bs, &mut len_lens)?;

                let main_tree = HuffmanTable::build(&main_lens, 16)?;
                let len_tree = HuffmanTable::build(&len_lens, 16)?;

                let block_end = out.len() + block_size;
                while out.len() < block_end {
                    let bits = bs.peek_msb32();
                    let (sym, used) = main_tree.decode_msb32(bits)?;
                    bs.consume(used);
                    if sym < 256 {
                        out.push(sym as u8);
                        continue;
                    }
                    let match_hdr = usize::from(sym - 256);
                    let len_hdr = match_hdr & 7;
                    let match_len = if len_hdr == 7 {
                        let lb = bs.peek_msb32();
                        let (extra_len, lused) = len_tree.decode_msb32(lb)?;
                        bs.consume(lused);
                        7 + usize::from(extra_len) + 2
                    } else {
                        len_hdr + 2
                    };
                    let pos_slot = match_hdr >> 3;
                    let offset: usize = match pos_slot {
                        0 => r[0] as usize,
                        1 => {
                            r.swap(1, 0);
                            r[0] as usize
                        }
                        2 => {
                            r.swap(2, 0);
                            r[0] as usize
                        }
                        slot if slot < LZX_NUM_POS_SLOTS => {
                            let extra_bits = u32::from(lzx_extra_bits(slot));
                            let base = LZX_POS_BASE.get(slot).copied().unwrap_or(0);
                            let extra = if let Some(ref atree) = aligned_tree {
                                if extra_bits >= 3 {
                                    let verbatim = bs.read_bits(extra_bits - 3) << 3;
                                    let ab = bs.peek_msb32();
                                    let (aligned_sym, aused) = atree.decode_msb32(ab)?;
                                    bs.consume(aused);
                                    verbatim | u32::from(aligned_sym)
                                } else {
                                    bs.read_bits(extra_bits)
                                }
                            } else {
                                bs.read_bits(extra_bits)
                            };
                            let formatted = base.saturating_add(extra);
                            let off = formatted
                                .checked_sub(2)
                                .filter(|&o| o > 0)
                                .ok_or_else(|| corrupt("LZX invalid match offset"))?;
                            r[2] = r[1];
                            r[1] = r[0];
                            r[0] = off;
                            off as usize
                        }
                        _ => return Err(corrupt("LZX position slot out of range")),
                    };
                    if offset == 0 || offset > out.len() {
                        return Err(corrupt("LZX back-reference points before start of chunk"));
                    }
                    if out.len().saturating_add(match_len) > block_end {
                        return Err(corrupt("LZX match overflows block boundary"));
                    }
                    for _ in 0..match_len {
                        let b = out
                            .get(out.len() - offset)
                            .copied()
                            .ok_or_else(|| corrupt("LZX match copy out of bounds"))?;
                        out.push(b);
                    }
                }
            }
            _ => return Err(corrupt(format!("LZX unknown block type {block_type}"))),
        }
    }

    lzx_e8_postprocess(&mut out, LZX_E8_FILESIZE);
    Ok(out)
}

// ---------------------------------------------------------------------------
// WOF chunk table & transparent streaming reader
// ---------------------------------------------------------------------------

/// Decompresses a single WOF chunk according to `algorithm`.
///
/// If `compressed.len() == uncompressed_len`, WOF stores the chunk verbatim uncompressed.
pub fn decompress_wof_chunk(
    algorithm: WofAlgorithm,
    compressed: &[u8],
    uncompressed_len: usize,
) -> Result<Vec<u8>> {
    if uncompressed_len > algorithm.chunk_size() {
        return Err(corrupt("WOF chunk exceeds algorithm chunk size"));
    }
    if compressed.len() > uncompressed_len {
        return Err(corrupt(
            "WOF compressed chunk larger than uncompressed size",
        ));
    }
    if compressed.len() == uncompressed_len {
        return Ok(compressed.to_vec());
    }
    match algorithm {
        WofAlgorithm::Xpress4K | WofAlgorithm::Xpress8K | WofAlgorithm::Xpress16K => {
            decompress_xpress_huffman(compressed, uncompressed_len)
        }
        WofAlgorithm::Lzx => decompress_lzx(compressed, uncompressed_len),
    }
}

/// Reads uncompressed bytes at `offset` from a WOF-compressed file using `read_compressed`
/// to fetch byte ranges from the file's `:WofCompressedData` alternate data stream.
pub fn read_wof_at<F>(
    algorithm: WofAlgorithm,
    uncompressed_size: u64,
    compressed_stream_size: u64,
    offset: u64,
    buf: &mut [u8],
    mut read_compressed: F,
) -> Result<usize>
where
    F: FnMut(u64, &mut [u8]) -> Result<usize>,
{
    if offset >= uncompressed_size || buf.is_empty() {
        return Ok(0);
    }
    let chunk_size = algorithm.chunk_size() as u64;
    let num_chunks = uncompressed_size.div_ceil(chunk_size);
    if num_chunks == 0 || num_chunks > MAX_CHUNKS {
        return Err(corrupt(format!(
            "WOF chunk count {num_chunks} out of range"
        )));
    }
    let entry_size: u64 = if uncompressed_size < (1u64 << 32) {
        4
    } else {
        8
    };
    let table_entries = num_chunks - 1;
    let table_bytes = table_entries
        .checked_mul(entry_size)
        .ok_or_else(|| corrupt("WOF chunk table size overflow"))?;
    if table_bytes > compressed_stream_size {
        return Err(corrupt(format!(
            "WOF chunk table ({table_bytes} bytes) exceeds WofCompressedData ({compressed_stream_size} bytes)"
        )));
    }
    let payload_total = compressed_stream_size - table_bytes;

    let want =
        usize::try_from((uncompressed_size - offset).min(buf.len() as u64)).unwrap_or(buf.len());
    let mut done = 0usize;

    let read_table_entry = |idx: u64, rc: &mut F| -> Result<u64> {
        let mut raw = [0u8; 8];
        let dst = raw
            .get_mut(..entry_size as usize)
            .ok_or_else(|| corrupt("WOF entry size"))?;
        let got = rc(idx * entry_size, dst)?;
        if got < dst.len() {
            return Err(corrupt("WOF chunk table truncated"));
        }
        let v = if entry_size == 4 {
            u64::from(u32_at(dst, 0).unwrap_or(0))
        } else {
            u64_at(dst, 0).unwrap_or(0)
        };
        Ok(v)
    };

    while done < want {
        let pos = offset + done as u64;
        let chunk_idx = pos / chunk_size;
        let within = (pos % chunk_size) as usize;
        let uncomp_len = if chunk_idx + 1 < num_chunks {
            chunk_size as usize
        } else {
            (uncompressed_size - chunk_idx * chunk_size) as usize
        };

        let rel_start = if chunk_idx == 0 {
            0
        } else {
            read_table_entry(chunk_idx - 1, &mut read_compressed)?
        };
        let rel_end = if chunk_idx + 1 < num_chunks {
            read_table_entry(chunk_idx, &mut read_compressed)?
        } else {
            payload_total
        };
        if rel_start > rel_end || rel_end > payload_total {
            return Err(corrupt(format!(
                "WOF chunk {chunk_idx} offsets [{rel_start}..{rel_end}] invalid (payload {payload_total})"
            )));
        }
        let comp_len = usize::try_from(rel_end - rel_start)
            .map_err(|_| corrupt("WOF compressed chunk length overflow"))?;
        if comp_len > uncomp_len {
            return Err(corrupt(format!(
                "WOF chunk {chunk_idx} compressed size {comp_len} exceeds uncompressed {uncomp_len}"
            )));
        }

        let mut comp_buf = vec![0u8; comp_len];
        if comp_len > 0 {
            let got = read_compressed(table_bytes + rel_start, &mut comp_buf)?;
            if got < comp_len {
                return Err(corrupt(format!("WOF chunk {chunk_idx} truncated")));
            }
        }
        let plain = decompress_wof_chunk(algorithm, &comp_buf, uncomp_len)?;
        let take = (uncomp_len.saturating_sub(within)).min(want - done);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(done..done + take),
            plain.get(within..within + take),
        ) {
            dst.copy_from_slice(src);
        }
        done += take;
    }

    Ok(done)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Simple canonical XPRESS Huffman encoder for unit tests (uses fixed 9-bit codewords
    /// for all 512 symbols — valid canonical Huffman tree of length 9, Kraft sum = 512/512 = 1!).
    /// Emits literals and simple RLE matches (`offset = 1`, `len >= 3`) to exercise both
    /// literal decoding and extended match-length/offset paths.
    fn encode_xpress_huffman_test(data: &[u8]) -> Vec<u8> {
        // 512 symbols all with code length 9: canonical code for symbol s is s itself in 9 bits!
        let mut out = vec![0x99u8; 256]; // 256 bytes = 512 nibbles of 9
        let mut bits: u64 = 0;
        let mut nbits: u32 = 0;
        // Pending raw extra bytes must be placed right after the two preloaded 16-bit words
        // at the exact point `in_pos` stands when decoded! To keep encoding super exact,
        // we simulate the MS-XCA reader's 2-word prefetch buffer cleanly using an event queue.
        enum Token {
            Bits(u32, u32), // (value, bit_len)
            RawByte(u8),
            RawU16(u16),
        }
        let mut tokens: Vec<Token> = Vec::new();
        let mut i = 0usize;
        while i < data.len() {
            // Check for a run of the previous byte (offset = 1, offset_bits = 0).
            if i > 0 {
                let prev = data[i - 1];
                let mut run = 0usize;
                while i + run < data.len() && data[i + run] == prev && run < 300 {
                    run += 1;
                }
                if run >= 3 {
                    let rem = run - 3;
                    if rem < 15 {
                        let sym = 256u32 + rem as u32; // offset_bits = 0
                        tokens.push(Token::Bits(sym, 9));
                    } else if rem - 15 < 255 {
                        let sym = 256u32 + 15;
                        tokens.push(Token::Bits(sym, 9));
                        tokens.push(Token::RawByte((rem - 15) as u8));
                    } else {
                        let sym = 256u32 + 15;
                        tokens.push(Token::Bits(sym, 9));
                        tokens.push(Token::RawByte(255));
                        tokens.push(Token::RawU16(rem as u16));
                    }
                    i += run;
                    continue;
                }
            }
            tokens.push(Token::Bits(u32::from(data[i]), 9));
            i += 1;
        }
        // Emit EOF symbol 256 + flush bits.
        tokens.push(Token::Bits(256, 9));

        // Serialize respecting MS-XCA's 2x16-bit word prefetch layout:
        // Reserve two u16 slots first, flush a new u16 slot whenever extra_bits drops < 0,
        // and place raw bytes immediately at the current output tail!
        let mut word_slots: Vec<usize> = Vec::new();
        let mut extra_bits: i32 = 16;
        // Reserve initial two 16-bit words at bytes 256..260.
        let mut cur_word_vals: Vec<u16> = Vec::new();
        let push_bits = |val: u32,
                         count: u32,
                         out: &mut Vec<u8>,
                         slots: &mut Vec<usize>,
                         vals: &mut Vec<u16>,
                         bits: &mut u64,
                         nbits: &mut u32,
                         extra: &mut i32| {
            // Ensure initial 2 word slots exist.
            while slots.len() < 2 {
                slots.push(out.len());
                out.extend_from_slice(&[0, 0]);
            }
            *bits = (*bits << count) | u64::from(val & ((1u32 << count) - 1));
            *nbits += count;
            while *nbits >= 16 {
                *nbits -= 16;
                vals.push((*bits >> *nbits) as u16);
            }
            *extra -= count as i32;
            while *extra < 0 {
                slots.push(out.len());
                out.extend_from_slice(&[0, 0]);
                *extra += 16;
            }
        };

        for tok in tokens {
            match tok {
                Token::Bits(v, c) => push_bits(
                    v,
                    c,
                    &mut out,
                    &mut word_slots,
                    &mut cur_word_vals,
                    &mut bits,
                    &mut nbits,
                    &mut extra_bits,
                ),
                Token::RawByte(b) => out.push(b),
                Token::RawU16(v) => out.extend_from_slice(&v.to_le_bytes()),
            }
        }
        if nbits > 0 {
            cur_word_vals.push((bits << (16 - nbits)) as u16);
        }
        while cur_word_vals.len() > word_slots.len() {
            word_slots.push(out.len());
            out.extend_from_slice(&[0, 0]);
        }
        for (slot, val) in word_slots.iter().zip(cur_word_vals.iter()) {
            out[*slot..*slot + 2].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    /// Simple LZX bitstream writer for testing LZX verbatim, aligned, and uncompressed blocks.
    struct LzxWriter {
        out: Vec<u8>,
        bitbuf: u32,
        nbits: u32,
    }

    impl LzxWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                bitbuf: 0,
                nbits: 0,
            }
        }
        fn write_bits(&mut self, val: u32, n: u32) {
            if n == 0 {
                return;
            }
            self.bitbuf = (self.bitbuf << n) | (val & ((1u32 << n) - 1));
            self.nbits += n;
            while self.nbits >= 16 {
                self.nbits -= 16;
                let w = ((self.bitbuf >> self.nbits) & 0xFFFF) as u16;
                self.out.extend_from_slice(&w.to_le_bytes());
            }
        }
        fn align_uncompressed(&mut self) {
            if self.nbits == 0 {
                self.out.extend_from_slice(&0u16.to_le_bytes());
            } else {
                let pad = 16 - self.nbits;
                self.write_bits(0, pad);
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.nbits > 0 {
                let pad = 16 - self.nbits;
                self.write_bits(0, pad);
            }
            self.out
        }
    }

    /// Encodes an LZX verbatim block using uniform 9-bit code lengths for the first 256
    /// literals and the first 256 match headers (wait: 496 symbols -> 256 of len 9 + 240 of
    /// len 9 doesn't sum to 1; instead 256 literals of len 9 + 240 match syms:
    /// 256/512 + 224/512 + 16/256 = 1! i.e. 480 syms of len 9 + 16 syms of len 8 = 1.0!).
    fn encode_lzx_verbatim_test(plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        lzx_e8_preprocess(&mut data, LZX_E8_FILESIZE);

        let mut w = LzxWriter::new();
        // Block type = 1 (verbatim), is_default = 0 (16-bit explicit size).
        w.write_bits(LZX_BLOCK_VERBATIM, 3);
        w.write_bits(0, 1);
        w.write_bits(data.len() as u32, 16);

        // Helper to write a pretree that codes all 20 symbols with lengths:
        // 12 symbols of length 4 + 8 symbols of length 5 -> 12/16 + 8/32 = 1.0!
        // Specifically: sym 0..12 => len 4 (codes 0..12), sym 12..20 => len 5 (codes 24..32).
        let write_pretree = |w: &mut LzxWriter| {
            for s in 0..20 {
                let l = if s < 12 { 4 } else { 5 };
                w.write_bits(l, 4);
            }
        };
        let write_presym = |w: &mut LzxWriter, sym: u32| {
            if sym < 12 {
                w.write_bits(sym, 4);
            } else {
                w.write_bits(24 + (sym - 12), 5);
            }
        };

        // Main tree literals (0..256): all length 9 -> delta from 0 is (0 - 9 + 17) % 17 = 8.
        write_pretree(&mut w);
        for _ in 0..256 {
            write_presym(&mut w, 8);
        }
        // Main tree match headers (256..496): 224 of len 9 (delta 8) + 16 of len 8 (delta 9).
        write_pretree(&mut w);
        for _ in 0..224 {
            write_presym(&mut w, 8);
        }
        for _ in 0..16 {
            write_presym(&mut w, 9);
        }
        // Length tree (249 syms): 242 of len 8 (delta 9) + 7 of len 7 (delta 10) -> 242/256 + 7/128 = 1.0!
        write_pretree(&mut w);
        for _ in 0..242 {
            write_presym(&mut w, 9);
        }
        for _ in 0..7 {
            write_presym(&mut w, 10);
        }

        // Canonical codes for main tree:
        // 16 syms (480..496) have len 8 -> codes 0..16 (in 8 bits).
        // 480 syms (0..480) have len 9 -> codes 32..512 (in 9 bits).
        // So literal `b` has 9-bit code `32 + b`; match symbol `256 + m` (for m < 224) has 9-bit code `32 + 256 + m`.
        // Note: R0 starts at 1, so pos_slot = 0 uses offset = 1!
        let mut i = 0usize;
        while i < data.len() {
            if i > 0 {
                let prev = data[i - 1];
                let mut run = 0usize;
                while i + run < data.len() && data[i + run] == prev && run < 250 {
                    run += 1;
                }
                if run >= 3 {
                    // pos_slot = 0 (R0 == 1).
                    if run - 2 < 7 {
                        let len_hdr = (run - 2) as u32;
                        w.write_bits(32 + 256 + len_hdr, 9);
                    } else {
                        // len_hdr = 7, then extra_len = run - 9 from length tree!
                        w.write_bits(32 + 256 + 7, 9);
                        let extra_len = (run - 9) as u32;
                        // Length tree: syms 242..249 have len 7 (codes 0..7); syms 0..242 have len 8 (codes 14..256).
                        if extra_len < 242 {
                            w.write_bits(14 + extra_len, 8);
                        } else {
                            w.write_bits(extra_len - 242, 7);
                        }
                    }
                    i += run;
                    continue;
                }
            }
            w.write_bits(32 + u32::from(data[i]), 9);
            i += 1;
        }
        w.finish()
    }

    fn build_wof_stream(algo: WofAlgorithm, plain: &[u8], use_64bit: bool) -> Vec<u8> {
        let cs = algo.chunk_size();
        let num_chunks = plain.len().div_ceil(cs);
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        for idx in 0..num_chunks {
            let start = idx * cs;
            let end = (start + cs).min(plain.len());
            let slice = &plain[start..end];
            let comp = match algo {
                WofAlgorithm::Xpress4K | WofAlgorithm::Xpress8K | WofAlgorithm::Xpress16K => {
                    let c = encode_xpress_huffman_test(slice);
                    if c.len() < slice.len() {
                        c
                    } else {
                        slice.to_vec()
                    }
                }
                WofAlgorithm::Lzx => {
                    let c = encode_lzx_verbatim_test(slice);
                    if c.len() < slice.len() {
                        c
                    } else {
                        slice.to_vec()
                    }
                }
            };
            chunks.push(comp);
        }
        let mut table = Vec::new();
        let mut cur = 0u64;
        for c in chunks.iter().take(num_chunks.saturating_sub(1)) {
            cur += c.len() as u64;
            if use_64bit {
                table.extend_from_slice(&cur.to_le_bytes());
            } else {
                table.extend_from_slice(&(cur as u32).to_le_bytes());
            }
        }
        let mut stream = table;
        for c in chunks {
            stream.extend_from_slice(&c);
        }
        stream
    }

    #[test]
    fn xpress_huffman_roundtrip_short_and_long_runs() {
        let mut plain = Vec::new();
        plain.extend_from_slice(b"Hello WOF CompactOS! ");
        plain.extend(std::iter::repeat_n(b'A', 12)); // short match (< 15)
        plain.extend_from_slice(b" middle ");
        plain.extend(std::iter::repeat_n(b'B', 50)); // byte-extended match (15..270)
        plain.extend_from_slice(b" tail ");
        plain.extend(std::iter::repeat_n(b'C', 290)); // u16-extended match (>= 270)
        plain.resize(4096, b'Z');

        let comp = encode_xpress_huffman_test(&plain);
        assert!(comp.len() < plain.len());
        let got = decompress_xpress_huffman(&comp, plain.len()).unwrap();
        assert_eq!(got, plain);
    }

    #[test]
    fn lzx_verbatim_uncompressed_and_e8_roundtrip() {
        // Include x86 0xE8 CALL instructions + repeating runs to test E8 filter + LZX matches.
        let mut plain = vec![0x90u8; 32 * 1024];
        plain[100] = 0xE8;
        plain[101..105].copy_from_slice(&0x0000_1234i32.to_le_bytes());
        plain[500] = 0xE8;
        plain[501..505].copy_from_slice(&(-120i32).to_le_bytes());
        plain[1000..1500].fill(b'Q');
        plain[2000..2040].copy_from_slice(b"BringItBack WOF LZX 32K test payload!!!!");

        let comp = encode_lzx_verbatim_test(&plain);
        assert!(comp.len() < plain.len());
        let got = decompress_lzx(&comp, plain.len()).unwrap();
        assert_eq!(got, plain);

        // Also test LZX uncompressed block (type 3).
        let mut raw_block = LzxWriter::new();
        raw_block.write_bits(LZX_BLOCK_UNCOMPRESSED, 3);
        raw_block.write_bits(0, 1);
        raw_block.write_bits(15, 16); // odd size -> requires 1 pad byte
        raw_block.align_uncompressed();
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        let msg = b"uncompressed15!";
        raw_block.out.extend_from_slice(msg);
        raw_block.out.push(0); // odd-size pad byte
        let u_out = decompress_lzx(&raw_block.finish(), msg.len()).unwrap();
        assert_eq!(&u_out, msg);
    }

    #[test]
    fn wof_chunk_table_streaming_xpress4k_and_lzx() {
        for algo in [
            WofAlgorithm::Xpress4K,
            WofAlgorithm::Xpress8K,
            WofAlgorithm::Lzx,
        ] {
            let mut plain = Vec::new();
            // 2 full chunks + partial tail: chunk 0 compressible, chunk 1 incompressible pseudo-random.
            plain.extend(std::iter::repeat_n(b'X', algo.chunk_size()));
            let mut rng = 0xDEAD_BEEFu32;
            for _ in 0..algo.chunk_size() + 333 {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                plain.push(rng as u8);
            }
            let stream = build_wof_stream(algo, &plain, false);
            let mut out = vec![0u8; plain.len()];
            // Read in awkward cross-chunk strides.
            let mut pos = 0usize;
            while pos < plain.len() {
                let step = 1337.min(plain.len() - pos);
                let n = read_wof_at(
                    algo,
                    plain.len() as u64,
                    stream.len() as u64,
                    pos as u64,
                    &mut out[pos..pos + step],
                    |off, dst| {
                        let s = stream.get(off as usize..).unwrap_or_default();
                        let k = s.len().min(dst.len());
                        dst[..k].copy_from_slice(&s[..k]);
                        Ok(k)
                    },
                )
                .unwrap();
                assert_eq!(n, step);
                pos += n;
            }
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn lzx_trailing_sub_32k_chunk_with_default_block_size_clamps_to_remaining() {
        // WOF/WIM trailing chunks (< 32 KiB) commonly set `is_default = 1` (default 32 KiB
        // block size) while encoding only `expected_len` bytes.
        let msg = b"trailing LZX chunk < 32 KiB!";
        let mut raw_block = LzxWriter::new();
        raw_block.write_bits(LZX_BLOCK_UNCOMPRESSED, 3);
        raw_block.write_bits(1, 1); // is_default == 1 (32 KiB default)
        raw_block.align_uncompressed();
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        raw_block.out.extend_from_slice(&1u32.to_le_bytes());
        raw_block.out.extend_from_slice(msg);
        if msg.len() % 2 == 1 {
            raw_block.out.push(0);
        }
        let decoded = decompress_lzx(&raw_block.finish(), msg.len()).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn corrupt_wof_and_compression_inputs_are_bounded() {
        let garbage = vec![0xAAu8; 4096];
        assert!(decompress_xpress_huffman(&garbage, 4096).is_err());
        assert!(decompress_lzx(&garbage, 32_768).is_err());
        assert!(decompress_xpress_huffman(&garbage, MAX_WOF_CHUNK_SIZE + 1).is_err());
        assert!(decompress_lzx(&garbage, MAX_WOF_CHUNK_SIZE + 1).is_err());
    }
}
