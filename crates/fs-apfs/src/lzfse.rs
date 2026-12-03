//! A safe, bounds-checked LZFSE decoder (decmpfs compression types 11 and 12).
//!
//! An LZFSE stream is a sequence of blocks, each starting with a little-endian magic:
//!
//! * `bvx-`: raw bytes (`n_raw_bytes`, then the data);
//! * `bvxn`: an LZVN-compressed block (`n_raw_bytes`, `n_payload_bytes`, payload);
//! * `bvx1` / `bvx2`: an LZFSE block (v1: plain header with frequency tables; v2: packed
//!   header with variable-length frequency tables), whose payload is a backwards-read
//!   bit stream of FSE-coded literals followed by a backwards-read bit stream of
//!   FSE-coded (literal length, match length, distance) triples;
//! * `bvx$`: end of stream.
//!
//! This follows Apple's reference implementation (`lzfse_decode_base.c`, BSD licence)
//! with every table index, state transition, copy and output size checked, so hostile
//! input yields an error instead of a panic or an unbounded allocation.

use crate::decmpfs::lzvn_decode;
use crate::error::{Error, Result};
use crate::util::{slice, u32_at, u64_at};

const MAGIC_EOS: u32 = 0x2478_7662; // "bvx$"
const MAGIC_RAW: u32 = 0x2d78_7662; // "bvx-"
const MAGIC_V1: u32 = 0x3178_7662; // "bvx1"
const MAGIC_V2: u32 = 0x3278_7662; // "bvx2"
const MAGIC_LZVN: u32 = 0x6e78_7662; // "bvxn"

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LITERAL_STATES: usize = 1024;
const MATCHES_PER_BLOCK: u32 = 10_000;
const LITERALS_PER_BLOCK: u32 = 4 * MATCHES_PER_BLOCK;
/// Size of `lzfse_compressed_block_header_v1` (770 bytes of fields, padded to 4).
const V1_HEADER_SIZE: usize = 772;

const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [i32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [i32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

fn corrupt(what: &str) -> Error {
    Error::corrupt(format!("LZFSE: {what}"))
}

/// Decodes a complete LZFSE stream that must expand to exactly `expected_len` bytes.
pub fn decode(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len.min(1 << 26));
    let mut pos = 0usize;
    loop {
        let magic = u32_at(src, pos, "LZFSE block magic")?;
        match magic {
            MAGIC_EOS => break,
            MAGIC_RAW => {
                let n = u32_at(src, pos + 4, "LZFSE raw block")? as usize;
                check_room(&out, n, expected_len)?;
                out.extend_from_slice(slice(src, pos + 8, n, "LZFSE raw block")?);
                pos = pos + 8 + n;
            }
            MAGIC_LZVN => {
                let n_raw = u32_at(src, pos + 4, "LZFSE lzvn block")? as usize;
                let n_payload = u32_at(src, pos + 8, "LZFSE lzvn block")? as usize;
                check_room(&out, n_raw, expected_len)?;
                let payload = slice(src, pos + 12, n_payload, "LZFSE lzvn block")?;
                out.extend_from_slice(&lzvn_decode(payload, n_raw)?);
                pos = pos + 12 + n_payload;
            }
            MAGIC_V1 | MAGIC_V2 => {
                let (header, header_len) = if magic == MAGIC_V1 {
                    (
                        parse_v1(src.get(pos..).unwrap_or_default())?,
                        V1_HEADER_SIZE,
                    )
                } else {
                    parse_v2(src.get(pos..).unwrap_or_default())?
                };
                let payload_start = pos + header_len;
                let payload_len = (header.n_literal_payload_bytes as usize)
                    .checked_add(header.n_lmd_payload_bytes as usize)
                    .ok_or_else(|| corrupt("payload size"))?;
                slice(src, payload_start, payload_len, "LZFSE payload")?;
                let lit_end = payload_start + header.n_literal_payload_bytes as usize;
                check_room(&out, header.n_raw_bytes as usize, expected_len)?;
                // The literal stream is read backwards from the end of the literal
                // payload; like the reference decoder, its final refills may touch
                // (unused) bytes before it, so it gets the whole input prefix. The LMD
                // stream is confined to its own payload.
                decode_block(
                    &header,
                    src.get(..lit_end).unwrap_or_default(),
                    src.get(lit_end..payload_start + payload_len)
                        .unwrap_or_default(),
                    &mut out,
                )?;
                pos = payload_start + payload_len;
            }
            other => {
                return Err(corrupt(&format!("unknown block magic {other:#010x}")));
            }
        }
        if pos > src.len() {
            return Err(corrupt("block overruns input"));
        }
    }
    if out.len() != expected_len {
        return Err(corrupt(&format!(
            "decoded {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

fn check_room(out: &[u8], n: usize, expected: usize) -> Result<()> {
    if out.len().saturating_add(n) > expected {
        return Err(corrupt("output larger than the expected size"));
    }
    Ok(())
}

/// The fields of a compressed block header (v2 headers are expanded to this).
#[derive(Debug, Clone)]
struct BlockHeader {
    n_raw_bytes: u32,
    n_literals: u32,
    n_matches: u32,
    n_literal_payload_bytes: u32,
    n_lmd_payload_bytes: u32,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    l_freq: [u16; L_SYMBOLS],
    m_freq: [u16; M_SYMBOLS],
    d_freq: [u16; D_SYMBOLS],
    literal_freq: [u16; LITERAL_SYMBOLS],
}

impl BlockHeader {
    fn empty() -> Self {
        Self {
            n_raw_bytes: 0,
            n_literals: 0,
            n_matches: 0,
            n_literal_payload_bytes: 0,
            n_lmd_payload_bytes: 0,
            literal_bits: 0,
            literal_state: [0; 4],
            lmd_bits: 0,
            l_state: 0,
            m_state: 0,
            d_state: 0,
            l_freq: [0; L_SYMBOLS],
            m_freq: [0; M_SYMBOLS],
            d_freq: [0; D_SYMBOLS],
            literal_freq: [0; LITERAL_SYMBOLS],
        }
    }

    /// Mutable views of the four frequency tables, in on-disk order.
    fn freq_tables(&mut self) -> [&mut [u16]; 4] {
        [
            &mut self.l_freq[..],
            &mut self.m_freq[..],
            &mut self.d_freq[..],
            &mut self.literal_freq[..],
        ]
    }

    fn validate(&self) -> Result<()> {
        if self.n_literals > LITERALS_PER_BLOCK || !self.n_literals.is_multiple_of(4) {
            return Err(corrupt("literal count"));
        }
        if self.n_matches > MATCHES_PER_BLOCK {
            return Err(corrupt("match count"));
        }
        if self
            .literal_state
            .iter()
            .any(|&s| usize::from(s) >= LITERAL_STATES)
            || usize::from(self.l_state) >= L_STATES
            || usize::from(self.m_state) >= M_STATES
            || usize::from(self.d_state) >= D_STATES
        {
            return Err(corrupt("initial state out of range"));
        }
        if !(-7..=0).contains(&self.literal_bits) || !(-7..=0).contains(&self.lmd_bits) {
            return Err(corrupt("bit stream padding"));
        }
        Ok(())
    }
}

fn u16_le(b: &[u8], off: usize) -> Result<u16> {
    crate::util::u16_at(b, off, "LZFSE v1 header")
}

fn parse_v1(b: &[u8]) -> Result<BlockHeader> {
    const C: &str = "LZFSE v1 header";
    let mut h = BlockHeader::empty();
    h.n_raw_bytes = u32_at(b, 4, C)?;
    h.n_literals = u32_at(b, 12, C)?;
    h.n_matches = u32_at(b, 16, C)?;
    h.n_literal_payload_bytes = u32_at(b, 20, C)?;
    h.n_lmd_payload_bytes = u32_at(b, 24, C)?;
    h.literal_bits = crate::util::i32_at(b, 28, C)?;
    for (i, s) in h.literal_state.iter_mut().enumerate() {
        *s = u16_le(b, 32 + 2 * i)?;
    }
    h.lmd_bits = crate::util::i32_at(b, 40, C)?;
    h.l_state = u16_le(b, 44)?;
    h.m_state = u16_le(b, 46)?;
    h.d_state = u16_le(b, 48)?;
    let mut off = 50;
    for table in h.freq_tables() {
        for f in table.iter_mut() {
            *f = u16_le(b, off)?;
            off += 2;
        }
    }
    slice(b, 0, V1_HEADER_SIZE, C)?;
    h.validate()?;
    Ok(h)
}

fn field(v: u64, offset: u32, nbits: u32) -> u64 {
    (v >> offset) & ((1u64 << nbits) - 1)
}

/// Decodes one variable-length frequency value (`lzfse_decode_v1_freq_value`).
fn freq_value(bits: u32) -> (u16, u32) {
    const NBITS: [u8; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [u8; 32] = [
        0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0, 0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3,
        1, 0,
    ];
    let b = (bits & 31) as usize;
    let n = u32::from(NBITS.get(b).copied().unwrap_or(2));
    let v = match n {
        8 => 8 + ((bits >> 4) & 0xf) as u16,
        14 => 24 + ((bits >> 4) & 0x3ff) as u16,
        _ => u16::from(VALUE.get(b).copied().unwrap_or(0)),
    };
    (v, n)
}

fn parse_v2(b: &[u8]) -> Result<(BlockHeader, usize)> {
    const C: &str = "LZFSE v2 header";
    let mut h = BlockHeader::empty();
    h.n_raw_bytes = u32_at(b, 4, C)?;
    let v0 = u64_at(b, 8, C)?;
    let v1 = u64_at(b, 16, C)?;
    let v2 = u64_at(b, 24, C)?;
    h.n_literals = field(v0, 0, 20) as u32;
    h.n_literal_payload_bytes = field(v0, 20, 20) as u32;
    h.n_matches = field(v0, 40, 20) as u32;
    h.literal_bits = field(v0, 60, 3) as i32 - 7;
    for (i, s) in h.literal_state.iter_mut().enumerate() {
        *s = field(v1, 10 * i as u32, 10) as u16;
    }
    h.n_lmd_payload_bytes = field(v1, 40, 20) as u32;
    h.lmd_bits = field(v1, 60, 3) as i32 - 7;
    let header_size = field(v2, 0, 32) as usize;
    h.l_state = field(v2, 32, 10) as u16;
    h.m_state = field(v2, 42, 10) as u16;
    h.d_state = field(v2, 52, 10) as u16;
    if header_size < 32 {
        return Err(corrupt("v2 header size"));
    }
    let freq_bytes = slice(b, 32, header_size - 32, C)?;
    if !freq_bytes.is_empty() {
        let mut src = freq_bytes.iter();
        let mut accum: u32 = 0;
        let mut accum_nbits: u32 = 0;
        for table in h.freq_tables() {
            for f in table.iter_mut() {
                while accum_nbits + 8 <= 32 {
                    match src.next() {
                        Some(&byte) => {
                            accum |= u32::from(byte) << accum_nbits;
                            accum_nbits += 8;
                        }
                        None => break,
                    }
                }
                let (v, n) = freq_value(accum);
                if n > accum_nbits {
                    return Err(corrupt("truncated frequency table"));
                }
                *f = v;
                accum >>= n;
                accum_nbits -= n;
            }
        }
        if accum_nbits >= 8 || src.next().is_some() {
            return Err(corrupt("frequency table size mismatch"));
        }
    }
    h.validate()?;
    Ok((h, header_size))
}

/// One FSE decoder table entry.
#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    /// Bits to pull for the next state (literal tables) or state + value bits.
    total_bits: u32,
    /// Extra value bits (value tables).
    value_bits: u32,
    /// Base of the next state.
    delta: i32,
    /// Symbol (literal tables) or value base (value tables).
    value: i32,
}

/// Builds an FSE decoding table (`fse_init_decoder_table` / `..._value_...`).
fn build_table(
    nstates: usize,
    freq: &[u16],
    extra_bits: Option<&[u8]>,
    base: Option<&[i32]>,
) -> Result<Vec<Entry>> {
    let mut t = Vec::with_capacity(nstates);
    let n_clz = (nstates as u32).leading_zeros() as i32;
    let mut sum = 0usize;
    for (i, &f) in freq.iter().enumerate() {
        let f = usize::from(f);
        if f == 0 {
            continue;
        }
        sum += f;
        if sum > nstates {
            return Err(corrupt("frequency table exceeds state count"));
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        if !(0..=31).contains(&k) {
            return Err(corrupt("frequency out of range"));
        }
        let j0 = ((2 * nstates) >> k) as i64 - f as i64;
        let vbits = u32::from(extra_bits.and_then(|e| e.get(i)).copied().unwrap_or(0));
        let value = match base {
            Some(b) => b.get(i).copied().unwrap_or(0),
            None => i as i32,
        };
        for j in 0..f as i64 {
            let (k_used, delta) = if j < j0 {
                (k, ((f as i64 + j) << k) - nstates as i64)
            } else {
                if k == 0 {
                    return Err(corrupt("frequency table entry"));
                }
                (k - 1, (j - j0) << (k - 1))
            };
            t.push(Entry {
                total_bits: k_used as u32 + vbits,
                value_bits: vbits,
                delta: i32::try_from(delta).map_err(|_| corrupt("state delta"))?,
                value,
            });
        }
    }
    t.resize(nstates, Entry::default());
    Ok(t)
}

/// Backwards-read bit stream with a 64-bit accumulator (`fse_in_stream64`).
struct BitIn<'a> {
    buf: &'a [u8],
    /// Bytes `buf[..pos]` are not consumed yet.
    pos: usize,
    accum: u64,
    nbits: u32,
}

impl<'a> BitIn<'a> {
    fn new(buf: &'a [u8], padding_bits: i32) -> Result<Self> {
        let take = if padding_bits != 0 { 8 } else { 7 };
        let pos = buf
            .len()
            .checked_sub(take)
            .ok_or_else(|| corrupt("bit stream too short"))?;
        let mut a = [0u8; 8];
        if let (Some(d), Some(s)) = (a.get_mut(..take), buf.get(pos..pos + take)) {
            d.copy_from_slice(s);
        }
        let accum = u64::from_le_bytes(a);
        let nbits = (padding_bits + if take == 8 { 64 } else { 56 }) as u32;
        if !(56..64).contains(&nbits) || accum >> nbits != 0 {
            return Err(corrupt("bit stream header"));
        }
        Ok(Self {
            buf,
            pos,
            accum,
            nbits,
        })
    }

    fn flush(&mut self) -> Result<()> {
        let add = (63 - self.nbits) & !7;
        let nbytes = (add / 8) as usize;
        let start = self
            .pos
            .checked_sub(nbytes)
            .ok_or_else(|| corrupt("bit stream underrun"))?;
        let mut a = [0u8; 8];
        if let (Some(d), Some(s)) = (a.get_mut(..nbytes), self.buf.get(start..self.pos)) {
            d.copy_from_slice(s);
        }
        self.pos = start;
        if add > 0 {
            self.accum = (self.accum << add) | u64::from_le_bytes(a);
            self.nbits += add;
        }
        Ok(())
    }

    fn pull(&mut self, n: u32) -> Result<u64> {
        if n > self.nbits {
            return Err(corrupt("bit stream exhausted"));
        }
        self.nbits -= n;
        let result = if self.nbits >= 64 {
            0
        } else {
            self.accum >> self.nbits
        };
        self.accum &= if self.nbits >= 64 {
            u64::MAX
        } else {
            (1u64 << self.nbits) - 1
        };
        Ok(result)
    }
}

fn next_state(table: &[Entry], state: &mut usize, input: &mut BitIn<'_>) -> Result<Entry> {
    let e = *table
        .get(*state)
        .ok_or_else(|| corrupt("state out of range"))?;
    let bits = input.pull(e.total_bits)?;
    let s = i64::from(e.delta) + (bits >> e.value_bits) as i64;
    *state = usize::try_from(s).map_err(|_| corrupt("state out of range"))?;
    Ok(e)
}

fn decode_literal(table: &[Entry], state: &mut usize, input: &mut BitIn<'_>) -> Result<u8> {
    let e = next_state(table, state, input)?;
    Ok(e.value as u8)
}

fn decode_value(table: &[Entry], state: &mut usize, input: &mut BitIn<'_>) -> Result<i64> {
    let e = *table
        .get(*state)
        .ok_or_else(|| corrupt("state out of range"))?;
    let bits = input.pull(e.total_bits)?;
    let s = i64::from(e.delta) + (bits >> e.value_bits) as i64;
    *state = usize::try_from(s).map_err(|_| corrupt("state out of range"))?;
    let mask = if e.value_bits == 0 {
        0
    } else {
        (1u64 << e.value_bits) - 1
    };
    Ok(i64::from(e.value) + (bits & mask) as i64)
}

fn decode_block(
    h: &BlockHeader,
    lit_payload: &[u8],
    lmd_payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    // Literals: four interleaved FSE states over one backwards bit stream.
    let lit_table = build_table(LITERAL_STATES, &h.literal_freq, None, None)?;
    let mut literals = Vec::with_capacity(h.n_literals as usize);
    {
        let mut input = BitIn::new(lit_payload, h.literal_bits)?;
        let mut states = h.literal_state.map(usize::from);
        for _ in 0..h.n_literals / 4 {
            input.flush()?;
            for st in states.iter_mut() {
                literals.push(decode_literal(&lit_table, st, &mut input)?);
            }
        }
    }

    // (L, M, D) triples.
    let l_table = build_table(L_STATES, &h.l_freq, Some(&L_EXTRA_BITS), Some(&L_BASE))?;
    let m_table = build_table(M_STATES, &h.m_freq, Some(&M_EXTRA_BITS), Some(&M_BASE))?;
    let d_table = build_table(D_STATES, &h.d_freq, Some(&D_EXTRA_BITS), Some(&D_BASE))?;
    let mut input = BitIn::new(lmd_payload, h.lmd_bits)?;
    let (mut ls, mut ms, mut ds) = (
        usize::from(h.l_state),
        usize::from(h.m_state),
        usize::from(h.d_state),
    );
    let block_start = out.len();
    let block_end = block_start
        .checked_add(h.n_raw_bytes as usize)
        .ok_or_else(|| corrupt("block size"))?;
    let mut lit_pos = 0usize;
    let mut d: i64 = -1;
    for _ in 0..h.n_matches {
        input.flush()?;
        let l = decode_value(&l_table, &mut ls, &mut input)?;
        let m = decode_value(&m_table, &mut ms, &mut input)?;
        let new_d = decode_value(&d_table, &mut ds, &mut input)?;
        if new_d != 0 {
            d = new_d;
        }
        let l = usize::try_from(l).map_err(|_| corrupt("literal length"))?;
        let m = usize::try_from(m).map_err(|_| corrupt("match length"))?;
        if out.len() + l + m > block_end {
            return Err(corrupt("block output overruns its declared size"));
        }
        let lits = literals
            .get(lit_pos..lit_pos + l)
            .ok_or_else(|| corrupt("literal run beyond decoded literals"))?;
        out.extend_from_slice(lits);
        lit_pos += l;
        if m > 0 {
            let dist = usize::try_from(d).map_err(|_| corrupt("match distance"))?;
            if dist == 0 || dist > out.len() {
                return Err(corrupt("match distance beyond output"));
            }
            let from = out.len() - dist;
            for k in 0..m {
                let b = *out.get(from + k).ok_or_else(|| corrupt("match copy"))?;
                out.push(b);
            }
        }
    }
    if out.len() != block_end {
        return Err(corrupt(&format!(
            "block produced {} bytes, header says {}",
            out.len() - block_start,
            h.n_raw_bytes
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_eos_blocks() {
        let mut s = b"bvx-".to_vec();
        s.extend_from_slice(&5u32.to_le_bytes());
        s.extend_from_slice(b"hello");
        s.extend_from_slice(b"bvx$");
        assert_eq!(decode(&s, 5).unwrap(), b"hello");
        assert!(decode(&s, 4).is_err());
        assert!(decode(&s, 6).is_err());
        assert!(decode(&s[..8], 5).is_err());
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for magic in [MAGIC_V1, MAGIC_V2, MAGIC_LZVN, MAGIC_RAW, 0] {
            for len in [0usize, 4, 12, 31, 32, 40, 64, 200, 1000, 4000] {
                for _ in 0..20 {
                    let mut s = magic.to_le_bytes().to_vec();
                    s.extend((0..len).map(|_| rnd() as u8));
                    if magic == MAGIC_V2 && s.len() >= 32 {
                        // Plausible header size so the decoder gets past the header.
                        let hs = 32 + (rnd() % 64);
                        s[24..28].copy_from_slice(&(hs as u32).to_le_bytes());
                    }
                    let _ = decode(&s, 1 + (rnd() % 70_000) as usize);
                }
            }
        }
    }
}
