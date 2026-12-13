//! ZAP objects (ZFS attribute processor): name → integer-array maps used for
//! directories, the MOS object directory, DSL child/snapshot maps, the ZPL master node
//! and SA registries.
//!
//! * **MicroZAP** (`ZBT_MICRO`): one block of 64-byte entries (`u64` value, 50-byte
//!   name).
//! * **FatZAP** (`ZBT_HEADER` + `ZBT_LEAF` blocks): a pointer table (embedded in the
//!   header block or external) to leaf blocks of 24-byte chunks holding entries and
//!   chained name/value arrays (values stored big-endian).
//!
//! Every entry is read by walking leaf chunks directly, so hash collisions and
//! partially damaged leaves do not hide other entries.

use std::collections::BTreeSet;

use bib_fs::BibFsError;

use crate::bytes::{corrupt, Endian};
use crate::dnode::Dnode;
use crate::pool::Pool;

/// `ZBT_LEAF`.
pub const ZBT_LEAF: u64 = 1 << 63;
/// `ZBT_HEADER`.
pub const ZBT_HEADER: u64 = (1 << 63) + 1;
/// `ZBT_MICRO`.
pub const ZBT_MICRO: u64 = (1 << 63) + 3;
/// `ZAP_MAGIC`.
pub const ZAP_MAGIC: u64 = 0x2F52_AB2AB;
/// `ZAP_LEAF_MAGIC`.
pub const ZAP_LEAF_MAGIC: u32 = 0x02AB_1EAF;
/// Size of a MicroZAP entry.
pub const MZAP_ENT_LEN: usize = 64;
/// Longest MicroZAP name (without NUL).
pub const MZAP_NAME_LEN: usize = 50;
/// Size of a leaf chunk.
pub const LEAF_CHUNK: usize = 24;
/// Bytes per array chunk.
pub const LEAF_ARRAY_BYTES: usize = 21;
/// End of a chunk chain.
pub const CHAIN_END: u16 = 0xFFFF;
/// `zap_flags`: keys are `u64` arrays.
pub const ZAP_FLAG_UINT64_KEY: u64 = 1 << 1;

const CHUNK_ENTRY: u8 = 252;
const CHUNK_ARRAY: u8 = 251;
const MAX_ENTRIES: usize = 50_000_000;
const MAX_ARRAY: usize = 1 << 20;

/// One ZAP entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZapEntry {
    /// Raw name bytes (string keys, without the NUL) or big-endian `u64` key bytes.
    pub name: Vec<u8>,
    /// Integer size of the value (1, 2, 4 or 8).
    pub int_len: u8,
    /// Values, widened to `u64`.
    pub values: Vec<u64>,
}

impl ZapEntry {
    /// Name as a (lossy) string.
    pub fn name_str(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    /// First value.
    pub fn value(&self) -> Option<u64> {
        self.values.first().copied()
    }

    /// The key of a `ZAP_FLAG_UINT64_KEY` ZAP.
    pub fn key_u64(&self) -> Option<u64> {
        let b: [u8; 8] = self.name.get(..8)?.try_into().ok()?;
        Some(u64::from_be_bytes(b))
    }
}

/// A whole ZAP.
#[derive(Debug, Clone, Default)]
pub struct Zap {
    /// Every entry found.
    pub entries: Vec<ZapEntry>,
    /// MicroZAP (`true`) or FatZAP.
    pub micro: bool,
    /// Leaf blocks that could not be read.
    pub damaged: usize,
    /// Listing stopped at `MAX_ENTRIES`: `entries` is partial.
    pub capped: bool,
}

impl Zap {
    /// The first value of the entry named `name`.
    pub fn get(&self, name: &str) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.name == name.as_bytes())
            .and_then(ZapEntry::value)
    }

    /// The entry named `name`.
    pub fn entry(&self, name: &str) -> Option<&ZapEntry> {
        self.entries.iter().find(|e| e.name == name.as_bytes())
    }
}

/// Reads every entry of the ZAP object `dn`.
pub fn read(pool: &Pool, dn: &Dnode) -> Result<Zap, BibFsError> {
    let b0 = pool
        .read_object_block(dn, 0)?
        .ok_or_else(|| corrupt("ZAP has no first block"))?;
    let e = b0.endian;
    match e.u64(&b0.data, 0) {
        ZBT_MICRO => Ok(Zap {
            entries: parse_micro(&b0.data, e),
            micro: true,
            damaged: 0,
            capped: false,
        }),
        ZBT_HEADER => read_fat(pool, dn, &b0.data, e),
        other => Err(corrupt(format!("not a ZAP (block type {other:#x})"))),
    }
}

/// Parses a MicroZAP block.
pub fn parse_micro(b: &[u8], e: Endian) -> Vec<ZapEntry> {
    let mut out = Vec::new();
    for ent in b.as_chunks::<MZAP_ENT_LEN>().0.iter().skip(1) {
        let name_raw = ent.get(14..14 + MZAP_NAME_LEN).unwrap_or_default();
        let len = name_raw
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_raw.len());
        if len == 0 {
            continue;
        }
        out.push(ZapEntry {
            name: name_raw.get(..len).unwrap_or_default().to_vec(),
            int_len: 8,
            values: vec![e.u64(ent, 0)],
        });
    }
    out
}

fn read_fat(pool: &Pool, dn: &Dnode, hdr: &[u8], e: Endian) -> Result<Zap, BibFsError> {
    if e.u64(hdr, 8) != ZAP_MAGIC {
        return Err(corrupt("FatZAP header has a bad magic"));
    }
    let zt_blk = e.u64(hdr, 16);
    let zt_numblks = e.u64(hdr, 24);
    let zt_shift = e.u64(hdr, 32);
    let flags = e.u64(hdr, 96);
    let name_int = if flags & ZAP_FLAG_UINT64_KEY != 0 {
        8
    } else {
        1
    };
    let bs = hdr.len();
    let mut leaves: BTreeSet<u64> = BTreeSet::new();
    let mut damaged = 0usize;
    let max_entries = if zt_shift >= 40 { 0 } else { 1u64 << zt_shift };
    if zt_numblks == 0 {
        // Embedded pointer table: the second half of the header block.
        let half = bs / 2;
        let n = (max_entries as usize).min(half / 8);
        for i in 0..n {
            leaves.insert(e.u64(hdr, half + i * 8));
        }
    } else {
        let per_block = (bs / 8) as u64;
        let mut remaining = max_entries;
        for k in 0..zt_numblks.min(1 << 20) {
            if remaining == 0 {
                break;
            }
            match pool.read_object_block(dn, zt_blk.saturating_add(k)) {
                Ok(Some(b)) => {
                    for i in 0..per_block.min(remaining) {
                        leaves.insert(b.endian.u64(&b.data, (i * 8) as usize));
                    }
                }
                _ => damaged += 1,
            }
            remaining = remaining.saturating_sub(per_block);
        }
    }
    if leaves.is_empty() || damaged > 0 {
        // Fall back to every block that looks like a leaf.
        for id in 1..=dn.maxblkid.min(1 << 20) {
            leaves.insert(id);
        }
    }
    let mut entries = Vec::new();
    for id in leaves {
        if id == 0 || id > dn.maxblkid {
            continue;
        }
        match pool.read_object_block(dn, id) {
            Ok(Some(b)) => {
                if b.endian.u64(&b.data, 0) != ZBT_LEAF {
                    continue;
                }
                match parse_leaf(&b.data, b.endian, name_int) {
                    Some(mut v) => entries.append(&mut v),
                    None => damaged += 1,
                }
            }
            Ok(None) => {}
            Err(_) => damaged += 1,
        }
        if entries.len() > MAX_ENTRIES {
            entries.truncate(MAX_ENTRIES);
            return Ok(Zap {
                entries,
                micro: false,
                damaged,
                capped: true,
            });
        }
    }
    Ok(Zap {
        entries,
        micro: false,
        damaged,
        capped: false,
    })
}

/// Geometry of a leaf block of `bs` bytes: (first chunk offset, chunk count).
pub fn leaf_geometry(bs: usize) -> Option<(usize, usize)> {
    if !bs.is_power_of_two() || bs < 512 {
        return None;
    }
    let shift = bs.trailing_zeros() as usize;
    let hash_entries = 1usize << (shift - 5);
    let first = 48 + 2 * hash_entries;
    let n = (bs - 2 * hash_entries) / LEAF_CHUNK - 2;
    Some((first, n))
}

/// Parses every entry of one leaf block.
pub fn parse_leaf(b: &[u8], e: Endian, name_int: usize) -> Option<Vec<ZapEntry>> {
    if e.u32(b, 24) != ZAP_LEAF_MAGIC {
        return None;
    }
    let (first, n) = leaf_geometry(b.len())?;
    let chunk = |i: u16| -> Option<&[u8]> {
        let i = usize::from(i);
        if i >= n {
            return None;
        }
        b.get(first + i * LEAF_CHUNK..first + (i + 1) * LEAF_CHUNK)
    };
    let array = |start: u16, len: usize| -> Option<Vec<u8>> {
        if len > MAX_ARRAY {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = start;
        let mut hops = 0usize;
        while out.len() < len {
            let c = chunk(cur)?;
            if *c.first()? != CHUNK_ARRAY || hops > n {
                return None;
            }
            let take = (len - out.len()).min(LEAF_ARRAY_BYTES);
            out.extend_from_slice(c.get(1..1 + take)?);
            cur = e.u16(c, 22);
            hops += 1;
        }
        Some(out)
    };
    let mut out = Vec::new();
    for i in 0..n {
        let Some(c) = chunk(i as u16) else {
            break;
        };
        if c.first() != Some(&CHUNK_ENTRY) {
            continue;
        }
        let int_len = *c.get(1)?;
        let name_chunk = e.u16(c, 4);
        let name_numints = usize::from(e.u16(c, 6));
        let value_chunk = e.u16(c, 8);
        let value_numints = usize::from(e.u16(c, 10));
        if !matches!(int_len, 1 | 2 | 4 | 8) {
            continue;
        }
        let Some(mut name) = array(name_chunk, name_numints * name_int) else {
            continue;
        };
        if name_int == 1 && name.last() == Some(&0) {
            name.pop();
        }
        let Some(raw) = array(value_chunk, value_numints * usize::from(int_len)) else {
            continue;
        };
        let values = raw
            .chunks_exact(usize::from(int_len))
            .map(|c| c.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
            .collect();
        out.push(ZapEntry {
            name,
            int_len,
            values,
        });
    }
    Some(out)
}

/// Encoders used by test image generators.
pub mod encode {
    use super::*;
    use crate::bytes::put;

    /// A MicroZAP block of `bs` bytes (names ≤ 50 bytes).
    pub fn micro(entries: &[(&str, u64)], bs: usize, e: Endian) -> Vec<u8> {
        let mut b = vec![0u8; bs];
        put(&mut b, 0, &e.put_u64(ZBT_MICRO));
        put(&mut b, 8, &e.put_u64(0x1234_5678)); // salt
        for (i, (name, v)) in entries.iter().enumerate() {
            let off = (i + 1) * MZAP_ENT_LEN;
            put(&mut b, off, &e.put_u64(*v));
            put(&mut b, off + 8, &e.put_u32(i as u32));
            put(&mut b, off + 14, name.as_bytes());
        }
        b
    }

    /// A FatZAP: header block (embedded pointer table, every slot pointing at leaf 1)
    /// plus one leaf per `per_leaf` entries; returns the blocks in order. Entries are
    /// `(name bytes, int_len, values)`.
    pub fn fat(
        entries: &[(Vec<u8>, u8, Vec<u64>)],
        bs: usize,
        e: Endian,
        flags: u64,
    ) -> Vec<Vec<u8>> {
        let (first, n) = leaf_geometry(bs).unwrap_or((0, 0));
        let mut leaves: Vec<Vec<u8>> = Vec::new();
        let mut cur: Option<(Vec<u8>, usize)> = None;
        let name_int = if flags & ZAP_FLAG_UINT64_KEY != 0 {
            8
        } else {
            1
        };
        for (name, int_len, values) in entries {
            let mut name_bytes = name.clone();
            if name_int == 1 {
                name_bytes.push(0);
            }
            let mut val_bytes = Vec::new();
            for v in values {
                let be = v.to_be_bytes();
                val_bytes
                    .extend_from_slice(be.get(8 - usize::from(*int_len)..).unwrap_or_default());
            }
            let need = 1
                + name_bytes.len().div_ceil(LEAF_ARRAY_BYTES)
                + val_bytes.len().div_ceil(LEAF_ARRAY_BYTES).max(1);
            if cur.as_ref().is_none_or(|(_, used)| used + need > n) {
                if let Some((l, _)) = cur.take() {
                    leaves.push(l);
                }
                let mut l = vec![0u8; bs];
                put(&mut l, 0, &e.put_u64(ZBT_LEAF));
                put(&mut l, 24, &e.put_u32(ZAP_LEAF_MAGIC));
                // Empty hash table.
                for h in 0..(first - 48) / 2 {
                    put(&mut l, 48 + h * 2, &e.put_u16(CHAIN_END));
                }
                cur = Some((l, 0));
            }
            let Some((l, used)) = cur.as_mut() else {
                continue;
            };
            let entry_idx = *used;
            *used += 1;
            let write_array = |l: &mut Vec<u8>, used: &mut usize, data: &[u8]| -> u16 {
                let start = *used as u16;
                let chunks = data.len().div_ceil(LEAF_ARRAY_BYTES).max(1);
                for k in 0..chunks {
                    let off = first + (*used) * LEAF_CHUNK;
                    put(l, off, &[CHUNK_ARRAY]);
                    let part = data
                        .get(k * LEAF_ARRAY_BYTES..((k + 1) * LEAF_ARRAY_BYTES).min(data.len()))
                        .unwrap_or_default();
                    put(l, off + 1, part);
                    let next = if k + 1 == chunks {
                        CHAIN_END
                    } else {
                        (*used + 1) as u16
                    };
                    put(l, off + 22, &e.put_u16(next));
                    *used += 1;
                }
                start
            };
            let name_chunk = write_array(l, used, &name_bytes);
            let value_chunk = write_array(l, used, &val_bytes);
            let off = first + entry_idx * LEAF_CHUNK;
            put(l, off, &[CHUNK_ENTRY, *int_len]);
            put(l, off + 2, &e.put_u16(CHAIN_END));
            put(l, off + 4, &e.put_u16(name_chunk));
            put(l, off + 6, &e.put_u16((name_bytes.len() / name_int) as u16));
            put(l, off + 8, &e.put_u16(value_chunk));
            put(l, off + 10, &e.put_u16(values.len() as u16));
        }
        if let Some((l, used)) = cur.take() {
            let _ = used;
            leaves.push(l);
        }
        if leaves.is_empty() {
            let mut l = vec![0u8; bs];
            put(&mut l, 0, &e.put_u64(ZBT_LEAF));
            put(&mut l, 24, &e.put_u32(ZAP_LEAF_MAGIC));
            leaves.push(l);
        }
        // Header: embedded pointer table of 2^shift entries spread over the leaves.
        let mut h = vec![0u8; bs];
        put(&mut h, 0, &e.put_u64(ZBT_HEADER));
        put(&mut h, 8, &e.put_u64(ZAP_MAGIC));
        let half = bs / 2;
        let shift = (half / 8).trailing_zeros() as u64;
        put(&mut h, 32, &e.put_u64(shift));
        put(&mut h, 56, &e.put_u64(leaves.len() as u64 + 1)); // freeblk
        put(&mut h, 64, &e.put_u64(leaves.len() as u64));
        put(&mut h, 72, &e.put_u64(entries.len() as u64));
        put(&mut h, 80, &e.put_u64(0x9876_5432));
        put(&mut h, 96, &e.put_u64(flags));
        let slots = half / 8;
        for i in 0..slots {
            let leaf = 1 + (i * leaves.len()) / slots;
            put(&mut h, half + i * 8, &e.put_u64(leaf as u64));
        }
        let mut out = vec![h];
        out.extend(leaves);
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn micro_and_leaf_roundtrip() {
        for e in [Endian::Little, Endian::Big] {
            let b = encode::micro(&[("ROOT", 34), ("VERSION", 5)], 512, e);
            let ents = parse_micro(&b, e);
            assert_eq!(ents.len(), 2);
            assert_eq!(ents[0].name, b"ROOT");
            assert_eq!(ents[0].values, vec![34]);
            let long = "x".repeat(200);
            let entries: Vec<(Vec<u8>, u8, Vec<u64>)> = (0..100u64)
                .map(|i| (format!("{long}-{i}").into_bytes(), 8, vec![i * 3]))
                .chain(std::iter::once((b"2".to_vec(), 2, vec![5, 6, 7, 8])))
                .collect();
            let blocks = encode::fat(&entries, 4096, e, 0);
            assert!(blocks.len() > 2);
            let mut found = Vec::new();
            for l in &blocks[1..] {
                found.extend(parse_leaf(l, e, 1).unwrap());
            }
            assert_eq!(found.len(), entries.len());
            let two = found.iter().find(|x| x.name == b"2").unwrap();
            assert_eq!(two.values, vec![5, 6, 7, 8]);
            assert_eq!(two.int_len, 2);
            assert!(found
                .iter()
                .any(|x| x.name == format!("{long}-99").as_bytes() && x.values == vec![297]));
        }
        assert_eq!(leaf_geometry(16384), Some((48 + 1024, 638)));
    }
}
