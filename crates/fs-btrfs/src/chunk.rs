//! Logical → physical address translation through the chunk tree.
//!
//! Btrfs addresses every tree block and data extent by a *logical* address. Chunks map
//! logical ranges onto one or more device stripes. This module supports the profiles
//! found on a single device (SINGLE, DUP, and RAID0/RAID1/RAID10/RAID5/RAID6 whose
//! stripes happen to live on this device). Stripes on other devices are reported as
//! unmapped.

use std::collections::BTreeMap;

use crate::structs::{chunk_type, key_type, Chunk, Key, DISK_KEY_SIZE};

/// Default stripe unit when a chunk carries a nonsensical `stripe_len`.
const DEFAULT_STRIPE_LEN: u64 = 64 * 1024;
/// Upper bound on the number of chunks kept.
pub const MAX_CHUNKS: usize = 1 << 20;

/// A physical byte range on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    /// Physical start.
    pub phys: u64,
    /// Length.
    pub len: u64,
}

/// Every known chunk, keyed by logical start.
#[derive(Debug, Clone, Default)]
pub struct ChunkMap {
    chunks: BTreeMap<u64, Chunk>,
    devid: u64,
}

impl ChunkMap {
    /// An empty map for the device with id `devid` (`0` accepts every device).
    pub fn new(devid: u64) -> Self {
        Self {
            chunks: BTreeMap::new(),
            devid,
        }
    }

    /// Parses the superblock's `sys_chunk_array` into a bootstrap map.
    pub fn from_sys_chunk_array(devid: u64, array: &[u8]) -> Self {
        let mut map = Self::new(devid);
        let mut p = 0usize;
        while let Some(key) = Key::parse(array, p) {
            if key.ty != key_type::CHUNK_ITEM {
                break;
            }
            let Some((chunk, size)) = Chunk::parse(array, p + DISK_KEY_SIZE, key.offset) else {
                break;
            };
            map.insert(chunk);
            p += DISK_KEY_SIZE + size;
        }
        map
    }

    /// Adds a chunk unless it is empty or overlaps a known chunk.
    pub fn insert(&mut self, chunk: Chunk) -> bool {
        if chunk.length == 0 || chunk.stripes.is_empty() || self.chunks.len() >= MAX_CHUNKS {
            return false;
        }
        let Some(end) = chunk.logical.checked_add(chunk.length) else {
            return false;
        };
        if let Some(prev) = self.find(chunk.logical) {
            return prev.logical == chunk.logical && prev.length == chunk.length;
        }
        if let Some((&next, _)) = self.chunks.range(chunk.logical..).next() {
            if next < end {
                return false;
            }
        }
        self.chunks.insert(chunk.logical, chunk);
        true
    }

    /// Number of chunks.
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// `true` when no chunk is known.
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Every chunk, by logical address.
    pub fn chunks(&self) -> impl Iterator<Item = &Chunk> {
        self.chunks.values()
    }

    /// The chunk containing `logical`.
    pub fn find(&self, logical: u64) -> Option<&Chunk> {
        let (_, c) = self.chunks.range(..=logical).next_back()?;
        (logical - c.logical < c.length).then_some(c)
    }

    fn on_device(&self, devid: u64) -> bool {
        self.devid == 0 || devid == self.devid
    }

    /// Every physical copy of `logical` on this device, plus how many bytes are
    /// contiguous from there (to the end of the stripe unit or chunk).
    pub fn map_all(&self, logical: u64) -> Vec<PhysRange> {
        let Some(c) = self.find(logical) else {
            return Vec::new();
        };
        let off = logical - c.logical;
        let chunk_rest = c.length - off;
        let stripe_len = if c.stripe_len == 0 || c.stripe_len > (1 << 32) {
            DEFAULT_STRIPE_LEN
        } else {
            c.stripe_len
        };
        let n = c.stripes.len() as u64;
        let profile = c.ty & chunk_type::PROFILE_MASK;
        let stripe_rest = stripe_len - off % stripe_len;
        let mut out = Vec::new();
        let mut push = |idx: u64, phys_off: u64, len: u64| {
            if let Some(s) = c.stripes.get(idx as usize) {
                if self.on_device(s.devid) {
                    if let Some(phys) = s.offset.checked_add(phys_off) {
                        out.push(PhysRange { phys, len });
                    }
                }
            }
        };
        if profile & chunk_type::RAID0 != 0 {
            let nr = off / stripe_len;
            let row = nr / n;
            push(
                nr % n,
                row * stripe_len + off % stripe_len,
                stripe_rest.min(chunk_rest),
            );
        } else if profile & chunk_type::RAID10 != 0 {
            let sub = u64::from(c.sub_stripes.max(1)).min(n);
            let factor = (n / sub).max(1);
            let nr = off / stripe_len;
            let first = (nr % factor) * sub;
            let phys_off = (nr / factor) * stripe_len + off % stripe_len;
            for i in first..(first + sub).min(n) {
                push(i, phys_off, stripe_rest.min(chunk_rest));
            }
        } else if profile & (chunk_type::RAID5 | chunk_type::RAID6) != 0 {
            let parity = if profile & chunk_type::RAID6 != 0 {
                2
            } else {
                1
            };
            if n > parity {
                let data_stripes = n - parity;
                let nr = off / stripe_len;
                let row = nr / data_stripes;
                let idx = (nr % data_stripes + row) % n;
                push(
                    idx,
                    row * stripe_len + off % stripe_len,
                    stripe_rest.min(chunk_rest),
                );
            }
        } else {
            // SINGLE, DUP, RAID1, RAID1C3, RAID1C4: every stripe is a full mirror.
            for i in 0..n {
                push(i, off, chunk_rest);
            }
        }
        out
    }

    /// The first physical copy of `logical`.
    pub fn map(&self, logical: u64) -> Option<PhysRange> {
        self.map_all(logical).into_iter().next()
    }

    /// Maps `[logical, logical + len)` onto physical ranges (first copy), splitting at
    /// stripe boundaries. `None` when any part is unmapped.
    pub fn map_range(&self, logical: u64, len: u64) -> Option<Vec<PhysRange>> {
        let mut out = Vec::new();
        let mut pos = logical;
        let end = logical.checked_add(len)?;
        while pos < end {
            let r = self.map(pos)?;
            let take = r.len.min(end - pos);
            if take == 0 {
                return None;
            }
            match out.last_mut() {
                Some(PhysRange { phys, len }) if phys.checked_add(*len) == Some(r.phys) => {
                    *len += take;
                }
                _ => out.push(PhysRange {
                    phys: r.phys,
                    len: take,
                }),
            }
            pos += take;
            if out.len() > 1 << 20 {
                return None;
            }
        }
        Some(out)
    }

    /// Every physical byte range (all copies) backing `[logical, logical + len)`.
    pub fn physical_ranges(&self, logical: u64, len: u64) -> Vec<PhysRange> {
        let mut out = Vec::new();
        let mut pos = logical;
        let end = logical.saturating_add(len);
        while pos < end && out.len() < 1 << 20 {
            let copies = self.map_all(pos);
            let step = copies
                .iter()
                .map(|r| r.len)
                .min()
                .unwrap_or_else(|| {
                    // Unmapped: skip to the next chunk.
                    self.chunks
                        .range(pos..)
                        .next()
                        .map(|(&s, _)| s - pos)
                        .unwrap_or(end - pos)
                })
                .min(end - pos)
                .max(1);
            for r in copies {
                out.push(PhysRange {
                    phys: r.phys,
                    len: step,
                });
            }
            pos = pos.saturating_add(step);
        }
        out
    }

    /// Physical ranges of every stripe of chunks whose type matches `mask`.
    pub fn stripe_extents(&self, mask: u64) -> Vec<PhysRange> {
        let mut out = Vec::new();
        for c in self.chunks.values().filter(|c| c.ty & mask != 0) {
            let per_stripe = stripe_footprint(c);
            for s in &c.stripes {
                if self.on_device(s.devid) {
                    out.push(PhysRange {
                        phys: s.offset,
                        len: per_stripe,
                    });
                }
            }
        }
        out
    }

    /// Reverse lookup: the logical address stored at physical `phys`, if any chunk
    /// stripe covers it (first match; striped profiles resolved).
    pub fn logical_of(&self, phys: u64) -> Option<u64> {
        for c in self.chunks.values() {
            let foot = stripe_footprint(c);
            for (i, s) in c.stripes.iter().enumerate() {
                if !self.on_device(s.devid) || phys < s.offset || phys - s.offset >= foot {
                    continue;
                }
                let rel = phys - s.offset;
                let profile = c.ty & chunk_type::PROFILE_MASK;
                let stripe_len = if c.stripe_len == 0 || c.stripe_len > (1 << 32) {
                    DEFAULT_STRIPE_LEN
                } else {
                    c.stripe_len
                };
                let (row, within) = (rel / stripe_len, rel % stripe_len);
                let n = c.stripes.len() as u64;
                let i = i as u64;
                let unit = if profile & chunk_type::RAID0 != 0 {
                    Some(row * n + i)
                } else if profile & chunk_type::RAID10 != 0 {
                    let sub = u64::from(c.sub_stripes.max(1)).min(n);
                    Some(row * (n / sub).max(1) + i / sub)
                } else if profile & (chunk_type::RAID5 | chunk_type::RAID6) != 0 {
                    let parity = if profile & chunk_type::RAID6 != 0 {
                        2
                    } else {
                        1
                    };
                    let data = n.saturating_sub(parity);
                    let col = (i + n - row % n) % n;
                    (col < data).then_some(row * data + col)
                } else {
                    return c.logical.checked_add(rel);
                };
                if let Some(unit) = unit {
                    let lo = unit.checked_mul(stripe_len)?.checked_add(within)?;
                    if lo < c.length {
                        return c.logical.checked_add(lo);
                    }
                }
            }
        }
        None
    }
}

/// Bytes each stripe of `c` occupies on its device.
pub fn stripe_footprint(c: &Chunk) -> u64 {
    let n = c.stripes.len().max(1) as u64;
    let profile = c.ty & chunk_type::PROFILE_MASK;
    if profile & chunk_type::RAID0 != 0 {
        c.length.div_ceil(n)
    } else if profile & chunk_type::RAID10 != 0 {
        let sub = u64::from(c.sub_stripes.max(1)).min(n);
        c.length.div_ceil((n / sub).max(1))
    } else if profile & chunk_type::RAID5 != 0 && n > 1 {
        c.length.div_ceil(n - 1)
    } else if profile & chunk_type::RAID6 != 0 && n > 2 {
        c.length.div_ceil(n - 2)
    } else {
        c.length
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::structs::Stripe;

    fn chunk(logical: u64, length: u64, ty: u64, stripes: &[u64]) -> Chunk {
        Chunk {
            logical,
            length,
            owner: 2,
            stripe_len: 65536,
            ty,
            sector_size: 4096,
            num_stripes: stripes.len() as u16,
            sub_stripes: if ty & chunk_type::RAID10 != 0 { 2 } else { 1 },
            stripes: stripes
                .iter()
                .map(|&o| Stripe {
                    devid: 1,
                    offset: o,
                    dev_uuid: [0; 16],
                })
                .collect(),
        }
    }

    #[test]
    fn single_and_dup() {
        let mut m = ChunkMap::new(1);
        assert!(m.insert(chunk(1 << 20, 4 << 20, chunk_type::SYSTEM, &[1 << 20])));
        assert!(m.insert(chunk(
            32 << 20,
            8 << 20,
            chunk_type::METADATA | chunk_type::DUP,
            &[5 << 20, 13 << 20]
        )));
        // Overlap rejected.
        assert!(!m.insert(chunk(2 << 20, 1 << 20, chunk_type::DATA, &[0])));
        assert_eq!(m.map((1 << 20) + 5).unwrap().phys, (1 << 20) + 5);
        let dup = m.map_all((32 << 20) + 4096);
        assert_eq!(dup.len(), 2);
        assert_eq!(dup[0].phys, (5 << 20) + 4096);
        assert_eq!(dup[1].phys, (13 << 20) + 4096);
        assert!(m.map(100 << 20).is_none());
        assert!(m.map_range((5 << 20) - 10, 20).is_none());
        assert_eq!(m.logical_of((13 << 20) + 7), Some((32 << 20) + 7));
        assert_eq!(m.physical_ranges(32 << 20, 4096).len(), 2);
    }

    #[test]
    fn raid0_on_one_device() {
        let mut m = ChunkMap::new(1);
        // Two stripes of 1 MiB each on the same device: logical 0..2 MiB.
        m.insert(chunk(
            0,
            2 << 20,
            chunk_type::DATA | chunk_type::RAID0,
            &[10 << 20, 20 << 20],
        ));
        assert_eq!(
            m.map(0).unwrap(),
            PhysRange {
                phys: 10 << 20,
                len: 65536
            }
        );
        assert_eq!(m.map(65536).unwrap().phys, 20 << 20);
        assert_eq!(m.map(131072 + 5).unwrap().phys, (10 << 20) + 65536 + 5);
        let r = m.map_range(60000, 10000).unwrap();
        assert_eq!(
            r,
            vec![
                PhysRange {
                    phys: (10 << 20) + 60000,
                    len: 5536
                },
                PhysRange {
                    phys: 20 << 20,
                    len: 4464
                }
            ]
        );
        assert_eq!(m.logical_of((20 << 20) + 65536 + 3), Some(3 * 65536 + 3));
    }

    #[test]
    fn sys_chunk_array_parsing() {
        let c = chunk(1 << 20, 4 << 20, chunk_type::SYSTEM, &[1 << 20]);
        let mut arr = Vec::new();
        arr.extend_from_slice(&Key::new(256, key_type::CHUNK_ITEM, c.logical).encode());
        arr.extend_from_slice(&c.length.to_le_bytes());
        arr.extend_from_slice(&c.owner.to_le_bytes());
        arr.extend_from_slice(&c.stripe_len.to_le_bytes());
        arr.extend_from_slice(&c.ty.to_le_bytes());
        arr.extend_from_slice(&[0u8; 8]);
        arr.extend_from_slice(&4096u32.to_le_bytes());
        arr.extend_from_slice(&1u16.to_le_bytes());
        arr.extend_from_slice(&1u16.to_le_bytes());
        arr.extend_from_slice(&1u64.to_le_bytes());
        arr.extend_from_slice(&c.stripes[0].offset.to_le_bytes());
        arr.extend_from_slice(&[0u8; 16]);
        let m = ChunkMap::from_sys_chunk_array(1, &arr);
        assert_eq!(m.len(), 1);
        assert_eq!(m.map(1 << 20).unwrap().phys, 1 << 20);
        // Truncated arrays never panic.
        for cut in 0..arr.len() {
            let _ = ChunkMap::from_sys_chunk_array(1, &arr[..cut]);
        }
    }
}
