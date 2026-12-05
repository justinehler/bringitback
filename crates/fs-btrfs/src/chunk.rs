//! Logical → physical address translation through the chunk tree.
//!
//! Btrfs addresses every tree block and data extent by a *logical* address. Chunks map
//! logical ranges onto one or more device stripes. Every profile's geometry is
//! implemented (SINGLE, DUP, RAID0, RAID1 / RAID1C3 / RAID1C4, RAID10, RAID5 and
//! RAID6 with rotating parity):
//!
//! * [`ChunkMap::map_all_devices`] returns every copy of a logical address on every
//!   member device;
//! * [`ChunkMap::map_all`] / [`ChunkMap::map`] keep only copies on the opened device;
//! * [`MultiDevice`] is the hook for multi-disk assembly: it holds the member devices
//!   that are available (matched by `devid`) and reads logical ranges with mirror
//!   fallback (DUP / RAID1 / RAID10) and single-stripe RAID5 / RAID6 parity
//!   reconstruction, reporting precisely which member devices are missing otherwise.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bib_fs::{BibFsError, BlockDevice};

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

/// One copy of a logical address on a member device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevPhys {
    /// Member device id (`btrfs_dev_item.devid`).
    pub devid: u64,
    /// Physical start on that device.
    pub phys: u64,
    /// Contiguous bytes from there (to the end of the stripe unit or chunk).
    pub len: u64,
}

/// The RAID5 / RAID6 full-stripe row holding a logical address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityRow {
    /// The stripe holding the address itself.
    pub target: DevPhys,
    /// The other data stripes of the row at the same in-stripe offset.
    pub other_data: Vec<DevPhys>,
    /// The P (XOR) parity stripe at the same in-stripe offset.
    pub parity: DevPhys,
}

/// Name of a chunk profile (`"SINGLE"`, `"DUP"`, `"RAID1"`, ...).
pub fn profile_name(ty: u64) -> &'static str {
    let p = ty & chunk_type::PROFILE_MASK;
    if p & chunk_type::RAID10 != 0 {
        "RAID10"
    } else if p & chunk_type::RAID0 != 0 {
        "RAID0"
    } else if p & chunk_type::RAID1C4 != 0 {
        "RAID1C4"
    } else if p & chunk_type::RAID1C3 != 0 {
        "RAID1C3"
    } else if p & chunk_type::RAID1 != 0 {
        "RAID1"
    } else if p & chunk_type::DUP != 0 {
        "DUP"
    } else if p & chunk_type::RAID6 != 0 {
        "RAID6"
    } else if p & chunk_type::RAID5 != 0 {
        "RAID5"
    } else {
        "SINGLE"
    }
}

fn stripe_unit(c: &Chunk) -> u64 {
    if c.stripe_len == 0 || c.stripe_len > (1 << 32) {
        DEFAULT_STRIPE_LEN
    } else {
        c.stripe_len
    }
}

fn parity_count(c: &Chunk) -> u64 {
    let p = c.ty & chunk_type::PROFILE_MASK;
    if p & chunk_type::RAID6 != 0 {
        2
    } else if p & chunk_type::RAID5 != 0 {
        1
    } else {
        0
    }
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

    /// The device id this map treats as local (`0` accepts every device).
    pub fn local_devid(&self) -> u64 {
        self.devid
    }

    /// Every copy of `logical` on every member device, plus how many bytes are
    /// contiguous from there (to the end of the stripe unit or chunk). This is the
    /// geometry hook for multi-device assembly ([`MultiDevice`]).
    pub fn map_all_devices(&self, logical: u64) -> Vec<DevPhys> {
        let Some(c) = self.find(logical) else {
            return Vec::new();
        };
        let off = logical - c.logical;
        let chunk_rest = c.length - off;
        let stripe_len = stripe_unit(c);
        let n = c.stripes.len() as u64;
        let profile = c.ty & chunk_type::PROFILE_MASK;
        let stripe_rest = stripe_len - off % stripe_len;
        let mut out = Vec::new();
        let mut push = |idx: u64, phys_off: u64, len: u64| {
            if let Some(s) = c.stripes.get(idx as usize) {
                if let Some(phys) = s.offset.checked_add(phys_off) {
                    out.push(DevPhys {
                        devid: s.devid,
                        phys,
                        len,
                    });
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
            let parity = parity_count(c);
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

    /// For a RAID5 / RAID6 chunk: the row of stripes needed to rebuild the stripe
    /// holding `logical` from P parity.
    pub fn parity_row(&self, logical: u64) -> Option<ParityRow> {
        let c = self.find(logical)?;
        let parity = parity_count(c);
        let n = c.stripes.len() as u64;
        if parity == 0 || n <= parity {
            return None;
        }
        let off = logical - c.logical;
        let stripe_len = stripe_unit(c);
        let data_stripes = n - parity;
        let nr = off / stripe_len;
        let row = nr / data_stripes;
        let within = off % stripe_len;
        let len = (stripe_len - within).min(c.length - off);
        let phys_off = row * stripe_len + within;
        let at = |idx: u64| -> Option<DevPhys> {
            let s = c.stripes.get(idx as usize)?;
            Some(DevPhys {
                devid: s.devid,
                phys: s.offset.checked_add(phys_off)?,
                len,
            })
        };
        let k = nr % data_stripes;
        let target = at((k + row) % n)?;
        let mut other_data = Vec::new();
        for j in (0..data_stripes).filter(|&j| j != k) {
            other_data.push(at((j + row) % n)?);
        }
        let parity = at((data_stripes + row) % n)?;
        Some(ParityRow {
            target,
            other_data,
            parity,
        })
    }

    /// Every physical copy of `logical` on this device, plus how many bytes are
    /// contiguous from there (to the end of the stripe unit or chunk).
    pub fn map_all(&self, logical: u64) -> Vec<PhysRange> {
        self.map_all_devices(logical)
            .into_iter()
            .filter(|d| self.on_device(d.devid))
            .map(|d| PhysRange {
                phys: d.phys,
                len: d.len,
            })
            .collect()
    }

    /// Every member device id referenced by a chunk stripe.
    pub fn devices_referenced(&self) -> BTreeSet<u64> {
        self.chunks
            .values()
            .flat_map(|c| c.stripes.iter().map(|s| s.devid))
            .collect()
    }

    /// Fraction of `c`'s logical bytes readable from the devices in `present`
    /// (mirrors, and single-stripe RAID5 / RAID6 parity rebuilds, count as readable).
    pub fn chunk_coverage(c: &Chunk, present: &BTreeSet<u64>) -> f64 {
        let n = c.stripes.len();
        if n == 0 {
            return 0.0;
        }
        let here = |i: usize| c.stripes.get(i).is_some_and(|s| present.contains(&s.devid));
        let local = (0..n).filter(|&i| here(i)).count();
        let profile = c.ty & chunk_type::PROFILE_MASK;
        if profile & chunk_type::RAID0 != 0 {
            local as f64 / n as f64
        } else if profile & chunk_type::RAID10 != 0 {
            let sub = usize::from(c.sub_stripes.max(1)).min(n);
            let groups = (n / sub).max(1);
            let ok = (0..groups)
                .filter(|g| (g * sub..((g + 1) * sub).min(n)).any(here))
                .count();
            ok as f64 / groups as f64
        } else if profile & (chunk_type::RAID5 | chunk_type::RAID6) != 0 {
            // One missing stripe per row is rebuilt from P parity.
            if n - local <= 1 {
                1.0
            } else {
                local as f64 / n as f64
            }
        } else if local > 0 {
            1.0
        } else {
            0.0
        }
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
                let stripe_len = stripe_unit(c);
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

/// The member devices of a (possibly multi-device) filesystem that are available,
/// keyed by `devid`: the hook for multi-disk assembly. Reads go through the chunk map
/// with mirror fallback and RAID5 / RAID6 single-stripe parity reconstruction.
#[derive(Clone, Default)]
pub struct MultiDevice {
    devs: BTreeMap<u64, Arc<dyn BlockDevice>>,
}

impl std::fmt::Debug for MultiDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiDevice")
            .field("devids", &self.devs.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Largest logical read [`MultiDevice::read_logical`] accepts in one call.
const MAX_LOGICAL_READ: usize = 256 << 20;

impl MultiDevice {
    /// Only the device `devid` (`0` stands for "whatever device the map's stripes
    /// name", used by single-device images whose devid is unknown).
    pub fn single(devid: u64, dev: Arc<dyn BlockDevice>) -> Self {
        let mut devs = BTreeMap::new();
        devs.insert(devid, dev);
        Self { devs }
    }

    /// Adds (or replaces) member `devid`.
    pub fn attach(&mut self, devid: u64, dev: Arc<dyn BlockDevice>) {
        self.devs.insert(devid, dev);
    }

    /// Ids of the available members.
    pub fn devids(&self) -> BTreeSet<u64> {
        self.devs.keys().copied().collect()
    }

    fn get(&self, devid: u64) -> Option<&Arc<dyn BlockDevice>> {
        self.devs
            .get(&devid)
            .or_else(|| self.devs.get(&0).filter(|_| self.devs.len() == 1))
    }

    /// Reads `buf.len()` bytes at logical address `logical`, trying every copy
    /// (DUP / RAID1 / RAID10 mirrors) and rebuilding a missing or unreadable RAID5 /
    /// RAID6 stripe from P parity. Fails when some part has no readable copy.
    pub fn read_logical(
        &self,
        map: &ChunkMap,
        logical: u64,
        buf: &mut [u8],
    ) -> Result<(), BibFsError> {
        if buf.len() > MAX_LOGICAL_READ {
            return Err(BibFsError::LimitExceeded(format!(
                "logical read of {} bytes",
                buf.len()
            )));
        }
        let mut done = 0usize;
        while done < buf.len() {
            let pos = logical
                .checked_add(done as u64)
                .ok_or_else(|| BibFsError::Corrupt("logical address overflows".into()))?;
            let copies = map.map_all_devices(pos);
            if copies.is_empty() {
                return Err(BibFsError::Corrupt(format!(
                    "logical address {pos} is not mapped by any chunk"
                )));
            }
            let want = buf.len() - done;
            let step = copies
                .iter()
                .map(|c| c.len)
                .min()
                .unwrap_or(0)
                .min(want as u64)
                .max(1) as usize;
            let Some(dst) = buf.get_mut(done..done + step) else {
                break;
            };
            let mut last: Option<BibFsError> = None;
            let mut ok = false;
            for c in &copies {
                match self.get(c.devid) {
                    Some(dev) => match dev.read_exact_at(c.phys, dst) {
                        Ok(()) => {
                            ok = true;
                            break;
                        }
                        Err(e) => last = Some(e.into()),
                    },
                    None => {
                        last = Some(BibFsError::NotFound(format!(
                            "logical {pos} lives on member device {} which is not attached",
                            c.devid
                        )))
                    }
                }
            }
            if !ok {
                match self.rebuild_from_parity(map, pos, dst) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(last.unwrap_or_else(|| {
                            BibFsError::Corrupt(format!("logical {pos} is unreadable"))
                        }))
                    }
                    Err(e) => return Err(e),
                }
            }
            done += step;
        }
        Ok(())
    }

    /// Rebuilds `dst` (the bytes at `pos`, within one stripe unit) as P parity XOR the
    /// other data stripes of its row. `Ok(false)` when the chunk has no parity or a
    /// needed stripe is unavailable.
    fn rebuild_from_parity(
        &self,
        map: &ChunkMap,
        pos: u64,
        dst: &mut [u8],
    ) -> Result<bool, BibFsError> {
        let Some(row) = map.parity_row(pos) else {
            return Ok(false);
        };
        if (dst.len() as u64) > row.parity.len {
            return Ok(false);
        }
        let Some(pdev) = self.get(row.parity.devid) else {
            return Ok(false);
        };
        if pdev.read_exact_at(row.parity.phys, dst).is_err() {
            return Ok(false);
        }
        let mut tmp = vec![0u8; dst.len()];
        for d in &row.other_data {
            let Some(dev) = self.get(d.devid) else {
                return Ok(false);
            };
            if dev.read_exact_at(d.phys, &mut tmp).is_err() {
                return Ok(false);
            }
            for (a, b) in dst.iter_mut().zip(&tmp) {
                *a ^= *b;
            }
        }
        Ok(true)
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

    /// A device whose reads fail inside `bad`.
    struct Flaky {
        data: Vec<u8>,
        bad: std::ops::Range<u64>,
    }

    impl BlockDevice for Flaky {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("medium error"));
            }
            let start = (offset as usize).min(self.data.len());
            let n = buf.len().min(self.data.len() - start);
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }

        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    fn chunk_on(logical: u64, length: u64, ty: u64, stripes: &[(u64, u64)]) -> Chunk {
        let mut c = chunk(logical, length, ty, &[]);
        c.num_stripes = stripes.len() as u16;
        c.stripes = stripes
            .iter()
            .map(|&(devid, offset)| Stripe {
                devid,
                offset,
                dev_uuid: [0; 16],
            })
            .collect();
        c
    }

    #[test]
    fn dup_data_falls_back_to_the_second_copy_on_read_errors() {
        let mut m = ChunkMap::new(1);
        m.insert(chunk(
            0,
            1 << 20,
            chunk_type::DATA | chunk_type::DUP,
            &[1 << 20, 2 << 20],
        ));
        let mut data = vec![0u8; 4 << 20];
        for (i, b) in data[(2 << 20)..(3 << 20)].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        // The first copy is unreadable around logical 8 KiB.
        let dev: Arc<dyn BlockDevice> = Arc::new(Flaky {
            data,
            bad: (1 << 20) + 8192..(1 << 20) + 12288,
        });
        let md = MultiDevice::single(1, dev);
        let mut buf = vec![0u8; 16384];
        md.read_logical(&m, 4096, &mut buf).unwrap();
        for (i, b) in buf.iter().enumerate() {
            assert_eq!(*b, ((4096 + i) % 251) as u8, "byte {i}");
        }
        assert_eq!(m.map_all_devices(0).len(), 2);
        assert_eq!(profile_name(chunk_type::DATA | chunk_type::DUP), "DUP");
    }

    #[test]
    fn mirror_and_raid10_geometry_across_devices() {
        let mut m = ChunkMap::new(1);
        m.insert(chunk_on(
            0,
            1 << 20,
            chunk_type::METADATA | chunk_type::RAID1C3,
            &[(1, 100 << 20), (2, 200 << 20), (3, 300 << 20)],
        ));
        let all = m.map_all_devices(4096);
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].devid, 3);
        assert_eq!(all[2].phys, (300 << 20) + 4096);
        // Only the local copy is "mapped" on device 1.
        assert_eq!(m.map_all(4096).len(), 1);
        let mut r10 = chunk_on(
            8 << 20,
            4 << 20,
            chunk_type::DATA | chunk_type::RAID10,
            &[(1, 10 << 20), (2, 10 << 20), (3, 10 << 20), (4, 10 << 20)],
        );
        r10.sub_stripes = 2;
        m.insert(r10.clone());
        // Stripe 1 of the logical stream lives on the second mirror pair (devices 3/4).
        let s1 = m.map_all_devices((8 << 20) + 65536);
        assert_eq!(s1.iter().map(|d| d.devid).collect::<Vec<_>>(), vec![3, 4]);
        assert_eq!(s1[0].phys, 10 << 20);
        let present: BTreeSet<u64> = [1].into_iter().collect();
        assert_eq!(ChunkMap::chunk_coverage(&r10, &present), 0.5);
        let present: BTreeSet<u64> = [1, 3].into_iter().collect();
        assert_eq!(ChunkMap::chunk_coverage(&r10, &present), 1.0);
        assert_eq!(
            m.devices_referenced().into_iter().collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
    }

    #[test]
    fn raid5_rebuilds_a_missing_stripe_from_parity() {
        // Three devices, stripe unit 64 KiB: rows rotate the parity stripe.
        let su = 65536usize;
        let c = chunk_on(
            0,
            4 * su as u64,
            chunk_type::DATA | chunk_type::RAID5,
            &[(1, 0), (2, 0), (3, 0)],
        );
        let mut m = ChunkMap::new(1);
        m.insert(c.clone());
        let logical: Vec<u8> = (0..4 * su).map(|i| (i * 7 % 253) as u8).collect();
        let mut disks = vec![vec![0u8; 2 * su]; 3];
        for row in 0..2usize {
            let mut parity = vec![0u8; su];
            for k in 0..2usize {
                let unit = row * 2 + k;
                let idx = (k + row) % 3;
                let src = &logical[unit * su..(unit + 1) * su];
                disks[idx][row * su..(row + 1) * su].copy_from_slice(src);
                for (p, b) in parity.iter_mut().zip(src) {
                    *p ^= *b;
                }
            }
            let pidx = (2 + row) % 3;
            disks[pidx][row * su..(row + 1) * su].copy_from_slice(&parity);
        }
        let row = m.parity_row(su as u64 * 2 + 5).unwrap();
        assert_eq!(row.target.devid, 2);
        assert_eq!(row.parity.devid, 1);
        let mut md = MultiDevice::default();
        for (i, d) in disks.iter().enumerate() {
            md.attach(
                i as u64 + 1,
                Arc::new(bib_io::MemoryBlockDevice::new(d.clone())),
            );
        }
        let mut all = vec![0u8; 4 * su];
        md.read_logical(&m, 0, &mut all).unwrap();
        assert_eq!(all, logical);
        // Device 2 is missing: its stripes are rebuilt from parity.
        let mut degraded = MultiDevice::default();
        for (i, d) in disks.iter().enumerate().filter(|(i, _)| *i != 1) {
            degraded.attach(
                i as u64 + 1,
                Arc::new(bib_io::MemoryBlockDevice::new(d.clone())),
            );
        }
        let mut all = vec![0u8; 4 * su];
        degraded.read_logical(&m, 0, &mut all).unwrap();
        assert_eq!(all, logical);
        let present: BTreeSet<u64> = [1, 3].into_iter().collect();
        assert_eq!(ChunkMap::chunk_coverage(&c, &present), 1.0);
        // Two members missing: unreadable stripes are reported, not invented.
        let mut lonely = MultiDevice::default();
        lonely.attach(
            1,
            Arc::new(bib_io::MemoryBlockDevice::new(disks[0].clone())),
        );
        let mut buf = vec![0u8; 4096];
        let err = lonely.read_logical(&m, su as u64, &mut buf).unwrap_err();
        assert!(err.to_string().contains("not attached"), "{err}");
    }
}
