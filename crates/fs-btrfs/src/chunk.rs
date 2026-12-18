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
//! * [`MultiDevice`] handles multi-disk assembly: it probes member superblocks
//!   ([`MultiDevice::open`]), indexes attached devices by `devid`, and reads logical
//!   ranges with mirror fallback (DUP / RAID1 / RAID1C3 / RAID1C4 / RAID10), full RAID5
//!   P-parity and RAID6 GF(2^8) Reed-Solomon (1- and 2-disk) reconstruction, and
//!   checksum-verified failover.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bib_fs::{BibFsError, BlockDevice};
use bib_io::bytes::format_uuid;

use crate::checksum::Verify;
use crate::raid6;
use crate::structs::{chunk_type, corrupt, key_type, Chunk, Key, DISK_KEY_SIZE};
use crate::volume::{read_superblocks, SuperCandidate};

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
    /// Logical column index (`0..data_stripes.len()`) of `target` within the row,
    /// matching the GF(2^8) generator exponent `2^i` for RAID6 `Q` syndrome.
    pub target_index: usize,
    /// Every data stripe of the row in ascending logical order (`D_0 .. D_{m-1}`),
    /// at the same in-stripe offset.
    pub data_stripes: Vec<DevPhys>,
    /// The other data stripes of the row at the same in-stripe offset.
    pub other_data: Vec<DevPhys>,
    /// The P (XOR) parity stripe at the same in-stripe offset.
    pub parity: DevPhys,
    /// The Q (GF(2^8) Reed-Solomon) parity stripe for RAID6, or `None` for RAID5.
    pub parity_q: Option<DevPhys>,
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
            if let Some(phys_off) = row
                .checked_mul(stripe_len)
                .and_then(|x| x.checked_add(off % stripe_len))
            {
                push(nr % n, phys_off, stripe_rest.min(chunk_rest));
            }
        } else if profile & chunk_type::RAID10 != 0 {
            let sub = u64::from(c.sub_stripes.max(1)).min(n);
            let factor = (n / sub).max(1);
            let nr = off / stripe_len;
            let first = (nr % factor) * sub;
            if let Some(phys_off) = (nr / factor)
                .checked_mul(stripe_len)
                .and_then(|x| x.checked_add(off % stripe_len))
            {
                for i in first..(first + sub).min(n) {
                    push(i, phys_off, stripe_rest.min(chunk_rest));
                }
            }
        } else if profile & (chunk_type::RAID5 | chunk_type::RAID6) != 0 {
            let parity = parity_count(c);
            if n > parity {
                let data_stripes = n - parity;
                let nr = off / stripe_len;
                let row = nr / data_stripes;
                let rot = row % n;
                let idx = (rot + nr % data_stripes) % n;
                if let Some(phys_off) = row
                    .checked_mul(stripe_len)
                    .and_then(|x| x.checked_add(off % stripe_len))
                {
                    push(idx, phys_off, stripe_rest.min(chunk_rest));
                }
            }
        } else {
            // SINGLE, DUP, RAID1, RAID1C3, RAID1C4: every stripe is a full mirror.
            for i in 0..n {
                push(i, off, chunk_rest);
            }
        }
        out
    }

    /// For a RAID5 / RAID6 chunk: the full-stripe row holding `logical` (all data
    /// stripes in logical order, P parity, and Q parity for RAID6).
    pub fn parity_row(&self, logical: u64) -> Option<ParityRow> {
        let c = self.find(logical)?;
        let parity_cnt = parity_count(c);
        let n = c.stripes.len() as u64;
        if parity_cnt == 0 || n <= parity_cnt {
            return None;
        }
        let data_stripes_cnt = n - parity_cnt;
        // Bound stripe count against hostile metadata (GF(2^8) supports <= 255 data stripes).
        if (parity_cnt == 2 && data_stripes_cnt > raid6::MAX_DATA_STRIPES as u64) || n > 4096 {
            return None;
        }
        let off = logical - c.logical;
        let stripe_len = stripe_unit(c);
        let nr = off / stripe_len;
        let row = nr / data_stripes_cnt;
        let rot = row % n;
        let within = off % stripe_len;
        let len = (stripe_len - within).min(c.length - off);
        let phys_off = row.checked_mul(stripe_len)?.checked_add(within)?;
        let at = |idx: u64| -> Option<DevPhys> {
            let s = c.stripes.get(idx as usize)?;
            Some(DevPhys {
                devid: s.devid,
                phys: s.offset.checked_add(phys_off)?,
                len,
            })
        };
        let k = nr % data_stripes_cnt;
        let mut data_stripes = Vec::with_capacity(data_stripes_cnt as usize);
        let mut other_data = Vec::with_capacity(data_stripes_cnt.saturating_sub(1) as usize);
        for j in 0..data_stripes_cnt {
            let dp = at((rot + j) % n)?;
            if j != k {
                other_data.push(dp);
            }
            data_stripes.push(dp);
        }
        let target_index = k as usize;
        let target = *data_stripes.get(target_index)?;
        let parity = at((rot + data_stripes_cnt) % n)?;
        let parity_q = if parity_cnt == 2 {
            Some(at((rot + data_stripes_cnt + 1) % n)?)
        } else {
            None
        };
        Some(ParityRow {
            target,
            target_index,
            data_stripes,
            other_data,
            parity,
            parity_q,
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
        } else if profile & chunk_type::RAID6 != 0 {
            // Up to two missing stripes per row are rebuilt from P and Q parity.
            if n > 2 && n - local <= 2 {
                1.0
            } else {
                local as f64 / n as f64
            }
        } else if profile & chunk_type::RAID5 != 0 {
            // One missing stripe per row is rebuilt from P parity.
            if n > 1 && n - local <= 1 {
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
        self.stripe_extents_for_dev(self.devid, mask)
    }

    /// Physical ranges of every stripe on `devid` (`0` accepts every device) of chunks
    /// whose type matches `mask`.
    pub fn stripe_extents_for_dev(&self, devid: u64, mask: u64) -> Vec<PhysRange> {
        let mut out = Vec::new();
        for c in self.chunks.values().filter(|c| c.ty & mask != 0) {
            let per_stripe = stripe_footprint(c);
            for s in &c.stripes {
                if devid == 0 || s.devid == devid {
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

/// One superblock copy found on a specific member device during pool assembly.
#[derive(Clone)]
pub(crate) struct MemberSuperCandidate {
    /// Index of this device in the caller's device list.
    pub dev_index: usize,
    /// The member block device.
    pub dev: Arc<dyn BlockDevice>,
    /// The probed superblock candidate.
    pub cand: SuperCandidate,
}

impl std::fmt::Debug for MemberSuperCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberSuperCandidate")
            .field("dev_index", &self.dev_index)
            .field("mirror", &self.cand.mirror)
            .field("offset", &self.cand.offset)
            .field("csum", &self.cand.csum)
            .field("valid", &self.cand.valid)
            .finish()
    }
}

/// Result of probing all superblock copies across a multi-device pool.
pub(crate) struct ProbedPool {
    /// Assembled member devices indexed by `devid`.
    pub devices: MultiDevice,
    /// Every usable superblock copy belonging to the winning `fsid`, ranked best first.
    pub candidates: Vec<MemberSuperCandidate>,
}

/// Sort key for ranking superblock copies across mirrors and member devices.
type SuperblockRank = (bool, bool, u64, bool);

/// Predicate checking whether a candidate block/sector passes integrity verification.
pub(crate) type BlockValidator<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Ranking key for selecting the best superblock across all copies and member devices:
/// trustworthy copies beat bad-checksum copies, verified checksums beat unverified,
/// higher transaction generation wins, and primary mirror (64 KiB) breaks ties.
pub(crate) fn superblock_rank(c: &SuperCandidate) -> SuperblockRank {
    (
        c.is_good(),
        c.csum == Verify::Ok,
        c.sb.as_ref().map_or(0, |s| s.generation),
        c.mirror == 0,
    )
}

/// The member devices of a (possibly multi-device) filesystem that are available,
/// keyed by `devid`. Reads go through the chunk map with mirror fallback (DUP / RAID1 /
/// RAID1C3 / RAID1C4 / RAID10), full RAID5 P-parity and RAID6 GF(2^8) Reed-Solomon
/// (1- and 2-disk) reconstruction, and optional checksum-verified failover.
#[derive(Clone, Default)]
pub struct MultiDevice {
    devs: BTreeMap<u64, Arc<dyn BlockDevice>>,
    dev_uuids: BTreeMap<u64, [u8; 16]>,
    fsid: Option<[u8; 16]>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for MultiDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiDevice")
            .field("devids", &self.devs.keys().collect::<Vec<_>>())
            .field("fsid", &self.fsid.map(|u| format_uuid(&u)))
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

/// Largest logical read [`MultiDevice::read_logical`] accepts in one call.
const MAX_LOGICAL_READ: usize = 256 << 20;
/// Maximum stripe iterations in [`MultiDevice::can_read_range`] against hostile metadata.
const MAX_RANGE_STEPS: usize = 1 << 20;

impl MultiDevice {
    /// Probes all superblock copies (`64 KiB`, `64 MiB`, `256 GiB`) on every device in
    /// `devs`, selects the highest valid `generation` filesystem as the primary `fsid`,
    /// indexes all matching members by `dev_item.devid` (recording `dev_item.uuid`), and
    /// collects warnings for unreadable, mismatched-FSID, duplicate-devid, or stale
    /// generation members.
    pub fn open(devs: Vec<Arc<dyn BlockDevice>>) -> Result<Self, BibFsError> {
        Ok(Self::open_probed(devs)?.devices)
    }

    /// Probes every member device and returns both the assembled [`MultiDevice`] and the
    /// ranked superblock candidates across all members of the winning `fsid`.
    pub(crate) fn open_probed(devs: Vec<Arc<dyn BlockDevice>>) -> Result<ProbedPool, BibFsError> {
        if devs.is_empty() {
            return Err(BibFsError::InvalidArgument("no devices provided".into()));
        }
        let mut warnings: Vec<String> = Vec::new();
        let mut per_dev: Vec<(usize, Arc<dyn BlockDevice>, Vec<SuperCandidate>)> =
            Vec::with_capacity(devs.len());
        let mut all_usable: Vec<MemberSuperCandidate> = Vec::new();

        for (dev_index, dev) in devs.into_iter().enumerate() {
            let cands = read_superblocks(dev.as_ref());
            if cands.is_empty() {
                warnings.push(format!(
                    "member device {dev_index}: no Btrfs superblock found; skipping"
                ));
                continue;
            }
            for cand in &cands {
                if cand.is_good() || cand.valid {
                    all_usable.push(MemberSuperCandidate {
                        dev_index,
                        dev: Arc::clone(&dev),
                        cand: cand.clone(),
                    });
                }
            }
            per_dev.push((dev_index, dev, cands));
        }

        if all_usable.is_empty() {
            return Err(corrupt("no usable Btrfs superblock found on any device"));
        }

        // Pick the highest valid generation superblock across all mirrors and all members.
        all_usable.sort_by(|a, b| {
            superblock_rank(&b.cand)
                .cmp(&superblock_rank(&a.cand))
                .then_with(|| a.dev_index.cmp(&b.dev_index))
                .then_with(|| a.cand.mirror.cmp(&b.cand.mirror))
        });

        let winner = all_usable
            .first()
            .ok_or_else(|| corrupt("no usable Btrfs superblock found"))?;
        let win_sb = winner
            .cand
            .sb
            .as_ref()
            .ok_or_else(|| corrupt("no usable Btrfs superblock found"))?;
        let primary_fsid = win_sb.fsid;
        let win_gen = win_sb.generation;

        let mut pool = Self {
            devs: BTreeMap::new(),
            dev_uuids: BTreeMap::new(),
            fsid: Some(primary_fsid),
            warnings: Vec::new(),
        };
        let mut devid_rank: BTreeMap<u64, (SuperblockRank, usize)> = BTreeMap::new();

        for (dev_index, dev, cands) in per_dev {
            let matching: Vec<&SuperCandidate> = cands
                .iter()
                .filter(|c| {
                    (c.is_good() || c.valid)
                        && c.sb.as_ref().is_some_and(|s| s.fsid == primary_fsid)
                })
                .collect();
            let Some(&best) = matching.iter().max_by_key(|c| superblock_rank(c)) else {
                let other_fsid = cands
                    .iter()
                    .find_map(|c| c.sb.as_ref().map(|s| format_uuid(&s.fsid)))
                    .unwrap_or_else(|| "unknown".into());
                warnings.push(format!(
                    "member device {dev_index}: fsid {other_fsid} does not match pool fsid {}; ignoring",
                    format_uuid(&primary_fsid)
                ));
                continue;
            };
            let Some(sb) = best.sb.as_ref() else {
                continue;
            };
            let devid = sb.dev_item.devid;
            let dev_uuid = sb.dev_item.uuid;
            if sb.dev_item.fsid != [0; 16] && sb.dev_item.fsid != primary_fsid {
                warnings.push(format!(
                    "member device {dev_index} (devid {devid}): dev_item.fsid {} differs from superblock fsid {}",
                    format_uuid(&sb.dev_item.fsid),
                    format_uuid(&primary_fsid)
                ));
            }
            if sb.generation < win_gen {
                warnings.push(format!(
                    "member device {dev_index} (devid {devid}): stale superblock generation {} (pool generation is {win_gen})",
                    sb.generation
                ));
            }
            let rank = superblock_rank(best);
            if let Some(&(prev_rank, prev_idx)) = devid_rank.get(&devid) {
                if rank > prev_rank {
                    warnings.push(format!(
                        "member device {dev_index}: duplicate devid {devid} (replacing earlier member {prev_idx} with newer superblock)"
                    ));
                    devid_rank.insert(devid, (rank, dev_index));
                    pool.attach_with_uuid(devid, dev_uuid, dev);
                } else {
                    warnings.push(format!(
                        "member device {dev_index}: duplicate devid {devid} (keeping earlier member {prev_idx})"
                    ));
                }
            } else {
                devid_rank.insert(devid, (rank, dev_index));
                pool.attach_with_uuid(devid, dev_uuid, dev);
            }
        }

        let candidates: Vec<MemberSuperCandidate> = all_usable
            .into_iter()
            .filter(|m| m.cand.sb.as_ref().is_some_and(|s| s.fsid == primary_fsid))
            .collect();

        pool.warnings = warnings;
        Ok(ProbedPool {
            devices: pool,
            candidates,
        })
    }

    /// Only the device `devid` (`0` stands for "whatever device the map's stripes
    /// name", used by single-device images whose devid is unknown).
    pub fn single(devid: u64, dev: Arc<dyn BlockDevice>) -> Self {
        let mut devs = BTreeMap::new();
        devs.insert(devid, dev);
        Self {
            devs,
            dev_uuids: BTreeMap::new(),
            fsid: None,
            warnings: Vec::new(),
        }
    }

    /// Adds (or replaces) member `devid`.
    pub fn attach(&mut self, devid: u64, dev: Arc<dyn BlockDevice>) {
        self.devs.insert(devid, dev);
    }

    /// Adds (or replaces) member `devid` along with its `dev_item.uuid`.
    pub fn attach_with_uuid(&mut self, devid: u64, uuid: [u8; 16], dev: Arc<dyn BlockDevice>) {
        self.devs.insert(devid, dev);
        if uuid != [0; 16] {
            self.dev_uuids.insert(devid, uuid);
        }
    }

    /// Number of attached member devices.
    pub fn len(&self) -> usize {
        self.devs.len()
    }

    /// `true` when no member devices are attached.
    pub fn is_empty(&self) -> bool {
        self.devs.is_empty()
    }

    /// Ids of the available members.
    pub fn devids(&self) -> BTreeSet<u64> {
        self.devs.keys().copied().collect()
    }

    /// Primary filesystem UUID discovered by [`MultiDevice::open`], if any.
    pub fn fsid(&self) -> Option<[u8; 16]> {
        self.fsid
    }

    /// Recorded `dev_item.uuid` for member `devid`, if known.
    pub fn dev_uuid(&self, devid: u64) -> Option<[u8; 16]> {
        self.dev_uuids.get(&devid).copied()
    }

    /// Warnings collected while probing member superblocks in [`MultiDevice::open`].
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Looks up the attached device for `devid` (falling back to wildcard `0` when only a
    /// single unknown-devid device is attached).
    pub fn device(&self, devid: u64) -> Option<&Arc<dyn BlockDevice>> {
        self.devs
            .get(&devid)
            .or_else(|| self.devs.get(&0).filter(|_| self.devs.len() == 1))
    }

    /// Iterates over every attached `(devid, device)` pair in ascending `devid` order.
    pub fn devices_iter(&self) -> impl Iterator<Item = (u64, &Arc<dyn BlockDevice>)> {
        self.devs.iter().map(|(&id, d)| (id, d))
    }

    /// Cross-checks `dev_item.uuid` of attached members against stripe `dev_uuid` values
    /// in `map`, returning human-readable warnings for any mismatches.
    pub fn verify_chunk_uuids(&self, map: &ChunkMap) -> Vec<String> {
        let mut seen: BTreeSet<(u64, [u8; 16])> = BTreeSet::new();
        let mut out = Vec::new();
        for c in map.chunks() {
            for s in &c.stripes {
                if s.dev_uuid == [0; 16] {
                    continue;
                }
                if let Some(&actual) = self.dev_uuids.get(&s.devid) {
                    if actual != [0; 16]
                        && actual != s.dev_uuid
                        && seen.insert((s.devid, s.dev_uuid))
                    {
                        out.push(format!(
                            "member devid {}: superblock dev_uuid {} does not match chunk stripe dev_uuid {}",
                            s.devid,
                            format_uuid(&actual),
                            format_uuid(&s.dev_uuid)
                        ));
                    }
                }
            }
        }
        out
    }

    /// `true` when every byte of `[logical, logical + len)` is readable from the
    /// currently attached devices (counting mirrors and RAID5/RAID6 parity rebuilds).
    pub fn can_read_range(&self, map: &ChunkMap, logical: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = logical.checked_add(len) else {
            return false;
        };
        let mut pos = logical;
        let mut steps = 0usize;
        while pos < end {
            if steps >= MAX_RANGE_STEPS {
                return false;
            }
            steps += 1;
            let copies = map.map_all_devices(pos);
            if copies.is_empty() {
                return false;
            }
            let step = copies
                .iter()
                .map(|c| c.len)
                .min()
                .unwrap_or(0)
                .min(end - pos)
                .max(1);
            let direct = copies.iter().any(|c| self.device(c.devid).is_some());
            if !direct {
                let Some(row) = map.parity_row(pos) else {
                    return false;
                };
                let max_missing = if row.parity_q.is_some() { 2 } else { 1 };
                let mut missing = 0usize;
                for d in &row.data_stripes {
                    if self.device(d.devid).is_none() {
                        missing += 1;
                    }
                }
                if self.device(row.parity.devid).is_none() {
                    missing += 1;
                }
                if let Some(q) = row.parity_q {
                    if self.device(q.devid).is_none() {
                        missing += 1;
                    }
                }
                if missing > max_missing {
                    return false;
                }
            }
            pos = pos.saturating_add(step);
        }
        true
    }

    /// Reads `buf.len()` bytes at logical address `logical`, trying every copy
    /// (DUP / RAID1 / RAID1C3 / RAID1C4 / RAID10 mirrors) and rebuilding missing or
    /// unreadable RAID5 (1-disk) or RAID6 (1- or 2-disk) stripes from P/Q parity.
    /// Fails when some part has no readable copy or parity reconstruction.
    pub fn read_logical(
        &self,
        map: &ChunkMap,
        logical: u64,
        buf: &mut [u8],
    ) -> Result<(), BibFsError> {
        self.read_logical_with_copy_pref(map, logical, buf, 0)
    }

    fn read_logical_with_copy_pref(
        &self,
        map: &ChunkMap,
        logical: u64,
        buf: &mut [u8],
        start_copy: usize,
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
            let n_copies = copies.len();
            for offset in 0..n_copies {
                let idx = (start_copy + offset) % n_copies;
                let Some(c) = copies.get(idx) else {
                    continue;
                };
                match self.device(c.devid) {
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

    /// Reads `buf.len()` bytes at logical address `logical` and verifies the result
    /// with `validate`, automatically failing over across mirror copies (DUP / RAID1 /
    /// RAID1C3 / RAID1C4 / RAID10) and RAID5 / RAID6 P+Q parity reconstructions when a
    /// disk is missing, returns an I/O error, or returns corrupt bytes.
    pub fn read_logical_verified(
        &self,
        map: &ChunkMap,
        logical: u64,
        buf: &mut [u8],
        validate: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(), BibFsError> {
        if buf.is_empty() {
            return Ok(());
        }
        if buf.len() > MAX_LOGICAL_READ {
            return Err(BibFsError::LimitExceeded(format!(
                "logical read of {} bytes",
                buf.len()
            )));
        }
        let copies = map.map_all_devices(logical);
        if copies.is_empty() {
            return Err(BibFsError::Corrupt(format!(
                "logical address {logical} is not mapped by any chunk"
            )));
        }
        let fits_single_stripe = copies.iter().all(|c| c.len >= buf.len() as u64);
        if fits_single_stripe {
            let mut last: Option<BibFsError> = None;
            let mut had_bad_validation = false;
            for c in &copies {
                match self.device(c.devid) {
                    Some(dev) => match dev.read_exact_at(c.phys, buf) {
                        Ok(()) => {
                            if validate(buf) {
                                return Ok(());
                            }
                            had_bad_validation = true;
                            last = Some(BibFsError::Corrupt(format!(
                                "logical {logical} failed verification on member device {}",
                                c.devid
                            )));
                        }
                        Err(e) => last = Some(e.into()),
                    },
                    None => {
                        if !had_bad_validation {
                            last = Some(BibFsError::NotFound(format!(
                                "logical {logical} lives on member device {} which is not attached",
                                c.devid
                            )));
                        }
                    }
                }
            }
            if let Some(row) = map.parity_row(logical) {
                if self.rebuild_from_parity_verified(&row, buf, Some(validate))? {
                    return Ok(());
                }
            }
            return Err(last.unwrap_or_else(|| {
                BibFsError::Corrupt(format!("logical {logical} failed verification"))
            }));
        }

        // Range spans multiple stripes: try default copy order, then alternate mirror copies.
        let mut last_err: Option<BibFsError> = None;
        let max_copies = copies.len().clamp(1, 4);
        for copy_pref in 0..max_copies {
            match self.read_logical_with_copy_pref(map, logical, buf, copy_pref) {
                Ok(()) => {
                    if validate(buf) {
                        return Ok(());
                    }
                    last_err = Some(BibFsError::Corrupt(format!(
                        "logical {logical} ({} bytes) failed verification",
                        buf.len()
                    )));
                }
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BibFsError::Corrupt(format!("logical {logical} failed verification"))
        }))
    }

    /// Rebuilds `dst` (the bytes at `pos`, within one stripe unit) using RAID5 P parity
    /// or RAID6 P/Q GF(2^8) Reed-Solomon parity.
    fn rebuild_from_parity(
        &self,
        map: &ChunkMap,
        pos: u64,
        dst: &mut [u8],
    ) -> Result<bool, BibFsError> {
        let Some(row) = map.parity_row(pos) else {
            return Ok(false);
        };
        self.rebuild_from_parity_verified(&row, dst, None)
    }

    /// Rebuilds `dst` for `row` using RAID5 P parity or RAID6 P/Q Reed-Solomon parity,
    /// checking reconstructed candidates against `validate` when provided.
    ///
    /// Handles:
    /// * RAID5: 1 missing / unreadable / corrupt data stripe via P XOR.
    /// * RAID6:
    ///   * 1 data stripe missing (or `D + Q` missing) via P XOR;
    ///   * `D + P` missing (or P corrupt) via Q GF(2^8) inverse;
    ///   * `D_a + D_b` missing (or 2 corrupt data stripes with validator) via P + Q.
    pub(crate) fn rebuild_from_parity_verified(
        &self,
        row: &ParityRow,
        dst: &mut [u8],
        validate: Option<BlockValidator<'_>>,
    ) -> Result<bool, BibFsError> {
        let len = dst.len();
        if (len as u64) > row.parity.len {
            return Ok(false);
        }
        let m = row.data_stripes.len();
        if m == 0 || row.target_index >= m {
            return Ok(false);
        }
        let is_raid6 = row.parity_q.is_some();
        if is_raid6 && m > raid6::MAX_DATA_STRIPES {
            return Ok(false);
        }
        let check = |cand: &[u8]| validate.is_none_or(|v| v(cand));

        // Read every OTHER data stripe of the row (i != target_index).
        let mut data_bufs: Vec<Option<Vec<u8>>> = vec![None; m];
        let mut other_failed: Vec<usize> = Vec::new();
        for (i, stripe) in row.data_stripes.iter().enumerate() {
            if i == row.target_index {
                continue;
            }
            let mut b = vec![0u8; len];
            let ok = self
                .device(stripe.devid)
                .is_some_and(|dev| dev.read_exact_at(stripe.phys, &mut b).is_ok());
            if ok {
                if let Some(slot) = data_bufs.get_mut(i) {
                    *slot = Some(b);
                }
            } else {
                other_failed.push(i);
                if (!is_raid6 && !other_failed.is_empty()) || other_failed.len() >= 2 {
                    return Ok(false);
                }
            }
        }

        // Read P parity.
        let mut p_buf = vec![0u8; len];
        let p_ok = self
            .device(row.parity.devid)
            .is_some_and(|dev| dev.read_exact_at(row.parity.phys, &mut p_buf).is_ok());

        // Case 1: 0 other data stripes failed and P is readable -> rebuild via P XOR.
        // Covers single data failure (RAID5 & RAID6) and D + Q failure (RAID6).
        if other_failed.is_empty() && p_ok {
            let mut cand = vec![0u8; len];
            let refs: Vec<&[u8]> = data_bufs.iter().filter_map(|o| o.as_deref()).collect();
            if raid6::recover_from_p(&refs, &p_buf, &mut cand) && check(&cand) {
                dst.copy_from_slice(&cand);
                return Ok(true);
            }
        }

        // RAID5 has no Q parity.
        let Some(q_stripe) = row.parity_q else {
            return Ok(false);
        };

        // Read Q parity.
        let mut q_buf = vec![0u8; len];
        let q_ok = self
            .device(q_stripe.devid)
            .is_some_and(|dev| dev.read_exact_at(q_stripe.phys, &mut q_buf).is_ok());
        if !q_ok {
            return Ok(false);
        }

        // Case 2: 0 other data stripes failed, P unavailable or corrupt, Q readable ->
        // rebuild via Q (covers D + P failure and silent P corruption).
        if other_failed.is_empty() {
            let mut cand = vec![0u8; len];
            let refs: Vec<Option<&[u8]>> = data_bufs.iter().map(|o| o.as_deref()).collect();
            if raid6::recover_from_q(&refs, row.target_index, &q_buf, &mut cand) && check(&cand) {
                dst.copy_from_slice(&cand);
                return Ok(true);
            }
            // Silent dual-data corruption with validator: both target and another data
            // stripe returned corrupt bytes while P and Q are intact.
            if validate.is_some() && p_ok {
                let mut out_a = vec![0u8; len];
                let mut out_b = vec![0u8; len];
                for u in 0..m {
                    if u == row.target_index {
                        continue;
                    }
                    let (fail_a, fail_b) = if row.target_index < u {
                        (row.target_index, u)
                    } else {
                        (u, row.target_index)
                    };
                    let mut refs_2: Vec<Option<&[u8]>> =
                        data_bufs.iter().map(|o| o.as_deref()).collect();
                    if let Some(slot) = refs_2.get_mut(u) {
                        *slot = None;
                    }
                    if raid6::recover_two_data(
                        &refs_2, fail_a, fail_b, &p_buf, &q_buf, &mut out_a, &mut out_b,
                    ) {
                        let target_cand = if row.target_index == fail_a {
                            &out_a
                        } else {
                            &out_b
                        };
                        if check(target_cand) {
                            dst.copy_from_slice(target_cand);
                            return Ok(true);
                        }
                    }
                }
            }
            return Ok(false);
        }

        // Case 3: Exactly 1 other data stripe failed (total 2 data stripes missing:
        // D_a + D_b), and both P and Q are readable -> GF(2^8) 2-data recovery.
        if other_failed.len() == 1 && p_ok {
            let Some(&u) = other_failed.first() else {
                return Ok(false);
            };
            let (fail_a, fail_b) = if row.target_index < u {
                (row.target_index, u)
            } else {
                (u, row.target_index)
            };
            let refs: Vec<Option<&[u8]>> = data_bufs.iter().map(|o| o.as_deref()).collect();
            let mut out_a = vec![0u8; len];
            let mut out_b = vec![0u8; len];
            if raid6::recover_two_data(
                &refs, fail_a, fail_b, &p_buf, &q_buf, &mut out_a, &mut out_b,
            ) {
                let target_cand = if row.target_index == fail_a {
                    &out_a
                } else {
                    &out_b
                };
                if check(target_cand) {
                    dst.copy_from_slice(target_cand);
                    return Ok(true);
                }
            }
        }
        Ok(false)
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
