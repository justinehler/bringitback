//! File Allocation Tables (12, 16, 32-bit and exFAT) and bounded chain walking.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use bib_fs::FilesystemKind;
use bib_io::BlockDevice;

use crate::geometry::Geometry;
use crate::le::read_lenient;

/// FATs up to this size are loaded into memory; larger ones are read on demand.
pub const IN_MEMORY_FAT_LIMIT: u64 = 256 << 20;
/// Page size of the on-demand FAT cache.
const PAGE: u64 = 64 << 10;
/// Pages kept by the on-demand cache (128 MiB); the least recently used is evicted.
const MAX_PAGES: usize = 2048;
/// Pages of an on-demand table sampled (evenly spread) to score its damage.
const SAMPLE_PAGES: u64 = 64;

/// Width of FAT entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatWidth {
    /// 12-bit entries.
    Fat12,
    /// 16-bit entries.
    Fat16,
    /// 28-bit entries in 32-bit slots.
    Fat32,
    /// exFAT 32-bit entries.
    ExFat,
}

impl FatWidth {
    /// The width used by `kind`.
    pub fn for_kind(kind: FilesystemKind) -> Self {
        match kind {
            FilesystemKind::Fat12 => FatWidth::Fat12,
            FilesystemKind::Fat16 => FatWidth::Fat16,
            FilesystemKind::ExFat => FatWidth::ExFat,
            _ => FatWidth::Fat32,
        }
    }

    /// Bytes needed for `entries` entries.
    pub fn bytes_for(self, entries: u64) -> u64 {
        match self {
            FatWidth::Fat12 => (entries * 3).div_ceil(2),
            FatWidth::Fat16 => entries * 2,
            FatWidth::Fat32 | FatWidth::ExFat => entries * 4,
        }
    }

    fn bad(self) -> u32 {
        match self {
            FatWidth::Fat12 => 0xFF7,
            FatWidth::Fat16 => 0xFFF7,
            FatWidth::Fat32 => 0x0FFF_FFF7,
            FatWidth::ExFat => 0xFFFF_FFF7,
        }
    }
}

/// Meaning of one FAT entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatEntry {
    /// Free cluster.
    Free,
    /// Next cluster of the chain.
    Next(u32),
    /// End of chain.
    End,
    /// Bad cluster.
    Bad,
    /// Reserved or out-of-range value.
    Invalid,
}

/// Why a chain walk stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainEnd {
    /// Proper end-of-chain marker.
    End,
    /// Reached the requested number of clusters.
    Limit,
    /// Hit a free entry.
    Free,
    /// Hit a bad cluster.
    Bad,
    /// Hit an invalid value or a cluster outside the volume.
    Invalid,
    /// Revisited a cluster.
    Cycle,
}

/// A walked cluster chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// Clusters in order.
    pub clusters: Vec<u32>,
    /// Why the walk stopped.
    pub end: ChainEnd,
}

enum Storage {
    Memory(Vec<u8>),
    Lazy {
        dev: Arc<dyn BlockDevice>,
        offset: u64,
        /// Offsets of the other FAT copies, read for a page this copy cannot supply.
        others: Vec<u64>,
        len: u64,
        cache: Mutex<PageCache>,
    },
}

/// Pages of an on-demand table, least recently used evicted first.
#[derive(Default)]
struct PageCache {
    pages: HashMap<u64, (Arc<[u8]>, u64)>,
    tick: u64,
}

impl PageCache {
    /// Page `page` of the table at `offset` (`len` bytes), read on a miss. A page the
    /// device cannot supply whole is read from the other copies instead, keeping the
    /// most complete read.
    fn page(
        &mut self,
        dev: &dyn BlockDevice,
        offset: u64,
        others: &[u64],
        len: u64,
        page: u64,
    ) -> Option<Arc<[u8]>> {
        self.tick += 1;
        let tick = self.tick;
        if let Some((d, used)) = self.pages.get_mut(&page) {
            *used = tick;
            return Some(Arc::clone(d));
        }
        let start = page.checked_mul(PAGE)?;
        let want = usize::try_from(PAGE.min(len.checked_sub(start)?)).ok()?;
        let mut best: Option<(Vec<u8>, usize)> = None;
        for base in std::iter::once(offset).chain(others.iter().copied()) {
            let Some(at) = base.checked_add(start) else {
                continue;
            };
            if let Ok((buf, got)) = read_lenient(dev, at, want) {
                let whole = got >= want;
                if best.as_ref().is_none_or(|(_, g)| got > *g) {
                    best = Some((buf, got));
                }
                if whole {
                    break;
                }
            }
        }
        let (buf, _) = best?;
        if self.pages.len() >= MAX_PAGES {
            if let Some(old) = self
                .pages
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| *k)
            {
                self.pages.remove(&old);
            }
        }
        let d: Arc<[u8]> = buf.into();
        self.pages.insert(page, (Arc::clone(&d), tick));
        Some(d)
    }
}

/// One copy of a File Allocation Table.
pub struct FatTable {
    width: FatWidth,
    storage: Storage,
    max_cluster: u32,
    copy: u8,
}

impl std::fmt::Debug for FatTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FatTable")
            .field("width", &self.width)
            .field("max_cluster", &self.max_cluster)
            .field("copy", &self.copy)
            .finish()
    }
}

impl FatTable {
    /// Loads FAT copy `copy` of `geo`.
    pub fn load(dev: &Arc<dyn BlockDevice>, geo: &Geometry, copy: u8) -> std::io::Result<Self> {
        Self::load_limited(dev, geo, copy, IN_MEMORY_FAT_LIMIT)
    }

    /// [`load`](Self::load), reading tables larger than `in_memory` on demand.
    fn load_limited(
        dev: &Arc<dyn BlockDevice>,
        geo: &Geometry,
        copy: u8,
        in_memory: u64,
    ) -> std::io::Result<Self> {
        let width = FatWidth::for_kind(geo.kind);
        let entries = u64::from(geo.cluster_count) + 2;
        let len = width.bytes_for(entries).min(geo.fat_size);
        let offset = geo
            .fat_offset
            .checked_add(u64::from(copy) * geo.fat_size)
            .ok_or_else(|| bib_io::invalid_input("FAT offset overflows"))?;
        let storage = if len <= in_memory {
            let (buf, n) = read_lenient(dev.as_ref(), offset, len as usize)?;
            if n == 0 && len > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "FAT lies beyond the end of the device",
                ));
            }
            Storage::Memory(buf)
        } else {
            let others = (0..geo.num_fats)
                .filter(|&c| c != copy)
                .filter_map(|c| {
                    geo.fat_offset
                        .checked_add(u64::from(c).checked_mul(geo.fat_size)?)
                })
                .collect();
            Storage::Lazy {
                dev: Arc::clone(dev),
                offset,
                others,
                len,
                cache: Mutex::new(PageCache::default()),
            }
        };
        Ok(Self {
            width,
            storage,
            max_cluster: geo.max_cluster(),
            copy,
        })
    }

    /// Builds a table from raw bytes (tests and tools).
    pub fn from_bytes(width: FatWidth, bytes: Vec<u8>, max_cluster: u32) -> Self {
        Self {
            width,
            storage: Storage::Memory(bytes),
            max_cluster,
            copy: 0,
        }
    }

    /// Which FAT copy this is (0 = first).
    pub fn copy(&self) -> u8 {
        self.copy
    }

    /// Entry width.
    pub fn width(&self) -> FatWidth {
        self.width
    }

    /// Highest valid cluster number.
    pub fn max_cluster(&self) -> u32 {
        self.max_cluster
    }

    fn read_bytes<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        match &self.storage {
            Storage::Memory(b) => crate::le::arr(b, usize::try_from(at).ok()?),
            Storage::Lazy {
                dev,
                offset,
                others,
                len,
                cache,
            } => {
                if at.checked_add(N as u64)? > *len {
                    return None;
                }
                // One lock per entry; an entry spans at most two pages.
                let mut guard = cache.lock().ok()?;
                let mut out = [0u8; N];
                let mut held: Option<(u64, Arc<[u8]>)> = None;
                for (i, o) in out.iter_mut().enumerate() {
                    let pos = at + i as u64;
                    let page = pos / PAGE;
                    let data = match &held {
                        Some((p, d)) if *p == page => Arc::clone(d),
                        _ => {
                            let d = guard.page(dev.as_ref(), *offset, others, *len, page)?;
                            held = Some((page, Arc::clone(&d)));
                            d
                        }
                    };
                    *o = *data.get(usize::try_from(pos % PAGE).ok()?)?;
                }
                Some(out)
            }
        }
    }

    /// Raw value of entry `n` (FAT32 values masked to 28 bits), `None` past the table.
    pub fn raw(&self, n: u32) -> Option<u32> {
        let n64 = u64::from(n);
        match self.width {
            FatWidth::Fat12 => {
                let at = n64 + n64 / 2;
                let v = u16::from_le_bytes(self.read_bytes::<2>(at)?);
                Some(u32::from(if n & 1 == 1 { v >> 4 } else { v & 0x0FFF }))
            }
            FatWidth::Fat16 => Some(u32::from(u16::from_le_bytes(
                self.read_bytes::<2>(n64 * 2)?,
            ))),
            FatWidth::Fat32 => {
                Some(u32::from_le_bytes(self.read_bytes::<4>(n64 * 4)?) & 0x0FFF_FFFF)
            }
            FatWidth::ExFat => Some(u32::from_le_bytes(self.read_bytes::<4>(n64 * 4)?)),
        }
    }

    /// Interprets entry `n`.
    pub fn entry(&self, n: u32) -> FatEntry {
        let Some(v) = self.raw(n) else {
            return FatEntry::Invalid;
        };
        let bad = self.width.bad();
        if v == 0 {
            FatEntry::Free
        } else if v == bad {
            FatEntry::Bad
        } else if v > bad {
            FatEntry::End
        } else if v >= 2 && v <= self.max_cluster {
            FatEntry::Next(v)
        } else {
            FatEntry::Invalid
        }
    }

    /// `true` if cluster `c` is marked in use (any non-zero entry).
    pub fn is_allocated(&self, c: u32) -> bool {
        self.raw(c).is_some_and(|v| v != 0)
    }

    /// Walks the chain from `first`, collecting at most `limit` clusters.
    pub fn chain(&self, first: u32, limit: usize) -> Chain {
        let mut clusters = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = first;
        if cur < 2 || cur > self.max_cluster {
            return Chain {
                clusters,
                end: ChainEnd::Invalid,
            };
        }
        loop {
            if clusters.len() >= limit {
                return Chain {
                    clusters,
                    end: ChainEnd::Limit,
                };
            }
            if !seen.insert(cur) {
                return Chain {
                    clusters,
                    end: ChainEnd::Cycle,
                };
            }
            clusters.push(cur);
            let end = match self.entry(cur) {
                FatEntry::Next(n) => {
                    cur = n;
                    continue;
                }
                FatEntry::End => ChainEnd::End,
                FatEntry::Free => ChainEnd::Free,
                FatEntry::Bad => ChainEnd::Bad,
                FatEntry::Invalid => ChainEnd::Invalid,
            };
            return Chain { clusters, end };
        }
    }

    /// A damage score of this copy (0 = looks healthy): a wrong media / signature entry
    /// counts heavily, each out-of-range link once. Large on-demand tables check their
    /// header and [`SAMPLE_PAGES`] pages spread evenly over the table.
    pub fn damage_score(&self, media: Option<u8>) -> u64 {
        let mut score = 0u64;
        let e0 = self.raw(0).unwrap_or(0);
        let header_ok = match (self.width, media) {
            (FatWidth::ExFat, _) => e0 == 0xFFFF_FFF8,
            (_, Some(m)) => e0 & 0xFF == u32::from(m),
            (_, None) => e0 & 0xFF >= 0xF0,
        };
        if !header_ok {
            score += 1 << 20;
        }
        match &self.storage {
            Storage::Memory(_) => {
                for c in 2..=self.max_cluster {
                    if self.entry(c) == FatEntry::Invalid {
                        score += 1;
                    }
                }
            }
            Storage::Lazy { len, .. } => {
                let per_page = (PAGE / self.width.bytes_for(1).max(1)).max(1);
                let pages = len.div_ceil(PAGE).max(1);
                let step = (pages / SAMPLE_PAGES).max(1);
                for page in (0..pages).step_by(usize::try_from(step).unwrap_or(1)) {
                    let first = page.saturating_mul(per_page).max(2);
                    let last = (page + 1)
                        .saturating_mul(per_page)
                        .min(u64::from(self.max_cluster) + 1);
                    for c in first..last {
                        let Ok(c) = u32::try_from(c) else { break };
                        if self.entry(c) == FatEntry::Invalid {
                            score += 1;
                        }
                    }
                }
            }
        }
        score
    }
}

/// Picks the healthiest FAT copy: the active (or first) copy unless it is damaged and
/// another copy is healthier. Returns the table and warnings.
pub fn load_best(
    dev: &Arc<dyn BlockDevice>,
    geo: &Geometry,
    preferred: u8,
    media: Option<u8>,
) -> (Option<FatTable>, Vec<String>) {
    let mut warnings = Vec::new();
    let preferred = if preferred < geo.num_fats {
        preferred
    } else {
        0
    };
    let first = match FatTable::load(dev, geo, preferred) {
        Ok(t) => {
            let s = t.damage_score(media);
            if s == 0 {
                return (Some(t), warnings);
            }
            Some((t, s))
        }
        Err(e) => {
            warnings.push(format!("FAT copy {} unreadable: {e}", preferred + 1));
            None
        }
    };
    let mut best = first;
    for copy in 0..geo.num_fats {
        if copy == preferred {
            continue;
        }
        match FatTable::load(dev, geo, copy) {
            Ok(t) => {
                let s = t.damage_score(media);
                if best.as_ref().is_none_or(|(_, bs)| s < *bs) {
                    best = Some((t, s));
                }
            }
            Err(e) => warnings.push(format!("FAT copy {} unreadable: {e}", copy + 1)),
        }
    }
    if let Some((t, s)) = &best {
        if t.copy() != preferred {
            warnings.push(format!(
                "FAT copy {} is damaged; using FAT copy {} instead",
                preferred + 1,
                t.copy() + 1
            ));
        } else if *s > 0 {
            warnings.push(format!(
                "FAT copy {} has {} damaged entries",
                preferred + 1,
                s % (1 << 20)
            ));
        }
    }
    (best.map(|(t, _)| t), warnings)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::le::{u16_at, u32_at};

    #[test]
    fn fat12_packing_and_chains() {
        // Entries: 0=FF8, 1=FFF, 2->3, 3->EOC, 4 free, 5->5 (cycle), 6 bad.
        let vals: [u16; 8] = [0xFF8, 0xFFF, 3, 0xFFF, 0, 5, 0xFF7, 0];
        let mut bytes = vec![0u8; 12];
        for (i, v) in vals.iter().enumerate() {
            let at = i + i / 2;
            let cur = u16_at(&bytes, at);
            let nv = if i & 1 == 1 {
                (cur & 0x000F) | (v << 4)
            } else {
                (cur & 0xF000) | v
            };
            bytes[at..at + 2].copy_from_slice(&nv.to_le_bytes());
        }
        let t = FatTable::from_bytes(FatWidth::Fat12, bytes, 7);
        for (i, v) in vals.iter().enumerate() {
            assert_eq!(t.raw(i as u32), Some(u32::from(*v)), "entry {i}");
        }
        assert_eq!(t.chain(2, 10).clusters, vec![2, 3]);
        assert_eq!(t.chain(2, 10).end, ChainEnd::End);
        assert_eq!(t.chain(5, 10).end, ChainEnd::Cycle);
        assert_eq!(t.chain(4, 10).end, ChainEnd::Free);
        assert_eq!(t.chain(6, 10).end, ChainEnd::Bad);
        assert_eq!(t.chain(9, 10).end, ChainEnd::Invalid);
        assert_eq!(t.chain(2, 1).end, ChainEnd::Limit);
        assert_eq!(t.damage_score(Some(0xF8)), 0);
        assert!(t.damage_score(Some(0xF0)) > 0);
        assert_eq!(u32_at(&[1, 0, 0, 0], 0), 1);
    }

    /// A device whose bytes in `bad` cannot be read.
    struct Holey {
        data: Vec<u8>,
        bad: std::ops::Range<u64>,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl BlockDevice for Holey {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("bad sector"));
            }
            let Some(src) = self.data.get(offset as usize..) else {
                return Ok(0);
            };
            let n = src.len().min(buf.len());
            buf[..n].copy_from_slice(&src[..n]);
            Ok(n)
        }

        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    fn fat32_geometry(clusters: u32) -> Geometry {
        let fat_size = u64::from(clusters + 2) * 4;
        Geometry {
            kind: FilesystemKind::Fat32,
            base: 0,
            bytes_per_sector: 512,
            cluster_size: 4096,
            fat_offset: 0,
            fat_size,
            num_fats: 2,
            data_offset: 2 * fat_size,
            cluster_count: clusters,
            declared_cluster_count: clusters,
            root: crate::geometry::RootLocation::Cluster(2),
            total_bytes: 2 * fat_size + u64::from(clusters) * 4096,
        }
    }

    #[test]
    fn lazy_tables_fall_back_per_page_and_evict_lru() {
        // Two copies of a 200 000-cluster FAT32 table (13 pages each): cluster `c`
        // links to `c + 1`. The third page of copy 1 is unreadable.
        let clusters = 200_000u32;
        let geo = fat32_geometry(clusters);
        let fat = geo.fat_size as usize;
        let mut data = vec![0u8; 2 * fat];
        for copy in 0..2 {
            for c in 0..clusters + 2 {
                let v: u32 = match c {
                    0 | 1 => 0x0FFF_FFF8,
                    _ if c == clusters + 1 => 0x0FFF_FFFF,
                    _ => c + 1,
                };
                let at = copy * fat + c as usize * 4;
                data[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        let bad = 2 * PAGE..2 * PAGE + 512;
        let holey = Arc::new(Holey {
            data,
            bad,
            reads: Default::default(),
        });
        let dev: Arc<dyn BlockDevice> = holey.clone();
        let t = FatTable::load_limited(&dev, &geo, 0, 0).unwrap();
        assert!(matches!(t.storage, Storage::Lazy { .. }));
        // The bad page is served by copy 2.
        let c = u32::try_from(2 * PAGE / 4).unwrap() + 5;
        assert_eq!(t.entry(c), FatEntry::Next(c + 1));
        // Entries straddling no page boundary still read once per page.
        let before = holey.reads.load(std::sync::atomic::Ordering::Relaxed);
        for c in 2..16_000 {
            assert_eq!(t.entry(c), FatEntry::Next(c + 1));
        }
        let after = holey.reads.load(std::sync::atomic::Ordering::Relaxed);
        assert!(after - before <= 1, "{} reads", after - before);
        // Sampling covers the whole table and sees no damage.
        assert_eq!(t.damage_score(Some(0xF8)), 0);

        // The cache keeps at most MAX_PAGES pages, dropping the least recently used.
        let mut cache = PageCache::default();
        for page in 0..MAX_PAGES as u64 + 5 {
            let p = page % 13;
            cache
                .page(dev.as_ref(), 0, &[geo.fat_size], geo.fat_size, p)
                .unwrap();
        }
        assert!(cache.pages.len() <= 13);
        let mut big = PageCache::default();
        let len = (MAX_PAGES as u64 + 3) * PAGE;
        let mem: Arc<dyn BlockDevice> = Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 1]));
        for page in 0..MAX_PAGES as u64 + 3 {
            big.page(mem.as_ref(), 0, &[], len, page).unwrap();
            // Page 0 stays hot.
            big.page(mem.as_ref(), 0, &[], len, 0).unwrap();
        }
        assert_eq!(big.pages.len(), MAX_PAGES);
        assert!(big.pages.contains_key(&0));
        assert!(!big.pages.contains_key(&1));
    }

    #[test]
    fn lazy_damage_is_sampled() {
        // Copy 1 holds garbage links throughout; copy 2 is clean.
        let clusters = 200_000u32;
        let geo = fat32_geometry(clusters);
        let fat = geo.fat_size as usize;
        let mut data = vec![0u8; 2 * fat];
        for copy in 0..2 {
            for c in 0..clusters + 2 {
                let v: u32 = match (c, copy) {
                    (0 | 1, _) => 0x0FFF_FFF8,
                    (_, 0) if c % 7 == 0 => 1,
                    _ => 0x0FFF_FFFF,
                };
                let at = copy * fat + c as usize * 4;
                data[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::MemoryBlockDevice::new(data));
        let one = FatTable::load_limited(&dev, &geo, 0, 0).unwrap();
        let two = FatTable::load_limited(&dev, &geo, 1, 0).unwrap();
        assert!(one.damage_score(Some(0xF8)) > 0);
        assert_eq!(two.damage_score(Some(0xF8)), 0);
    }
}
