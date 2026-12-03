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
/// Pages kept by the on-demand cache before it is reset.
const MAX_PAGES: usize = 2048;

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
        len: u64,
        cache: Mutex<HashMap<u64, Arc<[u8]>>>,
    },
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
        let width = FatWidth::for_kind(geo.kind);
        let entries = u64::from(geo.cluster_count) + 2;
        let len = width.bytes_for(entries).min(geo.fat_size);
        let offset = geo
            .fat_offset
            .checked_add(u64::from(copy) * geo.fat_size)
            .ok_or_else(|| bib_io::invalid_input("FAT offset overflows"))?;
        let storage = if len <= IN_MEMORY_FAT_LIMIT {
            let (buf, n) = read_lenient(dev.as_ref(), offset, len as usize)?;
            if n == 0 && len > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "FAT lies beyond the end of the device",
                ));
            }
            Storage::Memory(buf)
        } else {
            Storage::Lazy {
                dev: Arc::clone(dev),
                offset,
                len,
                cache: Mutex::new(HashMap::new()),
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
                len,
                cache,
            } => {
                if at.checked_add(N as u64)? > *len {
                    return None;
                }
                let mut out = [0u8; N];
                for (i, o) in out.iter_mut().enumerate() {
                    let pos = at + i as u64;
                    let page = pos / PAGE;
                    let data = {
                        let mut guard = cache.lock().ok()?;
                        if guard.len() >= MAX_PAGES && !guard.contains_key(&page) {
                            guard.clear();
                        }
                        match guard.get(&page) {
                            Some(d) => Arc::clone(d),
                            None => {
                                let want = PAGE.min(len - page * PAGE) as usize;
                                let (buf, _) =
                                    read_lenient(dev.as_ref(), offset + page * PAGE, want).ok()?;
                                let d: Arc<[u8]> = buf.into();
                                guard.insert(page, Arc::clone(&d));
                                d
                            }
                        }
                    };
                    *o = *data.get((pos % PAGE) as usize)?;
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
    /// counts heavily, each out-of-range link once. Large on-demand tables only check
    /// their header.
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
        if let Storage::Memory(_) = self.storage {
            for c in 2..=self.max_cluster {
                if self.entry(c) == FatEntry::Invalid {
                    score += 1;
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
}
