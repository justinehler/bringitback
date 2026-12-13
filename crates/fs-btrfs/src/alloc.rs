//! Allocation index built from the live extent tree, used to score how intact the
//! data of deleted files still is.
//!
//! Two sources of truth are combined:
//!
//! * a physical [`BlockBitmap`] (one bit per sector) marking every byte that backs a
//!   live `EXTENT_ITEM` / `METADATA_ITEM` (all copies), the reserved first megabyte and
//!   the superblock mirrors; space outside every chunk is free;
//! * the exact live data extents with their allocation generation. A deleted file's
//!   extent that is *still allocated with the same start, length and generation* is the
//!   very same extent, kept alive by another reference (a snapshot or reflink), so its
//!   data is intact even though its blocks are "in use".

use std::collections::BTreeMap;
use std::sync::Arc;

use bib_fs::{BibFsError, BlockBitmap, RecoveryHealth};

use crate::btree::RootPtr;
use crate::chunk::ChunkMap;
use crate::structs::{key_type, objectid, ExtentItem, SUPER_MIRRORS};
use crate::volume::BtrfsFs;

/// Bytes reserved at the start of every device.
const RESERVED_HEAD: u64 = 1 << 20;
/// Bytes reserved around each superblock mirror.
const SUPER_RESERVED: u64 = 64 * 1024;

/// A disk extent referenced by a deleted file, for health scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskRun {
    /// Logical start of the whole disk extent.
    pub extent_start: u64,
    /// Length of the whole disk extent.
    pub extent_len: u64,
    /// Generation recorded in the file extent item.
    pub generation: u64,
    /// Logical start of the bytes the file uses.
    pub used_start: u64,
    /// Number of bytes the file uses.
    pub used_len: u64,
}

/// Live allocation state.
#[derive(Debug, Clone)]
pub struct AllocIndex {
    bitmap: Arc<BlockBitmap>,
    data_extents: BTreeMap<u64, (u64, u64)>,
    /// Extent tree blocks that could not be read.
    pub damaged: u64,
}

impl AllocIndex {
    /// Walks the live extent tree.
    pub fn build(fs: &BtrfsFs, stop: &dyn Fn() -> bool) -> Result<Self, BibFsError> {
        let sb = fs.superblock();
        let sector = sb.sectorsize;
        let dev_len = fs.dev().len();
        let blocks = dev_len.div_ceil(u64::from(sector));
        let mut bitmap = BlockBitmap::new(0, sector, blocks, false)?;
        bitmap.set_range(0, RESERVED_HEAD.div_ceil(u64::from(sector)), true);
        for &m in &SUPER_MIRRORS {
            bitmap.set_range(
                m / u64::from(sector),
                SUPER_RESERVED.div_ceil(u64::from(sector)),
                true,
            );
        }
        let root = fs
            .roots()
            .item(objectid::EXTENT_TREE)
            .copied()
            .ok_or_else(|| BibFsError::NotFound("extent tree root item".into()))?;
        let map = fs.chunk_map();
        let nodesize = u64::from(sb.nodesize);
        let mut data_extents = BTreeMap::new();
        let mark = |bm: &mut BlockBitmap, logical: u64, len: u64| {
            for r in map.physical_ranges(logical, len) {
                let first = r.phys / u64::from(sector);
                let last = r.phys.saturating_add(r.len).div_ceil(u64::from(sector));
                bm.set_range(first, last.saturating_sub(first), true);
            }
        };
        let stats = fs.reader().walk(
            RootPtr {
                bytenr: root.bytenr,
                level: root.level,
                generation: Some(root.generation),
            },
            stop,
            &mut |_, key, data| match key.ty {
                key_type::EXTENT_ITEM => {
                    let len = key.offset;
                    mark(&mut bitmap, key.objectid, len);
                    if let Some(item) = ExtentItem::parse(data) {
                        if item.flags & 2 == 0 && data_extents.len() < 1 << 26 {
                            data_extents.insert(key.objectid, (len, item.generation));
                        }
                    }
                }
                key_type::METADATA_ITEM => mark(&mut bitmap, key.objectid, nodesize),
                _ => {}
            },
        )?;
        if stats.cancelled {
            return Err(BibFsError::Cancelled);
        }
        Ok(Self {
            bitmap: Arc::new(bitmap),
            data_extents,
            damaged: stats.damaged,
        })
    }

    /// The physical bitmap.
    pub fn bitmap(&self) -> &BlockBitmap {
        &self.bitmap
    }

    /// The physical bitmap, shared (the engine's [`bib_fs::AllocationBitmap`]).
    pub fn bitmap_arc(&self) -> Arc<BlockBitmap> {
        Arc::clone(&self.bitmap)
    }

    /// `true` when exactly this extent (start, length, generation) is still allocated.
    pub fn is_same_extent(&self, start: u64, len: u64, generation: u64) -> bool {
        self.data_extents
            .get(&start)
            .is_some_and(|&(l, g)| l == len && g == generation)
    }

    /// Byte-weighted health of `runs` (see the module docs).
    pub fn score(&self, map: &ChunkMap, runs: &[DiskRun]) -> RecoveryHealth {
        use bib_fs::AllocationBitmap;
        let mut known = 0f64;
        let mut intact = 0f64;
        for r in runs {
            if r.used_len == 0 {
                continue;
            }
            let len = r.used_len as f64;
            if self.is_same_extent(r.extent_start, r.extent_len, r.generation) {
                known += len;
                intact += len;
                continue;
            }
            let Some(phys) = map.map_range(r.used_start, r.used_len) else {
                continue;
            };
            for p in phys {
                if let Some(ratio) = self.bitmap.is_range_allocated(p.phys, p.len).ratio() {
                    known += p.len as f64;
                    intact += p.len as f64 * f64::from(ratio);
                }
            }
        }
        if known == 0.0 {
            RecoveryHealth::Unknown
        } else {
            RecoveryHealth::from_ratio(intact / known)
        }
    }
}
