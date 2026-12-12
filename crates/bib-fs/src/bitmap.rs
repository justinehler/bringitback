//! Allocation bitmaps and recovery-health scoring.

use crate::error::BibFsError;
use crate::types::{ExtentRun, RecoveryHealth};

/// The current allocation state of a volume's blocks.
pub trait AllocationBitmap: Send + Sync {
    /// Allocation unit in bytes.
    fn block_size(&self) -> u32;

    /// How much of the device range `[phys_offset, phys_offset + len)` is still **free**
    /// (not in use by live data), i.e. how intact a *deleted* file stored there is likely
    /// to be: [`RecoveryHealth::Intact`] when no block in the range is allocated,
    /// [`RecoveryHealth::Overwritten`] when every block is,
    /// [`RecoveryHealth::Partial`] in between and [`RecoveryHealth::Unknown`] when the
    /// range lies outside the bitmap.
    fn is_range_allocated(&self, phys_offset: u64, len: u64) -> RecoveryHealth;
}

impl std::fmt::Debug for dyn AllocationBitmap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AllocationBitmap(block_size={})", self.block_size())
    }
}

/// Scores the content health of a deleted entry from its extents: the byte-weighted
/// fraction of non-sparse extent bytes that are free in `bitmap`. Ranges the bitmap does
/// not cover are ignored; with no scorable bytes the result is
/// [`RecoveryHealth::Unknown`].
pub fn score_extents(bitmap: &dyn AllocationBitmap, extents: &[ExtentRun]) -> RecoveryHealth {
    let mut known = 0f64;
    let mut intact = 0f64;
    for e in extents {
        let Some(phys) = e.phys_offset else {
            continue;
        };
        if e.len == 0 {
            continue;
        }
        if let Some(r) = bitmap.is_range_allocated(phys, e.len).ratio() {
            known += e.len as f64;
            intact += e.len as f64 * f64::from(r);
        }
    }
    if known == 0.0 {
        RecoveryHealth::Unknown
    } else {
        RecoveryHealth::from_ratio(intact / known)
    }
}

/// Largest bitmap [`BlockBitmap`] will allocate (2^34 blocks = 2 GiB of bits; 64 TiB at
/// 4 KiB blocks). A block count read from a damaged superblock should also be bounded by
/// the device with [`BlockBitmap::new_bounded`] / [`BlockBitmap::for_device`].
pub const MAX_BITMAP_BLOCKS: u64 = 1 << 34;

/// Blocks of `block_size` bytes starting at device byte `base_offset` that overlap a
/// device of `device_len` bytes (a partial last block counts), capped at
/// [`MAX_BITMAP_BLOCKS`]. `0` for a zero block size or a base past the end.
pub fn max_blocks_for_device(device_len: u64, base_offset: u64, block_size: u32) -> u64 {
    if block_size == 0 || base_offset >= device_len {
        return 0;
    }
    (device_len - base_offset)
        .div_ceil(u64::from(block_size))
        .min(MAX_BITMAP_BLOCKS)
}

/// A simple in-memory allocation bitmap (one bit per block, set = allocated) that any
/// driver can fill from its native structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBitmap {
    base_offset: u64,
    block_size: u32,
    block_count: u64,
    words: Vec<u64>,
}

impl BlockBitmap {
    /// A bitmap of `block_count` blocks of `block_size` bytes, block 0 at device byte
    /// `base_offset`, with every block free (`allocated == false`) or allocated.
    pub fn new(
        base_offset: u64,
        block_size: u32,
        block_count: u64,
        allocated: bool,
    ) -> Result<Self, BibFsError> {
        if block_size == 0 {
            return Err(BibFsError::InvalidArgument("zero block size".into()));
        }
        if block_count > MAX_BITMAP_BLOCKS {
            return Err(BibFsError::LimitExceeded(format!(
                "allocation bitmap of {block_count} blocks"
            )));
        }
        let n = usize::try_from(block_count.div_ceil(64))
            .map_err(|_| BibFsError::LimitExceeded("allocation bitmap too large".into()))?;
        let fill = if allocated { u64::MAX } else { 0 };
        Ok(Self {
            base_offset,
            block_size,
            block_count,
            words: vec![fill; n],
        })
    }

    /// [`new`](Self::new) with `block_count` clamped to the blocks that overlap a device
    /// of `device_len` bytes (see [`max_blocks_for_device`]): a corrupt block count can
    /// not make the bitmap larger than the device it describes. Blocks past the device
    /// are outside the bitmap (reported as allocated / unknown).
    pub fn new_bounded(
        base_offset: u64,
        block_size: u32,
        block_count: u64,
        allocated: bool,
        device_len: u64,
    ) -> Result<Self, BibFsError> {
        let max = max_blocks_for_device(device_len, base_offset, block_size);
        Self::new(base_offset, block_size, block_count.min(max), allocated)
    }

    /// A bitmap covering a whole device of `device_len` bytes from byte 0, every block
    /// free.
    pub fn for_device(device_len: u64, block_size: u32) -> Result<Self, BibFsError> {
        Self::new_bounded(0, block_size, u64::MAX, false, device_len)
    }

    /// Builds a bitmap from an on-disk, LSB-first bitmap (bit `i` of byte `i / 8` is
    /// block `i`), the layout used by APFS, ext2/3/4, NTFS `$Bitmap` and exFAT. Blocks
    /// beyond the end of `bytes` are treated as allocated.
    pub fn from_lsb_bytes(
        base_offset: u64,
        block_size: u32,
        block_count: u64,
        bytes: &[u8],
    ) -> Result<Self, BibFsError> {
        let mut bm = Self::new(base_offset, block_size, block_count, true)?;
        for (wi, w) in bm.words.iter_mut().enumerate() {
            let mut v = 0u64;
            for b in 0..8 {
                let byte = bytes.get(wi * 8 + b).copied().unwrap_or(0xFF);
                v |= u64::from(byte) << (8 * b);
            }
            *w = v;
        }
        Ok(bm)
    }

    /// Byte offset of block 0 on the device.
    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Number of blocks covered.
    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Whether `block` is allocated (`true` for blocks outside the bitmap).
    pub fn is_allocated(&self, block: u64) -> bool {
        if block >= self.block_count {
            return true;
        }
        let w = self
            .words
            .get((block / 64) as usize)
            .copied()
            .unwrap_or(u64::MAX);
        w & (1 << (block % 64)) != 0
    }

    /// Marks `count` blocks starting at `start` (clamped to the bitmap).
    pub fn set_range(&mut self, start: u64, count: u64, allocated: bool) {
        let end = start.saturating_add(count).min(self.block_count);
        let mut b = start;
        while b < end {
            let wi = (b / 64) as usize;
            let bit = b % 64;
            let take = (64 - bit).min(end - b);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << bit
            };
            if let Some(w) = self.words.get_mut(wi) {
                if allocated {
                    *w |= mask;
                } else {
                    *w &= !mask;
                }
            }
            b += take;
        }
    }

    /// Copies `count` blocks of LSB-first bitmap bytes (`bytes`, bit `i` of byte `i / 8`
    /// is block `start + i`) into `[start, start + count)`, clamped to the bitmap. Blocks
    /// beyond `bytes` are left unchanged.
    pub fn copy_lsb_bytes(&mut self, start: u64, count: u64, bytes: &[u8]) {
        let max_from_bytes = (bytes.len() as u64).saturating_mul(8);
        let avail = count.min(max_from_bytes);
        let end = start.saturating_add(avail).min(self.block_count);
        if start >= end {
            return;
        }
        let total = end - start;
        if start & 63 == 0 {
            let mut wi = (start / 64) as usize;
            let full_words = (total / 64) as usize;
            for idx in 0..full_words {
                let off = idx * 8;
                if let (Some(slot), Some(chunk)) = (self.words.get_mut(wi), bytes.get(off..off + 8))
                {
                    if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                        *slot = u64::from_le_bytes(arr);
                    }
                }
                wi += 1;
            }
            let rem = total % 64;
            if rem > 0 {
                let off = full_words * 8;
                let rem_bytes = rem.div_ceil(8) as usize;
                let mut v = 0u64;
                for b in 0..rem_bytes {
                    if let Some(&byte) = bytes.get(off + b) {
                        v |= u64::from(byte) << (8 * b);
                    }
                }
                let mask = (1u64 << rem) - 1;
                if let Some(slot) = self.words.get_mut(wi) {
                    *slot = (*slot & !mask) | (v & mask);
                }
            }
            return;
        }
        // General unaligned path: copy bit by bit (still word-local, no allocations).
        for i in 0..total {
            let byte = bytes.get((i / 8) as usize).copied().unwrap_or(0xFF);
            let allocated = byte & (1 << (i % 8)) != 0;
            let b = start + i;
            let wi = (b / 64) as usize;
            let bit = 1u64 << (b % 64);
            if let Some(slot) = self.words.get_mut(wi) {
                if allocated {
                    *slot |= bit;
                } else {
                    *slot &= !bit;
                }
            }
        }
    }

    /// Number of allocated blocks in `[start, start + count)`, clamped to the bitmap.
    pub fn count_allocated(&self, start: u64, count: u64) -> u64 {
        let end = start.saturating_add(count).min(self.block_count);
        let mut b = start;
        let mut n = 0u64;
        while b < end {
            let wi = (b / 64) as usize;
            let bit = b % 64;
            let take = (64 - bit).min(end - b);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << bit
            };
            let w = self.words.get(wi).copied().unwrap_or(u64::MAX);
            n += u64::from((w & mask).count_ones());
            b += take;
        }
        n
    }
}

impl AllocationBitmap for BlockBitmap {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn is_range_allocated(&self, phys_offset: u64, len: u64) -> RecoveryHealth {
        let bs = u64::from(self.block_size);
        if len == 0 || phys_offset < self.base_offset {
            return RecoveryHealth::Unknown;
        }
        let rel = phys_offset - self.base_offset;
        let first = rel / bs;
        let last = rel.saturating_add(len).div_ceil(bs).min(self.block_count);
        if first >= last {
            return RecoveryHealth::Unknown;
        }
        let total = last - first;
        let used = self.count_allocated(first, total);
        RecoveryHealth::from_ratio((total - used) as f64 / total as f64)
    }
}

impl AllocationBitmap for std::sync::Arc<BlockBitmap> {
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }

    fn is_range_allocated(&self, phys_offset: u64, len: u64) -> RecoveryHealth {
        (**self).is_range_allocated(phys_offset, len)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ranges_and_scoring() {
        let mut bm = BlockBitmap::new(1 << 20, 4096, 1000, false).unwrap();
        bm.set_range(10, 100, true);
        assert!(bm.is_allocated(10) && bm.is_allocated(109) && !bm.is_allocated(110));
        assert_eq!(bm.count_allocated(0, 1000), 100);
        assert_eq!(bm.count_allocated(60, 70), 50);
        let at = |b: u64| (1 << 20) + b * 4096;
        assert_eq!(bm.is_range_allocated(at(200), 8192), RecoveryHealth::Intact);
        assert_eq!(
            bm.is_range_allocated(at(20), 4096),
            RecoveryHealth::Overwritten
        );
        assert_eq!(
            bm.is_range_allocated(at(108), 4 * 4096),
            RecoveryHealth::Partial { intact_ratio: 0.5 }
        );
        assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Unknown);
        assert_eq!(
            bm.is_range_allocated(at(5000), 4096),
            RecoveryHealth::Unknown
        );

        let extents = [
            ExtentRun {
                logical_offset: 0,
                phys_offset: Some(at(10)),
                len: 4096 * 3,
            },
            ExtentRun {
                logical_offset: 4096 * 3,
                phys_offset: None,
                len: 4096 * 100,
            },
            ExtentRun {
                logical_offset: 4096 * 103,
                phys_offset: Some(at(500)),
                len: 4096,
            },
        ];
        assert_eq!(
            score_extents(&bm, &extents),
            RecoveryHealth::Partial { intact_ratio: 0.25 }
        );
        assert_eq!(score_extents(&bm, &[]), RecoveryHealth::Unknown);
    }

    #[test]
    fn lsb_bytes_layout() {
        let bm = BlockBitmap::from_lsb_bytes(0, 512, 20, &[0b0000_0101, 0x80]).unwrap();
        assert!(bm.is_allocated(0) && !bm.is_allocated(1) && bm.is_allocated(2));
        assert!(bm.is_allocated(15) && !bm.is_allocated(14));
        // Beyond the supplied bytes: allocated.
        assert!(bm.is_allocated(16) && bm.is_allocated(19));
        assert!(BlockBitmap::new(0, 4096, MAX_BITMAP_BLOCKS + 1, false).is_err());
    }

    #[test]
    fn bounded_by_device() {
        let bm = BlockBitmap::for_device(10 * 4096 + 1, 4096).unwrap();
        assert_eq!(bm.block_count(), 11);
        assert!(!bm.is_allocated(10) && bm.is_allocated(11));
        // A corrupt superblock claiming 2^40 blocks on a 1 MiB device.
        let bm = BlockBitmap::new_bounded(4096, 4096, 1 << 40, true, 1 << 20).unwrap();
        assert_eq!(bm.block_count(), 255);
        assert_eq!(max_blocks_for_device(100, 200, 512), 0);
        assert_eq!(max_blocks_for_device(u64::MAX, 0, 1), MAX_BITMAP_BLOCKS);
        assert!(BlockBitmap::for_device(4096, 0).is_err());
    }

    #[test]
    fn copy_lsb_bytes_aligned_and_unaligned() {
        let mut bm = BlockBitmap::new(0, 4096, 200, true).unwrap();
        // Aligned at block 64 (word boundary), 70 blocks: clear most, keep bits 0, 2, 65.
        let mut bytes = [0u8; 9];
        bytes[0] = 0b0000_0101;
        bytes[8] = 0b0000_0010;
        bm.copy_lsb_bytes(64, 70, &bytes);
        assert!(bm.is_allocated(63)); // untouched before
        assert!(bm.is_allocated(64));
        assert!(!bm.is_allocated(65));
        assert!(bm.is_allocated(66));
        assert!(!bm.is_allocated(128));
        assert!(bm.is_allocated(129));
        assert!(!bm.is_allocated(133));
        assert!(bm.is_allocated(134)); // untouched after

        // Unaligned at block 3, 10 blocks.
        bm.copy_lsb_bytes(3, 10, &[0b0101_0001, 0b0000_0010]);
        assert!(bm.is_allocated(2));
        assert!(bm.is_allocated(3));
        assert!(!bm.is_allocated(4));
        assert!(bm.is_allocated(7));
        assert!(bm.is_allocated(12));
        assert!(bm.is_allocated(13));
    }
}
