//! Shared helper to read file content from a list of [`ExtentRun`]s.

use bib_io::BlockDevice;

use crate::types::ExtentRun;

/// Reads `buf.len()` bytes of a file at logical `offset`, given its extents (sorted by
/// `logical_offset`, non-overlapping) and logical `size`.
///
/// Bytes not covered by any extent, and sparse extents, read as zeros. Returns the number
/// of bytes read (`0` at or past `size`). Device errors are returned unchanged; wrap the
/// device in [`bib_io::TolerantBlockDevice`] to zero-fill bad sectors instead.
pub fn read_from_extents(
    dev: &dyn BlockDevice,
    extents: &[ExtentRun],
    size: u64,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    if offset >= size {
        return Ok(0);
    }
    let end = offset.saturating_add(buf.len() as u64).min(size);
    let total = usize::try_from(end - offset).unwrap_or(0);
    let Some(buf) = buf.get_mut(..total) else {
        return Ok(0);
    };
    // First extent that ends after `offset`.
    let first = extents.partition_point(|e| e.logical_end() <= offset);
    let mut covered = 0usize;
    let mut pending: Option<(usize, usize, u64)> = None;
    for e in extents.get(first..).unwrap_or_default() {
        if e.logical_offset >= end {
            break;
        }
        let Some(phys) = e.phys_offset else {
            continue;
        };
        let start = e.logical_offset.max(offset);
        let stop = e.logical_end().min(end);
        if start >= stop {
            continue;
        }
        let (Ok(dst_start), Ok(dst_end)) = (
            usize::try_from(start - offset),
            usize::try_from(stop - offset),
        ) else {
            continue;
        };
        if dst_end > total || dst_start >= dst_end {
            continue;
        }
        let src = phys
            .checked_add(start - e.logical_offset)
            .ok_or_else(|| bib_io::invalid_input("extent offset overflows"))?;
        if let Some((p_start, p_end, p_src)) = pending {
            if dst_start == p_end && p_src.checked_add((p_end - p_start) as u64) == Some(src) {
                pending = Some((p_start, dst_end, p_src));
                covered = covered.max(dst_end);
                continue;
            }
            if let Some(dst) = buf.get_mut(p_start..p_end) {
                dev.read_exact_at(p_src, dst)?;
            }
        }
        if dst_start > covered {
            if let Some(gap) = buf.get_mut(covered..dst_start) {
                gap.fill(0);
            }
        }
        pending = Some((dst_start, dst_end, src));
        covered = covered.max(dst_end);
    }
    if let Some((p_start, p_end, p_src)) = pending {
        if let Some(dst) = buf.get_mut(p_start..p_end) {
            dev.read_exact_at(p_src, dst)?;
        }
    }
    if covered < total {
        if let Some(tail) = buf.get_mut(covered..total) {
            tail.fill(0);
        }
    }
    Ok(total)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use bib_io::MemoryBlockDevice;

    #[test]
    fn reads_across_extents_and_holes() {
        let disk: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let dev = MemoryBlockDevice::new(disk.clone());
        let extents = [
            ExtentRun {
                logical_offset: 0,
                phys_offset: Some(1000),
                len: 10,
            },
            ExtentRun {
                logical_offset: 10,
                phys_offset: None,
                len: 5,
            },
            // Gap 15..20 is implicit zeros.
            ExtentRun {
                logical_offset: 20,
                phys_offset: Some(100),
                len: 10,
            },
        ];
        let mut buf = [0xFFu8; 64];
        let n = read_from_extents(&dev, &extents, 28, 0, &mut buf).unwrap();
        assert_eq!(n, 28);
        assert_eq!(&buf[..10], &disk[1000..1010]);
        assert!(buf[10..20].iter().all(|&b| b == 0));
        assert_eq!(&buf[20..28], &disk[100..108]);
        let mut small = [0u8; 4];
        assert_eq!(
            read_from_extents(&dev, &extents, 28, 8, &mut small).unwrap(),
            4
        );
        assert_eq!(&small[..2], &disk[1008..1010]);
        assert_eq!(&small[2..], &[0, 0]);
        assert_eq!(
            read_from_extents(&dev, &extents, 28, 28, &mut small).unwrap(),
            0
        );
    }

    #[test]
    fn coalesces_physically_contiguous_extents() {
        struct CountingDev {
            inner: MemoryBlockDevice,
            reads: AtomicUsize,
        }
        impl BlockDevice for CountingDev {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                self.inner.read_at(offset, buf)
            }
        }
        let disk: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
        let dev = CountingDev {
            inner: MemoryBlockDevice::new(disk.clone()),
            reads: AtomicUsize::new(0),
        };
        let extents = [
            ExtentRun {
                logical_offset: 0,
                phys_offset: Some(512),
                len: 100,
            },
            ExtentRun {
                logical_offset: 100,
                phys_offset: Some(612),
                len: 200,
            },
            ExtentRun {
                logical_offset: 300,
                phys_offset: Some(812),
                len: 300,
            },
            // Non-contiguous jump after a hole.
            ExtentRun {
                logical_offset: 700,
                phys_offset: Some(2048),
                len: 100,
            },
        ];
        let mut buf = [0xAAu8; 900];
        let n = read_from_extents(&dev, &extents, 900, 0, &mut buf).unwrap();
        assert_eq!(n, 900);
        assert_eq!(dev.reads.load(Ordering::Relaxed), 2);
        assert_eq!(&buf[..600], &disk[512..1112]);
        assert!(buf[600..700].iter().all(|&b| b == 0));
        assert_eq!(&buf[700..800], &disk[2048..2148]);
        assert!(buf[800..900].iter().all(|&b| b == 0));
    }
}
