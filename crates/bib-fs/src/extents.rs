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
    buf.fill(0);
    // First extent that ends after `offset`.
    let first = extents.partition_point(|e| e.logical_end() <= offset);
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
        let Some(dst) = buf.get_mut(dst_start..dst_end) else {
            continue;
        };
        let src = phys
            .checked_add(start - e.logical_offset)
            .ok_or_else(|| bib_io::invalid_input("extent offset overflows"))?;
        dev.read_exact_at(src, dst)?;
    }
    Ok(total)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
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
}
