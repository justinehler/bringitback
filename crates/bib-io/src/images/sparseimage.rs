//! Apple sparse disk images (`.sparseimage`, `hdiutil` format `UDSP`).
//!
//! The file is a chain of 4096-byte big-endian *index blocks*, each followed by the band
//! slots it describes. Each index entry names the logical band (1-based; 0 = unused slot)
//! stored in the matching physical slot, so bands appear in the file in the order they
//! were first written, not in disk order:
//!
//! ```text
//! primary block (offset 0)            overflow block (offset `next`)
//!   0x00 "sprs"                         0x00 "sprs"
//!   0x04 version (3)                    0x04 index of this overflow block (0, 1, ...)
//!   0x08 sectors per band               0x08 flags (1)
//!   0x0C flags (1)                      0x0C next index block offset (u64, 0 = last)
//!   0x10 total sectors (low 32 bits)    0x38 1010 x u32 band numbers
//!   0x14 next index block offset (u64)
//!   0x1C total sectors (u64)
//!   0x40 1008 x u32 band numbers
//! ```
//!
//! Slot `k` of the index block at `B` holds its band at `B + 4096 + k * band_size`.
//! Bands never written read as zeros. This layout was confirmed against images written
//! by `hdiutil` on macOS 27 (including multi-terabyte images and chains of overflow
//! blocks). Encrypted images start with `encrcdsa` instead and are not handled here.

use std::path::Path;
use std::sync::Arc;

use super::util::{add, be_u32, be_u64, corrupt, mul, read_mapped, read_vec, MAX_TABLE_BYTES};
use crate::{BlockDevice, FileBlockDevice, Result};

/// The magic at offset 0 of every index block.
pub const MAGIC: [u8; 4] = *b"sprs";

const INDEX_BLOCK: u64 = 4096;
const PRIMARY_ENTRIES: (usize, usize) = (0x40, 1008);
const OVERFLOW_ENTRIES: (usize, usize) = (0x38, 1010);
const SECTOR: u64 = 512;
const MAX_BAND: u64 = 1 << 36;
/// Most allocated bands held in the in-memory map (16 bytes each).
const MAX_MAPPED_BANDS: u64 = MAX_TABLE_BYTES / 16;

/// What the reader learned from a sparse image's index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseImageInfo {
    /// Header format version (3 for every `hdiutil` image seen).
    pub version: u32,
    /// Bytes per band.
    pub band_size: u64,
    /// Virtual disk length in bytes.
    pub size: u64,
    /// Index blocks read (the primary header plus overflow blocks).
    pub index_blocks: usize,
    /// Bands allocated in the file.
    pub allocated_bands: usize,
    /// `true` if the index chain or some band slots lie beyond the end of the file (a
    /// truncated copy); the missing bands read as zeros.
    pub truncated: bool,
    /// Index entries ignored because they named a band past the end of the disk.
    pub invalid_entries: usize,
}

/// A read-only view of the virtual disk inside a `.sparseimage`.
pub struct SparseImageBlockDevice {
    inner: Arc<dyn BlockDevice>,
    info: SparseImageInfo,
    /// `(logical band, physical offset)`, sorted by logical band.
    map: Vec<(u64, u64)>,
}

impl std::fmt::Debug for SparseImageBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseImageBlockDevice")
            .field("info", &self.info)
            .finish()
    }
}

impl SparseImageBlockDevice {
    /// Opens a `.sparseimage` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses the sparse image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let file_len = inner.len();
        let hdr = read_vec(
            inner.as_ref(),
            0,
            INDEX_BLOCK,
            INDEX_BLOCK,
            "sparse image header",
        )?;
        if !hdr.starts_with(&MAGIC) {
            return Err(corrupt("sparse image signature `sprs` not found"));
        }
        let version = be_u32(&hdr, 4)?;
        let sectors_per_band = u64::from(be_u32(&hdr, 8)?);
        let band_size = sectors_per_band * SECTOR;
        if band_size == 0 || band_size > MAX_BAND {
            return Err(corrupt(format!(
                "invalid sparse image band size ({sectors_per_band} sectors)"
            )));
        }
        let sectors = match be_u64(&hdr, 0x1C)? {
            0 => u64::from(be_u32(&hdr, 0x10)?),
            n => n,
        };
        let size = mul(sectors, SECTOR)?;
        if size == 0 {
            return Err(corrupt("sparse image declares a zero-length disk"));
        }
        let logical_bands = size.div_ceil(band_size);
        let mut info = SparseImageInfo {
            version,
            band_size,
            size,
            index_blocks: 0,
            allocated_bands: 0,
            truncated: false,
            invalid_entries: 0,
        };
        let mut map: Vec<(u64, u64)> = Vec::new();
        let mut block_off = 0u64;
        let mut block = hdr;
        let mut next = be_u64(&block, 0x14)?;
        let mut entries = PRIMARY_ENTRIES;
        loop {
            info.index_blocks += 1;
            let (start, count) = entries;
            let table = block.get(start..start + count * 4).unwrap_or_default();
            for (slot, raw) in table.as_chunks::<4>().0.iter().enumerate() {
                let band = u32::from_be_bytes(*raw);
                if band == 0 {
                    continue;
                }
                let logical = u64::from(band) - 1;
                if logical >= logical_bands {
                    info.invalid_entries += 1;
                    continue;
                }
                let phys = add(add(block_off, INDEX_BLOCK)?, mul(slot as u64, band_size)?)?;
                if add(phys, band_size)? > file_len {
                    // `hdiutil` always writes whole bands, even past the end of the disk.
                    info.truncated = true;
                    if phys >= file_len {
                        continue;
                    }
                }
                if map.len() as u64 >= MAX_MAPPED_BANDS {
                    return Err(corrupt("sparse image index lists too many bands"));
                }
                map.push((logical, phys));
            }
            // Follow the chain: strictly forward, inside the file, each block signed.
            if next == 0 {
                break;
            }
            if next <= block_off || next % SECTOR != 0 {
                return Err(corrupt(format!(
                    "sparse image index block at {block_off} links back to {next}"
                )));
            }
            if add(next, INDEX_BLOCK)? > file_len {
                info.truncated = true;
                break;
            }
            block_off = next;
            block = read_vec(
                inner.as_ref(),
                block_off,
                INDEX_BLOCK,
                INDEX_BLOCK,
                "sparse image index block",
            )?;
            if !block.starts_with(&MAGIC) {
                return Err(corrupt(format!(
                    "sparse image index block at {block_off} has no `sprs` signature"
                )));
            }
            next = be_u64(&block, 0x0C)?;
            entries = OVERFLOW_ENTRIES;
        }
        // Sort by band; if a band is listed twice, the later (newer) slot wins.
        map.sort_by_key(|&(logical, _)| logical);
        let mut dedup: Vec<(u64, u64)> = Vec::with_capacity(map.len());
        for entry in map {
            match dedup.last_mut() {
                Some(last) if last.0 == entry.0 => *last = entry,
                _ => dedup.push(entry),
            }
        }
        info.allocated_bands = dedup.len();
        Ok(Self {
            inner,
            info,
            map: dedup,
        })
    }

    /// What was learned from the index.
    pub fn info(&self) -> &SparseImageInfo {
        &self.info
    }

    /// Bytes per band.
    pub fn band_size(&self) -> u64 {
        self.info.band_size
    }
}

impl BlockDevice for SparseImageBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.info.size,
            self.info.band_size,
            offset,
            buf,
            |band, within, dst| {
                let Ok(i) = self.map.binary_search_by_key(&band, |&(l, _)| l) else {
                    dst.fill(0);
                    return Ok(());
                };
                let phys = self.map.get(i).map(|&(_, p)| p).unwrap_or(0);
                let start = add(phys, within)?;
                // A band cut short by a truncated file reads as zeros past the end.
                let avail = self.inner.len().saturating_sub(start);
                let n = usize::try_from(avail.min(dst.len() as u64)).unwrap_or(0);
                let (head, tail) = dst.split_at_mut(n);
                if !head.is_empty() {
                    self.inner.read_exact_at(start, head)?;
                }
                tail.fill(0);
                Ok(())
            },
        )
    }

    fn len(&self) -> u64 {
        self.info.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern};

    fn holey(len: usize, band: usize) -> Vec<u8> {
        let mut data = pattern(len);
        for b in (3..len / band).step_by(5) {
            data[b * band..(b + 1) * band].fill(0);
        }
        data
    }

    #[test]
    fn round_trip_single_index_block() {
        let band = 4096usize;
        let data = holey(band * 40 + 512 * 3, band);
        for shuffle in [false, true] {
            let img = testgen::sparseimage(&data, 8, shuffle);
            let dev = SparseImageBlockDevice::new(mem(img)).unwrap();
            assert_eq!(dev.band_size(), band as u64);
            assert_eq!(dev.info().index_blocks, 1);
            assert_eq!(dev.info().version, 3);
            assert!(!dev.info().truncated);
            assert_eq!(dev.info().allocated_bands, 41 - 8);
            assert_reads_match(&dev, &data);
        }
    }

    #[test]
    fn round_trip_overflow_chain() {
        // 512-byte bands, 2600 of them: primary (1008) + two full overflows (1010) + 1.
        let band = 512usize;
        let data = holey(band * 3100, band);
        let img = testgen::sparseimage(&data, 1, true);
        let dev = SparseImageBlockDevice::new(mem(img)).unwrap();
        assert_eq!(dev.info().index_blocks, 3);
        assert_eq!(dev.info().allocated_bands, 3100 - 620);
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn truncated_and_hostile_images() {
        let band = 4096usize;
        let data = pattern(band * 20);
        let img = testgen::sparseimage(&data, 8, false);
        // Truncation inside the band area: the lost tail reads as zeros, never panics.
        for cut in [4096usize, 4097, 4096 + band * 3 + 100, img.len() - 1] {
            let dev = SparseImageBlockDevice::new(mem(img[..cut].to_vec())).unwrap();
            let mut expect = data.clone();
            let kept = cut - 4096;
            expect[kept..].fill(0);
            assert_reads_match(&dev, &expect);
            assert_eq!(dev.info().truncated, cut < img.len());
        }
        // Too short for a header; bad magic; zero band size; zero-length disk.
        for cut in [0usize, 10, 4095] {
            assert!(SparseImageBlockDevice::new(mem(img[..cut].to_vec())).is_err());
        }
        let mut bad = img.clone();
        bad[0] = b'x';
        assert!(SparseImageBlockDevice::new(mem(bad)).is_err());
        let mut bad = img.clone();
        bad[8..12].fill(0);
        assert!(SparseImageBlockDevice::new(mem(bad)).is_err());
        let mut bad = img.clone();
        bad[0x10..0x14].fill(0);
        bad[0x1C..0x24].fill(0);
        assert!(SparseImageBlockDevice::new(mem(bad)).is_err());
        // Index entries naming bands past the disk are ignored; a backwards or unsigned
        // `next` link is rejected; a link past the end of the file is a truncation.
        let mut bad = img.clone();
        bad[0x40..0x44].copy_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        let dev = SparseImageBlockDevice::new(mem(bad)).unwrap();
        assert_eq!(dev.info().invalid_entries, 1);
        let mut bad = img.clone();
        bad[0x14..0x1C].copy_from_slice(&0u64.to_be_bytes());
        assert!(SparseImageBlockDevice::new(mem(bad.clone())).is_ok());
        bad[0x14..0x1C].copy_from_slice(&4096u64.to_be_bytes());
        assert!(SparseImageBlockDevice::new(mem(bad.clone())).is_err());
        bad[0x14..0x1C].copy_from_slice(&(1u64 << 40).to_be_bytes());
        assert!(
            SparseImageBlockDevice::new(mem(bad))
                .unwrap()
                .info()
                .truncated
        );
        // Huge declared disk with a tiny file: opens without allocating per band.
        let mut big = img.clone();
        big[0x1C..0x24].copy_from_slice(&(1u64 << 50).to_be_bytes());
        let dev = SparseImageBlockDevice::new(mem(big)).unwrap();
        assert_eq!(dev.len(), 1u64 << 59);
        let mut b = [0u8; 16];
        assert_eq!(dev.read_at((1u64 << 59) - 8, &mut b).unwrap(), 8);
    }
}
