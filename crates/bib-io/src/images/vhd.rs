//! Microsoft Virtual PC / Hyper-V VHD images (`.vhd`): fixed and dynamic disks.
//!
//! Every VHD ends with a 512-byte big-endian footer starting with `conectix` (images
//! written by Virtual PC before 2004 may use a 511-byte footer). A **fixed** disk is the
//! raw disk followed by the footer. A **dynamic** disk keeps a copy of the footer at
//! offset 0 and points (`data_offset`) to a 1024-byte `cxsparse` header, which locates
//! the Block Allocation Table. Each allocated block is a sector bitmap (one bit per
//! 512-byte sector, MSB first, padded to whole sectors) followed by the block data;
//! unallocated blocks and sectors whose bitmap bit is clear read as zeros.
//!
//! Differencing disks (which need their parent image) are rejected as unsupported.

use std::path::Path;
use std::sync::Arc;

use super::util::{
    add, be_u32, be_u64, corrupt, mul, read_head, read_mapped, read_vec, unsupported, Lru,
    MAX_TABLE_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result};

const FOOTER_COOKIE: &[u8; 8] = b"conectix";
const DYNAMIC_COOKIE: &[u8; 8] = b"cxsparse";
const SECTOR: u64 = 512;
const UNALLOCATED: u32 = 0xFFFF_FFFF;

/// The kind of VHD disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdDiskType {
    /// Raw data followed by the footer.
    Fixed,
    /// Sparse blocks located through a Block Allocation Table.
    Dynamic,
}

/// The parsed fields of a VHD footer that the reader needs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Footer {
    data_offset: u64,
    current_size: u64,
    disk_type: u32,
}

/// The VHD checksum: one's complement of the byte sum, skipping the 4-byte field at
/// `skip`.
pub(crate) fn vhd_checksum(buf: &[u8], skip: usize) -> u32 {
    let sum = buf
        .iter()
        .enumerate()
        .filter(|(i, _)| !(skip..skip + 4).contains(i))
        .fold(0u32, |acc, (_, &b)| acc.wrapping_add(u32::from(b)));
    !sum
}

/// Parses and validates a footer (cookie and checksum).
pub(crate) fn parse_footer(buf: &[u8]) -> Result<Footer> {
    if !buf.starts_with(FOOTER_COOKIE) {
        return Err(corrupt("VHD footer cookie `conectix` not found"));
    }
    let stored = be_u32(buf, 64)?;
    if stored != vhd_checksum(buf, 64) {
        return Err(corrupt("VHD footer checksum mismatch"));
    }
    Ok(Footer {
        data_offset: be_u64(buf, 16)?,
        current_size: be_u64(buf, 48)?,
        disk_type: be_u32(buf, 60)?,
    })
}

/// Parses the last 512 bytes of a file as a 512-byte footer or a legacy 511-byte one.
pub(crate) fn parse_footer_lenient(tail: &[u8]) -> Option<Footer> {
    if let Ok(f) = parse_footer(tail) {
        return Some(f);
    }
    let mut legacy = [0u8; 512];
    legacy[..511].copy_from_slice(tail.get(1..512)?);
    parse_footer(&legacy).ok()
}

/// Locates a valid footer: the trailing 512-byte footer, the legacy 511-byte footer, or
/// (for dynamic disks whose tail is damaged) the copy at offset 0. Returns the footer
/// and the number of trailing bytes it occupies.
fn find_footer(dev: &dyn BlockDevice) -> Result<(Footer, u64)> {
    let len = dev.len();
    let mut first_err = None;
    for footer_len in [512u64, 511] {
        if len < footer_len {
            continue;
        }
        let mut buf: [u8; 512] = read_head(dev, len - footer_len)?;
        if footer_len == 511 {
            buf[511] = 0;
        }
        match parse_footer(&buf) {
            Ok(f) => return Ok((f, footer_len)),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    let head: [u8; 512] = read_head(dev, 0)?;
    if let Ok(f) = parse_footer(&head) {
        if f.disk_type != 2 {
            return Ok((f, 0));
        }
    }
    Err(first_err.unwrap_or_else(|| corrupt("image too small to be a VHD")))
}

#[derive(Debug)]
enum Layout {
    Fixed,
    Dynamic {
        block_size: u64,
        bitmap_bytes: u64,
        bat: Vec<u32>,
        bitmaps: Lru<Vec<u8>>,
    },
}

/// A read-only view of the virtual disk inside a VHD image.
pub struct VhdBlockDevice {
    inner: Arc<dyn BlockDevice>,
    size: u64,
    layout: Layout,
}

impl std::fmt::Debug for VhdBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdBlockDevice")
            .field("size", &self.size)
            .field("type", &self.disk_type())
            .finish()
    }
}

impl VhdBlockDevice {
    /// Opens a `.vhd` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses a VHD image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let (footer, footer_len) = find_footer(inner.as_ref())?;
        let layout = match footer.disk_type {
            2 => {
                // Fixed: the virtual disk is the bytes before the footer.
                let data_end = inner.len() - footer_len;
                if footer.current_size > data_end {
                    return Err(corrupt(format!(
                        "fixed VHD claims {} bytes but only {data_end} precede the footer",
                        footer.current_size
                    )));
                }
                Layout::Fixed
            }
            3 => Self::parse_dynamic(inner.as_ref(), &footer)?,
            4 => {
                return Err(unsupported(
                    "differencing VHD: open its parent image instead (child images need \
                     their parent to be read)",
                ))
            }
            t => return Err(corrupt(format!("unknown VHD disk type {t}"))),
        };
        Ok(Self {
            inner,
            size: footer.current_size,
            layout,
        })
    }

    fn parse_dynamic(dev: &dyn BlockDevice, footer: &Footer) -> Result<Layout> {
        let hdr = read_vec(dev, footer.data_offset, 1024, 1024, "VHD dynamic header")?;
        if !hdr.starts_with(DYNAMIC_COOKIE) {
            return Err(corrupt("VHD dynamic header cookie `cxsparse` not found"));
        }
        if be_u32(&hdr, 36)? != vhd_checksum(&hdr, 36) {
            return Err(corrupt("VHD dynamic header checksum mismatch"));
        }
        let table_offset = be_u64(&hdr, 16)?;
        let max_entries = u64::from(be_u32(&hdr, 28)?);
        let block_size = u64::from(be_u32(&hdr, 32)?);
        if block_size < SECTOR || block_size % SECTOR != 0 || block_size > (1 << 30) {
            return Err(corrupt(format!("invalid VHD block size {block_size}")));
        }
        let raw = read_vec(
            dev,
            table_offset,
            mul(max_entries, 4)?,
            MAX_TABLE_BYTES,
            "VHD BAT",
        )?;
        let bat = super::util::be_u32_table(&raw);
        let sectors = block_size / SECTOR;
        let bitmap_bytes = sectors.div_ceil(8).div_ceil(SECTOR) * SECTOR;
        Ok(Layout::Dynamic {
            block_size,
            bitmap_bytes,
            bat,
            bitmaps: Lru::new(64),
        })
    }

    /// Fixed or dynamic.
    pub fn disk_type(&self) -> VhdDiskType {
        match self.layout {
            Layout::Fixed => VhdDiskType::Fixed,
            Layout::Dynamic { .. } => VhdDiskType::Dynamic,
        }
    }

    /// Block size of a dynamic disk (`None` for fixed disks).
    pub fn block_size_bytes(&self) -> Option<u64> {
        match self.layout {
            Layout::Fixed => None,
            Layout::Dynamic { block_size, .. } => Some(block_size),
        }
    }
}

impl BlockDevice for VhdBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Layout::Dynamic {
            block_size,
            bitmap_bytes,
            bat,
            bitmaps,
        } = &self.layout
        else {
            let n = usize::try_from((buf.len() as u64).min(self.size.saturating_sub(offset)))
                .unwrap_or(buf.len());
            let Some(dst) = buf.get_mut(..n) else {
                return Ok(0);
            };
            if n == 0 {
                return Ok(0);
            }
            self.inner.read_exact_at(offset, dst)?;
            return Ok(n);
        };
        read_mapped(self.size, *block_size, offset, buf, |block, within, dst| {
            let entry = bat.get(block as usize).copied().unwrap_or(UNALLOCATED);
            if entry == UNALLOCATED {
                dst.fill(0);
                return Ok(());
            }
            let base = mul(u64::from(entry), SECTOR)?;
            let bitmap = bitmaps.get_or_load(block, || {
                read_vec(
                    self.inner.as_ref(),
                    base,
                    *bitmap_bytes,
                    *bitmap_bytes,
                    "VHD sector bitmap",
                )
            })?;
            let data = add(base, *bitmap_bytes)?;
            // Serve runs of sectors with the same bitmap state.
            let mut done = 0usize;
            while done < dst.len() {
                let pos = within + done as u64;
                let sector = pos / SECTOR;
                let present = |s: u64| {
                    bitmap
                        .get((s / 8) as usize)
                        .is_some_and(|b| b & (0x80 >> (s % 8)) != 0)
                };
                let state = present(sector);
                let mut end = (sector + 1) * SECTOR;
                while end < within + dst.len() as u64 && present(end / SECTOR) == state {
                    end += SECTOR;
                }
                let take = ((end - pos) as usize).min(dst.len() - done);
                let part = dst
                    .get_mut(done..done + take)
                    .ok_or_else(|| corrupt("VHD read split"))?;
                if state {
                    self.inner.read_exact_at(add(data, pos)?, part)?;
                } else {
                    part.fill(0);
                }
                done += take;
            }
            Ok(())
        })
    }

    fn len(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern};

    #[test]
    fn fixed_round_trip() {
        let data = pattern(64 * 1024 + 1536);
        let img = testgen::vhd_fixed(&data);
        let dev = VhdBlockDevice::new(mem(img.clone())).unwrap();
        assert_eq!(dev.disk_type(), VhdDiskType::Fixed);
        assert_reads_match(&dev, &data);

        // Legacy 511-byte footer.
        let mut legacy = img[..img.len() - 1].to_vec();
        let f = legacy.len() - 511;
        legacy[f + 64..f + 68].fill(0);
        let mut footer = img[img.len() - 512..].to_vec();
        footer[511] = 0;
        let ck = vhd_checksum(&footer, 64);
        legacy[f + 64..f + 68].copy_from_slice(&ck.to_be_bytes());
        let dev = VhdBlockDevice::new(mem(legacy)).unwrap();
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn dynamic_round_trip_with_holes_and_bitmap() {
        let block = 4096usize;
        let mut data = pattern(block * 6 + 1024);
        data[block..2 * block].fill(0); // hole: block 1 left unallocated
        let img = testgen::vhd_dynamic(&data, block as u32, &[512 * 3]);
        let dev = VhdBlockDevice::new(mem(img)).unwrap();
        assert_eq!(dev.disk_type(), VhdDiskType::Dynamic);
        assert_eq!(dev.block_size_bytes(), Some(block as u64));
        // Sector 3 of block 0 has its bitmap bit cleared: it must read as zeros.
        let mut expect = data.clone();
        expect[512 * 3..512 * 4].fill(0);
        assert_reads_match(&dev, &expect);
    }

    #[test]
    fn damaged_images_fail_cleanly() {
        let data = pattern(8192);
        let img = testgen::vhd_dynamic(&data, 4096, &[]);
        // Corrupt trailing footer: the copy at offset 0 still opens the disk.
        let mut tail_bad = img.clone();
        let n = tail_bad.len();
        tail_bad[n - 500] ^= 0xFF;
        let dev = VhdBlockDevice::new(mem(tail_bad)).unwrap();
        assert_reads_match(&dev, &data);
        // Corrupt dynamic header checksum.
        let mut hdr_bad = img.clone();
        hdr_bad[512 + 40] ^= 1;
        assert!(VhdBlockDevice::new(mem(hdr_bad)).is_err());
        // Truncations at every interesting length never panic.
        for cut in [0usize, 1, 100, 511, 512, 1000, 1536, 2048, img.len() - 1] {
            if let Ok(dev) = VhdBlockDevice::new(mem(img[..cut].to_vec())) {
                let mut b = vec![0u8; 9000];
                let _ = dev.read_at(0, &mut b);
            }
        }
        // Differencing disks are reported as unsupported.
        let mut diff = testgen::vhd_fixed(&data);
        let f = diff.len() - 512;
        diff[f + 60..f + 64].copy_from_slice(&4u32.to_be_bytes());
        diff[f + 64..f + 68].fill(0);
        let ck = vhd_checksum(&diff[f..], 64);
        diff[f + 64..f + 68].copy_from_slice(&ck.to_be_bytes());
        let err = VhdBlockDevice::new(mem(diff)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }
}
