//! VirtualBox Virtual Disk Images (`.vdi`): fixed ("static") and dynamic disks.
//!
//! A VDI starts with a 64-byte text banner (`<<< Oracle VM VirtualBox Disk Image >>>`),
//! the little-endian signature `0xBEDA107F` at `0x40` and the format version at `0x44`.
//! Version 1.1 headers then give the offset of the block map (`offset_blocks`), of the
//! data area (`offset_data`), the disk size, the block size (normally 1 MiB) and
//! `block_extra` (a per-block prefix, normally 0). The block map holds one `u32` per
//! virtual block: the index of its slot in the data area, `0xFFFFFFFF` (never written)
//! or `0xFFFFFFFE` (discarded / known zero); both of the latter read as zeros. Version
//! 0.0 headers have no offsets; the block map and data area follow the header directly.
//!
//! Undo and differencing images (which need their parent) are rejected as unsupported.

use std::path::Path;
use std::sync::Arc;

use super::util::{
    add, corrupt, le_u32, le_u32_table, le_u64, mul, read_mapped, read_vec, unsupported,
    MAX_TABLE_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result};

/// The VDI signature at offset `0x40`.
pub const SIGNATURE: u32 = 0xBEDA_107F;
const SIGNATURE_OFFSET: usize = 0x40;
const BLOCK_FREE: u32 = 0xFFFF_FFFF;
const BLOCK_ZERO: u32 = 0xFFFF_FFFE;
const MAX_BLOCK: u64 = 1 << 30;

/// The kind of VDI image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VdiImageType {
    /// Blocks allocated on first write (`normal`).
    Dynamic,
    /// Every block preallocated (`fixed` / `static`).
    Fixed,
}

/// The parsed VDI header fields the reader uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdiInfo {
    /// Format version (`major << 16 | minor`; `0x00010001` for 1.1).
    pub version: u32,
    /// Dynamic or fixed.
    pub image_type: VdiImageType,
    /// Virtual disk length in bytes.
    pub disk_size: u64,
    /// Bytes per block.
    pub block_size: u64,
    /// Bytes stored before each block's data.
    pub block_extra: u64,
    /// Blocks in the virtual disk.
    pub blocks: u64,
    /// Blocks the header says are allocated.
    pub blocks_allocated: u64,
    /// The user-visible image description.
    pub comment: String,
}

/// A read-only view of the virtual disk inside a VDI image.
pub struct VdiBlockDevice {
    inner: Arc<dyn BlockDevice>,
    info: VdiInfo,
    offset_data: u64,
    map: Vec<u32>,
}

impl std::fmt::Debug for VdiBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VdiBlockDevice")
            .field("info", &self.info)
            .finish()
    }
}

/// `true` if `head` carries the VDI signature.
pub(crate) fn has_signature(head: &[u8]) -> bool {
    le_u32(head, SIGNATURE_OFFSET).is_ok_and(|s| s == SIGNATURE)
}

impl VdiBlockDevice {
    /// Opens a `.vdi` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses a VDI image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let hdr = read_vec(inner.as_ref(), 0, 512, 512, "VDI header")?;
        if !has_signature(&hdr) {
            return Err(corrupt("VDI signature 0xBEDA107F not found"));
        }
        let version = le_u32(&hdr, 0x44)?;
        let major = version >> 16;
        // Field offsets differ between the 0.0 and 1.x headers.
        let (ty, comment_at, disk_at, block_at, extra, blocks_at, offsets) = match major {
            1 => {
                let off_blocks = u64::from(le_u32(&hdr, 0x154)?);
                let off_data = u64::from(le_u32(&hdr, 0x158)?);
                let sector = le_u32(&hdr, 0x168)?;
                if sector != 0 && sector != 512 {
                    return Err(unsupported(format!("VDI sector size {sector}")));
                }
                (
                    le_u32(&hdr, 0x4C)?,
                    0x54,
                    0x170,
                    0x178,
                    u64::from(le_u32(&hdr, 0x17C)?),
                    0x180,
                    Some((off_blocks, off_data)),
                )
            }
            0 => (le_u32(&hdr, 0x48)?, 0x50, 0x160, 0x168, 0, 0x16C, None),
            _ => {
                return Err(unsupported(format!(
                    "VDI format version {major}.{} is not supported",
                    version & 0xFFFF
                )))
            }
        };
        let image_type = match ty {
            1 => VdiImageType::Dynamic,
            2 => VdiImageType::Fixed,
            3 => return Err(unsupported("VDI undo images are not supported")),
            4 => {
                return Err(unsupported(
                    "differencing VDI: open its parent image instead (child images need \
                     their parent to be read)",
                ))
            }
            t => return Err(corrupt(format!("unknown VDI image type {t}"))),
        };
        let disk_size = le_u64(&hdr, disk_at)?;
        let block_size = u64::from(le_u32(&hdr, block_at)?);
        let blocks = u64::from(le_u32(&hdr, blocks_at)?);
        let blocks_allocated = u64::from(le_u32(&hdr, blocks_at + 4)?);
        if block_size < 512 || block_size % 512 != 0 || block_size > MAX_BLOCK {
            return Err(corrupt(format!("invalid VDI block size {block_size}")));
        }
        if extra > MAX_BLOCK {
            return Err(corrupt(format!("invalid VDI block extra size {extra}")));
        }
        if disk_size > mul(blocks, block_size)? {
            return Err(corrupt(format!(
                "VDI disk size {disk_size} exceeds its {blocks} blocks of {block_size} bytes"
            )));
        }
        let (off_blocks, off_data) = match offsets {
            Some(o) => o,
            None => {
                // VDIPREHEADER (72 bytes) + VDIHEADER0 (348 bytes).
                let off_blocks = 72 + 348;
                (off_blocks, add(off_blocks, mul(blocks, 4)?)?)
            }
        };
        let raw = read_vec(
            inner.as_ref(),
            off_blocks,
            mul(blocks, 4)?,
            MAX_TABLE_BYTES,
            "VDI block map",
        )?;
        let comment = hdr
            .get(comment_at..comment_at + 256)
            .map(|c| {
                let end = c.iter().position(|&b| b == 0).unwrap_or(c.len());
                String::from_utf8_lossy(c.get(..end).unwrap_or_default()).into_owned()
            })
            .unwrap_or_default();
        Ok(Self {
            inner,
            info: VdiInfo {
                version,
                image_type,
                disk_size,
                block_size,
                block_extra: extra,
                blocks,
                blocks_allocated,
                comment,
            },
            offset_data: off_data,
            map: le_u32_table(&raw),
        })
    }

    /// The parsed header.
    pub fn info(&self) -> &VdiInfo {
        &self.info
    }

    /// Dynamic or fixed.
    pub fn image_type(&self) -> VdiImageType {
        self.info.image_type
    }
}

impl BlockDevice for VdiBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let VdiInfo {
            disk_size,
            block_size,
            block_extra,
            ..
        } = self.info;
        read_mapped(disk_size, block_size, offset, buf, |block, within, dst| {
            let entry = self.map.get(block as usize).copied().unwrap_or(BLOCK_FREE);
            if entry == BLOCK_FREE || entry == BLOCK_ZERO {
                dst.fill(0);
                return Ok(());
            }
            let slot = mul(u64::from(entry), add(block_size, block_extra)?)?;
            let pos = add(add(self.offset_data, slot)?, add(block_extra, within)?)?;
            self.inner.read_exact_at(pos, dst)
        })
    }

    fn len(&self) -> u64 {
        self.info.disk_size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, VdiKind};

    fn holey(len: usize, block: usize) -> Vec<u8> {
        let mut data = pattern(len);
        data[block..3 * block].fill(0);
        data[6 * block..7 * block].fill(0);
        data
    }

    #[test]
    fn dynamic_and_fixed_round_trip() {
        let block = 1usize << 16;
        // A partial last block.
        let data = holey(block * 9 + 4096, block);
        for (kind, ty) in [
            (VdiKind::Dynamic, VdiImageType::Dynamic),
            (VdiKind::Fixed, VdiImageType::Fixed),
            (VdiKind::DynamicExtra(512), VdiImageType::Dynamic),
            (VdiKind::Version0, VdiImageType::Dynamic),
        ] {
            let img = testgen::vdi(&data, block as u32, kind);
            let dev = VdiBlockDevice::new(mem(img)).unwrap();
            assert_eq!(dev.image_type(), ty, "{kind:?}");
            assert_eq!(dev.info().block_size, block as u64);
            assert_eq!(dev.info().blocks, 10);
            assert_eq!(dev.info().comment, "bib-io test disk");
            assert_reads_match(&dev, &data);
        }
    }

    #[test]
    fn damaged_and_unsupported_images() {
        let block = 1usize << 16;
        let data = pattern(block * 4);
        let img = testgen::vdi(&data, block as u32, VdiKind::Dynamic);
        let set = |img: &[u8], at: usize, v: u32| {
            let mut v2 = img.to_vec();
            v2[at..at + 4].copy_from_slice(&v.to_le_bytes());
            v2
        };
        for (at, v, kind) in [
            (0x4C, 4, std::io::ErrorKind::Unsupported), // differencing
            (0x4C, 3, std::io::ErrorKind::Unsupported), // undo
            (0x4C, 9, std::io::ErrorKind::InvalidData), // unknown type
            (0x44, 0x0002_0000, std::io::ErrorKind::Unsupported), // future version
            (0x178, 100, std::io::ErrorKind::InvalidData), // block size
            (0x178, 0, std::io::ErrorKind::InvalidData),
            (0x180, 1, std::io::ErrorKind::InvalidData), // fewer blocks than the disk
            (0x180, 0x4000_0001, std::io::ErrorKind::InvalidData), // map beyond the file
            (0x154, 0xFFFF_FF00, std::io::ErrorKind::InvalidData), // map offset
            (0x40, 0, std::io::ErrorKind::InvalidData),  // signature
        ] {
            let err = VdiBlockDevice::new(mem(set(&img, at, v))).unwrap_err();
            assert_eq!(err.kind(), kind, "field {at:#x} = {v:#x}: {err}");
        }
        // A map entry pointing past the end of the file is a read error, not a panic.
        let off_blocks = u32::from_le_bytes(img[0x154..0x158].try_into().unwrap()) as usize;
        let dev = VdiBlockDevice::new(mem(set(&img, off_blocks, 0x00FF_FFFF))).unwrap();
        let mut b = vec![0u8; 4096];
        assert!(dev.read_exact_at(0, &mut b).is_err());
        // Explicit "zero" entries read as zeros.
        let dev = VdiBlockDevice::new(mem(set(&img, off_blocks + 4, BLOCK_ZERO))).unwrap();
        let mut b = vec![1u8; block];
        dev.read_exact_at(block as u64, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == 0));
        // Truncations never panic.
        for cut in [
            0usize,
            64,
            0x44,
            511,
            512,
            600,
            img.len() / 2,
            img.len() - 1,
        ] {
            if let Ok(dev) = VdiBlockDevice::new(mem(img[..cut].to_vec())) {
                let mut b = vec![0u8; data.len()];
                let _ = dev.read_at(0, &mut b);
            }
        }
    }
}
