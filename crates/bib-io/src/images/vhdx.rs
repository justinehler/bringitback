//! Microsoft VHDX images (`.vhdx`): fixed and dynamic disks.
//!
//! Layout (all little-endian):
//!
//! * `0`: file type identifier, signature `vhdxfile`;
//! * `64 KiB` / `128 KiB`: two 4 KiB headers (`head`, CRC-32C), the valid one with the
//!   larger sequence number is active;
//! * `192 KiB` / `256 KiB`: two 64 KiB region tables (`regi`, CRC-32C) locating the
//!   **BAT** and **metadata** regions;
//! * metadata region: a `metadata` table whose items give the block size and flags
//!   (`FileParameters`), `VirtualDiskSize` and `LogicalSectorSize`;
//! * BAT: 64-bit entries, one per payload block with a sector-bitmap entry interleaved
//!   after every *chunk ratio* payload entries. The low 3 bits are the block state and
//!   bits 20..63 the file offset in MiB.
//!
//! Payload blocks that are not fully present (not present, undefined, zero, unmapped)
//! read as zeros. Differencing disks (`HasParent`) are rejected as unsupported. A
//! pending metadata log is not replayed (this reader never writes); see
//! [`VhdxBlockDevice::has_pending_log`].

use std::path::Path;
use std::sync::Arc;

use super::util::{
    corrupt, le_u16, le_u32, le_u64, read_mapped, read_vec, sub, unsupported, MAX_TABLE_BYTES,
};
use crate::checksum::crc32c;
use crate::{BlockDevice, FileBlockDevice, Result};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const HEADER_OFFSETS: [u64; 2] = [64 * KIB, 128 * KIB];
const REGION_OFFSETS: [u64; 2] = [192 * KIB, 256 * KIB];
const HEADER_SIZE: u64 = 4 * KIB;
const REGION_TABLE_SIZE: u64 = 64 * KIB;

/// Builds the on-disk (mixed-endian) byte layout of a GUID.
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

pub(crate) const BAT_GUID: [u8; 16] = guid(
    0x2DC2_7766,
    0xF623,
    0x4200,
    [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
);
pub(crate) const METADATA_GUID: [u8; 16] = guid(
    0x8B7C_A206,
    0x4790,
    0x4B9A,
    [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E],
);
pub(crate) const FILE_PARAMETERS: [u8; 16] = guid(
    0xCAA1_6737,
    0xFA36,
    0x4D43,
    [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B],
);
pub(crate) const VIRTUAL_DISK_SIZE: [u8; 16] = guid(
    0x2FA5_4224,
    0xCD1B,
    0x4876,
    [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8],
);
pub(crate) const VIRTUAL_DISK_ID: [u8; 16] = guid(
    0xBECA_12AB,
    0xB2E6,
    0x4523,
    [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46],
);
pub(crate) const LOGICAL_SECTOR_SIZE: [u8; 16] = guid(
    0x8141_BF1D,
    0xA96F,
    0x4709,
    [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F],
);
pub(crate) const PHYSICAL_SECTOR_SIZE: [u8; 16] = guid(
    0xCDA3_48C7,
    0x445D,
    0x4471,
    [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56],
);
pub(crate) const PARENT_LOCATOR: [u8; 16] = guid(
    0xA8D3_5F2D,
    0xB30B,
    0x454D,
    [0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C],
);

const PAYLOAD_FULLY_PRESENT: u64 = 6;
const PAYLOAD_PARTIALLY_PRESENT: u64 = 7;

/// `crc32c` of `buf` with its 4-byte checksum field at `at` treated as zero.
pub(crate) fn vhdx_checksum(buf: &[u8], at: usize) -> u32 {
    let mut copy = buf.to_vec();
    if let Some(f) = copy.get_mut(at..at + 4) {
        f.fill(0);
    }
    crc32c(&copy)
}

struct ActiveHeader {
    sequence: u64,
    log_guid: [u8; 16],
}

fn read_header(dev: &dyn BlockDevice, offset: u64) -> Result<ActiveHeader> {
    let b = read_vec(dev, offset, HEADER_SIZE, HEADER_SIZE, "VHDX header")?;
    if !b.starts_with(b"head") {
        return Err(corrupt("VHDX header signature `head` not found"));
    }
    if le_u32(&b, 4)? != vhdx_checksum(&b, 4) {
        return Err(corrupt("VHDX header checksum mismatch"));
    }
    let version = le_u16(&b, 66)?;
    if version != 1 {
        return Err(unsupported(format!("VHDX header version {version}")));
    }
    let mut log_guid = [0u8; 16];
    log_guid.copy_from_slice(sub(&b, 48, 16)?);
    Ok(ActiveHeader {
        sequence: le_u64(&b, 8)?,
        log_guid,
    })
}

/// `(file offset, length)` of the BAT and metadata regions.
fn read_region_table(dev: &dyn BlockDevice, offset: u64) -> Result<((u64, u64), (u64, u64))> {
    let b = read_vec(
        dev,
        offset,
        REGION_TABLE_SIZE,
        REGION_TABLE_SIZE,
        "VHDX region table",
    )?;
    if !b.starts_with(b"regi") {
        return Err(corrupt("VHDX region table signature `regi` not found"));
    }
    if le_u32(&b, 4)? != vhdx_checksum(&b, 4) {
        return Err(corrupt("VHDX region table checksum mismatch"));
    }
    let count = le_u32(&b, 8)? as usize;
    if count > 2047 {
        return Err(corrupt("VHDX region table entry count out of range"));
    }
    let (mut bat, mut meta) = (None, None);
    for i in 0..count {
        let e = sub(&b, 16 + i * 32, 32)?;
        let id = sub(e, 0, 16)?;
        let region = (le_u64(e, 16)?, u64::from(le_u32(e, 24)?));
        if id == BAT_GUID {
            bat = Some(region);
        } else if id == METADATA_GUID {
            meta = Some(region);
        } else if le_u32(e, 28)? & 1 != 0 {
            return Err(unsupported("VHDX requires an unknown region"));
        }
    }
    match (bat, meta) {
        (Some(b), Some(m)) => Ok((b, m)),
        _ => Err(corrupt(
            "VHDX region table lacks the BAT or metadata region",
        )),
    }
}

struct Metadata {
    block_size: u64,
    has_parent: bool,
    virtual_size: u64,
    logical_sector: u32,
}

fn parse_metadata(region: &[u8]) -> Result<Metadata> {
    if !region.starts_with(b"metadata") {
        return Err(corrupt("VHDX metadata table signature not found"));
    }
    let count = usize::from(le_u16(region, 10)?);
    if count > 2047 {
        return Err(corrupt("VHDX metadata entry count out of range"));
    }
    let (mut params, mut size, mut lss) = (None, None, None);
    for i in 0..count {
        let e = sub(region, 32 + i * 32, 32)?;
        let id = sub(e, 0, 16)?;
        let off = le_u32(e, 16)? as usize;
        let len = le_u32(e, 20)? as usize;
        let flags = le_u32(e, 24)?;
        let item = || sub(region, off, len);
        if id == FILE_PARAMETERS {
            let it = item()?;
            params = Some((u64::from(le_u32(it, 0)?), le_u32(it, 4)? & 2 != 0));
        } else if id == VIRTUAL_DISK_SIZE {
            size = Some(le_u64(item()?, 0)?);
        } else if id == LOGICAL_SECTOR_SIZE {
            lss = Some(le_u32(item()?, 0)?);
        } else if id == VIRTUAL_DISK_ID || id == PHYSICAL_SECTOR_SIZE || id == PARENT_LOCATOR {
            // Known, not needed to read the payload.
        } else if flags & 4 != 0 {
            return Err(unsupported("VHDX requires an unknown metadata item"));
        }
    }
    let (block_size, has_parent) =
        params.ok_or_else(|| corrupt("VHDX FileParameters metadata missing"))?;
    let virtual_size = size.ok_or_else(|| corrupt("VHDX VirtualDiskSize metadata missing"))?;
    let logical_sector = lss.ok_or_else(|| corrupt("VHDX LogicalSectorSize metadata missing"))?;
    if !block_size.is_power_of_two() || !(MIB..=256 * MIB).contains(&block_size) {
        return Err(corrupt(format!("invalid VHDX block size {block_size}")));
    }
    if logical_sector != 512 && logical_sector != 4096 {
        return Err(corrupt(format!(
            "invalid VHDX logical sector size {logical_sector}"
        )));
    }
    Ok(Metadata {
        block_size,
        has_parent,
        virtual_size,
        logical_sector,
    })
}

/// A read-only view of the virtual disk inside a VHDX image.
pub struct VhdxBlockDevice {
    inner: Arc<dyn BlockDevice>,
    size: u64,
    block_size: u64,
    logical_sector: u32,
    chunk_ratio: u64,
    bat: Vec<u64>,
    pending_log: bool,
}

impl std::fmt::Debug for VhdxBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdxBlockDevice")
            .field("size", &self.size)
            .field("block_size", &self.block_size)
            .field("logical_sector", &self.logical_sector)
            .finish()
    }
}

impl VhdxBlockDevice {
    /// Opens a `.vhdx` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses a VHDX image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let dev = inner.as_ref();
        let ident: [u8; 8] = super::util::read_head(dev, 0)?;
        if &ident != b"vhdxfile" {
            return Err(corrupt("VHDX file identifier `vhdxfile` not found"));
        }
        let mut header: Option<ActiveHeader> = None;
        let mut header_err = None;
        for off in HEADER_OFFSETS {
            match read_header(dev, off) {
                Ok(h) if header.as_ref().is_none_or(|c| h.sequence > c.sequence) => {
                    header = Some(h);
                }
                Ok(_) => {}
                Err(e) => header_err = Some(e),
            }
        }
        let header =
            header.ok_or_else(|| header_err.unwrap_or_else(|| corrupt("no valid VHDX header")))?;
        let mut regions = Err(corrupt("no valid VHDX region table"));
        for off in REGION_OFFSETS {
            regions = read_region_table(dev, off);
            if regions.is_ok() {
                break;
            }
        }
        let ((bat_off, bat_len), (meta_off, meta_len)) = regions?;
        let meta_bytes = read_vec(dev, meta_off, meta_len, 64 * MIB, "VHDX metadata region")?;
        let meta = parse_metadata(&meta_bytes)?;
        if meta.has_parent {
            return Err(unsupported(
                "differencing VHDX: open its parent image instead (child images need their \
                 parent to be read)",
            ));
        }
        let chunk_ratio = ((1u64 << 23) * u64::from(meta.logical_sector)) / meta.block_size;
        let raw = read_vec(dev, bat_off, bat_len, MAX_TABLE_BYTES, "VHDX BAT")?;
        let bat = super::util::le_u64_table(&raw);
        Ok(Self {
            inner,
            size: meta.virtual_size,
            block_size: meta.block_size,
            logical_sector: meta.logical_sector,
            chunk_ratio: chunk_ratio.max(1),
            bat,
            pending_log: header.log_guid != [0u8; 16],
        })
    }

    /// Payload block size in bytes.
    pub fn block_size_bytes(&self) -> u64 {
        self.block_size
    }

    /// `true` if the active header names a metadata log that was never replayed (the
    /// image was not closed cleanly). The most recent writes may be missing.
    pub fn has_pending_log(&self) -> bool {
        self.pending_log
    }
}

impl BlockDevice for VhdxBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.size,
            self.block_size,
            offset,
            buf,
            |block, within, dst| {
                let index = block + block / self.chunk_ratio;
                let entry = usize::try_from(index)
                    .ok()
                    .and_then(|i| self.bat.get(i))
                    .copied()
                    .unwrap_or(0);
                match entry & 7 {
                    PAYLOAD_FULLY_PRESENT => {
                        let file_off = entry & !(MIB - 1);
                        self.inner
                            .read_exact_at(super::util::add(file_off, within)?, dst)
                    }
                    PAYLOAD_PARTIALLY_PRESENT => Err(corrupt(
                        "VHDX block is partially present in a non-differencing disk",
                    )),
                    0..=3 => {
                        dst.fill(0);
                        Ok(())
                    }
                    s => Err(corrupt(format!("invalid VHDX payload block state {s}"))),
                }
            },
        )
    }

    fn len(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.logical_sector
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern};

    #[test]
    fn guid_layout() {
        // 2DC27766-F623-4200-9D64-115E9BFD4A08 as stored on disk.
        assert_eq!(
            BAT_GUID,
            [
                0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD,
                0x4A, 0x08
            ]
        );
    }

    #[test]
    fn dynamic_round_trip() {
        let mib = MIB as usize;
        let mut data = pattern(3 * mib + 4096 + 512);
        data[mib..2 * mib].fill(0); // block 1 not present
        let img = testgen::vhdx(&data, MIB as u32, 512);
        let dev = VhdxBlockDevice::new(mem(img)).unwrap();
        assert_eq!(dev.len(), data.len() as u64);
        assert_eq!(dev.block_size_bytes(), MIB);
        assert!(!dev.has_pending_log());
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn falls_back_to_second_header_and_region_table() {
        let data = pattern(MIB as usize + 777);
        let mut img = testgen::vhdx(&data, MIB as u32, 4096);
        img[64 * 1024 + 100] ^= 0xFF; // header 1 checksum
        img[192 * 1024 + 20] ^= 0xFF; // region table 1 checksum
        let dev = VhdxBlockDevice::new(mem(img.clone())).unwrap();
        assert_eq!(dev.block_size(), 4096);
        assert_reads_match(&dev, &data);
        img[128 * 1024 + 100] ^= 0xFF; // both headers bad
        assert!(VhdxBlockDevice::new(mem(img)).is_err());
    }

    #[test]
    fn hostile_images_never_panic() {
        let data = pattern(MIB as usize);
        let img = testgen::vhdx(&data, MIB as u32, 512);
        for cut in [0usize, 8, 65536, 70000, 200_000, 300_000, img.len() - 1] {
            if let Ok(dev) = VhdxBlockDevice::new(mem(img[..cut.min(img.len())].to_vec())) {
                let _ = dev.read_at(0, &mut vec![0u8; 4096]);
            }
        }
        assert!(VhdxBlockDevice::new(mem(vec![0u8; 400_000])).is_err());
    }
}
