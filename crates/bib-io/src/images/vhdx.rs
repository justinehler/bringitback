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
//! Payload blocks that are not present read as zeros in standalone disks, or fall back to
//! the parent image in differencing disks (`HasParent`). Partially present blocks consult
//! the interleaved sector bitmap to blend child and parent sectors. A pending metadata
//! log is not replayed (this reader never writes); see
//! [`VhdxBlockDevice::has_pending_log`].

use std::path::Path;
use std::sync::Arc;

use super::util::{
    add, corrupt, le_u16, le_u32, le_u64, mul, read_mapped, read_parent_padded, read_vec, sub,
    unsupported, ChainGuard, Lru, MAX_TABLE_BYTES,
};
use crate::bytes::utf16le;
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
/// Standard VHDX parent locator type GUID (`{B04AEFB7-D19E-4A81-B789-25B8E9445913}`).
pub(crate) const PARENT_LOCATOR_TYPE_VHDX: [u8; 16] = guid(
    0xB04A_EFB7,
    0xD19E,
    0x4A81,
    [0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13],
);

const PAYLOAD_NOT_PRESENT: u64 = 0;
const PAYLOAD_FULLY_PRESENT: u64 = 6;
const PAYLOAD_PARTIALLY_PRESENT: u64 = 7;
const SB_BLOCK_PRESENT: u64 = 6;

/// Parsed VHDX `Parent Locator` metadata item (`{A8D35F2D-B30B-454D-ABF7-D3D84834AB0C}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdxParentLocator {
    /// On-disk locator type GUID (typically `{B04AEFB7-D19E-4A81-B789-25B8E9445913}`).
    pub locator_type: [u8; 16],
    /// Relative path to the parent image (`relative_path` key).
    pub relative_path: Option<String>,
    /// Windows volume path to the parent image (`volume_path` key).
    pub volume_path: Option<String>,
    /// Absolute Win32 path to the parent image (`absolute_win32_path` key).
    pub absolute_win32_path: Option<String>,
    /// Parent's `DataWriteGuid` (`parent_linkage` key).
    pub parent_linkage: Option<String>,
    /// Optional secondary linkage GUID (`parent_linkage2` key).
    pub parent_linkage2: Option<String>,
}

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
    parent_locator: Option<VhdxParentLocator>,
}

fn parse_parent_locator(item: &[u8]) -> Result<VhdxParentLocator> {
    if item.len() < 20 {
        return Err(corrupt("VHDX Parent Locator metadata item too short"));
    }
    let mut locator_type = [0u8; 16];
    locator_type.copy_from_slice(sub(item, 0, 16)?);
    if locator_type != PARENT_LOCATOR_TYPE_VHDX {
        return Err(unsupported("VHDX uses an unsupported Parent Locator type"));
    }
    let kv_count = usize::from(le_u16(item, 18)?);
    if kv_count > 1024 {
        return Err(corrupt("VHDX Parent Locator entry count out of range"));
    }
    let mut loc = VhdxParentLocator {
        locator_type,
        relative_path: None,
        volume_path: None,
        absolute_win32_path: None,
        parent_linkage: None,
        parent_linkage2: None,
    };
    for i in 0..kv_count {
        let e = sub(item, 20 + i * 12, 12)?;
        let key_off = le_u32(e, 0)? as usize;
        let val_off = le_u32(e, 4)? as usize;
        let key_len = usize::from(le_u16(e, 8)?);
        let val_len = usize::from(le_u16(e, 10)?);
        let key = utf16le(sub(item, key_off, key_len)?).to_ascii_lowercase();
        let val = utf16le(sub(item, val_off, val_len)?);
        match key.as_str() {
            "relative_path" => loc.relative_path = Some(val),
            "volume_path" => loc.volume_path = Some(val),
            "absolute_win32_path" => loc.absolute_win32_path = Some(val),
            "parent_linkage" => loc.parent_linkage = Some(val),
            "parent_linkage2" => loc.parent_linkage2 = Some(val),
            _ => {}
        }
    }
    Ok(loc)
}

fn parse_metadata(region: &[u8]) -> Result<Metadata> {
    if !region.starts_with(b"metadata") {
        return Err(corrupt("VHDX metadata table signature not found"));
    }
    let count = usize::from(le_u16(region, 10)?);
    if count > 2047 {
        return Err(corrupt("VHDX metadata entry count out of range"));
    }
    let (mut params, mut size, mut lss, mut parent_locator) = (None, None, None, None);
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
        } else if id == PARENT_LOCATOR {
            parent_locator = Some(parse_parent_locator(item()?)?);
        } else if id == VIRTUAL_DISK_ID || id == PHYSICAL_SECTOR_SIZE {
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
        parent_locator,
    })
}

/// A read-only view of the virtual disk inside a VHDX image (fixed, dynamic or
/// differencing chain).
pub struct VhdxBlockDevice {
    inner: Arc<dyn BlockDevice>,
    parent: Option<Arc<dyn BlockDevice>>,
    parent_locator: Option<VhdxParentLocator>,
    size: u64,
    block_size: u64,
    logical_sector: u32,
    chunk_ratio: u64,
    bat: Vec<u64>,
    sb_cache: Lru<Vec<u8>>,
    pending_log: bool,
}

impl std::fmt::Debug for VhdxBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdxBlockDevice")
            .field("size", &self.size)
            .field("block_size", &self.block_size)
            .field("logical_sector", &self.logical_sector)
            .field("has_parent", &self.parent.is_some())
            .finish()
    }
}

struct ParsedVhdx {
    meta: Metadata,
    bat: Vec<u64>,
    pending_log: bool,
}

fn parse_vhdx(dev: &dyn BlockDevice) -> Result<ParsedVhdx> {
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
    let raw = read_vec(dev, bat_off, bat_len, MAX_TABLE_BYTES, "VHDX BAT")?;
    let bat = super::util::le_u64_table(&raw);
    Ok(ParsedVhdx {
        meta,
        bat,
        pending_log: header.log_guid != [0u8; 16],
    })
}

impl VhdxBlockDevice {
    /// Opens a `.vhdx` file read-only, resolving any differencing parent chain relative
    /// to the image's directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut guard = ChainGuard::new();
        Self::open_chain(path.as_ref(), &mut guard)
    }

    pub(crate) fn open_chain(path: &Path, guard: &mut ChainGuard) -> Result<Self> {
        let canon = guard.enter(path)?;
        let inner: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&canon)?);
        let parsed = parse_vhdx(inner.as_ref())?;
        let parent = if parsed.meta.has_parent {
            let loc = parsed.meta.parent_locator.as_ref().ok_or_else(|| {
                corrupt("differencing VHDX has HasParent set without a Parent Locator item")
            })?;
            let hint = loc
                .relative_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    unsupported(
                        "differencing VHDX has no relative_path in its Parent Locator; cannot \
                         resolve parent safely",
                    )
                })?;
            let parent_path = ChainGuard::resolve_parent(&canon, hint, "VHDX")?;
            let (parent_dev, _) = super::open_image_chain(&parent_path, guard)?;
            Some(parent_dev)
        } else {
            None
        };
        Self::finish(inner, parsed, parent)
    }

    /// Parses a standalone VHDX image held by `inner`. Differencing disks need their
    /// parent; use [`VhdxBlockDevice::open`] or [`VhdxBlockDevice::with_parent`].
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let parsed = parse_vhdx(inner.as_ref())?;
        if parsed.meta.has_parent {
            return Err(unsupported(
                "differencing VHDX: open by path or pass its parent device with `with_parent`",
            ));
        }
        Self::finish(inner, parsed, None)
    }

    /// Parses a differencing VHDX held by `inner`, falling back to `parent` for blocks or
    /// sectors not present in `inner`.
    pub fn with_parent(inner: Arc<dyn BlockDevice>, parent: Arc<dyn BlockDevice>) -> Result<Self> {
        let parsed = parse_vhdx(inner.as_ref())?;
        Self::finish(inner, parsed, Some(parent))
    }

    fn finish(
        inner: Arc<dyn BlockDevice>,
        parsed: ParsedVhdx,
        parent: Option<Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let meta = parsed.meta;
        let chunk_ratio = ((1u64 << 23) * u64::from(meta.logical_sector)) / meta.block_size;
        Ok(Self {
            inner,
            parent,
            parent_locator: meta.parent_locator,
            size: meta.virtual_size,
            block_size: meta.block_size,
            logical_sector: meta.logical_sector,
            chunk_ratio: chunk_ratio.max(1),
            bat: parsed.bat,
            sb_cache: Lru::new(32),
            pending_log: parsed.pending_log,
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

    /// Parsed `Parent Locator` metadata item, if this image carries one.
    pub fn parent_locator(&self) -> Option<&VhdxParentLocator> {
        self.parent_locator.as_ref()
    }

    /// `true` if this image delegates missing blocks/sectors to a parent device.
    pub fn has_parent(&self) -> bool {
        self.parent.is_some()
    }

    fn read_partially_present(
        &self,
        block: u64,
        within: u64,
        payload_file_off: u64,
        parent: &dyn BlockDevice,
        dst: &mut [u8],
    ) -> Result<()> {
        let chunk = block / self.chunk_ratio;
        let block_in_chunk = block % self.chunk_ratio;
        let sb_bat_idx = add(mul(chunk, self.chunk_ratio + 1)?, self.chunk_ratio)?;
        let sb_entry = usize::try_from(sb_bat_idx)
            .ok()
            .and_then(|i| self.bat.get(i))
            .copied()
            .unwrap_or(0);
        if (sb_entry & 7) != SB_BLOCK_PRESENT {
            return Err(corrupt(
                "VHDX partially present payload block has no sector bitmap",
            ));
        }
        let sb_file_off = sb_entry & !(MIB - 1);
        let lss = u64::from(self.logical_sector);
        let sectors_per_block = self.block_size / lss;
        let bitmap_bytes = sectors_per_block / 8;
        let bitmap_off = add(sb_file_off, mul(block_in_chunk, bitmap_bytes)?)?;
        let bitmap = self.sb_cache.get_or_load(block, || {
            read_vec(
                self.inner.as_ref(),
                bitmap_off,
                bitmap_bytes,
                MIB,
                "VHDX sector bitmap",
            )
        })?;

        let bit_present = |sector: u64| -> bool {
            let byte_idx = (sector / 8) as usize;
            let bit_mask = 1u8 << (sector % 8);
            bitmap.get(byte_idx).is_some_and(|&b| b & bit_mask != 0)
        };

        let block_virt_base = mul(block, self.block_size)?;
        let mut done = 0usize;
        while done < dst.len() {
            let cur_within = within + done as u64;
            let start_sector = cur_within / lss;
            let present = bit_present(start_sector);
            // Extend run across consecutive sectors with the same bitmap state.
            let mut end_within = ((start_sector + 1) * lss).min(within + dst.len() as u64);
            while end_within < within + dst.len() as u64 {
                let next_sector = end_within / lss;
                if bit_present(next_sector) != present {
                    break;
                }
                end_within = ((next_sector + 1) * lss).min(within + dst.len() as u64);
            }
            let take = (end_within - cur_within) as usize;
            let slice = dst
                .get_mut(done..done + take)
                .ok_or_else(|| corrupt("VHDX partial block split out of range"))?;
            if present {
                self.inner
                    .read_exact_at(add(payload_file_off, cur_within)?, slice)?;
            } else {
                read_parent_padded(parent, add(block_virt_base, cur_within)?, slice)?;
            }
            done += take;
        }
        Ok(())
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
                        self.inner.read_exact_at(add(file_off, within)?, dst)
                    }
                    PAYLOAD_PARTIALLY_PRESENT => {
                        let Some(parent) = self.parent.as_deref() else {
                            return Err(corrupt(
                                "VHDX block is partially present in a non-differencing disk",
                            ));
                        };
                        let file_off = entry & !(MIB - 1);
                        self.read_partially_present(block, within, file_off, parent, dst)
                    }
                    PAYLOAD_NOT_PRESENT => {
                        if let Some(parent) = self.parent.as_deref() {
                            read_parent_padded(
                                parent,
                                add(mul(block, self.block_size)?, within)?,
                                dst,
                            )
                        } else {
                            dst.fill(0);
                            Ok(())
                        }
                    }
                    1..=3 => {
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

    #[test]
    fn differencing_chain_round_trip_and_sector_bitmap() {
        use crate::images::open_image_auto;
        use testgen::{scratch_dir, VhdxDiffBlock};

        let mib = MIB as usize;
        let dir = scratch_dir("vhdx-diff");
        let base_data = pattern(4 * mib);

        // Generation 0: base VHDX (4 MiB, 1 MiB blocks, 512 B logical sectors).
        let base_img = testgen::vhdx(&base_data, MIB as u32, 512);
        std::fs::write(dir.join("base.vhdx"), &base_img).unwrap();

        // Generation 1: parent differencing VHDX
        // - block 0: NotPresent (falls back to base)
        // - block 1: Full override
        // - block 2: Partial override (sectors 0, 1, 7, 8, 2047 from gen1; rest from base)
        // - block 3: Explicit Zero (overrides base with zeros)
        let gen1_b1 = vec![0xB1u8; mib];
        let gen1_b2 = vec![0xB2u8; mib];
        let gen1_sectors = vec![0usize, 1, 7, 8, (mib / 512) - 1];
        let gen1_img = testgen::vhdx_diff(
            4 * mib,
            MIB as u32,
            512,
            &[
                ("relative_path", r".\base.vhdx"),
                (
                    "volume_path",
                    r"\\?\Volume{11111111-2222-3333-4444-555555555555}\base.vhdx",
                ),
                ("absolute_win32_path", r"C:\VMs\base.vhdx"),
                ("parent_linkage", "{02020202-0202-0202-0202-020202020202}"),
            ],
            &[
                VhdxDiffBlock::NotPresent,
                VhdxDiffBlock::Full(&gen1_b1),
                VhdxDiffBlock::Partial(&gen1_b2, gen1_sectors.clone()),
                VhdxDiffBlock::Zero,
            ],
        );
        std::fs::write(dir.join("mid.vhdx"), &gen1_img).unwrap();

        // Generation 2: leaf differencing VHDX over mid.vhdx
        // - block 0: Partial override (sector 3 only -> rest falls through mid to base!)
        // - block 1: NotPresent (falls back to mid's Full override)
        // - block 2: Partial override (sector 1 only -> overrides mid's sector 1, rest from mid/base)
        // - block 3: NotPresent (falls back to mid's explicit Zero!)
        let gen2_b0 = vec![0xC0u8; mib];
        let gen2_b2 = vec![0xC2u8; mib];
        let gen2_img = testgen::vhdx_diff(
            4 * mib,
            MIB as u32,
            512,
            &[("relative_path", "mid.vhdx")],
            &[
                VhdxDiffBlock::Partial(&gen2_b0, vec![3]),
                VhdxDiffBlock::NotPresent,
                VhdxDiffBlock::Partial(&gen2_b2, vec![1]),
                VhdxDiffBlock::NotPresent,
            ],
        );
        let leaf_path = dir.join("leaf.vhdx");
        std::fs::write(&leaf_path, &gen2_img).unwrap();

        let mut expect = base_data.clone();
        // Gen 1 effects:
        expect[mib..2 * mib].fill(0xB1);
        for &s in &gen1_sectors {
            expect[2 * mib + s * 512..2 * mib + (s + 1) * 512].fill(0xB2);
        }
        expect[3 * mib..4 * mib].fill(0);
        // Gen 2 effects:
        expect[3 * 512..4 * 512].fill(0xC0);
        expect[2 * mib + 512..2 * mib + 1024].fill(0xC2);

        let mid = VhdxBlockDevice::open(dir.join("mid.vhdx")).unwrap();
        assert!(mid.has_parent());
        let loc = mid.parent_locator().unwrap();
        assert_eq!(loc.relative_path.as_deref(), Some(r".\base.vhdx"));
        assert_eq!(
            loc.absolute_win32_path.as_deref(),
            Some(r"C:\VMs\base.vhdx")
        );
        assert_eq!(
            loc.parent_linkage.as_deref(),
            Some("{02020202-0202-0202-0202-020202020202}")
        );
        assert!(loc.volume_path.is_some());

        // Open leaf directly and via open_image_auto.
        let leaf = VhdxBlockDevice::open(&leaf_path).unwrap();
        assert!(leaf.has_parent());
        assert_reads_match(&leaf, &expect);
        let auto = open_image_auto(&leaf_path).unwrap();
        assert_reads_match(auto.as_ref(), &expect);

        // Standalone `new()` still rejects differencing disks cleanly.
        assert_eq!(
            VhdxBlockDevice::new(mem(gen2_img)).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn differencing_security_checks() {
        use testgen::{scratch_dir, VhdxDiffBlock};

        let mib = MIB as usize;
        let dir = scratch_dir("vhdx-sec");

        // 1. Missing parent fails closed with NotFound.
        let missing = testgen::vhdx_diff(
            mib,
            MIB as u32,
            512,
            &[("relative_path", "does-not-exist.vhdx")],
            &[VhdxDiffBlock::NotPresent],
        );
        let missing_p = dir.join("missing.vhdx");
        std::fs::write(&missing_p, &missing).unwrap();
        assert_eq!(
            VhdxBlockDevice::open(&missing_p).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        // 2. Path traversal is refused.
        for bad_hint in ["../escape.vhdx", "/etc/passwd", r"C:\Windows\system.vhdx"] {
            let evil = testgen::vhdx_diff(
                mib,
                MIB as u32,
                512,
                &[("relative_path", bad_hint)],
                &[VhdxDiffBlock::NotPresent],
            );
            let p = dir.join("evil.vhdx");
            std::fs::write(&p, &evil).unwrap();
            assert_eq!(
                VhdxBlockDevice::open(&p).unwrap_err().kind(),
                std::io::ErrorKind::Unsupported,
                "hint {bad_hint} must be refused"
            );
        }

        // 3. Cycle (a -> b -> a) fails closed.
        let a = testgen::vhdx_diff(
            mib,
            MIB as u32,
            512,
            &[("relative_path", "b.vhdx")],
            &[VhdxDiffBlock::NotPresent],
        );
        let b = testgen::vhdx_diff(
            mib,
            MIB as u32,
            512,
            &[("relative_path", "a.vhdx")],
            &[VhdxDiffBlock::NotPresent],
        );
        std::fs::write(dir.join("a.vhdx"), &a).unwrap();
        std::fs::write(dir.join("b.vhdx"), &b).unwrap();
        assert_eq!(
            VhdxBlockDevice::open(dir.join("a.vhdx"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 4. Chain deeper than MAX_CHAIN_DEPTH (32) fails closed.
        let base = testgen::vhdx(&vec![0u8; mib], MIB as u32, 512);
        std::fs::write(dir.join("d0.vhdx"), &base).unwrap();
        for i in 1..=33 {
            let parent = format!("d{}.vhdx", i - 1);
            let child = testgen::vhdx_diff(
                mib,
                MIB as u32,
                512,
                &[("relative_path", &parent)],
                &[VhdxDiffBlock::NotPresent],
            );
            std::fs::write(dir.join(format!("d{i}.vhdx")), &child).unwrap();
        }
        assert_eq!(
            VhdxBlockDevice::open(dir.join("d33.vhdx"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
