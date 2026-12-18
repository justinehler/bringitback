//! Windows Storage Spaces (`SPACEDB` / `SDBC` / `SDBB`).
//!
//! Each pool member holds a GPT partition of type [`STORAGE_SPACES_PARTITION_TYPE`]
//! (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`) carrying big-endian metadata headers:
//!
//! * **`SPACEDB `** header (offset `0x0000`, with backups at `0x4000` / `0x400000`):
//!   identifies the Storage Pool GUID and this Physical Disk's unique GUID.
//! * **`SDBC`** database control header (offset `0x1000` and backup/journal slots):
//!   carries a monotonic generation number and points to the `SDBB` block table.
//! * **`SDBB`** chained 64-byte metadata blocks (`SDBC + 0x200`): reassembled by
//!   `(chain_head, chain_pos, chain_len)` into logical Pool (Type 1), Physical Drive
//!   (Type 2), Virtual Disk / Space (Type 3), and Slab Extent (Type 4) records with
//!   big-endian integers and UTF-16BE friendly names.
//!
//! [`assemble_storage_spaces`] scans member partitions (or raw GPT disks containing
//! Storage Spaces partitions), selects the highest valid `SDBC` generation per pool,
//! decodes all virtual disks and slab extents, and returns readable
//! [`StorageSpaceDevice`] instances supporting Simple, 2/3-way Mirror (with transparent
//! failover), Single Parity (RAID-5 XOR reconstruction), Dual Parity (RAID-6 GF(2^8)
//! P+Q reconstruction), and thin-provisioned sparse slabs.
//!
//! [`open_storage_space`] remains available for opening manually supplied slab layouts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bib_io::bytes::utf16be;
use bib_io::checksum::crc32_ieee;
use bib_io::{BlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Extent, LinearDevice, ParityLayout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::{RaidError, Result};
use crate::gf;
use crate::util::{array, be16, be32, be64, le32, le64, read_vec, uuid_text};

/// GPT partition type of a Storage Spaces pool member
/// (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`).
pub const STORAGE_SPACES_PARTITION_TYPE: &str = "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D";

/// On-disk mixed-endian GPT partition type GUID bytes for Storage Spaces
/// (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`).
pub const GPT_STORAGE_SPACES_TYPE: [u8; 16] = [
    0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC, 0x2D,
];

/// Signature at the start of a pool member's metadata partition.
pub const SPACEDB_SIGNATURE: &[u8; 8] = b"SPACEDB ";
/// Signature prefix of an `SDBC` database control header.
pub const SDBC_SIGNATURE: &[u8; 4] = b"SDBC";
/// Signature of a 64-byte `SDBB` chained metadata block.
pub const SDBB_SIGNATURE: &[u8; 4] = b"SDBB";
/// Optional leading record signature inside a reassembled `SDBB` payload.
pub const SDBR_SIGNATURE: &[u8; 4] = b"SDBR";

/// Default slab size (256 MiB).
pub const DEFAULT_SLAB_SIZE: u64 = 256 << 20;
/// Default interleave (256 KiB).
pub const DEFAULT_INTERLEAVE: u64 = 256 << 10;

/// Size of a single `SDBB` block in bytes.
const SDBB_BLOCK_SIZE: usize = 64;
/// Payload bytes carried by one `SDBB` block.
const SDBB_PAYLOAD_SIZE: usize = 48;
/// Default byte offset from `SDBC` to the start of the `SDBB` array.
const DEFAULT_SDBB_OFFSET: u64 = 0x200;
/// Maximum `SDBB` blocks parsed from one database (65,536 * 64B = 4 MiB).
const MAX_SDBB_BLOCKS: usize = 65_536;
/// Maximum blocks in one `SDBB` record chain (256 * 48B = 12 KiB).
const MAX_CHAIN_LEN: usize = 256;
/// Maximum logical records decoded from one `SDBB` database.
const MAX_RECORDS: usize = 16_384;
/// Maximum columns in one Storage Space.
const MAX_COLUMNS: u16 = 256;
/// Maximum metadata scan window when searching for `SDBC` headers.
const MAX_SDBC_SCAN_BYTES: usize = 512 << 10;
/// Candidate partition offsets for primary and backup `SPACEDB ` headers.
const SPACEDB_CANDIDATE_OFFSETS: [u64; 3] = [0x0000, 0x4000, 0x40_0000];

/// `true` if `dev` (a Storage Spaces partition or a GPT disk containing one) holds a
/// `SPACEDB ` header.
pub fn is_storage_spaces_member(dev: &dyn BlockDevice) -> bool {
    if read_vec(dev, 0, 8).is_ok_and(|b| b == SPACEDB_SIGNATURE) {
        return true;
    }
    read_spacedb_header(dev).is_some()
}

/// Resiliency of a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resiliency {
    /// Striping only.
    Simple,
    /// Two- or three-way mirror (copies per column).
    Mirror,
    /// Single parity (RAID-5 style rotating XOR parity).
    Parity,
    /// Dual parity (RAID-6 style rotating P+Q Reed-Solomon parity over GF(2^8)).
    DualParity,
}

/// Provisioning mode of a Storage Space virtual disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningType {
    /// Fixed provisioning (all slabs pre-allocated).
    Fixed,
    /// Thin provisioning (unallocated slabs read as zeroes).
    Thin,
}

/// Parsed `SPACEDB ` physical-disk header (big-endian).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceDbHeader {
    /// Byte offset within the partition where this header was found.
    pub header_offset: u64,
    /// Total header length in bytes.
    pub struct_length: u16,
    /// Storage Pool GUID (RFC 4122 lowercase text).
    pub pool_guid: String,
    /// Physical Disk GUID (RFC 4122 lowercase text).
    pub disk_guid: String,
    /// Raw 16-byte Pool GUID.
    pub pool_guid_raw: [u8; 16],
    /// Raw 16-byte Physical Disk GUID.
    pub disk_guid_raw: [u8; 16],
    /// Whether the IEEE 802.3 CRC-32 checksum matched.
    pub checksum_ok: bool,
}

/// Parsed `SDBC` database control header (big-endian).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdbcHeader {
    /// Byte offset within the partition where this `SDBC` header sits.
    pub offset: u64,
    /// Total `SDBC` header length in bytes.
    pub struct_length: u16,
    /// Storage Pool GUID.
    pub pool_guid: String,
    /// Raw 16-byte Storage Pool GUID.
    pub pool_guid_raw: [u8; 16],
    /// Monotonic update generation / command serial number.
    pub generation: u32,
    /// Byte offset of the `SDBB` table within the partition.
    pub sdbb_offset: u64,
    /// Number of 64-byte `SDBB` blocks in the table (0 if inferred dynamically).
    pub sdbb_block_count: u32,
    /// Whether the IEEE 802.3 CRC-32 checksum matched.
    pub checksum_ok: bool,
}

/// Decoded Pool record (Type 1) from `SDBB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    /// Internal pool identifier.
    pub pool_id: u64,
    /// Pool GUID.
    pub pool_guid: String,
    /// Raw 16-byte pool GUID.
    pub pool_guid_raw: [u8; 16],
    /// Friendly name (decoded from UTF-16BE).
    pub friendly_name: String,
    /// Default slab size in bytes (typically 256 MiB).
    pub slab_size: u64,
    /// Pool metadata version.
    pub version: u32,
    /// Pool flags.
    pub flags: u32,
}

/// Decoded Physical Drive record (Type 2) from `SDBB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveRecord {
    /// Internal drive identifier referenced by slab extent records.
    pub drive_id: u64,
    /// Physical drive GUID (matches `SPACEDB.disk_guid`).
    pub drive_guid: String,
    /// Raw 16-byte physical drive GUID.
    pub drive_guid_raw: [u8; 16],
    /// Usable capacity in bytes.
    pub capacity: u64,
    /// Operational status code (`0` = healthy).
    pub status: u32,
    /// Drive flags.
    pub flags: u32,
    /// Optional friendly name (decoded from UTF-16BE).
    pub friendly_name: String,
}

/// Decoded Virtual Disk / Space record (Type 3) from `SDBB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceRecord {
    /// Internal space identifier referenced by slab extent records.
    pub space_id: u64,
    /// Virtual disk GUID.
    pub space_guid: String,
    /// Raw 16-byte space GUID.
    pub space_guid_raw: [u8; 16],
    /// Friendly name (decoded from UTF-16BE).
    pub friendly_name: String,
    /// Logical virtual size in bytes.
    pub virtual_size: u64,
    /// Slab size in bytes.
    pub slab_size: u64,
    /// Interleave (stripe unit) in bytes.
    pub interleave: u64,
    /// Total number of columns (`C`).
    pub column_count: u16,
    /// Number of data copies (`K`: 1 for simple/parity, 2 or 3 for mirror).
    pub copy_count: u16,
    /// Number of parity columns (`P`: 0 simple/mirror, 1 single parity, 2 dual parity).
    pub parity_columns: u8,
    /// Parity rotation layout.
    pub parity_layout: ParityLayout,
    /// Provisioning mode (fixed or thin).
    pub provisioning: ProvisioningType,
    /// Resiliency mode.
    pub resiliency: Resiliency,
    /// Space flags.
    pub flags: u32,
}

/// Decoded Slab / Column Extent allocation record (Type 4) from `SDBB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabExtentRecord {
    /// Owning virtual disk identifier.
    pub space_id: u64,
    /// Logical slab-set index (`0, 1, 2, ...`).
    pub slab_number: u64,
    /// Column index (`0 .. C-1`).
    pub column_index: u32,
    /// Copy index (`0 .. K-1`).
    pub copy_index: u32,
    /// Physical drive identifier.
    pub drive_id: u64,
    /// Byte offset of this slab on the physical drive's Storage Spaces partition.
    pub physical_offset: u64,
}

/// Full decoded metadata database of a Storage Pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolMetadata {
    /// Winning `SDBC` header.
    pub sdbc: SdbcHeader,
    /// Pool record (Type 1), if present.
    pub pool: Option<PoolRecord>,
    /// Physical drive records (Type 2).
    pub drives: Vec<DriveRecord>,
    /// Virtual disk / space records (Type 3).
    pub spaces: Vec<SpaceRecord>,
    /// Slab extent records (Type 4).
    pub extents: Vec<SlabExtentRecord>,
    /// Non-fatal parsing warnings.
    pub warnings: Vec<String>,
}

/// Where one slab lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabLocation {
    /// Pool disk index (into the device list given to [`open_storage_space`]).
    pub disk: usize,
    /// Byte offset of the slab on that disk.
    pub offset: u64,
}

/// One slab group: `columns[c][copy]` (`None` = slab lost).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabGroup {
    /// Slab of every copy of every column.
    pub columns: Vec<Vec<Option<SlabLocation>>>,
}

/// Layout of one storage space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpaceLayout {
    /// Resiliency.
    pub resiliency: Resiliency,
    /// Interleave (stripe unit) in bytes.
    pub interleave: u64,
    /// Slab size in bytes.
    pub slab_size: u64,
    /// Parity rotation for parity spaces.
    pub parity: ParityLayout,
    /// Slab groups in logical order.
    pub groups: Vec<SlabGroup>,
}

/// Builds a readable device for a storage space from an explicit slab layout.
pub fn open_storage_space(
    layout: &StorageSpaceLayout,
    disks: &[Option<Arc<dyn BlockDevice>>],
) -> Result<LinearDevice> {
    let slab = layout.slab_size;
    if slab == 0 || layout.interleave == 0 || (slab / layout.interleave) * layout.interleave != slab
    {
        return Err(RaidError::InvalidGeometry(
            "slab size must be a non-zero multiple of the interleave".into(),
        ));
    }
    let open_slab = |loc: &Option<SlabLocation>| -> Option<Arc<dyn BlockDevice>> {
        let l = (*loc)?;
        let d = disks.get(l.disk)?.as_ref()?;
        Some(Arc::new(SliceBlockDevice::new(d.clone(), l.offset, slab)))
    };
    let mut extents = Vec::with_capacity(layout.groups.len());
    let mut logical = 0u64;
    for (gi, g) in layout.groups.iter().enumerate() {
        let n = g.columns.len();
        if n == 0 {
            return Err(RaidError::InvalidGeometry(format!(
                "slab group {gi} has no columns"
            )));
        }
        // Each column: the first copy, or a RAID 1 of all copies.
        let mut cols: Vec<Option<RaidMember>> = Vec::with_capacity(n);
        for copies in &g.columns {
            let devs: Vec<Option<RaidMember>> = copies
                .iter()
                .map(|c| open_slab(c).map(|d| RaidMember::new(d, 0)))
                .collect();
            let col: Option<Arc<dyn BlockDevice>> = match (layout.resiliency, devs.len()) {
                (Resiliency::Mirror, k) if k > 1 => {
                    let geom =
                        RaidGeometry::new(RaidLevel::Raid1, k as u32, 0).with_member_size(slab);
                    RaidArrayDevice::new(geom, devs)
                        .ok()
                        .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                }
                _ => devs.into_iter().flatten().next().map(|m| m.dev),
            };
            cols.push(col.map(|d| RaidMember::new(d, 0)));
        }
        let level = match layout.resiliency {
            Resiliency::Parity => RaidLevel::Raid5,
            Resiliency::DualParity => RaidLevel::Raid6,
            _ if n == 1 => RaidLevel::Raid1,
            _ => RaidLevel::Raid0,
        };
        let chunk = if level == RaidLevel::Raid1 {
            0
        } else {
            layout.interleave
        };
        let geom = RaidGeometry::new(level, n as u32, chunk)
            .with_parity(layout.parity)
            .with_member_size(slab);
        let dev: Option<Arc<dyn BlockDevice>> = match RaidArrayDevice::new(geom, cols) {
            Ok(d) => Some(Arc::new(d)),
            Err(RaidError::TooManyMissing { .. }) => None,
            Err(e) => return Err(e),
        };
        let len = geom.array_size(slab);
        extents.push(Extent {
            logical,
            len,
            dev,
            physical: 0,
        });
        logical += len;
    }
    LinearDevice::new(extents)
}

// ------------------------------------------------------------------ SPACEDB / SDBC / SDBB parsing

fn spacedb_crc32(buf: &[u8]) -> Option<u32> {
    let mut copy = buf.to_vec();
    copy.get_mut(0x0C..0x10)?.fill(0);
    Some(crc32_ieee(&copy))
}

fn parse_spacedb_header_at(dev: &dyn BlockDevice, offset: u64) -> Option<SpaceDbHeader> {
    let prefix = read_vec(dev, offset, 16).ok()?;
    if prefix.get(..8)? != SPACEDB_SIGNATURE {
        return None;
    }
    let guid_para = usize::from(be16(&prefix, 0x08)?);
    let struct_len = be16(&prefix, 0x0A)?;
    let stored_crc = be32(&prefix, 0x0C)?;
    let guid_off = guid_para.checked_mul(0x10)?;
    let len = usize::from(struct_len);
    if guid_off < 0x10 || len > 4096 || guid_off.checked_add(0x20)? > len {
        return None;
    }
    let full = read_vec(dev, offset, len).ok()?;
    let checksum_ok = spacedb_crc32(&full) == Some(stored_crc);
    let pool_guid_raw = array::<16>(&full, guid_off)?;
    let disk_guid_raw = array::<16>(&full, guid_off + 0x10)?;
    Some(SpaceDbHeader {
        header_offset: offset,
        struct_length: struct_len,
        pool_guid: uuid_text(&pool_guid_raw),
        disk_guid: uuid_text(&disk_guid_raw),
        pool_guid_raw,
        disk_guid_raw,
        checksum_ok,
    })
}

/// Locates the first GPT partition with the Storage Spaces type GUID, returning
/// `(byte_offset, byte_len)`.
fn find_gpt_storage_spaces_partition(dev: &dyn BlockDevice) -> Option<(u64, u64)> {
    for ss in [512u64, 4096] {
        let Ok(h) = read_vec(dev, ss, 512) else {
            continue;
        };
        if h.get(..8) != Some(b"EFI PART".as_slice()) {
            continue;
        }
        let Some(entries_lba) = le64(&h, 72) else {
            continue;
        };
        let Some(count) = le32(&h, 80).map(|c| u64::from(c).min(1024)) else {
            continue;
        };
        let Some(esize) = le32(&h, 84).map(u64::from) else {
            continue;
        };
        if !(128..=4096).contains(&esize) {
            continue;
        }
        let Some(table_off) = entries_lba.checked_mul(ss) else {
            continue;
        };
        let Some(table_len) = count
            .checked_mul(esize)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Ok(table) = read_vec(dev, table_off, table_len) else {
            continue;
        };
        let Ok(esize_usize) = usize::try_from(esize) else {
            continue;
        };
        let sectors = dev.len() / ss;
        for entry in table.chunks_exact(esize_usize) {
            if entry.get(..16) != Some(GPT_STORAGE_SPACES_TYPE.as_slice()) {
                continue;
            }
            let (Some(first), Some(last)) = (le64(entry, 32), le64(entry, 40)) else {
                continue;
            };
            if first <= last && last < sectors {
                let off = first.checked_mul(ss)?;
                let len = last.checked_sub(first)?.checked_add(1)?.checked_mul(ss)?;
                return Some((off, len));
            }
        }
    }
    None
}

/// Resolves a Storage Spaces partition device: returns `dev` itself if it directly carries
/// `SPACEDB `, or slices out the Storage Spaces GPT partition if `dev` is a whole disk.
fn resolve_member_partition(dev: &Arc<dyn BlockDevice>) -> Option<Arc<dyn BlockDevice>> {
    if read_spacedb_header_direct(&**dev).is_some() {
        return Some(dev.clone());
    }
    let (off, len) = find_gpt_storage_spaces_partition(&**dev)?;
    let part: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(dev.clone(), off, len));
    read_spacedb_header_direct(&*part).map(|_| part)
}

fn read_spacedb_header_direct(dev: &dyn BlockDevice) -> Option<SpaceDbHeader> {
    let mut fallback: Option<SpaceDbHeader> = None;
    for off in SPACEDB_CANDIDATE_OFFSETS {
        if let Some(hdr) = parse_spacedb_header_at(dev, off) {
            if hdr.checksum_ok {
                return Some(hdr);
            }
            if fallback.is_none() {
                fallback = Some(hdr);
            }
        }
    }
    fallback
}

/// Reads the `SPACEDB ` header from a Storage Spaces partition (or a whole GPT disk
/// containing a Storage Spaces partition), checking primary and backup header offsets.
pub fn read_spacedb_header(dev: &dyn BlockDevice) -> Option<SpaceDbHeader> {
    if let Some(hdr) = read_spacedb_header_direct(dev) {
        return Some(hdr);
    }
    let (off, len) = find_gpt_storage_spaces_partition(dev)?;
    if off.checked_add(len)? > dev.len() {
        return None;
    }
    let mut fallback: Option<SpaceDbHeader> = None;
    for rel in SPACEDB_CANDIDATE_OFFSETS {
        let abs = off.checked_add(rel)?;
        if let Some(mut hdr) = parse_spacedb_header_at(dev, abs) {
            hdr.header_offset = rel;
            if hdr.checksum_ok {
                return Some(hdr);
            }
            if fallback.is_none() {
                fallback = Some(hdr);
            }
        }
    }
    fallback
}

fn parse_sdbc_at(dev: &dyn BlockDevice, offset: u64) -> Option<SdbcHeader> {
    let prefix = read_vec(dev, offset, 16).ok()?;
    if prefix.get(..4)? != SDBC_SIGNATURE {
        return None;
    }
    // Bytes 4..8 are spaces (0x20) or NUL padding.
    if !prefix.get(4..8)?.iter().all(|&b| b == b' ' || b == 0) {
        return None;
    }
    let guid_para = usize::from(be16(&prefix, 0x08)?);
    let struct_len = be16(&prefix, 0x0A)?;
    let stored_crc = be32(&prefix, 0x0C)?;
    let guid_off = guid_para.checked_mul(0x10)?;
    let len = usize::from(struct_len);
    if guid_off < 0x10 || len > 4096 || guid_off.checked_add(0x1C)? > len {
        return None;
    }
    let full = read_vec(dev, offset, len).ok()?;
    let checksum_ok = spacedb_crc32(&full) == Some(stored_crc);
    let pool_guid_raw = array::<16>(&full, guid_off)?;
    let generation = be32(&full, guid_off + 0x10)?;
    let v1 = be32(&full, guid_off + 0x14)?;
    let v2 = be32(&full, guid_off + 0x18)?;

    // Resolve SDBB start offset: prefer V1 * 0x40 (standard 64B units), then default +0x200,
    // then V1 treated as raw bytes.
    let mut sdbb_offset = offset.checked_add(DEFAULT_SDBB_OFFSET)?;
    if v1 > 0 {
        let unit_off = offset.checked_add(u64::from(v1).checked_mul(SDBB_BLOCK_SIZE as u64)?);
        let byte_off = offset.checked_add(u64::from(v1));
        if let Some(u) = unit_off {
            if read_vec(dev, u, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                sdbb_offset = u;
            } else if read_vec(dev, sdbb_offset, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                // Keep default +0x200.
            } else if let Some(b) = byte_off {
                if read_vec(dev, b, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                    sdbb_offset = b;
                } else {
                    sdbb_offset = u;
                }
            }
        }
    }

    let sdbb_block_count = v2.min(MAX_SDBB_BLOCKS as u32);
    Some(SdbcHeader {
        offset,
        struct_length: struct_len,
        pool_guid: uuid_text(&pool_guid_raw),
        pool_guid_raw,
        generation,
        sdbb_offset,
        sdbb_block_count,
        checksum_ok,
    })
}

/// Scans `dev` for all `SDBC` headers matching `pool_guid_raw`.
fn scan_sdbc_headers(
    dev: &dyn BlockDevice,
    spacedb_offset: u64,
    pool_guid_raw: &[u8; 16],
) -> Vec<SdbcHeader> {
    let mut candidate_offsets = BTreeSet::new();
    for base in [0u64, spacedb_offset, 0x4000, 0x40_0000] {
        if let Some(o) = base.checked_add(0x1000) {
            if o < dev.len() {
                candidate_offsets.insert(o);
            }
        }
    }
    // Scan first up to 512 KiB and backup region around 4 MiB in 512-byte steps for SDBC magic.
    let scan_regions: [(u64, usize); 2] = [
        (0, (dev.len().min(MAX_SDBC_SCAN_BYTES as u64)) as usize),
        (
            0x40_0000,
            dev.len()
                .saturating_sub(0x40_0000)
                .min(MAX_SDBC_SCAN_BYTES as u64) as usize,
        ),
    ];
    for (start, len) in scan_regions {
        if len < 16 {
            continue;
        }
        if let Ok(buf) = read_vec(dev, start, len) {
            let mut pos = 0usize;
            while pos + 16 <= buf.len() {
                if buf.get(pos..pos + 4) == Some(SDBC_SIGNATURE.as_slice()) {
                    candidate_offsets.insert(start + pos as u64);
                }
                pos += 512;
            }
        }
    }
    let mut found = Vec::new();
    for off in candidate_offsets {
        if let Some(sdbc) = parse_sdbc_at(dev, off) {
            if &sdbc.pool_guid_raw == pool_guid_raw {
                found.push(sdbc);
            }
        }
    }
    found
}

/// Reads and reassembles chained 64-byte `SDBB` blocks starting at `sdbc.sdbb_offset`.
fn read_sdbb_records(
    dev: &dyn BlockDevice,
    sdbc: &SdbcHeader,
    warnings: &mut Vec<String>,
) -> Vec<Vec<u8>> {
    let avail = dev.len().saturating_sub(sdbc.sdbb_offset);
    let max_blocks = (avail / SDBB_BLOCK_SIZE as u64).min(MAX_SDBB_BLOCKS as u64) as usize;
    let count = if sdbc.sdbb_block_count > 0 {
        (sdbc.sdbb_block_count as usize).min(max_blocks)
    } else {
        max_blocks
    };
    if count == 0 {
        return Vec::new();
    }
    let read_len = count.saturating_mul(SDBB_BLOCK_SIZE);
    let Ok(raw) = read_vec(dev, sdbc.sdbb_offset, read_len) else {
        warnings.push(format!(
            "failed to read SDBB region at offset {:#x}",
            sdbc.sdbb_offset
        ));
        return Vec::new();
    };

    // Group active chunks by `chain_head`: map chain_head -> (expected_len, BTreeMap<pos, [u8; 48]>).
    let mut chains: BTreeMap<u32, (u16, BTreeMap<u16, [u8; SDBB_PAYLOAD_SIZE]>)> = BTreeMap::new();
    let mut total_blocks_seen = 0usize;
    for chunk in raw.as_chunks::<SDBB_BLOCK_SIZE>().0 {
        if chunk.get(..4) != Some(SDBB_SIGNATURE.as_slice()) {
            // Stop on first non-SDBB block when length was inferred dynamically.
            if sdbc.sdbb_block_count == 0 {
                break;
            }
            continue;
        }
        total_blocks_seen += 1;
        if total_blocks_seen > MAX_SDBB_BLOCKS {
            break;
        }
        let Some(chain_head) = be32(chunk, 0x08) else {
            continue;
        };
        if chain_head == 0 {
            continue;
        }
        let (Some(chain_pos), Some(chain_len)) = (be16(chunk, 0x0C), be16(chunk, 0x0E)) else {
            continue;
        };
        if chain_len == 0
            || usize::from(chain_len) > MAX_CHAIN_LEN
            || chain_pos >= chain_len
            || chains.len() >= MAX_RECORDS
        {
            warnings.push(format!(
                "ignoring malformed SDBB chunk (head={chain_head}, pos={chain_pos}, len={chain_len})"
            ));
            continue;
        }
        let Some(payload) = array::<SDBB_PAYLOAD_SIZE>(chunk, 0x10) else {
            continue;
        };
        let entry = chains
            .entry(chain_head)
            .or_insert_with(|| (chain_len, BTreeMap::new()));
        if entry.0 != chain_len {
            warnings.push(format!(
                "inconsistent SDBB chain_len for head {chain_head} ({} vs {chain_len})",
                entry.0
            ));
            continue;
        }
        entry.1.insert(chain_pos, payload);
    }

    let mut records = Vec::with_capacity(chains.len());
    for (head, (expected_len, parts)) in chains {
        if parts.len() != usize::from(expected_len) {
            warnings.push(format!(
                "incomplete SDBB chain at head {head}: got {} of {expected_len} chunks",
                parts.len()
            ));
            continue;
        }
        let mut buf = Vec::with_capacity(usize::from(expected_len) * SDBB_PAYLOAD_SIZE);
        for (_, p) in parts {
            buf.extend_from_slice(&p);
        }
        records.push(buf);
    }
    records
}

fn decode_parity_layout(code: u8) -> ParityLayout {
    match code {
        0 => ParityLayout::LeftSymmetric,
        1 => ParityLayout::LeftAsymmetric,
        2 => ParityLayout::RightSymmetric,
        3 => ParityLayout::RightAsymmetric,
        4 => ParityLayout::ParityFirst,
        5 => ParityLayout::ParityLast,
        _ => ParityLayout::LeftSymmetric,
    }
}

fn parse_sdbb_record(
    raw: &[u8],
    pool: &mut Option<PoolRecord>,
    drives: &mut Vec<DriveRecord>,
    spaces: &mut Vec<SpaceRecord>,
    extents: &mut Vec<SlabExtentRecord>,
    warnings: &mut Vec<String>,
) {
    // Strip optional leading "SDBR" 4-byte tag.
    let buf = if raw.get(..4) == Some(SDBR_SIGNATURE.as_slice()) {
        raw.get(4..).unwrap_or_default()
    } else {
        raw
    };
    if buf.len() < 16 {
        return;
    }
    let Some(rec_type) = be32(buf, 0x00) else {
        return;
    };
    let Some(_rec_version) = be32(buf, 0x04) else {
        return;
    };
    let Some(_rec_flags) = be32(buf, 0x08) else {
        return;
    };
    let Some(payload_len) = be32(buf, 0x0C) else {
        return;
    };
    let body_avail = buf.get(16..).unwrap_or_default();
    let body_len = if payload_len == 0 {
        body_avail.len()
    } else {
        (payload_len as usize).min(body_avail.len())
    };
    let Some(body) = body_avail.get(..body_len) else {
        return;
    };

    match rec_type & 0xFF {
        1 => {
            if let Some(rec) = parse_pool_record(body) {
                *pool = Some(rec);
            } else {
                warnings.push("skipped malformed SDBB Type 1 (Pool) record".into());
            }
        }
        2 => {
            if let Some(rec) = parse_drive_record(body) {
                drives.push(rec);
            } else {
                warnings.push("skipped malformed SDBB Type 2 (Drive) record".into());
            }
        }
        3 => {
            if let Some(rec) = parse_space_record(body) {
                spaces.push(rec);
            } else {
                warnings.push("skipped malformed SDBB Type 3 (Space) record".into());
            }
        }
        4 => {
            if let Some(rec) = parse_slab_extent_record(body) {
                extents.push(rec);
            } else {
                warnings.push("skipped malformed SDBB Type 4 (Slab Extent) record".into());
            }
        }
        _ => {}
    }
}

fn parse_utf16be_field(body: &[u8], len_off: usize, data_off: usize) -> String {
    let Some(byte_len) = be16(body, len_off).map(usize::from) else {
        return String::new();
    };
    let end = data_off.saturating_add(byte_len).min(body.len());
    body.get(data_off..end).map(utf16be).unwrap_or_default()
}

fn parse_pool_record(body: &[u8]) -> Option<PoolRecord> {
    if body.len() < 0x2A {
        return None;
    }
    let pool_id = be64(body, 0x00)?;
    let pool_guid_raw = array::<16>(body, 0x08)?;
    let slab_size_raw = be64(body, 0x18)?;
    let version = be32(body, 0x20)?;
    let flags = be32(body, 0x24)?;
    let friendly_name = parse_utf16be_field(body, 0x28, 0x2A);
    Some(PoolRecord {
        pool_id,
        pool_guid: uuid_text(&pool_guid_raw),
        pool_guid_raw,
        friendly_name,
        slab_size: if slab_size_raw == 0 {
            DEFAULT_SLAB_SIZE
        } else {
            slab_size_raw
        },
        version,
        flags,
    })
}

fn parse_drive_record(body: &[u8]) -> Option<DriveRecord> {
    if body.len() < 0x28 {
        return None;
    }
    let drive_id = be64(body, 0x00)?;
    let drive_guid_raw = array::<16>(body, 0x08)?;
    let capacity = be64(body, 0x18)?;
    let status = be32(body, 0x20)?;
    let flags = be32(body, 0x24)?;
    let friendly_name = if body.len() >= 0x2A {
        parse_utf16be_field(body, 0x28, 0x2A)
    } else {
        String::new()
    };
    Some(DriveRecord {
        drive_id,
        drive_guid: uuid_text(&drive_guid_raw),
        drive_guid_raw,
        capacity,
        status,
        flags,
        friendly_name,
    })
}

fn parse_space_record(body: &[u8]) -> Option<SpaceRecord> {
    if body.len() < 0x3A {
        return None;
    }
    let space_id = be64(body, 0x00)?;
    let space_guid_raw = array::<16>(body, 0x08)?;
    let virtual_size = be64(body, 0x18)?;
    let slab_size = be64(body, 0x20)?;
    let interleave_raw = be32(body, 0x28)?;
    let column_count = be16(body, 0x2C)?;
    let copy_count = be16(body, 0x2E)?.max(1);
    let prov_code = *body.get(0x30)?;
    let resil_code = *body.get(0x31)?;
    let parity_cols_raw = *body.get(0x32)?;
    let parity_layout_code = *body.get(0x33)?;
    let flags = be32(body, 0x34)?;
    let friendly_name = parse_utf16be_field(body, 0x38, 0x3A);

    if column_count == 0 || column_count > MAX_COLUMNS {
        return None;
    }
    let provisioning = match prov_code {
        1 => ProvisioningType::Thin,
        _ => ProvisioningType::Fixed,
    };
    let (resiliency, parity_columns) = match resil_code {
        0 => (Resiliency::Simple, 0),
        1 => (Resiliency::Mirror, 0),
        2 => (
            Resiliency::Parity,
            if parity_cols_raw == 0 {
                1
            } else {
                parity_cols_raw.min(1)
            },
        ),
        3 => (
            Resiliency::DualParity,
            if parity_cols_raw == 0 {
                2
            } else {
                parity_cols_raw.min(2)
            },
        ),
        _ => return None,
    };
    let interleave = if interleave_raw == 0 {
        DEFAULT_INTERLEAVE
    } else {
        u64::from(interleave_raw)
    };
    Some(SpaceRecord {
        space_id,
        space_guid: uuid_text(&space_guid_raw),
        space_guid_raw,
        friendly_name,
        virtual_size,
        slab_size,
        interleave,
        column_count,
        copy_count,
        parity_columns,
        parity_layout: decode_parity_layout(parity_layout_code),
        provisioning,
        resiliency,
        flags,
    })
}

fn parse_slab_extent_record(body: &[u8]) -> Option<SlabExtentRecord> {
    if body.len() < 0x28 {
        return None;
    }
    Some(SlabExtentRecord {
        space_id: be64(body, 0x00)?,
        slab_number: be64(body, 0x08)?,
        column_index: be32(body, 0x10)?,
        copy_index: be32(body, 0x14)?,
        drive_id: be64(body, 0x18)?,
        physical_offset: be64(body, 0x20)?,
    })
}

/// Decodes the full `SDBB` database pointed to by `sdbc` on `dev`.
pub fn read_sdbb_database(dev: &dyn BlockDevice, sdbc: &SdbcHeader) -> StoragePoolMetadata {
    let mut warnings = Vec::new();
    let raw_records = read_sdbb_records(dev, sdbc, &mut warnings);
    let mut pool = None;
    let mut drives = Vec::new();
    let mut spaces = Vec::new();
    let mut extents = Vec::new();
    for rec in &raw_records {
        parse_sdbb_record(
            rec,
            &mut pool,
            &mut drives,
            &mut spaces,
            &mut extents,
            &mut warnings,
        );
    }
    let default_slab = pool.as_ref().map_or(DEFAULT_SLAB_SIZE, |p| p.slab_size);
    for sp in &mut spaces {
        if sp.slab_size == 0 {
            sp.slab_size = default_slab;
        }
    }
    StoragePoolMetadata {
        sdbc: sdbc.clone(),
        pool,
        drives,
        spaces,
        extents,
        warnings,
    }
}

// ------------------------------------------------------------------ StorageSpaceDevice

/// Copies `(copy_index, drive_id, physical_offset)` for each `(slab_number, column_index)`.
type SlabExtentMap = BTreeMap<(u64, u32), Vec<(u32, u64, u64)>>;

/// Virtual block device implementing Windows Storage Spaces slab/stripe/resiliency mapping.
pub struct StorageSpaceDevice {
    space: SpaceRecord,
    /// Present member devices indexed by `drive_id`.
    drives: BTreeMap<u64, Arc<dyn BlockDevice>>,
    /// Extents grouped by `(slab_number, column_index)`, sorted by `copy_index`.
    extents: SlabExtentMap,
    /// Set of `slab_number`s that have at least one extent allocated (used to distinguish
    /// thin-provisioned unallocated slabs from missing-disk slabs).
    allocated_slabs: BTreeSet<u64>,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for StorageSpaceDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageSpaceDevice")
            .field("name", &self.space.friendly_name)
            .field("resiliency", &self.space.resiliency)
            .field("columns", &self.space.column_count)
            .field("copies", &self.space.copy_count)
            .field("len", &self.len)
            .finish()
    }
}

/// Column placement for one stripe row of a Storage Space.
struct SpaceParityRow {
    /// Physical column index for each logical data column `0..D-1`.
    data: Vec<u32>,
    /// P (XOR) parity column index, if any.
    p: Option<u32>,
    /// Q (Reed-Solomon) parity column index, if any.
    q: Option<u32>,
}

impl StorageSpaceDevice {
    /// Constructs a readable [`StorageSpaceDevice`] from a [`SpaceRecord`], its slab
    /// extents, and the present physical member partitions keyed by `drive_id`.
    pub fn new(
        space: SpaceRecord,
        extents: &[SlabExtentRecord],
        drives: BTreeMap<u64, Arc<dyn BlockDevice>>,
    ) -> Result<Self> {
        let c = space.column_count;
        if c == 0 || c > MAX_COLUMNS {
            return Err(RaidError::InvalidGeometry(format!(
                "invalid Storage Spaces column count {c}"
            )));
        }
        let p = match space.resiliency {
            Resiliency::Simple | Resiliency::Mirror => 0u16,
            Resiliency::Parity => 1u16,
            Resiliency::DualParity => 2u16,
        };
        if c <= p {
            return Err(RaidError::InvalidGeometry(format!(
                "{:?} space requires more than {p} columns (got {c})",
                space.resiliency
            )));
        }
        let slab = space.slab_size;
        let il = space.interleave;
        if slab == 0 || il == 0 || (slab / il) * il != slab {
            return Err(RaidError::InvalidGeometry(
                "slab size must be a non-zero multiple of interleave".into(),
            ));
        }

        let mut map: SlabExtentMap = BTreeMap::new();
        let mut allocated_slabs = BTreeSet::new();
        let mut max_slab: Option<u64> = None;
        for e in extents {
            if e.space_id != space.space_id {
                continue;
            }
            if e.column_index >= u32::from(c) {
                continue;
            }
            allocated_slabs.insert(e.slab_number);
            max_slab = Some(max_slab.map_or(e.slab_number, |m| m.max(e.slab_number)));
            map.entry((e.slab_number, e.column_index))
                .or_default()
                .push((e.copy_index, e.drive_id, e.physical_offset));
        }
        for copies in map.values_mut() {
            copies.sort_by_key(|(copy_idx, _, _)| *copy_idx);
        }

        let d_cols = u64::from(c - p);
        let logical_slab_set_bytes = d_cols
            .checked_mul(slab)
            .ok_or_else(|| RaidError::InvalidGeometry("slab-set size overflow".into()))?;
        let inferred_len = max_slab.map_or(0, |m| m.saturating_add(1)) * logical_slab_set_bytes;
        let len = if space.virtual_size > 0 {
            space.virtual_size
        } else {
            inferred_len
        };
        let block_size = drives.values().map(|d| d.block_size()).max().unwrap_or(512);

        Ok(Self {
            space,
            drives,
            extents: map,
            allocated_slabs,
            len,
            block_size,
        })
    }

    /// Returns the underlying [`SpaceRecord`].
    pub fn space(&self) -> &SpaceRecord {
        &self.space
    }

    fn data_columns(&self) -> u32 {
        let c = u32::from(self.space.column_count);
        match self.space.resiliency {
            Resiliency::Simple | Resiliency::Mirror => c,
            Resiliency::Parity => c.saturating_sub(1),
            Resiliency::DualParity => c.saturating_sub(2),
        }
    }

    fn row_layout(&self, stripe_row: u64) -> SpaceParityRow {
        let c = u32::from(self.space.column_count);
        let s = (stripe_row % u64::from(c)) as u32;
        match self.space.resiliency {
            Resiliency::Simple | Resiliency::Mirror => SpaceParityRow {
                data: (0..c).collect(),
                p: None,
                q: None,
            },
            Resiliency::Parity => {
                let d = c - 1;
                let p = match self.space.parity_layout {
                    ParityLayout::LeftSymmetric | ParityLayout::LeftAsymmetric => (c - 1) - s,
                    ParityLayout::RightSymmetric | ParityLayout::RightAsymmetric => s,
                    ParityLayout::ParityFirst => 0,
                    ParityLayout::ParityLast => c - 1,
                };
                let data = (0..d)
                    .map(|dd| match self.space.parity_layout {
                        ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => {
                            (p + 1 + dd) % c
                        }
                        ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                            if dd >= p {
                                dd + 1
                            } else {
                                dd
                            }
                        }
                        ParityLayout::ParityFirst => dd + 1,
                        ParityLayout::ParityLast => dd,
                    })
                    .collect();
                SpaceParityRow {
                    data,
                    p: Some(p),
                    q: None,
                }
            }
            Resiliency::DualParity => {
                let d = c - 2;
                let (p, q) = match self.space.parity_layout {
                    ParityLayout::LeftSymmetric | ParityLayout::LeftAsymmetric => {
                        let p = (c - 2 + c - s) % c;
                        (p, (p + 1) % c)
                    }
                    ParityLayout::RightSymmetric | ParityLayout::RightAsymmetric => {
                        (s, (s + 1) % c)
                    }
                    ParityLayout::ParityFirst => (0, 1),
                    ParityLayout::ParityLast => (c - 2, c - 1),
                };
                let data = match self.space.parity_layout {
                    ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => {
                        (0..d).map(|dd| (q + 1 + dd) % c).collect()
                    }
                    ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                        (0..c).filter(|&col| col != p && col != q).collect()
                    }
                    ParityLayout::ParityFirst => (2..c).collect(),
                    ParityLayout::ParityLast => (0..d).collect(),
                };
                SpaceParityRow {
                    data,
                    p: Some(p),
                    q: Some(q),
                }
            }
        }
    }

    /// Reads `dst` from physical column `phys_col` of `slab_number` at `offset_in_slab`,
    /// failing over across available mirror copies (`copy_index = 0, 1, 2, ...`).
    fn read_column_slice(
        &self,
        slab_number: u64,
        phys_col: u32,
        offset_in_slab: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        let Some(copies) = self.extents.get(&(slab_number, phys_col)) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no extent for slab {slab_number} column {phys_col}"),
            ));
        };
        let mut last_err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no present member disk for slab {slab_number} column {phys_col}"),
        );
        for &(_, drive_id, phys_off) in copies {
            let Some(dev) = self.drives.get(&drive_id) else {
                last_err = std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("physical drive {drive_id} is missing"),
                );
                continue;
            };
            let Some(abs_off) = phys_off.checked_add(offset_in_slab) else {
                last_err = std::io::Error::other("physical slab offset overflow");
                continue;
            };
            match dev.read_exact_at(abs_off, dst) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn read_stripe_slice(
        &self,
        slab_set_index: u64,
        stripe_row: u64,
        data_col: usize,
        offset_in_slab: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        if !self.allocated_slabs.contains(&slab_set_index) {
            // Thin-provisioned unallocated slab reads as zeroes.
            dst.fill(0);
            return Ok(());
        }
        let row = self.row_layout(stripe_row);
        let target_col = *row
            .data
            .get(data_col)
            .ok_or_else(|| std::io::Error::other("data column out of range"))?;

        // Fast path: read the target column directly (with mirror failover if mirrored).
        let first_err =
            match self.read_column_slice(slab_set_index, target_col, offset_in_slab, dst) {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };

        match self.space.resiliency {
            Resiliency::Simple | Resiliency::Mirror => Err(first_err),
            Resiliency::Parity => {
                let c = u32::from(self.space.column_count);
                dst.fill(0);
                let mut tmp = vec![0u8; dst.len()];
                for col in 0..c {
                    if col == target_col {
                        continue;
                    }
                    self.read_column_slice(slab_set_index, col, offset_in_slab, &mut tmp)
                        .map_err(|_| {
                            std::io::Error::other(format!(
                                "single-parity slab {slab_set_index} column {target_col} \
                                 unrecoverable ({first_err})"
                            ))
                        })?;
                    gf::xor_into(dst, &tmp);
                }
                Ok(())
            }
            Resiliency::DualParity => self.reconstruct_dual_parity(
                slab_set_index,
                &row,
                data_col,
                offset_in_slab,
                dst,
                first_err,
            ),
        }
    }

    fn reconstruct_dual_parity(
        &self,
        slab_set_index: u64,
        row: &SpaceParityRow,
        target_dd: usize,
        offset_in_slab: u64,
        dst: &mut [u8],
        first_err: std::io::Error,
    ) -> std::io::Result<()> {
        let d = row.data.len();
        let len = dst.len();
        let mut data_bufs: Vec<Option<Vec<u8>>> = Vec::with_capacity(d);
        let mut lost_dd: Vec<usize> = Vec::new();
        for (dd, &col) in row.data.iter().enumerate() {
            if dd == target_dd {
                data_bufs.push(None);
                lost_dd.push(dd);
                continue;
            }
            let mut v = vec![0u8; len];
            if self
                .read_column_slice(slab_set_index, col, offset_in_slab, &mut v)
                .is_ok()
            {
                data_bufs.push(Some(v));
            } else {
                data_bufs.push(None);
                lost_dd.push(dd);
            }
        }
        let read_parity = |opt_col: Option<u32>| -> Option<Vec<u8>> {
            let col = opt_col?;
            let mut v = vec![0u8; len];
            self.read_column_slice(slab_set_index, col, offset_in_slab, &mut v)
                .ok()
                .map(|()| v)
        };
        let p_buf = read_parity(row.p);
        let q_buf = read_parity(row.q);

        // Case 1: Single missing data column and P is readable -> XOR.
        if lost_dd.len() == 1 {
            if let Some(p) = p_buf {
                dst.copy_from_slice(&p);
                for b in data_bufs.iter().flatten() {
                    gf::xor_into(dst, b);
                }
                return Ok(());
            }
            // Case 2: Single missing data column + P lost, Q readable -> D_x = Q' / g^x.
            if let Some(mut qx) = q_buf {
                for (dd, opt_b) in data_bufs.iter().enumerate() {
                    if let Some(b) = opt_b {
                        gf::mul_xor_into(&mut qx, b, gf::exp(dd));
                    }
                }
                gf::scale(&mut qx, gf::inv(gf::exp(target_dd)));
                dst.copy_from_slice(&qx);
                return Ok(());
            }
        }

        // Case 3: Two missing data columns, both P and Q readable.
        if let ([x, y], Some(mut px), Some(mut qx)) = (lost_dd.as_slice(), p_buf, q_buf) {
            if *x == target_dd || *y == target_dd {
                let other = if *x == target_dd { *y } else { *x };
                for (dd, opt_b) in data_bufs.iter().enumerate() {
                    if let Some(b) = opt_b {
                        gf::xor_into(&mut px, b);
                        gf::mul_xor_into(&mut qx, b, gf::exp(dd));
                    }
                }
                let a = gf::exp(target_dd);
                let b = gf::exp(other);
                gf::scale(&mut px, b);
                gf::xor_into(&mut px, &qx);
                gf::scale(&mut px, gf::inv(a ^ b));
                dst.copy_from_slice(&px);
                return Ok(());
            }
        }

        Err(std::io::Error::other(format!(
            "dual-parity slab {slab_set_index} data column {target_dd} unrecoverable ({first_err})"
        )))
    }
}

impl BlockDevice for StorageSpaceDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let d_cols = u64::from(self.data_columns());
        let slab_size = self.space.slab_size;
        let interleave = self.space.interleave;
        let logical_slab_set_bytes = d_cols.saturating_mul(slab_size);
        let stripe_bytes = d_cols.saturating_mul(interleave);
        if logical_slab_set_bytes == 0 || stripe_bytes == 0 {
            return Err(std::io::Error::other("invalid Storage Space geometry"));
        }

        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let slab_set_index = pos / logical_slab_set_bytes;
            let offset_in_slab_set = pos % logical_slab_set_bytes;
            let stripe_row = offset_in_slab_set / stripe_bytes;
            let offset_in_stripe = offset_in_slab_set % stripe_bytes;
            let data_col = (offset_in_stripe / interleave) as usize;
            let offset_in_interleave = offset_in_stripe % interleave;
            let offset_in_slab = stripe_row * interleave + offset_in_interleave;

            let n = ((interleave - offset_in_interleave) as usize).min(want - done);
            let Some(dst) = buf.get_mut(done..done + n) else {
                break;
            };
            self.read_stripe_slice(slab_set_index, stripe_row, data_col, offset_in_slab, dst)?;
            done += n;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

// ------------------------------------------------------------------ Auto-assembly

/// One assembled Windows Storage Spaces virtual disk returned by
/// [`assemble_storage_spaces`].
#[derive(Debug, Clone)]
pub struct AssembledStorageSpace {
    /// Storage Pool GUID.
    pub pool_guid: String,
    /// Storage Pool friendly name (decoded from UTF-16BE).
    pub pool_name: String,
    /// Space (virtual disk) GUID.
    pub space_guid: String,
    /// Space friendly name (decoded from UTF-16BE).
    pub space_name: String,
    /// Parsed Space metadata record.
    pub space: SpaceRecord,
    /// Winning `SDBC` metadata generation number across all pool members.
    pub generation: u32,
    /// Physical drive GUIDs referenced by the pool that were not supplied.
    pub missing_drives: Vec<String>,
    /// Non-fatal warnings (stale `SDBC` generations, missing/degraded members, ...).
    pub warnings: Vec<String>,
    /// Readable virtual disk device, or why it could not be assembled.
    pub device: std::result::Result<Arc<dyn BlockDevice>, String>,
}

struct ProbedMember {
    header: SpaceDbHeader,
    part_dev: Arc<dyn BlockDevice>,
    best_sdbc: Option<SdbcHeader>,
}

/// Scans `devs` for Windows Storage Spaces members (either partition slices or whole GPT
/// disks), selects the freshest valid `SDBC` generation per pool, decodes all `SDBB`
/// records, and assembles every virtual disk found.
pub fn assemble_storage_spaces(devs: &[Arc<dyn BlockDevice>]) -> Vec<AssembledStorageSpace> {
    let mut pools: BTreeMap<[u8; 16], Vec<ProbedMember>> = BTreeMap::new();
    for dev in devs {
        let Some(part_dev) = resolve_member_partition(dev) else {
            continue;
        };
        let Some(header) = read_spacedb_header_direct(&*part_dev) else {
            continue;
        };
        let sdbcs = scan_sdbc_headers(&*part_dev, header.header_offset, &header.pool_guid_raw);
        let best_sdbc = sdbcs
            .iter()
            .filter(|s| s.checksum_ok)
            .max_by_key(|s| s.generation)
            .cloned()
            .or_else(|| sdbcs.into_iter().max_by_key(|s| s.generation));
        pools
            .entry(header.pool_guid_raw)
            .or_default()
            .push(ProbedMember {
                header,
                part_dev,
                best_sdbc,
            });
    }

    let mut assembled = Vec::new();
    for (pool_guid_raw, members) in pools {
        let pool_guid = uuid_text(&pool_guid_raw);
        let mut pool_warnings = Vec::new();

        // Pick the highest valid SDBC generation across all member disks in this pool.
        let winning = members
            .iter()
            .filter_map(|m| m.best_sdbc.as_ref().map(|s| (m, s)))
            .filter(|(_, s)| s.checksum_ok)
            .max_by_key(|(_, s)| s.generation)
            .or_else(|| {
                members
                    .iter()
                    .filter_map(|m| m.best_sdbc.as_ref().map(|s| (m, s)))
                    .max_by_key(|(_, s)| s.generation)
            });

        let Some((win_member, win_sdbc)) = winning else {
            continue;
        };
        if !win_sdbc.checksum_ok {
            pool_warnings.push(format!(
                "pool {pool_guid}: winning SDBC generation {} failed CRC-32 check",
                win_sdbc.generation
            ));
        }

        // Report stale member SDBC generations.
        for m in &members {
            if !m.header.checksum_ok {
                pool_warnings.push(format!(
                    "member disk {} SPACEDB header failed CRC-32 check",
                    m.header.disk_guid
                ));
            }
            if let Some(s) = &m.best_sdbc {
                if s.generation < win_sdbc.generation {
                    pool_warnings.push(format!(
                        "member disk {} has stale SDBC generation {} < {}",
                        m.header.disk_guid, s.generation, win_sdbc.generation
                    ));
                }
            }
        }

        let meta = read_sdbb_database(&*win_member.part_dev, win_sdbc);
        pool_warnings.extend(meta.warnings.iter().cloned());

        let pool_name = meta
            .pool
            .as_ref()
            .map(|p| p.friendly_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Pool-{}", pool_guid.get(..8).unwrap_or(&pool_guid)));

        // Match provided physical member devices to `drive_id` via `SPACEDB.disk_guid_raw`.
        let mut dev_by_guid: BTreeMap<[u8; 16], Arc<dyn BlockDevice>> = BTreeMap::new();
        for m in &members {
            dev_by_guid.insert(m.header.disk_guid_raw, m.part_dev.clone());
        }

        let mut drives_by_id: BTreeMap<u64, Arc<dyn BlockDevice>> = BTreeMap::new();
        let mut missing_drives = Vec::new();
        for drv in &meta.drives {
            if let Some(d) = dev_by_guid.get(&drv.drive_guid_raw) {
                drives_by_id.insert(drv.drive_id, d.clone());
            } else {
                missing_drives.push(drv.drive_guid.clone());
                pool_warnings.push(format!(
                    "physical drive {} (id {}) is missing from pool",
                    drv.drive_guid, drv.drive_id
                ));
            }
        }

        for space in meta.spaces {
            let mut warnings = pool_warnings.clone();
            let space_extents: Vec<SlabExtentRecord> = meta
                .extents
                .iter()
                .copied()
                .filter(|e| e.space_id == space.space_id)
                .collect();

            // Check if any allocated slabs reference missing drives.
            let missing_refs = space_extents
                .iter()
                .filter(|e| !drives_by_id.contains_key(&e.drive_id))
                .count();
            if missing_refs > 0 {
                warnings.push(format!(
                    "space \"{}\" is degraded: {missing_refs} slab extent(s) reference missing drive(s)",
                    space.friendly_name
                ));
            }

            let space_name = if space.friendly_name.is_empty() {
                format!("Space-{}", space.space_id)
            } else {
                space.friendly_name.clone()
            };
            let space_guid = space.space_guid.clone();
            let device =
                StorageSpaceDevice::new(space.clone(), &space_extents, drives_by_id.clone())
                    .map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
                    .map_err(|e| e.to_string());

            assembled.push(AssembledStorageSpace {
                pool_guid: pool_guid.clone(),
                pool_name: pool_name.clone(),
                space_guid,
                space_name,
                space,
                generation: win_sdbc.generation,
                missing_drives: missing_drives.clone(),
                warnings,
                device,
            });
        }
    }
    assembled
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    const KIB: usize = 1024;
    const MIB: usize = 1024 * 1024;

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        let mut out = vec![0u8; len];
        for b in &mut out {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        out
    }

    fn utf16be_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn build_spacedb_header(pool_guid: [u8; 16], disk_guid: [u8; 16]) -> Vec<u8> {
        let mut h = vec![0u8; 0x40];
        h[0x00..0x08].copy_from_slice(SPACEDB_SIGNATURE);
        h[0x08..0x0A].copy_from_slice(&1u16.to_be_bytes()); // P1 = 1 -> 0x10
        let len = h.len() as u16;
        h[0x0A..0x0C].copy_from_slice(&len.to_be_bytes());
        h[0x10..0x20].copy_from_slice(&pool_guid);
        h[0x20..0x30].copy_from_slice(&disk_guid);
        let crc = spacedb_crc32(&h).unwrap();
        h[0x0C..0x10].copy_from_slice(&crc.to_be_bytes());
        h
    }

    fn build_sdbc_header(
        pool_guid: [u8; 16],
        generation: u32,
        sdbb_start_units: u32,
        sdbb_len_units: u32,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 0x40];
        h[0x00..0x08].copy_from_slice(b"SDBC    ");
        h[0x08..0x0A].copy_from_slice(&1u16.to_be_bytes()); // P1 = 1 -> 0x10
        let len = h.len() as u16;
        h[0x0A..0x0C].copy_from_slice(&len.to_be_bytes());
        h[0x10..0x20].copy_from_slice(&pool_guid);
        h[0x20..0x24].copy_from_slice(&generation.to_be_bytes());
        h[0x24..0x28].copy_from_slice(&sdbb_start_units.to_be_bytes());
        h[0x28..0x2C].copy_from_slice(&sdbb_len_units.to_be_bytes());
        let crc = spacedb_crc32(&h).unwrap();
        h[0x0C..0x10].copy_from_slice(&crc.to_be_bytes());
        h
    }

    fn wrap_sdbr(rec_type: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + body.len());
        out.extend_from_slice(SDBR_SIGNATURE);
        out.extend_from_slice(&rec_type.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // version 1
        out.extend_from_slice(&0u32.to_be_bytes()); // flags
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn encode_pool_record(
        pool_id: u64,
        pool_guid: [u8; 16],
        slab_size: u64,
        name: &str,
    ) -> Vec<u8> {
        let name_b = utf16be_bytes(name);
        let mut b = Vec::new();
        b.extend_from_slice(&pool_id.to_be_bytes());
        b.extend_from_slice(&pool_guid);
        b.extend_from_slice(&slab_size.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
        b.extend_from_slice(&name_b);
        wrap_sdbr(1, &b)
    }

    fn encode_drive_record(
        drive_id: u64,
        drive_guid: [u8; 16],
        capacity: u64,
        name: &str,
    ) -> Vec<u8> {
        let name_b = utf16be_bytes(name);
        let mut b = Vec::new();
        b.extend_from_slice(&drive_id.to_be_bytes());
        b.extend_from_slice(&drive_guid);
        b.extend_from_slice(&capacity.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
        b.extend_from_slice(&name_b);
        wrap_sdbr(2, &b)
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_space_record(
        space_id: u64,
        space_guid: [u8; 16],
        virtual_size: u64,
        slab_size: u64,
        interleave: u32,
        columns: u16,
        copies: u16,
        thin: bool,
        resiliency_code: u8,
        parity_cols: u8,
        parity_layout_code: u8,
        name: &str,
    ) -> Vec<u8> {
        let name_b = utf16be_bytes(name);
        let mut b = Vec::new();
        b.extend_from_slice(&space_id.to_be_bytes());
        b.extend_from_slice(&space_guid);
        b.extend_from_slice(&virtual_size.to_be_bytes());
        b.extend_from_slice(&slab_size.to_be_bytes());
        b.extend_from_slice(&interleave.to_be_bytes());
        b.extend_from_slice(&columns.to_be_bytes());
        b.extend_from_slice(&copies.to_be_bytes());
        b.push(u8::from(thin));
        b.push(resiliency_code);
        b.push(parity_cols);
        b.push(parity_layout_code);
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
        b.extend_from_slice(&name_b);
        wrap_sdbr(3, &b)
    }

    fn encode_extent_record(
        space_id: u64,
        slab_number: u64,
        column_index: u32,
        copy_index: u32,
        drive_id: u64,
        physical_offset: u64,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&space_id.to_be_bytes());
        b.extend_from_slice(&slab_number.to_be_bytes());
        b.extend_from_slice(&column_index.to_be_bytes());
        b.extend_from_slice(&copy_index.to_be_bytes());
        b.extend_from_slice(&drive_id.to_be_bytes());
        b.extend_from_slice(&physical_offset.to_be_bytes());
        wrap_sdbr(4, &b)
    }

    /// Packs logical records into chained 64-byte `SDBB` blocks starting at block index 8.
    fn pack_sdbb_blocks(records: &[Vec<u8>]) -> (Vec<u8>, u32) {
        let mut out = Vec::new();
        let mut next_block_idx = 8u32;
        for rec in records {
            let chunks: Vec<&[u8]> = rec.chunks(SDBB_PAYLOAD_SIZE).collect();
            let chain_len = chunks.len() as u16;
            let chain_head = next_block_idx;
            for (pos, chunk) in chunks.iter().enumerate() {
                let mut blk = [0u8; SDBB_BLOCK_SIZE];
                blk[0x00..0x04].copy_from_slice(SDBB_SIGNATURE);
                blk[0x04..0x08].copy_from_slice(&next_block_idx.to_be_bytes());
                blk[0x08..0x0C].copy_from_slice(&chain_head.to_be_bytes());
                blk[0x0C..0x0E].copy_from_slice(&(pos as u16).to_be_bytes());
                blk[0x0E..0x10].copy_from_slice(&chain_len.to_be_bytes());
                blk[0x10..0x10 + chunk.len()].copy_from_slice(chunk);
                out.extend_from_slice(&blk);
                next_block_idx += 1;
            }
        }
        // Append one free/unused SDBB block (`chain_head == 0`).
        let mut free = [0u8; SDBB_BLOCK_SIZE];
        free[0x00..0x04].copy_from_slice(SDBB_SIGNATURE);
        free[0x04..0x08].copy_from_slice(&next_block_idx.to_be_bytes());
        out.extend_from_slice(&free);
        let total_blocks = (out.len() / SDBB_BLOCK_SIZE) as u32;
        (out, total_blocks)
    }

    fn write_metadata(
        disk: &mut [u8],
        pool_guid: [u8; 16],
        disk_guid: [u8; 16],
        sdbc_off: usize,
        generation: u32,
        records: &[Vec<u8>],
    ) {
        let hdr = build_spacedb_header(pool_guid, disk_guid);
        disk[0..hdr.len()].copy_from_slice(&hdr);
        let (sdbb, block_count) = pack_sdbb_blocks(records);
        let sdbc = build_sdbc_header(pool_guid, generation, 8, block_count);
        disk[sdbc_off..sdbc_off + sdbc.len()].copy_from_slice(&sdbc);
        let sdbb_off = sdbc_off + 0x200;
        disk[sdbb_off..sdbb_off + sdbb.len()].copy_from_slice(&sdbb);
    }

    fn read_all(dev: &dyn BlockDevice) -> Vec<u8> {
        let mut out = vec![0u8; dev.len() as usize];
        dev.read_exact_at(0, &mut out).unwrap();
        out
    }

    fn read_ragged(dev: &dyn BlockDevice) -> Vec<u8> {
        let mut out = vec![0u8; dev.len() as usize];
        let mut pos = 0usize;
        let mut step = 13usize;
        while pos < out.len() {
            let n = step.min(out.len() - pos);
            dev.read_exact_at(pos as u64, &mut out[pos..pos + n])
                .unwrap();
            pos += n;
            step = (step * 11 + 7) % 19_997 + 1;
        }
        out
    }

    #[test]
    fn spacedb_simple_two_column_and_utf16be_names() {
        let pool_guid = [0x11; 16];
        let g0 = [0x21; 16];
        let g1 = [0x22; 16];
        let sp_guid = [0x31; 16];
        let slab = 256 * KIB;
        let il = 16 * KIB;
        let data_base = 128 * KIB;
        let logical = pattern(2 * slab, 101); // 1 slab set across 2 columns

        let mut d0 = vec![0u8; MIB];
        let mut d1 = vec![0u8; MIB];
        // Stripe across 2 columns.
        for (idx, chunk) in logical.chunks(il).enumerate() {
            let col = idx % 2;
            let row = idx / 2;
            let off = data_base + row * il;
            if col == 0 {
                d0[off..off + chunk.len()].copy_from_slice(chunk);
            } else {
                d1[off..off + chunk.len()].copy_from_slice(chunk);
            }
        }

        let long_name = "Données Production — 日本語 Storage Space (Multi-Block SDBB Chain)";
        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "StoragePool-α"),
            encode_drive_record(10, g0, MIB as u64, "NVMe-0"),
            encode_drive_record(11, g1, MIB as u64, "NVMe-1"),
            encode_space_record(
                100,
                sp_guid,
                logical.len() as u64,
                slab as u64,
                il as u32,
                2,
                1,
                false,
                0, // Simple
                0,
                0,
                long_name,
            ),
            encode_extent_record(100, 0, 0, 0, 10, data_base as u64),
            encode_extent_record(100, 0, 1, 0, 11, data_base as u64),
        ];
        // Write stale generation 2 at 0x1000 and fresher generation 9 at 0x4000 on d0.
        write_metadata(&mut d0, pool_guid, g0, 0x1000, 2, &records[..1]);
        write_metadata(&mut d0, pool_guid, g0, 0x4000, 9, &records);
        // Write generation 5 on d1 (stale relative to d0's gen 9).
        write_metadata(&mut d1, pool_guid, g1, 0x1000, 5, &records);

        let devs: Vec<Arc<dyn BlockDevice>> = vec![
            Arc::new(MemoryBlockDevice::new(d0)),
            Arc::new(MemoryBlockDevice::new(d1)),
        ];
        assert!(is_storage_spaces_member(&*devs[0]));
        let spaces = assemble_storage_spaces(&devs);
        assert_eq!(spaces.len(), 1);
        let sp = &spaces[0];
        assert_eq!(sp.pool_name, "StoragePool-α");
        assert_eq!(sp.space_name, long_name);
        assert_eq!(sp.generation, 9);
        assert!(sp.missing_drives.is_empty());
        assert!(sp.warnings.iter().any(|w| w.contains("stale SDBC")));
        let dev = sp.device.as_ref().unwrap();
        assert_eq!(read_ragged(&**dev), logical);
    }

    #[test]
    fn spacedb_two_way_mirror_healthy_and_degraded() {
        let pool_guid = [0x44; 16];
        let g0 = [0x41; 16];
        let g1 = [0x42; 16];
        let sp_guid = [0x49; 16];
        let slab = 128 * KIB;
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let logical = pattern(slab, 202);

        let mut d0 = vec![0u8; MIB];
        let mut d1 = vec![0u8; MIB];
        d0[data_base..data_base + slab].copy_from_slice(&logical);
        d1[data_base..data_base + slab].copy_from_slice(&logical);

        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "MirrorPool"),
            encode_drive_record(1, g0, MIB as u64, "DiskA"),
            encode_drive_record(2, g1, MIB as u64, "DiskB"),
            encode_space_record(
                200,
                sp_guid,
                slab as u64,
                slab as u64,
                il as u32,
                1,
                2,
                false,
                1, // Mirror
                0,
                0,
                "MirrorVol",
            ),
            encode_extent_record(200, 0, 0, 0, 1, data_base as u64),
            encode_extent_record(200, 0, 0, 1, 2, data_base as u64),
        ];
        write_metadata(&mut d0, pool_guid, g0, 0x1000, 12, &records);
        write_metadata(&mut d1, pool_guid, g1, 0x1000, 12, &records);

        let dev0: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(d0));
        let dev1: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(d1));

        // Healthy (both disks present).
        let healthy = assemble_storage_spaces(&[dev0.clone(), dev1.clone()]);
        assert_eq!(healthy.len(), 1);
        assert!(healthy[0].missing_drives.is_empty());
        assert_eq!(read_all(&**healthy[0].device.as_ref().unwrap()), logical);

        // Degraded: primary copy disk (d0) missing -> transparently fails over to copy 1 (d1).
        let degraded = assemble_storage_spaces(std::slice::from_ref(&dev1));
        assert_eq!(degraded.len(), 1);
        assert_eq!(degraded[0].missing_drives.len(), 1);
        assert!(degraded[0].warnings.iter().any(|w| w.contains("degraded")));
        assert_eq!(
            read_ragged(&**degraded[0].device.as_ref().unwrap()),
            logical
        );

        // Transparent I/O error failover: copy 0 is present but has a bad sector range ->
        // fails over to copy 1 without failing the read.
        struct BadRangeDev {
            inner: Arc<dyn BlockDevice>,
            bad: std::ops::Range<u64>,
        }
        impl BlockDevice for BadRangeDev {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
                let end = offset + buf.len() as u64;
                if offset < self.bad.end && self.bad.start < end {
                    return Err(std::io::Error::other("simulated bad sector"));
                }
                self.inner.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.inner.len()
            }
        }
        let flaky0: Arc<dyn BlockDevice> = Arc::new(BadRangeDev {
            inner: dev0,
            bad: (data_base as u64 + 4096)..(data_base as u64 + 12_288),
        });
        let failover = assemble_storage_spaces(&[flaky0, dev1]);
        assert_eq!(failover.len(), 1);
        assert_eq!(
            read_ragged(&**failover[0].device.as_ref().unwrap()),
            logical
        );
    }

    #[test]
    fn spacedb_backup_header_at_0x4000_fallback() {
        let pool_guid = [0x88; 16];
        let disk_guid = [0x89; 16];
        let mut disk = vec![0u8; 256 * KIB];
        let hdr = build_spacedb_header(pool_guid, disk_guid);
        // Primary offset 0x0000 is zeroed; backup SPACEDB sits at 0x4000.
        disk[0x4000..0x4000 + hdr.len()].copy_from_slice(&hdr);
        let dev = MemoryBlockDevice::new(disk);
        assert!(is_storage_spaces_member(&dev));
        let parsed = read_spacedb_header(&dev).unwrap();
        assert!(parsed.checksum_ok);
        assert_eq!(parsed.header_offset, 0x4000);
        assert_eq!(parsed.pool_guid_raw, pool_guid);
        assert_eq!(parsed.disk_guid_raw, disk_guid);
    }

    #[test]
    fn spacedb_three_column_single_parity_healthy_and_degraded() {
        let pool_guid = [0x55; 16];
        let guids = [[0x51; 16], [0x52; 16], [0x53; 16]];
        let sp_guid = [0x59; 16];
        let slab = 96 * KIB; // 6 stripes of 16 KiB per column
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let c = 3usize;
        let d_cols = 2usize;
        let logical = pattern(d_cols * slab, 303);

        let mut disks = vec![vec![0u8; MIB]; c];
        let num_stripes = slab / il;
        for row in 0..num_stripes {
            let parity_col = (c - 1) - (row % c);
            let mut parity_buf = vec![0u8; il];
            for dd in 0..d_cols {
                let phys_col = (parity_col + 1 + dd) % c;
                let src_off = (row * d_cols + dd) * il;
                let src = &logical[src_off..src_off + il];
                let dst_off = data_base + row * il;
                disks[phys_col][dst_off..dst_off + il].copy_from_slice(src);
                gf::xor_into(&mut parity_buf, src);
            }
            let p_off = data_base + row * il;
            disks[parity_col][p_off..p_off + il].copy_from_slice(&parity_buf);
        }

        let mut records = vec![encode_pool_record(1, pool_guid, slab as u64, "ParityPool")];
        for (i, g) in guids.iter().enumerate() {
            records.push(encode_drive_record(
                (i + 1) as u64,
                *g,
                MIB as u64,
                &format!("Drive{i}"),
            ));
        }
        records.push(encode_space_record(
            300,
            sp_guid,
            logical.len() as u64,
            slab as u64,
            il as u32,
            c as u16,
            1,
            false,
            2, // Single Parity
            1,
            0, // LeftSymmetric
            "ParitySpace",
        ));
        for col in 0..c {
            records.push(encode_extent_record(
                300,
                0,
                col as u32,
                0,
                (col + 1) as u64,
                data_base as u64,
            ));
        }
        for (i, disk) in disks.iter_mut().enumerate() {
            write_metadata(disk, pool_guid, guids[i], 0x1000, 7, &records);
        }
        let devs: Vec<Arc<dyn BlockDevice>> = disks
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();

        // Healthy.
        let healthy = assemble_storage_spaces(&devs);
        assert_eq!(healthy.len(), 1);
        assert_eq!(read_all(&**healthy[0].device.as_ref().unwrap()), logical);

        // Degraded: lose each disk in turn and verify full XOR reconstruction.
        for missing in 0..c {
            let subset: Vec<Arc<dyn BlockDevice>> = devs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, d)| d.clone())
                .collect();
            let deg = assemble_storage_spaces(&subset);
            assert_eq!(deg.len(), 1);
            assert_eq!(deg[0].missing_drives.len(), 1);
            assert_eq!(
                read_ragged(&**deg[0].device.as_ref().unwrap()),
                logical,
                "failed reconstructing with disk {missing} missing"
            );
        }
    }

    #[test]
    fn spacedb_four_column_dual_parity_two_disks_missing() {
        let pool_guid = [0x66; 16];
        let guids = [[0x61; 16], [0x62; 16], [0x63; 16], [0x64; 16]];
        let sp_guid = [0x69; 16];
        let slab = 64 * KIB; // 4 stripes of 16 KiB per column
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let c = 4usize;
        let d_cols = 2usize;
        let logical = pattern(d_cols * slab, 404);

        let mut disks = vec![vec![0u8; MIB]; c];
        let num_stripes = slab / il;
        for row in 0..num_stripes {
            let p_col = (c - 2 + c - (row % c)) % c;
            let q_col = (p_col + 1) % c;
            let mut p_buf = vec![0u8; il];
            let mut q_buf = vec![0u8; il];
            for dd in 0..d_cols {
                let phys_col = (q_col + 1 + dd) % c;
                let src = &logical[(row * d_cols + dd) * il..(row * d_cols + dd + 1) * il];
                let off = data_base + row * il;
                disks[phys_col][off..off + il].copy_from_slice(src);
                gf::xor_into(&mut p_buf, src);
                gf::mul_xor_into(&mut q_buf, src, gf::exp(dd));
            }
            let off = data_base + row * il;
            disks[p_col][off..off + il].copy_from_slice(&p_buf);
            disks[q_col][off..off + il].copy_from_slice(&q_buf);
        }

        let mut records = vec![encode_pool_record(1, pool_guid, slab as u64, "DualPool")];
        for (i, g) in guids.iter().enumerate() {
            records.push(encode_drive_record((i + 1) as u64, *g, MIB as u64, ""));
        }
        records.push(encode_space_record(
            400,
            sp_guid,
            logical.len() as u64,
            slab as u64,
            il as u32,
            c as u16,
            1,
            false,
            3, // Dual Parity
            2,
            0, // LeftSymmetric
            "DualParityVol",
        ));
        for col in 0..c {
            records.push(encode_extent_record(
                400,
                0,
                col as u32,
                0,
                (col + 1) as u64,
                data_base as u64,
            ));
        }
        for (i, disk) in disks.iter_mut().enumerate() {
            write_metadata(disk, pool_guid, guids[i], 0x1000, 1, &records);
        }
        let devs: Vec<Arc<dyn BlockDevice>> = disks
            .into_iter()
            .map(|d| Arc::new(MemoryBlockDevice::new(d)) as Arc<dyn BlockDevice>)
            .collect();

        // Lose every possible pair of 2 disks (6 combinations) and verify exact GF(2^8) recovery!
        for a in 0..c {
            for b in (a + 1)..c {
                let subset: Vec<Arc<dyn BlockDevice>> = devs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != a && *i != b)
                    .map(|(_, d)| d.clone())
                    .collect();
                let deg = assemble_storage_spaces(&subset);
                assert_eq!(deg.len(), 1);
                assert_eq!(deg[0].missing_drives.len(), 2);
                assert_eq!(
                    read_ragged(&**deg[0].device.as_ref().unwrap()),
                    logical,
                    "dual parity failed with disks {a} and {b} missing"
                );
            }
        }
    }

    #[test]
    fn spacedb_thin_provisioned_sparse_slabs_and_gpt_disk() {
        let pool_guid = [0x77; 16];
        let g0 = [0x71; 16];
        let sp_guid = [0x79; 16];
        let slab = 64 * KIB;
        let il = 16 * KIB;
        let part_lba = 34u64;
        let part_off = (part_lba * 512) as usize;
        let part_len = MIB;
        let mut raw_disk = vec![0u8; part_off + part_len + 34 * 512];

        // Write a GPT header + Storage Spaces partition entry on the raw whole disk.
        let gpt = 512usize;
        raw_disk[gpt..gpt + 8].copy_from_slice(b"EFI PART");
        raw_disk[gpt + 72..gpt + 80].copy_from_slice(&2u64.to_le_bytes());
        raw_disk[gpt + 80..gpt + 84].copy_from_slice(&128u32.to_le_bytes());
        raw_disk[gpt + 84..gpt + 88].copy_from_slice(&128u32.to_le_bytes());
        let entry = 2 * 512;
        raw_disk[entry..entry + 16].copy_from_slice(&GPT_STORAGE_SPACES_TYPE);
        raw_disk[entry + 32..entry + 40].copy_from_slice(&part_lba.to_le_bytes());
        let last_lba = part_lba + (part_len as u64 / 512) - 1;
        raw_disk[entry + 40..entry + 48].copy_from_slice(&last_lba.to_le_bytes());

        // Allocate slab 0 and slab 2, leaving slab 1 unallocated (thin sparse hole).
        let slab0_data = pattern(slab, 501);
        let slab2_data = pattern(slab, 502);
        let data_base = 64 * KIB;
        let part = &mut raw_disk[part_off..part_off + part_len];
        part[data_base..data_base + slab].copy_from_slice(&slab0_data);
        part[data_base + slab..data_base + 2 * slab].copy_from_slice(&slab2_data);

        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "ThinPool"),
            encode_drive_record(1, g0, part_len as u64, "ThinDisk"),
            encode_space_record(
                500,
                sp_guid,
                (3 * slab) as u64,
                slab as u64,
                il as u32,
                1,
                1,
                true, // Thin
                0,    // Simple
                0,
                0,
                "ThinSparseVol",
            ),
            encode_extent_record(500, 0, 0, 0, 1, data_base as u64),
            // slab 1 intentionally unallocated!
            encode_extent_record(500, 2, 0, 0, 1, (data_base + slab) as u64),
        ];
        write_metadata(part, pool_guid, g0, 0x1000, 3, &records);

        let disk_dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(raw_disk));
        assert!(is_storage_spaces_member(&*disk_dev));
        let assembled = assemble_storage_spaces(&[disk_dev]);
        assert_eq!(assembled.len(), 1);
        assert_eq!(assembled[0].space.provisioning, ProvisioningType::Thin);
        let dev = assembled[0].device.as_ref().unwrap();
        let got = read_ragged(&**dev);
        assert_eq!(&got[0..slab], &slab0_data[..]);
        assert!(got[slab..2 * slab].iter().all(|&b| b == 0));
        assert_eq!(&got[2 * slab..3 * slab], &slab2_data[..]);
    }
}
