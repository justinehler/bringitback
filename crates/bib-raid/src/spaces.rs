//! Windows Storage Spaces (`SPACEDB` / `SDBC` / `SDBB`).
//!
//! Each pool member holds one or more GPT partitions of type
//! [`STORAGE_SPACES_PARTITION_TYPE`] (`E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`) carrying
//! big-endian `spaceport.sys` metadata structures:
//!
//! * **`SPACEDB `** header (offset `0x0000`, with backups at `0x4000`, `0x400000`, and
//!   near partition/metadata end): paragraph pointer `P1` (`+0x08`), byte length (`+0x0A`),
//!   IEEE CRC-32 (`+0x0C`), Pool GUID (`P1*0x10 + 0x00`), and Physical Disk GUID
//!   (`P1*0x10 + 0x10`).
//! * **`SDBC    `** database control header (offset `0x1000` and rotating metadata slots
//!   across the up-to-256 MiB metadata slab): paragraph pointer `P1` (`+0x08`), byte
//!   length (`+0x0A`), header CRC-32 (`+0x0C`), Pool GUID (`P1*0x10 + 0x00`), `SDBB`
//!   start in 64-byte units `V1` (`+0x14`), `SDBB` length in 64-byte units `V2` (`+0x18`),
//!   64-bit big-endian command serial numbers `V3`/`V4` (`+0x28`/`+0x30`), and `SDBB`
//!   table CRC-32 `V5` (`+0x3C`).
//! * **`SDBB`** chained 64-byte metadata blocks (`SDBC + V1 * 0x40`, typically
//!   `SDBC + 0x200`): reassembled by `(chain_head, chain_pos, chain_len)` into logical
//!   `spaceport.sys` variable-length records: Pool (`0x01`), Physical Drive (`0x02`),
//!   Virtual Disk / Space (`0x03`, with 1-based `ProvisioningType`: `1 = Thin, 2 = Fixed`
//!   and 1-based `Resiliency`: `1 = Simple, 2 = Mirror, 3 = Parity`), and Slab Extent
//!   Allocation (`0x04`), using big-endian integers and UTF-16BE NUL-terminated names.
//!
//! [`assemble_storage_spaces`] inspects all Storage Spaces partitions across supplied
//! member devices, ranks `SDBC` copies by descending 64-bit command serial number (falling
//! back to the next healthy member if the freshest `SDBB` is corrupt or unreadable),
//! decodes all virtual disks and slab extents, and returns readable [`StorageSpaceDevice`]
//! instances supporting Simple, 2/3-way Mirror (with transparent failover), Single Parity
//! (RAID-5 XOR reconstruction), Dual Parity (RAID-6 GF(2^8) P+Q reconstruction), and
//! thin-provisioned sparse slabs (while failing on missing slabs for fixed spaces).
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

/// Default slab size (256 MiB).
pub const DEFAULT_SLAB_SIZE: u64 = 256 << 20;
/// Default interleave (256 KiB).
pub const DEFAULT_INTERLEAVE: u64 = 256 << 10;

/// Size of a single `SDBB` block in bytes.
const SDBB_BLOCK_SIZE: usize = 64;
/// Payload bytes carried by one `SDBB` block.
const SDBB_PAYLOAD_SIZE: usize = 48;
/// Default byte offset from `SDBC` to the start of the `SDBB` array (`8 * 0x40`).
const DEFAULT_SDBB_OFFSET: u64 = 0x200;
/// Maximum `SDBB` blocks parsed from one database (65,536 * 64B = 4 MiB).
const MAX_SDBB_BLOCKS: usize = 65_536;
/// Maximum blocks in one `SDBB` record chain (256 * 48B = 12 KiB).
const MAX_CHAIN_LEN: usize = 256;
/// Maximum logical records decoded from one `SDBB` database.
const MAX_RECORDS: usize = 16_384;
/// Maximum columns in one Storage Space.
const MAX_COLUMNS: u16 = 256;
/// Maximum Storage Spaces pool metadata region size (256 MiB = Slab 0).
const MAX_METADATA_REGION_BYTES: u64 = 256 << 20;
/// Primary metadata scan window at the start of the partition (1 MiB).
const PRIMARY_SDBC_SCAN_BYTES: usize = 1 << 20;
/// Secondary backup window scan size (512 KiB).
const BACKUP_SDBC_SCAN_BYTES: usize = 512 << 10;
/// Minimum valid byte offset for a physical data slab (above `SPACEDB`/`SDBC`/`SDBB`).
const MIN_DIRECT_SLAB_BYTE_OFFSET: u64 = 0x1_0000;
/// Candidate primary/backup `SPACEDB ` offsets near the start of the partition.
const SPACEDB_FIXED_OFFSETS: [u64; 4] = [0x0000, 0x4000, 0x40_0000, 0x0FFF_C000];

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
    /// Format version / paragraph indicator at `+0x08` (`1` = Win8, `2` = Win8.1, `3` = Win10/11/Server 2016–2025).
    pub version: u16,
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
    /// Monotonic 64-bit update generation (`max(V3, V4)` command serial number).
    pub generation: u64,
    /// Primary 64-bit command serial number (`V3` at `guid_off + 0x28`).
    pub command_serial_v3: u64,
    /// Secondary 64-bit command serial number (`V4` at `guid_off + 0x30`).
    pub command_serial_v4: u64,
    /// Expected IEEE 802.3 CRC-32 of the `SDBB` table (`V5` at `guid_off + 0x3C`).
    pub sdbb_crc32: u32,
    /// Byte offset of the `SDBB` table within the partition.
    pub sdbb_offset: u64,
    /// Number of 64-byte `SDBB` blocks in the table (`V2`, 0 if inferred dynamically).
    pub sdbb_block_count: u32,
    /// Whether the `SDBC` header IEEE 802.3 CRC-32 checksum matched.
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
    /// Pool metadata version / command serial number.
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
    /// Operational status code (`0` = current/healthy).
    pub status: u32,
    /// Drive flags (usage and media type).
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
    /// Whether the `SDBB` table IEEE 802.3 CRC-32 matched `SdbcHeader::sdbb_crc32`
    /// (`true` when `sdbb_crc32 == 0` and blocks were read without I/O error).
    pub sdbb_checksum_ok: bool,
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
        let n_u32 = u32::try_from(n).map_err(|_| {
            RaidError::InvalidGeometry(format!("slab group {gi} has too many columns"))
        })?;
        // Each column: the first copy, or a RAID 1 of all copies.
        let mut cols: Vec<Option<RaidMember>> = Vec::with_capacity(n);
        for copies in &g.columns {
            let devs: Vec<Option<RaidMember>> = copies
                .iter()
                .map(|c| open_slab(c).map(|d| RaidMember::new(d, 0)))
                .collect();
            let col: Option<Arc<dyn BlockDevice>> = match (layout.resiliency, devs.len()) {
                (Resiliency::Mirror, k) if k > 1 => {
                    let k_u32 = u32::try_from(k).map_err(|_| {
                        RaidError::InvalidGeometry(format!("slab group {gi} has too many copies"))
                    })?;
                    let geom = RaidGeometry::new(RaidLevel::Raid1, k_u32, 0).with_member_size(slab);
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
        let geom = RaidGeometry::new(level, n_u32, chunk)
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
        logical = logical
            .checked_add(len)
            .ok_or_else(|| RaidError::InvalidGeometry("logical device size overflow".into()))?;
    }
    LinearDevice::new(extents)
}

// ------------------------------------------------------------------ SPACEDB / SDBC / SDBB parsing

/// Computes the Windows `RtlComputeCrc32(0, ...)` (IEEE 802.3 CRC-32) of a `SPACEDB` or
/// `SDBC` header with the embedded CRC field (`0x0C..0x10`) zeroed.
fn spacedb_crc32(buf: &[u8]) -> Option<u32> {
    let mut copy = buf.to_vec();
    copy.get_mut(0x0C..0x10)?.fill(0);
    Some(crc32_ieee(&copy))
}

/// Builds the list of candidate `SPACEDB ` header offsets for a partition of length `len`.
fn spacedb_candidate_offsets(dev_len: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut push_unique = |off: u64| {
        if off < dev_len && !out.contains(&off) {
            out.push(off);
        }
    };
    for off in SPACEDB_FIXED_OFFSETS {
        push_unique(off);
    }
    // End-of-partition backup header slots (16 KiB / 4 KiB / 512 B before end).
    for tail in [0x4000u64, 0x1000, 0x200] {
        if let Some(off) = dev_len.checked_sub(tail) {
            push_unique(off);
        }
    }
    out
}

/// Resolves the byte offset of `pool_guid` inside a `SPACEDB ` header from the
/// big-endian `u16` at `+0x08` (version/paragraph indicator).
///
/// Windows 8/2012 (`1` -> `0x10`) and Windows 8.1/2012 R2 (`2` -> `0x20`) match
/// `val * 0x10`; Windows 10/11 and Server 2016–2025 write version `3` at `+0x08`
/// while keeping `pool_guid` at `0x20` and `disk_guid` at `0x30` (after an 8-byte
/// sequence and 8-byte FILETIME at `0x10..0x20`).
fn spacedb_guid_offset(ver_or_para: usize) -> Option<usize> {
    match ver_or_para {
        1 => Some(0x10),
        2 | 3 => Some(0x20),
        p => p.checked_mul(0x10),
    }
}

fn parse_spacedb_header_at(dev: &dyn BlockDevice, offset: u64) -> Option<SpaceDbHeader> {
    let prefix = read_vec(dev, offset, 16).ok()?;
    if prefix.get(..8)? != SPACEDB_SIGNATURE {
        return None;
    }
    let ver_u16 = be16(&prefix, 0x08)?;
    let ver_or_para = usize::from(ver_u16);
    let struct_len = be16(&prefix, 0x0A)?;
    let stored_crc = be32(&prefix, 0x0C)?;
    let guid_off = spacedb_guid_offset(ver_or_para)?;
    let len = usize::from(struct_len);
    if guid_off < 0x10 || len > 4096 || guid_off.checked_add(0x20)? > len {
        return None;
    }
    let full = read_vec(dev, offset, len).ok()?;
    let checksum_ok = spacedb_crc32(&full) == Some(stored_crc);
    let pool_guid_raw = array::<16>(&full, guid_off)?;
    let disk_guid_raw = array::<16>(&full, guid_off.checked_add(0x10)?)?;
    Some(SpaceDbHeader {
        header_offset: offset,
        version: ver_u16,
        struct_length: struct_len,
        pool_guid: uuid_text(&pool_guid_raw),
        disk_guid: uuid_text(&disk_guid_raw),
        pool_guid_raw,
        disk_guid_raw,
        checksum_ok,
    })
}

/// Extracts any plausible 512-byte-aligned metadata offsets embedded in the trailing fields
/// of a `SPACEDB ` header (after Pool GUID + Disk GUID).
fn extract_spacedb_hint_offsets(dev: &dyn BlockDevice, hdr: &SpaceDbHeader) -> Vec<u64> {
    let mut hints = Vec::new();
    let len = usize::from(hdr.struct_length);
    if !(0x38..=4096).contains(&len) {
        return hints;
    }
    let Ok(full) = read_vec(dev, hdr.header_offset, len) else {
        return hints;
    };
    let Some(ver_or_para) = be16(&full, 0x08).map(usize::from) else {
        return hints;
    };
    let Some(tail_start) = spacedb_guid_offset(ver_or_para).and_then(|g| g.checked_add(0x20))
    else {
        return hints;
    };
    let limit = dev.len().min(MAX_METADATA_REGION_BYTES);
    let mut pos = tail_start;
    while let Some(end) = pos.checked_add(8) {
        if end > full.len() {
            break;
        }
        if let Some(val) = be64(&full, pos) {
            // Accept direct byte offsets aligned to 512 bytes within the metadata region.
            if val >= 0x1000 && val < limit && val.is_multiple_of(512) {
                hints.push(val);
            }
            // Also accept 512-byte sector offsets if they map within the metadata region.
            if let Some(byte_off) = val.checked_mul(512) {
                if byte_off >= 0x1000 && byte_off < limit && val >= 8 {
                    hints.push(byte_off);
                }
            }
        }
        let Some(next) = pos.checked_add(8) else {
            break;
        };
        pos = next;
    }
    hints
}

/// Locates ALL GPT partitions with the Storage Spaces type GUID, returning
/// `(byte_offset, byte_len)` pairs.
fn find_gpt_storage_spaces_partitions(dev: &dyn BlockDevice) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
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
                let Some(off) = first.checked_mul(ss) else {
                    continue;
                };
                let Some(len) = last
                    .checked_sub(first)
                    .and_then(|d| d.checked_add(1))
                    .and_then(|n| n.checked_mul(ss))
                else {
                    continue;
                };
                if off.checked_add(len).is_some_and(|end| end <= dev.len())
                    && seen.insert((off, len))
                {
                    found.push((off, len));
                }
            }
        }
    }
    found
}

/// Resolves all Storage Spaces partition devices from `dev`: returns `[dev]` directly if it
/// carries a `SPACEDB ` header, or slices out EVERY Storage Spaces GPT partition on `dev`
/// that contains a `SPACEDB ` header.
fn resolve_member_partitions(dev: &Arc<dyn BlockDevice>) -> Vec<Arc<dyn BlockDevice>> {
    if read_spacedb_header_direct(&**dev).is_some() {
        return vec![dev.clone()];
    }
    let mut parts = Vec::new();
    for (off, len) in find_gpt_storage_spaces_partitions(&**dev) {
        let part: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(dev.clone(), off, len));
        if read_spacedb_header_direct(&*part).is_some() {
            parts.push(part);
        }
    }
    parts
}

fn read_spacedb_header_direct(dev: &dyn BlockDevice) -> Option<SpaceDbHeader> {
    let mut fallback: Option<SpaceDbHeader> = None;
    for off in spacedb_candidate_offsets(dev.len()) {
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
/// containing one or more Storage Spaces partitions), checking primary and backup header
/// offsets across every Storage Spaces partition.
pub fn read_spacedb_header(dev: &dyn BlockDevice) -> Option<SpaceDbHeader> {
    if let Some(hdr) = read_spacedb_header_direct(dev) {
        return Some(hdr);
    }
    let mut fallback: Option<SpaceDbHeader> = None;
    for (off, len) in find_gpt_storage_spaces_partitions(dev) {
        if off.checked_add(len).is_none_or(|end| end > dev.len()) {
            continue;
        }
        for rel in spacedb_candidate_offsets(len) {
            let Some(abs) = off.checked_add(rel) else {
                continue;
            };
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
    }
    fallback
}

fn parse_sdbc_at(dev: &dyn BlockDevice, offset: u64) -> Option<SdbcHeader> {
    let prefix = read_vec(dev, offset, 16).ok()?;
    if prefix.get(..4)? != SDBC_SIGNATURE {
        return None;
    }
    // Bytes 4..8 are ASCII spaces (`"SDBC    "`) or NUL padding.
    if !prefix.get(4..8)?.iter().all(|&b| b == b' ' || b == 0) {
        return None;
    }
    let guid_para = usize::from(be16(&prefix, 0x08)?);
    let struct_len = be16(&prefix, 0x0A)?;
    let stored_crc = be32(&prefix, 0x0C)?;
    let guid_off = guid_para.checked_mul(0x10)?;
    let len = usize::from(struct_len);
    // Real `spaceport.sys` SDBC carries Pool GUID (+0x00), V1 (+0x14), V2 (+0x18),
    // V3 (+0x28), V4 (+0x30), and V5 SDBB CRC-32 (+0x3C), requiring >= guid_off + 0x40.
    if guid_off < 0x10 || len > 4096 || guid_off.checked_add(0x40)? > len {
        return None;
    }
    let full = read_vec(dev, offset, len).ok()?;
    let checksum_ok = spacedb_crc32(&full) == Some(stored_crc);
    let pool_guid_raw = array::<16>(&full, guid_off)?;
    let v1 = be32(&full, guid_off.checked_add(0x14)?)?;
    let v2 = be32(&full, guid_off.checked_add(0x18)?)?;
    let command_serial_v3 = be64(&full, guid_off.checked_add(0x28)?)?;
    let command_serial_v4 = be64(&full, guid_off.checked_add(0x30)?)?;
    let ts_or_zero = be32(&full, guid_off.checked_add(0x38)?)?;
    let raw_v5 = be32(&full, guid_off.checked_add(0x3C)?)?;
    // Modern Windows `spaceport.sys` stores a 64-bit Windows FILETIME at
    // `guid_off + 0x38..0x40` (high 32-bit word in ~0x01B0_0000..=0x0250_0000 for
    // years 1990–2080) instead of a standalone 32-bit SDBB CRC-32 at `guid_off + 0x3C`.
    let sdbb_crc32 = if (0x01B0_0000..=0x0250_0000).contains(&ts_or_zero) {
        0
    } else {
        raw_v5
    };
    let generation = command_serial_v3.max(command_serial_v4);

    // Resolve SDBB start offset: prefer V1 * 0x40 (64-byte SDBB block units relative to
    // SDBC), then default SDBC + 0x200, then V1 * 0x40 relative to partition start, then
    // V1 as a raw byte offset relative to SDBC.
    let mut sdbb_offset = offset.checked_add(DEFAULT_SDBB_OFFSET)?;
    if v1 > 0 {
        let v1_bytes = u64::from(v1).checked_mul(SDBB_BLOCK_SIZE as u64);
        let unit_off = v1_bytes.and_then(|delta| offset.checked_add(delta));
        let byte_off = offset.checked_add(u64::from(v1));
        if let Some(u) = unit_off {
            if read_vec(dev, u, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                sdbb_offset = u;
            } else if read_vec(dev, sdbb_offset, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                // Keep default SDBC + 0x200.
            } else if let Some(abs_u) = v1_bytes.filter(|&p| p < dev.len()) {
                if read_vec(dev, abs_u, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                    sdbb_offset = abs_u;
                } else if let Some(b) = byte_off {
                    if read_vec(dev, b, 4).is_ok_and(|m| m == SDBB_SIGNATURE) {
                        sdbb_offset = b;
                    } else {
                        sdbb_offset = u;
                    }
                } else {
                    sdbb_offset = u;
                }
            } else {
                sdbb_offset = u;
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
        command_serial_v3,
        command_serial_v4,
        sdbb_crc32,
        sdbb_offset,
        sdbb_block_count,
        checksum_ok,
    })
}

/// Scans `dev` across the Storage Spaces metadata partition geometry (up to 256 MiB) for
/// all `SDBC` headers matching `pool_guid_raw`.
fn scan_sdbc_headers(
    dev: &dyn BlockDevice,
    header: &SpaceDbHeader,
    pool_guid_raw: &[u8; 16],
) -> Vec<SdbcHeader> {
    let meta_limit = dev.len().min(MAX_METADATA_REGION_BYTES);
    let mut candidate_offsets = BTreeSet::new();

    // 1. Standard `spaceport.sys` primary and rotating backup SDBC slots across the
    //    256 MiB metadata slab, plus hints extracted from the `SPACEDB ` header.
    let fixed_slots: [u64; 18] = [
        0x1000, 0x2000, 0x4000, 0x5000, 0x8000, 0x1_0000, 0x2_0000, 0x4_0000, 0x8_0000, 0x10_0000,
        0x20_0000, 0x40_0000, 0x40_1000, 0x80_0000, 0x100_0000, 0x200_0000, 0x400_0000, 0x800_0000,
    ];
    for slot in fixed_slots {
        if slot < meta_limit {
            candidate_offsets.insert(slot);
        }
        if let Some(rel) = header.header_offset.checked_add(slot) {
            if rel < meta_limit {
                candidate_offsets.insert(rel);
            }
        }
    }
    for hint in extract_spacedb_hint_offsets(dev, header) {
        if hint < meta_limit {
            candidate_offsets.insert(hint);
        }
        if let Some(plus_4k) = hint.checked_add(0x1000) {
            if plus_4k < meta_limit {
                candidate_offsets.insert(plus_4k);
            }
        }
    }

    // 2. Contiguous 512-byte-aligned scans over key windows across the 256 MiB metadata
    //    region: [0, 1 MiB), [4 MiB, 4.5 MiB), [8 MiB, 8.5 MiB), [16 MiB, 16.5 MiB),
    //    and [128 MiB, 128.5 MiB).
    let windows: [(u64, usize); 5] = [
        (0, PRIMARY_SDBC_SCAN_BYTES),
        (0x40_0000, BACKUP_SDBC_SCAN_BYTES),
        (0x80_0000, BACKUP_SDBC_SCAN_BYTES),
        (0x100_0000, BACKUP_SDBC_SCAN_BYTES),
        (0x800_0000, BACKUP_SDBC_SCAN_BYTES),
    ];
    for (start, max_len) in windows {
        if start >= meta_limit {
            continue;
        }
        let avail = meta_limit.saturating_sub(start).min(max_len as u64) as usize;
        if avail < 16 {
            continue;
        }
        if let Ok(buf) = read_vec(dev, start, avail) {
            let mut pos = 0usize;
            while let Some(end) = pos.checked_add(16) {
                if end > buf.len() {
                    break;
                }
                if buf.get(pos..pos + 4) == Some(SDBC_SIGNATURE.as_slice()) {
                    if let Some(abs) = start.checked_add(pos as u64) {
                        candidate_offsets.insert(abs);
                    }
                }
                let Some(next) = pos.checked_add(512) else {
                    break;
                };
                pos = next;
            }
        }
    }

    let mut found = Vec::new();
    for off in &candidate_offsets {
        if let Some(sdbc) = parse_sdbc_at(dev, *off) {
            if &sdbc.pool_guid_raw == pool_guid_raw {
                found.push(sdbc);
            }
        }
    }

    // 3. Fallback sweep across the full 256 MiB metadata slab at 64 KiB + (+0x1000) stride
    //    if no matching SDBC was found in the primary/backup windows.
    if found.is_empty() && meta_limit > PRIMARY_SDBC_SCAN_BYTES as u64 {
        let mut base = PRIMARY_SDBC_SCAN_BYTES as u64;
        while base < meta_limit {
            for delta in [0u64, 0x1000] {
                if let Some(off) = base.checked_add(delta) {
                    if off < meta_limit
                        && !candidate_offsets.contains(&off)
                        && read_vec(dev, off, 4).is_ok_and(|m| m == SDBC_SIGNATURE)
                    {
                        if let Some(sdbc) = parse_sdbc_at(dev, off) {
                            if &sdbc.pool_guid_raw == pool_guid_raw {
                                found.push(sdbc);
                            }
                        }
                    }
                }
            }
            let Some(next) = base.checked_add(0x1_0000) else {
                break;
            };
            base = next;
        }
    }

    found
}

/// Raw chunk extracted from one active 64-byte `SDBB` block.
struct ActiveSdbbChunk {
    block_seq: u32,
    chain_head: u32,
    chain_pos: u16,
    chain_len: u16,
    payload: [u8; SDBB_PAYLOAD_SIZE],
}

/// Reads, validates, and reassembles chained 64-byte `SDBB` blocks starting at
/// `sdbc.sdbb_offset`. Returns `(records, sdbb_checksum_ok)`.
fn read_sdbb_records(
    dev: &dyn BlockDevice,
    sdbc: &SdbcHeader,
    warnings: &mut Vec<String>,
) -> (Vec<Vec<u8>>, bool) {
    let avail = dev.len().saturating_sub(sdbc.sdbb_offset);
    let max_blocks = (avail / SDBB_BLOCK_SIZE as u64).min(MAX_SDBB_BLOCKS as u64) as usize;
    let initial_count = if sdbc.sdbb_block_count > 0 {
        (sdbc.sdbb_block_count as usize).min(max_blocks)
    } else {
        max_blocks
    };
    if initial_count == 0 {
        return (Vec::new(), false);
    }
    let Some(read_len) = initial_count.checked_mul(SDBB_BLOCK_SIZE) else {
        warnings.push("SDBB table byte length overflow".into());
        return (Vec::new(), false);
    };
    let Ok(mut raw) = read_vec(dev, sdbc.sdbb_offset, read_len) else {
        warnings.push(format!(
            "failed to read SDBB region at offset {:#x}",
            sdbc.sdbb_offset
        ));
        return (Vec::new(), false);
    };

    // Verify SDBB CRC-32 (`V5`) when populated by the SDBC header.
    let sdbb_checksum_ok = if sdbc.sdbb_crc32 != 0 && sdbc.sdbb_block_count > 0 {
        let full_read = initial_count == sdbc.sdbb_block_count as usize;
        let ok = full_read && crc32_ieee(&raw) == sdbc.sdbb_crc32;
        if !ok {
            warnings.push(format!(
                "SDBB table at {:#x} failed CRC-32 check (expected {:#010x})",
                sdbc.sdbb_offset, sdbc.sdbb_crc32
            ));
        }
        ok
    } else {
        // On modern Windows Server / Windows 10–11, `SDBC+0x28` may report only the
        // first page's block count (`0x3f = 63`) while active `SDBB` blocks continue
        // contiguously into subsequent 4 KiB pages. Keep reading contiguous `SDBB`
        // blocks until a non-`SDBB` block is encountered (up to `MAX_SDBB_BLOCKS`).
        let mut total_blocks = initial_count;
        const EXTEND_CHUNK_BLOCKS: usize = 256; // 16 KiB per probe
        while total_blocks < max_blocks {
            let next_off = sdbc
                .sdbb_offset
                .saturating_add((total_blocks as u64) * (SDBB_BLOCK_SIZE as u64));
            let take_blocks = (max_blocks - total_blocks).min(EXTEND_CHUNK_BLOCKS);
            let Ok(chunk) = read_vec(dev, next_off, take_blocks * SDBB_BLOCK_SIZE) else {
                break;
            };
            let mut contiguous = 0usize;
            for blk in chunk.as_chunks::<SDBB_BLOCK_SIZE>().0 {
                if blk.get(..4) == Some(SDBB_SIGNATURE.as_slice()) {
                    contiguous += 1;
                } else {
                    break;
                }
            }
            if contiguous == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..contiguous * SDBB_BLOCK_SIZE) {
                raw.extend_from_slice(slice);
            }
            total_blocks += contiguous;
            if contiguous < take_blocks {
                break;
            }
        }
        true
    };

    // Collect all active SDBB blocks and validate block sequence numbers (`+0x04`).
    let mut active_chunks: Vec<ActiveSdbbChunk> = Vec::new();
    let mut seen_seqs: BTreeSet<u32> = BTreeSet::new();
    let mut prev_seq: Option<u32> = None;
    let mut out_of_order = false;
    let mut total_blocks_seen = 0usize;

    for chunk in raw.as_chunks::<SDBB_BLOCK_SIZE>().0 {
        if chunk.get(..4) != Some(SDBB_SIGNATURE.as_slice()) {
            // Stop on first non-SDBB block when length was inferred dynamically.
            if sdbc.sdbb_block_count == 0 {
                break;
            }
            continue;
        }
        total_blocks_seen = total_blocks_seen.saturating_add(1);
        if total_blocks_seen > MAX_SDBB_BLOCKS {
            break;
        }
        let Some(block_seq) = be32(chunk, 0x04) else {
            continue;
        };
        let Some(chain_head) = be32(chunk, 0x08) else {
            continue;
        };
        if chain_head == 0 {
            continue;
        }
        let (Some(chain_pos), Some(chain_len)) = (be16(chunk, 0x0C), be16(chunk, 0x0E)) else {
            continue;
        };
        if chain_len == 0 || usize::from(chain_len) > MAX_CHAIN_LEN || chain_pos >= chain_len {
            warnings.push(format!(
                "ignoring malformed SDBB chunk (seq={block_seq}, head={chain_head}, pos={chain_pos}, len={chain_len})"
            ));
            continue;
        }
        if chain_pos == 0 && block_seq != 0 && block_seq != chain_head {
            warnings.push(format!(
                "SDBB chain head block_seq mismatch (seq={block_seq}, head={chain_head})"
            ));
        }
        if block_seq != 0 {
            if !seen_seqs.insert(block_seq) {
                warnings.push(format!("ignoring duplicate SDBB block_seq {block_seq}"));
                continue;
            }
            if let Some(prev) = prev_seq {
                if block_seq < prev {
                    out_of_order = true;
                }
            }
            prev_seq = Some(block_seq);
        }
        let Some(payload) = array::<SDBB_PAYLOAD_SIZE>(chunk, 0x10) else {
            continue;
        };
        active_chunks.push(ActiveSdbbChunk {
            block_seq,
            chain_head,
            chain_pos,
            chain_len,
            payload,
        });
    }

    if out_of_order {
        warnings.push("SDBB block sequence numbers were out of order; sorted by block_seq".into());
        active_chunks.sort_by_key(|c| (c.block_seq, c.chain_pos));
    }

    // Group active chunks by `chain_head`: map chain_head -> (expected_len, BTreeMap<pos, [u8; 48]>).
    let mut chains: BTreeMap<u32, (u16, BTreeMap<u16, [u8; SDBB_PAYLOAD_SIZE]>)> = BTreeMap::new();
    for chunk in active_chunks {
        // Check `chains.contains_key` BEFORE enforcing `MAX_RECORDS` so already-started
        // chains are never truncated when the record table is full.
        if !chains.contains_key(&chunk.chain_head) && chains.len() >= MAX_RECORDS {
            warnings.push(format!(
                "reached MAX_RECORDS ({MAX_RECORDS}); skipping new SDBB chain head {}",
                chunk.chain_head
            ));
            continue;
        }
        let entry = chains
            .entry(chunk.chain_head)
            .or_insert_with(|| (chunk.chain_len, BTreeMap::new()));
        if entry.0 != chunk.chain_len {
            warnings.push(format!(
                "inconsistent SDBB chain_len for head {} ({} vs {})",
                chunk.chain_head, entry.0, chunk.chain_len
            ));
            continue;
        }
        entry.1.insert(chunk.chain_pos, chunk.payload);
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
        let Some(cap) = usize::from(expected_len).checked_mul(SDBB_PAYLOAD_SIZE) else {
            continue;
        };
        let mut buf = Vec::with_capacity(cap);
        for (_, p) in parts {
            buf.extend_from_slice(&p);
        }
        records.push(buf);
    }
    (records, sdbb_checksum_ok)
}

/// Reads a `spaceport.sys` compact big-endian unsigned integer: a 1-byte length `L`
/// (`0..=8`) followed by `L` big-endian value bytes.
fn read_var_be_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let len = usize::from(*buf.get(*pos)?);
    let next = pos.checked_add(1)?;
    if len > 8 {
        return None;
    }
    let end = next.checked_add(len)?;
    let slice = buf.get(next..end)?;
    *pos = end;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

/// Reads a fixed `N`-byte array from `buf` at `*pos`, advancing `*pos` by `N`.
fn read_fixed<const N: usize>(buf: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let out = array::<N>(buf, *pos)?;
    *pos = end;
    Some(out)
}

/// Reads a single byte from `buf` at `*pos`, advancing `*pos` by 1.
fn read_u8(buf: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *buf.get(*pos)?;
    *pos = pos.checked_add(1)?;
    Some(b)
}

/// Reads a `spaceport.sys` UTF-16BE wide string: 2-byte big-endian UTF-16 code-unit
/// count `L4` followed by `L4 * 2` bytes of UTF-16BE (NUL-terminated).
/// Returns `(code_unit_count, decoded_string)`.
fn read_utf16be_short_string(buf: &[u8], pos: &mut usize) -> Option<(u16, String)> {
    let count = be16(buf, *pos)?;
    let start = pos.checked_add(2)?;
    let byte_len = usize::from(count).checked_mul(2)?;
    let end = start.checked_add(byte_len)?;
    let raw = buf.get(start..end)?;
    *pos = end;
    Some((count, utf16be(raw)))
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

fn is_valid_slab_size(v: u64) -> bool {
    ((64 << 10)..=(4u64 << 30)).contains(&v) && v.is_power_of_two()
}

/// Key uniquely identifying one slab extent: `(space_id, slab_number, column_index, copy_index)`.
type ExtentKey = (u64, u64, u32, u32);

/// Parsed record paired with its `spaceport.sys` command serial (`D3`) for deduplication.
struct DecodedRecords {
    pool: Option<(u64, PoolRecord)>,
    drives: BTreeMap<u64, (u64, DriveRecord)>,
    spaces: BTreeMap<u64, (u64, SpaceRecord)>,
    /// `(serial, record, logical_slab_units)` — modern Windows `spaceport.sys` encodes
    /// `slab_number` in logical-slab units (`0, d_cols, 2*d_cols, ...`).
    extents: BTreeMap<ExtentKey, (u64, SlabExtentRecord, bool)>,
}

impl DecodedRecords {
    fn new() -> Self {
        Self {
            pool: None,
            drives: BTreeMap::new(),
            spaces: BTreeMap::new(),
            extents: BTreeMap::new(),
        }
    }
}

/// Parses one reassembled `SDBB` chain payload in real `spaceport.sys` binary format
/// (no `"SDBR"` wrapper):
///
/// * `0x000` (1B): record type (`1` Pool, `2` Physical Drive, `3` Space, `4` Slab Extent)
/// * `0x001` (3B): header flags
/// * `0x004` (4B): `L1` total byte length (big-endian `u32`)
/// * `0x008..`: type-specific compact big-endian fields (`L2`/`D2`, `L3`/`D3`, ...).
fn parse_sdbb_record(raw: &[u8], out: &mut DecodedRecords, warnings: &mut Vec<String>) {
    if raw.len() < 9 {
        return;
    }
    let Some(rec_type) = raw.first().copied() else {
        return;
    };
    let Some(f1) = raw.get(1).copied() else {
        return;
    };
    let Some(f2) = raw.get(2).copied() else {
        return;
    };
    let Some(f3) = raw.get(3).copied() else {
        return;
    };
    let header_flags = u32::from_be_bytes([0, f1, f2, f3]);
    let Some(total_len_u32) = be32(raw, 0x04) else {
        return;
    };
    // In real Windows `spaceport.sys`, `L1` at `+0x04` is the body length after the
    // 8-byte record header (`8 + L1` total bytes), whereas some tools/fixtures encode
    // inclusive total length (`L1`). If `8 + L1` fits in `raw` and bytes `[L1..8+L1]`
    // contain non-zero data, treat `L1` as body length.
    let l1 = total_len_u32 as usize;
    let effective_len = if let Some(with_hdr) = l1.checked_add(8) {
        if with_hdr <= raw.len()
            && raw
                .get(l1..with_hdr)
                .is_some_and(|tail| tail.iter().any(|&b| b != 0))
        {
            with_hdr
        } else if l1 >= 8 && l1 <= raw.len() {
            l1
        } else {
            raw.len()
        }
    } else if l1 >= 8 && l1 <= raw.len() {
        l1
    } else {
        raw.len()
    };
    let Some(rec) = raw.get(..effective_len) else {
        return;
    };

    match rec_type {
        1 => {
            if let Some((serial, parsed)) = parse_pool_record(rec, header_flags) {
                let replace = out.pool.as_ref().is_none_or(|(s, _)| serial >= *s);
                if replace {
                    out.pool = Some((serial, parsed));
                }
            } else {
                warnings.push("skipped malformed SDBB Type 1 (Pool) record".into());
            }
        }
        2 => {
            if let Some((serial, parsed)) = parse_drive_record(rec, header_flags) {
                let id = parsed.drive_id;
                let replace = out.drives.get(&id).is_none_or(|(prev_s, prev)| {
                    // Prefer current (status == 0) over old/missing; tie-break by serial.
                    (parsed.status == 0, serial) >= (prev.status == 0, *prev_s)
                });
                if replace {
                    out.drives.insert(id, (serial, parsed));
                }
            } else {
                warnings.push("skipped malformed SDBB Type 2 (Drive) record".into());
            }
        }
        3 => match parse_space_record(rec, header_flags) {
            SpaceParseOutcome::Parsed(serial, parsed) => {
                let id = parsed.space_id;
                let replace = out
                    .spaces
                    .get(&id)
                    .is_none_or(|(prev_s, _)| serial >= *prev_s);
                if replace {
                    out.spaces.insert(id, (serial, parsed));
                }
            }
            SpaceParseOutcome::Deleted => {}
            SpaceParseOutcome::Malformed => {
                warnings.push("skipped malformed SDBB Type 3 (Space) record".into());
            }
        },
        4 => {
            if let Some((serial, parsed, logical_slab_units)) = parse_slab_extent_record(rec) {
                let key = (
                    parsed.space_id,
                    parsed.slab_number,
                    parsed.column_index,
                    parsed.copy_index,
                );
                let replace = out
                    .extents
                    .get(&key)
                    .is_none_or(|(prev_s, _, _)| serial >= *prev_s);
                if replace {
                    out.extents
                        .insert(key, (serial, parsed, logical_slab_units));
                }
            } else {
                warnings.push("skipped malformed SDBB Type 4 (Slab Extent) record".into());
            }
        }
        _ => {}
    }
}

/// Parses a real `spaceport.sys` Type 1 (Storage Pool) record:
/// `0x008`: `L2`/`D2` (pool ID), `L3`/`D3` (command serial), 16B Pool GUID,
/// `L4`/`D4` (UTF-16BE friendly name), optional `L5`/`D5` (slab size / data),
/// `D6` (`ProvisioningTypeDefault`), `L7`/`D7`.
fn parse_pool_record(rec: &[u8], header_flags: u32) -> Option<(u64, PoolRecord)> {
    let mut pos = 0x08usize;
    let pool_id = read_var_be_u64(rec, &mut pos)?;
    let serial = read_var_be_u64(rec, &mut pos)?;
    let pool_guid_raw = read_fixed::<16>(rec, &mut pos)?;
    let (_name_len, friendly_name) = read_utf16be_short_string(rec, &mut pos)?;

    let mut slab_size = DEFAULT_SLAB_SIZE;
    let mut flags = header_flags;
    if pos < rec.len() {
        if let Some(d5) = read_var_be_u64(rec, &mut pos) {
            if is_valid_slab_size(d5) {
                slab_size = d5;
            }
        }
        if let Some(d6_prov_default) = read_u8(rec, &mut pos) {
            flags = (flags & !0xFF) | u32::from(d6_prov_default);
        }
        if slab_size == DEFAULT_SLAB_SIZE {
            if let Some(d7) = read_var_be_u64(rec, &mut pos) {
                if is_valid_slab_size(d7) {
                    slab_size = d7;
                }
            }
        }
    }

    Some((
        serial,
        PoolRecord {
            pool_id,
            pool_guid: uuid_text(&pool_guid_raw),
            pool_guid_raw,
            friendly_name,
            slab_size,
            version: u32::try_from(serial).unwrap_or(u32::MAX),
            flags,
        },
    ))
}

/// Parses a real `spaceport.sys` Type 2 (Physical Drive) record:
/// `0x008`: `L2`/`D2` (physical disk number / `drive_id`), `L3`/`D3` (command serial),
/// 16B Physical Disk GUID, `L4`/`D4` (UTF-16BE friendly name), optional 3B reserved,
/// `D5` (SDBB state: `0x00` old/missing, `0x02` current), `D6` (Usage), `D7` (Media Type),
/// `L8`/`D8` (capacity), `L9`/`D9`.
fn parse_drive_record(rec: &[u8], header_flags: u32) -> Option<(u64, DriveRecord)> {
    let mut pos = 0x08usize;
    let drive_id = read_var_be_u64(rec, &mut pos)?;
    let serial = read_var_be_u64(rec, &mut pos)?;
    let drive_guid_raw = read_fixed::<16>(rec, &mut pos)?;
    let (_name_len, friendly_name) = read_utf16be_short_string(rec, &mut pos)?;

    let mut status = 0u32;
    let mut flags = header_flags;
    let mut capacity = 0u64;

    if pos.checked_add(6).is_some_and(|end| end <= rec.len()) {
        // Skip 3 reserved bytes (`00 00 00`).
        let _reserved = read_fixed::<3>(rec, &mut pos)?;
        let d5_sdbb_state = read_u8(rec, &mut pos)?;
        let d6_usage = read_u8(rec, &mut pos)?;
        let d7_media = read_u8(rec, &mut pos)?;
        // `0x02` = current/healthy in real Windows `spaceport.sys`; `0x00` = old or missing.
        status = if d5_sdbb_state == 0x02 {
            0
        } else {
            u32::from(d5_sdbb_state).max(1)
        };
        flags = (u32::from(d6_usage) << 8) | u32::from(d7_media);
        if pos < rec.len() {
            if let Some(d8) = read_var_be_u64(rec, &mut pos) {
                capacity = d8;
            }
        }
        if capacity == 0 && pos < rec.len() {
            if let Some(d9) = read_var_be_u64(rec, &mut pos) {
                capacity = d9;
            }
        }
    }

    Some((
        serial,
        DriveRecord {
            drive_id,
            drive_guid: uuid_text(&drive_guid_raw),
            drive_guid_raw,
            capacity,
            status,
            flags,
            friendly_name,
        },
    ))
}

enum SpaceParseOutcome {
    Parsed(u64, SpaceRecord),
    Deleted,
    Malformed,
}

/// Parses a real `spaceport.sys` Type 3 (Virtual Disk / Space) record:
/// `0x008`: `L2`/`D2` (`space_id`), `L3`/`D3` (command serial), 16B Space GUID,
/// `L4`/`D4` (UTF-16BE name; `L4 == 0` => deleted), 5B flags (`00 00 00 00 02`),
/// `L5`/`D5` (virtual size), `L6`/`D6` (allocated/footprint size),
/// `D7` (1-based `ProvisioningType`: `1 = Thin`, `2 = Fixed`),
/// `L_slab`/`D_slab` (compact BE slab size, e.g. `04 10 00 00 00` = 256 MiB) + 4B flags,
/// `D8` (1-based `Resiliency`: `1 = Simple`, `2 = Mirror`, `3 = Parity`),
/// `L9`/`D9` (interleave in bytes), `D10` (`number_of_data_copies`),
/// 3B `[parity_cols_or_redundancy, flags, parity_layout]`, `D11` (`number_of_columns`).
fn parse_space_record(rec: &[u8], header_flags: u32) -> SpaceParseOutcome {
    let mut pos = 0x08usize;
    let Some(space_id) = read_var_be_u64(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(serial) = read_var_be_u64(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(space_guid_raw) = read_fixed::<16>(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some((name_units, friendly_name)) = read_utf16be_short_string(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    // Per `spaceport.sys` layout: `L4 == 0` marks a deleted/invalidated virtual disk chain.
    if name_units == 0 {
        return SpaceParseOutcome::Deleted;
    }
    // 5-byte fixed block (`00 00 00 00 02`).
    let Some(_pre_size) = read_fixed::<5>(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(d5_virtual_size) = read_var_be_u64(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(d6_alloc_size) = read_var_be_u64(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(prov_code) = read_u8(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let provisioning = match prov_code {
        1 => ProvisioningType::Thin,
        2 => ProvisioningType::Fixed,
        _ => return SpaceParseOutcome::Malformed,
    };

    // Slab size compact uint (e.g., `04 10 00 00 00` = 256 MiB) + 4 flag bytes.
    let Some(slab_size) = read_var_be_u64(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };
    let Some(_slab_flags) = read_fixed::<4>(rec, &mut pos) else {
        return SpaceParseOutcome::Malformed;
    };

    // Modern Windows 10/11/Server 2025 `spaceport.sys` follows `_slab_flags` with two
    // zero bytes (`00 00`), then 1-byte resiliency (`1=Simple, 2=Mirror, 3=Parity`),
    // compact var-uints `(fault_tolerance, copy_count, group_or_parity, column_count)`,
    // and an optional 1-byte `interleave_log2` (e.g. `0x12` = 256 KiB). Legacy records
    // place the 1-based `resil_code` (`1..=3`) immediately after `_slab_flags`.
    let (resiliency, parity_columns, parity_layout, copy_count, column_count, interleave) =
        if rec.get(pos..pos + 2) == Some(&[0x00, 0x00]) {
            pos += 2;
            let Some(resil_code) = read_u8(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(fault_tol) = read_var_be_u64(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(copies_raw) = read_var_be_u64(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(_group_or_parity) = read_var_be_u64(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(cols_raw) = read_var_be_u64(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Ok(column_count) = u16::try_from(cols_raw) else {
                return SpaceParseOutcome::Malformed;
            };
            if column_count == 0 || column_count > MAX_COLUMNS {
                return SpaceParseOutcome::Malformed;
            }
            let copy_count = u16::try_from(copies_raw).unwrap_or(1).max(1);
            let interleave = read_u8(rec, &mut pos)
                .filter(|&sh| (12..=30).contains(&sh))
                .map_or(DEFAULT_INTERLEAVE, |sh| 1u64 << sh);
            let (resiliency, parity_columns, parity_layout) = match resil_code {
                1 => (Resiliency::Simple, 0u8, ParityLayout::LeftSymmetric),
                2 => (Resiliency::Mirror, 0u8, ParityLayout::LeftSymmetric),
                3 => {
                    if fault_tol >= 2 {
                        (Resiliency::DualParity, 2u8, ParityLayout::LeftSymmetric)
                    } else {
                        (Resiliency::Parity, 1u8, ParityLayout::LeftSymmetric)
                    }
                }
                _ => return SpaceParseOutcome::Malformed,
            };
            (
                resiliency,
                parity_columns,
                parity_layout,
                copy_count,
                column_count,
                interleave,
            )
        } else {
            let Some(resil_code) = read_u8(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(interleave_raw) = read_var_be_u64(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(copy_count_u8) = read_u8(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(post_copy) = read_fixed::<3>(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };
            let Some(col_count_u8) = read_u8(rec, &mut pos) else {
                return SpaceParseOutcome::Malformed;
            };

            let column_count = u16::from(col_count_u8);
            if column_count == 0 || column_count > MAX_COLUMNS {
                return SpaceParseOutcome::Malformed;
            }
            let copy_count = u16::from(copy_count_u8).max(1);

            let (resiliency, parity_columns, parity_layout) = match resil_code {
                1 => (Resiliency::Simple, 0u8, ParityLayout::LeftSymmetric),
                2 => (Resiliency::Mirror, 0u8, ParityLayout::LeftSymmetric),
                3 => {
                    let p_cols = post_copy[0];
                    let layout = decode_parity_layout(post_copy[2]);
                    match p_cols {
                        0 | 1 => (Resiliency::Parity, 1u8, layout),
                        2 => (Resiliency::DualParity, 2u8, layout),
                        _ => return SpaceParseOutcome::Malformed,
                    }
                }
                _ => return SpaceParseOutcome::Malformed,
            };
            let interleave = if interleave_raw == 0 {
                DEFAULT_INTERLEAVE
            } else {
                interleave_raw
            };
            (
                resiliency,
                parity_columns,
                parity_layout,
                copy_count,
                column_count,
                interleave,
            )
        };

    let virtual_size = if d5_virtual_size > 0 {
        d5_virtual_size
    } else {
        d6_alloc_size
    };

    SpaceParseOutcome::Parsed(
        serial,
        SpaceRecord {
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
            parity_layout,
            provisioning,
            resiliency,
            flags: header_flags,
        },
    )
}

/// Parses a real `spaceport.sys` Type 4 (Slab / Column Extent Allocation) record.
///
/// Supports both:
/// * Modern Windows 10/11/Server 2025 `spaceport.sys`:
///   `0x008`: `extent_id`, `serial`, 4B header (`00 xx 01 01`), `space_id`, `slab_number`
///   (logical-slab units), `column_index`, `copy_index`, `tier_id` (`0xFFFF_FFFF` when
///   untiered), `drive_id`, `physical_slab`.
/// * Legacy/fixture layout:
///   `0x008`: `extent_id`, `serial`, 6B header (`00 00 01 01 01 06`), `slab_number`,
///   `space_id`, `column_index`, `copy_index`, 4B flags (`00 01 01 02`), `drive_id`,
///   2B (`00 00`), `physical_slab_or_offset`.
fn parse_slab_extent_record(rec: &[u8]) -> Option<(u64, SlabExtentRecord, bool)> {
    let mut base_pos = 0x08usize;
    let _extent_id = read_var_be_u64(rec, &mut base_pos)?;
    let serial = read_var_be_u64(rec, &mut base_pos)?;

    // 1. Try modern Windows `spaceport.sys` Type 4 layout (4-byte header + 7 var-uints,
    //    terminating cleanly at `rec.len()` with `hdr4[2..4] == [0x01, 0x01]`).
    let mut mpos = base_pos;
    let modern = (|| -> Option<(usize, SlabExtentRecord, u64)> {
        let hdr4 = read_fixed::<4>(rec, &mut mpos)?;
        if hdr4[0] != 0 || hdr4[2] != 0x01 || hdr4[3] != 0x01 {
            return None;
        }
        let space_id = read_var_be_u64(rec, &mut mpos)?;
        let slab_number = read_var_be_u64(rec, &mut mpos)?;
        let column_index = u32::try_from(read_var_be_u64(rec, &mut mpos)?).ok()?;
        let copy_index = u32::try_from(read_var_be_u64(rec, &mut mpos)?).ok()?;
        let tier_id = read_var_be_u64(rec, &mut mpos)?;
        let drive_id = read_var_be_u64(rec, &mut mpos)?;
        let physical_slab = read_var_be_u64(rec, &mut mpos)?;
        Some((
            mpos,
            SlabExtentRecord {
                space_id,
                slab_number,
                column_index,
                copy_index,
                drive_id,
                physical_offset: physical_slab,
            },
            tier_id,
        ))
    })();
    if let Some((end_pos, ext, tier_id)) = modern {
        if end_pos == rec.len() && tier_id == 0xFFFF_FFFF {
            return Some((serial, ext, true));
        }
    }

    // 2. Try legacy/fixture Type 4 layout.
    let mut lpos = base_pos;
    let legacy = (|| -> Option<SlabExtentRecord> {
        let _hdr6 = read_fixed::<6>(rec, &mut lpos)?;
        let slab_number = read_var_be_u64(rec, &mut lpos)?;
        let space_id = read_var_be_u64(rec, &mut lpos)?;
        let column_index = u32::try_from(read_var_be_u64(rec, &mut lpos)?).ok()?;
        let copy_index = u32::try_from(read_var_be_u64(rec, &mut lpos)?).ok()?;
        let _flags4 = read_fixed::<4>(rec, &mut lpos)?;
        let drive_id = read_var_be_u64(rec, &mut lpos)?;
        let _pad2 = read_fixed::<2>(rec, &mut lpos)?;
        let physical_slab_or_offset = read_var_be_u64(rec, &mut lpos)?;
        Some(SlabExtentRecord {
            space_id,
            slab_number,
            column_index,
            copy_index,
            drive_id,
            physical_offset: physical_slab_or_offset,
        })
    })();
    if let Some(ext) = legacy {
        return Some((serial, ext, false));
    }

    // 3. Fallback for modern tiered pools where `tier_id != 0xFFFF_FFFF`.
    if let Some((end_pos, ext, _)) = modern {
        if end_pos == rec.len() {
            return Some((serial, ext, true));
        }
    }
    None
}

/// Decodes the full `SDBB` database pointed to by `sdbc` on `dev`.
pub fn read_sdbb_database(dev: &dyn BlockDevice, sdbc: &SdbcHeader) -> StoragePoolMetadata {
    let mut warnings = Vec::new();
    let (raw_records, sdbb_checksum_ok) = read_sdbb_records(dev, sdbc, &mut warnings);
    let mut decoded = DecodedRecords::new();
    for rec in &raw_records {
        parse_sdbb_record(rec, &mut decoded, &mut warnings);
    }

    let pool = decoded.pool.map(|(_, p)| p);
    let default_slab = pool.as_ref().map_or(DEFAULT_SLAB_SIZE, |p| p.slab_size);
    let drives: Vec<DriveRecord> = decoded.drives.into_values().map(|(_, d)| d).collect();
    let mut spaces: Vec<SpaceRecord> = decoded.spaces.into_values().map(|(_, s)| s).collect();
    let mut slab_by_space: BTreeMap<u64, u64> = BTreeMap::new();
    let mut data_cols_by_space: BTreeMap<u64, u64> = BTreeMap::new();
    for sp in &mut spaces {
        if sp.slab_size == 0 {
            sp.slab_size = default_slab;
        }
        slab_by_space.insert(sp.space_id, sp.slab_size);
        let d_cols = match sp.resiliency {
            Resiliency::Simple | Resiliency::Mirror => u64::from(sp.column_count),
            Resiliency::Parity => u64::from(sp.column_count).saturating_sub(1),
            Resiliency::DualParity => u64::from(sp.column_count).saturating_sub(2),
        }
        .max(1);
        data_cols_by_space.insert(sp.space_id, d_cols);
    }

    // Resolve `D9` physical slab index -> byte offset when encoded as a slab index
    // (small index < 64 KiB or non-4KiB-aligned) rather than a direct byte offset.
    let mut extents = Vec::with_capacity(decoded.extents.len());
    for (_, mut ext, logical_slab_units) in decoded.extents.into_values() {
        if logical_slab_units {
            if let Some(&d_cols) = data_cols_by_space.get(&ext.space_id) {
                if d_cols > 1 && ext.slab_number.is_multiple_of(d_cols) {
                    ext.slab_number /= d_cols;
                }
            }
        }
        let sp_slab = slab_by_space
            .get(&ext.space_id)
            .copied()
            .unwrap_or(default_slab);
        let raw_phys = ext.physical_offset;
        if raw_phys > 0
            && (raw_phys < MIN_DIRECT_SLAB_BYTE_OFFSET || !raw_phys.is_multiple_of(4096))
        {
            if let Some(byte_off) = raw_phys.checked_mul(sp_slab) {
                ext.physical_offset = byte_off;
            } else {
                warnings.push(format!(
                    "physical slab offset overflow for space {} slab {} (index {raw_phys})",
                    ext.space_id, ext.slab_number
                ));
                continue;
            }
        }
        extents.push(ext);
    }

    StoragePoolMetadata {
        sdbc: sdbc.clone(),
        sdbb_checksum_ok,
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
        let expected_p: u8 = match space.resiliency {
            Resiliency::Simple | Resiliency::Mirror => 0,
            Resiliency::Parity => 1,
            Resiliency::DualParity => 2,
        };
        if space.parity_columns != expected_p {
            return Err(RaidError::InvalidGeometry(format!(
                "{:?} space requires parity_columns == {expected_p} (got {})",
                space.resiliency, space.parity_columns
            )));
        }
        let p = u16::from(expected_p);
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
        let len = if space.virtual_size > 0 {
            space.virtual_size
        } else {
            match max_slab {
                None => 0,
                Some(m) => m
                    .checked_add(1)
                    .and_then(|cnt| cnt.checked_mul(logical_slab_set_bytes))
                    .ok_or_else(|| {
                        RaidError::InvalidGeometry("inferred virtual size overflow".into())
                    })?,
            }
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
            // Only thin-provisioned spaces treat unallocated slabs as zeroes.
            // Fixed-provisioned spaces must never silently zero-fill missing slabs.
            if self.space.provisioning == ProvisioningType::Thin {
                dst.fill(0);
                return Ok(());
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("fixed-provisioned slab {slab_set_index} is missing from slab extent map"),
            ));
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
        let logical_slab_set_bytes = d_cols.checked_mul(slab_size).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "slab-set size overflow")
        })?;
        let stripe_bytes = d_cols.checked_mul(interleave).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "stripe size overflow")
        })?;
        if logical_slab_set_bytes == 0 || stripe_bytes == 0 {
            return Err(std::io::Error::other("invalid Storage Space geometry"));
        }

        let mut done = 0usize;
        while done < want {
            let pos = offset.checked_add(done as u64).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "read offset overflow")
            })?;
            let slab_set_index = pos / logical_slab_set_bytes;
            let offset_in_slab_set = pos % logical_slab_set_bytes;
            let stripe_row = offset_in_slab_set / stripe_bytes;
            let offset_in_stripe = offset_in_slab_set % stripe_bytes;
            let data_col = (offset_in_stripe / interleave) as usize;
            let offset_in_interleave = offset_in_stripe % interleave;
            let offset_in_slab = stripe_row
                .checked_mul(interleave)
                .and_then(|v| v.checked_add(offset_in_interleave))
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "slab offset overflow")
                })?;

            let n = ((interleave - offset_in_interleave) as usize).min(want - done);
            let Some(end) = done.checked_add(n) else {
                break;
            };
            let Some(dst) = buf.get_mut(done..end) else {
                break;
            };
            self.read_stripe_slice(slab_set_index, stripe_row, data_col, offset_in_slab, dst)?;
            done = end;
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
    /// Winning `SDBC` 64-bit command serial number across all pool members.
    pub generation: u64,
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
    sdbcs: Vec<SdbcHeader>,
}

impl ProbedMember {
    fn best_generation(&self) -> Option<u64> {
        self.sdbcs
            .iter()
            .filter(|s| s.checksum_ok)
            .map(|s| s.generation)
            .max()
            .or_else(|| self.sdbcs.iter().map(|s| s.generation).max())
    }
}

fn metadata_has_records(meta: &StoragePoolMetadata) -> bool {
    meta.pool.is_some() || !meta.drives.is_empty() || !meta.spaces.is_empty()
}

/// Reads the highest-generation [`StoragePoolMetadata`] found on a single Storage Spaces
/// member device (partition slice or whole GPT disk).
pub fn read_pool_metadata(dev: &Arc<dyn BlockDevice>) -> Option<StoragePoolMetadata> {
    let mut best: Option<StoragePoolMetadata> = None;
    for part_dev in resolve_member_partitions(dev) {
        let Some(header) = read_spacedb_header_direct(&*part_dev) else {
            continue;
        };
        let mut sdbcs = scan_sdbc_headers(&*part_dev, &header, &header.pool_guid_raw);
        sdbcs.sort_by_key(|a| std::cmp::Reverse((a.checksum_ok, a.generation)));
        for sdbc in &sdbcs {
            let meta = read_sdbb_database(&*part_dev, sdbc);
            if metadata_has_records(&meta) {
                let replace = best.as_ref().is_none_or(|prev| {
                    (sdbc.checksum_ok && meta.sdbb_checksum_ok, sdbc.generation)
                        > (
                            prev.sdbc.checksum_ok && prev.sdbb_checksum_ok,
                            prev.sdbc.generation,
                        )
                });
                if replace {
                    best = Some(meta);
                }
                break;
            }
        }
    }
    best
}

/// Scans `devs` for Windows Storage Spaces members (either partition slices or whole GPT
/// disks — inspecting all Storage Spaces partitions per disk), ranks `SDBC` headers by
/// descending 64-bit command serial number (falling back to the next healthy member if the
/// highest-generation `SDBB` is corrupt or unreadable), decodes all `SDBB` records, and
/// assembles every virtual disk found.
pub fn assemble_storage_spaces(devs: &[Arc<dyn BlockDevice>]) -> Vec<AssembledStorageSpace> {
    let mut pools: BTreeMap<[u8; 16], Vec<ProbedMember>> = BTreeMap::new();
    for dev in devs {
        for part_dev in resolve_member_partitions(dev) {
            let Some(header) = read_spacedb_header_direct(&*part_dev) else {
                continue;
            };
            let sdbcs = scan_sdbc_headers(&*part_dev, &header, &header.pool_guid_raw);
            pools
                .entry(header.pool_guid_raw)
                .or_default()
                .push(ProbedMember {
                    header,
                    part_dev,
                    sdbcs,
                });
        }
    }

    let mut assembled = Vec::new();
    for (pool_guid_raw, members) in pools {
        let pool_guid = uuid_text(&pool_guid_raw);
        let mut pool_warnings = Vec::new();

        // Collect all (member, sdbc) candidates across all members and sort in descending
        // order of (sdbc.checksum_ok, sdbc.generation).
        let mut candidates: Vec<(&ProbedMember, &SdbcHeader)> = members
            .iter()
            .flat_map(|m| m.sdbcs.iter().map(move |s| (m, s)))
            .collect();
        candidates.sort_by(|a, b| {
            (b.1.checksum_ok, b.1.generation).cmp(&(a.1.checksum_ok, a.1.generation))
        });

        if candidates.is_empty() {
            continue;
        }

        // Try candidates in descending generation order, falling back to the next healthy
        // member/slot if the highest-generation SDBB is corrupt or unreadable.
        let mut chosen: Option<(&SdbcHeader, StoragePoolMetadata)> = None;
        let mut partial_fallback: Option<(&SdbcHeader, StoragePoolMetadata)> = None;

        for (member, sdbc) in &candidates {
            let meta = read_sdbb_database(&*member.part_dev, sdbc);
            let healthy = sdbc.checksum_ok && meta.sdbb_checksum_ok && metadata_has_records(&meta);
            if healthy {
                chosen = Some((sdbc, meta));
                break;
            }
            pool_warnings.push(format!(
                "pool {pool_guid}: member {} SDBC generation {} at {:#x} had corrupt/unreadable SDBB; trying fallback",
                member.header.disk_guid, sdbc.generation, sdbc.offset
            ));
            if partial_fallback.is_none() && metadata_has_records(&meta) {
                partial_fallback = Some((sdbc, meta));
            }
        }

        let Some((win_sdbc, meta)) = chosen.or(partial_fallback) else {
            continue;
        };

        if !win_sdbc.checksum_ok {
            pool_warnings.push(format!(
                "pool {pool_guid}: winning SDBC generation {} failed CRC-32 check",
                win_sdbc.generation
            ));
        }

        // Report corrupt SPACEDB headers and stale member SDBC generations.
        for m in &members {
            if !m.header.checksum_ok {
                pool_warnings.push(format!(
                    "member disk {} SPACEDB header failed CRC-32 check",
                    m.header.disk_guid
                ));
            }
            if let Some(best_gen) = m.best_generation() {
                if best_gen < win_sdbc.generation {
                    pool_warnings.push(format!(
                        "member disk {} has stale SDBC generation {} < {}",
                        m.header.disk_guid, best_gen, win_sdbc.generation
                    ));
                }
            }
        }

        pool_warnings.extend(meta.warnings.iter().cloned());

        let pool_name = meta
            .pool
            .as_ref()
            .map(|p| p.friendly_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Pool-{}", pool_guid.get(..8).unwrap_or(&pool_guid)));

        // Match provided physical member devices to `drive_id` via `SPACEDB.disk_guid_raw`.
        // On Windows 10/11 & Server 2016–2025 (`SPACEDB` v3), the Storage Spaces partition
        // reserves `2 * slab_size` (512 MiB for 256 MiB slabs) at the start of the partition
        // for pool metadata / SBL / DRT before physical slab 0; Windows 8.1 / Server 2012 R2
        // (`SPACEDB` v2) reserves `1 * slab_size` (256 MiB).
        let default_slab = meta
            .pool
            .as_ref()
            .map_or(DEFAULT_SLAB_SIZE, |p| p.slab_size);
        let mut dev_by_guid: BTreeMap<[u8; 16], Arc<dyn BlockDevice>> = BTreeMap::new();
        for m in &members {
            let data_base = if m.header.version >= 3
                && default_slab >= (64 << 20)
                && default_slab
                    .checked_mul(2)
                    .is_some_and(|b| m.part_dev.len() > b)
            {
                default_slab * 2
            } else if m.header.version == 2
                && default_slab >= (64 << 20)
                && m.part_dev.len() > default_slab
            {
                default_slab
            } else {
                0
            };
            let data_dev: Arc<dyn BlockDevice> = if data_base > 0 {
                Arc::new(SliceBlockDevice::new(
                    m.part_dev.clone(),
                    data_base,
                    m.part_dev.len() - data_base,
                ))
            } else {
                m.part_dev.clone()
            };
            dev_by_guid.insert(m.header.disk_guid_raw, data_dev);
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

    fn push_var_be_u64(out: &mut Vec<u8>, v: u64) {
        if v == 0 {
            out.push(0);
            return;
        }
        let be = v.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
        let bytes = &be[first_nz..];
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }

    fn push_utf16be_short(out: &mut Vec<u8>, s: &str) {
        let mut units: Vec<u16> = s.encode_utf16().collect();
        units.push(0); // NUL-terminated per real `spaceport.sys`
        out.extend_from_slice(&(units.len() as u16).to_be_bytes());
        for u in units {
            out.extend_from_slice(&u.to_be_bytes());
        }
    }

    fn finish_sdbb_record(rec_type: u8, payload_after_header: &[u8]) -> Vec<u8> {
        let total_len = (8 + payload_after_header.len()) as u32;
        let mut out = Vec::with_capacity(total_len as usize);
        out.push(rec_type);
        out.extend_from_slice(&[0x0D, 0x00, 0x00]);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.extend_from_slice(payload_after_header);
        out
    }

    fn build_spacedb_header(pool_guid: [u8; 16], disk_guid: [u8; 16]) -> Vec<u8> {
        let mut h = vec![0u8; 0x200];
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
        v3_serial: u64,
        v4_serial: u64,
        v1_start_units: u32,
        v2_len_units: u32,
        v5_sdbb_crc: u32,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 0x200];
        h[0x00..0x08].copy_from_slice(b"SDBC    ");
        h[0x08..0x0A].copy_from_slice(&1u16.to_be_bytes()); // P1 = 1 -> 0x10
        let len = h.len() as u16;
        h[0x0A..0x0C].copy_from_slice(&len.to_be_bytes());
        h[0x10..0x20].copy_from_slice(&pool_guid);
        h[0x24..0x28].copy_from_slice(&v1_start_units.to_be_bytes()); // guid_off + 0x14
        h[0x28..0x2C].copy_from_slice(&v2_len_units.to_be_bytes()); // guid_off + 0x18
        h[0x38..0x40].copy_from_slice(&v3_serial.to_be_bytes()); // guid_off + 0x28
        h[0x40..0x48].copy_from_slice(&v4_serial.to_be_bytes()); // guid_off + 0x30
        h[0x4C..0x50].copy_from_slice(&v5_sdbb_crc.to_be_bytes()); // guid_off + 0x3C
        let crc = spacedb_crc32(&h).unwrap();
        h[0x0C..0x10].copy_from_slice(&crc.to_be_bytes());
        h
    }

    fn encode_pool_record(
        pool_id: u64,
        pool_guid: [u8; 16],
        slab_size: u64,
        name: &str,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        push_var_be_u64(&mut b, pool_id); // D2
        push_var_be_u64(&mut b, 1); // D3 command serial
        b.extend_from_slice(&pool_guid);
        push_utf16be_short(&mut b, name); // L4/D4
        push_var_be_u64(&mut b, slab_size); // D5
        b.push(1); // D6 ProvisioningTypeDefault = Thin (1)
        finish_sdbb_record(1, &b)
    }

    fn encode_drive_record(
        drive_id: u64,
        drive_guid: [u8; 16],
        capacity: u64,
        name: &str,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        push_var_be_u64(&mut b, drive_id); // D2
        push_var_be_u64(&mut b, 1); // D3 command serial
        b.extend_from_slice(&drive_guid);
        push_utf16be_short(&mut b, name); // L4/D4
        b.extend_from_slice(&[0x00, 0x00, 0x00]);
        b.push(0x02); // D5 current
        b.push(0x01); // D6 Auto-Select
        b.push(0x01); // D7 HDD
        push_var_be_u64(&mut b, capacity); // D8
        finish_sdbb_record(2, &b)
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_space_record(
        space_id: u64,
        space_guid: [u8; 16],
        virtual_size: u64,
        slab_size: u64,
        interleave: u64,
        columns: u8,
        copies: u8,
        provisioning_code: u8, // 1 = Thin, 2 = Fixed
        resiliency_code: u8,   // 1 = Simple, 2 = Mirror, 3 = Parity
        parity_cols: u8,
        parity_layout_code: u8,
        name: &str,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        push_var_be_u64(&mut b, space_id); // D2
        push_var_be_u64(&mut b, 1); // D3 command serial
        b.extend_from_slice(&space_guid);
        push_utf16be_short(&mut b, name); // L4/D4
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x02]);
        push_var_be_u64(&mut b, virtual_size); // D5
        push_var_be_u64(&mut b, virtual_size); // D6
        b.push(provisioning_code); // D7 (1=Thin, 2=Fixed)
        push_var_be_u64(&mut b, slab_size);
        b.extend_from_slice(&[0x00, 0x01, 0x01, 0x00]);
        b.push(resiliency_code); // D8 (1=Simple, 2=Mirror, 3=Parity)
        push_var_be_u64(&mut b, interleave); // D9
        b.push(copies); // D10 number of copies
        b.extend_from_slice(&[parity_cols, 0x01, parity_layout_code]);
        b.push(columns); // D11 number of columns
        b.extend_from_slice(&[0x12, 0x04, 0x02]);
        finish_sdbb_record(3, &b)
    }

    fn encode_extent_record(
        space_id: u64,
        slab_number: u64,
        column_index: u32,
        copy_index: u32,
        drive_id: u64,
        physical_offset_or_slab: u64,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        push_var_be_u64(&mut b, 1); // D2 extent record id
        push_var_be_u64(&mut b, 1); // D3 command serial
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x01, 0x01, 0x06]);
        push_var_be_u64(&mut b, slab_number); // D4
        push_var_be_u64(&mut b, space_id); // D5 virtual disk number
        push_var_be_u64(&mut b, u64::from(column_index)); // D6
        push_var_be_u64(&mut b, u64::from(copy_index)); // D7
        b.extend_from_slice(&[0x00, 0x01, 0x01, 0x02]);
        push_var_be_u64(&mut b, drive_id); // D8 physical disk number
        b.extend_from_slice(&[0x00, 0x00]);
        push_var_be_u64(&mut b, physical_offset_or_slab); // D9 physical slab or offset
        finish_sdbb_record(4, &b)
    }

    /// Packs logical records into chained 64-byte `SDBB` blocks starting at block index 8.
    fn pack_sdbb_blocks(records: &[Vec<u8>]) -> (Vec<u8>, u32, u32) {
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
        let crc = crc32_ieee(&out);
        (out, total_blocks, crc)
    }

    fn write_metadata(
        disk: &mut [u8],
        pool_guid: [u8; 16],
        disk_guid: [u8; 16],
        sdbc_off: usize,
        generation: u64,
        records: &[Vec<u8>],
    ) {
        let hdr = build_spacedb_header(pool_guid, disk_guid);
        disk[0..hdr.len()].copy_from_slice(&hdr);
        let (sdbb, block_count, sdbb_crc) = pack_sdbb_blocks(records);
        let sdbc = build_sdbc_header(
            pool_guid,
            generation,
            generation.saturating_sub(1),
            8,
            block_count,
            sdbb_crc,
        );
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
                il as u64,
                2,
                1,
                2, // Fixed (1-based: 1=Thin, 2=Fixed)
                1, // Simple (1-based: 1=Simple, 2=Mirror, 3=Parity)
                0,
                0,
                long_name,
            ),
            encode_extent_record(100, 0, 0, 0, 10, data_base as u64),
            encode_extent_record(100, 0, 1, 0, 11, data_base as u64),
        ];
        // Use 64-bit command serial numbers exceeding u32::MAX to verify real V3/V4 parsing.
        let gen_stale = 0x0000_0001_0000_0002u64;
        let gen_mid = 0x0000_0001_0000_0005u64;
        let gen_win = 0x0000_0001_0000_0009u64;
        write_metadata(&mut d0, pool_guid, g0, 0x1000, gen_stale, &records[..1]);
        write_metadata(&mut d0, pool_guid, g0, 0x4000, gen_win, &records);
        write_metadata(&mut d1, pool_guid, g1, 0x1000, gen_mid, &records);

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
        assert_eq!(sp.space.provisioning, ProvisioningType::Fixed);
        assert_eq!(sp.space.resiliency, Resiliency::Simple);
        assert_eq!(sp.generation, gen_win);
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
        let data_base = 128 * KIB; // slab index 1 -> 1 * 128 KiB = 128 KiB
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
                il as u64,
                1,
                2,
                2, // Fixed
                2, // Mirror (1-based)
                0,
                0,
                "MirrorVol",
            ),
            // Encode physical slab as 1-based slab index `1` (resolves to 1 * 128 KiB).
            encode_extent_record(200, 0, 0, 0, 1, 1),
            encode_extent_record(200, 0, 0, 1, 2, 1),
        ];
        write_metadata(&mut d0, pool_guid, g0, 0x1000, 12, &records);
        write_metadata(&mut d1, pool_guid, g1, 0x1000, 12, &records);

        let dev0: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(d0));
        let dev1: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(d1));

        // Healthy (both disks present).
        let healthy = assemble_storage_spaces(&[dev0.clone(), dev1.clone()]);
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].space.resiliency, Resiliency::Mirror);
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

        // Transparent I/O error failover: copy 0 has a bad sector range -> fails over to copy 1.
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
            il as u64,
            c as u8,
            1,
            2, // Fixed
            3, // Parity (1-based)
            1, // Single Parity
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
        assert_eq!(healthy[0].space.resiliency, Resiliency::Parity);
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
            il as u64,
            c as u8,
            1,
            2, // Fixed
            3, // Parity (1-based)
            2, // Dual Parity (parity_columns == 2)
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
                assert_eq!(deg[0].space.resiliency, Resiliency::DualParity);
                assert_eq!(deg[0].space.parity_columns, 2);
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
    fn spacedb_thin_zero_fills_but_fixed_errors_on_missing_slab() {
        let pool_guid = [0x77; 16];
        let g0 = [0x71; 16];
        let sp_thin_guid = [0x79; 16];
        let sp_fixed_guid = [0x7A; 16];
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

        // Allocate slab 0 and slab 2, leaving slab 1 unallocated.
        let slab0_data = pattern(slab, 501);
        let slab2_data = pattern(slab, 502);
        let data_base = 64 * KIB;
        let part = &mut raw_disk[part_off..part_off + part_len];
        part[data_base..data_base + slab].copy_from_slice(&slab0_data);
        part[data_base + slab..data_base + 2 * slab].copy_from_slice(&slab2_data);

        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "ThinFixedPool"),
            encode_drive_record(1, g0, part_len as u64, "Disk0"),
            encode_space_record(
                500,
                sp_thin_guid,
                (3 * slab) as u64,
                slab as u64,
                il as u64,
                1,
                1,
                1, // Thin (1-based)
                1, // Simple (1-based)
                0,
                0,
                "ThinSparseVol",
            ),
            encode_space_record(
                501,
                sp_fixed_guid,
                (3 * slab) as u64,
                slab as u64,
                il as u64,
                1,
                1,
                2, // Fixed (1-based)
                1, // Simple (1-based)
                0,
                0,
                "FixedMissingSlabVol",
            ),
            encode_extent_record(500, 0, 0, 0, 1, data_base as u64),
            encode_extent_record(500, 2, 0, 0, 1, (data_base + slab) as u64),
            encode_extent_record(501, 0, 0, 0, 1, data_base as u64),
            encode_extent_record(501, 2, 0, 0, 1, (data_base + slab) as u64),
        ];
        write_metadata(part, pool_guid, g0, 0x1000, 3, &records);

        let disk_dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(raw_disk));
        assert!(is_storage_spaces_member(&*disk_dev));
        let assembled = assemble_storage_spaces(&[disk_dev]);
        assert_eq!(assembled.len(), 2);

        // Thin space: unallocated slab 1 reads cleanly as zeroes.
        let thin_sp = assembled
            .iter()
            .find(|s| s.space_name == "ThinSparseVol")
            .unwrap();
        assert_eq!(thin_sp.space.provisioning, ProvisioningType::Thin);
        let thin_dev = thin_sp.device.as_ref().unwrap();
        let got = read_ragged(&**thin_dev);
        assert_eq!(&got[0..slab], &slab0_data[..]);
        assert!(got[slab..2 * slab].iter().all(|&b| b == 0));
        assert_eq!(&got[2 * slab..3 * slab], &slab2_data[..]);

        // Fixed space: slab 0 and slab 2 read fine, but missing slab 1 returns InvalidData!
        let fixed_sp = assembled
            .iter()
            .find(|s| s.space_name == "FixedMissingSlabVol")
            .unwrap();
        assert_eq!(fixed_sp.space.provisioning, ProvisioningType::Fixed);
        let fixed_dev = fixed_sp.device.as_ref().unwrap();
        let mut buf = vec![0u8; slab];
        fixed_dev.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(buf, slab0_data);
        let err = fixed_dev.read_exact_at(slab as u64, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn spacedb_member_sdbb_fallback_when_freshest_is_corrupt() {
        let pool_guid = [0x99; 16];
        let g0 = [0x91; 16];
        let g1 = [0x92; 16];
        let sp_guid = [0x9A; 16];
        let slab = 64 * KIB;
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let logical = pattern(slab, 707);

        let mut d0 = vec![0u8; MIB];
        let mut d1 = vec![0u8; MIB];
        d0[data_base..data_base + slab].copy_from_slice(&logical);
        d1[data_base..data_base + slab].copy_from_slice(&logical);

        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "FallbackPool"),
            encode_drive_record(1, g0, MIB as u64, "Member0"),
            encode_drive_record(2, g1, MIB as u64, "Member1"),
            encode_space_record(
                700,
                sp_guid,
                slab as u64,
                slab as u64,
                il as u64,
                1,
                2,
                2, // Fixed
                2, // Mirror
                0,
                0,
                "ResilientVol",
            ),
            encode_extent_record(700, 0, 0, 0, 1, data_base as u64),
            encode_extent_record(700, 0, 0, 1, 2, data_base as u64),
        ];

        // Member 0 has a higher SDBC generation (50), but its SDBB table is corrupted!
        write_metadata(&mut d0, pool_guid, g0, 0x1000, 50, &records);
        d0[0x1200 + 24] ^= 0xFF; // corrupt SDBB payload -> breaks V5 SDBB CRC-32!
                                 // Member 1 has generation 49 with intact SDBB.
        write_metadata(&mut d1, pool_guid, g1, 0x1000, 49, &records);

        let devs: Vec<Arc<dyn BlockDevice>> = vec![
            Arc::new(MemoryBlockDevice::new(d0)),
            Arc::new(MemoryBlockDevice::new(d1)),
        ];
        let spaces = assemble_storage_spaces(&devs);
        assert_eq!(spaces.len(), 1);
        assert_eq!(spaces[0].generation, 49);
        assert!(spaces[0].warnings.iter().any(|w| w.contains("fallback")));
        assert_eq!(read_all(&**spaces[0].device.as_ref().unwrap()), logical);
    }

    #[test]
    fn spacedb_checked_overflow_and_dual_parity_validation() {
        // Inferred virtual size overflow (`max_slab = u64::MAX`) returns InvalidGeometry.
        let space = SpaceRecord {
            space_id: 1,
            space_guid: "00000000-0000-0000-0000-000000000001".into(),
            space_guid_raw: [1; 16],
            friendly_name: "Overflow".into(),
            virtual_size: 0,
            slab_size: 64 * KIB as u64,
            interleave: 16 * KIB as u64,
            column_count: 1,
            copy_count: 1,
            parity_columns: 0,
            parity_layout: ParityLayout::LeftSymmetric,
            provisioning: ProvisioningType::Fixed,
            resiliency: Resiliency::Simple,
            flags: 0,
        };
        let bad_ext = SlabExtentRecord {
            space_id: 1,
            slab_number: u64::MAX,
            column_index: 0,
            copy_index: 0,
            drive_id: 1,
            physical_offset: 64 * KIB as u64,
        };
        let err = StorageSpaceDevice::new(space, &[bad_ext], BTreeMap::new()).unwrap_err();
        assert!(matches!(err, RaidError::InvalidGeometry(_)));

        // DualParity must enforce `parity_columns == 2`!
        let bad_dp = SpaceRecord {
            space_id: 2,
            space_guid: "00000000-0000-0000-0000-000000000002".into(),
            space_guid_raw: [2; 16],
            friendly_name: "BadDualParity".into(),
            virtual_size: 128 * KIB as u64,
            slab_size: 64 * KIB as u64,
            interleave: 16 * KIB as u64,
            column_count: 4,
            copy_count: 1,
            parity_columns: 1, // wrong for DualParity!
            parity_layout: ParityLayout::LeftSymmetric,
            provisioning: ProvisioningType::Fixed,
            resiliency: Resiliency::DualParity,
            flags: 0,
        };
        let dp_err = StorageSpaceDevice::new(bad_dp, &[], BTreeMap::new()).unwrap_err();
        assert!(matches!(dp_err, RaidError::InvalidGeometry(_)));
    }

    #[test]
    fn spacedb_inspects_all_gpt_storage_spaces_partitions() {
        let pool_a = [0xA0; 16];
        let pool_b = [0xB0; 16];
        let g_a = [0xA1; 16];
        let g_b = [0xB1; 16];
        let sp_a = [0xA2; 16];
        let sp_b = [0xB2; 16];
        let slab = 64 * KIB;
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let part_len = MIB;

        let p1_lba = 34u64;
        let p2_lba = p1_lba + (part_len as u64 / 512);
        let total_bytes = (p2_lba as usize * 512) + part_len + 34 * 512;
        let mut raw_disk = vec![0u8; total_bytes];

        // GPT header + TWO Storage Spaces partitions on the same disk.
        let gpt = 512usize;
        raw_disk[gpt..gpt + 8].copy_from_slice(b"EFI PART");
        raw_disk[gpt + 72..gpt + 80].copy_from_slice(&2u64.to_le_bytes());
        raw_disk[gpt + 80..gpt + 84].copy_from_slice(&128u32.to_le_bytes());
        raw_disk[gpt + 84..gpt + 88].copy_from_slice(&128u32.to_le_bytes());

        for (idx, first_lba) in [p1_lba, p2_lba].into_iter().enumerate() {
            let entry = 2 * 512 + idx * 128;
            raw_disk[entry..entry + 16].copy_from_slice(&GPT_STORAGE_SPACES_TYPE);
            raw_disk[entry + 32..entry + 40].copy_from_slice(&first_lba.to_le_bytes());
            let last_lba = first_lba + (part_len as u64 / 512) - 1;
            raw_disk[entry + 40..entry + 48].copy_from_slice(&last_lba.to_le_bytes());
        }

        let data_a = pattern(slab, 801);
        let data_b = pattern(slab, 802);

        let p1_off = (p1_lba * 512) as usize;
        let p2_off = (p2_lba * 512) as usize;
        raw_disk[p1_off + data_base..p1_off + data_base + slab].copy_from_slice(&data_a);
        raw_disk[p2_off + data_base..p2_off + data_base + slab].copy_from_slice(&data_b);

        let recs_a = vec![
            encode_pool_record(1, pool_a, slab as u64, "PoolA"),
            encode_drive_record(1, g_a, part_len as u64, "PartA"),
            encode_space_record(
                10,
                sp_a,
                slab as u64,
                slab as u64,
                il as u64,
                1,
                1,
                2,
                1,
                0,
                0,
                "SpaceA",
            ),
            encode_extent_record(10, 0, 0, 0, 1, data_base as u64),
        ];
        let recs_b = vec![
            encode_pool_record(1, pool_b, slab as u64, "PoolB"),
            encode_drive_record(1, g_b, part_len as u64, "PartB"),
            encode_space_record(
                20,
                sp_b,
                slab as u64,
                slab as u64,
                il as u64,
                1,
                1,
                2,
                1,
                0,
                0,
                "SpaceB",
            ),
            encode_extent_record(20, 0, 0, 0, 1, data_base as u64),
        ];

        write_metadata(
            &mut raw_disk[p1_off..p1_off + part_len],
            pool_a,
            g_a,
            0x1000,
            1,
            &recs_a,
        );
        write_metadata(
            &mut raw_disk[p2_off..p2_off + part_len],
            pool_b,
            g_b,
            0x1000,
            2,
            &recs_b,
        );

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(raw_disk));
        let spaces = assemble_storage_spaces(&[dev]);
        assert_eq!(spaces.len(), 2);
        let sa = spaces.iter().find(|s| s.space_name == "SpaceA").unwrap();
        let sb = spaces.iter().find(|s| s.space_name == "SpaceB").unwrap();
        assert_eq!(read_all(&**sa.device.as_ref().unwrap()), data_a);
        assert_eq!(read_all(&**sb.device.as_ref().unwrap()), data_b);
    }

    #[test]
    fn spacedb_sorts_out_of_order_sdbb_block_sequences() {
        let pool_guid = [0xC0; 16];
        let g0 = [0xC1; 16];
        let sp_guid = [0xC2; 16];
        let slab = 64 * KIB;
        let il = 16 * KIB;
        let data_base = 64 * KIB;
        let logical = pattern(slab, 909);

        let mut disk = vec![0u8; MIB];
        disk[data_base..data_base + slab].copy_from_slice(&logical);

        let records = vec![
            encode_pool_record(1, pool_guid, slab as u64, "OutOfOrderPool"),
            encode_drive_record(1, g0, MIB as u64, "Disk0"),
            encode_space_record(
                1,
                sp_guid,
                slab as u64,
                slab as u64,
                il as u64,
                1,
                1,
                2,
                1,
                0,
                0,
                "MultiChunkSpaceNameThatSpansMultipleSdbbBlocks1234567890",
            ),
            encode_extent_record(1, 0, 0, 0, 1, data_base as u64),
        ];

        let (mut sdbb, block_count, _) = pack_sdbb_blocks(&records);
        // Reverse the 64-byte SDBB blocks so block_seq is descending instead of ascending!
        let mut blocks: Vec<[u8; SDBB_BLOCK_SIZE]> = sdbb.as_chunks::<SDBB_BLOCK_SIZE>().0.to_vec();
        blocks.reverse();
        sdbb.clear();
        for b in blocks {
            sdbb.extend_from_slice(&b);
        }
        let sdbb_crc = crc32_ieee(&sdbb);

        let hdr = build_spacedb_header(pool_guid, g0);
        disk[0..hdr.len()].copy_from_slice(&hdr);
        let sdbc = build_sdbc_header(pool_guid, 4, 3, 8, block_count, sdbb_crc);
        disk[0x1000..0x1000 + sdbc.len()].copy_from_slice(&sdbc);
        disk[0x1200..0x1200 + sdbb.len()].copy_from_slice(&sdbb);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(disk));
        let spaces = assemble_storage_spaces(&[dev]);
        assert_eq!(spaces.len(), 1);
        assert!(spaces[0]
            .warnings
            .iter()
            .any(|w| w.contains("out of order")));
        assert_eq!(read_all(&**spaces[0].device.as_ref().unwrap()), logical);
    }

    #[test]
    fn spacedb_rejects_zero_based_enums_and_skips_deleted_spaces() {
        let sp_guid = [0xD1; 16];
        // ProvisioningType = 0 (invalid; Windows uses 1=Thin, 2=Fixed) -> Malformed.
        let bad_prov = encode_space_record(
            1,
            sp_guid,
            64 * KIB as u64,
            64 * KIB as u64,
            16 * KIB as u64,
            1,
            1,
            0,
            1,
            0,
            0,
            "BadProv",
        );
        assert!(matches!(
            parse_space_record(&bad_prov, 0),
            SpaceParseOutcome::Malformed
        ));

        // Resiliency = 0 (invalid; Windows uses 1=Simple, 2=Mirror, 3=Parity) -> Malformed.
        let bad_resil = encode_space_record(
            2,
            sp_guid,
            64 * KIB as u64,
            64 * KIB as u64,
            16 * KIB as u64,
            1,
            1,
            2,
            0,
            0,
            0,
            "BadResil",
        );
        assert!(matches!(
            parse_space_record(&bad_resil, 0),
            SpaceParseOutcome::Malformed
        ));

        // Deleted space (`L4 == 0`) -> Deleted (skipped cleanly without malformed warning).
        let mut del_body = Vec::new();
        push_var_be_u64(&mut del_body, 3); // D2 space_id
        push_var_be_u64(&mut del_body, 1); // D3 serial
        del_body.extend_from_slice(&sp_guid);
        del_body.extend_from_slice(&0u16.to_be_bytes()); // L4 == 0 => deleted
        let del_rec = finish_sdbb_record(3, &del_body);
        assert!(matches!(
            parse_space_record(&del_rec, 0),
            SpaceParseOutcome::Deleted
        ));
    }

    #[test]
    fn real_windows_server_2025_space_and_extent_records_parse() {
        // Real Windows Server 2025 SDBB Type 3 ("BibSimple", 2-column Thin Simple, 512 MiB).
        let simple_raw: [u8; 144] = [
            0x03, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x01, 0x06, 0x01, 0x02, 0xfd, 0x4e,
            0x82, 0x37, 0xa1, 0x1f, 0x44, 0xb7, 0xaf, 0x22, 0x2a, 0x1a, 0xed, 0x21, 0x6a, 0x56,
            0x00, 0x0a, 0x00, 0x42, 0x00, 0x69, 0x00, 0x62, 0x00, 0x53, 0x00, 0x69, 0x00, 0x6d,
            0x00, 0x70, 0x00, 0x6c, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x04,
            0x20, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x12, 0x04, 0x60,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        // Real Windows Server 2025 SDBB Type 3 ("BibMirror", 2-way Thin Mirror, 256 MiB).
        let mirror_raw: [u8; 144] = [
            0x03, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5c, 0x01, 0x20, 0x01, 0x03, 0xb2, 0x34,
            0x0f, 0xc5, 0x76, 0x65, 0x41, 0x61, 0x8b, 0x4b, 0x8d, 0xa7, 0x0f, 0xb1, 0x95, 0xca,
            0x00, 0x0a, 0x00, 0x42, 0x00, 0x69, 0x00, 0x62, 0x00, 0x4d, 0x00, 0x69, 0x00, 0x72,
            0x00, 0x72, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x04,
            0x10, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x01, 0x00, 0x00, 0x02, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01, 0x01, 0x12,
            0x04, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        // Real Windows Server 2025 SDBB Type 4 (BibSimple space_id=6, slab=0, col=0, copy=0, drive=2, phys=3).
        let extent_raw: [u8; 48] = [
            0x04, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x01, 0x02, 0x00, 0x00, 0x01,
            0x01, 0x01, 0x06, 0x00, 0x00, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02, 0x01,
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // Real Windows Server 2025 SDBB Type 4 (3-col space_id=0x1e, logical slab=3, col=2, copy=0, drive=2, phys=2).
        let extent_3col_raw: [u8; 48] = [
            0x04, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x17, 0x00, 0x01, 0x02, 0x00, 0x04, 0x01,
            0x01, 0x01, 0x1e, 0x01, 0x03, 0x01, 0x02, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff, 0x01,
            0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let mut dec = DecodedRecords::new();
        let mut warnings = Vec::new();
        parse_sdbb_record(&simple_raw, &mut dec, &mut warnings);
        parse_sdbb_record(&mirror_raw, &mut dec, &mut warnings);
        parse_sdbb_record(&extent_raw, &mut dec, &mut warnings);
        parse_sdbb_record(&extent_3col_raw, &mut dec, &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        let (_, simple) = dec.spaces.get(&6).unwrap();
        assert_eq!(simple.friendly_name, "BibSimple");
        assert_eq!(simple.virtual_size, 512 * MIB as u64);
        assert_eq!(simple.slab_size, 256 * MIB as u64);
        assert_eq!(simple.resiliency, Resiliency::Simple);
        assert_eq!(simple.column_count, 2);
        assert_eq!(simple.copy_count, 1);
        assert_eq!(simple.interleave, 256 * KIB as u64);

        let (_, mirror) = dec.spaces.get(&0x20).unwrap();
        assert_eq!(mirror.friendly_name, "BibMirror");
        assert_eq!(mirror.virtual_size, 256 * MIB as u64);
        assert_eq!(mirror.slab_size, 256 * MIB as u64);
        assert_eq!(mirror.resiliency, Resiliency::Mirror);
        assert_eq!(mirror.column_count, 1);
        assert_eq!(mirror.copy_count, 2);
        assert_eq!(mirror.interleave, 256 * KIB as u64);

        let (_, ext, is_modern) = dec.extents.get(&(6, 0, 0, 0)).unwrap();
        assert!(is_modern);
        assert_eq!(ext.drive_id, 2);
        assert_eq!(ext.physical_offset, 3);

        let (_, ext3, is_modern3) = dec.extents.get(&(0x1e, 3, 2, 0)).unwrap();
        assert!(is_modern3);
        assert_eq!(ext3.drive_id, 2);
        assert_eq!(ext3.physical_offset, 2);
    }
}
