//! Offline Windows Volume Shadow Copy Service (VSS) parser and block-diff overlay.
//!
//! Windows VSS stores Copy-on-Write (CoW) differential volume snapshots on NTFS volumes:
//! - A **VSS Volume Header** at volume byte offset `0x1E00` starting with the VSS identifier
//!   GUID (`3808876b-c176-4e48-b7ae-04046e6cc752`, raw LE bytes
//!   `6B870838-76C1-484E-B7AE-04046E6CC752`), pointing to the **VSS Catalog**.
//! - Chained 16 KiB **Catalog Blocks** (record type `0x02`) containing 128-byte catalog
//!   entries:
//!   - Type `0x02` (Store Info): volume size, store GUID, sequence number, creation FILETIME.
//!   - Type `0x03` (Store Blocklist/Locations): store blocklist offset, store GUID, store
//!     header offset, block range list offset, bitmap offset, NTFS file reference.
//! - Chained 16 KiB **Store Blocklists** (record type `0x04`) of 32-byte block descriptors
//!   mapping 16 KiB original volume offsets to their historical CoW copies inside the store
//!   files (`System Volume Information\{<store-guid>}{3808876b-c176-4e48-b7ae-04046e6cc752}`),
//!   including 512-byte sector-granularity partial overlays (`flags & 0x02`).
//!
//! [`VssOverlayDevice`] wraps the live volume [`BlockDevice`] with the merged differential
//! table for any discovered shadow copy, allowing `NtfsDriver` to mount, scan, and read
//! historical snapshots read-only.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bib_fs::read_from_extents;
use bib_io::BlockDevice;

use crate::boot::BootSector;
use crate::index::{parse_index_root, parse_indx_block};
use crate::mft::Mft;
use crate::record::{attr_type, ref_record, ParseOptions};
use crate::runs::runs_to_extents;
use crate::util::{corrupt, slice, u32_at, u64_at, Result};

/// Volume byte offset of the VSS Volume Header (`7680` bytes).
pub const VSS_VOLUME_HEADER_OFFSET: u64 = 0x1E00;
/// VSS metadata/CoW block size (16 KiB).
pub const VSS_BLOCK_SIZE: u64 = 16 * 1024;
/// Size of a VSS common block header (128 bytes).
pub const VSS_BLOCK_HEADER_SIZE: usize = 128;
/// Size of one VSS catalog entry (128 bytes).
pub const VSS_CATALOG_ENTRY_SIZE: usize = 128;
/// Size of one VSS store block descriptor (32 bytes).
pub const VSS_BLOCK_DESCRIPTOR_SIZE: usize = 32;
/// Size of one VSS store block range entry (24 bytes).
pub const VSS_BLOCK_RANGE_SIZE: usize = 24;
/// Sector granularity of VSS overlay bitmaps (512 bytes; 32 sectors per 16 KiB block).
pub const VSS_SECTOR_SIZE: u64 = 512;

/// VSS identifier GUID (`3808876b-c176-4e48-b7ae-04046e6cc752`) in Microsoft LE byte order
/// (`6B870838-76C1-484E-B7AE-04046E6CC752`).
pub const VSS_IDENTIFIER: [u8; 16] = [
    0x6B, 0x87, 0x08, 0x38, 0x76, 0xC1, 0x48, 0x4E, 0xB7, 0xAE, 0x04, 0x04, 0x6E, 0x6C, 0xC7, 0x52,
];

/// Canonical suffix of VSS store filenames under `System Volume Information`.
pub const VSS_STORE_FILENAME_SUFFIX: &str = "{3808876b-c176-4e48-b7ae-04046e6cc752}";

/// VSS block record types (`record_type` at header offset `0x14`).
pub mod record_type {
    /// Volume header (`0x01`).
    pub const VOLUME_HEADER: u32 = 0x01;
    /// Catalog block (`0x02`).
    pub const CATALOG_BLOCK: u32 = 0x02;
    /// Store header (`0x03`).
    pub const STORE_HEADER: u32 = 0x03;
    /// Store block list (`0x04`).
    pub const STORE_BLOCK_LIST: u32 = 0x04;
    /// Store block range list (`0x05`).
    pub const STORE_BLOCK_RANGE_LIST: u32 = 0x05;
    /// Store bitmap (`0x06`).
    pub const STORE_BITMAP: u32 = 0x06;
}

/// VSS catalog entry types (`entry_type` at entry offset `0x00`).
pub mod catalog_entry_type {
    /// Empty / unused entry (`0x00`).
    pub const EMPTY: u64 = 0x00;
    /// End of catalog block (`0x01`).
    pub const END: u64 = 0x01;
    /// Store information (volume size, store GUID, sequence, creation time) (`0x02`).
    pub const STORE_INFO: u64 = 0x02;
    /// Store blocklist / metadata offsets (`0x03`).
    pub const STORE_BLOCKLIST: u64 = 0x03;
}

/// VSS store block descriptor flags (`flags` at descriptor offset `0x18`).
pub mod block_flags {
    /// Forwarder entry (`0x01`).
    pub const IS_FORWARDER: u32 = 0x01;
    /// Partial 512-byte sector overlay using the 32-bit `bitmap` field (`0x02`).
    pub const IS_OVERLAY: u32 = 0x02;
    /// Unused / invalidated descriptor (`0x04`).
    pub const NOT_USED: u32 = 0x04;
}

/// Maximum catalog blocks followed to guard against cyclic/corrupt pointers.
const MAX_CATALOG_BLOCKS: usize = 4096;
/// Maximum store blocklist/range/bitmap blocks followed per store.
const MAX_STORE_LIST_BLOCKS: usize = 65_536;
/// Maximum block descriptors accepted per store.
const MAX_DESCRIPTORS_PER_STORE: usize = 2_000_000;
/// Maximum `$I30` `INDX` blocks walked when inspecting `System Volume Information`.
const MAX_SVI_INDX_BLOCKS: u64 = 128;

/// Formats a 16-byte Microsoft little-endian GUID as `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
pub fn format_guid(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// Parses a Microsoft GUID string `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` into 16 bytes.
pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    let mut parts = inner.split('-');
    let p1 = u32::from_str_radix(parts.next()?, 16).ok()?;
    let p2 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let p3 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some() || p4.len() != 4 || p5.len() != 12 {
        return None;
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&p1.to_le_bytes());
    out[4..6].copy_from_slice(&p2.to_le_bytes());
    out[6..8].copy_from_slice(&p3.to_le_bytes());
    for i in 0..2 {
        let byte = u8::from_str_radix(p4.get(2 * i..2 * i + 2)?, 16).ok()?;
        if let Some(slot) = out.get_mut(8 + i) {
            *slot = byte;
        }
    }
    for i in 0..6 {
        let byte = u8::from_str_radix(p5.get(2 * i..2 * i + 2)?, 16).ok()?;
        if let Some(slot) = out.get_mut(10 + i) {
            *slot = byte;
        }
    }
    Some(out)
}

/// Extracts the store GUID from a VSS store filename in `System Volume Information`:
/// `{<store-guid>}{3808876b-c176-4e48-b7ae-04046e6cc752}`.
pub fn parse_vss_store_filename(name: &str) -> Option<[u8; 16]> {
    let lower = name.to_ascii_lowercase();
    let prefix = lower.strip_suffix(VSS_STORE_FILENAME_SUFFIX)?;
    parse_guid(prefix)
}

/// Parsed VSS Volume Header (at volume offset `0x1E00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssVolumeHeader {
    /// Format version (`1` = Vista/7, `2` = Windows 8+).
    pub version: u32,
    /// Current header offset (expected `0x1E00`).
    pub current_offset: u64,
    /// Offset of the first VSS Catalog block (`0` if none).
    pub catalog_offset: u64,
    /// Maximum shadow storage size (`0` = unbounded).
    pub max_size: u64,
    /// Source volume GUID.
    pub volume_guid: [u8; 16],
    /// Shadow copy storage volume GUID.
    pub storage_volume_guid: [u8; 16],
}

/// One 32-byte block descriptor inside a VSS store blocklist (record type `0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VssBlockDescriptor {
    /// Original 16 KiB-aligned volume byte offset.
    pub original_offset: u64,
    /// Offset relative to the start of the store file.
    pub relative_store_offset: u64,
    /// Absolute byte offset on the volume where the CoW block resides.
    pub store_offset: u64,
    /// Descriptor flags ([`block_flags`]).
    pub flags: u32,
    /// 32-bit 512-byte-sector bitmap when [`block_flags::IS_OVERLAY`] is set.
    pub bitmap: u32,
}

/// One 24-byte block range entry inside a store block range list (record type `0x05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VssBlockRange {
    /// Absolute byte offset on the volume.
    pub volume_offset: u64,
    /// Offset relative to the start of the store file.
    pub relative_offset: u64,
    /// Range size in bytes.
    pub size: u64,
}

/// A store file discovered under `System Volume Information`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SviStoreFile {
    /// Store GUID parsed from filename.
    pub store_guid: [u8; 16],
    /// Filename inside `System Volume Information`.
    pub filename: String,
    /// MFT record number of the store file.
    pub mft_record: u64,
}

/// A discovered Windows VSS shadow copy store.
#[derive(Debug, Clone)]
pub struct VssStore {
    /// Store GUID (identifies both catalog entries and the `System Volume Information` file).
    pub store_guid: [u8; 16],
    /// Logical volume size recorded in catalog entry type `0x02`.
    pub volume_size: u64,
    /// Monotonic sequence / copy identifier.
    pub sequence: u64,
    /// Catalog entry flags.
    pub flags: u64,
    /// Shadow copy creation time (Windows FILETIME).
    pub creation_time: u64,
    /// Volume offset of the store blocklist (`type 0x04`).
    pub block_list_offset: u64,
    /// Volume offset of the store header (`type 0x03`).
    pub store_header_offset: u64,
    /// Volume offset of the store block range list (`type 0x05`).
    pub block_range_list_offset: u64,
    /// Volume offset of the store bitmap (`type 0x06`).
    pub bitmap_offset: u64,
    /// NTFS MFT file reference recorded in catalog entry `0x03`.
    pub ntfs_file_ref: u64,
    /// Allocated store size in bytes.
    pub allocated_size: u64,
    /// Matching `System Volume Information` store file, if found.
    pub svi_file: Option<SviStoreFile>,
    /// Parsed CoW block descriptors for this store.
    pub descriptors: Vec<VssBlockDescriptor>,
    /// Parsed block ranges (`type 0x05`) for translating relative store offsets.
    pub block_ranges: Vec<VssBlockRange>,
    /// Number of valid bitmap blocks (`type 0x06`) parsed.
    pub bitmap_blocks_parsed: usize,
}

impl VssStore {
    /// Formatted store GUID (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
    pub fn guid_string(&self) -> String {
        format_guid(&self.store_guid)
    }

    /// Translates `relative_store_offset` to an absolute volume offset using `block_ranges`.
    fn resolve_relative_offset(&self, rel: u64) -> Option<u64> {
        for r in &self.block_ranges {
            if rel >= r.relative_offset && rel < r.relative_offset.saturating_add(r.size) {
                return r.volume_offset.checked_add(rel - r.relative_offset);
            }
        }
        None
    }
}

/// All VSS metadata parsed from an NTFS volume.
#[derive(Debug, Clone)]
pub struct VssVolume {
    /// Parsed VSS Volume Header at `0x1E00`.
    pub header: VssVolumeHeader,
    /// Discovered shadow copy stores, ordered oldest first (`0` = oldest, `len - 1` = newest).
    pub stores: Vec<VssStore>,
    /// Store files found inside `System Volume Information`.
    pub svi_files: Vec<SviStoreFile>,
    /// Non-fatal parse warnings.
    pub warnings: Vec<String>,
}

/// Parses the VSS Volume Header from `buf` (at least 128 bytes read from volume offset `0x1E00`).
pub fn parse_vss_volume_header(buf: &[u8]) -> Option<VssVolumeHeader> {
    if buf.len() < 0x60 {
        return None;
    }
    if buf.get(0..16) != Some(&VSS_IDENTIFIER[..]) {
        return None;
    }
    let version = u32_at(buf, 0x10)?;
    let rec_type = u32_at(buf, 0x14)?;
    if rec_type != record_type::VOLUME_HEADER || version == 0 || version > 16 {
        return None;
    }
    let current_offset = u64_at(buf, 0x18)?;
    let catalog_offset = u64_at(buf, 0x30)?;
    let max_size = u64_at(buf, 0x38)?;
    let mut volume_guid = [0u8; 16];
    let mut storage_volume_guid = [0u8; 16];
    volume_guid.copy_from_slice(slice(buf, 0x40, 16)?);
    storage_volume_guid.copy_from_slice(slice(buf, 0x50, 16)?);
    Some(VssVolumeHeader {
        version,
        current_offset,
        catalog_offset,
        max_size,
        volume_guid,
        storage_volume_guid,
    })
}

#[derive(Debug, Clone, Copy)]
struct BlockHeader {
    #[allow(dead_code)]
    version: u32,
    record_type: u32,
    next_offset: u64,
}

fn parse_block_header(buf: &[u8]) -> Option<BlockHeader> {
    if buf.len() < VSS_BLOCK_HEADER_SIZE {
        return None;
    }
    if buf.get(0..16) != Some(&VSS_IDENTIFIER[..]) {
        return None;
    }
    Some(BlockHeader {
        version: u32_at(buf, 0x10)?,
        record_type: u32_at(buf, 0x14)?,
        next_offset: u64_at(buf, 0x28)?,
    })
}

/// Enumerates VSS store files (`{<guid>}{3808876b-c176-4e48-b7ae-04046e6cc752}`) inside the
/// NTFS volume's `System Volume Information` directory.
pub fn discover_svi_store_files(
    dev: &dyn BlockDevice,
    boot: &BootSector,
    mft: &Mft,
) -> Vec<SviStoreFile> {
    let Some(svi_rec) = find_dir_child(dev, boot, mft, 5, "System Volume Information") else {
        return Vec::new();
    };
    let entries = list_dir_entries(dev, boot, mft, svi_rec);
    let mut out = Vec::new();
    for (file_ref, name) in entries {
        if let Some(guid) = parse_vss_store_filename(&name) {
            out.push(SviStoreFile {
                store_guid: guid,
                filename: name,
                mft_record: ref_record(file_ref),
            });
        }
    }
    out
}

fn find_dir_child(
    dev: &dyn BlockDevice,
    boot: &BootSector,
    mft: &Mft,
    dir_record: u64,
    target_name: &str,
) -> Option<u64> {
    list_dir_entries(dev, boot, mft, dir_record)
        .into_iter()
        .find(|(_, name)| name.eq_ignore_ascii_case(target_name))
        .map(|(fref, _)| ref_record(fref))
}

fn list_dir_entries(
    dev: &dyn BlockDevice,
    boot: &BootSector,
    mft: &Mft,
    dir_record: u64,
) -> Vec<(u64, String)> {
    let Ok(r) = mft.read_record(dev, dir_record, ParseOptions::FULL) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(root) = r
        .attrs(attr_type::INDEX_ROOT)
        .find(|a| a.name == "$I30")
        .and_then(|a| a.value())
    {
        if let Ok((_, entries)) = parse_index_root(root) {
            for e in entries {
                out.push((e.file_ref, e.name.name));
            }
        }
    }
    if let Some(alloc) = r
        .attrs(attr_type::INDEX_ALLOCATION)
        .find(|a| a.name == "$I30")
        .and_then(|a| a.non_resident())
    {
        let bs = u64::from(boot.index_record_size.max(512));
        let map = runs_to_extents(
            &alloc.runs,
            boot.cluster_size,
            alloc.real_size,
            alloc.real_size,
            boot.total_clusters(),
        );
        let blocks = (alloc.real_size / bs).min(MAX_SVI_INDX_BLOCKS);
        for i in 0..blocks {
            let mut buf = vec![0u8; bs as usize];
            if read_from_extents(dev, &map.extents, alloc.real_size, i * bs, &mut buf).is_err() {
                continue;
            }
            if let Ok(entries) = parse_indx_block(&mut buf) {
                for e in entries {
                    out.push((e.file_ref, e.name.name));
                }
            }
        }
    }
    out
}

/// Discovers and parses offline VSS shadow copies on `dev`.
///
/// Returns `Ok(None)` when the volume has no VSS Volume Header at `0x1E00` or no catalog.
pub fn discover_vss(
    dev: &dyn BlockDevice,
    boot: Option<&BootSector>,
    mft: Option<&Mft>,
) -> Result<Option<VssVolume>> {
    if dev.len() < VSS_VOLUME_HEADER_OFFSET + 512 {
        return Ok(None);
    }
    let mut hdr_buf = [0u8; 512];
    if dev
        .read_exact_at(VSS_VOLUME_HEADER_OFFSET, &mut hdr_buf)
        .is_err()
    {
        return Ok(None);
    }
    let Some(header) = parse_vss_volume_header(&hdr_buf) else {
        return Ok(None);
    };
    let svi_files = match (boot, mft) {
        (Some(b), Some(m)) => discover_svi_store_files(dev, b, m),
        _ => Vec::new(),
    };
    if header.catalog_offset == 0 || header.catalog_offset >= dev.len() {
        return Ok(Some(VssVolume {
            header,
            stores: Vec::new(),
            svi_files,
            warnings: Vec::new(),
        }));
    }

    #[derive(Default, Clone, Copy)]
    struct StoreLocations {
        block_list_offset: u64,
        store_header_offset: u64,
        block_range_list_offset: u64,
        bitmap_offset: u64,
        ntfs_file_ref: u64,
        allocated_size: u64,
    }

    let mut warnings = Vec::new();
    let mut info_map: HashMap<[u8; 16], (u64, u64, u64, u64)> = HashMap::new();
    let mut loc_map: HashMap<[u8; 16], StoreLocations> = HashMap::new();
    let mut order: Vec<[u8; 16]> = Vec::new();

    // Walk chained 16 KiB Catalog blocks.
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cat_off = header.catalog_offset;
    let mut block_buf = vec![0u8; VSS_BLOCK_SIZE as usize];
    while cat_off != 0 && visited.len() < MAX_CATALOG_BLOCKS {
        if !visited.insert(cat_off) {
            warnings.push(format!("VSS catalog cycle detected at {cat_off:#x}"));
            break;
        }
        if cat_off.saturating_add(VSS_BLOCK_SIZE) > dev.len() {
            warnings.push(format!("VSS catalog block at {cat_off:#x} exceeds device"));
            break;
        }
        if let Err(e) = dev.read_exact_at(cat_off, &mut block_buf) {
            warnings.push(format!("VSS catalog block at {cat_off:#x} unreadable: {e}"));
            break;
        }
        let Some(bh) = parse_block_header(&block_buf) else {
            warnings.push(format!(
                "VSS catalog block at {cat_off:#x} has invalid header"
            ));
            break;
        };
        if bh.record_type != record_type::CATALOG_BLOCK {
            warnings.push(format!(
                "VSS catalog block at {cat_off:#x} has unexpected type {}",
                bh.record_type
            ));
            break;
        }

        let entries_area = block_buf.get(VSS_BLOCK_HEADER_SIZE..).unwrap_or_default();
        for entry in entries_area.as_chunks::<VSS_CATALOG_ENTRY_SIZE>().0 {
            let etype = u64_at(entry, 0).unwrap_or(0);
            match etype {
                catalog_entry_type::EMPTY => continue,
                catalog_entry_type::END => break,
                catalog_entry_type::STORE_INFO => {
                    let volume_size = u64_at(entry, 8).unwrap_or(0);
                    let mut guid = [0u8; 16];
                    if let Some(g) = slice(entry, 16, 16) {
                        guid.copy_from_slice(g);
                    }
                    let sequence = u64_at(entry, 32).unwrap_or(0);
                    let flags = u64_at(entry, 40).unwrap_or(0);
                    let creation_time = u64_at(entry, 48).unwrap_or(0);
                    if !info_map.contains_key(&guid) && !loc_map.contains_key(&guid) {
                        order.push(guid);
                    }
                    info_map.insert(guid, (volume_size, sequence, flags, creation_time));
                }
                catalog_entry_type::STORE_BLOCKLIST => {
                    let block_list_offset = u64_at(entry, 8).unwrap_or(0);
                    let mut guid = [0u8; 16];
                    if let Some(g) = slice(entry, 16, 16) {
                        guid.copy_from_slice(g);
                    }
                    let store_header_offset = u64_at(entry, 32).unwrap_or(0);
                    let block_range_list_offset = u64_at(entry, 40).unwrap_or(0);
                    let bitmap_offset = u64_at(entry, 48).unwrap_or(0);
                    let ntfs_file_ref = u64_at(entry, 56).unwrap_or(0);
                    let allocated_size = u64_at(entry, 64).unwrap_or(0);
                    if !info_map.contains_key(&guid) && !loc_map.contains_key(&guid) {
                        order.push(guid);
                    }
                    loc_map.insert(
                        guid,
                        StoreLocations {
                            block_list_offset,
                            store_header_offset,
                            block_range_list_offset,
                            bitmap_offset,
                            ntfs_file_ref,
                            allocated_size,
                        },
                    );
                }
                _ => {}
            }
        }
        cat_off = bh.next_offset;
    }

    let svi_by_guid: HashMap<[u8; 16], SviStoreFile> = svi_files
        .iter()
        .cloned()
        .map(|f| (f.store_guid, f))
        .collect();

    let mut stores = Vec::new();
    for guid in order {
        let Some(&(volume_size, sequence, flags, creation_time)) = info_map.get(&guid) else {
            continue;
        };
        let loc = loc_map.get(&guid).copied().unwrap_or_default();

        let block_ranges =
            parse_store_block_ranges(dev, loc.block_range_list_offset, &mut warnings);
        let descriptors = parse_store_block_list(dev, loc.block_list_offset, &mut warnings);
        let bitmap_blocks_parsed = count_store_bitmap_blocks(dev, loc.bitmap_offset);

        stores.push(VssStore {
            store_guid: guid,
            volume_size,
            sequence,
            flags,
            creation_time,
            block_list_offset: loc.block_list_offset,
            store_header_offset: loc.store_header_offset,
            block_range_list_offset: loc.block_range_list_offset,
            bitmap_offset: loc.bitmap_offset,
            ntfs_file_ref: loc.ntfs_file_ref,
            allocated_size: loc.allocated_size,
            svi_file: svi_by_guid.get(&guid).cloned(),
            descriptors,
            block_ranges,
            bitmap_blocks_parsed,
        });
    }

    // Order stores chronologically: oldest first (lowest sequence / creation_time).
    stores.sort_by_key(|s| (s.sequence, s.creation_time));

    Ok(Some(VssVolume {
        header,
        stores,
        svi_files,
        warnings,
    }))
}

fn parse_store_block_list(
    dev: &dyn BlockDevice,
    start_offset: u64,
    warnings: &mut Vec<String>,
) -> Vec<VssBlockDescriptor> {
    let mut out = Vec::new();
    if start_offset == 0 {
        return out;
    }
    let mut visited = HashSet::new();
    let mut off = start_offset;
    let mut buf = vec![0u8; VSS_BLOCK_SIZE as usize];
    while off != 0 && visited.len() < MAX_STORE_LIST_BLOCKS && out.len() < MAX_DESCRIPTORS_PER_STORE
    {
        if !visited.insert(off) {
            warnings.push(format!("VSS store blocklist cycle at {off:#x}"));
            break;
        }
        if off.saturating_add(VSS_BLOCK_SIZE) > dev.len() {
            warnings.push(format!("VSS store blocklist at {off:#x} exceeds device"));
            break;
        }
        if dev.read_exact_at(off, &mut buf).is_err() {
            break;
        }
        let Some(bh) = parse_block_header(&buf) else {
            break;
        };
        if bh.record_type != record_type::STORE_BLOCK_LIST {
            break;
        }
        let body = buf.get(VSS_BLOCK_HEADER_SIZE..).unwrap_or_default();
        for raw in body.as_chunks::<VSS_BLOCK_DESCRIPTOR_SIZE>().0 {
            if out.len() >= MAX_DESCRIPTORS_PER_STORE {
                break;
            }
            let original_offset = u64_at(raw, 0).unwrap_or(0);
            let relative_store_offset = u64_at(raw, 8).unwrap_or(0);
            let store_offset = u64_at(raw, 16).unwrap_or(0);
            let flags = u32_at(raw, 24).unwrap_or(0);
            let bitmap = u32_at(raw, 28).unwrap_or(0);
            if original_offset == 0 && relative_store_offset == 0 && store_offset == 0 && flags == 0
            {
                break;
            }
            if flags & block_flags::NOT_USED != 0 {
                continue;
            }
            out.push(VssBlockDescriptor {
                original_offset,
                relative_store_offset,
                store_offset,
                flags,
                bitmap,
            });
        }
        off = bh.next_offset;
    }
    out
}

fn parse_store_block_ranges(
    dev: &dyn BlockDevice,
    start_offset: u64,
    warnings: &mut Vec<String>,
) -> Vec<VssBlockRange> {
    let mut out = Vec::new();
    if start_offset == 0 {
        return out;
    }
    let mut visited = HashSet::new();
    let mut off = start_offset;
    let mut buf = vec![0u8; VSS_BLOCK_SIZE as usize];
    while off != 0 && visited.len() < MAX_STORE_LIST_BLOCKS {
        if !visited.insert(off) {
            warnings.push(format!("VSS block range list cycle at {off:#x}"));
            break;
        }
        if off.saturating_add(VSS_BLOCK_SIZE) > dev.len() {
            break;
        }
        if dev.read_exact_at(off, &mut buf).is_err() {
            break;
        }
        let Some(bh) = parse_block_header(&buf) else {
            break;
        };
        if bh.record_type != record_type::STORE_BLOCK_RANGE_LIST {
            break;
        }
        let body = buf.get(VSS_BLOCK_HEADER_SIZE..).unwrap_or_default();
        for raw in body.as_chunks::<VSS_BLOCK_RANGE_SIZE>().0 {
            let volume_offset = u64_at(raw, 0).unwrap_or(0);
            let relative_offset = u64_at(raw, 8).unwrap_or(0);
            let size = u64_at(raw, 16).unwrap_or(0);
            if volume_offset == 0 && relative_offset == 0 && size == 0 {
                break;
            }
            out.push(VssBlockRange {
                volume_offset,
                relative_offset,
                size,
            });
        }
        off = bh.next_offset;
    }
    out
}

fn count_store_bitmap_blocks(dev: &dyn BlockDevice, start_offset: u64) -> usize {
    if start_offset == 0 {
        return 0;
    }
    let mut visited = HashSet::new();
    let mut off = start_offset;
    let mut hdr = [0u8; VSS_BLOCK_HEADER_SIZE];
    let mut count = 0usize;
    while off != 0 && visited.len() < MAX_STORE_LIST_BLOCKS {
        if !visited.insert(off) || off.saturating_add(VSS_BLOCK_SIZE) > dev.len() {
            break;
        }
        if dev.read_exact_at(off, &mut hdr).is_err() {
            break;
        }
        let Some(bh) = parse_block_header(&hdr) else {
            break;
        };
        if bh.record_type != record_type::STORE_BITMAP {
            break;
        }
        count += 1;
        off = bh.next_offset;
    }
    count
}

/// How a single 16 KiB volume block is sourced in a [`VssOverlayDevice`].
#[derive(Debug, Clone)]
enum OverlayBlock {
    /// Entire 16 KiB block redirected to this absolute volume offset.
    Full(u64),
    /// Sector-level (512-byte) partial overlay: `Some(abs_sector_offset)` or `None` (live).
    Sectors(Box<[Option<u64>; 32]>),
}

/// Read-only [`BlockDevice`] overlaying a VSS shadow copy's historical Copy-on-Write diff
/// chain onto the live volume.
#[derive(Debug, Clone)]
pub struct VssOverlayDevice {
    base: Arc<dyn BlockDevice>,
    len: u64,
    /// Map from 16 KiB-aligned original volume offset -> historical data source.
    blocks: BTreeMap<u64, OverlayBlock>,
    /// Index of the snapshot in `VssVolume::stores`.
    snapshot_index: usize,
}

impl VssOverlayDevice {
    /// Builds a read-only overlay for snapshot `snapshot_index` from `vss`.
    ///
    /// Because VSS stores are differential backwards in time, snapshot `i` overlays
    /// `stores[i]` first, falling through to `stores[i + 1]`, ..., `stores[n - 1]`, and
    /// finally to the live volume `base`.
    pub fn open(
        base: Arc<dyn BlockDevice>,
        vss: &VssVolume,
        snapshot_index: usize,
    ) -> Result<Self> {
        let store = vss
            .stores
            .get(snapshot_index)
            .ok_or_else(|| corrupt(format!("VSS snapshot index {snapshot_index} out of range")))?;
        let base_len = base.len();
        let len = if store.volume_size > 0 && store.volume_size <= base_len {
            store.volume_size
        } else {
            base_len
        };

        // Pre-merge diff tables from newest store down to `snapshot_index` (closest to target
        // time), resolving `IS_FORWARDER` indirections and masking `relative_store_offset` to
        // the 16 KiB `VSS_BLOCK_SIZE` boundary (`!(VSS_BLOCK_SIZE - 1)` = `!0x3FFF`).
        const REL_OFFSET_MASK: u64 = !(VSS_BLOCK_SIZE - 1);
        const MAX_FORWARDER_DEPTH: usize = 32;

        let mut blocks: BTreeMap<u64, OverlayBlock> = BTreeMap::new();
        for s in vss
            .stores
            .get(snapshot_index..)
            .unwrap_or_default()
            .iter()
            .rev()
        {
            let mut store_leaves: BTreeMap<u64, OverlayBlock> = BTreeMap::new();
            let mut store_forwarders: HashMap<u64, Option<u64>> = HashMap::new();

            for desc in &s.descriptors {
                let orig = desc.original_offset;
                if orig % VSS_BLOCK_SIZE != 0 || orig >= len {
                    continue;
                }
                if desc.flags & block_flags::IS_FORWARDER != 0 {
                    let target = if desc.store_offset != 0 {
                        Some(desc.store_offset)
                    } else if desc.relative_store_offset != 0 {
                        s.resolve_relative_offset(desc.relative_store_offset & REL_OFFSET_MASK)
                    } else {
                        None
                    };
                    let valid_target = target.filter(|&t| t % VSS_BLOCK_SIZE == 0 && t < len);
                    store_forwarders.entry(orig).or_insert(valid_target);
                    continue;
                }
                let src_off = if desc.store_offset != 0 {
                    desc.store_offset
                } else if let Some(resolved) =
                    s.resolve_relative_offset(desc.relative_store_offset & REL_OFFSET_MASK)
                {
                    resolved
                } else {
                    continue;
                };
                if src_off.saturating_add(VSS_BLOCK_SIZE) > base_len {
                    continue;
                }
                let is_overlay = desc.flags & block_flags::IS_OVERLAY != 0;
                match store_leaves.get_mut(&orig) {
                    Some(OverlayBlock::Full(_)) => {}
                    Some(OverlayBlock::Sectors(sectors)) => {
                        if !is_overlay {
                            for (bit, slot) in sectors.iter_mut().enumerate() {
                                if slot.is_none() {
                                    *slot = Some(src_off + bit as u64 * VSS_SECTOR_SIZE);
                                }
                            }
                        } else {
                            for (bit, slot) in sectors.iter_mut().enumerate() {
                                if slot.is_none() && (desc.bitmap & (1u32 << bit)) != 0 {
                                    *slot = Some(src_off + bit as u64 * VSS_SECTOR_SIZE);
                                }
                            }
                        }
                    }
                    None => {
                        if !is_overlay {
                            store_leaves.insert(orig, OverlayBlock::Full(src_off));
                        } else {
                            let mut sectors = Box::new([None; 32]);
                            for (bit, slot) in sectors.iter_mut().enumerate() {
                                if (desc.bitmap & (1u32 << bit)) != 0 {
                                    *slot = Some(src_off + bit as u64 * VSS_SECTOR_SIZE);
                                }
                            }
                            store_leaves.insert(orig, OverlayBlock::Sectors(sectors));
                        }
                    }
                }
            }

            // Overlay this store's leaf descriptors on top of newer stores' merged map.
            for (orig, leaf) in &store_leaves {
                match leaf {
                    OverlayBlock::Full(src_off) => {
                        blocks.insert(*orig, OverlayBlock::Full(*src_off));
                    }
                    OverlayBlock::Sectors(new_secs) => match blocks.get_mut(orig) {
                        None => {
                            blocks.insert(*orig, OverlayBlock::Sectors(new_secs.clone()));
                        }
                        Some(OverlayBlock::Full(old_src)) => {
                            let old_base = *old_src;
                            let mut merged = Box::new([None; 32]);
                            for (bit, slot) in merged.iter_mut().enumerate() {
                                *slot = new_secs
                                    .get(bit)
                                    .copied()
                                    .flatten()
                                    .or(Some(old_base + bit as u64 * VSS_SECTOR_SIZE));
                            }
                            blocks.insert(*orig, OverlayBlock::Sectors(merged));
                        }
                        Some(OverlayBlock::Sectors(old_secs)) => {
                            for (bit, slot) in old_secs.iter_mut().enumerate() {
                                if let Some(mapped) = new_secs.get(bit).copied().flatten() {
                                    *slot = Some(mapped);
                                }
                            }
                        }
                    },
                }
            }

            // Resolve forwarder entries for blocks that do not have a leaf override in this store.
            let mut resolved_fwd: Vec<(u64, OverlayBlock)> = Vec::new();
            for (&orig, &initial_target) in &store_forwarders {
                if store_leaves.contains_key(&orig) {
                    continue;
                }
                let Some(mut target) = initial_target else {
                    continue;
                };
                if target == orig {
                    // Same-offset forwarder: pass through to newer stores / live volume.
                    continue;
                }
                let mut seen = HashSet::new();
                seen.insert(orig);
                let mut hops = 0usize;
                let mut valid_chain = true;
                while hops < MAX_FORWARDER_DEPTH {
                    if !seen.insert(target) {
                        valid_chain = false;
                        break;
                    }
                    if store_leaves.contains_key(&target) {
                        break;
                    }
                    match store_forwarders.get(&target).copied().flatten() {
                        Some(next) if next != target => {
                            target = next;
                            hops += 1;
                        }
                        _ => break,
                    }
                }
                if !valid_chain || hops >= MAX_FORWARDER_DEPTH {
                    continue;
                }
                if let Some(resolved) = blocks.get(&target).cloned() {
                    resolved_fwd.push((orig, resolved));
                } else if target.saturating_add(VSS_BLOCK_SIZE) <= base_len {
                    resolved_fwd.push((orig, OverlayBlock::Full(target)));
                }
            }
            for (orig, resolved) in resolved_fwd {
                blocks.insert(orig, resolved);
            }
        }

        Ok(Self {
            base,
            len,
            blocks,
            snapshot_index,
        })
    }

    /// Snapshot index represented by this overlay.
    pub fn snapshot_index(&self) -> usize {
        self.snapshot_index
    }

    /// Number of 16 KiB volume blocks redirected by this snapshot's diff table.
    pub fn mapped_block_count(&self) -> usize {
        self.blocks.len()
    }
}

impl BlockDevice for VssOverlayDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from((self.len - offset).min(buf.len() as u64)).unwrap_or(buf.len());
        let mut done = 0usize;

        while done < want {
            let pos = offset + done as u64;
            let block_base = pos - (pos % VSS_BLOCK_SIZE);
            let within_block = (pos - block_base) as usize;
            let chunk = ((VSS_BLOCK_SIZE as usize) - within_block).min(want - done);

            match self.blocks.get(&block_base) {
                None => {
                    let dst = buf.get_mut(done..done + chunk).unwrap_or_default();
                    let n = self.base.read_at(pos, dst)?;
                    done += n;
                    if n < chunk {
                        break;
                    }
                }
                Some(OverlayBlock::Full(store_off)) => {
                    let dst = buf.get_mut(done..done + chunk).unwrap_or_default();
                    let n = self.base.read_at(store_off + within_block as u64, dst)?;
                    done += n;
                    if n < chunk {
                        break;
                    }
                }
                Some(OverlayBlock::Sectors(sectors)) => {
                    let mut block_done = 0usize;
                    while block_done < chunk {
                        let cur_pos = pos + block_done as u64;
                        let sec_idx = ((cur_pos - block_base) / VSS_SECTOR_SIZE) as usize;
                        let sec_within = (cur_pos % VSS_SECTOR_SIZE) as usize;
                        let sec_take =
                            ((VSS_SECTOR_SIZE as usize) - sec_within).min(chunk - block_done);
                        let src_addr = match sectors.get(sec_idx).copied().flatten() {
                            Some(mapped_sec) => mapped_sec + sec_within as u64,
                            None => cur_pos,
                        };
                        let dst = buf
                            .get_mut(done + block_done..done + block_done + sec_take)
                            .unwrap_or_default();
                        let n = self.base.read_at(src_addr, dst)?;
                        block_done += n;
                        if n < sec_take {
                            done += block_done;
                            return Ok(done);
                        }
                    }
                    done += block_done;
                }
            }
        }

        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.base.block_size()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bib_io::MemoryBlockDevice;

    fn write_block_hdr(img: &mut [u8], off: usize, rec_type: u32, next_off: u64) {
        img[off..off + 16].copy_from_slice(&VSS_IDENTIFIER);
        img[off + 0x10..off + 0x14].copy_from_slice(&1u32.to_le_bytes());
        img[off + 0x14..off + 0x18].copy_from_slice(&rec_type.to_le_bytes());
        img[off + 0x20..off + 0x28].copy_from_slice(&(off as u64).to_le_bytes());
        img[off + 0x28..off + 0x30].copy_from_slice(&next_off.to_le_bytes());
    }

    #[test]
    fn parses_guid_and_store_filenames() {
        let g = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ];
        let s = format_guid(&g);
        assert_eq!(s, "{44332211-6655-8877-99aa-bbccddeeff01}");
        assert_eq!(parse_guid(&s), Some(g));
        let fname = format!("{s}{VSS_STORE_FILENAME_SUFFIX}");
        assert_eq!(parse_vss_store_filename(&fname), Some(g));
        assert!(parse_vss_store_filename("not-a-store.bin").is_none());
    }

    #[test]
    fn binary_vss_catalog_and_multisnapshot_overlay() {
        // 512 KiB synthetic volume with 32 x 16 KiB blocks.
        let bs = VSS_BLOCK_SIZE as usize;
        let vol_size = 32 * bs;
        let mut img = vec![0u8; vol_size];

        // Live blocks:
        // Block 2 (0x8000): live = 'C' (was 'A' at Snap 0, 'B' at Snap 1)
        // Block 3 (0xC000): live = 'Y' (was 'X' at Snap 0 AND Snap 1; only modified after Snap 1!)
        // Block 4 (0x10000): live = 'L' (sector 0 was 'O' at Snap 0 via overlay bitmap bit 0!)
        img[2 * bs..3 * bs].fill(b'C');
        img[3 * bs..4 * bs].fill(b'Y');
        img[4 * bs..5 * bs].fill(b'L');

        // Place VSS Volume Header at 0x1E00 pointing to catalog at block 10 (10 * 16 KiB).
        let cat_off = 10 * bs;
        let vh = VSS_VOLUME_HEADER_OFFSET as usize;
        img[vh..vh + 16].copy_from_slice(&VSS_IDENTIFIER);
        img[vh + 0x10..vh + 0x14].copy_from_slice(&2u32.to_le_bytes());
        img[vh + 0x14..vh + 0x18].copy_from_slice(&record_type::VOLUME_HEADER.to_le_bytes());
        img[vh + 0x18..vh + 0x20].copy_from_slice(&VSS_VOLUME_HEADER_OFFSET.to_le_bytes());
        img[vh + 0x30..vh + 0x38].copy_from_slice(&(cat_off as u64).to_le_bytes());

        let guid0 = [0x10u8; 16];
        let guid1 = [0x20u8; 16];
        let bl0_off = 11 * bs;
        let bl1_off = 12 * bs;
        let br0_off = 13 * bs;
        let bm0_off = 14 * bs;
        let store0_blk2 = 16 * bs; // holds 'A'
        let store0_blk4 = 17 * bs; // sector 0 holds 'O'
        let store1_blk2 = 18 * bs; // holds 'B'
        let store1_blk3 = 19 * bs; // holds 'X'

        img[store0_blk2..store0_blk2 + bs].fill(b'A');
        img[store0_blk4..store0_blk4 + 512].fill(b'O');
        img[store1_blk2..store1_blk2 + bs].fill(b'B');
        img[store1_blk3..store1_blk3 + bs].fill(b'X');

        // Catalog block at block 10.
        write_block_hdr(&mut img, cat_off, record_type::CATALOG_BLOCK, 0);
        let mut e = cat_off + VSS_BLOCK_HEADER_SIZE;
        // Store 0: Type 0x02 (oldest: seq=1, time=T0)
        img[e..e + 8].copy_from_slice(&catalog_entry_type::STORE_INFO.to_le_bytes());
        img[e + 8..e + 16].copy_from_slice(&(vol_size as u64).to_le_bytes());
        img[e + 16..e + 32].copy_from_slice(&guid0);
        img[e + 32..e + 40].copy_from_slice(&1u64.to_le_bytes());
        img[e + 48..e + 56].copy_from_slice(&133_200_000_000_000_000u64.to_le_bytes());
        e += VSS_CATALOG_ENTRY_SIZE;
        // Store 0: Type 0x03
        img[e..e + 8].copy_from_slice(&catalog_entry_type::STORE_BLOCKLIST.to_le_bytes());
        img[e + 8..e + 16].copy_from_slice(&(bl0_off as u64).to_le_bytes());
        img[e + 16..e + 32].copy_from_slice(&guid0);
        img[e + 40..e + 48].copy_from_slice(&(br0_off as u64).to_le_bytes());
        img[e + 48..e + 56].copy_from_slice(&(bm0_off as u64).to_le_bytes());
        e += VSS_CATALOG_ENTRY_SIZE;
        // Store 1: Type 0x02 (newer: seq=2, time=T1)
        img[e..e + 8].copy_from_slice(&catalog_entry_type::STORE_INFO.to_le_bytes());
        img[e + 8..e + 16].copy_from_slice(&(vol_size as u64).to_le_bytes());
        img[e + 16..e + 32].copy_from_slice(&guid1);
        img[e + 32..e + 40].copy_from_slice(&2u64.to_le_bytes());
        img[e + 48..e + 56].copy_from_slice(&133_200_100_000_000_000u64.to_le_bytes());
        e += VSS_CATALOG_ENTRY_SIZE;
        // Store 1: Type 0x03
        img[e..e + 8].copy_from_slice(&catalog_entry_type::STORE_BLOCKLIST.to_le_bytes());
        img[e + 8..e + 16].copy_from_slice(&(bl1_off as u64).to_le_bytes());
        img[e + 16..e + 32].copy_from_slice(&guid1);

        // Store 0 blocklist at bl0_off: block 2 -> store0_blk2 (full), block 4 -> store0_blk4 (overlay bit 0).
        write_block_hdr(&mut img, bl0_off, record_type::STORE_BLOCK_LIST, 0);
        let d0 = bl0_off + VSS_BLOCK_HEADER_SIZE;
        img[d0..d0 + 8].copy_from_slice(&((2 * bs) as u64).to_le_bytes());
        img[d0 + 16..d0 + 24].copy_from_slice(&(store0_blk2 as u64).to_le_bytes());
        let d1 = d0 + VSS_BLOCK_DESCRIPTOR_SIZE;
        img[d1..d1 + 8].copy_from_slice(&((4 * bs) as u64).to_le_bytes());
        img[d1 + 16..d1 + 24].copy_from_slice(&(store0_blk4 as u64).to_le_bytes());
        img[d1 + 24..d1 + 28].copy_from_slice(&block_flags::IS_OVERLAY.to_le_bytes());
        img[d1 + 28..d1 + 32].copy_from_slice(&0x0000_0001u32.to_le_bytes());

        // Store 0 block range list (type 0x05) and bitmap (type 0x06).
        write_block_hdr(&mut img, br0_off, record_type::STORE_BLOCK_RANGE_LIST, 0);
        let r0 = br0_off + VSS_BLOCK_HEADER_SIZE;
        img[r0..r0 + 8].copy_from_slice(&(store0_blk2 as u64).to_le_bytes());
        img[r0 + 8..r0 + 16].copy_from_slice(&0u64.to_le_bytes());
        img[r0 + 16..r0 + 24].copy_from_slice(&((2 * bs) as u64).to_le_bytes());
        write_block_hdr(&mut img, bm0_off, record_type::STORE_BITMAP, 0);

        // Store 1 blocklist at bl1_off: block 2 -> store1_blk2, block 3 -> store1_blk3.
        write_block_hdr(&mut img, bl1_off, record_type::STORE_BLOCK_LIST, 0);
        let s1d0 = bl1_off + VSS_BLOCK_HEADER_SIZE;
        img[s1d0..s1d0 + 8].copy_from_slice(&((2 * bs) as u64).to_le_bytes());
        img[s1d0 + 16..s1d0 + 24].copy_from_slice(&(store1_blk2 as u64).to_le_bytes());
        let s1d1 = s1d0 + VSS_BLOCK_DESCRIPTOR_SIZE;
        img[s1d1..s1d1 + 8].copy_from_slice(&((3 * bs) as u64).to_le_bytes());
        img[s1d1 + 16..s1d1 + 24].copy_from_slice(&(store1_blk3 as u64).to_le_bytes());

        let base: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let vss = discover_vss(base.as_ref(), None, None).unwrap().unwrap();
        assert_eq!(vss.stores.len(), 2);
        assert_eq!(vss.stores[0].sequence, 1);
        assert_eq!(vss.stores[0].bitmap_blocks_parsed, 1);
        assert_eq!(vss.stores[0].block_ranges.len(), 1);
        assert_eq!(vss.stores[1].sequence, 2);

        // Snapshot 0 (oldest): block 2 == 'A', block 3 == 'X' (inherited from Store 1!),
        // block 4 sector 0 == 'O' and sectors 1..32 == 'L' (partial overlay!).
        let ov0 = VssOverlayDevice::open(Arc::clone(&base), &vss, 0).unwrap();
        let mut buf = vec![0u8; bs];
        ov0.read_exact_at((2 * bs) as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == b'A'));
        ov0.read_exact_at((3 * bs) as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == b'X'));
        ov0.read_exact_at((4 * bs) as u64, &mut buf).unwrap();
        assert!(buf[..512].iter().all(|&b| b == b'O'));
        assert!(buf[512..].iter().all(|&b| b == b'L'));

        // Snapshot 1 (newer): block 2 == 'B', block 3 == 'X', block 4 == 'L'.
        let ov1 = VssOverlayDevice::open(Arc::clone(&base), &vss, 1).unwrap();
        ov1.read_exact_at((2 * bs) as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == b'B'));
        ov1.read_exact_at((3 * bs) as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == b'X'));
        ov1.read_exact_at((4 * bs) as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == b'L'));
    }

    #[test]
    fn vss_forwarder_resolution_and_16k_relative_offset_mask() {
        let bs = VSS_BLOCK_SIZE as usize;
        let vol_size = 16 * bs;
        let mut img = vec![0u8; vol_size];
        // Live blocks:
        // block 1 = 'L', block 2 = 'M', block 3 = 'N', block 4 = 'P'
        img[bs..2 * bs].fill(b'L');
        img[2 * bs..3 * bs].fill(b'M');
        img[3 * bs..4 * bs].fill(b'N');
        img[4 * bs..5 * bs].fill(b'P');
        // Store data blocks:
        // block 8 = 'F' (historical target of forwarded block 2 via block 3)
        // block 9 = 'S' (newer store override for block 1 via same-offset forwarder)
        // block 10 = 'R' (resolved via relative_store_offset with low bits 0x2000 set!)
        img[8 * bs..9 * bs].fill(b'F');
        img[9 * bs..10 * bs].fill(b'S');
        img[10 * bs..11 * bs].fill(b'R');

        let dummy_hdr = VssVolumeHeader {
            version: 2,
            current_offset: VSS_VOLUME_HEADER_OFFSET,
            catalog_offset: 0,
            max_size: 0,
            volume_guid: [0u8; 16],
            storage_volume_guid: [0u8; 16],
        };
        let store0 = VssStore {
            store_guid: [1u8; 16],
            volume_size: vol_size as u64,
            sequence: 1,
            flags: 0,
            creation_time: 100,
            block_list_offset: 0,
            store_header_offset: 0,
            block_range_list_offset: 0,
            bitmap_offset: 0,
            ntfs_file_ref: 0,
            allocated_size: 0,
            svi_file: None,
            descriptors: vec![
                // Same-offset forwarder on block 1 -> must fall through to Store 1 ('S'), NOT read live block 1!
                VssBlockDescriptor {
                    original_offset: bs as u64,
                    relative_store_offset: 0,
                    store_offset: bs as u64,
                    flags: block_flags::IS_FORWARDER,
                    bitmap: 0,
                },
                // Redirected forwarder: block 2 -> block 3 (which Store 1 maps to block 8 'F').
                VssBlockDescriptor {
                    original_offset: (2 * bs) as u64,
                    relative_store_offset: 0,
                    store_offset: (3 * bs) as u64,
                    flags: block_flags::IS_FORWARDER,
                    bitmap: 0,
                },
                // Relative-offset leaf on block 4 with low 14-bit flags (0x2000) set:
                // must mask with !(VSS_BLOCK_SIZE - 1) = !0x3FFF to resolve to 0x4000 -> block 10 ('R')!
                VssBlockDescriptor {
                    original_offset: (4 * bs) as u64,
                    relative_store_offset: VSS_BLOCK_SIZE | 0x2000,
                    store_offset: 0,
                    flags: 0,
                    bitmap: 0,
                },
            ],
            block_ranges: vec![VssBlockRange {
                volume_offset: (9 * bs) as u64,
                relative_offset: 0,
                size: (2 * bs) as u64,
            }],
            bitmap_blocks_parsed: 0,
        };
        let store1 = VssStore {
            store_guid: [2u8; 16],
            volume_size: vol_size as u64,
            sequence: 2,
            flags: 0,
            creation_time: 200,
            block_list_offset: 0,
            store_header_offset: 0,
            block_range_list_offset: 0,
            bitmap_offset: 0,
            ntfs_file_ref: 0,
            allocated_size: 0,
            svi_file: None,
            descriptors: vec![
                VssBlockDescriptor {
                    original_offset: bs as u64,
                    relative_store_offset: 0,
                    store_offset: (9 * bs) as u64,
                    flags: 0,
                    bitmap: 0,
                },
                VssBlockDescriptor {
                    original_offset: (3 * bs) as u64,
                    relative_store_offset: 0,
                    store_offset: (8 * bs) as u64,
                    flags: 0,
                    bitmap: 0,
                },
            ],
            block_ranges: Vec::new(),
            bitmap_blocks_parsed: 0,
        };
        let vss = VssVolume {
            header: dummy_hdr,
            stores: vec![store0, store1],
            svi_files: Vec::new(),
            warnings: Vec::new(),
        };

        let base: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let ov0 = VssOverlayDevice::open(base, &vss, 0).unwrap();
        let mut buf = vec![0u8; bs];

        ov0.read_exact_at(bs as u64, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == b'S'),
            "same-offset forwarder must fall through to Store 1"
        );
        ov0.read_exact_at((2 * bs) as u64, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == b'F'),
            "forwarder 2 -> 3 must resolve through Store 1's leaf for block 3"
        );
        ov0.read_exact_at((4 * bs) as u64, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == b'R'),
            "relative_store_offset with 0x2000 low bits must mask to 16 KiB boundary"
        );
    }
}
