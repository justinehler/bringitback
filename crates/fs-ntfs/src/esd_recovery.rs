//! Windows Media Creation Tool (`ESD-USB`) / FAT32 partial-overwrite NTFS reconstructor.
//!
//! When Windows Media Creation Tool accidentally targets an external NTFS drive, it
//! writes a 4–32 GiB FAT32 partition labeled `ESD-USB` over the beginning of the disk,
//! destroying the primary NTFS boot sector and the head of `$MFT` while leaving the NTFS
//! backup boot sector (at the end of the disk/partition) and surviving `$MFT` fragments,
//! `$I30` `INDX` blocks, `$UsnJrnl`, `$LogFile`, and VSS structures intact beyond the
//! overwritten FAT32 data zone.
//!
//! [`detect_esd_overwrite`] identifies this layout and computes the exact overwritten
//! prefix `[0, overwritten_end)` from the FAT32 BPB and FAT table. [`EsdReconstructor`] /
//! [`reconstruct_esd_ntfs`] masks out the overwritten prefix, recovers volume geometry
//! from the backup boot sector (or infers it from surviving MFT/`INDX` structures), sweeps
//! surviving metadata past the overwritten zone, and reconstructs full paths and
//! recoverable file extents.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bib_fs::{read_from_extents, ExtentRun, RecoveryHealth};
use bib_io::BlockDevice;

use crate::attr::{namespace_rank, FileName};
use crate::boot::BootSector;
use crate::catalog::{merge_file, sequence_matches, FileInfo, RecordLoc};
use crate::index::{parse_indx_block, INDX_MAGIC};
use crate::logfile::{
    parse_logfile, parse_logfile_rcrd_pages, LogFileAnalysis, RCRD_MAGIC, RSTR_MAGIC,
};
use crate::record::{attr_type, ref_record, MftRecord, ParseOptions, FILE_MAGIC};
use crate::runs::runs_to_extents;
use crate::usn::{parse_usn_records, Journal};
use crate::util::{filetime_ms, sanitize_name, slice, u16_at, u32_at, u8_at, Result};
use crate::vss::{record_type as vss_rec_type, VSS_BLOCK_SIZE, VSS_IDENTIFIER};

/// Maximum FAT table bytes scanned to compute the highest allocated FAT32 cluster.
const MAX_FAT_SCAN_BYTES: u64 = 16 * 1024 * 1024;
/// How far back from the end of the device to search for an NTFS backup boot sector (2 MiB).
const BACKUP_TAIL_SEARCH: u64 = 2 * 1024 * 1024;
/// Chunk size used during raw metadata sweep (4 MiB).
const SWEEP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum probe bytes searched beyond `overwritten_end` when the backup boot sector is absent.
const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum surviving MFT records kept during ESD reconstruction.
const MAX_ESD_MFT_RECORDS: usize = 512 * 1024;
/// Maximum surviving INDX entries kept during ESD reconstruction.
const MAX_ESD_INDX_ENTRIES: usize = 512 * 1024;
/// Maximum parent depth followed when reconstructing paths.
const MAX_PATH_DEPTH: usize = 256;
/// Maximum `$LogFile` buffer assembled from surviving pages (16 MiB).
const MAX_SURVIVING_LOGFILE: usize = 16 * 1024 * 1024;

/// Information about a detected `ESD-USB` / FAT32 partial overwrite over an NTFS volume.
#[derive(Debug, Clone)]
pub struct EsdOverwriteInfo {
    /// Volume label of the overwriting FAT32 filesystem (e.g. `"ESD-USB"`).
    pub fat_label: String,
    /// Byte offset of the FAT32 partition on the device (`0` for a raw partition).
    pub fat_partition_offset: u64,
    /// Declared size of the FAT32 partition in bytes.
    pub fat_partition_size: u64,
    /// Exact exclusive end byte offset `[0, overwritten_end)` overwritten by FAT32 metadata
    /// and allocated FAT32 data clusters.
    pub overwritten_end: u64,
    /// Recovered NTFS backup boot sector from the end of the disk/partition, if found.
    pub backup_ntfs_boot: Option<BootSector>,
    /// Original NTFS volume start offset on `dev` (`0` if partition-aligned).
    pub ntfs_volume_offset: u64,
    /// Recovered or inferred NTFS cluster size in bytes.
    pub cluster_size: u32,
    /// Recovered or inferred NTFS MFT record size in bytes.
    pub mft_record_size: u32,
    /// Recovered or inferred NTFS index (`INDX`) block size in bytes.
    pub index_record_size: u32,
    /// Human-readable evidence explaining why an ESD-USB overwrite was detected.
    pub indicators: Vec<String>,
}

/// Parsed FAT32 prefix geometry.
#[derive(Debug, Clone)]
struct Fat32Prefix {
    label: String,
    part_offset: u64,
    part_size: u64,
    cluster_size: u32,
    fat_offset: u64,
    fat_bytes: u64,
    data_offset: u64,
}

fn parse_fat32_bpb(sector: &[u8], part_offset: u64) -> Option<Fat32Prefix> {
    if sector.len() < 512 {
        return None;
    }
    if slice(sector, 0x52, 8) != Some(b"FAT32   ") {
        return None;
    }
    let bps = u32::from(u16_at(sector, 0x0B)?);
    if !bps.is_power_of_two() || !(512..=4096).contains(&bps) {
        return None;
    }
    let spc = u32::from(u8_at(sector, 0x0D)?);
    if spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let reserved = u64::from(u16_at(sector, 0x0E)?);
    let num_fats = u64::from(u8_at(sector, 0x10)?);
    let total_sec_16 = u64::from(u16_at(sector, 0x13)?);
    let total_sec_32 = u64::from(u32_at(sector, 0x20)?);
    let total_sectors = if total_sec_16 != 0 {
        total_sec_16
    } else {
        total_sec_32
    };
    let fat_sec_32 = u64::from(u32_at(sector, 0x24)?);
    if reserved == 0 || num_fats == 0 || num_fats > 4 || fat_sec_32 == 0 || total_sectors == 0 {
        return None;
    }
    let cluster_size = bps.checked_mul(spc)?;
    let part_size = total_sectors.checked_mul(u64::from(bps))?;
    let fat_offset = part_offset.checked_add(reserved.checked_mul(u64::from(bps))?)?;
    let fat_bytes = fat_sec_32.checked_mul(u64::from(bps))?;
    let data_offset = fat_offset.checked_add(num_fats.checked_mul(fat_bytes)?)?;
    if data_offset > part_offset.saturating_add(part_size) {
        return None;
    }
    let label_raw = slice(sector, 0x47, 11).unwrap_or_default();
    let label = String::from_utf8_lossy(label_raw).trim().to_string();
    Some(Fat32Prefix {
        label,
        part_offset,
        part_size,
        cluster_size,
        fat_offset,
        fat_bytes,
        data_offset,
    })
}

fn find_fat32_prefix(dev: &dyn BlockDevice) -> Option<Fat32Prefix> {
    if dev.len() < 1024 {
        return None;
    }
    let mut sec0 = [0u8; 512];
    dev.read_exact_at(0, &mut sec0).ok()?;
    // Case A: raw partition starts directly with FAT32 BPB.
    if let Some(p) = parse_fat32_bpb(&sec0, 0) {
        return Some(p);
    }
    // Case B: MBR at sector 0 with FAT32 partition (type 0x0B or 0x0C).
    if u16_at(&sec0, 0x1FE) == Some(0xAA55) {
        for slot in 0..4usize {
            let e = 0x1BE + slot * 16;
            let ptype = u8_at(&sec0, e + 4).unwrap_or(0);
            if ptype != 0x0B && ptype != 0x0C {
                continue;
            }
            let start_lba = u64::from(u32_at(&sec0, e + 8).unwrap_or(0));
            let part_off = start_lba.checked_mul(512)?;
            if part_off == 0 || part_off + 512 > dev.len() {
                continue;
            }
            let mut psec = [0u8; 512];
            if dev.read_exact_at(part_off, &mut psec).is_ok() {
                if let Some(p) = parse_fat32_bpb(&psec, part_off) {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Computes the exact end of the overwritten FAT32 region `[0, fat_data_end)` by scanning
/// FAT #1 for the highest allocated cluster.
fn compute_fat_overwritten_end(dev: &dyn BlockDevice, fat: &Fat32Prefix) -> u64 {
    let part_end = fat.part_offset.saturating_add(fat.part_size).min(dev.len());
    let scan_bytes = fat.fat_bytes.min(MAX_FAT_SCAN_BYTES);
    let mut max_cluster: u64 = 0;
    let mut off = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    while off < scan_bytes {
        let take = usize::try_from((scan_bytes - off).min(buf.len() as u64)).unwrap_or(0);
        let Some(chunk) = buf.get_mut(..take) else {
            break;
        };
        if dev.read_exact_at(fat.fat_offset + off, chunk).is_err() {
            return part_end;
        }
        let base_entry = off / 4;
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            let entry = u32::from_le_bytes(word) & 0x0FFF_FFFF;
            let idx = base_entry + i as u64;
            if idx >= 2 && entry != 0 {
                max_cluster = idx;
            }
        }
        off += take as u64;
    }
    if max_cluster >= 2 {
        let data_bytes = (max_cluster - 1).saturating_mul(u64::from(fat.cluster_size));
        fat.data_offset.saturating_add(data_bytes).min(part_end)
    } else {
        // At minimum, FAT tables + 1 root directory cluster were written.
        fat.data_offset
            .saturating_add(u64::from(fat.cluster_size))
            .min(part_end)
    }
}

/// Searches the tail of `dev` (up to 2 MiB) for an NTFS backup boot sector.
fn locate_ntfs_backup_boot_extended(dev: &dyn BlockDevice) -> Option<BootSector> {
    if let Some(b) = BootSector::locate_backup(dev) {
        return Some(b);
    }
    let len = dev.len();
    if len < 1024 {
        return None;
    }
    let start = len.saturating_sub(BACKUP_TAIL_SEARCH) / 512 * 512;
    let mut pos = (len - 512) / 512 * 512;
    let mut buf = vec![0u8; 64 * 1024];
    while pos >= start && pos >= 512 {
        let win_start = pos.saturating_sub(buf.len() as u64 - 512).max(start);
        let win_len = usize::try_from(pos + 512 - win_start).ok()?;
        let chunk = buf.get_mut(..win_len)?;
        if dev.read_exact_at(win_start, chunk).is_ok() {
            let mut rel = win_len - 512;
            loop {
                if let Some(sec) = chunk.get(rel..rel + 512) {
                    if let Ok(b) = BootSector::parse(sec, win_start + rel as u64) {
                        if b.volume_bytes() <= win_start + rel as u64 {
                            return Some(b);
                        }
                    }
                }
                if rel < 512 {
                    break;
                }
                rel -= 512;
            }
        }
        if win_start <= start {
            break;
        }
        pos = win_start - 512;
    }
    None
}

/// Probes past `start_off` for surviving `FILE` or `INDX` records to infer NTFS geometry
/// when the backup boot sector is also missing.
fn probe_surviving_ntfs_geometry(dev: &dyn BlockDevice, start_off: u64) -> Option<(u32, u32, u32)> {
    let end = dev.len().min(start_off.saturating_add(MAX_PROBE_BYTES));
    if start_off >= end {
        return None;
    }
    let mut buf = vec![0u8; 1024 * 1024];
    let mut off = start_off / 512 * 512;
    let mut mft_rs: Option<u32> = None;
    let mut indx_sz: Option<u32> = None;
    let mut valid_hits = 0usize;

    while off < end && valid_hits < 4 {
        let take = usize::try_from((end - off).min(buf.len() as u64)).unwrap_or(0);
        let Some(chunk) = buf.get_mut(..take) else {
            break;
        };
        if dev.read_exact_at(off, chunk).is_err() {
            off += take as u64;
            continue;
        }
        let mut i = 0usize;
        while i + 512 <= chunk.len() {
            let magic = chunk.get(i..i + 4).unwrap_or_default();
            if magic == FILE_MAGIC {
                let alloc = u32_at(chunk, i + 0x1C).unwrap_or(0);
                if alloc.is_power_of_two() && (512..=4096).contains(&alloc) {
                    let rs = alloc as usize;
                    if let Some(raw) = chunk.get(i..i + rs) {
                        let mut copy = raw.to_vec();
                        if MftRecord::parse(&mut copy, ParseOptions::STRICT_LEAN).is_ok() {
                            mft_rs.get_or_insert(alloc);
                            valid_hits += 1;
                            if valid_hits >= 4 {
                                break;
                            }
                        }
                    }
                }
            } else if magic == INDX_MAGIC {
                if let Some(raw) = chunk.get(i..i + 4096) {
                    let mut copy = raw.to_vec();
                    if parse_indx_block(&mut copy).is_ok() {
                        indx_sz.get_or_insert(4096);
                        valid_hits += 1;
                        if valid_hits >= 4 {
                            break;
                        }
                    }
                }
            }
            i += 512;
        }
        off += take as u64;
    }

    if valid_hits > 0 {
        let rs = mft_rs.unwrap_or(1024);
        let isz = indx_sz.unwrap_or(4096);
        Some((4096, rs, isz))
    } else {
        None
    }
}

/// Detects whether `dev` shows an `ESD-USB` / Windows Media Creation Tool FAT32 partial
/// overwrite over an existing NTFS volume.
pub fn detect_esd_overwrite(dev: &dyn BlockDevice) -> Option<EsdOverwriteInfo> {
    let fat = find_fat32_prefix(dev)?;
    let overwritten_end = compute_fat_overwritten_end(dev, &fat);
    let fat_part_end = fat.part_offset.saturating_add(fat.part_size);
    let is_esd_label = fat.label.eq_ignore_ascii_case("ESD-USB")
        || fat.label.to_ascii_uppercase().starts_with("ESD")
        || fat.label.to_ascii_uppercase().starts_with("CCCOMA");

    let mut indicators = Vec::new();
    indicators.push(format!(
        "FAT32 prefix at {:#x} (size {} bytes, overwritten data end {:#x}, label {:?})",
        fat.part_offset, fat.part_size, overwritten_end, fat.label
    ));
    if is_esd_label {
        indicators.push(format!(
            "FAT32 volume label {:?} matches Media Creation Tool",
            fat.label
        ));
    }
    if fat_part_end < dev.len() {
        indicators.push(format!(
            "FAT32 partition ends at {fat_part_end:#x}, leaving {} bytes past it on device",
            dev.len() - fat_part_end
        ));
    }

    let backup_ntfs_boot = locate_ntfs_backup_boot_extended(dev);
    let (ntfs_volume_offset, cluster_size, mft_record_size, index_record_size) = if let Some(
        ref b,
    ) =
        backup_ntfs_boot
    {
        let vol_bytes = b.volume_bytes();
        let vol_off = b.offset.saturating_sub(vol_bytes);
        indicators.push(format!(
                "surviving NTFS backup boot sector at {:#x} (volume start {:#x}, cluster {}B, MFT record {}B)",
                b.offset, vol_off, b.cluster_size, b.mft_record_size
            ));
        (
            vol_off,
            b.cluster_size,
            b.mft_record_size,
            b.index_record_size,
        )
    } else if let Some((cs, rs, isz)) = probe_surviving_ntfs_geometry(dev, overwritten_end) {
        indicators.push(format!(
                "backup NTFS boot sector missing; inferred geometry (cluster {cs}B, record {rs}B) from surviving NTFS metadata past {overwritten_end:#x}"
            ));
        (0, cs, rs, isz)
    } else {
        return None;
    };

    // Require either an ESD label OR surviving NTFS evidence beyond the FAT32 overwrite.
    if !is_esd_label && backup_ntfs_boot.is_none() && fat_part_end >= dev.len() {
        return None;
    }

    // Ensure the FAT32 overwrite didn't cover the entire volume with nothing left past it.
    if overwritten_end >= dev.len() {
        return None;
    }

    Some(EsdOverwriteInfo {
        fat_label: fat.label,
        fat_partition_offset: fat.part_offset,
        fat_partition_size: fat.part_size,
        overwritten_end,
        backup_ntfs_boot,
        ntfs_volume_offset,
        cluster_size,
        mft_record_size,
        index_record_size,
        indicators,
    })
}

/// A read-only [`BlockDevice`] wrapper that masks `[0, masked_end)` as zeros so stale FAT32
/// sectors in the overwritten prefix are never misread as NTFS data, while presenting the
/// underlying NTFS volume starting at `volume_offset`.
#[derive(Debug, Clone)]
pub struct MaskedBlockDevice<D> {
    inner: D,
    volume_offset: u64,
    masked_end: u64,
    len: u64,
}

impl<D: BlockDevice> MaskedBlockDevice<D> {
    /// Creates a masked view of `inner`, shifting reads by `volume_offset` and zeroing all
    /// volume-relative offsets below `masked_end`.
    pub fn new(inner: D, volume_offset: u64, masked_end: u64) -> Self {
        let total = inner.len();
        let volume_offset = volume_offset.min(total);
        let len = total - volume_offset;
        Self {
            inner,
            volume_offset,
            masked_end: masked_end.min(len),
            len,
        }
    }

    /// Exclusive end of the masked (zeroed) prefix in volume coordinates.
    pub fn masked_end(&self) -> u64 {
        self.masked_end
    }
}

impl<D: BlockDevice> BlockDevice for MaskedBlockDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from((self.len - offset).min(buf.len() as u64)).unwrap_or(buf.len());
        let mut done = 0usize;
        if offset < self.masked_end {
            let z = usize::try_from((self.masked_end - offset).min(want as u64)).unwrap_or(want);
            if let Some(dst) = buf.get_mut(..z) {
                dst.fill(0);
            }
            done = z;
        }
        if done < want {
            let rem_off = self.volume_offset + offset + done as u64;
            let dst = buf.get_mut(done..want).unwrap_or_default();
            let n = self.inner.read_at(rem_off, dst)?;
            done += n;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// Origin of a file reconstructed from an ESD-USB overwritten NTFS volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EsdRecoverySource {
    /// Reconstructed from a surviving MFT `FILE` record beyond the overwritten zone.
    SurvivingMft,
    /// Filename and parent recovered from a surviving `$I30` `INDX` block (MFT slot was overwritten).
    SurvivingIndx,
    /// Filename recovered from surviving `$UsnJrnl` or `$LogFile` metadata.
    SurvivingJournal,
}

/// One file or directory recovered past the ESD-USB overwritten prefix.
#[derive(Debug, Clone)]
pub struct EsdRecoveredFile {
    /// Reconstructed absolute path (e.g. `"/Photos/vacation.jpg"` or `"/$Orphans/file.bin"`).
    pub path: String,
    /// Filename component.
    pub name: String,
    /// MFT record number, if known.
    pub mft_record: Option<u64>,
    /// MFT sequence number.
    pub sequence: u16,
    /// `true` for directories.
    pub is_dir: bool,
    /// Logical file size in bytes.
    pub size: u64,
    /// Content extents (volume-relative physical offsets).
    pub extents: Vec<ExtentRun>,
    /// Resident content bytes, if the file was resident in its surviving MFT record.
    pub resident_data: Option<Vec<u8>>,
    /// Recovery health scored against the overwritten prefix `[0, overwritten_end)`.
    pub health: RecoveryHealth,
    /// Creation timestamp (ms since Unix epoch).
    pub created: Option<i64>,
    /// Modification timestamp (ms since Unix epoch).
    pub modified: Option<i64>,
    /// How this file was recovered.
    pub source: EsdRecoverySource,
}

/// Complete outcome of [`reconstruct_esd_ntfs`].
#[derive(Debug, Clone)]
pub struct EsdRecoveryResult {
    /// Overwrite geometry detected.
    pub info: EsdOverwriteInfo,
    /// Reconstructed files and directories.
    pub recovered_files: Vec<EsdRecoveredFile>,
    /// Number of valid surviving `FILE` records found past the overwritten zone.
    pub mft_records_found: usize,
    /// Number of valid `$I30` `INDX` entries found past the overwritten zone.
    pub indx_entries_found: usize,
    /// Number of surviving `$UsnJrnl` records parsed.
    pub usn_records_found: usize,
    /// Number of `$FILE_NAME` records mined from surviving `$LogFile` pages.
    pub logfile_names_found: usize,
    /// Number of surviving VSS catalog blocks spotted past the overwritten zone.
    pub vss_catalog_blocks_found: usize,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
}

/// Stateful reconstructor for ESD-USB partially overwritten NTFS volumes.
#[derive(Debug, Clone)]
pub struct EsdReconstructor {
    info: EsdOverwriteInfo,
}

impl EsdReconstructor {
    /// Creates a reconstructor for `info`.
    pub fn new(info: EsdOverwriteInfo) -> Self {
        Self { info }
    }

    /// Runs the full masked sweep and path/extent reconstruction against `dev`.
    pub fn reconstruct(&self, dev: Arc<dyn BlockDevice>) -> Result<EsdRecoveryResult> {
        reconstruct_esd_ntfs(dev, &self.info)
    }
}

/// Masks out `[0, info.overwritten_end)` and sweeps the surviving region of `dev` to
/// reconstruct surviving NTFS `FILE` records, `INDX` B-tree nodes, `$UsnJrnl`, `$LogFile`,
/// and VSS artifacts into paths and recoverable files.
pub fn reconstruct_esd_ntfs(
    dev: Arc<dyn BlockDevice>,
    info: &EsdOverwriteInfo,
) -> Result<EsdRecoveryResult> {
    let vol_mask_end = info.overwritten_end.saturating_sub(info.ntfs_volume_offset);
    let masked = MaskedBlockDevice::new(Arc::clone(&dev), info.ntfs_volume_offset, vol_mask_end);
    let vol_len = masked.len();
    let rs = info.mft_record_size.clamp(512, 4096) as usize;
    let isz = info.index_record_size.clamp(512, 65_536) as usize;
    let cs = info.cluster_size.max(512);
    let total_clusters = info
        .backup_ntfs_boot
        .as_ref()
        .map_or(vol_len / u64::from(cs), BootSector::total_clusters);

    let mut found_mft: Vec<(u64, MftRecord)> = Vec::new();
    let mut newest_mft: HashMap<(u32, u16, bool), usize> = HashMap::new();
    let mut indx_entries: HashMap<u64, FileName> = HashMap::new();
    let mut indx_count = 0usize;
    let mut logfile_pages: Vec<u8> = Vec::new();
    let mut vss_catalog_blocks = 0usize;
    let mut warnings = Vec::new();

    // Sweep [vol_mask_end, vol_len) at 512-byte granularity.
    let start_off = vol_mask_end.div_ceil(512) * 512;
    let mut off = start_off;
    let mut chunk_buf = vec![0u8; SWEEP_CHUNK_BYTES];

    while off < vol_len {
        let take = usize::try_from((vol_len - off).min(SWEEP_CHUNK_BYTES as u64)).unwrap_or(0);
        let Some(chunk) = chunk_buf.get_mut(..take) else {
            break;
        };
        if let Err(e) = masked.read_exact_at(off, chunk) {
            warnings.push(format!("ESD sweep read error at {off:#x}: {e}"));
            off = off.saturating_add(take as u64);
            continue;
        }

        let mut i = 0usize;
        while i + 512 <= chunk.len() {
            let phys = off + i as u64;
            let magic = chunk.get(i..i + 4).unwrap_or_default();

            if magic == FILE_MAGIC && found_mft.len() < MAX_ESD_MFT_RECORDS {
                let mut rbuf = match chunk.get(i..i + rs) {
                    Some(s) => s.to_vec(),
                    None => {
                        let mut r = vec![0u8; rs];
                        if masked.read_exact_at(phys, &mut r).is_err() {
                            i += 512;
                            continue;
                        }
                        r
                    }
                };
                if let Ok(rec) = MftRecord::parse(&mut rbuf, ParseOptions::STRICT_LEAN) {
                    let ext = rec.header.is_extension();
                    if let Some(num) = rec.header.record_number {
                        let key = (num, rec.header.sequence, ext);
                        if let Some(&idx) = newest_mft.get(&key) {
                            if let Some(slot) = found_mft.get_mut(idx) {
                                if rec.header.lsn > slot.1.header.lsn {
                                    *slot = (phys, rec);
                                }
                            }
                        } else {
                            let idx = found_mft.len();
                            found_mft.push((phys, rec));
                            newest_mft.insert(key, idx);
                        }
                    } else {
                        found_mft.push((phys, rec));
                    }
                }
            } else if magic == INDX_MAGIC && indx_entries.len() < MAX_ESD_INDX_ENTRIES {
                let mut ibuf = match chunk.get(i..i + isz) {
                    Some(s) => s.to_vec(),
                    None => {
                        let mut b = vec![0u8; isz];
                        if masked.read_exact_at(phys, &mut b).is_err() {
                            i += 512;
                            continue;
                        }
                        b
                    }
                };
                if let Ok(entries) = parse_indx_block(&mut ibuf) {
                    for e in entries {
                        indx_count += 1;
                        let rec_no = ref_record(e.file_ref);
                        if rec_no < 16 {
                            continue;
                        }
                        let replace = indx_entries.get(&rec_no).is_none_or(|cur| {
                            namespace_rank(e.name.namespace) > namespace_rank(cur.namespace)
                        });
                        if replace {
                            indx_entries.insert(rec_no, e.name);
                        }
                    }
                }
            } else if (magic == RSTR_MAGIC || magic == RCRD_MAGIC)
                && phys.is_multiple_of(4096)
                && logfile_pages.len() + 4096 <= MAX_SURVIVING_LOGFILE
            {
                if let Some(page) = chunk.get(i..i + 4096) {
                    logfile_pages.extend_from_slice(page);
                }
            } else if phys.is_multiple_of(4096)
                && chunk.get(i..i + 16) == Some(&VSS_IDENTIFIER[..])
                && u32_at(chunk, i + 0x14) == Some(vss_rec_type::CATALOG_BLOCK)
                && phys.saturating_add(VSS_BLOCK_SIZE) <= vol_len
            {
                vss_catalog_blocks += 1;
            }

            i += 512;
        }

        off = off.saturating_add(take as u64);
    }

    // Parse any surviving $LogFile pages collected (even when RSTR pages were overwritten
    // and only 1+ loose RCRD pages survive).
    let logfile: Option<LogFileAnalysis> = if logfile_pages.len() >= 4096 {
        if logfile_pages.get(..4) == Some(&RCRD_MAGIC[..]) {
            Some(parse_logfile_rcrd_pages(
                &logfile_pages,
                cs,
                info.mft_record_size,
            ))
        } else {
            Some(parse_logfile(&logfile_pages, cs, info.mft_record_size))
        }
    } else {
        None
    };

    // Merge base + extension MFT records.
    let mut exts_by_num: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut exts_by_base: HashMap<u64, Vec<u64>> = HashMap::new();
    for (i, (_, r)) in found_mft.iter().enumerate() {
        if let (true, Some(num)) = (r.header.is_extension(), r.header.record_number) {
            exts_by_num.entry(u64::from(num)).or_default().push(i);
            exts_by_base
                .entry(ref_record(r.header.base_ref))
                .or_default()
                .push(u64::from(num));
        }
    }

    let mut files_by_rec: HashMap<u64, FileInfo> = HashMap::new();
    let mut usn_records_found = 0usize;
    let mut journal: Option<Journal> = None;

    for (phys, r) in &found_mft {
        if r.header.is_extension() {
            continue;
        }
        let num = r.header.record_number.map_or(u64::MAX, u64::from);
        let known = exts_by_base
            .get(&num)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut fetch = |n: u64| {
            exts_by_num.get(&n)?.iter().find_map(|&idx| {
                let (p, e) = found_mft.get(idx)?;
                (ref_record(e.header.base_ref) == num).then(|| (RecordLoc::Offset(*p), e.clone()))
            })
        };
        let mut read_list = |nr: &crate::record::NonResident| {
            let map = runs_to_extents(
                &nr.runs,
                cs,
                nr.real_size,
                nr.initialized_size,
                total_clusters,
            );
            let sz = usize::try_from(nr.real_size.min(1024 * 1024)).unwrap_or(0);
            let mut out = vec![0u8; sz];
            read_from_extents(&masked, &map.extents, nr.real_size, 0, &mut out)?;
            Ok(out)
        };
        let merged = merge_file(
            r,
            num,
            RecordLoc::Offset(*phys),
            &mut fetch,
            known,
            &mut read_list,
        );

        // If this surviving record is $UsnJrnl, parse its $J stream!
        if merged
            .best_name()
            .is_some_and(|n| n.name.eq_ignore_ascii_case("$UsnJrnl"))
        {
            if let Some(j_stream) = merged.streams.iter().find(|s| s.name == "$J") {
                let map = runs_to_extents(
                    &j_stream.runs,
                    cs,
                    j_stream.size,
                    j_stream.initialized,
                    total_clusters,
                );
                // Read surviving (non-overwritten) extents of $J.
                let mut raw = Vec::new();
                for ext in &map.extents {
                    if let Some(p) = ext.phys_offset {
                        if p >= vol_mask_end && raw.len() < 8 * 1024 * 1024 {
                            let take =
                                usize::try_from(ext.len.min((8 * 1024 * 1024 - raw.len()) as u64))
                                    .unwrap_or(0);
                            let at = raw.len();
                            raw.resize(at + take, 0);
                            if let Some(dst) = raw.get_mut(at..) {
                                let _ = masked.read_exact_at(p, dst);
                            }
                        }
                    }
                }
                if !raw.is_empty() {
                    let recs = parse_usn_records(&raw, 256 * 1024);
                    usn_records_found = recs.len();
                    journal = Some(Journal::build(&recs));
                }
            }
        }

        if num != u64::MAX {
            files_by_rec.insert(num, merged);
        }
    }

    // Build directory lookup combining surviving MFT dirs + INDX entries + $LogFile names.
    let mut dir_names: HashMap<u64, (String, u64)> = HashMap::new(); // rec -> (name, parent_rec)
    for (&num, f) in &files_by_rec {
        if f.is_dir() && num >= 16 {
            if let Some(n) = f.best_name() {
                dir_names.insert(num, (sanitize_name(&n.name, "_"), ref_record(n.parent_ref)));
            }
        }
    }
    for (&num, fname) in &indx_entries {
        if !dir_names.contains_key(&num) && (fname.flags & 0x1000_0000 != 0) {
            dir_names.insert(
                num,
                (
                    sanitize_name(&fname.name, "_"),
                    ref_record(fname.parent_ref),
                ),
            );
        }
    }
    if let Some(ref lf) = logfile {
        for &rec in lf.by_record.keys() {
            if let std::collections::hash_map::Entry::Vacant(e) = dir_names.entry(rec) {
                if let Some(best) = lf.best_name_for_record(rec) {
                    if best.file_name.flags & 0x1000_0000 != 0 {
                        e.insert((
                            sanitize_name(&best.file_name.name, "_"),
                            ref_record(best.file_name.parent_ref),
                        ));
                    }
                }
            }
        }
    }

    let resolve_path = |name: &str, parent_rec: u64, parent_ref: u64| -> String {
        let mut parts = vec![sanitize_name(name, "_")];
        let mut cur = parent_rec;
        let mut cur_ref = parent_ref;
        let mut seen = HashSet::new();
        let mut rooted = false;
        while parts.len() < MAX_PATH_DEPTH {
            if cur == 5 {
                rooted = true;
                break;
            }
            if !seen.insert(cur) {
                break;
            }
            if let Some(f) = files_by_rec.get(&cur) {
                if f.is_dir() && sequence_matches(cur_ref, f.sequence, f.in_use()) {
                    if let Some(pn) = f.best_name() {
                        parts.push(sanitize_name(&pn.name, "_"));
                        cur_ref = pn.parent_ref;
                        cur = ref_record(pn.parent_ref);
                        continue;
                    }
                }
            }
            if let Some((dname, next_parent)) = dir_names.get(&cur) {
                parts.push(dname.clone());
                cur = *next_parent;
                cur_ref = 0;
                continue;
            }
            break;
        }
        parts.reverse();
        if rooted {
            format!("/{}", parts.join("/"))
        } else {
            format!("{}/{}", bib_fs::ORPHAN_DIR, parts.join("/"))
        }
    };

    let score_against_overwrite = |extents: &[ExtentRun], is_resident: bool| -> RecoveryHealth {
        if is_resident {
            return RecoveryHealth::Intact;
        }
        let mut total_phys = 0u64;
        let mut intact_phys = 0u64;
        for e in extents {
            let Some(p) = e.phys_offset else {
                continue;
            };
            total_phys = total_phys.saturating_add(e.len);
            let e_end = p.saturating_add(e.len);
            if p >= vol_mask_end {
                intact_phys = intact_phys.saturating_add(e.len);
            } else if e_end > vol_mask_end {
                intact_phys = intact_phys.saturating_add(e_end - vol_mask_end);
            }
        }
        if total_phys == 0 {
            RecoveryHealth::Intact
        } else {
            RecoveryHealth::from_ratio(intact_phys as f64 / total_phys as f64)
        }
    };

    let mut recovered_files = Vec::new();
    let mut emitted_recs: HashSet<u64> = HashSet::new();

    // 1. Emit all surviving user MFT records.
    for (&num, f) in &files_by_rec {
        if num < 16 {
            continue;
        }
        emitted_recs.insert(num);
        let fallback_name = format!("#{num}");
        let (name, parent_ref, fn_times) = if let Some(n) = f.best_name() {
            (n.name.clone(), n.parent_ref, Some((n.created, n.modified)))
        } else if let Some(n) = indx_entries.get(&num) {
            (n.name.clone(), n.parent_ref, Some((n.created, n.modified)))
        } else if let Some(r) = logfile.as_ref().and_then(|lf| lf.best_name_for_record(num)) {
            (
                r.file_name.name.clone(),
                r.file_name.parent_ref,
                Some((r.file_name.created, r.file_name.modified)),
            )
        } else if let Some(h) = journal
            .as_ref()
            .and_then(|j| j.lookup(num, f.sequence, f.in_use()))
        {
            (h.last_name.clone(), h.last_parent_ref, None)
        } else {
            (fallback_name.clone(), 0, None)
        };
        let path = resolve_path(&name, ref_record(parent_ref), parent_ref);

        let (size, extents, resident_data, health) = if f.is_dir() {
            (0, Vec::new(), None, RecoveryHealth::Intact)
        } else if let Some(s) = f.default_stream() {
            if s.resident {
                // Re-read resident data directly from the surviving MFT record offset.
                let res_bytes = match s.data_record {
                    RecordLoc::Offset(o) => {
                        let mut rb = vec![0u8; rs];
                        masked
                            .read_exact_at(o, &mut rb)
                            .ok()
                            .and_then(|()| MftRecord::parse(&mut rb, ParseOptions::FULL).ok())
                            .and_then(|rec| {
                                rec.attrs(attr_type::DATA)
                                    .find(|a| a.name.is_empty())
                                    .and_then(|a| a.value().map(<[u8]>::to_vec))
                            })
                    }
                    RecordLoc::Index(_) => None,
                };
                (s.size, Vec::new(), res_bytes, RecoveryHealth::Intact)
            } else {
                let map = runs_to_extents(&s.runs, cs, s.size, s.initialized, total_clusters);
                let h = score_against_overwrite(&map.extents, false);
                (s.size, map.extents, None, h)
            }
        } else {
            (0, Vec::new(), None, RecoveryHealth::Unknown)
        };

        let (created, modified) = match (f.si, fn_times) {
            (Some(si), _) => (filetime_ms(si.created), filetime_ms(si.modified)),
            (None, Some((c, m))) => (filetime_ms(c), filetime_ms(m)),
            (None, None) => (None, None),
        };

        recovered_files.push(EsdRecoveredFile {
            path,
            name: sanitize_name(&name, &fallback_name),
            mft_record: Some(num),
            sequence: f.sequence,
            is_dir: f.is_dir(),
            size,
            extents,
            resident_data,
            health,
            created,
            modified,
            source: EsdRecoverySource::SurvivingMft,
        });
    }

    // 2. Emit files known from surviving INDX blocks whose MFT records were inside the overwritten prefix.
    for (&num, fname) in &indx_entries {
        if emitted_recs.contains(&num) || num < 16 {
            continue;
        }
        emitted_recs.insert(num);
        let path = resolve_path(&fname.name, ref_record(fname.parent_ref), fname.parent_ref);
        recovered_files.push(EsdRecoveredFile {
            path,
            name: sanitize_name(&fname.name, &format!("#{num}")),
            mft_record: Some(num),
            sequence: 0,
            is_dir: fname.flags & 0x1000_0000 != 0,
            size: fname.real_size,
            extents: Vec::new(),
            resident_data: None,
            health: RecoveryHealth::Unknown,
            created: filetime_ms(fname.created),
            modified: filetime_ms(fname.modified),
            source: EsdRecoverySource::SurvivingIndx,
        });
    }

    recovered_files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(EsdRecoveryResult {
        info: info.clone(),
        recovered_files,
        mft_records_found: found_mft.len(),
        indx_entries_found: indx_count,
        usn_records_found,
        logfile_names_found: logfile.as_ref().map_or(0, |l| l.recovered_names.len()),
        vss_catalog_blocks_found: vss_catalog_blocks,
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::fixup::protect;
    use crate::runs::{encode_runs, DataRun};
    use bib_io::MemoryBlockDevice;

    fn build_fat32_bpb(label: &str, total_sectors: u32, fat_sectors: u32) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        b[3..11].copy_from_slice(b"MSDOS5.0");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes()); // bps
        b[0x0D] = 8; // spc = 4 KiB clusters
        b[0x0E..0x10].copy_from_slice(&32u16.to_le_bytes()); // reserved
        b[0x10] = 2; // 2 FATs
        b[0x20..0x24].copy_from_slice(&total_sectors.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&fat_sectors.to_le_bytes());
        b[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        let mut lbl = [b' '; 11];
        for (dst, &src) in lbl.iter_mut().zip(label.as_bytes().iter()) {
            *dst = src;
        }
        b[0x47..0x52].copy_from_slice(&lbl);
        b[0x52..0x5A].copy_from_slice(b"FAT32   ");
        b[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        b
    }

    fn build_ntfs_boot(total_sectors: u64, mft_lcn: u64, mftmirr_lcn: u64) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        b[0x0D] = 8; // 4 KiB clusters
        b[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&mftmirr_lcn.to_le_bytes());
        b[0x40] = 0xF6; // 1024-byte MFT records
        b[0x44] = 1; // 4096-byte INDX blocks
        b[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        b
    }

    fn fn_bytes(parent: u64, name: &str, size: u64, flags: u32) -> Vec<u8> {
        let mut v = vec![0u8; 0x42];
        v[0..8].copy_from_slice(&parent.to_le_bytes());
        v[0x28..0x30].copy_from_slice(&size.to_le_bytes());
        v[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        v[0x38..0x3C].copy_from_slice(&flags.to_le_bytes());
        v[0x40] = name.encode_utf16().count() as u8;
        v[0x41] = 3;
        v.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    fn build_mft_file_record(
        rec_num: u32,
        seq: u16,
        is_dir: bool,
        parent: u64,
        name: &str,
        data_lcn: Option<(u64, u64)>,
        resident: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        r[0..4].copy_from_slice(FILE_MAGIC);
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[8..16].copy_from_slice(&500u64.to_le_bytes());
        r[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        r[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        let fl: u16 = 1 | if is_dir { 2 } else { 0 };
        r[0x16..0x18].copy_from_slice(&fl.to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        r[0x2C..0x30].copy_from_slice(&rec_num.to_le_bytes());
        let mut off = 0x38usize;

        // $FILE_NAME
        let fnb = fn_bytes(parent, name, data_lcn.map_or(0, |(_, s)| s), 0);
        let fn_len = (0x18 + fnb.len()).div_ceil(8) * 8;
        r[off..off + 4].copy_from_slice(&attr_type::FILE_NAME.to_le_bytes());
        r[off + 4..off + 8].copy_from_slice(&(fn_len as u32).to_le_bytes());
        r[off + 0x10..off + 0x14].copy_from_slice(&(fnb.len() as u32).to_le_bytes());
        r[off + 0x14..off + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        r[off + 0x18..off + 0x18 + fnb.len()].copy_from_slice(&fnb);
        off += fn_len;

        if let Some((lcn, size)) = data_lcn {
            let clusters = size.div_ceil(4096);
            let mp = encode_runs(&[DataRun {
                vcn: 0,
                clusters,
                lcn: Some(lcn),
            }]);
            let dlen = (0x40 + mp.len()).div_ceil(8) * 8;
            r[off..off + 4].copy_from_slice(&attr_type::DATA.to_le_bytes());
            r[off + 4..off + 8].copy_from_slice(&(dlen as u32).to_le_bytes());
            r[off + 8] = 1; // non-resident
            r[off + 0x18..off + 0x20].copy_from_slice(&(clusters.saturating_sub(1)).to_le_bytes());
            r[off + 0x20..off + 0x22].copy_from_slice(&0x40u16.to_le_bytes());
            r[off + 0x28..off + 0x30].copy_from_slice(&(clusters * 4096).to_le_bytes());
            r[off + 0x30..off + 0x38].copy_from_slice(&size.to_le_bytes());
            r[off + 0x38..off + 0x40].copy_from_slice(&size.to_le_bytes());
            r[off + 0x40..off + 0x40 + mp.len()].copy_from_slice(&mp);
            off += dlen;
        } else if let Some(data) = resident {
            let dlen = (0x18 + data.len()).div_ceil(8) * 8;
            r[off..off + 4].copy_from_slice(&attr_type::DATA.to_le_bytes());
            r[off + 4..off + 8].copy_from_slice(&(dlen as u32).to_le_bytes());
            r[off + 0x10..off + 0x14].copy_from_slice(&(data.len() as u32).to_le_bytes());
            r[off + 0x14..off + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
            r[off + 0x18..off + 0x18 + data.len()].copy_from_slice(data);
            off += dlen;
        }

        r[off..off + 4].copy_from_slice(&attr_type::END.to_le_bytes());
        off += 8;
        r[0x18..0x1C].copy_from_slice(&(off as u32).to_le_bytes());
        protect(&mut r, 0x0011).unwrap();
        r
    }

    fn build_indx_block(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        b[0..4].copy_from_slice(INDX_MAGIC);
        b[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        b[6..8].copy_from_slice(&9u16.to_le_bytes());
        let node = 0x18usize;
        let first = 0x28usize;
        let mut cur = node + first;
        for (fref, key) in entries {
            let len = (0x10 + key.len()).div_ceil(8) * 8;
            b[cur..cur + 8].copy_from_slice(&fref.to_le_bytes());
            b[cur + 8..cur + 10].copy_from_slice(&(len as u16).to_le_bytes());
            b[cur + 10..cur + 12].copy_from_slice(&(key.len() as u16).to_le_bytes());
            b[cur + 0x10..cur + 0x10 + key.len()].copy_from_slice(key);
            cur += len;
        }
        b[cur + 8..cur + 10].copy_from_slice(&0x10u16.to_le_bytes());
        b[cur + 12..cur + 16].copy_from_slice(&2u32.to_le_bytes());
        let used = (cur + 0x10) - node;
        b[node..node + 4].copy_from_slice(&(first as u32).to_le_bytes());
        b[node + 4..node + 8].copy_from_slice(&(used as u32).to_le_bytes());
        b[node + 8..node + 12].copy_from_slice(&(4096u32 - 0x18).to_le_bytes());
        protect(&mut b, 0x0033).unwrap();
        b
    }

    #[test]
    fn detects_and_reconstructs_esd_usb_overwrite() {
        // 4 MiB NTFS volume whose first 1 MiB was overwritten by an ESD-USB FAT32 partition.
        let total_clusters = 1024u64; // 4 MiB
        let mut img = vec![0u8; total_clusters as usize * 4096];

        // Overwrite prefix with ESD-USB FAT32 (total 2048 sectors = 1 MiB, 8 sectors per FAT).
        let fat_bpb = build_fat32_bpb("ESD-USB", 2048, 8);
        img[0..512].copy_from_slice(&fat_bpb);
        // Mark FAT clusters 2..=50 as allocated (FAT1 starts at sector 32 = 16384).
        let fat1 = 32 * 512;
        for c in 2..=50usize {
            img[fat1 + c * 4..fat1 + c * 4 + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }

        // Write NTFS backup boot sector at the very last 512-byte sector.
        let ntfs_boot = build_ntfs_boot(total_clusters * 8 - 1, 4, 2);
        let end = img.len();
        img[end - 512..].copy_from_slice(&ntfs_boot);

        // Place surviving directory MFT record 30 ("FamilyPhotos", parent = root 5) at cluster 400.
        let dir_rec = build_mft_file_record(30, 1, true, 5, "FamilyPhotos", None, None);
        img[400 * 4096..400 * 4096 + 1024].copy_from_slice(&dir_rec);

        // Place surviving file MFT record 31 ("wedding.jpg", parent = 30, data at LCN 500) at cluster 400 + 1024.
        let file_rec = build_mft_file_record(
            31,
            1,
            false,
            (1u64 << 48) | 30,
            "wedding.jpg",
            Some((500, 8192)),
            None,
        );
        img[400 * 4096 + 1024..400 * 4096 + 2048].copy_from_slice(&file_rec);
        img[500 * 4096..500 * 4096 + 8192].fill(0x5Au8);

        // Place surviving file MFT record 32 whose data extent lies inside the overwritten prefix (LCN 20)!
        let damaged_rec = build_mft_file_record(
            32,
            1,
            false,
            (1u64 << 48) | 30,
            "lost_in_esd.mp4",
            Some((20, 4096)),
            None,
        );
        img[400 * 4096 + 2048..400 * 4096 + 3072].copy_from_slice(&damaged_rec);

        // Place surviving INDX block at cluster 450 referencing file record 99 (whose MFT slot was overwritten).
        let indx = build_indx_block(&[(
            (1u64 << 48) | 99,
            fn_bytes((1u64 << 48) | 30, "from_indx_only.docx", 12345, 0),
        )]);
        img[450 * 4096..451 * 4096].copy_from_slice(&indx);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let info = detect_esd_overwrite(dev.as_ref()).expect("ESD overwrite detected");
        assert_eq!(info.fat_label, "ESD-USB");
        assert!(info.backup_ntfs_boot.is_some());
        // data_offset = (32 + 2*8)*512 = 24576; 49 allocated clusters * 4096 = 200704 -> 225280.
        assert_eq!(info.overwritten_end, 24_576 + 49 * 4096);

        let result = EsdReconstructor::new(info).reconstruct(dev).unwrap();
        assert_eq!(result.mft_records_found, 3);
        assert_eq!(result.indx_entries_found, 1);

        let wedding = result
            .recovered_files
            .iter()
            .find(|f| f.path == "/FamilyPhotos/wedding.jpg")
            .unwrap();
        assert_eq!(wedding.size, 8192);
        assert_eq!(wedding.health, RecoveryHealth::Intact);
        assert_eq!(wedding.source, EsdRecoverySource::SurvivingMft);

        let lost = result
            .recovered_files
            .iter()
            .find(|f| f.path == "/FamilyPhotos/lost_in_esd.mp4")
            .unwrap();
        assert_eq!(lost.health, RecoveryHealth::Overwritten);

        let from_indx = result
            .recovered_files
            .iter()
            .find(|f| f.path == "/FamilyPhotos/from_indx_only.docx")
            .unwrap();
        assert_eq!(from_indx.size, 12345);
        assert_eq!(from_indx.source, EsdRecoverySource::SurvivingIndx);
    }

    #[test]
    fn detects_32gib_fat32_esd_overwrite_on_virtual_64gib_disk() {
        /// Virtual 64 GiB sparse device holding only the sparse patches we write.
        #[derive(Debug)]
        struct SparseDevice {
            len: u64,
            patches: Vec<(u64, Vec<u8>)>,
        }
        impl BlockDevice for SparseDevice {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
                if offset >= self.len {
                    return Ok(0);
                }
                let n = usize::try_from((self.len - offset).min(buf.len() as u64)).unwrap_or(0);
                let dst = &mut buf[..n];
                dst.fill(0);
                let end = offset + n as u64;
                for (poff, pdata) in &self.patches {
                    let pend = *poff + pdata.len() as u64;
                    let s = offset.max(*poff);
                    let e = end.min(pend);
                    if s < e {
                        let d0 = (s - offset) as usize;
                        let p0 = (s - *poff) as usize;
                        let k = (e - s) as usize;
                        dst[d0..d0 + k].copy_from_slice(&pdata[p0..p0 + k]);
                    }
                }
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.len
            }
        }

        let gib: u64 = 1024 * 1024 * 1024;
        let disk_len = 64 * gib;
        // 32 GiB FAT32 partition = 67_108_864 sectors; 65_536 sectors per FAT (32 MiB FAT).
        let fat_bpb = build_fat32_bpb("ESD-USB", 67_108_864, 65_536);
        let ntfs_backup = build_ntfs_boot(disk_len / 512 - 1, 786_432, 2);
        let dev = SparseDevice {
            len: disk_len,
            patches: vec![
                (0, fat_bpb.to_vec()),
                (disk_len - 512, ntfs_backup.to_vec()),
            ],
        };
        let info = detect_esd_overwrite(&dev).expect("32 GiB ESD-USB overwrite detected");
        assert_eq!(info.fat_label, "ESD-USB");
        assert_eq!(info.fat_partition_size, 32 * gib);
        assert!(info.backup_ntfs_boot.is_some());
        assert_eq!(info.ntfs_volume_offset, 0);
        assert_eq!(info.cluster_size, 4096);
    }

    #[test]
    fn reconstruct_esd_mines_first_surviving_rcrd_pages_without_rstr() {
        use crate::fixup::protect;
        use crate::logfile::{op, LFS_RECORD_HEADER_SIZE, LFS_RECORD_TYPE_CLIENT};

        let cs = 4096usize;
        let vol_bytes = 256 * cs; // 1 MiB synthetic disk
        let mut img = vec![0u8; vol_bytes];

        // Overwrite first 64 KiB with a FAT32 ESD-USB boot sector + minimal FAT.
        let bpb = build_fat32_bpb("ESD-USB", 128, 1);
        img[0..512].copy_from_slice(&bpb);
        // Place backup NTFS boot sector at end of disk.
        let ntfs_boot = build_ntfs_boot((vol_bytes / 512 - 1) as u64, 4, 8);
        img[vol_bytes - 512..vol_bytes].copy_from_slice(&ntfs_boot);

        // Place ONLY ONE surviving $LogFile RCRD page past the overwritten zone (no RSTR!).
        let mut rcrd = vec![0u8; 4096];
        rcrd[0..4].copy_from_slice(RCRD_MAGIC);
        rcrd[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        rcrd[6..8].copy_from_slice(&9u16.to_le_bytes());
        rcrd[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());

        let name = "only_in_first_rcrd.pdf";
        let mut fn_bytes = vec![0u8; 0x42];
        fn_bytes[0..8].copy_from_slice(&((1u64 << 48) | 5).to_le_bytes());
        fn_bytes[0x28..0x30].copy_from_slice(&4096u64.to_le_bytes());
        fn_bytes[0x30..0x38].copy_from_slice(&4096u64.to_le_bytes());
        fn_bytes[0x40] = name.encode_utf16().count() as u8;
        fn_bytes[0x41] = 3;
        fn_bytes.extend(name.encode_utf16().flat_map(u16::to_le_bytes));

        let ie_len = (0x10 + fn_bytes.len() + 7) & !7;
        let mut ie = vec![0u8; ie_len];
        ie[0..8].copy_from_slice(&((1u64 << 48) | 88).to_le_bytes());
        ie[8..10].copy_from_slice(&(ie_len as u16).to_le_bytes());
        ie[10..12].copy_from_slice(&(fn_bytes.len() as u16).to_le_bytes());
        ie[0x10..0x10 + fn_bytes.len()].copy_from_slice(&fn_bytes);

        let undo_off = 0x28usize;
        let pl_len = (undo_off + ie.len() + 7) & !7;
        let mut pl = vec![0u8; pl_len];
        pl[0..2].copy_from_slice(&op::DELETE_INDEX_ENTRY_ROOT.to_le_bytes());
        pl[2..4].copy_from_slice(&op::ADD_INDEX_ENTRY_ROOT.to_le_bytes());
        pl[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        pl[8..10].copy_from_slice(&(undo_off as u16).to_le_bytes());
        pl[10..12].copy_from_slice(&(ie.len() as u16).to_le_bytes());
        pl[undo_off..undo_off + ie.len()].copy_from_slice(&ie);

        let mut lfs = vec![0u8; LFS_RECORD_HEADER_SIZE + pl.len()];
        lfs[0..8].copy_from_slice(&0x50_100u64.to_le_bytes());
        lfs[0x18..0x1C].copy_from_slice(&(pl.len() as u32).to_le_bytes());
        lfs[0x20..0x24].copy_from_slice(&LFS_RECORD_TYPE_CLIENT.to_le_bytes());
        lfs[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
        lfs[LFS_RECORD_HEADER_SIZE..].copy_from_slice(&pl);

        rcrd[0x40..0x40 + lfs.len()].copy_from_slice(&lfs);
        protect(&mut rcrd, 0x0033).unwrap();
        let rcrd_off = 128 * cs;
        img[rcrd_off..rcrd_off + 4096].copy_from_slice(&rcrd);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let info = detect_esd_overwrite(dev.as_ref()).expect("esd detected");
        let res = reconstruct_esd_ntfs(dev, &info).expect("esd reconstruct");
        assert!(
            res.logfile_names_found >= 1,
            "first surviving RCRD page must be mined even without RSTR"
        );
    }
}
