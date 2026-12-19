//! Unified mapfile-aware file health overlay and targeted file-sector re-imaging.
//!
//! When recovering from a disk image created by GNU `ddrescue`, OpenSuperClone, or
//! [`bib_io::DiskImager`], an accompanying [`ImagingMap`] records which sectors were
//! successfully rescued (`+`), which failed (`-`, `*`, `/`), and which were never tried
//! (`?`).
//!
//! This module connects that disk-level mapfile to partition-relative filesystem extents
//! across every filesystem driver:
//!
//! - [`auto_discover_mapfile`] locates and validates a sibling mapfile next to an image.
//! - [`MapfileOverlay`] attributes per-file bad sectors ([`MapfileOverlay::entry_health`]),
//!   collects merged bad disk ranges ([`MapfileOverlay::bad_disk_ranges_for_entries`]), and
//!   exports GNU `ddrescue -m` / OpenSuperClone domain mapfiles
//!   ([`MapfileOverlay::export_domain_map_for_entries`],
//!   [`MapfileOverlay::export_bad_domain_map_for_entries`]).
//! - [`retry_entries_from_source`] performs 1-click targeted re-imaging of ONLY the
//!   unrescued sectors belonging to selected files, patching the destination image in place
//!   and updating the mapfile atomically without ever writing to the source device.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bib_fs::ExtentRun;
use bib_io::{
    BlockDevice, BlockStatus, DiskImager, ImagingMap, ImagingOptions, ImagingProgress,
    ImagingStats, MapfileFileHealth,
};

use crate::devices::is_raw_device_path;
use crate::error::{EngineError, Result};
use crate::export::guard_output_file_for_source_path;

/// Maximum candidate mapfile size read during [`auto_discover_mapfile`] (256 MiB),
/// preventing accidental reads of unrelated multi-gigabyte `.log` files.
const MAX_AUTO_DISCOVER_BYTES: u64 = 256 * 1024 * 1024;

/// Appends a suffix (e.g. `".mapfile"`) to `base` without replacing its existing extension.
fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Automatically discovers a sibling GNU `ddrescue` or BringItBack JSON mapfile next to
/// `image_path`.
///
/// Checks `<image>.mapfile`, `<image>.map`, `<image>.log`, `<stem>.mapfile`, `<stem>.map`,
/// and `<stem>.log` in the same directory, returning the first candidate that exists and
/// parses cleanly via [`ImagingMap::load`].
pub fn auto_discover_mapfile(image_path: &Path) -> Option<PathBuf> {
    let suffixes = [".mapfile", ".map", ".log"];
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(6);

    for suffix in suffixes {
        candidates.push(append_suffix(image_path, suffix));
    }

    if let (Some(parent), Some(stem)) = (image_path.parent(), image_path.file_stem()) {
        // Only add `<stem>.*` candidates when the image actually had an extension so we
        // don't duplicate `<image>.*`.
        if image_path.extension().is_some() {
            let stem_base = parent.join(stem);
            for suffix in suffixes {
                let cand = append_suffix(&stem_base, suffix);
                if !candidates.contains(&cand) {
                    candidates.push(cand);
                }
            }
        }
    }

    for cand in candidates {
        if cand == image_path {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&cand) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_AUTO_DISCOVER_BYTES {
            continue;
        }
        if ImagingMap::load(&cand).is_ok() {
            return Some(cand);
        }
    }
    None
}

/// Cross-filesystem overlay translating partition-relative [`ExtentRun`]s into disk-absolute
/// byte ranges against an [`ImagingMap`].
#[derive(Debug, Clone)]
pub struct MapfileOverlay {
    map: ImagingMap,
    partition_offset: u64,
    sector_size: u32,
}

impl MapfileOverlay {
    /// Loads a GNU `ddrescue` or JSON mapfile from `mapfile_path` and binds it to a
    /// partition starting at `partition_offset` with logical `sector_size` (`0` defaults to
    /// `512`).
    pub fn load(mapfile_path: &Path, partition_offset: u64, sector_size: u32) -> Result<Self> {
        let map = ImagingMap::load(mapfile_path)?;
        Ok(Self::from_map(map, partition_offset, sector_size))
    }

    /// Creates an overlay from an in-memory [`ImagingMap`].
    ///
    /// A `sector_size` of `0` defaults to `512` bytes.
    pub fn from_map(map: ImagingMap, partition_offset: u64, sector_size: u32) -> Self {
        Self {
            map,
            partition_offset,
            sector_size: if sector_size == 0 { 512 } else { sector_size },
        }
    }

    /// The underlying [`ImagingMap`].
    pub fn map(&self) -> &ImagingMap {
        &self.map
    }

    /// Byte offset of the partition on the imaged disk.
    pub fn partition_offset(&self) -> u64 {
        self.partition_offset
    }

    /// Logical sector size in bytes used for bad-sector counting.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Translates partition-relative extents to disk-absolute `(offset, len)` ranges,
    /// skipping sparse holes (`phys_offset.is_none()`) and zero-length runs.
    fn extents_to_disk_ranges(&self, extents: &[ExtentRun]) -> Vec<(u64, u64)> {
        let mut ranges = Vec::with_capacity(extents.len());
        for ext in extents {
            if ext.len == 0 || ext.is_sparse() {
                continue;
            }
            if let Some(phys) = ext.phys_offset {
                if let Some(disk_off) = phys.checked_add(self.partition_offset) {
                    ranges.push((disk_off, ext.len));
                }
            }
        }
        ranges
    }

    /// Computes the mapfile rescue health for one file's partition-relative `extents`.
    ///
    /// Sparse holes (`phys_offset == None`) and zero-length runs are ignored.
    pub fn entry_health(&self, extents: &[ExtentRun]) -> MapfileFileHealth {
        let disk_ranges = self.extents_to_disk_ranges(extents);
        self.map
            .file_health_with_sector_size(&disk_ranges, u64::from(self.sector_size))
    }

    /// Collects, sorts, and merges all non-finished disk-absolute `(offset, len)` byte
    /// ranges intersecting any entry in `extents_list`.
    pub fn bad_disk_ranges_for_entries(&self, extents_list: &[Vec<ExtentRun>]) -> Vec<(u64, u64)> {
        let mut raw: Vec<(u64, u64)> = Vec::new();
        for extents in extents_list {
            for (disk_off, len) in self.extents_to_disk_ranges(extents) {
                for (bad_off, bad_len) in self.map.bad_ranges_in(disk_off, len) {
                    if bad_len > 0 {
                        raw.push((bad_off, bad_len));
                    }
                }
            }
        }
        merge_offset_len_ranges(raw)
    }

    /// Emits a GNU `ddrescue -m` / OpenSuperClone compatible domain mapfile whose in-domain
    /// (`+`) regions cover ONLY the disk-absolute extents of `extents_list`.
    pub fn export_domain_map_for_entries(&self, extents_list: &[Vec<ExtentRun>]) -> String {
        let mut raw: Vec<(u64, u64)> = Vec::new();
        for extents in extents_list {
            raw.extend(self.extents_to_disk_ranges(extents));
        }
        let merged = merge_offset_len_ranges(raw);
        self.map.export_domain_map(&merged, self.map.size())
    }

    /// Emits a GNU `ddrescue -m` / OpenSuperClone compatible domain mapfile whose in-domain
    /// (`+`) regions cover ONLY the non-finished (bad or non-tried) disk-absolute ranges of
    /// `extents_list`.
    pub fn export_bad_domain_map_for_entries(&self, extents_list: &[Vec<ExtentRun>]) -> String {
        let bad = self.bad_disk_ranges_for_entries(extents_list);
        self.map.export_domain_map(&bad, self.map.size())
    }
}

/// Sorts `(offset, len)` byte intervals and merges overlapping or adjacent intervals.
fn merge_offset_len_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(_, len)| len > 0);
    ranges.sort_unstable_by_key(|&(off, _)| off);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (off, len) in ranges {
        let end = off.saturating_add(len);
        match merged.last_mut() {
            Some((last_off, last_len)) if off <= last_off.saturating_add(*last_len) => {
                let new_end = last_off.saturating_add(*last_len).max(end);
                *last_len = new_end.saturating_sub(*last_off);
            }
            _ => merged.push((off, len)),
        }
    }
    merged
}

/// Validates that an existing output file (`dest_image` or `mapfile`) is a plain regular
/// file (never a symlink, directory, or raw block device node).
fn validate_existing_regular_output(path: &Path, label: &str) -> Result<()> {
    if is_raw_device_path(path) {
        return Err(EngineError::SameDevice(format!(
            "refusing to write {label} to raw device path {}",
            path.display()
        )));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(EngineError::InvalidArgument(format!(
            "{label} {} is a symbolic link; refusing to write through it",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(EngineError::InvalidArgument(format!(
            "{label} {} is not a regular file",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(EngineError::NotFound(format!(
            "{label} {} does not exist",
            path.display()
        ))),
        Err(e) => Err(EngineError::Io(e)),
    }
}

/// Wrapper around `&dyn BlockDevice` that forwards cooperative cancellation from a
/// caller-owned `&AtomicBool` into the `Arc<AtomicBool>` used by [`ImagingOptions`].
struct StopForwardingDevice<'a> {
    inner: &'a dyn BlockDevice,
    stop: Option<&'a AtomicBool>,
    stop_arc: Arc<AtomicBool>,
}

impl BlockDevice for StopForwardingDevice<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if self.stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            self.stop_arc.store(true, Ordering::Relaxed);
        }
        let res = self.inner.read_at(offset, buf);
        if self.stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            self.stop_arc.store(true, Ordering::Relaxed);
        }
        res
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// Targeted file-sector re-imaging: re-reads ONLY the non-finished sectors belonging to
/// `extents_list` from `source`, patching `dest_image` in place and updating `mapfile`
/// atomically.
///
/// The `source` device is strictly read-only. Both `dest_image` and `mapfile` must already
/// exist as plain regular files (symlinks and raw device nodes are rejected).
#[allow(clippy::too_many_arguments)]
pub fn retry_entries_from_source(
    source: &dyn BlockDevice,
    dest_image: &Path,
    mapfile: &Path,
    partition_offset: u64,
    extents_list: &[Vec<ExtentRun>],
    max_retries: u32,
    stop: Option<&AtomicBool>,
    progress: &mut dyn FnMut(&ImagingProgress),
) -> Result<ImagingStats> {
    retry_entries_from_source_guarded(
        source,
        None,
        dest_image,
        mapfile,
        partition_offset,
        extents_list,
        max_retries,
        stop,
        progress,
    )
}

/// Like [`retry_entries_from_source`], additionally checking `dest_image` and `mapfile`
/// against `source_path` via [`crate::export::guard_output_file_for_source_path`] (which
/// delegates to [`crate::export::check_destination_for_source_path`]) when `source_path` is
/// supplied.
#[allow(clippy::too_many_arguments)]
pub fn retry_entries_from_source_guarded(
    source: &dyn BlockDevice,
    source_path: Option<&Path>,
    dest_image: &Path,
    mapfile: &Path,
    partition_offset: u64,
    extents_list: &[Vec<ExtentRun>],
    max_retries: u32,
    stop: Option<&AtomicBool>,
    progress: &mut dyn FnMut(&ImagingProgress),
) -> Result<ImagingStats> {
    validate_existing_regular_output(dest_image, "destination image")?;
    validate_existing_regular_output(mapfile, "mapfile")?;

    if let (Ok(d_canon), Ok(m_canon)) = (
        std::fs::canonicalize(dest_image),
        std::fs::canonicalize(mapfile),
    ) {
        if d_canon == m_canon {
            return Err(EngineError::InvalidArgument(
                "destination image and mapfile must be distinct files".into(),
            ));
        }
    }

    if let Some(src_path) = source_path {
        guard_output_file_for_source_path(src_path, dest_image, false)?;
        guard_output_file_for_source_path(src_path, mapfile, false)?;
    }

    let mut map = ImagingMap::load(mapfile)?;
    map.fit_to(source.len())?;

    let sector_size = source.block_size().max(1);
    let overlay = MapfileOverlay::from_map(map.clone(), partition_offset, sector_size);
    let bad_ranges = overlay.bad_disk_ranges_for_entries(extents_list);

    if bad_ranges.is_empty() {
        let unreadable = map.unreadable_ranges();
        let bad_bytes: u64 = unreadable.iter().map(|r| r.len).sum();
        let bad_areas = map.areas(BlockStatus::BadSector);
        let rescued = map.bytes(BlockStatus::Finished);
        let non_tried = map.bytes(BlockStatus::NonTried);
        let snapshot = ImagingProgress {
            bytes_done: map.size().saturating_sub(non_tried),
            bytes_total: map.size(),
            bad_bytes: map.bytes(BlockStatus::BadSector),
            bad_ranges: bad_areas,
            phase: map.phase(),
            pass: map.pass(),
            current_pos: map.current_pos(),
            rescued_bytes: rescued,
            non_tried_bytes: non_tried,
            non_trimmed_bytes: map.bytes(BlockStatus::NonTrimmed),
            non_split_bytes: map.bytes(BlockStatus::NonSplit),
            bad_areas,
            read_rate_bps: 0,
            latency_cliff: None,
            skipped_slow_bytes: 0,
        };
        progress(&snapshot);
        return Ok(ImagingStats {
            source_len: map.size(),
            sector_size,
            bytes_done: map.size().saturating_sub(non_tried),
            bad_bytes,
            bad_ranges: unreadable,
            completed: true,
            cancelled: false,
            rescued_bytes: rescued,
            phase: map.phase(),
        });
    }

    let stop_arc = Arc::new(AtomicBool::new(
        stop.is_some_and(|s| s.load(Ordering::Relaxed)),
    ));
    let opts = ImagingOptions {
        sector_size,
        mapfile_path: Some(mapfile.to_path_buf()),
        stop_flag: Arc::clone(&stop_arc),
        ..ImagingOptions::default()
    };

    let mut dest_file = OpenOptions::new().read(true).write(true).open(dest_image)?;
    let wrapped_source = StopForwardingDevice {
        inner: source,
        stop,
        stop_arc: Arc::clone(&stop_arc),
    };
    let mut wrapped_progress = |p: &ImagingProgress| {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            stop_arc.store(true, Ordering::Relaxed);
        }
        progress(p);
    };

    let imager = DiskImager::new(opts);
    let stats = imager.retry_ranges(
        &wrapped_source,
        &mut dest_file,
        &mut map,
        &bad_ranges,
        max_retries,
        &mut wrapped_progress,
    )?;
    dest_file.sync_all()?;
    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use bib_io::ImagingPhase;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// Simulated source device whose sectors can be configured to fail a set number of
    /// times before becoming readable, while logging every read offset.
    struct FlakySource {
        data: Vec<u8>,
        sector_size: u32,
        fail_counts: Mutex<std::collections::HashMap<u64, u32>>,
        reads: Mutex<Vec<(u64, usize)>>,
    }

    impl FlakySource {
        fn new(data: Vec<u8>, sector_size: u32) -> Self {
            Self {
                data,
                sector_size,
                fail_counts: Mutex::new(std::collections::HashMap::new()),
                reads: Mutex::new(Vec::new()),
            }
        }

        fn fail_sector(&self, sector_idx: u64, times: u32) {
            self.fail_counts.lock().unwrap().insert(sector_idx, times);
        }

        fn read_log(&self) -> Vec<(u64, usize)> {
            self.reads.lock().unwrap().clone()
        }
    }

    impl BlockDevice for FlakySource {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            let end = (offset + buf.len() as u64).min(self.data.len() as u64);
            if offset >= end {
                return Ok(0);
            }
            let take = (end - offset) as usize;
            self.reads.lock().unwrap().push((offset, take));
            let ss = u64::from(self.sector_size);
            let first = offset / ss;
            let last = (end - 1) / ss;
            let mut failed = false;
            {
                let mut counts = self.fail_counts.lock().unwrap();
                for s in first..=last {
                    if let Some(rem) = counts.get_mut(&s) {
                        if *rem > 0 {
                            *rem -= 1;
                            failed = true;
                        }
                    }
                }
            }
            if failed {
                return Err(std::io::Error::other("transient media error"));
            }
            buf[..take].copy_from_slice(&self.data[offset as usize..end as usize]);
            Ok(take)
        }

        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn block_size(&self) -> u32 {
            self.sector_size
        }
    }

    fn sample_map(size: u64) -> ImagingMap {
        let mut map = ImagingMap::new(size);
        map.set_range(0, size, BlockStatus::Finished);
        map.set_current(0, ImagingPhase::Finished, 1);
        map
    }

    #[test]
    fn auto_discovers_valid_sibling_mapfile_and_ignores_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("drive.img");
        std::fs::write(&img, vec![0u8; 4096]).unwrap();

        // No mapfile yet.
        assert!(auto_discover_mapfile(&img).is_none());

        // Invalid `.mapfile` must be skipped in favor of valid `.map`.
        std::fs::write(dir.path().join("drive.img.mapfile"), "not a valid mapfile").unwrap();
        assert!(auto_discover_mapfile(&img).is_none());

        let map = sample_map(4096);
        let stem_log = dir.path().join("drive.log");
        map.save(&stem_log).unwrap();
        assert_eq!(auto_discover_mapfile(&img), Some(stem_log.clone()));

        // A valid `<image>.map` takes precedence over `<stem>.log`.
        let img_map = dir.path().join("drive.img.map");
        map.save(&img_map).unwrap();
        assert_eq!(auto_discover_mapfile(&img), Some(img_map));
    }

    #[test]
    fn attributes_entry_health_and_exports_domain_mapfiles() {
        // 64 KiB disk; partition starts at 16 KiB (0x4000).
        let mut map = sample_map(65_536);
        // Mark disk [0x5000, 0x5800) (2 KiB = 4 sectors) as BadSector,
        // and disk [0x7000, 0x7400) (1 KiB = 2 sectors) as NonTried.
        map.set_range(0x5000, 0x800, BlockStatus::BadSector);
        map.set_range(0x7000, 0x400, BlockStatus::NonTried);

        let overlay = MapfileOverlay::from_map(map, 0x4000, 512);
        assert_eq!(overlay.partition_offset(), 0x4000);
        assert_eq!(overlay.sector_size(), 512);

        // Clean file at partition offset 0x0000..0x1000 -> disk 0x4000..0x5000.
        let clean_extents = vec![
            ExtentRun {
                logical_offset: 0,
                phys_offset: Some(0x0000),
                len: 0x1000,
            },
            // Sparse hole + zero-length run must be ignored.
            ExtentRun {
                logical_offset: 0x1000,
                phys_offset: None,
                len: 0x1000,
            },
            ExtentRun {
                logical_offset: 0x2000,
                phys_offset: Some(0x1000),
                len: 0,
            },
        ];
        let clean_health = overlay.entry_health(&clean_extents);
        assert!(clean_health.is_clean);
        assert_eq!(clean_health.total_bytes, 0x1000);
        assert_eq!(clean_health.finished_bytes, 0x1000);
        assert_eq!(clean_health.bad_bytes, 0);
        assert_eq!(clean_health.bad_sector_count, 0);

        // Damaged file spanning partition 0x0800..0x2000 (disk 0x4800..0x6000) +
        // partition 0x3000..0x3800 (disk 0x7000..0x7800).
        let damaged_extents = vec![
            ExtentRun {
                logical_offset: 0,
                phys_offset: Some(0x0800),
                len: 0x1800,
            },
            ExtentRun {
                logical_offset: 0x1800,
                phys_offset: Some(0x3000),
                len: 0x0800,
            },
        ];
        let damaged_health = overlay.entry_health(&damaged_extents);
        assert!(!damaged_health.is_clean);
        assert_eq!(damaged_health.total_bytes, 0x2000);
        assert_eq!(damaged_health.finished_bytes, 0x1400);
        assert_eq!(damaged_health.bad_bytes, 0x0800);
        assert_eq!(damaged_health.non_tried_bytes, 0x0400);
        assert_eq!(damaged_health.bad_sector_count, 6);
        assert_eq!(
            damaged_health.bad_ranges,
            vec![(0x5000, 0x0800), (0x7000, 0x0400)]
        );

        let all_entries = vec![clean_extents, damaged_extents];
        assert_eq!(
            overlay.bad_disk_ranges_for_entries(&all_entries),
            vec![(0x5000, 0x0800), (0x7000, 0x0400)]
        );

        // Full domain mapfile marks all file extents as `+` and everything else as `?`.
        let domain_text = overlay.export_domain_map_for_entries(&all_entries);
        let parsed_domain = ImagingMap::parse_ddrescue(&domain_text).unwrap();
        assert_eq!(parsed_domain.size(), 65_536);
        assert_eq!(parsed_domain.status_at(0x0000), Some(BlockStatus::NonTried));
        assert_eq!(parsed_domain.status_at(0x4000), Some(BlockStatus::Finished));
        assert_eq!(parsed_domain.status_at(0x5000), Some(BlockStatus::Finished));
        assert_eq!(parsed_domain.status_at(0x6000), Some(BlockStatus::NonTried));
        assert_eq!(parsed_domain.status_at(0x7000), Some(BlockStatus::Finished));

        // Bad-only domain mapfile marks ONLY the non-finished ranges of those entries as `+`.
        let bad_domain_text = overlay.export_bad_domain_map_for_entries(&all_entries);
        let parsed_bad = ImagingMap::parse_ddrescue(&bad_domain_text).unwrap();
        assert_eq!(parsed_bad.status_at(0x4000), Some(BlockStatus::NonTried));
        assert_eq!(parsed_bad.status_at(0x5000), Some(BlockStatus::Finished));
        assert_eq!(parsed_bad.status_at(0x5800), Some(BlockStatus::NonTried));
        assert_eq!(parsed_bad.status_at(0x7000), Some(BlockStatus::Finished));
        assert_eq!(parsed_bad.status_at(0x7400), Some(BlockStatus::NonTried));
    }

    #[test]
    fn targeted_retry_repairs_damaged_file_without_touching_other_regions() {
        let dir = tempfile::tempdir().unwrap();
        let image_path = dir.path().join("rescue.img");
        let map_path = dir.path().join("rescue.map");

        let disk_len: usize = 32_768; // 64 sectors of 512B
        let partition_offset: u64 = 4096; // sector 8
        let source_bytes: Vec<u8> = (0..disk_len)
            .map(|i| ((i * 7 + 13) % 251) as u8 + 1)
            .collect();

        // Build an initial partial image where:
        // - Target file occupies partition 0x1000..0x2000 (disk 0x2000..0x3000, sectors 16..24).
        //   Sectors 18 and 19 (disk 0x2400..0x2800) were bad and zero-filled in the image!
        // - Another unrelated file has bad sectors 40..42 (disk 0x5000..0x5400), also zero-filled.
        let mut initial_image = source_bytes.clone();
        initial_image[0x2400..0x2800].fill(0);
        initial_image[0x5000..0x5400].fill(0);
        std::fs::write(&image_path, &initial_image).unwrap();

        let mut initial_map = sample_map(disk_len as u64);
        initial_map.set_range(0x2400, 0x400, BlockStatus::BadSector);
        initial_map.set_range(0x5000, 0x400, BlockStatus::BadSector);
        initial_map.save(&map_path).unwrap();

        // Source sector 18 succeeds on 2nd retry; sector 19 succeeds on 1st retry.
        // Sectors 40..42 are NOT in the target entry and must NEVER be read or touched!
        let source = FlakySource::new(source_bytes.clone(), 512);
        source.fail_sector(18, 1);

        let target_entry = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(0x1000),
            len: 0x1000,
        }];
        let mut progress_calls = 0usize;
        let stats = retry_entries_from_source(
            &source,
            &image_path,
            &map_path,
            partition_offset,
            std::slice::from_ref(&target_entry),
            3,
            None,
            &mut |_| progress_calls += 1,
        )
        .unwrap();

        assert!(stats.completed);
        assert!(!stats.cancelled);
        assert!(progress_calls >= 1);

        // Verify ONLY sectors 18 and 19 (0x2400 and 0x2600) were read from source!
        let read_offsets: BTreeSet<u64> = source.read_log().into_iter().map(|(o, _)| o).collect();
        assert_eq!(read_offsets, BTreeSet::from([0x2400u64, 0x2600u64]));

        // Verify destination image now has exact repaired bytes in 0x2400..0x2800,
        // while unrelated bad region 0x5000..0x5400 stayed untouched (still zero)!
        let patched = std::fs::read(&image_path).unwrap();
        assert_eq!(&patched[0x2000..0x3000], &source_bytes[0x2000..0x3000]);
        assert!(patched[0x5000..0x5400].iter().all(|&b| b == 0));

        // Verify updated mapfile was saved atomically and now reports target entry clean,
        // while unrelated bad sectors remain BadSector!
        let overlay = MapfileOverlay::load(&map_path, partition_offset, 512).unwrap();
        let health = overlay.entry_health(&target_entry);
        assert!(health.is_clean);
        assert_eq!(health.bad_bytes, 0);
        assert_eq!(
            overlay.map().status_at(0x5000),
            Some(BlockStatus::BadSector)
        );
    }

    #[test]
    fn targeted_retry_honors_stop_flag_and_rejects_same_source_guard() {
        let dir = tempfile::tempdir().unwrap();
        let image_path = dir.path().join("rescue.img");
        let map_path = dir.path().join("rescue.map");

        let disk_len: usize = 8192;
        std::fs::write(&image_path, vec![0u8; disk_len]).unwrap();
        let mut map = sample_map(disk_len as u64);
        map.set_range(1024, 1024, BlockStatus::BadSector);
        map.save(&map_path).unwrap();

        let source = FlakySource::new(vec![0x5Au8; disk_len], 512);
        let extents = vec![ExtentRun {
            logical_offset: 0,
            phys_offset: Some(1024),
            len: 1024,
        }];

        // Pre-cancelled stop flag must abort before reading any sector.
        let stop = AtomicBool::new(true);
        let stats = retry_entries_from_source(
            &source,
            &image_path,
            &map_path,
            0,
            std::slice::from_ref(&extents),
            2,
            Some(&stop),
            &mut |_| {},
        )
        .unwrap();
        assert!(stats.cancelled);
        assert!(source.read_log().is_empty());

        // Guarded retry refuses writing onto the source image's own folder / file!
        let err = retry_entries_from_source_guarded(
            &source,
            Some(&image_path),
            &image_path,
            &map_path,
            0,
            &[extents],
            1,
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(err.code(), "same_device");
    }
}
