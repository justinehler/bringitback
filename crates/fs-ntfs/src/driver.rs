//! BringItBack driver: [`NtfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Entry ids
//!
//! * MFT records: the record number (low 48 bits).
//! * Records found by the orphaned-record sweep: [`SWEEP_FLAG`] | (sequence & 0x7FFF)
//!   << 32 | (sequence >> 15) << 31 | record number (records below 2^31), so the newest
//!   copy of a record replaces older ones under one id; [`SWEEP_FLAG`] | 1 << 47 |
//!   device offset / 512 when the record header carries no record number.
//! * Named streams (alternate data streams): the owning file's id | stream index << 48.
//!
//! The root directory (record 5) has path `/` and an empty name. NTFS metadata files
//! (records 0–15 and everything under `$Extend`) are not emitted.
//!
//! # What is recovered
//!
//! * The live tree, built from `$FILE_NAME` parent references ([`EntrySource::Live`]).
//! * Deleted files and directories still described by MFT records without the in-use
//!   flag, with names, nested paths, timestamps, resident data and data runs
//!   ([`EntrySource::DeletedFast`]), scored against `$Bitmap`.
//! * In [`ScanMode::DeepMetadata`] and above, `FILE` records anywhere outside the
//!   current MFT (quick-formatted volumes, a damaged `$MFT`), rebuilt into hierarchies
//!   ([`EntrySource::DeletedOrphan`]). The MFT's own tree is sent first; the sweep then
//!   runs inside the engine's fused block sweep when offered
//!   ([`MountedFs::scan_with_sweep`]) and streams what it rebuilds in incremental
//!   flushes, re-sending orphans when a parent directory record turns up later.
//! * `$UsnJrnl:$J` history: a [`HistoryKind::Journal`] point (scanning it lists the
//!   files the journal mentions) and per-file `fs_meta.usn` context.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockSweep, EntryKind, ExtentRun,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs,
    ProbeConfidence, ProbeResult, ScanEvent, ScanOptions, UnlockCredentials,
};
use bib_io::BlockDevice;
use serde_json::{json, Value};

use crate::attr::{parse_volume_information, VolumeInformation, WofAlgorithm};
use crate::boot::BootSector;
use crate::catalog::{merge_file, FileInfo, RecordLoc, Stream};
use crate::index::{parse_index_root, parse_indx_block};
use crate::logfile::{read_logfile, LogFileAnalysis};
use crate::lznt1::read_compressed;
use crate::mft::{read_non_resident, Mft, MftSource, MAX_ATTR_LIST_BYTES};
use crate::record::{attr_type, ref_record, AttrBody, MftRecord, ParseOptions};
use crate::runs::{runs_to_extents, DataRun, StreamMap};
use crate::usn::{parse_usn_records, Journal};
use crate::util::{copy_from, corrupt, filetime_ms, utf16le, Result};
use crate::vss::{discover_vss, VssOverlayDevice, VssVolume};
use crate::wof::{read_wof_at, WOF_STREAM_NAME};

/// Id flag of entries found by the orphaned-record sweep.
pub const SWEEP_FLAG: u64 = 1 << 60;
/// Bits holding a record number or sweep offset.
pub const KEY_MASK: u64 = (1 << 48) - 1;
/// Shift of the stream index in ids of named-stream entries.
pub const STREAM_SHIFT: u32 = 48;
/// Most named streams per file exposed as entries.
pub const MAX_STREAM_ENTRIES: u64 = 4095;
/// Id of the USN journal history point.
pub const JOURNAL_HISTORY_ID: &str = "usn-journal";
/// Prefix of Volume Shadow Copy snapshot history point ids (`"vss:<index>"`).
pub const VSS_HISTORY_PREFIX: &str = "vss:";
/// MFT record numbers of metadata files.
pub(crate) mod rec {
    pub const LOGFILE: u64 = 2;
    pub const VOLUME: u64 = 3;
    pub const ROOT: u64 = 5;
    pub const BITMAP: u64 = 6;
    pub const EXTEND: u64 = 11;
    /// First record available to user files.
    pub const FIRST_USER: u64 = 16;
}
/// Largest tail of `$J` parsed.
const MAX_JOURNAL_TAIL: u64 = 32 * 1024 * 1024;
/// Most `INDX` blocks read while looking up `$Extend` entries.
const MAX_EXTEND_BLOCKS: u64 = 64;

/// The NTFS filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct NtfsDriver;

impl NtfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Ntfs];

impl FilesystemDriver for NtfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Ntfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let boot = BootSector::locate(dev).ok()?;
        // One more read: does the MFT start where the boot sector says?
        let mut rec0 = vec![0u8; boot.mft_record_size as usize];
        let mft_ok = boot
            .cluster_offset(boot.mft_lcn)
            .and_then(|o| dev.read_exact_at(o, &mut rec0).ok())
            .and_then(|()| MftRecord::parse(&mut rec0, ParseOptions::LEAN).ok())
            .is_some();
        let confidence = match (boot.from_backup, boot.signature_ok, mft_ok) {
            (false, true, true) => ProbeConfidence::High,
            (_, _, true) | (false, true, false) => ProbeConfidence::Medium,
            _ => ProbeConfidence::Low,
        };
        Some(ProbeResult {
            kind: FilesystemKind::Ntfs,
            confidence,
            label: None,
            uuid: Some(boot.serial_string()),
            block_size: boot.cluster_size,
            total_bytes: boot.volume_bytes(),
            encrypted: false,
            encryption_info: None,
            details: json!({
                "boot_sector": if boot.from_backup { "backup" } else { "primary" },
                "mft_readable": mft_ok,
            }),
        })
    }

    fn open(
        &self,
        dev: Arc<dyn BlockDevice>,
    ) -> std::result::Result<Box<dyn MountedFs>, BibFsError> {
        Ok(Box::new(NtfsFs::open(dev)?))
    }
}

/// An opened NTFS volume implementing [`MountedFs`].
pub struct NtfsFs {
    pub(crate) dev: Arc<dyn BlockDevice>,
    pub(crate) boot: BootSector,
    pub(crate) mft: Mft,
    info: ProbeResult,
    /// `$UsnJrnl` record number, found through the `$Extend` index.
    pub(crate) usn_record: Option<u64>,
    /// `$Bitmap`, read once for the scan and [`MountedFs::allocation_bitmap`] (or why
    /// it is unusable). Read errors are not kept, so a later call retries.
    bitmap: OnceLock<std::result::Result<Arc<BlockBitmap>, String>>,
    /// Lazily discovered offline VSS shadow copy catalog.
    vss: OnceLock<Option<Arc<VssVolume>>>,
    /// Cached snapshot mounts keyed by VSS snapshot index.
    vss_mounts: Mutex<HashMap<usize, Arc<NtfsFs>>>,
    /// Number of OneDrive / Cloud Files online-only stubs detected during the latest scan.
    cloud_stubs: AtomicUsize,
}

/// Internal crate alias kept for clarity across modules.
pub(crate) type NtfsMounted = NtfsFs;

impl std::fmt::Debug for NtfsFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtfsFs")
            .field("boot", &self.boot)
            .field("mft_source", &self.mft.source)
            .field("usn_record", &self.usn_record)
            .field("cloud_stub_count", &self.cloud_stub_count())
            .finish()
    }
}

impl NtfsFs {
    /// Opens an NTFS volume directly, returning the concrete [`NtfsFs`] handle.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let boot = BootSector::locate(dev.as_ref())?;
        let mft = Mft::locate(dev.as_ref(), &boot);
        let mut fs = Self {
            dev,
            boot,
            mft,
            info: ProbeResult::default(),
            usn_record: None,
            bitmap: OnceLock::new(),
            vss: OnceLock::new(),
            vss_mounts: Mutex::new(HashMap::new()),
            cloud_stubs: AtomicUsize::new(0),
        };
        let (label, version) = fs.volume_info();
        fs.usn_record = fs.find_extend_entry("$UsnJrnl");
        fs.info = fs.build_info(label, version);
        Ok(fs)
    }

    /// Number of OneDrive / Cloud Files online-only placeholder stubs detected during the
    /// most recent scan of this volume.
    pub fn cloud_stub_count(&self) -> usize {
        self.cloud_stubs.load(Ordering::Relaxed)
    }

    pub(crate) fn set_cloud_stub_count(&self, count: usize) {
        self.cloud_stubs.store(count, Ordering::Relaxed);
    }

    /// Discovers offline Volume Shadow Copies on this volume (cached after first lookup).
    pub fn vss_volume(&self) -> Option<Arc<VssVolume>> {
        self.vss
            .get_or_init(|| {
                discover_vss(self.dev.as_ref(), Some(&self.boot), Some(&self.mft))
                    .ok()
                    .flatten()
                    .map(Arc::new)
            })
            .clone()
    }

    /// History points for every discovered VSS snapshot (`id = "vss:<index>"`).
    pub(crate) fn vss_history_points(&self) -> Vec<HistoryPoint> {
        let Some(vss) = self.vss_volume() else {
            return Vec::new();
        };
        vss.stores
            .iter()
            .enumerate()
            .map(|(index, store)| HistoryPoint {
                id: format!("{VSS_HISTORY_PREFIX}{index}"),
                kind: HistoryKind::Snapshot,
                label: format!(
                    "Volume Shadow Copy #{} ({})",
                    index + 1,
                    store.guid_string()
                ),
                sequence: store.sequence,
                timestamp: filetime_ms(store.creation_time),
                entry_count: None,
            })
            .collect()
    }

    /// Opens (or retrieves from cache) a read-only [`NtfsFs`] over VSS snapshot `index`.
    pub(crate) fn open_vss_snapshot(&self, index: usize) -> Result<Arc<NtfsFs>> {
        if let Ok(guard) = self.vss_mounts.lock() {
            if let Some(existing) = guard.get(&index) {
                return Ok(Arc::clone(existing));
            }
        }
        let vss = self
            .vss_volume()
            .ok_or_else(|| BibFsError::NotFound("volume has no VSS shadow copies".into()))?;
        if index >= vss.stores.len() {
            return Err(BibFsError::NotFound(format!(
                "VSS snapshot {VSS_HISTORY_PREFIX}{index} not found"
            )));
        }
        let overlay = VssOverlayDevice::open(Arc::clone(&self.dev), &vss, index)?;
        let snap_dev: Arc<dyn BlockDevice> = Arc::new(overlay);
        let snap_fs = Arc::new(NtfsFs::open(snap_dev)?);
        if let Ok(mut guard) = self.vss_mounts.lock() {
            guard.insert(index, Arc::clone(&snap_fs));
        }
        Ok(snap_fs)
    }

    /// Reads and mines `$LogFile` (MFT record 2). Returns `Ok(None)` when absent.
    pub(crate) fn load_logfile(&self) -> Result<Option<LogFileAnalysis>> {
        read_logfile(self.dev.as_ref(), &self.boot, &self.mft)
    }
    fn build_info(&self, label: Option<String>, version: Option<VolumeInformation>) -> ProbeResult {
        let b = &self.boot;
        ProbeResult {
            kind: FilesystemKind::Ntfs,
            confidence: if b.from_backup || self.mft.source != MftSource::Primary {
                ProbeConfidence::Medium
            } else {
                ProbeConfidence::High
            },
            label,
            uuid: Some(b.serial_string()),
            block_size: b.cluster_size,
            total_bytes: b.volume_bytes(),
            encrypted: false,
            encryption_info: None,
            details: json!({
                "serial_number": format!("{:016X}", b.serial),
                "ntfs_version": version.map(|v| format!("{}.{}", v.major, v.minor)),
                "dirty": version.map(|v| v.flags & 0x0001 != 0),
                "bytes_per_sector": b.bytes_per_sector,
                "cluster_size": b.cluster_size,
                "mft_record_size": b.mft_record_size,
                "index_record_size": b.index_record_size,
                "mft_lcn": b.mft_lcn,
                "mftmirr_lcn": b.mftmirr_lcn,
                "boot_sector": if b.from_backup { "backup" } else { "primary" },
                "boot_sector_offset": b.offset,
                "mft_source": self.mft.source.as_str(),
                "mft_records": self.mft.record_count(),
                "mft_warnings": self.mft.warnings,
                "usn_journal": self.usn_record.is_some(),
            }),
        }
    }

    /// Volume label and version from `$Volume` (record 3).
    fn volume_info(&self) -> (Option<String>, Option<VolumeInformation>) {
        let Ok(r) = self
            .mft
            .read_record(self.dev.as_ref(), rec::VOLUME, ParseOptions::FULL)
        else {
            return (None, None);
        };
        let label = r
            .attrs(attr_type::VOLUME_NAME)
            .find_map(|a| a.value())
            .map(utf16le)
            .filter(|s| !s.is_empty());
        let version = r
            .attrs(attr_type::VOLUME_INFORMATION)
            .find_map(|a| a.value())
            .and_then(parse_volume_information);
        (label, version)
    }

    /// Looks `name` up in the `$Extend` directory index, returning its record number.
    fn find_extend_entry(&self, name: &str) -> Option<u64> {
        let dev = self.dev.as_ref();
        let r = self
            .mft
            .read_record(dev, rec::EXTEND, ParseOptions::FULL)
            .ok()?;
        let wanted = |e: &crate::index::IndexEntry| e.name.name.eq_ignore_ascii_case(name);
        let root = r
            .attrs(attr_type::INDEX_ROOT)
            .find(|a| a.name == "$I30")
            .and_then(|a| a.value())?;
        if let Some(e) = parse_index_root(root).ok()?.1.iter().find(|e| wanted(e)) {
            return Some(ref_record(e.file_ref));
        }
        let alloc = r
            .attrs(attr_type::INDEX_ALLOCATION)
            .find(|a| a.name == "$I30")
            .and_then(|a| a.non_resident())?;
        let bs = u64::from(self.boot.index_record_size);
        let map = runs_to_extents(
            &alloc.runs,
            self.boot.cluster_size,
            alloc.real_size,
            alloc.real_size,
            self.boot.total_clusters(),
        );
        let blocks = (alloc.real_size / bs).min(MAX_EXTEND_BLOCKS);
        for i in 0..blocks {
            let mut buf = vec![0u8; bs as usize];
            if read_from_extents(dev, &map.extents, alloc.real_size, i * bs, &mut buf).is_err() {
                continue;
            }
            if let Ok(entries) = parse_indx_block(&mut buf) {
                if let Some(e) = entries.iter().find(|e| wanted(e)) {
                    return Some(ref_record(e.file_ref));
                }
            }
        }
        None
    }

    /// Reads the record at `loc`.
    pub(crate) fn read_record_at(&self, loc: RecordLoc, opts: ParseOptions) -> Result<MftRecord> {
        match loc {
            RecordLoc::Index(n) => self.mft.read_record(self.dev.as_ref(), n, opts),
            RecordLoc::Offset(o) => {
                let mut buf = vec![0u8; self.boot.mft_record_size as usize];
                self.dev.read_exact_at(o, &mut buf)?;
                MftRecord::parse(&mut buf, opts)
            }
        }
    }

    /// Reads a non-resident attribute list (or any small non-resident value).
    pub(crate) fn read_small_non_resident(
        &self,
        nr: &crate::record::NonResident,
    ) -> Result<Vec<u8>> {
        read_non_resident(self.dev.as_ref(), &self.boot, nr, MAX_ATTR_LIST_BYTES)
    }

    /// Loads MFT record `number` with its extension records.
    pub(crate) fn load_file(&self, number: u64) -> Result<FileInfo> {
        let base = self
            .mft
            .read_record(self.dev.as_ref(), number, ParseOptions::FULL)?;
        if base.header.is_extension() {
            return Err(corrupt(format!("record {number} is an extension record")));
        }
        let mut fetch = |n: u64| {
            self.mft
                .read_record(self.dev.as_ref(), n, ParseOptions::FULL)
                .ok()
                .map(|r| (RecordLoc::Index(n), r))
        };
        let mut read_list = |nr: &crate::record::NonResident| self.read_small_non_resident(nr);
        Ok(merge_file(
            &base,
            number,
            RecordLoc::Index(number),
            &mut fetch,
            &[],
            &mut read_list,
        ))
    }

    /// The byte map of a non-resident stream.
    pub(crate) fn stream_map(&self, s: &Stream) -> StreamMap {
        runs_to_extents(
            &s.runs,
            self.boot.cluster_size,
            s.size,
            s.initialized,
            self.boot.total_clusters(),
        )
    }

    /// Reads the resident `$DATA` value named `name` from the record at `loc`.
    fn read_resident(&self, loc: RecordLoc, name: &str, attr_id: Option<u16>) -> Result<Vec<u8>> {
        let r = self.read_record_at(loc, ParseOptions::FULL)?;
        let candidates: Vec<&crate::record::Attribute> = r
            .attrs(attr_type::DATA)
            .filter(|a| a.name == name && matches!(a.body, AttrBody::Resident { .. }))
            .collect();
        candidates
            .iter()
            .find(|a| attr_id.is_none_or(|id| a.id == id))
            .or_else(|| candidates.first())
            .and_then(|a| a.value().map(<[u8]>::to_vec))
            .ok_or_else(|| BibFsError::NotFound(format!("resident stream {name:?} in {loc:?}")))
    }

    /// Reads stream content at `offset`.
    pub(crate) fn read_stream_at(&self, s: &Stream, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= s.size {
            return Ok(0);
        }
        let want = usize::try_from(s.size - offset)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let buf = buf.get_mut(..want).unwrap_or_default();
        if s.resident {
            let v = self.read_resident(s.data_record, &s.name, Some(s.attr_id))?;
            buf.fill(0);
            copy_from(&v, offset, buf);
            return Ok(want);
        }
        if s.encrypted() {
            return Err(BibFsError::Locked("EFS-encrypted stream".into()));
        }
        if s.compressed() {
            return read_compressed(
                self.dev.as_ref(),
                &s.runs,
                self.boot.cluster_size,
                s.compression_unit,
                s.size,
                s.initialized,
                offset,
                buf,
            );
        }
        let map = self.stream_map(s);
        Ok(read_from_extents(
            self.dev.as_ref(),
            &map.extents,
            s.size,
            offset,
            buf,
        )?)
    }

    /// The `$Bitmap` allocation map, read on first use.
    pub(crate) fn bitmap(&self) -> Result<Arc<BlockBitmap>> {
        if let Some(cached) = self.bitmap.get() {
            return cached.clone().map_err(corrupt);
        }
        match self.load_bitmap() {
            Ok(b) => {
                let b = Arc::new(b);
                Ok(self.bitmap.get_or_init(|| Ok(b)).clone().map_err(corrupt)?)
            }
            Err(BibFsError::Io(e)) => Err(BibFsError::Io(e)),
            Err(e) => {
                let msg = match e {
                    BibFsError::Corrupt(m) => m,
                    other => other.to_string(),
                };
                Err(corrupt(
                    self.bitmap
                        .get_or_init(|| Err(msg))
                        .clone()
                        .err()
                        .unwrap_or_default(),
                ))
            }
        }
    }

    /// Reads the `$Bitmap` allocation map.
    fn load_bitmap(&self) -> Result<BlockBitmap> {
        let f = self.load_file(rec::BITMAP)?;
        let s = f
            .default_stream()
            .ok_or_else(|| corrupt("$Bitmap has no $DATA"))?;
        // Bounded by the device, so a crafted cluster count cannot force a huge bitmap.
        let clusters = self
            .boot
            .total_clusters()
            .min(bib_fs::bitmap::max_blocks_for_device(
                self.dev.len(),
                0,
                self.boot.cluster_size,
            ));
        let need = clusters.div_ceil(8);
        if s.size < need {
            return Err(corrupt(format!(
                "$Bitmap holds {} bytes; the volume needs {need}",
                s.size
            )));
        }
        // Reject absurd cluster counts (>256 MiB bitmap) before allocating the raw buffer.
        const MAX_BITMAP_BYTES: u64 = 256 << 20;
        if clusters == 0 || need > MAX_BITMAP_BYTES {
            return Err(corrupt(format!(
                "bitmap cluster count {clusters} out of range"
            )));
        }
        let mut bytes = vec![0u8; usize::try_from(need).map_err(|_| corrupt("bitmap size"))?];
        self.read_stream_at(s, 0, &mut bytes)?;
        BlockBitmap::from_lsb_bytes(0, self.boot.cluster_size, clusters, &bytes)
    }

    /// Parses the tail of `$UsnJrnl:$J`. `None` when the volume keeps no journal.
    pub(crate) fn load_journal(&self, catalog_hint: Option<u64>) -> Result<Option<Journal>> {
        let Some(record) = self.usn_record.or(catalog_hint) else {
            return Ok(None);
        };
        let f = self.load_file(record)?;
        let Some(s) = f.streams.iter().find(|s| s.name == "$J") else {
            return Err(corrupt("$UsnJrnl has no $J stream"));
        };
        // Skip the sparse (released) head of the stream.
        let first_data = if s.resident {
            0
        } else {
            s.runs.iter().find(|r| r.lcn.is_some()).map_or(s.size, |r| {
                r.vcn.saturating_mul(u64::from(self.boot.cluster_size))
            })
        };
        let start = first_data.max(s.size.saturating_sub(MAX_JOURNAL_TAIL)) / 4096 * 4096;
        let len =
            usize::try_from(s.size.saturating_sub(start)).map_err(|_| corrupt("journal size"))?;
        let mut buf = vec![0u8; len];
        let n = self.read_stream_at(s, start, &mut buf)?;
        let records = parse_usn_records(buf.get(..n).unwrap_or_default(), usize::MAX);
        Ok(Some(Journal::build(&records)))
    }

    pub(crate) fn journal_point(&self, j: &Journal) -> HistoryPoint {
        HistoryPoint {
            id: JOURNAL_HISTORY_ID.into(),
            kind: HistoryKind::Journal,
            label: format!(
                "USN change journal ({} records, {} files)",
                j.record_count,
                j.files.len()
            ),
            sequence: u64::try_from(j.last_usn).unwrap_or(0),
            timestamp: crate::util::filetime_ms(j.last_timestamp),
            entry_count: Some(j.files.len() as u64),
        }
    }
}

/// Reads the content of an entry described by `fs_meta` (see the scan module).
fn read_entry(fs: &NtfsMounted, entry: &FsEntry, offset: u64, buf: &mut [u8]) -> Result<usize> {
    if let Some(snap_idx) = entry
        .fs_meta
        .get("vss_snapshot")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        let snap_fs = fs.open_vss_snapshot(snap_idx)?;
        return read_entry_direct(&snap_fs, entry, offset, buf);
    }
    read_entry_direct(fs, entry, offset, buf)
}

fn parse_runs_json(val: Option<&Value>) -> Vec<DataRun> {
    val.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let r = r.as_array()?;
                    Some(DataRun {
                        vcn: r.first()?.as_u64()?,
                        clusters: r.get(1)?.as_u64()?,
                        lcn: r.get(2)?.as_u64(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_record_loc(meta: &Value) -> Result<RecordLoc> {
    match (
        meta.get("data_record").and_then(Value::as_u64),
        meta.get("data_record_offset").and_then(Value::as_u64),
    ) {
        (Some(n), _) => Ok(RecordLoc::Index(n)),
        (None, Some(o)) => Ok(RecordLoc::Offset(o)),
        (None, None) => Err(BibFsError::InvalidArgument("entry lacks its record".into())),
    }
}

fn read_entry_direct(
    fs: &NtfsMounted,
    entry: &FsEntry,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize> {
    let meta = &entry.fs_meta;
    let flag = |k: &str| meta.get(k).and_then(Value::as_bool) == Some(true);
    match entry.kind {
        EntryKind::Directory => {
            return Err(BibFsError::InvalidArgument(
                "directories have no content".into(),
            ))
        }
        EntryKind::Symlink => {
            let target = meta
                .get("link_target")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Ok(copy_from(target.as_bytes(), offset, buf));
        }
        EntryKind::File | EntryKind::Other => {}
    }
    if offset >= entry.size {
        return Ok(0);
    }
    if flag("encrypted") {
        return Err(BibFsError::Locked(format!(
            "{} is EFS-encrypted",
            entry.path
        )));
    }
    if flag("wof_compressed") {
        let wof = meta
            .get("wof")
            .ok_or_else(|| corrupt("WOF entry missing wof metadata"))?;
        let algo = wof
            .get("algorithm")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .and_then(WofAlgorithm::from_u32)
            .ok_or_else(|| corrupt("WOF entry has invalid compression algorithm"))?;
        let comp_size = wof
            .get("stream_size")
            .and_then(Value::as_u64)
            .ok_or_else(|| corrupt("WOF entry missing stream_size"))?;
        let resident = wof.get("resident").and_then(Value::as_bool) == Some(true);
        let loc = parse_record_loc(wof)?;
        let attr_id = wof
            .get("attr_id")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        let comp_stream = Stream {
            name: WOF_STREAM_NAME.to_string(),
            resident,
            size: comp_size,
            allocated: comp_size,
            initialized: wof
                .get("initialized_size")
                .and_then(Value::as_u64)
                .map_or(comp_size, |v| v.min(comp_size)),
            runs: parse_runs_json(wof.get("runs")),
            flags: 0,
            compression_unit: 0,
            data_record: loc,
            attr_id,
            runs_error: None,
        };
        return read_wof_at(algo, entry.size, comp_size, offset, buf, |off, dst| {
            fs.read_stream_at(&comp_stream, off, dst)
        });
    }
    if flag("resident") || flag("compressed") {
        let loc = parse_record_loc(meta)?;
        let name = meta.get("stream").and_then(Value::as_str).unwrap_or("");
        let attr_id = meta
            .get("attr_id")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok());
        let runs = parse_runs_json(meta.get("runs"));
        let s = Stream {
            name: name.to_string(),
            resident: flag("resident"),
            size: entry.size,
            allocated: entry.size,
            initialized: meta
                .get("initialized_size")
                .and_then(Value::as_u64)
                .map_or(entry.size, |v| v.min(entry.size)),
            runs,
            flags: if flag("compressed") {
                crate::record::attr_flags::COMPRESSED
            } else {
                0
            },
            compression_unit: meta
                .get("compression_unit")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0),
            data_record: loc,
            attr_id: attr_id.unwrap_or(0),
            runs_error: None,
        };
        if s.resident {
            let v = fs.read_resident(loc, name, attr_id)?;
            let want = usize::try_from(entry.size - offset)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            let buf = buf.get_mut(..want).unwrap_or_default();
            buf.fill(0);
            copy_from(&v, offset, buf);
            return Ok(want);
        }
        return fs.read_stream_at(&s, offset, buf);
    }
    if let Some(arr) = meta.get("vss_extents").and_then(Value::as_array) {
        let extents: Vec<ExtentRun> = arr
            .iter()
            .filter_map(|x| {
                let x = x.as_array()?;
                Some(ExtentRun {
                    logical_offset: x.first()?.as_u64()?,
                    phys_offset: x.get(1)?.as_u64(),
                    len: x.get(2)?.as_u64()?,
                })
            })
            .collect();
        return Ok(read_from_extents(
            fs.dev.as_ref(),
            &extents,
            entry.size,
            offset,
            buf,
        )?);
    }
    Ok(read_from_extents(
        fs.dev.as_ref(),
        &entry.extents,
        entry.size,
        offset,
        buf,
    )?)
}

impl MountedFs for NtfsMounted {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> std::result::Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> std::result::Result<Vec<HistoryPoint>, BibFsError> {
        let mut points = self.vss_history_points();
        if let Ok(Some(j)) = self.load_journal(None) {
            points.push(self.journal_point(&j));
        }
        Ok(points)
    }

    fn scan(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
    ) -> std::result::Result<(), BibFsError> {
        crate::scan::scan(self, opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> std::result::Result<(), BibFsError> {
        crate::scan::scan(self, opts, emit, Some(sweep))
    }

    fn allocation_bitmap(
        &self,
    ) -> std::result::Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        match self.bitmap() {
            Ok(b) => Ok(Some(Box::new(b))),
            Err(BibFsError::Io(e)) => Err(BibFsError::Io(e)),
            Err(_) => Ok(None),
        }
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> std::result::Result<usize, BibFsError> {
        read_entry(self, entry, offset, buf)
    }

    fn read_raw_bytes(
        &self,
        phys_offset: u64,
        buf: &mut [u8],
    ) -> std::result::Result<usize, BibFsError> {
        Ok(self.dev.read_at(phys_offset, buf)?)
    }
}
