//! The progressive scan orchestrator.
//!
//! [`Scanner::run`] scans one target (a partition or the whole device) of a [`Source`]:
//!
//! 1. probes and opens the filesystem, unlocking it when credentials are given;
//! 2. runs the driver's metadata scan first (live folders appear within seconds), then
//!    `bib-carver` signature carving, never both at once (two concurrent full-disk sweeps
//!    thrash spinning disks). When the driver also needs to read every block for its deep
//!    scan (APFS orphaned metadata), it does so through
//!    [`MountedFs::scan_with_sweep`]: carving runs as the driver's block sweep and hands
//!    it every chunk it reads, so the free space is read **once** for both jobs and raw
//!    hits stream from the first seconds of the sweep;
//! 3. stores everything in the [`ScanSession`] as it arrives and streams
//!    [`EngineEvent`]s to the caller;
//! 4. indexes the extents of every recovered file and flags carved hits that overlap
//!    them ([`CarvedInfo::overlaps_known_extent`](crate::session::CarvedInfo)); a final
//!    pass re-checks every hit against the complete index, so the deduplicated view is
//!    exact once the scan completes.
//!
//! Scans are resumable: the metadata pass is idempotent (entries already stored are
//! skipped) and carving restarts from the last saved checkpoint.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bib_carver::{
    CarveConfig, CarveProgress, CarveSummary, CarvedFile, Carver, ExtentIndex, ExtentRange,
    FileCategory,
};
use bib_fs::{
    score_extents, AllocationBitmap, BibFsError, BlockDevice, BlockSweep, DriverRegistry,
    HistoryPoint, MountedFs, ProbeResult, RecoveryHealth, ScanEvent, ScanOptions, SweepObserver,
    SweepReport, UnlockCredentials,
};
use serde::{Deserialize, Serialize};

use crate::devices::{ids_equal, open_volume, open_volume_multi, Source, Target, TargetSpec};
use crate::error::{EngineError, Result};
use crate::session::{CarvedInsert, ScanMeta, ScanSession, SessionEntry, SourceIdentity};
use crate::util::now_ms;

/// How deep a scan goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Live tree plus deleted entries current metadata still describes. Seconds.
    #[default]
    FastOnly,
    /// Adds history (checkpoints, snapshots, journals) and orphaned metadata.
    DeepMetadata,
    /// Deep metadata plus signature carving of the whole target.
    FullWithCarve,
    /// Signature carving only (no filesystem needed).
    CarveOnly,
}

impl ScanMode {
    /// The driver scan mode, or `None` when no metadata pass runs.
    pub fn metadata_mode(self) -> Option<bib_fs::ScanMode> {
        match self {
            ScanMode::FastOnly => Some(bib_fs::ScanMode::FastOnly),
            ScanMode::DeepMetadata => Some(bib_fs::ScanMode::DeepMetadata),
            ScanMode::FullWithCarve => Some(bib_fs::ScanMode::FullWithCarve),
            ScanMode::CarveOnly => None,
        }
    }

    /// `true` when the mode includes signature carving.
    pub fn carves(self) -> bool {
        matches!(self, ScanMode::FullWithCarve | ScanMode::CarveOnly)
    }

    fn metadata_rank(self) -> u8 {
        match self {
            ScanMode::CarveOnly => 0,
            ScanMode::FastOnly => 1,
            ScanMode::DeepMetadata => 2,
            ScanMode::FullWithCarve => 3,
        }
    }

    /// Parses `fast`, `deep`, `full` or `carve` (or the serde names).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast" | "fast_only" | "quick" => Some(ScanMode::FastOnly),
            "deep" | "deep_metadata" => Some(ScanMode::DeepMetadata),
            "full" | "full_with_carve" => Some(ScanMode::FullWithCarve),
            "carve" | "carve_only" | "raw" => Some(ScanMode::CarveOnly),
            _ => None,
        }
    }

    /// Short name (`fast`, `deep`, `full`, `carve`).
    pub fn short_name(self) -> &'static str {
        match self {
            ScanMode::FastOnly => "fast",
            ScanMode::DeepMetadata => "deep",
            ScanMode::FullWithCarve => "full",
            ScanMode::CarveOnly => "carve",
        }
    }
}

/// State of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    /// In progress (or interrupted without a clean stop).
    Running,
    /// Everything requested was scanned.
    Completed,
    /// Stopped by the user; resumable.
    Cancelled,
    /// Stopped by an error; what was found is kept and the scan is resumable.
    Failed,
}

/// Which part of the source to scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetChoice {
    /// The first partition with a recognized filesystem, else the whole device.
    #[default]
    Auto,
    /// The whole device (superfloppy, bare volume image, raw carving).
    WholeDevice,
    /// One partition (1-based number from the partition table).
    Partition(u32),
}

/// What to scan and how.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Target selection.
    pub target: TargetChoice,
    /// Depth.
    pub mode: ScanMode,
    /// Password or recovery key for encrypted volumes.
    pub credentials: Option<UnlockCredentials>,
    /// Scan this history point instead of the current state.
    pub history_id: Option<String>,
    /// Cooperative cancellation.
    pub stop_flag: Arc<AtomicBool>,
    /// Also carve plain text (noisy; off by default).
    pub carve_text: bool,
    /// Skip known live (non-deleted) file extents during raw signature carving.
    /// Avoids reading and re-validating intact files that metadata already recovered.
    pub skip_live_extents: bool,
    /// Optional user-defined carving rules (TOML) applied during carving passes.
    pub custom_rules: Vec<bib_carver::custom_rules::CompiledRule>,
    /// Derive human-readable filenames and virtual folders (e.g.
    /// `Photos/2024-07/2024-07-14_152301_iPhone_15_Pro.jpg`) for carved hits from embedded
    /// EXIF/ID3/PDF/OOXML/MP4 metadata via [`bib_carver::auto_name::suggest_name`].
    /// Off by default so existing workflows keep `carved_NNNNNN.ext` names.
    pub auto_name_carved: bool,
    /// When `true`, `Scanner::run` builds only the fast B-tree browse indexes before
    /// completing and leaves the FTS5 trigram rebuild (`ScanSession::ensure_fts_index`)
    /// for the caller to run in the background.
    pub defer_fts: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            target: TargetChoice::Auto,
            mode: ScanMode::FastOnly,
            credentials: None,
            history_id: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
            carve_text: false,
            skip_live_extents: false,
            custom_rules: Vec::new(),
            auto_name_carved: false,
            defer_fts: false,
        }
    }
}

/// Progress of one phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    /// `carving`, or the driver's phase name.
    pub phase: String,
    /// Work done (bytes for carving).
    pub bytes_done: u64,
    /// Total work (`0` if unknown).
    pub bytes_total: u64,
    /// Filesystem entries stored so far in this run.
    pub entries_found: u64,
    /// Carved hits stored so far in this run.
    pub carved_found: u64,
}

/// What a scan is about to do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanStart {
    /// Scanned target.
    pub target: TargetSpec,
    /// Filesystem found on it.
    pub filesystem: Option<ProbeResult>,
    /// Requested mode.
    pub mode: ScanMode,
    /// `true` when continuing an earlier scan of this session.
    pub resumed: bool,
    /// A metadata pass will run.
    pub metadata: bool,
    /// Carving will run, starting at this target offset.
    pub carve_from: Option<u64>,
}

/// The result of [`Scanner::run`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Final state.
    pub status: ScanStatus,
    /// Requested mode.
    pub mode: ScanMode,
    /// Scanned target.
    pub target: TargetSpec,
    /// Filesystem found on it.
    pub filesystem: Option<ProbeResult>,
    /// Filesystem entries stored in this run.
    pub entries_found: u64,
    /// Of which deleted.
    pub deleted_found: u64,
    /// Carved hits stored in this run.
    pub carved_found: u64,
    /// Carved hits in the session overlapping recovered files.
    pub carved_duplicates: u64,
    /// Warnings in this run.
    pub warnings: u64,
    /// Bytes carved in this run.
    pub carve_bytes_scanned: u64,
    /// Unreadable bytes met while carving.
    pub unreadable_bytes: u64,
    /// Wall time in milliseconds.
    pub elapsed_ms: u64,
    /// `true` when an earlier scan of this session was continued.
    pub resumed: bool,
    /// Why the scan failed, if it did.
    pub error: Option<String>,
    /// Session file, unless in memory.
    pub session_path: Option<String>,
}

/// Streaming output of [`Scanner::run`]. Serialized as `{"type": ..., "data": ...}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum EngineEvent {
    /// The target was opened and work is about to start.
    Started(ScanStart),
    /// A phase started (`carving`, or a driver phase such as `live tree`).
    PhaseChanged {
        /// Phase name.
        phase: String,
    },
    /// Progress of a phase.
    Progress(ScanProgress),
    /// Filesystem entries just stored (session ids).
    EntriesBatch(Vec<SessionEntry>),
    /// Carved hits just stored, or re-checked against recovered extents (upsert by id).
    CarvedBatch(Vec<SessionEntry>),
    /// History points of the volume.
    HistoryPoints(Vec<HistoryPoint>),
    /// A non-fatal problem.
    Warning(String),
    /// The scan ended (also on cancellation and failure).
    Completed(ScanSummary),
}

/// Short-lived 256 KiB page cache + fatal-disconnect guard used during multi-driver
/// filesystem probing (`DriverRegistry::best_match`).
///
/// Without this, probing 15 filesystem drivers issues ~60 small reads bouncing ~40 times
/// between the start and end of a spinning HDD — and keeps issuing reads through every
/// remaining driver even after a fatal device disconnect (`ENXIO`/`BrokenPipe`).
struct ProbeCacheDevice<'a> {
    inner: &'a dyn BlockDevice,
    pages: Mutex<HashMap<u64, Arc<[u8]>>>,
    fatal: Mutex<Option<String>>,
}

const PROBE_PAGE_SIZE: u64 = 256 << 10;
const MAX_PROBE_PAGES: usize = 8;

impl<'a> ProbeCacheDevice<'a> {
    fn new(inner: &'a dyn BlockDevice) -> Self {
        Self {
            inner,
            pages: Mutex::new(HashMap::new()),
            fatal: Mutex::new(None),
        }
    }

    fn fatal_error(&self) -> Option<String> {
        self.fatal.lock().ok().and_then(|g| g.clone())
    }

    fn record_if_fatal(&self, err: &std::io::Error) {
        if bib_io::device::is_fatal_device_error(err) {
            if let Ok(mut f) = self.fatal.lock() {
                if f.is_none() {
                    *f = Some(err.to_string());
                }
            }
        }
    }
}

impl BlockDevice for ProbeCacheDevice<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if let Some(msg) = self.fatal_error() {
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, msg));
        }
        let total = self.inner.len();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(total - offset) as usize;
        let Some(buf) = buf.get_mut(..want) else {
            return Ok(0);
        };
        if want as u64 > PROBE_PAGE_SIZE {
            let res = self.inner.read_at(offset, buf);
            if let Err(ref e) = res {
                self.record_if_fatal(e);
            }
            return res;
        }
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let page_idx = pos / PROBE_PAGE_SIZE;
            let in_page = (pos % PROBE_PAGE_SIZE) as usize;
            let cached = self
                .pages
                .lock()
                .ok()
                .and_then(|m| m.get(&page_idx).cloned());
            let page = if let Some(p) = cached {
                p
            } else {
                let page_off = page_idx * PROBE_PAGE_SIZE;
                let page_len = PROBE_PAGE_SIZE.min(total - page_off) as usize;
                let mut raw = vec![0u8; page_len];
                match self.inner.read_exact_at(page_off, &mut raw) {
                    Ok(()) => {
                        let arc: Arc<[u8]> = raw.into();
                        if let Ok(mut m) = self.pages.lock() {
                            if m.len() < MAX_PROBE_PAGES {
                                m.insert(page_idx, Arc::clone(&arc));
                            }
                        }
                        arc
                    }
                    Err(e) => {
                        self.record_if_fatal(&e);
                        if bib_io::device::is_fatal_device_error(&e) {
                            return Err(e);
                        }
                        // Localized bad sector inside the 256 KiB page: fall back to the
                        // exact caller read so probing still works around bad sectors.
                        let Some(rem) = buf.get_mut(done..) else {
                            return Ok(done);
                        };
                        let res = self.inner.read_at(pos, rem);
                        if let Err(ref e2) = res {
                            self.record_if_fatal(e2);
                        }
                        return match res {
                            Ok(got) => Ok(done + got),
                            Err(e2) => Err(e2),
                        };
                    }
                }
            };
            let take = (page.len().saturating_sub(in_page)).min(want - done);
            if take == 0 {
                break;
            }
            let (Some(dst), Some(src)) = (
                buf.get_mut(done..done + take),
                page.get(in_page..in_page + take),
            ) else {
                break;
            };
            dst.copy_from_slice(src);
            done += take;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn optical_layout(&self) -> Option<&bib_io::OpticalLayout> {
        self.inner.optical_layout()
    }

    fn read_raw_optical_sector(
        &self,
        lba: u64,
        buf: &mut [u8; 2352],
    ) -> Option<bib_io::Result<()>> {
        let res = self.inner.read_raw_optical_sector(lba, buf)?;
        if let Err(ref e) = res {
            self.record_if_fatal(e);
        }
        Some(res)
    }
}

/// Runs scans with a set of filesystem drivers.
#[derive(Debug, Clone, Default)]
pub struct Scanner {
    registry: DriverRegistry,
}

enum Msg {
    Fs(ScanEvent),
    FsDone(std::result::Result<(), BibFsError>),
    Hit(
        CarvedFile,
        Option<bib_carver::auto_name::AutoNameSuggestion>,
    ),
    Carve(CarveProgress),
    CarveDone(std::result::Result<CarveSummary, String>),
    /// The driver is about to start the fused block sweep; reply with the live extents
    /// to skip once every entry it emitted before has been stored.
    SweepStart(SyncSender<Option<Arc<ExtentIndex>>>),
}

/// Phase name of the combined carving + orphaned-metadata sweep (contains "carving", so
/// the desktop UI shows it as the carving phase).
pub const FUSED_SWEEP_PHASE: &str =
    "carving: one pass over free space for raw files and orphaned metadata";

/// The engine's carving pass, offered to a driver as its block sweep
/// ([`MountedFs::scan_with_sweep`]). Runs on the driver's thread; hits, progress and the
/// outcome travel through the same channel as the driver's own events.
struct EngineSweep {
    tx: SyncSender<Msg>,
    dev: Arc<dyn BlockDevice>,
    config: CarveConfig,
    auto_name_carved: bool,
    used: bool,
}

impl BlockSweep for EngineSweep {
    fn run(
        &mut self,
        observer: &mut dyn SweepObserver,
    ) -> std::result::Result<SweepReport, BibFsError> {
        let start_offset = self.config.start_offset;
        if self.used {
            return Ok(SweepReport {
                start_offset,
                ..SweepReport::default()
            });
        }
        self.used = true;
        let (reply_tx, reply_rx) = sync_channel(1);
        if self.tx.send(Msg::SweepStart(reply_tx)).is_err() {
            return Err(BibFsError::Cancelled);
        }
        // A dropped reply means the scan is failing; the stop flag is set by then.
        self.config.skip_extents = reply_rx.recv().ok().flatten();
        let tx = &self.tx;
        let dev_ref: &dyn BlockDevice = self.dev.as_ref();
        let auto_name = self.auto_name_carved;
        let r = catch_unwind(AssertUnwindSafe(|| {
            Carver::new().carve_stream_observed_pipelined(
                dev_ref,
                &self.config,
                |h| {
                    let sugg = auto_name
                        .then(|| {
                            bib_carver::auto_name::suggest_name(
                                &dev_ref,
                                h.offset,
                                h.size,
                                h.extension,
                            )
                        })
                        .flatten();
                    let _ = tx.send(Msg::Hit(h, sugg));
                },
                |p| {
                    let _ = tx.send(Msg::Carve(p));
                },
                |offset, data| observer.on_chunk(offset, data),
            )
        }));
        let r = match r {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("the carver crashed".to_string()),
        };
        let report = match &r {
            Ok(s) => Ok(SweepReport {
                start_offset,
                bytes_scanned: s.bytes_scanned,
                complete: !s.cancelled,
            }),
            Err(e) => Err(BibFsError::Other(format!("carving stopped: {e}"))),
        };
        let _ = self.tx.send(Msg::CarveDone(r));
        report
    }
}

/// The carving configuration of a scan, starting at `start`.
fn carve_config(
    config: &ScanConfig,
    block_size: u64,
    start: u64,
    stop: &Arc<AtomicBool>,
) -> CarveConfig {
    let mut cc = CarveConfig {
        block_size,
        start_offset: start,
        stop_flag: Arc::clone(stop),
        custom_rules: config.custom_rules.clone(),
        ..CarveConfig::default()
    };
    if config.carve_text {
        cc.enabled_categories.insert(FileCategory::Text);
    }
    cc
}

/// Carved hits are written in batches of this size.
const CARVE_BATCH: usize = 128;
/// Queued metadata entries are committed in one SQLite transaction once this many are
/// pending...
const FS_BATCH_MAX: usize = 8192;
/// ...or once the oldest pending one waited this long.
const FS_FLUSH_EVERY: Duration = Duration::from_millis(500);
/// Maximum interval between flushing pending carved hits to SQLite.
const HIT_FLUSH_EVERY: Duration = Duration::from_secs(1);
/// Minimum interval between carving checkpoint writes.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(1);

struct RunState<'a> {
    session: &'a mut ScanSession,
    emit: &'a mut dyn FnMut(EngineEvent),
    bitmap: Option<Box<dyn AllocationBitmap>>,
    track_extents: bool,
    track_live_extents: bool,
    index: ExtentIndex,
    pending: Vec<ExtentRange>,
    live_pending: Vec<ExtentRange>,
    pending_fs: Vec<bib_fs::FsEntry>,
    hits: Vec<(
        CarvedFile,
        Option<bib_carver::auto_name::AutoNameSuggestion>,
    )>,
    entries: u64,
    deleted: u64,
    carved: u64,
    warnings: u64,
    carve_start: u64,
    carve_total: u64,
    carve_scanned: u64,
    last_checkpoint: Instant,
    last_hit_flush: Instant,
    last_fs_flush: Instant,
    /// `pending_fs` holds orphans found by a block sweep.
    pending_orphans: bool,
    /// Collision counter per lowercase `(virtual_folder, filename)` key for auto-named hits.
    used_auto_paths: HashMap<String, u32>,
}

impl RunState<'_> {
    fn warn(&mut self, w: String) -> Result<()> {
        self.session.add_warning(&w)?;
        self.warnings += 1;
        (self.emit)(EngineEvent::Warning(w));
        Ok(())
    }

    fn merge_pending(&mut self, force: bool) {
        if !self.pending.is_empty()
            && (force || self.pending.len() >= 65_536usize.max(self.index.len() / 2))
        {
            self.index.extend(self.pending.drain(..));
        }
    }

    fn resolve_parents_and_emit(&mut self) -> Result<()> {
        let reparented = self.session.resolve_parents_returning()?;
        if !reparented.is_empty() {
            (self.emit)(EngineEvent::EntriesBatch(reparented));
        }
        Ok(())
    }

    /// Commits pending metadata entries when the batch is full or due.
    fn maybe_flush_fs_entries(&mut self) -> Result<()> {
        if !self.pending_fs.is_empty()
            && (self.pending_fs.len() >= FS_BATCH_MAX
                || self.last_fs_flush.elapsed() >= FS_FLUSH_EVERY)
        {
            self.flush_fs_entries()?;
        }
        Ok(())
    }

    fn flush_fs_entries(&mut self) -> Result<()> {
        if self.pending_fs.is_empty() {
            return Ok(());
        }
        self.last_fs_flush = Instant::now();
        self.pending_orphans = false;
        let mut batch = std::mem::take(&mut self.pending_fs);
        let has_orphan = batch
            .iter()
            .any(|e| e.source == bib_fs::EntrySource::DeletedOrphan);
        for e in &mut batch {
            if e.deleted && e.health == RecoveryHealth::Unknown {
                if let Some(b) = &self.bitmap {
                    e.health = score_extents(b.as_ref(), &e.extents);
                }
            }
            if self.track_extents {
                self.pending.extend(
                    e.extents
                        .iter()
                        .filter_map(|x| Some(ExtentRange::new(x.phys_offset?, x.len))),
                );
            }
            if self.track_live_extents && !e.deleted {
                self.live_pending.extend(
                    e.extents
                        .iter()
                        .filter_map(|x| Some(ExtentRange::new(x.phys_offset?, x.len))),
                );
            }
        }
        if self.track_extents {
            self.merge_pending(false);
        }
        let outcome = self.session.insert_fs_entries_detailed(&batch)?;
        self.entries += outcome.inserted;
        self.deleted += outcome.inserted_deleted;
        let mut to_emit = outcome.entries;
        if has_orphan && outcome.needs_parent_resolve {
            let reparented = self.session.resolve_parents_returning()?;
            if !reparented.is_empty() {
                let mut by_id: HashMap<i64, usize> = HashMap::with_capacity(to_emit.len());
                for (i, e) in to_emit.iter().enumerate() {
                    by_id.insert(e.id, i);
                }
                for r in reparented {
                    if let Some(&idx) = by_id.get(&r.id) {
                        if let Some(slot) = to_emit.get_mut(idx) {
                            *slot = r;
                        }
                    } else {
                        to_emit.push(r);
                    }
                }
            }
        }
        if !to_emit.is_empty() {
            (self.emit)(EngineEvent::EntriesBatch(to_emit));
        }
        Ok(())
    }

    fn flush_hits(&mut self) -> Result<()> {
        if self.hits.is_empty() {
            return Ok(());
        }
        self.merge_pending(self.index.is_empty());
        let mut batch: Vec<CarvedInsert> = Vec::with_capacity(self.hits.len());
        for (mut h, sugg) in self.hits.drain(..) {
            let overlap = self.index.overlap_bytes(h.offset, h.size);
            let mut virtual_folder = None;
            let mut fs_meta = serde_json::Value::Null;
            if let Some(sugg) = sugg {
                let folder_key = sugg.folder.as_deref().unwrap_or("");
                let key = format!(
                    "{}/{}",
                    folder_key.to_ascii_lowercase(),
                    sugg.filename.to_ascii_lowercase()
                );
                let count = self.used_auto_paths.entry(key).or_insert(0);
                *count = count.saturating_add(1);
                let final_name = if *count == 1 {
                    sugg.filename
                } else {
                    disambiguate_filename(&sugg.filename, *count)
                };
                h.suggested_name = final_name;
                virtual_folder = sugg.folder;
                fs_meta = serde_json::json!({
                    "auto_name": {
                        "source": sugg.source_tag,
                        "date": sugg.date,
                        "title": sugg.title,
                        "camera_or_artist": sugg.camera_or_artist,
                        "raw_offset": h.offset,
                    }
                });
            }
            batch.push(CarvedInsert {
                hit: h,
                overlap,
                virtual_folder,
                fs_meta,
            });
        }
        let stored = self.session.insert_carved_with_meta(&batch)?;
        self.last_hit_flush = Instant::now();
        self.carved += stored.iter().filter(|e| e.carved.is_some()).count() as u64;
        if !stored.is_empty() {
            (self.emit)(EngineEvent::CarvedBatch(stored));
        }
        Ok(())
    }

    fn progress(&mut self, phase: String, done: u64, total: u64) {
        (self.emit)(EngineEvent::Progress(ScanProgress {
            phase,
            bytes_done: done,
            bytes_total: total,
            entries_found: self.entries,
            carved_found: self.carved,
        }));
    }

    /// Handles one message from the driver or carver. Metadata entries are committed
    /// in batches ([`FS_BATCH_MAX`] rows or [`FS_FLUSH_EVERY`]), and always before a
    /// phase change, the sweep hand-over and the end of a pass, so events that refer
    /// to stored entries never overtake them.
    fn handle(&mut self, msg: Msg, out: &mut Outcome) -> Result<()> {
        // Carving progress only flows during a carving pass or fused sweep, where the
        // driver's entries (orphans found by the sweep) are sparse: committing them at
        // each progress step streams them while the sweep runs, at little cost.
        if matches!(
            msg,
            Msg::Fs(ScanEvent::PhaseChanged { .. })
                | Msg::FsDone(_)
                | Msg::SweepStart(_)
                | Msg::Carve(_)
                | Msg::CarveDone(_)
        ) {
            self.flush_fs_entries()?;
        }
        match msg {
            Msg::Fs(ScanEvent::EntriesBatch(batch)) => {
                self.pending_orphans |= batch
                    .iter()
                    .any(|e| e.source == bib_fs::EntrySource::DeletedOrphan);
                self.pending_fs.extend(batch);
            }
            Msg::Fs(ScanEvent::PhaseChanged { phase }) => {
                (self.emit)(EngineEvent::PhaseChanged { phase });
            }
            Msg::Fs(ScanEvent::Progress {
                phase,
                bytes_done,
                bytes_total,
                ..
            }) => {
                // Orphans found by a block sweep are sparse and stream as the sweep
                // advances; the dense tree passes keep their batches.
                if self.pending_orphans {
                    self.flush_fs_entries()?;
                }
                self.progress(phase, bytes_done, bytes_total);
            }
            Msg::Fs(ScanEvent::HistoryPoints(points)) => {
                self.session.add_history_points(&points)?;
                (self.emit)(EngineEvent::HistoryPoints(points));
            }
            Msg::Fs(ScanEvent::Warning(w)) => self.warn(w)?,
            Msg::FsDone(r) => out.metadata = Some(r),
            Msg::Hit(h, sugg) => {
                self.hits.push((h, sugg));
                if self.hits.len() >= CARVE_BATCH
                    || (self.carved > 0 && self.last_hit_flush.elapsed() >= HIT_FLUSH_EVERY)
                {
                    self.flush_hits()?;
                }
            }
            Msg::Carve(p) => {
                self.carve_scanned = p.bytes_scanned;
                let pos = self.carve_start.saturating_add(p.bytes_scanned);
                if self.last_checkpoint.elapsed() >= CHECKPOINT_EVERY {
                    // Every hit found below `pos` must be durable before the checkpoint
                    // moves past it: a resume starts at the checkpoint and would never
                    // find a hit that was still buffered when the process died.
                    self.flush_hits()?;
                    self.session.set_carve_checkpoint(pos, self.carve_total)?;
                    self.last_checkpoint = Instant::now();
                }
                self.progress("carving".into(), pos, self.carve_total);
                if !self.hits.is_empty()
                    && (self.carved == 0
                        || self.hits.len() >= CARVE_BATCH
                        || self.last_hit_flush.elapsed() >= HIT_FLUSH_EVERY)
                {
                    self.flush_hits()?;
                }
            }
            Msg::SweepStart(reply) => {
                // Every entry the driver emitted before the sweep has been stored (the
                // channel is FIFO): link live folders now and hand over the live extents.
                self.merge_pending(true);
                self.resolve_parents_and_emit()?;
                let skip = (self.track_live_extents && !self.live_pending.is_empty())
                    .then(|| Arc::new(ExtentIndex::new(std::mem::take(&mut self.live_pending))));
                (self.emit)(EngineEvent::PhaseChanged {
                    phase: FUSED_SWEEP_PHASE.into(),
                });
                let _ = reply.send(skip);
            }
            Msg::CarveDone(r) => {
                self.flush_hits()?;
                if let Ok(s) = &r {
                    self.carve_scanned = s.bytes_scanned;
                    self.session.set_carve_checkpoint(
                        self.carve_start.saturating_add(s.bytes_scanned),
                        self.carve_total,
                    )?;
                }
                out.carve = Some(r);
            }
        }
        self.maybe_flush_fs_entries()
    }
}

#[derive(Default)]
struct Outcome {
    metadata: Option<std::result::Result<(), BibFsError>>,
    carve: Option<std::result::Result<CarveSummary, String>>,
}

impl Scanner {
    /// A scanner using `registry`'s drivers.
    pub fn new(registry: DriverRegistry) -> Self {
        Self { registry }
    }

    /// A scanner with every built-in driver.
    pub fn with_default_drivers() -> Self {
        Self::new(crate::default_registry())
    }

    /// The drivers in use.
    pub fn registry(&self) -> &DriverRegistry {
        &self.registry
    }

    fn resolve_target(
        &self,
        source: &Source,
        config: &ScanConfig,
        existing: Option<&ScanMeta>,
        identity: Option<&SourceIdentity>,
    ) -> Result<Target> {
        if let Some(m) = existing {
            if m.source_size != source.len() {
                return Err(EngineError::InvalidArgument(format!(
                    "this session belongs to a {}-byte source, not this {}-byte one",
                    m.source_size,
                    source.len()
                )));
            }
            match config.target {
                TargetChoice::Partition(n) if Some(n) != m.target.partition => {
                    return Err(EngineError::InvalidArgument(format!(
                        "this session scanned {}, not partition {n}",
                        describe_target(&m.target)
                    )))
                }
                TargetChoice::WholeDevice if m.target.partition.is_some() => {
                    return Err(EngineError::InvalidArgument(format!(
                        "this session scanned {}, not the whole device",
                        describe_target(&m.target)
                    )))
                }
                _ => {}
            }
            if m.history_id != config.history_id {
                return Err(EngineError::InvalidArgument(
                    "this session scanned a different history point".into(),
                ));
            }
            let t = source.target(m.target.partition)?;
            if t.spec != m.target {
                return Err(EngineError::InvalidArgument(format!(
                    "{} no longer matches the session (partition table changed?)",
                    describe_target(&m.target)
                )));
            }
            if let Some(id) = identity {
                if let (Some(want), Some(got)) = (
                    id.disk_id.as_deref(),
                    source.partition_table().disk_id.as_deref(),
                ) {
                    if !ids_equal(want, got) {
                        return Err(EngineError::InvalidArgument(
                            "this session belongs to a different disk (disk identifier mismatch)"
                                .into(),
                        ));
                    }
                }
                if let Some(want) = id.partition_guid.as_deref() {
                    let got = m.target.partition.and_then(|part_idx| {
                        source
                            .partition_table()
                            .partitions
                            .iter()
                            .find(|p| p.index == part_idx)
                            .and_then(|p| p.guid.as_deref())
                    });
                    if let Some(got) = got {
                        if !ids_equal(want, got) {
                            return Err(EngineError::InvalidArgument(
                                "this session belongs to a different partition (partition GUID mismatch)"
                                    .into(),
                            ));
                        }
                    }
                }
            }
            return Ok(t);
        }
        match config.target {
            TargetChoice::Auto => Ok(source.auto_target(&self.registry)?.0),
            TargetChoice::WholeDevice => source.target(None),
            TargetChoice::Partition(n) => source.target(Some(n)),
        }
    }

    /// Scans `source` as configured, storing results in `session` and streaming events
    /// to `emit`. Cancellation and scan failures end with an [`EngineEvent::Completed`]
    /// whose status says so; `Err` is returned only when the scan cannot start (no such
    /// partition, wrong password, session for another source, ...) or the session
    /// cannot be written.
    pub fn run(
        &self,
        source: &Source,
        config: &ScanConfig,
        session: &mut ScanSession,
        emit: &mut dyn FnMut(EngineEvent),
    ) -> Result<ScanSummary> {
        let started = Instant::now();
        // Refuse to scan a session file another live scan is writing; the lock also
        // tells other processes this scan is running, not interrupted.
        let _lock = session.lock_for_scan()?;
        let existing = session.scan_meta()?;
        let existing_identity = session.source_identity()?;
        let target = self.resolve_target(
            source,
            config,
            existing.as_ref(),
            existing_identity.as_ref(),
        )?;
        let resumed = existing.is_some();

        let done_rank = existing
            .as_ref()
            .and_then(|m| m.metadata_mode)
            .map_or(0, ScanMode::metadata_rank);
        let want_metadata =
            config.mode.metadata_mode().is_some() && config.mode.metadata_rank() > done_rank;
        let want_carve = config.mode.carves() && !existing.as_ref().is_some_and(|m| m.carve_done);

        // Probe and open the filesystem (needed for metadata, and for the block size,
        // volume details and health scoring otherwise). Cache 256 KiB probe pages so all
        // drivers share start/end reads without seeking ~40 times, and abort immediately
        // if a fatal device disconnect occurs during probing.
        let mut early_warnings: Vec<String> = Vec::new();
        let probe_dev = ProbeCacheDevice::new(target.device.as_ref());
        let mut best = self.registry.best_match(&probe_dev);
        if best.is_none() && target.is_multi_device() && probe_dev.fatal_error().is_none() {
            for extra in &target.extra_devices {
                let extra_probe = ProbeCacheDevice::new(extra.as_ref());
                if let Some(m) = self.registry.best_match(&extra_probe) {
                    best = Some(m);
                    break;
                }
            }
        }
        if let Some(err_msg) = probe_dev.fatal_error() {
            let now = now_ms();
            let mut meta = existing.unwrap_or(ScanMeta {
                source_path: source.origin().display(),
                source_size: source.len(),
                target: target.spec,
                mode: config.mode,
                history_id: config.history_id.clone(),
                status: ScanStatus::Failed,
                started_at: now,
                updated_at: now,
                finished_at: Some(now),
                metadata_mode: None,
                carve_done: false,
                carve_checkpoint: 0,
                carve_total: target.spec.len_bytes,
                error: Some(err_msg.clone()),
            });
            meta.mode = config.mode;
            meta.status = ScanStatus::Failed;
            meta.updated_at = now;
            meta.finished_at = Some(now);
            meta.error = Some(err_msg.clone());
            session.put_scan_meta(&meta)?;
            let summary = ScanSummary {
                status: ScanStatus::Failed,
                mode: config.mode,
                target: target.spec,
                filesystem: None,
                entries_found: 0,
                deleted_found: 0,
                carved_found: 0,
                carved_duplicates: 0,
                warnings: 0,
                carve_bytes_scanned: 0,
                unreadable_bytes: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                resumed,
                error: Some(err_msg),
                session_path: session.path().map(|p| p.display().to_string()),
            };
            emit(EngineEvent::Completed(summary.clone()));
            return Ok(summary);
        }
        let mut fs: Option<Box<dyn MountedFs>> = None;
        match &best {
            Some(m) => {
                let opened = if target.is_multi_device() {
                    open_volume_multi(m, target.all_devices())
                } else {
                    open_volume(m, Arc::clone(&target.device))
                };
                match opened {
                    Ok(f) => fs = Some(f),
                    Err(e) => early_warnings
                        .push(format!("{} volume could not be opened: {e}", m.result.kind)),
                }
            }
            None if want_metadata => early_warnings.push(format!(
                "no supported filesystem found on {}",
                describe_target(&target.spec)
            )),
            None => {}
        }
        if want_metadata && fs.is_none() && !config.mode.carves() {
            return Err(EngineError::NotFound(format!(
                "no readable filesystem on {}; scan with carve mode to recover files by signature",
                describe_target(&target.spec)
            )));
        }
        if let Some(f) = fs.as_mut() {
            if f.info().encrypted {
                match &config.credentials {
                    Some(c) => match f.unlock(c) {
                        Ok(()) => {}
                        Err(BibFsError::BadCredentials) => {
                            return Err(EngineError::Fs(BibFsError::BadCredentials))
                        }
                        Err(e) => early_warnings.push(format!("could not unlock the volume: {e}")),
                    },
                    None => early_warnings.push(
                        "the volume is encrypted: file names are listed, but contents need a \
                         password or recovery key"
                            .into(),
                    ),
                }
            }
        }
        let filesystem = fs
            .as_ref()
            .map(|f| f.info())
            .or_else(|| best.map(|m| m.result));
        if let Some(info) = &filesystem {
            session.set_volume(info)?;
        }

        let now = now_ms();
        let current_source_path = source.origin().display();
        let mut meta = existing.clone().unwrap_or(ScanMeta {
            source_path: current_source_path.clone(),
            source_size: source.len(),
            target: target.spec,
            mode: config.mode,
            history_id: config.history_id.clone(),
            status: ScanStatus::Running,
            started_at: now,
            updated_at: now,
            finished_at: None,
            metadata_mode: None,
            carve_done: false,
            carve_checkpoint: 0,
            carve_total: 0,
            error: None,
        });
        // Keep the recorded source path current when resuming a relocated raw device.
        if !current_source_path.is_empty() {
            meta.source_path = current_source_path;
        }
        meta.mode = config.mode;
        meta.status = ScanStatus::Running;
        meta.updated_at = now;
        meta.finished_at = None;
        meta.error = None;
        let run_metadata = want_metadata && fs.is_some();
        let block_size = filesystem
            .as_ref()
            .map(|f| u64::from(f.block_size))
            .filter(|b| b.is_power_of_two() && *b >= 512 && *b <= 1 << 20)
            .unwrap_or(512);
        let carve_start = if want_carve {
            meta.carve_checkpoint - meta.carve_checkpoint % block_size
        } else {
            0
        };
        meta.carve_total = target.spec.len_bytes;
        session.put_scan_meta(&meta)?;
        let identity = SourceIdentity {
            disk_id: source
                .partition_table()
                .disk_id
                .clone()
                .or_else(|| existing_identity.as_ref().and_then(|i| i.disk_id.clone())),
            partition_guid: target
                .spec
                .partition
                .and_then(|part_idx| {
                    source
                        .partition_table()
                        .partitions
                        .iter()
                        .find(|p| p.index == part_idx)
                        .and_then(|p| p.guid.clone())
                })
                .or_else(|| {
                    existing_identity
                        .as_ref()
                        .and_then(|i| i.partition_guid.clone())
                }),
            device_name: (!source.descriptor().name.trim().is_empty())
                .then(|| source.descriptor().name.clone())
                .or_else(|| {
                    existing_identity
                        .as_ref()
                        .and_then(|i| i.device_name.clone())
                }),
        };
        session.set_source_identity(&identity)?;

        emit(EngineEvent::Started(ScanStart {
            target: target.spec,
            filesystem: filesystem.clone(),
            mode: config.mode,
            resumed,
            metadata: run_metadata,
            carve_from: want_carve.then_some(carve_start),
        }));

        // APFS scores its own deleted entries from its lazily cached Space Manager bitmap
        // AFTER flushing live trees; eagerly fetching it here would delay folder discovery.
        let bitmap = match fs.as_ref() {
            Some(f) if run_metadata && f.info().kind != bib_fs::FilesystemKind::Apfs => {
                match catch_unwind(AssertUnwindSafe(|| f.allocation_bitmap())) {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        early_warnings.push(format!("allocation bitmap unavailable: {e}"));
                        None
                    }
                    Err(_) => None,
                }
            }
            _ => None,
        };

        let mut state = RunState {
            session,
            emit,
            bitmap,
            track_extents: want_carve || resumed,
            track_live_extents: want_carve && config.skip_live_extents,
            index: ExtentIndex::default(),
            pending: Vec::new(),
            live_pending: Vec::new(),
            pending_fs: Vec::new(),
            hits: Vec::new(),
            entries: 0,
            deleted: 0,
            carved: 0,
            warnings: 0,
            carve_start,
            carve_total: target.spec.len_bytes,
            carve_scanned: 0,
            last_checkpoint: Instant::now(),
            last_hit_flush: Instant::now(),
            last_fs_flush: Instant::now(),
            pending_orphans: false,
            used_auto_paths: HashMap::new(),
        };
        for w in early_warnings {
            state.warn(w)?;
        }
        if want_carve && !run_metadata {
            // Overlaps are judged against files recovered by an earlier pass.
            let mut ranges = Vec::new();
            state
                .session
                .for_each_extent(&mut |o, l| ranges.push(ExtentRange::new(o, l)))?;
            state.index.extend(ranges);
            if config.skip_live_extents {
                state.session.for_each_live_extent(&mut |o, l| {
                    state.live_pending.push(ExtentRange::new(o, l))
                })?;
            }
        }

        // Share the caller's stop flag directly so cancellation reaches workers immediately.
        let stop = Arc::clone(&config.stop_flag);
        let mut outcome = Outcome::default();
        let mut first_error: Option<EngineError> = None;

        // Run metadata FIRST, then raw signature carving SECOND (never concurrently).
        // Running two full-disk sweeps simultaneously thrashes spinning HDD heads and
        // serializes every read behind the elevated helper socket, collapsing throughput
        // by 10–30× and delaying folder discovery until the end of the scan.
        //
        // A deep scan that also carves offers the carving pass to the driver as its block
        // sweep, so a driver that must read every block (APFS orphaned metadata) shares
        // the carver's reads instead of sweeping the device a second time. A resumed scan
        // only offers it when the earlier run was such a fused scan (the driver has then
        // already seen every byte before the carving checkpoint).
        let prefix_seen = carve_start == 0
            || existing
                .as_ref()
                .is_some_and(|m| m.mode == ScanMode::FullWithCarve);
        let offer_sweep = want_carve && prefix_seen;
        if let (true, Some(f)) = (run_metadata, fs.as_deref()) {
            let (tx, rx) = sync_channel::<Msg>(256);
            std::thread::scope(|s| {
                let opts = ScanOptions {
                    mode: config.mode.metadata_mode().unwrap_or_default(),
                    include_live: true,
                    history_id: config.history_id.clone(),
                    stop_flag: Arc::clone(&stop),
                };
                let sweep = offer_sweep.then(|| EngineSweep {
                    tx: tx.clone(),
                    dev: Arc::clone(&target.device),
                    config: carve_config(config, block_size, carve_start, &stop),
                    auto_name_carved: config.auto_name_carved,
                    used: false,
                });
                s.spawn(move || {
                    let r = catch_unwind(AssertUnwindSafe(|| {
                        let mut emit = |ev| {
                            let _ = tx.send(Msg::Fs(ev));
                        };
                        match sweep {
                            Some(mut sweep) => f.scan_with_sweep(&opts, &mut emit, &mut sweep),
                            None => f.scan(&opts, &mut emit),
                        }
                    }))
                    .unwrap_or_else(|_| {
                        Err(BibFsError::Other("the filesystem driver crashed".into()))
                    });
                    let _ = tx.send(Msg::FsDone(r));
                });
                loop {
                    if config.stop_flag.load(Ordering::Relaxed) {
                        stop.store(true, Ordering::Relaxed);
                    }
                    let next = rx.recv_timeout(Duration::from_millis(100));
                    match next {
                        Ok(msg) => {
                            if first_error.is_none() {
                                if let Err(e) = state.handle(msg, &mut outcome) {
                                    stop.store(true, Ordering::Relaxed);
                                    state.pending_fs.clear();
                                    first_error = Some(e);
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            if first_error.is_none() {
                                if let Err(e) = state.maybe_flush_fs_entries() {
                                    stop.store(true, Ordering::Relaxed);
                                    state.pending_fs.clear();
                                    first_error = Some(e);
                                }
                            }
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            if first_error.is_none() {
                                if let Err(e) = state.flush_fs_entries() {
                                    stop.store(true, Ordering::Relaxed);
                                    first_error = Some(e);
                                }
                            }
                            break;
                        }
                    }
                }
            });
            if first_error.is_none() {
                if let Err(e) = state.resolve_parents_and_emit() {
                    first_error = Some(e);
                }
            }
        }

        // The driver ran the carving pass as its block sweep (`CarveDone` arrived), or the
        // carving pass runs now on its own.
        let swept = outcome.carve.is_some();
        if want_carve && !swept && first_error.is_none() && !stop.load(Ordering::Relaxed) {
            state.merge_pending(true);
            let skip_extents = (config.skip_live_extents && !state.live_pending.is_empty())
                .then(|| Arc::new(ExtentIndex::new(std::mem::take(&mut state.live_pending))));
            let (tx, rx) = sync_channel::<Msg>(256);
            std::thread::scope(|s| {
                let dev = Arc::clone(&target.device);
                let auto_name = config.auto_name_carved;
                let cc = CarveConfig {
                    skip_extents,
                    ..carve_config(config, block_size, carve_start, &stop)
                };
                s.spawn(move || {
                    let hit_tx = tx.clone();
                    let dev_ref: &dyn BlockDevice = dev.as_ref();
                    let r = catch_unwind(AssertUnwindSafe(|| {
                        Carver::new().carve_stream_pipelined(
                            dev_ref,
                            &cc,
                            |h| {
                                let sugg = auto_name
                                    .then(|| {
                                        bib_carver::auto_name::suggest_name(
                                            &dev_ref,
                                            h.offset,
                                            h.size,
                                            h.extension,
                                        )
                                    })
                                    .flatten();
                                let _ = hit_tx.send(Msg::Hit(h, sugg));
                            },
                            |p| {
                                let _ = hit_tx.send(Msg::Carve(p));
                            },
                        )
                    }));
                    let r = match r {
                        Ok(Ok(s)) => Ok(s),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("the carver crashed".into()),
                    };
                    let _ = tx.send(Msg::CarveDone(r));
                });
                loop {
                    if config.stop_flag.load(Ordering::Relaxed) {
                        stop.store(true, Ordering::Relaxed);
                    }
                    let next = rx.recv_timeout(Duration::from_millis(100));
                    match next {
                        Ok(msg) => {
                            if first_error.is_none() {
                                if let Err(e) = state.handle(msg, &mut outcome) {
                                    stop.store(true, Ordering::Relaxed);
                                    state.pending_fs.clear();
                                    first_error = Some(e);
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            if first_error.is_none() {
                                if let Err(e) = state.maybe_flush_fs_entries() {
                                    stop.store(true, Ordering::Relaxed);
                                    state.pending_fs.clear();
                                    first_error = Some(e);
                                }
                            }
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            if first_error.is_none() {
                                if let Err(e) = state.flush_fs_entries() {
                                    stop.store(true, Ordering::Relaxed);
                                    first_error = Some(e);
                                }
                            }
                            break;
                        }
                    }
                }
            });
        }
        if let Some(e) = first_error {
            // Keep whatever was already carved (best effort: the error may itself have
            // come from the database); the checkpoint never runs ahead of stored hits.
            let _ = state.flush_hits();
            meta.status = ScanStatus::Failed;
            meta.error = Some(e.to_string());
            meta.updated_at = now_ms();
            let _ = state.session.put_scan_meta(&meta);
            return Err(e);
        }
        state.flush_hits()?;

        let mut error: Option<String> = None;
        if run_metadata {
            state.resolve_parents_and_emit()?;
            match outcome.metadata.take() {
                Some(Ok(())) => {
                    let prev = meta.metadata_mode.map_or(0, ScanMode::metadata_rank);
                    if config.mode.metadata_rank() > prev {
                        meta.metadata_mode = Some(config.mode);
                    }
                }
                Some(Err(BibFsError::Cancelled)) | None => {}
                Some(Err(e)) => {
                    let msg = format!("metadata scan stopped: {e}");
                    state.warn(msg.clone())?;
                    error = Some(msg);
                }
            }
        }
        let mut unreadable = 0u64;
        if want_carve {
            match outcome.carve.take() {
                Some(Ok(s)) => {
                    unreadable = s.unreadable_bytes;
                    if !s.cancelled {
                        meta.carve_done = true;
                    }
                    meta.carve_checkpoint = carve_start.saturating_add(s.bytes_scanned);
                }
                Some(Err(e)) => {
                    let msg = format!("carving stopped: {e}");
                    state.warn(msg.clone())?;
                    error.get_or_insert(msg);
                }
                None => {}
            }
        }

        // Final deduplication pass against the complete extent index.
        let mut duplicates = 0u64;
        if want_carve || run_metadata {
            let carved = state.session.carved_ranges()?;
            if !carved.is_empty() {
                state.merge_pending(true);
                let mut changed = Vec::new();
                for (id, off, size, old) in carved {
                    let o = state.index.overlap_bytes(off, size);
                    if o > 0 {
                        duplicates += 1;
                    }
                    if o != old {
                        changed.push((id, o));
                    }
                }
                if !changed.is_empty() {
                    state.session.update_overlaps(&changed)?;
                    let mut updated = Vec::with_capacity(changed.len());
                    for (id, _) in &changed {
                        if let Some(e) = state.session.get_entry(*id)? {
                            updated.push(e);
                        }
                    }
                    for chunk in updated.chunks(1024) {
                        (state.emit)(EngineEvent::CarvedBatch(chunk.to_vec()));
                    }
                }
            }
        }
        let bad = source.unreadable_sectors().len();
        if bad > 0 {
            state.warn(format!("{bad} unreadable sector(s) were read as zeros"))?;
        }

        // Without a readable filesystem the metadata part cannot run at all (carving
        // stands in for it), so it does not keep the scan from completing.
        let metadata_complete = config.mode.metadata_mode().is_none()
            || fs.is_none()
            || meta.metadata_mode.map_or(0, ScanMode::metadata_rank) >= config.mode.metadata_rank();
        let complete = metadata_complete && (!config.mode.carves() || meta.carve_done);
        // A stop request that arrives after everything finished still counts as done.
        meta.status = if error.is_some() {
            ScanStatus::Failed
        } else if complete {
            ScanStatus::Completed
        } else {
            ScanStatus::Cancelled
        };
        meta.error = error.clone();
        meta.updated_at = now_ms();
        meta.finished_at = Some(meta.updated_at);
        state.session.put_scan_meta(&meta)?;
        // Browsing indexes are built once, after the bulk inserts; callers that set
        // `defer_fts` rebuild the trigram search index asynchronously after reporting Done.
        let idx_res = if config.defer_fts {
            state.session.ensure_browse_indexes()
        } else {
            state.session.ensure_query_indexes()
        };
        if let Err(e) = idx_res {
            state.warn(format!("could not build the browsing indexes: {e}"))?;
        }

        let summary = ScanSummary {
            status: meta.status,
            mode: config.mode,
            target: target.spec,
            filesystem,
            entries_found: state.entries,
            deleted_found: state.deleted,
            carved_found: state.carved,
            carved_duplicates: duplicates,
            warnings: state.warnings,
            carve_bytes_scanned: state.carve_scanned,
            unreadable_bytes: unreadable,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            resumed,
            error,
            session_path: state
                .session
                .path()
                .map(|p| p.to_string_lossy().into_owned()),
        };
        (state.emit)(EngineEvent::Completed(summary.clone()));
        Ok(summary)
    }
}

/// Inserts `_{n}` before the last extension of `filename` to disambiguate colliding
/// auto-generated names within the same virtual folder.
fn disambiguate_filename(filename: &str, n: u32) -> String {
    match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => format!("{stem}_{n}.{ext}"),
        _ => format!("{filename}_{n}"),
    }
}

/// `partition 2` or `the whole device`.
pub fn describe_target(t: &TargetSpec) -> String {
    match t.partition {
        Some(n) => format!("partition {n}"),
        None => "the whole device".into(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bib_carver::{Confidence, SignatureKind};

    fn hit(id: u64, offset: u64) -> CarvedFile {
        CarvedFile {
            id,
            kind: SignatureKind::Jpeg,
            category: FileCategory::Photo,
            extension: "jpg",
            mime_type: "image/jpeg",
            offset,
            size: 4096,
            confidence: Confidence::High,
            size_validated: true,
            suggested_name: format!("f{id:04}.jpg"),
            overlaps_known_extent: false,
            known_extent_overlap_bytes: 0,
        }
    }

    /// C-H1: the carve checkpoint must never move past a hit that is still buffered in
    /// memory, or a crash right after the checkpoint write loses that hit for good (a
    /// resume starts carving at the checkpoint).
    #[test]
    fn checkpoint_never_runs_ahead_of_buffered_hits() {
        let mut session = ScanSession::in_memory().unwrap();
        let mut emit = |_e: EngineEvent| {};
        let long_ago = Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(Instant::now);
        let mut state = RunState {
            session: &mut session,
            emit: &mut emit,
            bitmap: None,
            track_extents: false,
            track_live_extents: false,
            index: ExtentIndex::new(Vec::new()),
            pending: Vec::new(),
            live_pending: Vec::new(),
            pending_fs: Vec::new(),
            hits: Vec::new(),
            entries: 0,
            deleted: 0,
            // A hit was already flushed and the last flush was just now, so the
            // time-based hit flush alone would keep the new hit buffered.
            carved: 1,
            warnings: 0,
            carve_start: 0,
            carve_total: 1 << 20,
            carve_scanned: 0,
            last_checkpoint: long_ago,
            last_hit_flush: Instant::now(),
            last_fs_flush: Instant::now(),
            pending_orphans: false,
            used_auto_paths: HashMap::new(),
        };
        let mut out = Outcome::default();
        state
            .handle(Msg::Hit(hit(1, 8192), None), &mut out)
            .unwrap();
        state
            .handle(
                Msg::Carve(CarveProgress {
                    bytes_scanned: 512 << 10,
                    total_bytes: 1 << 20,
                    files_found: 1,
                }),
                &mut out,
            )
            .unwrap();
        // The checkpoint was written (it was due), so the hit below it must be stored.
        assert!(state.last_checkpoint > long_ago);
        assert!(state.hits.is_empty());
        let stored = state.session.carved_ranges().unwrap();
        assert_eq!(stored.len(), 1);
    }

    #[test]
    fn scanner_scans_multi_device_btrfs_raid0_pool() {
        let reg = crate::default_registry();
        let (devs, expected_payload) = crate::devices::tests::synthetic_btrfs_raid0_2disk();
        let source = Source::open_multi_pool(devs, "btrfs-raid0-scan".into(), &reg).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        let scanner = Scanner::new(reg.clone());
        let summary = scanner
            .run(
                &source,
                &ScanConfig {
                    mode: ScanMode::FastOnly,
                    ..ScanConfig::default()
                },
                &mut session,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);
        assert_eq!(
            summary.filesystem.as_ref().map(|f| f.kind),
            Some(bib_fs::FilesystemKind::Btrfs)
        );
        let page = session
            .query_entries(&crate::session::SessionFilter {
                kind: Some(bib_fs::EntryKind::File),
                ..crate::session::SessionFilter::default()
            })
            .unwrap();
        let striped = page
            .entries
            .iter()
            .find(|e| e.name == "striped.bin")
            .unwrap();
        assert_eq!(striped.size, expected_payload.len() as u64);

        // Also confirm `open_multi` through the target's member devices reads all 128 KiB
        // across both RAID0 stripes intact.
        let target = source.target(None).unwrap();
        assert!(target.is_multi_device());
        let (_m, mounted) = reg.open_multi_best(target.all_devices()).unwrap();
        let loc = session.content_location(striped.id).unwrap();
        let fs_entry = match loc {
            crate::session::ContentLocation::Fs(e) => e,
            crate::session::ContentLocation::Carved { .. } => unreachable!(),
        };
        let mut got = vec![0u8; expected_payload.len()];
        let n = mounted.read_entry_at(&fs_entry, 0, &mut got).unwrap();
        assert_eq!(n, expected_payload.len());
        assert_eq!(got, expected_payload);
    }

    /// Builds a minimal valid JPEG containing an EXIF APP1 block with `Model` and
    /// `DateTimeOriginal` tags so `bib_carver::Carver` carves it and `auto_name` names it.
    fn jpeg_with_exif(model: &str, datetime: &str) -> Vec<u8> {
        let mut tiff = Vec::new();
        // Little-endian TIFF header ("II", 42, IFD0 offset = 8).
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());

        // IFD0: 2 entries -> Model (0x0110) and ExifIFD pointer (0x8769).
        // Header (8) + count (2) + 2*12 (24) + next_ifd (4) = 38.
        let model_bytes: Vec<u8> = model.bytes().chain(std::iter::once(0)).collect();
        let model_off = 38u32;
        let exif_ifd_off = model_off + model_bytes.len() as u32;
        // ExifIFD: 1 entry (DateTimeOriginal 0x9003) -> count(2) + 12 + next(4) = 18.
        let dt_bytes: Vec<u8> = datetime.bytes().chain(std::iter::once(0)).collect();
        let dt_off = exif_ifd_off + 18;

        tiff.extend_from_slice(&2u16.to_le_bytes());
        // Entry 1: Model (0x0110, ASCII = 2)
        tiff.extend_from_slice(&0x0110u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&(model_bytes.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&model_off.to_le_bytes());
        // Entry 2: ExifIFD (0x8769, LONG = 4)
        tiff.extend_from_slice(&0x8769u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&exif_ifd_off.to_le_bytes());
        // Next IFD = 0
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tiff.len(), model_off as usize);
        tiff.extend_from_slice(&model_bytes);
        assert_eq!(tiff.len(), exif_ifd_off as usize);

        // ExifIFD: 1 entry -> DateTimeOriginal (0x9003, ASCII = 2)
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&0x9003u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&(dt_bytes.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&dt_off.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tiff.len(), dt_off as usize);
        tiff.extend_from_slice(&dt_bytes);

        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);
        let app1_len = (app1.len() + 2) as u16;

        let mut jpg = vec![0xFF, 0xD8]; // SOI
        jpg.extend_from_slice(&[0xFF, 0xE1]); // APP1
        jpg.extend_from_slice(&app1_len.to_be_bytes());
        jpg.extend_from_slice(&app1);
        // Minimal SOF0 (1x1 grayscale, 8-bit) so the carver accepts the JPEG.
        jpg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        ]);
        // Minimal SOS + entropy payload + EOI
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        jpg.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]);
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg
    }

    #[test]
    fn auto_name_carved_names_exif_jpeg_and_preserves_raw_offset() {
        let jpg = jpeg_with_exif("iPhone 15 Pro", "2024:07:14 15:23:01");
        let offset = 16 * 1024usize;
        let mut disk = vec![0u8; 128 * 1024];
        disk[offset..offset + jpg.len()].copy_from_slice(&jpg);

        let source = Source::from_device(
            "auto-name-test",
            Arc::new(bib_io::MemoryBlockDevice::new(disk)),
        )
        .unwrap();

        // 1. Default (`auto_name_carved: false`) keeps synthetic `carved_...jpg` naming.
        let mut s_default = ScanSession::in_memory().unwrap();
        let sum_def = Scanner::with_default_drivers()
            .run(
                &source,
                &ScanConfig {
                    mode: ScanMode::CarveOnly,
                    ..ScanConfig::default()
                },
                &mut s_default,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(sum_def.status, ScanStatus::Completed);
        let default_files = s_default
            .query_entries(&crate::session::SessionFilter {
                source: Some(bib_fs::EntrySource::RawCarved),
                kind: Some(bib_fs::EntryKind::File),
                ..crate::session::SessionFilter::default()
            })
            .unwrap()
            .entries;
        assert_eq!(default_files.len(), 1);
        assert!(
            default_files[0].name.starts_with("carved_"),
            "default should keep carved_* name, got {}",
            default_files[0].name
        );

        // 2. With `auto_name_carved: true`, EXIF metadata derives filename & virtual folder.
        let mut s_auto = ScanSession::in_memory().unwrap();
        let sum_auto = Scanner::with_default_drivers()
            .run(
                &source,
                &ScanConfig {
                    mode: ScanMode::CarveOnly,
                    auto_name_carved: true,
                    ..ScanConfig::default()
                },
                &mut s_auto,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(sum_auto.status, ScanStatus::Completed);
        let auto_files = s_auto
            .query_entries(&crate::session::SessionFilter {
                source: Some(bib_fs::EntrySource::RawCarved),
                kind: Some(bib_fs::EntryKind::File),
                ..crate::session::SessionFilter::default()
            })
            .unwrap()
            .entries;
        assert_eq!(auto_files.len(), 1);
        let entry = &auto_files[0];
        assert_eq!(entry.name, "2024-07-14_152301_iPhone_15_Pro.jpg");
        assert_eq!(
            entry.path,
            "/$Carved/Photos/2024-07/2024-07-14_152301_iPhone_15_Pro.jpg"
        );
        assert_eq!(entry.carved.as_ref().map(|c| c.offset), Some(offset as u64));

        // Verify raw offset and provenance are also preserved in `fs_meta`.
        let details = s_auto.entry_details(entry.id).unwrap().unwrap();
        assert_eq!(
            details
                .fs_meta
                .get("auto_name")
                .and_then(|v| v.get("raw_offset"))
                .and_then(serde_json::Value::as_u64),
            Some(offset as u64)
        );
        assert_eq!(
            details
                .fs_meta
                .get("auto_name")
                .and_then(|v| v.get("source"))
                .and_then(serde_json::Value::as_str),
            Some("exif")
        );
    }

    #[test]
    fn scanner_updates_relocated_source_path_and_rejects_mismatched_disk_id() {
        let mut disk_a = vec![0u8; 64 * 512];
        // Minimal MBR with signature 0x12345678 and one partition.
        disk_a[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        disk_a[446 + 4] = 0x83;
        disk_a[446 + 8..446 + 12].copy_from_slice(&8u32.to_le_bytes());
        disk_a[446 + 12..446 + 16].copy_from_slice(&40u32.to_le_bytes());
        disk_a[510..512].copy_from_slice(&[0x55, 0xAA]);

        let mut disk_b = disk_a.clone();
        // Same exact size and partition table geometry, DIFFERENT MBR disk signature!
        disk_b[440..444].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let src_a_old = Source::from_device(
            "/dev/rdisk4",
            Arc::new(bib_io::MemoryBlockDevice::new(disk_a.clone())),
        )
        .unwrap();
        let src_a_new = Source::from_device(
            "/dev/rdisk8",
            Arc::new(bib_io::MemoryBlockDevice::new(disk_a)),
        )
        .unwrap();
        let src_b = Source::from_device(
            "/dev/rdisk9",
            Arc::new(bib_io::MemoryBlockDevice::new(disk_b)),
        )
        .unwrap();

        let mut session = ScanSession::in_memory().unwrap();
        let stop = Arc::new(AtomicBool::new(true));
        let cfg = ScanConfig {
            target: TargetChoice::Partition(1),
            mode: ScanMode::CarveOnly,
            stop_flag: stop,
            ..ScanConfig::default()
        };
        Scanner::with_default_drivers()
            .run(&src_a_old, &cfg, &mut session, &mut |_| {})
            .unwrap();
        let id = session.source_identity().unwrap().unwrap();
        assert_eq!(id.disk_id.as_deref(), Some("12345678"));
        assert_eq!(
            session.scan_meta().unwrap().unwrap().source_path,
            "/dev/rdisk4"
        );

        // Resuming on the relocated device node succeeds and updates scan.source_path.
        let cfg_resume = ScanConfig {
            target: TargetChoice::Partition(1),
            mode: ScanMode::CarveOnly,
            ..ScanConfig::default()
        };
        let sum = Scanner::with_default_drivers()
            .run(&src_a_new, &cfg_resume, &mut session, &mut |_| {})
            .unwrap();
        assert_eq!(sum.status, ScanStatus::Completed);
        assert_eq!(
            session.scan_meta().unwrap().unwrap().source_path,
            "/dev/rdisk8"
        );

        // Attempting to open/scan an identical-size, identical-partition-layout disk with a
        // different disk signature is rejected!
        let err = Scanner::with_default_drivers()
            .run(&src_b, &cfg_resume, &mut session, &mut |_| {})
            .unwrap_err();
        assert!(
            err.to_string().contains("disk identifier mismatch"),
            "unexpected error: {err}"
        );
    }
}
