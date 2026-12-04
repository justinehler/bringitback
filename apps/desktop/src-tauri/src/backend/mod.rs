//! The engine bridge: application state and every IPC command, as plain Rust.
//!
//! [`Backend`] owns the driver registry, the devices and disk images the user opened,
//! unlock credentials, scan sessions (each a `.bibscan` SQLite file) and running
//! recovery and imaging jobs. Nothing here depends on Tauri: events go through an
//! [`EventSink`] (the desktop shell emits them as Tauri events), so the whole bridge is
//! tested on machines without a webview.
//!
//! Threads: scans, recoveries and imaging run on their own threads; command methods
//! block (the shell calls them from `spawn_blocking`). Each scan writes through its own
//! SQLite connection while previews and queries read through others (WAL mode).

pub mod convert;
pub mod media;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bib_engine::{
    deduplicate, deduplicate_session, export_entries, verify_entry_content, ConflictPolicy,
    ContentStatus as EngineContentStatus, DriverRegistry, EngineEvent, EntryDetails, ExportOptions,
    RecoveryContext, ScanConfig, ScanSession as EngineSession, ScanStatus, Scanner, SessionEntry,
    Source, SourceInfo, TargetChoice, UnlockCredentials,
};
use bib_fs::{EntryKind, FilesystemKind as EngineFs, HistoryKind, HistoryPoint as EngineHistory};
use bib_io::{
    read_smart_health, BlockDevice, DeviceDescriptor, DiskImager, ImagingOptions, SliceBlockDevice,
    SmartHealth,
};

use crate::error::{BridgeError, BridgeResult};
use crate::models::*;
use convert::{
    fs_entry, iso_ms, now_ms, parse_entry_id, partition_id, preview_kind, split_partition_id,
    VolumeCtx,
};

/// Largest hex-viewer read the UI may request in one call.
pub const MAX_HEX_READ: u64 = 64 * 1024;
/// Largest text shown inline in the preview pane.
pub const MAX_TEXT_PREVIEW: u64 = 256 * 1024;
/// Deleted files whose content is probed when a scan finishes (more are probed on demand).
pub const VERIFY_LIMIT: u64 = 20_000;
/// Buckets of the sector map.
pub const MAP_BUCKETS: u32 = 64;
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

/// Where the bridge sends live updates. The desktop shell emits them as Tauri events
/// (`bib://scan/<id>`, `bib://recovery/<id>`, `bib://imaging/<id>`).
pub trait EventSink: Send + Sync {
    /// A scan progress update or a batch of entries.
    fn scan_event(&self, session_id: &str, event: &ScanEvent);
    /// Recovery progress.
    fn recovery_progress(&self, progress: &RecoveryProgress);
    /// Disk imaging progress.
    fn imaging_progress(&self, progress: &ImagingProgress);
}

/// An [`EventSink`] that drops everything.
#[derive(Debug, Default)]
pub struct NullSink;

impl EventSink for NullSink {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, _: &RecoveryProgress) {}
    fn imaging_progress(&self, _: &ImagingProgress) {}
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Rejects relative paths before they reach the engine.
pub fn absolute(path: &str) -> BridgeResult<PathBuf> {
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return Err(BridgeError::InvalidInput(format!(
            "“{path}” is not a full path."
        )));
    }
    Ok(p)
}

fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// FNV-1a, for stable ids of opened images.
fn fnv64(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/* ------------------------------------------------------------------------ */
/* State                                                                     */
/* ------------------------------------------------------------------------ */

#[derive(Debug)]
struct OpenedImage {
    id: String,
    path: PathBuf,
    info: SourceInfo,
}

/// Sliding window length for smoothed scan throughput & ETA.
const RATE_WINDOW: Duration = Duration::from_secs(15);
/// Smallest interval between rate samples appended to the sliding window.
const RATE_SAMPLE_STEP: Duration = Duration::from_millis(250);
/// Files up to this size are cached in RAM when previewed so `bib-preview://` serves
/// them instantly without going back to a busy disk a second time.
const PREVIEW_CACHE_MAX_BYTES: u64 = 4 << 20;
const PREVIEW_CACHE_MAX_ENTRIES: usize = 8;

/// Cooperative priority gate so interactive disk I/O (previews, hex view, recovery)
/// takes precedence over background scan sweeps instead of queuing behind multi-megabyte
/// sequential reads on spinning drives or the single-mutex elevated helper socket.
#[derive(Default)]
struct IoPriority {
    interactive: AtomicUsize,
    mu: Mutex<()>,
    cv: Condvar,
}

impl IoPriority {
    fn enter(&self) -> InteractiveGuard<'_> {
        self.interactive.fetch_add(1, Ordering::AcqRel);
        InteractiveGuard { gate: self }
    }

    fn wait_if_interactive(&self) {
        if self.interactive.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = lock(&self.mu);
        while self.interactive.load(Ordering::Acquire) > 0 {
            let (next, _) = self
                .cv
                .wait_timeout(g, Duration::from_millis(50))
                .unwrap_or_else(|p| p.into_inner());
            g = next;
        }
    }
}

struct InteractiveGuard<'a> {
    gate: &'a IoPriority,
}

impl Drop for InteractiveGuard<'_> {
    fn drop(&mut self) {
        if self.gate.interactive.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _g = lock(&self.gate.mu);
            self.gate.cv.notify_all();
        }
    }
}

/// Wraps a background scan's block device so it yields cleanly between read requests
/// whenever an interactive preview or recovery operation is reading the drive.
struct PacedBlockDevice {
    inner: Arc<dyn BlockDevice>,
    gate: Arc<IoPriority>,
}

impl PacedBlockDevice {
    fn new(inner: Arc<dyn BlockDevice>, gate: Arc<IoPriority>) -> Self {
        Self { inner, gate }
    }
}

impl BlockDevice for PacedBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.gate.wait_if_interactive();
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// One browsable tree of a scan: the main (merged) results, or one history point.
struct View {
    xid: Option<u64>,
    path: PathBuf,
    /// Dedicated SQLite connection for fast metadata/page queries so they never block
    /// behind a slow disk preview read.
    session_conn: Mutex<Option<EngineSession>>,
    conn: Mutex<ViewConn>,
}

enum ViewConn {
    Closed,
    /// Source reopened and filesystem mounted: previews, hex and export work.
    Ctx(Box<RecoveryContext>),
    /// Source could not be opened (missing drive, nothing scanned yet...).
    Unavailable(String),
}

impl View {
    fn new(xid: Option<u64>, path: PathBuf) -> Self {
        Self {
            xid,
            path,
            session_conn: Mutex::new(None),
            conn: Mutex::new(ViewConn::Closed),
        }
    }

    fn open(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        conn: &mut ViewConn,
        want_ctx: bool,
    ) -> BridgeResult<()> {
        let retry = match conn {
            ViewConn::Closed => true,
            ViewConn::Unavailable(..) => want_ctx,
            ViewConn::Ctx(_) => false,
        };
        if !retry {
            return Ok(());
        }
        let session = EngineSession::open(&self.path)?;
        *conn = match open_recovery_ctx(b, session, creds) {
            Ok(ctx) => ViewConn::Ctx(Box::new(ctx)),
            Err(e) => ViewConn::Unavailable(e.to_string()),
        };
        Ok(())
    }

    fn with_session<T>(
        &self,
        _b: &Inner,
        _creds: Option<&UnlockCredentials>,
        f: impl FnOnce(&EngineSession) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let mut guard = lock(&self.session_conn);
        if guard.is_none() {
            *guard = Some(EngineSession::open(&self.path)?);
        }
        match guard.as_ref() {
            Some(s) => f(s),
            None => Err(BridgeError::NotFound("The scan session is closed.".into())),
        }
    }

    fn with_ctx<T>(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        f: impl FnOnce(&RecoveryContext) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let mut conn = lock(&self.conn);
        self.open(b, creds, &mut conn, true)?;
        match &*conn {
            ViewConn::Ctx(ctx) => f(ctx),
            ViewConn::Unavailable(why) => Err(BridgeError::Unsupported(format!(
                "The scanned drive can't be read right now: {why}"
            ))),
            ViewConn::Closed => Err(BridgeError::NotFound("The scan session is closed.".into())),
        }
    }

    /// Drops the connections so the next access reopens them (after an unlock).
    fn reset(&self) {
        *lock(&self.session_conn) = None;
        *lock(&self.conn) = ViewConn::Closed;
    }
}

struct Live {
    state: ScanState,
    phase: PhaseKey,
    phase_label: String,
    bytes_done: u64,
    bytes_total: u64,
    throughput: f64,
    eta: Option<f64>,
    started_ms: i64,
    finished_ms: Option<i64>,
    rate_samples: VecDeque<(Instant, u64)>,
    last_emit: Option<Instant>,
    fs: FilesystemKind,
    vol: Option<VolumeCtx>,
    history: Vec<EngineHistory>,
    view_recoverable: HashMap<u64, u64>,
    saved_path: Option<String>,
    counts: ScanCounts,
    carved: CarvedSummary,
    hits: Vec<u32>,
    damaged: Vec<u32>,
    seen: HashSet<i64>,
    inode_of: HashMap<i64, u64>,
    warnings: Vec<String>,
    error: Option<String>,
}

impl Live {
    fn new(fs: FilesystemKind, bytes_total: u64) -> Self {
        Self {
            state: ScanState::Running,
            phase: PhaseKey::Mount,
            phase_label: "Opening the drive".into(),
            bytes_done: 0,
            bytes_total,
            throughput: 0.0,
            eta: None,
            started_ms: now_ms(),
            finished_ms: None,
            rate_samples: VecDeque::new(),
            last_emit: None,
            fs,
            vol: None,
            history: Vec::new(),
            view_recoverable: HashMap::new(),
            saved_path: None,
            counts: ScanCounts::default(),
            carved: CarvedSummary::default(),
            hits: vec![0; MAP_BUCKETS as usize],
            damaged: vec![0; MAP_BUCKETS as usize],
            seen: HashSet::new(),
            inode_of: HashMap::new(),
            warnings: Vec::new(),
            error: None,
        }
    }

    fn reset_rate(&mut self, bytes_done: u64) {
        self.bytes_done = bytes_done;
        self.throughput = 0.0;
        self.eta = None;
        self.rate_samples.clear();
        self.rate_samples.push_back((Instant::now(), bytes_done));
    }

    fn bucket(&self, target_offset: u64) -> Option<usize> {
        let total = self.bytes_total.max(1);
        let b =
            u128::from(target_offset.min(total - 1)) * u128::from(MAP_BUCKETS) / u128::from(total);
        usize::try_from(b).ok()
    }

    fn set_bytes(&mut self, done: u64) {
        let done = done.min(self.bytes_total.max(done));
        let now = Instant::now();
        let should_push = self
            .rate_samples
            .back()
            .is_none_or(|(t, _)| now.duration_since(*t) >= RATE_SAMPLE_STEP);
        if should_push {
            self.rate_samples.push_back((now, done));
        }
        while self.rate_samples.len() > 2 {
            let Some((oldest_t, _)) = self.rate_samples.front() else {
                break;
            };
            if now.duration_since(*oldest_t) > RATE_WINDOW {
                self.rate_samples.pop_front();
            } else {
                break;
            }
        }
        if let Some(&(oldest_t, oldest_b)) = self.rate_samples.front() {
            let dt = now.duration_since(oldest_t).as_secs_f64();
            if dt >= 0.75 {
                let db = done.saturating_sub(oldest_b);
                self.throughput = db as f64 / dt;
            }
        }
        self.bytes_done = done;
        self.eta = (self.throughput > 1024.0)
            .then(|| self.bytes_total.saturating_sub(done) as f64 / self.throughput);
    }

    /// Adds a newly streamed entry to the counters and the sector map.
    fn count(&mut self, e: &SessionEntry, d: &EntryDetails) {
        if !self.seen.insert(e.id) {
            return;
        }
        if let Some(i) = d.fs_meta.get("inode").and_then(serde_json::Value::as_u64) {
            self.inode_of.insert(e.id, i);
        }
        if e.kind == EntryKind::Directory {
            if e.carved.is_none() && e.source != bib_fs::EntrySource::RawCarved {
                self.counts.folders += 1;
            }
            return;
        }
        self.counts.found += 1;
        let pos = match &e.carved {
            Some(c) => {
                self.counts.carved += 1;
                self.carved.bytes += e.size;
                match convert::file_category(e) {
                    FileCategory::Photo => self.carved.photo += 1,
                    FileCategory::Video => self.carved.video += 1,
                    FileCategory::Document => self.carved.document += 1,
                    FileCategory::Archive => self.carved.archive += 1,
                    FileCategory::Audio => self.carved.audio += 1,
                    _ => self.carved.other += 1,
                }
                Some(c.offset)
            }
            None => {
                if e.deleted {
                    self.counts.deleted += 1;
                }
                d.extents.iter().find_map(|x| x.phys_offset)
            }
        };
        if let Some(i) = pos.and_then(|p| self.bucket(p)) {
            if let Some(h) = self.hits.get_mut(i) {
                *h = h.saturating_add(1);
            }
        }
    }

    fn reset_counts(&mut self) {
        self.counts = ScanCounts {
            checkpoints: self.history.len() as u64,
            ..ScanCounts::default()
        };
        self.carved = CarvedSummary::default();
        self.hits = vec![0; MAP_BUCKETS as usize];
        self.seen.clear();
    }
}

fn phase_key(phase: &str) -> PhaseKey {
    let p = phase.to_ascii_lowercase();
    if p.contains("carv") {
        PhaseKey::Carving
    } else if p.contains("orphan") {
        PhaseKey::Orphans
    } else if [
        "checkpoint",
        "snapshot",
        "history",
        "journal",
        "generation",
        "root backup",
    ]
    .iter()
    .any(|k| p.contains(k))
    {
        PhaseKey::Checkpoints
    } else if ["deleted", "unused", "sweep", "free"]
        .iter()
        .any(|k| p.contains(k))
    {
        PhaseKey::Deleted
    } else {
        PhaseKey::Metadata
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

struct ScanHandle {
    id: String,
    device_id: String,
    partition_id: Option<String>,
    source_path: PathBuf,
    target: TargetChoice,
    source_label: String,
    mode: ScanMode,
    engine_mode: bib_engine::ScanMode,
    creds: Mutex<Option<UnlockCredentials>>,
    main: Arc<View>,
    views: Mutex<BTreeMap<u64, Arc<View>>>,
    active: Mutex<Option<u64>>,
    stop: Mutex<Arc<AtomicBool>>,
    pause_requested: AtomicBool,
    cancel_requested: AtomicBool,
    live: Mutex<Live>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ScanHandle {
    fn creds(&self) -> Option<UnlockCredentials> {
        lock(&self.creds).clone()
    }

    fn active_view(&self) -> Arc<View> {
        match *lock(&self.active) {
            Some(x) => lock(&self.views)
                .get(&x)
                .cloned()
                .unwrap_or_else(|| Arc::clone(&self.main)),
            None => Arc::clone(&self.main),
        }
    }

    fn view_for(&self, xid: Option<u64>) -> BridgeResult<Arc<View>> {
        match xid {
            None => Ok(Arc::clone(&self.main)),
            Some(x) => lock(&self.views).get(&x).cloned().ok_or_else(|| {
                BridgeError::NotFound(format!("Checkpoint {x} hasn't been opened in this scan."))
            }),
        }
    }

    fn snapshot(&self) -> crate::models::ScanSession {
        let live = lock(&self.live);
        let active = *lock(&self.active);
        let checkpoints = live
            .history
            .iter()
            .map(|h| CheckpointInfo {
                xid: h.sequence,
                timestamp: iso_ms(h.timestamp.unwrap_or(live.started_ms)),
                kind: if h.kind == HistoryKind::Snapshot {
                    CheckpointKind::Snapshot
                } else {
                    CheckpointKind::Checkpoint
                },
                name: (h.kind == HistoryKind::Snapshot).then(|| h.label.clone()),
                file_count: h.entry_count.unwrap_or(0),
                recoverable_count: live.view_recoverable.get(&h.sequence).copied().unwrap_or(0),
                valid: true,
            })
            .collect();
        crate::models::ScanSession {
            id: self.id.clone(),
            device_id: self.device_id.clone(),
            partition_id: self.partition_id.clone(),
            source_label: self.source_label.clone(),
            fs: live.fs,
            mode: self.mode,
            state: live.state,
            phase: ScanPhase {
                key: live.phase,
                label: live.phase_label.clone(),
            },
            bytes_scanned: live.bytes_done,
            bytes_total: live.bytes_total,
            throughput: live.throughput,
            eta_seconds: live.eta,
            started_at: iso_ms(live.started_ms),
            finished_at: live.finished_ms.map(iso_ms),
            counts: live.counts.clone(),
            checkpoints,
            active_checkpoint: active,
            carved: live.carved.clone(),
            saved_path: live.saved_path.clone(),
            error: live.error.clone(),
            map: SectorMap {
                buckets: MAP_BUCKETS,
                hits: live.hits.clone(),
                damaged: live.damaged.clone(),
            },
        }
    }
}

type RawThumbEntry = ((String, String), Vec<u8>);

struct Inner {
    registry: DriverRegistry,
    work_dir: PathBuf,
    sink: Arc<dyn EventSink>,
    helper: crate::elevation::HelperManager,
    pull_mode: bool,
    images: Mutex<Vec<OpenedImage>>,
    physical: Mutex<Vec<DeviceDescriptor>>,
    smart_cache: Mutex<HashMap<String, (Instant, SmartHealth)>>,
    unlocked: Mutex<HashMap<String, UnlockCredentials>>,
    sessions: Mutex<HashMap<String, Arc<ScanHandle>>>,
    jobs: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Small LRU of extracted camera RAW embedded JPEG previews so `get_preview` +
    /// `bib-preview://` don't extract the same 16 MiB RAW file twice.
    raw_thumb_cache: Mutex<Vec<RawThumbEntry>>,
    /// Small LRU of recently previewed small files (<= 4 MiB) so `bib-preview://`
    /// serves them straight from RAM instead of re-reading a busy disk.
    preview_bytes_cache: Mutex<Vec<RawThumbEntry>>,
    /// Priority gate so interactive previews and recovery preempt background scan reads.
    io_priority: Arc<IoPriority>,
    seq: AtomicU64,
    job_delay: Duration,
}

fn open_source_inner(inner: &Inner, path: &Path) -> BridgeResult<Source> {
    let raw_device = bib_engine::devices::is_raw_device_path(path);
    let cached_desc = if raw_device {
        let want = path.to_string_lossy();
        lock(&inner.physical)
            .iter()
            .find(|d| d.path == want)
            .cloned()
    } else {
        None
    };

    if raw_device && inner.helper.active().is_some() {
        let dev = inner.helper.open_device(path)?;
        return Ok(Source::from_helper_device(path, dev, cached_desc)?);
    }

    let direct = match cached_desc.clone() {
        Some(desc) => Source::open_with_descriptor(path, desc),
        None => Source::open(path),
    };
    match direct {
        Ok(src) => Ok(src),
        Err(bib_engine::EngineError::Io(ref io))
            if raw_device && io.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let dev = inner.helper.open_device(path)?;
            Ok(Source::from_helper_device(path, dev, cached_desc)?)
        }
        Err(e) => Err(e.into()),
    }
}

fn open_recovery_ctx(
    inner: &Inner,
    session: EngineSession,
    creds: Option<&UnlockCredentials>,
) -> BridgeResult<RecoveryContext> {
    let meta = session
        .scan_meta()?
        .ok_or_else(|| BridgeError::InvalidInput("The scan session has no scan yet.".into()))?;
    let source = open_source_inner(inner, Path::new(&meta.source_path))?;
    Ok(RecoveryContext::with_source(
        &inner.registry,
        session,
        source,
        creds,
    )?)
}

/// The application state behind every IPC command. Cheap to clone.
#[derive(Clone)]
pub struct Backend {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend")
            .field("work_dir", &self.inner.work_dir)
            .finish()
    }
}

/// What the preview protocol needs to stream an entry.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamInfo {
    pub size: u64,
    pub mime: &'static str,
    pub preview: PreviewKind,
    pub is_raw_image: bool,
}

/// Adapts a single recovered entry to `bib_carver::ReadAt` so RAW thumbnail
/// extraction, Archive Peek and SQLite deleted-record carving stream straight
/// from the source without copying the file to disk or re-querying SQLite on
/// every read.
struct EntryReadAt<'a> {
    reader: bib_engine::EntryReader<'a>,
}

impl<'a> EntryReadAt<'a> {
    fn open(ctx: &'a RecoveryContext, id: i64) -> BridgeResult<Self> {
        Ok(Self {
            reader: ctx.open_entry_reader(id)?,
        })
    }
}

impl bib_carver::ReadAt for EntryReadAt<'_> {
    fn len(&self) -> u64 {
        self.reader.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader
            .read_at(offset, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

fn format_sqlite_value(v: &bib_carver::sqlite_carve::SqliteValue) -> String {
    use bib_carver::sqlite_carve::SqliteValue;
    match v {
        SqliteValue::Null => "NULL".into(),
        SqliteValue::Integer(n) => n.to_string(),
        SqliteValue::Real(x) => format!("{x}"),
        SqliteValue::Text(s) => {
            let clean: String = s.chars().take(120).collect();
            if s.chars().count() > 120 {
                format!("{clean:?}…")
            } else {
                format!("{clean:?}")
            }
        }
        SqliteValue::Blob(b) => format!("<blob {} B>", b.len()),
    }
}

fn format_archive_preview(summary: &bib_carver::archive_peek::ArchiveSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} archive · {} entries ({} uncompressed){}\n",
        summary.kind.extension().to_ascii_uppercase(),
        summary.total_entries,
        bib_engine::format_bytes(summary.total_uncompressed_size()),
        if summary.recovered_from_local_headers {
            " · rebuilt from local headers"
        } else {
            ""
        }
    );
    for e in &summary.entries {
        if e.is_dir {
            let _ = writeln!(out, "{:>10}  {}/", "dir", e.name.trim_end_matches('/'));
        } else {
            let _ = writeln!(
                out,
                "{:>10}  {}",
                bib_engine::format_bytes(e.uncompressed_size),
                e.name
            );
        }
    }
    if summary.truncated {
        let _ = writeln!(
            out,
            "\n… showing first {} of {} entries",
            summary.entries.len(),
            summary.total_entries
        );
    }
    out
}

fn format_sqlite_preview(res: &bib_carver::sqlite_carve::SqliteCarveResult) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "SQLite 3 database · {} byte pages · {} tables · {} deleted rows recovered\n",
        res.page_size,
        res.tables.len(),
        res.records.len()
    );
    if !res.tables.is_empty() {
        let _ = writeln!(out, "Tables:");
        for t in res.tables.iter().take(30) {
            let _ = writeln!(out, "  {} ({})", t.name, t.columns.join(", "));
        }
        let _ = writeln!(out);
    }
    if res.records.is_empty() {
        let _ = writeln!(
            out,
            "No deleted rows found in freeblocks or freelist pages."
        );
    } else {
        let _ = writeln!(out, "Recovered deleted rows:");
        for r in &res.records {
            let vals: Vec<String> = r.values.iter().map(format_sqlite_value).collect();
            let rowid = r.rowid.map(|id| format!(" rowid={id}")).unwrap_or_default();
            let _ = writeln!(
                out,
                "  [{} · page {}{rowid}] {}",
                r.table_name,
                r.page_num,
                vals.join(" | ")
            );
        }
        if res.truncated {
            let _ = writeln!(
                out,
                "\n… showing first {} recovered rows",
                res.records.len()
            );
        }
    }
    out
}

impl Backend {
    /// A backend keeping its working session files in `work_dir`.
    pub fn new(work_dir: PathBuf, sink: Arc<dyn EventSink>) -> Self {
        Self::build(work_dir, sink, false)
    }

    /// A backend configured for pull-based entry paging (`get_entries_page`), avoiding
    /// unbounded IPC event floods when scanning large drives in the desktop webview.
    pub fn new_pull_mode(work_dir: PathBuf, sink: Arc<dyn EventSink>) -> Self {
        Self::build(work_dir, sink, true)
    }

    fn build(work_dir: PathBuf, sink: Arc<dyn EventSink>, pull_mode: bool) -> Self {
        let _ = std::fs::create_dir_all(&work_dir);
        purge_stale_sessions(&work_dir, Duration::from_secs(3 * 24 * 3600));
        Self {
            inner: Arc::new(Inner {
                registry: bib_engine::default_registry(),
                work_dir,
                sink,
                helper: crate::elevation::HelperManager::new(),
                pull_mode,
                images: Mutex::new(Vec::new()),
                physical: Mutex::new(Vec::new()),
                smart_cache: Mutex::new(HashMap::new()),
                unlocked: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                jobs: Mutex::new(HashMap::new()),
                raw_thumb_cache: Mutex::new(Vec::new()),
                preview_bytes_cache: Mutex::new(Vec::new()),
                io_priority: Arc::new(IoPriority::default()),
                seq: AtomicU64::new(1),
                job_delay: Duration::from_millis(400),
            }),
        }
    }

    /// Cancels all active jobs/scans and shuts down the privileged helper (called on app exit).
    pub fn shutdown(&self) {
        let sessions: Vec<Arc<ScanHandle>> = lock(&self.inner.sessions).values().cloned().collect();
        for h in sessions {
            h.cancel_requested.store(true, Ordering::Relaxed);
            lock(&h.stop).store(true, Ordering::Relaxed);
        }
        for flag in lock(&self.inner.jobs).values() {
            flag.store(true, Ordering::Relaxed);
        }
        self.inner.helper.shutdown();
    }

    /// Closes a scan session in the backend (cancelling if still running) so SQLite
    /// connections, cached entries, and raw-device handles are freed promptly.
    pub fn close_session(&self, session_id: &str) -> BridgeResult<()> {
        if let Some(h) = lock(&self.inner.sessions).remove(session_id) {
            h.cancel_requested.store(true, Ordering::Relaxed);
            h.pause_requested.store(false, Ordering::Relaxed);
            lock(&h.stop).store(true, Ordering::Relaxed);
            h.main.reset();
            for v in lock(&h.views).values() {
                v.reset();
            }
            lock(&self.inner.raw_thumb_cache).retain(|((sid, _), _)| sid != session_id);
            lock(&self.inner.preview_bytes_cache).retain(|((sid, _), _)| sid != session_id);
        }
        Ok(())
    }

    fn open_source(&self, path: &Path) -> BridgeResult<Source> {
        open_source_inner(&self.inner, path)
    }

    /// Recovery and imaging jobs wait this long before starting, so the UI can subscribe
    /// to their progress events first (default 400 ms).
    pub fn with_job_delay(self, delay: Duration) -> Self {
        let inner = Arc::try_unwrap(self.inner)
            .map(|mut i| {
                i.job_delay = delay;
                Arc::new(i)
            })
            .unwrap_or_else(|arc| arc);
        Self { inner }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{:x}{n:x}", now_ms())
    }

    fn handle(&self, session_id: &str) -> BridgeResult<Arc<ScanHandle>> {
        lock(&self.inner.sessions)
            .get(session_id)
            .cloned()
            .ok_or_else(|| BridgeError::NotFound("That scan is no longer open.".into()))
    }

    fn emit_progress(&self, h: &ScanHandle, force: bool) {
        {
            let mut live = lock(&h.live);
            if !force && live.last_emit.is_some_and(|t| t.elapsed() < PROGRESS_EVERY) {
                return;
            }
            live.last_emit = Some(Instant::now());
        }
        let session = h.snapshot();
        self.inner.sink.scan_event(
            &h.id,
            &ScanEvent::Progress {
                session: Box::new(session),
            },
        );
    }

    /* ------------------------------- sources ------------------------------- */

    fn refresh_physical(&self) -> Vec<DeviceDescriptor> {
        let list = bib_engine::list_devices().unwrap_or_default();
        *lock(&self.inner.physical) = list.clone();
        list
    }

    fn physical_cached(&self) -> Vec<DeviceDescriptor> {
        let cached = lock(&self.inner.physical).clone();
        if cached.is_empty() {
            self.refresh_physical()
        } else {
            cached
        }
    }

    fn image_devices(&self) -> Vec<DeviceInfo> {
        let unlocked = lock(&self.inner.unlocked).clone();
        let is_unlocked = |pid: &str| unlocked.contains_key(pid);
        lock(&self.inner.images)
            .iter()
            .map(|i| convert::image_device(&i.id, &i.info, &is_unlocked))
            .collect()
    }

    fn smart_for_devices(&self, devices: &[DeviceDescriptor]) -> HashMap<String, SmartHealth> {
        const SMART_TTL: Duration = Duration::from_secs(60);
        let mut results = HashMap::new();
        let mut to_query = Vec::new();
        {
            let cache = lock(&self.inner.smart_cache);
            for d in devices {
                if matches!(d.bus_type, bib_io::BusType::Virtual | bib_io::BusType::Image) {
                    continue;
                }
                if let Some((at, health)) = cache.get(&d.path) {
                    if at.elapsed() < SMART_TTL {
                        results.insert(d.path.clone(), health.clone());
                        continue;
                    }
                }
                to_query.push(d.path.clone());
            }
        }
        if !to_query.is_empty() {
            let fetched: Vec<(String, SmartHealth)> = std::thread::scope(|s| {
                let handles: Vec<_> = to_query
                    .iter()
                    .map(|path| s.spawn(move || (path.clone(), read_smart_health(path))))
                    .collect();
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            let now = Instant::now();
            let mut cache = lock(&self.inner.smart_cache);
            for (path, health) in fetched {
                cache.insert(path.clone(), (now, health.clone()));
                results.insert(path, health);
            }
        }
        results
    }

    /// Physical drives (from the operating system) and every opened disk image.
    pub fn list_devices(&self) -> BridgeResult<Vec<DeviceInfo>> {
        let unlocked = lock(&self.inner.unlocked).clone();
        let physical = self.refresh_physical();
        let smart = self.smart_for_devices(&physical);
        let mut out: Vec<DeviceInfo> = physical
            .iter()
            .map(|d| convert::physical_device(d, smart.get(&d.path)))
            .collect();
        for d in &mut out {
            for p in &mut d.partitions {
                if let Some(e) = p.encryption.as_mut() {
                    if unlocked.contains_key(&p.id) {
                        e.locked = false;
                    }
                }
            }
        }
        out.extend(self.image_devices());
        // External physical drives first (most common recovery target), then internal
        // drives (startup disk last), then user-opened disk images, then OS virtual images.
        out.sort_by_key(|d| match (d.media, d.image_path.is_some(), d.is_internal, d.is_system) {
            (MediaKind::Image, true, _, _) => 3u8,
            (MediaKind::Image, false, _, _) => 4u8,
            (_, _, false, _) => 0u8,
            (_, _, true, false) => 1u8,
            (_, _, true, true) => 2u8,
        });
        Ok(out)
    }

    /// Opens a disk image read-only and probes every partition with every driver.
    pub fn open_disk_image(&self, path: &str) -> BridgeResult<DeviceInfo> {
        let p = absolute(path)?;
        if !p.is_file() {
            return Err(BridgeError::InvalidInput(format!(
                "“{path}” isn't a disk image file."
            )));
        }
        self.register_image(&p)
    }

    fn register_image(&self, p: &Path) -> BridgeResult<DeviceInfo> {
        let canonical = std::fs::canonicalize(p)?;
        let info = bib_engine::open_source_with(&canonical, &self.inner.registry)?;
        let id = format!("img-{:016x}", fnv64(&canonical.to_string_lossy()));
        {
            let mut images = lock(&self.inner.images);
            images.retain(|i| i.id != id);
            images.push(OpenedImage {
                id: id.clone(),
                path: canonical,
                info,
            });
        }
        self.image_devices()
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| BridgeError::NotFound("The disk image disappeared.".into()))
    }

    /// The path to open for `device_id` and whether it is an image file.
    fn device_path(&self, device_id: &str) -> BridgeResult<(PathBuf, bool)> {
        if let Some(i) = lock(&self.inner.images).iter().find(|i| i.id == device_id) {
            return Ok((i.path.clone(), true));
        }
        let find = |list: &[DeviceDescriptor]| {
            list.iter()
                .find(|d| d.id == device_id)
                .map(|d| PathBuf::from(&d.path))
        };
        find(&self.physical_cached())
            .or_else(|| find(&self.refresh_physical()))
            .map(|p| (p, false))
            .ok_or_else(|| BridgeError::NotFound("That drive is no longer connected.".into()))
    }

    /// Cached metadata for `device_id` (no OS re-enumeration).
    fn device_info_cached(&self, device_id: &str) -> Option<DeviceInfo> {
        if let Some(img) = self.image_devices().into_iter().find(|d| d.id == device_id) {
            return Some(img);
        }
        let desc = self
            .physical_cached()
            .into_iter()
            .find(|d| d.id == device_id)?;
        let smart = lock(&self.inner.smart_cache)
            .get(&desc.path)
            .map(|(_, h)| h.clone());
        Some(convert::physical_device(&desc, smart.as_ref()))
    }

    /// Unlocks an encrypted volume with a password or recovery key. The secret is kept
    /// in memory for this run only, to scan and read the volume.
    pub fn unlock_volume(&self, req: UnlockRequest) -> BridgeResult<Vec<DeviceInfo>> {
        let (device_id, part) = split_partition_id(&req.partition_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown volume.".into()))?;
        let (path, _) = self.device_path(device_id)?;
        let source = self.open_source(&path)?;
        let target = source.target(part)?;
        let (_, mut fs) = self
            .inner
            .registry
            .open_best(Arc::clone(&target.device))
            .map_err(|e| BridgeError::Unsupported(format!("This volume can't be opened: {e}")))?;
        if !fs.info().encrypted {
            return Err(BridgeError::InvalidInput(
                "This volume isn't encrypted.".into(),
            ));
        }
        let creds = match req.method {
            UnlockMethod::Password => UnlockCredentials {
                password: Some(req.secret),
                recovery_key: None,
            },
            UnlockMethod::RecoveryKey => UnlockCredentials {
                password: None,
                recovery_key: Some(req.secret),
            },
        };
        fs.unlock(&creds).map_err(bib_engine::EngineError::from)?;
        lock(&self.inner.unlocked).insert(req.partition_id.clone(), creds.clone());
        // Scans of this volume can now read contents too.
        for h in lock(&self.inner.sessions).values() {
            if h.partition_id.as_deref() == Some(req.partition_id.as_str()) {
                *lock(&h.creds) = Some(creds.clone());
                h.main.reset();
                for v in lock(&h.views).values() {
                    v.reset();
                }
            }
        }
        self.list_devices()
    }

    /* ------------------------------- scanning ------------------------------ */

    /// Starts a scan on its own thread and returns its initial state. Progress and
    /// entries stream through the [`EventSink`] (or via `get_entries_page` in pull mode).
    pub fn start_scan(&self, req: StartScanRequest) -> BridgeResult<crate::models::ScanSession> {
        // Prevent duplicate concurrent scans of the exact same drive/partition.
        if let Some(existing) = lock(&self.inner.sessions)
            .values()
            .find(|h| {
                h.device_id == req.device_id
                    && h.partition_id == req.partition_id
                    && matches!(lock(&h.live).state, ScanState::Running | ScanState::Paused)
            })
            .cloned()
        {
            return Ok(existing.snapshot());
        }

        let (path, is_image) = self.device_path(&req.device_id)?;
        let part = match &req.partition_id {
            Some(pid) => {
                let (dev, n) = split_partition_id(pid)
                    .filter(|(d, _)| *d == req.device_id)
                    .ok_or_else(|| BridgeError::InvalidInput("Unknown partition.".into()))?;
                debug_assert_eq!(dev, req.device_id);
                n
            }
            None => None,
        };
        // Fail fast on permissions or missing partition without running slow drive
        // enumeration or synchronous APFS checkpoint walks on the UI-blocking thread.
        let source = self.open_source(&path)?;
        let target = source.target(part)?;
        let target_len = target.spec.len_bytes;
        let device = self.device_info_cached(&req.device_id);
        let partition = device
            .as_ref()
            .zip(req.partition_id.as_ref())
            .and_then(|(d, pid)| d.partitions.iter().find(|p| &p.id == pid).cloned());
        let fs = partition
            .as_ref()
            .map(|p| p.fs)
            .or_else(|| {
                is_image
                    .then(|| self.inner.registry.best_match(target.device.as_ref()))
                    .flatten()
                    .map(|m| convert::fs_kind(m.result.kind))
            })
            .unwrap_or(FilesystemKind::Unknown);
        let has_fs = fs != FilesystemKind::Unknown
            || self
                .inner
                .registry
                .best_match(target.device.as_ref())
                .is_some();
        let engine_mode = match (req.mode, has_fs) {
            (ScanMode::Quick, true) => bib_engine::ScanMode::FastOnly,
            (ScanMode::Quick, false) => bib_engine::ScanMode::CarveOnly,
            (ScanMode::Deep, _) => bib_engine::ScanMode::FullWithCarve,
        };
        let device_name = device
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| display_name(&path));
        let source_label = match &partition {
            Some(p) => format!("{} on {device_name}", p.name),
            None => device_name,
        };
        let id = self.next_id("scan");
        let session_path = self.inner.work_dir.join(format!("{id}.bibscan"));
        let creds = req
            .partition_id
            .as_ref()
            .and_then(|p| lock(&self.inner.unlocked).get(p).cloned());
        let h = Arc::new(ScanHandle {
            id: id.clone(),
            device_id: req.device_id.clone(),
            partition_id: req.partition_id.clone(),
            source_path: path,
            target: match part {
                Some(n) => TargetChoice::Partition(n),
                None => TargetChoice::WholeDevice,
            },
            source_label,
            mode: req.mode,
            engine_mode,
            creds: Mutex::new(creds),
            main: Arc::new(View::new(None, session_path)),
            views: Mutex::new(BTreeMap::new()),
            active: Mutex::new(None),
            stop: Mutex::new(Arc::new(AtomicBool::new(false))),
            pause_requested: AtomicBool::new(false),
            cancel_requested: AtomicBool::new(false),
            live: Mutex::new(Live::new(fs, target_len)),
            worker: Mutex::new(None),
        });
        drop(source);
        lock(&self.inner.sessions).insert(id, Arc::clone(&h));
        self.spawn_worker(&h);
        Ok(h.snapshot())
    }

    fn spawn_worker(&self, h: &Arc<ScanHandle>) {
        let me = self.clone();
        let handle = Arc::clone(h);
        let t = std::thread::Builder::new()
            .name(format!("bib-scan-{}", h.id))
            .spawn(move || me.run_scan(&handle));
        if let Ok(t) = t {
            *lock(&h.worker) = Some(t);
        }
    }

    fn run_scan(&self, h: &Arc<ScanHandle>) {
        let stop = Arc::clone(&lock(&h.stop));
        {
            let mut live = lock(&h.live);
            live.state = ScanState::Running;
            live.finished_ms = None;
            let done = live.bytes_done;
            live.reset_rate(done);
        }
        self.emit_progress(h, true);
        let result = self.scan_pass(h, &stop);
        match result {
            Ok(status) => match status {
                ScanStatus::Cancelled if h.pause_requested.load(Ordering::Relaxed) => {
                    lock(&h.live).state = ScanState::Paused;
                    self.emit_progress(h, true);
                }
                ScanStatus::Cancelled => self.finalize(h, ScanState::Cancelled),
                ScanStatus::Failed => self.finalize(h, ScanState::Failed),
                ScanStatus::Completed | ScanStatus::Running => self.finalize(h, ScanState::Done),
            },
            Err(e) => {
                {
                    let mut live = lock(&h.live);
                    live.state = ScanState::Failed;
                    live.error = Some(e.to_string());
                    live.finished_ms = Some(now_ms());
                }
                self.emit_progress(h, true);
            }
        }
    }

    /// One run of the engine scanner over the main session.
    fn scan_pass(&self, h: &Arc<ScanHandle>, stop: &Arc<AtomicBool>) -> BridgeResult<ScanStatus> {
        // Wrap the background scan's block device so interactive previews and recovery
        // preempt sequential scan sweeps cleanly instead of queuing behind them.
        let gate = Arc::clone(&self.inner.io_priority);
        let source = self
            .open_source(&h.source_path)?
            .map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate)));
        // Discover history points (checkpoints/snapshots/journal) in the background so
        // clicking Scan returns immediately without blocking the UI thread.
        if lock(&h.live).history.is_empty() {
            let target = match h.target {
                TargetChoice::Partition(n) => source.target(Some(n)).ok(),
                TargetChoice::WholeDevice => source.target(None).ok(),
                TargetChoice::Auto => source
                    .auto_target(&self.inner.registry)
                    .ok()
                    .map(|(t, _)| t),
            };
            if let Some(target) = target {
                let history: Vec<EngineHistory> = self
                    .inner
                    .registry
                    .best_match(target.device.as_ref())
                    .and_then(|m| m.driver.open(Arc::clone(&target.device)).ok())
                    .and_then(|fs| {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            fs.history_points()
                        }))
                        .ok()
                        .and_then(Result::ok)
                    })
                    .unwrap_or_default();
                if !history.is_empty() {
                    {
                        let mut live = lock(&h.live);
                        live.counts.checkpoints = history.len() as u64;
                        live.history = history;
                    }
                    self.emit_progress(h, true);
                }
            }
        }
        let mut session = EngineSession::open_or_create(&h.main.path)?;
        let reader = EngineSession::open(&h.main.path)?;
        let config = ScanConfig {
            target: h.target,
            mode: h.engine_mode,
            credentials: h.creds(),
            history_id: None,
            stop_flag: Arc::clone(stop),
            carve_text: false,
            skip_live_extents: true,
            ..ScanConfig::default()
        };
        let scanner = Scanner::new(self.inner.registry.clone());
        let summary = scanner.run(&source, &config, &mut session, &mut |ev| {
            self.on_engine_event(h, &reader, ev)
        })?;
        let bad = source.unreadable_sectors();
        if !bad.is_empty() {
            let mut live = lock(&h.live);
            let offset = live.vol.map_or(0, |v| v.target_offset);
            for s in bad {
                if let Some(i) = s.checked_sub(offset).and_then(|o| live.bucket(o)) {
                    if let Some(d) = live.damaged.get_mut(i) {
                        *d = d.saturating_add(1);
                    }
                }
            }
        }
        if let Some(e) = &summary.error {
            lock(&h.live).error = Some(e.clone());
        }
        Ok(summary.status)
    }

    fn on_engine_event(&self, h: &ScanHandle, reader: &EngineSession, ev: EngineEvent) {
        match ev {
            EngineEvent::Started(s) => {
                {
                    let mut live = lock(&h.live);
                    let kind = s.filesystem.as_ref().map_or(EngineFs::Raw, |f| f.kind);
                    live.vol = Some(VolumeCtx {
                        fs: kind,
                        target_offset: s.target.offset_bytes,
                    });
                    if kind != EngineFs::Raw {
                        live.fs = convert::fs_kind(kind);
                    }
                    live.bytes_total = s.target.len_bytes;
                    if s.resumed {
                        live.bytes_done = s.carve_from.unwrap_or(0);
                    }
                    (live.phase, live.phase_label) = if s.metadata {
                        (PhaseKey::Metadata, "Reading file-system metadata".into())
                    } else {
                        (PhaseKey::Carving, "Searching for files by signature".into())
                    };
                }
                self.emit_progress(h, true);
            }
            EngineEvent::PhaseChanged { phase } => {
                {
                    let mut live = lock(&h.live);
                    let next_key = phase_key(&phase);
                    if next_key != live.phase {
                        live.phase = next_key;
                        // Reset byte/rate tracking when starting a new block-sweep phase
                        // so elapsed time from an earlier phase does not skew MB/s or ETA.
                        if next_key == PhaseKey::Carving {
                            // The (fused) carving sweep continues from the resume point
                            // reported by `Started`, so keep it.
                            let at = live.bytes_done;
                            live.reset_rate(at);
                        } else if next_key == PhaseKey::Metadata && phase.contains("scanning") {
                            live.reset_rate(0);
                        }
                    }
                    live.phase_label = capitalize(&phase);
                }
                self.emit_progress(h, true);
            }
            EngineEvent::Progress(p) => {
                {
                    let mut live = lock(&h.live);
                    let carving = p.phase == "carving";
                    if carving && live.phase != PhaseKey::Carving {
                        live.phase = PhaseKey::Carving;
                        live.phase_label = "Searching free space for files by signature".into();
                        live.reset_rate(p.bytes_done);
                    }
                    if carving {
                        let prev = live.bytes_done;
                        live.set_bytes(p.bytes_done.max(prev));
                    } else if p.bytes_total > 0 {
                        // A byte-tracked metadata sweep (e.g. APFS orphaned metadata).
                        let f = p.bytes_done as f64 / p.bytes_total as f64;
                        let done = (f.clamp(0.0, 1.0) * live.bytes_total as f64) as u64;
                        let prev = live.bytes_done;
                        live.set_bytes(done.max(prev));
                    }
                }
                self.emit_progress(h, false);
            }
            EngineEvent::EntriesBatch(batch) | EngineEvent::CarvedBatch(batch) => {
                if self.inner.pull_mode {
                    // In pull mode (desktop webview), update lightweight counters and emit
                    // only throttled Progress events; the UI pulls pages on demand via
                    // `get_entries_page` with natural backpressure and zero IPC queue bloat.
                    let mut live = lock(&h.live);
                    let empty = EntryDetails::default();
                    for e in &batch {
                        live.count(e, &empty);
                    }
                    drop(live);
                    self.emit_progress(h, false);
                    return;
                }
                let ids: Vec<i64> = batch.iter().map(|e| e.id).collect();
                let Ok(rows) = reader.entries_by_ids(&ids) else {
                    return;
                };
                let entries = {
                    let mut live = lock(&h.live);
                    let vol = live.vol.unwrap_or(VolumeCtx {
                        fs: EngineFs::Raw,
                        target_offset: 0,
                    });
                    let mut out = Vec::with_capacity(rows.len());
                    for (e, d) in &rows {
                        if convert::is_hidden_duplicate(e, d) {
                            continue;
                        }
                        live.count(e, d);
                        let parent = e
                            .parent_id
                            .and_then(|p| live.inode_of.get(&p).copied())
                            .unwrap_or(0);
                        out.push(fs_entry(e, d, vol, None, parent));
                    }
                    out
                };
                if !entries.is_empty() {
                    self.inner.sink.scan_event(
                        &h.id,
                        &ScanEvent::Entries {
                            session_id: h.id.clone(),
                            entries,
                        },
                    );
                }
                self.emit_progress(h, false);
            }
            EngineEvent::HistoryPoints(points) => {
                {
                    let mut live = lock(&h.live);
                    for p in points {
                        if !live.history.iter().any(|x| x.id == p.id) {
                            live.history.push(p);
                        }
                    }
                    live.history.sort_by_key(|p| p.sequence);
                    live.counts.checkpoints = live.history.len() as u64;
                }
                self.emit_progress(h, true);
            }
            EngineEvent::Warning(w) => {
                let mut live = lock(&h.live);
                if live.warnings.len() < 200 {
                    live.warnings.push(w);
                }
            }
            EngineEvent::Completed(_) => {}
        }
    }

    /// After a scan pass: cross-tier deduplication, content verification (TRIM), exact
    /// counts, and a `reset` event with the clean entry list.
    fn finalize(&self, h: &Arc<ScanHandle>, state: ScanState) {
        {
            let mut live = lock(&h.live);
            live.phase = PhaseKey::Finalizing;
            live.phase_label = "Checking file contents and removing duplicates".into();
        }
        self.emit_progress(h, true);
        let creds = h.creds();
        match EngineSession::open(&h.main.path)
            .map_err(BridgeError::from)
            .and_then(|s| open_recovery_ctx(&self.inner, s, creds.as_ref()))
        {
            Ok(ctx) => {
                let _ = deduplicate(&ctx);
                let cancel = || h.cancel_requested.load(Ordering::Relaxed);
                let _ = bib_engine::verify::verify_deleted(&ctx, VERIFY_LIMIT, &cancel);
                ctx.session().checkpoint_wal();
            }
            Err(_) => {
                if let Ok(s) = EngineSession::open(&h.main.path) {
                    let _ = deduplicate_session(&s);
                    s.checkpoint_wal();
                }
            }
        }
        self.refresh_from_db(h);
        if lock(&h.active).is_none() {
            let entries = if self.inner.pull_mode {
                Vec::new()
            } else {
                self.view_entries(h, &h.main).unwrap_or_default()
            };
            self.inner.sink.scan_event(
                &h.id,
                &ScanEvent::Reset {
                    session_id: h.id.clone(),
                    entries,
                },
            );
        }
        {
            let mut live = lock(&h.live);
            live.state = state;
            live.phase_label = match state {
                ScanState::Done => "Scan complete".into(),
                ScanState::Cancelled => "Scan stopped".into(),
                _ => "Scan stopped by an error".into(),
            };
            if state == ScanState::Done {
                live.bytes_done = live.bytes_total;
            }
            live.eta = None;
            live.finished_ms = Some(now_ms());
        }
        self.emit_progress(h, true);
        // A very short scan can finish before the UI subscribed: say it once more.
        let me = self.clone();
        let late = Arc::clone(h);
        let _ = std::thread::Builder::new()
            .name("bib-scan-final".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                if lock(&late.live).state == state {
                    me.emit_progress(&late, true);
                }
            });
    }

    /// Recomputes counters, the carved summary, history and the sector map from the
    /// session database (deduplicated view) in bounded pages instead of buffering the
    /// entire session in memory.
    fn refresh_from_db(&self, h: &ScanHandle) {
        let creds = h.creds();
        let meta = h
            .main
            .with_session(&self.inner, creds.as_ref(), |s| {
                Ok((s.history_points()?, s.volume()?, s.scan_meta()?))
            })
            .ok();
        {
            let mut live = lock(&h.live);
            if let Some((history, volume, meta)) = meta {
                if !history.is_empty() {
                    live.history = history;
                }
                if let Some(m) = &meta {
                    live.bytes_total = m.target.len_bytes;
                    live.vol = Some(VolumeCtx {
                        fs: volume.as_ref().map_or(EngineFs::Raw, |v| v.kind),
                        target_offset: m.target.offset_bytes,
                    });
                }
                if let Some(v) = volume {
                    live.fs = convert::fs_kind(v.kind);
                }
            }
            live.reset_counts();
        }
        let _ = h.main.with_session(&self.inner, creds.as_ref(), |s| {
            let mut after = 0i64;
            loop {
                let page = s.entries_after(after, 5000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                let mut live = lock(&h.live);
                for (e, d) in &page {
                    if !convert::is_hidden_duplicate(e, d) {
                        live.count(e, d);
                    }
                }
            }
            Ok(())
        });
    }

    fn view_rows(
        &self,
        h: &ScanHandle,
        view: &View,
    ) -> BridgeResult<Vec<(SessionEntry, EntryDetails)>> {
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            let mut out = Vec::new();
            let mut after = 0i64;
            loop {
                let page = s.entries_after(after, 5000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                out.extend(page);
            }
            Ok(out)
        })
    }

    fn view_vol(&self, h: &ScanHandle, view: &View) -> VolumeCtx {
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            let meta = s.scan_meta()?;
            Ok(VolumeCtx {
                fs: s.volume()?.map_or(EngineFs::Raw, |v| v.kind),
                target_offset: meta.map_or(0, |m| m.target.offset_bytes),
            })
        })
        .unwrap_or(VolumeCtx {
            fs: EngineFs::Raw,
            target_offset: 0,
        })
    }

    /// The deduplicated entry list of a view.
    fn view_entries(&self, h: &ScanHandle, view: &View) -> BridgeResult<Vec<FsEntry>> {
        let rows = self.view_rows(h, view)?;
        let vol = self.view_vol(h, view);
        let inode_of: HashMap<i64, u64> = rows
            .iter()
            .filter_map(|(e, d)| {
                d.fs_meta
                    .get("inode")
                    .and_then(serde_json::Value::as_u64)
                    .map(|i| (e.id, i))
            })
            .collect();
        Ok(rows
            .iter()
            .filter(|(e, d)| !convert::is_hidden_duplicate(e, d))
            .map(|(e, d)| {
                let parent = e
                    .parent_id
                    .and_then(|p| inode_of.get(&p).copied())
                    .unwrap_or(0);
                fs_entry(e, d, vol, view.xid, parent)
            })
            .collect())
    }

    /// Pauses a running scan at its next checkpoint (it can be resumed).
    pub fn pause_scan(&self, session_id: &str) -> BridgeResult<()> {
        let h = self.handle(session_id)?;
        if lock(&h.live).state != ScanState::Running {
            return Err(BridgeError::InvalidInput("This scan isn't running.".into()));
        }
        h.pause_requested.store(true, Ordering::Relaxed);
        lock(&h.stop).store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Continues a paused scan where it stopped.
    pub fn resume_scan(&self, session_id: &str) -> BridgeResult<()> {
        let h = self.handle(session_id)?;
        if let Some(t) = lock(&h.worker).take() {
            let _ = t.join();
        }
        if lock(&h.live).state != ScanState::Paused {
            return Err(BridgeError::InvalidInput("This scan isn't paused.".into()));
        }
        if !bib_engine::devices::is_raw_device_path(&h.source_path) && !h.source_path.exists() {
            return Err(BridgeError::NotFound(format!(
                "{} isn't available. Connect the drive or put the disk image back to continue.",
                h.source_path.display()
            )));
        }
        *lock(&h.stop) = Arc::new(AtomicBool::new(false));
        h.pause_requested.store(false, Ordering::Relaxed);
        h.cancel_requested.store(false, Ordering::Relaxed);
        self.spawn_worker(&h);
        Ok(())
    }

    /// Stops a scan for good; what it found stays browsable.
    pub fn cancel_scan(&self, session_id: &str) -> BridgeResult<()> {
        let h = self.handle(session_id)?;
        let state = lock(&h.live).state;
        match state {
            ScanState::Running => {
                h.cancel_requested.store(true, Ordering::Relaxed);
                h.pause_requested.store(false, Ordering::Relaxed);
                lock(&h.stop).store(true, Ordering::Relaxed);
            }
            ScanState::Paused => {
                {
                    let mut live = lock(&h.live);
                    live.state = ScanState::Cancelled;
                    live.finished_ms = Some(now_ms());
                }
                self.emit_progress(&h, true);
            }
            _ => {}
        }
        Ok(())
    }

    /// Blocks until the scan leaves the running state (or `timeout`); for tests and
    /// the CLI-style callers.
    pub fn wait_for_scan(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> BridgeResult<crate::models::ScanSession> {
        let h = self.handle(session_id)?;
        let start = Instant::now();
        loop {
            // Finalizing happens while the state is still `running`.
            let finished = lock(&h.live).state != ScanState::Running;
            if finished || start.elapsed() > timeout {
                return Ok(h.snapshot());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The current state of a scan.
    pub fn session(&self, session_id: &str) -> BridgeResult<crate::models::ScanSession> {
        Ok(self.handle(session_id)?.snapshot())
    }

    /// Writes a standalone copy of the scan to `path` (a `.bibscan` file).
    pub fn save_session(&self, session_id: &str, path: &str) -> BridgeResult<()> {
        let dest = absolute(path)?;
        let h = self.handle(session_id)?;
        let same = std::fs::canonicalize(&dest)
            .ok()
            .zip(std::fs::canonicalize(&h.main.path).ok())
            .is_some_and(|(a, b)| a == b);
        if !same {
            if dest.exists() {
                if !EngineSession::is_session_file(&dest) {
                    return Err(BridgeError::InvalidInput(format!(
                        "“{}” already exists and isn't a BringItBack scan; choose another name.",
                        display_name(&dest)
                    )));
                }
                // The save dialog already asked before replacing it.
                std::fs::remove_file(&dest)?;
            }
            let creds = h.creds();
            h.main
                .with_session(&self.inner, creds.as_ref(), |s| Ok(s.save_copy(&dest)?))?;
        }
        lock(&h.live).saved_path = Some(dest.to_string_lossy().into_owned());
        self.emit_progress(&h, true);
        Ok(())
    }

    /// Reopens a saved `.bibscan` session. Its disk image is reopened too when it still
    /// exists, so previews and recovery work; a paused or interrupted scan can resume.
    pub fn load_session(&self, path: &str) -> BridgeResult<crate::models::ScanSession> {
        let p = absolute(path)?;
        if !EngineSession::is_session_file(&p) {
            return Err(BridgeError::InvalidInput(format!(
                "“{}” isn't a BringItBack scan.",
                display_name(&p)
            )));
        }
        let canonical = std::fs::canonicalize(&p)?;
        if let Some(h) = lock(&self.inner.sessions)
            .values()
            .find(|h| std::fs::canonicalize(&h.main.path).ok().as_ref() == Some(&canonical))
        {
            return Ok(h.snapshot());
        }
        let (meta, volume) = {
            let s = EngineSession::open(&canonical)?;
            let meta = s.scan_meta()?.ok_or_else(|| {
                BridgeError::InvalidInput("This scan file doesn't contain a scan yet.".into())
            })?;
            (meta, s.volume()?)
        };
        let source_path = PathBuf::from(&meta.source_path);
        let device_id = if source_path.is_file() {
            self.register_image(&source_path)
                .map(|d| d.id)
                .unwrap_or_else(|_| format!("missing:{}", meta.source_path))
        } else {
            self.physical_cached()
                .iter()
                .find(|d| d.path == meta.source_path)
                .map(|d| d.id.clone())
                .unwrap_or_else(|| format!("missing:{}", meta.source_path))
        };
        let pid = partition_id(&device_id, meta.target.partition);
        let device = self.device_info_cached(&device_id);
        let partition = device
            .as_ref()
            .and_then(|d| d.partitions.iter().find(|p| p.id == pid).cloned());
        let device_name = device
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| display_name(&source_path));
        let state = match meta.status {
            ScanStatus::Completed => ScanState::Done,
            ScanStatus::Failed => ScanState::Failed,
            ScanStatus::Cancelled | ScanStatus::Running => ScanState::Paused,
        };
        let fs = volume
            .as_ref()
            .map_or(FilesystemKind::Unknown, |v| convert::fs_kind(v.kind));
        let mut live = Live::new(fs, meta.target.len_bytes);
        live.state = state;
        live.phase = if state == ScanState::Done {
            PhaseKey::Finalizing
        } else {
            PhaseKey::Mount
        };
        live.phase_label = match state {
            ScanState::Done => "Scan complete".into(),
            ScanState::Paused => "Paused — resume to continue".into(),
            _ => "Scan stopped by an error".into(),
        };
        live.started_ms = meta.started_at;
        live.finished_ms = meta.finished_at;
        live.saved_path = Some(canonical.to_string_lossy().into_owned());
        live.bytes_done = if state == ScanState::Done {
            meta.target.len_bytes
        } else {
            meta.carve_checkpoint
        };
        let id = self.next_id("scan");
        let h = Arc::new(ScanHandle {
            id: id.clone(),
            device_id,
            partition_id: meta.target.partition.map(|_| pid.clone()),
            source_path,
            target: match meta.target.partition {
                Some(n) => TargetChoice::Partition(n),
                None => TargetChoice::WholeDevice,
            },
            source_label: match &partition {
                Some(p) => format!("{} on {device_name}", p.name),
                None => device_name,
            },
            mode: match meta.mode {
                bib_engine::ScanMode::FastOnly => ScanMode::Quick,
                _ => ScanMode::Deep,
            },
            engine_mode: meta.mode,
            creds: Mutex::new(lock(&self.inner.unlocked).get(&pid).cloned()),
            main: Arc::new(View::new(None, canonical)),
            views: Mutex::new(BTreeMap::new()),
            active: Mutex::new(None),
            stop: Mutex::new(Arc::new(AtomicBool::new(false))),
            pause_requested: AtomicBool::new(false),
            cancel_requested: AtomicBool::new(false),
            live: Mutex::new(live),
            worker: Mutex::new(None),
        });
        self.refresh_from_db(&h);
        lock(&self.inner.sessions).insert(id, Arc::clone(&h));
        Ok(h.snapshot())
    }

    /// Every entry of the visible tree (duplicates hidden).
    pub fn get_entries(&self, session_id: &str) -> BridgeResult<Vec<FsEntry>> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        self.view_entries(&h, &view)
    }

    /// One cursor-paged slice of entries from the active view (`id > after_id`, ordered by
    /// `id ASC`). Used by the desktop UI in pull mode so streaming never floods IPC memory.
    pub fn get_entries_page(
        &self,
        session_id: &str,
        after_id: i64,
        limit: u32,
    ) -> BridgeResult<EntriesPage> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        // Clamp below `bib_engine::session::MAX_PAGE` (10_000) so `lim + 1` is never
        // clamped down to `lim`, which would falsely report `has_more = false`.
        let lim = u64::from(limit.clamp(1, 9_999));
        let creds = h.creds();
        let mut rows = view.with_session(&self.inner, creds.as_ref(), |s| {
            Ok(s.entries_after(after_id, lim.saturating_add(1))?)
        })?;
        let has_more = rows.len() as u64 > lim;
        if has_more {
            rows.truncate(usize::try_from(lim).unwrap_or(9_999));
        }
        let next_cursor = rows.last().map(|(e, _)| e.id).unwrap_or(after_id);
        let vol = self.view_vol(&h, &view);
        let mut live = lock(&h.live);
        let mut entries = Vec::with_capacity(rows.len());
        for (e, d) in &rows {
            if let Some(inode) = d.fs_meta.get("inode").and_then(serde_json::Value::as_u64) {
                live.inode_of.insert(e.id, inode);
            }
            if convert::is_hidden_duplicate(e, d) {
                continue;
            }
            let parent = e
                .parent_id
                .and_then(|p| live.inode_of.get(&p).copied())
                .unwrap_or(0);
            entries.push(fs_entry(e, d, vol, view.xid, parent));
        }
        Ok(EntriesPage {
            entries,
            next_cursor,
            has_more,
        })
    }

    /// Every entry of the visible tree, duplicates included (the power-user view).
    pub fn get_all_entries(&self, session_id: &str) -> BridgeResult<Vec<FsEntry>> {
        let h = self.handle(session_id)?;
        let view = h.active_view();
        let vol = self.view_vol(&h, &view);
        Ok(self
            .view_rows(&h, &view)?
            .iter()
            .map(|(e, d)| fs_entry(e, d, vol, view.xid, 0))
            .collect())
    }

    /// Switches the visible tree to the state of history point `xid` (a checkpoint,
    /// snapshot, journal transaction or generation), scanning it on first use; `None`
    /// returns to the merged latest view.
    pub fn set_checkpoint(
        &self,
        session_id: &str,
        xid: Option<u64>,
    ) -> BridgeResult<crate::models::ScanSession> {
        let h = self.handle(session_id)?;
        let Some(x) = xid else {
            *lock(&h.active) = None;
            let entries = if self.inner.pull_mode {
                Vec::new()
            } else {
                self.view_entries(&h, &h.main)?
            };
            self.inner.sink.scan_event(
                &h.id,
                &ScanEvent::Reset {
                    session_id: h.id.clone(),
                    entries,
                },
            );
            return Ok(h.snapshot());
        };
        if lock(&h.live).state == ScanState::Running {
            return Err(BridgeError::Busy(
                "Wait for the scan to finish (or pause it) before opening a checkpoint.".into(),
            ));
        }
        let existing = lock(&h.views).get(&x).cloned();
        let view = match existing {
            Some(v) => v,
            None => self.scan_history_point(&h, x)?,
        };
        *lock(&h.active) = Some(x);
        let entries = if self.inner.pull_mode {
            Vec::new()
        } else {
            self.view_entries(&h, &view)?
        };
        self.inner.sink.scan_event(
            &h.id,
            &ScanEvent::Reset {
                session_id: h.id.clone(),
                entries,
            },
        );
        Ok(h.snapshot())
    }

    fn scan_history_point(&self, h: &Arc<ScanHandle>, xid: u64) -> BridgeResult<Arc<View>> {
        let point = lock(&h.live)
            .history
            .iter()
            .find(|p| p.sequence == xid)
            .cloned()
            .ok_or_else(|| BridgeError::NotFound(format!("This scan has no checkpoint {xid}.")))?;
        let path = self
            .inner
            .work_dir
            .join(format!("{}-x{xid}-{}.bibscan", h.id, now_ms()));
        let source = self.open_source(&h.source_path)?;
        let mut session = EngineSession::create(&path)?;
        let config = ScanConfig {
            target: h.target,
            mode: bib_engine::ScanMode::FastOnly,
            credentials: h.creds(),
            history_id: Some(point.id.clone()),
            stop_flag: Arc::new(AtomicBool::new(false)),
            carve_text: false,
            ..ScanConfig::default()
        };
        Scanner::new(self.inner.registry.clone()).run(
            &source,
            &config,
            &mut session,
            &mut |_| {},
        )?;
        drop(session);
        let view = Arc::new(View::new(Some(xid), path));
        // Files visible at this point that the merged view doesn't show as live, streamed
        // in pages to avoid doubling memory on large drives.
        let creds = h.creds();
        let mut live_paths: HashSet<String> = HashSet::new();
        h.main.with_session(&self.inner, creds.as_ref(), |s| {
            let mut after = 0i64;
            loop {
                let page = s.entries_after(after, 5000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                for (e, _) in page {
                    if !e.deleted {
                        live_paths.insert(e.path);
                    }
                }
            }
            Ok(())
        })?;
        let mut recoverable = 0u64;
        view.with_session(&self.inner, creds.as_ref(), |s| {
            let mut after = 0i64;
            loop {
                let page = s.entries_after(after, 5000)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = last.0.id;
                for (e, _) in &page {
                    if e.kind != EntryKind::Directory && !live_paths.contains(&e.path) {
                        recoverable += 1;
                    }
                }
            }
            Ok(())
        })?;
        lock(&h.live).view_recoverable.insert(xid, recoverable);
        lock(&h.views).insert(xid, Arc::clone(&view));
        Ok(view)
    }

    /* ------------------------------ inspection ----------------------------- */

    fn entry_view(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<(Arc<ScanHandle>, Arc<View>, i64)> {
        let h = self.handle(session_id)?;
        let (xid, id) = parse_entry_id(entry_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown file.".into()))?;
        let view = h.view_for(xid)?;
        Ok((h, view, id))
    }

    /// Returns a single entry by id (used by pop-out preview windows).
    pub fn get_entry(&self, session_id: &str, entry_id: &str) -> BridgeResult<FsEntry> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let parent = e
            .parent_id
            .and_then(|p| lock(&h.live).inode_of.get(&p).copied())
            .unwrap_or(0);
        Ok(fs_entry(&e, &d, vol, view.xid, parent))
    }

    fn cached_preview_slice(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
    ) -> Option<Vec<u8>> {
        let cache = lock(&self.inner.preview_bytes_cache);
        let (_, bytes) = cache
            .iter()
            .find(|((s, e), _)| s == session_id && e == entry_id)?;
        let start = usize::try_from(offset).ok()?;
        if start >= bytes.len() {
            return Some(Vec::new());
        }
        let end = start.saturating_add(len).min(bytes.len());
        bytes.get(start..end).map(|s| s.to_vec())
    }

    fn cache_preview_bytes(&self, session_id: &str, entry_id: &str, bytes: Vec<u8>) {
        let mut cache = lock(&self.inner.preview_bytes_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= PREVIEW_CACHE_MAX_ENTRIES {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), bytes));
    }

    /// Reads up to `len` bytes of an entry at `offset` (previews, the preview protocol).
    pub fn read_entry(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
    ) -> BridgeResult<Vec<u8>> {
        if let Some(hit) = self.cached_preview_slice(session_id, entry_id, offset, len) {
            return Ok(hit);
        }
        let _io = self.inner.io_priority.enter();
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            Ok(ctx.read_entry_range(id, offset, len)?)
        })
    }

    /// Size, MIME type and preview kind of an entry, for the preview protocol.
    pub fn stream_info(&self, session_id: &str, entry_id: &str) -> BridgeResult<StreamInfo> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        if e.kind != EntryKind::File {
            return Err(BridgeError::InvalidInput(
                "Only files can be streamed.".into(),
            ));
        }
        let is_raw_image = convert::is_camera_raw(e.extension.as_deref());
        Ok(StreamInfo {
            size: e.size,
            mime: if is_raw_image {
                "image/jpeg"
            } else {
                convert::mime_type(e.extension.as_deref())
            },
            preview: preview_kind(e.kind, e.extension.as_deref()),
            is_raw_image,
        })
    }

    /// Extracts the largest embedded JPEG preview from a camera RAW entry (cached so
    /// `get_preview` + `bib-preview://` don't parse the same RAW file twice).
    pub fn read_raw_preview_jpeg(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<Option<Vec<u8>>> {
        {
            let cache = lock(&self.inner.raw_thumb_cache);
            if let Some((_, bytes)) = cache
                .iter()
                .find(|((s, e), _)| s == session_id && e == entry_id)
            {
                return Ok(Some(bytes.clone()));
            }
        }
        let _io = self.inner.io_priority.enter();
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let extracted = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let e = ctx
                .session()
                .get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))?;
            if !convert::is_camera_raw(e.extension.as_deref()) {
                return Ok(None);
            }
            let reader = EntryReadAt::open(ctx, id)?;
            Ok(bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(|p| p.jpeg_bytes))
        })?;
        if let Some(ref bytes) = extracted {
            self.cache_raw_thumb(session_id, entry_id, bytes.clone());
        }
        Ok(extracted)
    }

    fn cache_raw_thumb(&self, session_id: &str, entry_id: &str, bytes: Vec<u8>) {
        const MAX_CACHED_RAW_THUMBS: usize = 8;
        let mut cache = lock(&self.inner.raw_thumb_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= MAX_CACHED_RAW_THUMBS {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), bytes));
    }

    /// What the preview pane shows for an entry. Media is streamed separately through
    /// the `bib-preview` protocol; text comes back inline.
    pub fn get_preview(&self, session_id: &str, entry_id: &str) -> BridgeResult<PreviewPayload> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let url = |kind: &str| format!("bib-preview:{kind}/{session_id}/{entry_id}");
        let entry = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        if entry.kind == EntryKind::Directory {
            return Ok(PreviewPayload::None {
                reason: "Folders don't have a preview. Open it to see what's inside.".into(),
            });
        }
        let ext = entry.extension.clone();
        let kind = preview_kind(entry.kind, ext.as_deref());
        let is_running = lock(&h.live).state == ScanState::Running;
        let _io = self.inner.io_priority.enter();
        let res = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            let status = match ctx.session().content_status(id)? {
                Some(s) => s,
                // Live files and signature-carved hits already passed header checks; avoid
                // an extra disk seek/read before reading the preview bytes.
                None if (!entry.deleted && is_running) || entry.carved.is_some() => {
                    EngineContentStatus::Verified
                }
                None => {
                    let s = verify_entry_content(ctx, &entry);
                    // Best-effort write: never block or fail a live preview if the
                    // background scanner currently holds the SQLite write lock.
                    if !is_running {
                        let _ = ctx.session().set_content_statuses(&[(id, s)]);
                    }
                    s
                }
            };
            Ok(self.build_preview(ctx, session_id, entry_id, &entry, kind, status, &url))
        });
        Ok(match res {
            Ok(p) => p,
            Err(BridgeError::Unsupported(m)) => PreviewPayload::None { reason: m },
            Err(e) => PreviewPayload::None {
                reason: format!("This file can't be read right now: {e}"),
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_preview(
        &self,
        ctx: &RecoveryContext,
        session_id: &str,
        entry_id: &str,
        e: &SessionEntry,
        kind: PreviewKind,
        status: EngineContentStatus,
        url: &dyn Fn(&str) -> String,
    ) -> PreviewPayload {
        let ext = e.extension.clone().unwrap_or_default();
        if status == EngineContentStatus::ZeroedTrim {
            return PreviewPayload::None {
                reason: "This file's blocks read back as zeros: the drive erased them after the \
                         file was deleted (TRIM). Its name and details are known, but its \
                         contents can't be recovered."
                    .into(),
            };
        }
        if e.size == 0 {
            return PreviewPayload::None {
                reason: "This file is empty.".into(),
            };
        }
        let read = |off: u64, len: usize| ctx.read_entry_range(e.id, off, len).ok();
        let head =
            |len: u64| read(0, usize::try_from(e.size.min(len)).unwrap_or(0)).unwrap_or_default();
        // Best-effort previews for photos and text: even when `HeaderMismatch` is flagged
        // (e.g. a misnamed image, a partially damaged photo, or text with a few stray bytes),
        // still attempt to preview if the bytes look decodable; the detail pane shows a
        // caution banner alongside the preview.
        if status == EngineContentStatus::HeaderMismatch
            && !matches!(kind, PreviewKind::None | PreviewKind::Image | PreviewKind::Text)
        {
            return PreviewPayload::None {
                reason: format!(
                    "The data where this file was no longer looks like a .{ext} file; its \
                     blocks were probably reused. Recovering it may give a damaged file."
                ),
            };
        }
        match kind {
            PreviewKind::Image => {
                if convert::is_camera_raw(Some(&ext)) {
                    if let Ok(reader) = EntryReadAt::open(ctx, e.id) {
                        if let Some(raw) =
                            bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20)
                        {
                            self.cache_raw_thumb(session_id, entry_id, raw.jpeg_bytes);
                            return PreviewPayload::Image {
                                url: url("file"),
                                width: raw.width.unwrap_or(0),
                                height: raw.height.unwrap_or(0),
                                format: format!("{} RAW", raw.source_format),
                                exif: None,
                                damaged_from_row: None,
                            };
                        }
                    }
                    return PreviewPayload::None {
                        reason: format!(
                            "No embedded JPEG preview was found in this .{} RAW file. Recover it to open it.",
                            ext.to_ascii_uppercase()
                        ),
                    };
                }
                // For small raster images (<= 4 MiB), read the whole file once and cache it
                // in RAM so `bib-preview://` serves `<img>` in <1ms without re-reading the disk.
                let h = if e.size <= PREVIEW_CACHE_MAX_BYTES {
                    let full = head(e.size);
                    if !full.is_empty() && full.len() as u64 == e.size {
                        self.cache_preview_bytes(session_id, entry_id, full.clone());
                    }
                    full
                } else {
                    head(256 * 1024)
                };
                let parsed = media::image_info(&h);
                // If the header failed verification AND we don't recognize any raster image
                // signature in the first 256 KiB, fall back cleanly instead of sending
                // garbage to `<img>`.
                if status == EngineContentStatus::HeaderMismatch
                    && parsed.is_none()
                    && media::sniff_image_mime(&h).is_none()
                {
                    return PreviewPayload::None {
                        reason: format!(
                            "The data where this file was no longer looks like a .{ext} image; its \
                             blocks were probably reused. You can still inspect raw bytes in Hex \
                             view or try recovering it."
                        ),
                    };
                }
                let (width, height, format) = parsed
                    .map(|(w, h, f)| (w, h, f.to_string()))
                    .unwrap_or((0, 0, ext.to_ascii_uppercase()));
                PreviewPayload::Image {
                    url: url("file"),
                    width,
                    height,
                    format,
                    exif: None,
                    damaged_from_row: None,
                }
            }
            PreviewKind::Text => {
                let h = head(MAX_TEXT_PREVIEW);
                if status == EngineContentStatus::HeaderMismatch {
                    let printable = h
                        .iter()
                        .filter(|&&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
                        .count();
                    if h.is_empty() || printable * 4 < h.len() * 3 {
                        return PreviewPayload::None {
                            reason: format!(
                                "The data where this file was no longer looks like a .{ext} text \
                                 file; its blocks were probably reused. Inspect it in Hex view or \
                                 recover it to check."
                            ),
                        };
                    }
                }
                let language = match ext.as_str() {
                    "md" | "markdown" => TextLanguage::Markdown,
                    "json" => TextLanguage::Json,
                    "ts" | "tsx" | "js" | "jsx" | "mjs" => TextLanguage::Typescript,
                    "rs" => TextLanguage::Rust,
                    "csv" | "tsv" => TextLanguage::Csv,
                    _ => TextLanguage::Plain,
                };
                PreviewPayload::Text {
                    language,
                    text: String::from_utf8_lossy(&h).into_owned(),
                    truncated: e.size > MAX_TEXT_PREVIEW,
                }
            }
            PreviewKind::Pdf => {
                // Probe only the first and last 256 KiB (not 8 MiB) so large PDFs open
                // instantly; pdf.js streams exact pages via HTTP Range requests.
                const PDF_PROBE: u64 = 256 * 1024;
                let mut probe = head(PDF_PROBE);
                if e.size > PDF_PROBE {
                    let tail_off = e.size.saturating_sub(PDF_PROBE);
                    if let Some(tail) = read(tail_off, PDF_PROBE as usize) {
                        probe.extend_from_slice(&tail);
                    }
                }
                PreviewPayload::Pdf {
                    url: url("file"),
                    page_count: if e.size <= PDF_PROBE * 2 {
                        media::pdf_page_count(&probe)
                    } else {
                        None
                    },
                    title: media::pdf_title(&probe),
                }
            }
            PreviewKind::Video => {
                let mut reader = |off: u64, len: usize| read(off, len);
                let info = matches!(ext.as_str(), "mp4" | "m4v" | "mov")
                    .then(|| media::movie_info(e.size, &mut reader))
                    .flatten();
                PreviewPayload::Video {
                    url: Some(url("file")),
                    poster_url: url("thumb"),
                    duration_sec: info.as_ref().map_or(0.0, |i| i.duration_sec),
                    width: info.as_ref().map_or(0, |i| i.width),
                    height: info.as_ref().map_or(0, |i| i.height),
                    codec: info
                        .and_then(|i| i.video_codec)
                        .unwrap_or_else(|| ext.to_ascii_uppercase()),
                    damaged: Vec::new(),
                }
            }
            PreviewKind::Audio => {
                let h = head(1 << 20);
                let (duration, codec) = if matches!(ext.as_str(), "m4a" | "aac" | "mp4") {
                    let mut reader = |off: u64, len: usize| read(off, len);
                    media::movie_info(e.size, &mut reader)
                        .map(|i| {
                            (
                                i.duration_sec,
                                i.audio_codec.unwrap_or_else(|| "AAC".into()),
                            )
                        })
                        .unwrap_or((0.0, ext.to_ascii_uppercase()))
                } else {
                    media::audio_info(&h, e.size).unwrap_or((0.0, ext.to_ascii_uppercase()))
                };
                PreviewPayload::Audio {
                    url: Some(url("file")),
                    duration_sec: duration,
                    codec,
                    peaks: if ext == "wav" {
                        media::wav_peaks(&h, 64)
                    } else {
                        Vec::new()
                    },
                    damaged: Vec::new(),
                }
            }
            PreviewKind::None => {
                if let Ok(reader) = EntryReadAt::open(ctx, e.id) {
                    if matches!(
                        ext.as_str(),
                        "zip"
                            | "docx"
                            | "xlsx"
                            | "pptx"
                            | "pages"
                            | "numbers"
                            | "key"
                            | "epub"
                            | "tar"
                            | "tgz"
                            | "gz"
                    ) {
                        if let Ok(summary) = bib_carver::archive_peek::peek_archive(&reader, 500) {
                            return PreviewPayload::Text {
                                language: TextLanguage::Plain,
                                text: format_archive_preview(&summary),
                                truncated: summary.truncated,
                            };
                        }
                    }
                    if matches!(ext.as_str(), "sqlite" | "sqlite3" | "db") {
                        // Cap preview scan to the first 16 MiB so previewing a 500 MB
                        // database stays fast without holding the session lock.
                        struct BoundedReadAt<'a, R>(&'a R, u64);
                        impl<R: bib_carver::ReadAt> bib_carver::ReadAt for BoundedReadAt<'_, R> {
                            fn len(&self) -> u64 {
                                self.0.len().min(self.1)
                            }
                            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                                let cap = self.len();
                                if offset >= cap {
                                    return Ok(0);
                                }
                                let want = usize::try_from(cap - offset)
                                    .unwrap_or(usize::MAX)
                                    .min(buf.len());
                                self.0.read_at(offset, &mut buf[..want])
                            }
                        }
                        let bounded = BoundedReadAt(&reader, 16 << 20);
                        let res = bib_carver::sqlite_carve::carve_sqlite_deleted(&bounded, None, 200);
                        if res.page_size > 0 {
                            return PreviewPayload::Text {
                                language: TextLanguage::Plain,
                                text: format_sqlite_preview(&res),
                                truncated: res.truncated || e.size > 16 << 20,
                            };
                        }
                    }
                }
                PreviewPayload::None {
                    reason: if ext.is_empty() {
                        "There's no built-in preview for this file. Recover it to open it.".into()
                    } else {
                        format!(
                            "There's no built-in preview for .{ext} files. Recover it to open it \
                             with its app."
                        )
                    },
                }
            }
        }
    }

    /// Every known version of an entry's path across the merged view and the opened
    /// history points, oldest first.
    pub fn get_history(&self, session_id: &str, entry_id: &str) -> BridgeResult<Vec<HistoryPoint>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let entry = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let mut views: Vec<Arc<View>> = vec![Arc::clone(&h.main)];
        views.extend(lock(&h.views).values().cloned());
        let history = lock(&h.live).history.clone();
        let mut versions: Vec<(SessionEntry, EntryDetails, Option<u64>)> = Vec::new();
        for v in &views {
            let rows = v.with_session(&self.inner, creds.as_ref(), |s| {
                let found = s.find_by_path(&entry.path)?;
                let ids: Vec<i64> = found.iter().map(|e| e.id).collect();
                Ok(s.entries_by_ids(&ids)?)
            });
            for (e, d) in rows.unwrap_or_default() {
                if e.kind == entry.kind {
                    versions.push((e, d, v.xid));
                }
            }
        }
        let xid_of = |d: &EntryDetails, view: Option<u64>| {
            ["snapshot_xid", "xid", "transid", "journal_tid"]
                .iter()
                .find_map(|k| d.fs_meta.get(*k).and_then(serde_json::Value::as_u64))
                .or(view)
                .unwrap_or(0)
        };
        let mut points: Vec<(i64, HistoryPoint)> = Vec::new();
        let mut seen: HashSet<(i64, u64, &'static str)> = HashSet::new();
        let mut push = |ms: i64, p: HistoryPoint, tag: &'static str| {
            if seen.insert((ms, p.size, tag)) {
                points.push((ms, p));
            }
        };
        for (e, d, v) in &versions {
            let xid = xid_of(d, *v);
            let point = |ms: i64, event| HistoryPoint {
                xid,
                timestamp: iso_ms(ms),
                event,
                size: e.size,
                name: e.name.clone(),
            };
            if let Some(c) = e.created {
                push(c, point(c, HistoryEvent::Created), "created");
            }
            if let Some(m) = e.modified.filter(|m| Some(*m) != e.created) {
                push(m, point(m, HistoryEvent::Modified), "modified");
            }
            if e.source == bib_fs::EntrySource::DeletedSnapshot {
                let ms = e.modified.or(e.created).unwrap_or(0);
                push(ms, point(ms, HistoryEvent::Snapshot), "snapshot");
            }
            if e.deleted && e.carved.is_none() {
                // The deletion happened after the last state seen: the newest history
                // point holding it, else its last modification.
                let ms = d
                    .fs_meta
                    .get("dtime")
                    .and_then(serde_json::Value::as_i64)
                    .filter(|t| *t > 0)
                    .map(|t| t.saturating_mul(1000))
                    .or_else(|| {
                        history
                            .iter()
                            .find(|p| p.sequence == xid)
                            .and_then(|p| p.timestamp)
                    })
                    .or(e.modified)
                    .unwrap_or(0);
                push(ms, point(ms, HistoryEvent::Deleted), "deleted");
            }
        }
        points.sort_by_key(|(ms, p)| (*ms, p.event == HistoryEvent::Deleted));
        Ok(points.into_iter().map(|(_, p)| p).collect())
    }

    fn details(
        &self,
        h: &ScanHandle,
        view: &View,
        id: i64,
    ) -> BridgeResult<(SessionEntry, EntryDetails)> {
        let creds = h.creds();
        view.with_session(&self.inner, creds.as_ref(), |s| {
            s.entries_by_ids(&[id])?
                .pop()
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })
    }

    /// Where an entry's content lives on the device.
    pub fn get_extents(&self, session_id: &str, entry_id: &str) -> BridgeResult<Vec<ExtentRun>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let lost = d.content_status == Some(EngineContentStatus::ZeroedTrim);
        let state = |sparse: bool| {
            if sparse {
                ExtentState::Sparse
            } else if lost {
                ExtentState::Overwritten
            } else {
                match e.health {
                    bib_fs::RecoveryHealth::Intact => ExtentState::Intact,
                    bib_fs::RecoveryHealth::Overwritten => ExtentState::Overwritten,
                    bib_fs::RecoveryHealth::Unknown if !e.deleted => ExtentState::Intact,
                    _ => ExtentState::Unknown,
                }
            }
        };
        if let Some(c) = &e.carved {
            return Ok(vec![ExtentRun {
                logical_offset: 0,
                physical_offset: vol.target_offset.saturating_add(c.offset),
                length: e.size,
                state: if d.content_status == Some(EngineContentStatus::Verified) {
                    ExtentState::Intact
                } else {
                    ExtentState::Unknown
                },
            }]);
        }
        Ok(d.extents
            .iter()
            .map(|x| ExtentRun {
                logical_offset: x.logical_offset,
                physical_offset: x
                    .phys_offset
                    .map_or(0, |p| vol.target_offset.saturating_add(p)),
                length: x.len,
                state: state(x.is_sparse()),
            })
            .collect())
    }

    /// Raw bytes of an entry for the hex viewer. Content is read through the filesystem
    /// (decompressed and decrypted); when that fails, the raw blocks are shown instead.
    pub fn read_hex(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        length: u64,
    ) -> BridgeResult<HexBlock> {
        if length == 0 || length > MAX_HEX_READ {
            return Err(BridgeError::InvalidInput(format!(
                "Hex reads must be between 1 and {MAX_HEX_READ} bytes."
            )));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let (e, d) = self.details(&h, &view, id)?;
        let vol = self.view_vol(&h, &view);
        let len = usize::try_from(length.min(e.size.saturating_sub(offset))).unwrap_or(0);
        // Target offset of `offset`, when the content maps to the device one to one.
        let phys = match &e.carved {
            Some(c) => c.offset.checked_add(offset),
            None => d
                .extents
                .iter()
                .find(|x| offset >= x.logical_offset && offset < x.logical_end())
                .and_then(|x| Some(x.phys_offset? + (offset - x.logical_offset))),
        };
        let _io = self.inner.io_priority.enter();
        let creds = h.creds();
        let bytes = view.with_ctx(&self.inner, creds.as_ref(), |ctx| {
            match ctx.read_entry_range(id, offset, len) {
                Ok(b) => Ok(b),
                Err(err) => match phys {
                    Some(p) => Ok(ctx.read_hex_block(p, len)?),
                    None => Err(err.into()),
                },
            }
        })?;
        Ok(HexBlock {
            offset,
            physical_offset: phys.map(|p| vol.target_offset.saturating_add(p)),
            bytes,
            file_size: e.size,
        })
    }

    /* ------------------------------- recovery ------------------------------ */

    /// Describes a folder the user picked: name, free space and the drive it is on.
    pub fn describe_path(&self, path: &str) -> BridgeResult<DestinationInfo> {
        let p = absolute(path)?;
        let (dir, label) = if p.is_dir() {
            (p.clone(), display_name(&p))
        } else {
            // A save-dialog target that doesn't exist yet: describe its parent folder.
            let parent = p
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| p.clone());
            (parent, display_name(&p))
        };
        let meta = std::fs::metadata(&dir)?;
        let canonical = std::fs::canonicalize(&dir).unwrap_or(dir.clone());
        let owner = self.mount_owner(&canonical);
        Ok(DestinationInfo {
            path: path.to_string(),
            label,
            device_id: owner.as_ref().map(|(d, _)| d.clone()),
            device_name: owner.map(|(_, n)| n),
            free_bytes: fs4::available_space(&dir).ok(),
            writable: meta.is_dir() && !meta.permissions().readonly(),
        })
    }

    /// The attached drive whose mounted partition holds `path` (longest mount point).
    fn mount_owner(&self, path: &Path) -> Option<(String, String)> {
        let mut best: Option<(usize, String, String)> = None;
        for d in self.physical_cached() {
            for p in &d.partitions {
                let Some(mp) = p.mount_point.as_deref() else {
                    continue;
                };
                if path.starts_with(mp) && best.as_ref().is_none_or(|(l, ..)| mp.len() > *l) {
                    best = Some((mp.len(), d.id.clone(), d.name.clone()));
                }
            }
        }
        best.map(|(_, id, name)| (id, name))
    }

    /// Checks a recovery destination: refuses the disk being recovered (and the folder
    /// holding a source image) through the engine's same-device guard.
    pub fn check_destination(
        &self,
        path: &str,
        session_id: &str,
    ) -> BridgeResult<DestinationCheck> {
        let dest = absolute(path)?;
        let h = self.handle(session_id)?;
        let source = self.open_source(&h.source_path).map_err(|e| {
            BridgeError::NotFound(format!(
                "The scanned drive isn't available ({e}), so the destination can't be checked."
            ))
        })?;
        let same_device = match bib_engine::check_destination(&source, &dest, false) {
            Ok(()) => false,
            Err(bib_engine::EngineError::SameDevice(_)) => true,
            Err(e) => return Err(e.into()),
        };
        let info = self.describe_path(path)?;
        Ok(DestinationCheck {
            info,
            same_device,
            enough_space: None,
        })
    }

    /// Starts recovering entries into a folder; returns the job id. Progress arrives
    /// through [`EventSink::recovery_progress`].
    pub fn start_recovery(&self, plan: RecoveryPlan) -> BridgeResult<String> {
        let dest = absolute(&plan.destination)?;
        let h = self.handle(&plan.session_id)?;
        if plan.entry_ids.is_empty() {
            return Err(BridgeError::InvalidInput(
                "Select at least one file to recover.".into(),
            ));
        }
        let mut groups: BTreeMap<Option<u64>, Vec<i64>> = BTreeMap::new();
        for id in &plan.entry_ids {
            let (x, n) = parse_entry_id(id)
                .ok_or_else(|| BridgeError::InvalidInput(format!("Unknown file “{id}”.")))?;
            h.view_for(x)?;
            groups.entry(x).or_default().push(n);
        }
        // Refuse the source disk before anything starts, and hand the already-opened
        // source to the recovery worker so it starts copying immediately without
        // re-opening the device or re-parsing the partition table.
        let source = {
            let _io = self.inner.io_priority.enter();
            let s = self.open_source(&h.source_path)?;
            bib_engine::check_destination(&s, &dest, false)?;
            s
        };
        let job = self.next_id("recovery");
        let stop = Arc::new(AtomicBool::new(false));
        lock(&self.inner.jobs).insert(job.clone(), Arc::clone(&stop));
        let me = self.clone();
        let job_id = job.clone();
        std::thread::Builder::new()
            .name(format!("bib-{job}"))
            .spawn(move || {
                std::thread::sleep(me.inner.job_delay);
                me.run_recovery(&job_id, &h, &plan, groups, source, &stop);
                lock(&me.inner.jobs).remove(&job_id);
            })
            .map_err(BridgeError::Io)?;
        Ok(job)
    }

    fn run_recovery(
        &self,
        job: &str,
        h: &Arc<ScanHandle>,
        plan: &RecoveryPlan,
        groups: BTreeMap<Option<u64>, Vec<i64>>,
        first_source: Source,
        stop: &Arc<AtomicBool>,
    ) {
        let _io = self.inner.io_priority.enter();
        let mut reuse_source = Some(first_source);
        let mut p = RecoveryProgress {
            job_id: job.to_string(),
            state: JobState::Running,
            files_done: 0,
            files_total: plan.entry_ids.len() as u64,
            bytes_done: 0,
            bytes_total: 0,
            current_file: None,
            recovered: 0,
            partial: 0,
            skipped: 0,
            failed: Vec::new(),
            destination: plan.destination.clone(),
        };
        self.inner.sink.recovery_progress(&p);
        let creds = h.creds();
        let mut failed_hard = false;
        let (mut files_base, mut bytes_base) = (0u64, 0u64);
        for (xid, ids) in groups {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let view = match h.view_for(xid) {
                Ok(v) => v,
                Err(e) => {
                    p.failed.push(FailedFile {
                        name: "Checkpoint".into(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };
            let ctx = match EngineSession::open(&view.path)
                .map_err(BridgeError::from)
                .and_then(|s| match reuse_source.take() {
                    Some(src) => Ok(RecoveryContext::with_source(
                        &self.inner.registry,
                        s,
                        src,
                        creds.as_ref(),
                    )?),
                    None => open_recovery_ctx(&self.inner, s, creds.as_ref()),
                }) {
                Ok(c) => c,
                Err(e) => {
                    p.failed.push(FailedFile {
                        name: h.source_label.clone(),
                        reason: e.to_string(),
                    });
                    failed_hard = true;
                    break;
                }
            };
            // Leave out damaged files unless asked to keep them.
            let mut keep = Vec::with_capacity(ids.len());
            for (e, d) in ctx.session().entries_by_ids(&ids).unwrap_or_default() {
                let damaged = matches!(
                    e.health,
                    bib_fs::RecoveryHealth::Partial { .. } | bib_fs::RecoveryHealth::Overwritten
                ) || d.content_status == Some(EngineContentStatus::ZeroedTrim);
                if damaged && !plan.include_partial && e.kind == EntryKind::File {
                    p.skipped += 1;
                } else {
                    keep.push(e.id);
                }
            }
            let opts = ExportOptions {
                conflict: match plan.conflict {
                    ConflictStrategy::KeepBoth => ConflictPolicy::KeepBoth,
                    ConflictStrategy::Skip => ConflictPolicy::Skip,
                    ConflictStrategy::Overwrite => ConflictPolicy::Overwrite,
                },
                allow_same_device: false,
                preserve_paths: plan.preserve_hierarchy,
                deleted_only: false,
                include_partial: plan.include_partial,
                set_times: plan.preserve_timestamps,
                stop_flag: Arc::clone(stop),
                write_manifest: plan.write_manifest,
            };
            let mut last = Instant::now();
            let sink = &self.inner.sink;
            let mut progress = |x: &bib_engine::ExportProgress| {
                p.files_total = files_base + x.files_total;
                p.files_done = files_base + x.files_done;
                p.bytes_total = bytes_base + x.bytes_total;
                p.bytes_done = bytes_base + x.bytes_done;
                p.current_file = (!x.current.is_empty()).then(|| {
                    x.current
                        .rsplit('/')
                        .next()
                        .unwrap_or(&x.current)
                        .to_string()
                });
                if last.elapsed() >= Duration::from_millis(100) {
                    last = Instant::now();
                    sink.recovery_progress(&p);
                }
            };
            match export_entries(
                &ctx,
                &keep,
                Path::new(&plan.destination),
                &opts,
                &mut progress,
            ) {
                Ok(report) => {
                    let partial = report.partial_recovered;
                    p.partial += partial;
                    p.recovered += report.files_recovered.saturating_sub(partial);
                    p.skipped += report.skipped.len() as u64;
                    p.failed.extend(report.errors.iter().map(|i| FailedFile {
                        name: i.path.rsplit('/').next().unwrap_or(&i.path).to_string(),
                        reason: i.reason.clone(),
                    }));
                    files_base = p.files_total;
                    bytes_base = p.bytes_total;
                }
                Err(e) => {
                    p.failed.push(FailedFile {
                        name: display_name(Path::new(&plan.destination)),
                        reason: BridgeError::from(e).to_string(),
                    });
                    failed_hard = true;
                    break;
                }
            }
        }
        p.current_file = None;
        p.state = if failed_hard {
            JobState::Failed
        } else if stop.load(Ordering::Relaxed) {
            JobState::Cancelled
        } else {
            JobState::Done
        };
        self.inner.sink.recovery_progress(&p);
    }

    /// Stops a recovery after the file being written (which is removed).
    pub fn cancel_recovery(&self, job_id: &str) -> BridgeResult<()> {
        self.cancel_job(job_id)
    }

    fn cancel_job(&self, job_id: &str) -> BridgeResult<()> {
        if let Some(f) = lock(&self.inner.jobs).get(job_id) {
            f.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /* -------------------------------- imaging ------------------------------ */

    fn device_size(&self, device_id: &str, partition: Option<&str>) -> Option<u64> {
        let d = self.device_info_cached(device_id)?;
        match partition {
            Some(pid) => d.partitions.iter().find(|p| p.id == pid).map(|p| p.size),
            None => Some(d.size),
        }
    }

    /// Checks where a disk image will be written: never onto the drive being imaged.
    pub fn check_image_destination(
        &self,
        path: &str,
        device_id: &str,
    ) -> BridgeResult<DestinationCheck> {
        let dest = absolute(path)?;
        let (src, is_image) = self.device_path(device_id)?;
        let info = self.describe_path(path)?;
        let dest_dir = dest.parent().map(Path::to_path_buf).unwrap_or(dest.clone());
        let dest_c = std::fs::canonicalize(&dest_dir).unwrap_or(dest_dir);
        let same_device = if is_image {
            std::fs::canonicalize(&src).ok() == std::fs::canonicalize(&dest).ok()
        } else {
            self.mount_owner(&dest_c)
                .is_some_and(|(id, _)| id == device_id)
        };
        let need = self.device_size(device_id, None);
        Ok(DestinationCheck {
            enough_space: info.free_bytes.zip(need).map(|(f, n)| f >= n),
            info,
            same_device,
        })
    }

    /// Images a drive or partition into a raw file (bad sectors zero-filled and listed
    /// in `<image>.badsectors.json`); returns the job id.
    pub fn create_disk_image(&self, req: ImagingRequest) -> BridgeResult<String> {
        let dest = absolute(&req.destination)?;
        if dest.parent().is_none_or(|p| !p.is_dir()) {
            return Err(BridgeError::InvalidInput(
                "The folder for the disk image doesn't exist.".into(),
            ));
        }
        let check = self.check_image_destination(&req.destination, &req.device_id)?;
        if check.same_device {
            return Err(BridgeError::SameDevice(
                "Save the disk image on a different drive than the one being imaged.".into(),
            ));
        }
        let (src, _) = self.device_path(&req.device_id)?;
        let part = match &req.partition_id {
            Some(pid) => {
                split_partition_id(pid)
                    .filter(|(d, _)| *d == req.device_id)
                    .ok_or_else(|| BridgeError::InvalidInput("Unknown partition.".into()))?
                    .1
            }
            None => None,
        };
        // Fail now on permissions or a missing partition.
        let source = self.open_source(&src)?;
        let spec = source.target(part)?.spec;
        drop(source);
        let job = self.next_id("imaging");
        let stop = Arc::new(AtomicBool::new(false));
        lock(&self.inner.jobs).insert(job.clone(), Arc::clone(&stop));
        let me = self.clone();
        let job_id = job.clone();
        std::thread::Builder::new()
            .name(format!("bib-{job}"))
            .spawn(move || {
                std::thread::sleep(me.inner.job_delay);
                me.run_imaging(&job_id, &src, spec, &dest, &req, &stop);
                lock(&me.inner.jobs).remove(&job_id);
            })
            .map_err(BridgeError::Io)?;
        Ok(job)
    }

    fn run_imaging(
        &self,
        job: &str,
        src: &Path,
        spec: bib_engine::TargetSpec,
        dest: &Path,
        req: &ImagingRequest,
        stop: &Arc<AtomicBool>,
    ) {
        let mut p = ImagingProgress {
            job_id: job.to_string(),
            state: JobState::Running,
            bytes_done: 0,
            bytes_total: spec.len_bytes,
            throughput: 0.0,
            bad_sectors: 0,
            output_path: dest.to_string_lossy().into_owned(),
            error: None,
        };
        self.inner.sink.imaging_progress(&p);
        let result = (|| -> BridgeResult<bib_io::ImagingReport> {
            let source = self.open_source(src)?;
            let raw = source.raw_device();
            let dev: Arc<dyn BlockDevice> = if spec.partition.is_some() {
                Arc::new(SliceBlockDevice::new(
                    raw,
                    spec.offset_bytes,
                    spec.len_bytes,
                ))
            } else {
                raw
            };
            let imager = DiskImager::new(ImagingOptions {
                retry_bad_sectors: !req.skip_bad_sectors && req.read_retries > 0,
                overwrite: true,
                stop_flag: Arc::clone(stop),
                ..ImagingOptions::default()
            });
            let start = Instant::now();
            let mut last = Instant::now();
            let sector = u64::from(dev.block_size().max(512));
            let sink = &self.inner.sink;
            let report = imager.image_to_path(dev.as_ref(), dest, &mut |x| {
                p.bytes_done = x.bytes_done;
                p.bytes_total = x.bytes_total;
                p.bad_sectors = x.bad_bytes / sector;
                let secs = start.elapsed().as_secs_f64();
                if secs > 0.0 {
                    p.throughput = x.bytes_done as f64 / secs;
                }
                if last.elapsed() >= Duration::from_millis(150) {
                    last = Instant::now();
                    sink.imaging_progress(&p);
                }
            })?;
            if !report.bad_ranges.is_empty() {
                let mut map = dest.as_os_str().to_owned();
                map.push(".badsectors.json");
                let _ = report.write_mapfile(Path::new(&map));
            }
            Ok(report)
        })();
        p.state = match &result {
            Ok(r) if r.cancelled => JobState::Cancelled,
            Ok(_) => JobState::Done,
            Err(e) => {
                p.error = Some(e.to_string());
                JobState::Failed
            }
        };
        if let Ok(r) = &result {
            p.bytes_done = r.bytes_done;
            p.bad_sectors = r.bad_bytes / u64::from(r.sector_size.max(1));
        }
        self.inner.sink.imaging_progress(&p);
    }

    /// Stops an imaging job after the current chunk.
    pub fn cancel_imaging(&self, job_id: &str) -> BridgeResult<()> {
        self.cancel_job(job_id)
    }
}

/// Removes working session files older than `age` (scans from earlier runs that were
/// never saved).
fn purge_stale_sessions(dir: &Path, age: Duration) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let ours = name.starts_with("scan-")
            && [".bibscan", ".bibscan-wal", ".bibscan-shm"]
                .iter()
                .any(|s| name.ends_with(s));
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|el| el > age);
        if ours && old {
            let _ = std::fs::remove_file(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases_map_to_ui_keys() {
        assert_eq!(phase_key("carving"), PhaseKey::Carving);
        assert_eq!(phase_key("live tree"), PhaseKey::Metadata);
        assert_eq!(phase_key("older checkpoints"), PhaseKey::Checkpoints);
        assert_eq!(phase_key("orphaned nodes"), PhaseKey::Orphans);
        assert_eq!(phase_key("deleted MFT records"), PhaseKey::Deleted);
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(absolute("relative/x").is_err());
        assert!(absolute(&std::env::temp_dir().to_string_lossy()).is_ok());
    }
}
