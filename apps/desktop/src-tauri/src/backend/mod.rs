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
mod extras;
mod jobs;
pub mod media;
mod mount;
mod virtual_dev;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bib_engine::{
    deduplicate, deduplicate_session, export_entries, verify_entry_content, ConflictPolicy,
    ContentStatus as EngineContentStatus, DriverRegistry, EngineEvent, EntryDetails, ExportOptions,
    RecentSessions, RecoveryContext, RecoveryTarget, ScanConfig, ScanSession as EngineSession,
    ScanStatus, Scanner, SessionEntry, Source, SourceInfo, TargetChoice, UnlockCredentials,
};
use bib_fs::{EntryKind, FilesystemKind as EngineFs, HistoryKind, HistoryPoint as EngineHistory};
use bib_io::{
    read_smart_health, BlockDevice, DeviceDescriptor, DiskImager, ImagingOptions, SliceBlockDevice,
    SmartHealth,
};

use crate::error::{BridgeError, BridgeResult};
use crate::models::*;
use convert::{fs_entry, iso_ms, now_ms, parse_entry_id, partition_id, preview_kind, VolumeCtx};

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
    /// Lost-partition scan progress (`bib://partscan/<job>`).
    fn partition_scan_progress(&self, _progress: &PartitionScanProgress) {}
    /// Raw search progress and hits (`bib://search/<job>`).
    fn raw_search_progress(&self, _progress: &RawSearchProgress) {}
    /// Camera video reassembly progress (`bib://videorebuild/<job>`).
    fn video_rebuild_progress(&self, _progress: &VideoRebuildProgress) {}
    /// Content-duplicate scan progress (`bib://dedup/<job>`).
    fn duplicate_scan_progress(&self, _progress: &DuplicateScanProgress) {}
    /// Backup diff progress and result (`bib://backup-diff`).
    fn backup_diff_progress(&self, _progress: &BackupDiffProgress) {}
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

/// `true` for a disk image the user can open: an image file, or an Apple
/// `.sparsebundle` directory (the engine opens its bands directly).
pub(crate) fn is_image_path(p: &Path) -> bool {
    p.is_file()
        || (p.is_dir()
            && matches!(
                bib_io::detect_image_format(p),
                Ok(bib_io::ImageFormat::SparseBundle)
            ))
}

/// Writes `bytes` to `path` through a same-directory temporary file and a rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let result = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Creates `<stem>.repaired.<ext>` next to `original` (or `<stem>.repaired (2).<ext>`,
/// ... when taken) with `create_new`, so an existing file is never truncated and a
/// symlink planted at the name is never followed.
fn create_repaired_sidecar(
    original: &Path,
    stem: &str,
    ext: &str,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    for n in 1u32..=999 {
        let name = if n == 1 {
            format!("{stem}.repaired.{ext}")
        } else {
            format!("{stem}.repaired ({n}).{ext}")
        };
        let path = original.with_file_name(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many repaired copies already exist",
    ))
}

/// Hashes everything written through it (SHA-256), for the recovery manifest.
struct HashingWriter<W> {
    inner: W,
    hasher: sha2::Sha256,
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let n = self.inner.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A repaired copy written next to a recovered file, with its SHA-256 (lowercase hex).
struct RepairedCopy {
    path: PathBuf,
    sha256: String,
}

/// Appends repaired copies to the export's manifest (`<hex>  <path relative to dest>`,
/// the `sha256sum -c` format the export writes), so it verifies them too.
fn append_manifest(manifest: &Path, dest: &Path, files: &[RepairedCopy]) -> std::io::Result<()> {
    use std::io::Write;
    let mut lines = String::new();
    for f in files {
        let rel = f
            .path
            .strip_prefix(dest)
            .unwrap_or(&f.path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        lines.push_str(&f.sha256);
        lines.push_str("  ");
        lines.push_str(&rel);
        lines.push('\n');
    }
    let mut m = std::fs::OpenOptions::new().append(true).open(manifest)?;
    m.write_all(lines.as_bytes())?;
    m.sync_all()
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
    /// Encrypted containers (LUKS, BitLocker, VeraCrypt) on volumes without a filesystem.
    crypto: HashMap<Option<u32>, bib_crypto::EncryptedContainerInfo>,
}

/// What a scan, search or image of a device / partition id reads.
struct Resolved {
    source_path: PathBuf,
    part: Option<u32>,
    target: TargetChoice,
    is_image: bool,
}

/// Sliding window length for smoothed scan throughput & ETA.
const RATE_WINDOW: Duration = Duration::from_secs(15);
/// Smallest interval between rate samples appended to the sliding window.
const RATE_SAMPLE_STEP: Duration = Duration::from_millis(250);
/// Files up to this size are cached in RAM when previewed so `bib-preview://` serves
/// them instantly without going back to a busy disk a second time.
const PREVIEW_CACHE_MAX_BYTES: u64 = 4 << 20;
const PREVIEW_CACHE_MAX_ENTRIES: usize = 64;
const PREVIEW_CACHE_MAX_TOTAL_BYTES: usize = 32 << 20;

/// How long background readers of a drive keep yielding after its last interactive read
/// ended, so back-to-back preview steps (`get_preview` followed by WebKit's `bib-preview://`
/// media request) and recovery reads aren't interleaved with multi-megabyte scan reads
/// (which would make a spinning disk seek between them on every request).
const INTERACTIVE_LINGER: Duration = Duration::from_millis(150);
/// Largest single underlying read a background scan issues before re-checking the
/// interactive priority gate and stop flag. 1 MiB keeps spinning-disk sequential
/// throughput near hardware line rate while letting previews preempt within ~6–10 ms.
const PACED_SLICE_BYTES: usize = 1 << 20;
/// Longest a parked background reader sleeps before re-checking its stop flag.
const GATE_POLL: Duration = Duration::from_millis(50);

/// The drive a source path reads from, for the priority gate: recovered-partition
/// slices share their parent's gate; virtual devices (decrypted containers, assembled
/// arrays) and ordinary devices / images each have their own.
fn io_key(path: &Path) -> String {
    let mut s = path.to_string_lossy().into_owned();
    while let Some((_, _, parent)) = virtual_dev::parse_slice_path(&s) {
        s = parent.to_string();
    }
    s
}

/// Cooperative priority gates, one per drive, so interactive disk I/O (previews, hex
/// view, recovery) takes precedence over background scan sweeps of the *same* drive
/// instead of queuing behind multi-megabyte sequential reads on spinning drives or the
/// single-mutex elevated helper socket. Scans of other drives are never held up.
#[derive(Default)]
struct IoPriority {
    gates: Mutex<HashMap<String, Arc<DeviceGate>>>,
}

impl IoPriority {
    /// The gate of the drive `source` reads from.
    fn gate(&self, source: &Path) -> Arc<DeviceGate> {
        Arc::clone(lock(&self.gates).entry(io_key(source)).or_default())
    }

    /// Marks a high-priority interactive read (full preview, hex view, recovery) of
    /// `source`'s drive until the guard drops. Hold it only around the reads themselves,
    /// never across pure CPU decoding or whole jobs.
    fn enter(&self, source: &Path) -> InteractiveGuard {
        self.gate(source).enter()
    }

    /// Marks a low-priority thumbnail read of `source`'s drive. Waits briefly while a
    /// high-priority interactive read is active so grid thumbnails don't steal the drive
    /// head from a photo the user explicitly clicked, while background scans still yield.
    fn enter_thumb(&self, source: &Path) -> InteractiveGuard {
        self.gate(source).enter_thumb()
    }

    /// Dispatches to [`Self::enter_thumb`] or [`Self::enter`] according to `thumb`.
    fn enter_for(&self, source: &Path, thumb: bool) -> InteractiveGuard {
        if thumb {
            self.enter_thumb(source)
        } else {
            self.enter(source)
        }
    }

    /// Wakes every parked background reader so it re-checks its stop flag at once
    /// (after a cancel, pause or shutdown).
    fn wake_all(&self) {
        let gates: Vec<Arc<DeviceGate>> = lock(&self.gates).values().cloned().collect();
        for g in gates {
            let _st = lock(&g.last_exit);
            g.cv.notify_all();
        }
    }
}

#[derive(Default)]
struct DeviceGate {
    /// Total interactive readers (high-priority + thumbnails) currently reading the drive.
    interactive: AtomicUsize,
    /// High-priority interactive readers (`get_preview`, `/file/...`, `read_hex`, recovery).
    high_interactive: AtomicUsize,
    /// Fast-path hint: `true` while an interactive read is active or within its linger
    /// window so idle background scans never acquire `last_exit`.
    linger_active: AtomicBool,
    /// When the last interactive read of this drive ended (guarded by `cv`).
    last_exit: Mutex<Option<Instant>>,
    cv: Condvar,
}

impl DeviceGate {
    fn enter(self: &Arc<Self>) -> InteractiveGuard {
        self.linger_active.store(true, Ordering::Release);
        self.high_interactive.fetch_add(1, Ordering::AcqRel);
        self.interactive.fetch_add(1, Ordering::AcqRel);
        InteractiveGuard {
            gate: Arc::clone(self),
            high: true,
        }
    }

    fn enter_thumb(self: &Arc<Self>) -> InteractiveGuard {
        if self.high_interactive.load(Ordering::Acquire) > 0 {
            let mut last = lock(&self.last_exit);
            while self.high_interactive.load(Ordering::Acquire) > 0 {
                last = self
                    .cv
                    .wait_timeout(last, GATE_POLL)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
        }
        self.linger_active.store(true, Ordering::Release);
        self.interactive.fetch_add(1, Ordering::AcqRel);
        InteractiveGuard {
            gate: Arc::clone(self),
            high: false,
        }
    }

    /// Parks a background reader while an interactive read of the drive is in flight
    /// (or ended less than [`INTERACTIVE_LINGER`] ago). Returns at once when `stop` is
    /// set, so Cancel and Pause always respond immediately.
    fn wait_if_interactive(&self, stop: &AtomicBool) {
        if self.interactive.load(Ordering::Acquire) == 0
            && !self.linger_active.load(Ordering::Acquire)
        {
            return;
        }
        let mut last = lock(&self.last_exit);
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let wait = if self.interactive.load(Ordering::Acquire) > 0 {
                GATE_POLL
            } else {
                match *last {
                    Some(t) if t.elapsed() < INTERACTIVE_LINGER => {
                        INTERACTIVE_LINGER.saturating_sub(t.elapsed())
                    }
                    _ => {
                        if self.interactive.load(Ordering::Acquire) == 0 {
                            self.linger_active.store(false, Ordering::Release);
                        }
                        return;
                    }
                }
            };
            last = self
                .cv
                .wait_timeout(last, wait.min(GATE_POLL))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

struct InteractiveGuard {
    gate: Arc<DeviceGate>,
    high: bool,
}

impl Drop for InteractiveGuard {
    fn drop(&mut self) {
        let high_dropped_to_zero =
            self.high && self.gate.high_interactive.fetch_sub(1, Ordering::AcqRel) == 1;
        let all_dropped_to_zero = self.gate.interactive.fetch_sub(1, Ordering::AcqRel) == 1;
        if all_dropped_to_zero || high_dropped_to_zero {
            let mut last = lock(&self.gate.last_exit);
            if all_dropped_to_zero {
                self.gate.linger_active.store(true, Ordering::Release);
                *last = Some(Instant::now());
            }
            self.gate.cv.notify_all();
        }
    }
}

/// Wraps a background scan's block device so it yields cleanly between read slices
/// whenever an interactive preview or recovery operation is reading the same drive.
struct PacedBlockDevice {
    inner: Arc<dyn BlockDevice>,
    gate: Arc<DeviceGate>,
    stop: Arc<AtomicBool>,
}

impl PacedBlockDevice {
    fn new(inner: Arc<dyn BlockDevice>, gate: Arc<DeviceGate>, stop: Arc<AtomicBool>) -> Self {
        Self { inner, gate, stop }
    }
}

impl BlockDevice for PacedBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.len() <= PACED_SLICE_BYTES {
            self.gate.wait_if_interactive(&self.stop);
            return self.inner.read_at(offset, buf);
        }
        let mut done = 0usize;
        while done < buf.len() {
            if done > 0 && self.stop.load(Ordering::Relaxed) {
                break;
            }
            self.gate.wait_if_interactive(&self.stop);
            if done > 0 && self.stop.load(Ordering::Relaxed) {
                break;
            }
            let end = (done + PACED_SLICE_BYTES).min(buf.len());
            let Some(slice) = buf.get_mut(done..end) else {
                break;
            };
            let n = self
                .inner
                .read_at(offset.saturating_add(done as u64), slice)?;
            if n == 0 {
                break;
            }
            done += n;
            if n < slice.len() {
                break;
            }
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// Wraps an interactive job's block device (recovery) so it claims its drive's
/// priority gate for each read only, instead of for the whole job: background scans of
/// the same drive pause while it reads, and resume as soon as it stops reading.
struct InteractiveBlockDevice {
    inner: Arc<dyn BlockDevice>,
    gate: Arc<DeviceGate>,
}

impl BlockDevice for InteractiveBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let _io = self.gate.enter();
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// Concurrent SQLite WAL reader pool for a single `.bibscan` file so fast point lookups
/// (`stream_info`, `get_entry`, `get_preview`) never queue behind a bulk `get_entries_page`
/// scan, `refresh_from_db`, or `save_session` (`VACUUM INTO`).
struct SessionPool {
    path: PathBuf,
    idle: Mutex<(u64, Vec<EngineSession>)>,
}

impl SessionPool {
    const MAX_IDLE: usize = 6;

    fn new(path: PathBuf) -> Self {
        Self {
            path,
            idle: Mutex::new((0, Vec::new())),
        }
    }

    fn with_session<T>(
        &self,
        f: impl FnOnce(&EngineSession) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let (gen, pooled) = {
            let mut g = lock(&self.idle);
            (g.0, g.1.pop())
        };
        let session = match pooled {
            Some(s) => s,
            None => EngineSession::open(&self.path)?,
        };
        let result = f(&session);
        {
            let mut g = lock(&self.idle);
            if g.0 == gen && g.1.len() < Self::MAX_IDLE {
                g.1.push(session);
            }
        }
        result
    }

    fn reset(&self) {
        let mut g = lock(&self.idle);
        g.0 = g.0.wrapping_add(1);
        g.1.clear();
    }
}

/// One browsable tree of a scan: the main (merged) results, or one history point.
struct View {
    xid: Option<u64>,
    path: PathBuf,
    /// Concurrent SQLite WAL reader pool for metadata/page queries so they never block
    /// behind slow disk preview reads or each other.
    sessions: SessionPool,
    /// Cached volume metadata for this view so page pulls avoid repeated SQLite lookups.
    vol: Mutex<Option<VolumeCtx>>,
    /// Already-opened unpaced `Source` seeded by `scan_pass`, avoiding redundant partition
    /// table reads on slow spinning drives when the first preview opens.
    shared_source: Mutex<Option<Source>>,
    /// Already-mounted `(Source, Target, MountedFs)` shared between `interactive_conn` and
    /// `thumb_conn` so the filesystem is mounted at most once per session instead of twice
    /// in parallel on cold start.
    shared_target: Mutex<Option<RecoveryTarget>>,
    /// Dedicated recovery context for high-priority interactive requests (`get_preview`,
    /// `/file/...`, `read_hex`) so they never queue behind a slow grid thumbnail read.
    interactive_conn: Mutex<ViewConn>,
    /// Dedicated recovery context for low-priority grid thumbnail reads (`/thumb/...`).
    thumb_conn: Mutex<ViewConn>,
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
            sessions: SessionPool::new(path.clone()),
            path,
            vol: Mutex::new(None),
            shared_source: Mutex::new(None),
            shared_target: Mutex::new(None),
            interactive_conn: Mutex::new(ViewConn::Closed),
            thumb_conn: Mutex::new(ViewConn::Closed),
        }
    }

    fn seed_source(&self, source: Source) {
        *lock(&self.shared_source) = Some(source);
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
        let mut shared = lock(&self.shared_target);
        if let Some(target) = shared.clone() {
            *conn = ViewConn::Ctx(Box::new(RecoveryContext::from_target(session, target)));
            return Ok(());
        }
        let seeded_source = lock(&self.shared_source).clone();
        *conn = match open_recovery_ctx_with_source(b, session, seeded_source, creds) {
            Ok(ctx) => {
                *shared = Some(ctx.share_target());
                ViewConn::Ctx(Box::new(ctx))
            }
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
        self.sessions.with_session(f)
    }

    fn with_ctx<T>(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        f: impl FnOnce(&RecoveryContext) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        self.with_ctx_for(b, creds, false, f)
    }

    fn with_ctx_for<T>(
        &self,
        b: &Inner,
        creds: Option<&UnlockCredentials>,
        thumb: bool,
        f: impl FnOnce(&RecoveryContext) -> BridgeResult<T>,
    ) -> BridgeResult<T> {
        let slot = if thumb {
            &self.thumb_conn
        } else {
            &self.interactive_conn
        };
        let mut conn = lock(slot);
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
        self.sessions.reset();
        *lock(&self.shared_target) = None;
        *lock(&self.shared_source) = None;
        *lock(&self.interactive_conn) = ViewConn::Closed;
        *lock(&self.thumb_conn) = ViewConn::Closed;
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
    /// Last auto-checkpoint of the recent-sessions registry.
    last_recent: Option<Instant>,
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
            last_recent: None,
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
    closed: AtomicBool,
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

#[derive(Clone)]
struct RawThumbCacheEntry {
    jpeg_bytes: Vec<u8>,
    width: Option<u32>,
    height: Option<u32>,
    source_format: &'static str,
}

type RawThumbEntry = ((String, String), RawThumbCacheEntry);
type PreviewBytesEntry = ((String, String), Vec<u8>);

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
    jobs: Mutex<HashMap<String, jobs::RunningJob>>,
    /// Small LRU of extracted camera RAW embedded JPEG previews so `get_preview` +
    /// `bib-preview://` don't extract the same 16 MiB RAW file twice.
    raw_thumb_cache: Mutex<Vec<RawThumbEntry>>,
    /// Byte-budgeted LRU of recently previewed small files (<= 4 MiB) so `bib-preview://`
    /// and repeat `get_preview` calls serve them straight from RAM.
    preview_bytes_cache: Mutex<Vec<PreviewBytesEntry>>,
    /// Priority gate so interactive previews and recovery preempt background scan reads.
    io_priority: Arc<IoPriority>,
    /// Small LRU of raster previews decoded to PNG (TIFF, PSD, EXR, HEIC, ...):
    /// `(mime, bytes, width, height)`.
    transcode_cache: Mutex<Vec<TranscodeEntry>>,
    /// Decrypted containers and assembled arrays, by virtual id.
    virtuals: Mutex<HashMap<String, Arc<virtual_dev::VirtualDevice>>>,
    /// Encrypted partition id -> virtual id of its decrypted plaintext.
    containers: Mutex<HashMap<String, String>>,
    /// Lost partitions the user attached (persisted next to the work folder).
    attached: Mutex<Vec<virtual_dev::AttachedPartition>>,
    /// Container probes of physical drives (`path#size` -> partition -> info).
    crypto_cache: CryptoCache,
    /// User carving rules (TOML) compiled for every carving pass.
    custom_rules: Mutex<Vec<bib_carver::custom_rules::CompiledRule>>,
    rules_path: PathBuf,
    /// Registry of recent sessions in `work_dir` (auto-checkpointed).
    recent: Option<RecentSessions>,
    /// Latest progress of background jobs (`list_jobs`).
    job_log: Mutex<Vec<jobs::JobRecord>>,
    /// Camera video reassembly results, for export.
    video_results: jobs::VideoResults,
    /// Loopback NFS servers of scans (`mount_session`), by session id.
    mounts: Mutex<HashMap<String, mount::ActiveMount>>,
    seq: AtomicU64,
    job_delay: Duration,
}

/// A decoded raster preview: `(mime, bytes, source width, source height)`.
pub type TranscodedPreview = (&'static str, Vec<u8>, u32, u32);
type TranscodeEntry = ((String, String), TranscodedPreview);
type CryptoCache =
    Mutex<HashMap<String, (Instant, HashMap<u32, bib_crypto::EncryptedContainerInfo>)>>;

fn open_source_inner(inner: &Inner, path: &Path) -> BridgeResult<Source> {
    if let Some(src) = virtual_dev::open_virtual(inner, path) {
        return src;
    }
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

fn open_recovery_ctx_with_source(
    inner: &Inner,
    session: EngineSession,
    seeded_source: Option<Source>,
    creds: Option<&UnlockCredentials>,
) -> BridgeResult<RecoveryContext> {
    let meta = session
        .scan_meta()?
        .ok_or_else(|| BridgeError::InvalidInput("The scan session has no scan yet.".into()))?;
    let source = match seeded_source {
        Some(s) if s.len() == meta.source_size => s,
        _ => open_source_inner(inner, Path::new(&meta.source_path))?,
    };
    Ok(RecoveryContext::with_source(
        &inner.registry,
        session,
        source,
        creds,
    )?)
}

/// Opens a [`RecoveryContext`] whose reads yield to interactive previews on the same
/// drive via [`PacedBlockDevice`] (used by background post-scan finalize and duplicate scans).
fn open_recovery_ctx_paced(
    inner: &Inner,
    session: EngineSession,
    creds: Option<&UnlockCredentials>,
    stop: Arc<AtomicBool>,
) -> BridgeResult<RecoveryContext> {
    let meta = session
        .scan_meta()?
        .ok_or_else(|| BridgeError::InvalidInput("The scan session has no scan yet.".into()))?;
    let src_path = Path::new(&meta.source_path);
    let gate = inner.io_priority.gate(src_path);
    let source = open_source_inner(inner, src_path)?
        .map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate, stop)));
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
    /// Served decoded to PNG (or as an embedded JPEG) via
    /// [`Backend::read_transcoded_preview`]; the original bytes when that fails.
    pub transcode: bool,
}

/// Longest side of transcoded raster previews.
pub const TRANSCODE_MAX_DIM: u32 = 2048;
/// Largest source file decoded for a transcoded preview.
pub const TRANSCODE_MAX_SOURCE: u64 = 256 << 20;
const TRANSCODE_CACHE_ENTRIES: usize = 8;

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
        // Unsaved scans stay resumable from the recent list for two weeks.
        purge_stale_sessions(&work_dir, Duration::from_secs(14 * 24 * 3600));
        let recent = RecentSessions::new(&work_dir).ok();
        let rules_path = extras::rules_path(&work_dir);
        let custom_rules = extras::load_rules(&work_dir);
        let attached = Self::load_attached(&work_dir);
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
                transcode_cache: Mutex::new(Vec::new()),
                virtuals: Mutex::new(HashMap::new()),
                containers: Mutex::new(HashMap::new()),
                attached: Mutex::new(attached),
                crypto_cache: Mutex::new(HashMap::new()),
                custom_rules: Mutex::new(custom_rules),
                rules_path,
                recent,
                job_log: jobs::empty_job_log(),
                video_results: jobs::empty_video_results(),
                mounts: Mutex::new(HashMap::new()),
                seq: AtomicU64::new(1),
                job_delay: Duration::from_millis(400),
            }),
        }
    }

    /// Cancels all active jobs/scans, unmounts and stops every loopback mount server and
    /// shuts down the privileged helper (called on app exit).
    pub fn shutdown(&self) {
        self.stop_mounts_where(|_| true);
        let sessions: Vec<Arc<ScanHandle>> = lock(&self.inner.sessions).values().cloned().collect();
        for h in sessions {
            h.cancel_requested.store(true, Ordering::Relaxed);
            lock(&h.stop).store(true, Ordering::Relaxed);
        }
        for j in lock(&self.inner.jobs).values() {
            j.stop.store(true, Ordering::Relaxed);
        }
        self.inner.io_priority.wake_all();
        self.inner.helper.shutdown();
    }

    /// Closes a scan session in the backend (cancelling if still running) so SQLite
    /// connections, cached entries, and raw-device handles are freed promptly.
    pub fn close_session(&self, session_id: &str) -> BridgeResult<()> {
        // Its mounted folder goes first: the server reads through this scan.
        self.stop_mount(session_id, true)?;
        // Take the handle out and release the sessions lock before resetting views:
        // a reset waits for any in-flight preview read on that view, and holding the
        // global sessions lock meanwhile would stall every other command.
        let removed = lock(&self.inner.sessions).remove(session_id);
        if let Some(h) = removed {
            h.closed.store(true, Ordering::Release);
            {
                let _live = lock(&h.live);
                h.cancel_requested.store(true, Ordering::Release);
                h.pause_requested.store(false, Ordering::Release);
                lock(&h.stop).store(true, Ordering::Release);
            }
            self.inner.io_priority.wake_all();
            Self::reset_views(&h);
            self.purge_preview_caches(session_id);
        }
        Ok(())
    }

    /// Drops every open connection of a scan (main view and history points) so the next
    /// access reopens them. Never call it while holding the `sessions` lock.
    fn reset_views(h: &ScanHandle) {
        h.main.reset();
        let views: Vec<Arc<View>> = lock(&h.views).values().cloned().collect();
        for v in views {
            v.reset();
        }
    }

    /// Forgets the cached preview bytes, RAW thumbnails and transcoded previews of a
    /// scan (decrypted content must not linger in memory once its source is locked).
    fn purge_preview_caches(&self, session_id: &str) {
        lock(&self.inner.raw_thumb_cache).retain(|((sid, _), _)| sid != session_id);
        lock(&self.inner.preview_bytes_cache).retain(|((sid, _), _)| sid != session_id);
        lock(&self.inner.transcode_cache).retain(|((sid, _), _)| sid != session_id);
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
        let mut out: Vec<DeviceInfo> = lock(&self.inner.images)
            .iter()
            .map(|i| {
                convert::image_device(&i.id, &i.info, &is_unlocked, &|n| i.crypto.get(&n).cloned())
            })
            .collect();
        for d in &mut out {
            self.refresh_attached_probe(&d.id);
            self.decorate_device(d);
        }
        out
    }

    /// A physical drive with container probes, attached partitions and unlock state.
    fn physical_info(&self, d: &DeviceDescriptor, smart: Option<&SmartHealth>) -> DeviceInfo {
        let mut info = convert::physical_device(d, smart);
        let unlocked = lock(&self.inner.unlocked).clone();
        let crypto = self.physical_containers(d);
        for p in &mut info.partitions {
            let n = convert::split_partition_id(&p.id).and_then(|(_, n)| n);
            if let Some(c) = n.and_then(|n| crypto.get(&n)) {
                p.encryption = Some(convert::container_encryption(
                    c,
                    unlocked.contains_key(&p.id),
                ));
            }
            if let Some(e) = p.encryption.as_mut() {
                if unlocked.contains_key(&p.id) {
                    e.locked = false;
                }
            }
        }
        self.refresh_attached_probe(&d.id);
        self.decorate_device(&mut info);
        info
    }

    fn smart_for_devices(&self, devices: &[DeviceDescriptor]) -> HashMap<String, SmartHealth> {
        const SMART_TTL: Duration = Duration::from_secs(60);
        let mut results = HashMap::new();
        let mut to_query = Vec::new();
        {
            let cache = lock(&self.inner.smart_cache);
            for d in devices {
                if matches!(
                    d.bus_type,
                    bib_io::BusType::Virtual | bib_io::BusType::Image
                ) {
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
        let physical = self.refresh_physical();
        let smart = self.smart_for_devices(&physical);
        let mut out: Vec<DeviceInfo> = physical
            .iter()
            .map(|d| self.physical_info(d, smart.get(&d.path)))
            .collect();
        out.extend(self.image_devices());
        out.extend(self.virtual_devices());
        // External physical drives first (most common recovery target), then internal
        // drives (startup disk last), then user-opened disk images, assembled arrays and
        // OS virtual images.
        out.sort_by_key(|d| {
            match (
                d.virtual_info.is_some(),
                d.media,
                d.image_path.is_some(),
                d.is_internal,
                d.is_system,
            ) {
                (true, ..) => 4u8,
                (_, MediaKind::Image, true, _, _) => 3u8,
                (_, MediaKind::Image, false, _, _) => 5u8,
                (_, _, _, false, _) => 0u8,
                (_, _, _, true, false) => 1u8,
                (_, _, _, true, true) => 2u8,
            }
        });
        Ok(out)
    }

    /// Opens a disk image read-only and probes every partition with every driver: an
    /// image file (raw, DMG, VHD(X), VMDK, QCOW2, E01, `.sparseimage`, `.vdi`, `.aff4`,
    /// ...) or an Apple `.sparsebundle` directory.
    pub fn open_disk_image(&self, path: &str) -> BridgeResult<DeviceInfo> {
        let p = absolute(path)?;
        if !is_image_path(&p) {
            return Err(BridgeError::InvalidInput(if p.is_dir() {
                format!("“{path}” is a folder, not a disk image or .sparsebundle.")
            } else {
                format!("“{path}” isn't a disk image file.")
            }));
        }
        self.register_image(&p)
    }

    fn register_image(&self, p: &Path) -> BridgeResult<DeviceInfo> {
        let canonical = std::fs::canonicalize(p)?;
        let source = Source::open(&canonical)?;
        let info = source.inspect(&self.inner.registry);
        let crypto = Self::probe_containers(&source, &info);
        drop(source);
        let id = format!("img-{:016x}", fnv64(&canonical.to_string_lossy()));
        {
            let mut images = lock(&self.inner.images);
            images.retain(|i| i.id != id);
            images.push(OpenedImage {
                id: id.clone(),
                path: canonical,
                info,
                crypto,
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
        if lock(&self.inner.virtuals).contains_key(device_id) {
            return Ok((virtual_dev::virtual_path(device_id), false));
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
        if let Some(v) = lock(&self.inner.virtuals).get(device_id).cloned() {
            return self.virtual_device_info(&v);
        }
        let desc = self
            .physical_cached()
            .into_iter()
            .find(|d| d.id == device_id)?;
        let smart = lock(&self.inner.smart_cache)
            .get(&desc.path)
            .map(|(_, h)| h.clone());
        Some(self.physical_info(&desc, smart.as_ref()))
    }

    /// Unlocks an encrypted volume with a password or recovery key. The secret is kept
    /// in memory for this run only, to scan and read the volume.
    pub fn unlock_volume(&self, req: UnlockRequest) -> BridgeResult<Vec<DeviceInfo>> {
        virtual_dev::pid_device(&req.partition_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown volume.".into()))?;
        if req.secret.len() > 4096 {
            return Err(BridgeError::InvalidInput("That secret is too long.".into()));
        }
        if self.container_for(&req.partition_id).is_some() {
            // Already unlocked in this run.
            return self.list_devices();
        }
        let block = self.open_block(&req.partition_id)?;
        // LUKS and BitLocker carry signatures: unlock the container itself.
        let probe = bib_crypto::probe_encrypted_container(block.device.as_ref());
        if let Some(info) = probe.clone().filter(|c| c.certain) {
            self.unlock_container(&req, block, info)?;
            return self.list_devices();
        }
        // Filesystem-level encryption (APFS FileVault, ZFS native encryption, bcachefs),
        // else a VeraCrypt guess.
        let mut fs = match self.inner.registry.open_best(Arc::clone(&block.device)) {
            Ok((_, fs)) if fs.info().encrypted => fs,
            Ok(_) => {
                return Err(BridgeError::InvalidInput(
                    "This volume isn't encrypted.".into(),
                ))
            }
            Err(e) => {
                return match probe {
                    Some(info) => {
                        self.unlock_container(&req, block, info)?;
                        self.list_devices()
                    }
                    None => Err(BridgeError::Unsupported(format!(
                        "This volume can't be opened: {e}"
                    ))),
                };
            }
        };
        let fs_kind = fs.info().kind;
        let creds = match (req.method, fs_kind) {
            // bcachefs only has a passphrase: accept it from either field.
            (_, EngineFs::Bcachefs) => UnlockCredentials {
                password: Some(req.secret),
                recovery_key: None,
            },
            (UnlockMethod::Password, _) => UnlockCredentials {
                password: Some(req.secret),
                recovery_key: None,
            },
            // ZFS: the raw 32-byte wrapping key as 64 hex digits (spaces tolerated).
            (UnlockMethod::RecoveryKey, EngineFs::Zfs) => UnlockCredentials {
                password: None,
                recovery_key: Some(req.secret.split_whitespace().collect::<String>()),
            },
            (UnlockMethod::RecoveryKey, _) => UnlockCredentials {
                password: None,
                recovery_key: Some(req.secret),
            },
        };
        // ZFS fails with `BadCredentials` unless the key opens at least one dataset.
        fs.unlock(&creds).map_err(bib_engine::EngineError::from)?;
        drop(fs);
        self.remember_unlock(&req.partition_id, creds);
        self.list_devices()
    }

    /// Keeps the credentials that unlocked `partition_id` for this run (scans, previews,
    /// mounts, backup diffs and exports of the volume read through them) and refreshes
    /// the open scans of that volume.
    fn remember_unlock(&self, partition_id: &str, creds: UnlockCredentials) {
        lock(&self.inner.unlocked).insert(partition_id.to_string(), creds.clone());
        // Scans of this volume can now read contents too. Collect them first and reset
        // their views with the sessions lock released (a reset waits for in-flight reads).
        let affected: Vec<Arc<ScanHandle>> = lock(&self.inner.sessions)
            .values()
            .filter(|h| Self::scan_volume_id(h) == partition_id)
            .cloned()
            .collect();
        for h in affected {
            *lock(&h.creds) = Some(creds.clone());
            Self::reset_views(&h);
        }
    }

    /// The wire id of the volume a scan reads (`<device>:whole` for whole-device scans).
    fn scan_volume_id(h: &ScanHandle) -> String {
        h.partition_id
            .clone()
            .unwrap_or_else(|| partition_id(&h.device_id, None))
    }

    /// Unlock credentials kept for a volume (a partition, or the whole device).
    fn creds_for(&self, device_id: &str, partition: Option<&str>) -> Option<UnlockCredentials> {
        let key = partition
            .map(str::to_string)
            .unwrap_or_else(|| partition_id(device_id, None));
        lock(&self.inner.unlocked).get(&key).cloned()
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

        let resolved = self.resolve_target(&req.device_id, req.partition_id.as_deref())?;
        let (path, is_image) = (resolved.source_path.clone(), resolved.is_image);
        // Fail fast on permissions or missing partition without running slow drive
        // enumeration or synchronous APFS checkpoint walks on the UI-blocking thread.
        let source = self.open_source(&path)?;
        let target = match resolved.target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0,
            _ => source.target(resolved.part)?,
        };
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
        // Initialize the `.bibscan` SQLite database synchronously before returning the
        // session snapshot to the UI, so immediate page pulls never race file creation
        // or schema initialization while the worker discovers history points.
        EngineSession::create(&session_path)?;
        let creds = self.creds_for(&req.device_id, req.partition_id.as_deref());
        let h = Arc::new(ScanHandle {
            id: id.clone(),
            device_id: req.device_id.clone(),
            partition_id: req.partition_id.clone(),
            source_path: path,
            target: resolved.target,
            source_label,
            mode: req.mode,
            engine_mode,
            creds: Mutex::new(creds),
            main: Arc::new(View::new(None, session_path.clone())),
            views: Mutex::new(BTreeMap::new()),
            active: Mutex::new(None),
            stop: Mutex::new(Arc::new(AtomicBool::new(false))),
            pause_requested: AtomicBool::new(false),
            cancel_requested: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            live: Mutex::new(Live::new(fs, target_len)),
            worker: Mutex::new(None),
        });
        drop(source);
        // Re-check under the sessions lock so two concurrent `start_scan` calls for the
        // same drive/partition can never race past the initial check and spawn duplicates.
        {
            let mut sessions = lock(&self.inner.sessions);
            if let Some(existing) = sessions
                .values()
                .find(|cur| {
                    cur.device_id == req.device_id
                        && cur.partition_id == req.partition_id
                        && matches!(
                            lock(&cur.live).state,
                            ScanState::Running | ScanState::Paused
                        )
                })
                .cloned()
            {
                drop(sessions);
                let _ = std::fs::remove_file(&session_path);
                for suffix in ["-wal", "-shm"] {
                    let mut side = session_path.as_os_str().to_owned();
                    side.push(suffix);
                    let _ = std::fs::remove_file(PathBuf::from(side));
                }
                return Ok(existing.snapshot());
            }
            sessions.insert(id.clone(), Arc::clone(&h));
        }
        if let Err(e) = self.spawn_worker(&h) {
            lock(&self.inner.sessions).remove(&id);
            let _ = std::fs::remove_file(&session_path);
            for suffix in ["-wal", "-shm"] {
                let mut side = session_path.as_os_str().to_owned();
                side.push(suffix);
                let _ = std::fs::remove_file(PathBuf::from(side));
            }
            return Err(e);
        }
        Ok(h.snapshot())
    }

    fn spawn_worker(&self, h: &Arc<ScanHandle>) -> BridgeResult<()> {
        let me = self.clone();
        let handle = Arc::clone(h);
        let t = std::thread::Builder::new()
            .name(format!("bib-scan-{}", h.id))
            .spawn(move || me.run_scan(&handle))?;
        *lock(&h.worker) = Some(t);
        Ok(())
    }

    fn run_scan(&self, h: &Arc<ScanHandle>) {
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run_scan_inner(h)));
        if let Err(payload) = outcome {
            // A bug or a corrupt structure the engine didn't catch: never leave the scan
            // stuck in `Running`; what it found so far stays browsable.
            {
                let mut live = lock(&h.live);
                live.state = ScanState::Failed;
                live.phase_label = "Scan stopped by an error".into();
                live.eta = None;
                live.error = Some(format!(
                    "The scan stopped because of an internal error: {}",
                    jobs::panic_message(payload.as_ref())
                ));
                live.finished_ms = Some(now_ms());
            }
            self.checkpoint_recent(&h.main.path);
            self.emit_progress(h, true);
        }
    }

    fn run_scan_inner(&self, h: &Arc<ScanHandle>) {
        if h.closed.load(Ordering::Acquire) {
            return;
        }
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
        if h.closed.load(Ordering::Acquire) {
            return;
        }
        match result {
            Ok(status) => match status {
                ScanStatus::Cancelled => {
                    let paused = {
                        let mut live = lock(&h.live);
                        if h.pause_requested.load(Ordering::Acquire)
                            && !h.cancel_requested.load(Ordering::Acquire)
                        {
                            live.state = ScanState::Paused;
                            true
                        } else {
                            false
                        }
                    };
                    if paused {
                        self.checkpoint_recent(&h.main.path);
                        self.emit_progress(h, true);
                    } else {
                        self.finalize(h, ScanState::Cancelled);
                    }
                }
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
                self.checkpoint_recent(&h.main.path);
                self.emit_progress(h, true);
            }
        }
    }

    /// One run of the engine scanner over the main session.
    fn scan_pass(&self, h: &Arc<ScanHandle>, stop: &Arc<AtomicBool>) -> BridgeResult<ScanStatus> {
        if stop.load(Ordering::Acquire) {
            return Ok(ScanStatus::Cancelled);
        }
        // Wrap the background scan's block device so interactive previews and recovery
        // preempt sequential scan sweeps cleanly instead of queuing behind them.
        let gate = self.inner.io_priority.gate(&h.source_path);
        let stop_reads = Arc::clone(stop);
        let raw_source = self.open_source(&h.source_path)?;
        h.main.seed_source(raw_source.clone());
        let source =
            raw_source.map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate, stop_reads)));
        if stop.load(Ordering::Acquire) {
            return Ok(ScanStatus::Cancelled);
        }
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
                struct StoppableDevice {
                    inner: Arc<dyn BlockDevice>,
                    stop: Arc<AtomicBool>,
                }
                impl BlockDevice for StoppableDevice {
                    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                        if self.stop.load(Ordering::Relaxed) {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "scan stopped",
                            ));
                        }
                        self.inner.read_at(offset, buf)
                    }
                    fn len(&self) -> u64 {
                        self.inner.len()
                    }
                    fn block_size(&self) -> u32 {
                        self.inner.block_size()
                    }
                }
                let stoppable: Arc<dyn BlockDevice> = Arc::new(StoppableDevice {
                    inner: Arc::clone(&target.device),
                    stop: Arc::clone(stop),
                });
                let history: Vec<EngineHistory> = self
                    .inner
                    .registry
                    .best_match(stoppable.as_ref())
                    .and_then(|m| m.driver.open(Arc::clone(&stoppable)).ok())
                    .and_then(|fs| {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            fs.history_points()
                        }))
                        .ok()
                        .and_then(Result::ok)
                    })
                    .unwrap_or_default();
                if !history.is_empty() && !stop.load(Ordering::Acquire) {
                    {
                        let mut live = lock(&h.live);
                        live.counts.checkpoints = history.len() as u64;
                        live.history = history;
                    }
                    self.emit_progress(h, true);
                }
            }
        }
        if stop.load(Ordering::Acquire) {
            return Ok(ScanStatus::Cancelled);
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
            custom_rules: self.compiled_rules(),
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

    /// Refreshes the recent-sessions record every few seconds while a scan runs, so a
    /// crash leaves a resumable entry with current counts.
    fn maybe_checkpoint_recent(&self, h: &ScanHandle, reader: &EngineSession) {
        const EVERY: Duration = Duration::from_secs(5);
        {
            let mut live = lock(&h.live);
            if live.last_recent.is_some_and(|t| t.elapsed() < EVERY) {
                return;
            }
            live.last_recent = Some(Instant::now());
        }
        self.checkpoint_recent_with(reader);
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
                    live.last_recent = Some(Instant::now());
                }
                self.checkpoint_recent_with(reader);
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
                self.maybe_checkpoint_recent(h, reader);
                self.emit_progress(h, false);
            }
            EngineEvent::EntriesBatch(batch) | EngineEvent::CarvedBatch(batch) => {
                if self.inner.pull_mode {
                    // In pull mode (desktop webview), update lightweight counters and emit
                    // only throttled Progress events for newly inserted rows (which the UI
                    // pulls monotonically via `get_entries_page`). Already-seen IDs in an
                    // `EntriesBatch` are in-place orphan upgrades or newly resolved parent
                    // links whose row id <= pullCursor, so push targeted `ScanEvent::Entries`
                    // upserts for them.
                    let updated_ids: Vec<i64> = {
                        let mut live = lock(&h.live);
                        let empty = EntryDetails::default();
                        let mut updated = Vec::new();
                        for e in &batch {
                            if e.carved.is_none() && live.seen.contains(&e.id) {
                                updated.push(e.id);
                            } else {
                                live.count(e, &empty);
                            }
                        }
                        updated
                    };
                    if !updated_ids.is_empty() {
                        const UPSERT_CHUNK: usize = 1024;
                        for chunk in updated_ids.chunks(UPSERT_CHUNK) {
                            let Ok(rows) = reader.entries_by_ids(chunk) else {
                                break;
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
                                    if let Some(i) =
                                        d.fs_meta.get("inode").and_then(serde_json::Value::as_u64)
                                    {
                                        live.inode_of.insert(e.id, i);
                                    }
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
                        }
                    }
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
        if h.closed.load(Ordering::Acquire) {
            return;
        }
        {
            let mut live = lock(&h.live);
            live.phase = PhaseKey::Finalizing;
            live.phase_label = "Checking file contents and removing duplicates".into();
        }
        self.emit_progress(h, true);
        let cancelled = state == ScanState::Cancelled || h.cancel_requested.load(Ordering::Acquire);
        if cancelled {
            // Cancelled scans must stop promptly without reopening a slow drive or
            // running disk-reading deduplication/verification passes.
            if let Ok(s) = EngineSession::open(&h.main.path) {
                let _ = deduplicate_session(&s);
                s.checkpoint_wal();
            }
        } else {
            let creds = h.creds();
            let stop = Arc::clone(&lock(&h.stop));
            match EngineSession::open(&h.main.path)
                .map_err(BridgeError::from)
                .and_then(|s| open_recovery_ctx_paced(&self.inner, s, creds.as_ref(), stop))
            {
                Ok(ctx) => {
                    let _ = deduplicate(&ctx);
                    let cancel = || {
                        h.cancel_requested.load(Ordering::Acquire)
                            || h.closed.load(Ordering::Acquire)
                    };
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
        }
        if h.closed.load(Ordering::Acquire) {
            return;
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
        self.checkpoint_recent(&h.main.path);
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
                if !late.closed.load(Ordering::Acquire) && lock(&late.live).state == state {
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
                let page = s.entries_after(after, 8000)?;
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
                let page = s.entries_after_summary(after, 8000)?;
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
        if let Some(cached) = *lock(&view.vol) {
            return cached;
        }
        if view.xid.is_none() {
            if let Some(v) = lock(&h.live).vol {
                *lock(&view.vol) = Some(v);
                return v;
            }
        }
        let creds = h.creds();
        let fetched = view
            .with_session(&self.inner, creds.as_ref(), |s| {
                let meta = s.scan_meta()?;
                let vol = s.volume()?;
                if meta.is_none() && vol.is_none() {
                    return Ok(None);
                }
                Ok(Some(VolumeCtx {
                    fs: vol.map_or(EngineFs::Raw, |v| v.kind),
                    target_offset: meta.map_or(0, |m| m.target.offset_bytes),
                }))
            })
            .ok()
            .flatten();
        if let Some(v) = fetched {
            *lock(&view.vol) = Some(v);
            v
        } else {
            VolumeCtx {
                fs: EngineFs::Raw,
                target_offset: 0,
            }
        }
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
        {
            let live = lock(&h.live);
            if live.state != ScanState::Running {
                return Err(BridgeError::InvalidInput("This scan isn't running.".into()));
            }
            if !h.cancel_requested.load(Ordering::Acquire) {
                h.pause_requested.store(true, Ordering::Release);
            }
            lock(&h.stop).store(true, Ordering::Release);
        }
        self.inner.io_priority.wake_all();
        Ok(())
    }

    /// Continues a paused scan where it stopped.
    pub fn resume_scan(&self, session_id: &str) -> BridgeResult<()> {
        let h = self.handle(session_id)?;
        // Claim the scan atomically (Paused -> Running under the `live` lock), so a
        // double click or two windows can never start two workers on one session. The
        // fresh stop flag is installed before the claim is visible, so a Cancel that
        // sees `Running` always reaches the new worker.
        {
            let mut live = lock(&h.live);
            if live.state != ScanState::Paused {
                return Err(BridgeError::InvalidInput("This scan isn't paused.".into()));
            }
            *lock(&h.stop) = Arc::new(AtomicBool::new(false));
            h.pause_requested.store(false, Ordering::Relaxed);
            h.cancel_requested.store(false, Ordering::Relaxed);
            live.state = ScanState::Running;
        }
        // The previous worker already reported `Paused`; let it finish its last event.
        let previous = lock(&h.worker).take();
        if let Some(t) = previous {
            let _ = t.join();
        }
        let unclaim = |err: BridgeError| {
            let mut live = lock(&h.live);
            live.state = if h.cancel_requested.load(Ordering::Relaxed) {
                live.finished_ms = Some(now_ms());
                ScanState::Cancelled
            } else {
                ScanState::Paused
            };
            drop(live);
            self.emit_progress(&h, true);
            Err(err)
        };
        if !self.source_available(&h.source_path) {
            return unclaim(BridgeError::NotFound(
                if virtual_dev::is_virtual_path(&h.source_path) {
                    "This drive isn't available: unlock the volume, assemble the array or \
                     connect the drive again to continue."
                        .to_string()
                } else {
                    format!(
                        "{} isn't available. Connect the drive or put the disk image back to \
                         continue.",
                        h.source_path.display()
                    )
                },
            ));
        }
        // Spawn only while the session is still open (holding the sessions lock, so a
        // concurrent `close_session` either sees the new worker's stop flag or runs
        // first and leaves nothing to resume).
        let sessions = lock(&self.inner.sessions);
        if !sessions
            .get(session_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, &h))
        {
            drop(sessions);
            return unclaim(BridgeError::NotFound("That scan is no longer open.".into()));
        }
        let spawned = self.spawn_worker(&h);
        drop(sessions);
        match spawned {
            Ok(()) => Ok(()),
            Err(e) => unclaim(e),
        }
    }

    /// Stops a scan for good; what it found stays browsable.
    pub fn cancel_scan(&self, session_id: &str) -> BridgeResult<()> {
        let h = self.handle(session_id)?;
        let transitioned_from_paused = {
            let mut live = lock(&h.live);
            match live.state {
                ScanState::Running => {
                    h.cancel_requested.store(true, Ordering::Release);
                    h.pause_requested.store(false, Ordering::Release);
                    lock(&h.stop).store(true, Ordering::Release);
                    false
                }
                ScanState::Paused => {
                    h.cancel_requested.store(true, Ordering::Release);
                    h.pause_requested.store(false, Ordering::Release);
                    live.state = ScanState::Cancelled;
                    live.finished_ms = Some(now_ms());
                    true
                }
                _ => false,
            }
        };
        if transitioned_from_paused {
            self.checkpoint_recent(&h.main.path);
            self.emit_progress(&h, true);
        } else {
            self.inner.io_priority.wake_all();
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
            // Finalizing happens while the state is still `running`; also wait for the worker
            // thread to finish emitting its terminal progress event before returning.
            let state_done = lock(&h.live).state != ScanState::Running;
            let worker_done = lock(&h.worker)
                .as_ref()
                .is_none_or(std::thread::JoinHandle::is_finished);
            if (state_done && worker_done) || start.elapsed() > timeout {
                return Ok(h.snapshot());
            }
            std::thread::sleep(Duration::from_millis(10));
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
            if dest.exists() && !EngineSession::is_session_file(&dest) {
                return Err(BridgeError::InvalidInput(format!(
                    "“{}” already exists and isn't a BringItBack scan; choose another name.",
                    display_name(&dest)
                )));
            }
            // Write VACUUM INTO to a unique same-directory temp file and rename atomically
            // so concurrent saves never race `remove_file` or leave a truncated file, and
            // run on a dedicated connection so `get_entries_page`/`stream_info` stay fast.
            let seq = self.inner.seq.fetch_add(1, Ordering::Relaxed);
            let mut tmp = dest.as_os_str().to_owned();
            tmp.push(format!(".tmp-{}-{seq}", std::process::id()));
            let tmp = PathBuf::from(tmp);
            let copied = (|| -> BridgeResult<()> {
                let s = EngineSession::open(&h.main.path)?;
                s.save_copy(&tmp)?;
                std::fs::rename(&tmp, &dest)?;
                Ok(())
            })();
            if copied.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            copied?;
        }
        lock(&h.live).saved_path = Some(dest.to_string_lossy().into_owned());
        self.checkpoint_recent(&h.main.path);
        if !same {
            self.checkpoint_recent(&dest);
        }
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
        let virtual_ids = virtual_dev::is_virtual_path(&source_path)
            .then(|| self.ids_for_source_path(&meta.source_path))
            .flatten();
        let device_id = if let Some((d, _)) = &virtual_ids {
            d.clone()
        } else if is_image_path(&source_path) {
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
        let pid = match &virtual_ids {
            Some((_, Some(p))) => p.clone(),
            _ => partition_id(&device_id, meta.target.partition),
        };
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
            partition_id: if matches!(&virtual_ids, Some((_, Some(_)))) {
                Some(pid.clone())
            } else {
                meta.target.partition.map(|_| pid.clone())
            },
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
            closed: AtomicBool::new(false),
            live: Mutex::new(live),
            worker: Mutex::new(None),
        });
        self.refresh_from_db(&h);
        lock(&self.inner.sessions).insert(id, Arc::clone(&h));
        self.checkpoint_recent(&h.main.path);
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
            Ok(s.entries_after_summary(after_id, lim.saturating_add(1))?)
        })?;
        let has_more = rows.len() as u64 > lim;
        if has_more {
            rows.truncate(usize::try_from(lim).unwrap_or(9_999));
        }
        let next_cursor = rows.last().map(|(e, _)| e.id).unwrap_or(after_id);
        let vol = self.view_vol(&h, &view);
        // Update/read parent inodes under a short lock, then build wire entries unlocked.
        let parent_inodes: Vec<u64> = {
            let mut live = lock(&h.live);
            let mut out = Vec::with_capacity(rows.len());
            for (e, d) in &rows {
                if let Some(inode) = d.fs_meta.get("inode").and_then(serde_json::Value::as_u64) {
                    live.inode_of.insert(e.id, inode);
                }
                let parent = e
                    .parent_id
                    .and_then(|p| live.inode_of.get(&p).copied())
                    .unwrap_or(0);
                out.push(parent);
            }
            out
        };
        let mut entries = Vec::with_capacity(rows.len());
        for ((e, d), parent) in rows.iter().zip(parent_inodes) {
            if convert::is_hidden_duplicate(e, d) {
                continue;
            }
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
                let page = s.entries_after_summary(after, 8000)?;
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
                let page = s.entries_after_summary(after, 8000)?;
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
        let mut cache = lock(&self.inner.preview_bytes_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let bytes = &item.1;
        let start = usize::try_from(offset).ok();
        let slice = match start {
            None => None,
            Some(s) if s >= bytes.len() => Some(Vec::new()),
            Some(s) => {
                let end = s.saturating_add(len).min(bytes.len());
                bytes.get(s..end).map(|b| b.to_vec())
            }
        };
        cache.push(item);
        slice
    }

    fn cached_preview_full(&self, session_id: &str, entry_id: &str) -> Option<Vec<u8>> {
        let mut cache = lock(&self.inner.preview_bytes_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    fn cache_preview_bytes(&self, session_id: &str, entry_id: &str, bytes: Vec<u8>) {
        if bytes.is_empty() || bytes.len() as u64 > PREVIEW_CACHE_MAX_BYTES {
            return;
        }
        let mut cache = lock(&self.inner.preview_bytes_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        let mut total: usize = cache.iter().map(|(_, b)| b.len()).sum();
        while !cache.is_empty()
            && (cache.len() >= PREVIEW_CACHE_MAX_ENTRIES
                || total.saturating_add(bytes.len()) > PREVIEW_CACHE_MAX_TOTAL_BYTES)
        {
            let evicted = cache.remove(0);
            total = total.saturating_sub(evicted.1.len());
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), bytes));
    }

    fn cached_transcode(&self, session_id: &str, entry_id: &str) -> Option<TranscodedPreview> {
        let mut cache = lock(&self.inner.transcode_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    fn cache_transcode(&self, session_id: &str, entry_id: &str, v: TranscodedPreview) {
        let mut cache = lock(&self.inner.transcode_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= TRANSCODE_CACHE_ENTRIES {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), v));
    }

    fn cached_raw_thumb(&self, session_id: &str, entry_id: &str) -> Option<RawThumbCacheEntry> {
        let mut cache = lock(&self.inner.raw_thumb_cache);
        let pos = cache
            .iter()
            .position(|((s, e), _)| s == session_id && e == entry_id)?;
        let item = cache.remove(pos);
        let out = item.1.clone();
        cache.push(item);
        Some(out)
    }

    fn cache_raw_thumb(&self, session_id: &str, entry_id: &str, entry: RawThumbCacheEntry) {
        const MAX_CACHED_RAW_THUMBS: usize = 16;
        let mut cache = lock(&self.inner.raw_thumb_cache);
        cache.retain(|((s, e), _)| !(s == session_id && e == entry_id));
        if cache.len() >= MAX_CACHED_RAW_THUMBS {
            cache.remove(0);
        }
        cache.push(((session_id.to_string(), entry_id.to_string()), entry));
    }

    /// Reads up to `len` bytes of an entry at `offset` (previews, the preview protocol).
    pub fn read_entry(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
    ) -> BridgeResult<Vec<u8>> {
        self.read_entry_priority(session_id, entry_id, offset, len, false, 0)
    }

    /// Priority-aware entry read used by `bib-preview://` so grid thumbnails (`thumb=true`)
    /// use the dedicated thumbnail context/gate and never block full `/file/...` previews.
    pub(crate) fn read_entry_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        offset: u64,
        len: usize,
        thumb: bool,
        entry_size: u64,
    ) -> BridgeResult<Vec<u8>> {
        if let Some(hit) = self.cached_preview_slice(session_id, entry_id, offset, len) {
            return Ok(hit);
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let bytes = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(ctx.read_entry_range(id, offset, len)?)
            })?
        };
        if offset == 0
            && entry_size > 0
            && entry_size <= PREVIEW_CACHE_MAX_BYTES
            && bytes.len() as u64 == entry_size
        {
            self.cache_preview_bytes(session_id, entry_id, bytes.clone());
        }
        Ok(bytes)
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
            transcode: !is_raw_image && convert::needs_raster_transcode(e.extension.as_deref()),
        })
    }

    /// A display-ready PNG (or embedded JPEG) of a TIFF, PSD, EXR, HDR, WebP, HEIC or
    /// AVIF entry, decoded once and cached: `(mime, bytes, width, height)`. `None` when
    /// the format needs no transcoding or the data can't be decoded.
    pub fn read_transcoded_preview(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<Option<TranscodedPreview>> {
        self.read_transcoded_preview_priority(session_id, entry_id, false)
    }

    pub(crate) fn read_transcoded_preview_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<TranscodedPreview>> {
        if let Some(hit) = self.cached_transcode(session_id, entry_id) {
            return Ok(Some(hit));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let ext = e.extension.clone().unwrap_or_default();
        if !convert::needs_raster_transcode(Some(&ext))
            || e.size == 0
            || e.size > TRANSCODE_MAX_SOURCE
        {
            return Ok(None);
        }
        // Hold `DeviceGate` and `View`'s recovery context ONLY for the disk read; release
        // both before CPU raster decoding and PNG encoding so other previews and the
        // background scanner never stall behind pure CPU work.
        let bytes = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                Ok(ctx.read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))?)
            })?
        };
        let decoded =
            bib_carver::raster_preview::transcode_preview_to_png(&ext, &bytes, TRANSCODE_MAX_DIM)
                .map(|p| {
                    (
                        p.mime,
                        p.bytes,
                        p.source_width.unwrap_or(p.width),
                        p.source_height.unwrap_or(p.height),
                    )
                });
        if let Some(ref d) = decoded {
            self.cache_transcode(session_id, entry_id, d.clone());
        }
        Ok(decoded)
    }

    /// Extracts the largest embedded JPEG preview from a camera RAW entry (cached so
    /// `get_preview` + `bib-preview://` don't parse the same RAW file twice).
    pub fn read_raw_preview_jpeg(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> BridgeResult<Option<Vec<u8>>> {
        self.read_raw_preview_jpeg_priority(session_id, entry_id, false)
    }

    pub(crate) fn read_raw_preview_jpeg_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<Vec<u8>>> {
        if let Some(hit) = self.cached_raw_thumb(session_id, entry_id) {
            return Ok(Some(hit.jpeg_bytes));
        }
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        if !convert::is_camera_raw(e.extension.as_deref()) {
            return Ok(None);
        }
        let extracted = {
            let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
            view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
                let reader = EntryReadAt::open(ctx, id)?;
                Ok(
                    bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(|p| {
                        RawThumbCacheEntry {
                            jpeg_bytes: p.jpeg_bytes,
                            width: p.width,
                            height: p.height,
                            source_format: p.source_format,
                        }
                    }),
                )
            })?
        };
        if let Some(ref entry) = extracted {
            self.cache_raw_thumb(session_id, entry_id, entry.clone());
        }
        Ok(extracted.map(|p| p.jpeg_bytes))
    }

    /// Extracts an embedded JPEG/PNG cover-art or camera thumbnail atom from an MP4/M4V/MOV
    /// entry without writing anything to disk. Returns `Ok(None)` when the file is another
    /// container or carries no embedded thumbnail.
    pub(crate) fn read_video_embedded_thumb_priority(
        &self,
        session_id: &str,
        entry_id: &str,
        thumb: bool,
    ) -> BridgeResult<Option<(&'static str, Vec<u8>)>> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let e = view.with_session(&self.inner, creds.as_ref(), |s| {
            s.get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))
        })?;
        let ext = e
            .extension
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "mp4" | "m4v" | "mov") || e.size == 0 {
            return Ok(None);
        }
        let _io = self.inner.io_priority.enter_for(&h.source_path, thumb);
        view.with_ctx_for(&self.inner, creds.as_ref(), thumb, |ctx| {
            let mut reader = |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
            Ok(media::movie_thumbnail(e.size, &mut reader))
        })
    }

    /// Classifies content status from an already-read full buffer in RAM (avoiding
    /// redundant head + tail disk seeks for deleted files during preview).
    fn classify_from_full_bytes(entry: &SessionEntry, bytes: &[u8]) -> EngineContentStatus {
        if bytes.is_empty() {
            return EngineContentStatus::Unchecked;
        }
        let probe = bib_engine::verify::PROBE_LEN;
        let head = bytes.get(..bytes.len().min(probe)).unwrap_or(bytes);
        let tail = bytes
            .get(bytes.len().saturating_sub(probe)..)
            .unwrap_or(bytes);
        bib_engine::verify::classify_content(entry.extension.as_deref(), entry.deleted, head, tail)
    }

    fn persist_content_status(
        &self,
        view: &View,
        creds: Option<&UnlockCredentials>,
        is_running: bool,
        id: i64,
        status: EngineContentStatus,
    ) {
        if !is_running {
            let _ = view.with_session(&self.inner, creds, |s| {
                let _ = s.set_content_statuses(&[(id, status)]);
                Ok(())
            });
        }
    }

    /// What the preview pane shows for an entry. Media is streamed separately through
    /// the `bib-preview` protocol; text comes back inline.
    pub fn get_preview(&self, session_id: &str, entry_id: &str) -> BridgeResult<PreviewPayload> {
        let (h, view, id) = self.entry_view(session_id, entry_id)?;
        let creds = h.creds();
        let url = |kind: &str| format!("bib-preview:{kind}/{session_id}/{entry_id}");
        let (entry, stored_status) = view.with_session(&self.inner, creds.as_ref(), |s| {
            let e = s
                .get_entry(id)?
                .ok_or_else(|| BridgeError::NotFound("That file isn't in this scan.".into()))?;
            let st = s.content_status(id)?;
            Ok((e, st))
        })?;
        if entry.kind == EntryKind::Directory {
            return Ok(PreviewPayload::None {
                reason: "Folders don't have a preview. Open it to see what's inside.".into(),
            });
        }
        if entry.size == 0 {
            return Ok(PreviewPayload::None {
                reason: "This file is empty.".into(),
            });
        }
        let ext = entry.extension.clone().unwrap_or_default();
        let kind = preview_kind(entry.kind, entry.extension.as_deref());
        let is_running = lock(&h.live).state == ScanState::Running;
        let pre_status = stored_status.or_else(|| {
            ((!entry.deleted && is_running) || entry.carved.is_some())
                .then_some(EngineContentStatus::Verified)
        });
        if let Some(early) = Self::early_reject_preview(pre_status, kind, &ext) {
            return Ok(early);
        }

        // Fast-path RAM cache hits: zero disk I/O, zero `View` ctx lock, zero `DeviceGate`.
        if kind == PreviewKind::Image {
            if convert::is_camera_raw(Some(&ext)) {
                if let Some(raw) = self.cached_raw_thumb(session_id, entry_id) {
                    return Ok(PreviewPayload::Image {
                        url: url("file"),
                        width: raw.width.unwrap_or(0),
                        height: raw.height.unwrap_or(0),
                        format: format!("{} RAW", raw.source_format),
                        exif: None,
                        damaged_from_row: None,
                    });
                }
            } else if convert::needs_raster_transcode(Some(&ext))
                && entry.size <= TRANSCODE_MAX_SOURCE
            {
                if let Some((_, _, width, height)) = self.cached_transcode(session_id, entry_id) {
                    return Ok(PreviewPayload::Image {
                        url: url("file"),
                        width,
                        height,
                        format: ext.to_ascii_uppercase(),
                        exif: None,
                        damaged_from_row: None,
                    });
                }
            } else if entry.size <= PREVIEW_CACHE_MAX_BYTES {
                if let Some(cached_bytes) = self.cached_preview_full(session_id, entry_id) {
                    let status = pre_status.unwrap_or_else(|| {
                        let s = Self::classify_from_full_bytes(&entry, &cached_bytes);
                        self.persist_content_status(&view, creds.as_ref(), is_running, id, s);
                        s
                    });
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    return Ok(Self::finalize_raster_preview(
                        &cached_bytes,
                        &ext,
                        status,
                        &url,
                    ));
                }
            }
        }

        let res = self.build_preview_unlocked(
            &h,
            &view,
            creds.as_ref(),
            session_id,
            entry_id,
            &entry,
            kind,
            pre_status,
            is_running,
            &url,
        );
        Ok(match res {
            Ok(p) => p,
            Err(BridgeError::Unsupported(m)) => PreviewPayload::None { reason: m },
            Err(e) => PreviewPayload::None {
                reason: format!("This file can't be read right now: {e}"),
            },
        })
    }

    fn early_reject_preview(
        status: Option<EngineContentStatus>,
        kind: PreviewKind,
        ext: &str,
    ) -> Option<PreviewPayload> {
        let status = status?;
        if status == EngineContentStatus::ZeroedTrim {
            return Some(PreviewPayload::None {
                reason: "This file's blocks read back as zeros: the drive erased them after the \
                         file was deleted (TRIM). Its name and details are known, but its \
                         contents can't be recovered."
                    .into(),
            });
        }
        // Best-effort previews for photos and text: even when `HeaderMismatch` is flagged
        // (e.g. a misnamed image, a partially damaged photo, or text with a few stray bytes),
        // still attempt to preview if the bytes look decodable; the detail pane shows a
        // caution banner alongside the preview.
        if status == EngineContentStatus::HeaderMismatch
            && !matches!(
                kind,
                PreviewKind::None | PreviewKind::Image | PreviewKind::Text
            )
        {
            return Some(PreviewPayload::None {
                reason: format!(
                    "The data where this file was no longer looks like a .{ext} file; its \
                     blocks were probably reused. Recovering it may give a damaged file."
                ),
            });
        }
        None
    }

    fn finalize_raster_preview(
        head_bytes: &[u8],
        ext: &str,
        status: EngineContentStatus,
        url: &dyn Fn(&str) -> String,
    ) -> PreviewPayload {
        let parsed = media::image_info(head_bytes);
        // If the header failed verification AND we don't recognize any raster image
        // signature in the first 256 KiB, fall back cleanly instead of sending
        // garbage to `<img>`.
        if status == EngineContentStatus::HeaderMismatch
            && parsed.is_none()
            && media::sniff_image_mime(head_bytes).is_none()
        {
            return PreviewPayload::None {
                reason: format!(
                    "The data where this file was no longer looks like a .{ext} image; its \
                     blocks were probably reused. You can still inspect raw bytes in Hex \
                     view or try recovering it."
                ),
            };
        }
        let (width, height, format) = parsed.map(|(w, h, f)| (w, h, f.to_string())).unwrap_or((
            0,
            0,
            ext.to_ascii_uppercase(),
        ));
        PreviewPayload::Image {
            url: url("file"),
            width,
            height,
            format,
            exif: None,
            damaged_from_row: None,
        }
    }

    /// Reads the minimal bytes needed under `DeviceGate` + `View::interactive_conn`, then
    /// drops both BEFORE running CPU-heavy decoding, PNG transcoding, or parsing.
    #[allow(clippy::too_many_arguments)]
    fn build_preview_unlocked(
        &self,
        h: &ScanHandle,
        view: &View,
        creds: Option<&UnlockCredentials>,
        session_id: &str,
        entry_id: &str,
        e: &SessionEntry,
        kind: PreviewKind,
        pre_status: Option<EngineContentStatus>,
        is_running: bool,
        url: &dyn Fn(&str) -> String,
    ) -> BridgeResult<PreviewPayload> {
        let ext = e.extension.clone().unwrap_or_default();
        let id = e.id;

        match kind {
            PreviewKind::Image => {
                if convert::is_camera_raw(Some(&ext)) {
                    let (status, raw) = {
                        let _io = self.inner.io_priority.enter(&h.source_path);
                        view.with_ctx(&self.inner, creds, |ctx| {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, None));
                            }
                            let extracted = EntryReadAt::open(ctx, id).ok().and_then(|reader| {
                                bib_carver::raw_thumb::extract_raw_preview(&reader, 16 << 20).map(
                                    |p| RawThumbCacheEntry {
                                        jpeg_bytes: p.jpeg_bytes,
                                        width: p.width,
                                        height: p.height,
                                        source_format: p.source_format,
                                    },
                                )
                            });
                            Ok((st, extracted))
                        })?
                    };
                    if pre_status.is_none() {
                        self.persist_content_status(view, creds, is_running, id, status);
                    }
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    if let Some(raw) = raw {
                        let width = raw.width.unwrap_or(0);
                        let height = raw.height.unwrap_or(0);
                        let format = format!("{} RAW", raw.source_format);
                        self.cache_raw_thumb(session_id, entry_id, raw);
                        return Ok(PreviewPayload::Image {
                            url: url("file"),
                            width,
                            height,
                            format,
                            exif: None,
                            damaged_from_row: None,
                        });
                    }
                    return Ok(PreviewPayload::None {
                        reason: format!(
                            "No embedded JPEG preview was found in this .{} RAW file. Recover it to open it.",
                            ext.to_ascii_uppercase()
                        ),
                    });
                }

                if convert::needs_raster_transcode(Some(&ext)) && e.size <= TRANSCODE_MAX_SOURCE {
                    // Single disk read under lock+gate, then release BOTH before CPU decode & PNG encode!
                    let bytes = {
                        let _io = self.inner.io_priority.enter(&h.source_path);
                        view.with_ctx(&self.inner, creds, |ctx| {
                            Ok(ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default())
                        })?
                    };
                    let status = pre_status.unwrap_or_else(|| {
                        let s = Self::classify_from_full_bytes(e, &bytes);
                        self.persist_content_status(view, creds, is_running, id, s);
                        s
                    });
                    if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                        return Ok(early);
                    }
                    let decoded = bib_carver::raster_preview::transcode_preview_to_png(
                        &ext,
                        &bytes,
                        TRANSCODE_MAX_DIM,
                    )
                    .map(|p| {
                        (
                            p.mime,
                            p.bytes,
                            p.source_width.unwrap_or(p.width),
                            p.source_height.unwrap_or(p.height),
                        )
                    });
                    if let Some(v) = decoded {
                        let (_, _, width, height) = v;
                        self.cache_transcode(session_id, entry_id, v);
                        return Ok(PreviewPayload::Image {
                            url: url("file"),
                            width,
                            height,
                            format: ext.to_ascii_uppercase(),
                            exif: None,
                            damaged_from_row: None,
                        });
                    }
                    if !matches!(
                        ext.as_str(),
                        "webp" | "avif" | "heic" | "heif" | "tif" | "tiff"
                    ) {
                        return Ok(PreviewPayload::None {
                            reason: format!(
                                "This .{ext} file couldn't be decoded for a preview; it may be \
                                 damaged or use an unsupported variant. Recover it to open it."
                            ),
                        });
                    }
                    if e.size <= PREVIEW_CACHE_MAX_BYTES && bytes.len() as u64 == e.size {
                        self.cache_preview_bytes(session_id, entry_id, bytes.clone());
                    }
                    return Ok(Self::finalize_raster_preview(&bytes, &ext, status, url));
                }

                // Regular raster image (JPEG, PNG, GIF, BMP, WebP, ...):
                // For files <= 4 MiB, read the whole file ONCE (classifying deleted files
                // from the same buffer with ZERO extra head/tail seeks!) and cache it in RAM.
                let read_full = e.size <= PREVIEW_CACHE_MAX_BYTES;
                let (status, head_bytes) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        if read_full {
                            let full = ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default();
                            let st = pre_status
                                .unwrap_or_else(|| Self::classify_from_full_bytes(e, &full));
                            Ok((st, full))
                        } else {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, Vec::new()));
                            }
                            let head = ctx
                                .read_entry_range(
                                    id,
                                    0,
                                    usize::try_from(e.size.min(256 * 1024)).unwrap_or(0),
                                )
                                .unwrap_or_default();
                            Ok((st, head))
                        }
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if read_full && !head_bytes.is_empty() && head_bytes.len() as u64 == e.size {
                    self.cache_preview_bytes(session_id, entry_id, head_bytes.clone());
                }
                Ok(Self::finalize_raster_preview(
                    &head_bytes,
                    &ext,
                    status,
                    url,
                ))
            }

            PreviewKind::Text => {
                let read_full = e.size <= MAX_TEXT_PREVIEW;
                let (status, bytes) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        if read_full {
                            let full = ctx
                                .read_entry_range(id, 0, usize::try_from(e.size).unwrap_or(0))
                                .unwrap_or_default();
                            let st = pre_status
                                .unwrap_or_else(|| Self::classify_from_full_bytes(e, &full));
                            Ok((st, full))
                        } else {
                            let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                            if st == EngineContentStatus::ZeroedTrim {
                                return Ok((st, Vec::new()));
                            }
                            let head = ctx
                                .read_entry_range(
                                    id,
                                    0,
                                    usize::try_from(e.size.min(MAX_TEXT_PREVIEW)).unwrap_or(0),
                                )
                                .unwrap_or_default();
                            Ok((st, head))
                        }
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if status == EngineContentStatus::HeaderMismatch {
                    let printable = bytes
                        .iter()
                        .filter(|&&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
                        .count();
                    if bytes.is_empty() || printable * 4 < bytes.len() * 3 {
                        return Ok(PreviewPayload::None {
                            reason: format!(
                                "The data where this file was no longer looks like a .{ext} text \
                                 file; its blocks were probably reused. Inspect it in Hex view or \
                                 recover it to check."
                            ),
                        });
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
                Ok(PreviewPayload::Text {
                    language,
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                    truncated: e.size > MAX_TEXT_PREVIEW,
                })
            }

            PreviewKind::Pdf => {
                // Probe only the first and last 256 KiB (not 8 MiB) so large PDFs open
                // instantly; pdf.js streams exact pages via HTTP Range requests.
                const PDF_PROBE: u64 = 256 * 1024;
                let (status, probe) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let head_len = usize::try_from(e.size.min(PDF_PROBE)).unwrap_or(0);
                        let mut buf = ctx.read_entry_range(id, 0, head_len).unwrap_or_default();
                        let tail = if e.size > PDF_PROBE {
                            let tail_off = e.size.saturating_sub(PDF_PROBE);
                            ctx.read_entry_range(id, tail_off, PDF_PROBE as usize).ok()
                        } else {
                            None
                        };
                        let st = pre_status.unwrap_or_else(|| {
                            let probe_n = bib_engine::verify::PROBE_LEN;
                            let h_slice = buf.get(..buf.len().min(probe_n)).unwrap_or(&buf);
                            let t_slice = match &tail {
                                Some(t) => t.get(t.len().saturating_sub(probe_n)..).unwrap_or(t),
                                None => {
                                    buf.get(buf.len().saturating_sub(probe_n)..).unwrap_or(&buf)
                                }
                            };
                            bib_engine::verify::classify_content(
                                e.extension.as_deref(),
                                e.deleted,
                                h_slice,
                                t_slice,
                            )
                        });
                        if let Some(t) = tail {
                            buf.extend_from_slice(&t);
                        }
                        Ok((st, buf))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                Ok(PreviewPayload::Pdf {
                    url: url("file"),
                    page_count: if e.size <= PDF_PROBE * 2 {
                        media::pdf_page_count(&probe)
                    } else {
                        None
                    },
                    title: media::pdf_title(&probe),
                })
            }

            PreviewKind::Video => {
                let (status, info) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if matches!(
                            st,
                            EngineContentStatus::ZeroedTrim | EngineContentStatus::HeaderMismatch
                        ) {
                            return Ok((st, None));
                        }
                        let mut reader =
                            |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
                        let info = matches!(ext.as_str(), "mp4" | "m4v" | "mov")
                            .then(|| media::movie_info(e.size, &mut reader))
                            .flatten();
                        Ok((st, info))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                Ok(PreviewPayload::Video {
                    url: Some(url("file")),
                    poster_url: url("thumb"),
                    duration_sec: info.as_ref().map_or(0.0, |i| i.duration_sec),
                    width: info.as_ref().map_or(0, |i| i.width),
                    height: info.as_ref().map_or(0, |i| i.height),
                    codec: info
                        .and_then(|i| i.video_codec)
                        .unwrap_or_else(|| ext.to_ascii_uppercase()),
                    damaged: Vec::new(),
                })
            }

            PreviewKind::Audio => {
                let is_mp4_audio = matches!(ext.as_str(), "m4a" | "aac" | "mp4");
                let (status, head_bytes, movie) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if matches!(
                            st,
                            EngineContentStatus::ZeroedTrim | EngineContentStatus::HeaderMismatch
                        ) {
                            return Ok((st, Vec::new(), None));
                        }
                        let head = ctx
                            .read_entry_range(
                                id,
                                0,
                                usize::try_from(e.size.min(1 << 20)).unwrap_or(0),
                            )
                            .unwrap_or_default();
                        let mv = if is_mp4_audio {
                            let mut reader =
                                |off: u64, len: usize| ctx.read_entry_range(id, off, len).ok();
                            media::movie_info(e.size, &mut reader)
                        } else {
                            None
                        };
                        Ok((st, head, mv))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                let (duration, codec) = if is_mp4_audio {
                    movie
                        .map(|i| {
                            (
                                i.duration_sec,
                                i.audio_codec.unwrap_or_else(|| "AAC".into()),
                            )
                        })
                        .unwrap_or((0.0, ext.to_ascii_uppercase()))
                } else {
                    media::audio_info(&head_bytes, e.size)
                        .unwrap_or((0.0, ext.to_ascii_uppercase()))
                };
                Ok(PreviewPayload::Audio {
                    url: Some(url("file")),
                    duration_sec: duration,
                    codec,
                    peaks: if ext == "wav" {
                        media::wav_peaks(&head_bytes, 64)
                    } else {
                        Vec::new()
                    },
                    damaged: Vec::new(),
                })
            }

            PreviewKind::None => {
                let (status, payload) = {
                    let _io = self.inner.io_priority.enter(&h.source_path);
                    view.with_ctx(&self.inner, creds, |ctx| {
                        let st = pre_status.unwrap_or_else(|| verify_entry_content(ctx, e));
                        if st == EngineContentStatus::ZeroedTrim {
                            return Ok((st, None));
                        }
                        // Structured archive listings and Office text first.
                        if convert::has_document_preview(&ext, &e.name) {
                            if let Ok(Some(doc)) = ctx.document_preview(id) {
                                return Ok((st, Some(convert::document_preview_payload(doc))));
                            }
                        }
                        if let Ok(reader) = EntryReadAt::open(ctx, id) {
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
                                if let Ok(summary) =
                                    bib_carver::archive_peek::peek_archive(&reader, 500)
                                {
                                    return Ok((
                                        st,
                                        Some(PreviewPayload::Text {
                                            language: TextLanguage::Plain,
                                            text: format_archive_preview(&summary),
                                            truncated: summary.truncated,
                                        }),
                                    ));
                                }
                            }
                            if matches!(ext.as_str(), "sqlite" | "sqlite3" | "db") {
                                // Cap preview scan to the first 16 MiB so previewing a 500 MB
                                // database stays fast without holding the session lock.
                                struct BoundedReadAt<'a, R>(&'a R, u64);
                                impl<R: bib_carver::ReadAt> bib_carver::ReadAt
                                    for BoundedReadAt<'_, R>
                                {
                                    fn len(&self) -> u64 {
                                        self.0.len().min(self.1)
                                    }
                                    fn read_at(
                                        &self,
                                        offset: u64,
                                        buf: &mut [u8],
                                    ) -> std::io::Result<usize> {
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
                                let res = bib_carver::sqlite_carve::carve_sqlite_deleted(
                                    &bounded, None, 200,
                                );
                                if res.page_size > 0 {
                                    return Ok((
                                        st,
                                        Some(PreviewPayload::Text {
                                            language: TextLanguage::Plain,
                                            text: format_sqlite_preview(&res),
                                            truncated: res.truncated || e.size > 16 << 20,
                                        }),
                                    ));
                                }
                            }
                        }
                        Ok((st, None))
                    })?
                };
                if pre_status.is_none() {
                    self.persist_content_status(view, creds, is_running, id, status);
                }
                if let Some(early) = Self::early_reject_preview(Some(status), kind, &ext) {
                    return Ok(early);
                }
                if let Some(p) = payload {
                    return Ok(p);
                }
                Ok(PreviewPayload::None {
                    reason: if ext.is_empty() {
                        "There's no built-in preview for this file. Recover it to open it.".into()
                    } else {
                        format!(
                            "There's no built-in preview for .{ext} files. Recover it to open it \
                             with its app."
                        )
                    },
                })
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
        let _io = self.inner.io_priority.enter(&h.source_path);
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
        self.open_source(&h.source_path).map_err(|e| {
            BridgeError::NotFound(format!(
                "The scanned drive isn't available ({e}), so the destination can't be checked."
            ))
        })?;
        let same_device = match self.guard_destination(&h.source_path, &dest) {
            Ok(()) => false,
            Err(BridgeError::SameDevice(_)) => true,
            Err(e) => return Err(e),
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
            let _io = self.inner.io_priority.enter(&h.source_path);
            let s = self.open_source(&h.source_path)?;
            self.guard_destination(&h.source_path, &dest)?;
            s
        };
        if let Some(r) = plan.reference_video_path.as_deref() {
            let r = absolute(r)?;
            if !r.is_file() {
                return Err(BridgeError::InvalidInput(
                    "The reference video doesn't exist.".into(),
                ));
            }
        }
        let job_source = Some(h.source_path.clone());
        self.spawn_job(
            "recovery",
            JobKind::Recovery,
            job_source,
            move |me, job, stop| {
                me.run_recovery(job, &h, &plan, groups, source, stop);
            },
        )
    }

    fn emit_recovery(&self, p: &RecoveryProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.recovery_progress(p);
    }

    fn emit_imaging(&self, p: &ImagingProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.imaging_progress(p);
    }

    /// Repairs damaged JPEG and MP4/MOV files just recovered (`repair_media`): the
    /// repaired copy is written next to the original as `name.repaired.ext` (or
    /// `name.repaired (2).ext`, ... when that exists: nothing is ever replaced, and
    /// symlinks planted at the name are never followed). Returns the repaired copies
    /// written, and the files that couldn't be repaired.
    fn repair_recovered(
        &self,
        ctx: &RecoveryContext,
        dest: &Path,
        files: &[bib_engine::RecoveredFile],
        reference: Option<&Path>,
        stop: &AtomicBool,
    ) -> (Vec<RepairedCopy>, Vec<FailedFile>) {
        const MAX_REPAIR: u64 = 512 << 20;
        let mut repaired = Vec::new();
        let mut failed = Vec::new();
        let reference = reference.and_then(|p| std::fs::File::open(p).ok());
        for f in files {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let ext = f
                .path
                .rsplit('.')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let video = matches!(ext.as_str(), "mp4" | "mov" | "m4v");
            if !(video || matches!(ext.as_str(), "jpg" | "jpeg")) || f.size == 0 {
                continue;
            }
            let damaged = f.health != "intact"
                || f.source == bib_fs::EntrySource::RawCarved
                || ctx
                    .session()
                    .content_status(f.entry_id)
                    .ok()
                    .flatten()
                    .is_some_and(|s| s != EngineContentStatus::Verified);
            if !damaged || f.size > MAX_REPAIR {
                continue;
            }
            let written = dest.join(f.path.replace('/', std::path::MAIN_SEPARATOR_STR));
            let name = written
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stem = written
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut out_path: Option<PathBuf> = None;
            let mut digest = String::new();
            let result: Result<bool, String> = (|| {
                let mut write = |data: &dyn Fn(&mut dyn std::io::Write) -> std::io::Result<()>| {
                    use sha2::Digest;
                    use std::io::Write;
                    let (path, file) = create_repaired_sidecar(&written, &stem, &ext)
                        .map_err(|e| e.to_string())?;
                    out_path = Some(path);
                    let mut out = HashingWriter {
                        inner: std::io::BufWriter::new(file),
                        hasher: sha2::Sha256::new(),
                    };
                    data(&mut out).map_err(|e| e.to_string())?;
                    out.flush().map_err(|e| e.to_string())?;
                    digest = out
                        .hasher
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    out.inner
                        .into_inner()
                        .map_err(|e| e.error().to_string())?
                        .sync_all()
                        .map_err(|e| e.to_string())
                };
                if video {
                    let file = std::fs::File::open(&written).map_err(|e| e.to_string())?;
                    let refr = reference.as_ref().map(|r| r as &dyn bib_carver::ReadAt);
                    match bib_carver::repair::repair_mp4(&file, refr) {
                        Ok(media) => {
                            write(&|out| media.write_to(&file, out).map(|_| ()))?;
                            Ok(true)
                        }
                        Err(bib_carver::repair::RepairError::NotDamaged) => Ok(false),
                        Err(e) => Err(e.to_string()),
                    }
                } else {
                    let data = std::fs::read(&written).map_err(|e| e.to_string())?;
                    match bib_carver::repair::repair_jpeg(&data) {
                        Some(r) => {
                            write(&|out| out.write_all(&r.data))?;
                            Ok(true)
                        }
                        None => Ok(false),
                    }
                }
            })();
            match (result, out_path) {
                (Ok(true), Some(path)) => repaired.push(RepairedCopy {
                    path,
                    sha256: digest,
                }),
                (Ok(_), _) => {}
                (Err(reason), path) => {
                    // Only ever remove the file this run created.
                    if let Some(path) = path {
                        let _ = std::fs::remove_file(&path);
                    }
                    failed.push(FailedFile {
                        name,
                        reason: format!("Couldn't repair it: {reason}"),
                    });
                }
            }
        }
        (repaired, failed)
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
        // Recovery reads claim the drive's priority gate one read at a time (never for
        // the whole job), so scans of the same drive pause only while it is reading and
        // scans of other drives are never held up.
        let gate = self.inner.io_priority.gate(&h.source_path);
        let interactive = |src: Source| {
            let gate = Arc::clone(&gate);
            src.map_device(move |d| {
                Arc::new(InteractiveBlockDevice {
                    inner: d,
                    gate: Arc::clone(&gate),
                })
            })
        };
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
            repaired: 0,
            resumed: 0,
        };
        self.emit_recovery(&p);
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
                .and_then(|s| {
                    let src = match reuse_source.take() {
                        Some(src) => src,
                        None => {
                            let meta = s.scan_meta()?.ok_or_else(|| {
                                BridgeError::InvalidInput(
                                    "The scan session has no scan yet.".into(),
                                )
                            })?;
                            self.open_source(Path::new(&meta.source_path))?
                        }
                    };
                    Ok(RecoveryContext::with_source(
                        &self.inner.registry,
                        s,
                        interactive(src),
                        creds.as_ref(),
                    )?)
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
                resume: plan.resume,
            };
            let mut last = Instant::now();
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
                    self.emit_recovery(&p);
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
                    p.resumed += report.resumed;
                    p.failed.extend(report.errors.iter().map(|i| FailedFile {
                        name: i.path.rsplit('/').next().unwrap_or(&i.path).to_string(),
                        reason: i.reason.clone(),
                    }));
                    files_base = p.files_total;
                    bytes_base = p.bytes_total;
                    // Remember what was recovered (shown as "already recovered" later,
                    // also after the session is saved and reopened).
                    let ids: Vec<i64> = report.files.iter().map(|f| f.entry_id).collect();
                    let _ = ctx
                        .session()
                        .mark_recovered_to(&ids, Some(&plan.destination));
                    if plan.repair_media && !stop.load(Ordering::Relaxed) {
                        p.current_file = Some("Repairing damaged photos and videos".into());
                        self.emit_recovery(&p);
                        let reference = plan.reference_video_path.as_deref().map(Path::new);
                        let (repaired, failed) = self.repair_recovered(
                            &ctx,
                            Path::new(&plan.destination),
                            &report.files,
                            reference,
                            stop,
                        );
                        p.repaired += repaired.len() as u64;
                        p.failed.extend(failed);
                        if let Some(manifest) = report
                            .manifest_path
                            .as_deref()
                            .filter(|_| plan.write_manifest && !repaired.is_empty())
                        {
                            if let Err(e) = append_manifest(
                                Path::new(manifest),
                                Path::new(&plan.destination),
                                &repaired,
                            ) {
                                p.failed.push(FailedFile {
                                    name: display_name(Path::new(manifest)),
                                    reason: format!(
                                        "Couldn't add the repaired copies to the manifest: {e}"
                                    ),
                                });
                            }
                        }
                    }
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
        self.emit_recovery(&p);
    }

    /// Stops a recovery after the file being written (which is removed).
    pub fn cancel_recovery(&self, job_id: &str) -> BridgeResult<()> {
        self.cancel_job(job_id)
    }

    fn cancel_job(&self, job_id: &str) -> BridgeResult<()> {
        self.cancel_background_job(job_id)
    }

    /* -------------------------------- imaging ------------------------------ */

    fn device_size(&self, device_id: &str, partition: Option<&str>) -> Option<u64> {
        let d = self.device_info_cached(device_id)?;
        match partition {
            Some(pid) => d.partitions.iter().find(|p| p.id == pid).map(|p| p.size),
            None => Some(d.size),
        }
    }

    /// Checks where a disk image will be written: never onto the drive being imaged (nor
    /// onto any member drive of an assembled array or decrypted volume).
    pub fn check_image_destination(
        &self,
        path: &str,
        device_id: &str,
    ) -> BridgeResult<DestinationCheck> {
        let dest = absolute(path)?;
        let (src, _) = self.device_path(device_id)?;
        let info = self.describe_path(path)?;
        let dest_dir = dest.parent().map(Path::to_path_buf).unwrap_or(dest.clone());
        let dest_c = std::fs::canonicalize(&dest_dir).unwrap_or(dest_dir);
        let dest_file = std::fs::canonicalize(&dest).ok();
        let owner = self.mount_owner(&dest_c).map(|(id, _)| id);
        let physical = self.physical_cached();
        let same_device = self.source_roots(&src).iter().any(|root| {
            if root.is_dir() {
                // A `.sparsebundle`: never write the image inside the bundle.
                std::fs::canonicalize(root)
                    .ok()
                    .is_some_and(|r| dest_c.starts_with(&r))
            } else if root.is_file() {
                std::fs::canonicalize(root).ok() == dest_file
            } else {
                let root_s = root.to_string_lossy();
                physical
                    .iter()
                    .find(|d| d.path == root_s)
                    .is_some_and(|d| owner.as_deref() == Some(d.id.as_str()))
            }
        });
        let need = self.device_size(device_id, None);
        Ok(DestinationCheck {
            enough_space: info.free_bytes.zip(need).map(|(f, n)| f >= n),
            info,
            same_device,
        })
    }

    /// Images a drive or partition into a raw file with the multi-pass `ddrescue`-style
    /// rescue (copy, trim, split, retry). A rescue map (`<image>.map`) makes interrupted
    /// or failing-drive jobs resumable; unreadable ranges are zero-filled and listed in
    /// `<image>.badsectors.json`. Returns the job id.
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
        let resolved = self.resolve_target(&req.device_id, req.partition_id.as_deref())?;
        // Fail now on permissions or a missing partition.
        let source = self.open_source(&resolved.source_path)?;
        let spec = match resolved.target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0.spec,
            _ => source.target(resolved.part)?.spec,
        };
        drop(source);
        let explicit_map = req.mapfile_path.as_deref().map(absolute).transpose()?;
        let map_path = explicit_map.clone().unwrap_or_else(|| {
            let mut m = dest.as_os_str().to_owned();
            m.push(".map");
            PathBuf::from(m)
        });
        if map_path == dest {
            return Err(BridgeError::InvalidInput(
                "The rescue map and the disk image need different names.".into(),
            ));
        }
        let existing_map = if map_path.is_file() {
            bib_io::ImagingMap::load(&map_path).ok()
        } else {
            None
        };
        let resume = match &existing_map {
            Some(m) if dest.is_file() && m.size() == spec.len_bytes => !m.is_complete(),
            Some(_) if explicit_map.is_some() && !dest.is_file() => {
                return Err(BridgeError::InvalidInput(
                    "That rescue map belongs to a disk image that no longer exists. Choose the \
                     image it was made for, or a new map file."
                        .into(),
                ))
            }
            _ => false,
        };
        if !resume && map_path.exists() {
            if explicit_map.is_some() && existing_map.is_none() {
                return Err(BridgeError::InvalidInput(
                    "The rescue map file exists but can't be read.".into(),
                ));
            }
            // A finished map from an earlier run of the same image: start over.
            std::fs::remove_file(&map_path)?;
        }
        let src = resolved.source_path;
        self.spawn_job(
            "imaging",
            JobKind::Imaging,
            Some(src.clone()),
            move |me, job, stop| {
                me.run_imaging(
                    job,
                    &src,
                    spec,
                    &dest,
                    &req,
                    &map_path,
                    resume,
                    explicit_map.is_some(),
                    stop,
                );
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_imaging(
        &self,
        job: &str,
        src: &Path,
        spec: bib_engine::TargetSpec,
        dest: &Path,
        req: &ImagingRequest,
        map_path: &Path,
        resume: bool,
        keep_map: bool,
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
            phase: ImagingPhase::Copying,
            pass: 1,
            rescued_bytes: 0,
            non_tried_bytes: spec.len_bytes,
            non_trimmed_bytes: 0,
            non_split_bytes: 0,
            bad_bytes: 0,
            bad_areas: 0,
            read_rate_bps: 0,
            mapfile_path: Some(map_path.to_string_lossy().into_owned()),
        };
        self.emit_imaging(&p);
        let mut sector = 512u64;
        let result = (|| -> BridgeResult<bib_io::ImagingReport> {
            let source = self.open_source(src)?;
            let raw = source.raw_device();
            let dev: Arc<dyn BlockDevice> = if spec.partition.is_some()
                || spec.offset_bytes > 0
                || spec.len_bytes < raw.len()
            {
                Arc::new(SliceBlockDevice::new(
                    raw,
                    spec.offset_bytes,
                    spec.len_bytes,
                ))
            } else {
                raw
            };
            sector = u64::from(dev.block_size().max(512));
            let defaults = ImagingOptions::default();
            let imager = DiskImager::new(ImagingOptions {
                retry_bad_sectors: !req.skip_bad_sectors,
                max_retries: if req.skip_bad_sectors {
                    0
                } else {
                    req.max_retries
                        .unwrap_or(u32::from(req.read_retries))
                        .min(16)
                },
                skip_size: req.skip_size.unwrap_or(defaults.skip_size),
                reverse: req.reverse.unwrap_or(false),
                overwrite: true,
                mapfile_path: Some(map_path.to_path_buf()),
                stop_flag: Arc::clone(stop),
                ..defaults
            });
            let mut map = if resume {
                bib_io::ImagingMap::load(map_path)?
            } else {
                bib_io::ImagingMap::new(dev.len())
            };
            let mut file = if resume {
                std::fs::OpenOptions::new().write(true).open(dest)?
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(dest)?
            };
            let mut last = Instant::now();
            let report = imager.rescue(dev.as_ref(), &mut file, &mut map, &mut |x| {
                p.bytes_done = x.bytes_done;
                p.bytes_total = x.bytes_total;
                p.bad_sectors = x.bad_bytes / sector;
                p.throughput = x.read_rate_bps as f64;
                p.phase = match x.phase {
                    bib_io::ImagingPhase::Copying => ImagingPhase::Copying,
                    bib_io::ImagingPhase::Trimming => ImagingPhase::Trimming,
                    bib_io::ImagingPhase::Splitting => ImagingPhase::Splitting,
                    bib_io::ImagingPhase::Retrying => ImagingPhase::Retrying,
                    _ => ImagingPhase::Done,
                };
                p.pass = x.pass;
                p.rescued_bytes = x.rescued_bytes;
                p.non_tried_bytes = x.non_tried_bytes;
                p.non_trimmed_bytes = x.non_trimmed_bytes;
                p.non_split_bytes = x.non_split_bytes;
                p.bad_bytes = x.bad_bytes;
                p.bad_areas = x.bad_areas;
                p.read_rate_bps = x.read_rate_bps;
                if last.elapsed() >= Duration::from_millis(150) {
                    last = Instant::now();
                    self.emit_imaging(&p);
                }
            });
            let flushed = file.sync_all();
            let report = report?;
            flushed?;
            if !report.bad_ranges.is_empty() {
                let mut bad = dest.as_os_str().to_owned();
                bad.push(".badsectors.json");
                let _ = report.write_mapfile(Path::new(&bad));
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
            p.rescued_bytes = r.rescued_bytes;
            p.bad_bytes = r.bad_bytes;
            p.bad_sectors = r.bad_bytes / u64::from(r.sector_size.max(1));
            p.bad_areas = r.bad_ranges.len() as u64;
            if r.completed {
                p.phase = ImagingPhase::Done;
                p.non_tried_bytes = 0;
                // A clean, complete image needs no rescue map unless one was asked for.
                if r.bad_bytes == 0 && !keep_map {
                    let _ = std::fs::remove_file(map_path);
                    p.mapfile_path = None;
                }
            }
        }
        self.emit_imaging(&p);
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

    #[test]
    fn slices_share_their_drive_gate() {
        let disk = Path::new("/dev/disk4");
        let slice = virtual_dev::slice_path(disk, 4096, 1 << 20);
        let nested = virtual_dev::slice_path(&slice, 512, 4096);
        assert_eq!(io_key(&slice), "/dev/disk4");
        assert_eq!(io_key(&nested), "/dev/disk4");
        assert!(virtual_dev::reads_from(&nested, disk));
        assert!(virtual_dev::reads_from(&slice, &slice));
        assert!(!virtual_dev::reads_from(Path::new("/dev/disk5"), disk));
        let v = virtual_dev::virtual_path("vdev-1");
        assert!(virtual_dev::reads_from(
            &virtual_dev::slice_path(&v, 0, 512),
            &v
        ));
    }

    #[test]
    fn interactive_reads_only_hold_up_scans_of_the_same_drive() {
        let io = IoPriority::default();
        let stop = AtomicBool::new(false);
        let busy = io.enter(Path::new("/dev/disk4"));
        // Another drive is never held up.
        let t = Instant::now();
        io.gate(Path::new("/dev/disk5")).wait_if_interactive(&stop);
        assert!(t.elapsed() < Duration::from_millis(500));
        // The same drive waits until the interactive read ends (plus the linger).
        let gate = io.gate(Path::new("/dev/disk4"));
        let waiter = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let t = Instant::now();
                gate.wait_if_interactive(&AtomicBool::new(false));
                t.elapsed()
            })
        };
        std::thread::sleep(Duration::from_millis(150));
        drop(busy);
        let waited = waiter.join().unwrap();
        assert!(waited >= Duration::from_millis(140), "{waited:?}");
    }

    #[test]
    fn a_parked_scan_reader_stops_waiting_on_cancel() {
        let io = Arc::new(IoPriority::default());
        let _busy = io.enter(Path::new("/dev/disk4"));
        let stop = Arc::new(AtomicBool::new(false));
        let waiter = {
            let (gate, stop) = (io.gate(Path::new("/dev/disk4")), Arc::clone(&stop));
            std::thread::spawn(move || gate.wait_if_interactive(&stop))
        };
        std::thread::sleep(Duration::from_millis(100));
        let t = Instant::now();
        stop.store(true, Ordering::Relaxed);
        io.wake_all();
        waiter.join().unwrap();
        // Released by the cancel, not by the (never ending) interactive read.
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_panicking_job_is_marked_failed_and_unregistered() {
        let tmp = tempfile::tempdir().unwrap();
        let b = Backend::new(tmp.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let job = b
            .spawn_job("t", JobKind::RawSearch, None, |_, _, _| {
                panic!("simulated engine bug")
            })
            .unwrap();
        let start = Instant::now();
        loop {
            let state = b
                .list_jobs(None)
                .into_iter()
                .find(|j| j.job_id == job)
                .map(|j| (j.state, j.last_progress));
            if let Some((JobState::Failed, last)) = state {
                assert!(last.to_string().contains("simulated engine bug"), "{last}");
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{state:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!lock(&b.inner.jobs).contains_key(&job));
    }

    #[test]
    fn repaired_copies_never_replace_or_follow_existing_files() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("photo.jpg");
        std::fs::write(&original, b"recovered").unwrap();
        let taken = tmp.path().join("photo.repaired.jpg");
        std::fs::write(&taken, b"user data").unwrap();
        #[cfg(unix)]
        let victim = {
            let victim = tmp.path().join("victim.txt");
            std::fs::write(&victim, b"keep me").unwrap();
            std::os::unix::fs::symlink(&victim, tmp.path().join("photo.repaired (2).jpg")).unwrap();
            victim
        };
        let (path, _f) = create_repaired_sidecar(&original, "photo", "jpg").unwrap();
        assert_eq!(std::fs::read(&taken).unwrap(), b"user data");
        #[cfg(unix)]
        {
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
            assert_eq!(path, tmp.path().join("photo.repaired (3).jpg"));
        }
        #[cfg(not(unix))]
        assert_eq!(path, tmp.path().join("photo.repaired (2).jpg"));
    }

    #[test]
    fn repaired_copies_are_appended_to_the_manifest() {
        use sha2::Digest;
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        std::fs::create_dir_all(dest.join("DCIM")).unwrap();
        let manifest = dest.join("recovery-manifest.sha256");
        std::fs::write(&manifest, "00  DCIM/a.jpg\n").unwrap();
        let copy = dest.join("DCIM").join("a.repaired.jpg");
        let mut w = HashingWriter {
            inner: Vec::new(),
            hasher: sha2::Sha256::new(),
        };
        w.write_all(b"fixed jpeg").unwrap();
        let digest: String = w
            .hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let want: String = sha2::Sha256::digest(b"fixed jpeg")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, want);
        append_manifest(
            &manifest,
            dest,
            &[RepairedCopy {
                path: copy,
                sha256: digest.clone(),
            }],
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&manifest).unwrap(),
            format!("00  DCIM/a.jpg\n{digest}  DCIM/a.repaired.jpg\n")
        );
    }

    #[test]
    fn paced_block_device_slices_large_reads_for_preemption() {
        use std::sync::atomic::AtomicUsize;

        struct SliceCounter {
            data: Vec<u8>,
            calls: AtomicUsize,
            max_call_len: AtomicUsize,
        }
        impl BlockDevice for SliceCounter {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.max_call_len.fetch_max(buf.len(), Ordering::Relaxed);
                let start = offset as usize;
                let n = buf.len().min(self.data.len().saturating_sub(start));
                buf[..n].copy_from_slice(&self.data[start..start + n]);
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
            fn block_size(&self) -> u32 {
                4096
            }
        }

        let inner = Arc::new(SliceCounter {
            data: vec![0xA5u8; 4 << 20],
            calls: AtomicUsize::new(0),
            max_call_len: AtomicUsize::new(0),
        });
        let gate = Arc::new(DeviceGate::default());
        let stop = Arc::new(AtomicBool::new(false));
        let paced = PacedBlockDevice::new(Arc::clone(&inner) as Arc<dyn BlockDevice>, gate, stop);
        let mut out = vec![0u8; 4 << 20];
        let got = paced.read_at(0, &mut out).unwrap();
        assert_eq!(got, 4 << 20);
        assert!(out.iter().all(|&b| b == 0xA5));
        assert_eq!(inner.calls.load(Ordering::Relaxed), 4);
        assert_eq!(
            inner.max_call_len.load(Ordering::Relaxed),
            PACED_SLICE_BYTES
        );
    }

    #[test]
    fn start_scan_initializes_session_before_returning() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("disk.img");
        std::fs::write(&img, vec![0u8; 256 * 1024]).unwrap();
        let backend = Backend::new_pull_mode(tmp.path().join("work"), Arc::new(NullSink));
        let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
        let sess = backend
            .start_scan(StartScanRequest {
                device_id: dev.id,
                partition_id: None,
                mode: ScanMode::Deep,
            })
            .unwrap();
        // Immediately pulling entries must never fail with NotFound or `no such table: meta`.
        let page = backend.get_entries_page(&sess.id, 0, 100).unwrap();
        assert!(page.entries.len() <= 100);
        backend.close_session(&sess.id).unwrap();
    }

    #[test]
    fn device_gate_yields_thumbs_while_high_interactive_is_active() {
        let io = Arc::new(IoPriority::default());
        let high = io.enter(Path::new("/dev/disk9"));
        let io_bg = Arc::clone(&io);
        let thumb_waiter = std::thread::spawn(move || {
            let t = Instant::now();
            let _thumb = io_bg.enter_thumb(Path::new("/dev/disk9"));
            t.elapsed()
        });
        std::thread::sleep(Duration::from_millis(60));
        drop(high);
        let waited = thumb_waiter.join().unwrap();
        assert!(
            waited >= Duration::from_millis(45),
            "thumb should yield while high interactive read is active, waited {waited:?}"
        );
        assert!(
            waited < Duration::from_millis(500),
            "thumb should wake promptly when high read finishes, waited {waited:?}"
        );
    }
}
