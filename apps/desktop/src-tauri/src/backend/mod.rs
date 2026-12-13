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

mod cache;
pub mod convert;
mod devices;
mod extras;
mod io_priority;
mod jobs;
pub mod media;
mod mount;
mod preview_ops;
mod recovery;
mod scan;
mod views;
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
use cache::LruCache;
use convert::{fs_entry, iso_ms, now_ms, parse_entry_id, partition_id, preview_kind, VolumeCtx};
use io_priority::*;
use preview_ops::*;
pub use preview_ops::{
    StreamInfo, THUMB_MAX_SIZE, THUMB_MAX_SOURCE, THUMB_MIN_SIZE, TRANSCODE_MAX_DIM,
    TRANSCODE_MAX_SOURCE,
};
#[cfg(test)]
use recovery::*;
use scan::*;
use views::*;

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
    /// Bounded LRUs of preview content (small files, RAW previews, transcoded rasters
    /// and grid thumbnails) so `get_preview` and `bib-preview://` hit RAM, not the disk.
    preview_caches: PreviewCaches,
    /// Priority gate so interactive previews and recovery preempt background scan reads.
    io_priority: Arc<IoPriority>,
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
                preview_caches: PreviewCaches::new(),
                io_priority: Arc::new(IoPriority::default()),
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
            h.history_stop.store(true, Ordering::Relaxed);
            lock(&h.stop).store(true, Ordering::Relaxed);
        }
        for j in lock(&self.inner.jobs).values() {
            j.stop.store(true, Ordering::Relaxed);
        }
        self.inner.io_priority.wake_all();
        self.inner.helper.shutdown();
    }

    /// Stops everything like [`Self::shutdown`], then waits up to `timeout` for scan
    /// workers and background jobs to wind down, so session databases, rescue maps and
    /// recovery manifests are left consistent when the app quits. Returns `false` when
    /// some were still running at the deadline (they are left to the OS).
    pub fn shutdown_and_wait(&self, timeout: Duration) -> bool {
        self.shutdown();
        let deadline = Instant::now() + timeout;
        let workers: Vec<JoinHandle<()>> = lock(&self.inner.sessions)
            .values()
            .filter_map(|h| lock(&h.worker).take())
            .collect();
        loop {
            let idle =
                lock(&self.inner.jobs).is_empty() && workers.iter().all(JoinHandle::is_finished);
            if idle {
                for w in workers {
                    let _ = w.join();
                }
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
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
                h.history_stop.store(true, Ordering::Release);
            }
            self.inner.io_priority.wake_all();
            Self::reset_views(&h);
            self.purge_preview_caches(session_id);
            // History-point scans are scratch databases of this run only.
            let history: Vec<Arc<View>> = lock(&h.views).values().cloned().collect();
            for v in history {
                remove_session_files(&v.path);
            }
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
        self.inner.preview_caches.purge_session(session_id);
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
