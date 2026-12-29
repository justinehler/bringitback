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
mod wave5;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bib_engine::{
    deduplicate, deduplicate_session, export_entries, looks_like_raw_device_path,
    match_physical_device, verify_entry_content, ConflictPolicy,
    ContentStatus as EngineContentStatus, DeviceMatch, DriverRegistry, EngineEvent, EntryDetails,
    ExportOptions, RecentSessions, RecoveryContext, RecoveryTarget, ScanConfig, ScanMeta,
    ScanSession as EngineSession, ScanStatus, Scanner, SessionDeviceQuery, SessionEntry, Source,
    SourceIdentity, SourceInfo, TargetChoice, UnlockCredentials,
};
use bib_fs::{EntryKind, FilesystemKind as EngineFs, HistoryPoint as EngineHistory};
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
    /// Discovered Apple Core Storage volumes cached by candidate id / LV UUID for
    /// FileVault 2 unlock.
    corestorage: Mutex<HashMap<String, Arc<virtual_dev::CachedCoreStorage>>>,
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
    /// Destinations a pop-out preview window (`preview-*`) has legitimately recovered into,
    /// keyed by webview label, so `reveal_path` from a preview window cannot open arbitrary
    /// paths on the host.
    preview_reveals: Mutex<HashMap<String, Vec<PathBuf>>>,
    seq: AtomicU64,
    job_delay: Duration,
    #[cfg(test)]
    freeze_physical: AtomicBool,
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

enum PhysicalResolution {
    Matched(DeviceDescriptor),
    Ambiguous(Vec<DeviceDescriptor>),
    NotFound,
}

fn match_physical_from_slice(
    query: &SessionDeviceQuery<'_>,
    list: &[DeviceDescriptor],
) -> PhysicalResolution {
    match match_physical_device(query, list) {
        DeviceMatch::Matched(d) => PhysicalResolution::Matched(d.clone()),
        DeviceMatch::Ambiguous(v) => {
            PhysicalResolution::Ambiguous(v.into_iter().cloned().collect())
        }
        DeviceMatch::NotFound => PhysicalResolution::NotFound,
    }
}

/// Resolves the physical device matching `query`, refreshing OS device enumeration when
/// the cached list is empty or does not already have a live, unambiguous match.
fn resolve_session_physical(
    inner: &Inner,
    query: &SessionDeviceQuery<'_>,
    allow_refresh: bool,
) -> (Vec<DeviceDescriptor>, PhysicalResolution) {
    let cached = lock(&inner.physical).clone();
    if !cached.is_empty() {
        let first = match_physical_from_slice(query, &cached);
        #[cfg(test)]
        if inner.freeze_physical.load(Ordering::Relaxed) {
            return (cached, first);
        }
        if !allow_refresh {
            return (cached, first);
        }
        if let PhysicalResolution::Matched(ref d) = first {
            if bib_engine::devices::is_raw_device_path(Path::new(&d.path)) {
                return (cached, first);
            }
        }
    }
    #[cfg(test)]
    if inner.freeze_physical.load(Ordering::Relaxed) {
        let res = match_physical_from_slice(query, &cached);
        return (cached, res);
    }
    let fresh = bib_engine::list_devices().unwrap_or_default();
    if !fresh.is_empty() {
        *lock(&inner.physical) = fresh.clone();
        let res = match_physical_from_slice(query, &fresh);
        return (fresh, res);
    }
    let res = match_physical_from_slice(query, &cached);
    (cached, res)
}

fn session_query<'a>(
    recorded_path: &'a str,
    meta: &'a ScanMeta,
    volume: Option<&'a bib_fs::ProbeResult>,
    identity: Option<&'a SourceIdentity>,
) -> SessionDeviceQuery<'a> {
    SessionDeviceQuery {
        recorded_path,
        source_size: meta.source_size,
        target: meta.target,
        volume_label: volume.and_then(|v| v.label.as_deref()),
        volume_uuid: volume.and_then(|v| v.uuid.as_deref()),
        fs_kind: volume.map(|v| v.kind.as_str()),
        identity,
    }
}

fn missing_drive_message(
    meta: &ScanMeta,
    volume: Option<&bib_fs::ProbeResult>,
    identity: Option<&SourceIdentity>,
) -> String {
    let label = volume
        .and_then(|v| v.label.as_deref())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            identity
                .and_then(|i| i.device_name.as_deref())
                .filter(|s| !s.trim().is_empty())
        });
    match label {
        Some(name) => format!(
            "The scanned drive (“{name}”) isn't connected right now. Connect the drive and try again."
        ),
        None => format!(
            "The scanned drive ({}) isn't connected right now. Connect the drive and try again.",
            bib_engine::format_bytes(meta.source_size)
        ),
    }
}

fn verify_candidate_source(
    meta: &ScanMeta,
    identity: Option<&SourceIdentity>,
    src: &Source,
) -> bool {
    if src.len() != meta.source_size {
        return false;
    }
    let Ok(t) = src.target(meta.target.partition) else {
        return false;
    };
    if t.spec != meta.target {
        return false;
    }
    if let Some(id) = identity {
        if let (Some(want), Some(got)) = (
            id.disk_id.as_deref(),
            src.partition_table().disk_id.as_deref(),
        ) {
            if !bib_engine::devices::ids_equal(want, got) {
                return false;
            }
        }
        if let Some(want) = id.partition_guid.as_deref() {
            let got = meta.target.partition.and_then(|part_idx| {
                src.partition_table()
                    .partitions
                    .iter()
                    .find(|p| p.index == part_idx)
                    .and_then(|p| p.guid.as_deref())
            });
            if let Some(got) = got {
                if !bib_engine::devices::ids_equal(want, got) {
                    return false;
                }
            }
        }
    }
    true
}

/// Opens the backing [`Source`] for `session`, automatically relocating raw physical
/// devices whose OS device node number changed across a restart (e.g. macOS `/dev/rdiskN`).
fn open_session_source(
    inner: &Inner,
    session: &EngineSession,
    preferred_path: Option<&Path>,
) -> BridgeResult<(PathBuf, Source)> {
    let meta = session
        .scan_meta()?
        .ok_or_else(|| BridgeError::InvalidInput("The scan session has no scan yet.".into()))?;
    let recorded = preferred_path.unwrap_or_else(|| Path::new(&meta.source_path));
    if !looks_like_raw_device_path(recorded) {
        let src = open_source_inner(inner, recorded)?;
        return Ok((recorded.to_path_buf(), src));
    }
    let volume = session.volume()?;
    let identity = session.source_identity()?;
    let recorded_str = recorded.to_string_lossy();
    let query = session_query(&recorded_str, &meta, volume.as_ref(), identity.as_ref());
    let (devices, mut resolution) = resolve_session_physical(inner, &query, true);

    // If a cached match turns out to have changed underneath us (hot-swap without
    // revisiting the Drives screen), refresh once and re-match.
    if let PhysicalResolution::Matched(ref desc) = resolution {
        let p = PathBuf::from(&desc.path);
        match open_source_inner(inner, &p) {
            Ok(src) if verify_candidate_source(&meta, identity.as_ref(), &src) => {
                return Ok((p, src));
            }
            _ => {
                let fresh = bib_engine::list_devices().unwrap_or_default();
                if !fresh.is_empty() {
                    *lock(&inner.physical) = fresh.clone();
                    resolution = match_physical_from_slice(&query, &fresh);
                }
            }
        }
    }

    match resolution {
        PhysicalResolution::Matched(desc) => {
            let p = PathBuf::from(&desc.path);
            let src = open_source_inner(inner, &p)?;
            Ok((p, src))
        }
        PhysicalResolution::Ambiguous(candidates) => {
            let mut valid: Vec<(PathBuf, Source)> = Vec::new();
            let mut last_err = None;
            for desc in &candidates {
                let p = PathBuf::from(&desc.path);
                match open_source_inner(inner, &p) {
                    Ok(src) if verify_candidate_source(&meta, identity.as_ref(), &src) => {
                        valid.push((p, src));
                    }
                    Ok(_) => {}
                    Err(e) => last_err = Some(e),
                }
            }
            if valid.len() > 1 {
                if let Some(want_uuid) = volume.as_ref().and_then(|v| v.uuid.as_deref()) {
                    let by_uuid: Vec<(PathBuf, Source)> = valid
                        .into_iter()
                        .filter(|(_, src)| {
                            src.target(meta.target.partition)
                                .ok()
                                .and_then(|t| inner.registry.best_match(t.device.as_ref()))
                                .and_then(|m| m.result.uuid)
                                .is_some_and(|got| bib_engine::devices::ids_equal(want_uuid, &got))
                        })
                        .collect();
                    valid = by_uuid;
                }
            }
            match valid.len() {
                1 => Ok(valid.remove(0)),
                0 => Err(last_err.unwrap_or_else(|| {
                    BridgeError::NotFound(missing_drive_message(
                        &meta,
                        volume.as_ref(),
                        identity.as_ref(),
                    ))
                })),
                _ => Err(BridgeError::InvalidInput(
                    "Multiple connected drives match this scan session. Disconnect the duplicate \
                     drive so BringItBack can tell them apart."
                        .into(),
                )),
            }
        }
        PhysicalResolution::NotFound => {
            // In sandboxed environments where OS device enumeration returns nothing,
            // fall back to opening the recorded node directly and let size/target checks
            // guard it.
            if devices.is_empty() && bib_engine::devices::is_raw_device_path(recorded) {
                let src = open_source_inner(inner, recorded)?;
                return Ok((recorded.to_path_buf(), src));
            }
            Err(BridgeError::NotFound(missing_drive_message(
                &meta,
                volume.as_ref(),
                identity.as_ref(),
            )))
        }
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
        _ => open_session_source(inner, &session, None)?.1,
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
    let (src_path, raw) = open_session_source(inner, &session, None)?;
    let gate = inner.io_priority.gate(&src_path);
    let source = raw.map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate, stop)));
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
                corestorage: Mutex::new(HashMap::new()),
                containers: Mutex::new(HashMap::new()),
                attached: Mutex::new(attached),
                crypto_cache: Mutex::new(HashMap::new()),
                custom_rules: Mutex::new(custom_rules),
                rules_path,
                recent,
                job_log: jobs::empty_job_log(),
                video_results: jobs::empty_video_results(),
                mounts: Mutex::new(HashMap::new()),
                preview_reveals: Mutex::new(HashMap::new()),
                seq: AtomicU64::new(1),
                job_delay: Duration::from_millis(400),
                #[cfg(test)]
                freeze_physical: AtomicBool::new(false),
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
        let temps: Vec<PathBuf> = lock(&self.inner.virtuals)
            .values()
            .filter_map(|v| v.temp_path.clone())
            .collect();
        for p in temps {
            virtual_dev::cleanup_temp_path(Some(&p));
        }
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

    /// Returns `true` when any recovery or disk-imaging write job is currently running.
    pub fn has_active_write_jobs(&self) -> bool {
        lock(&self.inner.jobs)
            .values()
            .any(|j| matches!(j.kind, JobKind::Recovery | JobKind::Imaging))
    }

    /// Refuses an operation (such as restarting to install an update) while a recovery or
    /// disk-imaging job is actively writing to disk.
    pub fn ensure_no_active_write_jobs(&self) -> BridgeResult<()> {
        if self.has_active_write_jobs() {
            return Err(BridgeError::Busy(
                "A recovery or disk-imaging job is currently writing files. Wait for it to \
                 finish or cancel it before installing an update."
                    .into(),
            ));
        }
        Ok(())
    }

    /// Records `dest` as a folder that the pop-out preview window `label` recovered into,
    /// allowing `reveal_path` from that window to open only its own recovery destinations.
    pub fn allow_preview_reveal(&self, label: &str, dest: PathBuf) {
        let mut map = lock(&self.inner.preview_reveals);
        let list = map.entry(label.to_string()).or_default();
        if !list.contains(&dest) {
            list.push(dest);
        }
    }

    /// `true` when `path` matches a recovery destination previously authorized for the
    /// pop-out preview window `label`.
    pub fn is_preview_reveal_allowed(&self, label: &str, path: &Path) -> bool {
        let map = lock(&self.inner.preview_reveals);
        let Some(allowed) = map.get(label) else {
            return false;
        };
        let canon = std::fs::canonicalize(path).ok();
        allowed.iter().any(|p| {
            p == path
                || canon
                    .as_ref()
                    .is_some_and(|c| std::fs::canonicalize(p).ok().as_ref() == Some(c))
        })
    }

    /// Closes a scan session in the backend (cancelling if still running) so SQLite
    /// connections, cached entries, and raw-device handles are freed promptly.
    pub fn close_session(&self, session_id: &str) -> BridgeResult<()> {
        // Its mounted folder goes first: the server reads through this scan.
        self.stop_mount(session_id, true)?;
        let preview_prefix = crate::preview::preview_session_prefix(session_id);
        lock(&self.inner.preview_reveals).retain(|k, _| !k.starts_with(&preview_prefix));
        // Take the handle out and release the sessions lock before waiting on the worker
        // and resetting views: a reset waits for any in-flight preview read on that view,
        // and holding the global sessions lock meanwhile would stall every other command.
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
            if let Some(worker) = lock(&h.worker).take() {
                let _ = worker.join();
            }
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
                auto_name_carved: None,
                extra_device_ids: None,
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

    #[test]
    fn optical_imaging_profile_applies_preset_and_explicit_overrides() {
        // Exact default optical request sent by ImagerModal: skip_bad_sectors = true enables
        // multi-pass ddrescue mode (skip ahead on pass 1, then trim, split, and retry).
        let optical_default = ImagingRequest {
            device_id: "sr0".into(),
            partition_id: None,
            destination: "/tmp/out.iso".into(),
            format: ImageFormat::Raw,
            skip_bad_sectors: true,
            read_retries: 2,
            mapfile_path: None,
            max_retries: Some(2),
            skip_size: Some(1 << 20),
            reverse: Some(false),
            optical_profile: Some(true),
            min_read_rate_bps: None,
            slow_read_timeout_ms: None,
            pause_on_latency_cliff: None,
        };
        let opts = resolve_imaging_options(
            &optical_default,
            false,
            Path::new("/tmp/out.iso.map"),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(opts.chunk_size, 64 << 10);
        assert_eq!(opts.sector_size, 2048);
        assert_eq!(opts.skip_size, 1 << 20);
        assert_eq!(opts.max_retries, 2);
        assert!(opts.retry_bad_sectors);
        assert!(opts.trim);
        assert!(opts.split);
        assert!(!opts.reverse);

        // Exact default HDD request sent by ImagerModal.
        let hdd_default = ImagingRequest {
            device_id: "disk0".into(),
            partition_id: None,
            destination: "/tmp/out.img".into(),
            format: ImageFormat::Raw,
            skip_bad_sectors: true,
            read_retries: 1,
            mapfile_path: None,
            max_retries: Some(1),
            skip_size: Some(64 << 20),
            reverse: Some(false),
            optical_profile: None,
            min_read_rate_bps: None,
            slow_read_timeout_ms: None,
            pause_on_latency_cliff: None,
        };
        let opts_hdd = resolve_imaging_options(
            &hdd_default,
            false,
            Path::new("/tmp/out.img.map"),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(opts_hdd.chunk_size, 1 << 20);
        assert_eq!(opts_hdd.skip_size, 64 << 20);
        assert_eq!(opts_hdd.max_retries, 1);
        assert!(opts_hdd.retry_bad_sectors);
        assert!(opts_hdd.trim);
        assert!(opts_hdd.split);

        // Auto-enabled when source is optical and optical_profile is None, with explicit overrides.
        let req_auto = ImagingRequest {
            optical_profile: None,
            max_retries: Some(4),
            skip_size: Some(256 << 10),
            reverse: Some(true),
            ..optical_default.clone()
        };
        let opts_auto = resolve_imaging_options(
            &req_auto,
            true,
            Path::new("/tmp/out.iso.map"),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(opts_auto.chunk_size, 64 << 10);
        assert_eq!(opts_auto.sector_size, 2048);
        assert_eq!(opts_auto.max_retries, 4);
        assert_eq!(opts_auto.skip_size, 256 << 10);
        assert!(opts_auto.retry_bad_sectors);
        assert!(opts_auto.trim);
        assert!(opts_auto.split);
        assert!(opts_auto.reverse);

        // Turning skip_bad_sectors off disables pass-1 skip-ahead (skip_size = 0) while
        // still honoring configured retries.
        let req_no_skip = ImagingRequest {
            skip_bad_sectors: false,
            ..optical_default.clone()
        };
        let opts_no_skip = resolve_imaging_options(
            &req_no_skip,
            true,
            Path::new("/tmp/out.iso.map"),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(opts_no_skip.skip_size, 0);
        assert!(opts_no_skip.retry_bad_sectors);
        assert_eq!(opts_no_skip.max_retries, 2);

        // Turning both skip_bad_sectors off and retries to 0 runs a single copy-only pass.
        let req_copy_only = ImagingRequest {
            skip_bad_sectors: false,
            read_retries: 0,
            max_retries: Some(0),
            ..optical_default
        };
        let opts_copy_only = resolve_imaging_options(
            &req_copy_only,
            true,
            Path::new("/tmp/out.iso.map"),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(opts_copy_only.skip_size, 0);
        assert!(!opts_copy_only.retry_bad_sectors);
        assert_eq!(opts_copy_only.max_retries, 0);
    }

    fn iso_both32(v: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..4].copy_from_slice(&v.to_le_bytes());
        b[4..8].copy_from_slice(&v.to_be_bytes());
        b
    }

    fn iso_both16(v: u16) -> [u8; 4] {
        let mut b = [0u8; 4];
        b[0..2].copy_from_slice(&v.to_le_bytes());
        b[2..4].copy_from_slice(&v.to_be_bytes());
        b
    }

    fn iso_dir_rec(lba: u32, size: u32, flags: u8, name: &[u8]) -> Vec<u8> {
        let len = (33 + name.len()).div_ceil(2) * 2;
        let mut r = vec![0u8; len];
        r[0] = len as u8;
        r[2..10].copy_from_slice(&iso_both32(lba));
        r[10..18].copy_from_slice(&iso_both32(size));
        r[18..25].copy_from_slice(&[124, 6, 15, 12, 0, 0, 0]);
        r[25] = flags;
        r[28..32].copy_from_slice(&iso_both16(1));
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    }

    fn build_multisession_iso_bytes(s2_start: u32) -> Vec<u8> {
        const SS: usize = 2048;
        let total = (s2_start + 64) as usize;
        let mut img = vec![0u8; total * SS];
        let write_dir = |img: &mut [u8], lba: u32, recs: &[Vec<u8>]| {
            let mut pos = lba as usize * SS;
            for r in recs {
                img[pos..pos + r.len()].copy_from_slice(r);
                pos += r.len();
            }
        };
        let write_pvd = |img: &mut [u8], lba: u32, vol_spaces: u32, root: &[u8], label: &str| {
            let s = &mut img[lba as usize * SS..(lba as usize + 1) * SS];
            s[0] = 1;
            s[1..6].copy_from_slice(b"CD001");
            s[6] = 1;
            s[40..72].fill(b' ');
            let lb = label.as_bytes();
            s[40..40 + lb.len().min(32)].copy_from_slice(&lb[..lb.len().min(32)]);
            s[80..88].copy_from_slice(&iso_both32(vol_spaces));
            s[120..124].copy_from_slice(&iso_both16(1));
            s[124..128].copy_from_slice(&iso_both16(1));
            s[128..132].copy_from_slice(&iso_both16(SS as u16));
            s[156..156 + root.len()].copy_from_slice(root);
            let term = &mut img[(lba as usize + 1) * SS..(lba as usize + 2) * SS];
            term[0] = 255;
            term[1..6].copy_from_slice(b"CD001");
            term[6] = 1;
        };

        let old_data = b"only in session 1";
        let shared_data = b"shared across sessions";
        img[39 * SS..39 * SS + old_data.len()].copy_from_slice(old_data);
        img[40 * SS..40 * SS + shared_data.len()].copy_from_slice(shared_data);
        let s1_root = iso_dir_rec(20, SS as u32, 2, &[0]);
        write_dir(
            &mut img,
            20,
            &[
                s1_root.clone(),
                iso_dir_rec(20, SS as u32, 2, &[1]),
                iso_dir_rec(39, old_data.len() as u32, 0, b"OLD.TXT;1"),
                iso_dir_rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1"),
            ],
        );
        write_pvd(&mut img, 16, 64, &s1_root, "SESSION1");

        let new_data = b"added in session 2";
        let new_lba = s2_start + 30;
        let s2_root_lba = s2_start + 20;
        img[new_lba as usize * SS..new_lba as usize * SS + new_data.len()]
            .copy_from_slice(new_data);
        let s2_root = iso_dir_rec(s2_root_lba, SS as u32, 2, &[0]);
        write_dir(
            &mut img,
            s2_root_lba,
            &[
                s2_root.clone(),
                iso_dir_rec(s2_root_lba, SS as u32, 2, &[1]),
                iso_dir_rec(40, shared_data.len() as u32, 0, b"SHARED.TXT;1"),
                iso_dir_rec(new_lba, new_data.len() as u32, 0, b"NEW.TXT;1"),
            ],
        );
        write_pvd(&mut img, s2_start + 16, total as u32, &s2_root, "SESSION2");
        img
    }

    #[test]
    fn set_checkpoint_switches_to_optical_iso_session() {
        let tmp = tempfile::tempdir().unwrap();
        let s2_start = 75u32;
        let iso = build_multisession_iso_bytes(s2_start);
        let bin_path = tmp.path().join("multisession.bin");
        let cue_path = tmp.path().join("multisession.cue");
        std::fs::write(&bin_path, &iso).unwrap();
        std::fs::write(
            &cue_path,
            "FILE \"multisession.bin\" BINARY\n\
             REM SESSION 1\n\
             TRACK 01 MODE1/2048\n\
             INDEX 01 00:00:00\n\
             REM SESSION 2\n\
             TRACK 02 MODE1/2048\n\
             INDEX 01 00:01:00\n",
        )
        .unwrap();

        let backend = Backend::new(tmp.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(cue_path.to_str().unwrap()).unwrap();
        assert_eq!(dev.media, MediaKind::Image);
        let summary = dev.optical_summary.as_ref().expect("optical summary");
        assert_eq!(summary.sessions, 2);
        assert_eq!(summary.data_tracks, 2);
        assert_eq!(summary.audio_tracks, 0);
        assert_eq!(summary.format.as_deref(), Some("CUE/BIN"));
        assert_eq!(dev.partitions[0].fs, FilesystemKind::Iso9660);

        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();
        assert_eq!(done.state, ScanState::Done);
        let s1_cp = done
            .checkpoints
            .iter()
            .find(|c| c.history_id.as_deref() == Some("iso-session:0"))
            .expect("iso-session:0 checkpoint");
        assert_eq!(s1_cp.kind, CheckpointKind::Session);
        assert_eq!(s1_cp.name.as_deref(), Some("Session 1"));

        let live_entries = backend.get_entries(&done.id).unwrap();
        assert!(live_entries.iter().any(|e| e.name == "NEW.TXT"));
        assert!(!live_entries.iter().any(|e| e.name == "OLD.TXT"));

        // Switch to Session 1 and verify both in-memory entries and paged SQLite viewport.
        let switched = backend.set_checkpoint(&done.id, Some(s1_cp.xid)).unwrap();
        assert_eq!(switched.active_checkpoint, Some(s1_cp.xid));
        let s1_entries = backend.get_entries(&done.id).unwrap();
        let old = s1_entries
            .iter()
            .find(|e| e.name == "OLD.TXT")
            .expect("OLD.TXT in Session 1");
        assert!(matches!(
            old.source,
            EntrySource::Checkpoint { xid } if xid == s1_cp.xid
        ));
        let data = backend
            .read_entry(&done.id, &old.id, 0, old.size as usize)
            .unwrap();
        assert_eq!(data, b"only in session 1");

        let vp = backend
            .query_viewport(
                &done.id,
                ViewportRequest::new(ViewportScope::All, ViewportSort::Name),
            )
            .unwrap();
        assert!(vp.entries.iter().any(|e| e.name == "OLD.TXT"));

        // Switch back to latest session.
        let back = backend.set_checkpoint(&done.id, None).unwrap();
        assert_eq!(back.active_checkpoint, None);
        assert!(backend
            .get_entries(&done.id)
            .unwrap()
            .iter()
            .any(|e| e.name == "NEW.TXT"));

        backend.close_session(&done.id).unwrap();
    }

    #[test]
    fn audio_cd_wav_tracks_preview_and_stream_via_preview_protocol() {
        let tmp = tempfile::tempdir().unwrap();
        // 2 audio tracks of 10 CD-DA sectors (2352 bytes/sector) each.
        let mut pcm = vec![0u8; 20 * 2352];
        for (i, b) in pcm.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let bin_path = tmp.path().join("album.bin");
        let cue_path = tmp.path().join("album.cue");
        std::fs::write(&bin_path, &pcm).unwrap();
        std::fs::write(
            &cue_path,
            "TITLE \"Demo Album\"\n\
             FILE \"album.bin\" BINARY\n\
               TRACK 01 AUDIO\n\
                 TITLE \"Intro\"\n\
                 INDEX 01 00:00:00\n\
               TRACK 02 AUDIO\n\
                 TITLE \"Outro\"\n\
                 INDEX 01 00:00:10\n",
        )
        .unwrap();

        let backend = Backend::new(tmp.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(cue_path.to_str().unwrap()).unwrap();
        assert_eq!(dev.media, MediaKind::Image);
        let summary = dev.optical_summary.as_ref().expect("optical summary");
        assert_eq!(summary.audio_tracks, 2);
        assert_eq!(summary.data_tracks, 0);
        assert_eq!(dev.partitions[0].fs, FilesystemKind::AudioCd);

        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: Some(dev.partitions[0].id.clone()),
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let done = backend
            .wait_for_scan(&started.id, Duration::from_secs(30))
            .unwrap();
        assert_eq!(done.state, ScanState::Done);
        assert_eq!(done.fs, FilesystemKind::AudioCd);

        let entries = backend.get_entries(&done.id).unwrap();
        let wav = entries
            .iter()
            .find(|e| e.name.ends_with(".wav"))
            .expect("synthesized .wav track");
        assert_eq!(wav.preview, PreviewKind::Audio);
        assert_eq!(wav.size, 44 + 10 * 2352);

        let preview = backend.get_preview(&done.id, &wav.id).unwrap();
        match preview {
            PreviewPayload::Audio {
                url,
                duration_sec,
                codec,
                ..
            } => {
                assert!(url.is_some());
                assert!(duration_sec > 0.0);
                assert_eq!(codec, "PCM");
            }
            other => panic!("expected Audio preview, got {other:?}"),
        }

        // Stream via bib-preview:// protocol (full and ranged).
        let resp = crate::preview::serve(
            &backend,
            crate::preview::PreviewRequest {
                method: "GET",
                path: &format!("/file/{}/{}", done.id, wav.id),
                query: None,
                range: Some("bytes=0-63"),
                origin: Some("tauri://localhost"),
            },
        );
        assert_eq!(resp.status, 206);
        assert_eq!(resp.header("Content-Type"), Some("audio/wav"));
        assert!(resp.body.starts_with(b"RIFF"));
        assert_eq!(&resp.body[8..12], b"WAVE");
        assert_eq!(&resp.body[44..64], &pcm[0..20]);

        backend.close_session(&done.id).unwrap();
    }

    fn synthetic_vro_mpeg2_pack(
        scr_base: u64,
        with_seq: bool,
        is_rdi: bool,
        is_ac3: bool,
    ) -> Vec<u8> {
        let s = scr_base & ((1u64 << 33) - 1);
        let b4 = 0x40 | (((s >> 30) as u8 & 0x07) << 3) | 0x04 | (((s >> 28) as u8) & 0x03);
        let b5 = ((s >> 20) & 0xFF) as u8;
        let b6 = (((s >> 15) as u8 & 0x1F) << 3) | 0x04 | (((s >> 13) as u8) & 0x03);
        let b7 = ((s >> 5) & 0xFF) as u8;
        let b8 = (((s as u8) & 0x1F) << 3) | 0x04;
        let b9 = 0x01;
        let mux = 25_200u32;
        let b10 = ((mux >> 14) & 0xFF) as u8;
        let b11 = ((mux >> 6) & 0xFF) as u8;
        let b12 = (((mux & 0x3F) as u8) << 2) | 0x03;
        let b13 = 0xF8;
        let mut pack = vec![
            0x00, 0x00, 0x01, 0xBA, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13,
        ];
        if is_rdi {
            // System header (24 bytes) + RDI private_stream_2 (0xBF, substream 0x50)
            pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBB, 0x00, 0x12]);
            pack.resize(14 + 24, 0x00);
            pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBF, 0x07, 0xD4, 0x50]);
            pack.resize(2048, 0x00);
            return pack;
        }
        let pes_total = 2048 - 14;
        let pes_len = (pes_total - 6) as u16;
        let stream_id = if is_ac3 { 0xBD } else { 0xE0 };
        pack.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
        pack.extend_from_slice(&pes_len.to_be_bytes());
        pack.extend_from_slice(&[0x80, 0x00, 0x00]); // MPEG-2 PES, no scrambling, no PTS
        if is_ac3 {
            // DVD AC-3 private_stream_1 substream header (0x80) + syncword 0B 77
            pack.extend_from_slice(&[0x80, 0x01, 0x00, 0x01, 0x0B, 0x77]);
        } else if with_seq {
            // MPEG-2 sequence header: 720x480 @ 29.97fps (code 4) + sequence extension
            let (w, h): (u16, u16) = (720, 480);
            pack.extend_from_slice(&[
                0x00,
                0x00,
                0x01,
                0xB3,
                ((w >> 4) & 0xFF) as u8,
                (((w & 0x0F) << 4) | ((h >> 8) & 0x0F)) as u8,
                (h & 0xFF) as u8,
                (2 << 4) | 4,
                0x09,
                0xC4,
                0x20,
                0x00,
                0x00,
                0x00,
                0x01,
                0xB5,
                0x14,
                0x82,
                0x00,
                0x01,
                0x00,
                0x00,
            ]);
        } else {
            pack.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x0F]);
        }
        pack.resize(2048, 0xAA);
        pack
    }

    #[test]
    fn video_reassembly_finds_and_exports_synthetic_vro_mpeg2_clip() {
        struct VideoSink(Mutex<Vec<VideoRebuildProgress>>);
        impl EventSink for VideoSink {
            fn scan_event(&self, _: &str, _: &ScanEvent) {}
            fn recovery_progress(&self, _: &RecoveryProgress) {}
            fn imaging_progress(&self, _: &ImagingProgress) {}
            fn video_rebuild_progress(&self, p: &VideoRebuildProgress) {
                self.0.lock().unwrap().push(p.clone());
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let out_dir = tmp.path().join("out");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        // Build a synthetic mini-DVD image containing a 12-pack DVD-VR MPEG-2 + AC-3 clip at LBA 4.
        let mut img = vec![0u8; 4 * 2048];
        let clip_start = img.len();
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(0, false, true, false));
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(3000, true, false, false));
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(6000, false, false, true));
        for i in 3u64..12 {
            img.extend_from_slice(&synthetic_vro_mpeg2_pack(i * 3000, false, false, false));
        }
        let clip_bytes = img[clip_start..].to_vec();
        img.extend(vec![0u8; 4 * 2048]);

        let vro_path = src_dir.join("camcorder.iso");
        std::fs::write(&vro_path, &img).unwrap();

        let sink = Arc::new(VideoSink(Mutex::new(Vec::new())));
        let backend =
            Backend::new(tmp.path().join("work"), sink.clone()).with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(vro_path.to_str().unwrap()).unwrap();
        let job_id = backend
            .start_video_reassembly(VideoReassemblyRequest {
                session_id: None,
                device_id: Some(dev.id),
                partition_id: None,
                cluster_size: None,
                reference_path: None,
            })
            .unwrap();

        let start = Instant::now();
        let done = loop {
            if let Some(p) = sink
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.job_id == job_id && p.state != JobState::Running)
                .cloned()
            {
                break p;
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(done.state, JobState::Done, "{:?}", done.error);
        assert_eq!(done.clips.len(), 1);
        let clip = &done.clips[0];
        assert_eq!(clip.extension, "mpg");
        assert_eq!(clip.brand, "DVD-VR");
        assert_eq!(clip.codec.as_deref(), Some("mpeg2"));
        assert_eq!(clip.audio_codec.as_deref(), Some("ac3"));
        assert_eq!(clip.width, Some(720));
        assert_eq!(clip.height, Some(480));
        assert_eq!(clip.offset, clip_start as u64);
        assert_eq!(clip.size, clip_bytes.len() as u64);
        assert!(clip.complete);
        assert!(!clip.css_encrypted);

        let exported = backend
            .export_reassembled_video(&job_id, &clip.id, out_dir.to_str().unwrap())
            .unwrap();
        assert_eq!(exported.bytes_written, clip_bytes.len() as u64);
        assert!(exported.complete);
        assert!(exported.path.ends_with(".mpg"), "{}", exported.path);
        assert_eq!(std::fs::read(&exported.path).unwrap(), clip_bytes);
    }

    #[test]
    fn video_reassembly_scales_two_pass_progress_and_handles_iso_optical() {
        assert_eq!(jobs::scale_progress(0, 0, 0, 0), 0);
        let total = 1001u64;
        let first = total / 2;
        let second = total - first;
        assert_eq!(jobs::scale_progress(0, total, 0, first), 0);
        assert_eq!(jobs::scale_progress(total, total, 0, first), first);
        assert_eq!(jobs::scale_progress(0, total, first, second), first);
        assert_eq!(jobs::scale_progress(total, total, first, second), total);
        assert_eq!(
            jobs::scale_progress(total.saturating_mul(2), total, first, second),
            total
        );

        struct VideoSink(Mutex<Vec<VideoRebuildProgress>>);
        impl EventSink for VideoSink {
            fn scan_event(&self, _: &str, _: &ScanEvent) {}
            fn recovery_progress(&self, _: &RecoveryProgress) {}
            fn imaging_progress(&self, _: &ImagingProgress) {}
            fn video_rebuild_progress(&self, p: &VideoRebuildProgress) {
                self.0.lock().unwrap().push(p.clone());
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        // Build a valid ISO 9660 image and append a 12-pack DVD-VR MPEG-2 clip so
        // video reassembly detects ISO 9660 inside the background worker and scans MPEG directly.
        let mut img = build_multisession_iso_bytes(64);
        let clip_start = img.len();
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(0, false, true, false));
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(3000, true, false, false));
        img.extend_from_slice(&synthetic_vro_mpeg2_pack(6000, false, false, true));
        for i in 3u64..12 {
            img.extend_from_slice(&synthetic_vro_mpeg2_pack(i * 3000, false, false, false));
        }
        img.extend(vec![0u8; 4 * 2048]);

        let iso_path = tmp.path().join("disc.iso");
        std::fs::write(&iso_path, &img).unwrap();

        let sink = Arc::new(VideoSink(Mutex::new(Vec::new())));
        let backend =
            Backend::new(tmp.path().join("work"), sink.clone()).with_job_delay(Duration::ZERO);
        let dev = backend.open_disk_image(iso_path.to_str().unwrap()).unwrap();
        let job_id = backend
            .start_video_reassembly(VideoReassemblyRequest {
                session_id: None,
                device_id: Some(dev.id),
                partition_id: None,
                cluster_size: None,
                reference_path: None,
            })
            .unwrap();

        let start = Instant::now();
        let done = loop {
            if let Some(p) = sink
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.job_id == job_id && p.state != JobState::Running)
                .cloned()
            {
                break p;
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(done.state, JobState::Done, "{:?}", done.error);
        assert_eq!(done.clips.len(), 1);
        assert_eq!(done.clips[0].offset, clip_start as u64);
        assert_eq!(done.bytes_done, done.bytes_total);

        let events = sink.0.lock().unwrap();
        let mut prev = 0u64;
        for ev in events.iter().filter(|e| e.job_id == job_id) {
            assert!(ev.bytes_done >= prev, "progress must be monotonic");
            assert!(ev.bytes_done <= ev.bytes_total);
            prev = ev.bytes_done;
        }
    }

    #[test]
    fn ensure_no_active_write_jobs_blocks_only_recovery_and_imaging() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = Backend::new(tmp.path().join("work"), Arc::new(NullSink));
        assert!(backend.ensure_no_active_write_jobs().is_ok());

        // Read-only jobs do not block updates.
        lock(&backend.inner.jobs).insert(
            "search-1".into(),
            jobs::RunningJob {
                kind: JobKind::RawSearch,
                stop: Arc::new(AtomicBool::new(false)),
                source: None,
            },
        );
        assert!(backend.ensure_no_active_write_jobs().is_ok());

        // Recovery and imaging write jobs both block updates with Busy.
        for kind in [JobKind::Recovery, JobKind::Imaging] {
            lock(&backend.inner.jobs).insert(
                "write-job".into(),
                jobs::RunningJob {
                    kind,
                    stop: Arc::new(AtomicBool::new(false)),
                    source: None,
                },
            );
            assert!(matches!(
                backend.ensure_no_active_write_jobs(),
                Err(BridgeError::Busy(_))
            ));
            lock(&backend.inner.jobs).remove("write-job");
        }
        assert!(backend.ensure_no_active_write_jobs().is_ok());
    }

    #[test]
    fn close_session_joins_worker_before_returning() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = Backend::new(tmp.path().join("work"), Arc::new(NullSink))
            .with_job_delay(Duration::ZERO);
        let img = tmp.path().join("empty.img");
        std::fs::write(&img, vec![0u8; 64 * 1024]).unwrap();
        let dev = backend.open_disk_image(img.to_str().unwrap()).unwrap();
        let started = backend
            .start_scan(StartScanRequest {
                device_id: dev.id.clone(),
                partition_id: None,
                mode: ScanMode::Quick,
                auto_name_carved: None,
                extra_device_ids: None,
            })
            .unwrap();
        let _ = backend.wait_for_scan(&started.id, Duration::from_secs(10));

        // Attach a synthetic worker thread that waits for `stop` and flips `exited`
        // right before returning, proving `close_session` joins it synchronously.
        let h = backend.handle(&started.id).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        *lock(&h.stop) = Arc::clone(&stop);
        let exited = Arc::new(AtomicBool::new(false));
        let exited_bg = Arc::clone(&exited);
        let worker = std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(40));
            exited_bg.store(true, Ordering::Release);
        });
        *lock(&h.worker) = Some(worker);

        backend.close_session(&started.id).unwrap();
        assert!(
            exited.load(Ordering::Acquire),
            "close_session returned before the scan worker exited"
        );
    }

    #[test]
    fn preview_reveal_allowlist_is_scoped_and_cleared_on_close() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = Backend::new(tmp.path().join("work"), Arc::new(NullSink));
        let allowed_dir = tmp.path().join("recovered");
        let other_dir = tmp.path().join("other");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        let label = crate::preview::preview_label("scan-1", "42");
        let other_label = crate::preview::preview_label("scan-1", "43");
        assert!(!backend.is_preview_reveal_allowed(&label, &allowed_dir));
        backend.allow_preview_reveal(&label, allowed_dir.clone());
        assert!(backend.is_preview_reveal_allowed(&label, &allowed_dir));
        assert!(!backend.is_preview_reveal_allowed(&label, &other_dir));
        assert!(!backend.is_preview_reveal_allowed(&other_label, &allowed_dir));

        backend.close_session("scan-1").unwrap();
        assert!(!backend.is_preview_reveal_allowed(&label, &allowed_dir));
    }
}
