//! Scan lifecycle: start, the engine event bridge, finalize, pause / resume /
//! cancel, and saving and reopening `.bibscan` sessions.

use super::*;

/// Sliding window length for smoothed scan throughput & ETA.
pub(super) const RATE_WINDOW: Duration = Duration::from_secs(15);
/// Smallest interval between rate samples appended to the sliding window.
pub(super) const RATE_SAMPLE_STEP: Duration = Duration::from_millis(250);
/// How long a save waits for a just-started scan to write its metadata.
const SAVE_META_WAIT: Duration = Duration::from_secs(3);

pub(super) struct Live {
    pub(super) state: ScanState,
    pub(super) phase: PhaseKey,
    pub(super) phase_label: String,
    pub(super) bytes_done: u64,
    pub(super) bytes_total: u64,
    pub(super) throughput: f64,
    pub(super) eta: Option<f64>,
    pub(super) started_ms: i64,
    pub(super) finished_ms: Option<i64>,
    pub(super) rate_samples: VecDeque<(Instant, u64)>,
    pub(super) last_emit: Option<Instant>,
    /// Last auto-checkpoint of the recent-sessions registry.
    pub(super) last_recent: Option<Instant>,
    pub(super) fs: FilesystemKind,
    pub(super) vol: Option<VolumeCtx>,
    pub(super) history: Vec<EngineHistory>,
    pub(super) view_recoverable: HashMap<u64, u64>,
    pub(super) saved_path: Option<String>,
    pub(super) counts: ScanCounts,
    pub(super) carved: CarvedSummary,
    pub(super) hits: Vec<u32>,
    pub(super) damaged: Vec<u32>,
    pub(super) seen: HashSet<i64>,
    /// Counted entries counted as deleted (an orphan later found live is uncounted).
    pub(super) deleted_seen: HashSet<i64>,
    /// Highest entry id streamed so far: a batch row at or below it is an update of a
    /// row the UI may already have pulled.
    pub(super) max_streamed_id: i64,
    pub(super) inode_of: HashMap<i64, u64>,
    pub(super) warnings: Vec<String>,
    pub(super) error: Option<String>,
}

impl Live {
    pub(super) fn new(fs: FilesystemKind, bytes_total: u64) -> Self {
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
            deleted_seen: HashSet::new(),
            max_streamed_id: 0,
            inode_of: HashMap::new(),
            warnings: Vec::new(),
            error: None,
        }
    }

    pub(super) fn reset_rate(&mut self, bytes_done: u64) {
        self.bytes_done = bytes_done;
        self.throughput = 0.0;
        self.eta = None;
        self.rate_samples.clear();
        self.rate_samples.push_back((Instant::now(), bytes_done));
    }

    pub(super) fn bucket(&self, target_offset: u64) -> Option<usize> {
        let total = self.bytes_total.max(1);
        let b =
            u128::from(target_offset.min(total - 1)) * u128::from(MAP_BUCKETS) / u128::from(total);
        usize::try_from(b).ok()
    }

    pub(super) fn set_bytes(&mut self, done: u64) {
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
    pub(super) fn count(&mut self, e: &SessionEntry, d: &EntryDetails) {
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
                    self.deleted_seen.insert(e.id);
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

    /// Takes back a counted carved hit that turned out to repeat a file found by
    /// metadata (now a hidden duplicate).
    pub(super) fn uncount_carved(&mut self, e: &SessionEntry) {
        let Some(c) = &e.carved else {
            return;
        };
        if e.kind == EntryKind::Directory || !self.seen.remove(&e.id) {
            return;
        }
        self.counts.found = self.counts.found.saturating_sub(1);
        self.counts.carved = self.counts.carved.saturating_sub(1);
        self.carved.bytes = self.carved.bytes.saturating_sub(e.size);
        let n = match convert::file_category(e) {
            FileCategory::Photo => &mut self.carved.photo,
            FileCategory::Video => &mut self.carved.video,
            FileCategory::Document => &mut self.carved.document,
            FileCategory::Archive => &mut self.carved.archive,
            FileCategory::Audio => &mut self.carved.audio,
            _ => &mut self.carved.other,
        };
        *n = n.saturating_sub(1);
        if let Some(h) = self.bucket(c.offset).and_then(|i| self.hits.get_mut(i)) {
            *h = h.saturating_sub(1);
        }
    }

    /// An entry streamed again with new state: a deleted (orphan) entry now found in
    /// the live tree stops counting as deleted.
    pub(super) fn recount_update(&mut self, e: &SessionEntry) {
        if !e.deleted && self.deleted_seen.remove(&e.id) {
            self.counts.deleted = self.counts.deleted.saturating_sub(1);
        } else if e.deleted && e.carved.is_none() && self.deleted_seen.insert(e.id) {
            self.counts.deleted += 1;
        }
    }
}

pub(super) fn phase_key(phase: &str) -> PhaseKey {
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

pub(super) fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

pub(super) struct SourceBinding {
    pub(super) device_id: String,
    pub(super) partition_id: Option<String>,
    pub(super) source_path: PathBuf,
    pub(super) source_label: String,
}

pub(super) struct ScanHandle {
    pub(super) id: String,
    pub(super) binding: Mutex<SourceBinding>,
    pub(super) target: TargetChoice,
    pub(super) mode: ScanMode,
    pub(super) engine_mode: bib_engine::ScanMode,
    pub(super) auto_name_carved: bool,
    pub(super) creds: Mutex<Option<UnlockCredentials>>,
    pub(super) main: Arc<View>,
    pub(super) views: Mutex<BTreeMap<u64, Arc<View>>>,
    pub(super) active: Mutex<Option<u64>>,
    pub(super) stop: Mutex<Arc<AtomicBool>>,
    pub(super) pause_requested: AtomicBool,
    pub(super) cancel_requested: AtomicBool,
    pub(super) closed: AtomicBool,
    pub(super) live: Mutex<Live>,
    pub(super) worker: Mutex<Option<JoinHandle<()>>>,
    /// Stops history-point scans (`set_checkpoint`) when the scan is closed or the app
    /// quits (the main scan's flag can already be set by an earlier cancel).
    pub(super) history_stop: Arc<AtomicBool>,
    /// One lock per history point, so two requests never scan the same point twice.
    pub(super) history_scans: Mutex<HashMap<u64, Arc<Mutex<()>>>>,
    /// Extra copies (main view ids) the last finished content duplicate scan found,
    /// left out of viewport queries that ask to fold duplicates.
    pub(super) folded_duplicates: Mutex<Arc<Vec<i64>>>,
}

impl ScanHandle {
    pub(super) fn source_path(&self) -> PathBuf {
        lock(&self.binding).source_path.clone()
    }

    pub(super) fn device_id(&self) -> String {
        lock(&self.binding).device_id.clone()
    }

    pub(super) fn partition_id(&self) -> Option<String> {
        lock(&self.binding).partition_id.clone()
    }

    pub(super) fn source_label(&self) -> String {
        lock(&self.binding).source_label.clone()
    }

    pub(super) fn rebind_device(
        &self,
        desc: &DeviceDescriptor,
        target_partition: Option<u32>,
        volume_label: Option<&str>,
    ) {
        let mut b = lock(&self.binding);
        b.device_id = desc.id.clone();
        b.source_path = PathBuf::from(&desc.path);
        b.partition_id = target_partition.map(|n| partition_id(&desc.id, Some(n)));
        let part_name = target_partition
            .and_then(|n| desc.partitions.iter().find(|p| p.index == n))
            .and_then(|p| p.label.as_deref())
            .filter(|l| !l.trim().is_empty())
            .or_else(|| volume_label.filter(|l| !l.trim().is_empty()));
        b.source_label = match part_name {
            Some(p) => format!("{p} on {}", desc.name),
            None => desc.name.clone(),
        };
    }

    pub(super) fn creds(&self) -> Option<UnlockCredentials> {
        lock(&self.creds).clone()
    }

    pub(super) fn active_view(&self) -> Arc<View> {
        match *lock(&self.active) {
            Some(x) => lock(&self.views)
                .get(&x)
                .cloned()
                .unwrap_or_else(|| Arc::clone(&self.main)),
            None => Arc::clone(&self.main),
        }
    }

    pub(super) fn view_for(&self, xid: Option<u64>) -> BridgeResult<Arc<View>> {
        match xid {
            None => Ok(Arc::clone(&self.main)),
            Some(x) => lock(&self.views).get(&x).cloned().ok_or_else(|| {
                BridgeError::NotFound(format!("Checkpoint {x} hasn't been opened in this scan."))
            }),
        }
    }

    pub(super) fn snapshot(&self) -> crate::models::ScanSession {
        let live = lock(&self.live);
        let active = *lock(&self.active);
        let checkpoints = live
            .history
            .iter()
            .map(|h| {
                convert::checkpoint_info(
                    h,
                    live.view_recoverable.get(&h.sequence).copied().unwrap_or(0),
                )
            })
            .collect();
        let binding = lock(&self.binding);
        crate::models::ScanSession {
            id: self.id.clone(),
            device_id: binding.device_id.clone(),
            partition_id: binding.partition_id.clone(),
            source_label: binding.source_label.clone(),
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

impl Backend {
    /* ------------------------------- scanning ------------------------------ */

    /// Starts a scan on its own thread and returns its initial state. Progress and
    /// entries stream through the [`EventSink`] (or via `get_entries_page` in pull mode).
    pub fn start_scan(&self, req: StartScanRequest) -> BridgeResult<crate::models::ScanSession> {
        // Prevent duplicate concurrent scans of the exact same drive/partition.
        if let Some(existing) = lock(&self.inner.sessions)
            .values()
            .find(|h| {
                h.device_id() == req.device_id
                    && h.partition_id() == req.partition_id
                    && matches!(lock(&h.live).state, ScanState::Running | ScanState::Paused)
            })
            .cloned()
        {
            return Ok(existing.snapshot());
        }

        let resolved = self.resolve_target(&req.device_id, req.partition_id.as_deref())?;
        let (mut path, is_image) = (resolved.source_path.clone(), resolved.is_image);
        let mut resolved_target = resolved.target;
        // Fail fast on permissions or missing partition without running slow drive
        // enumeration or synchronous APFS checkpoint walks on the UI-blocking thread.
        let mut source = self.open_source(&path)?;
        let mut target = match resolved_target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0,
            _ => source.target(resolved.part)?,
        };
        if let Some(extra_ids) = req
            .extra_device_ids
            .as_deref()
            .filter(|ids| !ids.is_empty())
        {
            let primary_key = format!("{}#{:?}", path.to_string_lossy(), resolved.part);
            let pool_path = self.register_scan_pool(
                Arc::clone(&target.device),
                self.source_roots(&path),
                &primary_key,
                extra_ids,
            )?;
            source = self.open_source(&pool_path)?;
            target = source.target(None)?;
            path = pool_path;
            resolved_target = TargetChoice::WholeDevice;
        }
        let target_len = target.spec.len_bytes;
        let device = self.device_info_cached(&req.device_id);
        let partition = device
            .as_ref()
            .zip(req.partition_id.as_ref())
            .and_then(|(d, pid)| d.partitions.iter().find(|p| &p.id == pid).cloned());
        let probed_multi = target
            .is_multi_device()
            .then(|| {
                source
                    .auto_target(&self.inner.registry)
                    .ok()
                    .and_then(|(_, m)| m)
            })
            .flatten();
        let fs = probed_multi
            .as_ref()
            .map(|m| convert::fs_kind(m.result.kind))
            .or_else(|| partition.as_ref().map(|p| p.fs))
            .or_else(|| {
                is_image
                    .then(|| self.inner.registry.best_match(target.device.as_ref()))
                    .flatten()
                    .map(|m| convert::fs_kind(m.result.kind))
            })
            .unwrap_or(FilesystemKind::Unknown);
        let has_fs = fs != FilesystemKind::Unknown
            || probed_multi.is_some()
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
            binding: Mutex::new(SourceBinding {
                device_id: req.device_id.clone(),
                partition_id: req.partition_id.clone(),
                source_path: path,
                source_label,
            }),
            target: resolved_target,
            mode: req.mode,
            engine_mode,
            auto_name_carved: req.auto_name_carved.unwrap_or(false),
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
            history_stop: Arc::new(AtomicBool::new(false)),
            history_scans: Mutex::new(HashMap::new()),
            folded_duplicates: Mutex::new(Arc::new(Vec::new())),
        });
        drop(source);
        // Re-check under the sessions lock so two concurrent `start_scan` calls for the
        // same drive/partition can never race past the initial check and spawn duplicates.
        {
            let mut sessions = lock(&self.inner.sessions);
            if let Some(existing) = sessions
                .values()
                .find(|cur| {
                    cur.device_id() == req.device_id
                        && cur.partition_id() == req.partition_id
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

    pub(super) fn spawn_worker(&self, h: &Arc<ScanHandle>) -> BridgeResult<()> {
        let me = self.clone();
        let handle = Arc::clone(h);
        let t = std::thread::Builder::new()
            .name(format!("bib-scan-{}", h.id))
            .spawn(move || me.run_scan(&handle))?;
        *lock(&h.worker) = Some(t);
        Ok(())
    }

    pub(super) fn run_scan(&self, h: &Arc<ScanHandle>) {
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

    pub(super) fn run_scan_inner(&self, h: &Arc<ScanHandle>) {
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
    pub(super) fn scan_pass(
        &self,
        h: &Arc<ScanHandle>,
        stop: &Arc<AtomicBool>,
    ) -> BridgeResult<ScanStatus> {
        if stop.load(Ordering::Acquire) {
            return Ok(ScanStatus::Cancelled);
        }
        // Wrap the background scan's block device so interactive previews and recovery
        // preempt sequential scan sweeps cleanly instead of queuing behind them.
        let mut session = EngineSession::open_or_create(&h.main.path)?;
        let reader = EngineSession::open(&h.main.path)?;
        let current_path = h.source_path();
        let (resolved_path, raw_source) =
            if session.scan_meta()?.is_some() && looks_like_raw_device_path(&current_path) {
                let (p, src) = open_session_source(&self.inner, &session, Some(&current_path))?;
                if p != current_path {
                    let p_str = p.to_string_lossy();
                    let desc = lock(&self.inner.physical)
                        .iter()
                        .find(|d| d.path == p_str)
                        .cloned();
                    let vol = session.volume().ok().flatten();
                    let meta = session.scan_meta().ok().flatten();
                    if let Some(desc) = desc {
                        h.rebind_device(
                            &desc,
                            meta.and_then(|m| m.target.partition),
                            vol.as_ref().and_then(|v| v.label.as_deref()),
                        );
                    } else {
                        lock(&h.binding).source_path = p.clone();
                    }
                }
                (p, src)
            } else {
                (current_path.clone(), self.open_source(&current_path)?)
            };
        let gate = self.inner.io_priority.gate(&resolved_path);
        let stop_reads = Arc::clone(stop);
        h.main.seed_source(raw_source.clone());
        let source =
            raw_source.map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate, stop_reads)));
        if stop.load(Ordering::Acquire) {
            return Ok(ScanStatus::Cancelled);
        }
        let config = ScanConfig {
            target: h.target,
            mode: h.engine_mode,
            credentials: h.creds(),
            history_id: None,
            stop_flag: Arc::clone(stop),
            carve_text: false,
            skip_live_extents: true,
            custom_rules: self.compiled_rules(),
            auto_name_carved: h.auto_name_carved,
            defer_fts: true,
        };
        let scanner = Scanner::new(self.inner.registry.clone());
        let summary = scanner.run(&source, &config, &mut session, &mut |ev| {
            self.on_engine_event(h, &reader, ev)
        })?;
        if matches!(summary.status, ScanStatus::Completed | ScanStatus::Running) {
            self.discover_history(h, &source, stop);
        }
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

    /// History points (checkpoints, snapshots, journal transactions) the scan itself
    /// didn't report (quick scans, and drivers that never stream them): read after the
    /// pass, so starting a scan never mounts the file system twice first.
    fn discover_history(&self, h: &ScanHandle, source: &Source, stop: &Arc<AtomicBool>) {
        {
            let live = lock(&h.live);
            // Raw (carving-only) scans have no file system to ask.
            let raw = live.vol.is_none_or(|v| v.fs == EngineFs::Raw);
            if stop.load(Ordering::Acquire) || !live.history.is_empty() || raw {
                return;
            }
        }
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
                fn optical_layout(&self) -> Option<&bib_io::OpticalLayout> {
                    self.inner.optical_layout()
                }
                fn read_raw_optical_sector(
                    &self,
                    lba: u64,
                    buf: &mut [u8; 2352],
                ) -> Option<std::io::Result<()>> {
                    if self.stop.load(Ordering::Relaxed) {
                        return Some(Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "scan stopped",
                        )));
                    }
                    self.inner.read_raw_optical_sector(lba, buf)
                }
            }
            let opened_fs = if target.is_multi_device() {
                let all_stoppable: Vec<Arc<dyn BlockDevice>> = target
                    .all_devices()
                    .into_iter()
                    .map(|inner| {
                        Arc::new(StoppableDevice {
                            inner,
                            stop: Arc::clone(stop),
                        }) as Arc<dyn BlockDevice>
                    })
                    .collect();
                self.inner
                    .registry
                    .open_multi_best(all_stoppable)
                    .ok()
                    .map(|(_, fs)| fs)
            } else {
                let stoppable: Arc<dyn BlockDevice> = Arc::new(StoppableDevice {
                    inner: Arc::clone(&target.device),
                    stop: Arc::clone(stop),
                });
                self.inner
                    .registry
                    .best_match(stoppable.as_ref())
                    .and_then(|m| m.driver.open(Arc::clone(&stoppable)).ok())
            };
            let history: Vec<EngineHistory> = opened_fs
                .and_then(|fs| {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fs.history_points()))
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

    /// Refreshes the recent-sessions record every few seconds while a scan runs, so a
    /// crash leaves a resumable entry with current counts.
    pub(super) fn maybe_checkpoint_recent(&self, h: &ScanHandle, reader: &EngineSession) {
        const EVERY: Duration = Duration::from_secs(5);
        let (entries_found, carved_found) = {
            let mut live = lock(&h.live);
            if live.last_recent.is_some_and(|t| t.elapsed() < EVERY) {
                return;
            }
            live.last_recent = Some(Instant::now());
            (live.counts.found, live.counts.carved)
        };
        self.checkpoint_recent_with_counts(reader, entries_found, carved_found);
    }

    pub(super) fn on_engine_event(&self, h: &ScanHandle, reader: &EngineSession, ev: EngineEvent) {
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
                    let (updated_ids, new_dirs): (Vec<i64>, Vec<i64>) = {
                        let mut live = lock(&h.live);
                        let empty = EntryDetails::default();
                        let mut updated = Vec::new();
                        let mut new_dirs = Vec::new();
                        let streamed_before = live.max_streamed_id;
                        for e in &batch {
                            let hidden = e.carved.as_ref().is_some_and(|c| c.overlaps_known_extent);
                            let was = live.seen.contains(&e.id);
                            if e.carved.is_some() {
                                // Carved hits come back when the metadata pass changes how
                                // much of them repeats a known file.
                                if hidden {
                                    live.uncount_carved(e);
                                } else {
                                    if !was {
                                        live.count(e, &empty);
                                    }
                                    if e.id <= streamed_before {
                                        updated.push(e.id);
                                    }
                                }
                            } else if was {
                                // In-place orphan upgrades or newly resolved parent links.
                                live.recount_update(e);
                                updated.push(e.id);
                            } else {
                                live.count(e, &empty);
                                if e.kind == EntryKind::Directory {
                                    new_dirs.push(e.id);
                                }
                            }
                            live.max_streamed_id = live.max_streamed_id.max(e.id);
                        }
                        (updated, new_dirs)
                    };
                    // Folders' inode numbers (only in their details), so entries pushed
                    // before the UI pulls their folder still get their parent inode.
                    for chunk in new_dirs.chunks(1024) {
                        let Ok(rows) = reader.entries_by_ids_summary(chunk) else {
                            break;
                        };
                        let mut live = lock(&h.live);
                        for (e, d) in &rows {
                            if let Some(i) =
                                d.fs_meta.get("inode").and_then(serde_json::Value::as_u64)
                            {
                                live.inode_of.insert(e.id, i);
                            }
                        }
                    }
                    if !updated_ids.is_empty() {
                        const UPSERT_CHUNK: usize = 1024;
                        for chunk in updated_ids.chunks(UPSERT_CHUNK) {
                            let Ok(rows) = reader.entries_by_ids_summary(chunk) else {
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
                            live.uncount_carved(e);
                            continue;
                        }
                        if live.seen.contains(&e.id) {
                            live.recount_update(e);
                        } else {
                            live.count(e, d);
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
    pub(super) fn finalize(&self, h: &Arc<ScanHandle>, state: ScanState) {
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
        // Fast metadata-only deduplication runs before Done (zero disk seeks). Disk-reading
        // cross-tier deduplication, FTS5 trigram rebuild, filesystem pre-mount, and deleted
        // content verification run after Done so results are immediately browsable.
        if let Ok(s) = EngineSession::open(&h.main.path) {
            let _ = deduplicate_session(&s);
            s.checkpoint_wal();
        }
        if h.closed.load(Ordering::Acquire) {
            return;
        }
        self.refresh_from_db(h);
        self.checkpoint_recent(&h.main.path);
        let will_page = {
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
            self.inner.pull_mode && (live.counts.found + live.counts.folders) > 25_000
        };
        // Emit Done progress BEFORE any Reset so large scans transition cleanly into paged
        // mode without starting a wasted full pull first.
        self.emit_progress(h, true);
        if lock(&h.active).is_none() && !will_page {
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
        if !cancelled && state == ScanState::Done {
            self.post_scan_background(h);
        }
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

    /// Runs post-completion background work after Done is reported so large scans finish
    /// immediately: builds FTS5 trigram search index, pre-mounts the filesystem target for
    /// instant preview clicks, confirms content-level cross-tier duplicates, and verifies
    /// deleted files for TRIM-zeroed blocks.
    fn post_scan_background(&self, h: &Arc<ScanHandle>) {
        let stopped =
            || h.cancel_requested.load(Ordering::Acquire) || h.closed.load(Ordering::Acquire);
        if stopped() {
            return;
        }
        let creds = h.creds();
        // Pre-mount the UNPACED shared filesystem target so the user's first interactive
        // preview click does not block behind a cold mount (never seed a PacedBlockDevice
        // target, or interactive previews would deadlock on their own DeviceGate).
        if lock(&h.main.shared_target).is_none() {
            let seeded_source = lock(&h.main.shared_source).clone();
            if let Ok(s) = EngineSession::open(&h.main.path) {
                if let Ok(unpaced) =
                    open_recovery_ctx_with_source(&self.inner, s, seeded_source, creds.as_ref())
                {
                    h.main.seed_target(unpaced.share_target());
                }
            }
        }
        if stopped() {
            return;
        }
        let stop = Arc::clone(&lock(&h.stop));
        let Ok(ctx) = EngineSession::open(&h.main.path)
            .map_err(BridgeError::from)
            .and_then(|s| open_recovery_ctx_paced(&self.inner, s, creds.as_ref(), stop))
        else {
            if let Ok(s) = EngineSession::open(&h.main.path) {
                let _ = s.ensure_fts_index();
                s.checkpoint_wal();
            }
            return;
        };
        if stopped() {
            return;
        }
        // Build the FTS5 trigram search index asynchronously after Done.
        let _ = ctx.session().ensure_fts_index();
        if stopped() {
            return;
        }
        let dedup_changed = deduplicate(&ctx).map(|r| r.duplicates > 0).unwrap_or(false);
        if stopped() {
            return;
        }
        let verify_changed = bib_engine::verify::verify_deleted(&ctx, VERIFY_LIMIT, &stopped)
            .map(|r| r.checked > 0)
            .unwrap_or(false);
        ctx.session().checkpoint_wal();
        if stopped() || (!dedup_changed && !verify_changed) {
            return;
        }
        self.refresh_from_db(h);
        // For small non-paged scans (or push-mode tests), emit Reset so updated health/dedup
        // states appear in memory. For large paged scans, emit Progress without Reset so we
        // don't blow away the user's loaded folder tree and scroll cache while they browse.
        let is_large_paged = {
            let live = lock(&h.live);
            self.inner.pull_mode && (live.counts.found + live.counts.folders) > 25_000
        };
        if lock(&h.active).is_none() && !is_large_paged {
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
        self.emit_progress(h, true);
    }

    /// Recomputes counters and the carved summary from the session database using a single
    /// grouped SQL query (avoiding scanning and parsing every row's extents JSON).
    pub(super) fn refresh_from_db(&self, h: &ScanHandle) {
        let creds = h.creds();
        let data = h
            .main
            .with_session(&self.inner, creds.as_ref(), |s| {
                Ok((
                    s.history_points()?,
                    s.volume()?,
                    s.scan_meta()?,
                    s.live_scan_counts()?,
                ))
            })
            .ok();
        let Some((history, volume, meta, summary)) = data else {
            return;
        };
        let mut live = lock(&h.live);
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
        live.counts = ScanCounts {
            found: summary.found,
            deleted: summary.deleted,
            carved: summary.carved,
            checkpoints: live.history.len() as u64,
            folders: summary.folders,
        };
        live.carved = CarvedSummary {
            photo: summary.carved_photo,
            video: summary.carved_video,
            document: summary.carved_document,
            archive: summary.carved_archive,
            audio: summary.carved_audio,
            other: summary.carved_other,
            bytes: summary.carved_bytes,
        };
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
        let current_path = h.source_path();
        if looks_like_raw_device_path(&current_path) {
            if let Ok(mut s) = EngineSession::open(&h.main.path) {
                if let Ok(Some(meta)) = s.scan_meta() {
                    let volume = s.volume().ok().flatten();
                    let identity = s.source_identity().ok().flatten();
                    let current_str = current_path.to_string_lossy();
                    let query =
                        session_query(&current_str, &meta, volume.as_ref(), identity.as_ref());
                    let (devices, res) = resolve_session_physical(&self.inner, &query, true);
                    match res {
                        PhysicalResolution::Matched(desc) => {
                            let changed = desc.path != meta.source_path
                                || Path::new(&desc.path) != current_path;
                            if changed {
                                h.rebind_device(
                                    &desc,
                                    meta.target.partition,
                                    volume.as_ref().and_then(|v| v.label.as_deref()),
                                );
                                if h.creds().is_none() {
                                    if let Some(c) =
                                        self.creds_for(&desc.id, h.partition_id().as_deref())
                                    {
                                        *lock(&h.creds) = Some(c);
                                    }
                                }
                                let _ = s.update_source_path(&desc.path);
                                self.checkpoint_recent_with(&s);
                            }
                        }
                        PhysicalResolution::Ambiguous(_) => {
                            // `scan_pass` opens candidates and disambiguates on disk.
                        }
                        PhysicalResolution::NotFound => {
                            if !(devices.is_empty()
                                && bib_engine::devices::is_raw_device_path(&current_path))
                            {
                                return unclaim(BridgeError::NotFound(missing_drive_message(
                                    &meta,
                                    volume.as_ref(),
                                    identity.as_ref(),
                                )));
                            }
                        }
                    }
                }
            }
        } else if !self.source_available(&current_path) {
            return unclaim(BridgeError::NotFound(
                if virtual_dev::is_virtual_path(&current_path) {
                    "This drive isn't available: unlock the volume, assemble the array or \
                     connect the drive again to continue."
                        .to_string()
                } else {
                    format!(
                        "{} isn't available. Connect the drive or put the disk image back to \
                         continue.",
                        current_path.display()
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
                // A scan in its first instant has no metadata yet (the engine writes it
                // once the drive is probed), and a copy without it can't be reopened:
                // wait a moment for it, and refuse rather than write a file
                // `load_session` would reject.
                let deadline = Instant::now() + SAVE_META_WAIT;
                while s.scan_meta()?.is_none() {
                    let live =
                        matches!(lock(&h.live).state, ScanState::Running | ScanState::Paused);
                    if !live || Instant::now() >= deadline {
                        return Err(BridgeError::Busy(
                            "This scan is still starting; save it again in a moment.".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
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
        let (meta, volume, identity) = {
            let s = EngineSession::open(&canonical)?;
            let meta = s.scan_meta()?.ok_or_else(|| {
                BridgeError::InvalidInput("This scan file doesn't contain a scan yet.".into())
            })?;
            (meta, s.volume()?, s.source_identity()?)
        };
        if is_network_source_path(&meta.source_path) {
            return Err(BridgeError::InvalidInput(
                "This scan was made from a network location. BringItBack only reopens scans \
                 of drives and disk images on this computer."
                    .into(),
            ));
        }
        let mut source_path = PathBuf::from(&meta.source_path);
        let virtual_ids = virtual_dev::is_virtual_path(&source_path)
            .then(|| self.ids_for_source_path(&meta.source_path))
            .flatten();
        let device_id = if let Some((d, _)) = &virtual_ids {
            d.clone()
        } else if is_image_path(&source_path) {
            self.register_image(&source_path)
                .map(|d| d.id)
                .unwrap_or_else(|_| format!("missing:{}", meta.source_path))
        } else if looks_like_raw_device_path(&source_path) {
            let query = session_query(&meta.source_path, &meta, volume.as_ref(), identity.as_ref());
            let (_, res) = resolve_session_physical(&self.inner, &query, true);
            match res {
                PhysicalResolution::Matched(desc) => {
                    if desc.path != meta.source_path {
                        source_path = PathBuf::from(&desc.path);
                        if let Ok(mut rw) = EngineSession::open(&canonical) {
                            let _ = rw.update_source_path(&desc.path);
                        }
                    }
                    desc.id
                }
                PhysicalResolution::Ambiguous(_) | PhysicalResolution::NotFound => {
                    format!("missing:{}", meta.source_path)
                }
            }
        } else {
            self.physical_cached()
                .iter()
                .find(|d| d.path == meta.source_path && d.size_bytes == meta.source_size)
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
            .or_else(|| identity.as_ref().and_then(|i| i.device_name.clone()))
            .unwrap_or_else(|| display_name(&source_path));
        let source_label = match &partition {
            Some(p) => format!("{} on {device_name}", p.name),
            None => match volume
                .as_ref()
                .and_then(|v| v.label.as_deref())
                .filter(|l| !l.trim().is_empty())
            {
                Some(l) => format!("{l} on {device_name}"),
                None => device_name,
            },
        };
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
            binding: Mutex::new(SourceBinding {
                device_id,
                partition_id: if matches!(&virtual_ids, Some((_, Some(_)))) {
                    Some(pid.clone())
                } else {
                    meta.target.partition.map(|_| pid.clone())
                },
                source_path,
                source_label,
            }),
            target: match meta.target.partition {
                Some(n) => TargetChoice::Partition(n),
                None => TargetChoice::WholeDevice,
            },
            mode: match meta.mode {
                bib_engine::ScanMode::FastOnly => ScanMode::Quick,
                _ => ScanMode::Deep,
            },
            engine_mode: meta.mode,
            auto_name_carved: false,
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
            history_stop: Arc::new(AtomicBool::new(false)),
            history_scans: Mutex::new(HashMap::new()),
            folded_duplicates: Mutex::new(Arc::new(Vec::new())),
        });
        self.refresh_from_db(&h);
        lock(&self.inner.sessions).insert(id, Arc::clone(&h));
        self.checkpoint_recent(&h.main.path);
        Ok(h.snapshot())
    }
}

/// `true` for a source path on another machine (or one that may reach it): a UNC path
/// (`\\server\share`, `//server/share`), any path naming `\UNC\`, `GLOBALROOT` or
/// `\Device\Mup` (`\\.\UNC\...`, `\\?\GLOBALROOT\Device\Mup\...`), an NT object path
/// (`\??\...`), an unrecognised `\\.\` / `\\?\` device path, or a network URL (`smb://`,
/// `nfs://`, ...). Opening any of them could send the user's credentials to another
/// machine (SMB/NTLM). On Windows only drive-letter paths (`C:\...`), extended
/// drive-letter paths (`\\?\C:\...`) and local raw devices (`\\.\PhysicalDriveN`,
/// `\\.\HarddiskVolumeN`, `\\.\C:`, `\\?\Volume{...}`) count as local.
pub(crate) fn is_network_source_path(path: &str) -> bool {
    is_network_source_path_for(path, cfg!(windows))
}

fn is_network_source_path_for(path: &str, windows: bool) -> bool {
    let s = path.trim();
    let lower = s.to_ascii_lowercase().replace('/', "\\");
    if lower.contains(r"\unc\")
        || lower.ends_with(r"\unc")
        || lower.contains("globalroot")
        || lower.contains(r"\device\mup")
        || lower.starts_with(r"\??\")
    {
        return true;
    }
    if lower.starts_with(r"\\") {
        return !is_local_device_path(&lower);
    }
    let scheme = s.to_ascii_lowercase();
    if [
        "smb:", "cifs:", "nfs:", "afp:", "webdav:", "davs:", "ftp:", "sftp:", "http:", "https:",
    ]
    .iter()
    .any(|p| scheme.starts_with(p))
    {
        return true;
    }
    windows && !is_local_windows_path(s)
}

/// `\\?\C:`, `\\?\C:\...`, `\\?\Volume{...}[\...]`, `\\.\PhysicalDriveN`,
/// `\\.\HarddiskVolumeN` or `\\.\C:` (`lower` is lowercase with `\` separators).
fn is_local_device_path(lower: &str) -> bool {
    let drive = |r: &str| {
        let b = r.as_bytes();
        b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
    };
    let numbered = |r: &str, prefix: &str| {
        r.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
    };
    if let Some(rest) = lower.strip_prefix(r"\\?\") {
        if drive(rest) {
            return rest.len() == 2 || rest.as_bytes()[2] == b'\\';
        }
        if let Some(guid) = rest.strip_prefix("volume{") {
            return match guid.split_once('}') {
                Some((id, tail)) => {
                    !id.is_empty()
                        && id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
                        && (tail.is_empty() || tail.starts_with('\\'))
                }
                None => false,
            };
        }
        return false;
    }
    if let Some(rest) = lower.strip_prefix(r"\\.\") {
        return (drive(rest) && rest.len() == 2)
            || numbered(rest, "physicaldrive")
            || numbered(rest, "harddiskvolume")
            || numbered(rest, "cdrom");
    }
    false
}

/// Windows: a drive-letter path, an extended or raw local device path, an unlocked
/// virtual device, or a slice of one of those.
fn is_local_windows_path(s: &str) -> bool {
    if s.starts_with(super::virtual_dev::VIRTUAL_PREFIX) {
        return true;
    }
    if let Some((_, _, parent)) = super::virtual_dev::parse_slice_path(s) {
        return is_local_windows_path(parent);
    }
    if let Some((outer, tag)) = s.rsplit_once("::") {
        if tag.contains('@') {
            return is_local_windows_path(outer);
        }
    }
    let lower = s.to_ascii_lowercase().replace('/', "\\");
    if lower.starts_with(r"\\") {
        return is_local_device_path(&lower);
    }
    let b = lower.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: i64, deleted: bool, carved: Option<bool>) -> SessionEntry {
        SessionEntry {
            id,
            parent_id: None,
            name: format!("f{id}.jpg"),
            path: format!("/f{id}.jpg"),
            kind: EntryKind::File,
            category: bib_engine::EntryCategory::default(),
            extension: Some("jpg".into()),
            size: 100,
            created: None,
            modified: None,
            accessed: None,
            deleted,
            source: if carved.is_some() {
                bib_fs::EntrySource::RawCarved
            } else {
                bib_fs::EntrySource::Live
            },
            health: bib_fs::RecoveryHealth::default(),
            carved: carved.map(|overlaps| bib_engine::session::CarvedInfo {
                offset: 4096,
                signature: "jpeg".into(),
                mime_type: "image/jpeg".into(),
                confidence: "high".into(),
                size_validated: true,
                overlap_bytes: if overlaps { 100 } else { 0 },
                overlaps_known_extent: overlaps,
            }),
        }
    }

    #[test]
    fn streamed_updates_keep_the_counters_exact() {
        let mut live = Live::new(FilesystemKind::Apfs, 1 << 20);
        let none = EntryDetails::default();
        // An orphan counted as deleted, then found in the live tree.
        let orphan = entry(1, true, None);
        live.count(&orphan, &none);
        assert_eq!((live.counts.found, live.counts.deleted), (1, 1));
        live.recount_update(&entry(1, false, None));
        assert_eq!((live.counts.found, live.counts.deleted), (1, 0));
        live.recount_update(&entry(1, false, None));
        assert_eq!(live.counts.deleted, 0, "idempotent");

        // A carved hit counted, then found to repeat a file from metadata.
        live.count(&entry(2, true, Some(false)), &none);
        assert_eq!(
            (live.counts.found, live.counts.carved, live.carved.bytes),
            (2, 1, 100)
        );
        assert_eq!(live.hits.iter().map(|&h| u64::from(h)).sum::<u64>(), 1);
        live.uncount_carved(&entry(2, true, Some(true)));
        assert_eq!(
            (live.counts.found, live.counts.carved, live.carved.bytes),
            (1, 0, 0)
        );
        assert_eq!(live.hits.iter().map(|&h| u64::from(h)).sum::<u64>(), 0);
        live.uncount_carved(&entry(2, true, Some(true)));
        assert_eq!(live.counts.found, 1, "a hit is taken back once");
        // Counted again if it turns visible.
        live.count(&entry(2, true, Some(false)), &none);
        assert_eq!(live.counts.carved, 1);
    }

    #[test]
    fn network_source_paths_are_told_apart_from_local_ones() {
        for p in [
            r"\\server\share\disk.img",
            r"\\?\UNC\server\share\disk.img",
            "//nas/backups/disk.img",
            "smb://nas/share/disk.img",
            "NFS://host/export/x.img",
            "afp://mac.local/Images/x.dmg",
        ] {
            assert!(is_network_source_path(p), "{p} is remote");
        }
        for p in [
            "/dev/sdb",
            "/Users/me/disk.img",
            r"\\.\PhysicalDrive1",
            r"\\?\C:\images\disk.img",
            r"C:\images\disk.img",
            "bib-virtual:cont-1234",
        ] {
            assert!(!is_network_source_path_for(p, false), "{p} is local");
        }
    }

    /// Audit R2 M6: device-namespace spellings of network paths are remote too.
    #[test]
    fn windows_device_namespace_network_paths_are_remote() {
        for windows in [false, true] {
            for p in [
                r"\\.\UNC\evil\s\x.img",
                r"\\?\GLOBALROOT\Device\Mup\evil\s\x.img",
                r"\??\UNC\evil\s\x.img",
                r"\\evil\share\x.img",
                r"//./UNC/evil/s/x.img",
                r"\\?\unc\evil\s\x.img",
                r"\\.\GLOBALROOT\Device\Mup\evil\x.img",
                r"\\?\C:\..\UNC\evil\x.img",
                r"\??\C:\x.img",
                r"\\.\pipe\evil",
                r"\\.\C:\x.img",
                r"\\?\Volume{zz}\x.img",
                r"\\.\PhysicalDrive",
            ] {
                assert!(
                    is_network_source_path_for(p, windows),
                    "{p} must be refused (windows={windows})"
                );
            }
            for p in [
                r"C:\foo\bar.img",
                r"\\?\C:\foo\bar.img",
                r"\\.\PhysicalDrive0",
                r"\\.\PhysicalDrive12",
                r"\\.\HarddiskVolume3",
                r"\\.\C:",
                r"\\?\Volume{0b1c2d3e-0000-1111-2222-333344445555}",
                r"\\?\Volume{0b1c2d3e-0000-1111-2222-333344445555}\disk.img",
                "bib-virtual:cont-1234",
            ] {
                assert!(
                    !is_network_source_path_for(p, windows),
                    "{p} is local (windows={windows})"
                );
            }
        }
        // On Windows, anything that is not one of the local forms is refused.
        for p in [r"relative\x.img", r"\rooted\x.img", "x.img"] {
            assert!(is_network_source_path_for(p, true), "{p}");
            assert!(!is_network_source_path_for(p, false), "{p}");
        }
        assert!(!is_network_source_path_for(
            r"bib-slice:0:100:C:\x.img",
            true
        ));
        assert!(is_network_source_path_for(
            r"bib-slice:0:100:\\evil\s\x.img",
            true
        ));
        assert!(!is_network_source_path_for(r"C:\x.img::apfs@1", true));
        // POSIX paths stay local off Windows.
        assert!(!is_network_source_path_for("/dev/sdb", false));
    }

    #[test]
    fn load_session_and_recent_relocate_renumbered_raw_drive() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn scan_event(&self, _: &str, _: &ScanEvent) {}
            fn recovery_progress(&self, _: &RecoveryProgress) {}
            fn imaging_progress(&self, _: &ImagingProgress) {}
        }

        let tmp = tempfile::tempdir().unwrap();
        let session_path = tmp.path().join("scan-12tb.bibscan");
        let mut s = EngineSession::create(&session_path).unwrap();
        let now = now_ms();
        // Simulate an existing in-progress scan recorded on /dev/rdisk4 before a reboot.
        s.put_scan_meta_for_test(&bib_engine::ScanMeta {
            source_path: "/dev/rdisk4".into(),
            source_size: 12_000_138_625_024,
            target: bib_engine::TargetSpec {
                partition: Some(2),
                offset_bytes: 209_735_680,
                len_bytes: 11_999_928_868_864,
            },
            mode: bib_engine::ScanMode::FullWithCarve,
            history_id: None,
            status: ScanStatus::Running,
            started_at: now - 60_000,
            updated_at: now - 10_000,
            finished_at: None,
            metadata_mode: Some(bib_engine::ScanMode::FullWithCarve),
            carve_done: false,
            carve_checkpoint: 1_000_000_000,
            carve_total: 11_999_928_868_864,
            error: None,
        })
        .unwrap();
        drop(s);

        let disk_image = DeviceDescriptor {
            id: "disk4".into(),
            path: "/dev/rdisk4".into(),
            name: "Disk Image".into(),
            size_bytes: 6_291_456,
            sector_size: 512,
            bus_type: bib_io::BusType::Virtual,
            ..DeviceDescriptor::default()
        };
        let wd_12tb = DeviceDescriptor {
            id: "disk8".into(),
            path: "/dev/rdisk8".into(),
            name: "1KFBX-68EF5N".into(),
            size_bytes: 12_000_138_625_024,
            sector_size: 512,
            is_removable: true,
            bus_type: bib_io::BusType::Usb,
            partitions: vec![
                bib_io::DevicePartition {
                    id: "disk8s1".into(),
                    path: Some("/dev/rdisk8s1".into()),
                    index: 1,
                    offset_bytes: 20_480,
                    size_bytes: 209_715_200,
                    label: Some("EFI".into()),
                    fs_type: Some("msdos".into()),
                    is_system: true,
                    ..bib_io::DevicePartition::default()
                },
                bib_io::DevicePartition {
                    id: "disk8s2".into(),
                    path: Some("/dev/rdisk8s2".into()),
                    index: 2,
                    offset_bytes: 209_735_680,
                    size_bytes: 11_999_928_868_864,
                    label: Some("12TB WD Red".into()),
                    fs_type: Some("apfs".into()),
                    ..bib_io::DevicePartition::default()
                },
            ],
            ..DeviceDescriptor::default()
        };

        // 1. When ONLY the 6 MiB Disk Image occupies /dev/rdisk4 (12 TB drive unplugged):
        //    must NEVER bind to "Disk Image", recent says unavailable, resume fails cleanly.
        let b_missing = Backend::new(tmp.path().to_path_buf(), Arc::new(NoopSink));
        b_missing
            .inner
            .freeze_physical
            .store(true, Ordering::Relaxed);
        *lock(&b_missing.inner.physical) = vec![disk_image.clone()];

        let recent_missing = b_missing.list_recent_sessions().unwrap();
        assert_eq!(recent_missing.len(), 1);
        assert!(!recent_missing[0].source_available);
        assert_ne!(recent_missing[0].source_label, "Disk Image");

        let loaded_missing = b_missing
            .load_session(session_path.to_str().unwrap())
            .unwrap();
        assert!(loaded_missing.device_id.starts_with("missing:"));
        assert_ne!(loaded_missing.source_label, "Disk Image");
        let resume_err = b_missing.resume_scan(&loaded_missing.id).unwrap_err();
        assert!(
            resume_err.to_string().contains("isn't connected"),
            "unexpected error: {resume_err}"
        );
        b_missing.close_session(&loaded_missing.id).unwrap();

        // 2. When the 12 TB drive is attached as /dev/rdisk8 while /dev/rdisk4 is Disk Image:
        //    recent list and load_session automatically relocate to /dev/rdisk8!
        let b_relocated = Backend::new(tmp.path().to_path_buf(), Arc::new(NoopSink));
        b_relocated
            .inner
            .freeze_physical
            .store(true, Ordering::Relaxed);
        *lock(&b_relocated.inner.physical) = vec![disk_image, wd_12tb];

        let recent = b_relocated.list_recent_sessions().unwrap();
        assert_eq!(recent.len(), 1);
        assert!(recent[0].source_available);
        assert_eq!(recent[0].source_label, "1KFBX-68EF5N");

        let loaded = b_relocated
            .load_session(session_path.to_str().unwrap())
            .unwrap();
        assert_eq!(loaded.device_id, "disk8");
        assert_eq!(loaded.partition_id.as_deref(), Some("disk8:p2"));
        assert_eq!(loaded.source_label, "12TB WD Red on 1KFBX-68EF5N");
        // Verify SQLite scan.source_path was persisted with the relocated node too.
        let reloaded_meta = EngineSession::open(&session_path)
            .unwrap()
            .scan_meta()
            .unwrap()
            .unwrap();
        assert_eq!(reloaded_meta.source_path, "/dev/rdisk8");
        b_relocated.close_session(&loaded.id).unwrap();
    }
}
