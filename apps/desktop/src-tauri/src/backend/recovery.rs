//! Recovery into a folder (with media repair and the manifest) and disk imaging.

use super::*;

/// Creates `<stem>.repaired.<ext>` next to `original` (or `<stem>.repaired (2).<ext>`,
/// ... when taken) with `create_new`, so an existing file is never truncated and a
/// symlink planted at the name is never followed.
pub(super) fn create_repaired_sidecar(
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
pub(super) struct HashingWriter<W> {
    pub(super) inner: W,
    pub(super) hasher: sha2::Sha256,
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
pub(super) struct RepairedCopy {
    pub(super) path: PathBuf,
    pub(super) sha256: String,
}

/// Appends repaired copies to the export's manifest (`<hex>  <path relative to dest>`,
/// the `sha256sum -c` format the export writes), so it verifies them too.
pub(super) fn append_manifest(
    manifest: &Path,
    dest: &Path,
    files: &[RepairedCopy],
) -> std::io::Result<()> {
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

impl Backend {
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
    pub(super) fn mount_owner(&self, path: &Path) -> Option<(String, String)> {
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
        // Reuse the session's already-opened Source handle when the source is still
        // reachable so changing the recovery folder never re-opens or re-probes the
        // physical drive (or contends with an active scan).
        let source_path = h.source_path();
        let source_ready =
            lock(&h.main.shared_source).is_some() && self.source_available(&source_path);
        let source_path = if !source_ready {
            let (resolved, src) = EngineSession::open(&h.main.path)
                .map_err(BridgeError::from)
                .and_then(|s| open_session_source(&self.inner, &s, Some(&source_path)))
                .map_err(|e| {
                    BridgeError::NotFound(format!(
                        "The scanned drive isn't available ({e}), so the destination can't be checked."
                    ))
                })?;
            h.main.seed_source(src);
            resolved
        } else {
            source_path
        };
        let same_device = match self.guard_destination(&source_path, &dest) {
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
        let (source_path, source) = {
            let cur = h.source_path();
            let _io = self.inner.io_priority.enter(&cur);
            let s = EngineSession::open(&h.main.path)?;
            let (resolved, src) = open_session_source(&self.inner, &s, Some(&cur))?;
            self.guard_destination(&resolved, &dest)?;
            (resolved, src)
        };
        if let Some(r) = plan.reference_video_path.as_deref() {
            let r = absolute(r)?;
            if !r.is_file() {
                return Err(BridgeError::InvalidInput(
                    "The reference video doesn't exist.".into(),
                ));
            }
        }
        let job_source = Some(source_path);
        self.spawn_job(
            "recovery",
            JobKind::Recovery,
            job_source,
            move |me, job, stop| {
                me.run_recovery(job, &h, &plan, groups, source, stop);
            },
        )
    }

    pub(super) fn emit_recovery(&self, p: &RecoveryProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.recovery_progress(p);
    }

    pub(super) fn emit_imaging(&self, p: &ImagingProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.imaging_progress(p);
    }

    /// Repairs damaged JPEG and MP4/MOV files just recovered (`repair_media`): the
    /// repaired copy is written next to the original as `name.repaired.ext` (or
    /// `name.repaired (2).ext`, ... when that exists: nothing is ever replaced, and
    /// symlinks planted at the name are never followed). Returns the repaired copies
    /// written, and the files that couldn't be repaired.
    pub(super) fn repair_recovered(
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

    pub(super) fn run_recovery(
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
        let gate = self.inner.io_priority.gate(&h.source_path());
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
                        None => open_session_source(&self.inner, &s, Some(&h.source_path()))?.1,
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
                        name: h.source_label(),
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
                unhide_dot_folders: plan.unhide_dot_folders,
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

    /* -------------------------------- imaging ------------------------------ */

    pub(super) fn device_size(&self, device_id: &str, partition: Option<&str>) -> Option<u64> {
        let d = self.device_info_cached(device_id)?;
        match partition {
            Some(pid) => d.partitions.iter().find(|p| p.id == pid).map(|p| p.size),
            None => Some(d.size),
        }
    }

    /// Checks where a disk image will be written: never onto the drive being imaged (nor
    /// onto any member drive of an assembled array or decrypted volume, nor over a source
    /// image or through a symbolic link), through the engine's same-device guard. The
    /// space check counts only what is still to be written: an existing image file at
    /// `path` (resumed with its rescue map, or truncated) already holds its bytes.
    pub fn check_image_destination(
        &self,
        path: &str,
        device_id: &str,
        mapfile_path: Option<&str>,
    ) -> BridgeResult<DestinationCheck> {
        let dest = absolute(path)?;
        let (src, _) = self.device_path(device_id)?;
        let info = self.describe_path(path)?;
        let map_path = image_map_path(&dest, mapfile_path)?;
        let same_device = match self
            .guard_output_file(&src, &dest)
            .and_then(|()| self.guard_output_file(&src, &map_path))
        {
            Ok(()) => false,
            Err(BridgeError::SameDevice(_)) => true,
            Err(e) => return Err(e),
        };
        let need = self
            .device_size(device_id, None)
            .map(|size| size.saturating_sub(existing_image_len(&dest)));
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
        let resolved = self.resolve_target(&req.device_id, req.partition_id.as_deref())?;
        let map_path = image_map_path(&dest, req.mapfile_path.as_deref())?;
        let explicit_map = req
            .mapfile_path
            .as_deref()
            .is_some_and(|m| !m.trim().is_empty());
        if map_path == dest {
            return Err(BridgeError::InvalidInput(
                "The rescue map and the disk image need different names.".into(),
            ));
        }
        // Neither the image nor its rescue map may ever land on (or replace) the source.
        let same_device = |e: BridgeError| match e {
            BridgeError::SameDevice(_) => BridgeError::SameDevice(
                "Save the disk image and its rescue map on a different drive than the one \
                 being imaged."
                    .into(),
            ),
            other => other,
        };
        self.guard_output_file(&resolved.source_path, &dest)
            .map_err(same_device)?;
        self.guard_output_file(&resolved.source_path, &map_path)
            .map_err(same_device)?;
        // Fail now on permissions or a missing partition.
        let source = self.open_source(&resolved.source_path)?;
        let spec = match resolved.target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0.spec,
            _ => source.target(resolved.part)?.spec,
        };
        drop(source);
        let existing_map = if map_path.is_file() {
            bib_io::ImagingMap::load(&map_path).ok()
        } else {
            None
        };
        let resume = match &existing_map {
            Some(m) if dest.is_file() && m.size() == spec.len_bytes => !m.is_complete(),
            Some(_) if explicit_map && !dest.is_file() => {
                return Err(BridgeError::InvalidInput(
                    "That rescue map belongs to a disk image that no longer exists. Choose the \
                     image it was made for, or a new map file."
                        .into(),
                ))
            }
            _ => false,
        };
        if !resume && map_path.exists() {
            if explicit_map && existing_map.is_none() {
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
                    explicit_map,
                    stop,
                );
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_imaging(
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
            latency_cliff: None,
            skipped_slow_bytes: None,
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
            let is_optical = source.descriptor().is_optical || source.optical_layout().is_some();
            let opts = resolve_imaging_options(req, is_optical, map_path, Arc::clone(stop));
            sector = u64::from(opts.sector_size.max(dev.block_size()).max(512));
            let imager = DiskImager::new(opts);
            let mut map = if resume {
                bib_io::ImagingMap::load(map_path)?
            } else {
                bib_io::ImagingMap::new(dev.len())
            };
            // Never follow a symbolic link planted at the image path, and only ever write
            // into a regular file (not a device or FIFO swapped in since the check).
            let mut file = bib_engine::open_output_file(
                dest,
                if resume {
                    bib_engine::OutputMode::Existing
                } else {
                    bib_engine::OutputMode::Truncate
                },
            )?;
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
                p.latency_cliff = x.latency_cliff.as_ref().map(|lc| LatencyCliffInfo {
                    baseline_p50_ms: lc.baseline_p50_ms,
                    recent_p99_ms: lc.recent_p99_ms,
                    consecutive_slow: lc.consecutive_slow,
                    recommendation: lc.recommendation.clone(),
                });
                p.skipped_slow_bytes = (x.skipped_slow_bytes > 0).then_some(x.skipped_slow_bytes);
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
}

/// Builds [`ImagingOptions`] for an imaging request, starting from
/// [`ImagingOptions::optical_rescue`] when `req.optical_profile` is `Some(true)` or when
/// `req.optical_profile` is `None` and the source is optical, then applying explicit
/// overrides from `req`.
///
/// `req.skip_bad_sectors == true` enables multi-pass `ddrescue` mode (skip ahead on the
/// first pass, then trim, split, and retry unreadable areas). `false` disables pass-1
/// skip-ahead (`skip_size = 0`), while still trimming/splitting/retrying if retries are
/// requested (`max_retries > 0`).
pub(super) fn resolve_imaging_options(
    req: &ImagingRequest,
    is_optical: bool,
    map_path: &Path,
    stop: Arc<AtomicBool>,
) -> ImagingOptions {
    let use_optical = req.optical_profile.unwrap_or(is_optical);
    let defaults = if use_optical {
        ImagingOptions::optical_rescue()
    } else {
        ImagingOptions::default()
    };
    let max_retries = if let Some(m) = req.max_retries {
        m.min(16)
    } else if req.read_retries > 0 {
        u32::from(req.read_retries).min(16)
    } else if use_optical {
        defaults.max_retries
    } else {
        0
    };
    let skip_size = if req.skip_bad_sectors {
        req.skip_size.unwrap_or(defaults.skip_size)
    } else {
        0
    };
    ImagingOptions {
        retry_bad_sectors: req.skip_bad_sectors || max_retries > 0,
        trim: true,
        split: true,
        max_retries,
        skip_size,
        reverse: req.reverse.unwrap_or(defaults.reverse),
        overwrite: true,
        mapfile_path: Some(map_path.to_path_buf()),
        stop_flag: stop,
        min_read_rate_bps: req.min_read_rate_bps.or(defaults.min_read_rate_bps),
        slow_read_timeout_ms: req.slow_read_timeout_ms.or(defaults.slow_read_timeout_ms),
        pause_on_latency_cliff: req
            .pause_on_latency_cliff
            .unwrap_or(defaults.pause_on_latency_cliff),
        ..defaults
    }
}

/// The rescue map of an image: the one asked for, else `<image>.map`.
fn image_map_path(dest: &Path, mapfile: Option<&str>) -> BridgeResult<PathBuf> {
    match mapfile.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => absolute(m),
        None => {
            let mut m = dest.as_os_str().to_owned();
            m.push(".map");
            Ok(PathBuf::from(m))
        }
    }
}

/// Bytes an existing regular image file at `dest` already occupies (`0` when there is
/// none, or something other than a regular file is there).
fn existing_image_len(dest: &Path) -> u64 {
    std::fs::symlink_metadata(dest)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map_or(0, |m| m.len())
}
