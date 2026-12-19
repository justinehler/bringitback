//! Background jobs beyond scans: lost-partition scans, raw content search, camera video
//! reassembly, content-duplicate folding, backup diffs, and the job registry behind
//! `list_jobs`.
//!
//! Every job runs on its own thread, honours its cancel flag, streams progress through
//! the [`super::EventSink`] and records its latest progress so the UI can catch up after
//! subscribing late (`list_jobs`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bib_carver::camera_video::{self, ReassembledVideo, VideoScanOptions};
use bib_carver::mpeg_video::{
    self, MpegAudioCodec, MpegClip, MpegClipSource, MpegScanOptions, MpegStreamStandard,
};
use bib_carver::search::{self, SearchHit, SearchOptions, SearchQuery};
use bib_engine::{RecoveryContext, ScanSession as EngineSession, TargetChoice};
use bib_fs::EntryKind;
use bib_io::BlockDevice;
use bib_partitions::recover::{scan_lost_partitions, PartitionScanOptions};
use serde::Serialize;

use super::convert::{self, entry_wire_id, iso_ms, now_ms};
use super::virtual_dev::parse_slice_path;
use super::{
    absolute, lock, open_recovery_ctx_paced, Backend, DeviceGate, PacedBlockDevice,
    PACED_SLICE_BYTES,
};
use crate::error::{BridgeError, BridgeResult};
use crate::models::*;

/// How often running jobs emit progress.
const JOB_EMIT_EVERY: Duration = Duration::from_millis(200);
/// Finished jobs kept for `list_jobs`.
const JOB_LOG_KEEP: usize = 64;
/// Reassembly results kept for export.
const VIDEO_RESULTS_KEEP: usize = 8;

/// The latest state of a job, as listed by `list_jobs`.
pub(super) struct JobRecord {
    pub job_id: String,
    pub kind: JobKind,
    pub state: JobState,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub last: serde_json::Value,
}

/// A job that is still running: its kind, cancel flag and the source it reads (so
/// removing a virtual device or re-locking a container can stop the jobs reading it,
/// and the native updater can refuse to restart mid-write).
pub(super) struct RunningJob {
    pub kind: JobKind,
    pub stop: Arc<AtomicBool>,
    pub source: Option<PathBuf>,
}

/// The message of a caught panic payload.
pub(super) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unexpected internal error".into())
}

/// A single reassembled clip stored for export: fragmented MP4/MOV, missing-`moov`
/// unfinalized camera clip, or optical MPEG-1/2 PS.
#[derive(Clone)]
enum StoredClip {
    Mp4(ReassembledVideo),
    Unfinalized(camera_video::ReassembledClip),
    Mpeg(MpegClip),
}

impl StoredClip {
    fn extension(&self) -> &str {
        match self {
            Self::Mp4(v) => v.extension(),
            Self::Unfinalized(_) => "mp4",
            Self::Mpeg(c) => c.extension,
        }
    }

    fn offset(&self) -> u64 {
        match self {
            Self::Mp4(v) => v.ftyp_offset,
            Self::Unfinalized(c) => c.video_clusters.first().map_or(0, |&(off, _)| off),
            Self::Mpeg(c) => c.segments.first().map_or(0, |&(off, _)| off),
        }
    }

    fn complete(&self) -> bool {
        match self {
            Self::Mp4(v) => v.complete,
            Self::Unfinalized(c) => c.keyframes > 0 && c.video_frames > 0,
            Self::Mpeg(c) => c.zero_gap_sectors == 0 && !c.css_encrypted,
        }
    }

    fn to_wire(&self, id: String) -> ReassembledClip {
        match self {
            Self::Mp4(v) => ReassembledClip {
                id,
                extension: v.extension().to_string(),
                size: v.total_size,
                brand: v.brand.trim().to_string(),
                codec: v.codec.clone(),
                width: v.width,
                height: v.height,
                duration_sec: v.duration_ms.map(|ms| ms as f64 / 1000.0),
                confidence: wire_confidence(v.confidence),
                offset: v.ftyp_offset,
                fragments: u32::try_from(v.segments.len()).unwrap_or(u32::MAX),
                cluster_size: v.cluster_size,
                verified_samples: v.verified_samples,
                total_samples: v.total_samples,
                complete: v.complete,
                css_encrypted: false,
                audio_codec: None,
                audio_frames_recovered: None,
            },
            Self::Unfinalized(c) => ReassembledClip {
                id,
                extension: "mp4".to_string(),
                size: c.total_size(),
                brand: c.profile.to_string(),
                codec: Some(c.video_codec.to_string()),
                width: c.width,
                height: c.height,
                duration_sec: None,
                confidence: wire_confidence(c.confidence),
                offset: c.video_clusters.first().map_or(0, |&(off, _)| off),
                fragments: u32::try_from(c.video_clusters.len() + c.audio_clusters.len())
                    .unwrap_or(u32::MAX),
                cluster_size: c.cluster_size,
                verified_samples: c.video_frames,
                total_samples: c.video_frames,
                complete: c.keyframes > 0 && c.video_frames > 0,
                css_encrypted: false,
                audio_codec: c.audio_codec.map(|a| a.to_string()),
                audio_frames_recovered: (c.audio_frames > 0).then_some(c.audio_frames),
            },
            Self::Mpeg(c) => ReassembledClip {
                id,
                extension: c.extension.to_string(),
                size: c.size,
                brand: match c.source_kind {
                    MpegClipSource::DvdVr => "DVD-VR",
                    MpegClipSource::DvdVideo => "DVD-Video",
                    MpegClipSource::VcdSvcd => "VCD/SVCD",
                    MpegClipSource::ProgramStream => "MPEG-PS",
                }
                .to_string(),
                codec: Some(
                    match c.standard {
                        MpegStreamStandard::Mpeg1 => "mpeg1",
                        MpegStreamStandard::Mpeg2 => "mpeg2",
                    }
                    .to_string(),
                ),
                width: c.width.map(u32::from),
                height: c.height.map(u32::from),
                duration_sec: c.duration_ms.map(|ms| ms as f64 / 1000.0),
                confidence: wire_confidence(c.confidence),
                offset: c.segments.first().map_or(0, |&(off, _)| off),
                fragments: u32::try_from(c.segments.len()).unwrap_or(u32::MAX),
                cluster_size: 2048,
                verified_samples: c.pack_count,
                total_samples: c.pack_count.saturating_add(c.zero_gap_sectors),
                complete: c.zero_gap_sectors == 0 && !c.css_encrypted,
                css_encrypted: c.css_encrypted,
                audio_codec: c.audio_codec.and_then(|a| match a {
                    MpegAudioCodec::Ac3 => Some("ac3".to_string()),
                    MpegAudioCodec::Mp2 => Some("mp2".to_string()),
                    MpegAudioCodec::Lpcm => Some("lpcm".to_string()),
                    MpegAudioCodec::Dts => Some("dts".to_string()),
                    MpegAudioCodec::Unknown => None,
                }),
                audio_frames_recovered: None,
            },
        }
    }
}

/// Reassembled videos of one `start_video_reassembly` job.
pub(super) struct VideoJob {
    source_path: PathBuf,
    target: TargetChoice,
    clips: Vec<(String, StoredClip)>,
}

pub(super) type VideoResults = Mutex<Vec<(String, VideoJob)>>;

/// What a search or reassembly reads.
struct JobTarget {
    source_path: PathBuf,
    target: TargetChoice,
    device: Arc<dyn BlockDevice>,
    /// Offset of the searched range on the physical device.
    base_offset: u64,
    /// Whether the underlying source is an optical drive or optical disc image.
    is_optical: bool,
}

/// Reads a block device for the carver, yielding to interactive reads of the same drive
/// (until the job is cancelled) and tracking how far the job has read.
struct JobReader<'a> {
    dev: &'a dyn BlockDevice,
    gate: Arc<DeviceGate>,
    stop: &'a AtomicBool,
    high_water: AtomicU64,
    on_read: &'a (dyn Fn(u64) + Sync),
}

impl bib_carver::ReadAt for JobReader<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = if buf.len() <= PACED_SLICE_BYTES {
            self.gate.wait_if_interactive(self.stop);
            self.dev.read_at(offset, buf)?
        } else {
            let mut done = 0usize;
            while done < buf.len() {
                if done > 0 && self.stop.load(Ordering::Relaxed) {
                    break;
                }
                self.gate.wait_if_interactive(self.stop);
                if done > 0 && self.stop.load(Ordering::Relaxed) {
                    break;
                }
                let end = (done + PACED_SLICE_BYTES).min(buf.len());
                let Some(slice) = buf.get_mut(done..end) else {
                    break;
                };
                let got = self
                    .dev
                    .read_at(offset.saturating_add(done as u64), slice)?;
                if got == 0 {
                    break;
                }
                done += got;
                if got < slice.len() {
                    break;
                }
            }
            done
        };
        let end = offset.saturating_add(n as u64);
        let prev = self.high_water.fetch_max(end, Ordering::Relaxed);
        if end > prev {
            (self.on_read)(end);
        }
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.dev.len()
    }
}

/// A plain block device as a carver reader (exports), claiming the drive's priority
/// gate for each read only.
struct DevReader<'a>(&'a dyn BlockDevice, Arc<DeviceGate>);

impl bib_carver::ReadAt for DevReader<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let _io = self.1.enter();
        self.0.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.0.len()
    }
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn ascii(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

fn wire_confidence(c: bib_carver::Confidence) -> CarveConfidence {
    match c {
        bib_carver::Confidence::High => CarveConfidence::High,
        bib_carver::Confidence::Medium => CarveConfidence::Medium,
        _ => CarveConfidence::Low,
    }
}

/// Maps a pass's `done` out of `total` bytes into `[range_start, range_start + range_len]`.
pub(super) fn scale_progress(done: u64, total: u64, range_start: u64, range_len: u64) -> u64 {
    if total == 0 {
        return range_start;
    }
    let clamped = done.min(total);
    let delta = ((u128::from(clamped) * u128::from(range_len)) / u128::from(total)) as u64;
    range_start.saturating_add(delta)
}

/// Throttle for job progress events.
struct Throttle(Option<Instant>);

impl Throttle {
    fn ready(&mut self) -> bool {
        if self.0.is_some_and(|t| t.elapsed() < JOB_EMIT_EVERY) {
            return false;
        }
        self.0 = Some(Instant::now());
        true
    }
}

impl Backend {
    /* ------------------------------ registry -------------------------------- */

    /// Starts a cancellable job thread (after the subscribe delay) and records it.
    /// `source` is the source path the job reads, if any. A panic inside `run` marks the
    /// job failed (with a final progress event) instead of leaving it running forever.
    pub(super) fn spawn_job<F>(
        &self,
        prefix: &str,
        kind: JobKind,
        source: Option<PathBuf>,
        run: F,
    ) -> BridgeResult<String>
    where
        F: FnOnce(&Backend, &str, &Arc<AtomicBool>) + Send + 'static,
    {
        let job = self.next_id(prefix);
        let stop = Arc::new(AtomicBool::new(false));
        lock(&self.inner.jobs).insert(
            job.clone(),
            RunningJob {
                kind,
                stop: Arc::clone(&stop),
                source,
            },
        );
        {
            let mut log = lock(&self.inner.job_log);
            log.push(JobRecord {
                job_id: job.clone(),
                kind,
                state: JobState::Running,
                started_ms: now_ms(),
                finished_ms: None,
                last: serde_json::Value::Null,
            });
            let finished = log.iter().filter(|r| r.state != JobState::Running).count();
            if finished > JOB_LOG_KEEP {
                if let Some(i) = log.iter().position(|r| r.state != JobState::Running) {
                    log.remove(i);
                }
            }
        }
        let me = self.clone();
        let id = job.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("bib-{job}"))
            .spawn(move || {
                std::thread::sleep(me.inner.job_delay);
                let outcome =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&me, &id, &stop)));
                lock(&me.inner.jobs).remove(&id);
                if let Err(payload) = outcome {
                    me.fail_panicked_job(&id, kind, &panic_message(payload.as_ref()));
                }
            });
        if let Err(e) = spawned {
            lock(&self.inner.jobs).remove(&job);
            lock(&self.inner.job_log).retain(|r| r.job_id != job);
            return Err(BridgeError::Io(e));
        }
        Ok(job)
    }

    /// Marks a job whose thread panicked as failed: its last progress is sent again in
    /// the `failed` state with the reason, so the UI stops showing it as running.
    fn fail_panicked_job(&self, job_id: &str, kind: JobKind, why: &str) {
        let reason = format!("The job stopped because of an internal error: {why}");
        let last = lock(&self.inner.job_log)
            .iter()
            .find(|r| r.job_id == job_id)
            .map(|r| r.last.clone())
            .unwrap_or(serde_json::Value::Null);
        let mut v = last;
        if let Some(o) = v.as_object_mut() {
            o.insert("state".into(), serde_json::json!("failed"));
            if kind == JobKind::Recovery {
                o.insert("currentFile".into(), serde_json::Value::Null);
                if let Some(failed) = o.get_mut("failed").and_then(|f| f.as_array_mut()) {
                    failed.push(serde_json::json!({ "name": "BringItBack", "reason": reason }));
                }
            } else {
                o.insert("error".into(), serde_json::json!(reason));
            }
        }
        fn parse<T: serde::de::DeserializeOwned>(v: &serde_json::Value) -> Option<T> {
            serde_json::from_value(v.clone()).ok()
        }
        let emitted = match kind {
            JobKind::Recovery => parse::<RecoveryProgress>(&v).map(|p| self.emit_recovery(&p)),
            JobKind::Imaging => parse::<ImagingProgress>(&v).map(|p| self.emit_imaging(&p)),
            JobKind::PartitionScan => {
                parse::<PartitionScanProgress>(&v).map(|p| self.emit_partscan(&p))
            }
            JobKind::RawSearch => parse::<RawSearchProgress>(&v).map(|p| self.emit_search(&p)),
            JobKind::VideoRebuild => parse::<VideoRebuildProgress>(&v).map(|p| self.emit_video(&p)),
            JobKind::DuplicateScan => {
                parse::<DuplicateScanProgress>(&v).map(|p| self.emit_dedup(&p))
            }
            JobKind::BackupDiff => {
                parse::<BackupDiffProgress>(&v).map(|p| self.emit_backup_diff(&p))
            }
        };
        if emitted.is_none() {
            // It panicked before reporting any progress: record the failure only.
            self.record_job(
                job_id,
                JobState::Failed,
                &serde_json::json!({ "error": reason }),
            );
        }
    }

    /// Records the latest progress of a job.
    pub(super) fn record_job<T: Serialize>(&self, job_id: &str, state: JobState, progress: &T) {
        let value = serde_json::to_value(progress).unwrap_or(serde_json::Value::Null);
        let mut log = lock(&self.inner.job_log);
        if let Some(r) = log.iter_mut().find(|r| r.job_id == job_id) {
            r.state = state;
            r.last = value;
            if state != JobState::Running && r.finished_ms.is_none() {
                r.finished_ms = Some(now_ms());
            }
        }
    }

    /// Active and recent background jobs, newest first (optionally of one kind).
    pub fn list_jobs(&self, kind: Option<JobKind>) -> Vec<JobInfo> {
        let log = lock(&self.inner.job_log);
        let mut out: Vec<JobInfo> = log
            .iter()
            .filter(|r| kind.is_none_or(|k| r.kind == k))
            .map(|r| JobInfo {
                job_id: r.job_id.clone(),
                kind: r.kind,
                state: r.state,
                started_at: iso_ms(r.started_ms),
                finished_at: r.finished_ms.map(iso_ms),
                last_progress: r.last.clone(),
            })
            .collect();
        out.reverse();
        out
    }

    /// Stops any background job by id: a recovery or imaging job after the current
    /// file or chunk, the others as soon as they notice (what they found so far is
    /// reported). Scans have their own commands. Unknown or finished jobs are ignored.
    pub fn cancel_job(&self, job_id: &str) -> BridgeResult<()> {
        if let Some(j) = lock(&self.inner.jobs).get(job_id) {
            j.stop.store(true, Ordering::Relaxed);
        }
        self.inner.io_priority.wake_all();
        Ok(())
    }

    fn emit_partscan(&self, p: &PartitionScanProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.partition_scan_progress(p);
    }

    fn emit_search(&self, p: &RawSearchProgress) {
        // The job log keeps the totals, not every hit batch.
        let mut summary = p.clone();
        summary.hits.clear();
        self.record_job(&p.job_id, p.state, &summary);
        self.inner.sink.raw_search_progress(p);
    }

    fn emit_video(&self, p: &VideoRebuildProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.video_rebuild_progress(p);
    }

    fn emit_dedup(&self, p: &DuplicateScanProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.duplicate_scan_progress(p);
    }

    fn emit_backup_diff(&self, p: &BackupDiffProgress) {
        self.record_job(&p.job_id, p.state, p);
        self.inner.sink.backup_diff_progress(p);
    }

    /* ------------------------- lost-partition scan --------------------------- */

    /// Scans a device for filesystems whose partition-table entries are missing.
    /// Progress and the partitions found stream on `bib://partscan/<job id>`.
    pub fn start_partition_scan(&self, device_id: &str, deep: bool) -> BridgeResult<String> {
        let (path, _) = self.device_path(device_id)?;
        let source = self.open_source(&path)?;
        let total = source.len();
        drop(source);
        let device_id = device_id.to_string();
        let job_source = Some(path.clone());
        self.spawn_job(
            "partscan",
            JobKind::PartitionScan,
            job_source,
            move |me, job, stop| {
                let mut p = PartitionScanProgress {
                    job_id: job.to_string(),
                    device_id: device_id.clone(),
                    deep,
                    state: JobState::Running,
                    bytes_done: 0,
                    bytes_total: total,
                    hits: 0,
                    found: Vec::new(),
                    unreadable_bytes: 0,
                    error: None,
                };
                me.emit_partscan(&p);
                let result = (|| -> BridgeResult<bib_partitions::recover::LostPartitionScan> {
                    let gate = me.inner.io_priority.gate(&path);
                    let stop_reads = Arc::clone(stop);
                    let source = me
                        .open_source(&path)?
                        .map_device(move |d| Arc::new(PacedBlockDevice::new(d, gate, stop_reads)));
                    let dev = source.raw_device();
                    let mut opts = if deep {
                        PartitionScanOptions::deep(512)
                    } else {
                        PartitionScanOptions::default()
                    };
                    opts.max_results = 256;
                    opts.stop_flag = Some(Arc::clone(stop));
                    let mut throttle = Throttle(None);
                    scan_lost_partitions(dev.as_ref(), &opts, |x| {
                        p.bytes_done = x.bytes_done;
                        p.bytes_total = x.bytes_total;
                        p.hits = x.hits as u64;
                        if throttle.ready() {
                            me.emit_partscan(&p);
                        }
                    })
                    .map_err(|e| BridgeError::Engine(e.to_string()))
                })();
                match result {
                    Ok(report) => {
                        let attached: Vec<(u64, u64)> = lock(&me.inner.attached)
                            .iter()
                            .filter(|a| a.device_id == device_id)
                            .map(|a| (a.offset, a.length))
                            .collect();
                        p.found = report
                            .partitions
                            .iter()
                            .map(|r| {
                                use bib_partitions::recover::RecoveredFsKind as R;
                                RecoveredPartition {
                                    offset: r.offset_bytes,
                                    length: r.len_bytes,
                                    length_exact: r.len_exact,
                                    fs: convert::recovered_fs_kind(r.kind),
                                    kind_label: r.kind.name().to_string(),
                                    label: r.label.clone(),
                                    uuid: r.uuid.clone(),
                                    block_size: r.block_size,
                                    confidence: r.confidence,
                                    evidence: r.evidence.clone(),
                                    in_live_table: r.in_live_table,
                                    nested_in: r.nested_in,
                                    encrypted: matches!(r.kind, R::Luks1 | R::Luks2 | R::BitLocker),
                                    attached: attached.contains(&(r.offset_bytes, r.len_bytes)),
                                }
                            })
                            .collect();
                        p.bytes_done = report.bytes_scanned.max(p.bytes_done);
                        p.unreadable_bytes = report.unreadable_bytes;
                        p.state = if report.cancelled {
                            JobState::Cancelled
                        } else {
                            p.bytes_done = p.bytes_total;
                            JobState::Done
                        };
                    }
                    Err(e) => {
                        p.state = JobState::Failed;
                        p.error = Some(e.to_string());
                    }
                }
                me.emit_partscan(&p);
            },
        )
    }

    /* ---------------------------- search targets ----------------------------- */

    fn job_target(
        &self,
        session_id: Option<&str>,
        device_id: Option<&str>,
        partition_id: Option<&str>,
    ) -> BridgeResult<(PathBuf, TargetChoice)> {
        if let Some(sid) = session_id {
            let h = self.handle(sid)?;
            return Ok((h.source_path.clone(), h.target));
        }
        let device_id = device_id.ok_or_else(|| {
            BridgeError::InvalidInput("Choose a scan, drive or partition to search.".into())
        })?;
        let r = self.resolve_target(device_id, partition_id)?;
        Ok((r.source_path, r.target))
    }

    fn open_job_target(&self, source_path: &Path, target: TargetChoice) -> BridgeResult<JobTarget> {
        let source = self.open_source(source_path)?;
        let t = match target {
            TargetChoice::Auto => source.auto_target(&self.inner.registry)?.0,
            TargetChoice::WholeDevice => source.target(None)?,
            TargetChoice::Partition(n) => source.target(Some(n))?,
        };
        let slice_base = parse_slice_path(&source_path.to_string_lossy()).map_or(0, |(o, ..)| o);
        let is_optical = source.descriptor().is_optical || source.optical_layout().is_some();
        Ok(JobTarget {
            source_path: source_path.to_path_buf(),
            target,
            device: t.device,
            base_offset: slice_base.saturating_add(t.spec.offset_bytes),
            is_optical,
        })
    }

    /* ------------------------------ raw search ------------------------------- */

    /// Searches the raw bytes of a scanned drive/partition (or any device) for text or
    /// hex. Hits and progress stream on `bib://search/<job id>`.
    pub fn start_raw_search(&self, req: RawSearchRequest) -> BridgeResult<String> {
        let query_text = req.query.clone();
        if query_text.is_empty() {
            return Err(BridgeError::InvalidInput(
                "Type something to search for.".into(),
            ));
        }
        if query_text.chars().count() > 1024 {
            return Err(BridgeError::InvalidInput(
                "Search for at most 1024 characters at a time.".into(),
            ));
        }
        let query = match req.mode {
            SearchMode::Utf8 => SearchQuery::Utf8 {
                text: query_text,
                case_insensitive: !req.case_sensitive,
            },
            SearchMode::Utf16 => SearchQuery::Utf16Le {
                text: query_text,
                case_insensitive: !req.case_sensitive,
            },
            SearchMode::Hex => SearchQuery::parse_hex(&query_text).map_err(|e| {
                BridgeError::InvalidInput(format!("That isn't a valid hex pattern: {e}."))
            })?,
        };
        let (source_path, target) = self.job_target(
            req.session_id.as_deref(),
            req.device_id.as_deref(),
            req.partition_id.as_deref(),
        )?;
        let t = self.open_job_target(&source_path, target)?;
        let max_hits = u64::from(req.max_hits.unwrap_or(1000).clamp(1, 100_000));
        let mode = req.mode;
        let job_source = Some(source_path.clone());
        self.spawn_job(
            "search",
            JobKind::RawSearch,
            job_source,
            move |me, job, stop| {
                let total = t.device.len();
                let state = Mutex::new((
                    RawSearchProgress {
                        job_id: job.to_string(),
                        state: JobState::Running,
                        bytes_done: 0,
                        bytes_total: total,
                        hits: Vec::new(),
                        total_hits: 0,
                        hit_limit_reached: false,
                        unreadable_bytes: 0,
                        error: None,
                    },
                    Throttle(None),
                ));
                me.emit_search(&lock(&state).0);
                let flush = |force: bool| {
                    let mut g = lock(&state);
                    let (p, throttle) = &mut *g;
                    if force || throttle.ready() {
                        me.emit_search(p);
                        p.hits.clear();
                    }
                };
                let on_read = |end: u64| {
                    lock(&state).0.bytes_done = end.min(total);
                    flush(false);
                };
                let reader = JobReader {
                    dev: t.device.as_ref(),
                    gate: me.inner.io_priority.gate(&t.source_path),
                    stop,
                    high_water: AtomicU64::new(0),
                    on_read: &on_read,
                };
                let opts = SearchOptions {
                    max_hits,
                    stop_flag: Some(Arc::clone(stop)),
                    ..SearchOptions::default()
                };
                let base = t.base_offset;
                let result = search::search_raw(&reader, &query, &opts, |h: SearchHit| {
                    let matched = h.matched();
                    let matched_text = match mode {
                        SearchMode::Utf8 => String::from_utf8_lossy(matched).into_owned(),
                        SearchMode::Utf16 => utf16le(matched),
                        SearchMode::Hex => hex_bytes(matched),
                    };
                    let hit = RawSearchHit {
                        offset: h.offset,
                        device_offset: base.saturating_add(h.offset),
                        length: h.length as u64,
                        matched_text,
                        context_offset: h.context_offset,
                        context_hex: hex_bytes(&h.context),
                        context_ascii: ascii(&h.context),
                    };
                    {
                        let mut g = lock(&state);
                        g.0.total_hits += 1;
                        g.0.hits.push(hit);
                    }
                    flush(false);
                });
                {
                    let mut g = lock(&state);
                    let p = &mut g.0;
                    match result {
                        Ok(summary) => {
                            p.unreadable_bytes = summary.unreadable_bytes;
                            p.hit_limit_reached = summary.hit_limit_reached;
                            p.state = if summary.cancelled {
                                JobState::Cancelled
                            } else {
                                p.bytes_done = total;
                                JobState::Done
                            };
                        }
                        Err(e) => {
                            p.state = JobState::Failed;
                            p.error = Some(e.to_string());
                        }
                    }
                }
                flush(true);
            },
        )
    }

    /* -------------------------- camera video rebuild -------------------------- */

    /// Finds fragmented camera/drone MP4 and MOV files on a scanned drive (or any device)
    /// and works out how to stitch them back together. Progress and the clips found
    /// stream on `bib://videorebuild/<job id>`.
    pub fn start_video_reassembly(&self, req: VideoReassemblyRequest) -> BridgeResult<String> {
        let (source_path, target) = self.job_target(
            req.session_id.as_deref(),
            req.device_id.as_deref(),
            req.partition_id.as_deref(),
        )?;
        let t = self.open_job_target(&source_path, target)?;
        let cluster = req.cluster_size.filter(|c| (512..=(64 << 20)).contains(c));
        let reference_path = req
            .reference_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(absolute)
            .transpose()?;
        if let Some(ref ref_p) = reference_path {
            let meta = std::fs::metadata(ref_p).map_err(|_| {
                BridgeError::InvalidInput("The reference video doesn't exist.".into())
            })?;
            if !meta.is_file() {
                return Err(BridgeError::InvalidInput(
                    "The reference video path isn't a regular file.".into(),
                ));
            }
            if meta.len() > 256 << 20 {
                return Err(BridgeError::InvalidInput(
                    "The reference video is too large (at most 256 MiB).".into(),
                ));
            }
        }
        self.spawn_job(
            "videorebuild",
            JobKind::VideoRebuild,
            Some(source_path.clone()),
            move |me, job, stop| {
                let total = t.device.len();
                let state = Mutex::new((
                    VideoRebuildProgress {
                        job_id: job.to_string(),
                        state: JobState::Running,
                        bytes_done: 0,
                        bytes_total: total,
                        clips: Vec::new(),
                        error: None,
                    },
                    Throttle(None),
                ));
                me.emit_video(&lock(&state).0);
                let gate = me.inner.io_priority.gate(&t.source_path);
                let probed_kind = if t.is_optical || stop.load(Ordering::Relaxed) {
                    None
                } else {
                    let paced = PacedBlockDevice::new(
                        Arc::clone(&t.device),
                        Arc::clone(&gate),
                        Arc::clone(stop),
                    );
                    me.inner.registry.best_match(&paced).map(|m| m.result.kind)
                };
                let is_optical = t.is_optical
                    || matches!(
                        probed_kind,
                        Some(
                            bib_fs::FilesystemKind::Udf
                                | bib_fs::FilesystemKind::Iso9660
                                | bib_fs::FilesystemKind::AudioCd
                        )
                    );
                let is_raw =
                    !is_optical && matches!(probed_kind, None | Some(bib_fs::FilesystemKind::Raw));
                let mpeg_outcome = if stop.load(Ordering::Relaxed) {
                    Ok((Vec::new(), true))
                } else if is_optical {
                    // Optical discs (DVD-VR, VIDEO_TS, VCD, UDF, ISO 9660) store MPEG-1/2
                    // program streams rather than fragmented camera FAT32 MP4s; scan MPEG
                    // directly so scratched discs are never read twice.
                    let noop = |_: u64| {};
                    let mpeg_reader = JobReader {
                        dev: t.device.as_ref(),
                        gate: Arc::clone(&gate),
                        stop,
                        high_water: AtomicU64::new(0),
                        on_read: &noop,
                    };
                    let mpeg_opts = MpegScanOptions {
                        stop_flag: Some(Arc::clone(stop)),
                        max_clips: 2000,
                        ..MpegScanOptions::default()
                    };
                    match mpeg_video::scan_mpeg_clips(&mpeg_reader, &mpeg_opts, |mp| {
                        let mut g = lock(&state);
                        let (p, throttle) = &mut *g;
                        p.bytes_done = p.bytes_done.max(mp.bytes_done.min(total));
                        if throttle.ready() {
                            me.emit_video(p);
                        }
                    }) {
                        Ok(mpeg_clips) => {
                            let stored: Vec<StoredClip> =
                                mpeg_clips.into_iter().map(StoredClip::Mpeg).collect();
                            Ok((stored, stop.load(Ordering::Relaxed)))
                        }
                        Err(_) if stop.load(Ordering::Relaxed) => Ok((Vec::new(), true)),
                        Err(e) => Err(e),
                    }
                } else {
                    // Split progress cleanly across both passes (0..total/2 for camera
                    // MP4/MOV, total/2..total when MPEG-1/2 runs) so progress never freezes
                    // at 100% during the second pass.
                    let first_half = total / 2;
                    let second_half = total.saturating_sub(first_half);
                    let on_read = |end: u64| {
                        let mut g = lock(&state);
                        let (p, throttle) = &mut *g;
                        let scaled = scale_progress(end, total, 0, first_half);
                        p.bytes_done = p.bytes_done.max(scaled);
                        if throttle.ready() {
                            me.emit_video(p);
                        }
                    };
                    let reader = JobReader {
                        dev: t.device.as_ref(),
                        gate: Arc::clone(&gate),
                        stop,
                        high_water: AtomicU64::new(0),
                        on_read: &on_read,
                    };
                    let reference_bytes = reference_path
                        .as_deref()
                        .and_then(|p| std::fs::read(p).ok());
                    let opts = VideoScanOptions {
                        cluster_size: cluster,
                        reference: reference_bytes,
                        stop_flag: Some(Arc::clone(stop)),
                        max_videos: 2000,
                        ..VideoScanOptions::default()
                    };
                    match camera_video::scan_camera_videos(&reader, &opts) {
                        Ok(scan) => {
                            let mut stored: Vec<StoredClip> =
                                scan.videos.into_iter().map(StoredClip::Mp4).collect();
                            stored.extend(
                                scan.unfinalized_clips
                                    .into_iter()
                                    .map(StoredClip::Unfinalized),
                            );
                            let mut cancelled = scan.cancelled || stop.load(Ordering::Relaxed);
                            if !cancelled && (is_raw || stored.is_empty()) {
                                let noop = |_: u64| {};
                                let mpeg_reader = JobReader {
                                    dev: t.device.as_ref(),
                                    gate: Arc::clone(&gate),
                                    stop,
                                    high_water: AtomicU64::new(0),
                                    on_read: &noop,
                                };
                                let mpeg_opts = MpegScanOptions {
                                    stop_flag: Some(Arc::clone(stop)),
                                    max_clips: 2000,
                                    ..MpegScanOptions::default()
                                };
                                match mpeg_video::scan_mpeg_clips(&mpeg_reader, &mpeg_opts, |mp| {
                                    let mut g = lock(&state);
                                    let (p, throttle) = &mut *g;
                                    let scaled = scale_progress(
                                        mp.bytes_done,
                                        total,
                                        first_half,
                                        second_half,
                                    );
                                    p.bytes_done = p.bytes_done.max(scaled);
                                    if throttle.ready() {
                                        me.emit_video(p);
                                    }
                                }) {
                                    Ok(mpeg_clips) => {
                                        stored.extend(mpeg_clips.into_iter().map(StoredClip::Mpeg));
                                        if stop.load(Ordering::Relaxed) {
                                            cancelled = true;
                                        }
                                        Ok((stored, cancelled))
                                    }
                                    Err(_) if stop.load(Ordering::Relaxed) => Ok((stored, true)),
                                    Err(e) => Err(e),
                                }
                            } else {
                                Ok((stored, cancelled))
                            }
                        }
                        Err(e) => Err(e),
                    }
                };
                let mut g = lock(&state);
                let p = &mut g.0;
                match mpeg_outcome {
                    Ok((stored, cancelled)) => {
                        let clips: Vec<(String, StoredClip)> = stored
                            .into_iter()
                            .enumerate()
                            .map(|(i, c)| (format!("clip-{}", i + 1), c))
                            .collect();
                        p.clips = clips.iter().map(|(id, c)| c.to_wire(id.clone())).collect();
                        p.state = if cancelled {
                            JobState::Cancelled
                        } else {
                            p.bytes_done = total;
                            JobState::Done
                        };
                        let mut results = lock(&me.inner.video_results);
                        results.retain(|(id, _)| id != job);
                        if results.len() >= VIDEO_RESULTS_KEEP {
                            results.remove(0);
                        }
                        results.push((
                            job.to_string(),
                            VideoJob {
                                source_path: t.source_path.clone(),
                                target: t.target,
                                clips,
                            },
                        ));
                    }
                    Err(e) => {
                        p.state = JobState::Failed;
                        p.error = Some(e.to_string());
                    }
                }
                me.emit_video(p);
            },
        )
    }

    /// Writes a reassembled clip to `dest_path` (a folder, or a new file name). The
    /// destination must not be on the drive the clip comes from.
    pub fn export_reassembled_video(
        &self,
        job_id: &str,
        clip_id: &str,
        dest_path: &str,
    ) -> BridgeResult<ExportedClipInfo> {
        let dest = absolute(dest_path)?;
        let (source_path, target, clip) = {
            let results = lock(&self.inner.video_results);
            let (_, job) = results.iter().find(|(id, _)| id == job_id).ok_or_else(|| {
                BridgeError::NotFound("Those reassembly results are no longer available.".into())
            })?;
            let (_, c) = job
                .clips
                .iter()
                .find(|(id, _)| id == clip_id)
                .ok_or_else(|| BridgeError::NotFound("That clip isn't in the results.".into()))?;
            (job.source_path.clone(), job.target, c.clone())
        };
        let file = if dest.is_dir() {
            unique_name(
                &dest,
                &format!("{clip_id}-{:x}", clip.offset()),
                clip.extension(),
            )?
        } else {
            if dest.exists() {
                return Err(BridgeError::InvalidInput(format!(
                    "“{}” already exists; choose another name.",
                    super::display_name(&dest)
                )));
            }
            dest.clone()
        };
        let dir = file
            .parent()
            .filter(|p| p.is_dir())
            .ok_or_else(|| BridgeError::InvalidInput("That folder doesn't exist.".into()))?
            .to_path_buf();
        self.guard_destination(&source_path, &dir)?;
        let t = self.open_job_target(&source_path, target)?;
        let gate = self.inner.io_priority.gate(&source_path);
        let mut part = file.as_os_str().to_owned();
        part.push(".part");
        let part = PathBuf::from(part);
        let written = (|| -> std::io::Result<u64> {
            let mut out = std::io::BufWriter::new(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&part)?,
            );
            let reader = DevReader(t.device.as_ref(), Arc::clone(&gate));
            let n = match &clip {
                StoredClip::Mp4(video) => {
                    camera_video::export_reassembled(&reader, video, &mut out)?
                }
                StoredClip::Unfinalized(unfin) => unfin.write_to(&reader, &mut out)?,
                StoredClip::Mpeg(mpeg) => {
                    mpeg_video::export_mpeg_clip(&reader, mpeg, &mut out, None)?
                }
            };
            use std::io::Write;
            out.flush()?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(n)
        })();
        let written = match written {
            Ok(n) => n,
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(BridgeError::Io(e));
            }
        };
        // Publish `&part` to `&file` without overwriting an existing file (on Unix
        // `rename` would silently clobber a concurrent occupant; `hard_link` + unlink is
        // atomic and fails with AlreadyExists, falling back on filesystems without links).
        if let Err(link_err) = std::fs::hard_link(&part, &file) {
            if link_err.kind() == std::io::ErrorKind::AlreadyExists || file.exists() {
                let _ = std::fs::remove_file(&part);
                return Err(BridgeError::InvalidInput(format!(
                    "“{}” already exists; choose another name.",
                    super::display_name(&file)
                )));
            }
            if let Err(e) = std::fs::rename(&part, &file) {
                let _ = std::fs::remove_file(&part);
                return Err(BridgeError::Io(e));
            }
        } else {
            let _ = std::fs::remove_file(&part);
        }
        Ok(ExportedClipInfo {
            clip_id: clip_id.to_string(),
            path: file.to_string_lossy().into_owned(),
            bytes_written: written,
            complete: clip.complete(),
        })
    }

    /* --------------------------- content duplicates --------------------------- */

    /// Groups the files of a scan whose contents are identical (SHA-256), so only one
    /// copy of each needs recovering. Progress and the groups stream on
    /// `bib://dedup/<job id>`.
    pub fn start_duplicate_scan(&self, session_id: &str) -> BridgeResult<String> {
        let h = self.handle(session_id)?;
        let session_id = session_id.to_string();
        let job_source = Some(h.source_path.clone());
        self.spawn_job(
            "dedup",
            JobKind::DuplicateScan,
            job_source,
            move |me, job, stop| {
                let mut p = DuplicateScanProgress {
                    job_id: job.to_string(),
                    session_id: session_id.clone(),
                    state: JobState::Running,
                    files_done: 0,
                    files_total: 0,
                    groups: Vec::new(),
                    redundant_bytes: 0,
                    error: None,
                };
                me.emit_dedup(&p);
                let creds = h.creds();
                let result = (|| -> BridgeResult<Vec<bib_engine::DuplicateGroup>> {
                    let session = EngineSession::open(&h.main.path)?;
                    let ctx: RecoveryContext = open_recovery_ctx_paced(
                        &me.inner,
                        session,
                        creds.as_ref(),
                        Arc::clone(stop),
                    )?;
                    let mut ids = Vec::new();
                    let mut after = 0i64;
                    loop {
                        let page = ctx.session().entries_after(after, 5000)?;
                        let Some(last) = page.last() else {
                            break;
                        };
                        after = last.0.id;
                        ids.extend(
                            page.iter()
                                .filter(|(e, d)| {
                                    e.kind == EntryKind::File
                                        && e.size > 0
                                        && !convert::is_hidden_duplicate(e, d)
                                })
                                .map(|(e, _)| e.id),
                        );
                        if stop.load(Ordering::Relaxed) {
                            return Err(BridgeError::Engine("cancelled".into()));
                        }
                    }
                    let mut throttle = Throttle(None);
                    Ok(bib_engine::find_content_duplicates(
                        &ctx,
                        &ids,
                        stop,
                        &mut |done, total| {
                            p.files_done = done;
                            p.files_total = total;
                            if throttle.ready() {
                                me.emit_dedup(&p);
                            }
                        },
                    )?)
                })();
                match result {
                    Ok(groups) => {
                        let mut folded: Vec<i64> = groups
                            .iter()
                            .flat_map(|g| {
                                g.duplicate_ids
                                    .iter()
                                    .copied()
                                    .filter(move |&i| i != g.canonical_id)
                            })
                            .collect();
                        folded.sort_unstable();
                        folded.dedup();
                        *lock(&h.folded_duplicates) = Arc::new(folded);
                        p.groups = groups
                            .iter()
                            .map(|g| DuplicateGroupInfo {
                                sha256: g.sha256.clone(),
                                size: g.size,
                                canonical_id: entry_wire_id(None, g.canonical_id),
                                duplicate_ids: g
                                    .duplicate_ids
                                    .iter()
                                    .map(|&i| entry_wire_id(None, i))
                                    .collect(),
                                redundant_bytes: g.redundant_bytes(),
                            })
                            .collect();
                        p.redundant_bytes = p.groups.iter().map(|g| g.redundant_bytes).sum();
                        p.files_done = p.files_total;
                        p.state = JobState::Done;
                    }
                    Err(_) if stop.load(Ordering::Relaxed) => p.state = JobState::Cancelled,
                    Err(e) => {
                        p.state = JobState::Failed;
                        p.error = Some(e.to_string());
                    }
                }
                me.emit_dedup(&p);
            },
        )
    }

    /* ------------------------------ backup diff ------------------------------ */

    /// Compares the files of a scan (its current view) with an existing backup folder
    /// by content, so only what the backup lacks needs recovering. Progress and the
    /// result (`missingEntryIds`, ready to select and recover) stream on
    /// `bib://backup-diff`. The backup is only read; symbolic links are never followed.
    pub fn start_backup_diff(&self, session_id: &str, backup_dir: &str) -> BridgeResult<String> {
        let h = self.handle(session_id)?;
        let dir = absolute(backup_dir)?;
        if !dir.is_dir() {
            return Err(BridgeError::InvalidInput(format!(
                "“{backup_dir}” isn't a folder. Choose the folder that holds your backup."
            )));
        }
        let view = h.active_view();
        let session_id = session_id.to_string();
        let backup_dir = backup_dir.to_string();
        let job_source = Some(h.source_path.clone());
        self.spawn_job(
            "backupdiff",
            JobKind::BackupDiff,
            job_source,
            move |me, job, stop| {
                let mut p = BackupDiffProgress {
                    job_id: job.to_string(),
                    session_id: session_id.clone(),
                    backup_dir: backup_dir.clone(),
                    state: JobState::Running,
                    phase: "walking".into(),
                    files_checked: 0,
                    files_total: 0,
                    backup_files_walked: 0,
                    bytes_hashed: 0,
                    only_in_session: 0,
                    already_in_backup: 0,
                    size_or_hash_mismatch: 0,
                    missing_bytes: 0,
                    missing_entry_ids: Vec::new(),
                    unreadable_entries: 0,
                    walk_truncated: false,
                    error: None,
                };
                me.emit_backup_diff(&p);
                let creds = h.creds();
                let result = (|| -> BridgeResult<()> {
                    let session = EngineSession::open(&view.path)?;
                    let ctx: RecoveryContext = open_recovery_ctx_paced(
                        &me.inner,
                        session,
                        creds.as_ref(),
                        Arc::clone(stop),
                    )?;
                    // Every file of the view with its size; carved hits that only repeat
                    // a file found by metadata are hidden in the UI, so left out here.
                    let mut sizes: HashMap<i64, u64> = HashMap::new();
                    let mut hidden: HashSet<i64> = HashSet::new();
                    let mut after = 0i64;
                    loop {
                        let page = ctx.session().entries_after(after, 5000)?;
                        let Some(last) = page.last() else {
                            break;
                        };
                        after = last.0.id;
                        for (e, d) in &page {
                            if e.kind != EntryKind::File {
                                continue;
                            }
                            if convert::is_hidden_duplicate(e, d) {
                                hidden.insert(e.id);
                            } else {
                                sizes.insert(e.id, e.size);
                            }
                        }
                        if stop.load(Ordering::Relaxed) {
                            return Err(BridgeError::Engine("cancelled".into()));
                        }
                    }
                    p.files_total = sizes.len() as u64;
                    me.emit_backup_diff(&p);

                    let opts = bib_engine::BackupDiffOptions {
                        stop_flag: Arc::clone(stop),
                        ..bib_engine::BackupDiffOptions::default()
                    };
                    let r = {
                        let mut throttle = Throttle(None);
                        let p = &mut p;
                        bib_engine::diff_backup(&ctx, &dir, &opts, &mut |x| {
                            use bib_engine::BackupDiffPhase as Ph;
                            p.phase = match x.phase {
                                Ph::Walking => "walking",
                                Ph::Hashing => "hashing",
                                Ph::Done => "classifying",
                            }
                            .into();
                            p.backup_files_walked = x.files_walked;
                            p.bytes_hashed = x.bytes_hashed;
                            // Buckets are hashed one size at a time: an estimate.
                            p.files_checked = match x.phase {
                                Ph::Walking => 0,
                                _ if x.buckets_total == 0 => p.files_total,
                                _ => {
                                    let done = u128::from(x.buckets_done.min(x.buckets_total));
                                    let est = u128::from(p.files_total) * done
                                        / u128::from(x.buckets_total);
                                    u64::try_from(est).unwrap_or(p.files_total)
                                }
                            };
                            if throttle.ready() {
                                me.emit_backup_diff(p);
                            }
                        })?
                    };

                    // Split the missing files: no same-size file in the backup at all,
                    // or a same-size file with different content.
                    p.phase = "classifying".into();
                    me.emit_backup_diff(&p);
                    let missing: Vec<i64> = r
                        .missing_entry_ids
                        .iter()
                        .copied()
                        .filter(|id| !hidden.contains(id))
                        .collect();
                    // Same-size files whose content differs: the engine counts every
                    // session file that shared a size with a backup file (the matched
                    // ones included). Hidden duplicates may be among them, so the count
                    // is capped at the visible missing files.
                    let mismatch = r
                        .same_size_candidates
                        .saturating_sub(r.matched_entry_ids.len() as u64)
                        .min(missing.len() as u64);
                    let view_xid = view.xid;
                    let missing_bytes = missing
                        .iter()
                        .map(|id| sizes.get(id).copied().unwrap_or(0))
                        .fold(0u64, u64::saturating_add);
                    p.already_in_backup = r
                        .matched_entry_ids
                        .iter()
                        .filter(|id| !hidden.contains(id))
                        .count() as u64;
                    p.size_or_hash_mismatch = mismatch;
                    p.only_in_session = missing.len() as u64 - mismatch;
                    p.missing_bytes = missing_bytes;
                    p.missing_entry_ids = missing
                        .iter()
                        .map(|&id| entry_wire_id(view_xid, id))
                        .collect();
                    p.unreadable_entries = r.unreadable_entries;
                    p.walk_truncated = r.walk_truncated;
                    p.backup_files_walked = r.backup_files_indexed;
                    p.bytes_hashed = r.bytes_hashed;
                    p.files_total = p.already_in_backup + missing.len() as u64;
                    p.files_checked = p.files_total;
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        p.phase = "done".into();
                        p.state = JobState::Done;
                    }
                    Err(_) if stop.load(Ordering::Relaxed) => {
                        p.state = JobState::Cancelled;
                        p.missing_entry_ids.clear();
                    }
                    Err(e) => {
                        p.state = JobState::Failed;
                        p.missing_entry_ids.clear();
                        p.error = Some(e.to_string());
                    }
                }
                me.emit_backup_diff(&p);
            },
        )
    }
}

/// `dir/<stem>.<ext>`, or `dir/<stem> (n).<ext>` when taken. Fails instead of
/// overwriting an existing file if every candidate slot up to `max_attempts` is taken.
fn unique_name_with_limit(
    dir: &Path,
    stem: &str,
    ext: &str,
    max_attempts: u32,
) -> BridgeResult<PathBuf> {
    let first = dir.join(format!("{stem}.{ext}"));
    if !first.exists() {
        return Ok(first);
    }
    (2..max_attempts)
        .map(|n| dir.join(format!("{stem} ({n}).{ext}")))
        .find(|p| !p.exists())
        .ok_or_else(|| {
            BridgeError::InvalidInput(format!(
                "Too many files named “{stem}.{ext}” already exist in “{}”; choose another \
                 folder or filename.",
                super::display_name(dir)
            ))
        })
}

/// `dir/<stem>.<ext>`, or `dir/<stem> (n).<ext>` when taken.
fn unique_name(dir: &Path, stem: &str, ext: &str) -> BridgeResult<PathBuf> {
    unique_name_with_limit(dir, stem, ext, 10_000)
}

pub(super) fn empty_video_results() -> VideoResults {
    Mutex::new(Vec::new())
}

pub(super) fn empty_job_log() -> Mutex<Vec<JobRecord>> {
    Mutex::new(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_name_picks_free_slot_and_errors_when_exhausted() {
        let dir = tempfile::tempdir().unwrap();
        let first = unique_name_with_limit(dir.path(), "clip", "mp4", 4).unwrap();
        assert_eq!(first, dir.path().join("clip.mp4"));
        std::fs::write(&first, b"1").unwrap();

        let second = unique_name_with_limit(dir.path(), "clip", "mp4", 4).unwrap();
        assert_eq!(second, dir.path().join("clip (2).mp4"));
        std::fs::write(&second, b"2").unwrap();

        let third = unique_name_with_limit(dir.path(), "clip", "mp4", 4).unwrap();
        assert_eq!(third, dir.path().join("clip (3).mp4"));
        std::fs::write(&third, b"3").unwrap();

        // Exhausted: must return InvalidInput instead of falling back to `clip.mp4`.
        let err = unique_name_with_limit(dir.path(), "clip", "mp4", 4).unwrap_err();
        assert!(matches!(err, BridgeError::InvalidInput(_)), "{err:?}");
        assert_eq!(std::fs::read(&first).unwrap(), b"1");
    }
}
