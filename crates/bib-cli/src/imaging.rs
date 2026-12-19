//! `bib image` & `bib mapfile`: resumable, multi-pass (`ddrescue`-style) imaging of a
//! failing drive, plus mapfile-to-file health attribution, domain export, and targeted
//! sector re-imaging.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use bib_engine::{
    retry_entries_from_source_guarded, EngineError, MapfileOverlay, ScanSession, SessionEntry,
    SessionFilter, Source,
};
use bib_fs::{EntryKind, ExtentRun};
use bib_io::{
    BlockDevice, BlockStatus, DiskImager, ImagingMap, ImagingOptions, ImagingPhase,
    ImagingProgress, ImagingReport, MapfileFileHealth,
};
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

#[derive(Args)]
pub struct ImageArgs {
    /// Device or image to copy
    source: PathBuf,
    /// Destination image file
    dest: PathBuf,
    /// Resumable rescue map (GNU ddrescue format; JSON if it ends in .json). If it
    /// already exists the job resumes where it stopped and only unread areas are read
    #[arg(long, value_name = "PATH")]
    mapfile: Option<PathBuf>,
    /// Write a JSON summary of unreadable ranges when done
    #[arg(long, value_name = "PATH")]
    map: Option<PathBuf>,
    /// Use optical disc rescue settings (64 KiB reads, 2048-byte sectors, 2 retry passes;
    /// enabled automatically for detected optical drives and images)
    #[arg(long)]
    optical: bool,
    /// Read chunk size for the copying pass (e.g. 64K, 1M)
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    chunk_size: Option<u64>,
    /// Retry passes over bad sectors after trimming and splitting
    #[arg(long, value_name = "N")]
    retries: Option<u32>,
    /// Largest skip after consecutive read errors (e.g. 64M); 0 disables skipping
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    skip_size: Option<u64>,
    /// Run the first copying pass backwards, from the end of the source
    #[arg(long)]
    reverse: bool,
    /// Copy only: do not trim, split or retry failed areas (fastest on dying drives)
    #[arg(long)]
    no_retry: bool,
    /// Minimum read rate in bytes/s (e.g. 512K, 1M) during copying before skipping ahead
    /// over slow regions
    #[arg(long, value_name = "BYTES_PER_SEC", value_parser = fmt::parse_size)]
    min_read_rate: Option<u64>,
    /// Single-read latency threshold in milliseconds above which a slow chunk triggers
    /// skip-ahead during copying
    #[arg(long, value_name = "MS")]
    slow_timeout_ms: Option<u64>,
    /// Pause the rescue cleanly (checkpointing the mapfile) when a read latency cliff is
    /// detected
    #[arg(long)]
    pause_on_cliff: bool,
    /// Replace an existing destination file (ignored when resuming from --mapfile)
    #[arg(long)]
    overwrite: bool,
    /// Allow writing the image to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
pub struct ImageJson<'a> {
    #[serde(flatten)]
    pub report: &'a ImagingReport,
    pub resumed: bool,
    pub bad_areas: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapfile: Option<&'a Path>,
}

/// JSON form of a finished rescue written to `path`.
#[derive(Serialize)]
pub struct ImageJsonOwned {
    pub path: PathBuf,
    pub resumed: bool,
    pub bad_areas: u64,
    #[serde(flatten)]
    pub report: ImagingReport,
}

impl ImageJsonOwned {
    pub fn new(o: RescueOutcome, path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            resumed: o.resumed,
            bad_areas: o.bad_areas,
            report: o.report,
        }
    }
}

pub fn phase_name(p: ImagingPhase) -> &'static str {
    match p {
        ImagingPhase::Copying => "copying",
        ImagingPhase::Trimming => "trimming",
        ImagingPhase::Splitting => "splitting",
        ImagingPhase::Retrying => "retrying",
        ImagingPhase::Finished => "finished",
    }
}

/// One progress line for the multi-pass imager.
pub fn progress_line(p: &ImagingProgress) -> String {
    let mut line = format!(
        "{:<9} pass {} {} · rescued {} / {}",
        phase_name(p.phase),
        p.pass.max(1),
        fmt::percent(p.bytes_done, p.bytes_total),
        fmt::bytes(p.rescued_bytes),
        fmt::bytes(p.bytes_total),
    );
    if p.bad_areas > 0 || p.bad_bytes > 0 {
        line.push_str(&format!(
            " · bad {} in {} area(s)",
            fmt::bytes(p.bad_bytes),
            fmt::count(p.bad_areas)
        ));
    }
    let pending = p.non_trimmed_bytes + p.non_split_bytes;
    if pending > 0 {
        line.push_str(&format!(" · {} to retry", fmt::bytes(pending)));
    }
    line.push_str(&format!(" · {}", fmt::rate(p.read_rate_bps)));
    line
}

/// Opens the destination: a new file, or the existing image of a resumed job.
fn open_dest(dest: &Path, resume: bool, overwrite: bool) -> CliResult<File> {
    let mode = if resume {
        if !dest.is_file() {
            return Err(EngineError::NotFound(format!(
                "cannot resume: the mapfile exists but the image {} does not",
                dest.display()
            )));
        }
        bib_engine::OutputMode::Existing
    } else if overwrite {
        bib_engine::OutputMode::Truncate
    } else {
        bib_engine::OutputMode::CreateNew
    };
    // Never follows a symbolic link and only ever writes a regular file.
    bib_engine::open_output_file(dest, mode).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            EngineError::InvalidArgument(format!(
                "{} already exists (pass --overwrite to replace it, or --mapfile to resume)",
                dest.display()
            ))
        } else {
            EngineError::Io(e)
        }
    })
}

/// A backward copying pass over the areas not tried yet, with skip-ahead (backwards)
/// after read errors. Failed chunks are left to the imager's trimming phase; skipped
/// areas stay untried for its forward passes.
fn reverse_pass(
    dev: &dyn BlockDevice,
    out: &mut File,
    map: &mut ImagingMap,
    opts: &ImagingOptions,
    mapfile: Option<&Path>,
    progress: &mut dyn FnMut(&ImagingProgress),
) -> CliResult<()> {
    let sector = u64::from(if opts.sector_size > 0 {
        opts.sector_size
    } else {
        dev.block_size().max(512)
    });
    let chunk = (opts.chunk_size.max(1) as u64).div_ceil(sector) * sector;
    let mut buf = vec![0u8; usize::try_from(chunk).unwrap_or(1 << 20)];
    let started = Instant::now();
    let rescued_at_start = map.bytes(BlockStatus::Finished);
    let mut last_save = Instant::now();
    let mut last_report: Option<Instant> = None;
    let mut skip = 0u64;
    for (start, end) in map.ranges(BlockStatus::NonTried).into_iter().rev() {
        let mut pos = end;
        while pos > start {
            let begin = (pos - 1) / chunk * chunk;
            let begin = begin.max(start);
            let len = pos - begin;
            let slot = buf.get_mut(..len as usize).unwrap_or_default();
            match dev.read_exact_at(begin, slot) {
                Ok(()) => {
                    out.seek(SeekFrom::Start(begin))?;
                    out.write_all(slot)?;
                    map.set_range(begin, len, BlockStatus::Finished);
                    skip = 0;
                    pos = begin;
                }
                Err(_) => {
                    map.set_range(begin, len, BlockStatus::NonTrimmed);
                    pos = begin;
                    if opts.skip_size > 0 {
                        skip = if skip == 0 {
                            opts.min_skip_size.max(sector)
                        } else {
                            skip.saturating_mul(2).min(opts.skip_size)
                        };
                        let target = pos.saturating_sub(skip).max(start);
                        pos = target / sector * sector;
                        pos = pos.max(start);
                    }
                }
            }
            map.set_current(pos, ImagingPhase::Copying, 1);
            if let Some(m) = mapfile {
                if last_save.elapsed() >= opts.checkpoint_interval {
                    out.sync_data()?;
                    map.save(m)?;
                    last_save = Instant::now();
                }
            }
            if last_report.is_none_or(|t| t.elapsed() >= Duration::from_millis(200)) {
                last_report = Some(Instant::now());
                let secs = started.elapsed().as_secs_f64();
                let rescued = map.bytes(BlockStatus::Finished);
                progress(&ImagingProgress {
                    bytes_done: map.size() - map.bytes(BlockStatus::NonTried),
                    bytes_total: map.size(),
                    bad_bytes: map.bytes(BlockStatus::BadSector),
                    bad_ranges: map.areas(BlockStatus::BadSector),
                    phase: ImagingPhase::Copying,
                    pass: 1,
                    current_pos: pos,
                    rescued_bytes: rescued,
                    non_tried_bytes: map.bytes(BlockStatus::NonTried),
                    non_trimmed_bytes: map.bytes(BlockStatus::NonTrimmed),
                    non_split_bytes: map.bytes(BlockStatus::NonSplit),
                    bad_areas: map.areas(BlockStatus::BadSector),
                    read_rate_bps: if secs > 0.0 {
                        ((rescued - rescued_at_start) as f64 / secs) as u64
                    } else {
                        0
                    },
                    latency_cliff: None,
                    skipped_slow_bytes: 0,
                });
            }
        }
    }
    if let Some(m) = mapfile {
        out.sync_data()?;
        map.save(m)?;
    }
    Ok(())
}

/// Runs (or resumes) a rescue of `dev` into `dest`.
pub struct RescueJob<'a> {
    pub dest: &'a Path,
    pub mapfile: Option<&'a Path>,
    pub report_path: Option<&'a Path>,
    pub opts: ImagingOptions,
    pub reverse: bool,
    pub quiet: bool,
}

pub struct RescueOutcome {
    pub report: ImagingReport,
    pub resumed: bool,
    pub bad_areas: u64,
}

impl RescueJob<'_> {
    pub fn run(self, dev: &dyn BlockDevice) -> CliResult<RescueOutcome> {
        let resumed_map = match self.mapfile {
            Some(p) if p.exists() => Some(ImagingMap::load(p).map_err(|e| {
                EngineError::InvalidArgument(format!(
                    "cannot read the mapfile {}: {e}",
                    p.display()
                ))
            })?),
            _ => None,
        };
        let resumed = resumed_map.is_some();
        let mut file = open_dest(self.dest, resumed, self.opts.overwrite)?;
        let mut map = resumed_map.unwrap_or_else(|| ImagingMap::new(dev.len()));
        map.fit_to(dev.len())?;
        if resumed && !self.quiet {
            eprintln!(
                "Resuming from {}: {} rescued, {} left to read, {} in failed areas",
                self.mapfile
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                fmt::bytes(map.bytes(BlockStatus::Finished)),
                fmt::bytes(map.bytes(BlockStatus::NonTried)),
                fmt::bytes(
                    map.size()
                        - map.bytes(BlockStatus::Finished)
                        - map.bytes(BlockStatus::NonTried)
                ),
            );
        }
        let mut progress = fmt::Progress::new(self.quiet);
        let mut on_progress = |p: &ImagingProgress| progress.update(&progress_line(p), false);
        let mapfile_opts = ImagingOptions {
            mapfile_path: self.mapfile.map(Path::to_path_buf),
            mapfile: None,
            ..self.opts
        };
        if self.reverse && map.bytes(BlockStatus::NonTried) > 0 {
            reverse_pass(
                dev,
                &mut file,
                &mut map,
                &mapfile_opts,
                self.mapfile,
                &mut on_progress,
            )?;
        }
        let imager = DiskImager::new(mapfile_opts);
        let result = imager.rescue(dev, &mut file, &mut map, &mut on_progress);
        let flushed = file.sync_all();
        progress.finish();
        let report = result?;
        flushed?;
        if let Some(p) = self.report_path {
            report.write_mapfile(p)?;
        }
        Ok(RescueOutcome {
            bad_areas: map.areas(BlockStatus::BadSector),
            report,
            resumed,
        })
    }
}

fn resolve_output_identity(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    abs
}

fn guard_distinct_outputs(
    dest: &Path,
    mapfile: Option<&Path>,
    report: Option<&Path>,
) -> CliResult<()> {
    let mut outputs: Vec<(&str, PathBuf)> = Vec::with_capacity(3);
    outputs.push(("destination image", resolve_output_identity(dest)));
    if let Some(p) = mapfile {
        outputs.push(("--mapfile", resolve_output_identity(p)));
    }
    if let Some(p) = report {
        outputs.push(("--map", resolve_output_identity(p)));
    }
    for (i, (label_a, path_a)) in outputs.iter().enumerate() {
        for (label_b, path_b) in outputs.iter().skip(i + 1) {
            if path_a == path_b {
                return Err(EngineError::InvalidArgument(format!(
                    "{label_a} and {label_b} must refer to different files ({})",
                    path_a.display()
                )));
            }
        }
    }
    Ok(())
}

pub fn image(a: ImageArgs) -> CliResult {
    guard_distinct_outputs(&a.dest, a.mapfile.as_deref(), a.map.as_deref())?;
    let source = Source::open(&a.source)?;
    bib_engine::guard_output_file(&source, &a.dest, a.allow_same_device)?;
    for extra in [&a.mapfile, &a.map].into_iter().flatten() {
        bib_engine::guard_output_file(&source, extra, a.allow_same_device)?;
    }
    let optical = a.optical || source.descriptor().is_optical;
    let defaults = if optical {
        ImagingOptions::optical_rescue()
    } else {
        ImagingOptions::default()
    };
    let chunk_size = match a.chunk_size {
        Some(0) => {
            return Err(EngineError::InvalidArgument(
                "--chunk-size must be greater than zero".into(),
            ));
        }
        Some(n) => usize::try_from(n)
            .map_err(|_| EngineError::InvalidArgument(format!("--chunk-size {n} is too large")))?,
        None => defaults.chunk_size,
    };
    let max_retries = a.retries.unwrap_or(defaults.max_retries);
    let opts = ImagingOptions {
        chunk_size,
        retry_bad_sectors: !a.no_retry,
        max_retries,
        skip_size: a.skip_size.unwrap_or(defaults.skip_size),
        min_skip_size: a
            .skip_size
            .map_or(defaults.min_skip_size, |s| defaults.min_skip_size.min(s)),
        min_read_rate_bps: a.min_read_rate.or(defaults.min_read_rate_bps),
        slow_read_timeout_ms: a.slow_timeout_ms.or(defaults.slow_read_timeout_ms),
        pause_on_latency_cliff: a.pause_on_cliff || defaults.pause_on_latency_cliff,
        overwrite: a.overwrite,
        ..defaults
    };
    let dev = source.raw_device();
    let out = RescueJob {
        dest: &a.dest,
        mapfile: a.mapfile.as_deref(),
        report_path: a.map.as_deref(),
        opts,
        reverse: a.reverse,
        quiet: a.json,
    }
    .run(dev.as_ref())?;
    let report = &out.report;
    if a.json {
        print_json(&ImageJson {
            report,
            resumed: out.resumed,
            bad_areas: out.bad_areas,
            mapfile: a.mapfile.as_deref(),
        })?;
    } else {
        println!(
            "{} {} of {} to {}",
            if report.completed {
                "Imaged"
            } else {
                "Stopped after imaging"
            },
            fmt::bytes(report.rescued_bytes),
            fmt::bytes(report.source_len),
            a.dest.display()
        );
        if report.bad_bytes > 0 {
            println!(
                "  {} unreadable in {} area(s), written as zeros",
                fmt::bytes(report.bad_bytes),
                fmt::count(report.bad_ranges.len() as u64)
            );
            if max_retries == 0 && !a.no_retry {
                println!("  More retry passes may rescue more: add --retries 3");
            }
        }
        if let Some(m) = &a.mapfile {
            println!(
                "Mapfile: {}{}",
                m.display(),
                if report.completed && report.bad_bytes == 0 {
                    String::new()
                } else {
                    " (run the same command again to resume or retry)".into()
                }
            );
        }
        if let Some(m) = &a.map {
            println!("Bad-sector summary: {}", m.display());
        }
    }
    Ok(if report.completed {
        ExitCode::SUCCESS
    } else {
        crate::partial_exit()
    })
}

// ------------------------------------------------------------------ bib mapfile

#[derive(Subcommand)]
pub enum MapfileCmd {
    /// Attribute bad/unreadable mapfile sectors to individual files in a scan session
    Health(MapfileHealthArgs),
    /// Export a GNU ddrescue (-m) domain mapfile covering selected session entries
    Domain(MapfileDomainArgs),
    /// Targeted sector re-imaging of ONLY the unreadable sectors of selected files
    Retry(MapfileRetryArgs),
}

#[derive(Args)]
pub struct MapfileHealthArgs {
    /// Scan session file (.bibscan)
    session: PathBuf,
    /// Rescue mapfile (GNU ddrescue or JSON)
    #[arg(long, value_name = "PATH")]
    mapfile: PathBuf,
    /// Partition byte offset on the imaged disk (default: from session target metadata)
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    partition_offset: Option<u64>,
    /// Show only files that have unreadable or untried sectors
    #[arg(long)]
    damaged_only: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct MapfileDomainArgs {
    /// Scan session file (.bibscan)
    session: PathBuf,
    /// Rescue mapfile (GNU ddrescue or JSON)
    #[arg(long, value_name = "PATH")]
    mapfile: PathBuf,
    /// Comma-separated session entry IDs (from `bib list`)
    #[arg(long, value_delimiter = ',', required = true)]
    ids: Vec<i64>,
    /// Destination GNU ddrescue (-m) domain mapfile path
    #[arg(long, short = 'o', value_name = "DOMAIN_MAP")]
    out: PathBuf,
    /// Partition byte offset on the imaged disk (default: from session target metadata)
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    partition_offset: Option<u64>,
    /// Include only non-finished (bad/untried) ranges of the selected files
    #[arg(long)]
    bad_only: bool,
    /// Allow writing the domain mapfile onto the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct MapfileRetryArgs {
    /// Original failing source drive or device (opened strictly read-only)
    source: PathBuf,
    /// Existing destination image file to patch in place
    #[arg(long, value_name = "DEST_IMG")]
    image: PathBuf,
    /// Existing rescue mapfile to update atomically
    #[arg(long, value_name = "PATH")]
    mapfile: PathBuf,
    /// Scan session file (.bibscan)
    #[arg(long, value_name = "SESSION")]
    session: PathBuf,
    /// Comma-separated session entry IDs (from `bib list`)
    #[arg(long, value_delimiter = ',', required = true)]
    ids: Vec<i64>,
    /// Number of retry passes over each unreadable sector
    #[arg(long, default_value_t = 3)]
    retries: u32,
    /// Partition byte offset on the imaged disk (default: from session target metadata)
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    partition_offset: Option<u64>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

pub fn mapfile(cmd: MapfileCmd) -> CliResult {
    match cmd {
        MapfileCmd::Health(a) => mapfile_health(a),
        MapfileCmd::Domain(a) => mapfile_domain(a),
        MapfileCmd::Retry(a) => mapfile_retry(a),
    }
}

fn resolve_partition_offset(session: &ScanSession, override_off: Option<u64>) -> CliResult<u64> {
    if let Some(off) = override_off {
        return Ok(off);
    }
    Ok(session
        .scan_meta()?
        .map_or(0, |meta| meta.target.offset_bytes))
}

fn entry_extents(session: &ScanSession, entry: &SessionEntry) -> CliResult<Vec<ExtentRun>> {
    if let Some(details) = session.entry_details(entry.id)? {
        if !details.extents.is_empty() {
            return Ok(details.extents);
        }
    }
    if let Some(carved) = &entry.carved {
        if entry.size > 0 {
            return Ok(vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(carved.offset),
                len: entry.size,
            }]);
        }
    }
    Ok(Vec::new())
}

fn extents_for_ids(session: &ScanSession, ids: &[i64]) -> CliResult<Vec<Vec<ExtentRun>>> {
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        let entry = session.get_entry(id)?.ok_or_else(|| {
            EngineError::NotFound(format!("no session entry with id {id} (see `bib list`)"))
        })?;
        out.push(entry_extents(session, &entry)?);
    }
    Ok(out)
}

#[derive(Serialize)]
struct FileHealthJson {
    id: i64,
    path: String,
    size: u64,
    #[serde(flatten)]
    health: MapfileFileHealth,
}

#[derive(Serialize)]
struct MapfileHealthReport {
    session: PathBuf,
    mapfile: PathBuf,
    partition_offset: u64,
    total_files: u64,
    clean_files: u64,
    damaged_files: u64,
    total_bad_bytes: u64,
    files: Vec<FileHealthJson>,
}

fn mapfile_health(a: MapfileHealthArgs) -> CliResult {
    let session = ScanSession::open(&a.session)?;
    let partition_offset = resolve_partition_offset(&session, a.partition_offset)?;
    let overlay = MapfileOverlay::load(&a.mapfile, partition_offset, 512)?;

    let mut filter = SessionFilter {
        kind: Some(EntryKind::File),
        hide_duplicates: false,
        limit: bib_engine::session::MAX_PAGE,
        ..SessionFilter::default()
    };
    let mut files = Vec::new();
    let mut total_files = 0u64;
    let mut clean_files = 0u64;
    let mut damaged_files = 0u64;
    let mut total_bad_bytes = 0u64;

    loop {
        let page = session.query_entries(&filter)?;
        let n = page.entries.len() as u64;
        for entry in page.entries {
            let extents = entry_extents(&session, &entry)?;
            let health = overlay.entry_health(&extents);
            total_files += 1;
            if health.is_clean {
                clean_files += 1;
            } else {
                damaged_files += 1;
                total_bad_bytes = total_bad_bytes.saturating_add(health.bad_bytes);
            }
            if !a.damaged_only || !health.is_clean {
                files.push(FileHealthJson {
                    id: entry.id,
                    path: entry.path,
                    size: entry.size,
                    health,
                });
            }
        }
        filter.offset += n;
        if n == 0 || filter.offset >= page.total {
            break;
        }
    }

    let report = MapfileHealthReport {
        session: a.session,
        mapfile: a.mapfile,
        partition_offset,
        total_files,
        clean_files,
        damaged_files,
        total_bad_bytes,
        files,
    };

    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Mapfile health (partition offset {}): {} files ({} clean, {} damaged, {} bad)",
        report.partition_offset,
        fmt::count(report.total_files),
        fmt::count(report.clean_files),
        fmt::count(report.damaged_files),
        fmt::bytes(report.total_bad_bytes)
    );
    if report.files.is_empty() {
        println!("No matching files.");
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:>8}  {:>9}  {:>9}  {:>7}  {:>8}  PATH",
        "ID", "SIZE", "BAD", "SECTORS", "STATUS"
    );
    for f in &report.files {
        let status = if f.health.is_clean {
            "clean"
        } else {
            "damaged"
        };
        println!(
            "{:>8}  {:>9}  {:>9}  {:>7}  {:>8}  {}",
            f.id,
            fmt::bytes(f.size),
            fmt::bytes(f.health.bad_bytes),
            f.health.bad_sector_count,
            status,
            f.path
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct DomainExportJson {
    session: PathBuf,
    mapfile: PathBuf,
    out: PathBuf,
    partition_offset: u64,
    entry_ids: Vec<i64>,
    bad_only: bool,
    bytes_written: usize,
}

fn mapfile_domain(a: MapfileDomainArgs) -> CliResult {
    let session = ScanSession::open(&a.session)?;
    if let Some(meta) = session.scan_meta()? {
        bib_engine::guard_output_file_for_source_path(
            Path::new(&meta.source_path),
            &a.out,
            a.allow_same_device,
        )?;
    }
    let partition_offset = resolve_partition_offset(&session, a.partition_offset)?;
    let overlay = MapfileOverlay::load(&a.mapfile, partition_offset, 512)?;
    let extents_list = extents_for_ids(&session, &a.ids)?;
    let domain_text = if a.bad_only {
        overlay.export_bad_domain_map_for_entries(&extents_list)
    } else {
        overlay.export_domain_map_for_entries(&extents_list)
    };
    if let Some(parent) = a.out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut out_file = bib_engine::open_output_file(&a.out, bib_engine::OutputMode::Truncate)?;
    out_file.write_all(domain_text.as_bytes())?;
    out_file.sync_data()?;
    let report = DomainExportJson {
        session: a.session,
        mapfile: a.mapfile,
        out: a.out.clone(),
        partition_offset,
        entry_ids: a.ids,
        bad_only: a.bad_only,
        bytes_written: domain_text.len(),
    };
    if a.json {
        print_json(&report)?;
    } else {
        println!(
            "Wrote ddrescue domain mapfile for {} entr(ies) to {} ({} bytes).",
            report.entry_ids.len(),
            a.out.display(),
            report.bytes_written
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct RetryJson {
    source: PathBuf,
    image: PathBuf,
    mapfile: PathBuf,
    session: PathBuf,
    entry_ids: Vec<i64>,
    partition_offset: u64,
    retries: u32,
    #[serde(flatten)]
    report: ImagingReport,
}

fn mapfile_retry(a: MapfileRetryArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    let session = ScanSession::open(&a.session)?;
    let partition_offset = resolve_partition_offset(&session, a.partition_offset)?;
    let extents_list = extents_for_ids(&session, &a.ids)?;

    let mut progress = fmt::Progress::new(a.json);
    let mut on_progress = |p: &ImagingProgress| progress.update(&progress_line(p), false);
    let stats = retry_entries_from_source_guarded(
        source.raw_device().as_ref(),
        Some(&a.source),
        &a.image,
        &a.mapfile,
        partition_offset,
        &extents_list,
        a.retries,
        None,
        &mut on_progress,
    )?;
    progress.finish();

    let completed = stats.completed;
    let out = RetryJson {
        source: a.source,
        image: a.image,
        mapfile: a.mapfile,
        session: a.session,
        entry_ids: a.ids,
        partition_offset,
        retries: a.retries,
        report: stats,
    };

    if a.json {
        print_json(&out)?;
    } else {
        println!(
            "Targeted retry complete for {} entr(ies): rescued {} of {} ({} still bad).",
            out.entry_ids.len(),
            fmt::bytes(out.report.rescued_bytes),
            fmt::bytes(out.report.source_len),
            fmt::bytes(out.report.bad_bytes)
        );
    }
    Ok(if completed {
        ExitCode::SUCCESS
    } else {
        crate::partial_exit()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn mapfile_domain_refuses_symlinks_and_source_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let src_img = dir.path().join("source.img");
        let mut disk = vec![0u8; 64 * 1024];
        // Embed a minimal valid PNG at offset 4096 so carve scan produces at least 1 entry.
        let png: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0,
            0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE, 0, 0, 0, 0, b'I', b'E',
            b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ];
        disk[4096..4096 + png.len()].copy_from_slice(png);
        std::fs::write(&src_img, &disk).unwrap();

        let session_path = dir.path().join("scan.bibscan");
        let source = Source::open(&src_img).unwrap();
        let mut session = ScanSession::create(&session_path).unwrap();
        let cfg = bib_engine::ScanConfig {
            mode: bib_engine::ScanMode::CarveOnly,
            ..bib_engine::ScanConfig::default()
        };
        bib_engine::Scanner::new(bib_engine::default_registry())
            .run(&source, &cfg, &mut session, &mut |_| {})
            .unwrap();
        let entries = session
            .query_entries(&SessionFilter {
                limit: 10,
                ..SessionFilter::default()
            })
            .unwrap();
        let entry_id = entries.entries[0].id;
        drop(session);

        let map_path = dir.path().join("rescue.map");
        let map = ImagingMap::new(disk.len() as u64);
        map.save(&map_path).unwrap();

        // 1. Refuses overwriting the source image itself even with allow_same_device = true.
        let err_same = mapfile_domain(MapfileDomainArgs {
            session: session_path.clone(),
            mapfile: map_path.clone(),
            ids: vec![entry_id],
            out: src_img.clone(),
            partition_offset: Some(0),
            bad_only: false,
            allow_same_device: true,
            json: true,
        })
        .unwrap_err();
        assert!(
            matches!(err_same, EngineError::SameDevice(_)),
            "{err_same:?}"
        );

        // 2. Refuses writing through a symbolic link.
        #[cfg(unix)]
        {
            let target = dir.path().join("real.map");
            std::fs::write(&target, b"keep").unwrap();
            let link = dir.path().join("link.map");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err_link = mapfile_domain(MapfileDomainArgs {
                session: session_path.clone(),
                mapfile: map_path.clone(),
                ids: vec![entry_id],
                out: link,
                partition_offset: Some(0),
                bad_only: false,
                allow_same_device: true,
                json: true,
            })
            .unwrap_err();
            assert!(
                matches!(err_link, EngineError::InvalidArgument(_)),
                "{err_link:?}"
            );
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        }

        // 3. Succeeds to a safe regular file when --allow-same-device is set.
        let out_map = dir.path().join("domain.map");
        let code = mapfile_domain(MapfileDomainArgs {
            session: session_path,
            mapfile: map_path,
            ids: vec![entry_id],
            out: out_map.clone(),
            partition_offset: Some(0),
            bad_only: false,
            allow_same_device: true,
            json: true,
        })
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(!std::fs::read_to_string(&out_map).unwrap().is_empty());
    }

    #[test]
    fn guard_distinct_outputs_rejects_colliding_image_and_map_paths() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.img");
        let map = dir.path().join("disk.map");
        let rep = dir.path().join("disk.json");

        assert!(guard_distinct_outputs(&img, Some(&map), Some(&rep)).is_ok());
        assert!(matches!(
            guard_distinct_outputs(&img, Some(&img), None),
            Err(EngineError::InvalidArgument(_))
        ));
        assert!(matches!(
            guard_distinct_outputs(&img, None, Some(&img)),
            Err(EngineError::InvalidArgument(_))
        ));
        assert!(matches!(
            guard_distinct_outputs(&img, Some(&map), Some(&map)),
            Err(EngineError::InvalidArgument(_))
        ));
    }
}
