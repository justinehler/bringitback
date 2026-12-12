//! `bib report`: an offline, self-contained HTML health and recoverability report of a
//! saved session.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_engine::{write_report, EngineError, ReportOptions, ScanSession, Source};
use bib_io::read_smart_health;
use clap::Args;
use serde::Serialize;

use crate::{print_json, CliResult};

#[derive(Args)]
pub struct ReportArgs {
    /// Session file
    session: PathBuf,
    /// Output HTML file (default: <session>-report.html next to the session)
    #[arg(long, short = 'o')]
    out: Option<PathBuf>,
    /// Report title
    #[arg(long)]
    title: Option<String>,
    /// Include the scanned drive's S.M.A.R.T. health (drives only, not images)
    #[arg(long)]
    smart: bool,
    /// Folders to list
    #[arg(long, default_value_t = 200)]
    folders: usize,
    /// Replace an existing output file
    #[arg(long)]
    overwrite: bool,
    /// Allow writing the report to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output (the report data, plus the HTML file's path)
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct ReportJson<'a> {
    path: String,
    report: &'a bib_engine::HealthReport,
}

fn default_out(session: &Path) -> PathBuf {
    let stem = session
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session".into());
    session.with_file_name(format!("{stem}-report.html"))
}

pub fn report_cmd(a: ReportArgs) -> CliResult {
    let session = ScanSession::open(&a.session)?;
    let meta = session
        .scan_meta()?
        .ok_or_else(|| EngineError::InvalidArgument("the session holds no scan".into()))?;
    let out = a.out.clone().unwrap_or_else(|| default_out(&a.session));
    if !a.overwrite && std::fs::symlink_metadata(&out).is_ok() {
        return Err(EngineError::InvalidArgument(format!(
            "{} exists (pass --overwrite to replace it)",
            out.display()
        )));
    }
    // Never write onto the drive being recovered when it can be checked.
    if let Ok(src) = Source::open(&meta.source_path) {
        let dir = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        bib_engine::check_destination(&src, dir, a.allow_same_device)?;
    }
    let smart = a.smart.then(|| read_smart_health(&meta.source_path));
    let opts = ReportOptions {
        title: a.title.clone(),
        smart,
        max_folders: a.folders,
        generated_at_ms: None,
    };
    let report = write_report(&session, &opts, &out)?;
    if a.json {
        print_json(&ReportJson {
            path: out.to_string_lossy().into_owned(),
            report: &report,
        })?;
    } else {
        println!(
            "Wrote {} ({} files, {:.0}% recoverable by size)",
            out.display(),
            crate::fmt::count(report.totals.files),
            report.totals.recoverable_pct()
        );
    }
    Ok(ExitCode::SUCCESS)
}
