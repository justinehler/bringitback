//! `bib sessions`: recent and resumable scan sessions.
//!
//! The index (`recent-sessions.json`) lives next to the session files it lists, in the
//! folder the sessions were saved to, so listing and registering never write anywhere
//! the user did not already choose for scan output.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_engine::{RecentSession, RecentSessions, ScanMode, ScanSession, ScanStatus};
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

#[derive(Subcommand)]
pub enum SessionsCmd {
    /// List recent sessions, flagging interrupted scans that can be resumed
    List(ListArgs),
    /// Drop index entries whose session file no longer exists
    Prune(PruneArgs),
}

#[derive(Args)]
pub struct ListArgs {
    /// Folders holding .bibscan sessions (default: the current folder)
    #[arg(long = "dir", short = 'd', value_name = "PATH")]
    dirs: Vec<PathBuf>,
    /// Only sessions that can be resumed (stopped, failed or interrupted)
    #[arg(long)]
    resumable: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct PruneArgs {
    /// Folders holding .bibscan sessions (default: the current folder)
    #[arg(long = "dir", short = 'd', value_name = "PATH")]
    dirs: Vec<PathBuf>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

fn dirs_or_cwd(dirs: &[PathBuf]) -> Vec<PathBuf> {
    if dirs.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        dirs.to_vec()
    }
}

fn registry(dir: &Path) -> CliResult<RecentSessions> {
    if !dir.is_dir() {
        return Err(bib_engine::EngineError::NotFound(format!(
            "{} is not a folder",
            dir.display()
        )));
    }
    RecentSessions::new(dir)
}

/// Records `session` in the index of the folder it is saved in (best effort: an index
/// that cannot be written never fails a scan).
pub fn register(session_path: &Path, session: &ScanSession) {
    let dir = session_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Ok(reg) = RecentSessions::new(dir) {
        let _ = reg.upsert_from_session(session);
    }
}

fn status_label(r: &RecentSession) -> &'static str {
    if r.interrupted {
        return "interrupted";
    }
    match r.status {
        ScanStatus::Completed => "completed",
        ScanStatus::Cancelled => "stopped",
        ScanStatus::Failed => "failed",
        ScanStatus::Running => "running",
    }
}

fn target_label(r: &RecentSession) -> String {
    r.target
        .partition
        .map_or_else(|| "whole".into(), |n| format!("#{n}"))
}

/// The `--mode` value that runs `r`'s scan mode.
fn mode_label(r: &RecentSession) -> &'static str {
    match r.mode {
        ScanMode::FastOnly => "fast",
        ScanMode::DeepMetadata => "deep",
        ScanMode::FullWithCarve => "full",
        ScanMode::CarveOnly => "carve",
    }
}

#[derive(Serialize)]
struct SessionJson<'a> {
    #[serde(flatten)]
    session: &'a RecentSession,
    resumable: bool,
    resume_command: Option<String>,
}

fn resume_command(r: &RecentSession) -> Option<String> {
    r.is_resumable().then(|| {
        // Sessions of unlocked containers record `<outer>::<kind>@<p2|whole>`.
        let (source, select) = match r.source_path.rsplit_once("::") {
            Some((outer, tag)) => {
                let sel = match tag.split_once('@').map(|(_, loc)| loc) {
                    Some("whole") => " --whole --ask-password".to_string(),
                    Some(p) => format!(" -p {} --ask-password", p.trim_start_matches('p')),
                    None => String::new(),
                };
                (outer, sel)
            }
            None => (r.source_path.as_str(), String::new()),
        };
        format!(
            "bib scan {source}{select} --mode {} --session {}",
            mode_label(r),
            r.session_path.display()
        )
    })
}

fn list(a: ListArgs) -> CliResult {
    let mut all: Vec<RecentSession> = Vec::new();
    for dir in dirs_or_cwd(&a.dirs) {
        for r in registry(&dir)?.list_recent()? {
            if !all.iter().any(|x| x.session_path == r.session_path) {
                all.push(r);
            }
        }
    }
    all.sort_by_key(|x| std::cmp::Reverse(x.updated_at));
    if a.resumable {
        all.retain(RecentSession::is_resumable);
    }
    if a.json {
        let rows: Vec<SessionJson<'_>> = all
            .iter()
            .map(|r| SessionJson {
                session: r,
                resumable: r.is_resumable(),
                resume_command: resume_command(r),
            })
            .collect();
        print_json(&rows)?;
        return Ok(ExitCode::SUCCESS);
    }
    if all.is_empty() {
        println!("No scan sessions found (sessions are saved as <name>.bibscan; use --dir to look elsewhere).");
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:<11}  {:<16}  {:<6}  {:<5}  {:>9}  {:>8}  {:<24}  SESSION",
        "STATUS", "UPDATED", "TARGET", "MODE", "FILES", "DONE", "SOURCE"
    );
    for r in &all {
        let found = r.entries_found + r.carved_found;
        let done = if r.status == ScanStatus::Completed {
            "100%".into()
        } else {
            fmt::percent(r.bytes_scanned, r.bytes_total)
                .trim()
                .to_string()
        };
        println!(
            "{:<11}  {:<16}  {:<6}  {:<5}  {:>9}  {:>8}  {:<24}  {}",
            status_label(r),
            fmt::date(Some(r.updated_at)),
            target_label(r),
            mode_label(r),
            fmt::count(found),
            if done.is_empty() { "-".into() } else { done },
            fmt::ellipsize(&r.source_path, 24),
            r.session_path.display()
        );
        if let Some(e) = &r.error {
            println!("             error: {e}");
        }
    }
    let resumable: Vec<&RecentSession> = all.iter().filter(|r| r.is_resumable()).collect();
    if let Some(first) = resumable.first() {
        println!(
            "\n{} resumable session(s). Resume with the same scan command, e.g.:\n  {}",
            resumable.len(),
            resume_command(first).unwrap_or_default()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn prune(a: PruneArgs) -> CliResult {
    let mut pruned = 0usize;
    for dir in dirs_or_cwd(&a.dirs) {
        pruned += registry(&dir)?.prune_missing()?;
    }
    if a.json {
        print_json(&serde_json::json!({ "pruned": pruned }))?;
    } else {
        println!(
            "Removed {pruned} stale entr{} from the session index.",
            if pruned == 1 { "y" } else { "ies" }
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn sessions(cmd: SessionsCmd) -> CliResult {
    match cmd {
        SessionsCmd::List(a) => list(a),
        SessionsCmd::Prune(a) => prune(a),
    }
}
