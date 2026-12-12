//! `bib diff-backup`: which scanned files already exist (by content) in a backup
//! folder, and recovery of only the missing ones.

use std::path::PathBuf;
use std::process::ExitCode;

use bib_engine::{
    diff_backup, export_entries, BackupDiffOptions, BackupDiffPhase, BackupDiffResult,
    ConflictPolicy, ExportOptions, ExportReport,
};
use clap::Args;
use serde::Serialize;

use crate::crypto::UnlockArgs;
use crate::{fmt, open_context, partial_exit, print_json, CliResult};

#[derive(Args)]
pub struct DiffBackupArgs {
    /// Session file
    session: PathBuf,
    /// Existing backup folder to compare against (read only)
    backup: PathBuf,
    /// Only consider deleted files
    #[arg(long)]
    deleted_only: bool,
    /// Recover the files missing from the backup into this folder
    #[arg(long, short = 'o')]
    out: Option<PathBuf>,
    /// With --out: write recovery-manifest.sha256 and recovery-report.json
    #[arg(long, requires = "out")]
    manifest: bool,
    /// With --out: resume an interrupted recovery into the same folder
    #[arg(long, requires = "out")]
    resume: bool,
    /// With --out: allow writing to the source drive (unsafe)
    #[arg(long, requires = "out")]
    allow_same_device: bool,
    /// Missing files to list
    #[arg(long, short = 'n', default_value_t = 20)]
    limit: usize,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct DiffJson<'a> {
    diff: &'a BackupDiffResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    export: Option<&'a ExportReport>,
}

pub fn diff_backup_cmd(a: DiffBackupArgs) -> CliResult {
    let (ctx, outer) = open_context(&a.session, &a.unlock)?;
    if let Some(out) = &a.out {
        // Refuse a bad destination before spending time on the comparison (the
        // plaintext of an unlocked container cannot tell where it lives: check the
        // outer source too).
        bib_engine::check_destination(ctx.source(), out, a.allow_same_device)?;
        if let Some(outer) = &outer {
            bib_engine::check_destination(outer, out, a.allow_same_device)?;
        }
    }
    let opts = BackupDiffOptions {
        deleted_only: a.deleted_only,
        ..BackupDiffOptions::default()
    };
    let mut progress = fmt::Progress::new(a.json);
    let diff = diff_backup(&ctx, &a.backup, &opts, &mut |p| {
        let line = match p.phase {
            BackupDiffPhase::Walking => format!(
                "Indexing backup · {} files · {} candidates",
                fmt::count(p.files_walked),
                fmt::count(p.candidates)
            ),
            BackupDiffPhase::Hashing | BackupDiffPhase::Done => format!(
                "Comparing contents · {}/{} sizes · {} hashed",
                fmt::count(p.buckets_done),
                fmt::count(p.buckets_total),
                fmt::bytes(p.bytes_hashed)
            ),
        };
        progress.update(&line, false);
    })?;
    progress.finish();

    let mut export = None;
    if let Some(out) = &a.out {
        if !diff.missing_entry_ids.is_empty() {
            let eopts = ExportOptions {
                conflict: ConflictPolicy::KeepBoth,
                allow_same_device: a.allow_same_device,
                preserve_paths: true,
                write_manifest: a.manifest,
                resume: a.resume,
                ..ExportOptions::default()
            };
            let mut progress = fmt::Progress::new(a.json);
            let report = export_entries(&ctx, &diff.missing_entry_ids, out, &eopts, &mut |p| {
                progress.update(
                    &format!(
                        "Recovering {}/{} files · {} / {}",
                        fmt::count(p.files_done),
                        fmt::count(p.files_total),
                        fmt::bytes(p.bytes_done),
                        fmt::bytes(p.bytes_total)
                    ),
                    false,
                );
            })?;
            progress.finish();
            export = Some(report);
        }
    }
    let code = match &export {
        Some(r) if !r.errors.is_empty() || r.cancelled => partial_exit(),
        _ if diff.walk_truncated => partial_exit(),
        _ => ExitCode::SUCCESS,
    };
    if a.json {
        print_json(&DiffJson {
            diff: &diff,
            export: export.as_ref(),
        })?;
        return Ok(code);
    }
    let total = diff.matched_entry_ids.len() as u64 + diff.missing_entry_count;
    println!(
        "{} of {} files ({}) are already in the backup.",
        fmt::count(diff.matched_entry_ids.len() as u64),
        fmt::count(total),
        fmt::bytes(diff.matched_bytes)
    );
    println!(
        "{} files ({}) are missing from it.",
        fmt::count(diff.missing_entry_count),
        fmt::bytes(diff.missing_bytes)
    );
    println!(
        "  backup: {} files indexed, {} compared, {} hashed",
        fmt::count(diff.backup_files_indexed),
        fmt::count(diff.backup_candidates),
        fmt::bytes(diff.bytes_hashed)
    );
    if diff.unreadable_entries > 0 {
        println!(
            "  {} scanned files could not be read and are counted as missing",
            fmt::count(diff.unreadable_entries)
        );
    }
    if diff.walk_truncated {
        println!("  the backup is too large or deep to index completely; some files were not seen");
    }
    if export.is_none() {
        for id in diff.missing_entry_ids.iter().take(a.limit) {
            if let Some(e) = ctx.session().get_entry(*id)? {
                println!("  missing: {} ({})", e.path, fmt::bytes(e.size));
            }
        }
        if diff.missing_entry_ids.len() > a.limit {
            println!(
                "  … {} more (recover them all with --out <folder>)",
                fmt::count((diff.missing_entry_ids.len() - a.limit) as u64)
            );
        }
    }
    if let Some(r) = &export {
        println!(
            "Recovered {} missing files ({}) to {}",
            fmt::count(r.files_recovered),
            fmt::bytes(r.bytes_written),
            r.out_dir
        );
        if r.resumed > 0 {
            println!("  {} already there (verified)", fmt::count(r.resumed));
        }
        for e in r.errors.iter().take(20) {
            println!("  failed: {} — {}", e.path, e.reason);
        }
    }
    Ok(code)
}
