//! `bib dedup`: byte-identical or visually near-duplicate files in a saved session.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use bib_engine::{
    find_content_duplicates, find_perceptual_duplicates, DuplicateGroup, EntryCategory,
    PerceptualDuplicateGroup, SessionFilter,
};
use bib_fs::{EntryKind, EntrySource};
use clap::Args;
use serde::Serialize;

use crate::crypto::UnlockArgs;
use crate::{fmt, open_context, parse_category, print_json, CliResult};

#[derive(Args)]
pub struct DedupArgs {
    /// Session file
    session: PathBuf,
    /// Only deleted files (including carved ones)
    #[arg(long)]
    deleted_only: bool,
    /// Only raw carved files
    #[arg(long)]
    raw: bool,
    /// Name contains (path, if it contains '/')
    #[arg(long, short = 'q')]
    search: Option<String>,
    /// photo, video, audio, document, archive, database, text, other
    #[arg(long, value_parser = parse_category)]
    category: Option<EntryCategory>,
    /// Find visually near-duplicate photos (thumbnails, re-saved copies) using perceptual
    /// hashing (dHash + pHash) instead of exact SHA-256 matching
    #[arg(long)]
    perceptual: bool,
    /// Maximum combined Hamming distance for --perceptual matching
    #[arg(long, default_value_t = 8)]
    max_distance: u32,
    /// Maximum photos to decode and hash in --perceptual mode
    #[arg(long, default_value_t = 10_000)]
    max_images: usize,
    /// Groups to show (largest reclaimable space first)
    #[arg(long, short = 'n', default_value_t = 50)]
    limit: usize,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct Copy {
    id: i64,
    path: String,
}

#[derive(Serialize)]
struct GroupJson {
    sha256: String,
    size: u64,
    canonical: Copy,
    duplicates: Vec<Copy>,
    redundant_bytes: u64,
}

#[derive(Serialize)]
struct DedupJson {
    files_considered: u64,
    groups: Vec<GroupJson>,
    duplicate_files: u64,
    reclaimable_bytes: u64,
}

#[derive(Serialize)]
struct PerceptualCopy {
    id: i64,
    path: String,
    size: u64,
}

#[derive(Serialize)]
struct PerceptualGroupJson {
    primary: PerceptualCopy,
    duplicates: Vec<PerceptualCopy>,
    max_distance: u32,
}

#[derive(Serialize)]
struct PerceptualDedupJson {
    mode: &'static str,
    max_distance: u32,
    groups: Vec<PerceptualGroupJson>,
    duplicate_files: u64,
}

fn dedup_perceptual(a: &DedupArgs) -> CliResult {
    let (ctx, _) = open_context(&a.session, &a.unlock)?;
    let session = ctx.session();
    let groups: Vec<PerceptualDuplicateGroup> =
        find_perceptual_duplicates(session, &ctx, a.max_distance, a.max_images)?;
    let duplicate_files: u64 = groups.iter().map(|g| g.duplicate_ids.len() as u64).sum();
    let copy_of = |id: i64| -> CliResult<PerceptualCopy> {
        let e = session.get_entry(id)?;
        Ok(PerceptualCopy {
            id,
            path: e
                .as_ref()
                .map(|x| x.path.clone())
                .unwrap_or_else(|| format!("#{id}")),
            size: e.map_or(0, |x| x.size),
        })
    };
    let shown: Vec<PerceptualGroupJson> = groups
        .iter()
        .take(if a.json { usize::MAX } else { a.limit.max(1) })
        .map(|g| {
            Ok(PerceptualGroupJson {
                primary: copy_of(g.primary_id)?,
                duplicates: g
                    .duplicate_ids
                    .iter()
                    .map(|&id| copy_of(id))
                    .collect::<CliResult<_>>()?,
                max_distance: g.max_distance,
            })
        })
        .collect::<CliResult<_>>()?;
    if a.json {
        print_json(&PerceptualDedupJson {
            mode: "perceptual",
            max_distance: a.max_distance,
            groups: shown,
            duplicate_files,
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    if groups.is_empty() {
        println!(
            "No visually near-duplicate photos found (max Hamming distance {}).",
            a.max_distance
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{} perceptual duplicate group(s): {} near-duplicate photo(s) (max distance {})",
        fmt::count(groups.len() as u64),
        fmt::count(duplicate_files),
        a.max_distance
    );
    for g in &shown {
        println!(
            "\n{} photo(s) · max distance {}",
            g.duplicates.len() + 1,
            g.max_distance
        );
        println!(
            "  keep {:>8}  {:>9}  {}",
            g.primary.id,
            fmt::bytes(g.primary.size),
            g.primary.path
        );
        for d in &g.duplicates {
            println!("  near {:>8}  {:>9}  {}", d.id, fmt::bytes(d.size), d.path);
        }
    }
    if groups.len() > shown.len() {
        println!(
            "\n… {} more group(s) (pass --limit or --json)",
            fmt::count((groups.len() - shown.len()) as u64)
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn dedup(a: DedupArgs) -> CliResult {
    if a.perceptual {
        return dedup_perceptual(&a);
    }
    let (ctx, _) = open_context(&a.session, &a.unlock)?;
    let session = ctx.session();
    // Every file (including carved copies of named files: those are duplicates too).
    let mut filter = SessionFilter {
        search: a.search.clone(),
        deleted_only: a.deleted_only,
        source: a.raw.then_some(EntrySource::RawCarved),
        category: a.category,
        hide_duplicates: false,
        kind: Some(EntryKind::File),
        limit: bib_engine::session::MAX_PAGE,
        ..SessionFilter::default()
    };
    let mut ids = Vec::new();
    loop {
        let page = session.query_entries(&filter)?;
        let n = page.entries.len() as u64;
        ids.extend(page.entries.into_iter().map(|e| e.id));
        filter.offset += n;
        if n == 0 || filter.offset >= page.total {
            break;
        }
    }
    let mut progress = fmt::Progress::new(a.json);
    let stop = AtomicBool::new(false);
    let mut groups: Vec<DuplicateGroup> =
        find_content_duplicates(&ctx, &ids, &stop, &mut |done, total| {
            progress.update(
                &format!(
                    "Hashing {} / {} candidate files",
                    fmt::count(done),
                    fmt::count(total)
                ),
                false,
            );
        })?;
    progress.finish();
    groups.sort_by(|x, y| {
        y.redundant_bytes()
            .cmp(&x.redundant_bytes())
            .then(x.canonical_id.cmp(&y.canonical_id))
    });
    let duplicate_files: u64 = groups.iter().map(|g| g.duplicate_ids.len() as u64).sum();
    let reclaimable: u64 = groups.iter().map(DuplicateGroup::redundant_bytes).sum();
    let path_of = |id: i64| -> CliResult<String> {
        Ok(session
            .get_entry(id)?
            .map(|e| e.path)
            .unwrap_or_else(|| format!("#{id}")))
    };
    let shown: Vec<GroupJson> = groups
        .iter()
        .take(if a.json { usize::MAX } else { a.limit.max(1) })
        .map(|g| {
            Ok(GroupJson {
                sha256: g.sha256.clone(),
                size: g.size,
                canonical: Copy {
                    id: g.canonical_id,
                    path: path_of(g.canonical_id)?,
                },
                duplicates: g
                    .duplicate_ids
                    .iter()
                    .map(|&id| {
                        Ok(Copy {
                            id,
                            path: path_of(id)?,
                        })
                    })
                    .collect::<CliResult<_>>()?,
                redundant_bytes: g.redundant_bytes(),
            })
        })
        .collect::<CliResult<_>>()?;
    if a.json {
        print_json(&DedupJson {
            files_considered: ids.len() as u64,
            groups: shown,
            duplicate_files,
            reclaimable_bytes: reclaimable,
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    if groups.is_empty() {
        println!(
            "No duplicate content among {} files.",
            fmt::count(ids.len() as u64)
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{} duplicate group(s) among {} files: {} redundant copies, {} reclaimable",
        fmt::count(groups.len() as u64),
        fmt::count(ids.len() as u64),
        fmt::count(duplicate_files),
        fmt::bytes(reclaimable)
    );
    for g in &shown {
        println!(
            "\n{} × {}  sha256 {}  ({} reclaimable)",
            fmt::bytes(g.size),
            g.duplicates.len() + 1,
            fmt::ellipsize(&g.sha256, 17),
            fmt::bytes(g.redundant_bytes)
        );
        println!("  keep {:>8}  {}", g.canonical.id, g.canonical.path);
        for d in &g.duplicates {
            println!("  dup  {:>8}  {}", d.id, d.path);
        }
    }
    if groups.len() > shown.len() {
        println!(
            "\n… {} more group(s) (pass --limit or --json)",
            fmt::count((groups.len() - shown.len()) as u64)
        );
    }
    println!(
        "\nRecover only the kept copies: bib recover {} --out <folder> --id <ids…>",
        a.session.display()
    );
    Ok(ExitCode::SUCCESS)
}
