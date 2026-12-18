//! `bib partitions`: find partitions whose table entries are missing.

use std::path::PathBuf;
use std::process::ExitCode;

use bib_engine::Source;
use bib_io::OpticalLayout;
use bib_partitions::{
    scan_lost_partitions, LostPartitionScan, PartitionScanOptions, RecoveredPartition, ScanMode,
};
use clap::Args;
use serde::Serialize;

use crate::{fmt, print_json, print_optical_layout, scheme_name, CliResult};

#[derive(Serialize)]
struct PartitionsJson<'a> {
    #[serde(flatten)]
    scan: &'a LostPartitionScan,
    #[serde(skip_serializing_if = "Option::is_none")]
    optical_layout: Option<&'a OpticalLayout>,
}

#[derive(Args)]
pub struct PartitionsArgs {
    /// Disk image or device
    source: PathBuf,
    /// Read the whole range and test every --step boundary (finds partitions whose
    /// first sectors are destroyed, via backup superblocks); the default smart scan
    /// probes 1 MiB boundaries and table-derived offsets only
    #[arg(long)]
    deep: bool,
    /// Candidate step of a deep scan (e.g. 512, 4K)
    #[arg(long, value_parser = fmt::parse_size, default_value = "512", requires = "deep")]
    step: u64,
    /// Also list partitions that the live partition table already has
    #[arg(long)]
    include_live: bool,
    /// Start of the range to scan
    #[arg(long, value_parser = fmt::parse_size, default_value = "0")]
    start: u64,
    /// End of the range to scan (default: end of the device)
    #[arg(long, value_parser = fmt::parse_size)]
    end: Option<u64>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

fn location(p: &RecoveredPartition) -> String {
    match p.nested_in {
        Some(outer) => format!("inside {outer:#x}"),
        None if p.in_live_table => "live".into(),
        None => "lost".into(),
    }
}

pub fn partitions(a: PartitionsArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    let opts = PartitionScanOptions {
        mode: if a.deep {
            ScanMode::Deep
        } else {
            ScanMode::Smart
        },
        step_bytes: a.step.max(512),
        start_bytes: a.start,
        end_bytes: a.end,
        exclude_live_table: !a.include_live,
        ..PartitionScanOptions::default()
    };
    let mut progress = fmt::Progress::new(a.json);
    let mode = if a.deep { "Deep scan" } else { "Smart scan" };
    let dev = source.device();
    let scan = scan_lost_partitions(dev.as_ref(), &opts, |p| {
        progress.update(
            &format!(
                "{mode} {} {} / {} · {} hit(s)",
                fmt::percent(p.bytes_done, p.bytes_total),
                fmt::bytes(p.bytes_done),
                fmt::bytes(p.bytes_total),
                p.hits
            ),
            false,
        );
    })?;
    progress.finish();
    if a.json {
        print_json(&PartitionsJson {
            scan: &scan,
            optical_layout: source.optical_layout(),
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    let live = scan
        .live_scheme
        .map(scheme_name)
        .unwrap_or("no partition table");
    println!(
        "{} — {}, live table: {live}",
        source.origin().display(),
        fmt::bytes(source.len())
    );
    if let Some(layout) = source.optical_layout() {
        print_optical_layout(layout, "");
    }
    if scan.partitions.is_empty() {
        if source.optical_layout().is_some() {
            println!("No additional lost partitions found.");
        } else {
            println!(
                "No {}partitions found{}.",
                if a.include_live { "" } else { "lost " },
                if a.deep {
                    ""
                } else {
                    " (try --deep to test every sector)"
                }
            );
        }
    } else {
        println!(
            "{:>3}  {:>14}  {:>10}  {:<12}  {:<16}  {:<36}  {:>4}  TABLE",
            "#", "OFFSET", "SIZE", "FILESYSTEM", "LABEL", "UUID", "CONF"
        );
        for (i, p) in scan.partitions.iter().enumerate() {
            let size = if p.len_exact {
                fmt::bytes(p.len_bytes)
            } else {
                format!("~{}", fmt::bytes(p.len_bytes))
            };
            println!(
                "{:>3}  {:>14}  {:>10}  {:<12}  {:<16}  {:<36}  {:>3}%  {}",
                i + 1,
                p.offset_bytes,
                size,
                p.kind.name(),
                fmt::ellipsize(p.label.as_deref().unwrap_or("-"), 16),
                fmt::ellipsize(p.uuid.as_deref().unwrap_or("-"), 36),
                p.confidence,
                location(p)
            );
        }
    }
    println!(
        "Scanned {}{}{}",
        fmt::bytes(scan.bytes_scanned),
        if scan.unreadable_bytes > 0 {
            format!(
                " ({} unreadable, skipped)",
                fmt::bytes(scan.unreadable_bytes)
            )
        } else {
            String::new()
        },
        if scan.cancelled {
            " — stopped early"
        } else {
            ""
        }
    );
    Ok(ExitCode::SUCCESS)
}
