//! Prints what the XFS driver finds on an image:
//! `cargo run -p fs-xfs --example xfs-inspect -- <image> [fast|deep|full]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bib_fs::{BlockDevice, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::FileBlockDevice;
use fs_xfs::XfsDriver;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .expect("usage: xfs-inspect <image> [fast|deep|full]");
    let mode = match args.next().as_deref() {
        Some("deep") => ScanMode::DeepMetadata,
        Some("full") => ScanMode::FullWithCarve,
        _ => ScanMode::FastOnly,
    };
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&path).expect("open image"));
    match XfsDriver.probe(dev.as_ref()) {
        Some(p) => println!("probe: {}", serde_json::to_string_pretty(&p).unwrap()),
        None => {
            println!("not XFS");
            return;
        }
    }
    let fs = XfsDriver.open(dev).expect("open");
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => println!("warning: {w}"),
        ScanEvent::PhaseChanged { phase } => println!("phase: {phase}"),
        _ => {}
    })
    .expect("scan");
    for e in &entries {
        println!(
            "{:>12} {:?} {:<9?} {:>10} {:?} {:?} {}",
            e.id,
            e.source,
            e.kind,
            e.size,
            e.health,
            e.extents.len(),
            e.path
        );
    }
    let problems = bib_fs::conformance::check_entries(&entries);
    println!(
        "{} entries, {} conformance problems",
        entries.len(),
        problems.len()
    );
    for p in problems.iter().take(20) {
        println!("  {p}");
    }
}
