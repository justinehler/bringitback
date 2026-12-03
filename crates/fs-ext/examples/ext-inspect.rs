//! Minimal read-only inspector:
//! `cargo run -p fs-ext --example ext-inspect -- IMAGE [fast|deep] [HISTORY_ID]`.
//!
//! Prints the probe result, history points, scan warnings and every entry found
//! (`L` live, `D` deleted) with its source and recovery health.

use std::sync::Arc;

use bib_fs::{FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::{BlockDevice, FileBlockDevice};
use fs_ext::ExtDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let image = args
        .next()
        .ok_or("usage: ext-inspect IMAGE [fast|deep] [HISTORY_ID]")?;
    let mode = match args.next().as_deref() {
        Some("deep") => ScanMode::DeepMetadata,
        _ => ScanMode::FastOnly,
    };
    let history_id = args.next();
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&image)?);
    let probe = ExtDriver
        .probe(dev.as_ref())
        .ok_or("not an ext2/3/4 filesystem")?;
    println!(
        "{} ({:?}) label {:?} uuid {:?}, block size {}, {} bytes",
        probe.kind, probe.confidence, probe.label, probe.uuid, probe.block_size, probe.total_bytes
    );
    let fs = ExtDriver.open(dev)?;
    for p in fs.history_points()? {
        println!("history {:<20} {:?} {}", p.id, p.kind, p.label);
    }
    let opts = ScanOptions {
        history_id,
        ..ScanOptions::new(mode)
    };
    fs.scan(&opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(batch) => {
            for e in batch {
                println!(
                    "{} {:>10} {:<16} {:<28} {}",
                    if e.deleted { 'D' } else { 'L' },
                    e.size,
                    format!("{:?}", e.source),
                    format!("{:?}", e.health),
                    e.path
                );
            }
        }
        ScanEvent::Warning(w) => println!("warning: {w}"),
        ScanEvent::PhaseChanged { phase } => println!("== {phase}"),
        _ => {}
    })?;
    Ok(())
}
