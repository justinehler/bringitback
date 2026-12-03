//! Prints what the HFS+ driver sees on an image: probe, history points and a scan.
//!
//! ```sh
//! cargo run -p fs-hfsplus --example hfs-inspect -- disk.img [fast|deep] [history-id]
//! ```

use std::sync::Arc;

use bib_fs::{FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::{BlockDevice, FileBlockDevice};
use fs_hfsplus::HfsPlusDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: hfs-inspect IMAGE [fast|deep] [history-id]")?;
    let mode = match args.next().as_deref() {
        Some("deep") => ScanMode::DeepMetadata,
        _ => ScanMode::FastOnly,
    };
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&path)?);
    let probe = HfsPlusDriver
        .probe(dev.as_ref())
        .ok_or("not an HFS+ volume")?;
    println!("{}", serde_json::to_string_pretty(&probe)?);
    let fs = HfsPlusDriver.open(dev)?;
    for p in fs.history_points()? {
        println!("history {} — {}", p.id, p.label);
    }
    let mut opts = ScanOptions::new(mode);
    opts.history_id = args.next();
    fs.scan(&opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            for e in b {
                println!(
                    "{:>12} {} {:?} {:?} {}",
                    e.size,
                    if e.deleted { "D" } else { " " },
                    e.source,
                    e.health,
                    e.path
                );
            }
        }
        ScanEvent::Warning(w) => eprintln!("warning: {w}"),
        ScanEvent::PhaseChanged { phase } => eprintln!("phase: {phase}"),
        _ => {}
    })?;
    Ok(())
}
