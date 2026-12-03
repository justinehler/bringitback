//! Prints what the Btrfs driver finds in an image:
//! `cargo run -p fs-btrfs --example btrfs-inspect -- IMAGE [fast|deep|full] [HISTORY_ID]`.

use std::sync::Arc;

use bib_fs::{BlockDevice, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::FileBlockDevice;
use fs_btrfs::BtrfsDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .ok_or("usage: btrfs-inspect IMAGE [fast|deep|full] [HISTORY_ID]")?;
    let mode = match args.get(2).map(String::as_str) {
        Some("deep") => ScanMode::DeepMetadata,
        Some("full") => ScanMode::FullWithCarve,
        _ => ScanMode::FastOnly,
    };
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(path)?);
    let driver = BtrfsDriver::new();
    println!("probe: {:?}", driver.probe(dev.as_ref()));
    let fs = driver.open(Arc::clone(&dev))?;
    println!(
        "info: {}",
        serde_json::to_string_pretty(&fs.info().details)?
    );
    for p in fs.history_points()? {
        println!(
            "history: {} {:?} {} seq={} ts={:?}",
            p.id, p.kind, p.label, p.sequence, p.timestamp
        );
    }
    let mut opts = ScanOptions::new(mode);
    opts.history_id = args.get(3).cloned();
    let mut entries = Vec::new();
    fs.scan(&opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => println!("warning: {w}"),
        ScanEvent::PhaseChanged { phase } => println!("phase: {phase}"),
        _ => {}
    })?;
    for e in &entries {
        let mut digest = String::new();
        if e.kind == bib_fs::EntryKind::File || e.kind == bib_fs::EntryKind::Symlink {
            let mut buf = vec![0u8; e.size.min(1 << 24) as usize];
            match fs.read_entry_at(e, 0, &mut buf) {
                Ok(n) => {
                    let h = buf[..n].iter().fold(0xcbf29ce484222325u64, |h, &b| {
                        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
                    });
                    digest = format!("read={n} fnv={h:016x}");
                }
                Err(err) => digest = format!("read error: {err}"),
            }
        }
        println!(
            "{:>20} {:?} {:?} {:?} size={} {} {}",
            e.id, e.kind, e.source, e.health, e.size, e.path, digest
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
    Ok(())
}
