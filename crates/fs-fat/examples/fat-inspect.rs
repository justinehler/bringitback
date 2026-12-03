//! Minimal read-only inspector:
//! `cargo run -p fs-fat --example fat-inspect -- IMAGE [fast|deep]`.
//!
//! Prints what the driver detected, then every entry found by a scan (live, deleted and
//! orphaned) with its size, source, recovery health and an FNV-1a hash of the content
//! that would be restored.

use std::sync::Arc;

use bib_fs::{EntryKind, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::FileBlockDevice;
use fs_fat::FatDriver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let image = args.next().ok_or("usage: fat-inspect IMAGE [fast|deep]")?;
    let mode = match args.next().as_deref() {
        Some("deep") => ScanMode::DeepMetadata,
        _ => ScanMode::FastOnly,
    };
    let dev = Arc::new(FileBlockDevice::open(&image)?);
    let driver = FatDriver::new();
    let probe = driver
        .probe(dev.as_ref())
        .ok_or("not a FAT or exFAT volume")?;
    println!(
        "{} ({:?}), label {:?}, serial {:?}",
        probe.kind, probe.confidence, probe.label, probe.uuid
    );
    let fs = driver.open(dev)?;
    println!("{}", serde_json::to_string_pretty(&fs.info().details)?);
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => println!("warning: {w}"),
        _ => {}
    })?;
    for e in &entries {
        if e.kind == EntryKind::Directory {
            println!(
                "{}/  {:?}{}",
                e.path,
                e.source,
                if e.deleted { " deleted" } else { "" }
            );
            continue;
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut buf = vec![0u8; 1 << 16];
        let mut off = 0u64;
        while off < e.size {
            let n = fs.read_entry_at(e, off, &mut buf)?;
            if n == 0 {
                break;
            }
            for &b in buf.iter().take(n) {
                hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
            off += n as u64;
        }
        println!(
            "{}  [{} bytes] {:?}{} {:?} fnv={hash:016x}",
            e.path,
            e.size,
            e.source,
            if e.deleted { " deleted" } else { "" },
            e.health
        );
    }
    Ok(())
}
