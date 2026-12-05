//! Shared helpers for fs-fat integration tests: deterministic image builders and a scan
//! harness.

#![allow(dead_code)]

pub mod exfat;
pub mod fat;

use std::sync::Arc;

use bib_fs::{BlockDevice, FilesystemDriver, FsEntry, MountedFs, ScanEvent, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use fs_fat::FatDriver;

/// Deterministic content: xorshift bytes seeded by `seed`.
pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A tiny deterministic PRNG.
pub struct Prng(pub u64);

impl Prng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

pub fn device(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

pub fn open(img: Vec<u8>) -> Box<dyn MountedFs> {
    FatDriver::new().open(device(img)).expect("open")
}

/// Everything one scan produced.
#[derive(Debug, Default)]
pub struct ScanOut {
    pub entries: Vec<FsEntry>,
    pub warnings: Vec<String>,
    pub phases: Vec<String>,
}

impl ScanOut {
    pub fn find(&self, path: &str) -> Option<&FsEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    pub fn get(&self, path: &str) -> &FsEntry {
        self.find(path).unwrap_or_else(|| {
            let mut paths: Vec<&str> = self.entries.iter().map(|e| e.path.as_str()).collect();
            paths.sort();
            panic!(
                "{path} not found; have {paths:#?}\nwarnings: {:#?}",
                self.warnings
            )
        })
    }

    pub fn deleted(&self, path: &str) -> &FsEntry {
        self.entries
            .iter()
            .find(|e| e.path == path && e.deleted)
            .unwrap_or_else(|| panic!("deleted {path} not found"))
    }
}

pub fn scan_with(fs: &dyn MountedFs, opts: &ScanOptions) -> ScanOut {
    let mut out = ScanOut::default();
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            assert!(!b.is_empty() && b.len() <= bib_fs::DEFAULT_BATCH_SIZE);
            out.entries.extend(b)
        }
        ScanEvent::Warning(w) => out.warnings.push(w),
        ScanEvent::PhaseChanged { phase } => out.phases.push(phase),
        _ => {}
    })
    .expect("scan");
    out.entries = last_versions(std::mem::take(&mut out.entries));
    out
}

/// Deep scans stream orphans incrementally and re-send an entry when its placement
/// improves (the engine upgrades it in place): keep each id's last version, ordered by
/// when it was last sent.
pub fn last_versions(log: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut last: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, e) in log.iter().enumerate() {
        last.insert(e.id, i);
    }
    log.into_iter()
        .enumerate()
        .filter(|(i, e)| last.get(&e.id) == Some(i))
        .map(|(_, e)| e)
        .collect()
}

pub fn scan(fs: &dyn MountedFs, mode: ScanMode) -> ScanOut {
    let out = scan_with(fs, &ScanOptions::new(mode));
    let problems = bib_fs::conformance::check_entries(&out.entries);
    assert!(problems.is_empty(), "conformance: {problems:#?}");
    assert_parents_first(&out.entries);
    out
}

/// Every entry's parent was emitted before it.
pub fn assert_parents_first(entries: &[FsEntry]) {
    let mut seen = std::collections::HashSet::new();
    for e in entries {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} emitted before its parent", e.path);
        }
        seen.insert(e.id);
    }
}

/// Reads a whole entry through the driver.
pub fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size as usize];
    let mut done = 0;
    while done < out.len() {
        let n = fs
            .read_entry_at(e, done as u64, &mut out[done..])
            .expect("read");
        assert!(n > 0, "short read of {}", e.path);
        done += n;
    }
    let mut tail = [0u8; 4];
    assert_eq!(fs.read_entry_at(e, e.size, &mut tail).unwrap(), 0);
    out
}

pub fn ratio(e: &FsEntry) -> f32 {
    e.health.ratio().unwrap_or(-1.0)
}
