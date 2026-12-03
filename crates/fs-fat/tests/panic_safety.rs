//! Malformed-input tests: mutated, truncated and random images must never panic, and
//! whatever a scan of a damaged image returns must still satisfy the entry contract.

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};

use bib_fs::{FilesystemDriver, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::exfat::{ExFatImage, ExFatParams, Layout};
use common::fat::{FatImage, FatParams, Placement, ROOT};
use common::{device, pattern, Prng};
use fs_fat::FatDriver;

/// A small tree with live, deleted and nested entries; returns the image and the size of
/// its metadata-dense prefix.
fn fat_fixture(params: FatParams) -> (Vec<u8>, usize) {
    let mut b = FatImage::new(params);
    let cs = b.cs;
    let a = b.mkdir(ROOT, "Alpha Folder");
    let c = b.mkdir(a.dir(), "Child");
    b.add_file(c.dir(), "inner file.txt", &pattern(1, cs * 2 + 3));
    let d = b.add_file(a.dir(), "deleted long name.bin", &pattern(2, cs * 3));
    b.add_file(ROOT, "README.TXT", &pattern(3, 100));
    let free: Vec<u32> = (2..b.cluster_count + 2)
        .filter(|&x| b.is_free(x))
        .take(6)
        .collect();
    b.add_file_at(
        ROOT,
        "frag.dat",
        &pattern(4, cs * 3),
        &Placement::At(vec![free[5], free[0], free[3]]),
    );
    let old = b.mkdir(ROOT, "Gone");
    b.add_file(old.dir(), "was here.jpg", &pattern(5, cs * 2));
    b.delete(&d);
    b.delete(&old);
    let dense = b.data_offset + 64 * cs;
    (b.finish(), dense)
}

fn exfat_fixture() -> (Vec<u8>, usize) {
    let mut b = ExFatImage::new(ExFatParams {
        total_sectors: 8 * 2048,
        spc_shift: 1,
        ..ExFatParams::default()
    });
    let cs = b.cs;
    let a = b.mkdir(ROOT, "Ordner Ä", 1);
    let c = b.mkdir(a.dir(), "sub", 1);
    b.add_file(c.dir(), "clip.mp4", &pattern(6, cs * 3 + 1));
    let base = b.cluster_count / 2;
    let f = b.add_file_layout(
        ROOT,
        "chain.bin",
        &pattern(7, cs * 3),
        &Layout::Chained(vec![base + 4, base, base + 2]),
    );
    let g = b.mkdir(ROOT, "Deleted Dir", 1);
    b.add_file(g.dir(), "x.txt", &pattern(8, 10));
    b.delete(&f);
    b.delete(&g);
    let dense = b.heap_offset + 32 * cs;
    (b.finish(), dense)
}

/// Exercises every driver entry point; errors are fine, panics are not.
fn exercise(img: Vec<u8>) -> usize {
    let driver = FatDriver::new();
    let _ = driver.probe(&MemoryBlockDevice::new(img.clone()));
    let Ok(fs) = driver.open(device(img)) else {
        return 0;
    };
    let _ = fs.info();
    let _ = fs.allocation_bitmap();
    let mut found = 0;
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let mut entries = Vec::new();
        let r = fs.scan(&ScanOptions::new(mode), &mut |ev| {
            if let bib_fs::ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        });
        if r.is_ok() {
            let problems = bib_fs::conformance::check_entries(&entries);
            assert!(problems.is_empty(), "{problems:#?}");
            common::assert_parents_first(&entries);
        }
        for e in entries.iter().take(200) {
            let mut buf = vec![0u8; 4096];
            let _ = fs.read_entry_at(e, 0, &mut buf);
            let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
        }
        found += entries.len();
    }
    let mut raw = [0u8; 64];
    let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
    found
}

/// `FS_FAT_FUZZ_SCALE=<n>` multiplies the rounds (and varies the seed) for longer runs.
fn fuzz(name: &str, img: &[u8], dense: usize, rounds: usize, seed: u64) {
    let scale: u64 = std::env::var("FS_FAT_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1);
    let rounds = rounds * scale as usize;
    let mut rng = Prng(seed ^ scale.wrapping_mul(0x9E37_79B9));
    assert!(
        exercise(img.to_vec()) > 0,
        "{name}: pristine image finds nothing"
    );
    for round in 0..rounds {
        let mut m = img.to_vec();
        match round % 4 {
            0 => {
                // Byte flips in the metadata-dense prefix.
                for _ in 0..1 + rng.below(24) {
                    let at = rng.below(dense.min(m.len()) as u64) as usize;
                    m[at] = rng.next() as u8;
                }
            }
            1 => {
                // Whole 32-byte slots replaced with random or 0xFF / 0xE5 patterns.
                for _ in 0..1 + rng.below(8) {
                    let at = (rng.below(dense.min(m.len()) as u64) as usize) & !31;
                    let fill = rng.next();
                    for (k, b) in m[at..(at + 32).min(img.len())].iter_mut().enumerate() {
                        *b = match fill % 3 {
                            0 => (fill >> (k % 8)) as u8,
                            1 => 0xFF,
                            _ => 0xE5,
                        };
                    }
                }
            }
            2 => {
                // Truncation.
                let len = rng.below(m.len() as u64) as usize;
                m.truncate(len);
            }
            _ => {
                // Boot sector field corruption.
                for _ in 0..1 + rng.below(4) {
                    let at = 11 + rng.below(100) as usize;
                    if at < m.len() {
                        m[at] = rng.next() as u8;
                    }
                }
            }
        }
        let r = catch_unwind(AssertUnwindSafe(|| exercise(m)));
        assert!(r.is_ok(), "{name}: round {round} panicked");
    }
}

#[test]
fn fat12_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat12());
    fuzz("fat12", &img, dense, 160, 0x1234_5678);
}

#[test]
fn fat16_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat16());
    fuzz("fat16", &img, dense, 80, 0xDEAD_BEEF);
}

#[test]
fn fat32_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat32());
    fuzz("fat32", &img, dense, 24, 0xF00D_F00D);
}

#[test]
fn exfat_mutations() {
    let (img, dense) = exfat_fixture();
    fuzz("exfat", &img, dense, 120, 0xABCD_EF01);
}

#[test]
fn random_and_tiny_devices() {
    let mut rng = Prng(42);
    for size in [0usize, 1, 100, 511, 512, 1024, 4096, 65_536, 1 << 20] {
        for pattern_kind in 0..3 {
            let mut img: Vec<u8> = (0..size)
                .map(|i| match pattern_kind {
                    0 => 0,
                    1 => (i % 253) as u8,
                    _ => rng.next() as u8,
                })
                .collect();
            // Random data behind a plausible boot sector.
            if size >= 512 && pattern_kind == 2 {
                let (fat, _) = fat_fixture(FatParams::fat12());
                img[..512].copy_from_slice(&fat[..512]);
            }
            let r = catch_unwind(AssertUnwindSafe(|| exercise(img)));
            assert!(r.is_ok(), "size {size} pattern {pattern_kind} panicked");
        }
    }
    let results = bib_fs::conformance::probe_garbage(&FatDriver::new());
    assert!(results.iter().all(|&r| !r));
}
