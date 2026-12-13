//! Malformed-input and streaming-contract tests through the shared conformance kit:
//! mutated, truncated and random FAT and exFAT images must never panic or break the
//! scan event contract, and the orphan sweep must not depend on how the engine chunks
//! the device.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;

use bib_fs::conformance::{
    assert_sweep_chunk_invariance, probe_garbage, SweepCheck, TestDriverExt, TestMountedExt,
};
use bib_fs::{FilesystemDriver, ScanMode, ScanOptions};
use bib_io::BlockDevice;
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

fn assert_clean(what: &str, problems: Vec<String>) {
    assert!(problems.is_empty(), "{what}: {problems:#?}");
}

/// Mutates the metadata-dense prefix and the boot sector fields `rounds` times (fast
/// scans, plus a deep scan every fourth round), then truncates and fuzzes the whole
/// image. `FS_FAT_FUZZ_SCALE=<n>` multiplies the rounds (and varies the seed) for
/// longer runs.
fn fuzz(name: &str, img: &[u8], dense: usize, rounds: usize, seed: u64) {
    let scale: u64 = std::env::var("FS_FAT_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1);
    let rounds = rounds * scale as usize;
    let seed = seed ^ scale.wrapping_mul(0x9E37_79B9);
    let d = FatDriver::new();
    assert_clean(name, d.exercise_image(img.to_vec(), true));
    let fs = d.open_image(img.to_vec()).unwrap();
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    assert!(
        !out.entries.is_empty(),
        "{name}: pristine image finds nothing"
    );
    let regions = [(0, dense), (11, 100)];
    assert_clean(name, d.fuzz_regions(img, &regions, rounds, seed, false));
    assert_clean(
        name,
        d.fuzz_regions(img, &regions, rounds / 4, seed ^ 1, true),
    );
    assert_clean(name, d.truncate_and_fuzz(img, seed, true));
}

#[test]
fn fat12_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat12());
    fuzz("fat12", &img, dense, 120, 0x1234_5678);
}

#[test]
fn fat16_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat16());
    fuzz("fat16", &img, dense, 60, 0xDEAD_BEEF);
}

#[test]
fn fat32_mutations() {
    let (img, dense) = fat_fixture(FatParams::fat32());
    fuzz("fat32", &img, dense, 24, 0xF00D_F00D);
}

#[test]
fn exfat_mutations() {
    let (img, dense) = exfat_fixture();
    fuzz("exfat", &img, dense, 80, 0xABCD_EF01);
}

#[test]
fn random_and_tiny_devices() {
    let d = FatDriver::new();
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
            assert_clean(
                &format!("size {size} pattern {pattern_kind}"),
                d.exercise_image(img, true),
            );
        }
    }
    assert!(probe_garbage(&d).iter().all(|&r| !r));
}

/// A camera-like tree, quick-formatted over: only the orphan sweep finds it.
fn quick_formatted(params: FatParams) -> Vec<u8> {
    let mut b = FatImage::new(params);
    let cs = b.cs;
    let dcim = b.mkdir(ROOT, "DCIM");
    let cam = b.mkdir(dcim.dir(), "100CANON");
    for i in 0..5u64 {
        b.add_file(
            cam.dir(),
            &format!("IMG_{:04}.JPG", 100 + i),
            &pattern(100 + i, cs * (1 + i as usize) + 17),
        );
    }
    let docs = b.mkdir(ROOT, "My Documents");
    b.add_file(docs.dir(), "Letter.odt", &pattern(200, 3 * cs));
    b.quick_format(0x0000_0042);
    b.add_file(ROOT, "NEW.TXT", b"new");
    b.finish()
}

fn assert_sweep_invariant(img: Vec<u8>) {
    let dev: Arc<dyn BlockDevice> = device(img);
    let fs = FatDriver::new().open(Arc::clone(&dev)).unwrap();
    // Not vacuous: the deep scan finds the old tree in free space.
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    assert!(out.result.is_ok());
    assert!(
        out.entries
            .iter()
            .any(|e| e.path.ends_with("/IMG_0102.JPG") && e.deleted),
        "{:#?}",
        out.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &SweepCheck::default());
}

#[test]
fn fat_orphan_sweep_does_not_depend_on_chunking() {
    assert_sweep_invariant(quick_formatted(FatParams::fat16()));
    assert_sweep_invariant(quick_formatted(FatParams::fat32()));
}

#[test]
fn exfat_orphan_sweep_does_not_depend_on_chunking() {
    let mut b = ExFatImage::new(ExFatParams::default());
    let cs = b.cs;
    let dcim = b.mkdir(ROOT, "DCIM", 1);
    let cam = b.mkdir(dcim.dir(), "100CANON", 1);
    for i in 0..3u64 {
        b.add_file(
            cam.dir(),
            &format!("IMG_{:04}.JPG", 100 + i),
            &pattern(40 + i, cs * 3 + 11),
        );
    }
    b.quick_format(0x1111_2222);
    assert_sweep_invariant(b.finish());
}
