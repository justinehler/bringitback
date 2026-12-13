//! Malformed-input and streaming-contract tests through the shared conformance kit:
//! mutated, truncated and random HFS+ images must never panic or break the scan event
//! contract, and the fused free-space sweep must not depend on how the engine chunks
//! the device.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;

use bib_fs::conformance::{
    assert_sweep_chunk_invariance, probe_garbage, SweepCheck, TestDriverExt, TestMountedExt,
};
use bib_fs::{BlockDevice, FilesystemDriver, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::*;
use fs_hfsplus::HfsPlusDriver;

/// A small journaled volume with nested, compressed, fragmented and deleted items.
fn fixture() -> Vec<u8> {
    let mut v = Vol::new(512, "Panic");
    v.journal = true;
    v.trace = Trace::Journal;
    let d = v.folder(2, "Docs");
    for i in 0..12 {
        v.file(d, &format!("f{i}"), &noise(i, 2000));
    }
    v.compressed(d, "inline.txt", b"compress me compress me compress me", 3);
    v.compressed(d, "chunks.bin", &noise(7, 3).repeat(30_000), 8);
    v.fragmented(2, "frag.bin", &noise(9, 6 * 4096), false);
    let g = v.folder(2, "Gone");
    v.file(g, "lost.txt", b"lost text");
    v.delete(g);
    v.finish()
}

/// The previous volume's tree, quick-formatted over: everything old is only found by
/// the free-space sweep.
fn quick_formatted() -> Vec<u8> {
    let mut old = Vol::new(1024, "Old");
    let photos = old.folder(2, "Photos");
    let nested = old.folder(photos, "Trip");
    old.file(nested, "pic.jpg", &noise(10, 20_000));
    old.file(2, "notes.txt", b"old notes");
    let mut v = Vol::format_over(old.finish(), 1024, "New", 600);
    v.file(2, "new.txt", b"new data");
    v.finish()
}

fn assert_clean(what: &str, problems: Vec<String>) {
    assert!(problems.is_empty(), "{what}: {problems:#?}");
}

#[test]
fn pristine_images_conform() {
    let d = HfsPlusDriver::new();
    assert_clean("fixture", d.exercise_image(fixture(), true));
    assert_clean("quick format", d.exercise_image(quick_formatted(), true));
}

#[test]
fn metadata_mutations_never_panic() {
    let d = HfsPlusDriver::new();
    let img = fixture();
    // Volume headers, special files and journal live in the first ~180 blocks; the
    // alternate header at the end.
    let regions = [(0, 180 * 4096), (img.len() - 4096, 4096)];
    assert_clean(
        "fast",
        d.fuzz_regions(&img, &regions, 48, 0x4846_5321, false),
    );
    assert_clean(
        "deep",
        d.fuzz_regions(&img, &regions, 12, 0x5EED_0001, true),
    );
}

#[test]
fn truncated_images_never_panic() {
    let d = HfsPlusDriver::new();
    assert_clean("truncate", d.truncate_and_fuzz(&fixture(), 0x7A11, true));
}

#[test]
fn garbage_is_never_hfs() {
    assert!(probe_garbage(&HfsPlusDriver::new()).iter().all(|&r| !r));
}

#[test]
fn free_space_sweep_does_not_depend_on_chunking() {
    let img = quick_formatted();
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let fs = HfsPlusDriver::new().open(Arc::clone(&dev)).unwrap();
    // Not vacuous: the deep scan recovers the old tree from free space.
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::FullWithCarve));
    assert!(out.result.is_ok());
    assert!(out
        .entries
        .iter()
        .any(|e| e.path == "/Photos/Trip/pic.jpg" && e.deleted));
    assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &SweepCheck::default());
}
