//! Malformed-input and streaming-contract tests through the shared conformance kit:
//! mutated, truncated and random NTFS images must never panic or break the scan event
//! contract, and the orphaned-record sweep must not depend on how the engine chunks the
//! device.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;

use bib_fs::conformance::{
    assert_sweep_chunk_invariance, probe_garbage, SweepCheck, TestDriverExt, TestMountedExt,
};
use bib_fs::{FilesystemDriver, ScanMode, ScanOptions};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::layout::*;
use common::*;
use fs_ntfs::NtfsDriver;

fn assert_clean(what: &str, problems: Vec<String>) {
    assert!(problems.is_empty(), "{what}: {problems:#?}");
}

/// Boot sector, both MFT fragments, `$Bitmap`, `$UsnJrnl` and the backup boot sector.
fn metadata_regions(len: usize) -> Vec<(usize, usize)> {
    vec![
        (0, CS),
        (MFT_A_LCN as usize * CS, 16 * RS),
        (BITMAP_LCN as usize * CS, 2 * CS),
        (MFT_B_LCN as usize * CS, 48 * RS),
        (len - 512, 512),
    ]
}

#[test]
fn pristine_images_conform() {
    assert_clean(
        "standard",
        NtfsDriver.exercise_image(standard_volume(), true),
    );
    assert_clean(
        "quick format",
        NtfsDriver.exercise_image(quick_formatted_volume(), true),
    );
}

#[test]
fn metadata_mutations_never_panic() {
    let img = standard_volume();
    let regions = metadata_regions(img.len());
    assert_clean(
        "fast",
        NtfsDriver.fuzz_regions(&img, &regions, 64, 0x4E54_4653, false),
    );
    assert_clean(
        "deep",
        NtfsDriver.fuzz_regions(&img, &regions, 12, 0x5EED_0002, true),
    );
}

#[test]
fn truncated_images_never_panic() {
    assert_clean(
        "truncate",
        NtfsDriver.truncate_and_fuzz(&standard_volume(), 0x7A12, true),
    );
}

#[test]
fn garbage_is_never_ntfs() {
    assert!(probe_garbage(&NtfsDriver).iter().all(|&r| !r));
}

#[test]
fn orphan_sweep_does_not_depend_on_chunking() {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(quick_formatted_volume()));
    let fs = NtfsDriver.open(Arc::clone(&dev)).unwrap();
    // Not vacuous: the deep scan finds the old tree in records outside the new MFT.
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::FullWithCarve));
    assert!(out.result.is_ok());
    assert!(out
        .entries
        .iter()
        .any(|e| e.path == "/Documents/big.bin" && e.deleted));
    assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &SweepCheck::default());
}

#[test]
fn copies_of_a_swept_record_share_one_entry() {
    // A second copy of the old MFT's second fragment elsewhere on the device (as a
    // defragmenter or an old backup leaves behind): every record turns up twice.
    let mut img = quick_formatted_volume();
    let from = MFT_B_LCN as usize * CS;
    let to = 900 * CS;
    let copy = img[from..from + 48 * RS].to_vec();
    img[to..to + copy.len()].copy_from_slice(&copy);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let fs = NtfsDriver.open(Arc::clone(&dev)).unwrap();
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::FullWithCarve));
    assert!(out.result.is_ok());
    let names: Vec<&str> = out
        .entries
        .iter()
        .filter(|e| e.path.starts_with("/Documents/big"))
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(names, ["/Documents/big.bin"], "{names:?}");
    assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &SweepCheck::default());
}
