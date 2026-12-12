//! Malformed-input tests: mutated (and re-checksummed), truncated and random images
//! must never panic, hang or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::OnceLock;

use bib_fs::conformance::{self, Prng, TestDriverExt, TestMountedExt};
use bib_fs::{ScanMode, ScanOptions};
use common::{standard, Fixture, BPS, BS, CP_ADDR, MAIN_ADDR, NAT_ADDR, SIT_ADDR};
use fs_f2fs::sb::checksum;
use fs_f2fs::F2fsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(standard)
}

/// Superblocks, checkpoint packs, SIT, NAT and the start of the main area (node and
/// dentry blocks), as byte ranges.
fn hot_regions() -> Vec<(usize, usize)> {
    [
        (0, 2),
        (CP_ADDR, 8),
        (CP_ADDR + BPS, 8),
        (SIT_ADDR, 1),
        (NAT_ADDR, BPS + 1),
        (MAIN_ADDR, 64),
    ]
    .iter()
    .map(|&(blk, n)| (blk as usize * BS, n as usize * BS))
    .collect()
}

/// Re-seals both superblock copies and the header / footer blocks of both checkpoint
/// packs, so mutations reach the parsers behind the checksums.
fn reseal(img: &mut [u8]) {
    for base in [1024usize, BS + 1024] {
        if img.len() < base + 3072 {
            return;
        }
        let crc = checksum(&img[base..base + 3068]);
        img[base + 3068..base + 3072].copy_from_slice(&crc.to_le_bytes());
    }
    for pack in 0..2u32 {
        let start = (CP_ADDR + pack * BPS) as usize * BS;
        if img.len() < start + BPS as usize * BS {
            return;
        }
        let total = u32::from_le_bytes(img[start + 136..start + 140].try_into().unwrap());
        for blk in [0, total.saturating_sub(1).min(BPS - 1)] {
            let o = start + blk as usize * BS;
            let crc = checksum(&img[o..o + 4092]);
            img[o + 4092..o + 4096].copy_from_slice(&crc.to_le_bytes());
        }
    }
}

#[test]
fn mutated_metadata_never_panics() {
    let f = fixture();
    let regions = hot_regions();
    let mut problems = conformance::fuzz_regions_with(
        &F2fsDriver,
        &f.image,
        &regions,
        24,
        0x1234_5678,
        false,
        &reseal,
    );
    problems.extend(conformance::fuzz_regions_with(
        &F2fsDriver,
        &f.image,
        &regions,
        8,
        0x9ABC_DEF1,
        true,
        &reseal,
    ));
    problems.extend(F2fsDriver.fuzz_regions(&f.image, &regions, 8, 77, true));
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn damaged_history_points_never_panic() {
    let f = fixture();
    let regions = hot_regions();
    let mut rng = Prng::new(0xC0FF_EE00);
    for round in 0..16 {
        let mut img = f.image.clone();
        for _ in 0..1 + rng.below(16) {
            let (o, l) = regions[rng.index(regions.len())];
            img[o + rng.index(l)] = rng.next() as u8;
        }
        if round % 2 == 0 {
            reseal(&mut img);
        }
        let Ok(fs) = F2fsDriver.open_image(img) else {
            continue;
        };
        for h in fs.history_points().unwrap_or_default() {
            let mut opts = ScanOptions::new(ScanMode::FastOnly);
            opts.history_id = Some(h.id);
            let out = fs.scan_latest(&opts);
            let problems = conformance::check_stream_events(&out.events);
            assert!(problems.is_empty(), "round {round}: {problems:#?}");
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture();
    let mut problems = F2fsDriver.truncate_and_fuzz(&f.image, 42, true);
    for len in [CP_ADDR as usize * BS + 4096, MAIN_ADDR as usize * BS + 8192] {
        problems.extend(F2fsDriver.exercise_image(f.image[..len].to_vec(), true));
    }
    // Valid superblocks, random everything else.
    let mut img = f.image[..(MAIN_ADDR as usize + 64) * BS].to_vec();
    Prng::new(42).fill(&mut img[3 * BS..]);
    problems.extend(F2fsDriver.exercise_image(img, true));
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(conformance::probe_garbage(&F2fsDriver).iter().all(|m| !m));
}
