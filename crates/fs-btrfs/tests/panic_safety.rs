//! Malformed-input tests: mutated, re-checksummed, truncated and random images must
//! never panic, hang or allocate without bound, and every scan must stream conforming
//! events (see [`bib_fs::conformance`]).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use bib_fs::conformance::{self, Prng, TestDriverExt};
use bib_fs::{ScanMode, ScanOptions};
use common::{standard, Fixture, META_PHYS, NODESIZE};
use fs_btrfs::checksum::CsumType;
use fs_btrfs::BtrfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| standard(CsumType::Crc32c))
}

const SB: usize = 0x1_0000;
const SB_MIRROR: usize = 0x400_0000;

/// Physical offsets of the tree blocks written in the first metadata copy.
fn metadata_blocks(img: &[u8]) -> Vec<usize> {
    let ns = NODESIZE as usize;
    let start = META_PHYS[0] as usize;
    (0..(8 << 20) / ns)
        .map(|i| start + i * ns)
        .filter(|&o| img[o + 0x20..o + 0x30] == *b"BringItBackBtrfs")
        .collect()
}

/// History-point scans (not covered by [`conformance::exercise_image`]).
fn history_scans(image: Vec<u8>) {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let Ok(fs) = BtrfsDriver.open_image(image) else {
            return;
        };
        for p in fs.history_points().unwrap_or_default().iter().take(3) {
            let mut opts = ScanOptions::new(ScanMode::FastOnly);
            opts.history_id = Some(p.id.clone());
            let _ = fs.scan(&opts, &mut |_| {});
        }
    }));
    assert!(r.is_ok(), "history scan panicked");
}

fn assert_clean(problems: Vec<String>) {
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn garbage_probes() {
    let r = conformance::probe_garbage(&BtrfsDriver);
    assert!(r.iter().all(|&x| !x));
    for len in [0usize, 1, 4096, 0x1_0000, 0x1_0000 + 100, 0x1_1000] {
        assert_clean(BtrfsDriver.exercise_image(vec![0u8; len], true));
    }
}

#[test]
fn truncated_images() {
    let f = fixture();
    for len in [
        0x1_1000usize,
        1 << 20,
        5 << 20,
        6 << 20,
        14 << 20,
        22 << 20,
        40 << 20,
    ] {
        let deep = len <= 6 << 20;
        assert_clean(BtrfsDriver.exercise_image(f.image[..len].to_vec(), deep));
    }
}

#[test]
fn random_byte_flips_in_metadata() {
    let f = fixture();
    let regions = [
        (SB, 4096),
        (1 << 20, 1 << 16),
        (META_PHYS[0] as usize, 1 << 20),
        (META_PHYS[1] as usize, 1 << 20),
    ];
    assert_clean(BtrfsDriver.fuzz_regions(&f.image, &regions, 36, 0x5EED_0001, false));
    assert_clean(BtrfsDriver.fuzz_regions(&f.image, &regions, 4, 0x5EED_0002, true));
}

#[test]
fn rechecksummed_tree_block_mutations() {
    let f = fixture();
    let blocks = metadata_blocks(&f.image);
    assert!(blocks.len() > 20);
    let ns = NODESIZE as usize;
    // Bias towards the header and the item / key-pointer array of every block.
    let regions: Vec<(usize, usize)> = blocks
        .iter()
        .flat_map(|&b| [(b + 0x30, 0x40), (b + 101, 25 * 40), (b + 32, ns - 32)])
        .collect();
    // Re-checksum every block and copy it to the DUP mirror, so the damage reaches
    // the parsers and the mirror cannot mask it.
    let fixup = |img: &mut [u8]| {
        for &b in &blocks {
            common::set_block_checksum(CsumType::Crc32c, &mut img[b..b + ns]);
            let copy = img[b..b + ns].to_vec();
            let other = b - META_PHYS[0] as usize + META_PHYS[1] as usize;
            img[other..other + ns].copy_from_slice(&copy);
        }
    };
    let problems = conformance::fuzz_regions_with(
        &BtrfsDriver,
        &f.image,
        &regions,
        100,
        0xB10C_5EED,
        false,
        &fixup,
    );
    assert_clean(problems);
    let problems = conformance::fuzz_regions_with(
        &BtrfsDriver,
        &f.image,
        &regions,
        6,
        0xB10C_5EEE,
        true,
        &fixup,
    );
    assert_clean(problems);
    let mut rng = Prng::new(9);
    for _ in 0..8 {
        let mut img = f.image.clone();
        let b = blocks[rng.index(blocks.len())];
        rng.fill(&mut img[b + 0x30..b + 0x60]);
        fixup(&mut img);
        history_scans(img);
    }
}

#[test]
fn rechecksummed_superblock_mutations() {
    let f = fixture();
    let regions = [
        (SB + 0x48, 0x80),
        (SB + 0x32b, 200),
        (SB + 0xb2b, 4 * 168),
        (SB + 32, 4096 - 32),
    ];
    // Re-checksum the primary and kill the mirror so the mutated primary is what
    // gets mounted.
    let fixup = |img: &mut [u8]| {
        common::set_block_checksum(CsumType::Crc32c, &mut img[SB..SB + 4096]);
        img[SB_MIRROR..SB_MIRROR + 4096].fill(0);
    };
    let problems =
        conformance::fuzz_regions_with(&BtrfsDriver, &f.image, &regions, 54, 0x50FE, false, &fixup);
    assert_clean(problems);
    let problems =
        conformance::fuzz_regions_with(&BtrfsDriver, &f.image, &regions, 4, 0x50FF, true, &fixup);
    assert_clean(problems);
}

#[test]
fn random_devices_with_valid_superblock() {
    // A valid superblock in front of pseudo-random garbage.
    let f = fixture();
    let mut rng = Prng::new(0xDEAD_BEEF);
    for _ in 0..3 {
        let mut img = rng.bytes(24 << 20);
        img[SB..SB + 4096].copy_from_slice(&f.image[SB..SB + 4096]);
        history_scans(img.clone());
        assert_clean(BtrfsDriver.exercise_image(img, true));
    }
}
