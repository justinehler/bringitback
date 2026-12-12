//! Malformed-input tests: mutated, truncated and random images must never panic, hang
//! or allocate without bound, and every stream they produce must conform.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::OnceLock;

use bib_fs::conformance::{Prng, TestDriverExt};
use common::{standard, Fixture, AIT, BMAP, BS, EXT0, IMAP, LOST_EXT, ORPHAN_PAGE};
use fs_jfs::JfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(standard)
}

/// Superblock, aggregate inode table, inode map, `dmap`, inode extents and the
/// orphaned directory page with the blocks after it.
const HOT: [(usize, usize); 7] = [
    (8 * BS, 512),
    (AIT * BS, 4 * BS),
    (IMAP * BS, 2 * BS),
    (BMAP * BS + 4 * BS, BS),
    (EXT0 * BS, 4 * BS),
    (LOST_EXT * BS, 4 * BS),
    (ORPHAN_PAGE * BS, BS + 17 * BS),
];

#[test]
fn mutated_metadata_never_panics() {
    let img = &fixture().image;
    let mut problems = JfsDriver.fuzz_regions(img, &HOT, 100, 0xC0FF_EE11, false);
    problems.extend(JfsDriver.fuzz_regions(img, &HOT, 10, 0xC0FF_EE12, true));
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture();
    let mut problems = Vec::new();
    for len in [9000usize, 0x8000 + 600, 0xB000 + 4096, 200_000] {
        problems.extend(JfsDriver.exercise_image(f.image[..len].to_vec(), true));
    }
    problems.extend(JfsDriver.truncate_and_fuzz(&f.image, 7, true));
    // Random bytes after the superblocks.
    let mut rng = Prng::new(7);
    let mut img = f.image.clone();
    rng.fill(&mut img[16 * BS..316 * BS]);
    problems.extend(JfsDriver.exercise_image(img, true));
    // Self-referencing directory pages and xtree loops.
    let mut img = f.image.clone();
    for blk in [49usize, 60, 61] {
        for k in 0..16 {
            let o = blk * BS + 32 + k * 16;
            img[o..o + 16].copy_from_slice(&f.image[blk * BS..blk * BS + 16]);
        }
    }
    problems.extend(JfsDriver.exercise_image(img, true));
    assert!(problems.is_empty(), "{problems:#?}");
}
