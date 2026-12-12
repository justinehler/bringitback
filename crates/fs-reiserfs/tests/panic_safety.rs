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
use common::{
    reused_ids, Fixture, Format, BS, JOURNAL_LEAF, ORPHAN_A, ORPHAN_B, REUSED_NEW, REUSED_OLD,
    STALE_LIVE,
};
use fs_reiserfs::ReiserDriver;

fn fixture(f: Format) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match f {
        Format::V36 => A.get_or_init(|| reused_ids(Format::V36)),
        Format::V35 => B.get_or_init(|| reused_ids(Format::V35)),
    }
}

#[test]
fn mutated_metadata_never_panics() {
    for fmt in [Format::V36, Format::V35] {
        let img = &fixture(fmt).image;
        let sb = if fmt == Format::V36 { 65_536 } else { 8192 };
        // Superblock, bitmap, the live tree, orphaned leaves (two generations of one
        // object among them) and the journal copy.
        let hot = [
            (sb, 204),
            (sb + BS, BS),
            (100 * BS, 3 * BS),
            (ORPHAN_A * BS, BS),
            (ORPHAN_B * BS, BS),
            (JOURNAL_LEAF * BS, BS),
            (REUSED_OLD * BS, BS),
            (REUSED_NEW * BS, BS),
            (STALE_LIVE * BS, BS),
        ];
        let seed = 0xBEEF_0000 + sb as u64;
        let mut problems = ReiserDriver.fuzz_regions(img, &hot, 80, seed, false);
        problems.extend(ReiserDriver.fuzz_regions(img, &hot, 20, seed + 1, true));
        assert!(problems.is_empty(), "{fmt:?}: {problems:#?}");
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture(Format::V36);
    let mut problems = Vec::new();
    for len in [9000usize, 65_536 + 300, 70 * BS, 101 * BS + 100] {
        problems.extend(ReiserDriver.exercise_image(f.image[..len].to_vec(), true));
    }
    problems.extend(ReiserDriver.truncate_and_fuzz(&f.image, 11, true));
    let mut rng = Prng::new(11);
    let mut img = f.image.clone();
    rng.fill(&mut img[18 * BS..418 * BS]);
    problems.extend(ReiserDriver.exercise_image(img, true));
    // Internal node pointing at itself and at the superblock.
    let mut img = f.image.clone();
    let dc = 100 * BS + 24 + 16;
    img[dc..dc + 4].copy_from_slice(&100u32.to_le_bytes());
    img[dc + 8..dc + 12].copy_from_slice(&16u32.to_le_bytes());
    problems.extend(ReiserDriver.exercise_image(img, true));
    assert!(problems.is_empty(), "{problems:#?}");
}
