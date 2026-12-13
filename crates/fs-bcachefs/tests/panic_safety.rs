//! Malformed-input tests: mutated, truncated and random images must never panic, hang
//! or allocate without bound, and every scan must stream conforming events.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use bib_fs::conformance::{Prng, TestDriverExt};
use common::{build, Variant, BUCKET, NODE, ORPHAN_BUCKET};
use fs_bcachefs::BcachefsDriver;

#[test]
fn mutated_metadata_never_panics() {
    for v in [Variant::Clean, Variant::Unclean, Variant::Subvolumes] {
        let f = build(v);
        let regions = [
            (3584, 512 + 1200),
            (3 * BUCKET, 8192),
            (5 * BUCKET, 2 * NODE),
            (5 * BUCKET + 2 * NODE, 2 * NODE),
            (5 * BUCKET + 4 * NODE, 3 * NODE),
            (ORPHAN_BUCKET * BUCKET, 3 * NODE),
        ];
        let seed = 0xBCAC_0000 + v as u64;
        let mut problems = BcachefsDriver.fuzz_regions(&f.image, &regions, 80, seed, false);
        problems.extend(BcachefsDriver.fuzz_regions(&f.image, &regions, 16, seed ^ 1, true));
        assert!(problems.is_empty(), "{v:?}: {problems:#?}");
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = build(Variant::Clean);
    let mut problems = BcachefsDriver.truncate_and_fuzz(&f.image, 5, true);
    let mut rng = Prng::new(5);
    let mut img = f.image.clone();
    rng.fill(&mut img[3 * BUCKET..23 * BUCKET]);
    problems.extend(BcachefsDriver.exercise_image(img, true));
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn mutated_encrypted_volumes_never_panic() {
    let f = build(Variant::Encrypted);
    let regions = [(5 * BUCKET, 7 * NODE), (3 * BUCKET, 8192)];
    // Locked: nothing past the superblock is parsed; still no panics.
    let problems = BcachefsDriver.fuzz_regions(&f.image, &regions, 12, 0xE7C, false);
    assert!(problems.is_empty(), "{problems:#?}");
}
