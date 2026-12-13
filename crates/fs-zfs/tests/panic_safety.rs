//! Malformed-input tests: mutated, re-sealed, truncated and random images must never
//! panic, hang or allocate without bound, and every scan must stream conforming events
//! (see [`bib_fs::conformance`]).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use bib_fs::conformance::{Prng, TestDriverExt};
use bib_fs::{ScanEvent, ScanMode, ScanOptions};
use common::{build, Fixture, Options, Tag};
use fs_zfs::blkptr::VDEV_LABEL_START;
use fs_zfs::bytes::Endian;
use fs_zfs::checksum::{label_verifier, seal_embedded};
use fs_zfs::label::{self, LABEL_SIZE};
use fs_zfs::ZfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(Options::default()))
}

/// Metadata is stored uncompressed and unchecksummed, so every mutation reaches the
/// parsers instead of being rejected by a checksum.
fn fuzzable() -> &'static (Fixture, Vec<(usize, usize)>) {
    static F: OnceLock<(Fixture, Vec<(usize, usize)>)> = OnceLock::new();
    F.get_or_init(|| {
        let f = build(Options {
            fuzzable: true,
            ..Options::default()
        });
        // Metadata regions written by the last two txgs.
        let regions = f
            .allocs
            .iter()
            .copied()
            .filter(|(_, _, t)| matches!(t, Tag::Meta(_, txg) if *txg >= 6))
            .map(|(o, l, _)| ((VDEV_LABEL_START + o) as usize, l as usize))
            .collect();
        (f, regions)
    })
}

fn assert_clean(problems: Vec<String>) {
    assert!(problems.is_empty(), "{problems:#?}");
}

/// History-point scans (not covered by [`bib_fs::conformance::exercise_image`]).
fn history_scans(image: Vec<u8>) {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let Ok(fs) = ZfsDriver.open_image(image) else {
            return;
        };
        for p in fs.history_points().unwrap_or_default().iter().take(3) {
            let mut opts = ScanOptions::new(ScanMode::DeepMetadata);
            opts.history_id = Some(p.id.clone());
            let _ = fs.scan(&opts, &mut |_| {});
        }
    }));
    assert!(r.is_ok(), "history scan panicked");
}

#[test]
fn baseline_images_are_clean() {
    for img in [&fixture().image, &fuzzable().0.image] {
        // Both baselines must fully open, or the mutation tests below prove nothing.
        let fs = ZfsDriver.open_image(img.clone()).expect("baseline opens");
        let mut n = 0usize;
        fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                n += b.len();
            }
        })
        .expect("baseline scans");
        assert!(n > 140, "only {n} entries");
        assert_clean(ZfsDriver.exercise_image(img.clone(), true));
        history_scans(img.clone());
    }
}

#[test]
fn mutated_unchecksummed_metadata() {
    let (f, regions) = fuzzable();
    assert!(!regions.is_empty());
    assert_clean(ZfsDriver.fuzz_regions(&f.image, regions, 120, 0x2545_F491_4F6C_DD1D, false));
    assert_clean(ZfsDriver.fuzz_regions(&f.image, regions, 12, 0x1F3D_5B79, true));
}

#[test]
fn mutated_checksummed_image() {
    let f = fixture();
    let data = [(VDEV_LABEL_START as usize, common::ASIZE as usize)];
    assert_clean(ZfsDriver.fuzz_regions(&f.image, &data, 50, 0x9E37_79B9_7F4A_7C15, false));
    assert_clean(ZfsDriver.fuzz_regions(&f.image, &data, 8, 0x5851_F42D, true));
}

#[test]
fn resealed_label_and_uberblock_mutations() {
    let f = fixture();
    let mut rng = Prng::new(0xDEAD_BEEF_1234_5678);
    let offsets: Vec<u64> = label::label_offsets(f.image.len() as u64)
        .into_iter()
        .flatten()
        .collect();
    for round in 0..40 {
        let mut img = f.image.clone();
        for &lo in &offsets {
            // Mutate the packed nvlist, then re-seal so the checksum passes.
            let at = (lo + label::NVLIST_OFFSET) as usize;
            let region = &mut img[at..at + label::NVLIST_SIZE];
            for _ in 0..(1 + rng.below(8)) {
                region[rng.index(600)] = rng.next() as u8;
            }
            seal_embedded(
                region,
                &label_verifier(lo + label::NVLIST_OFFSET),
                Endian::Little,
            );
            // Mutate an uberblock's root pointer and re-seal it.
            for slots in f.ub_slots.values() {
                for &abs in slots.iter().filter(|&&a| a >= lo && a < lo + LABEL_SIZE) {
                    if rng.below(3) != 0 {
                        continue;
                    }
                    let slot = &mut img[abs as usize..abs as usize + 1024];
                    slot[40 + rng.index(128)] = rng.next() as u8;
                    seal_embedded(slot, &label_verifier(abs), Endian::Little);
                }
            }
        }
        let deep = round % 10 == 0;
        assert_clean(
            ZfsDriver
                .exercise_image(img.clone(), deep)
                .into_iter()
                .map(|p| format!("label round {round}: {p}"))
                .collect(),
        );
        if deep {
            history_scans(img);
        }
    }
}

#[test]
fn truncated_and_random_images() {
    let f = fixture();
    assert_clean(ZfsDriver.truncate_and_fuzz(&f.image, 7, false));
    for len in [4 << 20, (4 << 20) + 12345, 9 << 20] {
        assert_clean(ZfsDriver.exercise_image(f.image[..len].to_vec(), true));
    }
    // Labels intact, data region random.
    let mut img = f.image.clone();
    let start = VDEV_LABEL_START as usize;
    Prng::new(7).fill(&mut img[start..start + common::ASIZE as usize]);
    assert_clean(ZfsDriver.exercise_image(img, true));
}

#[test]
fn codecs_survive_garbage() {
    let mut rng = Prng::new(99);
    for _ in 0..300 {
        let n = rng.index(4096);
        let g = rng.bytes(n);
        for k in 0..20u8 {
            let _ = fs_zfs::compress::decompress(k, &g, 1 + rng.index(1 << 17));
        }
        let _ = fs_zfs::nvlist::unpack(&g);
        let _ = fs_zfs::zap::parse_leaf(&g, Endian::Little, 1);
        let _ = fs_zfs::dnode::Dnode::parse(&g, Endian::Big);
        let _ = fs_zfs::label::parse_uberblock(&g, 0);
    }
}
