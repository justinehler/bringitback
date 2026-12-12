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

use bib_fs::conformance::{
    check_stream_events, fuzz_regions_with, probe_garbage, Prng, TestDriverExt, TestMountedExt,
};
use bib_fs::{ScanMode, ScanOptions};
use bib_io::bytes::{le16, le32, le64, u8_at};
use common::{standard, Fixture, Ver, G};
use fs_refs::meta::checksum_bytes;
use fs_refs::RefsDriver;

fn fixture(v: Ver) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match v {
        Ver::V1 => A.get_or_init(|| standard(Ver::V1)),
        Ver::V3 => B.get_or_init(|| standard(Ver::V3)),
    }
}

/// Recomputes the self reference (offset stored at `ptr`) of the metadata block at
/// byte `off`.
fn seal(g: &G, img: &mut [u8], off: usize, ptr: usize) {
    let Some(b) = img.get_mut(off..off + g.mblock as usize) else {
        return;
    };
    let sref = le32(b, ptr) as usize;
    let info = sref + 8 * g.refs;
    let (ty, coff) = (u8_at(b, info + 2), usize::from(u8_at(b, info + 3)));
    let len = usize::from(le16(b, info + 4)).min(8);
    let at = info + coff;
    if sref == 0 || at + len > b.len() {
        return;
    }
    b[at..at + len].fill(0);
    let sum = checksum_bytes(ty, b);
    if sum.len() == len {
        b[at..at + len].copy_from_slice(&sum);
    }
}

/// Re-seals the primary superblock and the checkpoints it lists, so mutated copies
/// still verify and reach the deeper parsers as a trusted volume.
fn reseal(g: &G, img: &mut [u8]) {
    let (h, sb) = (g.header, 30 * g.unit as usize);
    let Some(b) = img.get(sb..sb + g.mblock as usize) else {
        return;
    };
    let cp_off = le32(b, h + 32) as usize;
    let cps: Vec<u64> = (0..(le32(b, h + 36) as usize).min(8))
        .map(|i| le64(b, cp_off + 8 * i))
        .collect();
    seal(g, img, sb, h + 40);
    for c in cps {
        if let Some(off) = c.checked_mul(g.unit).and_then(|o| usize::try_from(o).ok()) {
            seal(g, img, off, h + 8);
        }
    }
}

#[test]
fn mutated_metadata_never_panics() {
    for v in [Ver::V1, Ver::V3] {
        let f = fixture(v);
        let g = f.g;
        let per = (g.mblock / g.unit) as usize;
        // Boot sector, superblock (self-sealed) and the metadata nodes.
        let hot = [
            (0, 512),
            (30 * g.unit as usize, g.mblock as usize),
            (40 * per * g.unit as usize, 64 * g.mblock as usize),
        ];
        let seed = 0xABCD_0000 + g.cluster;
        let fixup = |img: &mut [u8]| reseal(&g, img);
        // The fixup really re-seals: a changed superblock still verifies.
        let mut img = f.image.clone();
        img[30 * g.unit as usize + g.header] ^= 1;
        reseal(&g, &mut img);
        let info = RefsDriver.open_image(img).unwrap().info();
        assert_eq!(info.details["superblock_checksum_valid"], true, "{v:?}");
        let mut problems = fuzz_regions_with(&RefsDriver, &f.image, &hot, 80, seed, false, &fixup);
        problems.extend(fuzz_regions_with(
            &RefsDriver,
            &f.image,
            &hot,
            30,
            seed + 1,
            true,
            &fixup,
        ));
        assert!(problems.is_empty(), "{v:?}: {problems:#?}");
    }
}

/// History-point scans (which `exercise_image` does not run) of mutated images.
#[test]
fn history_scans_of_mutated_images() {
    let mut problems = Vec::new();
    for v in [Ver::V1, Ver::V3] {
        let f = fixture(v);
        let g = f.g;
        let (start, len) = (30 * g.unit as usize, 64 * g.mblock as usize);
        let mut rng = Prng::new(0x4157 + g.cluster);
        for round in 0..40 {
            let mut img = f.image.clone();
            let at = start + rng.index(len);
            let n = 1 + rng.index(16);
            rng.fill(&mut img[at..at + n]);
            reseal(&g, &mut img);
            let Ok(fs) = RefsDriver.open_image(img) else {
                continue;
            };
            for h in fs.history_points().unwrap_or_default() {
                let mut opts = ScanOptions::new(ScanMode::FastOnly);
                opts.history_id = Some(h.id.clone());
                let out = fs.scan_latest(&opts);
                problems.extend(
                    check_stream_events(&out.events)
                        .into_iter()
                        .map(|p| format!("{v:?} round {round} {}: {p}", h.id)),
                );
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn truncated_and_garbage_images() {
    let mut problems = Vec::new();
    for v in [Ver::V1, Ver::V3] {
        let f = fixture(v);
        for len in [4096usize, 30 * f.g.unit as usize + 100, 1 << 20] {
            problems.extend(RefsDriver.exercise_image(f.image[..len].to_vec(), true));
        }
        problems.extend(RefsDriver.truncate_and_fuzz(&f.image, 3, true));
        let mut img = f.image.clone();
        let from = (40 * f.g.mblock) as usize;
        Prng::new(3).fill(&mut img[from..from + (4 << 20)]);
        problems.extend(RefsDriver.exercise_image(img, true));
    }
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(probe_garbage(&RefsDriver).iter().all(|m| !m));
}
