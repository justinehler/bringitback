//! Malformed-input tests: mutated, truncated and random images must never panic, hang
//! or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use bib_fs::conformance::{self, TestDriverExt};
use common::{standard, Flavor};
use fs_ufs::UfsDriver;

const FLAVORS: [Flavor; 2] = [Flavor::Ufs1Be, Flavor::Ufs2Le];

#[test]
fn mutated_metadata_never_panics() {
    for fl in FLAVORS {
        let f = standard(fl);
        let g = f.g;
        let fsz = g.fsize as usize;
        // Superblock, cylinder-group header, inode table and the first directory blocks.
        let regions = [
            (g.sb_off as usize, 1400),
            (g.cblkno as usize * fsz, fsz),
            (
                g.iblkno as usize * fsz,
                (g.dblkno - g.iblkno) as usize * fsz,
            ),
            (g.dblkno as usize * fsz, 64 * fsz),
        ];
        let problems = UfsDriver.fuzz_regions(
            &f.image,
            &regions,
            60,
            0xC0FF_EE00 + u64::from(g.bsize),
            true,
        );
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[test]
fn truncated_and_garbage_images() {
    for fl in FLAVORS {
        let f = standard(fl);
        let mut problems = UfsDriver.truncate_and_fuzz(&f.image, 7, true);
        // Cuts around the superblock locations (8 KiB and 64 KiB).
        for len in [9000usize, 66_000, 70_000, 200_000] {
            problems
                .extend(UfsDriver.exercise_image(f.image[..len.min(f.image.len())].to_vec(), true));
        }
        let mut garbage = f.image.clone();
        let start = f.g.iblkno as usize * f.g.fsize as usize;
        let noise = conformance::pattern(7, garbage.len() - start);
        garbage[start..].copy_from_slice(&noise);
        problems.extend(UfsDriver.exercise_image(garbage, true));
        assert!(problems.is_empty(), "{problems:#?}");
    }
    assert!(conformance::probe_garbage(&UfsDriver).iter().all(|m| !m));
}
