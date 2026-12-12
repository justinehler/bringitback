//! Malformed-input tests: mutated (and re-tagged), truncated and random UDF / ISO 9660
//! images must never panic, hang or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use bib_fs::conformance::{self, TestDriverExt};
use common::{iso_joliet, iso_rock_ridge, udf_metadata, udf_standard, PART_START, SS};
use fs_udf::desc::{crc_itu, tag_checksum};
use fs_udf::UdfDriver;

/// Volume descriptors, the anchor, and the partition's descriptors and directories.
fn udf_hot_sectors() -> Vec<usize> {
    [32usize, 33, 34, 256]
        .into_iter()
        .chain((0..45).map(|l| PART_START as usize + l))
        .chain((300..304).map(|l| PART_START as usize + l))
        .collect()
}

/// The first 512 bytes (tag and fixed fields) of each sector.
fn regions(sectors: &[usize], len: usize) -> Vec<(usize, usize)> {
    sectors.iter().map(|&s| (s * SS, len)).collect()
}

/// Re-seals the tag of every sector in `sectors` that still carries a descriptor tag
/// id, so mutations get past the checksum and CRC and reach the parsers.
fn retag(img: &mut [u8], sectors: &[usize]) {
    for &sector in sectors {
        let Some(d) = img.get_mut(sector * SS..(sector + 1) * SS) else {
            continue;
        };
        let id = u16::from_le_bytes([d[0], d[1]]);
        if !(1..=9).contains(&id) && !(256..=266).contains(&id) {
            continue;
        }
        let crc_len = usize::from(u16::from_le_bytes([d[10], d[11]])).min(SS - 16);
        let crc = crc_itu(&d[16..16 + crc_len]);
        d[8..10].copy_from_slice(&crc.to_le_bytes());
        d[4] = tag_checksum(d);
    }
}

#[test]
fn mutated_udf_never_panics() {
    let hot = udf_hot_sectors();
    let regions = regions(&hot, 512);
    for (i, base) in [udf_standard(0x0201).image, udf_metadata()]
        .into_iter()
        .enumerate()
    {
        let seed = 0xDEAD_BEEF + i as u64;
        let mut problems =
            conformance::fuzz_regions_with(&UdfDriver, &base, &regions, 40, seed, true, &|img| {
                retag(img, &hot)
            });
        problems.extend(UdfDriver.fuzz_regions(&base, &regions, 40, seed ^ 1, true));
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[test]
fn mutated_iso_never_panics() {
    let regions = regions(&[16, 17, 20, 21, 22, 23], 400);
    for (i, base) in [iso_joliet().image, iso_rock_ridge().image]
        .into_iter()
        .enumerate()
    {
        let problems = UdfDriver.fuzz_regions(&base, &regions, 60, 0xFEED + i as u64, true);
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[test]
fn truncated_and_garbage_images() {
    let base = udf_standard(0x0201).image;
    let mut problems = UdfDriver.truncate_and_fuzz(&base, 9, true);
    // Cuts through the anchor and the partition.
    for len in [257 * SS, PART_START as usize * SS + 4096, base.len() - SS] {
        problems.extend(UdfDriver.exercise_image(base[..len].to_vec(), true));
    }
    let mut garbage = base.clone();
    let noise = conformance::pattern(9, garbage.len() - PART_START as usize * SS);
    garbage[PART_START as usize * SS..].copy_from_slice(&noise);
    problems.extend(UdfDriver.exercise_image(garbage, true));
    let iso = iso_rock_ridge().image;
    problems.extend(UdfDriver.truncate_and_fuzz(&iso, 10, true));
    for len in [17 * SS, 20 * SS + 100, 21 * SS] {
        problems.extend(UdfDriver.exercise_image(iso[..len].to_vec(), true));
    }
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(conformance::probe_garbage(&UdfDriver).iter().all(|m| !m));
}
