//! Malformed-input tests: mutated, re-checksummed, truncated and random images must
//! never panic, hang, allocate without bound or break the scan contract.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::OnceLock;

use bib_fs::conformance::{self, Prng, TestDriverExt};
use bib_io::bytes::{be16, be32};
use common::{set_cksum, standard, Fixture, Ver, AGBLOCKS, AGCOUNT, BS};
use fs_xfs::XfsDriver;

fn fixture(ver: Ver) -> &'static Fixture {
    static V4: OnceLock<Fixture> = OnceLock::new();
    static V5: OnceLock<Fixture> = OnceLock::new();
    match ver {
        Ver::V4 => V4.get_or_init(|| standard(Ver::V4)),
        Ver::V5 => V5.get_or_init(|| standard(Ver::V5)),
    }
}

fn assert_clean(problems: Vec<String>) {
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Metadata worth mutating, as `(offset, len)`: AG headers and btree roots, inode
/// chunks, directory and bmap btree blocks.
fn metadata_blocks(img: &[u8]) -> Vec<(usize, usize)> {
    let bs = BS as usize;
    let mut out = Vec::new();
    for ag in 0..AGCOUNT as usize {
        let base = ag * AGBLOCKS as usize * bs;
        out.push((base, 512));
        out.push((base + 512, 512));
        out.push((base + 1024, 512));
        for b in 1..5 {
            out.push((base + b * bs, bs));
        }
    }
    for b in 0..img.len() / bs {
        let o = b * bs;
        let m = be32(img, o);
        let is_dir = matches!(m, 0x5844_3242 | 0x5844_3244 | 0x5844_4233 | 0x5844_4433);
        let is_bmbt = matches!(m, 0x424D_4150 | 0x424D_4133);
        if is_dir || is_bmbt || be16(img, o) == 0x494E {
            out.push((o, bs));
        }
    }
    out
}

/// v5: recomputes the checksum of every metadata block in `regions`, so verification
/// cannot mask the damage and it reaches the parsers behind it.
fn reseal(img: &mut [u8], regions: &[(usize, usize)]) {
    let bs = BS as usize;
    for &(o, len) in regions {
        if o + len > img.len() {
            continue;
        }
        if be16(img, o) == 0x494E && len == bs {
            // Every inode in the block.
            for io in (o..o + bs).step_by(512) {
                if be16(img, io) == 0x494E {
                    set_cksum(&mut img[io..io + 512], 0x64);
                }
            }
        } else if o % (AGBLOCKS as usize * bs) == 0 && len == 512 {
            set_cksum(&mut img[o..o + 512], 0xE0);
        } else if len == 512 && be32(img, o) == 0x5841_4746 {
            set_cksum(&mut img[o..o + 512], 0xD8);
        } else if len == 512 {
            set_cksum(&mut img[o..o + 512], 0x138);
        } else {
            let crc = match be32(img, o) {
                0x424D_4133 => 64,
                0x5844_4233 | 0x5844_4433 => 4,
                _ => 52,
            };
            set_cksum(&mut img[o..o + bs], crc);
        }
    }
}

#[test]
fn garbage_and_tiny_devices() {
    assert!(conformance::probe_garbage(&XfsDriver).iter().all(|&x| !x));
    for len in [0usize, 1, 511, 512, 4096, 65_536] {
        assert_clean(XfsDriver.exercise_image(vec![0u8; len], true));
    }
}

#[test]
fn truncated_images() {
    for ver in [Ver::V4, Ver::V5] {
        assert_clean(XfsDriver.truncate_and_fuzz(&fixture(ver).image, 0x7C0 ^ ver as u64, true));
    }
}

#[test]
fn mutations_in_metadata() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let blocks = metadata_blocks(&f.image);
        let seed = 0x5EED_0001 ^ ver as u64;
        assert_clean(XfsDriver.fuzz_regions(&f.image, &blocks, 40, seed, false));
        assert_clean(XfsDriver.fuzz_regions(&f.image, &blocks, 10, seed + 1, true));
    }
}

#[test]
fn rechecksummed_mutations() {
    let f = fixture(Ver::V5);
    let blocks = metadata_blocks(&f.image);
    let fixup = |img: &mut [u8]| reseal(img, &blocks);
    for (rounds, seed, deep) in [(80, 0xB10C_5EED, false), (20, 0xB10C_5EEE, true)] {
        assert_clean(conformance::fuzz_regions_with(
            &XfsDriver, &f.image, &blocks, rounds, seed, deep, &fixup,
        ));
    }
}

#[test]
fn random_devices_with_valid_superblock() {
    let f = fixture(Ver::V5);
    let mut rng = Prng::new(0xDEAD_BEEF);
    for _ in 0..3 {
        let mut img = rng.bytes(f.image.len());
        img[..512].copy_from_slice(&f.image[..512]);
        assert_clean(XfsDriver.exercise_image(img, true));
    }
    // Inode chunks full of random but well-formed-looking inodes.
    let mut img = f.image.clone();
    for (o, len) in metadata_blocks(&f.image) {
        if be16(&f.image, o) == 0x494E && len == BS as usize {
            for io in (o..o + len).step_by(512) {
                rng.fill(&mut img[io + 2..io + 512]);
            }
        }
    }
    assert_clean(XfsDriver.exercise_image(img, true));
}
