//! Malformed-input tests: mutated, re-checksummed, truncated and random images must
//! never panic, hang or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, OnceLock};

use bib_fs::{conformance, BlockDevice, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::{standard, Fixture, META_PHYS, NODESIZE};
use fs_btrfs::checksum::{self, CsumType};
use fs_btrfs::BtrfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| standard(CsumType::Crc32c))
}

struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Exercises every read path of the driver; errors are fine, panics are not.
fn exercise(image: Vec<u8>, deep: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = BtrfsDriver.probe(dev.as_ref());
    let Ok(fs) = BtrfsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let points = fs.history_points().unwrap_or_default();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(0, 1 << 20)));
    let mut modes = vec![(ScanMode::FastOnly, None)];
    if deep {
        modes.push((ScanMode::DeepMetadata, None));
        for p in points.iter().take(3) {
            modes.push((ScanMode::FastOnly, Some(p.id.clone())));
        }
    }
    for (mode, history) in modes {
        let mut opts = ScanOptions::new(mode);
        opts.history_id = history;
        let mut entries = Vec::new();
        let _ = fs.scan(&opts, &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        });
        let _ = conformance::check_entries(&entries);
        let mut buf = vec![0u8; 70_000];
        for e in entries.iter().take(40) {
            let _ = fs.read_entry_at(e, 0, &mut buf);
            let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
            let _ = fs.read_entry_at(e, u64::MAX - 5, &mut buf);
        }
    }
    let mut raw = [0u8; 64];
    let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
}

fn run(label: &str, seed: u64, image: Vec<u8>, deep: bool) {
    let r = catch_unwind(AssertUnwindSafe(|| exercise(image, deep)));
    assert!(r.is_ok(), "{label} seed {seed} panicked");
}

/// Physical offsets of the tree blocks written in the first metadata copy.
fn metadata_blocks(img: &[u8]) -> Vec<usize> {
    let ns = NODESIZE as usize;
    let start = META_PHYS[0] as usize;
    (0..(8 << 20) / ns)
        .map(|i| start + i * ns)
        .filter(|&o| img[o + 0x20..o + 0x30] == *b"BringItBackBtrfs")
        .collect()
}

#[test]
fn garbage_probes() {
    let r = conformance::probe_garbage(&BtrfsDriver);
    assert!(r.iter().all(|&x| !x));
    for len in [0usize, 1, 4096, 0x1_0000, 0x1_0000 + 100, 0x1_1000] {
        exercise(vec![0u8; len], true);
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
        run("truncated", len as u64, f.image[..len].to_vec(), true);
    }
}

#[test]
fn random_byte_flips_in_metadata() {
    let f = fixture();
    let mut rng = Prng(0x5EED_0001);
    for seed in 0..40u64 {
        let mut img = f.image.clone();
        for _ in 0..(1 + rng.below(200)) {
            let region = rng.below(4);
            let off = match region {
                0 => 0x1_0000 + rng.below(4096),
                1 => (1 << 20) + rng.below(1 << 16),
                _ => META_PHYS[(region - 2) as usize] + rng.below(1 << 20),
            } as usize;
            img[off] = rng.next() as u8;
        }
        run("flip", seed, img, seed % 4 == 0);
    }
}

#[test]
fn rechecksummed_tree_block_mutations() {
    let f = fixture();
    let blocks = metadata_blocks(&f.image);
    assert!(blocks.len() > 20);
    let ns = NODESIZE as usize;
    let mut rng = Prng(0xB10C_5EED);
    for seed in 0..120u64 {
        let mut img = f.image.clone();
        for _ in 0..(1 + rng.below(3)) {
            let b = blocks[rng.below(blocks.len() as u64) as usize];
            let block = &mut img[b..b + ns];
            for _ in 0..(1 + rng.below(12)) {
                // Bias towards the header and the item / key-pointer array.
                let off = match rng.below(3) {
                    0 => 0x30 + rng.below(0x40),
                    1 => 101 + rng.below(25 * 40),
                    _ => 32 + rng.below(ns as u64 - 32),
                } as usize;
                let v = match rng.below(4) {
                    0 => 0,
                    1 => 0xFF,
                    _ => rng.next() as u8,
                };
                block[off] = v;
            }
            checksum::set_block_checksum(CsumType::Crc32c, block);
            // Same mutation in both DUP copies so the mirror cannot mask it.
            let copy = block.to_vec();
            let other = b - META_PHYS[0] as usize + META_PHYS[1] as usize;
            img[other..other + ns].copy_from_slice(&copy);
        }
        run("tree block", seed, img, seed % 3 == 0);
    }
}

#[test]
fn rechecksummed_superblock_mutations() {
    let f = fixture();
    let mut rng = Prng(0x50FE_B10C);
    for seed in 0..60u64 {
        let mut img = f.image.clone();
        let sb = &mut img[0x1_0000..0x1_1000];
        for _ in 0..(1 + rng.below(6)) {
            let off = match rng.below(4) {
                0 => 0x48 + rng.below(0x80),
                1 => 0x32b + rng.below(200),
                2 => 0xb2b + rng.below(4 * 168),
                _ => 32 + rng.below(4096 - 32),
            } as usize;
            sb[off] = rng.next() as u8;
        }
        checksum::set_block_checksum(CsumType::Crc32c, sb);
        // Also kill the mirror so the mutated primary is what gets mounted.
        img[0x400_0000..0x400_1000].fill(0);
        run("superblock", seed, img, seed % 3 == 0);
    }
}

#[test]
fn random_devices_with_valid_superblock() {
    // A valid superblock in front of pseudo-random garbage.
    let f = fixture();
    let mut rng = Prng(0xDEAD_BEEF);
    for seed in 0..6u64 {
        let mut img: Vec<u8> = (0..(24usize << 20)).map(|_| rng.next() as u8).collect();
        img[0x1_0000..0x1_1000].copy_from_slice(&f.image[0x1_0000..0x1_1000]);
        run("random", seed, img, true);
    }
}
