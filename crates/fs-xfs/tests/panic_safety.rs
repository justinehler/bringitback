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
use common::{standard, Fixture, Ver, AGBLOCKS, AGCOUNT, BS};
use fs_xfs::bytes::{be16, be32, set_cksum};
use fs_xfs::XfsDriver;

fn fixture(ver: Ver) -> &'static Fixture {
    static V4: OnceLock<Fixture> = OnceLock::new();
    static V5: OnceLock<Fixture> = OnceLock::new();
    match ver {
        Ver::V4 => V4.get_or_init(|| standard(Ver::V4)),
        Ver::V5 => V5.get_or_init(|| standard(Ver::V5)),
    }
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

/// Exercises every read path of the driver; errors are fine, panics are not. Every
/// scan must still produce conforming entries.
fn exercise(image: Vec<u8>, deep: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = XfsDriver.probe(dev.as_ref());
    let Ok(fs) = XfsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let _ = fs.history_points();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(0, 1 << 20)));
    let mut modes = vec![ScanMode::FastOnly];
    if deep {
        modes.push(ScanMode::FullWithCarve);
    }
    for mode in modes {
        for include_live in [true, false] {
            let mut opts = ScanOptions::new(mode);
            opts.include_live = include_live;
            let mut entries = Vec::new();
            let _ = fs.scan(&opts, &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    entries.extend(b);
                }
            });
            // Deep scans re-send an orphan when its placement improves: keep the last
            // version of each id (as the engine does).
            let mut last = std::collections::HashMap::new();
            for (i, e) in entries.iter().enumerate() {
                last.insert(e.id, i);
            }
            let entries: Vec<_> = entries
                .into_iter()
                .enumerate()
                .filter(|(i, e)| last.get(&e.id) == Some(i))
                .map(|(_, e)| e)
                .collect();
            let problems = conformance::check_entries(&entries);
            assert!(problems.is_empty(), "{problems:#?}");
            let mut buf = vec![0u8; 70_000];
            for e in entries.iter().take(60) {
                let _ = fs.read_entry_at(e, 0, &mut buf);
                let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
                let _ = fs.read_entry_at(e, u64::MAX - 5, &mut buf);
            }
        }
    }
    let mut raw = [0u8; 64];
    let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
}

fn run(label: &str, seed: u64, image: Vec<u8>, deep: bool) {
    let r = catch_unwind(AssertUnwindSafe(|| exercise(image, deep)));
    assert!(r.is_ok(), "{label} seed {seed} panicked");
}

/// Offsets of metadata blocks worth mutating: AG headers and btree roots, inode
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

#[test]
fn garbage_and_tiny_devices() {
    let r = conformance::probe_garbage(&XfsDriver);
    assert!(r.iter().all(|&x| !x));
    for len in [0usize, 1, 511, 512, 4096, 65_536] {
        exercise(vec![0u8; len], true);
    }
}

#[test]
fn truncated_images() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        for len in [
            512usize,
            4096,
            40_000,
            1 << 20,
            3 << 20,
            5 << 20,
            9 << 20,
            13 << 20,
        ] {
            run(
                "truncated",
                len as u64,
                f.image[..len.min(f.image.len())].to_vec(),
                true,
            );
        }
    }
}

#[test]
fn random_byte_flips_in_metadata() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let blocks = metadata_blocks(&f.image);
        let mut rng = Prng(0x5EED_0001 ^ ver as u64);
        for seed in 0..60u64 {
            let mut img = f.image.clone();
            for _ in 0..(1 + rng.below(120)) {
                let (o, len) = blocks[rng.below(blocks.len() as u64) as usize];
                let off = o + rng.below(len as u64) as usize;
                img[off] = rng.next() as u8;
            }
            run("flip", seed, img, seed % 4 == 0);
        }
    }
}

#[test]
fn rechecksummed_mutations() {
    // v5: mutate, then fix the checksum so verification cannot mask the damage.
    let f = fixture(Ver::V5);
    let blocks = metadata_blocks(&f.image);
    let bs = BS as usize;
    let mut rng = Prng(0xB10C_5EED);
    for seed in 0..150u64 {
        let mut img = f.image.clone();
        for _ in 0..(1 + rng.below(3)) {
            let (o, len) = blocks[rng.below(blocks.len() as u64) as usize];
            for _ in 0..(1 + rng.below(10)) {
                // Bias towards headers and record arrays.
                let off = match rng.below(3) {
                    0 => rng.below(128.min(len as u64)),
                    1 => rng.below(len as u64),
                    _ => 0xB0 + rng.below(64),
                } as usize;
                let v = match rng.below(4) {
                    0 => 0,
                    1 => 0xFF,
                    _ => rng.next() as u8,
                };
                if off < len {
                    img[o + off] = v;
                }
            }
            if be16(&img, o) == 0x494E {
                // Every inode in the block.
                for i in 0..bs / 512 {
                    let io = o + i * 512;
                    if be16(&img, io) == 0x494E {
                        set_cksum(&mut img[io..io + 512], 0x64);
                    }
                }
            } else if o % (AGBLOCKS as usize * bs) == 0 && len == 512 {
                set_cksum(&mut img[o..o + 512], 0xE0);
            } else if len == 512 && be32(&img, o) == 0x5841_4746 {
                set_cksum(&mut img[o..o + 512], 0xD8);
            } else if len == 512 {
                set_cksum(&mut img[o..o + 512], 0x138);
            } else {
                let m = be32(&img, o);
                let crc = match m {
                    0x424D_4133 => 64,
                    0x5844_4233 | 0x5844_4433 => 4,
                    _ => 52,
                };
                set_cksum(&mut img[o..o + bs], crc);
            }
        }
        run("rechecksummed", seed, img, seed % 3 == 0);
    }
}

#[test]
fn random_devices_with_valid_superblock() {
    let f = fixture(Ver::V5);
    let mut rng = Prng(0xDEAD_BEEF);
    for seed in 0..4u64 {
        let mut img: Vec<u8> = (0..f.image.len()).map(|_| rng.next() as u8).collect();
        img[..512].copy_from_slice(&f.image[..512]);
        run("random", seed, img, true);
    }
    // Inode chunks full of random but well-formed-looking inodes.
    let mut img = f.image.clone();
    for (o, len) in metadata_blocks(&f.image) {
        if be16(&f.image, o) == 0x494E && len == BS as usize {
            for i in 0..(BS as usize / 512) {
                let io = o + i * 512 + 2;
                for b in &mut img[io..io + 510] {
                    *b = rng.next() as u8;
                }
            }
        }
    }
    run("random inodes", 0, img, true);
}
