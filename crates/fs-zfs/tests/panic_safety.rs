//! Malformed-input tests: mutated, re-sealed, truncated and random images must never
//! panic, hang or allocate without bound.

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
use common::{build, Fixture, Options, Tag};
use fs_zfs::blkptr::VDEV_LABEL_START;
use fs_zfs::label::{self, LABEL_SIZE};
use fs_zfs::ZfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(Options::default()))
}

/// Metadata is stored uncompressed and unchecksummed, so every mutation reaches the
/// parsers instead of being rejected by a checksum.
fn fuzzable() -> &'static (Fixture, Vec<(u64, u64)>) {
    static F: OnceLock<(Fixture, Vec<(u64, u64)>)> = OnceLock::new();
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
            .map(|(o, l, _)| (o, l))
            .collect();
        (f, regions)
    })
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
    let _ = ZfsDriver.probe(dev.as_ref());
    let Ok(fs) = ZfsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let points = fs.history_points().unwrap_or_default();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(VDEV_LABEL_START, 1 << 20)));
    let mut modes = vec![(ScanMode::FastOnly, None)];
    if deep {
        modes.push((ScanMode::FullWithCarve, None));
        for p in points.iter().take(3) {
            modes.push((ScanMode::DeepMetadata, Some(p.id.clone())));
        }
    }
    for (mode, history) in modes {
        let opts = ScanOptions {
            history_id: history,
            ..ScanOptions::new(mode)
        };
        let mut entries = Vec::new();
        if fs
            .scan(&opts, &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    entries.extend(b);
                }
            })
            .is_ok()
        {
            let problems = conformance::check_entries(&entries);
            assert!(problems.is_empty(), "{problems:#?}");
        }
        let mut buf = vec![0u8; 5000];
        for e in entries.iter().take(80) {
            let _ = fs.read_entry_at(e, 0, &mut buf);
            let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
        }
    }
}

fn run(image: Vec<u8>, deep: bool, what: &str) {
    if catch_unwind(AssertUnwindSafe(|| exercise(image, deep))).is_err() {
        panic!("driver panicked on {what}");
    }
}

#[test]
fn baseline_images_are_clean() {
    for img in [&fixture().image, &fuzzable().0.image] {
        // Both baselines must fully open, or the mutation tests below prove nothing.
        let fs = ZfsDriver
            .open(Arc::new(MemoryBlockDevice::new(img.clone())))
            .expect("baseline opens");
        let mut n = 0usize;
        fs.scan(&ScanOptions::new(ScanMode::DeepMetadata), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                n += b.len();
            }
        })
        .expect("baseline scans");
        assert!(n > 140, "only {n} entries");
        exercise(img.clone(), true);
    }
}

#[test]
fn mutated_unchecksummed_metadata() {
    let (f, regions) = fuzzable();
    assert!(!regions.is_empty());
    let mut rng = Prng(0x2545_F491_4F6C_DD1D);
    for round in 0..150 {
        let mut img = f.image.clone();
        let flips = 1 + rng.below(24);
        for _ in 0..flips {
            let (off, len) = regions[rng.below(regions.len() as u64) as usize];
            let at = (VDEV_LABEL_START + off + rng.below(len)) as usize;
            img[at] = match rng.below(4) {
                0 => 0,
                1 => 0xFF,
                2 => img[at] ^ (1 << rng.below(8)),
                _ => rng.next() as u8,
            };
        }
        run(
            img,
            round % 5 == 0,
            &format!("metadata mutation round {round}"),
        );
    }
}

#[test]
fn mutated_checksummed_image() {
    let f = fixture();
    let mut rng = Prng(0x9E37_79B9_7F4A_7C15);
    let data_end = VDEV_LABEL_START + common::ASIZE;
    for round in 0..60 {
        let mut img = f.image.clone();
        for _ in 0..(1 + rng.below(64)) {
            let at = (VDEV_LABEL_START + rng.below(data_end - VDEV_LABEL_START)) as usize;
            img[at] ^= 1 << rng.below(8);
        }
        run(
            img,
            round % 6 == 0,
            &format!("checksummed mutation round {round}"),
        );
    }
}

#[test]
fn resealed_label_and_uberblock_mutations() {
    let f = fixture();
    let mut rng = Prng(0xDEAD_BEEF_1234_5678);
    let offsets: Vec<u64> = label::label_offsets(f.image.len() as u64)
        .into_iter()
        .flatten()
        .collect();
    for round in 0..60 {
        let mut img = f.image.clone();
        for &lo in &offsets {
            // Mutate the packed nvlist, then re-seal so the checksum passes.
            let at = (lo + label::NVLIST_OFFSET) as usize;
            let mut region = img[at..at + label::NVLIST_SIZE].to_vec();
            for _ in 0..(1 + rng.below(8)) {
                let i = rng.below(600) as usize;
                region[i] = rng.next() as u8;
            }
            fs_zfs::checksum::seal_embedded(
                &mut region,
                &fs_zfs::checksum::label_verifier(lo + label::NVLIST_OFFSET),
                fs_zfs::bytes::Endian::Little,
            );
            img[at..at + label::NVLIST_SIZE].copy_from_slice(&region);
            // Mutate an uberblock's root pointer and re-seal it.
            for (&_txg, slots) in &f.ub_slots {
                for &abs in slots.iter().filter(|&&a| a >= lo && a < lo + LABEL_SIZE) {
                    if rng.below(3) != 0 {
                        continue;
                    }
                    let a = abs as usize;
                    let mut slot = img[a..a + 1024].to_vec();
                    let i = 40 + rng.below(128) as usize;
                    slot[i] = rng.next() as u8;
                    fs_zfs::checksum::seal_embedded(
                        &mut slot,
                        &fs_zfs::checksum::label_verifier(abs),
                        fs_zfs::bytes::Endian::Little,
                    );
                    img[a..a + 1024].copy_from_slice(&slot);
                }
            }
        }
        run(
            img,
            round % 10 == 0,
            &format!("label mutation round {round}"),
        );
    }
}

#[test]
fn truncated_and_random_images() {
    let f = fixture();
    for len in [
        0usize,
        512,
        1 << 20,
        4 << 20,
        (4 << 20) + 12345,
        9 << 20,
        f.image.len() - 1,
    ] {
        let img = f.image[..len.min(f.image.len())].to_vec();
        run(img, true, &format!("truncation to {len}"));
    }
    let mut rng = Prng(7);
    let noise: Vec<u8> = (0..(6 << 20)).map(|_| rng.next() as u8).collect();
    run(noise, true, "random image");
    // Labels intact, data region random.
    let mut img = f.image.clone();
    for b in img[VDEV_LABEL_START as usize..(VDEV_LABEL_START + common::ASIZE) as usize].iter_mut()
    {
        *b = rng.next() as u8;
    }
    run(img, true, "random data region");
}

#[test]
fn codecs_survive_garbage() {
    let mut rng = Prng(99);
    for _ in 0..300 {
        let n = rng.below(4096) as usize;
        let g: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        for k in 0..20u8 {
            let _ = fs_zfs::compress::decompress(k, &g, 1 + rng.below(1 << 17) as usize);
        }
        let _ = fs_zfs::nvlist::unpack(&g);
        let _ = fs_zfs::zap::parse_leaf(&g, fs_zfs::bytes::Endian::Little, 1);
        let _ = fs_zfs::dnode::Dnode::parse(&g, fs_zfs::bytes::Endian::Big);
        let _ = fs_zfs::label::parse_uberblock(&g, 0);
    }
}
