//! Malformed-input tests: mutated, truncated and random images must never panic, hang
//! or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use bib_fs::{
    conformance, BlockDevice, FilesystemDriver, FsEntry, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use common::{build, Fixture, Variant, BUCKET, NODE, ORPHAN_BUCKET};
use fs_bcachefs::BcachefsDriver;

fn fixture(v: Variant) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match v {
        Variant::Unclean => B.get_or_init(|| build(Variant::Unclean)),
        _ => A.get_or_init(|| build(Variant::Clean)),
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

fn latest(entries: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut by: HashMap<u64, FsEntry> = HashMap::new();
    let mut order = Vec::new();
    for e in entries {
        if by.insert(e.id, e.clone()).is_none() {
            order.push(e.id);
        }
    }
    order
        .into_iter()
        .map(|id| by.remove(&id).unwrap())
        .collect()
}

fn exercise(image: Vec<u8>, deep: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = BcachefsDriver.probe(dev.as_ref());
    let Ok(fs) = BcachefsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(0, 1 << 20)));
    let mut modes = vec![ScanMode::FastOnly];
    if deep {
        modes.push(ScanMode::DeepMetadata);
    }
    for mode in modes {
        let mut entries = Vec::new();
        let _ = fs.scan(&ScanOptions::new(mode), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        });
        let entries = latest(entries);
        let problems = conformance::check_entries(&entries);
        assert!(problems.is_empty(), "{problems:#?}");
        let mut buf = vec![0u8; 70_000];
        for e in entries.iter().take(40) {
            let _ = fs.read_entry_at(e, 0, &mut buf);
            let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
            let _ = fs.read_entry_at(e, u64::MAX - 5, &mut buf);
        }
    }
}

#[test]
fn mutated_metadata_never_panics() {
    for v in [Variant::Clean, Variant::Unclean] {
        let f = fixture(v);
        let regions: [(usize, usize); 6] = [
            (3584, 512 + 1200),
            (3 * BUCKET, 8192),
            (5 * BUCKET, 2 * NODE),
            (5 * BUCKET + 2 * NODE, 2 * NODE),
            (5 * BUCKET + 4 * NODE, NODE),
            (ORPHAN_BUCKET * BUCKET, 3 * NODE),
        ];
        let mut rng = Prng(0xBCAC_0000 + v as u64);
        for round in 0..120 {
            let mut img = f.image.clone();
            let (start, len) = regions[round % regions.len()];
            for _ in 0..1 + rng.below(20) {
                let off = start + rng.below(len as u64) as usize;
                img[off] = rng.next() as u8;
                if rng.below(3) == 0 {
                    let x = [0u8, 0xFF, 0x7F, 1, 5][rng.below(5) as usize];
                    img[off] = x;
                }
            }
            exercise(img, round % 3 == 0);
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture(Variant::Clean);
    for len in [
        0usize,
        4096 + 100,
        4096 + 900,
        3 * BUCKET + 100,
        5 * BUCKET + 5000,
        f.image.len() / 2,
    ] {
        exercise(f.image[..len.min(f.image.len())].to_vec(), true);
    }
    let mut rng = Prng(5);
    let mut img = f.image.clone();
    for b in img.iter_mut().skip(3 * BUCKET).take(20 * BUCKET) {
        *b = rng.next() as u8;
    }
    exercise(img, true);
}
