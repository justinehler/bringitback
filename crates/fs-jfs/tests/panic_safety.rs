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
use common::{standard, Fixture, AIT, BMAP, BS, EXT0, IMAP, LOST_EXT, ORPHAN_PAGE};
use fs_jfs::JfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(standard)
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
    let _ = JfsDriver.probe(dev.as_ref());
    let Ok(fs) = JfsDriver.open(dev) else {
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
    let f = fixture();
    let regions: [(usize, usize); 7] = [
        (8 * BS, 512),
        (AIT * BS, 4 * BS),
        (IMAP * BS, 2 * BS),
        (BMAP * BS + 4 * BS, BS),
        (EXT0 * BS, 4 * BS),
        (LOST_EXT * BS, 4 * BS),
        (ORPHAN_PAGE * BS, BS + 17 * BS),
    ];
    let mut rng = Prng(0xC0FF_EE11);
    for round in 0..140 {
        let mut img = f.image.clone();
        let (start, len) = regions[round % regions.len()];
        for _ in 0..1 + rng.below(24) {
            let off = start + rng.below(len as u64) as usize;
            img[off] = rng.next() as u8;
            if rng.below(3) == 0 {
                let v = [0u32, u32::MAX, 0x7FFF_FFFF, 1, 0x00FF_FFFF][rng.below(5) as usize];
                let o = off & !3;
                img[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        exercise(img, round % 3 == 0);
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture();
    for len in [
        0usize,
        9000,
        0x8000 + 600,
        0xB000 + 4096,
        200_000,
        f.image.len() / 2,
    ] {
        exercise(f.image[..len.min(f.image.len())].to_vec(), true);
    }
    // Random bytes after the superblocks.
    let mut rng = Prng(7);
    let mut img = f.image.clone();
    for b in img.iter_mut().skip(16 * BS).take(300 * BS) {
        *b = rng.next() as u8;
    }
    exercise(img, true);
    // Self-referencing directory pages and xtree loops.
    let mut img = f.image.clone();
    for blk in [49usize, 60, 61] {
        for k in 0..16 {
            let o = blk * BS + 32 + k * 16;
            img[o..o + 16].copy_from_slice(&f.image[blk * BS..blk * BS + 16]);
        }
    }
    exercise(img, true);
}
