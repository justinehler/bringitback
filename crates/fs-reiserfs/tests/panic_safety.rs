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
use common::{build, Fixture, Format, BS, JOURNAL_LEAF, ORPHAN_A, ORPHAN_B};
use fs_reiserfs::ReiserDriver;

fn fixture(f: Format) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match f {
        Format::V36 => A.get_or_init(|| build(Format::V36)),
        Format::V35 => B.get_or_init(|| build(Format::V35)),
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
    let _ = ReiserDriver.probe(dev.as_ref());
    let Ok(fs) = ReiserDriver.open(dev) else {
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
    for fmt in [Format::V36, Format::V35] {
        let f = fixture(fmt);
        let sb = if fmt == Format::V36 { 65_536 } else { 8192 };
        let regions: [(usize, usize); 6] = [
            (sb, 204),
            (sb + BS, BS),
            (100 * BS, 3 * BS),
            (ORPHAN_A * BS, BS),
            (ORPHAN_B * BS, BS),
            (JOURNAL_LEAF * BS, BS),
        ];
        let mut rng = Prng(0xBEEF_0000 + sb as u64);
        for round in 0..120 {
            let mut img = f.image.clone();
            let (start, len) = regions[round % regions.len()];
            for _ in 0..1 + rng.below(16) {
                let off = start + rng.below(len as u64) as usize;
                img[off] = rng.next() as u8;
                if rng.below(3) == 0 {
                    let v = [0u16, u16::MAX, 0x7FFF, 1, 24][rng.below(5) as usize];
                    let o = off & !1;
                    img[o..o + 2].copy_from_slice(&v.to_le_bytes());
                }
            }
            exercise(img, round % 3 == 0);
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture(Format::V36);
    for len in [
        0usize,
        9000,
        65_536 + 300,
        70 * BS,
        101 * BS + 100,
        f.image.len() / 2,
    ] {
        exercise(f.image[..len.min(f.image.len())].to_vec(), true);
    }
    let mut rng = Prng(11);
    let mut img = f.image.clone();
    for b in img.iter_mut().skip(18 * BS).take(400 * BS) {
        *b = rng.next() as u8;
    }
    exercise(img, true);
    // Internal node pointing at itself and at the superblock.
    let mut img = f.image.clone();
    let dc = 100 * BS + 24 + 16;
    img[dc..dc + 4].copy_from_slice(&100u32.to_le_bytes());
    img[dc + 8..dc + 12].copy_from_slice(&16u32.to_le_bytes());
    exercise(img, true);
}
