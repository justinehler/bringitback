//! Malformed-input tests: mutated (and re-checksummed), truncated and random images
//! must never panic, hang or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::{Arc, OnceLock};

use bib_fs::{conformance, BlockDevice, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::{standard, Fixture, BPS, BS, CP_ADDR, MAIN_ADDR, NAT_ADDR, SIT_ADDR};
use fs_f2fs::crc::checksum;
use fs_f2fs::F2fsDriver;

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

fn exercise(image: Vec<u8>, deep: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = F2fsDriver.probe(dev.as_ref());
    let Ok(fs) = F2fsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let hp = fs.history_points().unwrap_or_default();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(0, 1 << 20)));
    let mut runs = vec![ScanOptions::new(ScanMode::FastOnly)];
    if deep {
        runs.push(ScanOptions::new(ScanMode::DeepMetadata));
        for h in hp {
            let mut o = ScanOptions::new(ScanMode::FastOnly);
            o.history_id = Some(h.id);
            runs.push(o);
        }
    }
    for opts in runs {
        let mut entries = Vec::new();
        let _ = fs.scan(&opts, &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        });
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

fn resum_sb(img: &mut [u8]) {
    for base in [1024usize, BS + 1024] {
        let crc = checksum(&img[base..base + 3068]);
        img[base + 3068..base + 3072].copy_from_slice(&crc.to_le_bytes());
    }
}

fn resum_cp(img: &mut [u8]) {
    for pack in 0..2u32 {
        let start = (CP_ADDR + pack * BPS) as usize * BS;
        let total = u32::from_le_bytes(img[start + 136..start + 140].try_into().unwrap());
        for blk in [0, total.saturating_sub(1).min(BPS - 1)] {
            let o = start + blk as usize * BS;
            let crc = checksum(&img[o..o + 4092]);
            img[o + 4092..o + 4096].copy_from_slice(&crc.to_le_bytes());
        }
    }
}

#[test]
fn mutated_metadata_never_panics() {
    let f = fixture();
    let mut rng = Prng(0x1234_5678_9ABC_DEF1);
    let regions: [(u32, u32); 5] = [
        (0, 2),
        (CP_ADDR, 8),
        (SIT_ADDR, 1),
        (NAT_ADDR, BPS + 1),
        (MAIN_ADDR, 64),
    ];
    for round in 0..120 {
        let mut img = f.image.clone();
        let (start, len) = regions[round % regions.len()];
        for _ in 0..1 + rng.below(24) {
            let blk = u64::from(start) + rng.below(u64::from(len));
            let off = blk as usize * BS + rng.below(BS as u64) as usize;
            img[off] = rng.next() as u8;
            if rng.below(4) == 0 {
                // Interesting values: zero, all-ones and huge counters.
                let v = [0u32, u32::MAX, 0x7FFF_FFFF, 4096][rng.below(4) as usize];
                let o = off & !3;
                img[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        if rng.below(2) == 0 {
            resum_sb(&mut img);
            resum_cp(&mut img);
        }
        exercise(img, round % 3 == 0);
    }
}

#[test]
fn truncated_and_garbage_images() {
    let f = fixture();
    for len in [
        0usize,
        1024,
        5000,
        8192,
        CP_ADDR as usize * BS + 4096,
        MAIN_ADDR as usize * BS + 8192,
    ] {
        exercise(f.image[..len.min(f.image.len())].to_vec(), true);
    }
    let mut rng = Prng(42);
    let mut img = f.image[..(MAIN_ADDR as usize + 64) * BS].to_vec();
    for b in img.iter_mut().skip(3 * BS) {
        *b = rng.next() as u8;
    }
    exercise(img, true);
    assert!(conformance::probe_garbage(&F2fsDriver).iter().all(|m| !m));
}
