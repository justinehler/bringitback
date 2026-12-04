//! Malformed-input tests: mutated, truncated and random images must never panic, hang
//! or allocate without bound.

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
use common::{standard, Fixture, Ver};
use fs_refs::RefsDriver;

fn fixture(v: Ver) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match v {
        Ver::V1 => A.get_or_init(|| standard(Ver::V1)),
        Ver::V3 => B.get_or_init(|| standard(Ver::V3)),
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

fn exercise(image: Vec<u8>, deep: bool) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = RefsDriver.probe(dev.as_ref());
    let Ok(fs) = RefsDriver.open(dev) else {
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

#[test]
fn mutated_metadata_never_panics() {
    for v in [Ver::V1, Ver::V3] {
        let f = fixture(v);
        let g = f.g;
        let per = (g.mblock / g.unit) as usize;
        let meta_start = 40 * per * g.unit as usize;
        let meta_len = 64 * g.mblock as usize;
        let mut rng = Prng(0xABCD_0000 + g.cluster);
        for round in 0..150 {
            let mut img = f.image.clone();
            let (start, len) = match round % 3 {
                0 => (30 * g.unit as usize, g.mblock as usize),
                1 => (0, 512),
                _ => (meta_start, meta_len),
            };
            for _ in 0..1 + rng.below(16) {
                // Bias towards headers and the start of node bodies.
                let base = start
                    + (rng.below((len / g.mblock as usize).max(1) as u64) as usize)
                        * g.mblock as usize;
                let span = if rng.below(2) == 0 { 256 } else { g.mblock };
                let off = base + rng.below(span) as usize;
                if off >= img.len() {
                    continue;
                }
                img[off] = rng.next() as u8;
                if rng.below(3) == 0 && off + 4 <= img.len() {
                    let val = [0u32, u32::MAX, 0x7FFF_FFFF, 16][rng.below(4) as usize];
                    let o = off & !3;
                    img[o..o + 4].copy_from_slice(&val.to_le_bytes());
                }
            }
            exercise(img, round & 1 == 0);
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    for v in [Ver::V1, Ver::V3] {
        let f = fixture(v);
        for len in [
            0usize,
            512,
            4096,
            30 * f.g.unit as usize + 100,
            1 << 20,
            f.image.len() / 2,
        ] {
            exercise(f.image[..len].to_vec(), true);
        }
        let mut rng = Prng(3);
        let mut img = f.image.clone();
        let from = (40 * f.g.mblock) as usize;
        for b in img.iter_mut().skip(from).take(4 << 20) {
            *b = rng.next() as u8;
        }
        exercise(img, true);
    }
    assert!(conformance::probe_garbage(&RefsDriver).iter().all(|m| !m));
}
