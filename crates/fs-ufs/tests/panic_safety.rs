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
use common::{standard, Fixture, Flavor};
use fs_ufs::UfsDriver;

fn fixture(f: Flavor) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match f {
        Flavor::Ufs1Be => A.get_or_init(|| standard(Flavor::Ufs1Be)),
        Flavor::Ufs2Le => B.get_or_init(|| standard(Flavor::Ufs2Le)),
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
    let _ = UfsDriver.probe(dev.as_ref());
    let Ok(fs) = UfsDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let _ = fs.history_points();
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
    for fl in [Flavor::Ufs1Be, Flavor::Ufs2Le] {
        let f = fixture(fl);
        let g = f.g;
        let fsz = g.fsize as usize;
        let regions: [(usize, usize); 4] = [
            (g.sb_off as usize, 1400),
            (g.cblkno as usize * fsz, fsz),
            (
                g.iblkno as usize * fsz,
                (g.dblkno - g.iblkno) as usize * fsz,
            ),
            (g.dblkno as usize * fsz, 64 * fsz),
        ];
        let mut rng = Prng(0xC0FF_EE00 + g.bsize as u64);
        for round in 0..100 {
            let mut img = f.image.clone();
            let (start, len) = regions[round % regions.len()];
            for _ in 0..1 + rng.below(16) {
                let off = start + rng.below(len as u64) as usize;
                img[off] = rng.next() as u8;
                if rng.below(3) == 0 {
                    let v = [0u32, u32::MAX, 0x7FFF_FFFF, 1][rng.below(4) as usize];
                    let o = off & !3;
                    img[o..o + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            exercise(img, round & 1 == 0);
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    for fl in [Flavor::Ufs1Be, Flavor::Ufs2Le] {
        let f = fixture(fl);
        for len in [0usize, 9000, 66_000, 70_000, 200_000, f.image.len() / 2] {
            exercise(f.image[..len.min(f.image.len())].to_vec(), true);
        }
        let mut rng = Prng(7);
        let mut img = f.image.clone();
        let start = f.g.iblkno as usize * f.g.fsize as usize;
        for b in img.iter_mut().skip(start) {
            *b = rng.next() as u8;
        }
        exercise(img, true);
    }
    assert!(conformance::probe_garbage(&UfsDriver).iter().all(|m| !m));
}
