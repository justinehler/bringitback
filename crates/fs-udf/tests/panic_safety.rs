//! Malformed-input tests: mutated (and re-tagged), truncated and random UDF / ISO 9660
//! images must never panic, hang or allocate without bound.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;

use bib_fs::{conformance, BlockDevice, FilesystemDriver, ScanEvent, ScanMode, ScanOptions};
use bib_io::MemoryBlockDevice;
use common::{iso_joliet, iso_rock_ridge, udf_metadata, udf_standard, PART_START, SS};
use fs_udf::desc::{crc_itu, tag_checksum};
use fs_udf::UdfDriver;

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

fn exercise(image: Vec<u8>) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = UdfDriver.probe(dev.as_ref());
    let Ok(fs) = UdfDriver.open(dev) else {
        return;
    };
    let _ = fs.info();
    let _ = fs
        .allocation_bitmap()
        .map(|b| b.map(|b| b.is_range_allocated(0, 1 << 20)));
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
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

/// Re-seals every tag in `sector` (so mutations reach the parsers).
fn retag(img: &mut [u8], sector: usize) {
    let o = sector * SS;
    let d = &mut img[o..o + SS];
    let crc_len = usize::from(u16::from_le_bytes([d[10], d[11]])).min(SS - 16);
    let crc = crc_itu(&d[16..16 + crc_len]);
    d[8..10].copy_from_slice(&crc.to_le_bytes());
    d[4] = tag_checksum(d);
}

#[test]
fn mutated_udf_never_panics() {
    for base in [udf_standard(0x0201).image, udf_metadata()] {
        let mut rng = Prng(0xDEAD_BEEF);
        let hot: Vec<usize> = [32usize, 33, 34, 256]
            .into_iter()
            .chain((0..45).map(|l| PART_START as usize + l))
            .chain((300..304).map(|l| PART_START as usize + l))
            .collect();
        for _ in 0..150 {
            let mut img = base.clone();
            let sector = hot[rng.below(hot.len() as u64) as usize];
            for _ in 0..1 + rng.below(12) {
                let off = sector * SS + rng.below(512) as usize;
                img[off] = rng.next() as u8;
                if rng.below(3) == 0 {
                    let v = [0u32, u32::MAX, 0x3FFF_FFFF, 0xC000_0001][rng.below(4) as usize];
                    let o = off & !3;
                    img[o..o + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            if rng.below(2) == 0 {
                retag(&mut img, sector);
            }
            exercise(img);
        }
    }
}

#[test]
fn mutated_iso_never_panics() {
    for base in [iso_joliet().image, iso_rock_ridge().image] {
        let mut rng = Prng(0xFEED);
        for _ in 0..150 {
            let mut img = base.clone();
            let sector = [16usize, 17, 20, 21, 22, 23][rng.below(6) as usize];
            for _ in 0..1 + rng.below(12) {
                let off = sector * SS + rng.below(400) as usize;
                img[off] = rng.next() as u8;
            }
            exercise(img);
        }
    }
}

#[test]
fn truncated_and_garbage_images() {
    let base = udf_standard(0x0201).image;
    for len in [
        0usize,
        2048,
        40_000,
        257 * SS,
        PART_START as usize * SS + 4096,
        base.len() - SS,
    ] {
        exercise(base[..len].to_vec());
    }
    let mut rng = Prng(9);
    let mut img = base.clone();
    for b in img.iter_mut().skip(PART_START as usize * SS) {
        *b = rng.next() as u8;
    }
    exercise(img);
    let iso = iso_rock_ridge().image;
    for len in [17 * SS, 20 * SS + 100, 21 * SS] {
        exercise(iso[..len].to_vec());
    }
    assert!(conformance::probe_garbage(&UdfDriver).iter().all(|m| !m));
}
