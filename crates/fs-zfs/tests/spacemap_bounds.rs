//! Hostile metaslab space maps (a 1 GiB `smp_length` over a few real blocks, a space
//! map shared between metaslabs, a hole-only object claiming 2^40 blocks) must build
//! the allocation bitmap quickly, in bounded memory, without trusting the duplicate.
//!
//! This is its own test binary so the peak-RSS check is not disturbed by other tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bib_fs::{FilesystemDriver, MountedFs, RecoveryHealth};
use bib_io::MemoryBlockDevice;
use common::{build, Options, MS_SHIFT};
use fs_zfs::blkptr::VDEV_LABEL_START;
use fs_zfs::ZfsDriver;

fn open(img: Vec<u8>) -> Box<dyn MountedFs> {
    ZfsDriver
        .open(Arc::new(MemoryBlockDevice::new(img)))
        .expect("open")
}

/// Peak resident set size of this process (Linux only).
fn peak_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()
}

#[test]
fn hostile_space_maps_are_bounded() {
    let normal = build(Options::default());
    let hostile = build(Options {
        hostile_space_maps: true,
        ..Options::default()
    });
    let good = open(normal.image.clone())
        .allocation_bitmap()
        .unwrap()
        .unwrap();

    let fs = open(hostile.image.clone());
    let before = peak_rss_kib();
    let t = Instant::now();
    let bm = fs
        .allocation_bitmap()
        .unwrap()
        .expect("bitmap still builds");
    let took = t.elapsed();
    assert!(took < Duration::from_secs(30), "took {took:?}");
    if let (Some(b), Some(a)) = (before, peak_rss_kib()) {
        // The old decoder materialised the claimed 1 GiB (plus its word and entry
        // vectors) for each of the three metaslabs.
        assert!(
            a.saturating_sub(b) < 256 * 1024,
            "peak RSS grew {} KiB",
            a - b
        );
    }

    // Metaslab 1 lists metaslab 0's space map: its own state is unknown, so the whole
    // metaslab is reported allocated rather than decoded a second time at the wrong
    // base.
    let ms = 1u64 << MS_SHIFT;
    assert_eq!(
        bm.is_range_allocated(VDEV_LABEL_START + ms, ms),
        RecoveryHealth::Overwritten
    );
    // Metaslabs 0 and 2 still decode their real entries: every allocation the honest
    // pool reports agrees (skipping each metaslab's first unit, which the zero tail of
    // the clamped final block marks allocated).
    let mut checked = 0;
    for &(off, len, tag) in &hostile.allocs {
        let last = off + len.max(1) - 1;
        if off >> MS_SHIFT == 1 || last >> MS_SHIFT == 1 || off % ms < 512 {
            continue;
        }
        let at = VDEV_LABEL_START + off;
        assert_eq!(
            bm.is_range_allocated(at, len),
            good.is_range_allocated(at, len),
            "{tag:?} at {off:#x}+{len}"
        );
        checked += 1;
    }
    assert!(checked > 10, "{checked}");
}
