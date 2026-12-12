//! Deterministic property-based & crash/resume model suite for `DiskImager` and
//! `ImagingMap` (Track C4).
//!
//! Zero external dependencies: uses a deterministic SplitMix64 PRNG.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bib_io::device::is_fatal_device_error;
use bib_io::{
    BlockDevice, BlockStatus, DiskImager, ImagingMap, ImagingOptions, ImagingPhase, MapBlock,
};

const KIB: usize = 1024;

// ------------------------------------------------------------------ deterministic PRNG

#[derive(Clone, Copy, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn range_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        lo + self.next_usize(hi_inclusive - lo + 1)
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn fill_nonzero(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() as u8) % 255 + 1;
        }
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bib-io-prop-imager-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ------------------------------------------------------------------ simulated failing disk

/// Simulated failing disk supporting:
/// - permanently bad sectors
/// - intermittent (flaky) sectors that fail `r` times before succeeding
/// - cooperative `stop_flag` trigger after `k` reads (modeling crash/cancellation)
/// - fatal error injection (`ENXIO` / `BrokenPipe`) at read `k`
struct SimDisk {
    data: Vec<u8>,
    sector_size: u32,
    bad: BTreeSet<u64>,
    flaky: Mutex<BTreeMap<u64, u32>>,
    ops: AtomicUsize,
    fatal_at_op: Option<(usize, FatalKind)>,
}

#[derive(Clone, Copy, Debug)]
enum FatalKind {
    #[cfg(unix)]
    Enxio,
    #[cfg(unix)]
    Enodev,
    BrokenPipe,
}

impl FatalKind {
    fn to_io_error(self) -> io::Error {
        match self {
            #[cfg(unix)]
            FatalKind::Enxio => io::Error::from_raw_os_error(6),
            #[cfg(unix)]
            FatalKind::Enodev => io::Error::from_raw_os_error(19),
            FatalKind::BrokenPipe => io::Error::new(ErrorKind::BrokenPipe, "helper exited"),
        }
    }
}

impl SimDisk {
    fn new(data: Vec<u8>, sector_size: u32, bad: BTreeSet<u64>, flaky: BTreeMap<u64, u32>) -> Self {
        Self {
            data,
            sector_size,
            bad,
            flaky: Mutex::new(flaky),
            ops: AtomicUsize::new(0),
            fatal_at_op: None,
        }
    }

    fn with_fatal_at(mut self, op_index: usize, kind: FatalKind) -> Self {
        self.fatal_at_op = Some((op_index, kind));
        self
    }

    fn ops(&self) -> usize {
        self.ops.load(Ordering::Relaxed)
    }

    /// Ground-truth rescued image when all intermittent sectors recover and permanently
    /// bad sectors remain zero-filled.
    fn expected_image(&self) -> Vec<u8> {
        let mut out = self.data.clone();
        let ss = self.sector_size as usize;
        for &s in &self.bad {
            let a = (s as usize).saturating_mul(ss);
            if a < out.len() {
                let b = a.saturating_add(ss).min(out.len());
                out[a..b].fill(0);
            }
        }
        out
    }
}

impl BlockDevice for SimDisk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let op = self.ops.fetch_add(1, Ordering::Relaxed);
        if let Some((fatal_op, kind)) = self.fatal_at_op {
            if op >= fatal_op {
                return Err(kind.to_io_error());
            }
        }
        let total = self.data.len() as u64;
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(buf.len() as u64).min(total);
        let ss = u64::from(self.sector_size);
        let first = offset / ss;
        let last = (end - 1) / ss;

        let mut fail = self.bad.range(first..=last).next().is_some();
        if let Ok(mut guard) = self.flaky.lock() {
            for s in first..=last {
                if let Some(rem) = guard.get_mut(&s) {
                    if *rem > 0 {
                        *rem -= 1;
                        fail = true;
                    }
                }
            }
        }
        if fail {
            return Err(io::Error::other("injected media error"));
        }
        let n = (end - offset) as usize;
        buf[..n].copy_from_slice(&self.data[offset as usize..end as usize]);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn block_size(&self) -> u32 {
        self.sector_size
    }
}

// ------------------------------------------------------------------ mapfile invariants

/// Verifies that `map` strictly partitions `[0, disk_len)` with zero gaps, zero overlaps,
/// merged adjacent statuses, and consistent per-status byte totals.
fn assert_map_partitions(map: &ImagingMap, disk_len: u64, context: &str) {
    assert_eq!(map.size(), disk_len, "{context}: map.size() != disk_len");
    let blocks = map.blocks();
    if disk_len == 0 {
        assert!(
            blocks.is_empty(),
            "{context}: non-empty blocks for 0-len disk"
        );
        for st in BlockStatus::ALL {
            assert_eq!(map.bytes(st), 0, "{context}: non-zero total for 0-len disk");
        }
        return;
    }

    assert!(
        !blocks.is_empty(),
        "{context}: empty blocks for non-empty disk"
    );
    let mut cursor = 0u64;
    let mut prev_status: Option<BlockStatus> = None;
    let mut counted = [0u64; 5];

    for (i, b) in blocks.iter().enumerate() {
        assert_eq!(
            b.pos, cursor,
            "{context}: gap or overlap at block {i}: expected pos {cursor}, got {}",
            b.pos
        );
        assert!(b.size > 0, "{context}: zero-size block at index {i}");
        if let Some(prev) = prev_status {
            assert_ne!(
                b.status, prev,
                "{context}: unmerged adjacent blocks with same status {:?} at index {i}",
                b.status
            );
        }
        let idx = match b.status {
            BlockStatus::NonTried => 0,
            BlockStatus::NonTrimmed => 1,
            BlockStatus::NonSplit => 2,
            BlockStatus::BadSector => 3,
            BlockStatus::Finished => 4,
        };
        counted[idx] += b.size;
        cursor = b.end();
        prev_status = Some(b.status);
    }

    assert_eq!(
        cursor, disk_len,
        "{context}: blocks end at {cursor} instead of {disk_len}"
    );

    let mut total_sum = 0u64;
    for (idx, st) in BlockStatus::ALL.iter().enumerate() {
        assert_eq!(
            map.bytes(*st),
            counted[idx],
            "{context}: cached bytes({st:?}) disagrees with blocks"
        );
        total_sum += counted[idx];
    }
    assert_eq!(
        total_sum, disk_len,
        "{context}: total status sum != disk_len"
    );
}

/// Verifies that both JSON and GNU `ddrescue` serialization/deserialization are 100%
/// lossless for `map`.
fn assert_map_roundtrip_lossless(map: &ImagingMap, context: &str) {
    let json = map.to_json().expect("serialize json");
    let from_json = ImagingMap::from_json(&json).expect("deserialize json");
    assert_eq!(
        &from_json, map,
        "{context}: JSON mapfile round-trip was not lossless"
    );

    let ddr = map.to_ddrescue();
    let mut from_ddr = ImagingMap::parse_ddrescue(&ddr).expect("parse ddrescue");
    from_ddr.fit_to(map.size()).expect("fit_to");
    assert_eq!(
        &from_ddr, map,
        "{context}: GNU ddrescue mapfile round-trip was not lossless"
    );
}

// ------------------------------------------------------------------ tests

#[test]
fn prop_map_operations_and_serialization_roundtrip() {
    let mut rng = SplitMix64::new(0xC4_0001_AABB_CCDD);

    for case in 0..40 {
        // Include 0, 1, odd unaligned sizes, and multi-KiB sizes.
        let disk_len = match case {
            0 => 0u64,
            1 => 1,
            2 => 511,
            3 => 513,
            _ => rng.range_usize(512, 256 * KIB) as u64,
        };
        let mut map = ImagingMap::new(disk_len);
        assert_map_partitions(&map, disk_len, "initial");
        assert_map_roundtrip_lossless(&map, "initial");

        let phases = [
            ImagingPhase::Copying,
            ImagingPhase::Trimming,
            ImagingPhase::Splitting,
            ImagingPhase::Retrying,
            ImagingPhase::Finished,
        ];

        for step in 0..30 {
            if disk_len > 0 {
                let pos = rng.next_u64() % disk_len;
                let max_len = (disk_len - pos).min(16 * KIB as u64).max(1);
                let len = 1 + (rng.next_u64() % max_len);
                let status = BlockStatus::ALL[rng.next_usize(BlockStatus::ALL.len())];
                map.set_range(pos, len, status);
                map.set_current(
                    rng.next_u64() % (disk_len + 1),
                    phases[rng.next_usize(phases.len())],
                    rng.range_usize(1, 5) as u32,
                );
            }
            assert_map_partitions(&map, disk_len, &format!("case {case} step {step}"));
        }
        assert_map_roundtrip_lossless(&map, &format!("case {case} final"));

        // Reconstructing via `from_blocks` must also be identical.
        let rebuilt = ImagingMap::from_blocks(disk_len, map.blocks().iter().copied()).unwrap();
        assert_eq!(rebuilt.blocks(), map.blocks());
        assert_map_partitions(&rebuilt, disk_len, &format!("case {case} rebuilt"));
    }

    // Invalid overlapping or out-of-bounds blocks must be cleanly rejected.
    let overlap = vec![
        MapBlock {
            pos: 0,
            size: 100,
            status: BlockStatus::Finished,
        },
        MapBlock {
            pos: 50,
            size: 100,
            status: BlockStatus::BadSector,
        },
    ];
    assert!(ImagingMap::from_blocks(200, overlap).is_err());
}

#[test]
fn prop_imager_crash_resume_reverse_matches_uninterrupted() {
    let mut rng = SplitMix64::new(0xC4_0002_5EED_9876);
    let tmp = TempDir::new("crash-resume");

    for case in 0..20 {
        let sector_size = if rng.bool() { 512u32 } else { 4096u32 };
        let ss = sector_size as usize;
        let chunk_sectors = rng.range_usize(2, 8);
        let chunk_size = chunk_sectors * ss;

        // Mix aligned and unaligned disk sizes (including trailing partial sector).
        let num_sectors = rng.range_usize(12, 48);
        let unaligned_tail = if rng.bool() {
            rng.range_usize(1, ss - 1)
        } else {
            0
        };
        let disk_len = num_sectors * ss + unaligned_tail;
        let total_sectors = disk_len.div_ceil(ss) as u64;

        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        // Random permanent bad sectors + intermittent sectors succeeding on retry 1..=2.
        let mut bad = BTreeSet::new();
        let n_bad = rng.range_usize(1, (total_sectors as usize / 4).max(1));
        for _ in 0..n_bad {
            bad.insert(rng.next_u64() % total_sectors);
        }
        let mut flaky = BTreeMap::new();
        let n_flaky = rng.range_usize(1, 5);
        for _ in 0..n_flaky {
            let s = rng.next_u64() % total_sectors;
            if !bad.contains(&s) {
                flaky.insert(s, rng.range_usize(1, 2) as u32);
            }
        }

        let initial_reverse = rng.bool();
        let min_skip = (rng.range_usize(1, 3) * ss) as u64;
        let max_skip = (rng.range_usize(4, 8) * ss) as u64;

        // 1. Uninterrupted baseline single run.
        let baseline_disk = SimDisk::new(data.clone(), sector_size, bad.clone(), flaky.clone());
        let expected_img = baseline_disk.expected_image();
        let baseline_opts = ImagingOptions {
            chunk_size,
            sector_size,
            retry_bad_sectors: true,
            trim: true,
            split: true,
            max_retries: 4,
            min_skip_size: min_skip,
            skip_size: max_skip,
            reverse: initial_reverse,
            ..ImagingOptions::default()
        };
        let mut baseline_out = Cursor::new(Vec::new());
        let mut baseline_map = ImagingMap::new(disk_len as u64);
        let baseline_report = DiskImager::new(baseline_opts)
            .rescue(
                &baseline_disk,
                &mut baseline_out,
                &mut baseline_map,
                &mut |_| {},
            )
            .unwrap();
        assert!(baseline_report.completed && !baseline_report.cancelled);
        assert_eq!(baseline_report.phase, ImagingPhase::Finished);
        assert_eq!(
            baseline_report.rescued_bytes + baseline_report.bad_bytes,
            disk_len as u64
        );
        assert_map_partitions(&baseline_map, disk_len as u64, "baseline");
        assert_eq!(baseline_out.get_ref(), &expected_img);

        // 2. Crash/resume run: repeat 3..=5 forced stop_flag cancellations with JSON and
        //    GNU ddrescue mapfile save -> reload -> resume cycles and random reverse flips!
        let img_path = tmp.path().join(format!("case_{case}.img"));
        let json_map_path = tmp.path().join(format!("case_{case}.map.json"));
        let ddr_map_path = tmp.path().join(format!("case_{case}.ddrescue.map"));

        let crash_disk = SimDisk::new(data.clone(), sector_size, bad.clone(), flaky.clone());
        // Track remaining flaky failures across restarts via shared state.
        let shared_flaky = Arc::new(Mutex::new(flaky.clone()));

        struct SharedFlakyDisk {
            data: Vec<u8>,
            sector_size: u32,
            bad: BTreeSet<u64>,
            flaky: Arc<Mutex<BTreeMap<u64, u32>>>,
            ops: AtomicUsize,
            stop_after: Option<(usize, Arc<AtomicBool>)>,
        }
        impl BlockDevice for SharedFlakyDisk {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
                let op = self.ops.fetch_add(1, Ordering::Relaxed);
                if let Some((limit, ref flag)) = self.stop_after {
                    if op + 1 >= limit {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
                let total = self.data.len() as u64;
                if offset >= total || buf.is_empty() {
                    return Ok(0);
                }
                let end = offset.saturating_add(buf.len() as u64).min(total);
                let ss = u64::from(self.sector_size);
                let first = offset / ss;
                let last = (end - 1) / ss;
                let mut fail = self.bad.range(first..=last).next().is_some();
                if let Ok(mut g) = self.flaky.lock() {
                    for s in first..=last {
                        if let Some(rem) = g.get_mut(&s) {
                            if *rem > 0 {
                                *rem -= 1;
                                fail = true;
                            }
                        }
                    }
                }
                if fail {
                    return Err(io::Error::other("injected media error"));
                }
                let n = (end - offset) as usize;
                buf[..n].copy_from_slice(&self.data[offset as usize..end as usize]);
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
            fn block_size(&self) -> u32 {
                self.sector_size
            }
        }
        let _ = crash_disk; // only needed for expected_img reference above

        let planned_crashes = rng.range_usize(3, 5);
        let mut active_map_path = if rng.bool() {
            json_map_path.clone()
        } else {
            ddr_map_path.clone()
        };

        let mut completed = false;
        for cycle in 0..=planned_crashes {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_after = if cycle < planned_crashes {
                Some((rng.range_usize(1, 5), Arc::clone(&stop_flag)))
            } else {
                None
            };
            let dev = SharedFlakyDisk {
                data: data.clone(),
                sector_size,
                bad: bad.clone(),
                flaky: Arc::clone(&shared_flaky),
                ops: AtomicUsize::new(0),
                stop_after,
            };

            let reverse = rng.bool();
            let opts = ImagingOptions {
                chunk_size,
                sector_size,
                retry_bad_sectors: true,
                trim: true,
                split: true,
                max_retries: 4,
                min_skip_size: min_skip,
                skip_size: max_skip,
                overwrite: cycle == 0,
                reverse,
                mapfile_path: Some(active_map_path.clone()),
                checkpoint_interval: Duration::from_secs(0),
                stop_flag,
                ..ImagingOptions::default()
            };

            let report = DiskImager::new(opts)
                .image_to_path(&dev, &img_path, &mut |_| {})
                .unwrap_or_else(|e| panic!("case {case} cycle {cycle} failed: {e}"));

            // Reload saved mapfile, assert partition invariant and lossless conversion
            // between JSON and GNU ddrescue formats!
            let loaded = ImagingMap::load(&active_map_path).unwrap();
            assert_map_partitions(
                &loaded,
                disk_len as u64,
                &format!("case {case} cycle {cycle}"),
            );
            assert_map_roundtrip_lossless(&loaded, &format!("case {case} cycle {cycle}"));

            if report.completed {
                assert!(!report.cancelled);
                assert_eq!(report.phase, ImagingPhase::Finished);
                assert_eq!(
                    report.rescued_bytes + report.bad_bytes,
                    disk_len as u64,
                    "case {case}: rescued + bad != disk_len"
                );
                assert_eq!(loaded.bytes(BlockStatus::NonTried), 0);
                assert_eq!(loaded.bytes(BlockStatus::NonTrimmed), 0);
                assert_eq!(loaded.bytes(BlockStatus::NonSplit), 0);
                assert_eq!(
                    loaded.bytes(BlockStatus::Finished) + loaded.bytes(BlockStatus::BadSector),
                    disk_len as u64
                );
                completed = true;
                break;
            }
            assert!(report.cancelled);

            // Alternate between JSON and GNU ddrescue mapfile formats across resumes to
            // prove cross-format resume fidelity!
            let next_map_path = if active_map_path == json_map_path {
                ddr_map_path.clone()
            } else {
                json_map_path.clone()
            };
            loaded.save(&next_map_path).unwrap();
            let reloaded = ImagingMap::load(&next_map_path).unwrap();
            assert_eq!(
                reloaded, loaded,
                "case {case} cycle {cycle}: cross-format save/load"
            );
            active_map_path = next_map_path;
        }

        assert!(completed, "case {case}: crash/resume loop did not complete");
        let final_img = std::fs::read(&img_path).unwrap();
        assert_eq!(
            final_img.len(),
            disk_len,
            "case {case}: final image length mismatch"
        );
        assert_eq!(
            final_img,
            *baseline_out.get_ref(),
            "case {case}: crash/resume image differs from uninterrupted single run"
        );
        assert_eq!(
            final_img, expected_img,
            "case {case}: crash/resume image differs from expected ground truth"
        );
    }
}

#[test]
fn prop_imager_fatal_enxio_aborts_immediately_without_marking_rest_bad() {
    let mut rng = SplitMix64::new(0xC4_0003_FA7A_E410);

    #[cfg(unix)]
    let fatal_kinds = [FatalKind::Enxio, FatalKind::Enodev, FatalKind::BrokenPipe];
    #[cfg(not(unix))]
    let fatal_kinds = [FatalKind::BrokenPipe];

    for case in 0..24 {
        let sector_size = if rng.bool() { 512u32 } else { 4096u32 };
        let ss = sector_size as usize;
        let chunk_size = 4 * ss;
        let disk_len = 32 * ss + if rng.bool() { 137 } else { 0 };
        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        let mut bad = BTreeSet::new();
        if rng.bool() {
            bad.insert(2);
        }
        let fatal_op = rng.range_usize(0, 6);
        let kind = fatal_kinds[case % fatal_kinds.len()];
        let reverse = rng.bool();

        // 1. Multi-pass `rescue` aborts immediately on fatal error and keeps unvisited
        //    bytes as NonTried (never marks the rest bad).
        {
            let dev = SimDisk::new(data.clone(), sector_size, bad.clone(), BTreeMap::new())
                .with_fatal_at(fatal_op, kind);
            let opts = ImagingOptions {
                chunk_size,
                sector_size,
                reverse,
                retry_bad_sectors: true,
                trim: true,
                split: true,
                max_retries: 2,
                ..ImagingOptions::default()
            };
            let mut out = Cursor::new(Vec::new());
            let mut map = ImagingMap::new(disk_len as u64);
            let err = DiskImager::new(opts)
                .rescue(&dev, &mut out, &mut map, &mut |_| {})
                .expect_err("fatal error must abort rescue");
            assert!(
                is_fatal_device_error(&err),
                "case {case}: expected fatal error, got {err:?}"
            );
            assert_eq!(
                dev.ops(),
                fatal_op + 1,
                "case {case}: rescue issued extra reads after fatal error"
            );
            assert_map_partitions(&map, disk_len as u64, &format!("fatal case {case}"));
            // The remaining untouched region must still be NonTried, not marked unreadable!
            assert!(
                map.bytes(BlockStatus::NonTried) > 0,
                "case {case}: remaining bytes were wrongly marked instead of staying NonTried"
            );
            assert_eq!(
                map.bytes(BlockStatus::BadSector),
                0,
                "case {case}: fatal error should not mark sectors BadSector"
            );
        }

        // 2. Streaming `image_to_writer` also aborts immediately on fatal error.
        {
            let dev = SimDisk::new(data.clone(), sector_size, bad.clone(), BTreeMap::new())
                .with_fatal_at(fatal_op, kind);
            let opts = ImagingOptions {
                chunk_size,
                sector_size,
                retry_bad_sectors: true,
                ..ImagingOptions::default()
            };
            let mut sink = Vec::new();
            let err = DiskImager::new(opts)
                .image_to_writer(&dev, &mut sink, &mut |_| {})
                .expect_err("fatal error must abort image_to_writer");
            assert!(
                is_fatal_device_error(&err),
                "case {case}: expected fatal error from streaming imager, got {err:?}"
            );
            assert_eq!(
                dev.ops(),
                fatal_op + 1,
                "case {case}: streaming imager issued extra reads after fatal error"
            );
        }
    }
}
