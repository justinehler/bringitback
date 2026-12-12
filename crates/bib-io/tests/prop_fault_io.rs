//! Deterministic property-based & fault-injection suite for `TolerantBlockDevice` and
//! `CachedBlockDevice` (Track A4).
//!
//! Zero external dependencies: uses a deterministic SplitMix64 PRNG so every case
//! reproduces identically across runs and platforms.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use bib_io::device::is_fatal_device_error;
use bib_io::{BlockDevice, CachedBlockDevice, TolerantBlockDevice};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const CACHE_PAGE_SIZE: usize = 16 * KIB;
const MAX_CONSECUTIVE_BAD_SECTORS: usize = 64;
const MAX_BAD_RANGES: usize = 65_536;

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

    /// Generates non-zero ground-truth bytes so healthy data can never be confused with
    /// zero-filled bad sectors.
    fn fill_nonzero(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            let v = (self.next_u64() as u8) % 255 + 1;
            *b = v;
        }
    }
}

// ------------------------------------------------------------------ fault-injecting device

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SectorFault {
    MediaError,
    NotFoundHole,
    UnexpectedEofHole,
}

impl SectorFault {
    fn to_io_error(self) -> io::Error {
        match self {
            SectorFault::MediaError => io::Error::other("injected bad sector"),
            SectorFault::NotFoundHole => io::Error::new(ErrorKind::NotFound, "missing member hole"),
            SectorFault::UnexpectedEofHole => {
                io::Error::new(ErrorKind::UnexpectedEof, "truncated extent hole")
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum FatalFaultKind {
    BrokenPipe,
    ConnectionReset,
    ConnectionAborted,
    PermissionDenied,
    #[cfg(unix)]
    Enxio,
    #[cfg(unix)]
    Enodev,
    #[cfg(unix)]
    Ebadf,
}

impl FatalFaultKind {
    const ALL: &'static [FatalFaultKind] = &[
        FatalFaultKind::BrokenPipe,
        FatalFaultKind::ConnectionReset,
        FatalFaultKind::ConnectionAborted,
        FatalFaultKind::PermissionDenied,
        #[cfg(unix)]
        FatalFaultKind::Enxio,
        #[cfg(unix)]
        FatalFaultKind::Enodev,
        #[cfg(unix)]
        FatalFaultKind::Ebadf,
    ];

    fn to_io_error(self) -> io::Error {
        match self {
            FatalFaultKind::BrokenPipe => io::Error::new(ErrorKind::BrokenPipe, "helper died"),
            FatalFaultKind::ConnectionReset => {
                io::Error::new(ErrorKind::ConnectionReset, "transport reset")
            }
            FatalFaultKind::ConnectionAborted => {
                io::Error::new(ErrorKind::ConnectionAborted, "transport aborted")
            }
            FatalFaultKind::PermissionDenied => {
                io::Error::new(ErrorKind::PermissionDenied, "permission revoked")
            }
            #[cfg(unix)]
            FatalFaultKind::Enxio => io::Error::from_raw_os_error(6),
            #[cfg(unix)]
            FatalFaultKind::Enodev => io::Error::from_raw_os_error(19),
            #[cfg(unix)]
            FatalFaultKind::Ebadf => io::Error::from_raw_os_error(9),
        }
    }
}

struct FaultDevice {
    data: Vec<u8>,
    sector_size: u32,
    /// Map from sector index -> non-fatal fault kind.
    faults: BTreeMap<u64, SectorFault>,
    /// Optional fatal error injected on the `k`-th (0-indexed) `read_at` call.
    fatal_at_op: Option<(usize, FatalFaultKind)>,
    op_count: AtomicUsize,
    /// Recorded `(offset, len)` of every underlying `read_at` call.
    log: Mutex<Vec<(u64, usize)>>,
}

impl FaultDevice {
    fn new(data: Vec<u8>, sector_size: u32, faults: BTreeMap<u64, SectorFault>) -> Self {
        Self {
            data,
            sector_size,
            faults,
            fatal_at_op: None,
            op_count: AtomicUsize::new(0),
            log: Mutex::new(Vec::new()),
        }
    }

    fn with_fatal_at(mut self, op_index: usize, kind: FatalFaultKind) -> Self {
        self.fatal_at_op = Some((op_index, kind));
        self
    }

    fn ops(&self) -> usize {
        self.op_count.load(Ordering::Relaxed)
    }

    fn reset_ops(&self) {
        self.op_count.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.log.lock() {
            guard.clear();
        }
    }

    fn recorded_reads(&self) -> Vec<(u64, usize)> {
        self.log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn is_bad_byte(&self, byte_off: u64) -> bool {
        let sector = byte_off / u64::from(self.sector_size);
        self.faults.contains_key(&sector)
    }
}

impl BlockDevice for FaultDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let op = self.op_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.log.lock() {
            guard.push((offset, buf.len()));
        }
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
        let first_sec = offset / ss;
        let last_sec = (end - 1) / ss;
        if let Some((_, &fault)) = self.faults.range(first_sec..=last_sec).next() {
            return Err(fault.to_io_error());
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

// ------------------------------------------------------------------ invariant helpers

fn assert_ranges_well_formed(ranges: &[(u64, u64)], label: &str) {
    assert!(
        ranges.len() <= MAX_BAD_RANGES,
        "{label}: exceeded cap ({})",
        ranges.len()
    );
    for (i, &(s, e)) in ranges.iter().enumerate() {
        assert!(s < e, "{label}[{i}]: empty/inverted range ({s}, {e})");
        if i > 0 {
            let (ps, pe) = ranges[i - 1];
            assert!(
                pe < s,
                "{label}[{i}]: not strictly disjoint & coalesced: ({ps}, {pe}) vs ({s}, {e})"
            );
        }
    }
}

fn contains_byte(ranges: &[(u64, u64)], byte_off: u64) -> bool {
    let idx = ranges.partition_point(|&(_, e)| e <= byte_off);
    ranges
        .get(idx)
        .is_some_and(|&(s, e)| byte_off >= s && byte_off < e)
}

fn generate_fault_map(
    rng: &mut SplitMix64,
    num_sectors: u64,
    allow_large_cluster: bool,
) -> BTreeMap<u64, SectorFault> {
    let mut map = BTreeMap::new();
    let pick_fault = |rng: &mut SplitMix64| match rng.next_usize(3) {
        0 => SectorFault::MediaError,
        1 => SectorFault::NotFoundHole,
        _ => SectorFault::UnexpectedEofHole,
    };

    // Boundary sectors (first and/or last).
    if num_sectors > 0 && rng.bool() {
        map.insert(0, pick_fault(rng));
    }
    if num_sectors > 1 && rng.bool() {
        map.insert(num_sectors - 1, pick_fault(rng));
    }

    // Isolated random bad sectors.
    let isolated = rng.range_usize(1, 12);
    for _ in 0..isolated {
        let s = rng.next_u64() % num_sectors.max(1);
        map.insert(s, pick_fault(rng));
    }

    // Small clusters (2..=12 sectors).
    let small_clusters = rng.range_usize(0, 3);
    for _ in 0..small_clusters {
        let start = rng.next_u64() % num_sectors.max(1);
        let len = rng.range_usize(2, 12) as u64;
        let f = pick_fault(rng);
        for s in start..start.saturating_add(len).min(num_sectors) {
            map.insert(s, f);
        }
    }

    // Optional large dead cluster (> 64 consecutive bad sectors) followed by a healthy tail.
    if allow_large_cluster && num_sectors > 120 {
        let cluster_len = rng.range_usize(70, 140) as u64;
        let max_start = num_sectors.saturating_sub(cluster_len + 32);
        if max_start > 0 {
            let start = rng.next_u64() % max_start;
            let f = pick_fault(rng);
            for s in start..start + cluster_len {
                map.insert(s, f);
            }
            // Guarantee a healthy tail right after the dead region so tail recovery is tested.
            for s in (start + cluster_len)..(start + cluster_len + 32).min(num_sectors) {
                map.remove(&s);
            }
        }
    }

    map
}

// ------------------------------------------------------------------ tests

#[test]
fn prop_tolerant_ragged_reads_accuracy_and_invariants() {
    let mut rng = SplitMix64::new(0xA4_0001_5EED_CAFE);

    for case in 0..24 {
        let sector_size = if rng.bool() { 512u32 } else { 4096u32 };
        let ss = sector_size as usize;
        // Include both sector-aligned and unaligned disk sizes, with enough sectors for
        // >64-sector dead regions when sector_size == 512 (and moderate size for 4096).
        let num_sectors = if sector_size == 512 {
            rng.range_usize(180, 420)
        } else {
            rng.range_usize(40, 160)
        };
        let tail_extra = if rng.bool() {
            rng.range_usize(1, ss - 1)
        } else {
            0
        };
        let disk_len = num_sectors * ss + tail_extra;
        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        let total_sectors = disk_len.div_ceil(ss) as u64;
        let faults = generate_fault_map(&mut rng, total_sectors, true);
        let mut is_bad_sector = vec![false; total_sectors as usize];
        for &s in faults.keys() {
            is_bad_sector[s as usize] = true;
        }
        let dev = TolerantBlockDevice::with_sector_size(
            FaultDevice::new(data.clone(), sector_size, faults.clone()),
            sector_size,
        );

        // Perform 25 overlapping ragged reads including past-EOF, empty, 1-byte,
        // sector-straddling, and large multi-cluster reads.
        for read_idx in 0..25 {
            let (off, req_len) = match read_idx {
                0 => (0usize, disk_len), // full-disk read exercising skip-ahead + tail
                1 => (disk_len.saturating_sub(17), 64), // straddling EOF
                2 => (disk_len, 32),     // at EOF
                3 => (disk_len + 500, 16), // past EOF
                4 => (0, 0),             // zero-length read
                _ => {
                    let off = rng.next_usize(disk_len);
                    let max_len = (disk_len - off + 64).min(96 * KIB);
                    let len = rng.range_usize(1, max_len.max(1));
                    (off, len)
                }
            };

            let mut buf = vec![0xEEu8; req_len];
            let got = dev
                .read_at(off as u64, &mut buf)
                .unwrap_or_else(|e| panic!("case {case} read {read_idx} unexpected err: {e}"));
            let expected_got = if off >= disk_len {
                0
            } else {
                req_len.min(disk_len - off)
            };
            assert_eq!(got, expected_got, "case {case} read {read_idx}: short read");

            let bad_ranges = dev.bad_ranges();
            let skipped_ranges = dev.skipped_ranges();
            assert_ranges_well_formed(&bad_ranges, "bad_ranges");
            assert_ranges_well_formed(&skipped_ranges, "skipped_ranges");

            // Every recorded bad range must cover ONLY actually faulty sectors.
            for &(bs, be) in &bad_ranges {
                assert_eq!(bs % u64::from(sector_size), 0);
                assert_eq!(be % u64::from(sector_size), 0);
                let mut p = bs;
                while p < be {
                    assert!(
                        dev.inner().is_bad_byte(p),
                        "case {case}: healthy byte {p} permanently marked bad in {bad_ranges:?}"
                    );
                    p += u64::from(sector_size);
                }
            }

            // Verify every returned byte (sector-by-sector for speed):
            // - Bad/hole bytes MUST be 0x00.
            // - Healthy bytes MUST equal ground truth, OR (if skip-ahead zeroed them during
            //   this large read) must be covered by `skipped_ranges()` and NOT `bad_ranges()`.
            let mut pos = 0usize;
            while pos < got {
                let abs = off + pos;
                let sec_idx = abs / ss;
                let sec_end = ((sec_idx + 1) * ss).min(off + got);
                let slice_len = sec_end - abs;
                let got_slice = &buf[pos..pos + slice_len];
                if is_bad_sector[sec_idx] {
                    assert!(
                        got_slice.iter().all(|&b| b == 0),
                        "case {case} read {read_idx}: bad sector {sec_idx} at {abs} not zeroed"
                    );
                } else if got_slice != &data[abs..sec_end] {
                    assert!(
                        got_slice.iter().all(|&b| b == 0),
                        "case {case} read {read_idx}: healthy sector {sec_idx} at {abs} corrupted"
                    );
                    assert!(
                        contains_byte(&skipped_ranges, abs as u64),
                        "case {case} read {read_idx}: healthy byte at {abs} zeroed without being in skipped_ranges"
                    );
                    assert!(
                        !contains_byte(&bad_ranges, abs as u64),
                        "case {case} read {read_idx}: skipped healthy byte at {abs} leaked into bad_ranges"
                    );
                }
                pos += slice_len;
            }
        }

        // Re-reading every healthy sector individually (including any previously skipped
        // ones) must recover 100% of ground truth and clear those bytes from skipped_ranges.
        for s in 0..total_sectors {
            if faults.contains_key(&s) {
                continue;
            }
            let off = (s as usize) * ss;
            let len = ss.min(disk_len - off);
            let mut sec = vec![0xDDu8; len];
            let n = dev.read_at(off as u64, &mut sec).unwrap();
            assert_eq!(n, len);
            assert_eq!(
                sec,
                data[off..off + len],
                "case {case}: healthy sector {s} failed recovery on re-read"
            );
        }
        let final_skipped = dev.skipped_ranges();
        assert_ranges_well_formed(&final_skipped, "final_skipped");
        for &(ss_start, ss_end) in &final_skipped {
            let mut p = ss_start;
            while p < ss_end && p < disk_len as u64 {
                assert!(
                    dev.inner().is_bad_byte(p),
                    "case {case}: healthy byte {p} remained in skipped_ranges after re-read"
                );
                p += u64::from(sector_size);
            }
        }
    }
}

#[test]
fn prop_tolerant_dead_region_tail_recovery_and_read_complexity() {
    let mut rng = SplitMix64::new(0xA4_0002_DEAD_BEEF);

    // Test both 512 and 4096 sector sizes with large contiguous dead regions of varying
    // length M followed by a healthy tail.
    for &(sector_size, dead_sectors, tail_sectors) in &[
        (512u32, 100u64, 512u64),
        (512, 512, 1024),
        (512, 2048, 2048), // 1 MiB dead + 1 MiB good tail
        (512, 6144, 2048), // 3 MiB dead + 1 MiB good tail
        (4096, 80, 128),
        (4096, 512, 256), // 2 MiB dead + 1 MiB good tail
    ] {
        let ss = sector_size as usize;
        let lead_sectors = rng.range_usize(1, 16) as u64;
        let total_sectors = lead_sectors + dead_sectors + tail_sectors;
        let disk_len = (total_sectors as usize) * ss;
        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        let dead_start = lead_sectors;
        let dead_end = lead_sectors + dead_sectors;
        let mut faults = BTreeMap::new();
        for s in dead_start..dead_end {
            let kind = match (s % 3) as usize {
                0 => SectorFault::MediaError,
                1 => SectorFault::NotFoundHole,
                _ => SectorFault::UnexpectedEofHole,
            };
            faults.insert(s, kind);
        }

        let dev = TolerantBlockDevice::with_sector_size(
            FaultDevice::new(data.clone(), sector_size, faults),
            sector_size,
        );

        let mut buf = vec![0xAAu8; disk_len];
        let got = dev.read_at(0, &mut buf).unwrap();
        assert_eq!(got, disk_len);

        let reads = dev.inner().ops();
        let bad_ranges = dev.bad_ranges();
        assert_ranges_well_formed(&bad_ranges, "dead_region_bad");

        // 1. Lead healthy prefix must match ground truth exactly.
        let lead_bytes = (lead_sectors as usize) * ss;
        assert_eq!(buf[..lead_bytes], data[..lead_bytes]);

        // 2. Dead region must be all zeros.
        let dead_end_bytes = (dead_end as usize) * ss;
        assert!(buf[lead_bytes..dead_end_bytes].iter().all(|&b| b == 0));

        // 3. Good tail after the dead region must recover (at most one skip window <= 1 MiB
        //    is skipped before a probe lands in the good tail and resumes normal reads).
        let first_tail_good = buf[dead_end_bytes..]
            .iter()
            .position(|&b| b != 0)
            .map(|p| dead_end_bytes + p)
            .expect("good tail after dead region was not recovered");
        assert_eq!(
            buf[first_tail_good..],
            data[first_tail_good..],
            "good tail after first recovered byte must match ground truth"
        );
        // No healthy byte past dead_end_bytes is permanently recorded in bad_ranges().
        assert!(
            bad_ranges.iter().all(|&(_, e)| e <= dead_end_bytes as u64),
            "healthy tail leaked into bad_ranges: {bad_ranges:?}"
        );

        // 4. Read complexity: O(log M + MAX_CONSECUTIVE_BAD_SECTORS) per window, far below
        //    scanning every dead sector individually (and bounded by skip-ahead math).
        let dead_bytes = dead_sectors * u64::from(sector_size);
        let mib_windows = dead_bytes.div_ceil(MIB as u64) as usize;
        let log_m = (dead_sectors.next_power_of_two().trailing_zeros() as usize).max(1);
        let budget = 4 * MAX_CONSECUTIVE_BAD_SECTORS + 32 * log_m + 32 * mib_windows;
        assert!(
            reads <= budget,
            "sector={sector_size} dead={dead_sectors}: too many underlying reads ({reads} > {budget})"
        );
    }
}

#[test]
fn prop_cached_device_remembers_failed_pages_and_preserves_boundaries() {
    let mut rng = SplitMix64::new(0xA4_0003_CACE_1234);

    for case in 0..20 {
        let sector_size = if rng.bool() { 512u32 } else { 4096u32 };
        let ss = sector_size as usize;
        // 12..=24 pages (192 KiB .. 384 KiB), optionally unaligned final page.
        let num_pages = rng.range_usize(12, 24);
        let extra = if rng.bool() {
            rng.range_usize(1, CACHE_PAGE_SIZE - 1)
        } else {
            0
        };
        let disk_len = num_pages * CACHE_PAGE_SIZE + extra;
        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        // Pick 2..=5 distinct pages to contain a single bad sector in their upper half,
        // leaving the lower half of each failed page readable.
        let mut faults = BTreeMap::new();
        let mut failed_pages = BTreeSet::new();
        let n_bad_pages = rng.range_usize(2, 5);
        while failed_pages.len() < n_bad_pages {
            let p = rng.next_usize(num_pages);
            failed_pages.insert(p);
            let bad_byte = p * CACHE_PAGE_SIZE + 3 * (CACHE_PAGE_SIZE / 4);
            faults.insert((bad_byte / ss) as u64, SectorFault::MediaError);
        }

        let inner = FaultDevice::new(data.clone(), sector_size, faults.clone());
        let cached = CachedBlockDevice::with_capacity(inner, 8 * CACHE_PAGE_SIZE);

        // Repeatedly read healthy sub-ranges of every failed page.
        for &p in &failed_pages {
            let healthy_off = (p * CACHE_PAGE_SIZE) as u64;
            let mut buf = vec![0u8; ss];
            for _ in 0..6 {
                let n = cached.read_at(healthy_off, &mut buf).unwrap();
                assert_eq!(n, ss);
                assert_eq!(buf, data[healthy_off as usize..healthy_off as usize + ss]);
            }
            // Reading the bad sector itself still returns Err.
            let bad_off = (p * CACHE_PAGE_SIZE + 3 * (CACHE_PAGE_SIZE / 4)) as u64;
            let mut bad_buf = vec![0u8; ss];
            assert!(
                cached.read_at(bad_off, &mut bad_buf).is_err(),
                "case {case}: bad sector at {bad_off} should fail"
            );
        }

        // Verify that for every failed page, the widened full-page fetch was attempted at
        // most ONCE (remembered in `failed`), never repeatedly re-issued.
        let log = cached.inner().recorded_reads();
        for &p in &failed_pages {
            let page_off = (p * CACHE_PAGE_SIZE) as u64;
            let page_len = CACHE_PAGE_SIZE.min(disk_len - p * CACHE_PAGE_SIZE);
            let full_page_reads = log
                .iter()
                .filter(|&&(off, len)| off == page_off && len == page_len)
                .count();
            assert_eq!(
                full_page_reads, 1,
                "case {case}: failed page {p} had {full_page_reads} full-page reads (expected 1)"
            );
        }

        // Verify healthy pages ARE cached and serve repeated ragged reads with zero extra
        // underlying reads.
        let healthy_page = (0..num_pages).find(|p| !failed_pages.contains(p)).unwrap();
        let hp_off = (healthy_page * CACHE_PAGE_SIZE) as u64;
        let mut small = vec![0u8; 300];
        cached.read_exact_at(hp_off + 13, &mut small).unwrap();
        assert_eq!(small, data[hp_off as usize + 13..hp_off as usize + 313]);
        let ops_after_fill = cached.inner().ops();
        for _ in 0..10 {
            let off = hp_off as usize + rng.next_usize(CACHE_PAGE_SIZE - 512);
            let len = rng.range_usize(1, 512);
            let mut b = vec![0u8; len];
            cached.read_exact_at(off as u64, &mut b).unwrap();
            assert_eq!(b, data[off..off + len]);
        }
        assert_eq!(
            cached.inner().ops(),
            ops_after_fill,
            "case {case}: cached healthy page should not re-issue reads"
        );
    }
}

#[test]
fn prop_fatal_errors_abort_immediately_never_zero_fill() {
    let mut rng = SplitMix64::new(0xA4_0004_FA7A_1E22);

    for case in 0..48 {
        let sector_size = if rng.bool() { 512u32 } else { 4096u32 };
        let ss = sector_size as usize;
        let num_sectors = rng.range_usize(80, 160);
        let disk_len = num_sectors * ss;
        let mut data = vec![0u8; disk_len];
        rng.fill_nonzero(&mut data);

        // Include some non-fatal bad sectors before the fatal op so we also exercise fatal
        // errors occurring mid-subdivision and mid-skip-ahead!
        let mut faults = BTreeMap::new();
        if rng.bool() {
            for s in 0..72u64.min(num_sectors as u64) {
                faults.insert(s, SectorFault::MediaError);
            }
        } else {
            for _ in 0..4 {
                faults.insert(
                    rng.next_u64() % num_sectors as u64,
                    SectorFault::NotFoundHole,
                );
            }
        }

        let fatal_kind = FatalFaultKind::ALL[case % FatalFaultKind::ALL.len()];
        let fatal_op = rng.range_usize(0, 12);

        // 1. TolerantBlockDevice directly
        {
            let inner = FaultDevice::new(data.clone(), sector_size, faults.clone())
                .with_fatal_at(fatal_op, fatal_kind);
            let tolerant = TolerantBlockDevice::with_sector_size(inner, sector_size);
            let mut saw_fatal = false;
            let mut ops_at_fatal = 0usize;
            for _ in 0..20 {
                let off = rng.next_usize(disk_len);
                let len = rng.range_usize(1, (disk_len - off).min(64 * KIB));
                let mut buf = vec![0xCCu8; len];
                match tolerant.read_at(off as u64, &mut buf) {
                    Ok(_) => {}
                    Err(e) => {
                        assert!(
                            is_fatal_device_error(&e),
                            "case {case}: expected fatal error, got {e:?}"
                        );
                        saw_fatal = true;
                        ops_at_fatal = tolerant.inner().ops();
                        break;
                    }
                }
            }
            assert!(
                saw_fatal,
                "case {case} ({fatal_kind:?} @ op {fatal_op}): TolerantBlockDevice swallowed fatal error"
            );
            // Must abort immediately on the triggering op (no extra retries after fatal_op).
            assert_eq!(
                ops_at_fatal,
                fatal_op + 1,
                "case {case}: TolerantBlockDevice issued extra reads after fatal error"
            );
        }

        // 2. CachedBlockDevice directly (both cached <= 64 KiB and bypass > 64 KiB paths)
        {
            let inner = FaultDevice::new(data.clone(), sector_size, faults.clone())
                .with_fatal_at(fatal_op, fatal_kind);
            let cached = CachedBlockDevice::with_capacity(inner, 4 * CACHE_PAGE_SIZE);
            let mut saw_fatal = false;
            let mut ops_at_fatal = 0usize;
            for iter in 0..25 {
                let off = rng.next_usize(disk_len);
                let len = if iter % 4 == 0 {
                    // Exercise bypass path (> 64 KiB) when disk_len allows.
                    rng.range_usize(1, disk_len - off)
                } else {
                    rng.range_usize(1, (disk_len - off).min(24 * KIB))
                };
                let mut buf = vec![0xCCu8; len];
                match cached.read_at(off as u64, &mut buf) {
                    Ok(_) => {}
                    Err(e) if is_fatal_device_error(&e) => {
                        saw_fatal = true;
                        ops_at_fatal = cached.inner().ops();
                        break;
                    }
                    Err(_) => {
                        // Non-fatal sector error before fatal_op is expected for raw CachedBlockDevice.
                    }
                }
            }
            assert!(
                saw_fatal,
                "case {case} ({fatal_kind:?} @ op {fatal_op}): CachedBlockDevice swallowed fatal error"
            );
            assert_eq!(
                ops_at_fatal,
                fatal_op + 1,
                "case {case}: CachedBlockDevice issued extra reads after fatal error"
            );
        }

        // 3. Layered stack: CachedBlockDevice<TolerantBlockDevice<FaultDevice>>
        {
            let inner = FaultDevice::new(data.clone(), sector_size, faults.clone())
                .with_fatal_at(fatal_op, fatal_kind);
            let stack = CachedBlockDevice::with_capacity(
                TolerantBlockDevice::with_sector_size(inner, sector_size),
                4 * CACHE_PAGE_SIZE,
            );
            let mut saw_fatal = false;
            for _ in 0..25 {
                let off = rng.next_usize(disk_len);
                let len = rng.range_usize(1, (disk_len - off).min(32 * KIB));
                let mut buf = vec![0xCCu8; len];
                match stack.read_at(off as u64, &mut buf) {
                    Ok(_) => {}
                    Err(e) => {
                        assert!(
                            is_fatal_device_error(&e),
                            "case {case}: layered stack returned non-fatal err: {e:?}"
                        );
                        saw_fatal = true;
                        assert_eq!(stack.inner().inner().ops(), fatal_op + 1);
                        break;
                    }
                }
            }
            assert!(
                saw_fatal,
                "case {case}: layered Cached<Tolerant> swallowed fatal error"
            );
        }
    }
}

#[test]
fn prop_tolerant_holes_are_not_fatal_and_coalesce() {
    let mut rng = SplitMix64::new(0xA4_0005_401E_5EED);
    let sector_size = 512u32;
    let disk_len = 64 * KIB;
    let mut data = vec![0u8; disk_len];
    rng.fill_nonzero(&mut data);

    // Adjacent NotFound and UnexpectedEof holes must coalesce into a single bad range.
    let mut faults = BTreeMap::new();
    for s in 10..15u64 {
        faults.insert(s, SectorFault::NotFoundHole);
    }
    for s in 15..20u64 {
        faults.insert(s, SectorFault::UnexpectedEofHole);
    }
    for s in 20..24u64 {
        faults.insert(s, SectorFault::MediaError);
    }
    let dev = TolerantBlockDevice::with_sector_size(
        FaultDevice::new(data.clone(), sector_size, faults),
        sector_size,
    );

    let mut out = vec![0xFFu8; disk_len];
    assert_eq!(dev.read_at(0, &mut out).unwrap(), disk_len);
    assert_eq!(out[..10 * 512], data[..10 * 512]);
    assert!(out[10 * 512..24 * 512].iter().all(|&b| b == 0));
    assert_eq!(out[24 * 512..], data[24 * 512..]);
    assert_eq!(dev.bad_ranges(), vec![(10 * 512, 24 * 512)]);
    assert_eq!(dev.bad_sector_count(), 14);
    assert_eq!(dev.skipped_bytes(), 0);

    // Subsequent read overlapping the known-bad range does not re-read those bad sectors.
    dev.inner().reset_ops();
    let mut sub = vec![0xFFu8; 4 * 512];
    assert_eq!(dev.read_at(12 * 512, &mut sub).unwrap(), 4 * 512);
    assert!(sub.iter().all(|&b| b == 0));
    assert_eq!(dev.inner().ops(), 0);
}
