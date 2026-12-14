//! Deterministic property-based and structured-fuzz suite for `fs-ntfs`.
//!
//! Zero extra dependencies: a SplitMix64 PRNG drives every generator, and every failure
//! reports its property, case and seed (small inputs are shrunk first), so it reproduces
//! exactly on any machine.
//!
//! Properties:
//! * **Data runs**: a reference decoder (128-bit arithmetic) agrees with
//!   [`decode_runs`] on adversarial mapping-pairs streams (sparse runs, signed and
//!   negative LCN deltas, 8-byte fields, oversized / zero-length headers, truncation);
//!   decoded runs re-encode losslessly; [`runs_to_extents`] maps every byte exactly and
//!   stays inside the stream, the volume and the initialized size.
//! * **LZNT1**: a test-side compressor round-trips through [`decompress`] and
//!   [`read_compressed`]; truncated chunks, oversized chunk headers, impossible
//!   back-references and short "uncompressed" chunks are errors — never zero-filled
//!   output — and damage never changes the chunks before it.
//! * **Mutated volumes**: MFT record headers, USA fixups, attribute headers, mapping
//!   pairs, `$ATTRIBUTE_LIST` loops, parent-directory cycles, `$I30` indexes,
//!   `$UsnJrnl`, boot-sector geometry and swept orphan records, mounted on a
//!   read-counting device under a watchdog: `open`, both scan depths, the allocation
//!   bitmap, history views and reads of every discovered entry never panic, never hang,
//!   keep the read contract and read a bounded number of bytes.
//! * **Duplicate collapse**: swept copies of one `(record, sequence)` collapse to the
//!   same single entry whatever the sweep's chunking or the order its chunks arrive in.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::type_complexity
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use bib_fs::conformance::{check_entries, check_stream_events, ChunkedSweep, TestMountedExt};
use bib_fs::{
    BibFsError, BlockSweep, EntryKind, FilesystemDriver, FsEntry, MountedFs, ScanMode, ScanOptions,
    SweepObserver, SweepReport,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::layout::*;
use common::*;
use fs_ntfs::fixup::{apply_fixups, protect};
use fs_ntfs::lznt1::{decompress, read_compressed};
use fs_ntfs::runs::{decode_runs, encode_runs, runs_to_extents, DataRun};
use fs_ntfs::usn::encode_v2;
use fs_ntfs::NtfsDriver;

// ------------------------------------------------------------------ deterministic PRNG

#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`0` when `n == 0`).
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    fn index(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }

    /// Uniform in `lo..=hi`.
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            c.copy_from_slice(&w[..c.len()]);
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.index(items.len())]
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.index(i + 1);
            v.swap(i, j);
        }
    }

    /// An adversarial value of a `width`-byte field: zero, one, all ones, sign
    /// boundaries, powers of two, small and random values.
    fn edge(&mut self, width: usize) -> u64 {
        let max = if width >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * width)) - 1
        };
        let v = match self.below(10) {
            0 => 0,
            1 => 1,
            2 => max,
            3 => max >> 1,
            4 => (max >> 1) + 1,
            5 => self.below(16),
            6 => self.below(4096),
            7 => 1u64 << self.below(8 * width as u64),
            8 => (1u64 << self.below(8 * width as u64)).wrapping_sub(1),
            _ => self.next_u64(),
        };
        v & max
    }
}

// ------------------------------------------------------------------ property harness

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".into())
}

fn run_prop<T>(prop: &mut impl FnMut(&T) -> Result<(), String>, input: &T) -> Result<(), String> {
    match catch_unwind(AssertUnwindSafe(|| prop(input))) {
        Ok(r) => r,
        Err(p) => Err(format!("panicked: {}", panic_text(p.as_ref()))),
    }
}

/// Case-count multiplier and seed salt for deeper local runs, e.g.
/// `BIB_PROP_SCALE=50 BIB_PROP_SEED=7 cargo test --test <suite>` (defaults: 1 and 0).
fn env_knob(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Runs `cases` deterministic cases of a property; a failing case is shrunk with
/// `shrink` (first failing candidate wins, up to 256 steps) and reported with its seed.
fn check<T: Clone + std::fmt::Debug>(
    name: &str,
    seed: u64,
    cases: usize,
    mut gen: impl FnMut(&mut SplitMix64) -> T,
    mut shrink: impl FnMut(&T) -> Vec<T>,
    mut prop: impl FnMut(&T) -> Result<(), String>,
) {
    let salt = env_knob("BIB_PROP_SEED", 0);
    let seed = seed ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let cases = cases * env_knob("BIB_PROP_SCALE", 1).max(1) as usize;
    for case in 0..cases {
        let case_seed = seed ^ (case as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
        let input = gen(&mut SplitMix64::new(case_seed));
        let Err(first) = run_prop(&mut prop, &input) else {
            continue;
        };
        let (mut best, mut err, mut steps) = (input, first, 0usize);
        'shrinking: while steps < 256 {
            for cand in shrink(&best) {
                if let Err(e) = run_prop(&mut prop, &cand) {
                    best = cand;
                    err = e;
                    steps += 1;
                    continue 'shrinking;
                }
            }
            break;
        }
        let mut shown = format!("{best:?}");
        if shown.len() > 4000 {
            shown.truncate(4000);
            shown.push_str("...");
        }
        panic!(
            "property `{name}` failed (case {case}/{cases}, seed {case_seed:#018x}, \
             BIB_PROP_SEED={salt}, {steps} shrink steps)\n  input: {shown}\n  error: {err}"
        );
    }
}

fn no_shrink<T>(_: &T) -> Vec<T> {
    Vec::new()
}

/// Shrinks byte vectors: halves, quarters removed, single bytes removed at the ends.
fn shrink_bytes(v: &[u8]) -> Vec<Vec<u8>> {
    let n = v.len();
    let mut out = Vec::new();
    if n == 0 {
        return out;
    }
    out.push(v[..n / 2].to_vec());
    out.push(v[n / 2..].to_vec());
    let q = (n / 4).max(1);
    for s in (0..n).step_by(q) {
        let mut c = v[..s].to_vec();
        c.extend_from_slice(&v[(s + q).min(n)..]);
        out.push(c);
    }
    out.push(v[..n - 1].to_vec());
    out.push(v[1..].to_vec());
    out
}

// ------------------------------------------------------------------ counting device & watchdog

/// A memory device that counts reads and refuses to read past a byte budget, so a
/// runaway read loop turns into a reported failure instead of a hang.
struct CountingBlockDevice {
    inner: MemoryBlockDevice,
    reads: AtomicU64,
    bytes: AtomicU64,
    budget: u64,
    exhausted: AtomicBool,
}

impl CountingBlockDevice {
    fn new(image: Vec<u8>, budget: u64) -> Self {
        Self {
            inner: MemoryBlockDevice::new(image),
            reads: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            budget,
            exhausted: AtomicBool::new(false),
        }
    }

    fn bytes_read(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

impl BlockDevice for CountingBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let len = buf.len() as u64;
        let total = self.bytes.fetch_add(len, Ordering::Relaxed) + len;
        if total > self.budget {
            self.exhausted.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("read budget exhausted"));
        }
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

/// Generous wall-clock limit of one exercised image: only a hang ever reaches it.
const WATCHDOG: Duration = Duration::from_secs(60);

/// Runs `f` on its own thread and fails (instead of hanging the suite) when it does not
/// finish within [`WATCHDOG`].
fn watchdog<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name(format!("watchdog: {what}"))
        .spawn(move || {
            let _ = tx.send(catch_unwind(AssertUnwindSafe(f)));
        })
        .expect("spawn worker");
    match rx.recv_timeout(WATCHDOG) {
        Ok(Ok(v)) => v,
        Ok(Err(p)) => panic!("{what}: panicked: {}", panic_text(p.as_ref())),
        Err(_) => panic!("{what}: did not finish within {WATCHDOG:?} (hang)"),
    }
}

// ------------------------------------------------------------------ exercising an image

/// What exercising one image found.
#[derive(Debug, Default)]
struct Exercised {
    problems: Vec<String>,
    opened: bool,
    entries: usize,
    bytes_read: u64,
}

/// Read budget of one exercised image: every pass reads the device a bounded number of
/// times plus fixed caps (journal tail, compression units), never without limit.
fn read_budget(len: u64) -> u64 {
    8 * len + (32 << 20)
}

/// Checks the read contract on every discovered entry (bounded windows): a successful
/// read returns `min(buf.len(), size - offset)` bytes, and nothing at or past `size`.
fn check_reads(fs: &dyn MountedFs, entries: &[FsEntry], problems: &mut Vec<String>) {
    let mut buf = vec![0u8; 65_536];
    for e in entries.iter().take(96) {
        if e.kind == EntryKind::Directory {
            continue;
        }
        for off in [0, e.size.saturating_sub(10), e.size, u64::MAX - 5] {
            if let Ok(n) = fs.read_entry_at(e, off, &mut buf) {
                let want = e.size.saturating_sub(off).min(buf.len() as u64) as usize;
                if n != want {
                    problems.push(format!(
                        "{}: read at {off} of a {}-byte entry returned {n} bytes, expected {want}",
                        e.path, e.size
                    ));
                }
            }
        }
    }
}

/// Mounts `image` on a [`CountingBlockDevice`] and exercises every read path. Runs under
/// the watchdog; panics are reported as problems.
fn exercise(what: &str, image: Vec<u8>) -> Exercised {
    let label = what.to_string();
    watchdog(what, move || {
        let len = image.len() as u64;
        let budget = read_budget(len);
        let dev = Arc::new(CountingBlockDevice::new(image, budget));
        let dyn_dev: Arc<dyn BlockDevice> = dev.clone();
        let mut ex = Exercised::default();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _ = NtfsDriver.probe(dyn_dev.as_ref());
            let Ok(fs) = NtfsDriver.open(Arc::clone(&dyn_dev)) else {
                return;
            };
            ex.opened = true;
            let _ = fs.info();
            let history = fs.history_points();
            if let Ok(Some(b)) = fs.allocation_bitmap() {
                for (o, l) in [
                    (0, 1 << 20),
                    (len / 2, len),
                    (len, 4096),
                    (u64::MAX - 4096, 8192),
                ] {
                    let _ = b.is_range_allocated(o, l);
                }
            }
            for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
                let out = fs.scan_latest(&ScanOptions::new(mode));
                ex.problems.extend(
                    check_stream_events(&out.events)
                        .into_iter()
                        .map(|p| format!("{mode:?}: {p}")),
                );
                ex.entries = ex.entries.max(out.entries.len());
                check_reads(fs.as_ref(), &out.entries, &mut ex.problems);
            }
            if let Ok(points) = history {
                for p in points.iter().take(2) {
                    let mut o = ScanOptions::new(ScanMode::FastOnly);
                    o.history_id = Some(p.id.clone());
                    let out = fs.scan_latest(&o);
                    ex.problems.extend(
                        check_stream_events(&out.events)
                            .into_iter()
                            .map(|e| format!("history {}: {e}", p.id)),
                    );
                    check_reads(fs.as_ref(), &out.entries, &mut ex.problems);
                }
            }
            let mut raw = [0u8; 64];
            let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
            let _ = fs.read_raw_bytes(len, &mut raw);
        }));
        if let Err(p) = outcome {
            ex.problems
                .push(format!("panicked: {}", panic_text(p.as_ref())));
        }
        ex.bytes_read = dev.bytes_read();
        if dev.exhausted.load(Ordering::Relaxed) {
            ex.problems.push(format!(
                "read budget of {budget} bytes exhausted ({} reads) on a {len}-byte device",
                dev.reads.load(Ordering::Relaxed)
            ));
        }
        if ex.problems.len() > 12 {
            ex.problems.truncate(12);
            ex.problems.push("...".into());
        }
        let _ = label;
        ex
    })
}

// ------------------------------------------------------------------ data runs

#[derive(Clone, Debug)]
struct RunStream {
    bytes: Vec<u8>,
    start_vcn: u64,
}

fn put_le(buf: &mut Vec<u8>, v: u64, width: usize) {
    buf.extend_from_slice(&v.to_le_bytes()[..width]);
}

/// Bytes needed for `v` as an unsigned field.
fn unsigned_width(v: u64) -> usize {
    (1..=8)
        .find(|&n| n == 8 || v < 1u64 << (8 * n))
        .unwrap_or(8)
}

/// An adversarial mapping-pairs stream: mostly well-formed runs (sparse, signed and
/// negative deltas, minimal and 8-byte fields, boundary values) mixed with oversized
/// nibbles, zero lengths, garbage headers, missing terminators and truncation.
fn gen_run_stream(rng: &mut SplitMix64) -> RunStream {
    let mut b = Vec::new();
    for _ in 0..rng.range(0, 20) {
        match rng.below(24) {
            0 => b.push(rng.next_u64() as u8),
            1 => b.push(rng.range(9, 15) as u8 | ((rng.below(9) as u8) << 4)),
            2 => b.push(((rng.range(9, 15) as u8) << 4) | rng.range(1, 8) as u8),
            3 => {
                // A length field that is present but zero.
                let (ln, on) = (rng.range(1, 8) as usize, rng.range(0, 8) as usize);
                b.push(((on as u8) << 4) | ln as u8);
                b.extend(std::iter::repeat_n(0u8, ln));
                let tail = rng.bytes(on);
                b.extend(tail);
            }
            _ => {
                let clusters = match rng.below(6) {
                    0 => 1,
                    1 => u64::MAX,
                    2 => rng.range(1, 255),
                    3 => 1u64 << rng.below(64),
                    _ => rng.range(1, 1 << 20),
                };
                let ln = if rng.chance(1, 5) {
                    8
                } else {
                    unsigned_width(clusters).max(rng.range(1, 3) as usize)
                };
                let on = match rng.below(6) {
                    0 => 0,
                    1 => 8,
                    _ => rng.range(1, 4) as usize,
                };
                let delta: i64 = match rng.below(7) {
                    0 => -(rng.range(1, 4096) as i64),
                    1 => i64::MIN,
                    2 => i64::MAX,
                    3 => {
                        let bits = 8 * on.max(1) as u32;
                        if bits >= 64 {
                            i64::MIN
                        } else {
                            -(1i64 << (bits - 1))
                        }
                    }
                    _ => rng.range(0, 1 << 24) as i64,
                };
                b.push(((on as u8) << 4) | ln as u8);
                put_le(&mut b, clusters, ln);
                b.extend_from_slice(&delta.to_le_bytes()[..on]);
            }
        }
    }
    if rng.chance(3, 4) {
        b.push(0);
        if rng.chance(1, 4) {
            let n = rng.index(8);
            let junk = rng.bytes(n);
            b.extend(junk);
        }
    }
    if rng.chance(1, 5) && !b.is_empty() {
        let cut = rng.index(b.len());
        b.truncate(cut);
    }
    let start_vcn = match rng.below(6) {
        0 => u64::MAX - rng.below(4),
        1 => rng.next_u64(),
        2 => rng.below(1 << 20),
        _ => 0,
    };
    RunStream {
        bytes: b,
        start_vcn,
    }
}

/// Independent mapping-pairs decoder in 128-bit arithmetic: `None` exactly where the
/// stream is malformed (bad nibbles, truncation, zero length, LCN outside `0..=i64::MAX`,
/// VCN overflow).
fn reference_decode(bytes: &[u8], start_vcn: u64) -> Option<Vec<DataRun>> {
    let field = |at: usize, n: usize| -> Option<u64> {
        bytes
            .get(at..at + n)
            .map(|s| s.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x)))
    };
    let mut runs = Vec::new();
    let (mut pos, mut vcn, mut lcn) = (0usize, i128::from(start_vcn), 0i128);
    while let Some(&h) = bytes.get(pos) {
        if h == 0 {
            break;
        }
        let (ln, on) = (usize::from(h & 0x0F), usize::from(h >> 4));
        if ln == 0 || ln > 8 || on > 8 {
            return None;
        }
        let clusters = field(pos + 1, ln)?;
        if clusters == 0 {
            return None;
        }
        let here = if on == 0 {
            None
        } else {
            let raw = i128::from(field(pos + 1 + ln, on)?);
            let bits = 8 * on as u32;
            let delta = if raw >= 1i128 << (bits - 1) {
                raw - (1i128 << bits)
            } else {
                raw
            };
            lcn += delta;
            if lcn < 0 || lcn > i128::from(i64::MAX) {
                return None;
            }
            Some(lcn as u64)
        };
        runs.push(DataRun {
            vcn: vcn as u64,
            clusters,
            lcn: here,
        });
        vcn += i128::from(clusters);
        if vcn > i128::from(u64::MAX) {
            return None;
        }
        pos += 1 + ln + on;
    }
    Some(runs)
}

#[test]
fn prop_data_runs_match_reference_decoder() {
    check(
        "data runs match reference decoder",
        0x4E54_4653_5255_4E53,
        3000,
        gen_run_stream,
        |s: &RunStream| {
            shrink_bytes(&s.bytes)
                .into_iter()
                .map(|bytes| RunStream {
                    bytes,
                    start_vcn: s.start_vcn,
                })
                .chain((s.start_vcn != 0).then(|| RunStream {
                    bytes: s.bytes.clone(),
                    start_vcn: 0,
                }))
                .collect()
        },
        |s| {
            let got = decode_runs(&s.bytes, s.start_vcn).ok();
            let want = reference_decode(&s.bytes, s.start_vcn);
            if got != want {
                return Err(format!("decode_runs {got:?} != reference {want:?}"));
            }
            let Some(runs) = got else {
                return Ok(());
            };
            // Bounded: every run costs at least two bytes.
            if runs.len() > s.bytes.len() / 2 {
                return Err(format!("{} runs from {} bytes", runs.len(), s.bytes.len()));
            }
            // Exact VCN arithmetic: contiguous from the start VCN.
            let mut vcn = s.start_vcn;
            for r in &runs {
                if r.vcn != vcn || r.clusters == 0 {
                    return Err(format!("run {r:?} does not start at VCN {vcn}"));
                }
                vcn = r.end_vcn();
            }
            // Canonical re-encoding decodes to the same runs.
            let again = decode_runs(&encode_runs(&runs), s.start_vcn)
                .map_err(|e| format!("re-encoded runs rejected: {e}"))?;
            if again != runs {
                return Err(format!("re-encoding changed {runs:?} into {again:?}"));
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct MapCase {
    runs: Vec<DataRun>,
    cs: u32,
    size: u64,
    init: u64,
    total: u64,
    /// Runs were generated non-overlapping (exact mapping is checked), not arbitrary.
    exact: bool,
}

fn gen_map_case(rng: &mut SplitMix64) -> MapCase {
    let cs = rng.pick(&[512u32, 1024, 4096, 65_536]);
    let total = rng.range(0, 2048);
    let exact = rng.chance(3, 4);
    let mut runs = Vec::new();
    let mut vcn = if rng.chance(1, 5) { rng.range(1, 8) } else { 0 };
    for _ in 0..rng.range(0, 12) {
        let clusters = if rng.chance(1, 10) {
            rng.range(1, 1 << 30)
        } else {
            rng.range(1, 64)
        };
        let lcn = match rng.below(5) {
            0 => None,
            1 => Some(rng.range(total.saturating_sub(4), total + 64)),
            _ => Some(rng.range(0, 2048)),
        };
        if exact {
            runs.push(DataRun { vcn, clusters, lcn });
            vcn = vcn.saturating_add(clusters);
            if rng.chance(1, 8) {
                vcn = vcn.saturating_add(rng.range(1, 4)); // a hole between instances
            }
        } else {
            runs.push(DataRun {
                vcn: rng.range(0, 256),
                clusters,
                lcn,
            });
        }
    }
    if rng.chance(1, 2) {
        rng.shuffle(&mut runs);
    }
    let covered = runs.iter().map(DataRun::end_vcn).max().unwrap_or(0);
    let span = covered
        .min(1 << 32)
        .saturating_add(2)
        .saturating_mul(u64::from(cs));
    let size = match rng.below(5) {
        0 => 0,
        1 => span,
        _ => rng.range(0, span),
    };
    let init = match rng.below(4) {
        0 => size,
        1 => size + rng.range(1, 10_000),
        _ => rng.range(0, size),
    };
    MapCase {
        runs,
        cs,
        size,
        init,
        total,
        exact,
    }
}

/// The reference byte mapping of an exact (non-overlapping) case: `None` when no run
/// covers `b`, `Some(None)` for a hole (sparse, invalid or past the initialized size).
fn reference_phys(c: &MapCase, b: u64) -> Option<Option<u64>> {
    let cs = u64::from(c.cs);
    let r = c.runs.iter().find(|r| {
        let (Some(s), Some(e)) = (r.vcn.checked_mul(cs), r.end_vcn().checked_mul(cs)) else {
            return false;
        };
        b >= s && b < e
    })?;
    let init = c.init.min(c.size);
    Some(match r.lcn {
        Some(l) if l.saturating_add(r.clusters) <= c.total && b < init => {
            Some(l * cs + (b - r.vcn * cs))
        }
        _ => None,
    })
}

#[test]
fn prop_runs_to_extents_exact_and_bounded() {
    check(
        "runs_to_extents exact and bounded",
        0x5255_4E53_4D41_5053,
        2500,
        gen_map_case,
        |c: &MapCase| {
            let mut out = Vec::new();
            for i in 0..c.runs.len() {
                let mut x = c.clone();
                x.runs.remove(i);
                out.push(x);
            }
            if c.size > 0 {
                out.push(MapCase {
                    size: c.size / 2,
                    ..c.clone()
                });
            }
            out
        },
        |c| {
            let m = runs_to_extents(&c.runs, c.cs, c.size, c.init, c.total);
            let cs = u64::from(c.cs);
            let limit = c.size.div_ceil(cs) * cs;
            let init = c.init.min(c.size);
            if m.extents.len() > 2 * c.runs.len() {
                return Err(format!(
                    "{} extents from {} runs",
                    m.extents.len(),
                    c.runs.len()
                ));
            }
            let mut prev_end = 0u64;
            for e in &m.extents {
                if e.len == 0 || e.logical_offset < prev_end {
                    return Err(format!("extent {e:?} empty or overlaps the previous one"));
                }
                prev_end = e.logical_end();
                if prev_end > limit {
                    return Err(format!("extent {e:?} ends past the stream ({limit})"));
                }
                if let Some(p) = e.phys_offset {
                    if p.saturating_add(e.len) > c.total * cs {
                        return Err(format!("extent {e:?} ends past the volume"));
                    }
                    if e.logical_end() > init {
                        return Err(format!("extent {e:?} maps bytes past the initialized size"));
                    }
                }
            }
            if !c.exact {
                return Ok(());
            }
            let expect_invalid = c
                .runs
                .iter()
                .filter(|r| {
                    r.vcn.checked_mul(cs).is_some_and(|s| s < limit)
                        && r.clusters.checked_mul(cs).is_some()
                        && r.lcn
                            .is_some_and(|l| l.saturating_add(r.clusters) > c.total)
                })
                .count();
            if m.invalid_runs != expect_invalid {
                return Err(format!(
                    "{} invalid runs reported, {expect_invalid} expected",
                    m.invalid_runs
                ));
            }
            let mut probes = vec![0, init, init.saturating_sub(1), c.size.saturating_sub(1)];
            for r in &c.runs {
                if let (Some(s), Some(e)) = (r.vcn.checked_mul(cs), r.end_vcn().checked_mul(cs)) {
                    probes.extend([s, s.saturating_sub(1), e, e.saturating_sub(1)]);
                }
            }
            let mut rng = SplitMix64::new(c.size ^ c.init);
            probes.extend((0..24).map(|_| rng.below(c.size.max(1))));
            for b in probes.into_iter().filter(|&b| b < c.size) {
                let i = m.extents.partition_point(|e| e.logical_end() <= b);
                let got = m
                    .extents
                    .get(i)
                    .filter(|e| e.logical_offset <= b)
                    .map(|e| e.phys_offset.map(|p| p + (b - e.logical_offset)));
                let want = reference_phys(c, b);
                if got != want {
                    return Err(format!(
                        "byte {b} maps to {got:?}, reference {want:?} (extents {:?})",
                        m.extents
                    ));
                }
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ LZNT1

const LZ_CHUNK: usize = 4096;

/// A compressed LZNT1 stream and where each chunk sits in it.
#[derive(Clone, Debug)]
struct Lznt1 {
    stream: Vec<u8>,
    /// `(header offset, end offset, compressed)` of each chunk.
    chunks: Vec<(usize, usize, bool)>,
}

fn displacement_shift(pos: usize) -> usize {
    let mut p = pos - 1;
    let mut s = 0;
    while p >= 0x10 {
        s += 1;
        p >>= 1;
    }
    s
}

fn lz_hash(c: &[u8], i: usize) -> usize {
    ((usize::from(c[i]) << 5) ^ (usize::from(c[i + 1]) << 2) ^ usize::from(c[i + 2])) & 0xFFF
}

/// Greedy LZNT1 compression of one chunk (hash chains, at most 48 candidates).
fn compress_chunk(c: &[u8]) -> Vec<u8> {
    let n = c.len();
    let mut out = Vec::with_capacity(n + n / 8 + 2);
    let mut head = vec![usize::MAX; 4096];
    let mut prev = vec![usize::MAX; n];
    let mut pos = 0usize;
    while pos < n {
        let flag_at = out.len();
        out.push(0u8);
        for bit in 0..8 {
            if pos >= n {
                break;
            }
            let (mut best_len, mut best_back) = (0usize, 0usize);
            if pos > 0 && pos + 3 <= n {
                let shift = displacement_shift(pos);
                let max_back = (1usize << (4 + shift)).min(pos);
                let max_len = ((0xFFFusize >> shift) + 3).min(n - pos);
                let mut cand = head[lz_hash(c, pos)];
                let mut tries = 0;
                while cand != usize::MAX && tries < 48 && pos - cand <= max_back {
                    let mut l = 0;
                    while l < max_len && c[cand + l] == c[pos + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_back = pos - cand;
                        if l == max_len {
                            break;
                        }
                    }
                    cand = prev[cand];
                    tries += 1;
                }
            }
            let step = if best_len >= 3 {
                let shift = displacement_shift(pos);
                let token = (((best_back - 1) as u16) << (12 - shift)) | ((best_len - 3) as u16);
                out[flag_at] |= 1 << bit;
                out.extend_from_slice(&token.to_le_bytes());
                best_len
            } else {
                out.push(c[pos]);
                1
            };
            for (i, slot) in prev.iter_mut().enumerate().skip(pos).take(step) {
                if i + 3 <= n {
                    let h = lz_hash(c, i);
                    *slot = head[h];
                    head[h] = i;
                }
            }
            pos += step;
        }
    }
    out
}

/// Compresses `data` into LZNT1 chunks (raw when compression does not help, or when
/// `raw_every` says so), optionally followed by an end marker.
fn lznt1_compress(data: &[u8], raw_every: usize, end_marker: bool) -> Lznt1 {
    let mut stream = Vec::new();
    let mut chunks = Vec::new();
    for (k, c) in data.chunks(LZ_CHUNK).enumerate() {
        let start = stream.len();
        let packed = compress_chunk(c);
        let force_raw = raw_every != 0 && k % raw_every == raw_every - 1;
        let compressed = packed.len() < c.len() && !force_raw;
        if compressed {
            stream.extend_from_slice(&(0xB000u16 | (packed.len() as u16 - 1)).to_le_bytes());
            stream.extend_from_slice(&packed);
        } else {
            stream.extend_from_slice(&(0x3000u16 | (c.len() as u16 - 1)).to_le_bytes());
            stream.extend_from_slice(c);
        }
        chunks.push((start, stream.len(), compressed));
    }
    if end_marker {
        stream.extend_from_slice(&[0, 0]);
    }
    Lznt1 { stream, chunks }
}

/// Mixed payloads: noise, zero and single-byte runs, short periods, text and repeats of
/// earlier content, from a few bytes to several chunks.
fn gen_payload(rng: &mut SplitMix64, max: usize) -> Vec<u8> {
    let len = match rng.below(6) {
        0 => rng.range(1, 64) as usize,
        1 => rng.range(1, 4096) as usize,
        2 => 4096 * rng.range(1, 4) as usize,
        _ => rng.range(1, max as u64) as usize,
    }
    .min(max);
    let words: [&[u8]; 6] = [
        b"the ",
        b"quick ",
        b"ntfs ",
        b"record ",
        b"\r\n",
        b"0123456789",
    ];
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        let seg = rng.range(1, 3000) as usize;
        match rng.below(6) {
            0 => {
                let noise = rng.bytes(seg);
                v.extend(noise);
            }
            1 => v.extend(std::iter::repeat_n(0u8, seg)),
            2 => {
                let b = rng.next_u64() as u8;
                v.extend(std::iter::repeat_n(b, seg));
            }
            3 => {
                let plen = rng.range(1, 300) as usize;
                let period = rng.bytes(plen);
                v.extend(period.iter().cycle().take(seg));
            }
            4 => {
                for _ in 0..seg / 4 {
                    v.extend_from_slice(rng.pick(&words));
                }
            }
            _ => {
                if v.is_empty() {
                    continue;
                }
                let from = rng.index(v.len());
                let take = seg.min(v.len() - from);
                let copy = v[from..from + take].to_vec();
                v.extend(copy);
            }
        }
    }
    v.truncate(len);
    v
}

#[derive(Clone)]
struct LzCase {
    data: Vec<u8>,
    raw_every: usize,
    end_marker: bool,
    seed: u64,
}

impl std::fmt::Debug for LzCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LzCase {{ len: {}, raw_every: {}, end_marker: {}, seed: {:#x}, data[..32]: {:02x?} }}",
            self.data.len(),
            self.raw_every,
            self.end_marker,
            self.seed,
            &self.data[..self.data.len().min(32)]
        )
    }
}

fn gen_lz_case(rng: &mut SplitMix64) -> LzCase {
    LzCase {
        data: gen_payload(rng, 5 * LZ_CHUNK + 777),
        raw_every: rng.pick(&[0usize, 0, 0, 2, 3]),
        end_marker: rng.chance(1, 2),
        seed: rng.next_u64(),
    }
}

fn shrink_lz(c: &LzCase) -> Vec<LzCase> {
    shrink_bytes(&c.data)
        .into_iter()
        .filter(|d| !d.is_empty())
        .map(|data| LzCase { data, ..c.clone() })
        .collect()
}

/// Expected output of decoding the first `k` chunks of `data`: every chunk but the
/// last decodes to 4096 bytes; a short last chunk is zero-padded to 4096.
fn expected_prefix(data: &[u8], k: usize, limit: usize) -> Vec<u8> {
    let mut v = data[..(k * LZ_CHUNK).min(data.len())].to_vec();
    v.resize((k * LZ_CHUNK).min(limit).max(v.len().min(limit)), 0);
    v.truncate(limit);
    v
}

#[test]
fn prop_lznt1_roundtrip() {
    check(
        "lznt1 round-trip",
        0x4C5A_4E54_3152_5450,
        160,
        gen_lz_case,
        shrink_lz,
        |c| {
            let z = lznt1_compress(&c.data, c.raw_every, c.end_marker);
            let out = decompress(&z.stream, c.data.len()).map_err(|e| format!("{e}"))?;
            if out != c.data {
                return Err(format!("round-trip differs ({} bytes)", out.len()));
            }
            // Any prefix, and a limit past the data (zero-padded to the chunk end).
            let mut rng = SplitMix64::new(c.seed);
            let m = rng.index(c.data.len() + 1);
            let out = decompress(&z.stream, m).map_err(|e| format!("prefix {m}: {e}"))?;
            if out != c.data[..m] {
                return Err(format!("prefix of {m} bytes differs"));
            }
            let big = c.data.len() + rng.range(1, 3 * LZ_CHUNK as u64) as usize;
            let out = decompress(&z.stream, big).map_err(|e| format!("limit {big}: {e}"))?;
            let want = expected_prefix(&c.data, z.chunks.len(), big);
            if out != want {
                return Err(format!(
                    "limit {big}: {} bytes, expected {}",
                    out.len(),
                    want.len()
                ));
            }
            Ok(())
        },
    );
}

/// Index of the chunk containing stream byte `at` (the end marker counts as past the
/// last chunk).
fn chunk_of(z: &Lznt1, at: usize) -> usize {
    z.chunks
        .iter()
        .position(|&(s, e, _)| at >= s && at < e)
        .unwrap_or(z.chunks.len())
}

#[test]
fn prop_lznt1_truncation_is_an_error_not_zeros() {
    check(
        "lznt1 truncation is an error",
        0x4C5A_5452_554E_4331,
        220,
        gen_lz_case,
        shrink_lz,
        |c| {
            let z = lznt1_compress(&c.data, c.raw_every, c.end_marker);
            let mut rng = SplitMix64::new(c.seed);
            let mut cuts: Vec<usize> = (0..6).map(|_| rng.index(z.stream.len())).collect();
            // Cuts one byte into each chunk header (a dangling header byte).
            cuts.extend(z.chunks.iter().map(|&(s, _, _)| s + 1));
            let last_end = z.chunks.last().map_or(0, |l| l.1);
            for t in cuts.into_iter().filter(|&t| t > 0 && t < z.stream.len()) {
                let got = decompress(&z.stream[..t], c.data.len());
                // Chunks wholly before the cut.
                let k = chunk_of(&z, t);
                let at_boundary = z.chunks.iter().any(|&(s, _, _)| s == t) || t >= last_end;
                // One zero byte left of a header is indistinguishable from padding.
                let lone_zero =
                    z.chunks.get(k).is_some_and(|&(s, _, _)| t == s + 1) && z.stream[t - 1] == 0;
                match got {
                    Ok(out) if at_boundary || lone_zero => {
                        if out != expected_prefix(&c.data, k, c.data.len()) {
                            return Err(format!(
                                "cut at {t} between chunks decoded {} wrong bytes",
                                out.len()
                            ));
                        }
                    }
                    Err(_) if lone_zero => {}
                    Err(e) if at_boundary => {
                        return Err(format!("cut at {t} between chunks failed: {e}"));
                    }
                    Err(_) => {}
                    Ok(out) => {
                        return Err(format!(
                            "cut at {t} inside chunk {k} decoded {} bytes instead of failing",
                            out.len()
                        ));
                    }
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_lznt1_damaged_chunks_are_errors() {
    check(
        "lznt1 damaged chunks are errors",
        0x4C5A_4441_4D41_4745,
        260,
        gen_lz_case,
        shrink_lz,
        |c| {
            let z = lznt1_compress(&c.data, c.raw_every, c.end_marker);
            let mut rng = SplitMix64::new(c.seed);
            let limit = c.data.len();
            let k = rng.index(z.chunks.len());
            let (s, e, compressed) = z.chunks[k];
            // 1. A header claiming more payload than the stream holds.
            let payload = e - s - 2;
            if payload < LZ_CHUNK {
                let mut t = z.stream[..e].to_vec();
                let flag = if compressed { 0xB000u16 } else { 0x3000 };
                let bigger = rng.range(payload as u64 + 1, LZ_CHUNK as u64) as u16;
                t[s..s + 2].copy_from_slice(&(flag | (bigger - 1)).to_le_bytes());
                if decompress(&t, limit).is_ok() {
                    return Err(format!(
                        "chunk {k}: header claiming {bigger} bytes accepted"
                    ));
                }
            }
            // 2. A back-reference before the start of a chunk (nothing to copy yet).
            let lits = rng.range(0, 40) as usize;
            let mut chunk = vec![0u8];
            let mut flags_at = 0usize;
            for i in 0..lits {
                if i > 0 && i.is_multiple_of(8) {
                    flags_at = chunk.len();
                    chunk.push(0);
                }
                chunk.push(rng.next_u64() as u8);
            }
            if lits > 0 && lits.is_multiple_of(8) {
                flags_at = chunk.len();
                chunk.push(0);
            }
            chunk[flags_at] |= 1 << (lits % 8);
            let pos = lits;
            let (back, token) = if pos == 0 {
                (1, rng.below(1 << 12) as u16)
            } else {
                let shift = displacement_shift(pos);
                let max_back = 1usize << (4 + shift);
                if pos >= max_back {
                    (0, 0) // every encodable distance is valid here
                } else {
                    let back = rng.range(pos as u64 + 1, max_back as u64) as usize;
                    let token = (((back - 1) as u16) << (12 - shift)) | rng.below(8) as u16;
                    (back, token)
                }
            };
            chunk.extend_from_slice(&token.to_le_bytes());
            let mut t = z.stream[..s].to_vec();
            t.extend_from_slice(&(0xB000u16 | (chunk.len() as u16 - 1)).to_le_bytes());
            t.extend_from_slice(&chunk);
            if back > pos && decompress(&t, limit.max(s / 2 + LZ_CHUNK)).is_ok() {
                return Err(format!(
                    "chunk {k}: back-reference {back} at position {pos} accepted"
                ));
            }
            // 3. A compressed chunk relabelled "uncompressed": a short raw chunk before
            //    the end of the data is damage, not content to zero-pad.
            if compressed && k + 1 < z.chunks.len() && payload != LZ_CHUNK {
                let mut t = z.stream.clone();
                t[s + 1] &= 0x7F;
                if decompress(&t, limit).is_ok() {
                    return Err(format!(
                        "chunk {k}: compressed chunk read as a {payload}-byte raw chunk"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_lznt1_damage_never_reaches_earlier_chunks() {
    check(
        "lznt1 damage is chunk-local",
        0x4C5A_4C4F_4341_4C21,
        300,
        gen_lz_case,
        shrink_lz,
        |c| {
            let z = lznt1_compress(&c.data, c.raw_every, c.end_marker);
            let mut rng = SplitMix64::new(c.seed);
            let mut t = z.stream.clone();
            let mut first = usize::MAX;
            for _ in 0..rng.range(1, 6) {
                let at = rng.index(t.len());
                first = first.min(at);
                match rng.below(4) {
                    0 => t[at] ^= 1 << rng.below(8),
                    1 => t[at] = rng.next_u64() as u8,
                    2 => t[at] = 0,
                    _ => t[at] = 0xFF,
                }
            }
            let limit = c.data.len();
            match decompress(&t, limit) {
                Err(_) => Ok(()),
                Ok(out) => {
                    if out.len() > limit {
                        return Err(format!("{} bytes past a limit of {limit}", out.len()));
                    }
                    let intact = chunk_of(&z, first);
                    let keep = (intact * LZ_CHUNK).min(limit);
                    if out.len() < keep || out[..keep] != c.data[..keep] {
                        return Err(format!(
                            "damage at byte {first} (chunk {intact}) changed earlier chunks"
                        ));
                    }
                    Ok(())
                }
            }
        },
    );
}

/// A compressed stream laid out on a device: runs (sorted by VCN) and, per compression
/// unit, the compressed stream stored there (`None` for raw or sparse units).
struct CuLayout {
    dev: MemoryBlockDevice,
    runs: Vec<DataRun>,
    packed: Vec<Option<Lznt1>>,
}

fn lay_out_compressed(
    rng: &mut SplitMix64,
    data: &[u8],
    cs: usize,
    cu_shift: u16,
    size: usize,
) -> CuLayout {
    let cuc = 1usize << cu_shift;
    let cu_bytes = cs * cuc;
    let units = size.div_ceil(cu_bytes);
    let mut img = vec![0u8; (units * 2 + 4) * cu_bytes];
    let mut lcn = 1usize;
    let mut runs = Vec::new();
    let mut packed = Vec::new();
    for u in 0..units {
        let vcn = (u * cuc) as u64;
        let piece = data
            .get(u * cu_bytes..((u + 1) * cu_bytes).min(data.len()))
            .unwrap_or_default();
        if piece.iter().all(|&b| b == 0) && rng.chance(2, 3) {
            runs.push(DataRun {
                vcn,
                clusters: cuc as u64,
                lcn: None,
            });
            packed.push(None);
            continue;
        }
        let z = lznt1_compress(piece, rng.pick(&[0usize, 0, 3]), rng.chance(1, 3));
        let need = z.stream.len().div_ceil(cs);
        if need < cuc && !piece.is_empty() {
            img[lcn * cs..lcn * cs + z.stream.len()].copy_from_slice(&z.stream);
            runs.push(DataRun {
                vcn,
                clusters: need as u64,
                lcn: Some(lcn as u64),
            });
            runs.push(DataRun {
                vcn: vcn + need as u64,
                clusters: (cuc - need) as u64,
                lcn: None,
            });
            lcn += need + rng.index(3);
            packed.push(Some(z));
        } else {
            // Stored raw, possibly split in two runs far apart.
            let split = if cuc > 1 && rng.chance(1, 2) {
                rng.range(1, cuc as u64 - 1) as usize
            } else {
                cuc
            };
            let mut raw = piece.to_vec();
            raw.resize(cu_bytes, 0);
            let first = lcn;
            img[first * cs..(first + split) * cs].copy_from_slice(&raw[..split * cs]);
            runs.push(DataRun {
                vcn,
                clusters: split as u64,
                lcn: Some(first as u64),
            });
            lcn += split + 1;
            if split < cuc {
                let second = lcn;
                img[second * cs..(second + cuc - split) * cs].copy_from_slice(&raw[split * cs..]);
                runs.push(DataRun {
                    vcn: vcn + split as u64,
                    clusters: (cuc - split) as u64,
                    lcn: Some(second as u64),
                });
                lcn += cuc - split;
            }
            packed.push(None);
        }
    }
    CuLayout {
        dev: MemoryBlockDevice::new(img),
        runs,
        packed,
    }
}

#[test]
fn prop_lznt1_compressed_stream_reads_and_truncated_units_fail() {
    check(
        "compressed stream reads",
        0x5245_4144_434F_4D50,
        90,
        |rng| {
            let cs = rng.pick(&[512usize, 1024, 4096]);
            let shift = rng.pick(&[2u16, 3, 4]);
            let data = gen_payload(rng, 4 * (cs << shift));
            (data, cs, shift, rng.next_u64())
        },
        no_shrink,
        |(data, cs, shift, seed)| {
            let mut rng = SplitMix64::new(*seed);
            let cu_bytes = cs << shift;
            let size = data.len() + rng.index(cu_bytes);
            let lay = lay_out_compressed(&mut rng, data, *cs, *shift, size);
            let init = if rng.chance(1, 3) {
                rng.index(size + 1)
            } else {
                size
            };
            let mut expect = data.clone();
            expect.resize(size, 0);
            expect[init..].fill(0);
            let read = |runs: &[DataRun], off: usize, len: usize| -> Result<Vec<u8>, BibFsError> {
                let mut buf = vec![0xA5u8; len];
                let n = read_compressed(
                    &lay.dev,
                    runs,
                    *cs as u32,
                    *shift,
                    size as u64,
                    init as u64,
                    off as u64,
                    &mut buf,
                )?;
                buf.truncate(n);
                Ok(buf)
            };
            for _ in 0..8 {
                let off = rng.index(size + 1);
                let len = rng.index(2 * cu_bytes + 1);
                let got =
                    read(&lay.runs, off, len).map_err(|e| format!("read {off}+{len}: {e}"))?;
                let want = &expect[off.min(size)..(off + len).min(size)];
                if got != want {
                    return Err(format!("read {off}+{len} differs from the content"));
                }
            }
            // Drop the last allocated cluster of one compressed unit: the stream is cut
            // short, which must fail unless the cut falls exactly between chunks.
            let Some(u) = (0..lay.packed.len())
                .filter(|&u| lay.packed[u].as_ref().is_some_and(|z| z.stream.len() > *cs))
                .min_by_key(|&u| (u * 7 + *seed as usize) % 5)
            else {
                return Ok(());
            };
            let z = lay.packed[u].as_ref().unwrap();
            let vcn = (u << shift) as u64;
            let mut runs = lay.runs.clone();
            let i = runs.iter().position(|r| r.vcn == vcn).unwrap();
            let kept = runs[i].clusters - 1;
            runs[i].clusters = kept;
            runs[i + 1].vcn -= 1;
            runs[i + 1].clusters += 1;
            let cut = kept as usize * cs;
            let unit = u * cu_bytes;
            let valid = init.saturating_sub(unit).min(cu_bytes);
            if valid == 0 {
                return Ok(());
            }
            match read(&runs, unit, cu_bytes.min(size - unit)) {
                Err(_) => Ok(()),
                Ok(out) => {
                    // A cut at the end of the last chunk only drops the end marker.
                    let k = if z.chunks.last().is_some_and(|&(_, e, _)| e == cut) {
                        z.chunks.len()
                    } else if let Some(k) = z.chunks.iter().position(|&(s, _, _)| s == cut) {
                        k
                    } else {
                        return Err(format!(
                            "unit {u} cut at stream byte {cut} (inside a chunk) read as data"
                        ));
                    };
                    let mut want = expect[unit..unit + out.len()].to_vec();
                    let from = (k * LZ_CHUNK).min(want.len());
                    want[from..].fill(0);
                    if out != want {
                        return Err(format!("unit {u} cut between chunks read wrong bytes"));
                    }
                    Ok(())
                }
            }
        },
    );
}

// ------------------------------------------------------------------ image mutation helpers

/// Device offset of MFT record `n` in the standard layout.
fn rec_off(n: u64) -> usize {
    if n < 16 {
        MFT_A_LCN as usize * CS + n as usize * RS
    } else {
        MFT_B_LCN as usize * CS + (n as usize - 16) * RS
    }
}

fn le(buf: &[u8], at: usize, width: usize) -> u64 {
    buf.get(at..at + width).map_or(0, |s| {
        s.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x))
    })
}

fn set_le(buf: &mut [u8], at: usize, width: usize, v: u64) {
    for i in 0..width {
        if let Some(b) = buf.get_mut(at + i) {
            *b = (v >> (8 * i)) as u8;
        }
    }
}

/// Lets `f` edit the logical (fixed-up) record at `off` and re-protects it with its
/// own update sequence number, so the damage reaches the attribute parser instead of
/// being rejected as a torn write. Records whose fixups are already broken are edited
/// raw.
fn edit_record(img: &mut [u8], off: usize, f: impl FnOnce(&mut [u8])) {
    let Some(raw) = img.get(off..off + RS) else {
        return;
    };
    let mut buf = raw.to_vec();
    if apply_fixups(&mut buf, b"FILE").is_err() {
        f(&mut img[off..off + RS]);
        return;
    }
    let usn = le(&buf, le(&buf, 4, 2) as usize, 2) as u16;
    f(&mut buf);
    let _ = protect(&mut buf, usn);
    img[off..off + RS].copy_from_slice(&buf);
}

/// `(offset, type)` of each attribute of a fixed-up record.
fn attributes(rec: &[u8]) -> Vec<(usize, u32)> {
    let mut out = Vec::new();
    let mut off = le(rec, 0x14, 2) as usize;
    for _ in 0..64 {
        let ty = le(rec, off, 4) as u32;
        let len = le(rec, off + 4, 4) as usize;
        if ty == 0xFFFF_FFFF || len < 0x18 || off + len > rec.len() {
            break;
        }
        out.push((off, ty));
        off += len;
    }
    out
}

/// One structure-aware mutation of a fixed-up record: a header field, an attribute
/// header field, the mapping pairs of a non-resident attribute, or a byte splatter.
fn mutate_record(rng: &mut SplitMix64, rec: &mut [u8], log: &mut Vec<String>) {
    let attrs = attributes(rec);
    match rng.below(5) {
        0 => {
            let (at, w) = rng.pick(&[
                (4usize, 2usize),
                (6, 2),
                (0x10, 2),
                (0x12, 2),
                (0x14, 2),
                (0x16, 2),
                (0x18, 4),
                (0x1C, 4),
                (0x20, 8),
                (0x28, 2),
                (0x2C, 4),
            ]);
            let v = rng.edge(w);
            log.push(format!("header[{at:#x}]={v:#x}"));
            set_le(rec, at, w, v);
        }
        1 | 2 if !attrs.is_empty() => {
            let (a, ty) = attrs[rng.index(attrs.len())];
            let nonres = rec[a + 8] != 0;
            let fields: &[(usize, usize)] = if nonres {
                &[
                    (0, 4),
                    (4, 4),
                    (8, 1),
                    (9, 1),
                    (0x0A, 2),
                    (0x0C, 2),
                    (0x10, 8),
                    (0x18, 8),
                    (0x20, 2),
                    (0x22, 2),
                    (0x28, 8),
                    (0x30, 8),
                    (0x38, 8),
                ]
            } else {
                &[
                    (0, 4),
                    (4, 4),
                    (8, 1),
                    (9, 1),
                    (0x0A, 2),
                    (0x0C, 2),
                    (0x10, 4),
                    (0x14, 2),
                ]
            };
            let (at, w) = rng.pick(fields);
            let v = rng.edge(w);
            log.push(format!("attr {ty:#x}@{a:#x}[{at:#x}]={v:#x}"));
            set_le(rec, a + at, w, v);
        }
        3 => {
            let nonres: Vec<(usize, u32)> = attrs
                .iter()
                .copied()
                .filter(|&(a, _)| rec[a + 8] != 0)
                .collect();
            if nonres.is_empty() {
                return;
            }
            let (a, ty) = nonres[rng.index(nonres.len())];
            let len = le(rec, a + 4, 4) as usize;
            let ro = le(rec, a + 0x20, 2) as usize;
            if ro >= len || a + len > rec.len() {
                return;
            }
            let s = gen_run_stream(rng);
            let room = len - ro;
            let n = s.bytes.len().min(room);
            rec[a + ro..a + ro + n].copy_from_slice(&s.bytes[..n]);
            log.push(format!("runs of {ty:#x}@{a:#x}={:02x?}", &s.bytes[..n]));
        }
        _ => {
            let from = le(rec, 0x14, 2) as usize;
            for _ in 0..rng.range(1, 8) {
                let at = rng.range(from.min(RS - 3) as u64, RS as u64 - 3) as usize;
                rec[at] = rng.next_u64() as u8;
            }
            log.push("splatter".into());
        }
    }
}

/// Damages the Update Sequence Array of the (protected) record at `off`.
fn corrupt_fixups(rng: &mut SplitMix64, img: &mut [u8], off: usize, log: &mut Vec<String>) {
    let usa = le(img, off + 4, 2) as usize;
    match rng.below(6) {
        0 => {
            let at = off + rng.pick(&[510usize, 511, 1022, 1023]);
            img[at] ^= 1 << rng.below(8);
            log.push(format!("torn stride trailer @{at:#x}"));
        }
        1 => {
            set_le(img, off + usa.min(RS - 2), 2, rng.edge(2));
            log.push("usn changed".into());
        }
        2 => {
            let v = rng.pick(&[0u64, 1, 2, 4, 9, 0xFF, 0xFFFF]);
            set_le(img, off + 6, 2, v);
            log.push(format!("usa_count={v}"));
        }
        3 => {
            let v = rng.pick(&[0u64, 1, 7, 0x2F, 0x31, 0x1FC, 0x1FE, 0x1FF, 0xFFFF]);
            set_le(img, off + 4, 2, v);
            log.push(format!("usa_ofs={v:#x}"));
        }
        4 => {
            img[off..off + 4].copy_from_slice(rng.pick(&[b"BAAD", b"FILF", b"\0\0\0\0"]));
            log.push("magic".into());
        }
        _ => {
            set_le(img, off + usa.min(RS - 4) + 2, 2, rng.edge(2));
            log.push("saved trailer changed".into());
        }
    }
}

/// Records worth damaging in the standard volume.
const INTERESTING: &[u64] = &[
    0,
    1,
    3,
    5,
    6,
    11,
    USNJRNL,
    DOCUMENTS,
    NOTES,
    BIG,
    SPARSE,
    OLD_DIR,
    DEL_INTACT,
    DEL_PARTIAL,
    NESTED_DIR,
    TINY,
    REPORT,
    LISTED,
    LISTED_EXT,
    LOST,
    OVERWRITTEN,
    COMPRESSED,
    LINK,
    LONGNAME,
    REUSED_DIR,
];

/// `count` structure-aware record mutations (re-protected) plus, sometimes, fixup damage.
fn mutate_records(rng: &mut SplitMix64, img: &mut [u8], count: u64, log: &mut Vec<String>) {
    for _ in 0..count {
        let n = rng.pick(INTERESTING);
        let off = rec_off(n);
        if rng.chance(1, 4) {
            log.push(format!("record {n}:"));
            corrupt_fixups(rng, img, off, log);
        } else {
            let mut sub = Vec::new();
            edit_record(img, off, |r| mutate_record(rng, r, &mut sub));
            log.push(format!("record {n}: {}", sub.join(", ")));
        }
    }
}

// ------------------------------------------------------------------ adversarial volumes

/// `$ATTRIBUTE_LIST` loops: a base record listing itself, its extension, `$MFT`,
/// another base and missing records; two extensions naming each other as base; a third
/// base listing both; `$MFT` record 0 with an attribute list naming itself and an
/// extension that claims a conflicting first `$DATA` piece.
fn attr_list_loops(rng: &mut SplitMix64) -> Vec<u8> {
    let mut v = standard_builder();
    let targets = [LISTED, LISTED_EXT, 0, BIG, 41, 42, 43, 9_999, (1 << 48) - 1];
    let mut entries: Vec<(u32, &str, u64, u64, u16)> = vec![
        (0x10, "", 0, fref(LISTED, 1), 0),
        (0x30, "", 0, fref(LISTED, 1), 2),
    ];
    for i in 0..rng.range(1, 12) {
        entries.push((
            rng.pick(&[0x80u32, 0x80, 0x20, 0x30, 0x10]),
            rng.pick(&["", "", "ads"]),
            rng.pick(&[0u64, 0, 1, 2, u64::MAX]),
            fref(rng.pick(&targets), rng.range(0, 3) as u16),
            i as u16,
        ));
    }
    v.put(
        Rec::new(LISTED, 1, true, false)
            .si(T0)
            .attr(0x20, "", 0, Body::Resident(attr_list(&entries)))
            .name(fref(DOCUMENTS, 1), "listed.bin", 3, T0),
    );
    let data =
        |r: Rec, lcn: u64| r.data_runs("", vec![run(0, 2, Some(lcn))], LISTED_SIZE as u64, 0);
    let mut e41 = data(Rec::new(41, 1, true, false), LISTED_LCN);
    e41.base_ref = fref(42, 1);
    let mut e42 = Rec::new(42, 1, true, false).attr(
        0x20,
        "",
        0,
        Body::Resident(attr_list(&[
            (0x80, "", 0, fref(41, 1), 0),
            (0x80, "", 0, fref(43, 1), 0),
        ])),
    );
    e42.base_ref = fref(41, 1);
    v.put(e41);
    v.put(e42);
    v.put(
        Rec::new(43, 1, true, false)
            .si(T0)
            .attr(
                0x20,
                "",
                0,
                Body::Resident(attr_list(&[
                    (0x80, "", 0, fref(41, 1), 0),
                    (0x80, "", 2, fref(42, 1), 0),
                    (0x80, "", 0, fref(43, 1), 0),
                    (0x80, "", 0, fref(41, 1), 0),
                ])),
            )
            .name(fref(ROOT, ROOT as u16), "looped.bin", 3, T0),
    );
    if rng.chance(1, 2) {
        // $MFT record 0 continued in an extension that restates VCN 0 elsewhere.
        let runs = v.mft_runs();
        let real = v.mft_records() * RS as u64;
        v.put(
            Rec::new(0, 1, true, false)
                .si(T0)
                .name(fref(ROOT, ROOT as u16), "$MFT", 3, T0)
                .data_runs("", runs, real, 0)
                .attr(
                    0x20,
                    "",
                    0,
                    Body::Resident(attr_list(&[
                        (0x80, "", 0, fref(0, 1), 0),
                        (0x80, "", 0, fref(44, 1), 0),
                        (0x80, "", 16, fref(44, 1), 1),
                        (0x80, "", 0, fref(0, 0), 0),
                    ])),
                ),
        );
        let start = rng.pick(&[0u64, 4, 16, u64::MAX - 1]);
        let mut e44 = Rec::new(44, 1, true, false).attr(
            0x80,
            "",
            0,
            Body::NonResident {
                runs: vec![run(start, rng.range(1, 64), Some(rng.range(0, 2000)))],
                start_vcn: start,
                last_vcn: start.saturating_add(rng.edge(4)),
                alloc: rng.edge(8),
                real: rng.edge(8),
                init: rng.edge(8),
                cu: 0,
            },
        );
        e44.base_ref = fref(0, rng.range(0, 2) as u16);
        v.put(e44);
    }
    v.finish(BITMAP_LCN)
}

/// Parent-directory cycles: a live ring of directories, a self-parented directory, the
/// deleted `/Old` re-parented under its own child, a directory parented by a file, and
/// files inside every one of them.
fn parent_cycles(rng: &mut SplitMix64) -> Vec<u8> {
    let mut v = standard_builder();
    let ring = rng.range(1, 5);
    let live = rng.chance(1, 2);
    for i in 0..ring {
        let n = 41 + i;
        let parent = 41 + (i + 1) % ring;
        v.put(Rec::new(n, 1, live || rng.chance(1, 3), true).si(T0).name(
            fref(parent, rng.pick(&[0u16, 1, 1, 2])),
            &format!("ring{i}"),
            3,
            T0,
        ));
        v.put(
            Rec::new(50 + i, 1, rng.chance(1, 2), false)
                .si(T0)
                .name(fref(n, 1), &format!("in-ring{i}.txt"), 3, T0)
                .resident_data("", b"inside a parent cycle"),
        );
    }
    v.put(
        Rec::new(46, 1, true, true)
            .si(T0)
            .name(fref(46, 1), "self", 3, T0),
    );
    v.put(
        Rec::new(47, 1, rng.chance(1, 2), false)
            .si(T0)
            .name(fref(46, 1), "under-self.txt", 3, T0)
            .resident_data("", b"x"),
    );
    v.put(
        Rec::new(OLD_DIR, 2, false, true)
            .si(T0)
            .name(fref(NESTED_DIR, 1), "Old", 1, T0),
    );
    v.put(
        Rec::new(48, 1, true, true)
            .si(T0)
            .name(fref(NOTES, 1), "under-a-file", 1, T0),
    );
    v.finish(BITMAP_LCN)
}

/// A 4 KiB `INDX` block holding `$FILE_NAME`-keyed entries, protected.
fn indx_block(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0u8; CS];
    b[0..4].copy_from_slice(b"INDX");
    b[4..6].copy_from_slice(&0x28u16.to_le_bytes());
    b[6..8].copy_from_slice(&9u16.to_le_bytes());
    let mut body = Vec::new();
    for (file_ref, key) in entries {
        let len = (0x10 + key.len() + 7) & !7;
        let mut e = vec![0u8; len];
        e[0..8].copy_from_slice(&file_ref.to_le_bytes());
        e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        e[0x10..0x10 + key.len()].copy_from_slice(key);
        body.extend(e);
    }
    let mut last = vec![0u8; 0x10];
    last[8..10].copy_from_slice(&0x10u16.to_le_bytes());
    last[12..16].copy_from_slice(&2u32.to_le_bytes());
    body.extend(last);
    // Node header at 0x18; entries right after the update sequence array.
    let entries_off = 0x40u32;
    b[0x18..0x1C].copy_from_slice(&entries_off.to_le_bytes());
    let used = entries_off + body.len() as u32;
    b[0x1C..0x20].copy_from_slice(&used.to_le_bytes());
    b[0x20..0x24].copy_from_slice(&(CS as u32 - 0x18).to_le_bytes());
    let at = 0x18 + entries_off as usize;
    b[at..at + body.len()].copy_from_slice(&body);
    protect(&mut b, 0x0707).unwrap();
    b
}

const INDX_LCN: u64 = 700;

/// `$Extend` whose `$I30` root is empty and whose `$INDEX_ALLOCATION` block names
/// `$UsnJrnl` (found only through the `INDX` path), optionally damaged.
fn extend_index(rng: &mut SplitMix64, damage: bool) -> Vec<u8> {
    let mut v = standard_builder();
    let root_ref = fref(ROOT, ROOT as u16);
    let key = file_name_value(fref(11, 11), "$UsnJrnl", 3, T0, 0, 0);
    let mut entries = vec![(fref(USNJRNL, 1), key)];
    if rng.chance(1, 2) {
        entries.insert(
            0,
            (
                fref(1_000, 1),
                file_name_value(fref(11, 11), "$Quota", 3, T0, 0, 0),
            ),
        );
    }
    v.write(INDX_LCN, &indx_block(&entries));
    v.mark(INDX_LCN, 1, true);
    v.put(
        Rec::new(11, 11, true, true)
            .si(T0)
            .name(root_ref, "$Extend", 3, T0)
            .attr(0x90, "$I30", 0, Body::Resident(index_root(&[])))
            .attr(
                0xA0,
                "$I30",
                0,
                Body::NonResident {
                    runs: vec![run(0, 1, Some(INDX_LCN))],
                    start_vcn: 0,
                    last_vcn: 0,
                    alloc: CS as u64,
                    real: CS as u64,
                    init: CS as u64,
                    cu: 0,
                },
            ),
    );
    let mut img = v.finish(BITMAP_LCN);
    if damage {
        let base = INDX_LCN as usize * CS;
        let reprotect = rng.chance(1, 2);
        let mut b = img[base..base + CS].to_vec();
        if reprotect {
            let _ = apply_fixups(&mut b, b"INDX");
        }
        for _ in 0..rng.range(1, 6) {
            let (at, w) = rng.pick(&[
                (0x18usize, 4usize),
                (0x1C, 4),
                (0x20, 4),
                (0x58, 2),
                (0x5A, 2),
                (0x5C, 4),
                (0x50, 8),
                (6, 2),
                (4, 2),
            ]);
            let off = if at >= 0x50 {
                at + 8 * rng.index(12)
            } else {
                at
            };
            let val = rng.edge(w);
            set_le(&mut b, off, w, val);
        }
        if reprotect {
            let _ = protect(&mut b, 0x0707);
        }
        img[base..base + CS].copy_from_slice(&b);
    }
    img
}

/// `$UsnJrnl:$J` damage: fuzzed USN records (bad lengths, versions, name fields,
/// negative USNs) between valid ones, and/or a `$J` mapping that repeats clusters,
/// leaves the volume, or (with `giant`) claims an absurd size behind a huge sparse head.
fn usn_damage(rng: &mut SplitMix64, giant: bool, log: &mut Vec<String>) -> Vec<u8> {
    let mut v = standard_builder();
    if rng.chance(2, 3) {
        let mut page = vec![0u8; CS];
        let mut pos = 0usize;
        while pos + 0x60 < CS {
            let mut r = encode_v2(
                fref(NOTES, 1),
                fref(DOCUMENTS, 1),
                pos as i64,
                T0 + pos as u64,
                rng.edge(4) as u32,
                "fuzzed.txt",
            );
            if rng.chance(2, 3) {
                for _ in 0..rng.range(1, 3) {
                    let (at, w) =
                        rng.pick(&[(0usize, 4usize), (4, 2), (0x18, 8), (0x38, 2), (0x3A, 2)]);
                    let val = rng.edge(w);
                    set_le(&mut r, at, w, val);
                }
            }
            let n = r.len().min(CS - pos);
            page[pos..pos + n].copy_from_slice(&r[..n]);
            pos += r.len().max(8) + 8 * rng.index(3);
        }
        v.write(USN_LCN, &page);
        log.push("fuzzed USN records".into());
    }
    if giant || rng.chance(1, 2) {
        let mut runs = Vec::new();
        let mut vcn = 0u64;
        if giant || rng.chance(1, 2) {
            let hole = if giant {
                1 << 40
            } else {
                rng.pick(&[2u64, 64])
            };
            runs.push(run(0, hole, None));
            vcn = hole;
        }
        // Enough runs to fragment the stream, few enough for the record to hold them.
        for _ in 0..rng.range(1, 60) {
            let lcn = match rng.below(4) {
                0 => rng.range(0, 1 << 40),
                _ => USN_LCN,
            };
            let n = rng.range(1, 3);
            runs.push(run(vcn, n, Some(lcn)));
            vcn += n;
        }
        let real = if giant {
            let wild = rng.edge(8) | 1 << 44;
            rng.pick(&[wild, 1 << 45])
        } else {
            let short = rng.below(vcn * CS as u64);
            rng.pick(&[vcn * CS as u64, short, 3 * CS as u64])
        };
        log.push(format!("$J: {} runs, size {real:#x}", runs.len()));
        v.put(
            Rec::new(USNJRNL, 1, true, false)
                .si(T0)
                .name(fref(11, 11), "$UsnJrnl", 3, T0)
                .data_runs("$J", runs, real, 0x8000),
        );
    }
    v.finish(BITMAP_LCN)
}

/// Boot-sector geometry damage, optionally with `$MFT` claiming a far larger table
/// (and repeating its own clusters) than the device holds.
fn geometry_damage(rng: &mut SplitMix64, log: &mut Vec<String>) -> Vec<u8> {
    let mut v = standard_builder();
    let inflate = rng.chance(2, 3);
    if inflate {
        let mut runs = v.mft_runs();
        if rng.chance(1, 2) {
            // The same fragment mapped over and over.
            let (a, n) = (MFT_A_LCN, 4u64);
            let mut vcn = runs.iter().map(DataRun::end_vcn).max().unwrap_or(0);
            for _ in 0..rng.range(1, 40) {
                runs.push(run(vcn, n, Some(a)));
                vcn += n;
            }
        }
        let wild = rng.edge(8);
        let real = rng.pick(&[1u64 << 40, 1 << 33, u64::MAX >> 4, wild]);
        log.push(format!("$MFT size {real:#x}, {} runs", runs.len()));
        v.put(
            Rec::new(0, 1, true, false)
                .si(T0)
                .name(fref(ROOT, ROOT as u16), "$MFT", 3, T0)
                .data_runs("", runs, real, 0),
        );
    }
    let mut img = v.finish(BITMAP_LCN);
    let fields: &[(usize, usize)] = &[
        (0x0B, 2),
        (0x0D, 1),
        (0x28, 8),
        (0x30, 8),
        (0x38, 8),
        (0x40, 1),
        (0x44, 1),
    ];
    let rounds = if inflate { 1 } else { rng.range(1, 3) };
    for _ in 0..rounds {
        let (at, w) = rng.pick(fields);
        let val = if at == 0x28 && (inflate || rng.chance(1, 2)) {
            let wild = rng.edge(6);
            rng.pick(&[1u64 << 48, 1 << 40, 1 << 34, wild])
        } else {
            rng.edge(w)
        };
        log.push(format!("boot[{at:#x}]={val:#x}"));
        set_le(&mut img, at, w, val);
    }
    img
}

/// The quick-formatted volume with its swept (orphaned) records damaged: parent cycles
/// between them, extensions claiming swept bases, fixup damage.
fn swept_damage(rng: &mut SplitMix64, log: &mut Vec<String>) -> Vec<u8> {
    let mut img = quick_formatted_volume();
    for _ in 0..rng.range(1, 6) {
        let n = rng.range(16, 63);
        let off = rec_off(n);
        if rng.chance(1, 4) {
            corrupt_fixups(rng, &mut img, off, log);
            continue;
        }
        let mut sub = Vec::new();
        let partner = rng.range(16, 63);
        let cycle = rng.chance(1, 2);
        edit_record(&mut img, off, |r| {
            if cycle {
                // Point the first $FILE_NAME's parent at another swept record.
                if let Some(&(a, _)) = attributes(r).iter().find(|&&(_, t)| t == 0x30) {
                    let vo = le(r, a + 0x14, 2) as usize;
                    set_le(r, a + vo, 8, fref(partner, rng.range(0, 3) as u16));
                    sub.push(format!("parent -> {partner}"));
                }
            } else {
                mutate_record(rng, r, &mut sub);
            }
        });
        log.push(format!("swept {n}: {}", sub.join(", ")));
    }
    img
}

#[derive(Clone)]
struct Mutated {
    family: &'static str,
    log: Vec<String>,
    image: Vec<u8>,
}

impl std::fmt::Debug for Mutated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} [{}]", self.family, self.log.join("; "))
    }
}

fn gen_mutated(rng: &mut SplitMix64, family: u64) -> Mutated {
    let mut log = Vec::new();
    let (name, mut image): (&'static str, Vec<u8>) = match family {
        0 => ("record fields", standard_volume()),
        1 => ("attribute lists", attr_list_loops(rng)),
        2 => ("parent cycles", parent_cycles(rng)),
        3 => ("$I30 index", extend_index(rng, true)),
        4 => ("$UsnJrnl", usn_damage(rng, false, &mut log)),
        5 => ("geometry", geometry_damage(rng, &mut log)),
        _ => ("swept records", swept_damage(rng, &mut log)),
    };
    let extra = match family {
        0 => rng.range(1, 4),
        5 | 6 => 0,
        _ => rng.range(0, 2),
    };
    mutate_records(rng, &mut image, extra, &mut log);
    if family == 0 && rng.chance(1, 4) {
        // Damage file content too (compressed units, fragmented and raw data).
        for _ in 0..rng.range(1, 16) {
            let lcn = rng.pick(&[COMPRESSED_LCN, RAW_CU_LCN, BIG_LCNS[0].0, LISTED_LCN]);
            let at = lcn as usize * CS + rng.index(CS);
            image[at] = rng.next_u64() as u8;
        }
        log.push("content bytes".into());
    }
    Mutated {
        family: name,
        log,
        image,
    }
}

fn mutated_volumes_property(family: u64, cases: usize, seed: u64) {
    check(
        &format!("mutated volumes never panic, hang or over-read (family {family})"),
        seed,
        cases,
        |rng| gen_mutated(rng, family),
        no_shrink,
        |m| {
            let ex = exercise(m.family, m.image.clone());
            if ex.problems.is_empty() {
                Ok(())
            } else {
                Err(ex.problems.join("\n    "))
            }
        },
    );
}

#[test]
fn prop_mutated_record_fields_and_fixups() {
    mutated_volumes_property(0, 40, 0x4D55_5441_5445_0000);
}

#[test]
fn prop_mutated_attribute_list_loops() {
    mutated_volumes_property(1, 16, 0x4D55_5441_5445_0001);
}

#[test]
fn prop_mutated_parent_cycles() {
    mutated_volumes_property(2, 12, 0x4D55_5441_5445_0002);
}

#[test]
fn prop_mutated_i30_index() {
    mutated_volumes_property(3, 14, 0x4D55_5441_5445_0003);
}

#[test]
fn prop_mutated_usn_journal() {
    mutated_volumes_property(4, 14, 0x4D55_5441_5445_0004);
}

#[test]
fn usn_journal_of_absurd_size_is_read_bounded() {
    // `$J` claiming ~2^45 bytes behind a 2^40-cluster hole: only the capped tail of the
    // journal is loaded, and it is mostly zeros, so no history appears but nothing
    // over-reads, hangs or allocates the claimed size.
    for seed in 0..2 {
        let mut log = Vec::new();
        let img = usn_damage(&mut SplitMix64::new(seed), true, &mut log);
        let ex = exercise("giant $J", img);
        assert!(ex.problems.is_empty(), "{log:?}: {:#?}", ex.problems);
        assert!(ex.opened && ex.entries >= 10, "{log:?}: {ex:?}");
    }
}

#[test]
fn prop_mutated_geometry_and_inflated_mft() {
    mutated_volumes_property(5, 20, 0x4D55_5441_5445_0005);
}

#[test]
fn prop_mutated_swept_records() {
    mutated_volumes_property(6, 12, 0x4D55_5441_5445_0006);
}

#[test]
fn adversarial_volumes_keep_their_intact_parts() {
    // Not vacuous: the adversarial builders still mount and keep what is undamaged.
    let mut rng = SplitMix64::new(7);
    for (what, img) in [
        ("loops", attr_list_loops(&mut rng)),
        ("cycles", parent_cycles(&mut rng)),
        ("indx", extend_index(&mut rng, false)),
    ] {
        let fs = NtfsDriver
            .open(Arc::new(MemoryBlockDevice::new(img)))
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
        assert!(out.result.is_ok(), "{what}: {:?}", out.result);
        assert!(
            check_entries(&out.entries).is_empty(),
            "{what}: {:#?}",
            check_entries(&out.entries)
        );
        let notes = out
            .entries
            .iter()
            .find(|e| e.path == "/Documents/notes.txt")
            .unwrap_or_else(|| panic!("{what}: notes.txt missing"));
        assert_eq!(fs.read_all(notes).unwrap(), NOTES_TEXT, "{what}");
        if what == "indx" {
            // `$UsnJrnl` is only named by the `INDX` block of `$Extend`.
            let h = fs.history_points().unwrap();
            assert_eq!(h.len(), 1, "{what}: {h:?}");
            assert_eq!(h[0].entry_count, Some(3), "{what}: {h:?}");
        }
        if what == "cycles" {
            // Cycles end under /$Orphans instead of looping.
            assert!(out.entries.iter().any(|e| e.name == "ring0"), "{what}");
        }
    }
}

// ------------------------------------------------------------------ duplicate collapse

#[derive(Clone, Debug)]
struct DupCopy {
    seq: u16,
    lsn: u64,
    name: String,
    data: Vec<u8>,
    at: u64,
}

#[derive(Clone, Debug)]
struct DupCase {
    number: u64,
    copies: Vec<DupCopy>,
    sizes: Vec<usize>,
    order_seed: u64,
}

/// First cluster of the free area the copies are written into.
const DUP_LCN: usize = 600;

fn gen_dup_case(rng: &mut SplitMix64) -> DupCase {
    let number = rng.range(64, 60_000);
    let mut seqs: Vec<u16> = Vec::new();
    while seqs.len() < rng.range(1, 3) as usize {
        let s = rng.range(1, 0xFFFE) as u16;
        if !seqs.contains(&s) {
            seqs.push(s);
            // A sequence number differing only in its top bit.
            if rng.chance(1, 3) && !seqs.contains(&(s ^ 0x8000)) && s ^ 0x8000 != 0 {
                seqs.push(s ^ 0x8000);
            }
        }
    }
    let mut slots: Vec<usize> = (0..180).collect();
    rng.shuffle(&mut slots);
    let mut copies = Vec::new();
    for (i, &seq) in seqs.iter().enumerate() {
        let n = rng.range(1, 4);
        let tie = rng.chance(1, 3);
        let base = rng.range(1, 1 << 40);
        for k in 0..n {
            let lsn = if tie {
                base
            } else {
                base + rng.range(0, 1 << 20)
            };
            let slot = slots.pop().unwrap();
            let jitter = if rng.chance(1, 2) { 512 } else { 0 };
            copies.push(DupCopy {
                seq,
                lsn,
                name: format!("dup-{i}-{k}.txt"),
                data: {
                    let n = rng.range(1, 300) as usize;
                    rng.bytes(n)
                },
                at: (DUP_LCN * CS + slot * 2048 + jitter) as u64,
            });
        }
    }
    let sizes = (0..rng.range(1, 4))
        .map(|_| rng.pick(&[512usize, 1000, 3000, 4096, 65_536, 1 << 20]))
        .collect();
    DupCase {
        number,
        copies,
        sizes,
        order_seed: rng.next_u64(),
    }
}

fn dup_image(c: &DupCase) -> Vec<u8> {
    let mut img = quick_formatted_volume();
    for cp in &c.copies {
        let mut r = Rec::new(c.number, cp.seq, false, false)
            .si(T0)
            .name(fref(ROOT, ROOT as u16), &cp.name, 3, T0)
            .resident_data("", &cp.data)
            .build();
        r[8..16].copy_from_slice(&cp.lsn.to_le_bytes());
        let at = cp.at as usize;
        img[at..at + RS].copy_from_slice(&r);
    }
    img
}

/// A sweep that reads the device in chunks of the given sizes and hands them to the
/// observer in a shuffled order.
struct ShuffledSweep {
    dev: Arc<dyn BlockDevice>,
    sizes: Vec<usize>,
    seed: u64,
    ran: bool,
}

impl BlockSweep for ShuffledSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        if self.ran {
            return Ok(SweepReport::default());
        }
        self.ran = true;
        let len = self.dev.len();
        let mut chunks = Vec::new();
        let (mut off, mut i) = (0u64, 0usize);
        while off < len {
            let n = (self.sizes[i % self.sizes.len()] as u64).min(len - off);
            chunks.push((off, n as usize));
            off += n;
            i += 1;
        }
        SplitMix64::new(self.seed).shuffle(&mut chunks);
        for (o, n) in chunks {
            let mut buf = vec![0u8; n];
            self.dev.read_exact_at(o, &mut buf)?;
            observer.on_chunk(o, &buf);
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

fn meta_u64(e: &FsEntry, k: &str) -> Option<u64> {
    e.fs_meta.get(k).and_then(serde_json::Value::as_u64)
}

/// Checks one duplicate-collapse case (see the property below).
fn check_dup_case(c: &DupCase) -> Result<(), String> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(dup_image(c)));
    let fs = NtfsDriver
        .open(Arc::clone(&dev))
        .map_err(|e| e.to_string())?;
    let plain = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    let mut sweep = ChunkedSweep::new(dev.as_ref(), c.sizes.clone());
    let chunked = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
    let mut shuffled_sweep = ShuffledSweep {
        dev: Arc::clone(&dev),
        sizes: c.sizes.clone(),
        seed: c.order_seed,
        ran: false,
    };
    let shuffled = fs.scan_latest_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut shuffled_sweep,
    );
    let mut views = Vec::new();
    for (what, out) in [
        ("plain", plain),
        ("chunked", chunked),
        ("shuffled", shuffled),
    ] {
        out.result.map_err(|e| format!("{what}: {e}"))?;
        let problems = check_entries(&out.entries);
        if !problems.is_empty() {
            return Err(format!("{what}: {problems:?}"));
        }
        // One entry per sequence number, named after the newest copy (equal
        // LSNs: the copy at the lowest offset), reading that copy's data.
        let seqs: BTreeSet<u16> = c.copies.iter().map(|cp| cp.seq).collect();
        for &seq in &seqs {
            let winner = c
                .copies
                .iter()
                .filter(|cp| cp.seq == seq)
                .min_by_key(|cp| (std::cmp::Reverse(cp.lsn), cp.at))
                .unwrap();
            let found: Vec<&FsEntry> = out
                .entries
                .iter()
                .filter(|e| {
                    meta_u64(e, "mft_record") == Some(c.number)
                        && meta_u64(e, "sequence") == Some(u64::from(seq))
                })
                .collect();
            let [e] = found.as_slice() else {
                return Err(format!(
                    "{what}: {} entries for record {} sequence {seq}: {:?}",
                    found.len(),
                    c.number,
                    found.iter().map(|e| (&e.path, e.id)).collect::<Vec<_>>()
                ));
            };
            if e.name != winner.name || !e.deleted {
                return Err(format!(
                    "{what}: sequence {seq} collapsed to {:?}, expected {:?}",
                    e.name, winner.name
                ));
            }
            let data = fs.read_all(e).map_err(|x| format!("{what}: read: {x}"))?;
            if data != winner.data {
                return Err(format!("{what}: sequence {seq} reads another copy's data"));
            }
        }
        let normalized: BTreeMap<u64, (String, u64, bool)> = out
            .entries
            .iter()
            .map(|e| (e.id, (e.path.clone(), e.size, e.deleted)))
            .collect();
        views.push((what, normalized));
    }
    for w in views.windows(2) {
        if w[0].1 != w[1].1 {
            let a: BTreeSet<_> = w[0].1.iter().collect();
            let b: BTreeSet<_> = w[1].1.iter().collect();
            return Err(format!(
                "{} and {} differ: {:?} vs {:?}",
                w[0].0,
                w[1].0,
                a.difference(&b).take(4).collect::<Vec<_>>(),
                b.difference(&a).take(4).collect::<Vec<_>>()
            ));
        }
    }
    Ok(())
}

#[test]
fn prop_swept_duplicates_collapse_regardless_of_order() {
    check(
        "swept duplicates collapse regardless of chunking and order",
        0x4455_504C_4943_4154,
        24,
        gen_dup_case,
        |c: &DupCase| {
            (0..c.copies.len())
                .filter(|_| c.copies.len() > 1)
                .map(|i| {
                    let mut x = c.clone();
                    x.copies.remove(i);
                    x
                })
                .collect()
        },
        check_dup_case,
    );
}

#[test]
fn sequence_numbers_differing_in_the_top_bit_get_their_own_entries() {
    // Regression: two incarnations of a record whose sequence numbers differ only in
    // bit 15 used to collapse onto one swept id, losing one of them.
    let copy = |seq: u16, lsn: u64, slot: u64| DupCopy {
        seq,
        lsn,
        name: format!("seq-{seq:#06x}-{slot}.txt"),
        data: vec![seq as u8; 40 + slot as usize],
        at: (DUP_LCN * CS) as u64 + slot * 2048,
    };
    check_dup_case(&DupCase {
        number: 4242,
        copies: vec![
            copy(0x1FC9, 7, 0),
            copy(0x9FC9, 5, 1),
            copy(0x9FC9, 5, 2), // equal LSN: the lower offset wins
            copy(0x8001, 9, 3),
            copy(0x0001, 9, 4),
        ],
        sizes: vec![4096, 1000],
        order_seed: 3,
    })
    .unwrap();
}

#[test]
fn inflated_mft_size_is_bounded_by_the_device() {
    // Regression: a boot sector claiming 2^40 sectors and a `$MFT` `$DATA` size of
    // 2^40 bytes made the catalog walk ~2^30 empty record slots (a hang).
    let mut v = standard_builder();
    let runs = v.mft_runs();
    v.put(
        Rec::new(0, 1, true, false)
            .si(T0)
            .name(fref(ROOT, ROOT as u16), "$MFT", 3, T0)
            .data_runs("", runs, 1 << 40, 0),
    );
    let mut img = v.finish(BITMAP_LCN);
    let len = img.len();
    for at in [0, len - 512] {
        set_le(&mut img, at + 0x28, 8, 1 << 40);
    }
    let fs = watchdog("inflated $MFT", move || {
        let ex = exercise("inflated $MFT", img.clone());
        assert!(ex.problems.is_empty(), "{:#?}", ex.problems);
        NtfsDriver
            .open(Arc::new(MemoryBlockDevice::new(img)))
            .unwrap()
    });
    let records = fs.info().details["mft_records"].as_u64().unwrap();
    assert_eq!(records, 64, "slots past the mapped table are not records");
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    let notes = out
        .entries
        .iter()
        .find(|e| e.path == "/Documents/notes.txt")
        .expect("notes.txt");
    assert_eq!(fs.read_all(notes).unwrap(), NOTES_TEXT);
}

#[test]
fn pristine_volumes_exercise_cleanly() {
    // Calibrates the harness: intact volumes mount, list entries, keep the read contract
    // and stay far inside the read budget the mutated ones are held to.
    for (what, img) in [
        ("standard", standard_volume()),
        ("quick-formatted", quick_formatted_volume()),
    ] {
        let len = img.len() as u64;
        let ex = exercise(what, img);
        eprintln!(
            "{what}: {} bytes read, {} entries",
            ex.bytes_read, ex.entries
        );
        assert!(ex.problems.is_empty(), "{what}: {:#?}", ex.problems);
        assert!(ex.opened && ex.entries >= 10, "{what}: {ex:?}");
        assert!(ex.bytes_read <= read_budget(len) / 4, "{what}: {ex:?}");
    }
}
