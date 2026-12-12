//! Contract checks and test harnesses every driver's test-suite should run.
//!
//! ```ignore
//! use bib_fs::conformance::{self, TestDriverExt, TestMountedExt};
//! let problems = conformance::check_entries(&entries);
//! assert!(problems.is_empty(), "{problems:#?}");
//! conformance::probe_garbage(&MyDriver);
//! // Mutated / truncated images must not panic and must still conform.
//! let problems = MyDriver.truncate_and_fuzz(&image, 7, true);
//! assert!(problems.is_empty(), "{problems:#?}");
//! // Streams: parents first, placements only improve.
//! let fs = MyDriver.open_image(image.clone())?;
//! let scan = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
//! assert!(conformance::check_stream_events(&scan.events).is_empty());
//! // A fused block sweep gives the same entries whatever its chunking.
//! conformance::assert_sweep_chunk_invariance(fs.as_ref(), &dev, &SweepCheck::default());
//! ```
//!
//! Every checker returns a list of problems (empty when conforming) rather than
//! panicking, except the `assert_*` wrappers.

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use bib_io::{BlockDevice, MemoryBlockDevice};

use crate::driver::{BlockSweep, FilesystemDriver, MountedFs, SweepObserver, SweepReport};
use crate::error::BibFsError;
use crate::stream::is_orphan_path;
use crate::types::{EntryKind, FsEntry, ScanEvent, ScanMode, ScanOptions};

/// Checks the [`FsEntry`] conventions over all entries emitted by one scan and returns a
/// description of every violation (empty when conforming):
/// unique ids, parents that exist and are directories, absolute paths ending in the
/// name, child paths under their parent's path, sorted non-overlapping extents within
/// `size`, and a JSON object (or null) in `fs_meta`.
pub fn check_entries(entries: &[FsEntry]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut by_id: HashMap<u64, &FsEntry> = HashMap::new();
    for e in entries {
        if by_id.insert(e.id, e).is_some() {
            problems.push(format!("duplicate id {} ({})", e.id, e.path));
        }
    }
    let mut seen_paths = HashSet::new();
    for e in entries {
        if !e.path.starts_with('/') {
            problems.push(format!("id {}: path {:?} is not absolute", e.id, e.path));
        }
        if !e.path.ends_with(e.name.as_str()) {
            problems.push(format!(
                "id {}: path {:?} does not end with name {:?}",
                e.id, e.path, e.name
            ));
        }
        if !e.deleted && !seen_paths.insert(e.path.as_str()) {
            problems.push(format!("live path {:?} appears twice", e.path));
        }
        if let Some(pid) = e.parent_id {
            match by_id.get(&pid) {
                None => problems.push(format!("id {}: parent {pid} was not emitted", e.id)),
                Some(p) => {
                    if p.kind != EntryKind::Directory {
                        problems.push(format!("id {}: parent {pid} is not a directory", e.id));
                    }
                    if !e
                        .path
                        .starts_with(&format!("{}/", p.path.trim_end_matches('/')))
                    {
                        problems.push(format!(
                            "id {}: path {:?} is not under parent path {:?}",
                            e.id, e.path, p.path
                        ));
                    }
                }
            }
        }
        let mut prev_end = 0u64;
        for x in &e.extents {
            if x.logical_offset < prev_end {
                problems.push(format!("id {}: extents unsorted or overlapping", e.id));
                break;
            }
            prev_end = x.logical_end();
        }
        if e.kind == EntryKind::File {
            if let Some(last) = e.extents.last() {
                // Allow the final allocation unit to extend past the logical size.
                if last.logical_offset >= e.size.max(1) {
                    problems.push(format!(
                        "id {}: extent at {} starts beyond size {}",
                        e.id, last.logical_offset, e.size
                    ));
                }
            }
        }
        if !(e.fs_meta.is_object() || e.fs_meta.is_null()) {
            problems.push(format!("id {}: fs_meta is not an object", e.id));
        }
    }
    problems
}

/// Probes `driver` against zeroed, patterned and pseudo-random devices of several sizes
/// (including ones smaller than a sector). The driver passes if this returns (it must
/// not panic); the results are returned for further assertions.
pub fn probe_garbage(driver: &dyn FilesystemDriver) -> Vec<bool> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::new();
    for &size in &[0usize, 1, 511, 512, 4096, 65_536, 1 << 20] {
        for pattern in 0..3 {
            let data: Vec<u8> = (0..size)
                .map(|i| match pattern {
                    0 => 0,
                    1 => (i % 251) as u8,
                    _ => {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    }
                })
                .collect();
            out.push(driver.probe(&MemoryBlockDevice::new(data)).is_some());
        }
    }
    out
}

/// A tiny deterministic PRNG (xorshift64) for reproducible test data and mutations.
#[derive(Debug, Clone)]
pub struct Prng(pub u64);

impl Prng {
    /// A generator seeded with `seed` (any value, `0` included).
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// The next 64 random bits.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        if self.0 == 0 {
            self.0 = 0x9E37_79B9_7F4A_7C15;
        }
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A value in `0..n` (`0` when `n == 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }

    /// A value in `0..n` as `usize`.
    pub fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap_or(0)
    }

    /// Fills `buf` with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }

    /// `len` random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}

/// Deterministic, non-repeating content of `len` bytes for `seed` (file payloads whose
/// read-back is compared).
pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
    Prng::new(seed).bytes(len)
}

/// Keeps the last version of every id, in the order ids were first seen (the engine
/// upgrades re-sent entries in place).
pub fn latest_per_id(entries: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut pos: HashMap<u64, usize> = HashMap::new();
    let mut out: Vec<FsEntry> = Vec::new();
    for e in entries {
        match pos.get(&e.id) {
            Some(&i) => {
                if let Some(slot) = out.get_mut(i) {
                    *slot = e;
                }
            }
            None => {
                pos.insert(e.id, out.len());
                out.push(e);
            }
        }
    }
    out
}

/// Everything one scan produced.
#[derive(Debug)]
pub struct ScanOutcome {
    /// The last version of every entry (see [`latest_per_id`]).
    pub entries: Vec<FsEntry>,
    /// Every event, in order.
    pub events: Vec<ScanEvent>,
    /// The warnings among `events`.
    pub warnings: Vec<String>,
    /// What the scan returned.
    pub result: Result<(), BibFsError>,
}

fn collect(events: Vec<ScanEvent>, result: Result<(), BibFsError>) -> ScanOutcome {
    let mut all = Vec::new();
    let mut warnings = Vec::new();
    for ev in &events {
        match ev {
            ScanEvent::EntriesBatch(b) => all.extend(b.iter().cloned()),
            ScanEvent::Warning(w) => warnings.push(w.clone()),
            _ => {}
        }
    }
    ScanOutcome {
        entries: latest_per_id(all),
        events,
        warnings,
        result,
    }
}

/// Largest entry [`read_all`] reads.
pub const MAX_READ_ALL: u64 = 1 << 30;

/// Reads an entry's whole content with [`MountedFs::read_entry_at`], failing on a short
/// read before `size` and on data past `size`.
pub fn read_all<M: MountedFs + ?Sized>(fs: &M, e: &FsEntry) -> Result<Vec<u8>, BibFsError> {
    if e.size > MAX_READ_ALL {
        return Err(BibFsError::LimitExceeded(format!(
            "{}: {} bytes to read",
            e.path, e.size
        )));
    }
    let len =
        usize::try_from(e.size).map_err(|_| BibFsError::LimitExceeded("entry too large".into()))?;
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let rest = out.get_mut(done..).unwrap_or_default();
        let n = fs.read_entry_at(e, done as u64, rest)?;
        if n == 0 {
            return Err(BibFsError::Corrupt(format!(
                "{}: short read at {done} of {len}",
                e.path
            )));
        }
        done = done.saturating_add(n);
    }
    let mut tail = [0u8; 4];
    if e.kind != EntryKind::Directory && fs.read_entry_at(e, e.size, &mut tail)? != 0 {
        return Err(BibFsError::Corrupt(format!(
            "{}: data past the size",
            e.path
        )));
    }
    Ok(out)
}

/// Test helpers on a mounted filesystem.
pub trait TestMountedExt {
    /// Runs [`MountedFs::scan`] and collects everything it produced.
    fn scan_latest(&self, opts: &ScanOptions) -> ScanOutcome;

    /// Runs [`MountedFs::scan_with_sweep`] and collects everything it produced.
    fn scan_latest_with_sweep(&self, opts: &ScanOptions, sweep: &mut dyn BlockSweep)
        -> ScanOutcome;

    /// [`read_all`].
    fn read_all(&self, e: &FsEntry) -> Result<Vec<u8>, BibFsError>;
}

impl<M: MountedFs + ?Sized> TestMountedExt for M {
    fn scan_latest(&self, opts: &ScanOptions) -> ScanOutcome {
        let mut events = Vec::new();
        let result = self.scan(opts, &mut |ev| events.push(ev));
        collect(events, result)
    }

    fn scan_latest_with_sweep(
        &self,
        opts: &ScanOptions,
        sweep: &mut dyn BlockSweep,
    ) -> ScanOutcome {
        let mut events = Vec::new();
        let result = self.scan_with_sweep(opts, &mut |ev| events.push(ev), sweep);
        collect(events, result)
    }

    fn read_all(&self, e: &FsEntry) -> Result<Vec<u8>, BibFsError> {
        read_all(self, e)
    }
}

/// Most problems a harness reports per check before summarizing.
const MAX_PROBLEMS: usize = 64;

fn push_limited(problems: &mut Vec<String>, more: impl IntoIterator<Item = String>) {
    for p in more {
        if problems.len() >= MAX_PROBLEMS {
            problems.push("... (more problems not shown)".into());
            return;
        }
        problems.push(p);
    }
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string panic>".into())
}

/// Checks a scan's event stream (see [`MountedFs::scan`]):
///
/// * every entry's parent was sent before it (in an earlier batch, or earlier in the
///   same batch);
/// * an entry once placed in the tree is never sent again under
///   [`ORPHAN_DIR`](crate::ORPHAN_DIR) (placements only improve);
/// * `bytes_done` never decreases within a phase;
/// * the last version of every entry passes [`check_entries`].
pub fn check_stream_events(events: &[ScanEvent]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut sent: HashMap<u64, bool> = HashMap::new();
    let mut all = Vec::new();
    let mut progress: Option<(String, u64)> = None;
    for ev in events {
        match ev {
            ScanEvent::EntriesBatch(batch) => {
                for e in batch {
                    let mut found = Vec::new();
                    if let Some(p) = e.parent_id {
                        if !sent.contains_key(&p) && p != e.id {
                            found.push(format!(
                                "id {} ({}) was sent before its parent {p}",
                                e.id, e.path
                            ));
                        }
                    }
                    let in_tree = !is_orphan_path(&e.path);
                    if sent.get(&e.id) == Some(&true) && !in_tree {
                        found.push(format!(
                            "id {} was placed in the tree, then sent again as {}",
                            e.id, e.path
                        ));
                    }
                    push_limited(&mut problems, found);
                    let prev = sent.entry(e.id).or_insert(in_tree);
                    *prev |= in_tree;
                    all.push(e.clone());
                }
            }
            ScanEvent::PhaseChanged { .. } => progress = None,
            ScanEvent::Progress {
                phase, bytes_done, ..
            } => {
                if let Some((p, last)) = &progress {
                    if p == phase && bytes_done < last {
                        push_limited(
                            &mut problems,
                            [format!(
                                "progress of phase {phase:?} went back from {last} to \
                                 {bytes_done}"
                            )],
                        );
                    }
                }
                progress = Some((phase.clone(), *bytes_done));
            }
            _ => {}
        }
    }
    push_limited(&mut problems, check_entries(&latest_per_id(all)));
    problems
}

/// Opens `image` with `driver` and exercises every read path: probe, info, history,
/// allocation bitmap, scans in every mode (deep ones when `deep`) with and without
/// live entries, reads at the start, end and far past the end of entries, and raw
/// reads past the device. Errors are fine; returns the panics and contract violations
/// (see [`check_stream_events`]).
pub fn exercise_image<D: FilesystemDriver + ?Sized>(
    driver: &D,
    image: Vec<u8>,
    deep: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let r = catch_unwind(AssertUnwindSafe(|| {
        exercise_inner(driver, image, deep, &mut problems);
    }));
    if let Err(p) = r {
        problems.push(format!("panicked: {}", panic_message(p.as_ref())));
    }
    problems
}

fn exercise_inner<D: FilesystemDriver + ?Sized>(
    driver: &D,
    image: Vec<u8>,
    deep: bool,
    problems: &mut Vec<String>,
) {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let _ = driver.probe(dev.as_ref());
    let Ok(fs) = driver.open(Arc::clone(&dev)) else {
        return;
    };
    let _ = fs.info();
    let _ = fs.history_points();
    if let Ok(Some(b)) = fs.allocation_bitmap() {
        let _ = b.is_range_allocated(0, 1 << 20);
        let _ = b.is_range_allocated(u64::MAX - 4096, 8192);
    }
    let mut modes = vec![ScanMode::FastOnly];
    if deep {
        modes.extend([ScanMode::DeepMetadata, ScanMode::FullWithCarve]);
    }
    let mut buf = vec![0u8; 70_000];
    for mode in modes {
        for include_live in [true, false] {
            let mut opts = ScanOptions::new(mode);
            opts.include_live = include_live;
            let out = fs.scan_latest(&opts);
            let found = check_stream_events(&out.events);
            push_limited(
                problems,
                found
                    .into_iter()
                    .map(|p| format!("{mode:?} include_live={include_live}: {p}")),
            );
            for e in out.entries.iter().take(64) {
                for off in [0, e.size.saturating_sub(10), u64::MAX - 5] {
                    if let Ok(n) = fs.read_entry_at(e, off, &mut buf) {
                        if n > buf.len() {
                            problems.push(format!("{}: read returned {n} bytes", e.path));
                        }
                    }
                }
            }
        }
    }
    let mut raw = [0u8; 64];
    let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
    let _ = fs.read_raw_bytes(dev.len(), &mut raw);
}

/// Mutates `image` `rounds` times inside `regions` (`(offset, len)` pairs; the whole
/// image when empty) and [`exercise_image`]s each result. `fixup` runs after the
/// mutations (e.g. to recompute checksums so the damage reaches deeper parsers).
/// Returns the problems found, labelled with the round and `seed`.
#[allow(clippy::too_many_arguments)]
pub fn fuzz_regions_with<D: FilesystemDriver + ?Sized>(
    driver: &D,
    image: &[u8],
    regions: &[(usize, usize)],
    rounds: usize,
    seed: u64,
    deep: bool,
    fixup: &dyn Fn(&mut [u8]),
) -> Vec<String> {
    let mut problems = Vec::new();
    if image.is_empty() {
        return problems;
    }
    let whole = [(0usize, image.len())];
    let regions: Vec<(usize, usize)> = regions
        .iter()
        .filter_map(|&(o, l)| {
            let end = o.saturating_add(l).min(image.len());
            (o < end).then_some((o, end - o))
        })
        .collect();
    let regions: &[(usize, usize)] = if regions.is_empty() { &whole } else { &regions };
    let mut rng = Prng::new(seed);
    for round in 0..rounds {
        let mut img = image.to_vec();
        for _ in 0..1 + rng.below(4) {
            let Some(&(o, l)) = regions.get(rng.index(regions.len())) else {
                continue;
            };
            let at = o + rng.index(l);
            let tail = img.get_mut(at..).unwrap_or_default();
            match rng.below(6) {
                0 => {
                    if let Some(b) = tail.first_mut() {
                        *b = rng.next() as u8;
                    }
                }
                1 => {
                    if let Some(b) = tail.first_mut() {
                        *b ^= 1 << rng.below(8);
                    }
                }
                2 => {
                    let n = tail.len().min(8);
                    tail.iter_mut().take(n).for_each(|b| *b = 0);
                }
                3 => {
                    let n = tail.len().min(4);
                    tail.iter_mut().take(n).for_each(|b| *b = 0xFF);
                }
                4 => {
                    let v: u32 = match rng.below(4) {
                        0 => 1,
                        1 => 0x7FFF_FFFF,
                        2 => 0x8000_0000,
                        _ => u32::MAX,
                    };
                    for (d, s) in tail.iter_mut().zip(v.to_le_bytes()) {
                        *d = s;
                    }
                }
                _ => {
                    let n = tail.len().min(1 + rng.index(64));
                    if let Some(t) = tail.get_mut(..n) {
                        rng.fill(t);
                    }
                }
            }
        }
        fixup(&mut img);
        let found = exercise_image(driver, img, deep);
        push_limited(
            &mut problems,
            found
                .into_iter()
                .map(|p| format!("fuzz seed {seed} round {round}: {p}")),
        );
    }
    problems
}

/// [`fuzz_regions_with`] without a fixup.
pub fn fuzz_regions<D: FilesystemDriver + ?Sized>(
    driver: &D,
    image: &[u8],
    regions: &[(usize, usize)],
    rounds: usize,
    seed: u64,
    deep: bool,
) -> Vec<String> {
    fuzz_regions_with(driver, image, regions, rounds, seed, deep, &|_| {})
}

/// Exercises truncated copies of `image` (sector-sized, fractional and random cuts),
/// a copy with its second half zeroed, random bytes of the same size, and 8 rounds of
/// [`fuzz_regions`] over the whole image. Returns the problems found.
pub fn truncate_and_fuzz<D: FilesystemDriver + ?Sized>(
    driver: &D,
    image: &[u8],
    seed: u64,
    deep: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let len = image.len();
    let mut rng = Prng::new(seed ^ 0x7255_4E43);
    let mut cuts: Vec<usize> = vec![
        0,
        1,
        511,
        512,
        4096,
        len / 8,
        len / 4,
        len / 2,
        len / 4 * 3,
        len.saturating_sub(512),
        len.saturating_sub(1),
    ];
    for _ in 0..4 {
        cuts.push(rng.index(len.max(1)));
    }
    cuts.sort_unstable();
    cuts.dedup();
    for cut in cuts.into_iter().filter(|&c| c < len) {
        let img = image.get(..cut).unwrap_or_default().to_vec();
        let found = exercise_image(driver, img, deep);
        push_limited(
            &mut problems,
            found
                .into_iter()
                .map(|p| format!("truncated to {cut}: {p}")),
        );
    }
    let mut half = image.to_vec();
    if let Some(t) = half.get_mut(len / 2..) {
        t.fill(0);
    }
    let found = exercise_image(driver, half, deep);
    push_limited(
        &mut problems,
        found
            .into_iter()
            .map(|p| format!("second half zeroed: {p}")),
    );
    let found = exercise_image(driver, rng.bytes(len), deep);
    push_limited(
        &mut problems,
        found.into_iter().map(|p| format!("random bytes: {p}")),
    );
    push_limited(
        &mut problems,
        fuzz_regions(driver, image, &[], 8, seed, deep),
    );
    problems
}

/// Test helpers on a driver.
pub trait TestDriverExt {
    /// Opens an in-memory image.
    fn open_image(&self, image: Vec<u8>) -> Result<Box<dyn MountedFs>, BibFsError>;

    /// [`exercise_image`].
    fn exercise_image(&self, image: Vec<u8>, deep: bool) -> Vec<String>;

    /// [`fuzz_regions`].
    fn fuzz_regions(
        &self,
        image: &[u8],
        regions: &[(usize, usize)],
        rounds: usize,
        seed: u64,
        deep: bool,
    ) -> Vec<String>;

    /// [`truncate_and_fuzz`].
    fn truncate_and_fuzz(&self, image: &[u8], seed: u64, deep: bool) -> Vec<String>;
}

impl<D: FilesystemDriver + ?Sized> TestDriverExt for D {
    fn open_image(&self, image: Vec<u8>) -> Result<Box<dyn MountedFs>, BibFsError> {
        self.open(Arc::new(MemoryBlockDevice::new(image)))
    }

    fn exercise_image(&self, image: Vec<u8>, deep: bool) -> Vec<String> {
        exercise_image(self, image, deep)
    }

    fn fuzz_regions(
        &self,
        image: &[u8],
        regions: &[(usize, usize)],
        rounds: usize,
        seed: u64,
        deep: bool,
    ) -> Vec<String> {
        fuzz_regions(self, image, regions, rounds, seed, deep)
    }

    fn truncate_and_fuzz(&self, image: &[u8], seed: u64, deep: bool) -> Vec<String> {
        truncate_and_fuzz(self, image, seed, deep)
    }
}

/// A [`BlockSweep`] over a device in chunks of the given sizes (cycled), optionally
/// stopping (an incomplete sweep, as when the user cancels) at a device offset.
/// Unreadable chunks are skipped, as the engine does.
pub struct ChunkedSweep<'a> {
    dev: &'a dyn BlockDevice,
    sizes: Vec<usize>,
    stop_at: Option<u64>,
    ran: bool,
    chunks: usize,
}

impl std::fmt::Debug for ChunkedSweep<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkedSweep")
            .field("len", &self.dev.len())
            .field("sizes", &self.sizes)
            .field("stop_at", &self.stop_at)
            .field("ran", &self.ran)
            .field("chunks", &self.chunks)
            .finish()
    }
}

impl<'a> ChunkedSweep<'a> {
    /// A full sweep of `dev` in chunks of `sizes` bytes (cycled; at least 1 byte).
    pub fn new(dev: &'a dyn BlockDevice, sizes: Vec<usize>) -> Self {
        Self {
            dev,
            sizes,
            stop_at: None,
            ran: false,
            chunks: 0,
        }
    }

    /// Stops the sweep once it reaches device offset `at`.
    pub fn stopping_at(mut self, at: u64) -> Self {
        self.stop_at = Some(at);
        self
    }

    /// Whether the driver ran the sweep.
    pub fn ran(&self) -> bool {
        self.ran
    }

    /// Chunks handed to the observer.
    pub fn chunks(&self) -> usize {
        self.chunks
    }
}

impl BlockSweep for ChunkedSweep<'_> {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        if self.ran {
            return Ok(SweepReport::default());
        }
        self.ran = true;
        let len = self.dev.len();
        let mut off = 0u64;
        let mut i = 0usize;
        let mut buf = Vec::new();
        while off < len {
            if self.stop_at.is_some_and(|s| off >= s) {
                return Ok(SweepReport {
                    start_offset: 0,
                    bytes_scanned: off,
                    complete: false,
                });
            }
            let size = self
                .sizes
                .get(i % self.sizes.len().max(1))
                .copied()
                .unwrap_or(1 << 20)
                .max(1);
            i += 1;
            let mut want = (size as u64).min(len - off);
            if let Some(s) = self.stop_at {
                want = want.min(s.saturating_sub(off)).max(1);
            }
            let want = usize::try_from(want).unwrap_or(1 << 20);
            buf.resize(want, 0);
            match self.dev.read_at(off, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    observer.on_chunk(off, buf.get(..n).unwrap_or_default());
                    self.chunks += 1;
                    off += n as u64;
                }
                Err(_) => off += want as u64,
            }
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: off,
            complete: true,
        })
    }
}

/// Settings of [`sweep_chunk_invariance`].
#[derive(Debug, Clone)]
pub struct SweepCheck {
    /// Mode of the reference [`MountedFs::scan`] (no sweep).
    pub reference_mode: ScanMode,
    /// Mode of the [`MountedFs::scan_with_sweep`] runs.
    pub sweep_mode: ScanMode,
    /// Emit live entries too.
    pub include_live: bool,
    /// Random chunkings tried (after a few fixed ones).
    pub rounds: usize,
    /// Seed of the random chunkings and stop offsets.
    pub seed: u64,
    /// Also stop sweeps early and check the partial results.
    pub cancel: bool,
}

impl Default for SweepCheck {
    fn default() -> Self {
        Self {
            reference_mode: ScanMode::DeepMetadata,
            sweep_mode: ScanMode::FullWithCarve,
            include_live: true,
            rounds: 4,
            seed: 1,
            cancel: true,
        }
    }
}

/// What must not depend on how a sweep was chunked (everything but `fs_meta`).
fn normalized(entries: &[FsEntry]) -> HashMap<u64, String> {
    entries
        .iter()
        .map(|e| {
            (
                e.id,
                format!(
                    "{:?} {:?} {:?} {:?} {} {} {:?} {:?} {:?}",
                    e.path,
                    e.name,
                    e.parent_id,
                    e.kind,
                    e.size,
                    e.deleted,
                    e.source,
                    e.health,
                    e.extents
                ),
            )
        })
        .collect()
}

/// Runs `fs`'s fused sweep ([`MountedFs::scan_with_sweep`]) over `dev` with fixed and
/// random chunkings (1-byte-odd sizes, sector sizes, large chunks) and checks that
/// every run streams conforming events ([`check_stream_events`]) and ends with exactly
/// the entries of a plain [`MountedFs::scan`] in `check.reference_mode`. With
/// `check.cancel`, sweeps stopped early must end in [`BibFsError::Cancelled`] (when the
/// driver used the sweep), stream conforming events, and only report ids the full scan
/// reports. Returns the problems found.
pub fn sweep_chunk_invariance<M: MountedFs + ?Sized>(
    fs: &M,
    dev: &dyn BlockDevice,
    check: &SweepCheck,
) -> Vec<String> {
    let mut problems = Vec::new();
    let opts = |mode| {
        let mut o = ScanOptions::new(mode);
        o.include_live = check.include_live;
        o
    };
    let reference = fs.scan_latest(&opts(check.reference_mode));
    if let Err(e) = &reference.result {
        problems.push(format!("reference scan failed: {e}"));
        return problems;
    }
    let want = normalized(&reference.entries);
    let len = dev.len();
    // Keep the number of chunks reasonable on large devices.
    let floor = usize::try_from(len / 20_000).unwrap_or(usize::MAX).max(1);
    let mut rng = Prng::new(check.seed);
    let mut plans: Vec<Vec<usize>> = vec![
        vec![usize::try_from(len)
            .unwrap_or(usize::MAX)
            .clamp(1, 64 << 20)],
        vec![1 << 20],
        vec![512],
        vec![4096 * 3 + 1, 7, 65_536],
    ];
    for _ in 0..check.rounds {
        let n = 1 + rng.index(4);
        plans.push(
            (0..n)
                .map(|_| match rng.below(6) {
                    0 => 1 + rng.index(64),
                    1 => 511,
                    2 => 4097,
                    3 => 65_535,
                    4 => 1 << 20,
                    _ => 1 + rng.index(1 << 18),
                })
                .collect(),
        );
    }
    for plan in plans {
        let plan: Vec<usize> = plan.into_iter().map(|s| s.max(floor)).collect();
        let mut sweep = ChunkedSweep::new(dev, plan.clone());
        let out = fs.scan_latest_with_sweep(&opts(check.sweep_mode), &mut sweep);
        let label = format!("chunks {plan:?}");
        if let Err(e) = &out.result {
            problems.push(format!("{label}: scan failed: {e}"));
            continue;
        }
        push_limited(
            &mut problems,
            check_stream_events(&out.events)
                .into_iter()
                .map(|p| format!("{label}: {p}")),
        );
        let got = normalized(&out.entries);
        let mut diffs = Vec::new();
        for (id, w) in &want {
            match got.get(id) {
                None => diffs.push(format!("{label}: id {id} missing ({w})")),
                Some(g) if g != w => diffs.push(format!("{label}: id {id}: {g} != {w}")),
                _ => {}
            }
        }
        for (id, g) in &got {
            if !want.contains_key(id) {
                diffs.push(format!("{label}: unexpected id {id} ({g})"));
            }
        }
        diffs.sort();
        push_limited(&mut problems, diffs);
    }
    if check.cancel && len > 0 {
        let stops = [len / 3, len / 3 * 2, rng.below(len)];
        for stop in stops {
            let sizes = vec![(1usize << 16).max(floor)];
            let mut sweep = ChunkedSweep::new(dev, sizes).stopping_at(stop);
            let out = fs.scan_latest_with_sweep(&opts(check.sweep_mode), &mut sweep);
            let label = format!("stopped at {stop}");
            if sweep.ran() && !matches!(out.result, Err(BibFsError::Cancelled)) {
                problems.push(format!(
                    "{label}: an incomplete sweep must end in Cancelled, got {:?}",
                    out.result
                ));
            }
            push_limited(
                &mut problems,
                check_stream_events(&out.events)
                    .into_iter()
                    .map(|p| format!("{label}: {p}")),
            );
            let extra: Vec<String> = out
                .entries
                .iter()
                .filter(|e| !want.contains_key(&e.id))
                .map(|e| format!("{label}: id {} ({}) is not in the full scan", e.id, e.path))
                .collect();
            push_limited(&mut problems, extra);
        }
    }
    problems
}

/// Asserts [`sweep_chunk_invariance`] finds no problem.
pub fn assert_sweep_chunk_invariance<M: MountedFs + ?Sized>(
    fs: &M,
    dev: &dyn BlockDevice,
    check: &SweepCheck,
) {
    let problems = sweep_chunk_invariance(fs, dev, check);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::stream::{Emitter, FlushPolicy, FlushThreshold};
    use crate::tree::{emit_nodes, read_entry, read_raw, Node, OrphanStream};
    use crate::types::{EntrySource, ExtentRun, FilesystemKind, HistoryPoint, ProbeResult};
    use crate::{AllocationBitmap, UnlockCredentials};

    /// A toy format: `FAKEFS01` at 0, one record per 512-byte sector starting with
    /// `REC!` (id, parent, kind, deleted, name, size, data offset). Live records form
    /// the tree; deleted ones are only found by the deep sweep.
    const SECTOR: usize = 512;

    struct Rec {
        id: u64,
        parent: Option<u64>,
        dir: bool,
        deleted: bool,
        name: &'static str,
        data: Option<(u64, &'static [u8])>,
    }

    fn image(len: usize, recs: &[(usize, Rec)]) -> Vec<u8> {
        let mut img = vec![0u8; len];
        img[..8].copy_from_slice(b"FAKEFS01");
        for (sector, r) in recs {
            let o = sector * SECTOR;
            img[o..o + 4].copy_from_slice(b"REC!");
            img[o + 4..o + 12].copy_from_slice(&r.id.to_le_bytes());
            img[o + 12..o + 20].copy_from_slice(&r.parent.unwrap_or(u64::MAX).to_le_bytes());
            img[o + 20] = u8::from(r.dir);
            img[o + 21] = u8::from(r.deleted);
            img[o + 22] = r.name.len() as u8;
            img[o + 23..o + 23 + r.name.len()].copy_from_slice(r.name.as_bytes());
            if let Some((at, data)) = r.data {
                img[o + 64..o + 72].copy_from_slice(&(data.len() as u64).to_le_bytes());
                img[o + 72..o + 80].copy_from_slice(&at.to_le_bytes());
                let at = at as usize;
                img[at..at + data.len()].copy_from_slice(data);
            }
        }
        img
    }

    fn parse(sector: &[u8]) -> Option<Node> {
        let s: &[u8; SECTOR] = sector.try_into().ok()?;
        if &s[..4] != b"REC!" {
            return None;
        }
        let le = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap());
        let parent = le(12);
        let name_len = usize::from(s[22]).min(SECTOR - 23);
        let size = le(64);
        let at = le(72);
        let dir = s[20] == 1;
        Some(Node {
            id: le(4),
            parent: (parent != u64::MAX).then_some(parent),
            name: String::from_utf8_lossy(&s[23..23 + name_len]).into_owned(),
            kind: if dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: if dir { 0 } else { size },
            deleted: s[21] != 0,
            source: if s[21] != 0 {
                EntrySource::DeletedOrphan
            } else {
                EntrySource::Live
            },
            extents: if dir || size == 0 {
                Vec::new()
            } else {
                vec![ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(at),
                    len: size,
                }]
            },
            ..Node::default()
        })
    }

    struct FakeDriver;
    struct FakeFs {
        dev: Arc<dyn BlockDevice>,
    }

    impl FilesystemDriver for FakeDriver {
        fn kind(&self) -> FilesystemKind {
            FilesystemKind::Fat12
        }
        fn supported_kinds(&self) -> &'static [FilesystemKind] {
            &[FilesystemKind::Fat12]
        }
        fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
            let mut m = [0u8; 8];
            (dev.read_at(0, &mut m).ok()? == 8 && &m == b"FAKEFS01").then(ProbeResult::default)
        }
        fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
            if self.probe(dev.as_ref()).is_none() {
                return Err(BibFsError::Unsupported("not fake".into()));
            }
            Ok(Box::new(FakeFs { dev }))
        }
    }

    struct Obs<'e, 'a> {
        stream: OrphanStream,
        em: &'e mut Emitter<'a>,
        opts: &'e ScanOptions,
        policy: FlushPolicy,
        carry: Vec<u8>,
        carry_off: u64,
        total: usize,
        err: Option<BibFsError>,
    }

    impl SweepObserver for Obs<'_, '_> {
        fn on_chunk(&mut self, offset: u64, data: &[u8]) {
            if self.err.is_some() {
                return;
            }
            if offset != self.carry_off + self.carry.len() as u64 {
                self.carry.clear();
                self.carry_off = offset;
            }
            self.carry.extend_from_slice(data);
            let skip = ((SECTOR as u64 - self.carry_off % SECTOR as u64) % SECTOR as u64) as usize;
            let mut pos = skip.min(self.carry.len());
            while pos + SECTOR <= self.carry.len() {
                if let Some(n) = parse(&self.carry[pos..pos + SECTOR]) {
                    if n.deleted {
                        self.stream.offer(n);
                        self.policy.add(1);
                        self.total += 1;
                    }
                }
                pos += SECTOR;
            }
            self.carry.drain(..pos);
            self.carry_off += pos as u64;
            if self.policy.due(self.total) {
                if let Err(e) = self.stream.flush(None, self.opts, self.em) {
                    self.err = Some(e);
                }
                self.policy.flushed();
            }
        }
    }

    impl MountedFs for FakeFs {
        fn info(&self) -> ProbeResult {
            ProbeResult::default()
        }
        fn unlock(&mut self, _: &UnlockCredentials) -> Result<(), BibFsError> {
            Ok(())
        }
        fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
            Ok(Vec::new())
        }
        fn scan(
            &self,
            opts: &ScanOptions,
            emit: &mut dyn FnMut(ScanEvent),
        ) -> Result<(), BibFsError> {
            let dev = Arc::clone(&self.dev);
            let mut sweep = ChunkedSweep::new(dev.as_ref(), vec![1 << 16]);
            self.scan_with_sweep(opts, emit, &mut sweep)
        }
        fn scan_with_sweep(
            &self,
            opts: &ScanOptions,
            emit: &mut dyn FnMut(ScanEvent),
            sweep: &mut dyn BlockSweep,
        ) -> Result<(), BibFsError> {
            let mut em = Emitter::with_batch_size(emit, 3);
            em.phase("live");
            let len = usize::try_from(self.dev.len().min(1 << 24)).unwrap();
            let mut img = vec![0u8; len];
            let n = self.dev.read_at(0, &mut img)?;
            img.truncate(n);
            let live: Vec<Node> = img
                .as_chunks::<SECTOR>()
                .0
                .iter()
                .filter_map(|s| parse(s))
                .filter(|n| !n.deleted)
                .collect();
            let (dirs, ids) = emit_nodes(live, None, opts, &mut em)?;
            if opts.mode == ScanMode::FastOnly {
                return Ok(());
            }
            em.phase("orphans");
            let tiny = FlushThreshold {
                units: 1,
                interval: std::time::Duration::from_secs(3600),
            };
            let mut obs = Obs {
                stream: OrphanStream::new(dirs, ids, |id| format!("#{id}")),
                em: &mut em,
                opts,
                policy: FlushPolicy::with_thresholds(tiny, tiny),
                carry: Vec::new(),
                carry_off: 0,
                total: 0,
                err: None,
            };
            let report = sweep.run(&mut obs)?;
            if let Some(e) = obs.err.take() {
                return Err(e);
            }
            if !report.complete {
                return Err(BibFsError::Cancelled);
            }
            obs.stream.flush(None, opts, obs.em)?;
            Ok(())
        }
        fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
            Ok(None)
        }
        fn read_entry_at(
            &self,
            entry: &FsEntry,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, BibFsError> {
            read_entry(self.dev.as_ref(), entry, offset, buf)
        }
        fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
            read_raw(self.dev.as_ref(), phys_offset, buf)
        }
    }

    fn sample() -> Vec<u8> {
        let r = |id, parent, dir, deleted, name, data| Rec {
            id,
            parent,
            dir,
            deleted,
            name,
            data,
        };
        image(
            1 << 16,
            &[
                (1, r(1, None, true, false, "docs", None)),
                (
                    2,
                    r(
                        2,
                        Some(1),
                        false,
                        false,
                        "a.txt",
                        Some((40 * 512, b"hello")),
                    ),
                ),
                // Found before its (deleted) directory.
                (
                    20,
                    r(
                        10,
                        Some(11),
                        false,
                        true,
                        "lost.txt",
                        Some((41 * 512, b"lost")),
                    ),
                ),
                (60, r(11, Some(1), true, true, "old", None)),
                (70, r(12, Some(13), false, true, "nowhere.bin", None)),
                (
                    90,
                    r(
                        14,
                        Some(1),
                        false,
                        true,
                        "gone.txt",
                        Some((42 * 512, b"gone!")),
                    ),
                ),
                (100, r(15, Some(16), true, true, "a", None)),
                (101, r(16, Some(15), true, true, "b", None)),
            ],
        )
    }

    #[test]
    fn helpers() {
        assert_eq!(pattern(3, 100), pattern(3, 100));
        assert_ne!(pattern(3, 100), pattern(4, 100));
        let mut p = Prng::new(0);
        assert!((0..100).all(|_| p.below(7) < 7));
        assert_eq!(p.below(0), 0);
        let e = |id, path: &str| FsEntry {
            id,
            path: path.into(),
            ..FsEntry::default()
        };
        let l = latest_per_id(vec![e(1, "/a"), e(2, "/b"), e(1, "/c")]);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].path, "/c");
    }

    #[test]
    fn fake_driver_conforms_and_reads_back() {
        let img = sample();
        let fs = FakeDriver.open_image(img.clone()).unwrap();
        let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
        out.result.as_ref().unwrap();
        assert!(check_stream_events(&out.events).is_empty());
        let find = |p: &str| out.entries.iter().find(|e| e.path == p).unwrap();
        assert_eq!(fs.read_all(find("/docs/a.txt")).unwrap(), b"hello");
        assert_eq!(fs.read_all(find("/docs/old/lost.txt")).unwrap(), b"lost");
        find("/$Orphans/#13/nowhere.bin");
        assert!(FakeDriver.exercise_image(img, true).is_empty());
    }

    #[test]
    fn sweep_chunking_does_not_change_results() {
        let img = sample();
        let dev = MemoryBlockDevice::new(img.clone());
        let fs = FakeDriver.open_image(img).unwrap();
        assert_sweep_chunk_invariance(fs.as_ref(), &dev, &SweepCheck::default());
        let check = SweepCheck {
            include_live: false,
            seed: 9,
            ..SweepCheck::default()
        };
        assert_sweep_chunk_invariance(fs.as_ref(), &dev, &check);
    }

    #[test]
    fn fuzzing_finds_nothing_in_a_robust_driver() {
        let problems = FakeDriver.truncate_and_fuzz(&sample(), 5, true);
        assert!(problems.is_empty(), "{problems:#?}");
        let problems = FakeDriver.fuzz_regions(&sample(), &[(512, 1024)], 6, 2, true);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    #[test]
    fn violations_are_reported() {
        let e = |id, parent, path: &str, kind| FsEntry {
            id,
            parent_id: parent,
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            kind,
            ..FsEntry::default()
        };
        // Child before parent, then a placed entry moved back under the orphans.
        let events = vec![
            ScanEvent::EntriesBatch(vec![e(2, Some(1), "/d/f", EntryKind::File)]),
            ScanEvent::EntriesBatch(vec![
                e(1, None, "/d", EntryKind::Directory),
                e(2, None, "/$Orphans/f", EntryKind::File),
            ]),
            ScanEvent::Progress {
                phase: "p".into(),
                bytes_done: 10,
                bytes_total: 0,
                entries_found: 0,
            },
            ScanEvent::Progress {
                phase: "p".into(),
                bytes_done: 5,
                bytes_total: 0,
                entries_found: 0,
            },
        ];
        let problems = check_stream_events(&events);
        assert_eq!(problems.len(), 3, "{problems:#?}");

        // A driver that panics on some inputs is caught, not propagated.
        struct Panicky;
        impl FilesystemDriver for Panicky {
            fn kind(&self) -> FilesystemKind {
                FilesystemKind::Fat12
            }
            fn supported_kinds(&self) -> &'static [FilesystemKind] {
                &[]
            }
            fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
                if dev.len() == 511 {
                    panic!("boom");
                }
                None
            }
            fn open(&self, _: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
                Err(BibFsError::Unsupported("no".into()))
            }
        }
        let problems = Panicky.truncate_and_fuzz(&[0u8; 4096], 1, false);
        assert!(
            problems.iter().any(|p| p.contains("panicked: boom")),
            "{problems:#?}"
        );
    }
}
