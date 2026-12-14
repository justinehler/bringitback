//! Deterministic property-based and structured-fuzz suite for `fs-hfsplus`.
//!
//! Zero extra dependencies: a SplitMix64 PRNG drives every generator, and every failure
//! reports its property, case and seed (small inputs are shrunk first), so it reproduces
//! exactly on any machine.
//!
//! Properties:
//! * **HFS+ / HFSX / wrapped volumes**: volume header (and alternate fallback), B-tree
//!   header nodes, node descriptors, record offset tables, sibling-link and index-child
//!   cycles, folder parent loops, oversized fork extents and sizes, and the journal,
//!   mutated and mounted on a read-counting device under a watchdog: `open`, both scan
//!   depths, history views, the allocation bitmap and reads of every discovered entry
//!   never panic, never hang, keep the read contract and read a bounded number of
//!   bytes. Damaging only the primary volume header falls back to the alternate with
//!   the same live tree.
//! * **Journal**: an intact journal yields exactly its transactions as history points
//!   (and the pre-deletion tree through them); a transaction whose checksummed block
//!   list header is damaged is dropped alone; a damaged journal header or info block
//!   drops the journal cleanly while the live tree stays readable.
//! * **Classic HFS**: master directory block (and alternate fallback), catalog header
//!   node, descriptors, offset tables, link and parent cycles and extent records,
//!   under the same harness.
//! * **decmpfs**: every compression type (1/9, 3, 4, 7, 8, 10, 11, 12) round-trips bit
//!   for bit; truncated streams and damaged zlib data are errors (never zeros or wrong
//!   bytes); arbitrary damage and bogus uncompressed sizes never panic, over-read or
//!   return a short read.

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

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use bib_fs::conformance::{check_entries, check_stream_events, TestMountedExt};
use bib_fs::{
    EntryKind, ExtentRun, FilesystemDriver, FsEntry, MountedFs, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::classic::Classic;
use common::{checksum, lzvn_encode, noise, wrap, Trace, Vol, BS, NODE};
use fs_hfsplus::compress::CompressedFile;
use fs_hfsplus::HfsPlusDriver;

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
    /// Entries of the deep scan (latest version of each).
    entries: Vec<FsEntry>,
    /// Contents of the live regular files read (path, bytes), when fully readable.
    contents: Vec<(String, Vec<u8>)>,
    history: Vec<String>,
    bytes_read: u64,
}

/// Read budget of one exercised image: every pass reads the device a bounded number of
/// times plus fixed caps (journal, compressed chunks), never without limit.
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
    watchdog(what, move || {
        let len = image.len() as u64;
        let budget = read_budget(len);
        let dev = Arc::new(CountingBlockDevice::new(image, budget));
        let dyn_dev: Arc<dyn BlockDevice> = dev.clone();
        let mut ex = Exercised::default();
        let outcome =
            catch_unwind(AssertUnwindSafe(|| {
                let _ = HfsPlusDriver.probe(dyn_dev.as_ref());
                let Ok(fs) = HfsPlusDriver.open(Arc::clone(&dyn_dev)) else {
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
                    check_reads(fs.as_ref(), &out.entries, &mut ex.problems);
                    if mode == ScanMode::DeepMetadata {
                        for e in out.entries.iter().filter(|e| {
                            !e.deleted && e.kind == EntryKind::File && e.size <= 1 << 20
                        }) {
                            if let Ok(data) = fs.read_all(e) {
                                ex.contents.push((e.path.clone(), data));
                            }
                        }
                        ex.entries = out.entries;
                    }
                }
                if let Ok(points) = history {
                    ex.history = points.iter().map(|p| p.id.clone()).collect();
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
        ex
    })
}

fn content_of<'a>(ex: &'a Exercised, path: &str) -> Option<&'a [u8]> {
    ex.contents
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, d)| d.as_slice())
}

/// Totals reported by a deep scan's free B-tree node sweeps: they count the node slots
/// each sweep walks.
fn free_node_sweep_totals(image: Vec<u8>) -> Vec<u64> {
    let fs = HfsPlusDriver
        .open(Arc::new(MemoryBlockDevice::new(image)))
        .expect("mounts");
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    out.events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Progress {
                phase, bytes_total, ..
            } if phase == "free b-tree nodes" => Some(*bytes_total),
            _ => None,
        })
        .collect()
}

// ------------------------------------------------------------------ byte helpers

fn get_be(buf: &[u8], at: usize, width: usize) -> u64 {
    buf.get(at..at + width)
        .map_or(0, |s| s.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x)))
}

fn set_be(buf: &mut [u8], at: usize, width: usize, v: u64) {
    for i in 0..width {
        if let Some(b) = buf.get_mut(at + i) {
            *b = (v >> (8 * (width - 1 - i))) as u8;
        }
    }
}

fn get_le(buf: &[u8], at: usize, width: usize) -> u64 {
    buf.get(at..at + width).map_or(0, |s| {
        s.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x))
    })
}

/// Record offsets of a B-tree node, as far as its offset table is sane.
fn node_records(node: &[u8]) -> Vec<usize> {
    let n = get_be(node, 10, 2) as usize;
    let size = node.len();
    (0..n.min(size / 2))
        .filter_map(|i| {
            let at = size.checked_sub(2 * (i + 1))?;
            let o = get_be(node, at, 2) as usize;
            (o >= 14 && o + 2 < size).then_some(o)
        })
        .collect()
}

// ------------------------------------------------------------------ HFS+ fixture

const HFS_BLOCKS: u32 = 512;
/// Offset of the embedded volume in [`wrap`]ped images.
const WRAP_OFFSET: usize = 16 * 512 + 2 * 4096;

fn text() -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog. ".repeat(60)
}

fn periodic(n: usize) -> Vec<u8> {
    b"ABCDEFGH".iter().copied().cycle().take(n).collect()
}

/// A built HFS+ volume and where its structures are.
#[derive(Clone)]
struct Hfs {
    img: Vec<u8>,
    /// Device offset of the HFS+ volume (non-zero inside an HFS wrapper).
    base: usize,
    cat: (u32, u32),
    ext: (u32, u32),
    attr: (u32, u32),
    jnl: (u32, u32),
    jib: u32,
    journal_le: bool,
    /// CNIDs of the user folders.
    folders: Vec<u32>,
    /// Live files and their contents.
    files: Vec<(String, Vec<u8>)>,
}

impl Hfs {
    fn block(&self, b: u32) -> usize {
        self.base + b as usize * BS as usize
    }

    fn node_off(&self, tree: (u32, u32), n: usize) -> usize {
        self.block(tree.0) + n * NODE
    }

    fn node_count(tree: (u32, u32)) -> usize {
        tree.1 as usize * BS as usize / NODE
    }

    fn primary_vh(&self) -> usize {
        self.base + 1024
    }

    fn alternate_vh(&self) -> usize {
        self.base + HFS_BLOCKS as usize * BS as usize - 1024
    }

    /// Device offsets of the journal's block list headers, oldest first.
    fn block_lists(&self) -> Vec<usize> {
        let j = self.block(self.jnl.0);
        let mut out = Vec::new();
        let mut pos = 512usize;
        for _ in 0..2 {
            let at = j + pos;
            let used = if self.journal_le {
                get_le(&self.img, at + 4, 4)
            } else {
                get_be(&self.img, at + 4, 4)
            } as usize;
            if used == 0 {
                break;
            }
            out.push(at);
            pos += used.div_ceil(512) * 512;
        }
        out
    }
}

/// A journaled volume with nested folders, small and fragmented (overflow) files,
/// every builder compression type, a symlink and a deleted folder that only the
/// journal still describes. `variant` bits: little-endian journal, HFSX, HFS wrapper.
fn hfs_fixture(variant: u64) -> Hfs {
    let mut v = Vol::new(HFS_BLOCKS, "Prop HD");
    v.journal = true;
    v.trace = Trace::Journal;
    v.journal_le = variant & 1 != 0;
    v.hfsx = variant & 2 != 0;
    let mut files = Vec::new();
    let docs = v.folder(2, "Docs");
    let sub = v.folder(docs, "Sub");
    for i in 0..4u64 {
        let data = noise(i + 1, 700 + 1900 * i as usize);
        v.file(docs, &format!("f{i}.txt"), &data);
        files.push((format!("/Docs/f{i}.txt"), data));
    }
    v.file(sub, "deep.txt", b"deep inside");
    files.push(("/Docs/Sub/deep.txt".into(), b"deep inside".to_vec()));
    for (name, data, ctype) in [
        ("zlib.txt", text(), 3),
        ("zlib_rsrc.bin", periodic(70_000), 4),
        ("lzvn.txt", periodic(300), 7),
        ("lzvn_rsrc.bin", periodic(140_000), 8),
    ] {
        v.compressed(docs, name, &data, ctype);
        files.push((format!("/Docs/{name}"), data));
    }
    let frag = noise(9, 10 * 4096 + 7);
    v.fragmented(2, "frag.bin", &frag, false);
    files.push(("/frag.bin".into(), frag));
    v.symlink(2, "link", "Docs/f0.txt");
    let gone = v.folder(2, "Gone");
    v.file(gone, "lost.txt", b"lost text");
    v.delete(gone);
    let (cat, ext, attr, jnl, jib) = (v.cat_file, v.ext_file, v.attr_file, v.jnl, v.jib_block);
    let mut img = v.finish();
    let mut base = 0;
    if variant & 4 != 0 {
        img = wrap(&img, "Wrapper");
        base = WRAP_OFFSET;
    }
    Hfs {
        img,
        base,
        cat,
        ext,
        attr,
        jnl,
        jib,
        journal_le: variant & 1 != 0,
        folders: vec![docs, sub],
        files,
    }
}

// ------------------------------------------------------------------ HFS+ mutations

/// Volume header fields: signature, version, attributes, journal info block, block
/// size, block counts, next CNID, and every field of the special-file forks.
fn vh_fields() -> Vec<(usize, usize)> {
    let mut f = vec![
        (0usize, 2usize),
        (2, 2),
        (4, 4),
        (12, 4),
        (40, 4),
        (44, 4),
        (48, 4),
        (64, 4),
    ];
    for fork in [112usize, 192, 272, 352] {
        f.extend([(fork, 8), (fork + 12, 4)]);
        for k in 0..8 {
            f.extend([(fork + 16 + 8 * k, 4), (fork + 20 + 8 * k, 4)]);
        }
    }
    f
}

/// Header-node fields of a B-tree: descriptor, then the header record.
const BTREE_HEADER_FIELDS: &[(usize, usize)] = &[
    (0, 4),
    (4, 4),
    (8, 1),
    (9, 1),
    (10, 2),
    (14, 2),
    (16, 4),
    (20, 4),
    (24, 4),
    (28, 4),
    (32, 2),
    (34, 2),
    (36, 4),
    (40, 4),
    (50, 1),
    (51, 1),
    (52, 4),
];

/// Nodes of `tree` that hold something (non-zero descriptor).
fn used_nodes(img: &[u8], first: usize, count: usize, size: usize) -> Vec<usize> {
    (0..count)
        .filter(|&n| {
            img.get(first + n * size..first + n * size + 14)
                .is_some_and(|d| d.iter().any(|&b| b != 0))
        })
        .collect()
}

/// One structural mutation of a node: descriptor fields (sibling links pointing at
/// itself, its neighbours, the header or far away), its offset table, or the child
/// pointer of an index record (cycles back to itself or the root).
fn mutate_node(
    rng: &mut SplitMix64,
    node: &mut [u8],
    n: usize,
    classic: bool,
    log: &mut Vec<String>,
) {
    let size = node.len();
    let recs = node_records(node);
    match rng.below(4) {
        0 => {
            let (at, w) = rng.pick(&[(0usize, 4usize), (4, 4), (8, 1), (9, 1), (10, 2)]);
            let v = match (at, rng.below(3)) {
                (0 | 4, 0) => n as u64,
                (0 | 4, 1) => rng.pick(&[0, 1, n as u64 + 1, n.saturating_sub(1) as u64]),
                (8, 0) => rng.pick(&[0xFFu64, 0, 1, 2, 3, 0x80]),
                _ => rng.edge(w),
            };
            log.push(format!("node {n} desc[{at}]={v:#x}"));
            set_be(node, at, w, v);
        }
        1 if !recs.is_empty() => {
            let i = rng.index(recs.len() + 1);
            let at = size - 2 * (i + 1);
            let v = match rng.below(3) {
                0 => rng.edge(2),
                1 => recs[rng.index(recs.len())] as u64,
                _ => rng.range(0, size as u64 + 16),
            };
            log.push(format!("node {n} offset[{i}]={v:#x}"));
            set_be(node, at, 2, v);
        }
        2 if node[8] == 0 && !recs.is_empty() => {
            // Index record: child pointer after the key.
            let o = recs[rng.index(recs.len())];
            let key = if classic {
                1 + get_be(node, o, 1) as usize
            } else {
                2 + get_be(node, o, 2) as usize
            };
            let d = o + key + (key & 1);
            let wild = rng.edge(4);

            let v = rng.pick(&[n as u64, 0, 1, u64::from(u32::MAX), wild]);
            log.push(format!("node {n} child@{d:#x}={v:#x}"));
            set_be(node, d, 4, v);
        }
        _ => {
            for _ in 0..rng.range(1, 6) {
                let at = rng.index(size);
                node[at] = rng.next_u64() as u8;
            }
            log.push(format!("node {n} splatter"));
        }
    }
}

/// Catalog leaf record damage: folder parent loops (a folder or thread naming itself
/// or another folder as parent), oversized fork sizes, block counts and extents.
fn mutate_catalog_records(rng: &mut SplitMix64, h: &mut Hfs, count: u64, log: &mut Vec<String>) {
    let first = h.block(h.cat.0);
    let nodes = used_nodes(&h.img, first, Hfs::node_count(h.cat), NODE);
    let leaves: Vec<usize> = nodes
        .into_iter()
        .filter(|&n| h.img[first + n * NODE + 8] == 0xFF)
        .collect();
    if leaves.is_empty() {
        return;
    }
    for _ in 0..count {
        let n = leaves[rng.index(leaves.len())];
        let off = first + n * NODE;
        let node = &mut h.img[off..off + NODE];
        let recs = node_records(node);
        if recs.is_empty() {
            continue;
        }
        let o = recs[rng.index(recs.len())];
        let d = o + 2 + get_be(node, o, 2) as usize;
        let ty = get_be(node, d, 2);
        let other = h.folders[rng.index(h.folders.len())];
        match ty {
            1 => {
                let own = get_be(node, d + 8, 4);
                let wild = rng.edge(4);

                let v = rng.pick(&[own, u64::from(other), 1, 0, wild]);
                log.push(format!("folder {own} parent={v}"));
                set_be(node, o + 2, 4, v);
            }
            3 | 4 => {
                let own = get_be(node, o + 2, 4);
                let wild = rng.edge(4);

                let v = rng.pick(&[own, u64::from(other), 0, wild]);
                log.push(format!("thread of {own} parent={v}"));
                set_be(node, d + 4, 4, v);
            }
            2 => {
                let fork = d + rng.pick(&[88usize, 168]);
                let (at, w) = match rng.below(4) {
                    0 => (0usize, 8usize),
                    1 => (12, 4),
                    _ => (16 + 8 * rng.index(8) + 4 * rng.index(2), 4),
                };
                let v = rng.edge(w);
                log.push(format!("file fork@{fork:#x}[{at}]={v:#x}"));
                set_be(node, fork + at, w, v);
            }
            _ => {}
        }
    }
}

/// Journal damage and what the history must look like after it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum JournalExpect {
    /// Both transactions.
    Both,
    /// Only the transaction with this sequence number.
    Only(u32),
    /// No journal history at all.
    None,
    /// No expectation beyond the generic properties.
    Any,
}

fn mutate_journal(rng: &mut SplitMix64, h: &mut Hfs, log: &mut Vec<String>) -> JournalExpect {
    let j = h.block(h.jnl.0);
    let lists = h.block_lists();
    let le = h.journal_le;
    let put = |img: &mut [u8], at: usize, w: usize, v: u64| {
        if le {
            for i in 0..w {
                img[at + i] = (v >> (8 * i)) as u8;
            }
        } else {
            set_be(img, at, w, v);
        }
    };
    match rng.below(7) {
        0 => {
            log.push("journal intact".into());
            JournalExpect::Both
        }
        1 if lists.len() == 2 => {
            // A bit of a checksummed block list header: only that transaction goes.
            // (Not its flags: clearing CHECK_CHECKSUMS rightly keeps the list.)
            let k = rng.index(2);
            let b = rng.index(28);
            let at = lists[k] + if b >= 12 { b + 4 } else { b };
            h.img[at] ^= 1 << rng.below(8);
            log.push(format!("block list {k} header bit @{:#x}", at - j));
            JournalExpect::Only(if k == 0 { 11 } else { 10 })
        }
        2 => {
            // Journal header fields set to impossible values.
            let (at, w, v) = rng.pick(&[
                (0usize, 4usize, 0x1234_5678u64),
                (4, 4, 0),
                (40, 4, 0),
                (40, 4, 3),
                (40, 4, 1 << 20),
                (32, 4, 100),
                (24, 8, 0),
                (24, 8, u64::MAX),
                (8, 8, 0),
                (16, 8, u64::MAX),
            ]);
            put(&mut h.img, j + at, w, v);
            log.push(format!("journal header[{at}]={v:#x}"));
            JournalExpect::None
        }
        3 => {
            // Only the header checksum: a warning, the history stays.
            let at = j + 36 + rng.index(4);
            h.img[at] ^= 1 << rng.below(8);
            log.push("journal header checksum".into());
            JournalExpect::Both
        }
        4 => {
            // The info block: not in this filesystem, or pointing outside the volume.
            let jib = h.block(h.jib);
            let (at, w, v) = rng.pick(&[
                (0usize, 4usize, 0u64),
                (0, 4, 2),
                (36, 8, u64::MAX - 4096),
                (36, 8, 1 << 40),
                (44, 8, 0),
                (44, 8, 1 << 40),
            ]);
            set_be(&mut h.img, jib + at, w, v);
            log.push(format!("journal info block[{at}]={v:#x}"));
            JournalExpect::None
        }
        5 if !lists.is_empty() => {
            // Block entries (not checksummed): numbers, sizes, killed blocks.
            let k = rng.index(lists.len());
            let n = get_le(&h.img, lists[k] + 2, 2).max(get_be(&h.img, lists[k] + 2, 2));
            let i = rng.range(1, n.clamp(1, 32)) as usize;
            let e = lists[k] + 16 + 16 * i;
            let (at, w) = rng.pick(&[(0usize, 8usize), (8, 4)]);
            let v = rng.edge(w);
            put(&mut h.img, e + at, w, v);
            log.push(format!("block list {k} entry {i}[{at}]={v:#x}"));
            JournalExpect::Any
        }
        _ => {
            // Anything in the journal: headers, lists, journaled nodes.
            for _ in 0..rng.range(1, 12) {
                let at = j + rng.index(h.jnl.1 as usize * BS as usize);
                h.img[at] = rng.next_u64() as u8;
            }
            log.push("journal splatter".into());
            JournalExpect::Any
        }
    }
}

#[derive(Clone)]
struct HfsCase {
    family: u64,
    variant: u64,
    log: Vec<String>,
    expect: JournalExpect,
    /// The damage leaves one volume header intact and the other unusable or unused:
    /// the live tree must come back unchanged.
    intact: bool,
    h: Hfs,
}

impl std::fmt::Debug for HfsCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "family {} variant {} [{}]",
            self.family,
            self.variant,
            self.log.join("; ")
        )
    }
}

fn gen_hfs_case(rng: &mut SplitMix64, family: u64) -> HfsCase {
    let variant = rng.below(8);
    let mut h = hfs_fixture(variant);
    let mut log = Vec::new();
    let mut expect = JournalExpect::Any;
    let mut intact = false;
    match family {
        0 => {
            // Volume headers: fields of the primary, of both, or of the alternate only;
            // or a primary that cannot validate (the alternate must take over).
            let fields = vh_fields();
            let which = rng.below(10);
            let vhs = match which {
                0..=5 => vec![h.primary_vh()],
                6..=7 => vec![h.primary_vh(), h.alternate_vh()],
                _ => vec![h.alternate_vh()],
            };
            for _ in 0..rng.range(1, 3) {
                let (at, w) = fields[rng.index(fields.len())];
                let v = rng.edge(w);
                for &vh in &vhs {
                    set_be(&mut h.img, vh + at, w, v);
                }
                log.push(format!("vh{vhs:?}[{at}]={v:#x}"));
            }
            // The live tree is fully described by an intact header either way.
            intact = which >= 8;
            if which <= 5 && rng.chance(1, 3) {
                let p = h.primary_vh();
                match rng.below(3) {
                    0 => h.img[p..p + 512].fill(0),
                    1 => set_be(&mut h.img, p, 2, 0x4244), // not H+ / HX
                    _ => set_be(&mut h.img, p + 40, 4, 3000), // block size not 2^n
                }
                log.push("primary header invalidated".into());
                intact = true;
            }
        }
        1 => {
            // B-tree header nodes.
            for _ in 0..rng.range(1, 3) {
                let (name, tree) = rng.pick(&[
                    ("catalog", h.cat),
                    ("extents", h.ext),
                    ("attributes", h.attr),
                ]);
                let (at, w) = rng.pick(BTREE_HEADER_FIELDS);
                let v = rng.edge(w);
                let off = h.node_off(tree, 0);
                set_be(&mut h.img, off + at, w, v);
                log.push(format!("{name} header[{at}]={v:#x}"));
            }
        }
        2 => {
            // Node descriptors, offset tables, sibling and child cycles.
            for _ in 0..rng.range(1, 4) {
                let tree = rng.pick(&[h.cat, h.cat, h.cat, h.ext, h.attr]);
                let first = h.block(tree.0);
                let nodes = used_nodes(&h.img, first, Hfs::node_count(tree), NODE);
                let Some(&n) = nodes.get(rng.index(nodes.len())) else {
                    continue;
                };
                let off = first + n * NODE;
                mutate_node(rng, &mut h.img[off..off + NODE], n, false, &mut log);
            }
        }
        3 => {
            // Catalog records: parent loops and oversized forks.
            let count = rng.range(1, 4);
            mutate_catalog_records(rng, &mut h, count, &mut log);
        }
        4 => expect = mutate_journal(rng, &mut h, &mut log),
        _ => {
            // Raw damage anywhere in the metadata (headers, trees, journal).
            let meta_end = h.block(h.jnl.0 + h.jnl.1).max(h.block(h.cat.0 + h.cat.1));
            for _ in 0..rng.range(1, 24) {
                let at = rng.index(meta_end);
                h.img[at] = rng.next_u64() as u8;
            }
            log.push("metadata splatter".into());
        }
    }
    HfsCase {
        family,
        variant,
        log,
        expect,
        intact,
        h,
    }
}

fn check_hfs_case(c: &HfsCase) -> Result<(), String> {
    let ex = exercise("hfs+", c.h.img.clone());
    if !ex.problems.is_empty() {
        return Err(ex.problems.join("\n    "));
    }
    if c.intact {
        // One header still describes the same, intact volume.
        if !ex.opened {
            return Err("volume header damage made the volume unmountable".into());
        }
        for (path, data) in &c.h.files {
            if content_of(&ex, path) != Some(data.as_slice()) {
                return Err(format!("{path} lost or changed after volume header damage"));
            }
        }
    }
    let want: Vec<String> = match c.expect {
        JournalExpect::Both => vec!["journal:10".into(), "journal:11".into()],
        JournalExpect::Only(s) => vec![format!("journal:{s}")],
        JournalExpect::None => Vec::new(),
        JournalExpect::Any => return Ok(()),
    };
    if !ex.opened {
        return Err("journal damage made the volume unmountable".into());
    }
    if ex.history != want {
        return Err(format!("history {:?}, expected {want:?}", ex.history));
    }
    // The live tree never depends on the journal.
    for (path, data) in &c.h.files {
        if content_of(&ex, path) != Some(data.as_slice()) {
            return Err(format!("{path} lost or changed after journal damage"));
        }
    }
    Ok(())
}

fn hfs_property(family: u64, cases: usize, seed: u64) {
    check(
        &format!("HFS+ mutations never panic, hang or over-read (family {family})"),
        seed,
        cases,
        |rng| gen_hfs_case(rng, family),
        no_shrink,
        check_hfs_case,
    );
}

#[test]
fn prop_hfsplus_volume_headers_and_alternate_fallback() {
    hfs_property(0, 36, 0x4846_5350_0000_0000);
}

#[test]
fn prop_hfsplus_btree_header_nodes() {
    hfs_property(1, 30, 0x4846_5350_0000_0001);
}

#[test]
fn prop_hfsplus_node_descriptors_offsets_and_cycles() {
    hfs_property(2, 36, 0x4846_5350_0000_0002);
}

#[test]
fn prop_hfsplus_parent_loops_and_oversized_forks() {
    hfs_property(3, 30, 0x4846_5350_0000_0003);
}

#[test]
fn prop_hfsplus_journal_replay() {
    hfs_property(4, 40, 0x4846_5350_0000_0004);
}

#[test]
fn prop_hfsplus_metadata_splatter() {
    hfs_property(5, 24, 0x4846_5350_0000_0005);
}

#[test]
fn pristine_hfsplus_variants_exercise_cleanly() {
    // Calibrates the harness: every variant mounts, reads its files back, exposes both
    // journal transactions and the pre-deletion tree through the older one.
    for variant in 0..8 {
        let h = hfs_fixture(variant);
        let len = h.img.len() as u64;
        let ex = exercise("pristine", h.img.clone());
        assert!(
            ex.problems.is_empty(),
            "variant {variant}: {:#?}",
            ex.problems
        );
        assert!(ex.opened, "variant {variant}");
        assert!(check_entries(&ex.entries).is_empty(), "variant {variant}");
        for (path, data) in &h.files {
            assert_eq!(content_of(&ex, path), Some(data.as_slice()), "{path}");
        }
        assert_eq!(
            ex.history,
            ["journal:10", "journal:11"],
            "variant {variant}"
        );
        assert!(
            ex.bytes_read <= read_budget(len) / 4,
            "variant {variant}: {ex:?}"
        );
    }
    let fs = HfsPlusDriver
        .open(Arc::new(MemoryBlockDevice::new(hfs_fixture(0).img)))
        .unwrap();
    let mut o = ScanOptions::new(ScanMode::FastOnly);
    o.history_id = Some("journal:10".into());
    let out = fs.scan_latest(&o);
    let lost = out
        .entries
        .iter()
        .find(|e| e.path == "/Gone/lost.txt")
        .expect("pre-deletion tree");
    assert_eq!(fs.read_all(lost).unwrap(), b"lost text");
}

#[test]
fn inflated_catalog_fork_and_node_count_are_bounded() {
    // Regression: a catalog fork claiming 2^32 blocks (and its B-tree header 2^32
    // nodes) made the deep scan's node sweep walk ~4 billion empty node slots.
    for variant in [0, 4] {
        let mut h = hfs_fixture(variant);
        for vh in [h.primary_vh(), h.alternate_vh()] {
            set_be(&mut h.img, vh + 272, 8, u64::from(u32::MAX) * u64::from(BS));
            set_be(&mut h.img, vh + 272 + 12, 4, u64::from(u32::MAX));
        }
        let head = h.node_off(h.cat, 0);
        set_be(&mut h.img, head + 14 + 22, 4, u64::from(u32::MAX));
        set_be(&mut h.img, head + 14 + 26, 4, 0);
        let ex = exercise("inflated catalog", h.img.clone());
        assert!(ex.problems.is_empty(), "{:#?}", ex.problems);
        for (path, data) in &h.files {
            assert_eq!(content_of(&ex, path), Some(data.as_slice()), "{path}");
        }
        let mapped = Hfs::node_count(h.cat) as u64;
        let totals = free_node_sweep_totals(h.img);
        assert!(
            totals.iter().all(|&t| t <= mapped),
            "{} sweep progress reports, largest total {:?}",
            totals.len(),
            totals.iter().max()
        );
    }
}

/// Device offset of the CNID field of folder `cnid`'s catalog folder record (HFS+:
/// 16-bit key lengths, `folderID` at +8; classic: 8-bit key lengths padded to even,
/// `dirDirID` at +6).
fn folder_id_field(
    img: &[u8],
    first: usize,
    count: usize,
    size: usize,
    cnid: u32,
    classic: bool,
) -> Option<usize> {
    for n in used_nodes(img, first, count, size) {
        let base = first + n * size;
        let node = &img[base..base + size];
        if node[8] != 0xFF {
            continue;
        }
        for o in node_records(node) {
            let (d, id_at) = if classic {
                let key = 1 + get_be(node, o, 1) as usize;
                (o + key + (key & 1), 6)
            } else {
                (o + 2 + get_be(node, o, 2) as usize, 8)
            };
            let is_folder = if classic {
                get_be(node, d, 1) == 1
            } else {
                get_be(node, d, 2) == 1
            };
            if is_folder && get_be(node, d + id_at, 4) == u64::from(cnid) {
                return Some(base + d + id_at);
            }
        }
    }
    None
}

/// Live entries sharing a path (there must be none).
fn duplicate_live_paths(entries: &[FsEntry]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .filter(|e| !e.deleted && !seen.insert(e.path.as_str()))
        .map(|e| e.path.clone())
        .collect()
}

#[test]
fn folder_record_with_a_damaged_cnid_keeps_live_paths_unique() {
    // Regression: a folder record whose CNID was overwritten sits next to the folder
    // rebuilt from its thread record under the old CNID — two live folders at one
    // path ("live path /Docs/Sub appears twice"). The rebuilt one becomes `Sub~<cnid>`.
    for variant in [0, 2, 4] {
        let mut h = hfs_fixture(variant);
        let sub = h.folders[1];
        let at = folder_id_field(
            &h.img,
            h.block(h.cat.0),
            Hfs::node_count(h.cat),
            NODE,
            sub,
            false,
        )
        .expect("Sub's folder record");
        let bogus = 0x2B00_0000 | sub;
        set_be(&mut h.img, at, 4, u64::from(bogus));
        let ex = exercise("damaged folder CNID", h.img);
        assert!(ex.opened);
        assert!(
            ex.problems.is_empty(),
            "variant {variant}: {:#?}",
            ex.problems
        );
        assert!(duplicate_live_paths(&ex.entries).is_empty());
        let folder = |path: &str| {
            ex.entries
                .iter()
                .find(|e| e.path == path && !e.deleted && e.kind == EntryKind::Directory)
                .map(|e| e.id)
        };
        let rebuilt = format!("/Docs/Sub~{sub}");
        assert_eq!(
            folder("/Docs/Sub"),
            Some(u64::from(bogus)),
            "variant {variant}"
        );
        assert_eq!(folder(&rebuilt), Some(u64::from(sub)), "variant {variant}");
        // The rebuilt folder keeps its children, under its disambiguated path.
        for (path, data) in &h.files {
            let path = match path.strip_prefix("/Docs/Sub/") {
                Some(rest) => format!("{rebuilt}/{rest}"),
                None => path.clone(),
            };
            assert_eq!(content_of(&ex, &path), Some(data.as_slice()), "{path}");
        }
    }
}

// ------------------------------------------------------------------ classic HFS

const CLASSIC_NODE: usize = common::classic::NODE;
const CLASSIC_CT_NODES: usize = common::classic::CT_NODES as usize;

#[derive(Clone)]
struct Cls {
    img: Vec<u8>,
    ct: usize,
    xt: usize,
    folders: Vec<u32>,
    files: Vec<(String, Vec<u8>)>,
}

fn classic_fixture(abs: u32) -> Cls {
    let mut v = Classic::new(abs, 1200, "Prop Mac");
    let docs = v.folder(2, "Docs");
    let sub = v.folder(docs, "Sub");
    let keep = noise(21, 3000);
    v.file(sub, "keep.txt", &keep);
    let big = noise(22, 30 * 1024 + 99);
    v.fragmented(docs, "Big", &big, 7);
    v.file(2, "ReadMe", b"hello classic world");
    v.deleted_in_slack(docs, "gone.txt", &noise(23, 1500));
    v.deleted_in_freed_node(2, "Trash Me", "inner.txt", &noise(24, 700));
    let (ct, xt) = (v.off(v.ct_start), v.off(v.xt_start));
    Cls {
        img: v.finish(),
        ct,
        xt,
        folders: vec![docs, sub],
        files: vec![
            ("/Docs/Sub/keep.txt".into(), keep),
            ("/Docs/Big".into(), big),
            ("/ReadMe".into(), b"hello classic world".to_vec()),
        ],
    }
}

/// Master directory block fields: signature, dates, attributes, bitmap start, block
/// counts and sizes, first allocation block, next CNID, free blocks, name length, file
/// and folder counts, embedded-volume fields, and the extents / catalog file sizes and
/// extent records.
const MDB_FIELDS: &[(usize, usize)] = &[
    (0, 2),
    (10, 2),
    (14, 2),
    (18, 2),
    (20, 4),
    (24, 4),
    (28, 2),
    (30, 4),
    (34, 2),
    (36, 1),
    (84, 4),
    (88, 4),
    (124, 2),
    (126, 2),
    (128, 2),
    (130, 4),
    (134, 2),
    (136, 2),
    (138, 2),
    (140, 2),
    (146, 4),
    (150, 2),
    (152, 2),
    (154, 2),
    (156, 2),
];

#[derive(Clone)]
struct ClsCase {
    log: Vec<String>,
    /// Only one MDB was touched (the other is intact and must be used).
    intact: bool,
    c: Cls,
}

impl std::fmt::Debug for ClsCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "classic [{}]", self.log.join("; "))
    }
}

fn gen_classic_case(rng: &mut SplitMix64) -> ClsCase {
    let mut c = classic_fixture(rng.pick(&[512, 1024]));
    let mut log = Vec::new();
    let mut intact = false;
    let len = c.img.len();
    for _ in 0..rng.range(1, 3) {
        match rng.below(6) {
            0 => {
                let which = rng.below(5);
                let mdbs = match which {
                    0 | 1 => vec![1024],
                    2 => vec![1024, len - 1024],
                    _ => vec![len - 1024],
                };
                let (at, w) = rng.pick(MDB_FIELDS);
                let v = rng.edge(w);
                for &m in &mdbs {
                    set_be(&mut c.img, m + at, w, v);
                }
                log.push(format!("mdb{mdbs:?}[{at}]={v:#x}"));
                if which == 0 && rng.chance(1, 2) {
                    // A primary that cannot validate: the alternate takes over.
                    c.img[1024..1536].fill(0);
                    log.push("primary MDB wiped".into());
                    intact = log.len() == 2;
                } else {
                    intact = which >= 3 && log.len() == 1;
                }
            }
            1 => {
                let tree = rng.pick(&[c.ct, c.ct, c.xt]);
                let (at, w) = rng.pick(BTREE_HEADER_FIELDS);
                let v = rng.edge(w);
                set_be(&mut c.img, tree + at, w, v);
                log.push(format!("header {tree:#x}[{at}]={v:#x}"));
            }
            2 | 3 => {
                let nodes = used_nodes(&c.img, c.ct, CLASSIC_CT_NODES, CLASSIC_NODE);
                let Some(&n) = nodes.get(rng.index(nodes.len())) else {
                    continue;
                };
                let off = c.ct + n * CLASSIC_NODE;
                mutate_node(rng, &mut c.img[off..off + CLASSIC_NODE], n, true, &mut log);
            }
            4 => {
                // Catalog records: parent loops, file extents and sizes.
                let nodes = used_nodes(&c.img, c.ct, CLASSIC_CT_NODES, CLASSIC_NODE);
                let Some(&n) = nodes.get(rng.index(nodes.len())) else {
                    continue;
                };
                let off = c.ct + n * CLASSIC_NODE;
                let node = &mut c.img[off..off + CLASSIC_NODE];
                let recs = node_records(node);
                let Some(&o) = recs.get(rng.index(recs.len())) else {
                    continue;
                };
                let key = 1 + get_be(node, o, 1) as usize;
                let d = o + key + (key & 1);
                let other = u64::from(c.folders[rng.index(c.folders.len())]);
                match get_be(node, d, 1) {
                    1 => {
                        let own = get_be(node, d + 6, 4);
                        let v = rng.pick(&[own, other, 1, 0]);
                        set_be(node, o + 2, 4, v);
                        log.push(format!("folder {own} parent={v}"));
                    }
                    3 | 4 => {
                        let own = get_be(node, o + 2, 4);
                        let wild = rng.edge(4);

                        let v = rng.pick(&[own, other, 0, wild]);
                        set_be(node, d + 10, 4, v);
                        log.push(format!("thread of {own} parent={v}"));
                    }
                    2 => {
                        let (at, w) = rng.pick(&[
                            (26usize, 4usize),
                            (30, 4),
                            (74, 2),
                            (76, 2),
                            (78, 2),
                            (80, 2),
                            (86, 2),
                            (88, 2),
                        ]);
                        let v = rng.edge(w);
                        set_be(node, d + at, w, v);
                        log.push(format!("file[{at}]={v:#x}"));
                    }
                    _ => {}
                }
            }
            _ => {
                for _ in 0..rng.range(1, 16) {
                    let at = rng.pick(&[1024, c.ct, c.xt]) + rng.index(2048);
                    if at < len {
                        c.img[at] = rng.next_u64() as u8;
                    }
                }
                log.push("splatter".into());
            }
        }
    }
    // Only when nothing but the one MDB was touched.
    let mdb_rounds = log.iter().filter(|l| l.starts_with("mdb")).count();
    let others = log
        .iter()
        .filter(|l| !l.starts_with("mdb") && l.as_str() != "primary MDB wiped")
        .count();
    let intact = intact && mdb_rounds == 1 && others == 0;
    ClsCase { log, intact, c }
}

#[test]
fn prop_classic_hfs_mutations() {
    check(
        "classic HFS mutations never panic, hang or over-read",
        0x4846_5343_4C41_5353,
        60,
        gen_classic_case,
        no_shrink,
        |k| {
            let ex = exercise("classic", k.c.img.clone());
            if !ex.problems.is_empty() {
                return Err(ex.problems.join("\n    "));
            }
            if k.intact {
                if !ex.opened {
                    return Err("MDB damage made the volume unmountable".into());
                }
                for (path, data) in &k.c.files {
                    if content_of(&ex, path) != Some(data.as_slice()) {
                        return Err(format!("{path} lost or changed"));
                    }
                }
            }
            Ok(())
        },
    );
}

#[test]
fn classic_pristine_and_inflated_catalog() {
    for abs in [512, 1024] {
        let c = classic_fixture(abs);
        let ex = exercise("classic pristine", c.img.clone());
        assert!(ex.problems.is_empty(), "{:#?}", ex.problems);
        for (path, data) in &c.files {
            assert_eq!(content_of(&ex, path), Some(data.as_slice()), "{path}");
        }
        assert!(
            ex.entries
                .iter()
                .any(|e| e.path == "/Trash Me/inner.txt" && e.deleted),
            "freed node recovered"
        );
        // Regression: a catalog size of ~4 GiB (and as many header nodes) made the
        // deep scan's free-node sweep walk ~8 million empty node slots.
        let mut img = c.img.clone();
        let len = img.len();
        for m in [1024, len - 1024] {
            set_be(&mut img, m + 146, 4, 0xFFFF_FE00);
        }
        set_be(&mut img, c.ct + 14 + 22, 4, u64::from(u32::MAX));
        set_be(&mut img, c.ct + 14 + 26, 4, 0);
        let ex = exercise("classic inflated", img.clone());
        assert!(ex.problems.is_empty(), "{:#?}", ex.problems);
        for (path, data) in &c.files {
            assert_eq!(content_of(&ex, path), Some(data.as_slice()), "{path}");
        }
        // The sweep walks the catalog's mapped nodes, not the claimed ones.
        let mapped =
            (CLASSIC_CT_NODES * CLASSIC_NODE).div_ceil(abs as usize) * abs as usize / CLASSIC_NODE;
        let totals = free_node_sweep_totals(img);
        assert!(
            totals.iter().all(|&t| t <= mapped as u64),
            "{} sweep progress reports, largest total {:?}",
            totals.len(),
            totals.iter().max()
        );
    }
}

#[test]
fn classic_folder_record_with_a_damaged_cnid_keeps_live_paths_unique() {
    // Regression: as for HFS+, a classic folder record with an overwritten `dirDirID`
    // and the folder rebuilt from its thread record shared one live path.
    for abs in [512, 1024] {
        let mut c = classic_fixture(abs);
        let sub = c.folders[1];
        let at = folder_id_field(&c.img, c.ct, CLASSIC_CT_NODES, CLASSIC_NODE, sub, true)
            .expect("Sub's folder record");
        let bogus = 0x2B00_0000 | sub;
        set_be(&mut c.img, at, 4, u64::from(bogus));
        let ex = exercise("classic damaged folder CNID", c.img);
        assert!(ex.opened);
        assert!(ex.problems.is_empty(), "abs {abs}: {:#?}", ex.problems);
        assert!(duplicate_live_paths(&ex.entries).is_empty());
        let folder = |path: &str| {
            ex.entries
                .iter()
                .find(|e| e.path == path && !e.deleted && e.kind == EntryKind::Directory)
                .map(|e| e.id)
        };
        let rebuilt = format!("/Docs/Sub~{sub}");
        assert_eq!(folder("/Docs/Sub"), Some(u64::from(bogus)), "abs {abs}");
        assert_eq!(folder(&rebuilt), Some(u64::from(sub)), "abs {abs}");
        for (path, data) in &c.files {
            let path = match path.strip_prefix("/Docs/Sub/") {
                Some(rest) => format!("{rebuilt}/{rest}"),
                None => path.clone(),
            };
            assert_eq!(content_of(&ex, &path), Some(data.as_slice()), "{path}");
        }
    }
}

// ------------------------------------------------------------------ decmpfs

const CHUNK: usize = 65_536;

fn decmpfs_header(ctype: u32, size: u64) -> Vec<u8> {
    let mut h = b"fpmc".to_vec();
    h.extend(ctype.to_le_bytes());
    h.extend(size.to_le_bytes());
    h
}

fn zlib(data: &[u8], level: u8) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, level)
}

/// An LZFSE stream of raw (`bvx-`) and LZVN (`bvxn`) blocks.
fn lzfse(rng: &mut SplitMix64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let n = (rng.range(1, 20_000) as usize).min(data.len() - pos);
        let piece = &data[pos..pos + n];
        if rng.chance(1, 2) {
            out.extend(b"bvx-");
            out.extend((n as u32).to_le_bytes());
            out.extend(piece);
        } else {
            let payload = lzvn_encode(piece);
            out.extend(b"bvxn");
            out.extend((n as u32).to_le_bytes());
            out.extend((payload.len() as u32).to_le_bytes());
            out.extend(payload);
        }
        pos += n;
    }
    out.extend(b"bvx$");
    out
}

/// One compressed unit (an inline payload or a resource-fork chunk) of `ctype`.
fn unit(rng: &mut SplitMix64, ctype: u32, data: &[u8]) -> Vec<u8> {
    let raw = |marker: u8| {
        let mut v = vec![marker];
        v.extend_from_slice(data);
        v
    };
    match ctype {
        1 | 9 | 10 => data.to_vec(),
        3 | 4 if rng.chance(1, 5) => raw(0xFF),
        3 | 4 => zlib(data, rng.range(1, 9) as u8),
        7 | 8 if rng.chance(1, 5) => raw(0x06),
        7 | 8 => lzvn_encode(data),
        11 | 12 if rng.chance(1, 6) => raw(0xCC),
        _ => lzfse(rng, data),
    }
}

/// A compressed file: its decmpfs attribute, resource fork (rsrc types) and content.
#[derive(Clone)]
struct Packed {
    ctype: u32,
    data: Vec<u8>,
    attr: Vec<u8>,
    rsrc: Vec<u8>,
    /// Byte ranges of the compressed zlib streams (inline: in `attr`; else in `rsrc`).
    zlib_spans: Vec<(usize, usize)>,
}

impl std::fmt::Debug for Packed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "type {} ({} bytes -> attr {} + rsrc {})",
            self.ctype,
            self.data.len(),
            self.attr.len(),
            self.rsrc.len()
        )
    }
}

fn pack(rng: &mut SplitMix64, ctype: u32, data: &[u8]) -> Packed {
    let mut attr = decmpfs_header(ctype, data.len() as u64);
    let mut rsrc = Vec::new();
    let mut zlib_spans = Vec::new();
    match ctype {
        1 | 3 | 7 | 9 | 11 => {
            let u = unit(rng, ctype, data);
            if ctype == 3 && u.first() != Some(&0xFF) {
                zlib_spans.push((attr.len(), attr.len() + u.len()));
            }
            attr.extend(u);
        }
        4 => {
            // Big-endian resource header, then (at data offset + 4) a little-endian
            // table of (offset, length) relative to the table, then the chunks.
            let chunks: Vec<Vec<u8>> = data.chunks(CHUNK).map(|c| unit(rng, 4, c)).collect();
            let table_len = 4 + 8 * chunks.len();
            let mut body = (chunks.len() as u32).to_le_bytes().to_vec();
            let mut off = table_len as u32;
            for c in &chunks {
                body.extend(off.to_le_bytes());
                body.extend((c.len() as u32).to_le_bytes());
                off += c.len() as u32;
            }
            let data_off = 0x100usize;
            let mut at = data_off + 4 + table_len;
            for c in &chunks {
                if c.first() != Some(&0xFF) {
                    zlib_spans.push((at, at + c.len()));
                }
                at += c.len();
                body.extend(c);
            }
            rsrc = vec![0u8; data_off];
            rsrc[0..4].copy_from_slice(&(data_off as u32).to_be_bytes());
            rsrc[4..8].copy_from_slice(&((data_off + 4 + body.len()) as u32).to_be_bytes());
            rsrc[8..12].copy_from_slice(&(4 + body.len() as u32).to_be_bytes());
            rsrc[12..16].copy_from_slice(&50u32.to_be_bytes());
            rsrc.extend((body.len() as u32).to_be_bytes());
            rsrc.extend(body);
            rsrc.extend([0u8; 50]); // resource map
        }
        _ => {
            // Little-endian offset table (chunk count + 1 entries), then the chunks.
            let chunks: Vec<Vec<u8>> = data.chunks(CHUNK).map(|c| unit(rng, ctype, c)).collect();
            let mut off = 4 * (chunks.len() as u32 + 1);
            rsrc.extend(off.to_le_bytes());
            for c in &chunks {
                off += c.len() as u32;
                rsrc.extend(off.to_le_bytes());
            }
            for c in &chunks {
                rsrc.extend(c);
            }
        }
    }
    Packed {
        ctype,
        data: data.to_vec(),
        attr,
        rsrc,
        zlib_spans,
    }
}

/// Lays the resource fork out on a device in up to three extents, out of order.
fn lay_out(rng: &mut SplitMix64, rsrc: &[u8]) -> (Vec<u8>, Vec<ExtentRun>) {
    let mut img = vec![0u8; rsrc.len() + 3 * 4096 + 65_536];
    let mut cuts = vec![0, rsrc.len()];
    for _ in 0..rng.below(3) {
        cuts.push(rng.index(rsrc.len() + 1));
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut pieces: Vec<(usize, usize)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
    // Place pieces in reverse order on the device, separated by gaps of junk.
    let mut at = 4096 + rng.index(512);
    let mut extents = Vec::new();
    pieces.reverse();
    for (s, e) in pieces {
        img[at..at + (e - s)].copy_from_slice(&rsrc[s..e]);
        extents.push(ExtentRun {
            logical_offset: s as u64,
            phys_offset: Some(at as u64),
            len: (e - s) as u64,
        });
        at += e - s + rng.range(1, 4096) as usize;
        let junk = rng.bytes(16);
        img[at - 1..at - 1 + 1].copy_from_slice(&junk[..1]);
    }
    extents.sort_by_key(|e| e.logical_offset);
    (img, extents)
}

/// Reads a whole compressed file in pieces of random sizes, checking the read
/// contract; `Err` on the first failing read.
fn read_compressed(
    rng: &mut SplitMix64,
    dev: &dyn BlockDevice,
    attr: &[u8],
    extents: &[ExtentRun],
    rsrc_size: u64,
) -> Result<Vec<u8>, String> {
    let f = CompressedFile::open(dev, attr, extents, rsrc_size).map_err(|e| e.to_string())?;
    let size = f.size();
    if size > 64 << 20 {
        return Err(format!("opened a {size}-byte file without reading it"));
    }
    let mut out = Vec::new();
    while (out.len() as u64) < size {
        let mut buf = vec![0u8; rng.range(1, 3 * CHUNK as u64) as usize];
        let n = f
            .read_at(dev, out.len() as u64, &mut buf)
            .map_err(|e| e.to_string())?;
        let want = (size - out.len() as u64).min(buf.len() as u64) as usize;
        if n != want {
            panic!("read at {} returned {n} bytes, expected {want}", out.len());
        }
        out.extend_from_slice(&buf[..n]);
    }
    let mut tail = [0u8; 8];
    assert_eq!(f.read_at(dev, size, &mut tail).ok(), Some(0));
    Ok(out)
}

const CTYPES: &[u32] = &[1, 9, 3, 7, 11, 4, 8, 10, 12];

fn gen_payload(rng: &mut SplitMix64) -> Vec<u8> {
    let len = match rng.below(5) {
        0 => rng.range(1, 64) as usize,
        1 => rng.range(1, 3 * CHUNK as u64) as usize,
        2 => CHUNK * rng.range(1, 3) as usize,
        _ => rng.range(1, 20_000) as usize,
    };
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        let seg = rng.range(1, 5000) as usize;
        match rng.below(4) {
            0 => {
                let b = rng.bytes(seg);
                v.extend(b);
            }
            1 => v.extend(std::iter::repeat_n(rng.next_u64() as u8, seg)),
            2 => v.extend(periodic(seg)),
            _ => v.extend(text().into_iter().take(seg)),
        }
    }
    v.truncate(len);
    v
}

#[derive(Clone, Debug)]
struct DecCase {
    packed: Packed,
    seed: u64,
}

fn gen_dec_case(rng: &mut SplitMix64) -> DecCase {
    let ctype = rng.pick(CTYPES);
    let data = gen_payload(rng);
    DecCase {
        packed: pack(rng, ctype, &data),
        seed: rng.next_u64(),
    }
}

#[test]
fn prop_decmpfs_roundtrip_every_type() {
    check(
        "decmpfs round-trip",
        0x4445_434D_5046_5331,
        120,
        gen_dec_case,
        no_shrink,
        |c| {
            let mut rng = SplitMix64::new(c.seed);
            let p = &c.packed;
            let (img, extents) = lay_out(&mut rng, &p.rsrc);
            let dev = MemoryBlockDevice::new(img);
            let out = read_compressed(&mut rng, &dev, &p.attr, &extents, p.rsrc.len() as u64)?;
            if out != p.data {
                return Err("decompressed content differs".into());
            }
            Ok(())
        },
    );
}

#[test]
fn prop_decmpfs_truncation_and_zlib_damage_are_errors() {
    check(
        "decmpfs truncation and zlib damage are errors",
        0x4445_434D_5446_5332,
        160,
        gen_dec_case,
        no_shrink,
        |c| {
            let mut rng = SplitMix64::new(c.seed);
            let p = &c.packed;
            let inline = p.rsrc.is_empty();
            let mut attr = p.attr.clone();
            let mut rsrc = p.rsrc.clone();
            let what;
            if inline || rng.chance(1, 3) && !p.zlib_spans.is_empty() {
                if !p.zlib_spans.is_empty() && rng.chance(1, 2) {
                    // A bit flip inside a zlib stream: adler-32 catches it.
                    let (s, e) = p.zlib_spans[rng.index(p.zlib_spans.len())];
                    let at = rng.range(s as u64, e as u64 - 1) as usize;
                    let target = if inline { &mut attr } else { &mut rsrc };
                    target[at] ^= 1 << rng.below(8);
                    what = format!("zlib bit @{at}");
                } else if inline {
                    let t = rng.range(16, attr.len() as u64 - 1) as usize;
                    attr.truncate(t);
                    what = format!("inline payload cut to {t}");
                } else {
                    return Ok(());
                }
            } else {
                let t = rng.index(rsrc.len());
                rsrc.truncate(t);
                what = format!("resource fork cut to {t}");
            }
            let (img, extents) = lay_out(&mut rng, &rsrc);
            let dev = MemoryBlockDevice::new(img);
            match read_compressed(&mut rng, &dev, &attr, &extents, rsrc.len() as u64) {
                Err(_) => Ok(()),
                Ok(out) if out == p.data => Ok(()),
                Ok(out) => Err(format!(
                    "{what}: read {} bytes of wrong content instead of failing",
                    out.len()
                )),
            }
        },
    );
}

#[test]
fn prop_decmpfs_damage_and_bogus_sizes_are_bounded() {
    check(
        "decmpfs damage and bogus sizes are bounded",
        0x4445_434D_4247_5333,
        160,
        gen_dec_case,
        no_shrink,
        |c| {
            let mut rng = SplitMix64::new(c.seed);
            let p = &c.packed;
            let mut attr = p.attr.clone();
            let mut rsrc = p.rsrc.clone();
            let real = p.data.len() as u64;
            let size = match rng.below(3) {
                0 => {
                    let wild = rng.edge(8);
                    let s = rng.pick(&[
                        0,
                        1,
                        real - 1,
                        real + 1,
                        64 << 20,
                        (64 << 20) + 1,
                        1 << 38,
                        1 << 40,
                        u64::MAX,
                        wild,
                    ]);
                    attr[8..16].copy_from_slice(&s.to_le_bytes());
                    s
                }
                1 => {
                    let n = rng.range(1, 16);
                    for _ in 0..n {
                        if !rsrc.is_empty() && rng.chance(1, 2) {
                            let at = rng.index(rsrc.len());
                            rsrc[at] = rng.next_u64() as u8;
                        } else {
                            let at = rng.index(attr.len());
                            attr[at] = rng.next_u64() as u8;
                        }
                    }
                    u64::MAX
                }
                _ => {
                    attr[4..8]
                        .copy_from_slice(&rng.pick(&[0u32, 2, 5, 13, u32::MAX]).to_le_bytes());
                    u64::MAX
                }
            };
            // A resource fork whose catalog size claims far more than is mapped.
            let rsrc_size = if rng.chance(1, 4) {
                rng.pick(&[1u64 << 40, u64::MAX])
            } else {
                rsrc.len() as u64
            };
            let (img, extents) = lay_out(&mut rng, &rsrc);
            let budget = 4 * img.len() as u64 + (1 << 20);
            let dev = Arc::new(CountingBlockDevice::new(img, budget));
            let d2 = Arc::clone(&dev);
            let seed = rng.next_u64();
            let got = watchdog("decmpfs", move || {
                read_compressed(
                    &mut SplitMix64::new(seed),
                    d2.as_ref(),
                    &attr,
                    &extents,
                    rsrc_size,
                )
            });
            if dev.exhausted.load(Ordering::Relaxed) {
                return Err(format!(
                    "read budget exhausted ({} bytes)",
                    dev.bytes_read()
                ));
            }
            if let Ok(out) = got {
                // A header shrinking the size may expose a prefix, never other bytes;
                // except that uncompressed units one byte longer than expected carry a
                // leading marker byte by format (decmpfs types 1/9/10), so one byte
                // less read that way is the stored data after its first byte.
                let marker = || {
                    let last = match p.ctype {
                        1 | 9 => 0,
                        10 => (out.len().saturating_sub(1) / CHUNK) * CHUNK,
                        _ => return false,
                    };
                    size + 1 == real
                        && out.len() + 1 == p.data.len()
                        && out[..last] == p.data[..last]
                        && out[last..] == p.data[last + 1..]
                };
                if size <= real && out != p.data[..out.len()] && !marker() {
                    return Err(format!("size {size}: wrong bytes returned"));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn bogus_decmpfs_sizes_fail_fast() {
    // Sizes no resource fork or inline payload can back are refused before any large
    // allocation or read.
    let dev = MemoryBlockDevice::new(vec![0u8; 1 << 16]);
    let rsrc = [ExtentRun {
        logical_offset: 0,
        phys_offset: Some(0),
        len: 1 << 16,
    }];
    for (ctype, size) in [
        (3u32, 1u64 << 40),
        (7, (64 << 20) + 1),
        (9, u64::MAX),
        (4, 1 << 50),
        (8, u64::MAX),
        (10, 1 << 41),
        (12, 1 << 38),
    ] {
        let attr = decmpfs_header(ctype, size);
        assert!(
            CompressedFile::open(&dev, &attr, &rsrc, 1 << 16).is_err(),
            "type {ctype}, size {size}"
        );
    }
    // A checksum helper sanity check keeps the builder's journal in step with xnu's.
    assert_ne!(checksum(b"abc"), checksum(b"abd"));
}

#[test]
fn journal_candidate_headers_do_not_amplify_reads() {
    // A journal buffer packed with 512-byte slots that pass every quick block list
    // header check (max_blocks, flags, bytes_used) but carry a wrong checksum, with a
    // 1 MiB `blhdr_size`. Each slot used to cost a full 1 MiB read (~2048x the
    // buffer); the sweep must stay linear in the journal size.
    const MIB: u64 = 1 << 20;
    const TOTAL: u32 = 2048; // 8 MiB volume
    let mut v = Vol::new(TOTAL, "Amp");
    v.journal = true;
    let mut img = v.finish();
    let jib =
        u32::from_be_bytes(img[1024 + 12..1024 + 16].try_into().unwrap()) as usize * BS as usize;
    let joff = 4 * MIB as usize;
    let jsize = 3 * MIB;
    img[jib + 36..jib + 44].copy_from_slice(&(joff as u64).to_be_bytes());
    img[jib + 44..jib + 52].copy_from_slice(&jsize.to_be_bytes());
    let mut hdr = [0u8; 512];
    hdr[0..4].copy_from_slice(&0x4A4E_4C78u32.to_be_bytes());
    hdr[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    hdr[8..16].copy_from_slice(&512u64.to_be_bytes());
    hdr[16..24].copy_from_slice(&512u64.to_be_bytes());
    hdr[24..32].copy_from_slice(&jsize.to_be_bytes());
    hdr[32..36].copy_from_slice(&(MIB as u32).to_be_bytes());
    hdr[40..44].copy_from_slice(&512u32.to_be_bytes());
    let ck = checksum(&hdr[..44]);
    hdr[36..40].copy_from_slice(&ck.to_be_bytes());
    img[joff..joff + 512].copy_from_slice(&hdr);
    let mut slots = 0u64;
    for slot in (joff + 512..joff + jsize as usize).step_by(512) {
        let s = &mut img[slot..slot + 512];
        s.fill(0);
        s[0..2].copy_from_slice(&0xFFFFu16.to_be_bytes()); // MiB / 16 - 1
        s[2..4].copy_from_slice(&0xFFFEu16.to_be_bytes()); // claims a full list
        s[4..8].copy_from_slice(&(MIB as u32).to_be_bytes());
        s[12..16].copy_from_slice(&1u32.to_be_bytes()); // BLHDR_CHECK_CHECKSUMS
        let good = checksum(&s[..32]);
        s[8..12].copy_from_slice(&(good ^ 0x5A5A_5A5A).to_be_bytes());
        slots += 1;
    }
    assert!(slots > 6000, "{slots} candidate slots");
    let dev = Arc::new(CountingBlockDevice::new(img, u64::MAX));
    let dyn_dev: Arc<dyn BlockDevice> = dev.clone();
    let vol = fs_hfsplus::HfsVolume::open(Arc::clone(&dyn_dev)).expect("volume opens");
    let before = dev.bytes_read();
    let started = std::time::Instant::now();
    let j = fs_hfsplus::journal::Journal::open(&vol, &|| false)
        .expect("journal mines")
        .expect("journaled");
    let read = dev.bytes_read() - before;
    assert!(j.transactions.is_empty(), "no candidate verifies");
    assert!(
        read <= 4 * jsize,
        "journal sweep read {read} bytes for a {jsize}-byte journal"
    );
    assert!(started.elapsed() < Duration::from_secs(20));

    // Cancellation is honoured promptly, not only after thousands of slots.
    let calls = std::cell::Cell::new(0u32);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() > 1
    };
    assert!(matches!(
        fs_hfsplus::journal::Journal::open(&vol, &cancel),
        Err(bib_fs::BibFsError::Cancelled)
    ));
}
