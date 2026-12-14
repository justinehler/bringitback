//! End-to-end tests on synthetic classic HFS ("Mac OS Standard") images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bib_fs::{
    conformance, BibFsError, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FilesystemKind,
    FsEntry, MountedFs, ProbeConfidence, ScanEvent, ScanMode, ScanOptions, SweepObserver,
    SweepReport, ORPHAN_DIR,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use fs_hfsplus::HfsPlusDriver;

mod common;

use common::classic::*;

fn content(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn dev(img: Vec<u8>) -> Arc<MemoryBlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn mount(img: Vec<u8>) -> Box<dyn MountedFs> {
    HfsPlusDriver.open(dev(img)).expect("open")
}

/// Scans and keeps the last version of every id (deep scans stream recovered orphans
/// incrementally and re-send them when their placement improves).
fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    let mut log = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            log.extend(b);
        }
    })
    .expect("scan");
    let out = last_wins(log);
    let problems = conformance::check_entries(&out);
    assert!(problems.is_empty(), "{problems:#?}");
    out
}

fn last_wins(log: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut order: Vec<u64> = Vec::new();
    let mut last: HashMap<u64, FsEntry> = HashMap::new();
    for e in log {
        if !last.contains_key(&e.id) {
            order.push(e.id);
        }
        last.insert(e.id, e);
    }
    order
        .into_iter()
        .filter_map(|id| last.remove(&id))
        .collect()
}

fn find<'a>(es: &'a [FsEntry], path: &str) -> &'a FsEntry {
    es.iter().find(|e| e.path == path).unwrap_or_else(|| {
        let paths: Vec<_> = es.iter().map(|e| &e.path).collect();
        panic!("{path} not found in {paths:#?}")
    })
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size as usize];
    let mut pos = 0;
    while pos < out.len() {
        let n = fs.read_entry_at(e, pos as u64, &mut out[pos..]).unwrap();
        assert!(n > 0);
        pos += n;
    }
    out
}

fn sample() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut v = Classic::new(1024, 800, "Macintosh HD");
    let docs = v.folder(2, "Documents");
    let letters = v.folder(docs, "Lettres d’été");
    let a = content(1, 3000);
    v.file(letters, "Café crème", &a);
    let big = content(7, 40 * 1024 + 123);
    v.fragmented(docs, "Big/Report", &big, 7);
    v.file(2, "ReadMe", b"hello classic world");
    (v.finish(), a, big)
}

#[test]
fn probe_and_info() {
    let (img, _, _) = sample();
    let d = dev(img);
    let r = HfsPlusDriver.probe(d.as_ref()).expect("probe");
    assert_eq!(r.kind, FilesystemKind::Hfs);
    assert_eq!(r.confidence, ProbeConfidence::High);
    assert_eq!(r.label.as_deref(), Some("Macintosh HD"));
    assert_eq!(r.block_size, 1024);
    assert_eq!(r.details["signature"], "BD");
    assert_eq!(r.details["classic_hfs"], true);
    // Garbage and an HFS+ probe still behave.
    assert!(HfsPlusDriver
        .probe(&MemoryBlockDevice::new(vec![0u8; 1 << 16]))
        .is_none());
}

#[test]
fn live_tree_macroman_and_overflow_extents() {
    let (img, a, big) = sample();
    let fs = mount(img);
    assert_eq!(fs.info().details["classic_hfs"], true);
    let es = scan(fs.as_ref(), ScanMode::FastOnly);
    let root = find(&es, "/");
    assert_eq!(root.kind, EntryKind::Directory);
    let f = find(&es, "/Documents/Lettres d’été/Café crème");
    assert_eq!(f.size, 3000);
    assert!(!f.deleted);
    assert_eq!(f.source, EntrySource::Live);
    assert_eq!(read_all(fs.as_ref(), f), a);
    assert!(f.created.is_some() && f.modified.is_some());
    assert_eq!(f.fs_meta["file_type"], "TEXT");
    // `/` in an HFS name is shown as `:`.
    let b = find(&es, "/Documents/Big:Report");
    assert_eq!(b.size, big.len() as u64);
    assert!(b.extents.len() >= 7, "{:?}", b.extents);
    assert!(b.fs_meta.get("extents_incomplete").is_none());
    assert_eq!(read_all(fs.as_ref(), b), big);
    assert_eq!(
        read_all(fs.as_ref(), find(&es, "/ReadMe")),
        b"hello classic world"
    );
    assert!(!es.iter().any(|e| e.deleted));
}

#[test]
fn alternate_mdb_when_primary_damaged() {
    let (mut img, a, _) = sample();
    img[1024..1536].fill(0);
    let d = dev(img.clone());
    let r = HfsPlusDriver.probe(d.as_ref()).expect("probe");
    assert_eq!(r.confidence, ProbeConfidence::Medium);
    let fs = mount(img);
    let es = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(
        read_all(
            fs.as_ref(),
            find(&es, "/Documents/Lettres d’été/Café crème")
        ),
        a
    );
}

#[test]
fn deleted_records_in_slack_and_freed_nodes() {
    let mut v = Classic::new(512, 1200, "Old Mac");
    let docs = v.folder(2, "Docs");
    v.file(docs, "keep.txt", b"kept");
    let gone = content(3, 1500);
    v.deleted_in_slack(docs, "gone.txt", &gone);
    let lost = content(9, 700);
    v.deleted_in_freed_node(2, "Trash Me", "inner.txt", &lost);
    let fs = mount(v.finish());

    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    let g = find(&fast, "/Docs/gone.txt");
    assert!(g.deleted);
    assert_eq!(g.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), g), gone);
    assert!(!fast.iter().any(|e| e.path.contains("Trash Me")));

    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let d = find(&deep, "/Trash Me");
    assert!(d.deleted && d.kind == EntryKind::Directory);
    assert_eq!(d.source, EntrySource::DeletedOrphan);
    let i = find(&deep, "/Trash Me/inner.txt");
    assert_eq!(i.parent_id, Some(d.id));
    assert_eq!(read_all(fs.as_ref(), i), lost);
}

/// An "earlier initialisation" of the disk: catalog leaf nodes and file data left in
/// free blocks. Returns the image and the expected contents by path.
fn reinitialised() -> (Vec<u8>, HashMap<String, Vec<u8>>) {
    let mut v = Classic::new(1024, 2000, "Fresh");
    v.file(2, "new.txt", b"new volume");
    let mut want = HashMap::new();
    // Ten nodes of files whose folder (CNID 900) is only described at the end of the
    // sweep.
    let mut cnid = 1000u32;
    for n in 0..10 {
        let mut recs = Vec::new();
        for k in 0..2 {
            let body = content((n * 2 + k) as u8, 900 + 37 * (n * 2 + k) as usize);
            let (s, cnt) = v.orphan_data(&body);
            let name = format!("old{n}_{k}.dat");
            recs.push(record(
                &cat_key(900, &mr(&name)),
                &file_data(cnid, body.len() as u32, cnt * 1024, &[(s, cnt)], T0 + cnid),
            ));
            want.insert(format!("/Projets anciens/{name}"), body);
            cnid += 1;
        }
        v.orphan_node(recs);
    }
    // Spacer data so the folder's node is read well after the first flush.
    for _ in 0..40 {
        v.alloc(1);
    }
    v.orphan_node(vec![
        record(
            &cat_key(2, &mr("Projets anciens")),
            &folder_data(900, 20, T0 + 900),
        ),
        record(
            &cat_key(900, b""),
            &thread_data(true, 2, &mr("Projets anciens")),
        ),
    ]);
    (v.finish(), want)
}

#[test]
fn orphaned_catalog_in_free_space_plain_scan() {
    let (img, want) = reinitialised();
    let fs = mount(img);
    let es = scan(fs.as_ref(), ScanMode::DeepMetadata);
    for (path, body) in &want {
        let e = find(&es, path);
        assert!(e.deleted);
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(&read_all(fs.as_ref(), e), body, "{path}");
    }
    assert!(!find(&es, "/new.txt").deleted);
}

/// Feeds the whole device to the observer in small chunks.
struct TestSweep {
    dev: Arc<MemoryBlockDevice>,
    chunk: usize,
    running: Arc<AtomicBool>,
    stop_after: Option<u64>,
    ran: bool,
}

impl BlockSweep for TestSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        if self.ran {
            return Ok(SweepReport::default());
        }
        self.ran = true;
        self.running.store(true, Ordering::SeqCst);
        let len = self.dev.len();
        let mut off = 0u64;
        let mut buf = vec![0u8; self.chunk];
        while off < len {
            if self.stop_after.is_some_and(|s| off >= s) {
                self.running.store(false, Ordering::SeqCst);
                return Ok(SweepReport {
                    start_offset: 0,
                    bytes_scanned: off,
                    complete: false,
                });
            }
            let n = (len - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        self.running.store(false, Ordering::SeqCst);
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn fused_sweep_streams_and_upgrades_orphans() {
    let (img, want) = reinitialised();
    let d = dev(img);
    let fs = HfsPlusDriver.open(d.clone()).unwrap();
    let running = Arc::new(AtomicBool::new(false));
    let mut sweep = TestSweep {
        dev: d,
        chunk: 3 * 1024 + 512, // nodes straddle chunk boundaries
        running: Arc::clone(&running),
        stop_after: None,
        ran: false,
    };
    let mid = Cell::new(0usize);
    let mut log: Vec<FsEntry> = Vec::new();
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                if running.load(Ordering::SeqCst) && !b.is_empty() {
                    mid.set(mid.get() + 1);
                }
                log.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    assert!(sweep.ran);
    assert!(mid.get() >= 1, "nothing streamed during the sweep");
    // Last version of every id wins (the engine upgrades orphans in place).
    let mut sent: HashMap<u64, usize> = HashMap::new();
    for e in &log {
        *sent.entry(e.id).or_default() += 1;
    }
    let finals = last_wins(log.clone());
    let problems = conformance::check_entries(&finals);
    assert!(problems.is_empty(), "{problems:#?}");
    for (path, body) in &want {
        let e = find(&finals, path);
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(&read_all(fs.as_ref(), e), body);
        assert!(sent[&e.id] <= 2, "{path} sent {} times", sent[&e.id]);
    }
    // Files streamed before their folder turned up were first placed under
    // /$Orphans, then re-sent under the recovered folder.
    let upgraded = want
        .keys()
        .filter(|p| sent[&find(&finals, p).id] == 2)
        .count();
    assert!(upgraded >= 16, "only {upgraded} upgraded");
    let first = log
        .iter()
        .find(|e| e.name == "old0_0.dat")
        .expect("streamed early");
    assert!(first.path.starts_with(ORPHAN_DIR), "{}", first.path);
}

#[test]
fn fused_sweep_stopped_early_still_emits_and_cancels() {
    let (img, _) = reinitialised();
    let d = dev(img);
    let fs = HfsPlusDriver.open(d.clone()).unwrap();
    let mut sweep = TestSweep {
        dev: d,
        chunk: 4096,
        running: Arc::new(AtomicBool::new(false)),
        stop_after: Some(64 * 1024),
        ran: false,
    };
    let mut es = Vec::new();
    let r = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                es.extend(b);
            }
        },
        &mut sweep,
    );
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
    assert!(es.iter().any(|e| e.name == "old0_0.dat"));
    assert!(es.iter().any(|e| e.path == "/new.txt"));
}
