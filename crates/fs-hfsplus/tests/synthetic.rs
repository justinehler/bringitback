//! End-to-end tests on synthetic HFS+ / HFSX images built by `common`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use bib_fs::{
    conformance, EntryKind, EntrySource, FilesystemDriver, FsEntry, HistoryPoint, MountedFs,
    ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, ORPHAN_DIR,
};
use bib_io::MemoryBlockDevice;
use common::*;
use fs_hfsplus::HfsPlusDriver;

fn dev(img: Vec<u8>) -> Arc<MemoryBlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn mount(img: Vec<u8>) -> Box<dyn MountedFs> {
    HfsPlusDriver.open(dev(img)).expect("open")
}

struct Scan {
    entries: Vec<FsEntry>,
    warnings: Vec<String>,
    points: Vec<HistoryPoint>,
}

fn scan_with(fs: &dyn MountedFs, opts: &ScanOptions) -> Scan {
    let mut s = Scan {
        entries: Vec::new(),
        warnings: Vec::new(),
        points: Vec::new(),
    };
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => s.entries.extend(b),
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(p) => s.points.extend(p),
        _ => {}
    })
    .expect("scan");
    let problems = conformance::check_entries(&s.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    s
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Scan {
    scan_with(fs, &ScanOptions::new(mode))
}

fn find<'a>(s: &'a Scan, path: &str, deleted: bool) -> &'a FsEntry {
    s.entries
        .iter()
        .find(|e| e.path == path && e.deleted == deleted)
        .unwrap_or_else(|| {
            let paths: Vec<_> = s.entries.iter().map(|e| (&e.path, e.deleted)).collect();
            panic!("{path} (deleted={deleted}) not found in {paths:#?}")
        })
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 7001];
    loop {
        let n = fs
            .read_entry_at(e, out.len() as u64, &mut buf)
            .expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, e.size, "{}", e.path);
    out
}

fn text() -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog. ".repeat(120)
}

fn ramp(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i / 7) % 251) as u8).collect()
}

fn periodic(n: usize) -> Vec<u8> {
    b"ABCDEFGH".iter().copied().cycle().take(n).collect()
}

/// A journaled volume with nested live and deleted trees, overflow extents, every
/// compression type, a symlink, a hard link and enough files for a multi-level
/// catalog.
fn rich(le_journal: bool) -> Vec<u8> {
    let mut v = Vol::new(2048, "Test HD");
    v.journal = true;
    v.journal_le = le_journal;
    v.trace = Trace::Journal;
    let docs = v.folder(2, "Docs");
    let sub = v.folder(docs, "Sub");
    v.file(docs, "a.txt", b"hello a");
    v.file(sub, "b.txt", &noise(1, 10_000));
    v.file(2, "Cafe\u{301}.txt", b"nfd name");
    v.fragmented(2, "big.bin", &noise(2, 12 * 4096 + 100), false);
    v.compressed(2, "zlib_inline.txt", &text(), 3);
    v.compressed(2, "zlib_rsrc.bin", &ramp(150_000), 4);
    v.frag_rsrc = true;
    v.compressed(2, "lzvn_rsrc.bin", &periodic(140_000), 8);
    v.frag_rsrc = false;
    v.compressed(2, "lzvn_inline.txt", &periodic(320), 7);
    v.symlink(2, "link", "Docs/a.txt");
    let many = v.folder(2, "Many");
    for i in 0..120 {
        v.file(
            many,
            &format!("file{i:03}.dat"),
            format!("content {i}").as_bytes(),
        );
    }
    v.hard_link(docs, "hl.txt", b"linked content");
    let gone = v.folder(2, "Gone");
    let inner = v.folder(gone, "Inner");
    v.file(inner, "c.txt", &noise(4, 5000));
    let d = v.file(docs, "deleted.txt", b"deleted text");
    let dz = v.compressed(docs, "deleted_zlib.txt", &text(), 3);
    let dbig = v.fragmented(docs, "deleted_big.bin", &noise(5, 10 * 4096), false);
    let ow = v.file(docs, "overwritten.txt", &noise(6, 8192));
    for c in [gone, d, dz, dbig, ow] {
        v.delete(c);
    }
    v.reuse_blocks(ow);
    v.finish()
}

#[test]
fn live_tree_and_content() {
    let img = rich(true);
    let p = HfsPlusDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.label.as_deref(), Some("Test HD"));
    assert_eq!(p.uuid.as_deref(), Some("123456789ABCDEF0"));
    assert_eq!(p.block_size, 4096);
    let fs = mount(img);
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(
        s.entries.iter().all(|e| !e.deleted),
        "fast scan found deleted entries"
    );
    let root = find(&s, "/", false);
    assert_eq!((root.id, root.kind), (2, EntryKind::Directory));
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Docs/a.txt", false)),
        b"hello a"
    );
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Docs/Sub/b.txt", false)),
        noise(1, 10_000)
    );
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Café.txt", false)),
        b"nfd name"
    );
    let big = find(&s, "/big.bin", false);
    assert_eq!(big.extents.len(), 13, "inline + overflow extents");
    assert_eq!(read_all(fs.as_ref(), big), noise(2, 12 * 4096 + 100));
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/zlib_inline.txt", false)),
        text()
    );
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/zlib_rsrc.bin", false)),
        ramp(150_000)
    );
    let lz = find(&s, "/lzvn_rsrc.bin", false);
    assert!(lz.fs_meta["rsrc_extents"].as_array().unwrap().len() > 8);
    assert_eq!(read_all(fs.as_ref(), lz), periodic(140_000));
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/lzvn_inline.txt", false)),
        periodic(320)
    );
    let link = find(&s, "/link", false);
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.fs_meta["link_target"], "Docs/a.txt");
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Docs/hl.txt", false)),
        b"linked content"
    );
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Many/file119.dat", false)),
        b"content 119"
    );
    assert!(!s
        .entries
        .iter()
        .any(|e| e.path.contains("Private Data") || e.name.starts_with("iNode")));
    let a = find(&s, "/Docs/a.txt", false);
    assert_eq!(
        a.created,
        Some((i64::from(T0 + a.id as u32 * 100) - 2_082_844_800) * 1000)
    );
    assert_eq!(a.health, RecoveryHealth::Intact);
}

#[test]
fn deep_scan_recovers_from_journal() {
    for le in [true, false] {
        let fs = mount(rich(le));
        let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let gone = find(&s, "/Gone", true);
        assert_eq!(
            (gone.kind, gone.source),
            (EntryKind::Directory, EntrySource::DeletedJournal)
        );
        let c = find(&s, "/Gone/Inner/c.txt", true);
        assert_eq!(c.health, RecoveryHealth::Intact);
        assert_eq!(read_all(fs.as_ref(), c), noise(4, 5000));
        assert_eq!(
            read_all(fs.as_ref(), find(&s, "/Docs/deleted.txt", true)),
            b"deleted text"
        );
        assert_eq!(
            read_all(fs.as_ref(), find(&s, "/Docs/deleted_zlib.txt", true)),
            text()
        );
        let db = find(&s, "/Docs/deleted_big.bin", true);
        assert!(
            db.fs_meta.get("extents_incomplete").is_none(),
            "{:?}",
            db.fs_meta
        );
        assert_eq!(read_all(fs.as_ref(), db), noise(5, 10 * 4096));
        assert_eq!(
            find(&s, "/Docs/overwritten.txt", true).health,
            RecoveryHealth::Overwritten
        );
        // Live entries are still reported once, not as deleted copies.
        assert!(!s
            .entries
            .iter()
            .any(|e| e.deleted && e.path == "/Docs/a.txt"));
        let ids: Vec<&str> = s.points.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["journal:10", "journal:11"]);
    }
}

#[test]
fn journal_history_view() {
    let fs = mount(rich(true));
    let points = fs.history_points().unwrap();
    assert_eq!(points.len(), 2);
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.history_id = Some("journal:10".into());
    let s = scan_with(fs.as_ref(), &opts);
    let c = find(&s, "/Gone/Inner/c.txt", true);
    assert_eq!(c.source, EntrySource::DeletedJournal);
    assert_eq!(read_all(fs.as_ref(), c), noise(4, 5000));
    assert!(!find(&s, "/Docs/a.txt", false).deleted);
    opts.history_id = Some("journal:11".into());
    let s = scan_with(fs.as_ref(), &opts);
    assert!(s.entries.iter().all(|e| !e.deleted));
    opts.history_id = Some("journal:99".into());
    assert!(fs.scan(&opts, &mut |_| {}).is_err());
}

#[test]
fn deleted_only_scan_includes_ancestors() {
    let fs = mount(rich(true));
    let mut opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.include_live = false;
    let s = scan_with(fs.as_ref(), &opts);
    assert!(!find(&s, "/Docs", false).deleted);
    find(&s, "/Docs/deleted.txt", true);
    assert!(!s.entries.iter().any(|e| e.path.starts_with("/Many/")));
}

#[test]
fn allocation_bitmap_is_msb_first() {
    let fs = mount(rich(true));
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    let a = find(&s, "/Docs/a.txt", false);
    let x = a.extents[0];
    assert_eq!(
        bm.is_range_allocated(x.phys_offset.unwrap(), x.len),
        RecoveryHealth::Overwritten
    );
    // Block 0 (volume header) is allocated; the journal-less free tail is free.
    assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
    assert_eq!(
        bm.is_range_allocated(2000 * 4096, 4096),
        RecoveryHealth::Intact
    );
}

#[test]
fn node_slack_fast_recovery() {
    let mut v = Vol::new(512, "Slack");
    v.trace = Trace::Slack;
    let dir = v.folder(2, "dir");
    v.file(dir, "keep.txt", b"keep");
    let gone = v.file(dir, "gone.txt", b"still here");
    v.delete(gone);
    let fs = mount(v.finish());
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    let g = find(&s, "/dir/gone.txt", true);
    assert_eq!(g.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), g), b"still here");
}

#[test]
fn freed_catalog_node_recovery() {
    let mut v = Vol::new(512, "Freed");
    v.trace = Trace::FreedNode;
    let dir = v.folder(2, "photos");
    let sub = v.folder(dir, "2024");
    v.file(sub, "img.raw", &noise(9, 9000));
    v.file(2, "live.txt", b"live");
    v.delete(dir);
    let fs = mount(v.finish());
    assert!(scan(fs.as_ref(), ScanMode::FastOnly)
        .entries
        .iter()
        .all(|e| !e.deleted));
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let f = find(&s, "/photos/2024/img.raw", true);
    assert_eq!(f.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), f), noise(9, 9000));
}

#[test]
fn quick_format_free_space_sweep() {
    let mut old = Vol::new(2048, "Old");
    let photos = old.folder(2, "Photos");
    old.file(photos, "pic.jpg", &noise(10, 30_000));
    old.file(2, "notes.txt", b"old notes");
    let img = old.finish();
    let mut v = Vol::format_over(img, 2048, "New", 1000);
    v.file(2, "new.txt", b"new data");
    v.folder(2, "Fresh");
    let fs = mount(v.finish());
    assert_eq!(fs.info().label.as_deref(), Some("New"));
    let s = scan(fs.as_ref(), ScanMode::FullWithCarve);
    let pic = find(&s, "/Photos/pic.jpg", true);
    assert_eq!(pic.source, EntrySource::DeletedOrphan);
    assert_eq!(pic.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), pic), noise(10, 30_000));
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/notes.txt", true)),
        b"old notes"
    );
    // CNID 16 is "Photos" in the old volume and "new.txt" in the new one.
    let photos = find(&s, "/Photos", true);
    assert_ne!(photos.id, 16);
    assert_eq!(photos.fs_meta["earlier_generation"], true);
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/new.txt", false)),
        b"new data"
    );
}

#[test]
fn alternate_header_fallback() {
    let mut img = rich(true);
    img[1024..1536].fill(0);
    let p = HfsPlusDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    assert!(p.details["volume_header"]["alternate"].is_u64());
    let fs = mount(img);
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(s.warnings.iter().any(|w| w.contains("alternate")));
    assert_eq!(
        read_all(fs.as_ref(), find(&s, "/Docs/a.txt", false)),
        b"hello a"
    );
    find(&s, "/Gone/Inner/c.txt", true);
}

#[test]
fn hfs_wrapper_and_hfsx() {
    let mut v = Vol::new(512, "Inner");
    v.hfsx = true;
    let d = v.folder(2, "d");
    v.file(d, "x.bin", &noise(11, 20_000));
    let wrapped = wrap(&v.finish(), "Wrapper");
    let p = HfsPlusDriver
        .probe(&MemoryBlockDevice::new(wrapped.clone()))
        .unwrap();
    assert_eq!(p.details["signature"], "HX");
    assert_eq!(p.details["hfs_wrapper"]["name"], "Wrapper");
    assert_eq!(p.label.as_deref(), Some("Inner"));
    let fs = mount(wrapped);
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let x = find(&s, "/d/x.bin", false);
    assert!(x.extents[0].phys_offset.unwrap() >= 16 * 512 + 2 * 4096);
    assert_eq!(read_all(fs.as_ref(), x), noise(11, 20_000));
}

#[test]
fn orphans_when_parent_chain_is_lost() {
    // A freed node holding a file whose parent folder record is lost everywhere.
    let mut v = Vol::new(512, "Orph");
    v.trace = Trace::FreedNode;
    let dir = v.folder(2, "lost");
    v.file(dir, "child.txt", b"orphan content");
    v.delete(dir);
    let mut img = v.finish();
    // Wipe the folder's own record and threads from the freed node by renaming
    // their parent to an unknown CNID: corrupt the folder record type in place.
    let needle = cat_key(2, "lost");
    let pos = img.windows(needle.len()).position(|w| w == needle).unwrap();
    let rec = pos + needle.len();
    img[rec + 1] = 9; // no longer a folder record
    let thread = cat_key(dir, "");
    let mut i = 0;
    while let Some(p) = img[i..].windows(thread.len()).position(|w| w == thread) {
        let at = i + p + thread.len();
        if img[at] == 0 && img[at + 1] == 3 {
            img[at + 1] = 9;
        }
        i += p + 1;
    }
    let fs = mount(img);
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let c = find(&s, &format!("{ORPHAN_DIR}/child.txt"), true);
    assert_eq!(read_all(fs.as_ref(), c), b"orphan content");
    assert_eq!(find(&s, ORPHAN_DIR, false).kind, EntryKind::Directory);
}

#[test]
fn cancellation() {
    let fs = mount(rich(true));
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    assert!(matches!(
        fs.scan(&opts, &mut |_| {}),
        Err(bib_fs::BibFsError::Cancelled)
    ));
}

#[test]
fn garbage_is_not_hfsplus() {
    let hits = conformance::probe_garbage(&HfsPlusDriver);
    assert!(hits.iter().all(|h| !h), "{hits:?}");
    assert!(HfsPlusDriver.open(dev(vec![0u8; 1 << 20])).is_err());
}

#[test]
fn corrupted_images_never_panic() {
    let mut v = Vol::new(512, "Fuzz");
    v.journal = true;
    v.trace = Trace::Journal;
    let d = v.folder(2, "d");
    for i in 0..30 {
        v.file(d, &format!("f{i}"), &noise(i, 3000));
    }
    v.compressed(d, "z", &text(), 3);
    v.compressed(d, "l", &periodic(70_000), 8);
    v.fragmented(2, "frag", &noise(99, 10 * 4096), false);
    let g = v.folder(2, "g");
    v.file(g, "h", b"h");
    v.delete(g);
    let base = v.finish();
    // Metadata regions: headers, special files, journal (first ~180 blocks), the end.
    let meta_end = 180 * 4096;
    let (mut opened, mut scanned_entries) = (0, 0usize);
    for round in 0..120u64 {
        let mut img = base.clone();
        let r = noise(round + 1000, 64);
        let n = 1 + (r[0] as usize % 24);
        for k in 0..n {
            let at = (u32::from_le_bytes([r[k], r[k + 1], r[k + 2], r[k + 3]]) as usize) % meta_end;
            let at = match (round % 3, r[k + 4] % 8) {
                (_, 0) => 1024 + at % 512,
                // Concentrate on the extents, catalog and attributes files.
                (1, _) => 2 * 4096 + at % (44 * 4096),
                _ => at,
            };
            img[at] = r[k + 5];
        }
        if round % 10 == 0 {
            let len = img.len();
            img[len - 1024..len - 512].fill(r[7]);
        }
        if round % 7 == 3 {
            let keep = (u32::from_le_bytes([r[40], r[41], r[42], r[43]]) as usize) % img.len();
            img.truncate(keep);
        }
        let devv = dev(img);
        let _ = HfsPlusDriver.probe(devv.as_ref());
        let Ok(fs) = HfsPlusDriver.open(devv) else {
            continue;
        };
        opened += 1;
        let _ = fs.history_points();
        for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
            let mut entries = Vec::new();
            let _ = fs.scan(&ScanOptions::new(mode), &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    entries.extend(b);
                }
            });
            scanned_entries += entries.len();
            let mut buf = vec![0u8; 70_000];
            for e in entries.iter().take(80) {
                let _ = fs.read_entry_at(e, 0, &mut buf);
                let _ = fs.read_entry_at(e, 65_000, &mut buf);
            }
        }
        if let Ok(points) = fs.history_points() {
            for p in points {
                let mut o = ScanOptions::new(ScanMode::FastOnly);
                o.history_id = Some(p.id);
                let _ = fs.scan(&o, &mut |_| {});
            }
        }
        let _ = fs.allocation_bitmap();
    }
    // Most corruptions leave the volume usable: the scans really ran.
    assert!(
        opened > 50 && scanned_entries > 1000,
        "{opened} {scanned_entries}"
    );
}

/// Feeds the whole device to a fused-sweep observer in odd-sized chunks.
struct ChunkSweep {
    dev: Arc<MemoryBlockDevice>,
    chunk: usize,
    chunks: usize,
}

impl bib_fs::BlockSweep for ChunkSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, bib_fs::BibFsError> {
        use bib_io::BlockDevice;
        let len = self.dev.len();
        let mut buf = vec![0u8; self.chunk];
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            self.chunks += 1;
            off += n as u64;
        }
        Ok(bib_fs::SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn quick_format_recovered_through_fused_sweep() {
    let mut old = Vol::new(2048, "Old");
    let photos = old.folder(2, "Photos");
    old.file(photos, "pic.jpg", &noise(10, 30_000));
    old.file(2, "notes.txt", b"old notes");
    let img = old.finish();
    let mut v = Vol::format_over(img, 2048, "New", 1000);
    v.file(2, "new.txt", b"new data");
    let d = dev(v.finish());
    let fs = HfsPlusDriver.open(d.clone()).unwrap();
    // 4096-byte nodes straddle these chunk boundaries.
    let mut sweep = ChunkSweep {
        dev: d,
        chunk: 6 * 1024 + 512,
        chunks: 0,
    };
    let mut log: Vec<FsEntry> = Vec::new();
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                log.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    assert!(sweep.chunks > 0);
    let mut last: std::collections::HashMap<u64, FsEntry> = Default::default();
    for e in log {
        last.insert(e.id, e);
    }
    let es: Vec<FsEntry> = last.into_values().collect();
    let problems = conformance::check_entries(&es);
    assert!(problems.is_empty(), "{problems:#?}");
    let pic = es
        .iter()
        .find(|e| e.path == "/Photos/pic.jpg" && e.deleted)
        .expect("pic recovered from the fused sweep");
    assert_eq!(pic.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), pic), noise(10, 30_000));
    assert!(es.iter().any(|e| e.path == "/new.txt" && !e.deleted));
}
