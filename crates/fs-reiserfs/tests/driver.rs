//! End-to-end driver tests on synthetic ReiserFS 3.6 and 3.5 images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, OnceLock};

use bib_fs::conformance::SweepCheck;
use bib_fs::{
    conformance, BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, FilesystemDriver,
    FilesystemKind, FsEntry, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode,
    ScanOptions, SweepObserver, SweepReport,
};
use bib_io::MemoryBlockDevice;
use common::{build, reused_ids, Fixture, Format, BS, ORPHAN_A, ORPHAN_B};
use fs_reiserfs::ReiserDriver;

const FORMATS: [Format; 2] = [Format::V36, Format::V35];

fn fixture(f: Format) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match f {
        Format::V36 => A.get_or_init(|| build(Format::V36)),
        Format::V35 => B.get_or_init(|| build(Format::V35)),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    ReiserDriver.open(dev).expect("open")
}

fn latest(entries: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut by: HashMap<u64, FsEntry> = HashMap::new();
    let mut order = Vec::new();
    for e in entries {
        if by.insert(e.id, e.clone()).is_none() {
            order.push(e.id);
        }
    }
    order
        .into_iter()
        .map(|id| by.remove(&id).unwrap())
        .collect()
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .expect("scan");
    let entries = latest(entries);
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    entries
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size.min(1 << 20) as usize + 7];
    let n = fs.read_entry_at(e, 0, &mut out).unwrap();
    out.truncate(n);
    out
}

fn find<'a>(entries: &'a [FsEntry], path: &str) -> &'a FsEntry {
    entries.iter().find(|e| e.path == path).unwrap_or_else(|| {
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        panic!("{path} not found in {paths:#?}")
    })
}

#[test]
fn probe_both_formats() {
    for f in FORMATS {
        let fx = fixture(f);
        let p = ReiserDriver
            .probe(&MemoryBlockDevice::new(fx.image.clone()))
            .expect("probe");
        assert_eq!(p.kind, FilesystemKind::ReiserFs);
        assert_eq!(p.confidence, ProbeConfidence::High);
        assert_eq!(p.block_size, 4096);
        assert_eq!(p.total_bytes, fx.image.len() as u64);
        assert_eq!(p.details["hash"], "r5");
        assert_eq!(p.details["root_block"], 100);
        match f {
            Format::V36 => {
                assert_eq!(p.details["format"], "3.6");
                assert_eq!(p.details["superblock_offset"], 65_536);
                assert_eq!(p.label.as_deref(), Some("REISER36"));
                assert!(p.uuid.unwrap().starts_with("12345678-"));
            }
            Format::V35 => {
                assert_eq!(p.details["format"], "3.5");
                assert_eq!(p.details["superblock_offset"], 8192);
                assert!(p.label.is_none());
            }
        }
    }
    assert!(conformance::probe_garbage(&ReiserDriver).iter().all(|m| !m));
}

#[test]
fn live_tree_tails_indirect_and_symlinks() {
    for f in FORMATS {
        let fx = fixture(f);
        let fs = open(fx.image.clone());
        let e = scan(fs.as_ref(), ScanMode::FastOnly);
        for (path, data) in &fx.files {
            if path.starts_with('/') {
                let x = find(&e, path);
                assert_eq!(x.source, EntrySource::Live, "{f:?} {path}");
                assert!(!x.deleted);
                assert_eq!(&read_all(fs.as_ref(), x), data, "{f:?} {path}");
            }
        }
        // Indirect blocks plus a packed tail.
        let multi = find(&e, "/docs/multi.bin");
        assert_eq!(multi.size, 3 * BS as u64 + 500);
        assert_eq!(multi.extents.len(), 3);
        assert_eq!(multi.extents[0].phys_offset, Some(200 * BS as u64));
        assert_eq!(multi.extents[1].len, 2 * BS as u64);
        let mut cross = [0u8; 20];
        assert_eq!(
            fs.read_entry_at(multi, 3 * BS as u64 - 10, &mut cross)
                .unwrap(),
            20
        );
        assert_eq!(
            &cross[..],
            &fx.files["/docs/multi.bin"][3 * BS - 10..3 * BS + 10]
        );
        let ln = find(&e, "/docs/nested/ln");
        assert_eq!(ln.kind, EntryKind::Symlink);
        assert_eq!(read_all(fs.as_ref(), ln), b"../tail.txt");
        assert_eq!(ln.fs_meta["symlink_target"], "../tail.txt");
        let docs = find(&e, "/docs");
        assert_eq!(docs.kind, EntryKind::Directory);
        assert_eq!(docs.id, 10);
        assert_eq!(find(&e, "/docs/nested/deep.txt").parent_id, Some(14));
        // Times: mtime = T0 + 10 + objectid, atime = T0 + 30 + objectid.
        let hello = find(&e, "/hello.txt");
        assert_eq!(hello.modified, Some((1_650_000_000i64 + 21) * 1000));
        assert_eq!(hello.accessed, Some((1_650_000_000i64 + 41) * 1000));
        // Hidden entry and unreachable object.
        let hidden = find(&e, "/docs/nested/hidden.tmp");
        assert!(hidden.deleted);
        assert_eq!(hidden.source, EntrySource::DeletedFast);
        assert_eq!(read_all(fs.as_ref(), hidden), fx.files["hidden"]);
        let un = find(&e, "/docs/#18");
        assert_eq!(un.source, EntrySource::DeletedFast);
        assert_eq!(read_all(fs.as_ref(), un), fx.files["unreachable"]);
        assert!(e.iter().all(|x| x.source != EntrySource::DeletedOrphan));
    }
}

#[test]
fn deep_scan_rebuilds_orphaned_leaves() {
    for f in FORMATS {
        let fx = fixture(f);
        let fs = open(fx.image.clone());
        let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let photos = find(&e, "/docs/old_photos");
        assert_eq!(photos.kind, EntryKind::Directory);
        assert_eq!(photos.source, EntrySource::DeletedOrphan);
        assert_eq!(photos.parent_id, Some(10));
        let sunset = find(&e, "/docs/old_photos/sunset.jpg");
        assert_eq!(read_all(fs.as_ref(), sunset), fx.files["sunset"], "{f:?}");
        assert_eq!(sunset.health, RecoveryHealth::Intact);
        let gone = find(&e, "/gone.txt");
        assert!(gone.deleted);
        assert_eq!(read_all(fs.as_ref(), gone), fx.files["gone"]);
        let j = find(&e, "/docs/journaled.txt");
        assert_eq!(j.fs_meta["found_by"], "journal copy of a tree leaf");
        assert_eq!(read_all(fs.as_ref(), j), fx.files["journaled"]);
        // Live entries are not duplicated by old copies of their directories.
        assert_eq!(e.iter().filter(|x| x.name == "tail.txt").count(), 1);
    }
}

#[test]
fn bitmap_scores_health() {
    let fx = fixture(Format::V36);
    let fs = open(fx.image.clone());
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(
        bm.is_range_allocated(200 * BS as u64, BS as u64),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(310 * BS as u64, 2 * BS as u64),
        RecoveryHealth::Intact
    );
    assert_eq!(
        bm.is_range_allocated(210 * BS as u64, 2 * BS as u64),
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );
    // A deleted file whose block was reused scores as overwritten.
    let mut img = fx.image.clone();
    img[17 * BS + 310 / 8] |= 1 << (310 % 8);
    img[17 * BS + 311 / 8] |= 1 << (311 % 8);
    let fs = open(img);
    let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
    // The orphaned leaf itself is still free, its data blocks are not.
    assert_eq!(
        find(&e, "/docs/old_photos/sunset.jpg").health,
        RecoveryHealth::Overwritten
    );
}

struct TestSweep {
    dev: Vec<u8>,
    chunk: usize,
    log: Rc<RefCell<Vec<String>>>,
    stop_after: Option<usize>,
}

impl BlockSweep for TestSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        let mut off = 0usize;
        let mut n = 0usize;
        while off < self.dev.len() {
            if self.stop_after.is_some_and(|s| n >= s) {
                return Ok(SweepReport {
                    start_offset: 0,
                    bytes_scanned: off as u64,
                    complete: false,
                });
            }
            let end = (off + self.chunk).min(self.dev.len());
            observer.on_chunk(off as u64, &self.dev[off..end]);
            self.log.borrow_mut().push(format!("chunk {n}"));
            off = end;
            n += 1;
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: self.dev.len() as u64,
            complete: true,
        })
    }
}

#[test]
fn fused_sweep_streams_and_upgrades_mid_sweep() {
    let fx = fixture(Format::V36);
    let fs = open(fx.image.clone());
    // 1 MiB chunks: the orphans (around 1.2 MiB) must be streamed long before the
    // sweep reaches the end of the 16 MiB image.
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut sweep = TestSweep {
        dev: fx.image.clone(),
        chunk: 1 << 20,
        log: Rc::clone(&log),
        stop_after: None,
    };
    let mut all = Vec::new();
    let log2 = Rc::clone(&log);
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                for e in &b {
                    log2.borrow_mut().push(format!("entry {}", e.path));
                }
                all.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    let log = log.borrow();
    let chunks = log.iter().filter(|l| l.starts_with("chunk")).count();
    let last = log
        .iter()
        .position(|l| l == &format!("chunk {}", chunks - 1))
        .unwrap();
    let pos = |s: &str| log.iter().position(|l| l == s).unwrap_or(usize::MAX);
    assert!(pos("entry /docs/old_photos/sunset.jpg") < last, "{log:#?}");
    assert!(pos("entry /gone.txt") < last);
    let e = latest(all);
    assert!(conformance::check_entries(&e).is_empty());
    find(&e, "/docs/journaled.txt");

    // Without leaf B the folder stays a placeholder under its creation directory.
    let mut img = fx.image.clone();
    img[ORPHAN_B * BS..(ORPHAN_B + 1) * BS].fill(0);
    let fs = open(img.clone());
    let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
    find(&e, "/docs/#20/sunset.jpg");
    find(&e, "/#22");
    assert!(e.iter().all(|x| x.name != "old_photos"));

    // Stopped sweeps report Cancelled after emitting what they found.
    let mut sweep = TestSweep {
        dev: fx.image.clone(),
        chunk: 4096,
        log: Rc::new(RefCell::new(Vec::new())),
        stop_after: Some(ORPHAN_A + 2),
    };
    let mut got = Vec::new();
    let r = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                got.extend(b);
            }
        },
        &mut sweep,
    );
    assert!(matches!(r, Err(BibFsError::Cancelled)));
    let got = latest(got);
    find(&got, "/docs/#20/sunset.jpg");
}

#[test]
fn reused_object_ids_stay_separate() {
    for f in FORMATS {
        let fx = reused_ids(f);
        let fs = open(fx.image.clone());
        let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let versions: Vec<&FsEntry> = e.iter().filter(|x| x.fs_meta["objectid"] == 30).collect();
        assert_eq!(versions.len(), 2, "{f:?}: {versions:#?}");
        // The newest generation keeps the object's place and id; the older one is a
        // separate entry with only its own items.
        let new = find(&e, "/#30");
        assert_eq!(read_all(fs.as_ref(), new), fx.files["reused_new"], "{f:?}");
        assert_eq!(new.extents.len(), 1);
        let old = versions.iter().find(|x| x.id != new.id).unwrap();
        assert!(old.name.starts_with("#30~"), "{f:?}: {}", old.name);
        assert_eq!(old.size, BS as u64);
        assert_eq!(read_all(fs.as_ref(), old), fx.files["reused_old"], "{f:?}");
        assert_eq!(old.extents.len(), 1);
        assert_eq!(old.extents[0].phys_offset, Some(330 * BS as u64));
        assert_eq!(old.health, RecoveryHealth::Intact);
        if f == Format::V36 {
            assert_eq!(new.fs_meta["generation"], 9);
            assert_eq!(old.name, "#30~gen7");
            // A stale leaf of a live object from another generation is another file;
            // an old copy from the live generation is not.
            let stale = find(&e, "/docs/#12~gen3");
            assert!(stale.deleted);
            assert_eq!(read_all(fs.as_ref(), stale), fx.files["stale"]);
            assert_eq!(
                read_all(fs.as_ref(), find(&e, "/docs/tail.txt")),
                fx.files["/docs/tail.txt"]
            );
            assert_eq!(e.iter().filter(|x| x.fs_meta["objectid"] == 13).count(), 1);
        }
        // Found in either order, the generations end up the same.
        let mut swapped = fx.image.clone();
        let (a, b) = (common::REUSED_OLD * BS, common::REUSED_NEW * BS);
        swapped[a..a + BS].copy_from_slice(&fx.image[b..b + BS]);
        swapped[b..b + BS].copy_from_slice(&fx.image[a..a + BS]);
        let fs2 = open(swapped);
        let e2 = scan(fs2.as_ref(), ScanMode::DeepMetadata);
        let ids = |e: &[FsEntry]| {
            let mut v: Vec<(u64, String)> = e
                .iter()
                .filter(|x| x.fs_meta["objectid"] == 30)
                .map(|x| (x.id, x.path.clone()))
                .collect();
            v.sort();
            v
        };
        assert_eq!(ids(&e), ids(&e2), "{f:?}");
    }
}

#[test]
fn sweep_chunking_does_not_change_results() {
    for f in FORMATS {
        for fx in [fixture(f).image.clone(), reused_ids(f).image] {
            let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(fx));
            let fs = ReiserDriver.open(Arc::clone(&dev)).unwrap();
            for include_live in [true, false] {
                let check = SweepCheck {
                    include_live,
                    ..SweepCheck::default()
                };
                conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
            }
        }
    }
}

#[test]
fn damaged_root_and_cancellation() {
    let fx = fixture(Format::V36);
    // Internal root destroyed: no live entries, the sweep still finds the orphans.
    let mut img = fx.image.clone();
    img[100 * BS..101 * BS].fill(0);
    let p = ReiserDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    let fs = open(img);
    let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(e.iter().any(|x| x.name == "sunset.jpg"));
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let fs = open(fx.image.clone());
    let r = fs.scan(&opts, &mut |_| {});
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
}
