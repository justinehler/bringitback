//! End-to-end driver tests on a synthetic JFS image.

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
use common::{standard, Fixture, BS, ORPHAN_PAGE};
use fs_jfs::JfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(standard)
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    JfsDriver.open(dev).expect("open")
}

/// Keeps the last emission of every id (deep scans re-emit improved entries).
fn latest(entries: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut order: Vec<u64> = Vec::new();
    let mut by: HashMap<u64, FsEntry> = HashMap::new();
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
fn probe_reads_the_superblock() {
    let f = fixture();
    let p = JfsDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .expect("probe");
    assert_eq!(p.kind, FilesystemKind::Jfs);
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.label.as_deref(), Some("TESTJFS"));
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.total_bytes, f.image.len() as u64);
    assert_eq!(p.details["superblock"], "primary");
    assert_eq!(p.details["directory_index"], true);
    assert!(p.uuid.unwrap().starts_with("5a3e1122-"));
    assert!(conformance::probe_garbage(&JfsDriver).iter().all(|m| !m));
}

#[test]
fn secondary_and_tail_superblocks() {
    let f = fixture();
    let mut img = f.image.clone();
    img[8 * BS..9 * BS].fill(0);
    let p = JfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["superblock"], "secondary");
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    let fs = open(img.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/docs/readme.txt")),
        f.files["/docs/readme.txt"]
    );

    // Both standard copies gone: the tail copy still opens the volume.
    let sb: Vec<u8> = f.image[8 * BS..8 * BS + 512].to_vec();
    img[15 * BS..16 * BS].fill(0);
    let tail = img.len() - 4096;
    img[tail..tail + 512].copy_from_slice(&sb);
    let p = JfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["superblock"], "tail");
    let fs = open(img);
    assert!(scan(fs.as_ref(), ScanMode::FastOnly).len() > 10);
}

#[test]
fn live_tree_names_extents_and_symlinks() {
    let f = fixture();
    let fs = open(f.image.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    let docs = find(&e, "/docs");
    assert_eq!(docs.kind, EntryKind::Directory);
    assert_eq!(docs.parent_id, None);
    for (path, data) in &f.files {
        if path.starts_with('/') {
            let x = find(&e, path);
            assert_eq!(x.source, EntrySource::Live, "{path}");
            assert_eq!(&read_all(fs.as_ref(), x), data, "{path}");
        }
    }
    // Multi-extent file through an internal xtroot and an xtpage.
    let big = find(&e, "/docs/big.bin");
    assert_eq!(big.extents.len(), 3);
    assert_eq!(big.extents[0].phys_offset, Some(100 * BS as u64));
    let mut mid = [0u8; 10];
    assert_eq!(
        fs.read_entry_at(big, 2 * BS as u64 - 5, &mut mid).unwrap(),
        10
    );
    assert_eq!(&mid[..], &f.files["/docs/big.bin"][2 * BS - 5..2 * BS + 5]);
    // Fast symlink.
    let link = find(&e, "/docs/link");
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"readme.txt");
    // UTF-16 names spread over continuation slots and two dtpages.
    for n in &f.photo_names {
        let x = find(&e, &format!("/photos/{n}"));
        assert_eq!(x.parent_id, Some(8));
    }
    // Timestamps: mtime = T0 + 10 + ino, 250 ms.
    let readme = find(&e, "/docs/readme.txt");
    assert_eq!(readme.modified, Some((1_700_000_000i64 + 15) * 1000 + 250));
    assert_eq!(readme.created, Some((1_700_000_000i64 + 5) * 1000 + 250));
    // Deleted name from the free list (inode number lost).
    let old = find(&e, "/docs/old.txt");
    assert!(old.deleted);
    assert_eq!(old.source, EntrySource::DeletedFast);
    assert_eq!(old.fs_meta["inode_lost"], true);
    // Not in a fast scan.
    assert!(e.iter().all(|x| x.source != EntrySource::DeletedOrphan));
}

#[test]
fn deep_scan_recovers_freed_and_dropped_inodes() {
    let f = fixture();
    let fs = open(f.image.clone());
    let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
    // Freed inodes with intact xtroots.
    let o21 = find(&e, "/$Orphans/#21");
    assert_eq!(o21.source, EntrySource::DeletedOrphan);
    assert_eq!(o21.fs_meta["found_by"], "freed inode");
    assert_eq!(read_all(fs.as_ref(), o21), f.files["ino:21"]);
    assert_eq!(o21.health, RecoveryHealth::Intact);
    let o22 = find(&e, "/$Orphans/#22");
    assert_eq!(read_all(fs.as_ref(), o22), f.files["ino:22"]);
    // Inode 23's blocks belong to big.bin now.
    assert_eq!(
        find(&e, "/$Orphans/#23").health,
        RecoveryHealth::Overwritten
    );
    // The dropped inode extent: named by the live docs listing, children by its own.
    let lost = find(&e, "/docs/lost_dir");
    assert_eq!(lost.kind, EntryKind::Directory);
    assert!(lost.deleted);
    assert_eq!(lost.parent_id, Some(4));
    let rec = find(&e, "/docs/lost_dir/recovered.txt");
    assert_eq!(read_all(fs.as_ref(), rec), f.files["ino:65"]);
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/docs/lost_dir/notes.md")),
        f.files["ino:66"]
    );
    // Named only by an orphaned dtpage.
    let stray = find(&e, &format!("/$Orphans/#dtpage_{ORPHAN_PAGE}/stray.dat"));
    assert_eq!(read_all(fs.as_ref(), stray), f.files["ino:70"]);
    // Live entries are still there and unique.
    assert_eq!(e.iter().filter(|x| x.path == "/docs/readme.txt").count(), 1);
}

/// A sweep that feeds the image in chunks and logs when each one was delivered.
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
fn fused_sweep_streams_orphans_mid_sweep() {
    let f = fixture();
    let fs = open(f.image.clone());
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut sweep = TestSweep {
        dev: f.image.clone(),
        chunk: 256 << 10,
        log: Rc::clone(&log),
        stop_after: None,
    };
    let mut entries = Vec::new();
    let log2 = Rc::clone(&log);
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                for e in &b {
                    log2.borrow_mut().push(format!("entry {}", e.path));
                }
                entries.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    let log = log.borrow();
    let chunks = log.iter().filter(|l| l.starts_with("chunk")).count();
    assert_eq!(chunks, f.image.len().div_ceil(256 << 10));
    let pos = |s: &str| log.iter().position(|l| l == s).unwrap_or(usize::MAX);
    let stray = pos(&format!("entry /$Orphans/#dtpage_{ORPHAN_PAGE}/stray.dat"));
    let last = pos(&format!("chunk {}", chunks - 1));
    assert!(
        stray < last,
        "stray.dat streamed at {stray}, sweep ended at {last}"
    );
    assert!(pos("entry /docs/lost_dir/recovered.txt") < last);
    let e = latest(entries);
    assert!(conformance::check_entries(&e).is_empty());
    find(&e, "/docs/lost_dir/notes.md");

    // A stopped sweep still emits what it found, then reports Cancelled.
    let mut sweep = TestSweep {
        dev: f.image.clone(),
        chunk: 64 << 10,
        log: Rc::new(RefCell::new(Vec::new())),
        stop_after: Some(4),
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
    find(&got, "/docs/lost_dir/recovered.txt");
}

#[test]
fn sweep_chunking_does_not_change_results() {
    let f = fixture();
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
    let fs = JfsDriver.open(Arc::clone(&dev)).unwrap();
    for include_live in [true, false] {
        let check = SweepCheck {
            include_live,
            ..SweepCheck::default()
        };
        conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
    }
}

#[test]
fn allocation_bitmap_and_cancellation() {
    let f = fixture();
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(bm.block_size(), 4096);
    assert_eq!(
        bm.is_range_allocated(48 * BS as u64, BS as u64),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(130 * BS as u64, 2 * BS as u64),
        RecoveryHealth::Intact
    );
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let r = fs.scan(&opts, &mut |_| {});
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
    assert!(fs.history_points().unwrap().is_empty());
}

#[test]
fn include_live_off_keeps_needed_directories() {
    let f = fixture();
    let fs = open(f.image.clone());
    let opts = ScanOptions {
        include_live: false,
        ..ScanOptions::new(ScanMode::DeepMetadata)
    };
    let mut entries = Vec::new();
    fs.scan(&opts, &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .unwrap();
    let e = latest(entries);
    assert!(
        conformance::check_entries(&e).is_empty(),
        "{:#?}",
        conformance::check_entries(&e)
    );
    find(&e, "/docs");
    find(&e, "/docs/lost_dir/recovered.txt");
    assert!(e.iter().all(|x| x.path != "/docs/readme.txt"));
}
