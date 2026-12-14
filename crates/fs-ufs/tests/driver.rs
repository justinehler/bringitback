//! End-to-end driver tests on synthetic UFS1 (big-endian) and UFS2 (little-endian)
//! images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::{Arc, OnceLock};

use bib_fs::conformance::{self, SweepCheck, TestMountedExt};
use bib_fs::{
    BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FilesystemKind,
    FsEntry, MountedFs, ProbeConfidence, RecoveryHealth, ScanMode, ScanOptions, SweepObserver,
    SweepReport,
};
use bib_io::MemoryBlockDevice;
use common::{merged, pattern, r, standard, Fixture, Flavor, Ino, B};
use fs_ufs::UfsDriver;

const FLAVORS: [Flavor; 2] = [Flavor::Ufs1Be, Flavor::Ufs2Le];

fn fixture(f: Flavor) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match f {
        Flavor::Ufs1Be => A.get_or_init(|| standard(Flavor::Ufs1Be)),
        Flavor::Ufs2Le => B.get_or_init(|| standard(Flavor::Ufs2Le)),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    UfsDriver.open(dev).expect("open")
}

/// The latest version of every entry of a conforming scan.
fn scan_opts(fs: &dyn MountedFs, opts: &ScanOptions) -> Vec<FsEntry> {
    let out = fs.scan_latest(opts);
    out.result.expect("scan");
    let problems = conformance::check_stream_events(&out.events);
    assert!(problems.is_empty(), "{problems:#?}");
    out.entries
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    scan_opts(fs, &ScanOptions::new(mode))
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size.min(1 << 20) as usize + 7];
    let n = fs.read_entry_at(e, 0, &mut out).unwrap();
    out.truncate(n);
    out
}

fn find<'a>(entries: &'a [FsEntry], path: &str, deleted: bool) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.path == path && e.deleted == deleted)
        .unwrap_or_else(|| {
            let paths: Vec<(&str, bool)> = entries
                .iter()
                .map(|e| (e.path.as_str(), e.deleted))
                .collect();
            panic!("{path} (deleted={deleted}) not found in {paths:#?}")
        })
}

#[test]
fn probe_both_flavors_and_byte_orders() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let p = UfsDriver
            .probe(&MemoryBlockDevice::new(f.image.clone()))
            .expect("probe");
        assert_eq!(p.kind, FilesystemKind::Ufs);
        assert_eq!(p.confidence, ProbeConfidence::High);
        assert_eq!(p.block_size, f.g.bsize);
        assert_eq!(p.total_bytes, f.image.len() as u64);
        match fl {
            Flavor::Ufs1Be => {
                assert_eq!(p.details["flavor"], "UFS1");
                assert_eq!(p.details["byte_order"], "big");
                assert_eq!(p.details["superblock_offset"], 8192);
            }
            Flavor::Ufs2Le => {
                assert_eq!(p.details["flavor"], "UFS2");
                assert_eq!(p.details["byte_order"], "little");
                assert_eq!(p.label.as_deref(), Some("bibufs"));
            }
        }
        assert_eq!(p.details["last_mounted_on"], "/mnt/test");
    }
    assert!(conformance::probe_garbage(&UfsDriver).iter().all(|m| !m));
}

#[test]
fn live_tree_content_and_links() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        for (path, data) in &f.live {
            let e = find(&entries, path, false);
            assert_eq!(e.source, EntrySource::Live);
            assert_eq!(e.health, RecoveryHealth::Intact);
            assert_eq!(&read_all(fs.as_ref(), e), data, "{fl:?} {path}");
            assert_eq!(e.modified, Some(1_704_164_645_123), "{fl:?}");
            assert_eq!(e.accessed, Some(1_704_164_645_500));
        }
        assert_eq!(find(&entries, "/docs", false).kind, EntryKind::Directory);
        let fast = find(&entries, "/fast", false);
        assert_eq!(fast.kind, EntryKind::Symlink);
        assert_eq!(read_all(fs.as_ref(), fast), b"hello.txt");
        assert_eq!(fast.fs_meta["fast_symlink"], true);
        let slow = find(&entries, "/slow", false);
        assert_eq!(read_all(fs.as_ref(), slow), f.slow_target);

        let big = find(&entries, "/big.bin", false);
        assert_eq!(big.size, f.big_size);
        assert_eq!(big.extents.len(), 4, "{fl:?}");
        let bs = f.g.bsize as usize;
        let mut buf = vec![0u8; bs];
        for &(lbn, seed) in &f.big_blocks {
            fs.read_entry_at(big, lbn * bs as u64, &mut buf).unwrap();
            assert_eq!(buf, pattern(bs, seed), "{fl:?} lbn {lbn}");
        }
        fs.read_entry_at(big, 3 * bs as u64, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }
}

#[test]
fn deleted_records_in_slack() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        let gone = find(&entries, "/docs/gone.txt", true);
        assert_eq!(gone.source, EntrySource::DeletedFast);
        assert_eq!(gone.health, RecoveryHealth::Intact);
        assert_eq!(read_all(fs.as_ref(), gone), pattern(5000, 2));
        assert_eq!(gone.fs_meta["inode_in_use"], false);

        let zeroed = find(&entries, "/docs/zeroed.txt", true);
        assert_eq!(zeroed.fs_meta["inode_recovered"], false);
        assert_eq!(zeroed.health, RecoveryHealth::Unknown);
        let head = find(&entries, "/docs/first-gone", true);
        assert_eq!(head.fs_meta["inode"], 0);

        let olddir = find(&entries, "/olddir", true);
        assert_eq!(olddir.kind, EntryKind::Directory);
        let child = find(&entries, "/olddir/child.txt", true);
        assert_eq!(child.parent_id, Some(olddir.id));
        assert_eq!(
            read_all(fs.as_ref(), child),
            b"child of a deleted directory"
        );

        let reused = find(&entries, "/reused.txt", true);
        let bs = f.g.bsize as f32;
        let want = bs / (bs + f.g.fsize as f32);
        match reused.health {
            RecoveryHealth::Partial { intact_ratio } => {
                assert!((intact_ratio - want).abs() < 1e-4, "{intact_ratio}")
            }
            h => panic!("{fl:?}: {h:?}"),
        }
        // Not reported without deep mode.
        assert!(!entries.iter().any(|e| e.name.starts_with("inode_")));
    }
}

#[test]
fn deep_scan_inode_tables() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let o20 = find(&entries, "/$Orphans/inode_20", true);
        assert_eq!(o20.fs_meta["found_by"], "allocated, unreachable");
        assert_eq!(read_all(fs.as_ref(), o20), b"allocated but unreachable");
        let o21 = find(&entries, "/$Orphans/inode_21", true);
        assert_eq!(o21.fs_meta["found_by"], "freed inode");
        let dir22 = find(&entries, "/docs/inode_22", true);
        assert_eq!(dir22.kind, EntryKind::Directory);
        let kid = find(&entries, "/docs/inode_22/kid.txt", true);
        assert_eq!(read_all(fs.as_ref(), kid), b"kid in an orphaned directory");
        // Inodes already recovered by name are not repeated.
        assert!(!entries
            .iter()
            .any(|e| e.name == "inode_10" || e.name == "inode_14"));
        assert_eq!(entries.iter().filter(|e| e.name == "gone.txt").count(), 1);

        let mut opts = ScanOptions::new(ScanMode::DeepMetadata);
        opts.include_live = false;
        let only = scan_opts(fs.as_ref(), &opts);
        assert!(only
            .iter()
            .all(|e| e.deleted || e.kind == EntryKind::Directory));
        assert!(fs.history_points().unwrap().is_empty());
    }
}

#[test]
fn sweep_chunking_does_not_change_results() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
        let fs = UfsDriver.open(Arc::clone(&dev)).expect("open");
        for include_live in [true, false] {
            let check = SweepCheck {
                include_live,
                ..SweepCheck::default()
            };
            conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
        }
        // The deep scan parses the inode tables from the engine's sweep.
        let mut sweep = conformance::ChunkedSweep::new(dev.as_ref(), vec![1000]);
        let out = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
        out.result.expect("scan");
        assert!(sweep.ran());
        let kid = find(&out.entries, "/docs/inode_22/kid.txt", true);
        assert_eq!(read_all(fs.as_ref(), kid), b"kid in an orphaned directory");
    }
}

/// A full sweep in `chunk`-byte reads that skips `skip` (as the engine skips known live
/// data).
struct SkippingSweep<'a> {
    dev: &'a dyn BlockDevice,
    skip: (u64, u64),
    chunk: u64,
}

impl BlockSweep for SkippingSweep<'_> {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        let len = self.dev.len();
        let mut off = 0u64;
        while off < len {
            if (self.skip.0..self.skip.1).contains(&off) {
                off = self.skip.1;
                continue;
            }
            let mut end = (off + self.chunk).min(len);
            if off < self.skip.0 {
                end = end.min(self.skip.0);
            }
            let mut buf = vec![0u8; (end - off) as usize];
            self.dev.read_exact_at(off, &mut buf)?;
            observer.on_chunk(off, &buf);
            off = end;
        }
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn sweep_skipping_inode_tables_reads_them_directly() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
        let fs = UfsDriver.open(Arc::clone(&dev)).expect("open");
        let paths = |entries: &[FsEntry]| {
            let mut v: Vec<(u64, String)> =
                entries.iter().map(|e| (e.id, e.path.clone())).collect();
            v.sort();
            v
        };
        let want = paths(&scan(fs.as_ref(), ScanMode::DeepMetadata));
        let table = u64::from(f.g.iblkno) * u64::from(f.g.fsize);
        for skip in [
            (table + 100, table + 5000),
            (0, table + 77),
            (table + 1, u64::MAX),
        ] {
            let mut sweep = SkippingSweep {
                dev: dev.as_ref(),
                skip,
                chunk: 3001,
            };
            let out =
                fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
            out.result.expect("scan");
            assert!(conformance::check_stream_events(&out.events).is_empty());
            assert_eq!(paths(&out.entries), want, "{fl:?} skipping {skip:?}");
        }
    }
}

#[test]
fn bitmap_from_cylinder_groups() {
    for fl in FLAVORS {
        let f = fixture(fl);
        let fs = open(f.image.clone());
        let bm = fs.allocation_bitmap().unwrap().unwrap();
        assert_eq!(bm.block_size(), f.g.fsize);
        assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
        // The tail of the volume is free.
        let end = f.image.len() as u64;
        assert_eq!(
            bm.is_range_allocated(end - 4 * u64::from(f.g.bsize), u64::from(f.g.bsize)),
            RecoveryHealth::Intact
        );
    }
}

#[test]
fn falls_back_to_alternate_superblock_location() {
    // A UFS1 superblock copied to 64 KiB with the primary destroyed still opens.
    let f = fixture(Flavor::Ufs1Be);
    let mut img = f.image.clone();
    let sb: Vec<u8> = img[8192..8192 + 1376].to_vec();
    img[8192 + 1372..8192 + 1376].fill(0);
    let at = 65536;
    // Only if the copy does not overwrite live data in this small image.
    img[at..at + sb.len()].copy_from_slice(&sb);
    let p = UfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .expect("probe");
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    assert_eq!(p.details["superblock_offset"], 65536);
    let fs = open(img);
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    find(&entries, "/docs/notes.txt", false);
}

/// A directory whose direct and indirect pointers all repeat one block of deleted
/// records, and a second directory sharing that block: the block is parsed once per
/// scan, so each deleted record is queued and reported once instead of once per
/// pointer.
#[test]
fn repeated_directory_block_pointers_are_parsed_once() {
    const DEAD: u32 = 30;
    const FLOOD: u64 = 3;
    const TWIN: u64 = 4;
    for f in FLAVORS {
        let mut b = B::new(f);
        let bsize = u64::from(b.g.bsize);
        let mut chunk = vec![r(".", FLOOD as u32, 4), r("..", 2, 4)];
        for i in 0..DEAD {
            chunk.push(merged(
                Box::leak(format!("x{i}").into_boxed_str()),
                100 + i,
                8,
            ));
        }
        let content = b.dir_content(&[chunk]);
        let blk = b.file(&content)[0].1;
        let ind = b.indirect(&(0..100).map(|k| (k, blk)).collect::<Vec<_>>());
        let dir = |db: Vec<(usize, u64)>, ib: u64, size: u64| Ino {
            mode: 0o040_755,
            size,
            db,
            ib: [ib, 0, 0],
            nlink: 2,
            ..Ino::default()
        };
        b.inode(
            FLOOD,
            &dir((0..12).map(|k| (k, blk)).collect(), ind, 112 * bsize),
        );
        b.inode(TWIN, &dir(vec![(0, blk)], 0, bsize));
        b.dir(
            2,
            &[vec![
                r(".", 2, 4),
                r("..", 2, 4),
                r("flood", FLOOD as u32, 4),
                r("twin", TWIN as u32, 4),
            ]],
            false,
        );
        let fs = open(b.finish());
        let t = std::time::Instant::now();
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        assert!(t.elapsed() < std::time::Duration::from_secs(20));
        let dead: Vec<&FsEntry> = entries.iter().filter(|e| e.deleted).collect();
        assert_eq!(
            dead.len() as u32,
            DEAD,
            "{f:?}: one entry per deleted record"
        );
        let paths: std::collections::HashSet<&str> = dead.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths.len(), dead.len(), "{f:?}");
        assert!(dead.iter().all(|e| e.path.starts_with("/flood/x")), "{f:?}");
        for p in ["/flood", "/twin"] {
            find(&entries, p, false);
        }
    }
}
