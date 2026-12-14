//! End-to-end tests against real ext2 / ext3 / ext4 images made by e2fsprogs
//! (`tests/fixtures/generate.sh`): live trees, deleted-file recovery from directory
//! slack, inode tables, deleted directories and the JBD2 journal, allocation scoring,
//! backup superblocks, history points, the orphan sweep and its chunk invariance.
//! The images are built on first use (see `tests/common`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[macro_use]
mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bib_fs::conformance::{self, ChunkedSweep, SweepCheck};
use bib_fs::stream::PlaceSig;
use bib_fs::{
    BibFsError, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry, HistoryKind,
    MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::{fixture_dir, image, sha};
use fs_ext::ExtDriver;

/// One manifest line: (kind, image, path, size, sha256, expectation).
#[derive(Debug, Clone)]
struct Expect {
    kind: String,
    image: String,
    path: String,
    size: u64,
    sha: String,
    how: String,
}

fn manifest() -> Vec<Expect> {
    let text = std::fs::read_to_string(fixture_dir().join("manifest.tsv")).unwrap();
    text.lines()
        .filter(|l| l.starts_with("live\t") || l.starts_with("deleted\t"))
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Expect {
                kind: f[0].into(),
                image: f[1].into(),
                path: f[2].into(),
                size: f[3].parse().unwrap(),
                sha: f[4].into(),
                how: f.get(5).copied().unwrap_or_default().into(),
            }
        })
        .collect()
}

fn manifest_value(kind: &str, image: &str, key: &str) -> String {
    let text = std::fs::read_to_string(fixture_dir().join("manifest.tsv")).unwrap();
    text.lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|f| f.len() >= 4 && f[0] == kind && f[1] == image && f[2] == key)
        .map(|f| f[3].to_string())
        .unwrap_or_else(|| panic!("manifest has no {kind} {image} {key}"))
}

fn open(data: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data));
    ExtDriver.open(dev).unwrap()
}

#[derive(Default)]
struct Scan {
    entries: Vec<FsEntry>,
    warnings: Vec<String>,
    history: Vec<bib_fs::HistoryPoint>,
    phases: Vec<String>,
}

fn scan_with(fs: &dyn MountedFs, opts: &ScanOptions) -> Scan {
    let mut s = Scan::default();
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            assert!(b.len() <= bib_fs::DEFAULT_BATCH_SIZE);
            s.entries.extend(b)
        }
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(h) => s.history = h,
        ScanEvent::PhaseChanged { phase } => s.phases.push(phase),
        ScanEvent::Progress { .. } => {}
    })
    .unwrap();
    let problems = conformance::check_entries(&s.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    s
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Scan {
    scan_with(fs, &ScanOptions::new(mode))
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, e.size, "{}", e.path);
    out
}

/// Entries by path; for deleted paths, the first deleted one.
fn by_path(entries: &[FsEntry]) -> HashMap<String, &FsEntry> {
    let mut m: HashMap<String, &FsEntry> = HashMap::new();
    for e in entries {
        m.entry(e.path.clone()).or_insert(e);
    }
    m
}

fn deleted_at<'a>(entries: &'a [FsEntry], path: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.deleted && e.path == path)
        .unwrap_or_else(|| panic!("no deleted entry at {path}"))
}

fn check_live(fs: &dyn MountedFs, entries: &[FsEntry], img: &str) {
    let paths = by_path(entries);
    for ex in manifest()
        .iter()
        .filter(|e| e.kind == "live" && e.image == img)
    {
        let e = paths
            .get(&ex.path)
            .unwrap_or_else(|| panic!("{img}: missing live {}", ex.path));
        assert!(!e.deleted && e.source == EntrySource::Live, "{}", ex.path);
        assert_eq!(e.kind, EntryKind::File);
        assert_eq!(e.size, ex.size, "{}", ex.path);
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(
            sha(&read_all(fs, e)),
            ex.sha,
            "{img}: content of {}",
            ex.path
        );
        // mkfs -d keeps the source timestamps (2023-11-14T22:13:20Z).
        assert_eq!(e.modified, Some(1_700_000_000_000), "{}", ex.path);
    }
}

fn check_deleted(fs: &dyn MountedFs, entries: &[FsEntry], img: &str, skip: &[&str]) {
    for ex in manifest()
        .iter()
        .filter(|e| e.kind == "deleted" && e.image == img && !skip.contains(&e.how.as_str()))
    {
        let e = deleted_at(entries, &ex.path);
        assert_eq!(e.size, ex.size, "{}", ex.path);
        match ex.how.as_str() {
            "overwritten" => assert_eq!(e.health, RecoveryHealth::Overwritten, "{}", ex.path),
            "partial" => match e.health {
                RecoveryHealth::Partial { intact_ratio } => {
                    assert!((intact_ratio - 0.5).abs() < 0.01, "{intact_ratio}")
                }
                h => panic!("{}: expected partial health, got {h:?}", ex.path),
            },
            _ => {
                assert_eq!(e.health, RecoveryHealth::Intact, "{}", ex.path);
                assert_eq!(
                    sha(&read_all(fs, e)),
                    ex.sha,
                    "{img}: content of {}",
                    ex.path
                );
            }
        }
    }
}

#[test]
fn probes_every_generation() {
    need_fixtures!();
    let cases = [
        (
            "ext4",
            FilesystemKind::Ext4,
            ProbeConfidence::Definite,
            1024,
            "bib-ext4",
        ),
        (
            "ext3",
            FilesystemKind::Ext3,
            ProbeConfidence::High,
            1024,
            "bib-ext3",
        ),
        (
            "ext2",
            FilesystemKind::Ext2,
            ProbeConfidence::High,
            1024,
            "bib-ext2",
        ),
        (
            "ext4-4k",
            FilesystemKind::Ext4,
            ProbeConfidence::Definite,
            4096,
            "bib-ext4-4k",
        ),
    ];
    for (name, kind, conf, bs, label) in cases {
        let data = image(name);
        let len = data.len() as u64;
        let r = ExtDriver.probe(&MemoryBlockDevice::new(data)).unwrap();
        assert_eq!(r.kind, kind, "{name}");
        assert_eq!(r.confidence, conf, "{name}");
        assert_eq!(r.block_size, bs, "{name}");
        assert_eq!(r.label.as_deref(), Some(label));
        assert_eq!(
            r.uuid.as_deref(),
            Some("0b1b0b1b-e4e4-4e4e-8a8a-5a5a5a5a5a5a")
        );
        assert_eq!(r.total_bytes, len);
        assert_eq!(r.details["superblock"], "primary");
    }
    assert!(ExtDriver.supported_kinds().contains(&FilesystemKind::Ext2));
}

#[test]
fn ext4_fast_scan() {
    need_fixtures!();
    let fs = open(image("ext4"));
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    check_live(fs.as_ref(), &s.entries, "ext4");
    check_deleted(fs.as_ref(), &s.entries, "ext4", &["journal"]);
    let paths = by_path(&s.entries);

    let root = paths["/"];
    assert_eq!(
        (root.id, root.parent_id, root.kind),
        (2, None, EntryKind::Directory)
    );

    // HTree directory: every one of the 400 names, read through its leaf blocks.
    let htree = paths["/big/htree"];
    assert_eq!(htree.fs_meta["htree"], true);
    let children = s
        .entries
        .iter()
        .filter(|e| e.parent_id == Some(htree.id) && !e.deleted)
        .count();
    assert_eq!(children, 400);

    // Multi-extent file with an extent tree of depth 1 and holes.
    let sparse = paths["/photos/sparse.bin"];
    assert!(sparse.extents.len() >= 9, "{:?}", sparse.extents);

    // Deleted directory tree.
    for d in ["/victims/gone-dir", "/victims/gone-dir/sub"] {
        let e = deleted_at(&s.entries, d);
        assert_eq!(e.kind, EntryKind::Directory);
        assert_eq!(e.source, EntrySource::DeletedFast);
    }
    let a = deleted_at(&s.entries, "/victims/gone-dir/a.txt");
    assert_eq!(
        a.parent_id,
        Some(deleted_at(&s.entries, "/victims/gone-dir").id)
    );

    // Slack recovery names the file in its live parent.
    let v = deleted_at(&s.entries, "/victims/slack-victim.txt");
    assert_eq!(v.parent_id, Some(paths["/victims"].id));
    assert_eq!(v.source, EntrySource::DeletedFast);

    // A deleted inode whose name is gone.
    let orphan_ino: u64 = manifest_value("meta", "ext4", "orphan_ino")
        .parse()
        .unwrap();
    let o = deleted_at(&s.entries, &format!("/$Orphans/#{orphan_ino}"));
    assert_eq!((o.id, o.parent_id), (orphan_ino, None));

    // ext4 zeroed the journaled file's extents: only the name survives a fast scan.
    let j = deleted_at(&s.entries, "/victims/journaled.txt");
    assert_eq!(j.size, 0);
    assert_eq!(j.fs_meta["content_lost"], true);
    assert_eq!(j.health, RecoveryHealth::Unknown);

    // A fast scan does not mine history.
    assert!(s.history.is_empty());
    assert!(s
        .entries
        .iter()
        .all(|e| e.source != EntrySource::DeletedJournal));
}

#[test]
fn ext4_deep_scan_mines_the_journal() {
    need_fixtures!();
    let fs = open(image("ext4"));
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    check_live(fs.as_ref(), &s.entries, "ext4");
    check_deleted(fs.as_ref(), &s.entries, "ext4", &[]);
    let j = deleted_at(&s.entries, "/victims/journaled.txt");
    let ino: u64 = manifest_value("meta", "ext4", "journaled_ino")
        .parse()
        .unwrap();
    assert_eq!(j.id, ino);
    assert_eq!(j.source, EntrySource::DeletedJournal);
    assert_eq!(j.fs_meta["name_source"], "JournalLive");
    assert!(j.fs_meta["journal_tid"].as_u64().is_some());
    assert_eq!(j.modified, Some(1_700_000_000_000));

    // Committed journal transactions are history points.
    assert!(s.history.len() >= 2, "{:?}", s.history);
    assert!(s.history.iter().all(|h| h.kind == HistoryKind::Journal));
    assert!(s.history.windows(2).all(|w| w[0].sequence < w[1].sequence));
    assert_eq!(fs.history_points().unwrap(), s.history);
    for p in [
        "journal",
        "live tree",
        "deleted entries",
        "orphan sweep",
        "recovered entries",
    ] {
        assert!(s.phases.iter().any(|x| x == p), "{:?}", s.phases);
    }
}

#[test]
fn ext4_journal_history_point() {
    need_fixtures!();
    let fs = open(image("ext4"));
    let points = fs.history_points().unwrap();
    let first = points.first().unwrap();
    let opts = ScanOptions {
        history_id: Some(first.id.clone()),
        ..ScanOptions::new(ScanMode::DeepMetadata)
    };
    let s = scan_with(fs.as_ref(), &opts);
    // Before the deletion transaction the file was still in its directory.
    let e = deleted_at(&s.entries, "/victims/journaled.txt");
    assert_eq!(e.source, EntrySource::DeletedJournal);
    let ex = manifest()
        .into_iter()
        .find(|x| x.path == "/victims/journaled.txt")
        .unwrap();
    assert_eq!(sha(&read_all(fs.as_ref(), e)), ex.sha);
    // Files that still exist are reported live.
    let paths = by_path(&s.entries);
    assert!(!paths["/hello.txt"].deleted);

    // Only deleted entries (and their ancestors) without include_live.
    let only_deleted = ScanOptions {
        include_live: false,
        ..opts.clone()
    };
    let d = scan_with(fs.as_ref(), &only_deleted);
    assert!(d.entries.iter().any(|e| e.path == "/victims/journaled.txt"));
    assert!(!d.entries.iter().any(|e| e.path == "/hello.txt"));

    let bad = ScanOptions {
        history_id: Some("journal:999999".into()),
        ..ScanOptions::default()
    };
    assert!(matches!(
        fs.scan(&bad, &mut |_| {}),
        Err(BibFsError::NotFound(_))
    ));
}

#[test]
fn deleted_only_scan_keeps_ancestors() {
    need_fixtures!();
    let fs = open(image("ext4"));
    let opts = ScanOptions {
        include_live: false,
        ..ScanOptions::new(ScanMode::DeepMetadata)
    };
    let s = scan_with(fs.as_ref(), &opts);
    let paths = by_path(&s.entries);
    assert!(paths.contains_key("/victims"));
    assert!(paths.contains_key("/"));
    assert!(!paths.contains_key("/hello.txt"));
    assert!(!paths.contains_key("/big/htree"));
    check_deleted(fs.as_ref(), &s.entries, "ext4", &[]);
    assert!(s
        .entries
        .iter()
        .filter(|e| !e.deleted)
        .all(|e| e.kind == EntryKind::Directory));
}

#[test]
fn ext3_block_maps_and_symlinks() {
    need_fixtures!();
    let fs = open(image("ext3"));
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    check_live(fs.as_ref(), &s.entries, "ext3");
    check_deleted(fs.as_ref(), &s.entries, "ext3", &[]);
    let paths = by_path(&s.entries);
    let triple = paths["/dir/triple.bin"];
    assert_eq!(triple.fs_meta["storage"], "blockmap");
    // Sparse: only the head and the tail are allocated.
    assert_eq!(triple.extents.len(), 2, "{:?}", triple.extents);
    let text = std::fs::read_to_string(fixture_dir().join("manifest.tsv")).unwrap();
    for l in text.lines().filter(|l| l.starts_with("symlink\text3\t")) {
        let f: Vec<&str> = l.split('\t').collect();
        let e = paths[f[2]];
        assert_eq!(e.kind, EntryKind::Symlink);
        assert_eq!(read_all(fs.as_ref(), e), f[3].as_bytes(), "{}", f[2]);
    }
    assert_eq!(paths["/dir/fastlink"].fs_meta["storage"], "fast_symlink");
    assert_eq!(paths["/dir/slowlink"].fs_meta["storage"], "blockmap");
}

#[test]
fn ext2_live_and_deleted() {
    need_fixtures!();
    let fs = open(image("ext2"));
    assert_eq!(fs.info().kind, FilesystemKind::Ext2);
    let s = scan(fs.as_ref(), ScanMode::FullWithCarve);
    check_live(fs.as_ref(), &s.entries, "ext2");
    check_deleted(fs.as_ref(), &s.entries, "ext2", &[]);
    assert!(fs.history_points().unwrap().is_empty());
}

fn zero_primary(mut data: Vec<u8>) -> Vec<u8> {
    data[1024..2048].fill(0);
    data
}

#[test]
fn backup_superblock_recovery() {
    need_fixtures!();
    for name in ["ext2", "ext4"] {
        let data = zero_primary(image(name));
        let r = ExtDriver
            .probe(&MemoryBlockDevice::new(data.clone()))
            .unwrap();
        assert_eq!(r.confidence, ProbeConfidence::Medium, "{name}");
        assert_eq!(r.details["superblock"]["backup_group"], 1, "{name}");
        let fs = open(data);
        let s = scan(fs.as_ref(), ScanMode::FastOnly);
        assert!(
            s.warnings.iter().any(|w| w.contains("backup")),
            "{:?}",
            s.warnings
        );
        check_live(fs.as_ref(), &s.entries, name);
        let skip: &[&str] = if name == "ext4" { &["journal"] } else { &[] };
        check_deleted(fs.as_ref(), &s.entries, name, skip);
    }
    // Primary and every backup gone: not an ext filesystem any more.
    let mut data = zero_primary(image("ext2"));
    data[8193 * 1024..8194 * 1024].fill(0);
    assert!(ExtDriver
        .probe(&MemoryBlockDevice::new(data.clone()))
        .is_none());
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data));
    assert!(ExtDriver.open(dev).is_err());
}

#[test]
fn ext4_4k_inline_data() {
    need_fixtures!();
    let fs = open(image("ext4-4k"));
    assert_eq!(fs.info().block_size, 4096);
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    check_live(fs.as_ref(), &s.entries, "ext4-4k");
    let paths = by_path(&s.entries);
    assert_eq!(paths["/tiny.txt"].fs_meta["storage"], "inline");
    assert_eq!(paths["/inline-dir"].fs_meta["storage"], "inline");
}

#[test]
fn ext4_bigalloc_opens_with_cluster_bitmap() {
    need_fixtures!();
    let fs = open(image("ext4-bigalloc"));
    assert_eq!(fs.info().block_size, 4096);
    assert_eq!(fs.info().kind, FilesystemKind::Ext4);
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    check_live(fs.as_ref(), &s.entries, "ext4-bigalloc");
    check_deleted(fs.as_ref(), &s.entries, "ext4-bigalloc", &[]);
    // One bitmap bit per 64 KiB cluster.
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(bm.block_size(), 65_536);
    assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
    // The orphan sweep reads the cluster bitmap: a deep scan keeps every result and
    // the fused sweep agrees with the driver's own however it is chunked (see
    // tests/bigalloc.rs for orphaned metadata on a synthetic bigalloc volume).
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    check_live(fs.as_ref(), &deep.entries, "ext4-bigalloc");
    check_deleted(fs.as_ref(), &deep.entries, "ext4-bigalloc", &[]);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image("ext4-bigalloc")));
    let mounted = ExtDriver.open(Arc::clone(&dev)).unwrap();
    let check = SweepCheck {
        rounds: 1,
        ..SweepCheck::default()
    };
    conformance::assert_sweep_chunk_invariance(mounted.as_ref(), dev.as_ref(), &check);
}

#[test]
fn allocation_bitmap_and_raw_reads() {
    need_fixtures!();
    let data = image("ext4");
    let fs = open(data.clone());
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(bm.block_size(), 1024);
    // The superblock and group descriptors are in use.
    assert_eq!(
        bm.is_range_allocated(1024, 2048),
        RecoveryHealth::Overwritten
    );
    let mut buf = [0u8; 2];
    assert_eq!(fs.read_raw_bytes(1024 + 0x38, &mut buf).unwrap(), 2);
    assert_eq!(u16::from_le_bytes(buf), 0xEF53);
    assert_eq!(fs.read_raw_bytes(data.len() as u64, &mut buf).unwrap(), 0);
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    let dir = s
        .entries
        .iter()
        .find(|e| e.kind == EntryKind::Directory)
        .unwrap();
    assert!(fs.read_entry_at(dir, 0, &mut buf).is_err());
}

/// Counts device reads.
struct CountingDevice {
    inner: MemoryBlockDevice,
    reads: AtomicUsize,
}

impl BlockDevice for CountingDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

/// With flex_bg the group bitmaps sit next to each other and are read in one slab,
/// once: scans and the engine share the cached bitmap.
#[test]
fn allocation_bitmap_is_read_once_in_one_slab() {
    need_fixtures!();
    let dev = Arc::new(CountingDevice {
        inner: MemoryBlockDevice::new(image("ext4")),
        reads: AtomicUsize::new(0),
    });
    let fs = fs_ext::ExtFs::open(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();
    assert_eq!(fs.groups().len(), 2);
    let before = dev.reads.load(Ordering::Relaxed);
    let a = fs.allocation_bitmap().unwrap();
    assert_eq!(dev.reads.load(Ordering::Relaxed) - before, 1);
    let b = fs.allocation_bitmap().unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(dev.reads.load(Ordering::Relaxed) - before, 1);
}

#[test]
fn cancellation_is_honoured() {
    need_fixtures!();
    let fs = open(image("ext4"));
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    let r = fs.scan(&opts, &mut |_| {});
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
}

#[test]
fn unlock_is_a_no_op_without_encryption() {
    need_fixtures!();
    let mut fs = open(image("ext2"));
    assert!(fs.unlock(&bib_fs::UnlockCredentials::default()).is_ok());
    assert!(!fs.info().encrypted);
}

/// A damaged directory block makes its children unreachable: they are still recovered
/// as lost files (under `/$Orphans`, or under their parent when a lost directory's `..`
/// names it), with nested subdirectories intact.
#[test]
fn lost_files_behind_a_damaged_directory() {
    need_fixtures!();
    let mut data = image("ext4");
    let docs = {
        let fs = open(data.clone());
        let s = scan(fs.as_ref(), ScanMode::FastOnly);
        by_path(&s.entries)["/docs"].fs_meta["inode"]
            .as_u64()
            .unwrap() as u32
    };
    // Zero the first block of /docs (it starts with "." naming the directory itself).
    let block = (0..data.len() / 1024)
        .find(|&b| {
            let d = &data[b * 1024..];
            u32::from_le_bytes(d[0..4].try_into().unwrap()) == docs
                && u16::from_le_bytes(d[4..6].try_into().unwrap()) == 12
                && &d[8..9] == b"."
        })
        .unwrap();
    data[block * 1024..(block + 1) * 1024].fill(0);
    let fs = open(data);
    let s = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(
        s.warnings.iter().any(|w| w.contains("damaged")),
        "{:?}",
        s.warnings
    );
    let readme = manifest()
        .into_iter()
        .find(|e| e.path == "/docs/readme.md")
        .unwrap();
    let found = s
        .entries
        .iter()
        .find(|e| e.source == EntrySource::DeletedOrphan && e.size == readme.size)
        .unwrap();
    assert!(found.path.starts_with("/$Orphans/#"), "{}", found.path);
    assert_eq!(sha(&read_all(fs.as_ref(), found)), readme.sha);
    let leaf = s.entries.iter().find(|e| e.name == "leaf.txt").unwrap();
    // The lost `nested` directory's own `..` entry puts it back under /docs.
    assert!(
        leaf.path.starts_with("/docs/#") && leaf.path.ends_with("/deep/leaf.txt"),
        "{}",
        leaf.path
    );
    assert_eq!(leaf.source, EntrySource::DeletedOrphan);
}

/// Wipes `/photos/sparse.bin`'s inode in the ext4 image and frees its extent-tree
/// leaf, leaving the leaf as orphaned metadata in free space. Returns the leaf block.
fn orphan_sparse_leaf(data: &mut [u8]) -> u64 {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data.to_vec()));
    let fs = fs_ext::ExtFs::open(dev).unwrap();
    let s = scan(open(data.to_vec()).as_ref(), ScanMode::FastOnly);
    let ino = by_path(&s.entries)["/photos/sparse.bin"].fs_meta["inode"]
        .as_u64()
        .unwrap() as u32;
    let inode = fs.view().read_inode(ino).unwrap();
    let m = fs.view().map_inode(&inode);
    assert_eq!(m.meta_blocks.len(), 1, "expected a depth-1 extent tree");
    let leaf = m.meta_blocks[0];
    let (_, blk, off) = fs.inode_location(ino).unwrap();
    let bs = fs.block_size();
    let fdb = u64::from(fs.superblock().first_data_block);
    let bpg = u64::from(fs.superblock().blocks_per_group);
    let g = ((leaf - fdb) / bpg) as usize;
    let bit = (leaf - fdb) % bpg;
    let bitmap_byte = (fs.groups()[g].block_bitmap * bs + bit / 8) as usize;
    let isz = fs.superblock().inode_size() as usize;
    let at = (blk * bs) as usize + off;
    data[at..at + isz].fill(0);
    data[bitmap_byte] &= !(1 << (bit % 8));
    leaf
}

/// When an inode is wiped, a deep scan still rebuilds the file from its orphaned
/// extent-tree leaf found in free space.
#[test]
fn orphaned_extent_leaf_is_rebuilt() {
    need_fixtures!();
    let mut data = image("ext4");
    let leaf = orphan_sparse_leaf(&mut data);
    let fs = open(data);
    let s = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let e = s
        .entries
        .iter()
        .find(|e| e.path == format!("/$Orphans/extent-node-{leaf}"))
        .unwrap_or_else(|| panic!("no entry for extent leaf {leaf}"));
    assert_eq!(e.source, EntrySource::DeletedOrphan);
    let ex = manifest()
        .into_iter()
        .find(|x| x.path == "/photos/sparse.bin")
        .unwrap();
    assert_eq!(e.size, ex.size);
    assert_eq!(sha(&read_all(fs.as_ref(), e)), ex.sha);
    // Its data blocks are still allocated in the bitmap (nothing freed them).
    assert_eq!(e.health, RecoveryHealth::Overwritten);
    // A fast scan does not sweep free space.
    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(!fast
        .entries
        .iter()
        .any(|e| e.name.starts_with("extent-node-")));
}

/// The fused sweep finds the same orphaned metadata as the driver's own sweep.
#[test]
fn fused_sweep_matches_own_sweep() {
    need_fixtures!();
    let mut data = image("ext4");
    let leaf = orphan_sparse_leaf(&mut data);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data));
    let fs = ExtDriver.open(Arc::clone(&dev)).unwrap();
    let own = scan(fs.as_ref(), ScanMode::DeepMetadata);
    // Chunks that do not line up with filesystem blocks.
    let mut sweep = ChunkedSweep::new(dev.as_ref(), vec![3000]);
    let mut log = Vec::new();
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
    assert!(sweep.chunks() > 0);
    // Incremental flushes re-send an entry only when its place or content changed.
    let mut sent: HashMap<u64, PlaceSig> = HashMap::new();
    for e in &log {
        let sig = PlaceSig::of_entry(e);
        assert_ne!(
            sent.insert(e.id, sig),
            Some(sig),
            "{} re-sent unchanged",
            e.path
        );
    }
    let fused = conformance::latest_per_id(log);
    let problems = conformance::check_entries(&fused);
    assert!(problems.is_empty(), "{problems:#?}");
    let node = fused
        .iter()
        .find(|e| e.path == format!("/$Orphans/extent-node-{leaf}"))
        .expect("extent leaf found by the fused sweep");
    let ex = manifest()
        .into_iter()
        .find(|x| x.path == "/photos/sparse.bin")
        .unwrap();
    assert_eq!(sha(&read_all(fs.as_ref(), node)), ex.sha);
    let mut a: Vec<&str> = own.entries.iter().map(|e| e.path.as_str()).collect();
    let mut b: Vec<&str> = fused.iter().map(|e| e.path.as_str()).collect();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
}

/// However the engine chunks the fused sweep, it ends with exactly the entries of the
/// driver's own deep scan, streams conforming events, and a stopped sweep reports
/// `Cancelled` with a subset of them: on the ext4 image (deleted files, a deleted
/// directory tree, journal-only and nameless deletions) and with an orphaned extent
/// leaf only the sweep can find.
#[test]
fn sweep_is_chunk_invariant() {
    need_fixtures!();
    let pristine = image("ext4");
    let mut orphaned = pristine.clone();
    orphan_sparse_leaf(&mut orphaned);
    for (data, include_live) in [(pristine, false), (orphaned, true)] {
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(data));
        let fs = ExtDriver.open(Arc::clone(&dev)).unwrap();
        let check = SweepCheck {
            include_live,
            ..SweepCheck::default()
        };
        conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
    }
}
