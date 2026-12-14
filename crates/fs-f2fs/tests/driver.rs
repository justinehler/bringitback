//! End-to-end driver tests on a synthetic two-checkpoint F2FS image.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::{Arc, OnceLock};

use bib_fs::{
    conformance, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry,
    HistoryKind, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use common::{
    d, dead, pattern, standard, Builder, Commit, Fixture, InodeSpec, BS, ROOT, S_IFDIR, T0,
};
use fs_f2fs::F2fsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(standard)
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    F2fsDriver.open(dev).expect("open")
}

fn scan_opts(fs: &dyn MountedFs, opts: &ScanOptions) -> (Vec<FsEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    (entries, warnings)
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    scan_opts(fs, &ScanOptions::new(mode)).0
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size as usize + 7];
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
fn probe_reports_geometry() {
    let f = fixture();
    let p = F2fsDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .expect("probe");
    assert_eq!(p.kind, FilesystemKind::F2fs);
    assert_eq!(p.confidence, ProbeConfidence::Definite);
    assert_eq!(p.label.as_deref(), Some("bibf2fs"));
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.total_bytes, f.image.len() as u64);
    assert_eq!(p.details["checkpoint_version"], 2);
    assert_eq!(p.details["superblock"], "primary");
    assert!(conformance::probe_garbage(&F2fsDriver).iter().all(|m| !m));
}

#[test]
fn live_tree_and_content() {
    let f = fixture();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    for (path, data) in &f.live {
        let e = find(&entries, path, false);
        assert_eq!(e.source, EntrySource::Live);
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(e.size, data.len() as u64, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{path}");
        assert_eq!(e.modified, Some(1_704_164_645_123));
        assert_eq!(e.accessed, Some(1_704_164_645_500));
    }
    assert_eq!(find(&entries, "/docs", false).kind, EntryKind::Directory);
    let link = find(&entries, "/docs/link", false);
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"notes.txt");
    assert_eq!(link.fs_meta["symlink_target"], "notes.txt");

    // Sparse file through a direct node and an indirect → direct chain.
    let big = find(&entries, "/big.bin", false);
    assert_eq!(big.size, 3000 * BS as u64);
    let mut buf = vec![0u8; BS];
    for (idx, seed) in [(0u64, 10u8), (925, 11), (2960, 12)] {
        fs.read_entry_at(big, idx * BS as u64, &mut buf).unwrap();
        assert_eq!(buf, pattern(BS, seed), "block {idx}");
    }
    fs.read_entry_at(big, 5 * BS as u64, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0));
    assert_eq!(big.extents.len(), 3);
    // No deleted entries are live, and nothing deleted shows up as live.
    assert!(entries.iter().all(|e| e.path != "/old.txt" || e.deleted));
}

#[test]
fn deleted_dentries_recovered_from_older_checkpoint() {
    let f = fixture();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);

    let old = find(&entries, "/old.txt", true);
    assert_eq!(old.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), old), pattern(5000, 30));
    assert_eq!(old.health, RecoveryHealth::Intact);
    assert_eq!(old.fs_meta["inode_found_in"], "older checkpoint");

    let gone = find(&entries, "/docs/gone.txt", true);
    assert_eq!(gone.size, 6000);
    // Its second block was reused by new.txt.
    assert_eq!(gone.health, RecoveryHealth::Partial { intact_ratio: 0.5 });
    assert_eq!(&read_all(fs.as_ref(), gone)[..BS], &pattern(6000, 20)[..BS]);

    let sub = find(&entries, "/docs/sub", true);
    assert_eq!(sub.kind, EntryKind::Directory);
    let inner = find(&entries, "/docs/sub/inner.txt", true);
    assert_eq!(inner.parent_id, Some(sub.id));
    assert_eq!(read_all(fs.as_ref(), inner), b"inner");

    // include_live = false keeps only deleted entries and their live parents.
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.include_live = false;
    let (only, _) = scan_opts(fs.as_ref(), &opts);
    assert!(only
        .iter()
        .all(|e| e.deleted || e.kind == EntryKind::Directory));
    assert!(only.iter().any(|e| e.path == "/docs" && !e.deleted));
    assert!(!only.iter().any(|e| e.path == "/hello.txt"));
}

#[test]
fn deep_scan_finds_orphans_and_swept_inodes() {
    let f = fixture();
    let fs = open(f.image.clone());
    let mut history = Vec::new();
    let mut entries = Vec::new();
    fs.scan(
        &ScanOptions::new(ScanMode::DeepMetadata),
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => entries.extend(b),
            ScanEvent::HistoryPoints(h) => history.extend(h),
            _ => {}
        },
    )
    .unwrap();
    assert!(conformance::check_entries(&entries).is_empty());
    assert_eq!(history.len(), 1);

    let tmp = find(&entries, "/tmpfile", true);
    assert_eq!(tmp.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), tmp), b"temporary data");
    assert_eq!(tmp.fs_meta["found_by"], "orphan list");

    let lost = find(&entries, "/$Orphans/lost.dat", true);
    assert_eq!(read_all(fs.as_ref(), lost), b"lost and found");

    let swept = find(&entries, "/docs/swept.txt", true);
    assert_eq!(swept.fs_meta["found_by"], "node sweep");
    assert_eq!(read_all(fs.as_ref(), swept), b"swept from a node segment");
    assert_eq!(swept.health, RecoveryHealth::Intact);
    // Stale copies of the root inode are not recovered entries.
    assert!(!entries.iter().any(|e| e.name == "inode_3"));

    // Files recovered through their dentries are not duplicated by the checkpoint diff.
    assert_eq!(entries.iter().filter(|e| e.name == "old.txt").count(), 1);
}

#[test]
fn older_checkpoint_history_point() {
    let f = fixture();
    let fs = open(f.image.clone());
    let hp = fs.history_points().unwrap();
    assert_eq!(hp.len(), 1);
    assert_eq!(hp[0].kind, HistoryKind::Checkpoint);
    assert_eq!(hp[0].id, "cp:1");
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.history_id = Some(hp[0].id.clone());
    let (entries, _) = scan_opts(fs.as_ref(), &opts);
    let old = find(&entries, "/old.txt", true);
    assert_eq!(old.source, EntrySource::DeletedCheckpoint);
    assert_eq!(read_all(fs.as_ref(), old), pattern(5000, 30));
    let sub = find(&entries, "/docs/sub", true);
    assert_eq!(sub.source, EntrySource::DeletedCheckpoint);
    find(&entries, "/docs/sub/inner.txt", true);
    let hello = find(&entries, "/hello.txt", false);
    assert_eq!(hello.source, EntrySource::Live);
    assert!(!entries.iter().any(|e| e.name == "new.txt"));

    opts.history_id = Some("cp:99".into());
    assert!(fs.scan(&opts, &mut |_| {}).is_err());
}

#[test]
fn bitmap_reflects_sit() {
    let f = fixture();
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(bm.block_size(), 4096);
    // Metadata area is in use; a freed block of old.txt is free; the reused block is not.
    assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
    let reused = u64::from(f.gone_blocks[1]) * 4096;
    assert_eq!(
        bm.is_range_allocated(reused, 4096),
        RecoveryHealth::Overwritten
    );
    let freed = u64::from(f.gone_blocks[0]) * 4096;
    assert_eq!(bm.is_range_allocated(freed, 4096), RecoveryHealth::Intact);
}

#[test]
fn falls_back_to_backup_superblock_and_older_pack() {
    let f = fixture();
    let mut img = f.image.clone();
    // Corrupt the primary superblock.
    img[1024] ^= 0xFF;
    // Tear the newest checkpoint pack (pack 2: footer mismatch).
    let pack2 = (common::CP_ADDR + common::BPS) as usize * BS;
    img[pack2 + 100] ^= 0x55;
    let p = F2fsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["superblock"], "backup");
    assert_eq!(p.details["checkpoint_version"], 1);
    let fs = open(img);
    let (entries, warnings) = scan_opts(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(warnings.iter().any(|w| w.contains("pack 2")));
    // As of checkpoint 1, old.txt is live again.
    let old = find(&entries, "/old.txt", false);
    assert_eq!(read_all(fs.as_ref(), old), pattern(5000, 30));
}

#[test]
fn compressed_and_encrypted_inodes_are_not_intact_raw_bytes() {
    let f = fixture();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let block_of = |path: &str| {
        find(&entries, path, false).fs_meta["node_block"]
            .as_u64()
            .unwrap() as usize
    };
    let notes = block_of("/docs/notes.txt");
    let big = block_of("/big.bin");
    drop(fs);

    let mut img = f.image.clone();
    // i_flags lives at offset 80 of the inode block.
    img[notes * BS + 80..notes * BS + 84].copy_from_slice(&0x0000_0004u32.to_le_bytes());
    img[big * BS + 80..big * BS + 84].copy_from_slice(&0x0000_0800u32.to_le_bytes());
    let fs = open(img);
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);

    let comp = find(&entries, "/docs/notes.txt", false);
    assert_eq!(comp.fs_meta["compressed"], true);
    assert_eq!(comp.health, RecoveryHealth::Unknown);
    assert!(comp.extents.is_empty());
    let mut buf = vec![0u8; BS];
    let err = fs.read_entry_at(comp, 0, &mut buf).unwrap_err();
    assert_eq!(err.code(), "unsupported", "{err}");

    let enc = find(&entries, "/big.bin", false);
    assert_eq!(enc.fs_meta["encrypted"], true);
    assert_eq!(enc.health, RecoveryHealth::Unknown);
    assert!(enc.extents.is_empty());
    let err = fs.read_entry_at(enc, 0, &mut buf).unwrap_err();
    assert_eq!(err.code(), "locked", "{err}");

    // Unflagged files are unaffected.
    let hello = find(&entries, "/hello.txt", false);
    assert_eq!(hello.health, RecoveryHealth::Intact);
}

/// A directory whose every address slot points at the same dentry block of dead
/// dentries, and a second directory sharing that block: the block is parsed once per
/// scan, so the deleted names appear once instead of once per pointer.
#[test]
fn repeated_dentry_block_pointers_are_parsed_once() {
    const DEAD: u32 = 200;
    const FLOOD: u32 = 4;
    const TWIN: u32 = 5;
    let mut b = Builder::new();
    let names: Vec<common::D> = (0..DEAD)
        .map(|i| dead(Box::leak(format!("x{i}").into_boxed_str()), 1000 + i, 1))
        .collect();
    let blk = b.dentry_block(FLOOD, ROOT, &names);
    let spec = |name, pino| InodeSpec {
        mode: S_IFDIR,
        size: 923 * BS as u64,
        name,
        pino,
        links: 2,
        generation: 1,
        mtime: T0,
        addrs: (0..923).map(|i| (i, blk)).collect(),
        ..InodeSpec::default()
    };
    b.inode(FLOOD, &spec("flood", ROOT));
    b.inode(TWIN, &spec("twin", ROOT));
    let r = b.dentry_block(ROOT, ROOT, &[d("flood", FLOOD, 2), d("twin", TWIN, 2)]);
    b.inode(
        ROOT,
        &InodeSpec {
            mode: S_IFDIR,
            size: BS as u64,
            links: 2,
            generation: 1,
            mtime: T0,
            addrs: vec![(0, r)],
            ..InodeSpec::default()
        },
    );
    b.commit(&Commit::default());
    let fs = open(b.finish());
    let t = std::time::Instant::now();
    let (entries, _) = scan_opts(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
    let dead: Vec<&FsEntry> = entries.iter().filter(|e| e.deleted).collect();
    assert_eq!(dead.len() as u32, DEAD, "one entry per dead dentry");
    let paths: std::collections::HashSet<&str> = dead.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths.len(), dead.len());
    assert!(dead.iter().all(|e| e.path.starts_with("/flood/x")));
    // Both directories are still listed.
    for p in ["/flood", "/twin"] {
        assert!(entries.iter().any(|e| e.path == p && !e.deleted), "{p}");
    }
}
