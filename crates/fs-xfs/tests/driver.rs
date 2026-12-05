//! End-to-end driver tests on synthetic v4 and v5 images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use bib_fs::{
    conformance, BibFsError, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FsEntry,
    MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, ORPHAN_DIR,
};
use bib_io::MemoryBlockDevice;
use common::{standard, Fixture, Ver, BS};
use fs_xfs::XfsDriver;

fn fixture(ver: Ver) -> &'static Fixture {
    static V4: OnceLock<Fixture> = OnceLock::new();
    static V5: OnceLock<Fixture> = OnceLock::new();
    match ver {
        Ver::V4 => V4.get_or_init(|| standard(Ver::V4)),
        Ver::V5 => V5.get_or_init(|| standard(Ver::V5)),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    XfsDriver.open(dev).expect("open")
}

fn scan_with(fs: &dyn MountedFs, opts: &ScanOptions) -> (Vec<FsEntry>, Vec<String>) {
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
    scan_with(fs, &ScanOptions::new(mode)).0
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
            let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
            panic!("{path} (deleted={deleted}) not found in {paths:#?}")
        })
}

#[test]
fn probe_reports_geometry() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let p = XfsDriver
            .probe(&MemoryBlockDevice::new(f.image.clone()))
            .expect("probe");
        let want = if ver == Ver::V5 {
            ProbeConfidence::Definite
        } else {
            ProbeConfidence::High
        };
        assert_eq!(p.confidence, want, "{ver:?}");
        assert_eq!(p.label.as_deref(), Some("bibxfs"));
        assert_eq!(p.block_size, BS);
        assert_eq!(p.total_bytes, f.image.len() as u64);
        assert_eq!(
            p.uuid.as_deref(),
            Some("4272696e-6749-7442-6163-6b2d58465321")
        );
        assert_eq!(p.details["version"], if ver == Ver::V5 { 5 } else { 4 });
        assert_eq!(p.details["superblock"], "primary");
    }
}

#[test]
fn live_tree_and_content() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        for (path, data) in &f.live {
            let e = find(&entries, path, false);
            assert_eq!(e.source, EntrySource::Live);
            assert_eq!(e.health, RecoveryHealth::Intact);
            assert_eq!(e.size, data.len() as u64, "{ver:?} {path}");
            assert_eq!(&read_all(fs.as_ref(), e), data, "{ver:?} {path}");
            assert!(e.modified.is_some() && e.accessed.is_some());
        }
        for d in &f.live_dirs {
            assert_eq!(find(&entries, d, false).kind, EntryKind::Directory);
        }
        let link = find(&entries, "/docs/link", false);
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(
            find(&entries, "/docs/longlink", false).kind,
            EntryKind::Symlink
        );
        // 2024-01-02T03:04:05.123Z
        let hello = find(&entries, "/hello.txt", false);
        assert_eq!(hello.modified, Some(1_704_164_645_123));
        assert_eq!(hello.created.is_some(), ver == Ver::V5);
        let big = find(&entries, "/docs/big.bin", false);
        assert_eq!(big.extents.len(), 30);
        assert_eq!(big.fs_meta["format"], "btree");
        let sparse = find(&entries, "/docs/sparse.dat", false);
        assert!(sparse.extents.iter().any(|x| x.phys_offset.is_none()));
        assert_eq!(sparse.fs_meta["unwritten_extents"], 1);
        // Nested shortform directories have proper parents.
        let inner = find(&entries, "/sub/inner", false);
        let deep = find(&entries, "/sub/inner/deep.txt", false);
        assert_eq!(deep.parent_id, Some(inner.id));
        assert_eq!(find(&entries, "/hello.txt", false).parent_id, None);
        // Directory in AG 1 has an AG-1 inode number.
        assert_eq!(find(&entries, "/many", false).fs_meta["ag"], 1);
        let live_count = entries.iter().filter(|e| !e.deleted).count();
        assert_eq!(live_count, f.live.len() + f.live_dirs.len(), "{ver:?}");
        assert!(fs.history_points().unwrap().is_empty());
    }
}

#[test]
fn deleted_files_and_health() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        for (path, data) in &f.deleted {
            let e = find(&entries, path, true);
            assert_eq!(e.kind, EntryKind::File, "{ver:?} {path}");
            // Freed inodes lose their size: content is block-rounded.
            assert_eq!(
                e.size,
                (data.len() as u64).div_ceil(u64::from(BS)) * u64::from(BS)
            );
            if !path.ends_with("gone.txt") && !path.ends_with("deleted_b.bin") {
                let got = read_all(fs.as_ref(), e);
                assert_eq!(&got[..data.len()], &data[..], "{ver:?} {path}");
                assert_eq!(e.health, RecoveryHealth::Intact, "{ver:?} {path}");
            }
        }
        let a = find(&entries, "/docs/deleted_a.txt", true);
        assert_eq!(a.source, EntrySource::DeletedFast);
        assert_eq!(a.id, f.ino["deleted_a"]);
        assert_eq!(a.parent_id, Some(f.ino["docs"]));
        assert_eq!(a.extents[0].phys_offset, Some(f.deleted_a_extent));
        assert!(a.modified.is_some());
        let b = find(&entries, "/docs/deleted_b.bin", true);
        assert_eq!(b.health, RecoveryHealth::Partial { intact_ratio: 0.5 });
        let b_data = &f.deleted["/docs/deleted_b.bin"];
        let got = read_all(fs.as_ref(), b);
        assert_eq!(&got[2 * BS as usize..], &b_data[2 * BS as usize..]);
        let gone = find(&entries, "/many/gone.txt", true);
        assert_eq!(gone.health, RecoveryHealth::Overwritten);
        assert_eq!(gone.id, f.ino["gone"]);
        // The deleted directory is rebuilt under its live parent.
        let olddir = find(&entries, "/docs/olddir", true);
        assert_eq!(olddir.kind, EntryKind::Directory);
        let c1 = find(&entries, "/docs/olddir/child1.txt", true);
        assert_eq!(c1.parent_id, Some(olddir.id));
        // The detached directory lives under /$Orphans.
        let lost_path = format!("{ORPHAN_DIR}/dir-{}", f.ino["lost"]);
        let lost = find(&entries, &lost_path, true);
        assert_eq!(lost.kind, EntryKind::Directory);
        assert_eq!(lost.parent_id, None);
        assert_eq!(lost.source, EntrySource::DeletedOrphan);
        let child = find(&entries, &format!("{lost_path}/orphan_child.txt"), true);
        assert_eq!(child.parent_id, Some(lost.id));
        // Unreachable allocated inodes need a deep scan.
        let unreach = format!("{ORPHAN_DIR}/inode-{}", f.ino["unreachable"]);
        assert!(!entries.iter().any(|e| e.path == unreach));
    }
}

#[test]
fn deep_scan_finds_unreachable_inodes() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let fs = open(f.image.clone());
        let fast = scan(fs.as_ref(), ScanMode::FastOnly);
        for mode in [ScanMode::DeepMetadata, ScanMode::FullWithCarve] {
            let entries = scan(fs.as_ref(), mode);
            let unreach = format!("{ORPHAN_DIR}/inode-{}", f.ino["unreachable"]);
            let e = find(&entries, &unreach, true);
            assert_eq!(e.source, EntrySource::DeletedOrphan);
            assert_eq!(e.health, RecoveryHealth::Intact);
            assert_eq!(read_all(fs.as_ref(), e), b"unreachable but allocated\n");
            // Everything the fast scan found is still there.
            for x in &fast {
                assert!(
                    entries.iter().any(|y| y.id == x.id && y.path == x.path),
                    "{}",
                    x.path
                );
            }
        }
    }
}

#[test]
fn allocation_bitmap_matches_free_space() {
    let f = fixture(Ver::V5);
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().expect("bitmap");
    assert_eq!(bm.block_size(), BS);
    assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
    assert_eq!(
        bm.is_range_allocated(f.deleted_a_extent, 2 * u64::from(BS)),
        RecoveryHealth::Intact
    );
}

#[test]
fn secondary_superblock_fallback() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        // 1. Primary superblock wiped (quick format): AG 1's copy is used.
        let mut img = f.image.clone();
        img[..512].fill(0);
        let p = XfsDriver
            .probe(&MemoryBlockDevice::new(img.clone()))
            .unwrap();
        assert_eq!(p.confidence, ProbeConfidence::Medium);
        assert_eq!(p.details["superblock"], "secondary AG 1");
        let fs = open(img);
        let (entries, warnings) = scan_with(fs.as_ref(), &ScanOptions::default());
        assert!(warnings.iter().any(|w| w.contains("primary superblock")));
        for path in f.live.keys() {
            find(&entries, path, false);
        }
        find(&entries, "/docs/deleted_a.txt", true);

        // 2. The whole start of AG 0 wiped (superblock, AGF, AGI, btree roots).
        let mut img = f.image.clone();
        img[..8 * BS as usize].fill(0);
        assert!(XfsDriver
            .probe(&MemoryBlockDevice::new(img.clone()))
            .is_some());
        let fs = open(img);
        let (entries, _) = scan_with(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));
        for path in f.live.keys() {
            find(&entries, path, false);
        }
        find(&entries, "/many/gone.txt", true);
    }
    // 3. v5: primary fails its checksum.
    let mut img = fixture(Ver::V5).image.clone();
    img[0x90] ^= 0xFF;
    let p = XfsDriver.probe(&MemoryBlockDevice::new(img)).unwrap();
    assert_eq!(p.details["superblock"], "secondary AG 1");
    assert_eq!(
        p.details["primary_superblock_problem"],
        "primary superblock checksum mismatch"
    );
}

#[test]
fn deleted_only_scan_emits_needed_parents() {
    let f = fixture(Ver::V5);
    let fs = open(f.image.clone());
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.include_live = false;
    let (entries, _) = scan_with(fs.as_ref(), &opts);
    find(&entries, "/docs/deleted_a.txt", true);
    find(&entries, "/many/gone.txt", true);
    // Live parents are emitted, other live entries are not.
    find(&entries, "/docs", false);
    assert!(!entries.iter().any(|e| e.path == "/hello.txt"));
    assert!(!entries.iter().any(|e| e.path == "/sub/inner/deep.txt"));
}

#[test]
fn cancellation_and_history() {
    let f = fixture(Ver::V5);
    let fs = open(f.image.clone());
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    let r = fs.scan(&opts, &mut |_| {});
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
    let opts = ScanOptions {
        history_id: Some("nope".into()),
        ..ScanOptions::default()
    };
    assert!(fs.scan(&opts, &mut |_| {}).is_err());
}

#[test]
fn reads_at_offsets() {
    let f = fixture(Ver::V5);
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let e = find(&entries, "/docs/big.bin", false);
    let data = &f.live["/docs/big.bin"];
    let mut buf = vec![0u8; 5000];
    let n = fs.read_entry_at(e, 4000, &mut buf).unwrap();
    assert_eq!(&buf[..n], &data[4000..9000]);
    assert_eq!(fs.read_entry_at(e, e.size, &mut buf).unwrap(), 0);
    assert_eq!(fs.read_entry_at(e, u64::MAX, &mut buf).unwrap(), 0);
    let link = find(&entries, "/docs/link", false);
    let n = fs.read_entry_at(link, 3, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"ort.txt");
    let mut raw = [0u8; 4];
    assert_eq!(fs.read_raw_bytes(0, &mut raw).unwrap(), 4);
    assert_eq!(&raw, b"XFSB");
    assert_eq!(fs.read_raw_bytes(u64::MAX, &mut raw).unwrap(), 0);
}

#[test]
fn garbage_is_not_xfs() {
    let r = conformance::probe_garbage(&XfsDriver);
    assert!(r.iter().all(|&x| !x));
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(vec![0u8; 1 << 20]));
    assert!(XfsDriver.open(dev).is_err());
}

#[test]
fn realtime_inodes_have_no_data_device_extents() {
    let f = fixture(Ver::V4);
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let ino = find(&entries, "/hello.txt", false).fs_meta["inode"]
        .as_u64()
        .unwrap();
    drop(fs);
    // di_flags (be16 at 0x5A of the inode core) |= XFS_DIFLAG_REALTIME.
    let off = common::Builder::new(Ver::V4).ino_off(ino) + 0x5A;
    let mut img = f.image.clone();
    img[off + 1] |= 0x01;
    let fs = open(img);
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let e = find(&entries, "/hello.txt", false);
    assert_eq!(e.fs_meta["realtime"], true);
    assert!(e.extents.is_empty());
    assert_eq!(e.health, RecoveryHealth::Unknown);
    let mut buf = [0u8; 64];
    let err = fs.read_entry_at(e, 0, &mut buf).unwrap_err();
    assert_eq!(err.code(), "unsupported", "{err}");
}

#[test]
fn absurd_superblock_geometry_never_panics() {
    let f = fixture(Ver::V4);
    let mut img = f.image.clone();
    // agcount = u32::MAX, agblocks = u32::MAX, dblocks = u64::MAX.
    img[0x54..0x58].copy_from_slice(&u32::MAX.to_be_bytes());
    img[0x58..0x5C].copy_from_slice(&u32::MAX.to_be_bytes());
    img[0x08..0x10].copy_from_slice(&u64::MAX.to_be_bytes());
    let dev = MemoryBlockDevice::new(img.clone());
    let _ = XfsDriver.probe(&dev);
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
    let _ = XfsDriver.open(dev);

    // Geometry helpers on a parsed superblock whose fields are then made absurd.
    let mut sb = fs_xfs::Superblock::parse(&f.image[..512]).unwrap();
    sb.agblocks = u32::MAX;
    sb.blocksize = u32::MAX;
    sb.agcount = u32::MAX;
    sb.dblocks = u64::MAX;
    sb.agblklog = 200;
    sb.inopblog = 200;
    assert_eq!(sb.ag_offset(u32::MAX), u64::MAX);
    assert_eq!(sb.agb_offset(u32::MAX - 1, 5), None);
    let _ = sb.ag_length(u32::MAX);
    let _ = sb.split_fsb(u64::MAX);
    let _ = sb.fsb_offset(u64::MAX);
    let _ = sb.split_ino(u64::MAX);
    let _ = sb.make_ino(u32::MAX, 1);
    let _ = sb.inode_offset(u64::MAX);
}

/// Feeds the device to a fused-sweep observer in chunks that do not line up with
/// filesystem blocks.
struct ChunkSweep {
    dev: Arc<dyn BlockDevice>,
    chunk: usize,
    chunks: usize,
}

impl bib_fs::BlockSweep for ChunkSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, BibFsError> {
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
fn fused_sweep_matches_own_sweep() {
    for ver in [Ver::V4, Ver::V5] {
        let f = fixture(ver);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
        let fs = XfsDriver.open(Arc::clone(&dev)).unwrap();
        let own = scan(fs.as_ref(), ScanMode::FullWithCarve);
        let mut sweep = ChunkSweep {
            dev,
            chunk: 3 * BS as usize + 100,
            chunks: 0,
        };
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
        assert!(sweep.chunks > 0);
        let mut last = std::collections::HashMap::new();
        for e in log {
            last.insert(e.id, e);
        }
        let fused: Vec<FsEntry> = last.into_values().collect();
        let problems = conformance::check_entries(&fused);
        assert!(problems.is_empty(), "{problems:#?}");
        let mut a: Vec<(&str, bool)> = own.iter().map(|e| (e.path.as_str(), e.deleted)).collect();
        let mut b: Vec<(&str, bool)> = fused.iter().map(|e| (e.path.as_str(), e.deleted)).collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b, "{ver:?}");
        let unreach = format!("{ORPHAN_DIR}/inode-{}", f.ino["unreachable"]);
        assert!(fused.iter().any(|e| e.path == unreach));
    }
}
