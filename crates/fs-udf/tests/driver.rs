//! End-to-end driver tests on synthetic UDF and ISO 9660 images.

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
    BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry, MountedFs,
    ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use common::{
    cs0_8, dstring, fid, file_fe, iso_joliet, iso_rock_ridge, lbn, long_ad, pattern, short_ad, tag,
    ts, udf_standard, Udf, UdfFixture, ISO_MS, PART_START, SS, T_MS,
};
use fs_udf::UdfDriver;

fn udf() -> &'static UdfFixture {
    static F: OnceLock<UdfFixture> = OnceLock::new();
    F.get_or_init(|| udf_standard(0x0201))
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    UdfDriver.open(dev).expect("open")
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
fn probe_udf() {
    for rev in [0x0102u16, 0x0201] {
        let f = udf_standard(rev);
        let p = UdfDriver
            .probe(&MemoryBlockDevice::new(f.image))
            .expect("probe");
        assert_eq!(p.kind, FilesystemKind::Udf);
        assert_eq!(p.confidence, ProbeConfidence::Definite);
        assert_eq!(p.label.as_deref(), Some("BIB Logical"));
        assert_eq!(p.block_size, 2048);
        let want = if rev == 0x0102 { "1.02" } else { "2.01" };
        assert_eq!(p.details["udf_revision"], want);
        assert_eq!(p.details["file_set_identifier"], "BIB FileSet");
        assert_eq!(p.details["iso9660_bridge"], false);
    }
    assert!(conformance::probe_garbage(&UdfDriver).iter().all(|m| !m));
}

#[test]
fn udf_live_tree() {
    let f = udf();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let hello = find(&entries, "/hello.txt", false);
    assert_eq!(read_all(fs.as_ref(), hello), b"Hello, UDF!\n");
    assert_eq!(hello.fs_meta["storage"], "embedded");
    assert_eq!(hello.modified, Some(T_MS));
    let docs = find(&entries, "/docs", false);
    assert_eq!(docs.kind, EntryKind::Directory);
    let notes = find(&entries, "/docs/notes.txt", false);
    assert_eq!(read_all(fs.as_ref(), notes), f.notes);
    assert_eq!(notes.created, Some(T_MS));
    assert!(notes.extents.iter().any(|e| e.phys_offset.is_none()));
    let big = find(&entries, "/docs/big.bin", false);
    assert_eq!(read_all(fs.as_ref(), big), f.big);
    // The two blocks from the allocation extent descriptor are contiguous.
    assert_eq!(big.extents.len(), 2);
    let link = find(&entries, "/docs/link", false);
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"notes.txt");
    let uni = find(&entries, "/日本語.txt", false);
    assert_eq!(read_all(fs.as_ref(), uni), b"unicode");
    assert_eq!(uni.health, RecoveryHealth::Intact);
}

#[test]
fn udf_deleted_fids() {
    let f = udf();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let del = find(&entries, "/docs/deleted.txt", true);
    assert_eq!(del.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), del), pattern(3000, 6));
    assert_eq!(del.health, RecoveryHealth::Intact);
    let old = find(&entries, "/olddir", true);
    assert_eq!(old.kind, EntryKind::Directory);
    let inner = find(&entries, "/olddir/inner.txt", true);
    assert_eq!(inner.parent_id, Some(old.id));
    assert_eq!(read_all(fs.as_ref(), inner), b"inner");
    let partial = find(&entries, "/partial.bin", true);
    assert_eq!(
        partial.health,
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );
    assert_eq!(
        &read_all(fs.as_ref(), partial)[..SS],
        &pattern(2 * SS, 7)[..SS]
    );
    assert!(!entries.iter().any(|e| e.name.starts_with("fe_")));
}

#[test]
fn udf_deep_sweep_and_bitmap() {
    let f = udf();
    let fs = open(f.image.clone());
    let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let orphan = find(&entries, &format!("/$Orphans/fe_0_{}", lbn::ORPHAN), true);
    assert_eq!(read_all(fs.as_ref(), orphan), b"orphaned entry");
    assert_eq!(orphan.source, EntrySource::DeletedOrphan);
    let dir = find(&entries, &format!("/docs/fe_0_{}", lbn::ORPHAN_DIR), true);
    assert_eq!(dir.kind, EntryKind::Directory);
    let kid = find(
        &entries,
        &format!("/docs/fe_0_{}/kid.txt", lbn::ORPHAN_DIR),
        true,
    );
    assert_eq!(read_all(fs.as_ref(), kid), b"kid");
    // Entries recovered through FIDs are not repeated by the sweep.
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.name.contains("deleted.txt"))
            .count(),
        1
    );
    assert!(!entries
        .iter()
        .any(|e| e.name == format!("fe_0_{}", lbn::DELETED)));

    let bm = fs.allocation_bitmap().unwrap().unwrap();
    let at = |l: u32| u64::from(PART_START + l) * SS as u64;
    assert_eq!(
        bm.is_range_allocated(at(lbn::HELLO), SS as u64),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(at(lbn::DELETED), SS as u64),
        RecoveryHealth::Intact
    );
}

#[test]
fn udf_sweep_chunking_does_not_change_results() {
    for image in [udf().image.clone(), common::udf_metadata()] {
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
        let fs = UdfDriver.open(Arc::clone(&dev)).expect("open");
        for include_live in [true, false] {
            let check = SweepCheck {
                include_live,
                ..SweepCheck::default()
            };
            conformance::assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
        }
    }
    // The deep scan uses the engine's sweep instead of reading the partition itself.
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(udf().image.clone()));
    let fs = UdfDriver.open(Arc::clone(&dev)).expect("open");
    let mut sweep = conformance::ChunkedSweep::new(dev.as_ref(), vec![SS * 3 + 5]);
    let out = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
    out.result.expect("scan");
    assert!(sweep.ran());
    find(
        &out.entries,
        &format!("/docs/fe_0_{}/kid.txt", lbn::ORPHAN_DIR),
        true,
    );
}

#[test]
fn udf_reserve_vds_and_backup_anchor() {
    let f = udf();
    let mut img = f.image.clone();
    // Destroy the anchor at 256 and the main VDS.
    img[256 * SS..257 * SS].fill(0);
    img[32 * SS..36 * SS].fill(0);
    let fs = open(img);
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .unwrap();
    assert!(warnings.iter().any(|w| w.contains("reserve")));
    find(&entries, "/docs/notes.txt", false);
    assert_eq!(fs.info().details["anchor_sector"], 815);
}

#[test]
fn udf_250_metadata_partition() {
    let img = common::udf_metadata();
    let p = UdfDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["udf_revision"], "2.50");
    assert_eq!(p.details["partition_maps"][1], "metadata");
    assert_eq!(p.details["file_set_identifier"], "Meta FileSet");
    let fs = open(img);
    let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let f = find(&entries, "/meta.txt", false);
    assert_eq!(f.fs_meta["partition_ref"], 1);
    assert_eq!(read_all(fs.as_ref(), f), pattern(3000, 12));
}

#[test]
fn iso_joliet_names() {
    let f = iso_joliet();
    let p = UdfDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .unwrap();
    assert_eq!(p.kind, FilesystemKind::Iso9660);
    assert_eq!(p.details["names"], "joliet");
    assert_eq!(p.label.as_deref(), Some("Bib Jöliet"));
    let fs = open(f.image);
    let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let hello = find(&entries, "/hello.txt", false);
    assert_eq!(read_all(fs.as_ref(), hello), b"Hello, ISO!\n");
    assert_eq!(hello.modified, Some(ISO_MS));
    let notes = find(&entries, "/docs/ñotes – ü.txt", false);
    assert_eq!(read_all(fs.as_ref(), notes), pattern(5000, 9));
    assert!(fs.allocation_bitmap().unwrap().is_none());
    assert!(entries.iter().all(|e| !e.deleted));
}

#[test]
fn iso_rock_ridge_attributes() {
    let f = iso_rock_ridge();
    let p = UdfDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .unwrap();
    assert_eq!(p.details["names"], "rock_ridge");
    let fs = open(f.image);
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    let readme = find(&entries, "/Read Me (long name).txt", false);
    assert_eq!(read_all(fs.as_ref(), readme), b"rock ridge readme");
    assert_eq!(readme.fs_meta["mode"], 0o100_644);
    assert_eq!(readme.accessed, Some(ISO_MS));
    let big = find(&entries, "/big.bin", false);
    assert_eq!(big.size, (SS + 700) as u64);
    let mut want = pattern(SS, 10);
    want.extend(pattern(700, 11));
    assert_eq!(read_all(fs.as_ref(), big), want);
    assert_eq!(big.fs_meta["extents"], 2);
    let link = find(&entries, "/link", false);
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"../docs/x");
}

/// A directory whose allocation descriptors all repeat one block of deleted FIDs, and
/// a second directory sharing that block: the block is parsed once per scan, so each
/// deleted FID is queued and reported once instead of once per descriptor.
#[test]
fn repeated_directory_extents_are_parsed_once() {
    const DEAD: u32 = 40;
    const FLOOD: u32 = 50;
    const TWIN: u32 = 51;
    const DIRBLK: u32 = 52;
    let mut u = Udf::new("NSR03");
    let mut fsd = vec![0u8; SS];
    fsd[16..28].copy_from_slice(&ts());
    fsd[112..240].copy_from_slice(&dstring("BIB Logical", 128));
    fsd[304..336].copy_from_slice(&dstring("BIB FileSet", 32));
    fsd[400..416].copy_from_slice(&long_ad(SS as u32, 0, lbn::ROOT, 0));
    tag(&mut fsd, 256, 3, lbn::FSD, 512);
    u.write_block(lbn::FSD, &fsd, true);

    // The shared block: parent FID plus deleted FIDs naming never-written ICBs.
    let mut dir = fid(None, 0x0A, lbn::ROOT, SS as u32, DIRBLK);
    for i in 0..DEAD {
        let name = cs0_8(&format!("x{i}"));
        dir.extend(fid(Some(name), 0x04, 300 + i, SS as u32, DIRBLK));
    }
    assert!(dir.len() <= SS);
    u.write_block(DIRBLK, &dir, true);
    let dir_fe = |repeats: u32| {
        let ads: Vec<u8> = (0..repeats)
            .flat_map(|_| short_ad(SS as u32, 0, DIRBLK))
            .collect();
        let mut fe = file_fe(ads, 0, u64::from(repeats) * SS as u64);
        fe.file_type = 4;
        fe
    };
    // As many short_ads as fit in the File Entry.
    let repeats = ((SS - 176) / 8) as u32;
    u.fe(FLOOD, &dir_fe(repeats), true);
    u.fe(TWIN, &dir_fe(1), true);

    let mut root = fid(None, 0x0A, lbn::ROOT, SS as u32, lbn::ROOT_DIR);
    root.extend(fid(
        Some(cs0_8("flood")),
        0x02,
        FLOOD,
        SS as u32,
        lbn::ROOT_DIR,
    ));
    root.extend(fid(
        Some(cs0_8("twin")),
        0x02,
        TWIN,
        SS as u32,
        lbn::ROOT_DIR,
    ));
    u.write_block(lbn::ROOT_DIR, &root, true);
    let mut rfe = file_fe(
        short_ad(root.len() as u32, 0, lbn::ROOT_DIR),
        0,
        root.len() as u64,
    );
    rfe.file_type = 4;
    u.fe(lbn::ROOT, &rfe, true);

    let fs = open(u.finish(0x0201));
    let t = std::time::Instant::now();
    let entries = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
    let dead: Vec<&FsEntry> = entries.iter().filter(|e| e.deleted).collect();
    assert_eq!(dead.len() as u32, DEAD, "one entry per deleted FID");
    let paths: std::collections::HashSet<&str> = dead.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths.len(), dead.len());
    assert!(dead.iter().all(|e| e.path.starts_with("/flood/x")));
    for p in ["/flood", "/twin"] {
        find(&entries, p, false);
    }
}
