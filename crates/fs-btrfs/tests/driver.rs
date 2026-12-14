//! End-to-end tests of the Btrfs driver on deterministic synthetic images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use bib_fs::{
    conformance, BibFsError, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FsEntry,
    HistoryKind, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use common::{standard, Fixture, Image, DATA_LOGICAL, DATA_PHYS, META_PHYS};
use fs_btrfs::checksum::CsumType;
use fs_btrfs::BtrfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| standard(CsumType::Crc32c))
}

fn device(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn open(img: Vec<u8>) -> Box<dyn MountedFs> {
    BtrfsDriver.open(device(img)).expect("open")
}

struct Scan {
    entries: Vec<FsEntry>,
    warnings: Vec<String>,
    history_events: usize,
    batches: usize,
}

fn scan(fs: &dyn MountedFs, opts: &ScanOptions) -> Result<Scan, BibFsError> {
    let mut s = Scan {
        entries: Vec::new(),
        warnings: Vec::new(),
        history_events: 0,
        batches: 0,
    };
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            s.batches += 1;
            s.entries.extend(b)
        }
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(_) => s.history_events += 1,
        _ => {}
    })?;
    // Parents are always emitted before their children.
    let mut seen = std::collections::HashSet::new();
    for e in &s.entries {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} emitted before its parent", e.path);
        }
        seen.insert(e.id);
    }
    Ok(s)
}

fn by_path(entries: &[FsEntry]) -> HashMap<&str, &FsEntry> {
    entries.iter().map(|e| (e.path.as_str(), e)).collect()
}

/// Reads an entry in odd-sized chunks to exercise offsets.
fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 7777];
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

fn assert_conforms(entries: &[FsEntry]) {
    let problems = conformance::check_entries(entries);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn probe_and_info() {
    let f = fixture();
    let dev = device(f.image.clone());
    let p = BtrfsDriver.probe(dev.as_ref()).expect("probe");
    assert_eq!(p.confidence, ProbeConfidence::Definite);
    assert_eq!(p.label.as_deref(), Some("synthetic"));
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.details["checksum_type"], "crc32c");
    let mut fs = BtrfsDriver.open(dev).unwrap();
    let info = fs.info();
    assert_eq!(info.details["generation"], f.current_gen);
    assert_eq!(info.details["chunks"], 3);
    assert!(fs.unlock(&Default::default()).is_ok());
    conformance::probe_garbage(&BtrfsDriver);
}

#[test]
fn live_tree_with_nested_dirs_inline_extents_and_compression() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly)).unwrap();
    assert_conforms(&s.entries);
    assert_eq!(s.history_events, 0);
    assert!(s
        .entries
        .iter()
        .all(|e| !e.deleted && e.source == EntrySource::Live));
    let m = by_path(&s.entries);
    for d in &f.dirs {
        assert_eq!(
            m.get(d.as_str()).map(|e| e.kind),
            Some(EntryKind::Directory),
            "{d}"
        );
    }
    let files: Vec<&str> = s
        .entries
        .iter()
        .filter(|e| e.kind != EntryKind::Directory)
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(files.len(), f.live.len(), "{files:?}");
    for (path, content) in &f.live {
        let e = m
            .get(path.as_str())
            .unwrap_or_else(|| panic!("{path} missing"));
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(&read_all(fs.as_ref(), e), content, "{path}");
    }
    // Snapshots are history, not part of the live namespace.
    assert!(!m.contains_key("/snap"));
    // The /home subvolume is a directory hanging off the top level.
    let home = m["/home"];
    assert_eq!(home.parent_id, None);
    assert_eq!(home.fs_meta["tree_id"], 258);
    assert_eq!(m["/home/user"].parent_id, Some(home.id));
    // Compression and layout metadata.
    assert_eq!(m["/docs/zlib.txt"].fs_meta["compression"][0], "zlib");
    assert_eq!(m["/docs/zstd.txt"].fs_meta["compression"][0], "zstd");
    assert_eq!(m["/docs/lzo.txt"].fs_meta["compression"][0], "lzo");
    assert_eq!(m["/link"].kind, EntryKind::Symlink);
    let big = m["/docs/big.bin"];
    assert!(big.extents.len() >= 4);
    assert!(big.extents.iter().all(|x| x.phys_offset.is_some()));
    let sparse = m["/docs/sparse.bin"];
    assert!(sparse.extents.iter().any(|x| x.phys_offset.is_none()));
    // UTC milliseconds.
    assert_eq!(m["/docs"].created, Some(common::BASE_TIME * 1000 + 120_000));
    assert_eq!(
        m["/docs/readme.txt"].modified,
        Some(common::BASE_TIME * 1000 + 120_003)
    );
    // Reads past the end and on directories.
    let mut buf = [0u8; 16];
    assert_eq!(
        fs.read_entry_at(m["/docs/readme.txt"], 1000, &mut buf)
            .unwrap(),
        0
    );
    assert!(fs.read_entry_at(m["/docs"], 0, &mut buf).is_err());
}

fn is_corrupt<T: std::fmt::Debug>(r: Result<T, BibFsError>) -> bool {
    matches!(r, Err(BibFsError::Corrupt(_)))
}

/// Damaged compressed extents are `Corrupt` read errors, never runs of zeros returned
/// as `Ok`, and an undecodable extent is never cached.
#[test]
fn corrupt_compressed_extents_are_errors_not_zeros() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly)).unwrap();
    let m = by_path(&s.entries);
    let mut buf = vec![0u8; 100];
    for path in ["/docs/zlib.txt", "/docs/zstd.txt", "/docs/lzo.txt"] {
        let e = m[path];
        let first = &e.fs_meta["decode"][0];
        assert_eq!(first[0], "r", "{path}");
        let db = first[2].as_u64().unwrap();
        let dnb = first[3].as_u64().unwrap() as usize;
        let phys = Image::phys_of(db)[0] as usize;

        // The whole extent wiped on disk (TRIM, overwritten, bad copy).
        let mut img = f.image.clone();
        img[phys..phys + dnb].fill(0);
        let bad = open(img);
        let bs = scan(bad.as_ref(), &ScanOptions::new(ScanMode::FastOnly)).unwrap();
        let bm = by_path(&bs.entries);
        assert!(
            is_corrupt(bad.read_entry_at(bm[path], 0, &mut buf)),
            "{path}: zeroed extent"
        );
        // Other files on the same volume still read.
        assert_eq!(
            read_all(bad.as_ref(), bm["/docs/big.bin"]),
            f.live["/docs/big.bin"]
        );

        // A stream cut short (disk length shorter than the compressed data).
        let mut cut = e.clone();
        cut.fs_meta["decode"][0][3] = serde_json::json!(64);
        assert!(
            is_corrupt(fs.read_entry_at(&cut, 0, &mut buf)),
            "{path}: truncated stream"
        );

        // A visible window reaching past what the extent decodes to.
        let mut short = e.clone();
        let ram = first[6].as_u64().unwrap();
        short.fs_meta["decode"][0][4] = serde_json::json!(ram - 10);
        assert!(
            is_corrupt(fs.read_entry_at(&short, 0, &mut buf)),
            "{path}: window past decoded data"
        );
        // The intact extent still decodes on the same mount.
        assert_eq!(read_all(fs.as_ref(), e), f.live[path]);
    }

    // LZO: the rest of the extent zeroed after the first segment. The first sector
    // still decodes, but the extent is damaged: a window inside the salvageable
    // prefix fails too, on every attempt (the partial decode is not cached).
    let e = m["/docs/lzo.txt"];
    let first = &e.fs_meta["decode"][0];
    let db = first[2].as_u64().unwrap();
    let dnb = first[3].as_u64().unwrap() as usize;
    let phys = Image::phys_of(db)[0] as usize;
    let mut img = f.image.clone();
    let seg = u32::from_le_bytes(img[phys + 4..phys + 8].try_into().unwrap()) as usize;
    img[phys + 8 + seg..phys + dnb].fill(0);
    let bad = open(img);
    let bs = scan(bad.as_ref(), &ScanOptions::new(ScanMode::FastOnly)).unwrap();
    let le = by_path(&bs.entries)["/docs/lzo.txt"].clone();
    for _ in 0..2 {
        assert!(is_corrupt(bad.read_entry_at(&le, 0, &mut buf)));
    }

    // Inline compressed extent with a damaged payload.
    let mut inline = m["/docs/inline-zlib.txt"].clone();
    let hex = inline.fs_meta["decode"][0][4].as_str().unwrap().to_string();
    inline.fs_meta["decode"][0][4] = serde_json::json!(hex[..hex.len() / 4 * 2]);
    assert!(is_corrupt(fs.read_entry_at(&inline, 0, &mut buf)));
    let mut zeroed = m["/docs/inline-zlib.txt"].clone();
    zeroed.fs_meta["decode"][0][4] = serde_json::json!("00".repeat(hex.len() / 2));
    assert!(is_corrupt(fs.read_entry_at(&zeroed, 0, &mut buf)));
}

#[test]
fn deep_scan_recovers_deleted_files_from_all_tiers() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata)).unwrap();
    assert_conforms(&s.entries);
    assert_eq!(s.history_events, 1);
    let m = by_path(&s.entries);
    for path in f.deleted.keys() {
        let e = m.get(path.as_str()).unwrap_or_else(|| {
            let mut all: Vec<&str> = m.keys().copied().collect();
            all.sort();
            panic!("{path} not recovered; got {all:#?}")
        });
        assert!(e.deleted, "{path}");
    }
    // Tier 1A: superblock backup roots.
    let report = m["/recent/report.txt"];
    assert_eq!(report.source, EntrySource::DeletedCheckpoint);
    assert_eq!(report.fs_meta["found_in"], "generation:5");
    assert_eq!(report.health, RecoveryHealth::Overwritten);
    let notes = m["/recent/notes.txt"];
    assert_eq!(notes.source, EntrySource::DeletedCheckpoint);
    assert_eq!(notes.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), notes), f.deleted["/recent/notes.txt"]);
    let partial = m["/recent/partial.bin"];
    assert_eq!(
        partial.health,
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );
    assert_eq!(
        read_all(fs.as_ref(), partial)[..16384],
        f.deleted["/recent/partial.bin"][..16384]
    );
    // /recent itself is still live.
    assert!(!m["/recent"].deleted);
    // Tier 1B: the read-only snapshot still references the extent: intact.
    let snaponly = m["/snaponly.txt"];
    assert_eq!(snaponly.source, EntrySource::DeletedSnapshot);
    assert_eq!(snaponly.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), snaponly), f.deleted["/snaponly.txt"]);
    // Tier 2: orphaned leaves, with the nested deleted directories rebuilt.
    for dir in [
        "/projects",
        "/projects/alpha",
        "/projects/alpha/notes",
        "/tmp",
    ] {
        let d = m[dir];
        assert_eq!(d.kind, EntryKind::Directory, "{dir}");
        assert_eq!(d.source, EntrySource::DeletedOrphan, "{dir}");
    }
    for path in [
        "/projects/alpha/notes/ancient.txt",
        "/projects/alpha/plan.md",
        "/tmp/scratch.dat",
        "/$Orphans/top-level/#900/lost.txt",
        "/$Orphans/top-level/#950/stray.txt",
    ] {
        let e = m[path];
        assert_eq!(e.source, EntrySource::DeletedOrphan, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), &f.deleted[path], "{path}");
    }
    assert_eq!(
        m["/projects/alpha/notes/ancient.txt"].parent_id,
        Some(m["/projects/alpha/notes"].id)
    );
    let detached = m["/$Orphans/top-level/#900"];
    assert_eq!(detached.parent_id, None);
    assert_eq!(
        m["/$Orphans/top-level/#900/lost.txt"].parent_id,
        Some(detached.id)
    );
    // Live files are untouched and reported once.
    for path in f.live.keys() {
        assert!(!m[path.as_str()].deleted, "{path}");
    }
    // Every deleted file carries timestamps in ms.
    assert!(report.modified.unwrap() > 1_600_000_000_000);
}

#[test]
fn full_scan_sweeps_the_whole_device() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FullWithCarve)).unwrap();
    assert_conforms(&s.entries);
    let m = by_path(&s.entries);
    assert!(m.contains_key("/projects/alpha/notes/ancient.txt"));
    assert!(m.contains_key("/$Orphans/top-level/#950/stray.txt"));
}

#[test]
fn deleted_only_scans() {
    let f = fixture();
    let fs = open(f.image.clone());
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.include_live = false;
    assert!(scan(fs.as_ref(), &opts).unwrap().entries.is_empty());
    opts.mode = ScanMode::DeepMetadata;
    let s = scan(fs.as_ref(), &opts).unwrap();
    assert_conforms(&s.entries);
    for e in &s.entries {
        assert!(
            e.deleted || e.kind == EntryKind::Directory,
            "{} is live",
            e.path
        );
    }
    let m = by_path(&s.entries);
    assert!(m["/recent/report.txt"].deleted);
    assert!(!m["/recent"].deleted);
    assert!(!m.contains_key("/docs/readme.txt"));
}

#[test]
fn history_points_and_history_scans() {
    let f = fixture();
    let fs = open(f.image.clone());
    let points = fs.history_points().unwrap();
    let ids: Vec<&str> = points.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "snapshot:257",
            "generation:4",
            "generation:5",
            "generation:6",
            "generation:7"
        ]
    );
    assert_eq!(points[0].kind, HistoryKind::Snapshot);
    assert_eq!(points[0].sequence, 3);
    assert_eq!(points[0].timestamp, Some((common::BASE_TIME + 180) * 1000));
    assert!(points[1..]
        .iter()
        .all(|p| p.kind == HistoryKind::Generation));
    assert!(points[4].label.contains("current"));

    // A backup generation, with today's state of everything that still exists.
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.history_id = Some("generation:5".into());
    let s = scan(fs.as_ref(), &opts).unwrap();
    assert_conforms(&s.entries);
    let m = by_path(&s.entries);
    assert_eq!(
        m["/recent/report.txt"].source,
        EntrySource::DeletedCheckpoint
    );
    assert!(!m["/docs/later.txt"].deleted);
    assert!(!m.contains_key("/docs/overwriter.bin"));
    assert_eq!(
        read_all(fs.as_ref(), m["/recent/notes.txt"]),
        f.deleted["/recent/notes.txt"]
    );

    // The snapshot.
    opts.history_id = Some("snapshot:257".into());
    opts.include_live = false;
    let s = scan(fs.as_ref(), &opts).unwrap();
    assert_conforms(&s.entries);
    let deleted: Vec<&str> = s
        .entries
        .iter()
        .filter(|e| e.deleted)
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(deleted, vec!["/snaponly.txt"]);

    // The current generation is the live state.
    opts.history_id = Some("generation:7".into());
    opts.include_live = true;
    let s = scan(fs.as_ref(), &opts).unwrap();
    assert!(s.entries.iter().all(|e| !e.deleted));

    for bad in ["generation:2", "snapshot:5", "snapshot:x", "bogus"] {
        opts.history_id = Some(bad.into());
        assert!(matches!(
            scan(fs.as_ref(), &opts),
            Err(BibFsError::NotFound(_))
        ));
    }
}

#[test]
fn ids_are_stable_across_scans() {
    let f = fixture();
    let fs = open(f.image.clone());
    let a = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata)).unwrap();
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.history_id = Some("generation:4".into());
    let b = scan(fs.as_ref(), &opts).unwrap();
    let ida: HashMap<&str, u64> = a.entries.iter().map(|e| (e.path.as_str(), e.id)).collect();
    for e in &b.entries {
        if let Some(id) = ida.get(e.path.as_str()) {
            assert_eq!(*id, e.id, "{}", e.path);
        }
    }
}

#[test]
fn backup_superblock_after_quick_format_of_primary() {
    let f = fixture();
    let mut img = f.image.clone();
    img[0x1_0000..0x2_0000].fill(0);
    let dev = device(img.clone());
    let p = BtrfsDriver.probe(dev.as_ref()).unwrap();
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.details["primary_superblock_damaged"], true);
    let fs = BtrfsDriver.open(dev).unwrap();
    assert_eq!(fs.info().details["superblock_mirror"], 1);
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly)).unwrap();
    assert!(s.warnings.iter().any(|w| w.contains("backup superblock")));
    let m = by_path(&s.entries);
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content);
    }
    // Both copies gone: not a Btrfs volume any more.
    img[0x400_0000..0x400_1000].fill(0);
    assert!(BtrfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .is_none());
    assert!(BtrfsDriver.open(device(img)).is_err());
}

#[test]
fn dup_metadata_survives_a_damaged_copy() {
    let f = fixture();
    let mut img = f.image.clone();
    // Destroy the whole first copy of the DUP metadata chunk.
    img[META_PHYS[0] as usize..(META_PHYS[0] + 8 * common::MIB) as usize].fill(0xA5);
    let fs = open(img);
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata)).unwrap();
    assert_conforms(&s.entries);
    let m = by_path(&s.entries);
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content);
    }
    assert!(m.contains_key("/projects/alpha/notes/ancient.txt"));
}

#[test]
fn allocation_bitmap_scores_extents() {
    let f = fixture();
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().expect("bitmap");
    assert_eq!(bm.block_size(), 4096);
    let report_phys = DATA_PHYS + (f.report_extent - DATA_LOGICAL);
    assert_eq!(
        bm.is_range_allocated(report_phys, 16384),
        RecoveryHealth::Overwritten
    );
    // Unallocated space past the data chunk, and the reserved first MiB.
    assert_eq!(
        bm.is_range_allocated(62 * common::MIB, 65536),
        RecoveryHealth::Intact
    );
    assert_eq!(bm.is_range_allocated(0, 4096), RecoveryHealth::Overwritten);
}

#[test]
fn cancellation() {
    let f = fixture();
    let fs = open(f.image.clone());
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    assert!(matches!(
        scan(fs.as_ref(), &opts),
        Err(BibFsError::Cancelled)
    ));
    // Cancelled from inside the stream, after the first batch.
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    let flag = Arc::clone(&opts.stop_flag);
    let r = fs.scan(&opts, &mut |ev| {
        if matches!(ev, ScanEvent::EntriesBatch(_)) {
            flag.store(true, Ordering::Relaxed);
        }
    });
    assert!(matches!(r, Err(BibFsError::Cancelled)));
}

#[test]
fn other_checksum_algorithms() {
    for csum in [CsumType::XxHash64, CsumType::Sha256] {
        let f = standard(csum);
        let dev = device(f.image.clone());
        let p = BtrfsDriver.probe(dev.as_ref()).unwrap();
        assert_eq!(p.confidence, ProbeConfidence::Definite);
        assert_eq!(p.details["checksum_type"], csum.name());
        let fs = BtrfsDriver.open(dev).unwrap();
        let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata)).unwrap();
        assert_conforms(&s.entries);
        let m = by_path(&s.entries);
        assert_eq!(
            read_all(fs.as_ref(), m["/docs/zstd.txt"]),
            f.live["/docs/zstd.txt"]
        );
        assert!(m["/projects/alpha/notes/ancient.txt"].deleted);
    }
}

#[test]
fn bad_checksums_are_rejected() {
    let f = fixture();
    let mut img = f.image.clone();
    // Corrupt the primary superblock body without fixing its checksum: the mirror wins.
    img[0x1_0000 + 0x12b] ^= 0xFF;
    let p = BtrfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["superblock_mirror"], 1);
    // Re-checksummed with the wrong algorithm: rejected too.
    let mut sb = img[0x1_0000..0x1_1000].to_vec();
    common::set_block_checksum(CsumType::Sha256, &mut sb);
    img[0x1_0000..0x1_1000].copy_from_slice(&sb);
    let p = BtrfsDriver.probe(&MemoryBlockDevice::new(img)).unwrap();
    assert_eq!(p.details["superblock_mirror"], 1);
}

#[test]
fn generator_is_deterministic() {
    let a = standard(CsumType::Crc32c);
    assert_eq!(a.image, fixture().image);
    let _ = Image::phys_of(DATA_LOGICAL);
}

#[test]
fn full_scan_finds_leaves_in_unallocated_space() {
    let f = fixture();
    let mut img = f.image.clone();
    let ns = common::NODESIZE as usize;
    // Move the hand-made orphan leaf (inode 900) out of the metadata chunk into
    // unallocated space past the data chunk.
    let mut moved = false;
    for i in 0..(8 << 20) / ns {
        let at = META_PHYS[0] as usize + i * ns;
        let block = img[at..at + ns].to_vec();
        let Some(h) = fs_btrfs::structs::Header::parse(&block) else {
            continue;
        };
        if h.fsid != *b"BringItBackBtrfs" || h.level != 0 || h.owner != 5 {
            continue;
        }
        let node = fs_btrfs::btree::Node::new(h, block.clone());
        if node.items().iter().any(|(k, _)| k.objectid == 900) {
            let dst = 62 * common::MIB as usize;
            img[dst..dst + ns].copy_from_slice(&block);
            for p in META_PHYS {
                let o = p as usize + i * ns;
                img[o..o + ns].fill(0);
            }
            moved = true;
        }
    }
    assert!(moved);
    let fs = open(img);
    let deep = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata)).unwrap();
    assert!(!by_path(&deep.entries).contains_key("/$Orphans/top-level/#900/lost.txt"));
    let full = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FullWithCarve)).unwrap();
    assert_conforms(&full.entries);
    let m = by_path(&full.entries);
    let lost = m["/$Orphans/top-level/#900/lost.txt"];
    assert_eq!(read_all(fs.as_ref(), lost), b"lost and found\n");
}
