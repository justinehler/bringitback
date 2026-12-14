//! End-to-end tests of the ZFS driver on deterministic synthetic pools.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use bib_fs::{
    conformance, BibFsError, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind,
    FsEntry, HistoryKind, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode,
    ScanOptions, UnlockCredentials,
};
use bib_io::MemoryBlockDevice;
use common::{
    build, phys, Fixture, Options, BASE_TIME, FINAL_TXG, SECRET_PASSPHRASE, SHARED_DSL_DIRS,
    SHARED_DSL_SNAPS, VAULT_KEY_HEX,
};
use fs_zfs::bytes::Endian;
use fs_zfs::label::LABEL_SIZE;
use fs_zfs::ZfsDriver;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(Options::default()))
}

fn device(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn open(img: Vec<u8>) -> Box<dyn MountedFs> {
    ZfsDriver.open(device(img)).expect("open")
}

struct Scan {
    entries: Vec<FsEntry>,
    warnings: Vec<String>,
    history_events: usize,
    phases: Vec<String>,
}

fn scan(fs: &dyn MountedFs, opts: &ScanOptions) -> Result<Scan, BibFsError> {
    let mut s = Scan {
        entries: Vec::new(),
        warnings: Vec::new(),
        history_events: 0,
        phases: Vec::new(),
    };
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => s.entries.extend(b),
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(_) => s.history_events += 1,
        ScanEvent::PhaseChanged { phase } => s.phases.push(phase),
        _ => {}
    })?;
    let mut seen = HashSet::new();
    for e in &s.entries {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} emitted before its parent", e.path);
        }
        seen.insert(e.id);
    }
    let problems = conformance::check_entries(&s.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    Ok(s)
}

fn mode(m: ScanMode) -> ScanOptions {
    ScanOptions::new(m)
}

fn history(h: &str, include_live: bool) -> ScanOptions {
    ScanOptions {
        history_id: Some(h.into()),
        include_live,
        ..ScanOptions::default()
    }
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
    out
}

fn expected_mtime(gen: u64, obj: u64) -> i64 {
    ((BASE_TIME + gen * 3600 + obj) * 1000 + obj) as i64
}

#[test]
fn probe_and_info() {
    let f = fixture();
    let dev = device(f.image.clone());
    let p = ZfsDriver.probe(dev.as_ref()).expect("probe");
    assert_eq!(p.kind, FilesystemKind::Zfs);
    assert_eq!(p.confidence, ProbeConfidence::Definite);
    assert_eq!(p.label.as_deref(), Some("tank"));
    assert_eq!(p.uuid.as_deref(), Some("123456789abcdef0"));
    assert_eq!(p.block_size, 512);
    assert!(!p.encrypted);
    assert_eq!(p.details["txg"], FINAL_TXG);
    let fs = open(f.image.clone());
    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some("tank"));
    assert_eq!(info.details["txg"], FINAL_TXG);
    assert_eq!(info.details["config_label"], 0);
    assert_eq!(info.details["datasets"].as_array().unwrap().len(), 2);
    assert_eq!(info.details["vdev_type"], "disk");
    // Unencrypted pools unlock trivially.
    let mut fs = fs;
    fs.unlock(&UnlockCredentials::default()).unwrap();
    // Registry wiring.
    let reg = bib_fs::DriverRegistry::new().with(Arc::new(ZfsDriver));
    let m = reg.best_match(dev.as_ref()).unwrap();
    assert_eq!(m.result.kind, FilesystemKind::Zfs);
    assert_eq!(ZfsDriver.supported_kinds(), &[FilesystemKind::Zfs]);
    assert_eq!(FilesystemKind::Zfs.as_str(), "zfs");
}

#[test]
fn probe_rejects_garbage() {
    let hits = conformance::probe_garbage(&ZfsDriver);
    assert!(hits.iter().all(|h| !h), "garbage recognized as ZFS");
    assert!(ZfsDriver.open(device(vec![0; 8 << 20])).is_err());
}

#[test]
fn live_fast_scan() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    assert_eq!(s.history_events, 0);
    let m = by_path(&s.entries);
    for (path, content) in &f.live {
        let e = m
            .get(path.as_str())
            .unwrap_or_else(|| panic!("{path} missing"));
        assert!(!e.deleted, "{path}");
        assert_eq!(e.kind, EntryKind::File, "{path}");
        assert_eq!(e.size, content.len() as u64, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), content, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact);
    }
    // Directories and dataset roots.
    for d in [
        "/tank",
        "/tank/docs",
        "/tank/photos",
        "/tank/big",
        "/tank/home",
        "/tank/home/user",
    ] {
        assert_eq!(m[d].kind, EntryKind::Directory, "{d}");
    }
    assert_eq!(m["/tank"].parent_id, None);
    assert_eq!(m["/tank/home"].parent_id, Some(m["/tank"].id));
    assert_eq!(m["/tank/home"].fs_meta["dataset"], "tank/home");
    assert_eq!(m["/tank/home/user"].fs_meta["attributes"], "znode");
    assert_eq!(m["/tank/docs"].fs_meta["attributes"], "sa");
    // FatZAP directory.
    assert_eq!(
        s.entries
            .iter()
            .filter(|e| e.path.starts_with("/tank/big/"))
            .count(),
        120
    );
    // Symlink.
    let link = m["/tank/link"];
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"docs/readme.txt");
    // Deleted things that only history knows about are not reported.
    for p in f.deleted.keys() {
        assert!(!m.contains_key(p.as_str()), "{p} reported in a fast scan");
    }
    // The unlinked set is reported fast, without its (lost) name.
    let unl: Vec<&FsEntry> = s.entries.iter().filter(|e| e.deleted).collect();
    assert_eq!(unl.len(), 1);
    assert_eq!(unl[0].source, EntrySource::DeletedFast);
    assert!(unl[0].path.starts_with("/tank/#"), "{}", unl[0].path);
    assert_eq!(&read_all(fs.as_ref(), unl[0]), &f.deleted["unlinked.tmp"]);
    // Uncompressed files have physical extents; compressed ones decode through the dnode.
    let readme = m["/tank/docs/readme.txt"];
    assert_eq!(readme.extents.len(), 1);
    assert!(readme.extents[0].phys_offset.unwrap() > 4 << 20);
    let sparse = m["/tank/sparse.bin"];
    assert_eq!(sparse.extents.len(), 2, "{:?}", sparse.extents);
    assert_eq!(sparse.extents[1].logical_offset, 300 * 4096);
    for p in [
        "/tank/notes.md",
        "/tank/zstd.log",
        "/tank/zle.bin",
        "/tank/gang.bin",
        "/tank/tiny.txt",
    ] {
        assert!(m[p].extents.is_empty(), "{p}");
        assert!(m[p].fs_meta["dnode"].is_string(), "{p}");
    }
    assert_eq!(m["/tank/notes.md"].fs_meta["compression"][0], "lzjb");
    assert_eq!(m["/tank/zstd.log"].fs_meta["compression"][0], "zstd");
    assert_eq!(m["/tank/tiny.txt"].fs_meta["first_block"]["embedded"], true);
    assert_eq!(m["/tank/gang.bin"].fs_meta["first_block"]["gang"], true);
    // Timestamps are UTC milliseconds with sub-second precision.
    let obj = readme.fs_meta["object"].as_u64().unwrap();
    assert_eq!(readme.modified, Some(expected_mtime(3, obj)));
    assert_eq!(readme.created, Some(expected_mtime(3, obj)));
    // Reads past the end.
    let mut buf = [0u8; 16];
    assert_eq!(fs.read_entry_at(readme, readme.size, &mut buf).unwrap(), 0);
    assert!(fs.read_entry_at(m["/tank/docs"], 0, &mut buf).is_err());
}

#[test]
fn history_points_cover_txgs_and_snapshots() {
    let fs = open(fixture().image.clone());
    let h = fs.history_points().unwrap();
    let ids: Vec<&str> = h.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["snap:tank@snap1", "txg:4", "txg:5", "txg:6", "txg:7"]);
    assert!(h
        .iter()
        .filter(|p| p.id.starts_with("txg:"))
        .all(|p| p.kind == HistoryKind::Generation));
    assert_eq!(h[0].kind, HistoryKind::Snapshot);
    assert_eq!(h[0].sequence, 4);
    assert_eq!(h[0].timestamp, Some(((BASE_TIME + 4 * 3600) * 1000) as i64));
    assert!(h.last().unwrap().label.contains("current"));
    // Sequences never decrease (oldest first).
    assert!(h.windows(2).all(|w| w[0].sequence <= w[1].sequence));
}

#[test]
fn deep_scan_recovers_deleted_files_with_names() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    assert_eq!(s.history_events, 1);
    assert!(s.phases.iter().any(|p| p == "txg 5"), "{:?}", s.phases);
    assert!(s.phases.iter().any(|p| p == "snapshot tank@snap1"));
    let m = by_path(&s.entries);
    for (path, content) in &f.deleted {
        if path == "unlinked.tmp" {
            continue;
        }
        let e = m
            .get(path.as_str())
            .unwrap_or_else(|| panic!("{path} not recovered"));
        assert!(e.deleted, "{path}");
        assert_eq!(e.source, EntrySource::DeletedCheckpoint, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), content, "{path}");
        assert!(
            e.fs_meta["found_in"].as_str().unwrap().starts_with("txg:"),
            "{path}"
        );
    }
    // Nested deleted folder with its original name.
    let old = m["/tank/docs/old"];
    assert!(old.deleted);
    assert_eq!(old.kind, EntryKind::Directory);
    assert_eq!(m["/tank/docs/old/nested.bin"].parent_id, Some(old.id));
    assert_eq!(old.parent_id, Some(m["/tank/docs"].id));
    // The deleted report shares its object number with the live new.txt: distinct ids.
    let report = m["/tank/docs/report.txt"];
    let newtxt = m["/tank/docs/new.txt"];
    assert_eq!(report.fs_meta["object"], newtxt.fs_meta["object"]);
    assert_ne!(report.id, newtxt.id);
    assert!(
        report.id >> 63 == 1,
        "reused object numbers get synthetic ids"
    );
    assert_eq!(
        report.fs_meta["levels"], 3,
        "300 blocks need a 3-level tree"
    );
    let robj = report.fs_meta["object"].as_u64().unwrap();
    assert_eq!(report.modified, Some(expected_mtime(4, robj)));
    // A destroyed dataset is recovered whole.
    assert!(m["/tank/scratch"].deleted);
    assert_eq!(m["/tank/scratch"].kind, EntryKind::Directory);
    assert_eq!(
        m["/tank/scratch/tmp.dat"].parent_id,
        Some(m["/tank/scratch"].id)
    );
    // Legacy-znode dataset.
    assert_eq!(
        m["/tank/home/user/profile.txt"].fs_meta["attributes"],
        "znode"
    );
    assert_eq!(
        m["/tank/home/user/profile.txt"].parent_id,
        Some(m["/tank/home/user"].id)
    );
    // The unlinked object keeps its fast source, reported once.
    let unl: Vec<&FsEntry> = s
        .entries
        .iter()
        .filter(|e| e.path.starts_with("/tank/#"))
        .collect();
    assert_eq!(unl.len(), 1);
    assert_eq!(unl[0].source, EntrySource::DeletedFast);
    // ancient.txt needs the raw dnode sweep.
    assert!(!s.entries.iter().any(|e| e.path.contains("dnode sweep")));
    // Deleted entries are reported once even though several txgs hold them.
    let mut ids = HashSet::new();
    assert!(s.entries.iter().all(|e| ids.insert(e.id)));
}

#[test]
fn full_scan_sweeps_stale_dnode_blocks() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &mode(ScanMode::FullWithCarve)).unwrap();
    let swept: Vec<&FsEntry> = s
        .entries
        .iter()
        .filter(|e| e.fs_meta.get("dnode_offset").is_some())
        .collect();
    assert_eq!(
        swept.len(),
        1,
        "{:#?}",
        swept.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    // The stale txg-3 dnode block also holds the root directory, whose (checksummed)
    // ZAP still names the file, and which is still the live root: the file goes back
    // where it was, with its name and object number.
    let a = swept[0];
    assert_eq!(a.path, "/tank/ancient.txt");
    let m = by_path(&s.entries);
    assert_eq!(a.parent_id, Some(m["/tank"].id));
    assert_eq!(a.source, EntrySource::DeletedOrphan);
    assert_eq!(a.fs_meta["found_in"], "dnode sweep");
    assert!(a.fs_meta["object"].as_u64().is_some());
    assert_eq!(a.size, f.ancient.len() as u64);
    assert_eq!(read_all(fs.as_ref(), a), f.ancient);
    assert_eq!(a.health, RecoveryHealth::Intact);
    assert!(s.phases.iter().any(|p| p == "dnode sweep"));
}

#[test]
fn scan_a_specific_txg() {
    let f = fixture();
    let fs = open(f.image.clone());
    let s = scan(fs.as_ref(), &history("txg:5", true)).unwrap();
    let m = by_path(&s.entries);
    let nested = m["/tank/docs/old/nested.bin"];
    assert!(nested.deleted);
    assert_eq!(nested.source, EntrySource::DeletedCheckpoint);
    assert_eq!(nested.fs_meta["found_in"], "txg:5");
    assert_eq!(
        &read_all(fs.as_ref(), nested),
        &f.deleted["/tank/docs/old/nested.bin"]
    );
    assert!(!m["/tank/docs/temp.txt"].deleted);
    assert!(!m.contains_key("/tank/final.txt"), "created after txg 5");
    assert!(m["/tank/scratch/tmp.dat"].deleted);
    // Ids of live files are stable across history scans.
    let live = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    let lm = by_path(&live.entries);
    assert_eq!(
        m["/tank/docs/readme.txt"].id,
        lm["/tank/docs/readme.txt"].id
    );
    // Deleted only (plus ancestors needed to place them).
    let s = scan(fs.as_ref(), &history("txg:5", false)).unwrap();
    assert!(s
        .entries
        .iter()
        .all(|e| e.deleted || e.kind == EntryKind::Directory));
    assert!(s.entries.iter().any(|e| e.path == "/tank/docs/report.txt"));
    // The current txg is the live tree.
    let s = scan(fs.as_ref(), &history(&format!("txg:{FINAL_TXG}"), true)).unwrap();
    assert!(s.entries.iter().any(|e| e.path == "/tank/final.txt"));
    for bad in ["txg:3", "txg:99", "txg:x", "snap:nope", "bogus"] {
        assert!(
            matches!(
                fs.scan(&history(bad, true), &mut |_| {}),
                Err(BibFsError::NotFound(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn snapshot_recovery() {
    let f = fixture();
    let fs = open(f.image.clone());
    for id in ["snap:tank@snap1", "snap:snap1"] {
        let s = scan(fs.as_ref(), &history(id, true)).unwrap();
        let m = by_path(&s.entries);
        for p in ["/tank/docs/report.txt", "/tank/photos/beach.jpg"] {
            let e = m[p];
            assert!(e.deleted, "{p}");
            assert_eq!(e.source, EntrySource::DeletedSnapshot);
            assert_eq!(e.fs_meta["found_in"], "snap:tank@snap1");
            assert_eq!(&read_all(fs.as_ref(), e), &f.deleted[p]);
        }
        assert!(!m["/tank/docs/readme.txt"].deleted);
        assert!(
            !m.contains_key("/tank/docs/old/nested.bin"),
            "created after the snapshot"
        );
        assert!(
            !s.entries.iter().any(|e| e.name == "ancient.txt"),
            "deleted before the snapshot"
        );
    }
}

#[test]
fn damaged_front_labels_fall_back_to_l2() {
    let f = fixture();
    let mut img = f.image.clone();
    img[..2 * LABEL_SIZE as usize].fill(0);
    let dev = device(img.clone());
    let p = ZfsDriver.probe(dev.as_ref()).expect("probe via L2");
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.details["label"], 2);
    assert_eq!(p.details["primary_label_damaged"], true);
    let fs = open(img);
    assert_eq!(fs.info().details["config_label"], 2);
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    assert!(
        s.warnings.iter().any(|w| w.contains("label L2")),
        "{:?}",
        s.warnings
    );
    let m = by_path(&s.entries);
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content);
    }
    assert!(m["/tank/docs/old/nested.bin"].deleted);
    // With every label's configuration damaged the uberblocks still identify the pool.
    let mut img = f.image.clone();
    for off in fs_zfs::label::label_offsets(img.len() as u64)
        .into_iter()
        .flatten()
    {
        let at = (off + fs_zfs::label::NVLIST_OFFSET) as usize;
        img[at + 100] ^= 0xFF;
    }
    let p = ZfsDriver.probe(device(img.clone()).as_ref()).unwrap();
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    let fs = open(img);
    assert!(
        scan(fs.as_ref(), &mode(ScanMode::FastOnly))
            .unwrap()
            .entries
            .len()
            > 100
    );
}

#[test]
fn ditto_copy_rescues_a_damaged_root() {
    let f = fixture();
    let mut img = f.image.clone();
    let root = f.roots[&FINAL_TXG];
    let at = phys(&root, 0);
    img[at..at + 64].fill(0xAB);
    let fs = open(img);
    assert_eq!(fs.info().details["txg"], FINAL_TXG);
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    assert!(s.entries.iter().any(|e| e.path == "/tank/final.txt"));
}

#[test]
fn torn_newest_txg_rolls_back() {
    let f = fixture();
    let mut img = f.image.clone();
    let root = f.roots[&FINAL_TXG];
    for i in 0..3 {
        if !root.dva(i).is_empty() {
            let at = phys(&root, i);
            img[at..at + 64].fill(0xCD);
        }
    }
    let fs = open(img);
    assert_eq!(fs.info().details["txg"], 6);
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    assert!(
        s.warnings
            .iter()
            .any(|w| w.contains("rolled back to txg 6")),
        "{:?}",
        s.warnings
    );
    assert!(!s.entries.iter().any(|e| e.path == "/tank/final.txt"));
    assert!(s.entries.iter().any(|e| e.path == "/tank/docs/new.txt"));
}

#[test]
fn damaged_blocks_are_read_errors_and_health_comes_from_the_bitmap() {
    let f = fixture();
    let mut img = f.image.clone();
    let bps = &f.file_bps["/tank/docs/old/nested.bin"];
    assert_eq!(bps.len(), 3);
    let at = phys(&bps[1], 0);
    img[at..at + 32].fill(0x55);
    let fs = open(img);
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    let e = by_path(&s.entries)["/tank/docs/old/nested.bin"];
    // Its blocks are free in the live space maps: nothing has reused them (the scan
    // does not read file data to find out more).
    assert_eq!(e.health, RecoveryHealth::Intact);
    // The damaged block is an error, never zeros; the others read intact.
    let want = &f.deleted["/tank/docs/old/nested.bin"];
    let mut buf = vec![0u8; 4096];
    assert_eq!(fs.read_entry_at(e, 0, &mut buf).unwrap(), 4096);
    assert_eq!(&buf[..], &want[..4096]);
    assert!(matches!(
        fs.read_entry_at(e, 4096, &mut buf),
        Err(BibFsError::Corrupt(_))
    ));
    let n = fs.read_entry_at(e, 8192, &mut buf).unwrap();
    assert_eq!(&buf[..n], &want[8192..]);
}

#[test]
fn big_endian_pool_reads_identically() {
    let le = fixture();
    let be = build(Options {
        endian: Endian::Big,
        ..Options::default()
    });
    let fs = open(be.image.clone());
    assert_eq!(fs.info().details["uberblock_endianness"], "big");
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    let m = by_path(&s.entries);
    for (path, content) in le.live.iter() {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
    for (path, content) in le.deleted.iter().filter(|(p, _)| p.starts_with('/')) {
        assert!(m[path.as_str()].deleted);
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
}

fn encrypted_fixture(endian: Endian) -> Fixture {
    build(Options {
        endian,
        encrypted_dataset: true,
        ..Options::default()
    })
}

fn password(p: &str) -> UnlockCredentials {
    UnlockCredentials {
        password: Some(p.into()),
        recovery_key: None,
    }
}

fn recovery_key(k: &str) -> UnlockCredentials {
    UnlockCredentials {
        password: None,
        recovery_key: Some(k.into()),
    }
}

fn unlocked(fs: &dyn MountedFs) -> Vec<String> {
    fs.info().details["unlocked_datasets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn native_encryption_locks_until_unlocked() {
    let f = encrypted_fixture(Endian::Little);
    let dev = device(f.image.clone());
    let p = ZfsDriver.probe(dev.as_ref()).unwrap();
    assert!(p.encrypted);
    let mut fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let info = fs.info();
    assert!(info.encrypted);
    let ei = info.encryption_info.clone().unwrap();
    assert!(ei.scheme.contains("aes-256-gcm"), "{}", ei.scheme);
    assert!(ei.unlockable_with_password);
    assert!(ei.unlockable_with_recovery_key);
    assert_eq!(info.details["encryption_unlock_supported"], true);
    assert_eq!(
        info.details["encrypted_datasets"],
        serde_json::json!(["tank/secret", "tank/vault"])
    );
    assert!(unlocked(fs.as_ref()).is_empty());

    // Locked: the datasets are empty, locked directories.
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    let m = by_path(&s.entries);
    for ds in ["/tank/secret", "/tank/vault"] {
        assert_eq!(m[ds].kind, EntryKind::Directory);
        assert_eq!(m[ds].fs_meta["encrypted"], true);
        assert_eq!(m[ds].fs_meta["locked"], true, "{ds}");
        let inside = format!("{ds}/");
        assert!(!s.entries.iter().any(|e| e.path.starts_with(&inside)));
    }
    assert!(s.warnings.iter().any(|w| w.contains("native encryption")));
    assert_eq!(
        &read_all(fs.as_ref(), m["/tank/docs/readme.txt"]),
        &f.live["/tank/docs/readme.txt"]
    );

    // Wrong credentials are rejected and unlock nothing.
    assert!(matches!(
        fs.unlock(&password("hunter2")),
        Err(BibFsError::BadCredentials)
    ));
    assert!(matches!(
        fs.unlock(&recovery_key(&"ff".repeat(32))),
        Err(BibFsError::BadCredentials)
    ));
    assert!(unlocked(fs.as_ref()).is_empty());

    // The passphrase unlocks tank/secret (aes-256-gcm) only.
    fs.unlock(&password(SECRET_PASSPHRASE)).unwrap();
    assert_eq!(unlocked(fs.as_ref()), vec!["tank/secret"]);
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    let m = by_path(&s.entries);
    assert_eq!(m["/tank/secret"].fs_meta["locked"], false);
    assert_eq!(m["/tank/vault"].fs_meta["locked"], true);
    assert_eq!(m["/tank/secret/plans"].kind, EntryKind::Directory);
    for (path, content) in f
        .encrypted
        .iter()
        .filter(|(p, _)| p.starts_with("/tank/secret/"))
    {
        let e = m[path.as_str()];
        assert!(!e.deleted, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), content, "{path}");
    }
    assert!(!s.entries.iter().any(|e| e.path.starts_with("/tank/vault/")));
    let hidden = m["/tank/secret/hidden.txt"].clone();

    // A fresh mount refuses to read it until it is unlocked too.
    let locked = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    let mut buf = [0u8; 16];
    assert!(matches!(
        locked.read_entry_at(&hidden, 0, &mut buf),
        Err(BibFsError::Locked(_))
    ));

    // The raw wrapping key (keyformat=raw, as 64 hex digits) unlocks tank/vault
    // (aes-128-ccm).
    fs.unlock(&recovery_key(VAULT_KEY_HEX)).unwrap();
    assert_eq!(unlocked(fs.as_ref()), vec!["tank/secret", "tank/vault"]);
    // Everything is unlocked now: further unlocks are no-ops.
    fs.unlock(&password("hunter2")).unwrap();
    let s = scan(fs.as_ref(), &mode(ScanMode::DeepMetadata)).unwrap();
    let m = by_path(&s.entries);
    for (path, content) in &f.encrypted {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
    for (path, content) in &f.live {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
    assert!(
        !s.warnings.iter().any(|w| w.contains("checksum")),
        "{:?}",
        s.warnings
    );
}

/// Clearing `BP_USES_CRYPT` on an encrypted dataset's object set block pointer (the
/// MOS still names its crypto key object) must not turn it into an unauthenticated
/// cleartext object set: the object set is refused as `Corrupt`.
#[test]
fn encrypted_objset_crypt_bit_downgrade_is_refused() {
    let f = build(Options {
        encrypted_dataset: true,
        strip_objset_crypt: true,
        ..Options::default()
    });
    let dev = device(f.image.clone());

    // Pool level: the MOS still says tank/secret is encrypted.
    let pool = fs_zfs::pool::Pool::open(Arc::clone(&dev)).unwrap();
    let rootbp = f.roots[&FINAL_TXG];
    let mos = fs_zfs::dsl::load(&pool, &rootbp, "tank").unwrap();
    let secret = mos
        .datasets
        .iter()
        .find(|d| d.name == "tank/secret")
        .unwrap();
    assert!(secret.crypto.is_some());
    assert!(!secret.head.bp.uses_crypt(), "fixture clears the crypt bit");
    assert!(matches!(
        pool.read_objset_verified(&secret.head.bp, secret.dir_obj, true),
        Err(BibFsError::Corrupt(m)) if m.contains("crypt bit clear")
    ));
    // The same block pointer of an unencrypted dataset is an ordinary object set.
    assert!(pool
        .read_objset_verified(&secret.head.bp, secret.dir_obj, false)
        .is_ok());

    // Driver level: unlocking succeeds (the key object is intact), but the dataset's
    // files are not listed from the downgraded object set.
    let mut fs = ZfsDriver.open(Arc::clone(&dev)).unwrap();
    fs.unlock(&password(SECRET_PASSPHRASE)).unwrap();
    assert_eq!(unlocked(fs.as_ref()), vec!["tank/secret"]);
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    assert!(
        s.warnings
            .iter()
            .any(|w| w.contains("tank/secret") && w.contains("crypt bit clear")),
        "{:?}",
        s.warnings
    );
    assert!(!s
        .entries
        .iter()
        .any(|e| e.path.starts_with("/tank/secret/")));
    // Unencrypted datasets are unaffected.
    let m = by_path(&s.entries);
    assert_eq!(
        &read_all(fs.as_ref(), m["/tank/docs/readme.txt"]),
        &f.live["/tank/docs/readme.txt"]
    );

    // The intact fixture still verifies: the crypt bit is set and, without the key,
    // an encrypted object set is never handed out unverified.
    let ok = encrypted_fixture(Endian::Little);
    let pool = fs_zfs::pool::Pool::open(device(ok.image.clone())).unwrap();
    let mos = fs_zfs::dsl::load(&pool, &ok.roots[&FINAL_TXG], "tank").unwrap();
    let secret = mos
        .datasets
        .iter()
        .find(|d| d.name == "tank/secret")
        .unwrap();
    assert!(secret.head.bp.uses_crypt());
    assert!(matches!(
        pool.read_objset_verified(&secret.head.bp, secret.dir_obj, true),
        Err(BibFsError::Unsupported(_))
    ));
}

/// DSL directories sharing one child-directory ZAP (each listing all the others) and
/// one snapshot-name ZAP: every directory is queued once, the shared ZAPs are listed
/// once, and the walk neither explodes quadratically nor duplicates snapshots.
#[test]
fn shared_dsl_zaps_are_walked_once() {
    let f = build(Options {
        shared_dsl_zaps: true,
        ..Options::default()
    });
    let dev = device(f.image.clone());
    let pool = fs_zfs::pool::Pool::open(Arc::clone(&dev)).unwrap();
    let t = std::time::Instant::now();
    let mos = fs_zfs::dsl::load(&pool, &f.roots[&FINAL_TXG], "tank").unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
    let evil: Vec<&fs_zfs::dsl::Dataset> = mos
        .datasets
        .iter()
        .filter(|d| d.name == "tank/evil" || d.name.starts_with("tank/evil/"))
        .collect();
    // tank/evil plus each child directory exactly once, never re-entered through the
    // shared child ZAP (no tank/evil/cN/cM).
    assert_eq!(evil.len() as u64, SHARED_DSL_DIRS + 1);
    let names: HashSet<&str> = evil.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names.len(), evil.len());
    assert!(evil.iter().all(|d| d.name.matches('/').count() <= 2));
    // The shared snapshot ZAP contributes its snapshots once for the whole pool.
    let snaps: u64 = evil.iter().map(|d| d.snapshots.len() as u64).sum();
    assert_eq!(snaps, SHARED_DSL_SNAPS);
    assert!(
        mos.warnings.iter().any(|w| w.contains("shared")),
        "{:?}",
        mos.warnings
    );
    // Warnings are reported once, not per repeat.
    let unique: HashSet<&String> = mos.warnings.iter().collect();
    assert_eq!(unique.len(), mos.warnings.len());
    // The real datasets are still all there.
    for name in ["tank", "tank/home"] {
        assert!(mos.datasets.iter().any(|d| d.name == name), "{name}");
    }

    // The driver opens the pool and reports the damage.
    let fs = ZfsDriver.open(dev).unwrap();
    let warnings = fs.info().details["warnings"].to_string();
    assert!(warnings.contains("shared"), "{warnings}");
}

#[test]
fn raw_key_as_password_and_big_endian_encrypted_pools() {
    let f = encrypted_fixture(Endian::Big);
    let mut fs = open(f.image.clone());
    // keyformat=raw takes the key as the password too (here as hex).
    fs.unlock(&password(VAULT_KEY_HEX)).unwrap();
    assert_eq!(unlocked(fs.as_ref()), vec!["tank/vault"]);
    fs.unlock(&password(SECRET_PASSPHRASE)).unwrap();
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    let m = by_path(&s.entries);
    for (path, content) in &f.encrypted {
        assert_eq!(&read_all(fs.as_ref(), m[path.as_str()]), content, "{path}");
    }
}

#[test]
fn encrypted_data_never_reaches_the_disk_in_the_clear_and_tampering_fails_reads() {
    let f = encrypted_fixture(Endian::Little);
    let plain = &f.encrypted["/tank/secret/hidden.txt"];
    assert!(
        !f.image.windows(64).any(|w| w == &plain[..64]),
        "plaintext on disk"
    );
    let mut fs = open(f.image.clone());
    fs.unlock(&password(SECRET_PASSPHRASE)).unwrap();
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    let hidden = by_path(&s.entries)["/tank/secret/hidden.txt"].clone();
    assert_eq!(&read_all(fs.as_ref(), &hidden), plain);
    // Flip one bit in every (single-copy) data block of tank/secret.
    let mut img = f.image.clone();
    let mut n = 0;
    for (off, len, tag) in &f.allocs {
        if matches!(tag, common::Tag::Data(dir, _, _) if *dir == common::mos::SECRET_DIR) {
            let at = (fs_zfs::blkptr::VDEV_LABEL_START + off + len / 2) as usize;
            img[at] ^= 0x01;
            n += 1;
        }
    }
    assert!(n >= 2, "{n}");
    let mut fs = open(img);
    fs.unlock(&password(SECRET_PASSPHRASE)).unwrap();
    let mut buf = vec![0u8; 4096];
    assert!(fs.read_entry_at(&hidden, 0, &mut buf).is_err());
}

#[test]
fn cancellation_stops_the_scan() {
    let fs = open(fixture().image.clone());
    let opts = mode(ScanMode::FullWithCarve);
    opts.stop_flag.store(true, Ordering::Relaxed);
    assert!(matches!(
        fs.scan(&opts, &mut |_| {}),
        Err(BibFsError::Cancelled)
    ));
    // Cancel after the first batch.
    let opts = mode(ScanMode::DeepMetadata);
    let flag = opts.stop_flag.clone();
    let r = fs.scan(&opts, &mut |ev| {
        if matches!(ev, ScanEvent::EntriesBatch(_)) {
            flag.store(true, Ordering::Relaxed);
        }
    });
    assert!(matches!(r, Err(BibFsError::Cancelled)));
}

#[test]
fn allocation_bitmap_and_raw_reads() {
    let f = fixture();
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().expect("space maps");
    assert_eq!(bm.block_size(), 512);
    let s = scan(fs.as_ref(), &mode(ScanMode::FastOnly)).unwrap();
    let m = by_path(&s.entries);
    let readme = m["/tank/docs/readme.txt"];
    assert_eq!(
        bib_fs::score_extents(bm.as_ref(), &readme.extents),
        RecoveryHealth::Overwritten,
        "live data is allocated"
    );
    // ancient.txt's block was freed in txg 4 and never reused.
    let a = f.file_bps["/ancient.txt"][0];
    let off = (
        fs_zfs::blkptr::VDEV_LABEL_START + a.dva(0).offset,
        a.dva(0).asize,
    );
    assert_eq!(bm.is_range_allocated(off.0, off.1), RecoveryHealth::Intact);
    // Snapshot-held data stays allocated.
    let b = f.file_bps["/tank/photos/beach.jpg"][0];
    assert_eq!(
        bm.is_range_allocated(
            fs_zfs::blkptr::VDEV_LABEL_START + b.dva(0).offset,
            b.dva(0).asize
        ),
        RecoveryHealth::Overwritten
    );
    let mut buf = [0u8; 8];
    assert_eq!(fs.read_raw_bytes(0, &mut buf).unwrap(), 8);
    assert_eq!(
        fs.read_raw_bytes(f.image.len() as u64, &mut buf).unwrap(),
        0
    );
}

/// Writes the standard fixture to `$BIB_ZFS_FIXTURE_OUT` (for inspection with `zdb`).
#[test]
fn export_fixture_when_requested() {
    if let Ok(p) = std::env::var("BIB_ZFS_FIXTURE_OUT") {
        std::fs::write(p, &fixture().image).unwrap();
    }
}

/// Opens the pool image at `$BIB_ZFS_IMAGE` (e.g. a real pool built by `ztest` or
/// `zpool create`), scans it deeply and checks the contract; a no-op otherwise.
#[test]
fn scan_external_image_when_requested() {
    let Ok(path) = std::env::var("BIB_ZFS_IMAGE") else {
        return;
    };
    let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::FileBlockDevice::open(&path).unwrap());
    let p = ZfsDriver.probe(dev.as_ref()).expect("probe");
    eprintln!("probe: {:?} {:?} {:?}", p.confidence, p.label, p.details);
    let mut fs = ZfsDriver.open(dev).expect("open");
    if let Ok(pass) = std::env::var("BIB_ZFS_PASSPHRASE") {
        let creds = bib_fs::UnlockCredentials {
            password: Some(pass),
            recovery_key: None,
        };
        fs.unlock(&creds).expect("unlock");
    }
    eprintln!(
        "{}",
        serde_json::to_string_pretty(&fs.info().details).unwrap()
    );
    let points = fs.history_points().unwrap();
    eprintln!(
        "{} history points: {:?}",
        points.len(),
        points.iter().map(|p| &p.id).collect::<Vec<_>>()
    );
    let s = scan(fs.as_ref(), &mode(ScanMode::FullWithCarve)).unwrap();
    let mut by_source: HashMap<String, usize> = HashMap::new();
    for e in &s.entries {
        *by_source.entry(format!("{:?}", e.source)).or_default() += 1;
    }
    eprintln!("entries by source: {by_source:?}");
    for e in s.entries.iter().take(60) {
        eprintln!(
            "entry: {} {:?} {:?} size={} {:?} {}",
            e.path, e.kind, e.source, e.size, e.health, e.fs_meta["compression"]
        );
    }
    for w in s.warnings.iter().take(40) {
        eprintln!("warning: {w}");
    }
    let dump = std::env::var("BIB_ZFS_DUMP_DIR").ok();
    for e in s
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .take(200)
    {
        let data = read_all(fs.as_ref(), e);
        assert_eq!(data.len() as u64, e.size, "{}", e.path);
        if let Some(d) = &dump {
            let name = e.path.trim_start_matches('/').replace('/', "__");
            std::fs::write(format!("{d}/{name}"), &data).unwrap();
        }
    }
}

#[test]
fn test_codecs_roundtrip_through_the_driver_decoders() {
    use fs_zfs::compress::{decompress, kind, lz4_zfs_decompress};
    let mut data = Vec::new();
    for i in 0..4000u32 {
        data.extend_from_slice(format!("line {} of the zfs sample {}\n", i % 37, i % 5).as_bytes());
    }
    data.extend(std::iter::repeat_n(0u8, 3000));
    data.extend((0..997u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));

    let z = common::codecs::lzjb_compress(&data).unwrap();
    assert!(z.len() < data.len());
    assert_eq!(decompress(kind::LZJB, &z, data.len()).unwrap(), data);
    let l = common::codecs::lz4_zfs_compress(&data);
    assert!(l.len() < data.len());
    let mut padded = l.clone();
    padded.resize(l.len() + 100, 0);
    assert_eq!(decompress(kind::LZ4, &padded, data.len()).unwrap(), data);
    let zl = common::codecs::zle_compress(&data, 64);
    assert_eq!(decompress(kind::ZLE, &zl, data.len()).unwrap(), data);
    let frame =
        ruzstd::encoding::compress_to_vec(&data[..], ruzstd::encoding::CompressionLevel::Fastest);
    let zs = common::codecs::zstd_zfs_frame(&frame, 3);
    assert_eq!(decompress(kind::ZSTD, &zs, data.len()).unwrap(), data);
    for small in [&b""[..], b"a", b"abcdabcdabcdabcd", b"0123456789abc"] {
        let c = common::codecs::lz4_zfs_compress(small);
        assert_eq!(lz4_zfs_decompress(&c, small.len()).unwrap(), small);
    }
}
