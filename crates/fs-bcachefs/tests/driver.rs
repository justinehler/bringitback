//! End-to-end driver tests on synthetic bcachefs images.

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

use bib_fs::{
    conformance, BibFsError, BlockDevice, BlockSweep, EntryKind, EntrySource, FilesystemDriver,
    FilesystemKind, FsEntry, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode,
    ScanOptions, SweepObserver, SweepReport, UnlockCredentials,
};
use bib_io::MemoryBlockDevice;
use common::{build, Fixture, Variant, BUCKET, ORPHAN_BUCKET, T0_NS};
use fs_bcachefs::BcachefsDriver;

fn fixture(v: Variant) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    static C: OnceLock<Fixture> = OnceLock::new();
    static D: OnceLock<Fixture> = OnceLock::new();
    static E: OnceLock<Fixture> = OnceLock::new();
    static F: OnceLock<Fixture> = OnceLock::new();
    match v {
        Variant::Clean => A.get_or_init(|| build(Variant::Clean)),
        Variant::Unclean => B.get_or_init(|| build(Variant::Unclean)),
        Variant::Encrypted => C.get_or_init(|| build(Variant::Encrypted)),
        Variant::EncryptedUnsealedExtent => {
            D.get_or_init(|| build(Variant::EncryptedUnsealedExtent))
        }
        Variant::Subvolumes => E.get_or_init(|| build(Variant::Subvolumes)),
        Variant::ReusedInode => F.get_or_init(|| build(Variant::ReusedInode)),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    BcachefsDriver.open(dev).expect("open")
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

fn scan_w(fs: &dyn MountedFs, mode: ScanMode) -> (Vec<FsEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    let entries = latest(entries);
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    (entries, warnings)
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    scan_w(fs, mode).0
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
fn probe_superblock_fields_and_backup() {
    let f = fixture(Variant::Clean);
    let p = BcachefsDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .expect("probe");
    assert_eq!(p.kind, FilesystemKind::Bcachefs);
    assert_eq!(p.confidence, ProbeConfidence::Definite);
    assert_eq!(p.label.as_deref(), Some("testbcfs"));
    assert_eq!(
        p.uuid.as_deref(),
        Some("abcdef01-2345-4678-9abc-def012345678")
    );
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.total_bytes, f.image.len() as u64);
    assert!(!p.encrypted);
    assert_eq!(p.details["version"], "1.20");
    assert_eq!(p.details["btree_node_size"], 16384);
    assert_eq!(p.details["clean"], true);
    let fields: Vec<String> = serde_json::from_value(p.details["fields"].clone()).unwrap();
    for want in [
        "members_v1",
        "journal",
        "replicas",
        "clean",
        "ext",
        "downgrade",
    ] {
        assert!(fields.iter().any(|x| x == want), "{want} in {fields:?}");
    }
    assert!(conformance::probe_garbage(&BcachefsDriver)
        .iter()
        .all(|m| !m));

    // A damaged primary falls back to the layout's backup copy.
    let mut img = f.image.clone();
    img[4096 + 300] ^= 0xFF;
    let p = BcachefsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .unwrap();
    assert_eq!(p.details["superblock_offset"], 136 * 512);
    assert_eq!(p.confidence, ProbeConfidence::High);
    let fs = open(img);
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    find(&e, "/docs/readme.txt");
}

#[test]
fn live_tree_codecs_inline_and_inode_versions() {
    for v in [Variant::Clean, Variant::Unclean] {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let (e, warnings) = scan_w(fs.as_ref(), ScanMode::FastOnly);
        for (path, data) in &f.files {
            if path.starts_with('/') {
                let x = find(&e, path);
                assert_eq!(x.source, EntrySource::Live, "{v:?} {path}");
                assert_eq!(&read_all(fs.as_ref(), x), data, "{v:?} {path}");
            }
        }
        // Plain + LZ4 + partial zstd + gzip; reads across codec boundaries.
        let big = find(&e, "/docs/big.bin");
        assert_eq!(big.fs_meta["compressed"].as_array().unwrap().len(), 3);
        let want = &f.files["/docs/big.bin"];
        for (off, len) in [
            (16 * 512 - 7, 20usize),
            (32 * 512 - 100, 300),
            (48 * 512 - 1, 600),
        ] {
            let mut b = vec![0u8; len];
            let n = fs.read_entry_at(big, off as u64, &mut b).unwrap();
            assert_eq!(&b[..n], &want[off..off + n], "{v:?} at {off}");
        }
        let link = find(&e, "/docs/link");
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(read_all(fs.as_ref(), link), b"readme.txt");
        assert_eq!(find(&e, "/docs/v1.txt").fs_meta["inode_version"], "inode");
        assert_eq!(
            find(&e, "/docs/v2.txt").fs_meta["inode_version"],
            "inode_v2"
        );
        let readme = find(&e, "/docs/readme.txt");
        assert_eq!(readme.fs_meta["inode_version"], "inode_v3");
        let ms = (T0_NS + 4098 * 1_000_000_000) / 1_000_000;
        assert_eq!(readme.created, Some(ms as i64));
        assert_eq!(readme.modified, Some(ms as i64 + 1));
        assert_eq!(readme.accessed, Some(ms as i64 + 3));
        assert_eq!(find(&e, "/photos/b.jpg").parent_id, Some(4102));
        // A dirent in a snapshot outside the main subvolume's chain is invisible.
        assert!(e.iter().all(|x| x.name != "snapshot_only.txt"));
        // Overridden keys: the inode, dirent and extent of a deleted file.
        let old = find(&e, "/docs/old.txt");
        assert!(old.deleted);
        assert_eq!(old.source, EntrySource::DeletedFast);
        assert_eq!(read_all(fs.as_ref(), old), f.files["old"]);
        assert_eq!(old.health, RecoveryHealth::Intact);
        match v {
            Variant::Unclean => {
                let j = find(&e, "/docs/journal_new.txt");
                assert_eq!(j.source, EntrySource::Live);
                assert_eq!(read_all(fs.as_ref(), j), f.files["journal_new"]);
                assert!(
                    warnings.iter().any(|w| w.contains("replayed")),
                    "{warnings:?}"
                );
            }
            _ => assert!(e.iter().all(|x| x.name != "journal_new.txt")),
        }
    }
}

#[test]
fn deep_scan_journal_history_and_orphaned_nodes() {
    for v in [Variant::Clean, Variant::Unclean] {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let a = find(&e, "/docs/ancient.txt");
        assert_eq!(a.source, EntrySource::DeletedJournal);
        assert_eq!(read_all(fs.as_ref(), a), f.files["ancient"]);
        let lost = find(&e, "/docs/lost_photo.jpg");
        assert_eq!(lost.source, EntrySource::DeletedOrphan);
        assert_eq!(read_all(fs.as_ref(), lost), f.files["lost"]);
        assert_eq!(lost.health, RecoveryHealth::Intact);
        let d = find(&e, "/old_dir");
        assert_eq!(d.kind, EntryKind::Directory);
        assert!(d.deleted);
        assert_eq!(
            read_all(fs.as_ref(), find(&e, "/old_dir/inner.txt")),
            f.files["inner"]
        );
        if v == Variant::Clean {
            let j = find(&e, "/docs/journal_new.txt");
            assert_eq!(j.source, EntrySource::DeletedJournal);
        }
        assert_eq!(e.iter().filter(|x| x.name == "readme.txt").count(), 1);
    }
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
fn fused_sweep_streams_orphans_mid_sweep() {
    let f = fixture(Variant::Clean);
    let fs = open(f.image.clone());
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    let mut sweep = TestSweep {
        dev: f.image.clone(),
        chunk: 512 << 10,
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
    assert_eq!(chunks, f.image.len().div_ceil(512 << 10));
    let last = log
        .iter()
        .position(|l| l == &format!("chunk {}", chunks - 1))
        .unwrap();
    let pos = |s: &str| log.iter().position(|l| l == s).unwrap_or(usize::MAX);
    assert!(pos("entry /docs/lost_photo.jpg") < last, "{log:#?}");
    assert!(pos("entry /old_dir/inner.txt") < last);
    let e = latest(all);
    assert!(conformance::check_entries(&e).is_empty());

    // Stopped before the orphans' bucket: Cancelled, journal finds still emitted.
    let mut sweep = TestSweep {
        dev: f.image.clone(),
        chunk: BUCKET,
        log: Rc::new(RefCell::new(Vec::new())),
        stop_after: Some(ORPHAN_BUCKET - 2),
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
    find(&got, "/docs/ancient.txt");
    assert!(got.iter().all(|x| x.name != "lost_photo.jpg"));
}

#[test]
fn allocation_map_from_live_metadata() {
    let f = fixture(Variant::Clean);
    let fs = open(f.image.clone());
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(bm.block_size(), 4096);
    // Superblock area, live data and live nodes are in use; orphans' data is free.
    assert_eq!(
        bm.is_range_allocated(4096, 4096),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(10 * BUCKET as u64, 4096),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(5 * BUCKET as u64, 16384),
        RecoveryHealth::Overwritten
    );
    assert_eq!(
        bm.is_range_allocated(30 * BUCKET as u64, 8192),
        RecoveryHealth::Intact
    );
}

fn password(p: &str) -> UnlockCredentials {
    UnlockCredentials {
        password: Some(p.into()),
        recovery_key: None,
    }
}

#[test]
fn encrypted_volume_is_locked_until_unlocked() {
    let f = fixture(Variant::Encrypted);
    let p = BcachefsDriver
        .probe(&MemoryBlockDevice::new(f.image.clone()))
        .unwrap();
    assert!(p.encrypted);
    let info = p.encryption_info.unwrap();
    assert!(info.scheme.contains("ChaCha20"));
    assert!(info.unlockable_with_password);
    assert_eq!(p.details["encryption"]["kdf"], "scrypt");
    assert_eq!(p.details["encryption"]["scrypt_n_log2"], 10);
    assert_eq!(p.details["encryption"]["passphrase_protected"], true);
    // Nothing on disk is plaintext.
    let readme = &f.files["/docs/readme.txt"];
    assert!(!f.image.windows(32).any(|w| w == &readme[..32]));
    assert!(!f.image.windows(9).any(|w| w == b"readme.tx"));

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
    let mut fs = BcachefsDriver.open(dev).unwrap();
    assert!(fs.info().encrypted);
    assert_eq!(fs.info().details["locked"], true);
    let r = fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |_| {});
    assert!(matches!(r, Err(BibFsError::Locked(_))), "{r:?}");
    assert!(fs.allocation_bitmap().is_err());
    // Wrong or missing passphrases are rejected and leave it locked.
    assert!(matches!(
        fs.unlock(&password("hunter2")),
        Err(BibFsError::BadCredentials)
    ));
    assert!(matches!(
        fs.unlock(&UnlockCredentials::default()),
        Err(BibFsError::BadCredentials)
    ));
    assert_eq!(fs.info().details["locked"], true);

    fs.unlock(&password(common::PASSPHRASE)).unwrap();
    assert_eq!(fs.info().details["locked"], false);
    // Unlocking again is a no-op.
    fs.unlock(&password("hunter2")).unwrap();
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    for (path, data) in f.files.iter().filter(|(p, _)| p.starts_with('/')) {
        let x = find(&e, path);
        assert_eq!(x.source, EntrySource::Live, "{path}");
        assert_eq!(&read_all(fs.as_ref(), x), data, "{path}");
    }
    // Every extent of big.bin (plain, LZ4, partial zstd, gzip) is sealed; reads
    // across their boundaries.
    let big = find(&e, "/docs/big.bin");
    let sealed = big.fs_meta["compressed"].as_array().unwrap();
    assert_eq!(sealed.len(), 4);
    assert!(sealed.iter().all(|c| c.get("nonce").is_some()));
    let want = &f.files["/docs/big.bin"];
    for (off, len) in [
        (16 * 512 - 7, 20usize),
        (32 * 512 - 100, 300),
        (48 * 512 - 1, 600),
    ] {
        let mut b = vec![0u8; len];
        let n = fs.read_entry_at(big, off as u64, &mut b).unwrap();
        assert_eq!(&b[..n], &want[off..off + n], "at {off}");
    }
    assert_eq!(read_all(fs.as_ref(), find(&e, "/docs/link")), b"readme.txt");
    let old = find(&e, "/docs/old.txt");
    assert!(old.deleted);
    assert_eq!(read_all(fs.as_ref(), old), f.files["old"]);
    assert!(e.iter().all(|x| x.name != "journal_new.txt"));

    // Journal history and orphaned nodes decrypt too.
    let e = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let a = find(&e, "/docs/ancient.txt");
    assert_eq!(a.source, EntrySource::DeletedJournal);
    assert_eq!(read_all(fs.as_ref(), a), f.files["ancient"]);
    let lost = find(&e, "/docs/lost_photo.jpg");
    assert_eq!(lost.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), lost), f.files["lost"]);
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/old_dir/inner.txt")),
        f.files["inner"]
    );
    assert!(find(&e, "/docs/journal_new.txt").deleted);

    // Entries listed after unlocking cannot be read through a locked mount.
    let x = find(&e, "/docs/readme.txt").clone();
    let locked = open(f.image.clone());
    let mut buf = [0u8; 16];
    assert!(matches!(
        locked.read_entry_at(&x, 0, &mut buf),
        Err(BibFsError::Locked(_))
    ));
}

#[test]
fn tampered_encrypted_extents_fail_their_mac() {
    let f = fixture(Variant::Encrypted);
    let mut fs = open(f.image.clone());
    fs.unlock(&password(common::PASSPHRASE)).unwrap();
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    let photo = find(&e, "/photos/a.jpg").clone();
    let phys = photo.fs_meta["compressed"][0]["phys"].as_u64().unwrap() as usize;
    let mut img = f.image.clone();
    img[phys + 100] ^= 0x80;
    let mut fs = open(img);
    fs.unlock(&password(common::PASSPHRASE)).unwrap();
    let mut buf = vec![0u8; 64];
    assert!(matches!(
        fs.read_entry_at(&photo, 0, &mut buf),
        Err(BibFsError::Corrupt(_))
    ));
}

#[test]
fn damaged_roots_fall_back_to_the_node_sweep() {
    let f = fixture(Variant::Clean);
    let mut img = f.image.clone();
    // Destroy the inodes interior root and the dirents leaf.
    for slot in [1usize, 4] {
        let o = 5 * BUCKET + slot * 16384;
        img[o..o + 16384].fill(0);
    }
    let fs = open(img);
    let (e, warnings) = scan_w(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(
        warnings.iter().any(|w| w.contains("inodes btree")),
        "{warnings:?}"
    );
    // Orphaned nodes are still recovered.
    assert!(e.iter().any(|x| x.name == "lost_photo.jpg"));
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let fs = open(f.image.clone());
    assert!(matches!(
        fs.scan(&opts, &mut |_| {}),
        Err(BibFsError::Cancelled)
    ));
}

#[test]
fn cleartext_nodes_are_rejected_on_passphrase_protected_volumes() {
    // Someone without the key replaces the sealed dirents leaf with a cleartext one
    // (valid CRC-32C) naming a file of their choosing. The bset checksum type is not
    // authenticated, so it must not downgrade the node to an unauthenticated one.
    let f = fixture(Variant::Encrypted);
    let mut img = f.image.clone();
    let forged = common::cleartext_dirents_leaf(
        0xD1,
        &[
            (common::ROOT, 0x100, 4097, 4, "docs"),
            (4097, 0x110, 4098, 8, "planted.txt"),
        ],
    );
    let at = common::node_offset(4);
    img[at..at + forged.len()].copy_from_slice(&forged);
    let mut fs = open(img);
    fs.unlock(&password(common::PASSPHRASE)).unwrap();
    let (e, warnings) = scan_w(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(
        e.iter().all(|x| x.name != "planted.txt"),
        "a forged cleartext node was trusted"
    );
    assert!(
        warnings.iter().any(|w| w.contains("dirents btree")),
        "{warnings:?}"
    );
    // Sealed nodes are still read (the orphaned dirents leaf names this one).
    assert!(e.iter().any(|x| x.name == "lost_photo.jpg"));
}

#[test]
fn unsealed_extents_on_encrypted_volumes_are_errors_not_data() {
    let f = fixture(Variant::EncryptedUnsealedExtent);
    let mut fs = open(f.image.clone());
    fs.unlock(&password(common::PASSPHRASE)).unwrap();
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    let readme = find(&e, "/docs/readme.txt");
    assert!(
        readme.fs_meta["unreadable"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("not sealed"),
        "{:?}",
        readme.fs_meta
    );
    let mut buf = vec![0u8; 64];
    assert!(matches!(
        fs.read_entry_at(readme, 0, &mut buf),
        Err(BibFsError::Corrupt(_))
    ));
    // Sealed files still read.
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/photos/a.jpg")),
        f.files["/photos/a.jpg"]
    );
    // With encryption switched off (no passphrase) unsealed extents are legitimate.
    let f = fixture(Variant::Clean);
    let fs = open(f.image.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/docs/readme.txt")),
        f.files["/docs/readme.txt"]
    );
}

#[test]
fn damaged_compressed_extents_are_errors_not_zeros() {
    let f = fixture(Variant::Clean);
    let fs = open(f.image.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    let big = find(&e, "/docs/big.bin").clone();
    let gz = big.fs_meta["compressed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["codec_name"] == "gzip")
        .unwrap()
        .clone();
    let phys = gz["phys"].as_u64().unwrap() as usize;
    let logical = gz["logical"].as_u64().unwrap();
    let mut img = f.image.clone();
    img[phys..phys + 64].fill(0xFF);
    let fs = open(img);
    let mut buf = vec![0u8; 512];
    let r = fs.read_entry_at(&big, logical, &mut buf);
    assert!(matches!(r, Err(BibFsError::Corrupt(_))), "{r:?}");
    // Other parts of the file still read.
    let n = fs.read_entry_at(&big, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], &f.files["/docs/big.bin"][..n]);
}

#[test]
fn subvolumes_snapshots_and_overlapping_extents() {
    let f = fixture(Variant::Subvolumes);
    let fs = open(f.image.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    // A separate subvolume is read through its own snapshot.
    let inside = find(&e, "/sub/inside.txt");
    assert_eq!(read_all(fs.as_ref(), inside), common::INSIDE);
    assert_eq!(inside.fs_meta["subvolume"], 2);
    // The root subvolume's own snapshot overrides sectors 8..24 of big.bin: the
    // nearer snapshot wins where the keys overlap (across a plain and an LZ4
    // extent), and only there.
    let big = &f.files["/docs/big.bin"];
    let mut want = big.clone();
    want[8 * 512..24 * 512].copy_from_slice(&common::override_data());
    assert_eq!(read_all(fs.as_ref(), find(&e, "/docs/big.bin")), want);
    // The snapshot subvolume still sees the original file, under its own ids.
    let snap_big = find(&e, "/snap/docs/big.bin");
    assert_eq!(&read_all(fs.as_ref(), snap_big), big);
    assert_ne!(snap_big.id, find(&e, "/docs/big.bin").id);
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/snap/photos/b.jpg")),
        f.files["/photos/b.jpg"]
    );
    // Keys of a snapshot no subvolume reaches stay hidden.
    assert!(e.iter().all(|x| x.name != "snapshot_only.txt"));
    let mut ids: Vec<u64> = e.iter().map(|x| x.id).collect();
    ids.sort_unstable();
    let n = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), n, "duplicate ids");
}

#[test]
fn sweep_chunking_does_not_change_results() {
    for v in [Variant::Clean, Variant::Unclean] {
        let f = fixture(v);
        let dev = MemoryBlockDevice::new(f.image.clone());
        let fs = open(f.image.clone());
        conformance::assert_sweep_chunk_invariance(
            fs.as_ref(),
            &dev,
            &conformance::SweepCheck::default(),
        );
    }
}

#[test]
fn older_generation_of_a_reused_inode_number_is_kept() {
    let f = fixture(Variant::ReusedInode);
    let fs = open(f.image.clone());
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let e = scan(fs.as_ref(), mode);
        // The live file owns inode 4110 now...
        let new = find(&e, "/docs/new.txt");
        assert!(!new.deleted);
        assert_eq!(new.id, 4110);
        assert_eq!(read_all(fs.as_ref(), new), common::REUSED);
        // ...and the deleted file that had it before is a separate entry with its own
        // name and content (not hidden behind the live inode, not mixed with it).
        let old = find(&e, "/docs/old.txt");
        assert!(old.deleted, "{mode:?}");
        assert_ne!(old.id, new.id);
        assert_eq!(old.fs_meta["inode"], 4110);
        assert_eq!(old.fs_meta["generation"], 7);
        assert_eq!(
            old.fs_meta["inode_reused_by_generation"],
            serde_json::json!([8])
        );
        assert_eq!(read_all(fs.as_ref(), old), f.files["old"], "{mode:?}");
    }
    // Without reuse, the same deleted file keeps its plain inode id.
    let clean = fixture(Variant::Clean);
    let fs = open(clean.image.clone());
    let e = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(find(&e, "/docs/old.txt")
        .fs_meta
        .get("inode_reused_by_generation")
        .is_none());
}
