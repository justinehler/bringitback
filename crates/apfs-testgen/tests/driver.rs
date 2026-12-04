//! `fs_apfs::ApfsDriver` through the universal `bib-fs` contract, the way the engine
//! drives it: discover partitions, slice, probe, open, scan, score, read.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::Arc;

use apfs_testgen::{fixtures, Fixture};
use bib_fs::{
    conformance, DriverRegistry, EntryKind, EntrySource, FilesystemKind, FsEntry, HistoryKind,
    MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
    UnlockCredentials,
};
use bib_io::BlockDevice;
use bib_partitions::{discover_partitions, PartitionTypeHint};
use fs_apfs::ApfsDriver;

fn registry() -> DriverRegistry {
    DriverRegistry::new().with(Arc::new(ApfsDriver::new()))
}

/// Finds the APFS partition and returns it as its own device.
fn partition(f: &Fixture) -> Arc<dyn BlockDevice> {
    let disk: Arc<dyn BlockDevice> = Arc::new(f.device());
    let table = discover_partitions(disk.as_ref()).unwrap();
    let p = table
        .partitions
        .iter()
        .find(|p| p.type_hint == PartitionTypeHint::Apfs)
        .expect("APFS partition");
    assert_eq!(p.offset_bytes, f.container_offset);
    Arc::new(p.slice(disk))
}

fn mount(f: &Fixture) -> Box<dyn MountedFs> {
    let dev = partition(f);
    let reg = registry();
    let matches = reg.probe_all(dev.as_ref());
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].result.kind, FilesystemKind::Apfs);
    assert_eq!(matches[0].result.confidence, ProbeConfidence::Definite);
    let (_, fs) = reg.open_best(dev).unwrap();
    fs
}

struct Scan {
    entries: Vec<FsEntry>,
    phases: Vec<String>,
    warnings: Vec<String>,
    history: usize,
}

fn scan(fs: &dyn MountedFs, opts: &ScanOptions) -> Scan {
    let mut s = Scan {
        entries: Vec::new(),
        phases: Vec::new(),
        warnings: Vec::new(),
        history: 0,
    };
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => s.entries.extend(b),
        ScanEvent::PhaseChanged { phase } => s.phases.push(phase),
        ScanEvent::Warning(w) => s.warnings.push(w),
        ScanEvent::HistoryPoints(h) => s.history += h.len(),
        ScanEvent::Progress { .. } => {}
    })
    .unwrap();
    let problems = conformance::check_entries(&s.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    s
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 7001]; // odd size: exercise unaligned offsets
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn by_path(entries: &[FsEntry]) -> BTreeMap<String, &FsEntry> {
    entries.iter().map(|e| (e.path.clone(), e)).collect()
}

#[test]
fn live_tree_through_the_contract() {
    let f = fixtures::standard();
    let mut fs = mount(&f);
    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some(f.volume_name.as_str()));
    assert!(!info.encrypted);
    assert_eq!(info.block_size, 4096);
    fs.unlock(&UnlockCredentials::default()).unwrap(); // no-op when unencrypted

    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    assert!(!s.phases.is_empty());
    let map = by_path(&s.entries);
    let root = map[&format!("/{}", f.volume_name)];
    assert_eq!(root.kind, EntryKind::Directory);
    assert_eq!(root.parent_id, None);
    assert!(s
        .entries
        .iter()
        .all(|e| !e.deleted && e.source == EntrySource::Live));
    for d in &f.dirs {
        let e = map
            .get(&format!("/{}/{d}", f.volume_name))
            .unwrap_or_else(|| panic!("dir {d}"));
        assert_eq!(e.kind, EntryKind::Directory);
    }
    // Hard links are reported once, at the inode's primary name.
    let alias = |p: &str| -> Vec<String> {
        let mut v = vec![p.to_string()];
        for (a, b) in &f.hardlinks {
            if a == p {
                v.push(b.clone());
            } else if b == p {
                v.push(a.clone());
            }
        }
        v
    };
    for (p, data) in &f.files {
        let e = alias(p)
            .iter()
            .find_map(|q| map.get(&format!("/{}/{q}", f.volume_name)).copied())
            .unwrap_or_else(|| panic!("file {p}"));
        assert_eq!(e.kind, EntryKind::File);
        assert_eq!(e.size, data.len() as u64, "size of {p}");
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert!(e.modified.is_some());
        assert_eq!(&read_all(fs.as_ref(), e), data, "content of {p}");
    }
    for (p, target) in &f.symlinks {
        let e = map[&format!("/{}/{p}", f.volume_name)];
        assert_eq!(e.kind, EntryKind::Symlink);
        let mut buf = vec![0u8; 4096];
        let n = fs.read_entry_at(e, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], target.as_bytes());
    }
    // Raw reads see the partition, not the whole disk.
    let mut nx = [0u8; 36];
    fs.read_raw_bytes(0, &mut nx).unwrap();
    assert_eq!(&nx[32..36], b"NXSB");
}

#[test]
fn deleted_files_from_older_checkpoints() {
    let f = fixtures::multi_checkpoint();
    let fs = mount(&f);

    let points = fs.history_points().unwrap();
    assert_eq!(
        points.iter().map(|p| p.sequence).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert!(points.iter().all(|p| p.kind == HistoryKind::Checkpoint));
    assert!(points[2].label.contains("current"));
    assert!(points[2].entry_count.is_some());

    // FastOnly: nothing deleted.
    let fast = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(fast.entries.iter().all(|e| !e.deleted));

    // DeepMetadata: deleted files come back from checkpoint 2, intact.
    let deep = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));
    assert_eq!(deep.history, 3);
    let map = by_path(&deep.entries);
    let projects = map[&format!("/{}/Projects", f.volume_name)];
    assert!(projects.deleted);
    assert_eq!(projects.kind, EntryKind::Directory);
    for (p, data) in &f.deleted {
        let e = map
            .get(&format!("/{}/{p}", f.volume_name))
            .unwrap_or_else(|| panic!("deleted {p}"));
        assert!(e.deleted);
        assert_eq!(e.source, EntrySource::DeletedCheckpoint);
        assert_eq!(e.health, RecoveryHealth::Intact, "{p}");
        assert_eq!(e.fs_meta["xid"], 2);
        assert_eq!(&read_all(fs.as_ref(), e), data, "content of deleted {p}");
    }
    // Live files are still there exactly once.
    assert!(map.contains_key(&format!("/{}/Base/keep.txt", f.volume_name)));

    // Scanning one history point, deleted entries only (plus their ancestors).
    let opts = ScanOptions {
        include_live: false,
        history_id: Some(points[1].id.clone()),
        ..ScanOptions::new(ScanMode::FastOnly)
    };
    let hist = scan(fs.as_ref(), &opts);
    let deleted: Vec<_> = hist.entries.iter().filter(|e| e.deleted).collect();
    assert_eq!(
        deleted.iter().filter(|e| e.kind == EntryKind::File).count(),
        f.deleted.len()
    );
    assert!(!hist
        .entries
        .iter()
        .any(|e| e.path.ends_with("Base/keep.txt")));

    // The allocation bitmap marks the deleted blocks free.
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    for exts in f.deleted_extents.values() {
        for x in exts {
            let off = x.phys * 4096;
            assert_eq!(bm.is_range_allocated(off, 4096), RecoveryHealth::Intact);
        }
    }

    // Unknown history ids are rejected.
    let bad = ScanOptions {
        history_id: Some("checkpoint:99".into()),
        ..ScanOptions::default()
    };
    assert!(fs.scan(&bad, &mut |_| {}).is_err());
}

#[test]
fn cancellation_is_honoured() {
    let f = fixtures::standard();
    let fs = mount(&f);
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        fs.scan(&opts, &mut |_| {}),
        Err(bib_fs::BibFsError::Cancelled)
    ));
}

#[test]
fn whole_disk_and_raw_container_also_open() {
    let f = fixtures::standard_raw_container();
    let dev: Arc<dyn BlockDevice> = Arc::new(f.device());
    let (m, fs) = registry().open_best(dev).unwrap();
    assert_eq!(m.result.kind, FilesystemKind::Apfs);
    assert!(!scan(fs.as_ref(), &ScanOptions::default())
        .entries
        .is_empty());
}

#[test]
fn probe_rejects_garbage_without_panicking() {
    assert!(conformance::probe_garbage(&ApfsDriver::new())
        .iter()
        .all(|&hit| !hit));
}

#[test]
fn scan_events_serialize_for_the_ui() {
    let f = fixtures::standard();
    let fs = mount(&f);
    let mut events = Vec::new();
    fs.scan(&ScanOptions::default(), &mut |e| events.push(e))
        .unwrap();
    for ev in &events {
        let json = serde_json::to_string(ev).unwrap();
        let back: ScanEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, ev);
    }
    let json = serde_json::to_value(fs.info()).unwrap();
    assert_eq!(json["kind"], "apfs");
    assert_eq!(json["confidence"], "definite");
}

fn deep(fs: &dyn MountedFs) -> Scan {
    scan(fs, &ScanOptions::new(ScanMode::DeepMetadata))
}

fn find_deleted<'a>(entries: &'a [FsEntry], path: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.deleted && e.path == path)
        .unwrap_or_else(|| {
            let deleted: Vec<_> = entries
                .iter()
                .filter(|e| e.deleted)
                .map(|e| &e.path)
                .collect();
            panic!("deleted {path} not recovered; deleted entries: {deleted:#?}")
        })
}

#[test]
fn orphaned_leaves_rebuild_deleted_folders() {
    let f = fixtures::orphaned_leaves();
    let fs = mount(&f);
    // The deleted tree is in no checkpoint any more.
    let fast = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(fast.entries.iter().all(|e| !e.deleted));
    let s = deep(fs.as_ref());
    for dir in ["Doomed", "Doomed/Sub"] {
        let e = find_deleted(&s.entries, &format!("/{}/{dir}", f.volume_name));
        assert_eq!(e.kind, EntryKind::Directory);
        assert_eq!(e.source, EntrySource::DeletedOrphan);
    }
    for (p, data) in &f.deleted {
        let e = find_deleted(&s.entries, &format!("/{}/{p}", f.volume_name));
        assert_eq!(e.source, EntrySource::DeletedOrphan, "{p}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{p}");
        assert_eq!(e.fs_meta["orphan"], true);
        assert_eq!(&read_all(fs.as_ref(), e), data, "content of carved {p}");
    }
    // Live entries are not duplicated by the carved (older) copies of their records.
    let live: Vec<_> = s.entries.iter().filter(|e| !e.deleted).collect();
    assert_eq!(live.len(), fast.entries.len());
    // Cancellation reaches the carving phase too.
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    let flag = Arc::clone(&opts.stop_flag);
    let mut batches = 0;
    let r = fs.scan(&opts, &mut |ev| {
        if let ScanEvent::Progress { phase, .. } = ev {
            if phase.contains("orphaned") {
                batches += 1;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
    assert!(matches!(r, Err(bib_fs::BibFsError::Cancelled)));
    assert!(batches > 0);
}

#[test]
fn parentless_orphans_are_grouped_under_the_orphan_directory() {
    let f = fixtures::orphaned_lost_parent();
    let fs = mount(&f);
    let s = deep(fs.as_ref());
    let orphan_root = format!("{}/{}/", bib_fs::ORPHAN_DIR, f.volume_name);
    let mut recovered = 0;
    for (p, data) in &f.deleted {
        let name = p.rsplit('/').next().unwrap();
        let Some(e) = s
            .entries
            .iter()
            .find(|e| e.deleted && e.name == name && e.kind == EntryKind::File)
        else {
            continue; // its own record was in the wiped leaf
        };
        assert!(
            e.path.starts_with(&orphan_root),
            "{p} should be under {orphan_root}, got {}",
            e.path
        );
        if p.ends_with("Sub/inner.txt") {
            assert!(e.path.ends_with("/Sub/inner.txt"), "{}", e.path);
        }
        assert_eq!(&read_all(fs.as_ref(), e), data, "{p}");
        recovered += 1;
    }
    assert!(
        recovered >= 2,
        "recovered {recovered} of {}",
        f.deleted.len()
    );
    // The lost directory is represented by a synthetic folder named after its inode.
    assert!(s.entries.iter().any(|e| e.kind == EntryKind::Directory
        && e.path.starts_with(&orphan_root)
        && e.name.starts_with('#')
        && e.fs_meta["synthetic"] == true));
}

#[test]
fn stale_records_in_node_free_space_are_recovered() {
    let f = fixtures::stale_records();
    let fs = mount(&f);
    let fast = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(!fast.entries.iter().any(|e| e.name == "gone.txt"));
    let s = deep(fs.as_ref());
    let (p, data) = f.deleted.iter().next().unwrap();
    let e = find_deleted(&s.entries, &format!("/{}/{p}", f.volume_name));
    assert_eq!(e.source, EntrySource::DeletedOrphan);
    assert_eq!(e.fs_meta["stale_record"], true);
    assert_eq!(e.fs_meta["extents_from"], "extentref");
    assert_eq!(e.size, data.len() as u64);
    assert_eq!(e.health, RecoveryHealth::Intact);
    assert_eq!(&read_all(fs.as_ref(), e), data);
}

#[test]
fn snapshots_are_history_points_and_scannable() {
    let f = fixtures::snapshots();
    let fs = mount(&f);
    let points = fs.history_points().unwrap();
    let (snap_name, snap_xid) = f.snapshots[0].clone();
    let snap = points
        .iter()
        .find(|p| p.kind == HistoryKind::Snapshot)
        .expect("snapshot history point");
    assert_eq!(snap.sequence, snap_xid);
    assert!(snap.label.contains(&snap_name), "{}", snap.label);
    assert!(snap.timestamp.is_some() && snap.entry_count.is_some());
    assert!(points.windows(2).all(|w| w[0].sequence <= w[1].sequence));
    // The snapshot's xid fell out of the checkpoint ring.
    assert!(!points
        .iter()
        .any(|p| p.kind == HistoryKind::Checkpoint && p.sequence == snap_xid));

    let s = deep(fs.as_ref());
    for (p, data) in &f.deleted {
        let e = find_deleted(&s.entries, &format!("/{}/{p}", f.volume_name));
        assert_eq!(e.source, EntrySource::DeletedSnapshot, "{p}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{p}");
        assert_eq!(e.fs_meta["snapshot_xid"], snap_xid);
        assert_eq!(&read_all(fs.as_ref(), e), data, "{p} from the snapshot");
    }
    let map = by_path(&s.entries);
    assert!(!map[&format!("/{}/Base/after.txt", f.volume_name)].deleted);

    // Scanning the snapshot itself.
    let opts = ScanOptions {
        history_id: Some(snap.id.clone()),
        ..ScanOptions::new(ScanMode::FastOnly)
    };
    let one = scan(fs.as_ref(), &opts);
    let map = by_path(&one.entries);
    for p in f.deleted.keys() {
        let e = map[&format!("/{}/{p}", f.volume_name)];
        assert_eq!(e.source, EntrySource::DeletedSnapshot);
    }
    let keep = map[&format!("/{}/Base/keep.txt", f.volume_name)];
    assert_eq!(keep.source, EntrySource::Live);
    assert!(!map.contains_key(&format!("/{}/Base/after.txt", f.volume_name)));
    let bad = ScanOptions {
        history_id: Some(format!("snapshot:0:{}", snap_xid + 1000)),
        ..ScanOptions::default()
    };
    assert!(fs.scan(&bad, &mut |_| {}).is_err());
}

#[test]
fn encrypted_volume_unlocks_with_password_or_recovery_key() {
    let f = fixtures::encrypted();
    // Recovery key on one mount, password on another.
    for creds in [
        UnlockCredentials {
            password: None,
            recovery_key: f.recovery_key.clone(),
        },
        UnlockCredentials {
            password: f.password.clone(),
            recovery_key: None,
        },
    ] {
        let mut fs = mount(&f);
        let info = fs.info();
        assert!(info.encrypted);
        let ei = info.encryption_info.unwrap();
        assert!(ei.unlockable_with_password && ei.unlockable_with_recovery_key);
        assert!(ei.hardware_locked_reason.is_none());
        assert_eq!(
            info.details["volumes"][0]["encryption"]["hint"],
            "the usual"
        );
        let locked = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
        assert!(locked.entries.is_empty());
        assert!(locked.warnings.iter().any(|w| w.contains("unlocked")));
        assert!(matches!(
            fs.unlock(&UnlockCredentials {
                password: Some("Tr0ub4dor&3".into()),
                recovery_key: Some("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF".into()),
            }),
            Err(bib_fs::BibFsError::BadCredentials)
        ));
        fs.unlock(&creds).unwrap();
        fs.unlock(&creds).unwrap(); // idempotent
        assert_eq!(fs.info().details["volumes"][0]["unlocked"], true);
        let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
        let map = by_path(&s.entries);
        for (p, data) in &f.files {
            if f.hardlinks.iter().any(|(_, b)| b == p) {
                continue;
            }
            let e = map
                .get(&format!("/{}/{p}", f.volume_name))
                .unwrap_or_else(|| panic!("{p}"));
            assert_eq!(e.fs_meta["encrypted"], true);
            assert_eq!(&read_all(fs.as_ref(), e), data, "decrypted {p}");
        }
    }
    // Raw blocks really are ciphertext: plaintext of a file is nowhere on the disk.
    let marker = &f.files["Documents/readme.txt"];
    assert!(!f.image.windows(marker.len()).any(|w| w == &marker[..]));

    // Deep scan: the deleted file comes back from encrypted orphaned leaves.
    let mut fs = mount(&f);
    fs.unlock(&UnlockCredentials {
        password: f.password.clone(),
        recovery_key: None,
    })
    .unwrap();
    let s = deep(fs.as_ref());
    for (p, data) in &f.deleted {
        let e = find_deleted(&s.entries, &format!("/{}/{p}", f.volume_name));
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(&read_all(fs.as_ref(), e), data, "carved encrypted {p}");
    }
}

#[test]
fn hardware_locked_volume_is_reported_honestly() {
    let f = fixtures::hardware_locked();
    let mut fs = mount(&f);
    let ei = fs.info().encryption_info.unwrap();
    assert!(!ei.unlockable_with_password && !ei.unlockable_with_recovery_key);
    let reason = ei.hardware_locked_reason.expect("hardware lock explained");
    assert!(reason.contains("Secure Enclave"), "{reason}");
    assert!(matches!(
        fs.unlock(&UnlockCredentials {
            password: Some("anything".into()),
            recovery_key: None,
        }),
        Err(bib_fs::BibFsError::Locked(_))
    ));
}

#[test]
fn reformatted_container_recovers_the_previous_volume() {
    let f = fixtures::reformatted();
    let fs = mount(&f);
    assert_eq!(fs.info().label.as_deref(), Some("Fresh"));
    let fast = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(fast.entries.iter().all(|e| e.path.starts_with("/Fresh")));
    let s = deep(fs.as_ref());
    let old = f.recovered_volume.clone().unwrap();
    assert!(s.warnings.iter().any(|w| w.contains("orphaned superblock")));
    assert!(
        f.recovered.len() >= 10,
        "{} files expected",
        f.recovered.len()
    );
    for (p, data) in &f.recovered {
        let e = find_deleted(&s.entries, &format!("/{old}/{p}"));
        assert_eq!(e.source, EntrySource::DeletedOrphan, "{p}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{p}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{p} from the old volume");
    }
    // The new volume's file is live.
    let map = by_path(&s.entries);
    assert!(!map["/Fresh/welcome.txt"].deleted);
}

#[test]
fn lost_container_object_map_is_recovered_from_carved_superblocks() {
    let f = fixtures::lost_container_omap();
    let fs = mount(&f);
    let info = fs.info();
    assert!(info.details["degraded"].is_string(), "{}", info.details);
    let fast = scan(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
    assert!(fast.entries.is_empty());
    assert!(fast.warnings.iter().any(|w| w.contains("deep scan")));
    let s = deep(fs.as_ref());
    let vol = f.recovered_volume.clone().unwrap();
    for (p, data) in &f.recovered {
        let e = find_deleted(&s.entries, &format!("/{vol}/{p}"));
        assert_eq!(&read_all(fs.as_ref(), e), data, "{p}");
    }
}

#[test]
fn quick_formatted_gpt_and_block_zero_still_open_through_the_driver() {
    use bib_fs::FilesystemDriver;
    let f = fixtures::quick_formatted();
    // No partition table: the engine hands the whole disk to the driver.
    let dev: Arc<dyn BlockDevice> = Arc::new(f.device());
    assert!(ApfsDriver::new().probe(dev.as_ref()).is_none());
    let fs = ApfsDriver::new().open(dev).unwrap();
    let s = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));
    let map = by_path(&s.entries);
    for (p, data) in f.files.iter().take(12) {
        if let Some(e) = map.get(&format!("/{}/{p}", f.volume_name)) {
            assert_eq!(&read_all(fs.as_ref(), e), data, "{p}");
        }
    }
    assert!(map.contains_key(&format!("/{}/Documents/readme.txt", f.volume_name)));
}

/// A stand-in for the engine's carving sweep: reads `dev` from `start` in deliberately
/// odd-sized chunks (blocks straddle chunk boundaries) and stops after `limit` bytes.
struct TestSweep {
    dev: Arc<dyn BlockDevice>,
    start: u64,
    limit: u64,
    chunk: usize,
    runs: usize,
    bytes: u64,
}

impl TestSweep {
    fn new(dev: Arc<dyn BlockDevice>) -> Self {
        Self {
            dev,
            start: 0,
            limit: u64::MAX,
            chunk: 1_000_003,
            runs: 0,
            bytes: 0,
        }
    }
}

impl bib_fs::BlockSweep for TestSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, bib_fs::BibFsError> {
        self.runs += 1;
        let end = self.dev.len();
        let mut buf = vec![0u8; self.chunk];
        let mut off = self.start;
        while off < end && off - self.start < self.limit {
            let n = (end - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            self.bytes += n as u64;
            off += n as u64;
        }
        Ok(bib_fs::SweepReport {
            start_offset: self.start,
            bytes_scanned: off - self.start,
            complete: off >= end,
        })
    }
}

fn fused_scan(
    fs: &dyn MountedFs,
    sweep: &mut TestSweep,
) -> (Vec<FsEntry>, Vec<String>, Result<(), bib_fs::BibFsError>) {
    let mut entries = Vec::new();
    let mut phases = Vec::new();
    let r = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| match ev {
            ScanEvent::EntriesBatch(b) => entries.extend(b),
            ScanEvent::PhaseChanged { phase } => phases.push(phase),
            _ => {}
        },
        sweep,
    );
    (entries, phases, r)
}

fn entry_set(entries: &[FsEntry]) -> std::collections::BTreeSet<(String, bool, String)> {
    entries
        .iter()
        .map(|e| (e.path.clone(), e.deleted, format!("{:?}", e.source)))
        .collect()
}

/// The fused sweep (orphaned metadata classified from the engine's carving reads) finds
/// exactly what the standalone container sweep finds, reading the device once.
#[test]
fn fused_sweep_matches_the_standalone_container_sweep() {
    let cases: Vec<(&str, Fixture, bool)> = vec![
        ("orphaned_leaves", fixtures::orphaned_leaves(), false),
        (
            "orphaned_lost_parent",
            fixtures::orphaned_lost_parent(),
            false,
        ),
        ("stale_records", fixtures::stale_records(), false),
        ("reformatted", fixtures::reformatted(), false),
        (
            "lost_container_omap",
            fixtures::lost_container_omap(),
            false,
        ),
        // Whole disk: the container starts past the GPT, unaligned to the chunks.
        ("quick_formatted", fixtures::quick_formatted(), true),
    ];
    for (name, f, whole_disk) in cases {
        let open = || -> (Arc<dyn BlockDevice>, Box<dyn MountedFs>) {
            if whole_disk {
                use bib_fs::FilesystemDriver;
                let dev: Arc<dyn BlockDevice> = Arc::new(f.device());
                let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();
                (dev, fs)
            } else {
                let dev = partition(&f);
                let (_, fs) = registry().open_best(Arc::clone(&dev)).unwrap();
                (dev, fs)
            }
        };
        let (_, fs) = open();
        let standalone = scan(fs.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));
        let (dev, fs) = open();
        let mut sweep = TestSweep::new(Arc::clone(&dev));
        let (entries, phases, r) = fused_scan(fs.as_ref(), &mut sweep);
        r.unwrap();
        assert_eq!(sweep.runs, 1, "{name}: one sweep");
        assert_eq!(
            sweep.bytes,
            dev.len(),
            "{name}: the sweep covers the device once"
        );
        assert!(
            !phases
                .iter()
                .any(|p| p.contains("scanning container blocks")),
            "{name}: no separate container sweep"
        );
        let problems = conformance::check_entries(&entries);
        assert!(problems.is_empty(), "{name}: {problems:#?}");
        assert_eq!(
            entry_set(&entries),
            entry_set(&standalone.entries),
            "{name}: fused and standalone results differ"
        );
    }
}

#[test]
fn fused_sweep_with_an_unlocked_encrypted_volume() {
    let f = fixtures::encrypted();
    let creds = UnlockCredentials {
        password: f.password.clone(),
        recovery_key: None,
    };
    let mut a = mount(&f);
    a.unlock(&creds).unwrap();
    let standalone = scan(a.as_ref(), &ScanOptions::new(ScanMode::DeepMetadata));
    let mut b = mount(&f);
    b.unlock(&creds).unwrap();
    let mut sweep = TestSweep::new(partition(&f));
    let (entries, _, r) = fused_scan(b.as_ref(), &mut sweep);
    r.unwrap();
    assert_eq!(entry_set(&entries), entry_set(&standalone.entries));
}

/// A sweep stopped early still places the orphans seen so far and reports `Cancelled`;
/// fast scans and non-deep paths never use the sweep.
#[test]
fn fused_sweep_stopped_early_places_what_it_found() {
    let f = fixtures::orphaned_leaves();
    let fs = mount(&f);
    let dev = partition(&f);
    let mut sweep = TestSweep::new(Arc::clone(&dev));
    // Every orphaned leaf lies before this point; the rest of the container is not read.
    let past_orphans = (f.orphan_leaf_blocks.iter().max().unwrap() + 1) * u64::from(f.block_size);
    sweep.limit = past_orphans;
    let (entries, _, r) = fused_scan(fs.as_ref(), &mut sweep);
    assert!(matches!(r, Err(bib_fs::BibFsError::Cancelled)), "{r:?}");
    assert!(sweep.bytes < dev.len());
    for p in f.deleted.keys() {
        let e = find_deleted(&entries, &format!("/{}/{p}", f.volume_name));
        assert_eq!(e.source, EntrySource::DeletedOrphan);
    }

    let mut unused = TestSweep::new(dev);
    let mut n = 0;
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FastOnly),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                n += b.len();
            }
        },
        &mut unused,
    )
    .unwrap();
    assert!(n > 0);
    assert_eq!(unused.runs, 0, "a fast scan leaves the sweep to the engine");
}
