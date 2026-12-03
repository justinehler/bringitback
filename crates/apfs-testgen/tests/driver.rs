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
