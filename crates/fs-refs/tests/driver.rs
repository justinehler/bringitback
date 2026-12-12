//! End-to-end driver tests on synthetic ReFS 1.x and 3.x images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::{Arc, OnceLock};

use bib_fs::conformance::{assert_sweep_chunk_invariance, SweepCheck};
use bib_fs::{
    conformance, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry,
    HistoryKind, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use common::{standard, Fixture, Ver, T_MS};
use fs_refs::RefsDriver;

const VERS: [Ver; 2] = [Ver::V1, Ver::V3];

fn fixture(v: Ver) -> &'static Fixture {
    static A: OnceLock<Fixture> = OnceLock::new();
    static B: OnceLock<Fixture> = OnceLock::new();
    match v {
        Ver::V1 => A.get_or_init(|| standard(Ver::V1)),
        Ver::V3 => B.get_or_init(|| standard(Ver::V3)),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    RefsDriver.open(dev).expect("open")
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
fn probe_both_versions() {
    for v in VERS {
        let f = fixture(v);
        let p = RefsDriver
            .probe(&MemoryBlockDevice::new(f.image.clone()))
            .expect("probe");
        assert_eq!(p.kind, FilesystemKind::ReFS);
        assert_eq!(p.confidence, ProbeConfidence::Definite, "{v:?}");
        assert_eq!(p.label.as_deref(), Some("BibReFS"));
        assert_eq!(p.block_size as u64, f.g.cluster);
        assert_eq!(p.total_bytes, f.image.len() as u64);
        assert_eq!(p.details["checkpoint_sequence"], 2);
        assert_eq!(p.details["checkpoints"], 2);
        assert_eq!(
            p.details["version"],
            if v == Ver::V3 { "3.4" } else { "1.2" }
        );
        assert_eq!(p.details["serial_number"], "0123456789ABCDEF");
    }
    assert!(conformance::probe_garbage(&RefsDriver).iter().all(|m| !m));
}

#[test]
fn live_tree_and_content() {
    for v in VERS {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        let hello = find(&entries, "/hello.txt", false);
        assert_eq!(read_all(fs.as_ref(), hello), b"Hello, ReFS!\n");
        assert_eq!(hello.modified, Some(T_MS));
        assert_eq!(hello.fs_meta["storage"], "resident");
        let notes = find(&entries, "/docs/notes.txt", false);
        assert_eq!(read_all(fs.as_ref(), notes), f.notes);
        let big = find(&entries, "/big.bin", false);
        assert_eq!(read_all(fs.as_ref(), big), f.big, "{v:?}");
        assert!(big.extents.iter().any(|e| e.phys_offset.is_none()));
        find(&entries, "/new.txt", false);
        assert_eq!(find(&entries, "/docs", false).kind, EntryKind::Directory);
        // The stale copy of notes.txt in node slack is not reported.
        assert_eq!(entries.iter().filter(|e| e.name == "notes.txt").count(), 1);
    }
}

#[test]
fn deleted_rows_from_node_slack() {
    for v in VERS {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::FastOnly);
        let old = find(&entries, "/old.txt", true);
        assert_eq!(old.source, EntrySource::DeletedFast);
        assert_eq!(old.health, RecoveryHealth::Intact);
        assert_eq!(read_all(fs.as_ref(), old), f.old);
        let gone = find(&entries, "/docs/gone.txt", true);
        assert_eq!(gone.health, RecoveryHealth::Partial { intact_ratio: 0.5 });
        let cs = f.g.cluster as usize;
        assert_eq!(&read_all(fs.as_ref(), gone)[..cs], &f.gone[..cs]);
        assert!(!entries.iter().any(|e| e.name == "sub"));
    }
}

#[test]
fn deep_scan_older_checkpoint_and_orphaned_nodes() {
    for v in VERS {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let entries = scan(fs.as_ref(), ScanMode::DeepMetadata);
        let sub = find(&entries, "/docs/sub", true);
        assert_eq!(sub.source, EntrySource::DeletedCheckpoint);
        let inner = find(&entries, "/docs/sub/inner.txt", true);
        assert_eq!(inner.parent_id, Some(sub.id));
        assert_eq!(read_all(fs.as_ref(), inner), b"inner");
        let swept = find(&entries, "/docs/swept.txt", true);
        assert_eq!(swept.source, EntrySource::DeletedOrphan);
        assert_eq!(read_all(fs.as_ref(), swept), b"swept");
        assert_eq!(entries.iter().filter(|e| e.name == "old.txt").count(), 1);
        assert_eq!(entries.iter().filter(|e| e.name == "gone.txt").count(), 1);
    }
}

#[test]
fn history_point_scan() {
    for v in VERS {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let hp = fs.history_points().unwrap();
        assert_eq!(hp.len(), 1);
        assert_eq!(hp[0].kind, HistoryKind::Checkpoint);
        assert_eq!(hp[0].id, "chkp:1");
        let mut opts = ScanOptions::new(ScanMode::FastOnly);
        opts.history_id = Some(hp[0].id.clone());
        let (entries, _) = scan_opts(fs.as_ref(), &opts);
        let old = find(&entries, "/old.txt", true);
        assert_eq!(old.source, EntrySource::DeletedCheckpoint);
        find(&entries, "/docs/sub/inner.txt", true);
        let hello = find(&entries, "/hello.txt", false);
        assert_eq!(hello.source, EntrySource::Live);
        assert!(!entries.iter().any(|e| e.name == "new.txt"));
        opts.history_id = Some("chkp:7".into());
        assert!(fs.scan(&opts, &mut |_| {}).is_err());
    }
}

#[test]
fn bitmap_and_fallbacks() {
    for v in VERS {
        let f = fixture(v);
        let fs = open(f.image.clone());
        let bm = fs.allocation_bitmap().unwrap().unwrap();
        assert_eq!(u64::from(bm.block_size()), f.g.cluster);
        let at = f.gone_first * f.g.cluster;
        assert_eq!(
            bm.is_range_allocated(at, f.g.cluster),
            RecoveryHealth::Intact
        );
        assert_eq!(
            bm.is_range_allocated(at + f.g.cluster, f.g.cluster),
            RecoveryHealth::Overwritten
        );

        // Primary boot sector and superblock destroyed: backups take over.
        let mut img = f.image.clone();
        img[..512].fill(0);
        let sb = (30 * f.g.unit) as usize;
        img[sb..sb + 64].fill(0);
        let p = RefsDriver
            .probe(&MemoryBlockDevice::new(img.clone()))
            .unwrap();
        assert_eq!(p.confidence, ProbeConfidence::Medium);
        assert_eq!(p.details["boot_sector"], "backup");
        let fs = open(img);
        let (entries, warnings) = scan_opts(fs.as_ref(), &ScanOptions::new(ScanMode::FastOnly));
        assert!(warnings.iter().any(|w| w.contains("backup")));
        find(&entries, "/docs/notes.txt", false);
    }
}

/// Feeds the device to a fused-sweep observer in chunks that metadata blocks
/// straddle.
struct ChunkSweep {
    dev: Arc<dyn bib_fs::BlockDevice>,
    chunk: usize,
    chunks: usize,
}

impl bib_fs::BlockSweep for ChunkSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, bib_fs::BibFsError> {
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
fn sweep_chunking_does_not_change_results() {
    for v in VERS {
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(fixture(v).image.clone()));
        let fs = RefsDriver.open(Arc::clone(&dev)).unwrap();
        for include_live in [true, false] {
            let check = SweepCheck {
                include_live,
                ..SweepCheck::default()
            };
            assert_sweep_chunk_invariance(fs.as_ref(), dev.as_ref(), &check);
        }
    }
}

#[test]
fn fused_sweep_finds_orphaned_nodes() {
    for v in VERS {
        let f = fixture(v);
        let dev: Arc<dyn bib_fs::BlockDevice> = Arc::new(MemoryBlockDevice::new(f.image.clone()));
        let fs = RefsDriver.open(Arc::clone(&dev)).unwrap();
        let own = scan(fs.as_ref(), ScanMode::FullWithCarve);
        let mut sweep = ChunkSweep {
            dev,
            chunk: 40_000,
            chunks: 0,
        };
        let mut log = Vec::new();
        let mut live_first = None;
        fs.scan_with_sweep(
            &ScanOptions::new(ScanMode::FullWithCarve),
            &mut |ev| {
                if let ScanEvent::EntriesBatch(b) = ev {
                    if live_first.is_none() {
                        live_first = Some(b.iter().all(|e| !e.deleted));
                    }
                    log.extend(b);
                }
            },
            &mut sweep,
        )
        .unwrap();
        assert!(sweep.chunks > 0);
        // The live tree streams out first.
        assert_eq!(live_first, Some(true));
        let mut last = std::collections::HashMap::new();
        for e in log {
            last.insert(e.id, e);
        }
        let fused: Vec<FsEntry> = last.into_values().collect();
        let problems = bib_fs::conformance::check_entries(&fused);
        assert!(problems.is_empty(), "{problems:#?}");
        let swept = find(&fused, "/docs/swept.txt", true);
        assert_eq!(swept.source, EntrySource::DeletedOrphan);
        assert_eq!(read_all(fs.as_ref(), swept), b"swept");
        let mut a: Vec<&str> = own.iter().map(|e| e.path.as_str()).collect();
        let mut b: Vec<&str> = fused.iter().map(|e| e.path.as_str()).collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b);
    }
}
