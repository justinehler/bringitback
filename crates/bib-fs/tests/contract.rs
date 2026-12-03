//! The contract itself: registry ranking, panic isolation and the JSON wire format.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::sync::Arc;

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, DriverRegistry, EntryKind, EntrySource, ExtentRun,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence,
    ProbeResult, RecoveryHealth, ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use bib_io::{BlockDevice, MemoryBlockDevice};

/// Recognizes devices whose first byte equals `magic`.
struct Fake {
    kind: FilesystemKind,
    magic: u8,
    confidence: ProbeConfidence,
}

struct FakeFs {
    dev: Arc<dyn BlockDevice>,
    info: ProbeResult,
}

impl FilesystemDriver for Fake {
    fn kind(&self) -> FilesystemKind {
        self.kind
    }
    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        &[
            FilesystemKind::Fat12,
            FilesystemKind::Fat16,
            FilesystemKind::Fat32,
        ]
    }
    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let mut b = [0u8; 1];
        dev.read_exact_at(0, &mut b).ok()?;
        (b[0] == self.magic).then(|| ProbeResult {
            kind: self.kind,
            confidence: self.confidence,
            block_size: 512,
            total_bytes: dev.len(),
            ..ProbeResult::default()
        })
    }
    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let info = self
            .probe(dev.as_ref())
            .ok_or_else(|| BibFsError::Corrupt("not mine".into()))?;
        Ok(Box::new(FakeFs { dev, info }))
    }
}

impl MountedFs for FakeFs {
    fn info(&self) -> ProbeResult {
        self.info.clone()
    }
    fn unlock(&mut self, _: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }
    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
    }
    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        opts.check_cancelled()?;
        emit(ScanEvent::PhaseChanged {
            phase: "root".into(),
        });
        emit(ScanEvent::EntriesBatch(vec![FsEntry {
            id: 1,
            name: "a.txt".into(),
            path: "/a.txt".into(),
            size: 5,
            extents: vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(512),
                len: 512,
            }],
            ..FsEntry::default()
        }]));
        Ok(())
    }
    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(Some(Box::new(BlockBitmap::new(0, 512, 8, false)?)))
    }
    fn read_entry_at(&self, e: &FsEntry, off: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(bib_fs::read_from_extents(
            self.dev.as_ref(),
            &e.extents,
            e.size,
            off,
            buf,
        )?)
    }
    fn read_raw_bytes(&self, off: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        Ok(self.dev.read_at(off, buf)?)
    }
}

struct Panicky;
impl FilesystemDriver for Panicky {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Xfs
    }
    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        &[FilesystemKind::Xfs]
    }
    fn probe(&self, _: &dyn BlockDevice) -> Option<ProbeResult> {
        panic!("buggy driver")
    }
    fn open(&self, _: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        Err(BibFsError::Unsupported("never".into()))
    }
}

fn device() -> Arc<dyn BlockDevice> {
    let mut d = vec![0u8; 4096];
    d[0] = 0x42;
    d[512..517].copy_from_slice(b"hello");
    Arc::new(MemoryBlockDevice::new(d))
}

#[test]
fn registry_ranks_by_confidence_and_isolates_panics() {
    let reg = DriverRegistry::new()
        .with(Arc::new(Panicky))
        .with(Arc::new(Fake {
            kind: FilesystemKind::Ntfs,
            magic: 0x42,
            confidence: ProbeConfidence::Low,
        }))
        .with(Arc::new(Fake {
            kind: FilesystemKind::Fat32,
            magic: 0x42,
            confidence: ProbeConfidence::High,
        }))
        .with(Arc::new(Fake {
            kind: FilesystemKind::ExFat,
            magic: 0x99,
            confidence: ProbeConfidence::Definite,
        }));
    let dev = device();
    let found = reg.probe_all(dev.as_ref());
    let kinds: Vec<_> = found.iter().map(|m| m.result.kind).collect();
    assert_eq!(kinds, vec![FilesystemKind::Fat32, FilesystemKind::Ntfs]);
    assert_eq!(
        reg.driver_for(FilesystemKind::Fat16).unwrap().kind(),
        FilesystemKind::Ntfs
    );
    assert!(ProbeConfidence::Definite > ProbeConfidence::High);

    let (m, fs) = reg.open_best(dev).unwrap();
    assert_eq!(m.result.kind, FilesystemKind::Fat32);
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |e| {
        if let ScanEvent::EntriesBatch(b) = e {
            entries.extend(b);
        }
    })
    .unwrap();
    assert!(bib_fs::conformance::check_entries(&entries).is_empty());
    let mut buf = [0u8; 16];
    assert_eq!(fs.read_entry_at(&entries[0], 0, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    let bm = fs.allocation_bitmap().unwrap().unwrap();
    assert_eq!(
        bib_fs::score_extents(bm.as_ref(), &entries[0].extents),
        RecoveryHealth::Intact
    );

    let empty = DriverRegistry::new();
    assert!(matches!(
        empty.open_best(device()),
        Err(BibFsError::NotFound(_))
    ));
}

#[test]
fn wire_format_is_stable() {
    let e = FsEntry {
        id: 7,
        parent_id: Some(1),
        name: "x".into(),
        path: "/x".into(),
        kind: EntryKind::Symlink,
        deleted: true,
        source: EntrySource::DeletedCheckpoint,
        health: RecoveryHealth::Partial { intact_ratio: 0.5 },
        ..FsEntry::default()
    };
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["kind"], "symlink");
    assert_eq!(v["source"], "deleted_checkpoint");
    assert_eq!(v["health"]["state"], "partial");
    assert_eq!(v["health"]["intact_ratio"], 0.5);
    let ev = serde_json::to_value(ScanEvent::Progress {
        phase: "p".into(),
        bytes_done: 1,
        bytes_total: 2,
        entries_found: 3,
    })
    .unwrap();
    assert_eq!(ev["type"], "progress");
    assert_eq!(ev["data"]["entries_found"], 3);
    let batch = serde_json::to_value(ScanEvent::EntriesBatch(vec![e.clone()])).unwrap();
    assert_eq!(batch["type"], "entries_batch");
    assert_eq!(batch["data"][0]["id"], 7);
    assert_eq!(
        serde_json::to_value(FilesystemKind::HfsPlus).unwrap(),
        "hfsplus"
    );
    assert_eq!(
        serde_json::to_value(FilesystemKind::ExFat).unwrap(),
        "exfat"
    );
    let opts: ScanOptions = serde_json::from_str(
        r#"{"mode":"full_with_carve","include_live":false,"history_id":null}"#,
    )
    .unwrap();
    assert_eq!(opts.mode, ScanMode::FullWithCarve);
    assert!(!opts.is_cancelled());
    let creds = UnlockCredentials {
        password: Some("hunter2".into()),
        recovery_key: None,
    };
    assert!(!format!("{creds:?}").contains("hunter2"));
    assert_eq!(BibFsError::BadCredentials.code(), "bad_credentials");
}
