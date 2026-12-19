//! BringItBack driver: [`RefsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory (object `0x600`) is not emitted. Live directories have
//! [`crate::scan::TAG_DIR`]` | object id` ids and files [`crate::scan::TAG_FILE`]` |
//! file id`; deleted rows, older-checkpoint entries and orphaned-node rows get hashed
//! ids with their own tags.
//!
//! # History
//!
//! The older checkpoint is a [`HistoryKind::Checkpoint`] history point
//! (`chkp:<sequence>`); scanning it lists that tree, with entries that no longer exist
//! reported as [`bib_fs::EntrySource::DeletedCheckpoint`].
//!
//! Deleted entries are scored against the allocator table's cluster bitmaps.

use std::sync::{Arc, OnceLock};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult,
    ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::scan::{scan_checkpoint, scan_current, CP_PREFIX};
use crate::volume::{RefsFs, RefsMeta, SuperblockSource};
use bib_fs::tree::{read_entry, read_raw, Emitter};

/// The ReFS driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefsDriver;

impl RefsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::ReFS];

fn info(fs: &RefsMeta, label: Option<String>) -> ProbeResult {
    let v = &fs.vbr;
    let cp = fs.current();
    let verified = fs.sb.crc_ok == Some(true) && cp.is_some_and(|c| c.crc_ok == Some(true));
    let confidence = match (fs.sb_source, verified, v.from_backup) {
        (SuperblockSource::Primary, true, false) => ProbeConfidence::Definite,
        (SuperblockSource::Primary, false, false) => ProbeConfidence::High,
        _ => ProbeConfidence::Medium,
    };
    let fmt = cp.map(|c| format!("{}.{}", c.version.0, c.version.1));
    ProbeResult {
        kind: FilesystemKind::ReFS,
        confidence,
        label,
        uuid: Some(fs.guid()),
        block_size: fs.geo.cluster as u32,
        total_bytes: v.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "version": format!("{}.{}", v.major, v.minor),
            "checkpoint_format": fmt,
            "serial_number": format!("{:016X}", v.serial),
            "bytes_per_sector": v.bytes_per_sector,
            "metadata_block_size": fs.geo.mblock,
            "superblock": match fs.sb_source {
                SuperblockSource::Primary => "primary".to_string(),
                SuperblockSource::Backup(b) => format!("backup (block {b})"),
            },
            "superblock_checksum_valid": fs.sb.crc_ok,
            "checkpoint_sequence": cp.map(|c| c.sequence),
            "checkpoint_checksum_valid": cp.and_then(|c| c.crc_ok),
            "checkpoint_roots": cp.map(|c| c.roots.len()),
            "checkpoints": fs.checkpoints.len(),
            "containers": fs.containers.len(),
            "boot_sector": if v.from_backup { "backup" } else { "primary" },
        }),
    }
}

impl FilesystemDriver for RefsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::ReFS
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let meta = RefsMeta::open(dev).ok()?;
        let label = meta.label(dev);
        Some(info(&meta, label))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = RefsFs::open(dev)?;
        let label = fs.label(fs.dev());
        Ok(Box::new(RefsMounted {
            fs,
            label,
            bitmap: OnceLock::new(),
        }))
    }
}

/// An opened ReFS volume.
#[derive(Debug)]
pub struct RefsMounted {
    fs: RefsFs,
    label: Option<String>,
    bitmap: OnceLock<Option<Arc<BlockBitmap>>>,
}

impl RefsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &RefsFs {
        &self.fs
    }

    fn bitmap(&self) -> Option<Arc<BlockBitmap>> {
        self.bitmap
            .get_or_init(|| self.fs.bitmap().ok().flatten().map(Arc::new))
            .clone()
    }
}

impl RefsMounted {
    fn scan_inner(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let bm = self.bitmap();
        let mut em = Emitter::new(emit);
        match opts.history_id.as_deref() {
            None => {
                for w in &self.fs.warnings {
                    em.warn(w.clone());
                }
                if bm.is_none() {
                    em.warn("allocator table unreadable; deleted entries are not scored");
                }
                if opts.mode != ScanMode::FastOnly {
                    em.event(ScanEvent::HistoryPoints(self.history_points()?));
                }
                scan_current(&self.fs, bm.as_deref(), opts, &mut em, sweep)
            }
            Some(h) => {
                let seq = h
                    .strip_prefix(CP_PREFIX)
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?;
                let cp = self
                    .fs
                    .checkpoints
                    .iter()
                    .skip(1)
                    .find(|c| c.sequence == seq)
                    .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?;
                scan_checkpoint(&self.fs, cp, bm.as_deref(), opts, &mut em)
            }
        }
    }
}

impl MountedFs for RefsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.meta(), self.label.clone())
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let mut v: Vec<HistoryPoint> = self
            .fs
            .checkpoints
            .iter()
            .skip(1)
            .map(|c| HistoryPoint {
                id: format!("{CP_PREFIX}{}", c.sequence),
                kind: HistoryKind::Checkpoint,
                label: format!("Checkpoint {} (block {})", c.sequence, c.block),
                sequence: c.sequence,
                timestamp: None,
                entry_count: None,
            })
            .collect();
        v.sort_by_key(|h| h.sequence);
        Ok(v)
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.scan_inner(opts, emit, None)
    }

    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        if opts.mode == ScanMode::FastOnly || opts.history_id.is_some() {
            return self.scan(opts, emit);
        }
        self.scan_inner(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(self
            .bitmap()
            .map(|b| Box::new(b) as Box<dyn AllocationBitmap>))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        read_entry(self.fs.dev(), entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.fs.dev(), phys_offset, buf)
    }
}
