//! BringItBack driver: [`F2fsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory is not emitted; its children are `/name` with no parent. Live
//! entry ids are inode numbers. Deleted dentries, entries known only from an older
//! checkpoint and swept inode blocks get tagged ids ([`crate::scan::TAG_DENTRY`],
//! [`crate::scan::TAG_CP`], [`crate::scan::TAG_SWEEP`]). Hard links appear once.
//!
//! # History
//!
//! The older valid checkpoint pack is a [`HistoryKind::Checkpoint`] history point
//! (`cp:<version>`); scanning it lists that tree, with entries that no longer exist
//! reported as [`bib_fs::EntrySource::DeletedCheckpoint`].
//!
//! Deleted entries are scored against the current checkpoint's SIT validity maps.
//!
//! # Deep scans and the engine's sweep
//!
//! [`MountedFs::scan_with_sweep`] shares the engine's block sweep for the node-segment
//! sweep of a deep scan of the current state (see [`crate::scan`]); other scans use
//! [`MountedFs::scan`].

use std::sync::{Arc, OnceLock};

use bib_fs::tree::{read_entry, read_raw, Emitter};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, EntryKind,
    FilesystemDriver, FilesystemKind, FsEntry, HistoryKind, HistoryPoint, MountedFs,
    ProbeConfidence, ProbeResult, ScanEvent, ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::cp::read_checkpoints;
use crate::fs::F2fsFs;
use crate::sb::{feature, find_superblock, FoundSuperblock, SuperblockSource, BLOCK_SIZE};
use crate::scan::{scan_checkpoint, scan_current, CP_PREFIX};

/// The F2FS filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct F2fsDriver;

impl F2fsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::F2fs];

fn info(f: &FoundSuperblock, cp_ok: bool, cp_version: Option<u64>) -> ProbeResult {
    let sb = &f.sb;
    let confidence = match (f.source, sb.crc_ok, cp_ok) {
        (SuperblockSource::Primary, Some(true), true) => ProbeConfidence::Definite,
        (SuperblockSource::Primary, None, true) => ProbeConfidence::High,
        (_, _, true) => ProbeConfidence::Medium,
        _ => ProbeConfidence::Low,
    };
    ProbeResult {
        kind: FilesystemKind::F2fs,
        confidence,
        label: sb.label(),
        uuid: Some(sb.uuid_string()),
        block_size: BLOCK_SIZE as u32,
        total_bytes: sb.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "version": format!("{}.{}", sb.major_ver, sb.minor_ver),
            "superblock": match f.source { SuperblockSource::Primary => "primary", SuperblockSource::Backup => "backup" },
            "primary_superblock_problem": f.primary_problem,
            "superblock_checksum_valid": sb.crc_ok,
            "checkpoint_version": cp_version,
            "blocks_per_segment": sb.blocks_per_seg(),
            "segment_count": sb.segment_count,
            "main_segments": sb.segment_count_main,
            "root_inode": sb.root_ino,
            "features": sb.feature,
            "encryption_feature": sb.has(feature::ENCRYPT),
            "compression_feature": sb.has(feature::COMPRESSION),
            "casefold": sb.has(feature::CASEFOLD),
            "kernel_version": sb.version,
        }),
    }
}

impl FilesystemDriver for F2fsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::F2fs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let f = find_superblock(dev)?;
        let (cps, _) = read_checkpoints(dev, &f.sb);
        let v = cps.first().map(|c| c.version);
        Some(info(&f, !cps.is_empty(), v))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = F2fsFs::open(dev)?;
        Ok(Box::new(F2fsMounted {
            fs,
            bitmap: OnceLock::new(),
        }))
    }
}

/// An opened F2FS filesystem.
#[derive(Debug)]
pub struct F2fsMounted {
    fs: F2fsFs,
    bitmap: OnceLock<Result<Arc<BlockBitmap>, String>>,
}

impl F2fsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &F2fsFs {
        &self.fs
    }

    /// The allocation bitmap, built once and shared by scans and
    /// [`MountedFs::allocation_bitmap`].
    fn bitmap(&self) -> Result<&Arc<BlockBitmap>, BibFsError> {
        self.bitmap
            .get_or_init(|| {
                self.fs
                    .build_bitmap()
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| BibFsError::Corrupt(e.clone()))
    }

    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let bm = self.bitmap().ok();
        let bmref = bm.map(|b| b.as_ref() as &dyn AllocationBitmap);
        let mut em = Emitter::new(emit);
        match opts.history_id.as_deref() {
            None => {
                for p in self.fs.cp_problems() {
                    em.warn(p.clone());
                }
                if let Some(p) = self.fs.primary_problem() {
                    em.warn(format!(
                        "primary superblock unusable: {p}; using the backup"
                    ));
                }
                if opts.mode != ScanMode::FastOnly {
                    em.event(ScanEvent::HistoryPoints(self.history_points()?));
                }
                scan_current(&self.fs, bmref, opts, &mut em, sweep)
            }
            Some(h) => {
                let ver = h
                    .strip_prefix(CP_PREFIX)
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?;
                let cp = self
                    .fs
                    .older()
                    .iter()
                    .find(|c| c.version == ver)
                    .ok_or_else(|| BibFsError::NotFound(format!("history point {h:?}")))?;
                scan_checkpoint(&self.fs, cp, bmref, opts, &mut em)
            }
        }
    }
}

impl MountedFs for F2fsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.found(), true, Some(self.fs.current().version))
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        let mut v: Vec<HistoryPoint> = self
            .fs
            .older()
            .iter()
            .map(|c| HistoryPoint {
                id: format!("{CP_PREFIX}{}", c.version),
                kind: HistoryKind::Checkpoint,
                label: format!("Checkpoint {} (pack {})", c.version, c.pack),
                sequence: c.version,
                timestamp: None,
                entry_count: Some(u64::from(c.valid_inode_count)),
            })
            .collect();
        v.sort_by_key(|h| h.sequence);
        Ok(v)
    }

    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError> {
        self.run(opts, emit, None)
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
        self.run(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        Ok(Some(Box::new(Arc::clone(self.bitmap()?))))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        if entry.kind != EntryKind::Directory {
            let flag = |k: &str| entry.fs_meta.get(k).and_then(|v| v.as_bool()) == Some(true);
            if flag("encrypted") {
                return Err(BibFsError::Locked(format!(
                    "{}: fscrypt-encrypted F2FS file content cannot be read without its key",
                    entry.path
                )));
            }
            if flag("compressed") {
                return Err(BibFsError::Unsupported(format!(
                    "{}: F2FS compressed file content is not decoded",
                    entry.path
                )));
            }
        }
        read_entry(self.fs.dev(), entry, offset, buf)
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        read_raw(self.fs.dev(), phys_offset, buf)
    }
}
