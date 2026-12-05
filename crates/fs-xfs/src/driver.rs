//! BringItBack driver: [`XfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory is not emitted; its children are `/name` with no parent. Entry
//! ids are XFS inode numbers; deleted names whose inode is gone get a synthetic id with
//! the top bit set. Hard links appear once (first path found).
//!
//! # Deleted-file recovery
//!
//! * [`ScanMode::FastOnly`]: names left in directory free space (`0xFFFF` free tags
//!   only overwrite the first four bytes of the entry) and shortform remnants, and
//!   freed inodes found through the inode btrees: XFS zeroes a freed inode's mode,
//!   size and extent count but leaves its extent records (or bmap btree root) in the
//!   literal area, so content is recovered with a block-rounded size. Deleted
//!   directories are rebuilt from their old data blocks (`..` gives the parent) or
//!   shortform remnants. Inodes on the AGI unlinked lists (unlinked while open, or a
//!   crash before inactivation) are recovered with their full content.
//! * [`ScanMode::DeepMetadata`]: adds allocated-but-unreachable inodes and a sweep of
//!   free space (up to [`crate::scan::DEEP_SWEEP_LIMIT`] bytes) for freed inode chunks
//!   and stale directory blocks; [`ScanMode::FullWithCarve`] sweeps all free space.
//!
//! Entries whose parent chain is lost are placed under [`bib_fs::ORPHAN_DIR`].
//! Deleted entries are scored against the free-space btrees (`bnobt`).
//!
//! [`ScanMode::FastOnly`]: bib_fs::ScanMode::FastOnly
//! [`ScanMode::DeepMetadata`]: bib_fs::ScanMode::DeepMetadata
//! [`ScanMode::FullWithCarve`]: bib_fs::ScanMode::FullWithCarve

use std::sync::{Arc, OnceLock};

use bib_fs::{
    read_from_extents, AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep,
    EntryKind, FilesystemDriver, FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence,
    ProbeResult, RecoveryHealth, ScanEvent, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::bytes::from_hex;
use crate::fs::XfsFs;
use crate::sb::{find_superblock, FoundSuperblock, SuperblockSource};

/// The XFS filesystem driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct XfsDriver;

impl XfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Xfs];

fn confidence(f: &FoundSuperblock) -> ProbeConfidence {
    match (f.source, f.sb.crc_ok, &f.primary_problem) {
        (SuperblockSource::Primary, Some(true), None) => ProbeConfidence::Definite,
        (SuperblockSource::Primary, None, None) => ProbeConfidence::High,
        (SuperblockSource::Secondary { .. }, _, _) => ProbeConfidence::Medium,
        _ => ProbeConfidence::Low,
    }
}

fn info(f: &FoundSuperblock) -> ProbeResult {
    let sb = &f.sb;
    let (sb_source, sb_offset) = match f.source {
        SuperblockSource::Primary => ("primary".to_string(), 0),
        SuperblockSource::Secondary { agno, offset } => (format!("secondary AG {agno}"), offset),
    };
    ProbeResult {
        kind: FilesystemKind::Xfs,
        confidence: confidence(f),
        label: sb.label(),
        uuid: Some(sb.uuid_string()),
        block_size: sb.blocksize,
        total_bytes: sb.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "version": sb.version(),
            "superblock": sb_source,
            "superblock_offset": sb_offset,
            "primary_superblock_problem": f.primary_problem,
            "checksum_valid": sb.crc_ok,
            "ag_count": sb.agcount,
            "ag_blocks": sb.agblocks,
            "inode_size": sb.inodesize,
            "sector_size": sb.sectsize,
            "dir_block_size": sb.dir_blksize(),
            "root_inode": sb.rootino,
            "ftype": sb.has_ftype(),
            "sparse_inodes": sb.has_sparse_inodes(),
            "finobt": sb.has_finobt(),
            "features_incompat": sb.features_incompat,
            "features_ro_compat": sb.features_ro_compat,
            "inodes_allocated": sb.icount,
            "inodes_free": sb.ifree,
            "free_blocks": sb.fdblocks,
            "realtime_blocks": sb.rblocks,
            "internal_log_blocks": if sb.logstart != 0 { sb.logblocks } else { 0 },
        }),
    }
}

impl FilesystemDriver for XfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Xfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        find_superblock(dev, false).map(|f| info(&f))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = XfsFs::open(dev)?;
        Ok(Box::new(XfsMounted {
            fs,
            bitmap: OnceLock::new(),
        }))
    }
}

/// Shared allocation bitmap handed to the engine.
#[derive(Debug, Clone)]
struct SharedBitmap(Arc<BlockBitmap>);

impl AllocationBitmap for SharedBitmap {
    fn block_size(&self) -> u32 {
        self.0.block_size()
    }

    fn is_range_allocated(&self, phys_offset: u64, len: u64) -> RecoveryHealth {
        self.0.is_range_allocated(phys_offset, len)
    }
}

/// The allocation bitmap and the AGs whose free-space btrees were unreadable.
type BitmapState = (Arc<BlockBitmap>, Vec<u32>);

/// An opened XFS filesystem.
#[derive(Debug)]
pub struct XfsMounted {
    fs: XfsFs,
    bitmap: OnceLock<Result<BitmapState, String>>,
}

impl XfsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &XfsFs {
        &self.fs
    }

    fn bitmap(&self) -> Result<&BitmapState, BibFsError> {
        self.bitmap
            .get_or_init(|| {
                self.fs
                    .build_bitmap()
                    .map(|(b, f)| (Arc::new(b), f))
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| BibFsError::Corrupt(e.clone()))
    }
}

impl XfsMounted {
    fn scan_inner(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        let bm = self.bitmap().ok();
        if let Some((_, failed)) = bm {
            if !failed.is_empty() {
                emit(ScanEvent::Warning(format!(
                    "free-space btrees unreadable in AG(s) {failed:?}; their blocks count as in use"
                )));
            }
        }
        crate::scan::scan(&self.fs, bm.map(|(b, _)| b.as_ref()), opts, emit, sweep)
    }
}

impl MountedFs for XfsMounted {
    fn info(&self) -> ProbeResult {
        let f = FoundSuperblock {
            sb: self.fs.sb().clone(),
            source: self.fs.sb_source(),
            primary_problem: self.fs.primary_problem().map(str::to_string),
        };
        info(&f)
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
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
        if opts.mode == bib_fs::ScanMode::FastOnly || opts.history_id.is_some() {
            return self.scan(opts, emit);
        }
        self.scan_inner(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        let (b, _) = self.bitmap()?;
        Ok(Some(Box::new(SharedBitmap(Arc::clone(b)))))
    }

    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError> {
        match entry.kind {
            EntryKind::Directory => Ok(0),
            EntryKind::Symlink => {
                let target = entry
                    .fs_meta
                    .get("symlink_target_hex")
                    .and_then(|v| v.as_str())
                    .and_then(from_hex)
                    .unwrap_or_default();
                let len = target.len().min(usize::try_from(entry.size).unwrap_or(0));
                let Ok(start) = usize::try_from(offset) else {
                    return Ok(0);
                };
                let src = target.get(start.min(len)..len).unwrap_or_default();
                let n = src.len().min(buf.len());
                if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                    d.copy_from_slice(s);
                }
                Ok(n)
            }
            _ if entry.fs_meta.get("realtime").and_then(|v| v.as_bool()) == Some(true) => {
                Err(BibFsError::Unsupported(format!(
                    "{}: data is on the XFS realtime device, which is not part of this volume",
                    entry.path
                )))
            }
            _ => Ok(read_from_extents(
                self.fs.dev(),
                &entry.extents,
                entry.size,
                offset,
                buf,
            )?),
        }
    }

    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError> {
        if phys_offset >= self.fs.dev().len() {
            return Ok(0);
        }
        Ok(self.fs.dev().read_at(phys_offset, buf)?)
    }
}
