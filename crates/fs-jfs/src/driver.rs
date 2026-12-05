//! BringItBack driver: [`JfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory (fileset inode 2) is not emitted; its children are `/name` with
//! no parent. Live entry ids are inode numbers; deleted names get
//! [`crate::scan::TAG_DIRENT`] ids, inodes found outside the live tree
//! [`crate::scan::TAG_INODE`] ids and the synthetic folders of orphaned directory
//! pages [`crate::scan::TAG_PAGE`] ids. Hard links appear once.
//!
//! Deleted entries are scored against the `dmap` persistent maps. JFS keeps no
//! checkpoints, so there are no history points.

use std::sync::{Arc, OnceLock};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, ScanEvent,
    ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::fs::JfsFs;
use crate::inode::FILESYSTEM_I;
use crate::sb::{find_superblock, SbLocation, Superblock};
use crate::tree::{read_entry, read_raw, Emitter};

/// The JFS driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct JfsDriver;

impl JfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Jfs];

fn info(sb: &Superblock, fileset_ok: bool) -> ProbeResult {
    let confidence = match (sb.location, fileset_ok) {
        (SbLocation::Primary, true) => ProbeConfidence::High,
        (_, true) | (SbLocation::Primary, false) => ProbeConfidence::Medium,
        _ => ProbeConfidence::Low,
    };
    ProbeResult {
        kind: FilesystemKind::Jfs,
        confidence,
        label: (!sb.label.is_empty()).then(|| sb.label.clone()),
        uuid: Some(sb.uuid_string()),
        block_size: sb.bsize,
        total_bytes: sb.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "version": sb.version,
            "superblock": sb.location.name(),
            "superblock_offset": sb.offset,
            "state": sb.state_name(),
            "flags": format!("{:#010x}", sb.flag),
            "created_by": sb.creator(),
            "directory_index": sb.dir_index(),
            "hardware_block_size": sb.pbsize,
            "aggregate_blocks": sb.total_blocks(),
            "allocation_group_blocks": sb.agsize,
            "secondary_inode_table_block": sb.ait2.addr,
            "inline_log_block": sb.logpxd.addr,
            "inline_log_blocks": sb.logpxd.len,
            "last_update": sb.time,
        }),
    }
}

impl FilesystemDriver for JfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Jfs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let sb = find_superblock(dev)?;
        let ok = fileset_inode_ok(dev, &sb);
        Some(info(&sb, ok))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = JfsFs::open(dev)?;
        Ok(Box::new(JfsMounted {
            fs,
            bitmap: OnceLock::new(),
        }))
    }
}

/// Whether aggregate inode 16 (the fileset inode map) is in place.
fn fileset_inode_ok(dev: &dyn BlockDevice, sb: &Superblock) -> bool {
    let off = crate::sb::AITBL_OFF + u64::from(FILESYSTEM_I) * crate::sb::DISIZE;
    crate::bytes::read_vec(dev, off, 512, 512).is_some_and(|b| {
        crate::bytes::le32(&b, 8) == FILESYSTEM_I && crate::bytes::le32(&b, 4) == 1 && sb.bsize > 0
    })
}

type BitmapState = (Arc<BlockBitmap>, usize);

/// An opened JFS filesystem.
#[derive(Debug)]
pub struct JfsMounted {
    fs: JfsFs,
    bitmap: OnceLock<Result<BitmapState, String>>,
}

impl JfsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &JfsFs {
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

    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if opts.history_id.is_some() {
            return Err(BibFsError::NotFound("JFS has no history points".into()));
        }
        let bm = self.bitmap().ok();
        let mut em = Emitter::new(emit);
        match bm {
            Some((_, failed)) if *failed > 0 => em.warn(format!(
                "{failed} allocation map page(s) unreadable; their blocks count as in use"
            )),
            None => em.warn("block allocation map unreadable; deleted entries are not scored"),
            _ => {}
        }
        let sweep = if opts.mode == ScanMode::FastOnly {
            None
        } else {
            sweep
        };
        crate::scan::scan(&self.fs, bm.map(|(b, _)| b.as_ref()), opts, &mut em, sweep)
    }
}

impl MountedFs for JfsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.sb(), self.fs.problems().is_empty())
    }

    fn unlock(&mut self, _creds: &UnlockCredentials) -> Result<(), BibFsError> {
        Ok(())
    }

    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError> {
        Ok(Vec::new())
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
        self.run(opts, emit, Some(sweep))
    }

    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError> {
        let (b, _) = self.bitmap()?;
        Ok(Some(Box::new(Arc::clone(b))))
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
