//! BringItBack driver: [`ReiserDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory (object `(1, 2)`) is not emitted; its children are `/name` with
//! no parent. Live entry ids are object ids; deleted names get
//! [`crate::scan::TAG_DIRENT`] ids and objects outside the live namespace
//! [`crate::scan::TAG_OBJ`] ids. Hard links appear once.
//!
//! Tails (direct items) are byte-granular extents pointing into the leaf that holds
//! them, so [`MountedFs::read_entry_at`] reads multi-block files and their packed
//! tails the same way. Deleted entries are scored against the bitmap blocks. ReiserFS
//! keeps no checkpoints, so there are no history points.

use std::sync::{Arc, OnceLock};

use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, ScanEvent,
    ScanMode, ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::fs::ReiserFs;
use crate::sb::{find_superblock, Superblock, SB_OFFSET};
use crate::tree::{read_entry, read_raw, Emitter};

/// The ReiserFS driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReiserDriver;

impl ReiserDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::ReiserFs];

fn info(sb: &Superblock, root_ok: bool) -> ProbeResult {
    let confidence = match (sb.offset == SB_OFFSET || !sb.is_36(), root_ok) {
        (true, true) => ProbeConfidence::High,
        (_, true) | (true, false) => ProbeConfidence::Medium,
        _ => ProbeConfidence::Low,
    };
    let (jstart, jend) = sb.journal_range().unwrap_or((0, 0));
    ProbeResult {
        kind: FilesystemKind::ReiserFs,
        confidence,
        label: (!sb.label.is_empty()).then(|| sb.label.clone()),
        uuid: sb.uuid_string(),
        block_size: sb.blocksize,
        total_bytes: sb.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "format": sb.format_name(),
            "magic": sb.magic,
            "superblock_offset": sb.offset,
            "root_block": sb.root_block,
            "tree_height": sb.tree_height,
            "hash": sb.hash_name(),
            "free_blocks": sb.free_blocks,
            "bitmap_blocks": sb.bmap_nr,
            "journal_first_block": jstart,
            "journal_blocks": jend.saturating_sub(jstart),
            "journal_on_other_device": sb.journal_dev != 0,
            "clean": sb.umount_state == 1,
        }),
    }
}

impl FilesystemDriver for ReiserDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::ReiserFs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let sb = find_superblock(dev)?;
        let bs = sb.blocksize as usize;
        let root_ok = sb
            .block_offset(u64::from(sb.root_block))
            .and_then(|o| crate::bytes::read_vec(dev, o, bs, bs))
            .is_some_and(|b| {
                crate::node::parse_leaf(&b, false).is_some()
                    || crate::node::parse_internal(&b, false).is_some()
            });
        Some(info(&sb, root_ok))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = ReiserFs::open(dev)?;
        let root_ok = fs.root_ok();
        Ok(Box::new(ReiserMounted {
            fs,
            root_ok,
            bitmap: OnceLock::new(),
        }))
    }
}

type BitmapState = (Arc<BlockBitmap>, usize);

/// An opened ReiserFS filesystem.
#[derive(Debug)]
pub struct ReiserMounted {
    fs: ReiserFs,
    root_ok: bool,
    bitmap: OnceLock<Result<BitmapState, String>>,
}

impl ReiserMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &ReiserFs {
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
            return Err(BibFsError::NotFound(
                "ReiserFS has no history points".into(),
            ));
        }
        let bm = self.bitmap().ok();
        let mut em = Emitter::new(emit);
        if let Some((_, failed)) = bm {
            if *failed > 0 {
                em.warn(format!(
                    "{failed} bitmap block(s) unreadable; their blocks count as in use"
                ));
            }
        }
        if self.fs.sb().journal_dev != 0 {
            em.warn("the journal is on another device; its copies of tree blocks are not searched");
        }
        let sweep = if opts.mode == ScanMode::FastOnly {
            None
        } else {
            sweep
        };
        crate::scan::scan(&self.fs, bm.map(|(b, _)| b.as_ref()), opts, &mut em, sweep)
    }
}

impl MountedFs for ReiserMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.sb(), self.root_ok)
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
