//! BringItBack driver: [`UfsDriver`] implements [`bib_fs::FilesystemDriver`].
//!
//! # Namespace and ids
//!
//! The root directory (inode 2) is not emitted; its children are `/name` with no
//! parent. Live entry ids are inode numbers; deleted directory records get
//! [`crate::scan::TAG_DIRENT`] ids and inodes found by the inode-table sweep
//! [`crate::scan::TAG_INODE`] ids. Hard links appear once.
//!
//! Deleted entries are scored against the cylinder groups' free-fragment maps. UFS
//! keeps no checkpoints, so there are no history points.

use std::sync::{Arc, OnceLock};

use bib_fs::tree::{read_entry, read_raw, Emitter};
use bib_fs::{
    AllocationBitmap, BibFsError, BlockBitmap, BlockDevice, BlockSweep, FilesystemDriver,
    FilesystemKind, FsEntry, HistoryPoint, MountedFs, ProbeConfidence, ProbeResult, ScanEvent,
    ScanOptions, UnlockCredentials,
};
use serde_json::json;

use crate::fs::{read_vec, UfsFs};
use crate::sb::{find_superblock, Superblock};

/// The UFS1 / UFS2 driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct UfsDriver;

impl UfsDriver {
    /// Creates the driver.
    pub fn new() -> Self {
        Self
    }
}

const KINDS: &[FilesystemKind] = &[FilesystemKind::Ufs];

fn info(sb: &Superblock, cg0_ok: bool) -> ProbeResult {
    let confidence = match (sb.at_standard_location(), cg0_ok) {
        (true, true) => ProbeConfidence::High,
        (true, false) | (false, true) => ProbeConfidence::Medium,
        (false, false) => ProbeConfidence::Low,
    };
    let label = (!sb.volname.trim().is_empty()).then(|| sb.volname.trim().to_string());
    ProbeResult {
        kind: FilesystemKind::Ufs,
        confidence,
        label,
        uuid: Some(sb.id_string()),
        block_size: sb.bsize,
        total_bytes: sb.total_bytes(),
        encrypted: false,
        encryption_info: None,
        details: json!({
            "flavor": sb.flavor_name(),
            "byte_order": sb.endian.name(),
            "superblock_offset": sb.location,
            "fragment_size": sb.fsize,
            "cylinder_groups": sb.ncg,
            "inodes_per_group": sb.ipg,
            "fragments_per_group": sb.fpg,
            "clean": sb.clean,
            "last_mounted_on": sb.last_mount,
            "last_written": sb.time,
            "free_blocks": sb.nbfree,
            "free_fragments": sb.nffree,
            "free_inodes": sb.nifree,
            "directories": sb.ndir,
        }),
    }
}

impl FilesystemDriver for UfsDriver {
    fn kind(&self) -> FilesystemKind {
        FilesystemKind::Ufs
    }

    fn supported_kinds(&self) -> &'static [FilesystemKind] {
        KINDS
    }

    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult> {
        let sb = find_superblock(dev)?;
        let cg0 = cg0_valid(dev, &sb);
        Some(info(&sb, cg0))
    }

    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError> {
        let fs = UfsFs::open(dev)?;
        let cg0 = fs.read_cg(0).is_ok();
        Ok(Box::new(UfsMounted {
            fs,
            cg0,
            bitmap: OnceLock::new(),
        }))
    }
}

/// Whether cylinder group 0 of `sb` on `dev` has a valid header (probe check).
fn cg0_valid(dev: &dyn BlockDevice, sb: &Superblock) -> bool {
    let len = (sb.cgsize.max(sb.fsize) as usize).min(1 << 20);
    let Some(off) = sb.cgtod(0).checked_mul(u64::from(sb.fsize)) else {
        return false;
    };
    read_vec(dev, off, len, 1 << 20)
        .is_some_and(|b| crate::cg::CylGroup::parse(&b, sb.endian, sb, 0).is_ok())
}

type BitmapState = (Arc<BlockBitmap>, Vec<u32>);

/// An opened UFS filesystem.
#[derive(Debug)]
pub struct UfsMounted {
    fs: UfsFs,
    cg0: bool,
    bitmap: OnceLock<Result<BitmapState, String>>,
}

impl UfsMounted {
    /// The underlying filesystem.
    pub fn fs(&self) -> &UfsFs {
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

    /// Runs a scan; `sweep` is the engine's combined block sweep, if offered.
    fn run(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: Option<&mut dyn BlockSweep>,
    ) -> Result<(), BibFsError> {
        if opts.history_id.is_some() {
            return Err(BibFsError::NotFound("UFS has no history points".into()));
        }
        let bm = self.bitmap().ok();
        let mut em = Emitter::new(emit);
        if let Some((_, failed)) = bm {
            if !failed.is_empty() {
                em.warn(format!(
                    "cylinder group(s) {failed:?} unreadable; their fragments count as in use"
                ));
            }
        }
        let bmref = bm.map(|(b, _)| b.as_ref() as &dyn AllocationBitmap);
        crate::scan::scan(&self.fs, bmref, opts, &mut em, sweep)
    }
}

impl MountedFs for UfsMounted {
    fn info(&self) -> ProbeResult {
        info(self.fs.sb(), self.cg0)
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
