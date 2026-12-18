//! The driver traits: the locked contract between filesystem drivers and the engine.

use std::sync::Arc;

use bib_io::BlockDevice;

use crate::bitmap::AllocationBitmap;
use crate::error::BibFsError;
use crate::types::{
    FilesystemKind, FsEntry, HistoryPoint, ProbeResult, ScanEvent, ScanOptions, UnlockCredentials,
};

/// A filesystem driver: recognizes its filesystem on a device and opens it.
///
/// Drivers are stateless factories, registered once in a
/// [`DriverRegistry`](crate::DriverRegistry) and shared across threads.
///
/// # Rules for every driver
///
/// * **Read-only.** Never write to the device.
/// * **Panic-free on hostile data.** Every on-disk value is untrusted; bound every loop,
///   allocation and recursion. `#![forbid(unsafe_code)]`.
/// * **Partition-relative.** The device handed to `probe`/`open` starts at the first
///   byte of the filesystem (the engine slices partitions with
///   [`bib_io::SliceBlockDevice`]); every [`ExtentRun::phys_offset`] and
///   `read_raw_bytes` offset is relative to it.
///
/// [`ExtentRun::phys_offset`]: crate::ExtentRun::phys_offset
pub trait FilesystemDriver: Send + Sync {
    /// The primary kind this driver handles.
    fn kind(&self) -> FilesystemKind;

    /// Every kind this driver can open (e.g. `[Fat12, Fat16, Fat32]`).
    fn supported_kinds(&self) -> &'static [FilesystemKind];

    /// Cheaply checks whether `dev` holds this filesystem. Reads only a few sectors;
    /// returns `None` when the filesystem is not recognized. Never fails or panics.
    fn probe(&self, dev: &dyn BlockDevice) -> Option<ProbeResult>;

    /// Opens the filesystem on `dev` for scanning and reading. Encrypted volumes still
    /// open (so metadata can be shown) and require [`MountedFs::unlock`] before content
    /// can be read.
    fn open(&self, dev: Arc<dyn BlockDevice>) -> Result<Box<dyn MountedFs>, BibFsError>;

    /// Opens a multi-device filesystem pool (such as multi-vdev ZFS or multi-device Btrfs
    /// RAID) spanning `devs`. Single-device drivers inherit the default implementation,
    /// which opens the first device.
    fn open_multi(
        &self,
        devs: Vec<Arc<dyn BlockDevice>>,
    ) -> Result<Box<dyn MountedFs>, BibFsError> {
        let first = devs
            .into_iter()
            .next()
            .ok_or_else(|| BibFsError::Other("no devices provided".into()))?;
        self.open(first)
    }
}

/// An opened filesystem.
pub trait MountedFs: Send + Sync {
    /// What the driver knows about the volume (refreshed after `unlock`).
    fn info(&self) -> ProbeResult;

    /// Unlocks an encrypted volume. A no-op returning `Ok(())` for unencrypted volumes;
    /// [`BibFsError::BadCredentials`] for wrong credentials.
    fn unlock(&mut self, creds: &UnlockCredentials) -> Result<(), BibFsError>;

    /// Points in time that can be scanned individually (checkpoints, snapshots, journal
    /// transactions), oldest first. Empty when the filesystem keeps no history.
    fn history_points(&self) -> Result<Vec<HistoryPoint>, BibFsError>;

    /// Walks the filesystem and streams what it finds through `emit`:
    /// [`ScanEvent::PhaseChanged`], [`ScanEvent::Progress`], batches of entries and
    /// warnings. Damaged structures are skipped with a [`ScanEvent::Warning`]; an `Err` is
    /// returned only when nothing more can be scanned, or
    /// [`BibFsError::Cancelled`] when [`ScanOptions::stop_flag`] is set.
    ///
    /// Each entry is emitted once per scan; directories should be emitted before (or in
    /// the same batch as) their children.
    fn scan(&self, opts: &ScanOptions, emit: &mut dyn FnMut(ScanEvent)) -> Result<(), BibFsError>;

    /// Like [`scan`](Self::scan), but shares the engine's single combined block sweep.
    ///
    /// The engine offers `sweep` when a scan both reads deep metadata and carves the
    /// device (e.g. [`ScanMode::FullWithCarve`](crate::ScanMode::FullWithCarve)). A
    /// driver whose deep scan would otherwise read the whole device itself (APFS hunting
    /// for orphaned B-tree nodes) instead calls [`BlockSweep::run`] **at most once**,
    /// after emitting everything it can find from metadata alone. The engine then carves
    /// the device once and hands every chunk it reads to the driver's
    /// [`SweepObserver`], so the free space is read a single time for both jobs.
    ///
    /// The engine offers a sweep starting past the beginning of the device only when an
    /// earlier fused sweep of the same session already showed the driver everything
    /// before it (a resumed scan).
    ///
    /// When [`BlockSweep::run`] reports an incomplete sweep (the scan was stopped), the
    /// driver should still emit what it found and then return
    /// [`BibFsError::Cancelled`] so the metadata pass is not marked complete.
    ///
    /// The default implementation ignores `sweep` and calls [`scan`](Self::scan); the
    /// engine notices the sweep was not used and carves on its own afterwards.
    fn scan_with_sweep(
        &self,
        opts: &ScanOptions,
        emit: &mut dyn FnMut(ScanEvent),
        sweep: &mut dyn BlockSweep,
    ) -> Result<(), BibFsError> {
        let _ = sweep;
        self.scan(opts, emit)
    }

    /// The current allocation state of the volume's blocks, used to score
    /// [`RecoveryHealth`](crate::RecoveryHealth) of deleted entries and to limit carving
    /// to free space. `None` when the filesystem has no usable allocation map.
    fn allocation_bitmap(&self) -> Result<Option<Box<dyn AllocationBitmap>>, BibFsError>;

    /// Reads entry content at `offset` into `buf`, decompressing / decrypting as needed.
    /// Returns the number of bytes read: `buf.len()` except at the end of the entry, and
    /// `0` at or past `entry.size`. Holes read as zeros.
    fn read_entry_at(
        &self,
        entry: &FsEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, BibFsError>;

    /// Reads raw bytes of the underlying device at `phys_offset` (hex view, carving).
    /// Returns `0` at or past the end of the device.
    fn read_raw_bytes(&self, phys_offset: u64, buf: &mut [u8]) -> Result<usize, BibFsError>;
}

/// Receives the raw bytes read by the engine's combined block sweep (see
/// [`MountedFs::scan_with_sweep`]).
pub trait SweepObserver {
    /// Called for each chunk the sweep reads, in increasing offset order. `offset` is the
    /// byte offset of `data[0]` on the device the filesystem was opened from. Chunks are
    /// usually aligned to the filesystem block size, but ranges the engine chose not to
    /// read (known live file data) are skipped, and a stopped sweep ends early.
    /// Unreadable regions arrive as zeros.
    fn on_chunk(&mut self, offset: u64, data: &[u8]);
}

/// The outcome of [`BlockSweep::run`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// First device byte the sweep covered (non-zero when resuming a stopped scan).
    pub start_offset: u64,
    /// Bytes covered from `start_offset`, including ranges that were skipped.
    pub bytes_scanned: u64,
    /// `true` when the sweep reached the end of the device.
    pub complete: bool,
}

/// The engine's single combined block sweep, offered to a driver by
/// [`MountedFs::scan_with_sweep`].
pub trait BlockSweep {
    /// Runs the sweep (signature carving) over the device, feeding every chunk it reads
    /// to `observer`, and returns when the sweep ends. A second call does nothing and
    /// returns an incomplete, empty report.
    ///
    /// # Errors
    ///
    /// Fails when the sweep itself failed (the engine reports the cause separately).
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError>;
}

impl std::fmt::Debug for dyn FilesystemDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FilesystemDriver({})", self.kind())
    }
}

impl std::fmt::Debug for dyn MountedFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MountedFs({})", self.info().kind)
    }
}
