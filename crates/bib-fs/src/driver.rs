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
