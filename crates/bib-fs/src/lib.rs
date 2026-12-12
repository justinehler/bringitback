//! # bib-fs
//!
//! **The locked contract between BringItBack's filesystem drivers and its engine.**
//!
//! Every filesystem (APFS, FAT, exFAT, NTFS, ext2/3/4, Btrfs, HFS+, XFS, ZFS, ReFS, F2FS,
//! UDF, ISO 9660, UFS, HFS, bcachefs, ReiserFS, JFS) is implemented as a [`FilesystemDriver`] in its own crate and
//! registered in a [`DriverRegistry`].
//! The engine:
//!
//! 1. finds partitions with `bib-partitions` and slices each into its own
//!    [`BlockDevice`];
//! 2. calls [`DriverRegistry::probe_all`] and picks the most confident [`ProbeResult`];
//! 3. [`FilesystemDriver::open`]s it, [`MountedFs::unlock`]s it if encrypted, lists
//!    [`MountedFs::history_points`] and runs [`MountedFs::scan`], streaming
//!    [`ScanEvent`]s (batches of [`FsEntry`]) to the UI;
//! 4. scores deleted entries with [`MountedFs::allocation_bitmap`] and
//!    [`score_extents`], and restores content with [`MountedFs::read_entry_at`].
//!
//! Every data type is `serde`-serializable for the desktop UI and JSON reports.
//! Conventions shared by all drivers (ids, paths, timestamps, extents) are documented on
//! [`FsEntry`]; [`conformance`] checks them.
//!
//! Shared driver plumbing: [`tree`] turns flat parsed records into conforming entries
//! (path resolution, orphan placement, incremental streaming) and [`stream`] batches
//! events, paces incremental flushes and tracks what was sent.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod bitmap;
pub mod conformance;
pub mod driver;
pub mod error;
pub mod extents;
pub mod registry;
pub mod stream;
pub mod time;
pub mod tree;
pub mod types;

pub use bib_io::BlockDevice;
pub use bitmap::{score_extents, AllocationBitmap, BlockBitmap};
pub use driver::{BlockSweep, FilesystemDriver, MountedFs, SweepObserver, SweepReport};
pub use error::BibFsError;
pub use extents::read_from_extents;
pub use registry::{DriverRegistry, ProbeMatch};
pub use types::{
    EncryptionInfo, EntryKind, EntrySource, ExtentRun, FilesystemKind, FsEntry, HistoryKind,
    HistoryPoint, ProbeConfidence, ProbeResult, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
    UnlockCredentials, DEFAULT_BATCH_SIZE, ORPHAN_DIR,
};
