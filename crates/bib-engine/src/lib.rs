//! # bib-engine
//!
//! The recovery engine shared by the `bib` CLI and the desktop app. It ties the kernel
//! crates together:
//!
//! - [`devices`]: cross-platform drive enumeration ([`list_devices`]) and strictly
//!   read-only opening of disk images and raw devices ([`Source`], [`open_source`]),
//!   with partition discovery and filesystem probing of every partition.
//! - [`scanner`]: the progressive scan orchestrator. Filesystem metadata recovery and
//!   `bib-carver` signature carving run side by side and stream [`EngineEvent`]s; carved
//!   hits are checked against the extents recovered from metadata so duplicates can be
//!   hidden.
//! - [`session`]: the SQLite scan session store (`.bibscan`): saved, reopened, queried,
//!   resumed.
//! - [`preview`]: byte-range reads of recovered entries and raw hex blocks.
//! - [`export`]: safe recursive recovery to a destination folder, with a hard guard
//!   against writing onto the source disk.
//! - [`helper`]: the framed read-only block-reader protocol used to read raw devices
//!   through an elevated `bib helper --read-only` process.
//!
//! Nothing in this crate writes to a source device.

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

pub mod category;
pub mod devices;
pub mod error;
pub mod export;
pub mod helper;
pub mod preview;
pub mod scanner;
pub mod session;
mod util;

pub use util::format_bytes;

use std::sync::Arc;

pub use bib_fs::{DriverRegistry, UnlockCredentials};
pub use category::EntryCategory;
pub use devices::{
    list_devices, open_source, open_source_with, Source, SourceInfo, SourceOrigin, Target,
    TargetSpec, VolumeInfo,
};
pub use error::{EngineError, Result};
pub use export::{
    check_destination, export_entries, ConflictPolicy, ExportIssue, ExportOptions, ExportProgress,
    ExportReport,
};
pub use preview::{EntryReader, RecoveryContext};
pub use scanner::{
    EngineEvent, ScanConfig, ScanMode, ScanProgress, ScanStatus, ScanSummary, Scanner, TargetChoice,
};
pub use session::{
    FolderNode, HealthState, ScanMeta, ScanSession, SessionEntry, SessionFilter, SessionPage,
    SessionStats, SortKey,
};

/// A registry with every filesystem driver built into this release.
pub fn default_registry() -> DriverRegistry {
    DriverRegistry::new()
        .with(Arc::new(fs_apfs::ApfsDriver::new()))
        .with(Arc::new(fs_fat::FatDriver::new()))
        .with(Arc::new(fs_ntfs::NtfsDriver::new()))
        .with(Arc::new(fs_ext::ExtDriver::new()))
        .with(Arc::new(fs_btrfs::BtrfsDriver::new()))
}
