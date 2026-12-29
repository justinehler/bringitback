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
//!   resumed, with "already recovered" marks.
//! - [`preview`]: byte-range reads of recovered entries and raw hex blocks, and
//!   structured previews of archives (ZIP, TAR, gzip) and Office documents.
//! - [`export`]: safe recursive recovery to a destination folder, with a hard guard
//!   against writing onto the source disk; interrupted exports resume.
//! - [`mount`]: a loopback-only, read-only NFSv3 server that lets the operating system
//!   mount a scan as a folder ([`MountServer`]).
//! - [`backup_diff`]: which scanned files already exist (by content) in a backup folder.
//! - [`report`]: the offline HTML health and recoverability report.
//! - [`verify`]: content verification (TRIM-zeroed blocks, header/extension checks).
//! - [`dedup`]: cross-tier deduplication of live, checkpoint, snapshot, orphan and carved
//!   copies of the same file, and content-hash duplicate folding
//!   ([`find_content_duplicates`]).
//! - [`recent`]: the registry of recent scan sessions ([`RecentSessions`]), with
//!   detection of scans interrupted by a crash.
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

pub mod backup_diff;
pub mod category;
pub mod dedup;
pub mod devices;
pub mod error;
pub mod export;
pub mod helper;
pub mod mapfile_overlay;
pub mod mount;
pub mod preview;
pub mod recent;
pub mod report;
pub mod scanner;
pub mod session;
#[doc(hidden)]
pub mod testing;
pub mod triage;
mod util;
pub mod verify;
pub mod webdav;

pub use util::format_bytes;

pub use backup_diff::{
    diff_backup, BackupDiffOptions, BackupDiffPhase, BackupDiffProgress, BackupDiffResult,
};
pub use mapfile_overlay::{
    auto_discover_mapfile, retry_entries_from_source, retry_entries_from_source_guarded,
    MapfileOverlay,
};
pub use mount::{MountHandle, MountOptions, MountServer};
pub use report::{build_report, render_html, write_report, HealthReport, ReportOptions};
use std::sync::Arc;
pub use webdav::{WebDavOptions, WebDavServer};

pub use bib_fs::{DriverRegistry, UnlockCredentials};
pub use category::EntryCategory;
pub use dedup::{
    deduplicate, deduplicate_session, find_content_duplicates, find_perceptual_duplicates,
    group_content_duplicates, ContentCandidate, DedupReport, DuplicateGroup,
    PerceptualDuplicateGroup,
};
pub use devices::{
    list_devices, looks_like_raw_device_path, match_physical_device, open_source, open_source_with,
    DeviceMatch, SessionDeviceQuery, Source, SourceInfo, SourceOrigin, Target, TargetSpec,
    VolumeInfo,
};
pub use error::{EngineError, Result};
pub use export::{
    check_destination, check_destination_for_source_path, export_entries, guard_output_file,
    guard_output_file_for_source_path, open_output_file, ConflictPolicy, ExportIssue,
    ExportOptions, ExportProgress, ExportReport, OutputMode, RecoveredFile, MANIFEST_NAME,
    PROVENANCE_PREFIX, REPORT_NAME,
};
pub use preview::{
    extract_document_preview, DocumentPreview, EntryReader, RecoveryContext, RecoveryTarget,
};
pub use recent::{RecentSession, RecentSessions};
pub use scanner::{
    EngineEvent, ScanConfig, ScanMode, ScanProgress, ScanStatus, ScanSummary, Scanner,
    TargetChoice, FUSED_SWEEP_PHASE,
};
pub use session::{
    scan_lock_path, CheckpointDiff, CheckpointDiffEntry, CheckpointDiffKind, EntryDetails,
    FolderNode, HealthState, LiveScanCounts, ScanLock, ScanMeta, ScanSession, SessionEntry,
    SessionFilter, SessionPage, SessionStats, SidebarCounts, SortKey, SourceIdentity,
    TimelineBucket, ViewCategoryCount, ViewDateBasis, ViewGroupCount, ViewScope, ViewSortKey,
    ViewSummaryCounts, ViewportKey, ViewportPage, ViewportQuery, ViewportTimeline, MAX_ID_PAGE,
};
pub use triage::{
    cloud_stub_finding, run_prescan_triage, TriageAction, TriageCode, TriageFinding, TriageOptions,
    TriageReport, TriageSampleStats, TriageSeverity,
};
pub use verify::{
    verify_bytes_deep, verify_entry_content, verify_entry_deep, ContentStatus, VerifyReport,
};

/// A registry with every filesystem driver built into this release.
pub fn default_registry() -> DriverRegistry {
    DriverRegistry::new()
        .with(Arc::new(fs_apfs::ApfsDriver::new()))
        .with(Arc::new(fs_fat::FatDriver::new()))
        .with(Arc::new(fs_ntfs::NtfsDriver::new()))
        .with(Arc::new(fs_ext::ExtDriver::new()))
        .with(Arc::new(fs_btrfs::BtrfsDriver::new()))
        .with(Arc::new(fs_hfsplus::HfsPlusDriver::new()))
        .with(Arc::new(fs_xfs::XfsDriver::new()))
        .with(Arc::new(fs_zfs::ZfsDriver::new()))
        .with(Arc::new(fs_refs::RefsDriver::new()))
        .with(Arc::new(fs_f2fs::F2fsDriver::new()))
        .with(Arc::new(fs_udf::UdfDriver::new()))
        .with(Arc::new(fs_udf::AudioCdDriver::new()))
        .with(Arc::new(fs_ufs::UfsDriver::new()))
        .with(Arc::new(fs_bcachefs::BcachefsDriver::new()))
        .with(Arc::new(fs_reiserfs::ReiserDriver::new()))
        .with(Arc::new(fs_jfs::JfsDriver::new()))
}

#[cfg(test)]
mod registry_tests {
    use bib_fs::FilesystemKind;

    #[test]
    fn default_registry_covers_new_filesystems() {
        let reg = super::default_registry();
        for kind in [
            FilesystemKind::ReFS,
            FilesystemKind::F2fs,
            FilesystemKind::Udf,
            FilesystemKind::Iso9660,
            FilesystemKind::AudioCd,
            FilesystemKind::Ufs,
            FilesystemKind::Bcachefs,
            FilesystemKind::ReiserFs,
            FilesystemKind::Jfs,
        ] {
            assert!(reg.driver_for(kind).is_some(), "{kind:?}");
        }
        assert_eq!(
            reg.driver_for(FilesystemKind::Iso9660).map(|d| d.kind()),
            Some(FilesystemKind::Udf)
        );
        assert_eq!(
            reg.driver_for(FilesystemKind::AudioCd).map(|d| d.kind()),
            Some(FilesystemKind::AudioCd)
        );
    }
}
