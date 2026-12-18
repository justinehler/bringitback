//! Serializable data types exchanged between drivers, the engine and the UI.
//!
//! Every type here is `serde`-serializable with stable `snake_case` names so that the
//! engine can stream it to the desktop UI (and to JSON reports) unchanged.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Filesystem families BringItBack understands.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FilesystemKind {
    /// Apple File System.
    Apfs,
    /// FAT12.
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32.
    Fat32,
    /// exFAT.
    ExFat,
    /// NTFS.
    Ntfs,
    /// ext2.
    Ext2,
    /// ext3.
    Ext3,
    /// ext4.
    Ext4,
    /// Btrfs.
    Btrfs,
    /// HFS+ / HFSX.
    HfsPlus,
    /// XFS.
    Xfs,
    /// OpenZFS / ZFS (single- and multi-vdev pools).
    Zfs,
    /// Microsoft ReFS (Resilient File System).
    ReFS,
    /// F2FS (Flash-Friendly File System; Linux / Android).
    F2fs,
    /// UDF (Universal Disk Format, 1.02–2.60).
    Udf,
    /// ISO 9660 (with Joliet / Rock Ridge extensions).
    Iso9660,
    /// UFS1 / UFS2 (BSD Fast File System).
    Ufs,
    /// Classic HFS (Mac OS Standard, pre-HFS+).
    Hfs,
    /// bcachefs.
    Bcachefs,
    /// ReiserFS v3 (3.5 and 3.6 formats).
    ReiserFs,
    /// IBM JFS / Linux JFS.
    Jfs,
    /// Audio CD (Red Book CD-DA).
    AudioCd,
    /// No recognized filesystem: raw bytes (signature carving only).
    #[default]
    Raw,
}

impl FilesystemKind {
    /// Every kind, in declaration order.
    pub const ALL: &'static [FilesystemKind] = &[
        FilesystemKind::Apfs,
        FilesystemKind::Fat12,
        FilesystemKind::Fat16,
        FilesystemKind::Fat32,
        FilesystemKind::ExFat,
        FilesystemKind::Ntfs,
        FilesystemKind::Ext2,
        FilesystemKind::Ext3,
        FilesystemKind::Ext4,
        FilesystemKind::Btrfs,
        FilesystemKind::HfsPlus,
        FilesystemKind::Xfs,
        FilesystemKind::Zfs,
        FilesystemKind::ReFS,
        FilesystemKind::F2fs,
        FilesystemKind::Udf,
        FilesystemKind::Iso9660,
        FilesystemKind::Ufs,
        FilesystemKind::Hfs,
        FilesystemKind::Bcachefs,
        FilesystemKind::ReiserFs,
        FilesystemKind::Jfs,
        FilesystemKind::AudioCd,
        FilesystemKind::Raw,
    ];

    /// Stable lowercase identifier (identical to the serde name).
    pub fn as_str(self) -> &'static str {
        match self {
            FilesystemKind::Apfs => "apfs",
            FilesystemKind::Fat12 => "fat12",
            FilesystemKind::Fat16 => "fat16",
            FilesystemKind::Fat32 => "fat32",
            FilesystemKind::ExFat => "exfat",
            FilesystemKind::Ntfs => "ntfs",
            FilesystemKind::Ext2 => "ext2",
            FilesystemKind::Ext3 => "ext3",
            FilesystemKind::Ext4 => "ext4",
            FilesystemKind::Btrfs => "btrfs",
            FilesystemKind::HfsPlus => "hfsplus",
            FilesystemKind::Xfs => "xfs",
            FilesystemKind::Zfs => "zfs",
            FilesystemKind::ReFS => "refs",
            FilesystemKind::F2fs => "f2fs",
            FilesystemKind::Udf => "udf",
            FilesystemKind::Iso9660 => "iso9660",
            FilesystemKind::Ufs => "ufs",
            FilesystemKind::Hfs => "hfs",
            FilesystemKind::Bcachefs => "bcachefs",
            FilesystemKind::ReiserFs => "reiserfs",
            FilesystemKind::Jfs => "jfs",
            FilesystemKind::AudioCd => "audiocd",
            FilesystemKind::Raw => "raw",
        }
    }

    /// Human-readable name (`"APFS"`, `"exFAT"`, `"HFS+"`, ...).
    pub fn display_name(self) -> &'static str {
        match self {
            FilesystemKind::Apfs => "APFS",
            FilesystemKind::Fat12 => "FAT12",
            FilesystemKind::Fat16 => "FAT16",
            FilesystemKind::Fat32 => "FAT32",
            FilesystemKind::ExFat => "exFAT",
            FilesystemKind::Ntfs => "NTFS",
            FilesystemKind::Ext2 => "ext2",
            FilesystemKind::Ext3 => "ext3",
            FilesystemKind::Ext4 => "ext4",
            FilesystemKind::Btrfs => "Btrfs",
            FilesystemKind::HfsPlus => "HFS+",
            FilesystemKind::Xfs => "XFS",
            FilesystemKind::Zfs => "ZFS",
            FilesystemKind::ReFS => "ReFS",
            FilesystemKind::F2fs => "F2FS",
            FilesystemKind::Udf => "UDF",
            FilesystemKind::Iso9660 => "ISO 9660",
            FilesystemKind::Ufs => "UFS",
            FilesystemKind::Hfs => "HFS",
            FilesystemKind::Bcachefs => "bcachefs",
            FilesystemKind::ReiserFs => "ReiserFS",
            FilesystemKind::Jfs => "JFS",
            FilesystemKind::AudioCd => "Audio CD",
            FilesystemKind::Raw => "Raw",
        }
    }
}

impl std::fmt::Display for FilesystemKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.display_name())
    }
}

/// How sure a driver is that a device holds its filesystem.
///
/// Ordered from weakest to strongest, so `Definite > High > Medium > Low`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ProbeConfidence {
    /// Weak evidence (e.g. a magic number only, or a damaged superblock).
    #[default]
    Low,
    /// Plausible: magic plus some consistent fields.
    Medium,
    /// Strong: superblock fully consistent, but no checksum to confirm it.
    High,
    /// Certain: checksummed superblock (or equivalent) verified.
    Definite,
}

/// Encryption details of a probed volume.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EncryptionInfo {
    /// Scheme name, e.g. `"APFS FileVault"`, `"BitLocker"`, `"LUKS2"`, `"fscrypt"`.
    pub scheme: String,
    /// A user password can unlock it.
    pub unlockable_with_password: bool,
    /// A recovery key can unlock it.
    pub unlockable_with_recovery_key: bool,
    /// Why the volume cannot be unlocked in software at all (e.g. keys sealed in the
    /// Secure Enclave / T2 / TPM of another machine), if that is the case.
    pub hardware_locked_reason: Option<String>,
}

/// What a driver learned about a device from its superblock.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Filesystem kind.
    pub kind: FilesystemKind,
    /// How sure the driver is.
    pub confidence: ProbeConfidence,
    /// Volume label / name, if any.
    pub label: Option<String>,
    /// Volume UUID or serial number, formatted for display.
    pub uuid: Option<String>,
    /// Allocation unit (cluster / block) size in bytes.
    pub block_size: u32,
    /// Size of the filesystem in bytes (may differ from the device size).
    pub total_bytes: u64,
    /// `true` if any part of the volume is encrypted.
    pub encrypted: bool,
    /// Encryption details when `encrypted` is `true`.
    pub encryption_info: Option<EncryptionInfo>,
    /// Driver-specific extra information (JSON object), shown in the UI's details pane.
    pub details: serde_json::Value,
}

/// Credentials for [`MountedFs::unlock`](crate::MountedFs::unlock).
///
/// The `Debug` output redacts both secrets, and dropping the credentials overwrites
/// them in memory.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockCredentials {
    /// User password.
    pub password: Option<String>,
    /// Recovery key (FileVault personal recovery key, BitLocker recovery password, ...).
    pub recovery_key: Option<String>,
}

impl Drop for UnlockCredentials {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.recovery_key.zeroize();
    }
}

impl std::fmt::Debug for UnlockCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockCredentials")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "recovery_key",
                &self.recovery_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// How much of an entry's content is still intact on disk.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RecoveryHealth {
    /// Every byte is still in place (live files, or deleted files whose blocks are free
    /// and not reused).
    Intact,
    /// Some blocks have been reused; `intact_ratio` is the fraction (0.0–1.0) of bytes
    /// believed intact.
    Partial {
        /// Fraction of bytes believed intact.
        intact_ratio: f32,
    },
    /// All blocks have been reused by other data.
    Overwritten,
    /// Not known (no allocation information).
    #[default]
    Unknown,
}

impl RecoveryHealth {
    /// Maps an intact fraction to a health value (`1.0` → `Intact`, `0.0` →
    /// `Overwritten`, otherwise `Partial`). NaN maps to `Unknown`.
    pub fn from_ratio(ratio: f64) -> Self {
        if ratio.is_nan() {
            RecoveryHealth::Unknown
        } else if ratio >= 1.0 {
            RecoveryHealth::Intact
        } else if ratio <= 0.0 {
            RecoveryHealth::Overwritten
        } else {
            RecoveryHealth::Partial {
                intact_ratio: ratio as f32,
            }
        }
    }

    /// The intact fraction, if known.
    pub fn ratio(&self) -> Option<f32> {
        match self {
            RecoveryHealth::Intact => Some(1.0),
            RecoveryHealth::Partial { intact_ratio } => Some(*intact_ratio),
            RecoveryHealth::Overwritten => Some(0.0),
            RecoveryHealth::Unknown => None,
        }
    }
}

/// Type of a filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Regular file.
    #[default]
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Anything else (device node, FIFO, socket, ...).
    Other,
}

/// How an entry was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrySource {
    /// Present in the current (live) filesystem tree.
    #[default]
    Live,
    /// Deleted, found cheaply in current metadata (e.g. FAT `0xE5` dir entries, NTFS
    /// MFT records without the in-use flag, ext4 zeroed-but-present inodes).
    DeletedFast,
    /// Deleted, found in an older checkpoint (APFS checkpoints, Btrfs/XFS old roots).
    DeletedCheckpoint,
    /// Deleted, found in a filesystem snapshot.
    DeletedSnapshot,
    /// Deleted, reconstructed from the journal / log (ext3/4 jbd2, NTFS $LogFile, HFS+
    /// journal, XFS log).
    DeletedJournal,
    /// Deleted, found in orphaned metadata no longer reachable from any root (e.g. stale
    /// B-tree nodes in free space).
    DeletedOrphan,
    /// Found by raw signature carving; no filesystem metadata.
    RawCarved,
}

/// One contiguous run of a file's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ExtentRun {
    /// Byte offset within the file.
    pub logical_offset: u64,
    /// Byte offset on the device passed to
    /// [`FilesystemDriver::open`](crate::FilesystemDriver::open); `None` for a sparse
    /// hole that reads as zeros.
    pub phys_offset: Option<u64>,
    /// Length in bytes.
    pub len: u64,
}

impl ExtentRun {
    /// Exclusive end of the run within the file.
    pub fn logical_end(&self) -> u64 {
        self.logical_offset.saturating_add(self.len)
    }

    /// `true` for a sparse hole.
    pub fn is_sparse(&self) -> bool {
        self.phys_offset.is_none()
    }
}

/// A file, directory or link found by a scan — live, deleted or carved.
///
/// # Conventions (all drivers)
///
/// * `id` is unique within one [`MountedFs`](crate::MountedFs) across every scan and
///   history point; `parent_id` refers to another entry's `id` (`None` for roots).
/// * `path` is absolute, `/`-separated and includes `name` (`"/Users/me/a.txt"`).
///   Entries whose parent chain is lost live under [`ORPHAN_DIR`].
///   Multi-volume containers (APFS) prefix paths with the volume name.
/// * Timestamps are **milliseconds since the Unix epoch, UTC** (see [`crate::time`]).
///   Native precision can be kept in `fs_meta`.
/// * `size` is the logical size as applications see it (uncompressed size for
///   transparently compressed files).
/// * `extents` are sorted by `logical_offset` and do not overlap. They may be empty
///   for resident / inline / compressed data; [`MountedFs::read_entry_at`] is the
///   authoritative way to read content.
///
/// [`MountedFs::read_entry_at`]: crate::MountedFs::read_entry_at
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FsEntry {
    /// Unique id within the mounted filesystem.
    pub id: u64,
    /// Id of the containing directory entry.
    pub parent_id: Option<u64>,
    /// File name.
    pub name: String,
    /// Absolute path including `name`.
    pub path: String,
    /// Entry type.
    pub kind: EntryKind,
    /// Logical size in bytes.
    pub size: u64,
    /// Creation time (ms since the Unix epoch).
    pub created: Option<i64>,
    /// Content modification time (ms since the Unix epoch).
    pub modified: Option<i64>,
    /// Last access time (ms since the Unix epoch).
    pub accessed: Option<i64>,
    /// `true` if the entry no longer exists in the live filesystem.
    pub deleted: bool,
    /// How the entry was found.
    pub source: EntrySource,
    /// How much of the content is believed intact.
    pub health: RecoveryHealth,
    /// Content location, sorted by `logical_offset`.
    pub extents: Vec<ExtentRun>,
    /// Driver-specific metadata (JSON object): inode numbers, flags, native timestamps,
    /// anything `read_entry_at` needs to find the content again.
    pub fs_meta: serde_json::Value,
}

/// Directory under which entries with an unknown parent chain are placed.
pub const ORPHAN_DIR: &str = "/$Orphans";

/// Kind of a point in a filesystem's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryKind {
    /// A consistent on-disk checkpoint / transaction (APFS checkpoint, Btrfs root
    /// backup).
    Checkpoint,
    /// A user- or system-created snapshot.
    Snapshot,
    /// A journal / log transaction.
    Journal,
    /// A generation number (e.g. Btrfs generation, NTFS $MFT sequence).
    Generation,
    /// An optical multi-session burn.
    Session,
    /// An alternate filesystem tree on the same volume (e.g. ISO 9660 bridge alongside UDF).
    AlternateTree,
}

/// A point in time whose state can be scanned with [`ScanOptions::history_id`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPoint {
    /// Opaque driver-defined id, passed back in [`ScanOptions::history_id`].
    pub id: String,
    /// Kind of history point.
    pub kind: HistoryKind,
    /// Human-readable label.
    pub label: String,
    /// Monotonic sequence number (transaction id, generation, ...): higher is newer.
    pub sequence: u64,
    /// When it was created (ms since the Unix epoch), if known.
    pub timestamp: Option<i64>,
    /// Number of entries it contains, if cheaply known.
    pub entry_count: Option<u64>,
}

/// How deep a scan goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Live tree plus deleted entries that current metadata still describes
    /// ([`EntrySource::DeletedFast`]). Seconds, not minutes.
    #[default]
    FastOnly,
    /// Everything in `FastOnly` plus history (checkpoints, snapshots, journals) and
    /// orphaned metadata.
    DeepMetadata,
    /// Everything in `DeepMetadata`; drivers may add filesystem-specific carving. Generic
    /// signature carving of free space is run by the engine with `bib-carver`.
    FullWithCarve,
}

/// Options for [`MountedFs::scan`](crate::MountedFs::scan).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    /// Scan depth.
    pub mode: ScanMode,
    /// Emit live (non-deleted) entries too. When `false`, only deleted entries are
    /// emitted (directories needed to place them may still be emitted).
    pub include_live: bool,
    /// Scan the state at this [`HistoryPoint::id`] instead of the current state. Entries
    /// that no longer exist live are reported `deleted` with the matching source.
    pub history_id: Option<String>,
    /// Cooperative cancellation flag; drivers check it at least once per batch and
    /// return [`BibFsError::Cancelled`](crate::BibFsError::Cancelled) when set.
    #[serde(skip, default = "new_stop_flag")]
    pub stop_flag: Arc<AtomicBool>,
}

fn new_stop_flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            mode: ScanMode::default(),
            include_live: true,
            history_id: None,
            stop_flag: new_stop_flag(),
        }
    }
}

impl ScanOptions {
    /// Options for `mode` with every other field at its default.
    pub fn new(mode: ScanMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// `true` once cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.stop_flag.load(Ordering::Relaxed)
    }

    /// Returns `Err(Cancelled)` once cancellation has been requested.
    pub fn check_cancelled(&self) -> Result<(), crate::BibFsError> {
        if self.is_cancelled() {
            Err(crate::BibFsError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Streaming output of [`MountedFs::scan`](crate::MountedFs::scan).
///
/// Serialized adjacently tagged: `{"type": "progress", "data": {...}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ScanEvent {
    /// A new phase started (e.g. `"live tree"`, `"checkpoints"`, `"orphans"`).
    PhaseChanged {
        /// Phase name.
        phase: String,
    },
    /// Progress within the current phase.
    Progress {
        /// Phase name.
        phase: String,
        /// Work done (bytes, or another unit consistent with `bytes_total`).
        bytes_done: u64,
        /// Total work (`0` if unknown).
        bytes_total: u64,
        /// Entries emitted so far in the whole scan.
        entries_found: u64,
    },
    /// A batch of entries (drivers should batch roughly 256–4096 entries).
    EntriesBatch(Vec<FsEntry>),
    /// History points discovered during the scan.
    HistoryPoints(Vec<HistoryPoint>),
    /// A non-fatal problem (damaged node skipped, unreadable region, ...).
    Warning(String),
}

/// Recommended number of entries per [`ScanEvent::EntriesBatch`].
pub const DEFAULT_BATCH_SIZE: usize = 1024;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn kind_names_match_serde() {
        for &k in FilesystemKind::ALL {
            let v = serde_json::to_value(k).unwrap();
            assert_eq!(v, k.as_str(), "{k:?}");
            let back: FilesystemKind = serde_json::from_value(v).unwrap();
            assert_eq!(back, k);
            assert!(!k.display_name().is_empty());
        }
        assert_eq!(FilesystemKind::ReFS.as_str(), "refs");
        assert_eq!(FilesystemKind::Iso9660.to_string(), "ISO 9660");
        assert_eq!(FilesystemKind::ReiserFs.as_str(), "reiserfs");
        assert_eq!(FilesystemKind::Bcachefs.as_str(), "bcachefs");
        assert_eq!(FilesystemKind::Jfs.to_string(), "JFS");
        assert_eq!(FilesystemKind::Hfs.to_string(), "HFS");
        assert_eq!(FilesystemKind::AudioCd.as_str(), "audiocd");
        assert_eq!(FilesystemKind::AudioCd.to_string(), "Audio CD");
        assert_eq!(
            serde_json::to_value(HistoryKind::Session).unwrap(),
            "session"
        );
        assert_eq!(
            serde_json::to_value(HistoryKind::AlternateTree).unwrap(),
            "alternate_tree"
        );
    }
}
