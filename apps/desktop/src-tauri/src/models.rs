//! Wire models shared with the React UI (`src/api/types.ts`).
//!
//! Field names are camelCase on the wire. Tagged enums use the same tag keys
//! as the TypeScript discriminated unions (`tier`, `fs`, `kind`, `type`).
//! Byte counts and offsets are `u64`; JavaScript numbers represent them
//! exactly up to 2^53 bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemKind {
    Apfs,
    Hfsplus,
    Ntfs,
    Exfat,
    Fat32,
    Ext4,
    Btrfs,
    Xfs,
    Zfs,
    Refs,
    F2fs,
    Udf,
    Iso9660,
    Ufs,
    Hfs,
    Bcachefs,
    Reiserfs,
    Jfs,
    AudioCd,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Ssd,
    Hdd,
    Flash,
    Optical,
    Image,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BusKind {
    Usb,
    Thunderbolt,
    Nvme,
    Sata,
    Sd,
    Image,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EncryptionKind {
    Filevault,
    Bitlocker,
    Luks,
    Veracrypt,
    /// OpenZFS native (per-dataset) encryption.
    Zfs,
    /// bcachefs ChaCha20/Poly1305 encryption.
    Bcachefs,
    /// Apple Core Storage FileVault 2 logical volume encryption.
    CoreStorage,
    /// Western Digital USB-to-SATA hardware bridge encryption.
    WdBridge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnlockMethod {
    Password,
    RecoveryKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionInfo {
    pub kind: EncryptionKind,
    pub locked: bool,
    pub accepts: Vec<UnlockMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Exact container format: `"LUKS1"`, `"LUKS2"`, `"BitLocker"`, `"VeraCrypt"`,
    /// `"FileVault"`, `"ZFS Native"`, `"bcachefs"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Payload cipher, when the header names it (`aes-xts-plain64`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// VeraCrypt: a custom PIM may be entered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_pim: bool,
    /// VeraCrypt: a hidden volume may be opened instead of the outer one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_hidden: bool,
    /// `true` when the container was only guessed (VeraCrypt has no signature).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uncertain: bool,
}

impl EncryptionInfo {
    /// A container that accepts a password and a recovery key, with no extra detail.
    pub fn basic(kind: EncryptionKind, locked: bool) -> Self {
        Self {
            kind,
            locked,
            accepts: vec![UnlockMethod::Password, UnlockMethod::RecoveryKey],
            hint: None,
            scheme: None,
            cipher: None,
            supports_pim: false,
            supports_hidden: false,
            uncertain: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdvisoryCode {
    Trim,
    QuickFormatted,
    SmartWarning,
    ImageReadOnly,
    SystemVolume,
    /// A multi-disk Btrfs / ZFS pool with member disks missing (data on them unreadable).
    DegradedPool,
    /// An optical disc drive (CD, DVD, Blu-ray) where scratched media should be imaged first.
    OpticalMedia,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisoryLevel {
    Info,
    Caution,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisory {
    pub code: AdvisoryCode,
    pub level: AdvisoryLevel,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionInfo {
    pub id: String,
    pub device_id: String,
    pub name: String,
    pub node: String,
    pub fs: FilesystemKind,
    pub size: u64,
    pub used: Option<u64>,
    pub offset: u64,
    pub mount_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub encryption: Option<EncryptionInfo>,
    pub advisories: Vec<Advisory>,
    /// Found by the lost-partition scanner and attached by the user (not in the table).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovered: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrimInfo {
    pub supported: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmartStatus {
    Healthy,
    Warning,
    Failing,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartInfo {
    pub status: SmartStatus,
    pub recommend_image_first: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_smr: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smr_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpticalSummary {
    pub sessions: u32,
    pub data_tracks: u32,
    pub audio_tracks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub model: String,
    pub vendor: String,
    pub node: String,
    pub bus: BusKind,
    pub media: MediaKind,
    pub size: u64,
    pub sector_size: u32,
    pub is_internal: bool,
    pub is_removable: bool,
    pub is_system: bool,
    pub trim: TrimInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smart: Option<SmartInfo>,
    pub partitions: Vec<PartitionInfo>,
    pub advisories: Vec<Advisory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    /// Set for virtual devices: assembled RAID arrays and logical volumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_info: Option<VirtualDeviceInfo>,
    /// Optical disc session and track summary, when the source carries an optical TOC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optical_summary: Option<OpticalSummary>,
    /// `true` when the drive is detected as Drive-Managed or Host-Managed SMR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_smr: Option<bool>,
    /// Plain-language explanation of why the drive was identified as SMR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smr_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VirtualKind {
    /// Linux md software RAID.
    Md,
    /// LVM2 logical volume.
    Lvm,
    AppleRaid,
    CoreStorage,
    /// Windows dynamic disk (LDM) volume.
    Ldm,
    StorageSpaces,
    /// Assembled from manually entered RAID parameters.
    ManualRaid,
    /// A multi-device Btrfs filesystem, read through its most complete member disk.
    BtrfsPool,
    /// A ZFS pool, read through its most complete member disk.
    ZfsPool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualDeviceInfo {
    pub kind: VirtualKind,
    /// e.g. `RAID 5 · 64 KiB chunks · 3 of 4 members`.
    pub detail: String,
    /// Device or partition ids the array is built from (`null` = missing slot).
    pub member_ids: Vec<Option<String>>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Quick,
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanState {
    Running,
    Paused,
    Done,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PhaseKey {
    Mount,
    Metadata,
    Deleted,
    Checkpoints,
    Orphans,
    Carving,
    Finalizing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanPhase {
    pub key: PhaseKey,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckpointKind {
    Checkpoint,
    Snapshot,
    Session,
    Tree,
    Vss,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointInfo {
    pub xid: u64,
    pub timestamp: String,
    pub kind: CheckpointKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub file_count: u64,
    pub recoverable_count: u64,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCounts {
    pub found: u64,
    pub deleted: u64,
    pub carved: u64,
    pub checkpoints: u64,
    pub folders: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarvedSummary {
    pub photo: u64,
    pub video: u64,
    pub document: u64,
    pub archive: u64,
    pub audio: u64,
    pub other: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectorMap {
    pub buckets: u32,
    pub hits: Vec<u32>,
    pub damaged: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSession {
    pub id: String,
    pub device_id: String,
    pub partition_id: Option<String>,
    pub source_label: String,
    pub fs: FilesystemKind,
    pub mode: ScanMode,
    pub state: ScanState,
    pub phase: ScanPhase,
    pub bytes_scanned: u64,
    pub bytes_total: u64,
    pub throughput: f64,
    pub eta_seconds: Option<f64>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub counts: ScanCounts,
    pub checkpoints: Vec<CheckpointInfo>,
    pub active_checkpoint: Option<u64>,
    pub carved: CarvedSummary,
    pub saved_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub map: SectorMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecoveryHealth {
    Intact,
    Partial,
    Overwritten,
    Unknown,
}

/// Mirrors the carver's `FileCategory`, plus `code` and `other` for file-system hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileCategory {
    Photo,
    Video,
    Document,
    Archive,
    Audio,
    Database,
    Text,
    Code,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CarveConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "tier",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum EntrySource {
    Live,
    DeletedRecord {
        detail: String,
    },
    Checkpoint {
        xid: u64,
    },
    Snapshot {
        xid: u64,
        name: String,
    },
    Orphan {
        detail: String,
    },
    Carved {
        signature: String,
        confidence: CarveConfidence,
        offset: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "fs", rename_all = "lowercase", rename_all_fields = "camelCase")]
pub enum FsMeta {
    Apfs {
        oid: u64,
        xid: u64,
        inode: u64,
        parent_inode: u64,
        flags: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        crypto_id: Option<u64>,
    },
    Hfsplus {
        cnid: u32,
        parent_cnid: u32,
    },
    Ntfs {
        mft_record: u64,
        sequence: u16,
        parent_record: u64,
        attributes: Vec<String>,
    },
    Exfat {
        first_cluster: u32,
        entry_set: u8,
        no_fat_chain: bool,
    },
    Fat32 {
        first_cluster: u32,
    },
    Ext4 {
        inode: u64,
        parent_inode: u64,
        generation: u32,
        extents_flag: bool,
    },
    Btrfs {
        inode: u64,
        subvolume: String,
        generation: u64,
    },
    Xfs {
        inode: u64,
        parent_inode: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        ag_number: Option<u32>,
    },
    Zfs {
        object: u64,
        dataset: String,
        txg: u64,
    },
    Raw {
        signature: String,
        offset: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ContentStatus {
    Verified,
    HeaderMismatch,
    ZeroedTrim,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PreviewKind {
    Image,
    Text,
    Pdf,
    Video,
    Audio,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Folder,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_transplanted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tables_injected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_frames_recovered: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEntry {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub kind: EntryKind,
    pub category: FileCategory,
    pub size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub deleted_at: Option<String>,
    pub deleted: bool,
    pub health: RecoveryHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_status: Option<ContentStatus>,
    pub recoverable: f64,
    pub source: EntrySource,
    pub preview: PreviewKind,
    pub meta: FsMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryEvent {
    Created,
    Modified,
    Renamed,
    Deleted,
    Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPoint {
    pub xid: u64,
    pub timestamp: String,
    pub event: HistoryEvent,
    pub size: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtentState {
    Intact,
    Overwritten,
    Sparse,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtentRun {
    pub logical_offset: u64,
    pub physical_offset: u64,
    pub length: u64,
    pub state: ExtentState,
}

/// Raw bytes for the hex viewer. `bytes` is a JSON array of numbers; the UI
/// converts it to a `Uint8Array`. Reads are capped (see `commands::MAX_HEX_READ`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HexBlock {
    pub offset: u64,
    pub physical_offset: Option<u64>,
    pub bytes: Vec<u8>,
    pub file_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextLanguage {
    Markdown,
    Json,
    Typescript,
    Rust,
    Plain,
    Csv,
}

/// Media URLs use the `bib-preview:` scheme (e.g. `bib-preview:file/<session>/<entry>`);
/// the UI maps them to the platform-specific protocol URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum PreviewPayload {
    Image {
        url: String,
        width: u32,
        height: u32,
        format: String,
    },
    Text {
        language: TextLanguage,
        text: String,
        truncated: bool,
    },
    Pdf {
        url: String,
        page_count: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    Video {
        url: Option<String>,
        poster_url: String,
        duration_sec: f64,
        width: u32,
        height: u32,
        codec: String,
        damaged: Vec<(f64, f64)>,
    },
    Audio {
        url: Option<String>,
        duration_sec: f64,
        codec: String,
        peaks: Vec<f64>,
        damaged: Vec<(f64, f64)>,
    },
    None {
        reason: String,
    },
    /// The member listing of a ZIP, TAR, `.tar.gz` / `.tgz` or `.gz` archive.
    Archive {
        /// `zip`, `tar`, `tgz` or `gzip`.
        format: String,
        entries: Vec<ArchivePreviewEntry>,
        total_entries: usize,
        /// Sum of the members' uncompressed sizes.
        total_size: u64,
        truncated: bool,
        warnings: Vec<String>,
    },
    /// The text of a Word, Excel or PowerPoint document.
    Office {
        /// `document` (Word), `spreadsheet` (Excel) or `presentation` (PowerPoint).
        format: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        sections: Vec<OfficePreviewSection>,
        truncated: bool,
        warnings: Vec<String>,
    },
}

/// One member of an archive preview. `path` is display text only (never a file path).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchivePreviewEntry {
    pub path: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    pub is_dir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    pub encrypted: bool,
}

/// One section of an Office preview: a Word heading or slide with its paragraphs, or an
/// Excel sheet with its cell rows.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficePreviewSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub paragraphs: Vec<String>,
    /// Spreadsheet cells, row by row (empty for documents and slides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<Vec<String>>,
    /// The sheet had more rows than shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConflictStrategy {
    KeepBoth,
    Skip,
    Overwrite,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPlan {
    pub session_id: String,
    pub entry_ids: Vec<String>,
    pub destination: String,
    pub conflict: ConflictStrategy,
    pub preserve_hierarchy: bool,
    /// Replace a leading `.` on recreated folder names (e.g. `.Trashes` -> `_Trashes`) so
    /// recovered files stay visible in Finder and file managers.
    #[serde(default)]
    pub unhide_dot_folders: bool,
    pub preserve_timestamps: bool,
    pub include_partial: bool,
    #[serde(default = "default_true")]
    pub write_manifest: bool,
    /// Try to repair damaged JPEG and MP4/MOV files after they are written (the repaired
    /// copy is saved next to the original as `name.repaired.ext`).
    #[serde(default)]
    pub repair_media: bool,
    /// A healthy video from the same camera, used to rebuild a missing MP4 index.
    #[serde(default)]
    pub reference_video_path: Option<String>,
    /// Continue an interrupted export into the same destination: files already there
    /// with the expected size and checksum (from the previous run's manifest) are kept
    /// and counted in [`RecoveryProgress::resumed`] instead of being copied again.
    #[serde(default)]
    pub resume: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Running,
    Done,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedFile {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryProgress {
    pub job_id: String,
    pub state: JobState,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub current_file: Option<String>,
    pub recovered: u64,
    pub partial: u64,
    pub skipped: u64,
    pub failed: Vec<FailedFile>,
    pub destination: String,
    /// Damaged photos and videos repaired after export (`repair_media`).
    #[serde(default)]
    pub repaired: u64,
    /// Files already complete in the destination from an earlier run (`resume`).
    #[serde(default)]
    pub resumed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationInfo {
    pub path: String,
    pub label: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub free_bytes: Option<u64>,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationCheck {
    #[serde(flatten)]
    pub info: DestinationInfo,
    pub same_device: bool,
    pub enough_space: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    Raw,
    Dmg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImagingRequest {
    pub device_id: String,
    pub partition_id: Option<String>,
    pub destination: String,
    pub format: ImageFormat,
    /// Multi-pass `ddrescue` mode: skip ahead past unreadable areas on the first pass and
    /// return to trim, split and retry them afterward. When `false`, skip-ahead is disabled
    /// (`skip_size = 0`); if retries are also `0`, only the copying pass runs.
    pub skip_bad_sectors: bool,
    pub read_retries: u8,
    /// Rescue map (GNU ddrescue format, or JSON when it ends in `.json`). An existing map
    /// resumes the job. Default: `<destination>.map`.
    #[serde(default)]
    pub mapfile_path: Option<String>,
    /// Retry passes over bad sectors (default: `read_retries`).
    #[serde(default)]
    pub max_retries: Option<u32>,
    /// Largest skip after consecutive read errors, in bytes (default 64 MiB; 0 = never
    /// skip).
    #[serde(default)]
    pub skip_size: Option<u64>,
    /// Read the first copying pass backward from the end of the drive.
    #[serde(default)]
    pub reverse: Option<bool>,
    /// Use the optical disc rescue profile (64 KiB chunks, 2048-byte sectors, 1 MiB skip, 2 retries).
    #[serde(default)]
    pub optical_profile: Option<bool>,
    /// Minimum acceptable read rate in bytes/sec during Pass 1/2 before skipping slow areas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_read_rate_bps: Option<u64>,
    /// Single-read timeout in milliseconds above which a copying chunk triggers skip-ahead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_read_timeout_ms: Option<u64>,
    /// Pause imaging cleanly when a read-latency cliff is detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_on_latency_cliff: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyCliffInfo {
    pub baseline_p50_ms: u64,
    pub recent_p99_ms: u64,
    pub consecutive_slow: u32,
    pub recommendation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImagingPhase {
    Copying,
    Trimming,
    Splitting,
    Retrying,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImagingProgress {
    pub job_id: String,
    pub state: JobState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub throughput: f64,
    pub bad_sectors: u64,
    pub output_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub phase: ImagingPhase,
    pub pass: u32,
    pub rescued_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_split_bytes: u64,
    pub bad_bytes: u64,
    pub bad_areas: u64,
    pub read_rate_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapfile_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_cliff: Option<LatencyCliffInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_slow_bytes: Option<u64>,
}

/// Unlock secrets are never logged or serialized back out (`Debug` is redacted).
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockRequest {
    pub partition_id: String,
    pub method: UnlockMethod,
    pub secret: String,
    /// VeraCrypt Personal Iterations Multiplier (absent or 0 = default).
    #[serde(default)]
    pub pim: Option<u32>,
    /// VeraCrypt: require the hidden volume (the password must open it).
    #[serde(default)]
    pub hidden: Option<bool>,
}

impl std::fmt::Debug for UnlockRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockRequest")
            .field("partition_id", &self.partition_id)
            .field("method", &self.method)
            .field("secret", &"<redacted>")
            .field("pim", &self.pim.map(|_| "<redacted>"))
            .field("hidden", &self.hidden)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartScanRequest {
    pub device_id: String,
    pub partition_id: Option<String>,
    pub mode: ScanMode,
    /// Derive human-readable filenames for carved hits from embedded metadata (EXIF, ID3, PDF, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_name_carved: Option<bool>,
    /// Additional member device/partition ids for multi-device ZFS/Btrfs pools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_device_ids: Option<Vec<String>>,
}

/// Emitted on `bib://scan/<session id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ScanEvent {
    Progress {
        session: Box<ScanSession>,
    },
    Entries {
        session_id: String,
        entries: Vec<FsEntry>,
    },
    Reset {
        session_id: String,
        entries: Vec<FsEntry>,
    },
}

/// What a [`ViewportRequest`] lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum ViewportScope {
    /// Every file (folders left out).
    All,
    /// Deleted files, carved hits included.
    Deleted,
    /// Raw carved hits.
    Carved,
    /// Direct children of one folder (`None`: the top level), folders first.
    Folder { parent_id: Option<String> },
    /// Every file below one folder, at any depth (system folders skipped when
    /// `hideSystem` is set).
    Subtree { root_id: String },
    /// Every folder (the folder tree), filters ignored.
    Folders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewportSort {
    Name,
    Size,
    Modified,
    Health,
    Category,
    /// Live, deleted record, checkpoint, snapshot, orphan, carved.
    Source,
}

/// The tier of [`EntrySource`] (its `tier` tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceTier {
    Live,
    DeletedRecord,
    Checkpoint,
    Snapshot,
    Orphan,
    Carved,
}

/// Which time a viewport date filter compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewportDateBasis {
    /// Last modified.
    #[default]
    Modified,
    /// When the file system recorded the deletion (last modified without one).
    Deleted,
}

fn yes() -> bool {
    true
}

/// One page of the active view, filtered and sorted by the session database
/// (`query_viewport`): only `limit` rows cross IPC, `total` sizes the scrollbar.
/// Every filter narrows files only; in a folder listing a folder is shown when a
/// matching file lies below it (any folder when no filter is set).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportRequest {
    pub scope: ViewportScope,
    /// Case-insensitive part of the name (of the path when it contains `/`).
    #[serde(default)]
    pub search: Option<String>,
    /// Only these categories (empty: all).
    #[serde(default)]
    pub categories: Vec<FileCategory>,
    /// Only these health states (empty: all).
    #[serde(default)]
    pub health: Vec<RecoveryHealth>,
    /// Only these tiers (empty: all).
    #[serde(default)]
    pub sources: Vec<SourceTier>,
    /// Smallest size in bytes (inclusive).
    #[serde(default)]
    pub min_size: Option<u64>,
    /// Largest size in bytes (inclusive).
    #[serde(default)]
    pub max_size: Option<u64>,
    #[serde(default)]
    pub date_basis: ViewportDateBasis,
    /// Earliest time (ms since the epoch, inclusive); undated files never match.
    #[serde(default)]
    pub date_from: Option<i64>,
    /// Latest time (ms since the epoch, inclusive).
    #[serde(default)]
    pub date_to: Option<i64>,
    /// Only these extensions (case-insensitive, leading dot optional; blanks are
    /// ignored, and an empty list matches every file).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Leave out OS and cache files (`.DS_Store`, `node_modules`, …).
    #[serde(default)]
    pub hide_system: bool,
    /// Only files whose content was checked and verified.
    #[serde(default)]
    pub only_verified: bool,
    /// Only deleted files.
    #[serde(default)]
    pub only_deleted: bool,
    /// Only these entries (`None`: no restriction).
    #[serde(default)]
    pub only_ids: Option<Vec<String>>,
    /// Additional entries to leave out (e.g. perceptual duplicate copies folded in the UI).
    #[serde(default)]
    pub exclude_ids: Vec<String>,
    /// Leave out carved copies of named files and folded duplicates, like every other
    /// listing (default `true`).
    #[serde(default = "yes")]
    pub hide_duplicates: bool,
    /// Also leave out the extra copies the last content duplicate scan found.
    #[serde(default)]
    pub fold_duplicates: bool,
    pub sort: ViewportSort,
    #[serde(default)]
    pub descending: bool,
    #[serde(default)]
    pub offset: u64,
    /// Rows (0 = 500, at most 10,000; `query_viewport_ids`: 0 = 100,000, at most
    /// 100,000).
    #[serde(default)]
    pub limit: u64,
    /// Skip the `COUNT(*)` query when the caller already knows the total for this query.
    #[serde(default)]
    pub skip_count: bool,
    /// Keyset cursor (`id > after_id`) for `ViewportScope::Folders`.
    #[serde(default)]
    pub after_id: Option<String>,
}

impl ViewportRequest {
    /// `scope` sorted by `sort` (ascending), every filter off, duplicates hidden.
    pub fn new(scope: ViewportScope, sort: ViewportSort) -> Self {
        Self {
            scope,
            search: None,
            categories: Vec::new(),
            health: Vec::new(),
            sources: Vec::new(),
            min_size: None,
            max_size: None,
            date_basis: ViewportDateBasis::Modified,
            date_from: None,
            date_to: None,
            extensions: Vec::new(),
            hide_system: false,
            only_verified: false,
            only_deleted: false,
            only_ids: None,
            exclude_ids: Vec::new(),
            hide_duplicates: true,
            fold_duplicates: false,
            sort,
            descending: false,
            offset: 0,
            limit: 0,
            skip_count: false,
            after_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportResult {
    pub total: u64,
    /// Folders among `total` (folder listings).
    pub folder_total: u64,
    pub offset: u64,
    pub limit: u64,
    pub entries: Vec<FsEntry>,
    /// The name search used the full-text index (else a slower scan).
    pub search_indexed: bool,
}

/// The rows of a viewport query in order, as columns (`query_viewport_ids`): enough
/// to select, count and recover them without loading whole entries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportIdsResult {
    pub total: u64,
    pub offset: u64,
    pub ids: Vec<String>,
    pub parent_ids: Vec<Option<String>>,
    pub names: Vec<String>,
    pub kinds: Vec<EntryKind>,
    pub sizes: Vec<u64>,
    pub health: Vec<RecoveryHealth>,
}

/// What [`ViewportGroup`]s group the files of a viewport query by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewportGroupBy {
    /// The parent folder (direct children only).
    Parent,
    /// The lowercase extension (`None`: no extension).
    Extension,
}

/// Files and bytes of one group (`query_viewport_groups`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportGroup {
    pub key: Option<String>,
    pub files: u64,
    pub bytes: u64,
}

/// A date histogram of the files of a viewport query (`query_viewport_timeline`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportTimelineRequest {
    pub query: ViewportRequest,
    /// Times outside `[validFromMs, validToMs]` (or zero) count as undated.
    pub valid_from_ms: i64,
    pub valid_to_ms: i64,
    /// Ascending bucket starts (at most 10,000); a time belongs to the last start at
    /// or before it, times before the first to the first bucket.
    #[serde(default)]
    pub edges: Vec<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportTimelineResult {
    pub dated: u64,
    pub undated: u64,
    pub min_ms: Option<i64>,
    pub max_ms: Option<i64>,
    /// Files per bucket, one per edge.
    pub counts: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewCategorySummary {
    pub category: FileCategory,
    pub files: u64,
    pub deleted_files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewMonthSummary {
    /// `YYYY-MM` (UTC).
    pub month: String,
    pub files: u64,
    pub deleted_files: u64,
    pub bytes: u64,
}

/// Counts of the active view from the session database (`get_view_summary`), every
/// file included (also hidden duplicates); folders are counted apart.
/// Sidebar smart-view counts computed in a single grouped SQL query.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewSidebarCategoryCounts {
    pub photo: u64,
    pub video: u64,
    pub document: u64,
    pub audio: u64,
    pub archive: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewSidebarSummary {
    pub all: u64,
    pub deleted: u64,
    pub by_category: ViewSidebarCategoryCounts,
    pub carved: u64,
    pub carved_by: ViewSidebarCategoryCounts,
    pub checkpoints: u64,
    pub lost: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewSummary {
    pub files: u64,
    pub bytes: u64,
    pub deleted_files: u64,
    pub deleted_bytes: u64,
    pub carved_files: u64,
    pub carved_bytes: u64,
    pub folders: u64,
    pub by_category: Vec<ViewCategorySummary>,
    pub by_health: BTreeMap<String, u64>,
    pub timeline: Vec<ViewMonthSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidebar: Option<ViewSidebarSummary>,
}

/// One cursor-paged slice of scan entries returned by `get_entries_page`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntriesPage {
    pub entries: Vec<FsEntry>,
    pub next_cursor: i64,
    pub has_more: bool,
}

/* ------------------------------------------------------------------------ */
/* Lost partitions                                                           */
/* ------------------------------------------------------------------------ */

/// One filesystem found by the lost-partition scanner.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredPartition {
    /// Byte offset on the device.
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
    /// `false` when the filesystem doesn't record its size (the length runs to the next
    /// partition or the end of the device).
    pub length_exact: bool,
    pub fs: FilesystemKind,
    /// What was found (`NTFS`, `ext4`, `LUKS2`, ...).
    pub kind_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_size: Option<u32>,
    /// 0-100.
    pub confidence: u8,
    pub evidence: Vec<String>,
    /// A partition of the current table starts at the same offset.
    pub in_live_table: bool,
    /// Offset of an enclosing partition this hit lies inside, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested_in: Option<u64>,
    /// LUKS or BitLocker container.
    pub encrypted: bool,
    /// Already attached to the device's partition list.
    pub attached: bool,
}

/// Emitted on `bib://partscan/<job id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionScanProgress {
    pub job_id: String,
    pub device_id: String,
    pub deep: bool,
    pub state: JobState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// Validated hits so far (before merging duplicates).
    pub hits: u64,
    /// The partitions found (complete once `state` is no longer `running`).
    pub found: Vec<RecoveredPartition>,
    pub unreadable_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* RAID / LVM                                                                */
/* ------------------------------------------------------------------------ */

/// One device examined by `probe_raid_members`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaidMemberProbe {
    /// Device or partition id.
    pub id: String,
    pub label: String,
    pub size: u64,
    /// Multi-device metadata found on it, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<VirtualKind>,
    /// md: array name, level and role; LVM: PV UUID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// An array or logical volume that can be assembled from the probed devices.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaidCandidateInfo {
    /// Stable id of the candidate (pass it in `AssembleArrayRequest::candidate_ids`).
    pub id: String,
    pub kind: VirtualKind,
    pub name: String,
    pub uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Filesystem found on the assembled volume.
    pub fs: FilesystemKind,
    /// `false` when it can't be assembled (`error` says why).
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub warnings: Vec<String>,
    /// Probed devices carrying this format's metadata.
    pub members: Vec<RaidMemberProbe>,
    /// Already registered as a virtual device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RaidLevelWire {
    Linear,
    Raid0,
    Raid1,
    Raid4,
    Raid5,
    Raid6,
    Raid10,
}

/// RAID parameters entered by hand when the array's metadata is lost.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualRaidParams {
    pub level: RaidLevelWire,
    /// Stripe unit in bytes (default 512 KiB; ignored for linear and RAID 1).
    #[serde(default)]
    pub chunk_size: Option<u64>,
    /// Parity layout for RAID 4/5/6: `left-symmetric` (default), `left-asymmetric`,
    /// `right-symmetric`, `right-asymmetric`, `parity-first`, `parity-last`; RAID 10:
    /// `n2` (near 2, default), `f2`, `o2`, ...
    #[serde(default)]
    pub layout: Option<String>,
    /// Member devices or partitions in role order; `null` marks a missing slot.
    pub member_order: Vec<Option<String>>,
    /// Where the array data starts on each member (default 0).
    #[serde(default)]
    pub data_offset: Option<u64>,
    /// Bytes of each member holding array data (default: the smallest member).
    #[serde(default)]
    pub member_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssembleArrayRequest {
    /// Devices or partitions to auto-assemble from their metadata.
    #[serde(default)]
    pub device_ids: Vec<String>,
    /// Only register these candidates (from `probe_raid_members`); default: all
    /// available.
    #[serde(default)]
    pub candidate_ids: Option<Vec<String>>,
    /// Assemble from these parameters instead of on-disk metadata.
    #[serde(default)]
    pub manual: Option<ManualRaidParams>,
    /// Display name of a manually assembled array.
    #[serde(default)]
    pub name: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Raw search                                                                */
/* ------------------------------------------------------------------------ */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    Utf8,
    /// UTF-16 little-endian (Windows, NTFS, many app databases).
    Utf16,
    Hex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchRequest {
    /// Search the drive or partition of this scan...
    #[serde(default)]
    pub session_id: Option<String>,
    /// ...or this device (and optional partition).
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub partition_id: Option<String>,
    pub query: String,
    pub mode: SearchMode,
    #[serde(default)]
    pub case_sensitive: bool,
    /// Stop after this many hits (default 1000, at most 100 000).
    #[serde(default)]
    pub max_hits: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchHit {
    /// Offset of the match within the searched partition (or device).
    pub offset: u64,
    /// Offset of the match on the whole device.
    pub device_offset: u64,
    pub length: u64,
    /// The matched bytes decoded for display.
    pub matched_text: String,
    /// Offset (within the searched range) of the first context byte.
    pub context_offset: u64,
    /// Space-separated hex of the match and its surroundings.
    pub context_hex: String,
    /// The same bytes as printable ASCII (`.` for the rest).
    pub context_ascii: String,
}

/// Emitted on `bib://search/<job id>`; `hits` holds the hits found since the previous
/// event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchProgress {
    pub job_id: String,
    pub state: JobState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub hits: Vec<RawSearchHit>,
    pub total_hits: u64,
    pub hit_limit_reached: bool,
    pub unreadable_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Camera video reassembly                                                   */
/* ------------------------------------------------------------------------ */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoReassemblyRequest {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub partition_id: Option<String>,
    /// File-system cluster size if known (default: try common sizes).
    #[serde(default)]
    pub cluster_size: Option<u64>,
    /// Optional healthy same-camera reference video for missing-`moov` reassembly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReassembledClip {
    pub id: String,
    /// `mp4` or `mov`.
    pub extension: String,
    pub size: u64,
    pub brand: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    pub confidence: CarveConfidence,
    /// Start of the file (its `ftyp` box) on the searched range.
    pub offset: u64,
    /// Pieces the file was stitched from.
    pub fragments: u32,
    pub cluster_size: u64,
    pub verified_samples: u64,
    pub total_samples: u64,
    /// Every sample was located and verified.
    pub complete: bool,
    /// `true` when an MPEG-2 DVD clip carries CSS scrambling.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub css_encrypted: bool,
    /// Audio codec detected inside the clip (`ac3`, `mp2`, `lpcm`, `dts`, `AAC`, ...), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    /// Number of interleaved audio frames recovered for an unfinalized clip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_frames_recovered: Option<u64>,
}

/// Emitted on `bib://videorebuild/<job id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoRebuildProgress {
    pub job_id: String,
    pub state: JobState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub clips: Vec<ReassembledClip>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedClipInfo {
    pub clip_id: String,
    pub path: String,
    pub bytes_written: u64,
    pub complete: bool,
}

/* ------------------------------------------------------------------------ */
/* Custom carving rules                                                      */
/* ------------------------------------------------------------------------ */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleSummary {
    pub name: String,
    pub extension: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRulesState {
    pub toml: String,
    pub parsed_count: u32,
    pub rules: Vec<CustomRuleSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Recent sessions                                                           */
/* ------------------------------------------------------------------------ */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecentStatus {
    Running,
    Paused,
    Done,
    Failed,
    /// The app quit (or crashed) while the scan was running.
    Interrupted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentSessionInfo {
    /// The `.bibscan` file (pass it to `load_session`).
    pub path: String,
    pub source_label: String,
    pub source_available: bool,
    pub fs: FilesystemKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_label: Option<String>,
    pub mode: ScanMode,
    pub status: RecentStatus,
    pub resumable: bool,
    pub entries_found: u64,
    pub carved_found: u64,
    pub bytes_scanned: u64,
    pub bytes_total: u64,
    pub started_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Id of the open scan using this file, if it is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_session_id: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Background jobs, duplicates, updates                                       */
/* ------------------------------------------------------------------------ */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobKind {
    Recovery,
    Imaging,
    PartitionScan,
    RawSearch,
    VideoRebuild,
    DuplicateScan,
    BackupDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobInfo {
    pub job_id: String,
    pub kind: JobKind,
    pub state: JobState,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// The latest progress event of the job (the same payload as its event channel).
    pub last_progress: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroupInfo {
    pub sha256: String,
    pub size: u64,
    /// The copy worth recovering.
    pub canonical_id: String,
    pub duplicate_ids: Vec<String>,
    pub redundant_bytes: u64,
}

/// Emitted on `bib://dedup/<job id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanProgress {
    pub job_id: String,
    pub session_id: String,
    pub state: JobState,
    pub files_done: u64,
    pub files_total: u64,
    /// Complete once `state` is `done`.
    pub groups: Vec<DuplicateGroupInfo>,
    pub redundant_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Virtual read-only mount                                                   */
/* ------------------------------------------------------------------------ */

/// State of a scan's loopback NFS server (`mount_session`, `get_mount_status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountStatus {
    pub session_id: String,
    /// The read-only loopback server is running.
    pub active: bool,
    /// TCP port on `127.0.0.1` (both `port=` and `mountport=`).
    pub port: u16,
    /// Where the scan is (or should be) mounted.
    pub mountpoint: Option<String>,
    /// The operating system mounted it at `mountpoint`.
    pub mounted: bool,
    /// The exact command to mount it by hand (macOS / Linux), when it isn't mounted.
    pub manual_command: Option<String>,
    /// A short plain-language explanation for the UI.
    pub note: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Backup diff                                                               */
/* ------------------------------------------------------------------------ */

/// Emitted on `bib://backup-diff` (and `bib://backup-diff/<job id>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupDiffProgress {
    pub job_id: String,
    pub session_id: String,
    pub backup_dir: String,
    pub state: JobState,
    /// `walking` (indexing the backup), `hashing` (comparing contents), `classifying`
    /// or `done`.
    pub phase: String,
    /// Scan files compared so far (estimated while hashing; exact once done).
    pub files_checked: u64,
    /// Scan files to compare.
    pub files_total: u64,
    /// Backup files looked at.
    pub backup_files_walked: u64,
    /// Bytes read and hashed (backup and source).
    pub bytes_hashed: u64,
    /// Missing files with no file of the same size in the backup.
    pub only_in_session: u64,
    /// Files whose exact content is already in the backup.
    pub already_in_backup: u64,
    /// Missing files whose size matches a backup file but whose content differs (or
    /// couldn't be read).
    pub size_or_hash_mismatch: u64,
    /// Total size of the missing files.
    pub missing_bytes: u64,
    /// Entry ids (same format as `FsEntry::id`) of every missing file, ready to select
    /// and recover. Filled in the final `done` event only.
    pub missing_entry_ids: Vec<String>,
    /// Scan files that couldn't be read (counted as missing).
    pub unreadable_entries: u64,
    /// The backup walk stopped early (too many files or folders too deep).
    pub walk_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Native updater                                                            */
/* ------------------------------------------------------------------------ */

/// Result of `check_native_update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeUpdateInfo {
    /// Signed in-app updates are configured and work on this platform / install.
    pub supported: bool,
    pub available: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    /// Why updates aren't supported, or why the check failed.
    pub reason: Option<String>,
}

/* ------------------------------------------------------------------------ */
/* Wave 5 specialized IPC models                                             */
/* ------------------------------------------------------------------------ */

/// Wire entry identifier that accepts either a numeric session row id (`42`) or a wire
/// entry id string (`"42"`, `"x3-42"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIdArg(pub String);

impl EntryIdArg {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<i64> for EntryIdArg {
    fn from(id: i64) -> Self {
        Self(id.to_string())
    }
}

impl From<String> for EntryIdArg {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for EntryIdArg {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl Serialize for EntryIdArg {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for EntryIdArg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = EntryIdArg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an entry id string or integer")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(EntryIdArg(v.to_string()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(EntryIdArg(v.to_string()))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(EntryIdArg(v.to_string()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(EntryIdArg(v))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageFindingDto {
    pub code: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageSampleStatsDto {
    pub samples_taken: usize,
    pub zero_fraction: f32,
    pub ff_fraction: f32,
    pub mean_entropy: f32,
    pub read_errors: usize,
    pub p50_ms: u64,
    pub p99_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WdBridgeSummaryDto {
    pub chipset: String,
    pub cipher_mode: String,
    pub password_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageReportDto {
    pub severity: String,
    pub recommended_action: String,
    pub elapsed_ms: u64,
    pub findings: Vec<TriageFindingDto>,
    pub sample_stats: TriageSampleStatsDto,
    pub has_interrupted_move: bool,
    pub has_esd_overwrite: bool,
    pub has_wd_bridge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_cliff: Option<LatencyCliffInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wd_bridge: Option<WdBridgeSummaryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaidCandidateDto {
    pub level: RaidLevelWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity_layout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<String>,
    pub stripe_size: u64,
    pub chunk_size: u64,
    pub data_offset: u64,
    pub disk_order: Vec<usize>,
    pub member_order: Vec<Option<String>>,
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity_match_rate: Option<f32>,
    pub fs_signature_hits: Vec<String>,
    pub continuity_score: f32,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapfileFileHealthDto {
    pub mapfile_path: String,
    pub total_bytes: u64,
    pub finished_bytes: u64,
    pub bad_bytes: u64,
    pub non_tried_bytes: u64,
    pub bad_sector_count: u64,
    pub bad_ranges: Vec<(u64, u64)>,
    pub is_clean: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainMapExportResult {
    pub path: String,
    pub range_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetedRetryResult {
    pub rescued_bytes: u64,
    pub bad_bytes: u64,
    pub retried_bytes: u64,
    pub recovered_bytes: u64,
    pub remaining_bad_bytes: u64,
    pub remaining_bad_sectors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapfile_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointDiffEntryDto {
    pub kind: String,
    pub path: String,
    pub entry_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointDiffDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_history_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_history_id: Option<String>,
    pub added_ids: Vec<i64>,
    pub deleted_ids: Vec<i64>,
    pub modified_ids: Vec<i64>,
    /// Wire entry ids (matching the baseline view) of entries modified between baseline and
    /// target so filtering the active baseline checkpoint view includes modified files too.
    #[serde(default)]
    pub baseline_modified_ids: Vec<String>,
    pub total_changes: usize,
    pub added: Vec<CheckpointDiffEntryDto>,
    pub deleted: Vec<CheckpointDiffEntryDto>,
    pub modified: Vec<CheckpointDiffEntryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerceptualGroupDto {
    pub primary_id: String,
    pub duplicate_ids: Vec<String>,
    pub max_distance: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoRepairDto {
    pub ok: bool,
    pub out_path: String,
    pub format: String,
    pub actions: Vec<String>,
    pub bytes_written: u64,
    pub header_transplanted: bool,
    pub tables_injected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChkEntryDto {
    pub source_file: String,
    pub source_chk_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry_id: Option<String>,
    pub sub_index: usize,
    pub format: String,
    pub extension: String,
    pub suggested_name: String,
    pub proposed_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_path: Option<String>,
    pub offset: u64,
    pub slice_offset: u64,
    pub size: u64,
    pub slice_len: u64,
    pub confidence: f32,
    pub match_reasons: Vec<String>,
}
