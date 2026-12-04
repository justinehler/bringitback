//! Wire models shared with the React UI (`src/api/types.ts`).
//!
//! Field names are camelCase on the wire. Tagged enums use the same tag keys
//! as the TypeScript discriminated unions (`tier`, `fs`, `kind`, `type`).
//! Byte counts and offsets are `u64`; JavaScript numbers represent them
//! exactly up to 2^53 bytes.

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
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Ssd,
    Hdd,
    Flash,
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
#[serde(rename_all = "lowercase")]
pub enum EncryptionKind {
    Filevault,
    Bitlocker,
    Luks,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdvisoryCode {
    Trim,
    QuickFormatted,
    SmartWarning,
    ImageReadOnly,
    SystemVolume,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub model: String,
    pub vendor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dimensions {
    pub width: u32,
    pub height: u32,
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
    pub dimensions: Option<Dimensions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExifInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lens: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focal_length: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aperture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shutter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iso: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taken: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gps: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_space: Option<String>,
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
        exif: Option<ExifInfo>,
        #[serde(skip_serializing_if = "Option::is_none")]
        damaged_from_row: Option<f64>,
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
    pub preserve_timestamps: bool,
    pub include_partial: bool,
    #[serde(default = "default_true")]
    pub write_manifest: bool,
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
    pub skip_bad_sectors: bool,
    pub read_retries: u8,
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
}

/// Unlock secrets are never logged or serialized back out (`Debug` is redacted).
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockRequest {
    pub partition_id: String,
    pub method: UnlockMethod,
    pub secret: String,
}

impl std::fmt::Debug for UnlockRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockRequest")
            .field("partition_id", &self.partition_id)
            .field("method", &self.method)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartScanRequest {
    pub device_id: String,
    pub partition_id: Option<String>,
    pub mode: ScanMode,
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

/// One cursor-paged slice of scan entries returned by `get_entries_page`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntriesPage {
    pub entries: Vec<FsEntry>,
    pub next_cursor: i64,
    pub has_more: bool,
}
