/**
 * Wire types shared between the React UI and the Rust recovery engine.
 *
 * These mirror the serde models in `src-tauri/src/models.rs` (camelCase on the
 * wire). Byte counts and offsets are plain numbers: JavaScript doubles are
 * exact up to 2^53 bytes (8 PiB), which covers every device we can address.
 */

export type FilesystemKind = "apfs" | "hfsplus" | "ntfs" | "exfat" | "fat32" | "ext4" | "btrfs" | "xfs" | "zfs" | "unknown";

export type MediaKind = "ssd" | "hdd" | "flash" | "image";
export type BusKind = "usb" | "thunderbolt" | "nvme" | "sata" | "sd" | "image";

export type EncryptionKind = "filevault" | "bitlocker" | "luks";

export interface EncryptionInfo {
  kind: EncryptionKind;
  locked: boolean;
  /** Which secrets the volume accepts, e.g. a password or a FileVault Personal Recovery Key. */
  accepts: Array<"password" | "recoveryKey">;
  hint?: string;
}

export type AdvisoryCode = "trim" | "quickFormatted" | "smartWarning" | "imageReadOnly" | "systemVolume";

export interface Advisory {
  code: AdvisoryCode;
  level: "info" | "caution";
  title: string;
  body: string;
}

export interface PartitionInfo {
  id: string;
  deviceId: string;
  /** Volume label, e.g. "Media Archive". */
  name: string;
  /** Node name, e.g. "disk4s2" or "/dev/sdb1". */
  node: string;
  fs: FilesystemKind;
  size: number;
  used: number | null;
  offset: number;
  mountPoint: string | null;
  /** APFS volumes share a container; volumes in the same container carry the same id. */
  containerId?: string;
  role?: string;
  encryption: EncryptionInfo | null;
  advisories: Advisory[];
}

export type SmartStatus = "healthy" | "warning" | "failing" | "unknown";

export interface SmartInfo {
  status: SmartStatus;
  recommendImageFirst: boolean;
  temperatureC?: number;
  powerOnHours?: number;
  summary: string;
}

export interface DeviceInfo {
  id: string;
  name: string;
  model: string;
  vendor: string;
  serial?: string;
  node: string;
  bus: BusKind;
  media: MediaKind;
  size: number;
  sectorSize: number;
  isInternal: boolean;
  isRemovable: boolean;
  isSystem: boolean;
  trim: { supported: boolean; enabled: boolean };
  smart?: SmartInfo;
  partitions: PartitionInfo[];
  advisories: Advisory[];
  /** Set for disk images opened from a file. */
  imagePath?: string;
}

export type ScanMode = "quick" | "deep";
export type ScanState = "running" | "paused" | "done" | "cancelled" | "failed";

export interface ScanPhase {
  key: "mount" | "metadata" | "deleted" | "checkpoints" | "orphans" | "carving" | "finalizing";
  label: string;
}

export interface CheckpointInfo {
  xid: number;
  timestamp: string;
  kind: "checkpoint" | "snapshot";
  /** Snapshot name, e.g. a Time Machine local snapshot. */
  name?: string;
  fileCount: number;
  /** Files visible here that the current tree no longer has. */
  recoverableCount: number;
  valid: boolean;
}

export interface ScanCounts {
  found: number;
  deleted: number;
  carved: number;
  checkpoints: number;
  folders: number;
}

export interface ScanSession {
  id: string;
  deviceId: string;
  partitionId: string | null;
  sourceLabel: string;
  fs: FilesystemKind;
  mode: ScanMode;
  state: ScanState;
  phase: ScanPhase;
  bytesScanned: number;
  bytesTotal: number;
  /** Bytes per second, smoothed. */
  throughput: number;
  etaSeconds: number | null;
  startedAt: string;
  finishedAt: string | null;
  counts: ScanCounts;
  checkpoints: CheckpointInfo[];
  /** The checkpoint whose tree is shown; null = latest. */
  activeCheckpoint: number | null;
  carved: CarvedSummary;
  savedPath: string | null;
  error?: string | null;
  /** Readable sector map: values 0..1 = scan coverage per bucket, hits per bucket in `hits`. */
  map: { buckets: number; hits: number[]; damaged: number[] };
}

export type RecoveryHealth = "intact" | "partial" | "overwritten" | "unknown";

export type FileCategory = "photo" | "video" | "document" | "archive" | "audio" | "database" | "text" | "code" | "other";

export type CarveConfidence = "low" | "medium" | "high";

export type EntrySource =
  | { tier: "live" }
  | { tier: "deletedRecord"; detail: string }
  | { tier: "checkpoint"; xid: number }
  | { tier: "snapshot"; xid: number; name: string }
  | { tier: "orphan"; detail: string }
  | { tier: "carved"; signature: string; confidence: CarveConfidence; offset: number };

export type FsMeta =
  | { fs: "apfs"; oid: number; xid: number; inode: number; parentInode: number; flags: string[]; cryptoId?: number }
  | { fs: "hfsplus"; cnid: number; parentCnid: number }
  | { fs: "ntfs"; mftRecord: number; sequence: number; parentRecord: number; attributes: string[] }
  | { fs: "exfat"; firstCluster: number; entrySet: number; noFatChain: boolean }
  | { fs: "fat32"; firstCluster: number }
  | { fs: "ext4"; inode: number; parentInode: number; generation: number; extentsFlag: boolean }
  | { fs: "btrfs"; inode: number; subvolume: string; generation: number }
  | { fs: "xfs"; inode: number; parentInode: number; agNumber?: number }
  | { fs: "zfs"; object: number; dataset: string; txg: number }
  | { fs: "raw"; signature: string; offset: number };

export type ContentStatus = "verified" | "headerMismatch" | "zeroedTrim" | "unreadable";

export type PreviewKind = "image" | "text" | "pdf" | "video" | "audio" | "none";

export interface FsEntry {
  id: string;
  parentId: string | null;
  name: string;
  kind: "file" | "folder";
  category: FileCategory;
  /** Logical size in bytes (0 for folders). */
  size: number;
  created: string | null;
  modified: string | null;
  deletedAt: string | null;
  deleted: boolean;
  health: RecoveryHealth;
  contentStatus?: ContentStatus;
  /** Estimated recoverable fraction 0..1 (1 for intact). */
  recoverable: number;
  source: EntrySource;
  preview: PreviewKind;
  meta: FsMeta;
  /** Image dimensions or media duration where known from metadata. */
  dimensions?: { width: number; height: number };
  durationSec?: number;
}

export interface HistoryPoint {
  xid: number;
  timestamp: string;
  event: "created" | "modified" | "renamed" | "deleted" | "snapshot";
  size: number;
  name: string;
}

export interface CarvedSummary {
  photo: number;
  video: number;
  document: number;
  archive: number;
  audio: number;
  other: number;
  bytes: number;
}

export type ExtentState = "intact" | "overwritten" | "sparse" | "unknown";

export interface ExtentRun {
  logicalOffset: number;
  physicalOffset: number;
  length: number;
  state: ExtentState;
}

export interface HexBlock {
  /** Byte offset within the file this block starts at. */
  offset: number;
  /** Physical byte offset on the device, when known. */
  physicalOffset: number | null;
  bytes: Uint8Array;
  fileSize: number;
}

export interface ExifInfo {
  camera?: string;
  lens?: string;
  focalLength?: string;
  aperture?: string;
  shutter?: string;
  iso?: number;
  taken?: string;
  gps?: string;
  colorSpace?: string;
}

export type PreviewPayload =
  | { kind: "image"; url: string; width: number; height: number; format: string; exif: ExifInfo | null; damagedFromRow?: number }
  | { kind: "text"; language: "markdown" | "json" | "typescript" | "rust" | "plain" | "csv"; text: string; truncated: boolean }
  | { kind: "pdf"; url: string; pageCount: number | null; title?: string }
  | {
      kind: "video";
      url: string | null;
      posterUrl: string;
      durationSec: number;
      width: number;
      height: number;
      codec: string;
      /** Time ranges (seconds) that fall on overwritten blocks. */
      damaged: Array<[number, number]>;
    }
  | { kind: "audio"; url: string | null; durationSec: number; codec: string; peaks: number[]; damaged: Array<[number, number]> }
  | { kind: "none"; reason: string };

export type ConflictStrategy = "keepBoth" | "skip" | "overwrite";

export interface RecoveryPlan {
  sessionId: string;
  entryIds: string[];
  destination: string;
  conflict: ConflictStrategy;
  preserveHierarchy: boolean;
  preserveTimestamps: boolean;
  includePartial: boolean;
  writeManifest?: boolean;
}

export interface RecoveryProgress {
  jobId: string;
  state: "running" | "done" | "cancelled" | "failed";
  filesDone: number;
  filesTotal: number;
  bytesDone: number;
  bytesTotal: number;
  currentFile: string | null;
  recovered: number;
  partial: number;
  skipped: number;
  failed: Array<{ name: string; reason: string }>;
  destination: string;
}

export interface DestinationInfo {
  path: string;
  label: string;
  deviceId: string | null;
  deviceName: string | null;
  freeBytes: number | null;
  writable: boolean;
}

export interface DestinationCheck extends DestinationInfo {
  sameDevice: boolean;
  enoughSpace: boolean | null;
}

export interface ImagingRequest {
  deviceId: string;
  partitionId: string | null;
  destination: string;
  format: "raw" | "dmg";
  skipBadSectors: boolean;
  readRetries: number;
}

export interface ImagingProgress {
  jobId: string;
  state: "running" | "done" | "cancelled" | "failed";
  bytesDone: number;
  bytesTotal: number;
  throughput: number;
  badSectors: number;
  outputPath: string;
  error?: string | null;
}

export interface UnlockRequest {
  partitionId: string;
  method: "password" | "recoveryKey";
  secret: string;
}

export type ScanEvent =
  | { type: "progress"; session: ScanSession }
  | { type: "entries"; sessionId: string; entries: FsEntry[] }
  | { type: "reset"; sessionId: string; entries: FsEntry[] };

export interface EntriesPage {
  entries: FsEntry[];
  nextCursor: number;
  hasMore: boolean;
}

export type Unsubscribe = () => void;

export class BridgeError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = "BridgeError";
  }
}
