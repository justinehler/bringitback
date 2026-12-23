/**
 * Wire types shared between the React UI and the Rust recovery engine.
 *
 * These mirror the serde models in `src-tauri/src/models.rs` (camelCase on the
 * wire). Byte counts and offsets are plain numbers: JavaScript doubles are
 * exact up to 2^53 bytes (8 PiB), which covers every device we can address.
 */

export type FilesystemKind =
  | "apfs"
  | "hfsplus"
  | "hfs"
  | "ntfs"
  | "exfat"
  | "fat32"
  | "ext4"
  | "btrfs"
  | "xfs"
  | "zfs"
  | "refs"
  | "f2fs"
  | "bcachefs"
  | "reiserfs"
  | "jfs"
  | "udf"
  | "iso9660"
  | "audiocd"
  | "ufs"
  | "unknown";

export type MediaKind = "ssd" | "hdd" | "flash" | "optical" | "image";
export type BusKind = "usb" | "thunderbolt" | "nvme" | "sata" | "sd" | "image";

export type EncryptionKind = "filevault" | "bitlocker" | "luks" | "veracrypt" | "zfs" | "bcachefs" | "coreStorage" | "wdBridge";

export interface EncryptionInfo {
  kind: EncryptionKind;
  locked: boolean;
  /**
   * Which secrets the volume accepts, e.g. a password or a FileVault Personal Recovery Key.
   * ZFS: `["password", "recoveryKey"]` (the key is 64 hex digits, spaces allowed) or just
   * `["recoveryKey"]` for a raw-key dataset. bcachefs: `["password"]`.
   */
  accepts: Array<"password" | "recoveryKey">;
  hint?: string;
  /** Exact container format: "LUKS1", "LUKS2", "BitLocker", "VeraCrypt", "FileVault", "ZFS Native", "bcachefs". */
  scheme?: string;
  /** Payload cipher named by the header, e.g. "aes-xts-plain64". */
  cipher?: string;
  /** VeraCrypt: a custom PIM may be entered. */
  supportsPim?: boolean;
  /** VeraCrypt: a hidden volume may be opened instead of the outer one. */
  supportsHidden?: boolean;
  /** Only guessed (VeraCrypt volumes have no signature). */
  uncertain?: boolean;
}

export type AdvisoryCode = "trim" | "quickFormatted" | "smartWarning" | "imageReadOnly" | "systemVolume" | "degradedPool" | "opticalMedia";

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
  /** Found by the lost-partition scanner and attached by the user (not in the partition table). */
  recovered?: boolean;
}

export type SmartStatus = "healthy" | "warning" | "failing" | "unknown";

export interface SmartInfo {
  status: SmartStatus;
  recommendImageFirst: boolean;
  temperatureC?: number;
  powerOnHours?: number;
  summary: string;
  isSmr?: boolean;
  smrReason?: string | null;
}

export interface OpticalSummary {
  sessions: number;
  dataTracks: number;
  audioTracks: number;
  format?: string;
}

export interface DeviceInfo {
  id: string;
  name: string;
  model: string;
  vendor: string;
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
  /** Set for assembled RAID arrays and logical volumes. */
  virtualInfo?: VirtualDeviceInfo;
  /** Set for optical drives and multi-session / cue-sheet optical disc images. */
  opticalSummary?: OpticalSummary;
  /** True when the drive is detected as Drive-Managed or Host-Managed SMR. */
  isSmr?: boolean;
  /** Plain-language explanation of why the drive was identified as SMR. */
  smrReason?: string | null;
}

export type VirtualKind =
  | "md"
  | "lvm"
  | "appleRaid"
  | "coreStorage"
  | "ldm"
  | "storageSpaces"
  | "manualRaid"
  | "btrfsPool"
  | "zfsPool";

export interface VirtualDeviceInfo {
  kind: VirtualKind;
  /** e.g. "Linux RAID · 3.6 TB of 4 members". */
  detail: string;
  /** Member device or partition ids; null marks a missing slot. */
  memberIds: Array<string | null>;
  warnings: string[];
}

export type ScanMode = "quick" | "deep";
export type ScanState = "running" | "paused" | "done" | "cancelled" | "failed";

export interface ScanPhase {
  key: "mount" | "metadata" | "deleted" | "checkpoints" | "orphans" | "carving" | "finalizing";
  label: string;
}

export interface ScanRequest {
  deviceId: string;
  /** null scans the whole device (raw carve across partitions). */
  partitionId: string | null;
  mode: ScanMode;
  /** Automatically name carved files from embedded metadata (EXIF, ID3, PDF title, etc.). */
  autoNameCarved?: boolean;
  /** Extra device ids for multi-device pools or stitched partitions. */
  extraDeviceIds?: string[];
}

export interface CheckpointInfo {
  xid: number;
  timestamp: string;
  kind: "checkpoint" | "snapshot" | "session" | "tree" | "vss";
  /** Snapshot, session, or alternate tree name (e.g. a Time Machine snapshot, "Session 1", or "ISO 9660 (bridge)"). */
  name?: string;
  /** Optional stable history identifier for non-xid trees/sessions. */
  historyId?: string;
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

export type VerifyVerdict = "intact" | "repairable" | "truncated" | "corrupt" | "trim_zeroed" | "unverified";

export interface VerifyResult {
  verdict?: VerifyVerdict;
  repairHint?: string | null;
  dimensions?: [number, number] | null;
}

export interface RepairResult {
  outPath?: string;
  bytesWritten?: number;
  actions?: string[];
  headerTransplanted?: boolean;
  tablesInjected?: boolean;
  width?: number | null;
  height?: number | null;
  audioCodec?: string | null;
  audioFramesRecovered?: number;
}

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
  /** Media duration where known from metadata. */
  durationSec?: number;
  /** Optional deep content verification details when verified. */
  verify?: VerifyResult | null;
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

export type PreviewPayload =
  | { kind: "image"; url: string; width: number; height: number; format: string }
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
  | {
      kind: "archive";
      format: "zip" | "tar" | "tgz" | "gzip";
      entries: ArchivePreviewEntry[];
      /** Every member in the archive (may exceed `entries.length` when truncated). */
      totalEntries: number;
      /** Sum of the members' uncompressed sizes. */
      totalSize: number;
      truncated: boolean;
      warnings: string[];
    }
  | {
      kind: "office";
      format: "document" | "spreadsheet" | "presentation";
      title?: string;
      sections: OfficePreviewSection[];
      truncated: boolean;
      warnings: string[];
    }
  | { kind: "none"; reason: string };

/** One member of an archive preview. `path` is display text only (never a file path). */
export interface ArchivePreviewEntry {
  path: string;
  size: number;
  compressedSize?: number;
  isDir: boolean;
  /** ISO timestamp. */
  modified?: string;
  encrypted: boolean;
}

/** A Word heading or slide with its paragraphs, or an Excel sheet with its cell rows. */
export interface OfficePreviewSection {
  title?: string;
  paragraphs: string[];
  /** Spreadsheet cells, row by row (spreadsheets only). */
  rows?: string[][];
  /** The sheet had more rows than shown. */
  truncated?: boolean;
}

export type ConflictStrategy = "keepBoth" | "skip" | "overwrite";

export interface RecoveryPlan {
  sessionId: string;
  entryIds: string[];
  destination: string;
  conflict: ConflictStrategy;
  preserveHierarchy: boolean;
  /** Replace a leading `.` on restored folder names (e.g. `.Trashes` -> `_Trashes`) so they stay visible in Finder/file managers. */
  unhideDotFolders?: boolean;
  preserveTimestamps: boolean;
  includePartial: boolean;
  writeManifest?: boolean;
  /** Repair damaged JPEG and MP4/MOV files after they are written (saved as `name.repaired.ext`). */
  repairMedia?: boolean;
  /** A healthy video from the same camera, used to rebuild a missing MP4 index. */
  referenceVideoPath?: string | null;
  /** Skip files a previous export to the same folder already wrote and verified (default false). */
  resume?: boolean;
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
  /** Damaged photos and videos repaired after export (`repairMedia`). */
  repaired: number;
  /** Files skipped because a previous export already wrote and verified them (`resume`). */
  resumed: number;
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
  /** Rescue map (GNU ddrescue format, JSON when it ends in .json); an existing map resumes. Default `<image>.map`. */
  mapfilePath?: string | null;
  /** Retry passes over bad sectors (default: readRetries). */
  maxRetries?: number | null;
  /** Largest skip after consecutive read errors, in bytes (default 64 MiB; 0 = never skip). */
  skipSize?: number | null;
  /** Read the first copying pass backward from the end of the drive. */
  reverse?: boolean | null;
  /** Apply optical disc rescue defaults (2048-byte sector alignment and scratch skip-ahead). */
  opticalProfile?: boolean | null;
  /** Minimum acceptable read rate in bytes/sec before skipping slow sectors. */
  minReadRateBps?: number | null;
  /** Per-read timeout in milliseconds before treating a sector as slow. */
  slowReadTimeoutMs?: number | null;
  /** Automatically pause imaging if read latency spikes sharply (latency cliff). */
  pauseOnLatencyCliff?: boolean;
}

export interface LatencyCliffAlert {
  baselineP50Ms: number;
  recentP99Ms: number;
  consecutiveSlow: number;
  recommendation: string;
}

export type ImagingPhase = "copying" | "trimming" | "splitting" | "retrying" | "done";

export interface ImagingProgress {
  jobId: string;
  state: "running" | "done" | "cancelled" | "failed";
  bytesDone: number;
  bytesTotal: number;
  throughput: number;
  badSectors: number;
  outputPath: string;
  error?: string | null;
  phase: ImagingPhase;
  /** Pass within the phase (1-based). */
  pass: number;
  rescuedBytes: number;
  nonTriedBytes: number;
  nonTrimmedBytes: number;
  nonSplitBytes: number;
  badBytes: number;
  badAreas: number;
  readRateBps: number;
  /** The rescue map kept for resuming (absent after a clean run without an explicit map). */
  mapfilePath?: string;
  /** Active latency-cliff alert if drive read latency spiked sharply during imaging. */
  latencyCliff?: LatencyCliffAlert | null;
  /** Total bytes skipped due to slow-read threshold. */
  skippedSlowBytes?: number;
}

export interface UnlockRequest {
  partitionId: string;
  method: "password" | "recoveryKey";
  secret: string;
  /** VeraCrypt Personal Iterations Multiplier (omit or 0 for the default). */
  pim?: number | null;
  /** VeraCrypt: require the hidden volume. */
  hidden?: boolean | null;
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

/**
 * What a viewport query lists: every file, deleted files, carved hits, one folder's children (folders first),
 * every file below a folder at any depth, or every folder (filters ignored).
 */
export type ViewportScope =
  | { kind: "all" }
  | { kind: "deleted" }
  | { kind: "carved" }
  | { kind: "folder"; parentId: string | null }
  | { kind: "subtree"; rootId: string }
  | { kind: "folders" };

export type ViewportSort = "name" | "size" | "modified" | "health" | "category" | "source";

/** The `tier` of an {@link EntrySource}. */
export type SourceTier = "live" | "deletedRecord" | "checkpoint" | "snapshot" | "orphan" | "carved";

/** Which time a viewport date filter compares: last modified, or the recorded deletion time (last modified without one). */
export type ViewportDateBasis = "modified" | "deleted";

/**
 * One page of the active view, filtered and sorted by the session database. Filters narrow files only;
 * in a folder listing a folder is shown when a matching file lies below it (every folder when no filter is set).
 */
export interface ViewportRequest {
  scope: ViewportScope;
  /** Case-insensitive part of the name (of the path when it contains `/`). */
  search?: string | null;
  /** Only these categories (empty: all). `text` and `code` are told apart by extension. */
  categories?: FileCategory[];
  /** Only these health states (empty: all). */
  health?: RecoveryHealth[];
  /** Only these tiers (empty: all). */
  sources?: SourceTier[];
  /** Smallest size in bytes (inclusive). */
  minSize?: number | null;
  /** Largest size in bytes (inclusive). */
  maxSize?: number | null;
  dateBasis?: ViewportDateBasis;
  /** Earliest time, ms since the epoch (inclusive); undated files never match a date bound. */
  dateFrom?: number | null;
  /** Latest time, ms since the epoch (inclusive). */
  dateTo?: number | null;
  /** Only these extensions (case-insensitive, leading dot optional; blanks ignored; empty: all). */
  extensions?: string[];
  /** Leave out OS and cache files (.DS_Store, node_modules, Caches…). */
  hideSystem?: boolean;
  /** Only files whose content was checked and verified. */
  onlyVerified?: boolean;
  /** Only deleted files. */
  onlyDeleted?: boolean;
  /** Only these entries (null: no restriction). */
  onlyIds?: string[] | null;
  /** Leave out these specific entries (e.g. folded perceptual duplicates). */
  excludeIds?: string[];
  /** Leave out carved copies of named files and folded duplicates (default true, like every listing). */
  hideDuplicates?: boolean;
  /** Also leave out the extra copies the last content duplicate scan found. */
  foldDuplicates?: boolean;
  sort: ViewportSort;
  descending?: boolean;
  offset?: number;
  /** Rows (0 = 500, at most 10,000; `queryViewportIds`: 0 = 100,000, at most 100,000). */
  limit?: number;
  /** Skip the `COUNT(*)` query when the caller already knows the total for this query. */
  skipCount?: boolean;
  /** Keyset cursor (`id > afterId`) for `scope.kind === "folders"`. */
  afterId?: string | null;
}

export interface ViewportResult {
  /** Matching rows in total (sizes the scrollbar). */
  total: number;
  /** Folders among `total` (folder listings). */
  folderTotal: number;
  offset: number;
  limit: number;
  entries: FsEntry[];
  /** The name search used the full-text index. */
  searchIndexed: boolean;
}

/** The rows of a viewport query in order, as columns: enough to select, count and recover them. */
export interface ViewportIdsResult {
  total: number;
  offset: number;
  ids: string[];
  parentIds: Array<string | null>;
  names: string[];
  kinds: Array<"file" | "folder">;
  sizes: number[];
  health: RecoveryHealth[];
}

/** What viewport groups group files by: the parent folder (direct children) or the lowercase extension. */
export type ViewportGroupBy = "parent" | "extension";

/** Files and bytes of one group (key null: top level, or no extension). */
export interface ViewportGroup {
  key: string | null;
  files: number;
  bytes: number;
}

/** A date histogram of the files of a viewport query. */
export interface ViewportTimelineRequest {
  query: ViewportRequest;
  /** Times outside [validFromMs, validToMs] (or zero) count as undated. */
  validFromMs: number;
  validToMs: number;
  /** Ascending bucket starts (at most 10,000); a time belongs to the last start at or before it. */
  edges: number[];
}

export interface ViewportTimelineResult {
  dated: number;
  undated: number;
  minMs: number | null;
  maxMs: number | null;
  /** Files per bucket, one per edge. */
  counts: number[];
}

/** Counts of the active view from the session database; every file included (hidden duplicates too), folders apart. */
export interface ViewSummary {
  files: number;
  bytes: number;
  deletedFiles: number;
  deletedBytes: number;
  carvedFiles: number;
  carvedBytes: number;
  folders: number;
  byCategory: Array<{ category: FileCategory; files: number; deletedFiles: number; bytes: number }>;
  byHealth: Record<string, number>;
  /** Files per modification month (`YYYY-MM`, UTC), oldest first. */
  timeline: Array<{ month: string; files: number; deletedFiles: number; bytes: number }>;
  /** Single-pass sidebar counts (respecting duplicate hiding), replacing 15 viewport queries. */
  sidebar?: {
    all: number;
    deleted: number;
    byCategory: Record<"photo" | "video" | "document" | "audio" | "archive", number>;
    carved: number;
    carvedBy: Record<"photo" | "video" | "document" | "archive" | "audio", number>;
    checkpoints: number;
    lost: number;
  };
}

export type JobState = "running" | "done" | "cancelled" | "failed";

/* ---------------------------- Lost partitions ---------------------------- */

export interface RecoveredPartition {
  offset: number;
  length: number;
  /** false when the filesystem doesn't record its size (it runs to the next partition or the end). */
  lengthExact: boolean;
  fs: FilesystemKind;
  /** What was found: "NTFS", "ext4", "LUKS2", ... */
  kindLabel: string;
  label?: string;
  uuid?: string;
  blockSize?: number;
  /** 0-100. */
  confidence: number;
  evidence: string[];
  inLiveTable: boolean;
  nestedIn?: number;
  encrypted: boolean;
  /** Already attached to the device's partition list. */
  attached: boolean;
}

/** Emitted on `bib://partscan/<jobId>`. `found` is complete once `state` is no longer "running". */
export interface PartitionScanProgress {
  jobId: string;
  deviceId: string;
  deep: boolean;
  state: JobState;
  bytesDone: number;
  bytesTotal: number;
  hits: number;
  found: RecoveredPartition[];
  unreadableBytes: number;
  error?: string;
}

/* ------------------------------ RAID / LVM ------------------------------- */

export interface RaidMemberProbe {
  /** Device or partition id. */
  id: string;
  label: string;
  size: number;
  kind?: VirtualKind;
  detail?: string;
}

export interface RaidCandidateInfo {
  /** Pass in `AssembleArrayRequest.candidateIds`. */
  id: string;
  kind: VirtualKind;
  name: string;
  uuid: string;
  size?: number;
  fs: FilesystemKind;
  available: boolean;
  error?: string;
  warnings: string[];
  members: RaidMemberProbe[];
  /** Set when already registered as a virtual device. */
  deviceId?: string;
}

export type RaidLevel = "linear" | "raid0" | "raid1" | "raid4" | "raid5" | "raid6" | "raid10";

export interface ManualRaidParams {
  level: RaidLevel;
  /** Stripe unit in bytes (default 512 KiB). */
  chunkSize?: number | null;
  /** RAID 4/5/6: "left-symmetric" (default), "left-asymmetric", "right-symmetric", "right-asymmetric", "parity-first", "parity-last". RAID 10: "n2", "f2", "o2". */
  layout?: string | null;
  /** Members in role order; null marks a missing slot. */
  memberOrder: Array<string | null>;
  dataOffset?: number | null;
  memberSize?: number | null;
}

export interface AssembleArrayRequest {
  /** Devices or partitions to auto-assemble from their metadata. */
  deviceIds?: string[];
  /** Register only these candidates (default: every available one). */
  candidateIds?: string[] | null;
  /** Assemble from parameters instead of on-disk metadata. */
  manual?: ManualRaidParams | null;
  name?: string | null;
}

/* ------------------------------ Raw search ------------------------------- */

export type SearchMode = "utf8" | "utf16" | "hex";

export interface RawSearchRequest {
  /** Search the drive/partition of this scan... */
  sessionId?: string | null;
  /** ...or this device (and optional partition). */
  deviceId?: string | null;
  partitionId?: string | null;
  query: string;
  mode: SearchMode;
  caseSensitive: boolean;
  /** Default 1000, at most 100 000. */
  maxHits?: number | null;
}

export interface RawSearchHit {
  /** Offset within the searched partition (or device). */
  offset: number;
  /** Offset on the whole device. */
  deviceOffset: number;
  length: number;
  matchedText: string;
  contextOffset: number;
  contextHex: string;
  contextAscii: string;
}

/** Emitted on `bib://search/<jobId>`; `hits` holds the hits found since the previous event. */
export interface RawSearchProgress {
  jobId: string;
  state: JobState;
  bytesDone: number;
  bytesTotal: number;
  hits: RawSearchHit[];
  totalHits: number;
  hitLimitReached: boolean;
  unreadableBytes: number;
  error?: string;
}

/* ------------------------- Camera video rebuild -------------------------- */

export interface VideoReassemblyRequest {
  sessionId?: string | null;
  deviceId?: string | null;
  partitionId?: string | null;
  /** File-system cluster size if known (default: try common sizes). */
  clusterSize?: number | null;
  /** Optional healthy reference video from the same camera for missing-moov / audio repair. */
  referencePath?: string | null;
}

export interface ReassembledClip {
  id: string;
  extension: "mp4" | "mov" | string;
  size: number;
  brand: string;
  codec?: string;
  audioCodec?: string;
  audioFramesRecovered?: number;
  cssEncrypted?: boolean;
  width?: number;
  height?: number;
  durationSec?: number;
  confidence: CarveConfidence;
  offset: number;
  fragments: number;
  clusterSize: number;
  verifiedSamples: number;
  totalSamples: number;
  complete: boolean;
}

/** Emitted on `bib://videorebuild/<jobId>`. */
export interface VideoRebuildProgress {
  jobId: string;
  state: JobState;
  bytesDone: number;
  bytesTotal: number;
  clips: ReassembledClip[];
  error?: string;
}

export interface ExportedClipInfo {
  clipId: string;
  path: string;
  bytesWritten: number;
  complete: boolean;
}

/* ----------------------------- Custom rules ------------------------------ */

export interface CustomRuleSummary {
  name: string;
  extension: string;
  category: string;
}

export interface CustomRulesState {
  toml: string;
  parsedCount: number;
  rules: CustomRuleSummary[];
  error?: string;
}

/* ---------------------------- Recent sessions ---------------------------- */

export type RecentStatus = "running" | "paused" | "done" | "failed" | "interrupted";

export interface RecentSessionInfo {
  /** The `.bibscan` file; pass it to `loadSession`. */
  path: string;
  sourceLabel: string;
  sourceAvailable: boolean;
  fs: FilesystemKind;
  volumeLabel?: string;
  mode: ScanMode;
  status: RecentStatus;
  resumable: boolean;
  entriesFound: number;
  carvedFound: number;
  bytesScanned: number;
  bytesTotal: number;
  startedAt: string;
  updatedAt: string;
  error?: string;
  /** Id of the open scan using this file. */
  openSessionId?: string;
}

/* ---------------------- Jobs, duplicates, updates ------------------------ */

export type JobKind = "recovery" | "imaging" | "partitionScan" | "rawSearch" | "videoRebuild" | "duplicateScan" | "backupDiff";

export interface JobInfo {
  jobId: string;
  kind: JobKind;
  state: JobState;
  startedAt: string;
  finishedAt?: string;
  /** The latest progress event (same payload as the job's event channel). */
  lastProgress: unknown;
}

export interface DuplicateGroupInfo {
  sha256: string;
  size: number;
  /** The copy worth recovering. */
  canonicalId: string;
  duplicateIds: string[];
  redundantBytes: number;
}

/** Emitted on `bib://dedup/<jobId>`. `groups` is complete once `state` is "done". */
export interface DuplicateScanProgress {
  jobId: string;
  sessionId: string;
  state: JobState;
  filesDone: number;
  filesTotal: number;
  groups: DuplicateGroupInfo[];
  redundantBytes: number;
  error?: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion?: string;
  releaseUrl?: string;
  updateAvailable: boolean;
  notes?: string;
  /** Set when the check couldn't complete (offline, GitHub unreachable). */
  error?: string;
}

/** The signed in-app updater (`check_native_update`). Never fails: problems come back in `reason`. */
export interface NativeUpdateInfo {
  /** In-app install is possible for this build and platform. */
  supported: boolean;
  available: boolean;
  currentVersion: string;
  latestVersion: string | null;
  notes: string | null;
  /** Why in-app updates aren't possible, or why the check failed. */
  reason: string | null;
}

/* ------------------------- Read-only virtual mount ------------------------ */

export interface MountStatus {
  sessionId: string;
  /** The read-only loopback server is running. */
  active: boolean;
  /** TCP port on 127.0.0.1. */
  port: number;
  /** Where the scan is (or should be) mounted. */
  mountpoint: string | null;
  /** The operating system mounted it at `mountpoint`. */
  mounted: boolean;
  /** The exact command to mount it by hand, when it isn't mounted. */
  manualCommand: string | null;
  /** A short plain-language explanation. */
  note: string | null;
}

/* ------------------------------ Backup diff ------------------------------- */

export type BackupDiffPhase = "walking" | "hashing" | "classifying" | "done";

/** Emitted on `bib://backup-diff` and `bib://backup-diff/<jobId>`. */
export interface BackupDiffProgress {
  jobId: string;
  sessionId: string;
  backupDir: string;
  state: JobState;
  phase: BackupDiffPhase;
  /** Scan files compared so far. */
  filesChecked: number;
  filesTotal: number;
  /** Backup files looked at. */
  backupFilesWalked: number;
  bytesHashed: number;
  /** Missing files with no file of the same size in the backup. */
  onlyInSession: number;
  /** Files whose exact content is already in the backup. */
  alreadyInBackup: number;
  /** Missing files whose size matches a backup file but whose content differs. */
  sizeOrHashMismatch: number;
  /** Total size of the missing files. */
  missingBytes: number;
  /** Entry ids of every missing file. */
  missingEntryIds: string[];
  unreadableEntries: number;
  /** The backup had more files than the walk limit. */
  walkTruncated: boolean;
  error?: string;
}

/* ------------------------- Wave 5 specialized IPC ------------------------- */

export type TriageSeverity = "info" | "warning" | "critical";

export type TriageAction =
  | "proceed"
  | "image_first"
  | "stop_consult_lab"
  | "check_cloud_backup"
  | "unlock_encryption"
  | "use_specialized_recovery";

export type TriageCode =
  | "trim_zeroed"
  | "sd_erase_zeroed"
  | "fake_capacity_card"
  | "high_entropy_encrypted"
  | "wd_bridge_encrypted"
  | "smr_drive"
  | "latency_cliff"
  | "smart_failing"
  | "interrupted_partition_move"
  | "esd_usb_overwrite"
  | "onedrive_cloud_stubs"
  | "zero_byte_device";

export interface TriageFinding {
  code: TriageCode;
  severity: TriageSeverity;
  title: string;
  detail: string;
  recommendation: string;
}

export interface TriageSampleStats {
  samplesTaken: number;
  zeroFraction: number;
  ffFraction: number;
  meanEntropy: number;
  readErrors: number;
  p50Ms: number;
  p99Ms: number;
}

export interface TriageReport {
  findings: TriageFinding[];
  severity: TriageSeverity;
  recommendedAction: TriageAction;
  elapsedMs: number;
  sampleStats?: TriageSampleStats;
  latencyCliff?: LatencyCliffAlert | null;
  wdBridge?: { chipset?: string; cipherMode?: string; passwordRequired?: boolean } | null;
}

export interface DetectedRaidCandidate {
  level: RaidLevel;
  chunkSize: number;
  layout?: string | null;
  diskOrder: number[];
  memberOrder: Array<string | null>;
  dataOffset: number;
  confidence: number;
  parityMatchRate?: number | null;
  fsSignatureHits: string[];
  continuityScore: number;
  summary: string;
}

export interface MapfileFileHealth {
  mapfilePath?: string;
  totalBytes: number;
  finishedBytes: number;
  badBytes: number;
  nonTriedBytes: number;
  badSectorCount: number;
  badRanges: Array<[number, number]>;
  isClean: boolean;
}

export interface DomainMapExportResult {
  path: string;
  rangeCount: number;
}

export interface RetryEntryBadSectorsRequest {
  sessionId: string;
  entryIds: string[];
  sourceDeviceId: string;
  destImagePath: string;
  mapfilePath?: string | null;
  maxRetries?: number | null;
}

export interface RetryEntryBadSectorsResult {
  retriedBytes: number;
  recoveredBytes: number;
  remainingBadBytes: number;
  remainingBadSectors: number;
  mapfilePath?: string | null;
}

export type CheckpointDiffKind = "added" | "deleted" | "modified";

export interface CheckpointDiffEntry {
  kind: CheckpointDiffKind;
  path: string;
  entryId: string;
  baselineSize?: number | null;
  currentSize?: number | null;
}

export interface CheckpointDiff {
  baselineHistoryId?: string | null;
  targetHistoryId?: string | null;
  baselineModifiedIds?: string[];
  added: CheckpointDiffEntry[];
  deleted: CheckpointDiffEntry[];
  modified: CheckpointDiffEntry[];
}

export interface PerceptualDuplicateGroup {
  primaryId: string;
  duplicateIds: string[];
  maxDistance: number;
}

export interface RecoveredChkEntry {
  sourceChkPath: string;
  sourceEntryId?: string | null;
  sliceOffset: number;
  sliceLen: number;
  format: string;
  extension: string;
  proposedName: string;
  proposedPath?: string | null;
  confidence: number;
  matchReasons: string[];
}

export interface NestedImageInfo {
  device: DeviceInfo;
  format?: string;
  warnings?: string[];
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
