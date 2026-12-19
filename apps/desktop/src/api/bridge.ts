/**
 * Typed IPC bridge between the UI and the recovery engine.
 *
 * Inside the Tauri shell every call goes through `invoke` to the Rust commands
 * in `src-tauri/src/commands.rs`, and live updates arrive as Tauri events.
 * In a plain browser (Vite dev server / preview) there is no engine, so the
 * bridge loads an in-memory mock backend instead. The mock is code-split and
 * never shipped inside the Tauri bundle's startup path.
 */
import type {
  AssembleArrayRequest,
  BackupDiffProgress,
  CheckpointDiff,
  CustomRulesState,
  DestinationCheck,
  DestinationInfo,
  DetectedRaidCandidate,
  DeviceInfo,
  DomainMapExportResult,
  DuplicateScanProgress,
  EntriesPage,
  ExportedClipInfo,
  ExtentRun,
  FsEntry,
  HexBlock,
  HistoryPoint,
  ImagingProgress,
  ImagingRequest,
  JobInfo,
  JobKind,
  MapfileFileHealth,
  MountStatus,
  NativeUpdateInfo,
  NestedImageInfo,
  PartitionScanProgress,
  PerceptualDuplicateGroup,
  PreviewPayload,
  RaidCandidateInfo,
  RawSearchProgress,
  RawSearchRequest,
  RecentSessionInfo,
  RecoveredChkEntry,
  RecoveryPlan,
  RecoveryProgress,
  RepairResult,
  RetryEntryBadSectorsRequest,
  RetryEntryBadSectorsResult,
  ScanEvent,
  ScanRequest,
  ScanSession,
  TriageReport,
  UnlockRequest,
  Unsubscribe,
  UpdateCheckResult,
  VideoReassemblyRequest,
  VideoRebuildProgress,
  ViewportGroup,
  ViewportGroupBy,
  ViewportIdsResult,
  ViewportRequest,
  ViewportResult,
  ViewportTimelineRequest,
  ViewportTimelineResult,
  ViewSummary,
} from "./types";
import { BridgeError } from "./types";

export type * from "./types";
export { BridgeError } from "./types";

export type StartScanRequest = ScanRequest;

export interface BibBridge {
  readonly mode: "tauri" | "mock";

  // Sources
  listDevices(): Promise<DeviceInfo[]>;
  unlockVolume(req: UnlockRequest): Promise<DeviceInfo[]>;
  /** Opens a disk image. With no path, shows the native file picker. Resolves null when cancelled. */
  openDiskImage(path?: string): Promise<DeviceInfo | null>;
  /**
   * Opens an Apple `.sparsebundle`. On Linux and Windows a bundle is a plain folder, so this
   * shows a folder picker (macOS shows it as a package and also accepts it from `openDiskImage`).
   */
  openSparseBundle(dialogTitle: string): Promise<DeviceInfo | null>;
  /** Opens macOS System Settings -> Privacy & Security -> Full Disk Access. */
  openFullDiskAccessSettings(): Promise<void>;

  // Scanning
  startScan(req: StartScanRequest): Promise<ScanSession>;
  pauseScan(sessionId: string): Promise<void>;
  resumeScan(sessionId: string): Promise<void>;
  cancelScan(sessionId: string): Promise<void>;
  closeSession(sessionId: string): Promise<void>;
  saveSession(sessionId: string): Promise<string | null>;
  /** Loads a saved `.bibscan` session. With no path, shows the native file picker. */
  loadSession(path?: string): Promise<ScanSession | null>;
  getEntries(sessionId: string): Promise<FsEntry[]>;
  /** Pulls one cursor-paged slice of entries (used in Tauri pull mode for backpressure). */
  getEntriesPage(sessionId: string, afterId: number, limit: number): Promise<EntriesPage>;
  /** One sorted, filtered page of the active view straight from the session database (for very large scans). */
  queryViewport(sessionId: string, req: ViewportRequest): Promise<ViewportResult>;
  /** Every row of a viewport query from `req.offset` (at most 100,000 per call; limit 0 = as many), as columns. */
  queryViewportIds(sessionId: string, req: ViewportRequest): Promise<ViewportIdsResult>;
  /** Files and bytes of a viewport query per parent folder or per extension. */
  queryViewportGroups(sessionId: string, req: ViewportRequest, by: ViewportGroupBy): Promise<ViewportGroup[]>;
  /** A date histogram of the files of a viewport query. */
  queryViewportTimeline(sessionId: string, req: ViewportTimelineRequest): Promise<ViewportTimelineResult>;
  /** Counts of the active view by category, health and month, without loading its entries. */
  getViewSummary(sessionId: string): Promise<ViewSummary>;
  /** Switches the visible tree to an older APFS checkpoint / snapshot (null = latest). */
  setCheckpoint(sessionId: string, xid: number | null): Promise<ScanSession>;
  onScanEvent(sessionId: string, cb: (e: ScanEvent) => void): Promise<Unsubscribe>;

  // Inspection
  getEntry(sessionId: string, entryId: string): Promise<FsEntry>;
  openPreviewWindow(sessionId: string, entryId: string, title: string): Promise<void>;
  getPreview(sessionId: string, entryId: string): Promise<PreviewPayload>;
  /** Small image for grid view (photos and video posters); null when the file has no visual thumbnail. */
  thumbnailUrl(sessionId: string, entryId: string, size: number): Promise<string | null>;
  /** Low-priority ranged media stream URL for temporary in-memory video thumbnails; null in mock mode. */
  videoThumbMediaUrl?(sessionId: string, entryId: string): string | null;
  getHistory(sessionId: string, entryId: string): Promise<HistoryPoint[]>;
  getExtents(sessionId: string, entryId: string): Promise<ExtentRun[]>;
  readHex(sessionId: string, entryId: string, offset: number, length: number): Promise<HexBlock>;

  // Recovery
  pickDestination(): Promise<DestinationInfo | null>;
  checkDestination(path: string, sessionId: string): Promise<DestinationCheck>;
  startRecovery(plan: RecoveryPlan): Promise<string>;
  onRecoveryProgress(jobId: string, cb: (p: RecoveryProgress) => void): Promise<Unsubscribe>;
  revealPath(path: string): Promise<void>;

  // Imaging
  pickImageDestination(suggestedName: string): Promise<DestinationInfo | null>;
  /** Same-drive and free-space check for an image; with a rescue map to resume, only the bytes still missing count. */
  checkImageDestination(path: string, deviceId: string, mapfilePath?: string | null): Promise<DestinationCheck>;
  createDiskImage(req: ImagingRequest): Promise<string>;
  onImagingProgress(jobId: string, cb: (p: ImagingProgress) => void): Promise<Unsubscribe>;

  // Lost partitions
  /** Scans a device for filesystems missing from its partition table (deep = every 512-byte boundary). */
  startPartitionScan(deviceId: string, deep: boolean): Promise<string>;
  onPartitionScanProgress(jobId: string, cb: (p: PartitionScanProgress) => void): Promise<Unsubscribe>;
  /** Attaches a found range to the device's partition list; returns the updated device. */
  addRecoveredPartition(deviceId: string, offset: number, length: number, label?: string | null, fsHint?: string | null): Promise<DeviceInfo>;
  removeRecoveredPartition(partitionId: string): Promise<void>;

  // RAID / LVM
  /** Inspects devices or partitions for md, LVM, AppleRAID, Core Storage, LDM and Storage Spaces metadata. */
  probeRaidMembers(deviceIds: string[]): Promise<RaidCandidateInfo[]>;
  /** Assembles arrays (from metadata or manual parameters) and registers them as virtual devices. */
  assembleVirtualArray(req: AssembleArrayRequest): Promise<DeviceInfo[]>;
  /** Removes a virtual array, or locks a decrypted container again (pass the encrypted partition's id). */
  removeVirtualDevice(deviceId: string): Promise<void>;

  // Raw search
  startRawSearch(req: RawSearchRequest): Promise<string>;
  onRawSearchProgress(jobId: string, cb: (p: RawSearchProgress) => void): Promise<Unsubscribe>;

  // Camera video reassembly
  startVideoReassembly(req: VideoReassemblyRequest): Promise<string>;
  onVideoRebuildProgress(jobId: string, cb: (p: VideoRebuildProgress) => void): Promise<Unsubscribe>;
  /** Writes a reassembled clip. With no destination, shows a folder picker; resolves null when cancelled. */
  exportReassembledVideo(jobId: string, clipId: string, destPath?: string): Promise<ExportedClipInfo | null>;

  // Custom carving rules
  getCustomRules(): Promise<CustomRulesState>;
  /** Validates and saves the TOML rules (rejects with `invalidInput` and the offending line). */
  saveCustomRules(toml: string): Promise<CustomRulesState>;

  // Recent sessions
  listRecentSessions(): Promise<RecentSessionInfo[]>;
  removeRecentSession(path: string, deleteFile?: boolean): Promise<void>;

  // Recovered marks, background jobs, duplicates
  /** Entry ids of a scan already recovered (this run or earlier). */
  getRecoveredIds(sessionId: string): Promise<string[]>;
  listJobs(kind?: JobKind): Promise<JobInfo[]>;
  /** Stops any background job (recovery, imaging, partition scan, raw search, video
   * reassembly, duplicate scan, backup diff) by id; unknown or finished jobs are ignored. */
  cancelJob(jobId: string): Promise<void>;
  startDuplicateScan(sessionId: string): Promise<string>;
  onDuplicateScanProgress(jobId: string, cb: (p: DuplicateScanProgress) => void): Promise<Unsubscribe>;

  // Read-only virtual mount
  /** Serves the scan as a read-only file system and mounts it when the OS allows (empty folder or a temporary one). */
  mountSession(sessionId: string, mountpoint?: string | null, allowOther?: boolean): Promise<MountStatus>;
  /** Unmounts and stops the mount server. */
  unmountSession(sessionId: string): Promise<void>;
  /** The scan's mount, or null when it isn't served. */
  getMountStatus(sessionId: string): Promise<MountStatus | null>;
  /** Folder picker for an (empty) mount point; resolves null when cancelled. */
  pickMountFolder(dialogTitle: string): Promise<string | null>;

  // Backup diff
  /** Folder picker for the backup to compare against; resolves null when cancelled. */
  pickBackupFolder(dialogTitle: string): Promise<string | null>;
  /** Compares the scan's files against a backup folder; returns the job id. */
  startBackupDiff(sessionId: string, backupDir: string): Promise<string>;
  onBackupDiff(jobId: string, cb: (p: BackupDiffProgress) => void): Promise<Unsubscribe>;

  // Recovery report
  /** Save dialog for the HTML recovery report; resolves the chosen path or null. */
  pickReportDestination(dialogTitle: string, defaultName: string): Promise<string | null>;
  /** Writes the HTML health and recoverability report; resolves the file written. */
  exportHealthReport(sessionId: string, destination: string, includeSmart?: boolean): Promise<string>;

  // App
  checkForUpdates(): Promise<UpdateCheckResult>;
  /** Checks the signed in-app update feed. Never rejects for an unsupported build: see `reason`. */
  checkNativeUpdate(): Promise<NativeUpdateInfo>;
  /** Downloads, verifies, installs the signed update and restarts the app. */
  installNativeUpdate(): Promise<void>;
  /** Opens an HTTPS URL (such as a GitHub release page) in the user's default browser. */
  openExternalUrl(url: string): Promise<void>;
  /** Writes the sanitized diagnostics report. With no path, shows a save dialog; resolves the path or null. */
  exportDiagnostics(path?: string): Promise<string | null>;

  // Wave 5 contextual triage, RAID finder, mapfile rescue, checkpoint diff, perceptual dedup, photo repair, CHK, nested images, unlocks
  runPrescanTriage(deviceId: string, partitionId?: string | null): Promise<TriageReport>;
  detectRaidParameters(deviceIds: string[], maxResults?: number | null): Promise<DetectedRaidCandidate[]>;
  getEntryMapfileHealth(sessionId: string, entryId: string, mapfilePath?: string | null): Promise<MapfileFileHealth | null>;
  exportEntryDomainMap(sessionId: string, entryIds: string[], outPath: string, badOnly?: boolean, mapfilePath?: string | null): Promise<DomainMapExportResult>;
  retryEntryBadSectors(req: RetryEntryBadSectorsRequest): Promise<RetryEntryBadSectorsResult>;
  diffCheckpoints(sessionId: string, baselineHistoryId?: string | null, targetHistoryId?: string | null): Promise<CheckpointDiff>;
  findPerceptualDuplicates(sessionId: string, maxDistance?: number | null): Promise<PerceptualDuplicateGroup[]>;
  repairPhotoWithReference(sessionId: string, entryId: string, referencePath: string, outPath: string): Promise<RepairResult>;
  analyzeChkFiles(deviceId: string, partitionId?: string | null): Promise<RecoveredChkEntry[]>;
  inspectNestedImage(sessionId: string, entryId: string): Promise<DeviceInfo | NestedImageInfo>;
  unlockCoreStorage(volumeId: string, passphrase?: string | null, recoveryKey?: string | null): Promise<DeviceInfo>;
  unlockWdBridge(deviceId: string, password?: string | null): Promise<DeviceInfo>;

  // Helper file pickers (native dialogs in Tauri, simulated paths in mock)
  pickReferencePhoto(dialogTitle: string): Promise<string | null>;
  pickReferenceVideo(dialogTitle: string): Promise<string | null>;
  pickSaveFile(dialogTitle: string, defaultName: string, extensions: string[]): Promise<string | null>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export const isTauri = (): boolean => typeof window !== "undefined" && window.__TAURI_INTERNALS__ !== undefined;

/* ------------------------------------------------------------------------- */
/* Tauri implementation                                                       */
/* ------------------------------------------------------------------------- */

interface RawHexBlock extends Omit<HexBlock, "bytes"> {
  bytes: number[];
}

async function createTauriBridge(): Promise<BibBridge> {
  const [{ invoke, convertFileSrc }, { listen }, dialog] = await Promise.all([
    import("@tauri-apps/api/core"),
    import("@tauri-apps/api/event"),
    import("@tauri-apps/plugin-dialog"),
  ]);

  const call = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
    try {
      return await invoke<T>(cmd, args);
    } catch (err) {
      // Rust returns `{ code, message }` (see BridgeError in src-tauri/src/error.rs).
      if (err && typeof err === "object" && "code" in err && "message" in err) {
        const e = err as { code: string; message: string };
        throw new BridgeError(e.code, e.message);
      }
      throw new BridgeError("ipc", String(err));
    }
  };

  /** Media served by the `bib-preview` protocol gets a platform-correct URL. */
  const previewUrl = (u: string | null) => (u && u.startsWith("bib-preview:") ? convertFileSrc(u.slice("bib-preview:".length), "bib-preview") : u);

  return {
    mode: "tauri",
    listDevices: () => call("list_devices"),
    unlockVolume: (req) => call("unlock_volume", { req }),
    async openDiskImage(path) {
      const chosen =
        path ??
        (await dialog.open({
          title: "Open disk image",
          multiple: false,
          directory: false,
          filters: [
            {
              name: "Disk images",
              extensions: [
                "img",
                "dd",
                "raw",
                "dmg",
                "sparseimage",
                "sparsebundle",
                "iso",
                "cue",
                "ccd",
                "nrg",
                "bin",
                "e01",
                "E01",
                "aff4",
                "qcow2",
                "vhd",
                "vhdx",
                "vmdk",
                "vdi",
                "001",
                "hc",
                "tc",
              ],
            },
            { name: "All files", extensions: ["*"] },
          ],
        }));
      if (!chosen) return null;
      return call<DeviceInfo>("open_disk_image", { path: chosen });
    },
    async openSparseBundle(dialogTitle) {
      const chosen = await dialog.open({ title: dialogTitle, multiple: false, directory: true });
      if (!chosen) return null;
      return call<DeviceInfo>("open_disk_image", { path: chosen });
    },
    openFullDiskAccessSettings: () => call("open_full_disk_access_settings"),
    startScan: (req) => call("start_scan", { req }),
    pauseScan: (sessionId) => call("pause_scan", { sessionId }),
    resumeScan: (sessionId) => call("resume_scan", { sessionId }),
    cancelScan: (sessionId) => call("cancel_scan", { sessionId }),
    closeSession: (sessionId) => call("close_session", { sessionId }),
    async saveSession(sessionId) {
      const path = await dialog.save({
        title: "Save scan session",
        defaultPath: "BringItBack scan.bibscan",
        filters: [{ name: "BringItBack scan", extensions: ["bibscan"] }],
      });
      if (!path) return null;
      await call("save_session", { sessionId, path });
      return path;
    },
    async loadSession(path) {
      const chosen =
        path ??
        (await dialog.open({
          title: "Load saved scan",
          multiple: false,
          filters: [{ name: "BringItBack scan", extensions: ["bibscan"] }],
        }));
      if (!chosen) return null;
      return call<ScanSession>("load_session", { path: chosen });
    },
    getEntries: (sessionId) => call("get_entries", { sessionId }),
    getEntriesPage: (sessionId, afterId, limit) => call("get_entries_page", { sessionId, afterId, limit }),
    queryViewport: (sessionId, req) => call("query_viewport", { sessionId, req }),
    queryViewportIds: (sessionId, req) => call("query_viewport_ids", { sessionId, req }),
    queryViewportGroups: (sessionId, req, by) => call("query_viewport_groups", { sessionId, req, by }),
    queryViewportTimeline: (sessionId, req) => call("query_viewport_timeline", { sessionId, req }),
    getViewSummary: (sessionId) => call("get_view_summary", { sessionId }),
    setCheckpoint: (sessionId, xid) => call("set_checkpoint", { sessionId, xid }),
    async onScanEvent(sessionId, cb) {
      return listen<ScanEvent>(`bib://scan/${sessionId}`, (e) => cb(e.payload));
    },
    getEntry: (sessionId, entryId) => call("get_entry", { sessionId, entryId }),
    openPreviewWindow: (sessionId, entryId, title) => call("open_preview_window", { sessionId, entryId, title }),
    async getPreview(sessionId, entryId) {
      const p = await call<PreviewPayload>("get_preview", { sessionId, entryId });
      if (p.kind === "image" || p.kind === "pdf") return { ...p, url: previewUrl(p.url) ?? p.url };
      if (p.kind === "video") return { ...p, url: previewUrl(p.url), posterUrl: previewUrl(p.posterUrl) ?? p.posterUrl };
      if (p.kind === "audio") return { ...p, url: previewUrl(p.url) };
      return p;
    },
    // Thumbnails are streamed straight from the engine over the custom protocol, no IPC round trip.
    thumbnailUrl: async (sessionId, entryId, size) =>
      convertFileSrc(`thumb/${encodeURIComponent(sessionId)}/${encodeURIComponent(entryId)}?size=${size}`, "bib-preview"),
    videoThumbMediaUrl: (sessionId, entryId) =>
      convertFileSrc(`thumb-media/${encodeURIComponent(sessionId)}/${encodeURIComponent(entryId)}`, "bib-preview"),
    getHistory: (sessionId, entryId) => call("get_history", { sessionId, entryId }),
    getExtents: (sessionId, entryId) => call("get_extents", { sessionId, entryId }),
    async readHex(sessionId, entryId, offset, length) {
      const raw = await call<RawHexBlock>("read_hex", { sessionId, entryId, offset, length });
      return { ...raw, bytes: Uint8Array.from(raw.bytes) };
    },
    async pickDestination() {
      const path = await dialog.open({ title: "Choose where to save recovered files", directory: true, multiple: false });
      if (!path) return null;
      return call<DestinationInfo>("describe_path", { path });
    },
    checkDestination: (path, sessionId) => call("check_destination", { path, sessionId }),
    startRecovery: (plan) => call("start_recovery", { plan }),
    async onRecoveryProgress(jobId, cb) {
      return listen<RecoveryProgress>(`bib://recovery/${jobId}`, (e) => cb(e.payload));
    },
    revealPath: (path) => call("reveal_path", { path }),
    async pickImageDestination(suggestedName) {
      const path = await dialog.save({
        title: "Save disk image",
        defaultPath: suggestedName,
        filters: [{ name: "Disk image", extensions: ["img", "iso", "dmg"] }],
      });
      if (!path) return null;
      return call<DestinationInfo>("describe_path", { path });
    },
    checkImageDestination: (path, deviceId, mapfilePath) => call("check_image_destination", { path, deviceId, mapfilePath: mapfilePath ?? null }),
    createDiskImage: (req) => call("create_disk_image", { req }),
    async onImagingProgress(jobId, cb) {
      return listen<ImagingProgress>(`bib://imaging/${jobId}`, (e) => cb(e.payload));
    },

    startPartitionScan: (deviceId, deep) => call("start_partition_scan", { deviceId, deep }),
    async onPartitionScanProgress(jobId, cb) {
      return listen<PartitionScanProgress>(`bib://partscan/${jobId}`, (e) => cb(e.payload));
    },
    addRecoveredPartition: (deviceId, offset, length, label, fsHint) =>
      call("add_recovered_partition", { deviceId, offset, length, label: label ?? null, fsHint: fsHint ?? null }),
    removeRecoveredPartition: (partitionId) => call("remove_recovered_partition", { partitionId }),

    probeRaidMembers: (deviceIds) => call("probe_raid_members", { deviceIds }),
    assembleVirtualArray: (req) => call("assemble_virtual_array", { req }),
    removeVirtualDevice: (deviceId) => call("remove_virtual_device", { deviceId }),

    startRawSearch: (req) => call("start_raw_search", { req }),
    async onRawSearchProgress(jobId, cb) {
      return listen<RawSearchProgress>(`bib://search/${jobId}`, (e) => cb(e.payload));
    },

    startVideoReassembly: (req) => call("start_video_reassembly", { req }),
    async onVideoRebuildProgress(jobId, cb) {
      return listen<VideoRebuildProgress>(`bib://videorebuild/${jobId}`, (e) => cb(e.payload));
    },
    async exportReassembledVideo(jobId, clipId, destPath) {
      const dest = destPath ?? (await dialog.open({ title: "Choose where to save the video", directory: true, multiple: false }));
      if (!dest) return null;
      return call<ExportedClipInfo>("export_reassembled_video", { jobId, clipId, destPath: dest });
    },

    getCustomRules: () => call("get_custom_rules"),
    saveCustomRules: (toml) => call("save_custom_rules", { toml }),

    listRecentSessions: () => call("list_recent_sessions"),
    removeRecentSession: (path, deleteFile) => call("remove_recent_session", { path, deleteFile: deleteFile ?? false }),

    getRecoveredIds: (sessionId) => call("get_recovered_ids", { sessionId }),
    listJobs: (kind) => call("list_jobs", { kind: kind ?? null }),
    cancelJob: (jobId) => call("cancel_job", { jobId }),
    startDuplicateScan: (sessionId) => call("start_duplicate_scan", { sessionId }),
    async onDuplicateScanProgress(jobId, cb) {
      return listen<DuplicateScanProgress>(`bib://dedup/${jobId}`, (e) => cb(e.payload));
    },

    mountSession: (sessionId, mountpoint, allowOther) =>
      call("mount_session", { sessionId, mountpoint: mountpoint ?? null, allowOther: allowOther ?? false }),
    unmountSession: (sessionId) => call("unmount_session", { sessionId }),
    getMountStatus: (sessionId) => call("get_mount_status", { sessionId }),
    async pickMountFolder(dialogTitle) {
      const path = await dialog.open({ title: dialogTitle, directory: true, multiple: false });
      return path || null;
    },

    async pickBackupFolder(dialogTitle) {
      const path = await dialog.open({ title: dialogTitle, directory: true, multiple: false });
      return path || null;
    },
    startBackupDiff: (sessionId, backupDir) => call("start_backup_diff", { sessionId, backupDir }),
    async onBackupDiff(jobId, cb) {
      return listen<BackupDiffProgress>(`bib://backup-diff/${jobId}`, (e) => cb(e.payload));
    },

    async pickReportDestination(dialogTitle, defaultName) {
      const path = await dialog.save({
        title: dialogTitle,
        defaultPath: defaultName,
        filters: [{ name: "HTML", extensions: ["html"] }],
      });
      return path || null;
    },
    exportHealthReport: (sessionId, destination, includeSmart) =>
      call("export_health_report", { sessionId, destination, includeSmart: includeSmart ?? false }),

    checkForUpdates: () => call("check_for_updates"),
    checkNativeUpdate: () => call("check_native_update"),
    installNativeUpdate: () => call("install_native_update"),
    openExternalUrl: (url) => call("open_external_url", { url }),
    async exportDiagnostics(path) {
      const dest =
        path ??
        (await dialog.save({
          title: "Save diagnostics report",
          defaultPath: "BringItBack diagnostics.json",
          filters: [{ name: "JSON", extensions: ["json"] }],
        }));
      if (!dest) return null;
      await call("export_diagnostics", { path: dest });
      return dest;
    },

    runPrescanTriage: (deviceId, partitionId) =>
      call("run_prescan_triage", { deviceId, partitionId: partitionId ?? null }),
    detectRaidParameters: (deviceIds, maxResults) =>
      call("detect_raid_parameters", { deviceIds, maxResults: maxResults ?? null }),
    getEntryMapfileHealth: (sessionId, entryId, mapfilePath) =>
      call("get_entry_mapfile_health", { sessionId, entryId, mapfilePath: mapfilePath ?? null }),
    exportEntryDomainMap: (sessionId, entryIds, outPath, badOnly, mapfilePath) =>
      call("export_entry_domain_map", {
        sessionId,
        entryIds,
        outPath,
        badOnly: badOnly ?? false,
        mapfilePath: mapfilePath ?? null,
      }),
    retryEntryBadSectors: (req) =>
      call("retry_entry_bad_sectors", {
        sessionId: req.sessionId,
        entryIds: req.entryIds,
        sourceDeviceId: req.sourceDeviceId,
        destImagePath: req.destImagePath,
        mapfilePath: req.mapfilePath ?? null,
        maxRetries: req.maxRetries ?? null,
      }),
    diffCheckpoints: (sessionId, baselineHistoryId, targetHistoryId) =>
      call("diff_checkpoints", {
        sessionId,
        baselineHistoryId: baselineHistoryId ?? null,
        targetHistoryId: targetHistoryId ?? null,
      }),
    findPerceptualDuplicates: (sessionId, maxDistance) =>
      call("find_perceptual_duplicates", { sessionId, maxDistance: maxDistance ?? null }),
    repairPhotoWithReference: (sessionId, entryId, referencePath, outPath) =>
      call("repair_photo_with_reference", { sessionId, entryId, referencePath, outPath }),
    analyzeChkFiles: (deviceId, partitionId) =>
      call("analyze_chk_files", { deviceId, partitionId: partitionId ?? null }),
    inspectNestedImage: (sessionId, entryId) =>
      call("inspect_nested_image", { sessionId, entryId }),
    unlockCoreStorage: (volumeId, passphrase, recoveryKey) =>
      call("unlock_corestorage", {
        volumeId,
        passphrase: passphrase ?? null,
        recoveryKey: recoveryKey ?? null,
      }),
    unlockWdBridge: (deviceId, password) =>
      call("unlock_wd_bridge", { deviceId, password: password ?? null }),

    async pickReferencePhoto(dialogTitle) {
      const chosen = await dialog.open({
        title: dialogTitle,
        multiple: false,
        directory: false,
        filters: [{ name: "Photos", extensions: ["jpg", "JPG", "jpeg", "JPEG", "heic", "HEIC"] }],
      });
      return typeof chosen === "string" ? chosen : null;
    },
    async pickReferenceVideo(dialogTitle) {
      const chosen = await dialog.open({
        title: dialogTitle,
        multiple: false,
        directory: false,
        filters: [{ name: "Videos", extensions: ["mp4", "MP4", "mov", "MOV", "m4v", "M4V", "insv", "INSV"] }],
      });
      return typeof chosen === "string" ? chosen : null;
    },
    async pickSaveFile(dialogTitle, defaultName, extensions) {
      const chosen = await dialog.save({
        title: dialogTitle,
        defaultPath: defaultName,
        filters: extensions.length ? [{ name: extensions[0]!.toUpperCase(), extensions }] : undefined,
      });
      return chosen || null;
    },
  };
}

/* ------------------------------------------------------------------------- */

let bridgePromise: Promise<BibBridge> | null = null;
let resolved: BibBridge | null = null;

/** Resolves the bridge once (Tauri when available, otherwise the mock backend). */
export function loadBridge(): Promise<BibBridge> {
  bridgePromise ??= (isTauri() ? createTauriBridge() : import("./mock/backend").then((m) => m.createMockBridge()))
    .then((b) => {
      resolved = b;
      return b;
    })
    .catch((err) => {
      bridgePromise = null;
      throw err;
    });
  return bridgePromise;
}

/** Synchronous accessor for code that runs after `loadBridge()` has resolved (the app gates rendering on it). */
export function bridge(): BibBridge {
  if (!resolved) throw new BridgeError("notReady", "Bridge used before loadBridge() resolved");
  return resolved;
}
