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
  DestinationCheck,
  DestinationInfo,
  DeviceInfo,
  EntriesPage,
  ExtentRun,
  FsEntry,
  HexBlock,
  HistoryPoint,
  ImagingProgress,
  ImagingRequest,
  PreviewPayload,
  RecoveryPlan,
  RecoveryProgress,
  ScanEvent,
  ScanMode,
  ScanSession,
  UnlockRequest,
  Unsubscribe,
} from "./types";
import { BridgeError } from "./types";

export type * from "./types";
export { BridgeError } from "./types";

export interface StartScanRequest {
  deviceId: string;
  /** null scans the whole device (raw carve across partitions). */
  partitionId: string | null;
  mode: ScanMode;
}

export interface BibBridge {
  readonly mode: "tauri" | "mock";

  // Sources
  listDevices(): Promise<DeviceInfo[]>;
  unlockVolume(req: UnlockRequest): Promise<DeviceInfo[]>;
  /** Opens a disk image. With no path, shows the native file picker. Resolves null when cancelled. */
  openDiskImage(path?: string): Promise<DeviceInfo | null>;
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
  /** Switches the visible tree to an older APFS checkpoint / snapshot (null = latest). */
  setCheckpoint(sessionId: string, xid: number | null): Promise<ScanSession>;
  onScanEvent(sessionId: string, cb: (e: ScanEvent) => void): Promise<Unsubscribe>;

  // Inspection
  getEntry(sessionId: string, entryId: string): Promise<FsEntry>;
  openPreviewWindow(sessionId: string, entryId: string, title: string): Promise<void>;
  getPreview(sessionId: string, entryId: string): Promise<PreviewPayload>;
  /** Small image for grid view (photos and video posters); null when the file has no visual thumbnail. */
  thumbnailUrl(sessionId: string, entryId: string, size: number): Promise<string | null>;
  getHistory(sessionId: string, entryId: string): Promise<HistoryPoint[]>;
  getExtents(sessionId: string, entryId: string): Promise<ExtentRun[]>;
  readHex(sessionId: string, entryId: string, offset: number, length: number): Promise<HexBlock>;

  // Recovery
  pickDestination(): Promise<DestinationInfo | null>;
  /** Mock mode offers a fixed list of destinations; Tauri mode returns []. */
  suggestedDestinations(): Promise<DestinationInfo[]>;
  checkDestination(path: string, sessionId: string): Promise<DestinationCheck>;
  startRecovery(plan: RecoveryPlan): Promise<string>;
  cancelRecovery(jobId: string): Promise<void>;
  onRecoveryProgress(jobId: string, cb: (p: RecoveryProgress) => void): Promise<Unsubscribe>;
  revealPath(path: string): Promise<void>;

  // Imaging
  pickImageDestination(suggestedName: string): Promise<DestinationInfo | null>;
  checkImageDestination(path: string, deviceId: string): Promise<DestinationCheck>;
  createDiskImage(req: ImagingRequest): Promise<string>;
  cancelImaging(jobId: string): Promise<void>;
  onImagingProgress(jobId: string, cb: (p: ImagingProgress) => void): Promise<Unsubscribe>;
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
          filters: [{ name: "Disk images", extensions: ["img", "dd", "raw", "dmg", "iso", "bin", "e01"] }],
        }));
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
    suggestedDestinations: async () => [],
    checkDestination: (path, sessionId) => call("check_destination", { path, sessionId }),
    startRecovery: (plan) => call("start_recovery", { plan }),
    cancelRecovery: (jobId) => call("cancel_recovery", { jobId }),
    async onRecoveryProgress(jobId, cb) {
      return listen<RecoveryProgress>(`bib://recovery/${jobId}`, (e) => cb(e.payload));
    },
    revealPath: (path) => call("reveal_path", { path }),
    async pickImageDestination(suggestedName) {
      const path = await dialog.save({
        title: "Save disk image",
        defaultPath: suggestedName,
        filters: [{ name: "Disk image", extensions: ["img", "dmg"] }],
      });
      if (!path) return null;
      return call<DestinationInfo>("describe_path", { path });
    },
    checkImageDestination: (path, deviceId) => call("check_image_destination", { path, deviceId }),
    createDiskImage: (req) => call("create_disk_image", { req }),
    cancelImaging: (jobId) => call("cancel_imaging", { jobId }),
    async onImagingProgress(jobId, cb) {
      return listen<ImagingProgress>(`bib://imaging/${jobId}`, (e) => cb(e.payload));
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
