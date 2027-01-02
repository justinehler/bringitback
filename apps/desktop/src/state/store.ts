import { create } from "zustand";
import {
  bridge,
  BridgeError,
  type BackupDiffProgress,
  type CheckpointDiff,
  type DeviceInfo,
  type DuplicateGroupInfo,
  type DuplicateScanProgress,
  type FsEntry,
  type PerceptualDuplicateGroup,
  type ScanEvent,
  type ScanMode,
  type ScanSession,
  type Unsubscribe,
  type UpdateCheckResult,
  type ViewportRequest,
} from "@/api/bridge";
import { applyLanguagePref, readLanguagePref, type LanguagePref } from "@/i18n";
import { clearVideoThumbCache } from "@/lib/videoThumb";
import {
  collectViewportRows,
  fileMetaOf,
  filesOfRows,
  listingFiles,
  loadExtCounts,
  loadFolders,
  loadFolderTotals,
  loadViewCounts,
  rangeFiles,
  requestKey,
  VIEWPORT_PAGING_THRESHOLD,
  viewportRequestFor,
  wantsPaging,
  type FileMeta,
} from "./viewport";

export type ThemePref = "system" | "light" | "dark";
export type ListingFreezeMode = "live" | "auto" | "manual";

export type SmartView =
  | { kind: "all" }
  | { kind: "deleted" }
  | { kind: "category"; category: "photo" | "video" | "document" | "audio" | "archive" }
  | { kind: "carved"; category: "photo" | "video" | "document" | "archive" | "audio" | null }
  | { kind: "checkpoints" }
  | { kind: "lost" };

export type SortKey = "name" | "health" | "size" | "modified" | "source";

export type DateRangeFilter = "all" | "24h" | "7d" | "30d" | "1y";
export type SizeFilter = "all" | "lt1m" | "gt1m" | "gt10m" | "gt50m" | "gt100m" | "gt1g";
/** File-type narrowing used by presets ("docs" covers documents, text, code and archives). */
export type TypeFilter = "all" | "photo" | "video" | "audio" | "docs";
/** Which timestamp the date filter compares: last modified, or when the file was deleted. */
export type DateBasis = "modified" | "deleted";

export interface Filters {
  deletedOnly: boolean;
  hideOverwritten: boolean;
  dateRange: DateRangeFilter;
  dateBasis: DateBasis;
  sizeRange: SizeFilter;
  typeFilter: TypeFilter;
  ext: string;
  text: string;
  /** Hide noisy OS and developer cache paths (.Spotlight-V100, .DS_Store, node_modules, Caches…). Off by default. */
  hideSystemFiles: boolean;
  /** Timeline range start (ISO date or timestamp, inclusive). Null = no lower bound. Off by default. */
  dateFrom: string | null;
  /** Timeline range end (ISO date or timestamp, inclusive). Null = no upper bound. Off by default. */
  dateTo: string | null;
  /** Show only these entry ids (Backup Diff "missing from backup"). Null = off (the default). */
  onlyEntryIds: string[] | null;
}

/** A named set of filter criteria. Built-in presets ship with the app; custom ones live in localStorage. */
export interface FilterPreset {
  id: string;
  name: string;
  description?: string;
  builtin?: boolean;
  /** Criteria applied on top of the defaults when the preset is chosen. */
  filters: Partial<Filters>;
}

export type WorkspaceTool = "raw-search" | "video-rebuild" | "custom-rules" | "duplicates" | "backup-diff" | "mount";

export interface ToastAction {
  label: string;
  run: () => void;
}

export interface Toast {
  id: number;
  tone: "neutral" | "success" | "error";
  text: string;
  action?: ToastAction;
}

export type DetailTab = "preview" | "inspector";

export interface EntryMeta {
  nameKey: string;
  modMs: number;
  ext: string;
}

export interface ViewCounts {
  all: number;
  deleted: number;
  byCategory: Record<"photo" | "video" | "document" | "audio" | "archive", number>;
  carved: number;
  carvedBy: Record<"photo" | "video" | "document" | "archive" | "audio", number>;
  checkpoints: number;
  lost: number;
}

export interface FullDiskAccessPrompt {
  message: string;
  retry: (() => void) | null;
}

export interface SmartPreflightPrompt {
  device: DeviceInfo;
  onProceed: () => void;
}

/** True when a physical drive reports hardware wear/failure that warrants imaging before deep reads. */
export function hasSmartRisk(d: DeviceInfo | undefined): boolean {
  if (!d || d.media === "image" || d.media === "optical" || d.virtualInfo) return false;
  const s = d.smart;
  return (!!s && (s.status === "warning" || s.status === "failing" || s.recommendImageFirst)) || d.advisories.some((a) => a.code === "smartWarning");
}

function emptyCounts(): ViewCounts {
  return {
    all: 0,
    deleted: 0,
    byCategory: { photo: 0, video: 0, document: 0, audio: 0, archive: 0 },
    carved: 0,
    carvedBy: { photo: 0, video: 0, document: 0, archive: 0, audio: 0 },
    checkpoints: 0,
    lost: 0,
  };
}

function extOf(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx > 0 && idx < name.length - 1 ? name.slice(idx + 1).toLowerCase() : "";
}

function applyCountsDelta(c: ViewCounts, extCounts: Map<string, number>, e: FsEntry, ext: string, delta: 1 | -1) {
  if (e.kind !== "file") return;
  c.all += delta;
  if (e.deleted) c.deleted += delta;
  const cat = e.category === "text" || e.category === "code" ? "document" : e.category;
  if (cat in c.byCategory) c.byCategory[cat as keyof ViewCounts["byCategory"]] += delta;
  if (e.source.tier === "carved") {
    c.carved += delta;
    const k = e.category === "text" ? "document" : e.category;
    if (k in c.carvedBy) c.carvedBy[k as keyof ViewCounts["carvedBy"]] += delta;
  }
  if (e.source.tier === "checkpoint" || e.source.tier === "snapshot") c.checkpoints += delta;
  if (e.source.tier === "orphan") c.lost += delta;
  if (ext) {
    const next = (extCounts.get(ext) ?? 0) + delta;
    if (next <= 0) extCounts.delete(ext);
    else extCounts.set(ext, next);
  }
}

interface State {
  mode: "tauri" | "mock";
  theme: ThemePref;
  language: LanguagePref;
  autoCheckUpdates: boolean;
  availableUpdate: UpdateCheckResult | null;
  screen: "home" | "workspace";

  devices: DeviceInfo[];
  devicesLoading: boolean;
  devicesError: string | null;
  /** Non-null while a startScan IPC call is in flight (prevents accidental double-scans). */
  startingScanTarget: string | null;

  session: ScanSession | null;
  /** Mutable indexes; `rev` bumps whenever they change. */
  entries: Map<string, FsEntry>;
  children: Map<string | null, string[]>;
  /** Monotonic per-parent version bumped whenever a folder's direct child list changes. */
  childrenVersion: Map<string | null, number>;
  /** Folder-only child ids per parent (so incoming files never trigger Sidebar re-sorts). */
  folderChildren: Map<string | null, string[]>;
  /** Monotonic per-parent version bumped ONLY when a subfolder is added/moved. */
  folderChildrenVersion: Map<string | null, number>;
  entryMeta: Map<string, EntryMeta>;
  viewCounts: ViewCounts;
  extCounts: Map<string, number>;
  folderTotals: Map<string, number>;
  folderBytes: Map<string, number>;
  folderDeletedTotals: Map<string, number>;
  rev: number;
  /** Bumped only when existing entries are mutated/reparented or indexes reset (not pure appends). */
  entryMutationRev: number;
  /** True while a `reset` re-pull is staging replacement rows off to the side before atomic swap. */
  refreshingListing: boolean;
  switchingCheckpoint: boolean;
  /** Mid-scan listing freeze mode: live updates, auto-frozen on interaction, or manually paused. */
  listingFreeze: ListingFreezeMode;
  /** Bumped on explicit Refresh while frozen so the snapshot updates without resuming live mode. */
  listingRefreshSeq: number;

  view: SmartView | null;
  folderId: string | null;
  filters: Filters;
  sort: { key: SortKey; dir: 1 | -1 };
  layout: "list" | "grid";
  focusedId: string | null;
  selection: Set<string>;
  detailOpen: boolean;
  detailTab: DetailTab;
  inspectorEnabled: boolean;
  advancedOpen: boolean;

  unlockPartitionId: string | null;
  recoveryOpen: boolean;
  /** Files for the open recovery dialog; null = the current selection. */
  recoveryIds: string[] | null;
  imagerOpen: boolean;
  imagerDeviceId: string | null;
  paletteOpen: boolean;
  fullDiskAccessPrompt: FullDiskAccessPrompt | null;
  smartPrompt: SmartPreflightPrompt | null;
  toasts: Toast[];

  /** Saved custom filter presets (persisted under `bib.filterPresets`). */
  filterPresets: FilterPreset[];
  /** Entry ids of the open scan that were already recovered (this run or earlier). */
  recoveredIds: Set<string>;

  duplicateGroups: DuplicateGroupInfo[];
  duplicateScanning: boolean;
  duplicateProgress: { done: number; total: number } | null;
  /** Hide extra identical copies, keeping the best one. Off until the user turns it on. */
  foldDuplicates: boolean;
  /** Visually similar near-duplicate photo groups (perceptual hash). */
  perceptualGroups: PerceptualDuplicateGroup[];
  perceptualScanning: boolean;
  /** Hide visually near-duplicate photo copies. Off by default. */
  foldPerceptualDuplicates: boolean;
  /** Automatically name carved files from embedded EXIF/ID3/document metadata. Off by default. */
  autoNameCarved: boolean;
  /** Checkpoint/snapshot diff mode ("Only changes" pill in CheckpointBar). Off by default. */
  checkpointDiffOnly: boolean;
  checkpointDiffLoading: boolean;
  checkpointDiff: CheckpointDiff | null;
  /** Tracks which feature owns `filters.onlyEntryIds` so pills stay contextual. */
  onlyEntryIdsSource: "backupDiff" | "checkpointDiff" | null;

  rawSearchOpen: boolean;
  videoRebuildOpen: boolean;
  customRulesOpen: boolean;
  backupDiffOpen: boolean;
  mountOpen: boolean;
  /** Latest progress of the open scan's backup comparison (kept when the dialog closes). */
  backupDiff: BackupDiffProgress | null;
  /** A comparison is being started (before its first progress event). */
  backupDiffStarting: boolean;

  /**
   * The open scan is browsed page by page from its database (finished and too large to hold in
   * memory): `entries` then holds only its folders, and counts come from the database.
   */
  paged: boolean;
  /** Bumped whenever paged data reloads (checkpoint switch, updated entries): cached pages are dropped. */
  pagedSeq: number;
  /** Paged mode: what is known of selected (or about-to-be-recovered) files, which `entries` doesn't hold. Mutable, like `entries`. */
  fileMeta: Map<string, FileMeta>;
  /** The focused row as last shown (paged mode keeps files out of `entries`). */
  focusedEntry: FsEntry | null;
  /** The selection Select All produced, and for which listing (paged mode). */
  selectAll: { key: string; selection: Set<string> } | null;
  /** Paged mode: a selection is being gathered from the database. */
  selecting: boolean;
}

interface Actions {
  init(mode: "tauri" | "mock"): void;
  setTheme(t: ThemePref): void;
  setLanguage(l: LanguagePref): Promise<void>;
  setAutoCheckUpdates(v: boolean): void;
  setAvailableUpdate(u: UpdateCheckResult | null): void;
  runPassiveUpdateCheck(): Promise<void>;
  refreshDevices(): Promise<void>;
  setDevices(d: DeviceInfo[]): void;
  startScan(deviceId: string, partitionId: string | null, mode: ScanMode): Promise<void>;
  openSession(s: ScanSession): Promise<void>;
  closeSession(): Promise<void>;
  setCheckpoint(xid: number | null): Promise<void>;
  setView(v: SmartView): void;
  openFolder(id: string | null): void;
  autoFreezeListing(): void;
  pauseListing(): void;
  resumeListing(): void;
  refreshFrozenListing(): void;
  refreshListing(): Promise<void>;
  setFilters(f: Partial<Filters>): void;
  setSort(k: SortKey): void;
  setLayout(l: "list" | "grid"): void;
  /** Focuses a row; `entry` is the row as shown (paged mode). */
  focus(id: string | null, entry?: FsEntry): void;
  toggleSelect(ids: string[], on: boolean): void;
  /** Selects or deselects files known by their metadata (paged mode). */
  selectFiles(files: FileMeta[], on: boolean): void;
  /** Paged mode: (de)selects every file below these folders that `base` keeps (null: every file). */
  selectFolders(folderIds: string[], on: boolean, base: ViewportRequest | null): Promise<void>;
  /** Paged mode: (de)selects every file the listing of `req` stands for (Select All). */
  selectListing(req: ViewportRequest, on: boolean): Promise<void>;
  /** Paged mode: selects the files rows `from`…`to` of the listing of `req` stand for (Shift-click). */
  selectListingRange(req: ViewportRequest, from: number, to: number): Promise<void>;
  clearSelection(): void;
  setDetailOpen(v: boolean): void;
  setDetailTab(t: DetailTab): void;
  toggleInspector(): void;
  setAdvancedOpen(v: boolean): void;
  openUnlock(pid: string | null): void;
  setRecoveryOpen(v: boolean, ids?: string[]): void;
  setImagerOpen(v: boolean, deviceId?: string): void;
  setPaletteOpen(v: boolean): void;
  handleActionError(err: unknown, retry?: () => void): void;
  dismissFullDiskAccessPrompt(): void;
  requestSmartGuard(deviceId: string | null | undefined, onProceed: () => void): void;
  dismissSmartPrompt(): void;
  proceedSmartPrompt(): void;
  toast(text: string, tone?: Toast["tone"], action?: ToastAction): void;
  dismissToast(id: number): void;

  applyFilterPreset(p: FilterPreset): void;
  saveFilterPreset(name: string): FilterPreset | null;
  deleteFilterPreset(id: string): void;
  markRecovered(ids: string[]): void;
  runDuplicateScan(): Promise<void>;
  cancelDuplicateScan(): void;
  setFoldDuplicates(v: boolean): void;
  runPerceptualDuplicateScan(): Promise<void>;
  setFoldPerceptualDuplicates(v: boolean): void;
  setAutoNameCarved(v: boolean): void;
  toggleCheckpointDiffOnly(): Promise<void>;
  setRawSearchOpen(v: boolean): void;
  setVideoRebuildOpen(v: boolean): void;
  setCustomRulesOpen(v: boolean): void;
  setBackupDiffOpen(v: boolean): void;
  setMountOpen(v: boolean): void;
  startBackupDiff(backupDir: string): Promise<void>;
  cancelBackupDiff(): void;
  clearBackupDiff(): void;
  /** Narrows the listing to the files a finished backup comparison found missing. */
  filterToBackupMissing(): void;
  openTool(tool: WorkspaceTool): void;
}

export const DEFAULT_FILTERS: Filters = {
  deletedOnly: false,
  hideOverwritten: false,
  dateRange: "all",
  dateBasis: "modified",
  sizeRange: "all",
  typeFilter: "all",
  ext: "all",
  text: "",
  hideSystemFiles: false,
  dateFrom: null,
  dateTo: null,
  onlyEntryIds: null,
};

function hasActiveFilters(f: Filters): boolean {
  return (
    f.deletedOnly ||
    f.hideOverwritten ||
    f.hideSystemFiles ||
    f.dateFrom !== null ||
    f.dateTo !== null ||
    f.onlyEntryIds !== null ||
    f.dateRange !== "all" ||
    f.sizeRange !== "all" ||
    f.typeFilter !== "all" ||
    f.ext !== "all" ||
    f.text.trim() !== ""
  );
}

/** The top-level orphan folder ("Lost folders"), like `roots(entries, children).lost`. */
export function lostFolderId(entries: Map<string, FsEntry>, children: Map<string | null, string[]>): string | null {
  for (const id of children.get(null) ?? []) {
    const e = entries.get(id);
    if (e && e.kind === "folder" && e.source.tier === "orphan") return id;
  }
  return null;
}

/** Non-primary perceptual duplicate ids, sorted for deterministic request keys. */
export function perceptualExcludedIds(groups: PerceptualDuplicateGroup[]): string[] {
  if (groups.length === 0) return [];
  const hidden = new Set<string>();
  for (const g of groups) {
    for (const id of g.duplicateIds) {
      if (id !== g.primaryId) hidden.add(id);
    }
  }
  return [...hidden].sort();
}

/** The database query of the current listing (paged mode). */
export function pagedRequestOf(
  s: Pick<
    State,
    | "view"
    | "folderId"
    | "filters"
    | "sort"
    | "foldDuplicates"
    | "duplicateGroups"
    | "foldPerceptualDuplicates"
    | "perceptualGroups"
    | "entries"
    | "children"
  >,
  nowMs = Date.now(),
): ViewportRequest | null {
  const excludeIds =
    s.foldPerceptualDuplicates && s.perceptualGroups.length > 0 ? perceptualExcludedIds(s.perceptualGroups) : undefined;
  return viewportRequestFor({
    view: s.view,
    folderId: s.folderId,
    filters: s.filters,
    sort: s.sort,
    foldDuplicates: s.foldDuplicates && s.duplicateGroups.length > 0,
    excludeIds,
    nowMs,
  });
}

/** One-click presets. None is applied automatically. */
export const BUILTIN_PRESETS: FilterPreset[] = [
  { id: "builtin:deleted-photos", name: "Deleted photos", description: "Photos that were deleted", builtin: true, filters: { deletedOnly: true, typeFilter: "photo" } },
  {
    id: "builtin:recent-deleted",
    name: "Recently deleted (30 days)",
    description: "Anything deleted in the last month",
    builtin: true,
    filters: { deletedOnly: true, dateRange: "30d", dateBasis: "deleted" },
  },
  { id: "builtin:large-videos", name: "Large videos (> 50 MB)", description: "Big clips worth checking first", builtin: true, filters: { typeFilter: "video", sizeRange: "gt50m" } },
  { id: "builtin:docs-archives", name: "Documents & archives", description: "Docs, text, spreadsheets and zip files", builtin: true, filters: { typeFilter: "docs" } },
];

const PRESETS_KEY = "bib.filterPresets";
const DATE_RANGES: DateRangeFilter[] = ["all", "24h", "7d", "30d", "1y"];
const SIZE_RANGES: SizeFilter[] = ["all", "lt1m", "gt1m", "gt10m", "gt50m", "gt100m", "gt1g"];
const TYPE_FILTERS: TypeFilter[] = ["all", "photo", "video", "audio", "docs"];

/** Keeps only well-formed filter fields from untrusted (stored) JSON. */
function sanitizeFilters(raw: unknown): Partial<Filters> {
  if (!raw || typeof raw !== "object") return {};
  const r = raw as Record<string, unknown>;
  const out: Partial<Filters> = {};
  if (typeof r.deletedOnly === "boolean") out.deletedOnly = r.deletedOnly;
  if (typeof r.hideOverwritten === "boolean") out.hideOverwritten = r.hideOverwritten;
  if (typeof r.hideSystemFiles === "boolean") out.hideSystemFiles = r.hideSystemFiles;
  if (DATE_RANGES.includes(r.dateRange as DateRangeFilter)) out.dateRange = r.dateRange as DateRangeFilter;
  if (r.dateBasis === "modified" || r.dateBasis === "deleted") out.dateBasis = r.dateBasis;
  if (SIZE_RANGES.includes(r.sizeRange as SizeFilter)) out.sizeRange = r.sizeRange as SizeFilter;
  if (TYPE_FILTERS.includes(r.typeFilter as TypeFilter)) out.typeFilter = r.typeFilter as TypeFilter;
  if (typeof r.ext === "string" && r.ext.length <= 32) out.ext = r.ext;
  if (typeof r.text === "string" && r.text.length <= 256) out.text = r.text;
  return out;
}

const readPresets = (): FilterPreset[] => {
  try {
    const raw = localStorage.getItem(PRESETS_KEY);
    if (!raw) return [];
    const list: unknown = JSON.parse(raw);
    if (!Array.isArray(list)) return [];
    return list
      .filter((p): p is Record<string, unknown> => !!p && typeof p === "object" && typeof (p as { id?: unknown }).id === "string" && typeof (p as { name?: unknown }).name === "string")
      .slice(0, 50)
      .map((p) => ({ id: p.id as string, name: (p.name as string).slice(0, 80), filters: sanitizeFilters(p.filters) }));
  } catch {
    return [];
  }
};

const writePresets = (list: FilterPreset[]) => {
  try {
    localStorage.setItem(PRESETS_KEY, JSON.stringify(list.map(({ id, name, filters }) => ({ id, name, filters }))));
  } catch {
    /* storage unavailable: presets still work for this session */
  }
};

/** Filters a preset produces (everything else back to defaults; the system-files toggle and the backup-diff scope are kept). */
export function presetFilters(p: FilterPreset, current: Filters): Filters {
  return { ...DEFAULT_FILTERS, hideSystemFiles: current.hideSystemFiles, onlyEntryIds: current.onlyEntryIds, ...p.filters };
}

/** True when `f` is exactly what applying preset `p` would produce. */
export function presetMatches(p: FilterPreset, f: Filters): boolean {
  const want = presetFilters(p, f);
  return (Object.keys(want) as Array<keyof Filters>).every((k) => want[k] === f[k]);
}

const readTheme = (): ThemePref => {
  try {
    const t = localStorage.getItem("bib.theme");
    return t === "light" || t === "dark" || t === "system" ? t : "system";
  } catch {
    return "system";
  }
};

const AUTO_UPDATE_KEY = "bib.autoCheckUpdates";
const LAST_UPDATE_CHECK_KEY = "bib.lastUpdateCheckMs";
const AUTO_NAME_CARVED_KEY = "bib.autoNameCarved";
const UPDATE_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;

const readAutoNameCarved = (): boolean => {
  try {
    return localStorage.getItem(AUTO_NAME_CARVED_KEY) === "true";
  } catch {
    return false;
  }
};

const readAutoCheckUpdates = (): boolean => {
  try {
    return localStorage.getItem(AUTO_UPDATE_KEY) !== "false";
  } catch {
    return true;
  }
};

export function applyTheme(t: ThemePref) {
  const dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}

interface IndexBundle {
  entries: Map<string, FsEntry>;
  children: Map<string | null, string[]>;
  childIndex: Map<string, number>;
  childrenVersion: Map<string | null, number>;
  folderChildren: Map<string | null, string[]>;
  folderChildIndex: Map<string, number>;
  folderChildrenVersion: Map<string | null, number>;
  entryMeta: Map<string, EntryMeta>;
  viewCounts: ViewCounts;
  extCounts: Map<string, number>;
  folderTotals: Map<string, number>;
  folderBytes: Map<string, number>;
  folderDeletedTotals: Map<string, number>;
}

function createEmptyIndexBundle(): IndexBundle {
  return {
    entries: new Map(),
    children: new Map(),
    childIndex: new Map(),
    childrenVersion: new Map(),
    folderChildren: new Map(),
    folderChildIndex: new Map(),
    folderChildrenVersion: new Map(),
    entryMeta: new Map(),
    viewCounts: emptyCounts(),
    extCounts: new Map(),
    folderTotals: new Map(),
    folderBytes: new Map(),
    folderDeletedTotals: new Map(),
  };
}

function bumpChildVersion(childrenVersion: Map<string | null, number>, parentId: string | null) {
  childrenVersion.set(parentId, (childrenVersion.get(parentId) ?? 0) + 1);
}

/** O(1) child removal using swap-remove with per-entry position tracking. */
function removeChildO1(bundle: IndexBundle, parentId: string | null, entryId: string, isFolder: boolean) {
  const sibs = bundle.children.get(parentId);
  if (sibs) {
    let idx = bundle.childIndex.get(entryId);
    if (idx === undefined || sibs[idx] !== entryId) {
      idx = sibs.indexOf(entryId);
    }
    if (idx >= 0) {
      const lastId = sibs.pop()!;
      if (idx < sibs.length) {
        sibs[idx] = lastId;
        bundle.childIndex.set(lastId, idx);
      }
      bundle.childIndex.delete(entryId);
      bumpChildVersion(bundle.childrenVersion, parentId);
    }
  }
  if (isFolder) {
    const fsibs = bundle.folderChildren.get(parentId);
    if (fsibs) {
      let idx = bundle.folderChildIndex.get(entryId);
      if (idx === undefined || fsibs[idx] !== entryId) {
        idx = fsibs.indexOf(entryId);
      }
      if (idx >= 0) {
        const lastId = fsibs.pop()!;
        if (idx < fsibs.length) {
          fsibs[idx] = lastId;
          bundle.folderChildIndex.set(lastId, idx);
        }
        bundle.folderChildIndex.delete(entryId);
        bumpChildVersion(bundle.folderChildrenVersion, parentId);
      }
    }
  }
}

function appendChildO1(bundle: IndexBundle, parentId: string | null, entryId: string, isFolder: boolean) {
  let sibs = bundle.children.get(parentId);
  if (!sibs) {
    sibs = [];
    bundle.children.set(parentId, sibs);
  }
  bundle.childIndex.set(entryId, sibs.length);
  sibs.push(entryId);
  bumpChildVersion(bundle.childrenVersion, parentId);
  if (isFolder) {
    let fsibs = bundle.folderChildren.get(parentId);
    if (!fsibs) {
      fsibs = [];
      bundle.folderChildren.set(parentId, fsibs);
    }
    bundle.folderChildIndex.set(entryId, fsibs.length);
    fsibs.push(entryId);
    bumpChildVersion(bundle.folderChildrenVersion, parentId);
  }
}

function rebuildFolderTotalsOn(bundle: Pick<IndexBundle, "entries" | "folderTotals" | "folderBytes" | "folderDeletedTotals">) {
  const { entries, folderTotals, folderBytes, folderDeletedTotals } = bundle;
  folderTotals.clear();
  folderBytes.clear();
  folderDeletedTotals.clear();
  for (const e of entries.values()) {
    if (e.kind !== "file") continue;
    let p = e.parentId;
    let depth = 0;
    while (p && depth < 128) {
      folderTotals.set(p, (folderTotals.get(p) ?? 0) + 1);
      folderBytes.set(p, (folderBytes.get(p) ?? 0) + e.size);
      if (e.deleted) folderDeletedTotals.set(p, (folderDeletedTotals.get(p) ?? 0) + 1);
      p = entries.get(p)?.parentId ?? null;
      depth++;
    }
  }
}

function indexBatchInto(bundle: IndexBundle, list: FsEntry[]): { needsFolderRebuild: boolean; mutatedExisting: boolean } {
  const { entries, children, entryMeta, viewCounts, extCounts, folderTotals, folderBytes, folderDeletedTotals } = bundle;
  let needsFolderRebuild = false;
  let mutatedExisting = false;

  for (const e of list) {
    const prev = entries.get(e.id);
    const ext = e.kind === "file" ? extOf(e.name) : "";
    const isFolder = e.kind === "folder";
    if (prev) {
      const prevMeta = entryMeta.get(e.id);
      applyCountsDelta(viewCounts, extCounts, prev, prevMeta?.ext ?? "", -1);
      if (prev.parentId !== e.parentId || prev.kind !== e.kind) {
        removeChildO1(bundle, prev.parentId, e.id, prev.kind === "folder");
        appendChildO1(bundle, e.parentId, e.id, isFolder);
        needsFolderRebuild = true;
        mutatedExisting = true;
      }
      if (prev.size !== e.size || prev.health !== e.health || prev.deleted !== e.deleted) {
        mutatedExisting = true;
      }
    } else {
      appendChildO1(bundle, e.parentId, e.id, isFolder);
    }
    entries.set(e.id, e);
    entryMeta.set(e.id, {
      nameKey: e.name.toLowerCase(),
      modMs: e.modified ? Date.parse(e.modified) || 0 : 0,
      ext,
    });
    applyCountsDelta(viewCounts, extCounts, e, ext, 1);

    if (!prev) {
      if (e.kind === "file") {
        let p = e.parentId;
        let depth = 0;
        while (p && depth < 128) {
          folderTotals.set(p, (folderTotals.get(p) ?? 0) + 1);
          folderBytes.set(p, (folderBytes.get(p) ?? 0) + e.size);
          if (e.deleted) folderDeletedTotals.set(p, (folderDeletedTotals.get(p) ?? 0) + 1);
          const parent = entries.get(p);
          if (!parent) {
            needsFolderRebuild = true;
            break;
          }
          p = parent.parentId;
          depth++;
        }
      } else if (children.has(e.id)) {
        // A folder arrived after some of its children: recompute ancestor totals lazily.
        needsFolderRebuild = true;
      }
    } else if (e.kind === "file" && (prev.size !== e.size || prev.deleted !== e.deleted)) {
      const byteDelta = e.size - prev.size;
      const delDelta = (e.deleted ? 1 : 0) - (prev.deleted ? 1 : 0);
      let p = e.parentId;
      let depth = 0;
      while (p && depth < 128) {
        if (byteDelta !== 0) folderBytes.set(p, Math.max(0, (folderBytes.get(p) ?? 0) + byteDelta));
        if (delDelta !== 0) folderDeletedTotals.set(p, Math.max(0, (folderDeletedTotals.get(p) ?? 0) + delDelta));
        p = entries.get(p)?.parentId ?? null;
        depth++;
      }
    }
  }
  return { needsFolderRebuild, mutatedExisting: mutatedExisting || needsFolderRebuild };
}

const PULL_PAGE_SIZE = 8000;
const PULL_YIELD_BUDGET_MS = 12;
const REV_THROTTLE_MS = 450;
const REV_THROTTLE_LARGE_MS = 900;
const FOLDER_REBUILD_MS = 1200;

let unsubscribeScan: Unsubscribe | null = null;
let toastSeq = 0;
let sessionEpoch = 0;
let pullToken = 0;
let pullCursor = 0;
let lastExpectedPulled = -1;
let pulling = false;
let pullAgain = false;
let revTimer: ReturnType<typeof setTimeout> | null = null;
let folderRebuildTimer: ReturnType<typeof setTimeout> | null = null;
let folderTotalsDirty = false;
let lastRevAt = 0;
let liveChildIndex = new Map<string, number>();
let liveFolderChildIndex = new Map<string, number>();
let dupJobId: string | null = null;
let dupUnsub: Unsubscribe | null = null;
let dupEpoch = 0;
let perceptualEpoch = 0;
let checkpointDiffEpoch = 0;
let diffJobId: string | null = null;
let diffUnsub: Unsubscribe | null = null;
let diffEpoch = 0;
let pagedReloadTimer: ReturnType<typeof setTimeout> | null = null;
/** Paged selections: applied one after another, in the order they were asked for. */
let selectQueue: Promise<void> = Promise.resolve();
let selectPending = 0;
/** Bumped by Clear Selection: selections still being gathered are dropped. */
let selectCancel = 0;
const smartAcknowledged = new Set<string>();
/** Ids per `onlyIds` lookup when resolving files to recover (paged mode). */
const RESOLVE_CHUNK = 20_000;

export const useApp = create<State & Actions>((set, get) => {
  const clearTimers = () => {
    if (revTimer !== null) {
      clearTimeout(revTimer);
      revTimer = null;
    }
    if (folderRebuildTimer !== null) {
      clearTimeout(folderRebuildTimer);
      folderRebuildTimer = null;
    }
    folderTotalsDirty = false;
  };

  const liveBundle = (): IndexBundle => {
    const s = get();
    return {
      entries: s.entries,
      children: s.children,
      childIndex: liveChildIndex,
      childrenVersion: s.childrenVersion,
      folderChildren: s.folderChildren,
      folderChildIndex: liveFolderChildIndex,
      folderChildrenVersion: s.folderChildrenVersion,
      entryMeta: s.entryMeta,
      viewCounts: s.viewCounts,
      extCounts: s.extCounts,
      folderTotals: s.folderTotals,
      folderBytes: s.folderBytes,
      folderDeletedTotals: s.folderDeletedTotals,
    };
  };

  const bumpRev = (immediate: boolean, mutatedExisting = false) => {
    const now = performance.now();
    const throttle = get().entries.size > 50_000 ? REV_THROTTLE_LARGE_MS : REV_THROTTLE_MS;
    if (immediate || lastRevAt === 0 || now - lastRevAt >= throttle) {
      if (revTimer !== null) {
        clearTimeout(revTimer);
        revTimer = null;
      }
      lastRevAt = now;
      set((s) => ({
        rev: s.rev + 1,
        ...(mutatedExisting ? { entryMutationRev: s.entryMutationRev + 1 } : {}),
      }));
      return;
    }
    if (mutatedExisting) {
      set((s) => ({ entryMutationRev: s.entryMutationRev + 1 }));
    }
    if (revTimer === null) {
      const waitMs = Math.max(16, throttle - (now - lastRevAt));
      revTimer = setTimeout(() => {
        revTimer = null;
        lastRevAt = performance.now();
        set((s) => ({ rev: s.rev + 1 }));
      }, waitMs);
    }
  };

  const clearIndexes = () => {
    const s = get();
    s.entries.clear();
    s.children.clear();
    liveChildIndex.clear();
    s.childrenVersion.clear();
    s.folderChildren.clear();
    liveFolderChildIndex.clear();
    s.folderChildrenVersion.clear();
    s.entryMeta.clear();
    s.extCounts.clear();
    s.folderTotals.clear();
    s.folderBytes.clear();
    s.folderDeletedTotals.clear();
    Object.assign(s.viewCounts, emptyCounts());
    lastRevAt = 0;
    clearTimers();
  };

  const rebuildFolderTotals = () => {
    folderTotalsDirty = false;
    if (folderRebuildTimer !== null) {
      clearTimeout(folderRebuildTimer);
      folderRebuildTimer = null;
    }
    rebuildFolderTotalsOn(get());
  };

  const scheduleFolderRebuild = (immediate: boolean) => {
    if (immediate) {
      rebuildFolderTotals();
      return;
    }
    folderTotalsDirty = true;
    if (folderRebuildTimer === null) {
      folderRebuildTimer = setTimeout(() => {
        folderRebuildTimer = null;
        if (folderTotalsDirty) {
          rebuildFolderTotals();
          bumpRev(false, true);
        }
      }, FOLDER_REBUILD_MS);
    }
  };

  const commitStagedBundle = (staged: IndexBundle) => {
    clearTimers();
    liveChildIndex = staged.childIndex;
    liveFolderChildIndex = staged.folderChildIndex;
    lastRevAt = performance.now();
    set((s) => ({
      entries: staged.entries,
      children: staged.children,
      childrenVersion: staged.childrenVersion,
      folderChildren: staged.folderChildren,
      folderChildrenVersion: staged.folderChildrenVersion,
      entryMeta: staged.entryMeta,
      viewCounts: staged.viewCounts,
      extCounts: staged.extCounts,
      folderTotals: staged.folderTotals,
      folderBytes: staged.folderBytes,
      folderDeletedTotals: staged.folderDeletedTotals,
      refreshingListing: false,
      rev: s.rev + 1,
      entryMutationRev: s.entryMutationRev + 1,
    }));
  };

  const index = (list: FsEntry[], reset: boolean, immediateRev = false) => {
    const s = get();
    const wasEmpty = s.entries.size === 0;
    if (reset) {
      const staged = createEmptyIndexBundle();
      const { needsFolderRebuild } = indexBatchInto(staged, list);
      if (needsFolderRebuild) rebuildFolderTotalsOn(staged);
      commitStagedBundle(staged);
      return;
    }

    const { needsFolderRebuild, mutatedExisting } = indexBatchInto(liveBundle(), list);
    if (needsFolderRebuild || (immediateRev && folderTotalsDirty)) {
      scheduleFolderRebuild(immediateRev);
    }
    if (list.length > 0) {
      bumpRev(immediateRev || wasEmpty, mutatedExisting);
    }
  };

  const pullEntries = async (sessionId: string, token: number, stagedReset = false, flushImmediate = false) => {
    if (pulling) {
      pullAgain = true;
      return;
    }
    pulling = true;
    let sliceStart = performance.now();
    let staged: IndexBundle | null = stagedReset ? createEmptyIndexBundle() : null;
    let stagedDirty = false;
    try {
      while (token === pullToken) {
        pullAgain = false;
        const page = await bridge().getEntriesPage(sessionId, pullCursor, PULL_PAGE_SIZE);
        if (token !== pullToken) return;
        pullCursor = page.nextCursor;
        if (staged) {
          if (page.entries.length > 0) {
            const { needsFolderRebuild } = indexBatchInto(staged, page.entries);
            if (needsFolderRebuild) stagedDirty = true;
          }
          if (!page.hasMore) {
            if (stagedDirty) rebuildFolderTotalsOn(staged);
            commitStagedBundle(staged);
            staged = null;
            stagedDirty = false;
          }
        } else if (page.entries.length > 0) {
          // Never force an immediate refresh on routine incremental pulls: respect the
          // 450ms/900ms rev throttle and 1200ms folder-totals rebuild throttle unless
          // the scan just settled (`flushImmediate`).
          index(page.entries, false, flushImmediate && !page.hasMore);
        } else if (flushImmediate && !page.hasMore) {
          if (folderTotalsDirty) {
            rebuildFolderTotals();
            bumpRev(true, true);
          } else {
            bumpRev(true);
          }
        }
        if (page.hasMore) {
          // Time-sliced yield: keep UI scrolling/clicks responsive at ~60fps without
          // stalling fast IPC bursts with an unconditional 16ms sleep per page.
          if (performance.now() - sliceStart >= PULL_YIELD_BUDGET_MS) {
            await new Promise<void>((r) => setTimeout(r, 0));
            sliceStart = performance.now();
          }
          continue;
        }
        if (!pullAgain) break;
      }
    } catch (err) {
      if (token === pullToken && get().session?.id === sessionId) {
        if (staged) set({ refreshingListing: false });
        handleActionError(err);
      }
    } finally {
      if (token === pullToken) {
        pulling = false;
        if (get().refreshingListing) set({ refreshingListing: false });
      }
    }
  };

  const resetAndPull = (sessionId: string) => {
    const token = ++pullToken;
    pullCursor = 0;
    lastExpectedPulled = -1;
    pulling = false;
    pullAgain = false;
    // Stage replacement rows off to the side whenever we already have entries mounted,
    // so <ListView>/<GridView> never unmounts into <EmptyState> and loses scroll anchor.
    const stageAtomically = get().entries.size > 0;
    if (stageAtomically) {
      set({ refreshingListing: true });
      void pullEntries(sessionId, token, true);
    } else {
      clearIndexes();
      bumpRev(true, true);
      void pullEntries(sessionId, token, false);
    }
  };

  /** Paged mode: loads the folder tree and every count from the database, then drops cached pages. */
  const loadPaged = async (sessionId: string, epoch: number) => {
    const token = ++pullToken;
    pulling = false;
    pullAgain = false;
    const api = bridge();
    try {
      const folders = await loadFolders(api, sessionId);
      if (epoch !== sessionEpoch || token !== pullToken) return;
      const staged = createEmptyIndexBundle();
      indexBatchInto(staged, folders);
      const parentOf = (id: string) => staged.entries.get(id)?.parentId;
      const [counts, exts, totals] = await Promise.all([loadViewCounts(api, sessionId), loadExtCounts(api, sessionId), loadFolderTotals(api, sessionId, parentOf)]);
      if (epoch !== sessionEpoch || token !== pullToken) return;
      staged.viewCounts = counts;
      staged.extCounts = exts;
      staged.folderTotals = totals.totals;
      staged.folderBytes = totals.bytes;
      commitStagedBundle(staged);
      set((s) => ({ pagedSeq: s.pagedSeq + 1 }));
    } catch (err) {
      if (epoch === sessionEpoch && token === pullToken) handleActionError(err);
    }
  };

  const schedulePagedReload = (sessionId: string, delayMs = 1200) => {
    if (pagedReloadTimer !== null) return;
    const epoch = sessionEpoch;
    pagedReloadTimer = setTimeout(() => {
      pagedReloadTimer = null;
      if (epoch === sessionEpoch && get().paged) void loadPaged(sessionId, epoch);
    }, delayMs);
  };

  /**
   * Runs a paged selection query. Queries run at once, but their answers apply in the order the
   * user asked (checking two folders quickly selects both; Select All then Deselect All ends
   * deselected). Another session or Clear Selection drops answers still on their way.
   */
  const runSelection = (work: (sessionId: string) => Promise<FileMeta[]>, apply: (files: FileMeta[]) => void): Promise<void> => {
    const sid = get().session?.id;
    if (!sid) return Promise.resolve();
    const epoch = sessionEpoch;
    const cancel = selectCancel;
    selectPending++;
    set({ selecting: true });
    const answer = work(sid).then(
      (files) => ({ files, err: null as unknown }),
      (err: unknown) => ({ files: null, err }),
    );
    const run = selectQueue.then(async () => {
      const { files, err } = await answer;
      try {
        if (epoch !== sessionEpoch || cancel !== selectCancel) return;
        if (files) apply(files);
        else handleActionError(err);
      } finally {
        selectPending--;
        if (selectPending === 0) set({ selecting: false });
      }
    });
    // The queue itself never rejects, so one failure can't stall later selections.
    selectQueue = run.catch(() => {});
    return run;
  };

  /** Paged mode: the file ids to recover for `ids`, with what is known of each kept in `fileMeta`. */
  const resolveRecoveryIds = async (sessionId: string, ids: string[]): Promise<string[]> => {
    const s = get();
    const api = bridge();
    const out: string[] = [];
    const unknown: string[] = [];
    for (const id of ids) {
      const e = s.entries.get(id);
      if (e && e.kind === "folder") {
        const below = await collectViewportRows(api, sessionId, { scope: { kind: "subtree", rootId: id }, sort: "name" });
        for (const f of below.files) {
          s.fileMeta.set(f.id, f);
          out.push(f.id);
        }
      } else if (s.fileMeta.has(id) || (s.focusedEntry?.id === id && s.focusedEntry.kind === "file")) {
        if (!s.fileMeta.has(id) && s.focusedEntry) s.fileMeta.set(id, { id, parentId: s.focusedEntry.parentId, name: s.focusedEntry.name, kind: "file", size: s.focusedEntry.size, health: s.focusedEntry.health });
        out.push(id);
      } else {
        unknown.push(id);
      }
    }
    for (let i = 0; i < unknown.length; i += RESOLVE_CHUNK) {
      const rows = await collectViewportRows(api, sessionId, { scope: { kind: "all" }, sort: "name", onlyIds: unknown.slice(i, i + RESOLVE_CHUNK) });
      for (const f of rows.files) {
        s.fileMeta.set(f.id, f);
        out.push(f.id);
      }
    }
    return out;
  };

  const onEvent = (ev: ScanEvent) => {
    const cur = get().session;
    if (!cur) return;
    if (ev.type === "progress") {
      if (ev.session.id !== cur.id) return;
      const expected = ev.session.counts.found + ev.session.counts.folders;
      if (!get().paged && wantsPaging(ev.session.state, expected, get().mode)) {
        const st = get();
        const preservedMeta = new Map<string, FileMeta>();
        for (const id of st.selection) {
          const existing = st.fileMeta.get(id);
          if (existing) {
            preservedMeta.set(id, existing);
          } else {
            const e = st.entries.get(id);
            if (e && e.kind === "file") preservedMeta.set(id, fileMetaOf(e));
          }
        }
        const preservedFocused = st.focusedEntry ?? (st.focusedId ? (st.entries.get(st.focusedId) ?? null) : null);
        ++pullToken;
        pullCursor = 0;
        lastExpectedPulled = expected;
        pulling = false;
        pullAgain = false;
        // Keep the existing folder tree visible until `loadPaged` atomically swaps in the
        // database-backed tree via `commitStagedBundle`, avoiding a blank-tree flash.
        set((s) => ({
          session: ev.session,
          listingFreeze: "live",
          paged: true,
          fileMeta: preservedMeta,
          focusedEntry: preservedFocused,
          selectAll: null,
          refreshingListing: false,
          rev: s.rev + 1,
          entryMutationRev: s.entryMutationRev + 1,
        }));
        void loadPaged(ev.session.id, sessionEpoch);
        return;
      }
      set((s) => ({
        session: ev.session,
        listingFreeze:
          ev.session.state !== "running"
            ? "live"
            : !s.paged && s.listingFreeze === "live" && s.entries.size > VIEWPORT_PAGING_THRESHOLD
              ? "auto"
              : s.listingFreeze,
      }));
      if (get().paged) {
        if (ev.session.state !== "running" && cur.state === "running") {
          if (pagedReloadTimer !== null) {
            clearTimeout(pagedReloadTimer);
            pagedReloadTimer = null;
          }
          lastExpectedPulled = expected;
          void loadPaged(ev.session.id, sessionEpoch);
        } else if (ev.session.state === "running" && expected !== lastExpectedPulled) {
          lastExpectedPulled = expected;
          schedulePagedReload(ev.session.id, 4000);
        }
      } else if (get().mode === "tauri") {
        const settled = ev.session.state !== "running" && cur.state === "running";
        if (expected !== lastExpectedPulled || settled) {
          lastExpectedPulled = expected;
          void pullEntries(ev.session.id, pullToken, false, settled);
        }
      }
      return;
    }
    if (ev.sessionId !== cur.id) return;
    if (get().paged) {
      // The database is the source of truth: reload the tree and counts once updates settle.
      if (!get().switchingCheckpoint) schedulePagedReload(ev.sessionId);
      return;
    }
    if (ev.type === "reset") {
      // `setCheckpoint` performs its own reset-and-pull once resolved; avoid doubling it.
      if (get().switchingCheckpoint) return;
      if (ev.entries.length === 0 && get().mode === "tauri") {
        resetAndPull(ev.sessionId);
      } else {
        index(ev.entries, true, true);
      }
    } else if (ev.entries.length > 0) {
      index(ev.entries, false, false);
    }
  };

  /** Drops duplicate-scan and backup-diff subscriptions and per-session power-tool state. */
  const resetSessionTools = (): Pick<
    State,
    | "recoveredIds"
    | "duplicateGroups"
    | "duplicateScanning"
    | "duplicateProgress"
    | "foldDuplicates"
    | "perceptualGroups"
    | "perceptualScanning"
    | "foldPerceptualDuplicates"
    | "checkpointDiffOnly"
    | "checkpointDiffLoading"
    | "checkpointDiff"
    | "onlyEntryIdsSource"
    | "rawSearchOpen"
    | "videoRebuildOpen"
    | "backupDiffOpen"
    | "mountOpen"
    | "backupDiff"
    | "backupDiffStarting"
  > => {
    ++diffEpoch;
    ++perceptualEpoch;
    ++checkpointDiffEpoch;
    diffUnsub?.();
    diffUnsub = null;
    if (diffJobId) {
      const id = diffJobId;
      diffJobId = null;
      void bridge()
        .cancelJob(id)
        .catch(() => {
          /* job already finished */
        });
    }
    ++dupEpoch;
    dupUnsub?.();
    dupUnsub = null;
    if (dupJobId) {
      const id = dupJobId;
      dupJobId = null;
      void bridge()
        .cancelJob(id)
        .catch(() => {
          /* job already finished */
        });
    }
    return {
      recoveredIds: new Set(),
      duplicateGroups: [],
      duplicateScanning: false,
      duplicateProgress: null,
      foldDuplicates: false,
      perceptualGroups: [],
      perceptualScanning: false,
      foldPerceptualDuplicates: false,
      checkpointDiffOnly: false,
      checkpointDiffLoading: false,
      checkpointDiff: null,
      onlyEntryIdsSource: null,
      rawSearchOpen: false,
      videoRebuildOpen: false,
      backupDiffOpen: false,
      mountOpen: false,
      backupDiff: null,
      backupDiffStarting: false,
    };
  };

  const loadRecoveredIds = async (sessionId: string, epoch: number) => {
    try {
      const ids = await bridge().getRecoveredIds(sessionId);
      if (epoch !== sessionEpoch || get().session?.id !== sessionId) return;
      if (ids.length === 0) return;
      // Merge with anything marked while the request was in flight.
      set((s) => {
        const next = new Set(s.recoveredIds);
        for (const id of ids) next.add(id);
        return { recoveredIds: next };
      });
    } catch {
      /* marks are a convenience; ignore failures */
    }
  };

  const handleActionError = (err: unknown, retry?: () => void) => {
    if (err instanceof BridgeError) {
      if (err.code === "elevationCancelled") return;
      if (err.code === "fullDiskAccess") {
        set({ fullDiskAccessPrompt: { message: err.message, retry: retry ?? null } });
        return;
      }
    }
    const msg = err instanceof BridgeError || err instanceof Error ? err.message : String(err);
    get().toast(msg, "error");
  };

  return {
    mode: "mock",
    theme: readTheme(),
    language: readLanguagePref(),
    autoCheckUpdates: readAutoCheckUpdates(),
    availableUpdate: null,
    screen: "home",
    devices: [],
    devicesLoading: true,
    devicesError: null,
    startingScanTarget: null,
    session: null,
    entries: new Map(),
    children: new Map(),
    childrenVersion: new Map(),
    folderChildren: new Map(),
    folderChildrenVersion: new Map(),
    entryMeta: new Map(),
    viewCounts: emptyCounts(),
    extCounts: new Map(),
    folderTotals: new Map(),
    folderBytes: new Map(),
    folderDeletedTotals: new Map(),
    rev: 0,
    entryMutationRev: 0,
    refreshingListing: false,
    switchingCheckpoint: false,
    listingFreeze: "live",
    listingRefreshSeq: 0,
    view: { kind: "all" },
    folderId: null,
    filters: DEFAULT_FILTERS,
    sort: { key: "name", dir: 1 },
    layout: "list",
    focusedId: null,
    selection: new Set(),
    detailOpen: false,
    detailTab: "preview",
    inspectorEnabled: false,
    // Advanced (Raw carved, Checkpoints, Lost folders) starts expanded so deep-scan
    // results and their live counts are visible without hunting for them.
    advancedOpen: true,
    unlockPartitionId: null,
    recoveryOpen: false,
    recoveryIds: null,
    imagerOpen: false,
    imagerDeviceId: null,
    paletteOpen: false,
    fullDiskAccessPrompt: null,
    smartPrompt: null,
    toasts: [],
    filterPresets: readPresets(),
    recoveredIds: new Set(),
    duplicateGroups: [],
    duplicateScanning: false,
    duplicateProgress: null,
    foldDuplicates: false,
    perceptualGroups: [],
    perceptualScanning: false,
    foldPerceptualDuplicates: false,
    autoNameCarved: readAutoNameCarved(),
    checkpointDiffOnly: false,
    checkpointDiffLoading: false,
    checkpointDiff: null,
    onlyEntryIdsSource: null,
    rawSearchOpen: false,
    videoRebuildOpen: false,
    customRulesOpen: false,
    backupDiffOpen: false,
    mountOpen: false,
    backupDiff: null,
    backupDiffStarting: false,
    paged: false,
    pagedSeq: 0,
    fileMeta: new Map(),
    focusedEntry: null,
    selectAll: null,
    selecting: false,

    init(mode) {
      set({ mode });
      void get().refreshDevices();
    },

    setTheme(t) {
      try {
        localStorage.setItem("bib.theme", t);
      } catch {
        /* storage unavailable: theme still applies for this session */
      }
      applyTheme(t);
      set({ theme: t });
    },

    async setLanguage(l) {
      set({ language: l });
      await applyLanguagePref(l);
    },

    setAutoCheckUpdates(v) {
      try {
        localStorage.setItem(AUTO_UPDATE_KEY, String(v));
      } catch {
        /* storage unavailable */
      }
      set({ autoCheckUpdates: v });
    },

    setAvailableUpdate(u) {
      set({ availableUpdate: u });
    },

    async runPassiveUpdateCheck() {
      if (!get().autoCheckUpdates || get().mode !== "tauri") return;
      try {
        const last = Number(localStorage.getItem(LAST_UPDATE_CHECK_KEY) ?? "0");
        if (Number.isFinite(last) && Date.now() - last < UPDATE_CHECK_INTERVAL_MS) return;
      } catch {
        /* proceed if storage unreadable */
      }
      try {
        const res = await bridge().checkForUpdates();
        try {
          localStorage.setItem(LAST_UPDATE_CHECK_KEY, String(Date.now()));
        } catch {
          /* ignore */
        }
        if (res.updateAvailable) {
          set({ availableUpdate: res });
          return;
        }
        // If the GitHub REST API failed (e.g. shared-IP rate limit), still try the signed
        // updater feed hosted on github.com/releases/latest/download/latest.json.
        if (res.error) {
          const native = await bridge().checkNativeUpdate().catch(() => null);
          if (native?.supported && native.available && native.latestVersion) {
            set({
              availableUpdate: {
                currentVersion: native.currentVersion,
                latestVersion: native.latestVersion,
                updateAvailable: true,
                notes: native.notes ?? undefined,
              },
            });
          }
        }
      } catch {
        /* passive check stays silent offline */
      }
    },

    async refreshDevices() {
      set({ devicesLoading: true, devicesError: null });
      try {
        const devices = await bridge().listDevices();
        set({ devices, devicesLoading: false });
      } catch (err) {
        set({ devicesLoading: false, devicesError: err instanceof Error ? err.message : String(err) });
      }
    },

    setDevices(devices) {
      set({ devices });
    },

    async startScan(deviceId, partitionId, mode) {
      if (get().startingScanTarget !== null) return;
      const targetKey = partitionId ?? `${deviceId}:whole`;
      set({ startingScanTarget: targetKey });
      try {
        const s = await bridge().startScan({
          deviceId,
          partitionId,
          mode,
          autoNameCarved: get().autoNameCarved,
        });
        await get().openSession(s);
      } catch (err) {
        handleActionError(err, () => void get().startScan(deviceId, partitionId, mode));
      } finally {
        set({ startingScanTarget: null });
      }
    },

    async openSession(s) {
      const prev = get().session;
      if (prev && prev.id !== s.id) {
        void bridge()
          .closeSession(prev.id)
          .catch(() => {
            /* previous session already closed */
          });
      }
      const epoch = ++sessionEpoch;
      unsubscribeScan?.();
      unsubscribeScan = null;
      if (pagedReloadTimer !== null) {
        clearTimeout(pagedReloadTimer);
        pagedReloadTimer = null;
      }
      const token = ++pullToken;
      pullCursor = 0;
      lastExpectedPulled = -1;
      pulling = false;
      pullAgain = false;
      clearIndexes();
      clearVideoThumbCache();
      const activeCp = s.activeCheckpoint !== null ? s.checkpoints.find((c) => c.xid === s.activeCheckpoint) : null;
      const expected = Math.max(s.counts.found + s.counts.folders, activeCp?.fileCount ?? 0);
      const paged = wantsPaging(s.state, expected, get().mode);
      get().fileMeta.clear();
      set({
        paged,
        focusedEntry: null,
        selectAll: null,
        selecting: false,
        session: s,
        screen: "workspace",
        rev: 0,
        entryMutationRev: 0,
        refreshingListing: false,
        switchingCheckpoint: false,
        listingFreeze: "live",
        listingRefreshSeq: 0,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        focusedId: null,
        selection: new Set(),
        detailOpen: false,
        detailTab: "preview",
        advancedOpen: true,
        recoveryOpen: false,
        recoveryIds: null,
        ...resetSessionTools(),
      });
      void loadRecoveredIds(s.id, epoch);
      try {
        const unsub = await bridge().onScanEvent(s.id, onEvent);
        if (epoch !== sessionEpoch) {
          unsub();
          return;
        }
        unsubscribeScan = unsub;
        if (paged) {
          await loadPaged(s.id, epoch);
        } else if (get().mode === "tauri") {
          void pullEntries(s.id, token);
        } else {
          const all = await bridge().getEntries(s.id);
          if (epoch !== sessionEpoch) return;
          index(all, true, true);
        }
      } catch (err) {
        if (epoch === sessionEpoch) handleActionError(err);
      }
    },

    async closeSession() {
      const s = get().session;
      ++sessionEpoch;
      ++pullToken;
      lastExpectedPulled = -1;
      pulling = false;
      pullAgain = false;
      unsubscribeScan?.();
      unsubscribeScan = null;
      if (pagedReloadTimer !== null) {
        clearTimeout(pagedReloadTimer);
        pagedReloadTimer = null;
      }
      clearIndexes();
      clearVideoThumbCache(s?.id);
      get().fileMeta.clear();
      set({
        paged: false,
        focusedEntry: null,
        selectAll: null,
        selecting: false,
        session: null,
        screen: "home",
        selection: new Set(),
        focusedId: null,
        rev: 0,
        entryMutationRev: 0,
        refreshingListing: false,
        switchingCheckpoint: false,
        listingFreeze: "live",
        listingRefreshSeq: 0,
        detailOpen: false,
        recoveryOpen: false,
        recoveryIds: null,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        ...resetSessionTools(),
      });
      if (s) {
        try {
          await bridge().closeSession(s.id);
        } catch {
          /* session already gone */
        }
      }
      void get().refreshDevices();
    },

    async setCheckpoint(xid) {
      const s = get().session;
      if (!s) return;
      const epoch = sessionEpoch;
      set({ switchingCheckpoint: true });
      try {
        const next = await bridge().setCheckpoint(s.id, xid);
        if (epoch !== sessionEpoch) return;
        const cp = xid !== null ? next.checkpoints.find((c) => c.xid === xid) : null;
        const expected = Math.max(next.counts.found + next.counts.folders, cp?.fileCount ?? 0);
        const nextPaged = get().paged || wantsPaging(next.state, expected, get().mode);
        const enteringPaged = nextPaged && !get().paged;
        get().fileMeta.clear();
        clearVideoThumbCache(s.id);
        if (enteringPaged) {
          ++pullToken;
          pullCursor = 0;
          lastExpectedPulled = -1;
          pulling = false;
          pullAgain = false;
          clearIndexes();
        }
        const { recoveredIds } = get();
        set({
          paged: nextPaged,
          focusedEntry: null,
          selectAll: null,
          session: next,
          selection: new Set(),
          focusedId: null,
          folderId: null,
          view: { kind: "all" },
          filters: DEFAULT_FILTERS,
          listingFreeze: "live",
          listingRefreshSeq: 0,
          ...resetSessionTools(),
          recoveredIds,
        });
        if (nextPaged) {
          void loadPaged(s.id, epoch);
        } else if (get().mode === "tauri") {
          resetAndPull(s.id);
        } else {
          const all = await bridge().getEntries(s.id);
          if (epoch !== sessionEpoch) return;
          index(all, true, true);
        }
      } catch (err) {
        if (epoch === sessionEpoch) handleActionError(err);
      } finally {
        if (epoch === sessionEpoch) set({ switchingCheckpoint: false });
      }
    },

    setView(view) {
      set((s) => ({
        view,
        folderId: null,
        listingFreeze: s.listingFreeze === "manual" ? "manual" : "live",
      }));
    },
    openFolder(id) {
      set((s) => ({
        folderId: id,
        view: id === null ? { kind: "all" } : null,
        listingFreeze: s.listingFreeze === "manual" ? "manual" : "live",
      }));
    },
    autoFreezeListing() {
      set((s) => (s.session?.state === "running" && s.listingFreeze === "live" ? { listingFreeze: "auto" } : {}));
    },
    pauseListing() {
      set((s) => (s.session?.state === "running" ? { listingFreeze: "manual" } : {}));
    },
    resumeListing() {
      set((s) => (s.listingFreeze !== "live" ? { listingFreeze: "live" } : {}));
    },
    refreshFrozenListing() {
      set((s) => ({ listingRefreshSeq: s.listingRefreshSeq + 1 }));
    },
    async refreshListing() {
      const s = get();
      if (s.screen === "home") {
        await s.refreshDevices();
        return;
      }
      const session = s.session;
      if (!session) return;
      if (s.paged) {
        if (pagedReloadTimer !== null) {
          clearTimeout(pagedReloadTimer);
          pagedReloadTimer = null;
        }
        await loadPaged(session.id, sessionEpoch);
        return;
      }
      if (folderTotalsDirty) rebuildFolderTotals();
      set((cur) => ({ listingRefreshSeq: cur.listingRefreshSeq + 1 }));
      bumpRev(true);
      if (s.mode === "tauri") {
        await pullEntries(session.id, pullToken, false, true);
        set((cur) => ({ listingRefreshSeq: cur.listingRefreshSeq + 1 }));
      }
    },
    setFilters(f) {
      set((s) => {
        const next = { ...s.filters, ...f };
        const clearedOnly = "onlyEntryIds" in f && f.onlyEntryIds === null;
        const shouldAutoFreeze = s.session?.state === "running" && s.listingFreeze === "live" && hasActiveFilters(next);
        return {
          filters: next,
          ...(clearedOnly ? { checkpointDiffOnly: false, onlyEntryIdsSource: null } : {}),
          ...(shouldAutoFreeze ? { listingFreeze: "auto" as const } : {}),
        };
      });
    },
    setSort(key) {
      set((s) => ({ sort: { key, dir: s.sort.key === key ? (s.sort.dir === 1 ? -1 : 1) : key === "name" || key === "source" ? 1 : -1 } }));
    },
    setLayout(layout) {
      set({ layout });
    },
    focus(id, entry) {
      set((s) => {
        const shouldAutoFreeze = id !== null && s.session?.state === "running" && s.listingFreeze === "live";
        const focusedEntry = id === null ? null : (entry ?? s.entries.get(id) ?? (s.focusedEntry?.id === id ? s.focusedEntry : null));
        return {
          focusedId: id,
          focusedEntry,
          detailOpen: id !== null ? true : s.detailOpen,
          ...(shouldAutoFreeze ? { listingFreeze: "auto" as const } : {}),
        };
      });
    },
    toggleSelect(ids, on) {
      set((s) => {
        const next = new Set(s.selection);
        for (const id of ids) {
          if (on) next.add(id);
          else next.delete(id);
        }
        if (s.paged) {
          const f = s.focusedEntry;
          for (const id of ids) {
            if (!on) {
              if (!s.recoveryOpen) s.fileMeta.delete(id);
            } else if (!s.fileMeta.has(id) && f && f.id === id && f.kind === "file") {
              s.fileMeta.set(id, { id, parentId: f.parentId, name: f.name, kind: "file", size: f.size, health: f.health });
            }
          }
        }
        const shouldAutoFreeze = ids.length > 0 && s.session?.state === "running" && s.listingFreeze === "live";
        return {
          selection: next,
          ...(s.selectAll !== null ? { selectAll: null } : {}),
          ...(shouldAutoFreeze ? { listingFreeze: "auto" as const } : {}),
        };
      });
    },
    selectFiles(files, on) {
      const s = get();
      if (on) for (const f of files) if (!s.entries.has(f.id)) s.fileMeta.set(f.id, f);
      s.toggleSelect(
        files.map((f) => f.id),
        on,
      );
    },
    async selectFolders(folderIds, on, base) {
      await runSelection(
        (sid) => filesOfRows(bridge(), sid, base, { total: 0, files: [], folders: folderIds }),
        (files) => get().selectFiles(files, on),
      );
    },
    async selectListing(req, on) {
      await runSelection(
        (sid) => listingFiles(bridge(), sid, req),
        (files) => {
          get().selectFiles(files, on);
          set({ selectAll: on ? { key: requestKey(req), selection: get().selection } : null });
        },
      );
    },
    async selectListingRange(req, from, to) {
      await runSelection(
        (sid) => rangeFiles(bridge(), sid, req, from, to),
        (files) => get().selectFiles(files, true),
      );
    },
    clearSelection() {
      selectCancel++;
      if (get().paged && !get().recoveryOpen) get().fileMeta.clear();
      set({ selection: new Set(), selectAll: null });
    },
    setDetailOpen(detailOpen) {
      set({ detailOpen });
    },
    setDetailTab(detailTab) {
      set({ detailTab, detailOpen: true, inspectorEnabled: detailTab === "inspector" ? true : get().inspectorEnabled });
    },
    toggleInspector() {
      const on = !get().inspectorEnabled;
      set({ inspectorEnabled: on, detailOpen: on ? true : get().detailOpen, detailTab: on ? "inspector" : "preview" });
    },
    setAdvancedOpen(advancedOpen) {
      set({ advancedOpen });
    },
    openUnlock(pid) {
      set({ unlockPartitionId: pid });
    },
    setRecoveryOpen(v, ids) {
      const s = get();
      if (v && ids && s.paged && s.session) {
        // Paged mode: look up the files (and the files below folders) the dialog doesn't hold yet.
        const sid = s.session.id;
        const epoch = sessionEpoch;
        void resolveRecoveryIds(sid, ids)
          .then((fileIds) => {
            if (epoch === sessionEpoch) set({ recoveryOpen: true, recoveryIds: fileIds });
          })
          .catch((err: unknown) => {
            if (epoch === sessionEpoch) handleActionError(err);
          });
        return;
      }
      set({ recoveryOpen: v, recoveryIds: v ? (ids ?? null) : null });
    },
    setImagerOpen(v, deviceId) {
      set({ imagerOpen: v, imagerDeviceId: v ? (deviceId ?? null) : null });
    },
    setPaletteOpen(v) {
      set({ paletteOpen: v });
    },
    handleActionError,
    dismissFullDiskAccessPrompt() {
      set({ fullDiskAccessPrompt: null });
    },

    requestSmartGuard(deviceId, onProceed) {
      const device = deviceId ? get().devices.find((d) => d.id === deviceId) : undefined;
      if (device && hasSmartRisk(device) && !smartAcknowledged.has(device.id)) {
        set({ smartPrompt: { device, onProceed } });
      } else {
        onProceed();
      }
    },

    dismissSmartPrompt() {
      set({ smartPrompt: null });
    },

    proceedSmartPrompt() {
      const p = get().smartPrompt;
      if (!p) return;
      smartAcknowledged.add(p.device.id);
      set({ smartPrompt: null });
      p.onProceed();
    },
    toast(text, tone = "neutral", action) {
      const id = ++toastSeq;
      set((s) => ({ toasts: [...s.toasts.slice(-2), { id, text, tone, ...(action ? { action } : {}) }] }));
      setTimeout(() => get().dismissToast(id), tone === "error" || action ? 6000 : 3500);
    },
    dismissToast(id) {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    },

    applyFilterPreset(p) {
      set((s) => {
        const next = presetFilters(p, s.filters);
        const shouldAutoFreeze = s.session?.state === "running" && s.listingFreeze === "live" && hasActiveFilters(next);
        return shouldAutoFreeze ? { filters: next, listingFreeze: "auto" } : { filters: next };
      });
    },
    saveFilterPreset(name) {
      const trimmed = name.trim().slice(0, 80);
      if (!trimmed) return null;
      // Timeline ranges and backup-diff scopes belong to one scan, so presets never store them.
      const { text, dateFrom: _from, dateTo: _to, onlyEntryIds: _only, ...rest } = get().filters;
      const filters: Partial<Filters> = { ...rest, ...(text.trim() ? { text } : {}) };
      const preset: FilterPreset = { id: `custom:${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, name: trimmed, filters };
      const next = [...get().filterPresets.filter((p) => p.name.toLowerCase() !== trimmed.toLowerCase()), preset];
      writePresets(next);
      set({ filterPresets: next });
      return preset;
    },
    deleteFilterPreset(id) {
      const next = get().filterPresets.filter((p) => p.id !== id);
      writePresets(next);
      set({ filterPresets: next });
    },

    markRecovered(ids) {
      if (ids.length === 0) return;
      set((s) => {
        let changed = false;
        const next = new Set(s.recoveredIds);
        for (const id of ids) {
          if (!next.has(id)) {
            next.add(id);
            changed = true;
          }
        }
        return changed ? { recoveredIds: next } : {};
      });
    },

    async runDuplicateScan() {
      const s = get().session;
      if (!s || get().duplicateScanning) return;
      const epoch = ++dupEpoch;
      dupUnsub?.();
      dupUnsub = null;
      set({ duplicateScanning: true, duplicateProgress: { done: 0, total: 0 } });
      const finish = (p: DuplicateScanProgress) => {
        dupUnsub?.();
        dupUnsub = null;
        dupJobId = null;
        if (p.state === "done") {
          set({ duplicateScanning: false, duplicateProgress: null, duplicateGroups: p.groups });
          const copies = p.groups.reduce((n, g) => n + g.duplicateIds.length, 0);
          get().toast(copies > 0 ? `Found ${formatCountPlain(copies)} duplicate ${copies === 1 ? "copy" : "copies"}. Turn on “Fold duplicates” to hide them.` : "No duplicate files found.", copies > 0 ? "success" : "neutral");
        } else {
          set({ duplicateScanning: false, duplicateProgress: null });
          if (p.state === "failed") get().toast(p.error || "The duplicate scan couldn't finish.", "error");
        }
      };
      try {
        const jobId = await bridge().startDuplicateScan(s.id);
        if (epoch !== dupEpoch) {
          void bridge().cancelJob(jobId).catch(() => undefined);
          return;
        }
        dupJobId = jobId;
        const unsub = await bridge().onDuplicateScanProgress(jobId, (p) => {
          if (epoch !== dupEpoch || p.jobId !== dupJobId) return;
          if (p.state === "running") {
            set({ duplicateProgress: { done: p.filesDone, total: p.filesTotal } });
          } else {
            finish(p);
          }
        });
        if (epoch !== dupEpoch) {
          unsub();
          return;
        }
        dupUnsub = unsub;
      } catch (err) {
        if (epoch !== dupEpoch) return;
        dupJobId = null;
        set({ duplicateScanning: false, duplicateProgress: null });
        handleActionError(err);
      }
    },
    cancelDuplicateScan() {
      const jobId = dupJobId;
      ++dupEpoch;
      dupUnsub?.();
      dupUnsub = null;
      dupJobId = null;
      set({ duplicateScanning: false, duplicateProgress: null });
      if (jobId) void bridge().cancelJob(jobId).catch(() => undefined);
    },
    setFoldDuplicates(foldDuplicates) {
      set({ foldDuplicates });
    },
    async runPerceptualDuplicateScan() {
      const s = get().session;
      if (!s || get().perceptualScanning) return;
      const epoch = sessionEpoch;
      const pEpoch = ++perceptualEpoch;
      set({ perceptualScanning: true });
      try {
        const groups = await bridge().findPerceptualDuplicates(s.id, 8);
        if (epoch !== sessionEpoch || pEpoch !== perceptualEpoch || get().session?.id !== s.id) return;
        set({ perceptualGroups: groups, perceptualScanning: false });
        const copies = groups.reduce((n, g) => n + g.duplicateIds.length, 0);
        if (copies > 0) {
          set({ foldPerceptualDuplicates: true });
        } else {
          get().toast("No visually similar photos found.", "neutral");
        }
      } catch (err) {
        if (epoch === sessionEpoch && pEpoch === perceptualEpoch) {
          set({ perceptualScanning: false });
          handleActionError(err);
        }
      }
    },
    setFoldPerceptualDuplicates(foldPerceptualDuplicates) {
      set({ foldPerceptualDuplicates });
    },
    setAutoNameCarved(autoNameCarved) {
      try {
        localStorage.setItem(AUTO_NAME_CARVED_KEY, String(autoNameCarved));
      } catch {
        /* storage unavailable */
      }
      set({ autoNameCarved });
    },
    async toggleCheckpointDiffOnly() {
      const s = get().session;
      if (!s || s.activeCheckpoint === null) return;
      if (get().checkpointDiffOnly) {
        ++checkpointDiffEpoch;
        set((st) => ({
          checkpointDiffOnly: false,
          checkpointDiffLoading: false,
          onlyEntryIdsSource: st.onlyEntryIdsSource === "checkpointDiff" ? null : st.onlyEntryIdsSource,
          filters: st.onlyEntryIdsSource === "checkpointDiff" ? { ...st.filters, onlyEntryIds: null } : st.filters,
        }));
        return;
      }
      if (get().checkpointDiffLoading) return;
      const activeCp = s.activeCheckpoint;
      const cp = s.checkpoints.find((c) => c.xid === activeCp);
      const baselineId = cp?.historyId ?? String(activeCp);
      const epoch = sessionEpoch;
      const cdEpoch = ++checkpointDiffEpoch;
      set({ checkpointDiffLoading: true });
      try {
        const diff = await bridge().diffCheckpoints(s.id, baselineId, null);
        if (
          epoch !== sessionEpoch ||
          cdEpoch !== checkpointDiffEpoch ||
          get().session?.id !== s.id ||
          get().session?.activeCheckpoint !== activeCp
        ) {
          return;
        }
        // The workspace is currently viewing the baseline checkpoint (`activeCheckpoint`), so
        // only entries present in that view (`deleted` + `baselineModifiedIds`, tagged `x{xid}-{id}`)
        // can match its rows.
        const baselineIds = [
          ...diff.deleted.map((e) => String(e.entryId)),
          ...(diff.baselineModifiedIds ?? []).map(String),
        ];
        const ids =
          diff.baselineModifiedIds !== undefined
            ? Array.from(new Set(baselineIds))
            : Array.from(
                new Set([
                  ...diff.deleted.map((e) => String(e.entryId)),
                  ...diff.modified.map((e) => String(e.entryId)),
                  ...diff.added.map((e) => String(e.entryId)),
                ]),
              );
        set((st) => ({
          checkpointDiffLoading: false,
          checkpointDiffOnly: true,
          checkpointDiff: diff,
          onlyEntryIdsSource: "checkpointDiff",
          view: { kind: "all" },
          folderId: null,
          filters: { ...st.filters, onlyEntryIds: ids },
        }));
      } catch (err) {
        if (epoch === sessionEpoch && cdEpoch === checkpointDiffEpoch) {
          set({ checkpointDiffLoading: false });
          handleActionError(err);
        }
      }
    },

    setRawSearchOpen(rawSearchOpen) {
      set({ rawSearchOpen });
    },
    setVideoRebuildOpen(videoRebuildOpen) {
      set({ videoRebuildOpen });
    },
    setCustomRulesOpen(customRulesOpen) {
      set({ customRulesOpen });
    },
    setBackupDiffOpen(backupDiffOpen) {
      set({ backupDiffOpen });
    },
    setMountOpen(mountOpen) {
      set({ mountOpen });
    },

    async startBackupDiff(backupDir) {
      const s = get().session;
      if (!s || diffJobId || get().backupDiffStarting) return;
      const epoch = ++diffEpoch;
      diffUnsub?.();
      diffUnsub = null;
      set({ backupDiff: null, backupDiffStarting: true });
      try {
        const jobId = await bridge().startBackupDiff(s.id, backupDir);
        if (epoch !== diffEpoch) {
          void bridge().cancelJob(jobId).catch(() => undefined);
          return;
        }
        diffJobId = jobId;
        const unsub = await bridge().onBackupDiff(jobId, (p) => {
          if (epoch !== diffEpoch || p.jobId !== diffJobId) return;
          if (p.state !== "running") {
            diffUnsub?.();
            diffUnsub = null;
            diffJobId = null;
          }
          set({ backupDiff: p, backupDiffStarting: false });
        });
        if (epoch !== diffEpoch) {
          unsub();
          return;
        }
        if (diffJobId === null) {
          unsub();
          return;
        }
        diffUnsub = unsub;
        // A very small comparison can finish before the listener is attached: pick up its last state.
        const jobs = await bridge()
          .listJobs("backupDiff")
          .catch(() => []);
        const last = jobs.find((j) => j.jobId === jobId)?.lastProgress as BackupDiffProgress | null | undefined;
        if (epoch === diffEpoch && diffJobId === jobId && last && last.state !== "running") {
          diffUnsub?.();
          diffUnsub = null;
          diffJobId = null;
          set({ backupDiff: last, backupDiffStarting: false });
        }
      } catch (err) {
        if (epoch !== diffEpoch) return;
        diffJobId = null;
        set({ backupDiffStarting: false });
        handleActionError(err);
      }
    },
    cancelBackupDiff() {
      const jobId = diffJobId;
      if (!jobId) return;
      // Keep listening: the engine reports the cancelled state as the final event.
      void bridge()
        .cancelJob(jobId)
        .catch((err: unknown) => handleActionError(err));
    },
    clearBackupDiff() {
      if (diffJobId) return;
      set({ backupDiff: null });
    },
    filterToBackupMissing() {
      const d = get().backupDiff;
      if (!d || d.state !== "done") return;
      // Show the missing files across the whole scan, not just the folder that happens to be open.
      set((s) => ({
        backupDiffOpen: false,
        checkpointDiffOnly: false,
        onlyEntryIdsSource: "backupDiff",
        view: { kind: "all" },
        folderId: null,
        listingFreeze: s.listingFreeze === "manual" ? "manual" : "live",
      }));
      get().setFilters({ onlyEntryIds: d.missingEntryIds });
    },

    openTool(tool) {
      const s = get();
      switch (tool) {
        case "raw-search":
          if (s.session) set({ rawSearchOpen: true });
          break;
        case "video-rebuild":
          if (s.session) set({ videoRebuildOpen: true });
          break;
        case "custom-rules":
          set({ customRulesOpen: true });
          break;
        case "duplicates":
          if (!s.session) break;
          if (s.duplicateGroups.length > 0) s.setFoldDuplicates(true);
          else void s.runDuplicateScan();
          break;
        case "backup-diff":
          if (s.session) set({ backupDiffOpen: true });
          break;
        case "mount":
          if (s.session) set({ mountOpen: true });
          break;
      }
    },
  };
});

const formatCountPlain = (n: number) => n.toLocaleString("en-US");

/**
 * Other parts of the app (recovery dialog, recovery tray) announce finished
 * recoveries with `window.dispatchEvent(new CustomEvent("bib:recovered", { detail }))`,
 * where `detail` is `string[]` or `{ sessionId?: string; ids: string[] }`.
 */
if (typeof window !== "undefined") {
  window.addEventListener("bib:recovered", (ev) => {
    const detail = (ev as CustomEvent<unknown>).detail;
    let ids: unknown;
    let sessionId: unknown;
    if (Array.isArray(detail)) ids = detail;
    else if (detail && typeof detail === "object") {
      ids = (detail as { ids?: unknown }).ids ?? (detail as { entryIds?: unknown }).entryIds;
      sessionId = (detail as { sessionId?: unknown }).sessionId;
    }
    if (!Array.isArray(ids)) return;
    const st = useApp.getState();
    if (typeof sessionId === "string" && st.session && sessionId !== st.session.id) return;
    st.markRecovered(ids.filter((x): x is string => typeof x === "string"));
  });
}
