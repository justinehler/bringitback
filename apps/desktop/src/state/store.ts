import { create } from "zustand";
import { bridge, BridgeError, type DeviceInfo, type FsEntry, type ScanEvent, type ScanMode, type ScanSession, type Unsubscribe } from "@/api/bridge";

export type ThemePref = "system" | "light" | "dark";

export type SmartView =
  | { kind: "all" }
  | { kind: "deleted" }
  | { kind: "category"; category: "photo" | "video" | "document" | "audio" | "archive" }
  | { kind: "carved"; category: "photo" | "video" | "document" | "archive" | "audio" | null }
  | { kind: "checkpoints" }
  | { kind: "lost" };

export type SortKey = "name" | "health" | "size" | "modified" | "source";

export type DateRangeFilter = "all" | "24h" | "7d" | "30d" | "1y";
export type SizeFilter = "all" | "lt1m" | "gt1m" | "gt10m" | "gt100m" | "gt1g";

export interface Filters {
  deletedOnly: boolean;
  hideOverwritten: boolean;
  dateRange: DateRangeFilter;
  sizeRange: SizeFilter;
  ext: string;
  text: string;
}

export interface Toast {
  id: number;
  tone: "neutral" | "success" | "error";
  text: string;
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
  entryMeta: Map<string, EntryMeta>;
  viewCounts: ViewCounts;
  extCounts: Map<string, number>;
  folderTotals: Map<string, number>;
  folderBytes: Map<string, number>;
  rev: number;
  switchingCheckpoint: boolean;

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
  toasts: Toast[];
}

interface Actions {
  init(mode: "tauri" | "mock"): void;
  setTheme(t: ThemePref): void;
  refreshDevices(): Promise<void>;
  setDevices(d: DeviceInfo[]): void;
  startScan(deviceId: string, partitionId: string | null, mode: ScanMode): Promise<void>;
  openSession(s: ScanSession): Promise<void>;
  closeSession(): Promise<void>;
  setCheckpoint(xid: number | null): Promise<void>;
  setView(v: SmartView): void;
  openFolder(id: string | null): void;
  setFilters(f: Partial<Filters>): void;
  setSort(k: SortKey): void;
  setLayout(l: "list" | "grid"): void;
  focus(id: string | null): void;
  toggleSelect(ids: string[], on: boolean): void;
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
  toast(text: string, tone?: Toast["tone"]): void;
  dismissToast(id: number): void;
}

const DEFAULT_FILTERS: Filters = {
  deletedOnly: false,
  hideOverwritten: false,
  dateRange: "all",
  sizeRange: "all",
  ext: "all",
  text: "",
};

const readTheme = (): ThemePref => {
  try {
    const t = localStorage.getItem("bib.theme");
    return t === "light" || t === "dark" || t === "system" ? t : "system";
  } catch {
    return "system";
  }
};

export function applyTheme(t: ThemePref) {
  const dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}

const PULL_PAGE_SIZE = 4000;
const REV_THROTTLE_MS = 450;
const REV_THROTTLE_LARGE_MS = 900;
const FOLDER_REBUILD_MS = 1200;

let unsubscribeScan: Unsubscribe | null = null;
let toastSeq = 0;
let sessionEpoch = 0;
let pullToken = 0;
let pullCursor = 0;
let pulling = false;
let pullAgain = false;
let revTimer: ReturnType<typeof setTimeout> | null = null;
let folderRebuildTimer: ReturnType<typeof setTimeout> | null = null;
let folderTotalsDirty = false;
let lastRevAt = 0;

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

  const bumpRev = (immediate: boolean) => {
    const now = performance.now();
    const throttle = get().entries.size > 50_000 ? REV_THROTTLE_LARGE_MS : REV_THROTTLE_MS;
    if (immediate || lastRevAt === 0 || now - lastRevAt >= throttle) {
      if (revTimer !== null) {
        clearTimeout(revTimer);
        revTimer = null;
      }
      lastRevAt = now;
      set((s) => ({ rev: s.rev + 1 }));
      return;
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
    s.entryMeta.clear();
    s.extCounts.clear();
    s.folderTotals.clear();
    s.folderBytes.clear();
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
    const { entries, folderTotals, folderBytes } = get();
    folderTotals.clear();
    folderBytes.clear();
    for (const e of entries.values()) {
      if (e.kind !== "file") continue;
      let p = e.parentId;
      let depth = 0;
      while (p && depth < 128) {
        folderTotals.set(p, (folderTotals.get(p) ?? 0) + 1);
        folderBytes.set(p, (folderBytes.get(p) ?? 0) + e.size);
        p = entries.get(p)?.parentId ?? null;
        depth++;
      }
    }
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
          bumpRev(false);
        }
      }, FOLDER_REBUILD_MS);
    }
  };

  const index = (list: FsEntry[], reset: boolean, immediateRev = false) => {
    const s = get();
    const { entries, children, entryMeta, viewCounts, extCounts, folderTotals, folderBytes } = s;
    const wasEmpty = entries.size === 0;
    if (reset) clearIndexes();

    let needsFolderRebuild = false;
    for (const e of list) {
      const prev = entries.get(e.id);
      const ext = e.kind === "file" ? extOf(e.name) : "";
      if (prev) {
        const prevMeta = entryMeta.get(e.id);
        applyCountsDelta(viewCounts, extCounts, prev, prevMeta?.ext ?? "", -1);
        if (prev.parentId !== e.parentId) {
          const oldSibs = children.get(prev.parentId);
          if (oldSibs) {
            const idx = oldSibs.indexOf(e.id);
            if (idx >= 0) oldSibs.splice(idx, 1);
          }
          const newSibs = children.get(e.parentId);
          if (newSibs) newSibs.push(e.id);
          else children.set(e.parentId, [e.id]);
          needsFolderRebuild = true;
        }
      } else {
        const arr = children.get(e.parentId);
        if (arr) arr.push(e.id);
        else children.set(e.parentId, [e.id]);
      }
      entries.set(e.id, e);
      entryMeta.set(e.id, {
        nameKey: e.name.toLowerCase(),
        modMs: e.modified ? Date.parse(e.modified) : 0,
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
      } else if (e.kind === "file" && prev.size !== e.size) {
        const delta = e.size - prev.size;
        let p = e.parentId;
        let depth = 0;
        while (p && depth < 128) {
          folderBytes.set(p, Math.max(0, (folderBytes.get(p) ?? 0) + delta));
          p = entries.get(p)?.parentId ?? null;
          depth++;
        }
      }
    }
    if (needsFolderRebuild || (immediateRev && folderTotalsDirty)) {
      scheduleFolderRebuild(immediateRev || reset);
    }
    if (list.length > 0 || reset) {
      bumpRev(immediateRev || reset || wasEmpty);
    }
  };

  const pullEntries = async (sessionId: string, token: number) => {
    if (pulling) {
      pullAgain = true;
      return;
    }
    pulling = true;
    try {
      while (token === pullToken) {
        pullAgain = false;
        const page = await bridge().getEntriesPage(sessionId, pullCursor, PULL_PAGE_SIZE);
        if (token !== pullToken) return;
        pullCursor = page.nextCursor;
        if (page.entries.length > 0) {
          index(page.entries, false, !page.hasMore);
        } else if (!page.hasMore) {
          if (folderTotalsDirty) rebuildFolderTotals();
          bumpRev(true);
        }
        if (page.hasMore) {
          // Yield to the browser so scrolling, clicks, and previews stay smooth.
          await new Promise<void>((r) => setTimeout(r, 16));
          continue;
        }
        if (!pullAgain) break;
      }
    } catch (err) {
      if (token === pullToken && get().session?.id === sessionId) {
        handleActionError(err);
      }
    } finally {
      if (token === pullToken) pulling = false;
    }
  };

  const resetAndPull = (sessionId: string) => {
    const token = ++pullToken;
    pullCursor = 0;
    pulling = false;
    pullAgain = false;
    clearIndexes();
    bumpRev(true);
    void pullEntries(sessionId, token);
  };

  const onEvent = (ev: ScanEvent) => {
    const cur = get().session;
    if (!cur) return;
    if (ev.type === "progress") {
      if (ev.session.id !== cur.id) return;
      set({ session: ev.session });
      if (get().mode === "tauri") {
        const expected = ev.session.counts.found + ev.session.counts.folders;
        if (expected > get().entries.size || ev.session.state !== "running") {
          void pullEntries(ev.session.id, pullToken);
        }
      }
      return;
    }
    if (ev.sessionId !== cur.id) return;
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
    screen: "home",
    devices: [],
    devicesLoading: true,
    devicesError: null,
    startingScanTarget: null,
    session: null,
    entries: new Map(),
    children: new Map(),
    entryMeta: new Map(),
    viewCounts: emptyCounts(),
    extCounts: new Map(),
    folderTotals: new Map(),
    folderBytes: new Map(),
    rev: 0,
    switchingCheckpoint: false,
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
    toasts: [],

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
        const s = await bridge().startScan({ deviceId, partitionId, mode });
        await get().openSession(s);
      } catch (err) {
        handleActionError(err, () => void get().startScan(deviceId, partitionId, mode));
      } finally {
        set({ startingScanTarget: null });
      }
    },

    async openSession(s) {
      const epoch = ++sessionEpoch;
      unsubscribeScan?.();
      unsubscribeScan = null;
      const token = ++pullToken;
      pullCursor = 0;
      pulling = false;
      pullAgain = false;
      clearIndexes();
      set({
        session: s,
        screen: "workspace",
        rev: 0,
        switchingCheckpoint: false,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        focusedId: null,
        selection: new Set(),
        detailOpen: false,
        detailTab: "preview",
        recoveryOpen: false,
        recoveryIds: null,
      });
      try {
        const unsub = await bridge().onScanEvent(s.id, onEvent);
        if (epoch !== sessionEpoch) {
          unsub();
          return;
        }
        unsubscribeScan = unsub;
        if (get().mode === "tauri") {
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
      pulling = false;
      pullAgain = false;
      unsubscribeScan?.();
      unsubscribeScan = null;
      clearIndexes();
      set({
        session: null,
        screen: "home",
        selection: new Set(),
        focusedId: null,
        rev: 0,
        switchingCheckpoint: false,
        detailOpen: false,
        recoveryOpen: false,
        recoveryIds: null,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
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
        if (get().mode === "tauri") {
          resetAndPull(s.id);
        } else {
          const all = await bridge().getEntries(s.id);
          if (epoch !== sessionEpoch) return;
          index(all, true, true);
        }
        set({ session: next, selection: new Set(), focusedId: null, folderId: null, view: { kind: "all" } });
      } catch (err) {
        if (epoch === sessionEpoch) handleActionError(err);
      } finally {
        if (epoch === sessionEpoch) set({ switchingCheckpoint: false });
      }
    },

    setView(view) {
      set({ view, folderId: null });
    },
    openFolder(id) {
      set({ folderId: id, view: id === null ? { kind: "all" } : null });
    },
    setFilters(f) {
      set((s) => ({ filters: { ...s.filters, ...f } }));
    },
    setSort(key) {
      set((s) => ({ sort: { key, dir: s.sort.key === key ? (s.sort.dir === 1 ? -1 : 1) : key === "name" || key === "source" ? 1 : -1 } }));
    },
    setLayout(layout) {
      set({ layout });
    },
    focus(id) {
      set((s) => ({ focusedId: id, detailOpen: id !== null ? true : s.detailOpen }));
    },
    toggleSelect(ids, on) {
      set((s) => {
        const next = new Set(s.selection);
        for (const id of ids) {
          if (on) next.add(id);
          else next.delete(id);
        }
        return { selection: next };
      });
    },
    clearSelection() {
      set({ selection: new Set() });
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
    toast(text, tone = "neutral") {
      const id = ++toastSeq;
      set((s) => ({ toasts: [...s.toasts.slice(-2), { id, text, tone }] }));
      setTimeout(() => get().dismissToast(id), tone === "error" ? 6000 : 3500);
    },
    dismissToast(id) {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    },
  };
});
