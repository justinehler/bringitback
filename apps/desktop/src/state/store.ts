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

interface State {
  mode: "tauri" | "mock";
  theme: ThemePref;
  screen: "home" | "workspace";

  devices: DeviceInfo[];
  devicesLoading: boolean;
  devicesError: string | null;

  session: ScanSession | null;
  /** Mutable indexes; `rev` bumps whenever they change. */
  entries: Map<string, FsEntry>;
  children: Map<string | null, string[]>;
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

let unsubscribeScan: Unsubscribe | null = null;
let toastSeq = 0;

export const useApp = create<State & Actions>((set, get) => {
  const index = (list: FsEntry[], reset: boolean) => {
    const { entries, children } = get();
    if (reset) {
      entries.clear();
      children.clear();
    }
    for (const e of list) {
      const prev = entries.get(e.id);
      entries.set(e.id, e);
      if (!prev) {
        const arr = children.get(e.parentId);
        if (arr) arr.push(e.id);
        else children.set(e.parentId, [e.id]);
      }
    }
    set((s) => ({ rev: s.rev + 1 }));
  };

  const onEvent = (ev: ScanEvent) => {
    const cur = get().session;
    if (ev.type === "progress") {
      if (cur && ev.session.id === cur.id) set({ session: ev.session });
    } else if (cur && ev.sessionId === cur.id) {
      index(ev.entries, ev.type === "reset");
    }
  };

  const fail = (err: unknown) => {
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
    session: null,
    entries: new Map(),
    children: new Map(),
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
    advancedOpen: false,
    unlockPartitionId: null,
    recoveryOpen: false,
    recoveryIds: null,
    imagerOpen: false,
    imagerDeviceId: null,
    paletteOpen: false,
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
      try {
        const s = await bridge().startScan({ deviceId, partitionId, mode });
        await get().openSession(s);
      } catch (err) {
        fail(err);
      }
    },

    async openSession(s) {
      unsubscribeScan?.();
      unsubscribeScan = null;
      get().entries.clear();
      get().children.clear();
      set({
        session: s,
        screen: "workspace",
        rev: 0,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        focusedId: null,
        selection: new Set(),
        detailOpen: false,
        detailTab: "preview",
      });
      try {
        unsubscribeScan = await bridge().onScanEvent(s.id, onEvent);
        index(await bridge().getEntries(s.id), true);
      } catch (err) {
        fail(err);
      }
    },

    async closeSession() {
      const s = get().session;
      unsubscribeScan?.();
      unsubscribeScan = null;
      if (s && (s.state === "running" || s.state === "paused")) {
        try {
          await bridge().cancelScan(s.id);
        } catch {
          /* session already gone */
        }
      }
      get().entries.clear();
      get().children.clear();
      set({ session: null, screen: "home", selection: new Set(), focusedId: null, rev: 0 });
      void get().refreshDevices();
    },

    async setCheckpoint(xid) {
      const s = get().session;
      if (!s) return;
      set({ switchingCheckpoint: true });
      try {
        const next = await bridge().setCheckpoint(s.id, xid);
        // Entries for the new view arrive as a "reset" event; refetch as a fallback.
        index(await bridge().getEntries(s.id), true);
        set({ session: next, selection: new Set(), focusedId: null, folderId: null, view: { kind: "all" } });
      } catch (err) {
        fail(err);
      } finally {
        set({ switchingCheckpoint: false });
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
