import { useMemo } from "react";
import type { FsEntry } from "@/api/bridge";
import { useApp, type Filters, type SmartView, type SortKey } from "./store";

type Children = Map<string | null, string[]>;
type Entries = Map<string, FsEntry>;

export function roots(entries: Entries, children: Children) {
  const top = (children.get(null) ?? []).map((id) => entries.get(id)!).filter(Boolean);
  const root = top.find((e) => e.kind === "folder" && e.source.tier !== "orphan") ?? null;
  const lost = top.find((e) => e.kind === "folder" && e.source.tier === "orphan") ?? null;
  return { root, lost };
}

export function descendantFiles(children: Children, entries: Entries, id: string): string[] {
  const out: string[] = [];
  const stack = [id];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const c of children.get(cur) ?? []) {
      const e = entries.get(c);
      if (!e) continue;
      if (e.kind === "folder") stack.push(c);
      else out.push(c);
    }
  }
  return out;
}

export function pathOf(entries: Entries, id: string | null): FsEntry[] {
  const out: FsEntry[] = [];
  let cur = id ? entries.get(id) : undefined;
  while (cur) {
    out.unshift(cur);
    cur = cur.parentId ? entries.get(cur.parentId) : undefined;
  }
  return out;
}

export function displayPath(entries: Entries, e: FsEntry): string {
  if (e.source.tier === "carved") return `Raw scan · 0x${e.source.offset.toString(16)}`;
  const parts = pathOf(entries, e.parentId).filter((p) => p.parentId !== null || p.source.tier === "orphan");
  return "/" + parts.map((p) => p.name).join("/");
}

const HEALTH_RANK = { intact: 0, partial: 1, unknown: 2, overwritten: 3 } as const;
const SOURCE_RANK = { live: 0, deletedRecord: 1, checkpoint: 2, snapshot: 3, orphan: 4, carved: 5 } as const;

const MB = 1_000_000;
const GB = 1_000_000_000;
const DAY_MS = 86_400_000;

export function entryExt(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx > 0 && idx < name.length - 1 ? name.slice(idx + 1).toLowerCase() : "";
}

function matches(e: FsEntry, f: Filters, text: string, nowMs: number): boolean {
  if (f.deletedOnly && !e.deleted) return false;
  if (f.hideOverwritten && e.health === "overwritten") return false;
  if (f.sizeRange !== "all") {
    if (f.sizeRange === "lt1m" && e.size >= MB) return false;
    if (f.sizeRange === "gt1m" && e.size < MB) return false;
    if (f.sizeRange === "gt10m" && e.size < 10 * MB) return false;
    if (f.sizeRange === "gt100m" && e.size < 100 * MB) return false;
    if (f.sizeRange === "gt1g" && e.size < GB) return false;
  }
  if (f.dateRange !== "all") {
    const ts = e.modified ? Date.parse(e.modified) : 0;
    const cutoff =
      f.dateRange === "24h"
        ? nowMs - DAY_MS
        : f.dateRange === "7d"
          ? nowMs - 7 * DAY_MS
          : f.dateRange === "30d"
            ? nowMs - 30 * DAY_MS
            : nowMs - 365 * DAY_MS;
    if (!ts || ts < cutoff) return false;
  }
  if (f.ext !== "all" && entryExt(e.name) !== f.ext) return false;
  if (text && !e.name.toLowerCase().includes(text)) return false;
  return true;
}

function inView(e: FsEntry, v: SmartView): boolean {
  switch (v.kind) {
    case "all":
      return true;
    case "deleted":
      return e.deleted;
    case "category":
      return v.category === "document" ? e.category === "document" || e.category === "text" || e.category === "code" : e.category === v.category;
    case "carved":
      if (e.source.tier !== "carved") return false;
      if (!v.category) return true;
      return v.category === "document" ? e.category === "document" || e.category === "text" : e.category === v.category;
    case "checkpoints":
      return e.source.tier === "checkpoint" || e.source.tier === "snapshot";
    case "lost":
      return e.source.tier === "orphan";
  }
}

export const filtersActive = (f: Filters) =>
  f.deletedOnly || f.hideOverwritten || f.dateRange !== "all" || f.sizeRange !== "all" || f.ext !== "all" || f.text.trim() !== "";

export function useAvailableExtensions(): Array<{ ext: string; count: number }> {
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  return useMemo(() => {
    void rev;
    const map = new Map<string, number>();
    for (const e of entries.values()) {
      if (e.kind !== "file") continue;
      const ext = entryExt(e.name);
      if (ext) map.set(ext, (map.get(ext) ?? 0) + 1);
    }
    return [...map.entries()]
      .map(([ext, count]) => ({ ext, count }))
      .sort((a, b) => b.count - a.count || a.ext.localeCompare(b.ext))
      .slice(0, 24);
  }, [rev, entries]);
}

function compare(key: SortKey, dir: 1 | -1) {
  return (a: FsEntry, b: FsEntry) => {
    let d = 0;
    switch (key) {
      case "name":
        d = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
        break;
      case "health":
        d = HEALTH_RANK[a.health] - HEALTH_RANK[b.health];
        break;
      case "size":
        d = a.size - b.size;
        break;
      case "modified":
        d = (a.modified ? Date.parse(a.modified) : 0) - (b.modified ? Date.parse(b.modified) : 0);
        break;
      case "source":
        d = SOURCE_RANK[a.source.tier] - SOURCE_RANK[b.source.tier];
        break;
    }
    if (d === 0 && key !== "name") d = a.name.localeCompare(b.name, undefined, { numeric: true });
    return d * dir;
  };
}

export interface ListingResult {
  items: FsEntry[];
  mode: "folder" | "view";
  /** Total files (not folders) in the listing. */
  fileCount: number;
}

/** Entries shown in the center browser for the current folder / smart view, filters and sort. */
export function useListing(): ListingResult {
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);

  return useMemo(() => {
    const text = filters.text.trim().toLowerCase();
    const nowMs = Date.now();
    const cmp = compare(sort.key, sort.dir);
    const { lost } = roots(entries, children);
    const listFolder = (fid: string): ListingResult => {
      const kids = (children.get(fid) ?? []).map((id) => entries.get(id)!).filter(Boolean);
      const active = filtersActive(filters);
      const folders = kids.filter((k) => k.kind === "folder" && (!active || descendantFiles(children, entries, k.id).some((d) => matches(entries.get(d)!, filters, text, nowMs))));
      const files = kids.filter((k) => k.kind === "file" && matches(k, filters, text, nowMs));
      folders.sort(compare("name", sort.key === "name" ? sort.dir : 1));
      files.sort(cmp);
      return { items: [...folders, ...files], mode: "folder", fileCount: files.length };
    };
    void rev;
    if (folderId) return listFolder(folderId);
    const v = view ?? { kind: "all" as const };
    if (v.kind === "lost") return lost ? listFolder(lost.id) : { items: [], mode: "folder", fileCount: 0 };
    const items: FsEntry[] = [];
    for (const e of entries.values()) if (e.kind === "file" && inView(e, v) && matches(e, filters, text, nowMs)) items.push(e);
    items.sort(cmp);
    return { items, mode: "view", fileCount: items.length };
  }, [rev, entries, children, view, folderId, filters, sort]);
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

export function useViewCounts(): ViewCounts {
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  return useMemo(() => {
    void rev;
    const c: ViewCounts = {
      all: 0,
      deleted: 0,
      byCategory: { photo: 0, video: 0, document: 0, audio: 0, archive: 0 },
      carved: 0,
      carvedBy: { photo: 0, video: 0, document: 0, archive: 0, audio: 0 },
      checkpoints: 0,
      lost: 0,
    };
    for (const e of entries.values()) {
      if (e.kind !== "file") continue;
      c.all++;
      if (e.deleted) c.deleted++;
      const cat = e.category === "text" || e.category === "code" ? "document" : e.category;
      if (cat in c.byCategory) c.byCategory[cat as keyof ViewCounts["byCategory"]]++;
      if (e.source.tier === "carved") {
        c.carved++;
        const k = e.category === "text" ? "document" : e.category;
        if (k in c.carvedBy) c.carvedBy[k as keyof ViewCounts["carvedBy"]]++;
      }
      if (e.source.tier === "checkpoint" || e.source.tier === "snapshot") c.checkpoints++;
      if (e.source.tier === "orphan") c.lost++;
    }
    return c;
  }, [rev, entries]);
}

/** Per-folder file totals and selected counts, for tri-state folder checkboxes. */
export function useFolderSelection() {
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  const selection = useApp((s) => s.selection);

  const totals = useMemo(() => {
    void rev;
    const t = new Map<string, number>();
    for (const e of entries.values()) {
      if (e.kind !== "file") continue;
      let p = e.parentId;
      while (p) {
        t.set(p, (t.get(p) ?? 0) + 1);
        p = entries.get(p)?.parentId ?? null;
      }
    }
    return t;
  }, [rev, entries]);

  const selected = useMemo(() => {
    const s = new Map<string, number>();
    for (const id of selection) {
      let p = entries.get(id)?.parentId ?? null;
      while (p) {
        s.set(p, (s.get(p) ?? 0) + 1);
        p = entries.get(p)?.parentId ?? null;
      }
    }
    return s;
  }, [selection, entries, rev]);

  return { totals, selected };
}

export function useSelectionSummary() {
  const selection = useApp((s) => s.selection);
  const entries = useApp((s) => s.entries);
  const rev = useApp((s) => s.rev);
  return useMemo(() => {
    void rev;
    let bytes = 0;
    let partial = 0;
    let overwritten = 0;
    for (const id of selection) {
      const e = entries.get(id);
      if (!e) continue;
      bytes += e.size;
      if (e.health === "partial") partial++;
      if (e.health === "overwritten") overwritten++;
    }
    return { count: selection.size, bytes, partial, overwritten };
  }, [selection, entries, rev]);
}
