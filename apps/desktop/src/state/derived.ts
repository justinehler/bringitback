import { useMemo } from "react";
import type { FsEntry } from "@/api/bridge";
import { useApp, type EntryMeta, type Filters, type SmartView, type SortKey, type ViewCounts } from "./store";

export type { ViewCounts };

type Children = Map<string | null, string[]>;
type Entries = Map<string, FsEntry>;

export const NAME_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const NATURAL_SORT_LIMIT = 5_000;
const EMPTY_SELECTION_MAP = new Map<string, number>();

export function roots(entries: Entries, children: Children) {
  const top = (children.get(null) ?? []).map((id) => entries.get(id)!).filter(Boolean);
  const root = top.find((e) => e.kind === "folder" && e.source.tier !== "orphan") ?? null;
  const lost = top.find((e) => e.kind === "folder" && e.source.tier === "orphan") ?? null;
  return { root, lost };
}

export function descendantFiles(children: Children, entries: Entries, id: string): string[] {
  const out: string[] = [];
  const visited = new Set<string>([id]);
  const stack = [id];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const c of children.get(cur) ?? []) {
      const e = entries.get(c);
      if (!e) continue;
      if (e.kind === "folder") {
        if (!visited.has(c)) {
          visited.add(c);
          stack.push(c);
        }
      } else {
        out.push(c);
      }
    }
  }
  return out;
}

function hasMatchingDescendant(
  children: Children,
  entries: Entries,
  entryMeta: Map<string, EntryMeta>,
  id: string,
  f: Filters,
  text: string,
  cutoffMs: number,
): boolean {
  const visited = new Set<string>([id]);
  const stack = [id];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const c of children.get(cur) ?? []) {
      const e = entries.get(c);
      if (!e) continue;
      if (e.kind === "folder") {
        if (!visited.has(c)) {
          visited.add(c);
          stack.push(c);
        }
      } else if (matches(e, entryMeta.get(c), f, text, cutoffMs)) {
        return true;
      }
    }
  }
  return false;
}

export function pathOf(entries: Entries, id: string | null): FsEntry[] {
  const out: FsEntry[] = [];
  let cur = id ? entries.get(id) : undefined;
  let guard = 0;
  while (cur && guard < 128) {
    out.unshift(cur);
    cur = cur.parentId ? entries.get(cur.parentId) : undefined;
    guard++;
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

function matches(e: FsEntry, meta: EntryMeta | undefined, f: Filters, text: string, cutoffMs: number): boolean {
  if (f.deletedOnly && !e.deleted) return false;
  if (f.hideOverwritten && e.health === "overwritten") return false;
  if (f.sizeRange !== "all") {
    if (f.sizeRange === "lt1m" && e.size >= MB) return false;
    if (f.sizeRange === "gt1m" && e.size < MB) return false;
    if (f.sizeRange === "gt10m" && e.size < 10 * MB) return false;
    if (f.sizeRange === "gt100m" && e.size < 100 * MB) return false;
    if (f.sizeRange === "gt1g" && e.size < GB) return false;
  }
  if (cutoffMs > 0) {
    const ts = meta ? meta.modMs : e.modified ? Date.parse(e.modified) : 0;
    if (!ts || ts < cutoffMs) return false;
  }
  if (f.ext !== "all") {
    const ext = meta ? meta.ext : entryExt(e.name);
    if (ext !== f.ext) return false;
  }
  if (text) {
    const nameKey = meta ? meta.nameKey : e.name.toLowerCase();
    if (!nameKey.includes(text)) return false;
  }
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
  const extCounts = useApp((s) => s.extCounts);
  return useMemo(() => {
    void rev;
    return [...extCounts.entries()]
      .map(([ext, count]) => ({ ext, count }))
      .sort((a, b) => b.count - a.count || (a.ext < b.ext ? -1 : a.ext > b.ext ? 1 : 0))
      .slice(0, 24);
  }, [rev, extCounts]);
}

function fastNameCmp(a: FsEntry, b: FsEntry, entryMeta: Map<string, EntryMeta>, natural: boolean): number {
  if (natural) return NAME_COLLATOR.compare(a.name, b.name);
  const ka = entryMeta.get(a.id)?.nameKey ?? a.name.toLowerCase();
  const kb = entryMeta.get(b.id)?.nameKey ?? b.name.toLowerCase();
  return ka < kb ? -1 : ka > kb ? 1 : 0;
}

function compare(
  key: SortKey,
  dir: 1 | -1,
  entryMeta: Map<string, EntryMeta>,
  natural: boolean,
  folderBytes?: Map<string, number>,
) {
  return (a: FsEntry, b: FsEntry) => {
    let d = 0;
    switch (key) {
      case "name":
        d = fastNameCmp(a, b, entryMeta, natural);
        break;
      case "health":
        d = HEALTH_RANK[a.health] - HEALTH_RANK[b.health];
        break;
      case "size": {
        const sa = a.kind === "folder" && folderBytes ? (folderBytes.get(a.id) ?? 0) : a.size;
        const sb = b.kind === "folder" && folderBytes ? (folderBytes.get(b.id) ?? 0) : b.size;
        d = sa - sb;
        break;
      }
      case "modified": {
        const ma = entryMeta.get(a.id)?.modMs ?? (a.modified ? Date.parse(a.modified) : 0);
        const mb = entryMeta.get(b.id)?.modMs ?? (b.modified ? Date.parse(b.modified) : 0);
        d = ma - mb;
        break;
      }
      case "source":
        d = SOURCE_RANK[a.source.tier] - SOURCE_RANK[b.source.tier];
        break;
    }
    if (d === 0 && key !== "name") d = fastNameCmp(a, b, entryMeta, natural);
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
  const entryMeta = useApp((s) => s.entryMeta);
  const folderBytes = useApp((s) => s.folderBytes);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);

  return useMemo(() => {
    void rev;
    const text = filters.text.trim().toLowerCase();
    const nowMs = Date.now();
    const cutoffMs =
      filters.dateRange === "all"
        ? 0
        : filters.dateRange === "24h"
          ? nowMs - DAY_MS
          : filters.dateRange === "7d"
            ? nowMs - 7 * DAY_MS
            : filters.dateRange === "30d"
              ? nowMs - 30 * DAY_MS
              : nowMs - 365 * DAY_MS;

    const { lost } = roots(entries, children);
    const listFolder = (fid: string): ListingResult => {
      const kids = (children.get(fid) ?? []).map((id) => entries.get(id)!).filter(Boolean);
      const active = filtersActive(filters);
      const folders = kids.filter(
        (k) =>
          k.kind === "folder" &&
          (!active || hasMatchingDescendant(children, entries, entryMeta, k.id, filters, text, cutoffMs)),
      );
      const files = kids.filter((k) => k.kind === "file" && matches(k, entryMeta.get(k.id), filters, text, cutoffMs));
      const naturalFolders = folders.length <= NATURAL_SORT_LIMIT;
      const naturalFiles = files.length <= NATURAL_SORT_LIMIT;
      folders.sort(
        compare(
          sort.key === "size" ? "size" : "name",
          sort.key === "name" || sort.key === "size" ? sort.dir : 1,
          entryMeta,
          naturalFolders,
          folderBytes,
        ),
      );
      files.sort(compare(sort.key, sort.dir, entryMeta, naturalFiles));
      return { items: [...folders, ...files], mode: "folder", fileCount: files.length };
    };

    if (folderId) return listFolder(folderId);
    const v = view ?? { kind: "all" as const };
    if (v.kind === "lost") return lost ? listFolder(lost.id) : { items: [], mode: "folder", fileCount: 0 };

    const items: FsEntry[] = [];
    const active = filtersActive(filters);
    for (const e of entries.values()) {
      if (e.kind !== "file" || !inView(e, v)) continue;
      if (active && !matches(e, entryMeta.get(e.id), filters, text, cutoffMs)) continue;
      items.push(e);
    }
    const natural = items.length <= NATURAL_SORT_LIMIT;
    items.sort(compare(sort.key, sort.dir, entryMeta, natural));
    return { items, mode: "view", fileCount: items.length };
  }, [rev, entries, children, entryMeta, folderBytes, view, folderId, filters, sort]);
}

export function useViewCounts(): ViewCounts {
  const rev = useApp((s) => s.rev);
  const viewCounts = useApp((s) => s.viewCounts);
  return useMemo(() => {
    void rev;
    return {
      all: viewCounts.all,
      deleted: viewCounts.deleted,
      byCategory: { ...viewCounts.byCategory },
      carved: viewCounts.carved,
      carvedBy: { ...viewCounts.carvedBy },
      checkpoints: viewCounts.checkpoints,
      lost: viewCounts.lost,
    };
  }, [rev, viewCounts]);
}

/** Per-folder file totals, recursive byte sizes, and selected counts. */
export function useFolderSelection() {
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  const folderTotals = useApp((s) => s.folderTotals);
  const folderBytes = useApp((s) => s.folderBytes);
  const selection = useApp((s) => s.selection);

  const selected = useMemo(() => {
    void rev;
    if (selection.size === 0) return EMPTY_SELECTION_MAP;
    const s = new Map<string, number>();
    for (const id of selection) {
      let p = entries.get(id)?.parentId ?? null;
      let guard = 0;
      while (p && guard < 128) {
        s.set(p, (s.get(p) ?? 0) + 1);
        p = entries.get(p)?.parentId ?? null;
        guard++;
      }
    }
    return s;
  }, [selection, entries, rev]);

  return { totals: folderTotals, bytes: folderBytes, selected };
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
    if (selection.size === 0) return { count: 0, bytes: 0, partial: 0, overwritten: 0 };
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
