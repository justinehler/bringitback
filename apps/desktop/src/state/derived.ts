import { useMemo } from "react";
import type { DuplicateGroupInfo, FsEntry } from "@/api/bridge";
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

function hasMatchingDescendant(children: Children, entries: Entries, entryMeta: Map<string, EntryMeta>, id: string, ctx: MatchCtx): boolean {
  const visited = new Set<string>([id]);
  const stack = [id];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const c of children.get(cur) ?? []) {
      const e = entries.get(c);
      if (!e) continue;
      if (e.kind === "folder") {
        if (!visited.has(c) && !(ctx.isSystem && ctx.isSystem(e))) {
          visited.add(c);
          stack.push(c);
        }
      } else if (matches(e, entryMeta.get(c), ctx)) {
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

/* ------------------------- system & cache paths -------------------------- */

/** Folder names whose whole subtree is OS / developer noise. */
const SYSTEM_FOLDERS = new Set([
  ".spotlight-v100",
  ".fseventsd",
  ".trashes",
  ".temporaryitems",
  "$recycle.bin",
  "system volume information",
  "node_modules",
  "caches",
]);
/** File names that are OS bookkeeping, not user data. */
const SYSTEM_FILES = new Set([".ds_store", "thumbs.db", "desktop.ini", ".localized"]);

function isSystemName(nameKey: string, kind: FsEntry["kind"]): boolean {
  if (kind === "folder") return SYSTEM_FOLDERS.has(nameKey);
  // AppleDouble resource forks: "._photo.jpg" (and the ".__" variants).
  return SYSTEM_FILES.has(nameKey) || nameKey.startsWith("._");
}

/**
 * Builds a tester for "is this entry a system / cache file or inside one?".
 * Folder verdicts are memoized, so a full pass stays O(entries) even on deep trees.
 */
export function makeSystemTester(entries: Entries, entryMeta: Map<string, EntryMeta>): (e: FsEntry) => boolean {
  const folderVerdict = new Map<string, boolean>();
  const nameKey = (e: FsEntry) => entryMeta.get(e.id)?.nameKey ?? e.name.toLowerCase();
  const folderIsSystem = (id: string | null): boolean => {
    const chain: string[] = [];
    let cur = id;
    let verdict = false;
    let guard = 0;
    while (cur && guard < 128) {
      const cached = folderVerdict.get(cur);
      if (cached !== undefined) {
        verdict = cached;
        break;
      }
      const f = entries.get(cur);
      if (!f) break;
      if (isSystemName(nameKey(f), "folder")) {
        verdict = true;
        folderVerdict.set(cur, true);
        break;
      }
      chain.push(cur);
      cur = f.parentId;
      guard++;
    }
    for (const c of chain) folderVerdict.set(c, verdict);
    return verdict;
  };
  return (e) => {
    if (e.kind === "folder") return folderIsSystem(e.id);
    if (e.source.tier === "carved") return false;
    return isSystemName(nameKey(e), "file") || folderIsSystem(e.parentId);
  };
}

/* -------------------------------- matching ------------------------------- */

interface MatchCtx {
  f: Filters;
  text: string;
  cutoffMs: number;
  isSystem: ((e: FsEntry) => boolean) | null;
}

function inType(e: FsEntry, t: Filters["typeFilter"]): boolean {
  switch (t) {
    case "all":
      return true;
    case "docs":
      return e.category === "document" || e.category === "text" || e.category === "code" || e.category === "archive";
    default:
      return e.category === t;
  }
}

function matches(e: FsEntry, meta: EntryMeta | undefined, ctx: MatchCtx): boolean {
  const { f, text, cutoffMs } = ctx;
  if (f.deletedOnly && !e.deleted) return false;
  if (f.hideOverwritten && e.health === "overwritten") return false;
  if (f.typeFilter !== "all" && !inType(e, f.typeFilter)) return false;
  if (f.sizeRange !== "all") {
    if (f.sizeRange === "lt1m" && e.size >= MB) return false;
    if (f.sizeRange === "gt1m" && e.size < MB) return false;
    if (f.sizeRange === "gt10m" && e.size < 10 * MB) return false;
    if (f.sizeRange === "gt50m" && e.size < 50 * MB) return false;
    if (f.sizeRange === "gt100m" && e.size < 100 * MB) return false;
    if (f.sizeRange === "gt1g" && e.size < GB) return false;
  }
  if (cutoffMs > 0) {
    // "Deleted" basis compares the deletion time when the file system recorded one.
    const ts =
      f.dateBasis === "deleted" && e.deletedAt
        ? Date.parse(e.deletedAt)
        : meta
          ? meta.modMs
          : e.modified
            ? Date.parse(e.modified)
            : 0;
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
  if (ctx.isSystem && ctx.isSystem(e)) return false;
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
  f.deletedOnly ||
  f.hideOverwritten ||
  f.hideSystemFiles ||
  f.dateRange !== "all" ||
  f.sizeRange !== "all" ||
  f.typeFilter !== "all" ||
  f.ext !== "all" ||
  f.text.trim() !== "";

/**
 * Descendant file ids of `folderId` that satisfy the active filters and duplicate-folding
 * rules, so folder checkboxes and Select-All only pick what the user is actually looking at.
 */
export function matchingDescendantFiles(
  children: Children,
  entries: Entries,
  entryMeta: Map<string, EntryMeta>,
  folderId: string,
  filters: Filters,
  hideDup: Set<string> | null,
): string[] {
  const active = filtersActive(filters);
  if (!active && !hideDup) return descendantFiles(children, entries, folderId);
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
  const ctx: MatchCtx = { f: filters, text, cutoffMs, isSystem: filters.hideSystemFiles ? makeSystemTester(entries, entryMeta) : null };

  const out: string[] = [];
  const seen = new Set<string>([folderId]);
  const stack: string[] = [folderId];
  while (stack.length) {
    const id = stack.pop()!;
    const kids = children.get(id);
    if (!kids) continue;
    for (const cid of kids) {
      const e = entries.get(cid);
      if (!e) continue;
      if (e.kind === "folder") {
        if (ctx.isSystem && ctx.isSystem(e)) continue;
        if (!seen.has(cid)) {
          seen.add(cid);
          stack.push(cid);
        }
      } else {
        if (hideDup && hideDup.has(cid)) continue;
        if (active && !matches(e, entryMeta.get(cid), ctx)) continue;
        out.push(cid);
      }
    }
  }
  return out;
}

/* ------------------------------ duplicates ------------------------------- */

export interface DuplicateIndex {
  /** Non-canonical copies, hidden while folding is on. */
  hidden: Set<string>;
  /** Canonical id -> total identical copies (including itself). */
  copies: Map<string, number>;
  /** Number of extra copies across all groups. */
  extraCount: number;
  redundantBytes: number;
}

const EMPTY_DUP_INDEX: DuplicateIndex = { hidden: new Set(), copies: new Map(), extraCount: 0, redundantBytes: 0 };
const dupIndexCache = new WeakMap<DuplicateGroupInfo[], DuplicateIndex>();

/** O(groups) once per scan result; shared by every caller through a WeakMap cache. */
export function duplicateIndexOf(groups: DuplicateGroupInfo[]): DuplicateIndex {
  if (groups.length === 0) return EMPTY_DUP_INDEX;
  let idx = dupIndexCache.get(groups);
  if (idx) return idx;
  const hidden = new Set<string>();
  const copies = new Map<string, number>();
  let redundantBytes = 0;
  for (const g of groups) {
    if (g.duplicateIds.length === 0) continue;
    for (const id of g.duplicateIds) if (id !== g.canonicalId) hidden.add(id);
    copies.set(g.canonicalId, g.duplicateIds.length + 1);
    redundantBytes += g.redundantBytes;
  }
  idx = { hidden, copies, extraCount: hidden.size, redundantBytes };
  dupIndexCache.set(groups, idx);
  return idx;
}

export function useDuplicateIndex(): DuplicateIndex {
  const groups = useApp((s) => s.duplicateGroups);
  return duplicateIndexOf(groups);
}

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

function sortLarge(
  items: FsEntry[],
  key: SortKey,
  dir: 1 | -1,
  entryMeta: Map<string, EntryMeta>,
  folderBytes?: Map<string, number>,
): void {
  const n = items.length;
  const decorated = new Array<{ e: FsEntry; name: string; num: number }>(n);
  for (let i = 0; i < n; i++) {
    const e = items[i]!;
    const m = entryMeta.get(e.id);
    const name = m ? m.nameKey : e.name.toLowerCase();
    let num = 0;
    if (key === "size") {
      num = e.kind === "folder" && folderBytes ? (folderBytes.get(e.id) ?? 0) : e.size;
    } else if (key === "modified") {
      num = m ? m.modMs : e.modified ? Date.parse(e.modified) : 0;
    } else if (key === "health") {
      num = HEALTH_RANK[e.health];
    } else if (key === "source") {
      num = SOURCE_RANK[e.source.tier];
    }
    decorated[i] = { e, name, num };
  }
  if (key === "name") {
    decorated.sort((a, b) => (a.name < b.name ? -dir : a.name > b.name ? dir : 0));
  } else {
    decorated.sort((a, b) => {
      const d = a.num - b.num;
      if (d !== 0) return d * dir;
      return a.name < b.name ? -dir : a.name > b.name ? dir : 0;
    });
  }
  for (let i = 0; i < n; i++) {
    items[i] = decorated[i]!.e;
  }
}

function sortEntries(
  items: FsEntry[],
  key: SortKey,
  dir: 1 | -1,
  entryMeta: Map<string, EntryMeta>,
  folderBytes?: Map<string, number>,
): void {
  if (items.length <= 1) return;
  if (items.length <= NATURAL_SORT_LIMIT) {
    items.sort(compare(key, dir, entryMeta, true, folderBytes));
  } else {
    sortLarge(items, key, dir, entryMeta, folderBytes);
  }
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
  const viewCounts = useApp((s) => s.viewCounts);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const foldDuplicates = useApp((s) => s.foldDuplicates);
  const dupIndex = useDuplicateIndex();

  return useMemo(() => {
    void rev;
    const text = filters.text.trim().toLowerCase();
    const hideDup = foldDuplicates && dupIndex.hidden.size > 0 ? dupIndex.hidden : null;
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
    const ctx: MatchCtx = { f: filters, text, cutoffMs, isSystem: filters.hideSystemFiles ? makeSystemTester(entries, entryMeta) : null };

    const { lost } = roots(entries, children);
    const listFolder = (fid: string): ListingResult => {
      const kids = (children.get(fid) ?? []).map((id) => entries.get(id)!).filter(Boolean);
      const active = filtersActive(filters);
      const folders = kids.filter(
        (k) =>
          k.kind === "folder" &&
          !(ctx.isSystem && ctx.isSystem(k)) &&
          (!active || hasMatchingDescendant(children, entries, entryMeta, k.id, ctx)),
      );
      const files = kids.filter(
        (k) => k.kind === "file" && !(hideDup && hideDup.has(k.id)) && (!active || matches(k, entryMeta.get(k.id), ctx)),
      );
      sortEntries(
        folders,
        sort.key === "size" ? "size" : "name",
        sort.key === "name" || sort.key === "size" ? sort.dir : 1,
        entryMeta,
        folderBytes,
      );
      sortEntries(files, sort.key, sort.dir, entryMeta);
      return { items: [...folders, ...files], mode: "folder", fileCount: files.length };
    };

    if (folderId) return listFolder(folderId);
    const v = view ?? { kind: "all" as const };
    if (v.kind === "lost") return lost ? listFolder(lost.id) : { items: [], mode: "folder", fileCount: 0 };
    if (
      (v.kind === "deleted" && viewCounts.deleted === 0) ||
      (v.kind === "carved" && viewCounts.carved === 0) ||
      (v.kind === "checkpoints" && viewCounts.checkpoints === 0)
    ) {
      return { items: [], mode: "view", fileCount: 0 };
    }

    const items: FsEntry[] = [];
    const active = filtersActive(filters);
    for (const e of entries.values()) {
      if (e.kind !== "file" || !inView(e, v)) continue;
      if (hideDup && hideDup.has(e.id)) continue;
      if (active && !matches(e, entryMeta.get(e.id), ctx)) continue;
      items.push(e);
    }
    sortEntries(items, sort.key, sort.dir, entryMeta);
    return { items, mode: "view", fileCount: items.length };
  }, [rev, entries, children, entryMeta, folderBytes, viewCounts, view, folderId, filters, sort, foldDuplicates, dupIndex]);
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
