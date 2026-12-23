import { useMemo, useRef } from "react";
import type { DuplicateGroupInfo, FsEntry, PerceptualDuplicateGroup, ScanSession } from "@/api/bridge";
import i18n from "@/i18n";
import { getNameCollator, isolateLtr } from "@/lib/format";
import { cutoffFor, parseDateBound, TIMELINE_MIN_MS, timelineBucketStarts, timelineUnitFor, type TimelineUnit } from "@/lib/timeBounds";
import { useApp, type EntryMeta, type Filters, type ListingFreezeMode, type SmartView, type SortKey, type ViewCounts } from "./store";

export type { ViewCounts };

type Children = Map<string | null, string[]>;
type Entries = Map<string, FsEntry>;

export const NAME_COLLATOR = {
  compare: (a: string, b: string) => getNameCollator().compare(a, b),
};
const NATURAL_SORT_LIMIT = 5_000;
const EMPTY_SELECTION_MAP = new Map<string, number>();
const EMPTY_SELECTION_SUMMARY = { count: 0, bytes: 0, partial: 0, overwritten: 0 } as const;

export function roots(entries: Entries, children: Children) {
  let root: FsEntry | null = null;
  let lost: FsEntry | null = null;
  for (const id of children.get(null) ?? []) {
    const e = entries.get(id);
    if (!e || e.kind !== "folder") continue;
    if (e.source.tier === "orphan") {
      if (!lost) lost = e;
    } else if (!root) {
      root = e;
    }
    if (root && lost) break;
  }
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
  if (e.source.tier === "carved") return i18n.t("browser.rawScanOffset", { offset: isolateLtr(`0x${e.source.offset.toString(16)}`) });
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
  /** Timeline bounds in ms (inclusive); null = open-ended. */
  fromMs: number | null;
  toMs: number | null;
  /** Backup-diff scope: only these ids match. */
  only: Set<string> | null;
  isSystem: ((e: FsEntry) => boolean) | null;
}

export { parseDateBound };

/** The timestamp the date filters and the timeline use: deletion time on the "deleted" basis, else last modified. */
export function entryTimestamp(e: FsEntry, meta: EntryMeta | undefined, basis: Filters["dateBasis"]): number {
  if (basis === "deleted" && e.deletedAt) return Date.parse(e.deletedAt) || 0;
  return meta ? meta.modMs : e.modified ? Date.parse(e.modified) || 0 : 0;
}

const onlySetCache = new WeakMap<string[], Set<string>>();
function onlySetOf(ids: string[] | null): Set<string> | null {
  if (!ids) return null;
  let set = onlySetCache.get(ids);
  if (!set) {
    set = new Set(ids);
    onlySetCache.set(ids, set);
  }
  return set;
}

function makeMatchCtx(filters: Filters, entries: Entries, entryMeta: Map<string, EntryMeta>): MatchCtx {
  return {
    f: filters,
    text: filters.text.trim().toLowerCase(),
    cutoffMs: cutoffFor(filters.dateRange, Date.now()),
    fromMs: parseDateBound(filters.dateFrom, false),
    toMs: parseDateBound(filters.dateTo, true),
    only: onlySetOf(filters.onlyEntryIds),
    isSystem: filters.hideSystemFiles ? makeSystemTester(entries, entryMeta) : null,
  };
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
  if (ctx.only && !ctx.only.has(e.id)) return false;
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
  if (ctx.fromMs !== null || ctx.toMs !== null) {
    const ts = entryTimestamp(e, meta, f.dateBasis);
    if (!ts) return false;
    if (ctx.fromMs !== null && ts < ctx.fromMs) return false;
    if (ctx.toMs !== null && ts > ctx.toMs) return false;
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
  f.dateFrom !== null ||
  f.dateTo !== null ||
  f.onlyEntryIds !== null ||
  f.dateRange !== "all" ||
  f.sizeRange !== "all" ||
  f.typeFilter !== "all" ||
  f.ext !== "all" ||
  f.text.trim() !== "";

/**
 * Descendant file ids of `folderId` that satisfy the active filters and duplicate-folding
 * rules, so folder checkboxes and Select-All only pick what the user is actually looking at.
 */
/** Counts matching (and currently selected) descendant files without allocating an ID array. */
export function matchingDescendantCounts(
  children: Children,
  entries: Entries,
  entryMeta: Map<string, EntryMeta>,
  folderId: string,
  filters: Filters,
  hideDup: Set<string> | null,
  selection: ReadonlySet<string>,
): { selectable: number; selected: number } {
  const active = filtersActive(filters);
  const ctx = makeMatchCtx(filters, entries, entryMeta);
  let selectable = 0;
  let selected = 0;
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
        selectable++;
        if (selection.has(cid)) selected++;
      }
    }
  }
  return { selectable, selected };
}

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
  const ctx = makeMatchCtx(filters, entries, entryMeta);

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

const perceptualIndexCache = new WeakMap<PerceptualDuplicateGroup[], DuplicateIndex>();

export function perceptualIndexOf(groups: PerceptualDuplicateGroup[]): DuplicateIndex {
  if (groups.length === 0) return EMPTY_DUP_INDEX;
  let idx = perceptualIndexCache.get(groups);
  if (idx) return idx;
  const hidden = new Set<string>();
  const copies = new Map<string, number>();
  for (const g of groups) {
    if (g.duplicateIds.length === 0) continue;
    for (const id of g.duplicateIds) if (id !== g.primaryId) hidden.add(id);
    copies.set(g.primaryId, g.duplicateIds.length + 1);
  }
  idx = { hidden, copies, extraCount: hidden.size, redundantBytes: 0 };
  perceptualIndexCache.set(groups, idx);
  return idx;
}

export function usePerceptualDuplicateIndex(): DuplicateIndex {
  const groups = useApp((s) => s.perceptualGroups);
  return perceptualIndexOf(groups);
}

/** Combined duplicate index reflecting whichever folding toggles are currently active. */
export function effectiveDuplicateIndexOf(
  foldExact: boolean,
  exactGroups: DuplicateGroupInfo[],
  foldPerceptual: boolean,
  perceptualGroups: PerceptualDuplicateGroup[],
): { active: boolean; index: DuplicateIndex } {
  const exact = duplicateIndexOf(exactGroups);
  const perceptual = perceptualIndexOf(perceptualGroups);
  const useExact = foldExact && exact.hidden.size > 0;
  const usePerc = foldPerceptual && perceptual.hidden.size > 0;
  if (!useExact && !usePerc) return { active: false, index: EMPTY_DUP_INDEX };
  if (useExact && !usePerc) return { active: true, index: exact };
  if (!useExact && usePerc) return { active: true, index: perceptual };
  const hidden = new Set<string>(exact.hidden);
  for (const id of perceptual.hidden) hidden.add(id);
  const copies = new Map<string, number>(exact.copies);
  for (const [k, v] of perceptual.copies) copies.set(k, Math.max(copies.get(k) ?? 0, v));
  return {
    active: true,
    index: { hidden, copies, extraCount: hidden.size, redundantBytes: exact.redundantBytes },
  };
}

/** Combined duplicate index reflecting whichever folding toggles are currently active. */
export function useEffectiveDuplicateIndex(): { active: boolean; index: DuplicateIndex } {
  const foldExact = useApp((s) => s.foldDuplicates);
  const exactGroups = useApp((s) => s.duplicateGroups);
  const foldPerceptual = useApp((s) => s.foldPerceptualDuplicates);
  const perceptualGroups = useApp((s) => s.perceptualGroups);
  return useMemo(
    () => effectiveDuplicateIndexOf(foldExact, exactGroups, foldPerceptual, perceptualGroups),
    [foldExact, exactGroups, foldPerceptual, perceptualGroups],
  );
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

export interface ComputeListingInput {
  entries: Entries;
  children: Children;
  entryMeta: Map<string, EntryMeta>;
  folderBytes: Map<string, number>;
  viewCounts: ViewCounts;
  view: SmartView | null;
  folderId: string | null;
  filters: Filters;
  sort: { key: SortKey; dir: 1 | -1 };
  foldDuplicates: boolean;
  dupIndex: DuplicateIndex;
}

/** Pure listing computation for a folder or smart view, applying active filters and sort. */
export function computeListing(input: ComputeListingInput, opts?: { skipSort?: boolean }): ListingResult {
  const { entries, children, entryMeta, folderBytes, viewCounts, view, folderId, filters, sort, foldDuplicates, dupIndex } = input;
  const hideDup = foldDuplicates && dupIndex.hidden.size > 0 ? dupIndex.hidden : null;
  const ctx = makeMatchCtx(filters, entries, entryMeta);
  const skipSort = opts?.skipSort === true;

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
    if (!skipSort) {
      sortEntries(
        folders,
        sort.key === "size" ? "size" : "name",
        sort.key === "name" || sort.key === "size" ? sort.dir : 1,
        entryMeta,
        folderBytes,
      );
      sortEntries(files, sort.key, sort.dir, entryMeta);
    }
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
  if (!skipSort) sortEntries(items, sort.key, sort.dir, entryMeta);
  return { items, mode: "view", fileCount: items.length };
}

/* -------------------------------- timeline ------------------------------- */

export type { TimelineUnit };

export interface TimelineBucket {
  /** Inclusive start, ms. */
  start: number;
  /** Exclusive end, ms. */
  end: number;
  count: number;
}

export interface TimelineData {
  unit: TimelineUnit;
  buckets: TimelineBucket[];
  /** Files with no usable date (or one outside 1980 – next year), never matched by a range. */
  undated: number;
  /** Files in the histogram. */
  dated: number;
}

/** Calendar-aligned histogram of file dates, at most ~100 buckets. */
export function buildTimeline(files: FsEntry[], entryMeta: Map<string, EntryMeta>, basis: Filters["dateBasis"], nowMs = Date.now()): TimelineData {
  const maxMs = nowMs + 365 * DAY_MS;
  const stamps: number[] = [];
  let undated = 0;
  let lo = Infinity;
  let hi = -Infinity;
  for (const e of files) {
    if (e.kind !== "file") continue;
    const ts = entryTimestamp(e, entryMeta.get(e.id), basis);
    if (!ts || ts < TIMELINE_MIN_MS || ts > maxMs) {
      undated++;
      continue;
    }
    stamps.push(ts);
    if (ts < lo) lo = ts;
    if (ts > hi) hi = ts;
  }
  if (stamps.length === 0) return { unit: "month", buckets: [], undated, dated: 0 };
  const unit = timelineUnitFor(lo, hi);
  const buckets: TimelineBucket[] = timelineBucketStarts(lo, hi, unit).map((b) => ({ ...b, count: 0 }));
  for (const ts of stamps) {
    // Binary search: buckets are sorted and contiguous.
    let a = 0;
    let b = buckets.length - 1;
    while (a < b) {
      const mid = (a + b + 1) >> 1;
      if (buckets[mid]!.start <= ts) a = mid;
      else b = mid - 1;
    }
    buckets[a]!.count++;
  }
  return { unit, buckets, undated, dated: stamps.length };
}

export interface RangedTimelineInput {
  entries: Entries;
  children: Children;
  entryMeta: Map<string, EntryMeta>;
  folderBytes: Map<string, number>;
  viewCounts: ViewCounts;
  view: SmartView | null;
  folderId: string | null;
  filters: Filters;
  sort: { key: SortKey; dir: 1 | -1 };
  foldDuplicates: boolean;
  duplicateGroups: DuplicateGroupInfo[];
  foldPerceptualDuplicates: boolean;
  perceptualGroups: PerceptualDuplicateGroup[];
}

/** Computes the timeline histogram for a listing, ignoring only the timeline's own date range. */
export function computeRangedTimeline(listing: ListingResult, input: RangedTimelineInput, nowMs = Date.now()): TimelineData {
  const { filters } = input;
  const ranged = filters.dateFrom !== null || filters.dateTo !== null;
  let files: FsEntry[];
  if (!ranged) {
    files = listing.items;
  } else {
    const effectiveDup = effectiveDuplicateIndexOf(
      input.foldDuplicates,
      input.duplicateGroups,
      input.foldPerceptualDuplicates,
      input.perceptualGroups,
    );
    const base = computeListing(
      {
        entries: input.entries,
        children: input.children,
        entryMeta: input.entryMeta,
        folderBytes: input.folderBytes,
        viewCounts: input.viewCounts,
        view: input.view,
        folderId: input.folderId,
        filters: { ...filters, dateFrom: null, dateTo: null },
        sort: input.sort,
        foldDuplicates: effectiveDup.active,
        dupIndex: effectiveDup.index,
      },
      { skipSort: true },
    );
    files = base.items;
  }
  return buildTimeline(files, input.entryMeta, filters.dateBasis, nowMs);
}

/**
 * Timeline for the current listing. The histogram ignores the timeline's own range so the whole
 * distribution stays visible while a range is selected; every other filter applies.
 */
export function useTimeline(listing: ListingResult, enabled: boolean): TimelineData | null {
  const filters = useApp((s) => s.filters);
  const effectiveDup = useEffectiveDuplicateIndex();
  const ranged = filters.dateFrom !== null || filters.dateTo !== null;
  return useMemo(() => {
    if (!enabled) return null;
    const st = useApp.getState();
    return computeRangedTimeline(listing, {
      entries: st.entries,
      children: st.children,
      entryMeta: st.entryMeta,
      folderBytes: st.folderBytes,
      viewCounts: st.viewCounts,
      view: st.view,
      folderId: st.folderId,
      filters,
      sort: st.sort,
      foldDuplicates: st.foldDuplicates,
      duplicateGroups: st.duplicateGroups,
      foldPerceptualDuplicates: st.foldPerceptualDuplicates,
      perceptualGroups: st.perceptualGroups,
    });
    // `listing` changes whenever the (possibly frozen) result is recomputed, so this follows freezing.
  }, [enabled, listing, filters, ranged, effectiveDup.active, effectiveDup.index]);
}

/** Stable string key for a SmartView. */
export function viewKeyOf(view: SmartView | null): string {
  if (!view) return "none";
  if (view.kind === "category") return `category:${view.category}`;
  if (view.kind === "carved") return `carved:${view.category ?? "all"}`;
  return view.kind;
}

/** O(1) file count for the current view or folder from pre-aggregated store counters. */
export function scopeFileCount(
  view: SmartView | null,
  folderId: string | null,
  viewCounts: ViewCounts,
  folderTotals: Map<string, number>,
): number {
  if (folderId !== null) return folderTotals.get(folderId) ?? 0;
  const v = view ?? { kind: "all" as const };
  switch (v.kind) {
    case "all":
      return viewCounts.all;
    case "deleted":
      return viewCounts.deleted;
    case "category":
      return viewCounts.byCategory[v.category];
    case "carved":
      return v.category ? viewCounts.carvedBy[v.category] : viewCounts.carved;
    case "checkpoints":
      return viewCounts.checkpoints;
    case "lost":
      return viewCounts.lost;
  }
}

export interface FrozenListingSnapshot {
  listing: ListingResult;
  sessionId: string | null;
  viewKey: string;
  folderId: string | null;
  filters: Filters;
  sortKey: SortKey;
  sortDir: 1 | -1;
  foldDuplicates: boolean;
  dupIndex: DuplicateIndex;
  refreshSeq: number;
  rev: number;
  baseScopeCount: number;
}

export interface FrozenListingResult {
  listing: ListingResult;
  frozen: boolean;
  freezeMode: ListingFreezeMode;
  pendingNewCount: number;
}

export interface AdvanceFrozenListingInput extends ComputeListingInput {
  sessionId: string | null;
  sessionState: ScanSession["state"] | null;
  folderTotals: Map<string, number>;
  listingFreeze: ListingFreezeMode;
  listingRefreshSeq: number;
  rev: number;
}

export function shouldRecomputeListing(
  prev: FrozenListingSnapshot | null,
  next: {
    frozen: boolean;
    sessionId: string | null;
    viewKey: string;
    folderId: string | null;
    filters: Filters;
    sortKey: SortKey;
    sortDir: 1 | -1;
    foldDuplicates: boolean;
    dupIndex: DuplicateIndex;
    refreshSeq: number;
    rev: number;
  },
): boolean {
  if (!prev) return true;
  if (
    prev.sessionId !== next.sessionId ||
    prev.viewKey !== next.viewKey ||
    prev.folderId !== next.folderId ||
    prev.filters !== next.filters ||
    prev.sortKey !== next.sortKey ||
    prev.sortDir !== next.sortDir ||
    prev.foldDuplicates !== next.foldDuplicates ||
    prev.dupIndex !== next.dupIndex ||
    prev.refreshSeq !== next.refreshSeq
  ) {
    return true;
  }
  return !next.frozen && prev.rev !== next.rev;
}

/**
 * Pure snapshot state machine for mid-scan listing freezing.
 *
 * When frozen during a running scan, incoming `rev` bumps do NOT trigger O(N)
 * filtering/sorting; instead `pendingNewCount` is updated in O(1) from
 * `viewCounts` / `folderTotals` deltas. Explicit query changes (`view`, `folderId`,
 * `filters`, `sort`, `foldDuplicates`) or clicking Refresh recompute immediately.
 */
export function advanceFrozenListingSnapshot(
  prev: FrozenListingSnapshot | null,
  input: AdvanceFrozenListingInput,
): { snapshot: FrozenListingSnapshot; result: FrozenListingResult } {
  const frozen = input.sessionState === "running" && input.listingFreeze !== "live";
  const freezeMode: ListingFreezeMode = frozen ? input.listingFreeze : "live";
  const viewKey = viewKeyOf(input.view);
  const currentCount = scopeFileCount(input.view, input.folderId, input.viewCounts, input.folderTotals);

  const recompute = shouldRecomputeListing(prev, {
    frozen,
    sessionId: input.sessionId,
    viewKey,
    folderId: input.folderId,
    filters: input.filters,
    sortKey: input.sort.key,
    sortDir: input.sort.dir,
    foldDuplicates: input.foldDuplicates,
    dupIndex: input.dupIndex,
    refreshSeq: input.listingRefreshSeq,
    rev: input.rev,
  });

  if (recompute || !prev) {
    const listing = computeListing(input);
    const snapshot: FrozenListingSnapshot = {
      listing,
      sessionId: input.sessionId,
      viewKey,
      folderId: input.folderId,
      filters: input.filters,
      sortKey: input.sort.key,
      sortDir: input.sort.dir,
      foldDuplicates: input.foldDuplicates,
      dupIndex: input.dupIndex,
      refreshSeq: input.listingRefreshSeq,
      rev: input.rev,
      baseScopeCount: currentCount,
    };
    return {
      snapshot,
      result: { listing, frozen, freezeMode, pendingNewCount: 0 },
    };
  }

  const pendingNewCount = frozen ? Math.max(0, currentCount - prev.baseScopeCount) : 0;
  return {
    snapshot: prev,
    result: { listing: prev.listing, frozen, freezeMode, pendingNewCount },
  };
}

/**
 * Entries shown in the center browser for the current folder / smart view, filters and sort,
 * with mid-scan freeze support and O(1) pending new file counts.
 */
export function useFrozenListing(): FrozenListingResult {
  const sessionId = useApp((s) => s.session?.id ?? null);
  const sessionState = useApp((s) => s.session?.state ?? null);
  const rev = useApp((s) => s.rev);
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const entryMeta = useApp((s) => s.entryMeta);
  const folderBytes = useApp((s) => s.folderBytes);
  const folderTotals = useApp((s) => s.folderTotals);
  const viewCounts = useApp((s) => s.viewCounts);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const listingFreeze = useApp((s) => s.listingFreeze);
  const listingRefreshSeq = useApp((s) => s.listingRefreshSeq);
  const effectiveDup = useEffectiveDuplicateIndex();
  const snapRef = useRef<FrozenListingSnapshot | null>(null);

  return useMemo(() => {
    const next = advanceFrozenListingSnapshot(snapRef.current, {
      sessionId,
      sessionState,
      rev,
      entries,
      children,
      entryMeta,
      folderBytes,
      folderTotals,
      viewCounts,
      view,
      folderId,
      filters,
      sort,
      foldDuplicates: effectiveDup.active,
      dupIndex: effectiveDup.index,
      listingFreeze,
      listingRefreshSeq,
    });
    snapRef.current = next.snapshot;
    return next.result;
  }, [
    sessionId,
    sessionState,
    rev,
    entries,
    children,
    entryMeta,
    folderBytes,
    folderTotals,
    viewCounts,
    view,
    folderId,
    filters,
    sort,
    effectiveDup.active,
    effectiveDup.index,
    listingFreeze,
    listingRefreshSeq,
  ]);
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
  const entries = useApp((s) => s.entries);
  const folderTotals = useApp((s) => s.folderTotals);
  const folderBytes = useApp((s) => s.folderBytes);
  const selection = useApp((s) => s.selection);
  // Paged mode keeps selected files out of `entries`; their metadata says where they live.
  const fileMeta = useApp((s) => s.fileMeta);
  // Only re-walk selected ancestors when existing entries are mutated/reparented or indexes swap,
  // never on pure-append 900 ms live-scan `rev` bumps or when nothing is selected.
  const mutationRev = useApp((s) => (s.selection.size > 0 ? s.entryMutationRev : 0));

  const selected = useMemo(() => {
    void mutationRev;
    if (selection.size === 0) return EMPTY_SELECTION_MAP;
    const s = new Map<string, number>();
    for (const id of selection) {
      let p = (entries.get(id) ?? fileMeta.get(id))?.parentId ?? null;
      let guard = 0;
      while (p && guard < 128) {
        s.set(p, (s.get(p) ?? 0) + 1);
        p = entries.get(p)?.parentId ?? null;
        guard++;
      }
    }
    return s;
  }, [selection, entries, fileMeta, mutationRev]);

  return { totals: folderTotals, bytes: folderBytes, selected };
}

export interface FolderCheckState {
  /** Files the folder checkbox controls (matching descendants when narrowed, else all descendants). */
  selectable: number;
  /** How many of those selectable files are currently selected. */
  selected: number;
  checked: boolean;
  indeterminate: boolean;
}

/**
 * Checkbox state for a folder row. When filters or duplicate folding narrow a folder, compares
 * selection against the matching descendant ids so checking the folder reaches `checked: true`
 * and clicking again cleanly deselects instead of getting stuck indeterminate.
 */
export function folderCheckState(
  total: number,
  unfilteredSelected: number,
  narrowedIds: readonly string[] | null,
  selection: ReadonlySet<string>,
): FolderCheckState {
  if (narrowedIds !== null) {
    const selectable = narrowedIds.length;
    let sel = 0;
    for (const id of narrowedIds) if (selection.has(id)) sel++;
    return {
      selectable,
      selected: sel,
      checked: selectable > 0 && sel === selectable,
      indeterminate: sel > 0 && sel < selectable,
    };
  }
  return {
    selectable: total,
    selected: unfilteredSelected,
    checked: total > 0 && unfilteredSelected === total,
    indeterminate: unfilteredSelected > 0 && unfilteredSelected < total,
  };
}

/** Header Select-All checkbox state for an in-memory listing (narrowing-aware for folders). */
export function listingSelectAllState(
  items: readonly FsEntry[],
  selection: ReadonlySet<string>,
  totals: ReadonlyMap<string, number>,
  selected: ReadonlyMap<string, number>,
  narrowedFolderIds: ReadonlyMap<string, readonly string[]> | null,
): { allSelected: boolean; someSelected: boolean } {
  if (selection.size === 0 || items.length === 0) return { allSelected: false, someSelected: false };
  let anySel = false;
  let anyUnsel = false;
  for (const item of items) {
    if (item.kind === "file") {
      if (selection.has(item.id)) anySel = true;
      else anyUnsel = true;
    } else if (narrowedFolderIds) {
      const ids = narrowedFolderIds.get(item.id);
      if (!ids || ids.length === 0) continue;
      let sel = 0;
      for (const id of ids) if (selection.has(id)) sel++;
      if (sel > 0) anySel = true;
      if (sel < ids.length) anyUnsel = true;
    } else {
      const tot = totals.get(item.id) ?? 0;
      if (tot === 0) continue;
      const sel = selected.get(item.id) ?? 0;
      if (sel > 0) anySel = true;
      if (sel < tot) anyUnsel = true;
    }
    if (anySel && anyUnsel) break;
  }
  return { allSelected: anySel && !anyUnsel, someSelected: anySel && anyUnsel };
}

export function useSelectionSummary() {
  const selection = useApp((s) => s.selection);
  const entries = useApp((s) => s.entries);
  const fileMeta = useApp((s) => s.fileMeta);
  const mutationRev = useApp((s) => (s.selection.size > 0 ? s.entryMutationRev : 0));
  return useMemo(() => {
    void mutationRev;
    if (selection.size === 0) return EMPTY_SELECTION_SUMMARY;
    let bytes = 0;
    let partial = 0;
    let overwritten = 0;
    for (const id of selection) {
      const e = entries.get(id) ?? fileMeta.get(id);
      if (!e) continue;
      bytes += e.size;
      if (e.health === "partial") partial++;
      if (e.health === "overwritten") overwritten++;
    }
    return { count: selection.size, bytes, partial, overwritten };
  }, [selection, entries, fileMeta, mutationRev]);
}
