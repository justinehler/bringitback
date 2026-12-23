/**
 * In-memory viewport queries for the mock backend, with the semantics of the session
 * database (`crates/bib-engine` `ScanSession::query_viewport` and friends): filters
 * narrow files only, a folder listing shows a folder when a matching file lies below it
 * (every folder when no filter is set), system folders hide their whole subtree, and the
 * sort tie-breaks on the name (in the sort direction) then on the insertion order.
 */
import type {
  FsEntry,
  ViewportGroup,
  ViewportGroupBy,
  ViewportIdsResult,
  ViewportRequest,
  ViewportTimelineRequest,
  ViewportTimelineResult,
} from "../types";

/** Earliest and latest times a date filter or the timeline accepts (years 0 – 9999). */
export const VIEW_TIME_MIN = -62_167_219_200_000;
export const VIEW_TIME_MAX = 253_402_300_799_999;
/** Default and largest page of `queryViewport`, and largest id page of `queryViewportIds`. */
export const DEFAULT_PAGE = 500;
export const MAX_PAGE = 10_000;
export const MAX_ID_PAGE = 100_000;
export const MAX_TIMELINE_EDGES = 10_000;

const SYSTEM_FOLDERS = new Set([".spotlight-v100", ".fseventsd", ".trashes", ".temporaryitems", "$recycle.bin", "system volume information", "node_modules", "caches"]);
const SYSTEM_FILES = new Set([".ds_store", "thumbs.db", "desktop.ini", ".localized"]);
const HEALTH_RANK: Record<string, number> = { intact: 0, partial: 1, unknown: 2, overwritten: 3 };
const SOURCE_RANK: Record<string, number> = { live: 0, deletedRecord: 1, checkpoint: 2, snapshot: 3, orphan: 4, carved: 5 };

/** ASCII-only lowercase, like SQLite's NOCASE and LIKE. */
const asciiLower = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** The stored extension of a name: after the last dot, with a non-empty stem, at most 16 characters, lowercase. */
export function storedExtension(name: string): string | null {
  const i = name.lastIndexOf(".");
  if (i <= 0 || i === name.length - 1 || name.length - i - 1 > 16) return null;
  return asciiLower(name.slice(i + 1));
}

function normalizeExtensions(list: readonly string[] | undefined): Set<string> {
  const out = new Set<string>();
  for (const x of list ?? []) {
    const n = asciiLower(x.trim().replace(/^\.+/, ""));
    if (n) out.add(n);
  }
  return out;
}

const parseMs = (iso: string | null | undefined) => {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : 0;
};

/** The time date filters and the timeline compare. */
export function viewTime(e: FsEntry, basis: ViewportRequest["dateBasis"]): number {
  if (basis === "deleted" && e.deletedAt) return parseMs(e.deletedAt);
  return parseMs(e.modified);
}

/** What one query sees of the session: a snapshot index over the entries in insertion order. */
export class ViewportIndex<E extends FsEntry = FsEntry> {
  readonly order = new Map<string, number>();
  readonly byId = new Map<string, E>();
  readonly kids = new Map<string | null, E[]>();
  private pathCache = new Map<string, string>();

  constructor(readonly entries: readonly E[]) {
    entries.forEach((e, i) => {
      this.order.set(e.id, i);
      this.byId.set(e.id, e);
      const p = e.parentId ?? null;
      let list = this.kids.get(p);
      if (!list) {
        list = [];
        this.kids.set(p, list);
      }
      list.push(e);
    });
  }

  /** `/parent/…/name`, for path searches. */
  pathOf(e: E): string {
    let p = this.pathCache.get(e.id);
    if (p === undefined) {
      const parts = [e.name];
      let cur = e.parentId ? this.byId.get(e.parentId) : undefined;
      let guard = 0;
      while (cur && guard++ < 256) {
        parts.unshift(cur.name);
        cur = cur.parentId ? this.byId.get(cur.parentId) : undefined;
      }
      p = `/${parts.join("/")}`;
      this.pathCache.set(e.id, p);
    }
    return p;
  }

  /** Folders named like OS / cache folders, and every folder below them. */
  systemFolders(): Set<string> {
    const out = new Set<string>();
    const stack = this.entries.filter((e) => e.kind === "folder" && SYSTEM_FOLDERS.has(asciiLower(e.name))).map((e) => e.id);
    while (stack.length) {
      const id = stack.pop()!;
      if (out.has(id)) continue;
      out.add(id);
      for (const k of this.kids.get(id) ?? []) if (k.kind === "folder") stack.push(k.id);
    }
    return out;
  }
}

interface Compiled<E extends FsEntry> {
  /** The file filters (the reason a folder needs a match below it). */
  filtered: boolean;
  matches(e: E): boolean;
  /** Duplicates left out of every listing (never a reason to hide a folder). */
  hidden(e: E): boolean;
  /** Files left out of this listing only. */
  excluded(e: E): boolean;
  system: Set<string> | null;
}

function compile<E extends FsEntry>(ix: ViewportIndex<E>, req: ViewportRequest, folded: ReadonlySet<string> | null): Compiled<E> {
  const tests: Array<(e: E) => boolean> = [];
  const text = req.search?.trim() ?? "";
  if (text) {
    const needle = asciiLower(text);
    const byPath = text.includes("/");
    tests.push((e) => asciiLower(byPath ? ix.pathOf(e) : e.name).includes(needle));
  }
  if (req.categories?.length) {
    const cats = new Set<string>(req.categories);
    tests.push((e) => cats.has(e.category));
  }
  if (req.health?.length) {
    const health = new Set<string>(req.health);
    tests.push((e) => health.has(e.health));
  }
  if (req.sources?.length) {
    const tiers = new Set<string>(req.sources);
    tests.push((e) => tiers.has(e.source.tier));
  }
  if (req.minSize != null) {
    const min = req.minSize;
    tests.push((e) => e.size >= min);
  }
  if (req.maxSize != null) {
    const max = req.maxSize;
    tests.push((e) => e.size <= max);
  }
  if (req.dateFrom != null || req.dateTo != null) {
    const from = req.dateFrom ?? null;
    const to = req.dateTo ?? null;
    const basis = req.dateBasis;
    tests.push((e) => {
      const t = viewTime(e, basis);
      return t !== 0 && t >= VIEW_TIME_MIN && t <= VIEW_TIME_MAX && (from === null || t >= from) && (to === null || t <= to);
    });
  }
  const exts = normalizeExtensions(req.extensions);
  if (exts.size > 0) {
    tests.push((e) => exts.has(storedExtension(e.name) ?? ""));
  }
  if (req.onlyVerified) tests.push((e) => e.contentStatus === "verified");
  if (req.onlyDeleted) tests.push((e) => e.deleted);
  if (req.onlyIds) {
    const only = new Set(req.onlyIds);
    tests.push((e) => only.has(e.id));
  }
  const system = req.hideSystem ? ix.systemFolders() : null;
  if (system) {
    tests.push((e) => {
      if (e.source.tier === "carved") return true;
      const n = asciiLower(e.name);
      return !(SYSTEM_FILES.has(n) || n.startsWith("._") || (e.parentId !== null && system.has(e.parentId)));
    });
  }
  const exclude = new Set<string>(req.foldDuplicates && folded ? folded : []);
  if (req.excludeIds) for (const id of req.excludeIds) exclude.add(id);
  return {
    filtered: tests.length > 0,
    matches: (e) => tests.every((t) => t(e)),
    // Mock listings never hold carved copies of named files.
    hidden: () => false,
    excluded: (e) => exclude.has(e.id),
    system,
  };
}

/** Folders below `root` (itself included), never entering a system folder when `skip` is set. */
function treeOf<E extends FsEntry>(ix: ViewportIndex<E>, root: string, skip: Set<string> | null): Set<string> {
  const out = new Set<string>([root]);
  const stack = [root];
  while (stack.length) {
    const id = stack.pop()!;
    for (const k of ix.kids.get(id) ?? []) {
      if (k.kind !== "folder" || out.has(k.id) || (skip && skip.has(k.id))) continue;
      out.add(k.id);
      stack.push(k.id);
    }
  }
  return out;
}

function hasMatchBelow<E extends FsEntry>(ix: ViewportIndex<E>, folder: E, c: Compiled<E>): boolean {
  for (const id of treeOf(ix, folder.id, c.system)) {
    for (const k of ix.kids.get(id) ?? []) {
      if (k.kind === "file" && c.matches(k) && !c.hidden(k)) return true;
    }
  }
  return false;
}

/** Every row of `req` (offset and limit ignored), sorted, with the folders among them. */
export function viewportRows<E extends FsEntry>(ix: ViewportIndex<E>, req: ViewportRequest, folded: ReadonlySet<string> | null = null): { rows: E[]; folderTotal: number } {
  const scope = req.scope;
  let rows: E[];
  let folderListing = false;
  if (scope.kind === "folders") {
    if (req.afterId !== undefined && req.afterId !== null) {
      const afterOrd = ix.order.get(req.afterId) ?? -1;
      rows = ix.entries.filter((e) => e.kind === "folder" && (ix.order.get(e.id) ?? -1) > afterOrd);
      return { rows, folderTotal: rows.length };
    }
    rows = ix.entries.filter((e) => e.kind === "folder");
  } else {
    const c = compile(ix, req, folded);
    const shownFile = (e: E) => e.kind === "file" && c.matches(e) && !c.hidden(e) && !c.excluded(e);
    switch (scope.kind) {
      case "all":
        rows = ix.entries.filter(shownFile);
        break;
      case "deleted":
        rows = ix.entries.filter((e) => e.deleted && shownFile(e));
        break;
      case "carved":
        rows = ix.entries.filter((e) => e.source.tier === "carved" && shownFile(e));
        break;
      case "subtree": {
        const tree = treeOf(ix, scope.rootId, c.system);
        rows = ix.entries.filter((e) => e.parentId !== null && tree.has(e.parentId) && shownFile(e));
        break;
      }
      case "folder":
        folderListing = true;
        rows = (ix.kids.get(scope.parentId) ?? []).filter((e) =>
          e.kind === "folder" ? !(c.system && c.system.has(e.id)) && (!c.filtered || hasMatchBelow(ix, e, c)) : shownFile(e),
        );
        break;
    }
  }
  sortRows(ix, rows, req, folderListing);
  return { rows, folderTotal: rows.reduce((n, e) => n + (e.kind === "folder" ? 1 : 0), 0) };
}

function sortRows<E extends FsEntry>(ix: ViewportIndex<E>, rows: E[], req: ViewportRequest, folderListing: boolean) {
  const dir = req.descending ? -1 : 1;
  const name = new Map(rows.map((e) => [e.id, asciiLower(e.name)] as const));
  const byName = (a: E, b: E) => {
    const x = name.get(a.id)!;
    const y = name.get(b.id)!;
    return x < y ? -1 : x > y ? 1 : 0;
  };
  const byOrder = (a: E, b: E) => ix.order.get(a.id)! - ix.order.get(b.id)!;
  const key = (e: E): number | string => {
    switch (req.sort) {
      case "size":
        return e.size;
      case "modified":
        return parseMs(e.modified);
      case "health":
        return HEALTH_RANK[e.health] ?? 3;
      case "category":
        return e.category === "code" ? "text" : e.category;
      case "source":
        return SOURCE_RANK[e.source.tier] ?? 0;
      default:
        return 0;
    }
  };
  const byKey = (a: E, b: E) => {
    const x = key(a);
    const y = key(b);
    return x < y ? -1 : x > y ? 1 : 0;
  };
  rows.sort((a, b) => {
    if (folderListing && a.kind !== b.kind) return a.kind === "folder" ? -1 : 1;
    if (req.sort === "name") return byName(a, b) * dir || byOrder(a, b);
    if (folderListing && a.kind === "folder") return byName(a, b) || byOrder(a, b);
    return byKey(a, b) * dir || byName(a, b) * dir || byOrder(a, b);
  });
}

/** One page of `rows` as `queryViewport` pages them. */
export function pageOf<T>(rows: T[], req: ViewportRequest): { offset: number; limit: number; page: T[] } {
  const limit = Math.min(req.limit || DEFAULT_PAGE, MAX_PAGE);
  const offset = Math.max(0, req.offset ?? 0);
  return { offset, limit, page: rows.slice(offset, offset + limit) };
}

/** `queryViewportIds` over sorted rows. */
export function idsOf(rows: FsEntry[], req: ViewportRequest): ViewportIdsResult {
  const limit = Math.min(req.limit || MAX_ID_PAGE, MAX_ID_PAGE);
  const offset = Math.max(0, req.offset ?? 0);
  const out: ViewportIdsResult = { total: rows.length, offset, ids: [], parentIds: [], names: [], kinds: [], sizes: [], health: [] };
  for (const e of rows.slice(offset, offset + limit)) {
    out.ids.push(e.id);
    out.parentIds.push(e.parentId);
    out.names.push(e.name);
    out.kinds.push(e.kind);
    out.sizes.push(e.size);
    out.health.push(e.health);
  }
  return out;
}

/** `queryViewportGroups` over sorted rows (files only), keys ascending with null first. */
export function groupsOf(rows: FsEntry[], by: ViewportGroupBy): ViewportGroup[] {
  const groups = new Map<string | null, ViewportGroup>();
  for (const e of rows) {
    if (e.kind !== "file") continue;
    const key = by === "parent" ? e.parentId : storedExtension(e.name);
    let g = groups.get(key);
    if (!g) {
      g = { key, files: 0, bytes: 0 };
      groups.set(key, g);
    }
    g.files += 1;
    g.bytes += e.size;
  }
  return [...groups.values()].sort((a, b) => (a.key === b.key ? 0 : a.key === null ? -1 : b.key === null ? 1 : a.key < b.key ? -1 : 1));
}

/** `queryViewportTimeline` over the rows of `req.query`. Throws on unsorted or too many edges. */
export function timelineOf(rows: FsEntry[], req: ViewportTimelineRequest): ViewportTimelineResult {
  const edges = req.edges;
  if (edges.length > MAX_TIMELINE_EDGES || edges.some((e, i) => i > 0 && edges[i - 1]! > e)) {
    throw new Error(`timeline edges must be ascending and at most ${MAX_TIMELINE_EDGES}`);
  }
  const out: ViewportTimelineResult = { dated: 0, undated: 0, minMs: null, maxMs: null, counts: edges.map(() => 0) };
  for (const e of rows) {
    if (e.kind !== "file") continue;
    const t = viewTime(e, req.query.dateBasis);
    if (t === 0 || t < VIEW_TIME_MIN || t > VIEW_TIME_MAX || t < req.validFromMs || t > req.validToMs) {
      out.undated++;
      continue;
    }
    out.dated++;
    out.minMs = out.minMs === null ? t : Math.min(out.minMs, t);
    out.maxMs = out.maxMs === null ? t : Math.max(out.maxMs, t);
    // Last edge at or before t (the first bucket when none is).
    let lo = 0;
    let hi = edges.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (edges[mid]! <= t) lo = mid + 1;
      else hi = mid;
    }
    const bucket = Math.max(0, lo - 1);
    if (bucket < out.counts.length) out.counts[bucket]!++;
  }
  return out;
}
