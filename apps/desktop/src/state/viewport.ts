/**
 * Paged ("viewport") browsing for scans too large to hold in the webview: the listing,
 * counts, selections and timeline come from the session database (`queryViewport*`)
 * instead of the in-memory entry maps. Pure, store-independent pieces live here so they
 * can be tested against any backend.
 */
import type { FileCategory, FsEntry, RecoveryHealth, ViewSummary, ViewportGroup, ViewportIdsResult, ViewportRequest, ViewportTimelineResult } from "@/api/types";
import { cutoffFor, DAY_MS, parseDateBound, TIMELINE_MIN_MS, timelineBucketStarts, timelineUnitFor, type TimelineUnit } from "@/lib/timeBounds";
import type { Filters, SmartView, SortKey, ViewCounts } from "./store";

/** Finished scans with more entries than this are browsed page by page from the database. */
export const VIEWPORT_PAGING_THRESHOLD = 25_000;
/** Rows per cached page, and pages kept (least recently used dropped first). */
export const PAGE_ROWS = 200;
export const MAX_PAGES = 20;
/** Rows per `queryViewportIds` call (the backend's cap). */
export const ID_CHUNK = 100_000;
/** Folders per `queryViewport` call when loading the folder tree. */
const FOLDER_CHUNK = 10_000;

/** The backend calls paged browsing needs (a subset of the bridge). */
export interface ViewportApi {
  queryViewport(sessionId: string, req: ViewportRequest): Promise<{ total: number; folderTotal: number; entries: FsEntry[] }>;
  queryViewportIds(sessionId: string, req: ViewportRequest): Promise<ViewportIdsResult>;
  queryViewportGroups(sessionId: string, req: ViewportRequest, by: "parent" | "extension"): Promise<ViewportGroup[]>;
  queryViewportTimeline(
    sessionId: string,
    req: { query: ViewportRequest; validFromMs: number; validToMs: number; edges: number[] },
  ): Promise<ViewportTimelineResult>;
  getViewSummary?(sessionId: string): Promise<ViewSummary>;
}

/** What paged mode keeps about a file it does not hold as an entry (selected files, recovery). */
export interface FileMeta {
  id: string;
  parentId: string | null;
  name: string;
  kind: "file";
  size: number;
  health: RecoveryHealth;
}

export const fileMetaOf = (e: Pick<FsEntry, "id" | "parentId" | "name" | "size" | "health">): FileMeta => ({
  id: e.id,
  parentId: e.parentId,
  name: e.name,
  kind: "file",
  size: e.size,
  health: e.health,
});

/** `localStorage["bib.viewportPaging"]`: "on" / "off" force paged browsing (QA, mock mode); anything else = automatic. */
export function readPagingOverride(): "on" | "off" | null {
  try {
    const v = globalThis.localStorage?.getItem("bib.viewportPaging");
    return v === "on" || v === "off" ? v : null;
  } catch {
    return null;
  }
}

/** True when a session should be browsed page by page from SQLite: large scans (including active/paused scans in Tauri) or forced on for finished scans. */
export function wantsPaging(state: string, entryCount: number, mode: "tauri" | "mock", override = readPagingOverride()): boolean {
  if (override === "off") return false;
  if (override === "on") return state !== "running" && state !== "paused";
  return mode === "tauri" && entryCount > VIEWPORT_PAGING_THRESHOLD;
}

/* -------------------------------- requests -------------------------------- */

const MB = 1_000_000;
const GB = 1_000_000_000;
const DOC_VIEW: FileCategory[] = ["document", "text", "code"];
const DOCS_FILTER: FileCategory[] = ["document", "text", "code", "archive"];
const NOT_OVERWRITTEN: RecoveryHealth[] = ["intact", "partial", "unknown"];

export interface ListingQueryInput {
  view: SmartView | null;
  folderId: string | null;
  filters: Filters;
  sort: { key: SortKey; dir: 1 | -1 };
  foldDuplicates: boolean;
  /** Extra entry ids to leave out of the listing (e.g. folded perceptual duplicates). */
  excludeIds?: readonly string[];
  /** The top-level orphan folder ("Lost folders"), when the scan has one. */
  lostId: string | null;
  nowMs?: number;
}

/** The categories a smart view lists (null: any). */
function viewCategories(v: SmartView): FileCategory[] | null {
  if (v.kind === "category") return v.category === "document" ? DOC_VIEW : [v.category];
  if (v.kind === "carved" && v.category) return v.category === "document" ? ["document", "text"] : [v.category];
  return null;
}

function filterCategories(t: Filters["typeFilter"]): FileCategory[] | null {
  if (t === "all") return null;
  return t === "docs" ? DOCS_FILTER : [t];
}

/**
 * The database query of the listing the in-memory browser would compute for the same view,
 * folder, filters and sort (`computeListing`). Null when the listing is empty by definition
 * (the "Lost folders" view of a scan without one).
 */
export function viewportRequestFor(input: ListingQueryInput): ViewportRequest | null {
  const { view, folderId, filters: f, sort } = input;
  const req: ViewportRequest = { scope: { kind: "all" }, sort: sort.key, descending: sort.dir === -1 };
  const v = view ?? { kind: "all" as const };
  let cats: FileCategory[] | null = null;
  if (folderId) {
    req.scope = { kind: "folder", parentId: folderId };
  } else if (v.kind === "lost") {
    if (!input.lostId) return null;
    req.scope = { kind: "folder", parentId: input.lostId };
  } else {
    if (v.kind === "deleted") req.scope = { kind: "deleted" };
    else if (v.kind === "carved") req.scope = { kind: "carved" };
    else if (v.kind === "checkpoints") req.sources = ["checkpoint", "snapshot"];
    cats = viewCategories(v);
  }
  const typeCats = filterCategories(f.typeFilter);
  if (typeCats) cats = cats ? cats.filter((c) => typeCats.includes(c)) : typeCats;
  if (cats) {
    if (cats.length === 0) req.onlyIds = [];
    else req.categories = cats;
  }
  if (f.deletedOnly) req.onlyDeleted = true;
  if (f.hideOverwritten) req.health = NOT_OVERWRITTEN;
  switch (f.sizeRange) {
    case "lt1m":
      req.maxSize = MB - 1;
      break;
    case "gt1m":
      req.minSize = MB;
      break;
    case "gt10m":
      req.minSize = 10 * MB;
      break;
    case "gt50m":
      req.minSize = 50 * MB;
      break;
    case "gt100m":
      req.minSize = 100 * MB;
      break;
    case "gt1g":
      req.minSize = GB;
      break;
    case "all":
      break;
  }
  const cutoff = cutoffFor(f.dateRange, input.nowMs ?? Date.now());
  const from = parseDateBound(f.dateFrom, false);
  const to = parseDateBound(f.dateTo, true);
  const lo = Math.max(cutoff > 0 ? cutoff : -Infinity, from ?? -Infinity);
  if (lo !== -Infinity) req.dateFrom = lo;
  if (to !== null) req.dateTo = to;
  if (req.dateFrom != null || req.dateTo != null) req.dateBasis = f.dateBasis;
  if (f.ext !== "all") req.extensions = [f.ext];
  const text = f.text.trim();
  if (text) req.search = text;
  if (f.hideSystemFiles) req.hideSystem = true;
  if (f.onlyEntryIds) req.onlyIds = req.onlyIds ? [] : f.onlyEntryIds;
  if (input.foldDuplicates) req.foldDuplicates = true;
  if (input.excludeIds && input.excludeIds.length > 0) req.excludeIds = [...input.excludeIds];
  return req;
}

/** True when a viewport request narrows files via any filter or duplicate folding. */
export function isRequestNarrowed(req: ViewportRequest | null): boolean {
  if (!req) return false;
  return Boolean(
    req.search?.trim() ||
      req.categories?.length ||
      req.health?.length ||
      req.sources?.length ||
      req.minSize != null ||
      req.maxSize != null ||
      req.dateFrom != null ||
      req.dateTo != null ||
      req.extensions?.length ||
      req.hideSystem ||
      req.onlyVerified ||
      req.onlyDeleted ||
      req.onlyIds != null ||
      req.foldDuplicates ||
      req.excludeIds?.length,
  );
}

/** The files a folder row stands for: every file below it that the listing's filters keep. */
export function subtreeRequest(base: ViewportRequest | null, rootId: string): ViewportRequest {
  const { scope: _scope, offset: _offset, limit: _limit, ...filters } = base ?? { sort: "name" as const };
  return { ...filters, scope: { kind: "subtree", rootId }, sort: "name", descending: false };
}

/** A stable key of a request (offset and limit left out). */
export function requestKey(req: ViewportRequest | null): string {
  if (!req) return "none";
  const { offset: _o, limit: _l, ...rest } = req;
  return JSON.stringify(rest);
}

/* ---------------------------------- pager ---------------------------------- */

export type FetchPage = (
  offset: number,
  limit: number,
  skipCount?: boolean,
) => Promise<{ total: number; folderTotal: number; entries: FsEntry[] }>;

const MAX_PAGER_CONCURRENCY = 3;

/**
 * Rows of one listing fetched on demand in fixed pages, at most `maxPages` kept (least
 * recently used dropped first, never one the visible window needs). `reset` starts a new
 * listing: answers to earlier requests are ignored. Concurrency is bounded and unstarted
 * pages that scroll out of view are dropped before hitting SQLite.
 */
export class ViewportPager {
  total: number | null = null;
  folderTotal = 0;
  /** Bumped whenever rows or totals change. */
  version = 0;
  private pages = new Map<number, FsEntry[]>();
  private inflight = new Set<number>();
  private queued: number[] = [];
  private waiters = new Map<number, Array<() => void>>();
  private pinned = new Set<number>();
  private gen = 0;
  private failed: unknown = null;

  constructor(
    private fetchPage: FetchPage,
    private readonly onChange: () => void = () => {},
    readonly pageRows = PAGE_ROWS,
    readonly maxPages = MAX_PAGES,
  ) {}

  /** Starts over with another listing. */
  reset(fetchPage: FetchPage): void {
    this.gen++;
    this.fetchPage = fetchPage;
    this.pages.clear();
    this.inflight.clear();
    this.queued.length = 0;
    for (const list of this.waiters.values()) {
      for (const fn of list) fn();
    }
    this.waiters.clear();
    this.pinned.clear();
    this.total = null;
    this.folderTotal = 0;
    this.failed = null;
    this.version++;
  }

  /** The row at `index`, when its page is loaded. */
  get(index: number): FsEntry | undefined {
    const p = Math.floor(index / this.pageRows);
    const page = this.pages.get(p);
    if (!page) return undefined;
    // Touch: re-insert so Map order stays least-recently-used first.
    this.pages.delete(p);
    this.pages.set(p, page);
    return page[index - p * this.pageRows];
  }

  /** Index of a loaded row, or -1. */
  indexOf(id: string): number {
    for (const [p, page] of this.pages) {
      const i = page.findIndex((e) => e.id === id);
      if (i >= 0) return p * this.pageRows + i;
    }
    return -1;
  }

  /** Pages currently cached, least recently used first. */
  cachedPages(): number[] {
    return [...this.pages.keys()];
  }

  get error(): unknown {
    return this.failed;
  }

  /** Loads the pages rows `start`…`end - 1` need (the first page when the total is unknown). */
  ensure(start: number, end: number): Promise<void> {
    const lastRow = this.total === null ? Math.max(start, end - 1) : Math.min(end, this.total) - 1;
    const first = Math.max(0, Math.floor(Math.max(0, start) / this.pageRows));
    const last = this.total === null ? Math.max(first, Math.floor(lastRow / this.pageRows)) : Math.floor(lastRow / this.pageRows);
    this.pinned = new Set<number>();
    const want: number[] = [];
    for (let p = first; p <= last; p++) {
      this.pinned.add(p);
      if (!this.pages.has(p)) want.push(p);
    }
    if (this.total === null && want.length === 0 && this.pages.size === 0) want.push(0);
    // Drop queued (not yet started) pages that scrolled out of the visible window.
    if (this.queued.length > 0) {
      const kept: number[] = [];
      for (const q of this.queued) {
        if (this.pinned.has(q)) {
          kept.push(q);
        } else {
          const w = this.waiters.get(q);
          this.waiters.delete(q);
          if (w) for (const fn of w) fn();
        }
      }
      this.queued = kept;
    }
    const promises = want.map((p) => {
      if (this.pages.has(p)) return Promise.resolve();
      const promise = new Promise<void>((resolve) => {
        let list = this.waiters.get(p);
        if (!list) {
          list = [];
          this.waiters.set(p, list);
        }
        list.push(resolve);
      });
      if (!this.inflight.has(p) && !this.queued.includes(p)) {
        this.queued.push(p);
      }
      return promise;
    });
    this.pump();
    return Promise.all(promises).then(() => undefined);
  }

  private pump(): void {
    while (this.inflight.size < MAX_PAGER_CONCURRENCY && this.queued.length > 0) {
      const p = this.queued.shift()!;
      if (this.pages.has(p) || this.inflight.has(p)) {
        const w = this.waiters.get(p);
        this.waiters.delete(p);
        if (w) for (const fn of w) fn();
        continue;
      }
      void this.load(p);
    }
  }

  private async load(p: number): Promise<void> {
    const gen = this.gen;
    const skipCount = this.total !== null;
    this.inflight.add(p);
    try {
      const res = await this.fetchPage(p * this.pageRows, this.pageRows, skipCount);
      if (gen !== this.gen) return;
      if (!skipCount || this.total === null) {
        this.total = res.total;
        this.folderTotal = res.folderTotal;
      }
      this.pages.set(p, res.entries);
      this.evict();
      this.failed = null;
    } catch (err) {
      if (gen !== this.gen) return;
      this.failed = err;
      if (this.total === null) this.total = 0;
    } finally {
      if (gen === this.gen) {
        this.inflight.delete(p);
        const w = this.waiters.get(p);
        this.waiters.delete(p);
        if (w) for (const fn of w) fn();
        this.version++;
        this.onChange();
        this.pump();
      }
    }
  }

  private evict() {
    if (this.pages.size <= this.maxPages) return;
    for (const p of [...this.pages.keys()]) {
      if (this.pages.size <= this.maxPages) break;
      if (!this.pinned.has(p)) this.pages.delete(p);
    }
  }
}

/* -------------------------------- selections ------------------------------- */

export interface ViewportRows {
  total: number;
  files: FileMeta[];
  folders: string[];
}

function rowsOf(res: ViewportIdsResult, into: ViewportRows) {
  for (let i = 0; i < res.ids.length; i++) {
    const id = res.ids[i]!;
    if (res.kinds[i] === "folder") into.folders.push(id);
    else into.files.push({ id, parentId: res.parentIds[i] ?? null, name: res.names[i] ?? "", kind: "file", size: res.sizes[i] ?? 0, health: res.health[i] ?? "unknown" });
  }
}

/** Rows `offset`…`offset + count - 1` of a query (every row when `count` is omitted), in chunks the backend accepts. */
export async function collectViewportRows(api: ViewportApi, sessionId: string, req: ViewportRequest, offset = 0, count?: number): Promise<ViewportRows> {
  const out: ViewportRows = { total: 0, files: [], folders: [] };
  let at = Math.max(0, offset);
  const end = count === undefined ? Infinity : at + Math.max(0, count);
  while (at < end) {
    const limit = Math.min(ID_CHUNK, end - at);
    const res = await api.queryViewportIds(sessionId, { ...req, offset: at, limit });
    out.total = res.total;
    rowsOf(res, out);
    at += res.ids.length;
    if (res.ids.length < limit || at >= res.total) break;
  }
  return out;
}

/**
 * The files rows stand for: files as they are, and every matching file below each folder
 * (`base` holds the filters), without repeats, in listing order.
 */
export async function filesOfRows(api: ViewportApi, sessionId: string, base: ViewportRequest | null, rows: ViewportRows): Promise<FileMeta[]> {
  const seen = new Set<string>();
  const out: FileMeta[] = [];
  const add = (f: FileMeta) => {
    if (seen.has(f.id)) return;
    seen.add(f.id);
    out.push(f);
  };
  for (const folder of rows.folders) {
    const below = await collectViewportRows(api, sessionId, subtreeRequest(base, folder));
    below.files.forEach(add);
  }
  rows.files.forEach(add);
  return out;
}

/** Every file a whole listing stands for (Select All). */
export async function listingFiles(api: ViewportApi, sessionId: string, req: ViewportRequest): Promise<FileMeta[]> {
  if (req.scope.kind === "folder" && req.scope.parentId !== null) {
    // The files of a folder listing and of every folder in it are the folder's matching subtree.
    return (await collectViewportRows(api, sessionId, subtreeRequest(req, req.scope.parentId))).files;
  }
  return filesOfRows(api, sessionId, req, await collectViewportRows(api, sessionId, req));
}

/** The files rows `lo`…`hi` (inclusive, listing positions) stand for (Shift-click range). */
export async function rangeFiles(api: ViewportApi, sessionId: string, req: ViewportRequest, lo: number, hi: number): Promise<FileMeta[]> {
  const [a, b] = lo <= hi ? [lo, hi] : [hi, lo];
  return filesOfRows(api, sessionId, req, await collectViewportRows(api, sessionId, req, a, b - a + 1));
}

/* ------------------------------ counts & tree ------------------------------ */

/** Every folder of the active view (the tree), paged by keyset cursor in O(F) ID order. */
export async function loadFolders(api: ViewportApi, sessionId: string): Promise<FsEntry[]> {
  const out: FsEntry[] = [];
  let afterId: string | null = "0";
  let seenCursor = new Set<string>();
  for (let offset = 0; ; offset += FOLDER_CHUNK) {
    const page = await api.queryViewport(sessionId, {
      scope: { kind: "folders" },
      sort: "name",
      offset: afterId !== null ? 0 : offset,
      limit: FOLDER_CHUNK,
      skipCount: afterId !== null,
      afterId,
    });
    if (page.entries.length === 0) break;
    // Guard against custom test stubs that ignore `afterId` and repeat page 0.
    const firstId = page.entries[0]!.id;
    if (seenCursor.has(firstId)) break;
    seenCursor.add(firstId);
    out.push(...page.entries);
    if (page.entries.length < FOLDER_CHUNK) break;
    if (afterId !== null) {
      afterId = page.entries[page.entries.length - 1]!.id;
    } else if (out.length >= page.total) {
      break;
    }
  }
  // Session ids grow in discovery order: keep the tree's natural order (the first top-level
  // folder is the volume root), like the in-memory pull.
  const num = (id: string) => {
    const m = /^(?:x\d+-)?(\d+)$/.exec(id);
    return m ? Number(m[1]) : NaN;
  };
  if (out.every((e) => Number.isFinite(num(e.id)))) out.sort((a, b) => num(a.id) - num(b.id));
  return out;
}

/** Sidebar counts of the active view (the in-memory `viewCounts`), using one grouped SQL query when available. */
export async function loadViewCounts(api: ViewportApi, sessionId: string): Promise<ViewCounts> {
  if (typeof api.getViewSummary === "function") {
    try {
      const summary = await api.getViewSummary(sessionId);
      if (summary.sidebar) {
        return {
          all: summary.sidebar.all,
          deleted: summary.sidebar.deleted,
          byCategory: { ...summary.sidebar.byCategory },
          carved: summary.sidebar.carved,
          carvedBy: { ...summary.sidebar.carvedBy },
          checkpoints: summary.sidebar.checkpoints,
          lost: summary.sidebar.lost,
        };
      }
    } catch {
      /* fall back to viewport count queries (e.g., partial mock harnesses) */
    }
  }
  const count = async (extra: Partial<ViewportRequest>) =>
    (await api.queryViewport(sessionId, { scope: { kind: "all" }, sort: "name", limit: 1, ...extra })).total;
  const cats = ["photo", "video", "document", "audio", "archive"] as const;
  const carvedCats = ["photo", "video", "document", "archive", "audio"] as const;
  const [all, deleted, carved, checkpoints, lost, byCat, carvedBy] = await Promise.all([
    count({}),
    count({ scope: { kind: "deleted" } }),
    count({ scope: { kind: "carved" } }),
    count({ sources: ["checkpoint", "snapshot"] }),
    count({ sources: ["orphan"] }),
    Promise.all(cats.map((c) => count({ categories: c === "document" ? DOC_VIEW : [c] }))),
    Promise.all(carvedCats.map((c) => count({ scope: { kind: "carved" }, categories: c === "document" ? ["document", "text"] : [c] }))),
  ]);
  const byCategory = { photo: 0, video: 0, document: 0, audio: 0, archive: 0 };
  cats.forEach((c, i) => (byCategory[c] = byCat[i]!));
  const carvedByOut = { photo: 0, video: 0, document: 0, archive: 0, audio: 0 };
  carvedCats.forEach((c, i) => (carvedByOut[c] = carvedBy[i]!));
  return { all, deleted, byCategory, carved, carvedBy: carvedByOut, checkpoints, lost };
}

/** Files per extension of the whole view (the in-memory `extCounts`). */
export async function loadExtCounts(api: ViewportApi, sessionId: string): Promise<Map<string, number>> {
  const groups = await api.queryViewportGroups(sessionId, { scope: { kind: "all" }, sort: "name" }, "extension");
  const out = new Map<string, number>();
  for (const g of groups) if (g.key) out.set(g.key, g.files);
  return out;
}

/** Recursive files and bytes per folder (the in-memory `folderTotals` / `folderBytes`), rolled up through `parentOf`. */
export async function loadFolderTotals(
  api: ViewportApi,
  sessionId: string,
  parentOf: (id: string) => string | null | undefined,
): Promise<{ totals: Map<string, number>; bytes: Map<string, number> }> {
  const groups = await api.queryViewportGroups(sessionId, { scope: { kind: "all" }, sort: "name" }, "parent");
  const totals = new Map<string, number>();
  const bytes = new Map<string, number>();
  for (const g of groups) {
    let p = g.key;
    let depth = 0;
    while (p && depth < 128) {
      totals.set(p, (totals.get(p) ?? 0) + g.files);
      bytes.set(p, (bytes.get(p) ?? 0) + g.bytes);
      p = parentOf(p) ?? null;
      depth++;
    }
  }
  return { totals, bytes };
}

/** Recursive matching file counts per folder for a narrowed folder listing (active filters or folding). */
export async function loadFilteredFolderTotals(
  api: ViewportApi,
  sessionId: string,
  req: ViewportRequest,
  parentOf: (id: string) => string | null | undefined,
): Promise<Map<string, number>> {
  const scopeReq: ViewportRequest =
    req.scope.kind === "folder" && req.scope.parentId !== null
      ? subtreeRequest(req, req.scope.parentId)
      : { ...req, scope: { kind: "all" }, offset: undefined, limit: undefined };
  const groups = await api.queryViewportGroups(sessionId, scopeReq, "parent");
  const totals = new Map<string, number>();
  for (const g of groups) {
    let p = g.key;
    let depth = 0;
    while (p && depth < 128) {
      totals.set(p, (totals.get(p) ?? 0) + g.files);
      p = parentOf(p) ?? null;
      depth++;
    }
  }
  return totals;
}

/* --------------------------------- timeline -------------------------------- */

export interface PagedTimeline {
  unit: TimelineUnit;
  buckets: Array<{ start: number; end: number; count: number }>;
  undated: number;
  dated: number;
}

/**
 * The timeline histogram of a listing (`buildTimeline` over the database): the timeline's own
 * range is left out so the whole distribution stays visible; every other filter applies.
 */
export async function loadTimeline(api: ViewportApi, sessionId: string, req: ViewportRequest, filters: Filters, nowMs = Date.now()): Promise<PagedTimeline> {
  const cutoff = cutoffFor(filters.dateRange, nowMs);
  const query: ViewportRequest = { ...req, dateBasis: filters.dateBasis, dateFrom: cutoff > 0 ? cutoff : null, dateTo: null };
  const window = { validFromMs: TIMELINE_MIN_MS, validToMs: nowMs + 365 * DAY_MS };
  const probe = await api.queryViewportTimeline(sessionId, { query, ...window, edges: [] });
  if (probe.dated === 0 || probe.minMs === null || probe.maxMs === null) return { unit: "month", buckets: [], undated: probe.undated, dated: 0 };
  const unit = timelineUnitFor(probe.minMs, probe.maxMs);
  const spans = timelineBucketStarts(probe.minMs, probe.maxMs, unit);
  const res = await api.queryViewportTimeline(sessionId, { query, ...window, edges: spans.map((b) => b.start) });
  return { unit, buckets: spans.map((b, i) => ({ ...b, count: res.counts[i] ?? 0 })), undated: res.undated, dated: res.dated };
}
