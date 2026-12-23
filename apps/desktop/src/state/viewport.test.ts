/**
 * Paged browsing: the page cache (windowing, LRU eviction, reset), Select All and Shift-click
 * ranges through `queryViewportIds`, and the database query of a listing against the
 * in-memory listing it stands in for.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadBridge } from "../api/bridge";
import type { DuplicateGroupInfo, FileCategory, FsEntry, PerceptualDuplicateGroup, RecoveryHealth, ScanEvent, ScanSession, SourceTier, ViewportRequest } from "../api/types";
import { groupsOf, idsOf, pageOf, timelineOf, ViewportIndex, viewportRows } from "../api/mock/viewport";
import {
  computeListing,
  computeRangedTimeline,
  duplicateIndexOf,
  entryExt,
  folderCheckState,
  listingSelectAllState,
  matchingDescendantFiles,
} from "./derived";
import { DEFAULT_FILTERS, pagedRequestOf, useApp, type EntryMeta, type Filters, type SmartView, type SortKey, type ViewCounts } from "./store";
import {
  listingFiles,
  loadFilteredFolderTotals,
  rangeFiles,
  requestKey,
  subtreeRequest,
  VIEWPORT_PAGING_THRESHOLD,
  viewportRequestFor,
  ViewportPager,
  wantsPaging,
  type FetchPage,
  type ViewportApi,
} from "./viewport";

/* -------------------------------- fixture -------------------------------- */

const CATS: FileCategory[] = ["photo", "video", "document", "text", "code", "archive", "audio", "other"];
const EXT: Record<FileCategory, string> = { photo: "jpg", video: "mov", document: "pdf", text: "txt", code: "rs", archive: "zip", audio: "mp3", database: "db", other: "bin" };
const HEALTH: RecoveryHealth[] = ["intact", "partial", "overwritten", "unknown"];

function folder(id: string, parentId: string | null, name: string, tier: SourceTier = "live"): FsEntry {
  return {
    id,
    parentId,
    name,
    kind: "folder",
    category: "other",
    size: 0,
    created: null,
    modified: null,
    deletedAt: null,
    deleted: false,
    health: "intact",
    recoverable: 1,
    source: tier === "live" ? { tier: "live" } : { tier, detail: tier },
    preview: "none",
    meta: { fs: "apfs" },
  } as FsEntry;
}

function file(i: number, parentId: string, name?: string): FsEntry {
  const category = CATS[i % CATS.length]!;
  const deleted = i % 3 === 0;
  const tier: SourceTier = i % 17 === 0 ? "carved" : deleted ? "deletedRecord" : i % 11 === 0 ? "snapshot" : "live";
  const health = deleted ? HEALTH[i % HEALTH.length]! : HEALTH[(i >> 1) % 2]!;
  const year = 2012 + (i % 13);
  const modified = i % 23 === 0 ? null : new Date(Date.UTC(year, i % 12, 1 + (i % 27), i % 24)).toISOString();
  return {
    id: String(100 + i),
    parentId,
    name: name ?? `${category}-${String(i).padStart(4, "0")}.${EXT[category]}`,
    kind: "file",
    category,
    size: [512, 400_000, 1_000_000, 12_000_000, 60_000_000, 150_000_000, 2_000_000_000][i % 7]!,
    created: null,
    modified,
    deletedAt: deleted && modified ? new Date(Date.parse(modified) + 86_400_000 * (i % 40)).toISOString() : null,
    deleted,
    health,
    recoverable: 1,
    source: tier === "live" ? { tier: "live" } : { tier, detail: tier },
    preview: "none",
    meta: { fs: "apfs" },
  } as FsEntry;
}

/** A volume with nested folders, a system folder, an orphan "Lost" root and ~300 files. */
function fixture(): FsEntry[] {
  const out: FsEntry[] = [
    folder("1", null, "Vol"),
    folder("2", "1", "Photos"),
    folder("3", "2", "Trip"),
    folder("4", "1", "node_modules"),
    folder("5", "4", "lodash"),
    folder("6", "1", "Docs"),
    folder("7", "1", "Empty"),
    folder("8", null, "Lost", "orphan"),
    folder("9", "8", "Found"),
  ];
  const parents = ["1", "2", "3", "4", "5", "6", "8", "9"];
  // Spread independently of the category cycle so every folder holds every kind of file.
  for (let i = 0; i < 300; i++) out.push(file(i, parents[(i + (i >> 3)) % parents.length]!));
  out.push(file(400, "2", ".DS_Store"), file(401, "3", "._IMG_0001.jpg"), file(402, "6", "Thumbs.db"));
  return out;
}

interface Calls {
  pages: number;
  ids: number;
}

function fakeApi(entries: FsEntry[], folded: ReadonlySet<string> = new Set()): { api: ViewportApi; calls: Calls } {
  const ix = new ViewportIndex(entries);
  const calls: Calls = { pages: 0, ids: 0 };
  const api: ViewportApi = {
    async queryViewport(_sid, req) {
      calls.pages++;
      const { rows, folderTotal } = viewportRows(ix, req, folded);
      return { total: rows.length, folderTotal, entries: pageOf(rows, req).page };
    },
    async queryViewportIds(_sid, req) {
      calls.ids++;
      return idsOf(viewportRows(ix, req, folded).rows, req);
    },
    async queryViewportGroups(_sid, req, by) {
      return groupsOf(viewportRows(ix, req, folded).rows, by);
    },
    async queryViewportTimeline(_sid, req) {
      return timelineOf(viewportRows(ix, req.query, folded).rows, req);
    },
  };
  return { api, calls };
}

const rowsOf = (entries: FsEntry[], req: ViewportRequest, folded: ReadonlySet<string> = new Set()) => viewportRows(new ViewportIndex(entries), req, folded).rows;

function counting(fetch: FetchPage): { fetch: FetchPage; offsets: number[] } {
  const offsets: number[] = [];
  return {
    offsets,
    fetch: (offset, limit) => {
      offsets.push(offset);
      return fetch(offset, limit);
    },
  };
}

/* ---------------------------------- pager --------------------------------- */

describe("ViewportPager", () => {
  const entries = fixture();
  const { api } = fakeApi(entries);
  const req: ViewportRequest = { scope: { kind: "all" }, sort: "name", descending: false };
  const all = rowsOf(entries, req);
  const pageFetch: FetchPage = (offset, limit) => api.queryViewport("s", { ...req, offset, limit });

  it("fetches only the pages a window needs and maps rows to their listing position", async () => {
    const { fetch, offsets } = counting(pageFetch);
    let changes = 0;
    const pager = new ViewportPager(fetch, () => changes++, 10, 4);
    assert.equal(pager.total, null);
    await pager.ensure(0, 10);
    assert.deepEqual(offsets, [0]);
    assert.equal(pager.total, all.length);
    assert.equal(pager.folderTotal, 0);
    assert.equal(changes, 1);
    for (let i = 0; i < 10; i++) assert.equal(pager.get(i)?.id, all[i]!.id);
    assert.equal(pager.get(10), undefined);

    await pager.ensure(25, 41);
    assert.deepEqual(offsets, [0, 20, 30, 40]);
    assert.equal(pager.get(37)?.id, all[37]!.id);
    assert.equal(pager.indexOf(all[45]!.id), 45);
    assert.equal(pager.indexOf(all[15]!.id), -1);

    // Loaded or in-flight pages are never fetched twice.
    await Promise.all([pager.ensure(20, 30), pager.ensure(20, 30)]);
    assert.deepEqual(offsets, [0, 20, 30, 40]);

    // The window is clipped to the listing.
    await pager.ensure(all.length - 3, all.length + 50);
    assert.equal(offsets.at(-1), Math.floor((all.length - 3) / 10) * 10);
    assert.equal(pager.get(all.length - 1)?.id, all.at(-1)!.id);
    assert.equal(pager.get(all.length), undefined);
  });

  it("keeps at most maxPages pages, evicting the least recently used but never the visible window", async () => {
    const pager = new ViewportPager(pageFetch, () => {}, 10, 4);
    for (let p = 0; p < 12; p++) {
      await pager.ensure(p * 10, p * 10 + 10);
      assert.ok(pager.cachedPages().length <= 4, `page cache grew to ${pager.cachedPages().length}`);
    }
    assert.deepEqual(pager.cachedPages(), [8, 9, 10, 11]);

    // Touching a row keeps its page; the least recently used one goes first.
    assert.equal(pager.get(85)?.id, all[85]!.id);
    await pager.ensure(120, 130);
    assert.deepEqual(pager.cachedPages(), [10, 11, 8, 12]);

    // A window wider than the cache is kept whole while it is visible.
    await pager.ensure(0, 60);
    const cached = pager.cachedPages();
    for (let p = 0; p < 6; p++) assert.ok(cached.includes(p), `visible page ${p} was evicted`);
    for (let i = 0; i < 60; i++) assert.equal(pager.get(i)?.id, all[i]!.id);

    // The real default: 200-row pages, 20 of them.
    const big = new ViewportPager(pageFetch);
    assert.equal(big.pageRows, 200);
    assert.equal(big.maxPages, 20);
  });

  it("starts over on reset and ignores answers meant for the previous listing", async () => {
    const pending: Array<() => void> = [];
    const slow: FetchPage = (offset, limit) =>
      new Promise((resolve) => {
        pending.push(() => void pageFetch(offset, limit).then(resolve));
      });
    let changes = 0;
    const pager = new ViewportPager(slow, () => changes++, 10, 4);
    const stale = pager.ensure(0, 30);
    assert.equal(pending.length, 3);

    const deleted: ViewportRequest = { ...req, scope: { kind: "deleted" } };
    const deletedRows = rowsOf(entries, deleted);
    pager.reset((offset, limit) => api.queryViewport("s", { ...deleted, offset, limit }));
    assert.equal(pager.total, null);
    assert.deepEqual(pager.cachedPages(), []);
    await pager.ensure(0, 10);
    assert.equal(pager.total, deletedRows.length);
    const changesAfterNew = changes;

    for (const answer of pending) answer();
    await stale;
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(changes, changesAfterNew, "a stale answer notified the view");
    assert.equal(pager.total, deletedRows.length);
    assert.deepEqual(pager.cachedPages(), [0]);
    assert.equal(pager.get(0)?.id, deletedRows[0]!.id);
    assert.equal(pager.get(15), undefined);
  });

  it("reports a failed fetch and settles an unknown total at zero", async () => {
    const pager = new ViewportPager(() => Promise.reject(new Error("gone")), () => {}, 10, 4);
    await pager.ensure(0, 10);
    assert.equal(pager.total, 0);
    assert.ok(pager.error instanceof Error);
  });
});

/* ------------------------------- requests -------------------------------- */

const baseInput = {
  view: { kind: "all" } as SmartView,
  folderId: null as string | null,
  filters: DEFAULT_FILTERS,
  sort: { key: "name" as SortKey, dir: 1 as 1 | -1 },
  foldDuplicates: false,
  nowMs: Date.UTC(2026, 0, 1),
};

describe("viewportRequestFor", () => {
  it("changes its key (and so resets the page cache) whenever the filters, sort, folder or folding change", () => {
    const key = (patch: Partial<typeof baseInput>) => requestKey(viewportRequestFor({ ...baseInput, ...patch }));
    const base = key({});
    const variants = [
      key({ sort: { key: "name", dir: -1 } }),
      key({ sort: { key: "size", dir: -1 } }),
      key({ filters: { ...DEFAULT_FILTERS, deletedOnly: true } }),
      key({ filters: { ...DEFAULT_FILTERS, text: "trip" } }),
      key({ filters: { ...DEFAULT_FILTERS, sizeRange: "gt1m" } }),
      key({ folderId: "2" }),
      key({ view: { kind: "deleted" } }),
      key({ foldDuplicates: true }),
    ];
    assert.equal(new Set([base, ...variants]).size, variants.length + 1);
    // Offsets and limits are not part of a listing's identity.
    const req = viewportRequestFor(baseInput)!;
    assert.equal(requestKey({ ...req, offset: 400, limit: 200 }), base);
    // Defaults query everything: no filter is on.
    assert.deepEqual(req, { scope: { kind: "all" }, sort: "name", descending: false });
  });

  it("queries orphan sources directly for the Lost view, and returns empty for disjoint categories", () => {
    const lost = viewportRequestFor({ ...baseInput, view: { kind: "lost" } })!;
    assert.deepEqual(lost, { scope: { kind: "all" }, sources: ["orphan"], sort: "name", descending: false });
    const req = viewportRequestFor({ ...baseInput, view: { kind: "category", category: "photo" }, filters: { ...DEFAULT_FILTERS, typeFilter: "video" } })!;
    assert.deepEqual(req.onlyIds, []);
  });

  it("pages large scans (including active/paused Tauri scans) or when forced on finished scans", () => {
    assert.equal(wantsPaging("done", 30_000, "tauri", null), true);
    assert.equal(wantsPaging("done", 25_000, "tauri", null), false);
    assert.equal(wantsPaging("running", 3_000_000, "tauri", null), true);
    assert.equal(wantsPaging("running", 10_000, "tauri", null), false);
    assert.equal(wantsPaging("paused", 3_000_000, "tauri", null), true);
    assert.equal(wantsPaging("running", 3_000_000, "tauri", "on"), false);
    assert.equal(wantsPaging("done", 10, "mock", "on"), true);
    assert.equal(wantsPaging("done", 3_000_000, "tauri", "off"), false);
    assert.equal(wantsPaging("done", 3_000_000, "mock", null), false);
  });

  it("lists the same rows the in-memory browser would", () => {
    const entries = fixture();
    const map = new Map(entries.map((e) => [e.id, e] as const));
    const children = new Map<string | null, string[]>();
    for (const e of entries) {
      const list = children.get(e.parentId) ?? [];
      list.push(e.id);
      children.set(e.parentId, list);
    }
    const entryMeta = new Map<string, EntryMeta>();
    for (const e of entries) entryMeta.set(e.id, { nameKey: e.name.toLowerCase(), modMs: e.modified ? Date.parse(e.modified) : 0, ext: entryExt(e.name) });
    const files = entries.filter((e) => e.kind === "file");
    const viewCounts: ViewCounts = {
      all: files.length,
      deleted: files.filter((e) => e.deleted).length,
      byCategory: { photo: 1, video: 1, document: 1, audio: 1, archive: 1 },
      carved: files.filter((e) => e.source.tier === "carved").length,
      carvedBy: { photo: 1, video: 1, document: 1, archive: 1, audio: 1 },
      checkpoints: files.filter((e) => e.source.tier === "snapshot").length,
      lost: 1,
    };
    const groups: DuplicateGroupInfo[] = [
      { sha256: "a", size: 1, canonicalId: "101", duplicateIds: ["109", "117"], redundantBytes: 2 },
      { sha256: "b", size: 1, canonicalId: "130", duplicateIds: ["131"], redundantBytes: 1 },
    ];
    const dupIndex = duplicateIndexOf(groups);

    const views: Array<{ view: SmartView; folderId: string | null }> = [
      { view: { kind: "all" }, folderId: null },
      { view: { kind: "deleted" }, folderId: null },
      { view: { kind: "category", category: "photo" }, folderId: null },
      { view: { kind: "category", category: "document" }, folderId: null },
      { view: { kind: "carved", category: null }, folderId: null },
      { view: { kind: "carved", category: "document" }, folderId: null },
      { view: { kind: "checkpoints" }, folderId: null },
      { view: { kind: "lost" }, folderId: null },
      { view: { kind: "all" }, folderId: "1" },
      { view: { kind: "all" }, folderId: "2" },
      { view: { kind: "all" }, folderId: "4" },
    ];
    const filters: Array<Partial<Filters>> = [
      {},
      { deletedOnly: true },
      { hideOverwritten: true },
      { hideSystemFiles: true },
      { typeFilter: "docs" },
      { typeFilter: "photo", sizeRange: "lt1m" },
      { sizeRange: "gt50m" },
      { ext: "jpg" },
      { text: "OTO-00" },
      { dateFrom: "2015-01-01", dateTo: "2019-06-30" },
      { dateFrom: "2018-01-01", dateBasis: "deleted", deletedOnly: true },
      { onlyEntryIds: ["101", "102", "103", "1", "9"] },
      { hideSystemFiles: true, typeFilter: "docs", deletedOnly: true },
    ];
    let checked = 0;
    for (const { view, folderId } of views) {
      for (const f of filters) {
        for (const fold of [false, true]) {
          const filtersFull = { ...DEFAULT_FILTERS, ...f };
          const sort = { key: "name" as SortKey, dir: 1 as const };
          const mem = computeListing({ entries: map, children, entryMeta, folderBytes: new Map(), viewCounts, view, folderId, filters: filtersFull, sort, foldDuplicates: fold, dupIndex });
          const req = viewportRequestFor({ ...baseInput, view, folderId, filters: filtersFull, sort, foldDuplicates: fold });
          const db = req ? rowsOf(entries, req, dupIndex.hidden) : [];
          const label = `${JSON.stringify(view)} folder=${folderId} ${JSON.stringify(f)} fold=${fold}`;
          assert.deepEqual(db.map((e) => e.id).sort(), mem.items.map((e) => e.id).sort(), label);
          if (mem.mode === "folder") {
            const kinds = db.map((e) => e.kind);
            assert.equal(kinds.lastIndexOf("folder") < kinds.indexOf("file") || !kinds.includes("file") || !kinds.includes("folder"), true, `folders first: ${label}`);
          }
          checked++;
        }
      }
    }
    assert.equal(checked, views.length * filters.length * 2);
  });
});

/* ------------------------------- selections ------------------------------- */

describe("Select All and Shift-click ranges", () => {
  const entries = fixture();
  const byId = new Map(entries.map((e) => [e.id, e] as const));
  const below = (root: string, req: ViewportRequest | null) => rowsOf(entries, subtreeRequest(req, root)).map((e) => e.id);

  it("Select All gathers every file of a view listing through queryViewportIds", async () => {
    const { api, calls } = fakeApi(entries);
    const req = viewportRequestFor({ ...baseInput, filters: { ...DEFAULT_FILTERS, deletedOnly: true, hideSystemFiles: true } })!;
    const files = await listingFiles(api, "s", req);
    assert.deepEqual(
      files.map((f) => f.id),
      rowsOf(entries, req).map((e) => e.id),
    );
    assert.equal(calls.pages, 0, "Select All must not page through rows");
    assert.ok(calls.ids >= 1);
    for (const f of files) {
      const e = byId.get(f.id)!;
      assert.deepEqual(f, { id: e.id, parentId: e.parentId, name: e.name, kind: "file", size: e.size, health: e.health });
    }
  });

  it("Select All in a folder takes every matching file below it, subfolders included", async () => {
    const { api } = fakeApi(entries);
    const filters = { ...DEFAULT_FILTERS, typeFilter: "photo" as const };
    const req = viewportRequestFor({ ...baseInput, folderId: "1", filters })!;
    const ids = (await listingFiles(api, "s", req)).map((f) => f.id).sort();
    const expected = entries
      .filter((e) => {
        if (e.kind !== "file" || e.category !== "photo") return false;
        for (let p = e.parentId; p; p = byId.get(p)?.parentId ?? null) if (p === "1") return true;
        return false;
      })
      .map((e) => e.id)
      .sort();
    assert.deepEqual(ids, expected);
    assert.ok(ids.some((id) => byId.get(id)!.parentId === "3"), "a file two folders down is selected");
  });

  it("Select All leaves folded duplicates out and hides system folders when asked", async () => {
    const folded = new Set(["109", "117"]);
    const { api } = fakeApi(entries, folded);
    const req = viewportRequestFor({ ...baseInput, foldDuplicates: true, filters: { ...DEFAULT_FILTERS, hideSystemFiles: true } })!;
    const ids = new Set((await listingFiles(api, "s", req)).map((f) => f.id));
    assert.ok(!ids.has("109") && !ids.has("117"));
    for (const id of ids) {
      const e = byId.get(id)!;
      // Carved files never count as system files.
      if (e.source.tier !== "carved") assert.ok(e.parentId !== "4" && e.parentId !== "5", `system file ${e.name} selected`);
      assert.notEqual(e.name, ".DS_Store");
    }
  });

  it("Shift-click selects the files of rows lo…hi in either direction, expanding folder rows", async () => {
    const { api, calls } = fakeApi(entries);
    const req = viewportRequestFor({ ...baseInput, folderId: "1", sort: { key: "size", dir: -1 } })!;
    const rows = rowsOf(entries, req);
    assert.equal(rows[0]!.kind, "folder");
    const [lo, hi] = [2, 9];
    const expected: string[] = [];
    const seen = new Set<string>();
    for (const r of rows.slice(lo, hi + 1).filter((e) => e.kind === "folder")) for (const id of below(r.id, req)) if (!seen.has(id) && seen.add(id)) expected.push(id);
    for (const r of rows.slice(lo, hi + 1).filter((e) => e.kind === "file")) if (!seen.has(r.id) && seen.add(r.id)) expected.push(r.id);
    const forward = (await rangeFiles(api, "s", req, lo, hi)).map((f) => f.id);
    const backward = (await rangeFiles(api, "s", req, hi, lo)).map((f) => f.id);
    assert.deepEqual(forward, expected);
    assert.deepEqual(backward, expected);
    assert.equal(calls.pages, 0);

    // A view listing: exactly the files of those rows, in listing order.
    const viewReq = viewportRequestFor({ ...baseInput, view: { kind: "deleted" }, sort: { key: "modified", dir: -1 } })!;
    const viewRows = rowsOf(entries, viewReq);
    const range = (await rangeFiles(api, "s", viewReq, 40, 10)).map((f) => f.id);
    assert.deepEqual(
      range,
      viewRows.slice(10, 41).map((e) => e.id),
    );
    // Past the end: clipped.
    const tail = await rangeFiles(api, "s", viewReq, viewRows.length - 2, viewRows.length + 10);
    assert.deepEqual(
      tail.map((f) => f.id),
      viewRows.slice(-2).map((e) => e.id),
    );
  });
});

/* --------------------------- store (paged mode) --------------------------- */

// Resolved while the module loads: the test runner closes its module loader before tests run.
const mockBridge = await loadBridge();

describe("paged selections in the store", () => {
  const entries = fixture();
  const folders = new Map(entries.filter((e) => e.kind === "folder").map((e) => [e.id, e] as const));
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const filesBelow = (root: string) => new Set(rowsOf(entries, subtreeRequest(null, root)).map((e) => e.id));

  /** Runs `body` against a paged session whose id queries answer after the given delays, in turn. */
  async function withPagedSession(delays: number[], body: () => Promise<void>) {
    const b = mockBridge;
    const { api, calls } = fakeApi(entries);
    const original = b.queryViewportIds;
    let n = 0;
    Object.assign(b, {
      queryViewportIds: async (sid: string, req: ViewportRequest) => {
        const d = delays[n++] ?? 0;
        if (d) await sleep(d);
        return api.queryViewportIds(sid, req);
      },
    });
    useApp.setState({
      session: { id: "paged-1" } as ScanSession,
      paged: true,
      entries: folders,
      selection: new Set(),
      fileMeta: new Map(),
      selectAll: null,
      selecting: false,
      recoveryOpen: false,
    });
    try {
      await body();
      assert.equal(calls.pages, 0, "selections never page through rows");
    } finally {
      Object.assign(b, { queryViewportIds: original });
      useApp.setState({ session: null, paged: false, entries: new Map(), selection: new Set(), fileMeta: new Map(), selectAll: null, selecting: false });
    }
  }

  it("applies folder selections in the order they were asked for, even when answers arrive out of order", async () => {
    await withPagedSession([40, 0], async () => {
      const { selectFolders } = useApp.getState();
      const a = selectFolders(["2"], true, null);
      const b = selectFolders(["6"], true, null);
      assert.equal(useApp.getState().selecting, true);
      await Promise.all([a, b]);
      const s = useApp.getState();
      const want = new Set([...filesBelow("2"), ...filesBelow("6")]);
      assert.ok(want.size > 0);
      assert.deepEqual(new Set(s.selection), want);
      assert.equal(s.selecting, false);
      // What paged mode knows of each selected file (for the summary and recovery).
      for (const id of want) assert.equal(s.fileMeta.get(id)?.name, entries.find((e) => e.id === id)!.name);
    });
  });

  it("Select All marks the listing, and a quicker Deselect All asked later still wins", async () => {
    await withPagedSession([0, 40, 0], async () => {
      const req = viewportRequestFor({ ...baseInput, filters: { ...DEFAULT_FILTERS, deletedOnly: true } })!;
      await useApp.getState().selectListing(req, true);
      let s = useApp.getState();
      assert.equal(s.selection.size, rowsOf(entries, req).length);
      assert.equal(s.selectAll?.key, requestKey(req));
      assert.equal(s.selectAll?.selection, s.selection);

      await Promise.all([useApp.getState().selectListing(req, true), useApp.getState().selectListing(req, false)]);
      s = useApp.getState();
      assert.equal(s.selection.size, 0);
      assert.equal(s.selectAll, null);
    });
  });

  it("Clear Selection drops selections still being gathered", async () => {
    await withPagedSession([40], async () => {
      const req = viewportRequestFor(baseInput)!;
      const pending = useApp.getState().selectListing(req, true);
      useApp.getState().clearSelection();
      await pending;
      const s = useApp.getState();
      assert.equal(s.selection.size, 0);
      assert.equal(s.selecting, false);
    });
  });

  it("Shift-click adds the files of the range to the selection", async () => {
    await withPagedSession([], async () => {
      const req = viewportRequestFor({ ...baseInput, view: { kind: "deleted" }, sort: { key: "size", dir: -1 } })!;
      const rows = rowsOf(entries, req);
      useApp.getState().selectFiles([{ id: rows[0]!.id, parentId: rows[0]!.parentId, name: rows[0]!.name, kind: "file", size: rows[0]!.size, health: rows[0]!.health }], true);
      await useApp.getState().selectListingRange(req, 12, 5);
      const s = useApp.getState();
      assert.deepEqual(new Set(s.selection), new Set([rows[0]!.id, ...rows.slice(5, 13).map((e) => e.id)]));
      assert.equal(s.selectAll, null);
    });
  });

  it("clearSelection and toggleSelect clear stale selectAll references", async () => {
    await withPagedSession([], async () => {
      const req = viewportRequestFor({ ...baseInput, filters: { ...DEFAULT_FILTERS, deletedOnly: true } })!;
      await useApp.getState().selectListing(req, true);
      assert.notEqual(useApp.getState().selectAll, null);

      useApp.getState().clearSelection();
      assert.equal(useApp.getState().selection.size, 0);
      assert.equal(useApp.getState().selectAll, null);

      await useApp.getState().selectListing(req, true);
      const firstId = [...useApp.getState().selection][0]!;
      assert.notEqual(useApp.getState().selectAll, null);

      useApp.getState().toggleSelect([firstId], false);
      assert.equal(useApp.getState().selectAll, null);
      assert.equal(useApp.getState().selection.has(firstId), false);
    });
  });
});

/* ------------------- Lane 3 frontend regression tests -------------------- */

describe("fresh scan completion & checkpoint switch activate paged mode", () => {
  const entries = fixture();
  const makeSession = (patch: Partial<ScanSession>): ScanSession => ({
    id: "scan-large-1",
    deviceId: "dev-1",
    partitionId: "p-1",
    sourceLabel: "Big Volume",
    fs: "apfs",
    mode: "deep",
    state: "running",
    phase: { key: "metadata", label: "Scanning" },
    bytesScanned: 0,
    bytesTotal: 1000,
    throughput: 0,
    etaSeconds: null,
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: null,
    counts: { found: 10, deleted: 3, carved: 0, checkpoints: 0, folders: 9 },
    checkpoints: [],
    activeCheckpoint: null,
    carved: { photo: 0, video: 0, document: 0, archive: 0, audio: 0, other: 0, bytes: 0 },
    savedPath: null,
    map: { buckets: 1, hits: [0], damaged: [0] },
    ...patch,
  });

  it("transitions a fresh running scan above VIEWPORT_PAGING_THRESHOLD into paged mode on completion", async () => {
    const b = mockBridge;
    const { api } = fakeApi(entries);
    const saved = {
      onScanEvent: b.onScanEvent,
      getEntriesPage: b.getEntriesPage,
      getRecoveredIds: b.getRecoveredIds,
      queryViewport: b.queryViewport,
      queryViewportIds: b.queryViewportIds,
      queryViewportGroups: b.queryViewportGroups,
      closeSession: b.closeSession,
    };
    const prevMode = useApp.getState().mode;
    let emit: ((ev: ScanEvent) => void) | null = null;
    const inflightPull = { resolve: null as (() => void) | null };
    let pullCalls = 0;

    Object.assign(b, {
      onScanEvent: async (_sid: string, cb: (ev: ScanEvent) => void) => {
        emit = cb;
        return () => {
          emit = null;
        };
      },
      getEntriesPage: async () => {
        pullCalls++;
        if (pullCalls === 1) {
          return { entries: entries.slice(0, 15), nextCursor: 15, hasMore: false };
        }
        // Simulate an in-flight pull that resolves only after completion switches to paged mode.
        await new Promise<void>((r) => {
          inflightPull.resolve = r;
        });
        return { entries: entries.slice(15, 30), nextCursor: 30, hasMore: false };
      },
      getRecoveredIds: async () => [],
      queryViewport: api.queryViewport,
      queryViewportIds: api.queryViewportIds,
      queryViewportGroups: api.queryViewportGroups,
      closeSession: async () => {},
    });

    try {
      useApp.setState({ mode: "tauri" });
      const running = makeSession({ state: "running", counts: { found: 6, deleted: 2, carved: 0, checkpoints: 0, folders: 9 } });
      await useApp.getState().openSession(running);
      assert.equal(useApp.getState().paged, false);
      // Wait for initial pullEntries slice to populate entries.
      await new Promise((r) => setTimeout(r, 15));
      const pickedFile = entries.slice(0, 15).find((e) => e.kind === "file")!;
      assert.ok(useApp.getState().entries.has(pickedFile.id));
      useApp.getState().toggleSelect([pickedFile.id], true);
      useApp.getState().focus(pickedFile.id);

      // Start a second in-flight pull during the running scan.
      emit!({
        type: "progress",
        session: makeSession({ state: "running", counts: { found: 20, deleted: 5, carved: 0, checkpoints: 0, folders: 9 } }),
      });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(pullCalls, 2);

      // Finish the scan above VIEWPORT_PAGING_THRESHOLD.
      const finished = makeSession({
        state: "done",
        finishedAt: "2026-01-01T00:05:00.000Z",
        counts: { found: VIEWPORT_PAGING_THRESHOLD + 500, deleted: 500, carved: 0, checkpoints: 0, folders: 9 },
      });
      emit!({ type: "progress", session: finished });

      // Immediately switched to paged mode and preserved selected fileMeta + focusedEntry.
      assert.equal(useApp.getState().paged, true);
      assert.equal(useApp.getState().fileMeta.get(pickedFile.id)?.name, pickedFile.name);
      assert.equal(useApp.getState().focusedEntry?.id, pickedFile.id);

      // Let the cancelled in-flight pull resolve; it must not repopulate file entries.
      inflightPull.resolve?.();
      await new Promise((r) => setTimeout(r, 25));

      const st = useApp.getState();
      assert.equal(st.paged, true);
      assert.equal(st.entries.has(pickedFile.id), false, "paged mode keeps files out of in-memory entries");
      assert.ok(st.entries.size > 0, "folder tree loaded from database");
      for (const e of st.entries.values()) assert.equal(e.kind, "folder");
      assert.equal(st.fileMeta.get(pickedFile.id)?.name, pickedFile.name);
      assert.ok(st.pagedSeq > 0);
    } finally {
      Object.assign(b, saved);
      await useApp.getState().closeSession();
      useApp.setState({ mode: prevMode });
    }
  });

  it("activates paged mode when switching to a large completed checkpoint", async () => {
    const b = mockBridge;
    const { api } = fakeApi(entries);
    const saved = {
      onScanEvent: b.onScanEvent,
      getEntriesPage: b.getEntriesPage,
      getRecoveredIds: b.getRecoveredIds,
      setCheckpoint: b.setCheckpoint,
      queryViewport: b.queryViewport,
      queryViewportIds: b.queryViewportIds,
      queryViewportGroups: b.queryViewportGroups,
      closeSession: b.closeSession,
    };
    const prevMode = useApp.getState().mode;
    const largeCp = {
      xid: 42,
      timestamp: "2025-12-01T00:00:00.000Z",
      kind: "checkpoint" as const,
      fileCount: VIEWPORT_PAGING_THRESHOLD + 1000,
      recoverableCount: 200,
      valid: true,
    };

    Object.assign(b, {
      onScanEvent: async () => () => {},
      getEntriesPage: async () => ({ entries: entries.slice(0, 12), nextCursor: 12, hasMore: false }),
      getRecoveredIds: async () => [],
      setCheckpoint: async () =>
        makeSession({
          state: "done",
          activeCheckpoint: 42,
          checkpoints: [largeCp],
          counts: { found: 100, deleted: 10, carved: 0, checkpoints: 1, folders: 9 },
        }),
      queryViewport: api.queryViewport,
      queryViewportIds: api.queryViewportIds,
      queryViewportGroups: api.queryViewportGroups,
      closeSession: async () => {},
    });

    try {
      useApp.setState({ mode: "tauri" });
      await useApp.getState().openSession(
        makeSession({
          state: "done",
          checkpoints: [largeCp],
          counts: { found: 100, deleted: 10, carved: 0, checkpoints: 1, folders: 9 },
        }),
      );
      assert.equal(useApp.getState().paged, false);

      await useApp.getState().setCheckpoint(42);
      await new Promise((r) => setTimeout(r, 25));

      assert.equal(useApp.getState().paged, true);
      for (const e of useApp.getState().entries.values()) assert.equal(e.kind, "folder");
    } finally {
      Object.assign(b, saved);
      await useApp.getState().closeSession();
      useApp.setState({ mode: prevMode });
    }
  });
});

describe("perceptual duplicate folding in paged requests & ranged timeline", () => {
  const entries = fixture();
  const map = new Map(entries.map((e) => [e.id, e] as const));
  const children = new Map<string | null, string[]>();
  for (const e of entries) {
    const list = children.get(e.parentId) ?? [];
    list.push(e.id);
    children.set(e.parentId, list);
  }
  const entryMeta = new Map<string, EntryMeta>();
  for (const e of entries) {
    entryMeta.set(e.id, { nameKey: e.name.toLowerCase(), modMs: e.modified ? Date.parse(e.modified) : 0, ext: entryExt(e.name) });
  }
  const photos = entries.filter((e) => e.kind === "file" && e.category === "photo" && e.modified !== null);
  const pPrimary = photos[0]!;
  const pDup1 = photos[1]!;
  const pDup2 = photos[2]!;
  const perceptualGroups: PerceptualDuplicateGroup[] = [
    { primaryId: pPrimary.id, duplicateIds: [pDup2.id, pDup1.id], maxDistance: 4 },
  ];

  it("wires perceptual duplicate exclusions into pagedRequestOf, requestKey, and viewport queries", async () => {
    const offReq = pagedRequestOf(
      {
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        duplicateGroups: [],
        foldPerceptualDuplicates: false,
        perceptualGroups,
        entries: map,
        children,
      },
      baseInput.nowMs,
    )!;
    const onReq = pagedRequestOf(
      {
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        duplicateGroups: [],
        foldPerceptualDuplicates: true,
        perceptualGroups,
        entries: map,
        children,
      },
      baseInput.nowMs,
    )!;

    assert.equal(offReq.excludeIds, undefined);
    assert.deepEqual(onReq.excludeIds, [pDup1.id, pDup2.id].sort());
    assert.notEqual(requestKey(offReq), requestKey(onReq));

    const { api } = fakeApi(entries);
    const ids = new Set((await listingFiles(api, "s", onReq)).map((f) => f.id));
    assert.equal(ids.has(pPrimary.id), true, "primary photo stays visible");
    assert.equal(ids.has(pDup1.id), false, "perceptual duplicate 1 is folded");
    assert.equal(ids.has(pDup2.id), false, "perceptual duplicate 2 is folded");
  });

  it("excludes perceptual duplicates in ranged computeRangedTimeline just like unranged listings", () => {
    const files = entries.filter((e) => e.kind === "file");
    const viewCounts: ViewCounts = {
      all: files.length,
      deleted: files.filter((e) => e.deleted).length,
      byCategory: { photo: photos.length, video: 1, document: 1, audio: 1, archive: 1 },
      carved: 1,
      carvedBy: { photo: 1, video: 1, document: 1, archive: 1, audio: 1 },
      checkpoints: 1,
      lost: 1,
    };
    const rangedFilters: Filters = { ...DEFAULT_FILTERS, dateFrom: "2016-01-01", dateTo: "2020-12-31" };
    const dummyListing = { items: [], mode: "view" as const, fileCount: 0 };

    const withoutFold = computeRangedTimeline(
      dummyListing,
      {
        entries: map,
        children,
        entryMeta,
        folderBytes: new Map(),
        viewCounts,
        view: { kind: "all" },
        folderId: null,
        filters: rangedFilters,
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        duplicateGroups: [],
        foldPerceptualDuplicates: false,
        perceptualGroups,
      },
      baseInput.nowMs,
    );
    const withFold = computeRangedTimeline(
      dummyListing,
      {
        entries: map,
        children,
        entryMeta,
        folderBytes: new Map(),
        viewCounts,
        view: { kind: "all" },
        folderId: null,
        filters: rangedFilters,
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        duplicateGroups: [],
        foldPerceptualDuplicates: true,
        perceptualGroups,
      },
      baseInput.nowMs,
    );

    assert.equal(withFold.dated, withoutFold.dated - 2, "two dated perceptual duplicates excluded from ranged timeline");
  });
});

describe("folder & Select-All checkboxes under active filters", () => {
  const entries = fixture();
  const map = new Map(entries.map((e) => [e.id, e] as const));
  const children = new Map<string | null, string[]>();
  for (const e of entries) {
    const list = children.get(e.parentId) ?? [];
    list.push(e.id);
    children.set(e.parentId, list);
  }
  const entryMeta = new Map<string, EntryMeta>();
  for (const e of entries) {
    entryMeta.set(e.id, { nameKey: e.name.toLowerCase(), modMs: e.modified ? Date.parse(e.modified) : 0, ext: entryExt(e.name) });
  }
  const unfilteredTotals = new Map<string, number>();
  for (const e of entries) {
    if (e.kind !== "file") continue;
    for (let p = e.parentId; p; p = map.get(p)?.parentId ?? null) {
      unfilteredTotals.set(p, (unfilteredTotals.get(p) ?? 0) + 1);
    }
  }

  it("checks and cleanly deselects a filtered folder and ListView Select-All in memory mode without sticking indeterminate", () => {
    const filters: Filters = { ...DEFAULT_FILTERS, deletedOnly: true };
    const photosFolder = map.get("2")!;
    const matching = matchingDescendantFiles(children, map, entryMeta, photosFolder.id, filters, null);
    const unfilteredTotal = unfilteredTotals.get(photosFolder.id)!;
    assert.ok(matching.length > 0 && matching.length < unfilteredTotal, "filter narrows folder strictly below unfiltered total");

    // 1) Initial: unchecked
    let selection = new Set<string>();
    let state = folderCheckState(unfilteredTotal, 0, matching, selection);
    assert.equal(state.checked, false);
    assert.equal(state.indeterminate, false);

    // 2) Select all matching descendants (first checkbox click): reaches checked=true, NOT stuck indeterminate
    selection = new Set(matching);
    state = folderCheckState(unfilteredTotal, matching.length, matching, selection);
    assert.equal(state.checked, true);
    assert.equal(state.indeterminate, false);

    // 3) Click again (passes !checked === false -> deselects matching descendants): back to unchecked
    for (const id of matching) selection.delete(id);
    state = folderCheckState(unfilteredTotal, 0, matching, selection);
    assert.equal(state.checked, false);
    assert.equal(state.indeterminate, false);

    // 4) ListView header Select-All in folder "1" under deletedOnly filter
    const listing = computeListing({
      entries: map,
      children,
      entryMeta,
      folderBytes: new Map(),
      viewCounts: {
        all: entries.length,
        deleted: 1,
        byCategory: { photo: 1, video: 1, document: 1, audio: 1, archive: 1 },
        carved: 1,
        carvedBy: { photo: 1, video: 1, document: 1, archive: 1, audio: 1 },
        checkpoints: 1,
        lost: 1,
      },
      view: null,
      folderId: "1",
      filters,
      sort: { key: "name", dir: 1 },
      foldDuplicates: false,
      dupIndex: duplicateIndexOf([]),
    });
    const folderIdsMap = new Map<string, string[]>();
    for (const item of listing.items) {
      if (item.kind === "folder") folderIdsMap.set(item.id, matchingDescendantFiles(children, map, entryMeta, item.id, filters, null));
    }
    const allMatchingInListing = listing.items.flatMap((it) => (it.kind === "folder" ? (folderIdsMap.get(it.id) ?? []) : [it.id]));
    const fullSel = new Set(allMatchingInListing);
    const selCounts = new Map<string, number>();
    for (const id of fullSel) {
      for (let p = map.get(id)?.parentId ?? null; p; p = map.get(p)?.parentId ?? null) {
        selCounts.set(p, (selCounts.get(p) ?? 0) + 1);
      }
    }
    const headerAfterSelectAll = listingSelectAllState(listing.items, fullSel, unfilteredTotals, selCounts, folderIdsMap);
    assert.equal(headerAfterSelectAll.allSelected, true);
    assert.equal(headerAfterSelectAll.someSelected, false);

    // Deselecting all matching items clears back to unchecked
    const emptySel = new Set<string>();
    const headerAfterDeselect = listingSelectAllState(listing.items, emptySel, unfilteredTotals, new Map(), folderIdsMap);
    assert.equal(headerAfterDeselect.allSelected, false);
    assert.equal(headerAfterDeselect.someSelected, false);
  });

  it("computes exact filtered folder totals for paged folders so selecting and deselecting toggles cleanly", async () => {
    const { api } = fakeApi(entries);
    const req = viewportRequestFor({ ...baseInput, folderId: "1", filters: { ...DEFAULT_FILTERS, deletedOnly: true } })!;
    const filteredTotals = await loadFilteredFolderTotals(api, "s", req, (id) => map.get(id)?.parentId);
    const photosMatching = rowsOf(entries, subtreeRequest(req, "2")).map((e) => e.id);
    assert.equal(filteredTotals.get("2"), photosMatching.length);
    assert.ok(photosMatching.length > 0 && photosMatching.length < unfilteredTotals.get("2")!);
  });
});
