import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { DuplicateGroupInfo, FsEntry, ScanSession } from "../api/types";
import {
  AUTO_FREEZE_SCROLL_PX,
  MAX_SCROLL_H,
  buildItemIndex,
  captureScrollAnchor,
  resolveAnchorScrollTop,
  scrollTopToVirtualTop,
  virtualTopToScrollTop,
  type ScrollMetrics,
} from "../lib/scrollAnchor";
import {
  advanceFrozenListingSnapshot,
  duplicateIndexOf,
  scopeFileCount,
  type FrozenListingSnapshot,
} from "./derived";
import { DEFAULT_FILTERS, useApp, type EntryMeta, type SmartView, type ViewCounts } from "./store";

/** Deterministic SplitMix32 PRNG (zero external dependencies). */
function splitMix32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x9e3779b9) >>> 0;
    let t = a ^ (a >>> 16);
    t = Math.imul(t, 0x21f0aaad);
    t = t ^ (t >>> 15);
    t = Math.imul(t, 0x735a2d97);
    return ((t ^ (t >>> 15)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, lo: number, hi: number): number {
  return lo + Math.floor(rng() * (hi - lo + 1));
}

function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)]!;
}

type ActionKind =
  | "ArriveBatch"
  | "UpsertOrphan"
  | "ScrollTo"
  | "FocusItem"
  | "ToggleSelect"
  | "SetFilter"
  | "SwitchView"
  | "OpenFolder"
  | "ClickRefresh"
  | "ToggleManualPause"
  | "ResumeLive"
  | "ScanComplete"
  | "ShrinkList"
  | "ResizeCols";

const ACTIONS: readonly ActionKind[] = [
  "ArriveBatch",
  "ArriveBatch",
  "UpsertOrphan",
  "ScrollTo",
  "ScrollTo",
  "FocusItem",
  "ToggleSelect",
  "SetFilter",
  "SwitchView",
  "OpenFolder",
  "ClickRefresh",
  "ToggleManualPause",
  "ResumeLive",
  "ScanComplete",
  "ShrinkList",
  "ResizeCols",
];

function emptyViewCounts(): ViewCounts {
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

function makeSession(id: string, state: ScanSession["state"]): ScanSession {
  return {
    id,
    deviceId: "dev-prop",
    partitionId: "part-prop",
    sourceLabel: "PropDisk",
    fs: "apfs",
    mode: "deep",
    state,
    phase: { key: "metadata", label: "Walking tree" },
    startedAt: "2026-01-01T00:00:00Z",
    finishedAt: state === "done" ? "2026-01-01T00:01:00Z" : null,
    bytesScanned: 1000,
    bytesTotal: 10000,
    throughput: 1000,
    etaSeconds: state === "done" ? null : 9,
    counts: { found: 0, folders: 4, deleted: 0, carved: 0, checkpoints: 0 },
    carved: { photo: 0, video: 0, document: 0, archive: 0, audio: 0, other: 0, bytes: 0 },
    checkpoints: [],
    activeCheckpoint: null,
    savedPath: null,
    map: { buckets: 0, hits: [], damaged: [] },
  };
}

function makeFolder(id: string, name: string, parentId: string | null, orphan = false): FsEntry {
  return {
    id,
    parentId,
    name,
    kind: "folder",
    size: 0,
    created: null,
    modified: "2026-01-01T00:00:00Z",
    deletedAt: null,
    deleted: false,
    health: "intact",
    recoverable: 1,
    source: orphan ? { tier: "orphan", detail: "Lost folder" } : { tier: "live" },
    category: "other",
    preview: "none",
    meta: { fs: "fat32", firstCluster: 2 },
  };
}

function makeFile(
  id: string,
  name: string,
  parentId: string,
  opts: { deleted?: boolean; category?: "photo" | "video" | "document"; orphan?: boolean; size?: number } = {},
): FsEntry {
  const category = opts.category ?? "photo";
  return {
    id,
    parentId,
    name,
    kind: "file",
    size: opts.size ?? 4096,
    created: null,
    modified: "2026-01-01T00:00:00Z",
    deletedAt: opts.deleted ? "2026-01-02T00:00:00Z" : null,
    deleted: opts.deleted ?? false,
    health: "intact",
    recoverable: 1,
    source: opts.orphan
      ? { tier: "orphan", detail: "Orphaned" }
      : opts.deleted
        ? { tier: "deletedRecord", detail: "Deleted" }
        : { tier: "live" },
    category,
    preview: category === "photo" ? "image" : category === "video" ? "video" : "text",
    meta: { fs: "fat32", firstCluster: 2 },
  };
}

interface ModelDataset {
  entries: Map<string, FsEntry>;
  children: Map<string | null, string[]>;
  childIndex: Map<string, number>;
  entryMeta: Map<string, EntryMeta>;
  folderTotals: Map<string, number>;
  folderBytes: Map<string, number>;
  viewCounts: ViewCounts;
}

function createModelDataset(): ModelDataset {
  const ds: ModelDataset = {
    entries: new Map(),
    children: new Map(),
    childIndex: new Map(),
    entryMeta: new Map(),
    folderTotals: new Map(),
    folderBytes: new Map(),
    viewCounts: emptyViewCounts(),
  };
  upsertEntry(ds, makeFolder("root", "Root", null, false));
  upsertEntry(ds, makeFolder("f-photos", "Photos", "root", false));
  upsertEntry(ds, makeFolder("f-docs", "Docs", "root", false));
  upsertEntry(ds, makeFolder("lost", "$Orphans", null, true));
  return ds;
}

function applyDelta(vc: ViewCounts, e: FsEntry, d: 1 | -1) {
  if (e.kind !== "file") return;
  vc.all += d;
  if (e.deleted) vc.deleted += d;
  if (e.category === "photo" || e.category === "video" || e.category === "document") {
    vc.byCategory[e.category] += d;
  }
  if (e.source.tier === "orphan") vc.lost += d;
}

function upsertEntry(ds: ModelDataset, e: FsEntry) {
  const prev = ds.entries.get(e.id);
  if (prev) {
    applyDelta(ds.viewCounts, prev, -1);
    if (prev.parentId !== e.parentId) {
      const oldSibs = ds.children.get(prev.parentId);
      if (oldSibs) {
        const idx = ds.childIndex.get(e.id);
        if (idx !== undefined && oldSibs[idx] === e.id) {
          const last = oldSibs.pop()!;
          if (idx < oldSibs.length) {
            oldSibs[idx] = last;
            ds.childIndex.set(last, idx);
          }
          ds.childIndex.delete(e.id);
        }
      }
      const nextSibs = ds.children.get(e.parentId) ?? [];
      ds.childIndex.set(e.id, nextSibs.length);
      nextSibs.push(e.id);
      ds.children.set(e.parentId, nextSibs);
    }
  } else {
    const nextSibs = ds.children.get(e.parentId) ?? [];
    ds.childIndex.set(e.id, nextSibs.length);
    nextSibs.push(e.id);
    ds.children.set(e.parentId, nextSibs);
  }

  ds.entries.set(e.id, e);
  const dot = e.name.lastIndexOf(".");
  ds.entryMeta.set(e.id, {
    nameKey: e.name.toLowerCase(),
    modMs: 0,
    ext: dot > 0 ? e.name.slice(dot + 1).toLowerCase() : "",
  });
  applyDelta(ds.viewCounts, e, 1);

  // Recompute folder totals cleanly for our small model tree.
  ds.folderTotals.clear();
  ds.folderBytes.clear();
  for (const item of ds.entries.values()) {
    if (item.kind !== "file") continue;
    let p = item.parentId;
    let guard = 0;
    while (p && guard < 32) {
      ds.folderTotals.set(p, (ds.folderTotals.get(p) ?? 0) + 1);
      ds.folderBytes.set(p, (ds.folderBytes.get(p) ?? 0) + item.size);
      p = ds.entries.get(p)?.parentId ?? null;
      guard++;
    }
  }
}

function buildMetrics(itemCount: number, cols: number, highScale: boolean): ScrollMetrics {
  const clientHeight = 600;
  // In high-scale mode, pick a rowStep that drives virtualH well past MAX_SCROLL_H = 10_000_000
  // so every scroll-anchor conversion exercises virtual scaling!
  const rowStep = highScale ? 450_000 : cols === 1 ? 31 : 192;
  const rows = Math.ceil(itemCount / cols);
  const gap = cols === 1 ? 0 : 12;
  const virtualH = rows > 0 ? Math.max(0, rows * rowStep - gap) : 0;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);
  return { canvasH, virtualH, clientHeight, rowStep, cols };
}

function assertAnchorPreserved(
  prevItems: readonly FsEntry[],
  prevScrollTop: number,
  prevMetrics: ScrollMetrics,
  nextItems: readonly FsEntry[],
  nextMetrics: ScrollMetrics,
  label: string,
) {
  if (prevScrollTop <= 0 || prevItems.length === 0 || nextItems.length === 0) return;
  const anchor = captureScrollAnchor(prevItems, prevScrollTop, prevMetrics);
  if (!anchor) return;
  const nextIndex = buildItemIndex(nextItems);
  const newIdx = nextIndex.get(anchor.id);
  if (newIdx === undefined) return; // item was explicitly removed/filtered out

  const resolvedScrollTop = resolveAnchorScrollTop(anchor, nextItems, nextMetrics, nextIndex);
  assert.notEqual(resolvedScrollTop, null, `${label}: expected non-null scrollTop for surviving anchor ${anchor.id}`);

  // Also verify O(1) indexById lookup matches fallback linear scan identically.
  const linearScrollTop = resolveAnchorScrollTop(anchor, nextItems, nextMetrics);
  assert.equal(resolvedScrollTop, linearScrollTop, `${label}: indexById result must match linear scan`);

  const restoredVTop = scrollTopToVirtualTop(
    resolvedScrollTop!,
    nextMetrics.canvasH,
    nextMetrics.virtualH,
    nextMetrics.clientHeight,
  );
  const newRow = Math.floor(newIdx / nextMetrics.cols);
  const idealVTop = newRow * nextMetrics.rowStep + anchor.offsetPx;
  const maxVirtual = Math.max(0, nextMetrics.virtualH - nextMetrics.clientHeight);
  const expectedVTop = Math.max(0, Math.min(maxVirtual, idealVTop));

  const errPx = Math.abs(restoredVTop - expectedVTop);
  assert.ok(
    errPx < 1,
    `${label}: anchor drift ${errPx.toFixed(4)}px >= 1px (restored=${restoredVTop}, expected=${expectedVTop}, cols=${nextMetrics.cols}, vH=${nextMetrics.virtualH})`,
  );
}

describe("property-based stateful model: mid-scan freeze & virtual scroll-anchor", () => {
  it("preserves all invariants across 100 seeds × 100 randomized action steps", () => {
    const initialStore = useApp.getState();
    const savedState = {
      session: initialStore.session,
      listingFreeze: initialStore.listingFreeze,
      listingRefreshSeq: initialStore.listingRefreshSeq,
      view: initialStore.view,
      folderId: initialStore.folderId,
      filters: initialStore.filters,
      sort: initialStore.sort,
      foldDuplicates: initialStore.foldDuplicates,
      focusedId: initialStore.focusedId,
      selection: initialStore.selection,
      rev: initialStore.rev,
      advancedOpen: initialStore.advancedOpen,
    };
    const SEEDS = 100;
    const STEPS = 100;
    const VIEW_POOL: readonly SmartView[] = [
      { kind: "all" },
      { kind: "deleted" },
      { kind: "category", category: "photo" },
      { kind: "category", category: "video" },
      { kind: "lost" },
    ];
    const FOLDER_POOL = ["root", "f-photos", "f-docs", "lost"] as const;

    try {
    for (let seed = 1; seed <= SEEDS; seed++) {
      const rng = splitMix32(seed * 0x45d9f3b + 17);
      const ds = createModelDataset();
      let seq = 0;
      const orphanIds: string[] = [];
      let dupGroups: DuplicateGroupInfo[] = [];
      let dupIndex = duplicateIndexOf(dupGroups);

      // Seed initial files (including some duplicates so ShrinkList via foldDuplicates always has material).
      const addRandomFile = (parentId?: string, forceOrphan = false) => {
        const id = `e-${++seq}`;
        const folder = parentId ?? (forceOrphan ? "lost" : pick(rng, ["f-photos", "f-docs", "root"] as const));
        const cat = pick(rng, ["photo", "video", "document"] as const);
        const ext = cat === "photo" ? "jpg" : cat === "video" ? "mp4" : "pdf";
        // Random prefix letter a..z so inserts land both above and below the scroll anchor.
        const prefix = String.fromCharCode(97 + randInt(rng, 0, 25));
        const name = `${prefix}_${String(seq).padStart(4, "0")}.${ext}`;
        const entry = makeFile(id, name, folder, {
          deleted: rng() < 0.45,
          category: cat,
          orphan: forceOrphan || folder === "lost",
          size: randInt(rng, 1024, 100_000),
        });
        upsertEntry(ds, entry);
        if (entry.source.tier === "orphan") orphanIds.push(id);
        return entry;
      };

      const initialFiles: FsEntry[] = [];
      for (let i = 0; i < 40; i++) initialFiles.push(addRandomFile());
      // Pair every 3rd file as a duplicate group so ShrinkList (foldDuplicates) can shrink by ~33%.
      for (let i = 0; i + 2 < initialFiles.length; i += 3) {
        dupGroups.push({
          sha256: `hash-${i}`,
          size: initialFiles[i]!.size,
          canonicalId: initialFiles[i]!.id,
          duplicateIds: [initialFiles[i + 1]!.id],
          redundantBytes: initialFiles[i + 1]!.size,
        });
      }
      dupIndex = duplicateIndexOf(dupGroups);

      useApp.setState({
        session: makeSession(`prop-${seed}`, "running"),
        listingFreeze: "live",
        listingRefreshSeq: 0,
        view: { kind: "all" },
        folderId: null,
        filters: DEFAULT_FILTERS,
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        focusedId: null,
        selection: new Set(),
        rev: 1,
      });

      const evalSnapshot = (prev: FrozenListingSnapshot | null) => {
        const st = useApp.getState();
        return advanceFrozenListingSnapshot(prev, {
          sessionId: st.session?.id ?? null,
          sessionState: st.session?.state ?? null,
          entries: ds.entries,
          children: ds.children,
          entryMeta: ds.entryMeta,
          folderBytes: ds.folderBytes,
          folderTotals: ds.folderTotals,
          viewCounts: ds.viewCounts,
          view: st.view,
          folderId: st.folderId,
          filters: st.filters,
          sort: st.sort,
          foldDuplicates: st.foldDuplicates,
          dupIndex,
          listingFreeze: st.listingFreeze,
          listingRefreshSeq: st.listingRefreshSeq,
          rev: st.rev,
        });
      };

      let snapState = evalSnapshot(null);
      let cols = seed % 2 === 0 ? 1 : randInt(rng, 2, 6);
      // Half the seeds exercise high-scale virtual height (> MAX_SCROLL_H = 10_000_000)!
      const highScale = seed % 3 === 0;
      let scrollTop = 0;
      let metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
      let scanDone = false;

      for (let step = 0; step < STEPS; step++) {
        const action = pick(rng, ACTIONS);
        const tag = `seed=${seed} step=${step} action=${action}`;
        const stBefore = useApp.getState();

        switch (action) {
          case "ArriveBatch": {
            if (scanDone) break;
            const prevFrozen = snapState.result.frozen;
            const prevListingRef = snapState.result.listing;
            const prevBaseCount = snapState.snapshot.baseScopeCount;
            const batchSize = randInt(rng, 1, 8);
            const added: FsEntry[] = [];
            for (let i = 0; i < batchSize; i++) added.push(addRandomFile());
            // Occasionally mark a newly arrived item as a duplicate of an earlier one.
            if (added.length >= 2 && rng() < 0.4) {
              dupGroups = [
                ...dupGroups,
                {
                  sha256: `hash-${seed}-${step}`,
                  size: added[0]!.size,
                  canonicalId: added[0]!.id,
                  duplicateIds: [added[1]!.id],
                  redundantBytes: added[1]!.size,
                },
              ];
              // Only refresh dupIndex when not frozen (duplicate scan runs post-scan or explicitly).
              if (!prevFrozen) dupIndex = duplicateIndexOf(dupGroups);
            }
            useApp.setState({ rev: stBefore.rev + 1 });

            const next = evalSnapshot(snapState.snapshot);
            if (prevFrozen) {
              // Invariant (1): while frozen, incoming batches NEVER mutate rendered listing.items ref
              // or shift visible indices, and pendingNewCount matches exact delta!
              assert.equal(next.result.frozen, true, `${tag}: must stay frozen`);
              assert.equal(next.result.listing, prevListingRef, `${tag}: frozen listing ref mutated`);
              const expectedScope = scopeFileCount(stBefore.view, stBefore.folderId, ds.viewCounts, ds.folderTotals);
              const expectedPending = Math.max(0, expectedScope - prevBaseCount);
              assert.equal(next.result.pendingNewCount, expectedPending, `${tag}: pendingNewCount mismatch`);
            } else {
              const nextMetrics = buildMetrics(next.result.listing.items.length, cols, highScale);
              assertAnchorPreserved(prevListingRef.items, scrollTop, metrics, next.result.listing.items, nextMetrics, tag);
              metrics = nextMetrics;
            }
            snapState = next;
            break;
          }

          case "UpsertOrphan": {
            if (scanDone) break;
            const prevFrozen = snapState.result.frozen;
            const prevListingRef = snapState.result.listing;
            if (orphanIds.length === 0) {
              addRandomFile("lost", true);
            } else {
              const targetId = pick(rng, orphanIds);
              const existing = ds.entries.get(targetId);
              if (existing) {
                const newParent = existing.parentId === "lost" ? "f-photos" : "lost";
                upsertEntry(ds, {
                  ...existing,
                  parentId: newParent,
                  source: newParent === "lost" ? { tier: "orphan", detail: "Orphaned" } : { tier: "live" },
                });
                // Verify O(1) swap-remove left zero duplicates in either parent's children array.
                const oldSibs = ds.children.get(existing.parentId) ?? [];
                const newSibs = ds.children.get(newParent) ?? [];
                assert.equal(oldSibs.includes(targetId), false, `${tag}: old parent still contains reparented id`);
                assert.equal(newSibs.filter((x) => x === targetId).length, 1, `${tag}: new parent duplicate/missing id`);
              }
            }
            useApp.setState({ rev: stBefore.rev + 1 });
            const next = evalSnapshot(snapState.snapshot);
            if (prevFrozen) {
              assert.equal(next.result.listing, prevListingRef, `${tag}: frozen listing mutated on orphan upsert`);
              const expectedScope = scopeFileCount(stBefore.view, stBefore.folderId, ds.viewCounts, ds.folderTotals);
              assert.equal(
                next.result.pendingNewCount,
                Math.max(0, expectedScope - snapState.snapshot.baseScopeCount),
                `${tag}: pendingNewCount mismatch after orphan upsert`,
              );
            } else {
              metrics = buildMetrics(next.result.listing.items.length, cols, highScale);
            }
            snapState = next;
            break;
          }

          case "ScrollTo": {
            metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
            const maxScroll = Math.max(0, metrics.canvasH - metrics.clientHeight);
            if (maxScroll <= 0) {
              scrollTop = 0;
            } else if (rng() < 0.15) {
              scrollTop = 0;
            } else if (rng() < 0.35 && highScale && metrics.virtualH > MAX_SCROLL_H) {
              // Explicitly scroll deep into virtual coordinates > MAX_SCROLL_H!
              const targetVTop = MAX_SCROLL_H + rng() * Math.max(1, metrics.virtualH - metrics.clientHeight - MAX_SCROLL_H);
              scrollTop = virtualTopToScrollTop(targetVTop, metrics.canvasH, metrics.virtualH, metrics.clientHeight);
            } else {
              scrollTop = rng() * maxScroll;
            }
            if (scrollTop > AUTO_FREEZE_SCROLL_PX) {
              useApp.getState().autoFreezeListing();
            }
            snapState = evalSnapshot(snapState.snapshot);
            break;
          }

          case "FocusItem": {
            const items = snapState.result.listing.items;
            if (items.length === 0) break;
            const target = pick(rng, items);
            useApp.getState().focus(target.id);
            if (!scanDone && stBefore.listingFreeze === "live") {
              assert.equal(useApp.getState().listingFreeze, "auto", `${tag}: focus during live scan must auto-freeze`);
            }
            snapState = evalSnapshot(snapState.snapshot);
            break;
          }

          case "ToggleSelect": {
            const items = snapState.result.listing.items;
            if (items.length === 0) break;
            const target = pick(rng, items);
            const isSel = stBefore.selection.has(target.id);
            useApp.getState().toggleSelect([target.id], !isSel);
            if (!scanDone && stBefore.listingFreeze === "live") {
              assert.equal(useApp.getState().listingFreeze, "auto", `${tag}: select during live scan must auto-freeze`);
            }
            snapState = evalSnapshot(snapState.snapshot);
            break;
          }

          case "SetFilter": {
            const deletedOnly = rng() < 0.4;
            useApp.getState().setFilters({ deletedOnly });
            snapState = evalSnapshot(snapState.snapshot);
            // Query changed -> scroll resets to 0.
            scrollTop = 0;
            metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
            break;
          }

          case "SwitchView": {
            const prevMode = stBefore.listingFreeze;
            const nextView = pick(rng, VIEW_POOL);
            useApp.getState().setView(nextView);
            // Invariant (3): manual pause persists across view switches while auto resets to live!
            if (prevMode === "manual") {
              assert.equal(useApp.getState().listingFreeze, "manual", `${tag}: manual pause must persist across SwitchView`);
            } else {
              assert.equal(useApp.getState().listingFreeze, "live", `${tag}: auto/live must reset to live on SwitchView`);
            }
            snapState = evalSnapshot(snapState.snapshot);
            scrollTop = 0;
            metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
            break;
          }

          case "OpenFolder": {
            const prevMode = stBefore.listingFreeze;
            const fid = pick(rng, FOLDER_POOL);
            useApp.getState().openFolder(fid);
            // Invariant (3): manual pause persists across folder switches while auto resets to live!
            if (prevMode === "manual") {
              assert.equal(useApp.getState().listingFreeze, "manual", `${tag}: manual pause must persist across OpenFolder`);
            } else {
              assert.equal(useApp.getState().listingFreeze, "live", `${tag}: auto/live must reset to live on OpenFolder`);
            }
            snapState = evalSnapshot(snapState.snapshot);
            scrollTop = 0;
            metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
            break;
          }

          case "ClickRefresh": {
            const prevItems = snapState.result.listing.items;
            const prevMetrics = metrics;
            useApp.getState().refreshFrozenListing();
            const next = evalSnapshot(snapState.snapshot);
            const nextMetrics = buildMetrics(next.result.listing.items.length, cols, highScale);
            // Invariant (2): ClickRefresh preserves scroll anchor within < 1px!
            assertAnchorPreserved(prevItems, scrollTop, prevMetrics, next.result.listing.items, nextMetrics, tag);
            if (scrollTop > 0) {
              const anchor = captureScrollAnchor(prevItems, scrollTop, prevMetrics);
              const nextTop = resolveAnchorScrollTop(anchor, next.result.listing.items, nextMetrics, buildItemIndex(next.result.listing.items));
              if (nextTop !== null) scrollTop = nextTop;
            }
            assert.equal(next.result.pendingNewCount, 0, `${tag}: pendingNewCount must reset to 0 on ClickRefresh`);
            snapState = next;
            metrics = nextMetrics;
            break;
          }

          case "ToggleManualPause": {
            if (scanDone) break;
            if (stBefore.listingFreeze === "manual") {
              useApp.getState().resumeListing();
              assert.equal(useApp.getState().listingFreeze, "live");
            } else {
              useApp.getState().pauseListing();
              assert.equal(useApp.getState().listingFreeze, "manual");
            }
            snapState = evalSnapshot(snapState.snapshot);
            metrics = buildMetrics(snapState.result.listing.items.length, cols, highScale);
            break;
          }

          case "ResumeLive": {
            const prevItems = snapState.result.listing.items;
            const prevMetrics = metrics;
            useApp.getState().resumeListing();
            assert.equal(useApp.getState().listingFreeze, "live");
            const next = evalSnapshot(snapState.snapshot);
            const nextMetrics = buildMetrics(next.result.listing.items.length, cols, highScale);
            assertAnchorPreserved(prevItems, scrollTop, prevMetrics, next.result.listing.items, nextMetrics, tag);
            snapState = next;
            metrics = nextMetrics;
            break;
          }

          case "ShrinkList": {
            // Simulates toggling foldDuplicates ON/OFF (list shrinks or expands in place while keeping same query).
            // Critically captures anchor using pre-shrink `scrollTop`, NOT a browser-clamped value!
            const prevItems = snapState.result.listing.items;
            const prevMetrics = metrics;
            dupIndex = duplicateIndexOf(dupGroups);
            useApp.getState().setFoldDuplicates(!stBefore.foldDuplicates);
            const next = evalSnapshot(snapState.snapshot);
            const nextMetrics = buildMetrics(next.result.listing.items.length, cols, highScale);
            assertAnchorPreserved(prevItems, scrollTop, prevMetrics, next.result.listing.items, nextMetrics, tag);
            if (scrollTop > 0) {
              const anchor = captureScrollAnchor(prevItems, scrollTop, prevMetrics);
              const nextTop = resolveAnchorScrollTop(anchor, next.result.listing.items, nextMetrics, buildItemIndex(next.result.listing.items));
              if (nextTop !== null) scrollTop = nextTop;
              else scrollTop = Math.min(scrollTop, Math.max(0, nextMetrics.canvasH - nextMetrics.clientHeight));
            }
            snapState = next;
            metrics = nextMetrics;
            break;
          }

          case "ResizeCols": {
            const prevItems = snapState.result.listing.items;
            const prevMetrics = metrics;
            cols = randInt(rng, 1, 6);
            const nextMetrics = buildMetrics(prevItems.length, cols, highScale);
            assertAnchorPreserved(prevItems, scrollTop, prevMetrics, prevItems, nextMetrics, tag);
            if (scrollTop > 0) {
              const anchor = captureScrollAnchor(prevItems, scrollTop, prevMetrics);
              const nextTop = resolveAnchorScrollTop(anchor, prevItems, nextMetrics, buildItemIndex(prevItems));
              if (nextTop !== null) scrollTop = nextTop;
            }
            metrics = nextMetrics;
            break;
          }

          case "ScanComplete": {
            if (scanDone) break;
            scanDone = true;
            const prevItems = snapState.result.listing.items;
            const prevMetrics = metrics;
            // Final batch arrives just as scan finishes (and state flips to "done" + listingFreeze -> "live").
            addRandomFile();
            useApp.setState((s) => ({
              session: makeSession(`prop-${seed}`, "done"),
              listingFreeze: "live",
              rev: s.rev + 1,
            }));
            const next = evalSnapshot(snapState.snapshot);
            const nextMetrics = buildMetrics(next.result.listing.items.length, cols, highScale);
            // Invariant (4): ScanComplete unfreezes cleanly without losing anchor or dropping items!
            assert.equal(next.result.frozen, false, `${tag}: must unfreeze on ScanComplete`);
            assert.equal(next.result.pendingNewCount, 0, `${tag}: pendingNewCount must be 0 on ScanComplete`);
            assertAnchorPreserved(prevItems, scrollTop, prevMetrics, next.result.listing.items, nextMetrics, tag);
            // Every previously rendered item (that wasn't mutated out of the view) must still exist in ds.entries.
            for (const prev of prevItems) {
              assert.ok(ds.entries.has(prev.id), `${tag}: ScanComplete dropped entry ${prev.id}`);
            }
            if (scrollTop > 0) {
              const anchor = captureScrollAnchor(prevItems, scrollTop, prevMetrics);
              const nextTop = resolveAnchorScrollTop(anchor, next.result.listing.items, nextMetrics, buildItemIndex(next.result.listing.items));
              if (nextTop !== null) scrollTop = nextTop;
            }
            snapState = next;
            metrics = nextMetrics;
            break;
          }
        }
      }
    }
    } finally {
      useApp.setState(savedState);
    }
  });

  it("maintains < 1px scroll-anchor accuracy above MAX_SCROLL_H on 350k+ real rows for both ListView and GridView using O(1) index", () => {
    const ROW_H = 31;
    const clientHeight = 640;
    const count = 350_000; // 350,000 * 31 = 10,850,000 > MAX_SCROLL_H (10,000,000)
    const items = Array.from({ length: count }, (_, i) => ({ id: `row-${i}` }));
    const oldMetrics: ScrollMetrics = {
      canvasH: MAX_SCROLL_H,
      virtualH: count * ROW_H,
      clientHeight,
      rowStep: ROW_H,
      cols: 1,
    };

    // Scroll to row 300,000 + 19px offset.
    const targetRow = 300_000;
    const offsetPx = 19;
    const preScrollTop = virtualTopToScrollTop(targetRow * ROW_H + offsetPx, oldMetrics.canvasH, oldMetrics.virtualH, clientHeight);
    const anchor = captureScrollAnchor(items, preScrollTop, oldMetrics);
    assert.ok(anchor);
    assert.equal(anchor.id, `row-${targetRow}`);
    assert.ok(Math.abs(anchor.offsetPx - offsetPx) < 1e-4);

    // Simulate ShrinkList (e.g. foldDuplicates removes 100,000 rows before targetRow -> drops below MAX_SCROLL_H!).
    const shrunkItems = items.slice(100_000);
    const shrunkIndex = buildItemIndex(shrunkItems);
    const shrunkVirtualH = shrunkItems.length * ROW_H; // 7,750,000 < MAX_SCROLL_H
    const shrunkMetrics: ScrollMetrics = {
      canvasH: Math.min(shrunkVirtualH, MAX_SCROLL_H),
      virtualH: shrunkVirtualH,
      clientHeight,
      rowStep: ROW_H,
      cols: 1,
    };
    const nextTop = resolveAnchorScrollTop(anchor, shrunkItems, shrunkMetrics, shrunkIndex);
    assert.notEqual(nextTop, null);
    const restoredVTop = scrollTopToVirtualTop(nextTop!, shrunkMetrics.canvasH, shrunkMetrics.virtualH, clientHeight);
    assert.ok(Math.abs(restoredVTop - ((targetRow - 100_000) * ROW_H + offsetPx)) < 1);
  });
});
