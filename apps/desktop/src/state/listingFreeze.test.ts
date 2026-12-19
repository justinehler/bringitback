import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { DeviceInfo, FsEntry, ScanSession } from "../api/types";
import { datasetFor, viewAt } from "../api/mock/dataset";
import { createMockBridge } from "../api/mock/backend";
import { initialDevices } from "../api/mock/devices";
import { FS_LABEL } from "../lib/format";
import {
  MAX_SCROLL_H,
  captureScrollAnchor,
  resolveAnchorScrollTop,
  scrollTopToVirtualTop,
} from "../lib/scrollAnchor";
import {
  advanceFrozenListingSnapshot,
  duplicateIndexOf,
  type FrozenListingSnapshot,
} from "./derived";
import { DEFAULT_FILTERS, hasSmartRisk, useApp, type EntryMeta, type ViewCounts } from "./store";

function makeFile(id: string, name: string, parentId: string | null = "root", deleted = false): FsEntry {
  return {
    id,
    parentId,
    name,
    kind: "file",
    size: 4096,
    created: null,
    modified: "2026-01-01T00:00:00Z",
    deletedAt: null,
    deleted,
    health: "intact",
    recoverable: 1,
    source: deleted ? { tier: "deletedRecord", detail: "Deleted" } : { tier: "live" },
    category: "photo",
    preview: "image",
    meta: { fs: "fat32", firstCluster: 2 },
  };
}

function makeRunningSession(id = "scan-1", state: ScanSession["state"] = "running"): ScanSession {
  return {
    id,
    deviceId: "dev-1",
    partitionId: "part-1",
    sourceLabel: "Disk › Data",
    fs: "apfs",
    mode: "quick",
    state,
    phase: { key: "metadata", label: "Walking tree" },
    startedAt: "2026-01-01T00:00:00Z",
    finishedAt: null,
    bytesScanned: 1000,
    bytesTotal: 10000,
    throughput: 1000,
    etaSeconds: 9,
    counts: { found: 0, folders: 1, deleted: 0, carved: 0, checkpoints: 0 },
    carved: { photo: 0, video: 0, document: 0, archive: 0, audio: 0, other: 0, bytes: 0 },
    checkpoints: [],
    activeCheckpoint: null,
    savedPath: null,
    map: { buckets: 0, hits: [], damaged: [] },
  };
}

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

function buildDataset(files: FsEntry[]) {
  const entries = new Map<string, FsEntry>();
  const children = new Map<string | null, string[]>();
  const entryMeta = new Map<string, EntryMeta>();
  const folderTotals = new Map<string, number>();
  const folderBytes = new Map<string, number>();
  const viewCounts = emptyViewCounts();

  for (const f of files) {
    entries.set(f.id, f);
    const list = children.get(f.parentId) ?? [];
    list.push(f.id);
    children.set(f.parentId, list);
    entryMeta.set(f.id, { nameKey: f.name.toLowerCase(), modMs: 0, ext: "jpg" });
    viewCounts.all += 1;
    if (f.deleted) viewCounts.deleted += 1;
    viewCounts.byCategory.photo += 1;
    if (f.parentId) {
      folderTotals.set(f.parentId, (folderTotals.get(f.parentId) ?? 0) + 1);
      folderBytes.set(f.parentId, (folderBytes.get(f.parentId) ?? 0) + f.size);
    }
  }
  return { entries, children, entryMeta, folderTotals, folderBytes, viewCounts };
}

describe("product invariants", () => {
  it("starts with Advanced expanded and all smart filters / foldDuplicates OFF", () => {
    const s = useApp.getState();
    assert.equal(s.advancedOpen, true);
    assert.equal(s.foldDuplicates, false);
    assert.equal(s.foldPerceptualDuplicates, false);
    assert.equal(s.checkpointDiffOnly, false);
    assert.equal(s.autoNameCarved, false);
    assert.deepEqual(s.filters, DEFAULT_FILTERS);
    assert.equal(DEFAULT_FILTERS.deletedOnly, false);
    assert.equal(DEFAULT_FILTERS.hideOverwritten, false);
    assert.equal(DEFAULT_FILTERS.hideSystemFiles, false);
    assert.equal(DEFAULT_FILTERS.dateRange, "all");
    assert.equal(DEFAULT_FILTERS.sizeRange, "all");
    assert.equal(DEFAULT_FILTERS.typeFilter, "all");
    assert.equal(DEFAULT_FILTERS.ext, "all");
    assert.equal(DEFAULT_FILTERS.text, "");
  });
});

describe("mid-scan auto-freeze and refresh", () => {
  it("freezes updates on scroll/click/filter, tracks pendingNewCount in O(1), refreshes on click, and unfreezes on completion", () => {
    const initial = [makeFile("f2", "zebra.jpg"), makeFile("f3", "mango.jpg")];
    const ds = buildDataset(initial);
    const dupIndex = duplicateIndexOf([]);
    const sort = { key: "name" as const, dir: 1 as const };

    useApp.setState({
      session: makeRunningSession("scan-1", "running"),
      listingFreeze: "live",
      listingRefreshSeq: 0,
      view: { kind: "all" },
      folderId: null,
      filters: DEFAULT_FILTERS,
      sort,
      foldDuplicates: false,
      focusedId: null,
      selection: new Set(),
      rev: 1,
    });

    const step = (prev: FrozenListingSnapshot | null) => {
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

    // 1. Live mode renders initial sorted items.
    let state = step(null);
    assert.equal(state.result.frozen, false);
    assert.equal(state.result.pendingNewCount, 0);
    assert.deepEqual(
      state.result.listing.items.map((x) => x.name),
      ["mango.jpg", "zebra.jpg"],
    );

    // 2. User scrolls down -> autoFreezeListing() freezes the snapshot.
    useApp.getState().autoFreezeListing();
    assert.equal(useApp.getState().listingFreeze, "auto");
    state = step(state.snapshot);
    assert.equal(state.result.frozen, true);
    assert.equal(state.result.pendingNewCount, 0);

    // 3. New files arrive alphabetically ABOVE existing items and rev bumps.
    const arrived = [makeFile("f1", "apple.jpg"), makeFile("f0", "apricot.jpg")];
    for (const f of arrived) {
      ds.entries.set(f.id, f);
      ds.entryMeta.set(f.id, { nameKey: f.name.toLowerCase(), modMs: 0, ext: "jpg" });
      ds.viewCounts.all += 1;
      ds.viewCounts.byCategory.photo += 1;
    }
    useApp.setState({ rev: 2 });

    const frozenBefore = state.result.listing;
    state = step(state.snapshot);
    assert.equal(state.result.frozen, true);
    // Exact same listing reference -> zero recompute, rows did not shift!
    assert.equal(state.result.listing, frozenBefore);
    assert.equal(state.result.pendingNewCount, 2);

    // 4. User clicks "+2 new · Refresh" -> updates snapshot, resets pendingNewCount, stays frozen!
    useApp.getState().refreshFrozenListing();
    state = step(state.snapshot);
    assert.equal(state.result.frozen, true);
    assert.equal(state.result.pendingNewCount, 0);
    assert.deepEqual(
      state.result.listing.items.map((x) => x.name),
      ["apple.jpg", "apricot.jpg", "mango.jpg", "zebra.jpg"],
    );

    // 5. Another file arrives while still frozen -> pendingNewCount becomes 1.
    const f4 = makeFile("f4", "banana.jpg");
    ds.entries.set(f4.id, f4);
    ds.entryMeta.set(f4.id, { nameKey: f4.name.toLowerCase(), modMs: 0, ext: "jpg" });
    ds.viewCounts.all += 1;
    ds.viewCounts.byCategory.photo += 1;
    useApp.setState({ rev: 3 });
    state = step(state.snapshot);
    assert.equal(state.result.pendingNewCount, 1);
    assert.equal(state.result.listing.items.length, 4);

    // 6. Scan finishes -> automatically unfreezes and shows all 5 final files cleanly!
    useApp.setState({ session: makeRunningSession("scan-1", "done") });
    state = step(state.snapshot);
    assert.equal(state.result.frozen, false);
    assert.equal(state.result.pendingNewCount, 0);
    assert.equal(state.result.listing.items.length, 5);
  });

  it("supports clicking/selecting/filtering auto-freeze and manual Live/Pause toggle across view switches", () => {
    useApp.setState({
      session: makeRunningSession("scan-2", "running"),
      listingFreeze: "live",
      filters: DEFAULT_FILTERS,
      view: { kind: "all" },
      folderId: null,
      focusedId: null,
      selection: new Set(),
    });

    // Clicking / focusing an item auto-freezes.
    useApp.getState().focus("f1");
    assert.equal(useApp.getState().listingFreeze, "auto");

    // Switching view while auto-frozen resets back to live.
    useApp.getState().setView({ kind: "category", category: "photo" });
    assert.equal(useApp.getState().listingFreeze, "live");

    // Toggling a filter auto-freezes.
    useApp.getState().setFilters({ deletedOnly: true });
    assert.equal(useApp.getState().listingFreeze, "auto");

    // Resuming live returns to live mode.
    useApp.getState().resumeListing();
    assert.equal(useApp.getState().listingFreeze, "live");

    // Manual pause is respected across view and folder switches.
    useApp.getState().pauseListing();
    assert.equal(useApp.getState().listingFreeze, "manual");
    useApp.getState().setView({ kind: "deleted" });
    assert.equal(useApp.getState().listingFreeze, "manual");
    useApp.getState().openFolder("folder-1");
    assert.equal(useApp.getState().listingFreeze, "manual");

    // Explicit resume exits manual pause.
    useApp.getState().resumeListing();
    assert.equal(useApp.getState().listingFreeze, "live");

    // Selection also auto-freezes.
    useApp.getState().toggleSelect(["f1"], true);
    assert.equal(useApp.getState().listingFreeze, "auto");
  });
});

describe("scroll-anchor preservation", () => {
  it("pins the topmost visible row at the exact pixel offset when rows insert above in ListView", () => {
    const ROW_H = 31;
    const clientHeight = 310;
    const oldItems = Array.from({ length: 100 }, (_, i) => ({ id: `item-${i}` }));
    const oldMetrics = { canvasH: 100 * ROW_H, virtualH: 100 * ROW_H, clientHeight, rowStep: ROW_H, cols: 1 };

    // Scrolled 10 rows + 12px into item-10.
    const anchor = captureScrollAnchor(oldItems, 10 * ROW_H + 12, oldMetrics);
    assert.deepEqual(anchor, { id: "item-10", offsetPx: 12 });

    // 40 new items insert above item-10.
    const inserted = Array.from({ length: 40 }, (_, i) => ({ id: `new-${i}` }));
    const newItems = [...inserted, ...oldItems];
    const newMetrics = { canvasH: newItems.length * ROW_H, virtualH: newItems.length * ROW_H, clientHeight, rowStep: ROW_H, cols: 1 };

    const nextTop = resolveAnchorScrollTop(anchor, newItems, newMetrics);
    assert.equal(nextTop, 50 * ROW_H + 12);
  });

  it("preserves scroll anchor under MAX_SCROLL_H virtual scaling for 1M+ rows", () => {
    const ROW_H = 31;
    const clientHeight = 600;
    const oldCount = 500_000;
    const oldVirtualH = oldCount * ROW_H; // 15,500,000 > MAX_SCROLL_H
    const oldCanvasH = Math.min(oldVirtualH, MAX_SCROLL_H);
    assert.equal(oldCanvasH, MAX_SCROLL_H);

    // Build sparse-like test with real indices around row 250_000.
    const targetRow = 250_000;
    const offsetPx = 17;
    const targetVTop = targetRow * ROW_H + offsetPx;
    const oldScrollTop = ((targetVTop / (oldVirtualH - clientHeight)) * (oldCanvasH - clientHeight));

    const fakeOld = Array.from({ length: oldCount }, (_, i) => ({ id: `r-${i}` }));
    const anchor = captureScrollAnchor(fakeOld, oldScrollTop, {
      canvasH: oldCanvasH,
      virtualH: oldVirtualH,
      clientHeight,
      rowStep: ROW_H,
      cols: 1,
    });
    assert.ok(anchor);
    assert.equal(anchor.id, `r-${targetRow}`);
    assert.ok(Math.abs(anchor.offsetPx - offsetPx) < 1e-6);

    // Insert 10,000 new rows above.
    const prepend = Array.from({ length: 10_000 }, (_, i) => ({ id: `pre-${i}` }));
    const newItems = [...prepend, ...fakeOld];
    const newVirtualH = newItems.length * ROW_H;
    const newCanvasH = Math.min(newVirtualH, MAX_SCROLL_H);

    const nextScrollTop = resolveAnchorScrollTop(anchor, newItems, {
      canvasH: newCanvasH,
      virtualH: newVirtualH,
      clientHeight,
      rowStep: ROW_H,
      cols: 1,
    });
    assert.ok(nextScrollTop !== null);

    // Converting nextScrollTop back to virtual top lands on row (targetRow + 10_000) + offsetPx.
    const restoredVTop = scrollTopToVirtualTop(nextScrollTop, newCanvasH, newVirtualH, clientHeight);
    assert.ok(Math.abs(restoredVTop - ((targetRow + 10_000) * ROW_H + offsetPx)) < 1e-4);
  });

  it("preserves scroll anchor across GridView columns and returns null when at top", () => {
    const rowStep = 192;
    const cols = 4;
    const clientHeight = 600;
    const oldItems = Array.from({ length: 80 }, (_, i) => ({ id: `g-${i}` }));
    const oldRows = Math.ceil(oldItems.length / cols);
    const oldH = oldRows * rowStep - 12;

    // At scrollTop = 0, capture returns null so top stays pinned to top.
    assert.equal(captureScrollAnchor(oldItems, 0, { canvasH: oldH, virtualH: oldH, clientHeight, rowStep, cols }), null);

    // Scrolled into row 5 (item g-20) by 25px.
    const anchor = captureScrollAnchor(oldItems, 5 * rowStep + 25, { canvasH: oldH, virtualH: oldH, clientHeight, rowStep, cols });
    assert.deepEqual(anchor, { id: "g-20", offsetPx: 25 });

    // Insert 12 items (3 full rows) before g-20 -> moves to row 8.
    const newItems = [...Array.from({ length: 12 }, (_, i) => ({ id: `ng-${i}` })), ...oldItems];
    const newRows = Math.ceil(newItems.length / cols);
    const newH = newRows * rowStep - 12;
    const nextTop = resolveAnchorScrollTop(anchor, newItems, { canvasH: newH, virtualH: newH, clientHeight, rowStep, cols });
    assert.equal(nextTop, 8 * rowStep + 25);
  });
});

describe("optical disc and legacy media rescue", () => {
  it("never flags optical drives as having SMART risk and labels optical filesystems cleanly", () => {
    const opticalDev: DeviceInfo = {
      id: "dev-opt-test",
      name: "USB DVD-R",
      model: "DVD-RW",
      vendor: "HL-DT-ST",
      node: "/dev/sr0",
      bus: "usb",
      media: "optical",
      size: 4_700_000_000,
      sectorSize: 2048,
      isInternal: false,
      isRemovable: true,
      isSystem: false,
      trim: { supported: false, enabled: false },
      smart: { status: "failing", recommendImageFirst: true, summary: "Synthetic" },
      partitions: [],
      advisories: [{ code: "smartWarning", level: "caution", title: "Synthetic", body: "Synthetic" }],
    };
    assert.equal(hasSmartRisk(opticalDev), false);
    assert.equal(hasSmartRisk({ ...opticalDev, media: "hdd" }), true);
    assert.equal(FS_LABEL.audiocd, "Audio CD");
    assert.equal(FS_LABEL.udf, "UDF");
    assert.equal(FS_LABEL.iso9660, "ISO 9660");
  });

  it("exposes the contextual optical mock device with sessions, VAT, and undated bridge tree", () => {
    const devs = initialDevices();
    assert.equal(devs[0]?.id, "dev-t7");
    const opt = devs.find((d) => d.media === "optical");
    assert.ok(opt, "expected an optical mock device");
    assert.equal(opt.opticalSummary?.sessions, 2);
    assert.ok(opt.advisories.some((a) => a.code === "opticalMedia"));
    const ds = datasetFor("opt-udf", 0, opt.partitions[0]!.size);
    assert.equal(ds.fs, "udf");
    const kinds = new Set(ds.checkpoints.map((c) => c.kind));
    assert.ok(kinds.has("checkpoint") && kinds.has("session") && kinds.has("tree"));
    const bridgeTree = ds.checkpoints.find((c) => c.kind === "tree")!;
    assert.equal(bridgeTree.timestamp, "");
    assert.ok(viewAt(ds, bridgeTree.xid, false).length > 1);
  });
});

describe("wave 5 contextual IPC & mock backend parity", () => {
  it("stays silent on healthy drives and exposes all 12 new IPC commands in mock mode", async () => {
    const b = createMockBridge();
    const devs = await b.listDevices();
    assert.ok(devs.length > 0);

    // Healthy drives produce zero triage findings.
    const triage = await b.runPrescanTriage("dev-t7", null);
    assert.equal(triage.findings.length, 0);
    assert.equal(triage.recommendedAction, "proceed");

    // RAID parameter auto-detection returns ranked layouts.
    const raid = await b.detectRaidParameters(["dev-t7", "dev-wd", "dev-sd"], 3);
    assert.ok(raid.length >= 1);
    assert.equal(raid[0]!.level, "raid5");
    assert.equal(raid[0]!.memberOrder.length, 3);

    // Normal drive scan returns null for mapfile health (no clutter).
    const normalScan = await b.startScan({ deviceId: "dev-t7", partitionId: "t7-media", mode: "quick", autoNameCarved: false });
    await b.cancelScan(normalScan.id);
    const normalEntries = await b.getEntries(normalScan.id);
    const firstFile = normalEntries.find((e) => e.kind === "file");
    if (firstFile) {
      assert.equal(await b.getEntryMapfileHealth(normalScan.id, firstFile.id), null);
    }

    // Disk image scan exposes mapfile integrity, domain map export, retry, diff, perceptual dedup, photo repair, nested inspect.
    const imgDev = await b.openDiskImage("/tmp/sample.img");
    assert.ok(imgDev);
    const imgScan = await b.loadSession();
    assert.ok(imgScan);
    const diff = await b.diffCheckpoints(imgScan.id, null, null);
    assert.ok(Array.isArray(diff.added) && Array.isArray(diff.deleted) && Array.isArray(diff.modified));
    const perc = await b.findPerceptualDuplicates(imgScan.id, 8);
    assert.ok(Array.isArray(perc));
    const chk = await b.analyzeChkFiles("dev-sd", "sd-card");
    assert.ok(Array.isArray(chk));
    const imgEntries = await b.getEntries(imgScan.id);
    const photo = imgEntries.find((e) => e.kind === "file" && e.category === "photo");
    if (photo) {
      const rep = await b.repairPhotoWithReference(imgScan.id, photo.id, "/tmp/ref.jpg", "/tmp/out.jpg");
      assert.equal(rep.outPath, "/tmp/out.jpg");
      const nested = await b.inspectNestedImage(imgScan.id, photo.id);
      assert.ok("id" in nested || "device" in nested);
    }
    const domainOut = await b.exportEntryDomainMap(imgScan.id, [], "/tmp/domain.map", true);
    assert.equal(domainOut.path, "/tmp/domain.map");
    const retryRes = await b.retryEntryBadSectors({
      sessionId: imgScan.id,
      entryIds: [],
      sourceDeviceId: imgScan.deviceId,
      destImagePath: "/tmp/sample.img",
    });
    assert.equal(retryRes.remainingBadSectors, 0);
    await b.closeSession(normalScan.id);
    await b.closeSession(imgScan.id);

    // CoreStorage & WD bridge unlocks return the unlocked DeviceInfo.
    const unlockedCs = await b.unlockCoreStorage("t7-vault", "correct-horse", null);
    assert.ok(unlockedCs.id);
    const unlockedWd = await b.unlockWdBridge("dev-wd", null);
    assert.equal(unlockedWd.id, "dev-wd");
  });
});

import "./prop_listing_scroll.test";
