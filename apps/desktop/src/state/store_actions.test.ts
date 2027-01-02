import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BridgeError,
  loadBridge,
  type BackupDiffProgress,
  type BibBridge,
  type CheckpointDiff,
  type DeviceInfo,
  type DuplicateGroupInfo,
  type DuplicateScanProgress,
  type FsEntry,
  type PerceptualDuplicateGroup,
  type ScanEvent,
  type ScanSession,
  type ViewportRequest,
} from "../api/bridge";
import { exportRecoveryReport, loadSavedScan, openDiskImage, safeFileName, saveCurrentSession } from "./actions";
import {
  buildTimeline,
  computeListing,
  computeRangedTimeline,
  descendantFiles,
  displayPath,
  duplicateIndexOf,
  effectiveDuplicateIndexOf,
  filtersActive,
  folderCheckState,
  listingSelectAllState,
  makeSystemTester,
  matchingDescendantCounts,
  matchingDescendantFiles,
  pathOf,
  perceptualIndexOf,
  roots,
  scopeFileCount,
  viewKeyOf,
} from "./derived";
import {
  BUILTIN_PRESETS,
  DEFAULT_FILTERS,
  applyTheme,
  hasSmartRisk,
  lostFolderId,
  perceptualExcludedIds,
  presetFilters,
  presetMatches,
  useApp,
  type EntryMeta,
  type Filters,
  type ViewCounts,
} from "./store";

// Resolved while Vite's module loader is still open.
const baseBridge = await loadBridge();

/* ------------------------------- helpers ---------------------------------- */

function makeSession(patch: Partial<ScanSession> = {}): ScanSession {
  return {
    id: "scan-test-1",
    deviceId: "dev-1",
    partitionId: "part-1",
    sourceLabel: "Samsung T7 › Media Archive",
    fs: "apfs",
    mode: "deep",
    state: "done",
    phase: { key: "finalizing", label: "Scan complete" },
    bytesScanned: 10_000,
    bytesTotal: 10_000,
    throughput: 0,
    etaSeconds: 0,
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:01:00.000Z",
    counts: { found: 3, deleted: 1, carved: 1, checkpoints: 1, folders: 2 },
    checkpoints: [
      { xid: 100, timestamp: "2025-12-01T00:00:00.000Z", kind: "checkpoint", historyId: "cp-100", fileCount: 10, recoverableCount: 4, valid: true },
      { xid: 200, timestamp: "2025-12-15T00:00:00.000Z", kind: "snapshot", name: "Time Machine", historyId: "cp-200", fileCount: 12, recoverableCount: 2, valid: true },
    ],
    activeCheckpoint: null,
    carved: { photo: 1, video: 0, document: 0, archive: 0, audio: 0, other: 0, bytes: 2048 },
    savedPath: null,
    map: { buckets: 1, hits: [1], damaged: [0] },
    ...patch,
  };
}

function makeFolder(id: string, name: string, parentId: string | null = null, orphan = false): FsEntry {
  return {
    id,
    parentId,
    name,
    kind: "folder",
    category: "other",
    size: 0,
    created: null,
    modified: "2026-01-01T00:00:00.000Z",
    deletedAt: null,
    deleted: false,
    health: "intact",
    recoverable: 1,
    source: orphan ? { tier: "orphan", detail: "Lost folder" } : { tier: "live" },
    preview: "none",
    meta: { fs: "apfs", oid: 1, xid: 1, inode: 1, parentInode: 0, flags: [] },
  };
}

function makeFile(id: string, name: string, parentId: string | null = "root", patch: Partial<FsEntry> = {}): FsEntry {
  return {
    id,
    parentId,
    name,
    kind: "file",
    category: "photo",
    size: 4096,
    created: "2025-06-01T00:00:00.000Z",
    modified: "2026-01-01T12:00:00.000Z",
    deletedAt: null,
    deleted: false,
    health: "intact",
    recoverable: 1,
    source: { tier: "live" },
    preview: "image",
    meta: { fs: "apfs", oid: 10, xid: 100, inode: 10, parentInode: 1, flags: [] },
    ...patch,
  };
}

function makeDevice(patch: Partial<DeviceInfo> = {}): DeviceInfo {
  return {
    id: "dev-1",
    name: "Test Drive",
    model: "Model X",
    vendor: "Vendor",
    node: "/dev/disk4",
    bus: "usb",
    media: "hdd",
    size: 1_000_000_000_000,
    sectorSize: 512,
    isInternal: false,
    isRemovable: true,
    isSystem: false,
    trim: { supported: false, enabled: false },
    partitions: [
      {
        id: "part-1",
        deviceId: "dev-1",
        name: "Data",
        node: "disk4s1",
        fs: "apfs",
        size: 1_000_000_000_000,
        used: 500_000_000_000,
        offset: 0,
        mountPoint: "/Volumes/Data",
        encryption: null,
        advisories: [],
      },
    ],
    advisories: [],
    ...patch,
  };
}

class MemoryStorage implements Storage {
  private map = new Map<string, string>();
  get length() {
    return this.map.size;
  }
  clear() {
    this.map.clear();
  }
  getItem(k: string) {
    return this.map.has(k) ? this.map.get(k)! : null;
  }
  key(i: number) {
    return [...this.map.keys()][i] ?? null;
  }
  removeItem(k: string) {
    this.map.delete(k);
  }
  setItem(k: string, v: string) {
    this.map.set(k, String(v));
  }
}

async function withStubbedBridge<T>(
  overrides: Partial<BibBridge>,
  fn: () => Promise<T> | T,
): Promise<T> {
  const savedBridge: Partial<Record<keyof BibBridge, unknown>> = {};
  for (const key of Object.keys(overrides) as Array<keyof BibBridge>) {
    savedBridge[key] = baseBridge[key];
  }
  Object.assign(baseBridge, overrides);

  const prev = useApp.getState();
  const savedStore = {
    mode: prev.mode,
    theme: prev.theme,
    autoCheckUpdates: prev.autoCheckUpdates,
    availableUpdate: prev.availableUpdate,
    screen: prev.screen,
    devices: prev.devices,
    devicesLoading: prev.devicesLoading,
    devicesError: prev.devicesError,
    startingScanTarget: prev.startingScanTarget,
    session: prev.session,
    view: prev.view,
    folderId: prev.folderId,
    filters: prev.filters,
    sort: prev.sort,
    layout: prev.layout,
    focusedId: prev.focusedId,
    focusedEntry: prev.focusedEntry,
    selection: prev.selection,
    detailOpen: prev.detailOpen,
    detailTab: prev.detailTab,
    inspectorEnabled: prev.inspectorEnabled,
    advancedOpen: prev.advancedOpen,
    unlockPartitionId: prev.unlockPartitionId,
    recoveryOpen: prev.recoveryOpen,
    recoveryIds: prev.recoveryIds,
    imagerOpen: prev.imagerOpen,
    imagerDeviceId: prev.imagerDeviceId,
    paletteOpen: prev.paletteOpen,
    fullDiskAccessPrompt: prev.fullDiskAccessPrompt,
    smartPrompt: prev.smartPrompt,
    toasts: prev.toasts,
    filterPresets: prev.filterPresets,
    recoveredIds: prev.recoveredIds,
    duplicateGroups: prev.duplicateGroups,
    duplicateScanning: prev.duplicateScanning,
    duplicateProgress: prev.duplicateProgress,
    foldDuplicates: prev.foldDuplicates,
    perceptualGroups: prev.perceptualGroups,
    perceptualScanning: prev.perceptualScanning,
    foldPerceptualDuplicates: prev.foldPerceptualDuplicates,
    autoNameCarved: prev.autoNameCarved,
    checkpointDiffOnly: prev.checkpointDiffOnly,
    checkpointDiffLoading: prev.checkpointDiffLoading,
    checkpointDiff: prev.checkpointDiff,
    onlyEntryIdsSource: prev.onlyEntryIdsSource,
    rawSearchOpen: prev.rawSearchOpen,
    videoRebuildOpen: prev.videoRebuildOpen,
    customRulesOpen: prev.customRulesOpen,
    backupDiffOpen: prev.backupDiffOpen,
    mountOpen: prev.mountOpen,
    backupDiff: prev.backupDiff,
    backupDiffStarting: prev.backupDiffStarting,
    paged: prev.paged,
    selectAll: prev.selectAll,
    selecting: prev.selecting,
  };

  try {
    return await fn();
  } finally {
    // Ensure any open session / listeners / timers are cleaned up before restoring the bridge.
    if (useApp.getState().session) {
      const prevClose = baseBridge.closeSession;
      const prevList = baseBridge.listDevices;
      Object.assign(baseBridge, {
        closeSession: async () => {},
        listDevices: async () => [],
      });
      await useApp.getState().closeSession();
      Object.assign(baseBridge, { closeSession: prevClose, listDevices: prevList });
    }
    Object.assign(baseBridge, savedBridge);
    useApp.setState(savedStore);
  }
}

/* --------------------------------- tests ---------------------------------- */

describe("store scan lifecycle, indexing & session isolation", () => {
  it("guards double startScan, forwards autoNameCarved, handles scan events, and cleans up on closeSession", async () => {
    let startCalls = 0;
    let lastAutoName: boolean | undefined;
    let emit: ((ev: ScanEvent) => void) | null = null;
    let unsubCount = 0;
    let closedId: string | null = null;
    let resolveStart!: (s: ScanSession) => void;

    const initialEntries = [
      makeFolder("root", "/", null),
      makeFolder("f-pics", "Pictures", "root"),
      makeFile("e1", "sunset.jpg", "f-pics", { size: 5000, modified: "2026-02-01T10:00:00Z" }),
    ];

    await withStubbedBridge(
      {
        listDevices: async () => [makeDevice()],
        startScan: async (req) => {
          startCalls++;
          lastAutoName = req.autoNameCarved;
          return new Promise<ScanSession>((r) => {
            resolveStart = r;
          });
        },
        onScanEvent: async (_sid, cb) => {
          emit = cb;
          return () => {
            unsubCount++;
            emit = null;
          };
        },
        getEntries: async () => initialEntries,
        getRecoveredIds: async () => ["e1"],
        closeSession: async (sid) => {
          closedId = sid;
        },
      },
      async () => {
        useApp.setState({ mode: "mock", autoNameCarved: true, toasts: [] });

        // Launch two concurrent startScan calls; second must be dropped while startingScanTarget is set.
        const p1 = useApp.getState().startScan("dev-1", "part-1", "deep");
        assert.equal(useApp.getState().startingScanTarget, "part-1");
        const p2 = useApp.getState().startScan("dev-1", "part-1", "deep");
        assert.equal(startCalls, 1);

        resolveStart(makeSession({ id: "s-live", state: "running" }));
        await Promise.all([p1, p2]);

        assert.equal(lastAutoName, true);
        assert.equal(useApp.getState().startingScanTarget, null);
        assert.equal(useApp.getState().screen, "workspace");
        assert.equal(useApp.getState().session?.id, "s-live");
        assert.equal(useApp.getState().entries.size, 3);
        assert.equal(useApp.getState().folderTotals.get("root"), 1);
        assert.equal(useApp.getState().folderBytes.get("f-pics"), 5000);
        // Recovered marks loaded asynchronously.
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(useApp.getState().recoveredIds.has("e1"), true);

        // Events for another session id must be ignored completely.
        emit!({ type: "entries", sessionId: "other-session", entries: [makeFile("x", "foreign.jpg", "root")] });
        assert.equal(useApp.getState().entries.has("x"), false);

        // Incremental entry arrival + mutation + reparenting + malformed modified date safety.
        emit!({
          type: "entries",
          sessionId: "s-live",
          entries: [
            makeFolder("f-docs", "Docs", "root"),
            makeFile("e2", "notes.txt", "f-docs", { category: "text", size: 1200, deleted: true, modified: "not-a-date" }),
          ],
        });
        assert.equal(useApp.getState().entries.size, 5);
        assert.equal(useApp.getState().entryMeta.get("e2")?.modMs, 0);
        assert.equal(useApp.getState().folderTotals.get("f-docs"), 1);
        assert.equal(useApp.getState().folderDeletedTotals.get("f-docs"), 1);
        assert.equal(useApp.getState().folderTotals.get("root"), 2);

        // Reparent e2 from f-docs -> f-pics and mutate size.
        emit!({
          type: "entries",
          sessionId: "s-live",
          entries: [makeFile("e2", "notes.txt", "f-pics", { category: "text", size: 3200, deleted: false })],
        });
        assert.equal(useApp.getState().children.get("f-docs")?.includes("e2"), false);
        assert.equal(useApp.getState().children.get("f-pics")?.includes("e2"), true);
        // Force refreshListing to flush deferred folder totals rebuild immediately.
        await useApp.getState().refreshListing();
        assert.equal(useApp.getState().folderTotals.get("f-docs") ?? 0, 0);
        assert.equal(useApp.getState().folderTotals.get("f-pics"), 2);
        assert.equal(useApp.getState().folderBytes.get("f-pics"), 8200);

        // Progress transitions running -> paused -> running -> cancelled -> done.
        for (const state of ["paused", "running", "cancelled", "done"] as const) {
          emit!({ type: "progress", session: makeSession({ id: "s-live", state }) });
          assert.equal(useApp.getState().session?.state, state);
        }

        // Closing cleans up listeners, resets screen, and calls closeSession + refreshDevices.
        await useApp.getState().closeSession();
        assert.equal(closedId, "s-live");
        assert.equal(unsubCount, 1);
        assert.equal(useApp.getState().screen, "home");
        assert.equal(useApp.getState().session, null);
        assert.equal(useApp.getState().entries.size, 0);
      },
    );
  });

  it("handles out-of-order child/folder arrival and staged atomic reset-and-pull in Tauri mode", async () => {
    let emit: ((ev: ScanEvent) => void) | null = null;
    const pages = [
      [makeFile("late-child", "orphan-first.jpg", "late-folder", { size: 700 })],
      [makeFolder("late-folder", "LateFolder", "root"), makeFolder("root", "/", null)],
    ];
    let pageCalls = 0;

    await withStubbedBridge(
      {
        onScanEvent: async (_sid, cb) => {
          emit = cb;
          return () => {
            emit = null;
          };
        },
        getEntriesPage: async (_sid, afterId) => {
          pageCalls++;
          if (afterId === 0) return { entries: pages[0]!, nextCursor: 1, hasMore: true };
          if (afterId === 1) return { entries: pages[1]!, nextCursor: 2, hasMore: false };
          return { entries: [], nextCursor: 2, hasMore: false };
        },
        getRecoveredIds: async () => [],
        closeSession: async () => {},
        listDevices: async () => [],
      },
      async () => {
        useApp.setState({ mode: "tauri" });
        await useApp.getState().openSession(makeSession({ id: "s-tauri", state: "running", counts: { found: 1, folders: 2, deleted: 0, carved: 0, checkpoints: 0 } }));
        await new Promise((r) => setTimeout(r, 20));
        assert.ok(pageCalls >= 2);
        // Flush folder totals rebuild via refreshListing.
        await useApp.getState().refreshListing();
        assert.equal(useApp.getState().folderTotals.get("late-folder"), 1);
        assert.equal(useApp.getState().folderTotals.get("root"), 1);
        assert.equal(useApp.getState().folderBytes.get("root"), 700);

        // Emit empty reset event in Tauri mode -> triggers staged atomic reset-and-pull.
        const beforeResetCalls = pageCalls;
        emit!({ type: "reset", sessionId: "s-tauri", entries: [] });
        await new Promise((r) => setTimeout(r, 20));
        assert.ok(pageCalls > beforeResetCalls);
        assert.equal(useApp.getState().refreshingListing, false);
        assert.equal(useApp.getState().entries.size, 3);
      },
    );
  });
});

describe("actions.ts workflows", () => {
  it("sanitizes report filenames cleanly across POSIX, Windows, and control characters", () => {
    assert.equal(safeFileName("Samsung T7 › Media Archive"), "Samsung T7 - Media Archive");
    assert.equal(safeFileName('  ../foo:bar*baz?"<>|\x00  '), "foo-bar-baz");
    assert.equal(safeFileName("a".repeat(120)).length, 80);
    assert.equal(safeFileName("///...---"), "");
  });

  it("opens disk images and sparsebundles, loads/saves sessions, and exports HTML recovery reports", async () => {
    const dev = makeDevice({ id: "img-1", name: "Backup.dmg", media: "image", imagePath: "/tmp/Backup.dmg" });
    const loaded = makeSession({ id: "loaded-1", sourceLabel: "Disk › Archive" });
    let revealed: string | null = null;
    let pickedReportDefault = "";
    let openedKind: string | null = null;

    await withStubbedBridge(
      {
        openDiskImage: async () => {
          openedKind = "file";
          return dev;
        },
        openSparseBundle: async () => {
          openedKind = "bundle";
          return { ...dev, name: "Mac.sparsebundle" };
        },
        listDevices: async () => [dev],
        loadSession: async () => loaded,
        saveSession: async () => "C:\\Users\\alex\\scan.bibscan",
        pickReportDestination: async (_t, def) => {
          pickedReportDefault = def;
          return "/tmp/report.html";
        },
        exportHealthReport: async (_sid, dest) => dest,
        revealPath: async (p) => {
          revealed = p;
        },
        onScanEvent: async () => () => {},
        getEntries: async () => [],
        getRecoveredIds: async () => [],
        closeSession: async () => {},
      },
      async () => {
        useApp.setState({ toasts: [], devices: [], session: null });

        const img = await openDiskImage("file");
        assert.equal(openedKind, "file");
        assert.equal(img?.id, "img-1");
        assert.equal(useApp.getState().devices.length, 1);
        assert.equal(useApp.getState().toasts.at(-1)?.tone, "success");

        const bundle = await openDiskImage("bundle");
        assert.equal(openedKind, "bundle");
        assert.equal(bundle?.name, "Mac.sparsebundle");

        // No-op save when no session is open.
        const toastsBefore = useApp.getState().toasts.length;
        await saveCurrentSession();
        assert.equal(useApp.getState().toasts.length, toastsBefore);

        await loadSavedScan();
        assert.equal(useApp.getState().session?.id, "loaded-1");
        assert.equal(useApp.getState().screen, "workspace");

        await saveCurrentSession();
        const saveToast = useApp.getState().toasts.at(-1)!;
        assert.equal(saveToast.tone, "success");
        assert.ok(saveToast.text.includes("scan.bibscan"));

        await exportRecoveryReport();
        assert.ok(pickedReportDefault.endsWith(".html") && !pickedReportDefault.includes("›"));
        const repToast = useApp.getState().toasts.at(-1)!;
        assert.equal(repToast.tone, "success");
        assert.ok(repToast.action);
        repToast.action!.run();
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(revealed, "/tmp/report.html");
      },
    );
  });

  it("handles cancelled pickers silently and reports errors via error toasts", async () => {
    await withStubbedBridge(
      {
        openDiskImage: async () => null,
        loadSession: async () => {
          throw new Error("corrupt bibscan");
        },
        saveSession: async () => {
          throw new Error("disk full");
        },
        pickReportDestination: async () => null,
      },
      async () => {
        useApp.setState({ toasts: [], session: makeSession() });
        assert.equal(await openDiskImage(), null);
        assert.equal(useApp.getState().toasts.length, 0);

        await loadSavedScan();
        assert.equal(useApp.getState().toasts.at(-1)?.tone, "error");
        assert.ok(useApp.getState().toasts.at(-1)?.text.includes("corrupt bibscan"));

        await saveCurrentSession();
        assert.equal(useApp.getState().toasts.at(-1)?.tone, "error");
        assert.ok(useApp.getState().toasts.at(-1)?.text.includes("disk full"));

        const n = useApp.getState().toasts.length;
        await exportRecoveryReport();
        assert.equal(useApp.getState().toasts.length, n);
      },
    );
  });
});

describe("checkpoints, Checkpoint Diff & stale-response race guards", () => {
  it("switches checkpoints while preserving recoveredIds, toggles Checkpoint Diff, and rejects stale/re-entrant diff responses", async () => {
    let diffCalls = 0;
    let resolveDiff!: (d: CheckpointDiff) => void;
    let rejectDiff!: (err: unknown) => void;
    const cpEntries = [
      makeFolder("root", "/", null),
      makeFile("x100-1", "deleted-doc.pdf", "root", { category: "document", deleted: true }),
      makeFile("x100-2", "modified-doc.pdf", "root", { category: "document" }),
      makeFile("x100-3", "unchanged.pdf", "root", { category: "document" }),
    ];

    await withStubbedBridge(
      {
        onScanEvent: async () => () => {},
        getEntries: async () => cpEntries,
        getRecoveredIds: async () => ["x100-1"],
        setCheckpoint: async (_sid, xid) => makeSession({ id: "s-cp", activeCheckpoint: xid }),
        diffCheckpoints: async () => {
          diffCalls++;
          return new Promise<CheckpointDiff>((resolve, reject) => {
            resolveDiff = resolve;
            rejectDiff = reject;
          });
        },
        closeSession: async () => {},
        listDevices: async () => [],
      },
      async () => {
        useApp.setState({ mode: "mock" });
        await useApp.getState().openSession(makeSession({ id: "s-cp", activeCheckpoint: null }));
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(useApp.getState().recoveredIds.has("x100-1"), true);

        // Switch to checkpoint 100 -> recoveredIds must survive, filters/selection reset.
        useApp.getState().toggleSelect(["x100-1"], true);
        await useApp.getState().setCheckpoint(100);
        assert.equal(useApp.getState().session?.activeCheckpoint, 100);
        assert.equal(useApp.getState().selection.size, 0);
        assert.equal(useApp.getState().recoveredIds.has("x100-1"), true);

        // Trigger Checkpoint Diff twice concurrently -> second call must be ignored by re-entrancy guard.
        const d1 = useApp.getState().toggleCheckpointDiffOnly();
        const d2 = useApp.getState().toggleCheckpointDiffOnly();
        assert.equal(diffCalls, 1);
        assert.equal(useApp.getState().checkpointDiffLoading, true);

        resolveDiff({
          baselineHistoryId: "cp-100",
          targetHistoryId: null,
          baselineModifiedIds: ["x100-2"],
          added: [{ kind: "added", path: "/new.pdf", entryId: "new-99", baselineSize: null, currentSize: 100 }],
          deleted: [{ kind: "deleted", path: "/deleted-doc.pdf", entryId: "x100-1", baselineSize: 4096, currentSize: null }],
          modified: [{ kind: "modified", path: "/modified-doc.pdf", entryId: "cur-2", baselineSize: 1000, currentSize: 2000 }],
        });
        await Promise.all([d1, d2]);

        assert.equal(useApp.getState().checkpointDiffOnly, true);
        assert.equal(useApp.getState().onlyEntryIdsSource, "checkpointDiff");
        assert.deepEqual(useApp.getState().filters.onlyEntryIds, ["x100-1", "x100-2"]);

        // Clearing onlyEntryIds via setFilters clears checkpointDiffOnly + source.
        useApp.getState().setFilters({ onlyEntryIds: null });
        assert.equal(useApp.getState().checkpointDiffOnly, false);
        assert.equal(useApp.getState().onlyEntryIdsSource, null);

        // Regression test: switching checkpoints while diffCheckpoints is in flight discards the stale diff!
        const stalePromise = useApp.getState().toggleCheckpointDiffOnly();
        assert.equal(diffCalls, 2);
        await useApp.getState().setCheckpoint(200);
        resolveDiff({
          baselineHistoryId: "cp-100",
          targetHistoryId: null,
          baselineModifiedIds: ["x100-2"],
          added: [],
          deleted: [{ kind: "deleted", path: "/old.pdf", entryId: "x100-1", baselineSize: 100, currentSize: null }],
          modified: [],
        });
        await stalePromise;
        assert.equal(useApp.getState().session?.activeCheckpoint, 200);
        assert.equal(useApp.getState().checkpointDiffOnly, false);
        assert.equal(useApp.getState().filters.onlyEntryIds, null);

        // Error path: active diff rejection resets checkpointDiffLoading, emits a toast, and allows retry.
        useApp.setState({ toasts: [] });
        const errDiffPromise = useApp.getState().toggleCheckpointDiffOnly();
        assert.equal(useApp.getState().checkpointDiffLoading, true);
        rejectDiff(new Error("diff I/O error"));
        await errDiffPromise;
        assert.equal(useApp.getState().checkpointDiffLoading, false);
        assert.equal(useApp.getState().checkpointDiffOnly, false);
        assert.equal(useApp.getState().toasts.length, 1);

        // Retry after rejection works (re-entrancy guard was properly cleared).
        const retryPromise = useApp.getState().toggleCheckpointDiffOnly();
        assert.equal(useApp.getState().checkpointDiffLoading, true);
        resolveDiff({
          baselineHistoryId: "cp-200",
          targetHistoryId: null,
          baselineModifiedIds: [],
          added: [],
          deleted: [{ kind: "deleted", path: "/deleted-doc.pdf", entryId: "x100-1", baselineSize: 4096, currentSize: null }],
          modified: [],
        });
        await retryPromise;
        assert.equal(useApp.getState().checkpointDiffLoading, false);
        assert.equal(useApp.getState().checkpointDiffOnly, true);
        useApp.getState().setFilters({ onlyEntryIds: null });

        // Stale rejection after checkpoint switch must not emit a toast or leave loading stuck.
        useApp.setState({ toasts: [] });
        const staleErrPromise = useApp.getState().toggleCheckpointDiffOnly();
        await useApp.getState().setCheckpoint(100);
        rejectDiff(new Error("stale checkpoint diff error"));
        await staleErrPromise;
        assert.equal(useApp.getState().checkpointDiffLoading, false);
        assert.equal(useApp.getState().toasts.length, 0);
      },
    );
  });
});

describe("derived listings, smart views, filters, sorting, system paths & timeline", () => {
  function buildFixture() {
    const list: FsEntry[] = [
      makeFolder("root", "/", null),
      makeFolder("f-photos", "Photos", "root"),
      makeFolder("f-sys", "node_modules", "root"),
      makeFolder("f-sys-sub", "pkg", "f-sys"),
      makeFolder("lost-root", "Lost Folders", null, true),
      makeFile("p1", "IMG_001.jpg", "f-photos", { size: 500_000, modified: "2026-01-10T10:00:00Z", health: "intact" }),
      makeFile("p2", "IMG_002.jpg", "f-photos", {
        size: 2_000_000,
        modified: "2025-12-01T10:00:00Z",
        deletedAt: "2026-01-14T10:00:00Z",
        deleted: true,
        health: "partial",
        source: { tier: "deletedRecord", detail: "Deleted" },
      }),
      makeFile("p3", "IMG_003.jpg", "f-photos", {
        size: 15_000_000,
        modified: "2024-06-01T10:00:00Z",
        deleted: true,
        health: "overwritten",
        source: { tier: "deletedRecord", detail: "Deleted" },
      }),
      makeFile("v1", "clip.mp4", "root", { category: "video", size: 80_000_000, modified: "2025-08-01T10:00:00Z", preview: "video" }),
      makeFile("v2", "huge.mov", "root", { category: "video", size: 1_500_000_000, modified: null, preview: "video" }),
      makeFile("d1", "report.pdf", "root", { category: "document", size: 120_000_000, modified: "2025-05-01T10:00:00Z", preview: "pdf", source: { tier: "snapshot", xid: 50, name: "Snap" } }),
      makeFile("c1", "carved.jpg", null, {
        category: "photo",
        size: 3_000_000,
        modified: "2026-01-05T10:00:00Z",
        source: { tier: "carved", signature: "JPEG", confidence: "high", offset: 0x1a00 },
      }),
      makeFile("o1", "orphan.txt", "lost-root", { category: "text", size: 512, modified: "2025-01-01T10:00:00Z", source: { tier: "orphan", detail: "Orphan" } }),
      makeFile("sys1", ".DS_Store", "f-photos", { category: "other", size: 100 }),
      makeFile("sys2", "._IMG_001.jpg", "f-photos", { category: "photo", size: 4096 }),
      makeFile("sys3", "index.js", "f-sys-sub", { category: "code", size: 4096 }),
    ];

    const entries = new Map<string, FsEntry>();
    const children = new Map<string | null, string[]>();
    const entryMeta = new Map<string, EntryMeta>();
    const folderTotals = new Map<string, number>();
    const folderBytes = new Map<string, number>();
    const viewCounts: ViewCounts = {
      all: 0,
      deleted: 0,
      byCategory: { photo: 0, video: 0, document: 0, audio: 0, archive: 0 },
      carved: 0,
      carvedBy: { photo: 0, video: 0, document: 0, archive: 0, audio: 0 },
      checkpoints: 0,
      lost: 0,
    };

    for (const e of list) {
      entries.set(e.id, e);
      const kids = children.get(e.parentId) ?? [];
      kids.push(e.id);
      children.set(e.parentId, kids);
      const dot = e.name.lastIndexOf(".");
      entryMeta.set(e.id, {
        nameKey: e.name.toLowerCase(),
        modMs: e.modified ? Date.parse(e.modified) || 0 : 0,
        ext: dot > 0 ? e.name.slice(dot + 1).toLowerCase() : "",
      });
      if (e.kind === "file") {
        viewCounts.all++;
        if (e.deleted) viewCounts.deleted++;
        if (e.source.tier === "carved") viewCounts.carved++;
        if (e.source.tier === "snapshot" || e.source.tier === "checkpoint") viewCounts.checkpoints++;
        if (e.source.tier === "orphan") viewCounts.lost++;
        for (let p = e.parentId; p; p = entries.get(p)?.parentId ?? null) {
          folderTotals.set(p, (folderTotals.get(p) ?? 0) + 1);
          folderBytes.set(p, (folderBytes.get(p) ?? 0) + e.size);
        }
      }
    }
    return { entries, children, entryMeta, folderTotals, folderBytes, viewCounts };
  }

  it("computes roots, paths, displayPaths, descendantFiles, and system-path filtering accurately", () => {
    const ds = buildFixture();
    const r = roots(ds.entries, ds.children);
    assert.equal(r.root?.id, "root");
    assert.equal(r.lost?.id, "lost-root");
    assert.equal(lostFolderId(ds.entries, ds.children), "lost-root");

    assert.deepEqual(
      pathOf(ds.entries, "f-sys-sub").map((e) => e.name),
      ["/", "node_modules", "pkg"],
    );
    assert.equal(displayPath(ds.entries, ds.entries.get("p1")!), "/Photos");
    assert.equal(displayPath(ds.entries, ds.entries.get("o1")!), "/Lost Folders");
    assert.ok(displayPath(ds.entries, ds.entries.get("c1")!).includes("0x1a00"));

    const sys = makeSystemTester(ds.entries, ds.entryMeta);
    assert.equal(sys(ds.entries.get("sys1")!), true);
    assert.equal(sys(ds.entries.get("sys2")!), true);
    assert.equal(sys(ds.entries.get("sys3")!), true);
    assert.equal(sys(ds.entries.get("f-sys")!), true);
    assert.equal(sys(ds.entries.get("f-sys-sub")!), true);
    assert.equal(sys(ds.entries.get("p1")!), false);
    // Carved files are never treated as system files.
    assert.equal(sys(ds.entries.get("c1")!), false);

    assert.equal(descendantFiles(ds.children, ds.entries, "f-photos").length, 5);
    assert.deepEqual(
      matchingDescendantFiles(ds.children, ds.entries, ds.entryMeta, "f-photos", { ...DEFAULT_FILTERS, hideSystemFiles: true }, null).sort(),
      ["p1", "p2", "p3"],
    );
    assert.deepEqual(
      matchingDescendantCounts(
        ds.children,
        ds.entries,
        ds.entryMeta,
        "f-photos",
        { ...DEFAULT_FILTERS, deletedOnly: true },
        null,
        new Set(["p2"]),
      ),
      { selectable: 2, selected: 1 },
    );
  });

  it("evaluates every SmartView, size/type/date/health filter, sort key, and large-list (>5000) sort path", () => {
    const ds = buildFixture();
    const list = (
      view: Parameters<typeof computeListing>[0]["view"],
      folderId: string | null = null,
      filters: Partial<Filters> = {},
      sort: Parameters<typeof computeListing>[0]["sort"] = { key: "name", dir: 1 },
    ) =>
      computeListing({
        ...ds,
        view,
        folderId,
        filters: { ...DEFAULT_FILTERS, ...filters },
        sort,
        foldDuplicates: false,
        dupIndex: duplicateIndexOf([]),
      });

    assert.deepEqual(list({ kind: "deleted" }).items.map((e) => e.id).sort(), ["p2", "p3"]);
    assert.deepEqual(list({ kind: "carved", category: null }).items.map((e) => e.id), ["c1"]);
    assert.deepEqual(list({ kind: "carved", category: "photo" }).items.map((e) => e.id), ["c1"]);
    assert.deepEqual(list({ kind: "carved", category: "video" }).items.map((e) => e.id), []);
    assert.deepEqual(list({ kind: "checkpoints" }).items.map((e) => e.id), ["d1"]);
    assert.deepEqual(list({ kind: "lost" }).items.map((e) => e.id), ["o1"]);
    // Document category includes document, text, and code.
    assert.deepEqual(list({ kind: "category", category: "document" }).items.map((e) => e.id).sort(), ["d1", "o1", "sys3"]);

    // Size filters across all thresholds.
    assert.ok(list({ kind: "all" }, null, { sizeRange: "lt1m" }).items.every((e) => e.size < 1_000_000));
    assert.ok(list({ kind: "all" }, null, { sizeRange: "gt1m" }).items.every((e) => e.size >= 1_000_000));
    assert.ok(list({ kind: "all" }, null, { sizeRange: "gt10m" }).items.every((e) => e.size >= 10_000_000));
    assert.ok(list({ kind: "all" }, null, { sizeRange: "gt50m" }).items.every((e) => e.size >= 50_000_000));
    assert.ok(list({ kind: "all" }, null, { sizeRange: "gt100m" }).items.every((e) => e.size >= 100_000_000));
    assert.deepEqual(list({ kind: "all" }, null, { sizeRange: "gt1g" }).items.map((e) => e.id), ["v2"]);

    // Health, extension, search text, dateBasis="deleted", and hideSystemFiles.
    assert.equal(list({ kind: "deleted" }, null, { hideOverwritten: true }).items.length, 1);
    assert.deepEqual(list({ kind: "all" }, null, { ext: "mp4" }).items.map((e) => e.id), ["v1"]);
    assert.deepEqual(list({ kind: "all" }, null, { text: "REPORT" }).items.map((e) => e.id), ["d1"]);
    assert.deepEqual(
      list({ kind: "all" }, null, { dateBasis: "deleted", dateFrom: "2026-01-13", dateTo: "2026-01-15" }).items.map((e) => e.id),
      ["p2"],
    );
    assert.equal(list(null, "root", { hideSystemFiles: true }).items.some((e) => e.id === "f-sys"), false);

    // Sort keys: health, size, modified, source.
    const byHealth = list({ kind: "all" }, null, {}, { key: "health", dir: 1 }).items;
    assert.equal(byHealth.at(-1)?.health, "overwritten");
    const bySizeDesc = list({ kind: "all" }, null, {}, { key: "size", dir: -1 }).items;
    assert.equal(bySizeDesc[0]?.id, "v2");
    const bySource = list({ kind: "all" }, null, {}, { key: "source", dir: -1 }).items;
    assert.equal(bySource[0]?.source.tier, "carved");

    // Exercise sortLarge (> 5,000 items) across name, size, modified, health, and source.
    const bigEntries = new Map<string, FsEntry>();
    const bigMeta = new Map<string, EntryMeta>();
    for (let i = 0; i < 5_100; i++) {
      const f = makeFile(`b-${i}`, `file_${String(5100 - i).padStart(5, "0")}.jpg`, "root", {
        size: (i * 997) % 100_000,
        modified: new Date(Date.UTC(2025, 0, 1) + i * 60_000).toISOString(),
      });
      bigEntries.set(f.id, f);
      bigMeta.set(f.id, { nameKey: f.name.toLowerCase(), modMs: Date.parse(f.modified!), ext: "jpg" });
    }
    const bigBase = {
      entries: bigEntries,
      children: new Map<string | null, string[]>(),
      entryMeta: bigMeta,
      folderBytes: new Map<string, number>(),
      viewCounts: { ...ds.viewCounts, all: 5_100 },
      view: { kind: "all" as const },
      folderId: null,
      filters: DEFAULT_FILTERS,
      foldDuplicates: false,
      dupIndex: duplicateIndexOf([]),
    };
    const bigByName = computeListing({ ...bigBase, sort: { key: "name", dir: 1 } }).items;
    assert.equal(bigByName[0]!.name, "file_00001.jpg");
    assert.equal(bigByName.at(-1)!.name, "file_05100.jpg");
    const bigBySize = computeListing({ ...bigBase, sort: { key: "size", dir: -1 } }).items;
    assert.ok(bigBySize[0]!.size >= bigBySize[1]!.size && bigBySize[1]!.size >= bigBySize.at(-1)!.size);

    // Timeline building and ranged timeline preservation.
    const nowMs = Date.UTC(2026, 2, 1);
    const tl = buildTimeline([...ds.entries.values()], ds.entryMeta, "modified", nowMs);
    assert.equal(tl.undated, 1, "v2 has null modified timestamp");
    assert.equal(tl.dated, 10);
    assert.equal(
      tl.buckets.reduce((s, b) => s + b.count, 0),
      tl.dated,
    );

    const ranged = computeRangedTimeline(
      { items: [], mode: "view", fileCount: 0 },
      {
        ...ds,
        view: { kind: "all" },
        folderId: null,
        filters: { ...DEFAULT_FILTERS, dateFrom: "2026-01-01", dateTo: "2026-01-31" },
        sort: { key: "name", dir: 1 },
        foldDuplicates: false,
        duplicateGroups: [],
        foldPerceptualDuplicates: false,
        perceptualGroups: [],
      },
      nowMs,
    );
    assert.equal(ranged.dated, 10, "ranged timeline keeps full distribution outside selected date bounds");

    assert.equal(viewKeyOf(null), "none");
    assert.equal(viewKeyOf({ kind: "category", category: "photo" }), "category:photo");
    assert.equal(viewKeyOf({ kind: "carved", category: null }), "carved:all");
    assert.equal(scopeFileCount({ kind: "deleted" }, null, ds.viewCounts, ds.folderTotals), 2);
    assert.equal(scopeFileCount(null, "f-photos", ds.viewCounts, ds.folderTotals), 5);
    assert.equal(filtersActive(DEFAULT_FILTERS), false);
    assert.equal(filtersActive({ ...DEFAULT_FILTERS, text: "abc" }), true);
  });
});

describe("filter presets, duplicates, backup diff, SMART guard, updates & errors", () => {
  it("applies, saves, deduplicates, persists, and deletes filter presets cleanly", async () => {
    const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
    const storage = new MemoryStorage();
    (globalThis as { localStorage?: Storage }).localStorage = storage;

    try {
      await withStubbedBridge({}, () => {
        useApp.setState({
          session: makeSession({ state: "running" }),
          listingFreeze: "live",
          filters: { ...DEFAULT_FILTERS, hideSystemFiles: true, onlyEntryIds: ["e1"] },
          filterPresets: [],
        });

        const delPhotos = BUILTIN_PRESETS[0]!;
        useApp.getState().applyFilterPreset(delPhotos);
        const applied = useApp.getState().filters;
        assert.equal(applied.deletedOnly, true);
        assert.equal(applied.typeFilter, "photo");
        // System-files toggle and backup-diff scope are preserved when applying a preset.
        assert.equal(applied.hideSystemFiles, true);
        assert.deepEqual(applied.onlyEntryIds, ["e1"]);
        assert.equal(presetMatches(delPhotos, applied), true);
        assert.deepEqual(presetFilters(delPhotos, applied), applied);
        // Active preset auto-freezes a running scan.
        assert.equal(useApp.getState().listingFreeze, "auto");

        // Blank name returns null.
        assert.equal(useApp.getState().saveFilterPreset("   "), null);

        // Save custom preset strips scan-scoped dateFrom/dateTo/onlyEntryIds.
        useApp.setState({
          filters: { ...DEFAULT_FILTERS, deletedOnly: true, ext: "jpg", dateFrom: "2026-01-01", onlyEntryIds: ["e1"] },
        });
        const saved1 = useApp.getState().saveFilterPreset("My JPGs");
        assert.ok(saved1);
        assert.equal("dateFrom" in saved1.filters, false);
        assert.equal("onlyEntryIds" in saved1.filters, false);
        assert.equal(saved1.filters.ext, "jpg");
        assert.ok(storage.getItem("bib.filterPresets")?.includes("My JPGs"));

        // Saving same name (different case) replaces previous custom preset.
        const saved2 = useApp.getState().saveFilterPreset("my jpgs");
        assert.ok(saved2);
        assert.equal(useApp.getState().filterPresets.length, 1);

        useApp.getState().deleteFilterPreset(saved2.id);
        assert.equal(useApp.getState().filterPresets.length, 0);
      });
    } finally {
      (globalThis as { localStorage?: Storage }).localStorage = prevStorage;
    }
  });

  it("manages exact and perceptual duplicate folding and guards stale perceptual scan results across checkpoint switches", async () => {
    let emitDup: ((p: DuplicateScanProgress) => void) | null = null;
    let cancelledJob: string | null = null;
    let resolvePerceptual!: (g: PerceptualDuplicateGroup[]) => void;
    let rejectPerceptual!: (err: unknown) => void;

    const exactGroups: DuplicateGroupInfo[] = [
      { sha256: "aaa", size: 1000, canonicalId: "f1", duplicateIds: ["f2", "f3"], redundantBytes: 2000 },
    ];
    const percGroups: PerceptualDuplicateGroup[] = [{ primaryId: "f1", duplicateIds: ["f4", "f3"], maxDistance: 4 }];

    await withStubbedBridge(
      {
        onScanEvent: async () => () => {},
        getEntries: async () => [makeFolder("root", "/", null), makeFile("f1", "a.jpg"), makeFile("f2", "b.jpg")],
        getRecoveredIds: async () => [],
        startDuplicateScan: async () => "dup-1",
        onDuplicateScanProgress: async (_jid, cb) => {
          emitDup = cb;
          return () => {
            emitDup = null;
          };
        },
        cancelJob: async (jid) => {
          cancelledJob = jid;
        },
        findPerceptualDuplicates: async () =>
          new Promise<PerceptualDuplicateGroup[]>((resolve, reject) => {
            resolvePerceptual = resolve;
            rejectPerceptual = reject;
          }),
        setCheckpoint: async (_sid, xid) => makeSession({ id: "s-dup", activeCheckpoint: xid }),
        closeSession: async () => {},
        listDevices: async () => [],
      },
      async () => {
        useApp.setState({ mode: "mock", toasts: [] });
        await useApp.getState().openSession(makeSession({ id: "s-dup" }));

        // Exact duplicate scan via openTool("duplicates").
        useApp.getState().openTool("duplicates");
        await new Promise((r) => setTimeout(r, 0));
        assert.equal(useApp.getState().duplicateScanning, true);

        emitDup!({ jobId: "dup-1", sessionId: "s-dup", state: "running", filesDone: 5, filesTotal: 10, groups: [], redundantBytes: 0 });
        assert.deepEqual(useApp.getState().duplicateProgress, { done: 5, total: 10 });

        emitDup!({ jobId: "dup-1", sessionId: "s-dup", state: "done", filesDone: 10, filesTotal: 10, groups: exactGroups, redundantBytes: 2000 });
        assert.equal(useApp.getState().duplicateScanning, false);
        assert.equal(useApp.getState().duplicateGroups.length, 1);

        // openTool("duplicates") now simply enables folding without rescanning.
        useApp.getState().openTool("duplicates");
        assert.equal(useApp.getState().foldDuplicates, true);
        assert.equal(useApp.getState().duplicateScanning, false);

        // Combined effectiveDuplicateIndexOf merges exact + perceptual hidden sets cleanly.
        assert.deepEqual(perceptualExcludedIds(percGroups), ["f3", "f4"]);
        assert.equal(perceptualIndexOf(percGroups).extraCount, 2);
        const combined = effectiveDuplicateIndexOf(true, exactGroups, true, percGroups);
        assert.equal(combined.active, true);
        assert.deepEqual([...combined.index.hidden].sort(), ["f2", "f3", "f4"]);
        assert.equal(combined.index.copies.get("f1"), 3);

        // Cancel a running duplicate scan calls bridge().cancelJob.
        useApp.setState({ duplicateGroups: [], foldDuplicates: false });
        await useApp.getState().runDuplicateScan();
        useApp.getState().cancelDuplicateScan();
        assert.equal(cancelledJob, "dup-1");
        assert.equal(useApp.getState().duplicateScanning, false);

        // Regression test: switching checkpoints while findPerceptualDuplicates is in flight discards stale groups!
        const pScan = useApp.getState().runPerceptualDuplicateScan();
        assert.equal(useApp.getState().perceptualScanning, true);
        await useApp.getState().setCheckpoint(100);
        resolvePerceptual(percGroups);
        await pScan;
        assert.equal(useApp.getState().perceptualGroups.length, 0);
        assert.equal(useApp.getState().foldPerceptualDuplicates, false);

        // Error path: active perceptual scan rejection clears perceptualScanning, emits a toast, and allows retry.
        useApp.setState({ toasts: [] });
        const pErr = useApp.getState().runPerceptualDuplicateScan();
        assert.equal(useApp.getState().perceptualScanning, true);
        rejectPerceptual(new Error("perceptual scan failed"));
        await pErr;
        assert.equal(useApp.getState().perceptualScanning, false);
        assert.equal(useApp.getState().toasts.length, 1);

        // Fresh perceptual scan retry succeeds and enables folding.
        const pScan2 = useApp.getState().runPerceptualDuplicateScan();
        assert.equal(useApp.getState().perceptualScanning, true);
        resolvePerceptual(percGroups);
        await pScan2;
        assert.equal(useApp.getState().perceptualScanning, false);
        assert.equal(useApp.getState().perceptualGroups.length, 1);
        assert.equal(useApp.getState().foldPerceptualDuplicates, true);

        // Stale rejection after checkpoint switch must not emit a toast or leave scanning stuck.
        useApp.setState({ toasts: [] });
        const pStaleErr = useApp.getState().runPerceptualDuplicateScan();
        await useApp.getState().setCheckpoint(200);
        rejectPerceptual(new Error("stale perceptual failure"));
        await pStaleErr;
        assert.equal(useApp.getState().perceptualScanning, false);
        assert.equal(useApp.getState().toasts.length, 0);
      },
    );
  });

  it("drives Backup Diff lifecycle, instant-finish pickup, filterToBackupMissing, and tool modal toggles", async () => {
    let emitDiff: ((p: BackupDiffProgress) => void) | null = null;
    let cancelled: string | null = null;
    let instantDone = false;

    const doneProgress: BackupDiffProgress = {
      jobId: "bd-1",
      sessionId: "s-bd",
      backupDir: "/Volumes/Backup",
      state: "done",
      phase: "done",
      filesChecked: 10,
      filesTotal: 10,
      backupFilesWalked: 50,
      bytesHashed: 5000,
      onlyInSession: 2,
      alreadyInBackup: 8,
      sizeOrHashMismatch: 0,
      missingBytes: 2048,
      missingEntryIds: ["f1", "f2"],
      unreadableEntries: 0,
      walkTruncated: false,
    };

    await withStubbedBridge(
      {
        onScanEvent: async () => () => {},
        getEntries: async () => [],
        getRecoveredIds: async () => [],
        startBackupDiff: async () => "bd-1",
        onBackupDiff: async (_jid, cb) => {
          emitDiff = cb;
          return () => {
            emitDiff = null;
          };
        },
        listJobs: async () => (instantDone ? [{ jobId: "bd-1", kind: "backupDiff", state: "done", startedAt: "2026-01-01T00:00:00Z", lastProgress: doneProgress }] : []),
        cancelJob: async (jid) => {
          cancelled = jid;
        },
        closeSession: async () => {},
        listDevices: async () => [],
      },
      async () => {
        useApp.setState({ mode: "mock" });
        await useApp.getState().openSession(makeSession({ id: "s-bd" }));

        // Tool modal flags.
        useApp.getState().openTool("raw-search");
        useApp.getState().openTool("video-rebuild");
        useApp.getState().openTool("custom-rules");
        useApp.getState().openTool("backup-diff");
        useApp.getState().openTool("mount");
        assert.equal(useApp.getState().rawSearchOpen, true);
        assert.equal(useApp.getState().videoRebuildOpen, true);
        assert.equal(useApp.getState().customRulesOpen, true);
        assert.equal(useApp.getState().backupDiffOpen, true);
        assert.equal(useApp.getState().mountOpen, true);

        // Normal start + cancel path.
        await useApp.getState().startBackupDiff("/Volumes/Backup");
        useApp.getState().cancelBackupDiff();
        assert.equal(cancelled, "bd-1");
        // clearBackupDiff is blocked while job is still active.
        emitDiff!({ ...doneProgress, state: "cancelled", phase: "hashing" });
        assert.equal(useApp.getState().backupDiff?.state, "cancelled");
        useApp.getState().clearBackupDiff();
        assert.equal(useApp.getState().backupDiff, null);

        // Instant finish before listener attached -> picked up via listJobs("backupDiff").
        instantDone = true;
        await useApp.getState().startBackupDiff("/Volumes/Backup");
        assert.equal(useApp.getState().backupDiff?.state, "done");
        assert.equal(useApp.getState().backupDiffStarting, false);

        useApp.getState().filterToBackupMissing();
        assert.equal(useApp.getState().backupDiffOpen, false);
        assert.equal(useApp.getState().onlyEntryIdsSource, "backupDiff");
        assert.deepEqual(useApp.getState().filters.onlyEntryIds, ["f1", "f2"]);
      },
    );
  });

  it("enforces SMART preflight guard, action error handling, UI state toggles, and paged recovery resolution", async () => {
    const failingDev = makeDevice({
      id: "dev-fail-guard-test",
      media: "hdd",
      smart: { status: "failing", recommendImageFirst: true, summary: "Reallocated sectors" },
    });
    const healthyDev = makeDevice({ id: "dev-ok", media: "ssd" });
    const imgDev = makeDevice({ id: "dev-img", media: "image", smart: { status: "failing", recommendImageFirst: true, summary: "" } });
    const virtDev = makeDevice({
      id: "dev-virt",
      media: "hdd",
      smart: { status: "failing", recommendImageFirst: true, summary: "" },
      virtualInfo: { kind: "md", detail: "RAID 5", memberIds: [], warnings: [] },
    });

    assert.equal(hasSmartRisk(failingDev), true);
    assert.equal(hasSmartRisk(healthyDev), false);
    assert.equal(hasSmartRisk(imgDev), false);
    assert.equal(hasSmartRisk(virtDev), false);

    let proceeded = 0;
    const queries: ViewportRequest[] = [];
    await withStubbedBridge(
      {
        queryViewportIds: async (_sid, req) => {
          queries.push(req);
          if (req.scope.kind === "subtree") {
            return { total: 1, offset: 0, ids: ["sub-f1"], parentIds: ["fld-1"], names: ["a.jpg"], kinds: ["file"], sizes: [500], health: ["intact"] };
          }
          return { total: 1, offset: 0, ids: ["unk-f2"], parentIds: ["root"], names: ["b.jpg"], kinds: ["file"], sizes: [900], health: ["partial"] };
        },
      },
      async () => {
        useApp.setState({ devices: [failingDev, healthyDev], smartPrompt: null, fullDiskAccessPrompt: null, toasts: [] });

        // Healthy device proceeds immediately without prompt.
        useApp.getState().requestSmartGuard("dev-ok", () => proceeded++);
        assert.equal(proceeded, 1);
        assert.equal(useApp.getState().smartPrompt, null);

        // Failing device triggers prompt; dismissing does not proceed.
        useApp.getState().requestSmartGuard("dev-fail-guard-test", () => proceeded++);
        assert.equal(proceeded, 1);
        assert.equal(useApp.getState().smartPrompt?.device.id, "dev-fail-guard-test");
        useApp.getState().dismissSmartPrompt();
        assert.equal(useApp.getState().smartPrompt, null);

        // Proceeding acknowledges the device so subsequent calls don't re-prompt.
        useApp.getState().requestSmartGuard("dev-fail-guard-test", () => proceeded++);
        useApp.getState().proceedSmartPrompt();
        assert.equal(proceeded, 2);
        useApp.getState().requestSmartGuard("dev-fail-guard-test", () => proceeded++);
        assert.equal(proceeded, 3);
        assert.equal(useApp.getState().smartPrompt, null);

        // Error handling: elevationCancelled is silent; fullDiskAccess opens prompt; others toast.
        useApp.getState().handleActionError(new BridgeError("elevationCancelled", "cancelled"));
        assert.equal(useApp.getState().toasts.length, 0);
        assert.equal(useApp.getState().fullDiskAccessPrompt, null);

        let retried = false;
        useApp.getState().handleActionError(new BridgeError("fullDiskAccess", "Grant FDA"), () => {
          retried = true;
        });
        assert.equal(useApp.getState().fullDiskAccessPrompt?.message, "Grant FDA");
        useApp.getState().fullDiskAccessPrompt?.retry?.();
        assert.equal(retried, true);
        useApp.getState().dismissFullDiskAccessPrompt();
        assert.equal(useApp.getState().fullDiskAccessPrompt, null);

        useApp.getState().handleActionError(new Error("boom"));
        assert.equal(useApp.getState().toasts.at(-1)?.tone, "error");
        assert.equal(useApp.getState().toasts.at(-1)?.text, "boom");

        // Sort direction defaults & UI toggles.
        useApp.setState({ sort: { key: "name", dir: 1 }, inspectorEnabled: false, detailOpen: false, detailTab: "preview" });
        useApp.getState().setSort("name");
        assert.deepEqual(useApp.getState().sort, { key: "name", dir: -1 });
        useApp.getState().setSort("size");
        assert.deepEqual(useApp.getState().sort, { key: "size", dir: -1 });
        useApp.getState().setSort("source");
        assert.deepEqual(useApp.getState().sort, { key: "source", dir: 1 });

        useApp.getState().toggleInspector();
        assert.equal(useApp.getState().inspectorEnabled, true);
        assert.equal(useApp.getState().detailOpen, true);
        assert.equal(useApp.getState().detailTab, "inspector");
        useApp.getState().toggleInspector();
        assert.equal(useApp.getState().inspectorEnabled, false);
        assert.equal(useApp.getState().detailTab, "preview");

        useApp.getState().openUnlock("part-1");
        assert.equal(useApp.getState().unlockPartitionId, "part-1");
        useApp.getState().setImagerOpen(true, "dev-ok");
        assert.equal(useApp.getState().imagerOpen, true);
        assert.equal(useApp.getState().imagerDeviceId, "dev-ok");
        useApp.getState().setImagerOpen(false);
        assert.equal(useApp.getState().imagerDeviceId, null);

        // Paged mode setRecoveryOpen resolves folders + focusedEntry + unknown ids into fileMeta.
        const fld = makeFolder("fld-1", "Folder", "root");
        const foc = makeFile("foc-1", "focused.jpg", "root", { size: 333 });
        useApp.setState({
          session: makeSession({ id: "s-paged-rec" }),
          paged: true,
          entries: new Map([["fld-1", fld]]),
          fileMeta: new Map(),
          focusedEntry: foc,
          recoveryOpen: false,
          recoveryIds: null,
        });
        useApp.getState().setRecoveryOpen(true, ["fld-1", "foc-1", "unk-f2"]);
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(useApp.getState().recoveryOpen, true);
        assert.deepEqual(useApp.getState().recoveryIds, ["sub-f1", "foc-1", "unk-f2"]);
        assert.equal(useApp.getState().fileMeta.get("sub-f1")?.size, 500);
        assert.equal(useApp.getState().fileMeta.get("foc-1")?.size, 333);
        assert.equal(useApp.getState().fileMeta.get("unk-f2")?.size, 900);
        assert.equal(queries.length, 2);
      },
    );
  });

  it("handles passive update check throttling, GitHub updates, native fallback, and theme persistence", async () => {
    const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
    const prevWindow = (globalThis as { window?: unknown }).window;
    const prevDocument = (globalThis as { document?: unknown }).document;
    const storage = new MemoryStorage();
    let isDarkClass = false;
    (globalThis as { localStorage?: Storage }).localStorage = storage;
    (globalThis as { window?: unknown }).window = {
      matchMedia: () => ({ matches: true }),
    };
    (globalThis as { document?: unknown }).document = {
      documentElement: {
        classList: {
          toggle(_cls: string, force?: boolean) {
            isDarkClass = Boolean(force);
          },
        },
      },
    };

    try {
      let checkCalls = 0;
      let checkRes: Awaited<ReturnType<BibBridge["checkForUpdates"]>> = {
        currentVersion: "0.1.0",
        latestVersion: "0.2.0",
        updateAvailable: true,
        releaseUrl: "https://example.com/v0.2.0",
      };
      let nativeRes: Awaited<ReturnType<BibBridge["checkNativeUpdate"]>> = {
        supported: true,
        available: true,
        currentVersion: "0.1.0",
        latestVersion: "0.2.1",
        notes: "Signed release",
        reason: null,
      };

      await withStubbedBridge(
        {
          checkForUpdates: async () => {
            checkCalls++;
            return checkRes;
          },
          checkNativeUpdate: async () => nativeRes,
        },
        async () => {
          // Theme & autoNameCarved persistence.
          useApp.getState().setTheme("light");
          assert.equal(isDarkClass, false);
          assert.equal(storage.getItem("bib.theme"), "light");
          applyTheme("system");
          assert.equal(isDarkClass, true);
          useApp.getState().setAutoNameCarved(true);
          assert.equal(storage.getItem("bib.autoNameCarved"), "true");

          // Skipped in mock mode or when autoCheckUpdates is false.
          useApp.setState({ mode: "mock", autoCheckUpdates: true, availableUpdate: null });
          await useApp.getState().runPassiveUpdateCheck();
          assert.equal(checkCalls, 0);

          useApp.setState({ mode: "tauri", autoCheckUpdates: false });
          await useApp.getState().runPassiveUpdateCheck();
          assert.equal(checkCalls, 0);

          // Active in tauri mode: sets availableUpdate and records timestamp.
          useApp.getState().setAutoCheckUpdates(true);
          await useApp.getState().runPassiveUpdateCheck();
          assert.equal(checkCalls, 1);
          assert.equal(useApp.getState().availableUpdate?.latestVersion, "0.2.0");

          // Second call within 24h is throttled.
          await useApp.getState().runPassiveUpdateCheck();
          assert.equal(checkCalls, 1);

          // Clear throttle & simulate GitHub rate-limit error -> falls back to signed native updater!
          storage.removeItem("bib.lastUpdateCheckMs");
          useApp.getState().setAvailableUpdate(null);
          checkRes = { currentVersion: "0.1.0", updateAvailable: false, error: "HTTP 403 rate limit" };
          await useApp.getState().runPassiveUpdateCheck();
          assert.equal(checkCalls, 2);
          assert.equal(useApp.getState().availableUpdate?.latestVersion, "0.2.1");
          assert.equal(useApp.getState().availableUpdate?.notes, "Signed release");
        },
      );
    } finally {
      (globalThis as { localStorage?: Storage }).localStorage = prevStorage;
      (globalThis as { window?: unknown }).window = prevWindow;
      (globalThis as { document?: unknown }).document = prevDocument;
    }
  });

  it("maintains folderCheckState and listingSelectAllState invariants across empty, partial, and full selections", () => {
    assert.deepEqual(folderCheckState(0, 0, null, new Set()), { selectable: 0, selected: 0, checked: false, indeterminate: false });
    assert.deepEqual(folderCheckState(5, 2, null, new Set()), { selectable: 5, selected: 2, checked: false, indeterminate: true });
    assert.deepEqual(folderCheckState(5, 5, null, new Set()), { selectable: 5, selected: 5, checked: true, indeterminate: false });
    assert.deepEqual(folderCheckState(10, 2, ["a", "b"], new Set(["a", "b"])), { selectable: 2, selected: 2, checked: true, indeterminate: false });

    const items = [makeFolder("f1", "F1"), makeFile("a", "a.jpg", "root"), makeFile("b", "b.jpg", "root")];
    const totals = new Map([["f1", 2]]);
    assert.deepEqual(listingSelectAllState(items, new Set(), totals, new Map(), null), { allSelected: false, someSelected: false });
    assert.deepEqual(listingSelectAllState(items, new Set(["a"]), totals, new Map(), null), { allSelected: false, someSelected: true });
    assert.deepEqual(listingSelectAllState(items, new Set(["a", "b"]), totals, new Map([["f1", 2]]), null), { allSelected: true, someSelected: false });
  });
});
