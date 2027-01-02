import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { BibBridge } from "./bridge";
import { BridgeError } from "./types";
import { createMockBridge } from "./mock/backend";

/** Installs a lightweight stub for canvas/window/URL so preview & external-link methods run cleanly in Node. */
function installMockBrowserEnv() {
  const prevDocument = (globalThis as { document?: unknown }).document;
  const prevWindow = (globalThis as { window?: unknown }).window;
  const prevCreate = URL.createObjectURL;
  const opened: Array<{ url: string; target?: string }> = [];
  let blockPopup = false;
  let seq = 0;

  const makeCtx = () => {
    const grad = { addColorStop() {} };
    const ctx = {
      canvas: {},
      fillStyle: "",
      globalAlpha: 1,
      shadowColor: "",
      shadowBlur: 0,
      createLinearGradient: () => grad,
      createRadialGradient: () => grad,
      createPattern: () => ({}),
      createImageData: (w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4) }),
      putImageData() {},
      fillRect() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      quadraticCurveTo() {},
      arc() {},
      ellipse() {},
      closePath() {},
      fill() {},
      clip() {},
      save() {},
      restore() {},
      translate() {},
      scale() {},
      rotate() {},
      drawImage() {},
    };
    return ctx;
  };

  (globalThis as { document?: unknown }).document = {
    createElement(tag: string) {
      if (tag === "canvas") {
        const ctx = makeCtx();
        const canvas = {
          width: 0,
          height: 0,
          getContext: () => ctx,
          toBlob(cb: (b: Blob | null) => void) {
            cb(new Blob([new Uint8Array([0xff, 0xd8, 0xff])], { type: "image/jpeg" }));
          },
          toDataURL: () => "data:image/jpeg;base64,AA==",
        };
        ctx.canvas = canvas;
        return canvas;
      }
      throw new Error(`Unexpected tag: ${tag}`);
    },
  };

  (globalThis as { window?: unknown }).window = {
    location: { pathname: "/index.html" },
    open(url: string, target?: string) {
      opened.push({ url, target });
      return blockPopup ? null : {};
    },
  };

  URL.createObjectURL = () => `blob:mock-backend-${++seq}`;

  return {
    opened,
    setBlockPopup(v: boolean) {
      blockPopup = v;
    },
    restore() {
      (globalThis as { document?: unknown }).document = prevDocument;
      (globalThis as { window?: unknown }).window = prevWindow;
      URL.createObjectURL = prevCreate;
    },
  };
}

describe("mock backend surface & error handling", () => {
  it("implements every BibBridge method and rejects invalid session, device, partition, and entry IDs cleanly", async () => {
    const b: BibBridge = createMockBridge();
    assert.equal(b.mode, "mock");
    assert.equal(b.videoThumbMediaUrl?.("s", "e"), null);

    // Every method on BibBridge is present and callable.
    const requiredMethods: Array<keyof BibBridge> = [
      "listDevices",
      "unlockVolume",
      "openDiskImage",
      "openSparseBundle",
      "openFullDiskAccessSettings",
      "startScan",
      "pauseScan",
      "resumeScan",
      "cancelScan",
      "closeSession",
      "saveSession",
      "loadSession",
      "getEntries",
      "getEntriesPage",
      "queryViewport",
      "queryViewportIds",
      "queryViewportGroups",
      "queryViewportTimeline",
      "getViewSummary",
      "setCheckpoint",
      "onScanEvent",
      "getEntry",
      "openPreviewWindow",
      "getPreview",
      "thumbnailUrl",
      "getHistory",
      "getExtents",
      "readHex",
      "pickDestination",
      "checkDestination",
      "startRecovery",
      "onRecoveryProgress",
      "revealPath",
      "pickImageDestination",
      "checkImageDestination",
      "createDiskImage",
      "onImagingProgress",
      "startPartitionScan",
      "onPartitionScanProgress",
      "addRecoveredPartition",
      "removeRecoveredPartition",
      "probeRaidMembers",
      "assembleVirtualArray",
      "removeVirtualDevice",
      "startRawSearch",
      "onRawSearchProgress",
      "startVideoReassembly",
      "onVideoRebuildProgress",
      "exportReassembledVideo",
      "getCustomRules",
      "saveCustomRules",
      "listRecentSessions",
      "removeRecentSession",
      "getRecoveredIds",
      "listJobs",
      "cancelJob",
      "startDuplicateScan",
      "onDuplicateScanProgress",
      "mountSession",
      "unmountSession",
      "getMountStatus",
      "pickMountFolder",
      "pickBackupFolder",
      "startBackupDiff",
      "onBackupDiff",
      "pickReportDestination",
      "exportHealthReport",
      "checkForUpdates",
      "checkNativeUpdate",
      "installNativeUpdate",
      "openExternalUrl",
      "exportDiagnostics",
      "runPrescanTriage",
      "detectRaidParameters",
      "getEntryMapfileHealth",
      "exportEntryDomainMap",
      "retryEntryBadSectors",
      "diffCheckpoints",
      "findPerceptualDuplicates",
      "repairPhotoWithReference",
      "analyzeChkFiles",
      "inspectNestedImage",
      "unlockCoreStorage",
      "unlockWdBridge",
      "pickReferencePhoto",
      "pickReferenceVideo",
      "pickSaveFile",
    ];
    for (const m of requiredMethods) {
      assert.equal(typeof b[m], "function", `missing BibBridge method: ${String(m)}`);
    }

    const assertBridgeErr = async (p: Promise<unknown>, code: string) => {
      await assert.rejects(p, (err: unknown) => err instanceof BridgeError && err.code === code);
    };

    // Invalid IDs reject cleanly with typed BridgeError codes rather than throwing raw TypeErrors.
    await Promise.all([
      assertBridgeErr(b.startScan({ deviceId: "no-such-dev", partitionId: null, mode: "quick" }), "noDevice"),
      assertBridgeErr(b.startScan({ deviceId: "dev-t7", partitionId: "no-such-part", mode: "quick" }), "noPartition"),
      assertBridgeErr(b.startScan({ deviceId: "dev-t7", partitionId: "t7-vault", mode: "quick" }), "locked"),
      assertBridgeErr(b.pauseScan("missing"), "noSession"),
      assertBridgeErr(b.resumeScan("missing"), "noSession"),
      assertBridgeErr(b.cancelScan("missing"), "noSession"),
      assertBridgeErr(b.saveSession("missing"), "noSession"),
      assertBridgeErr(b.getEntries("missing"), "noSession"),
      assertBridgeErr(b.getEntriesPage("missing", 0, 10), "noSession"),
      assertBridgeErr(b.queryViewport("missing", { scope: { kind: "all" }, sort: "name" }), "noSession"),
      assertBridgeErr(b.queryViewportIds("missing", { scope: { kind: "all" }, sort: "name" }), "noSession"),
      assertBridgeErr(b.queryViewportGroups("missing", { scope: { kind: "all" }, sort: "name" }, "extension"), "noSession"),
      assertBridgeErr(b.queryViewportTimeline("missing", { query: { scope: { kind: "all" }, sort: "name" }, validFromMs: 0, validToMs: 1, edges: [] }), "noSession"),
      assertBridgeErr(b.getViewSummary("missing"), "noSession"),
      assertBridgeErr(b.setCheckpoint("missing", null), "noSession"),
      assertBridgeErr(b.onScanEvent("missing", () => {}), "noSession"),
      assertBridgeErr(b.getEntry("missing", "e1"), "noSession"),
      assertBridgeErr(b.getPreview("missing", "e1"), "noSession"),
      assertBridgeErr(b.thumbnailUrl("missing", "e1", 200), "noSession"),
      assertBridgeErr(b.getHistory("missing", "e1"), "noSession"),
      assertBridgeErr(b.getExtents("missing", "e1"), "noSession"),
      assertBridgeErr(b.readHex("missing", "e1", 0, 64), "noSession"),
      assertBridgeErr(b.checkDestination("/tmp", "missing"), "noSession"),
      assertBridgeErr(
        b.startRecovery({
          sessionId: "missing",
          entryIds: [],
          destination: "/Volumes/Archive SSD/Recovered",
          conflict: "keepBoth",
          preserveHierarchy: true,
          preserveTimestamps: true,
          includePartial: true,
        }),
        "noSession",
      ),
      assertBridgeErr(b.getRecoveredIds("missing"), "noSession"),
      assertBridgeErr(b.startDuplicateScan("missing"), "noSession"),
      assertBridgeErr(b.mountSession("missing"), "noSession"),
      assertBridgeErr(b.startBackupDiff("missing", "/tmp/bak"), "noSession"),
      assertBridgeErr(b.exportHealthReport("missing", "/tmp/r.html"), "noSession"),
      assertBridgeErr(b.getEntryMapfileHealth("missing", "e1"), "noSession"),
      assertBridgeErr(b.exportEntryDomainMap("missing", [], "/tmp/d.map"), "noSession"),
      assertBridgeErr(b.diffCheckpoints("missing", null, null), "noSession"),
      assertBridgeErr(b.findPerceptualDuplicates("missing", 8), "noSession"),
      assertBridgeErr(b.repairPhotoWithReference("missing", "e1", "/ref.jpg", "/out.jpg"), "noSession"),
      assertBridgeErr(b.inspectNestedImage("missing", "e1"), "noSession"),
      assertBridgeErr(b.createDiskImage({ deviceId: "missing", partitionId: null, destination: "/tmp/x.img", format: "raw", skipBadSectors: true, readRetries: 1 }), "noDevice"),
      assertBridgeErr(b.startPartitionScan("missing", false), "notFound"),
      assertBridgeErr(b.addRecoveredPartition("missing", 0, 4096), "notFound"),
      assertBridgeErr(b.removeVirtualDevice("missing"), "notFound"),
      assertBridgeErr(b.startRawSearch({ sessionId: null, deviceId: "missing", query: "abc", mode: "utf8", caseSensitive: false }), "notFound"),
      assertBridgeErr(b.startRawSearch({ sessionId: null, deviceId: "dev-t7", query: "", mode: "utf8", caseSensitive: false }), "invalidInput"),
      assertBridgeErr(b.startRawSearch({ sessionId: null, deviceId: "dev-t7", query: "ZZZ", mode: "hex", caseSensitive: true }), "invalidInput"),
      assertBridgeErr(b.startVideoReassembly({ deviceId: "missing" }), "notFound"),
      assertBridgeErr(b.exportReassembledVideo("missing-job", "clip-1", "/tmp"), "notFound"),
      assertBridgeErr(b.installNativeUpdate(), "unsupported"),
    ]);

    // closeSession, cancelJob, getMountStatus, openFullDiskAccessSettings on unknown IDs are safe no-ops.
    await b.closeSession("missing");
    await b.cancelJob("missing");
    assert.equal(await b.getMountStatus("missing"), null);
    await b.openFullDiskAccessSettings();
  });
});

describe("mock backend sources, unlocks, RAID & lost partitions", () => {
  it("handles FileVault/bcachefs/ZFS/CoreStorage/WD unlocks, disk images, sparsebundles, lost partitions, and RAID assembly", async () => {
    const b = createMockBridge();

    const devs = await b.listDevices();
    assert.ok(devs.some((d) => d.id === "dev-t7"));
    assert.ok(devs.some((d) => d.media === "optical"));

    // Unlock validation errors & success paths (run independent rejections in parallel).
    await Promise.all([
      assert.rejects(
        b.unlockVolume({ partitionId: "no-part", method: "password", secret: "1234" }),
        (e: unknown) => e instanceof BridgeError && e.code === "noPartition",
      ),
      assert.rejects(
        b.unlockVolume({ partitionId: "t7-vault", method: "password", secret: "wrong" }),
        (e: unknown) => e instanceof BridgeError && e.code === "badSecret",
      ),
      assert.rejects(
        b.unlockVolume({ partitionId: "t7-vault", method: "recoveryKey", secret: "INVALID" }),
        (e: unknown) => e instanceof BridgeError && e.code === "badSecret",
      ),
      assert.rejects(
        b.unlockVolume({ partitionId: "wd-bcachefs", method: "recoveryKey", secret: "ABCD-EFGH-1234-5678-90AB-CDEF" }),
        (e: unknown) => e instanceof BridgeError && e.code === "invalidInput",
      ),
      assert.rejects(
        b.unlockVolume({ partitionId: "t7-vault", method: "password", secret: "validpass", hidden: true }),
        (e: unknown) => e instanceof BridgeError && e.code === "invalidInput",
      ),
      assert.rejects(
        b.unlockCoreStorage("t7-vault", "ab", null),
        (e: unknown) => e instanceof BridgeError && e.code === "badSecret",
      ),
      assert.rejects(
        b.unlockWdBridge("dev-wd", "12"),
        (e: unknown) => e instanceof BridgeError && e.code === "badSecret",
      ),
    ]);

    // Valid FileVault PRK unlock, then re-lock via removeVirtualDevice.
    const unlockedDevs = await b.unlockVolume({
      partitionId: "t7-vault",
      method: "recoveryKey",
      secret: "ABCD-1234-EFGH-5678-IJKL-9012",
    });
    const vaultPart = unlockedDevs.find((d) => d.id === "dev-t7")!.partitions.find((p) => p.id === "t7-vault")!;
    assert.equal(vaultPart.encryption?.locked, false);
    await b.removeVirtualDevice("t7-vault");
    const relocked = (await b.listDevices()).find((d) => d.id === "dev-t7")!.partitions.find((p) => p.id === "t7-vault")!;
    assert.equal(relocked.encryption?.locked, true);

    // Disk image & sparsebundle opening.
    const [img, bundle] = await Promise.all([b.openDiskImage("/tmp/test.img"), b.openSparseBundle("Open")]);
    assert.equal(img?.media, "image");
    assert.equal(bundle?.media, "image");

    // Lost partition attachment & bounds check + removal.
    await assert.rejects(
      b.addRecoveredPartition("dev-sd", 100_000_000_000, 100_000_000_000, "Overflow", "exfat"),
      (e: unknown) => e instanceof BridgeError && e.code === "invalidInput",
    );
    const updatedSd = await b.addRecoveredPartition("dev-sd", 1024 * 1024, 16 * 1024 * 1024, "Lost ExFAT", "exfat");
    const recPart = updatedSd.partitions.find((p) => p.recovered);
    assert.ok(recPart);
    assert.equal(recPart.name, "Lost ExFAT");
    await b.removeRecoveredPartition(recPart.id);
    const afterRemove = (await b.listDevices()).find((d) => d.id === "dev-sd")!;
    assert.equal(afterRemove.partitions.some((p) => p.id === recPart.id), false);

    // RAID probe, ZFS/Btrfs/manual assembly, ZFS raw-key validation, and removal.
    assert.deepEqual(await b.probeRaidMembers(["dev-t7"]), []);
    const candidates = await b.probeRaidMembers(["dev-t7", "dev-wd"]);
    assert.equal(candidates.length, 3);
    const zfsCand = candidates.find((c) => c.kind === "zfsPool")!;
    const btrfsCand = candidates.find((c) => c.kind === "btrfsPool")!;
    const assembledPools = await b.assembleVirtualArray({
      deviceIds: ["dev-t7", "dev-wd"],
      candidateIds: [zfsCand.id, btrfsCand.id],
    });
    assert.equal(assembledPools.length, 2);
    const zfsPartId = assembledPools.find((d) => d.virtualInfo?.kind === "zfsPool")!.partitions[0]!.id;
    await assert.rejects(
      b.unlockVolume({ partitionId: zfsPartId, method: "recoveryKey", secret: "too-short" }),
      (e: unknown) => e instanceof BridgeError && e.code === "badSecret",
    );
    await b.unlockVolume({ partitionId: zfsPartId, method: "recoveryKey", secret: "a".repeat(64) });

    // Manual RAID validation & assembly.
    await assert.rejects(
      b.assembleVirtualArray({ manual: { level: "raid5", memberOrder: ["dev-t7", null, null] } }),
      (e: unknown) => e instanceof BridgeError && e.code === "invalidInput",
    );
    const manual = await b.assembleVirtualArray({
      manual: { level: "raid5", chunkSize: 512 * 1024, layout: "left-symmetric", memberOrder: ["dev-t7", "dev-wd", null] },
      name: "Lab Array",
    });
    assert.equal(manual.length, 1);
    assert.equal(manual[0]!.name, "Lab Array");
    assert.equal(manual[0]!.virtualInfo?.warnings.length, 1);
    await b.removeVirtualDevice(manual[0]!.id);
    assert.equal((await b.listDevices()).some((d) => d.id === manual[0]!.id), false);
  });
});

describe("mock backend scan, inspection, viewport parity & Wave 5 commands", () => {
  it("matches viewport/paged queries with getEntries/getEntriesPage and supports all inspection & Wave 5 endpoints", async () => {
    const env = installMockBrowserEnv();
    const b = createMockBridge();
    const openSessions: string[] = [];

    try {
      // Load completed deep scan on SD card (has photos, videos, documents, carved files, deleted files).
      const loaded = await b.loadSession();
      assert.ok(loaded);
      openSessions.push(loaded.id);
      assert.equal(loaded.state, "done");

      const entries = await b.getEntries(loaded.id);
      assert.ok(entries.length > 10);

      // getEntriesPage iterates all entries losslessly.
      const pagedAll: typeof entries = [];
      let cursor = 0;
      for (;;) {
        const page = await b.getEntriesPage(loaded.id, cursor, 17);
        pagedAll.push(...page.entries);
        cursor = page.nextCursor;
        if (!page.hasMore) break;
      }
      assert.deepEqual(
        pagedAll.map((e) => e.id),
        entries.map((e) => e.id),
      );

      // Viewport queries match getEntries counts & getViewSummary consistently.
      const [vpAll, vpIds, vpExtGroups, vpParentGroups, vpTimeline, summary] = await Promise.all([
        b.queryViewport(loaded.id, { scope: { kind: "all" }, sort: "name", limit: 1000 }),
        b.queryViewportIds(loaded.id, { scope: { kind: "all" }, sort: "name" }),
        b.queryViewportGroups(loaded.id, { scope: { kind: "all" }, sort: "name" }, "extension"),
        b.queryViewportGroups(loaded.id, { scope: { kind: "all" }, sort: "name" }, "parent"),
        b.queryViewportTimeline(loaded.id, {
          query: { scope: { kind: "all" }, sort: "name" },
          validFromMs: Date.UTC(1980, 0, 1),
          validToMs: Date.UTC(2030, 0, 1),
          edges: [Date.UTC(2020, 0, 1), Date.UTC(2024, 0, 1), Date.UTC(2026, 0, 1)],
        }),
        b.getViewSummary(loaded.id),
      ]);
      const files = entries.filter((e) => e.kind === "file");
      assert.equal(vpAll.total, files.length);
      assert.equal(vpIds.total, files.length);
      assert.deepEqual(
        vpIds.ids,
        vpAll.entries.map((e) => e.id),
      );
      assert.equal(
        vpExtGroups.reduce((s, g) => s + g.files, 0),
        files.length,
      );
      assert.equal(
        vpParentGroups.reduce((s, g) => s + g.files, 0),
        files.length,
      );
      assert.equal(vpTimeline.dated + vpTimeline.undated, files.length);
      assert.equal(summary.files, files.length);
      assert.equal(summary.sidebar?.all, files.length);
      assert.equal(summary.folders, entries.length - files.length);

      // Unsorted timeline edges throw BridgeError("invalidInput").
      await assert.rejects(
        b.queryViewportTimeline(loaded.id, {
          query: { scope: { kind: "all" }, sort: "name" },
          validFromMs: 0,
          validToMs: Date.UTC(2030, 0, 1),
          edges: [200, 100],
        }),
        (e: unknown) => e instanceof BridgeError && e.code === "invalidInput",
      );

      // Inspection across multiple preview kinds + history + extents + readHex (including negative offset clamping).
      const photo = files.find((e) => e.preview === "image" && e.health !== "overwritten")!;
      const video = files.find((e) => e.preview === "video" && e.health !== "overwritten");
      const overwritten = files.find((e) => e.health === "overwritten");

      const [fetchedEntry, imgPreview, thumb, hist, exts, hexBlock, negHex] = await Promise.all([
        b.getEntry(loaded.id, photo.id),
        b.getPreview(loaded.id, photo.id),
        b.thumbnailUrl(loaded.id, photo.id, 300),
        b.getHistory(loaded.id, photo.id),
        b.getExtents(loaded.id, photo.id),
        b.readHex(loaded.id, photo.id, 0, 64),
        b.readHex(loaded.id, photo.id, -32, 16),
      ]);
      assert.equal(fetchedEntry.id, photo.id);
      assert.equal(imgPreview.kind, "image");
      assert.ok(thumb && thumb.startsWith("blob:"));
      assert.ok(Array.isArray(hist));
      assert.ok(exts.length >= 1);
      assert.equal(hexBlock.bytes.length, Math.min(64, photo.size));
      assert.equal(negHex.bytes.length, Math.min(16, photo.size));
      if (video) {
        const vp = await b.getPreview(loaded.id, video.id);
        assert.equal(vp.kind, "video");
      }
      if (overwritten) {
        const op = await b.getPreview(loaded.id, overwritten.id);
        assert.equal(op.kind, "none");
        assert.equal(await b.thumbnailUrl(loaded.id, overwritten.id, 300), null);
      }

      // Invalid entry id on open session rejects with BridgeError("noEntry").
      await assert.rejects(
        b.getEntry(loaded.id, "does-not-exist"),
        (e: unknown) => e instanceof BridgeError && e.code === "noEntry",
      );

      // openPreviewWindow & openExternalUrl.
      await b.openPreviewWindow(loaded.id, photo.id, photo.name);
      await b.openExternalUrl("https://example.com");
      assert.equal(env.opened.length, 2);
      env.setBlockPopup(true);
      await assert.rejects(b.openExternalUrl("https://example.com"));
      env.setBlockPopup(false);

      // Start an APFS disk image scan and wait for live streamed file entries via onScanEvent.
      const imgDev = await b.openDiskImage("/tmp/rescue.img");
      assert.ok(imgDev);
      const imgScan = await b.startScan({ deviceId: imgDev.id, partitionId: imgDev.partitions[0]!.id, mode: "quick" });
      openSessions.push(imgScan.id);
      let firstImgFileId: string | null = null;
      let unsubImg: (() => void) | null = null;
      await new Promise<void>((resolve) => {
        void b
          .onScanEvent(imgScan.id, (ev) => {
            if (ev.type === "entries") {
              const f = ev.entries.find((e) => e.kind === "file");
              if (f && !firstImgFileId) {
                firstImgFileId = f.id;
                unsubImg?.();
                resolve();
              }
            }
          })
          .then((u) => {
            unsubImg = u;
            if (firstImgFileId) u();
          });
      });
      await b.pauseScan(imgScan.id);
      await b.resumeScan(imgScan.id);
      await b.cancelScan(imgScan.id);

      const savedPath = await b.saveSession(imgScan.id);
      assert.ok(savedPath && savedPath.endsWith(".bibscan"));
      const recent = await b.listRecentSessions();
      assert.ok(recent.some((r) => r.openSessionId === imgScan.id));
      const past = recent.find((r) => !r.openSessionId);
      if (past) {
        await b.removeRecentSession(past.path);
        assert.equal((await b.listRecentSessions()).some((r) => r.path === past.path), false);
      }

      // Whole-disk scan on multi-partition device succeeds without crashing.
      const wholeScan = await b.startScan({ deviceId: "dev-t7", partitionId: null, mode: "quick" });
      openSessions.push(wholeScan.id);
      await b.cancelScan(wholeScan.id);

      // Set checkpoint, diffCheckpoints, perceptual dedup, mapfile health + retry, domain map, photo repair, CHK, nested image.
      const imgEntries = await b.getEntries(imgScan.id);
      const imgFile = imgEntries.find((e) => e.id === firstImgFileId) ?? imgEntries.find((e) => e.kind === "file")!;
      assert.ok(imgFile, "expected at least one revealed file on disk image scan");
      const [cpSession, diff, perc, chk, raid2, raid3, triage, domainMap, mapBefore] = await Promise.all([
        b.setCheckpoint(imgScan.id, null),
        b.diffCheckpoints(imgScan.id, null, null),
        b.findPerceptualDuplicates(loaded.id, 8),
        b.analyzeChkFiles("dev-sd", "sd-card"),
        b.detectRaidParameters(["dev-t7", "dev-wd"], 5),
        b.detectRaidParameters(["dev-t7", "dev-wd", "dev-sd"], 2),
        b.runPrescanTriage("dev-t7", null),
        b.exportEntryDomainMap(imgScan.id, [imgFile.id], "/tmp/dom.map", true),
        b.getEntryMapfileHealth(imgScan.id, imgFile.id),
      ]);
      assert.equal(cpSession.activeCheckpoint, null);
      assert.ok(Array.isArray(diff.added) && Array.isArray(diff.deleted) && Array.isArray(diff.modified));
      assert.ok(Array.isArray(perc));
      assert.ok(Array.isArray(chk));
      assert.equal(raid2[0]?.level, "raid0");
      assert.equal(raid3[0]?.level, "raid5");
      assert.equal(triage.recommendedAction, "proceed");
      assert.equal(domainMap.path, "/tmp/dom.map");
      assert.ok(mapBefore !== null && typeof mapBefore.isClean === "boolean");

      const retryRes = await b.retryEntryBadSectors({
        sessionId: imgScan.id,
        entryIds: [imgFile.id],
        sourceDeviceId: imgScan.deviceId,
        destImagePath: "/tmp/rescue.img",
      });
      assert.equal(retryRes.remainingBadSectors, 0);
      const mapAfter = await b.getEntryMapfileHealth(imgScan.id, imgFile.id);
      assert.equal(mapAfter?.isClean, true);

      const [repaired, nested] = await Promise.all([
        b.repairPhotoWithReference(loaded.id, photo.id, "/tmp/ref.jpg", "/tmp/repaired.jpg"),
        b.inspectNestedImage(loaded.id, photo.id),
      ]);
      assert.equal(repaired.outPath, "/tmp/repaired.jpg");
      assert.ok("id" in nested);

      // Virtual mount, report, custom rules, pickers, updates, diagnostics.
      const mount = await b.mountSession(loaded.id, "/Users/alex/Mounts/Test");
      assert.equal(mount.mounted, true);
      assert.equal((await b.getMountStatus(loaded.id))?.port, mount.port);
      await b.unmountSession(loaded.id);
      assert.equal(await b.getMountStatus(loaded.id), null);

      const rules = await b.getCustomRules();
      assert.equal(rules.parsedCount, 1);
      await assert.rejects(b.saveCustomRules("not a valid rule"), (e: unknown) => e instanceof BridgeError && e.code === "invalidInput");
      const savedRules = await b.saveCustomRules(rules.toml);
      assert.equal(savedRules.parsedCount, 1);

      const [destPick, imgPick, mountPick, bakPick, repPick, refPhoto, refVid, saveFile, htmlRep, diagPath, upd, natUpd] = await Promise.all([
        b.pickDestination(),
        b.pickImageDestination("disk.img"),
        b.pickMountFolder("Mount"),
        b.pickBackupFolder("Backup"),
        b.pickReportDestination("Report", "report.html"),
        b.pickReferencePhoto("Photo"),
        b.pickReferenceVideo("Video"),
        b.pickSaveFile("Save", "out.map", ["map"]),
        b.exportHealthReport(loaded.id, "/tmp/report"),
        b.exportDiagnostics(),
        b.checkForUpdates(),
        b.checkNativeUpdate(),
      ]);
      assert.ok(destPick && imgPick && mountPick && bakPick && repPick && refPhoto && refVid && saveFile);
      assert.equal(htmlRep, "/tmp/report.html");
      assert.ok(diagPath?.endsWith(".json"));
      assert.equal(upd.updateAvailable, false);
      assert.equal(natUpd.supported, false);
      await b.revealPath("/tmp/report.html");

      // Same-device checks on recovery & imaging destinations.
      const sameDest = await b.checkDestination("/Volumes/Untitled/Recovered", loaded.id);
      assert.equal(sameDest.sameDevice, true);
      const imgCheck = await b.checkImageDestination("/Volumes/Archive SSD/test.img", "dev-sd");
      assert.equal(imgCheck.sameDevice, false);
      assert.equal(imgCheck.enoughSpace, true);
    } finally {
      for (const sid of openSessions) await b.closeSession(sid);
      env.restore();
    }
  });

  it("supports immediate pre-first-tick cancellation and jobLog tracking across all background job types", async () => {
    const b = createMockBridge();
    const loaded = await b.loadSession();
    assert.ok(loaded);

    try {
      const files = (await b.getEntries(loaded.id)).filter((e) => e.kind === "file");

      // Same-device guards reject before starting jobs.
      await assert.rejects(
        b.startRecovery({
          sessionId: loaded.id,
          entryIds: [files[0]!.id],
          destination: "/Volumes/Untitled/Recovered",
          conflict: "keepBoth",
          preserveHierarchy: true,
          preserveTimestamps: true,
          includePartial: true,
        }),
        (e: unknown) => e instanceof BridgeError && e.code === "sameDevice",
      );
      await assert.rejects(
        b.createDiskImage({
          deviceId: "dev-sd",
          partitionId: null,
          destination: "/Volumes/Untitled/Recovered",
          format: "raw",
          skipBadSectors: true,
          readRetries: 1,
        }),
        (e: unknown) => e instanceof BridgeError && e.code === "sameDevice",
      );

      // Start all 7 background job kinds and cancel immediately (before the first 110-150ms interval tick!).
      // Regression test: every single job kind must emit a "cancelled" event and record state="cancelled" in listJobs!
      const recId = await b.startRecovery({
        sessionId: loaded.id,
        entryIds: files.slice(0, 10).map((f) => f.id),
        destination: "/Volumes/Archive SSD/Recovered",
        conflict: "keepBoth",
        preserveHierarchy: true,
        preserveTimestamps: true,
        includePartial: true,
      });
      const imgId = await b.createDiskImage({
        deviceId: "dev-sd",
        partitionId: null,
        destination: "/Volumes/Archive SSD/sd.img",
        format: "raw",
        skipBadSectors: true,
        readRetries: 1,
      });
      const [partId, searchId, vidId, dupId, diffId] = await Promise.all([
        b.startPartitionScan("dev-sd", false),
        b.startRawSearch({ sessionId: loaded.id, query: "test", mode: "utf8", caseSensitive: false }),
        b.startVideoReassembly({ sessionId: loaded.id }),
        b.startDuplicateScan(loaded.id),
        b.startBackupDiff(loaded.id, "/Volumes/WD Backup/Backups"),
      ]);

      const cancelledStates = new Map<string, string>();
      const unsubs = await Promise.all([
        b.onRecoveryProgress(recId, (p) => cancelledStates.set(recId, p.state)),
        b.onImagingProgress(imgId, (p) => cancelledStates.set(imgId, p.state)),
        b.onPartitionScanProgress(partId, (p) => cancelledStates.set(partId, p.state)),
        b.onRawSearchProgress(searchId, (p) => cancelledStates.set(searchId, p.state)),
        b.onVideoRebuildProgress(vidId, (p) => cancelledStates.set(vidId, p.state)),
        b.onDuplicateScanProgress(dupId, (p) => cancelledStates.set(dupId, p.state)),
        b.onBackupDiff(diffId, (p) => cancelledStates.set(diffId, p.state)),
      ]);

      const allIds = [recId, imgId, partId, searchId, vidId, dupId, diffId];
      await Promise.all(allIds.map((id) => b.cancelJob(id)));
      unsubs.forEach((u) => u());

      for (const id of allIds) {
        assert.equal(cancelledStates.get(id), "cancelled", `expected cancelled event for ${id}`);
      }
      const jobs = await b.listJobs();
      for (const id of allIds) {
        const info = jobs.find((j) => j.jobId === id);
        assert.ok(info, `expected ${id} in listJobs()`);
        assert.equal(info.state, "cancelled", `expected listJobs state=cancelled for ${id}`);
      }
      assert.equal((await b.listJobs("imaging")).some((j) => j.jobId === imgId), true);

      // Run a tiny 1-file recovery to completion and confirm getRecoveredIds reflects it.
      const intact = files.find((f) => f.health === "intact")!;
      const doneRecId = await b.startRecovery({
        sessionId: loaded.id,
        entryIds: [intact.id],
        destination: "/Volumes/Archive SSD/Recovered",
        conflict: "keepBoth",
        preserveHierarchy: true,
        preserveTimestamps: true,
        includePartial: true,
      });
      await new Promise<void>((resolve) => {
        void b.onRecoveryProgress(doneRecId, (p) => {
          if (p.state === "done") resolve();
        });
      });
      const recIds = await b.getRecoveredIds(loaded.id);
      assert.ok(recIds.includes(intact.id));
    } finally {
      await b.closeSession(loaded.id);
    }
  });
});
