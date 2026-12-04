/**
 * In-memory mock of the recovery engine, used when the UI runs in a plain
 * browser (Vite dev server / preview). It simulates scans, previews, the hex
 * reader, recovery jobs and disk imaging with realistic timing and data so
 * every screen can be exercised without the Rust engine.
 */
import type { BibBridge, StartScanRequest } from "../bridge";
import {
  BridgeError,
  type CarvedSummary,
  type DestinationCheck,
  type DestinationInfo,
  type DeviceInfo,
  type ExifInfo,
  type ExtentRun,
  type FsEntry,
  type HistoryPoint,
  type ImagingProgress,
  type PreviewPayload,
  type RecoveryProgress,
  type ScanEvent,
  type ScanPhase,
  type ScanSession,
} from "../types";
import { between, intBetween, pick, rng } from "@/lib/seeded";
import { datasetFor, viewAt, type Dataset, type MockEntry } from "./dataset";
import { imageDevice, initialDevices } from "./devices";
import { paintToUrl } from "./painter";
import { audioPeaks, fileBytes, pdfFor, textSampleFor } from "./samples";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const GB = 1e9;

const RATE: Record<string, number> = { usb: 940e6, sd: 88e6, nvme: 2_800e6, image: 1_400e6, sata: 520e6, thunderbolt: 2_400e6 };
const rateFor = (d: DeviceInfo) => (d.media === "hdd" ? 182e6 : (RATE[d.bus] ?? 300e6));

const PHASE_ORDER: ScanPhase["key"][] = ["mount", "metadata", "deleted", "checkpoints", "orphans", "carving", "finalizing"];

function phaseLabel(key: ScanPhase["key"], fs: string): string {
  switch (key) {
    case "mount":
      return fs === "apfs" ? "Reading container superblock" : "Reading volume header";
    case "metadata":
      return { apfs: "Walking the file-system tree", ntfs: "Reading the $MFT", exfat: "Reading directory entries", ext4: "Reading inode tables", btrfs: "Walking subvolume trees" }[fs] ?? "Reading file-system metadata";
    case "deleted":
      return "Searching for deleted files";
    case "checkpoints":
      return fs === "btrfs" ? "Reading older tree roots" : "Replaying older checkpoints";
    case "orphans":
      return "Rebuilding lost folders";
    case "carving":
      return "Carving free space for known file types";
    case "finalizing":
      return "Finishing up";
  }
}

function phaseWindows(deep: boolean, hasCheckpoints: boolean): Record<ScanPhase["key"], [number, number]> {
  const quick: Array<[ScanPhase["key"], number]> = [
    ["mount", 0.04],
    ["metadata", 0.4],
    ["deleted", 0.24],
    ["checkpoints", hasCheckpoints ? 0.16 : 0],
    ["orphans", 0.12],
    ["carving", 0],
    ["finalizing", 0.04],
  ];
  const deepW: Array<[ScanPhase["key"], number]> = [
    ["mount", 0.02],
    ["metadata", 0.13],
    ["deleted", 0.12],
    ["checkpoints", hasCheckpoints ? 0.08 : 0],
    ["orphans", 0.06],
    ["carving", 0.56],
    ["finalizing", 0.03],
  ];
  const list = deep ? deepW : quick;
  const total = list.reduce((s, [, w]) => s + w, 0);
  let at = 0;
  const out = {} as Record<ScanPhase["key"], [number, number]>;
  for (const [k, w] of list) {
    const len = w / total;
    out[k] = [at, at + len];
    at += len;
  }
  return out;
}

const strip = (m: MockEntry): FsEntry => {
  const { phase: _p, createdXid: _c, deletedXid: _d, physical: _ph, scene: _s, zeroFill: _z, carveOnly: _co, checkpointOnly: _ck, ...e } = m;
  return e;
};

interface SessionRec {
  session: ScanSession;
  ds: Dataset;
  deep: boolean;
  device: DeviceInfo;
  rangeStart: number;
  rangeSize: number;
  order: Array<{ e: MockEntry; at: number }>;
  byId: Map<string, MockEntry>;
  revealed: Set<string>;
  windows: Record<ScanPhase["key"], [number, number]>;
  progress: number;
  timer: ReturnType<typeof setInterval> | null;
  listeners: Set<(e: ScanEvent) => void>;
  durationMs: number;
}

const BUCKETS = 120;

const DESTINATIONS: DestinationInfo[] = [
  { path: "/Users/alex/Desktop/Recovered", label: "Desktop › Recovered", deviceId: "dev-internal", deviceName: "Macintosh HD", freeBytes: 312 * GB, writable: true },
  { path: "/Volumes/WD Backup/Recovered", label: "WD Backup › Recovered", deviceId: "dev-wd", deviceName: "WD Elements", freeBytes: 770 * GB, writable: true },
  { path: "/Volumes/Media Archive/Recovered", label: "Media Archive › Recovered", deviceId: "dev-t7", deviceName: "Samsung T7 Shield", freeBytes: 785 * GB, writable: true },
  { path: "/Volumes/Untitled/Recovered", label: "Untitled (SD card) › Recovered", deviceId: "dev-sd", deviceName: "SanDisk Extreme PRO", freeBytes: 127 * GB, writable: true },
];
const PICKED: DestinationInfo = { path: "/Volumes/Archive SSD/Recovered", label: "Archive SSD › Recovered", deviceId: "dev-archive", deviceName: "Archive SSD", freeBytes: 1_640 * GB, writable: true };

function emptyCarved(): CarvedSummary {
  return { photo: 0, video: 0, document: 0, archive: 0, audio: 0, other: 0, bytes: 0 };
}

export function createMockBridge(): BibBridge {
  let devices = initialDevices();
  const sessions = new Map<string, SessionRec>();
  let seq = 0;
  const recoveryListeners = new Map<string, Set<(p: RecoveryProgress) => void>>();
  const recoveryTimers = new Map<string, ReturnType<typeof setInterval>>();
  const imagingListeners = new Map<string, Set<(p: ImagingProgress) => void>>();
  const imagingTimers = new Map<string, ReturnType<typeof setInterval>>();
  const pdfUrls = new Map<string, string>();

  const findPartition = (pid: string) => {
    for (const d of devices) {
      const p = d.partitions.find((x) => x.id === pid);
      if (p) return { d, p };
    }
    return null;
  };

  const rec = (sid: string) => {
    const r = sessions.get(sid);
    if (!r) throw new BridgeError("noSession", "This scan session is no longer open.");
    return r;
  };

  const emit = (r: SessionRec, e: ScanEvent) => r.listeners.forEach((l) => l(e));

  const visible = (r: SessionRec): MockEntry[] => {
    const view = viewAt(r.ds, r.session.activeCheckpoint, r.deep);
    return view.filter((e) => r.revealed.has(e.id));
  };

  const recompute = (r: SessionRec) => {
    const s = r.session;
    const hits = new Array<number>(BUCKETS).fill(0);
    const damaged = new Array<number>(BUCKETS).fill(0);
    const carved = emptyCarved();
    let found = 0;
    let deleted = 0;
    let carvedN = 0;
    let folders = 0;
    for (const id of r.revealed) {
      const e = r.byId.get(id);
      if (!e) continue;
      if (e.kind === "folder") {
        if (e.parentId !== null) folders++;
        continue;
      }
      found++;
      if (e.deleted) deleted++;
      const b = Math.min(BUCKETS - 1, Math.max(0, Math.floor(((e.physical - r.rangeStart) / r.rangeSize) * BUCKETS)));
      hits[b] = (hits[b] ?? 0) + 1;
      if (e.health !== "intact") damaged[b] = (damaged[b] ?? 0) + 1;
      if (e.source.tier === "carved") {
        carvedN++;
        const k = e.category === "photo" || e.category === "video" || e.category === "document" || e.category === "archive" || e.category === "audio" ? e.category : "other";
        carved[k]++;
        carved.bytes += e.size;
      }
    }
    const cpWin = r.windows.checkpoints;
    const cpFrac = cpWin[1] > cpWin[0] ? Math.min(1, Math.max(0, (r.progress - cpWin[0]) / (cpWin[1] - cpWin[0]))) : 0;
    s.counts = { found, deleted, carved: carvedN, checkpoints: Math.round(cpFrac * r.ds.checkpoints.length), folders };
    s.checkpoints = r.ds.checkpoints.slice(0, s.counts.checkpoints);
    s.carved = carved;
    s.map = { buckets: BUCKETS, hits, damaged };
  };

  const tick = (r: SessionRec) => {
    const s = r.session;
    const step = (200 / r.durationMs) * between(Math.random, 0.7, 1.3);
    r.progress = Math.min(1, r.progress + step);
    const batch: FsEntry[] = [];
    const view = new Map(viewAt(r.ds, s.activeCheckpoint, r.deep).map((e) => [e.id, e]));
    for (const { e, at } of r.order) {
      if (at > r.progress) break;
      if (!r.revealed.has(e.id)) {
        r.revealed.add(e.id);
        const v = view.get(e.id);
        if (v) batch.push(strip(v));
      }
    }
    const phaseKey = (PHASE_ORDER.find((k) => {
      const [a, b] = r.windows[k];
      return b > a && r.progress >= a && r.progress < b;
    }) ?? "finalizing") as ScanPhase["key"];
    s.phase = { key: phaseKey, label: phaseLabel(phaseKey, r.ds.fs) };
    s.throughput = rateFor(r.device) * between(Math.random, 0.86, 1.04) * (phaseKey === "metadata" || phaseKey === "deleted" ? 0.55 : 1);
    s.bytesScanned = Math.round(r.progress * s.bytesTotal);
    s.etaSeconds = r.progress >= 1 ? 0 : (s.bytesTotal - s.bytesScanned) / s.throughput;
    recompute(r);
    if (r.progress >= 1) {
      s.state = "done";
      s.phase = { key: "finalizing", label: "Scan complete" };
      s.finishedAt = new Date().toISOString();
      s.etaSeconds = 0;
      s.throughput = 0;
      if (r.timer) clearInterval(r.timer);
      r.timer = null;
    }
    if (batch.length) emit(r, { type: "entries", sessionId: s.id, entries: batch });
    emit(r, { type: "progress", session: structuredClone(s) });
  };

  const run = (r: SessionRec) => {
    if (r.timer) clearInterval(r.timer);
    r.timer = setInterval(() => tick(r), 200);
  };

  function createSession(device: DeviceInfo, partitionId: string | null, deep: boolean, instant: boolean): SessionRec {
    let ds: Dataset;
    let rangeStart = 0;
    let rangeSize = device.size;
    let label = device.name;
    const targetPid = partitionId ?? (device.partitions.length === 1 ? device.partitions[0]!.id : null);
    if (targetPid) {
      const found = findPartition(targetPid);
      if (!found) throw new BridgeError("noPartition", "That partition is no longer available.");
      const { p } = found;
      if (p.encryption?.locked) throw new BridgeError("locked", `Unlock “${p.name}” before scanning it.`);
      ds = datasetFor(p.id, p.offset, p.size);
      rangeStart = p.offset;
      rangeSize = p.size;
      label = `${device.name} › ${p.name}`;
    } else {
      // Whole-device raw carve across every readable partition.
      const parts = device.partitions.filter((p) => !p.encryption?.locked).map((p) => datasetFor(p.id, p.offset, p.size));
      const rootId = `${device.id}:raw-root`;
      ds = {
        partitionId: device.id,
        fs: "unknown",
        checkpoints: [],
        rootId,
        lostId: `${device.id}:raw-lost`,
        entries: [
          { ...parts[0]!.entries[0]!, id: rootId, name: "/" },
          ...parts.flatMap((d) => d.entries.filter((e) => e.carveOnly)),
        ],
      };
      label = `${device.name} (whole disk)`;
    }
    const id = `scan-${++seq}`;
    const windows = phaseWindows(deep, ds.checkpoints.length > 0);
    const r0 = rng(id);
    const pool = ds.entries.filter((e) => deep || !e.carveOnly);
    const byPhase = new Map<ScanPhase["key"], MockEntry[]>();
    for (const e of pool) {
      const k = e.parentId === null && !e.carveOnly ? "mount" : e.phase;
      if (!byPhase.has(k)) byPhase.set(k, []);
      byPhase.get(k)!.push(e);
    }
    const order: Array<{ e: MockEntry; at: number }> = [];
    for (const k of PHASE_ORDER) {
      const list = byPhase.get(k) ?? [];
      const [a, b] = windows[k][1] > windows[k][0] ? windows[k] : windows.finalizing;
      // Parents must appear before children; folders keep their discovery order.
      list.forEach((e, i) => order.push({ e, at: a + ((i + r0() * 0.5) / Math.max(1, list.length)) * (b - a) * 0.98 }));
    }
    order.sort((x, y) => x.at - y.at);
    const used = targetPid ? (findPartition(targetPid)?.p.used ?? rangeSize) : rangeSize;
    const session: ScanSession = {
      id,
      deviceId: device.id,
      partitionId: targetPid,
      sourceLabel: label,
      fs: ds.fs,
      mode: deep ? "deep" : "quick",
      state: "running",
      phase: { key: "mount", label: phaseLabel("mount", ds.fs) },
      bytesScanned: 0,
      bytesTotal: deep ? rangeSize : Math.max(2 * GB, Math.round(used * 0.012)),
      throughput: 0,
      etaSeconds: null,
      startedAt: new Date().toISOString(),
      finishedAt: null,
      counts: { found: 0, deleted: 0, carved: 0, checkpoints: 0, folders: 0 },
      checkpoints: [],
      activeCheckpoint: null,
      carved: emptyCarved(),
      savedPath: null,
      map: { buckets: BUCKETS, hits: new Array(BUCKETS).fill(0), damaged: new Array(BUCKETS).fill(0) },
    };
    const r: SessionRec = {
      session,
      ds,
      deep,
      device,
      rangeStart,
      rangeSize,
      order,
      byId: new Map(ds.entries.map((e) => [e.id, e])),
      revealed: new Set(),
      windows,
      progress: 0,
      timer: null,
      listeners: new Set(),
      durationMs: deep ? 48_000 : 14_000,
    };
    sessions.set(id, r);
    if (instant) {
      r.progress = 0.999999;
      tick(r);
      r.progress = 1;
      tick(r);
    }
    return r;
  }

  /* -------------------------------- previews ------------------------------ */

  function exifFor(e: MockEntry): ExifInfo | null {
    if (e.name.toLowerCase().endsWith(".png")) return null;
    const r = rng(`${e.id}:exif`);
    const cam = /^IMG_/.test(e.name) ? "Apple iPhone 15 Pro" : /^DJI/.test(e.name) ? "DJI Mini 4 Pro" : e.scene === "document" ? "Apple iPhone 13" : "Sony ILCE-7M4";
    const lens = cam.startsWith("Apple") ? "iPhone 15 Pro back triple camera 6.765mm f/1.78" : cam.startsWith("DJI") ? "24mm f/1.7" : pick(r, ["FE 24-70mm F2.8 GM II", "FE 85mm F1.8", "FE 16-35mm F4 G"]);
    const gps: Record<string, string> = {
      glacier: "64.1466° N, 21.9426° W",
      alpine: "46.4102° N, 11.8440° E",
      coast: "38.7139° N, 9.1334° W",
      night: "38.7110° N, 9.1366° W",
      aerial: "46.5405° N, 12.1357° E",
    };
    return {
      camera: cam,
      lens,
      focalLength: cam.startsWith("Sony") ? `${pick(r, [24, 35, 50, 70, 85])} mm` : "24 mm",
      aperture: `f/${pick(r, [1.8, 2.8, 4, 5.6, 8, 11])}`,
      shutter: `1/${pick(r, [60, 125, 250, 500, 1000, 2000])} s`,
      iso: pick(r, [100, 200, 400, 800, 1600, 3200]),
      taken: e.modified ?? undefined,
      gps: e.scene ? gps[e.scene] : undefined,
      colorSpace: cam.startsWith("Apple") ? "Display P3" : "sRGB",
    };
  }

  async function preview(e: MockEntry): Promise<PreviewPayload> {
    const ext = e.name.split(".").pop()?.toLowerCase() ?? "";
    if (e.health === "overwritten") {
      return { kind: "none", reason: "Every data block of this file has been overwritten by newer data, so there's nothing intact to show." };
    }
    switch (e.preview) {
      case "image": {
        const dims = e.dimensions ?? { width: 6000, height: 4000 };
        const w = dims.width >= dims.height ? 1600 : Math.round((1600 * dims.width) / dims.height);
        const h = Math.round((w * dims.height) / dims.width);
        const damagedFrom = e.health === "partial" ? Math.max(0.28, Math.min(0.85, e.recoverable)) : undefined;
        const url = await paintToUrl({ scene: e.scene ?? "coast", seed: e.id, width: w, height: h, damagedFrom });
        const format = ext === "arw" ? "Sony ARW (embedded JPEG preview)" : ext === "heic" ? "HEIC" : ext.toUpperCase();
        return { kind: "image", url, width: dims.width, height: dims.height, format, exif: exifFor(e), damagedFromRow: damagedFrom };
      }
      case "text": {
        const sample = textSampleFor(e.name);
        if (e.health === "partial") {
          const cut = Math.max(40, Math.floor(sample.text.length * e.recoverable));
          return { kind: "text", language: sample.language, text: sample.text.slice(0, cut), truncated: true };
        }
        return { kind: "text", language: sample.language, text: sample.text, truncated: false };
      }
      case "pdf": {
        let url = pdfUrls.get(e.name);
        if (!url) {
          url = URL.createObjectURL(new Blob([pdfFor(e.name) as BlobPart], { type: "application/pdf" }));
          pdfUrls.set(e.name, url);
        }
        return { kind: "pdf", url, pageCount: null, title: e.name.replace(/\.pdf$/i, "") };
      }
      case "video": {
        const dur = e.durationSec ?? 60;
        const posterUrl = await paintToUrl({ scene: e.scene ?? "aerial", seed: e.id, width: 1280, height: 720 });
        const damaged: Array<[number, number]> = e.health === "partial" ? [[dur * e.recoverable, Math.min(dur, dur * e.recoverable + dur * 0.12)]] : [];
        const codec = /^DJI|^C0/.test(e.name) ? "H.264 High 4:2:0, 3840×2160, 29.97 fps" : ext === "mov" ? "HEVC Main 4:2:2 10-bit, 3840×2160, 23.976 fps" : "H.264 High, 3840×2160, 25 fps";
        return { kind: "video", url: null, posterUrl, durationSec: dur, width: e.dimensions?.width ?? 3840, height: e.dimensions?.height ?? 2160, codec, damaged };
      }
      case "audio": {
        const dur = e.durationSec ?? 180;
        const codec = ext === "wav" ? "PCM 24-bit, 48 kHz stereo" : ext === "mp3" ? "MP3 320 kbps" : "AAC-LC 256 kbps";
        const damaged: Array<[number, number]> = e.health === "partial" ? [[dur * e.recoverable, dur]] : [];
        return { kind: "audio", url: null, durationSec: dur, codec, peaks: audioPeaks(e.id), damaged };
      }
      default: {
        const what =
          e.category === "archive"
            ? "Archive contents can't be listed in the preview yet."
            : e.category === "database"
              ? "Database files can't be previewed."
              : `There's no built-in preview for .${ext} files.`;
        return { kind: "none", reason: `${what} Recover the file to open it in its usual app.` };
      }
    }
  }

  const entryOf = (r: SessionRec, entryId: string): MockEntry => {
    const e = visible(r).find((x) => x.id === entryId) ?? r.ds.entries.find((x) => x.id === entryId);
    if (!e) throw new BridgeError("noEntry", "That file is not part of this scan.");
    return e;
  };

  function extents(e: MockEntry): ExtentRun[] {
    if (e.kind === "folder" || e.size === 0) return [];
    const r = rng(`${e.id}:ext`);
    const block = 4096;
    const total = Math.ceil(e.size / block) * block;
    const n = e.source.tier === "carved" ? 1 : e.size < 2e6 ? 1 : intBetween(r, 1, e.size > 1e9 ? 5 : 3);
    const cuts = Array.from({ length: n - 1 }, () => Math.floor((r() * total) / block) * block).sort((a, b) => a - b);
    const bounds = [0, ...cuts, total];
    let phys = e.physical;
    const runs: ExtentRun[] = [];
    for (let i = 0; i < n; i++) {
      const len = bounds[i + 1]! - bounds[i]!;
      if (len <= 0) continue;
      runs.push({ logicalOffset: bounds[i]!, physicalOffset: phys, length: len, state: "intact" });
      phys += len + Math.floor(between(r, 0.001, 0.05) * 1e9 / block) * block;
    }
    if (e.health === "overwritten") return runs.map((x) => ({ ...x, state: "overwritten" }));
    if (e.health === "partial") {
      const cut = Math.floor((total * e.recoverable) / block) * block;
      const out: ExtentRun[] = [];
      for (const run of runs) {
        const end = run.logicalOffset + run.length;
        if (end <= cut) out.push(run);
        else if (run.logicalOffset >= cut) out.push({ ...run, state: "overwritten" });
        else {
          const a = cut - run.logicalOffset;
          out.push({ ...run, length: a });
          out.push({ logicalOffset: cut, physicalOffset: run.physicalOffset + a, length: run.length - a, state: "overwritten" });
        }
      }
      return out;
    }
    return runs;
  }

  function history(e: MockEntry): HistoryPoint[] {
    if (e.source.tier === "carved") return [];
    const r = rng(`${e.id}:hist`);
    const pts: HistoryPoint[] = [];
    const created = e.created ?? e.modified;
    if (created) pts.push({ xid: e.createdXid, timestamp: created, event: "created", size: Math.round(e.size * between(r, 0.6, 1)), name: e.name });
    const edits = e.category === "text" || e.category === "code" || e.category === "document" ? intBetween(r, 1, 3) : 0;
    for (let i = 0; i < edits && created; i++) {
      const t = Date.parse(created) + (i + 1) * 86_400_000 * between(r, 0.5, 9);
      pts.push({ xid: e.createdXid + (i + 1) * intBetween(r, 40, 900), timestamp: new Date(t).toISOString(), event: "modified", size: Math.round(e.size * between(r, 0.85, 1)), name: e.name });
    }
    if (e.deletedAt && e.deletedXid) pts.push({ xid: e.deletedXid, timestamp: e.deletedAt, event: "deleted", size: e.size, name: e.name });
    return pts.sort((a, b) => b.xid - a.xid);
  }

  const describe = (path: string): DestinationInfo => {
    const known = [...DESTINATIONS, PICKED].find((d) => d.path === path);
    if (known) return known;
    const vol = /^\/Volumes\/([^/]+)/.exec(path)?.[1];
    const dev = vol ? devices.find((d) => d.partitions.some((p) => p.name === vol)) : devices.find((d) => d.isSystem);
    return { path, label: path, deviceId: dev?.id ?? null, deviceName: dev?.name ?? null, freeBytes: 200 * GB, writable: true };
  };

  /* --------------------------------- bridge ------------------------------- */

  return {
    mode: "mock",

    async listDevices() {
      await wait(350);
      return structuredClone(devices);
    },

    async unlockVolume(req) {
      await wait(900);
      const found = findPartition(req.partitionId);
      if (!found) throw new BridgeError("noPartition", "That volume is no longer connected.");
      if (req.method === "recoveryKey") {
        if (!/^([A-Z0-9]{4}-){5}[A-Z0-9]{4}$/.test(req.secret.trim().toUpperCase())) {
          throw new BridgeError("badSecret", "A Personal Recovery Key is 24 letters and numbers in six groups of four.");
        }
      } else if (req.secret.length < 4 || req.secret === "wrong") {
        throw new BridgeError("badSecret", `That password didn't unlock “${found.p.name}”. Check Caps Lock and try again.`);
      }
      devices = devices.map((d) => ({
        ...d,
        partitions: d.partitions.map((p) => (p.id === req.partitionId && p.encryption ? { ...p, encryption: { ...p.encryption, locked: false } } : p)),
      }));
      return structuredClone(devices);
    },

    async openDiskImage(path) {
      await wait(500);
      const dev = imageDevice(path ?? "/Users/alex/Images/MacBook-Air-2019.dmg");
      if (!devices.some((d) => d.id === dev.id)) devices = [...devices, dev];
      return structuredClone(dev);
    },

    async openFullDiskAccessSettings() {
      // No-op in browser mock mode.
    },

    async startScan(req: StartScanRequest) {
      await wait(250);
      const device = devices.find((d) => d.id === req.deviceId);
      if (!device) throw new BridgeError("noDevice", "That drive is no longer connected.");
      const r = createSession(device, req.partitionId, req.mode === "deep", false);
      run(r);
      return structuredClone(r.session);
    },

    async pauseScan(sid) {
      const r = rec(sid);
      if (r.timer) clearInterval(r.timer);
      r.timer = null;
      r.session.state = "paused";
      r.session.throughput = 0;
      r.session.etaSeconds = null;
      emit(r, { type: "progress", session: structuredClone(r.session) });
    },

    async resumeScan(sid) {
      const r = rec(sid);
      if (r.session.state !== "paused") return;
      r.session.state = "running";
      run(r);
    },

    async cancelScan(sid) {
      const r = rec(sid);
      if (r.timer) clearInterval(r.timer);
      r.timer = null;
      if (r.session.state === "running" || r.session.state === "paused") {
        r.session.state = "cancelled";
        r.session.finishedAt = new Date().toISOString();
        r.session.throughput = 0;
        r.session.etaSeconds = null;
        r.session.phase = { key: "finalizing", label: "Scan stopped" };
      }
      emit(r, { type: "progress", session: structuredClone(r.session) });
    },

    async closeSession(sid) {
      const r = sessions.get(sid);
      if (r) {
        if (r.timer) clearInterval(r.timer);
        r.timer = null;
        r.listeners.clear();
        sessions.delete(sid);
      }
    },

    async saveSession(sid) {
      const r = rec(sid);
      await wait(600);
      const day = new Date().toISOString().slice(0, 10);
      const path = `/Users/alex/Documents/BringItBack/${r.session.sourceLabel.replace(" › ", " - ")} ${day}.bibscan`;
      r.session.savedPath = path;
      emit(r, { type: "progress", session: structuredClone(r.session) });
      return path;
    },

    async loadSession() {
      await wait(700);
      const device = devices.find((d) => d.id === "dev-sd")!;
      const r = createSession(device, "sd-card", true, true);
      r.session.savedPath = "/Users/alex/Documents/BringItBack/SanDisk Extreme PRO - Untitled 2026-11-29.bibscan";
      r.session.startedAt = "2026-11-29T10:02:00Z";
      r.session.finishedAt = "2026-11-29T10:26:41Z";
      return structuredClone(r.session);
    },

    async getEntries(sid) {
      const r = rec(sid);
      return visible(r).map(strip);
    },

    async getEntriesPage(sid, afterId, limit) {
      const r = rec(sid);
      const all = visible(r);
      const start = Math.max(0, afterId);
      const slice = all.slice(start, start + limit).map(strip);
      const nextCursor = start + slice.length;
      return { entries: slice, nextCursor, hasMore: nextCursor < all.length };
    },

    async setCheckpoint(sid, xid) {
      const r = rec(sid);
      await wait(450);
      r.session.activeCheckpoint = xid;
      emit(r, { type: "reset", sessionId: sid, entries: visible(r).map(strip) });
      emit(r, { type: "progress", session: structuredClone(r.session) });
      return structuredClone(r.session);
    },

    async onScanEvent(sid, cb) {
      const r = rec(sid);
      r.listeners.add(cb);
      return () => r.listeners.delete(cb);
    },

    async getEntry(sid, eid) {
      return strip(entryOf(rec(sid), eid));
    },

    async openPreviewWindow(sid, eid) {
      const url = `${window.location.pathname}?preview=1&session=${encodeURIComponent(sid)}&entry=${encodeURIComponent(eid)}`;
      window.open(url, `bib-preview-${eid}`, "width=960,height=740");
    },

    async getPreview(sid, eid) {
      const r = rec(sid);
      await wait(120);
      return preview(entryOf(r, eid));
    },

    async thumbnailUrl(sid, eid, size) {
      const r = rec(sid);
      const e = entryOf(r, eid);
      if ((e.preview !== "image" && e.preview !== "video") || e.health === "overwritten") return null;
      const dims = e.dimensions ?? { width: 3, height: 2 };
      const w = dims.width >= dims.height ? size : Math.round((size * dims.width) / dims.height);
      const h = Math.round((w * dims.height) / dims.width);
      const damagedFrom = e.health === "partial" && e.preview === "image" ? Math.max(0.28, Math.min(0.85, e.recoverable)) : undefined;
      return paintToUrl({ scene: e.scene ?? "coast", seed: e.id, width: w, height: h, damagedFrom });
    },

    async getHistory(sid, eid) {
      const r = rec(sid);
      return history(entryOf(r, eid));
    },

    async getExtents(sid, eid) {
      const r = rec(sid);
      return extents(entryOf(r, eid));
    },

    async readHex(sid, eid, offset, length) {
      const r = rec(sid);
      const e = entryOf(r, eid);
      const total = Math.ceil(e.size / 4096) * 4096;
      const overwrittenFrom = e.health === "overwritten" ? 0 : e.health === "partial" ? Math.floor((total * e.recoverable) / 4096) * 4096 : null;
      const runs = extents(e);
      const run = runs.find((x) => offset >= x.logicalOffset && offset < x.logicalOffset + x.length);
      return {
        offset,
        physicalOffset: run ? run.physicalOffset + (offset - run.logicalOffset) : null,
        bytes: fileBytes(e.name, e.size, e.id, e.zeroFill, overwrittenFrom, offset, length),
        fileSize: e.size,
      };
    },

    async pickDestination() {
      await wait(300);
      return PICKED;
    },

    async suggestedDestinations() {
      return DESTINATIONS;
    },

    async checkDestination(path, sid) {
      const r = rec(sid);
      const d = describe(path);
      const check: DestinationCheck = { ...d, sameDevice: d.deviceId !== null && d.deviceId === r.session.deviceId, enoughSpace: null };
      return check;
    },

    async startRecovery(plan) {
      const r = rec(plan.sessionId);
      const dest = describe(plan.destination);
      if (dest.deviceId === r.session.deviceId) {
        throw new BridgeError("sameDevice", "Recovered files can't be saved to the drive being recovered. Writing there could overwrite the very files you're trying to get back.");
      }
      const ids = new Set(plan.entryIds);
      const files = r.ds.entries.filter((e) => ids.has(e.id) && e.kind === "file");
      const jobId = `rec-${++seq}`;
      const total = files.reduce((s, f) => s + f.size, 0);
      const p: RecoveryProgress = {
        jobId,
        state: "running",
        filesDone: 0,
        filesTotal: files.length,
        bytesDone: 0,
        bytesTotal: total,
        currentFile: files[0]?.name ?? null,
        recovered: 0,
        partial: 0,
        skipped: 0,
        failed: [],
        destination: plan.destination,
      };
      recoveryListeners.set(jobId, new Set());
      const perTick = Math.max(total / 45, 1);
      let i = 0;
      let carry = 0;
      const timer = setInterval(() => {
        let budget = perTick + carry;
        while (i < files.length && budget > 0) {
          const f = files[i]!;
          if (f.size > budget && f.size > perTick) {
            carry = budget;
            p.currentFile = f.name;
            p.bytesDone = Math.min(total, p.bytesDone + budget);
            budget = 0;
            break;
          }
          budget -= f.size;
          carry = 0;
          i++;
          p.filesDone = i;
          p.currentFile = f.name;
          if (f.health === "overwritten") p.failed.push({ name: f.name, reason: "No intact data left to recover" });
          else if (f.health === "partial" && !plan.includePartial) p.skipped++;
          else if (plan.conflict === "skip" && rng(f.id)() < 0.03) p.skipped++;
          else if (f.health === "partial") p.partial++;
          else p.recovered++;
          p.bytesDone = files.slice(0, i).reduce((s, x) => s + x.size, 0);
        }
        if (i >= files.length) {
          p.state = "done";
          p.currentFile = null;
          p.bytesDone = total;
          clearInterval(timer);
          recoveryTimers.delete(jobId);
        }
        recoveryListeners.get(jobId)?.forEach((l) => l({ ...p, failed: [...p.failed] }));
      }, 110);
      recoveryTimers.set(jobId, timer);
      return jobId;
    },

    async cancelRecovery(jobId) {
      const t = recoveryTimers.get(jobId);
      if (t) clearInterval(t);
      recoveryTimers.delete(jobId);
    },

    async onRecoveryProgress(jobId, cb) {
      const set = recoveryListeners.get(jobId) ?? new Set();
      recoveryListeners.set(jobId, set);
      set.add(cb);
      return () => set.delete(cb);
    },

    async revealPath() {
      await wait(100);
    },

    async pickImageDestination(name) {
      await wait(300);
      return { ...PICKED, path: `/Volumes/Archive SSD/${name}`, label: `Archive SSD › ${name}` };
    },

    async checkImageDestination(path, deviceId) {
      const d = describe(path);
      const known = path.startsWith("/Volumes/Archive SSD") ? PICKED : d;
      return { ...d, deviceId: known.deviceId, deviceName: known.deviceName, freeBytes: known.freeBytes, sameDevice: known.deviceId === deviceId, enoughSpace: null };
    },

    async createDiskImage(req) {
      const device = devices.find((d) => d.id === req.deviceId);
      if (!device) throw new BridgeError("noDevice", "That drive is no longer connected.");
      if (describe(req.destination).deviceId === device.id) throw new BridgeError("sameDevice", "A disk image can't be written to the disk being imaged.");
      const size = req.partitionId ? (device.partitions.find((p) => p.id === req.partitionId)?.size ?? device.size) : device.size;
      const jobId = `img-${++seq}`;
      const p: ImagingProgress = { jobId, state: "running", bytesDone: 0, bytesTotal: size, throughput: 0, badSectors: 0, outputPath: req.destination };
      imagingListeners.set(jobId, imagingListeners.get(jobId) ?? new Set());
      const timer = setInterval(() => {
        p.throughput = rateFor(device) * between(Math.random, 0.85, 1.03);
        p.bytesDone = Math.min(size, p.bytesDone + size / 60);
        if (device.media === "hdd" && Math.random() < 0.08) p.badSectors += intBetween(Math.random, 1, 8);
        if (p.bytesDone >= size) {
          p.state = "done";
          p.throughput = 0;
          clearInterval(timer);
          imagingTimers.delete(jobId);
        }
        imagingListeners.get(jobId)?.forEach((l) => l({ ...p }));
      }, 150);
      imagingTimers.set(jobId, timer);
      return jobId;
    },

    async cancelImaging(jobId) {
      const t = imagingTimers.get(jobId);
      if (t) clearInterval(t);
      imagingTimers.delete(jobId);
    },

    async onImagingProgress(jobId, cb) {
      const set = imagingListeners.get(jobId) ?? new Set();
      imagingListeners.set(jobId, set);
      set.add(cb);
      return () => set.delete(cb);
    },
  };
}
