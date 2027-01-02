/**
 * In-memory mock of the recovery engine, used when the UI runs in a plain
 * browser (Vite dev server / preview). It simulates scans, previews, the hex
 * reader, recovery jobs and disk imaging with realistic timing and data so
 * every screen can be exercised without the Rust engine.
 */
import type { BibBridge, StartScanRequest } from "../bridge";
import {
  BridgeError,
  type ArchivePreviewEntry,
  type BackupDiffProgress,
  type CarvedSummary,
  type CheckpointDiff,
  type CheckpointDiffEntry,
  type CustomRulesState,
  type DestinationCheck,
  type DestinationInfo,
  type DetectedRaidCandidate,
  type DeviceInfo,
  type DuplicateGroupInfo,
  type DuplicateScanProgress,
  type ExtentRun,
  type FilesystemKind,
  type FsEntry,
  type HistoryPoint,
  type ImagingProgress,
  type JobInfo,
  type JobKind,
  type FileCategory,
  type JobState,
  type MapfileFileHealth,
  type MountStatus,
  type PartitionInfo,
  type PartitionScanProgress,
  type PerceptualDuplicateGroup,
  type PreviewPayload,
  type RaidCandidateInfo,
  type RawSearchHit,
  type RawSearchProgress,
  type ReassembledClip,
  type RecentSessionInfo,
  type RecoveredChkEntry,
  type RecoveredPartition,
  type RecoveryProgress,
  type RepairResult,
  type RetryEntryBadSectorsResult,
  type ScanEvent,
  type ScanPhase,
  type ScanSession,
  type TriageReport,
  type VideoRebuildProgress,
  type ViewSummary,
} from "../types";
import { isWindows } from "@/lib/platform";
import { between, intBetween, pick, rng } from "@/lib/seeded";
import { datasetFor, viewAt, type Dataset, type MockEntry } from "./dataset";
import { groupsOf, idsOf, pageOf, timelineOf, ViewportIndex, viewportRows } from "./viewport";
import { imageDevice, initialDevices } from "./devices";
import { paintToUrl } from "./painter";
import { audioPeaks, fileBytes, pdfFor, textSampleFor } from "./samples";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const GB = 1e9;

const RATE: Record<string, number> = { usb: 940e6, sd: 88e6, nvme: 2_800e6, image: 1_400e6, sata: 520e6, thunderbolt: 2_400e6 };
const rateFor = (d: DeviceInfo) => (d.media === "optical" ? 11e6 : d.media === "hdd" ? 182e6 : (RATE[d.bus] ?? 300e6));

const PHASE_ORDER: ScanPhase["key"][] = ["mount", "metadata", "deleted", "checkpoints", "orphans", "carving", "finalizing"];

function phaseLabel(key: ScanPhase["key"], fs: string): string {
  switch (key) {
    case "mount":
      return fs === "apfs" ? "Reading container superblock" : "Reading volume header";
    case "metadata":
      return (
        {
          apfs: "Walking the file-system tree",
          ntfs: "Reading the $MFT",
          exfat: "Reading directory entries",
          ext4: "Reading inode tables",
          btrfs: "Walking subvolume trees",
          udf: "Reading UDF descriptors",
          iso9660: "Reading ISO 9660 directory records",
          audiocd: "Reading CD-DA table of contents",
        }[fs] ?? "Reading file-system metadata"
      );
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
  const { phase: _p, createdXid: _c, deletedXid: _d, physical: _ph, scene: _s, zeroFill: _z, carveOnly: _co, checkpointOnly: _ck, dimensions: _dim, ...e } = m;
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
  /** Extra copies the last finished duplicate scan found (`foldDuplicates` queries leave them out). */
  folded: Set<string>;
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

/** Existing mock datasets reused for partitions that only exist at runtime (attached, decrypted, virtual). */
const DATASET_FOR_FS: Partial<Record<FilesystemKind, string>> = {
  ntfs: "wd-ntfs",
  ext4: "wd-ext4",
  btrfs: "wd-btrfs",
  zfs: "wd-ext4",
  bcachefs: "wd-btrfs",
  exfat: "sd-card",
  fat32: "sd-card",
  apfs: "img-data",
  udf: "opt-udf",
  iso9660: "opt-udf",
};

const SAMPLE_RULES = `# Teach the carver a format it doesn't know.
[[rule]]
name        = "Example CAD drawing"
extension   = "cadx"
category    = "document"
mime_type   = "application/x-example-cad"
header_hex  = "43 41 44 58 01 00 ?? ??"
footer_hex  = "45 4E 44 43 41 44 58 21"
max_size    = "256 MiB"
`;

const ARCHIVE_FORMAT: Record<string, "zip" | "tar" | "tgz" | "gzip"> = { zip: "zip", tar: "tar", tgz: "tgz", gz: "gzip" };
const OFFICE_FORMAT: Record<string, "document" | "spreadsheet" | "presentation"> = { docx: "document", xlsx: "spreadsheet", pptx: "presentation" };

/** A believable member list for archive previews, seeded by the entry. */
function archivePreview(e: MockEntry): PreviewPayload {
  const r = rng(`${e.id}:zip`);
  const ext = e.name.split(".").pop()?.toLowerCase() ?? "";
  const format = /\.tar\.gz$/i.test(e.name) ? "tgz" : (ARCHIVE_FORMAT[ext] ?? "zip");
  const base = e.name.replace(/\.(zip|tar|tgz|gz|tar\.gz)$/i, "");
  const when = e.modified ?? "2025-07-02T10:00:00Z";
  const entries: ArchivePreviewEntry[] = [{ path: `${base}/`, size: 0, isDir: true, modified: when, encrypted: false }];
  const photos = /photo|selects|iceland/i.test(base);
  const total = photos ? 184 : 37;
  for (let i = 1; i <= Math.min(total, 60); i++) {
    const name = photos ? `${base}/DSC0${(4100 + i * 3).toString()}.ARW` : pick(r, ["notes", "invoice", "plan", "draft", "summary"]) + `-${i}.${pick(r, ["pdf", "docx", "md", "jpg"])}`;
    const size = photos ? intBetween(r, 24_000_000, 48_000_000) : intBetween(r, 4_000, 3_000_000);
    entries.push({
      path: photos ? name : `${base}/${name}`,
      size,
      compressedSize: Math.round(size * between(r, photos ? 0.92 : 0.35, photos ? 0.99 : 0.8)),
      isDir: false,
      modified: when,
      encrypted: !photos && i === 7,
    });
  }
  if (!photos) entries.push({ path: `${base}/private/`, size: 0, isDir: true, modified: when, encrypted: false });
  const files = entries.filter((x) => !x.isDir);
  const shownSize = files.reduce((s, x) => s + x.size, 0);
  const truncated = total > 60;
  return {
    kind: "archive",
    format,
    entries,
    totalEntries: total + (photos ? 1 : 2),
    totalSize: truncated ? Math.round((shownSize / files.length) * total) : shownSize,
    truncated,
    warnings: e.health === "partial" ? ["The end of the archive is damaged: members after the damage can't be listed."] : [],
  };
}

function officePreview(e: MockEntry, format: "document" | "spreadsheet" | "presentation"): PreviewPayload {
  const title = e.name.replace(/\.[^.]+$/, "");
  if (format === "spreadsheet") {
    const r = rng(`${e.id}:xlsx`);
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const rows: string[][] = [["Month", "Rent", "Groceries", "Transport", "Utilities", "Total"]];
    for (const m of months) {
      const v = [1850, intBetween(r, 420, 690), intBetween(r, 90, 240), intBetween(r, 110, 210)];
      rows.push([m, ...v.map(String), String(v.reduce((a, b) => a + b, 0))]);
    }
    return {
      kind: "office",
      format,
      title,
      sections: [
        { title: "Monthly", paragraphs: [], rows },
        { title: "Notes", paragraphs: [], rows: [["Item", "Note"], ["Insurance", "Renews in March"], ["Car", "Winter tires in November"]] },
      ],
      truncated: false,
      warnings: [],
    };
  }
  if (format === "presentation") {
    return {
      kind: "office",
      format,
      title,
      sections: [
        { title: "Slide 1", paragraphs: [title, "Quarterly review"] },
        { title: "Slide 2", paragraphs: ["What went well", "Shipped the new intake flow", "Support backlog down by a third"] },
        { title: "Slide 3", paragraphs: ["Next quarter", "Hire two engineers", "Close the Lisbon office move"] },
      ],
      truncated: false,
      warnings: [],
    };
  }
  const partial = e.health === "partial";
  return {
    kind: "office",
    format,
    title,
    sections: [
      {
        title: "Overview",
        paragraphs: [
          "This draft collects the fieldwork from the spring trip and the notes from the follow-up interviews.",
          "Each chapter ends with the open questions we still need to settle before the final review.",
        ],
      },
      {
        title: "Method",
        paragraphs: [
          "We visited four sites over nine days and recorded every session with two cameras.",
          "Transcripts were checked twice; anything unclear is marked for a second listen.",
        ],
      },
      ...(partial ? [] : [{ title: "Next steps", paragraphs: ["Send chapter three to the committee by Friday.", "Book the room for the defense."] }]),
    ],
    truncated: partial,
    warnings: partial ? ["Part of this document was overwritten; only the beginning could be read."] : [],
  };
}

/** Minimal validation mirroring the engine's rules parser (enough for UI development). */
function mockRulesState(toml: string): CustomRulesState {
  const blocks = toml.split(/^\s*\[\[rules?\]\]\s*$/m).slice(1);
  const rules = [];
  for (const [i, b] of blocks.entries()) {
    const get = (k: string) => b.match(new RegExp(`^\\s*${k}\\s*=\\s*"([^"]*)"`, "m"))?.[1];
    const name = get("name");
    const extension = get("extension");
    const header = get("header_hex");
    if (!name || !extension || !header) {
      return { toml, parsedCount: 0, rules: [], error: `rule ${i + 1}: name, extension and header_hex are required` };
    }
    if (!/^([0-9a-fA-F]{2}|\?\?)(\s+([0-9a-fA-F]{2}|\?\?))*$/.test(header.trim())) {
      return { toml, parsedCount: 0, rules: [], error: `rule ${i + 1}: header_hex must be hex bytes or ?? wildcards` };
    }
    rules.push({ name, extension, category: get("category") ?? "document" });
  }
  if (!blocks.length && toml.trim() && !toml.trim().split("\n").every((l) => l.trim().startsWith("#") || !l.trim())) {
    return { toml, parsedCount: 0, rules: [], error: "line 1: use [[rule]] tables for each rule" };
  }
  return { toml, parsedCount: rules.length, rules };
}

export function createMockBridge(): BibBridge {
  let devices = initialDevices();
  const sessions = new Map<string, SessionRec>();
  let seq = 0;
  const datasetAlias = new Map<string, string>();
  const jobLog = new Map<string, JobInfo>();
  const jobTimers = new Map<string, ReturnType<typeof setInterval>>();
  const jobListeners = new Map<string, Set<(p: never) => void>>();
  const recoveredIds = new Map<string, Set<string>>();
  const videoClips = new Map<string, ReassembledClip[]>();
  let customRules = SAMPLE_RULES;
  const removedRecent = new Set<string>();
  const mounts = new Map<string, MountStatus>();
  const retriedEntries = new Set<string>();
  datasetAlias.set("wd-bcachefs", "wd-btrfs");

  const startJob = (kind: JobKind, prefix: string) => {
    const jobId = `${prefix}-${++seq}`;
    jobLog.set(jobId, { jobId, kind, state: "running", startedAt: new Date().toISOString(), lastProgress: null });
    jobListeners.set(jobId, jobListeners.get(jobId) ?? new Set());
    return jobId;
  };
  const publish = <T extends { state: JobState }>(jobId: string, p: T) => {
    const j = jobLog.get(jobId);
    if (j) {
      j.state = p.state;
      j.lastProgress = structuredClone(p);
      if (p.state !== "running") j.finishedAt ??= new Date().toISOString();
    }
    jobListeners.get(jobId)?.forEach((l) => (l as (x: T) => void)(structuredClone(p)));
  };
  const listenJob = async <T>(jobId: string, cb: (p: T) => void) => {
    const set = jobListeners.get(jobId) ?? new Set();
    jobListeners.set(jobId, set);
    const l = cb as (p: never) => void;
    set.add(l);
    return () => {
      set.delete(l);
    };
  };
  const stopJob = (jobId: string) => {
    const t = jobTimers.get(jobId);
    if (t) clearInterval(t);
    jobTimers.delete(jobId);
  };
  /** Ticks `step(fraction)` ~25 times over `ms`, then `finish()`. */
  const runJob = (jobId: string, ms: number, step: (f: number) => void, finish: () => void) => {
    let f = 0;
    const timer = setInterval(() => {
      f = Math.min(1, f + 120 / ms);
      if (f >= 1) {
        stopJob(jobId);
        finish();
      } else step(f);
    }, 120);
    jobTimers.set(jobId, timer);
  };
  const seedJobProgress = <T extends { state: JobState }>(jobId: string, initial: T) => {
    const j = jobLog.get(jobId);
    if (j) j.lastProgress = structuredClone(initial);
  };
  const stopTimedJob = (jobId: string, cancelled: () => void) => {
    if (!jobTimers.has(jobId)) return;
    stopJob(jobId);
    cancelled();
  };
  const recoveryListeners = new Map<string, Set<(p: RecoveryProgress) => void>>();
  const recoveryTimers = new Map<string, ReturnType<typeof setInterval>>();
  const recoveryState = new Map<string, RecoveryProgress>();
  const imagingListeners = new Map<string, Set<(p: ImagingProgress) => void>>();
  const imagingTimers = new Map<string, ReturnType<typeof setInterval>>();
  const imagingState = new Map<string, ImagingProgress>();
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
      ds = datasetFor(datasetAlias.get(p.id) ?? p.id, p.offset, p.size);
      rangeStart = p.offset;
      rangeSize = p.size;
      label = `${device.name} › ${p.name}`;
    } else {
      // Whole-device raw carve across every readable partition.
      const parts = device.partitions
        .filter((p) => !p.encryption?.locked)
        .map((p) => datasetFor(datasetAlias.get(p.id) ?? p.id, p.offset, p.size));
      if (parts.length === 0) {
        throw new BridgeError("locked", `Unlock a volume on “${device.name}” before scanning it.`);
      }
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
      folded: new Set(),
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

  async function preview(e: MockEntry): Promise<PreviewPayload> {
    const ext = e.name.split(".").pop()?.toLowerCase() ?? "";
    if (e.health === "overwritten") {
      return { kind: "none", reason: "Every data block of this file has been overwritten by newer data, so there's nothing intact to show." };
    }
    if (ARCHIVE_FORMAT[ext] || /\.tar\.gz$/i.test(e.name)) return archivePreview(e);
    if (OFFICE_FORMAT[ext]) return officePreview(e, OFFICE_FORMAT[ext]);
    switch (e.preview) {
      case "image": {
        const dims = e.dimensions ?? { width: 6000, height: 4000 };
        const w = dims.width >= dims.height ? 1600 : Math.round((1600 * dims.width) / dims.height);
        const h = Math.round((w * dims.height) / dims.width);
        const damagedFrom = e.health === "partial" ? Math.max(0.28, Math.min(0.85, e.recoverable)) : undefined;
        const url = await paintToUrl({ scene: e.scene ?? "coast", seed: e.id, width: w, height: h, damagedFrom });
        const format = ext === "arw" ? "Sony ARW (embedded JPEG preview)" : ext === "heic" ? "HEIC" : ext.toUpperCase();
        return { kind: "image", url, width: dims.width, height: dims.height, format };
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
      const kind = found.p.encryption?.kind;
      if (req.method === "recoveryKey" && (kind === "luks" || kind === "veracrypt")) {
        throw new BridgeError("invalidInput", `${kind === "luks" ? "LUKS" : "VeraCrypt"} volumes are unlocked with their password.`);
      }
      if (req.hidden && kind !== "veracrypt") throw new BridgeError("invalidInput", "Only VeraCrypt volumes have hidden volumes.");
      if (req.method === "recoveryKey" && kind === "bcachefs") throw new BridgeError("invalidInput", "bcachefs volumes are unlocked with their passphrase.");
      if (req.method === "recoveryKey" && kind === "zfs") {
        if (!/^[0-9a-fA-F]{64}$/.test(req.secret.replace(/\s/g, ""))) {
          throw new BridgeError("badSecret", "A ZFS raw key is 64 hexadecimal digits.");
        }
      } else if (req.method === "recoveryKey" && kind === "bitlocker") {
        if (req.secret.replace(/\D/g, "").length !== 48) {
          throw new BridgeError("badCredentials", "A BitLocker recovery key is 48 digits in eight groups of six.");
        }
      } else if (req.method === "recoveryKey") {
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

    async openSparseBundle() {
      await wait(500);
      const dev = imageDevice("/Users/alex/Backups/MacBook Pro.sparsebundle");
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
      mounts.delete(sid);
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

    async queryViewport(sid, req) {
      const r = rec(sid);
      const { rows, folderTotal } = viewportRows(new ViewportIndex(visible(r)), req, r.folded);
      const { offset, limit, page } = pageOf(rows, req);
      return { total: rows.length, folderTotal, offset, limit, entries: page.map(strip), searchIndexed: false };
    },

    async queryViewportIds(sid, req) {
      const r = rec(sid);
      return idsOf(viewportRows(new ViewportIndex(visible(r)), req, r.folded).rows, req);
    },

    async queryViewportGroups(sid, req, by) {
      const r = rec(sid);
      return groupsOf(viewportRows(new ViewportIndex(visible(r)), req, r.folded).rows, by);
    },

    async queryViewportTimeline(sid, req) {
      const r = rec(sid);
      try {
        return timelineOf(viewportRows(new ViewportIndex(visible(r)), req.query, r.folded).rows, req);
      } catch (err) {
        throw new BridgeError("invalidInput", err instanceof Error ? err.message : String(err));
      }
    },

    async getViewSummary(sid) {
      const r = rec(sid);
      const files = visible(r).filter((e) => e.kind === "file");
      const sum: ViewSummary = { files: 0, bytes: 0, deletedFiles: 0, deletedBytes: 0, carvedFiles: 0, carvedBytes: 0, folders: 0, byCategory: [], byHealth: {}, timeline: [] };
      sum.folders = visible(r).length - files.length;
      const cats = new Map<FileCategory, ViewSummary["byCategory"][number]>();
      const months = new Map<string, ViewSummary["timeline"][number]>();
      const sidebar = {
        all: 0,
        deleted: 0,
        byCategory: { photo: 0, video: 0, document: 0, audio: 0, archive: 0 },
        carved: 0,
        carvedBy: { photo: 0, video: 0, document: 0, archive: 0, audio: 0 },
        checkpoints: 0,
        lost: 0,
      };
      for (const e of files) {
        sum.files += 1;
        sum.bytes += e.size;
        if (e.deleted) {
          sum.deletedFiles += 1;
          sum.deletedBytes += e.size;
        }
        if (e.source.tier === "carved") {
          sum.carvedFiles += 1;
          sum.carvedBytes += e.size;
        }
        sum.byHealth[e.health] = (sum.byHealth[e.health] ?? 0) + 1;
        const category: FileCategory = e.category === "code" ? "text" : e.category;
        const c = cats.get(category) ?? { category, files: 0, deletedFiles: 0, bytes: 0 };
        c.files += 1;
        c.bytes += e.size;
        if (e.deleted) c.deletedFiles += 1;
        cats.set(category, c);
        const month = e.modified ? e.modified.slice(0, 7) : "";
        if (month) {
          const m = months.get(month) ?? { month, files: 0, deletedFiles: 0, bytes: 0 };
          m.files += 1;
          m.bytes += e.size;
          if (e.deleted) m.deletedFiles += 1;
          months.set(month, m);
        }
        sidebar.all += 1;
        if (e.deleted) sidebar.deleted += 1;
        const sbCat = e.category === "text" || e.category === "code" ? "document" : e.category;
        if (sbCat in sidebar.byCategory) sidebar.byCategory[sbCat as keyof typeof sidebar.byCategory] += 1;
        if (e.source.tier === "carved") {
          sidebar.carved += 1;
          const k = e.category === "text" ? "document" : e.category;
          if (k in sidebar.carvedBy) sidebar.carvedBy[k as keyof typeof sidebar.carvedBy] += 1;
        }
        if (e.source.tier === "checkpoint" || e.source.tier === "snapshot") sidebar.checkpoints += 1;
        if (e.source.tier === "orphan") sidebar.lost += 1;
      }
      sum.byCategory = [...cats.values()].sort((a, b) => b.files - a.files || a.category.localeCompare(b.category));
      sum.timeline = [...months.values()].sort((a, b) => a.month.localeCompare(b.month));
      sum.sidebar = sidebar;
      return sum;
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

    videoThumbMediaUrl: () => null,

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
        repaired: 0,
        resumed: 0,
      };
      // Resuming skips files an earlier export to the same folder already verified.
      const earlier = plan.resume ? (recoveredIds.get(plan.sessionId) ?? new Set<string>()) : null;
      recoveryListeners.set(jobId, new Set());
      recoveryState.set(jobId, p);
      jobLog.set(jobId, { jobId, kind: "recovery", state: "running", startedAt: new Date().toISOString(), lastProgress: { ...p, failed: [] } });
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
          if (earlier?.has(f.id)) p.resumed++;
          else if (f.health === "overwritten") p.failed.push({ name: f.name, reason: "No intact data left to recover" });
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
          if (plan.repairMedia) p.repaired = files.filter((f) => f.health === "partial" && /\.(jpe?g|mp4|mov)$/i.test(f.name)).length;
          const marks = recoveredIds.get(plan.sessionId) ?? new Set<string>();
          files.filter((f) => f.health !== "overwritten").forEach((f) => marks.add(f.id));
          recoveredIds.set(plan.sessionId, marks);
          clearInterval(timer);
          recoveryTimers.delete(jobId);
          recoveryState.delete(jobId);
        }
        const log = jobLog.get(jobId);
        if (log) {
          log.state = p.state;
          log.lastProgress = { ...p, failed: [...p.failed] };
          if (p.state !== "running") log.finishedAt ??= new Date().toISOString();
        }
        recoveryListeners.get(jobId)?.forEach((l) => l({ ...p, failed: [...p.failed] }));
      }, 110);
      recoveryTimers.set(jobId, timer);
      return jobId;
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
      const size = devices.find((x) => x.id === deviceId)?.size;
      const enoughSpace = known.freeBytes != null && size != null ? known.freeBytes >= size : null;
      return { ...d, deviceId: known.deviceId, deviceName: known.deviceName, freeBytes: known.freeBytes, sameDevice: known.deviceId === deviceId, enoughSpace };
    },

    async createDiskImage(req) {
      const device = devices.find((d) => d.id === req.deviceId);
      if (!device) throw new BridgeError("noDevice", "That drive is no longer connected.");
      if (describe(req.destination).deviceId === device.id) throw new BridgeError("sameDevice", "A disk image can't be written to the disk being imaged.");
      const size = req.partitionId ? (device.partitions.find((p) => p.id === req.partitionId)?.size ?? device.size) : device.size;
      const jobId = `img-${++seq}`;
      const p: ImagingProgress = {
        jobId,
        state: "running",
        bytesDone: 0,
        bytesTotal: size,
        throughput: 0,
        badSectors: 0,
        outputPath: req.destination,
        phase: "copying",
        pass: 1,
        rescuedBytes: 0,
        nonTriedBytes: size,
        nonTrimmedBytes: 0,
        nonSplitBytes: 0,
        badBytes: 0,
        badAreas: 0,
        readRateBps: 0,
        mapfilePath: req.mapfilePath ?? `${req.destination}.map`,
      };
      imagingListeners.set(jobId, imagingListeners.get(jobId) ?? new Set());
      imagingState.set(jobId, p);
      jobLog.set(jobId, { jobId, kind: "imaging", state: "running", startedAt: new Date().toISOString(), lastProgress: { ...p } });
      const timer = setInterval(() => {
        p.throughput = rateFor(device) * between(Math.random, 0.85, 1.03);
        p.readRateBps = Math.round(p.throughput);
        p.bytesDone = Math.min(size, p.bytesDone + size / 60);
        if ((device.media === "hdd" || device.media === "optical") && Math.random() < 0.08) {
          const n = intBetween(Math.random, 1, 8);
          p.badSectors += n;
          p.badAreas += 1;
          p.nonTrimmedBytes += n * device.sectorSize;
        }
        p.nonTriedBytes = size - p.bytesDone;
        p.rescuedBytes = p.bytesDone - p.nonTrimmedBytes;
        if (p.bytesDone >= size) {
          if (p.nonTrimmedBytes > 0 && (req.skipBadSectors || (req.maxRetries ?? req.readRetries) > 0)) {
            // Trim and split the failed areas down to single bad sectors.
            p.phase = "splitting";
            p.badBytes = p.badSectors * device.sectorSize;
            p.rescuedBytes = size - p.badBytes;
            p.nonTrimmedBytes = 0;
          }
          p.phase = "done";
          p.state = "done";
          p.throughput = 0;
          if (p.badBytes === 0 && !req.mapfilePath) delete p.mapfilePath;
          clearInterval(timer);
          imagingTimers.delete(jobId);
          imagingState.delete(jobId);
        }
        const log = jobLog.get(jobId);
        if (log) {
          log.state = p.state;
          log.lastProgress = { ...p };
          if (p.state !== "running") log.finishedAt ??= new Date().toISOString();
        }
        imagingListeners.get(jobId)?.forEach((l) => l({ ...p }));
      }, 150);
      imagingTimers.set(jobId, timer);
      return jobId;
    },

    async onImagingProgress(jobId, cb) {
      const set = imagingListeners.get(jobId) ?? new Set();
      imagingListeners.set(jobId, set);
      set.add(cb);
      return () => set.delete(cb);
    },

    /* ------------------------------ lost partitions ------------------------------ */

    async startPartitionScan(deviceId, deep) {
      await wait(150);
      const device = devices.find((d) => d.id === deviceId);
      if (!device) throw new BridgeError("notFound", "That drive is no longer connected.");
      const jobId = startJob("partitionScan", "partscan");
      const MiB = 1024 * 1024;
      const align = (n: number) => Math.floor(n / MiB) * MiB;
      const ntfsLen = align(device.size * 0.42);
      const exfatOff = MiB + ntfsLen;
      const found: RecoveredPartition[] = [
        { offset: MiB, length: ntfsLen, lengthExact: true, fs: "ntfs", kindLabel: "NTFS", label: "Old Backup", uuid: "4C1A9E2F1A9E1B2C", blockSize: 4096, confidence: 96, evidence: ["primary boot sector", "$MFT", "$MFTMirr"], inLiveTable: false, encrypted: false, attached: false },
        { offset: exfatOff, length: align(device.size * 0.3), lengthExact: true, fs: "exfat", kindLabel: "exFAT", label: "CAMERA", uuid: "6F21-0A3B", blockSize: 131072, confidence: 88, evidence: ["primary boot region", "boot checksum"], inLiveTable: false, encrypted: false, attached: false },
      ];
      if (deep) {
        found.push({ offset: exfatOff + align(device.size * 0.3), length: align(device.size * 0.2), lengthExact: false, fs: "unknown", kindLabel: "LUKS2", uuid: "2b1f6c8e-0d4e-4f3a-9a77-5e1c0f9b4d21", confidence: 99, evidence: ["LUKS2 primary header", "LUKS2 secondary header"], inLiveTable: false, encrypted: true, attached: false });
      }
      const attachedIds = new Set(device.partitions.filter((p) => p.recovered).map((p) => p.offset));
      for (const f of found) f.attached = attachedIds.has(f.offset);
      const p: PartitionScanProgress = { jobId, deviceId, deep, state: "running", bytesDone: 0, bytesTotal: device.size, hits: 0, found: [], unreadableBytes: 0 };
      seedJobProgress(jobId, p);
      runJob(
        jobId,
        deep ? 5000 : 2200,
        (f) => {
          p.bytesDone = Math.round(device.size * f);
          p.hits = found.filter((x) => x.offset <= p.bytesDone).length;
          publish(jobId, p);
        },
        () => {
          p.bytesDone = device.size;
          p.hits = found.length;
          p.found = found;
          p.state = "done";
          publish(jobId, p);
        },
      );
      return jobId;
    },

    onPartitionScanProgress: (jobId, cb) => listenJob(jobId, cb),

    async addRecoveredPartition(deviceId, offset, length, label, fsHint) {
      await wait(400);
      const device = devices.find((d) => d.id === deviceId);
      if (!device) throw new BridgeError("notFound", "That drive is no longer connected.");
      if (offset + length > device.size) throw new BridgeError("invalidInput", "That range runs past the end of the drive.");
      const fs = (fsHint?.toLowerCase() as FilesystemKind | undefined) ?? "unknown";
      const id = `${deviceId}:r${offset}-${length}`;
      const partition: PartitionInfo = {
        id,
        deviceId,
        name: label?.trim() || (fs === "unknown" ? "Recovered partition" : `Recovered ${fs.toUpperCase()} partition`),
        node: `${device.name} · recovered at ${offset}`,
        fs,
        size: length,
        used: null,
        offset,
        mountPoint: null,
        encryption: null,
        advisories: [],
        recovered: true,
      };
      const alias = DATASET_FOR_FS[fs];
      if (alias) datasetAlias.set(id, alias);
      devices = devices.map((d) =>
        d.id === deviceId ? { ...d, partitions: [...d.partitions.filter((p) => p.id !== id), partition].sort((a, b) => a.offset - b.offset) } : d,
      );
      return structuredClone(devices.find((d) => d.id === deviceId)!);
    },

    async removeRecoveredPartition(partitionId) {
      devices = devices.map((d) => ({ ...d, partitions: d.partitions.filter((p) => !(p.id === partitionId && p.recovered)) }));
    },

    /* --------------------------------- RAID / LVM -------------------------------- */

    async probeRaidMembers(deviceIds) {
      await wait(600);
      const members = deviceIds.map((id) => {
        const d = devices.find((x) => x.id === id);
        const p = devices.flatMap((x) => x.partitions).find((x) => x.id === id);
        return { id, label: p?.name ?? d?.name ?? id, size: p?.size ?? d?.size ?? 0 };
      });
      if (members.length < 2) return [];
      const size = Math.min(...members.map((m) => m.size));
      const cand: RaidCandidateInfo = {
        id: `vdev-md-${deviceIds.join("-")}`,
        kind: "md",
        name: "md/nas:md0",
        uuid: "a5b4c3d2:e1f00918:27364554:63728190",
        size,
        fs: "ext4",
        available: true,
        warnings: [],
        members: members.map((m, i) => ({ ...m, kind: "md" as const, detail: `nas:md0 · RAID 1 · member ${i + 1} of ${members.length}` })),
      };
      const pool: RaidCandidateInfo = {
        id: `vdev-zfs-${deviceIds.join("-")}`,
        kind: "zfsPool",
        name: "tank",
        uuid: "13664470152470846331",
        size: size * (members.length - 1),
        fs: "zfs",
        available: true,
        warnings: ["One vdev member is missing: the pool is degraded but readable from parity."],
        members: [
          ...members.map((m, i) => ({ ...m, kind: "zfsPool" as const, detail: `tank · raidz1-0 · disk ${i + 1}` })),
        ],
      };
      const btrfs: RaidCandidateInfo = {
        id: `vdev-btrfs-${deviceIds.join("-")}`,
        kind: "btrfsPool",
        name: "nas-pool",
        uuid: "8d2f1c3e-4b5a-4f6e-9a0b-7c1d2e3f4a5b",
        size: size,
        fs: "btrfs",
        available: true,
        warnings: [],
        members: members.map((m, i) => ({ ...m, kind: "btrfsPool" as const, detail: `nas-pool · RAID1 · devid ${i + 1}` })),
      };
      const out = [cand, pool, btrfs];
      for (const c of out) {
        const existing = devices.find((d) => d.id === c.id);
        if (existing) c.deviceId = existing.id;
      }
      return out;
    },

    async assembleVirtualArray(req) {
      await wait(700);
      const pools = (req.candidateIds ?? []).filter((id) => id.startsWith("vdev-zfs-") || id.startsWith("vdev-btrfs-"));
      if (pools.length && !req.manual) {
        const made: DeviceInfo[] = [];
        for (const id of pools) {
          const zfs = id.startsWith("vdev-zfs-");
          const memberIds = (req.deviceIds ?? []).slice();
          const size = 1_800 * GB;
          const partId = `${id}:${zfs ? "tank-home" : "root"}`;
          datasetAlias.set(partId, zfs ? "wd-ext4" : "wd-btrfs");
          const dev: DeviceInfo = {
            id,
            name: zfs ? "tank" : "nas-pool",
            model: zfs ? "ZFS pool" : "Btrfs pool",
            vendor: "",
            node: zfs ? "raidz1 · 2 of 3 members" : `RAID1 · ${memberIds.length} devices`,
            bus: "image",
            media: "image",
            size,
            sectorSize: 4096,
            isInternal: false,
            isRemovable: false,
            isSystem: false,
            trim: { supported: false, enabled: false },
            partitions: [
              zfs
                ? {
                    id: partId,
                    deviceId: id,
                    name: "tank/home",
                    node: "tank/home",
                    fs: "zfs",
                    size,
                    used: 1_120 * GB,
                    offset: 0,
                    mountPoint: null,
                    encryption: { kind: "zfs", locked: true, accepts: ["password", "recoveryKey"], scheme: "ZFS Native", cipher: "aes-256-gcm" },
                    advisories: [],
                  }
                : { id: partId, deviceId: id, name: "root", node: "subvolid=5", fs: "btrfs", size, used: 640 * GB, offset: 0, mountPoint: null, encryption: null, advisories: [] },
            ],
            advisories: zfs
              ? [
                  {
                    code: "degradedPool",
                    level: "caution",
                    title: "Pool is degraded",
                    body: "One member of raidz1-0 is missing. Files are rebuilt from parity; reads may be slower and blocks that also failed on another disk can't be recovered.",
                  },
                ]
              : [{ code: "imageReadOnly", level: "info", title: "Assembled read-only", body: "BringItBack reads this pool from its member drives and never writes to them." }],
            virtualInfo: {
              kind: zfs ? "zfsPool" : "btrfsPool",
              detail: zfs ? "raidz1 · 2 of 3 members" : `RAID1 · ${memberIds.length} devices`,
              memberIds: zfs ? [...memberIds, null] : memberIds,
              warnings: zfs ? ["1 member is missing: data is rebuilt from parity where possible"] : [],
            },
          };
          devices = [...devices.filter((d) => d.id !== id), dev];
          made.push(structuredClone(dev));
        }
        const others = (req.candidateIds ?? []).filter((id) => !pools.includes(id));
        if (!others.length) return made;
        const rest = await this.assembleVirtualArray({ ...req, candidateIds: others });
        return [...made, ...rest];
      }
      const manual = req.manual ?? null;
      const ids = manual ? manual.memberOrder : (req.deviceIds ?? []);
      const present = ids.filter((x): x is string => !!x);
      if (!present.length) throw new BridgeError("invalidInput", "Choose the drives or partitions that belong to the array.");
      const sizes = present.map((id) => devices.flatMap((d) => d.partitions).find((p) => p.id === id)?.size ?? devices.find((d) => d.id === id)?.size ?? 0);
      const member = Math.min(...sizes);
      const n = ids.length;
      const level = manual?.level ?? "raid1";
      const missing = n - present.length;
      const tolerated = level === "raid1" ? n - 1 : level === "raid5" || level === "raid4" ? 1 : level === "raid6" ? 2 : 0;
      if (missing > tolerated) throw new BridgeError("invalidInput", `The array can't be assembled: ${missing} members missing, at most ${tolerated} tolerated`);
      const dataDisks = level === "raid0" || level === "linear" ? n : level === "raid1" ? 1 : level === "raid10" ? n / 2 : level === "raid6" ? n - 2 : n - 1;
      const size = Math.floor(member * dataDisks);
      const id = manual ? `vdev-manual-${++seq}` : `vdev-md-${present.join("-")}`;
      const name = req.name?.trim() || (manual ? `${level.toUpperCase().replace("RAID", "RAID ")} array` : "md/nas:md0");
      const partId = `${id}:whole`;
      datasetAlias.set(partId, "wd-ext4");
      const dev: DeviceInfo = {
        id,
        name,
        model: manual ? "RAID array" : "Linux RAID",
        vendor: "",
        node: `${level.toUpperCase()} · ${present.length} of ${n} members`,
        bus: "image",
        media: "image",
        size,
        sectorSize: 512,
        isInternal: false,
        isRemovable: false,
        isSystem: false,
        trim: { supported: false, enabled: false },
        partitions: [
          { id: partId, deviceId: id, name: "nas-data", node: `${name} · whole volume`, fs: "ext4", size, used: null, offset: 0, mountPoint: null, encryption: null, advisories: [] },
        ],
        advisories: [{ code: "imageReadOnly", level: "info", title: "Assembled read-only", body: "BringItBack reads this array from its member drives and never writes to them." }],
        virtualInfo: {
          kind: manual ? "manualRaid" : "md",
          detail: `${level.toUpperCase()} · ${present.length} of ${n} members`,
          memberIds: ids,
          warnings: missing ? [`${missing} member${missing === 1 ? " is" : "s are"} missing: data is rebuilt from parity or mirrors where possible`] : [],
        },
      };
      devices = [...devices.filter((d) => d.id !== id), dev];
      return [structuredClone(dev)];
    },

    async removeVirtualDevice(deviceId) {
      if (devices.some((d) => d.id === deviceId && d.virtualInfo)) {
        devices = devices.filter((d) => d.id !== deviceId);
        return;
      }
      const found = findPartition(deviceId);
      if (!found?.p.encryption) throw new BridgeError("notFound", "That virtual drive is no longer open.");
      devices = devices.map((d) => ({
        ...d,
        partitions: d.partitions.map((p) => (p.id === deviceId && p.encryption ? { ...p, encryption: { ...p.encryption, locked: true } } : p)),
      }));
    },

    /* --------------------------------- raw search -------------------------------- */

    async startRawSearch(req) {
      if (!req.query) throw new BridgeError("invalidInput", "Type something to search for.");
      if (req.mode === "hex" && !/^(0x)?[0-9a-fA-F]{2}([\s:-]*[0-9a-fA-F]{2})*$/.test(req.query.trim())) {
        throw new BridgeError("invalidInput", "That isn't a valid hex pattern.");
      }
      let total: number;
      let base = 0;
      if (req.sessionId) {
        const r = rec(req.sessionId);
        total = r.rangeSize;
        base = r.rangeStart;
      } else {
        const d = devices.find((x) => x.id === req.deviceId);
        if (!d) throw new BridgeError("notFound", "Choose a scan, drive or partition to search.");
        const p = d.partitions.find((x) => x.id === req.partitionId);
        total = p?.size ?? d.size;
        base = p?.offset ?? 0;
      }
      const jobId = startJob("rawSearch", "search");
      const max = Math.min(req.maxHits ?? 1000, 100_000);
      const r0 = rng(`${jobId}:${req.query}`);
      const want = Math.min(max, intBetween(r0, 3, 40));
      const offsets = Array.from({ length: want }, () => Math.floor(r0() * (total - 4096) / 512) * 512 + intBetween(r0, 0, 400)).sort((a, b) => a - b);
      const bytes = req.mode === "hex" ? req.query.replace(/0x|[\s:-]/g, "").length / 2 : req.mode === "utf16" ? req.query.length * 2 : new TextEncoder().encode(req.query).length;
      const hexOf = (t: string) => Array.from(new TextEncoder().encode(t), (b) => b.toString(16).padStart(2, "0")).join(" ");
      const hits: RawSearchHit[] = offsets.map((offset) => {
        const before = "…user=alex; path=";
        const after = "; size=4096…";
        const shown = req.mode === "hex" ? req.query.toLowerCase().replace(/0x/g, "") : req.query;
        return {
          offset,
          deviceOffset: base + offset,
          length: bytes,
          matchedText: shown,
          contextOffset: Math.max(0, offset - before.length),
          contextHex: hexOf(before + (req.mode === "hex" ? "...." : req.query) + after),
          contextAscii: before + (req.mode === "hex" ? "...." : req.query) + after,
        };
      });
      const p: RawSearchProgress = { jobId, state: "running", bytesDone: 0, bytesTotal: total, hits: [], totalHits: 0, hitLimitReached: false, unreadableBytes: 0 };
      seedJobProgress(jobId, p);
      let sent = 0;
      const flush = () => {
        const fresh = hits.slice(sent).filter((h) => h.offset <= p.bytesDone);
        sent += fresh.length;
        p.hits = fresh;
        p.totalHits = sent;
        publish(jobId, p);
      };
      runJob(
        jobId,
        3500,
        (f) => {
          p.bytesDone = Math.round(total * f);
          flush();
        },
        () => {
          p.bytesDone = total;
          p.state = "done";
          p.hitLimitReached = want >= max;
          flush();
        },
      );
      return jobId;
    },

    onRawSearchProgress: (jobId, cb) => listenJob(jobId, cb),

    /* ------------------------------ video reassembly ----------------------------- */

    async startVideoReassembly(req) {
      const sessionRec = req.sessionId ? rec(req.sessionId) : null;
      const dev = sessionRec ? sessionRec.device : devices.find((d) => d.id === req.deviceId);
      const total = sessionRec ? sessionRec.rangeSize : (dev?.size ?? 0);
      if (!total) throw new BridgeError("notFound", "Choose a scan, drive or partition.");
      const jobId = startJob("videoRebuild", "videorebuild");
      const isOptical = dev?.media === "optical" || sessionRec?.ds.fs === "udf" || sessionRec?.ds.fs === "iso9660";
      const clips: ReassembledClip[] = isOptical
        ? [
            {
              id: "clip-vro-1",
              extension: "mpg",
              size: 620_756_992,
              brand: "DVD-VR",
              codec: "mpeg2",
              audioCodec: "ac3",
              width: 720,
              height: 480,
              durationSec: 685,
              confidence: "high",
              offset: 48_234_496,
              fragments: 18,
              clusterSize: 2048,
              verifiedSamples: 20520,
              totalSamples: 20520,
              complete: true,
            },
            {
              id: "clip-vob-2",
              extension: "vob",
              size: 214_958_080,
              brand: "DVD-Video",
              codec: "mpeg2",
              audioCodec: "mp2",
              cssEncrypted: true,
              width: 720,
              height: 480,
              durationSec: 242,
              confidence: "medium",
              offset: 812_646_400,
              fragments: 4,
              clusterSize: 2048,
              verifiedSamples: 6810,
              totalSamples: 7260,
              complete: false,
            },
          ]
        : [
            {
              id: "clip-1",
              extension: "mp4",
              size: 412_331_008,
              brand: "mp41",
              codec: "avc1",
              audioCodec: "mp4a",
              audioFramesRecovered: req.referencePath ? 4518 : 4200,
              width: 3840,
              height: 2160,
              durationSec: 96.4,
              confidence: "high",
              offset: 1_073_741_824,
              fragments: 214,
              clusterSize: 131072,
              verifiedSamples: 5784,
              totalSamples: 5784,
              complete: true,
            },
            {
              id: "clip-2",
              extension: "mp4",
              size: 187_904_000,
              brand: "mp41",
              codec: "hvc1",
              audioCodec: req.referencePath ? "mp4a" : undefined,
              audioFramesRecovered: req.referencePath ? 2864 : undefined,
              width: 2704,
              height: 1520,
              durationSec: 61.2,
              confidence: req.referencePath ? "high" : "medium",
              offset: 2_281_701_376,
              fragments: 97,
              clusterSize: 131072,
              verifiedSamples: req.referencePath ? 3672 : 3601,
              totalSamples: 3672,
              complete: Boolean(req.referencePath),
            },
            {
              id: "clip-3",
              extension: "mov",
              size: 58_720_256,
              brand: "qt  ",
              codec: "avc1",
              audioCodec: "sowt",
              audioFramesRecovered: 1054,
              width: 1920,
              height: 1080,
              durationSec: 22.5,
              confidence: "medium",
              offset: 3_221_225_472,
              fragments: 12,
              clusterSize: 32768,
              verifiedSamples: 675,
              totalSamples: 675,
              complete: true,
            },
          ];
      const p: VideoRebuildProgress = { jobId, state: "running", bytesDone: 0, bytesTotal: total, clips: [] };
      seedJobProgress(jobId, p);
      runJob(
        jobId,
        4000,
        (f) => {
          p.bytesDone = Math.round(total * f);
          publish(jobId, p);
        },
        () => {
          p.bytesDone = total;
          p.clips = clips;
          p.state = "done";
          videoClips.set(jobId, clips);
          publish(jobId, p);
        },
      );
      return jobId;
    },

    onVideoRebuildProgress: (jobId, cb) => listenJob(jobId, cb),

    async exportReassembledVideo(jobId, clipId, destPath) {
      await wait(900);
      const clip = videoClips.get(jobId)?.find((c) => c.id === clipId);
      if (!clip) throw new BridgeError("notFound", "Those reassembly results are no longer available.");
      const dir = destPath ?? PICKED.path;
      return { clipId, path: `${dir}/${clipId}-${clip.offset.toString(16)}.${clip.extension}`, bytesWritten: clip.size, complete: clip.complete };
    },

    /* -------------------------------- custom rules ------------------------------- */

    async getCustomRules() {
      await wait(120);
      return mockRulesState(customRules);
    },

    async saveCustomRules(toml) {
      await wait(250);
      const state = mockRulesState(toml);
      if (state.error) throw new BridgeError("invalidInput", `The rules couldn't be saved: ${state.error}`);
      customRules = toml;
      return state;
    },

    /* ------------------------------- recent sessions ----------------------------- */

    async listRecentSessions() {
      await wait(150);
      const open: RecentSessionInfo[] = [...sessions.values()].map((r) => ({
        path: r.session.savedPath ?? `/Users/alex/Library/Caches/BringItBack/sessions/${r.session.id}.bibscan`,
        sourceLabel: r.session.sourceLabel,
        sourceAvailable: true,
        fs: r.session.fs,
        mode: r.session.mode,
        status: r.session.state === "running" ? "running" : r.session.state === "done" ? "done" : r.session.state === "failed" ? "failed" : "paused",
        resumable: r.session.state !== "done",
        entriesFound: r.session.counts.found,
        carvedFound: r.session.counts.carved,
        bytesScanned: r.session.bytesScanned,
        bytesTotal: r.session.bytesTotal,
        startedAt: r.session.startedAt,
        updatedAt: new Date().toISOString(),
        openSessionId: r.session.id,
      }));
      const past: RecentSessionInfo[] = [
        {
          path: "/Users/alex/Library/Caches/BringItBack/sessions/scan-18c2f0a1.bibscan",
          sourceLabel: "Untitled on SanDisk Extreme PRO",
          sourceAvailable: true,
          fs: "exfat",
          volumeLabel: "Untitled",
          mode: "deep",
          status: "interrupted",
          resumable: true,
          entriesFound: 1843,
          carvedFound: 412,
          bytesScanned: 41_000_000_000,
          bytesTotal: 127_865_454_592,
          startedAt: "2026-12-01T18:22:04Z",
          updatedAt: "2026-12-01T18:49:37Z",
        },
      ];
      return [...open, ...past.filter((p) => !removedRecent.has(p.path))];
    },

    async removeRecentSession(path) {
      removedRecent.add(path);
    },

    /* --------------------------- marks, jobs, duplicates -------------------------- */

    async getRecoveredIds(sessionId) {
      rec(sessionId);
      return [...(recoveredIds.get(sessionId) ?? [])];
    },

    async listJobs(kind) {
      return [...jobLog.values()].filter((j) => !kind || j.kind === kind).reverse().map((j) => structuredClone(j));
    },

    async cancelJob(jobId) {
      const recTimer = recoveryTimers.get(jobId);
      if (recTimer) {
        clearInterval(recTimer);
        recoveryTimers.delete(jobId);
        const cur = recoveryState.get(jobId);
        recoveryState.delete(jobId);
        if (cur) {
          cur.state = "cancelled";
          cur.currentFile = null;
          const log = jobLog.get(jobId);
          if (log) {
            log.state = "cancelled";
            log.lastProgress = { ...cur, failed: [...cur.failed] };
            log.finishedAt ??= new Date().toISOString();
          }
          recoveryListeners.get(jobId)?.forEach((l) => l({ ...cur, failed: [...cur.failed] }));
        }
        return;
      }
      const imgTimer = imagingTimers.get(jobId);
      if (imgTimer) {
        clearInterval(imgTimer);
        imagingTimers.delete(jobId);
        const cur = imagingState.get(jobId);
        imagingState.delete(jobId);
        if (cur) {
          cur.state = "cancelled";
          cur.throughput = 0;
          const log = jobLog.get(jobId);
          if (log) {
            log.state = "cancelled";
            log.lastProgress = { ...cur };
            log.finishedAt ??= new Date().toISOString();
          }
          imagingListeners.get(jobId)?.forEach((l) => l({ ...cur }));
        }
        return;
      }
      stopTimedJob(jobId, () => {
        const last = jobLog.get(jobId)?.lastProgress as { state: JobState; hits?: unknown[] } | null;
        if (last) publish(jobId, { ...last, ...(last.hits ? { hits: [] } : {}), state: "cancelled" as const });
      });
    },

    async startDuplicateScan(sessionId) {
      const r = rec(sessionId);
      const jobId = startJob("duplicateScan", "dedup");
      const files = visible(r).filter((e) => e.kind === "file" && e.size > 0);
      const bySize = new Map<number, typeof files>();
      for (const f of files) bySize.set(f.size, [...(bySize.get(f.size) ?? []), f]);
      const groups: DuplicateGroupInfo[] = [];
      for (const [size, list] of bySize) {
        if (list.length < 2) continue;
        const ranked = [...list].sort((a, b) => Number(a.deleted) - Number(b.deleted) || Number(a.source.tier === "carved") - Number(b.source.tier === "carved"));
        groups.push({
          sha256: Array.from({ length: 32 }, (_, i) => ((size * (i + 7)) % 256).toString(16).padStart(2, "0")).join(""),
          size,
          canonicalId: ranked[0]!.id,
          duplicateIds: ranked.slice(1).map((e) => e.id),
          redundantBytes: size * (ranked.length - 1),
        });
      }
      // Mock datasets rarely repeat sizes: treat a few carved photos/videos as the raw copies
      // of a file-system entry of the same category (the most common real duplicate).
      const used = new Set(groups.flatMap((g) => [g.canonicalId, ...g.duplicateIds]));
      const named = files.filter((e) => e.source.tier !== "carved" && !used.has(e.id));
      for (const c of files.filter((e) => e.source.tier === "carved" && (e.category === "photo" || e.category === "video")).slice(0, 6)) {
        const twin = named.find((e) => e.category === c.category && !used.has(e.id));
        if (!twin) continue;
        used.add(twin.id);
        groups.push({
          sha256: Array.from({ length: 32 }, (_, i) => ((twin.size + i * 31) % 256).toString(16).padStart(2, "0")).join(""),
          size: twin.size,
          canonicalId: twin.id,
          duplicateIds: [c.id],
          redundantBytes: twin.size,
        });
      }
      const p: DuplicateScanProgress = { jobId, sessionId, state: "running", filesDone: 0, filesTotal: files.length, groups: [], redundantBytes: 0 };
      seedJobProgress(jobId, p);
      runJob(
        jobId,
        2500,
        (f) => {
          p.filesDone = Math.round(files.length * f);
          publish(jobId, p);
        },
        () => {
          p.filesDone = files.length;
          p.groups = groups;
          r.folded = new Set(groups.flatMap((g) => g.duplicateIds.filter((id) => id !== g.canonicalId)));
          p.redundantBytes = groups.reduce((s, g) => s + g.redundantBytes, 0);
          p.state = "done";
          publish(jobId, p);
        },
      );
      return jobId;
    },

    onDuplicateScanProgress: (jobId, cb) => listenJob(jobId, cb),

    /* ------------------------------------ app ------------------------------------ */

    /* -------------------------------- virtual mount ------------------------------- */

    async mountSession(sid, mountpoint, allowOther) {
      const r = rec(sid);
      await wait(700);
      void allowOther;
      const port = 20000 + (Number(sid.replace(/\D/g, "")) % 1000) * 7;
      const slug = r.session.sourceLabel.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const manualCmd = isWindows
        ? `net use * http://127.0.0.1:${port}/ /persistent:no`
        : `mkdir -p '/Volumes/BringItBack-${slug}' && mount_nfs -o rdonly,nolocks,vers=3,tcp,port=${port},mountport=${port} 127.0.0.1:/ '/Volumes/BringItBack-${slug}'`;
      const status: MountStatus = mountpoint
        ? { sessionId: sid, active: true, port, mountpoint, mounted: true, manualCommand: null, note: `Mounted read-only at ${mountpoint}. Nothing can be written to it.` }
        : {
            sessionId: sid,
            active: true,
            port,
            mountpoint: null,
            mounted: false,
            manualCommand: manualCmd,
            note: isWindows
              ? "The read-only WebDAV server is running. Choose a drive letter or run the command below to browse in File Explorer."
              : "The read-only server is running. Choose an empty folder to mount it, or run the command to mount it yourself.",
          };
      mounts.set(sid, status);
      return structuredClone(status);
    },

    async unmountSession(sid) {
      await wait(300);
      mounts.delete(sid);
    },

    async getMountStatus(sid) {
      const m = mounts.get(sid);
      return m ? structuredClone(m) : null;
    },

    async pickMountFolder() {
      await wait(250);
      return "/Users/alex/Mounts/Recovered scan";
    },

    /* --------------------------------- backup diff -------------------------------- */

    async pickBackupFolder() {
      await wait(250);
      return "/Volumes/WD Backup/Backups/2026-11";
    },

    async startBackupDiff(sessionId, backupDir) {
      const r = rec(sessionId);
      if (!backupDir.trim()) throw new BridgeError("invalidInput", "Choose the backup folder to compare against.");
      const jobId = startJob("backupDiff", "backupdiff");
      const files = visible(r).filter((e) => e.kind === "file" && e.size > 0);
      const r0 = rng(`${jobId}:${backupDir}`);
      const missing: MockEntry[] = [];
      let already = 0;
      let mismatch = 0;
      for (const f of files) {
        const roll = r0();
        if (f.deleted || roll < 0.28) {
          missing.push(f);
          if (roll < 0.04) mismatch++;
        } else already++;
      }
      const backupFiles = Math.round(already * 1.6) + 212;
      const p: BackupDiffProgress = {
        jobId,
        sessionId,
        backupDir,
        state: "running",
        phase: "walking",
        filesChecked: 0,
        filesTotal: files.length,
        backupFilesWalked: 0,
        bytesHashed: 0,
        onlyInSession: 0,
        alreadyInBackup: 0,
        sizeOrHashMismatch: 0,
        missingBytes: 0,
        missingEntryIds: [],
        unreadableEntries: 0,
        walkTruncated: false,
      };
      const hashTotal = files.reduce((s, f) => s + Math.min(f.size, 64 * 1024 * 1024), 0);
      seedJobProgress(jobId, p);
      runJob(
        jobId,
        4200,
        (f) => {
          if (f < 0.3) {
            p.phase = "walking";
            p.backupFilesWalked = Math.round((backupFiles * f) / 0.3);
          } else if (f < 0.85) {
            const g = (f - 0.3) / 0.55;
            p.phase = "hashing";
            p.backupFilesWalked = backupFiles;
            p.filesChecked = Math.round(files.length * g);
            p.bytesHashed = Math.round(hashTotal * g);
          } else {
            p.phase = "classifying";
            p.filesChecked = files.length;
            p.bytesHashed = hashTotal;
          }
          publish(jobId, p);
        },
        () => {
          p.phase = "done";
          p.state = "done";
          p.filesChecked = files.length;
          p.alreadyInBackup = already;
          p.sizeOrHashMismatch = mismatch;
          p.onlyInSession = missing.length - mismatch;
          p.missingBytes = missing.reduce((s, f) => s + f.size, 0);
          p.missingEntryIds = missing.map((f) => f.id);
          p.unreadableEntries = missing.filter((f) => f.health === "overwritten").length;
          publish(jobId, p);
        },
      );
      return jobId;
    },

    onBackupDiff: (jobId, cb) => listenJob(jobId, cb),

    /* -------------------------------- recovery report ------------------------------ */

    async pickReportDestination(_title, defaultName) {
      await wait(250);
      return `/Users/alex/Desktop/${defaultName}`;
    },

    async exportHealthReport(sessionId, destination) {
      rec(sessionId);
      await wait(600);
      return /\.html?$/i.test(destination) ? destination : `${destination}.html`;
    },

    async checkNativeUpdate() {
      await wait(500);
      return {
        supported: false,
        available: false,
        currentVersion: "0.1.0",
        latestVersion: null,
        notes: null,
        reason: "In-app updates aren't available in the browser preview.",
      };
    },

    async installNativeUpdate() {
      throw new BridgeError("unsupported", "In-app updates aren't available in the browser preview.");
    },

    async checkForUpdates() {
      await wait(800);
      return { currentVersion: "0.1.0", latestVersion: "0.1.0", releaseUrl: "https://github.com/justinehler/bringitback/releases/tag/v0.1.0", updateAvailable: false };
    },

    async openExternalUrl(url) {
      const w = window.open(url, "_blank", "noopener,noreferrer");
      if (!w) throw new Error("Browser blocked opening the link.");
    },

    async exportDiagnostics(path) {
      await wait(400);
      return path ?? "/Users/alex/Desktop/BringItBack diagnostics.json";
    },

    /* ------------------------- Wave 5 mock commands --------------------------- */

    async runPrescanTriage(deviceId, _partitionId) {
      await wait(90);
      const dev = devices.find((d) => d.id === deviceId);
      const findings: TriageReport["findings"] = [];
      if (dev?.isSmr || dev?.smart?.isSmr) {
        findings.push({
          code: "smr_drive",
          severity: "warning",
          title: "SMR drive detected",
          detail: dev.smrReason ?? dev.smart?.smrReason ?? "Shingled Magnetic Recording drives run background garbage collection when powered on.",
          recommendation: "Create a read-only disk image right away to protect deleted sectors from background erasure.",
        });
      }
      if (dev?.smart?.status === "failing") {
        findings.push({
          code: "smart_failing",
          severity: "critical",
          title: "Drive health is failing",
          detail: dev.smart.summary,
          recommendation: "Image this drive once with rescue options enabled before scanning.",
        });
      }
      const severity: TriageReport["severity"] = findings.some((f) => f.severity === "critical")
        ? "critical"
        : findings.some((f) => f.severity === "warning")
          ? "warning"
          : "info";
      const recommendedAction: TriageReport["recommendedAction"] = findings.length > 0 ? "image_first" : "proceed";
      return { findings, severity, recommendedAction, elapsedMs: 90 };
    },

    async detectRaidParameters(deviceIds, maxResults) {
      await wait(350);
      if (deviceIds.length < 2) return [];
      const limit = Math.max(1, maxResults ?? 5);
      const n = deviceIds.length;
      const results: DetectedRaidCandidate[] = [];
      if (n >= 3) {
        results.push({
          level: "raid5",
          chunkSize: 512 * 1024,
          layout: "left-symmetric",
          diskOrder: deviceIds.map((_, i) => i),
          memberOrder: [...deviceIds],
          dataOffset: 0,
          confidence: 0.94,
          parityMatchRate: 0.98,
          fsSignatureHits: ["GPT", "ext4"],
          continuityScore: 0.91,
          summary: `RAID 5 · 512 KiB · left-symmetric (${n} disks)`,
        });
        results.push({
          level: "raid5",
          chunkSize: 64 * 1024,
          layout: "left-symmetric",
          diskOrder: deviceIds.map((_, i) => i),
          memberOrder: [...deviceIds],
          dataOffset: 128 * 1024,
          confidence: 0.62,
          parityMatchRate: 0.71,
          fsSignatureHits: [],
          continuityScore: 0.58,
          summary: `RAID 5 · 64 KiB · left-symmetric (${n} disks)`,
        });
      } else {
        results.push({
          level: "raid0",
          chunkSize: 256 * 1024,
          layout: null,
          diskOrder: [0, 1],
          memberOrder: [...deviceIds],
          dataOffset: 0,
          confidence: 0.89,
          parityMatchRate: null,
          fsSignatureHits: ["NTFS"],
          continuityScore: 0.87,
          summary: "RAID 0 · 256 KiB (2 disks)",
        });
      }
      return results.slice(0, limit);
    },

    async getEntryMapfileHealth(sessionId, entryId) {
      const r = rec(sessionId);
      // Only surface mapfile integrity when scanning a disk image (keeps normal drive scans completely clean).
      if (r.device.media !== "image") return null;
      const e = entryOf(r, entryId);
      if (e.kind !== "file") return null;
      const key = `${sessionId}:${entryId}`;
      const clean = e.health === "intact" || retriedEntries.has(key);
      const sectorSize = r.device.sectorSize || 512;
      if (clean) {
        const health: MapfileFileHealth = {
          mapfilePath: r.device.imagePath ? `${r.device.imagePath}.map` : undefined,
          totalBytes: e.size,
          finishedBytes: e.size,
          badBytes: 0,
          nonTriedBytes: 0,
          badSectorCount: 0,
          badRanges: [],
          isClean: true,
        };
        return health;
      }
      const badSectors = e.health === "overwritten" ? Math.max(8, Math.min(64, Math.ceil(e.size / (sectorSize * 32)))) : Math.max(2, Math.min(12, Math.ceil((e.size * (1 - e.recoverable)) / (sectorSize * 64))));
      const badBytes = Math.min(e.size, badSectors * sectorSize);
      return {
        mapfilePath: r.device.imagePath ? `${r.device.imagePath}.map` : undefined,
        totalBytes: e.size,
        finishedBytes: Math.max(0, e.size - badBytes),
        badBytes,
        nonTriedBytes: 0,
        badSectorCount: badSectors,
        badRanges: [[e.physical, badBytes]],
        isClean: false,
      };
    },

    async exportEntryDomainMap(sessionId, entryIds, outPath) {
      rec(sessionId);
      await wait(200);
      return { path: outPath, rangeCount: Math.max(1, entryIds.length) };
    },

    async retryEntryBadSectors(req) {
      rec(req.sessionId);
      await wait(600);
      for (const id of req.entryIds) retriedEntries.add(`${req.sessionId}:${id}`);
      const res: RetryEntryBadSectorsResult = {
        retriedBytes: 16_384,
        recoveredBytes: 16_384,
        remainingBadBytes: 0,
        remainingBadSectors: 0,
        mapfilePath: req.mapfilePath ?? `${req.destImagePath}.map`,
      };
      return res;
    },

    async diffCheckpoints(sessionId, baselineHistoryId, targetHistoryId) {
      const r = rec(sessionId);
      await wait(160);
      const resolveXid = (hid: string | null | undefined): number | null => {
        if (!hid) return null;
        const byHist = r.ds.checkpoints.find((c) => c.historyId === hid || String(c.xid) === hid);
        if (byHist) return byHist.xid;
        const parsed = Number(hid);
        return Number.isFinite(parsed) ? parsed : null;
      };
      const baseXid = resolveXid(baselineHistoryId);
      const targetXid = resolveXid(targetHistoryId);
      const baseEntries = viewAt(r.ds, baseXid, r.deep).filter((e) => e.kind === "file");
      const targetEntries = viewAt(r.ds, targetXid, r.deep).filter((e) => e.kind === "file");
      const baseMap = new Map(baseEntries.map((e) => [e.id, e]));
      const targetMap = new Map(targetEntries.map((e) => [e.id, e]));
      const added: CheckpointDiffEntry[] = [];
      const deleted: CheckpointDiffEntry[] = [];
      const modified: CheckpointDiffEntry[] = [];
      for (const [id, cur] of targetMap) {
        const prev = baseMap.get(id);
        if (!prev) {
          added.push({ kind: "added", path: `/${cur.name}`, entryId: id, baselineSize: null, currentSize: cur.size });
        } else if (prev.size !== cur.size || prev.modified !== cur.modified) {
          modified.push({ kind: "modified", path: `/${cur.name}`, entryId: id, baselineSize: prev.size, currentSize: cur.size });
        }
      }
      for (const [id, prev] of baseMap) {
        if (!targetMap.has(id)) {
          deleted.push({ kind: "deleted", path: `/${prev.name}`, entryId: id, baselineSize: prev.size, currentSize: null });
        }
      }
      // If mock entries have identical snapshots, highlight deleted/checkpoint-only items so demo mode clearly demonstrates diffing.
      if (added.length === 0 && deleted.length === 0 && modified.length === 0) {
        for (const e of baseEntries) {
          if (e.deleted || e.checkpointOnly) {
            deleted.push({ kind: "deleted", path: `/${e.name}`, entryId: e.id, baselineSize: e.size, currentSize: null });
          }
        }
      }
      const diff: CheckpointDiff = {
        baselineHistoryId: baselineHistoryId ?? null,
        targetHistoryId: targetHistoryId ?? null,
        baselineModifiedIds: modified.map((e) => e.entryId),
        added,
        deleted,
        modified,
      };
      return diff;
    },

    async findPerceptualDuplicates(sessionId, maxDistance) {
      const r = rec(sessionId);
      await wait(350);
      const limit = maxDistance ?? 8;
      const photos = visible(r).filter((e) => e.kind === "file" && e.category === "photo" && /\.(jpe?g|png|webp|heic|tif|tiff)$/i.test(e.name));
      const groups: PerceptualDuplicateGroup[] = [];
      const used = new Set<string>();
      for (let i = 0; i < photos.length; i++) {
        const a = photos[i]!;
        if (used.has(a.id)) continue;
        const baseA = a.name.replace(/\.[^.]+$/, "").toLowerCase();
        const twins = photos.slice(i + 1).filter((b) => {
          if (used.has(b.id)) return false;
          const baseB = b.name.replace(/\.[^.]+$/, "").toLowerCase();
          return baseA === baseB || (a.scene && b.scene && a.scene === b.scene && b.source.tier === "carved");
        });
        if (twins.length > 0) {
          used.add(a.id);
          for (const t of twins) used.add(t.id);
          groups.push({ primaryId: a.id, duplicateIds: twins.map((x) => x.id), maxDistance: Math.min(limit, 4) });
          if (groups.length >= 12) break;
        }
      }
      return groups;
    },

    async repairPhotoWithReference(sessionId, entryId, _referencePath, outPath) {
      const r = rec(sessionId);
      const e = entryOf(r, entryId);
      await wait(450);
      const res: RepairResult = {
        outPath,
        bytesWritten: e.size,
        actions: ["Transplanted JPEG/HEIC header tables from reference", "Validated entropy stream"],
        headerTransplanted: true,
        tablesInjected: true,
        width: e.dimensions?.width ?? 4032,
        height: e.dimensions?.height ?? 3024,
      };
      return res;
    },

    async analyzeChkFiles(deviceId, partitionId) {
      await wait(320);
      const out: RecoveredChkEntry[] = [];
      for (const r of sessions.values()) {
        if (r.session.deviceId !== deviceId) continue;
        if (partitionId && r.session.partitionId !== partitionId) continue;
        for (const e of visible(r)) {
          if (e.kind === "file" && /\.chk$/i.test(e.name)) {
            out.push({
              sourceChkPath: `/FOUND.000/${e.name}`,
              sourceEntryId: e.id,
              sliceOffset: 0,
              sliceLen: e.size,
              format: "JPEG image",
              extension: "jpg",
              proposedName: e.name.replace(/\.chk$/i, ".jpg"),
              proposedPath: `/Recovered_CHK/${e.name.replace(/\.chk$/i, ".jpg")}`,
              confidence: 0.92,
              matchReasons: ["Valid SOI/EXIF header", "Clean EOI marker"],
            });
          }
        }
      }
      return out;
    },

    async inspectNestedImage(sessionId, entryId) {
      const r = rec(sessionId);
      const e = entryOf(r, entryId);
      await wait(400);
      const nested = imageDevice(e.name);
      const id = `nested-${e.id}`;
      const dev: DeviceInfo = {
        ...nested,
        id,
        name: e.name,
        size: Math.max(e.size, 64 * 1024 * 1024),
        partitions: nested.partitions.map((p, idx) => ({
          ...p,
          id: `${id}:p${idx}`,
          deviceId: id,
          size: Math.max(e.size, 64 * 1024 * 1024),
        })),
      };
      if (!devices.some((d) => d.id === dev.id)) devices = [...devices, dev];
      datasetAlias.set(`${id}:p0`, "img-data");
      return structuredClone(dev);
    },

    async unlockCoreStorage(volumeId, passphrase, recoveryKey) {
      await wait(500);
      const secret = (passphrase ?? recoveryKey ?? "").trim();
      if (secret.length < 4) throw new BridgeError("badSecret", "That CoreStorage passphrase or recovery key didn't unlock the volume.");
      devices = devices.map((d) => ({
        ...d,
        partitions: d.partitions.map((p) => (p.id === volumeId && p.encryption ? { ...p, encryption: { ...p.encryption, locked: false } } : p)),
      }));
      const owner = devices.find((d) => d.partitions.some((p) => p.id === volumeId)) ?? devices[0]!;
      return structuredClone(owner);
    },

    async unlockWdBridge(deviceId, password) {
      await wait(500);
      if (password !== null && password !== undefined && password.length > 0 && password.length < 4) {
        throw new BridgeError("badSecret", "That WD drive password didn't match.");
      }
      devices = devices.map((d) =>
        d.id === deviceId
          ? {
              ...d,
              partitions: d.partitions.map((p) => (p.encryption?.kind === "wdBridge" ? { ...p, encryption: { ...p.encryption, locked: false } } : p)),
            }
          : d,
      );
      const dev = devices.find((d) => d.id === deviceId) ?? devices[0]!;
      return structuredClone(dev);
    },

    async pickReferencePhoto() {
      await wait(200);
      return "/Users/alex/Pictures/Reference/DSC04120.JPG";
    },
    async pickReferenceVideo() {
      await wait(200);
      return "/Users/alex/Movies/Camera/GX010042.MP4";
    },
    async pickSaveFile(_title, defaultName) {
      await wait(200);
      return `/Users/alex/Desktop/${defaultName}`;
    },
  };
}
