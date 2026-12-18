/**
 * Generates realistic, deterministic file trees for each mock partition,
 * including deleted files, APFS checkpoint/snapshot history, orphaned
 * ("lost") folders and raw carved results.
 */
import type {
  CarveConfidence,
  CheckpointInfo,
  EntrySource,
  FileCategory,
  FilesystemKind,
  FsEntry,
  FsMeta,
  PreviewKind,
  RecoveryHealth,
  ScanPhase,
} from "../types";
import { between, chance, intBetween, pick, rng, type Rng } from "@/lib/seeded";
import type { Scene } from "./painter";

export interface MockEntry extends FsEntry {
  /** Scan phase in which the entry is discovered. */
  phase: ScanPhase["key"];
  createdXid: number;
  deletedXid: number | null;
  physical: number;
  scene?: Scene;
  /** Pixel size of photos and videos, for painting mock previews. */
  dimensions?: { width: number; height: number };
  /** Deleted data reads back as zeros (TRIM) rather than foreign data. */
  zeroFill: boolean;
  /** Only found by the signature carver (deep scan). */
  carveOnly?: boolean;
  /** Visible only when browsing an older checkpoint/snapshot, not in the merged latest view. */
  checkpointOnly?: boolean;
}

export interface Dataset {
  partitionId: string;
  fs: FilesystemKind;
  entries: MockEntry[];
  checkpoints: CheckpointInfo[];
  rootId: string;
  lostId: string;
}

const EXT_CATEGORY: Record<string, FileCategory> = {
  jpg: "photo", jpeg: "photo", arw: "photo", dng: "photo", heic: "photo", png: "photo",
  mp4: "video", mov: "video", mkv: "video", vro: "video", vob: "video", mpg: "video", mpeg: "video",
  pdf: "document", docx: "document", xlsx: "document", pages: "document", key: "document",
  md: "text", txt: "text", csv: "text",
  ts: "code", tsx: "code", rs: "code", json: "code", toml: "code", sh: "code",
  wav: "audio", m4a: "audio", mp3: "audio", flac: "audio",
  zip: "archive", "7z": "archive", gz: "archive", tar: "archive", dmg: "archive",
  sqlite: "database", db: "database", lrcat: "database",
};

function categoryOf(name: string): FileCategory {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  return EXT_CATEGORY[ext] ?? "other";
}

function previewOf(cat: FileCategory, name: string): PreviewKind {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (cat === "photo") return "image";
  if (cat === "video") return "video";
  if (cat === "audio") return "audio";
  if (ext === "pdf") return "pdf";
  if (cat === "text" || cat === "code") return "text";
  return "none";
}

/* Timeline: APFS transaction ids grow roughly linearly with time on these volumes. */
const T0 = Date.parse("2024-01-01T00:00:00Z");
const T1 = Date.parse("2026-12-02T18:00:00Z");
const X0 = 402_118;
const X1 = 918_340;
export const xidAt = (iso: string) => Math.round(X0 + ((Date.parse(iso) - T0) / (T1 - T0)) * (X1 - X0));
const iso = (ms: number) => new Date(ms).toISOString();
const dateBetween = (r: Rng, a: string, b: string) => iso(between(r, Date.parse(a), Date.parse(b)));
const addMinutes = (d: string, m: number) => iso(Date.parse(d) + m * 60_000);

interface Profile {
  fs: FilesystemKind;
  /** Health odds for deleted files: [intact, partial] — remainder is overwritten. */
  odds: [number, number];
  zeroFill: boolean;
  partitionOffset: number;
  partitionSize: number;
}

interface FileOpts {
  size: number;
  modified: string;
  created?: string;
  deletedAt?: string | null;
  health?: RecoveryHealth;
  scene?: Scene;
  source?: EntrySource;
  phase?: ScanPhase["key"];
  dimensions?: { width: number; height: number };
  durationSec?: number;
  checkpointOnly?: boolean;
  carveOnly?: boolean;
}

class Builder {
  entries: MockEntry[] = [];
  private seq = 0;
  private inode = 0;
  readonly r: Rng;
  readonly rootId: string;
  readonly lostId: string;

  constructor(
    readonly pid: string,
    readonly p: Profile,
  ) {
    this.r = rng(pid);
    this.inode = intBetween(this.r, 1_000, 90_000);
    this.rootId = `${pid}:root`;
    this.lostId = `${pid}:lost`;
    this.push({ id: this.rootId, parentId: null, name: "/", kind: "folder", modified: "2024-01-01T09:00:00Z", phase: "mount" });
    this.push({
      id: this.lostId,
      parentId: null,
      name: "Lost Folders",
      kind: "folder",
      modified: null,
      phase: "orphans",
      source: { tier: "orphan", detail: "Directories whose parent could not be found" },
    });
  }

  private meta(parentId: string | null, offset: number, sig?: string): FsMeta {
    const ino = this.inode++;
    const parentInode = Math.max(2, ino - intBetween(this.r, 1, 400));
    switch (this.p.fs) {
      case "apfs": {
        const flags = chance(this.r, 0.2) ? ["INODE_HAS_UNCOMPRESSED_SIZE"] : [];
        return { fs: "apfs", oid: 0x40000 + ino * 7, xid: X1 - intBetween(this.r, 0, 6_000), inode: ino, parentInode, flags, cryptoId: this.pid.includes("vault") || this.pid.includes("int") ? ino + 3 : undefined };
      }
      case "ntfs":
        return { fs: "ntfs", mftRecord: ino, sequence: intBetween(this.r, 1, 9), parentRecord: parentId ? parentInode : 5, attributes: ["$STANDARD_INFORMATION", "$FILE_NAME", "$DATA"] };
      case "exfat":
        return { fs: "exfat", firstCluster: 4 + ino * 3, entrySet: 3, noFatChain: chance(this.r, 0.85) };
      case "ext4":
        return { fs: "ext4", inode: ino, parentInode, generation: intBetween(this.r, 1e8, 4e9), extentsFlag: true };
      case "btrfs":
        return { fs: "btrfs", inode: 256 + ino, subvolume: "@home", generation: intBetween(this.r, 40_000, 99_000) };
      default:
        return { fs: "raw", signature: sig ?? "unknown", offset };
    }
  }

  private push(o: {
    id?: string;
    parentId: string | null;
    name: string;
    kind: "file" | "folder";
    modified: string | null;
    created?: string | null;
    size?: number;
    deletedAt?: string | null;
    health?: RecoveryHealth;
    source?: EntrySource;
    phase?: ScanPhase["key"];
    scene?: Scene;
    dimensions?: { width: number; height: number };
    durationSec?: number;
    checkpointOnly?: boolean;
    carveOnly?: boolean;
    meta?: FsMeta;
  }): string {
    const id = o.id ?? `${this.pid}:${(this.seq++).toString(36)}`;
    const deleted = !!o.deletedAt;
    const health = o.health ?? (deleted ? this.rollHealth() : "intact");
    const category = o.kind === "folder" ? "other" : categoryOf(o.name);
    const physical = this.p.partitionOffset + Math.floor(between(this.r, 0.02, 0.96) * this.p.partitionSize / 4096) * 4096;
    const recoverable = health === "intact" ? 1 : health === "partial" ? Math.round(between(this.r, 0.35, 0.9) * 100) / 100 : health === "overwritten" ? 0 : 0.5;
    const source: EntrySource =
      o.source ?? (deleted ? { tier: "deletedRecord", detail: this.recordDetail() } : { tier: "live" });
    const created = o.created ?? o.modified;
    this.entries.push({
      id,
      parentId: o.parentId,
      name: o.name,
      kind: o.kind,
      category,
      size: o.kind === "folder" ? 0 : Math.round(o.size ?? 0),
      created,
      modified: o.modified,
      deletedAt: o.deletedAt ?? null,
      deleted,
      health: o.kind === "folder" ? (deleted ? "intact" : "intact") : health,
      recoverable: o.kind === "folder" ? 1 : recoverable,
      source,
      preview: o.kind === "folder" ? "none" : previewOf(category, o.name),
      meta: o.meta ?? this.meta(o.parentId, physical),
      dimensions: o.dimensions,
      durationSec: o.durationSec,
      phase: o.phase ?? (deleted ? "deleted" : "metadata"),
      createdXid: created ? xidAt(created) : X0,
      deletedXid: o.deletedAt ? xidAt(o.deletedAt) : null,
      physical,
      scene: o.scene,
      zeroFill: this.p.zeroFill,
      checkpointOnly: o.checkpointOnly,
      carveOnly: o.carveOnly,
    });
    return id;
  }

  private recordDetail(): string {
    switch (this.p.fs) {
      case "apfs":
        return pick(this.r, ["Leftover file-system tree node", "Unreferenced inode record", "Space-manager free-queue entry"]);
      case "ntfs":
        return "MFT record marked unused";
      case "exfat":
        return "Directory entry with in-use bit cleared";
      case "ext4":
        return "Inode copy in the journal";
      case "btrfs":
        return "Older tree root generation";
      default:
        return "Deleted record";
    }
  }

  rollHealth(): RecoveryHealth {
    const x = this.r();
    const [a, b] = this.p.odds;
    return x < a ? "intact" : x < a + b ? "partial" : "overwritten";
  }

  folder(parentId: string, name: string, opts: { modified?: string; deletedAt?: string | null; checkpointOnly?: boolean; source?: EntrySource } = {}): string {
    return this.push({
      parentId,
      name,
      kind: "folder",
      modified: opts.modified ?? "2025-01-01T10:00:00Z",
      deletedAt: opts.deletedAt,
      checkpointOnly: opts.checkpointOnly,
      source: opts.source,
      health: "intact",
      phase: opts.deletedAt ? "deleted" : "metadata",
    });
  }

  file(parentId: string | null, name: string, o: FileOpts): string {
    return this.push({ parentId, name, kind: "file", ...o });
  }

  /** A folder of camera files, some deleted. */
  shoot(
    parentId: string,
    o: {
      prefix: string;
      start: number;
      count: number;
      from: string;
      to: string;
      scene: Scene;
      raw?: boolean;
      deleteRate?: number;
      deleteWindow?: [string, string];
      allDeletedAt?: string;
      checkpointOnly?: boolean;
      dims?: { width: number; height: number };
      ext?: string;
    },
  ) {
    const dims = o.dims ?? { width: 7008, height: 4672 };
    for (let i = 0; i < o.count; i++) {
      const n = String(o.start + i).padStart(4, "0");
      const taken = dateBetween(this.r, o.from, o.to);
      const del = o.allDeletedAt ?? (o.deleteRate && chance(this.r, o.deleteRate) && o.deleteWindow ? dateBetween(this.r, ...o.deleteWindow) : null);
      const src: EntrySource | undefined = o.checkpointOnly && del ? { tier: "checkpoint", xid: xidAt(addMinutes(del, -30)) } : undefined;
      const portrait = chance(this.r, 0.18);
      this.file(parentId, `${o.prefix}${n}.${o.ext ?? "JPG"}`, {
        size: between(this.r, 8.2e6, 17.5e6),
        modified: taken,
        deletedAt: del,
        scene: o.scene,
        source: src,
        dimensions: portrait ? { width: dims.height, height: dims.width } : dims,
        checkpointOnly: o.checkpointOnly && !!del,
      });
      if (o.raw) {
        this.file(parentId, `${o.prefix}${n}.ARW`, {
          size: between(this.r, 32e6, 46e6),
          modified: taken,
          deletedAt: del,
          scene: o.scene,
          source: src,
          dimensions: dims,
          checkpointOnly: o.checkpointOnly && !!del,
        });
      }
    }
  }

  /** Raw signature hits from free space (deep scan only). */
  carve(o: { count: number; kinds: Array<{ ext: string; sig: string; size: [number, number]; scene?: Scene; dur?: [number, number] }>; from: string; to: string; lowConfidence?: number }) {
    const counters: Record<string, number> = {};
    for (let i = 0; i < o.count; i++) {
      const k = pick(this.r, o.kinds);
      const cat = categoryOf(`x.${k.ext}`);
      counters[cat] = (counters[cat] ?? 0) + 1;
      const when = dateBetween(this.r, o.from, o.to);
      const offset = this.p.partitionOffset + Math.floor(between(this.r, 0.01, 0.98) * this.p.partitionSize / 4096) * 4096;
      const confidence: CarveConfidence = chance(this.r, o.lowConfidence ?? 0.1) ? "low" : chance(this.r, 0.25) ? "medium" : "high";
      const health: RecoveryHealth = confidence === "low" ? "partial" : confidence === "medium" && chance(this.r, 0.3) ? "partial" : "intact";
      const label = cat === "photo" ? null : `${cat[0]!.toUpperCase()}${cat.slice(1)} ${String(counters[cat]).padStart(4, "0")}`;
      // Carved photos carry EXIF, so name them by capture time like a camera import would.
      const name = label ? `${label}.${k.ext}` : `${when.slice(0, 10)} ${when.slice(11, 19).replace(/:/g, ".")}.${k.ext}`;
      this.push({
        parentId: null,
        name,
        kind: "file",
        size: between(this.r, k.size[0], k.size[1]),
        modified: cat === "photo" || cat === "video" ? when : null,
        created: null,
        deletedAt: when,
        health,
        source: { tier: "carved", signature: k.sig, confidence, offset },
        phase: "carving",
        scene: k.scene,
        dimensions: cat === "photo" ? { width: 6000, height: 4000 } : cat === "video" ? { width: 3840, height: 2160 } : undefined,
        durationSec: k.dur ? Math.round(between(this.r, k.dur[0], k.dur[1])) : undefined,
        meta: { fs: "raw", signature: k.sig, offset },
        carveOnly: true,
      });
    }
  }

  orphan(name: string, files: Array<{ name: string; size: number; scene?: Scene; dims?: { width: number; height: number } }>, when: string) {
    const ino = intBetween(this.r, 20_000, 900_000);
    const dir = this.push({
      parentId: this.lostId,
      name: name || `Folder ${ino}`,
      kind: "folder",
      modified: when,
      deletedAt: when,
      health: "intact",
      phase: "orphans",
      source: { tier: "orphan", detail: `Parent directory ${ino} not found` },
    });
    for (const f of files) {
      this.push({
        parentId: dir,
        name: f.name,
        kind: "file",
        size: f.size,
        modified: addMinutes(when, -intBetween(this.r, 60, 60 * 24 * 6)),
        deletedAt: when,
        phase: "orphans",
        scene: f.scene,
        dimensions: f.dims,
        durationSec: /\.(mp4|mov)$/i.test(f.name) ? intBetween(this.r, 20, 300) : undefined,
        source: { tier: "orphan", detail: `Found in orphaned directory ${ino}` },
      });
    }
  }
}

/* ------------------------------------------------------------------------- */

const MB = 1e6;
const GB = 1e9;

function t7Media(b: Builder) {
  const root = b.rootId;
  const photos = b.folder(root, "Photos", { modified: "2026-11-27T21:04:00Z" });
  const y25 = b.folder(photos, "2025", { modified: "2025-09-30T11:00:00Z" });
  const y26 = b.folder(photos, "2026", { modified: "2026-11-27T21:04:00Z" });
  const iceland = b.folder(y25, "2025-06 Iceland", { modified: "2025-06-24T08:00:00Z" });
  b.shoot(iceland, { prefix: "DSC0", start: 4512, count: 26, from: "2025-06-14T05:00:00Z", to: "2025-06-22T23:00:00Z", scene: "glacier", raw: true, deleteRate: 0.25, deleteWindow: ["2025-07-02T10:00:00Z", "2026-05-01T10:00:00Z"] });
  const dolo = b.folder(y25, "2025-09 Dolomites", { modified: "2025-09-30T11:00:00Z" });
  b.shoot(dolo, { prefix: "DSC0", start: 7020, count: 22, from: "2025-09-18T05:00:00Z", to: "2025-09-24T20:00:00Z", scene: "alpine", deleteRate: 0.2, deleteWindow: ["2025-10-02T10:00:00Z", "2026-08-01T10:00:00Z"] });
  const lisbon = b.folder(y26, "2026-03 Lisbon", { modified: "2026-11-25T19:22:00Z" });
  b.shoot(lisbon, { prefix: "DSC0", start: 1204, count: 30, from: "2026-03-14T06:00:00Z", to: "2026-03-18T21:00:00Z", scene: "coast", deleteRate: 0.3, deleteWindow: ["2026-11-25T19:10:00Z", "2026-11-25T19:22:00Z"], checkpointOnly: true });
  b.shoot(lisbon, { prefix: "DSC0", start: 1290, count: 8, from: "2026-03-16T19:00:00Z", to: "2026-03-17T23:00:00Z", scene: "night" });
  // The whole wedding folder was deleted last week — the classic "help!" scenario.
  const wedding = b.folder(y26, "2026-08 Wedding Sam + Jo", { modified: "2026-08-31T22:00:00Z", deletedAt: "2026-11-27T21:04:00Z" });
  const ceremony = b.folder(wedding, "Ceremony", { modified: "2026-08-30T16:00:00Z", deletedAt: "2026-11-27T21:04:00Z" });
  b.shoot(ceremony, { prefix: "A7M4_", start: 3301, count: 24, from: "2026-08-29T14:00:00Z", to: "2026-08-29T15:30:00Z", scene: "golden", allDeletedAt: "2026-11-27T21:04:00Z" });
  const reception = b.folder(wedding, "Reception", { modified: "2026-08-30T23:00:00Z", deletedAt: "2026-11-27T21:04:00Z" });
  b.shoot(reception, { prefix: "A7M4_", start: 3480, count: 18, from: "2026-08-29T18:00:00Z", to: "2026-08-29T23:30:00Z", scene: "golden", allDeletedAt: "2026-11-27T21:04:00Z" });
  b.file(wedding, "Edit notes.txt", { size: 1_284, modified: "2026-09-02T09:12:00Z", deletedAt: "2026-11-27T21:04:00Z", health: "intact" });
  b.file(wedding, "Highlight film v3.mov", { size: 4.8 * GB, modified: "2026-10-28T17:40:00Z", deletedAt: "2026-11-27T21:04:00Z", health: "partial", scene: "golden", dimensions: { width: 3840, height: 2160 }, durationSec: 246 });
  const exports = b.folder(photos, "Exports", { modified: "2026-10-04T12:00:00Z" });
  for (let i = 1; i <= 10; i++) {
    b.file(exports, `Harbor Studio select ${String(i).padStart(2, "0")}.heic`, { size: between(b.r, 2.1 * MB, 4.6 * MB), modified: dateBetween(b.r, "2026-04-01T10:00:00Z", "2026-10-01T10:00:00Z"), scene: pick(b.r, ["coast", "night", "alpine"] as const), dimensions: { width: 4032, height: 3024 }, deletedAt: chance(b.r, 0.2) ? "2026-10-04T12:00:00Z" : null });
  }

  const video = b.folder(root, "Video", { modified: "2026-10-20T10:00:00Z" });
  const drone = b.folder(video, "Drone", { modified: "2026-07-12T10:00:00Z" });
  for (let i = 0; i < 9; i++) {
    const del = chance(b.r, 0.35) ? dateBetween(b.r, "2026-07-15T10:00:00Z", "2026-11-20T10:00:00Z") : null;
    b.file(drone, `DJI_${String(42 + i * 3).padStart(4, "0")}.MP4`, { size: between(b.r, 0.9 * GB, 3.9 * GB), modified: dateBetween(b.r, "2026-06-20T06:00:00Z", "2026-07-10T20:00:00Z"), deletedAt: del, scene: "aerial", dimensions: { width: 3840, height: 2160 }, durationSec: intBetween(b.r, 38, 412) });
  }
  const interviews = b.folder(video, "Interviews", { modified: "2026-10-20T10:00:00Z" });
  for (let i = 0; i < 5; i++) {
    b.file(interviews, `A001_C00${i + 3}_1020${String.fromCharCode(65 + i)}.mov`, { size: between(b.r, 6 * GB, 19 * GB), modified: dateBetween(b.r, "2026-10-19T09:00:00Z", "2026-10-20T18:00:00Z"), deletedAt: i === 2 ? "2026-11-02T11:00:00Z" : null, health: i === 2 ? "partial" : undefined, scene: "studio", dimensions: { width: 3840, height: 2160 }, durationSec: intBetween(b.r, 600, 2400) });
  }

  const projects = b.folder(root, "Projects", { modified: "2026-11-10T10:00:00Z" });
  const site = b.folder(projects, "harbor-studio-site", { modified: "2026-11-10T10:00:00Z" });
  b.file(site, "README.md", { size: 1_042, modified: "2026-11-08T14:03:00Z" });
  b.file(site, "package.json", { size: 486, modified: "2026-11-08T14:03:00Z" });
  const src = b.folder(site, "src", { modified: "2026-11-10T10:00:00Z" });
  b.file(src, "app.ts", { size: 512, modified: "2026-11-09T10:21:00Z" });
  b.file(src, "Gallery.tsx", { size: 1_380, modified: "2026-11-10T09:58:00Z", deletedAt: "2026-11-29T16:40:00Z", health: "intact" });
  b.file(src, "Lightbox.tsx", { size: 2_211, modified: "2026-11-10T09:58:00Z" });
  b.file(src, "styles.css", { size: 4_870, modified: "2026-11-10T09:58:00Z" });
  const contracts = b.folder(projects, "Client Contracts", { modified: "2026-04-01T10:00:00Z" });
  b.file(contracts, "Contract - Harbor Studio.pdf", { size: 184_320, modified: "2026-02-20T15:10:00Z" });
  b.file(contracts, "Invoice 2026-014.pdf", { size: 92_160, modified: "2026-03-22T10:00:00Z", deletedAt: "2026-09-01T09:00:00Z", health: "intact" });
  b.file(contracts, "Invoice 2026-015.pdf", { size: 94_208, modified: "2026-04-01T10:00:00Z" });
  b.file(contracts, "Model release - Lisbon.pdf", { size: 312_400, modified: "2026-03-15T10:00:00Z", deletedAt: "2026-10-12T09:00:00Z", health: "partial" });

  const docs = b.folder(root, "Documents", { modified: "2026-11-01T10:00:00Z" });
  b.file(docs, "notes.md", { size: 728, modified: "2026-03-10T21:00:00Z" });
  b.file(docs, "Gear inventory.csv", { size: 402, modified: "2026-05-02T10:00:00Z" });
  b.file(docs, "Shot list - Dolomites.docx", { size: 48_211, modified: "2025-09-10T10:00:00Z", deletedAt: "2026-02-01T10:00:00Z" });

  const music = b.folder(root, "Audio", { modified: "2026-06-01T10:00:00Z" });
  b.file(music, "Field recording - Reykjavik harbour.m4a", { size: 18.2 * MB, modified: "2025-06-19T22:00:00Z", durationSec: 612 });
  b.file(music, "Sketch 04 (bounce).wav", { size: 61.4 * MB, modified: "2026-05-30T23:10:00Z", deletedAt: "2026-06-12T10:00:00Z", health: "partial", durationSec: 348 });
  b.file(music, "Interview room tone.wav", { size: 10.6 * MB, modified: "2026-10-20T09:02:00Z", durationSec: 60 });

  const archives = b.folder(root, "Archives", { modified: "2026-10-30T10:00:00Z" });
  b.file(archives, "Iceland selects.zip", { size: 1.42 * GB, modified: "2025-07-02T10:00:00Z" });
  b.file(archives, "Lightroom Catalog 2026-10.lrcat", { size: 812 * MB, modified: "2026-10-30T10:00:00Z", deletedAt: "2026-11-30T08:00:00Z", health: "intact", checkpointOnly: true, source: { tier: "checkpoint", xid: xidAt("2026-11-30T07:00:00Z") } });

  b.orphan("", [
    { name: "DSC00981.JPG", size: 11.2 * MB, scene: "alpine", dims: { width: 7008, height: 4672 } },
    { name: "DSC00982.JPG", size: 10.7 * MB, scene: "alpine", dims: { width: 7008, height: 4672 } },
    { name: "DSC00983.JPG", size: 12.9 * MB, scene: "alpine", dims: { width: 7008, height: 4672 } },
  ], "2025-02-11T10:00:00Z");
  b.orphan("", [{ name: "export-settings.json", size: 1_820 }, { name: "preset-film.xmp", size: 9_410 }], "2025-11-03T10:00:00Z");

  b.carve({
    count: 38,
    from: "2024-05-01T10:00:00Z",
    to: "2026-11-01T10:00:00Z",
    kinds: [
      { ext: "jpg", sig: "JPEG / Exif", size: [4 * MB, 14 * MB], scene: "coast" },
      { ext: "jpg", sig: "JPEG / Exif", size: [4 * MB, 14 * MB], scene: "glacier" },
      { ext: "mp4", sig: "ISO BMFF (mp4)", size: [200 * MB, 2 * GB], scene: "aerial", dur: [20, 200] },
      { ext: "pdf", sig: "PDF 1.7", size: [60_000, 900_000] },
      { ext: "zip", sig: "ZIP", size: [2 * MB, 300 * MB] },
      { ext: "m4a", sig: "ISO BMFF (m4a)", size: [3 * MB, 20 * MB], dur: [60, 600] },
    ],
  });
}

function t7Vault(b: Builder) {
  const root = b.rootId;
  const fin = b.folder(root, "Finance", { modified: "2026-04-10T10:00:00Z" });
  const taxes = b.folder(fin, "Taxes 2025", { modified: "2026-04-10T10:00:00Z" });
  b.file(taxes, "Tax return 2025.pdf", { size: 1.2 * MB, modified: "2026-04-10T10:00:00Z" });
  b.file(taxes, "W-2 2025.pdf", { size: 210_000, modified: "2026-02-01T10:00:00Z", deletedAt: "2026-11-28T10:00:00Z", health: "intact" });
  const statements = b.folder(fin, "Statements", { modified: "2026-11-01T10:00:00Z" });
  for (let m = 1; m <= 11; m++) {
    b.file(statements, `Statement 2026-${String(m).padStart(2, "0")}.pdf`, { size: between(b.r, 80_000, 260_000), modified: `2026-${String(m).padStart(2, "0")}-03T10:00:00Z`, deletedAt: m === 6 || m === 7 ? "2026-09-14T10:00:00Z" : null });
  }
  const id = b.folder(root, "ID", { modified: "2025-08-01T10:00:00Z" });
  b.file(id, "Passport scan.jpg", { size: 3.4 * MB, modified: "2025-08-01T10:00:00Z", scene: "document", dimensions: { width: 3024, height: 4032 } });
  b.file(id, "Drivers licence.jpg", { size: 2.9 * MB, modified: "2025-08-01T10:00:00Z", scene: "document", dimensions: { width: 4032, height: 3024 }, deletedAt: "2026-01-02T10:00:00Z", health: "partial" });
  const personal = b.folder(root, "Personal", { modified: "2026-11-20T10:00:00Z" });
  b.file(personal, "Journal.md", { size: 2_104, modified: "2026-11-20T21:00:00Z" });
  b.file(personal, "recovery-codes.txt", { size: 318, modified: "2025-03-01T10:00:00Z", deletedAt: "2026-11-15T10:00:00Z", health: "intact" });
}

function sdCard(b: Builder) {
  const root = b.rootId;
  // After the in-camera format only an empty skeleton remains.
  const dcim = b.folder(root, "DCIM", { modified: "2026-11-29T09:12:00Z" });
  b.folder(dcim, "100MSDCF", { modified: "2026-11-29T09:12:00Z" });
  const priv = b.folder(root, "PRIVATE", { modified: "2026-11-29T09:12:00Z" });
  b.folder(priv, "M4ROOT", { modified: "2026-11-29T09:12:00Z" });
  // Old directory entries survive in unallocated clusters: names are back, the parent is gone.
  const lost: Array<{ name: string; size: number; scene: Scene; dims: { width: number; height: number } }> = [];
  for (let i = 0; i < 34; i++) lost.push({ name: `DSC0${5100 + i}.JPG`, size: between(b.r, 9 * MB, 15 * MB), scene: "coast", dims: { width: 7008, height: 4672 } });
  b.orphan("100MSDCF (before format)", lost, "2026-11-28T17:40:00Z");
  const lost2: Array<{ name: string; size: number; scene: Scene; dims: { width: number; height: number } }> = [];
  for (let i = 0; i < 4; i++) lost2.push({ name: `C00${12 + i}.MP4`, size: between(b.r, 0.4 * GB, 2.2 * GB), scene: "aerial", dims: { width: 3840, height: 2160 } });
  b.orphan("CLIP (before format)", lost2, "2026-11-28T17:40:00Z");

  b.carve({
    count: 120,
    from: "2026-11-21T07:00:00Z",
    to: "2026-11-28T18:30:00Z",
    lowConfidence: 0.06,
    kinds: [
      { ext: "jpg", sig: "JPEG / Exif", size: [8 * MB, 16 * MB], scene: "coast" },
      { ext: "jpg", sig: "JPEG / Exif", size: [8 * MB, 16 * MB], scene: "night" },
      { ext: "jpg", sig: "JPEG / Exif", size: [8 * MB, 16 * MB], scene: "alpine" },
      { ext: "arw", sig: "TIFF / Sony ARW", size: [32 * MB, 46 * MB], scene: "coast" },
      { ext: "mp4", sig: "ISO BMFF (XAVC S)", size: [300 * MB, 2.4 * GB], scene: "aerial", dur: [12, 240] },
    ],
  });
}

function wdNtfs(b: Builder) {
  const users = b.folder(b.rootId, "Users", { modified: "2026-10-01T10:00:00Z" });
  const alex = b.folder(users, "alex", { modified: "2026-10-01T10:00:00Z" });
  const docs = b.folder(alex, "Documents", { modified: "2026-10-01T10:00:00Z" });
  for (const n of ["Budget 2026.xlsx", "Lease agreement.pdf", "Car insurance.pdf", "Recipes.docx", "Thesis draft v7.docx", "Thesis draft v8.docx"]) {
    b.file(docs, n, { size: between(b.r, 40_000, 3 * MB), modified: dateBetween(b.r, "2025-01-01T10:00:00Z", "2026-09-30T10:00:00Z"), deletedAt: chance(b.r, 0.3) ? dateBetween(b.r, "2026-01-01T10:00:00Z", "2026-11-01T10:00:00Z") : null });
  }
  const pics = b.folder(alex, "Pictures", { modified: "2026-08-01T10:00:00Z" });
  const fam = b.folder(pics, "Family 2025", { modified: "2025-12-30T10:00:00Z" });
  b.shoot(fam, { prefix: "IMG_", start: 2201, count: 28, from: "2025-03-01T10:00:00Z", to: "2025-12-28T10:00:00Z", scene: "golden", deleteRate: 0.3, deleteWindow: ["2026-01-05T10:00:00Z", "2026-10-01T10:00:00Z"], dims: { width: 4032, height: 3024 }, ext: "HEIC" });
  const trip = b.folder(pics, "Road trip", { modified: "2026-07-30T10:00:00Z" });
  b.shoot(trip, { prefix: "IMG_", start: 4410, count: 20, from: "2026-07-10T10:00:00Z", to: "2026-07-24T10:00:00Z", scene: "alpine", deleteRate: 0.15, deleteWindow: ["2026-08-01T10:00:00Z", "2026-11-01T10:00:00Z"], dims: { width: 4032, height: 3024 } });
  const music = b.folder(alex, "Music", { modified: "2024-06-01T10:00:00Z" });
  for (let i = 1; i <= 8; i++) b.file(music, `Track ${String(i).padStart(2, "0")}.mp3`, { size: between(b.r, 4 * MB, 11 * MB), modified: "2024-06-01T10:00:00Z", durationSec: intBetween(b.r, 150, 330), deletedAt: i > 6 ? "2026-03-03T10:00:00Z" : null });
  const bin = b.folder(b.rootId, "$Recycle.Bin", { modified: "2026-11-01T10:00:00Z" });
  const sid = b.folder(bin, "S-1-5-21-3623811015-3361044348-30300820-1013", { modified: "2026-11-01T10:00:00Z" });
  b.file(sid, "$RXK2P1Q.docx", { size: 88_000, modified: "2026-10-20T10:00:00Z", deletedAt: "2026-11-01T10:00:00Z", health: "intact" });
  b.file(sid, "$IXK2P1Q.docx", { size: 544, modified: "2026-11-01T10:00:00Z", deletedAt: "2026-11-01T10:00:00Z", health: "intact" });
  b.carve({
    count: 24,
    from: "2024-01-01T10:00:00Z",
    to: "2026-10-01T10:00:00Z",
    kinds: [
      { ext: "jpg", sig: "JPEG / JFIF", size: [1 * MB, 6 * MB], scene: "golden" },
      { ext: "docx", sig: "ZIP / OOXML", size: [30_000, 900_000] },
      { ext: "pdf", sig: "PDF 1.6", size: [60_000, 2 * MB] },
      { ext: "mp3", sig: "MPEG audio / ID3", size: [3 * MB, 10 * MB], dur: [120, 320] },
    ],
  });
}

function wdExt4(b: Builder) {
  const home = b.folder(b.rootId, "home", { modified: "2026-11-01T10:00:00Z" });
  const alex = b.folder(home, "alex", { modified: "2026-11-01T10:00:00Z" });
  const dev = b.folder(alex, "dev", { modified: "2026-11-01T10:00:00Z" });
  const nx = b.folder(dev, "nxsb-reader", { modified: "2026-11-01T10:00:00Z" });
  b.file(nx, "Cargo.toml", { size: 96, modified: "2026-10-28T10:00:00Z" });
  const src = b.folder(nx, "src", { modified: "2026-11-01T10:00:00Z" });
  b.file(src, "main.rs", { size: 1_084, modified: "2026-11-01T10:00:00Z", deletedAt: "2026-11-21T10:00:00Z", health: "intact" });
  b.file(src, "omap.rs", { size: 6_310, modified: "2026-11-01T10:00:00Z", deletedAt: "2026-11-21T10:00:00Z", health: "partial" });
  b.file(src, "btree.rs", { size: 9_120, modified: "2026-11-01T10:00:00Z" });
  const notes = b.folder(alex, "notes", { modified: "2026-11-01T10:00:00Z" });
  for (const n of ["homelab.md", "backup-plan.md", "reading-list.md", "todo.txt"]) {
    b.file(notes, n, { size: between(b.r, 400, 8_000), modified: dateBetween(b.r, "2026-01-01T10:00:00Z", "2026-11-01T10:00:00Z"), deletedAt: chance(b.r, 0.4) ? "2026-11-18T10:00:00Z" : null });
  }
  const db = b.folder(alex, ".local/share/app", { modified: "2026-09-01T10:00:00Z" });
  b.file(db, "history.sqlite", { size: 18 * MB, modified: "2026-09-01T10:00:00Z", deletedAt: "2026-10-01T10:00:00Z", health: "overwritten" });
}

function wdBtrfs(b: Builder) {
  const snaps = b.folder(b.rootId, "@snapshots", { modified: "2026-11-30T03:00:00Z" });
  for (const d of ["2026-11-01", "2026-11-15", "2026-11-30"]) {
    const s = b.folder(snaps, `@home-${d}`, { modified: `${d}T03:00:00Z` });
    const docs = b.folder(s, "Documents", { modified: `${d}T03:00:00Z` });
    for (const n of ["homelab.md", "backup-plan.md", "budget.csv", "Thesis draft v8.docx"]) b.file(docs, n, { size: between(b.r, 400, 120_000), modified: `${d}T02:00:00Z` });
  }
  const home = b.folder(b.rootId, "@home", { modified: "2026-12-01T10:00:00Z" });
  const docs = b.folder(home, "Documents", { modified: "2026-12-01T10:00:00Z" });
  b.file(docs, "homelab.md", { size: 3_200, modified: "2026-12-01T10:00:00Z" });
  b.file(docs, "budget.csv", { size: 4_120, modified: "2026-11-29T10:00:00Z", deletedAt: "2026-12-01T09:00:00Z", health: "intact" });
}

function internalData(b: Builder) {
  const users = b.folder(b.rootId, "Users", { modified: "2026-12-02T10:00:00Z" });
  const alex = b.folder(users, "alex", { modified: "2026-12-02T10:00:00Z" });
  const desk = b.folder(alex, "Desktop", { modified: "2026-12-02T10:00:00Z" });
  b.file(desk, "Screenshot 2026-12-01 at 10.14.22.png", { size: 2.1 * MB, modified: "2026-12-01T15:14:22Z", scene: "night", dimensions: { width: 3456, height: 2234 } });
  // Deleted after the Nov 30 snapshot: held intact by the snapshot.
  b.file(desk, "Quarterly plan.pdf", { size: 420_000, modified: "2026-11-28T10:00:00Z", deletedAt: "2026-12-01T17:00:00Z", health: "intact", source: { tier: "snapshot", xid: xidAt("2026-11-30T21:44:06Z"), name: "com.apple.TimeMachine.2026-11-30-214406.local" } });
  b.file(desk, "notes.md", { size: 1_420, modified: "2026-11-29T10:00:00Z", deletedAt: "2026-12-02T09:00:00Z", health: "intact", source: { tier: "snapshot", xid: xidAt("2026-11-30T21:44:06Z"), name: "com.apple.TimeMachine.2026-11-30-214406.local" } });
  const docs = b.folder(alex, "Documents", { modified: "2026-11-20T10:00:00Z" });
  for (const n of ["Offer letter.pdf", "Resume 2026.pdf", "Moving checklist.md", "Apartment photos.zip"]) {
    b.file(docs, n, { size: between(b.r, 30_000, 80 * MB), modified: dateBetween(b.r, "2026-01-01T10:00:00Z", "2026-11-01T10:00:00Z") });
  }
  // Deleted weeks ago, before any snapshot: TRIM has already zeroed them.
  for (const n of ["Old resume.pdf", "Tax notes.md", "Flat viewing.mov"]) {
    b.file(docs, n, { size: between(b.r, 30_000, 900 * MB), modified: "2026-05-01T10:00:00Z", deletedAt: dateBetween(b.r, "2026-09-01T10:00:00Z", "2026-11-10T10:00:00Z"), health: "overwritten", scene: "studio", durationSec: 94, dimensions: { width: 1920, height: 1080 } });
  }
  const pics = b.folder(alex, "Pictures", { modified: "2026-11-01T10:00:00Z" });
  b.shoot(pics, { prefix: "IMG_", start: 8801, count: 16, from: "2026-06-01T10:00:00Z", to: "2026-11-01T10:00:00Z", scene: "coast", deleteRate: 0.4, deleteWindow: ["2026-11-01T10:00:00Z", "2026-11-20T10:00:00Z"], dims: { width: 4032, height: 3024 }, ext: "HEIC" });
  b.carve({
    count: 6,
    from: "2026-11-25T10:00:00Z",
    to: "2026-12-02T10:00:00Z",
    lowConfidence: 0.5,
    kinds: [
      { ext: "jpg", sig: "JPEG / JFIF", size: [200_000, 2 * MB], scene: "night" },
      { ext: "pdf", sig: "PDF 1.7", size: [40_000, 300_000] },
    ],
  });
}

function imageData(b: Builder) {
  const users = b.folder(b.rootId, "Users", { modified: "2024-10-02T10:00:00Z" });
  const sam = b.folder(users, "sam", { modified: "2024-10-02T10:00:00Z" });
  const pics = b.folder(sam, "Pictures", { modified: "2024-10-02T10:00:00Z" });
  b.shoot(pics, { prefix: "IMG_", start: 1001, count: 30, from: "2024-02-01T10:00:00Z", to: "2024-09-01T10:00:00Z", scene: "alpine", deleteRate: 0.5, deleteWindow: ["2024-09-10T10:00:00Z", "2024-10-01T10:00:00Z"], dims: { width: 4032, height: 3024 } });
  const docs = b.folder(sam, "Documents", { modified: "2024-10-02T10:00:00Z" });
  for (const n of ["Thesis final.pdf", "Thesis final.docx", "Lab results.xlsx", "README.md"]) b.file(docs, n, { size: between(b.r, 40_000, 4 * MB), modified: "2024-08-01T10:00:00Z", deletedAt: chance(b.r, 0.5) ? "2024-09-20T10:00:00Z" : null });
}

function opticalUdf(b: Builder) {
  const rtav = b.folder(b.rootId, "DVD_RTAV", { modified: "2025-08-19T18:42:00Z" });
  b.file(rtav, "VR_MANGR.IFO", { size: 65_536, modified: "2025-08-19T18:42:00Z" });
  b.file(rtav, "VR_MANGR.BUP", { size: 65_536, modified: "2025-08-19T18:42:00Z" });
  b.file(rtav, "VR_MOVIE.VRO", {
    size: 1_940 * MB,
    modified: "2025-08-19T18:40:00Z",
    scene: "golden",
    dimensions: { width: 720, height: 480 },
    durationSec: 2140,
  });
  b.file(rtav, "Summer_Lake_2007.mpg", {
    size: 620 * MB,
    modified: "2025-07-04T14:15:00Z",
    deletedAt: "2025-08-19T18:30:00Z",
    health: "intact",
    scene: "coast",
    dimensions: { width: 720, height: 480 },
    durationSec: 685,
  });
  const dcim = b.folder(b.rootId, "DCIM", { modified: "2025-08-19T18:42:00Z" });
  const canon = b.folder(dcim, "100CANON", { modified: "2025-07-04T14:18:00Z" });
  b.shoot(canon, {
    prefix: "IMG_",
    start: 101,
    count: 14,
    from: "2025-07-02T09:00:00Z",
    to: "2025-07-04T14:10:00Z",
    scene: "golden",
    deleteRate: 0.35,
    deleteWindow: ["2025-08-19T18:20:00Z", "2025-08-19T18:35:00Z"],
    dims: { width: 3264, height: 2448 },
  });
  b.carve({
    count: 10,
    from: "2025-07-01T10:00:00Z",
    to: "2025-08-19T18:00:00Z",
    kinds: [
      { ext: "mpg", sig: "MPEG-2 Program Stream", size: [80 * MB, 420 * MB], scene: "golden", dur: [90, 480] },
      { ext: "jpg", sig: "JPEG / Exif", size: [1.8 * MB, 4.5 * MB], scene: "coast" },
    ],
  });
}

/* ------------------------------------------------------------------------- */

const PROFILES: Record<
  string,
  {
    profile: Omit<Profile, "partitionOffset" | "partitionSize">;
    build: (b: Builder) => void;
    checkpoints?: Array<{ at: string; kind?: CheckpointInfo["kind"]; name?: string; historyId?: string }>;
  }
> = {
  "t7-media": {
    profile: { fs: "apfs", odds: [0.72, 0.18], zeroFill: false },
    build: t7Media,
    checkpoints: [
      { at: "2026-12-02T17:58:00Z" },
      { at: "2026-12-01T20:12:00Z" },
      { at: "2026-11-30T07:00:00Z" },
      { at: "2026-11-28T11:31:00Z" },
      { at: "2026-11-27T20:58:00Z" },
      { at: "2026-11-25T19:05:00Z" },
      { at: "2026-11-24T08:40:00Z" },
      { at: "2026-11-20T22:15:00Z" },
    ],
  },
  "t7-vault": {
    profile: { fs: "apfs", odds: [0.8, 0.15], zeroFill: false },
    build: t7Vault,
    checkpoints: [{ at: "2026-12-02T17:58:00Z" }, { at: "2026-11-29T10:00:00Z" }, { at: "2026-11-21T10:00:00Z" }],
  },
  "sd-card": { profile: { fs: "exfat", odds: [0.82, 0.12], zeroFill: false }, build: sdCard },
  "wd-ntfs": { profile: { fs: "ntfs", odds: [0.6, 0.25], zeroFill: false }, build: wdNtfs },
  "wd-ext4": { profile: { fs: "ext4", odds: [0.45, 0.3], zeroFill: false }, build: wdExt4 },
  "wd-btrfs": { profile: { fs: "btrfs", odds: [0.7, 0.2], zeroFill: false }, build: wdBtrfs },
  "int-data": {
    profile: { fs: "apfs", odds: [0.04, 0.08], zeroFill: true },
    build: internalData,
    checkpoints: [
      { at: "2026-12-02T17:59:30Z" },
      { at: "2026-12-02T17:52:10Z" },
      { at: "2026-12-02T17:41:44Z" },
      { at: "2026-11-30T21:44:06Z", kind: "snapshot", name: "com.apple.TimeMachine.2026-11-30-214406.local" },
      { at: "2026-11-29T21:40:51Z", kind: "snapshot", name: "com.apple.TimeMachine.2026-11-29-214051.local" },
    ],
  },
  "int-system": { profile: { fs: "apfs", odds: [0, 0], zeroFill: true }, build: () => undefined },
  "img-data": {
    profile: { fs: "apfs", odds: [0.55, 0.25], zeroFill: false },
    build: imageData,
    checkpoints: [{ at: "2024-10-02T10:00:00Z" }, { at: "2024-09-28T10:00:00Z" }],
  },
  "opt-udf": {
    profile: { fs: "udf", odds: [0.85, 0.12], zeroFill: false },
    build: opticalUdf,
    checkpoints: [
      { at: "2025-08-19T18:42:00Z", kind: "checkpoint", name: "VAT #2", historyId: "vat:2" },
      { at: "2025-07-04T14:20:00Z", kind: "session", name: "Session 1", historyId: "session:1" },
      { at: "", kind: "tree", name: "ISO 9660 (bridge)", historyId: "tree:iso9660" },
    ],
  },
};

const cache = new Map<string, Dataset>();

export function datasetFor(partitionId: string, offset: number, size: number): Dataset {
  const hit = cache.get(partitionId);
  if (hit) return hit;
  const def = PROFILES[partitionId];
  if (!def) throw new Error(`No mock dataset for ${partitionId}`);
  const b = new Builder(partitionId, { ...def.profile, partitionOffset: offset, partitionSize: size });
  def.build(b);

  // A folder exists from the moment its oldest descendant does (children are always pushed after parents).
  const byId = new Map(b.entries.map((e) => [e.id, e]));
  for (let i = b.entries.length - 1; i >= 0; i--) {
    const e = b.entries[i]!;
    const parent = e.parentId ? byId.get(e.parentId) : undefined;
    if (parent) parent.createdXid = Math.min(parent.createdXid, e.createdXid);
  }

  const files = b.entries.filter((e) => e.kind === "file");
  const checkpoints: CheckpointInfo[] = (def.checkpoints ?? []).map((c, idx) => {
    const dated = !!c.at && !Number.isNaN(Date.parse(c.at));
    const xid = dated ? xidAt(c.at) : X0 - 10 - idx;
    const visible =
      c.kind === "tree"
        ? files.filter((f) => !f.carveOnly && f.source.tier !== "orphan" && !f.deleted)
        : files.filter((f) => !f.carveOnly && f.source.tier !== "orphan" && f.createdXid <= xid && (f.deletedXid === null || f.deletedXid > xid));
    return {
      xid,
      timestamp: c.at,
      kind: c.kind ?? "checkpoint",
      name: c.name,
      historyId: c.historyId,
      fileCount: visible.length,
      recoverableCount: visible.filter((f) => f.deletedXid !== null).length,
      valid: true,
    };
  });
  // Deleted APFS files that fall inside the checkpoint window are found by walking older checkpoints.
  if (checkpoints.length && def.profile.fs === "apfs") {
    const oldest = Math.min(...checkpoints.map((c) => c.xid));
    for (const e of b.entries) {
      if (e.deletedXid !== null && e.deletedXid > oldest && e.source.tier === "deletedRecord") {
        const before = checkpoints.filter((c) => c.xid < e.deletedXid!).sort((a, z) => z.xid - a.xid)[0];
        if (before) {
          e.source = before.kind === "snapshot" ? { tier: "snapshot", xid: before.xid, name: before.name ?? "snapshot" } : { tier: "checkpoint", xid: before.xid };
          e.phase = "checkpoints";
          if (before.kind === "snapshot") e.health = "intact";
        }
      }
      if (e.source.tier === "checkpoint" || e.source.tier === "snapshot") e.phase = "checkpoints";
    }
  }
  const ds: Dataset = { partitionId, fs: def.profile.fs, entries: b.entries, checkpoints, rootId: b.rootId, lostId: b.lostId };
  cache.set(partitionId, ds);
  return ds;
}

/** Entries as seen from a given checkpoint (null = merged latest view). */
export function viewAt(ds: Dataset, xid: number | null, deep: boolean): MockEntry[] {
  if (xid === null) {
    return ds.entries.filter((e) => (deep || !e.carveOnly) && (e.id !== ds.lostId || ds.entries.some((c) => c.parentId === ds.lostId)));
  }
  const cp = ds.checkpoints.find((c) => c.xid === xid);
  if (cp?.kind === "tree") {
    return ds.entries.filter((e) => !e.carveOnly && e.source.tier !== "orphan" && e.id !== ds.lostId && (e.parentId === null || !e.deleted));
  }
  return ds.entries
    .filter((e) => {
      if (e.carveOnly) return deep;
      if (e.source.tier === "orphan" || e.id === ds.lostId) return false;
      if (e.parentId === null) return true;
      return e.createdXid <= xid && (e.deletedXid === null || e.deletedXid > xid);
    })
    .map((e) => (e.deletedXid !== null && !e.carveOnly && e.parentId !== null ? { ...e, source: { tier: "checkpoint", xid } as EntrySource } : e));
}
