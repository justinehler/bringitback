import { currentLocale, onLocaleChange } from "@/i18n";

const UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];
const LRI = "\u2066";
const PDI = "\u2069";

let cachedLocale = "";
let numFmt = new Intl.NumberFormat("en");
const fixedNumFmts = new Map<number, Intl.NumberFormat>();
let dateFmt = new Intl.DateTimeFormat("en", { year: "numeric", month: "short", day: "numeric" });
let dateTimeFmt = new Intl.DateTimeFormat("en", {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
});
let nameCollator = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
let relTimeFmt = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

function ensureFormatters(): string {
  const loc = currentLocale();
  if (loc !== cachedLocale) {
    cachedLocale = loc;
    numFmt = new Intl.NumberFormat(loc);
    fixedNumFmts.clear();
    dateFmt = new Intl.DateTimeFormat(loc, { year: "numeric", month: "short", day: "numeric" });
    dateTimeFmt = new Intl.DateTimeFormat(loc, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    });
    nameCollator = new Intl.Collator(loc, { numeric: true, sensitivity: "base" });
    relTimeFmt = new Intl.RelativeTimeFormat(loc, { numeric: "auto" });
  }
  return loc;
}

onLocaleChange(() => {
  cachedLocale = "";
  ensureFormatters();
});

export function getNameCollator(): Intl.Collator {
  ensureFormatters();
  return nameCollator;
}

/** Decimal (SI) sizes, matching what Finder, Explorer and drive labels show. */
export function formatBytes(bytes: number, digits = 1): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  const loc = ensureFormatters();
  const rounded = Math.round(bytes) || 0;
  if (rounded < 1000) return `${numFmt.format(rounded)} B`;
  let v = bytes;
  let u = 0;
  while (v >= 1000 && u < UNITS.length - 1) {
    v /= 1000;
    u++;
  }
  let d = v >= 100 ? 0 : digits;
  if (u < UNITS.length - 1 && Number(v.toFixed(d)) >= 1000) {
    v /= 1000;
    u++;
    d = v >= 100 ? 0 : digits;
  }
  let fmt = fixedNumFmts.get(d);
  if (!fmt) {
    fmt = new Intl.NumberFormat(loc, {
      minimumFractionDigits: d,
      maximumFractionDigits: d,
    });
    fixedNumFmts.set(d, fmt);
  }
  return `${fmt.format(v)} ${UNITS[u]}`;
}

export function formatRate(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec < 0) return "—";
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatCount(n: number): string {
  ensureFormatters();
  return numFmt.format(n);
}

export function formatDuration(sec: number | null): string {
  if (sec === null || !Number.isFinite(sec)) return "—";
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, "0")}m`;
}

export function formatClock(sec: number): string {
  if (!Number.isFinite(sec)) return "—";
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  const mm = String(m % 60).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${m}:${ss}`;
}

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  ensureFormatters();
  return dateFmt.format(d);
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  ensureFormatters();
  return dateTimeFmt.format(d);
}

export function formatRelativeTime(iso: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  ensureFormatters();
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return relTimeFmt.format(0, "second");
  if (s < 3600) return relTimeFmt.format(-Math.floor(s / 60), "minute");
  if (s < 86_400) return relTimeFmt.format(-Math.floor(s / 3600), "hour");
  const d = Math.floor(s / 86_400);
  if (d < 7) return relTimeFmt.format(-d, "day");
  return dateFmt.format(new Date(t));
}

export function hex(n: number, width = 0): string {
  return `0x${n.toString(16).toUpperCase().padStart(width, "0")}`;
}

/**
 * Wraps an inherently LTR token (byte size, transfer rate, duration, hex offset)
 * in Unicode Left-to-Right Isolate (LRI..PDI) so it renders cleanly inside RTL
 * translated strings. Idempotent if `value` is already wrapped in a single outer
 * LRI..PDI pair.
 */
export function isolateLtr(value: string): string {
  if (!value) return value;
  if (value.startsWith(LRI) && value.endsWith(PDI)) {
    let depth = 0;
    let outerClosedEarly = false;
    for (let i = 0; i < value.length; i++) {
      const ch = value[i];
      if (ch === "\u2066" || ch === "\u2067" || ch === "\u2068") depth++;
      else if (ch === "\u2069") {
        depth--;
        if (depth === 0 && i < value.length - 1) {
          outerClosedEarly = true;
          break;
        }
      }
    }
    if (!outerClosedEarly && depth === 0) return value;
  }
  return `${LRI}${value}${PDI}`;
}

export function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i + 1).toLowerCase() : "";
}

export const FS_LABEL: Record<string, string> = {
  apfs: "APFS",
  hfsplus: "HFS+",
  hfs: "HFS",
  ntfs: "NTFS",
  exfat: "exFAT",
  fat32: "FAT32",
  ext4: "ext4",
  btrfs: "Btrfs",
  xfs: "XFS",
  zfs: "ZFS",
  refs: "ReFS",
  f2fs: "F2FS",
  bcachefs: "bcachefs",
  reiserfs: "ReiserFS",
  jfs: "JFS",
  udf: "UDF",
  iso9660: "ISO 9660",
  audiocd: "Audio CD",
  ufs: "UFS",
  unknown: "Unknown",
};

/** Product names of encryption schemes (not translated). */
export const ENCRYPTION_LABEL: Record<string, string> = {
  filevault: "FileVault",
  bitlocker: "BitLocker",
  luks: "LUKS",
  veracrypt: "VeraCrypt",
  zfs: "ZFS Native",
  bcachefs: "bcachefs",
  coreStorage: "CoreStorage",
  wdBridge: "WD Bridge",
};

/** The container's own name when the header gives one, else the scheme's product name. */
export function encryptionLabel(enc: { kind: string; scheme?: string }): string {
  return enc.scheme ?? ENCRYPTION_LABEL[enc.kind] ?? enc.kind;
}
