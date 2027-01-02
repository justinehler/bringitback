import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { applyLanguagePref } from "@/i18n";
import {
  ENCRYPTION_LABEL,
  FS_LABEL,
  encryptionLabel,
  extOf,
  formatBytes,
  formatClock,
  formatCount,
  formatDate,
  formatDateTime,
  formatDuration,
  formatRate,
  formatRelativeTime,
  getNameCollator,
  hex,
  isolateLtr,
} from "./format";

describe("formatBytes and formatRate", () => {
  it("formats zero, bytes, SI decimal units up through PB, and respects digit precision", () => {
    assert.equal(formatBytes(0), "0 B");
    assert.equal(formatBytes(1), "1 B");
    assert.equal(formatBytes(999), "999 B");
    assert.equal(formatBytes(1_000), "1.0 KB");
    assert.equal(formatBytes(1_500), "1.5 KB");
    assert.equal(formatBytes(99_900), "99.9 KB");
    assert.equal(formatBytes(100_000), "100 KB");
    assert.equal(formatBytes(999_499), "999 KB");
    assert.equal(formatBytes(1_000_000), "1.0 MB");
    assert.equal(formatBytes(2_500_000, 2), "2.50 MB");
    assert.equal(formatBytes(1_500, 0), "2 KB");
    assert.equal(formatBytes(1_000_000_000), "1.0 GB");
    assert.equal(formatBytes(2_000_398_934_016), "2.0 TB");
    assert.equal(formatBytes(1_000_000_000_000_000), "1.0 PB");
    // Huge multi-PB sizes stay cleanly in PB without running past the UNITS table.
    assert.equal(formatBytes(4_500_000_000_000_000_000), "4,500 PB");
  });

  it("promotes values that round up to 1000 into the next unit instead of emitting '1,000 KB'", () => {
    assert.equal(formatBytes(999.6), "1.0 KB");
    assert.equal(formatBytes(999_500), "1.0 MB");
    assert.equal(formatBytes(999_999), "1.0 MB");
    assert.equal(formatBytes(999_500_000), "1.0 GB");
    assert.equal(formatBytes(999_500_000_000), "1.0 TB");
    assert.equal(formatBytes(999_500_000_000_000), "1.0 PB");
  });

  it("handles negative, NaN, and infinite byte counts and rates cleanly without '—/s'", () => {
    for (const bad of [-1, -0.001, -Infinity, Infinity, Number.NaN]) {
      assert.equal(formatBytes(bad), "—");
      assert.equal(formatRate(bad), "—");
    }
    // Negative zero is numerically 0 and non-negative.
    assert.equal(formatBytes(-0), "0 B");
    assert.equal(formatRate(0), "0 B/s");
    assert.equal(formatRate(940_000_000), "940 MB/s");
    assert.equal(formatRate(2_800_000_000), "2.8 GB/s");
  });
});

describe("formatDuration and formatClock", () => {
  it("formats durations across null, non-finite, negative, seconds, minutes, and hours boundaries", () => {
    assert.equal(formatDuration(null), "—");
    assert.equal(formatDuration(Number.NaN), "—");
    assert.equal(formatDuration(Infinity), "—");
    assert.equal(formatDuration(-Infinity), "—");
    assert.equal(formatDuration(-10), "0s");
    assert.equal(formatDuration(0), "0s");
    assert.equal(formatDuration(59.4), "59s");
    // Rounding up from 59.6 crosses cleanly into 1m 00s rather than 60s.
    assert.equal(formatDuration(59.6), "1m 00s");
    assert.equal(formatDuration(60), "1m 00s");
    assert.equal(formatDuration(65), "1m 05s");
    assert.equal(formatDuration(3599), "59m 59s");
    assert.equal(formatDuration(3599.6), "1h 00m");
    assert.equal(formatDuration(3660), "1h 01m");
    assert.equal(formatDuration(90_000), "25h 00m");
  });

  it("formats media clocks safely including zero, negative clamping, hours, and non-finite guards", () => {
    assert.equal(formatClock(0), "0:00");
    assert.equal(formatClock(-3), "0:00");
    assert.equal(formatClock(5.9), "0:05");
    assert.equal(formatClock(65), "1:05");
    assert.equal(formatClock(3599), "59:59");
    assert.equal(formatClock(3600), "1:00:00");
    assert.equal(formatClock(3661.8), "1:01:01");
    assert.equal(formatClock(Number.NaN), "—");
    assert.equal(formatClock(Infinity), "—");
    assert.equal(formatClock(-Infinity), "—");
  });
});

describe("date, time, count, hex, extension, and label formatters", () => {
  it("formats dates and datetimes safely on valid, null, empty, and malformed inputs", () => {
    assert.equal(formatDate(null), "—");
    assert.equal(formatDate(""), "—");
    assert.equal(formatDate("not-a-date"), "—");
    assert.equal(formatDateTime(null), "—");
    assert.equal(formatDateTime(""), "—");
    assert.equal(formatDateTime("garbage"), "—");

    // Mid-day UTC avoids day-rollover differences across timezones.
    const iso = "2025-06-15T12:00:00Z";
    const d = formatDate(iso);
    const dt = formatDateTime(iso);
    assert.ok(d.includes("2025") && d.includes("15"), `unexpected date: ${d}`);
    assert.ok(dt.includes("2025") && dt.includes("15") && dt.includes(":"), `unexpected datetime: ${dt}`);
  });

  it("formats relative times across seconds, minutes, hours, days, older dates, future dates, and invalid strings", () => {
    const prevNow = Date.now;
    const fixedNow = Date.UTC(2026, 5, 15, 12, 0, 0);
    Date.now = () => fixedNow;
    try {
      assert.equal(formatRelativeTime("invalid-iso"), "");
      const justNow = formatRelativeTime(new Date(fixedNow - 10_000).toISOString());
      const future = formatRelativeTime(new Date(fixedNow + 60_000).toISOString());
      assert.equal(future, justNow);
      const minsAgo = formatRelativeTime(new Date(fixedNow - 5 * 60_000).toISOString());
      assert.ok(minsAgo.includes("5"), `expected minutes: ${minsAgo}`);
      const hrsAgo = formatRelativeTime(new Date(fixedNow - 3 * 3600_000).toISOString());
      assert.ok(hrsAgo.includes("3"), `expected hours: ${hrsAgo}`);
      const daysAgo = formatRelativeTime(new Date(fixedNow - 4 * 86_400_000).toISOString());
      assert.ok(daysAgo.includes("4"), `expected days: ${daysAgo}`);
      const oldDate = formatRelativeTime(new Date(fixedNow - 14 * 86_400_000).toISOString());
      assert.equal(oldDate, formatDate(new Date(fixedNow - 14 * 86_400_000).toISOString()));
    } finally {
      Date.now = prevNow;
    }
  });

  it("formats counts, hex offsets, extensions, and filesystem/encryption labels", () => {
    assert.equal(formatCount(0), "0");
    assert.equal(formatCount(1_234_567), "1,234,567");

    assert.equal(hex(0), "0x0");
    assert.equal(hex(255), "0xFF");
    assert.equal(hex(10, 4), "0x000A");
    assert.equal(hex(0xdeadbeef, 8), "0xDEADBEEF");

    assert.equal(extOf("photo.JPG"), "jpg");
    assert.equal(extOf("archive.tar.gz"), "gz");
    assert.equal(extOf(".gitignore"), "");
    assert.equal(extOf("README"), "");
    assert.equal(extOf("trailing."), "");

    assert.equal(FS_LABEL.apfs, "APFS");
    assert.equal(FS_LABEL.bcachefs, "bcachefs");
    assert.equal(ENCRYPTION_LABEL.filevault, "FileVault");
    assert.equal(ENCRYPTION_LABEL.wdBridge, "WD Bridge");
    assert.equal(encryptionLabel({ kind: "luks", scheme: "LUKS2" }), "LUKS2");
    assert.equal(encryptionLabel({ kind: "luks" }), "LUKS");
    assert.equal(encryptionLabel({ kind: "customCipher" }), "customCipher");
  });
});

describe("locale switching and BiDi isolation", () => {
  it("rebuilds cached Intl formatters and collator when the active locale changes", async () => {
    try {
      await applyLanguagePref("de");
      // German uses decimal comma and dot thousands separator.
      assert.equal(formatBytes(1_500), "1,5 KB");
      assert.equal(formatCount(1_000), "1.000");

      await applyLanguagePref("en");
      assert.equal(formatBytes(1_500), "1.5 KB");
      assert.equal(formatCount(1_000), "1,000");

      const col = getNameCollator();
      assert.ok(col.compare("file2.jpg", "file10.jpg") < 0, "natural numeric ordering");
      assert.equal(col.compare("Photo.JPG", "photo.jpg"), 0, "case-insensitive base ordering");
    } finally {
      await applyLanguagePref("en");
    }
  });

  it("handles isolateLtr nesting, empty strings, and idempotency safely", () => {
    assert.equal(isolateLtr(""), "");
    assert.equal(isolateLtr("512 KB/s"), "\u2066512 KB/s\u2069");
    assert.equal(isolateLtr(isolateLtr("512 KB/s")), "\u2066512 KB/s\u2069");
    // Already containing an inner nested isolate inside a single outer pair stays idempotent.
    const nested = "\u2066a \u2066b\u2069 c\u2069";
    assert.equal(isolateLtr(nested), nested);
    // Two separate sequential isolates are wrapped in a fresh outer LRI..PDI pair.
    const pair = "\u2066a\u2069 - \u2066b\u2069";
    assert.equal(isolateLtr(pair), `\u2066${pair}\u2069`);
  });
});
