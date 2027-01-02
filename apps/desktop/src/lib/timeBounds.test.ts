import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DAY_MS,
  TIMELINE_MIN_MS,
  addUnit,
  cutoffFor,
  floorUnit,
  parseDateBound,
  timelineBucketStarts,
  timelineUnitFor,
} from "./timeBounds";

describe("parseDateBound", () => {
  it("parses date-only bounds to exact local day start and end", () => {
    const start = parseDateBound("2024-05-01", false);
    const end = parseDateBound("2024-05-01", true);
    assert.equal(start, new Date(2024, 4, 1).getTime());
    assert.equal(end, new Date(2024, 4, 2).getTime() - 1);
    assert.ok(start !== null && end !== null && end > start);

    // Leap day 2024-02-29 is valid.
    assert.equal(parseDateBound("2024-02-29", false), new Date(2024, 1, 29).getTime());
  });

  it("rejects null, empty, malformed, and impossible calendar dates", () => {
    assert.equal(parseDateBound(null, false), null);
    assert.equal(parseDateBound("", false), null);
    assert.equal(parseDateBound("not-a-date", false), null);
    // Impossible calendar dates must not silently roll over to March / next year.
    assert.equal(parseDateBound("2024-02-31", false), null);
    assert.equal(parseDateBound("2023-02-29", true), null);
    assert.equal(parseDateBound("2024-13-01", false), null);
    assert.equal(parseDateBound("2024-00-10", false), null);
    assert.equal(parseDateBound("2024-04-31", true), null);
  });

  it("preserves full ISO timestamps verbatim regardless of end flag", () => {
    const iso = "2025-03-14T15:09:26.000Z";
    assert.equal(parseDateBound(iso, false), Date.parse(iso));
    assert.equal(parseDateBound(iso, true), Date.parse(iso));
  });
});

describe("cutoffFor", () => {
  it("computes exact millisecond windows relative to nowMs", () => {
    const now = Date.UTC(2026, 6, 1, 12, 0, 0);
    assert.equal(cutoffFor("all", now), 0);
    assert.equal(cutoffFor("24h", now), now - DAY_MS);
    assert.equal(cutoffFor("7d", now), now - 7 * DAY_MS);
    assert.equal(cutoffFor("30d", now), now - 30 * DAY_MS);
    assert.equal(cutoffFor("1y", now), now - 365 * DAY_MS);
    assert.equal(TIMELINE_MIN_MS, Date.UTC(1980, 0, 1));
  });
});

describe("floorUnit and addUnit", () => {
  it("aligns local day, Monday-start week (including Sunday rollover), month, and year boundaries", () => {
    // Wednesday 2026-06-17 15:30 local
    const wed = new Date(2026, 5, 17, 15, 30, 45).getTime();
    assert.equal(floorUnit(wed, "day"), new Date(2026, 5, 17).getTime());
    assert.equal(floorUnit(wed, "week"), new Date(2026, 5, 15).getTime()); // Monday 2026-06-15
    assert.equal(floorUnit(wed, "month"), new Date(2026, 5, 1).getTime());
    assert.equal(floorUnit(wed, "year"), new Date(2026, 0, 1).getTime());

    // Sunday 2026-06-21 must floor back 6 days to Monday 2026-06-15 (not next week!).
    const sun = new Date(2026, 5, 21, 23, 59, 59).getTime();
    assert.equal(new Date(sun).getDay(), 0);
    assert.equal(floorUnit(sun, "week"), new Date(2026, 5, 15).getTime());

    // Monday 2026-06-15 stays on itself.
    const mon = new Date(2026, 5, 15, 0, 0, 0).getTime();
    assert.equal(new Date(mon).getDay(), 1);
    assert.equal(floorUnit(mon, "week"), mon);

    // addUnit advances cleanly across month-end, leap year, and year-end.
    assert.equal(addUnit(new Date(2024, 1, 28).getTime(), "day"), new Date(2024, 1, 29).getTime());
    assert.equal(addUnit(new Date(2024, 1, 29).getTime(), "day"), new Date(2024, 2, 1).getTime());
    assert.equal(addUnit(new Date(2026, 5, 15).getTime(), "week"), new Date(2026, 5, 22).getTime());
    assert.equal(addUnit(new Date(2026, 11, 1).getTime(), "month"), new Date(2027, 0, 1).getTime());
    assert.equal(addUnit(new Date(2026, 0, 1).getTime(), "year"), new Date(2027, 0, 1).getTime());
  });
});

describe("timelineUnitFor and timelineBucketStarts", () => {
  it("picks bucket units at exact day thresholds", () => {
    const t0 = Date.UTC(2020, 0, 1);
    assert.equal(timelineUnitFor(t0, t0), "day");
    assert.equal(timelineUnitFor(t0, t0 + 90 * DAY_MS), "day");
    assert.equal(timelineUnitFor(t0, t0 + 90.01 * DAY_MS), "week");
    assert.equal(timelineUnitFor(t0, t0 + 730 * DAY_MS), "week");
    assert.equal(timelineUnitFor(t0, t0 + 731 * DAY_MS), "month");
    assert.equal(timelineUnitFor(t0, t0 + 365 * 8 * DAY_MS), "month");
    assert.equal(timelineUnitFor(t0, t0 + (365 * 8 + 1) * DAY_MS), "year");
  });

  it("produces contiguous buckets covering [lo, hi], handles empty/inverted/NaN bounds, and caps at 400", () => {
    const lo = new Date(2025, 0, 15, 10, 0).getTime();
    const hi = new Date(2025, 0, 18, 18, 0).getTime();
    const days = timelineBucketStarts(lo, hi, "day");
    assert.equal(days.length, 4);
    assert.ok(days[0]!.start <= lo && lo < days[0]!.end);
    assert.ok(days.at(-1)!.start <= hi && hi < days.at(-1)!.end);
    for (let i = 1; i < days.length; i++) {
      assert.equal(days[i]!.start, days[i - 1]!.end, "buckets must be strictly contiguous");
    }

    // Equal lo === hi yields exactly 1 bucket containing the point.
    const single = timelineBucketStarts(lo, lo, "month");
    assert.equal(single.length, 1);
    assert.ok(single[0]!.start <= lo && lo < single[0]!.end);

    // Inverted or NaN bounds yield empty array.
    assert.deepEqual(timelineBucketStarts(hi, lo, "day"), []);
    assert.deepEqual(timelineBucketStarts(Number.NaN, hi, "day"), []);
    assert.deepEqual(timelineBucketStarts(lo, Number.NaN, "day"), []);

    // Very wide range respects the 400-bucket cap.
    const capped = timelineBucketStarts(new Date(2020, 0, 1).getTime(), new Date(2025, 0, 1).getTime(), "day");
    assert.equal(capped.length, 400);
  });
});
