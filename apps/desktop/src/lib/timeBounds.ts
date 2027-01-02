/** Date bounds and calendar buckets shared by the in-memory listing and the paged (database) listing. */

export const DAY_MS = 86_400_000;

/** Earliest date the timeline treats as real: older timestamps are almost always zeroed or corrupt metadata. */
export const TIMELINE_MIN_MS = Date.UTC(1980, 0, 1);

export type TimelineUnit = "day" | "week" | "month" | "year";

export type DateRangeKey = "all" | "24h" | "7d" | "30d" | "1y";

/** Date-only bounds ("2024-05-01") cover the whole local day; timestamps are used as given. */
export function parseDateBound(value: string | null, end: boolean): number | null {
  if (!value) return null;
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.exec(value);
  if (dateOnly) {
    const [y, m, d] = value.split("-").map(Number) as [number, number, number];
    const start = new Date(y, m - 1, d);
    if (start.getFullYear() !== y || start.getMonth() !== m - 1 || start.getDate() !== d) return null;
    return end ? new Date(y, m - 1, d + 1).getTime() - 1 : start.getTime();
  }
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

/** Start of the "last 24 hours / 7 / 30 days / year" window (0 = no window). */
export function cutoffFor(range: DateRangeKey, nowMs: number): number {
  switch (range) {
    case "all":
      return 0;
    case "24h":
      return nowMs - DAY_MS;
    case "7d":
      return nowMs - 7 * DAY_MS;
    case "30d":
      return nowMs - 30 * DAY_MS;
    case "1y":
      return nowMs - 365 * DAY_MS;
  }
}

/** Start of the local calendar unit holding `ms` (weeks start on Monday). */
export function floorUnit(ms: number, unit: TimelineUnit): number {
  const d = new Date(ms);
  switch (unit) {
    case "day":
      return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    case "week": {
      const day = new Date(d.getFullYear(), d.getMonth(), d.getDate());
      day.setDate(day.getDate() - ((day.getDay() + 6) % 7));
      return day.getTime();
    }
    case "month":
      return new Date(d.getFullYear(), d.getMonth(), 1).getTime();
    case "year":
      return new Date(d.getFullYear(), 0, 1).getTime();
  }
}

/** Start of the next calendar unit after the one starting at `ms`. */
export function addUnit(ms: number, unit: TimelineUnit): number {
  const d = new Date(ms);
  switch (unit) {
    case "day":
      return new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1).getTime();
    case "week":
      return new Date(d.getFullYear(), d.getMonth(), d.getDate() + 7).getTime();
    case "month":
      return new Date(d.getFullYear(), d.getMonth() + 1, 1).getTime();
    case "year":
      return new Date(d.getFullYear() + 1, 0, 1).getTime();
  }
}

/** The bucket unit for dates spanning `lo` – `hi` (at most ~100 buckets). */
export function timelineUnitFor(lo: number, hi: number): TimelineUnit {
  const days = (hi - lo) / DAY_MS;
  return days <= 90 ? "day" : days <= 730 ? "week" : days <= 365 * 8 ? "month" : "year";
}

/** Contiguous calendar buckets covering `lo` – `hi` (at most 400). */
export function timelineBucketStarts(lo: number, hi: number, unit: TimelineUnit): Array<{ start: number; end: number }> {
  const out: Array<{ start: number; end: number }> = [];
  for (let start = floorUnit(lo, unit); start <= hi && out.length < 400; ) {
    const end = addUnit(start, unit);
    out.push({ start, end });
    start = end;
  }
  return out;
}
