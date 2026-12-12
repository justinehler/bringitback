import { useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { useTranslation } from "react-i18next";
import { CalendarRange, X } from "lucide-react";
import { IconButton, cx } from "@/components/ui";
import i18n from "@/i18n";
import { formatCount, formatDate } from "@/lib/format";
import { parseDateBound, useTimeline, type ListingResult, type TimelineBucket, type TimelineUnit } from "@/state/derived";
import { useApp, type Filters } from "@/state/store";

const LABEL_OPTS: Record<TimelineUnit, Intl.DateTimeFormatOptions> = {
  day: { month: "short", day: "numeric" },
  week: { month: "short", day: "numeric" },
  month: { month: "short", year: "numeric" },
  year: { year: "numeric" },
};

const bucketFmtCache = new Map<string, Intl.DateTimeFormat>();

function bucketLabel(b: TimelineBucket, unit: TimelineUnit): string {
  const loc = i18n.language || "en";
  const key = `${loc}:${unit}`;
  let fmt = bucketFmtCache.get(key);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat(loc, LABEL_OPTS[unit]);
    bucketFmtCache.set(key, fmt);
  }
  return fmt.format(new Date(b.start));
}

/** Indexes of the buckets the active range covers, or null when no range is set. */
function selectedSpan(buckets: TimelineBucket[], f: Filters): [number, number] | null {
  const from = parseDateBound(f.dateFrom, false);
  const to = parseDateBound(f.dateTo, true);
  if (from === null && to === null) return null;
  let lo = -1;
  let hi = -1;
  buckets.forEach((b, i) => {
    if ((from === null || b.end - 1 >= from) && (to === null || b.start <= to)) {
      if (lo < 0) lo = i;
      hi = i;
    }
  });
  return lo < 0 ? [-1, -1] : [lo, hi];
}

/** Human summary of the active range: "Mar 4, 2024 – Jun 30, 2024". */
export function dateRangeLabel(f: Filters): string | null {
  if (!f.dateFrom && !f.dateTo) return null;
  const from = parseDateBound(f.dateFrom, false);
  const to = parseDateBound(f.dateTo, true);
  const a = from !== null ? formatDate(new Date(from).toISOString()) : null;
  const b = to !== null ? formatDate(new Date(to).toISOString()) : null;
  if (a && b) return a === b ? a : `${a} – ${b}`;
  if (a) return i18n.t("timeline.since", { date: a });
  return i18n.t("timeline.until", { date: b ?? "" });
}

/**
 * Compact histogram of file dates in the current listing. Click a bar, or drag across bars,
 * to narrow the listing to that span; the range is an ordinary filter (off by default).
 */
export function TimelineScrubber({ listing, onClose }: { listing: ListingResult; onClose: () => void }) {
  const { t } = useTranslation();
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const data = useTimeline(listing, true);
  const barsRef = useRef<HTMLDivElement>(null);
  const [drag, setDrag] = useState<{ anchor: number; current: number } | null>(null);
  const [hover, setHover] = useState<number | null>(null);

  const buckets = data?.buckets ?? [];
  const unit = data?.unit ?? "month";
  const max = useMemo(() => buckets.reduce((m, b) => Math.max(m, b.count), 0), [buckets]);
  const span = selectedSpan(buckets, filters);
  const ranged = filters.dateFrom !== null || filters.dateTo !== null;
  const shown: [number, number] | null = drag ? [Math.min(drag.anchor, drag.current), Math.max(drag.anchor, drag.current)] : span;

  const inRangeCount = useMemo(() => {
    if (!shown || shown[0] < 0) return 0;
    let n = 0;
    for (let i = shown[0]; i <= shown[1]; i++) n += buckets[i]?.count ?? 0;
    return n;
  }, [buckets, shown]);

  const commit = (lo: number, hi: number) => {
    const a = buckets[Math.min(lo, hi)];
    const b = buckets[Math.max(lo, hi)];
    if (!a || !b) return;
    // Clicking the single bar that is already the whole range clears it.
    if (span && span[0] === lo && span[1] === hi && lo === hi) {
      setFilters({ dateFrom: null, dateTo: null });
      return;
    }
    setFilters({ dateFrom: new Date(a.start).toISOString(), dateTo: new Date(b.end - 1).toISOString() });
  };

  const indexAt = (clientX: number) => {
    const el = barsRef.current;
    if (!el || buckets.length === 0) return 0;
    const r = el.getBoundingClientRect();
    const frac = (clientX - r.left) / Math.max(1, r.width);
    return Math.max(0, Math.min(buckets.length - 1, Math.floor(frac * buckets.length)));
  };

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || buckets.length === 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    const i = indexAt(e.clientX);
    setDrag({ anchor: i, current: i });
  };
  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const i = indexAt(e.clientX);
    setHover(i);
    if (drag && drag.current !== i) setDrag({ ...drag, current: i });
  };
  const onPointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!drag) return;
    e.currentTarget.releasePointerCapture(e.pointerId);
    commit(Math.min(drag.anchor, drag.current), Math.max(drag.anchor, drag.current));
    setDrag(null);
  };

  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (buckets.length === 0) return;
    const last = buckets.length - 1;
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      const d = e.key === "ArrowRight" ? 1 : -1;
      if (!span || span[0] < 0) {
        const i = d > 0 ? 0 : last;
        setFilters({ dateFrom: new Date(buckets[i]!.start).toISOString(), dateTo: new Date(buckets[i]!.end - 1).toISOString() });
        return;
      }
      const [lo, hi] = span;
      if (e.shiftKey) {
        const nextHi = Math.max(lo, Math.min(last, hi + d));
        setFilters({ dateFrom: new Date(buckets[lo]!.start).toISOString(), dateTo: new Date(buckets[nextHi]!.end - 1).toISOString() });
      } else {
        const i = Math.max(0, Math.min(last, (d > 0 ? hi : lo) + d));
        setFilters({ dateFrom: new Date(buckets[i]!.start).toISOString(), dateTo: new Date(buckets[i]!.end - 1).toISOString() });
      }
    } else if ((e.key === "Delete" || e.key === "Backspace") && ranged) {
      e.preventDefault();
      setFilters({ dateFrom: null, dateTo: null });
    }
  };

  const hovered = hover !== null && !drag ? buckets[hover] : undefined;
  const basisLabel = filters.dateBasis === "deleted" ? t("timeline.byDeleted") : t("timeline.byModified");
  let summary: string;
  if (hovered) summary = `${bucketLabel(hovered, unit)} · ${t("common.fileCount", { count: hovered.count })}`;
  else if (drag && shown) summary = `${bucketLabel(buckets[shown[0]]!, unit)} – ${bucketLabel(buckets[shown[1]]!, unit)} · ${t("common.fileCount", { count: inRangeCount })}`;
  else if (ranged) summary = `${dateRangeLabel(filters) ?? ""} · ${t("common.fileCount", { count: inRangeCount })}`;
  else summary = t("timeline.hint");

  const ticks = buckets.length > 0 ? [0, Math.floor((buckets.length - 1) / 2), buckets.length - 1].filter((v, i, a) => a.indexOf(v) === i) : [];

  return (
    <div className="shrink-0 border-b border-line bg-canvas/60 px-3 pt-1.5 pb-2" aria-label={t("timeline.title")} role="region">
      <div className="flex h-6 items-center gap-2 text-[12px]">
        <CalendarRange size={13} className={ranged ? "text-accent" : "text-subtle"} />
        <span className="shrink-0 font-medium text-fg">{t("timeline.title")}</span>
        <span className="shrink-0 text-subtle">{basisLabel}</span>
        <span className={cx("tnum min-w-0 truncate", ranged || hovered || drag ? "text-muted" : "text-subtle")}>{summary}</span>
        <div className="ms-auto flex shrink-0 items-center gap-1.5">
          {data && data.undated > 0 && (
            <span className="tnum text-[11px] text-subtle" title={t("timeline.undatedTooltip")}>
              {t("timeline.undated", { count: data.undated })}
            </span>
          )}
          {ranged && (
            <button
              type="button"
              onClick={() => setFilters({ dateFrom: null, dateTo: null })}
              className="inline-flex h-[22px] items-center gap-1 rounded-full border border-accent/45 bg-accent-soft ps-2 pe-1.5 text-[11.5px] font-medium text-fg transition-colors hover:bg-accent/15"
            >
              {t("timeline.clear")}
              <X size={11} className="text-subtle" />
            </button>
          )}
          <IconButton size="sm" label={t("timeline.hide")} onClick={onClose} className="!size-6">
            <X size={13} />
          </IconButton>
        </div>
      </div>

      {buckets.length === 0 ? (
        <div className="flex h-[52px] items-center justify-center text-[12px] text-subtle">{t("timeline.empty")}</div>
      ) : (
        <div dir="ltr" className="mt-1">
          <div
            ref={barsRef}
            role="slider"
            tabIndex={0}
            aria-label={t("timeline.sliderAria")}
            aria-valuemin={0}
            aria-valuemax={buckets.length - 1}
            aria-valuenow={span && span[0] >= 0 ? span[0] : undefined}
            aria-valuetext={ranged ? (dateRangeLabel(filters) ?? undefined) : t("timeline.allDates")}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={() => setDrag(null)}
            onPointerLeave={() => setHover(null)}
            onKeyDown={onKeyDown}
            className="flex h-11 cursor-crosshair touch-none items-end gap-px rounded-[6px] outline-none select-none focus-visible:ring-2 focus-visible:ring-accent/40"
          >
            {buckets.map((b, i) => {
              const inSel = shown !== null && shown[0] >= 0 && i >= shown[0] && i <= shown[1];
              const pct = b.count === 0 ? 0 : Math.max(6, (b.count / Math.max(1, max)) * 100);
              return (
                <div key={b.start} className={cx("flex h-full min-w-0 flex-1 items-end rounded-[2px]", hover === i && "bg-hover")}>
                  <div
                    className={cx(
                      "w-full rounded-t-[2px] transition-colors",
                      b.count === 0 ? "h-px bg-line" : shown ? (inSel ? "bg-accent" : "bg-line-strong") : "bg-accent/55",
                    )}
                    style={b.count === 0 ? undefined : { height: `${pct}%` }}
                  />
                </div>
              );
            })}
          </div>
          <div className="relative mt-1 h-3.5 text-[10.5px] text-subtle">
            {ticks.map((i) => (
              <span
                key={i}
                className="tnum absolute top-0 whitespace-nowrap"
                style={
                  i === 0
                    ? { left: 0 }
                    : i === buckets.length - 1
                      ? { right: 0 }
                      : { left: `${((i + 0.5) / buckets.length) * 100}%`, transform: "translateX(-50%)" }
                }
              >
                {bucketLabel(buckets[i]!, unit)}
              </span>
            ))}
          </div>
        </div>
      )}
      <span className="sr-only" aria-live="polite">
        {ranged ? `${dateRangeLabel(filters) ?? ""}, ${formatCount(inRangeCount)}` : ""}
      </span>
    </div>
  );
}
