import { useEffect, useRef } from "react";
import { CheckCircle2, CirclePause, CircleStop, Pause, Play, Save, Square } from "lucide-react";
import { bridge, type ScanSession } from "@/api/bridge";
import { Button, Spinner, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDuration, formatRate } from "@/lib/format";
import { saveCurrentSession } from "@/state/actions";
import { useApp } from "@/state/store";

/**
 * The slim live-progress strip. Its sector ribbon is a map of the scanned
 * range: each bar is one slice of the disk, its height how many files were
 * found there, tinted amber where those files are damaged.
 */
export function ScanStrip() {
  const s = useApp((st) => st.session)!;
  const toast = useApp((st) => st.toast);
  const running = s.state === "running";
  const paused = s.state === "paused";
  const live = running || paused;
  const frac = s.bytesTotal ? s.bytesScanned / s.bytesTotal : 0;

  const act = async (fn: () => Promise<void>) => {
    try {
      await fn();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  return (
    <div className="shrink-0 border-b border-line bg-surface">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 px-4 pt-2.5 pb-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <StatusGlyph state={s.state} />
          <div className="min-w-0">
            <div className="flex items-baseline gap-2">
              <span className="truncate text-[13px] font-medium">{s.phase.label}</span>
              {live && <span className="tnum font-mono text-[12px] text-muted">{(frac * 100).toFixed(frac < 0.1 ? 1 : 0)}%</span>}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-4 font-mono text-[11.5px] text-muted">
          {live ? (
            <>
              <span title="Read speed">{running ? formatRate(s.throughput) : "Paused"}</span>
              <span title="Time remaining">{running ? `${formatDuration(s.etaSeconds)} left` : "—"}</span>
              <span className="hidden lg:inline" title="Scanned so far">
                {formatBytes(s.bytesScanned)} of {formatBytes(s.bytesTotal)}
              </span>
            </>
          ) : (
            <span>
              {formatBytes(s.bytesScanned)} scanned{s.finishedAt ? ` in ${formatDuration((Date.parse(s.finishedAt) - Date.parse(s.startedAt)) / 1000)}` : ""}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Counter label="Found" value={s.counts.found} />
          <Counter label="Deleted" value={s.counts.deleted} />
          {(s.mode === "deep" || s.counts.carved > 0) && <Counter label="Raw carved" value={s.counts.carved} />}
          {(s.fs === "apfs" || s.counts.checkpoints > 0) && <Counter label="Checkpoints" value={s.counts.checkpoints} />}
        </div>

        <div className="ml-auto flex items-center gap-1.5">
          {running && (
            <Button size="sm" icon={<Pause size={13} />} onClick={() => void act(() => bridge().pauseScan(s.id))}>
              Pause
            </Button>
          )}
          {paused && (
            <Button size="sm" icon={<Play size={13} />} onClick={() => void act(() => bridge().resumeScan(s.id))}>
              Resume
            </Button>
          )}
          {live && (
            <Button size="sm" variant="ghost" icon={<Square size={12} />} onClick={() => void act(() => bridge().cancelScan(s.id))}>
              Stop
            </Button>
          )}
          <Button size="sm" icon={<Save size={13} />} onClick={() => void saveCurrentSession()} title={s.savedPath ?? "Save this scan so you can come back to it later without scanning again"}>
            {s.savedPath ? "Saved" : "Save session"}
          </Button>
        </div>
      </div>
      <SectorRibbon session={s} />
    </div>
  );
}

function StatusGlyph({ state }: { state: ScanSession["state"] }) {
  if (state === "running")
    return (
      <span className="flex size-5 items-center justify-center text-active">
        <Spinner size={15} />
      </span>
    );
  if (state === "paused") return <CirclePause size={18} className="text-partial" />;
  if (state === "done") return <CheckCircle2 size={18} className="text-intact" />;
  return <CircleStop size={18} className="text-muted" />;
}

function Counter({ label, value }: { label: string; value: number }) {
  return (
    <span className="inline-flex h-6 items-center gap-1.5 rounded-full border border-line bg-sunken px-2.5 text-[11.5px] text-muted">
      {label}
      <span className="tnum font-mono font-medium text-fg">{formatCount(value)}</span>
    </span>
  );
}

function SectorRibbon({ session: s }: { session: ScanSession }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const frac = s.bytesTotal ? s.bytesScanned / s.bytesTotal : 0;
  const running = s.state === "running";

  useEffect(() => {
    const c = ref.current;
    if (!c) return;
    const draw = () => {
      const dpr = window.devicePixelRatio || 1;
      const w = c.clientWidth;
      const h = c.clientHeight;
      if (c.width !== Math.round(w * dpr)) c.width = Math.round(w * dpr);
      if (c.height !== Math.round(h * dpr)) c.height = Math.round(h * dpr);
      const ctx = c.getContext("2d")!;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const css = getComputedStyle(document.documentElement);
      const col = (v: string) => css.getPropertyValue(v).trim();
      const n = s.map.buckets;
      const gap = 1;
      const bw = (w - gap * (n - 1)) / n;
      const maxHits = Math.max(1, ...s.map.hits);
      const scannedTo = frac * n;
      for (let i = 0; i < n; i++) {
        const x = i * (bw + gap);
        const scanned = i < scannedTo;
        ctx.fillStyle = scanned ? col("--line-strong") : col("--line");
        ctx.globalAlpha = scanned ? 0.9 : 0.6;
        ctx.fillRect(x, h - 3, bw, 3);
        ctx.globalAlpha = 1;
        const hits = s.map.hits[i] ?? 0;
        if (hits > 0) {
          const bh = Math.max(3, (Math.log(1 + hits) / Math.log(1 + maxHits)) * (h - 5));
          const dmg = (s.map.damaged[i] ?? 0) / hits;
          ctx.fillStyle = col("--intact");
          ctx.globalAlpha = 0.82;
          ctx.fillRect(x, h - 3 - bh - 1, bw, bh);
          if (dmg > 0) {
            ctx.fillStyle = col("--partial");
            ctx.fillRect(x, h - 3 - bh - 1, bw, Math.max(1.5, bh * dmg));
          }
          ctx.globalAlpha = 1;
        }
      }
      if (s.state === "running" || s.state === "paused") {
        const hx = Math.min(w - 1, frac * w);
        ctx.fillStyle = col(s.state === "paused" ? "--partial" : "--active");
        ctx.fillRect(hx - 0.75, 0, 1.5, h);
      }
    };
    draw();
    const ro = new ResizeObserver(draw);
    ro.observe(c);
    const mo = new MutationObserver(draw);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => {
      ro.disconnect();
      mo.disconnect();
    };
  }, [s, frac]);

  return (
    <div className="relative px-4 pb-2">
      <canvas ref={ref} className={cx("block h-[22px] w-full", running && "cursor-progress")} aria-label={`Disk map: ${formatCount(s.counts.found)} files found across the scanned range`} role="img" />
    </div>
  );
}
