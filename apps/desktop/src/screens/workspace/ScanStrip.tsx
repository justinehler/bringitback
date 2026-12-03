import { CheckCircle2, CirclePause, CircleStop, Pause, Play, Save, Square } from "lucide-react";
import { bridge, type ScanSession } from "@/api/bridge";
import { Button, Spinner, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDuration, formatRate } from "@/lib/format";
import { saveCurrentSession } from "@/state/actions";
import { useApp, type SmartView } from "@/state/store";

export function ScanStrip() {
  const s = useApp((st) => st.session)!;
  const view = useApp((st) => st.view);
  const setView = useApp((st) => st.setView);
  const toast = useApp((st) => st.toast);
  const running = s.state === "running";
  const paused = s.state === "paused";
  const live = running || paused;
  const frac = s.bytesTotal ? Math.min(1, s.bytesScanned / s.bytesTotal) : 0;

  const act = async (fn: () => Promise<void>) => {
    try {
      await fn();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  return (
    <div className="relative shrink-0 border-b border-line bg-surface">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <StatusGlyph state={s.state} />
          <span className="truncate text-[13px] font-medium">{s.phase.label}</span>
          {live && <span className="tnum font-mono text-[12px] text-muted">{(frac * 100).toFixed(frac < 0.1 ? 1 : 0)}%</span>}
        </div>

        <div className="flex items-center gap-3 font-mono text-[11.5px] text-subtle">
          {live ? (
            <>
              <span>{running ? formatRate(s.throughput) : "Paused"}</span>
              <span>{running ? `${formatDuration(s.etaSeconds)} left` : "—"}</span>
              <span className="hidden lg:inline">
                {formatBytes(s.bytesScanned)} / {formatBytes(s.bytesTotal)}
              </span>
            </>
          ) : (
            <span>
              {formatBytes(s.bytesScanned)} scanned
              {s.finishedAt ? ` · ${formatDuration((Date.parse(s.finishedAt) - Date.parse(s.startedAt)) / 1000)}` : ""}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <CounterButton label="Deleted" value={s.counts.deleted} active={view?.kind === "deleted"} onClick={() => setView({ kind: "deleted" })} />
          <CounterButton label="All" value={s.counts.found} active={view?.kind === "all"} onClick={() => setView({ kind: "all" })} />
          {(s.mode === "deep" || s.counts.carved > 0) && (
            <CounterButton label="Raw carved" value={s.counts.carved} active={view?.kind === "carved"} onClick={() => setView({ kind: "carved", category: null } satisfies SmartView)} />
          )}
          {(s.fs === "apfs" || s.counts.checkpoints > 0) && (
            <CounterButton label="Checkpoints" value={s.counts.checkpoints} active={view?.kind === "checkpoints"} onClick={() => setView({ kind: "checkpoints" })} />
          )}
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
          <Button size="sm" icon={<Save size={13} />} onClick={() => void saveCurrentSession()} title={s.savedPath ?? "Save scan session"}>
            {s.savedPath ? "Saved" : "Save"}
          </Button>
        </div>
      </div>

      {live && (
        <div className="h-[2px] w-full overflow-hidden bg-line">
          <div className={cx("h-full transition-[width] duration-300 ease-out", paused ? "bg-partial" : "bg-active")} style={{ width: `${frac * 100}%` }} />
        </div>
      )}
    </div>
  );
}

function StatusGlyph({ state }: { state: ScanSession["state"] }) {
  if (state === "running")
    return (
      <span className="flex size-4 items-center justify-center text-active">
        <Spinner size={14} />
      </span>
    );
  if (state === "paused") return <CirclePause size={16} className="text-partial" />;
  if (state === "done") return <CheckCircle2 size={16} className="text-intact" />;
  return <CircleStop size={16} className="text-muted" />;
}

function CounterButton({ label, value, active, onClick }: { label: string; value: number; active: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cx(
        "inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] transition-colors",
        active ? "border-accent/50 bg-accent-soft text-fg" : "border-line bg-sunken text-muted hover:border-line-strong hover:text-fg",
      )}
    >
      {label}
      <span className="tnum font-mono font-medium text-fg">{formatCount(value)}</span>
    </button>
  );
}
