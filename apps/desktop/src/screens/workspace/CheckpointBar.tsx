import { useTranslation } from "react-i18next";
import { Camera, History } from "lucide-react";
import { Spinner, cx } from "@/components/ui";
import { formatCount, formatDateTime } from "@/lib/format";
import { useApp } from "@/state/store";

/**
 * APFS keeps a ring of recent checkpoints (and any snapshots). Each one is a
 * complete, older view of the volume, so files deleted after it was written
 * appear intact there. Picking one swaps the tree to that moment.
 */
export function CheckpointBar() {
  const { t } = useTranslation();
  const session = useApp((s) => s.session)!;
  const setCheckpoint = useApp((s) => s.setCheckpoint);
  const switching = useApp((s) => s.switchingCheckpoint);
  const cps = [...session.checkpoints].sort((a, b) => b.xid - a.xid);
  const active = session.activeCheckpoint;
  const scanning = session.state === "running";

  return (
    <div className="shrink-0 border-b border-line bg-sunken/60 px-3 py-2.5">
      <div className="flex items-center gap-2 text-[12px]">
        <History size={14} className="text-active" />
        <span className="font-medium">{active === null ? t("checkpoints.latestMerged") : t("checkpoints.transaction", { xid: formatCount(active) })}</span>
        {switching && <Spinner size={12} />}
        {scanning && <span className="text-subtle">{t("checkpoints.availableAfterScan")}</span>}
      </div>
      <div className="scroll-quiet mt-2 flex gap-1.5 overflow-x-auto pb-0.5" role="radiogroup" aria-label={t("checkpoints.checkpointAria")}>
        <CpButton selected={active === null} disabled={scanning || switching} onClick={() => void setCheckpoint(null)} title={t("checkpoints.latest")} sub={t("checkpoints.mergedView")} />
        {cps.map((c) => (
          <CpButton
            key={c.xid}
            selected={active === c.xid}
            disabled={scanning || switching || !c.valid}
            onClick={() => void setCheckpoint(c.xid)}
            title={formatDateTime(c.timestamp)}
            sub={c.kind === "snapshot" ? t("checkpoints.snapshot") : `xid ${formatCount(c.xid)}`}
            badge={c.recoverableCount > 0 ? t("checkpoints.recoverableCount", { count: formatCount(c.recoverableCount) }) : undefined}
            snapshot={c.kind === "snapshot"}
            tooltip={c.name}
          />
        ))}
      </div>
    </div>
  );
}

function CpButton({ selected, disabled, onClick, title, sub, badge, snapshot, tooltip }: { selected: boolean; disabled: boolean; onClick: () => void; title: string; sub: string; badge?: string; snapshot?: boolean; tooltip?: string }) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      disabled={disabled}
      onClick={onClick}
      title={tooltip}
      className={cx(
        "flex min-w-[148px] shrink-0 flex-col items-start rounded-[8px] border px-2.5 py-1.5 text-start transition-colors disabled:opacity-50",
        selected ? "border-accent bg-accent-soft" : "border-line bg-surface hover:border-line-strong",
      )}
    >
      <span className="flex items-center gap-1 text-[12px] font-medium">
        {snapshot && <Camera size={11} className="text-active" />}
        {title}
      </span>
      <span className="font-mono text-[10.5px] text-subtle">{sub}</span>
      {badge && <span className="mt-0.5 text-[10.5px] font-medium text-intact">{badge}</span>}
    </button>
  );
}
