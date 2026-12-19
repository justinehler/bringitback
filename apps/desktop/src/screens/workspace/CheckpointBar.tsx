import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Camera, Disc3, GitCompareArrows, HardDrive, History, Layers } from "lucide-react";
import type { CheckpointInfo } from "@/api/bridge";
import { Spinner, cx } from "@/components/ui";
import { formatCount, formatDateTime } from "@/lib/format";
import { useApp } from "@/state/store";

function hasValidTimestamp(ts: string | null | undefined): boolean {
  return !!ts && !Number.isNaN(Date.parse(ts));
}

function isVssCheckpoint(c: CheckpointInfo): boolean {
  if (c.kind === "vss") return true;
  if (c.historyId && /^vss[:_-]/i.test(c.historyId)) return true;
  return Boolean(c.name && /shadow\s*copy|\bvss\b/i.test(c.name));
}

/**
 * Displays historical or alternate filesystem trees: APFS checkpoints and snapshots,
 * offline Windows VSS shadow copies, UDF VAT revisions, multi-session optical disc
 * burns, and ISO 9660/UDF bridge trees. Picking one swaps the workspace tree.
 */
export function CheckpointBar() {
  const { t } = useTranslation();
  const session = useApp((s) => s.session)!;
  const setCheckpoint = useApp((s) => s.setCheckpoint);
  const switching = useApp((s) => s.switchingCheckpoint);
  const diffOnly = useApp((s) => s.checkpointDiffOnly);
  const diffLoading = useApp((s) => s.checkpointDiffLoading);
  const diff = useApp((s) => s.checkpointDiff);
  const toggleDiffOnly = useApp((s) => s.toggleCheckpointDiffOnly);
  const cps = [...session.checkpoints].sort((a, b) => b.xid - a.xid);
  const active = session.activeCheckpoint;
  const scanning = session.state === "running";
  const activeCp = active !== null ? session.checkpoints.find((c) => c.xid === active) : undefined;
  const headerLabel =
    active === null
      ? t("checkpoints.latestMerged")
      : activeCp && isVssCheckpoint(activeCp)
        ? (activeCp.name || t("checkpoints.shadowCopy"))
        : activeCp?.name
          ? activeCp.name
          : t("checkpoints.transaction", { xid: formatCount(active) });

  const renderCardMeta = (c: CheckpointInfo): { title: string; sub: string; icon?: ReactNode; tooltip?: string } => {
    const dated = hasValidTimestamp(c.timestamp);
    const dateStr = dated ? formatDateTime(c.timestamp) : null;
    if (isVssCheckpoint(c)) {
      return {
        title: dateStr ?? c.name ?? t("checkpoints.shadowCopy"),
        sub: t("checkpoints.shadowCopy"),
        icon: <HardDrive size={11} className="shrink-0 text-active" />,
        tooltip: c.name && dateStr ? `${c.name} · ${dateStr}` : (c.name ?? dateStr ?? undefined),
      };
    }
    if (c.kind === "snapshot") {
      return {
        title: dateStr ?? c.name ?? t("checkpoints.snapshot"),
        sub: t("checkpoints.snapshot"),
        icon: <Camera size={11} className="shrink-0 text-active" />,
        tooltip: c.name,
      };
    }
    if (c.kind === "session") {
      return {
        title: c.name || dateStr || t("checkpoints.session"),
        sub: t("checkpoints.session"),
        icon: <Disc3 size={11} className="shrink-0 text-active" />,
        tooltip: c.name && dateStr ? `${c.name} · ${dateStr}` : (c.name ?? dateStr ?? undefined),
      };
    }
    if (c.kind === "tree") {
      return {
        title: c.name || dateStr || t("checkpoints.alternateTree"),
        sub: t("checkpoints.alternateTree"),
        icon: <Layers size={11} className="shrink-0 text-active" />,
        tooltip: c.name && dateStr ? `${c.name} · ${dateStr}` : (c.name ?? dateStr ?? undefined),
      };
    }
    return {
      title: dateStr ?? c.name ?? `xid ${formatCount(c.xid)}`,
      sub: c.name && dateStr ? c.name : `xid ${formatCount(c.xid)}`,
      tooltip: c.name,
    };
  };

  return (
    <div className="shrink-0 border-b border-line bg-sunken/60 px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <History size={14} className="text-active" />
        <span className="font-medium">{headerLabel}</span>
        {switching && <Spinner size={12} />}
        {scanning && <span className="text-subtle">{t("checkpoints.availableAfterScan")}</span>}
        {active !== null && !scanning && (
          <div className="ms-auto flex items-center gap-2">
            {diffOnly && diff && (
              <span className="hidden font-mono text-[11px] text-subtle sm:inline">
                {t("checkpoints.diffSummary", {
                  added: formatCount(diff.added.length),
                  modified: formatCount(diff.modified.length),
                  deleted: formatCount(diff.deleted.length),
                })}
              </span>
            )}
            <button
              type="button"
              aria-pressed={diffOnly}
              disabled={switching || diffLoading}
              title={t("checkpoints.onlyChangesTooltip")}
              onClick={() => void toggleDiffOnly()}
              className={cx(
                "inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50",
                diffOnly
                  ? "border-accent/50 bg-accent-soft text-fg"
                  : "border-line-strong bg-surface text-muted hover:text-fg",
              )}
            >
              {diffLoading ? <Spinner size={11} /> : <GitCompareArrows size={12} />}
              {t("checkpoints.onlyChanges")}
            </button>
          </div>
        )}
      </div>
      <div className="scroll-quiet mt-2 flex gap-1.5 overflow-x-auto pb-0.5" role="radiogroup" aria-label={t("checkpoints.checkpointAria")}>
        <CpButton selected={active === null} disabled={scanning || switching} onClick={() => void setCheckpoint(null)} title={t("checkpoints.latest")} sub={t("checkpoints.mergedView")} />
        {cps.map((c) => {
          const meta = renderCardMeta(c);
          return (
            <CpButton
              key={c.historyId ?? c.xid}
              selected={active === c.xid}
              disabled={scanning || switching || !c.valid}
              onClick={() => void setCheckpoint(c.xid)}
              title={meta.title}
              sub={meta.sub}
              badge={c.recoverableCount > 0 ? t("checkpoints.recoverableCount", { count: formatCount(c.recoverableCount) }) : undefined}
              icon={meta.icon}
              tooltip={meta.tooltip}
            />
          );
        })}
      </div>
    </div>
  );
}

function CpButton({
  selected,
  disabled,
  onClick,
  title,
  sub,
  badge,
  icon,
  tooltip,
}: {
  selected: boolean;
  disabled: boolean;
  onClick: () => void;
  title: string;
  sub: string;
  badge?: string;
  icon?: ReactNode;
  tooltip?: string;
}) {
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
        {icon}
        {title}
      </span>
      <span className="font-mono text-[10.5px] text-subtle">{sub}</span>
      {badge && <span className="mt-0.5 text-[10.5px] font-medium text-intact">{badge}</span>}
    </button>
  );
}
