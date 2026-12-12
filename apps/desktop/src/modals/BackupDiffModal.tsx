import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { CheckCircle2, Circle, DatabaseBackup, Filter, FolderOpen, Info, OctagonAlert, RotateCcw } from "lucide-react";
import { bridge, type BackupDiffPhase, type BackupDiffProgress } from "@/api/bridge";
import { Button, Callout, Modal, ProgressBar, Spinner, cx } from "@/components/ui";
import { formatBytes, formatCount } from "@/lib/format";
import { useApp } from "@/state/store";

const PHASES: Array<{ key: Exclude<BackupDiffPhase, "done">; labelKey: string }> = [
  { key: "walking", labelKey: "backupDiff.phaseWalking" },
  { key: "hashing", labelKey: "backupDiff.phaseHashing" },
  { key: "classifying", labelKey: "backupDiff.phaseClassifying" },
];

/**
 * Compares the scan against a backup folder (size first, then content hashes) and lists the
 * files the backup doesn't have, so the user can narrow the browser to them or recover them.
 */
export function BackupDiffModal() {
  const { t } = useTranslation();
  const open = useApp((s) => s.backupDiffOpen);
  const setOpen = useApp((s) => s.setBackupDiffOpen);
  const progress = useApp((s) => s.backupDiff);
  const starting = useApp((s) => s.backupDiffStarting);
  const start = useApp((s) => s.startBackupDiff);
  const cancel = useApp((s) => s.cancelBackupDiff);
  const clear = useApp((s) => s.clearBackupDiff);
  const filterToMissing = useApp((s) => s.filterToBackupMissing);
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const toast = useApp((s) => s.toast);
  const [dir, setDir] = useState<string | null>(null);

  useEffect(() => {
    if (open && progress?.backupDir) setDir(progress.backupDir);
    // Only when the dialog opens: picking a new folder must not be overridden by old results.
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const running = starting || progress?.state === "running";
  const finished = progress && progress.state !== "running" ? progress : null;
  const close = () => setOpen(false);

  const pick = async () => {
    try {
      const chosen = await bridge().pickBackupFolder(t("backupDiff.pickTitle"));
      if (chosen) {
        setDir(chosen);
        clear();
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const recoverMissing = () => {
    if (!finished) return;
    const ids = finished.missingEntryIds;
    setOpen(false);
    setRecoveryOpen(true, ids);
  };

  const missingCount = finished?.missingEntryIds.length ?? 0;

  let footer: ReactNode;
  if (running) {
    footer = (
      <>
        <Button variant="ghost" onClick={cancel} disabled={starting}>
          {t("backupDiff.stop")}
        </Button>
        <Button variant="primary" onClick={close} data-autofocus>
          {t("backupDiff.runInBackground")}
        </Button>
      </>
    );
  } else if (finished?.state === "done" && missingCount > 0) {
    footer = (
      <>
        <Button variant="ghost" icon={<RotateCcw size={13} />} onClick={() => clear()} className="me-auto">
          {t("backupDiff.compareAgain")}
        </Button>
        <Button icon={<Filter size={13} />} onClick={filterToMissing} title={t("backupDiff.filterTooltip")}>
          {t("backupDiff.filterToMissing")}
        </Button>
        <Button variant="primary" className="!bg-brand hover:!bg-brand-hover" onClick={recoverMissing} data-autofocus>
          {t("backupDiff.recoverMissing")}
        </Button>
      </>
    );
  } else if (finished?.state === "done") {
    footer = (
      <>
        <Button variant="ghost" icon={<RotateCcw size={13} />} onClick={() => clear()} className="me-auto">
          {t("backupDiff.compareAgain")}
        </Button>
        <Button variant="primary" onClick={close}>
          {t("common.done")}
        </Button>
      </>
    );
  } else {
    footer = (
      <>
        <Button variant="ghost" onClick={close}>
          {t("common.cancel")}
        </Button>
        <Button variant="primary" disabled={!dir} onClick={() => dir && void start(dir)}>
          {t("backupDiff.compare")}
        </Button>
      </>
    );
  }

  return (
    <Modal open={open} onClose={close} width={540} icon={<DatabaseBackup size={16} className="text-accent" />} title={t("backupDiff.title")} footer={footer}>
      <div className="flex flex-col gap-4">
        {!running && !finished && <p className="text-[12.5px] text-muted">{t("backupDiff.intro")}</p>}

        <section className="flex flex-col gap-1.5">
          <h3 className="text-[12.5px] font-semibold">{t("backupDiff.backupFolder")}</h3>
          <div className="flex min-w-0 items-center gap-2">
            {!running && (
              <Button size="sm" icon={<FolderOpen size={13} />} onClick={() => void pick()}>
                {dir ? t("backupDiff.changeFolder") : t("backupDiff.chooseFolder")}
              </Button>
            )}
            {dir ? (
              <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" dir="ltr" title={dir} data-selectable>
                {dir}
              </span>
            ) : (
              <span className="text-[12px] text-subtle">{t("backupDiff.noFolder")}</span>
            )}
          </div>
        </section>

        {running && <RunningView p={progress} />}
        {finished && <ResultView p={finished} />}
      </div>
    </Modal>
  );
}

function RunningView({ p }: { p: BackupDiffProgress | null }) {
  const { t } = useTranslation();
  const phaseIdx = p ? PHASES.findIndex((x) => x.key === p.phase) : 0;
  const frac = p && p.phase === "hashing" && p.filesTotal > 0 ? p.filesChecked / p.filesTotal : p && p.phase === "classifying" ? 1 : null;

  return (
    <section className="flex flex-col gap-3 rounded-[9px] border border-line px-3.5 py-3" aria-live="polite">
      <ol className="flex flex-col gap-1.5">
        {PHASES.map((ph, i) => {
          const done = i < phaseIdx;
          const current = i === phaseIdx || (phaseIdx < 0 && i === 0);
          return (
            <li key={ph.key} className={cx("flex items-center gap-2 text-[12.5px]", current ? "font-medium text-fg" : done ? "text-muted" : "text-subtle")}>
              {done ? <CheckCircle2 size={14} className="text-intact" /> : current ? <Spinner size={13} /> : <Circle size={13} className="text-line-strong" />}
              {t(ph.labelKey)}
            </li>
          );
        })}
      </ol>
      {frac !== null ? <ProgressBar value={frac} /> : <div className="anim-pulse h-1.5 rounded-full bg-accent/25" />}
      <div className="tnum flex flex-wrap justify-between gap-x-4 gap-y-1 font-mono text-[11.5px] text-muted">
        <span>{t("backupDiff.backupFilesIndexed", { count: p?.backupFilesWalked ?? 0 })}</span>
        {p && p.filesTotal > 0 && <span>{t("backupDiff.filesCompared", { done: formatCount(p.filesChecked), total: formatCount(p.filesTotal) })}</span>}
        {p && p.bytesHashed > 0 && <span dir="ltr">{t("backupDiff.bytesHashed", { size: formatBytes(p.bytesHashed) })}</span>}
      </div>
      <p className="text-[11.5px] text-subtle">{t("backupDiff.backgroundHint")}</p>
    </section>
  );
}

function ResultView({ p }: { p: BackupDiffProgress }) {
  const { t } = useTranslation();
  if (p.state === "failed" || p.state === "cancelled") {
    return (
      <Callout tone={p.state === "failed" ? "danger" : "info"} icon={p.state === "failed" ? <OctagonAlert size={15} /> : <Info size={15} />} title={p.state === "failed" ? t("backupDiff.failed") : t("backupDiff.cancelled")}>
        {p.error || (p.state === "failed" ? t("backupDiff.failedFallback") : t("backupDiff.cancelledBody"))}
      </Callout>
    );
  }
  const missing = p.missingEntryIds.length;
  return (
    <div className="flex flex-col gap-3">
      {missing === 0 ? (
        <Callout tone="success" icon={<CheckCircle2 size={15} />} title={t("backupDiff.allBackedUp")}>
          {t("backupDiff.allBackedUpBody", { count: p.alreadyInBackup })}
        </Callout>
      ) : (
        <div className="flex items-baseline gap-2 rounded-[9px] border border-partial/25 bg-partial-soft px-3.5 py-2.5">
          <span className="tnum font-mono text-[20px] font-semibold text-fg">{formatCount(missing)}</span>
          <span className="min-w-0 text-[12.5px] text-fg">
            {t("backupDiff.missingHeadline", { count: missing })}
            <span className="ms-1.5 font-mono text-[11.5px] text-muted" dir="ltr">
              {formatBytes(p.missingBytes)}
            </span>
          </span>
        </div>
      )}
      <dl className="grid grid-cols-3 gap-2">
        <Stat label={t("backupDiff.onlyInScan")} value={p.onlyInSession} hint={t("backupDiff.onlyInScanHint")} />
        <Stat label={t("backupDiff.changed")} value={p.sizeOrHashMismatch} hint={t("backupDiff.changedHint")} />
        <Stat label={t("backupDiff.alreadyBackedUp")} value={p.alreadyInBackup} hint={t("backupDiff.alreadyBackedUpHint")} />
      </dl>
      {(p.unreadableEntries > 0 || p.walkTruncated) && (
        <div className="flex flex-col gap-1 text-[11.5px] leading-snug text-muted">
          {p.unreadableEntries > 0 && <p>{t("backupDiff.unreadable", { count: p.unreadableEntries })}</p>}
          {p.walkTruncated && <p className="text-partial">{t("backupDiff.walkTruncated")}</p>}
        </div>
      )}
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div className="rounded-[9px] border border-line px-3 py-2" title={hint}>
      <dt className="truncate text-[11.5px] text-muted">{label}</dt>
      <dd className="tnum mt-0.5 font-mono text-[16px] font-medium">{formatCount(value)}</dd>
    </div>
  );
}
