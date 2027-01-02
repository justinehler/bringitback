/**
 * Background recovery queue.
 *
 * Recovery jobs are owned here rather than by the Recovery modal, so a job keeps
 * running (and keeps reporting progress) after the user closes the modal or picks
 * "Run in background". The modal starts jobs with `enqueueRecoveryJob`, shows the
 * job it started while open, and hands it to the tray when it closes.
 */
import { create } from "zustand";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, ChevronDown, CircleStop, FolderOpen, X } from "lucide-react";
import { bridge, type RecoveryPlan, type RecoveryProgress, type Unsubscribe } from "@/api/bridge";
import i18n from "@/i18n";
import { formatBytes, formatCount } from "@/lib/format";
import { getRevealLabel } from "@/lib/platform";
import { useApp } from "@/state/store";
import { Button, IconButton, ProgressBar, Spinner, cx } from "./ui";

export interface RecoveryJob {
  jobId: string;
  sessionId: string;
  /** Short human label, e.g. "325 files". */
  label: string;
  /** Where the files are going, e.g. "Backup". */
  destinationLabel: string;
  progress: RecoveryProgress;
  submittedFiles: Array<{ id: string; name: string }>;
  /** Recovered files were cleared from the selection (runs once per job). */
  deselected: boolean;
  /** Shown in the tray (true) or in the Recovery modal (false). */
  minimized: boolean;
  /** Completion toast already shown. */
  notified: boolean;
}

interface RecoveryJobsState {
  jobs: RecoveryJob[];
  collapsed: boolean;
  /** Job the Recovery modal should show the next time it opens ("Details" in the tray). */
  pendingModalJobId: string | null;
  setCollapsed(v: boolean): void;
}

export const useRecoveryJobs = create<RecoveryJobsState>((set) => ({
  jobs: [],
  collapsed: false,
  pendingModalJobId: null,
  setCollapsed(collapsed) {
    set({ collapsed });
  },
}));

const subs = new Map<string, Unsubscribe>();
/** Jobs the engine has reported as finished, so the listener can be released. */
const settled = new Set<string>();

const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

function getJob(jobId: string): RecoveryJob | undefined {
  return useRecoveryJobs.getState().jobs.find((j) => j.jobId === jobId);
}

function patchJob(jobId: string, fn: (j: RecoveryJob) => RecoveryJob) {
  useRecoveryJobs.setState((s) => ({ jobs: s.jobs.map((j) => (j.jobId === jobId ? fn(j) : j)) }));
}

function release(jobId: string) {
  const un = subs.get(jobId);
  subs.delete(jobId);
  un?.();
}

function applyProgress(jobId: string, next: RecoveryProgress) {
  const job = getJob(jobId);
  if (!job) return;
  const prev = job.progress;
  // A late "running" tick must never undo a finished or stopped state.
  if (prev.state !== "running" && next.state === "running") return;

  let deselected = job.deselected;
  let notified = job.notified;

  if (next.state === "done" && !deselected) {
    deselected = true;
    const submittedIds = new Set(job.submittedFiles.map((f) => f.id));
    const fallbackIds = (() => {
      const failedNames = new Set(next.failed.map((f) => f.name));
      return job.submittedFiles.filter((f) => !failedNames.has(f.name)).map((f) => f.id);
    })();
    // Query the backend's authoritative recovered-id set so skipped files or failed
    // checkpoint groups are never falsely marked "Recovered" or deselected.
    void bridge()
      .getRecoveredIds(job.sessionId)
      .then((backendIds) => {
        const actuallyRecovered = backendIds.filter((id) => submittedIds.has(id));
        const app = useApp.getState();
        if (actuallyRecovered.length > 0 && app.session?.id === job.sessionId) {
          app.toggleSelect(actuallyRecovered, false);
        }
        if (typeof window !== "undefined") {
          window.dispatchEvent(new CustomEvent("bib:recovered", { detail: { sessionId: job.sessionId, ids: backendIds } }));
        } else if (!app.session || app.session.id === job.sessionId) {
          app.markRecovered(backendIds);
        }
      })
      .catch(() => {
        if (next.skipped > 0) return;
        const app = useApp.getState();
        if (fallbackIds.length > 0 && app.session?.id === job.sessionId) {
          app.toggleSelect(fallbackIds, false);
        }
        if (typeof window !== "undefined") {
          window.dispatchEvent(new CustomEvent("bib:recovered", { detail: { sessionId: job.sessionId, ids: fallbackIds } }));
        } else if (!app.session || app.session.id === job.sessionId) {
          app.markRecovered(fallbackIds);
        }
      });
  }

  if (next.state !== "running" && !notified) {
    notified = true;
    // The modal shows its own summary; only announce jobs running in the background.
    if (job.minimized) {
      const toast = useApp.getState().toast;
      if (next.state === "done") {
        const base = i18n.t("recovery.trayRecoveredToast", {
          files: i18n.t("common.fileCount", { count: next.recovered + next.partial }),
          destination: job.destinationLabel,
        });
        const extra =
          next.failed.length > 0
            ? ` · ${i18n.t("recovery.trayFailedSuffix", { files: i18n.t("common.fileCount", { count: next.failed.length }) })}`
            : "";
        toast(`${base}${extra}`, next.failed.length > 0 ? "neutral" : "success");
      } else if (next.state === "failed") {
        toast(i18n.t("recovery.trayFailedToast", { destination: job.destinationLabel }), "error");
      }
    }
  }

  patchJob(jobId, (j) => ({ ...j, progress: next, deselected, notified }));

  if (next.state !== "running") {
    settled.add(jobId);
    release(jobId);
  }
}

export interface EnqueueRecoveryInput {
  plan: RecoveryPlan;
  files: Array<{ id: string; name: string }>;
  bytesTotal: number;
  label: string;
  destinationLabel: string;
  /** Start straight in the tray instead of the modal. */
  minimized?: boolean;
}

/** Starts a recovery job and tracks it until it finishes, whether or not the modal stays open. */
export async function enqueueRecoveryJob(input: EnqueueRecoveryInput): Promise<string> {
  const jobId = await bridge().startRecovery(input.plan);
  const job: RecoveryJob = {
    jobId,
    sessionId: input.plan.sessionId,
    label: input.label,
    destinationLabel: input.destinationLabel,
    submittedFiles: input.files,
    deselected: false,
    minimized: input.minimized ?? false,
    notified: false,
    progress: {
      jobId,
      state: "running",
      filesDone: 0,
      filesTotal: input.files.length,
      bytesDone: 0,
      bytesTotal: input.bytesTotal,
      currentFile: null,
      recovered: 0,
      partial: 0,
      skipped: 0,
      failed: [],
      destination: input.plan.destination,
      repaired: 0,
      resumed: 0,
    },
  };
  useRecoveryJobs.setState((s) => ({
    jobs: [...s.jobs.filter((j) => j.jobId !== jobId), job],
    collapsed: job.minimized ? false : s.collapsed,
  }));

  try {
    const un = await bridge().onRecoveryProgress(jobId, (p) => applyProgress(jobId, p));
    if (settled.has(jobId) || !getJob(jobId)) un();
    else subs.set(jobId, un);
  } catch (err) {
    useApp.getState().toast(i18n.t("recovery.trayFollowError", { message: errMsg(err) }), "error");
  }

  // Catch a finish that happened before the listener was attached (very small jobs).
  void bridge()
    .listJobs("recovery")
    .then((list) => {
      const last = list.find((j) => j.jobId === jobId)?.lastProgress as RecoveryProgress | undefined;
      if (last && typeof last === "object" && "filesDone" in last && last.state !== "running") applyProgress(jobId, last);
    })
    .catch(() => undefined);

  return jobId;
}

export async function cancelRecoveryJob(jobId: string) {
  try {
    await bridge().cancelJob(jobId);
  } catch (err) {
    useApp.getState().toast(errMsg(err), "error");
  }
  // Show "stopped" right away; the engine's own final event still wins if it arrives.
  patchJob(jobId, (j) => (j.progress.state === "running" ? { ...j, progress: { ...j.progress, state: "cancelled" }, notified: true } : j));
}

/** Moves a job into the tray (and makes sure the tray is visible). */
export function minimizeRecoveryJob(jobId: string) {
  if (!getJob(jobId)) return;
  patchJob(jobId, (j) => ({ ...j, minimized: true }));
  useRecoveryJobs.setState({ collapsed: false });
}

/** Removes a finished job from the tray. Running jobs are left alone. */
export function dismissRecoveryJob(jobId: string) {
  const job = getJob(jobId);
  if (!job || job.progress.state === "running") return;
  release(jobId);
  settled.delete(jobId);
  useRecoveryJobs.setState((s) => ({ jobs: s.jobs.filter((j) => j.jobId !== jobId) }));
}

/** Called when the modal stops showing a job: running jobs move to the tray, finished ones are cleared. */
export function releaseRecoveryJob(jobId: string) {
  const job = getJob(jobId);
  if (!job) return;
  if (job.progress.state === "running") minimizeRecoveryJob(jobId);
  else if (!job.minimized) dismissRecoveryJob(jobId);
}

/** Opens the Recovery modal on an existing job (full summary and failure list). */
export function openRecoveryJobDetails(jobId: string) {
  if (!getJob(jobId)) return;
  patchJob(jobId, (j) => ({ ...j, minimized: false }));
  useRecoveryJobs.setState({ pendingModalJobId: jobId });
  useApp.getState().setRecoveryOpen(true);
}

/** Read once by the Recovery modal when it opens. */
export function takePendingModalJob(): string | null {
  const id = useRecoveryJobs.getState().pendingModalJobId;
  if (id) useRecoveryJobs.setState({ pendingModalJobId: null });
  return id && getJob(id) ? id : null;
}

/* ------------------------------------------------------------------------- */
/* UI                                                                         */
/* ------------------------------------------------------------------------- */

const fracOf = (p: RecoveryProgress) => (p.bytesTotal ? p.bytesDone / p.bytesTotal : p.filesTotal ? p.filesDone / p.filesTotal : 1);

function useTrayJobs() {
  const jobs = useRecoveryJobs((s) => s.jobs);
  return jobs.filter((j) => j.minimized);
}

/** Floating bottom-end panel listing background recovery jobs. */
export function RecoveryTray() {
  const { t } = useTranslation();
  const jobs = useTrayJobs();
  const collapsed = useRecoveryJobs((s) => s.collapsed);
  const setCollapsed = useRecoveryJobs((s) => s.setCollapsed);
  if (jobs.length === 0 || collapsed) return null;

  const running = jobs.filter((j) => j.progress.state === "running").length;
  const finished = jobs.length - running;

  return (
    <section
      aria-label={t("recovery.trayAria")}
      className="anim-pop fixed end-4 bottom-4 z-40 flex max-h-[min(420px,60vh)] w-[340px] max-w-[calc(100vw-32px)] flex-col overflow-hidden rounded-[12px] border border-line-strong bg-raised shadow-pop"
    >
      <header className="flex items-center gap-2 border-b border-line py-2 pe-1.5 ps-3.5">
        {running > 0 ? (
          <span className="flex text-active">
            <Spinner size={13} />
          </span>
        ) : (
          <CheckCircle2 size={14} className="text-intact" />
        )}
        <h2 className="min-w-0 flex-1 truncate text-[12.5px] font-semibold">
          {running > 0
            ? running > 1
              ? t("recovery.recoveringInBackgroundCount", { count: running })
              : t("recovery.recoveringInBackground")
            : t("recovery.recoveryFinished")}
        </h2>
        {running === 0 && finished > 1 && (
          <Button size="sm" variant="ghost" onClick={() => jobs.forEach((j) => dismissRecoveryJob(j.jobId))}>
            {t("recovery.clearAll")}
          </Button>
        )}
        <IconButton size="sm" label={t("recovery.minimize")} onClick={() => setCollapsed(true)}>
          <ChevronDown size={15} />
        </IconButton>
      </header>
      <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto">
        {jobs
          .slice()
          .reverse()
          .map((j) => (
            <JobRow key={j.jobId} job={j} />
          ))}
      </div>
    </section>
  );
}

function JobRow({ job }: { job: RecoveryJob }) {
  const { t } = useTranslation();
  const p = job.progress;
  const running = p.state === "running";
  const frac = fracOf(p);
  const toast = useApp((s) => s.toast);

  const reveal = () => void bridge().revealPath(p.destination).catch((err) => toast(errMsg(err), "error"));

  return (
    <div className="flex flex-col gap-1.5 border-b border-line px-3.5 py-3 last:border-b-0">
      <div className="flex items-start gap-2">
        <span className="mt-0.5 flex shrink-0">
          {running ? (
            <Spinner size={13} />
          ) : p.state === "done" ? (
            <CheckCircle2 size={14} className="text-intact" />
          ) : p.state === "failed" ? (
            <AlertTriangle size={14} className="text-overwritten" />
          ) : (
            <CircleStop size={14} className="text-muted" />
          )}
        </span>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12.5px] font-medium">{job.label}</div>
          <div className="truncate text-[11px] text-subtle" title={p.destination}>
            {t("recovery.toDestination", { destination: job.destinationLabel })}
          </div>
        </div>
        {running ? (
          <span className="tnum shrink-0 font-mono text-[11px] text-muted" dir="ltr">
            {formatCount(p.filesDone)} / {formatCount(p.filesTotal)}
          </span>
        ) : (
          <IconButton size="sm" label={t("recovery.dismiss")} className="-mt-1 -me-1.5" onClick={() => dismissRecoveryJob(job.jobId)}>
            <X size={14} />
          </IconButton>
        )}
      </div>

      {running ? (
        <>
          <ProgressBar value={frac} />
          <div className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate text-[11.5px] text-subtle" dir="auto" title={p.currentFile ?? undefined}>
              {p.currentFile ?? t("common.preparing")}
            </span>
            <span className="tnum hidden shrink-0 font-mono text-[10.5px] text-subtle sm:inline" dir="ltr">{formatBytes(p.bytesDone)}</span>
            <Button size="sm" variant="ghost" className="-me-1.5" onClick={() => void cancelRecoveryJob(job.jobId)}>
              {t("common.cancel")}
            </Button>
          </div>
        </>
      ) : (
        <>
          <p className={cx("text-[11.5px]", p.state === "failed" ? "text-overwritten" : "text-muted")}>{summaryLine(p)}</p>
          <div className="flex items-center gap-1.5">
            <Button size="sm" icon={<FolderOpen size={13} />} onClick={reveal}>
              {getRevealLabel()}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => openRecoveryJobDetails(job.jobId)}>
              {t("recovery.details")}
            </Button>
          </div>
        </>
      )}
    </div>
  );
}

function summaryLine(p: RecoveryProgress): string {
  if (p.state === "failed") return i18n.t("recovery.trayErrorSummary");
  const parts = [i18n.t("recovery.summaryRecovered", { count: formatCount(p.recovered) })];
  if (p.partial > 0) parts.push(i18n.t("recovery.summaryPartial", { count: formatCount(p.partial) }));
  if (p.repaired > 0) parts.push(i18n.t("recovery.summaryRepaired", { count: formatCount(p.repaired) }));
  if ((p.resumed ?? 0) > 0) parts.push(i18n.t("recovery.summaryResumed", { count: formatCount(p.resumed) }));
  if (p.failed.length > 0) parts.push(i18n.t("recovery.summaryFailed", { count: formatCount(p.failed.length) }));
  if (p.state === "cancelled") parts.unshift(i18n.t("imager.stop"));
  return parts.join(" · ");
}

/** Tiny TopBar pill shown while the tray is minimized, so background jobs stay one click away. */
export function RecoveryTrayPill() {
  const { t } = useTranslation();
  const jobs = useTrayJobs();
  const collapsed = useRecoveryJobs((s) => s.collapsed);
  const setCollapsed = useRecoveryJobs((s) => s.setCollapsed);
  if (!collapsed || jobs.length === 0) return null;

  const running = jobs.filter((j) => j.progress.state === "running");
  let done = 0;
  let total = 0;
  for (const j of running) {
    done += j.progress.filesDone;
    total += j.progress.filesTotal;
  }
  const label =
    running.length > 0
      ? t("recovery.trayPillRunning", { done: formatCount(done), total: formatCount(total) })
      : t("recovery.trayPillDone");

  return (
    <button
      type="button"
      onClick={() => setCollapsed(false)}
      aria-label={label}
      title={label}
      className="flex h-7 shrink-0 items-center gap-1.5 rounded-full border border-line bg-sunken px-2.5 text-[11.5px] text-muted transition-colors hover:border-line-strong hover:text-fg"
    >
      {running.length > 0 ? (
        <>
          <span className="flex text-active">
            <Spinner size={12} />
          </span>
          <span className="tnum font-mono" dir="ltr">
            {formatCount(done)}/{formatCount(total)}
          </span>
          <span className="hidden h-1 w-10 overflow-hidden rounded-full bg-line md:block">
            <span className="block h-full rounded-full bg-accent transition-[width] duration-300" style={{ width: `${total ? (done / total) * 100 : 0}%` }} />
          </span>
        </>
      ) : (
        <>
          <CheckCircle2 size={13} className="text-intact" />
          <span>{t("recovery.recoveredStat")}</span>
        </>
      )}
    </button>
  );
}
