import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { CheckCircle2, Film, FolderOpen, Minimize2, OctagonAlert, ShieldAlert, AlertTriangle, X } from "lucide-react";
import { bridge, type ConflictStrategy, type DestinationCheck, type DestinationInfo, type FsEntry, type RecoveryProgress } from "@/api/bridge";
import { cancelRecoveryJob, enqueueRecoveryJob, minimizeRecoveryJob, releaseRecoveryJob, takePendingModalJob, useRecoveryJobs } from "@/components/RecoveryTray";
import { Button, Callout, IconButton, Modal, ProgressBar, Segmented, Spinner, Switch, Tag, cx } from "@/components/ui";
import { formatBytes, formatCount, isolateLtr } from "@/lib/format";
import { getRevealLabel } from "@/lib/platform";
import { descendantFiles, pathOf } from "@/state/derived";
import { useApp } from "@/state/store";

const LAST_DEST_KEY = "bib.lastRecoveryDest";
const VIDEO_RE = /\.(mp4|mov|m4v)$/i;

function readLastDest(): string | null {
  try {
    return localStorage.getItem(LAST_DEST_KEY);
  } catch {
    return null;
  }
}

function saveLastDest(path: string) {
  try {
    localStorage.setItem(LAST_DEST_KEY, path);
  } catch {
    /* storage unavailable: the folder just won't be remembered */
  }
}

export const usableDestination = (d: DestinationCheck) => d.writable && !d.sameDevice;
export const baseName = (path: string) => path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || path;

export type RecoverableFileSummary = Pick<FsEntry, "id" | "parentId" | "name" | "size" | "health">;

export function computeRecoveryStats(files: ReadonlyArray<RecoverableFileSummary>, includePartial: boolean) {
  let bytes = 0;
  let intact = 0;
  let partial = 0;
  let overwritten = 0;
  for (const f of files) {
    if (f.health === "overwritten") {
      overwritten++;
      continue;
    }
    if (f.health === "partial") {
      partial++;
      if (!includePartial) continue;
    } else intact++;
    bytes += f.size;
  }
  return { bytes, intact, partial, overwritten, recoverable: intact + (includePartial ? partial : 0) };
}

export function findHiddenDotFolders(
  files: ReadonlyArray<RecoverableFileSummary>,
  entries: Map<string, FsEntry>,
  includePartial: boolean,
): string[] {
  const found = new Set<string>();
  const checkedParents = new Set<string | null>();
  for (const f of files) {
    if (f.health === "overwritten" || (!includePartial && f.health === "partial")) continue;
    if (checkedParents.has(f.parentId)) continue;
    checkedParents.add(f.parentId);
    for (const anc of pathOf(entries, f.parentId)) {
      if (anc.name.startsWith(".")) found.add(anc.name);
    }
  }
  return [...found].sort((a, b) => {
    const aTrash = a.toLowerCase() === ".trashes" || a.toLowerCase() === ".trash" ? 0 : 1;
    const bTrash = b.toLowerCase() === ".trashes" || b.toLowerCase() === ".trash" ? 0 : 1;
    return aTrash - bTrash || a.localeCompare(b);
  });
}

export function computePendingDestBytes(
  jobs: ReadonlyArray<{ progress: Pick<RecoveryProgress, "state" | "destination" | "bytesTotal" | "bytesDone"> }>,
  destPath: string | null | undefined,
): number {
  if (!destPath) return 0;
  let sum = 0;
  for (const j of jobs) {
    if (j.progress.state !== "running") continue;
    if (j.progress.destination === destPath) {
      sum += Math.max(0, j.progress.bytesTotal - j.progress.bytesDone);
    }
  }
  return sum;
}

export function countOverlappingActiveFiles(
  jobs: ReadonlyArray<{ sessionId: string; progress: Pick<RecoveryProgress, "state">; submittedFiles: ReadonlyArray<{ id: string }> }>,
  sessionId: string | null | undefined,
  files: ReadonlyArray<{ id: string }>,
): number {
  if (!sessionId) return 0;
  const activeIds = new Set<string>();
  for (const j of jobs) {
    if (j.progress.state === "running" && j.sessionId === sessionId) {
      for (const f of j.submittedFiles) activeIds.add(f.id);
    }
  }
  if (activeIds.size === 0) return 0;
  let n = 0;
  for (const f of files) {
    if (activeIds.has(f.id)) n++;
  }
  return n;
}

const MAX_FAILURES_SHOWN = 200;

export function RecoveryModal() {
  const open = useApp((s) => s.recoveryOpen);
  // Mount the inner modal only while open: skips 500k-file selection memos when closed
  // and guarantees fresh per-open state (no carryover between sessions, no stale checkDestination).
  return open ? <RecoveryModalInner /> : null;
}

function RecoveryModalInner() {
  const { t } = useTranslation();
  const open = true;
  const setOpen = useApp((s) => s.setRecoveryOpen);
  const ids = useApp((s) => s.recoveryIds);
  const selection = useApp((s) => s.selection);
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const rev = useApp((s) => s.rev);
  // Paged mode keeps files out of `entries`: what is known of them lives in `fileMeta`.
  const fileMeta = useApp((s) => s.fileMeta);
  const session = useApp((s) => s.session);
  const devices = useApp((s) => s.devices);
  const toast = useApp((s) => s.toast);

  const [dest, setDest] = useState<DestinationCheck | null>(null);
  const [pendingPath, setPendingPath] = useState<string | null>(null);
  const [lastDest, setLastDest] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [checking, setChecking] = useState(false);
  const [conflict, setConflict] = useState<ConflictStrategy>("keepBoth");
  const [hierarchy, setHierarchy] = useState(true);
  const [unhideDotFolders, setUnhideDotFolders] = useState(true);
  const [timestamps, setTimestamps] = useState(true);
  const [includePartial, setIncludePartial] = useState(true);
  const [writeManifest, setWriteManifest] = useState(true);
  const [repairMedia, setRepairMedia] = useState(false);
  const [resume, setResume] = useState(false);
  const [referencePath, setReferencePath] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const allJobs = useRecoveryJobs((s) => s.jobs);
  const job = useMemo(() => (jobId ? (allJobs.find((j) => j.jobId === jobId) ?? null) : null), [allJobs, jobId]);
  const progress = job?.progress ?? null;

  // Refs so unmount cleanup and async callbacks always know whether this modal instance is still mounted.
  const jobRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  // Bumped whenever the user picks a folder, so a slow "last used" check can't override it.
  const pickSeq = useRef(0);

  const files = useMemo(() => {
    void rev;
    const list = ids ?? [...selection];
    const seen = new Set<string>();
    const out: Array<Pick<FsEntry, "id" | "parentId" | "name" | "size" | "health">> = [];
    for (const id of list) {
      const e = entries.get(id) ?? fileMeta.get(id);
      if (!e) continue;
      if (e.kind === "folder") {
        for (const fid of descendantFiles(children, entries, e.id)) {
          if (seen.has(fid)) continue;
          const f = entries.get(fid);
          if (f && f.kind === "file") {
            seen.add(fid);
            out.push(f);
          }
        }
      } else if (!seen.has(e.id)) {
        seen.add(e.id);
        out.push(e);
      }
    }
    return out;
  }, [ids, selection, entries, children, rev, fileMeta]);

  const stats = useMemo(() => computeRecoveryStats(files, includePartial), [files, includePartial]);

  const hasVideo = useMemo(() => files.some((f) => f.health !== "overwritten" && VIDEO_RE.test(f.name)), [files]);

  const hiddenFolders = useMemo(() => {
    void rev;
    return findHiddenDotFolders(files, entries, includePartial);
  }, [files, includePartial, entries, rev]);

  const hiddenFolderList = useMemo(() => {
    if (hiddenFolders.length <= 3) return hiddenFolders.join(", ");
    return `${hiddenFolders.slice(0, 3).join(", ")}, …`;
  }, [hiddenFolders]);

  const sampleDotFolder = hiddenFolders[0] ?? ".Trashes";
  const sampleUnhiddenFolder = `_${sampleDotFolder.slice(1)}`;

  useEffect(() => {
    mountedRef.current = true;
    const pending = takePendingModalJob();
    jobRef.current = pending;
    setJobId(pending);

    // Pre-select the folder used last time, when it's still a safe place to write.
    const last = readLastDest();
    setLastDest(last);
    const sessionId = useApp.getState().session?.id;
    if (!pending && last && sessionId) {
      const seq = pickSeq.current;
      setChecking(true);
      void bridge()
        .checkDestination(last, sessionId)
        .then((c) => {
          if (mountedRef.current && seq === pickSeq.current && usableDestination(c)) setDest(c);
        })
        .catch(() => undefined)
        .finally(() => mountedRef.current && seq === pickSeq.current && setChecking(false));
    }

    return () => {
      mountedRef.current = false;
      // Closing never stops a recovery: a running job moves to the tray, a finished one is cleared.
      const id = jobRef.current;
      jobRef.current = null;
      if (id) releaseRecoveryJob(id);
    };
  }, []);

  const sourceDevice = devices.find((d) => d.id === session?.deviceId);

  const choose = async (d: DestinationInfo | null) => {
    if (!d || !session) return;
    const seq = ++pickSeq.current;
    // Clear the previous destination immediately so the user sees the new folder at once
    // and can never start recovery into the stale folder while validation is in flight.
    setDest(null);
    setPendingPath(d.path);
    setChecking(true);
    try {
      const c = await bridge().checkDestination(d.path, session.id);
      if (!mountedRef.current || seq !== pickSeq.current) return;
      setDest(c);
      if (usableDestination(c)) {
        saveLastDest(c.path);
        setLastDest(c.path);
      }
    } catch (err) {
      if (mountedRef.current && seq === pickSeq.current) toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      if (mountedRef.current && seq === pickSeq.current) {
        setPendingPath(null);
        setChecking(false);
      }
    }
  };

  const pick = async () => {
    if (picking || starting) return;
    setPicking(true);
    let chosen: DestinationInfo | null = null;
    try {
      chosen = await bridge().pickDestination();
    } catch (err) {
      if (mountedRef.current) toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      if (mountedRef.current) setPicking(false);
    }
    if (chosen && mountedRef.current) {
      await choose(chosen);
    }
  };

  const pickReference = async () => {
    try {
      if (bridge().mode === "tauri") {
        const dialog = await import("@tauri-apps/plugin-dialog");
        const chosen = await dialog.open({
          title: "Choose a healthy video from the same camera",
          multiple: false,
          directory: false,
          filters: [{ name: "Videos", extensions: ["mp4", "MP4", "mov", "MOV", "m4v", "M4V"] }],
        });
        if (typeof chosen === "string") setReferencePath(chosen);
      } else {
        // Demo mode has no real file system to browse.
        setReferencePath("/Users/alex/Movies/Camera/GX010042.MP4");
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  // Account for bytes still being written by active background recovery jobs targeting the same folder.
  const pendingDestBytes = useMemo(() => computePendingDestBytes(allJobs, dest?.path), [allJobs, dest]);

  const overlappingActive = useMemo(() => countOverlappingActiveFiles(allJobs, session?.id, files), [allJobs, session, files]);

  const effectiveFree = dest?.freeBytes != null ? Math.max(0, dest.freeBytes - pendingDestBytes) : null;
  const noSpace = effectiveFree != null && effectiveFree < stats.bytes;
  const blocked = picking || checking || !dest || dest.sameDevice || !dest.writable || noSpace || stats.recoverable === 0;

  const start = async () => {
    if (!session || !dest || blocked) return;
    setStarting(true);
    try {
      const recoverFiles = files.filter((f) => f.health !== "overwritten" && (includePartial || f.health !== "partial"));
      saveLastDest(dest.path);
      setLastDest(dest.path);
      const id = await enqueueRecoveryJob({
        plan: {
          sessionId: session.id,
          entryIds: recoverFiles.map((f) => f.id),
          destination: dest.path,
          conflict,
          preserveHierarchy: hierarchy,
          unhideDotFolders: hierarchy && hiddenFolders.length > 0 ? unhideDotFolders : false,
          preserveTimestamps: timestamps,
          includePartial,
          writeManifest,
          repairMedia,
          referenceVideoPath: repairMedia && hasVideo ? referencePath : null,
          resume,
        },
        files: recoverFiles.map((f) => ({ id: f.id, name: f.name })),
        bytesTotal: stats.bytes,
        label: `${t("common.fileCount", { count: recoverFiles.length })}, ${formatBytes(stats.bytes)}`,
        destinationLabel: dest.label && dest.label !== dest.path ? dest.label : baseName(dest.path),
      });
      if (mountedRef.current) {
        jobRef.current = id;
        setJobId(id);
      } else {
        // The modal was closed (e.g. the scan was closed) while the job was starting.
        releaseRecoveryJob(id);
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      if (mountedRef.current) setStarting(false);
    }
  };

  const running = progress?.state === "running";
  const done = progress && progress.state !== "running";
  const close = () => setOpen(false);
  const runInBackground = () => {
    if (jobId) minimizeRecoveryJob(jobId);
    setOpen(false);
  };

  const recoverSummary = t("recovery.recoverSummary", { files: t("common.fileCount", { count: stats.recoverable }), size: isolateLtr(formatBytes(stats.bytes)) });
  const title = done
    ? progress.state === "done"
      ? t("recovery.complete")
      : progress.state === "failed"
        ? t("recovery.failed")
        : t("recovery.stopped")
    : running
      ? t("recovery.recoveringFiles")
      : recoverSummary;

  const shownPath = pendingPath ?? dest?.path ?? null;
  const showPath = shownPath !== null;

  return (
    <Modal
      open={open}
      onClose={close}
      dismissable={!starting}
      width={560}
      title={title}
      icon={done && progress.state === "done" ? <CheckCircle2 size={16} className="text-intact" /> : undefined}
      footer={
        done ? (
          <>
            <Button
              onClick={() =>
                void bridge()
                  .revealPath(progress.destination)
                  .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"))
              }
              icon={<FolderOpen size={14} />}
            >
              {getRevealLabel()}
            </Button>
            <Button variant="primary" onClick={close}>
              {t("common.done")}
            </Button>
          </>
        ) : running ? (
          <>
            <Button variant="ghost" onClick={() => jobId && void cancelRecoveryJob(jobId)}>
              {t("recovery.stopRecovery")}
            </Button>
            <Button variant="primary" icon={<Minimize2 size={14} />} onClick={runInBackground} data-autofocus>
              {t("recovery.runInBackground")}
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={close} disabled={starting}>
              {t("common.cancel")}
            </Button>
            <Button variant="primary" className="!bg-brand hover:!bg-brand-hover disabled:!bg-line-strong" disabled={blocked || starting} onClick={() => void start()} icon={starting ? <Spinner size={13} /> : undefined}>
              {recoverSummary}
            </Button>
          </>
        )
      }
    >
      {progress ? (
        <ProgressView p={progress} keptHiddenFolders={hierarchy && !unhideDotFolders ? hiddenFolders : []} />
      ) : (
        <div className="flex flex-col gap-5">
          <div className="grid grid-cols-3 gap-2">
            <Stat label={t("health.intact")} value={stats.intact} tone="intact" />
            <Stat label={t("health.partial")} value={stats.partial} tone="partial" />
            <Stat label={t("health.overwritten")} value={stats.overwritten} tone="overwritten" />
          </div>
          {stats.overwritten > 0 && <p className="-mt-3 text-[12px] text-muted">{t("recovery.overwrittenSkipped", { files: t("common.fileCount", { count: stats.overwritten }) })}</p>}
          {overlappingActive > 0 && (
            <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("recovery.alreadyInBackgroundTitle")}>
              {t("recovery.alreadyInBackgroundBody", { count: overlappingActive })}
            </Callout>
          )}

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("recovery.saveRecoveredTo")}</h3>
            <div className="flex min-w-0 items-center gap-2">
              <Button icon={<FolderOpen size={14} />} disabled={picking || starting} onClick={() => void pick()}>
                {showPath ? t("recovery.changeFolder") : t("recovery.chooseFolder")}
              </Button>
              {checking && <Spinner size={13} />}
              {shownPath && (
                <>
                  <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" title={shownPath} dir="ltr">
                    {shownPath}
                  </span>
                  {!checking && dest && dest.path === lastDest && <Tag tone="accent">{t("recovery.lastUsed")}</Tag>}
                </>
              )}
            </div>

            {dest?.sameDevice && (
              <Callout tone="danger" icon={<OctagonAlert size={16} />} title={t("recovery.sameDriveTitle", { device: dest.deviceName ?? sourceDevice?.name ?? "" })}>
                {t("recovery.sameDriveBody")}
              </Callout>
            )}
            {dest && !dest.sameDevice && noSpace && (
              <Callout tone="caution" icon={<AlertTriangle size={16} />} title={t("recovery.notEnoughSpaceTitle")}>
                {t("recovery.notEnoughSpaceBody", { needed: isolateLtr(formatBytes(stats.bytes)), available: isolateLtr(formatBytes(effectiveFree ?? 0)) })}
                {pendingDestBytes > 0 ? ` ${t("recovery.reservedByRunning", { reserved: isolateLtr(formatBytes(pendingDestBytes)) })}` : ""}.
              </Callout>
            )}
            {dest && !dest.writable && (
              <Callout tone="danger" icon={<ShieldAlert size={16} />} title={t("recovery.notWritableTitle")}>
                {t("recovery.notWritableBody")}
              </Callout>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("recovery.existingFiles")}</h3>
            <Segmented
              label={t("recovery.existingFiles")}
              value={conflict}
              onChange={setConflict}
              options={[
                { value: "keepBoth", label: t("recovery.keepBoth") },
                { value: "skip", label: t("recovery.skip") },
                { value: "overwrite", label: t("recovery.replace") },
              ]}
            />
          </section>

          <section className="flex flex-col gap-2.5 border-t border-line pt-4">
            <Switch checked={hierarchy} onChange={setHierarchy} label={t("recovery.keepHierarchy")} />
            {hierarchy && hiddenFolders.length > 0 && (
              <div className="flex flex-col gap-2.5 rounded-[9px] border border-line bg-sunken/60 px-3 py-2.5">
                <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("recovery.hiddenFoldersTitle", { folders: isolateLtr(hiddenFolderList) })}>
                  {t("recovery.hiddenFoldersBody")}
                </Callout>
                <Switch
                  checked={unhideDotFolders}
                  onChange={setUnhideDotFolders}
                  label={t("recovery.unhideDotFolders")}
                  description={t("recovery.unhideDotFoldersDesc", {
                    from: isolateLtr(sampleDotFolder),
                    to: isolateLtr(sampleUnhiddenFolder),
                  })}
                />
              </div>
            )}
            <Switch checked={timestamps} onChange={setTimestamps} label={t("recovery.keepTimestamps")} />
            <Switch checked={includePartial} onChange={setIncludePartial} label={t("recovery.includePartial")} />
            <Switch checked={writeManifest} onChange={setWriteManifest} label={t("recovery.writeManifest")} description={t("recovery.writeManifestDesc")} />
            <Switch checked={resume} onChange={setResume} label={t("recovery.resume")} description={t("recovery.resumeDesc")} />
            <Switch checked={repairMedia} onChange={setRepairMedia} label={t("recovery.repairMedia")} description={t("recovery.repairMediaDesc")} />
            {repairMedia && hasVideo && (
              <div className="flex flex-col gap-2 rounded-[9px] border border-line bg-sunken/60 px-3 py-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[12.5px] text-fg">
                      {t("recovery.referenceClip")} <span className="text-subtle">({t("common.optional")})</span>
                    </div>
                    <div className="mt-0.5 text-[11.5px] leading-snug text-muted">{t("recovery.referenceClipDesc")}</div>
                  </div>
                  <Button size="sm" icon={<Film size={13} />} onClick={() => void pickReference()}>
                    {referencePath ? t("recovery.changeEllipsis") : t("recovery.chooseEllipsis")}
                  </Button>
                </div>
                {referencePath && (
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted" title={referencePath} dir="ltr">
                      {referencePath}
                    </span>
                    <IconButton size="sm" label={t("recovery.removeReferenceClip")} onClick={() => setReferencePath(null)}>
                      <X size={13} />
                    </IconButton>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      )}
    </Modal>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone: "intact" | "partial" | "overwritten" }) {
  return (
    <div className="rounded-[9px] border border-line px-3 py-2">
      <div className="flex items-center gap-1.5 text-[11.5px] text-muted">
        <span className={cx("size-1.5 rounded-full", tone === "intact" && "bg-intact", tone === "partial" && "bg-partial", tone === "overwritten" && "bg-overwritten")} />
        {label}
      </div>
      <div className="tnum mt-0.5 font-mono text-[17px] font-medium">{formatCount(value)}</div>
    </div>
  );
}

function ProgressView({ p, keptHiddenFolders }: { p: RecoveryProgress; keptHiddenFolders: string[] }) {
  const { t } = useTranslation();
  const frac = p.bytesTotal ? p.bytesDone / p.bytesTotal : p.filesTotal ? p.filesDone / p.filesTotal : 1;
  if (p.state !== "running") {
    const hiddenList = keptHiddenFolders.length <= 3 ? keptHiddenFolders.join(", ") : `${keptHiddenFolders.slice(0, 3).join(", ")}, …`;
    return (
      <div className="flex flex-col gap-4">
        <p className="text-[13px]">
          {p.state === "done" ? `${t("recovery.savedTo")} ` : `${t("recovery.stoppedFilesIn")} `}
          <span className="font-mono text-[12px]" data-selectable dir="ltr">
            {p.destination}
          </span>
        </p>
        {keptHiddenFolders.length > 0 && (p.recovered > 0 || p.partial > 0) && (
          <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("recovery.keptHiddenFoldersNoteTitle")}>
            {t("recovery.keptHiddenFoldersNoteBody", { folders: isolateLtr(hiddenList) })}
          </Callout>
        )}
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Stat label={t("recovery.recoveredStat")} value={p.recovered} tone="intact" />
          <Stat label={t("health.partial")} value={p.partial} tone="partial" />
          <div className="rounded-[9px] border border-line px-3 py-2">
            <div className="text-[11.5px] text-muted">{t("recovery.skippedStat")}</div>
            <div className="tnum mt-0.5 font-mono text-[17px] font-medium">{formatCount(p.skipped)}</div>
          </div>
          <Stat label={t("recovery.failedStat")} value={p.failed.length} tone="overwritten" />
        </div>
        {(p.repaired > 0 || (p.resumed ?? 0) > 0) && (
          <div className="-mt-1 flex flex-col gap-0.5 text-[12px] text-muted">
            {p.resumed > 0 && <p>{t("recovery.resumedSummary", { count: p.resumed })}</p>}
            {p.repaired > 0 && <p>{t("recovery.repairedSummary", { count: p.repaired })}</p>}
          </div>
        )}
        {p.failed.length > 0 && (
          <div className="scroll-quiet max-h-32 overflow-y-auto rounded-[8px] border border-line">
            {p.failed.slice(0, MAX_FAILURES_SHOWN).map((f, i) => (
              <div key={i} className="flex justify-between gap-3 border-b border-line px-3 py-1.5 text-[12px] last:border-b-0">
                <span className="truncate" dir="ltr">
                  {f.name}
                </span>
                <span className="shrink-0 text-muted">{f.reason}</span>
              </div>
            ))}
            {p.failed.length > MAX_FAILURES_SHOWN && (
              <div className="bg-sunken/50 px-3 py-1.5 text-[11.5px] text-subtle">
                {t("recovery.moreFailures", { count: formatCount(p.failed.length - MAX_FAILURES_SHOWN) })}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-3 py-2">
      <ProgressBar value={frac} />
      <div className="flex justify-between font-mono text-[11.5px] text-muted">
        <span>{t("recovery.filesProgress", { done: formatCount(p.filesDone), total: formatCount(p.filesTotal) })}</span>
        <span dir="ltr">{t("recovery.bytesProgress", { done: isolateLtr(formatBytes(p.bytesDone)), total: isolateLtr(formatBytes(p.bytesTotal)) })}</span>
      </div>
      <div className="truncate text-[12px] text-subtle" dir="ltr">
        {p.currentFile ?? t("common.preparing")}
      </div>
      {(p.resumed ?? 0) > 0 && <p className="text-[12px] text-muted">{t("recovery.resumedProgress", { count: p.resumed })}</p>}
      <p className="mt-1 text-[12px] leading-snug text-muted">{t("recovery.backgroundHint")}</p>
    </div>
  );
}
