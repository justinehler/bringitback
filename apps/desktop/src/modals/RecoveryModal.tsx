import { useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, Film, FolderOpen, HardDrive, Minimize2, OctagonAlert, ShieldAlert, AlertTriangle, X } from "lucide-react";
import { bridge, type ConflictStrategy, type DestinationCheck, type DestinationInfo, type RecoveryProgress } from "@/api/bridge";
import { cancelRecoveryJob, enqueueRecoveryJob, minimizeRecoveryJob, releaseRecoveryJob, takePendingModalJob, useRecoveryJobs } from "@/components/RecoveryTray";
import { Button, Callout, IconButton, Modal, ProgressBar, Segmented, Spinner, Switch, Tag, cx } from "@/components/ui";
import { formatBytes, formatCount } from "@/lib/format";
import { revealLabel } from "@/lib/platform";
import { descendantFiles } from "@/state/derived";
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

const usable = (d: DestinationCheck) => d.writable && !d.sameDevice;
const baseName = (path: string) => path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || path;

const MAX_FAILURES_SHOWN = 200;

export function RecoveryModal() {
  const open = useApp((s) => s.recoveryOpen);
  // Mount the inner modal only while open: skips 500k-file selection memos when closed
  // and guarantees fresh per-open state (no carryover between sessions, no stale checkDestination).
  return open ? <RecoveryModalInner /> : null;
}

function RecoveryModalInner() {
  const open = true;
  const setOpen = useApp((s) => s.setRecoveryOpen);
  const ids = useApp((s) => s.recoveryIds);
  const selection = useApp((s) => s.selection);
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const rev = useApp((s) => s.rev);
  const session = useApp((s) => s.session);
  const devices = useApp((s) => s.devices);
  const mode = useApp((s) => s.mode);
  const toast = useApp((s) => s.toast);

  const [suggested, setSuggested] = useState<DestinationInfo[]>([]);
  const [dest, setDest] = useState<DestinationCheck | null>(null);
  const [lastDest, setLastDest] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [conflict, setConflict] = useState<ConflictStrategy>("keepBoth");
  const [hierarchy, setHierarchy] = useState(true);
  const [timestamps, setTimestamps] = useState(true);
  const [includePartial, setIncludePartial] = useState(true);
  const [writeManifest, setWriteManifest] = useState(true);
  const [repairMedia, setRepairMedia] = useState(false);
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
    const out: NonNullable<ReturnType<typeof entries.get>>[] = [];
    for (const id of list) {
      const e = entries.get(id);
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
  }, [ids, selection, entries, children, rev]);

  const stats = useMemo(() => {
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
  }, [files, includePartial]);

  const hasVideo = useMemo(() => files.some((f) => f.health !== "overwritten" && VIDEO_RE.test(f.name)), [files]);

  useEffect(() => {
    mountedRef.current = true;
    const pending = takePendingModalJob();
    jobRef.current = pending;
    setJobId(pending);
    void bridge()
      .suggestedDestinations()
      .then((d) => mountedRef.current && setSuggested(d))
      .catch(() => undefined);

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
          if (mountedRef.current && seq === pickSeq.current && usable(c)) setDest(c);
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
    setChecking(true);
    try {
      const c = await bridge().checkDestination(d.path, session.id);
      if (!mountedRef.current || seq !== pickSeq.current) return;
      setDest(c);
      if (usable(c)) {
        saveLastDest(c.path);
        setLastDest(c.path);
      }
    } catch (err) {
      if (mountedRef.current) toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      if (mountedRef.current && seq === pickSeq.current) setChecking(false);
    }
  };

  const pick = async () => {
    try {
      await choose(await bridge().pickDestination());
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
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
  const pendingDestBytes = useMemo(() => {
    if (!dest) return 0;
    let sum = 0;
    for (const j of allJobs) {
      if (j.progress.state !== "running") continue;
      if (j.progress.destination === dest.path) {
        sum += Math.max(0, j.progress.bytesTotal - j.progress.bytesDone);
      }
    }
    return sum;
  }, [allJobs, dest]);

  const overlappingActive = useMemo(() => {
    if (!session) return 0;
    const activeIds = new Set<string>();
    for (const j of allJobs) {
      if (j.progress.state === "running" && j.sessionId === session.id) {
        for (const f of j.submittedFiles) activeIds.add(f.id);
      }
    }
    if (activeIds.size === 0) return 0;
    let n = 0;
    for (const f of files) {
      if (activeIds.has(f.id)) n++;
    }
    return n;
  }, [allJobs, session, files]);

  const effectiveFree = dest?.freeBytes != null ? Math.max(0, dest.freeBytes - pendingDestBytes) : null;
  const noSpace = effectiveFree != null && effectiveFree < stats.bytes;
  const blocked = !dest || dest.sameDevice || !dest.writable || noSpace || stats.recoverable === 0;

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
          preserveTimestamps: timestamps,
          includePartial,
          writeManifest,
          repairMedia,
          referenceVideoPath: repairMedia && hasVideo ? referencePath : null,
        },
        files: recoverFiles.map((f) => ({ id: f.id, name: f.name })),
        bytesTotal: stats.bytes,
        label: `${formatCount(recoverFiles.length)} ${recoverFiles.length === 1 ? "file" : "files"}, ${formatBytes(stats.bytes)}`,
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

  const title = done
    ? progress.state === "done"
      ? "Recovery complete"
      : progress.state === "failed"
        ? "Recovery failed"
        : "Recovery stopped"
    : running
      ? "Recovering files…"
      : `Recover ${formatCount(stats.recoverable)} ${stats.recoverable === 1 ? "file" : "files"}, ${formatBytes(stats.bytes)}`;

  const showPath = dest && !suggested.some((s) => s.path === dest.path);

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
              {revealLabel}
            </Button>
            <Button variant="primary" onClick={close}>
              Done
            </Button>
          </>
        ) : running ? (
          <>
            <Button variant="ghost" onClick={() => jobId && void cancelRecoveryJob(jobId)}>
              Stop recovery
            </Button>
            <Button variant="primary" icon={<Minimize2 size={14} />} onClick={runInBackground} data-autofocus>
              Run in background
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={close} disabled={starting}>
              Cancel
            </Button>
            <Button variant="primary" className="!bg-brand hover:!bg-brand-hover disabled:!bg-line-strong" disabled={blocked || starting} onClick={() => void start()} icon={starting ? <Spinner size={13} /> : undefined}>
              Recover {formatCount(stats.recoverable)} {stats.recoverable === 1 ? "file" : "files"}, {formatBytes(stats.bytes)}
            </Button>
          </>
        )
      }
    >
      {progress ? (
        <ProgressView p={progress} />
      ) : (
        <div className="flex flex-col gap-5">
          <div className="grid grid-cols-3 gap-2">
            <Stat label="Intact" value={stats.intact} tone="intact" />
            <Stat label="Partial" value={stats.partial} tone="partial" />
            <Stat label="Overwritten" value={stats.overwritten} tone="overwritten" />
          </div>
          {stats.overwritten > 0 && <p className="-mt-3 text-[12px] text-muted">{formatCount(stats.overwritten)} overwritten {stats.overwritten === 1 ? "file" : "files"} will be skipped.</p>}
          {overlappingActive > 0 && (
            <Callout tone="caution" icon={<AlertTriangle size={15} />} title="Already recovering in the background">
              {formatCount(overlappingActive)} of these {overlappingActive === 1 ? "file is" : "files are"} currently being recovered by an active background job.
            </Callout>
          )}

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Save recovered files to</h3>
            {mode === "mock" && suggested.length > 0 && (
              <div className="flex flex-col overflow-hidden rounded-[9px] border border-line" role="radiogroup" aria-label="Destination">
                {suggested.map((d) => {
                  const same = d.deviceId === session?.deviceId;
                  const sel = dest?.path === d.path;
                  return (
                    <button
                      key={d.path}
                      type="button"
                      role="radio"
                      aria-checked={sel}
                      onClick={() => void choose(d)}
                      className={cx("flex items-center gap-3 border-b border-line px-3 py-2 text-left last:border-b-0", sel ? "bg-accent-soft" : "hover:bg-hover")}
                    >
                      <span className={cx("flex size-4 items-center justify-center rounded-full border", sel ? "border-accent" : "border-line-strong")}>{sel && <span className="size-2 rounded-full bg-accent" />}</span>
                      <HardDrive size={15} className="text-subtle" />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5">
                          <span className="truncate text-[12.5px]">{d.label}</span>
                          {d.path === lastDest && <Tag tone="accent">Last used</Tag>}
                        </span>
                        <span className="block truncate text-[11px] text-subtle">
                          {d.deviceName}
                          {same && <span className="ml-1.5 text-overwritten">same drive as the scan</span>}
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-subtle">{d.freeBytes != null ? `${formatBytes(d.freeBytes)} free` : ""}</span>
                    </button>
                  );
                })}
              </div>
            )}
            <div className="flex min-w-0 items-center gap-2">
              <Button icon={<FolderOpen size={14} />} onClick={() => void pick()}>
                {showPath ? "Change folder…" : "Choose folder…"}
              </Button>
              {checking && <Spinner size={13} />}
              {showPath && (
                <>
                  <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" title={dest.path}>
                    {dest.path}
                  </span>
                  {dest.path === lastDest && <Tag tone="accent">Last used</Tag>}
                </>
              )}
            </div>

            {dest?.sameDevice && (
              <Callout tone="danger" icon={<OctagonAlert size={16} />} title={`Same drive as scan (${dest.deviceName ?? sourceDevice?.name ?? "source"})`}>
                Choose a folder on a different drive so recovered files don't overwrite lost data.
              </Callout>
            )}
            {dest && !dest.sameDevice && noSpace && (
              <Callout tone="caution" icon={<AlertTriangle size={16} />} title="Not enough free space">
                Needs {formatBytes(stats.bytes)} · {formatBytes(effectiveFree ?? 0)} available
                {pendingDestBytes > 0 ? ` (${formatBytes(pendingDestBytes)} reserved by running recovery)` : ""}.
              </Callout>
            )}
            {dest && !dest.writable && (
              <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Folder isn't writable">
                Choose another folder or check permissions.
              </Callout>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Existing files</h3>
            <Segmented
              label="Existing files"
              value={conflict}
              onChange={setConflict}
              options={[
                { value: "keepBoth", label: "Keep both" },
                { value: "skip", label: "Skip" },
                { value: "overwrite", label: "Replace" },
              ]}
            />
          </section>

          <section className="flex flex-col gap-2.5 border-t border-line pt-4">
            <Switch checked={hierarchy} onChange={setHierarchy} label="Keep folder structure" />
            <Switch checked={timestamps} onChange={setTimestamps} label="Keep original dates" />
            <Switch checked={includePartial} onChange={setIncludePartial} label="Include partial files" />
            <Switch checked={writeManifest} onChange={setWriteManifest} label="Write SHA-256 manifest" description="Saves checksums and a recovery report in the output folder." />
            <Switch
              checked={repairMedia}
              onChange={setRepairMedia}
              label="Attempt best-effort repair on damaged photos & videos"
              description="Damaged JPEGs and camera videos get a fixed copy saved next to them (name.repaired.ext); the recovered original is never changed."
            />
            {repairMedia && hasVideo && (
              <div className="flex flex-col gap-2 rounded-[9px] border border-line bg-sunken/60 px-3 py-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[12.5px] text-fg">
                      Reference clip from same camera <span className="text-subtle">(optional)</span>
                    </div>
                    <div className="mt-0.5 text-[11.5px] leading-snug text-muted">A healthy video shot on the same camera helps rebuild truncated MP4s.</div>
                  </div>
                  <Button size="sm" icon={<Film size={13} />} onClick={() => void pickReference()}>
                    {referencePath ? "Change…" : "Choose…"}
                  </Button>
                </div>
                {referencePath && (
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted" title={referencePath}>
                      {referencePath}
                    </span>
                    <IconButton size="sm" label="Remove reference clip" onClick={() => setReferencePath(null)}>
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

function ProgressView({ p }: { p: RecoveryProgress }) {
  const frac = p.bytesTotal ? p.bytesDone / p.bytesTotal : p.filesTotal ? p.filesDone / p.filesTotal : 1;
  if (p.state !== "running") {
    return (
      <div className="flex flex-col gap-4">
        <p className="text-[13px]">
          {p.state === "done" ? "Saved to " : "Stopped. Files recovered so far are in "}
          <span className="font-mono text-[12px]" data-selectable>
            {p.destination}
          </span>
        </p>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Stat label="Recovered" value={p.recovered} tone="intact" />
          <Stat label="Partial" value={p.partial} tone="partial" />
          <div className="rounded-[9px] border border-line px-3 py-2">
            <div className="text-[11.5px] text-muted">Skipped</div>
            <div className="tnum mt-0.5 font-mono text-[17px] font-medium">{formatCount(p.skipped)}</div>
          </div>
          <Stat label="Failed" value={p.failed.length} tone="overwritten" />
        </div>
        {p.repaired > 0 && (
          <p className="-mt-1 text-[12px] text-muted">
            Repaired {formatCount(p.repaired)} damaged {p.repaired === 1 ? "photo or video" : "photos and videos"}. Look for files ending in <span className="font-mono text-[11.5px]">.repaired</span>.
          </p>
        )}
        {p.failed.length > 0 && (
          <div className="scroll-quiet max-h-32 overflow-y-auto rounded-[8px] border border-line">
            {p.failed.slice(0, MAX_FAILURES_SHOWN).map((f, i) => (
              <div key={i} className="flex justify-between gap-3 border-b border-line px-3 py-1.5 text-[12px] last:border-b-0">
                <span className="truncate">{f.name}</span>
                <span className="shrink-0 text-muted">{f.reason}</span>
              </div>
            ))}
            {p.failed.length > MAX_FAILURES_SHOWN && (
              <div className="bg-sunken/50 px-3 py-1.5 text-[11.5px] text-subtle">
                …and {formatCount(p.failed.length - MAX_FAILURES_SHOWN)} more failures (see recovery-report.json in the destination folder).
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
        <span>
          {formatCount(p.filesDone)} of {formatCount(p.filesTotal)} files
        </span>
        <span>
          {formatBytes(p.bytesDone)} of {formatBytes(p.bytesTotal)}
        </span>
      </div>
      <div className="truncate text-[12px] text-subtle">{p.currentFile ?? "Preparing…"}</div>
      <p className="mt-1 text-[12px] leading-snug text-muted">You can keep browsing while this runs. Choose Run in background and progress moves to the corner of the window.</p>
    </div>
  );
}
