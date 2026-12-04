import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, FolderOpen, Info, OctagonAlert, RotateCcw, ShieldAlert } from "lucide-react";
import { bridge, type DestinationCheck, type ImagingPhase, type ImagingProgress, type Unsubscribe } from "@/api/bridge";
import { DeviceIcon } from "@/components/common";
import { Button, Callout, Modal, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDuration, formatRate } from "@/lib/format";
import { isMac } from "@/lib/platform";
import { useApp } from "@/state/store";

const MiB = 1024 * 1024;

type SkipSize = "1" | "64" | "256" | "0";
const SKIP_BYTES: Record<SkipSize, number> = { "1": MiB, "64": 64 * MiB, "256": 256 * MiB, "0": 0 };

const PHASE: Record<ImagingPhase, { label: string; tone: string; explain: string }> = {
  copying: {
    label: "Copying",
    tone: "bg-accent-soft text-accent",
    explain: "Copying everything that reads easily first. Slow or unreadable spots are skipped for now and revisited later, so the good data is safe before the drive gets any worse.",
  },
  trimming: {
    label: "Trimming",
    tone: "bg-active-soft text-active",
    explain: "Going back to the edges of the skipped spots to rescue the readable sectors right next to them.",
  },
  splitting: {
    label: "Splitting",
    tone: "bg-active-soft text-active",
    explain: "Breaking the remaining unreadable spots into smaller pieces and reading each one, sector by sector.",
  },
  retrying: {
    label: "Retrying",
    tone: "bg-partial-soft text-partial",
    explain: "Trying the last unreadable sectors again. Drives sometimes succeed on a second or third attempt.",
  },
  done: { label: "Done", tone: "bg-intact-soft text-intact", explain: "" },
};

/**
 * Copies a whole drive to an image file using a ddrescue-style multi-pass rescue:
 * easy areas first, then trimming, splitting and retrying the bad spots. Progress is
 * kept in a rescue map so an interrupted copy can resume. Recommended for failing
 * drives: scan the copy, not the original.
 */
export function ImagerModal() {
  const open = useApp((s) => s.imagerOpen);
  const preset = useApp((s) => s.imagerDeviceId);
  const setOpen = useApp((s) => s.setImagerOpen);
  const devices = useApp((s) => s.devices).filter((d) => d.media !== "image");
  const toast = useApp((s) => s.toast);
  const startScan = useApp((s) => s.startScan);
  const refreshDevices = useApp((s) => s.refreshDevices);

  const [deviceId, setDeviceId] = useState<string | null>(null);
  const [format, setFormat] = useState<"raw" | "dmg">("raw");
  const [skipBad, setSkipBad] = useState(true);
  const [retries, setRetries] = useState<"0" | "1" | "2" | "3" | "4" | "5">("1");
  const [skipSize, setSkipSize] = useState<SkipSize>("64");
  const [reverse, setReverse] = useState(false);
  const [mapfile, setMapfile] = useState("");
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [dest, setDest] = useState<DestinationCheck | null>(null);
  const [progress, setProgress] = useState<ImagingProgress | null>(null);
  const [busy, setBusy] = useState(false);
  const [openingImage, setOpeningImage] = useState(false);
  const unsub = useRef<Unsubscribe | null>(null);
  const wasOpen = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpen.current = false;
      unsub.current?.();
      unsub.current = null;
      return;
    }
    // Reset only on closed -> open transition so an open modal with an active rescue is never orphaned.
    if (!wasOpen.current) {
      wasOpen.current = true;
      setDeviceId(preset ?? null);
      setDest(null);
      setProgress(null);
      setOpeningImage(false);
      setMapfile("");
    }
  }, [open, preset]);

  useEffect(() => () => {
    unsub.current?.();
    unsub.current = null;
  }, []);

  const device = devices.find((d) => d.id === deviceId);
  const ext = format === "dmg" ? "dmg" : "img";
  const noSpace = !!device && dest?.freeBytes != null && dest.freeBytes < device.size;
  const blocked = !device || !dest || dest.sameDevice || !dest.writable || noSpace;
  const failingDrive = !!device?.smart && (device.smart.status === "failing" || device.smart.status === "warning" || device.smart.recommendImageFirst);
  const customised = mapfile.trim() !== "" || retries !== "1" || skipSize !== "64" || reverse || !skipBad;

  const chooseDest = async () => {
    if (!device) return;
    try {
      const d = await bridge().pickImageDestination(`${device.name}.${ext}`);
      if (d) setDest(await bridge().checkImageDestination(d.path, device.id));
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const start = async () => {
    if (blocked || !device || !dest || busy) return;
    setBusy(true);
    try {
      const jobId = await bridge().createDiskImage({
        deviceId: device.id,
        partitionId: null,
        destination: dest.path,
        format,
        skipBadSectors: skipBad,
        readRetries: Number(retries),
        maxRetries: Number(retries),
        mapfilePath: mapfile.trim() || null,
        skipSize: SKIP_BYTES[skipSize],
        reverse,
      });
      unsub.current?.();
      unsub.current = await bridge().onImagingProgress(jobId, (next) => {
        setProgress((prev) => {
          if (prev && prev.jobId === next.jobId && prev.state !== "running" && next.state === "running") {
            return prev;
          }
          return next;
        });
      });
      const initial: ImagingProgress = {
        jobId,
        state: "running",
        bytesDone: 0,
        bytesTotal: device.size,
        throughput: 0,
        badSectors: 0,
        outputPath: dest.path,
        phase: "copying",
        pass: 1,
        rescuedBytes: 0,
        nonTriedBytes: device.size,
        nonTrimmedBytes: 0,
        nonSplitBytes: 0,
        badBytes: 0,
        badAreas: 0,
        readRateBps: 0,
      };
      setProgress((prev) => prev ?? initial);
    } catch (err) {
      useApp.getState().handleActionError(err, () => void start());
    } finally {
      setBusy(false);
    }
  };

  const scanImage = async () => {
    if (!progress || openingImage) return;
    setOpeningImage(true);
    try {
      const img = await bridge().openDiskImage(progress.outputPath);
      setOpen(false);
      await refreshDevices();
      if (img) await startScan(img.id, img.partitions[0]?.id ?? null, "quick");
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setOpeningImage(false);
    }
  };

  const running = progress?.state === "running";
  const done = progress?.state === "done";
  const failed = progress?.state === "failed";
  const cancelled = progress?.state === "cancelled";
  const finished = !!progress && !running;

  return (
    <Modal
      open={open}
      onClose={() => !running && !busy && setOpen(false)}
      dismissable={!running && !busy}
      width={560}
      title={done ? "Disk image saved" : failed ? "Disk image failed" : cancelled ? "Disk image stopped" : running ? "Rescuing drive to an image…" : "Create disk image"}
      icon={done ? <CheckCircle2 size={16} className="text-intact" /> : failed ? <OctagonAlert size={16} className="text-overwritten" /> : undefined}
      footer={
        done ? (
          <>
            <Button onClick={() => setOpen(false)}>Close</Button>
            <Button variant="primary" disabled={openingImage} onClick={() => void scanImage()} icon={openingImage ? <Spinner size={13} /> : undefined}>
              Scan this image
            </Button>
          </>
        ) : finished ? (
          <Button variant="primary" onClick={() => setOpen(false)}>
            Close
          </Button>
        ) : running ? (
          <Button
            onClick={() => {
              void bridge()
                .cancelImaging(progress.jobId)
                .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"));
              setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
            }}
          >
            Stop
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" disabled={blocked || busy} onClick={() => void start()} icon={busy ? <Spinner size={13} /> : undefined}>
              {mapfile.trim() ? "Resume rescue" : "Create image"}
            </Button>
          </>
        )
      }
    >
      {progress ? (
        <RescueProgress progress={progress} retries={Number(retries)} />
      ) : (
        <div className="flex flex-col gap-5">
          <p className="text-[12.5px] text-muted">
            Copies every readable sector to a file so you can scan the copy instead of a struggling drive. Easy areas are copied first and bad spots are retried at the end.
          </p>
          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Drive to copy</h3>
            <div className="flex flex-col overflow-hidden rounded-[9px] border border-line" role="radiogroup" aria-label="Drive to copy">
              {devices.map((d) => {
                const sel = d.id === deviceId;
                const warn = d.smart && (d.smart.status === "failing" || d.smart.status === "warning");
                return (
                  <button
                    key={d.id}
                    type="button"
                    role="radio"
                    aria-checked={sel}
                    onClick={() => {
                      setDeviceId(d.id);
                      setDest(null);
                    }}
                    className={cx("flex items-center gap-3 border-b border-line px-3 py-2 text-left last:border-b-0", sel ? "bg-accent-soft" : "hover:bg-hover")}
                  >
                    <span className={cx("flex size-4 items-center justify-center rounded-full border", sel ? "border-accent" : "border-line-strong")}>{sel && <span className="size-2 rounded-full bg-accent" />}</span>
                    <span className="text-subtle">
                      <DeviceIcon device={d} size={16} />
                    </span>
                    <span className="min-w-0 flex-1 truncate text-[12.5px]">{d.name}</span>
                    {warn && <span className={cx("text-[11px] font-medium", d.smart?.status === "failing" ? "text-overwritten" : "text-partial")}>{d.smart?.status === "failing" ? "Failing" : "Wear warning"}</span>}
                    <span className="font-mono text-[11px] text-subtle">{formatBytes(d.size)}</span>
                  </button>
                );
              })}
            </div>
            {failingDrive && device?.smart?.summary && <span className="text-[11.5px] leading-snug text-partial">{device.smart.summary}</span>}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Image format</h3>
            {isMac ? (
              <Segmented
                label="Image format"
                value={format}
                onChange={(f) => {
                  setFormat(f);
                  setDest(null);
                }}
                options={[
                  { value: "raw", label: "Raw image (.img)" },
                  { value: "dmg", label: "Apple disk image (.dmg)" },
                ]}
              />
            ) : (
              <p className="text-[12.5px] text-muted">Raw image (.img), readable by BringItBack and other recovery tools.</p>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Save image to</h3>
            <div className="flex items-center gap-2">
              <Button icon={<FolderOpen size={14} />} disabled={!device} onClick={() => void chooseDest()}>
                Choose location…
              </Button>
              {dest && (
                <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" title={dest.path}>
                  {dest.path}
                </span>
              )}
            </div>
            {dest && dest.freeBytes != null && !dest.sameDevice && !noSpace && <span className="text-[11.5px] text-subtle">{formatBytes(dest.freeBytes)} free on {dest.deviceName}</span>}
            {dest?.sameDevice && (
              <Callout tone="danger" icon={<OctagonAlert size={16} />} title="Choose a different drive">
                An image can't be saved onto the drive it's copying.
              </Callout>
            )}
            {dest && !dest.writable && (
              <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Folder isn't writable">
                Choose another location or check permissions.
              </Callout>
            )}
            {noSpace && device && (
              <Callout tone="caution" icon={<AlertTriangle size={16} />} title="Not enough free space">
                The image needs {formatBytes(device.size)}; {formatBytes(dest?.freeBytes ?? 0)} is free there.
              </Callout>
            )}
            <p className="flex items-start gap-1.5 text-[11.5px] leading-snug text-subtle">
              <RotateCcw size={12} className="mt-0.5 shrink-0" />
              <span>
                Resumable: progress is kept in a small <span className="font-mono">.map</span> file next to the image, so you can stop and pick up later.
              </span>
            </p>
          </section>

          <section className="rounded-[9px] border border-line">
            <button
              type="button"
              onClick={() => setOptionsOpen((v) => !v)}
              aria-expanded={optionsOpen}
              className="flex w-full items-center gap-1.5 px-3 py-2 text-left text-[12.5px] font-medium text-muted transition-colors hover:text-fg"
            >
              <ChevronDown size={13} className={cx("transition-transform", !optionsOpen && "-rotate-90")} />
              Rescue options
              <span className="ml-auto text-[11px] font-normal text-subtle">{customised ? "Custom settings" : "Recommended defaults"}</span>
            </button>
            {optionsOpen && (
              <div className="flex flex-col gap-4 border-t border-line px-3 py-3.5">
                <label className="flex flex-col gap-1.5">
                  <span className="text-[12.5px] text-fg">Rescue map file</span>
                  <input
                    type="text"
                    spellCheck={false}
                    autoComplete="off"
                    value={mapfile}
                    onChange={(e) => setMapfile(e.target.value)}
                    placeholder={dest ? `${dest.path}.map (automatic)` : "Automatic, next to the image"}
                    className="h-8 rounded-[7px] border border-line-strong bg-surface px-2.5 font-mono text-[11.5px] outline-none placeholder:font-sans placeholder:text-[12px] placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
                  />
                  <span className="text-[11.5px] leading-snug text-subtle">To continue an earlier rescue, enter its .map file and save to the same image. Areas already copied are skipped.</span>
                </label>

                <Switch checked={skipBad} onChange={setSkipBad} label="Skip past bad spots" description="Jump over unreadable areas on the first pass and come back to them at the end. Recommended." />

                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0">
                    <div className="text-[13px] text-fg">Skip size</div>
                    <div className="mt-0.5 text-[12px] leading-snug text-muted">How far to jump after repeated read errors.</div>
                  </div>
                  <Segmented
                    label="Skip size"
                    size="sm"
                    value={skipSize}
                    onChange={setSkipSize}
                    options={[
                      { value: "1", label: "1 MiB" },
                      { value: "64", label: "64 MiB", title: "Default" },
                      { value: "256", label: "256 MiB" },
                      { value: "0", label: "Never", title: "Never skip ahead" },
                    ]}
                  />
                </div>

                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0">
                    <div className="text-[13px] text-fg">Retry passes</div>
                    <div className="mt-0.5 text-[12px] leading-snug text-muted">Extra attempts at sectors that still fail. More passes take longer.</div>
                  </div>
                  <Segmented
                    label="Retry passes"
                    size="sm"
                    value={retries}
                    onChange={setRetries}
                    options={(["0", "1", "2", "3", "4", "5"] as const).map((v) => ({ value: v, label: v }))}
                  />
                </div>

                <Switch checked={reverse} onChange={setReverse} label="Read backward first" description="Start from the end of the drive. Helps when a drive struggles or stalls near its beginning." />
              </div>
            )}
          </section>
        </div>
      )}
    </Modal>
  );
}

function RescueProgress({ progress: p, retries }: { progress: ImagingProgress; retries: number }) {
  const running = p.state === "running";
  const done = p.state === "done";
  const failed = p.state === "failed";
  const cancelled = p.state === "cancelled";
  const total = Math.max(1, p.bytesTotal);
  const pending = p.nonTrimmedBytes + p.nonSplitBytes;
  const rate = p.readRateBps || p.throughput;
  const phase = PHASE[p.phase] ?? PHASE.copying;
  const eta = running && p.phase === "copying" && rate > 0 ? Math.max(0, p.nonTriedBytes) / rate : null;
  const segments = [
    { key: "rescued", bytes: p.rescuedBytes, cls: "bg-intact", label: "Rescued" },
    { key: "pending", bytes: pending, cls: "bg-partial", label: "Skipped, to revisit" },
    { key: "bad", bytes: p.badBytes, cls: "bg-overwritten", label: "Unreadable" },
  ];

  return (
    <div className="flex flex-col gap-4 py-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className={cx("inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-[11.5px] font-medium", phase.tone)}>
          {running && <span className="size-1.5 animate-pulse rounded-full bg-current" />}
          {phase.label}
        </span>
        {running && p.phase !== "copying" && p.pass > 0 && (
          <span className="text-[11.5px] text-subtle">
            Pass {p.pass}
            {p.phase === "retrying" && retries > 0 ? ` of ${retries}` : ""}
          </span>
        )}
        <span className="ml-auto font-mono text-[11.5px] text-muted">{Math.floor((Math.min(p.rescuedBytes, total) / total) * 1000) / 10}% rescued</span>
      </div>

      <div>
        <div className="flex h-2 overflow-hidden rounded-full bg-line" role="progressbar" aria-valuenow={Math.round((p.bytesDone / total) * 100)} aria-valuemin={0} aria-valuemax={100} aria-label="Rescue progress">
          {segments.map((s) =>
            s.bytes > 0 ? <div key={s.key} className={cx("h-full transition-[width] duration-300 ease-out", s.cls)} style={{ width: `${Math.min(100, (s.bytes / total) * 100)}%`, minWidth: 2 }} /> : null,
          )}
        </div>
        <div className="mt-1.5 flex flex-wrap gap-x-3.5 gap-y-1 text-[11px] text-subtle">
          {segments.map((s) => (
            <span key={s.key} className="inline-flex items-center gap-1.5">
              <span className={cx("size-2 rounded-full", s.cls)} />
              {s.label}
            </span>
          ))}
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-line-strong" />
            Not read yet
          </span>
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-[9px] border border-line bg-sunken/50 px-3.5 py-3 sm:grid-cols-4">
        <Stat label="Rescued" value={formatBytes(p.rescuedBytes)} sub={`of ${formatBytes(p.bytesTotal)}`} />
        <Stat label="Read rate" value={running ? formatRate(rate) : "—"} sub={eta !== null ? `${formatDuration(eta)} left` : undefined} />
        <Stat label="Bad areas" value={formatCount(p.badAreas)} tone={p.badAreas > 0 ? "caution" : undefined} />
        <Stat label="Unreadable" value={formatBytes(p.badBytes)} tone={p.badBytes > 0 ? "danger" : undefined} sub={pending > 0 ? `${formatBytes(pending)} to revisit` : undefined} />
      </dl>

      {running && (
        <p className="flex items-start gap-2 text-[12.5px] leading-[1.5] text-muted">
          <Info size={14} className="mt-0.5 shrink-0 text-active" />
          <span>
            {phase.explain}
            {p.phase === "copying" && p.badAreas > 0 && ` ${formatCount(p.badAreas)} bad ${p.badAreas === 1 ? "area has" : "areas have"} been skipped so far.`}
          </span>
        </p>
      )}

      <div className="flex flex-col gap-1">
        <div className="truncate font-mono text-[11.5px] text-subtle" data-selectable title={p.outputPath}>
          {p.outputPath}
        </div>
        {p.mapfilePath && (
          <div className="truncate font-mono text-[11px] text-subtle" data-selectable title={p.mapfilePath}>
            map: {p.mapfilePath}
          </div>
        )}
      </div>

      {done && p.badBytes > 0 && (
        <Callout tone="caution" icon={<AlertTriangle size={16} />} title={`${formatBytes(p.badBytes)} couldn't be read`}>
          Those sectors are filled with zeros in the image; everything else was copied. You can scan the image now, or run the rescue again later with the same map file to retry just the bad spots.
        </Callout>
      )}
      {done && p.badBytes === 0 && (
        <Callout tone="success" icon={<CheckCircle2 size={16} />} title="Every sector was copied">
          The image is a complete copy. Scan it instead of the original drive.
        </Callout>
      )}
      {failed && (
        <Callout tone="danger" icon={<OctagonAlert size={16} />} title="Imaging stopped by an error">
          {p.error || "The drive stopped responding or the destination couldn't be written."}
          {p.mapfilePath ? " Progress so far is saved in the map file, so you can resume later." : ""}
        </Callout>
      )}
      {cancelled && (
        <p className="text-[12.5px] text-muted">
          {p.mapfilePath
            ? "Stopped. Progress is saved in the map file: start again with the same image and map file to continue where you left off."
            : "Stopped. The partial image is incomplete; delete it or start again."}
        </p>
      )}
    </div>
  );
}

function Stat({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: "caution" | "danger" }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] text-subtle">{label}</dt>
      <dd className={cx("mt-0.5 truncate font-mono text-[13px] font-medium", tone === "caution" ? "text-partial" : tone === "danger" ? "text-overwritten" : "text-fg")}>{value}</dd>
      {sub && <dd className="truncate text-[11px] text-subtle">{sub}</dd>}
    </div>
  );
}
