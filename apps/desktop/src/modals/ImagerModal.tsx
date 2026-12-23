import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, ChevronDown, Disc3, FolderOpen, Info, OctagonAlert, RotateCcw, ShieldAlert } from "lucide-react";
import { bridge, type DestinationCheck, type ImagingPhase, type ImagingProgress } from "@/api/bridge";
import { DeviceIcon } from "@/components/common";
import { Button, Callout, Modal, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDuration, formatRate, isolateLtr } from "@/lib/format";
import { isMac } from "@/lib/platform";
import { useBackgroundJob } from "@/lib/useBackgroundJob";
import { useApp } from "@/state/store";

const MiB = 1024 * 1024;

type SkipSize = "1" | "64" | "256" | "0";
const SKIP_BYTES: Record<SkipSize, number> = { "1": MiB, "64": 64 * MiB, "256": 256 * MiB, "0": 0 };

type MinReadRate = "0" | "256k" | "1m" | "5m";
const MIN_RATE_BPS: Record<MinReadRate, number | null> = {
  "0": null,
  "256k": 256 * 1024,
  "1m": MiB,
  "5m": 5 * MiB,
};
const SLOW_TIMEOUT_MS: Record<MinReadRate, number | null> = {
  "0": null,
  "256k": 3000,
  "1m": 2000,
  "5m": 1500,
};

const PHASE_META: Record<ImagingPhase, { labelKey: string; tone: string; explainKey: string }> = {
  copying: {
    labelKey: "imager.phaseCopying",
    tone: "bg-accent-soft text-accent",
    explainKey: "imager.phaseCopyingExplain",
  },
  trimming: {
    labelKey: "imager.phaseTrimming",
    tone: "bg-active-soft text-active",
    explainKey: "imager.phaseTrimmingExplain",
  },
  splitting: {
    labelKey: "imager.phaseSplitting",
    tone: "bg-active-soft text-active",
    explainKey: "imager.phaseSplittingExplain",
  },
  retrying: {
    labelKey: "imager.phaseRetrying",
    tone: "bg-partial-soft text-partial",
    explainKey: "imager.phaseRetryingExplain",
  },
  done: { labelKey: "imager.phaseDone", tone: "bg-intact-soft text-intact", explainKey: "" },
};

/**
 * Copies a whole drive to an image file using a ddrescue-style multi-pass rescue:
 * easy areas first, then trimming, splitting and retrying the bad spots. Progress is
 * kept in a rescue map so an interrupted copy can resume. Recommended for failing
 * drives: scan the copy, not the original.
 */
export function ImagerModal() {
  const { t } = useTranslation();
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
  const [minReadRate, setMinReadRate] = useState<MinReadRate>("0");
  const [pauseOnLatencyCliff, setPauseOnLatencyCliff] = useState(true);
  const [reverse, setReverse] = useState(false);
  const [mapfile, setMapfile] = useState("");
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [dest, setDest] = useState<DestinationCheck | null>(null);
  const [pendingPath, setPendingPath] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [checking, setChecking] = useState(false);
  const [openingImage, setOpeningImage] = useState(false);
  const wasOpen = useRef(false);
  const pickSeq = useRef(0);

  const device = devices.find((d) => d.id === deviceId);
  const isOptical = device?.media === "optical";
  const ext = isOptical ? "iso" : format === "dmg" ? "dmg" : "img";
  // The backend counts only what is still to be written (a resumed image already holds its rescued bytes).
  const noSpace = dest?.enoughSpace === false;
  const blocked = picking || checking || !device || !dest || dest.sameDevice || !dest.writable || noSpace;
  const failingDrive = !!device?.smart && (device.smart.status === "failing" || device.smart.status === "warning" || device.smart.recommendImageFirst);
  const defaultRetries = isOptical ? "2" : "1";
  const defaultSkipSize: SkipSize = isOptical ? "1" : "64";
  const customised =
    mapfile.trim() !== "" ||
    retries !== defaultRetries ||
    skipSize !== defaultSkipSize ||
    minReadRate !== "0" ||
    !pauseOnLatencyCliff ||
    reverse ||
    !skipBad;

  const job = useBackgroundJob<ImagingProgress, []>({
    open,
    startJob: () =>
      bridge().createDiskImage({
        deviceId: device!.id,
        partitionId: null,
        destination: dest!.path,
        format: isOptical ? "raw" : format,
        skipBadSectors: skipBad,
        readRetries: Number(retries),
        maxRetries: Number(retries),
        mapfilePath: mapfile.trim() || null,
        skipSize: SKIP_BYTES[skipSize],
        reverse,
        opticalProfile: isOptical ? true : null,
        minReadRateBps: MIN_RATE_BPS[minReadRate],
        slowReadTimeoutMs: SLOW_TIMEOUT_MS[minReadRate],
        pauseOnLatencyCliff,
      }),
    subscribe: (jobId, cb) => bridge().onImagingProgress(jobId, cb),
    cancelJob: (jobId) => bridge().cancelJob(jobId),
    initialProgress: (jobId) => ({
      jobId,
      state: "running",
      bytesDone: 0,
      bytesTotal: device!.size,
      throughput: 0,
      badSectors: 0,
      outputPath: dest!.path,
      phase: "copying",
      pass: 1,
      rescuedBytes: 0,
      nonTriedBytes: device!.size,
      nonTrimmedBytes: 0,
      nonSplitBytes: 0,
      badBytes: 0,
      badAreas: 0,
      readRateBps: 0,
    }),
    onStartError: (err, retry) => useApp.getState().handleActionError(err, retry),
    onCancelError: (err) => toast(err instanceof Error ? err.message : String(err), "error"),
  });
  const { progress, starting: busy, done, failed, cancelled, finished } = job;
  const running = progress?.state === "running";

  useEffect(() => {
    if (!open) {
      wasOpen.current = false;
      return;
    }
    // Reset only on closed -> open transition so an open modal with an active rescue is never orphaned.
    if (!wasOpen.current) {
      wasOpen.current = true;
      const presetDev = preset ? useApp.getState().devices.find((d) => d.id === preset) : undefined;
      const optical = presetDev?.media === "optical";
      setDeviceId(preset ?? null);
      setFormat("raw");
      setSkipBad(true);
      setRetries(optical ? "2" : "1");
      setSkipSize(optical ? "1" : "64");
      setMinReadRate("0");
      setPauseOnLatencyCliff(true);
      setReverse(false);
      pickSeq.current++;
      setDest(null);
      setPendingPath(null);
      setPicking(false);
      setChecking(false);
      job.reset();
      setOpeningImage(false);
      setMapfile("");
    }
  }, [open, preset, job.reset]);

  // A rescue map changes how much is left to write: check the destination again.
  const destPath = dest?.path;
  const checkedDeviceId = device?.id;
  useEffect(() => {
    if (!destPath || !checkedDeviceId) return;
    let live = true;
    const timer = setTimeout(() => {
      bridge()
        .checkImageDestination(destPath, checkedDeviceId, mapfile.trim() || null)
        .then((d) => {
          if (live) setDest(d);
        })
        .catch(() => undefined);
    }, 300);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [destPath, checkedDeviceId, mapfile]);

  const chooseDest = async () => {
    if (!device || picking || busy) return;
    setPicking(true);
    let d: Awaited<ReturnType<ReturnType<typeof bridge>["pickImageDestination"]>> = null;
    try {
      d = await bridge().pickImageDestination(`${device.name}.${ext}`);
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setPicking(false);
    }
    if (!d) return;
    const seq = ++pickSeq.current;
    setDest(null);
    setPendingPath(d.path);
    setChecking(true);
    try {
      const checked = await bridge().checkImageDestination(d.path, device.id, mapfile.trim() || null);
      if (seq === pickSeq.current) setDest(checked);
    } catch (err) {
      if (seq === pickSeq.current) toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      if (seq === pickSeq.current) {
        setPendingPath(null);
        setChecking(false);
      }
    }
  };

  const start = async () => {
    if (blocked || !device || !dest || busy) return;
    await job.start();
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

  return (
    <Modal
      open={open}
      onClose={() => !running && !busy && setOpen(false)}
      dismissable={!running && !busy}
      width={560}
      title={done ? t("imager.saved") : failed ? t("imager.failed") : cancelled ? t("imager.stopped") : running ? t("imager.running") : t("imager.title")}
      icon={done ? <CheckCircle2 size={16} className="text-intact" /> : failed ? <OctagonAlert size={16} className="text-overwritten" /> : undefined}
      footer={
        done ? (
          <>
            <Button onClick={() => setOpen(false)}>{t("common.close")}</Button>
            <Button variant="primary" disabled={openingImage} onClick={() => void scanImage()} icon={openingImage ? <Spinner size={13} /> : undefined}>
              {t("imager.scanThisImage")}
            </Button>
          </>
        ) : finished ? (
          <Button variant="primary" onClick={() => setOpen(false)}>
            {t("common.close")}
          </Button>
        ) : running ? (
          <Button onClick={job.cancel}>
            {t("imager.stop")}
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="primary" disabled={blocked || busy} onClick={() => void start()} icon={busy ? <Spinner size={13} /> : undefined}>
              {mapfile.trim() ? t("imager.resumeRescue") : t("imager.createImage")}
            </Button>
          </>
        )
      }
    >
      {progress ? (
        <RescueProgress progress={progress} retries={Number(retries)} />
      ) : (
        <div className="flex flex-col gap-5">
          <p className="text-[12.5px] text-muted">{t("imager.intro")}</p>
          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("imager.driveToCopy")}</h3>
            <div className="flex flex-col overflow-hidden rounded-[9px] border border-line" role="radiogroup" aria-label={t("imager.driveToCopy")}>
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
                      const optical = d.media === "optical";
                      pickSeq.current++;
                      setDeviceId(d.id);
                      setDest(null);
                      setPendingPath(null);
                      setChecking(false);
                      setRetries(optical ? "2" : "1");
                      setSkipSize(optical ? "1" : "64");
                      if (optical) setFormat("raw");
                    }}
                    className={cx("flex items-center gap-3 border-b border-line px-3 py-2 text-start last:border-b-0", sel ? "bg-accent-soft" : "hover:bg-hover")}
                  >
                    <span className={cx("flex size-4 items-center justify-center rounded-full border", sel ? "border-accent" : "border-line-strong")}>{sel && <span className="size-2 rounded-full bg-accent" />}</span>
                    <span className="text-subtle">
                      <DeviceIcon device={d} size={16} />
                    </span>
                    <span className="min-w-0 flex-1 truncate text-[12.5px]">{d.name}</span>
                    {warn && <span className={cx("text-[11px] font-medium", d.smart?.status === "failing" ? "text-overwritten" : "text-partial")}>{d.smart?.status === "failing" ? t("imager.failing") : t("imager.wearWarning")}</span>}
                    <span className="font-mono text-[11px] text-subtle" dir="ltr">
                      {formatBytes(d.size)}
                    </span>
                  </button>
                );
              })}
            </div>
            {failingDrive && device?.smart?.summary && <span className="text-[11.5px] leading-snug text-partial">{device.smart.summary}</span>}
            {isOptical && (
              <Callout tone="info" icon={<Disc3 size={15} />} title={t("imager.opticalProfileTitle")}>
                {t("imager.opticalProfileBody")}
              </Callout>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("imager.imageFormat")}</h3>
            {isOptical ? (
              <p className="text-[12.5px] text-muted">{t("imager.isoImageDesc")}</p>
            ) : isMac ? (
              <Segmented
                label={t("imager.imageFormat")}
                value={format}
                onChange={(f) => {
                  pickSeq.current++;
                  setFormat(f);
                  setDest(null);
                  setPendingPath(null);
                  setChecking(false);
                }}
                options={[
                  { value: "raw", label: t("imager.rawImage") },
                  { value: "dmg", label: t("imager.dmgImage") },
                ]}
              />
            ) : (
              <p className="text-[12.5px] text-muted">{t("imager.rawImageDesc")}</p>
            )}
          </section>

          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("imager.saveImageTo")}</h3>
            <div className="flex min-w-0 items-center gap-2">
              <Button icon={<FolderOpen size={14} />} disabled={!device || picking || busy} onClick={() => void chooseDest()}>
                {t("imager.chooseLocation")}
              </Button>
              {checking && <Spinner size={13} />}
              {(pendingPath ?? dest?.path) && (
                <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" title={pendingPath ?? dest?.path} dir="ltr">
                  {pendingPath ?? dest?.path}
                </span>
              )}
            </div>
            {dest && dest.freeBytes != null && !dest.sameDevice && !noSpace && (
              <span className="text-[11.5px] text-subtle">{t("imager.freeOnDevice", { size: isolateLtr(formatBytes(dest.freeBytes)), device: dest.deviceName })}</span>
            )}
            {dest?.sameDevice && (
              <Callout tone="danger" icon={<OctagonAlert size={16} />} title={t("imager.chooseDifferentDrive")}>
                {t("imager.cannotSaveOnSource")}
              </Callout>
            )}
            {dest && !dest.writable && (
              <Callout tone="danger" icon={<ShieldAlert size={16} />} title={t("recovery.notWritableTitle")}>
                {t("recovery.notWritableBody")}
              </Callout>
            )}
            {noSpace && device && (
              <Callout tone="caution" icon={<AlertTriangle size={16} />} title={t("recovery.notEnoughSpaceTitle")}>
                {t("imager.notEnoughSpaceBody", { needed: isolateLtr(formatBytes(device.size)), available: isolateLtr(formatBytes(dest?.freeBytes ?? 0)) })}
              </Callout>
            )}
            <p className="flex items-start gap-1.5 text-[11.5px] leading-snug text-subtle">
              <RotateCcw size={12} className="mt-0.5 shrink-0" />
              <span>{t("imager.resumableHint")}</span>
            </p>
          </section>

          <section className="rounded-[9px] border border-line">
            <button
              type="button"
              onClick={() => setOptionsOpen((v) => !v)}
              aria-expanded={optionsOpen}
              className="flex w-full items-center gap-1.5 px-3 py-2 text-start text-[12.5px] font-medium text-muted transition-colors hover:text-fg"
            >
              <ChevronDown size={13} className={cx("transition-transform", !optionsOpen && "-rotate-90 rtl:rotate-90")} />
              {t("imager.rescueOptions")}
              <span className="ms-auto text-[11px] font-normal text-subtle">{customised ? t("imager.customSettings") : t("imager.recommendedDefaults")}</span>
            </button>
            {optionsOpen && (
              <div className="flex flex-col gap-4 border-t border-line px-3 py-3.5">
                <label className="flex flex-col gap-1.5">
                  <span className="text-[12.5px] text-fg">{t("imager.mapFile")}</span>
                  <input
                    type="text"
                    dir="ltr"
                    spellCheck={false}
                    autoComplete="off"
                    value={mapfile}
                    onChange={(e) => setMapfile(e.target.value)}
                    placeholder={dest ? t("imager.mapFileAuto", { path: dest.path }) : t("imager.mapFilePlaceholder")}
                    className="h-8 rounded-[7px] border border-line-strong bg-surface px-2.5 font-mono text-[11.5px] outline-none placeholder:font-sans placeholder:text-[12px] placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
                  />
                  <span className="text-[11.5px] leading-snug text-subtle">{t("imager.mapFileHint")}</span>
                </label>

                <Switch checked={skipBad} onChange={setSkipBad} label={t("imager.skipBadSpots")} description={t("imager.skipBadSpotsDesc")} />

                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0">
                    <div className="text-[13px] text-fg">{t("imager.skipSize")}</div>
                    <div className="mt-0.5 text-[12px] leading-snug text-muted">{t("imager.skipSizeDesc")}</div>
                  </div>
                  <Segmented
                    label={t("imager.skipSize")}
                    size="sm"
                    value={skipSize}
                    onChange={setSkipSize}
                    options={[
                      { value: "1", label: "1 MiB", title: isOptical ? t("common.default") : undefined },
                      { value: "64", label: "64 MiB", title: !isOptical ? t("common.default") : undefined },
                      { value: "256", label: "256 MiB" },
                      { value: "0", label: t("imager.never"), title: t("imager.neverSkipTooltip") },
                    ]}
                  />
                </div>

                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0">
                    <div className="text-[13px] text-fg">{t("imager.retryPasses")}</div>
                    <div className="mt-0.5 text-[12px] leading-snug text-muted">{t("imager.retryPassesDesc")}</div>
                  </div>
                  <Segmented
                    label={t("imager.retryPasses")}
                    size="sm"
                    value={retries}
                    onChange={setRetries}
                    options={(["0", "1", "2", "3", "4", "5"] as const).map((v) => ({ value: v, label: v }))}
                  />
                </div>

                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <div className="min-w-0">
                    <div className="text-[13px] text-fg">{t("imager.minReadRate")}</div>
                    <div className="mt-0.5 text-[12px] leading-snug text-muted">{t("imager.minReadRateDesc")}</div>
                  </div>
                  <Segmented
                    label={t("imager.minReadRate")}
                    size="sm"
                    value={minReadRate}
                    onChange={setMinReadRate}
                    options={[
                      { value: "0", label: t("imager.off") },
                      { value: "256k", label: "256 KB/s" },
                      { value: "1m", label: "1 MB/s" },
                      { value: "5m", label: "5 MB/s" },
                    ]}
                  />
                </div>

                <Switch
                  checked={pauseOnLatencyCliff}
                  onChange={setPauseOnLatencyCliff}
                  label={t("imager.pauseOnLatencyCliff")}
                  description={t("imager.pauseOnLatencyCliffDesc")}
                />

                <Switch checked={reverse} onChange={setReverse} label={t("imager.readBackward")} description={t("imager.readBackwardDesc")} />
              </div>
            )}
          </section>
        </div>
      )}
    </Modal>
  );
}

function RescueProgress({ progress: p, retries }: { progress: ImagingProgress; retries: number }) {
  const { t } = useTranslation();
  const running = p.state === "running";
  const done = p.state === "done";
  const failed = p.state === "failed";
  const cancelled = p.state === "cancelled";
  const total = Math.max(1, p.bytesTotal);
  const pending = p.nonTrimmedBytes + p.nonSplitBytes;
  const rate = p.readRateBps || p.throughput;
  const phase = PHASE_META[p.phase] ?? PHASE_META.copying;
  const eta = running && p.phase === "copying" && rate > 0 ? Math.max(0, p.nonTriedBytes) / rate : null;
  const segments = [
    { key: "rescued", bytes: p.rescuedBytes, cls: "bg-intact", label: t("imager.rescued") },
    { key: "pending", bytes: pending, cls: "bg-partial", label: t("imager.skippedRevisit") },
    { key: "bad", bytes: p.badBytes, cls: "bg-overwritten", label: t("imager.unreadable") },
  ];

  return (
    <div className="flex flex-col gap-4 py-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className={cx("inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-[11.5px] font-medium", phase.tone)}>
          {running && <span className="size-1.5 animate-pulse rounded-full bg-current" />}
          {t(phase.labelKey)}
        </span>
        {running && p.phase !== "copying" && p.pass > 0 && (
          <span className="text-[11.5px] text-subtle">
            {p.phase === "retrying" && retries > 0 ? t("imager.passOfTotal", { pass: p.pass, total: retries }) : t("imager.passNumber", { pass: p.pass })}
          </span>
        )}
        <span className="ms-auto font-mono text-[11.5px] text-muted">{t("imager.percentRescued", { percent: Math.floor((Math.min(p.rescuedBytes, total) / total) * 1000) / 10 })}</span>
      </div>

      <div>
        <div className="flex h-2 overflow-hidden rounded-full bg-line" role="progressbar" aria-valuenow={Math.round((p.bytesDone / total) * 100)} aria-valuemin={0} aria-valuemax={100} aria-label={t("imager.rescued")}>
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
            {t("imager.notReadYet")}
          </span>
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-[9px] border border-line bg-sunken/50 px-3.5 py-3 sm:grid-cols-4">
        <Stat label={t("imager.rescued")} value={formatBytes(p.rescuedBytes)} sub={t("imager.ofTotal", { total: isolateLtr(formatBytes(p.bytesTotal)) })} />
        <Stat label={t("imager.readRate")} value={running ? formatRate(rate) : "—"} sub={eta !== null ? t("imager.durationLeft", { duration: isolateLtr(formatDuration(eta)) }) : undefined} />
        <Stat label={t("imager.badAreas")} value={formatCount(p.badAreas)} tone={p.badAreas > 0 ? "caution" : undefined} />
        <Stat label={t("imager.unreadable")} value={formatBytes(p.badBytes)} tone={p.badBytes > 0 ? "danger" : undefined} sub={pending > 0 ? t("imager.toRevisit", { size: isolateLtr(formatBytes(pending)) }) : undefined} />
      </dl>

      {running && (
        <p className="flex items-start gap-2 text-[12.5px] leading-[1.5] text-muted">
          <Info size={14} className="mt-0.5 shrink-0 text-active" />
          <span>
            {phase.explainKey ? t(phase.explainKey) : ""}
            {p.phase === "copying" && p.badAreas > 0 && ` ${t("imager.badAreasSkipped", { count: p.badAreas })}`}
          </span>
        </p>
      )}

      <div className="flex flex-col gap-1">
        <div className="truncate font-mono text-[11.5px] text-subtle" data-selectable dir="ltr" title={p.outputPath}>
          {p.outputPath}
        </div>
        {p.mapfilePath && (
          <div className="truncate font-mono text-[11px] text-subtle" data-selectable dir="ltr" title={p.mapfilePath}>
            map: {p.mapfilePath}
          </div>
        )}
      </div>

      {p.latencyCliff && (
        <Callout tone="caution" icon={<AlertTriangle size={16} />} title={t("imager.latencyCliffTitle")}>
          <span>
            {t("imager.latencyCliffBody", {
              baseline: formatCount(p.latencyCliff.baselineP50Ms),
              recent: formatCount(p.latencyCliff.recentP99Ms),
              count: p.latencyCliff.consecutiveSlow,
            })}
          </span>
          {p.latencyCliff.recommendation && <span className="mt-0.5 block text-fg/80">{p.latencyCliff.recommendation}</span>}
        </Callout>
      )}

      {p.skippedSlowBytes && p.skippedSlowBytes > 0 ? (
        <p className="text-[12px] text-muted">
          {t("imager.skippedSlowBytes", { size: isolateLtr(formatBytes(p.skippedSlowBytes)) })}
        </p>
      ) : null}

      {done && p.badBytes > 0 && (
        <Callout tone="caution" icon={<AlertTriangle size={16} />} title={t("imager.unreadableTitle", { size: isolateLtr(formatBytes(p.badBytes)) })}>
          {t("imager.unreadableBody")}
        </Callout>
      )}
      {done && p.badBytes === 0 && (
        <Callout tone="success" icon={<CheckCircle2 size={16} />} title={t("imager.completeTitle")}>
          {t("imager.completeBody")}
        </Callout>
      )}
      {failed && (
        <Callout tone="danger" icon={<OctagonAlert size={16} />} title={t("imager.errorTitle")}>
          {p.error || t("imager.errorFallback")}
          {p.mapfilePath ? ` ${t("imager.errorMapSaved")}` : ""}
        </Callout>
      )}
      {cancelled && <p className="text-[12.5px] text-muted">{p.mapfilePath ? t("imager.stoppedWithMap") : t("imager.stoppedNoMap")}</p>}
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
