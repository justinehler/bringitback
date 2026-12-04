import { useEffect, useRef, useState } from "react";
import { CheckCircle2, FolderOpen, OctagonAlert, AlertTriangle, ShieldAlert } from "lucide-react";
import { bridge, type DestinationCheck, type ImagingProgress, type Unsubscribe } from "@/api/bridge";
import { DeviceIcon } from "@/components/common";
import { Button, Callout, Modal, ProgressBar, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { formatBytes, formatDuration, formatRate } from "@/lib/format";
import { isMac } from "@/lib/platform";
import { useApp } from "@/state/store";

/**
 * Copies a whole drive (or one partition) to an image file, sector by sector.
 * Recommended for failing drives: scan the copy, not the original.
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
  const [retries, setRetries] = useState<"0" | "1" | "3">("1");
  const [dest, setDest] = useState<DestinationCheck | null>(null);
  const [progress, setProgress] = useState<ImagingProgress | null>(null);
  const [busy, setBusy] = useState(false);
  const [openingImage, setOpeningImage] = useState(false);
  const unsub = useRef<Unsubscribe | null>(null);

  useEffect(() => {
    if (!open) return;
    setDeviceId(preset ?? null);
    setDest(null);
    setProgress(null);
    setOpeningImage(false);
    return () => {
      unsub.current?.();
      unsub.current = null;
    };
  }, [open, preset]);

  const device = devices.find((d) => d.id === deviceId);
  const ext = format === "dmg" ? "dmg" : "img";
  const noSpace = !!device && dest?.freeBytes != null && dest.freeBytes < device.size;
  const blocked = !device || !dest || dest.sameDevice || !dest.writable || noSpace;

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
      const jobId = await bridge().createDiskImage({ deviceId: device.id, partitionId: null, destination: dest.path, format, skipBadSectors: skipBad, readRetries: Number(retries) });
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
      onClose={() => !running && setOpen(false)}
      dismissable={!running}
      width={540}
      title={done ? "Disk image saved" : failed ? "Disk image failed" : cancelled ? "Disk image stopped" : running ? "Creating disk image…" : "Create disk image"}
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
              Create image
            </Button>
          </>
        )
      }
    >
      {progress ? (
        <div className="flex flex-col gap-3 py-1">
          <ProgressBar value={progress.bytesTotal ? progress.bytesDone / progress.bytesTotal : 0} tone={done ? "intact" : failed ? "overwritten" : "accent"} />
          <div className="flex flex-wrap justify-between gap-2 font-mono text-[11.5px] text-muted">
            <span>
              {formatBytes(progress.bytesDone)} of {formatBytes(progress.bytesTotal)}
            </span>
            {running && <span>{formatRate(progress.throughput)}</span>}
            {running && <span>{formatDuration(progress.throughput ? (progress.bytesTotal - progress.bytesDone) / progress.throughput : null)} left</span>}
          </div>
          <div className="text-[12.5px]">
            <span className={cx(progress.badSectors > 0 ? "text-partial" : "text-muted")}>
              {progress.badSectors > 0 ? `${progress.badSectors} unreadable sectors ${skipBad ? "skipped and filled with zeros" : "so far"}` : "No unreadable sectors so far"}
            </span>
          </div>
          <div className="truncate font-mono text-[11.5px] text-subtle" data-selectable>
            {progress.outputPath}
          </div>
          {failed && (
            <Callout tone="danger" icon={<OctagonAlert size={16} />} title="Imaging stopped by an error">
              {progress.error || "The drive stopped responding or the destination couldn't be written."}
            </Callout>
          )}
          {cancelled && <p className="text-[12.5px] text-muted">Stopped. The partial image is incomplete; delete it or start again.</p>}
        </div>
      ) : (
        <div className="flex flex-col gap-5">
          <p className="text-[12.5px] text-muted">Copies every sector to a file so you can scan the copy instead of a failing drive.</p>
          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">Drive to copy</h3>
            <div className="flex flex-col overflow-hidden rounded-[9px] border border-line" role="radiogroup" aria-label="Drive to copy">
              {devices.map((d) => {
                const sel = d.id === deviceId;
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
                    <span className="font-mono text-[11px] text-subtle">{formatBytes(d.size)}</span>
                  </button>
                );
              })}
            </div>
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
          </section>

          <section className="flex flex-col gap-3 border-t border-line pt-4">
            <Switch checked={skipBad} onChange={setSkipBad} label="Skip unreadable sectors" />
            <div className="flex items-center justify-between gap-4">
              <div className="text-[13px]">Read retries</div>
              <Segmented label="Read retries" size="sm" value={retries} onChange={setRetries} options={[{ value: "0", label: "0" }, { value: "1", label: "1" }, { value: "3", label: "3" }]} />
            </div>
          </section>
        </div>
      )}
    </Modal>
  );
}
