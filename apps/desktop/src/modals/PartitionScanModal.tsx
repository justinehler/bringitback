import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Lock, OctagonAlert, Plus, ScanSearch, SearchCheck } from "lucide-react";
import { bridge, type DeviceInfo, type PartitionScanProgress, type RecoveredPartition, type Unsubscribe } from "@/api/bridge";
import { DeviceIcon } from "@/components/common";
import { Button, Callout, FsPill, Modal, ProgressBar, Segmented, Spinner, Tag, cx } from "@/components/ui";
import { formatBytes, formatCount, hex } from "@/lib/format";
import { useApp } from "@/state/store";

type Depth = "smart" | "deep";

/** Ranges are matched by offset; the engine keys attached partitions the same way. */
const keyOf = (f: RecoveredPartition) => `${f.offset}:${f.length}`;

/**
 * Finds filesystems that are missing from a drive's partition table (deleted,
 * overwritten by a re-partition, or a damaged table) and attaches them so they
 * can be scanned like any other partition.
 */
export function PartitionScanModal({ open, deviceId: initialDeviceId, onClose }: { open: boolean; deviceId: string | null; onClose: () => void }) {
  const { t } = useTranslation();
  const devices = useApp((s) => s.devices);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const startScan = useApp((s) => s.startScan);
  const toast = useApp((s) => s.toast);

  const [deviceId, setDeviceId] = useState<string | null>(null);
  const [depth, setDepth] = useState<Depth>("smart");
  const [progress, setProgress] = useState<PartitionScanProgress | null>(null);
  const [starting, setStarting] = useState(false);
  const [adding, setAdding] = useState<string | null>(null);
  /** Found range key -> partition id it was attached as. */
  const [added, setAdded] = useState<Map<string, string>>(new Map());
  const unsub = useRef<Unsubscribe | null>(null);
  const wasOpen = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpen.current = false;
      unsub.current?.();
      unsub.current = null;
      return;
    }
    // Reset only on closed -> open transition, never while a search is already in flight.
    if (!wasOpen.current) {
      wasOpen.current = true;
      setDeviceId(initialDeviceId);
      setDepth("smart");
      setProgress(null);
      setAdding(null);
      setAdded(new Map());
    }
  }, [open, initialDeviceId]);

  useEffect(() => () => {
    unsub.current?.();
    unsub.current = null;
  }, []);

  // Physical drives and opened images; system disk images rarely hide lost partitions.
  const candidates = devices.filter((d) => d.media !== "image" || d.imagePath != null || d.virtualInfo);
  const device = devices.find((d) => d.id === deviceId);
  const running = progress?.state === "running";
  const finished = !!progress && !running;

  const startConfirmed = async () => {
    if (!device || starting) return;
    setStarting(true);
    setAdded(new Map());
    try {
      const jobId = await bridge().startPartitionScan(device.id, depth === "deep");
      unsub.current?.();
      unsub.current = await bridge().onPartitionScanProgress(jobId, (next) => {
        setProgress((prev) => (prev && prev.jobId === next.jobId && prev.state !== "running" && next.state === "running" ? prev : next));
      });
      setProgress(
        (prev) =>
          prev ?? { jobId, deviceId: device.id, deep: depth === "deep", state: "running", bytesDone: 0, bytesTotal: device.size, hits: 0, found: [], unreadableBytes: 0 },
      );
    } catch (err) {
      useApp.getState().handleActionError(err, () => void startConfirmed());
    } finally {
      setStarting(false);
    }
  };

  const start = () => {
    if (!device || starting) return;
    if (depth === "deep") useApp.getState().requestSmartGuard(device.id, () => void startConfirmed());
    else void startConfirmed();
  };

  const cancel = () => {
    if (!progress) return;
    void bridge()
      .cancelPartitionScan(progress.jobId)
      .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"));
    setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
  };

  const attach = async (f: RecoveredPartition) => {
    if (!device || adding) return;
    const key = keyOf(f);
    setAdding(key);
    try {
      const updated = await bridge().addRecoveredPartition(device.id, f.offset, f.length, f.label ?? null, f.fs !== "unknown" ? f.fs : null);
      const part = updated.partitions.find((p) => p.recovered && p.offset === f.offset) ?? updated.partitions.find((p) => p.offset === f.offset);
      setAdded((m) => new Map(m).set(key, part?.id ?? ""));
      await refreshDevices();
      toast(t("partitions.addedToast", { name: part?.name ?? f.label ?? f.kindLabel, device: device.name }), "success");
    } catch (err) {
      useApp.getState().handleActionError(err, () => void attach(f));
    } finally {
      setAdding(null);
    }
  };

  const scanNow = (partitionId: string) => {
    if (!device) return;
    onClose();
    void startScan(device.id, partitionId, "quick");
  };

  const found = progress?.found ?? [];
  const fraction = progress && progress.bytesTotal > 0 ? progress.bytesDone / progress.bytesTotal : 0;

  return (
    <Modal
      open={open}
      onClose={() => !running && !starting && onClose()}
      dismissable={!running && !starting}
      width={600}
      icon={<SearchCheck size={16} className="text-accent" />}
      title={
        running
          ? t("partitions.running")
          : finished
            ? found.length
              ? t("partitions.foundTitle", { partitions: t("common.partitionCount", { count: found.length }) })
              : t("partitions.finishedTitle")
            : t("partitions.title")
      }
      footer={
        running ? (
          <Button onClick={cancel}>{t("common.cancel")}</Button>
        ) : finished ? (
          <>
            <Button variant="ghost" onClick={() => setProgress(null)}>
              {t("partitions.searchAgain")}
            </Button>
            <Button variant="primary" onClick={onClose}>
              {t("common.done")}
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button variant="primary" disabled={!device || starting} onClick={() => void start()} icon={starting ? <Spinner size={13} /> : <ScanSearch size={14} />}>
              {t("partitions.startSearch")}
            </Button>
          </>
        )
      }
    >
      {!progress ? (
        <div className="flex flex-col gap-5">
          <p className="text-[12.5px] text-muted">{t("partitions.intro")}</p>
          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("partitions.driveToSearch")}</h3>
            <DevicePicker devices={candidates} value={deviceId} onChange={setDeviceId} />
          </section>
          <section className="flex flex-col gap-2">
            <h3 className="text-[12.5px] font-semibold">{t("partitions.searchDepth")}</h3>
            <Segmented
              label={t("partitions.searchDepth")}
              value={depth}
              onChange={setDepth}
              options={[
                { value: "smart", label: t("partitions.smartScan") },
                { value: "deep", label: t("partitions.deepScan") },
              ]}
            />
            <p className="text-[11.5px] leading-snug text-subtle">{depth === "smart" ? t("partitions.smartDesc") : t("partitions.deepDesc")}</p>
          </section>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <ProgressBar value={fraction} tone={progress.state === "done" ? "intact" : progress.state === "failed" ? "overwritten" : "accent"} />
            <div className="flex flex-wrap justify-between gap-2 font-mono text-[11.5px] text-muted">
              <span dir="ltr">{t("recovery.bytesProgress", { done: formatBytes(progress.bytesDone), total: formatBytes(progress.bytesTotal) })}</span>
              <span>
                {progress.deep ? t("partitions.deepScan") : t("partitions.smartScan")} · {t("common.candidateCount", { count: progress.hits })}
              </span>
            </div>
            {progress.unreadableBytes > 0 && <span className="text-[11.5px] text-partial">{t("partitions.unreadableSkipped", { size: formatBytes(progress.unreadableBytes) })}</span>}
          </div>

          {progress.state === "failed" && (
            <Callout tone="danger" icon={<OctagonAlert size={16} />} title={t("partitions.searchStopped")}>
              {progress.error || t("partitions.driveStoppedResponding")}
            </Callout>
          )}
          {progress.state === "cancelled" && <p className="text-[12.5px] text-muted">{t("partitions.searchCancelled")}</p>}

          {running && found.length === 0 && (
            <p className="flex items-center gap-2 text-[12.5px] text-muted">
              <Spinner size={13} /> {t("partitions.readingDrive", { name: device?.name ?? "" })}
            </p>
          )}

          {finished && found.length === 0 && progress.state === "done" && (
            <div className="rounded-[10px] border border-dashed border-line-strong px-5 py-8 text-center">
              <div className="text-[13.5px] font-medium">{t("partitions.noLostPartitions")}</div>
              <p className="mx-auto mt-1 max-w-[380px] text-[12.5px] text-muted">
                {progress.deep ? t("partitions.noLostDeepHint") : t("partitions.noLostSmartHint")}
              </p>
            </div>
          )}

          {found.length > 0 && (
            <div className="flex flex-col overflow-hidden rounded-[10px] border border-line">
              {found.map((f) => {
                const key = keyOf(f);
                const addedId = added.get(key);
                const existing = device?.partitions.find((p) => p.recovered && p.offset === f.offset);
                const attachedId = addedId || existing?.id || (f.attached ? "" : undefined);
                return (
                  <FoundRow
                    key={key}
                    f={f}
                    adding={adding === key}
                    disabled={adding !== null}
                    attachedId={attachedId}
                    onAdd={() => void attach(f)}
                    onScan={(pid) => scanNow(pid)}
                  />
                );
              })}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function FoundRow({
  f,
  adding,
  disabled,
  attachedId,
  onAdd,
  onScan,
}: {
  f: RecoveredPartition;
  adding: boolean;
  disabled: boolean;
  /** undefined = not attached; "" = attached but its id is unknown. */
  attachedId: string | undefined;
  onAdd: () => void;
  onScan: (partitionId: string) => void;
}) {
  const { t } = useTranslation();
  const conf =
    f.confidence >= 90
      ? { label: t("partitions.highConfidence"), cls: "bg-intact-soft text-intact" }
      : f.confidence >= 60
        ? { label: t("partitions.mediumConfidence"), cls: "bg-partial-soft text-partial" }
        : { label: t("partitions.lowConfidence"), cls: "bg-overwritten-soft text-overwritten" };
  return (
    <div className="grid grid-cols-1 items-center gap-x-4 gap-y-2 border-b border-line px-3.5 py-3 last:border-b-0 sm:grid-cols-[minmax(0,1fr)_auto]">
      <div className="flex min-w-0 items-start gap-3">
        <div className="w-[56px] shrink-0 pt-px">{f.fs !== "unknown" ? <FsPill fs={f.fs} /> : <Tag>{f.kindLabel}</Tag>}</div>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="truncate text-[13.5px] font-medium">{f.label || t("partitions.volumeFallback", { kind: f.kindLabel })}</span>
            <span className="font-mono text-[11.5px] text-muted" dir="ltr">
              {f.lengthExact ? "" : "≈ "}
              {formatBytes(f.length)}
            </span>
            <span className={cx("inline-flex h-5 items-center rounded-full px-2 text-[11px] font-medium", conf.cls)} title={`${f.confidence}%`}>
              {conf.label}
            </span>
            {f.encrypted && (
              <Tag tone="caution" icon={<Lock size={10.5} />}>
                {t("partitions.encrypted")}
              </Tag>
            )}
          </div>
          <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11.5px] text-subtle">
            <span className="font-mono" data-selectable dir="ltr">
              {hex(f.offset)} · {formatCount(f.offset)} B
            </span>
            <span>{f.inLiveTable ? t("partitions.alreadyInTable") : t("partitions.missingFromTable")}</span>
            {!f.lengthExact && <span>{t("partitions.sizeEstimated")}</span>}
          </div>
          {f.evidence.length > 0 && <div className="mt-0.5 truncate text-[11px] text-subtle">{t("partitions.foundBy", { evidence: f.evidence.join(", ") })}</div>}
        </div>
      </div>
      <div className="flex items-center gap-1.5 sm:justify-end">
        {f.inLiveTable ? (
          <span className="text-[12px] text-subtle">{t("partitions.listedAlready")}</span>
        ) : attachedId !== undefined ? (
          <>
            <span className="inline-flex items-center gap-1 text-[12px] text-intact">
              <Check size={13} /> {t("partitions.added")}
            </span>
            {attachedId && (
              <Button size="sm" variant="secondary" icon={<ScanSearch size={13} />} onClick={() => onScan(attachedId)}>
                {t("partitions.scanNow")}
              </Button>
            )}
          </>
        ) : (
          <Button size="sm" variant="secondary" disabled={disabled} icon={adding ? <Spinner size={13} /> : <Plus size={13} />} onClick={onAdd}>
            {t("partitions.addToDrive")}
          </Button>
        )}
      </div>
    </div>
  );
}

export function DevicePicker({ devices, value, onChange }: { devices: DeviceInfo[]; value: string | null; onChange: (id: string) => void }) {
  const { t } = useTranslation();
  if (devices.length === 0) return <p className="text-[12.5px] text-muted">{t("partitions.noDrivesConnected")}</p>;
  return (
    <div className="flex max-h-[220px] flex-col overflow-y-auto rounded-[9px] border border-line scroll-quiet" role="radiogroup" aria-label={t("partitions.driveToSearch")}>
      {devices.map((d) => {
        const sel = d.id === value;
        return (
          <button
            key={d.id}
            type="button"
            role="radio"
            aria-checked={sel}
            onClick={() => onChange(d.id)}
            className={cx("flex items-center gap-3 border-b border-line px-3 py-2 text-start last:border-b-0", sel ? "bg-accent-soft" : "hover:bg-hover")}
          >
            <span className={cx("flex size-4 shrink-0 items-center justify-center rounded-full border", sel ? "border-accent" : "border-line-strong")}>{sel && <span className="size-2 rounded-full bg-accent" />}</span>
            <span className="text-subtle">
              <DeviceIcon device={d} size={16} />
            </span>
            <span className="min-w-0 flex-1 truncate text-[12.5px]">{d.name}</span>
            <span className="hidden font-mono text-[11px] text-subtle sm:inline" dir="ltr">
              {d.media === "image" ? (d.virtualInfo ? "array" : "image") : d.node}
            </span>
            <span className="font-mono text-[11px] text-subtle" dir="ltr">
              {formatBytes(d.size)}
            </span>
          </button>
        );
      })}
    </div>
  );
}
