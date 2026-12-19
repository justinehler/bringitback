import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import {
  Boxes,
  ChevronDown,
  Copy,
  Disc3,
  FolderOpen,
  HardDriveDownload,
  History,
  Info,
  Layers,
  Lock,
  LockOpen,
  Play,
  RefreshCw,
  ScanSearch,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { bridge, type DeviceInfo, type OpticalSummary, type PartitionInfo, type RecentSessionInfo, type TriageFinding, type TriageReport } from "@/api/bridge";
import { Button, Callout, Checkbox, FsPill, IconButton, Modal, Spinner, Tag, cx } from "@/components/ui";
import { DeviceIcon } from "@/components/common";
import { FS_LABEL, encryptionLabel, formatBytes, formatCount, formatRelativeTime, isolateLtr } from "@/lib/format";
import { PartitionScanModal } from "@/modals/PartitionScanModal";
import { RaidModal, virtualKindInfo } from "@/modals/RaidModal";
import { loadSavedScan, openDiskImage } from "@/state/actions";
import { useApp } from "@/state/store";

/**
 * Detail of the `bib:open-tool` window event, used by the command palette to open
 * Home's power tools: `window.dispatchEvent(new CustomEvent("bib:open-tool", { detail: { tool: "raid" } }))`.
 * Home must be on screen (it owns these modals).
 */
export interface OpenToolDetail {
  tool: "raid" | "partitions";
  /** For "partitions": the drive to preselect. */
  deviceId?: string | null;
}

type DeepScanRequest = (device: DeviceInfo, partitionId: string | null) => void;

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

export function Home() {
  const { t } = useTranslation();
  const devices = useApp((s) => s.devices);
  const loading = useApp((s) => s.devicesLoading);
  const error = useApp((s) => s.devicesError);
  const refresh = useApp((s) => s.refreshDevices);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const startScan = useApp((s) => s.startScan);
  const requestSmartGuard = useApp((s) => s.requestSmartGuard);
  const [showSystemImages, setShowSystemImages] = useState(false);

  const [raidOpen, setRaidOpen] = useState(false);
  const [partScan, setPartScan] = useState<{ deviceId: string | null } | null>(null);
  const [wdUnlockDevice, setWdUnlockDevice] = useState<DeviceInfo | null>(null);
  const autoNameCarved = useApp((s) => s.autoNameCarved);
  const setAutoNameCarved = useApp((s) => s.setAutoNameCarved);

  useEffect(() => {
    const onOpenTool = (e: Event) => {
      const d = (e as CustomEvent<OpenToolDetail | OpenToolDetail["tool"]>).detail;
      const tool = typeof d === "string" ? d : d?.tool;
      if (tool === "raid") setRaidOpen(true);
      else if (tool === "partitions") setPartScan({ deviceId: typeof d === "object" ? (d?.deviceId ?? null) : null });
    };
    window.addEventListener("bib:open-tool", onOpenTool);
    return () => window.removeEventListener("bib:open-tool", onOpenTool);
  }, []);

  const requestDeepScan = useCallback<DeepScanRequest>(
    (device, partitionId) => {
      requestSmartGuard(device.id, () => void startScan(device.id, partitionId, "deep"));
    },
    [requestSmartGuard, startScan],
  );
  const findPartitions = useCallback((deviceId: string) => setPartScan({ deviceId }), []);

  const arrays = devices.filter((d) => d.virtualInfo);
  const physical = devices.filter((d) => d.media !== "image" && !d.virtualInfo);
  const openedImages = devices.filter((d) => d.media === "image" && d.imagePath != null && !d.virtualInfo);
  const systemImages = devices.filter((d) => d.media === "image" && d.imagePath == null && !d.virtualInfo);
  const card = (d: DeviceInfo) => (
    <DeviceCard
      key={d.id}
      device={d}
      onDeepScan={requestDeepScan}
      onFindPartitions={findPartitions}
      onUnlockWd={setWdUnlockDevice}
    />
  );

  const recent = useRecentSessions();
  const hasResumable = recent.items.some((r) => r.resumable && (r.status === "interrupted" || r.status === "paused"));
  const recentSection = recent.items.length > 0 && <RecentScans {...recent} />;

  return (
    <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto w-full max-w-[1000px] px-4 pt-6 pb-14 sm:px-8">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em]">{t("home.title")}</h1>
          <div className="flex flex-wrap items-center gap-2">
            <OpenImageButton />
            <Button icon={<FolderOpen size={14} />} onClick={() => void loadSavedScan()}>
              {t("home.loadScan")}
            </Button>
            <Button icon={<Copy size={14} />} onClick={() => setImagerOpen(true)}>
              {t("home.createImage")}
            </Button>
            <Button variant="ghost" icon={<Boxes size={14} />} title={t("home.raidLvmTooltip")} onClick={() => setRaidOpen(true)}>
              {t("home.raidLvm")}
            </Button>
            <IconButton label={t("home.refreshDrives")} onClick={() => void refresh()}>
              <RefreshCw size={15} className={cx(loading && "animate-spin")} />
            </IconButton>
          </div>
        </div>

        {hasResumable && <div className="mt-5">{recentSection}</div>}

        <div className="mt-5 flex flex-col gap-3.5">
          {error && (
            <Callout tone="danger" icon={<ShieldAlert size={16} />} title={t("home.couldNotListDrives")}>
              {error}{" "}
              <button type="button" className="font-medium text-accent hover:underline" onClick={() => void refresh()}>
                {t("common.retry")}
              </button>
            </Callout>
          )}
          {loading && devices.length === 0 && [0, 1, 2].map((i) => <div key={i} className="h-[120px] animate-pulse rounded-[12px] border border-line bg-surface" />)}
          {physical.map(card)}
          {arrays.length > 0 && <h2 className="mt-3 text-[12.5px] font-semibold text-muted">{t("home.raidLvmArrays")}</h2>}
          {arrays.map(card)}
          {openedImages.length > 0 && <h2 className="mt-3 text-[12.5px] font-semibold text-muted">{t("home.diskImages")}</h2>}
          {openedImages.map(card)}
          {systemImages.length > 0 && (
            <div className="mt-1 flex flex-col gap-3">
              <button
                type="button"
                onClick={() => setShowSystemImages((v) => !v)}
                className="flex w-fit items-center gap-1.5 rounded-[7px] px-2 py-1 text-[12px] text-subtle transition-colors hover:bg-hover hover:text-muted"
              >
                <ChevronDown size={13} className={cx("transition-transform", !showSystemImages && "-rotate-90 rtl:rotate-90")} />
                {showSystemImages ? t("home.hideSystemDiskImages") : t("home.showSystemDiskImages", { count: systemImages.length })}
              </button>
              {showSystemImages && systemImages.map(card)}
            </div>
          )}
          {!loading && !error && devices.length === 0 && (
            <div className="rounded-[12px] border border-dashed border-line-strong px-6 py-12 text-center">
              <div className="text-[14px] font-medium">{t("home.noDrivesDetected")}</div>
              <p className="mx-auto mt-1 text-[13px] text-muted">{t("home.noDrivesSubtitle")}</p>
            </div>
          )}
        </div>

        {!hasResumable && recentSection && <div className="mt-7">{recentSection}</div>}

        <div className="mt-7 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-[12px] text-subtle">
          <p className="flex items-center gap-2">
            <ShieldCheck size={14} className="shrink-0 text-intact" />
            {t("home.readOnlyNote")}
          </p>
          <label className="inline-flex cursor-default items-center gap-2 text-[12px] text-muted" title={t("home.autoNameCarvedDesc")}>
            <Checkbox checked={autoNameCarved} onChange={setAutoNameCarved} label={t("home.autoNameCarved")} />
            <span>{t("home.autoNameCarved")}</span>
          </label>
        </div>
      </div>

      <RaidModal open={raidOpen} onClose={() => setRaidOpen(false)} />
      <PartitionScanModal open={partScan !== null} deviceId={partScan?.deviceId ?? null} onClose={() => setPartScan(null)} />
      <WdBridgeUnlockModal device={wdUnlockDevice} onClose={() => setWdUnlockDevice(null)} />
    </div>
  );
}

/* ------------------------------ Recent scans ------------------------------ */

function useRecentSessions() {
  const { t } = useTranslation();
  const openSession = useApp((s) => s.openSession);
  const toast = useApp((s) => s.toast);
  const [items, setItems] = useState<RecentSessionInfo[]>([]);
  const [opening, setOpening] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    bridge()
      .listRecentSessions()
      .then((list) => live && setItems([...list].sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))))
      .catch(() => {
        /* Recent scans are a convenience; the drive list still works without them. */
      });
    return () => {
      live = false;
    };
  }, []);

  const open = async (item: RecentSessionInfo, resume: boolean) => {
    if (opening) return;
    setOpening(item.path);
    try {
      const s = await bridge().loadSession(item.path);
      if (!s) return;
      await openSession(s);
      if (resume && s.state === "paused") {
        const doResume = () => {
          void bridge()
            .resumeScan(s.id)
            .then(() => toast(t("home.scanResumed"), "success"))
            .catch((err) => useApp.getState().handleActionError(err, doResume));
        };
        if (s.mode === "deep") useApp.getState().requestSmartGuard(s.deviceId, doResume);
        else doResume();
      } else if (resume && s.state !== "running" && s.state !== "done") {
        toast(t("home.scanCannotContinue"), "neutral");
      }
    } catch (err) {
      useApp.getState().handleActionError(err, () => void open(item, resume));
    } finally {
      setOpening(null);
    }
  };

  const remove = async (item: RecentSessionInfo) => {
    setItems((list) => list.filter((r) => r.path !== item.path));
    try {
      await bridge().removeRecentSession(item.path);
    } catch (err) {
      toast(errText(err), "error");
    }
  };

  return { items, opening, open, remove };
}

function RecentStatus({ item }: { item: RecentSessionInfo }) {
  const { t } = useTranslation();
  const [label, cls] =
    item.status === "interrupted"
      ? [item.resumable ? t("home.statusInterruptedResumable") : t("home.statusInterrupted"), "bg-partial-soft text-partial"]
      : item.status === "paused"
        ? [t("home.statusPaused"), "bg-partial-soft text-partial"]
        : item.status === "running"
          ? [t("home.statusRunning"), "bg-active-soft text-active"]
          : item.status === "done"
            ? [t("home.statusCompleted"), "bg-intact-soft text-intact"]
            : [t("home.statusFailed"), "bg-overwritten-soft text-overwritten"];
  return <span className={cx("inline-flex h-5 shrink-0 items-center rounded-full px-2 text-[11px] font-medium whitespace-nowrap", cls)}>{label}</span>;
}

const RECENT_COLLAPSED = 3;

function RecentScans({ items, opening, open, remove }: ReturnType<typeof useRecentSessions>) {
  const { t } = useTranslation();
  const [showAll, setShowAll] = useState(false);
  const shown = showAll ? items : items.slice(0, RECENT_COLLAPSED);
  return (
    <section aria-label={t("home.recentScans")}>
      <h2 className="mb-2 flex items-center gap-1.5 text-[12.5px] font-semibold text-muted">
        <History size={13} />
        {t("home.recentScans")}
      </h2>
      <div className="overflow-hidden rounded-[12px] border border-line bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
        {shown.map((r) => {
          const canResume = r.resumable && (r.status === "interrupted" || r.status === "paused");
          const pct = r.status !== "done" && r.bytesScanned > 0 && r.bytesTotal > 0 ? Math.min(99, Math.floor((r.bytesScanned / r.bytesTotal) * 100)) : null;
          const busyHere = opening === r.path;
          const details = [
            t("common.fileCount", { count: r.entriesFound }),
            r.carvedFound > 0 ? t("home.carvedDetail", { count: formatCount(r.carvedFound) }) : null,
            pct !== null ? t("home.scannedPercent", { percent: pct }) : null,
            formatRelativeTime(r.updatedAt),
          ].filter(Boolean);
          return (
            <div key={r.path} className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-line px-4 py-2.5 last:border-b-0">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <div className="min-w-[52px] shrink-0">
                  <FsPill fs={r.fs} />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="truncate text-[13px] font-medium" dir="auto" title={r.path}>
                      {r.sourceLabel}
                    </span>
                    <span className="text-[11.5px] text-subtle">{r.mode === "deep" ? t("home.deepScan") : t("home.quickScan")}</span>
                    <RecentStatus item={r} />
                  </div>
                  <div className="mt-0.5 truncate text-[11.5px] text-muted">
                    {details.join(" · ")}
                    {!r.sourceAvailable && canResume && <span className="text-subtle"> · {t("home.reconnectToContinue")}</span>}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1">
                {canResume ? (
                  <>
                    <Button size="sm" variant="ghost" disabled={!!opening} onClick={() => void open(r, false)}>
                      {t("common.open")}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!!opening || !r.sourceAvailable}
                      title={r.sourceAvailable ? t("home.resumeTooltip") : t("home.reconnectTooltip")}
                      icon={busyHere ? <Spinner size={13} /> : <Play size={12} />}
                      onClick={() => void open(r, true)}
                    >
                      {t("home.resume")}
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="secondary" disabled={!!opening} icon={busyHere ? <Spinner size={13} /> : undefined} onClick={() => void open(r, false)}>
                    {t("common.open")}
                  </Button>
                )}
                <IconButton label={t("home.removeRecent")} size="sm" className="text-subtle" onClick={() => void remove(r)}>
                  <X size={14} />
                </IconButton>
              </div>
            </div>
          );
        })}
        {items.length > RECENT_COLLAPSED && (
          <button
            type="button"
            onClick={() => setShowAll((v) => !v)}
            className="flex w-full items-center gap-1.5 bg-sunken/40 px-4 py-1.5 text-start text-[11.5px] text-subtle transition-colors hover:bg-hover hover:text-muted"
          >
            <ChevronDown size={13} className={cx("transition-transform", !showAll && "-rotate-90 rtl:rotate-90")} />
            {showAll ? t("common.showFewer") : t("common.showMore", { count: items.length - RECENT_COLLAPSED })}
          </button>
        )}
      </div>
    </section>
  );
}

/* ------------------------------- Disk images ------------------------------ */

/** "Open disk image" with a small menu for Apple `.sparsebundle` folders (a plain folder on Linux and Windows). */
function OpenImageButton() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);

  const choose = (kind: "file" | "bundle") => {
    setOpen(false);
    void openDiskImage(kind);
  };

  return (
    <div ref={rootRef} className="relative flex">
      <Button icon={<Disc3 size={14} />} onClick={() => void openDiskImage("file")} className="rounded-e-none">
        {t("home.openDiskImage")}
      </Button>
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={t("home.moreImageOptions")}
        title={t("home.moreImageOptions")}
        onClick={() => setOpen((v) => !v)}
        className="-ms-px inline-flex h-8 w-7 items-center justify-center rounded-e-[7px] border border-line-strong bg-raised text-muted shadow-[0_1px_0_rgba(0,0,0,0.04)] transition-colors hover:bg-hover hover:text-fg"
      >
        <ChevronDown size={13} />
      </button>
      {open && (
        <div role="menu" className="anim-pop absolute top-[calc(100%+6px)] start-0 z-40 w-[250px] overflow-hidden rounded-[10px] border border-line-strong bg-raised p-1 shadow-pop">
          <button type="button" role="menuitem" onClick={() => choose("file")} className="flex w-full items-start gap-2.5 rounded-[7px] px-2.5 py-1.5 text-start hover:bg-hover">
            <Disc3 size={14} className="mt-0.5 shrink-0 text-subtle" />
            <span className="min-w-0">
              <span className="block text-[12.5px] text-fg">{t("home.openImageFile")}</span>
              <span className="block text-[11px] text-subtle">{t("home.openImageFileDesc")}</span>
            </span>
          </button>
          <button type="button" role="menuitem" onClick={() => choose("bundle")} className="flex w-full items-start gap-2.5 rounded-[7px] px-2.5 py-1.5 text-start hover:bg-hover">
            <FolderOpen size={14} className="mt-0.5 shrink-0 text-subtle" />
            <span className="min-w-0">
              <span className="block text-[12.5px] text-fg">{t("home.openSparseBundle")}</span>
              <span className="block text-[11px] text-subtle">{t("home.openSparseBundleDesc")}</span>
            </span>
          </button>
        </div>
      )}
    </div>
  );
}

/* --------------------------------- Drives --------------------------------- */

function formatOpticalSummary(s: OpticalSummary, t: TFunction): string | null {
  if (s.audioTracks > 0 && s.dataTracks === 0 && s.sessions <= 1) {
    return [s.format || FS_LABEL.audiocd, t("home.opticalTracks", { count: s.audioTracks })].join(" · ");
  }
  const parts: string[] = [];
  if (s.format) parts.push(s.format);
  if (s.sessions > 0) parts.push(t("home.opticalSessions", { count: s.sessions }));
  if (s.dataTracks > 0) parts.push(t("home.opticalDataTracks", { count: s.dataTracks }));
  if (s.audioTracks > 0) parts.push(t("home.opticalAudioTracks", { count: s.audioTracks }));
  return parts.length > 0 ? parts.join(" · ") : null;
}

function DeviceCard({
  device,
  onDeepScan,
  onFindPartitions,
  onUnlockWd,
}: {
  device: DeviceInfo;
  onDeepScan: DeepScanRequest;
  onFindPartitions: (deviceId: string) => void;
  onUnlockWd: (device: DeviceInfo) => void;
}) {
  const { t } = useTranslation();
  const startingTarget = useApp((s) => s.startingScanTarget);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const refresh = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const [showSystem, setShowSystem] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [triage, setTriage] = useState<TriageReport | null>(null);
  const [triaging, setTriaging] = useState(false);

  useEffect(() => {
    setTriage(null);
  }, [device.id]);

  const canTriage = !device.virtualInfo && device.media !== "optical";
  const isSmr = Boolean(device.isSmr || device.smart?.isSmr);
  const smrReason = device.smrReason ?? device.smart?.smrReason ?? undefined;
  const triageFindings = triage?.findings ?? [];

  const virtual = device.virtualInfo;
  const visiblePartitions = device.partitions.filter((p) => p.role !== "System");
  const systemPartitions = device.partitions.filter((p) => p.role === "System");
  const shown = showSystem ? device.partitions : visiblePartitions.length > 0 ? visiblePartitions : device.partitions;
  const mediaLabel =
    device.media === "image"
      ? t("home.mediaDiskImage")
      : device.media === "optical"
        ? t("home.mediaOptical")
        : device.media === "ssd"
          ? t("home.mediaSsd")
          : device.media === "hdd"
            ? t("home.mediaHdd")
            : t("home.mediaFlash");
  const subtitle = virtual
    ? `${virtual.detail} · ${formatBytes(device.size)} · ${t("home.readOnly")}`
    : device.media === "image"
      ? (device.imagePath ?? t("home.virtualDiskImage", { size: isolateLtr(formatBytes(device.size)) }))
      : `${device.isInternal ? t("home.internal") : t("home.external")} · ${mediaLabel} · ${formatBytes(device.size)}`;
  const opticalBadge = device.opticalSummary ? formatOpticalSummary(device.opticalSummary, t) : null;
  const busy = startingTarget !== null;
  const startingWhole = startingTarget === `${device.id}:whole`;

  const removeArray = async () => {
    setRemoving(true);
    try {
      await bridge().removeVirtualDevice(device.id);
      await refresh();
      toast(t("home.removedArrayToast", { name: device.name }), "success");
    } catch (err) {
      toast(errText(err), "error");
      setRemoving(false);
    }
  };

  const runQuickTriage = async () => {
    if (!canTriage || triaging || busy) return;
    setTriaging(true);
    try {
      const report = await bridge().runPrescanTriage(device.id, null);
      setTriage(report && report.findings.length > 0 ? report : null);
      if (!report || report.findings.length === 0) {
        toast(t("triage.noIssuesFoundToast"), "success");
      }
    } catch (err) {
      toast(errText(err), "error");
    } finally {
      setTriaging(false);
    }
  };

  return (
    <section className="overflow-hidden rounded-[12px] border border-line bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.04)]" aria-label={device.name}>
      <div className="flex flex-wrap items-center gap-x-3.5 gap-y-2.5 px-4 py-3">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-sunken text-muted ring-1 ring-line">
          {virtual ? <Boxes size={18} strokeWidth={1.6} /> : <DeviceIcon device={device} size={18} />}
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-[14px] font-semibold tracking-[-0.01em]" dir="auto">{device.name}</h3>
            {virtual && (
              <span title={t("home.assembledTooltip", { about: virtualKindInfo(virtual.kind).about, members: t("common.memberCount", { count: virtual.memberIds.length }) })}>
                <Tag tone="active" icon={<Boxes size={10.5} />}>
                  {virtualKindInfo(virtual.kind).label}
                </Tag>
              </span>
            )}
            {device.advisories.some((a) => a.code === "degradedPool") && (
              <span title={t("home.degradedPoolTooltip")}>
                <Tag tone="caution" icon={<ShieldAlert size={10.5} />}>
                  {t("home.degradedPool")}
                </Tag>
              </span>
            )}
            {device.smart?.recommendImageFirst && <Tag tone="caution">{device.smart.status === "failing" ? t("home.driveFailing") : t("home.smartWarning")}</Tag>}
            {isSmr && (
              <span title={smrReason ?? t("triage.smrTooltip")}>
                <Tag tone="caution">{t("triage.smrBadge")}</Tag>
              </span>
            )}
            {device.trim.enabled && <Tag tone="caution">{t("home.trimOn")}</Tag>}
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-muted">
            <span className="truncate" dir={device.media === "image" && device.imagePath ? "ltr" : "auto"}>{subtitle}</span>
            {opticalBadge && (
              <span className="inline-flex h-[18px] items-center rounded-[5px] bg-hover px-1.5 text-[11px] font-medium text-muted">
                {opticalBadge}
              </span>
            )}
            {device.media !== "image" && (
              <span className="hidden font-mono text-[11px] text-subtle sm:inline" dir="ltr" data-selectable>
                {device.node}
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1">
          {virtual ? (
            <Button size="sm" variant="ghost" disabled={busy || removing} icon={removing ? <Spinner size={13} /> : <X size={14} />} title={t("home.removeArrayTooltip")} onClick={() => void removeArray()}>
              {t("common.remove")}
            </Button>
          ) : (
            device.media !== "image" && (
              <Button size="sm" variant="ghost" disabled={busy} icon={<HardDriveDownload size={14} />} title={t("home.imageTooltip")} onClick={() => setImagerOpen(true, device.id)}>
                {t("home.image")}
              </Button>
            )
          )}
          {canTriage && (
            <Button
              size="sm"
              variant="ghost"
              disabled={busy || triaging}
              icon={triaging ? <Spinner size={13} /> : <ShieldCheck size={14} />}
              aria-label={t("triage.runQuickTriage")}
              title={t("triage.runQuickTriageTooltip")}
              onClick={() => void runQuickTriage()}
            >
              <span className="hidden lg:inline">{t("triage.runQuickTriage")}</span>
            </Button>
          )}
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            icon={<SearchCheck size={14} />}
            aria-label={t("home.findLostPartitions")}
            title={t("home.findLostPartitionsTooltip")}
            onClick={() => onFindPartitions(device.id)}
          >
            <span className="hidden md:inline">{t("home.findLostPartitions")}</span>
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            icon={startingWhole ? <Spinner size={13} /> : <Layers size={14} />}
            title={t("home.scanWholeDiskTooltip")}
            onClick={() => onDeepScan(device, null)}
          >
            {startingWhole ? t("common.opening") : t("home.scanWholeDisk")}
          </Button>
        </div>
      </div>

      {(device.advisories.length > 0 || (virtual && virtual.warnings.length > 0) || triageFindings.length > 0) && (
        <div className="flex flex-col gap-2 px-4 pb-3">
          {virtual?.warnings.map((w) => (
            <Callout key={w} tone="caution" icon={<ShieldAlert size={15} />} title={t("home.arrayIncomplete")}>
              {w}
            </Callout>
          ))}
          {triageFindings.map((f) => (
            <TriageBanner
              key={f.code}
              finding={f}
              device={device}
              busy={busy}
              onImageFirst={() => setImagerOpen(true, device.id)}
              onFindPartitions={() => onFindPartitions(device.id)}
              onUnlockWd={() => onUnlockWd(device)}
            />
          ))}
          {device.advisories.map((a) => (
            <Callout
              key={a.code}
              tone={a.code === "smartWarning" && device.smart?.status === "failing" ? "danger" : a.level === "caution" || a.code === "degradedPool" ? "caution" : "info"}
              icon={a.level === "caution" || a.code === "degradedPool" ? <ShieldAlert size={15} /> : <Info size={15} />}
              title={a.title}
              action={
                a.code === "smartWarning" && device.media !== "image" ? (
                  <Button size="sm" variant="secondary" disabled={busy} icon={<HardDriveDownload size={13} />} onClick={() => setImagerOpen(true, device.id)}>
                    {t("home.imageFirst")}
                  </Button>
                ) : undefined
              }
            >
              {a.body}
            </Callout>
          ))}
        </div>
      )}

      <div className="border-t border-line">
        {shown.map((p, i) => (
          <PartitionRow key={p.id} device={device} partition={p} last={i === shown.length - 1 && systemPartitions.length === 0} onDeepScan={onDeepScan} />
        ))}
        {systemPartitions.length > 0 && visiblePartitions.length > 0 && (
          <button
            type="button"
            onClick={() => setShowSystem(!showSystem)}
            className="flex w-full items-center gap-1.5 bg-sunken/40 px-4 py-1.5 text-start text-[11.5px] text-subtle transition-colors hover:bg-hover hover:text-muted"
          >
            <ChevronDown size={13} className={cx("transition-transform", !showSystem && "-rotate-90 rtl:rotate-90")} />
            {showSystem
              ? t("home.hideSystemPartitions", { count: systemPartitions.length })
              : t("home.hiddenSystemPartitions", { count: systemPartitions.length })}
          </button>
        )}
      </div>
    </section>
  );
}

function PartitionRow({ device, partition: p, last, onDeepScan }: { device: DeviceInfo; partition: PartitionInfo; last: boolean; onDeepScan: DeepScanRequest }) {
  const { t } = useTranslation();
  const startScan = useApp((s) => s.startScan);
  const startingTarget = useApp((s) => s.startingScanTarget);
  const openUnlock = useApp((s) => s.openUnlock);
  const refresh = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const locked = !!p.encryption?.locked;
  const usedFrac = p.used !== null && p.size > 0 ? p.used / p.size : 0;
  const recommendDeep = p.advisories.some((a) => a.code === "quickFormatted");
  const busy = startingTarget !== null;
  const startingThis = startingTarget === p.id;

  const detach = async () => {
    try {
      await bridge().removeRecoveredPartition(p.id);
      await refresh();
    } catch (err) {
      toast(errText(err), "error");
    }
  };

  return (
    <div className={cx("px-4 py-2.5", !last && "border-b border-line")}>
      <div className="grid grid-cols-1 items-center gap-x-5 gap-y-2 md:grid-cols-[minmax(0,1fr)_185px_auto]">
        <div className="flex min-w-0 items-center gap-3">
          <div className="min-w-[52px] shrink-0">
            <FsPill fs={p.fs} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-[13.5px] font-medium" dir="auto">{p.name}</span>
              {p.encryption &&
                (locked ? (
                  <span title={encryptionLabel(p.encryption)}>
                    <Tag tone="caution" icon={<Lock size={10.5} />}>
                      {t("home.locked")}
                    </Tag>
                  </span>
                ) : (
                  <Tag icon={<LockOpen size={10.5} />}>{encryptionLabel(p.encryption)}</Tag>
                ))}
              {p.recovered && (
                <span title={t("home.recoveredTooltip")}>
                  <Tag tone="accent">{t("home.recovered")}</Tag>
                </span>
              )}
              {p.role === "System" && <Tag>{t("home.system")}</Tag>}
            </div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-subtle" dir="ltr" data-selectable>
              {p.mountPoint ?? p.node}
            </div>
          </div>
        </div>

        <div className="min-w-0">
          <div className="h-1.5 overflow-hidden rounded-full bg-line">
            <div className={cx("h-full rounded-full", locked ? "bg-subtle/50" : "bg-muted/70")} style={{ width: `${Math.max(2, Math.min(100, usedFrac * 100))}%` }} />
          </div>
          <div className="mt-1 font-mono text-[11px] text-subtle" dir="ltr">{p.used !== null ? `${formatBytes(p.used)} / ${formatBytes(p.size)}` : formatBytes(p.size)}</div>
        </div>

        <div className="flex items-center gap-1.5 md:justify-end">
          {p.recovered && (
            <IconButton label={t("home.detachPartition")} size="sm" className="text-subtle" disabled={busy} onClick={() => void detach()}>
              <X size={14} />
            </IconButton>
          )}
          {locked ? (
            <Button size="sm" disabled={busy} icon={<Lock size={13} />} onClick={() => openUnlock(p.id)}>
              {t("home.unlock")}
            </Button>
          ) : recommendDeep ? (
            <>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void startScan(device.id, p.id, "quick")}>
                {t("home.quick")}
              </Button>
              <Button size="sm" variant="primary" disabled={busy} icon={startingThis ? <Spinner size={13} /> : <Layers size={13} />} onClick={() => onDeepScan(device, p.id)}>
                {startingThis ? t("common.opening") : t("home.deepScan")}
              </Button>
            </>
          ) : (
            <>
              <Button size="sm" variant="ghost" disabled={busy} title={t("home.deepTooltip")} onClick={() => onDeepScan(device, p.id)}>
                {t("home.deep")}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                icon={startingThis ? <Spinner size={13} /> : <ScanSearch size={13} />}
                onClick={() => void startScan(device.id, p.id, "quick")}
              >
                {startingThis ? t("common.opening") : t("home.scan")}
              </Button>
            </>
          )}
        </div>
      </div>

      {p.advisories.length > 0 && (
        <div className="mt-2.5 flex flex-col gap-2 md:ms-[64px]">
          {p.advisories.map((a) => (
            <Callout
              key={a.code}
              tone={a.level === "caution" || a.code === "degradedPool" ? "caution" : "info"}
              icon={a.code === "degradedPool" ? <ShieldAlert size={15} /> : <Info size={15} />}
              title={a.title}
            >
              {a.body}
            </Callout>
          ))}
        </div>
      )}
    </div>
  );
}

/* ----------------------------- Pre-scan triage ---------------------------- */

function TriageBanner({
  finding,
  device,
  busy,
  onImageFirst,
  onFindPartitions,
  onUnlockWd,
}: {
  finding: TriageFinding;
  device: DeviceInfo;
  busy: boolean;
  onImageFirst: () => void;
  onFindPartitions: () => void;
  onUnlockWd: () => void;
}) {
  const { t } = useTranslation();
  const tone = finding.severity === "critical" ? "danger" : finding.severity === "warning" ? "caution" : "info";
  const icon = finding.severity === "info" ? <Info size={15} /> : <ShieldAlert size={15} />;

  let action: React.ReactNode = undefined;
  if (finding.code === "wd_bridge_encrypted") {
    action = (
      <Button size="sm" variant="secondary" disabled={busy} icon={<Lock size={13} />} onClick={onUnlockWd}>
        {t("triage.unlockWdDrive")}
      </Button>
    );
  } else if ((finding.code === "smr_drive" || finding.code === "latency_cliff" || finding.code === "smart_failing") && device.media !== "image") {
    action = (
      <Button size="sm" variant="secondary" disabled={busy} icon={<HardDriveDownload size={13} />} onClick={onImageFirst}>
        {t("home.imageFirst")}
      </Button>
    );
  } else if (finding.code === "interrupted_partition_move") {
    action = (
      <Button size="sm" variant="secondary" disabled={busy} icon={<SearchCheck size={13} />} onClick={onFindPartitions}>
        {t("home.findLostPartitions")}
      </Button>
    );
  }

  return (
    <Callout tone={tone} icon={icon} title={finding.title} action={action}>
      <span>{finding.detail}</span>
      {finding.recommendation && <span className="mt-0.5 block text-fg/80">{finding.recommendation}</span>}
    </Callout>
  );
}

function WdBridgeUnlockModal({ device, onClose }: { device: DeviceInfo | null; onClose: () => void }) {
  const { t } = useTranslation();
  const refreshDevices = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setPassword("");
    setError(null);
    setBusy(false);
  }, [device?.id]);

  const submit = async () => {
    if (!device || busy) return;
    setBusy(true);
    setError(null);
    try {
      await bridge().unlockWdBridge(device.id, password.trim() || null);
      await refreshDevices();
      toast(t("unlock.unlockedToast", { name: device.name }), "success");
      setPassword("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={device !== null}
      onClose={onClose}
      dismissable={!busy}
      width={440}
      icon={<Lock size={16} className="text-partial" />}
      title={t("triage.unlockWdTitle", { name: device?.name ?? "" })}
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={busy} icon={busy ? <Spinner size={13} /> : undefined}>
            {busy ? t("unlock.unlocking") : t("unlock.unlock")}
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <p className="text-[12.5px] text-muted">{t("triage.unlockWdBody")}</p>
        <label className="flex flex-col gap-1.5">
          <span className="text-[12px] font-medium">{t("triage.wdPasswordOptional")}</span>
          <input
            type="password"
            data-autofocus
            autoComplete="off"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={t("triage.wdPasswordPlaceholder")}
            className="h-9 rounded-[8px] border border-line-strong bg-surface px-2.5 text-[13px] outline-none placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
          />
          {error && (
            <span role="alert" className="text-[12px] text-overwritten">
              {error}
            </span>
          )}
        </label>
      </form>
    </Modal>
  );
}
