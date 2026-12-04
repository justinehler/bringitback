import { useCallback, useEffect, useRef, useState } from "react";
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
import { bridge, type DeviceInfo, type PartitionInfo, type RecentSessionInfo } from "@/api/bridge";
import { Button, Callout, FsPill, IconButton, Modal, Spinner, Tag, cx } from "@/components/ui";
import { DeviceIcon } from "@/components/common";
import { formatBytes, formatCount, formatDate } from "@/lib/format";
import { PartitionScanModal } from "@/modals/PartitionScanModal";
import { RaidModal, VIRTUAL_KIND } from "@/modals/RaidModal";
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

/** A drive whose own health report says it's wearing out; a long scan can push it over the edge. */
function smartRisk(d: DeviceInfo): boolean {
  if (d.media === "image" || d.virtualInfo) return false;
  const s = d.smart;
  return !!s && (s.status === "warning" || s.status === "failing" || s.recommendImageFirst) ? true : d.advisories.some((a) => a.code === "smartWarning");
}

export function Home() {
  const devices = useApp((s) => s.devices);
  const loading = useApp((s) => s.devicesLoading);
  const error = useApp((s) => s.devicesError);
  const refresh = useApp((s) => s.refreshDevices);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const startScan = useApp((s) => s.startScan);
  const [showSystemImages, setShowSystemImages] = useState(false);

  const [raidOpen, setRaidOpen] = useState(false);
  const [partScan, setPartScan] = useState<{ deviceId: string | null } | null>(null);
  const [smartPrompt, setSmartPrompt] = useState<{ device: DeviceInfo; partitionId: string | null } | null>(null);
  /** Drives the user chose to deep-scan despite the warning (asked once per visit). */
  const acknowledged = useRef(new Set<string>());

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
      if (smartRisk(device) && !acknowledged.current.has(device.id)) setSmartPrompt({ device, partitionId });
      else void startScan(device.id, partitionId, "deep");
    },
    [startScan],
  );
  const findPartitions = useCallback((deviceId: string) => setPartScan({ deviceId }), []);

  const arrays = devices.filter((d) => d.virtualInfo);
  const physical = devices.filter((d) => d.media !== "image" && !d.virtualInfo);
  const openedImages = devices.filter((d) => d.media === "image" && d.imagePath != null && !d.virtualInfo);
  const systemImages = devices.filter((d) => d.media === "image" && d.imagePath == null && !d.virtualInfo);
  const card = (d: DeviceInfo) => <DeviceCard key={d.id} device={d} onDeepScan={requestDeepScan} onFindPartitions={findPartitions} />;

  const recent = useRecentSessions();
  const hasResumable = recent.items.some((r) => r.resumable && (r.status === "interrupted" || r.status === "paused"));
  const recentSection = recent.items.length > 0 && <RecentScans {...recent} />;

  return (
    <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto w-full max-w-[1000px] px-4 pt-6 pb-14 sm:px-8">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em]">Drives</h1>
          <div className="flex flex-wrap items-center gap-2">
            <Button icon={<Disc3 size={14} />} onClick={() => void openDiskImage()}>
              Open disk image
            </Button>
            <Button icon={<FolderOpen size={14} />} onClick={() => void loadSavedScan()}>
              Load scan
            </Button>
            <Button icon={<Copy size={14} />} onClick={() => setImagerOpen(true)}>
              Create image
            </Button>
            <Button variant="ghost" icon={<Boxes size={14} />} title="Combine drives from a NAS, RAID set or LVM volume group" onClick={() => setRaidOpen(true)}>
              RAID / LVM
            </Button>
            <IconButton label="Refresh drives" onClick={() => void refresh()}>
              <RefreshCw size={15} className={cx(loading && "animate-spin")} />
            </IconButton>
          </div>
        </div>

        {hasResumable && <div className="mt-5">{recentSection}</div>}

        <div className="mt-5 flex flex-col gap-3.5">
          {error && (
            <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Couldn't list drives">
              {error}{" "}
              <button type="button" className="font-medium text-accent hover:underline" onClick={() => void refresh()}>
                Retry
              </button>
            </Callout>
          )}
          {loading && devices.length === 0 && [0, 1, 2].map((i) => <div key={i} className="h-[120px] animate-pulse rounded-[12px] border border-line bg-surface" />)}
          {physical.map(card)}
          {arrays.length > 0 && <h2 className="mt-3 text-[12.5px] font-semibold text-muted">RAID & LVM arrays</h2>}
          {arrays.map(card)}
          {openedImages.length > 0 && <h2 className="mt-3 text-[12.5px] font-semibold text-muted">Disk images</h2>}
          {openedImages.map(card)}
          {systemImages.length > 0 && (
            <div className="mt-1 flex flex-col gap-3">
              <button
                type="button"
                onClick={() => setShowSystemImages((v) => !v)}
                className="flex w-fit items-center gap-1.5 rounded-[7px] px-2 py-1 text-[12px] text-subtle transition-colors hover:bg-hover hover:text-muted"
              >
                <ChevronDown size={13} className={cx("transition-transform", !showSystemImages && "-rotate-90")} />
                {showSystemImages ? "Hide system disk images" : `Show ${systemImages.length} system disk ${systemImages.length === 1 ? "image" : "images"}`}
              </button>
              {showSystemImages && systemImages.map(card)}
            </div>
          )}
          {!loading && !error && devices.length === 0 && (
            <div className="rounded-[12px] border border-dashed border-line-strong px-6 py-12 text-center">
              <div className="text-[14px] font-medium">No drives detected</div>
              <p className="mx-auto mt-1 text-[13px] text-muted">Connect a drive or open a disk image.</p>
            </div>
          )}
        </div>

        {!hasResumable && recentSection && <div className="mt-7">{recentSection}</div>}

        <p className="mt-7 flex items-center gap-2 text-[12px] text-subtle">
          <ShieldCheck size={14} className="shrink-0 text-intact" />
          Read-only scanning. Recovered files always save to another drive.
        </p>
      </div>

      <SmartPreflight
        prompt={smartPrompt}
        onClose={() => setSmartPrompt(null)}
        onImageFirst={(device) => {
          setSmartPrompt(null);
          setImagerOpen(true, device.id);
        }}
        onScanAnyway={(device, partitionId) => {
          acknowledged.current.add(device.id);
          setSmartPrompt(null);
          void startScan(device.id, partitionId, "deep");
        }}
      />
      <RaidModal open={raidOpen} onClose={() => setRaidOpen(false)} />
      <PartitionScanModal open={partScan !== null} deviceId={partScan?.deviceId ?? null} onClose={() => setPartScan(null)} />
    </div>
  );
}

/* ------------------------------ Recent scans ------------------------------ */

function useRecentSessions() {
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
        await bridge().resumeScan(s.id);
        toast("Scan resumed where it left off", "success");
      } else if (resume && s.state !== "running" && s.state !== "done") {
        toast("This scan can't continue, but everything it found is here.", "neutral");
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

function relativeTime(iso: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) {
    const h = Math.floor(s / 3600);
    return `${h} ${h === 1 ? "hour" : "hours"} ago`;
  }
  const d = Math.floor(s / 86_400);
  if (d === 1) return "yesterday";
  if (d < 7) return `${d} days ago`;
  return formatDate(iso);
}

function RecentStatus({ item }: { item: RecentSessionInfo }) {
  const [label, cls] =
    item.status === "interrupted"
      ? [item.resumable ? "Interrupted — resumable" : "Interrupted", "bg-partial-soft text-partial"]
      : item.status === "paused"
        ? ["Paused", "bg-partial-soft text-partial"]
        : item.status === "running"
          ? ["Running", "bg-active-soft text-active"]
          : item.status === "done"
            ? ["Completed", "bg-intact-soft text-intact"]
            : ["Failed", "bg-overwritten-soft text-overwritten"];
  return <span className={cx("inline-flex h-5 shrink-0 items-center rounded-full px-2 text-[11px] font-medium whitespace-nowrap", cls)}>{label}</span>;
}

const RECENT_COLLAPSED = 3;

function RecentScans({ items, opening, open, remove }: ReturnType<typeof useRecentSessions>) {
  const [showAll, setShowAll] = useState(false);
  const shown = showAll ? items : items.slice(0, RECENT_COLLAPSED);
  return (
    <section aria-label="Recent scans">
      <h2 className="mb-2 flex items-center gap-1.5 text-[12.5px] font-semibold text-muted">
        <History size={13} />
        Recent scans
      </h2>
      <div className="overflow-hidden rounded-[12px] border border-line bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
        {shown.map((r) => {
          const canResume = r.resumable && (r.status === "interrupted" || r.status === "paused");
          const pct = r.status !== "done" && r.bytesScanned > 0 && r.bytesTotal > 0 ? Math.min(99, Math.floor((r.bytesScanned / r.bytesTotal) * 100)) : null;
          const busyHere = opening === r.path;
          const details = [
            `${formatCount(r.entriesFound)} ${r.entriesFound === 1 ? "file" : "files"}`,
            r.carvedFound > 0 ? `${formatCount(r.carvedFound)} carved` : null,
            pct !== null ? `${pct}% scanned` : null,
            relativeTime(r.updatedAt),
          ].filter(Boolean);
          return (
            <div key={r.path} className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-line px-4 py-2.5 last:border-b-0">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <div className="w-[52px] shrink-0">
                  <FsPill fs={r.fs} />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="truncate text-[13px] font-medium" title={r.path}>
                      {r.sourceLabel}
                    </span>
                    <span className="text-[11.5px] text-subtle">{r.mode === "deep" ? "Deep scan" : "Quick scan"}</span>
                    <RecentStatus item={r} />
                  </div>
                  <div className="mt-0.5 truncate text-[11.5px] text-muted">
                    {details.join(" · ")}
                    {!r.sourceAvailable && canResume && <span className="text-subtle"> · reconnect the drive to continue</span>}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1">
                {canResume ? (
                  <>
                    <Button size="sm" variant="ghost" disabled={!!opening} onClick={() => void open(r, false)}>
                      Open
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!!opening || !r.sourceAvailable}
                      title={r.sourceAvailable ? "Continue scanning from where it stopped" : "Connect the drive (or put the disk image back) to resume"}
                      icon={busyHere ? <Spinner size={13} /> : <Play size={12} />}
                      onClick={() => void open(r, true)}
                    >
                      Resume
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="secondary" disabled={!!opening} icon={busyHere ? <Spinner size={13} /> : undefined} onClick={() => void open(r, false)}>
                    Open
                  </Button>
                )}
                <IconButton label="Remove from recent scans" size="sm" className="text-subtle" onClick={() => void remove(r)}>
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
            className="flex w-full items-center gap-1.5 bg-sunken/40 px-4 py-1.5 text-left text-[11.5px] text-subtle transition-colors hover:bg-hover hover:text-muted"
          >
            <ChevronDown size={13} className={cx("transition-transform", !showAll && "-rotate-90")} />
            {showAll ? "Show fewer" : `Show ${items.length - RECENT_COLLAPSED} more`}
          </button>
        )}
      </div>
    </section>
  );
}

/* --------------------------- S.M.A.R.T. preflight -------------------------- */

function SmartPreflight({
  prompt,
  onClose,
  onImageFirst,
  onScanAnyway,
}: {
  prompt: { device: DeviceInfo; partitionId: string | null } | null;
  onClose: () => void;
  onImageFirst: (device: DeviceInfo) => void;
  onScanAnyway: (device: DeviceInfo, partitionId: string | null) => void;
}) {
  const device = prompt?.device;
  const smart = device?.smart;
  const failing = smart?.status === "failing";
  const facts = [smart?.temperatureC != null ? `${smart.temperatureC} °C` : null, smart?.powerOnHours != null ? `${formatCount(smart.powerOnHours)} hours powered on` : null].filter(Boolean);
  return (
    <Modal
      open={!!prompt}
      onClose={onClose}
      width={500}
      icon={<ShieldAlert size={16} className={failing ? "text-overwritten" : "text-partial"} />}
      title="Protect this drive first"
      footer={
        device && (
          <>
            <Button variant="ghost" onClick={() => onScanAnyway(device, prompt.partitionId)}>
              Scan drive anyway
            </Button>
            <Button variant="primary" data-autofocus icon={<HardDriveDownload size={14} />} onClick={() => onImageFirst(device)}>
              Create disk image first (Recommended)
            </Button>
          </>
        )
      }
    >
      {device && (
        <div className="flex flex-col gap-3.5">
          <Callout tone={failing ? "danger" : "caution"} icon={<ShieldAlert size={15} />} title={failing ? `${device.name} is failing` : `${device.name} is showing wear`}>
            This drive is reporting hardware wear or failing sectors. Running a long Deep Scan directly can stress it further — we recommend creating a resilient disk image first.
          </Callout>
          <p className="text-[12.5px] leading-[1.55] text-muted">
            A disk image copies the readable data once, skipping bad spots and coming back to them later. You can then scan the copy as often as you like without touching the drive again.
          </p>
          {smart && (
            <div className="rounded-[9px] border border-line bg-sunken/50 px-3 py-2.5 text-[12px]">
              <div className="text-subtle">Drive health report (S.M.A.R.T.)</div>
              <div className="mt-0.5 text-fg">{smart.summary}</div>
              {facts.length > 0 && <div className="mt-0.5 font-mono text-[11px] text-subtle">{facts.join(" · ")}</div>}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

/* --------------------------------- Drives --------------------------------- */

function DeviceCard({ device, onDeepScan, onFindPartitions }: { device: DeviceInfo; onDeepScan: DeepScanRequest; onFindPartitions: (deviceId: string) => void }) {
  const startingTarget = useApp((s) => s.startingScanTarget);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const refresh = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const [showSystem, setShowSystem] = useState(false);
  const [removing, setRemoving] = useState(false);

  const virtual = device.virtualInfo;
  const visiblePartitions = device.partitions.filter((p) => p.role !== "System");
  const systemPartitions = device.partitions.filter((p) => p.role === "System");
  const shown = showSystem ? device.partitions : visiblePartitions.length > 0 ? visiblePartitions : device.partitions;
  const mediaLabel = device.media === "image" ? "Disk image" : device.media === "ssd" ? "SSD" : device.media === "hdd" ? "Hard drive" : "Flash card";
  const subtitle = virtual
    ? `${virtual.detail} · ${formatBytes(device.size)} · read-only`
    : device.media === "image"
      ? (device.imagePath ?? `Virtual disk image · ${formatBytes(device.size)}`)
      : `${device.isInternal ? "Internal" : "External"} · ${mediaLabel} · ${formatBytes(device.size)}`;
  const busy = startingTarget !== null;
  const startingWhole = startingTarget === `${device.id}:whole`;

  const removeArray = async () => {
    setRemoving(true);
    try {
      await bridge().removeVirtualDevice(device.id);
      await refresh();
      toast(`Removed “${device.name}”. Its member drives weren't changed.`, "success");
    } catch (err) {
      toast(errText(err), "error");
      setRemoving(false);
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
            <h3 className="truncate text-[14px] font-semibold tracking-[-0.01em]">{device.name}</h3>
            {virtual && (
              <span title={`${VIRTUAL_KIND[virtual.kind].about} Assembled read-only from ${virtual.memberIds.length} ${virtual.memberIds.length === 1 ? "member" : "members"}.`}>
                <Tag tone="active" icon={<Boxes size={10.5} />}>
                  {VIRTUAL_KIND[virtual.kind].label}
                </Tag>
              </span>
            )}
            {device.smart?.recommendImageFirst && <Tag tone="caution">{device.smart.status === "failing" ? "Drive failing" : "SMART warning"}</Tag>}
            {device.trim.enabled && <Tag tone="caution">TRIM on</Tag>}
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[12px] text-muted">
            <span className="truncate">{subtitle}</span>
            {device.media !== "image" && (
              <span className="hidden font-mono text-[11px] text-subtle sm:inline" data-selectable>
                {device.node}
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1">
          {virtual ? (
            <Button size="sm" variant="ghost" disabled={busy || removing} icon={removing ? <Spinner size={13} /> : <X size={14} />} title="Close this virtual array (member drives aren't changed)" onClick={() => void removeArray()}>
              Remove
            </Button>
          ) : (
            device.media !== "image" && (
              <Button size="sm" variant="ghost" disabled={busy} icon={<HardDriveDownload size={14} />} title="Copy this drive to an image file first; safest for failing drives" onClick={() => setImagerOpen(true, device.id)}>
                Image
              </Button>
            )
          )}
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            icon={<SearchCheck size={14} />}
            aria-label="Find lost partitions"
            title="Search for deleted or missing partitions on this drive"
            onClick={() => onFindPartitions(device.id)}
          >
            <span className="hidden md:inline">Find lost partitions</span>
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            icon={startingWhole ? <Spinner size={13} /> : <Layers size={14} />}
            title="Deep-scan the entire disk for files across unallocated space"
            onClick={() => onDeepScan(device, null)}
          >
            {startingWhole ? "Opening…" : "Scan whole disk"}
          </Button>
        </div>
      </div>

      {(device.advisories.length > 0 || (virtual && virtual.warnings.length > 0)) && (
        <div className="flex flex-col gap-2 px-4 pb-3">
          {virtual?.warnings.map((w) => (
            <Callout key={w} tone="caution" icon={<ShieldAlert size={15} />} title="Array is incomplete">
              {w}
            </Callout>
          ))}
          {device.advisories.map((a) => (
            <Callout
              key={a.code}
              tone={a.code === "smartWarning" && device.smart?.status === "failing" ? "danger" : a.level === "caution" ? "caution" : "info"}
              icon={a.level === "caution" ? <ShieldAlert size={15} /> : <Info size={15} />}
              title={a.title}
              action={
                a.code === "smartWarning" && device.media !== "image" ? (
                  <Button size="sm" variant="secondary" disabled={busy} icon={<HardDriveDownload size={13} />} onClick={() => setImagerOpen(true, device.id)}>
                    Image first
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
            className="flex w-full items-center gap-1.5 bg-sunken/40 px-4 py-1.5 text-left text-[11.5px] text-subtle transition-colors hover:bg-hover hover:text-muted"
          >
            <ChevronDown size={13} className={cx("transition-transform", !showSystem && "-rotate-90")} />
            {showSystem
              ? `Hide system ${systemPartitions.length === 1 ? "partition" : "partitions"}`
              : `${systemPartitions.length} system ${systemPartitions.length === 1 ? "partition" : "partitions"} hidden`}
          </button>
        )}
      </div>
    </section>
  );
}

function PartitionRow({ device, partition: p, last, onDeepScan }: { device: DeviceInfo; partition: PartitionInfo; last: boolean; onDeepScan: DeepScanRequest }) {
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
          <div className="w-[52px] shrink-0">
            <FsPill fs={p.fs} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-[13.5px] font-medium">{p.name}</span>
              {p.encryption &&
                (locked ? (
                  <Tag tone="caution" icon={<Lock size={10.5} />}>
                    Locked
                  </Tag>
                ) : (
                  <Tag icon={<LockOpen size={10.5} />}>
                    {p.encryption.scheme ??
                      (p.encryption.kind === "filevault" ? "FileVault" : p.encryption.kind === "bitlocker" ? "BitLocker" : p.encryption.kind === "veracrypt" ? "VeraCrypt" : "LUKS")}
                  </Tag>
                ))}
              {p.recovered && (
                <span title="Found by the lost partition search. It isn't in the drive's partition table, and the drive wasn't changed.">
                  <Tag tone="accent">Recovered</Tag>
                </span>
              )}
              {p.role === "System" && <Tag>System</Tag>}
            </div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-subtle" data-selectable>
              {p.mountPoint ?? p.node}
            </div>
          </div>
        </div>

        <div className="min-w-0">
          <div className="h-1.5 overflow-hidden rounded-full bg-line">
            <div className={cx("h-full rounded-full", locked ? "bg-subtle/50" : "bg-muted/70")} style={{ width: `${Math.max(2, Math.min(100, usedFrac * 100))}%` }} />
          </div>
          <div className="mt-1 font-mono text-[11px] text-subtle">{p.used !== null ? `${formatBytes(p.used)} / ${formatBytes(p.size)}` : formatBytes(p.size)}</div>
        </div>

        <div className="flex items-center gap-1.5 md:justify-end">
          {p.recovered && (
            <IconButton label="Remove this recovered partition from the list" size="sm" className="text-subtle" disabled={busy} onClick={() => void detach()}>
              <X size={14} />
            </IconButton>
          )}
          {locked ? (
            <Button size="sm" disabled={busy} icon={<Lock size={13} />} onClick={() => openUnlock(p.id)}>
              Unlock
            </Button>
          ) : recommendDeep ? (
            <>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void startScan(device.id, p.id, "quick")}>
                Quick
              </Button>
              <Button size="sm" variant="primary" disabled={busy} icon={startingThis ? <Spinner size={13} /> : <Layers size={13} />} onClick={() => onDeepScan(device, p.id)}>
                {startingThis ? "Opening…" : "Deep scan"}
              </Button>
            </>
          ) : (
            <>
              <Button size="sm" variant="ghost" disabled={busy} title="Deep scan including raw file carving" onClick={() => onDeepScan(device, p.id)}>
                Deep
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                icon={startingThis ? <Spinner size={13} /> : <ScanSearch size={13} />}
                onClick={() => void startScan(device.id, p.id, "quick")}
              >
                {startingThis ? "Opening…" : "Scan"}
              </Button>
            </>
          )}
        </div>
      </div>

      {p.advisories.length > 0 && (
        <div className="mt-2.5 flex flex-col gap-2 md:ml-[64px]">
          {p.advisories.map((a) => (
            <Callout key={a.code} tone={a.level === "caution" ? "caution" : "info"} icon={<Info size={15} />} title={a.title}>
              {a.body}
            </Callout>
          ))}
        </div>
      )}
    </div>
  );
}
