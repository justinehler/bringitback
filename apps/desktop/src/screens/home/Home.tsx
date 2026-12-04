import { useState } from "react";
import { ChevronDown, Copy, Disc3, FolderOpen, HardDriveDownload, Info, Layers, Lock, LockOpen, RefreshCw, ScanSearch, ShieldAlert, ShieldCheck } from "lucide-react";
import type { DeviceInfo, PartitionInfo } from "@/api/bridge";
import { Button, Callout, FsPill, IconButton, Spinner, Tag, cx } from "@/components/ui";
import { DeviceIcon } from "@/components/common";
import { formatBytes } from "@/lib/format";
import { loadSavedScan, openDiskImage } from "@/state/actions";
import { useApp } from "@/state/store";

export function Home() {
  const devices = useApp((s) => s.devices);
  const loading = useApp((s) => s.devicesLoading);
  const error = useApp((s) => s.devicesError);
  const refresh = useApp((s) => s.refreshDevices);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const [showSystemImages, setShowSystemImages] = useState(false);

  const physical = devices.filter((d) => d.media !== "image");
  const openedImages = devices.filter((d) => d.media === "image" && d.imagePath != null);
  const systemImages = devices.filter((d) => d.media === "image" && d.imagePath == null);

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
            <IconButton label="Refresh drives" onClick={() => void refresh()}>
              <RefreshCw size={15} className={cx(loading && "animate-spin")} />
            </IconButton>
          </div>
        </div>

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
          {physical.map((d) => (
            <DeviceCard key={d.id} device={d} />
          ))}
          {openedImages.length > 0 && <h2 className="mt-3 text-[12.5px] font-semibold text-muted">Disk images</h2>}
          {openedImages.map((d) => (
            <DeviceCard key={d.id} device={d} />
          ))}
          {systemImages.length > 0 && (
            <div className="mt-1 flex flex-col gap-3">
              <button
                type="button"
                onClick={() => setShowSystemImages((v) => !v)}
                className="flex w-fit items-center gap-1.5 rounded-[7px] px-2 py-1 text-[12px] text-subtle transition-colors hover:bg-hover hover:text-muted"
              >
                <ChevronDown size={13} className={cx("transition-transform", !showSystemImages && "-rotate-90")} />
                {showSystemImages
                  ? "Hide system disk images"
                  : `Show ${systemImages.length} system disk ${systemImages.length === 1 ? "image" : "images"}`}
              </button>
              {showSystemImages && systemImages.map((d) => <DeviceCard key={d.id} device={d} />)}
            </div>
          )}
          {!loading && !error && devices.length === 0 && (
            <div className="rounded-[12px] border border-dashed border-line-strong px-6 py-12 text-center">
              <div className="text-[14px] font-medium">No drives detected</div>
              <p className="mx-auto mt-1 text-[13px] text-muted">Connect a drive or open a disk image.</p>
            </div>
          )}
        </div>

        <p className="mt-7 flex items-center gap-2 text-[12px] text-subtle">
          <ShieldCheck size={14} className="shrink-0 text-intact" />
          Read-only scanning. Recovered files always save to another drive.
        </p>
      </div>
    </div>
  );
}

function DeviceCard({ device }: { device: DeviceInfo }) {
  const startScan = useApp((s) => s.startScan);
  const startingTarget = useApp((s) => s.startingScanTarget);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const [showSystem, setShowSystem] = useState(false);

  const visiblePartitions = device.partitions.filter((p) => p.role !== "System");
  const systemPartitions = device.partitions.filter((p) => p.role === "System");
  const shown = showSystem ? device.partitions : visiblePartitions.length > 0 ? visiblePartitions : device.partitions;
  const mediaLabel = device.media === "image" ? "Disk image" : device.media === "ssd" ? "SSD" : device.media === "hdd" ? "Hard drive" : "Flash card";
  const subtitle = device.media === "image" ? (device.imagePath ?? `Virtual disk image · ${formatBytes(device.size)}`) : `${device.isInternal ? "Internal" : "External"} · ${mediaLabel} · ${formatBytes(device.size)}`;
  const wholeKey = `${device.id}:whole`;
  const busy = startingTarget !== null;
  const startingWhole = startingTarget === wholeKey;

  return (
    <section className="overflow-hidden rounded-[12px] border border-line bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.04)]" aria-label={device.name}>
      <div className="flex flex-wrap items-center gap-x-3.5 gap-y-2.5 px-4 py-3">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-sunken text-muted ring-1 ring-line">
          <DeviceIcon device={device} size={18} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-[14px] font-semibold tracking-[-0.01em]">{device.name}</h3>
            {device.smart?.recommendImageFirst && (
              <Tag tone="caution">{device.smart.status === "failing" ? "Drive failing" : "SMART warning"}</Tag>
            )}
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
          {device.media !== "image" && (
            <Button size="sm" variant="ghost" disabled={busy} icon={<HardDriveDownload size={14} />} onClick={() => setImagerOpen(true, device.id)}>
              Image
            </Button>
          )}
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            icon={startingWhole ? <Spinner size={13} /> : <Layers size={14} />}
            title="Scan the entire physical disk for lost partitions and raw files"
            onClick={() => void startScan(device.id, null, "deep")}
          >
            {startingWhole ? "Opening…" : "Scan whole disk"}
          </Button>
        </div>
      </div>

      {device.advisories.length > 0 && (
        <div className="flex flex-col gap-2 px-4 pb-3">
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
          <PartitionRow key={p.id} device={device} partition={p} last={i === shown.length - 1 && systemPartitions.length === 0} />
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

function PartitionRow({ device, partition: p, last }: { device: DeviceInfo; partition: PartitionInfo; last: boolean }) {
  const startScan = useApp((s) => s.startScan);
  const startingTarget = useApp((s) => s.startingScanTarget);
  const openUnlock = useApp((s) => s.openUnlock);
  const locked = !!p.encryption?.locked;
  const usedFrac = p.used !== null && p.size > 0 ? p.used / p.size : 0;
  const recommendDeep = p.advisories.some((a) => a.code === "quickFormatted");
  const busy = startingTarget !== null;
  const startingThis = startingTarget === p.id;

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
                      (p.encryption.kind === "filevault"
                        ? "FileVault"
                        : p.encryption.kind === "bitlocker"
                          ? "BitLocker"
                          : p.encryption.kind === "veracrypt"
                            ? "VeraCrypt"
                            : "LUKS")}
                  </Tag>
                ))}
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
          <div className="mt-1 font-mono text-[11px] text-subtle">
            {p.used !== null ? `${formatBytes(p.used)} / ${formatBytes(p.size)}` : formatBytes(p.size)}
          </div>
        </div>

        <div className="flex items-center gap-1.5 md:justify-end">
          {locked ? (
            <Button size="sm" disabled={busy} icon={<Lock size={13} />} onClick={() => openUnlock(p.id)}>
              Unlock
            </Button>
          ) : recommendDeep ? (
            <>
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void startScan(device.id, p.id, "quick")}>
                Quick
              </Button>
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                icon={startingThis ? <Spinner size={13} /> : <Layers size={13} />}
                onClick={() => void startScan(device.id, p.id, "deep")}
              >
                {startingThis ? "Opening…" : "Deep scan"}
              </Button>
            </>
          ) : (
            <>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                title="Deep scan including raw file carving"
                onClick={() => void startScan(device.id, p.id, "deep")}
              >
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
