import { Copy, FolderOpen, HardDriveDownload, Layers, Lock, LockOpen, RefreshCw, ScanSearch, ShieldAlert, ShieldCheck, Info, Disc3 } from "lucide-react";
import type { DeviceInfo, PartitionInfo } from "@/api/bridge";
import { Button, Callout, FsPill, IconButton, Tag, cx } from "@/components/ui";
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

  const physical = devices.filter((d) => d.media !== "image");
  const images = devices.filter((d) => d.media === "image");

  return (
    <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto w-full max-w-[1040px] px-4 pt-7 pb-16 sm:px-8">
        <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
          <h1 className="text-[22px] font-semibold tracking-[-0.02em]">Choose a drive to scan</h1>
          <div className="flex flex-wrap items-center gap-2">
            <Button icon={<Disc3 size={14} />} onClick={() => void openDiskImage()}>
              Open disk image
            </Button>
            <Button icon={<FolderOpen size={14} />} onClick={() => void loadSavedScan()}>
              Load saved scan
            </Button>
            <Button icon={<Copy size={14} />} onClick={() => setImagerOpen(true)}>
              Create disk image
            </Button>
            <IconButton label="Refresh drives" onClick={() => void refresh()}>
              <RefreshCw size={15} className={cx(loading && "animate-spin")} />
            </IconButton>
          </div>
        </div>

        <div className="mt-6 flex flex-col gap-4">
          {error && (
            <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Couldn't list drives">
              {error}{" "}
              <button type="button" className="font-medium text-accent hover:underline" onClick={() => void refresh()}>
                Try again
              </button>
            </Callout>
          )}
          {loading && devices.length === 0 && [0, 1, 2].map((i) => <div key={i} className="h-[132px] animate-pulse rounded-[12px] border border-line bg-surface" />)}
          {physical.map((d) => (
            <DeviceCard key={d.id} device={d} />
          ))}
          {images.length > 0 && <h2 className="mt-4 text-[13px] font-semibold text-muted">Disk images</h2>}
          {images.map((d) => (
            <DeviceCard key={d.id} device={d} />
          ))}
          {!loading && !error && devices.length === 0 && (
            <div className="rounded-[12px] border border-dashed border-line-strong px-6 py-12 text-center">
              <div className="text-[14px] font-medium">No drives found</div>
              <p className="mx-auto mt-1 max-w-[46ch] text-[13px] text-muted">Connect the drive or card you want to recover from, then refresh. You can also open a disk image.</p>
            </div>
          )}
        </div>

        <p className="mt-8 flex items-center gap-2 text-[12.5px] text-muted">
          <ShieldCheck size={15} className="shrink-0 text-intact" />
          BringItBack only reads from the drive you scan. Recovered files are always saved to a different drive.
        </p>
      </div>
    </div>
  );
}

function DeviceCard({ device }: { device: DeviceInfo }) {
  const startScan = useApp((s) => s.startScan);
  const setImagerOpen = useApp((s) => s.setImagerOpen);
  const multiple = device.partitions.length > 1;
  const quickFormatted = device.partitions.some((p) => p.advisories.some((a) => a.code === "quickFormatted"));

  return (
    <section className="overflow-hidden rounded-[12px] border border-line bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.04)]" aria-label={device.name}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3.5">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-[10px] bg-sunken text-muted ring-1 ring-line">
          <DeviceIcon device={device} size={20} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-[14.5px] font-semibold tracking-[-0.01em]">{device.name}</h3>
            <span className="font-mono text-[12px] text-subtle">{formatBytes(device.size)}</span>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            {device.media === "image" ? <Tag>Disk image</Tag> : <Tag>{device.isInternal ? "Internal" : "External"}</Tag>}
            {device.media !== "image" && <Tag>{device.media === "ssd" ? "SSD" : device.media === "hdd" ? "Hard drive" : "Flash card"}</Tag>}
            {device.isSystem && <Tag>Startup disk</Tag>}
            {device.trim.enabled && <Tag tone="caution">TRIM on</Tag>}
            <span className="ml-1 truncate font-mono text-[11.5px] text-subtle" data-selectable>
              {device.imagePath ?? `${device.node}  ${device.vendor} ${device.model}`}
            </span>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {device.media !== "image" && (
            <IconButton label="Create a disk image of this drive" onClick={() => setImagerOpen(true, device.id)}>
              <HardDriveDownload size={16} />
            </IconButton>
          )}
          <Button
            variant={quickFormatted ? "primary" : "secondary"}
            icon={<Layers size={14} />}
            title="Searches every block of the whole drive for photos, videos and documents by their content. Finds files even after formatting."
            onClick={() => void startScan(device.id, null, "deep")}
          >
            Deep Scan &amp; Carve
          </Button>
        </div>
      </div>

      {device.advisories.length > 0 && (
        <div className="flex flex-col gap-2 px-4 pb-3.5">
          {device.advisories.map((a) => (
            <Callout key={a.code} tone={a.level === "caution" ? "caution" : "info"} icon={a.level === "caution" ? <ShieldAlert size={16} /> : <Info size={16} />} title={a.title}>
              {a.body}
            </Callout>
          ))}
        </div>
      )}

      <div className="border-t border-line">
        {device.partitions.map((p, i) => {
          const prev = device.partitions[i - 1];
          const showContainer = multiple && p.containerId && prev?.containerId !== p.containerId;
          return (
            <div key={p.id}>
              {showContainer && (
                <div className="border-b border-line bg-sunken/50 px-4 py-1.5 text-[11.5px] text-subtle">
                  APFS container <span className="font-mono">{p.containerId}</span>
                </div>
              )}
              <PartitionRow device={device} partition={p} last={i === device.partitions.length - 1} />
            </div>
          );
        })}
      </div>
    </section>
  );
}

function PartitionRow({ device, partition: p, last }: { device: DeviceInfo; partition: PartitionInfo; last: boolean }) {
  const startScan = useApp((s) => s.startScan);
  const openUnlock = useApp((s) => s.openUnlock);
  const locked = !!p.encryption?.locked;
  const usedFrac = p.used !== null ? p.used / p.size : 0;
  const recommendDeep = p.advisories.some((a) => a.code === "quickFormatted");
  const partitionAdvisories = p.advisories;

  return (
    <div className={cx("px-4 py-3", !last && "border-b border-line")}>
      <div className="grid grid-cols-1 items-center gap-x-6 gap-y-2.5 md:grid-cols-[minmax(0,1fr)_200px_auto]">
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
                  <Tag icon={<LockOpen size={10.5} />}>{p.encryption.kind === "filevault" ? "FileVault" : p.encryption.kind === "bitlocker" ? "BitLocker" : "LUKS"}</Tag>
                ))}
              {p.role && <Tag>{p.role}</Tag>}
            </div>
            <div className="mt-0.5 truncate font-mono text-[11.5px] text-subtle" data-selectable>
              {p.node}
              {"  "}
              {p.mountPoint ?? (locked ? "not mounted" : "")}
            </div>
          </div>
        </div>

        <div className="min-w-0">
          <div className="h-1.5 overflow-hidden rounded-full bg-line">
            <div className={cx("h-full rounded-full", locked ? "bg-subtle/50" : "bg-muted/70")} style={{ width: `${Math.max(2, usedFrac * 100)}%` }} />
          </div>
          <div className="mt-1 font-mono text-[11px] text-subtle">
            {p.used !== null ? `${formatBytes(p.used)} used of ${formatBytes(p.size)}` : formatBytes(p.size)}
          </div>
        </div>

        <div className="flex items-center gap-1.5 md:justify-end">
          {locked ? (
            <Button icon={<Lock size={13} />} onClick={() => openUnlock(p.id)}>
              Unlock to scan
            </Button>
          ) : (
            <>
              <Button
                variant="secondary"
                icon={<ScanSearch size={14} />}
                title="Reads the file system to find deleted files with their original names and folders."
                onClick={() => void startScan(device.id, p.id, "quick")}
              >
                Scan
              </Button>
              <Button
                variant={recommendDeep ? "primary" : "secondary"}
                icon={<Layers size={14} />}
                title="Also searches free space for photos, videos and documents by their content. Takes longer."
                onClick={() => void startScan(device.id, p.id, "deep")}
              >
                Deep scan
              </Button>
            </>
          )}
        </div>
      </div>
      {partitionAdvisories.length > 0 && (
        <div className="mt-3 flex flex-col gap-2 md:ml-[64px]">
          {partitionAdvisories.map((a) => (
            <Callout key={a.code} tone={a.level === "caution" ? "caution" : "info"} icon={<Info size={16} />} title={a.title}>
              {a.body}
            </Callout>
          ))}
        </div>
      )}
    </div>
  );
}
