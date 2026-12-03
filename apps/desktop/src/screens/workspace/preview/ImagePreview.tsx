import { useState } from "react";
import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton } from "@/components/ui";
import { formatDateTime } from "@/lib/format";

type ImagePayload = Extract<PreviewPayload, { kind: "image" }>;
const STEPS = [1, 1.5, 2, 3, 4];

export function ImagePreview({ p }: { p: ImagePayload }) {
  const [zoom, setZoom] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const scale = STEPS[zoom]!;
  const mp = ((p.width * p.height) / 1e6).toFixed(1);

  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-hidden rounded-[9px] border border-line">
        <div className="checker scroll-quiet relative max-h-[360px] overflow-auto" style={{ aspectRatio: zoom === 0 ? `${p.width} / ${p.height}` : undefined }}>
          <div className="relative" style={{ width: `${scale * 100}%` }}>
            <img
              src={p.url}
              alt=""
              draggable={false}
              onLoad={() => setLoaded(true)}
              onDoubleClick={() => setZoom(zoom === 0 ? 2 : 0)}
              className="block w-full transition-opacity"
              style={{ opacity: loaded ? 1 : 0 }}
            />
            {p.damagedFromRow !== undefined && loaded && (
              <div className="pointer-events-none absolute inset-x-0 border-t border-dashed border-overwritten" style={{ top: `${p.damagedFromRow * 100}%` }}>
                <span className="absolute top-1 right-1 rounded-[4px] bg-overwritten px-1.5 py-0.5 text-[10.5px] font-medium text-white">Overwritten below this line</span>
              </div>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1 border-t border-line bg-sunken/60 px-1.5 py-1">
          <span className="ml-1 flex-1 truncate font-mono text-[11px] text-subtle">
            {p.width.toLocaleString("en-US")} × {p.height.toLocaleString("en-US")}
            {"  "}
            {mp} MP{"  "}
            {p.format}
          </span>
          <span className="tnum w-10 text-right font-mono text-[11px] text-muted">{zoom === 0 ? "Fit" : `${scale}×`}</span>
          <IconButton size="sm" label="Zoom out" disabled={zoom === 0} onClick={() => setZoom(Math.max(0, zoom - 1))}>
            <ZoomOut size={14} />
          </IconButton>
          <IconButton size="sm" label="Zoom in" disabled={zoom === STEPS.length - 1} onClick={() => setZoom(Math.min(STEPS.length - 1, zoom + 1))}>
            <ZoomIn size={14} />
          </IconButton>
          <IconButton size="sm" label="Fit to pane" disabled={zoom === 0} onClick={() => setZoom(0)}>
            <Maximize2 size={13} />
          </IconButton>
        </div>
      </div>

      {p.exif && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12px]">
          {(
            [
              ["Camera", p.exif.camera],
              ["Lens", p.exif.lens],
              ["Exposure", [p.exif.shutter, p.exif.aperture, p.exif.iso ? `ISO ${p.exif.iso}` : undefined, p.exif.focalLength].filter(Boolean).join("   ")],
              ["Taken", p.exif.taken ? formatDateTime(p.exif.taken) : undefined],
              ["Location", p.exif.gps],
              ["Color", p.exif.colorSpace],
            ] as Array<[string, string | undefined]>
          )
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-subtle">{k}</dt>
                <dd className="truncate text-fg" data-selectable>
                  {k === "Exposure" || k === "Location" ? <span className="font-mono text-[11.5px]">{v}</span> : v}
                </dd>
              </div>
            ))}
        </dl>
      )}
    </div>
  );
}
