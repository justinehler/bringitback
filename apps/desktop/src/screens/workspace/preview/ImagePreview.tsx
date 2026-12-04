import { useEffect, useState } from "react";
import { ImageOff, Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, Spinner } from "@/components/ui";
import { formatDateTime } from "@/lib/format";

type ImagePayload = Extract<PreviewPayload, { kind: "image" }>;
const STEPS = [1, 1.5, 2, 3, 4];

export function ImagePreview({ p }: { p: ImagePayload }) {
  const [zoom, setZoom] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState(false);
  const [dims, setDims] = useState({ w: p.width, h: p.height });

  useEffect(() => {
    setZoom(0);
    setLoaded(false);
    setFailed(false);
    setDims({ w: p.width, h: p.height });
  }, [p.url, p.width, p.height]);

  const scale = STEPS[zoom]!;
  const hasDims = dims.w > 0 && dims.h > 0;
  const mp = hasDims ? ((dims.w * dims.h) / 1e6).toFixed(1) : null;

  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-hidden rounded-[9px] border border-line">
        <div
          className="checker scroll-quiet relative max-h-[360px] min-h-[140px] overflow-auto"
          style={{ aspectRatio: zoom === 0 && hasDims && !failed ? `${dims.w} / ${dims.h}` : undefined }}
        >
          {failed ? (
            <div className="flex min-h-[160px] flex-col items-center justify-center gap-2 bg-surface/95 px-5 py-7 text-center">
              <ImageOff size={22} className="text-subtle" />
              <div className="text-[12.5px] font-medium text-muted">Couldn't render image preview</div>
              <p className="max-w-[34ch] text-[12px] text-subtle">
                The image may be partially damaged or use an unsupported codec. Recovering it or checking Inspector may still help.
              </p>
            </div>
          ) : (
            <div className="relative" style={{ width: `${scale * 100}%` }}>
              {!loaded && (
                <div className="absolute inset-0 flex min-h-[140px] items-center justify-center text-muted">
                  <Spinner />
                </div>
              )}
              <img
                src={p.url}
                alt=""
                draggable={false}
                decoding="async"
                onLoad={(e) => {
                  const img = e.currentTarget;
                  if (img.naturalWidth > 0 && img.naturalHeight > 0 && (dims.w === 0 || dims.h === 0)) {
                    setDims({ w: img.naturalWidth, h: img.naturalHeight });
                  }
                  setLoaded(true);
                }}
                onError={() => setFailed(true)}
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
          )}
        </div>
        <div className="flex items-center gap-1 border-t border-line bg-sunken/60 px-1.5 py-1">
          <span className="ml-1 flex-1 truncate font-mono text-[11px] text-subtle">
            {hasDims ? `${dims.w.toLocaleString("en-US")} × ${dims.h.toLocaleString("en-US")}  ${mp} MP  ` : ""}
            {p.format}
          </span>
          <span className="tnum w-10 text-right font-mono text-[11px] text-muted">{zoom === 0 ? "Fit" : `${scale}×`}</span>
          <IconButton size="sm" label="Zoom out" disabled={failed || zoom === 0} onClick={() => setZoom(Math.max(0, zoom - 1))}>
            <ZoomOut size={14} />
          </IconButton>
          <IconButton size="sm" label="Zoom in" disabled={failed || zoom === STEPS.length - 1} onClick={() => setZoom(Math.min(STEPS.length - 1, zoom + 1))}>
            <ZoomIn size={14} />
          </IconButton>
          <IconButton size="sm" label="Fit to pane" disabled={failed || zoom === 0} onClick={() => setZoom(0)}>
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
