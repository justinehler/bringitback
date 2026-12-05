import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ImageOff, Maximize2, RotateCw, ZoomIn, ZoomOut } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, Spinner, cx } from "@/components/ui";
import { formatCount, formatDateTime } from "@/lib/format";

type ImagePayload = Extract<PreviewPayload, { kind: "image" }>;
const STEPS = [1, 1.5, 2, 3, 4, 6];

export function ImagePreview({ p, fullViewport = false }: { p: ImagePayload; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const [zoom, setZoom] = useState(0);
  const [rotation, setRotation] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState(false);
  const [dims, setDims] = useState({ w: p.width, h: p.height });
  const [dragging, setDragging] = useState(false);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const dragOrigin = useRef({ x: 0, y: 0, left: 0, top: 0 });

  useEffect(() => {
    setZoom(0);
    setRotation(0);
    setLoaded(false);
    setFailed(false);
    setDims({ w: p.width, h: p.height });
  }, [p.url, p.width, p.height]);

  const zoomIn = useCallback(() => setZoom((z) => Math.min(STEPS.length - 1, z + 1)), []);
  const zoomOut = useCallback(() => setZoom((z) => Math.max(0, z - 1)), []);
  const resetFit = useCallback(() => setZoom(0), []);
  const rotate = useCallback(() => setRotation((r) => (r + 90) % 360), []);

  // Keyboard shortcuts when shown in a dedicated preview window.
  useEffect(() => {
    if (!fullViewport || failed) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      if (e.key === "+" || e.key === "=") {
        e.preventDefault();
        zoomIn();
      } else if (e.key === "-") {
        e.preventDefault();
        zoomOut();
      } else if (e.key === "0") {
        e.preventDefault();
        resetFit();
      } else if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        rotate();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [fullViewport, failed, zoomIn, zoomOut, resetFit, rotate]);

  const scale = STEPS[zoom]!;
  const hasDims = dims.w > 0 && dims.h > 0;
  const mp = hasDims ? ((dims.w * dims.h) / 1e6).toFixed(1) : null;
  const rotated = rotation % 180 !== 0;

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (zoom === 0 || failed || e.button !== 0 || !scrollerRef.current) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setDragging(true);
    dragOrigin.current = {
      x: e.clientX,
      y: e.clientY,
      left: scrollerRef.current.scrollLeft,
      top: scrollerRef.current.scrollTop,
    };
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragging || !scrollerRef.current) return;
    scrollerRef.current.scrollLeft = dragOrigin.current.left - (e.clientX - dragOrigin.current.x);
    scrollerRef.current.scrollTop = dragOrigin.current.top - (e.clientY - dragOrigin.current.y);
  };

  const endDrag = () => setDragging(false);

  const onWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    if (failed) return;
    // Pinch/Ctrl+wheel zooms anywhere; plain wheel zooms inside pop-out windows when fit.
    if (e.ctrlKey || e.metaKey || (fullViewport && zoom === 0)) {
      e.preventDefault();
      if (e.deltaY < 0) zoomIn();
      else if (e.deltaY > 0) zoomOut();
    }
  };

  return (
    <div className={cx("flex flex-col gap-3", fullViewport && "min-h-0 flex-1")}>
      <div className={cx("flex flex-col overflow-hidden rounded-[9px] border border-line", fullViewport && "min-h-0 flex-1")}>
        <div
          ref={scrollerRef}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
          onWheel={onWheel}
          className={cx(
            "checker scroll-quiet relative overflow-auto",
            fullViewport ? "flex min-h-0 flex-1" : "max-h-[65vh] min-h-[180px]",
            fullViewport && zoom === 0 && "items-center justify-center",
            zoom > 0 && (dragging ? "cursor-grabbing select-none" : "cursor-grab"),
          )}
        >
          {failed ? (
            <div className="flex min-h-[180px] flex-1 flex-col items-center justify-center gap-2 bg-surface/95 px-5 py-7 text-center">
              <ImageOff size={22} className="text-subtle" />
              <div className="text-[12.5px] font-medium text-muted">{t("detail.imageRenderErrorTitle")}</div>
              <p className="max-w-[34ch] text-[12px] text-subtle">{t("detail.imageRenderErrorBody")}</p>
            </div>
          ) : (
            <div
              className={cx(
                "relative",
                fullViewport && zoom === 0 ? "flex size-full items-center justify-center p-3" : "mx-auto",
              )}
              style={
                fullViewport && zoom === 0
                  ? undefined
                  : { width: `${scale * 100}%` }
              }
            >
              {!loaded && (
                <div className="absolute inset-0 flex min-h-[160px] items-center justify-center text-muted">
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
                className={cx(
                  "block transition-opacity",
                  fullViewport && zoom === 0
                    ? "max-h-full max-w-full object-contain"
                    : zoom === 0
                      ? "h-auto max-h-[65vh] w-full object-contain"
                      : "h-auto w-full",
                )}
                style={{
                  opacity: loaded ? 1 : 0,
                  transform: rotation ? `rotate(${rotation}deg)${rotated && fullViewport && zoom === 0 ? " scale(0.75)" : ""}` : undefined,
                }}
              />
              {p.damagedFromRow !== undefined && loaded && (
                <div className="pointer-events-none absolute inset-x-0 border-t border-dashed border-overwritten" style={{ top: `${p.damagedFromRow * 100}%` }}>
                  <span className="absolute top-1 end-1 rounded-[4px] bg-overwritten px-1.5 py-0.5 text-[10.5px] font-medium text-white">
                    {t("detail.overwrittenBelowLine")}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1 border-t border-line bg-sunken/60 px-1.5 py-1">
          <span className="ms-1 flex-1 truncate font-mono text-[11px] text-subtle" dir="ltr">
            {hasDims ? `${formatCount(dims.w)} × ${formatCount(dims.h)}  ${mp} MP  ` : ""}
            {p.format}
          </span>
          <span className="tnum w-10 text-end font-mono text-[11px] text-muted">{zoom === 0 ? t("detail.fit") : `${scale}×`}</span>
          <IconButton size="sm" label={t("detail.rotate90")} disabled={failed} onClick={rotate}>
            <RotateCw size={13} />
          </IconButton>
          <IconButton size="sm" label={t("detail.zoomOut")} disabled={failed || zoom === 0} onClick={zoomOut}>
            <ZoomOut size={14} />
          </IconButton>
          <IconButton size="sm" label={t("detail.zoomIn")} disabled={failed || zoom === STEPS.length - 1} onClick={zoomIn}>
            <ZoomIn size={14} />
          </IconButton>
          <IconButton size="sm" label={t("detail.fitToView")} disabled={failed || zoom === 0} onClick={resetFit}>
            <Maximize2 size={13} />
          </IconButton>
        </div>
      </div>

      {p.exif && !fullViewport && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12px]">
          {(
            [
              ["camera", t("detail.exifCamera"), p.exif.camera],
              ["lens", t("detail.exifLens"), p.exif.lens],
              ["exposure", t("detail.exifExposure"), [p.exif.shutter, p.exif.aperture, p.exif.iso ? `ISO ${p.exif.iso}` : undefined, p.exif.focalLength].filter(Boolean).join("   ")],
              ["taken", t("detail.exifTaken"), p.exif.taken ? formatDateTime(p.exif.taken) : undefined],
              ["location", t("detail.exifLocation"), p.exif.gps],
              ["color", t("detail.exifColor"), p.exif.colorSpace],
            ] as Array<[string, string, string | undefined]>
          )
            .filter(([, , v]) => v)
            .map(([id, k, v]) => (
              <div key={id} className="contents">
                <dt className="text-subtle">{k}</dt>
                <dd className="truncate text-fg" data-selectable>
                  {id === "exposure" || id === "location" ? (
                    <span className="font-mono text-[11.5px]" dir="ltr">
                      {v}
                    </span>
                  ) : (
                    v
                  )}
                </dd>
              </div>
            ))}
        </dl>
      )}
    </div>
  );
}
