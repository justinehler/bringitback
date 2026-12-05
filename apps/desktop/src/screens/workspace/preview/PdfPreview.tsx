import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronLeft, ChevronRight, Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import type { PDFDocumentLoadingTask, PDFDocumentProxy } from "pdfjs-dist";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, Spinner, cx } from "@/components/ui";

type PdfPayload = Extract<PreviewPayload, { kind: "pdf" }>;

const MAX_CANVAS_PIXELS = 4_000_000;

let pdfjsPromise: Promise<typeof import("pdfjs-dist")> | null = null;
function loadPdfJs() {
  pdfjsPromise ??= Promise.all([import("pdfjs-dist"), import("pdfjs-dist/build/pdf.worker.min.mjs?url")])
    .then(([lib, worker]) => {
      lib.GlobalWorkerOptions.workerSrc = worker.default;
      return lib;
    })
    .catch((err) => {
      pdfjsPromise = null;
      throw err;
    });
  return pdfjsPromise;
}

/** Renders PDF pages with pdf.js (WebKit on macOS/Linux has no built-in PDF viewer inside a webview). */
export function PdfPreview({ p, fullViewport = false }: { p: PdfPayload; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const [doc, setDoc] = useState<PDFDocumentProxy | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [zoom, setZoom] = useState(1);
  const [wrapWidth, setWrapWidth] = useState(0);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);

  // Re-render crisply whenever the user resizes the preview pane or pop-out window.
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const sync = () => {
      const w = Math.floor(el.clientWidth);
      if (w > 0) setWrapWidth((prev) => (Math.abs(prev - w) >= 6 ? w : prev));
    };
    sync();
    const ro = new ResizeObserver(() => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(sync, 70);
    });
    ro.observe(el);
    return () => {
      if (timer) clearTimeout(timer);
      ro.disconnect();
    };
  }, []);

  useEffect(() => {
    let live = true;
    let loadingTask: PDFDocumentLoadingTask | null = null;
    let loaded: PDFDocumentProxy | null = null;
    setDoc(null);
    setError(null);
    setPage(1);
    setZoom(1);
    loadPdfJs()
      .then((lib) => {
        if (!live) return null;
        // Stream only the requested pages over HTTP Range requests rather than fetching
        // an entire 200 MB PDF into webview RAM upfront.
        loadingTask = lib.getDocument({
          url: p.url,
          isEvalSupported: false,
          disableAutoFetch: true,
          disableStream: false,
          rangeChunkSize: 65536,
        });
        return loadingTask.promise;
      })
      .then((d) => {
        if (!d) return;
        loaded = d;
        if (live) setDoc(d);
        else void d.destroy();
      })
      .catch((err: unknown) => {
        if (live) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      live = false;
      void loadingTask?.destroy();
      void loaded?.destroy();
    };
  }, [p.url]);

  useEffect(() => {
    if (!doc || !canvasRef.current || !wrapRef.current) return;
    let cancelled = false;
    let task: { cancel(): void; promise: Promise<void> } | null = null;
    let activePage: Awaited<ReturnType<PDFDocumentProxy["getPage"]>> | null = null;

    void doc
      .getPage(page)
      .then((pg) => {
        activePage = pg;
        if (cancelled || !canvasRef.current || !wrapRef.current) {
          pg.cleanup();
          return;
        }
        const base = pg.getViewport({ scale: 1 });
        if (base.width <= 0 || base.height <= 0) return;
        const measured = wrapWidth > 0 ? wrapWidth : wrapRef.current.clientWidth;
        const width = Math.max(120, measured - 24) * zoom;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        let scale = (width / base.width) * dpr;
        // Cap canvas backing store to ~16 MB so giant blueprints or zoomed pages never OOM.
        const pixels = base.width * scale * base.height * scale;
        if (pixels > MAX_CANVAS_PIXELS) {
          scale *= Math.sqrt(MAX_CANVAS_PIXELS / pixels);
        }
        const vp = pg.getViewport({ scale });
        const c = canvasRef.current;
        const ctx = c.getContext("2d");
        if (!ctx) return;
        c.width = Math.max(1, Math.floor(vp.width));
        c.height = Math.max(1, Math.floor(vp.height));
        c.style.width = `${vp.width / dpr}px`;
        c.style.height = `${vp.height / dpr}px`;
        task = pg.render({ canvasContext: ctx, viewport: vp });
        return task.promise
          .catch(() => undefined)
          .finally(() => pg.cleanup());
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      cancelled = true;
      task?.cancel();
      activePage?.cleanup();
    };
  }, [doc, page, zoom, wrapWidth]);

  const pages = doc?.numPages ?? p.pageCount ?? 0;

  return (
    <div className={cx("flex flex-col overflow-hidden rounded-[9px] border border-line", fullViewport && "min-h-0 flex-1")}>
      <div
        ref={wrapRef}
        className={cx(
          "scroll-quiet flex items-start justify-center overflow-auto bg-sunken p-3",
          fullViewport ? "min-h-0 flex-1" : "max-h-[65vh] min-h-[220px]",
        )}
      >
        {error ? (
          <div className="self-center px-4 text-center text-[12.5px] text-muted">{t("detail.pdfRenderError", { error })}</div>
        ) : !doc ? (
          <div className="self-center text-muted">
            <Spinner />
          </div>
        ) : null}
        <canvas ref={canvasRef} className={doc && !error ? "block shrink-0 rounded-[2px] bg-white shadow-[0_1px_4px_rgba(0,0,0,0.25)]" : "hidden"} />
      </div>
      <div className="flex shrink-0 items-center gap-1 border-t border-line bg-sunken/60 px-1.5 py-1">
        <IconButton size="sm" label={t("detail.previousPage")} disabled={page <= 1} onClick={() => setPage(page - 1)}>
          <ChevronLeft size={14} className="rtl:rotate-180" />
        </IconButton>
        <span className="tnum font-mono text-[11px] text-muted" dir="ltr">
          {pages ? `${page} / ${pages}` : "—"}
        </span>
        <IconButton size="sm" label={t("detail.nextPage")} disabled={page >= pages} onClick={() => setPage(page + 1)}>
          <ChevronRight size={14} className="rtl:rotate-180" />
        </IconButton>
        <div className="flex-1" />
        <span className="tnum w-10 text-end font-mono text-[11px] text-muted" dir="ltr">
          {Math.round(zoom * 100)}%
        </span>
        <IconButton size="sm" label={t("detail.zoomOut")} disabled={!doc || zoom <= 0.5} onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.25).toFixed(2)))}>
          <ZoomOut size={14} />
        </IconButton>
        <IconButton size="sm" label={t("detail.zoomIn")} disabled={!doc || zoom >= 3} onClick={() => setZoom((z) => Math.min(3, +(z + 0.25).toFixed(2)))}>
          <ZoomIn size={14} />
        </IconButton>
        <IconButton size="sm" label={t("detail.fitToWidth")} disabled={!doc || zoom === 1} onClick={() => setZoom(1)}>
          <Maximize2 size={13} />
        </IconButton>
      </div>
    </div>
  );
}
