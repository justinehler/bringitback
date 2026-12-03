import { useEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, ZoomIn, ZoomOut } from "lucide-react";
import type { PDFDocumentProxy } from "pdfjs-dist";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, Spinner } from "@/components/ui";

type PdfPayload = Extract<PreviewPayload, { kind: "pdf" }>;

let pdfjsPromise: Promise<typeof import("pdfjs-dist")> | null = null;
function loadPdfJs() {
  pdfjsPromise ??= Promise.all([import("pdfjs-dist"), import("pdfjs-dist/build/pdf.worker.min.mjs?url")]).then(([lib, worker]) => {
    lib.GlobalWorkerOptions.workerSrc = worker.default;
    return lib;
  });
  return pdfjsPromise;
}

/** Renders PDF pages with pdf.js (WebKit on macOS/Linux has no built-in PDF viewer inside a webview). */
export function PdfPreview({ p }: { p: PdfPayload }) {
  const [doc, setDoc] = useState<PDFDocumentProxy | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [zoom, setZoom] = useState(1);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let live = true;
    let loaded: PDFDocumentProxy | null = null;
    setDoc(null);
    setError(null);
    setPage(1);
    loadPdfJs()
      .then((lib) => lib.getDocument({ url: p.url, isEvalSupported: false }).promise)
      .then((d) => {
        loaded = d;
        if (live) setDoc(d);
        else void d.destroy();
      })
      .catch((err: unknown) => live && setError(err instanceof Error ? err.message : String(err)));
    return () => {
      live = false;
      void loaded?.destroy();
    };
  }, [p.url]);

  useEffect(() => {
    if (!doc || !canvasRef.current || !wrapRef.current) return;
    let cancelled = false;
    let task: { cancel(): void; promise: Promise<void> } | null = null;
    void doc.getPage(page).then((pg) => {
      if (cancelled || !canvasRef.current || !wrapRef.current) return;
      const base = pg.getViewport({ scale: 1 });
      const width = (wrapRef.current.clientWidth - 24) * zoom;
      const dpr = window.devicePixelRatio || 1;
      const vp = pg.getViewport({ scale: (width / base.width) * dpr });
      const c = canvasRef.current;
      c.width = vp.width;
      c.height = vp.height;
      c.style.width = `${vp.width / dpr}px`;
      c.style.height = `${vp.height / dpr}px`;
      task = pg.render({ canvasContext: c.getContext("2d")!, viewport: vp });
      task.promise.catch(() => undefined);
    });
    return () => {
      cancelled = true;
      task?.cancel();
    };
  }, [doc, page, zoom]);

  const pages = doc?.numPages ?? p.pageCount ?? 0;

  return (
    <div className="overflow-hidden rounded-[9px] border border-line">
      <div ref={wrapRef} className="scroll-quiet flex max-h-[460px] min-h-[220px] justify-center overflow-auto bg-sunken p-3">
        {error ? (
          <div className="self-center px-4 text-center text-[12.5px] text-muted">This PDF couldn't be rendered. It may be damaged; recovering it is still worth trying. ({error})</div>
        ) : !doc ? (
          <div className="self-center text-muted">
            <Spinner />
          </div>
        ) : null}
        <canvas ref={canvasRef} className={doc && !error ? "block shrink-0 rounded-[2px] bg-white shadow-[0_1px_4px_rgba(0,0,0,0.25)]" : "hidden"} />
      </div>
      <div className="flex items-center gap-1 border-t border-line bg-sunken/60 px-1.5 py-1">
        <IconButton size="sm" label="Previous page" disabled={page <= 1} onClick={() => setPage(page - 1)}>
          <ChevronLeft size={14} />
        </IconButton>
        <span className="tnum font-mono text-[11px] text-muted">{pages ? `${page} / ${pages}` : "—"}</span>
        <IconButton size="sm" label="Next page" disabled={page >= pages} onClick={() => setPage(page + 1)}>
          <ChevronRight size={14} />
        </IconButton>
        <span className="flex-1" />
        <IconButton size="sm" label="Zoom out" disabled={zoom <= 1} onClick={() => setZoom(Math.max(1, zoom - 0.5))}>
          <ZoomOut size={14} />
        </IconButton>
        <IconButton size="sm" label="Zoom in" disabled={zoom >= 3} onClick={() => setZoom(Math.min(3, zoom + 0.5))}>
          <ZoomIn size={14} />
        </IconButton>
      </div>
    </div>
  );
}
