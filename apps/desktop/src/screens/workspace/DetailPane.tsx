import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, ExternalLink, FileX2, MousePointerClick, ShieldAlert, X } from "lucide-react";
import { bridge, type FsEntry, type PreviewPayload } from "@/api/bridge";
import { Button, Callout, HealthBadge, IconButton, Segmented, Spinner } from "@/components/ui";
import { EntryIcon } from "@/components/common";
import { formatBytes, formatCount, formatDateTime } from "@/lib/format";
import { descendantFiles, displayPath, useFolderSelection } from "@/state/derived";
import { useApp } from "@/state/store";
import { sourceLabel } from "./FileBrowser";
import { Inspector } from "./inspector/Inspector";
import { ImagePreview } from "./preview/ImagePreview";
import { AudioPreview, VideoPreview } from "./preview/MediaPreview";
import { PdfPreview } from "./preview/PdfPreview";
import { TextPreview } from "./preview/TextPreview";

const DETAIL_WIDTH_KEY = "bib.detailWidth";
const MIN_DETAIL_WIDTH = 300;

function maxDetailWidth() {
  if (typeof window === "undefined") return 900;
  return Math.max(520, Math.min(1200, window.innerWidth - 360));
}

function initialDetailWidth() {
  try {
    const saved = Number(localStorage.getItem(DETAIL_WIDTH_KEY));
    if (Number.isFinite(saved) && saved >= MIN_DETAIL_WIDTH) {
      return Math.min(maxDetailWidth(), saved);
    }
  } catch {
    // Ignore storage failures.
  }
  return 380;
}

export function DetailPane() {
  const session = useApp((s) => s.session);
  const focusedId = useApp((s) => s.focusedId);
  const entry = useApp((s) => (s.focusedId ? s.entries.get(s.focusedId) : undefined));
  const tab = useApp((s) => s.detailTab);
  const setTab = useApp((s) => s.setDetailTab);
  const setDetailOpen = useApp((s) => s.setDetailOpen);
  const inspectorEnabled = useApp((s) => s.inspectorEnabled);
  const entries = useApp((s) => s.entries);
  const toast = useApp((s) => s.toast);

  const [width, setWidth] = useState(initialDetailWidth);
  const dragging = useRef(false);
  const cleanupResize = useRef<(() => void) | null>(null);
  const targetWidth = Math.min(
    maxDetailWidth(),
    inspectorEnabled && tab === "inspector" && entry ? Math.max(width, 460) : width,
  );

  useEffect(() => () => cleanupResize.current?.(), []);

  useEffect(() => {
    const onWindowResize = () => {
      setWidth((w) => Math.min(maxDetailWidth(), Math.max(MIN_DETAIL_WIDTH, w)));
    };
    window.addEventListener("resize", onWindowResize);
    return () => window.removeEventListener("resize", onWindowResize);
  }, []);

  const startResize = (e: React.MouseEvent) => {
    e.preventDefault();
    cleanupResize.current?.();
    dragging.current = true;
    const startX = e.clientX;
    const startW = targetWidth;
    let latest = startW;
    const onMove = (ev: MouseEvent) => {
      if (!dragging.current) return;
      latest = Math.max(MIN_DETAIL_WIDTH, Math.min(maxDetailWidth(), startW + (startX - ev.clientX)));
      setWidth(latest);
    };
    const onUp = () => {
      dragging.current = false;
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      cleanupResize.current = null;
      try {
        localStorage.setItem(DETAIL_WIDTH_KEY, String(Math.round(latest)));
      } catch {
        // Ignore storage failures.
      }
    };
    cleanupResize.current = onUp;
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const openPopout = () => {
    if (!session || !entry || entry.kind === "folder") return;
    void bridge()
      .openPreviewWindow(session.id, entry.id, entry.name)
      .catch((err: unknown) => toast(err instanceof Error ? err.message : String(err), "error"));
  };

  return (
    <aside
      style={{ width: targetWidth }}
      className="relative flex shrink-0 flex-col border-l border-line bg-canvas"
      aria-label="File details"
    >
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize preview pane"
        onMouseDown={startResize}
        className="absolute inset-y-0 -left-1 z-10 w-2 cursor-col-resize hover:bg-accent/25"
      />
      {!entry ? (
        <>
          <div className="flex h-[42px] shrink-0 items-center justify-between border-b border-line px-3.5">
            <span className="text-[12.5px] font-medium text-muted">Preview</span>
            <IconButton size="sm" label="Close preview pane" onClick={() => setDetailOpen(false)}>
              <X size={14} />
            </IconButton>
          </div>
          <div className="flex flex-1 flex-col items-center justify-center gap-2 px-8 text-center">
            <MousePointerClick size={20} className="text-subtle" />
            <div className="text-[13px] font-medium text-muted">{focusedId ? "File not in current view" : "No file selected"}</div>
          </div>
        </>
      ) : (
        <>
          <div className="shrink-0 border-b border-line px-4 pt-3 pb-2.5">
            <div className="flex items-start gap-2.5">
              <div className="mt-0.5">
                <EntryIcon entry={entry} size={18} />
              </div>
              <div className="min-w-0 flex-1">
                <h2 className="text-[13.5px] leading-snug font-semibold break-words" data-selectable>
                  {entry.name}
                </h2>
                <div className="mt-0.5 truncate font-mono text-[11px] text-subtle" title={displayPath(entries, entry)} data-selectable>
                  {displayPath(entries, entry)}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-0.5">
                {entry.kind === "file" && (
                  <IconButton size="sm" label="Open preview in new window" onClick={openPopout}>
                    <ExternalLink size={14} />
                  </IconButton>
                )}
                <IconButton size="sm" label="Close preview pane" onClick={() => setDetailOpen(false)}>
                  <X size={14} />
                </IconButton>
              </div>
            </div>
            {inspectorEnabled && (
              <div className="mt-2.5">
                <Segmented
                  label="Detail view"
                  size="sm"
                  value={tab}
                  onChange={setTab}
                  options={[
                    { value: "preview", label: "Preview" },
                    { value: "inspector", label: "Inspector" },
                  ]}
                />
              </div>
            )}
          </div>
          <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-4 py-3.5">
            {inspectorEnabled && tab === "inspector" ? (
              <Inspector key={entry.id} entry={entry} />
            ) : entry.kind === "folder" ? (
              <FolderSummary key={entry.id} entry={entry} />
            ) : (
              <FilePreview key={entry.id} entry={entry} />
            )}
          </div>
        </>
      )}
    </aside>
  );
}

function FolderSummary({ entry }: { entry: FsEntry }) {
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const rev = useApp((s) => s.rev);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const openFolder = useApp((s) => s.openFolder);
  const { totals, selected } = useFolderSelection();
  const { files, bytes, deleted } = useMemo(() => {
    void rev;
    const list = descendantFiles(children, entries, entry.id);
    let b = 0;
    let d = 0;
    for (const id of list) {
      const f = entries.get(id);
      if (!f) continue;
      b += f.size;
      if (f.deleted) d++;
    }
    return { files: list, bytes: b, deleted: d };
  }, [children, entries, entry.id, rev]);
  const total = totals.get(entry.id) ?? 0;
  const sel = selected.get(entry.id) ?? 0;
  return (
    <div className="flex flex-col gap-4">
      <Facts
        rows={[
          ["Contains", `${formatCount(total)} files`],
          ["Total size", formatBytes(bytes)],
          ["Deleted files", formatCount(deleted)],
          ["Modified", formatDateTime(entry.modified)],
          ["Found via", sourceLabel(entry.source)],
        ]}
      />
      <div className="flex gap-2">
        <Button onClick={() => openFolder(entry.id)}>Open folder</Button>
        <Button variant={sel === total ? "secondary" : "primary"} disabled={total === 0} onClick={() => toggleSelect(files, sel !== total)}>
          {sel === total && total > 0 ? "Deselect all" : `Select all ${formatCount(total)}`}
        </Button>
      </div>
    </div>
  );
}

function FilePreview({ entry }: { entry: FsEntry }) {
  const session = useApp((s) => s.session)!;
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const selected = useApp((s) => s.selection.has(entry.id));
  const toggleSelect = useApp((s) => s.toggleSelect);
  const [payload, setPayload] = useState<PreviewPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setPayload(null);
    setError(null);
    bridge()
      .getPreview(session.id, entry.id)
      .then((p) => live && setPayload(p))
      .catch((err: unknown) => live && setError(err instanceof Error ? err.message : String(err)));
    return () => {
      live = false;
    };
  }, [session.id, entry.id]);

  const pct = Math.round(entry.recoverable * 100);

  return (
    <div className="flex flex-col gap-4">
      {entry.health === "partial" && (
        <Callout tone="caution" icon={<AlertTriangle size={15} />} title={`Partially overwritten (${pct}% intact)`} />
      )}
      {entry.contentStatus === "zeroedTrim" ? (
        <Callout tone="danger" icon={<ShieldAlert size={15} />} title="Zeroed by TRIM">
          The SSD erased this file's blocks after deletion. Its data reads back as zeros and can't be recovered.
        </Callout>
      ) : entry.health === "overwritten" ? (
        <Callout tone="danger" icon={<ShieldAlert size={15} />} title="Overwritten">
          File data has been replaced.
        </Callout>
      ) : entry.contentStatus === "headerMismatch" ? (
        <Callout tone="caution" icon={<AlertTriangle size={15} />} title="Header doesn't match file type">
          Starting bytes don't match this format. Blocks may have been reused.
        </Callout>
      ) : null}

      {error ? (
        <div className="rounded-[9px] border border-line px-4 py-6 text-center text-[12.5px] text-muted">{error}</div>
      ) : !payload ? (
        <div className="flex h-40 items-center justify-center rounded-[9px] border border-line text-muted">
          <Spinner />
        </div>
      ) : payload.kind === "image" ? (
        <ImagePreview p={payload} />
      ) : payload.kind === "text" ? (
        <TextPreview p={payload} partial={entry.health === "partial"} />
      ) : payload.kind === "pdf" ? (
        <PdfPreview p={payload} />
      ) : payload.kind === "video" ? (
        <VideoPreview p={payload} />
      ) : payload.kind === "audio" ? (
        <AudioPreview p={payload} />
      ) : (
        <div className="flex flex-col items-center gap-2 rounded-[9px] border border-dashed border-line-strong px-5 py-8 text-center">
          <FileX2 size={22} className="text-subtle" />
          <p className="max-w-[34ch] text-[12.5px] text-muted">{payload.reason}</p>
        </div>
      )}

      <Facts
        rows={[
          ["Status", <HealthBadge key="h" health={entry.health} contentStatus={entry.contentStatus} />],
          ["Size", formatBytes(entry.size)],
          ["Modified", formatDateTime(entry.modified)],
          ...(entry.created && entry.created !== entry.modified ? ([["Created", formatDateTime(entry.created)]] as Array<[string, React.ReactNode]>) : []),
          ...(entry.deletedAt && entry.source.tier !== "carved" ? ([["Deleted", formatDateTime(entry.deletedAt)]] as Array<[string, React.ReactNode]>) : []),
          ["Found via", sourceLabel(entry.source)],
        ]}
      />

      <div className="flex gap-2">
        <Button
          variant="primary"
          className="!bg-brand hover:!bg-brand-hover disabled:!bg-line-strong"
          disabled={entry.health === "overwritten"}
          onClick={() => setRecoveryOpen(true, [entry.id])}
        >
          Recover
        </Button>
        <Button onClick={() => toggleSelect([entry.id], !selected)}>{selected ? "Deselect" : "Select"}</Button>
      </div>
    </div>
  );
}

function Facts({ rows }: { rows: Array<[string, React.ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1.5 text-[12.5px]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-subtle">{k}</dt>
          <dd className="min-w-0 truncate text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
