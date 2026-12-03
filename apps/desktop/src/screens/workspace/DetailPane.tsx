import { useEffect, useState } from "react";
import { AlertTriangle, FileX2, MousePointerClick, ShieldAlert } from "lucide-react";
import { bridge, type FsEntry, type PreviewPayload } from "@/api/bridge";
import { Button, Callout, HealthBadge, Segmented, Spinner, cx } from "@/components/ui";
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

export function DetailPane() {
  const focusedId = useApp((s) => s.focusedId);
  const entry = useApp((s) => (s.focusedId ? s.entries.get(s.focusedId) : undefined));
  const tab = useApp((s) => s.detailTab);
  const setTab = useApp((s) => s.setDetailTab);
  const inspectorEnabled = useApp((s) => s.inspectorEnabled);
  const entries = useApp((s) => s.entries);

  return (
    <aside
      className={cx(
        "flex shrink-0 flex-col border-l border-line bg-canvas transition-[width] duration-150",
        inspectorEnabled && tab === "inspector" && entry ? "w-[540px] max-[1440px]:w-[480px] max-[1200px]:w-[420px]" : "w-[380px] max-[1200px]:w-[330px]",
      )}
      aria-label="File details"
    >
      {!entry ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 px-8 text-center">
          <MousePointerClick size={22} className="text-subtle" />
          <div className="text-[13px] font-medium">{focusedId ? "This file is no longer in view" : "Select a file to preview it"}</div>
          <p className="text-[12.5px] text-muted">Photos, videos, documents and text open right here, before you recover anything.</p>
        </div>
      ) : (
        <>
          <div className="shrink-0 border-b border-line px-4 pt-3.5 pb-3">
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
            </div>
            {inspectorEnabled && (
              <div className="mt-3">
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
          <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-4 py-4">
            {inspectorEnabled && tab === "inspector" ? <Inspector entry={entry} /> : entry.kind === "folder" ? <FolderSummary entry={entry} /> : <FilePreview entry={entry} />}
          </div>
        </>
      )}
    </aside>
  );
}

function FolderSummary({ entry }: { entry: FsEntry }) {
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const openFolder = useApp((s) => s.openFolder);
  const { totals, selected } = useFolderSelection();
  const files = descendantFiles(children, entries, entry.id);
  const total = totals.get(entry.id) ?? 0;
  const sel = selected.get(entry.id) ?? 0;
  const bytes = files.reduce((s, id) => s + (entries.get(id)?.size ?? 0), 0);
  const deleted = files.filter((id) => entries.get(id)?.deleted).length;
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
        <Callout tone="caution" icon={<AlertTriangle size={16} />} title={`Partly overwritten, about ${pct}% intact`}>
          Newer data has replaced part of this file. You can still recover it; the damaged part will be missing or blank.
        </Callout>
      )}
      {entry.health === "overwritten" && (
        <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Overwritten">
          The file's name and details survived, but its contents have been replaced by newer data.
        </Callout>
      )}

      {error ? (
        <div className="rounded-[9px] border border-line px-4 py-6 text-center text-[12.5px] text-muted">{error}</div>
      ) : !payload ? (
        <div className="flex h-40 items-center justify-center rounded-[9px] border border-line text-muted">
          <Spinner />
        </div>
      ) : payload.kind === "image" ? (
        <ImagePreview p={payload} />
      ) : payload.kind === "text" ? (
        <TextPreview p={payload} />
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
          ["Status", <HealthBadge key="h" health={entry.health} />],
          ["Size", formatBytes(entry.size)],
          ["Modified", formatDateTime(entry.modified)],
          ...(entry.created && entry.created !== entry.modified ? ([["Created", formatDateTime(entry.created)]] as Array<[string, React.ReactNode]>) : []),
          ...(entry.deletedAt && entry.source.tier !== "carved" ? ([["Deleted", formatDateTime(entry.deletedAt)]] as Array<[string, React.ReactNode]>) : []),
          ["Found via", sourceLabel(entry.source)],
        ]}
      />

      <div className="flex gap-2">
        <Button variant="primary" disabled={entry.health === "overwritten"} onClick={() => setRecoveryOpen(true, [entry.id])}>
          Recover this file
        </Button>
        <Button onClick={() => toggleSelect([entry.id], !selected)}>{selected ? "Remove from selection" : "Add to selection"}</Button>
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
