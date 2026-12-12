import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, Download, FileX2, FolderOpen, ShieldAlert } from "lucide-react";
import { bridge, type FsEntry, type PreviewPayload, type RecoveryProgress, type Unsubscribe } from "@/api/bridge";
import { EntryIcon } from "@/components/common";
import { Button, Callout, HealthBadge, Segmented, Spinner } from "@/components/ui";
import { formatBytes, formatDateTime } from "@/lib/format";
import { getRevealLabel } from "@/lib/platform";
import { useApp } from "@/state/store";
import { sourceLabel } from "@/screens/workspace/FileBrowser";
import { Inspector } from "@/screens/workspace/inspector/Inspector";
import { ArchivePreview } from "@/screens/workspace/preview/ArchivePreview";
import { ImagePreview } from "@/screens/workspace/preview/ImagePreview";
import { AudioPreview, VideoPreview } from "@/screens/workspace/preview/MediaPreview";
import { OfficePreview } from "@/screens/workspace/preview/OfficePreview";
import { PdfPreview } from "@/screens/workspace/preview/PdfPreview";
import { TextPreview } from "@/screens/workspace/preview/TextPreview";

export function PreviewWindow({ sessionId, entryId }: { sessionId: string; entryId: string }) {
  const { t } = useTranslation();
  const toast = useApp((s) => s.toast);
  const [entry, setEntry] = useState<FsEntry | null>(null);
  const [payload, setPayload] = useState<PreviewPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"preview" | "inspector">("preview");
  const [recovering, setRecovering] = useState(false);
  const [recoveredTo, setRecoveredTo] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setEntry(null);
    setPayload(null);
    setError(null);
    void Promise.all([bridge().getEntry(sessionId, entryId), bridge().getPreview(sessionId, entryId)])
      .then(([e, p]) => {
        if (!live) return;
        setEntry(e);
        setPayload(p);
        document.title = `${e.name} — BringItBack`;
      })
      .catch((err: unknown) => {
        if (live) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      live = false;
    };
  }, [sessionId, entryId]);

  const recoverSingle = async () => {
    if (!entry || recovering) return;
    try {
      const dest = await bridge().pickDestination();
      if (!dest) return;
      const checked = await bridge().checkDestination(dest.path, sessionId);
      if (checked.sameDevice) {
        toast(t("detail.chooseDifferentDrive"), "error");
        return;
      }
      if (!checked.writable) {
        toast(t("detail.folderNotWritable"), "error");
        return;
      }
      setRecovering(true);
      setRecoveredTo(null);
      const jobId = await bridge().startRecovery({
        sessionId,
        entryIds: [entry.id],
        destination: checked.path,
        conflict: "keepBoth",
        preserveHierarchy: false,
        preserveTimestamps: true,
        includePartial: true,
        writeManifest: false,
      });
      let unsub: Unsubscribe | null = null;
      unsub = await bridge().onRecoveryProgress(jobId, (p: RecoveryProgress) => {
        if (p.state !== "running") {
          setRecovering(false);
          unsub?.();
          if (p.state === "done" && p.failed.length === 0) {
            setRecoveredTo(p.destination);
            toast(t("detail.recoveredSingleToast", { name: entry.name }), "success");
          } else {
            const why = p.failed[0]?.reason ?? t("detail.recoveryDidNotComplete");
            toast(why, "error");
          }
        }
      });
    } catch (err) {
      setRecovering(false);
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  if (error) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 bg-canvas p-8 text-center">
        <FileX2 size={24} className="text-subtle" />
        <div className="text-[13.5px] font-semibold">{t("detail.couldNotOpenPreview")}</div>
        <p className="max-w-[44ch] text-[12.5px] text-muted">{error}</p>
      </div>
    );
  }

  if (!entry) {
    return (
      <div className="flex h-full items-center justify-center bg-canvas text-muted">
        <Spinner />
      </div>
    );
  }

  const pct = Math.round(entry.recoverable * 100);

  return (
    <div className="flex h-full flex-col bg-canvas">
      <header className="flex shrink-0 items-center gap-3 border-b border-line bg-canvas px-4 py-2.5">
        <EntryIcon entry={entry} size={20} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h1 className="truncate text-[14px] font-semibold" data-selectable dir="ltr">
              {entry.name}
            </h1>
            <HealthBadge health={entry.health} contentStatus={entry.contentStatus} />
          </div>
          <div className="mt-0.5 flex items-center gap-2 text-[11.5px] text-subtle">
            <span className="truncate">{sourceLabel(entry.source)}</span>
            <span>·</span>
            <span className="tnum shrink-0" dir="ltr">
              {formatBytes(entry.size)}
            </span>
            {entry.modified && (
              <>
                <span>·</span>
                <span className="shrink-0">{formatDateTime(entry.modified)}</span>
              </>
            )}
          </div>
        </div>
        <Segmented
          label={t("detail.previewViewAria")}
          size="sm"
          value={tab}
          onChange={setTab}
          options={[
            { value: "preview", label: t("detail.preview") },
            { value: "inspector", label: t("detail.inspector") },
          ]}
        />
        {recoveredTo ? (
          <Button
            size="sm"
            icon={<FolderOpen size={13} />}
            onClick={() =>
              void bridge()
                .revealPath(recoveredTo)
                .catch((err: unknown) => toast(err instanceof Error ? err.message : String(err), "error"))
            }
          >
            {getRevealLabel()}
          </Button>
        ) : null}
        <Button
          size="sm"
          variant="primary"
          className="!bg-brand hover:!bg-brand-hover disabled:!bg-line-strong"
          disabled={entry.health === "overwritten" || recovering}
          icon={recovering ? <Spinner size={12} /> : recoveredTo ? <CheckCircle2 size={13} /> : <Download size={13} />}
          onClick={() => void recoverSingle()}
        >
          {recovering ? t("detail.recovering") : t("topBar.recover")}
        </Button>
      </header>

      <main className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden p-4">
        {entry.health === "partial" && (
          <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("detail.partiallyOverwritten", { percent: pct })} />
        )}
        {entry.contentStatus === "zeroedTrim" ? (
          <Callout tone="danger" icon={<ShieldAlert size={15} />} title={t("detail.zeroedByTrimTitle")}>
            {t("detail.zeroedByTrimBody")}
          </Callout>
        ) : entry.health === "overwritten" ? (
          <Callout tone="danger" icon={<ShieldAlert size={15} />} title={t("detail.overwrittenTitle")}>
            {t("detail.overwrittenBody")}
          </Callout>
        ) : entry.contentStatus === "headerMismatch" ? (
          <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("detail.headerMismatchTitle")}>
            {t("detail.headerMismatchBody")}
          </Callout>
        ) : null}

        {tab === "inspector" ? (
          <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto pe-1">
            <Inspector entry={entry} sessionId={sessionId} />
          </div>
        ) : !payload ? (
          <div className="flex flex-1 items-center justify-center rounded-[9px] border border-line text-muted">
            <Spinner />
          </div>
        ) : payload.kind === "image" ? (
          <ImagePreview p={payload} fullViewport />
        ) : payload.kind === "text" ? (
          <TextPreview p={payload} partial={entry.health === "partial"} fullViewport />
        ) : payload.kind === "pdf" ? (
          <PdfPreview p={payload} fullViewport />
        ) : payload.kind === "video" ? (
          <VideoPreview p={payload} fullViewport />
        ) : payload.kind === "audio" ? (
          <div className="my-auto">
            <AudioPreview p={payload} />
          </div>
        ) : payload.kind === "archive" ? (
          <ArchivePreview p={payload} fullViewport />
        ) : payload.kind === "office" ? (
          <OfficePreview p={payload} fullViewport />
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-[9px] border border-dashed border-line-strong px-5 py-8 text-center">
            <FileX2 size={24} className="text-subtle" />
            <p className="max-w-[40ch] text-[13px] text-muted">{payload.reason}</p>
          </div>
        )}
      </main>
    </div>
  );
}
