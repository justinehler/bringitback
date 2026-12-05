import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Clapperboard, FolderOpen, OctagonAlert } from "lucide-react";
import { bridge, type ExportedClipInfo, type ReassembledClip, type Unsubscribe, type VideoRebuildProgress } from "@/api/bridge";
import { Button, Callout, Modal, ProgressBar, Spinner, Tag, cx } from "@/components/ui";
import { formatBytes, formatClock, formatCount } from "@/lib/format";
import { getRevealLabel } from "@/lib/platform";
import { useApp } from "@/state/store";

const CODEC_LABEL: Record<string, string> = {
  avc1: "H.264",
  avc3: "H.264",
  hvc1: "HEVC",
  hev1: "HEVC",
  mp4v: "MPEG-4",
  ap4h: "ProRes 4444",
  apch: "ProRes HQ",
  apcn: "ProRes",
  av01: "AV1",
};

/** Best-effort camera family from the MP4/MOV brand; falls back to the container. */
function profileOf(c: ReassembledClip): string {
  const brand = c.brand.trim();
  const b = brand.toLowerCase();
  if (b === "xavc") return "Sony XAVC";
  if (b === "caep") return "Canon";
  if (b === "niko") return "Nikon";
  if (b === "qt") return "QuickTime (MOV)";
  const container = c.extension.toUpperCase();
  return brand ? `${container} · ${brand}` : container;
}

const resolutionOf = (c: ReassembledClip) => {
  if (!c.width || !c.height) return null;
  if (c.height === 2160 || c.width === 3840) return "4K";
  if (c.height === 1080) return "1080p";
  if (c.height === 720) return "720p";
  return `${c.width}×${c.height}`;
};

type ExportState = { busy: true } | { busy: false; info: ExportedClipInfo };

/** Finds fragmented / interleaved camera clips (GoPro, Sony, DJI, Canon) and rebuilds them into playable files. */
export function VideoReassemblyModal() {
  const { t } = useTranslation();
  const open = useApp((s) => s.videoRebuildOpen);
  const setOpen = useApp((s) => s.setVideoRebuildOpen);
  const session = useApp((s) => s.session);
  const toast = useApp((s) => s.toast);

  const [progress, setProgress] = useState<VideoRebuildProgress | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exports, setExports] = useState<Record<string, ExportState>>({});
  const unsub = useRef<Unsubscribe | null>(null);
  const jobRef = useRef<string | null>(null);
  const runningRef = useRef(false);
  const openRef = useRef(open);
  openRef.current = open;

  useEffect(() => {
    if (!open) return;
    return () => {
      unsub.current?.();
      unsub.current = null;
      const job = jobRef.current;
      if (job && runningRef.current) {
        void bridge().cancelVideoReassembly(job).catch(() => undefined);
        setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
      }
    };
  }, [open]);

  // A different scan invalidates the results.
  useEffect(() => {
    setProgress(null);
    setExports({});
    setError(null);
    jobRef.current = null;
  }, [session?.id]);

  const running = progress?.state === "running" || starting;
  runningRef.current = running;

  const start = async () => {
    if (!session || running) return;
    setStarting(true);
    setError(null);
    setExports({});
    setProgress(null);
    unsub.current?.();
    unsub.current = null;
    try {
      const jobId = await bridge().startVideoReassembly({ sessionId: session.id });
      if (!openRef.current) {
        void bridge().cancelVideoReassembly(jobId).catch(() => undefined);
        return;
      }
      jobRef.current = jobId;
      unsub.current = await bridge().onVideoRebuildProgress(jobId, (p) => {
        if (p.jobId !== jobRef.current) return;
        setProgress((prev) => (prev && prev.state !== "running" && p.state === "running" ? prev : p));
        if (p.state === "failed") setError(p.error || t("videoRebuild.scanFailedFallback"));
      });
      setProgress((prev) => prev ?? { jobId, state: "running", bytesDone: 0, bytesTotal: session.bytesTotal, clips: [] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setStarting(false);
    }
  };

  const cancel = () => {
    if (!progress) return;
    void bridge()
      .cancelVideoReassembly(progress.jobId)
      .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"));
    setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
  };

  const exportClip = async (clip: ReassembledClip) => {
    if (!progress || !session) return;
    const jobId = progress.jobId;
    try {
      const dest = await bridge().pickDestination();
      if (!dest) return;
      // Never write recovered data back onto the drive being recovered.
      const check = await bridge().checkDestination(dest.path, session.id);
      if (check.sameDevice) {
        toast(t("videoRebuild.sameDriveError"), "error");
        return;
      }
      if (!check.writable) {
        toast(t("videoRebuild.notWritableError"), "error");
        return;
      }
      if (check.freeBytes != null && check.freeBytes < clip.size) {
        toast(t("videoRebuild.noSpaceError", { size: formatBytes(clip.size) }), "error");
        return;
      }
      setExports((m) => ({ ...m, [clip.id]: { busy: true } }));
      const info = await bridge().exportReassembledVideo(jobId, clip.id, dest.path);
      if (!info) {
        setExports(({ [clip.id]: _drop, ...rest }) => rest);
        return;
      }
      setExports((m) => ({ ...m, [clip.id]: { busy: false, info } }));
      toast(
        info.complete
          ? t("videoRebuild.savedClipToast", { name: fileName(info.path), size: formatBytes(info.bytesWritten) })
          : t("videoRebuild.savedPartialClipToast", { name: fileName(info.path) }),
        info.complete ? "success" : "neutral",
      );
    } catch (err) {
      setExports(({ [clip.id]: _drop, ...rest }) => rest);
      useApp.getState().handleActionError(err);
    }
  };

  const reveal = (path: string) => {
    void bridge()
      .revealPath(path)
      .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"));
  };

  const clips = progress?.clips ?? [];
  const frac = progress && progress.bytesTotal > 0 ? progress.bytesDone / progress.bytesTotal : 0;
  const done = progress?.state === "done";

  return (
    <Modal
      open={open}
      onClose={() => setOpen(false)}
      width={780}
      title={t("videoRebuild.title")}
      icon={<Clapperboard size={16} className="text-accent" />}
      footer={
        <>
          <Button onClick={() => setOpen(false)}>{t("common.close")}</Button>
          {running ? (
            <Button onClick={cancel} disabled={starting}>
              {t("videoRebuild.cancelScan")}
            </Button>
          ) : (
            <Button variant="primary" onClick={() => void start()} disabled={!session} icon={starting ? <Spinner size={13} /> : undefined}>
              {progress ? t("videoRebuild.scanAgain") : t("videoRebuild.findVideos")}
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] leading-relaxed text-muted">{t("videoRebuild.intro", { source: session?.sourceLabel ?? t("rawSearch.thisDrive") })}</p>

        {error && (
          <Callout tone="danger" icon={<OctagonAlert size={15} />} title={t("videoRebuild.stoppedTitle")}>
            {error}
          </Callout>
        )}

        {progress && (
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[12px] text-muted">
              <span className="flex items-center gap-1.5">
                {progress.state === "running" && <Spinner size={12} />}
                {progress.state === "running"
                  ? t("videoRebuild.looking")
                  : done
                    ? t("videoRebuild.complete")
                    : progress.state === "cancelled"
                      ? t("videoRebuild.cancelled")
                      : t("videoRebuild.failed")}
              </span>
              <span className="tnum font-mono text-[11px]">
                {t("recovery.bytesProgress", { done: formatBytes(progress.bytesDone), total: formatBytes(progress.bytesTotal) })}
                {clips.length > 0 && ` · ${t("common.clipCount", { count: clips.length })}`}
              </span>
            </div>
            <ProgressBar value={done ? 1 : frac} tone={done ? "intact" : "accent"} />
          </div>
        )}

        {clips.length > 0 && (
          <div className="overflow-hidden rounded-[9px] border border-line">
            <div className="grid h-8 grid-cols-[minmax(0,1.3fr)_80px_92px_84px_92px_120px] items-center gap-2 border-b border-line bg-sunken/60 px-3 text-[11.5px] font-medium text-subtle">
              <span>{t("videoRebuild.colClip")}</span>
              <span>{t("videoRebuild.colCodec")}</span>
              <span>{t("videoRebuild.colVideo")}</span>
              <span className="text-end">{t("videoRebuild.colSize")}</span>
              <span>{t("videoRebuild.colConfidence")}</span>
              <span />
            </div>
            <ul className="scroll-quiet max-h-[340px] divide-y divide-line overflow-y-auto">
              {clips.map((c) => {
                const ex = exports[c.id];
                const res = resolutionOf(c);
                return (
                  <li key={c.id} className="grid grid-cols-[minmax(0,1.3fr)_80px_92px_84px_92px_120px] items-center gap-2 px-3 py-2 text-[12.5px]">
                    <div className="min-w-0">
                      <div className="truncate font-medium text-fg">{profileOf(c)}</div>
                      <div className="truncate font-mono text-[10.5px] text-subtle" dir="ltr">
                        0x{c.offset.toString(16).toUpperCase()} · {t("videoRebuild.pieces", { count: formatCount(c.fragments) })}
                      </div>
                    </div>
                    <span className="truncate text-muted" dir="ltr">
                      {c.codec ? (CODEC_LABEL[c.codec] ?? c.codec) : "—"}
                    </span>
                    <span className="truncate text-muted" dir="ltr">
                      {[res, c.durationSec !== undefined ? formatClock(c.durationSec) : null].filter(Boolean).join(" · ") || "—"}
                    </span>
                    <span className="tnum text-end font-mono text-[12px] text-muted" dir="ltr">
                      {formatBytes(c.size)}
                    </span>
                    <span>
                      <ConfidenceTag clip={c} />
                    </span>
                    <div className="flex justify-end">
                      {ex && !ex.busy ? (
                        <Button size="sm" variant="ghost" icon={<FolderOpen size={13} />} title={getRevealLabel()} onClick={() => reveal(ex.info.path)}>
                          {t("videoRebuild.reveal")}
                        </Button>
                      ) : (
                        <Button size="sm" disabled={!!ex?.busy || !done} onClick={() => void exportClip(c)} icon={ex?.busy ? <Spinner size={12} /> : undefined}>
                          {ex?.busy ? t("common.saving") : t("videoRebuild.exportEllipsis")}
                        </Button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {!progress && !error && (
          <div className="rounded-[9px] border border-dashed border-line px-4 py-6 text-center text-[12.5px] text-muted">{t("videoRebuild.emptyPrompt")}</div>
        )}

        {done && clips.length === 0 && (
          <div className="rounded-[9px] border border-dashed border-line px-4 py-6 text-center text-[12.5px] text-muted">{t("videoRebuild.noClips")}</div>
        )}
      </div>
    </Modal>
  );
}

function ConfidenceTag({ clip }: { clip: ReassembledClip }) {
  const { t } = useTranslation();
  const pct = clip.totalSamples > 0 ? Math.round((clip.verifiedSamples / clip.totalSamples) * 100) : null;
  const label = clip.confidence === "high" ? t("videoRebuild.high") : clip.confidence === "medium" ? t("videoRebuild.medium") : t("videoRebuild.low");
  return (
    <span className={cx("inline-flex flex-col leading-tight")}>
      <Tag tone={clip.confidence === "high" ? "accent" : clip.confidence === "medium" ? "caution" : "neutral"}>{label}</Tag>
      {!clip.complete && pct !== null && <span className="mt-0.5 text-[10.5px] text-subtle">{t("videoRebuild.percentFrames", { percent: pct })}</span>}
    </span>
  );
}

function fileName(path: string) {
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
  return i >= 0 ? path.slice(i + 1) : path;
}
