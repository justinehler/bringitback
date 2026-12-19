import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, Disc3, Download, ExternalLink, FileX2, MousePointerClick, RefreshCw, ShieldAlert, Wrench, X } from "lucide-react";
import { bridge, type DeviceInfo, type FsEntry, type MapfileFileHealth, type NestedImageInfo, type PreviewPayload, type VerifyVerdict } from "@/api/bridge";
import { Button, Callout, HealthBadge, IconButton, Segmented, Spinner, Tag } from "@/components/ui";
import { EntryIcon } from "@/components/common";
import { formatBytes, formatCount, formatDateTime, isolateLtr } from "@/lib/format";
import { getRevealLabel } from "@/lib/platform";
import { descendantFiles, displayPath, useFolderSelection } from "@/state/derived";
import { useApp } from "@/state/store";
import { sourceLabel } from "./FileBrowser";
import { Inspector } from "./inspector/Inspector";
import { ArchivePreview } from "./preview/ArchivePreview";
import { ImagePreview } from "./preview/ImagePreview";
import { AudioPreview, VideoPreview } from "./preview/MediaPreview";
import { OfficePreview } from "./preview/OfficePreview";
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
  const { t } = useTranslation();
  const session = useApp((s) => s.session);
  const focusedId = useApp((s) => s.focusedId);
  // Paged mode keeps files out of `entries`: the focused row is kept as shown.
  const entry = useApp((s) => (s.focusedId ? (s.entries.get(s.focusedId) ?? (s.focusedEntry?.id === s.focusedId ? s.focusedEntry : undefined)) : undefined));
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
    const rtl = typeof document !== "undefined" && document.documentElement.dir === "rtl";
    let latest = startW;
    const onMove = (ev: MouseEvent) => {
      if (!dragging.current) return;
      const delta = rtl ? ev.clientX - startX : startX - ev.clientX;
      latest = Math.max(MIN_DETAIL_WIDTH, Math.min(maxDetailWidth(), startW + delta));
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
      className="relative flex shrink-0 flex-col border-s border-line bg-canvas"
      aria-label={t("detail.fileDetailsAria")}
    >
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label={t("detail.resizePaneAria")}
        onMouseDown={startResize}
        className="absolute inset-y-0 -start-1 z-10 w-2 cursor-col-resize hover:bg-accent/25"
      />
      {!entry ? (
        <>
          <div className="flex h-[42px] shrink-0 items-center justify-between border-b border-line px-3.5">
            <span className="text-[12.5px] font-medium text-muted">{t("detail.preview")}</span>
            <IconButton size="sm" label={t("detail.closePane")} onClick={() => setDetailOpen(false)}>
              <X size={14} />
            </IconButton>
          </div>
          <div className="flex flex-1 flex-col items-center justify-center gap-2 px-8 text-center">
            <MousePointerClick size={20} className="text-subtle" />
            <div className="text-[13px] font-medium text-muted">{focusedId ? t("detail.fileNotInView") : t("detail.noFileSelected")}</div>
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
                <h2 className="text-[13.5px] leading-snug font-semibold break-words" dir="auto" data-selectable>
                  {entry.name}
                </h2>
                <div className="mt-0.5 truncate font-mono text-[11px] text-subtle" dir="ltr" title={displayPath(entries, entry)} data-selectable>
                  {displayPath(entries, entry)}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-0.5">
                {entry.kind === "file" && (
                  <IconButton size="sm" label={t("detail.openInNewWindow")} onClick={openPopout}>
                    <ExternalLink size={14} />
                  </IconButton>
                )}
                <IconButton size="sm" label={t("detail.closePane")} onClick={() => setDetailOpen(false)}>
                  <X size={14} />
                </IconButton>
              </div>
            </div>
            {inspectorEnabled && (
              <div className="mt-2.5">
                <Segmented
                  label={t("detail.detailViewAria")}
                  size="sm"
                  value={tab}
                  onChange={setTab}
                  options={[
                    { value: "preview", label: t("detail.preview") },
                    { value: "inspector", label: t("detail.inspector") },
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
  const { t } = useTranslation();
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const rev = useApp((s) => s.rev);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const openFolder = useApp((s) => s.openFolder);
  const paged = useApp((s) => s.paged);
  const pagedSeq = useApp((s) => s.pagedSeq);
  const sessionId = useApp((s) => s.session?.id ?? null);
  const selectFolders = useApp((s) => s.selectFolders);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const [pagedDeleted, setPagedDeleted] = useState<{ id: string; count: number } | null>(null);
  const { files, bytes, deleted } = useMemo(() => {
    void rev;
    if (paged) return { files: [] as string[], bytes: 0, deleted: 0 };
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
  }, [children, entries, entry.id, rev, paged]);
  // Paged mode: the files below the folder aren't held, so the database counts the deleted ones.
  useEffect(() => {
    if (!paged || !sessionId) return;
    let live = true;
    void bridge()
      .queryViewport(sessionId, { scope: { kind: "subtree", rootId: entry.id }, sort: "name", onlyDeleted: true, limit: 1 })
      .then((r) => {
        if (live) setPagedDeleted({ id: entry.id, count: r.total });
      })
      .catch(() => {
        /* the count is informational */
      });
    return () => {
      live = false;
    };
  }, [paged, sessionId, entry.id, pagedSeq]);
  const shownBytes = paged ? (folderBytes.get(entry.id) ?? 0) : bytes;
  const shownDeleted = paged ? (pagedDeleted?.id === entry.id ? pagedDeleted.count : 0) : deleted;
  const total = totals.get(entry.id) ?? 0;
  const sel = selected.get(entry.id) ?? 0;
  return (
    <div className="flex flex-col gap-4">
      <Facts
        rows={[
          [t("detail.contains"), t("common.fileCount", { count: total })],
          [t("detail.totalSize"), formatBytes(shownBytes)],
          [t("detail.deletedFiles"), formatCount(shownDeleted)],
          [t("detail.modified"), formatDateTime(entry.modified)],
          [t("detail.foundVia"), sourceLabel(entry.source)],
        ]}
      />
      <div className="flex gap-2">
        <Button onClick={() => openFolder(entry.id)}>{t("detail.openFolder")}</Button>
        <Button variant={sel === total ? "secondary" : "primary"} disabled={total === 0} onClick={() => (paged ? void selectFolders([entry.id], sel !== total, null) : toggleSelect(files, sel !== total))}>
          {sel === total && total > 0 ? t("detail.deselectAll") : t("detail.selectAllCount", { count: formatCount(total) })}
        </Button>
      </div>
    </div>
  );
}

const NESTED_IMAGE_RE = /\.(vhdx|vmdk|qcow2|dmg|sparsebundle|iso|img)$/i;
const REPAIRABLE_PHOTO_RE = /\.(jpe?g|heic)$/i;

export function isNestedImageName(name: string): boolean {
  return NESTED_IMAGE_RE.test(name);
}

function unwrapNestedDevice(res: DeviceInfo | NestedImageInfo): DeviceInfo {
  return "device" in res ? res.device : res;
}

function verdictMeta(verdict: VerifyVerdict): { key: string; tone: "accent" | "caution" | "neutral" | "active" } {
  switch (verdict) {
    case "intact":
      return { key: "verify.intact", tone: "active" };
    case "repairable":
      return { key: "verify.repairable", tone: "caution" };
    case "truncated":
      return { key: "verify.truncated", tone: "caution" };
    case "corrupt":
      return { key: "verify.corrupt", tone: "caution" };
    case "trim_zeroed":
      return { key: "verify.trimZeroed", tone: "neutral" };
    case "unverified":
    default:
      return { key: "verify.unverified", tone: "neutral" };
  }
}

function FilePreview({ entry }: { entry: FsEntry }) {
  const { t } = useTranslation();
  const session = useApp((s) => s.session)!;
  const devices = useApp((s) => s.devices);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const startScan = useApp((s) => s.startScan);
  const toast = useApp((s) => s.toast);
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const selected = useApp((s) => s.selection.has(entry.id));
  const toggleSelect = useApp((s) => s.toggleSelect);
  const [payload, setPayload] = useState<PreviewPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mapHealth, setMapHealth] = useState<MapfileFileHealth | null>(null);
  const [retryingBad, setRetryingBad] = useState(false);
  const [retryPickerOpen, setRetryPickerOpen] = useState(false);
  const [retrySourceId, setRetrySourceId] = useState("");
  const [exportingMap, setExportingMap] = useState(false);
  const [repairingPhoto, setRepairingPhoto] = useState(false);
  const [inspectingImage, setInspectingImage] = useState(false);
  const [nestedDevice, setNestedDevice] = useState<DeviceInfo | null>(null);

  useEffect(() => {
    let live = true;
    setPayload(null);
    setError(null);
    setMapHealth(null);
    setRetryPickerOpen(false);
    setNestedDevice(null);
    bridge()
      .getPreview(session.id, entry.id)
      .then((p) => live && setPayload(p))
      .catch((err: unknown) => live && setError(err instanceof Error ? err.message : String(err)));
    void bridge()
      .getEntryMapfileHealth(session.id, entry.id)
      .then((h) => {
        if (live) setMapHealth(h);
      })
      .catch(() => {
        /* Mapfile overlay is strictly optional when no .mapfile exists. */
      });
    return () => {
      live = false;
    };
  }, [session.id, entry.id]);

  const pct = Math.round(entry.recoverable * 100);
  const verify = entry.verify ?? null;
  const verdict = verify?.verdict ?? null;
  const canReferenceRepair =
    REPAIRABLE_PHOTO_RE.test(entry.name) &&
    (verdict === "repairable" ||
      verdict === "truncated" ||
      verdict === "corrupt" ||
      entry.health === "partial" ||
      entry.contentStatus === "headerMismatch");
  const canInspectNested = isNestedImageName(entry.name);
  const sessionDevice = devices.find((d) => d.id === session.deviceId);
  const retrySourceDevices = devices
    .filter(
      (d) =>
        d.id !== session.deviceId &&
        (!d.imagePath || d.imagePath !== sessionDevice?.imagePath),
    )
    .sort((a, b) => Number(a.media === "image") - Number(b.media === "image"));
  const selectedRetrySourceId = retrySourceDevices.some((d) => d.id === retrySourceId)
    ? retrySourceId
    : (retrySourceDevices[0]?.id ?? "");
  const canRetryBadSectors = Boolean(sessionDevice?.imagePath) && retrySourceDevices.length > 0;

  const retryBadSectors = async (sourceId: string) => {
    if (retryingBad || !sourceId || sourceId === session.deviceId || !sessionDevice?.imagePath) return;
    setRetryingBad(true);
    try {
      const res = await bridge().retryEntryBadSectors({
        sessionId: session.id,
        entryIds: [entry.id],
        sourceDeviceId: sourceId,
        destImagePath: sessionDevice.imagePath,
        mapfilePath: mapHealth?.mapfilePath ?? null,
        maxRetries: 3,
      });
      const updated = await bridge().getEntryMapfileHealth(session.id, entry.id).catch(() => null);
      if (updated) setMapHealth(updated);
      setRetryPickerOpen(false);
      toast(
        res.recoveredBytes > 0
          ? t("detail.retriedRecoveredToast", { size: isolateLtr(formatBytes(res.recoveredBytes)) })
          : t("detail.retriedNoChangeToast"),
        res.recoveredBytes > 0 ? "success" : "neutral",
      );
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setRetryingBad(false);
    }
  };

  const exportDomainMap = async () => {
    if (exportingMap) return;
    setExportingMap(true);
    try {
      const outPath = await bridge().pickSaveFile(t("detail.exportDomainMapTitle"), `${entry.name}.domain.map`, ["map"]);
      if (!outPath) return;
      const saved = await bridge().exportEntryDomainMap(session.id, [entry.id], outPath, true, mapHealth?.mapfilePath ?? null);
      const savedPath = typeof saved === "string" ? saved : saved.path;
      toast(t("detail.domainMapSavedToast"), "success", {
        label: getRevealLabel(),
        run: () => void bridge().revealPath(savedPath).catch(() => undefined),
      });
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setExportingMap(false);
    }
  };

  const repairPhoto = async () => {
    if (repairingPhoto) return;
    setRepairingPhoto(true);
    try {
      const refPath = await bridge().pickReferencePhoto(t("detail.pickReferencePhotoTitle"));
      if (!refPath) return;
      const ext = entry.name.split(".").pop()?.toLowerCase() || "jpg";
      const defaultOut = entry.name.replace(/\.[^.]+$/, `.repaired.${ext}`);
      const outPath = await bridge().pickSaveFile(t("detail.saveRepairedPhotoTitle"), defaultOut, [ext]);
      if (!outPath) return;
      const res = await bridge().repairPhotoWithReference(session.id, entry.id, refPath, outPath);
      const writtenPath = res.outPath ?? outPath;
      toast(t("detail.photoRepairedToast", { name: entry.name }), "success", {
        label: getRevealLabel(),
        run: () => void bridge().revealPath(writtenPath).catch(() => undefined),
      });
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setRepairingPhoto(false);
    }
  };

  const inspectNested = async () => {
    if (inspectingImage) return;
    setInspectingImage(true);
    try {
      const res = await bridge().inspectNestedImage(session.id, entry.id);
      const dev = unwrapNestedDevice(res);
      setNestedDevice(dev);
      await refreshDevices();
      toast(t("detail.nestedImageOpenedToast", { name: dev.name }), "success");
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setInspectingImage(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {entry.health === "partial" && (
        <Callout tone="caution" icon={<AlertTriangle size={15} />} title={t("detail.partiallyOverwritten", { percent: pct })} />
      )}
      {entry.contentStatus === "zeroedTrim" || verdict === "trim_zeroed" ? (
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

      {verify?.repairHint && (
        <Callout tone={verdict === "corrupt" ? "danger" : "caution"} icon={<Wrench size={15} />} title={t(verdictMeta(verdict ?? "repairable").key)}>
          {verify.repairHint}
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
        <TextPreview p={payload} partial={entry.health === "partial"} />
      ) : payload.kind === "pdf" ? (
        <PdfPreview p={payload} />
      ) : payload.kind === "video" ? (
        <VideoPreview p={payload} />
      ) : payload.kind === "audio" ? (
        <AudioPreview p={payload} />
      ) : payload.kind === "archive" ? (
        <ArchivePreview p={payload} />
      ) : payload.kind === "office" ? (
        <OfficePreview p={payload} />
      ) : (
        <div className="flex flex-col items-center gap-2 rounded-[9px] border border-dashed border-line-strong px-5 py-8 text-center">
          <FileX2 size={22} className="text-subtle" />
          <p className="max-w-[34ch] text-[12.5px] text-muted">{payload.reason}</p>
        </div>
      )}

      <Facts
        rows={[
          [t("detail.status"), <HealthBadge key="h" health={entry.health} contentStatus={entry.contentStatus} />],
          ...(verdict
            ? ([
                [
                  t("verify.verdictLabel"),
                  <Tag key="v" tone={verdictMeta(verdict).tone}>
                    {t(verdictMeta(verdict).key)}
                  </Tag>,
                ],
              ] as Array<[string, React.ReactNode]>)
            : []),
          ...(verify?.dimensions
            ? ([[t("verify.dimensions"), `${verify.dimensions[0]} × ${verify.dimensions[1]}`]] as Array<[string, React.ReactNode]>)
            : []),
          ...(mapHealth
            ? ([
                [
                  t("detail.mapfileIntegrity"),
                  mapHealth.isClean && mapHealth.badSectorCount === 0 ? (
                    <span key="mf" className="inline-flex h-5 items-center gap-1 rounded-full bg-intact-soft px-2 text-[11.5px] font-medium text-intact">
                      <CheckCircle2 size={11} />
                      {t("detail.mapfileClean")}
                    </span>
                  ) : (
                    <Tag key="mf" tone="caution" icon={<AlertTriangle size={10.5} />}>
                      {t("detail.mapfileBadSectors", { count: mapHealth.badSectorCount })}
                    </Tag>
                  ),
                ],
              ] as Array<[string, React.ReactNode]>)
            : []),
          [t("detail.size"), formatBytes(entry.size)],
          [t("detail.modified"), formatDateTime(entry.modified)],
          ...(entry.created && entry.created !== entry.modified ? ([[t("detail.created"), formatDateTime(entry.created)]] as Array<[string, React.ReactNode]>) : []),
          ...(entry.deletedAt && entry.source.tier !== "carved" ? ([[t("detail.deleted"), formatDateTime(entry.deletedAt)]] as Array<[string, React.ReactNode]>) : []),
          [t("detail.foundVia"), sourceLabel(entry.source)],
        ]}
      />

      {mapHealth && mapHealth.badSectorCount > 0 && (
        <div className="flex flex-col gap-2 rounded-[9px] border border-line bg-sunken/50 p-2.5">
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={retryingBad || !canRetryBadSectors}
              title={!canRetryBadSectors ? t("detail.retryNeedsSourceDrive") : undefined}
              icon={retryingBad ? <Spinner size={12} /> : <RefreshCw size={12} />}
              onClick={() => setRetryPickerOpen((open) => !open)}
            >
              {t("detail.retryBadSectors")}
            </Button>
            <Button size="sm" variant="ghost" disabled={exportingMap} icon={exportingMap ? <Spinner size={12} /> : <Download size={12} />} onClick={() => void exportDomainMap()}>
              {t("detail.exportDomainMap")}
            </Button>
          </div>
          {retryPickerOpen && canRetryBadSectors && (
            <div className="flex flex-wrap items-center gap-2 border-t border-line pt-2">
              <label className="text-[11.5px] font-medium text-muted" htmlFor="retry-source-select">
                {t("detail.retrySourceDrive")}
              </label>
              <select
                id="retry-source-select"
                aria-label={t("detail.retrySourceDriveAria")}
                value={selectedRetrySourceId}
                disabled={retryingBad}
                onChange={(e) => setRetrySourceId(e.target.value)}
                className="h-7 min-w-0 flex-1 rounded-[7px] border border-line-strong bg-surface px-2 text-[12px] outline-none focus:border-accent focus:ring-2 focus:ring-accent/20"
              >
                {retrySourceDevices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.node || formatBytes(d.size)})
                  </option>
                ))}
              </select>
              <Button
                size="sm"
                variant="primary"
                disabled={retryingBad || !selectedRetrySourceId}
                icon={retryingBad ? <Spinner size={12} /> : undefined}
                onClick={() => void retryBadSectors(selectedRetrySourceId)}
              >
                {t("detail.retryStart")}
              </Button>
              <Button size="sm" variant="ghost" disabled={retryingBad} onClick={() => setRetryPickerOpen(false)}>
                {t("common.cancel")}
              </Button>
            </div>
          )}
        </div>
      )}

      {nestedDevice && (
        <div className="flex flex-col gap-2 rounded-[9px] border border-line bg-sunken/50 p-3">
          <div className="flex items-center justify-between gap-2 text-[12px] font-semibold text-fg">
            <span className="flex items-center gap-1.5 truncate">
              <Disc3 size={13} className="shrink-0 text-accent" />
              <span className="truncate">{nestedDevice.name}</span>
            </span>
            <span className="shrink-0 font-mono text-[11px] font-normal text-subtle">{t("common.partitionCount", { count: nestedDevice.partitions.length })}</span>
          </div>
          {nestedDevice.partitions.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {nestedDevice.partitions.map((p) => (
                <div key={p.id} className="flex items-center justify-between gap-2 rounded-[7px] border border-line bg-surface px-2.5 py-1.5 text-[12px]">
                  <span className="min-w-0 truncate font-medium">{p.name}</span>
                  <Button size="sm" variant="secondary" onClick={() => void startScan(nestedDevice.id, p.id, "quick")}>
                    {t("partitions.scanNow")}
                  </Button>
                </div>
              ))}
            </div>
          ) : (
            <Button size="sm" variant="secondary" onClick={() => void startScan(nestedDevice.id, null, "deep")}>
              {t("home.scanWholeDisk")}
            </Button>
          )}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <Button
          variant="primary"
          className="!bg-brand hover:!bg-brand-hover disabled:!bg-line-strong"
          disabled={entry.health === "overwritten"}
          onClick={() => setRecoveryOpen(true, [entry.id])}
        >
          {t("topBar.recover")}
        </Button>
        <Button onClick={() => toggleSelect([entry.id], !selected)}>{selected ? t("detail.deselect") : t("detail.select")}</Button>
        {canReferenceRepair && (
          <Button variant="secondary" disabled={repairingPhoto} icon={repairingPhoto ? <Spinner size={12} /> : <Wrench size={13} />} onClick={() => void repairPhoto()}>
            {t("detail.repairWithReferencePhoto")}
          </Button>
        )}
        {canInspectNested && (
          <Button variant="secondary" disabled={inspectingImage} icon={inspectingImage ? <Spinner size={12} /> : <Disc3 size={13} />} onClick={() => void inspectNested()}>
            {t("detail.inspectNestedImage")}
          </Button>
        )}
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
