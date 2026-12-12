import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, ChevronLeft, CirclePause, CircleStop, LayoutGrid, List, Monitor, Moon, PanelRight, PanelRightOpen, Pause, Play, Save, Search, Settings, Square, Sun } from "lucide-react";
import { bridge, type ScanSession } from "@/api/bridge";
import { useApp, type ThemePref } from "@/state/store";
import { useSelectionSummary } from "@/state/derived";
import { saveCurrentSession } from "@/state/actions";
import { MOD } from "@/lib/platform";
import { formatBytes, formatCount, formatDuration, formatRate, isolateLtr } from "@/lib/format";
import { LogoMarkAdaptive } from "./common";
import { RecoveryTrayPill } from "./RecoveryTray";
import { Button, FsPill, IconButton, Kbd, Modal, Segmented, Spinner, Tag, cx } from "./ui";

const NEXT_THEME: Record<ThemePref, ThemePref> = { system: "light", light: "dark", dark: "system" };

export function TopBar() {
  const { t } = useTranslation();
  const screen = useApp((s) => s.screen);
  const session = useApp((s) => s.session);
  const theme = useApp((s) => s.theme);
  const setTheme = useApp((s) => s.setTheme);
  const mode = useApp((s) => s.mode);
  const layout = useApp((s) => s.layout);
  const setLayout = useApp((s) => s.setLayout);
  const detailOpen = useApp((s) => s.detailOpen);
  const setDetailOpen = useApp((s) => s.setDetailOpen);
  const inspector = useApp((s) => s.inspectorEnabled);
  const toggleInspector = useApp((s) => s.toggleInspector);
  const closeSession = useApp((s) => s.closeSession);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const availableUpdate = useApp((s) => s.availableUpdate);
  const sel = useSelectionSummary();

  const ThemeIcon = theme === "system" ? Monitor : theme === "light" ? Sun : Moon;
  const themeLabel = theme === "system" ? t("topBar.themeSystem") : theme === "light" ? t("topBar.themeLight") : t("topBar.themeDark");
  const [device, partition] = session ? session.sourceLabel.split(" › ") : [];
  const inWorkspace = screen === "workspace" && session !== null;
  const live = inWorkspace && (session.state === "running" || session.state === "paused");
  const frac = inWorkspace && session.bytesTotal ? Math.min(1, session.bytesScanned / session.bytesTotal) : 0;
  const [confirmLeave, setConfirmLeave] = useState(false);

  useEffect(() => {
    const onConfirm = () => setConfirmLeave(true);
    window.addEventListener("bib:confirm-close-scan", onConfirm);
    return () => window.removeEventListener("bib:confirm-close-scan", onConfirm);
  }, []);

  useEffect(() => {
    if (!live) setConfirmLeave(false);
  }, [live]);

  const handleBack = () => {
    if (live) setConfirmLeave(true);
    else void closeSession();
  };

  const hasUpdate = !!availableUpdate?.updateAvailable && !!availableUpdate.latestVersion;
  const settingsTooltip = hasUpdate
    ? t("topBar.updateAvailableTooltip", { version: `v${availableUpdate!.latestVersion!.replace(/^v/i, "")}` })
    : t("topBar.settingsAndUpdates");

  return (
    <header data-tauri-drag-region className="relative z-20 flex h-[54px] shrink-0 items-center gap-2 border-b border-line bg-canvas pe-3.5 ps-4">
      {/* Start: Brand or Back + Active Source */}
      <div className="flex min-w-0 items-center gap-2.5" data-tauri-drag-region>
        <LogoMarkAdaptive size={inWorkspace ? 28 : 32} />
        {!inWorkspace ? (
          <span className="text-[17px] font-extrabold tracking-[-0.028em]" dir="ltr" data-tauri-drag-region>
            <span className="text-brand-navy">BringIt</span>
            <span className="text-brand">Back</span>
          </span>
        ) : (
          <div className="flex min-w-0 items-center gap-1.5">
            <Button variant="ghost" size="sm" icon={<ChevronLeft size={15} className="rtl:rotate-180" />} onClick={handleBack} className="ps-1">
              {t("topBar.drives")}
            </Button>
            <div className="h-4 w-px bg-line-strong" />
            <div className="flex min-w-0 items-center gap-2 ps-1">
              <span className="truncate text-[13.5px] font-semibold" dir="auto">{partition ?? device}</span>
              {partition && <span className="hidden truncate text-[12px] text-subtle xl:inline" dir="auto">{device}</span>}
              {session.fs !== "unknown" && <FsPill fs={session.fs} />}
            </div>
          </div>
        )}
      </div>

      {/* Center: Command Search on Home, Inline Scan Progress Pill in Workspace */}
      <div className="flex min-w-0 flex-1 justify-center px-2" data-tauri-drag-region>
        {!inWorkspace ? (
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex h-8 w-full max-w-[360px] items-center gap-2 rounded-[8px] border border-line bg-sunken px-2.5 text-[12.5px] text-subtle transition-colors hover:border-line-strong hover:text-muted"
          >
            <Search size={14} />
            <span className="flex-1 truncate text-start">{t("topBar.searchDrivesOrActions")}</span>
            <span className="flex gap-0.5" dir="ltr">
              <Kbd>{MOD}</Kbd>
              <Kbd>K</Kbd>
            </span>
          </button>
        ) : (
          <InlineScanPill session={session} />
        )}
      </div>

      {/* End: Actions */}
      <div className="flex shrink-0 items-center gap-1.5">
        {mode === "mock" && !inWorkspace && (
          <Tag tone="neutral">{t("common.demo")}</Tag>
        )}
        {inWorkspace && (
          <>
            <Segmented
              label={t("topBar.layout")}
              size="sm"
              value={layout}
              onChange={setLayout}
              options={[
                { value: "list", label: <List size={14} />, title: t("topBar.listView") },
                { value: "grid", label: <LayoutGrid size={14} />, title: t("topBar.gridView") },
              ]}
            />
            <IconButton label={detailOpen ? t("topBar.hidePreviewPane") : t("topBar.showPreviewPane")} active={detailOpen && !inspector} onClick={() => setDetailOpen(!detailOpen)}>
              <PanelRight size={16} />
            </IconButton>
            <IconButton label={inspector ? t("topBar.hideInspector", { shortcut: `${MOD}I` }) : t("topBar.showInspector", { shortcut: `${MOD}I` })} active={inspector && detailOpen} onClick={toggleInspector}>
              <PanelRightOpen size={16} />
            </IconButton>
          </>
        )}
        <RecoveryTrayPill />
        <IconButton label={themeLabel} onClick={() => setTheme(NEXT_THEME[theme])}>
          <ThemeIcon size={16} />
        </IconButton>
        <div className="relative">
          <IconButton label={settingsTooltip} onClick={() => window.dispatchEvent(new CustomEvent("bib:open-settings"))}>
            <Settings size={16} />
          </IconButton>
          {hasUpdate && (
            <span
              className="pointer-events-none absolute top-1.5 end-1.5 size-2 rounded-full bg-accent ring-2 ring-canvas"
              aria-hidden
            />
          )}
        </div>
        {inWorkspace && (
          <Button
            variant="primary"
            className="ms-1 !bg-brand hover:!bg-brand-hover disabled:!bg-line-strong"
            disabled={sel.count === 0}
            onClick={() => setRecoveryOpen(true)}
          >
            {t("topBar.recover")}
            {sel.count > 0 && (
              <span className="tnum opacity-90" dir="ltr">
                ({formatCount(sel.count)} · {formatBytes(sel.bytes)})
              </span>
            )}
          </Button>
        )}
      </div>

      {/* Slim 2px integrated scan progress hairline along bottom edge of TopBar */}
      {live && (
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-[2px] overflow-hidden bg-transparent">
          {frac > 0 ? (
            <div className={cx("h-full transition-[width] duration-300 ease-out", session.state === "paused" ? "bg-partial" : "bg-active")} style={{ width: `${frac * 100}%` }} />
          ) : session.state === "paused" ? (
            <div className="h-full w-full bg-partial/35" />
          ) : (
            <div className="anim-indeterminate h-full w-1/3 rounded-full bg-active/80" />
          )}
        </div>
      )}

      <Modal
        open={confirmLeave}
        onClose={() => setConfirmLeave(false)}
        width={420}
        title={t("topBar.stopScanTitle")}
        icon={<AlertTriangle size={16} className="text-partial" />}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmLeave(false)} data-autofocus>
              {t("topBar.keepScanning")}
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                setConfirmLeave(false);
                void closeSession();
              }}
            >
              {t("topBar.stopAndGoToDrives")}
            </Button>
          </>
        }
      >
        <p className="text-[13px] leading-relaxed text-muted">
          {t("topBar.stopScanBody", { target: partition ?? device ?? "" })}
        </p>
      </Modal>
    </header>
  );
}

function InlineScanPill({ session: s }: { session: ScanSession }) {
  const { t } = useTranslation();
  const toast = useApp((st) => st.toast);
  const running = s.state === "running";
  const paused = s.state === "paused";
  const live = running || paused;
  const frac = s.bytesTotal ? Math.min(1, s.bytesScanned / s.bytesTotal) : 0;

  const act = async (fn: () => Promise<void>) => {
    try {
      await fn();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const foundFilesLabel = t("common.fileCount", { count: s.counts.found });

  return (
    <div className="flex h-8 max-w-full items-center gap-2 rounded-[8px] border border-line bg-sunken pe-1 ps-2.5 text-[12px]">
      {running ? (
        <span className="flex size-3.5 shrink-0 items-center justify-center text-active">
          <Spinner size={13} />
        </span>
      ) : paused ? (
        <CirclePause size={14} className="shrink-0 text-partial" />
      ) : s.state === "done" ? (
        <CheckCircle2 size={14} className="shrink-0 text-intact" />
      ) : s.state === "failed" ? (
        <AlertTriangle size={14} className="shrink-0 text-overwritten" />
      ) : (
        <CircleStop size={14} className="shrink-0 text-muted" />
      )}

      {live ? (
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate font-medium text-fg">{s.phase.label}</span>
          {s.bytesScanned > 0 && s.bytesTotal > 0 ? (
            <>
              <span className="tnum shrink-0 font-mono text-[11.5px] text-muted" dir="ltr">
                {frac < 0.01 ? `${(frac * 100).toFixed(2)}%` : frac < 0.1 ? `${(frac * 100).toFixed(1)}%` : `${Math.round(frac * 100)}%`}
              </span>
              <span className="tnum hidden shrink-0 font-mono text-[11px] text-subtle lg:inline" dir="ltr">
                {formatBytes(s.bytesScanned)} / {formatBytes(s.bytesTotal)}
              </span>
              <span className="tnum hidden shrink-0 font-mono text-[11px] text-subtle xl:inline">
                {running
                  ? s.throughput > 0
                    ? s.etaSeconds != null && Number.isFinite(s.etaSeconds)
                      ? t("topBar.rateAndEta", { rate: isolateLtr(formatRate(s.throughput)), duration: isolateLtr(formatDuration(s.etaSeconds)) })
                      : formatRate(s.throughput)
                    : t("topBar.estimatingSpeed")
                  : t("topBar.paused")}
              </span>
            </>
          ) : (
            <span className="tnum shrink-0 font-mono text-[11.5px] text-muted">
              {running
                ? s.counts.found > 0
                  ? s.counts.deleted > 0
                    ? t("topBar.filesAndDeleted", { files: foundFilesLabel, deleted: formatCount(s.counts.deleted) })
                    : t("topBar.filesFound", { files: foundFilesLabel })
                  : t("topBar.readingMetadata")
                : t("topBar.paused")}
            </span>
          )}
        </div>
      ) : s.state === "failed" ? (
        <span className="truncate text-[11.5px] font-medium text-overwritten" title={s.error ?? undefined}>
          {s.counts.found > 0 ? t("topBar.scanFailedWithCount", { files: foundFilesLabel }) : t("topBar.scanFailed")}
        </span>
      ) : s.state === "cancelled" ? (
        <span className="truncate font-mono text-[11.5px] text-muted">
          {s.bytesScanned > 0
            ? t("topBar.stoppedWithBytes", { bytes: isolateLtr(formatBytes(s.bytesScanned)), files: foundFilesLabel })
            : t("topBar.stopped", { files: foundFilesLabel })}
        </span>
      ) : (
        <span className="truncate font-mono text-[11.5px] text-muted">
          {s.bytesScanned > 0
            ? t("topBar.scannedWithBytes", { bytes: isolateLtr(formatBytes(s.bytesScanned)), files: foundFilesLabel })
            : t("topBar.metadataScanned", { files: foundFilesLabel })}
        </span>
      )}

      <div className="ms-1 flex shrink-0 items-center gap-0.5 border-s border-line ps-1">
        {running && (
          <IconButton size="sm" label={t("topBar.pauseScan")} onClick={() => void act(() => bridge().pauseScan(s.id))}>
            <Pause size={12} />
          </IconButton>
        )}
        {paused && (
          <IconButton size="sm" label={t("topBar.resumeScan")} onClick={() => void act(() => bridge().resumeScan(s.id))}>
            <Play size={12} />
          </IconButton>
        )}
        {live && (
          <IconButton size="sm" label={t("topBar.stopScan")} onClick={() => void act(() => bridge().cancelScan(s.id))}>
            <Square size={11} />
          </IconButton>
        )}
        <IconButton size="sm" label={s.savedPath ? t("topBar.sessionSaved") : t("topBar.saveScanSession")} active={!!s.savedPath} onClick={() => void saveCurrentSession()}>
          <Save size={12} />
        </IconButton>
      </div>
    </div>
  );
}
