import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ArrowLeft, Binary, Clapperboard, Copy, DatabaseBackup, Disc3, FileCode2, FileDown, FileText, Files, FolderOpen, HardDriveUpload, Layers, LayoutGrid, ListRestart, Monitor, Moon, PackageOpen, PanelRightOpen, RefreshCw, RotateCcw, Save, ScanSearch, Search, Settings, Sun, Trash2 } from "lucide-react";
import { DeviceIcon, EntryIcon } from "@/components/common";
import { useRecoveryJobs } from "@/components/RecoveryTray";
import { HealthBadge, Kbd, cx, isTopModal, popModal, pushModal } from "@/components/ui";
import { openSettings } from "@/modals/SettingsModal";
import { FS_LABEL, formatBytes } from "@/lib/format";
import { displayPath } from "@/state/derived";
import { exportRecoveryReport, loadSavedScan, openDiskImage, saveCurrentSession } from "@/state/actions";
import { useApp } from "@/state/store";

/** Power tools live in their own panels; they listen for this event. */
const openTool = (tool: "partitions" | "raid" | "raw-search" | "video-rebuild" | "duplicates" | "custom-rules" | "backup-diff" | "mount") =>
  window.dispatchEvent(new CustomEvent("bib:open-tool", { detail: tool }));

interface Item {
  id: string;
  group: string;
  label: string;
  hint?: ReactNode;
  icon: ReactNode;
  run: () => void;
}

export function CommandPalette() {
  const open = useApp((s) => s.paletteOpen);
  return open ? <Palette /> : null;
}

function Palette() {
  const { t } = useTranslation();
  const setOpen = useApp((s) => s.setPaletteOpen);
  const close = useCallback(() => setOpen(false), [setOpen]);
  const modalId = useId();
  const [q, setQ] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const prevFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQ(q), 100);
    return () => clearTimeout(timer);
  }, [q]);

  useEffect(() => {
    pushModal(modalId);
    prevFocus.current = document.activeElement as HTMLElement | null;
    const onEscape = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopModal(modalId)) {
        e.preventDefault();
        e.stopPropagation();
        close();
      }
    };
    window.addEventListener("keydown", onEscape, true);
    return () => {
      window.removeEventListener("keydown", onEscape, true);
      popModal(modalId);
      prevFocus.current?.focus?.();
    };
  }, [modalId, close]);

  const items = usePaletteItems(debouncedQ, close, () => inputRef.current?.focus());

  useEffect(() => setIdx(0), [debouncedQ]);
  useEffect(() => {
    listRef.current?.querySelector(`[data-idx="${idx}"]`)?.scrollIntoView({ block: "nearest" });
  }, [idx]);

  let lastGroup = "";

  return (
    <div className="anim-fade fixed inset-0 z-50 flex justify-center bg-black/30 px-4 pt-[12vh]" onMouseDown={(e) => e.target === e.currentTarget && setOpen(false)}>
      <div role="dialog" aria-modal="true" aria-label={t("common.search")} className="anim-pop flex h-fit max-h-[min(520px,70vh)] w-full max-w-[600px] flex-col overflow-hidden rounded-[12px] border border-line-strong bg-raised shadow-pop">
        <div className="flex items-center gap-2.5 border-b border-line px-4">
          <Search size={16} className="text-subtle" />
          <input
            ref={inputRef}
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setIdx((i) => Math.min(items.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                if (q !== debouncedQ) {
                  setDebouncedQ(q);
                  return;
                }
                items[idx]?.run();
              } else if (e.key === "Escape") {
                e.preventDefault();
                close();
              }
            }}
            placeholder={t("palette.placeholder")}
            aria-label={t("common.search")}
            role="combobox"
            aria-expanded
            aria-controls="palette-list"
            aria-activedescendant={items[idx] ? `pal-${items[idx].id}` : undefined}
            className="h-12 min-w-0 flex-1 bg-transparent text-[14px] outline-none placeholder:text-subtle"
          />
          <Kbd>esc</Kbd>
        </div>
        <div ref={listRef} id="palette-list" role="listbox" className="scroll-quiet min-h-0 flex-1 overflow-y-auto p-1.5">
          {items.length === 0 && <div className="px-3 py-6 text-center text-[13px] text-muted">{t("palette.noMatches", { query: q })}</div>}
          {items.map((it, i) => {
            const header = it.group !== lastGroup ? it.group : null;
            lastGroup = it.group;
            return (
              <div key={it.id}>
                {header && <div className="px-2.5 pt-2 pb-1 text-[11.5px] font-semibold text-subtle">{header}</div>}
                <div
                  id={`pal-${it.id}`}
                  data-idx={i}
                  role="option"
                  aria-selected={i === idx}
                  onMouseMove={() => setIdx(i)}
                  onClick={() => it.run()}
                  className={cx("flex h-9 items-center gap-2.5 rounded-[8px] px-2.5 text-[13px]", i === idx ? "bg-accent-soft text-fg" : "text-muted")}
                >
                  <span className="flex w-4 shrink-0 justify-center text-subtle">{it.icon}</span>
                  <span className="min-w-0 flex-1 truncate text-fg">{it.label}</span>
                  {it.hint && <span className="flex min-w-0 shrink items-center gap-2 truncate text-[11.5px] text-subtle">{it.hint}</span>}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function usePaletteItems(q: string, close: () => void, focusInput: () => void): Item[] {
  const { t } = useTranslation();
  const screen = useApp((s) => s.screen);
  const hasSession = useApp((s) => s.session !== null);
  const layout = useApp((s) => s.layout);
  const inspectorEnabled = useApp((s) => s.inspectorEnabled);
  const selectionSize = useApp((s) => s.selection.size);
  const theme = useApp((s) => s.theme);
  const devices = useApp((s) => s.devices);
  const entries = useApp((s) => s.entries);
  const entryMeta = useApp((s) => s.entryMeta);
  const rev = useApp((s) => s.rev);
  const trayJobs = useRecoveryJobs((s) => s.jobs.filter((j) => j.minimized).length);

  return useMemo(() => {
    void rev;
    const st = useApp.getState();
    const query = q.trim().toLowerCase();
    const has = (str: string) => !query || str.toLowerCase().includes(query);
    const run = (fn: () => void) => () => {
      close();
      fn();
    };
    const actions: Item[] = [];
    const ws = screen === "workspace" && hasSession;
    const gActions = t("palette.groupActions");
    const gTools = t("palette.groupTools");
    const gApp = t("palette.groupApp");

    if (ws) {
      actions.push({
        id: "back",
        group: gActions,
        label: t("palette.backToDrives"),
        icon: <ArrowLeft size={15} className="rtl:rotate-180" />,
        run: run(() => {
          const cur = useApp.getState().session;
          if (cur && (cur.state === "running" || cur.state === "paused")) {
            window.dispatchEvent(new CustomEvent("bib:confirm-close-scan"));
          } else {
            void st.closeSession();
          }
        }),
      });
      actions.push({ id: "deleted", group: gActions, label: t("palette.showDeletedOnly"), icon: <Trash2 size={15} />, run: run(() => st.setView({ kind: "deleted" })) });
      actions.push({ id: "layout", group: gActions, label: layout === "list" ? t("palette.switchToGrid") : t("palette.switchToList"), icon: <LayoutGrid size={15} />, run: run(() => st.setLayout(layout === "list" ? "grid" : "list")) });
      actions.push({ id: "inspector", group: gActions, label: inspectorEnabled ? t("palette.hideInspector") : t("palette.showInspector"), icon: <PanelRightOpen size={15} />, run: run(st.toggleInspector) });
      actions.push({ id: "save", group: gActions, label: t("palette.saveScanSession"), icon: <Save size={15} />, run: run(() => void saveCurrentSession()) });
      if (selectionSize > 0)
        actions.push({
          id: "recover",
          group: gActions,
          label: t("palette.recoverSelected", { files: t("common.fileCount", { count: selectionSize }) }),
          icon: <RotateCcw size={15} />,
          run: run(() => st.setRecoveryOpen(true)),
        });
    }
    actions.push({ id: "image", group: gActions, label: t("palette.openDiskImage"), icon: <Disc3 size={15} />, run: run(() => void openDiskImage()) });
    actions.push({ id: "sparsebundle", group: gActions, label: t("palette.openSparseBundle"), icon: <PackageOpen size={15} />, run: run(() => void openDiskImage("bundle")) });
    actions.push({ id: "load", group: gActions, label: t("palette.loadSavedScan"), icon: <FolderOpen size={15} />, run: run(() => void loadSavedScan()) });
    actions.push({ id: "imager", group: gActions, label: t("palette.createDiskImage"), icon: <Copy size={15} />, run: run(() => st.setImagerOpen(true)) });
    if (trayJobs > 0)
      actions.push({ id: "recovery-tray", group: gActions, label: t("palette.showBackgroundRecovery"), icon: <RotateCcw size={15} />, run: run(() => useRecoveryJobs.getState().setCollapsed(false)) });

    if (ws) {
      actions.push({ id: "tool-raw-search", group: gTools, label: t("palette.searchRawBytes"), icon: <Binary size={15} />, run: run(() => openTool("raw-search")) });
      actions.push({ id: "tool-video-rebuild", group: gTools, label: t("palette.rebuildVideos"), icon: <Clapperboard size={15} />, run: run(() => openTool("video-rebuild")) });
      actions.push({ id: "tool-duplicates", group: gTools, label: t("palette.findDuplicates"), icon: <Files size={15} />, run: run(() => openTool("duplicates")) });
      actions.push({ id: "tool-backup-diff", group: gTools, label: t("palette.compareWithBackup"), icon: <DatabaseBackup size={15} />, run: run(() => openTool("backup-diff")) });
      actions.push({ id: "tool-mount", group: gTools, label: t("palette.mountReadOnly"), icon: <HardDriveUpload size={15} />, run: run(() => openTool("mount")) });
    } else {
      actions.push({ id: "tool-partitions", group: gTools, label: t("palette.findLostPartitions"), icon: <ListRestart size={15} />, run: run(() => openTool("partitions")) });
      actions.push({ id: "tool-raid", group: gTools, label: t("palette.assembleRaid"), icon: <Layers size={15} />, run: run(() => openTool("raid")) });
    }
    actions.push({ id: "tool-custom-rules", group: gTools, label: t("palette.editCustomRules"), icon: <FileCode2 size={15} />, run: run(() => openTool("custom-rules")) });

    actions.push({ id: "settings", group: gApp, label: t("palette.settingsAndUpdates"), icon: <Settings size={15} />, run: run(() => openSettings()) });
    actions.push({ id: "check-updates", group: gApp, label: t("palette.checkForUpdates"), icon: <RefreshCw size={15} />, run: run(() => openSettings("check-updates")) });
    actions.push({ id: "diagnostics", group: gApp, label: t("palette.exportDiagnostics"), icon: <FileDown size={15} />, run: run(() => openSettings("export-diagnostics")) });
    if (ws) actions.push({ id: "recovery-report", group: gApp, label: t("palette.exportRecoveryReport"), icon: <FileText size={15} />, run: run(() => void exportRecoveryReport()) });
    for (const th of ["system", "light", "dark"] as const) {
      if (th !== theme)
        actions.push({
          id: `theme-${th}`,
          group: gApp,
          label: th === "system" ? t("palette.themeSystem") : th === "light" ? t("palette.themeLight") : t("palette.themeDark"),
          icon: th === "system" ? <Monitor size={15} /> : th === "light" ? <Sun size={15} /> : <Moon size={15} />,
          run: run(() => st.setTheme(th)),
        });
    }

    const out = actions.filter((a) => has(a.label));

    if (!ws) {
      for (const d of devices)
        for (const p of d.partitions) {
          if (!has(`${d.name} ${p.name} ${FS_LABEL[p.fs]}`) || !query) continue;
          out.push({
            id: `p-${p.id}`,
            group: t("palette.groupScanDrive"),
            label: `${p.name}`,
            hint: (
              <>
                <span>{d.name}</span>
                <span className="font-mono" dir="ltr">
                  {FS_LABEL[p.fs]}
                </span>
              </>
            ),
            icon: <DeviceIcon device={d} size={15} />,
            run: run(() => (p.encryption?.locked ? st.openUnlock(p.id) : void st.startScan(d.id, p.id, "quick"))),
          });
        }
    } else if (query) {
      let n = 0;
      for (const e of entries.values()) {
        if (e.parentId === null && e.kind === "folder") continue;
        const nameKey = entryMeta.get(e.id)?.nameKey ?? e.name.toLowerCase();
        if (!nameKey.includes(query)) continue;
        out.push({
          id: `f-${e.id}`,
          group: t("palette.groupFoundFiles"),
          label: e.name,
          hint:
            e.kind === "file" ? (
              <>
                <span className="truncate font-mono" dir="ltr">
                  {displayPath(entries, e)}
                </span>
                <span className="font-mono" dir="ltr">
                  {formatBytes(e.size)}
                </span>
                <HealthBadge health={e.health} contentStatus={e.contentStatus} compact />
              </>
            ) : (
              <span className="truncate font-mono" dir="ltr">
                {displayPath(entries, e)}
              </span>
            ),
          icon: <EntryIcon entry={e} size={15} />,
          run: run(() => {
            if (e.kind === "folder") st.openFolder(e.id);
            else {
              if (e.parentId) st.openFolder(e.parentId);
              else st.setView({ kind: "carved", category: null });
              st.focus(e.id);
            }
          }),
        });
        if (++n >= 40) break;
      }
    }
    if (!ws && !query) {
      out.push({ id: "hint", group: t("palette.groupScanDrive"), label: t("palette.typeDriveHint"), icon: <ScanSearch size={15} />, run: focusInput });
    }
    return out;
  }, [t, q, screen, hasSession, layout, inspectorEnabled, selectionSize, theme, devices, entries, entryMeta, rev, close, focusInput, trayJobs]);
}
