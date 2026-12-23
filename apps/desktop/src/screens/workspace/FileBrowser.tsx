import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { ArrowDown, ArrowUp, CalendarRange, Check, ChevronDown, ChevronRight, Copy, DatabaseBackup, Disc3, EyeOff, FileSearch, FilterX, Images, Pause, Play, RefreshCw, Search, SlidersHorizontal, Trash2, X } from "lucide-react";
import { bridge, type FsEntry, type RecoveredChkEntry } from "@/api/bridge";
import { Button, Checkbox, Modal, ProgressBar, Spinner, Switch, Tag, cx, hasOpenModal } from "@/components/ui";
import { formatBytes, formatCount, hex } from "@/lib/format";
import { modKey } from "@/lib/platform";
import {
  AUTO_FREEZE_SCROLL_PX,
  MAX_SCROLL_H,
  buildItemIndex,
  captureScrollAnchor,
  resolveAnchorScrollTop,
  scrollTopToVirtualTop,
  virtualTopToScrollTop,
  type ScrollMetrics,
} from "@/lib/scrollAnchor";
import {
  displayPath,
  filtersActive,
  folderCheckState,
  listingSelectAllState,
  matchingDescendantCounts,
  matchingDescendantFiles,
  pathOf,
  useAvailableExtensions,
  useDuplicateIndex,
  useEffectiveDuplicateIndex,
  useFolderSelection,
  useFrozenListing,
  usePerceptualDuplicateIndex,
  useSelectionSummary,
  useTimeline,
  viewKeyOf,
  type ListingResult,
} from "@/state/derived";
import { BUILTIN_PRESETS, DEFAULT_FILTERS, presetMatches, useApp, type DateRangeFilter, type FilterPreset, type Filters, type SizeFilter, type SortKey, type TypeFilter } from "@/state/store";
import { COLS, GRID_GAP, GridTile, ListRow, ROW_H, computeGridMetrics, sourceLabel, useProgrammaticScrollGuard } from "./BrowserRows";
import { CheckpointBar } from "./CheckpointBar";
import { isNestedImageName } from "./DetailPane";
import { PagedGridView, PagedListView, usePagedListing, usePagedTimeline } from "./PagedBrowser";
import { TimelineScrubber, dateRangeLabel } from "./TimelineScrubber";

export { sourceLabel };

const VIEW_TITLE_KEY: Record<string, string> = {
  all: "browser.viewAll",
  deleted: "browser.viewDeleted",
  checkpoints: "browser.viewCheckpoints",
  lost: "browser.viewLost",
};
const CATEGORY_TITLE_KEY: Record<string, string> = {
  photo: "sidebar.photos",
  video: "sidebar.videos",
  document: "sidebar.documents",
  audio: "sidebar.audio",
  archive: "sidebar.archives",
};
const CARVED_TITLE_KEY: Record<string, string> = {
  photo: "browser.carvedPhotos",
  video: "browser.carvedVideos",
  document: "browser.carvedDocuments",
  archive: "browser.carvedArchives",
  audio: "browser.carvedAudio",
};

const DATE_OPTION_KEYS: Array<{ value: DateRangeFilter; key: string }> = [
  { value: "all", key: "browser.anyDate" },
  { value: "24h", key: "browser.last24h" },
  { value: "7d", key: "browser.last7d" },
  { value: "30d", key: "browser.last30d" },
  { value: "1y", key: "browser.last1y" },
];

const SIZE_OPTIONS: Array<{ value: SizeFilter; label: string }> = [
  { value: "all", label: "all" },
  { value: "lt1m", label: "< 1 MB" },
  { value: "gt1m", label: "> 1 MB" },
  { value: "gt10m", label: "> 10 MB" },
  { value: "gt50m", label: "> 50 MB" },
  { value: "gt100m", label: "> 100 MB" },
  { value: "gt1g", label: "> 1 GB" },
];

const TYPE_LABEL_KEY: Record<Exclude<TypeFilter, "all">, string> = {
  photo: "sidebar.photos",
  video: "sidebar.videos",
  audio: "sidebar.audio",
  docs: "browser.typeDocs",
};

const BUILTIN_PRESET_I18N: Record<string, { name: string; desc: string }> = {
  "builtin:deleted-photos": { name: "browser.presetDeletedPhotos", desc: "browser.presetDeletedPhotosDesc" },
  "builtin:recent-deleted": { name: "browser.presetRecentDeleted", desc: "browser.presetRecentDeletedDesc" },
  "builtin:large-videos": { name: "browser.presetLargeVideos", desc: "browser.presetLargeVideosDesc" },
  "builtin:docs-archives": { name: "browser.presetDocsArchives", desc: "browser.presetDocsArchivesDesc" },
};

/**
 * The center browser. Scans held in memory list, filter and sort their entries in the webview
 * (with live streaming and mid-scan freezing); finished scans too large for that are browsed
 * page by page from the session database (`paged`).
 */
export function FileBrowser() {
  const paged = useApp((s) => s.paged);
  // Collapsed by default so the list keeps its space; the range itself is an ordinary filter.
  const [timelineOpen, setTimelineOpen] = useState(false);
  const toggleTimeline = useCallback(() => setTimelineOpen((v) => !v), []);
  const closeTimeline = useCallback(() => setTimelineOpen(false), []);
  return paged ? (
    <PagedFileBrowser timelineOpen={timelineOpen} onToggleTimeline={toggleTimeline} onCloseTimeline={closeTimeline} />
  ) : (
    <MemoryFileBrowser timelineOpen={timelineOpen} onToggleTimeline={toggleTimeline} onCloseTimeline={closeTimeline} />
  );
}

interface BrowserChromeProps {
  timelineOpen: boolean;
  onToggleTimeline: () => void;
  onCloseTimeline: () => void;
}

function useShowCheckpointBar() {
  const viewKind = useApp((s) => s.view?.kind ?? null);
  const fs = useApp((s) => s.session?.fs ?? null);
  const checkpointCount = useApp((s) => s.session?.checkpoints.length ?? 0);
  const activeCheckpoint = useApp((s) => s.session?.activeCheckpoint ?? null);
  const isOpticalFs = fs === "udf" || fs === "iso9660";
  return checkpointCount > 0 && (viewKind === "checkpoints" || activeCheckpoint !== null || isOpticalFs);
}

function MemoryFileBrowser({ timelineOpen, onToggleTimeline, onCloseTimeline }: BrowserChromeProps) {
  const { t } = useTranslation();
  const { listing, frozen, pendingNewCount } = useFrozenListing();
  const indexById = useMemo(() => buildItemIndex(listing.items), [listing.items]);
  const layout = useApp((s) => s.layout);
  const showCheckpointBar = useShowCheckpointBar();
  const timeline = useTimeline(listing, timelineOpen);
  const { ctxMenu, closeCtxMenu, onRowContextMenu, onSectionContextMenu } = useBrowserContextMenu();

  return (
    <section className="@container flex min-w-0 flex-1 flex-col bg-surface" aria-label={t("sidebar.files")} onContextMenu={onSectionContextMenu}>
      <UnifiedBrowserBar frozen={frozen} pendingNewCount={pendingNewCount} timelineOpen={timelineOpen} onToggleTimeline={onToggleTimeline} />
      {timelineOpen && <TimelineScrubber data={timeline} onClose={onCloseTimeline} />}
      <DuplicateBanner />
      <ChkRecoveryBanner />
      {showCheckpointBar && <CheckpointBar />}
      {listing.items.length === 0 ? (
        <EmptyState />
      ) : layout === "list" ? (
        <ListView listing={listing} indexById={indexById} onContextMenu={onRowContextMenu} />
      ) : (
        <GridView listing={listing} indexById={indexById} onContextMenu={onRowContextMenu} />
      )}
      <StatusBar fileCount={listing.fileCount} folderCount={listing.items.length - listing.fileCount} />
      <BrowserContextMenu menu={ctxMenu} onClose={closeCtxMenu} />
    </section>
  );
}

function PagedFileBrowser({ timelineOpen, onToggleTimeline, onCloseTimeline }: BrowserChromeProps) {
  const { t } = useTranslation();
  const pl = usePagedListing();
  const layout = useApp((s) => s.layout);
  const showCheckpointBar = useShowCheckpointBar();
  const timeline = usePagedTimeline(pl.req, timelineOpen);
  const { ctxMenu, closeCtxMenu, onRowContextMenu, onSectionContextMenu } = useBrowserContextMenu();

  return (
    <section className="@container flex min-w-0 flex-1 flex-col bg-surface" aria-label={t("sidebar.files")} onContextMenu={onSectionContextMenu}>
      <UnifiedBrowserBar frozen={false} pendingNewCount={0} timelineOpen={timelineOpen} onToggleTimeline={onToggleTimeline} />
      {timelineOpen && <TimelineScrubber data={timeline} onClose={onCloseTimeline} />}
      <DuplicateBanner />
      <ChkRecoveryBanner />
      {showCheckpointBar && <CheckpointBar />}
      {pl.total === 0 ? (
        <EmptyState />
      ) : layout === "list" ? (
        <PagedListView pl={pl} onContextMenu={onRowContextMenu} />
      ) : (
        <PagedGridView pl={pl} onContextMenu={onRowContextMenu} />
      )}
      <StatusBar fileCount={pl.fileCount} folderCount={pl.folderCount} />
      <BrowserContextMenu menu={ctxMenu} onClose={closeCtxMenu} />
    </section>
  );
}

function ScanFreezeControls({ frozen, pendingNewCount }: { frozen: boolean; pendingNewCount: number }) {
  const { t } = useTranslation();
  const pauseListing = useApp((s) => s.pauseListing);
  const resumeListing = useApp((s) => s.resumeListing);
  const refreshFrozenListing = useApp((s) => s.refreshFrozenListing);

  if (!frozen) {
    return (
      <button
        type="button"
        onClick={pauseListing}
        title={t("browser.liveTooltip")}
        aria-label={t("browser.liveTooltip")}
        className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-[7px] border border-line bg-sunken px-2 text-[11.5px] font-medium text-muted transition-colors hover:border-line-strong hover:text-fg"
      >
        <span className="anim-pulse size-1.5 shrink-0 rounded-full bg-intact" aria-hidden />
        <span>{t("browser.live")}</span>
        <Pause size={10} className="text-subtle" />
      </button>
    );
  }

  if (pendingNewCount > 0) {
    return (
      <div
        role="group"
        aria-label={t("browser.listPaused")}
        className="inline-flex h-7 shrink-0 items-center overflow-hidden rounded-[7px] border border-accent/45 bg-accent-soft text-[11.5px]"
      >
        <button
          type="button"
          onClick={refreshFrozenListing}
          title={t("browser.newFilesRefreshTooltip", { count: pendingNewCount })}
          className="inline-flex h-full items-center gap-1.5 px-2 font-medium text-fg transition-colors hover:bg-accent/15"
        >
          <RefreshCw size={11} className="shrink-0 text-accent" />
          <span className="tnum">{t("browser.newFilesRefresh", { count: pendingNewCount })}</span>
        </button>
        <div className="h-3.5 w-px bg-accent/25" />
        <button
          type="button"
          onClick={resumeListing}
          title={t("browser.resumeLiveTooltip")}
          className="inline-flex h-full items-center gap-1 px-2 text-muted transition-colors hover:bg-accent/15 hover:text-fg"
        >
          <Play size={10} fill="currentColor" />
          <span>{t("browser.live")}</span>
        </button>
      </div>
    );
  }

  return (
    <div
      role="group"
      aria-label={t("browser.listPaused")}
      className="inline-flex h-7 shrink-0 items-center overflow-hidden rounded-[7px] border border-line-strong bg-sunken text-[11.5px]"
    >
      <span className="inline-flex items-center gap-1.5 px-2 text-muted">
        <Pause size={10} className="shrink-0 text-subtle" />
        <span>{t("browser.listPaused")}</span>
      </span>
      <div className="h-3.5 w-px bg-line" />
      <button
        type="button"
        onClick={resumeListing}
        title={t("browser.resumeLiveTooltip")}
        className="inline-flex h-full items-center gap-1 px-2 font-medium text-accent transition-colors hover:bg-hover"
      >
        <span>{t("browser.resumeLive")}</span>
      </button>
    </div>
  );
}

function UnifiedBrowserBar({
  frozen,
  pendingNewCount,
  timelineOpen,
  onToggleTimeline,
}: {
  frozen: boolean;
  pendingNewCount: number;
  timelineOpen: boolean;
  onToggleTimeline: () => void;
}) {
  const { t } = useTranslation();
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const sessionState = useApp((s) => s.session?.state ?? null);
  const onlyEntryIdsSource = useApp((s) => s.onlyEntryIdsSource);
  const view = useApp((s) => s.view);
  const exts = useAvailableExtensions();
  const active = filtersActive(filters);
  const inputRef = useRef<HTMLInputElement>(null);
  const inDeletedView = view?.kind === "deleted";
  const [draftText, setDraftText] = useState(filters.text);

  // Sync external filter resets (e.g., Clear button or switching sessions) into the input.
  useEffect(() => {
    setDraftText(filters.text);
  }, [filters.text]);

  // Debounce search typing so filtering 500k+ entries doesn't run on every keystroke.
  useEffect(() => {
    if (draftText === filters.text) return;
    const timer = setTimeout(() => setFilters({ text: draftText }), 180);
    return () => clearTimeout(timer);
  }, [draftText, filters.text, setFilters]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (modKey(e) && e.key.toLowerCase() === "f") {
        if (hasOpenModal()) return;
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const clearAll = () => {
    setDraftText("");
    setFilters(DEFAULT_FILTERS);
  };
  const deletedBasis = filters.dateBasis === "deleted";
  const timelineRange = dateRangeLabel(filters);

  const dateOptions = DATE_OPTION_KEYS.map((o) => {
    const label = t(o.key);
    return {
      value: o.value,
      label: deletedBasis && o.value !== "all" ? t("browser.deletedPrefix", { label }) : label,
    };
  });
  const sizeOptions = SIZE_OPTIONS.map((o) => ({
    value: o.value,
    label: o.value === "all" ? t("browser.anySize") : o.label,
  }));

  return (
    <div className="flex min-h-[42px] shrink-0 flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-line px-3 py-1.5">
      <div className="me-auto flex min-w-[110px] items-center gap-2">
        <Breadcrumb />
        {sessionState === "running" && <ScanFreezeControls frozen={frozen} pendingNewCount={pendingNewCount} />}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <label className="flex h-7 w-[156px] shrink-0 items-center gap-1.5 rounded-[7px] border border-line bg-sunken px-2 focus-within:border-accent">
          <Search size={13} className="text-subtle" />
          <input
            ref={inputRef}
            value={draftText}
            onChange={(e) => {
              setDraftText(e.target.value);
              if (e.target.value.trim()) autoFreezeListing();
            }}
            onKeyDown={(e) => e.key === "Escape" && (setDraftText(""), setFilters({ text: "" }), e.currentTarget.blur())}
            placeholder={t("browser.searchPlaceholder")}
            aria-label={t("browser.searchAria")}
            className="min-w-0 flex-1 bg-transparent text-[12px] outline-none placeholder:text-subtle"
          />
        </label>

        <FilterSelect
          ariaLabel={deletedBasis ? t("browser.deletedDate") : t("browser.modifiedDate")}
          value={filters.dateRange}
          active={filters.dateRange !== "all"}
          onChange={(v) => setFilters({ dateRange: v as DateRangeFilter, dateBasis: v === "all" ? "modified" : filters.dateBasis })}
          options={dateOptions}
        />

        <FilterSelect
          ariaLabel={t("browser.fileSize")}
          value={filters.sizeRange}
          active={filters.sizeRange !== "all"}
          onChange={(v) => setFilters({ sizeRange: v as SizeFilter })}
          options={sizeOptions}
        />

        <FilterSelect
          ariaLabel={t("browser.fileExtension")}
          value={filters.ext}
          active={filters.ext !== "all"}
          onChange={(v) => setFilters({ ext: v })}
          options={[
            { value: "all", label: t("browser.allFormats") },
            ...exts.map((x) => ({ value: x.ext, label: `.${x.ext.toUpperCase()} (${formatCount(x.count)})` })),
            ...(filters.ext !== "all" && !exts.some((x) => x.ext === filters.ext)
              ? [{ value: filters.ext, label: `.${filters.ext.toUpperCase()}` }]
              : []),
          ]}
        />

        {!inDeletedView && (
          <Chip active={filters.deletedOnly} onClick={() => setFilters({ deletedOnly: !filters.deletedOnly })}>
            <Trash2 size={12} />
            {t("browser.deletedChip")}
          </Chip>
        )}

        <Chip active={filters.hideOverwritten} onClick={() => setFilters({ hideOverwritten: !filters.hideOverwritten })} title={t("browser.hideDeadTooltip")}>
          <EyeOff size={12} />
          {t("browser.hideDeadChip")}
        </Chip>

        {filters.typeFilter !== "all" && (
          <Chip active onClick={() => setFilters({ typeFilter: "all" })} title={t("browser.showEveryTypeTooltip")}>
            {t(TYPE_LABEL_KEY[filters.typeFilter])}
            <X size={11} className="-me-0.5 text-subtle" />
          </Chip>
        )}

        <Chip active={timelineOpen || timelineRange !== null} onClick={onToggleTimeline} title={timelineOpen ? t("timeline.hide") : t("timeline.show")}>
          <CalendarRange size={12} />
          <span className="sr-only @[720px]:not-sr-only">{t("timeline.title")}</span>
        </Chip>

        {timelineRange && !timelineOpen && (
          <Chip active onClick={() => setFilters({ dateFrom: null, dateTo: null })} title={t("timeline.clearRangeTooltip")}>
            <span className="max-w-[220px] truncate">{timelineRange}</span>
            <X size={11} className="-me-0.5 text-subtle" />
          </Chip>
        )}

        {filters.onlyEntryIds && onlyEntryIdsSource !== "checkpointDiff" && (
          <Chip active onClick={() => setFilters({ onlyEntryIds: null })} title={t("backupDiff.filterPillTooltip")}>
            <DatabaseBackup size={12} />
            {t("backupDiff.filterPill", { count: filters.onlyEntryIds.length })}
            <X size={11} className="-me-0.5 text-subtle" />
          </Chip>
        )}

        <PresetsMenu />

        {active && (
          <Button size="sm" variant="ghost" icon={<FilterX size={13} />} onClick={clearAll}>
            {t("common.clear")}
          </Button>
        )}
      </div>
    </div>
  );
}

function FilterSelect({
  ariaLabel,
  value,
  active,
  onChange,
  options,
}: {
  ariaLabel: string;
  value: string;
  active: boolean;
  onChange: (v: string) => void;
  options: Array<{ value: string; label: string }>;
}) {
  return (
    <select
      aria-label={ariaLabel}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={cx(
        "h-7 rounded-[7px] border bg-sunken px-2 text-[12px] outline-none transition-colors focus:border-accent",
        active ? "border-accent/50 bg-accent-soft text-fg" : "border-line text-muted hover:border-line-strong hover:text-fg",
      )}
    >
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

function Breadcrumb() {
  const { t } = useTranslation();
  const folderId = useApp((s) => s.folderId);
  const view = useApp((s) => s.view);
  const sessionFs = useApp((s) => s.session?.fs ?? null);
  const entries = useApp((s) => s.entries);
  const openFolder = useApp((s) => s.openFolder);
  const setView = useApp((s) => s.setView);
  useApp((s) => s.rev);

  if (!folderId) {
    const isOpticalFs = sessionFs === "udf" || sessionFs === "iso9660";
    const title =
      view?.kind === "carved"
        ? view.category
          ? t(CARVED_TITLE_KEY[view.category]!)
          : t("sidebar.rawCarved")
        : view?.kind === "category"
          ? t(CATEGORY_TITLE_KEY[view.category]!)
          : view?.kind === "checkpoints" && isOpticalFs
            ? t("checkpoints.sessionsAndTrees")
            : t(VIEW_TITLE_KEY[view?.kind ?? "all"]!);
    return <h2 className="truncate text-[13.5px] font-semibold">{title}</h2>;
  }
  const crumbs = pathOf(entries, folderId);
  const topCrumb = crumbs[0];
  const orphanRoot = topCrumb?.parentId === null && topCrumb.source.tier === "orphan";
  const singleSyntheticOrphanRoot = orphanRoot && topCrumb.name === "$Orphans";
  return (
    <nav aria-label={t("browser.folderPathAria")} className="flex min-w-0 items-center gap-0.5 text-[13px]">
      {orphanRoot && !singleSyntheticOrphanRoot && (
        <span className="flex min-w-0 items-center gap-0.5">
          <button
            type="button"
            onClick={() => setView({ kind: "lost" })}
            className="truncate rounded px-1 py-0.5 text-muted hover:bg-hover hover:text-fg"
          >
            {t("sidebar.lostFolders")}
          </button>
          <ChevronRight size={13} className="shrink-0 text-subtle rtl:rotate-180" />
        </span>
      )}
      {crumbs.map((c, i) => {
        const last = i === crumbs.length - 1;
        const name =
          c.parentId === null
            ? c.source.tier === "orphan"
              ? c.name === "$Orphans"
                ? t("sidebar.lostFolders")
                : c.name
              : t("sidebar.root")
            : c.name;
        return (
          <span key={c.id} className="flex min-w-0 items-center gap-0.5">
            {i > 0 && <ChevronRight size={13} className="shrink-0 text-subtle rtl:rotate-180" />}
            <button
              type="button"
              disabled={last}
              onClick={() => openFolder(c.id)}
              className={cx("truncate rounded px-1 py-0.5", last ? "font-semibold text-fg" : "text-muted hover:bg-hover hover:text-fg")}
            >
              {name}
            </button>
          </span>
        );
      })}
    </nav>
  );
}

function Chip({ active, onClick, title, children }: { active: boolean; onClick: () => void; title?: string; children: React.ReactNode }) {
  return (
    <button
      type="button"
      title={title}
      aria-pressed={active}
      onClick={onClick}
      className={cx(
        "inline-flex h-7 items-center gap-1.5 rounded-[7px] border px-2 text-[12px] transition-colors",
        active ? "border-accent/50 bg-accent-soft text-fg" : "border-line text-muted hover:border-line-strong hover:text-fg",
      )}
    >
      {children}
    </button>
  );
}

/* -------------------------------- presets -------------------------------- */

function PresetsMenu() {
  const { t } = useTranslation();
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const custom = useApp((s) => s.filterPresets);
  const applyPreset = useApp((s) => s.applyFilterPreset);
  const savePreset = useApp((s) => s.saveFilterPreset);
  const deletePreset = useApp((s) => s.deleteFilterPreset);
  const foldPerceptual = useApp((s) => s.foldPerceptualDuplicates);
  const perceptualGroups = useApp((s) => s.perceptualGroups);
  const perceptualScanning = useApp((s) => s.perceptualScanning);
  const setFoldPerceptual = useApp((s) => s.setFoldPerceptualDuplicates);
  const runPerceptualScan = useApp((s) => s.runPerceptualDuplicateScan);
  const toast = useApp((s) => s.toast);
  const [open, setOpen] = useState(false);
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);

  const activePreset = useMemo(() => [...BUILTIN_PRESETS, ...custom].find((p) => filtersActive(filters) && presetMatches(p, filters)) ?? null, [custom, filters]);

  const presetLabel = (p: FilterPreset) => {
    const keys = BUILTIN_PRESET_I18N[p.id];
    return keys ? t(keys.name) : p.name;
  };
  const presetDesc = (p: FilterPreset) => {
    const keys = BUILTIN_PRESET_I18N[p.id];
    return keys ? t(keys.desc) : p.description;
  };

  useEffect(() => {
    if (!open) {
      setNaming(false);
      setName("");
      return;
    }
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);

  const choose = (p: FilterPreset) => {
    if (activePreset?.id === p.id) setFilters({ ...DEFAULT_FILTERS, hideSystemFiles: filters.hideSystemFiles, onlyEntryIds: filters.onlyEntryIds });
    else applyPreset(p);
    setOpen(false);
  };

  const save = () => {
    const p = savePreset(name);
    if (!p) return;
    toast(t("browser.savedPresetToast", { name: p.name }), "success");
    setNaming(false);
    setName("");
  };

  // Timeline ranges and backup-diff scopes belong to one scan, so they don't make a preset.
  const canSave = filtersActive({ ...filters, hideSystemFiles: false, dateFrom: null, dateTo: null, onlyEntryIds: null });

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        title={t("browser.presetsTooltip")}
        className={cx(
          "inline-flex h-7 max-w-[200px] items-center gap-1.5 rounded-[7px] border px-2 text-[12px] transition-colors",
          activePreset || filters.hideSystemFiles ? "border-accent/50 bg-accent-soft text-fg" : "border-line text-muted hover:border-line-strong hover:text-fg",
        )}
      >
        <SlidersHorizontal size={12} className="shrink-0" />
        <span className="truncate">{activePreset ? presetLabel(activePreset) : t("browser.presets")}</span>
        {filters.hideSystemFiles && !activePreset && <span className="size-1.5 shrink-0 rounded-full bg-accent" aria-label={t("browser.systemFilesHiddenAria")} />}
        <ChevronDown size={11} className="shrink-0 text-subtle" />
      </button>

      {open && (
        <div role="dialog" aria-label={t("browser.presetsDialogAria")} className="anim-pop absolute top-[calc(100%+6px)] end-0 z-40 w-[290px] overflow-hidden rounded-[10px] border border-line-strong bg-raised shadow-pop">
          <div className="px-3 pt-2.5 pb-1 text-[11px] font-semibold tracking-[0.02em] text-subtle">{t("browser.quickPresets")}</div>
          <div className="flex flex-col px-1.5 pb-1.5">
            {BUILTIN_PRESETS.map((p) => (
              <PresetRow key={p.id} name={presetLabel(p)} description={presetDesc(p)} active={activePreset?.id === p.id} onChoose={() => choose(p)} />
            ))}
          </div>

          {custom.length > 0 && (
            <>
              <div className="border-t border-line px-3 pt-2.5 pb-1 text-[11px] font-semibold tracking-[0.02em] text-subtle">{t("browser.savedPresets")}</div>
              <div className="scroll-quiet flex max-h-[160px] flex-col overflow-y-auto px-1.5 pb-1.5">
                {custom.map((p) => (
                  <PresetRow key={p.id} name={presetLabel(p)} description={presetDesc(p)} active={activePreset?.id === p.id} onChoose={() => choose(p)} onDelete={() => deletePreset(p.id)} />
                ))}
              </div>
            </>
          )}

          <div className="flex flex-col gap-3 border-t border-line px-3 py-2.5">
            <Switch
              checked={filters.hideSystemFiles}
              onChange={(v) => setFilters({ hideSystemFiles: v })}
              label={t("browser.hideSystemFiles")}
              description={t("browser.hideSystemFilesDesc")}
            />
            <Switch
              checked={foldPerceptual}
              onChange={(v) => {
                if (v && perceptualGroups.length === 0 && !perceptualScanning) {
                  void runPerceptualScan();
                } else {
                  setFoldPerceptual(v);
                }
              }}
              label={t("browser.groupSimilarPhotos")}
              description={t("browser.groupSimilarPhotosDesc")}
            />
          </div>

          <div className="border-t border-line bg-sunken/60 px-3 py-2">
            {naming ? (
              <form
                className="flex items-center gap-1.5"
                onSubmit={(e) => {
                  e.preventDefault();
                  save();
                }}
              >
                <input
                  autoFocus
                  value={name}
                  maxLength={80}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("browser.presetNamePlaceholder")}
                  aria-label={t("browser.presetNamePlaceholder")}
                  className="h-7 min-w-0 flex-1 rounded-[7px] border border-line bg-surface px-2 text-[12px] outline-none placeholder:text-subtle focus:border-accent"
                />
                <Button size="sm" variant="primary" type="submit" disabled={!name.trim()}>
                  {t("common.save")}
                </Button>
              </form>
            ) : (
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  disabled={!canSave}
                  onClick={() => setNaming(true)}
                  title={canSave ? t("browser.saveCurrentFiltersTooltip") : t("browser.setFiltersFirstTooltip")}
                  className="text-[12px] font-medium text-accent hover:underline disabled:text-subtle disabled:no-underline"
                >
                  {t("browser.saveCurrentFilters")}
                </button>
                {activePreset && (
                  <button type="button" onClick={() => choose(activePreset)} className="text-[12px] text-muted hover:text-fg">
                    {t("browser.clearPreset")}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function PresetRow({ name, description, active, onChoose, onDelete }: { name: string; description?: string; active: boolean; onChoose: () => void; onDelete?: () => void }) {
  const { t } = useTranslation();
  return (
    <div className={cx("group flex items-center rounded-[7px] transition-colors", active ? "bg-accent-soft" : "hover:bg-hover")}>
      <button type="button" aria-pressed={active} onClick={onChoose} className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-start">
        <span className={cx("flex size-3.5 shrink-0 items-center justify-center", active ? "text-accent" : "text-transparent")}>
          <Check size={12} strokeWidth={2.5} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[12.5px] text-fg">{name}</span>
          {description && <span className="block truncate text-[11px] text-subtle">{description}</span>}
        </span>
      </button>
      {onDelete && (
        <button
          type="button"
          aria-label={t("browser.deletePresetAria", { name })}
          title={t("browser.deletePresetTooltip")}
          onClick={onDelete}
          className="me-1 rounded p-1 text-subtle opacity-0 transition-opacity group-hover:opacity-100 hover:bg-hover hover:text-fg focus-visible:opacity-100"
        >
          <X size={12} />
        </button>
      )}
    </div>
  );
}

/* ------------------------------- duplicates ------------------------------ */

function DuplicateBanner() {
  const { t } = useTranslation();
  const groups = useApp((s) => s.duplicateGroups);
  const scanning = useApp((s) => s.duplicateScanning);
  const progress = useApp((s) => s.duplicateProgress);
  const fold = useApp((s) => s.foldDuplicates);
  const setFold = useApp((s) => s.setFoldDuplicates);
  const cancel = useApp((s) => s.cancelDuplicateScan);
  const runScan = useApp((s) => s.runDuplicateScan);
  const perceptualScanning = useApp((s) => s.perceptualScanning);
  const foldPerceptual = useApp((s) => s.foldPerceptualDuplicates);
  const setFoldPerceptual = useApp((s) => s.setFoldPerceptualDuplicates);
  const runPerceptual = useApp((s) => s.runPerceptualDuplicateScan);
  const dup = useDuplicateIndex();
  const perc = usePerceptualDuplicateIndex();

  if (!scanning && dup.extraCount === 0 && !perceptualScanning && perc.extraCount === 0) return null;

  if (scanning || perceptualScanning) {
    const frac = progress && progress.total > 0 ? progress.done / progress.total : 0;
    return (
      <div className="flex h-9 shrink-0 items-center gap-3 border-b border-line bg-canvas/60 px-3 text-[12px] text-muted">
        <Spinner size={12} />
        <span className="shrink-0">{perceptualScanning ? t("browser.lookingForSimilarPhotos") : t("browser.lookingForDuplicates")}</span>
        {scanning && <ProgressBar value={frac} className="max-w-[220px] flex-1" />}
        {scanning && progress && progress.total > 0 && (
          <span className="tnum shrink-0 font-mono text-[11px] text-subtle" dir="ltr">
            {formatCount(progress.done)} / {formatCount(progress.total)}
          </span>
        )}
        {scanning && (
          <Button size="sm" variant="ghost" className="ms-auto" onClick={cancel}>
            {t("common.cancel")}
          </Button>
        )}
      </div>
    );
  }

  const copies = dup.extraCount;
  const percCopies = perc.extraCount;
  return (
    <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-x-2.5 gap-y-1 border-b border-line bg-canvas/60 px-3 py-1 text-[12px] text-muted">
      <Copy size={13} className={fold || foldPerceptual ? "text-accent" : "text-subtle"} />
      <span className="min-w-0 truncate">
        {copies > 0 ? (
          <>
            <span className="tnum font-medium text-fg">{t("common.copyCount", { count: copies })}</span>{" "}
            <span className="tnum font-mono text-[11px]" dir="ltr">
              ({formatBytes(dup.redundantBytes)})
            </span>{" "}
            {fold ? t("browser.duplicatesFoldedSummary") : t("browser.duplicatesFoundSummary", { groups: t("common.groupCount", { count: groups.length }) })}
          </>
        ) : (
          <span className="tnum font-medium text-fg">{t("browser.similarPhotosSummary", { count: percCopies })}</span>
        )}
      </span>
      <div className="ms-auto flex shrink-0 items-center gap-1">
        <Button
          size="sm"
          variant={foldPerceptual ? "secondary" : "ghost"}
          icon={<Images size={12} />}
          onClick={() => (percCopies > 0 ? setFoldPerceptual(!foldPerceptual) : void runPerceptual())}
          title={t("browser.groupSimilarPhotosDesc")}
        >
          {foldPerceptual ? t("browser.similarPhotosGrouped") : t("browser.groupSimilarPhotos")}
        </Button>
        {copies > 0 && !fold && (
          <Button size="sm" variant="ghost" onClick={() => void runScan()} title={t("browser.rescanTooltip")}>
            {t("browser.rescan")}
          </Button>
        )}
        {copies > 0 && (
          <Button size="sm" variant={fold ? "ghost" : "secondary"} onClick={() => setFold(!fold)}>
            {fold ? t("browser.showAll") : t("browser.foldDuplicates")}
          </Button>
        )}
      </div>
    </div>
  );
}

/* ----------------------------- FOUND.000 / .CHK --------------------------- */

function ChkRecoveryBanner() {
  const { t } = useTranslation();
  const session = useApp((s) => s.session);
  const extCounts = useApp((s) => s.extCounts);
  const entries = useApp((s) => s.entries);
  const rev = useApp((s) => s.rev);
  const toast = useApp((s) => s.toast);
  const [busy, setBusy] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [results, setResults] = useState<RecoveredChkEntry[]>([]);

  const hasChk = useMemo(() => {
    void rev;
    if (extCounts.has("chk")) return true;
    for (const e of entries.values()) {
      if (e.kind === "folder" && /^found\.\d{3}$/i.test(e.name)) return true;
      if (e.kind === "file" && /\.chk$/i.test(e.name)) return true;
    }
    return false;
  }, [extCounts, entries, rev]);

  if (!session || !hasChk) return null;

  const analyze = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const found = await bridge().analyzeChkFiles(session.deviceId, session.partitionId);
      setResults(found);
      setModalOpen(true);
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-b border-line bg-partial-soft/50 px-3 py-1 text-[12px] text-muted">
        <FileSearch size={13} className="shrink-0 text-partial" />
        <span className="min-w-0 flex-1 truncate text-fg">{t("chk.bannerText")}</span>
        <Button size="sm" variant="secondary" disabled={busy} icon={busy ? <Spinner size={12} /> : <FileSearch size={12} />} onClick={() => void analyze()}>
          {busy ? t("chk.analyzing") : t("chk.identifyAndSplit")}
        </Button>
      </div>
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        width={640}
        icon={<FileSearch size={16} className="text-accent" />}
        title={t("chk.modalTitle")}
        footer={
          <Button variant="primary" onClick={() => setModalOpen(false)}>
            {t("common.done")}
          </Button>
        }
      >
        {results.length === 0 ? (
          <p className="py-4 text-center text-[12.5px] text-muted">{t("chk.noResults")}</p>
        ) : (
          <div className="flex flex-col gap-3">
            <p className="text-[12.5px] text-muted">{t("chk.resultsSummary", { count: results.length })}</p>
            <div className="scroll-quiet max-h-[360px] divide-y divide-line overflow-y-auto rounded-[9px] border border-line">
              {results.map((r, i) => (
                <div key={`${r.sourceChkPath}:${r.sliceOffset}:${i}`} className="flex items-start justify-between gap-3 px-3 py-2 text-[12px]">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-fg" dir="ltr">
                        {r.proposedName}
                      </span>
                      <Tag tone="accent">{r.format}</Tag>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-subtle" dir="ltr">
                      {r.sourceChkPath} · {hex(r.sliceOffset)} · {formatBytes(r.sliceLen)}
                    </div>
                    {r.matchReasons.length > 0 && <div className="mt-0.5 text-[11px] text-muted">{r.matchReasons.join(" · ")}</div>}
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-subtle" dir="ltr">
                    {Math.round(r.confidence * 100)}%
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}

/* ------------------------------ interactions ----------------------------- */

function useRowInteractions(listing: ListingResult, indexById: ReadonlyMap<string, number>) {
  const { items } = listing;
  const focusedId = useApp((s) => s.focusedId);
  const focus = useApp((s) => s.focus);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const openFolder = useApp((s) => s.openFolder);
  const selection = useApp((s) => s.selection);
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const entryMeta = useApp((s) => s.entryMeta);
  const filters = useApp((s) => s.filters);
  const effectiveDup = useEffectiveDuplicateIndex();
  const anchor = useRef<string | null>(null);

  const hideDup = effectiveDup.active ? effectiveDup.index.hidden : null;
  const narrowed = filtersActive(filters) || effectiveDup.active;
  // Compute only lightweight {selectable, selected} counts for visible folders under active
  // filters (zero ID-array allocations); resolve full descendant IDs lazily on checkbox click.
  const folderMatchingCounts = useMemo(() => {
    if (!narrowed || listing.mode !== "folder") return null;
    const map = new Map<string, { selectable: number; selected: number }>();
    for (const item of items) {
      if (item.kind === "folder") {
        map.set(item.id, matchingDescendantCounts(children, entries, entryMeta, item.id, filters, hideDup, selection));
      }
    }
    return map;
  }, [narrowed, listing.mode, items, children, entries, entryMeta, filters, hideDup, selection]);

  const filesOf = useCallback(
    (e: FsEntry) => {
      if (e.kind !== "folder") return [e.id];
      return matchingDescendantFiles(children, entries, entryMeta, e.id, filters, hideDup);
    },
    [children, entries, entryMeta, filters, hideDup],
  );

  const onClick = useCallback(
    (e: FsEntry, ev: ReactMouseEvent) => {
      if (ev.shiftKey && anchor.current) {
        const a = indexById.get(anchor.current) ?? -1;
        const b = indexById.get(e.id) ?? -1;
        if (a >= 0 && b >= 0) {
          const [lo, hi] = a < b ? [a, b] : [b, a];
          toggleSelect(items.slice(lo, hi + 1).flatMap(filesOf), true);
        }
      } else if (modKey(ev.nativeEvent)) {
        const ids = filesOf(e);
        toggleSelect(ids, !ids.every((id) => selection.has(id)));
        anchor.current = e.id;
      } else {
        anchor.current = e.id;
      }
      focus(e.id);
    },
    [items, indexById, toggleSelect, filesOf, focus, selection],
  );

  const onOpen = useCallback(
    (e: FsEntry) => {
      if (e.kind === "folder") {
        openFolder(e.id);
        return;
      }
      const sid = useApp.getState().session?.id;
      if (!sid) return;
      void bridge()
        .openPreviewWindow(sid, e.id, e.name)
        .catch((err: unknown) => useApp.getState().toast(err instanceof Error ? err.message : String(err), "error"));
    },
    [openFolder],
  );

  const onKeyDown = useCallback(
    (ev: ReactKeyboardEvent, columns = 1) => {
      const idx = focusedId ? (indexById.get(focusedId) ?? -1) : -1;
      const move = (d: number) => {
        ev.preventDefault();
        const next = items[Math.max(0, Math.min(items.length - 1, (idx < 0 ? -1 : idx) + d))];
        if (next) {
          focus(next.id);
          anchor.current = next.id;
        }
      };
      if (ev.key === "ArrowDown") move(columns);
      else if (ev.key === "ArrowUp") move(-columns);
      else if (ev.key === "ArrowRight" && columns > 1) move(1);
      else if (ev.key === "ArrowLeft" && columns > 1) move(-1);
      else if (ev.key === " " && idx >= 0) {
        ev.preventDefault();
        const ids = filesOf(items[idx]!);
        toggleSelect(ids, !ids.every((id) => selection.has(id)));
      } else if (ev.key === "Enter" && idx >= 0) onOpen(items[idx]!);
      else if (modKey(ev) && ev.key.toLowerCase() === "a") {
        ev.preventDefault();
        toggleSelect(items.flatMap(filesOf), true);
      } else if (ev.key === "Escape") focus(null);
    },
    [items, indexById, focusedId, focus, filesOf, toggleSelect, selection, onOpen],
  );

  return { focusedId, onClick, onOpen, onKeyDown, filesOf, folderMatchingCounts, selection, toggleSelect };
}

type BrowserMenuState = { entry: FsEntry | null; x: number; y: number };

function useBrowserContextMenu() {
  const focus = useApp((s) => s.focus);
  const [ctxMenu, setCtxMenu] = useState<BrowserMenuState | null>(null);

  const onRowContextMenu = useCallback(
    (e: FsEntry, ev: ReactMouseEvent) => {
      ev.preventDefault();
      ev.stopPropagation();
      const nested = e.kind === "file" && isNestedImageName(e.name);
      if (nested) focus(e.id, e);
      setCtxMenu({ entry: nested ? e : null, x: ev.clientX, y: ev.clientY });
    },
    [focus],
  );

  const onSectionContextMenu = useCallback((ev: ReactMouseEvent) => {
    if (ev.defaultPrevented) return;
    const target = ev.target as HTMLElement | null;
    if (target?.closest('input, textarea, [contenteditable="true"], [contenteditable=""]')) return;
    if (window.getSelection()?.toString().trim()) return;
    ev.preventDefault();
    setCtxMenu({ entry: null, x: ev.clientX, y: ev.clientY });
  }, []);

  const closeCtxMenu = useCallback(() => setCtxMenu(null), []);

  return { ctxMenu, closeCtxMenu, onRowContextMenu, onSectionContextMenu };
}

function BrowserContextMenu({ menu, onClose }: { menu: BrowserMenuState | null; onClose: () => void }) {
  const { t } = useTranslation();
  const sessionId = useApp((s) => s.session?.id ?? null);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const refreshListing = useApp((s) => s.refreshListing);
  const startScan = useApp((s) => s.startScan);
  const toast = useApp((s) => s.toast);

  useEffect(() => {
    if (!menu) return;
    const close = () => onClose();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", onKey);
    };
  }, [menu, onClose]);

  if (!menu || !sessionId) return null;

  const nestedEntry = menu.entry;
  const inspect = async () => {
    if (!nestedEntry) return;
    onClose();
    try {
      const res = await bridge().inspectNestedImage(sessionId, nestedEntry.id);
      const dev = "device" in res ? res.device : res;
      await refreshDevices();
      toast(t("detail.nestedImageOpenedToast", { name: dev.name }), "success", {
        label: t("partitions.scanNow"),
        run: () => void startScan(dev.id, dev.partitions[0]?.id ?? null, "quick"),
      });
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const refresh = () => {
    onClose();
    void refreshListing();
  };

  const menuW = nestedEntry ? 220 : 168;
  const menuH = nestedEntry ? 88 : 44;
  const left = Math.max(8, Math.min(menu.x, window.innerWidth - menuW - 8));
  const top = Math.max(8, Math.min(menu.y, window.innerHeight - menuH - 8));

  return (
    <div
      role="menu"
      onMouseDown={(e) => e.stopPropagation()}
      style={{ left, top }}
      className="anim-pop fixed z-50 min-w-[160px] overflow-hidden rounded-[9px] border border-line-strong bg-raised p-1 shadow-pop"
    >
      {nestedEntry && (
        <>
          <button
            type="button"
            role="menuitem"
            onClick={() => void inspect()}
            className="flex w-full items-center gap-2 rounded-[6px] px-2.5 py-1.5 text-start text-[12.5px] text-fg hover:bg-hover"
          >
            <Disc3 size={14} className="shrink-0 text-accent" />
            <span>{t("detail.inspectNestedImage")}</span>
          </button>
          <div className="my-1 h-px bg-line" />
        </>
      )}
      <button
        type="button"
        role="menuitem"
        onClick={refresh}
        className="flex w-full items-center gap-2 rounded-[6px] px-2.5 py-1.5 text-start text-[12.5px] text-fg hover:bg-hover"
      >
        <RefreshCw size={14} className="shrink-0 text-subtle" />
        <span>{t("common.refresh")}</span>
      </button>
    </div>
  );
}

/* -------------------------------- list view ------------------------------ */

interface ListingQuery {
  viewKey: string;
  folderId: string | null;
  filters: Filters;
  sortKey: SortKey;
  sortDir: 1 | -1;
}

function sameListingQuery(a: ListingQuery, b: ListingQuery): boolean {
  return (
    a.viewKey === b.viewKey &&
    a.folderId === b.folderId &&
    a.filters === b.filters &&
    a.sortKey === b.sortKey &&
    a.sortDir === b.sortDir
  );
}

/**
 * Resolves the scroll anchor against `newItems` in O(1), falling back to the nearest
 * surviving neighbor when the exact top item was removed (e.g. duplicate folding).
 */
function resolveAnchorWithFallback(
  prevItems: ReadonlyArray<{ id: string }>,
  preScrollTop: number,
  prevMetrics: ScrollMetrics,
  newItems: ReadonlyArray<{ id: string }>,
  newMetrics: ScrollMetrics,
  indexById: ReadonlyMap<string, number>,
): number | null {
  const anchor = captureScrollAnchor(prevItems, preScrollTop, prevMetrics);
  if (!anchor) return null;
  const direct = resolveAnchorScrollTop(anchor, newItems, newMetrics, indexById);
  if (direct !== null) return direct;

  const vTop = scrollTopToVirtualTop(preScrollTop, prevMetrics.canvasH, prevMetrics.virtualH, prevMetrics.clientHeight);
  const topRow = Math.min(Math.ceil(prevItems.length / prevMetrics.cols) - 1, Math.max(0, Math.floor(vTop / prevMetrics.rowStep)));
  const topIdx = Math.min(prevItems.length - 1, topRow * prevMetrics.cols);
  for (let delta = 1; delta <= 64; delta++) {
    const down = prevItems[topIdx + delta];
    if (down && indexById.has(down.id)) {
      return resolveAnchorScrollTop({ id: down.id, offsetPx: anchor.offsetPx }, newItems, newMetrics, indexById);
    }
    const up = prevItems[topIdx - delta];
    if (up && indexById.has(up.id)) {
      return resolveAnchorScrollTop({ id: up.id, offsetPx: anchor.offsetPx }, newItems, newMetrics, indexById);
    }
  }
  return null;
}

function ListView({ listing, indexById, onContextMenu }: { listing: ListingResult; indexById: ReadonlyMap<string, number>; onContextMenu: (e: FsEntry, ev: ReactMouseEvent) => void }) {
  const { t } = useTranslation();
  const { items } = listing;
  const sort = useApp((s) => s.sort);
  const setSort = useApp((s) => s.setSort);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, folderMatchingCounts, selection, toggleSelect } = useRowInteractions(listing, indexById);
  const onCheck = useCallback((e: FsEntry, v: boolean) => toggleSelect(filesOf(e), v), [toggleSelect, filesOf]);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const entries = useApp((s) => s.entries);
  const recoveredIds = useApp((s) => s.recoveredIds);
  const effectiveDup = useEffectiveDuplicateIndex();
  const copiesOf = effectiveDup.active ? effectiveDup.index.copies : null;
  const scrollRef = useRef<HTMLDivElement>(null);
  const lastScrollTopRef = useRef(0);
  const rafRef = useRef<number | null>(null);
  const { setScrollTop, isProgrammatic } = useProgrammaticScrollGuard();
  const [range, setRange] = useState({ start: 0, end: 80, offset: 0 });

  const virtualH = items.length * ROW_H;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);
  const viewKey = viewKeyOf(view);

  const measure = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const overscan = 30;
    const virtualTop = scrollTopToVirtualTop(el.scrollTop, canvasH, virtualH, el.clientHeight);
    const start = Math.max(0, Math.floor(virtualTop / ROW_H) - overscan);
    const end = Math.min(items.length, Math.ceil((virtualTop + el.clientHeight) / ROW_H) + overscan);
    // Offset converts virtual row coordinates back into canvas coordinates around el.scrollTop.
    const offset = el.scrollTop - virtualTop;
    setRange((r) => (r.start === start && r.end === end && Math.abs(r.offset - offset) < 0.5 ? r : { start, end, offset }));
  }, [items.length, canvasH, virtualH]);

  const onScroll = useCallback(() => {
    const el = scrollRef.current;
    if (el) {
      lastScrollTopRef.current = el.scrollTop;
      if (!isProgrammatic(el.scrollTop) && el.scrollTop > AUTO_FREEZE_SCROLL_PX) {
        autoFreezeListing();
      }
    }
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure, isProgrammatic, autoFreezeListing]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  const committedRef = useRef<{ query: ListingQuery; items: FsEntry[]; canvasH: number; virtualH: number } | null>(null);
  useLayoutEffect(() => {
    const el = scrollRef.current;
    const query: ListingQuery = { viewKey, folderId, filters, sortKey: sort.key, sortDir: sort.dir };
    const prev = committedRef.current;
    if (el && prev) {
      if (!sameListingQuery(prev.query, query)) {
        setScrollTop(el, 0);
        lastScrollTopRef.current = 0;
      } else if (prev.items !== items) {
        // Use the pre-shrink `lastScrollTopRef` because the browser may have already clamped
        // `el.scrollTop` when `canvasH` shrank (e.g. toggling `foldDuplicates` near the bottom).
        const preScrollTop = lastScrollTopRef.current > 0 ? lastScrollTopRef.current : el.scrollTop;
        if (preScrollTop > 0) {
          const nextTop = resolveAnchorWithFallback(
            prev.items,
            preScrollTop,
            {
              canvasH: prev.canvasH,
              virtualH: prev.virtualH,
              clientHeight: el.clientHeight,
              rowStep: ROW_H,
              cols: 1,
            },
            items,
            {
              canvasH,
              virtualH,
              clientHeight: el.clientHeight,
              rowStep: ROW_H,
              cols: 1,
            },
            indexById,
          );
          if (nextTop !== null) setScrollTop(el, nextTop);
        }
        lastScrollTopRef.current = el.scrollTop;
      }
    }
    committedRef.current = { query, items, canvasH, virtualH };
    measure();
  }, [viewKey, folderId, filters, sort.key, sort.dir, items, indexById, canvasH, virtualH, setScrollTop, measure]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  // Only scroll `focusedId` into view when `focusedId` itself changes (not when `canvasH`/`virtualH` grow).
  const focusMetricsRef = useRef({ indexById, canvasH, virtualH });
  focusMetricsRef.current = { indexById, canvasH, virtualH };
  useEffect(() => {
    const el = scrollRef.current;
    if (!el || !focusedId) return;
    const { indexById: curIndexById, canvasH: cH, virtualH: vH } = focusMetricsRef.current;
    const idx = curIndexById.get(focusedId) ?? -1;
    if (idx < 0) return;
    const curVTop = scrollTopToVirtualTop(el.scrollTop, cH, vH, el.clientHeight);
    const top = idx * ROW_H;
    if (top < curVTop) {
      setScrollTop(el, virtualTopToScrollTop(top, cH, vH, el.clientHeight));
      lastScrollTopRef.current = el.scrollTop;
    } else if (top + ROW_H > curVTop + el.clientHeight) {
      setScrollTop(el, virtualTopToScrollTop(top + ROW_H - el.clientHeight, cH, vH, el.clientHeight));
      lastScrollTopRef.current = el.scrollTop;
    }
  }, [focusedId, setScrollTop]);

  // O(1) when nothing is selected; avoid allocating an N-element array on every scan batch.
  const { allSelected, someSelected } = useMemo(() => {
    if (!folderMatchingCounts) {
      return listingSelectAllState(items, selection, totals, selected, null);
    }
    if (selection.size === 0 || items.length === 0) return { allSelected: false, someSelected: false };
    let anySel = false;
    let anyUnsel = false;
    for (const item of items) {
      if (item.kind === "file") {
        if (selection.has(item.id)) anySel = true;
        else anyUnsel = true;
      } else {
        const c = folderMatchingCounts.get(item.id);
        if (!c || c.selectable === 0) continue;
        if (c.selected > 0) anySel = true;
        if (c.selected < c.selectable) anyUnsel = true;
      }
      if (anySel && anyUnsel) break;
    }
    return { allSelected: anySel && !anyUnsel, someSelected: anySel && anyUnsel };
  }, [items, selection, totals, selected, folderMatchingCounts]);
  const showPath = listing.mode === "view";

  const header = (key: SortKey, label: string, align: "left" | "right" = "left") => (
    <button
      type="button"
      onClick={() => setSort(key)}
      className={cx("flex h-full items-center gap-1 px-2 text-[11.5px] font-medium text-subtle hover:text-fg", align === "right" && "justify-end", sort.key === key && "text-fg")}
      aria-sort={sort.key === key ? (sort.dir === 1 ? "ascending" : "descending") : "none"}
    >
      {label}
      {sort.key === key && (sort.dir === 1 ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
    </button>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className={cx("grid h-8 shrink-0 items-center border-b border-line pe-3 ps-2", COLS)} role="row">
        <div className="flex justify-center">
          <Checkbox
            label={t("browser.selectAllInList")}
            checked={allSelected}
            indeterminate={someSelected}
            onChange={(v) => toggleSelect(items.flatMap(filesOf), v)}
          />
        </div>
        {header("name", t("browser.colName"))}
        {header("health", t("browser.colStatus"))}
        {header("size", t("browser.colSize"), "right")}
        <div className="hidden h-full @[580px]:block">{header("modified", t("browser.colModified"))}</div>
        <div className="hidden h-full @[840px]:block">{header("source", t("browser.colSource"))}</div>
      </div>
      <div
        ref={scrollRef}
        onScroll={onScroll}
        tabIndex={0}
        role="grid"
        aria-label={t("sidebar.files")}
        aria-rowcount={items.length}
        onKeyDown={(e) => onKeyDown(e)}
        className="scroll-quiet min-h-0 flex-1 overflow-y-auto outline-none focus-visible:outline-none"
      >
        <div style={{ height: canvasH, position: "relative" }}>
          {items.slice(range.start, range.end).map((e, i) => {
            const idx = range.start + i;
            const isFolder = e.kind === "folder";
            const total = isFolder ? (totals.get(e.id) ?? 0) : 1;
            const folderCheck =
              isFolder && folderMatchingCounts
                ? (() => {
                    const c = folderMatchingCounts.get(e.id) ?? { selectable: 0, selected: 0 };
                    return folderCheckState(c.selectable, c.selected, null, selection);
                  })()
                : null;
            return (
              <ListRow
                key={e.id}
                e={e}
                idx={idx}
                top={idx * ROW_H + range.offset}
                focused={focusedId === e.id}
                total={total}
                sel={isFolder ? (folderCheck ? folderCheck.selected : (selected.get(e.id) ?? 0)) : selection.has(e.id) ? 1 : 0}
                selectableTotal={folderCheck ? folderCheck.selectable : undefined}
                bytes={isFolder ? (folderBytes.get(e.id) ?? 0) : 0}
                showPath={showPath}
                path={showPath ? displayPath(entries, e) : null}
                copies={copiesOf?.get(e.id)}
                recovered={recoveredIds.has(e.id)}
                onClick={onClick}
                onOpen={onOpen}
                onCheck={onCheck}
                onContextMenu={onContextMenu}
              />
            );
          })}
        </div>
      </div>
    </div>
  );
}

/* -------------------------------- grid view ------------------------------ */

function GridView({ listing, indexById, onContextMenu }: { listing: ListingResult; indexById: ReadonlyMap<string, number>; onContextMenu: (e: FsEntry, ev: ReactMouseEvent) => void }) {
  const { t } = useTranslation();
  const { items } = listing;
  const sessionId = useApp((s) => s.session?.id ?? "");
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, folderMatchingCounts, selection, toggleSelect } = useRowInteractions(listing, indexById);
  const onCheck = useCallback((e: FsEntry, v: boolean) => toggleSelect(filesOf(e), v), [toggleSelect, filesOf]);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const recoveredIds = useApp((s) => s.recoveredIds);
  const effectiveDup = useEffectiveDuplicateIndex();
  const copiesOf = effectiveDup.active ? effectiveDup.index.copies : null;
  const ref = useRef<HTMLDivElement>(null);
  const lastScrollTopRef = useRef(0);
  const rafRef = useRef<number | null>(null);
  const { setScrollTop, isProgrammatic } = useProgrammaticScrollGuard();
  const [layout, setLayout] = useState({ cols: 4, rowH: 180 });
  const [range, setRange] = useState({ startRow: 0, endRow: 10, offset: 0 });

  const rowCount = Math.ceil(items.length / layout.cols);
  const rowStep = layout.rowH + GRID_GAP;
  const virtualH = rowCount > 0 ? rowCount * rowStep - GRID_GAP : 0;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);
  const viewKey = viewKeyOf(view);

  const committedRef = useRef<{
    query: ListingQuery;
    items: FsEntry[];
    cols: number;
    rowStep: number;
    virtualH: number;
    canvasH: number;
  } | null>(null);

  const measure = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    const m = computeGridMetrics(el.clientWidth, items.length);
    const vTop = scrollTopToVirtualTop(el.scrollTop, m.canvasH, m.virtualH, el.clientHeight);
    const overscan = 3;
    const startRow = Math.max(0, Math.floor(vTop / m.rowStep) - overscan);
    const endRow = Math.min(m.rows, Math.ceil((vTop + el.clientHeight) / m.rowStep) + overscan);
    const offset = el.scrollTop - vTop;
    if (committedRef.current) {
      committedRef.current.cols = m.cols;
      committedRef.current.rowStep = m.rowStep;
      committedRef.current.virtualH = m.virtualH;
      committedRef.current.canvasH = m.canvasH;
    }
    setLayout((prev) => (prev.cols === m.cols && prev.rowH === m.rowH ? prev : { cols: m.cols, rowH: m.rowH }));
    setRange((prev) => (prev.startRow === startRow && prev.endRow === endRow && Math.abs(prev.offset - offset) < 0.5 ? prev : { startRow, endRow, offset }));
  }, [items.length]);

  const onScroll = useCallback(() => {
    const el = ref.current;
    if (el) {
      lastScrollTopRef.current = el.scrollTop;
      if (!isProgrammatic(el.scrollTop) && el.scrollTop > AUTO_FREEZE_SCROLL_PX) {
        autoFreezeListing();
      }
    }
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure, isProgrammatic, autoFreezeListing]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    const query: ListingQuery = { viewKey, folderId, filters, sortKey: sort.key, sortDir: sort.dir };
    const prev = committedRef.current;
    const nextM = el ? computeGridMetrics(el.clientWidth, items.length) : { cols: layout.cols, rowH: layout.rowH, rowStep, rows: rowCount, virtualH, canvasH };
    if (el && prev) {
      if (!sameListingQuery(prev.query, query)) {
        setScrollTop(el, 0);
        lastScrollTopRef.current = 0;
      } else if (prev.items !== items) {
        const preScrollTop = lastScrollTopRef.current > 0 ? lastScrollTopRef.current : el.scrollTop;
        if (preScrollTop > 0) {
          const nextTop = resolveAnchorWithFallback(
            prev.items,
            preScrollTop,
            {
              canvasH: prev.canvasH,
              virtualH: prev.virtualH,
              clientHeight: el.clientHeight,
              rowStep: prev.rowStep,
              cols: prev.cols,
            },
            items,
            {
              canvasH: nextM.canvasH,
              virtualH: nextM.virtualH,
              clientHeight: el.clientHeight,
              rowStep: nextM.rowStep,
              cols: nextM.cols,
            },
            indexById,
          );
          if (nextTop !== null) setScrollTop(el, nextTop);
        }
        lastScrollTopRef.current = el.scrollTop;
      }
    }
    committedRef.current = {
      query,
      items,
      cols: nextM.cols,
      rowStep: nextM.rowStep,
      virtualH: nextM.virtualH,
      canvasH: nextM.canvasH,
    };
    measure();
  }, [viewKey, folderId, filters, sort.key, sort.dir, items, indexById, setScrollTop, measure]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  const visibleRows: number[] = [];
  for (let r = range.startRow; r < range.endRow; r++) visibleRows.push(r);

  return (
    <div
      ref={ref}
      tabIndex={0}
      onKeyDown={(e) => onKeyDown(e, layout.cols)}
      onScroll={onScroll}
      className="scroll-quiet min-h-0 flex-1 overflow-y-auto p-3 outline-none"
      role="grid"
      aria-label={t("sidebar.files")}
    >
      <div style={{ height: canvasH, position: "relative" }}>
        {visibleRows.map((rowIdx) => {
          const start = rowIdx * layout.cols;
          const slice = items.slice(start, start + layout.cols);
          return (
            <div
              key={rowIdx}
              className="absolute inset-x-0 grid gap-3"
              style={{
                top: rowIdx * rowStep + range.offset,
                gridTemplateColumns: `repeat(${layout.cols}, minmax(0, 1fr))`,
              }}
            >
              {slice.map((e, i) => {
                const isFolder = e.kind === "folder";
                const total = isFolder ? (totals.get(e.id) ?? 0) : 1;
                const folderCheck =
                  isFolder && folderMatchingCounts
                    ? (() => {
                        const c = folderMatchingCounts.get(e.id) ?? { selectable: 0, selected: 0 };
                        return folderCheckState(c.selectable, c.selected, null, selection);
                      })()
                    : null;
                return (
                  <GridTile
                    key={e.id}
                    e={e}
                    idx={start + i}
                    sessionId={sessionId}
                    focused={focusedId === e.id}
                    total={total}
                    sel={isFolder ? (folderCheck ? folderCheck.selected : (selected.get(e.id) ?? 0)) : selection.has(e.id) ? 1 : 0}
                    selectableTotal={folderCheck ? folderCheck.selectable : undefined}
                    bytes={isFolder ? (folderBytes.get(e.id) ?? 0) : 0}
                    copies={isFolder ? undefined : copiesOf?.get(e.id)}
                    recovered={!isFolder && recoveredIds.has(e.id)}
                    onClick={onClick}
                    onOpen={onOpen}
                    onCheck={onCheck}
                    onContextMenu={onContextMenu}
                  />
                );
              })}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ------------------------------ empty / status ----------------------------- */

function EmptyState() {
  const { t } = useTranslation();
  const session = useApp((s) => s.session)!;
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const view = useApp((s) => s.view);
  const startScan = useApp((s) => s.startScan);
  const scanning = session.state === "running";

  let title = t("browser.emptyNoFiles");
  let body: React.ReactNode = null;
  if (filtersActive(filters)) {
    title = t("browser.emptyNoMatches");
    body = (
      <Button size="sm" onClick={() => setFilters(DEFAULT_FILTERS)}>
        {t("browser.clearFilters")}
      </Button>
    );
  } else if (scanning) {
    title = t("browser.emptyScanning");
  } else if (session.state === "failed") {
    title = t("browser.emptyFailed");
    body = <p className="text-[12.5px] text-subtle">{session.error || t("browser.emptyFailedFallback")}</p>;
  } else if (session.state === "cancelled") {
    title = t("browser.emptyCancelled");
  } else if (view?.kind === "carved" && session.mode === "quick") {
    title = t("browser.emptyCarvedNeedsDeep");
    body = (
      <Button
        size="sm"
        variant="primary"
        onClick={() => useApp.getState().requestSmartGuard(session.deviceId, () => void startScan(session.deviceId, session.partitionId, "deep"))}
      >
        {t("browser.startDeepScan")}
      </Button>
    );
  } else if (view?.kind === "lost") {
    title = t("browser.emptyNoLostFolders");
  } else if (view?.kind === "checkpoints") {
    title = t("browser.emptyNoCheckpoints");
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
      <div className="text-[13.5px] font-medium text-muted">{title}</div>
      {body && <div className="max-w-[44ch]">{body}</div>}
    </div>
  );
}

function StatusBar({ fileCount, folderCount }: { fileCount: number; folderCount: number }) {
  const { t } = useTranslation();
  const sel = useSelectionSummary();
  const clear = useApp((s) => s.clearSelection);
  const selecting = useApp((s) => s.selecting);
  const folders = folderCount;
  return (
    <div className="flex h-8 shrink-0 items-center gap-3 border-t border-line bg-canvas/60 px-3 text-[12px] text-muted">
      {selecting && <Spinner size={12} />}
      <span className="tnum">
        {t("common.fileCount", { count: fileCount })}
        {folders > 0 && ` · ${t("common.folderCount", { count: folders })}`}
      </span>
      {sel.count > 0 && (
        <>
          <div className="h-3.5 w-px bg-line-strong" />
          <span className="tnum font-medium text-fg">
            {t("browser.selectedSummary", { count: sel.count })}{" "}
            <span className="font-mono font-normal text-muted" dir="ltr">
              ({formatBytes(sel.bytes)})
            </span>
          </span>
          {sel.overwritten > 0 && <span className="text-overwritten">{t("browser.overwrittenCount", { count: sel.overwritten })}</span>}
          <Button size="sm" variant="ghost" onClick={clear} className="ms-auto">
            {t("browser.clearSelection")}
          </Button>
        </>
      )}
    </div>
  );
}
