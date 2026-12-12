import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { ArrowDown, ArrowUp, CalendarRange, Check, ChevronDown, ChevronRight, Copy, DatabaseBackup, EyeOff, FilterX, Pause, Play, RefreshCw, Search, SlidersHorizontal, Trash2, X } from "lucide-react";
import { bridge, type EntrySource, type FsEntry } from "@/api/bridge";
import { Button, Checkbox, HealthBadge, ProgressBar, Spinner, Switch, cx, hasOpenModal } from "@/components/ui";
import { EntryIcon, Thumb } from "@/components/common";
import i18n from "@/i18n";
import { formatBytes, formatClock, formatCount, formatDate } from "@/lib/format";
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
  matchingDescendantFiles,
  pathOf,
  roots,
  useAvailableExtensions,
  useDuplicateIndex,
  useFolderSelection,
  useFrozenListing,
  useSelectionSummary,
  viewKeyOf,
  type ListingResult,
} from "@/state/derived";
import { BUILTIN_PRESETS, DEFAULT_FILTERS, presetMatches, useApp, type DateRangeFilter, type FilterPreset, type Filters, type SizeFilter, type SortKey, type TypeFilter } from "@/state/store";
import { CheckpointBar } from "./CheckpointBar";
import { TimelineScrubber, dateRangeLabel } from "./TimelineScrubber";

export function sourceLabel(s: EntrySource): string {
  switch (s.tier) {
    case "live":
      return i18n.t("source.live");
    case "deletedRecord":
      return i18n.t("source.deletedRecord");
    case "checkpoint":
      return i18n.t("source.checkpoint", { xid: formatCount(s.xid) });
    case "snapshot":
      return i18n.t("source.snapshot");
    case "orphan":
      return i18n.t("source.orphan");
    case "carved":
      return i18n.t("source.carved", { confidence: s.confidence });
  }
}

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

export function FileBrowser() {
  const { t } = useTranslation();
  const { listing, frozen, pendingNewCount } = useFrozenListing();
  const indexById = useMemo(() => buildItemIndex(listing.items), [listing.items]);
  const layout = useApp((s) => s.layout);
  const view = useApp((s) => s.view);
  const session = useApp((s) => s.session)!;
  const showCheckpointBar = session.checkpoints.length > 0 && (view?.kind === "checkpoints" || session.activeCheckpoint !== null);
  // Collapsed by default so the list keeps its space; the range itself is an ordinary filter.
  const [timelineOpen, setTimelineOpen] = useState(false);

  return (
    <section className="@container flex min-w-0 flex-1 flex-col bg-surface" aria-label={t("sidebar.files")}>
      <UnifiedBrowserBar frozen={frozen} pendingNewCount={pendingNewCount} timelineOpen={timelineOpen} onToggleTimeline={() => setTimelineOpen((v) => !v)} />
      {timelineOpen && <TimelineScrubber listing={listing} onClose={() => setTimelineOpen(false)} />}
      <DuplicateBanner />
      {showCheckpointBar && <CheckpointBar />}
      {listing.items.length === 0 ? (
        <EmptyState listing={listing} />
      ) : layout === "list" ? (
        <ListView listing={listing} indexById={indexById} />
      ) : (
        <GridView listing={listing} indexById={indexById} />
      )}
      <StatusBar listing={listing} />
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

        {filters.onlyEntryIds && (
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
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const openFolder = useApp((s) => s.openFolder);
  const setView = useApp((s) => s.setView);
  useApp((s) => s.rev);

  if (!folderId) {
    const title =
      view?.kind === "carved"
        ? view.category
          ? t(CARVED_TITLE_KEY[view.category]!)
          : t("sidebar.rawCarved")
        : view?.kind === "category"
          ? t(CATEGORY_TITLE_KEY[view.category]!)
          : t(VIEW_TITLE_KEY[view?.kind ?? "all"]!);
    return <h2 className="truncate text-[13.5px] font-semibold">{title}</h2>;
  }
  const { lost } = roots(entries, children);
  const crumbs = pathOf(entries, folderId);
  return (
    <nav aria-label={t("browser.folderPathAria")} className="flex min-w-0 items-center gap-0.5 text-[13px]">
      {crumbs.map((c, i) => {
        const last = i === crumbs.length - 1;
        const name = c.parentId === null ? (c.id === lost?.id ? t("sidebar.lostFolders") : t("sidebar.root")) : c.name;
        return (
          <span key={c.id} className="flex min-w-0 items-center gap-0.5">
            {i > 0 && <ChevronRight size={13} className="shrink-0 text-subtle rtl:rotate-180" />}
            <button
              type="button"
              disabled={last}
              onClick={() => (c.id === lost?.id ? setView({ kind: "lost" }) : openFolder(c.id))}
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

          <div className="border-t border-line px-3 py-2.5">
            <Switch
              checked={filters.hideSystemFiles}
              onChange={(v) => setFilters({ hideSystemFiles: v })}
              label={t("browser.hideSystemFiles")}
              description={t("browser.hideSystemFilesDesc")}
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
  const dup = useDuplicateIndex();

  if (!scanning && dup.extraCount === 0) return null;

  if (scanning) {
    const frac = progress && progress.total > 0 ? progress.done / progress.total : 0;
    return (
      <div className="flex h-9 shrink-0 items-center gap-3 border-b border-line bg-canvas/60 px-3 text-[12px] text-muted">
        <Spinner size={12} />
        <span className="shrink-0">{t("browser.lookingForDuplicates")}</span>
        <ProgressBar value={frac} className="max-w-[220px] flex-1" />
        {progress && progress.total > 0 && (
          <span className="tnum shrink-0 font-mono text-[11px] text-subtle" dir="ltr">
            {formatCount(progress.done)} / {formatCount(progress.total)}
          </span>
        )}
        <Button size="sm" variant="ghost" className="ms-auto" onClick={cancel}>
          {t("common.cancel")}
        </Button>
      </div>
    );
  }

  const copies = dup.extraCount;
  return (
    <div className="flex h-9 shrink-0 items-center gap-2.5 border-b border-line bg-canvas/60 px-3 text-[12px] text-muted">
      <Copy size={13} className={fold ? "text-accent" : "text-subtle"} />
      <span className="min-w-0 truncate">
        <span className="tnum font-medium text-fg">{t("common.copyCount", { count: copies })}</span>{" "}
        <span className="tnum font-mono text-[11px]" dir="ltr">
          ({formatBytes(dup.redundantBytes)})
        </span>{" "}
        {fold ? t("browser.duplicatesFoldedSummary") : t("browser.duplicatesFoundSummary", { groups: t("common.groupCount", { count: groups.length }) })}
      </span>
      <div className="ms-auto flex shrink-0 items-center gap-1">
        {!fold && (
          <Button size="sm" variant="ghost" onClick={() => void runScan()} title={t("browser.rescanTooltip")}>
            {t("browser.rescan")}
          </Button>
        )}
        <Button size="sm" variant={fold ? "ghost" : "secondary"} onClick={() => setFold(!fold)}>
          {fold ? t("browser.showAll") : t("browser.foldDuplicates")}
        </Button>
      </div>
    </div>
  );
}

function CopiesPill({ count }: { count: number }) {
  const { t } = useTranslation();
  return (
    <span
      title={t("browser.identicalCopiesTooltip", { count })}
      dir="ltr"
      className="tnum inline-flex h-[17px] shrink-0 items-center rounded-full bg-hover px-1.5 font-mono text-[10.5px] font-medium text-muted"
    >
      ×{count}
    </span>
  );
}

function RecoveredBadge({ compact }: { compact?: boolean }) {
  const { t } = useTranslation();
  return (
    <span
      title={t("browser.alreadyRecoveredTooltip")}
      aria-label={t("browser.recoveredBadge")}
      className={cx(
        "inline-flex h-[17px] shrink-0 items-center gap-0.5 rounded-full bg-intact-soft text-[10.5px] font-medium text-intact",
        compact ? "w-[17px] justify-center" : "px-1.5",
      )}
    >
      <Check size={10} strokeWidth={3} />
      {!compact && <span className="hidden @[640px]:inline">{t("browser.recoveredBadge")}</span>}
    </span>
  );
}

/* ------------------------------ interactions ----------------------------- */

function useRowInteractions(items: FsEntry[], indexById: ReadonlyMap<string, number>) {
  const focusedId = useApp((s) => s.focusedId);
  const focus = useApp((s) => s.focus);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const openFolder = useApp((s) => s.openFolder);
  const selection = useApp((s) => s.selection);
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const entryMeta = useApp((s) => s.entryMeta);
  const filters = useApp((s) => s.filters);
  const foldDuplicates = useApp((s) => s.foldDuplicates);
  const dupIndex = useDuplicateIndex();
  const anchor = useRef<string | null>(null);

  const hideDup = foldDuplicates && dupIndex.hidden.size > 0 ? dupIndex.hidden : null;
  const filesOf = useCallback(
    (e: FsEntry) => (e.kind === "folder" ? matchingDescendantFiles(children, entries, entryMeta, e.id, filters, hideDup) : [e.id]),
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

  return { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect };
}

/* -------------------------------- list view ------------------------------ */

const ROW_H = 31;
// Show Modified early (@[580px]) and Found via on wider panes (@[840px])
const COLS =
  "grid-cols-[28px_minmax(0,1fr)_96px_78px] @[580px]:grid-cols-[28px_minmax(180px,1fr)_96px_80px_106px] @[840px]:grid-cols-[28px_minmax(200px,1fr)_102px_84px_112px_138px]";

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

/** Tracks programmatic `scrollTop` assignments so they are never mistaken for user scrolls. */
function useProgrammaticScrollGuard() {
  const targetRef = useRef<number | null>(null);
  const untilRef = useRef(0);

  const setScrollTop = useCallback((el: HTMLDivElement, nextTop: number) => {
    const before = el.scrollTop;
    if (Math.abs(before - nextTop) < 0.5) return;
    el.scrollTop = nextTop;
    const after = el.scrollTop;
    if (Math.abs(after - before) < 0.5) return;
    targetRef.current = after;
    untilRef.current = performance.now() + 100;
  }, []);

  const isProgrammatic = useCallback((curTop: number) => {
    const target = targetRef.current;
    if (target === null) return false;
    if (Math.abs(curTop - target) <= 2) {
      targetRef.current = null;
      return true;
    }
    if (performance.now() > untilRef.current) {
      targetRef.current = null;
      return false;
    }
    return false;
  }, []);

  return { setScrollTop, isProgrammatic };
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

function ListView({ listing, indexById }: { listing: ListingResult; indexById: ReadonlyMap<string, number> }) {
  const { t } = useTranslation();
  const { items } = listing;
  const sort = useApp((s) => s.sort);
  const setSort = useApp((s) => s.setSort);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items, indexById);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const entries = useApp((s) => s.entries);
  const recoveredIds = useApp((s) => s.recoveredIds);
  const fold = useApp((s) => s.foldDuplicates);
  const dup = useDuplicateIndex();
  const copiesOf = fold ? dup.copies : null;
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
    if (selection.size === 0 || items.length === 0) return { allSelected: false, someSelected: false };
    let anySel = false;
    let anyUnsel = false;
    for (const item of items) {
      if (item.kind === "file") {
        if (selection.has(item.id)) anySel = true;
        else anyUnsel = true;
      } else {
        const tot = totals.get(item.id) ?? 0;
        if (tot === 0) continue;
        const sel = selected.get(item.id) ?? 0;
        if (sel > 0) anySel = true;
        if (sel < tot) anyUnsel = true;
      }
      if (anySel && anyUnsel) break;
    }
    return { allSelected: anySel && !anyUnsel, someSelected: anySel && anyUnsel };
  }, [items, selection, totals, selected]);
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
            const sel = isFolder ? (selected.get(e.id) ?? 0) : selection.has(e.id) ? 1 : 0;
            const focused = focusedId === e.id;
            return (
              <div
                key={e.id}
                role="row"
                aria-selected={sel > 0 && sel === total}
                onClick={(ev) => onClick(e, ev)}
                onDoubleClick={() => onOpen(e)}
                className={cx(
                  "absolute inset-x-0 grid items-center pe-3 ps-2 text-[13px]",
                  COLS,
                  focused ? "bg-accent-soft" : sel > 0 && sel === total ? "bg-selection" : idx % 2 === 1 ? "bg-hover/35" : "",
                  !focused && "hover:bg-hover",
                )}
                style={{ top: idx * ROW_H + range.offset, height: ROW_H }}
              >
                <div className="flex justify-center">
                  <Checkbox label={t("browser.selectEntry", { name: e.name })} checked={total > 0 && sel === total} indeterminate={sel > 0 && sel < total} disabled={total === 0} onChange={(v) => toggleSelect(filesOf(e), v)} />
                </div>
                <div className="flex min-w-0 items-center gap-2 px-2">
                  <EntryIcon entry={e} size={15} />
                  <span className={cx("max-w-full flex-none truncate", isFolder && "font-medium", showPath && "max-w-[65%]")} title={e.name} dir="ltr">
                    {e.name}
                  </span>
                  {e.deleted && <Trash2 size={11} className="shrink-0 text-subtle" aria-label={t("browser.deletedChip")} />}
                  {copiesOf?.has(e.id) && <CopiesPill count={copiesOf.get(e.id)!} />}
                  {!isFolder && recoveredIds.has(e.id) && <RecoveredBadge />}
                  {showPath && (
                    <span className="hidden min-w-0 flex-1 truncate font-mono text-[11px] text-subtle @[520px]:inline" dir="ltr">
                      {displayPath(entries, e)}
                    </span>
                  )}
                </div>
                <div className="px-2">{isFolder ? <span className="font-mono text-[11.5px] text-subtle">{t("common.fileCount", { count: total })}</span> : <HealthBadge health={e.health} contentStatus={e.contentStatus} />}</div>
                <div className="tnum px-2 text-end font-mono text-[12px] text-muted" dir="ltr">
                  {isFolder ? (
                    total > 0 ? <span className="text-subtle">{formatBytes(folderBytes.get(e.id) ?? 0)}</span> : ""
                  ) : (
                    formatBytes(e.size)
                  )}
                </div>
                <div className="tnum hidden truncate px-2 text-[12px] text-muted @[580px]:block">{formatDate(e.modified)}</div>
                <div className="hidden truncate px-2 text-[12px] text-subtle @[840px]:block">{sourceLabel(e.source)}</div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/* -------------------------------- grid view ------------------------------ */

const GRID_GAP = 12;
const GRID_PAD = 12;
const GRID_FOOTER_H = 44;

function computeGridMetrics(clientWidth: number, itemCount: number) {
  const innerW = Math.max(152, clientWidth - GRID_PAD * 2);
  const cols = Math.max(1, Math.floor((innerW + GRID_GAP) / (152 + GRID_GAP)));
  const tileW = (innerW - GRID_GAP * (cols - 1)) / cols;
  const rowH = Math.round(tileW * 0.75 + GRID_FOOTER_H);
  const rowStep = rowH + GRID_GAP;
  const rows = Math.ceil(itemCount / cols);
  const virtualH = rows > 0 ? rows * rowStep - GRID_GAP : 0;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);
  return { cols, rowH, rowStep, rows, virtualH, canvasH };
}

function GridView({ listing, indexById }: { listing: ListingResult; indexById: ReadonlyMap<string, number> }) {
  const { t } = useTranslation();
  const { items } = listing;
  const session = useApp((s) => s.session)!;
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items, indexById);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const recoveredIds = useApp((s) => s.recoveredIds);
  const fold = useApp((s) => s.foldDuplicates);
  const dup = useDuplicateIndex();
  const copiesOf = fold ? dup.copies : null;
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
              {slice.map((e) => {
                const isFolder = e.kind === "folder";
                const total = isFolder ? (totals.get(e.id) ?? 0) : 1;
                const sel = isFolder ? (selected.get(e.id) ?? 0) : selection.has(e.id) ? 1 : 0;
                const checked = total > 0 && sel === total;
                const focused = focusedId === e.id;
                return (
                  <div
                    key={e.id}
                    role="gridcell"
                    aria-selected={checked}
                    onClick={(ev) => onClick(e, ev)}
                    onDoubleClick={() => onOpen(e)}
                    className={cx("group relative flex flex-col overflow-hidden rounded-[9px] border transition-colors", focused ? "border-accent ring-2 ring-accent/30" : checked ? "border-accent/60" : "border-line hover:border-line-strong")}
                  >
                    <div className="relative aspect-[4/3] overflow-hidden bg-sunken">
                      {isFolder ? (
                        <div className="flex size-full items-center justify-center">
                          <EntryIcon entry={e} size={40} />
                        </div>
                      ) : (
                        <Thumb sessionId={session.id} entry={e} size={300} className="absolute inset-0" />
                      )}
                      <div className={cx("absolute top-1.5 start-1.5 transition-opacity", checked || sel > 0 ? "opacity-100" : "opacity-0 group-hover:opacity-100")}>
                        <Checkbox label={t("browser.selectEntry", { name: e.name })} checked={checked} indeterminate={sel > 0 && sel < total} onChange={(v) => toggleSelect(filesOf(e), v)} className="shadow-sm" />
                      </div>
                      {!isFolder && (
                        <div className="absolute top-1.5 end-1.5 rounded-full bg-black/45 p-[3px] backdrop-blur-sm">
                          <HealthBadge health={e.health} contentStatus={e.contentStatus} compact />
                        </div>
                      )}
                      {!isFolder && (recoveredIds.has(e.id) || copiesOf?.has(e.id)) && (
                        <div className="absolute bottom-1.5 start-1.5 flex items-center gap-1">
                          {recoveredIds.has(e.id) && <RecoveredBadge compact />}
                          {copiesOf?.has(e.id) && <CopiesPill count={copiesOf.get(e.id)!} />}
                        </div>
                      )}
                      {e.preview === "video" && e.durationSec !== undefined && (
                        <div className="absolute end-1.5 bottom-1.5 flex items-center gap-1 rounded-[4px] bg-black/65 px-1.5 py-0.5 font-mono text-[10.5px] text-white backdrop-blur-[2px]" dir="ltr">
                          <Play size={9} fill="currentColor" />
                          {formatClock(e.durationSec)}
                        </div>
                      )}
                    </div>
                    <div className="border-t border-line px-2 py-1.5">
                      <div className="truncate text-[12px] font-medium" title={e.name} dir="ltr">
                        {e.name}
                      </div>
                      <div className="truncate font-mono text-[10.5px] text-subtle">
                        {isFolder
                          ? total > 0
                            ? `${t("common.fileCount", { count: total })} · ${formatBytes(folderBytes.get(e.id) ?? 0)}`
                            : t("common.fileCount", { count: 0 })
                          : formatBytes(e.size)}
                      </div>
                    </div>
                  </div>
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

function EmptyState({ listing }: { listing: ListingResult }) {
  const { t } = useTranslation();
  const session = useApp((s) => s.session)!;
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const view = useApp((s) => s.view);
  const startScan = useApp((s) => s.startScan);
  const scanning = session.state === "running";
  void listing;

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

function StatusBar({ listing }: { listing: ListingResult }) {
  const { t } = useTranslation();
  const sel = useSelectionSummary();
  const clear = useApp((s) => s.clearSelection);
  const folders = listing.items.length - listing.fileCount;
  return (
    <div className="flex h-8 shrink-0 items-center gap-3 border-t border-line bg-canvas/60 px-3 text-[12px] text-muted">
      <span className="tnum">
        {t("common.fileCount", { count: listing.fileCount })}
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
