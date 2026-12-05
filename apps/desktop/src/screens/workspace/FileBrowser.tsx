import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import { ArrowDown, ArrowUp, Check, ChevronDown, ChevronRight, Copy, EyeOff, FilterX, Pause, Play, RefreshCw, Search, SlidersHorizontal, Trash2, X } from "lucide-react";
import { bridge, type EntrySource, type FsEntry } from "@/api/bridge";
import { Button, Checkbox, HealthBadge, ProgressBar, Spinner, Switch, cx, hasOpenModal } from "@/components/ui";
import { EntryIcon, Thumb } from "@/components/common";
import { formatBytes, formatClock, formatCount, formatDate } from "@/lib/format";
import { modKey } from "@/lib/platform";
import {
  AUTO_FREEZE_SCROLL_PX,
  MAX_SCROLL_H,
  captureScrollAnchor,
  resolveAnchorScrollTop,
  scrollTopToVirtualTop,
  virtualTopToScrollTop,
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

export function sourceLabel(s: EntrySource): string {
  switch (s.tier) {
    case "live":
      return "File system";
    case "deletedRecord":
      return "Deleted record";
    case "checkpoint":
      return `Checkpoint ${s.xid.toLocaleString("en-US")}`;
    case "snapshot":
      return "Snapshot";
    case "orphan":
      return "Lost folder";
    case "carved":
      return `Carved (${s.confidence})`;
  }
}

const VIEW_TITLE: Record<string, string> = {
  all: "All files",
  deleted: "Deleted files",
  checkpoints: "Checkpoints & snapshots",
  lost: "Lost folders",
};
const CATEGORY_TITLE: Record<string, string> = {
  photo: "Photos",
  video: "Videos",
  document: "Documents",
  audio: "Audio",
  archive: "Archives",
};
const CARVED_TITLE: Record<string, string> = {
  photo: "Raw carved · Photos",
  video: "Raw carved · Videos",
  document: "Raw carved · Documents",
  archive: "Raw carved · Archives",
  audio: "Raw carved · Audio",
};

const DATE_OPTIONS: Array<{ value: DateRangeFilter; label: string }> = [
  { value: "all", label: "Any date" },
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "1y", label: "Last year" },
];

const SIZE_OPTIONS: Array<{ value: SizeFilter; label: string }> = [
  { value: "all", label: "Any size" },
  { value: "lt1m", label: "< 1 MB" },
  { value: "gt1m", label: "> 1 MB" },
  { value: "gt10m", label: "> 10 MB" },
  { value: "gt50m", label: "> 50 MB" },
  { value: "gt100m", label: "> 100 MB" },
  { value: "gt1g", label: "> 1 GB" },
];

const TYPE_LABEL: Record<Exclude<TypeFilter, "all">, string> = {
  photo: "Photos",
  video: "Videos",
  audio: "Audio",
  docs: "Documents & archives",
};

export function FileBrowser() {
  const { listing, frozen, pendingNewCount } = useFrozenListing();
  const layout = useApp((s) => s.layout);
  const view = useApp((s) => s.view);
  const session = useApp((s) => s.session)!;
  const showCheckpointBar = session.checkpoints.length > 0 && (view?.kind === "checkpoints" || session.activeCheckpoint !== null);

  return (
    <section className="@container flex min-w-0 flex-1 flex-col bg-surface" aria-label="Files">
      <UnifiedBrowserBar frozen={frozen} pendingNewCount={pendingNewCount} />
      <DuplicateBanner />
      {showCheckpointBar && <CheckpointBar />}
      {listing.items.length === 0 ? <EmptyState listing={listing} /> : layout === "list" ? <ListView listing={listing} /> : <GridView listing={listing} />}
      <StatusBar listing={listing} />
    </section>
  );
}

function ScanFreezeControls({ frozen, pendingNewCount }: { frozen: boolean; pendingNewCount: number }) {
  const pauseListing = useApp((s) => s.pauseListing);
  const resumeListing = useApp((s) => s.resumeListing);
  const refreshFrozenListing = useApp((s) => s.refreshFrozenListing);

  if (!frozen) {
    return (
      <button
        type="button"
        onClick={pauseListing}
        title="List is updating live — click to pause updates while browsing"
        aria-label="Pause live list updates"
        className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-[7px] border border-line bg-sunken px-2 text-[11.5px] font-medium text-muted transition-colors hover:border-line-strong hover:text-fg"
      >
        <span className="anim-pulse size-1.5 shrink-0 rounded-full bg-intact" aria-hidden />
        <span>Live</span>
        <Pause size={10} className="text-subtle" />
      </button>
    );
  }

  if (pendingNewCount > 0) {
    return (
      <div
        role="group"
        aria-label="List updates paused"
        className="inline-flex h-7 shrink-0 items-center overflow-hidden rounded-[7px] border border-accent/45 bg-accent-soft text-[11.5px]"
      >
        <button
          type="button"
          onClick={refreshFrozenListing}
          title="Load newly discovered files into the list while keeping your scroll position"
          className="inline-flex h-full items-center gap-1.5 px-2 font-medium text-fg transition-colors hover:bg-accent/15"
        >
          <RefreshCw size={11} className="shrink-0 text-accent" />
          <span className="tnum">+{formatCount(pendingNewCount)} new</span>
          <span className="text-subtle">·</span>
          <span className="text-accent">Refresh</span>
        </button>
        <div className="h-3.5 w-px bg-accent/25" />
        <button
          type="button"
          onClick={resumeListing}
          title="Resume live list updates"
          className="inline-flex h-full items-center gap-1 px-2 text-muted transition-colors hover:bg-accent/15 hover:text-fg"
        >
          <Play size={10} fill="currentColor" />
          <span>Live</span>
        </button>
      </div>
    );
  }

  return (
    <div
      role="group"
      aria-label="List updates paused"
      className="inline-flex h-7 shrink-0 items-center overflow-hidden rounded-[7px] border border-line-strong bg-sunken text-[11.5px]"
    >
      <span className="inline-flex items-center gap-1.5 px-2 text-muted">
        <Pause size={10} className="shrink-0 text-subtle" />
        <span>List paused</span>
      </span>
      <div className="h-3.5 w-px bg-line" />
      <button
        type="button"
        onClick={resumeListing}
        title="Resume live list updates"
        className="inline-flex h-full items-center gap-1 px-2 font-medium text-accent transition-colors hover:bg-hover"
      >
        <span>Resume live</span>
      </button>
    </div>
  );
}

function UnifiedBrowserBar({ frozen, pendingNewCount }: { frozen: boolean; pendingNewCount: number }) {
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
    const t = setTimeout(() => setFilters({ text: draftText }), 180);
    return () => clearTimeout(t);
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

  return (
    <div className="flex min-h-[42px] shrink-0 flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-line px-3 py-1.5">
      <div className="mr-auto flex min-w-[110px] items-center gap-2">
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
            placeholder="Search files…"
            aria-label="Search files"
            className="min-w-0 flex-1 bg-transparent text-[12px] outline-none placeholder:text-subtle"
          />
        </label>

        <FilterSelect
          ariaLabel={deletedBasis ? "Deleted date" : "Modified date"}
          value={filters.dateRange}
          active={filters.dateRange !== "all"}
          onChange={(v) => setFilters({ dateRange: v as DateRangeFilter, dateBasis: v === "all" ? "modified" : filters.dateBasis })}
          options={deletedBasis ? DATE_OPTIONS.map((o) => (o.value === "all" ? o : { ...o, label: `Deleted · ${o.label.replace("Last", "last")}` })) : DATE_OPTIONS}
        />

        <FilterSelect
          ariaLabel="File size"
          value={filters.sizeRange}
          active={filters.sizeRange !== "all"}
          onChange={(v) => setFilters({ sizeRange: v as SizeFilter })}
          options={SIZE_OPTIONS}
        />

        <FilterSelect
          ariaLabel="File extension"
          value={filters.ext}
          active={filters.ext !== "all"}
          onChange={(v) => setFilters({ ext: v })}
          options={[
            { value: "all", label: "All formats" },
            ...exts.map((x) => ({ value: x.ext, label: `.${x.ext.toUpperCase()} (${x.count})` })),
            ...(filters.ext !== "all" && !exts.some((x) => x.ext === filters.ext)
              ? [{ value: filters.ext, label: `.${filters.ext.toUpperCase()}` }]
              : []),
          ]}
        />

        {!inDeletedView && (
          <Chip active={filters.deletedOnly} onClick={() => setFilters({ deletedOnly: !filters.deletedOnly })}>
            <Trash2 size={12} />
            Deleted
          </Chip>
        )}

        <Chip active={filters.hideOverwritten} onClick={() => setFilters({ hideOverwritten: !filters.hideOverwritten })} title="Hide overwritten files">
          <EyeOff size={12} />
          Hide dead
        </Chip>

        {filters.typeFilter !== "all" && (
          <Chip active onClick={() => setFilters({ typeFilter: "all" })} title="Show every file type">
            {TYPE_LABEL[filters.typeFilter]}
            <X size={11} className="-mr-0.5 text-subtle" />
          </Chip>
        )}

        <PresetsMenu />

        {active && (
          <Button size="sm" variant="ghost" icon={<FilterX size={13} />} onClick={clearAll}>
            Clear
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
          ? CARVED_TITLE[view.category]
          : "Raw carved"
        : view?.kind === "category"
          ? CATEGORY_TITLE[view.category]
          : VIEW_TITLE[view?.kind ?? "all"];
    return <h2 className="truncate text-[13.5px] font-semibold">{title}</h2>;
  }
  const { lost } = roots(entries, children);
  const crumbs = pathOf(entries, folderId);
  return (
    <nav aria-label="Folder path" className="flex min-w-0 items-center gap-0.5 text-[13px]">
      {crumbs.map((c, i) => {
        const last = i === crumbs.length - 1;
        const name = c.parentId === null ? (c.id === lost?.id ? "Lost folders" : "Root") : c.name;
        return (
          <span key={c.id} className="flex min-w-0 items-center gap-0.5">
            {i > 0 && <ChevronRight size={13} className="shrink-0 text-subtle" />}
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
    if (activePreset?.id === p.id) setFilters({ ...DEFAULT_FILTERS, hideSystemFiles: filters.hideSystemFiles });
    else applyPreset(p);
    setOpen(false);
  };

  const save = () => {
    const p = savePreset(name);
    if (!p) return;
    toast(`Saved “${p.name}”`, "success");
    setNaming(false);
    setName("");
  };

  const canSave = filtersActive({ ...filters, hideSystemFiles: false });

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        title="One-click filter presets"
        className={cx(
          "inline-flex h-7 max-w-[200px] items-center gap-1.5 rounded-[7px] border px-2 text-[12px] transition-colors",
          activePreset || filters.hideSystemFiles ? "border-accent/50 bg-accent-soft text-fg" : "border-line text-muted hover:border-line-strong hover:text-fg",
        )}
      >
        <SlidersHorizontal size={12} className="shrink-0" />
        <span className="truncate">{activePreset ? activePreset.name : "Presets"}</span>
        {filters.hideSystemFiles && !activePreset && <span className="size-1.5 shrink-0 rounded-full bg-accent" aria-label="System files hidden" />}
        <ChevronDown size={11} className="shrink-0 text-subtle" />
      </button>

      {open && (
        <div role="dialog" aria-label="Filter presets" className="anim-pop absolute top-[calc(100%+6px)] right-0 z-40 w-[290px] overflow-hidden rounded-[10px] border border-line-strong bg-raised shadow-pop">
          <div className="px-3 pt-2.5 pb-1 text-[11px] font-semibold tracking-[0.02em] text-subtle">Quick presets</div>
          <div className="flex flex-col px-1.5 pb-1.5">
            {BUILTIN_PRESETS.map((p) => (
              <PresetRow key={p.id} preset={p} active={activePreset?.id === p.id} onChoose={() => choose(p)} />
            ))}
          </div>

          {custom.length > 0 && (
            <>
              <div className="border-t border-line px-3 pt-2.5 pb-1 text-[11px] font-semibold tracking-[0.02em] text-subtle">Saved</div>
              <div className="scroll-quiet flex max-h-[160px] flex-col overflow-y-auto px-1.5 pb-1.5">
                {custom.map((p) => (
                  <PresetRow key={p.id} preset={p} active={activePreset?.id === p.id} onChoose={() => choose(p)} onDelete={() => deletePreset(p.id)} />
                ))}
              </div>
            </>
          )}

          <div className="border-t border-line px-3 py-2.5">
            <Switch
              checked={filters.hideSystemFiles}
              onChange={(v) => setFilters({ hideSystemFiles: v })}
              label="Hide system & cache files"
              description="Skips .DS_Store, Spotlight, Trash, Recycle Bin, caches and node_modules."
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
                  placeholder="Preset name"
                  aria-label="Preset name"
                  className="h-7 min-w-0 flex-1 rounded-[7px] border border-line bg-surface px-2 text-[12px] outline-none placeholder:text-subtle focus:border-accent"
                />
                <Button size="sm" variant="primary" type="submit" disabled={!name.trim()}>
                  Save
                </Button>
              </form>
            ) : (
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  disabled={!canSave}
                  onClick={() => setNaming(true)}
                  title={canSave ? "Save the current filters as a preset" : "Set some filters first"}
                  className="text-[12px] font-medium text-accent hover:underline disabled:text-subtle disabled:no-underline"
                >
                  Save current filters…
                </button>
                {activePreset && (
                  <button type="button" onClick={() => choose(activePreset)} className="text-[12px] text-muted hover:text-fg">
                    Clear preset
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

function PresetRow({ preset, active, onChoose, onDelete }: { preset: FilterPreset; active: boolean; onChoose: () => void; onDelete?: () => void }) {
  return (
    <div className={cx("group flex items-center rounded-[7px] transition-colors", active ? "bg-accent-soft" : "hover:bg-hover")}>
      <button type="button" aria-pressed={active} onClick={onChoose} className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-left">
        <span className={cx("flex size-3.5 shrink-0 items-center justify-center", active ? "text-accent" : "text-transparent")}>
          <Check size={12} strokeWidth={2.5} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[12.5px] text-fg">{preset.name}</span>
          {preset.description && <span className="block truncate text-[11px] text-subtle">{preset.description}</span>}
        </span>
      </button>
      {onDelete && (
        <button
          type="button"
          aria-label={`Delete preset ${preset.name}`}
          title="Delete preset"
          onClick={onDelete}
          className="mr-1 rounded p-1 text-subtle opacity-0 transition-opacity group-hover:opacity-100 hover:bg-hover hover:text-fg focus-visible:opacity-100"
        >
          <X size={12} />
        </button>
      )}
    </div>
  );
}

/* ------------------------------- duplicates ------------------------------ */

function DuplicateBanner() {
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
        <span className="shrink-0">Looking for identical files…</span>
        <ProgressBar value={frac} className="max-w-[220px] flex-1" />
        {progress && progress.total > 0 && (
          <span className="tnum shrink-0 font-mono text-[11px] text-subtle">
            {formatCount(progress.done)} / {formatCount(progress.total)}
          </span>
        )}
        <Button size="sm" variant="ghost" className="ml-auto" onClick={cancel}>
          Cancel
        </Button>
      </div>
    );
  }

  const copies = dup.extraCount;
  return (
    <div className="flex h-9 shrink-0 items-center gap-2.5 border-b border-line bg-canvas/60 px-3 text-[12px] text-muted">
      <Copy size={13} className={fold ? "text-accent" : "text-subtle"} />
      <span className="min-w-0 truncate">
        <span className="tnum font-medium text-fg">
          {formatCount(copies)} duplicate {copies === 1 ? "copy" : "copies"}
        </span>{" "}
        <span className="tnum font-mono text-[11px]">({formatBytes(dup.redundantBytes)})</span> {fold ? "folded — best copy shown" : `found in ${formatCount(groups.length)} ${groups.length === 1 ? "group" : "groups"}`}
      </span>
      <div className="ml-auto flex shrink-0 items-center gap-1">
        {!fold && (
          <Button size="sm" variant="ghost" onClick={() => void runScan()} title="Scan again">
            Rescan
          </Button>
        )}
        <Button size="sm" variant={fold ? "ghost" : "secondary"} onClick={() => setFold(!fold)}>
          {fold ? "Show all" : "Fold duplicates"}
        </Button>
      </div>
    </div>
  );
}

function CopiesPill({ count }: { count: number }) {
  return (
    <span
      title={`${count} identical copies found — best copy shown`}
      className="tnum inline-flex h-[17px] shrink-0 items-center rounded-full bg-hover px-1.5 font-mono text-[10.5px] font-medium text-muted"
    >
      ×{count}
    </span>
  );
}

function RecoveredBadge({ compact }: { compact?: boolean }) {
  return (
    <span
      title="Already recovered"
      aria-label="Recovered"
      className={cx(
        "inline-flex h-[17px] shrink-0 items-center gap-0.5 rounded-full bg-intact-soft text-[10.5px] font-medium text-intact",
        compact ? "w-[17px] justify-center" : "px-1.5",
      )}
    >
      <Check size={10} strokeWidth={3} />
      {!compact && <span className="hidden @[640px]:inline">Recovered</span>}
    </span>
  );
}

/* ------------------------------ interactions ----------------------------- */

function useRowInteractions(items: FsEntry[]) {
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
        const a = items.findIndex((x) => x.id === anchor.current);
        const b = items.findIndex((x) => x.id === e.id);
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
    [items, toggleSelect, filesOf, focus, selection],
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
      const idx = items.findIndex((x) => x.id === focusedId);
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
    [items, focusedId, focus, filesOf, toggleSelect, selection, onOpen],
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

function ListView({ listing }: { listing: ListingResult }) {
  const { items } = listing;
  const sort = useApp((s) => s.sort);
  const setSort = useApp((s) => s.setSort);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const entries = useApp((s) => s.entries);
  const recoveredIds = useApp((s) => s.recoveredIds);
  const fold = useApp((s) => s.foldDuplicates);
  const dup = useDuplicateIndex();
  const copiesOf = fold ? dup.copies : null;
  const scrollRef = useRef<HTMLDivElement>(null);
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
    if (el && !isProgrammatic(el.scrollTop) && el.scrollTop > AUTO_FREEZE_SCROLL_PX) {
      autoFreezeListing();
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
      } else if (prev.items !== items && el.scrollTop > 0) {
        const anchor = captureScrollAnchor(prev.items, el.scrollTop, {
          canvasH: prev.canvasH,
          virtualH: prev.virtualH,
          clientHeight: el.clientHeight,
          rowStep: ROW_H,
          cols: 1,
        });
        const nextTop = resolveAnchorScrollTop(anchor, items, {
          canvasH,
          virtualH,
          clientHeight: el.clientHeight,
          rowStep: ROW_H,
          cols: 1,
        });
        if (nextTop !== null) setScrollTop(el, nextTop);
      }
    }
    committedRef.current = { query, items, canvasH, virtualH };
    measure();
  }, [viewKey, folderId, filters, sort.key, sort.dir, items, canvasH, virtualH, setScrollTop, measure]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  // Only scroll `focusedId` into view when `focusedId` itself changes (not when `canvasH`/`virtualH` grow).
  const focusMetricsRef = useRef({ items, canvasH, virtualH });
  focusMetricsRef.current = { items, canvasH, virtualH };
  useEffect(() => {
    const el = scrollRef.current;
    if (!el || !focusedId) return;
    const { items: curItems, canvasH: cH, virtualH: vH } = focusMetricsRef.current;
    const idx = curItems.findIndex((x) => x.id === focusedId);
    if (idx < 0) return;
    const curVTop = scrollTopToVirtualTop(el.scrollTop, cH, vH, el.clientHeight);
    const top = idx * ROW_H;
    if (top < curVTop) setScrollTop(el, virtualTopToScrollTop(top, cH, vH, el.clientHeight));
    else if (top + ROW_H > curVTop + el.clientHeight) {
      setScrollTop(el, virtualTopToScrollTop(top + ROW_H - el.clientHeight, cH, vH, el.clientHeight));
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
      <div className={cx("grid h-8 shrink-0 items-center border-b border-line pr-3 pl-2", COLS)} role="row">
        <div className="flex justify-center">
          <Checkbox
            label="Select all in this list"
            checked={allSelected}
            indeterminate={someSelected}
            onChange={(v) => toggleSelect(items.flatMap(filesOf), v)}
          />
        </div>
        {header("name", "Name")}
        {header("health", "Status")}
        {header("size", "Size", "right")}
        <div className="hidden h-full @[580px]:block">{header("modified", "Modified")}</div>
        <div className="hidden h-full @[840px]:block">{header("source", "Source")}</div>
      </div>
      <div
        ref={scrollRef}
        onScroll={onScroll}
        tabIndex={0}
        role="grid"
        aria-label="Files"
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
                  "absolute inset-x-0 grid items-center pr-3 pl-2 text-[13px]",
                  COLS,
                  focused ? "bg-accent-soft" : sel > 0 && sel === total ? "bg-selection" : idx % 2 === 1 ? "bg-hover/35" : "",
                  !focused && "hover:bg-hover",
                )}
                style={{ top: idx * ROW_H + range.offset, height: ROW_H }}
              >
                <div className="flex justify-center">
                  <Checkbox label={`Select ${e.name}`} checked={total > 0 && sel === total} indeterminate={sel > 0 && sel < total} disabled={total === 0} onChange={(v) => toggleSelect(filesOf(e), v)} />
                </div>
                <div className="flex min-w-0 items-center gap-2 px-2">
                  <EntryIcon entry={e} size={15} />
                  <span className={cx("max-w-full flex-none truncate", isFolder && "font-medium", showPath && "max-w-[65%]")} title={e.name}>
                    {e.name}
                  </span>
                  {e.deleted && <Trash2 size={11} className="shrink-0 text-subtle" aria-label="Deleted" />}
                  {copiesOf?.has(e.id) && <CopiesPill count={copiesOf.get(e.id)!} />}
                  {!isFolder && recoveredIds.has(e.id) && <RecoveredBadge />}
                  {showPath && <span className="hidden min-w-0 flex-1 truncate font-mono text-[11px] text-subtle @[520px]:inline">{displayPath(entries, e)}</span>}
                </div>
                <div className="px-2">{isFolder ? <span className="font-mono text-[11.5px] text-subtle">{formatCount(total)} files</span> : <HealthBadge health={e.health} contentStatus={e.contentStatus} />}</div>
                <div className="tnum px-2 text-right font-mono text-[12px] text-muted">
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

function GridView({ listing }: { listing: ListingResult }) {
  const { items } = listing;
  const session = useApp((s) => s.session)!;
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const autoFreezeListing = useApp((s) => s.autoFreezeListing);
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items);
  const { totals, bytes: folderBytes, selected } = useFolderSelection();
  const recoveredIds = useApp((s) => s.recoveredIds);
  const fold = useApp((s) => s.foldDuplicates);
  const dup = useDuplicateIndex();
  const copiesOf = fold ? dup.copies : null;
  const ref = useRef<HTMLDivElement>(null);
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
    if (el && !isProgrammatic(el.scrollTop) && el.scrollTop > AUTO_FREEZE_SCROLL_PX) {
      autoFreezeListing();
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
      } else if (prev.items !== items && el.scrollTop > 0) {
        const anchor = captureScrollAnchor(prev.items, el.scrollTop, {
          canvasH: prev.canvasH,
          virtualH: prev.virtualH,
          clientHeight: el.clientHeight,
          rowStep: prev.rowStep,
          cols: prev.cols,
        });
        const nextTop = resolveAnchorScrollTop(anchor, items, {
          canvasH: nextM.canvasH,
          virtualH: nextM.virtualH,
          clientHeight: el.clientHeight,
          rowStep: nextM.rowStep,
          cols: nextM.cols,
        });
        if (nextTop !== null) setScrollTop(el, nextTop);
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
  }, [viewKey, folderId, filters, sort.key, sort.dir, items, setScrollTop, measure]);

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
      aria-label="Files"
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
                      <div className={cx("absolute top-1.5 left-1.5 transition-opacity", checked || sel > 0 ? "opacity-100" : "opacity-0 group-hover:opacity-100")}>
                        <Checkbox label={`Select ${e.name}`} checked={checked} indeterminate={sel > 0 && sel < total} onChange={(v) => toggleSelect(filesOf(e), v)} className="shadow-sm" />
                      </div>
                      {!isFolder && (
                        <div className="absolute top-1.5 right-1.5 rounded-full bg-black/45 p-[3px] backdrop-blur-sm">
                          <HealthBadge health={e.health} contentStatus={e.contentStatus} compact />
                        </div>
                      )}
                      {!isFolder && (recoveredIds.has(e.id) || copiesOf?.has(e.id)) && (
                        <div className="absolute bottom-1.5 left-1.5 flex items-center gap-1">
                          {recoveredIds.has(e.id) && <RecoveredBadge compact />}
                          {copiesOf?.has(e.id) && <CopiesPill count={copiesOf.get(e.id)!} />}
                        </div>
                      )}
                      {e.preview === "video" && e.durationSec !== undefined && (
                        <div className="absolute right-1.5 bottom-1.5 flex items-center gap-1 rounded-[4px] bg-black/65 px-1.5 py-0.5 font-mono text-[10.5px] text-white backdrop-blur-[2px]">
                          <Play size={9} fill="currentColor" />
                          {formatClock(e.durationSec)}
                        </div>
                      )}
                    </div>
                    <div className="border-t border-line px-2 py-1.5">
                      <div className="truncate text-[12px] font-medium" title={e.name}>
                        {e.name}
                      </div>
                      <div className="truncate font-mono text-[10.5px] text-subtle">
                        {isFolder
                          ? total > 0
                            ? `${formatCount(total)} files · ${formatBytes(folderBytes.get(e.id) ?? 0)}`
                            : "0 files"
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
  const session = useApp((s) => s.session)!;
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const view = useApp((s) => s.view);
  const startScan = useApp((s) => s.startScan);
  const scanning = session.state === "running";
  void listing;

  let title = "No files";
  let body: React.ReactNode = null;
  if (filtersActive(filters)) {
    title = "No matching files";
    body = (
      <Button size="sm" onClick={() => setFilters(DEFAULT_FILTERS)}>
        Clear filters
      </Button>
    );
  } else if (scanning) {
    title = "Scanning…";
  } else if (session.state === "failed") {
    title = "Scan stopped by an error";
    body = <p className="text-[12.5px] text-subtle">{session.error || "The drive couldn't be read."}</p>;
  } else if (session.state === "cancelled") {
    title = "Scan stopped before any files were found in this view";
  } else if (view?.kind === "carved" && session.mode === "quick") {
    title = "Raw carving requires a deep scan";
    body = (
      <Button
        size="sm"
        variant="primary"
        onClick={() => useApp.getState().requestSmartGuard(session.deviceId, () => void startScan(session.deviceId, session.partitionId, "deep"))}
      >
        Start deep scan
      </Button>
    );
  } else if (view?.kind === "lost") {
    title = "No lost folders";
  } else if (view?.kind === "checkpoints") {
    title = "No older checkpoints found";
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
      <div className="text-[13.5px] font-medium text-muted">{title}</div>
      {body && <div className="max-w-[44ch]">{body}</div>}
    </div>
  );
}

function StatusBar({ listing }: { listing: ListingResult }) {
  const sel = useSelectionSummary();
  const clear = useApp((s) => s.clearSelection);
  const folders = listing.items.length - listing.fileCount;
  return (
    <div className="flex h-8 shrink-0 items-center gap-3 border-t border-line bg-canvas/60 px-3 text-[12px] text-muted">
      <span className="tnum">
        {formatCount(listing.fileCount)} {listing.fileCount === 1 ? "file" : "files"}
        {folders > 0 && ` · ${formatCount(folders)} ${folders === 1 ? "folder" : "folders"}`}
      </span>
      {sel.count > 0 && (
        <>
          <div className="h-3.5 w-px bg-line-strong" />
          <span className="tnum font-medium text-fg">
            {formatCount(sel.count)} selected <span className="font-mono font-normal text-muted">({formatBytes(sel.bytes)})</span>
          </span>
          {sel.overwritten > 0 && <span className="text-overwritten">{formatCount(sel.overwritten)} overwritten</span>}
          <Button size="sm" variant="ghost" onClick={clear} className="ml-auto">
            Clear selection
          </Button>
        </>
      )}
    </div>
  );
}
