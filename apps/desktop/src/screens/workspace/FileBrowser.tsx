import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import { ArrowDown, ArrowUp, ChevronRight, FilterX, LayoutGrid, List, Play, Search, Trash2 } from "lucide-react";
import type { EntrySource, FileCategory, FsEntry, RecoveryHealth } from "@/api/bridge";
import { Button, Checkbox, HealthBadge, Segmented, cx } from "@/components/ui";
import { EntryIcon, Thumb } from "@/components/common";
import { formatBytes, formatClock, formatCount, formatDate } from "@/lib/format";
import { modKey } from "@/lib/platform";
import { descendantFiles, displayPath, filtersActive, pathOf, roots, useFolderSelection, useListing, useSelectionSummary, type ListingResult } from "@/state/derived";
import { useApp, type SortKey } from "@/state/store";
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
      return `Carved, ${s.confidence} confidence`;
  }
}

const VIEW_TITLE: Record<string, string> = {
  all: "All found",
  deleted: "Deleted files",
  checkpoints: "From checkpoints & snapshots",
  lost: "Lost folders",
};
const CARVED_TITLE: Record<string, string> = { photo: "Carved photos", video: "Carved videos", document: "Carved documents", archive: "Carved archives", audio: "Carved audio" };

export function FileBrowser() {
  const listing = useListing();
  const layout = useApp((s) => s.layout);
  const setLayout = useApp((s) => s.setLayout);
  const view = useApp((s) => s.view);
  const session = useApp((s) => s.session)!;
  const showCheckpointBar = session.checkpoints.length > 0 && (view?.kind === "checkpoints" || session.activeCheckpoint !== null);

  return (
    <section className="@container flex min-w-0 flex-1 flex-col bg-surface" aria-label="Found files">
      <div className="flex h-11 shrink-0 items-center gap-3 border-b border-line px-3">
        <Breadcrumb />
        <div className="ml-auto flex items-center gap-2">
          <Segmented
            label="Layout"
            size="sm"
            value={layout}
            onChange={setLayout}
            options={[
              { value: "list", label: <List size={14} />, title: "List" },
              { value: "grid", label: <LayoutGrid size={14} />, title: "Thumbnails" },
            ]}
          />
        </div>
      </div>
      <FilterBar />
      {showCheckpointBar && <CheckpointBar />}
      {listing.items.length === 0 ? <EmptyState listing={listing} /> : layout === "list" ? <ListView listing={listing} /> : <GridView listing={listing} />}
      <StatusBar listing={listing} />
    </section>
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
    const title = view?.kind === "carved" ? (view.category ? CARVED_TITLE[view.category] : "Raw carved files") : VIEW_TITLE[view?.kind ?? "all"];
    return <h2 className="truncate text-[13.5px] font-semibold">{title}</h2>;
  }
  const { lost } = roots(entries, children);
  const crumbs = pathOf(entries, folderId);
  return (
    <nav aria-label="Folder path" className="flex min-w-0 items-center gap-0.5 text-[13px]">
      {crumbs.map((c, i) => {
        const last = i === crumbs.length - 1;
        const name = c.parentId === null ? (c.id === lost?.id ? "Lost folders" : "Volume root") : c.name;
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

const HEALTH_FILTERS: RecoveryHealth[] = ["intact", "partial", "overwritten"];
const CATEGORY_OPTIONS: Array<{ value: FileCategory | "all"; label: string }> = [
  { value: "all", label: "All types" },
  { value: "photo", label: "Photos" },
  { value: "video", label: "Videos" },
  { value: "document", label: "Documents" },
  { value: "audio", label: "Audio" },
  { value: "archive", label: "Archives" },
  { value: "code", label: "Code" },
  { value: "database", label: "Databases" },
  { value: "other", label: "Other" },
];

function FilterBar() {
  const filters = useApp((s) => s.filters);
  const setFilters = useApp((s) => s.setFilters);
  const active = filtersActive(filters);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (modKey(e) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-2">
      <label className="flex h-7 w-[200px] items-center gap-1.5 rounded-[7px] border border-line bg-sunken px-2 focus-within:border-accent">
        <Search size={13} className="text-subtle" />
        <input
          ref={inputRef}
          value={filters.text}
          onChange={(e) => setFilters({ text: e.target.value })}
          onKeyDown={(e) => e.key === "Escape" && (setFilters({ text: "" }), e.currentTarget.blur())}
          placeholder="Filter by name"
          aria-label="Filter by name"
          className="min-w-0 flex-1 bg-transparent text-[12.5px] outline-none placeholder:text-subtle"
        />
      </label>
      <Chip active={filters.deletedOnly} onClick={() => setFilters({ deletedOnly: !filters.deletedOnly })}>
        <Trash2 size={12} />
        Deleted only
      </Chip>
      <div className="mx-0.5 h-4 w-px bg-line-strong" />
      {HEALTH_FILTERS.map((h) => {
        const on = filters.health.includes(h);
        return (
          <Chip key={h} active={on} onClick={() => setFilters({ health: on ? filters.health.filter((x) => x !== h) : [...filters.health, h] })}>
            <HealthBadge health={h} compact />
            {h === "intact" ? "Intact" : h === "partial" ? "Partial" : "Overwritten"}
          </Chip>
        );
      })}
      <div className="mx-0.5 h-4 w-px bg-line-strong" />
      <select
        value={filters.category}
        onChange={(e) => setFilters({ category: e.target.value as FileCategory | "all" })}
        aria-label="File type"
        className={cx("h-7 rounded-[7px] border bg-sunken px-2 text-[12.5px] outline-none focus:border-accent", filters.category !== "all" ? "border-accent/50 text-fg" : "border-line text-muted")}
      >
        {CATEGORY_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      {active && (
        <Button size="sm" variant="ghost" icon={<FilterX size={13} />} onClick={() => setFilters({ deletedOnly: false, health: [], category: "all", text: "" })}>
          Clear
        </Button>
      )}
    </div>
  );
}

function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cx(
        "inline-flex h-7 items-center gap-1.5 rounded-[7px] border px-2.5 text-[12.5px] transition-colors",
        active ? "border-accent/50 bg-accent-soft text-fg" : "border-line text-muted hover:border-line-strong hover:text-fg",
      )}
    >
      {children}
    </button>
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
  const anchor = useRef<string | null>(null);

  const filesOf = useCallback((e: FsEntry) => (e.kind === "folder" ? descendantFiles(children, entries, e.id) : [e.id]), [children, entries]);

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

  const onOpen = useCallback((e: FsEntry) => e.kind === "folder" && openFolder(e.id), [openFolder]);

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

const ROW_H = 30;
// Narrow panes drop the Modified and Found via columns (container query on the browser section).
const COLS = "grid-cols-[28px_minmax(0,1fr)_112px_80px] @[760px]:grid-cols-[28px_minmax(180px,1fr)_118px_86px_112px_150px]";

function ListView({ listing }: { listing: ListingResult }) {
  const { items } = listing;
  const sort = useApp((s) => s.sort);
  const setSort = useApp((s) => s.setSort);
  const session = useApp((s) => s.session)!;
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items);
  const { totals, selected } = useFolderSelection();
  const entries = useApp((s) => s.entries);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [range, setRange] = useState({ start: 0, end: 60 });

  const measure = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const start = Math.max(0, Math.floor(el.scrollTop / ROW_H) - 10);
    const end = Math.min(items.length, Math.ceil((el.scrollTop + el.clientHeight) / ROW_H) + 10);
    setRange((r) => (r.start === start && r.end === end ? r : { start, end }));
  }, [items.length]);

  useLayoutEffect(measure, [measure]);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  // Keep the focused row in view during keyboard navigation.
  useEffect(() => {
    const el = scrollRef.current;
    const idx = items.findIndex((x) => x.id === focusedId);
    if (!el || idx < 0) return;
    const top = idx * ROW_H;
    if (top < el.scrollTop) el.scrollTop = top;
    else if (top + ROW_H > el.scrollTop + el.clientHeight) el.scrollTop = top + ROW_H - el.clientHeight;
  }, [focusedId, items]);

  const allIds = useMemo(() => items.flatMap(filesOf), [items, filesOf]);
  const allSelected = allIds.length > 0 && allIds.every((id) => selection.has(id));
  const someSelected = !allSelected && allIds.some((id) => selection.has(id));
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
          <Checkbox label="Select all in this list" checked={allSelected} indeterminate={someSelected} onChange={(v) => toggleSelect(allIds, v)} />
        </div>
        {header("name", "Name")}
        {header("health", "Status")}
        {header("size", "Size", "right")}
        <div className="hidden h-full @[760px]:block">{header("modified", "Modified")}</div>
        <div className="hidden h-full @[760px]:block">{header("source", "Found via")}</div>
      </div>
      <div
        ref={scrollRef}
        onScroll={measure}
        tabIndex={0}
        role="grid"
        aria-label="Files"
        aria-rowcount={items.length}
        onKeyDown={(e) => onKeyDown(e)}
        className="scroll-quiet min-h-0 flex-1 overflow-y-auto outline-none focus-visible:outline-none"
      >
        <div style={{ height: items.length * ROW_H, position: "relative" }}>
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
                  focused ? "bg-accent-soft" : sel > 0 && sel === total ? "bg-selection" : idx % 2 === 1 ? "bg-hover/40" : "",
                  !focused && "hover:bg-hover",
                )}
                style={{ top: idx * ROW_H, height: ROW_H }}
              >
                <div className="flex justify-center">
                  <Checkbox label={`Select ${e.name}`} checked={total > 0 && sel === total} indeterminate={sel > 0 && sel < total} disabled={total === 0} onChange={(v) => toggleSelect(filesOf(e), v)} />
                </div>
                <div className="flex min-w-0 items-center gap-2 px-2">
                  <EntryIcon entry={e} size={15} />
                  <span className={cx("max-w-full flex-none truncate", isFolder && "font-medium", showPath && "max-w-[70%]")} title={e.name}>
                    {e.name}
                  </span>
                  {e.deleted && <Trash2 size={11} className="shrink-0 text-subtle" aria-label="Deleted" />}
                  {showPath && <span className="hidden min-w-0 flex-1 truncate font-mono text-[11px] text-subtle @[560px]:inline">{displayPath(entries, e)}</span>}
                </div>
                <div className="px-2">{isFolder ? <span className="font-mono text-[11.5px] text-subtle">{formatCount(total)} files</span> : <HealthBadge health={e.health} />}</div>
                <div className="tnum px-2 text-right font-mono text-[12px] text-muted">{isFolder ? "" : formatBytes(e.size)}</div>
                <div className="tnum hidden truncate px-2 text-[12.5px] text-muted @[760px]:block">{formatDate(e.modified)}</div>
                <div className="hidden truncate px-2 text-[12.5px] text-muted @[760px]:block">{sourceLabel(e.source)}</div>
              </div>
            );
          })}
        </div>
      </div>
      {session.state === "running" && <div className="h-px shrink-0 bg-active/40" />}
    </div>
  );
}

/* -------------------------------- grid view ------------------------------ */

function GridView({ listing }: { listing: ListingResult }) {
  const { items } = listing;
  const session = useApp((s) => s.session)!;
  const { focusedId, onClick, onOpen, onKeyDown, filesOf, selection, toggleSelect } = useRowInteractions(items);
  const { totals, selected } = useFolderSelection();
  const ref = useRef<HTMLDivElement>(null);
  const [cols, setCols] = useState(4);
  const [limit, setLimit] = useState(120);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setCols(Math.max(1, Math.floor((el.clientWidth - 24 + 12) / (148 + 12)))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => setLimit(120), [items]);

  return (
    <div
      ref={ref}
      tabIndex={0}
      onKeyDown={(e) => onKeyDown(e, cols)}
      onScroll={(e) => {
        const el = e.currentTarget;
        if (el.scrollTop + el.clientHeight > el.scrollHeight - 400 && limit < items.length) setLimit((l) => l + 120);
      }}
      className="scroll-quiet min-h-0 flex-1 overflow-y-auto p-3 outline-none"
      role="grid"
      aria-label="Files"
    >
      <div className="grid gap-3" style={{ gridTemplateColumns: `repeat(auto-fill, minmax(148px, 1fr))` }}>
        {items.slice(0, limit).map((e) => {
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
                    <HealthBadge health={e.health} compact />
                  </div>
                )}
                {e.preview === "video" && e.durationSec !== undefined && (
                  <div className="absolute right-1.5 bottom-1.5 flex items-center gap-1 rounded-[4px] bg-black/60 px-1.5 py-0.5 font-mono text-[10.5px] text-white">
                    <Play size={9} fill="currentColor" />
                    {formatClock(e.durationSec)}
                  </div>
                )}
              </div>
              <div className="border-t border-line px-2 py-1.5">
                <div className="truncate text-[12px] font-medium" title={e.name}>
                  {e.name}
                </div>
                <div className="truncate font-mono text-[10.5px] text-subtle">{isFolder ? `${formatCount(total)} files` : formatBytes(e.size)}</div>
              </div>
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

  let title = "Nothing here";
  let body: React.ReactNode = null;
  if (filtersActive(filters)) {
    title = "No files match these filters";
    body = (
      <Button size="sm" onClick={() => setFilters({ deletedOnly: false, health: [], category: "all", text: "" })}>
        Clear filters
      </Button>
    );
  } else if (scanning) {
    title = "Searching…";
    body = <p className="text-[12.5px] text-muted">Files appear here as soon as they're found. You can preview and select them while the scan runs.</p>;
  } else if (view?.kind === "carved" && session.mode === "quick") {
    title = "Raw carving runs only in a deep scan";
    body = (
      <Button size="sm" variant="primary" onClick={() => void startScan(session.deviceId, session.partitionId, "deep")}>
        Start a deep scan
      </Button>
    );
  } else if (view?.kind === "lost") {
    title = "No lost folders";
    body = <p className="text-[12.5px] text-muted">Every deleted file the scan found still has its original folder.</p>;
  } else if (view?.kind === "checkpoints") {
    title = "No files from older checkpoints";
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
      <div className="text-[14px] font-medium">{title}</div>
      <div className="max-w-[44ch]">{body}</div>
    </div>
  );
}

function StatusBar({ listing }: { listing: ListingResult }) {
  const sel = useSelectionSummary();
  const clear = useApp((s) => s.clearSelection);
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const folders = listing.items.length - listing.fileCount;
  return (
    <div className="flex h-10 shrink-0 items-center gap-3 border-t border-line bg-canvas/60 px-3 text-[12px] text-muted">
      <span className="tnum">
        {formatCount(listing.fileCount)} {listing.fileCount === 1 ? "file" : "files"}
        {folders > 0 && `, ${formatCount(folders)} ${folders === 1 ? "folder" : "folders"}`}
      </span>
      {sel.count > 0 && (
        <>
          <div className="h-4 w-px bg-line-strong" />
          <span className="tnum font-medium text-fg">
            {formatCount(sel.count)} selected <span className="font-mono font-normal text-muted">({formatBytes(sel.bytes)})</span>
          </span>
          {sel.overwritten > 0 && <span className="text-overwritten">{formatCount(sel.overwritten)} overwritten</span>}
          <Button size="sm" variant="ghost" onClick={clear}>
            Clear selection
          </Button>
          <Button size="sm" variant="primary" className="ml-auto" onClick={() => setRecoveryOpen(true)}>
            Recover {formatCount(sel.count)} {sel.count === 1 ? "file" : "files"}
          </Button>
        </>
      )}
    </div>
  );
}
