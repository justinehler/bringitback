/**
 * The center browser of scans too large to hold in the webview: rows come from the session
 * database a page at a time (`ViewportPager`, a bounded LRU of 200-row pages), and Select All,
 * folder and Shift-click selections are gathered by `queryViewportIds`.
 */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { ArrowDown, ArrowUp } from "lucide-react";
import { bridge, type FsEntry, type ViewportRequest } from "@/api/bridge";
import { Checkbox, cx } from "@/components/ui";
import { modKey } from "@/lib/platform";
import { MAX_SCROLL_H, scrollTopToVirtualTop, virtualTopToScrollTop } from "@/lib/scrollAnchor";
import { displayPath, useEffectiveDuplicateIndex, useFolderSelection, type TimelineData } from "@/state/derived";
import { pagedRequestOf, useApp, type SortKey } from "@/state/store";
import { fileMetaOf, isRequestNarrowed, loadFilteredFolderTotals, loadTimeline, PAGE_ROWS, requestKey, ViewportPager } from "@/state/viewport";
import { COLS, GRID_GAP, GridTile, ListRow, PendingRow, PendingTile, ROW_H, computeGridMetrics, useProgrammaticScrollGuard } from "./BrowserRows";

export interface PagedListing {
  /** The database query of the listing (null: empty by definition). */
  req: ViewportRequest | null;
  /** Identifies the listing (Select All remembers it). */
  key: string;
  /** Changes when the user asks for another listing (scrolls back to the top). */
  scrollKey: string;
  pager: ViewportPager;
  /** Bumped whenever rows arrive. */
  version: number;
  /** Rows in total; null until the first page arrives. */
  total: number | null;
  folderCount: number;
  fileCount: number;
  mode: "folder" | "view";
}

const NO_ROWS = async () => ({ total: 0, folderTotal: 0, entries: [] as FsEntry[] });

interface Shown {
  sessionId: string | null;
  req: ViewportRequest | null;
  key: string;
  pager: ViewportPager;
}

/**
 * The current listing, fetched page by page from the session database. A new query keeps the
 * previous rows on screen until its first page arrives, so sorting or filtering never flashes.
 */
export function usePagedListing(): PagedListing {
  const sessionId = useApp((s) => s.session?.id ?? null);
  const pagedSeq = useApp((s) => s.pagedSeq);
  const view = useApp((s) => s.view);
  const folderId = useApp((s) => s.folderId);
  const filters = useApp((s) => s.filters);
  const sort = useApp((s) => s.sort);
  const foldDuplicates = useApp((s) => s.foldDuplicates);
  const duplicateGroups = useApp((s) => s.duplicateGroups);
  const foldPerceptualDuplicates = useApp((s) => s.foldPerceptualDuplicates);
  const perceptualGroups = useApp((s) => s.perceptualGroups);
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const handleActionError = useApp((s) => s.handleActionError);
  const req = useMemo(
    () =>
      pagedRequestOf({
        view,
        folderId,
        filters,
        sort,
        foldDuplicates,
        duplicateGroups,
        foldPerceptualDuplicates,
        perceptualGroups,
        entries,
        children,
      }),
    [view, folderId, filters, sort, foldDuplicates, duplicateGroups, foldPerceptualDuplicates, perceptualGroups, entries, children],
  );
  const key = requestKey(req);
  const [version, setVersion] = useState(0);
  // A new pager per listing (and per reload): answers meant for an older one are dropped.
  const fresh = useMemo<Shown>(() => {
    const fetch =
      sessionId && req
        ? (offset: number, limit: number, skipCount?: boolean) =>
            bridge().queryViewport(sessionId, { ...req, offset, limit, skipCount })
        : NO_ROWS;
    return { sessionId, req, key, pager: new ViewportPager(fetch, () => setVersion((v) => v + 1)) };
    // `key` stands for `req`.
  }, [sessionId, key, pagedSeq]);
  const [shown, setShown] = useState<Shown>(fresh);
  useEffect(() => {
    let live = true;
    void fresh.pager.ensure(0, PAGE_ROWS).then(() => {
      if (live) setShown(fresh);
    });
    return () => {
      live = false;
    };
  }, [fresh]);
  const cur = shown.sessionId === sessionId ? shown : fresh;
  const error = cur.pager.error;
  useEffect(() => {
    if (error) handleActionError(error);
  }, [error, handleActionError]);
  const total = cur.pager.total;
  return {
    req: cur.req,
    key: cur.key,
    scrollKey: `${cur.sessionId}|${requestKey(cur.req ? { ...cur.req, foldDuplicates: false, excludeIds: undefined } : null)}`,
    pager: cur.pager,
    version,
    total,
    folderCount: cur.pager.folderTotal,
    fileCount: Math.max(0, (total ?? 0) - cur.pager.folderTotal),
    mode: cur.req?.scope.kind === "folder" ? "folder" : "view",
  };
}

/** The timeline histogram of the listing (its own range left out), from the database. */
export function usePagedTimeline(req: ViewportRequest | null, enabled: boolean): TimelineData | null {
  const sessionId = useApp((s) => s.session?.id ?? null);
  const pagedSeq = useApp((s) => s.pagedSeq);
  const filters = useApp((s) => s.filters);
  const [data, setData] = useState<{ key: string; data: TimelineData } | null>(null);
  // The histogram ignores the timeline's own range, so dragging across it never refetches.
  const base = req ? { ...req, dateFrom: null, dateTo: null } : null;
  const key = `${sessionId}|${pagedSeq}|${filters.dateBasis}|${filters.dateRange}|${requestKey(base)}`;
  useEffect(() => {
    if (!enabled || !sessionId || !base) return;
    let live = true;
    void loadTimeline(bridge(), sessionId, base, filters)
      .then((d) => {
        if (live) setData({ key, data: d });
      })
      .catch((err: unknown) => {
        if (live) useApp.getState().handleActionError(err);
      });
    return () => {
      live = false;
    };
    // `key` covers `base`, `filters.dateBasis` and `filters.dateRange`.
  }, [enabled, key]);
  if (!enabled) return null;
  if (!base) return { unit: "month", buckets: [], undated: 0, dated: 0 };
  return data?.key === key ? data.data : null;
}

/* ------------------------------ interactions ----------------------------- */

/** Per-folder matching file counts when a paged folder listing is narrowed by filters or folding. */
function useFilteredFolderTotals(pl: PagedListing): { narrowed: boolean; filteredTotals: Map<string, number> | null } {
  const sessionId = useApp((s) => s.session?.id ?? null);
  const pagedSeq = useApp((s) => s.pagedSeq);
  const entries = useApp((s) => s.entries);
  const narrowed = pl.mode === "folder" && isRequestNarrowed(pl.req);
  const needed = Boolean(sessionId && pl.req && narrowed && pl.folderCount > 0);
  const queryKey = `${sessionId}|${pagedSeq}|${pl.key}`;
  const [state, setState] = useState<{ key: string; totals: Map<string, number> } | null>(null);

  useEffect(() => {
    if (!needed || !sessionId || !pl.req) return;
    let live = true;
    const req = pl.req;
    const parentOf = (id: string) => entries.get(id)?.parentId;
    void loadFilteredFolderTotals(bridge(), sessionId, req, parentOf)
      .then((totals) => {
        if (live) setState({ key: queryKey, totals });
      })
      .catch(() => {
        /* fallback handles indeterminate toggle even if counts fail to load */
      });
    return () => {
      live = false;
    };
  }, [needed, sessionId, queryKey, entries]);

  return { narrowed, filteredTotals: needed && state?.key === queryKey ? state.totals : null };
}

function usePagedInteractions(pl: PagedListing, scrollToIndex: (idx: number) => void) {
  const focusedId = useApp((s) => s.focusedId);
  const focus = useApp((s) => s.focus);
  const openFolder = useApp((s) => s.openFolder);
  const selection = useApp((s) => s.selection);
  const selectFiles = useApp((s) => s.selectFiles);
  const selectFolders = useApp((s) => s.selectFolders);
  const selectListing = useApp((s) => s.selectListing);
  const selectListingRange = useApp((s) => s.selectListingRange);
  const { totals, selected } = useFolderSelection();
  const { narrowed, filteredTotals } = useFilteredFolderTotals(pl);
  const anchor = useRef<number | null>(null);
  const focusIdx = useRef<number>(-1);
  const { req, pager } = pl;

  useEffect(() => {
    anchor.current = null;
    focusIdx.current = -1;
  }, [pl.key]);

  const selectableTotalOf = useCallback(
    (e: FsEntry): number | undefined => {
      if (e.kind !== "folder" || !narrowed) return undefined;
      if (filteredTotals) return filteredTotals.get(e.id) ?? 0;
      const sel = selected.get(e.id) ?? 0;
      // While filtered totals load, any selected folder toggles cleanly off instead of sticking indeterminate.
      return sel > 0 ? sel : undefined;
    },
    [narrowed, filteredTotals, selected],
  );

  const isChecked = useCallback(
    (e: FsEntry) => {
      if (e.kind === "file") return selection.has(e.id);
      const total = selectableTotalOf(e) ?? totals.get(e.id) ?? 0;
      return total > 0 && (selected.get(e.id) ?? 0) >= total;
    },
    [selection, totals, selected, selectableTotalOf],
  );

  const onCheck = useCallback(
    (e: FsEntry, on: boolean) => {
      if (e.kind === "file") selectFiles([fileMetaOf(e)], on);
      else void selectFolders([e.id], on, req);
    },
    [selectFiles, selectFolders, req],
  );

  const focusAt = useCallback(
    (idx: number, e: FsEntry) => {
      focusIdx.current = idx;
      focus(e.id, e);
    },
    [focus],
  );

  const onClick = useCallback(
    (e: FsEntry, ev: ReactMouseEvent, idx: number) => {
      if (ev.shiftKey && anchor.current !== null && req) {
        void selectListingRange(req, anchor.current, idx);
      } else if (modKey(ev.nativeEvent)) {
        onCheck(e, !isChecked(e));
        anchor.current = idx;
      } else {
        anchor.current = idx;
      }
      focusAt(idx, e);
    },
    [req, selectListingRange, onCheck, isChecked, focusAt],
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
      const total = pl.total ?? 0;
      let idx = focusIdx.current;
      if (focusedId && (idx < 0 || pager.get(idx)?.id !== focusedId)) idx = pager.indexOf(focusedId);
      if (!focusedId) idx = -1;
      const move = (d: number) => {
        ev.preventDefault();
        if (total === 0) return;
        const target = Math.max(0, Math.min(total - 1, (idx < 0 ? -1 : idx) + d));
        const row = pager.get(target);
        scrollToIndex(target);
        if (row) {
          focusAt(target, row);
          anchor.current = target;
        } else {
          void pager.ensure(target, target + 1).then(() => {
            const r = pager.get(target);
            if (r) {
              focusAt(target, r);
              anchor.current = target;
            }
          });
        }
      };
      const cur = idx >= 0 ? pager.get(idx) : undefined;
      if (ev.key === "ArrowDown") move(columns);
      else if (ev.key === "ArrowUp") move(-columns);
      else if (ev.key === "ArrowRight" && columns > 1) move(1);
      else if (ev.key === "ArrowLeft" && columns > 1) move(-1);
      else if (ev.key === " " && cur) {
        ev.preventDefault();
        onCheck(cur, !isChecked(cur));
      } else if (ev.key === "Enter" && cur) onOpen(cur);
      else if (modKey(ev) && ev.key.toLowerCase() === "a") {
        ev.preventDefault();
        if (req) void selectListing(req, true);
      } else if (ev.key === "Escape") focus(null);
    },
    [pl.total, pager, focusedId, scrollToIndex, focusAt, onCheck, isChecked, onOpen, req, selectListing, focus],
  );

  return { focusedId, onClick, onOpen, onKeyDown, onCheck, selection, totals, selected, selectableTotalOf };
}

/** Header checkbox state: "all" only right after Select All on this very listing. */
function useSelectAllState(pl: PagedListing) {
  const selection = useApp((s) => s.selection);
  const selectAll = useApp((s) => s.selectAll);
  const allSelected = selectAll !== null && selectAll.key === pl.key && selectAll.selection === selection && selection.size > 0;
  return { allSelected, someSelected: selection.size > 0 && !allSelected };
}

/** Scrolls back to the top when the listing changes, keeps the position when only folding changes. */
function useScrollReset(scrollKey: string, el: React.RefObject<HTMLDivElement | null>, setScrollTop: (el: HTMLDivElement, top: number) => void, measure: () => void) {
  const prevKey = useRef(scrollKey);
  useLayoutEffect(() => {
    const node = el.current;
    if (node && prevKey.current !== scrollKey) setScrollTop(node, 0);
    prevKey.current = scrollKey;
    measure();
  }, [scrollKey, el, setScrollTop, measure]);
}

/* -------------------------------- list view ------------------------------ */

export function PagedListView({ pl, onContextMenu }: { pl: PagedListing; onContextMenu?: (e: FsEntry, ev: ReactMouseEvent) => void }) {
  const { t } = useTranslation();
  const sort = useApp((s) => s.sort);
  const setSort = useApp((s) => s.setSort);
  const entries = useApp((s) => s.entries);
  const recoveredIds = useApp((s) => s.recoveredIds);
  const folderBytes = useApp((s) => s.folderBytes);
  const selectListing = useApp((s) => s.selectListing);
  const effectiveDup = useEffectiveDuplicateIndex();
  const copiesOf = effectiveDup.active ? effectiveDup.index.copies : null;
  const scrollRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const { setScrollTop } = useProgrammaticScrollGuard();
  const [range, setRange] = useState({ start: 0, end: 80, offset: 0 });
  const total = pl.total ?? 0;
  const virtualH = total * ROW_H;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);

  const measure = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const overscan = 30;
    const virtualTop = scrollTopToVirtualTop(el.scrollTop, canvasH, virtualH, el.clientHeight);
    const start = Math.max(0, Math.floor(virtualTop / ROW_H) - overscan);
    const end = Math.min(total, Math.ceil((virtualTop + el.clientHeight) / ROW_H) + overscan);
    const offset = el.scrollTop - virtualTop;
    setRange((r) => (r.start === start && r.end === end && Math.abs(r.offset - offset) < 0.5 ? r : { start, end, offset }));
  }, [total, canvasH, virtualH]);

  const scrollToIndex = useCallback(
    (idx: number) => {
      const el = scrollRef.current;
      if (!el) return;
      const curVTop = scrollTopToVirtualTop(el.scrollTop, canvasH, virtualH, el.clientHeight);
      const top = idx * ROW_H;
      if (top < curVTop) setScrollTop(el, virtualTopToScrollTop(top, canvasH, virtualH, el.clientHeight));
      else if (top + ROW_H > curVTop + el.clientHeight) setScrollTop(el, virtualTopToScrollTop(top + ROW_H - el.clientHeight, canvasH, virtualH, el.clientHeight));
    },
    [canvasH, virtualH, setScrollTop],
  );

  const { focusedId, onClick, onOpen, onKeyDown, onCheck, selection, totals, selected, selectableTotalOf } = usePagedInteractions(pl, scrollToIndex);
  const { allSelected, someSelected } = useSelectAllState(pl);
  useScrollReset(pl.scrollKey, scrollRef, setScrollTop, measure);

  const onScroll = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure]);

  useEffect(
    () => () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    },
    [],
  );

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  useEffect(() => {
    // Initial page loads immediately; rapid scrollbar drags debounce briefly so intermediate
    // offsets don't flood SQLite with uncancelled COUNT/OFFSET queries.
    if (pl.pager.version === 0) {
      void pl.pager.ensure(range.start, range.end);
      return;
    }
    const timer = setTimeout(() => {
      void pl.pager.ensure(range.start, range.end);
    }, 50);
    return () => clearTimeout(timer);
  }, [pl.pager, range.start, range.end]);

  const showPath = pl.mode === "view";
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

  const rows: React.ReactNode[] = [];
  for (let idx = range.start; idx < Math.min(range.end, total); idx++) {
    const top = idx * ROW_H + range.offset;
    const e = pl.pager.get(idx);
    if (!e) {
      rows.push(<PendingRow key={`pending-${idx}`} idx={idx} top={top} />);
      continue;
    }
    const isFolder = e.kind === "folder";
    rows.push(
      <ListRow
        key={e.id}
        e={e}
        idx={idx}
        top={top}
        focused={focusedId === e.id}
        total={isFolder ? (totals.get(e.id) ?? 0) : 1}
        sel={isFolder ? (selected.get(e.id) ?? 0) : selection.has(e.id) ? 1 : 0}
        selectableTotal={isFolder ? selectableTotalOf(e) : undefined}
        bytes={isFolder ? (folderBytes.get(e.id) ?? 0) : 0}
        showPath={showPath}
        path={showPath ? displayPath(entries, e) : null}
        copies={copiesOf?.get(e.id)}
        recovered={recoveredIds.has(e.id)}
        onClick={onClick}
        onOpen={onOpen}
        onCheck={onCheck}
        onContextMenu={onContextMenu}
      />,
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className={cx("grid h-8 shrink-0 items-center border-b border-line pe-3 ps-2", COLS)} role="row">
        <div className="flex justify-center">
          <Checkbox label={t("browser.selectAllInList")} checked={allSelected} indeterminate={someSelected} onChange={(v) => pl.req && void selectListing(pl.req, v)} />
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
        aria-rowcount={total}
        onKeyDown={(e) => onKeyDown(e)}
        className="scroll-quiet min-h-0 flex-1 overflow-y-auto outline-none focus-visible:outline-none"
      >
        <div style={{ height: canvasH, position: "relative" }}>{rows}</div>
      </div>
    </div>
  );
}

/* -------------------------------- grid view ------------------------------ */

export function PagedGridView({ pl, onContextMenu }: { pl: PagedListing; onContextMenu?: (e: FsEntry, ev: ReactMouseEvent) => void }) {
  const { t } = useTranslation();
  const sessionId = useApp((s) => s.session?.id ?? "");
  const recoveredIds = useApp((s) => s.recoveredIds);
  const folderBytes = useApp((s) => s.folderBytes);
  const effectiveDup = useEffectiveDuplicateIndex();
  const copiesOf = effectiveDup.active ? effectiveDup.index.copies : null;
  const ref = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const { setScrollTop } = useProgrammaticScrollGuard();
  const [layout, setLayout] = useState({ cols: 4, rowH: 180 });
  const [range, setRange] = useState({ startRow: 0, endRow: 10, offset: 0 });
  const total = pl.total ?? 0;
  const rowCount = Math.ceil(total / layout.cols);
  const rowStep = layout.rowH + GRID_GAP;
  const virtualH = rowCount > 0 ? rowCount * rowStep - GRID_GAP : 0;
  const canvasH = Math.min(virtualH, MAX_SCROLL_H);

  const measure = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    const m = computeGridMetrics(el.clientWidth, total);
    const vTop = scrollTopToVirtualTop(el.scrollTop, m.canvasH, m.virtualH, el.clientHeight);
    const overscan = 3;
    const startRow = Math.max(0, Math.floor(vTop / m.rowStep) - overscan);
    const endRow = Math.min(m.rows, Math.ceil((vTop + el.clientHeight) / m.rowStep) + overscan);
    const offset = el.scrollTop - vTop;
    setLayout((prev) => (prev.cols === m.cols && prev.rowH === m.rowH ? prev : { cols: m.cols, rowH: m.rowH }));
    setRange((prev) => (prev.startRow === startRow && prev.endRow === endRow && Math.abs(prev.offset - offset) < 0.5 ? prev : { startRow, endRow, offset }));
  }, [total]);

  const scrollToIndex = useCallback(
    (idx: number) => {
      const el = ref.current;
      if (!el) return;
      const row = Math.floor(idx / layout.cols);
      const curVTop = scrollTopToVirtualTop(el.scrollTop, canvasH, virtualH, el.clientHeight);
      const top = row * rowStep;
      if (top < curVTop) setScrollTop(el, virtualTopToScrollTop(top, canvasH, virtualH, el.clientHeight));
      else if (top + layout.rowH > curVTop + el.clientHeight) setScrollTop(el, virtualTopToScrollTop(top + layout.rowH - el.clientHeight, canvasH, virtualH, el.clientHeight));
    },
    [layout.cols, layout.rowH, rowStep, canvasH, virtualH, setScrollTop],
  );

  const { focusedId, onClick, onOpen, onKeyDown, onCheck, selection, totals, selected, selectableTotalOf } = usePagedInteractions(pl, scrollToIndex);
  useScrollReset(pl.scrollKey, ref, setScrollTop, measure);

  const onScroll = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure]);

  useEffect(
    () => () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    },
    [],
  );

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  useEffect(() => {
    const start = range.startRow * layout.cols;
    const end = range.endRow * layout.cols;
    if (pl.pager.version === 0) {
      void pl.pager.ensure(start, end);
      return;
    }
    const timer = setTimeout(() => {
      void pl.pager.ensure(start, end);
    }, 50);
    return () => clearTimeout(timer);
  }, [pl.pager, range.startRow, range.endRow, layout.cols]);

  const visibleRows: number[] = [];
  for (let r = range.startRow; r < Math.min(range.endRow, rowCount); r++) visibleRows.push(r);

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
          const cells: React.ReactNode[] = [];
          for (let idx = start; idx < Math.min(start + layout.cols, total); idx++) {
            const e = pl.pager.get(idx);
            if (!e) {
              cells.push(<PendingTile key={`pending-${idx}`} />);
              continue;
            }
            const isFolder = e.kind === "folder";
            cells.push(
              <GridTile
                key={e.id}
                e={e}
                idx={idx}
                sessionId={sessionId}
                focused={focusedId === e.id}
                total={isFolder ? (totals.get(e.id) ?? 0) : 1}
                sel={isFolder ? (selected.get(e.id) ?? 0) : selection.has(e.id) ? 1 : 0}
                selectableTotal={isFolder ? selectableTotalOf(e) : undefined}
                bytes={isFolder ? (folderBytes.get(e.id) ?? 0) : 0}
                copies={isFolder ? undefined : copiesOf?.get(e.id)}
                recovered={!isFolder && recoveredIds.has(e.id)}
                onClick={onClick}
                onOpen={onOpen}
                onCheck={onCheck}
                onContextMenu={onContextMenu}
              />,
            );
          }
          return (
            <div key={rowIdx} className="absolute inset-x-0 grid gap-3" style={{ top: rowIdx * rowStep + range.offset, gridTemplateColumns: `repeat(${layout.cols}, minmax(0, 1fr))` }}>
              {cells}
            </div>
          );
        })}
      </div>
    </div>
  );
}
