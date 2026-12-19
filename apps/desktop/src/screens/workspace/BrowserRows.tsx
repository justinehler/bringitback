/** Rows and tiles of the file browser, shared by the in-memory and the paged (database) listings. */
import { memo, useCallback, useRef, type MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { Check, Play, Trash2 } from "lucide-react";
import type { EntrySource, FsEntry } from "@/api/bridge";
import { Checkbox, HealthBadge, cx } from "@/components/ui";
import { EntryIcon, Thumb } from "@/components/common";
import i18n from "@/i18n";
import { formatBytes, formatClock, formatCount, formatDate } from "@/lib/format";
import { MAX_SCROLL_H } from "@/lib/scrollAnchor";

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

export const ROW_H = 31;
// Show Modified early (@[580px]) and Found via on wider panes (@[840px])
export const COLS =
  "grid-cols-[28px_minmax(0,1fr)_96px_78px] @[580px]:grid-cols-[28px_minmax(180px,1fr)_96px_80px_106px] @[840px]:grid-cols-[28px_minmax(200px,1fr)_102px_84px_112px_138px]";

export const GRID_GAP = 12;
const GRID_PAD = 12;
const GRID_FOOTER_H = 44;

export function computeGridMetrics(clientWidth: number, itemCount: number) {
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

/** Tracks programmatic `scrollTop` assignments so they are never mistaken for user scrolls. */
export function useProgrammaticScrollGuard() {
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

export function CopiesPill({ count }: { count: number }) {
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

export function RecoveredBadge({ compact }: { compact?: boolean }) {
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

export interface ListRowProps {
  e: FsEntry;
  idx: number;
  top: number;
  focused: boolean;
  /** Files the row stands for (1 for a file). */
  total: number;
  /** Of those, selected. */
  sel: number;
  /** Optional checkbox denominator when filters narrow a folder's selectable files. */
  selectableTotal?: number;
  /** Folder bytes (folders). */
  bytes: number;
  showPath: boolean;
  /** Where the file lives, when `showPath`. */
  path: string | null;
  copies: number | undefined;
  recovered: boolean;
  onClick: (e: FsEntry, ev: ReactMouseEvent, idx: number) => void;
  onOpen: (e: FsEntry) => void;
  onCheck: (e: FsEntry, on: boolean) => void;
  onContextMenu?: (e: FsEntry, ev: ReactMouseEvent) => void;
}

/** One row of the list view. */
export const ListRow = memo(function ListRow({ e, idx, top, focused, total, sel, selectableTotal, bytes, showPath, path, copies, recovered, onClick, onOpen, onCheck, onContextMenu }: ListRowProps) {
  const { t } = useTranslation();
  const isFolder = e.kind === "folder";
  const checkTotal = selectableTotal ?? total;
  const checked = checkTotal > 0 && sel >= checkTotal;
  const indeterminate = sel > 0 && sel < checkTotal;
  return (
    <div
      role="row"
      aria-selected={checked}
      onClick={(ev) => onClick(e, ev, idx)}
      onDoubleClick={() => onOpen(e)}
      onContextMenu={onContextMenu ? (ev) => onContextMenu(e, ev) : undefined}
      className={cx(
        "absolute inset-x-0 grid items-center pe-3 ps-2 text-[13px]",
        COLS,
        focused ? "bg-accent-soft" : checked ? "bg-selection" : idx % 2 === 1 ? "bg-hover/35" : "",
        !focused && "hover:bg-hover",
      )}
      style={{ top, height: ROW_H }}
    >
      <div className="flex justify-center">
        <Checkbox label={t("browser.selectEntry", { name: e.name })} checked={checked} indeterminate={indeterminate} disabled={checkTotal === 0} onChange={(v) => onCheck(e, v)} />
      </div>
      <div className="flex min-w-0 items-center gap-2 px-2">
        <EntryIcon entry={e} size={15} />
        <span className={cx("max-w-full flex-none truncate", isFolder && "font-medium", showPath && "max-w-[65%]")} title={e.name} dir="ltr">
          {e.name}
        </span>
        {e.deleted && <Trash2 size={11} className="shrink-0 text-subtle" aria-label={t("browser.deletedChip")} />}
        {copies !== undefined && <CopiesPill count={copies} />}
        {!isFolder && recovered && <RecoveredBadge />}
        {showPath && (
          <span className="hidden min-w-0 flex-1 truncate font-mono text-[11px] text-subtle @[520px]:inline" dir="ltr">
            {path}
          </span>
        )}
      </div>
      <div className="px-2">{isFolder ? <span className="font-mono text-[11.5px] text-subtle">{t("common.fileCount", { count: total })}</span> : <HealthBadge health={e.health} contentStatus={e.contentStatus} />}</div>
      <div className="tnum px-2 text-end font-mono text-[12px] text-muted" dir="ltr">
        {isFolder ? total > 0 ? <span className="text-subtle">{formatBytes(bytes)}</span> : "" : formatBytes(e.size)}
      </div>
      <div className="tnum hidden truncate px-2 text-[12px] text-muted @[580px]:block">{formatDate(e.modified)}</div>
      <div className="hidden truncate px-2 text-[12px] text-subtle @[840px]:block">{sourceLabel(e.source)}</div>
    </div>
  );
});

/** A row whose page is still loading (paged listings). */
export function PendingRow({ idx, top }: { idx: number; top: number }) {
  return (
    <div aria-hidden className={cx("absolute inset-x-0 grid items-center pe-3 ps-2", COLS, idx % 2 === 1 && "bg-hover/35")} style={{ top, height: ROW_H }}>
      <div />
      <div className="px-2">
        <div className="h-2.5 w-2/5 rounded-full bg-hover" />
      </div>
    </div>
  );
}

export interface GridTileProps {
  e: FsEntry;
  idx: number;
  sessionId: string;
  focused: boolean;
  total: number;
  sel: number;
  /** Optional checkbox denominator when filters narrow a folder's selectable files. */
  selectableTotal?: number;
  bytes: number;
  copies: number | undefined;
  recovered: boolean;
  onClick: (e: FsEntry, ev: ReactMouseEvent, idx: number) => void;
  onOpen: (e: FsEntry) => void;
  onCheck: (e: FsEntry, on: boolean) => void;
  onContextMenu?: (e: FsEntry, ev: ReactMouseEvent) => void;
}

/** One tile of the grid view. */
export const GridTile = memo(function GridTile({ e, idx, sessionId, focused, total, sel, selectableTotal, bytes, copies, recovered, onClick, onOpen, onCheck, onContextMenu }: GridTileProps) {
  const { t } = useTranslation();
  const isFolder = e.kind === "folder";
  const checkTotal = selectableTotal ?? total;
  const checked = checkTotal > 0 && sel >= checkTotal;
  const indeterminate = sel > 0 && sel < checkTotal;
  return (
    <div
      role="gridcell"
      aria-selected={checked}
      onClick={(ev) => onClick(e, ev, idx)}
      onDoubleClick={() => onOpen(e)}
      onContextMenu={onContextMenu ? (ev) => onContextMenu(e, ev) : undefined}
      className={cx("group relative flex flex-col overflow-hidden rounded-[9px] border transition-colors", focused ? "border-accent ring-2 ring-accent/30" : checked ? "border-accent/60" : "border-line hover:border-line-strong")}
    >
      <div className="relative aspect-[4/3] overflow-hidden bg-sunken">
        {isFolder ? (
          <div className="flex size-full items-center justify-center">
            <EntryIcon entry={e} size={40} />
          </div>
        ) : (
          <Thumb sessionId={sessionId} entry={e} size={300} className="absolute inset-0" />
        )}
        <div className={cx("absolute top-1.5 start-1.5 transition-opacity", checked || sel > 0 ? "opacity-100" : "opacity-0 group-hover:opacity-100")}>
          <Checkbox label={t("browser.selectEntry", { name: e.name })} checked={checked} indeterminate={indeterminate} disabled={checkTotal === 0} onChange={(v) => onCheck(e, v)} className="shadow-sm" />
        </div>
        {!isFolder && (
          <div className="absolute top-1.5 end-1.5 rounded-full bg-black/45 p-[3px] backdrop-blur-sm">
            <HealthBadge health={e.health} contentStatus={e.contentStatus} compact />
          </div>
        )}
        {!isFolder && (recovered || copies !== undefined) && (
          <div className="absolute bottom-1.5 start-1.5 flex items-center gap-1">
            {recovered && <RecoveredBadge compact />}
            {copies !== undefined && <CopiesPill count={copies} />}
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
          {isFolder ? (total > 0 ? `${t("common.fileCount", { count: total })} · ${formatBytes(bytes)}` : t("common.fileCount", { count: 0 })) : formatBytes(e.size)}
        </div>
      </div>
    </div>
  );
});

/** A tile whose page is still loading (paged listings). */
export function PendingTile() {
  return <div aria-hidden className="aspect-[4/3] rounded-[9px] border border-line bg-sunken" />;
}
