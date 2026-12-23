import { memo, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Archive, ChevronRight, Clapperboard, Copy, DatabaseBackup, FileCode2, FileText, Files, Film, FolderSearch, HardDriveUpload, History, Image as ImageIcon, Layers, Music2, ScanSearch, Trash2 } from "lucide-react";
import type { FsEntry } from "@/api/bridge";
import { Checkbox, Spinner, cx } from "@/components/ui";
import { EntryIcon } from "@/components/common";
import { formatCount } from "@/lib/format";
import { descendantFiles, NAME_COLLATOR, roots, useDuplicateIndex, useFolderSelection, useViewCounts } from "@/state/derived";
import { useApp, type SmartView } from "@/state/store";

const sameView = (a: SmartView | null, b: SmartView) => {
  if (!a || a.kind !== b.kind) return false;
  if (a.kind === "carved" && b.kind === "carved") return a.category === b.category;
  if (a.kind === "category" && b.kind === "category") return a.category === b.category;
  return true;
};

export function Sidebar() {
  const { t } = useTranslation();
  const view = useApp((s) => s.view);
  const setView = useApp((s) => s.setView);
  const session = useApp((s) => s.session)!;
  const advancedOpen = useApp((s) => s.advancedOpen);
  const setAdvancedOpen = useApp((s) => s.setAdvancedOpen);
  const counts = useViewCounts();
  const [carvedOpen, setCarvedOpen] = useState(false);

  const showCarved = session.mode === "deep" || counts.carved > 0;
  const isOpticalFs = session.fs === "udf" || session.fs === "iso9660";
  const showCheckpoints = session.checkpoints.length > 0 || session.fs === "apfs" || session.fs === "btrfs" || session.fs === "zfs" || counts.checkpoints > 0;

  // Automatically reveal Advanced if user navigates into an advanced view
  useEffect(() => {
    if (view && (view.kind === "carved" || view.kind === "checkpoints" || view.kind === "lost")) {
      setAdvancedOpen(true);
    }
  }, [view, setAdvancedOpen]);

  const item = (v: SmartView, icon: ReactNode, label: string, count: number, indent = false) => (
    <NavItem active={sameView(view, v)} onClick={() => setView(v)} icon={icon} label={label} count={count} indent={indent} />
  );

  return (
    <aside className="flex w-[240px] shrink-0 flex-col border-e border-line bg-canvas max-[1200px]:w-[216px]">
      <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-2 py-2.5">
        <SectionLabel>{t("sidebar.files")}</SectionLabel>
        <nav className="flex flex-col gap-px" aria-label={t("sidebar.files")}>
          {item({ kind: "deleted" }, <Trash2 size={15} />, t("sidebar.deleted"), counts.deleted)}
          {item({ kind: "all" }, <Files size={15} />, t("sidebar.allFiles"), counts.all)}
        </nav>

        <SectionLabel className="mt-3.5">{t("sidebar.byType")}</SectionLabel>
        <nav className="flex flex-col gap-px" aria-label={t("sidebar.byType")}>
          {item({ kind: "category", category: "photo" }, <ImageIcon size={14} />, t("sidebar.photos"), counts.byCategory.photo)}
          {item({ kind: "category", category: "video" }, <Film size={14} />, t("sidebar.videos"), counts.byCategory.video)}
          {item({ kind: "category", category: "document" }, <FileText size={14} />, t("sidebar.documents"), counts.byCategory.document)}
          {item({ kind: "category", category: "audio" }, <Music2 size={14} />, t("sidebar.audio"), counts.byCategory.audio)}
          {counts.byCategory.archive > 0 && item({ kind: "category", category: "archive" }, <Archive size={14} />, t("sidebar.archives"), counts.byCategory.archive)}
        </nav>

        <SectionLabel className="mt-3.5">{t("sidebar.folders")}</SectionLabel>
        <FolderTree />
      </div>

      <div className="shrink-0 border-t border-line px-2 py-2">
        <button
          type="button"
          onClick={() => setAdvancedOpen(!advancedOpen)}
          className="flex h-7 w-full items-center gap-1.5 rounded-[7px] px-2 text-start text-[11.5px] font-semibold text-subtle transition-colors hover:bg-hover hover:text-muted"
          aria-expanded={advancedOpen}
        >
          <ChevronRight size={12} className={cx("transition-transform", advancedOpen ? "rotate-90" : "rtl:rotate-180")} />
          <span className="flex-1">{t("sidebar.advanced")}</span>
          {!advancedOpen && counts.carved + counts.checkpoints + counts.lost > 0 && (
            <span className="tnum font-mono text-[10.5px] font-normal text-subtle/80">
              {formatCount(counts.carved + counts.checkpoints + counts.lost)}
            </span>
          )}
        </button>

        {advancedOpen && (
          <nav className="scroll-quiet mt-1 flex max-h-[45vh] flex-col gap-px overflow-y-auto" aria-label={t("sidebar.advancedViews")}>
            {showCarved && (
              <>
                <NavItem
                  active={sameView(view, { kind: "carved", category: null })}
                  onClick={() => setView({ kind: "carved", category: null })}
                  icon={<Layers size={14} />}
                  label={t("sidebar.rawCarved")}
                  count={counts.carved}
                  trailing={
                    counts.carved > 0 ? (
                      <span
                        role="button"
                        tabIndex={-1}
                        aria-label={carvedOpen ? t("sidebar.collapse") : t("sidebar.expand")}
                        onClick={(e) => {
                          e.stopPropagation();
                          setCarvedOpen(!carvedOpen);
                        }}
                        className="-me-1 ms-0.5 rounded p-0.5 text-subtle hover:bg-hover hover:text-fg"
                      >
                        <ChevronRight size={12} className={cx("transition-transform", carvedOpen ? "rotate-90" : "rtl:rotate-180")} />
                      </span>
                    ) : undefined
                  }
                />
                {carvedOpen && (
                  <>
                    {item({ kind: "carved", category: "photo" }, <ImageIcon size={13} />, t("sidebar.photos"), counts.carvedBy.photo, true)}
                    {item({ kind: "carved", category: "video" }, <Film size={13} />, t("sidebar.videos"), counts.carvedBy.video, true)}
                    {item({ kind: "carved", category: "document" }, <FileText size={13} />, t("sidebar.documents"), counts.carvedBy.document, true)}
                    {item({ kind: "carved", category: "archive" }, <Archive size={13} />, t("sidebar.archives"), counts.carvedBy.archive, true)}
                    {item({ kind: "carved", category: "audio" }, <Music2 size={13} />, t("sidebar.audio"), counts.carvedBy.audio, true)}
                  </>
                )}
              </>
            )}
            {showCheckpoints &&
              item(
                { kind: "checkpoints" },
                <History size={14} />,
                isOpticalFs ? t("checkpoints.sessionsAndTrees") : t("sidebar.checkpoints"),
                isOpticalFs && counts.checkpoints === 0 ? session.checkpoints.length : counts.checkpoints,
              )}
            {item({ kind: "lost" }, <FolderSearch size={14} />, t("sidebar.lostFolders"), counts.lost)}
            <div className="mx-2 my-1.5 h-px bg-line" role="separator" />
            <PowerTools />
          </nav>
        )}
      </div>
    </aside>
  );
}

/** Compact links to the workspace power tools (duplicates, raw search, video rebuild, custom rules). */
function PowerTools() {
  const { t } = useTranslation();
  const groups = useApp((s) => s.duplicateGroups);
  const scanning = useApp((s) => s.duplicateScanning);
  const progress = useApp((s) => s.duplicateProgress);
  const fold = useApp((s) => s.foldDuplicates);
  const runDuplicateScan = useApp((s) => s.runDuplicateScan);
  const setFoldDuplicates = useApp((s) => s.setFoldDuplicates);
  const openTool = useApp((s) => s.openTool);
  const dup = useDuplicateIndex();
  const scanned = groups.length > 0;
  const diff = useApp((s) => s.backupDiff);
  const diffRunning = useApp((s) => s.backupDiffStarting || s.backupDiff?.state === "running");
  const diffFilterOn = useApp((s) => s.filters.onlyEntryIds !== null);

  const dupTitle = scanning
    ? t("sidebar.duplicatesLooking")
    : scanned
      ? fold
        ? t("sidebar.duplicatesHiddenTooltip", { count: formatCount(dup.extraCount) })
        : t("sidebar.duplicatesFoundTooltip", { count: formatCount(dup.extraCount) })
      : t("sidebar.duplicatesScanTooltip");
  const pct = progress && progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : null;

  return (
    <>
      <ToolLink
        icon={<Copy size={14} />}
        label={fold && scanned ? t("sidebar.duplicatesFolded") : t("sidebar.duplicates")}
        title={dupTitle}
        active={fold && scanned}
        disabled={scanning}
        onClick={() => (scanned ? setFoldDuplicates(!fold) : void runDuplicateScan())}
        trailing={
          scanning ? (
            <span className="flex items-center gap-1 text-[10.5px] text-subtle">
              {pct !== null && <span className="tnum font-mono">{pct}%</span>}
              <Spinner size={11} />
            </span>
          ) : scanned ? (
            <span className="tnum font-mono text-[11px] text-subtle" title={t("sidebar.duplicateGroupsTooltip", { count: formatCount(groups.length) })}>
              {formatCount(groups.length)}
            </span>
          ) : (
            <span className="text-[10.5px] text-subtle/80">{t("sidebar.scanAction")}</span>
          )
        }
      />
      <ToolLink icon={<ScanSearch size={14} />} label={t("sidebar.rawSearch")} title={t("sidebar.rawSearchTooltip")} onClick={() => openTool("raw-search")} />
      <ToolLink icon={<Clapperboard size={14} />} label={t("sidebar.videoRebuild")} title={t("sidebar.videoRebuildTooltip")} onClick={() => openTool("video-rebuild")} />
      <ToolLink icon={<FileCode2 size={14} />} label={t("sidebar.customRules")} title={t("sidebar.customRulesTooltip")} onClick={() => openTool("custom-rules")} />
      <ToolLink
        icon={<DatabaseBackup size={14} />}
        label={t("sidebar.backupDiff")}
        title={t("sidebar.backupDiffTooltip")}
        onClick={() => openTool("backup-diff")}
        active={diffFilterOn}
        trailing={
          diffRunning ? (
            <Spinner size={11} />
          ) : diff?.state === "done" && diff.missingEntryIds.length > 0 ? (
            <span className="tnum font-mono text-[11px] text-subtle" title={t("sidebar.backupDiffMissingTooltip", { count: diff.missingEntryIds.length })}>
              {formatCount(diff.missingEntryIds.length)}
            </span>
          ) : undefined
        }
      />
      <ToolLink icon={<HardDriveUpload size={14} />} label={t("sidebar.mount")} title={t("sidebar.mountTooltip")} onClick={() => openTool("mount")} />
    </>
  );
}

function ToolLink({
  icon,
  label,
  title,
  onClick,
  active,
  disabled,
  trailing,
}: {
  icon: ReactNode;
  label: string;
  title: string;
  onClick: () => void;
  active?: boolean;
  disabled?: boolean;
  trailing?: ReactNode;
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      disabled={disabled}
      aria-pressed={active}
      className={cx(
        "flex h-[26px] w-full items-center gap-2 rounded-[7px] px-2 text-start text-[12.5px] transition-colors disabled:cursor-default",
        active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg disabled:hover:bg-transparent",
      )}
    >
      <span className={cx("shrink-0", active ? "text-accent" : "text-subtle")}>{icon}</span>
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {trailing}
    </button>
  );
}

function SectionLabel({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("px-2 pb-1 text-[11px] font-semibold tracking-[0.02em] text-subtle", className)}>{children}</div>;
}

function NavItem({ active, onClick, icon, label, count, indent, trailing }: { active: boolean; onClick: () => void; icon: ReactNode; label: string; count: number; indent?: boolean; trailing?: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={cx(
        "flex h-7 w-full items-center gap-2 rounded-[7px] pe-2 text-start text-[13px] transition-colors",
        indent ? "ps-7" : "ps-2",
        active ? "bg-accent-soft font-medium text-fg" : "text-muted hover:bg-hover hover:text-fg",
      )}
    >
      <span className={cx("shrink-0", active ? "text-accent" : "text-subtle")}>{icon}</span>
      <span className="min-w-0 flex-1 truncate">{label}</span>
      <span className={cx("tnum font-mono text-[11px]", count === 0 ? "text-subtle/50" : active ? "text-fg" : "text-subtle")}>{formatCount(count)}</span>
      {trailing}
    </button>
  );
}

const MAX_TREE_DEPTH = 64;
const SUBFOLDER_PAGE_SIZE = 200;
const EMPTY_FOLDERS: FsEntry[] = [];

function FolderTree() {
  const { t } = useTranslation();
  const entries = useApp((s) => s.entries);
  const folderId = useApp((s) => s.folderId);
  const rev = useApp((s) => s.rev);
  const folderChildren = useApp((s) => s.folderChildren);
  const { root, lostRoots } = roots(entries, folderChildren);
  const { totals, selected } = useFolderSelection();

  // Keep the Set reference stable across rev bumps when the active ancestor chain didn't change,
  // so memoized TreeNode subtrees aren't invalidated every 450–900ms during live scans.
  const prevAncestors = useRef<Set<string>>(new Set());
  const activeAncestors = useMemo(() => {
    void rev;
    const next = new Set<string>();
    let cur = folderId ? entries.get(folderId)?.parentId ?? null : null;
    let guard = 0;
    while (cur && guard < MAX_TREE_DEPTH) {
      if (next.has(cur)) break;
      next.add(cur);
      cur = entries.get(cur)?.parentId ?? null;
      guard++;
    }
    const prev = prevAncestors.current;
    if (prev.size === next.size) {
      let same = true;
      for (const id of next) {
        if (!prev.has(id)) {
          same = false;
          break;
        }
      }
      if (same) return prev;
    }
    prevAncestors.current = next;
    return next;
  }, [folderId, entries, rev]);

  if (!root && lostRoots.length === 0) {
    return <div className="px-2 py-1.5 text-[12px] text-subtle">{t("sidebar.scanningFolders")}</div>;
  }
  const singleSyntheticOrphanRoot = lostRoots.length === 1 && lostRoots[0]!.name === "$Orphans";
  return (
    <div role="tree" aria-label={t("sidebar.folders")} className="flex flex-col gap-px">
      {root && <TreeNode id={root.id} depth={0} totals={totals} selected={selected} activeAncestors={activeAncestors} label={t("sidebar.root")} defaultOpen />}
      {singleSyntheticOrphanRoot ? (
        <TreeNode id={lostRoots[0]!.id} depth={0} totals={totals} selected={selected} activeAncestors={activeAncestors} label={t("sidebar.lostFolders")} />
      ) : (
        lostRoots.length > 0 && (
          <LostFoldersGroup lostRoots={lostRoots} totals={totals} selected={selected} activeAncestors={activeAncestors} />
        )
      )}
    </div>
  );
}

const LostFoldersGroup = memo(function LostFoldersGroup({
  lostRoots,
  totals,
  selected,
  activeAncestors,
}: {
  lostRoots: FsEntry[];
  totals: Map<string, number>;
  selected: Map<string, number>;
  activeAncestors: Set<string>;
}) {
  const { t, i18n } = useTranslation();
  const folderId = useApp((s) => s.folderId);
  const view = useApp((s) => s.view);
  const setView = useApp((s) => s.setView);
  const entryMeta = useApp((s) => s.entryMeta);
  const [open, setOpen] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(SUBFOLDER_PAGE_SIZE);

  const containsActive = useMemo(
    () => lostRoots.some((f) => f.id === folderId || activeAncestors.has(f.id)),
    [lostRoots, folderId, activeAncestors],
  );
  useEffect(() => {
    if (containsActive) setOpen(true);
  }, [containsActive]);

  const lang = i18n.language;
  const sorted = useMemo(() => {
    void lang;
    if (lostRoots.length <= 1) return lostRoots;
    const copy = [...lostRoots];
    return copy.length <= 2000
      ? copy.sort((a, b) => NAME_COLLATOR.compare(a.name, b.name))
      : copy.sort((a, b) => {
          const ka = entryMeta.get(a.id)?.nameKey ?? a.name.toLowerCase();
          const kb = entryMeta.get(b.id)?.nameKey ?? b.name.toLowerCase();
          return ka < kb ? -1 : ka > kb ? 1 : 0;
        });
  }, [lostRoots, entryMeta, lang]);

  const totalFiles = useMemo(() => {
    let sum = 0;
    for (const f of lostRoots) sum += totals.get(f.id) ?? 0;
    return sum;
  }, [lostRoots, totals]);

  const active = !folderId && view?.kind === "lost";
  const shown = open ? sorted.slice(0, visibleLimit) : [];
  const hiddenCount = open ? Math.max(0, sorted.length - shown.length) : 0;

  return (
    <div role="treeitem" aria-expanded={open} aria-selected={active}>
      <div
        onClick={() => setView({ kind: "lost" })}
        className={cx(
          "group flex h-7 cursor-default items-center gap-1.5 rounded-[7px] pe-2 ps-1 text-[13px] transition-colors",
          active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg",
        )}
      >
        <button
          type="button"
          tabIndex={-1}
          aria-label={open ? t("sidebar.collapseFolder") : t("sidebar.expandFolder")}
          onClick={(e) => {
            e.stopPropagation();
            setOpen(!open);
          }}
          className="flex size-4 shrink-0 items-center justify-center rounded text-subtle hover:text-fg"
        >
          <ChevronRight size={12} className={cx("transition-transform", open ? "rotate-90" : "rtl:rotate-180")} />
        </button>
        <FolderSearch size={14} className="shrink-0 text-subtle" />
        <span className="min-w-0 flex-1 truncate italic">{t("sidebar.lostFolders")}</span>
        <span className="tnum font-mono text-[10.5px] text-subtle">{totalFiles > 0 ? formatCount(totalFiles) : formatCount(lostRoots.length)}</span>
      </div>
      {open &&
        shown.map((f) => (
          <TreeNode key={f.id} id={f.id} depth={1} totals={totals} selected={selected} activeAncestors={activeAncestors} />
        ))}
      {hiddenCount > 0 && (
        <button
          type="button"
          onClick={() => setVisibleLimit((l) => l + SUBFOLDER_PAGE_SIZE)}
          className="flex h-6 w-full items-center rounded-[6px] text-start text-[11.5px] text-subtle hover:bg-hover hover:text-fg"
          style={{ paddingInlineStart: 40 }}
        >
          {t("common.showMoreRemaining", { shown: formatCount(Math.min(hiddenCount, SUBFOLDER_PAGE_SIZE)), remaining: formatCount(hiddenCount) })}
        </button>
      )}
    </div>
  );
});

const TreeNode = memo(function TreeNode({
  id,
  depth,
  totals,
  selected,
  activeAncestors,
  label,
  defaultOpen,
}: {
  id: string;
  depth: number;
  totals: Map<string, number>;
  selected: Map<string, number>;
  activeAncestors: Set<string>;
  label?: string;
  defaultOpen?: boolean;
}) {
  const { t, i18n } = useTranslation();
  const entry = useApp((s) => s.entries.get(id));
  const folderChildren = useApp((s) => s.folderChildren);
  const kidsVersion = useApp((s) => s.folderChildrenVersion.get(id) ?? 0);
  const entries = useApp((s) => s.entries);
  const entryMeta = useApp((s) => s.entryMeta);
  const active = useApp((s) => s.folderId === id);
  const openFolder = useApp((s) => s.openFolder);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const paged = useApp((s) => s.paged);
  const selectFolders = useApp((s) => s.selectFolders);
  const [open, setOpen] = useState(!!defaultOpen || depth < 1);
  const [visibleLimit, setVisibleLimit] = useState(SUBFOLDER_PAGE_SIZE);
  const isAncestor = activeAncestors.has(id);

  useEffect(() => {
    if (isAncestor) setOpen(true);
  }, [isAncestor]);

  const lang = i18n.language;
  const subfolders = useMemo(() => {
    void kidsVersion;
    void lang;
    if (!entry || depth >= MAX_TREE_DEPTH) return EMPTY_FOLDERS;
    const rawSubs: FsEntry[] = [];
    for (const c of folderChildren.get(id) ?? []) {
      const e = entries.get(c);
      if (e && e.kind === "folder") rawSubs.push(e);
    }
    if (rawSubs.length <= 1) return rawSubs;
    return rawSubs.length <= 2000
      ? rawSubs.sort((a, b) => NAME_COLLATOR.compare(a.name, b.name))
      : rawSubs.sort((a, b) => {
          const ka = entryMeta.get(a.id)?.nameKey ?? a.name.toLowerCase();
          const kb = entryMeta.get(b.id)?.nameKey ?? b.name.toLowerCase();
          return ka < kb ? -1 : ka > kb ? 1 : 0;
        });
  }, [entry, depth, id, kidsVersion, folderChildren, entries, entryMeta, lang]);

  if (!entry || depth >= MAX_TREE_DEPTH) return null;
  const total = totals.get(id) ?? 0;
  const sel = selected.get(id) ?? 0;
  const shown = open ? subfolders.slice(0, visibleLimit) : [];
  const hiddenCount = open ? Math.max(0, subfolders.length - shown.length) : 0;

  return (
    <div role="treeitem" aria-expanded={subfolders.length ? open : undefined} aria-selected={active}>
      <div
        onClick={() => openFolder(id)}
        className={cx("group flex h-7 cursor-default items-center gap-1.5 rounded-[7px] pe-2 text-[13px] transition-colors", active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg")}
        style={{ paddingInlineStart: 4 + Math.min(depth, 16) * 14 }}
      >
        <button
          type="button"
          tabIndex={-1}
          aria-label={open ? t("sidebar.collapseFolder") : t("sidebar.expandFolder")}
          onClick={(e) => {
            e.stopPropagation();
            setOpen(!open);
          }}
          className={cx("flex size-4 shrink-0 items-center justify-center rounded text-subtle hover:text-fg", !subfolders.length && "invisible")}
        >
          <ChevronRight size={12} className={cx("transition-transform", open ? "rotate-90" : "rtl:rotate-180")} />
        </button>
        <Checkbox
          label={t("sidebar.selectEverythingIn", { name: label ?? entry.name })}
          checked={total > 0 && sel === total}
          indeterminate={sel > 0 && sel < total}
          disabled={total === 0}
          onChange={(v) => (paged ? void selectFolders([id], v, null) : toggleSelect(descendantFiles(useApp.getState().children, entries, id), v))}
        />
        <EntryIcon entry={entry} size={14} open={active} />
        <span className={cx("min-w-0 flex-1 truncate", entry.deleted && "text-muted italic")} dir="auto" title={entry.deleted ? t("sidebar.deletedSuffix", { name: entry.name }) : entry.name}>
          {label ?? entry.name}
        </span>
        <span className="tnum font-mono text-[10.5px] text-subtle">{total > 0 ? formatCount(total) : ""}</span>
      </div>
      {open &&
        shown.map((f) => (
          <TreeNode key={f.id} id={f.id} depth={depth + 1} totals={totals} selected={selected} activeAncestors={activeAncestors} />
        ))}
      {hiddenCount > 0 && (
        <button
          type="button"
          onClick={() => setVisibleLimit((l) => l + SUBFOLDER_PAGE_SIZE)}
          className="flex h-6 w-full items-center rounded-[6px] text-start text-[11.5px] text-subtle hover:bg-hover hover:text-fg"
          style={{ paddingInlineStart: 26 + Math.min(depth + 1, 16) * 14 }}
        >
          {t("common.showMoreRemaining", { shown: formatCount(Math.min(hiddenCount, SUBFOLDER_PAGE_SIZE)), remaining: formatCount(hiddenCount) })}
        </button>
      )}
    </div>
  );
});
