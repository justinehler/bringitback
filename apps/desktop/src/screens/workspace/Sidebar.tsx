import { memo, useEffect, useMemo, useState, type ReactNode } from "react";
import { Archive, ChevronRight, FileText, Files, Film, FolderSearch, History, Image as ImageIcon, Layers, Music2, Trash2 } from "lucide-react";
import { Checkbox, cx } from "@/components/ui";
import { EntryIcon } from "@/components/common";
import { formatCount } from "@/lib/format";
import { descendantFiles, NAME_COLLATOR, roots, useFolderSelection, useViewCounts } from "@/state/derived";
import { useApp, type SmartView } from "@/state/store";

const sameView = (a: SmartView | null, b: SmartView) => {
  if (!a || a.kind !== b.kind) return false;
  if (a.kind === "carved" && b.kind === "carved") return a.category === b.category;
  if (a.kind === "category" && b.kind === "category") return a.category === b.category;
  return true;
};

export function Sidebar() {
  const view = useApp((s) => s.view);
  const setView = useApp((s) => s.setView);
  const session = useApp((s) => s.session)!;
  const advancedOpen = useApp((s) => s.advancedOpen);
  const setAdvancedOpen = useApp((s) => s.setAdvancedOpen);
  const counts = useViewCounts();
  const [carvedOpen, setCarvedOpen] = useState(false);

  const showCarved = session.mode === "deep" || counts.carved > 0;
  const showCheckpoints = session.fs === "apfs" || session.fs === "btrfs" || counts.checkpoints > 0;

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
    <aside className="flex w-[240px] shrink-0 flex-col border-r border-line bg-canvas max-[1200px]:w-[216px]">
      <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-2 py-2.5">
        <SectionLabel>Files</SectionLabel>
        <nav className="flex flex-col gap-px" aria-label="Files">
          {item({ kind: "deleted" }, <Trash2 size={15} />, "Deleted", counts.deleted)}
          {item({ kind: "all" }, <Files size={15} />, "All files", counts.all)}
        </nav>

        <SectionLabel className="mt-3.5">By type</SectionLabel>
        <nav className="flex flex-col gap-px" aria-label="By type">
          {item({ kind: "category", category: "photo" }, <ImageIcon size={14} />, "Photos", counts.byCategory.photo)}
          {item({ kind: "category", category: "video" }, <Film size={14} />, "Videos", counts.byCategory.video)}
          {item({ kind: "category", category: "document" }, <FileText size={14} />, "Documents", counts.byCategory.document)}
          {item({ kind: "category", category: "audio" }, <Music2 size={14} />, "Audio", counts.byCategory.audio)}
          {counts.byCategory.archive > 0 && item({ kind: "category", category: "archive" }, <Archive size={14} />, "Archives", counts.byCategory.archive)}
        </nav>

        <SectionLabel className="mt-3.5">Folders</SectionLabel>
        <FolderTree />
      </div>

      <div className="shrink-0 border-t border-line px-2 py-2">
        <button
          type="button"
          onClick={() => setAdvancedOpen(!advancedOpen)}
          className="flex h-7 w-full items-center gap-1.5 rounded-[7px] px-2 text-left text-[11.5px] font-semibold text-subtle transition-colors hover:bg-hover hover:text-muted"
          aria-expanded={advancedOpen}
        >
          <ChevronRight size={12} className={cx("transition-transform", advancedOpen && "rotate-90")} />
          <span className="flex-1">Advanced</span>
          {!advancedOpen && counts.carved + counts.checkpoints + counts.lost > 0 && (
            <span className="tnum font-mono text-[10.5px] font-normal text-subtle/80">
              {formatCount(counts.carved + counts.lost)}
            </span>
          )}
        </button>

        {advancedOpen && (
          <nav className="mt-1 flex flex-col gap-px" aria-label="Advanced views">
            {showCarved && (
              <>
                <NavItem
                  active={sameView(view, { kind: "carved", category: null })}
                  onClick={() => setView({ kind: "carved", category: null })}
                  icon={<Layers size={14} />}
                  label="Raw carved"
                  count={counts.carved}
                  trailing={
                    counts.carved > 0 ? (
                      <span
                        role="button"
                        tabIndex={-1}
                        aria-label={carvedOpen ? "Collapse" : "Expand"}
                        onClick={(e) => {
                          e.stopPropagation();
                          setCarvedOpen(!carvedOpen);
                        }}
                        className="-mr-1 ml-0.5 rounded p-0.5 text-subtle hover:bg-hover hover:text-fg"
                      >
                        <ChevronRight size={12} className={cx("transition-transform", carvedOpen && "rotate-90")} />
                      </span>
                    ) : undefined
                  }
                />
                {carvedOpen && (
                  <>
                    {item({ kind: "carved", category: "photo" }, <ImageIcon size={13} />, "Photos", counts.carvedBy.photo, true)}
                    {item({ kind: "carved", category: "video" }, <Film size={13} />, "Videos", counts.carvedBy.video, true)}
                    {item({ kind: "carved", category: "document" }, <FileText size={13} />, "Documents", counts.carvedBy.document, true)}
                    {item({ kind: "carved", category: "archive" }, <Archive size={13} />, "Archives", counts.carvedBy.archive, true)}
                    {item({ kind: "carved", category: "audio" }, <Music2 size={13} />, "Audio", counts.carvedBy.audio, true)}
                  </>
                )}
              </>
            )}
            {showCheckpoints && item({ kind: "checkpoints" }, <History size={14} />, "Checkpoints", counts.checkpoints)}
            {item({ kind: "lost" }, <FolderSearch size={14} />, "Lost folders", counts.lost)}
          </nav>
        )}
      </div>
    </aside>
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
        "flex h-7 w-full items-center gap-2 rounded-[7px] pr-2 text-left text-[13px] transition-colors",
        indent ? "pl-7" : "pl-2",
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

function FolderTree() {
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  const folderId = useApp((s) => s.folderId);
  const rev = useApp((s) => s.rev);
  const { root } = roots(entries, children);
  const { totals, selected } = useFolderSelection();

  // Compute the active folder's ancestor chain once per navigation instead of per TreeNode.
  const activeAncestors = useMemo(() => {
    void rev;
    const set = new Set<string>();
    let cur = folderId ? entries.get(folderId)?.parentId ?? null : null;
    let guard = 0;
    while (cur && guard < MAX_TREE_DEPTH) {
      if (set.has(cur)) break;
      set.add(cur);
      cur = entries.get(cur)?.parentId ?? null;
      guard++;
    }
    return set;
  }, [folderId, entries, rev]);

  if (!root) return <div className="px-2 py-1.5 text-[12px] text-subtle">Scanning folders…</div>;
  return (
    <div role="tree" aria-label="Folders" className="flex flex-col gap-px">
      <TreeNode id={root.id} depth={0} totals={totals} selected={selected} activeAncestors={activeAncestors} label="Root" defaultOpen />
    </div>
  );
}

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
  const entry = useApp((s) => s.entries.get(id));
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const entryMeta = useApp((s) => s.entryMeta);
  const folderId = useApp((s) => s.folderId);
  const openFolder = useApp((s) => s.openFolder);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const [open, setOpen] = useState(!!defaultOpen || depth < 1);
  const [visibleLimit, setVisibleLimit] = useState(SUBFOLDER_PAGE_SIZE);
  const isAncestor = activeAncestors.has(id);

  useEffect(() => {
    if (isAncestor) setOpen(true);
  }, [isAncestor]);

  if (!entry || depth >= MAX_TREE_DEPTH) return null;
  const rawSubs = (children.get(id) ?? [])
    .map((c) => entries.get(c)!)
    .filter((e) => e && e.kind === "folder");
  const subfolders =
    rawSubs.length <= 2000
      ? rawSubs.sort((a, b) => NAME_COLLATOR.compare(a.name, b.name))
      : rawSubs.sort((a, b) => {
          const ka = entryMeta.get(a.id)?.nameKey ?? a.name.toLowerCase();
          const kb = entryMeta.get(b.id)?.nameKey ?? b.name.toLowerCase();
          return ka < kb ? -1 : ka > kb ? 1 : 0;
        });
  const total = totals.get(id) ?? 0;
  const sel = selected.get(id) ?? 0;
  const active = folderId === id;
  const shown = open ? subfolders.slice(0, visibleLimit) : [];
  const hiddenCount = open ? Math.max(0, subfolders.length - shown.length) : 0;

  return (
    <div role="treeitem" aria-expanded={subfolders.length ? open : undefined} aria-selected={active}>
      <div
        onClick={() => openFolder(id)}
        className={cx("group flex h-7 cursor-default items-center gap-1.5 rounded-[7px] pr-2 text-[13px] transition-colors", active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg")}
        style={{ paddingLeft: 4 + Math.min(depth, 16) * 14 }}
      >
        <button
          type="button"
          tabIndex={-1}
          aria-label={open ? "Collapse folder" : "Expand folder"}
          onClick={(e) => {
            e.stopPropagation();
            setOpen(!open);
          }}
          className={cx("flex size-4 shrink-0 items-center justify-center rounded text-subtle hover:text-fg", !subfolders.length && "invisible")}
        >
          <ChevronRight size={12} className={cx("transition-transform", open && "rotate-90")} />
        </button>
        <Checkbox
          label={`Select everything in ${label ?? entry.name}`}
          checked={total > 0 && sel === total}
          indeterminate={sel > 0 && sel < total}
          disabled={total === 0}
          onChange={(v) => toggleSelect(descendantFiles(children, entries, id), v)}
        />
        <EntryIcon entry={entry} size={14} open={active} />
        <span className={cx("min-w-0 flex-1 truncate", entry.deleted && "text-muted italic")} title={entry.deleted ? `${entry.name} (deleted)` : entry.name}>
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
          className="flex h-6 w-full items-center rounded-[6px] text-left text-[11.5px] text-subtle hover:bg-hover hover:text-fg"
          style={{ paddingLeft: 26 + Math.min(depth + 1, 16) * 14 }}
        >
          Show {formatCount(Math.min(hiddenCount, SUBFOLDER_PAGE_SIZE))} more ({formatCount(hiddenCount)} remaining)
        </button>
      )}
    </div>
  );
});
