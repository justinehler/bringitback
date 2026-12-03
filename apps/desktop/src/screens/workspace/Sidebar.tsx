import { memo, useEffect, useState, type ReactNode } from "react";
import { Archive, ChevronRight, FileText, Film, FolderSearch, History, Image as ImageIcon, Layers, Music2, Trash2, Files } from "lucide-react";
import { Checkbox, cx } from "@/components/ui";
import { EntryIcon } from "@/components/common";
import { formatCount } from "@/lib/format";
import { descendantFiles, roots, useFolderSelection, useViewCounts } from "@/state/derived";
import { useApp, type SmartView } from "@/state/store";

const sameView = (a: SmartView | null, b: SmartView) => !!a && a.kind === b.kind && (a.kind !== "carved" || (b.kind === "carved" && a.category === b.category));

export function Sidebar() {
  const view = useApp((s) => s.view);
  const setView = useApp((s) => s.setView);
  const session = useApp((s) => s.session)!;
  const counts = useViewCounts();
  const [carvedOpen, setCarvedOpen] = useState(true);
  const showCarved = session.mode === "deep" || counts.carved > 0;
  const showCheckpoints = session.fs === "apfs" || session.fs === "btrfs" || counts.checkpoints > 0;

  const item = (v: SmartView, icon: ReactNode, label: string, count: number, indent = false) => (
    <NavItem active={sameView(view, v)} onClick={() => setView(v)} icon={icon} label={label} count={count} indent={indent} />
  );

  return (
    <aside className="flex w-[248px] shrink-0 flex-col border-r border-line bg-canvas max-[1200px]:w-[220px]">
      <div className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-2 py-2.5">
        <SectionLabel>Views</SectionLabel>
        <nav className="flex flex-col gap-px" aria-label="Views">
          {item({ kind: "all" }, <Files size={15} />, "All found", counts.all)}
          {item({ kind: "deleted" }, <Trash2 size={15} />, "Deleted only", counts.deleted)}
          {showCarved && (
            <>
              <div className="flex items-center">
                <NavItem
                  active={sameView(view, { kind: "carved", category: null })}
                  onClick={() => setView({ kind: "carved", category: null })}
                  icon={<Layers size={15} />}
                  label="Raw carved"
                  count={counts.carved}
                  trailing={
                    <span
                      role="button"
                      tabIndex={-1}
                      aria-label={carvedOpen ? "Collapse" : "Expand"}
                      onClick={(e) => {
                        e.stopPropagation();
                        setCarvedOpen(!carvedOpen);
                      }}
                      className="-mr-1 ml-1 rounded p-0.5 text-subtle hover:bg-hover hover:text-fg"
                    >
                      <ChevronRight size={13} className={cx("transition-transform", carvedOpen && "rotate-90")} />
                    </span>
                  }
                />
              </div>
              {carvedOpen && (
                <>
                  {item({ kind: "carved", category: "photo" }, <ImageIcon size={14} />, "Photos", counts.carvedBy.photo, true)}
                  {item({ kind: "carved", category: "video" }, <Film size={14} />, "Videos", counts.carvedBy.video, true)}
                  {item({ kind: "carved", category: "document" }, <FileText size={14} />, "Documents", counts.carvedBy.document, true)}
                  {item({ kind: "carved", category: "archive" }, <Archive size={14} />, "Archives", counts.carvedBy.archive, true)}
                  {item({ kind: "carved", category: "audio" }, <Music2 size={14} />, "Audio", counts.carvedBy.audio, true)}
                </>
              )}
            </>
          )}
          {showCheckpoints && item({ kind: "checkpoints" }, <History size={15} />, "Checkpoints & snapshots", counts.checkpoints)}
          {item({ kind: "lost" }, <FolderSearch size={15} />, "Lost folders", counts.lost)}
        </nav>

        <SectionLabel className="mt-4">Folders</SectionLabel>
        <FolderTree />
      </div>
    </aside>
  );
}

function SectionLabel({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("px-2 pb-1 text-[11.5px] font-semibold text-subtle", className)}>{children}</div>;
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
        active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg",
      )}
    >
      <span className={cx("shrink-0", active ? "text-accent" : "text-subtle")}>{icon}</span>
      <span className="min-w-0 flex-1 truncate">{label}</span>
      <span className={cx("tnum font-mono text-[11px]", count === 0 ? "text-subtle/60" : active ? "text-fg" : "text-subtle")}>{formatCount(count)}</span>
      {trailing}
    </button>
  );
}

function FolderTree() {
  const entries = useApp((s) => s.entries);
  const children = useApp((s) => s.children);
  useApp((s) => s.rev);
  const { root } = roots(entries, children);
  const { totals, selected } = useFolderSelection();
  if (!root) return <div className="px-2 py-2 text-[12px] text-subtle">Folders appear here as the scan finds them.</div>;
  return (
    <div role="tree" aria-label="Folders" className="flex flex-col gap-px">
      <TreeNode id={root.id} depth={0} totals={totals} selected={selected} label="Volume root" defaultOpen />
    </div>
  );
}

const TreeNode = memo(function TreeNode({
  id,
  depth,
  totals,
  selected,
  label,
  defaultOpen,
}: {
  id: string;
  depth: number;
  totals: Map<string, number>;
  selected: Map<string, number>;
  label?: string;
  defaultOpen?: boolean;
}) {
  const entry = useApp((s) => s.entries.get(id));
  const children = useApp((s) => s.children);
  const entries = useApp((s) => s.entries);
  const folderId = useApp((s) => s.folderId);
  const openFolder = useApp((s) => s.openFolder);
  const toggleSelect = useApp((s) => s.toggleSelect);
  const [open, setOpen] = useState(!!defaultOpen || depth < 1);
  // Reveal the active folder: expand every ancestor of it.
  const isAncestor = useApp((s) => {
    let cur = s.folderId ? s.entries.get(s.folderId)?.parentId : null;
    while (cur) {
      if (cur === id) return true;
      cur = s.entries.get(cur)?.parentId ?? null;
    }
    return false;
  });
  useEffect(() => {
    if (isAncestor) setOpen(true);
  }, [isAncestor]);
  if (!entry) return null;
  const subfolders = (children.get(id) ?? [])
    .map((c) => entries.get(c)!)
    .filter((e) => e && e.kind === "folder")
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
  const total = totals.get(id) ?? 0;
  const sel = selected.get(id) ?? 0;
  const active = folderId === id;

  return (
    <div role="treeitem" aria-expanded={subfolders.length ? open : undefined} aria-selected={active}>
      <div
        onClick={() => openFolder(id)}
        className={cx("group flex h-7 cursor-default items-center gap-1.5 rounded-[7px] pr-2 text-[13px] transition-colors", active ? "bg-accent-soft text-fg" : "text-muted hover:bg-hover hover:text-fg")}
        style={{ paddingLeft: 4 + depth * 14 }}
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
        subfolders.map((f) => <TreeNode key={f.id} id={f.id} depth={depth + 1} totals={totals} selected={selected} />)}
    </div>
  );
});
