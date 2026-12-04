import { useEffect, useMemo, useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight, CornerDownLeft } from "lucide-react";
import { bridge, type ExtentRun, type FsEntry, type FsMeta, type HexBlock, type HistoryPoint } from "@/api/bridge";
import { IconButton, Spinner, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDateTime, hex } from "@/lib/format";
import { useApp } from "@/state/store";

export function Inspector({ entry, sessionId }: { entry: FsEntry; sessionId?: string }) {
  const storeSession = useApp((s) => s.session);
  const sid = sessionId ?? storeSession?.id ?? "";
  const [extents, setExtents] = useState<ExtentRun[] | null>(null);
  const [history, setHistory] = useState<HistoryPoint[] | null>(null);

  useEffect(() => {
    if (!sid) return;
    let live = true;
    setExtents(null);
    setHistory(null);
    void bridge()
      .getExtents(sid, entry.id)
      .then((x) => live && setExtents(x))
      .catch(() => live && setExtents([]));
    void bridge()
      .getHistory(sid, entry.id)
      .then((x) => live && setHistory(x))
      .catch(() => live && setHistory([]));
    return () => {
      live = false;
    };
  }, [sid, entry.id]);

  return (
    <div className="flex flex-col gap-5">
      <Section title="File-system record">
        <MetaTable entry={entry} />
      </Section>
      {history && history.length > 0 && (
        <Section title="History">
          <ol className="flex flex-col">
            {history.map((h, i) => (
              <li key={i} className="relative flex gap-3 pb-2.5 pl-4 last:pb-0">
                <span className={cx("absolute top-[5px] left-0 size-[7px] rounded-full", h.event === "deleted" ? "bg-overwritten" : h.event === "created" ? "bg-intact" : "bg-active")} />
                {i < history.length - 1 && <span className="absolute top-3.5 bottom-0 left-[3px] w-px bg-line-strong" />}
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline justify-between gap-2 text-[12px]">
                    <span className="font-medium capitalize">{h.event}</span>
                    <span className="font-mono text-[10.5px] text-subtle">xid {h.xid.toLocaleString("en-US")}</span>
                  </div>
                  <div className="text-[11.5px] text-muted">
                    {formatDateTime(h.timestamp)}
                    <span className="ml-2 font-mono text-subtle">{formatBytes(h.size)}</span>
                  </div>
                </div>
              </li>
            ))}
          </ol>
        </Section>
      )}
      {entry.kind === "file" && (
        <Section title="Extent map">
          {extents === null ? <Spinner /> : <ExtentMap runs={extents} />}
        </Section>
      )}
      {entry.kind === "file" && entry.size > 0 && (
        <Section title="Raw data">
          <HexViewer entry={entry} runs={extents ?? []} sessionId={sid} />
        </Section>
      )}
      {storeSession && (
        <Section title="Disk map">
          <DiskMap />
        </Section>
      )}
    </div>
  );
}

function DiskMap() {
  const s = useApp((st) => st.session)!;
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const n = s.map.buckets;
  const maxHits = Math.max(1, ...s.map.hits);
  const bucketBytes = s.bytesTotal ? s.bytesTotal / n : 0;
  const scannedTo = s.bytesTotal ? (s.bytesScanned / s.bytesTotal) * n : 0;

  return (
    <div className="flex flex-col gap-1.5 rounded-[8px] border border-line bg-surface p-2.5">
      <div className="flex h-8 items-end gap-[1px]" onMouseLeave={() => setHoverIdx(null)}>
        {Array.from({ length: n }, (_, i) => {
          const hits = s.map.hits[i] ?? 0;
          const dmg = s.map.damaged[i] ?? 0;
          const scanned = i < scannedTo;
          const hPct = hits > 0 ? Math.max(14, (Math.log(1 + hits) / Math.log(1 + maxHits)) * 100) : 10;
          return (
            <div
              key={i}
              onMouseEnter={() => setHoverIdx(i)}
              className={cx(
                "flex-1 rounded-t-[1px] transition-opacity",
                hits > 0 ? (dmg > 0 ? "bg-partial/85" : "bg-intact/80") : scanned ? "bg-line-strong" : "bg-line/70",
                hoverIdx !== null && hoverIdx !== i && "opacity-45",
              )}
              style={{ height: `${hPct}%` }}
            />
          );
        })}
      </div>
      <div className="flex justify-between font-mono text-[10.5px] text-subtle">
        {hoverIdx !== null ? (
          <>
            <span>
              {formatBytes(hoverIdx * bucketBytes)} – {formatBytes((hoverIdx + 1) * bucketBytes)}
            </span>
            <span>
              {formatCount(s.map.hits[hoverIdx] ?? 0)} files
              {(s.map.damaged[hoverIdx] ?? 0) > 0 ? ` · ${formatCount(s.map.damaged[hoverIdx] ?? 0)} damaged` : ""}
            </span>
          </>
        ) : (
          <>
            <span>0 B</span>
            <span>Hover slices for sector density</span>
            <span>{formatBytes(s.bytesTotal)}</span>
          </>
        )}
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-[12px] font-semibold text-muted">{title}</h3>
      {children}
    </section>
  );
}

function metaRows(m: FsMeta): Array<[string, string]> {
  switch (m.fs) {
    case "apfs":
      return [
        ["Object ID (oid)", `${hex(m.oid)}  ${m.oid}`],
        ["Transaction (xid)", m.xid.toLocaleString("en-US")],
        ["Inode", m.inode.toLocaleString("en-US")],
        ["Parent inode", m.parentInode.toLocaleString("en-US")],
        ...(m.cryptoId !== undefined ? ([["Crypto ID", hex(m.cryptoId)]] as Array<[string, string]>) : []),
        ...(m.flags.length ? ([["Flags", m.flags.join(", ")]] as Array<[string, string]>) : []),
      ];
    case "hfsplus":
      return [
        ["Catalog node ID", m.cnid.toLocaleString("en-US")],
        ["Parent CNID", m.parentCnid.toLocaleString("en-US")],
      ];
    case "ntfs":
      return [
        ["MFT record", `#${m.mftRecord.toLocaleString("en-US")}`],
        ["Sequence", String(m.sequence)],
        ["Parent record", `#${m.parentRecord.toLocaleString("en-US")}`],
        ["Attributes", m.attributes.join(" ")],
      ];
    case "exfat":
      return [
        ["First cluster", m.firstCluster.toLocaleString("en-US")],
        ["Entry set", `${m.entrySet} entries`],
        ["Contiguous (NoFatChain)", m.noFatChain ? "Yes" : "No"],
      ];
    case "fat32":
      return [["First cluster", m.firstCluster.toLocaleString("en-US")]];
    case "ext4":
      return [
        ["Inode", m.inode.toLocaleString("en-US")],
        ["Parent inode", m.parentInode.toLocaleString("en-US")],
        ["Generation", m.generation.toLocaleString("en-US")],
        ["Uses extents", m.extentsFlag ? "Yes" : "No"],
      ];
    case "btrfs":
      return [
        ["Inode", m.inode.toLocaleString("en-US")],
        ["Subvolume", m.subvolume],
        ["Generation", m.generation.toLocaleString("en-US")],
      ];
    case "xfs":
      return [
        ["Inode", m.inode.toLocaleString("en-US")],
        ["Parent inode", m.parentInode.toLocaleString("en-US")],
        ...(m.agNumber !== undefined ? ([["Allocation group", String(m.agNumber)]] as Array<[string, string]>) : []),
      ];
    case "zfs":
      return [
        ["Object ID", m.object.toLocaleString("en-US")],
        ["Dataset", m.dataset],
        ["Transaction group", m.txg.toLocaleString("en-US")],
      ];
    case "raw":
      return [
        ["Signature", m.signature],
        ["Device offset", `${hex(m.offset)}  ${m.offset.toLocaleString("en-US")}`],
      ];
  }
}

function MetaTable({ entry }: { entry: FsEntry }) {
  const rows: Array<[string, string]> = [...metaRows(entry.meta)];
  const s = entry.source;
  if (s.tier === "deletedRecord" || s.tier === "orphan") rows.push(["Found in", s.detail]);
  if (s.tier === "checkpoint") rows.push(["Found in", `Checkpoint xid ${s.xid.toLocaleString("en-US")}`]);
  if (s.tier === "snapshot") rows.push(["Found in", s.name]);
  if (s.tier === "carved") rows.push(["Carve confidence", s.confidence]);
  rows.push(["Logical size", `${entry.size.toLocaleString("en-US")} bytes`]);
  if (entry.contentStatus) {
    const statusText =
      entry.contentStatus === "verified"
        ? "Verified"
        : entry.contentStatus === "zeroedTrim"
          ? "Zeroed (TRIM)"
          : entry.contentStatus === "headerMismatch"
            ? "Header mismatch"
            : "Unreadable";
    rows.push(["Content check", statusText]);
  }
  if (entry.health !== "intact") rows.push(["Recoverable", `${Math.round(entry.recoverable * 100)}%`]);
  return (
    <dl className="grid grid-cols-[minmax(110px,auto)_1fr] overflow-hidden rounded-[8px] border border-line text-[12px]">
      {rows.map(([k, v], i) => (
        <div key={k} className={cx("contents", i % 2 === 1 && "[&>*]:bg-hover/50")}>
          <dt className="border-b border-line px-2.5 py-1.5 text-subtle">{k}</dt>
          <dd className="truncate border-b border-line px-2.5 py-1.5 font-mono text-[11.5px] text-fg" data-selectable title={v}>
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

const EXTENT_PAGE = 200;

function ExtentMap({ runs }: { runs: ExtentRun[] }) {
  const [limit, setLimit] = useState(EXTENT_PAGE);
  const total = runs.reduce((s, r) => s + r.length, 0);
  if (!runs.length) return <div className="text-[12px] text-muted">No data blocks are mapped for this entry.</div>;
  const intact = runs.filter((r) => r.state === "intact").reduce((s, r) => s + r.length, 0);
  const barRuns = runs.slice(0, 256);
  const tableRuns = runs.slice(0, limit);
  const remaining = Math.max(0, runs.length - tableRuns.length);
  return (
    <div className="flex flex-col gap-2">
      {total > 0 && (
        <div className="flex h-5 overflow-hidden rounded-[5px] ring-1 ring-line">
          {barRuns.map((r, i) => (
            <div
              key={i}
              title={`${r.state}: ${formatBytes(r.length)} at ${hex(r.physicalOffset)}`}
              className={cx("h-full border-r border-surface last:border-r-0", r.state === "intact" ? "bg-intact/80" : r.state === "overwritten" ? "hatch-overwritten bg-overwritten-soft" : "bg-line-strong")}
              style={{ width: `${Math.max(1.5, (r.length / total) * 100)}%` }}
            />
          ))}
        </div>
      )}
      <div className="flex justify-between text-[11px] text-muted">
        <span>
          {formatCount(runs.length)} {runs.length === 1 ? "extent" : "extents"}
        </span>
        <span className="font-mono">
          {formatBytes(intact)} intact of {formatBytes(total)}
        </span>
      </div>
      <div className="overflow-hidden rounded-[8px] border border-line">
        <table className="w-full font-mono text-[11px]">
          <thead className="bg-sunken/60 text-left font-sans text-[11px] text-subtle">
            <tr>
              <th className="px-2.5 py-1.5 font-medium">File offset</th>
              <th className="px-2.5 py-1.5 font-medium">Disk offset</th>
              <th className="px-2.5 py-1.5 text-right font-medium">Length</th>
            </tr>
          </thead>
          <tbody>
            {tableRuns.map((r, i) => (
              <tr key={i} className="border-t border-line">
                <td className="px-2.5 py-1 text-muted">{hex(r.logicalOffset)}</td>
                <td className={cx("px-2.5 py-1", r.state === "overwritten" ? "text-overwritten" : "text-fg")} data-selectable>
                  {hex(r.physicalOffset)}
                </td>
                <td className="px-2.5 py-1 text-right text-muted">{formatBytes(r.length)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {remaining > 0 && (
          <button
            type="button"
            onClick={() => setLimit((n) => n + EXTENT_PAGE)}
            className="w-full border-t border-line bg-sunken/50 px-2.5 py-1.5 text-center font-sans text-[11.5px] text-muted hover:bg-hover hover:text-fg"
          >
            Show {Math.min(remaining, EXTENT_PAGE)} more ({formatCount(remaining)} remaining)
          </button>
        )}
      </div>
    </div>
  );
}

const PAGE = 512;

function HexViewer({ entry, runs, sessionId }: { entry: FsEntry; runs: ExtentRun[]; sessionId?: string }) {
  const storeSession = useApp((s) => s.session);
  const sid = sessionId ?? storeSession?.id ?? "";
  const [offset, setOffset] = useState(0);
  const [block, setBlock] = useState<HexBlock | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hover, setHover] = useState<number | null>(null);
  const [jump, setJump] = useState("");

  useEffect(() => setOffset(0), [entry.id]);
  useEffect(() => {
    if (!sid) return;
    let live = true;
    setBlock(null);
    setError(null);
    void bridge()
      .readHex(sid, entry.id, offset, PAGE)
      .then((b) => live && setBlock(b))
      .catch((err: unknown) => live && setError(err instanceof Error ? err.message : String(err)));
    return () => {
      live = false;
    };
  }, [sid, entry.id, offset]);

  const overwrittenAt = useMemo(() => {
    const set: Array<[number, number]> = runs.filter((r) => r.state === "overwritten").map((r) => [r.logicalOffset, r.logicalOffset + r.length]);
    return (pos: number) => set.some(([a, b]) => pos >= a && pos < b);
  }, [runs]);

  const maxOffset = Math.max(0, Math.floor((entry.size - 1) / PAGE) * PAGE);
  const go = (o: number) => setOffset(Math.max(0, Math.min(maxOffset, Math.floor(o / 16) * 16)));
  const submitJump = () => {
    const v = jump.trim().toLowerCase();
    const n = v.startsWith("0x") ? parseInt(v.slice(2), 16) : parseInt(v, 10);
    if (Number.isFinite(n)) go(n);
  };

  const rows: number[][] = [];
  if (block) for (let i = 0; i < block.bytes.length; i += 16) rows.push(Array.from(block.bytes.slice(i, i + 16)));

  return (
    <div className="overflow-hidden rounded-[8px] border border-line">
      <div className="flex items-center gap-1 border-b border-line bg-sunken/60 px-1.5 py-1">
        <IconButton size="sm" label="Previous block" disabled={offset === 0} onClick={() => go(offset - PAGE)}>
          <ChevronLeft size={14} />
        </IconButton>
        <IconButton size="sm" label="Next block" disabled={offset >= maxOffset} onClick={() => go(offset + PAGE)}>
          <ChevronRight size={14} />
        </IconButton>
        <form
          className="ml-1 flex h-6 flex-1 items-center gap-1 rounded-[6px] border border-line bg-surface px-1.5 focus-within:border-accent"
          onSubmit={(e) => {
            e.preventDefault();
            submitJump();
          }}
        >
          <input value={jump} onChange={(e) => setJump(e.target.value)} placeholder="Go to offset (0x… or decimal)" aria-label="Go to offset" className="min-w-0 flex-1 bg-transparent font-mono text-[11px] outline-none placeholder:font-sans placeholder:text-subtle" />
          <CornerDownLeft size={11} className="text-subtle" />
        </form>
      </div>
      <div className="scroll-quiet max-h-[320px] overflow-auto bg-surface py-1.5 font-mono text-[10.5px] leading-[1.65]" onMouseLeave={() => setHover(null)} data-selectable>
        {error ? (
          <div className="px-3 py-2 font-sans text-[12px] text-muted">{error}</div>
        ) : !block ? (
          <div className="px-3 py-2">
            <Spinner />
          </div>
        ) : (
          rows.map((row, ri) => {
            const base = block.offset + ri * 16;
            const dead = overwrittenAt(base);
            return (
              <div key={ri} className={cx("flex gap-3 border-l-2 px-2.5 whitespace-pre", dead ? "border-overwritten/70 bg-overwritten-soft/40" : "border-transparent")}>
                <span className="text-subtle">{base.toString(16).toUpperCase().padStart(8, "0")}</span>
                <span className="text-fg">
                  {row.map((b, i) => (
                    <span key={i} onMouseEnter={() => setHover(base + i)} className={cx(hover === base + i && "rounded-[2px] bg-accent-soft text-accent", b === 0 && hover !== base + i && "text-subtle/60", i === 8 && "ml-[1ch]")}>
                      {b.toString(16).toUpperCase().padStart(2, "0")}
                      {i < 15 ? " " : ""}
                    </span>
                  ))}
                </span>
                <span className="text-muted">
                  {row.map((b, i) => (
                    <span key={i} onMouseEnter={() => setHover(base + i)} className={cx(hover === base + i && "rounded-[2px] bg-accent-soft text-accent")}>
                      {b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "·"}
                    </span>
                  ))}
                </span>
              </div>
            );
          })
        )}
      </div>
      <div className="flex justify-between border-t border-line bg-sunken/60 px-2.5 py-1 font-mono text-[10.5px] text-subtle">
        <span>
          {hover !== null && block ? `offset ${hex(hover)}  byte ${hex(block.bytes[hover - block.offset] ?? 0, 2)}` : `${hex(offset)} – ${hex(Math.min(entry.size, offset + PAGE) - 1)}`}
        </span>
        <span>{block?.physicalOffset != null ? `disk ${hex(block.physicalOffset)}` : "disk offset unknown"}</span>
      </div>
    </div>
  );
}
