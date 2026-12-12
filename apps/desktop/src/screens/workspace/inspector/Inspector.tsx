import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { ChevronLeft, ChevronRight, CornerDownLeft } from "lucide-react";
import { bridge, type ExtentRun, type FsEntry, type FsMeta, type HexBlock, type HistoryPoint } from "@/api/bridge";
import { IconButton, Spinner, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDateTime, hex, isolateLtr } from "@/lib/format";
import { useApp } from "@/state/store";

export function Inspector({ entry, sessionId }: { entry: FsEntry; sessionId?: string }) {
  const { t } = useTranslation();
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

  const eventLabel = (event: HistoryPoint["event"]) =>
    event === "created" ? t("inspector.eventCreated") : event === "deleted" ? t("inspector.eventDeleted") : t("inspector.eventModified");

  return (
    <div className="flex flex-col gap-5">
      <Section title={t("inspector.fsRecord")}>
        <MetaTable entry={entry} />
      </Section>
      {history && history.length > 0 && (
        <Section title={t("inspector.history")}>
          <ol className="flex flex-col">
            {history.map((h, i) => (
              <li key={i} className="relative flex gap-3 pb-2.5 ps-4 last:pb-0">
                <span className={cx("absolute top-[5px] start-0 size-[7px] rounded-full", h.event === "deleted" ? "bg-overwritten" : h.event === "created" ? "bg-intact" : "bg-active")} />
                {i < history.length - 1 && <span className="absolute top-3.5 bottom-0 start-[3px] w-px bg-line-strong" />}
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline justify-between gap-2 text-[12px]">
                    <span className="font-medium">{eventLabel(h.event)}</span>
                    <span className="font-mono text-[10.5px] text-subtle" dir="ltr">
                      xid {formatCount(h.xid)}
                    </span>
                  </div>
                  <div className="text-[11.5px] text-muted">
                    {formatDateTime(h.timestamp)}
                    <span className="ms-2 font-mono text-subtle" dir="ltr">
                      {formatBytes(h.size)}
                    </span>
                  </div>
                </div>
              </li>
            ))}
          </ol>
        </Section>
      )}
      {entry.kind === "file" && (
        <Section title={t("inspector.extentMap")}>
          {extents === null ? <Spinner /> : <ExtentMap runs={extents} />}
        </Section>
      )}
      {entry.kind === "file" && entry.size > 0 && (
        <Section title={t("inspector.rawData")}>
          <HexViewer entry={entry} runs={extents ?? []} sessionId={sid} />
        </Section>
      )}
      {storeSession && (
        <Section title={t("inspector.diskMap")}>
          <DiskMap />
        </Section>
      )}
    </div>
  );
}

function DiskMap() {
  const { t } = useTranslation();
  const s = useApp((st) => st.session)!;
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const n = s.map.buckets;
  const maxHits = Math.max(1, ...s.map.hits);
  const bucketBytes = s.bytesTotal ? s.bytesTotal / n : 0;
  const scannedTo = s.bytesTotal ? (s.bytesScanned / s.bytesTotal) * n : 0;

  return (
    <div className="flex flex-col gap-1.5 rounded-[8px] border border-line bg-surface p-2.5">
      <div className="flex h-8 items-end gap-[1px]" dir="ltr" onMouseLeave={() => setHoverIdx(null)}>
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
            <span dir="ltr">
              {formatBytes(hoverIdx * bucketBytes)} – {formatBytes((hoverIdx + 1) * bucketBytes)}
            </span>
            <span>
              {t("common.fileCount", { count: s.map.hits[hoverIdx] ?? 0 })}
              {(s.map.damaged[hoverIdx] ?? 0) > 0 ? ` · ${t("inspector.damagedCount", { count: s.map.damaged[hoverIdx] ?? 0 })}` : ""}
            </span>
          </>
        ) : (
          <>
            <span dir="ltr">0 B</span>
            <span className="font-sans">{t("inspector.hoverSlices")}</span>
            <span dir="ltr">{formatBytes(s.bytesTotal)}</span>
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

function metaRows(m: FsMeta, t: TFunction): Array<[string, string]> {
  switch (m.fs) {
    case "apfs":
      return [
        [t("inspector.objectIdOid"), `${hex(m.oid)}  ${m.oid}`],
        [t("inspector.transactionXid"), formatCount(m.xid)],
        [t("inspector.inode"), formatCount(m.inode)],
        [t("inspector.parentInode"), formatCount(m.parentInode)],
        ...(m.cryptoId !== undefined ? ([[t("inspector.cryptoId"), hex(m.cryptoId)]] as Array<[string, string]>) : []),
        ...(m.flags.length ? ([[t("inspector.flags"), m.flags.join(", ")]] as Array<[string, string]>) : []),
      ];
    case "hfsplus":
      return [
        [t("inspector.cnid"), formatCount(m.cnid)],
        [t("inspector.parentCnid"), formatCount(m.parentCnid)],
      ];
    case "ntfs":
      return [
        [t("inspector.mftRecord"), `#${formatCount(m.mftRecord)}`],
        [t("inspector.sequence"), String(m.sequence)],
        [t("inspector.parentRecord"), `#${formatCount(m.parentRecord)}`],
        [t("inspector.attributes"), m.attributes.join(" ")],
      ];
    case "exfat":
      return [
        [t("inspector.firstCluster"), formatCount(m.firstCluster)],
        [t("inspector.entrySet"), t("inspector.entrySetCount", { count: m.entrySet })],
        [t("inspector.contiguousNoFatChain"), m.noFatChain ? t("common.yes") : t("common.no")],
      ];
    case "fat32":
      return [[t("inspector.firstCluster"), formatCount(m.firstCluster)]];
    case "ext4":
      return [
        [t("inspector.inode"), formatCount(m.inode)],
        [t("inspector.parentInode"), formatCount(m.parentInode)],
        [t("inspector.generation"), formatCount(m.generation)],
        [t("inspector.usesExtents"), m.extentsFlag ? t("common.yes") : t("common.no")],
      ];
    case "btrfs":
      return [
        [t("inspector.inode"), formatCount(m.inode)],
        [t("inspector.subvolume"), m.subvolume],
        [t("inspector.generation"), formatCount(m.generation)],
      ];
    case "xfs":
      return [
        [t("inspector.inode"), formatCount(m.inode)],
        [t("inspector.parentInode"), formatCount(m.parentInode)],
        ...(m.agNumber !== undefined ? ([[t("inspector.allocationGroup"), String(m.agNumber)]] as Array<[string, string]>) : []),
      ];
    case "zfs":
      return [
        [t("inspector.objectId"), formatCount(m.object)],
        [t("inspector.dataset"), m.dataset],
        [t("inspector.transactionGroup"), formatCount(m.txg)],
      ];
    case "raw":
      return [
        [t("inspector.signature"), m.signature],
        [t("inspector.deviceOffset"), `${hex(m.offset)}  ${formatCount(m.offset)}`],
      ];
  }
}

function MetaTable({ entry }: { entry: FsEntry }) {
  const { t } = useTranslation();
  const rows: Array<[string, string]> = [...metaRows(entry.meta, t)];
  const s = entry.source;
  if (s.tier === "deletedRecord" || s.tier === "orphan") rows.push([t("inspector.foundIn"), s.detail]);
  if (s.tier === "checkpoint") rows.push([t("inspector.foundIn"), t("source.checkpoint", { xid: formatCount(s.xid) })]);
  if (s.tier === "snapshot") rows.push([t("inspector.foundIn"), s.name]);
  if (s.tier === "carved") rows.push([t("inspector.carveConfidence"), s.confidence]);
  rows.push([t("inspector.logicalSize"), t("common.byteCount", { count: entry.size })]);
  if (entry.contentStatus) {
    const statusText =
      entry.contentStatus === "verified"
        ? t("health.verified")
        : entry.contentStatus === "zeroedTrim"
          ? t("health.zeroedTrim")
          : entry.contentStatus === "headerMismatch"
            ? t("health.headerMismatch")
            : t("health.unreadable");
    rows.push([t("inspector.contentCheck"), statusText]);
  }
  if (entry.health !== "intact") rows.push([t("inspector.recoverable"), `${Math.round(entry.recoverable * 100)}%`]);
  return (
    <dl className="grid grid-cols-[minmax(110px,auto)_1fr] overflow-hidden rounded-[8px] border border-line text-[12px]">
      {rows.map(([k, v], i) => (
        <div key={k} className={cx("contents", i % 2 === 1 && "[&>*]:bg-hover/50")}>
          <dt className="border-b border-line px-2.5 py-1.5 text-subtle">{k}</dt>
          <dd className="truncate border-b border-line px-2.5 py-1.5 font-mono text-[11.5px] text-fg" data-selectable dir="ltr" title={v}>
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

const EXTENT_PAGE = 200;

function ExtentMap({ runs }: { runs: ExtentRun[] }) {
  const { t } = useTranslation();
  const [limit, setLimit] = useState(EXTENT_PAGE);
  const total = runs.reduce((s, r) => s + r.length, 0);
  if (!runs.length) return <div className="text-[12px] text-muted">{t("inspector.noDataBlocks")}</div>;
  const intact = runs.filter((r) => r.state === "intact").reduce((s, r) => s + r.length, 0);
  const barRuns = runs.slice(0, 256);
  const tableRuns = runs.slice(0, limit);
  const remaining = Math.max(0, runs.length - tableRuns.length);
  return (
    <div className="flex flex-col gap-2">
      {total > 0 && (
        <div className="flex h-5 overflow-hidden rounded-[5px] ring-1 ring-line" dir="ltr">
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
        <span>{t("common.extentCount", { count: runs.length })}</span>
        <span className="font-mono">{t("inspector.intactOfTotal", { intact: isolateLtr(formatBytes(intact)), total: isolateLtr(formatBytes(total)) })}</span>
      </div>
      <div className="overflow-hidden rounded-[8px] border border-line" dir="ltr">
        <table className="w-full font-mono text-[11px]">
          <thead className="bg-sunken/60 text-left font-sans text-[11px] text-subtle">
            <tr>
              <th className="px-2.5 py-1.5 font-medium">{t("inspector.fileOffset")}</th>
              <th className="px-2.5 py-1.5 font-medium">{t("inspector.diskOffset")}</th>
              <th className="px-2.5 py-1.5 text-right font-medium">{t("inspector.length")}</th>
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
            {t("common.showMoreRemaining", { shown: formatCount(Math.min(remaining, EXTENT_PAGE)), remaining: formatCount(remaining) })}
          </button>
        )}
      </div>
    </div>
  );
}

const PAGE = 512;

function HexViewer({ entry, runs, sessionId }: { entry: FsEntry; runs: ExtentRun[]; sessionId?: string }) {
  const { t } = useTranslation();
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
    <div className="overflow-hidden rounded-[8px] border border-line" dir="ltr">
      <div className="flex items-center gap-1 border-b border-line bg-sunken/60 px-1.5 py-1">
        <IconButton size="sm" label={t("inspector.previousBlock")} disabled={offset === 0} onClick={() => go(offset - PAGE)}>
          <ChevronLeft size={14} />
        </IconButton>
        <IconButton size="sm" label={t("inspector.nextBlock")} disabled={offset >= maxOffset} onClick={() => go(offset + PAGE)}>
          <ChevronRight size={14} />
        </IconButton>
        <form
          className="ml-1 flex h-6 flex-1 items-center gap-1 rounded-[6px] border border-line bg-surface px-1.5 focus-within:border-accent"
          onSubmit={(e) => {
            e.preventDefault();
            submitJump();
          }}
        >
          <input value={jump} onChange={(e) => setJump(e.target.value)} placeholder={t("inspector.goToOffsetPlaceholder")} aria-label={t("inspector.goToOffsetAria")} className="min-w-0 flex-1 bg-transparent font-mono text-[11px] outline-none placeholder:font-sans placeholder:text-subtle" />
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
        <span>{block?.physicalOffset != null ? `disk ${hex(block.physicalOffset)}` : t("inspector.diskOffsetUnknown")}</span>
      </div>
    </div>
  );
}
