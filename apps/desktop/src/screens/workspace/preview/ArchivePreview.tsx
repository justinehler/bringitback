import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, File, Folder, Lock, Search, X } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { Button, cx } from "@/components/ui";
import { formatBytes, formatCount, formatDate, isolateLtr } from "@/lib/format";

type ArchivePayload = Extract<PreviewPayload, { kind: "archive" }>;

const FORMAT_LABEL: Record<ArchivePayload["format"], string> = { zip: "ZIP", tar: "TAR", tgz: "TAR.GZ", gzip: "GZIP" };
const INITIAL_ROWS = 300;
const FILTER_MIN_ENTRIES = 12;

/** Splits "a/b/c.txt" into its folder ("a/b/") and name ("c.txt"); folders keep their trailing slash. */
function splitPath(path: string, isDir: boolean): [string, string] {
  const trimmed = isDir ? path.replace(/\/+$/, "") : path;
  const i = trimmed.lastIndexOf("/");
  const name = i >= 0 ? trimmed.slice(i + 1) : trimmed;
  return [i >= 0 ? trimmed.slice(0, i + 1) : "", isDir ? `${name}/` : name];
}

/** Lists the members of a ZIP, TAR or gzip file without extracting anything. */
export function ArchivePreview({ p, fullViewport = false }: { p: ArchivePayload; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(INITIAL_ROWS);
  const q = query.trim().toLowerCase();
  const rows = useMemo(() => (q ? p.entries.filter((e) => e.path.toLowerCase().includes(q)) : p.entries), [p.entries, q]);
  const encrypted = useMemo(() => p.entries.filter((e) => e.encrypted && !e.isDir).length, [p.entries]);
  const visible = rows.slice(0, limit);
  const remaining = rows.length - visible.length;

  return (
    <div className={cx("flex flex-col gap-2.5", fullViewport && "min-h-0 flex-1")}>
      {p.warnings.length > 0 && (
        <div className="flex flex-col gap-1 rounded-[9px] border border-partial/25 bg-partial-soft px-3 py-2 text-[12px] text-fg">
          {p.warnings.map((w) => (
            <div key={w} className="flex items-start gap-2">
              <AlertTriangle size={13} className="mt-0.5 shrink-0 text-partial" />
              <span className="min-w-0">{w}</span>
            </div>
          ))}
        </div>
      )}

      <div className={cx("flex flex-col overflow-hidden rounded-[9px] border border-line", fullViewport && "min-h-0 flex-1")}>
        <div className="flex h-8 shrink-0 items-center gap-2 border-b border-line bg-sunken/60 px-3">
          <span className="inline-flex h-[18px] items-center rounded-[4px] border border-line-strong px-1.5 font-mono text-[10px] font-semibold tracking-wide text-muted" dir="ltr">
            {FORMAT_LABEL[p.format]}
          </span>
          <span className="tnum min-w-0 flex-1 truncate text-[11.5px] text-muted">
            {t("archivePreview.items", { count: p.totalEntries })}
            <span className="mx-1.5 text-subtle">·</span>
            <span dir="ltr">{formatBytes(p.totalSize)}</span>
            {encrypted > 0 && (
              <>
                <span className="mx-1.5 text-subtle">·</span>
                <span className="text-partial">{t("archivePreview.encryptedCount", { count: encrypted })}</span>
              </>
            )}
          </span>
        </div>

        {p.entries.length >= FILTER_MIN_ENTRIES && (
          <div className="flex shrink-0 items-center gap-1.5 border-b border-line bg-surface px-2.5 py-1.5">
            <Search size={12} className="shrink-0 text-subtle" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setLimit(INITIAL_ROWS);
              }}
              placeholder={t("archivePreview.filterPlaceholder")}
              aria-label={t("archivePreview.filterPlaceholder")}
              className="min-w-0 flex-1 bg-transparent text-[12px] text-fg outline-none placeholder:text-subtle"
            />
            {query && (
              <button type="button" onClick={() => setQuery("")} className="text-subtle hover:text-fg" aria-label={t("detail.clearFilter")}>
                <X size={12} />
              </button>
            )}
          </div>
        )}

        <ul className={cx("scroll-quiet overflow-y-auto bg-surface py-1", fullViewport ? "min-h-0 flex-1" : "max-h-[52vh]")} aria-label={t("archivePreview.contentsAria")}>
          {visible.map((e, i) => {
            const [dir, name] = splitPath(e.path, e.isDir);
            const ratio = e.compressedSize !== undefined && e.size > 0 ? Math.round((1 - e.compressedSize / e.size) * 100) : null;
            return (
              <li key={`${e.path}:${i}`} className="flex h-7 items-center gap-2 px-3 text-[12px] hover:bg-hover">
                {e.isDir ? (
                  <Folder size={13} className="shrink-0 text-accent/80" fill="currentColor" fillOpacity={0.16} strokeWidth={1.75} />
                ) : (
                  <File size={13} className="shrink-0 text-subtle" strokeWidth={1.75} />
                )}
                <span className="min-w-0 flex-1 truncate" dir="ltr" title={e.path} data-selectable>
                  {dir && <span className="text-subtle">{dir}</span>}
                  <span className={e.isDir ? "font-medium text-fg" : "text-fg"}>{name}</span>
                </span>
                {e.encrypted && (
                  <span title={t("archivePreview.encryptedTooltip")} className="inline-flex h-[17px] shrink-0 items-center gap-0.5 rounded-full bg-partial-soft px-1.5 text-[10.5px] font-medium text-partial">
                    <Lock size={9.5} strokeWidth={2.5} />
                    <span className="sr-only">{t("archivePreview.encrypted")}</span>
                  </span>
                )}
                {fullViewport && e.modified && <span className="hidden shrink-0 text-[11px] text-subtle sm:inline">{formatDate(e.modified)}</span>}
                {!e.isDir && (
                  <span
                    className="tnum w-[68px] shrink-0 text-end font-mono text-[11px] text-muted"
                    dir="ltr"
                    title={ratio !== null && ratio > 0 ? t("archivePreview.compressedTooltip", { size: isolateLtr(formatBytes(e.compressedSize!)), percent: ratio }) : undefined}
                  >
                    {formatBytes(e.size)}
                  </span>
                )}
              </li>
            );
          })}
          {rows.length === 0 && <li className="px-4 py-6 text-center text-[12px] text-subtle">{t("archivePreview.noMatches", { query })}</li>}
          {remaining > 0 && (
            <li className="mx-3 mt-1 border-t border-line pt-1.5">
              <Button size="sm" variant="ghost" onClick={() => setLimit((n) => n + INITIAL_ROWS)}>
                {t("common.showMoreRemaining", { shown: formatCount(Math.min(remaining, INITIAL_ROWS)), remaining: formatCount(remaining) })}
              </Button>
            </li>
          )}
        </ul>

        {p.truncated && (
          <div className="shrink-0 border-t border-dashed border-line-strong bg-surface px-3 py-1.5 text-[11.5px] text-muted">
            {t("archivePreview.truncated", { shown: formatCount(p.entries.length), total: formatCount(p.totalEntries) })}
          </div>
        )}
      </div>
    </div>
  );
}
