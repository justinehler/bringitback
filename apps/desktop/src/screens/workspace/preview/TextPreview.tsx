import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Search, WrapText, X } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { Button, IconButton, cx } from "@/components/ui";
import { formatCount } from "@/lib/format";
import { highlight, TOK_CLASS } from "@/lib/highlight";

type TextPayload = Extract<PreviewPayload, { kind: "text" }>;
const INITIAL_LINES = 800;

export function TextPreview({ p, partial, fullViewport = false }: { p: TextPayload; partial?: boolean; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const [wrap, setWrap] = useState(true);
  const [lineLimit, setLineLimit] = useState(INITIAL_LINES);
  const [copied, setCopied] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const lines = useMemo(() => highlight(p.text, p.language), [p.text, p.language]);
  const rawLines = useMemo(() => p.text.split("\n"), [p.text]);

  const langLabel =
    p.language === "markdown"
      ? "Markdown"
      : p.language === "json"
        ? "JSON"
        : p.language === "typescript"
          ? "TypeScript"
          : p.language === "rust"
            ? "Rust"
            : p.language === "csv"
              ? "CSV"
              : t("detail.plainText");

  const q = query.trim().toLowerCase();
  const filteredIndices = useMemo(() => {
    if (!q) return null;
    const hits: number[] = [];
    for (let i = 0; i < rawLines.length; i++) {
      if (rawLines[i]!.toLowerCase().includes(q)) hits.push(i);
    }
    return hits;
  }, [rawLines, q]);

  const totalCount = filteredIndices ? filteredIndices.length : lines.length;
  const visibleCount = Math.min(totalCount, lineLimit);
  const remaining = Math.max(0, totalCount - visibleCount);
  const gutter = String(lines.length).length;

  const copyAll = async () => {
    try {
      await navigator.clipboard.writeText(p.text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable in restricted webview contexts.
    }
  };

  return (
    <div className={cx("flex flex-col overflow-hidden rounded-[9px] border border-line", fullViewport && "min-h-0 flex-1")}>
      <div className="flex h-8 shrink-0 items-center gap-1.5 border-b border-line bg-sunken/60 pe-1 ps-3">
        <span className="flex-1 truncate text-[11.5px] text-muted">
          {langLabel}
          <span className="ms-2 font-mono text-subtle">
            {filteredIndices ? `${formatCount(filteredIndices.length)} / ` : ""}
            {t("common.lineCount", { count: lines.length })}
          </span>
        </span>
        <IconButton size="sm" label={searchOpen ? t("detail.hideSearch") : t("detail.findInFile")} active={searchOpen} onClick={() => setSearchOpen((v) => !v)}>
          <Search size={13} />
        </IconButton>
        <IconButton size="sm" label={copied ? t("common.copied") : t("detail.copyPreviewText")} onClick={() => void copyAll()}>
          {copied ? <Check size={13} className="text-intact" /> : <Copy size={13} />}
        </IconButton>
        <IconButton size="sm" label={wrap ? t("detail.dontWrapLines") : t("detail.wrapLines")} active={wrap} onClick={() => setWrap(!wrap)}>
          <WrapText size={14} />
        </IconButton>
      </div>
      {searchOpen && (
        <div className="flex shrink-0 items-center gap-1.5 border-b border-line bg-surface px-2.5 py-1.5">
          <Search size={12} className="shrink-0 text-subtle" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setLineLimit(INITIAL_LINES);
            }}
            placeholder={t("detail.filterLinesPlaceholder")}
            className="min-w-0 flex-1 bg-transparent text-[12px] text-fg outline-none placeholder:text-subtle"
          />
          {query && (
            <button type="button" onClick={() => setQuery("")} className="text-subtle hover:text-fg" aria-label={t("detail.clearFilter")}>
              <X size={12} />
            </button>
          )}
        </div>
      )}
      <pre
        dir="ltr"
        className={cx(
          "scroll-quiet overflow-auto bg-surface py-2 font-mono text-[11.5px] leading-[1.6]",
          fullViewport ? "min-h-0 flex-1" : "max-h-[62vh]",
          wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre",
        )}
        data-selectable
      >
        {Array.from({ length: visibleCount }, (_, idx) => {
          const lineIdx = filteredIndices ? filteredIndices[idx]! : idx;
          const toks = lines[lineIdx] ?? [];
          return (
            <div key={lineIdx} className="flex">
              <span className="sticky left-0 shrink-0 bg-surface pr-3 pl-3 text-right text-subtle/70 select-none" style={{ minWidth: `${gutter + 2.5}ch` }}>
                {lineIdx + 1}
              </span>
              <code className="min-w-0 flex-1 pr-3">
                {toks.length === 0 || (toks.length === 1 && toks[0]!.t === "")
                  ? "\u200B"
                  : toks.map((t, j) => (
                      <span key={j} className={t.c ? TOK_CLASS[t.c] : undefined}>
                        {t.t}
                      </span>
                    ))}
              </code>
            </div>
          );
        })}
        {filteredIndices && filteredIndices.length === 0 && (
          <div className="px-4 py-6 text-center font-sans text-[12px] text-subtle">{t("detail.noLinesMatch", { query })}</div>
        )}
        {remaining > 0 && (
          <div className="mx-3 mt-2 border-t border-line pt-2 font-sans">
            <Button size="sm" variant="ghost" onClick={() => setLineLimit((n) => n + INITIAL_LINES)}>
              {t("detail.showMoreLines", { shown: formatCount(Math.min(remaining, INITIAL_LINES)), remaining: formatCount(remaining) })}
            </Button>
          </div>
        )}
        {p.truncated && (
          <div
            className={cx(
              "mx-3 mt-2 border-t border-dashed pt-1.5 font-sans text-[11.5px]",
              partial ? "border-overwritten text-overwritten" : "border-line-strong text-muted",
            )}
          >
            {partial ? t("detail.truncatedPartialNote") : t("detail.truncatedPreviewNote")}
          </div>
        )}
      </pre>
    </div>
  );
}
