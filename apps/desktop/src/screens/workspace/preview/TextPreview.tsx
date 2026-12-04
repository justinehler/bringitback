import { useMemo, useState } from "react";
import { WrapText } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { Button, IconButton, cx } from "@/components/ui";
import { highlight, TOK_CLASS } from "@/lib/highlight";

type TextPayload = Extract<PreviewPayload, { kind: "text" }>;
const LANG_LABEL = { markdown: "Markdown", json: "JSON", typescript: "TypeScript", rust: "Rust", plain: "Plain text", csv: "CSV" } as const;
const INITIAL_LINES = 800;

export function TextPreview({ p, partial }: { p: TextPayload; partial?: boolean }) {
  const [wrap, setWrap] = useState(true);
  const [lineLimit, setLineLimit] = useState(INITIAL_LINES);
  const lines = useMemo(() => highlight(p.text, p.language), [p.text, p.language]);
  const visible = lines.slice(0, lineLimit);
  const remaining = Math.max(0, lines.length - visible.length);
  const gutter = String(lines.length).length;

  return (
    <div className="overflow-hidden rounded-[9px] border border-line">
      <div className="flex h-8 items-center gap-2 border-b border-line bg-sunken/60 pr-1 pl-3">
        <span className="flex-1 text-[11.5px] text-muted">
          {LANG_LABEL[p.language]}
          <span className="ml-2 font-mono text-subtle">{lines.length.toLocaleString("en-US")} lines</span>
        </span>
        <IconButton size="sm" label={wrap ? "Don't wrap lines" : "Wrap lines"} active={wrap} onClick={() => setWrap(!wrap)}>
          <WrapText size={14} />
        </IconButton>
      </div>
      <pre className={cx("scroll-quiet max-h-[440px] overflow-auto bg-surface py-2 font-mono text-[11.5px] leading-[1.6]", wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre")} data-selectable>
        {visible.map((toks, i) => (
          <div key={i} className="flex">
            <span className="sticky left-0 shrink-0 bg-surface pr-3 pl-3 text-right text-subtle/70 select-none" style={{ minWidth: `${gutter + 2.5}ch` }}>
              {i + 1}
            </span>
            <code className="min-w-0 flex-1 pr-3">
              {toks.length === 0 || (toks.length === 1 && toks[0]!.t === "") ? "\u200B" : toks.map((t, j) => <span key={j} className={t.c ? TOK_CLASS[t.c] : undefined}>{t.t}</span>)}
            </code>
          </div>
        ))}
        {remaining > 0 && (
          <div className="mx-3 mt-2 border-t border-line pt-2 font-sans">
            <Button size="sm" variant="ghost" onClick={() => setLineLimit((n) => n + INITIAL_LINES)}>
              Show {Math.min(remaining, INITIAL_LINES).toLocaleString("en-US")} more lines ({remaining.toLocaleString("en-US")} remaining)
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
            {partial ? "The rest of this file may be damaged or overwritten." : "Preview limited to the first 256 KB — recover the file to view all of it."}
          </div>
        )}
      </pre>
    </div>
  );
}
