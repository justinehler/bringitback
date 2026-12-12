import { useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, FileText, Presentation, Sheet } from "lucide-react";
import type { OfficePreviewSection, PreviewPayload } from "@/api/bridge";
import { cx } from "@/components/ui";
import { formatCount } from "@/lib/format";

type OfficePayload = Extract<PreviewPayload, { kind: "office" }>;

const FORMAT_META: Record<OfficePayload["format"], { icon: typeof FileText; labelKey: string; tint: string }> = {
  document: { icon: FileText, labelKey: "officePreview.document", tint: "text-[#3b7dd8] dark:text-[#79a8f0]" },
  spreadsheet: { icon: Sheet, labelKey: "officePreview.spreadsheet", tint: "text-[#2f9c5f] dark:text-[#5cc48a]" },
  presentation: { icon: Presentation, labelKey: "officePreview.presentation", tint: "text-[#d2672b] dark:text-[#f0955e]" },
};

/** Readable text of a Word, Excel or PowerPoint file, extracted by the engine (no macros, no layout). */
export function OfficePreview({ p, fullViewport = false }: { p: OfficePayload; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const meta = FORMAT_META[p.format];
  const Icon = meta.icon;
  const countLabel =
    p.format === "spreadsheet"
      ? t("officePreview.sheetCount", { count: p.sections.length })
      : p.format === "presentation"
        ? t("officePreview.slideCount", { count: p.sections.length })
        : t("officePreview.sectionCount", { count: p.sections.length });
  const empty = p.sections.every((s) => s.paragraphs.length === 0 && !(s.rows && s.rows.length > 0));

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
          <Icon size={13} className={cx("shrink-0", meta.tint)} strokeWidth={1.9} />
          <span className="text-[11.5px] font-medium text-fg">{t(meta.labelKey)}</span>
          {!empty && <span className="tnum truncate text-[11.5px] text-subtle">{countLabel}</span>}
        </div>

        {empty ? (
          <div className="bg-surface px-4 py-8 text-center text-[12.5px] text-muted">{t("officePreview.noText")}</div>
        ) : p.format === "spreadsheet" ? (
          <SpreadsheetBody p={p} fullViewport={fullViewport} />
        ) : (
          <div className={cx("scroll-quiet overflow-y-auto bg-surface px-4 py-3.5", fullViewport ? "min-h-0 flex-1" : "max-h-[56vh]")} data-selectable>
            {p.title && (
              <h3 className="mb-3 text-[15px] leading-snug font-semibold text-fg" dir="auto">
                {p.title}
              </h3>
            )}
            {p.format === "presentation" ? (
              <ol className="flex flex-col gap-2.5">
                {p.sections.map((s, i) => (
                  <li key={i} className="rounded-[8px] border border-line px-3 py-2.5">
                    <div className="mb-1 text-[11px] font-semibold text-subtle">{s.title?.trim() || t("officePreview.slideN", { n: i + 1 })}</div>
                    {s.paragraphs.map((para, j) => (
                      <p key={j} dir="auto" className={cx("text-[12.5px] leading-relaxed", j === 0 ? "font-medium text-fg" : "text-muted")}>
                        {para}
                      </p>
                    ))}
                  </li>
                ))}
              </ol>
            ) : (
              <div className="flex flex-col gap-3.5">
                {p.sections.map((s, i) => (
                  <section key={i} className="flex flex-col gap-1.5">
                    {s.title && (
                      <h4 className="text-[13px] font-semibold text-fg" dir="auto">
                        {s.title}
                      </h4>
                    )}
                    {s.paragraphs.map((para, j) => (
                      <p key={j} dir="auto" className="text-[12.5px] leading-[1.65] text-fg/90">
                        {para}
                      </p>
                    ))}
                    {s.truncated && <p className="text-[11.5px] text-subtle">{t("officePreview.sectionTruncated")}</p>}
                  </section>
                ))}
              </div>
            )}
          </div>
        )}

        {p.truncated && (
          <div className="shrink-0 border-t border-dashed border-line-strong bg-surface px-3 py-1.5 text-[11.5px] text-muted">{t("officePreview.truncated")}</div>
        )}
      </div>
    </div>
  );
}

function SpreadsheetBody({ p, fullViewport }: { p: OfficePayload; fullViewport: boolean }) {
  const { t } = useTranslation();
  const [active, setActive] = useState(0);
  const sheet: OfficePreviewSection | undefined = p.sections[active] ?? p.sections[0];
  const rows = sheet?.rows ?? [];
  const width = rows.reduce((m, r) => Math.max(m, r.length), 0);

  return (
    <>
      {p.sections.length > 1 && (
        <div role="tablist" aria-label={t("officePreview.sheetsAria")} className="scroll-quiet flex shrink-0 gap-0.5 overflow-x-auto border-b border-line bg-surface px-1.5 pt-1">
          {p.sections.map((s, i) => (
            <button
              key={i}
              type="button"
              role="tab"
              aria-selected={i === active}
              onClick={() => setActive(i)}
              className={cx(
                "max-w-[160px] shrink-0 truncate rounded-t-[6px] border-b-2 px-2.5 py-1 text-[11.5px] transition-colors",
                i === active ? "border-accent font-medium text-fg" : "border-transparent text-muted hover:text-fg",
              )}
              dir="auto"
            >
              {s.title?.trim() || t("officePreview.sheetN", { n: i + 1 })}
            </button>
          ))}
        </div>
      )}
      <div className={cx("scroll-quiet overflow-auto bg-surface", fullViewport ? "min-h-0 flex-1" : "max-h-[56vh]")} data-selectable>
        {rows.length === 0 ? (
          sheet && sheet.paragraphs.length > 0 ? (
            <div className="flex flex-col gap-1.5 px-4 py-3">
              {sheet.paragraphs.map((para, j) => (
                <p key={j} dir="auto" className="text-[12.5px] leading-relaxed text-fg/90">
                  {para}
                </p>
              ))}
            </div>
          ) : (
            <div className="px-4 py-8 text-center text-[12.5px] text-muted">{t("officePreview.emptySheet")}</div>
          )
        ) : (
          <table className="min-w-full border-separate border-spacing-0 text-[12px]">
            <thead>
              <tr>
                <th className="sticky top-0 start-0 z-20 w-9 border-e border-b border-line bg-sunken px-1.5 py-1 text-end font-mono text-[10.5px] font-normal text-subtle" aria-hidden />
                {(rows[0] ?? []).concat(Array(Math.max(0, width - (rows[0]?.length ?? 0))).fill("")).map((c, i) => (
                  <th key={i} dir="auto" className="sticky top-0 z-10 max-w-[260px] truncate border-e border-b border-line bg-sunken px-2 py-1 text-start font-semibold text-fg">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.slice(1).map((r, i) => (
                <tr key={i} className="hover:bg-hover">
                  <td className="tnum sticky start-0 z-10 border-e border-b border-line bg-sunken px-1.5 py-1 text-end font-mono text-[10.5px] text-subtle">{i + 2}</td>
                  {Array.from({ length: width }, (_, j) => {
                    const v = r[j] ?? "";
                    const numeric = /^-?[\d.,]+%?$/.test(v.trim()) && v.trim() !== "";
                    return (
                      <td key={j} dir={numeric ? "ltr" : "auto"} className={cx("max-w-[260px] truncate border-e border-b border-line px-2 py-1 text-fg", numeric && "tnum text-end font-mono text-[11.5px]")} title={v.length > 32 ? v : undefined}>
                        {v}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {sheet?.truncated && (
        <div className="shrink-0 border-t border-line bg-surface px-3 py-1.5 text-[11.5px] text-subtle">
          {t("officePreview.sheetTruncated", { rows: formatCount(Math.max(0, rows.length - 1)) })}
        </div>
      )}
    </>
  );
}
