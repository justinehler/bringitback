import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, FileCode2, Plus } from "lucide-react";
import { bridge, type CustomRuleSummary } from "@/api/bridge";
import { Button, Callout, Modal, Spinner, Tag, cx } from "@/components/ui";
import { useApp } from "@/state/store";

const EXAMPLE_RULE = `[[rule]]
name        = "Example CAD drawing"
extension   = "cadx"
category    = "document"   # photo, video, document, archive, audio, database, text
mime_type   = "application/x-example-cad"
header_hex  = "43 41 44 58 01 00 ?? ??"   # ?? matches any byte
footer_hex  = "45 4E 44 43 41 44 58 21"   # optional
max_size    = "256 MiB"
`;

/** Mirrors `bib_carver::custom_rules` (aliases included). */
const KEY_ALIAS: Record<string, string> = { mime: "mime_type", header: "header_hex", footer: "footer_hex" };
const KNOWN_KEYS = new Set(["name", "extension", "category", "mime_type", "header_hex", "header_offset", "footer_hex", "max_size", "min_size", "prefer_over_builtin"]);
const REQUIRED_KEYS = ["name", "extension", "header_hex", "max_size"] as const;
const CATEGORIES = new Set(["photo", "video", "document", "archive", "audio", "database", "text"]);
const SIZE_PATTERN = /^[\d_]*\.?[\d_]+\s*(b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib)?$/i;
const INT_PATTERN = /^(0[xX][0-9a-fA-F_]+|\d[\d_]*)$/;

/** Hex bytes like "FF D8 ?? E0", "4D:38:21" or "0xAB1E_E0F0"; ?? matches any byte. */
export function validHex(v: string): boolean {
  let digits = 0;
  for (const tok of v.split(/[\s:,_-]+/)) {
    if (!tok) continue;
    if (tok === "??") {
      if (digits % 2 !== 0) return false;
      digits += 2;
      continue;
    }
    const t = tok.replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]+$/.test(t)) return false;
    digits += t.length;
  }
  return digits > 0 && digits % 2 === 0;
}

export interface Lint {
  error: { line: number; message: string } | null;
  rules: CustomRuleSummary[];
}

/** Strips a trailing `# comment` that is outside a quoted string. */
export function stripComment(line: string): string {
  let inStr: false | '"' | "'" = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr === '"') {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inStr = false;
    } else if (inStr === "'") {
      if (ch === "'") inStr = false;
    } else {
      if (ch === '"' || ch === "'") inStr = ch;
      else if (ch === "#") return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Quick in-editor check of the rules file, so mistakes show up while typing.
 * The engine still validates everything on save (and has the final word).
 */
export function lintRules(toml: string): Lint {
  const lines = toml.split("\n");
  const rules: CustomRuleSummary[] = [];
  let cur: { start: number; values: Map<string, string> } | null = null;

  const closeRule = (): Lint["error"] => {
    if (!cur) return null;
    for (const k of REQUIRED_KEYS) {
      if (!cur.values.has(k)) return { line: cur.start, message: `This rule needs a ${k} value.` };
    }
    const cat = cur.values.get("category");
    rules.push({ name: cur.values.get("name") ?? "", extension: cur.values.get("extension") ?? "", category: cat ?? "document" });
    return null;
  };

  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    const line = stripComment(lines[i] ?? "").trim();
    if (!line) continue;
    if (/^\[\[\s*rules?\s*\]\]$/.test(line)) {
      const err = closeRule();
      if (err) return { error: err, rules };
      cur = { start: n, values: new Map() };
      continue;
    }
    if (line.startsWith("[")) return { error: { line: n, message: "Start each rule with [[rule]]." }, rules };
    const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
    if (!m) return { error: { line: n, message: "Expected key = value." }, rules };
    if (!cur) return { error: { line: n, message: "Put settings under a [[rule]] header." }, rules };
    const key = KEY_ALIAS[m[1]!] ?? m[1]!;
    const raw = m[2]!.trim();
    if (!KNOWN_KEYS.has(key)) return { error: { line: n, message: `Unknown setting “${key}”.` }, rules };
    if (cur.values.has(key)) return { error: { line: n, message: `“${key}” is set twice in this rule.` }, rules };

    let value: string;
    const quote = raw[0];
    if (quote === '"' || quote === "'") {
      if (raw.length < 2 || !raw.endsWith(quote)) return { error: { line: n, message: "This text is missing its closing quote." }, rules };
      value = raw.slice(1, -1);
    } else if (/^(true|false)$/.test(raw) || INT_PATTERN.test(raw)) {
      value = raw;
    } else {
      return { error: { line: n, message: "Wrap text values in double quotes." }, rules };
    }

    if ((key === "header_hex" || key === "footer_hex") && !validHex(value)) {
      return { error: { line: n, message: `${key} must be hex bytes separated by spaces, with ?? for any byte.` }, rules };
    }
    if (key === "category" && !CATEGORIES.has(value)) {
      return { error: { line: n, message: "category must be photo, video, document, archive, audio, database or text." }, rules };
    }
    if ((key === "max_size" || key === "min_size" || key === "header_offset") && !INT_PATTERN.test(raw) && !SIZE_PATTERN.test(value.trim())) {
      return { error: { line: n, message: `${key} should be a number of bytes or like “256 MiB”.` }, rules };
    }
    if (key === "extension" && !/^\.?[A-Za-z0-9_-]{1,16}$/.test(value)) {
      return { error: { line: n, message: "extension should be letters or digits without the dot." }, rules };
    }
    if (key === "prefer_over_builtin" && raw !== "true" && raw !== "false") {
      return { error: { line: n, message: "prefer_over_builtin must be true or false." }, rules };
    }
    cur.values.set(key, value);
  }
  const err = closeRule();
  return { error: err, rules };
}

/** Editor for the user's custom carving signatures (TOML), used by deep scans. */
export function CustomRulesModal() {
  const { t } = useTranslation();
  const open = useApp((s) => s.customRulesOpen);
  const setOpen = useApp((s) => s.setCustomRulesOpen);
  const toast = useApp((s) => s.toast);

  const [toml, setToml] = useState("");
  const [saved, setSaved] = useState("");
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [savedCount, setSavedCount] = useState(0);
  const [draftLint, setDraftLint] = useState<Lint>({ error: null, rules: [] });
  const textRef = useRef<HTMLTextAreaElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    let live = true;
    setLoading(true);
    setServerError(null);
    bridge()
      .getCustomRules()
      .then((st) => {
        if (!live) return;
        setToml(st.toml);
        setSaved(st.toml);
        setSavedCount(st.parsedCount);
        setServerError(st.error ?? null);
      })
      .catch((err) => live && setServerError(err instanceof Error ? err.message : String(err)))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [open]);

  // Lint shortly after typing stops.
  useEffect(() => {
    const t = setTimeout(() => setDraftLint(lintRules(toml)), 160);
    return () => clearTimeout(t);
  }, [toml]);

  const dirty = toml !== saved;
  const lineCount = useMemo(() => Math.max(1, toml.split("\n").length), [toml]);
  const error = draftLint.error;

  const insertExample = () => {
    const el = textRef.current;
    const sep = toml.trim() === "" ? "" : toml.endsWith("\n\n") ? "" : toml.endsWith("\n") ? "\n" : "\n\n";
    const next = toml + sep + EXAMPLE_RULE;
    setToml(next);
    requestAnimationFrame(() => {
      if (!el) return;
      el.focus();
      el.setSelectionRange(next.length, next.length);
      el.scrollTop = el.scrollHeight;
    });
  };

  const save = async () => {
    if (saving) return;
    setSaving(true);
    setServerError(null);
    try {
      const st = await bridge().saveCustomRules(toml);
      setSaved(st.toml);
      setToml(st.toml);
      setSavedCount(st.parsedCount);
      toast(
        st.parsedCount === 0
          ? t("customRules.clearedToast")
          : t("customRules.savedToast", { rules: t("common.ruleCount", { count: st.parsedCount }) }),
        "success",
      );
    } catch (err) {
      setServerError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const jumpToLine = (line: number) => {
    const el = textRef.current;
    if (!el) return;
    const lines = toml.split("\n");
    const start = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0);
    const end = start + (lines[line - 1]?.length ?? 0);
    el.focus();
    el.setSelectionRange(start, end);
  };

  return (
    <Modal
      open={open}
      onClose={() => setOpen(false)}
      width={720}
      title={t("customRules.title")}
      icon={<FileCode2 size={16} className="text-accent" />}
      footer={
        <>
          <span className="me-auto text-[11.5px] text-subtle">{dirty ? t("customRules.unsavedChanges") : savedCount > 0 ? t("customRules.savedStatus") : ""}</span>
          <Button onClick={() => setOpen(false)}>{dirty ? t("customRules.discard") : t("common.close")}</Button>
          <Button variant="primary" disabled={!dirty || saving || loading} onClick={() => void save()} icon={saving ? <Spinner size={13} /> : undefined}>
            {t("customRules.saveRules")}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p className="text-[12.5px] leading-relaxed text-muted">{t("customRules.intro")}</p>

        <div className="flex items-center gap-2">
          <Tag tone={draftLint.rules.length > 0 ? "accent" : "neutral"}>{t("common.ruleCount", { count: draftLint.rules.length })}</Tag>
          {draftLint.rules.length > 0 && (
            <span className="min-w-0 flex-1 truncate text-[11.5px] text-subtle" dir="ltr">
              {draftLint.rules.map((r) => (r.extension ? `.${r.extension}` : r.name)).join(", ")}
            </span>
          )}
          <Button size="sm" variant="ghost" icon={<Plus size={13} />} className="ms-auto" onClick={insertExample} disabled={loading}>
            {t("customRules.insertExample")}
          </Button>
        </div>

        <div dir="ltr" className={cx("flex overflow-hidden rounded-[9px] border bg-sunken", error ? "border-overwritten/50" : "border-line focus-within:border-accent")}>
          <div ref={gutterRef} aria-hidden className="pointer-events-none h-[300px] shrink-0 overflow-hidden border-r border-line px-2 py-2.5 text-right font-mono text-[12px] leading-[1.6] text-subtle/70 select-none">
            {Array.from({ length: lineCount }, (_, i) => (
              <div key={i} className={cx(error?.line === i + 1 && "text-overwritten")}>
                {i + 1}
              </div>
            ))}
          </div>
          {loading ? (
            <div className="flex h-[300px] flex-1 items-center justify-center text-subtle">
              <Spinner size={16} />
            </div>
          ) : (
            <textarea
              ref={textRef}
              data-autofocus
              value={toml}
              onChange={(e) => setToml(e.target.value)}
              onScroll={(e) => {
                if (gutterRef.current) gutterRef.current.scrollTop = e.currentTarget.scrollTop;
              }}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
                  e.preventDefault();
                  void save();
                }
              }}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              aria-label={t("customRules.title")}
              placeholder={t("customRules.placeholder")}
              wrap="off"
              className="scroll-quiet h-[300px] min-w-0 flex-1 resize-none bg-transparent px-3 py-2.5 font-mono text-[12px] leading-[1.6] text-fg outline-none placeholder:text-subtle"
            />
          )}
        </div>

        {error ? (
          <Callout
            tone="danger"
            icon={<AlertTriangle size={15} />}
            title={t("customRules.lineTitle", { line: error.line })}
            action={
              <Button size="sm" variant="ghost" onClick={() => jumpToLine(error.line)}>
                {t("customRules.goToLine")}
              </Button>
            }
          >
            {error.message}
          </Callout>
        ) : serverError ? (
          <Callout tone="danger" icon={<AlertTriangle size={15} />} title={t("customRules.saveFailed")}>
            {serverError}
          </Callout>
        ) : (
          !loading &&
          draftLint.rules.length > 0 && (
            <div className="flex items-center gap-1.5 text-[11.5px] text-intact">
              <CheckCircle2 size={13} />
              {dirty ? t("customRules.looksGoodDirty") : t("customRules.looksGood")}
            </div>
          )
        )}
      </div>
    </Modal>
  );
}
