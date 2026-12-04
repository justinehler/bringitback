/**
 * A deliberately small, dependency-free tinting tokenizer for the text preview.
 * It colors the handful of things that help scanning a file (strings, comments,
 * keywords, numbers, Markdown structure); it is not a full grammar.
 */
export type Tok = { t: string; c?: "kw" | "str" | "num" | "com" | "key" | "type" | "punct" | "h" | "em" | "code" | "link" | "quote" | "list" | "col" };
export type Lang = "markdown" | "json" | "typescript" | "rust" | "plain" | "csv";

const TS_KW = /^(?:import|from|export|default|const|let|var|function|return|if|else|for|while|of|in|new|throw|try|catch|finally|class|extends|interface|type|as|async|await|null|undefined|true|false|this|void|typeof|keyof)$/;
const RS_KW = /^(?:use|fn|let|mut|pub|struct|enum|impl|trait|match|if|else|for|while|loop|return|mod|crate|self|Self|as|where|move|ref|const|static|true|false|Some|None|Ok|Err)$/;

/** Cap syntax highlighting on very large or minified payloads so preview stays instant. */
const MAX_HIGHLIGHT_BYTES = 64 * 1024;
const MAX_HIGHLIGHT_LINE = 2000;

function code(line: string, kw: RegExp): Tok[] {
  if (line.length > MAX_HIGHLIGHT_LINE) return [{ t: line }];
  const out: Tok[] = [];
  const re = /(\/\/.*)|("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?)|(\b\d[\d_]*(?:\.\d+)?(?:u8|u16|u32|u64|usize|i64)?\b)|([A-Za-z_$][\w$]*)|([{}()[\];,.<>=:+\-*/!&|?]+)|(\s+|.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m[1]) out.push({ t: m[1], c: "com" });
    else if (m[2]) out.push({ t: m[2], c: "str" });
    else if (m[3]) out.push({ t: m[3], c: "num" });
    else if (m[4]) {
      const id = m[4];
      if (kw.test(id)) out.push({ t: id, c: "kw" });
      else if (id[0]! >= "A" && id[0]! <= "Z") out.push({ t: id, c: "type" });
      else out.push({ t: id });
    } else if (m[5]) out.push({ t: m[5], c: "punct" });
    else out.push({ t: m[0] });
  }
  return out;
}

function json(line: string): Tok[] {
  if (line.length > MAX_HIGHLIGHT_LINE) return [{ t: line }];
  const out: Tok[] = [];
  const re = /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}[\],:])|(\s+)|(.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m[1]) {
      out.push({ t: m[1], c: m[2] ? "key" : "str" });
      if (m[2]) out.push({ t: m[2], c: "punct" });
    } else if (m[3]) out.push({ t: m[3], c: "num" });
    else if (m[4]) out.push({ t: m[4], c: "kw" });
    else if (m[5]) out.push({ t: m[5], c: "punct" });
    else out.push({ t: m[0] });
  }
  return out;
}

function inlineMd(s: string): Tok[] {
  if (s.length > MAX_HIGHLIGHT_LINE) return [{ t: s }];
  const out: Tok[] = [];
  const re = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*]+\*)|(\[[^\]]+\]\([^)]+\))|([^`*[]+|.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s))) {
    if (m[1]) out.push({ t: m[1], c: "code" });
    else if (m[2] || m[3]) out.push({ t: m[0], c: "em" });
    else if (m[4]) out.push({ t: m[4], c: "link" });
    else out.push({ t: m[0] });
  }
  return out;
}

export function highlight(text: string, lang: Lang): Tok[][] {
  const lines = text.replace(/\n$/, "").split("\n");
  if (lang === "plain" || text.length > MAX_HIGHLIGHT_BYTES) return lines.map((l) => [{ t: l }]);
  if (lang === "json") return lines.map(json);
  if (lang === "typescript") return lines.map((l) => code(l, TS_KW));
  if (lang === "rust") return lines.map((l) => code(l, RS_KW));
  if (lang === "csv")
    return lines.map((l, row) =>
      l.split(",").flatMap((cell, i, arr) => {
        const toks: Tok[] = [{ t: cell, c: row === 0 ? "key" : i % 2 ? "col" : undefined }];
        if (i < arr.length - 1) toks.push({ t: ",", c: "punct" });
        return toks;
      }),
    );
  let fence = false;
  return lines.map((l) => {
    if (/^```/.test(l)) {
      fence = !fence;
      return [{ t: l, c: "punct" }];
    }
    if (fence) return [{ t: l, c: "code" }];
    if (/^#{1,6}\s/.test(l)) return [{ t: l, c: "h" }];
    if (/^>\s?/.test(l)) return [{ t: l, c: "quote" }];
    const list = /^(\s*(?:[-*+]|\d+\.)\s(?:\[[ x]\]\s)?)(.*)$/.exec(l);
    if (list) return [{ t: list[1]!, c: "list" }, ...inlineMd(list[2]!)];
    if (/^\|/.test(l)) return l.split(/(\|)/).map((p) => ({ t: p, c: p === "|" ? ("punct" as const) : undefined }));
    return inlineMd(l);
  });
}

export const TOK_CLASS: Record<NonNullable<Tok["c"]>, string> = {
  kw: "text-[#a1459c] dark:text-[#d891d4]",
  str: "text-[#2f7d3a] dark:text-[#8fd18f]",
  num: "text-[#b0571d] dark:text-[#f0a46c]",
  com: "text-subtle italic",
  key: "text-[#2a62b8] dark:text-[#7fb0f5]",
  type: "text-[#0f7f86] dark:text-[#6cd0d6]",
  punct: "text-subtle",
  h: "font-semibold text-fg",
  em: "font-semibold text-fg",
  code: "text-[#b0571d] dark:text-[#f0a46c]",
  link: "text-accent underline decoration-accent/40",
  quote: "text-muted italic",
  list: "text-accent",
  col: "text-[#2a62b8] dark:text-[#7fb0f5]",
};
