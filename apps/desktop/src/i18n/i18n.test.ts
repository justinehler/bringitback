import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { isolateLtr } from "../lib/format";
import { SUPPORTED_LOCALES, getLocaleInfo, resolveLocaleTag } from "./locales";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(HERE, "..");
const LOCALES_DIR = path.join(HERE, "locales");
const PLURAL_SUFFIX_RE = /_(zero|one|two|few|many|other)$/;
const INTERP_RE = /\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g;

function flatten(obj: Record<string, unknown>, prefix = ""): Map<string, string> {
  const out = new Map<string, string>();
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      for (const [ck, cv] of flatten(v as Record<string, unknown>, full)) {
        out.set(ck, cv);
      }
    } else if (typeof v === "string") {
      out.set(full, v);
    } else {
      throw new Error(`Expected string or object at key "${full}", got ${typeof v}`);
    }
  }
  return out;
}

function extractVars(text: string): string[] {
  const vars = new Set<string>();
  let m: RegExpExecArray | null;
  INTERP_RE.lastIndex = 0;
  while ((m = INTERP_RE.exec(text)) !== null) {
    vars.add(m[1]!);
  }
  return [...vars].sort();
}

function walkSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "locales") continue;
      out.push(...walkSourceFiles(full));
    } else if ((entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) && !entry.name.endsWith(".test.ts")) {
      out.push(full);
    }
  }
  return out;
}

function loadLocaleJson(code: string): Map<string, string> {
  const file = path.join(LOCALES_DIR, `${code}.json`);
  const raw = fs.readFileSync(file, "utf8");
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  return flatten(parsed);
}

/** Splits flattened `en.json` keys into plain keys and plural base keys. */
function analyzeBaseKeys(enMap: Map<string, string>) {
  const plainKeys = new Map<string, string>();
  const pluralBases = new Map<string, { one?: string; other?: string }>();

  for (const [k, v] of enMap) {
    const m = k.match(PLURAL_SUFFIX_RE);
    if (m) {
      const base = k.slice(0, -m[0].length);
      const form = m[1]!;
      const cur = pluralBases.get(base) ?? {};
      if (form === "one") cur.one = v;
      if (form === "other") cur.other = v;
      pluralBases.set(base, cur);
    } else {
      plainKeys.set(k, v);
    }
  }
  return { plainKeys, pluralBases };
}

test("resolveLocaleTag maps BCP 47 region, script and legacy tags accurately", () => {
  assert.equal(resolveLocaleTag("en-US"), "en");
  assert.equal(resolveLocaleTag("en-GB"), "en-GB");
  assert.equal(resolveLocaleTag("en-AU"), "en-GB");
  assert.equal(resolveLocaleTag("zh-TW"), "zh-Hant");
  assert.equal(resolveLocaleTag("zh-HK"), "zh-Hant");
  assert.equal(resolveLocaleTag("zh-Hant-TW"), "zh-Hant");
  assert.equal(resolveLocaleTag("zh-CN"), "zh-Hans");
  assert.equal(resolveLocaleTag("zh-SG"), "zh-Hans");
  assert.equal(resolveLocaleTag("pt"), "pt-BR");
  assert.equal(resolveLocaleTag("pt-BR"), "pt-BR");
  assert.equal(resolveLocaleTag("pt-PT"), "pt-PT");
  assert.equal(resolveLocaleTag("es-ES"), "es");
  assert.equal(resolveLocaleTag("es-MX"), "es-419");
  assert.equal(resolveLocaleTag("es-AR"), "es-419");
  assert.equal(resolveLocaleTag("no"), "nb");
  assert.equal(resolveLocaleTag("nn-NO"), "nb");
  assert.equal(resolveLocaleTag("fil-PH"), "tl");
  assert.equal(resolveLocaleTag("iw"), "he");
  assert.equal(resolveLocaleTag("ar-EG"), "ar");
  assert.equal(resolveLocaleTag("xx-UNKNOWN"), "en");
  assert.equal(resolveLocaleTag(""), "en");
});

test("RTL metadata is exact across all 44 supported locales", () => {
  assert.equal(SUPPORTED_LOCALES.length, 44);
  const rtl = SUPPORTED_LOCALES.filter((l) => l.dir === "rtl").map((l) => l.code);
  assert.deepEqual(rtl, ["ar", "he", "fa", "ur"]);
  assert.equal(getLocaleInfo("ar").dir, "rtl");
  assert.equal(getLocaleInfo("en").dir, "ltr");
});

test("en.json is well-formed and all static t() calls resolve to valid keys", () => {
  const enMap = loadLocaleJson("en");
  const { plainKeys, pluralBases } = analyzeBaseKeys(enMap);

  // Every English string must be non-empty.
  for (const [k, v] of enMap) {
    assert.ok(v.trim().length > 0, `en.json key "${k}" must not be empty`);
  }

  // Every plural base in en.json must have both _one and _other.
  for (const [base, forms] of pluralBases) {
    assert.ok(forms.one && forms.other, `en.json plural base "${base}" must define both _one and _other`);
  }

  // Static audit of all t("ns.key") and i18n.t("ns.key") calls across src/.
  const callRe = /\b(?:i18n\.)?t\(\s*["']([a-zA-Z0-9_]+\.[a-zA-Z0-9_]+)["']/g;
  const missing: string[] = [];
  for (const file of walkSourceFiles(SRC_ROOT)) {
    const content = fs.readFileSync(file, "utf8");
    let m: RegExpExecArray | null;
    callRe.lastIndex = 0;
    while ((m = callRe.exec(content)) !== null) {
      const key = m[1]!;
      if (!plainKeys.has(key) && !pluralBases.has(key)) {
        missing.push(`${path.relative(SRC_ROOT, file)}: ${key}`);
      }
    }
  }
  assert.deepEqual(missing, [], `Referenced i18n keys missing from en.json:\n${missing.join("\n")}`);
});

test("all present locale JSON bundles have exact CLDR key parity and matching placeholders", () => {
  const enMap = loadLocaleJson("en");
  const { plainKeys, pluralBases } = analyzeBaseKeys(enMap);
  const files = fs.readdirSync(LOCALES_DIR).filter((f) => f.endsWith(".json")).sort();
  const requireAll = process.env.REQUIRE_ALL_LOCALES === "1";

  if (requireAll) {
    const expected = SUPPORTED_LOCALES.map((l) => `${l.code}.json`).sort();
    assert.deepEqual(files, expected, "Missing one or more of the 44 locale JSON files");
  }

  for (const file of files) {
    const code = file.slice(0, -".json".length);
    const info = SUPPORTED_LOCALES.find((l) => l.code === code);
    if (!info) {
      throw new Error(`Unexpected locale file "${file}" not listed in SUPPORTED_LOCALES`);
    }

    const locMap = loadLocaleJson(code);
    const expectedKeys = new Set<string>();

    // Check plain keys.
    for (const [k, enVal] of plainKeys) {
      expectedKeys.add(k);
      const locVal = locMap.get(k);
      assert.ok(locVal !== undefined, `[${code}] missing key "${k}"`);
      assert.ok(locVal.trim().length > 0, `[${code}] empty value for "${k}"`);
      assert.deepEqual(
        extractVars(locVal),
        extractVars(enVal),
        `[${code}] placeholder mismatch on "${k}": expected ${JSON.stringify(extractVars(enVal))}, got ${JSON.stringify(extractVars(locVal))}`,
      );
    }

    // Check plural keys according to each locale's exact CLDR pluralForms.
    const forms: readonly string[] = info.pluralForms;
    for (const [base, enForms] of pluralBases) {
      const enVars = extractVars(enForms.other ?? enForms.one ?? "");
      for (const form of forms) {
        const k: string = `${base}_${form}`;
        expectedKeys.add(k);
        const locVal = locMap.get(k);
        if (locVal === undefined) throw new Error(`[${code}] missing CLDR plural key "${k}"`);
        assert.ok(locVal.trim().length > 0, `[${code}] empty plural value for "${k}"`);
        const locVars = extractVars(locVal);
        // Singular/dual/zero forms in languages like Arabic/Hebrew/French may omit {{count}} (e.g., "ملف واحد", "ملفان", "لا ملفات"),
        // but must never introduce unknown placeholders, and `_other` must preserve all placeholders.
        for (const v of locVars) {
          assert.ok(enVars.includes(v), `[${code}] unexpected placeholder "{{${v}}}" in "${k}"`);
        }
        if (form === "other") {
          assert.deepEqual(locVars, enVars, `[${code}] placeholder mismatch on "${k}"`);
        }
      }
    }

    // Reject unknown/stale keys.
    const extra: string[] = [];
    for (const k of locMap.keys()) {
      if (!expectedKeys.has(k)) extra.push(k);
    }
    assert.deepEqual(extra, [], `[${code}] unexpected extra keys: ${extra.join(", ")}`);
  }
});

const LTR_ISOLATE_FUNCS = new Set(["formatBytes", "formatRate", "formatDuration", "hex"]);
const HEX_PREFIX_RE = /(?:^|[^A-Za-z0-9_])0x/i;

function hasUnbalancedBidiControls(text: string): string | null {
  let isolateDepth = 0;
  let embedDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "\u2066" || ch === "\u2067" || ch === "\u2068") {
      isolateDepth++;
    } else if (ch === "\u2069") {
      isolateDepth--;
      if (isolateDepth < 0) return "unmatched PDI (U+2069)";
    } else if (ch === "\u202A" || ch === "\u202B" || ch === "\u202D" || ch === "\u202E") {
      embedDepth++;
    } else if (ch === "\u202C") {
      embedDepth--;
      if (embedDepth < 0) return "unmatched PDF (U+202C)";
    }
  }
  if (isolateDepth !== 0) return `${isolateDepth} unclosed BiDi isolate(s)`;
  if (embedDepth !== 0) return `${embedDepth} unclosed BiDi embedding/override(s)`;
  return null;
}

test("isolateLtr wraps LTR tokens in LRI..PDI and is idempotent", () => {
  assert.equal(isolateLtr(""), "");
  assert.equal(isolateLtr("12.4 GB"), "\u206612.4 GB\u2069");
  assert.equal(isolateLtr(isolateLtr("12.4 GB")), "\u206612.4 GB\u2069");
  assert.equal(isolateLtr("0x1A2B"), "\u20660x1A2B\u2069");
  // Two adjacent already-isolated spans are not a single outer isolate, so wrapping isolates the whole pair.
  assert.equal(isolateLtr("\u20661 MB\u2069 / \u20662 MB\u2069"), "\u2066\u20661 MB\u2069 / \u20662 MB\u2069\u2069");
  assert.equal(hasUnbalancedBidiControls(isolateLtr("12.4 GB")), null);
});

test("every formatBytes/formatRate/formatDuration/hex/0x interpolation in t() is wrapped in isolateLtr()", () => {
  const violations: string[] = [];

  for (const file of walkSourceFiles(SRC_ROOT)) {
    const src = fs.readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);

    const checkValueExpr = (node: ts.Node) => {
      // Stop descending once safely wrapped in isolateLtr(...).
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "isolateLtr") {
        return;
      }
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        const name = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : null;
        if (name && LTR_ISOLATE_FUNCS.has(name)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
          violations.push(`${path.relative(SRC_ROOT, file)}:${line}: ${node.getText(sf)}`);
          return;
        }
      } else if (
        (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) &&
        HEX_PREFIX_RE.test(node.text)
      ) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        violations.push(`${path.relative(SRC_ROOT, file)}:${line}: ${node.getText(sf)}`);
        return;
      }
      ts.forEachChild(node, checkValueExpr);
    };

    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && node.arguments.length >= 2) {
        const expr = node.expression;
        const isT =
          (ts.isIdentifier(expr) && expr.text === "t") ||
          (ts.isPropertyAccessExpression(expr) && expr.name.text === "t");
        if (isT && ts.isObjectLiteralExpression(node.arguments[1]!)) {
          for (const prop of node.arguments[1]!.properties) {
            if (ts.isPropertyAssignment(prop)) {
              checkValueExpr(prop.initializer);
            } else if (ts.isSpreadAssignment(prop)) {
              checkValueExpr(prop.expression);
            }
          }
        }
      }
      ts.forEachChild(node, visit);
    };

    visit(sf);
  }

  assert.deepEqual(
    violations,
    [],
    `Found LTR tokens passed into t() without isolateLtr():\n${violations.join("\n")}`,
  );
});

test("RTL locales (ar, he, fa, ur) have zero unbalanced BiDi control characters", () => {
  const rtlLocales = ["ar", "he", "fa", "ur"];
  const problems: string[] = [];
  for (const code of rtlLocales) {
    const locMap = loadLocaleJson(code);
    for (const [k, v] of locMap) {
      const err = hasUnbalancedBidiControls(v);
      if (err) problems.push(`[${code}] ${k}: ${err}`);
    }
  }
  assert.deepEqual(problems, [], `Unbalanced BiDi control characters found:\n${problems.join("\n")}`);
});
