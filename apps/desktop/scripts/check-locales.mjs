#!/usr/bin/env node
/**
 * Zero-dependency validator for BringItBack locale bundles under src/i18n/locales/*.json.
 * Usage:
 *   node scripts/check-locales.mjs                 # validate all present JSON bundles
 *   node scripts/check-locales.mjs --all           # also require all 44 SUPPORTED_LOCALES
 *   node scripts/check-locales.mjs fr de ar        # validate specific locale codes
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SUPPORTED_LOCALES } from "../src/i18n/locales.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LOCALES_DIR = path.resolve(HERE, "../src/i18n/locales");
const PLURAL_SUFFIX_RE = /_(zero|one|two|few|many|other)$/;
const INTERP_RE = /\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g;

function flatten(obj, prefix = "") {
  const out = new Map();
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      for (const [ck, cv] of flatten(v, full)) out.set(ck, cv);
    } else if (typeof v === "string") {
      out.set(full, v);
    } else {
      throw new Error(`Expected string or object at "${full}", got ${typeof v}`);
    }
  }
  return out;
}

function extractVars(text) {
  const vars = new Set();
  INTERP_RE.lastIndex = 0;
  let m;
  while ((m = INTERP_RE.exec(text)) !== null) vars.add(m[1]);
  return [...vars].sort();
}

const enRaw = JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, "en.json"), "utf8"));
const enMap = flatten(enRaw);
const plainKeys = new Map();
const pluralBases = new Map();

for (const [k, v] of enMap) {
  const m = k.match(PLURAL_SUFFIX_RE);
  if (m) {
    const base = k.slice(0, -m[0].length);
    const cur = pluralBases.get(base) ?? {};
    cur[m[1]] = v;
    pluralBases.set(base, cur);
  } else {
    plainKeys.set(k, v);
  }
}

const args = process.argv.slice(2);
const requireAll = args.includes("--all");
const explicit = args.filter((a) => !a.startsWith("-"));

const codes = explicit.length > 0
  ? explicit
  : requireAll
    ? SUPPORTED_LOCALES.map((l) => l.code)
    : fs.readdirSync(LOCALES_DIR).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort();

let errors = 0;
for (const code of codes) {
  const info = SUPPORTED_LOCALES.find((l) => l.code === code);
  if (!info) {
    console.error(`[${code}] not in SUPPORTED_LOCALES`);
    errors++;
    continue;
  }
  const file = path.join(LOCALES_DIR, `${code}.json`);
  if (!fs.existsSync(file)) {
    console.error(`[${code}] missing file ${file}`);
    errors++;
    continue;
  }
  let locMap;
  try {
    locMap = flatten(JSON.parse(fs.readFileSync(file, "utf8")));
  } catch (err) {
    console.error(`[${code}] invalid JSON: ${err.message}`);
    errors++;
    continue;
  }

  const expectedKeys = new Set();
  for (const [k, enVal] of plainKeys) {
    expectedKeys.add(k);
    const locVal = locMap.get(k);
    if (locVal === undefined) {
      console.error(`[${code}] missing key: ${k}`);
      errors++;
      continue;
    }
    if (!locVal.trim()) {
      console.error(`[${code}] empty value: ${k}`);
      errors++;
    }
    const want = JSON.stringify(extractVars(enVal));
    const got = JSON.stringify(extractVars(locVal));
    if (want !== got) {
      console.error(`[${code}] placeholder mismatch on ${k}: want ${want}, got ${got}`);
      errors++;
    }
  }

  for (const [base, enForms] of pluralBases) {
    const enVars = extractVars(enForms.other ?? enForms.one ?? "");
    for (const form of info.pluralForms) {
      const k = `${base}_${form}`;
      expectedKeys.add(k);
      const locVal = locMap.get(k);
      if (locVal === undefined) {
        console.error(`[${code}] missing CLDR plural key: ${k}`);
        errors++;
        continue;
      }
      if (!locVal.trim()) {
        console.error(`[${code}] empty plural value: ${k}`);
        errors++;
      }
      const locVars = extractVars(locVal);
      for (const v of locVars) {
        if (!enVars.includes(v)) {
          console.error(`[${code}] unexpected placeholder {{${v}}} in ${k}`);
          errors++;
        }
      }
      if (form === "other" && JSON.stringify(locVars) !== JSON.stringify(enVars)) {
        console.error(`[${code}] placeholder mismatch on ${k}: want ${JSON.stringify(enVars)}, got ${JSON.stringify(locVars)}`);
        errors++;
      }
    }
  }

  for (const k of locMap.keys()) {
    if (!expectedKeys.has(k)) {
      console.error(`[${code}] extra unknown key: ${k}`);
      errors++;
    }
  }
}

if (errors > 0) {
  console.error(`FAILED: ${errors} error(s) across ${codes.length} locale(s).`);
  process.exit(1);
}
console.log(`OK: ${codes.length} locale(s) validated (${plainKeys.size} plain keys + ${pluralBases.size} plural bases).`);
