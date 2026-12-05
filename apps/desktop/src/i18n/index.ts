import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./locales/en.json";
import { detectSystemLocale, getLocaleInfo, LOCALE_MAP, type LanguagePref, type LocaleCode } from "./locales";

export { detectSystemLocale, getLocaleInfo, LOCALE_MAP, resolveLocaleTag, SUPPORTED_LOCALES } from "./locales";
export type { LanguagePref, LocaleCode, LocaleInfo, TextDir } from "./locales";

export const LANGUAGE_STORAGE_KEY = "bib.language";

const localeLoaders = import.meta.glob<Record<string, unknown>>(["./locales/*.json", "!./locales/en.json"], { import: "default" });

const loadedLocales = new Set<string>(["en"]);
const localeChangeListeners = new Set<(locale: LocaleCode) => void>();

export function onLocaleChange(fn: (locale: LocaleCode) => void): () => void {
  localeChangeListeners.add(fn);
  return () => localeChangeListeners.delete(fn);
}

export function readLanguagePref(): LanguagePref {
  try {
    const raw = localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (!raw || raw === "system") return "system";
    if (LOCALE_MAP.has(raw)) return raw as LocaleCode;
    return "system";
  } catch {
    return "system";
  }
}

export function resolveActiveLocale(pref: LanguagePref): LocaleCode {
  return pref === "system" ? detectSystemLocale() : pref;
}

export function applyDocumentLocale(code: LocaleCode): void {
  if (typeof document === "undefined") return;
  const info = getLocaleInfo(code);
  document.documentElement.lang = info.code;
  document.documentElement.dir = info.dir;
}

export function currentLocale(): LocaleCode {
  const lng = i18n.resolvedLanguage ?? i18n.language ?? "en";
  return (LOCALE_MAP.has(lng) ? lng : "en") as LocaleCode;
}

async function ensureLocaleLoaded(code: LocaleCode): Promise<void> {
  if (loadedLocales.has(code)) return;
  const key = `./locales/${code}.json`;
  const loader = localeLoaders[key];
  if (!loader) return;
  const bundle = await loader();
  i18n.addResourceBundle(code, "translation", bundle, true, true);
  loadedLocales.add(code);
}

/** Switches the active UI language, loading its JSON bundle lazily if needed. */
export async function applyLanguagePref(pref: LanguagePref): Promise<LocaleCode> {
  try {
    localStorage.setItem(LANGUAGE_STORAGE_KEY, pref);
  } catch {
    /* storage unavailable */
  }
  const target = resolveActiveLocale(pref);
  await ensureLocaleLoaded(target);
  await i18n.changeLanguage(target);
  applyDocumentLocale(target);
  for (const fn of localeChangeListeners) fn(target);
  return target;
}

// Initialize synchronously with English so the UI renders immediately with zero flash,
// then hydrate the user's preferred/system locale before React mounts in main.tsx.
void i18n.use(initReactI18next).init({
  resources: { en: { translation: en } },
  lng: "en",
  fallbackLng: "en",
  interpolation: { escapeValue: false },
  returnNull: false,
  returnEmptyString: false,
});

export async function initI18n(): Promise<LocaleCode> {
  const pref = readLanguagePref();
  const target = resolveActiveLocale(pref);
  await ensureLocaleLoaded(target);
  await i18n.changeLanguage(target);
  applyDocumentLocale(target);
  for (const fn of localeChangeListeners) fn(target);
  return target;
}

export { i18n };
export default i18n;
