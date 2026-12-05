export type TextDir = "ltr" | "rtl";

export interface LocaleInfo {
  /** Canonical BCP 47 tag matching the JSON filename in `locales/<code >.json`. */
  code: string;
  /** Endonym shown first in the language picker so native speakers can always find it. */
  nativeName: string;
  /** English name shown alongside the endonym for searchability. */
  englishName: string;
  /** Script text direction. */
  dir: TextDir;
  /** CLDR plural categories required for cardinal counts in this locale. */
  pluralForms: ReadonlyArray<"zero" | "one" | "two" | "few" | "many" | "other">;
}

/**
 * 44 supported locales covering >85% of global desktop users, including RTL scripts
 * (Arabic, Hebrew, Persian, Urdu), CJK, Indic/Southeast Asian scripts, Cyrillic,
 * Greek, and complex CLDR plural systems.
 */
export const SUPPORTED_LOCALES: readonly LocaleInfo[] = [
  // English & Western / Northern / Southern / Central Europe
  { code: "en", nativeName: "English (US)", englishName: "English (US)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "en-GB", nativeName: "English (UK)", englishName: "English (UK)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "es", nativeName: "Español", englishName: "Spanish (Spain)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "es-419", nativeName: "Español (Latinoamérica)", englishName: "Spanish (Latin America)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "fr", nativeName: "Français", englishName: "French", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "de", nativeName: "Deutsch", englishName: "German", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "it", nativeName: "Italiano", englishName: "Italian", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "pt-BR", nativeName: "Português (Brasil)", englishName: "Portuguese (Brazil)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "pt-PT", nativeName: "Português (Portugal)", englishName: "Portuguese (Portugal)", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "nl", nativeName: "Nederlands", englishName: "Dutch", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "sv", nativeName: "Svenska", englishName: "Swedish", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "nb", nativeName: "Norsk bokmål", englishName: "Norwegian Bokmål", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "da", nativeName: "Dansk", englishName: "Danish", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "fi", nativeName: "Suomi", englishName: "Finnish", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "pl", nativeName: "Polski", englishName: "Polish", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },
  { code: "cs", nativeName: "Čeština", englishName: "Czech", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },
  { code: "sk", nativeName: "Slovenčina", englishName: "Slovak", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },
  { code: "hu", nativeName: "Magyar", englishName: "Hungarian", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "ro", nativeName: "Română", englishName: "Romanian", dir: "ltr", pluralForms: ["one", "few", "other"] },
  { code: "ca", nativeName: "Català", englishName: "Catalan", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "tr", nativeName: "Türkçe", englishName: "Turkish", dir: "ltr", pluralForms: ["one", "other"] },

  // Greek, Cyrillic, Slavic & Baltic
  { code: "el", nativeName: "Ελληνικά", englishName: "Greek", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "ru", nativeName: "Русский", englishName: "Russian", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },
  { code: "uk", nativeName: "Українська", englishName: "Ukrainian", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },
  { code: "bg", nativeName: "Български", englishName: "Bulgarian", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "sr", nativeName: "Српски", englishName: "Serbian", dir: "ltr", pluralForms: ["one", "few", "other"] },
  { code: "hr", nativeName: "Hrvatski", englishName: "Croatian", dir: "ltr", pluralForms: ["one", "few", "other"] },
  { code: "lt", nativeName: "Lietuvių", englishName: "Lithuanian", dir: "ltr", pluralForms: ["one", "few", "many", "other"] },

  // Right-to-Left (RTL)
  { code: "ar", nativeName: "العربية", englishName: "Arabic", dir: "rtl", pluralForms: ["zero", "one", "two", "few", "many", "other"] },
  { code: "he", nativeName: "עברית", englishName: "Hebrew", dir: "rtl", pluralForms: ["one", "two", "other"] },
  { code: "fa", nativeName: "فارسی", englishName: "Persian", dir: "rtl", pluralForms: ["one", "other"] },
  { code: "ur", nativeName: "اردو", englishName: "Urdu", dir: "rtl", pluralForms: ["one", "other"] },

  // East Asian (CJK)
  { code: "zh-Hans", nativeName: "简体中文", englishName: "Chinese (Simplified)", dir: "ltr", pluralForms: ["other"] },
  { code: "zh-Hant", nativeName: "繁體中文", englishName: "Chinese (Traditional)", dir: "ltr", pluralForms: ["other"] },
  { code: "ja", nativeName: "日本語", englishName: "Japanese", dir: "ltr", pluralForms: ["other"] },
  { code: "ko", nativeName: "한국어", englishName: "Korean", dir: "ltr", pluralForms: ["other"] },

  // South & Southeast Asian
  { code: "hi", nativeName: "हिन्दी", englishName: "Hindi", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "bn", nativeName: "বাংলা", englishName: "Bengali", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "ta", nativeName: "தமிழ்", englishName: "Tamil", dir: "ltr", pluralForms: ["one", "other"] },
  { code: "th", nativeName: "ไทย", englishName: "Thai", dir: "ltr", pluralForms: ["other"] },
  { code: "vi", nativeName: "Tiếng Việt", englishName: "Vietnamese", dir: "ltr", pluralForms: ["other"] },
  { code: "id", nativeName: "Bahasa Indonesia", englishName: "Indonesian", dir: "ltr", pluralForms: ["other"] },
  { code: "ms", nativeName: "Bahasa Melayu", englishName: "Malay", dir: "ltr", pluralForms: ["other"] },
  { code: "tl", nativeName: "Filipino", englishName: "Filipino", dir: "ltr", pluralForms: ["one", "other"] },
] as const;

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]["code"];
export type LanguagePref = "system" | LocaleCode;

export const LOCALE_MAP = new Map<string, LocaleInfo>(SUPPORTED_LOCALES.map((l) => [l.code, l]));

export function getLocaleInfo(code: string): LocaleInfo {
  return LOCALE_MAP.get(code) ?? SUPPORTED_LOCALES[0]!;
}

/**
 * Matches a browser/OS BCP 47 tag (e.g. `zh-TW`, `pt`, `es-MX`, `en-AU`, `fil`) to the
 * closest supported BringItBack locale, falling back to `en`.
 */
export function resolveLocaleTag(tag: string | null | undefined): LocaleCode {
  if (!tag) return "en";
  const norm = tag.trim().replace(/_/g, "-");
  if (!norm) return "en";

  // Exact case-insensitive match first.
  for (const l of SUPPORTED_LOCALES) {
    if (l.code.toLowerCase() === norm.toLowerCase()) return l.code;
  }

  const lower = norm.toLowerCase();
  const [lang = "", ...rest] = lower.split("-");
  const subtags = new Set(rest);

  // Script & region-sensitive mappings.
  if (lang === "zh") {
    if (subtags.has("hant") || subtags.has("tw") || subtags.has("hk") || subtags.has("mo")) return "zh-Hant";
    return "zh-Hans";
  }
  if (lang === "pt") {
    return subtags.has("pt") ? "pt-PT" : "pt-BR";
  }
  if (lang === "es") {
    return subtags.has("es") ? "es" : "es-419";
  }
  if (lang === "en") {
    if (subtags.has("gb") || subtags.has("au") || subtags.has("nz") || subtags.has("ie") || subtags.has("za")) return "en-GB";
    return "en";
  }
  if (lang === "no" || lang === "nn") return "nb";
  if (lang === "fil") return "tl";
  if (lang === "iw") return "he";
  if (lang === "in") return "id";
  if (lang === "bs" || lang === "sh") return "hr";

  // Prefix match on base language.
  for (const l of SUPPORTED_LOCALES) {
    if (l.code.toLowerCase() === lang) return l.code;
  }
  return "en";
}

export function detectSystemLocale(): LocaleCode {
  if (typeof navigator === "undefined") return "en";
  const candidates = Array.isArray(navigator.languages) && navigator.languages.length > 0 ? navigator.languages : [navigator.language];
  for (const c of candidates) {
    if (!c) continue;
    const resolved = resolveLocaleTag(c);
    // Prefer the first candidate that isn't a blind fallback unless it's genuinely English.
    if (resolved !== "en" || c.toLowerCase().startsWith("en")) return resolved;
  }
  return "en";
}
