import i18n from "@/i18n";

export interface PlatformInfo {
  isMac: boolean;
  isWindows: boolean;
  mod: "⌘" | "Ctrl";
}

export function detectPlatform(ua: string): PlatformInfo {
  const mac = /Mac|iPhone|iPad/.test(ua);
  const win = !mac && /Win/.test(ua);
  return { isMac: mac, isWindows: win, mod: mac ? "⌘" : "Ctrl" };
}

export function modKeyFor(platform: Pick<PlatformInfo, "isMac">, e: { metaKey: boolean; ctrlKey: boolean }): boolean {
  return platform.isMac ? e.metaKey : e.ctrlKey;
}

export function revealLabelFor(platform: Pick<PlatformInfo, "isMac" | "isWindows">): string {
  return platform.isMac ? i18n.t("common.revealFinder") : platform.isWindows ? i18n.t("common.revealExplorer") : i18n.t("common.revealFiles");
}

const ua = typeof navigator !== "undefined" ? `${navigator.userAgent} ${navigator.platform}` : "";
const current = detectPlatform(ua);

export const isMac = current.isMac;
export const isWindows = current.isWindows;

export const MOD = current.mod;
export const modKey = (e: { metaKey: boolean; ctrlKey: boolean }) => modKeyFor(current, e);

export function getRevealLabel(): string {
  return revealLabelFor(current);
}
