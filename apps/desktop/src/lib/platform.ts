import i18n from "@/i18n";

const ua = typeof navigator !== "undefined" ? `${navigator.userAgent} ${navigator.platform}` : "";

export const isMac = /Mac|iPhone|iPad/.test(ua);
export const isWindows = /Win/.test(ua);

export const MOD = isMac ? "⌘" : "Ctrl";
export const modKey = (e: { metaKey: boolean; ctrlKey: boolean }) => (isMac ? e.metaKey : e.ctrlKey);

export const revealLabel = isMac ? "Show in Finder" : isWindows ? "Show in File Explorer" : "Show in Files";

export function getRevealLabel(): string {
  return isMac ? i18n.t("common.revealFinder") : isWindows ? i18n.t("common.revealExplorer") : i18n.t("common.revealFiles");
}
