import { bridge } from "@/api/bridge";
import i18n from "@/i18n";
import { getRevealLabel } from "@/lib/platform";
import { useApp } from "./store";

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

/** Opens a disk image file, or (`"bundle"`) an Apple `.sparsebundle` folder. */
export async function openDiskImage(kind: "file" | "bundle" = "file") {
  const app = useApp.getState();
  try {
    const dev = kind === "bundle" ? await bridge().openSparseBundle(i18n.t("actions.openSparseBundleTitle")) : await bridge().openDiskImage();
    if (!dev) return null;
    await app.refreshDevices();
    app.toast(i18n.t("actions.openedImageToast", { name: dev.name }), "success");
    return dev;
  } catch (err) {
    app.toast(errText(err), "error");
    return null;
  }
}

export async function loadSavedScan() {
  const app = useApp.getState();
  try {
    const s = await bridge().loadSession();
    if (!s) return;
    await app.openSession(s);
    app.toast(i18n.t("actions.loadedScanToast"), "success");
  } catch (err) {
    app.toast(errText(err), "error");
  }
}

export async function saveCurrentSession() {
  const app = useApp.getState();
  const s = app.session;
  if (!s) return;
  try {
    const path = await bridge().saveSession(s.id);
    if (path) app.toast(i18n.t("actions.savedScanToast", { name: path.split(/[\\/]/).pop() ?? path }), "success");
  } catch (err) {
    app.toast(errText(err), "error");
  }
}

/** Keeps a suggested file name portable: no path separators or characters Windows rejects. */
export const safeFileName = (s: string) =>
  s
    .replace(/[\\/:*?"<>|\u0000-\u001f›]+/g, "-")
    .replace(/\s+/g, " ")
    .replace(/^[-. ]+|[-. ]+$/g, "")
    .slice(0, 80);

/** Saves the HTML health and recoverability report for the open scan. */
export async function exportRecoveryReport() {
  const app = useApp.getState();
  const s = app.session;
  if (!s) return;
  try {
    const label = safeFileName(s.sourceLabel);
    const name = label ? i18n.t("actions.reportFileNameFor", { source: label }) : i18n.t("actions.reportFileName");
    const dest = await bridge().pickReportDestination(i18n.t("actions.saveReportTitle"), `${name}.html`);
    if (!dest) return;
    const written = await bridge().exportHealthReport(s.id, dest, true);
    useApp.getState().toast(i18n.t("actions.reportSavedToast"), "success", {
      label: getRevealLabel(),
      run: () => void bridge().revealPath(written).catch((err: unknown) => useApp.getState().toast(errText(err), "error")),
    });
  } catch (err) {
    app.toast(i18n.t("actions.reportSaveError", { message: errText(err) }), "error");
  }
}
