import { bridge } from "@/api/bridge";
import { useApp } from "./store";

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

export async function openDiskImage() {
  const app = useApp.getState();
  try {
    const dev = await bridge().openDiskImage();
    if (!dev) return null;
    await app.refreshDevices();
    app.toast(`Opened ${dev.name} read-only`, "success");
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
    app.toast("Saved scan loaded", "success");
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
    if (path) app.toast(`Scan saved to ${path.split(/[\\/]/).pop()}`, "success");
  } catch (err) {
    app.toast(errText(err), "error");
  }
}
