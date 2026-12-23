import { useEffect, useMemo } from "react";
import { TopBar } from "@/components/TopBar";
import { RecoveryTray } from "@/components/RecoveryTray";
import { Toasts } from "@/components/Toasts";
import { hasOpenModal } from "@/components/ui";
import { CommandPalette } from "@/modals/CommandPalette";
import { CustomRulesModal } from "@/modals/CustomRulesModal";
import { ImagerModal } from "@/modals/ImagerModal";
import { PermissionModal } from "@/modals/PermissionModal";
import { RecoveryModal } from "@/modals/RecoveryModal";
import { SettingsModal } from "@/modals/SettingsModal";
import { SmartPreflightModal } from "@/modals/SmartPreflightModal";
import { UnlockModal } from "@/modals/UnlockModal";
import { Home } from "@/screens/home/Home";
import { PreviewWindow } from "@/screens/preview/PreviewWindow";
import { Workspace } from "@/screens/workspace/Workspace";
import { applyTheme, useApp } from "@/state/store";
import { modKey } from "@/lib/platform";

export function App() {
  const screen = useApp((s) => s.screen);
  const theme = useApp((s) => s.theme);

  const previewTarget = useMemo(() => {
    const q = new URLSearchParams(window.location.search);
    if (q.get("preview") !== "1") return null;
    const sessionId = q.get("session");
    const entryId = q.get("entry");
    if (!sessionId || !entryId) return null;
    return { sessionId, entryId };
  }, []);

  // Follow the OS appearance while the preference is "system".
  useEffect(() => {
    applyTheme(theme);
    if (theme !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on = () => applyTheme("system");
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [theme]);

  // Quiet passive check for GitHub Releases at most once per 24h when enabled.
  useEffect(() => {
    if (previewTarget) return;
    const t = setTimeout(() => {
      void useApp.getState().runPassiveUpdateCheck();
    }, 3500);
    return () => clearTimeout(t);
  }, [previewTarget]);

  useEffect(() => {
    if (previewTarget) return;
    const onKey = (e: KeyboardEvent) => {
      const s = useApp.getState();
      if (modKey(e) && e.key.toLowerCase() === "k") {
        // Never open the palette over another open modal (could reset a running imager/partition modal).
        if (!s.paletteOpen && hasOpenModal()) return;
        e.preventDefault();
        s.setPaletteOpen(!s.paletteOpen);
      } else if (modKey(e) && e.key.toLowerCase() === "i" && s.screen === "workspace") {
        if (hasOpenModal()) return;
        e.preventDefault();
        s.toggleInspector();
      } else if ((modKey(e) && e.key.toLowerCase() === "r") || e.key === "F5") {
        // Never let the webview reload index.html (which drops the active scan and returns to home).
        e.preventDefault();
        if (!hasOpenModal()) void s.refreshListing();
      }
    };
    const onContextMenu = (e: MouseEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest('input, textarea, [contenteditable="true"], [contenteditable=""]')) return;
      if (window.getSelection()?.toString().trim()) return;
      // Suppress the native webview context menu ("Reload" reloads the page and resets the app).
      e.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("contextmenu", onContextMenu);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("contextmenu", onContextMenu);
    };
  }, [previewTarget]);

  useEffect(() => {
    if (previewTarget) return;
    const onOpenTool = (ev: Event) => {
      const detail = (ev as CustomEvent<unknown>).detail;
      const name = typeof detail === "string" ? detail : detail && typeof detail === "object" ? (detail as { tool?: unknown }).tool : null;
      if (name === "custom-rules") useApp.getState().openTool("custom-rules");
    };
    window.addEventListener("bib:open-tool", onOpenTool);
    return () => window.removeEventListener("bib:open-tool", onOpenTool);
  }, [previewTarget]);

  if (previewTarget) {
    return (
      <>
        <PreviewWindow sessionId={previewTarget.sessionId} entryId={previewTarget.entryId} />
        <Toasts />
      </>
    );
  }

  return (
    <div className="flex h-full flex-col bg-canvas">
      <TopBar />
      <main className="flex min-h-0 flex-1 flex-col">{screen === "home" ? <Home /> : <Workspace />}</main>
      <UnlockModal />
      <RecoveryModal />
      <ImagerModal />
      <PermissionModal />
      <SmartPreflightModal />
      <SettingsModal />
      <CustomRulesModal />
      <CommandPalette />
      <RecoveryTray />
      <Toasts />
    </div>
  );
}
