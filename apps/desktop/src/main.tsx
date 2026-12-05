import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { loadBridge } from "@/api/bridge";
import i18n, { initI18n } from "@/i18n";
import { App } from "./App";
import { useApp } from "@/state/store";

const root = createRoot(document.getElementById("root")!);

const isPreviewWindow = new URLSearchParams(window.location.search).get("preview") === "1";

Promise.all([loadBridge(), initI18n()])
  .then(([b]) => {
    if (!isPreviewWindow) {
      useApp.getState().init(b.mode);
    }
    root.render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  })
  .catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    root.render(
      <div className="flex h-full items-center justify-center p-8 text-center text-[13px] text-muted">
        {i18n.t("common.connectError", { message })}
      </div>,
    );
  });
