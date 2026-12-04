import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { loadBridge } from "@/api/bridge";
import { App } from "./App";
import { useApp } from "@/state/store";

const root = createRoot(document.getElementById("root")!);

const isPreviewWindow = new URLSearchParams(window.location.search).get("preview") === "1";

loadBridge()
  .then((b) => {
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
    root.render(
      <div className="flex h-full items-center justify-center p-8 text-center text-[13px] text-muted">
        BringItBack couldn't connect to its recovery engine: {err instanceof Error ? err.message : String(err)}
      </div>,
    );
  });
