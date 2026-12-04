import { useEffect } from "react";
import { AlertTriangle } from "lucide-react";
import { Button, Callout } from "@/components/ui";
import { CustomRulesModal } from "@/modals/CustomRulesModal";
import { RawSearchModal } from "@/modals/RawSearchModal";
import { VideoReassemblyModal } from "@/modals/VideoReassemblyModal";
import { useApp, type WorkspaceTool } from "@/state/store";
import { DetailPane } from "./DetailPane";
import { FileBrowser } from "./FileBrowser";
import { Sidebar } from "./Sidebar";

const TOOLS: readonly WorkspaceTool[] = ["raw-search", "video-rebuild", "custom-rules", "duplicates"];

/** Reads the tool name from `bib:open-tool` events: `detail` is the name or `{ tool }`. */
function toolFromEvent(ev: Event): WorkspaceTool | null {
  const detail = (ev as CustomEvent<unknown>).detail;
  const name = typeof detail === "string" ? detail : detail && typeof detail === "object" ? (detail as { tool?: unknown }).tool : null;
  return typeof name === "string" && (TOOLS as readonly string[]).includes(name) ? (name as WorkspaceTool) : null;
}

export function Workspace() {
  const session = useApp((s) => s.session);
  const detailOpen = useApp((s) => s.detailOpen);
  const closeSession = useApp((s) => s.closeSession);

  // Command palette / settings open workspace tools with
  // `window.dispatchEvent(new CustomEvent("bib:open-tool", { detail: "raw-search" }))`.
  useEffect(() => {
    const onOpenTool = (ev: Event) => {
      const tool = toolFromEvent(ev);
      if (tool) useApp.getState().openTool(tool);
    };
    window.addEventListener("bib:open-tool", onOpenTool);
    return () => window.removeEventListener("bib:open-tool", onOpenTool);
  }, []);

  if (!session) return null;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {session.state === "failed" && (
        <div className="shrink-0 border-b border-line bg-canvas px-4 py-2.5">
          <Callout tone="danger" icon={<AlertTriangle size={16} />} title="Scan stopped by an error">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{session.error || "The drive stopped responding or couldn't be read."}</span>
              <Button size="sm" onClick={() => void closeSession()}>
                Back to Drives
              </Button>
            </div>
          </Callout>
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <FileBrowser />
        {detailOpen && <DetailPane />}
      </div>
      <RawSearchModal />
      <VideoReassemblyModal />
      <CustomRulesModal />
    </div>
  );
}
