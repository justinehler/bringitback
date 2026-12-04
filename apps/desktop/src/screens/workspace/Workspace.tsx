import { AlertTriangle } from "lucide-react";
import { Button, Callout } from "@/components/ui";
import { useApp } from "@/state/store";
import { DetailPane } from "./DetailPane";
import { FileBrowser } from "./FileBrowser";
import { Sidebar } from "./Sidebar";

export function Workspace() {
  const session = useApp((s) => s.session);
  const detailOpen = useApp((s) => s.detailOpen);
  const closeSession = useApp((s) => s.closeSession);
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
    </div>
  );
}
