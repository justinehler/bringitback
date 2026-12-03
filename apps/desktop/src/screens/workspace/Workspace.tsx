import { useApp } from "@/state/store";
import { DetailPane } from "./DetailPane";
import { FileBrowser } from "./FileBrowser";
import { ScanStrip } from "./ScanStrip";
import { Sidebar } from "./Sidebar";

export function Workspace() {
  const session = useApp((s) => s.session);
  if (!session) return null;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <ScanStrip />
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <FileBrowser />
        <DetailPane />
      </div>
    </div>
  );
}
