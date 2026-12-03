import { useApp } from "@/state/store";
import { DetailPane } from "./DetailPane";
import { FileBrowser } from "./FileBrowser";
import { Sidebar } from "./Sidebar";

export function Workspace() {
  const session = useApp((s) => s.session);
  const detailOpen = useApp((s) => s.detailOpen);
  if (!session) return null;
  return (
    <div className="flex min-h-0 flex-1">
      <Sidebar />
      <FileBrowser />
      {detailOpen && <DetailPane />}
    </div>
  );
}
