import { ExternalLink, RefreshCw, ShieldAlert } from "lucide-react";
import { bridge } from "@/api/bridge";
import { Button, Modal } from "@/components/ui";
import { useApp } from "@/state/store";

export function PermissionModal() {
  const prompt = useApp((s) => s.fullDiskAccessPrompt);
  const dismiss = useApp((s) => s.dismissFullDiskAccessPrompt);
  const toast = useApp((s) => s.toast);

  const openSettings = async () => {
    try {
      await bridge().openFullDiskAccessSettings();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const retry = () => {
    const fn = prompt?.retry;
    dismiss();
    fn?.();
  };

  return (
    <Modal
      open={prompt !== null}
      onClose={dismiss}
      width={480}
      title="Full Disk Access required"
      icon={<ShieldAlert size={16} className="text-partial" />}
      footer={
        <>
          <Button variant="ghost" onClick={dismiss}>
            Cancel
          </Button>
          {prompt?.retry && (
            <Button variant="secondary" icon={<RefreshCw size={13} />} onClick={retry}>
              Try again
            </Button>
          )}
          <Button variant="primary" icon={<ExternalLink size={13} />} onClick={() => void openSettings()}>
            Open Full Disk Access
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3.5 text-[13px] leading-relaxed text-muted">
        <p>{prompt?.message}</p>
        <ol className="flex flex-col gap-2 rounded-[10px] border border-line bg-sunken px-3.5 py-3 text-[12.5px] text-fg">
          <li>
            <span className="font-semibold">1.</span> Click <span className="font-medium">Open Full Disk Access</span> below.
          </li>
          <li>
            <span className="font-semibold">2.</span> Toggle <span className="font-medium">BringItBack</span> on (or click <span className="font-medium">+</span> to add BringItBack from Applications).
          </li>
          <li>
            <span className="font-semibold">3.</span> Return here and click <span className="font-medium">Try again</span>.
          </li>
        </ol>
        <p className="text-[12px] text-subtle">
          BringItBack always opens drives strictly read-only — it never writes to the drive being scanned.
        </p>
      </div>
    </Modal>
  );
}
