import { useTranslation } from "react-i18next";
import { ExternalLink, RefreshCw, ShieldAlert } from "lucide-react";
import { bridge } from "@/api/bridge";
import { Button, Modal } from "@/components/ui";
import { useApp } from "@/state/store";

export function PermissionModal() {
  const { t } = useTranslation();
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
      title={t("permission.title")}
      icon={<ShieldAlert size={16} className="text-partial" />}
      footer={
        <>
          <Button variant="ghost" onClick={dismiss}>
            {t("common.cancel")}
          </Button>
          {prompt?.retry && (
            <Button variant="secondary" icon={<RefreshCw size={13} />} onClick={retry}>
              {t("common.tryAgain")}
            </Button>
          )}
          <Button variant="primary" icon={<ExternalLink size={13} />} onClick={() => void openSettings()}>
            {t("permission.openFullDiskAccess")}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3.5 text-[13px] leading-relaxed text-muted">
        <p>{prompt?.message}</p>
        <ol className="flex flex-col gap-2 rounded-[10px] border border-line bg-sunken px-3.5 py-3 text-[12.5px] text-fg">
          <li>
            <span className="font-semibold">1.</span> {t("permission.step1")}
          </li>
          <li>
            <span className="font-semibold">2.</span> {t("permission.step2")}
          </li>
          <li>
            <span className="font-semibold">3.</span> {t("permission.step3")}
          </li>
        </ol>
        <p className="text-[12px] text-subtle">{t("permission.readOnlyNote")}</p>
      </div>
    </Modal>
  );
}
