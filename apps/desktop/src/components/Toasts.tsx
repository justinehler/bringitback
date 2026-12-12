import { useTranslation } from "react-i18next";
import { CheckCircle2, CircleAlert, Info, X } from "lucide-react";
import { useApp } from "@/state/store";
import { cx } from "./ui";

export function Toasts() {
  const { t } = useTranslation();
  const toasts = useApp((s) => s.toasts);
  const dismiss = useApp((s) => s.dismissToast);
  return (
    <div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-4 z-[60] flex flex-col items-center gap-2 px-4">
      {toasts.map((toastItem) => {
        const Icon = toastItem.tone === "success" ? CheckCircle2 : toastItem.tone === "error" ? CircleAlert : Info;
        return (
          <div key={toastItem.id} role={toastItem.tone === "error" ? "alert" : "status"} className="anim-pop pointer-events-auto flex max-w-[520px] items-start gap-2.5 rounded-[10px] border border-line-strong bg-raised py-2.5 pe-2 ps-3 text-[13px] shadow-pop">
            <Icon size={16} className={cx("mt-px shrink-0", toastItem.tone === "success" && "text-intact", toastItem.tone === "error" && "text-overwritten", toastItem.tone === "neutral" && "text-active")} />
            <span className="min-w-0 flex-1 leading-snug">{toastItem.text}</span>
            {toastItem.action && (
              <button
                type="button"
                onClick={() => {
                  toastItem.action!.run();
                  dismiss(toastItem.id);
                }}
                className="-my-0.5 shrink-0 rounded-[6px] px-1.5 py-0.5 text-[12.5px] font-medium text-accent transition-colors hover:bg-accent-soft"
              >
                {toastItem.action.label}
              </button>
            )}
            <button type="button" aria-label={t("recovery.dismiss")} onClick={() => dismiss(toastItem.id)} className="rounded p-0.5 text-subtle hover:text-fg">
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
