import { CheckCircle2, CircleAlert, Info, X } from "lucide-react";
import { useApp } from "@/state/store";
import { cx } from "./ui";

export function Toasts() {
  const toasts = useApp((s) => s.toasts);
  const dismiss = useApp((s) => s.dismissToast);
  return (
    <div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-4 z-[60] flex flex-col items-center gap-2 px-4">
      {toasts.map((t) => {
        const Icon = t.tone === "success" ? CheckCircle2 : t.tone === "error" ? CircleAlert : Info;
        return (
          <div key={t.id} role={t.tone === "error" ? "alert" : "status"} className="anim-pop pointer-events-auto flex max-w-[520px] items-start gap-2.5 rounded-[10px] border border-line-strong bg-raised py-2.5 pr-2 pl-3 text-[13px] shadow-pop">
            <Icon size={16} className={cx("mt-px shrink-0", t.tone === "success" && "text-intact", t.tone === "error" && "text-overwritten", t.tone === "neutral" && "text-active")} />
            <span className="min-w-0 flex-1 leading-snug">{t.text}</span>
            <button type="button" aria-label="Dismiss" onClick={() => dismiss(t.id)} className="rounded p-0.5 text-subtle hover:text-fg">
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
