import { useTranslation } from "react-i18next";
import { HardDriveDownload, ShieldAlert } from "lucide-react";
import { Button, Callout, Modal } from "@/components/ui";
import { formatCount } from "@/lib/format";
import { useApp } from "@/state/store";

/** Global S.M.A.R.T. pre-flight warning shown before long deep/whole-disk reads on wearing or failing drives. */
export function SmartPreflightModal() {
  const { t } = useTranslation();
  const prompt = useApp((s) => s.smartPrompt);
  const dismiss = useApp((s) => s.dismissSmartPrompt);
  const proceed = useApp((s) => s.proceedSmartPrompt);
  const setImagerOpen = useApp((s) => s.setImagerOpen);

  const device = prompt?.device;
  const smart = device?.smart;
  const failing = smart?.status === "failing";
  const facts = [
    smart?.temperatureC != null ? `${smart.temperatureC} °C` : null,
    smart?.powerOnHours != null ? t("smart.hoursPoweredOn", { count: formatCount(smart.powerOnHours) }) : null,
  ].filter(Boolean);

  return (
    <Modal
      open={!!prompt}
      onClose={dismiss}
      width={500}
      icon={<ShieldAlert size={16} className={failing ? "text-overwritten" : "text-partial"} />}
      title={t("smart.title")}
      footer={
        device && (
          <>
            <Button variant="ghost" onClick={proceed}>
              {t("smart.scanAnyway")}
            </Button>
            <Button
              variant="primary"
              data-autofocus
              icon={<HardDriveDownload size={14} />}
              onClick={() => {
                dismiss();
                setImagerOpen(true, device.id);
              }}
            >
              {t("smart.createImageFirst")}
            </Button>
          </>
        )
      }
    >
      {device && (
        <div className="flex flex-col gap-3.5">
          <Callout
            tone={failing ? "danger" : "caution"}
            icon={<ShieldAlert size={15} />}
            title={failing ? t("smart.driveFailing", { name: device.name }) : t("smart.driveWearing", { name: device.name })}
          >
            {t("smart.warningBody")}
          </Callout>
          <p className="text-[12.5px] leading-[1.55] text-muted">{t("smart.imageExplain")}</p>
          {smart && (
            <div className="rounded-[9px] border border-line bg-sunken/50 px-3 py-2.5 text-[12px]">
              <div className="text-subtle">{t("smart.reportHeading")}</div>
              <div className="mt-0.5 text-fg">{smart.summary}</div>
              {facts.length > 0 && <div className="mt-0.5 font-mono text-[11px] text-subtle">{facts.join(" · ")}</div>}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
