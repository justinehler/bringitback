import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, FolderOpen, HardDriveUpload, Info, Lock, X } from "lucide-react";
import { bridge, type MountStatus } from "@/api/bridge";
import { Button, Callout, IconButton, Modal, Spinner, Switch, Tag } from "@/components/ui";
import { isWindows } from "@/lib/platform";
import { useApp } from "@/state/store";

const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

/**
 * Serves the open scan as a read-only file system so its files can be browsed in Finder or a
 * file manager before recovering them. Nothing can be written through the mount.
 */
export function MountModal() {
  const open = useApp((s) => s.mountOpen);
  const sessionId = useApp((s) => s.session?.id ?? null);
  return open && sessionId ? <MountModalInner sessionId={sessionId} /> : null;
}

function MountModalInner({ sessionId }: { sessionId: string }) {
  const { t } = useTranslation();
  const setOpen = useApp((s) => s.setMountOpen);
  const toast = useApp((s) => s.toast);
  const [status, setStatus] = useState<MountStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<"mount" | "unmount" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mountpoint, setMountpoint] = useState<string | null>(null);
  const [allowOther, setAllowOther] = useState(false);
  const [copied, setCopied] = useState(false);
  const live = useRef(true);

  useEffect(() => {
    live.current = true;
    bridge()
      .getMountStatus(sessionId)
      .then((s) => live.current && setStatus(s && s.active ? s : null))
      .catch((err: unknown) => live.current && setError(errMsg(err)))
      .finally(() => live.current && setLoading(false));
    return () => {
      live.current = false;
    };
  }, [sessionId]);

  const close = () => setOpen(false);

  const pick = async () => {
    try {
      const chosen = await bridge().pickMountFolder(t("mount.pickTitle"));
      if (chosen) setMountpoint(chosen);
    } catch (err) {
      toast(errMsg(err), "error");
    }
  };

  const mount = async () => {
    if (busy) return;
    setBusy("mount");
    setError(null);
    try {
      const s = await bridge().mountSession(sessionId, mountpoint, allowOther);
      if (!live.current) return;
      setStatus(s);
      if (s.mounted) toast(t("mount.mountedToast"), "success");
    } catch (err) {
      if (live.current) setError(errMsg(err));
    } finally {
      if (live.current) setBusy(null);
    }
  };

  const unmount = async () => {
    if (busy) return;
    setBusy("unmount");
    setError(null);
    try {
      await bridge().unmountSession(sessionId);
      if (!live.current) return;
      setStatus(null);
      setCopied(false);
      toast(t("mount.stoppedToast"), "neutral");
    } catch (err) {
      if (live.current) setError(errMsg(err));
    } finally {
      if (live.current) setBusy(null);
    }
  };

  const copyCommand = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
      setTimeout(() => live.current && setCopied(false), 1600);
    } catch {
      toast(t("mount.copyFailed"), "error");
    }
  };

  const reveal = (path: string) => void bridge().revealPath(path).catch((err: unknown) => toast(errMsg(err), "error"));

  const active = status?.active ? status : null;

  const footer = active ? (
    <>
      <Button variant="ghost" onClick={() => void unmount()} disabled={!!busy} icon={busy === "unmount" ? <Spinner size={13} /> : undefined} className="me-auto">
        {active.mounted ? t("mount.unmount") : t("mount.stopServer")}
      </Button>
      {active.mounted && active.mountpoint && (
        <Button icon={<FolderOpen size={14} />} onClick={() => reveal(active.mountpoint!)}>
          {t("mount.openFolder")}
        </Button>
      )}
      <Button variant="primary" onClick={close} data-autofocus>
        {t("common.done")}
      </Button>
    </>
  ) : (
    <>
      <Button variant="ghost" onClick={close} disabled={busy === "mount"}>
        {t("common.cancel")}
      </Button>
      <Button variant="primary" disabled={loading || !!busy} onClick={() => void mount()} icon={busy === "mount" ? <Spinner size={13} /> : <Lock size={13} />}>
        {t("mount.mountReadOnly")}
      </Button>
    </>
  );

  return (
    <Modal open onClose={close} dismissable={!busy} width={520} icon={<HardDriveUpload size={16} className="text-accent" />} title={t("mount.title")} footer={footer}>
      <div className="flex flex-col gap-4">
        {error && (
          <Callout tone="danger" icon={<Info size={15} />} title={t("mount.error")}>
            {error}
          </Callout>
        )}

        {loading ? (
          <div className="flex h-24 items-center justify-center text-muted">
            <Spinner />
          </div>
        ) : active ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className={active.mounted ? "size-2 rounded-full bg-intact" : "size-2 rounded-full bg-active"} aria-hidden />
              <span className="text-[13px] font-medium">{active.mounted ? t("mount.statusMounted") : t("mount.statusServing")}</span>
              <Tag tone="accent" icon={<Lock size={10} />}>
                {t("mount.readOnly")}
              </Tag>
              <span className="tnum font-mono text-[11.5px] text-subtle" dir="ltr">
                {t("mount.port", { port: active.port })}
              </span>
            </div>

            {active.mounted && active.mountpoint && (
              <div className="flex min-w-0 items-center gap-2 rounded-[8px] border border-line bg-sunken/60 px-3 py-2">
                <FolderOpen size={14} className="shrink-0 text-subtle" />
                <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-fg" dir="ltr" title={active.mountpoint} data-selectable>
                  {active.mountpoint}
                </span>
              </div>
            )}

            {active.note && <p className="text-[12.5px] leading-snug text-muted">{active.note}</p>}

            {!active.mounted && active.manualCommand && (
              <section className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[12.5px] font-semibold">{t("mount.manualCommand")}</h3>
                  <Button size="sm" variant="ghost" icon={copied ? <Check size={13} className="text-intact" /> : <Copy size={13} />} onClick={() => void copyCommand(active.manualCommand!)}>
                    {copied ? t("common.copied") : t("common.copy")}
                  </Button>
                </div>
                <pre dir="ltr" className="scroll-quiet max-h-32 overflow-auto rounded-[8px] border border-line bg-sunken/60 px-3 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all text-fg" data-selectable>
                  {active.manualCommand}
                </pre>
                <p className="text-[11.5px] text-subtle">{isWindows ? t("mount.manualHintWindows") : t("mount.manualHint")}</p>
              </section>
            )}
          </>
        ) : (
          <>
            <p className="text-[12.5px] text-muted">{isWindows ? t("mount.introWindows") : t("mount.intro")}</p>
            {!isWindows && (
              <>
                <section className="flex flex-col gap-1.5">
                  <h3 className="text-[12.5px] font-semibold">
                    {t("mount.mountAt")} <span className="font-normal text-subtle">({t("common.optional")})</span>
                  </h3>
                  <div className="flex min-w-0 items-center gap-2">
                    <Button size="sm" icon={<FolderOpen size={13} />} onClick={() => void pick()}>
                      {mountpoint ? t("mount.changeFolder") : t("mount.chooseFolder")}
                    </Button>
                    {mountpoint && (
                      <>
                        <span className="min-w-0 truncate font-mono text-[11.5px] text-muted" dir="ltr" title={mountpoint}>
                          {mountpoint}
                        </span>
                        <IconButton size="sm" label={t("mount.clearFolder")} onClick={() => setMountpoint(null)}>
                          <X size={13} />
                        </IconButton>
                      </>
                    )}
                  </div>
                  <p className="text-[11.5px] leading-snug text-subtle">{mountpoint ? t("mount.folderHint") : t("mount.noFolderHint")}</p>
                </section>
                <div className="border-t border-line pt-3.5">
                  <Switch checked={allowOther} onChange={setAllowOther} label={t("mount.allowOther")} description={t("mount.allowOtherDesc")} />
                </div>
              </>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}
