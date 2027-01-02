import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, Eye, EyeOff, Info, KeyRound, Lock } from "lucide-react";
import { bridge, type EncryptionInfo } from "@/api/bridge";
import { Button, Callout, Modal, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { useApp } from "@/state/store";

type Method = "password" | "recoveryKey";
type Kind = EncryptionInfo["kind"];

/** Formats a FileVault PRK (6×4 alphanumeric), a BitLocker recovery password (8×6 digits) or a ZFS raw key (64 hex digits, 8×8). */
export function formatRecoveryKey(v: string, kind: Kind) {
  if (kind === "zfs") {
    const hexDigits = v.toLowerCase().replace(/[^0-9a-f]/g, "").slice(0, 64);
    return hexDigits.match(/.{1,8}/g)?.join(" ") ?? "";
  }
  if (kind === "bitlocker") {
    const digits = v.replace(/\D/g, "").slice(0, 48);
    return digits.match(/.{1,6}/g)?.join("-") ?? "";
  }
  const raw = v.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 24);
  return raw.match(/.{1,4}/g)?.join("-") ?? "";
}

export interface UnlockValidation {
  keyTarget: number | null;
  keyDigits: number | null;
  pimValue: number | null;
  pimInvalid: boolean;
  canSubmit: boolean;
}

export function validateUnlockInput(input: {
  kind: Kind | undefined;
  method: Method;
  secret: string;
  pim: string;
  busy: boolean;
}): UnlockValidation {
  const { kind, method, secret, pim, busy } = input;
  const meta: KindMeta = (kind && KIND_META[kind]) || GENERIC_META;
  const keyTarget = method === "recoveryKey" ? (meta.keyDigits ?? null) : null;
  const keyDigits =
    keyTarget === null
      ? null
      : kind === "zfs"
        ? secret.replace(/[^0-9a-fA-F]/g, "").length
        : secret.replace(/\D/g, "").length;
  const pimValue = pim.trim() === "" ? null : Number(pim);
  const pimInvalid = pimValue !== null && (!Number.isInteger(pimValue) || pimValue < 0 || pimValue > 2_147_483_647);
  const canSubmit = (!!secret || kind === "wdBridge") && !busy && !pimInvalid && (keyDigits === null || keyDigits === keyTarget);
  return { keyTarget, keyDigits, pimValue, pimInvalid, canSubmit };
}

interface KindMeta {
  name: string;
  aboutKey: string;
  passwordKey: string;
  keyLabelKey: string;
  keyPlaceholder: string;
  keyHintKey: string;
  /** Digits a complete recovery key has (counted as the user types). */
  keyDigits?: number;
}

/** Used for a scheme this build doesn't know by name: plain wording, no guessed format. */
const GENERIC_META: KindMeta = {
  name: "",
  aboutKey: "unlock.genericAbout",
  passwordKey: "unlock.password",
  keyLabelKey: "unlock.recoveryKey",
  keyPlaceholder: "",
  keyHintKey: "",
};

/** Human name, a one-line explanation, and the wording for each secret, per encryption kind. */
const KIND_META: Record<Kind, KindMeta> = {
  filevault: {
    name: "FileVault",
    aboutKey: "unlock.filevaultAbout",
    passwordKey: "unlock.password",
    keyLabelKey: "unlock.personalRecoveryKey",
    keyPlaceholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
    keyHintKey: "unlock.filevaultKeyHint",
  },
  bitlocker: {
    name: "BitLocker",
    aboutKey: "unlock.bitlockerAbout",
    passwordKey: "unlock.password",
    keyLabelKey: "unlock.recoveryPassword",
    keyPlaceholder: "XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX",
    keyHintKey: "unlock.bitlockerKeyHint",
    keyDigits: 48,
  },
  luks: {
    name: "LUKS",
    aboutKey: "unlock.luksAbout",
    passwordKey: "unlock.passphrase",
    keyLabelKey: "unlock.recoveryKey",
    keyPlaceholder: "",
    keyHintKey: "",
  },
  veracrypt: {
    name: "VeraCrypt",
    aboutKey: "unlock.veracryptAbout",
    passwordKey: "unlock.password",
    keyLabelKey: "unlock.recoveryKey",
    keyPlaceholder: "",
    keyHintKey: "",
  },
  zfs: {
    name: "ZFS Native",
    aboutKey: "unlock.zfsAbout",
    passwordKey: "unlock.passphrase",
    keyLabelKey: "unlock.zfsRawKey",
    keyPlaceholder: "xxxxxxxx xxxxxxxx xxxxxxxx xxxxxxxx xxxxxxxx xxxxxxxx xxxxxxxx xxxxxxxx",
    keyHintKey: "unlock.zfsKeyHint",
    keyDigits: 64,
  },
  bcachefs: {
    name: "bcachefs",
    aboutKey: "unlock.bcachefsAbout",
    passwordKey: "unlock.passphrase",
    keyLabelKey: "unlock.recoveryKey",
    keyPlaceholder: "",
    keyHintKey: "",
  },
  coreStorage: {
    name: "CoreStorage",
    aboutKey: "unlock.filevaultAbout",
    passwordKey: "unlock.password",
    keyLabelKey: "unlock.personalRecoveryKey",
    keyPlaceholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
    keyHintKey: "unlock.filevaultKeyHint",
  },
  wdBridge: {
    name: "WD USB Bridge",
    aboutKey: "triage.unlockWdBody",
    passwordKey: "unlock.password",
    keyLabelKey: "unlock.recoveryKey",
    keyPlaceholder: "",
    keyHintKey: "",
  },
};

export function UnlockModal() {
  const { t } = useTranslation();
  const pid = useApp((s) => s.unlockPartitionId);
  const openUnlock = useApp((s) => s.openUnlock);
  const devices = useApp((s) => s.devices);
  const setDevices = useApp((s) => s.setDevices);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const mode = useApp((s) => s.mode);
  const partition = devices.flatMap((d) => d.partitions).find((p) => p.id === pid);
  const enc = partition?.encryption ?? null;
  const kind = enc?.kind;
  const meta: KindMeta = (kind && KIND_META[kind]) || GENERIC_META;
  // LUKS, VeraCrypt, bcachefs and WD USB bridges only take a passphrase/password.
  const passphraseOnly = kind === "luks" || kind === "veracrypt" || kind === "bcachefs" || kind === "wdBridge";
  const accepts: Method[] = passphraseOnly ? ["password"] : enc?.accepts.length ? enc.accepts : ["password"];
  const isVeraCrypt = kind === "veracrypt";
  const showPim = isVeraCrypt && enc?.supportsPim !== false;
  const showHidden = isVeraCrypt && enc?.supportsHidden !== false;

  const [method, setMethod] = useState<Method>("password");
  const [secret, setSecret] = useState("");
  const [show, setShow] = useState(false);
  const [pim, setPim] = useState("");
  const [hidden, setHidden] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setSecret("");
    setError(null);
    setMethod(accepts[0] ?? "password");
    setShow(false);
    setPim("");
    setHidden(false);
    setAdvancedOpen(false);
    // Reset only when a different volume is opened.
  }, [pid]);

  // If the drive disconnects while this dialog is open, scrub typed secrets and clear unlockPartitionId.
  useEffect(() => {
    if (pid && !partition) {
      setSecret("");
      setPim("");
      setHidden(false);
      openUnlock(null);
    }
  }, [pid, partition, openUnlock]);

  const close = () => {
    setSecret("");
    setPim("");
    openUnlock(null);
  };

  const { keyTarget, keyDigits, pimValue, pimInvalid, canSubmit } = validateUnlockInput({ kind, method, secret, pim, busy });

  const submit = async () => {
    if (!partition || !canSubmit) return;
    setBusy(true);
    setError(null);
    try {
      const isCoreStorage = kind === "coreStorage" || enc?.scheme?.toLowerCase().includes("corestorage");
      if (isCoreStorage) {
        await bridge().unlockCoreStorage(
          partition.id,
          method === "password" ? secret : null,
          method === "recoveryKey" ? secret : null,
        );
        await refreshDevices();
      } else if (kind === "wdBridge") {
        await bridge().unlockWdBridge(partition.deviceId, secret || null);
        await refreshDevices();
      } else {
        const next = await bridge().unlockVolume({
          partitionId: partition.id,
          method,
          secret,
          pim: showPim && pimValue ? pimValue : null,
          hidden: showHidden && hidden ? true : null,
        });
        setDevices(next);
      }
      toast(hidden ? t("unlock.unlockedHiddenToast", { name: partition.name }) : t("unlock.unlockedToast", { name: partition.name }), "success");
      close();
    } catch (err) {
      if (err instanceof Error && "code" in err && (err.code === "fullDiskAccess" || err.code === "elevationCancelled")) {
        useApp.getState().handleActionError(err);
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      // Never keep the secret around after an attempt.
      setSecret("");
      setBusy(false);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  };

  const schemeLabel = enc?.scheme ?? (meta.name || t("unlock.encryptedVolume"));
  const fieldLabel = method === "password" ? t(meta.passwordKey) : t(meta.keyLabelKey);

  return (
    <Modal
      open={!!partition}
      onClose={close}
      title={t("unlock.title", { name: partition?.name ?? "" })}
      icon={<Lock size={16} className="text-partial" />}
      width={460}
      dismissable={!busy}
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={busy}>
            {t("common.cancel")}
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={!canSubmit} icon={busy ? <Spinner size={13} /> : undefined}>
            {busy ? t("unlock.unlocking") : t("unlock.unlock")}
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className="flex flex-col gap-1">
          <p className="text-[12.5px] text-fg">
            <span className="font-medium">{schemeLabel}</span> <span className="text-muted">{t("unlock.encryptedReadOnly")}</span>
            {enc?.cipher && (
              <span className="ms-1.5 font-mono text-[11px] text-subtle" dir="ltr">
                {enc.cipher}
              </span>
            )}
          </p>
          <p className="text-[12px] text-muted">
            {t(meta.aboutKey)} {t("unlock.passwordNotSaved")}
          </p>
        </div>

        {enc?.uncertain && (
          <Callout tone="info" icon={<Info size={15} />} title={t("unlock.uncertainTitle")}>
            {isVeraCrypt ? t("unlock.uncertainVeraCrypt") : t("unlock.uncertainGeneric")}
          </Callout>
        )}

        {accepts.length > 1 && (
          <Segmented
            label={t("unlock.unlockWith")}
            value={method}
            onChange={(m) => {
              setMethod(m);
              setSecret("");
              setError(null);
            }}
            options={accepts.map((m) => ({ value: m, label: m === "password" ? t(meta.passwordKey) : t(meta.keyLabelKey) }))}
          />
        )}

        <label className="flex flex-col gap-1.5">
          <span className="flex items-baseline justify-between gap-2 text-[12px] font-medium">
            {fieldLabel}
            {keyDigits !== null && keyTarget !== null && (
              <span className={cx("font-mono text-[11px] font-normal", keyDigits === keyTarget ? "text-intact" : "text-subtle")}>
                {keyTarget === 48 ? t("unlock.digitsProgress", { count: keyDigits }) : t("unlock.hexDigitsProgress", { count: keyDigits, total: keyTarget })}
              </span>
            )}
          </span>
          <div className="flex h-9 items-center gap-1 rounded-[8px] border border-line-strong bg-surface px-2.5 focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/20">
            {method === "recoveryKey" && <KeyRound size={14} className="shrink-0 text-subtle" />}
            <input
              ref={inputRef}
              data-autofocus
              type={method === "password" && !show ? "password" : "text"}
              inputMode={method === "recoveryKey" && kind === "bitlocker" ? "numeric" : undefined}
              dir="ltr"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              value={secret}
              onChange={(e) => setSecret(method === "recoveryKey" && kind ? formatRecoveryKey(e.target.value, kind) : e.target.value)}
              placeholder={method === "recoveryKey" ? meta.keyPlaceholder : kind === "wdBridge" ? t("triage.wdPasswordPlaceholder") : ""}
              className={
                method === "recoveryKey"
                  ? "min-w-0 flex-1 bg-transparent font-mono text-[12px] tracking-wide outline-none placeholder:text-subtle"
                  : "min-w-0 flex-1 bg-transparent text-[13px] outline-none"
              }
              aria-invalid={!!error}
            />
            {method === "password" && (
              <button type="button" onClick={() => setShow(!show)} aria-label={show ? t("unlock.hidePassword") : t("unlock.showPassword")} className="rounded p-1 text-subtle hover:text-fg">
                {show ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            )}
          </div>
          {method === "recoveryKey" && meta.keyHintKey && <span className="text-[11.5px] leading-snug text-subtle">{t(meta.keyHintKey)}</span>}
          {enc?.hint && method === "password" && <span className="text-[11.5px] text-subtle">{t("unlock.hint", { hint: enc.hint })}</span>}
          {error && (
            <span role="alert" className="text-[12px] text-overwritten">
              {error}
            </span>
          )}
        </label>

        {(showPim || showHidden) && (
          <div className="rounded-[9px] border border-line">
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              aria-expanded={advancedOpen}
              className="flex w-full items-center gap-1.5 px-3 py-2 text-start text-[12px] font-medium text-muted transition-colors hover:text-fg"
            >
              <ChevronDown size={13} className={cx("transition-transform", !advancedOpen && "-rotate-90 rtl:rotate-90")} />
              {t("unlock.veracryptOptions")}
              {!advancedOpen && (pimValue || hidden) ? <span className="ms-auto text-[11px] font-normal text-accent">{[pimValue ? `PIM ${pimValue}` : "", hidden ? t("unlock.hiddenVolumeTag") : ""].filter(Boolean).join(" · ")}</span> : null}
            </button>
            {advancedOpen && (
              <div className="flex flex-col gap-3.5 border-t border-line px-3 py-3">
                {showPim && (
                  <label className="flex flex-col gap-1.5">
                    <span className="text-[12px] font-medium">{t("unlock.pimLabel")}</span>
                    <input
                      type="text"
                      inputMode="numeric"
                      dir="ltr"
                      autoComplete="off"
                      value={pim}
                      onChange={(e) => setPim(e.target.value.replace(/\D/g, "").slice(0, 10))}
                      placeholder={t("common.default")}
                      className="h-8 w-36 rounded-[7px] border border-line-strong bg-surface px-2.5 font-mono text-[12.5px] outline-none placeholder:font-sans placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
                      aria-invalid={pimInvalid}
                    />
                    <span className="text-[11.5px] leading-snug text-subtle">{t("unlock.pimHint")}</span>
                  </label>
                )}
                {showHidden && (
                  <Switch
                    checked={hidden}
                    onChange={setHidden}
                    label={t("unlock.hiddenVolumeLabel")}
                    description={t("unlock.hiddenVolumeDesc")}
                  />
                )}
              </div>
            )}
          </div>
        )}

        {mode === "mock" && (
          <p className="rounded-[7px] bg-active-soft px-2.5 py-1.5 text-[11.5px] text-active">
            {kind === "bitlocker" ? t("unlock.demoHintBitlocker") : kind === "zfs" ? t("unlock.demoHintZfs") : t("unlock.demoHint")}
          </p>
        )}
      </form>
    </Modal>
  );
}
