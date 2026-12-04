import { useEffect, useRef, useState } from "react";
import { ChevronDown, Eye, EyeOff, Info, KeyRound, Lock } from "lucide-react";
import { bridge, type EncryptionInfo } from "@/api/bridge";
import { Button, Callout, Modal, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { useApp } from "@/state/store";

type Method = "password" | "recoveryKey";
type Kind = EncryptionInfo["kind"];

/** Formats a FileVault PRK (6×4 alphanumeric) or a BitLocker recovery password (8×6 digits). */
function formatRecoveryKey(v: string, kind: Kind) {
  if (kind === "bitlocker") {
    const digits = v.replace(/\D/g, "").slice(0, 48);
    return digits.match(/.{1,6}/g)?.join("-") ?? "";
  }
  const raw = v.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 24);
  return raw.match(/.{1,4}/g)?.join("-") ?? "";
}

/** Human name, a one-line explanation, and the wording for each secret, per encryption kind. */
const KIND_COPY: Record<Kind, { name: string; about: string; password: string; key: string; keyPlaceholder: string; keyHint: string }> = {
  filevault: {
    name: "FileVault",
    about: "FileVault is the built-in encryption on Mac drives.",
    password: "Password",
    key: "Personal Recovery Key",
    keyPlaceholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
    keyHint: "The 24-character key shown when FileVault was turned on, in six groups of four.",
  },
  bitlocker: {
    name: "BitLocker",
    about: "BitLocker is the built-in drive encryption on Windows.",
    password: "Password",
    key: "Recovery password",
    keyPlaceholder: "XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX",
    keyHint: "48 digits in eight groups of six. It's often saved in your Microsoft account (aka.ms/myrecoverykey) or printed when BitLocker was set up.",
  },
  luks: {
    name: "LUKS",
    about: "LUKS is the standard encryption for Linux drives.",
    password: "Passphrase",
    key: "Recovery key",
    keyPlaceholder: "",
    keyHint: "",
  },
  veracrypt: {
    name: "VeraCrypt",
    about: "VeraCrypt and TrueCrypt create password-protected encrypted volumes.",
    password: "Password",
    key: "Recovery key",
    keyPlaceholder: "",
    keyHint: "",
  },
};

export function UnlockModal() {
  const pid = useApp((s) => s.unlockPartitionId);
  const openUnlock = useApp((s) => s.openUnlock);
  const devices = useApp((s) => s.devices);
  const setDevices = useApp((s) => s.setDevices);
  const toast = useApp((s) => s.toast);
  const mode = useApp((s) => s.mode);
  const partition = devices.flatMap((d) => d.partitions).find((p) => p.id === pid);
  const enc = partition?.encryption ?? null;
  const kind: Kind = enc?.kind ?? "filevault";
  const copy = KIND_COPY[kind];
  // LUKS and VeraCrypt only take a passphrase, whatever the header claims.
  const accepts: Method[] = kind === "luks" || kind === "veracrypt" ? ["password"] : enc?.accepts.length ? enc.accepts : ["password"];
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

  const keyDigits = method === "recoveryKey" && kind === "bitlocker" ? secret.replace(/\D/g, "").length : null;
  const pimValue = pim.trim() === "" ? null : Number(pim);
  const pimInvalid = pimValue !== null && (!Number.isInteger(pimValue) || pimValue < 0 || pimValue > 2_147_483_647);
  const canSubmit = !!secret && !busy && !pimInvalid && (keyDigits === null || keyDigits === 48);

  const submit = async () => {
    if (!partition || !canSubmit) return;
    setBusy(true);
    setError(null);
    try {
      const next = await bridge().unlockVolume({
        partitionId: partition.id,
        method,
        secret,
        pim: showPim && pimValue ? pimValue : null,
        hidden: showHidden && hidden ? true : null,
      });
      setDevices(next);
      toast(`“${partition.name}” unlocked${hidden ? " (hidden volume)" : ""}`, "success");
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

  const schemeLabel = enc?.scheme ?? copy.name;
  const fieldLabel = method === "password" ? copy.password : copy.key;

  return (
    <Modal
      open={!!partition}
      onClose={close}
      title={`Unlock “${partition?.name ?? ""}”`}
      icon={<Lock size={16} className="text-partial" />}
      width={460}
      dismissable={!busy}
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={!canSubmit} icon={busy ? <Spinner size={13} /> : undefined}>
            {busy ? "Unlocking…" : "Unlock"}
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
            <span className="font-medium">{schemeLabel}</span> <span className="text-muted">encrypted · read-only unlock</span>
            {enc?.cipher && <span className="ml-1.5 font-mono text-[11px] text-subtle">{enc.cipher}</span>}
          </p>
          <p className="text-[12px] text-muted">{copy.about} Your password is only used to read the drive and is never saved.</p>
        </div>

        {enc?.uncertain && (
          <Callout tone="info" icon={<Info size={15} />} title="This might be an encrypted volume">
            {isVeraCrypt ? "VeraCrypt volumes look like random data, so we can only confirm it once the password works." : "We couldn't confirm the encryption type until it's unlocked."}
          </Callout>
        )}

        {accepts.length > 1 && (
          <Segmented
            label="Unlock with"
            value={method}
            onChange={(m) => {
              setMethod(m);
              setSecret("");
              setError(null);
            }}
            options={accepts.map((m) => ({ value: m, label: m === "password" ? copy.password : copy.key }))}
          />
        )}

        <label className="flex flex-col gap-1.5">
          <span className="flex items-baseline justify-between gap-2 text-[12px] font-medium">
            {fieldLabel}
            {keyDigits !== null && <span className={cx("font-mono text-[11px] font-normal", keyDigits === 48 ? "text-intact" : "text-subtle")}>{keyDigits} / 48 digits</span>}
          </span>
          <div className="flex h-9 items-center gap-1 rounded-[8px] border border-line-strong bg-surface px-2.5 focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/20">
            {method === "recoveryKey" && <KeyRound size={14} className="shrink-0 text-subtle" />}
            <input
              ref={inputRef}
              data-autofocus
              type={method === "password" && !show ? "password" : "text"}
              inputMode={method === "recoveryKey" && kind === "bitlocker" ? "numeric" : undefined}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              value={secret}
              onChange={(e) => setSecret(method === "recoveryKey" ? formatRecoveryKey(e.target.value, kind) : e.target.value)}
              placeholder={method === "recoveryKey" ? copy.keyPlaceholder : ""}
              className={
                method === "recoveryKey"
                  ? "min-w-0 flex-1 bg-transparent font-mono text-[12px] tracking-wide outline-none placeholder:text-subtle"
                  : "min-w-0 flex-1 bg-transparent text-[13px] outline-none"
              }
              aria-invalid={!!error}
            />
            {method === "password" && (
              <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} className="rounded p-1 text-subtle hover:text-fg">
                {show ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            )}
          </div>
          {method === "recoveryKey" && copy.keyHint && <span className="text-[11.5px] leading-snug text-subtle">{copy.keyHint}</span>}
          {enc?.hint && method === "password" && <span className="text-[11.5px] text-subtle">Hint: {enc.hint}</span>}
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
              className="flex w-full items-center gap-1.5 px-3 py-2 text-left text-[12px] font-medium text-muted transition-colors hover:text-fg"
            >
              <ChevronDown size={13} className={cx("transition-transform", !advancedOpen && "-rotate-90")} />
              VeraCrypt options
              {!advancedOpen && (pimValue || hidden) ? <span className="ml-auto text-[11px] font-normal text-accent">{[pimValue ? `PIM ${pimValue}` : "", hidden ? "hidden volume" : ""].filter(Boolean).join(" · ")}</span> : null}
            </button>
            {advancedOpen && (
              <div className="flex flex-col gap-3.5 border-t border-line px-3 py-3">
                {showPim && (
                  <label className="flex flex-col gap-1.5">
                    <span className="text-[12px] font-medium">PIM (optional)</span>
                    <input
                      type="text"
                      inputMode="numeric"
                      autoComplete="off"
                      value={pim}
                      onChange={(e) => setPim(e.target.value.replace(/\D/g, "").slice(0, 10))}
                      placeholder="Default"
                      className="h-8 w-36 rounded-[7px] border border-line-strong bg-surface px-2.5 font-mono text-[12.5px] outline-none placeholder:font-sans placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
                      aria-invalid={pimInvalid}
                    />
                    <span className="text-[11.5px] leading-snug text-subtle">Only needed if you picked a custom PIM (Personal Iterations Multiplier) when creating the volume.</span>
                  </label>
                )}
                {showHidden && (
                  <Switch
                    checked={hidden}
                    onChange={setHidden}
                    label="Open the hidden volume"
                    description="Use the hidden volume's password to open the volume tucked inside this one, instead of the outer volume."
                  />
                )}
              </div>
            )}
          </div>
        )}

        {mode === "mock" && (
          <p className="rounded-[7px] bg-active-soft px-2.5 py-1.5 text-[11.5px] text-active">
            Demo: enter any 4+ characters to unlock{kind === "bitlocker" ? ", or any 48-digit recovery password" : ""}.
          </p>
        )}
      </form>
    </Modal>
  );
}
