import { useEffect, useRef, useState } from "react";
import { Eye, EyeOff, KeyRound, Lock } from "lucide-react";
import { bridge } from "@/api/bridge";
import { Button, Segmented, Spinner } from "@/components/ui";
import { Modal } from "@/components/ui";
import { useApp } from "@/state/store";

/** Formats a FileVault Personal Recovery Key as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX while typing. */
function formatRecoveryKey(v: string) {
  const raw = v.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 24);
  return raw.match(/.{1,4}/g)?.join("-") ?? "";
}

export function UnlockModal() {
  const pid = useApp((s) => s.unlockPartitionId);
  const openUnlock = useApp((s) => s.openUnlock);
  const devices = useApp((s) => s.devices);
  const setDevices = useApp((s) => s.setDevices);
  const toast = useApp((s) => s.toast);
  const mode = useApp((s) => s.mode);
  const partition = devices.flatMap((d) => d.partitions).find((p) => p.id === pid);

  const [method, setMethod] = useState<"password" | "recoveryKey">("password");
  const [secret, setSecret] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setSecret("");
    setError(null);
    setMethod("password");
    setShow(false);
  }, [pid]);

  const close = () => {
    setSecret("");
    openUnlock(null);
  };

  const submit = async () => {
    if (!partition || !secret || busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await bridge().unlockVolume({ partitionId: partition.id, method, secret });
      setDevices(next);
      toast(`“${partition.name}” unlocked`, "success");
      close();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      // Never keep the secret around after an attempt.
      setSecret("");
      setBusy(false);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  };

  const kind = partition?.encryption?.kind === "bitlocker" ? "BitLocker" : partition?.encryption?.kind === "luks" ? "LUKS" : "FileVault";
  const keyLabel = partition?.encryption?.kind === "bitlocker" ? "BitLocker recovery key" : "Personal Recovery Key";

  return (
    <Modal
      open={!!partition}
      onClose={close}
      title={`Unlock “${partition?.name ?? ""}”`}
      icon={<Lock size={16} className="text-partial" />}
      width={440}
      dismissable={!busy}
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={!secret || busy} icon={busy ? <Spinner size={13} /> : undefined}>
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
        <p className="text-[12.5px] text-muted">This volume is encrypted with {kind}. Unlock it to scan for deleted files. Unlocking is read-only and lasts until you quit BringItBack.</p>
        {(partition?.encryption?.accepts.length ?? 0) > 1 && (
          <Segmented
            label="Unlock with"
            value={method}
            onChange={(m) => {
              setMethod(m);
              setSecret("");
              setError(null);
            }}
            options={[
              { value: "password", label: "Password" },
              { value: "recoveryKey", label: keyLabel },
            ]}
          />
        )}
        <label className="flex flex-col gap-1.5">
          <span className="text-[12px] font-medium">{method === "password" ? "Password" : keyLabel}</span>
          <div className="flex h-9 items-center gap-1 rounded-[8px] border border-line-strong bg-surface px-2.5 focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/20">
            {method === "recoveryKey" && <KeyRound size={14} className="shrink-0 text-subtle" />}
            <input
              ref={inputRef}
              data-autofocus
              type={method === "password" && !show ? "password" : "text"}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              value={secret}
              onChange={(e) => setSecret(method === "recoveryKey" ? formatRecoveryKey(e.target.value) : e.target.value)}
              placeholder={method === "recoveryKey" ? "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" : ""}
              className={method === "recoveryKey" ? "min-w-0 flex-1 bg-transparent font-mono text-[12.5px] tracking-wide outline-none placeholder:text-subtle" : "min-w-0 flex-1 bg-transparent text-[13px] outline-none"}
              aria-invalid={!!error}
            />
            {method === "password" && (
              <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} className="rounded p-1 text-subtle hover:text-fg">
                {show ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            )}
          </div>
          {partition?.encryption?.hint && method === "password" && <span className="text-[11.5px] text-subtle">Hint: {partition.encryption.hint}</span>}
          {error && (
            <span role="alert" className="text-[12px] text-overwritten">
              {error}
            </span>
          )}
        </label>
        <p className="text-[11.5px] text-subtle">Your password is only used to unlock this volume. BringItBack never saves it.</p>
        {mode === "mock" && <p className="rounded-[7px] bg-active-soft px-2.5 py-1.5 text-[11.5px] text-active">Sample data: any password of 4 or more characters unlocks this volume, except “wrong”.</p>}
      </form>
    </Modal>
  );
}
