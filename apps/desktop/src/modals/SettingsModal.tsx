import { useEffect, useRef, useState, type ReactNode } from "react";
import { CheckCircle2, CircleArrowUp, ExternalLink, FileCode2, FileDown, FolderOpen, Monitor, Moon, RefreshCw, ShieldCheck, Sun, WifiOff } from "lucide-react";
import { bridge, type UpdateCheckResult } from "@/api/bridge";
import { Button, Callout, Modal, Segmented, Spinner } from "@/components/ui";
import { revealLabel } from "@/lib/platform";
import { useApp } from "@/state/store";

export type SettingsAction = "check-updates" | "export-diagnostics";

/** Opens Settings, optionally running one of its actions straight away. */
export function openSettings(action?: SettingsAction) {
  window.dispatchEvent(new CustomEvent("bib:open-settings", { detail: action ? { action } : undefined }));
}

const ver = (v: string) => `v${v.replace(/^v/i, "")}`;
const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

export function SettingsModal() {
  const theme = useApp((s) => s.theme);
  const setTheme = useApp((s) => s.setTheme);
  const toast = useApp((s) => s.toast);

  const [open, setOpen] = useState(false);
  const [update, setUpdate] = useState<UpdateCheckResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<string | null>(null);
  const busy = useRef({ checking: false, exporting: false });

  const checkUpdates = async () => {
    if (busy.current.checking) return;
    busy.current.checking = true;
    setChecking(true);
    try {
      setUpdate(await bridge().checkForUpdates());
    } catch (err) {
      setUpdate({ currentVersion: "", updateAvailable: false, error: errMsg(err) });
    } finally {
      busy.current.checking = false;
      setChecking(false);
    }
  };

  const exportReport = async () => {
    if (busy.current.exporting) return;
    busy.current.exporting = true;
    setExporting(true);
    try {
      const path = await bridge().exportDiagnostics();
      if (path) {
        setExported(path);
        toast("Diagnostic report saved", "success");
      }
    } catch (err) {
      toast(`Couldn't save the report: ${errMsg(err)}`, "error");
    } finally {
      busy.current.exporting = false;
      setExporting(false);
    }
  };

  // Latest handlers for the window listener, which is attached once.
  const actions = useRef({ checkUpdates, exportReport });
  actions.current = { checkUpdates, exportReport };

  useEffect(() => {
    const onOpen = (e: Event) => {
      const action = (e as CustomEvent<{ action?: SettingsAction } | undefined>).detail?.action;
      setOpen(true);
      if (action === "check-updates") void actions.current.checkUpdates();
      else if (action === "export-diagnostics") void actions.current.exportReport();
    };
    window.addEventListener("bib:open-settings", onOpen);
    return () => window.removeEventListener("bib:open-settings", onOpen);
  }, []);

  const openCustomRules = () => {
    setOpen(false);
    // Let Settings close (and hand focus back) before the tool opens.
    setTimeout(() => window.dispatchEvent(new CustomEvent("bib:open-tool", { detail: "custom-rules" })), 0);
  };

  const openRelease = async (url: string) => {
    const w = window.open(url, "_blank");
    if (w) {
      w.opener = null;
      return;
    }
    // The desktop shell may not open external links; hand the user the link instead.
    try {
      await navigator.clipboard.writeText(url);
      toast("Release link copied. Paste it into your browser to download.", "neutral");
    } catch {
      toast(url, "neutral");
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => setOpen(false)}
      width={520}
      title="Settings"
      footer={
        <Button variant="primary" onClick={() => setOpen(false)}>
          Done
        </Button>
      }
    >
      <div className="flex flex-col gap-5">
        <Section title="Appearance">
          <Row label="Theme" description="Match your computer, or always use light or dark.">
            <Segmented
              label="Theme"
              value={theme}
              onChange={setTheme}
              options={[
                { value: "system", label: <><Monitor size={13} />System</> },
                { value: "light", label: <><Sun size={13} />Light</> },
                { value: "dark", label: <><Moon size={13} />Dark</> },
              ]}
            />
          </Row>
        </Section>

        <Section title="Advanced tools">
          <Row label="Custom carving rules" description="Teach deep scans to recognize file types BringItBack doesn't know yet.">
            <Button size="sm" icon={<FileCode2 size={13} />} onClick={openCustomRules}>
              Open…
            </Button>
          </Row>
        </Section>

        <Section title="Updates & diagnostics">
          <Row label="Updates" description="Compares this copy with the latest release on GitHub.">
            <Button size="sm" icon={checking ? <Spinner size={12} /> : <RefreshCw size={13} />} disabled={checking} onClick={() => void checkUpdates()}>
              {checking ? "Checking…" : "Check for updates"}
            </Button>
          </Row>
          {update && !checking && <UpdateResult result={update} onOpenRelease={(u) => void openRelease(u)} onRetry={() => void checkUpdates()} />}

          <Row label="Diagnostic report" description="Useful if you're reporting a problem to support.">
            <Button size="sm" icon={exporting ? <Spinner size={12} /> : <FileDown size={13} />} disabled={exporting} onClick={() => void exportReport()}>
              {exporting ? "Saving…" : "Export…"}
            </Button>
          </Row>
          <p className="-mt-1 flex items-start gap-1.5 text-[11.5px] leading-snug text-subtle">
            <ShieldCheck size={13} className="mt-px shrink-0 text-intact" />
            Includes OS, driver list, S.M.A.R.T. status, and error counts — never filenames, paths, or passwords.
          </p>
          {exported && (
            <div className="flex min-w-0 items-center gap-2 rounded-[8px] border border-line bg-sunken/60 py-1.5 pr-1.5 pl-2.5">
              <CheckCircle2 size={13} className="shrink-0 text-intact" />
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted" title={exported}>
                {exported}
              </span>
              <Button
                size="sm"
                variant="ghost"
                icon={<FolderOpen size={13} />}
                onClick={() => void bridge().revealPath(exported).catch((err) => toast(errMsg(err), "error"))}
              >
                {revealLabel}
              </Button>
            </div>
          )}
        </Section>
      </div>
    </Modal>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3 border-t border-line pt-4 first:border-t-0 first:pt-0">
      <h3 className="text-[12.5px] font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function Row({ label, description, children }: { label: string; description?: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <div className="min-w-0">
        <div className="text-[13px] text-fg">{label}</div>
        {description && <div className="mt-0.5 text-[12px] leading-snug text-muted">{description}</div>}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

function UpdateResult({ result: r, onOpenRelease, onRetry }: { result: UpdateCheckResult; onOpenRelease: (url: string) => void; onRetry: () => void }) {
  if (r.error) {
    return (
      <Callout
        tone="caution"
        icon={<WifiOff size={15} />}
        title="Couldn't check for updates"
        action={
          <Button size="sm" variant="ghost" onClick={onRetry}>
            Try again
          </Button>
        }
      >
        <span title={r.error}>You might be offline, or GitHub isn't reachable right now. Everything else keeps working.</span>
      </Callout>
    );
  }

  if (r.updateAvailable && r.latestVersion) {
    const notes = r.notes?.trim();
    return (
      <div className="flex flex-col gap-2">
        <Callout
          tone="info"
          icon={<CircleArrowUp size={15} />}
          title={`Update available: ${ver(r.latestVersion)}`}
          action={
            r.releaseUrl ? (
              <Button size="sm" icon={<ExternalLink size={13} />} onClick={() => onOpenRelease(r.releaseUrl!)} title={r.releaseUrl}>
                View release
              </Button>
            ) : undefined
          }
        >
          You have {ver(r.currentVersion)}.
        </Callout>
        {notes && (
          <div className="scroll-quiet max-h-36 overflow-y-auto rounded-[8px] border border-line bg-sunken/60 px-3 py-2 text-[12px] leading-relaxed whitespace-pre-wrap text-muted" data-selectable>
            {notes.length > 1500 ? `${notes.slice(0, 1500)}…` : notes}
          </div>
        )}
      </div>
    );
  }

  return (
    <Callout tone="success" icon={<CheckCircle2 size={15} />} title="You're up to date">
      BringItBack {ver(r.currentVersion)} is the latest release.
    </Callout>
  );
}
