import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Check, CheckCircle2, ChevronDown, CircleArrowUp, Download, ExternalLink, FileCode2, FileDown, FileText, FolderOpen, Globe, Monitor, Moon, RefreshCw, Search, ShieldCheck, Sun, WifiOff } from "lucide-react";
import { bridge, type NativeUpdateInfo, type UpdateCheckResult } from "@/api/bridge";
import { Button, Callout, Modal, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { detectSystemLocale, getLocaleInfo, SUPPORTED_LOCALES, type LanguagePref } from "@/i18n";
import { getRevealLabel } from "@/lib/platform";
import { exportRecoveryReport } from "@/state/actions";
import { useApp } from "@/state/store";
import pkg from "../../package.json";

export type SettingsAction = "check-updates" | "export-diagnostics";

/** Opens Settings, optionally running one of its actions straight away. */
export function openSettings(action?: SettingsAction) {
  window.dispatchEvent(new CustomEvent("bib:open-settings", { detail: action ? { action } : undefined }));
}

const APP_VERSION = pkg.version;
export const formatVersionTag = (v: string) => `v${v.replace(/^v/i, "")}`;
const ver = formatVersionTag;
const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

// Prefer full Markdown release notes from GitHub Releases over a bare release URL in latest.json.
export function pickUpdateNotes(releaseNotes: string | null | undefined, nativeNotes: string | null | undefined): string | null {
  const clean = (s: string | null | undefined) => s?.trim() || null;
  const r = clean(releaseNotes);
  const n = clean(nativeNotes);
  if (r) return r;
  if (n && !/^https?:\/\/\S+$/i.test(n)) return n;
  return n;
}

export function SettingsModal() {
  const { t } = useTranslation();
  const theme = useApp((s) => s.theme);
  const setTheme = useApp((s) => s.setTheme);
  const language = useApp((s) => s.language);
  const setLanguage = useApp((s) => s.setLanguage);
  const autoCheckUpdates = useApp((s) => s.autoCheckUpdates);
  const setAutoCheckUpdates = useApp((s) => s.setAutoCheckUpdates);
  const autoNameCarved = useApp((s) => s.autoNameCarved);
  const setAutoNameCarved = useApp((s) => s.setAutoNameCarved);
  const availableUpdate = useApp((s) => s.availableUpdate);
  const setAvailableUpdate = useApp((s) => s.setAvailableUpdate);
  const toast = useApp((s) => s.toast);
  const hasSession = useApp((s) => s.session !== null);

  const [open, setOpen] = useState(false);
  const [update, setUpdate] = useState<UpdateCheckResult | null>(null);
  const [native, setNative] = useState<NativeUpdateInfo | null>(null);
  const [installing, setInstalling] = useState(false);
  const [installError, setInstallError] = useState<string | null>(null);
  const [reportBusy, setReportBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<string | null>(null);
  const busy = useRef({ checking: false, exporting: false });

  const shownUpdate = update ?? availableUpdate;

  const checkUpdates = async () => {
    if (busy.current.checking) return;
    busy.current.checking = true;
    setChecking(true);
    setInstallError(null);
    try {
      // The signed in-app feed is checked alongside GitHub Releases; it never blocks the release check.
      const [res, nativeInfo] = await Promise.all([bridge().checkForUpdates(), bridge().checkNativeUpdate().catch(() => null)]);
      setUpdate(res);
      setNative(nativeInfo);
      if (res.updateAvailable) {
        setAvailableUpdate(res);
      } else if (nativeInfo?.supported && nativeInfo.available && nativeInfo.latestVersion) {
        setAvailableUpdate({
          currentVersion: nativeInfo.currentVersion || APP_VERSION,
          latestVersion: nativeInfo.latestVersion,
          updateAvailable: true,
          notes: nativeInfo.notes ?? undefined,
        });
      } else {
        setAvailableUpdate(null);
      }
    } catch (err) {
      setUpdate({ currentVersion: APP_VERSION, updateAvailable: false, error: errMsg(err) });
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
        toast(t("settings.diagnosticSavedToast"), "success");
      }
    } catch (err) {
      toast(t("settings.diagnosticSaveError", { message: errMsg(err) }), "error");
    } finally {
      busy.current.exporting = false;
      setExporting(false);
    }
  };

  const installNative = async () => {
    if (installing) return;
    setInstalling(true);
    setInstallError(null);
    try {
      // Verifies the signature, installs and restarts the app; it only returns on failure paths.
      await bridge().installNativeUpdate();
    } catch (err) {
      setInstallError(errMsg(err));
    } finally {
      setInstalling(false);
    }
  };

  const exportHtmlReport = async () => {
    if (reportBusy) return;
    setReportBusy(true);
    try {
      await exportRecoveryReport();
    } finally {
      setReportBusy(false);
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

  // If the passive startup check already spotted a newer release, check the signed native feed
  // as soon as Settings opens so "Download & install" appears without a second manual click.
  useEffect(() => {
    if (!open || !availableUpdate?.updateAvailable || native !== null || checking) return;
    let alive = true;
    void bridge()
      .checkNativeUpdate()
      .then((info) => {
        if (alive) setNative(info);
      })
      .catch(() => null);
    return () => {
      alive = false;
    };
  }, [open, availableUpdate?.updateAvailable, native, checking]);

  const openCustomRules = () => {
    setOpen(false);
    // Let Settings close (and hand focus back) before the tool opens.
    setTimeout(() => window.dispatchEvent(new CustomEvent("bib:open-tool", { detail: "custom-rules" })), 0);
  };

  const openRelease = async (url: string) => {
    try {
      await bridge().openExternalUrl(url);
      return;
    } catch {
      // Fall back to copying the URL if the OS launcher or browser popup blocker declines.
    }
    try {
      await navigator.clipboard.writeText(url);
      toast(t("settings.releaseLinkCopied"), "neutral");
    } catch {
      toast(url, "neutral");
    }
  };

  const currentVersionLabel = ver(shownUpdate?.currentVersion || APP_VERSION);

  return (
    <Modal
      open={open}
      onClose={() => setOpen(false)}
      width={540}
      title={t("settings.title")}
      footer={
        <Button variant="primary" onClick={() => setOpen(false)}>
          {t("common.done")}
        </Button>
      }
    >
      <div className="flex flex-col gap-5">
        <Section title={t("settings.appearance")}>
          <Row label={t("settings.theme")} description={t("settings.themeDesc")}>
            <Segmented
              label={t("settings.theme")}
              value={theme}
              onChange={setTheme}
              options={[
                { value: "system", label: <><Monitor size={13} />{t("settings.themeSystem")}</> },
                { value: "light", label: <><Sun size={13} />{t("settings.themeLight")}</> },
                { value: "dark", label: <><Moon size={13} />{t("settings.themeDark")}</> },
              ]}
            />
          </Row>

          <Row label={t("settings.language")} description={t("settings.languageDesc")}>
            <LanguagePicker value={language} onChange={(l) => void setLanguage(l)} />
          </Row>
        </Section>

        <Section title={t("settings.advancedTools")}>
          <Switch
            checked={autoNameCarved}
            onChange={setAutoNameCarved}
            label={t("home.autoNameCarved")}
            description={t("home.autoNameCarvedDesc")}
          />
          <Row label={t("settings.customRules")} description={t("settings.customRulesDesc")}>
            <Button size="sm" icon={<FileCode2 size={13} />} onClick={openCustomRules}>
              {t("settings.openEllipsis")}
            </Button>
          </Row>
        </Section>

        <Section title={t("settings.updatesAndDiagnostics")}>
          <Row label={t("settings.updates")} description={t("settings.updatesDesc")}>
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11.5px] text-subtle" dir="ltr" title={t("settings.currentVersion", { version: currentVersionLabel })}>
                {currentVersionLabel}
              </span>
              <Button size="sm" icon={checking ? <Spinner size={12} /> : <RefreshCw size={13} />} disabled={checking} onClick={() => void checkUpdates()}>
                {checking ? t("common.checking") : t("settings.checkForUpdates")}
              </Button>
            </div>
          </Row>
          {!checking && native?.supported && native.available ? (
            <NativeUpdateReady info={native} notes={pickUpdateNotes(shownUpdate?.notes, native.notes)} installing={installing} error={installError} onInstall={() => void installNative()} />
          ) : (
            shownUpdate && !checking && <UpdateResult result={shownUpdate} onOpenRelease={(u) => void openRelease(u)} onRetry={() => void checkUpdates()} />
          )}

          <Switch
            checked={autoCheckUpdates}
            onChange={setAutoCheckUpdates}
            label={t("settings.autoCheckUpdates")}
            description={t("settings.autoCheckUpdatesDesc")}
          />

          <Row label={t("settings.diagnosticReport")} description={t("settings.diagnosticReportDesc")}>
            <Button size="sm" icon={exporting ? <Spinner size={12} /> : <FileDown size={13} />} disabled={exporting} onClick={() => void exportReport()}>
              {exporting ? t("common.saving") : t("settings.exportEllipsis")}
            </Button>
          </Row>
          <p className="-mt-1 flex items-start gap-1.5 text-[11.5px] leading-snug text-subtle">
            <ShieldCheck size={13} className="mt-px shrink-0 text-intact" />
            {t("settings.diagnosticPrivacyNote")}
          </p>
          {hasSession && (
            <Row label={t("settings.recoveryReport")} description={t("settings.recoveryReportDesc")}>
              <Button size="sm" variant="ghost" icon={reportBusy ? <Spinner size={12} /> : <FileText size={13} />} disabled={reportBusy} onClick={() => void exportHtmlReport()}>
                {reportBusy ? t("common.saving") : t("settings.exportEllipsis")}
              </Button>
            </Row>
          )}
          {exported && (
            <div className="flex min-w-0 items-center gap-2 rounded-[8px] border border-line bg-sunken/60 py-1.5 pe-1.5 ps-2.5">
              <CheckCircle2 size={13} className="shrink-0 text-intact" />
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted" dir="ltr" title={exported}>
                {exported}
              </span>
              <Button
                size="sm"
                variant="ghost"
                icon={<FolderOpen size={13} />}
                onClick={() => void bridge().revealPath(exported).catch((err) => toast(errMsg(err), "error"))}
              >
                {getRevealLabel()}
              </Button>
            </div>
          )}
        </Section>
      </div>
    </Modal>
  );
}

function LanguagePicker({ value, onChange }: { value: LanguagePref; onChange: (l: LanguagePref) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);

  const detectedInfo = getLocaleInfo(detectSystemLocale());
  const currentLabel = value === "system" ? t("settings.languageSystem", { detected: detectedInfo.nativeName }) : getLocaleInfo(value).nativeName;

  useEffect(() => {
    if (!open) {
      setQuery("");
      return;
    }
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return SUPPORTED_LOCALES;
    return SUPPORTED_LOCALES.filter(
      (l) => l.nativeName.toLowerCase().includes(q) || l.englishName.toLowerCase().includes(q) || l.code.toLowerCase().includes(q),
    );
  }, [query]);

  const pick = (next: LanguagePref) => {
    onChange(next);
    setOpen(false);
  };

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="inline-flex h-7 max-w-[220px] items-center gap-1.5 rounded-[7px] border border-line-strong bg-raised px-2.5 text-[12px] font-medium text-fg shadow-[0_1px_0_rgba(0,0,0,0.04)] transition-colors hover:bg-hover"
      >
        <Globe size={13} className="shrink-0 text-muted" />
        <span className="truncate">{currentLabel}</span>
        <ChevronDown size={12} className="shrink-0 text-subtle" />
      </button>

      {open && (
        <div
          role="dialog"
          aria-label={t("settings.language")}
          className="anim-pop absolute end-0 top-[calc(100%+6px)] z-50 w-[264px] overflow-hidden rounded-[10px] border border-line-strong bg-raised shadow-pop"
        >
          <div className="flex items-center gap-1.5 border-b border-line px-2.5 py-2">
            <Search size={13} className="shrink-0 text-subtle" />
            <input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("settings.languageSearchPlaceholder")}
              className="min-w-0 flex-1 bg-transparent text-[12px] outline-none placeholder:text-subtle"
            />
          </div>
          <div role="listbox" className="scroll-quiet max-h-[240px] overflow-y-auto p-1">
            {!query.trim() && (
              <button
                type="button"
                role="option"
                aria-selected={value === "system"}
                onClick={() => pick("system")}
                className={cx(
                  "flex w-full items-center gap-2 rounded-[7px] px-2 py-1.5 text-start text-[12.5px] transition-colors",
                  value === "system" ? "bg-accent-soft text-fg" : "text-fg hover:bg-hover",
                )}
              >
                <span className={cx("flex size-3.5 shrink-0 items-center justify-center", value === "system" ? "text-accent" : "text-transparent")}>
                  <Check size={12} strokeWidth={2.5} />
                </span>
                <span className="min-w-0 flex-1 truncate">{t("settings.languageSystem", { detected: detectedInfo.nativeName })}</span>
              </button>
            )}
            {filtered.map((l) => {
              const selected = value === l.code;
              return (
                <button
                  key={l.code}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  onClick={() => pick(l.code)}
                  className={cx(
                    "flex w-full items-center gap-2 rounded-[7px] px-2 py-1.5 text-start text-[12.5px] transition-colors",
                    selected ? "bg-accent-soft text-fg" : "text-fg hover:bg-hover",
                  )}
                >
                  <span className={cx("flex size-3.5 shrink-0 items-center justify-center", selected ? "text-accent" : "text-transparent")}>
                    <Check size={12} strokeWidth={2.5} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium" dir={l.dir}>
                      {l.nativeName}
                    </span>
                    {l.englishName !== l.nativeName && <span className="block truncate text-[11px] text-subtle">{l.englishName}</span>}
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-subtle" dir="ltr">
                    {l.code}
                  </span>
                </button>
              );
            })}
            {filtered.length === 0 && (
              <div className="px-2 py-4 text-center text-[12px] text-muted">{t("settings.noLanguageMatches", { query })}</div>
            )}
          </div>
        </div>
      )}
    </div>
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

function NativeUpdateReady({
  info,
  notes,
  installing,
  error,
  onInstall,
}: {
  info: NativeUpdateInfo;
  notes: string | null;
  installing: boolean;
  error: string | null;
  onInstall: () => void;
}) {
  const { t } = useTranslation();
  const text = notes?.trim();
  return (
    <div className="flex flex-col gap-2">
      <Callout
        tone="info"
        icon={<CircleArrowUp size={15} />}
        title={info.latestVersion ? t("settings.updateAvailable", { version: ver(info.latestVersion) }) : t("settings.updateReady")}
        action={
          <Button size="sm" variant="primary" icon={installing ? <Spinner size={12} /> : <Download size={13} />} disabled={installing} onClick={onInstall}>
            {installing ? t("settings.installing") : t("settings.downloadAndInstall")}
          </Button>
        }
      >
        {t("settings.youHaveVersion", { version: ver(info.currentVersion || APP_VERSION) })} {t("settings.restartsAfterInstall")}
      </Callout>
      {error && (
        <p role="alert" className="text-[12px] leading-snug text-overwritten">
          {t("settings.installFailed", { message: error })}
        </p>
      )}
      {text && (
        <div className="scroll-quiet max-h-36 overflow-y-auto rounded-[8px] border border-line bg-sunken/60 px-3 py-2 text-[12px] leading-relaxed whitespace-pre-wrap text-muted" data-selectable>
          {text.length > 1500 ? `${text.slice(0, 1500)}…` : text}
        </div>
      )}
    </div>
  );
}

function UpdateResult({ result: r, onOpenRelease, onRetry }: { result: UpdateCheckResult; onOpenRelease: (url: string) => void; onRetry: () => void }) {
  const { t } = useTranslation();
  if (r.error) {
    return (
      <Callout
        tone="caution"
        icon={<WifiOff size={15} />}
        title={t("settings.couldNotCheckUpdates")}
        action={
          <Button size="sm" variant="ghost" onClick={onRetry}>
            {t("common.tryAgain")}
          </Button>
        }
      >
        <span title={r.error}>{t("settings.offlineNote")}</span>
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
          title={t("settings.updateAvailable", { version: ver(r.latestVersion) })}
          action={
            r.releaseUrl ? (
              <Button size="sm" icon={<ExternalLink size={13} />} onClick={() => onOpenRelease(r.releaseUrl!)} title={r.releaseUrl}>
                {t("settings.viewRelease")}
              </Button>
            ) : undefined
          }
        >
          {t("settings.youHaveVersion", { version: ver(r.currentVersion || APP_VERSION) })}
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
    <Callout tone="success" icon={<CheckCircle2 size={15} />} title={t("settings.upToDate")}>
      {t("settings.latestReleaseNote", { version: ver(r.currentVersion || APP_VERSION) })}
    </Callout>
  );
}
