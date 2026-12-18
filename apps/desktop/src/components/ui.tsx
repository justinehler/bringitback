import { forwardRef, useEffect, useId, useRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { Check, Minus, X } from "lucide-react";
import type { ContentStatus, FilesystemKind, RecoveryHealth } from "@/api/bridge";
import i18n from "@/i18n";
import { FS_LABEL } from "@/lib/format";

export function cx(...c: Array<string | false | null | undefined>) {
  return c.filter(Boolean).join(" ");
}

/* --------------------------------- Button -------------------------------- */

type Variant = "primary" | "secondary" | "ghost" | "danger";

const VARIANT: Record<Variant, string> = {
  primary: "bg-accent text-accent-fg hover:bg-accent-hover shadow-[inset_0_1px_0_rgba(255,255,255,0.14)] disabled:bg-line-strong disabled:text-subtle disabled:shadow-none",
  secondary: "bg-raised text-fg border border-line-strong hover:bg-hover shadow-[0_1px_0_rgba(0,0,0,0.04)] disabled:text-subtle",
  ghost: "text-muted hover:text-fg hover:bg-hover disabled:text-subtle",
  danger: "bg-overwritten text-white hover:brightness-110 disabled:opacity-50",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: "sm" | "md" | "lg";
  icon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button({ variant = "secondary", size = "md", icon, className, children, ...rest }, ref) {
  return (
    <button
      ref={ref}
      type="button"
      className={cx(
        "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-[7px] font-medium whitespace-nowrap transition-colors disabled:pointer-events-none",
        size === "sm" && "h-7 px-2.5 text-[12px]",
        size === "md" && "h-8 px-3 text-[13px]",
        size === "lg" && "h-9 px-4 text-[13px]",
        VARIANT[variant],
        className,
      )}
      {...rest}
    >
      {icon}
      {children}
    </button>
  );
});

export const IconButton = forwardRef<HTMLButtonElement, ButtonHTMLAttributes<HTMLButtonElement> & { label: string; active?: boolean; size?: "sm" | "md" }>(function IconButton(
  { label, active, size = "md", className, children, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type="button"
      aria-label={label}
      title={label}
      aria-pressed={active}
      className={cx(
        "inline-flex shrink-0 items-center justify-center rounded-[7px] transition-colors disabled:pointer-events-none disabled:opacity-40",
        size === "sm" ? "size-7" : "size-8",
        active ? "bg-accent-soft text-accent" : "text-muted hover:bg-hover hover:text-fg",
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
});

/* -------------------------------- Checkbox ------------------------------- */

export function Checkbox({
  checked,
  indeterminate,
  onChange,
  label,
  className,
  disabled,
}: {
  checked: boolean;
  indeterminate?: boolean;
  onChange: (v: boolean) => void;
  label: string;
  className?: string;
  disabled?: boolean;
}) {
  const on = checked || indeterminate;
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={indeterminate ? "mixed" : checked}
      aria-label={label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
      onDoubleClick={(e) => e.stopPropagation()}
      className={cx(
        "inline-flex size-4 shrink-0 items-center justify-center rounded-[4px] border transition-colors disabled:opacity-40",
        on ? "border-accent bg-accent text-accent-fg" : "border-line-strong bg-surface hover:border-subtle",
        className,
      )}
    >
      {indeterminate ? <Minus size={11} strokeWidth={3} /> : checked ? <Check size={11} strokeWidth={3} /> : null}
    </button>
  );
}

/* ---------------------------------- Switch ------------------------------- */

export function Switch({ checked, onChange, label, description }: { checked: boolean; onChange: (v: boolean) => void; label: string; description?: string }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <label htmlFor={id} className="min-w-0">
        <div className="text-[13px] text-fg">{label}</div>
        {description && <div className="mt-0.5 text-[12px] leading-snug text-muted">{description}</div>}
      </label>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={cx("relative mt-0.5 h-[18px] w-[30px] shrink-0 rounded-full transition-colors", checked ? "bg-accent" : "bg-line-strong")}
      >
        <span className={cx("absolute top-[2px] start-[2px] size-[14px] rounded-full bg-white shadow transition-transform", checked ? "translate-x-[12px] rtl:-translate-x-[12px]" : "translate-x-0")} />
      </button>
    </div>
  );
}

/* -------------------------------- Segmented ------------------------------ */

export function Segmented<T extends string>({
  value,
  onChange,
  options,
  size = "md",
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  options: Array<{ value: T; label: ReactNode; title?: string }>;
  size?: "sm" | "md";
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-[8px] bg-sunken p-0.5 ring-1 ring-line">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          title={o.title}
          onClick={() => onChange(o.value)}
          className={cx(
            "inline-flex items-center justify-center gap-1.5 rounded-[6px] font-medium transition-colors",
            size === "sm" ? "h-6 px-2 text-[12px]" : "h-7 px-3 text-[12.5px]",
            value === o.value ? "bg-raised text-fg shadow-[0_1px_2px_rgba(0,0,0,0.12)] ring-1 ring-line" : "text-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/* --------------------------------- Badges -------------------------------- */

const HEALTH_STYLE: Record<RecoveryHealth, { dot: string; text: string; bg: string }> = {
  intact: { dot: "bg-intact", text: "text-intact", bg: "bg-intact-soft" },
  partial: { dot: "bg-partial", text: "text-partial", bg: "bg-partial-soft" },
  overwritten: { dot: "bg-overwritten", text: "text-overwritten", bg: "bg-overwritten-soft" },
  unknown: { dot: "bg-subtle", text: "text-muted", bg: "bg-hover" },
};

export function healthLabel(h: RecoveryHealth): string {
  return i18n.t(`health.${h}`);
}

export function HealthBadge({ health, contentStatus, compact }: { health: RecoveryHealth; contentStatus?: ContentStatus; compact?: boolean }) {
  const h = HEALTH_STYLE[health];
  const label = contentStatus === "zeroedTrim" ? i18n.t("health.zeroedTrim") : healthLabel(health);
  if (compact) return <span className={cx("inline-block size-2 rounded-full", h.dot)} title={label} />;
  return (
    <span className={cx("inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-[11.5px] font-medium", h.bg, h.text)}>
      <span className={cx("size-1.5 rounded-full", h.dot)} />
      {label}
    </span>
  );
}

export function FsPill({ fs }: { fs: FilesystemKind }) {
  return <span className="inline-flex h-5 items-center rounded-[5px] border border-line-strong px-1.5 font-mono text-[10.5px] font-medium tracking-tight whitespace-nowrap text-muted" dir="ltr">{FS_LABEL[fs] ?? i18n.t("common.unknown")}</span>;
}

export function Tag({ children, tone = "neutral", icon }: { children: ReactNode; tone?: "neutral" | "accent" | "caution" | "active"; icon?: ReactNode }) {
  return (
    <span
      className={cx(
        "inline-flex h-5 items-center gap-1 rounded-[5px] px-1.5 text-[11px] font-medium",
        tone === "neutral" && "bg-hover text-muted",
        tone === "accent" && "bg-accent-soft text-accent",
        tone === "caution" && "bg-partial-soft text-partial",
        tone === "active" && "bg-active-soft text-active",
      )}
    >
      {icon}
      {children}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-[4px] border border-line-strong bg-sunken px-1 font-sans text-[10.5px] font-medium text-subtle">{children}</kbd>;
}

export function ProgressBar({ value, tone = "accent", className }: { value: number; tone?: "accent" | "active" | "intact" | "overwritten"; className?: string }) {
  return (
    <div className={cx("h-1.5 overflow-hidden rounded-full bg-line", className)} role="progressbar" aria-valuenow={Math.round(value * 100)} aria-valuemin={0} aria-valuemax={100}>
      <div
        className={cx(
          "h-full rounded-full transition-[width] duration-300 ease-out",
          tone === "accent" && "bg-accent",
          tone === "active" && "bg-active",
          tone === "intact" && "bg-intact",
          tone === "overwritten" && "bg-overwritten",
        )}
        style={{ width: `${Math.max(0, Math.min(1, value)) * 100}%` }}
      />
    </div>
  );
}

export function Spinner({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" className="animate-spin text-current" aria-hidden>
      <circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" strokeOpacity="0.2" strokeWidth="2" />
      <path d="M14.5 8A6.5 6.5 0 0 0 8 1.5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/* ---------------------------------- Modal -------------------------------- */

/** Tracks stacked open modals so Escape and global shortcuts respect the active dialog. */
const modalStack: string[] = [];

export function hasOpenModal(): boolean {
  return modalStack.length > 0;
}

export function pushModal(id: string): void {
  modalStack.push(id);
}

export function popModal(id: string): void {
  const idx = modalStack.lastIndexOf(id);
  if (idx >= 0) modalStack.splice(idx, 1);
}

export function isTopModal(id: string): boolean {
  return modalStack[modalStack.length - 1] === id;
}

export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  width = 520,
  dismissable = true,
  icon,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  dismissable?: boolean;
  icon?: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  // Keep the latest callbacks without re-running the focus effect on every render.
  const onCloseRef = useRef(onClose);
  const dismissRef = useRef(dismissable);
  onCloseRef.current = onClose;
  dismissRef.current = dismissable;

  useEffect(() => {
    if (!open) return;
    modalStack.push(titleId);
    const prev = document.activeElement as HTMLElement | null;
    const t = setTimeout(() => {
      // Prefer an explicit target, then the first field in the body, then any enabled control.
      const root = ref.current;
      const el =
        root?.querySelector<HTMLElement>("[data-autofocus]") ??
        root?.querySelector<HTMLElement>("[data-modal-body] input, [data-modal-body] button:not([disabled])") ??
        root?.querySelector<HTMLElement>("button:not([disabled])");
      el?.focus();
    }, 20);
    const onKey = (e: KeyboardEvent) => {
      if (modalStack[modalStack.length - 1] !== titleId) return;
      if (e.key === "Escape" && dismissRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      }
      if (e.key === "Tab" && ref.current) {
        const f = ref.current.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"]), select, textarea');
        if (!f.length) return;
        const first = f[0]!;
        const last = f[f.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      clearTimeout(t);
      window.removeEventListener("keydown", onKey, true);
      const idx = modalStack.lastIndexOf(titleId);
      if (idx >= 0) modalStack.splice(idx, 1);
      prev?.focus?.();
    };
  }, [open, titleId]);

  if (!open) return null;
  return (
    <div className="anim-fade fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-[2px]" onMouseDown={(e) => e.target === e.currentTarget && dismissable && onClose()}>
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="anim-pop flex max-h-[calc(100vh-32px)] w-full flex-col overflow-hidden rounded-[12px] border border-line-strong bg-raised shadow-pop"
        style={{ maxWidth: width }}
      >
        <div className="flex items-center gap-2.5 border-b border-line px-5 py-3.5">
          {icon}
          <h2 id={titleId} className="min-w-0 flex-1 truncate text-[14px] font-semibold tracking-[-0.01em]">
            {title}
          </h2>
          {dismissable && (
            <IconButton label={i18n.t("common.close")} size="sm" onClick={onClose}>
              <X size={15} />
            </IconButton>
          )}
        </div>
        <div data-modal-body className="scroll-quiet min-h-0 flex-1 overflow-y-auto px-5 py-4">
          {children}
        </div>
        {footer && <div className="flex items-center justify-end gap-2 border-t border-line bg-sunken/60 px-5 py-3">{footer}</div>}
      </div>
    </div>
  );
}

export function Callout({ tone, icon, title, action, children }: { tone: "caution" | "info" | "danger" | "success"; icon: ReactNode; title: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return (
    <div
      className={cx(
        "flex items-start gap-2.5 rounded-[9px] border px-3 py-2.5",
        tone === "caution" && "border-partial/25 bg-partial-soft",
        tone === "info" && "border-active/25 bg-active-soft",
        tone === "danger" && "border-overwritten/30 bg-overwritten-soft",
        tone === "success" && "border-intact/25 bg-intact-soft",
      )}
    >
      <div className={cx("mt-px shrink-0", tone === "caution" && "text-partial", tone === "info" && "text-active", tone === "danger" && "text-overwritten", tone === "success" && "text-intact")}>{icon}</div>
      <div className="min-w-0 flex-1 text-[12.5px] leading-[1.5]">
        <div className="font-semibold text-fg">{title}</div>
        {children && <div className="mt-0.5 text-muted">{children}</div>}
      </div>
      {action && <div className="shrink-0 self-center">{action}</div>}
    </div>
  );
}
