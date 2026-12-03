import { ChevronLeft, Monitor, Moon, PanelRightOpen, Search, Sun } from "lucide-react";
import { useApp, type ThemePref } from "@/state/store";
import { useSelectionSummary } from "@/state/derived";
import { MOD } from "@/lib/platform";
import { formatCount } from "@/lib/format";
import { LogoMarkAdaptive } from "./common";
import { Button, FsPill, IconButton, Kbd, Tag } from "./ui";

const NEXT_THEME: Record<ThemePref, ThemePref> = { system: "light", light: "dark", dark: "system" };
const THEME_LABEL: Record<ThemePref, string> = { system: "Theme: system", light: "Theme: light", dark: "Theme: dark" };

export function TopBar() {
  const screen = useApp((s) => s.screen);
  const session = useApp((s) => s.session);
  const theme = useApp((s) => s.theme);
  const setTheme = useApp((s) => s.setTheme);
  const mode = useApp((s) => s.mode);
  const inspector = useApp((s) => s.inspectorEnabled);
  const toggleInspector = useApp((s) => s.toggleInspector);
  const closeSession = useApp((s) => s.closeSession);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const setRecoveryOpen = useApp((s) => s.setRecoveryOpen);
  const sel = useSelectionSummary();

  const ThemeIcon = theme === "system" ? Monitor : theme === "light" ? Sun : Moon;
  const [device, partition] = session ? session.sourceLabel.split(" › ") : [];

  return (
    <header data-tauri-drag-region className="relative z-20 flex h-12 shrink-0 items-center gap-2 border-b border-line bg-canvas pr-3 pl-3.5">
      <div className="flex min-w-0 items-center gap-2" data-tauri-drag-region>
        <LogoMarkAdaptive size={24} />
        <span className="text-[14.5px] font-extrabold tracking-[-0.025em]" data-tauri-drag-region>
          <span className="text-brand-navy">BringIt</span>
          <span className="text-brand">Back</span>
        </span>
      </div>

      {screen === "workspace" && session && (
        <div className="ml-2 flex min-w-0 items-center gap-1.5">
          <div className="mx-1 h-5 w-px bg-line-strong" />
          <Button variant="ghost" size="sm" icon={<ChevronLeft size={15} />} onClick={() => void closeSession()} className="pl-1.5">
            Drives
          </Button>
          <div className="flex min-w-0 items-center gap-2 rounded-[7px] px-1.5 py-1">
            <span className="truncate text-[13px] font-medium">{partition ?? device}</span>
            {partition && <span className="hidden truncate text-[12px] text-subtle lg:inline">{device}</span>}
            {session.fs !== "unknown" && <FsPill fs={session.fs} />}
          </div>
        </div>
      )}

      <div className="flex flex-1 justify-center px-2" data-tauri-drag-region>
        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          className="flex h-8 w-full max-w-[360px] items-center gap-2 rounded-[8px] border border-line bg-sunken px-2.5 text-[12.5px] text-subtle transition-colors hover:border-line-strong hover:text-muted"
        >
          <Search size={14} />
          <span className="flex-1 truncate text-left">{screen === "workspace" ? "Search files or actions" : "Search drives or actions"}</span>
          <span className="flex gap-0.5">
            <Kbd>{MOD}</Kbd>
            <Kbd>K</Kbd>
          </span>
        </button>
      </div>

      <div className="flex items-center gap-1">
        {mode === "mock" && (
          <span title="Showing sample drives and files" className="mr-1 hidden xl:inline-flex">
            <Tag tone="neutral">Demo</Tag>
          </span>
        )}
        <IconButton label={THEME_LABEL[theme]} onClick={() => setTheme(NEXT_THEME[theme])}>
          <ThemeIcon size={16} />
        </IconButton>
        {screen === "workspace" && (
          <IconButton label={`${inspector ? "Hide" : "Show"} inspector (${MOD}I)`} active={inspector} onClick={toggleInspector}>
            <PanelRightOpen size={16} />
          </IconButton>
        )}
        {screen === "workspace" && (
          <Button
            variant="primary"
            className="ml-1.5 !bg-brand hover:!bg-brand-hover disabled:!bg-line-strong"
            disabled={sel.count === 0}
            onClick={() => setRecoveryOpen(true)}
          >
            Recover{sel.count > 0 && <span className="tnum opacity-90">({formatCount(sel.count)})</span>}
          </Button>
        )}
      </div>
    </header>
  );
}
