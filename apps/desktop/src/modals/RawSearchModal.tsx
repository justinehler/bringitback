import { useEffect, useRef, useState } from "react";
import { Check, Copy, ScanSearch, Search } from "lucide-react";
import { bridge, type RawSearchHit, type RawSearchProgress, type SearchMode, type Unsubscribe } from "@/api/bridge";
import { Button, Callout, Modal, ProgressBar, Segmented, Spinner, Switch, cx } from "@/components/ui";
import { formatBytes, formatCount } from "@/lib/format";
import { useApp } from "@/state/store";

/** Hits kept in the list; the engine can report up to 100 000. */
const DISPLAY_CAP = 2_000;
const MAX_HIT_OPTIONS = [
  { value: "100", label: "100" },
  { value: "1000", label: "1,000" },
  { value: "10000", label: "10,000" },
] as const;
type MaxHits = (typeof MAX_HIT_OPTIONS)[number]["value"];

const HEX_RE = /^(0x)?[0-9a-fA-F]{2}([\s:-]*[0-9a-fA-F]{2})*$/;

const offsetHex = (n: number) => `0x${n.toString(16).toUpperCase()}`;

/** Searches the raw sectors of the open scan's drive or partition for text or a byte pattern. */
export function RawSearchModal() {
  const open = useApp((s) => s.rawSearchOpen);
  const setOpen = useApp((s) => s.setRawSearchOpen);
  const session = useApp((s) => s.session);
  const toast = useApp((s) => s.toast);

  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<SearchMode>("utf8");
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [maxHits, setMaxHits] = useState<MaxHits>("1000");
  const [progress, setProgress] = useState<RawSearchProgress | null>(null);
  const [hits, setHits] = useState<RawSearchHit[]>([]);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showHex, setShowHex] = useState(false);
  const [copied, setCopied] = useState<number | null>(null);
  const unsub = useRef<Unsubscribe | null>(null);
  const jobRef = useRef<string | null>(null);
  const openRef = useRef(open);
  openRef.current = open;

  const stopListening = () => {
    unsub.current?.();
    unsub.current = null;
  };

  // Closing the dialog stops a running search so it doesn't keep reading the drive.
  useEffect(() => {
    if (!open) return;
    return () => {
      stopListening();
      const job = jobRef.current;
      jobRef.current = null;
      if (job) {
        void bridge().cancelRawSearch(job).catch(() => undefined);
        setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
      }
    };
  }, [open]);

  // Results belong to one scan; start fresh when another one opens.
  useEffect(() => {
    setProgress(null);
    setHits([]);
    setError(null);
  }, [session?.id]);

  const running = progress?.state === "running" || starting;
  const trimmed = query.trim();
  const hexInvalid = mode === "hex" && trimmed !== "" && !HEX_RE.test(trimmed);
  const canSearch = !!session && trimmed !== "" && !hexInvalid && !running;

  const start = async () => {
    if (!session || !canSearch) return;
    setStarting(true);
    setError(null);
    setHits([]);
    setProgress(null);
    stopListening();
    try {
      const jobId = await bridge().startRawSearch({
        sessionId: session.id,
        query: mode === "hex" ? trimmed : query,
        mode,
        caseSensitive: mode === "hex" ? true : caseSensitive,
        maxHits: Number(maxHits),
      });
      if (!openRef.current) {
        void bridge().cancelRawSearch(jobId).catch(() => undefined);
        return;
      }
      jobRef.current = jobId;
      unsub.current = await bridge().onRawSearchProgress(jobId, (p) => {
        if (p.jobId !== jobRef.current) return;
        if (p.hits.length > 0) setHits((prev) => (prev.length >= DISPLAY_CAP ? prev : prev.concat(p.hits.slice(0, DISPLAY_CAP - prev.length))));
        // Keep the last running snapshot's counters when a late event arrives after a stop.
        setProgress((prev) => (prev && prev.state !== "running" && p.state === "running" ? prev : p));
        if (p.state !== "running") {
          jobRef.current = null;
          if (p.state === "failed") setError(p.error || "The search couldn't finish.");
        }
      });
      setProgress((prev) => prev ?? { jobId, state: "running", bytesDone: 0, bytesTotal: session.bytesTotal, hits: [], totalHits: 0, hitLimitReached: false, unreadableBytes: 0 });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setStarting(false);
    }
  };

  const cancel = () => {
    const job = jobRef.current;
    if (!job) return;
    void bridge()
      .cancelRawSearch(job)
      .catch((err) => toast(err instanceof Error ? err.message : String(err), "error"));
    jobRef.current = null;
    setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
  };

  const copyOffset = async (hit: RawSearchHit) => {
    try {
      await navigator.clipboard.writeText(offsetHex(hit.offset));
      setCopied(hit.offset);
      setTimeout(() => setCopied((c) => (c === hit.offset ? null : c)), 1400);
    } catch {
      toast("Couldn't copy to the clipboard.", "error");
    }
  };

  const frac = progress && progress.bytesTotal > 0 ? progress.bytesDone / progress.bytesTotal : 0;
  const total = progress?.totalHits ?? hits.length;
  const finished = !!progress && progress.state !== "running";

  return (
    <Modal open={open} onClose={() => setOpen(false)} width={720} title="Raw search" icon={<ScanSearch size={16} className="text-accent" />}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] leading-relaxed text-muted">
          Look for words or bytes anywhere on <span className="font-medium text-fg">{session?.sourceLabel ?? "this drive"}</span>, including space no file
          owns anymore. Handy for finding a lost note, an email address, or a known file header.
        </p>

        <form
          className="flex flex-col gap-2.5"
          onSubmit={(e) => {
            e.preventDefault();
            void start();
          }}
        >
          <div className="flex items-center gap-2">
            <label className={cx("flex h-8 min-w-0 flex-1 items-center gap-2 rounded-[7px] border bg-sunken px-2.5", hexInvalid ? "border-overwritten/60" : "border-line focus-within:border-accent")}>
              <Search size={14} className="shrink-0 text-subtle" />
              <input
                data-autofocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={mode === "hex" ? "e.g. FF D8 FF E0" : "Text to find…"}
                aria-label="Search for"
                spellCheck={false}
                className={cx("min-w-0 flex-1 bg-transparent text-[13px] outline-none placeholder:text-subtle", mode === "hex" && "font-mono")}
              />
            </label>
            {running ? (
              <Button onClick={cancel} disabled={starting}>
                Cancel
              </Button>
            ) : (
              <Button variant="primary" type="submit" disabled={!canSearch}>
                Search
              </Button>
            )}
          </div>
          {hexInvalid && <div className="text-[11.5px] text-overwritten">Use pairs of hex digits, like “FF D8 FF” or “0x504B0304”.</div>}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <Segmented<SearchMode>
              label="Search as"
              size="sm"
              value={mode}
              onChange={setMode}
              options={[
                { value: "utf8", label: "Text (UTF-8)", title: "Plain text, most files and web pages" },
                { value: "utf16", label: "UTF-16", title: "Windows and Office text" },
                { value: "hex", label: "Hex bytes", title: "An exact byte pattern" },
              ]}
            />
            <div className={cx("w-[150px]", mode === "hex" && "pointer-events-none opacity-50")}>
              <Switch checked={mode === "hex" ? true : caseSensitive} onChange={setCaseSensitive} label="Match case" />
            </div>
            <label className="ml-auto flex items-center gap-1.5 text-[12px] text-muted">
              Stop after
              <select
                value={maxHits}
                onChange={(e) => setMaxHits(e.target.value as MaxHits)}
                className="h-7 rounded-[7px] border border-line bg-sunken px-2 text-[12px] text-fg outline-none focus:border-accent"
              >
                {MAX_HIT_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
              hits
            </label>
          </div>
        </form>

        {error && <Callout tone="danger" icon={<ScanSearch size={15} />} title="Search stopped">{error}</Callout>}

        {progress && (
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[12px] text-muted">
              <span className="flex items-center gap-1.5">
                {progress.state === "running" && <Spinner size={12} />}
                {progress.state === "running"
                  ? "Searching…"
                  : progress.state === "done"
                    ? progress.hitLimitReached
                      ? "Stopped at the hit limit"
                      : "Search complete"
                    : progress.state === "cancelled"
                      ? "Search cancelled"
                      : "Search failed"}
              </span>
              <span className="tnum font-mono text-[11px]">
                {formatBytes(progress.bytesDone)} of {formatBytes(progress.bytesTotal)} · {formatCount(total)} {total === 1 ? "hit" : "hits"}
              </span>
            </div>
            <ProgressBar value={progress.state === "done" ? 1 : frac} tone={progress.state === "done" ? "intact" : "accent"} />
            {progress.unreadableBytes > 0 && <div className="text-[11.5px] text-partial">{formatBytes(progress.unreadableBytes)} couldn't be read and was skipped.</div>}
          </div>
        )}

        {hits.length > 0 && (
          <div className="flex flex-col overflow-hidden rounded-[9px] border border-line">
            <div className="flex h-8 items-center justify-between border-b border-line bg-sunken/60 px-3 text-[11.5px] text-subtle">
              <span>
                {total > hits.length ? `Showing the first ${formatCount(hits.length)} of ${formatCount(total)} hits` : `${formatCount(hits.length)} ${hits.length === 1 ? "hit" : "hits"}`}
              </span>
              <Segmented<"ascii" | "hex">
                label="Context view"
                size="sm"
                value={showHex ? "hex" : "ascii"}
                onChange={(v) => setShowHex(v === "hex")}
                options={[
                  { value: "ascii", label: "Text" },
                  { value: "hex", label: "Hex" },
                ]}
              />
            </div>
            <ul className="scroll-quiet max-h-[320px] divide-y divide-line overflow-y-auto" aria-label="Search hits">
              {hits.map((h, i) => (
                <li key={`${h.offset}:${i}`} className="group flex items-start gap-3 px-3 py-2 hover:bg-hover/50">
                  <div className="w-[118px] shrink-0">
                    <div className="tnum font-mono text-[12px] text-fg">{offsetHex(h.offset)}</div>
                    <div className="tnum font-mono text-[10.5px] text-subtle" title="Offset on the whole drive">
                      dev {offsetHex(h.deviceOffset)}
                    </div>
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[12.5px] font-medium text-fg" title={h.matchedText}>
                      {h.matchedText || <span className="text-subtle">{formatCount(h.length)} bytes</span>}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] leading-snug break-all text-subtle">{showHex ? h.contextHex : h.contextAscii}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void copyOffset(h)}
                    title="Copy offset"
                    aria-label={`Copy offset ${offsetHex(h.offset)}`}
                    className="mt-0.5 shrink-0 rounded-[6px] p-1 text-subtle opacity-60 transition-opacity group-hover:opacity-100 hover:bg-hover hover:text-fg focus-visible:opacity-100"
                  >
                    {copied === h.offset ? <Check size={13} className="text-intact" /> : <Copy size={13} />}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}

        {finished && hits.length === 0 && progress.state === "done" && (
          <div className="rounded-[9px] border border-dashed border-line px-4 py-6 text-center text-[12.5px] text-muted">
            No matches. Try a shorter phrase, turn off “Match case”, or switch to UTF-16 for Windows documents.
          </div>
        )}
      </div>
    </Modal>
  );
}
