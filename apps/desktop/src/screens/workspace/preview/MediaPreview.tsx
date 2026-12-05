import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Pause, Play, Volume2, VolumeX } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, cx } from "@/components/ui";
import i18n from "@/i18n";
import { formatClock } from "@/lib/format";

type VideoPayload = Extract<PreviewPayload, { kind: "video" }>;
type AudioPayload = Extract<PreviewPayload, { kind: "audio" }>;

/**
 * Shared playback clock. With a real media URL (engine-backed) it follows the
 * element; without one (sample data) it advances on its own so the controls,
 * scrubber and damaged-range behaviour can be exercised.
 */
function usePlayback(initialDuration: number, el: HTMLMediaElement | null, hasUrl: boolean) {
  const [time, setTime] = useState(0);
  const [duration, setDuration] = useState(initialDuration);
  const [playing, setPlaying] = useState(false);
  const [muted, setMuted] = useState(false);
  const [mediaError, setMediaError] = useState<string | null>(null);

  useEffect(() => {
    setTime(0);
    setPlaying(false);
    setMediaError(null);
    setDuration(initialDuration);
  }, [initialDuration]);

  useEffect(() => {
    if (hasUrl || !playing) return;
    let last = performance.now();
    let raf = 0;
    let cur = time;
    const step = (now: number) => {
      const dt = (now - last) / 1000;
      last = now;
      cur += dt;
      if (duration > 0 && cur >= duration) {
        setTime(duration);
        setPlaying(false);
        return;
      }
      setTime(cur);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, duration, hasUrl]);

  useEffect(() => {
    if (!el) return;
    const syncDuration = () => {
      if (Number.isFinite(el.duration) && el.duration > 0) setDuration(el.duration);
    };
    const onTime = () => setTime(el.currentTime);
    const onEnd = () => setPlaying(false);
    const onPause = () => setPlaying(false);
    const onPlay = () => setPlaying(true);
    const onErr = () => {
      setPlaying(false);
      setMediaError(i18n.t("detail.mediaPlayError"));
    };
    el.addEventListener("loadedmetadata", syncDuration);
    el.addEventListener("durationchange", syncDuration);
    el.addEventListener("timeupdate", onTime);
    el.addEventListener("ended", onEnd);
    el.addEventListener("pause", onPause);
    el.addEventListener("play", onPlay);
    el.addEventListener("error", onErr);
    return () => {
      el.removeEventListener("loadedmetadata", syncDuration);
      el.removeEventListener("durationchange", syncDuration);
      el.removeEventListener("timeupdate", onTime);
      el.removeEventListener("ended", onEnd);
      el.removeEventListener("pause", onPause);
      el.removeEventListener("play", onPlay);
      el.removeEventListener("error", onErr);
      el.pause();
      el.removeAttribute("src");
      el.load();
    };
  }, [el]);

  const toggle = () => {
    if (mediaError) return;
    const next = !playing;
    if (duration > 0 && time >= duration) {
      setTime(0);
      if (el) el.currentTime = 0;
    }
    if (el) {
      if (next) {
        el.play().catch(() => {
          setPlaying(false);
          setMediaError(i18n.t("detail.mediaStartError"));
        });
      } else {
        el.pause();
      }
    }
    setPlaying(next);
  };
  const seek = (t: number) => {
    if (duration <= 0) return;
    const v = Math.max(0, Math.min(duration, t));
    setTime(v);
    if (el) el.currentTime = v;
  };
  const toggleMute = () => {
    setMuted(!muted);
    if (el) el.muted = !muted;
  };
  return { time, duration, playing, toggle, seek, muted, toggleMute, mediaError };
}

function Scrubber({ time, duration, damaged, onSeek, children }: { time: number; duration: number; damaged: Array<[number, number]>; onSeek: (t: number) => void; children?: React.ReactNode }) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  const pct = duration > 0 ? Math.max(0, Math.min(100, (time / duration) * 100)) : 0;
  const seekFrom = (clientX: number) => {
    if (duration <= 0 || !ref.current) return;
    const r = ref.current.getBoundingClientRect();
    if (r.width <= 0) return;
    onSeek(((clientX - r.left) / r.width) * duration);
  };
  return (
    <div
      ref={ref}
      role="slider"
      tabIndex={0}
      aria-label={t("detail.seek")}
      aria-valuemin={0}
      aria-valuemax={Math.round(duration)}
      aria-valuenow={Math.round(time)}
      aria-valuetext={formatClock(time)}
      onKeyDown={(e) => {
        if (e.key === "ArrowRight") onSeek(time + 5);
        if (e.key === "ArrowLeft") onSeek(time - 5);
      }}
      onPointerDown={(e) => {
        e.currentTarget.setPointerCapture(e.pointerId);
        seekFrom(e.clientX);
      }}
      onPointerMove={(e) => e.buttons === 1 && seekFrom(e.clientX)}
      className="relative h-full flex-1 cursor-pointer"
      dir="ltr"
    >
      {children}
      {duration > 0 &&
        damaged.map(([a, b], i) => (
          <div key={i} title={t("health.overwritten")} className="hatch-overwritten absolute inset-y-0 opacity-70" style={{ left: `${(a / duration) * 100}%`, width: `${((b - a) / duration) * 100}%` }} />
        ))}
      <div className="pointer-events-none absolute inset-y-0 w-0.5 -translate-x-1/2 rounded bg-accent" style={{ left: `${pct}%` }} />
    </div>
  );
}

export function VideoPreview({ p, fullViewport = false }: { p: VideoPayload; fullViewport?: boolean }) {
  const { t } = useTranslation();
  const [el, setEl] = useState<HTMLVideoElement | null>(null);
  const { time, duration, playing, toggle, seek, muted, toggleMute, mediaError } = usePlayback(p.durationSec, el, !!p.url);
  const inDamage = p.damaged.some(([a, b]) => time >= a && time < b);
  const pct = duration > 0 ? Math.max(0, Math.min(100, (time / duration) * 100)) : 0;

  return (
    <div className={cx("flex flex-col overflow-hidden rounded-[9px] border border-line bg-black", fullViewport && "min-h-0 flex-1")}>
      <div className={cx("relative overflow-hidden", fullViewport ? "flex min-h-0 flex-1 items-center justify-center" : "aspect-video")} onClick={toggle}>
        {p.url ? (
          <video ref={setEl} src={p.url} poster={p.posterUrl} preload="metadata" className="size-full object-contain" playsInline />
        ) : (
          <img
            src={p.posterUrl}
            alt=""
            draggable={false}
            className="size-full object-cover"
            style={{
              filter: inDamage ? "grayscale(1) contrast(2.2) brightness(0.55)" : undefined,
            }}
          />
        )}
        {mediaError && (
          <div className="absolute inset-0 flex items-center justify-center bg-black/80 px-5 text-center text-[12px] text-white/85">
            {mediaError}
          </div>
        )}
        {!mediaError && inDamage && (
          <div className="absolute inset-0 flex items-center justify-center bg-[repeating-linear-gradient(0deg,rgba(255,255,255,0.05)_0_2px,transparent_2px_6px)]">
            <span className="rounded-[6px] bg-black/75 px-2.5 py-1 text-[12px] font-medium text-white">{t("detail.overwrittenSegment")}</span>
          </div>
        )}
        {!mediaError && !playing && !inDamage && (
          <div className="absolute inset-0 flex items-center justify-center">
            <span className="flex size-12 items-center justify-center rounded-full bg-black/55 text-white backdrop-blur-sm">
              <Play size={20} fill="currentColor" className="ml-0.5" />
            </span>
          </div>
        )}
      </div>
      <div className="flex h-9 items-center gap-2 bg-[#141518] px-2 text-white" dir="ltr">
        <IconButton size="sm" label={playing ? t("detail.pause") : t("detail.play")} disabled={!!mediaError} onClick={toggle} className="text-white/85 hover:bg-white/10 hover:text-white">
          {playing ? <Pause size={14} fill="currentColor" /> : <Play size={14} fill="currentColor" />}
        </IconButton>
        <span className="tnum w-[84px] font-mono text-[11px] text-white/75">
          {formatClock(time)} / {duration > 0 ? formatClock(duration) : "—"}
        </span>
        <div className="relative h-5 flex-1">
          <Scrubber time={time} duration={duration} damaged={p.damaged} onSeek={seek}>
            <div className="absolute inset-x-0 top-1/2 h-1 -translate-y-1/2 rounded-full bg-white/20" />
            <div className="absolute top-1/2 left-0 h-1 -translate-y-1/2 rounded-full bg-white/70" style={{ width: `${pct}%` }} />
          </Scrubber>
        </div>
        <IconButton size="sm" label={muted ? t("detail.unmute") : t("detail.mute")} onClick={toggleMute} className="text-white/85 hover:bg-white/10 hover:text-white">
          {muted ? <VolumeX size={14} /> : <Volume2 size={14} />}
        </IconButton>
      </div>
      <div className="border-t border-white/10 bg-[#141518] px-3 py-1.5 font-mono text-[10.5px] text-white/55" dir="ltr">
        {p.codec}
      </div>
    </div>
  );
}

export function AudioPreview({ p }: { p: AudioPayload }) {
  const { t } = useTranslation();
  const [el, setEl] = useState<HTMLAudioElement | null>(null);
  const { time, duration, playing, toggle, seek, mediaError } = usePlayback(p.durationSec, el, !!p.url);
  const progress = duration > 0 ? Math.max(0, Math.min(1, time / duration)) : 0;
  // Downsample to a bar count that stays legible in the narrow pane.
  const bars = useMemo(() => {
    if (p.peaks.length === 0) return [];
    const n = 64;
    const step = p.peaks.length / n;
    return Array.from({ length: n }, (_, i) => {
      const slice = p.peaks.slice(Math.floor(i * step), Math.max(Math.floor(i * step) + 1, Math.floor((i + 1) * step)));
      return slice.length ? Math.max(...slice) : 0;
    });
  }, [p.peaks]);

  return (
    <div className="overflow-hidden rounded-[9px] border border-line">
      {p.url && <audio ref={setEl} src={p.url} preload="metadata" />}
      {mediaError ? (
        <div className="bg-sunken/60 px-4 py-4 text-center text-[12px] text-muted">{mediaError}</div>
      ) : (
        <div className="flex items-center gap-3 bg-sunken/60 px-3 py-3" dir="ltr">
          <button type="button" onClick={toggle} aria-label={playing ? t("detail.pause") : t("detail.play")} className="flex size-9 shrink-0 items-center justify-center rounded-full bg-accent text-accent-fg hover:bg-accent-hover">
            {playing ? <Pause size={15} fill="currentColor" /> : <Play size={15} fill="currentColor" className="ml-0.5" />}
          </button>
          <div className="relative h-14 flex-1">
            <Scrubber time={time} duration={duration} damaged={p.damaged} onSeek={seek}>
              {bars.length > 0 ? (
                <div className="absolute inset-0 flex items-center gap-[2px]">
                  {bars.map((v, i) => {
                    const at = i / bars.length;
                    const dmg = duration > 0 && p.damaged.some(([a, b]) => at * duration >= a && at * duration < b);
                    return <div key={i} className={cx("flex-1 rounded-full", dmg ? "bg-overwritten/35" : at <= progress ? "bg-accent" : "bg-line-strong")} style={{ height: `${Math.max(6, v * 100)}%` }} />;
                  })}
                </div>
              ) : (
                <>
                  <div className="absolute inset-x-0 top-1/2 h-1.5 -translate-y-1/2 rounded-full bg-line-strong" />
                  <div className="absolute top-1/2 left-0 h-1.5 -translate-y-1/2 rounded-full bg-accent" style={{ width: `${progress * 100}%` }} />
                </>
              )}
            </Scrubber>
          </div>
        </div>
      )}
      <div className="flex items-center justify-between border-t border-line px-3 py-1.5 font-mono text-[10.5px] text-subtle" dir="ltr">
        <span>{p.codec}</span>
        <span className="tnum">
          {formatClock(time)} / {duration > 0 ? formatClock(duration) : "—"}
        </span>
      </div>
    </div>
  );
}
