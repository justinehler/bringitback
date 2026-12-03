import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, Volume2, VolumeX } from "lucide-react";
import type { PreviewPayload } from "@/api/bridge";
import { IconButton, cx } from "@/components/ui";
import { formatClock } from "@/lib/format";

type VideoPayload = Extract<PreviewPayload, { kind: "video" }>;
type AudioPayload = Extract<PreviewPayload, { kind: "audio" }>;

/**
 * Shared playback clock. With a real media URL (engine-backed) it follows the
 * element; without one (sample data) it advances on its own so the controls,
 * scrubber and damaged-range behaviour can be exercised.
 */
function usePlayback(duration: number, el: HTMLMediaElement | null, hasUrl: boolean) {
  const [time, setTime] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [muted, setMuted] = useState(false);

  useEffect(() => {
    if (hasUrl || !playing) return;
    let last = performance.now();
    let raf = 0;
    const step = (now: number) => {
      const dt = (now - last) / 1000;
      setTime((t) => {
        const next = t + dt;
        if (next >= duration) {
          setPlaying(false);
          return duration;
        }
        return next;
      });
      last = now;
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [playing, duration, hasUrl]);

  useEffect(() => {
    if (!el) return;
    const onTime = () => setTime(el.currentTime);
    const onEnd = () => setPlaying(false);
    el.addEventListener("timeupdate", onTime);
    el.addEventListener("ended", onEnd);
    return () => {
      el.removeEventListener("timeupdate", onTime);
      el.removeEventListener("ended", onEnd);
    };
  }, [el]);

  const toggle = () => {
    const next = !playing;
    if (time >= duration) setTime(0);
    if (el) void (next ? el.play() : el.pause());
    setPlaying(next);
  };
  const seek = (t: number) => {
    const v = Math.max(0, Math.min(duration, t));
    setTime(v);
    if (el) el.currentTime = v;
  };
  const toggleMute = () => {
    setMuted(!muted);
    if (el) el.muted = !muted;
  };
  return { time, playing, toggle, seek, muted, toggleMute };
}

function Scrubber({ time, duration, damaged, onSeek, children }: { time: number; duration: number; damaged: Array<[number, number]>; onSeek: (t: number) => void; children?: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const seekFrom = (clientX: number) => {
    const r = ref.current!.getBoundingClientRect();
    onSeek(((clientX - r.left) / r.width) * duration);
  };
  return (
    <div
      ref={ref}
      role="slider"
      tabIndex={0}
      aria-label="Seek"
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
    >
      {children}
      {damaged.map(([a, b], i) => (
        <div key={i} title="Overwritten" className="hatch-overwritten absolute inset-y-0 opacity-70" style={{ left: `${(a / duration) * 100}%`, width: `${((b - a) / duration) * 100}%` }} />
      ))}
      <div className="pointer-events-none absolute inset-y-0 w-0.5 -translate-x-1/2 rounded bg-accent" style={{ left: `${(time / duration) * 100}%` }} />
    </div>
  );
}

export function VideoPreview({ p }: { p: VideoPayload }) {
  const [el, setEl] = useState<HTMLVideoElement | null>(null);
  const { time, playing, toggle, seek, muted, toggleMute } = usePlayback(p.durationSec, el, !!p.url);
  const inDamage = p.damaged.some(([a, b]) => time >= a && time < b);

  return (
    <div className="overflow-hidden rounded-[9px] border border-line bg-black">
      <div className="relative aspect-video overflow-hidden" onClick={toggle}>
        {p.url ? (
          <video ref={setEl} src={p.url} poster={p.posterUrl} className="size-full object-contain" playsInline />
        ) : (
          <img
            src={p.posterUrl}
            alt=""
            draggable={false}
            className="size-full object-cover"
            style={{
              animation: "bib-kenburns 14s linear infinite alternate",
              animationPlayState: playing && !inDamage ? "running" : "paused",
              filter: inDamage ? "grayscale(1) contrast(2.5) brightness(0.55)" : undefined,
            }}
          />
        )}
        {inDamage && (
          <div className="absolute inset-0 flex items-center justify-center bg-[repeating-linear-gradient(0deg,rgba(255,255,255,0.05)_0_2px,transparent_2px_6px)]">
            <span className="rounded-[6px] bg-black/70 px-2.5 py-1.5 text-[12px] font-medium text-white">This part of the video was overwritten</span>
          </div>
        )}
        {!playing && !inDamage && (
          <div className="absolute inset-0 flex items-center justify-center">
            <span className="flex size-12 items-center justify-center rounded-full bg-black/55 text-white backdrop-blur-sm">
              <Play size={20} fill="currentColor" className="ml-0.5" />
            </span>
          </div>
        )}
      </div>
      <div className="flex h-9 items-center gap-2 bg-[#141518] px-2 text-white">
        <IconButton size="sm" label={playing ? "Pause" : "Play"} onClick={toggle} className="text-white/85 hover:bg-white/10 hover:text-white">
          {playing ? <Pause size={14} fill="currentColor" /> : <Play size={14} fill="currentColor" />}
        </IconButton>
        <span className="tnum w-[84px] font-mono text-[11px] text-white/75">
          {formatClock(time)} / {formatClock(p.durationSec)}
        </span>
        <div className="relative h-5 flex-1">
          <Scrubber time={time} duration={p.durationSec} damaged={p.damaged} onSeek={seek}>
            <div className="absolute inset-x-0 top-1/2 h-1 -translate-y-1/2 rounded-full bg-white/20" />
            <div className="absolute top-1/2 left-0 h-1 -translate-y-1/2 rounded-full bg-white/70" style={{ width: `${(time / p.durationSec) * 100}%` }} />
          </Scrubber>
        </div>
        <IconButton size="sm" label={muted ? "Unmute" : "Mute"} onClick={toggleMute} className="text-white/85 hover:bg-white/10 hover:text-white">
          {muted ? <VolumeX size={14} /> : <Volume2 size={14} />}
        </IconButton>
      </div>
      <div className="border-t border-white/10 bg-[#141518] px-3 py-1.5 font-mono text-[10.5px] text-white/55">{p.codec}</div>
    </div>
  );
}

export function AudioPreview({ p }: { p: AudioPayload }) {
  const [el, setEl] = useState<HTMLAudioElement | null>(null);
  const { time, playing, toggle, seek } = usePlayback(p.durationSec, el, !!p.url);
  const progress = time / p.durationSec;
  // Downsample to a bar count that stays legible in the narrow pane.
  const bars = useMemo(() => {
    const n = 64;
    const step = p.peaks.length / n;
    return Array.from({ length: n }, (_, i) => Math.max(...p.peaks.slice(Math.floor(i * step), Math.max(Math.floor(i * step) + 1, Math.floor((i + 1) * step)))));
  }, [p.peaks]);

  return (
    <div className="overflow-hidden rounded-[9px] border border-line">
      {p.url && <audio ref={setEl} src={p.url} preload="metadata" />}
      <div className="flex items-center gap-3 bg-sunken/60 px-3 py-3">
        <button type="button" onClick={toggle} aria-label={playing ? "Pause" : "Play"} className="flex size-9 shrink-0 items-center justify-center rounded-full bg-accent text-accent-fg hover:bg-accent-hover">
          {playing ? <Pause size={15} fill="currentColor" /> : <Play size={15} fill="currentColor" className="ml-0.5" />}
        </button>
        <div className="relative h-14 flex-1">
          <Scrubber time={time} duration={p.durationSec} damaged={p.damaged} onSeek={seek}>
            <div className="absolute inset-0 flex items-center gap-[2px]">
              {bars.map((v, i) => {
                const at = i / bars.length;
                const dmg = p.damaged.some(([a, b]) => at * p.durationSec >= a && at * p.durationSec < b);
                return <div key={i} className={cx("flex-1 rounded-full", dmg ? "bg-overwritten/35" : at <= progress ? "bg-accent" : "bg-line-strong")} style={{ height: `${Math.max(6, v * 100)}%` }} />;
              })}
            </div>
          </Scrubber>
        </div>
      </div>
      <div className="flex items-center justify-between border-t border-line px-3 py-1.5 font-mono text-[10.5px] text-subtle">
        <span>{p.codec}</span>
        <span className="tnum">
          {formatClock(time)} / {formatClock(p.durationSec)}
        </span>
      </div>
    </div>
  );
}
