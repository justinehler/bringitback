/**
 * Procedural sample photos for preview mode. Each scene is deterministic for a
 * given seed so thumbnails and full previews of the same file always match.
 */
import { between, rng, type Rng } from "@/lib/seeded";

export type Scene = "glacier" | "alpine" | "coast" | "golden" | "aerial" | "studio" | "night" | "document";

interface Palette {
  sky: [string, string, string];
  sun: string;
  ranges: string[];
  water?: string;
}

const PALETTES: Record<"glacier" | "alpine" | "coast" | "aerial", Palette[]> = {
  glacier: [
    { sky: ["#9fb7c9", "#d9e2e6", "#f3efe6"], sun: "#fff7e8", ranges: ["#b9c6d1", "#8fa3b4", "#5d7388", "#33465a"], water: "#5b7487" },
    { sky: ["#2f3f5a", "#7d8ba5", "#e5c9a8"], sun: "#ffe2b5", ranges: ["#6f7d96", "#4c5a73", "#323e54", "#1c2537"], water: "#3a4760" },
  ],
  alpine: [
    { sky: ["#4a5d86", "#e79a6b", "#f6d39b"], sun: "#fff0c9", ranges: ["#a27b86", "#795c72", "#4e3f57", "#2c2536"], water: "#4f4560" },
    { sky: ["#6fa4d6", "#b9d6ee", "#eef4f7"], sun: "#ffffff", ranges: ["#a9b9c9", "#7d93a8", "#4d6a5a", "#2f4a38"] },
  ],
  coast: [
    { sky: ["#f0a989", "#f7c9a6", "#fbe6cf"], sun: "#fff4dd", ranges: ["#d9a99a", "#b98576", "#8a5f57"], water: "#c98f7d" },
    { sky: ["#7fb3d5", "#cfe3ee", "#f5efe4"], sun: "#ffffff", ranges: ["#c9b8a4", "#a8927c", "#7a6656"], water: "#5d8fac" },
  ],
  aerial: [
    { sky: ["#557a6a", "#7e9c7b", "#a7b98f"], sun: "#e9f1d6", ranges: ["#6f8f66", "#557552", "#3d5a40", "#2a4130"], water: "#3f6a78" },
  ],
};

function ridge(r: Rng, width: number, base: number, amp: number, roughness: number): number[] {
  const pts: number[] = [];
  const f1 = between(r, 1.2, 2.6);
  const f2 = between(r, 3.5, 7);
  const f3 = between(r, 11, 19);
  const p1 = r() * 10;
  const p2 = r() * 10;
  const p3 = r() * 10;
  const step = Math.max(2, Math.round(width / 260));
  for (let x = 0; x <= width + step; x += step) {
    const t = x / width;
    const y =
      base -
      amp *
        (0.55 * Math.sin(t * Math.PI * f1 + p1) +
          0.3 * Math.sin(t * Math.PI * f2 + p2) +
          roughness * 0.18 * Math.sin(t * Math.PI * f3 + p3) +
          roughness * 0.08 * (r() - 0.5));
    pts.push(x, y);
  }
  return pts;
}

function fillRidge(ctx: CanvasRenderingContext2D, pts: number[], h: number, fill: string | CanvasGradient) {
  ctx.beginPath();
  ctx.moveTo(0, h);
  for (let i = 0; i < pts.length; i += 2) ctx.lineTo(pts[i]!, pts[i + 1]!);
  ctx.lineTo(pts[pts.length - 2]!, h);
  ctx.closePath();
  ctx.fillStyle = fill;
  ctx.fill();
}

let grainCache: HTMLCanvasElement | null = null;
function grain(): HTMLCanvasElement {
  if (grainCache) return grainCache;
  const c = document.createElement("canvas");
  c.width = c.height = 128;
  const g = c.getContext("2d")!;
  const img = g.createImageData(128, 128);
  const r = rng(7);
  for (let i = 0; i < img.data.length; i += 4) {
    const v = Math.floor(r() * 255);
    img.data[i] = img.data[i + 1] = img.data[i + 2] = v;
    img.data[i + 3] = 22;
  }
  g.putImageData(img, 0, 0);
  grainCache = c;
  return c;
}

function landscape(ctx: CanvasRenderingContext2D, w: number, h: number, r: Rng, pal: Palette) {
  const horizon = h * between(r, 0.52, 0.66);
  const sky = ctx.createLinearGradient(0, 0, 0, horizon);
  sky.addColorStop(0, pal.sky[0]);
  sky.addColorStop(0.6, pal.sky[1]);
  sky.addColorStop(1, pal.sky[2]);
  ctx.fillStyle = sky;
  ctx.fillRect(0, 0, w, h);

  // Sun and haze
  const sx = w * between(r, 0.2, 0.8);
  const sy = horizon * between(r, 0.45, 0.85);
  const glow = ctx.createRadialGradient(sx, sy, 0, sx, sy, w * 0.45);
  glow.addColorStop(0, pal.sun);
  glow.addColorStop(0.08, `${pal.sun}cc`);
  glow.addColorStop(0.35, `${pal.sun}33`);
  glow.addColorStop(1, `${pal.sun}00`);
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, w, h);

  // Thin clouds
  ctx.globalAlpha = 0.18;
  for (let i = 0; i < 7; i++) {
    const cy = horizon * between(r, 0.1, 0.6);
    const cw = w * between(r, 0.2, 0.6);
    const cx = w * between(r, -0.1, 0.9);
    const cg = ctx.createLinearGradient(cx, 0, cx + cw, 0);
    cg.addColorStop(0, "#ffffff00");
    cg.addColorStop(0.5, "#ffffff");
    cg.addColorStop(1, "#ffffff00");
    ctx.fillStyle = cg;
    ctx.fillRect(cx, cy, cw, h * between(r, 0.006, 0.018));
  }
  ctx.globalAlpha = 1;

  // Ridges, far to near
  const n = pal.ranges.length;
  pal.ranges.forEach((color, i) => {
    const depth = i / Math.max(1, n - 1);
    const base = horizon - h * (0.14 - depth * 0.12) + depth * h * 0.04;
    const amp = h * (0.08 + (1 - depth) * 0.1);
    const pts = ridge(r, w, base, amp, 0.6 + depth);
    const g = ctx.createLinearGradient(0, base - amp, 0, h);
    g.addColorStop(0, color);
    g.addColorStop(1, pal.ranges[Math.min(n - 1, i + 1)]!);
    fillRidge(ctx, pts, pal.water ? horizon + h * 0.02 * depth : h, g);
    // Snow caps on the farthest ranges
    if (i < 2 && pal.ranges.length > 3) {
      ctx.save();
      ctx.clip();
      ctx.fillStyle = "rgba(255,255,255,0.28)";
      ctx.fillRect(0, base - amp, w, amp * 0.55);
      ctx.restore();
    }
    // Atmospheric haze between layers
    const haze = ctx.createLinearGradient(0, base - amp, 0, horizon + 10);
    haze.addColorStop(0, `${pal.sky[2]}00`);
    haze.addColorStop(1, `${pal.sky[2]}${i < n - 1 ? "40" : "10"}`);
    ctx.fillStyle = haze;
    ctx.fillRect(0, base - amp, w, horizon - base + amp);
  });

  if (pal.water) {
    // Reflection: mirror the area above the horizon, darken, add ripples
    const top = horizon + h * 0.02;
    ctx.save();
    ctx.translate(0, top * 2);
    ctx.scale(1, -1);
    ctx.globalAlpha = 0.55;
    ctx.drawImage(ctx.canvas, 0, top - (h - top), w, h - top, 0, top - (h - top), w, h - top);
    ctx.restore();
    ctx.globalAlpha = 1;
    const wg = ctx.createLinearGradient(0, top, 0, h);
    wg.addColorStop(0, `${pal.water}88`);
    wg.addColorStop(1, `${pal.water}ee`);
    ctx.fillStyle = wg;
    ctx.fillRect(0, top, w, h - top);
    ctx.fillStyle = "rgba(255,255,255,0.10)";
    for (let i = 0; i < 90; i++) {
      const y = top + (h - top) * Math.pow(r(), 1.6);
      ctx.fillRect(w * r(), y, w * between(r, 0.02, 0.14), Math.max(1, h * 0.0016));
    }
  } else {
    // Foreground meadow tint
    const fg = ctx.createLinearGradient(0, h * 0.8, 0, h);
    fg.addColorStop(0, "rgba(0,0,0,0)");
    fg.addColorStop(1, "rgba(0,0,0,0.25)");
    ctx.fillStyle = fg;
    ctx.fillRect(0, h * 0.8, w, h * 0.2);
  }
}

function golden(ctx: CanvasRenderingContext2D, w: number, h: number, r: Rng) {
  const g = ctx.createLinearGradient(0, 0, w, h);
  g.addColorStop(0, "#2a1a14");
  g.addColorStop(0.5, "#6b3b22");
  g.addColorStop(1, "#c98a4b");
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, w, h);
  const sx = w * between(r, 0.6, 0.85);
  const sy = h * between(r, 0.15, 0.35);
  const glow = ctx.createRadialGradient(sx, sy, 0, sx, sy, w * 0.6);
  glow.addColorStop(0, "rgba(255,226,170,0.95)");
  glow.addColorStop(0.3, "rgba(255,190,120,0.35)");
  glow.addColorStop(1, "rgba(255,190,120,0)");
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, w, h);
  // Bokeh
  for (let i = 0; i < 60; i++) {
    const x = w * r();
    const y = h * Math.pow(r(), 1.3);
    const rad = w * between(r, 0.01, 0.05);
    const b = ctx.createRadialGradient(x, y, 0, x, y, rad);
    const warm = r() > 0.3;
    b.addColorStop(0, warm ? "rgba(255,214,150,0.55)" : "rgba(255,255,240,0.45)");
    b.addColorStop(0.85, warm ? "rgba(255,200,130,0.25)" : "rgba(255,255,240,0.2)");
    b.addColorStop(1, "rgba(255,200,130,0)");
    ctx.fillStyle = b;
    ctx.beginPath();
    ctx.arc(x, y, rad, 0, Math.PI * 2);
    ctx.fill();
  }
  // Two silhouettes, softly out of focus
  ctx.fillStyle = "rgba(30,16,10,0.85)";
  const cx = w * between(r, 0.3, 0.45);
  const base = h;
  for (const [dx, s] of [
    [0, 1],
    [w * 0.11, 0.94],
  ] as const) {
    const x = cx + dx;
    const headR = h * 0.07 * s;
    const headY = h * 0.42 + (1 - s) * h * 0.2;
    ctx.beginPath();
    ctx.arc(x, headY, headR, 0, Math.PI * 2);
    ctx.fill();
    ctx.beginPath();
    ctx.moveTo(x - headR * 2.3, base);
    ctx.quadraticCurveTo(x - headR * 2.1, headY + headR * 1.6, x, headY + headR * 1.2);
    ctx.quadraticCurveTo(x + headR * 2.1, headY + headR * 1.6, x + headR * 2.3, base);
    ctx.fill();
  }
}

function night(ctx: CanvasRenderingContext2D, w: number, h: number, r: Rng) {
  const sky = ctx.createLinearGradient(0, 0, 0, h);
  sky.addColorStop(0, "#0d1426");
  sky.addColorStop(0.55, "#2a2f55");
  sky.addColorStop(0.75, "#c06c5a");
  sky.addColorStop(1, "#1b1a24");
  ctx.fillStyle = sky;
  ctx.fillRect(0, 0, w, h);
  const horizon = h * 0.72;
  let x = 0;
  while (x < w) {
    const bw = w * between(r, 0.03, 0.08);
    const bh = h * between(r, 0.12, 0.42);
    ctx.fillStyle = `rgb(${18 + r() * 14},${18 + r() * 12},${30 + r() * 16})`;
    ctx.fillRect(x, horizon - bh, bw, bh + h * 0.04);
    for (let wy = horizon - bh + 6; wy < horizon - 4; wy += h * 0.022) {
      for (let wx = x + 3; wx < x + bw - 4; wx += w * 0.009) {
        if (r() > 0.62) {
          ctx.fillStyle = r() > 0.2 ? "rgba(255,210,140,0.85)" : "rgba(180,220,255,0.8)";
          ctx.fillRect(wx, wy, Math.max(1, w * 0.004), Math.max(1, h * 0.008));
        }
      }
    }
    x += bw + w * between(r, 0, 0.01);
  }
  const water = ctx.createLinearGradient(0, horizon, 0, h);
  water.addColorStop(0, "#2b2740");
  water.addColorStop(1, "#0e0f18");
  ctx.fillStyle = water;
  ctx.fillRect(0, horizon + h * 0.04, w, h);
  for (let i = 0; i < 140; i++) {
    ctx.fillStyle = r() > 0.3 ? "rgba(255,200,130,0.35)" : "rgba(170,210,255,0.3)";
    ctx.fillRect(w * r(), horizon + h * 0.05 + (h - horizon) * r(), w * between(r, 0.005, 0.04), 1.5);
  }
}

function studio(ctx: CanvasRenderingContext2D, w: number, h: number, r: Rng) {
  const g = ctx.createRadialGradient(w * 0.5, h * 0.4, 0, w * 0.5, h * 0.5, w * 0.8);
  g.addColorStop(0, "#5a5f6a");
  g.addColorStop(1, "#16181c");
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, w, h);
  // Interview subject silhouette + key light
  const x = w * between(r, 0.38, 0.62);
  const key = ctx.createRadialGradient(x - w * 0.08, h * 0.35, 0, x, h * 0.45, h * 0.6);
  key.addColorStop(0, "rgba(255,226,196,0.55)");
  key.addColorStop(1, "rgba(255,226,196,0)");
  ctx.fillStyle = key;
  ctx.fillRect(0, 0, w, h);
  ctx.fillStyle = "#2a2522";
  ctx.beginPath();
  ctx.ellipse(x, h * 0.4, h * 0.11, h * 0.14, 0, 0, Math.PI * 2);
  ctx.fill();
  ctx.beginPath();
  ctx.moveTo(x - h * 0.36, h);
  ctx.quadraticCurveTo(x - h * 0.3, h * 0.6, x, h * 0.58);
  ctx.quadraticCurveTo(x + h * 0.3, h * 0.6, x + h * 0.36, h);
  ctx.fill();
  ctx.fillStyle = "rgba(255,230,200,0.22)";
  ctx.beginPath();
  ctx.ellipse(x - h * 0.04, h * 0.38, h * 0.05, h * 0.1, 0.2, 0, Math.PI * 2);
  ctx.fill();
}

function documentScan(ctx: CanvasRenderingContext2D, w: number, h: number, r: Rng) {
  ctx.fillStyle = "#3b3d42";
  ctx.fillRect(0, 0, w, h);
  const pw = w * 0.62;
  const ph = h * 0.86;
  const px = (w - pw) / 2;
  const py = (h - ph) / 2;
  ctx.save();
  ctx.translate(w / 2, h / 2);
  ctx.rotate(between(r, -0.03, 0.03));
  ctx.translate(-w / 2, -h / 2);
  ctx.shadowColor = "rgba(0,0,0,0.45)";
  ctx.shadowBlur = w * 0.03;
  ctx.fillStyle = "#f4f1ea";
  ctx.fillRect(px, py, pw, ph);
  ctx.shadowBlur = 0;
  ctx.fillStyle = "#c9c4b8";
  ctx.fillRect(px + pw * 0.08, py + ph * 0.08, pw * 0.3, ph * 0.22);
  ctx.fillStyle = "#57534c";
  for (let i = 0; i < 14; i++) {
    const lw = pw * between(r, 0.3, 0.8);
    ctx.globalAlpha = i < 3 ? 0.8 : 0.45;
    ctx.fillRect(px + pw * (i < 3 ? 0.44 : 0.08), py + ph * (0.1 + i * 0.055), i < 3 ? pw * 0.4 : lw, Math.max(1, ph * 0.012));
  }
  ctx.globalAlpha = 1;
  ctx.restore();
}

export interface PaintOptions {
  scene: Scene;
  seed: string;
  width: number;
  height: number;
  /** 0..1 row at which the image becomes corrupt (simulates a partially overwritten JPEG). */
  damagedFrom?: number;
}

export function paint(opts: PaintOptions): HTMLCanvasElement {
  const { width: w, height: h } = opts;
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  const ctx = c.getContext("2d")!;
  const r = rng(opts.seed);
  switch (opts.scene) {
    case "glacier":
    case "alpine":
    case "coast":
    case "aerial": {
      const pals = PALETTES[opts.scene];
      landscape(ctx, w, h, r, pals[Math.floor(r() * pals.length)]!);
      break;
    }
    case "golden":
      golden(ctx, w, h, r);
      break;
    case "night":
      night(ctx, w, h, r);
      break;
    case "studio":
      studio(ctx, w, h, r);
      break;
    case "document":
      documentScan(ctx, w, h, r);
      break;
  }
  // Film grain + vignette
  ctx.fillStyle = ctx.createPattern(grain(), "repeat")!;
  ctx.fillRect(0, 0, w, h);
  const v = ctx.createRadialGradient(w / 2, h / 2, Math.min(w, h) * 0.35, w / 2, h / 2, Math.max(w, h) * 0.75);
  v.addColorStop(0, "rgba(0,0,0,0)");
  v.addColorStop(1, "rgba(0,0,0,0.32)");
  ctx.fillStyle = v;
  ctx.fillRect(0, 0, w, h);

  if (opts.damagedFrom !== undefined) corrupt(ctx, w, h, opts.damagedFrom, r);
  return c;
}

/** Mimics what a JPEG decoder shows when the tail of the file is overwritten: smeared MCU rows, then flat grey. */
function corrupt(ctx: CanvasRenderingContext2D, w: number, h: number, from: number, r: Rng) {
  const y0 = Math.floor(h * from);
  const block = Math.max(4, Math.round(w / 96));
  const smearRows = 3;
  for (let row = 0; row < smearRows; row++) {
    const y = y0 + row * block;
    for (let x = 0; x < w; x += block) {
      const sx = Math.min(w - block, Math.max(0, x + Math.round(between(r, -6, 6)) * block));
      ctx.drawImage(ctx.canvas, sx, y0 - block, block, block, x, y, block, block);
      if (r() > 0.85) {
        ctx.fillStyle = `rgba(${Math.floor(r() * 255)},${Math.floor(r() * 120)},${Math.floor(r() * 255)},0.35)`;
        ctx.fillRect(x, y, block, block);
      }
    }
  }
  ctx.fillStyle = "#808080";
  ctx.fillRect(0, y0 + smearRows * block, w, h);
}

const urlCache = new Map<string, string>();

/** Paints once and caches an object URL keyed by the options. */
export async function paintToUrl(opts: PaintOptions): Promise<string> {
  const key = `${opts.scene}|${opts.seed}|${opts.width}x${opts.height}|${opts.damagedFrom ?? ""}`;
  const hit = urlCache.get(key);
  if (hit) return hit;
  const canvas = paint(opts);
  const blob = await new Promise<Blob | null>((res) => canvas.toBlob(res, "image/jpeg", 0.86));
  const url = blob ? URL.createObjectURL(blob) : canvas.toDataURL("image/jpeg", 0.86);
  urlCache.set(key, url);
  return url;
}
