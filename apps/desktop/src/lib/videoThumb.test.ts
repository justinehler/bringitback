import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { analyzeFramePixels, buildSeekCandidates, createVideoThumbManager } from "./videoThumb";

type Listener = () => void;

interface MockVideoElement {
  crossOrigin: string;
  muted: boolean;
  playsInline: boolean;
  preload: string;
  duration: number;
  videoWidth: number;
  videoHeight: number;
  readyState: number;
  paused: boolean;
  playCount: number;
  removedSrc: boolean;
  loadCount: number;
  currentTimeSet: number[];
  _src: string;
  src: string;
  _currentTime: number;
  currentTime: number;
  error: { code: number } | null;
  addEventListener(type: string, fn: Listener): void;
  removeEventListener(type: string, fn: Listener): void;
  dispatch(type: string): void;
  play(): Promise<void>;
  pause(): void;
  removeAttribute(name: string): void;
  load(): void;
}

interface MockDomEnv {
  videos: MockVideoElement[];
  createdUrls: string[];
  revokedUrls: string[];
  throwOnDraw: boolean;
  nullBlob: boolean;
  /** Optional per-draw pixel generator `(drawIndex, width, height) => Uint8ClampedArray`. */
  framePixels: ((drawIndex: number, w: number, h: number) => Uint8ClampedArray) | null;
  drawCount: number;
}

function installMockDom(): { env: MockDomEnv; restore: () => void } {
  const prevDocument = (globalThis as { document?: unknown }).document;
  const prevCreate = URL.createObjectURL;
  const prevRevoke = URL.revokeObjectURL;

  let urlSeq = 0;
  const env: MockDomEnv = {
    videos: [],
    createdUrls: [],
    revokedUrls: [],
    throwOnDraw: false,
    nullBlob: false,
    framePixels: null,
    drawCount: 0,
  };

  URL.createObjectURL = () => {
    const u = `blob:mock-${++urlSeq}`;
    env.createdUrls.push(u);
    return u;
  };
  URL.revokeObjectURL = (u: string) => {
    env.revokedUrls.push(u);
  };

  const mockDocument = {
    createElement(tag: string) {
      if (tag === "video") {
        const listeners = new Map<string, Set<Listener>>();
        const v: MockVideoElement = {
          crossOrigin: "",
          muted: false,
          playsInline: false,
          preload: "",
          duration: 10,
          videoWidth: 1920,
          videoHeight: 1080,
          readyState: 2,
          paused: false,
          playCount: 0,
          removedSrc: false,
          loadCount: 0,
          currentTimeSet: [],
          _src: "",
          get src() {
            return this._src;
          },
          set src(val: string) {
            this._src = val;
          },
          _currentTime: 0,
          error: null,
          get currentTime() {
            return this._currentTime;
          },
          set currentTime(val: number) {
            this._currentTime = val;
            this.currentTimeSet.push(val);
          },
          addEventListener(type: string, fn: Listener) {
            let set = listeners.get(type);
            if (!set) {
              set = new Set();
              listeners.set(type, set);
            }
            set.add(fn);
          },
          removeEventListener(type: string, fn: Listener) {
            listeners.get(type)?.delete(fn);
          },
          dispatch(type: string) {
            for (const fn of [...(listeners.get(type) ?? [])]) fn();
          },
          play() {
            this.playCount++;
            this.paused = false;
            return Promise.resolve();
          },
          pause() {
            this.paused = true;
          },
          removeAttribute(name: string) {
            if (name === "src") {
              this._src = "";
              this.removedSrc = true;
            }
          },
          load() {
            this.loadCount++;
          },
        };
        env.videos.push(v);
        return v;
      }
      if (tag === "canvas") {
        let lastDrawIndex = 0;
        return {
          width: 0,
          height: 0,
          getContext() {
            return {
              drawImage() {
                if (env.throwOnDraw) throw new Error("SecurityError: tainted canvas");
                lastDrawIndex = env.drawCount++;
              },
              getImageData(_x: number, _y: number, w: number, h: number) {
                if (env.framePixels) {
                  return { data: env.framePixels(lastDrawIndex, w, h) };
                }
                const data = new Uint8ClampedArray(w * h * 4);
                for (let i = 0; i < data.length; i += 4) {
                  data[i] = 120;
                  data[i + 1] = 140;
                  data[i + 2] = 160;
                  data[i + 3] = 255;
                }
                return { data };
              },
            };
          },
          toBlob(cb: (blob: Blob | null) => void) {
            cb(env.nullBlob ? null : new Blob([new Uint8Array([0xff, 0xd8, 0xff])], { type: "image/jpeg" }));
          },
        };
      }
      throw new Error(`Unexpected element: ${tag}`);
    },
  };

  (globalThis as { document?: unknown }).document = mockDocument;

  return {
    env,
    restore() {
      (globalThis as { document?: unknown }).document = prevDocument;
      URL.createObjectURL = prevCreate;
      URL.revokeObjectURL = prevRevoke;
    },
  };
}

function completeVideo(v: MockVideoElement, duration = 10) {
  v.duration = duration;
  v.dispatch("loadedmetadata");
  if (duration > 0.4) {
    v.dispatch("seeked");
  }
}

describe("videoThumb", () => {
  let env: MockDomEnv;
  let restore: () => void;

  beforeEach(() => {
    const installed = installMockDom();
    env = installed.env;
    restore = installed.restore;
  });

  afterEach(() => {
    restore();
  });

  it("evicts least-recently-used entries and revokes their object URLs", async () => {
    const mgr = createVideoThumbManager({ maxEntries: 2, maxConcurrency: 2, timeoutMs: 2000 });

    const r1 = mgr.request("s1", "v1", "bib-preview://thumb-media/s1/v1", 300);
    completeVideo(env.videos[0]!);
    const u1 = await r1.promise;
    assert.equal(u1, "blob:mock-1");

    const r2 = mgr.request("s1", "v2", "bib-preview://thumb-media/s1/v2", 300);
    completeVideo(env.videos[1]!);
    const u2 = await r2.promise;
    assert.equal(u2, "blob:mock-2");

    // Touch v1 so v2 becomes the least-recently-used entry.
    assert.equal(mgr.getCached("s1", "v1"), "blob:mock-1");

    const r3 = mgr.request("s1", "v3", "bib-preview://thumb-media/s1/v3", 300);
    completeVideo(env.videos[2]!);
    const u3 = await r3.promise;
    assert.equal(u3, "blob:mock-3");

    assert.equal(mgr.getCached("s1", "v1"), "blob:mock-1");
    assert.equal(mgr.getCached("s1", "v2"), null);
    assert.equal(mgr.getCached("s1", "v3"), "blob:mock-3");
    assert.deepEqual(env.revokedUrls, ["blob:mock-2"]);
  });

  it("revokes session URLs on clearVideoThumbCache(sessionId) while preserving other sessions", async () => {
    const mgr = createVideoThumbManager({ maxEntries: 10, maxConcurrency: 2 });

    const r1 = mgr.request("s1", "a", "url-a", 300);
    completeVideo(env.videos[0]!);
    const u1 = await r1.promise;

    const r2 = mgr.request("s2", "b", "url-b", 300);
    completeVideo(env.videos[1]!);
    const u2 = await r2.promise;

    mgr.clear("s1");
    assert.equal(mgr.getCached("s1", "a"), null);
    assert.equal(mgr.getCached("s2", "b"), u2);
    assert.deepEqual(env.revokedUrls, [u1]);

    mgr.clear();
    assert.equal(mgr.getCached("s2", "b"), null);
    assert.deepEqual(env.revokedUrls, [u1, u2]);
  });

  it("enforces concurrency cap <= 2 and decodes queued items LIFO (most recent visible first)", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 2 });

    const reqs = ["v1", "v2", "v3", "v4"].map((id) => mgr.request("s1", id, `url-${id}`, 300));

    // Only 2 video elements should be active at once.
    assert.equal(env.videos.length, 2);
    assert.equal(mgr.stats().active, 2);
    assert.equal(mgr.stats().queued, 2);

    // Complete v1 -> LIFO should pop v4 next (most recently requested)!
    completeVideo(env.videos[0]!);
    assert.equal(await reqs[0]!.promise, "blob:mock-1");

    // Flush the .then/.catch/.finally microtask chain before checking pump().
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(env.videos.length, 3);
    assert.equal(env.videos[2]!._src, "url-v4");

    // Complete remaining videos.
    completeVideo(env.videos[1]!);
    completeVideo(env.videos[2]!);
    await Promise.all([reqs[1]!.promise, reqs[3]!.promise]);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(env.videos.length, 4);
    assert.equal(env.videos[3]!._src, "url-v3");
    completeVideo(env.videos[3]!);
    assert.equal(await reqs[2]!.promise, "blob:mock-4");
  });

  it("times out stalled streams cleanly and frees the concurrency slot", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 1, timeoutMs: 25 });
    const r1 = mgr.request("s1", "hung", "url-hung", 300);
    const r2 = mgr.request("s1", "ok", "url-ok", 300);

    assert.equal(await r1.promise, null);
    assert.equal(mgr.isFailed("s1", "hung"), true);

    await new Promise((r) => setTimeout(r, 0));
    assert.equal(env.videos.length, 2);
    completeVideo(env.videos[1]!);
    assert.equal(await r2.promise, "blob:mock-1");
  });

  it("cancels queued and in-flight requests cleanly without stale updates or negative-cache poisoning", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 1 });

    const r1 = mgr.request("s1", "v1", "url-v1", 300);
    const r2 = mgr.request("s1", "v2", "url-v2", 300);

    // Cancel queued v2 before it starts -> removed from queue immediately.
    r2.cancel();
    assert.equal(await r2.promise, null);
    assert.equal(mgr.stats().queued, 0);
    assert.equal(mgr.isFailed("s1", "v2"), false);

    // Cancel in-flight v1 -> tears down <video> and resolves null without marking failed.
    const activeVideo = env.videos[0]!;
    r1.cancel();
    assert.equal(await r1.promise, null);
    assert.equal(activeVideo.paused, true);
    assert.equal(activeVideo.removedSrc, true);
    assert.equal(mgr.isFailed("s1", "v1"), false);
    assert.equal(mgr.getCached("s1", "v1"), null);
    assert.equal(env.createdUrls.length, 0);
  });

  it("caches failures in bounded negative cache and falls back gracefully without retrying", async () => {
    const mgr = createVideoThumbManager({ maxFailed: 2, maxConcurrency: 2 });

    // Error event -> fails and enters negative cache.
    const r1 = mgr.request("s1", "bad1", "url-bad1", 300);
    env.videos[0]!.dispatch("error");
    assert.equal(await r1.promise, null);
    assert.equal(mgr.isFailed("s1", "bad1"), true);

    // Retrying bad1 returns null immediately without creating a new <video>.
    const retry = mgr.request("s1", "bad1", "url-bad1", 300);
    assert.equal(await retry.promise, null);
    assert.equal(env.videos.length, 1);

    // SecurityError on tainted canvas -> fails gracefully and caches.
    env.throwOnDraw = true;
    const r2 = mgr.request("s1", "bad2", "url-bad2", 300);
    completeVideo(env.videos[1]!);
    assert.equal(await r2.promise, null);
    assert.equal(mgr.isFailed("s1", "bad2"), true);

    // Third failure evicts oldest failure (bad1) because maxFailed = 2.
    const r3 = mgr.request("s1", "bad3", "url-bad3", 300);
    completeVideo(env.videos[2]!);
    assert.equal(await r3.promise, null);
    assert.equal(mgr.isFailed("s1", "bad1"), false);
    assert.equal(mgr.isFailed("s1", "bad2"), true);
    assert.equal(mgr.isFailed("s1", "bad3"), true);
  });

  it("seeks to the middle frame (50%) for normal videos and captures at t=0 for short videos", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 2 });

    const rLong = mgr.request("s1", "long", "url-long", 300);
    completeVideo(env.videos[0]!, 30);
    assert.equal(await rLong.promise, "blob:mock-1");
    assert.deepEqual(env.videos[0]!.currentTimeSet, [15]);

    const rMedium = mgr.request("s1", "med", "url-med", 300);
    completeVideo(env.videos[1]!, 4);
    assert.equal(await rMedium.promise, "blob:mock-2");
    assert.deepEqual(env.videos[1]!.currentTimeSet, [2]);

    const rShort = mgr.request("s1", "short", "url-short", 300);
    env.videos[2]!.duration = 0.2;
    env.videos[2]!.readyState = 2;
    env.videos[2]!.dispatch("loadedmetadata");
    assert.equal(await rShort.promise, "blob:mock-3");
    assert.deepEqual(env.videos[2]!.currentTimeSet, []);
  });

  it("retries fallback timestamps when the middle frame is black and kicks muted playback on blank frames", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 1, timeoutMs: 2000 });
    const solid = (w: number, h: number, v: number, a = 255) => {
      const data = new Uint8ClampedArray(w * h * 4);
      for (let i = 0; i < data.length; i += 4) {
        data[i] = v;
        data[i + 1] = v;
        data[i + 2] = v;
        data[i + 3] = a;
      }
      return data;
    };

    // Draw 0 (at 50% = 50s): pure black (all 0) -> triggers 1 muted play/pause kick;
    // Draw 1 (after kick, still at 50s): still dark (luma=6) -> steps to 25% (25s);
    // Draw 2 (at 25% = 25s): bright real frame (luma=140) -> accepted!
    env.framePixels = (idx, w, h) => {
      if (idx === 0) return solid(w, h, 0, 255);
      if (idx === 1) return solid(w, h, 6, 255);
      return solid(w, h, 140, 255);
    };

    const req = mgr.request("s1", "dark-mid", "url-dark-mid", 300);
    const v = env.videos[0]!;
    v.duration = 100;
    v.dispatch("loadedmetadata");
    assert.deepEqual(v.currentTimeSet, [50]);

    // First seeked fires -> draws pure black -> kicks play() once.
    v.dispatch("seeked");
    assert.equal(v.playCount, 1);

    // Wait for kick timer (180ms) to finish and seek to fallback 25%.
    await new Promise((r) => setTimeout(r, 220));
    assert.deepEqual(v.currentTimeSet, [50, 25]);
    assert.equal(v.paused, true);

    // Second seeked fires -> draws bright frame -> resolves!
    v.dispatch("seeked");
    assert.equal(await req.promise, "blob:mock-1");

    // Helper unit assertions.
    assert.deepEqual(buildSeekCandidates(100), [50, 25, 15, 75]);
    assert.equal(analyzeFramePixels(solid(20, 20, 0, 0), 20, 20).composited, false);
    assert.equal(analyzeFramePixels(solid(20, 20, 4, 255), 20, 20).isBlack, true);
    assert.equal(analyzeFramePixels(solid(20, 20, 128, 255), 20, 20).isBlack, false);
  });

  it("retries transient timeouts and MEDIA_ERR_NETWORK with bounded exponential backoff instead of permanently blacklisting", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 1, timeoutMs: 20, maxRetries: 3, retryBaseMs: 20 });

    // Attempt 1 times out -> transient failure with backoff delay, NOT permanent.
    const r1 = mgr.request("s1", "flaky", "url-flaky", 300);
    assert.equal(await r1.promise, null);
    assert.equal(mgr.isFailed("s1", "flaky"), true);
    const delay1 = mgr.getRetryDelayMs("s1", "flaky");
    assert.ok(delay1 !== null && delay1 > 0 && delay1 <= 25);

    // Wait out first backoff -> becomes eligible for retry.
    await new Promise((r) => setTimeout(r, 28));
    assert.equal(mgr.isFailed("s1", "flaky"), false);

    // Attempt 2 hits MEDIA_ERR_NETWORK (code 2) -> transient failure with larger (2x) backoff.
    const r2 = mgr.request("s1", "flaky", "url-flaky", 300);
    const v2 = env.videos[1]!;
    v2.error = { code: 2 };
    v2.dispatch("error");
    assert.equal(await r2.promise, null);
    const delay2 = mgr.getRetryDelayMs("s1", "flaky");
    assert.ok(delay2 !== null && delay2 > 15);

    // Wait out second backoff -> Attempt 3 succeeds and clears failure state!
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(mgr.isFailed("s1", "flaky"), false);
    const r3 = mgr.request("s1", "flaky", "url-flaky", 300);
    completeVideo(env.videos[2]!);
    assert.equal(await r3.promise, "blob:mock-1");
    assert.equal(mgr.isFailed("s1", "flaky"), false);
    assert.equal(mgr.getRetryDelayMs("s1", "flaky"), null);
  });

  it("promotes to permanent failure after exhausting maxRetries transient errors", async () => {
    const mgr = createVideoThumbManager({ maxConcurrency: 1, timeoutMs: 15, maxRetries: 2, retryBaseMs: 10 });

    for (let attempt = 0; attempt <= 2; attempt++) {
      const r = mgr.request("s1", "dead-net", "url-dead", 300);
      const v = env.videos[attempt]!;
      v.error = { code: 2 };
      v.dispatch("error");
      assert.equal(await r.promise, null);
      if (attempt < 2) {
        assert.notEqual(mgr.getRetryDelayMs("s1", "dead-net"), null);
        await new Promise((res) => setTimeout(res, 15 * 2 ** attempt + 10));
      }
    }
    // Exhausted maxRetries (initial + 2 retries = 3 failures) -> permanently failed.
    assert.equal(mgr.isFailed("s1", "dead-net"), true);
    assert.equal(mgr.getRetryDelayMs("s1", "dead-net"), null);
  });

  it("tries embedded /thumb/ first, falls back to <video> on 404 or SVG poster, and backs off on 503", async () => {
    const prevFetch = globalThis.fetch;
    let mode: "jpeg" | "svg" | "404" | "503" = "jpeg";
    const fetchedUrls: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      fetchedUrls.push(String(input));
      if (mode === "503") return new Response("busy", { status: 503 });
      if (mode === "404") return new Response("none", { status: 404 });
      if (mode === "svg") {
        return new Response("<svg></svg>", { status: 200, headers: { "content-type": "image/svg+xml" } });
      }
      return new Response(new Uint8Array([0xff, 0xd8, 0xff]), { status: 200, headers: { "content-type": "image/jpeg" } });
    }) as typeof fetch;

    try {
      const mgr = createVideoThumbManager({ maxConcurrency: 2, maxRetries: 3, retryBaseMs: 15 });

      // 1. Embedded JPEG returned -> cached immediately without creating any <video> element!
      mode = "jpeg";
      const rEmbed = mgr.request("s1", "v-embed", "media-embed", 300, undefined, "thumb-embed");
      assert.equal(await rEmbed.promise, "blob:mock-1");
      assert.equal(env.videos.length, 0);
      assert.deepEqual(fetchedUrls, ["thumb-embed"]);

      // 2. Generic SVG poster -> falls back cleanly to offscreen <video> decode!
      mode = "svg";
      const rSvg = mgr.request("s1", "v-svg", "media-svg", 300, undefined, "thumb-svg");
      await new Promise((r) => setTimeout(r, 0));
      assert.equal(env.videos.length, 1);
      completeVideo(env.videos[0]!);
      assert.equal(await rSvg.promise, "blob:mock-2");

      // 3. 404 -> falls back cleanly to offscreen <video> decode!
      mode = "404";
      const r404 = mgr.request("s1", "v-404", "media-404", 300, undefined, "thumb-404");
      await new Promise((r) => setTimeout(r, 0));
      assert.equal(env.videos.length, 2);
      completeVideo(env.videos[1]!);
      assert.equal(await r404.promise, "blob:mock-3");

      // 4. 503 preview pool busy -> does NOT spin up <video> or permanently blacklist; retries and recovers!
      mode = "503";
      const r503 = mgr.request("s1", "v-503", "media-503", 300, undefined, "thumb-503");
      assert.equal(await r503.promise, null);
      assert.equal(env.videos.length, 2);
      assert.notEqual(mgr.getRetryDelayMs("s1", "v-503"), null);

      await new Promise((r) => setTimeout(r, 25));
      mode = "jpeg";
      const rRecovered = mgr.request("s1", "v-503", "media-503", 300, undefined, "thumb-503");
      assert.equal(await rRecovered.promise, "blob:mock-4");
      assert.equal(mgr.isFailed("s1", "v-503"), false);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});
