/**
 * Temporary in-memory video thumbnail extraction and bounded LRU cache.
 *
 * Frames are decoded on demand using a short-lived offscreen `<video>` element
 * pointing at the low-priority `/thumb-media/` stream, drawn to an offscreen
 * `<canvas>`, and stored as `blob:` object URLs in memory only. Nothing is ever
 * written to disk or persisted in `.bibscan`, and object URLs are revoked on LRU
 * eviction and session/checkpoint transitions.
 */

export const MAX_VIDEO_THUMB_ENTRIES = 120;
export const MAX_VIDEO_THUMB_FAILED = 512;
export const MAX_VIDEO_THUMB_CONCURRENCY = 2;
export const VIDEO_THUMB_TIMEOUT_MS = 8_000;
export const VIDEO_THUMB_MAX_RETRIES = 3;
export const VIDEO_THUMB_RETRY_BASE_MS = 1_000;

export interface VideoThumbOptions {
  maxEntries?: number;
  maxFailed?: number;
  maxConcurrency?: number;
  timeoutMs?: number;
  maxRetries?: number;
  retryBaseMs?: number;
}

export interface VideoThumbRequest {
  promise: Promise<string | null>;
  cancel: () => void;
}

interface Waiter {
  resolve: (url: string | null) => void;
  cancelled: boolean;
}

interface PendingJob {
  key: string;
  sessionId: string;
  mediaUrl: string;
  embeddedThumbUrl: string | null;
  size: number;
  waiters: Set<Waiter>;
  active: boolean;
  abortController: AbortController | null;
}

interface FailureRecord {
  attempts: number;
  nextRetryAt: number;
  permanent: boolean;
}

export interface VideoThumbManager {
  getCached(sessionId: string, entryId: string): string | null;
  isFailed(sessionId: string, entryId: string): boolean;
  /** Remaining backoff ms for a transient failure, or null if not failed or permanently failed. */
  getRetryDelayMs(sessionId: string, entryId: string): number | null;
  request(
    sessionId: string,
    entryId: string,
    mediaUrl: string,
    size: number,
    signal?: AbortSignal,
    embeddedThumbUrl?: string | null,
  ): VideoThumbRequest;
  clear(sessionId?: string): void;
  stats(): { cached: number; failed: number; active: number; queued: number };
}

function makeKey(sessionId: string, entryId: string): string {
  return `${sessionId}:${entryId}`;
}

type ExtractOutcome =
  | { kind: "ok"; blob: Blob }
  | { kind: "transient" }
  | { kind: "permanent" }
  | { kind: "aborted" };

async function tryEmbeddedThumb(embeddedThumbUrl: string, signal: AbortSignal): Promise<ExtractOutcome | null> {
  if (signal.aborted) return { kind: "aborted" };
  if (typeof fetch !== "function") return null;
  try {
    const res = await fetch(embeddedThumbUrl, { signal });
    if (signal.aborted) return { kind: "aborted" };
    if (res.status === 503 || res.status >= 500) {
      return { kind: "transient" };
    }
    if (res.ok) {
      const ct = (res.headers.get("content-type") ?? "").toLowerCase();
      // `/thumb/` returns a generic `image/svg+xml` placeholder when a video has no embedded cover art.
      // Only treat real raster image responses (JPEG/PNG/WebP/etc.) as embedded thumbnails.
      if (ct.startsWith("image/") && !ct.includes("svg")) {
        const blob = await res.blob();
        if (signal.aborted) return { kind: "aborted" };
        if (blob.size > 0) return { kind: "ok", blob };
      }
    }
    // 404 or generic SVG placeholder -> fall back to `<video>` frame extraction.
    return null;
  } catch {
    if (signal.aborted) return { kind: "aborted" };
    // Network/scheme fetch failure: allow `<video>` element fallback to try directly.
    return null;
  }
}

function extractVideoFrameBlob(mediaUrl: string, size: number, timeoutMs: number, signal: AbortSignal): Promise<ExtractOutcome> {
  if (signal.aborted) {
    return Promise.resolve({ kind: "aborted" });
  }
  if (typeof document === "undefined") {
    return Promise.resolve({ kind: "permanent" });
  }

  return new Promise<ExtractOutcome>((resolve) => {
    const video = document.createElement("video");
    let settled = false;
    let seeking = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      video.removeEventListener("loadedmetadata", onLoadedMetadata);
      video.removeEventListener("loadeddata", onLoadedData);
      video.removeEventListener("seeked", onSeeked);
      video.removeEventListener("error", onError);
      signal.removeEventListener("abort", onAbort);
      try {
        video.pause();
        video.removeAttribute("src");
        video.load();
      } catch {
        /* stripped/mocked media element teardown */
      }
    };

    const finish = (outcome: ExtractOutcome) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(outcome);
    };

    const captureFrame = () => {
      if (settled || signal.aborted) {
        finish({ kind: "aborted" });
        return;
      }
      const vw = video.videoWidth;
      const vh = video.videoHeight;
      if (!vw || !vh) {
        finish({ kind: "permanent" });
        return;
      }
      try {
        const scale = Math.min(1, Math.max(1, size) / Math.max(vw, vh));
        const w = Math.max(1, Math.round(vw * scale));
        const h = Math.max(1, Math.round(vh * scale));
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          finish({ kind: "permanent" });
          return;
        }
        ctx.drawImage(video, 0, 0, w, h);
        canvas.toBlob(
          (blob) => {
            if (signal.aborted) finish({ kind: "aborted" });
            else if (blob) finish({ kind: "ok", blob });
            else finish({ kind: "permanent" });
          },
          "image/jpeg",
          0.78,
        );
      } catch {
        // SecurityError (tainted canvas) or canvas allocation error.
        finish({ kind: "permanent" });
      }
    };

    const onLoadedMetadata = () => {
      if (settled || signal.aborted) return;
      const dur = video.duration;
      const targetTime = Number.isFinite(dur) && dur > 0.4 ? Math.min(1.0, dur * 0.1) : 0;
      if (targetTime > 0) {
        seeking = true;
        try {
          video.currentTime = targetTime;
        } catch {
          seeking = false;
          if (video.readyState >= 2) captureFrame();
        }
      } else if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
        captureFrame();
      }
    };

    const onLoadedData = () => {
      if (settled || signal.aborted || seeking) return;
      captureFrame();
    };

    const onSeeked = () => {
      if (settled || signal.aborted) return;
      seeking = false;
      captureFrame();
    };

    const onError = () => {
      // MEDIA_ERR_NETWORK (2) is transient (e.g. 503 preview pool busy); decode/format errors are permanent.
      const code = (video as { error?: { code?: number } | null }).error?.code;
      finish({ kind: code === 2 ? "transient" : "permanent" });
    };

    const onAbort = () => {
      finish({ kind: "aborted" });
    };

    video.crossOrigin = "anonymous";
    video.muted = true;
    video.playsInline = true;
    video.preload = "metadata";

    video.addEventListener("loadedmetadata", onLoadedMetadata);
    video.addEventListener("loadeddata", onLoadedData);
    video.addEventListener("seeked", onSeeked);
    video.addEventListener("error", onError);
    signal.addEventListener("abort", onAbort, { once: true });

    timer = setTimeout(() => {
      // Stalled reads/timeouts are transient and eligible for bounded backoff retry.
      finish({ kind: "transient" });
    }, timeoutMs);

    try {
      video.src = mediaUrl;
    } catch {
      finish({ kind: "permanent" });
    }
  });
}

async function resolveVideoThumbOutcome(
  mediaUrl: string,
  embeddedThumbUrl: string | null,
  size: number,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<ExtractOutcome> {
  if (embeddedThumbUrl) {
    const embedded = await tryEmbeddedThumb(embeddedThumbUrl, signal);
    if (embedded !== null) return embedded;
  }
  return extractVideoFrameBlob(mediaUrl, size, timeoutMs, signal);
}

export function createVideoThumbManager(options: VideoThumbOptions = {}): VideoThumbManager {
  const maxEntries = Math.max(1, options.maxEntries ?? MAX_VIDEO_THUMB_ENTRIES);
  const maxFailed = Math.max(1, options.maxFailed ?? MAX_VIDEO_THUMB_FAILED);
  const maxConcurrency = Math.max(1, options.maxConcurrency ?? MAX_VIDEO_THUMB_CONCURRENCY);
  const timeoutMs = Math.max(10, options.timeoutMs ?? VIDEO_THUMB_TIMEOUT_MS);
  const maxRetries = Math.max(0, options.maxRetries ?? VIDEO_THUMB_MAX_RETRIES);
  const retryBaseMs = Math.max(1, options.retryBaseMs ?? VIDEO_THUMB_RETRY_BASE_MS);

  const cache = new Map<string, string>();
  const failed = new Map<string, FailureRecord>();
  const jobs = new Map<string, PendingJob>();
  const queue: PendingJob[] = [];
  let activeCount = 0;
  let clearEpoch = 0;

  const revokeUrl = (url: string) => {
    try {
      URL.revokeObjectURL(url);
    } catch {
      /* ignore in environments without revokeObjectURL */
    }
  };

  const putCache = (key: string, url: string) => {
    failed.delete(key);
    const existing = cache.get(key);
    if (existing !== undefined) {
      cache.delete(key);
      if (existing !== url) revokeUrl(existing);
    }
    cache.set(key, url);
    while (cache.size > maxEntries) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey === undefined) break;
      const oldestUrl = cache.get(oldestKey);
      cache.delete(oldestKey);
      if (oldestUrl !== undefined) revokeUrl(oldestUrl);
    }
  };

  const markFailed = (key: string, transient: boolean) => {
    const prev = failed.get(key);
    if (prev) failed.delete(key);
    const attempts = (prev?.attempts ?? 0) + 1;
    const permanent = !transient || attempts > maxRetries;
    const nextRetryAt = permanent ? Infinity : Date.now() + retryBaseMs * 2 ** (attempts - 1);
    failed.set(key, { attempts, nextRetryAt, permanent });
    while (failed.size > maxFailed) {
      const oldest = failed.keys().next().value;
      if (oldest === undefined) break;
      failed.delete(oldest);
    }
  };

  const isBlockedByFailure = (key: string): boolean => {
    const rec = failed.get(key);
    if (!rec) return false;
    return rec.permanent || Date.now() < rec.nextRetryAt;
  };

  const removeFromQueue = (job: PendingJob) => {
    const idx = queue.indexOf(job);
    if (idx >= 0) queue.splice(idx, 1);
  };

  const settleWaiters = (job: PendingJob, url: string | null) => {
    for (const w of job.waiters) {
      if (!w.cancelled) {
        w.cancelled = true;
        w.resolve(url);
      }
    }
    job.waiters.clear();
  };

  const pump = () => {
    while (activeCount < maxConcurrency && queue.length > 0) {
      // LIFO: decode most recently requested visible tiles first when scrolling.
      const job = queue.pop()!;
      if (job.waiters.size === 0) {
        if (jobs.get(job.key) === job) jobs.delete(job.key);
        continue;
      }
      job.active = true;
      const ac = new AbortController();
      job.abortController = ac;
      activeCount++;
      const jobEpoch = clearEpoch;

      void resolveVideoThumbOutcome(job.mediaUrl, job.embeddedThumbUrl, job.size, timeoutMs, ac.signal)
        .then((outcome) => {
          const aborted = ac.signal.aborted || jobEpoch !== clearEpoch || job.waiters.size === 0 || outcome.kind === "aborted";
          if (aborted) {
            settleWaiters(job, null);
            return;
          }
          if (outcome.kind !== "ok") {
            markFailed(job.key, outcome.kind === "transient");
            settleWaiters(job, null);
            return;
          }
          let objectUrl: string;
          try {
            objectUrl = URL.createObjectURL(outcome.blob);
          } catch {
            markFailed(job.key, false);
            settleWaiters(job, null);
            return;
          }
          if (ac.signal.aborted || jobEpoch !== clearEpoch || job.waiters.size === 0) {
            revokeUrl(objectUrl);
            settleWaiters(job, null);
            return;
          }
          putCache(job.key, objectUrl);
          settleWaiters(job, objectUrl);
        })
        .catch(() => {
          if (!ac.signal.aborted && jobEpoch === clearEpoch) {
            markFailed(job.key, true);
          }
          settleWaiters(job, null);
        })
        .finally(() => {
          job.active = false;
          job.abortController = null;
          if (jobs.get(job.key) === job) jobs.delete(job.key);
          activeCount = Math.max(0, activeCount - 1);
          pump();
        });
    }
  };

  return {
    getCached(sessionId, entryId) {
      const key = makeKey(sessionId, entryId);
      const url = cache.get(key);
      if (url === undefined) return null;
      // Promote to most-recently-used.
      cache.delete(key);
      cache.set(key, url);
      return url;
    },

    isFailed(sessionId, entryId) {
      return isBlockedByFailure(makeKey(sessionId, entryId));
    },

    getRetryDelayMs(sessionId, entryId) {
      const rec = failed.get(makeKey(sessionId, entryId));
      if (!rec || rec.permanent) return null;
      return Math.max(0, rec.nextRetryAt - Date.now());
    },

    request(sessionId, entryId, mediaUrl, size, signal, embeddedThumbUrl = null) {
      const key = makeKey(sessionId, entryId);
      const cached = cache.get(key);
      if (cached !== undefined) {
        cache.delete(key);
        cache.set(key, cached);
        return { promise: Promise.resolve(cached), cancel: () => {} };
      }
      if (isBlockedByFailure(key) || signal?.aborted) {
        return { promise: Promise.resolve(null), cancel: () => {} };
      }

      let job = jobs.get(key);
      if (!job) {
        job = {
          key,
          sessionId,
          mediaUrl,
          embeddedThumbUrl,
          size,
          waiters: new Set(),
          active: false,
          abortController: null,
        };
        jobs.set(key, job);
        queue.push(job);
      } else if (!job.active) {
        // Re-requested while still queued: bump to the top of the LIFO stack.
        removeFromQueue(job);
        queue.push(job);
      }

      const targetJob = job;
      let waiter!: Waiter;
      const promise = new Promise<string | null>((resolve) => {
        waiter = { resolve, cancelled: false };
        targetJob.waiters.add(waiter);
      });

      const cancel = () => {
        if (waiter.cancelled) return;
        waiter.cancelled = true;
        targetJob.waiters.delete(waiter);
        waiter.resolve(null);
        if (targetJob.waiters.size === 0) {
          if (targetJob.active) {
            targetJob.abortController?.abort();
          } else {
            removeFromQueue(targetJob);
            if (jobs.get(targetJob.key) === targetJob) jobs.delete(targetJob.key);
          }
        }
      };

      if (signal) {
        if (signal.aborted) {
          cancel();
        } else {
          signal.addEventListener("abort", cancel, { once: true });
          void promise.finally(() => signal.removeEventListener("abort", cancel));
        }
      }

      pump();
      return { promise, cancel };
    },

    clear(sessionId) {
      if (sessionId === undefined) {
        clearEpoch++;
        for (const url of cache.values()) revokeUrl(url);
        cache.clear();
        failed.clear();
        queue.length = 0;
        for (const job of jobs.values()) {
          settleWaiters(job, null);
          job.abortController?.abort();
        }
        jobs.clear();
        return;
      }

      const prefix = `${sessionId}:`;
      for (const [k, url] of [...cache.entries()]) {
        if (k.startsWith(prefix)) {
          cache.delete(k);
          revokeUrl(url);
        }
      }
      for (const k of [...failed.keys()]) {
        if (k.startsWith(prefix)) failed.delete(k);
      }
      for (const [k, job] of [...jobs.entries()]) {
        if (job.sessionId === sessionId) {
          removeFromQueue(job);
          settleWaiters(job, null);
          job.abortController?.abort();
          jobs.delete(k);
        }
      }
    },

    stats() {
      return {
        cached: cache.size,
        failed: failed.size,
        active: activeCount,
        queued: queue.length,
      };
    },
  };
}

const defaultManager = createVideoThumbManager();

export function getCachedVideoThumbnail(sessionId: string, entryId: string): string | null {
  return defaultManager.getCached(sessionId, entryId);
}

export function isVideoThumbnailFailed(sessionId: string, entryId: string): boolean {
  return defaultManager.isFailed(sessionId, entryId);
}

export function getVideoThumbnailRetryDelay(sessionId: string, entryId: string): number | null {
  return defaultManager.getRetryDelayMs(sessionId, entryId);
}

export function requestVideoThumbnail(
  sessionId: string,
  entryId: string,
  mediaUrl: string,
  size: number,
  signal?: AbortSignal,
  embeddedThumbUrl?: string | null,
): VideoThumbRequest {
  return defaultManager.request(sessionId, entryId, mediaUrl, size, signal, embeddedThumbUrl);
}

export function clearVideoThumbCache(sessionId?: string): void {
  defaultManager.clear(sessionId);
}
