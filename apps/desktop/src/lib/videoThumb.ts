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

export interface VideoThumbOptions {
  maxEntries?: number;
  maxFailed?: number;
  maxConcurrency?: number;
  timeoutMs?: number;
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
  size: number;
  waiters: Set<Waiter>;
  active: boolean;
  abortController: AbortController | null;
}

export interface VideoThumbManager {
  getCached(sessionId: string, entryId: string): string | null;
  isFailed(sessionId: string, entryId: string): boolean;
  request(sessionId: string, entryId: string, mediaUrl: string, size: number, signal?: AbortSignal): VideoThumbRequest;
  clear(sessionId?: string): void;
  stats(): { cached: number; failed: number; active: number; queued: number };
}

function makeKey(sessionId: string, entryId: string): string {
  return `${sessionId}:${entryId}`;
}

function extractVideoFrameBlob(mediaUrl: string, size: number, timeoutMs: number, signal: AbortSignal): Promise<Blob | null> {
  if (signal.aborted || typeof document === "undefined") {
    return Promise.resolve(null);
  }

  return new Promise<Blob | null>((resolve) => {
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

    const finish = (blob: Blob | null) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(blob);
    };

    const captureFrame = () => {
      if (settled || signal.aborted) {
        finish(null);
        return;
      }
      const vw = video.videoWidth;
      const vh = video.videoHeight;
      if (!vw || !vh) {
        finish(null);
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
          finish(null);
          return;
        }
        ctx.drawImage(video, 0, 0, w, h);
        canvas.toBlob(
          (blob) => {
            finish(signal.aborted ? null : blob);
          },
          "image/jpeg",
          0.78,
        );
      } catch {
        // SecurityError (tainted canvas) or canvas allocation error.
        finish(null);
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
      finish(null);
    };

    const onAbort = () => {
      finish(null);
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
      finish(null);
    }, timeoutMs);

    try {
      video.src = mediaUrl;
    } catch {
      finish(null);
    }
  });
}

export function createVideoThumbManager(options: VideoThumbOptions = {}): VideoThumbManager {
  const maxEntries = Math.max(1, options.maxEntries ?? MAX_VIDEO_THUMB_ENTRIES);
  const maxFailed = Math.max(1, options.maxFailed ?? MAX_VIDEO_THUMB_FAILED);
  const maxConcurrency = Math.max(1, options.maxConcurrency ?? MAX_VIDEO_THUMB_CONCURRENCY);
  const timeoutMs = Math.max(10, options.timeoutMs ?? VIDEO_THUMB_TIMEOUT_MS);

  const cache = new Map<string, string>();
  const failed = new Set<string>();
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

  const markFailed = (key: string) => {
    if (failed.has(key)) failed.delete(key);
    failed.add(key);
    while (failed.size > maxFailed) {
      const oldest = failed.values().next().value;
      if (oldest === undefined) break;
      failed.delete(oldest);
    }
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

      void extractVideoFrameBlob(job.mediaUrl, job.size, timeoutMs, ac.signal)
        .then((blob) => {
          const aborted = ac.signal.aborted || jobEpoch !== clearEpoch || job.waiters.size === 0;
          if (aborted) {
            settleWaiters(job, null);
            return;
          }
          if (!blob) {
            markFailed(job.key);
            settleWaiters(job, null);
            return;
          }
          let objectUrl: string;
          try {
            objectUrl = URL.createObjectURL(blob);
          } catch {
            markFailed(job.key);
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
            markFailed(job.key);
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
      return failed.has(makeKey(sessionId, entryId));
    },

    request(sessionId, entryId, mediaUrl, size, signal) {
      const key = makeKey(sessionId, entryId);
      const cached = cache.get(key);
      if (cached !== undefined) {
        cache.delete(key);
        cache.set(key, cached);
        return { promise: Promise.resolve(cached), cancel: () => {} };
      }
      if (failed.has(key) || signal?.aborted) {
        return { promise: Promise.resolve(null), cancel: () => {} };
      }

      let job = jobs.get(key);
      if (!job) {
        job = {
          key,
          sessionId,
          mediaUrl,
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
      for (const k of [...failed]) {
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

export function requestVideoThumbnail(
  sessionId: string,
  entryId: string,
  mediaUrl: string,
  size: number,
  signal?: AbortSignal,
): VideoThumbRequest {
  return defaultManager.request(sessionId, entryId, mediaUrl, size, signal);
}

export function clearVideoThumbCache(sessionId?: string): void {
  defaultManager.clear(sessionId);
}
