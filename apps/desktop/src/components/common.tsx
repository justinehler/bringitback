import { useEffect, useRef, useState } from "react";
import {
  Archive,
  Database,
  File,
  FileCode2,
  FileText,
  Folder,
  FolderOpen,
  Image as ImageIcon,
  Music2,
  Film,
  HardDrive,
  Usb,
  MemoryStick,
  Disc3,
  Laptop,
  type LucideIcon,
} from "lucide-react";
import { bridge, type DeviceInfo, type FileCategory, type FsEntry } from "@/api/bridge";
import {
  getCachedVideoThumbnail,
  getVideoThumbnailRetryDelay,
  isVideoThumbnailFailed,
  requestVideoThumbnail,
} from "@/lib/videoThumb";
import { cx } from "./ui";

export function LogoMarkAdaptive({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <>
      <img src="/bringitback.svg" alt="" width={size} height={size} draggable={false} className={cx("shrink-0 select-none dark:hidden", className)} />
      <img src="/bringitback-dark.svg" alt="" width={size} height={size} draggable={false} className={cx("hidden shrink-0 select-none dark:block", className)} />
    </>
  );
}

const CATEGORY_ICON: Record<FileCategory, LucideIcon> = {
  photo: ImageIcon,
  video: Film,
  document: FileText,
  text: FileText,
  code: FileCode2,
  audio: Music2,
  archive: Archive,
  database: Database,
  other: File,
};

const CATEGORY_TINT: Record<FileCategory, string> = {
  photo: "text-[#d9822b] dark:text-[#f0a35e]",
  video: "text-[#8a63d2] dark:text-[#ad8cf0]",
  document: "text-[#3b7dd8] dark:text-[#79a8f0]",
  text: "text-muted",
  code: "text-[#2f9c8f] dark:text-[#5cc4b6]",
  audio: "text-[#d2508a] dark:text-[#f07fb0]",
  archive: "text-[#8b7355] dark:text-[#c2a782]",
  database: "text-[#5b6b82] dark:text-[#93a3ba]",
  other: "text-subtle",
};

export function EntryIcon({ entry, size = 15, open }: { entry: Pick<FsEntry, "kind" | "category">; size?: number; open?: boolean }) {
  if (entry.kind === "folder") {
    const I = open ? FolderOpen : Folder;
    return <I size={size} className="shrink-0 text-accent/80" fill="currentColor" fillOpacity={0.16} strokeWidth={1.75} />;
  }
  const I = CATEGORY_ICON[entry.category];
  return <I size={size} className={cx("shrink-0", CATEGORY_TINT[entry.category])} strokeWidth={1.75} />;
}

export function DeviceIcon({ device, size = 18 }: { device: DeviceInfo; size?: number }) {
  const I = device.media === "image" || device.media === "optical" ? Disc3 : device.bus === "sd" ? MemoryStick : device.isInternal ? Laptop : device.media === "hdd" ? HardDrive : Usb;
  return <I size={size} strokeWidth={1.6} />;
}

const thumbCallbacks = new WeakMap<Element, () => void>();
let sharedThumbObserver: IntersectionObserver | null = null;

function observeThumb(el: Element, onVisible: () => void): () => void {
  if (!sharedThumbObserver) {
    sharedThumbObserver = new IntersectionObserver(
      (list) => {
        for (const item of list) {
          if (item.isIntersecting) {
            const cb = thumbCallbacks.get(item.target);
            if (cb) {
              thumbCallbacks.delete(item.target);
              sharedThumbObserver?.unobserve(item.target);
              cb();
            }
          }
        }
      },
      { rootMargin: "200px" },
    );
  }
  thumbCallbacks.set(el, onVisible);
  sharedThumbObserver.observe(el);
  return () => {
    thumbCallbacks.delete(el);
    sharedThumbObserver?.unobserve(el);
  };
}

const MAX_IMAGE_THUMB_RETRIES = 3;
const IMAGE_THUMB_RETRY_BASE_MS = 400;

function withRetryParam(url: string, attempt: number): string {
  if (attempt <= 0) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}retry=${attempt}`;
}

/** Grid thumbnail; loads lazily through the bridge using a shared IntersectionObserver. */
export function Thumb({ sessionId, entry, size = 320, className }: { sessionId: string; entry: FsEntry; size?: number; className?: string }) {
  const key = `${sessionId}:${entry.id}:${size}`;
  const [loaded, setLoaded] = useState<{ key: string; url: string | null; failed: boolean; retry: number } | null>(null);
  const [onScreen, setOnScreen] = useState(false);
  const [videoRetryTick, setVideoRetryTick] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const imgRetryTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const imgProbeAbort = useRef<AbortController | null>(null);
  const visual = entry.preview === "image" || entry.preview === "video";
  const videoMediaUrl = entry.preview === "video" && entry.health !== "overwritten" ? (bridge().videoThumbMediaUrl?.(sessionId, entry.id) ?? null) : null;

  // Synchronously check the in-memory video thumbnail LRU so re-mounted tiles render with zero flicker.
  const cachedVideoUrl = videoMediaUrl ? getCachedVideoThumbnail(sessionId, entry.id) : null;
  const cachedVideoFailed = videoMediaUrl ? isVideoThumbnailFailed(sessionId, entry.id) : false;
  const cachedVideoPermanentFail = cachedVideoFailed && getVideoThumbnailRetryDelay(sessionId, entry.id) === null;

  const matched = loaded && loaded.key === key ? loaded : null;
  const url = cachedVideoUrl ?? matched?.url ?? null;
  const failed = cachedVideoPermanentFail || (matched?.failed ?? false);

  useEffect(() => {
    return () => {
      if (imgRetryTimer.current !== null) {
        clearTimeout(imgRetryTimer.current);
        imgRetryTimer.current = null;
      }
      imgProbeAbort.current?.abort();
      imgProbeAbort.current = null;
    };
  }, [key]);

  // Only request thumbnails that are (nearly) on screen.
  useEffect(() => {
    const el = ref.current;
    if (!el || onScreen || !visual || entry.health === "overwritten" || cachedVideoUrl !== null || cachedVideoPermanentFail) return;
    return observeThumb(el, () => setOnScreen(true));
  }, [onScreen, visual, entry.health, cachedVideoUrl, cachedVideoPermanentFail]);

  useEffect(() => {
    if (!visual || !onScreen || entry.health === "overwritten") return;
    if (videoMediaUrl !== null) {
      const existing = getCachedVideoThumbnail(sessionId, entry.id);
      if (existing !== null) {
        setLoaded({ key, url: existing, failed: false, retry: 0 });
        return;
      }
      if (isVideoThumbnailFailed(sessionId, entry.id)) {
        const delay = getVideoThumbnailRetryDelay(sessionId, entry.id);
        if (delay === null) {
          setLoaded({ key, url: null, failed: true, retry: 0 });
          return;
        }
        const timer = setTimeout(() => setVideoRetryTick((n) => n + 1), delay + 15);
        return () => clearTimeout(timer);
      }

      let live = true;
      let retryTimer: ReturnType<typeof setTimeout> | null = null;
      const ac = new AbortController();
      let reqCancel: (() => void) | null = null;

      void bridge()
        .thumbnailUrl(sessionId, entry.id, size)
        .catch(() => null)
        .then((embeddedThumbUrl) => {
          if (!live) return;
          const req = requestVideoThumbnail(sessionId, entry.id, videoMediaUrl, size, ac.signal, embeddedThumbUrl);
          reqCancel = req.cancel;
          return req.promise.then((u) => {
            if (!live) return;
            if (u !== null) {
              setLoaded({ key, url: u, failed: false, retry: 0 });
              return;
            }
            const delay = getVideoThumbnailRetryDelay(sessionId, entry.id);
            if (delay !== null) {
              retryTimer = setTimeout(() => {
                if (live) setVideoRetryTick((n) => n + 1);
              }, delay + 15);
            } else {
              setLoaded({ key, url: null, failed: true, retry: 0 });
            }
          });
        });

      return () => {
        live = false;
        ac.abort();
        reqCancel?.();
        if (retryTimer !== null) clearTimeout(retryTimer);
      };
    }

    let live = true;
    bridge()
      .thumbnailUrl(sessionId, entry.id, size)
      .then((u) => live && setLoaded({ key, url: u, failed: u === null, retry: 0 }))
      .catch(() => live && setLoaded({ key, url: null, failed: true, retry: 0 }));
    return () => {
      live = false;
    };
  }, [key, sessionId, entry.id, entry.health, size, visual, onScreen, videoMediaUrl, videoRetryTick]);

  const handleImgError = () => {
    const cur = loaded && loaded.key === key ? loaded : null;
    const baseUrl = cur?.url ?? url;
    const attempt = cur?.retry ?? 0;
    if (!baseUrl || baseUrl.startsWith("data:") || baseUrl.startsWith("blob:") || attempt >= MAX_IMAGE_THUMB_RETRIES) {
      setLoaded({ key, url: null, failed: true, retry: attempt });
      return;
    }

    imgProbeAbort.current?.abort();
    const ac = new AbortController();
    imgProbeAbort.current = ac;

    const scheduleRetry = (delayMs: number) => {
      if (imgRetryTimer.current !== null) clearTimeout(imgRetryTimer.current);
      imgRetryTimer.current = setTimeout(() => {
        imgRetryTimer.current = null;
        setLoaded((prev) => (prev && prev.key === key ? { ...prev, failed: false, retry: attempt + 1 } : prev));
      }, delayMs);
    };

    const backoffMs = IMAGE_THUMB_RETRY_BASE_MS * 2 ** attempt;
    if (typeof fetch !== "function") {
      scheduleRetry(backoffMs);
      return;
    }

    void fetch(baseUrl, { method: "HEAD", signal: ac.signal })
      .then((res) => {
        if (ac.signal.aborted) return;
        if (res.status === 404 || res.status === 400 || res.status === 415) {
          setLoaded({ key, url: null, failed: true, retry: attempt });
        } else if (res.ok) {
          scheduleRetry(50);
        } else {
          // 503 preview pool busy or 5xx transient error -> exponential backoff retry.
          scheduleRetry(backoffMs);
        }
      })
      .catch(() => {
        if (!ac.signal.aborted) scheduleRetry(backoffMs);
      });
  };

  if (!visual || failed || entry.health === "overwritten") {
    return (
      <div ref={ref} className={cx("flex items-center justify-center bg-sunken", className)}>
        <EntryIcon entry={entry} size={30} />
      </div>
    );
  }
  const imgSrc = url ? withRetryParam(url, matched?.retry ?? 0) : null;
  return (
    <div ref={ref} className={cx("overflow-hidden bg-sunken", className)}>
      {imgSrc ? (
        <img
          src={imgSrc}
          alt=""
          draggable={false}
          decoding="async"
          loading={videoMediaUrl ? undefined : "lazy"}
          className="anim-fade size-full object-cover"
          onError={handleImgError}
        />
      ) : entry.preview === "video" ? (
        <div className="flex size-full animate-pulse items-center justify-center bg-hover/70">
          <EntryIcon entry={entry} size={26} />
        </div>
      ) : (
        <div className="size-full animate-pulse bg-hover" />
      )}
    </div>
  );
}
