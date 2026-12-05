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
import { getCachedVideoThumbnail, isVideoThumbnailFailed, requestVideoThumbnail } from "@/lib/videoThumb";
import { cx } from "./ui";

/** The BringItBack lifebuoy + hard drive mark. */
export function LogoMark({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <img
      src="/bringitback.svg"
      alt=""
      width={size}
      height={size}
      draggable={false}
      className={cx("shrink-0 select-none dark:hidden", className)}
    />
  );
}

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
  const I = device.media === "image" ? Disc3 : device.bus === "sd" ? MemoryStick : device.isInternal ? Laptop : device.media === "hdd" ? HardDrive : Usb;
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

/** Grid thumbnail; loads lazily through the bridge using a shared IntersectionObserver. */
export function Thumb({ sessionId, entry, size = 320, className }: { sessionId: string; entry: FsEntry; size?: number; className?: string }) {
  const key = `${sessionId}:${entry.id}:${size}`;
  const [loaded, setLoaded] = useState<{ key: string; url: string | null; failed: boolean } | null>(null);
  const [onScreen, setOnScreen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const visual = entry.preview === "image" || entry.preview === "video";
  const videoMediaUrl = entry.preview === "video" && entry.health !== "overwritten" ? (bridge().videoThumbMediaUrl?.(sessionId, entry.id) ?? null) : null;

  // Synchronously check the in-memory video thumbnail LRU so re-mounted tiles render with zero flicker.
  const cachedVideoUrl = videoMediaUrl ? getCachedVideoThumbnail(sessionId, entry.id) : null;
  const cachedVideoFailed = videoMediaUrl ? isVideoThumbnailFailed(sessionId, entry.id) : false;

  const matched = loaded && loaded.key === key ? loaded : null;
  const url = cachedVideoUrl ?? matched?.url ?? null;
  const failed = cachedVideoFailed || (matched?.failed ?? false);

  // Only request thumbnails that are (nearly) on screen.
  useEffect(() => {
    const el = ref.current;
    if (!el || onScreen || !visual || entry.health === "overwritten" || cachedVideoUrl !== null || cachedVideoFailed) return;
    return observeThumb(el, () => setOnScreen(true));
  }, [onScreen, visual, entry.health, cachedVideoUrl, cachedVideoFailed]);

  useEffect(() => {
    if (!visual || !onScreen || entry.health === "overwritten") return;
    if (videoMediaUrl !== null) {
      const existing = getCachedVideoThumbnail(sessionId, entry.id);
      if (existing !== null) {
        setLoaded({ key, url: existing, failed: false });
        return;
      }
      if (isVideoThumbnailFailed(sessionId, entry.id)) {
        setLoaded({ key, url: null, failed: true });
        return;
      }
      let live = true;
      const req = requestVideoThumbnail(sessionId, entry.id, videoMediaUrl, size);
      void req.promise.then((u) => {
        if (!live) return;
        setLoaded({ key, url: u, failed: u === null });
      });
      return () => {
        live = false;
        req.cancel();
      };
    }

    let live = true;
    bridge()
      .thumbnailUrl(sessionId, entry.id, size)
      .then((u) => live && setLoaded({ key, url: u, failed: u === null }))
      .catch(() => live && setLoaded({ key, url: null, failed: true }));
    return () => {
      live = false;
    };
  }, [key, sessionId, entry.id, entry.health, size, visual, onScreen, videoMediaUrl]);

  if (!visual || failed || entry.health === "overwritten") {
    return (
      <div ref={ref} className={cx("flex items-center justify-center bg-sunken", className)}>
        <EntryIcon entry={entry} size={30} />
      </div>
    );
  }
  return (
    <div ref={ref} className={cx("overflow-hidden bg-sunken", className)}>
      {url ? (
        <img
          src={url}
          alt=""
          draggable={false}
          decoding="async"
          loading={videoMediaUrl ? undefined : "lazy"}
          className="anim-fade size-full object-cover"
          onError={() => setLoaded({ key, url: null, failed: true })}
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
