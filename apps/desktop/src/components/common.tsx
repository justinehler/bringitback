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
import { cx } from "./ui";

/** The BringItBack mark: a platter with a return arrow. Drawn on a 32-unit grid so it stays crisp at 16–20px. */
export function LogoMark({ size = 22, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" className={className} aria-hidden>
      <rect width="32" height="32" rx="8" fill="var(--accent)" />
      <path d="M9.4 20.4A8 8 0 1 0 8.6 13" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" />
      <path d="M7.2 8.6 8.4 13.4l4.6-1.6" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="16" cy="16" r="2.7" fill="#fff" />
    </svg>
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

/** Grid thumbnail; loads lazily through the bridge. */
export function Thumb({ sessionId, entry, size = 320, className }: { sessionId: string; entry: FsEntry; size?: number; className?: string }) {
  const [url, setUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const [onScreen, setOnScreen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const visual = entry.preview === "image" || entry.preview === "video";

  // Only request thumbnails that are (nearly) on screen.
  useEffect(() => {
    const el = ref.current;
    if (!el || onScreen) return;
    const io = new IntersectionObserver((list) => list.some((x) => x.isIntersecting) && setOnScreen(true), { rootMargin: "200px" });
    io.observe(el);
    return () => io.disconnect();
  }, [onScreen]);

  useEffect(() => {
    if (!visual || !onScreen || entry.health === "overwritten") return;
    let live = true;
    setUrl(null);
    setFailed(false);
    bridge()
      .thumbnailUrl(sessionId, entry.id, size)
      .then((u) => live && setUrl(u))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [sessionId, entry.id, entry.health, size, visual, onScreen]);

  if (!visual || failed || entry.health === "overwritten") {
    return (
      <div ref={ref} className={cx("flex items-center justify-center", className)}>
        <EntryIcon entry={entry} size={30} />
      </div>
    );
  }
  return (
    <div ref={ref} className={cx("overflow-hidden bg-sunken", className)}>
      {url ? (
        <img src={url} alt="" draggable={false} className="anim-fade size-full object-cover" onError={() => setFailed(true)} />
      ) : (
        <div className="size-full animate-pulse bg-hover" />
      )}
    </div>
  );
}
