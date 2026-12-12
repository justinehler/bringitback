/**
 * Virtual-scroll coordinate conversion and scroll-anchor preservation helpers
 * shared by ListView and GridView.
 */

/** Stay well below WebKit/Blink's ~16.7M px CSS element height limit when listing 1M+ files. */
export const MAX_SCROLL_H = 10_000_000;

/** User scroll threshold (in CSS pixels from top) that auto-freezes mid-scan live updates. */
export const AUTO_FREEZE_SCROLL_PX = 40;

export interface ScrollMetrics {
  canvasH: number;
  virtualH: number;
  clientHeight: number;
  rowStep: number;
  cols: number;
}

export interface ScrollAnchor {
  id: string;
  offsetPx: number;
}

export function scrollTopToVirtualTop(scrollTop: number, canvasH: number, virtualH: number, clientHeight: number): number {
  const maxScroll = Math.max(0, canvasH - clientHeight);
  const maxVirtual = Math.max(0, virtualH - clientHeight);
  return maxScroll > 0 && virtualH > MAX_SCROLL_H ? (scrollTop / maxScroll) * maxVirtual : scrollTop;
}

export function virtualTopToScrollTop(virtualTop: number, canvasH: number, virtualH: number, clientHeight: number): number {
  const maxScroll = Math.max(0, canvasH - clientHeight);
  const maxVirtual = Math.max(0, virtualH - clientHeight);
  if (maxScroll <= 0) return 0;
  const clamped = Math.max(0, Math.min(maxVirtual, virtualTop));
  return maxVirtual > 0 && virtualH > MAX_SCROLL_H ? (clamped / maxVirtual) * maxScroll : clamped;
}

/** Captures the topmost visible item and its pixel offset from the viewport top. */
export function captureScrollAnchor(
  items: ReadonlyArray<{ id: string }>,
  scrollTop: number,
  metrics: ScrollMetrics,
): ScrollAnchor | null {
  if (scrollTop <= 0 || items.length === 0 || metrics.rowStep <= 0 || metrics.cols <= 0) {
    return null;
  }
  const vTop = scrollTopToVirtualTop(scrollTop, metrics.canvasH, metrics.virtualH, metrics.clientHeight);
  const rowCount = Math.ceil(items.length / metrics.cols);
  const topRow = Math.min(rowCount - 1, Math.max(0, Math.floor(vTop / metrics.rowStep)));
  const topIdx = Math.min(items.length - 1, topRow * metrics.cols);
  const item = items[topIdx];
  if (!item) return null;
  const offsetPx = Math.max(0, vTop - topRow * metrics.rowStep);
  return { id: item.id, offsetPx };
}

/** Builds an O(1) `id -> index` lookup table for a listing array. */
export function buildItemIndex(items: ReadonlyArray<{ id: string }>): Map<string, number> {
  const map = new Map<string, number>();
  for (let i = 0; i < items.length; i++) {
    map.set(items[i]!.id, i);
  }
  return map;
}

/** Computes the new `scrollTop` that keeps `anchor` visually pinned at the same offset. */
export function resolveAnchorScrollTop(
  anchor: ScrollAnchor | null,
  newItems: ReadonlyArray<{ id: string }>,
  newMetrics: ScrollMetrics,
  indexById?: ReadonlyMap<string, number>,
): number | null {
  if (!anchor || newItems.length === 0 || newMetrics.rowStep <= 0 || newMetrics.cols <= 0) {
    return null;
  }
  const newIdx = indexById ? (indexById.get(anchor.id) ?? -1) : newItems.findIndex((x) => x.id === anchor.id);
  if (newIdx < 0) return null;
  const newRow = Math.floor(newIdx / newMetrics.cols);
  const newVTop = newRow * newMetrics.rowStep + anchor.offsetPx;
  return virtualTopToScrollTop(newVTop, newMetrics.canvasH, newMetrics.virtualH, newMetrics.clientHeight);
}
