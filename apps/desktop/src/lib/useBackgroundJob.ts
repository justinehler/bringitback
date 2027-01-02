import { useCallback, useEffect, useRef, useState } from "react";
import type { JobState, Unsubscribe } from "@/api/bridge";

export interface JobProgressBase {
  jobId: string;
  state: JobState;
}

export interface JobStatusFlags {
  running: boolean;
  done: boolean;
  failed: boolean;
  cancelled: boolean;
  finished: boolean;
}

/** Shared status derivation for modal-scoped and store-backed background jobs. */
export function deriveJobStatus(progress: { state: JobState } | null, starting = false): JobStatusFlags {
  const running = starting || progress?.state === "running";
  const done = progress?.state === "done";
  const failed = progress?.state === "failed";
  const cancelled = progress?.state === "cancelled";
  const finished = !!progress && progress.state !== "running";
  return { running, done, failed, cancelled, finished };
}

export interface UseBackgroundJobOptions<TProgress extends JobProgressBase, TArgs extends unknown[]> {
  /** Whether the owning modal is currently open. */
  open: boolean;
  /** Cancel an in-flight job automatically when the modal closes or unmounts. */
  cancelOnClose?: boolean;
  /** Reset local progress whenever this value changes (e.g. `session?.id`). */
  resetKey?: unknown;
  /** Starts the backend job and resolves its `jobId`. */
  startJob: (...args: TArgs) => Promise<string>;
  /** Subscribes to progress events for `jobId`. */
  subscribe: (jobId: string, cb: (p: TProgress) => void) => Promise<Unsubscribe>;
  /** Cancels `jobId` on the backend. */
  cancelJob: (jobId: string) => Promise<void>;
  /** Initial optimistic progress shown until the first backend event arrives. */
  initialProgress: (jobId: string, ...args: TArgs) => TProgress;
  /** Optional side-effect invoked on every accepted progress event. */
  onProgress?: (p: TProgress) => void;
  /** Optional handler invoked when starting or subscribing rejects. */
  onStartError?: (err: unknown, retry: () => void) => void;
  /** Optional handler invoked when an explicit user cancel rejects. */
  onCancelError?: (err: unknown) => void;
}

export interface UseBackgroundJobResult<TProgress extends JobProgressBase, TArgs extends unknown[]> extends JobStatusFlags {
  progress: TProgress | null;
  starting: boolean;
  start: (...args: TArgs) => Promise<void>;
  cancel: () => void;
  reset: () => void;
}

export interface BackgroundJobState<TProgress extends JobProgressBase> extends JobStatusFlags {
  progress: TProgress | null;
  starting: boolean;
}

export interface BackgroundJobController<TProgress extends JobProgressBase, TArgs extends unknown[]> {
  getState(): BackgroundJobState<TProgress>;
  setOptions(next: UseBackgroundJobOptions<TProgress, TArgs>): void;
  start(...args: TArgs): Promise<void>;
  cancel(): void;
  reset(): void;
  mount(): void;
  setOpen(open: boolean): void;
  setResetKey(resetKey: unknown): void;
  unmount(): void;
}

/**
 * Pure, React-independent lifecycle controller for modal-hosted background jobs:
 * start, subscription, stale-event guarding, user cancellation, close/unmount
 * teardown, resetKey invalidation, and error/retry recovery.
 */
export function createBackgroundJobController<TProgress extends JobProgressBase, TArgs extends unknown[]>(
  initialOptions: UseBackgroundJobOptions<TProgress, TArgs>,
  onChange: (state: BackgroundJobState<TProgress>) => void = () => {},
): BackgroundJobController<TProgress, TArgs> {
  let opts = initialOptions;
  let progress: TProgress | null = null;
  let starting = false;
  let unsub: Unsubscribe | null = null;
  let activeJobId: string | null = null;
  let epoch = 0;
  let mounted = true;
  let open = initialOptions.open;
  let prevResetKey = initialOptions.resetKey;

  const snapshot = (): BackgroundJobState<TProgress> => ({
    progress,
    starting,
    ...deriveJobStatus(progress, starting),
  });

  const emit = () => {
    if (mounted) onChange(snapshot());
  };

  const isRunning = () => starting || progress?.state === "running";

  const stopListening = () => {
    unsub?.();
    unsub = null;
  };

  const teardown = (cancelActive: boolean) => {
    if (!isRunning() && unsub === null && activeJobId === null) return;
    epoch++;
    stopListening();
    const jobId = activeJobId;
    if (cancelActive && jobId && isRunning()) {
      activeJobId = null;
      starting = false;
      void opts.cancelJob(jobId).catch(() => undefined);
      if (progress && progress.state === "running") {
        progress = { ...progress, state: "cancelled" };
      }
      emit();
    } else if (starting) {
      starting = false;
      emit();
    }
  };

  const reset = () => {
    epoch++;
    stopListening();
    activeJobId = null;
    starting = false;
    progress = null;
    emit();
  };

  const start = async (...args: TArgs) => {
    if (isRunning()) return;
    const myEpoch = ++epoch;
    stopListening();
    activeJobId = null;
    starting = true;
    progress = null;
    emit();

    const cancelOnClose = opts.cancelOnClose ?? false;
    let settledDuringSubscribe = false;

    try {
      const jobId = await opts.startJob(...args);
      if (myEpoch !== epoch || !mounted || (cancelOnClose && (!open || !opts.open))) {
        if (cancelOnClose) void opts.cancelJob(jobId).catch(() => undefined);
        return;
      }
      activeJobId = jobId;
      const nextUnsub = await opts.subscribe(jobId, (next) => {
        if (myEpoch !== epoch || next.jobId !== activeJobId) return;
        opts.onProgress?.(next);
        if (!(progress && progress.jobId === next.jobId && progress.state !== "running" && next.state === "running")) {
          progress = next;
        }
        if (next.state !== "running") {
          settledDuringSubscribe = true;
          stopListening();
        }
        emit();
      });
      if (myEpoch !== epoch || !mounted || (cancelOnClose && (!open || !opts.open))) {
        nextUnsub();
        if (cancelOnClose && activeJobId === jobId) {
          activeJobId = null;
          void opts.cancelJob(jobId).catch(() => undefined);
        }
        return;
      }
      if (settledDuringSubscribe) {
        nextUnsub();
      } else {
        unsub = nextUnsub;
      }
      if (progress === null) {
        progress = opts.initialProgress(jobId, ...args);
      }
      starting = false;
      emit();
    } catch (err) {
      if (myEpoch === epoch) {
        const orphanId = activeJobId;
        activeJobId = null;
        starting = false;
        progress = null;
        if (orphanId) void opts.cancelJob(orphanId).catch(() => undefined);
        emit();
        if (mounted) {
          opts.onStartError?.(err, () => void start(...args));
        }
      }
    } finally {
      if (myEpoch === epoch && starting) {
        starting = false;
        emit();
      }
    }
  };

  const cancel = () => {
    const jobId = activeJobId ?? progress?.jobId ?? null;
    if (!jobId) return;
    epoch++;
    void opts.cancelJob(jobId).catch((err: unknown) => {
      opts.onCancelError?.(err);
    });
    activeJobId = null;
    starting = false;
    stopListening();
    if (progress && progress.state === "running") {
      progress = { ...progress, state: "cancelled" };
    }
    emit();
  };

  return {
    getState: snapshot,
    setOptions(next) {
      opts = next;
    },
    start,
    cancel,
    reset,
    mount() {
      mounted = true;
    },
    setOpen(nextOpen) {
      open = nextOpen;
      if (!nextOpen) {
        teardown(opts.cancelOnClose ?? false);
      }
    },
    setResetKey(nextKey) {
      if (Object.is(prevResetKey, nextKey)) return;
      prevResetKey = nextKey;
      teardown(opts.cancelOnClose ?? false);
      activeJobId = null;
      progress = null;
      emit();
    },
    unmount() {
      mounted = false;
      teardown(opts.cancelOnClose ?? false);
    },
  };
}

/**
 * Manages the full lifecycle of a modal-hosted background engine job:
 * start, event subscription, stale-event guarding, user cancellation,
 * close/unmount cleanup, and optional cancel-on-close.
 */
export function useBackgroundJob<TProgress extends JobProgressBase, TArgs extends unknown[]>(
  options: UseBackgroundJobOptions<TProgress, TArgs>,
): UseBackgroundJobResult<TProgress, TArgs> {
  const { open, cancelOnClose = false, resetKey } = options;
  const [, setState] = useState<BackgroundJobState<TProgress>>(() => ({
    progress: null,
    starting: false,
    ...deriveJobStatus(null, false),
  }));
  const ctrlRef = useRef<BackgroundJobController<TProgress, TArgs> | null>(null);
  if (!ctrlRef.current) {
    ctrlRef.current = createBackgroundJobController(options, (next) => setState(next));
  }
  const ctrl = ctrlRef.current;
  ctrl.setOptions(options);

  useEffect(() => {
    ctrl.setOpen(open);
    if (!open) return;
    return () => {
      ctrl.setOpen(false);
    };
  }, [ctrl, open, cancelOnClose]);

  useEffect(() => {
    ctrl.mount();
    return () => {
      ctrl.unmount();
    };
  }, [ctrl]);

  useEffect(() => {
    ctrl.setResetKey(resetKey);
  }, [ctrl, resetKey]);

  const start = useCallback((...args: TArgs) => ctrl.start(...args), [ctrl]);
  const cancel = useCallback(() => ctrl.cancel(), [ctrl]);
  const reset = useCallback(() => ctrl.reset(), [ctrl]);

  const cur = ctrl.getState();
  return {
    progress: cur.progress,
    starting: cur.starting,
    running: cur.running,
    done: cur.done,
    failed: cur.failed,
    cancelled: cur.cancelled,
    finished: cur.finished,
    start,
    cancel,
    reset,
  };
}
