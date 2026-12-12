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

/**
 * Manages the full lifecycle of a modal-hosted background engine job:
 * start, event subscription, stale-event guarding, user cancellation,
 * close/unmount cleanup, and optional cancel-on-close.
 */
export function useBackgroundJob<TProgress extends JobProgressBase, TArgs extends unknown[]>(
  options: UseBackgroundJobOptions<TProgress, TArgs>,
): UseBackgroundJobResult<TProgress, TArgs> {
  const { open, cancelOnClose = false, resetKey } = options;
  const [progress, setProgress] = useState<TProgress | null>(null);
  const [starting, setStarting] = useState(false);

  const optsRef = useRef(options);
  optsRef.current = options;
  const unsubRef = useRef<Unsubscribe | null>(null);
  const jobIdRef = useRef<string | null>(null);
  const epochRef = useRef(0);
  const runningRef = useRef(false);
  const openRef = useRef(open);
  openRef.current = open;
  const mountedRef = useRef(true);
  const prevResetKeyRef = useRef(resetKey);

  const stopListening = useCallback(() => {
    unsubRef.current?.();
    unsubRef.current = null;
  }, []);

  const teardown = useCallback(
    (cancelActive: boolean) => {
      epochRef.current++;
      stopListening();
      const activeId = jobIdRef.current;
      if (cancelActive && activeId && runningRef.current) {
        jobIdRef.current = null;
        void optsRef.current.cancelJob(activeId).catch(() => undefined);
        if (mountedRef.current) {
          setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
        }
      }
    },
    [stopListening],
  );

  // Close cleanup: always unsubscribe; cancel active job when `cancelOnClose` is set.
  useEffect(() => {
    if (!open) {
      teardown(cancelOnClose);
      return;
    }
    return () => {
      teardown(cancelOnClose);
    };
  }, [open, cancelOnClose, teardown]);

  // Unmount cleanup.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      teardown(cancelOnClose);
    };
  }, [cancelOnClose, teardown]);

  // Reset progress when `resetKey` (e.g. scan session) changes.
  useEffect(() => {
    if (Object.is(prevResetKeyRef.current, resetKey)) return;
    prevResetKeyRef.current = resetKey;
    teardown(cancelOnClose);
    jobIdRef.current = null;
    setProgress(null);
  }, [resetKey, cancelOnClose, teardown]);

  const status = deriveJobStatus(progress, starting);
  runningRef.current = status.running;

  const reset = useCallback(() => {
    epochRef.current++;
    stopListening();
    jobIdRef.current = null;
    runningRef.current = false;
    setProgress(null);
  }, [stopListening]);

  const start = useCallback(
    async (...args: TArgs) => {
      if (runningRef.current) return;
      const epoch = ++epochRef.current;
      stopListening();
      jobIdRef.current = null;
      runningRef.current = true;
      setStarting(true);
      setProgress(null);

      try {
        const jobId = await optsRef.current.startJob(...args);
        if (epoch !== epochRef.current || !mountedRef.current || (cancelOnClose && !openRef.current)) {
          if (cancelOnClose) void optsRef.current.cancelJob(jobId).catch(() => undefined);
          return;
        }
        jobIdRef.current = jobId;
        const unsub = await optsRef.current.subscribe(jobId, (next) => {
          if (epoch !== epochRef.current || next.jobId !== jobIdRef.current) return;
          optsRef.current.onProgress?.(next);
          setProgress((prev) => {
            if (prev && prev.jobId === next.jobId && prev.state !== "running" && next.state === "running") {
              return prev;
            }
            return next;
          });
          if (next.state !== "running") {
            runningRef.current = false;
            stopListening();
          }
        });
        if (epoch !== epochRef.current || !mountedRef.current || (cancelOnClose && !openRef.current)) {
          unsub();
          if (cancelOnClose) void optsRef.current.cancelJob(jobId).catch(() => undefined);
          return;
        }
        unsubRef.current = unsub;
        setProgress((prev) => prev ?? optsRef.current.initialProgress(jobId, ...args));
      } catch (err) {
        if (epoch === epochRef.current && mountedRef.current) {
          optsRef.current.onStartError?.(err, () => void start(...args));
        }
      } finally {
        if (epoch === epochRef.current) {
          if (!jobIdRef.current) runningRef.current = false;
          if (mountedRef.current) setStarting(false);
        }
      }
    },
    [cancelOnClose, stopListening],
  );

  const cancel = useCallback(() => {
    const jobId = jobIdRef.current ?? progress?.jobId ?? null;
    if (!jobId) return;
    void optsRef.current.cancelJob(jobId).catch((err: unknown) => {
      optsRef.current.onCancelError?.(err);
    });
    jobIdRef.current = null;
    runningRef.current = false;
    stopListening();
    setProgress((p) => (p && p.state === "running" ? { ...p, state: "cancelled" } : p));
  }, [progress?.jobId, stopListening]);

  return {
    progress,
    starting,
    ...status,
    start,
    cancel,
    reset,
  };
}
