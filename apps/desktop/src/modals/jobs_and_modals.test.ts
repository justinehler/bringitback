import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  loadBridge,
  type BibBridge,
  type DeviceInfo,
  type FsEntry,
  type ReassembledClip,
  type RecoveryProgress,
  type ScanSession,
} from "../api/bridge";
import {
  cancelRecoveryJob,
  dismissRecoveryJob,
  enqueueRecoveryJob,
  minimizeRecoveryJob,
  openRecoveryJobDetails,
  releaseRecoveryJob,
  takePendingModalJob,
  useRecoveryJobs,
} from "../components/RecoveryTray";
import { createBackgroundJobController, deriveJobStatus, type JobProgressBase } from "../lib/useBackgroundJob";
import { useApp } from "../state/store";
import { lintRules, stripComment, validHex } from "./CustomRulesModal";
import {
  defaultLayout,
  formatChunkLabel,
  layoutsFor,
  sourcesOf,
  tolerated,
  validateManualRaid,
  virtualKindInfo,
} from "./RaidModal";
import { appendRawSearchHits, isValidRawSearchHex, offsetHex } from "./RawSearchModal";
import {
  baseName,
  computePendingDestBytes,
  computeRecoveryStats,
  countOverlappingActiveFiles,
  findHiddenDotFolders,
  usableDestination,
} from "./RecoveryModal";
import { formatVersionTag, pickUpdateNotes } from "./SettingsModal";
import { formatRecoveryKey, validateUnlockInput } from "./UnlockModal";
import { codecSummary, fileName, profileOf, resolutionOf } from "./VideoReassemblyModal";

const baseBridge = await loadBridge();

interface TestJobProgress extends JobProgressBase {
  step: number;
}

describe("useBackgroundJob lifecycle controller & deriveJobStatus", () => {
  it("derives status flags consistently across all JobState and starting combinations", () => {
    assert.deepEqual(deriveJobStatus(null, false), { running: false, done: false, failed: false, cancelled: false, finished: false });
    assert.deepEqual(deriveJobStatus(null, true), { running: true, done: false, failed: false, cancelled: false, finished: false });
    assert.deepEqual(deriveJobStatus({ state: "running" }, false), { running: true, done: false, failed: false, cancelled: false, finished: false });
    assert.deepEqual(deriveJobStatus({ state: "done" }, false), { running: false, done: true, failed: false, cancelled: false, finished: true });
    assert.deepEqual(deriveJobStatus({ state: "failed" }, false), { running: false, done: false, failed: true, cancelled: false, finished: true });
    assert.deepEqual(deriveJobStatus({ state: "cancelled" }, false), { running: false, done: false, failed: false, cancelled: true, finished: true });
  });

  it("manages start, concurrent-start guard, stale-event rejection, terminal latching, cancel, and resetKey", async () => {
    let startCalls = 0;
    let subCb: ((p: TestJobProgress) => void) | null = null;
    let unsubCalls = 0;
    const cancelledIds: string[] = [];
    const seenProgress: TestJobProgress[] = [];

    const ctrl = createBackgroundJobController<TestJobProgress, [string]>({
      open: true,
      cancelOnClose: true,
      resetKey: "session-1",
      startJob: async () => `job-${++startCalls}`,
      subscribe: async (_jobId, cb) => {
        subCb = cb;
        return () => {
          unsubCalls++;
          subCb = null;
        };
      },
      cancelJob: async (jid) => {
        cancelledIds.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
      onProgress: (p) => seenProgress.push(p),
    });

    await ctrl.start("arg1");
    assert.equal(startCalls, 1);
    assert.equal(ctrl.getState().running, true);
    assert.equal(ctrl.getState().progress?.jobId, "job-1");

    // Concurrent start while running is ignored.
    await ctrl.start("arg2");
    assert.equal(startCalls, 1);

    // Mismatched jobId events are ignored.
    subCb!({ jobId: "other-job", state: "running", step: 99 });
    assert.equal(ctrl.getState().progress?.step, 0);

    // Valid progress updates and terminal done latches against late running events.
    const capturedCb = subCb!;
    capturedCb({ jobId: "job-1", state: "running", step: 5 });
    assert.equal(ctrl.getState().progress?.step, 5);
    capturedCb({ jobId: "job-1", state: "done", step: 10 });
    assert.equal(ctrl.getState().done, true);
    assert.equal(unsubCalls, 1);

    // A stray running tick after terminal state cannot revert `done`.
    capturedCb({ jobId: "job-1", state: "running", step: 6 });
    assert.equal(ctrl.getState().done, true);
    assert.equal(ctrl.getState().progress?.step, 10);

    // Changing resetKey clears finished progress cleanly.
    ctrl.setResetKey("session-1"); // no-op for identical key
    assert.notEqual(ctrl.getState().progress, null);
    ctrl.setResetKey("session-2");
    assert.equal(ctrl.getState().progress, null);

    // Start a second job, then cancel explicitly.
    await ctrl.start("arg3");
    assert.equal(ctrl.getState().progress?.jobId, "job-2");
    ctrl.cancel();
    assert.deepEqual(cancelledIds, ["job-2"]);
    assert.equal(ctrl.getState().cancelled, true);
    assert.equal(unsubCalls, 2);

    // Start a third job, then close modal with cancelOnClose=true -> cancels automatically.
    await ctrl.start("arg4");
    ctrl.setOpen(false);
    assert.deepEqual(cancelledIds, ["job-2", "job-3"]);
    assert.equal(ctrl.getState().cancelled, true);
    assert.ok(seenProgress.length >= 2);
  });

  it("handles startJob/subscribe failures with immediate synchronous retry, orphan cancellation, and close-during-start races", async () => {
    // 1. Regression test: synchronous retry() inside onStartError when startJob fails on first try.
    let attempt = 0;
    const ctrl1 = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      startJob: async () => {
        attempt++;
        if (attempt === 1) throw new Error("transient start error");
        return "job-recovered";
      },
      subscribe: async () => () => {},
      cancelJob: async () => {},
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
      onStartError: (_err, retry) => {
        if (attempt === 1) retry();
      },
    });
    await ctrl1.start();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(attempt, 2);
    assert.equal(ctrl1.getState().progress?.jobId, "job-recovered");
    assert.equal(ctrl1.getState().running, true);
    ctrl1.unmount();

    // 2. Regression test: subscribe failure (even after emitting a running event) cancels orphaned job,
    //    clears running + progress, and allows immediate synchronous retry.
    const orphanedCancelled: string[] = [];
    let subAttempt = 0;
    let subErrSeen = false;
    const ctrl2 = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      startJob: async () => `orphan-${subAttempt + 1}`,
      subscribe: async (jobId, cb) => {
        subAttempt++;
        if (subAttempt === 1) {
          cb({ jobId, state: "running", step: 1 });
          throw new Error("event bridge failed");
        }
        return () => {};
      },
      cancelJob: async (jid) => {
        orphanedCancelled.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
      onStartError: (_err, retry) => {
        subErrSeen = true;
        if (subAttempt === 1) retry();
      },
    });
    await ctrl2.start();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(subErrSeen, true);
    assert.deepEqual(orphanedCancelled, ["orphan-1"]);
    assert.equal(ctrl2.getState().progress?.jobId, "orphan-2");
    ctrl2.unmount();

    // 3. Regression test: synchronous terminal event inside subscribe() immediately calls unsub instead of leaking it.
    let unsubbed = 0;
    const ctrl3 = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      startJob: async () => "instant-job",
      subscribe: async (jobId, cb) => {
        cb({ jobId, state: "done", step: 1 });
        return () => {
          unsubbed++;
        };
      },
      cancelJob: async () => {},
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    await ctrl3.start();
    assert.equal(ctrl3.getState().done, true);
    assert.equal(unsubbed, 1, "subscription returned after synchronous terminal event must be unsubscribed immediately");

    // 4. Race protection: closing modal while startJob is still pending cancels the returned job when cancelOnClose=true.
    let resolveStart!: (id: string) => void;
    const raceCancelled: string[] = [];
    const ctrl4 = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: true,
      startJob: () =>
        new Promise<string>((r) => {
          resolveStart = r;
        }),
      subscribe: async () => () => {},
      cancelJob: async (jid) => {
        raceCancelled.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    const pending = ctrl4.start();
    ctrl4.setOpen(false);
    resolveStart("late-job");
    await pending;
    assert.deepEqual(raceCancelled, ["late-job"]);
    assert.equal(ctrl4.getState().running, false);

    // 4b. Race protection: closing modal while subscribe() is in flight (cancelOnClose=true).
    let resolveSubTrue!: (unsub: () => void) => void;
    const subRaceCancelledTrue: string[] = [];
    let subRaceUnsubTrue = 0;
    const ctrl4b = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: true,
      startJob: async () => "sub-race-true",
      subscribe: () =>
        new Promise<() => void>((r) => {
          resolveSubTrue = r;
        }),
      cancelJob: async (jid) => {
        subRaceCancelledTrue.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    const pendingSubTrue = ctrl4b.start();
    await new Promise((r) => setTimeout(r, 0));
    ctrl4b.setOpen(false);
    resolveSubTrue(() => {
      subRaceUnsubTrue++;
    });
    await pendingSubTrue;
    assert.equal(subRaceUnsubTrue, 1, "post-subscribe guard must unsubscribe when closed mid-subscribe");
    assert.deepEqual(subRaceCancelledTrue, ["sub-race-true"]);
    assert.equal(ctrl4b.getState().running, false);
    assert.equal(ctrl4b.getState().progress, null);

    // 4c. Race protection: closing modal while subscribe() is in flight (cancelOnClose=false).
    let resolveSubFalse!: (unsub: () => void) => void;
    const subRaceCancelledFalse: string[] = [];
    let subRaceUnsubFalse = 0;
    const ctrl4c = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: false,
      startJob: async () => "sub-race-false",
      subscribe: () =>
        new Promise<() => void>((r) => {
          resolveSubFalse = r;
        }),
      cancelJob: async (jid) => {
        subRaceCancelledFalse.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    const pendingSubFalse = ctrl4c.start();
    await new Promise((r) => setTimeout(r, 0));
    ctrl4c.setOpen(false);
    resolveSubFalse(() => {
      subRaceUnsubFalse++;
    });
    await pendingSubFalse;
    assert.equal(subRaceUnsubFalse, 1);
    assert.deepEqual(subRaceCancelledFalse, [], "cancelOnClose=false must not cancel backend job on close mid-subscribe");
    assert.equal(ctrl4c.getState().running, false);
    assert.equal(ctrl4c.getState().progress, null);

    // 4d. Race protection: explicit cancel() while subscribe() is in flight bumps epoch and unsubscribes once resolved.
    let resolveSubCancel!: (unsub: () => void) => void;
    const midSubCancelled: string[] = [];
    let midSubUnsub = 0;
    const ctrl4d = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: true,
      startJob: async () => "sub-cancel-job",
      subscribe: () =>
        new Promise<() => void>((r) => {
          resolveSubCancel = r;
        }),
      cancelJob: async (jid) => {
        midSubCancelled.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    const pendingSubCancel = ctrl4d.start();
    await new Promise((r) => setTimeout(r, 0));
    ctrl4d.cancel();
    resolveSubCancel(() => {
      midSubUnsub++;
    });
    await pendingSubCancel;
    assert.equal(midSubUnsub, 1);
    assert.deepEqual(midSubCancelled, ["sub-cancel-job"]);
    assert.equal(ctrl4d.getState().running, false);

    // 5a. cancelOnClose=false unsubscribes on setOpen(false) without cancelling the backend job.
    const bgCancelled: string[] = [];
    let unsub5a = 0;
    const ctrl5a = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: false,
      startJob: async () => "bg-job",
      subscribe: async () => () => {
        unsub5a++;
      },
      cancelJob: async (jid) => {
        bgCancelled.push(jid);
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
    });
    await ctrl5a.start();
    ctrl5a.setOpen(false);
    assert.equal(unsub5a, 1);
    assert.deepEqual(bgCancelled, []);

    // 5b. Explicit cancel() forwards cancelJob rejections to onCancelError and unsubscribes cleanly.
    const cancelErrs: unknown[] = [];
    let unsub5b = 0;
    const ctrl5b = createBackgroundJobController<TestJobProgress, []>({
      open: true,
      cancelOnClose: false,
      startJob: async () => "cancel-err-job",
      subscribe: async () => () => {
        unsub5b++;
      },
      cancelJob: async () => {
        throw new Error("cancel failed");
      },
      initialProgress: (jobId) => ({ jobId, state: "running", step: 0 }),
      onCancelError: (err) => cancelErrs.push(err),
    });
    await ctrl5b.start();
    ctrl5b.cancel();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(cancelErrs.length, 1);
    assert.equal(unsub5b, 1);

    // 6. React StrictMode remount (`unmount` -> `mount`) and render-phase `setOptions({ open: false })` before effect `setOpen(false)`.
    let emitCount = 0;
    const smCancelled: string[] = [];
    const smOpts = {
      open: true,
      cancelOnClose: true,
      startJob: async () => "sm-job",
      subscribe: async () => () => {},
      cancelJob: async (jid: string) => {
        smCancelled.push(jid);
      },
      initialProgress: (jobId: string) => ({ jobId, state: "running" as const, step: 0 }),
    };
    const ctrl6 = createBackgroundJobController<TestJobProgress, []>(smOpts, () => emitCount++);
    ctrl6.unmount();
    ctrl6.mount();
    await ctrl6.start();
    assert.ok(emitCount > 0, "controller must emit after StrictMode unmount->mount");
    // Render updates options with open: false before effect cleanup calls setOpen(false).
    ctrl6.setOptions({ ...smOpts, open: false });
    ctrl6.setOpen(false);
    assert.deepEqual(smCancelled, ["sm-job"]);
  });
});

describe("RecoveryTray background recovery queue", () => {
  it("tracks enqueue, minimize, release, stale-tick guard, authoritative deselection, cancel, and dismiss", async () => {
    const saved: Partial<Record<keyof BibBridge, unknown>> = {
      startRecovery: baseBridge.startRecovery,
      onRecoveryProgress: baseBridge.onRecoveryProgress,
      listJobs: baseBridge.listJobs,
      getRecoveredIds: baseBridge.getRecoveredIds,
      cancelJob: baseBridge.cancelJob,
    };
    const prevJobs = useRecoveryJobs.getState().jobs;
    const prevApp = {
      session: useApp.getState().session,
      selection: useApp.getState().selection,
      recoveredIds: useApp.getState().recoveredIds,
      recoveryOpen: useApp.getState().recoveryOpen,
      toasts: useApp.getState().toasts,
    };

    const listeners = new Map<string, (p: RecoveryProgress) => void>();
    const cancelled: string[] = [];
    let jobSeq = 0;

    Object.assign(baseBridge, {
      startRecovery: async () => `tray-job-${++jobSeq}`,
      onRecoveryProgress: async (jid: string, cb: (p: RecoveryProgress) => void) => {
        listeners.set(jid, cb);
        return () => listeners.delete(jid);
      },
      listJobs: async () => [],
      getRecoveredIds: async () => ["f1"],
      cancelJob: async (jid: string) => {
        cancelled.push(jid);
      },
    });

    try {
      useRecoveryJobs.setState({ jobs: [], collapsed: false, pendingModalJobId: null });
      useApp.setState({
        session: { id: "s-tray" } as ScanSession,
        selection: new Set(["f1", "f2"]),
        recoveredIds: new Set(),
        recoveryOpen: false,
        toasts: [],
      });

      const id1 = await enqueueRecoveryJob({
        plan: {
          sessionId: "s-tray",
          entryIds: ["f1", "f2"],
          destination: "/Volumes/Out",
          conflict: "keepBoth",
          preserveHierarchy: true,
          preserveTimestamps: true,
          includePartial: true,
        },
        files: [
          { id: "f1", name: "a.jpg" },
          { id: "f2", name: "b.jpg" },
        ],
        bytesTotal: 2000,
        label: "2 files",
        destinationLabel: "Out",
      });
      assert.equal(useRecoveryJobs.getState().jobs.length, 1);

      // Releasing a running job from the modal minimizes it to the tray instead of cancelling.
      releaseRecoveryJob(id1);
      assert.equal(useRecoveryJobs.getState().jobs[0]!.minimized, true);

      // Dismissing a running job is a no-op.
      dismissRecoveryJob(id1);
      assert.equal(useRecoveryJobs.getState().jobs.length, 1);

      // Finish job -> deselects authoritative recovered id ("f1" only, keeping "f2"), marks recovered, toasts background completion.
      const cb1 = listeners.get(id1)!;
      cb1({
        jobId: id1,
        state: "done",
        filesDone: 2,
        filesTotal: 2,
        bytesDone: 2000,
        bytesTotal: 2000,
        currentFile: null,
        recovered: 1,
        partial: 0,
        skipped: 1,
        failed: [],
        destination: "/Volumes/Out",
        repaired: 0,
        resumed: 0,
      });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(useApp.getState().selection.has("f1"), false);
      assert.equal(useApp.getState().selection.has("f2"), true);
      assert.equal(useApp.getState().recoveredIds.has("f1"), true);
      assert.equal(useApp.getState().toasts.at(-1)?.tone, "success");

      // Late running tick after done cannot revert state.
      cb1({
        jobId: id1,
        state: "running",
        filesDone: 1,
        filesTotal: 2,
        bytesDone: 1000,
        bytesTotal: 2000,
        currentFile: "a.jpg",
        recovered: 0,
        partial: 0,
        skipped: 0,
        failed: [],
        destination: "/Volumes/Out",
        repaired: 0,
        resumed: 0,
      });
      assert.equal(useRecoveryJobs.getState().jobs[0]!.progress.state, "done");

      // openRecoveryJobDetails un-minimizes and queues pendingModalJobId (read once by takePendingModalJob).
      openRecoveryJobDetails(id1);
      assert.equal(useApp.getState().recoveryOpen, true);
      assert.equal(takePendingModalJob(), id1);
      assert.equal(takePendingModalJob(), null);

      // Releasing a finished non-minimized job clears it from the list.
      releaseRecoveryJob(id1);
      assert.equal(useRecoveryJobs.getState().jobs.length, 0);

      // Enqueue a second job, minimize explicitly, cancel it, and dismiss it.
      const id2 = await enqueueRecoveryJob({
        plan: {
          sessionId: "s-tray",
          entryIds: ["f2"],
          destination: "/Volumes/Out",
          conflict: "keepBoth",
          preserveHierarchy: true,
          preserveTimestamps: true,
          includePartial: true,
        },
        files: [{ id: "f2", name: "b.jpg" }],
        bytesTotal: 1000,
        label: "1 file",
        destinationLabel: "Out",
      });
      minimizeRecoveryJob(id2);
      await cancelRecoveryJob(id2);
      assert.deepEqual(cancelled, [id2]);
      assert.equal(useRecoveryJobs.getState().jobs[0]!.progress.state, "cancelled");
      dismissRecoveryJob(id2);
      assert.equal(useRecoveryJobs.getState().jobs.length, 0);
    } finally {
      Object.assign(baseBridge, saved);
      useRecoveryJobs.setState({ jobs: prevJobs, pendingModalJobId: null });
      useApp.setState(prevApp);
    }
  });
});

describe("CustomRulesModal TOML linter & hex validator", () => {
  it("validates hex signatures with delimiters, prefixes, and wildcards", () => {
    assert.equal(validHex("FF D8 FF E0"), true);
    assert.equal(validHex("43 41 ?? ??"), true);
    assert.equal(validHex("4D:38:21"), true);
    assert.equal(validHex("0xAB1E_E0F0"), true);
    assert.equal(validHex(""), false);
    assert.equal(validHex("   "), false);
    assert.equal(validHex("FFF"), false); // odd number of hex digits
    assert.equal(validHex("F ??"), false); // wildcard at odd nibble offset
    assert.equal(validHex("GG 00"), false);
    assert.equal(validHex("0x"), false);
  });

  it("strips TOML comments while respecting escaped backslashes and single-quoted literal strings", () => {
    assert.equal(stripComment('name = "CAD #1" # trailing comment').trim(), 'name = "CAD #1"');
    assert.equal(stripComment('name = "escaped \\" # inside" # outside').trim(), 'name = "escaped \\" # inside"');
    // Regression test: escaped backslash immediately before closing quote must still close the string!
    assert.equal(stripComment('name = "ends-with-slash\\\\" # trailing').trim(), 'name = "ends-with-slash\\\\"');
    // Regression test: single-quoted TOML literal strings have NO backslash escapes!
    assert.equal(stripComment("name = 'raw\\path\\' # trailing").trim(), "name = 'raw\\path\\'");
  });

  it("lints valid multi-rule TOML, aliases, and every validation error accurately", () => {
    const valid = `
# comment
[[rule]]
name = "CAD Drawing"
extension = "cadx"
category = "document"
mime = "application/x-cad"
header = "43 41 44 58 ?? ??"
footer = "45 4E 44"
max_size = "256 MiB"
min_size = 1024
header_offset = 0x10
prefer_over_builtin = true
`;
    const ok = lintRules(valid);
    assert.equal(ok.error, null);
    assert.deepEqual(ok.rules, [{ name: "CAD Drawing", extension: "cadx", category: "document" }]);

    // Error cases with exact line numbers.
    assert.equal(lintRules('name = "orphan"').error?.line, 1);
    assert.equal(lintRules("[rule]\nname = \"x\"").error?.line, 1);
    assert.equal(lintRules("[[rule]]\nmissing_equals").error?.line, 2);
    assert.equal(lintRules('[[rule]]\nunknown_key = "x"').error?.line, 2);
    assert.equal(lintRules('[[rule]]\nname = "a"\nname = "b"').error?.line, 3);
    assert.equal(lintRules('[[rule]]\nname = "unclosed').error?.line, 2);
    assert.equal(lintRules("[[rule]]\nname = unquoted").error?.line, 2);
    assert.equal(lintRules('[[rule]]\nheader_hex = "ZZ"').error?.line, 2);
    assert.equal(lintRules('[[rule]]\ncategory = "executable"').error?.line, 2);
    assert.equal(lintRules('[[rule]]\nmax_size = "huge"').error?.line, 2);
    assert.equal(lintRules('[[rule]]\nextension = "bad ext!"').error?.line, 2);
    assert.equal(lintRules('[[rule]]\nprefer_over_builtin = "yes"').error?.line, 2);
    // Missing required key reports the [[rule]] header line.
    assert.equal(lintRules('[[rule]]\nname = "Incomplete"\nextension = "bin"').error?.line, 1);
  });
});

describe("UnlockModal, RaidModal, VideoReassemblyModal, RawSearchModal, RecoveryModal & SettingsModal helpers", () => {
  it("formats recovery keys and validates unlock inputs across encryption schemes", () => {
    assert.equal(formatRecoveryKey("abcd1234efgh5678ijkl9012EXTRA", "filevault"), "ABCD-1234-EFGH-5678-IJKL-9012");
    assert.equal(formatRecoveryKey("123456-789012-abc-345678", "bitlocker"), "123456-789012-345678");
    assert.equal(formatRecoveryKey("ABCDEF0123456789zz", "zfs"), "abcdef01 23456789");

    // BitLocker requires all 48 digits.
    const blShort = validateUnlockInput({ kind: "bitlocker", method: "recoveryKey", secret: "123456-123456", pim: "", busy: false });
    assert.equal(blShort.keyTarget, 48);
    assert.equal(blShort.keyDigits, 12);
    assert.equal(blShort.canSubmit, false);

    const blFull = validateUnlockInput({
      kind: "bitlocker",
      method: "recoveryKey",
      secret: formatRecoveryKey("1".repeat(48), "bitlocker"),
      pim: "",
      busy: false,
    });
    assert.equal(blFull.canSubmit, true);

    // ZFS raw key requires 64 hex chars.
    assert.equal(validateUnlockInput({ kind: "zfs", method: "recoveryKey", secret: "ab".repeat(32), pim: "", busy: false }).canSubmit, true);
    assert.equal(validateUnlockInput({ kind: "zfs", method: "recoveryKey", secret: "ab".repeat(31), pim: "", busy: false }).canSubmit, false);

    // VeraCrypt PIM validation.
    assert.equal(validateUnlockInput({ kind: "veracrypt", method: "password", secret: "pw", pim: "485", busy: false }).pimInvalid, false);
    assert.equal(validateUnlockInput({ kind: "veracrypt", method: "password", secret: "pw", pim: "-1", busy: false }).pimInvalid, true);
    assert.equal(validateUnlockInput({ kind: "veracrypt", method: "password", secret: "pw", pim: "9999999999", busy: false }).canSubmit, false);

    // WD Bridge allows empty password (default chip key), while busy always blocks submit.
    assert.equal(validateUnlockInput({ kind: "wdBridge", method: "password", secret: "", pim: "", busy: false }).canSubmit, true);
    assert.equal(validateUnlockInput({ kind: "wdBridge", method: "password", secret: "", pim: "", busy: true }).canSubmit, false);
  });

  it("validates RAID layouts, chunk labels, tolerated failures, and member source filtering", () => {
    assert.equal(formatChunkLabel(64), "64 KiB");
    assert.equal(formatChunkLabel(1024), "1 MiB");
    assert.equal(formatChunkLabel(2048), "2 MiB");
    assert.equal(formatChunkLabel(1536), "1536 KiB");

    assert.equal(defaultLayout("raid0"), null);
    assert.equal(defaultLayout("raid1"), null);
    assert.equal(defaultLayout("raid4"), "parity-last");
    assert.equal(defaultLayout("raid5"), "left-symmetric");
    assert.equal(defaultLayout("raid10"), "n2");
    assert.equal(layoutsFor("raid4").length, 2);
    assert.equal(layoutsFor("raid5").length, 6);
    assert.equal(layoutsFor("raid10").length, 3);
    assert.equal(layoutsFor("raid0").length, 0);

    assert.equal(tolerated("raid0", 4), 0);
    assert.equal(tolerated("raid1", 3), 2);
    assert.equal(tolerated("raid5", 4), 1);
    assert.equal(tolerated("raid6", 4), 2);

    assert.equal(validateManualRaid("raid5", ["d1", "d2"]), "minDisks");
    assert.equal(validateManualRaid("raid5", ["d1", null, null]), "tooManyMissing");
    assert.equal(validateManualRaid("raid1", [null, null]), "tooManyMissing");
    assert.equal(validateManualRaid("raid5", ["d1", "d2", null]), null);
    assert.equal(validateManualRaid("raid6", ["d1", "d2", null, null]), null);

    const kinds = ["md", "lvm", "appleRaid", "coreStorage", "ldm", "storageSpaces", "manualRaid", "btrfsPool", "zfsPool"] as const;
    for (const k of kinds) {
      const info = virtualKindInfo(k);
      assert.ok(info.label.length > 0 && info.about.length > 0);
    }

    const devs: DeviceInfo[] = [
      {
        id: "unbacked-img",
        name: "Transient",
        model: "",
        vendor: "",
        node: "",
        bus: "image",
        media: "image",
        size: 1000,
        sectorSize: 512,
        isInternal: false,
        isRemovable: false,
        isSystem: false,
        trim: { supported: false, enabled: false },
        partitions: [],
        advisories: [],
      },
      {
        id: "d1",
        name: "Disk 1",
        model: "",
        vendor: "",
        node: "/dev/disk1",
        bus: "sata",
        media: "hdd",
        size: 2000,
        sectorSize: 512,
        isInternal: true,
        isRemovable: false,
        isSystem: true,
        trim: { supported: false, enabled: false },
        partitions: [
          { id: "p-sys", deviceId: "d1", name: "Sys", node: "s1", fs: "apfs", size: 500, used: 100, offset: 0, mountPoint: "/", role: "System", encryption: null, advisories: [] },
          { id: "p-data", deviceId: "d1", name: "Data", node: "s2", fs: "apfs", size: 1500, used: 500, offset: 500, mountPoint: "/data", role: "Data", encryption: null, advisories: [] },
        ],
        advisories: [],
      },
    ];
    const srcs = sourcesOf(devs);
    assert.deepEqual(
      srcs.map((s) => s.id),
      ["d1", "p-data"],
    );
  });

  it("formats VideoReassembly, RawSearch, RecoveryModal, and SettingsModal helpers accurately", () => {
    const baseClip: ReassembledClip = {
      id: "c1",
      extension: "mp4",
      size: 1024,
      brand: "xavc",
      codec: "avc1",
      audioCodec: "mp4a",
      width: 3840,
      height: 2160,
      confidence: "high",
      offset: 0x2000,
      fragments: 5,
      clusterSize: 4096,
      verifiedSamples: 10,
      totalSamples: 10,
      complete: true,
    };
    assert.equal(profileOf(baseClip), "Sony XAVC");
    assert.equal(profileOf({ ...baseClip, brand: "qt  " }), "QuickTime (MOV)");
    assert.equal(profileOf({ ...baseClip, brand: "DVD-VR" }), "DVD-VR");
    assert.equal(profileOf({ ...baseClip, brand: "mp41" }), "MP4 · mp41");
    assert.equal(codecSummary(baseClip), "H.264 · AAC");
    assert.equal(codecSummary({ ...baseClip, codec: undefined, audioCodec: undefined }), "—");
    assert.equal(resolutionOf(baseClip), "4K");
    assert.equal(resolutionOf({ ...baseClip, width: 1920, height: 1080 }), "1080p");
    assert.equal(resolutionOf({ ...baseClip, width: 1280, height: 720 }), "720p");
    assert.equal(resolutionOf({ ...baseClip, width: 2704, height: 1520 }), "2704×1520");
    assert.equal(resolutionOf({ ...baseClip, width: undefined, height: undefined }), null);
    assert.equal(fileName("/a/b/clip.mp4"), "clip.mp4");
    assert.equal(fileName("C:\\Videos\\clip.mov"), "clip.mov");

    // RawSearchModal helpers.
    assert.equal(isValidRawSearchHex("FF D8 FF E1"), true);
    assert.equal(isValidRawSearchHex("0x41-42:43"), true);
    assert.equal(isValidRawSearchHex("ABC"), false);
    assert.equal(offsetHex(4096), "0x1000");
    const hit = { offset: 0, deviceOffset: 0, length: 2, matchedText: "ab", contextOffset: 0, contextHex: "61 62", contextAscii: "ab" };
    assert.equal(appendRawSearchHits([hit, hit], [hit, hit, hit], 3).length, 3);

    // RecoveryModal helpers.
    assert.equal(usableDestination({ path: "/out", label: "out", deviceId: "d2", deviceName: "D2", freeBytes: 100, writable: true, sameDevice: false, enoughSpace: true }), true);
    assert.equal(usableDestination({ path: "/out", label: "out", deviceId: "d1", deviceName: "D1", freeBytes: 100, writable: true, sameDevice: true, enoughSpace: true }), false);
    assert.equal(usableDestination({ path: "/out", label: "out", deviceId: "d2", deviceName: "D2", freeBytes: 100, writable: false, sameDevice: false, enoughSpace: true }), false);
    assert.equal(baseName("/Volumes/Backup/Recovered///"), "Recovered");
    assert.equal(baseName("D:\\Out\\Files\\"), "Files");

    const files = [
      { id: "1", parentId: "dot-trash", name: "a.jpg", size: 1000, health: "intact" as const },
      { id: "2", parentId: "dot-cfg", name: "b.jpg", size: 2000, health: "partial" as const },
      { id: "3", parentId: "dot-skip", name: "c.jpg", size: 4000, health: "overwritten" as const },
    ];
    assert.deepEqual(computeRecoveryStats(files, true), { bytes: 3000, intact: 1, partial: 1, overwritten: 1, recoverable: 2 });
    assert.deepEqual(computeRecoveryStats(files, false), { bytes: 1000, intact: 1, partial: 1, overwritten: 1, recoverable: 1 });

    const mkFld = (id: string, name: string, parentId: string | null): FsEntry => ({
      id,
      parentId,
      name,
      kind: "folder",
      category: "other",
      size: 0,
      created: null,
      modified: null,
      deletedAt: null,
      deleted: false,
      health: "intact",
      recoverable: 1,
      source: { tier: "live" },
      preview: "none",
      meta: { fs: "fat32", firstCluster: 2 },
    });
    const entryMap = new Map<string, FsEntry>([
      ["root", mkFld("root", "/", null)],
      ["dot-cfg", mkFld("dot-cfg", ".config", "root")],
      ["dot-trash", mkFld("dot-trash", ".Trashes", "root")],
      ["dot-skip", mkFld("dot-skip", ".overwrittenOnly", "root")],
    ]);
    // .Trashes sorts ahead of other dot folders; overwritten-only dot folder is excluded.
    assert.deepEqual(findHiddenDotFolders(files, entryMap, true), [".Trashes", ".config"]);
    assert.deepEqual(findHiddenDotFolders(files, entryMap, false), [".Trashes"]);

    const activeJobs = [
      {
        sessionId: "s1",
        progress: { state: "running" as const, destination: "/Volumes/Out", bytesTotal: 5000, bytesDone: 1200 },
        submittedFiles: [{ id: "1" }, { id: "9" }],
      },
      {
        sessionId: "s1",
        progress: { state: "done" as const, destination: "/Volumes/Out", bytesTotal: 9000, bytesDone: 9000 },
        submittedFiles: [{ id: "2" }],
      },
    ];
    assert.equal(computePendingDestBytes(activeJobs, "/Volumes/Out"), 3800);
    assert.equal(computePendingDestBytes(activeJobs, "/Volumes/Other"), 0);
    assert.equal(countOverlappingActiveFiles(activeJobs, "s1", files), 1);
    assert.equal(countOverlappingActiveFiles(activeJobs, "s2", files), 0);

    // SettingsModal helpers.
    assert.equal(formatVersionTag("0.2.0"), "v0.2.0");
    assert.equal(formatVersionTag("V1.4.2"), "v1.4.2");
    assert.equal(pickUpdateNotes("  ## Changelog  ", "https://github.com/org/repo/releases/tag/v1"), "## Changelog");
    assert.equal(pickUpdateNotes(null, "Native notes"), "Native notes");
    assert.equal(pickUpdateNotes("", "https://github.com/org/repo/releases/tag/v1"), "https://github.com/org/repo/releases/tag/v1");
    assert.equal(pickUpdateNotes("  ", "  "), null);
  });
});
