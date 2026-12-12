//! Shared streaming plumbing for driver scans.
//!
//! * [`Emitter`] batches [`FsEntry`]s into [`ScanEvent::EntriesBatch`]es of
//!   [`DEFAULT_BATCH_SIZE`], forwards phases, progress and warnings, and checks for
//!   cancellation once per batch.
//! * [`FlushPolicy`] decides when an incremental deep scan (a block sweep finding
//!   orphaned metadata) should place and stream what it found so far: soon after the
//!   first few finds ([`FIRST_FLUSH`]), then in larger, rarer steps
//!   ([`SUBSEQUENT_FLUSH`]) so re-placing stays near `O(n log n)` overall.
//! * [`PlaceSig`] / [`SentTracker`] remember where (and with what content) every entry
//!   was sent, so a flush re-sends an entry only when its placement improved or its
//!   content (size, extents, generation) changed; the engine upgrades rows in place.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use crate::error::BibFsError;
use crate::types::{ExtentRun, FsEntry, ScanEvent, ScanOptions, DEFAULT_BATCH_SIZE, ORPHAN_DIR};

/// Batches entries into [`ScanEvent`]s and forwards the other events.
///
/// Call [`flush`](Self::flush) when a phase or the scan ends: entries still buffered
/// when the emitter is dropped are not sent (a cancelled scan stops promptly).
pub struct Emitter<'a> {
    emit: &'a mut dyn FnMut(ScanEvent),
    buf: Vec<FsEntry>,
    found: u64,
    batch: usize,
}

impl std::fmt::Debug for Emitter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emitter")
            .field("buffered", &self.buf.len())
            .field("found", &self.found)
            .field("batch", &self.batch)
            .finish()
    }
}

impl<'a> Emitter<'a> {
    /// Wraps `emit`, batching [`DEFAULT_BATCH_SIZE`] entries per event.
    pub fn new(emit: &'a mut dyn FnMut(ScanEvent)) -> Self {
        Self::with_batch_size(emit, DEFAULT_BATCH_SIZE)
    }

    /// Wraps `emit` with a custom batch size (at least 1).
    pub fn with_batch_size(emit: &'a mut dyn FnMut(ScanEvent), batch: usize) -> Self {
        Self {
            emit,
            buf: Vec::new(),
            found: 0,
            batch: batch.max(1),
        }
    }

    /// Starts a phase (flushing the pending batch first).
    pub fn phase(&mut self, phase: &str) {
        self.flush();
        (self.emit)(ScanEvent::PhaseChanged {
            phase: phase.to_string(),
        });
    }

    /// Emits a warning.
    pub fn warn(&mut self, msg: impl Into<String>) {
        (self.emit)(ScanEvent::Warning(msg.into()));
    }

    /// Emits any event as-is.
    pub fn event(&mut self, ev: ScanEvent) {
        (self.emit)(ev);
    }

    /// Emits progress; `entries_found` counts every entry queued so far.
    pub fn progress(&mut self, phase: &str, done: u64, total: u64) {
        (self.emit)(ScanEvent::Progress {
            phase: phase.to_string(),
            bytes_done: done,
            bytes_total: total,
            entries_found: self.found + self.buf.len() as u64,
        });
    }

    /// Queues an entry, flushing full batches and checking for cancellation after each.
    pub fn push(&mut self, e: FsEntry, opts: &ScanOptions) -> Result<(), BibFsError> {
        self.buf.push(e);
        if self.buf.len() >= self.batch {
            self.flush();
            opts.check_cancelled()?;
        }
        Ok(())
    }

    /// Queues many entries (see [`push`](Self::push)).
    pub fn extend(
        &mut self,
        entries: impl IntoIterator<Item = FsEntry>,
        opts: &ScanOptions,
    ) -> Result<(), BibFsError> {
        for e in entries {
            self.push(e, opts)?;
        }
        Ok(())
    }

    /// Emits the pending batch.
    pub fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.found += self.buf.len() as u64;
            let batch = std::mem::take(&mut self.buf);
            (self.emit)(ScanEvent::EntriesBatch(batch));
        }
    }

    /// Entries emitted or queued so far.
    pub fn found(&self) -> u64 {
        self.found + self.buf.len() as u64
    }

    /// Entries queued but not yet emitted.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// When to flush: after `units` new finds or `interval`, whichever comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushThreshold {
    /// New units (records, leaves, nodes) since the last flush.
    pub units: usize,
    /// Time since the last flush (or since the policy was created).
    pub interval: Duration,
}

/// The first incremental flush: after 8 finds or 5 seconds, so results show up early.
pub const FIRST_FLUSH: FlushThreshold = FlushThreshold {
    units: 8,
    interval: Duration::from_secs(5),
};

/// Later flushes: after 2 048 finds (or a quarter of everything found, if larger) or 15
/// seconds.
pub const SUBSEQUENT_FLUSH: FlushThreshold = FlushThreshold {
    units: 2_048,
    interval: Duration::from_secs(15),
};

/// Decides when an incremental scan should flush (see the module docs).
#[derive(Debug, Clone)]
pub struct FlushPolicy {
    first: FlushThreshold,
    subsequent: FlushThreshold,
    pending: usize,
    flushes: u64,
    last: Instant,
}

impl Default for FlushPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl FlushPolicy {
    /// [`FIRST_FLUSH`] then [`SUBSEQUENT_FLUSH`].
    pub fn new() -> Self {
        Self::with_thresholds(FIRST_FLUSH, SUBSEQUENT_FLUSH)
    }

    /// Custom thresholds (tests use tiny ones).
    pub fn with_thresholds(first: FlushThreshold, subsequent: FlushThreshold) -> Self {
        Self {
            first,
            subsequent,
            pending: 0,
            flushes: 0,
            last: Instant::now(),
        }
    }

    /// Records `n` new finds.
    pub fn add(&mut self, n: usize) {
        self.pending = self.pending.saturating_add(n);
    }

    /// New finds since the last flush.
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Flushes done so far.
    pub fn flushes(&self) -> u64 {
        self.flushes
    }

    /// Whether a flush is due, given `total` finds so far (later flushes wait for at
    /// least a quarter of `total` new finds, keeping repeated re-placement cheap).
    pub fn due(&self, total: usize) -> bool {
        if self.pending == 0 {
            return false;
        }
        let (units, interval) = if self.flushes == 0 {
            (self.first.units, self.first.interval)
        } else {
            (
                self.subsequent.units.max(total / 4),
                self.subsequent.interval,
            )
        };
        self.pending >= units || self.last.elapsed() >= interval
    }

    /// Records that a flush happened now.
    pub fn flushed(&mut self) {
        self.pending = 0;
        self.flushes += 1;
        self.last = Instant::now();
    }
}

/// Hashes a placement (`path`, `parent`).
pub fn place_hash(path: &str, parent: Option<u64>) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    path.hash(&mut h);
    parent.hash(&mut h);
    h.finish()
}

/// Fingerprint of an entry's content: logical size, every extent and a generation /
/// transaction id (`0` when the format has none). Two versions of an entry with equal
/// fingerprints read the same bytes.
pub fn content_fingerprint(size: u64, extents: &[ExtentRun], generation: u64) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    size.hash(&mut h);
    generation.hash(&mut h);
    extents.len().hash(&mut h);
    for e in extents {
        e.hash(&mut h);
    }
    h.finish()
}

/// Where and with what content an entry was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlaceSig {
    /// [`place_hash`] of the path and parent.
    pub place: u64,
    /// [`content_fingerprint`] (or any content hash the driver chooses).
    pub content: u64,
    /// Placed in the tree (not under [`ORPHAN_DIR`]).
    pub in_tree: bool,
}

impl PlaceSig {
    /// The signature of a placement with a content fingerprint.
    pub fn new(path: &str, parent: Option<u64>, content: u64) -> Self {
        Self {
            place: place_hash(path, parent),
            content,
            in_tree: !is_orphan_path(path),
        }
    }

    /// The signature of an emitted entry (content from its size and extents, plus
    /// `fs_meta.generation` / `fs_meta.xid` when present).
    pub fn of_entry(e: &FsEntry) -> Self {
        let generation = ["generation", "xid", "transid"]
            .iter()
            .find_map(|k| e.fs_meta.get(*k).and_then(serde_json::Value::as_u64))
            .unwrap_or(0);
        Self::new(
            &e.path,
            e.parent_id,
            content_fingerprint(e.size, &e.extents, generation),
        )
    }
}

/// `true` for [`ORPHAN_DIR`] itself and paths under it.
pub fn is_orphan_path(path: &str) -> bool {
    path == ORPHAN_DIR
        || path
            .strip_prefix(ORPHAN_DIR)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The [`PlaceSig`] of every entry sent so far.
#[derive(Debug, Default, Clone)]
pub struct SentTracker {
    sigs: HashMap<u64, PlaceSig>,
}

impl SentTracker {
    /// An empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when sending `id` with `sig` would not improve on what was sent: the
    /// same place and content, or a move from the tree back under [`ORPHAN_DIR`] (the
    /// engine never downgrades a placed entry).
    pub fn is_current(&self, id: u64, sig: &PlaceSig) -> bool {
        match self.sigs.get(&id) {
            None => false,
            Some(old) => {
                (old.place == sig.place && old.content == sig.content)
                    || (old.in_tree && !sig.in_tree)
            }
        }
    }

    /// `!is_current`.
    pub fn should_send(&self, id: u64, sig: &PlaceSig) -> bool {
        !self.is_current(id, sig)
    }

    /// Records that `id` was sent with `sig`.
    pub fn record_sig(&mut self, id: u64, sig: PlaceSig) {
        self.sigs.insert(id, sig);
    }

    /// Records a sent entry.
    pub fn record(&mut self, e: &FsEntry) {
        self.record_sig(e.id, PlaceSig::of_entry(e));
    }

    /// Records sent entries.
    pub fn record_all(&mut self, entries: &[FsEntry]) {
        for e in entries {
            self.record(e);
        }
    }

    /// Whether `id` was sent.
    pub fn contains(&self, id: u64) -> bool {
        self.sigs.contains_key(&id)
    }

    /// The signature `id` was last sent with.
    pub fn get(&self, id: u64) -> Option<&PlaceSig> {
        self.sigs.get(&id)
    }

    /// Ids sent so far.
    pub fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.sigs.keys().copied()
    }

    /// Number of ids sent.
    pub fn len(&self) -> usize {
        self.sigs.len()
    }

    /// `true` before anything was sent.
    pub fn is_empty(&self) -> bool {
        self.sigs.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn emitter_batches() {
        let mut events = Vec::new();
        {
            let mut cb = |ev: ScanEvent| events.push(ev);
            let mut em = Emitter::with_batch_size(&mut cb, 2);
            let opts = ScanOptions::default();
            em.phase("p");
            for id in 0..5 {
                em.push(
                    FsEntry {
                        id,
                        ..FsEntry::default()
                    },
                    &opts,
                )
                .unwrap();
            }
            assert_eq!(em.found(), 5);
            assert_eq!(em.buffered(), 1);
            em.progress("p", 1, 2);
            em.warn("w");
            em.flush();
        }
        let batches: Vec<usize> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::EntriesBatch(b) => Some(b.len()),
                _ => None,
            })
            .collect();
        assert_eq!(batches, vec![2, 2, 1]);
        assert!(matches!(events[0], ScanEvent::PhaseChanged { .. }));
        assert!(events.iter().any(|e| matches!(
            e,
            ScanEvent::Progress {
                entries_found: 5,
                ..
            }
        )));
    }

    #[test]
    fn emitter_stops_on_cancel() {
        let mut cb = |_: ScanEvent| {};
        let mut em = Emitter::with_batch_size(&mut cb, 1);
        let opts = ScanOptions::default();
        opts.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            em.push(FsEntry::default(), &opts),
            Err(BibFsError::Cancelled)
        ));
    }

    #[test]
    fn flush_policy_thresholds() {
        let mut p = FlushPolicy::new();
        assert!(!p.due(0));
        p.add(7);
        assert!(!p.due(7));
        p.add(1);
        assert!(p.due(8));
        p.flushed();
        p.add(2047);
        assert!(!p.due(2047));
        p.add(1);
        assert!(p.due(2048));
        // Scales with the total found.
        assert!(!p.due(100_000));
        let quick = FlushPolicy::with_thresholds(
            FlushThreshold {
                units: 1000,
                interval: Duration::ZERO,
            },
            SUBSEQUENT_FLUSH,
        );
        let mut q = quick;
        q.add(1);
        assert!(q.due(1));
    }

    #[test]
    fn sent_tracker_upgrades_and_never_downgrades() {
        let mut t = SentTracker::new();
        let orphan = PlaceSig::new("/$Orphans/a", None, 1);
        assert!(t.should_send(5, &orphan));
        t.record_sig(5, orphan);
        assert!(t.is_current(5, &orphan));
        // Same place, new content (extents arrived): re-send.
        let fuller = PlaceSig::new("/$Orphans/a", None, 2);
        assert!(t.should_send(5, &fuller));
        // Better place: re-send.
        let placed = PlaceSig::new("/d/a", Some(1), 2);
        assert!(t.should_send(5, &placed));
        t.record_sig(5, placed);
        // Back under the orphans: never.
        assert!(t.is_current(5, &PlaceSig::new("/$Orphans/a", None, 3)));
        assert!(is_orphan_path("/$Orphans"));
        assert!(is_orphan_path("/$Orphans/x"));
        assert!(!is_orphan_path("/$OrphansX"));
        let e = FsEntry {
            id: 9,
            path: "/x".into(),
            size: 3,
            fs_meta: serde_json::json!({"generation": 7}),
            ..FsEntry::default()
        };
        let mut e2 = e.clone();
        e2.fs_meta = serde_json::json!({"generation": 8});
        assert_ne!(PlaceSig::of_entry(&e), PlaceSig::of_entry(&e2));
        t.record(&e);
        assert!(t.contains(9));
        assert_eq!(t.len(), 2);
    }
}
