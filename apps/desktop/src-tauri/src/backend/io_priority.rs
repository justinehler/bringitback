//! Per-drive cooperative I/O priority: interactive previews and recovery reads
//! preempt background scan sweeps of the same drive.

use super::*;

/// How long background readers of a drive keep yielding after its last interactive read
/// ended, so back-to-back preview steps (`get_preview` followed by WebKit's `bib-preview://`
/// media request) and recovery reads aren't interleaved with multi-megabyte scan reads
/// (which would make a spinning disk seek between them on every request).
pub(super) const INTERACTIVE_LINGER: Duration = Duration::from_millis(150);
/// Largest single underlying read a background scan issues before re-checking the
/// interactive priority gate and stop flag. 1 MiB keeps spinning-disk sequential
/// throughput near hardware line rate while letting previews preempt within ~6–10 ms.
pub(super) const PACED_SLICE_BYTES: usize = 1 << 20;
/// Longest a parked background reader sleeps before re-checking its stop flag.
pub(super) const GATE_POLL: Duration = Duration::from_millis(50);

/// The drive a source path reads from, for the priority gate: recovered-partition
/// slices share their parent's gate; virtual devices (decrypted containers, assembled
/// arrays) and ordinary devices / images each have their own.
pub(super) fn io_key(path: &Path) -> String {
    let mut s = path.to_string_lossy().into_owned();
    while let Some((_, _, parent)) = virtual_dev::parse_slice_path(&s) {
        s = parent.to_string();
    }
    s
}

/// Cooperative priority gates, one per drive, so interactive disk I/O (previews, hex
/// view, recovery) takes precedence over background scan sweeps of the *same* drive
/// instead of queuing behind multi-megabyte sequential reads on spinning drives or the
/// single-mutex elevated helper socket. Scans of other drives are never held up.
#[derive(Default)]
pub(super) struct IoPriority {
    pub(super) gates: Mutex<HashMap<String, Arc<DeviceGate>>>,
}

impl IoPriority {
    /// The gate of the drive `source` reads from.
    pub(super) fn gate(&self, source: &Path) -> Arc<DeviceGate> {
        Arc::clone(lock(&self.gates).entry(io_key(source)).or_default())
    }

    /// Marks a high-priority interactive read (full preview, hex view, recovery) of
    /// `source`'s drive until the guard drops. Hold it only around the reads themselves,
    /// never across pure CPU decoding or whole jobs.
    pub(super) fn enter(&self, source: &Path) -> InteractiveGuard {
        self.gate(source).enter()
    }

    /// Marks a low-priority thumbnail read of `source`'s drive. Waits briefly while a
    /// high-priority interactive read is active so grid thumbnails don't steal the drive
    /// head from a photo the user explicitly clicked, while background scans still yield.
    pub(super) fn enter_thumb(&self, source: &Path) -> InteractiveGuard {
        self.gate(source).enter_thumb()
    }

    /// Dispatches to [`Self::enter_thumb`] or [`Self::enter`] according to `thumb`.
    pub(super) fn enter_for(&self, source: &Path, thumb: bool) -> InteractiveGuard {
        if thumb {
            self.enter_thumb(source)
        } else {
            self.enter(source)
        }
    }

    /// Wakes every parked background reader so it re-checks its stop flag at once
    /// (after a cancel, pause or shutdown).
    pub(super) fn wake_all(&self) {
        let gates: Vec<Arc<DeviceGate>> = lock(&self.gates).values().cloned().collect();
        for g in gates {
            let _st = lock(&g.last_exit);
            g.cv.notify_all();
        }
    }
}

#[derive(Default)]
pub(super) struct DeviceGate {
    /// Total interactive readers (high-priority + thumbnails) currently reading the drive.
    pub(super) interactive: AtomicUsize,
    /// High-priority interactive readers (`get_preview`, `/file/...`, `read_hex`, recovery).
    pub(super) high_interactive: AtomicUsize,
    /// Fast-path hint: `true` while an interactive read is active or within its linger
    /// window so idle background scans never acquire `last_exit`.
    pub(super) linger_active: AtomicBool,
    /// When the last interactive read of this drive ended (guarded by `cv`).
    pub(super) last_exit: Mutex<Option<Instant>>,
    pub(super) cv: Condvar,
}

impl DeviceGate {
    pub(super) fn enter(self: &Arc<Self>) -> InteractiveGuard {
        self.linger_active.store(true, Ordering::Release);
        self.high_interactive.fetch_add(1, Ordering::AcqRel);
        self.interactive.fetch_add(1, Ordering::AcqRel);
        InteractiveGuard {
            gate: Arc::clone(self),
            high: true,
        }
    }

    pub(super) fn enter_thumb(self: &Arc<Self>) -> InteractiveGuard {
        if self.high_interactive.load(Ordering::Acquire) > 0 {
            let mut last = lock(&self.last_exit);
            while self.high_interactive.load(Ordering::Acquire) > 0 {
                last = self
                    .cv
                    .wait_timeout(last, GATE_POLL)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
        }
        self.linger_active.store(true, Ordering::Release);
        self.interactive.fetch_add(1, Ordering::AcqRel);
        InteractiveGuard {
            gate: Arc::clone(self),
            high: false,
        }
    }

    /// Parks a background reader while an interactive read of the drive is in flight
    /// (or ended less than [`INTERACTIVE_LINGER`] ago). Returns at once when `stop` is
    /// set, so Cancel and Pause always respond immediately.
    pub(super) fn wait_if_interactive(&self, stop: &AtomicBool) {
        if self.interactive.load(Ordering::Acquire) == 0
            && !self.linger_active.load(Ordering::Acquire)
        {
            return;
        }
        let mut last = lock(&self.last_exit);
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let wait = if self.interactive.load(Ordering::Acquire) > 0 {
                GATE_POLL
            } else {
                match *last {
                    Some(t) if t.elapsed() < INTERACTIVE_LINGER => {
                        INTERACTIVE_LINGER.saturating_sub(t.elapsed())
                    }
                    _ => {
                        if self.interactive.load(Ordering::Acquire) == 0 {
                            self.linger_active.store(false, Ordering::Release);
                        }
                        return;
                    }
                }
            };
            last = self
                .cv
                .wait_timeout(last, wait.min(GATE_POLL))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

pub(super) struct InteractiveGuard {
    pub(super) gate: Arc<DeviceGate>,
    pub(super) high: bool,
}

impl Drop for InteractiveGuard {
    fn drop(&mut self) {
        let high_dropped_to_zero =
            self.high && self.gate.high_interactive.fetch_sub(1, Ordering::AcqRel) == 1;
        let all_dropped_to_zero = self.gate.interactive.fetch_sub(1, Ordering::AcqRel) == 1;
        if all_dropped_to_zero || high_dropped_to_zero {
            let mut last = lock(&self.gate.last_exit);
            if all_dropped_to_zero {
                self.gate.linger_active.store(true, Ordering::Release);
                *last = Some(Instant::now());
            }
            self.gate.cv.notify_all();
        }
    }
}

/// Wraps a background scan's block device so it yields cleanly between read slices
/// whenever an interactive preview or recovery operation is reading the same drive.
pub(super) struct PacedBlockDevice {
    pub(super) inner: Arc<dyn BlockDevice>,
    pub(super) gate: Arc<DeviceGate>,
    pub(super) stop: Arc<AtomicBool>,
}

impl PacedBlockDevice {
    pub(super) fn new(
        inner: Arc<dyn BlockDevice>,
        gate: Arc<DeviceGate>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Self { inner, gate, stop }
    }
}

impl BlockDevice for PacedBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.len() <= PACED_SLICE_BYTES {
            self.gate.wait_if_interactive(&self.stop);
            return self.inner.read_at(offset, buf);
        }
        let mut done = 0usize;
        while done < buf.len() {
            if done > 0 && self.stop.load(Ordering::Relaxed) {
                break;
            }
            self.gate.wait_if_interactive(&self.stop);
            if done > 0 && self.stop.load(Ordering::Relaxed) {
                break;
            }
            let end = (done + PACED_SLICE_BYTES).min(buf.len());
            let Some(slice) = buf.get_mut(done..end) else {
                break;
            };
            let n = self
                .inner
                .read_at(offset.saturating_add(done as u64), slice)?;
            if n == 0 {
                break;
            }
            done += n;
            if n < slice.len() {
                break;
            }
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn optical_layout(&self) -> Option<&bib_io::OpticalLayout> {
        self.inner.optical_layout()
    }

    fn read_raw_optical_sector(
        &self,
        lba: u64,
        buf: &mut [u8; 2352],
    ) -> Option<std::io::Result<()>> {
        self.gate.wait_if_interactive(&self.stop);
        self.inner.read_raw_optical_sector(lba, buf)
    }
}

/// Wraps an interactive job's block device (recovery) so it claims its drive's
/// priority gate for each read only, instead of for the whole job: background scans of
/// the same drive pause while it reads, and resume as soon as it stops reading.
pub(super) struct InteractiveBlockDevice {
    pub(super) inner: Arc<dyn BlockDevice>,
    pub(super) gate: Arc<DeviceGate>,
}

impl BlockDevice for InteractiveBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let _io = self.gate.enter();
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn optical_layout(&self) -> Option<&bib_io::OpticalLayout> {
        self.inner.optical_layout()
    }

    fn read_raw_optical_sector(
        &self,
        lba: u64,
        buf: &mut [u8; 2352],
    ) -> Option<std::io::Result<()>> {
        let _io = self.gate.enter();
        self.inner.read_raw_optical_sector(lba, buf)
    }
}
