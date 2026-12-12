//! Bounded, cached random access for validators.
//!
//! A [`Src`] gives a detector relative access to the bytes of one candidate
//! file. Reads are bounded by the per-format maximum size and the end of the
//! device, served from the scanner's current read chunk when possible and
//! otherwise from a reusable read-ahead window, so structural walks issue few
//! system calls.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use memchr::memmem;

use crate::reader::{ReadAt, read_best_effort};

/// Size of the read-ahead window and of scanning views.
pub(crate) const WINDOW_SIZE: usize = 1024 * 1024;
/// Smallest window refill for sequential scans, so streaming reads still read ahead.
const MIN_REFILL: usize = 256 * 1024;
/// Smallest window refill for small random header/structure probes, avoiding
/// 256 KiB read amplification when a false positive jumps to a random offset.
const MIN_PROBE_REFILL: usize = 32 * 1024;
/// Threshold separating small random probes from large sequential scan views.
const PROBE_READ_THRESHOLD: usize = 16 * 1024;
/// A view served from the scan chunk must offer at least this many bytes (or
/// the full request); shorter chunk tails are re-served from the window so
/// scanning views do not become pathologically small.
const MIN_CACHE_VIEW: usize = 64 * 1024;

/// Reusable read-ahead buffer owned by the scanner.
pub(crate) struct Window {
    buf: Vec<u8>,
    base: u64,
    len: usize,
}

impl Window {
    pub(crate) fn new() -> Self {
        Window {
            buf: vec![0; WINDOW_SIZE],
            base: 0,
            len: 0,
        }
    }
}

/// Bounded view of a candidate file starting at `base`.
pub(crate) struct Src<'a> {
    reader: &'a dyn ReadAt,
    base: u64,
    dev_len: u64,
    limit: u64,
    cache: &'a [u8],
    cache_base: u64,
    win: &'a mut Window,
    stop: &'a AtomicBool,
    block_size: u64,
    search_budget: &'a AtomicU64,
    /// Search budget this candidate consumed so far (see [`Src::refund_search_budget`]).
    charged: Cell<u64>,
    io_gate: Option<&'a AtomicBool>,
}

/// Parameters for [`Src::new`] that do not change per candidate.
pub(crate) struct SrcEnv<'a> {
    pub reader: &'a dyn ReadAt,
    pub dev_len: u64,
    pub stop: &'a AtomicBool,
    pub block_size: u64,
    /// Bytes [`Src::find_budgeted`] may still scan in this carving run, shared by every
    /// candidate, so open-ended searches (custom-rule footers) stay linear in the scan
    /// size however many headers match.
    pub search_budget: &'a AtomicU64,
    /// Raised while a validator reads the device outside the scan chunk, so a
    /// background prefetch of the next chunk can hold off instead of making a
    /// spinning disk seek between the two.
    pub io_gate: Option<&'a AtomicBool>,
}

/// Initial [`SrcEnv::search_budget`] of a run over `scan_len` bytes.
///
/// The scanner also replenishes the bucket by half of each chunk scanned, keeping
/// total open-ended searching strictly linear in the scan size (`<= 1.5x` for large
/// scans) while preventing early false positives from starving valid files later on
/// the disk.
pub(crate) fn search_budget_for(scan_len: u64) -> u64 {
    scan_len.clamp(4 << 20, 32 << 20)
}

impl<'a> Src<'a> {
    pub(crate) fn new(
        env: &SrcEnv<'a>,
        base: u64,
        max_len: u64,
        cache: &'a [u8],
        cache_base: u64,
        win: &'a mut Window,
    ) -> Self {
        Src {
            reader: env.reader,
            base,
            dev_len: env.dev_len,
            limit: env.dev_len.saturating_sub(base).min(max_len),
            cache,
            cache_base,
            win,
            stop: env.stop,
            block_size: env.block_size.max(1),
            search_budget: env.search_budget,
            charged: Cell::new(0),
            io_gate: env.io_gate,
        }
    }

    /// Number of bytes readable from the candidate start: the smaller of the
    /// remaining device length and the format's maximum size.
    pub(crate) fn limit(&self) -> u64 {
        self.limit
    }

    /// Whether `rel` falls on a block boundary of the underlying device.
    pub(crate) fn is_block_aligned(&self, rel: u64) -> bool {
        self.base
            .checked_add(rel)
            .is_some_and(|abs| abs % self.block_size == 0)
    }

    /// Block size of the underlying device (at least 1).
    pub(crate) fn block_size(&self) -> u64 {
        self.block_size
    }

    /// First relative offset at or after `rel` that falls on a device block
    /// boundary.
    pub(crate) fn next_block_boundary(&self, rel: u64) -> u64 {
        let abs = self.base.saturating_add(rel);
        let rem = abs % self.block_size;
        if rem == 0 {
            rel
        } else {
            rel.saturating_add(self.block_size - rem)
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Returns up to `want` bytes starting at `rel`. The slice may be shorter
    /// than requested (never empty unless `rel` is at or beyond the limit or
    /// the device cannot be read there).
    pub(crate) fn view(&mut self, rel: u64, want: usize) -> &[u8] {
        if rel >= self.limit || want == 0 {
            return &[];
        }
        let n = (want as u64).min(self.limit - rel) as usize;
        let Some(abs) = self.base.checked_add(rel) else {
            return &[];
        };
        let cache_end = self.cache_base + self.cache.len() as u64;
        if abs >= self.cache_base && abs < cache_end {
            let s = (abs - self.cache_base) as usize;
            let avail = self.cache.len() - s;
            if avail >= n || avail >= MIN_CACHE_VIEW {
                return &self.cache[s..s + avail.min(n)];
            }
        }
        let win_end = self.win.base + self.win.len as u64;
        let win_avail = win_end.saturating_sub(abs);
        let hit = abs >= self.win.base
            && abs < win_end
            && (win_avail >= n as u64
                || win_avail >= MIN_CACHE_VIEW as u64
                || win_end >= self.dev_len);
        if !hit {
            self.refill(abs, n);
        }
        let s = (abs - self.win.base) as usize;
        if s >= self.win.len {
            return &[];
        }
        let e = (s + n).min(self.win.len);
        &self.win.buf[s..e]
    }

    fn refill(&mut self, abs: u64, want: usize) {
        // Align refill reads down to the device block boundary so raw devices (/dev/rdisk,
        // Windows PhysicalDrive) never take the unaligned bounce-buffer path.
        let align = self.block_size.clamp(1, 65_536);
        let base = abs - (abs % align);
        let lead = (abs - base) as usize;
        let need = lead.saturating_add(want);
        let min_refill = if want <= PROBE_READ_THRESHOLD {
            MIN_PROBE_REFILL
        } else {
            MIN_REFILL
        };
        let size = need.clamp(min_refill, WINDOW_SIZE);
        let size = ((size as u64).div_ceil(align) * align).min(WINDOW_SIZE as u64);
        let size = size.min(self.dev_len.saturating_sub(base)) as usize;
        if let Some(g) = self.io_gate {
            g.store(true, Ordering::Release);
        }
        let mut got = read_best_effort(self.reader, base, &mut self.win.buf[..size]);
        // A failed large read may hide readable data before a bad sector:
        // retry in small pieces up to the first failure.
        while got < size {
            let n = (size - got).min(4096);
            let g = read_best_effort(
                self.reader,
                base + got as u64,
                &mut self.win.buf[got..got + n],
            );
            got += g;
            if g < n {
                break;
            }
        }
        if let Some(g) = self.io_gate {
            g.store(false, Ordering::Release);
        }
        self.win.base = base;
        self.win.len = got;
    }

    /// Copies bytes at `rel` into `buf`; returns how many were available.
    pub(crate) fn read(&mut self, rel: u64, buf: &mut [u8]) -> usize {
        let mut done = 0;
        while done < buf.len() {
            let v = self.view(rel + done as u64, buf.len() - done);
            if v.is_empty() {
                break;
            }
            let k = v.len();
            buf[done..done + k].copy_from_slice(v);
            done += k;
        }
        done
    }

    /// Reads `len` bytes into a new vector, or `None` if not all are
    /// available.
    pub(crate) fn bytes(&mut self, rel: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; len];
        (self.read(rel, &mut v) == len).then_some(v)
    }

    pub(crate) fn array<const N: usize>(&mut self, rel: u64) -> Option<[u8; N]> {
        let mut a = [0u8; N];
        (self.read(rel, &mut a) == N).then_some(a)
    }

    pub(crate) fn u8(&mut self, rel: u64) -> Option<u8> {
        self.view(rel, 1).first().copied()
    }

    pub(crate) fn be16(&mut self, rel: u64) -> Option<u16> {
        self.array(rel).map(u16::from_be_bytes)
    }

    pub(crate) fn be32(&mut self, rel: u64) -> Option<u32> {
        self.array(rel).map(u32::from_be_bytes)
    }

    pub(crate) fn be64(&mut self, rel: u64) -> Option<u64> {
        self.array(rel).map(u64::from_be_bytes)
    }

    pub(crate) fn le16(&mut self, rel: u64) -> Option<u16> {
        self.array(rel).map(u16::from_le_bytes)
    }

    pub(crate) fn le32(&mut self, rel: u64) -> Option<u32> {
        self.array(rel).map(u32::from_le_bytes)
    }

    pub(crate) fn le64(&mut self, rel: u64) -> Option<u64> {
        self.array(rel).map(u64::from_le_bytes)
    }

    /// First occurrence of `needle` starting in `[from, to)` and fitting
    /// before `to` (and the limit).
    pub(crate) fn find(&mut self, from: u64, to: u64, needle: &[u8]) -> Option<u64> {
        if needle.is_empty() {
            return None;
        }
        let to = to.min(self.limit);
        let mut pos = from;
        while pos < to {
            if self.cancelled() {
                return None;
            }
            let want = (to - pos).min(WINDOW_SIZE as u64) as usize;
            let v = self.view(pos, want);
            if v.len() < needle.len() {
                return None;
            }
            if let Some(i) = memmem::find(v, needle) {
                return Some(pos + i as u64);
            }
            let len = v.len();
            if pos + len as u64 >= to {
                return None;
            }
            pos += (len - (needle.len() - 1)) as u64;
        }
        None
    }

    /// Reserves up to `want` bytes from the shared search budget, returning the
    /// number of bytes granted.
    pub(crate) fn take_budget(&self, want: u64) -> u64 {
        if want == 0 {
            return 0;
        }
        let mut left = self.search_budget.load(Ordering::Relaxed);
        loop {
            if left == 0 {
                return 0;
            }
            let take = left.min(want);
            match self.search_budget.compare_exchange_weak(
                left,
                left - take,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.charged.set(self.charged.get() + take);
                    return take;
                }
                Err(now) => left = now,
            }
        }
    }

    /// Returns unspent bytes previously reserved with [`Src::take_budget`].
    pub(crate) fn return_budget(&self, unused: u64) {
        if unused > 0 {
            self.charged.set(self.charged.get().saturating_sub(unused));
            self.search_budget.fetch_add(unused, Ordering::Relaxed);
        }
    }

    /// Returns everything this candidate drew from the search budget. The
    /// scanner calls it for a validated hit whose extent it then skips: the
    /// searched bytes lie inside that extent and are never searched again, so
    /// the scan stays linear while false positives alone drain the budget.
    pub(crate) fn refund_search_budget(&self) {
        let charged = self.charged.replace(0);
        if charged > 0 {
            self.search_budget.fetch_add(charged, Ordering::Relaxed);
        }
    }

    /// [`Src::find`] charged to the run's shared search budget: only as many bytes as
    /// the budget still allows are searched (`None` once it is spent), and the unused
    /// part is returned to it.
    pub(crate) fn find_budgeted(&mut self, from: u64, to: u64, needle: &[u8]) -> Option<u64> {
        let to = to.min(self.limit);
        let want = to.checked_sub(from).filter(|w| *w > 0)?;
        let granted = self.take_budget(want);
        if granted == 0 {
            return None;
        }
        let found = self.find(from, from + granted, needle);
        let used = found.map_or(granted, |at| {
            (at - from).saturating_add(needle.len() as u64).min(granted)
        });
        self.return_budget(granted - used);
        found
    }

    /// First occurrence of `byte` in `[from, to)`.
    pub(crate) fn find_byte(&mut self, from: u64, to: u64, byte: u8) -> Option<u64> {
        let to = to.min(self.limit);
        let mut pos = from;
        while pos < to {
            if self.cancelled() {
                return None;
            }
            let want = (to - pos).min(WINDOW_SIZE as u64) as usize;
            let v = self.view(pos, want);
            if v.is_empty() {
                return None;
            }
            if let Some(i) = memchr::memchr(byte, v) {
                return Some(pos + i as u64);
            }
            pos += v.len() as u64;
        }
        None
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Runs `f` with a source over `data` starting at `base`, using a cache
    /// of the first `cache_len` bytes to exercise both read paths.
    pub(crate) fn with_src<T>(
        data: &[u8],
        base: u64,
        max_len: u64,
        cache_len: usize,
        f: impl FnOnce(&mut Src<'_>) -> T,
    ) -> T {
        let stop = AtomicBool::new(false);
        let budget = AtomicU64::new(u64::MAX);
        let env = SrcEnv {
            reader: &data,
            dev_len: data.len() as u64,
            stop: &stop,
            block_size: 4096,
            search_budget: &budget,
            io_gate: None,
        };
        let mut win = Window::new();
        let cache = &data[..cache_len.min(data.len())];
        let mut src = Src::new(&env, base, max_len, cache, 0, &mut win);
        f(&mut src)
    }

    #[test]
    fn reads_cross_cache_and_window() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        with_src(&data, 10, u64::MAX, 100_000, |src| {
            assert_eq!(src.limit(), 999_990);
            let mut buf = vec![0u8; 300_000];
            assert_eq!(src.read(50_000, &mut buf), 300_000);
            for (i, b) in buf.iter().enumerate() {
                assert_eq!(*b, ((i + 50_010) % 251) as u8);
            }
            assert_eq!(src.u8(999_989), Some((999_999 % 251) as u8));
            assert_eq!(src.u8(999_990), None);
            let needle = [10u8, 11, 12, 13];
            let at = src.find(0, u64::MAX, &needle).unwrap();
            assert_eq!(data[(at + 10) as usize], 10);
            assert_eq!(src.find_byte(0, u64::MAX, 250), Some(240));
        });
    }

    #[test]
    fn budgeted_searches_share_one_budget() {
        let mut data = vec![0u8; 100_000];
        data[50_000..50_004].copy_from_slice(b"END!");
        let stop = AtomicBool::new(false);
        let run = |budget: &AtomicU64| {
            let env = SrcEnv {
                reader: &data,
                dev_len: data.len() as u64,
                stop: &stop,
                block_size: 4096,
                search_budget: budget,
                io_gate: None,
            };
            let mut win = Window::new();
            let mut src = Src::new(&env, 0, u64::MAX, &[], 0, &mut win);
            src.find_budgeted(0, 100_000, b"END!")
        };
        // Enough budget: found, and only the bytes up to the match are charged.
        let budget = AtomicU64::new(60_000);
        assert_eq!(run(&budget), Some(50_000));
        assert_eq!(budget.load(Ordering::Relaxed), 60_000 - 50_004);
        // Too little: the search stops early and the budget is spent.
        assert_eq!(run(&budget), None);
        assert_eq!(budget.load(Ordering::Relaxed), 0);
        assert_eq!(run(&budget), None);
    }

    #[test]
    fn validated_hits_refund_their_search() {
        let mut data = vec![0u8; 100_000];
        data[50_000..50_004].copy_from_slice(b"END!");
        let stop = AtomicBool::new(false);
        let budget = AtomicU64::new(80_000);
        let env = SrcEnv {
            reader: &data,
            dev_len: data.len() as u64,
            stop: &stop,
            block_size: 4096,
            search_budget: &budget,
            io_gate: None,
        };
        let mut win = Window::new();
        let mut src = Src::new(&env, 0, u64::MAX, &[], 0, &mut win);
        assert_eq!(src.find_budgeted(0, 100_000, b"END!"), Some(50_000));
        let granted = src.take_budget(1000);
        src.return_budget(granted - 10);
        assert_eq!(budget.load(Ordering::Relaxed), 80_000 - 50_004 - 10);
        src.refund_search_budget();
        assert_eq!(budget.load(Ordering::Relaxed), 80_000);
        // A second refund has nothing left to return.
        src.refund_search_budget();
        assert_eq!(budget.load(Ordering::Relaxed), 80_000);
    }

    #[test]
    fn limit_bounds_reads() {
        let data = vec![7u8; 1000];
        with_src(&data, 100, 50, 0, |src| {
            assert_eq!(src.limit(), 50);
            let mut buf = [0u8; 80];
            assert_eq!(src.read(0, &mut buf), 50);
            assert!(src.be32(48).is_none());
        });
    }
}
