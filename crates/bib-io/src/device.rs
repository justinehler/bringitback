//! Read-only block device abstractions.
//!
//! Every BringItBack driver reads through [`BlockDevice`]. Implementations never write
//! to the underlying storage. Errors are plain [`std::io::Error`]s so that every crate can
//! convert them with `?`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::{invalid_input, Result};

/// A random-access, read-only source of bytes (disk image, raw device, partition, ...).
pub trait BlockDevice: Send + Sync {
    /// Reads up to `buf.len()` bytes starting at byte `offset`. Returns the number of
    /// bytes read, which is less than `buf.len()` only at the end of the device.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;

    /// Total size of the device in bytes.
    fn len(&self) -> u64;

    /// Preferred I/O granularity (logical sector size) in bytes.
    fn block_size(&self) -> u32 {
        512
    }

    /// Returns `true` if the device has no readable bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads exactly `buf.len()` bytes or fails with an `UnexpectedEof` I/O error.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(done as u64)
                .ok_or_else(|| invalid_input("read offset overflows"))?;
            let rest = buf.get_mut(done..).unwrap_or_default();
            let n = self.read_at(pos, rest)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "short read: wanted {} bytes at offset {offset}, device length {}",
                        buf.len(),
                        self.len()
                    ),
                ));
            }
            done = done.saturating_add(n);
        }
        Ok(())
    }

    /// Optical disc session/track table, if this device is an optical disc or raw optical image.
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        None
    }

    /// Reads one raw 2352-byte optical sector at disc-absolute `lba`, if the underlying
    /// device provides raw optical sectors (e.g. `.bin`/`.cue`, `.ccd`/`.img`, `.nrg`).
    fn read_raw_optical_sector(&self, _lba: u64, _buf: &mut [u8; 2352]) -> Option<Result<()>> {
        None
    }
}

impl std::fmt::Debug for dyn BlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BlockDevice(len={})", self.len())
    }
}

impl<T: BlockDevice + ?Sized> BlockDevice for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        (**self).read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        (**self).optical_layout()
    }
    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        (**self).read_raw_optical_sector(lba, buf)
    }
}

impl<T: BlockDevice + ?Sized> BlockDevice for Box<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        (**self).read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        (**self).optical_layout()
    }
    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        (**self).read_raw_optical_sector(lba, buf)
    }
}

impl<T: BlockDevice + ?Sized> BlockDevice for Arc<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        (**self).read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn block_size(&self) -> u32 {
        (**self).block_size()
    }
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        (**self).optical_layout()
    }
    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        (**self).read_raw_optical_sector(lba, buf)
    }
}

/// Copies from an in-memory byte slice as if it were a device.
fn read_from_slice(data: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    let Ok(start) = usize::try_from(offset) else {
        return 0;
    };
    let Some(src) = data.get(start..) else {
        return 0;
    };
    let n = src.len().min(buf.len());
    if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
        d.copy_from_slice(s);
    }
    n
}

/// A device backed by a byte buffer held in memory.
#[derive(Debug, Clone)]
pub struct MemoryBlockDevice {
    data: Arc<[u8]>,
    block_size: u32,
}

impl MemoryBlockDevice {
    /// Wraps `data` with a 512-byte logical sector size.
    pub fn new(data: impl Into<Arc<[u8]>>) -> Self {
        Self::with_block_size(data, 512)
    }

    /// Wraps `data` with a specific logical sector size.
    pub fn with_block_size(data: impl Into<Arc<[u8]>>, block_size: u32) -> Self {
        Self {
            data: data.into(),
            block_size: block_size.max(1),
        }
    }

    /// The underlying bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

impl BlockDevice for MemoryBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        Ok(read_from_slice(&self.data, offset, buf))
    }
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn block_size(&self) -> u32 {
        self.block_size
    }
}

/// A strictly read-only device backed by a file (disk image or raw device node).
///
/// The file is opened without write access. When `alignment` is greater than one, every
/// read is widened to whole aligned sectors (required by raw character devices such as
/// `/dev/rdiskN` on macOS) and the requested bytes are copied out of a bounce buffer.
#[derive(Debug)]
pub struct FileBlockDevice {
    file: PositionalFile,
    len: u64,
    alignment: u32,
}

impl FileBlockDevice {
    /// Opens `path` read-only, with no alignment requirement.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_alignment(path, 1)
    }

    /// Opens `path` read-only, issuing only reads aligned to `alignment` bytes.
    pub fn open_with_alignment(path: impl AsRef<Path>, alignment: u32) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(false)
            .open(path.as_ref())?;
        let mut len = file.metadata()?.len();
        if len == 0 {
            // Block/character devices report zero length in metadata; ask the OS instead.
            use std::io::{Seek, SeekFrom};
            let mut f = &file;
            len = f.seek(SeekFrom::End(0)).unwrap_or(0);
            let _ = f.seek(SeekFrom::Start(0));
        }
        Ok(Self {
            file: PositionalFile::new(file),
            len,
            alignment: alignment.max(1),
        })
    }

    /// Overrides the device length (useful for raw devices whose size the OS cannot report).
    pub fn with_len(mut self, len: u64) -> Self {
        self.len = len;
        self
    }
}

impl BlockDevice for FileBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset);
        let want = usize::try_from(want).unwrap_or(buf.len());
        let Some(buf) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let align = u64::from(self.alignment);
        if align <= 1 || (offset.is_multiple_of(align) && (want as u64).is_multiple_of(align)) {
            return read_full(&self.file, offset, buf);
        }
        read_unaligned(&self.file, offset, buf, align)
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.alignment.max(512)
    }
}

/// Largest bounce buffer kept on the stack for unaligned reads of raw devices.
const STACK_BOUNCE: usize = 16 << 10;

/// Serves an unaligned read of `buf.len()` bytes at `offset` from a file that only
/// accepts `align`-aligned reads. Small spans go through one stack bounce buffer; larger
/// ones read the aligned middle straight into `buf` and bounce only the partial first and
/// last blocks, so no per-read heap allocation is made for alignments up to 16 KiB.
fn read_unaligned(file: &PositionalFile, offset: u64, buf: &mut [u8], align: u64) -> Result<usize> {
    let want = buf.len();
    let start = offset - offset % align;
    let end = offset
        .checked_add(want as u64)
        .and_then(|e| e.checked_add(align - 1))
        .map(|e| e - e % align)
        .ok_or_else(|| invalid_input("read range overflows"))?;
    let span = usize::try_from(end - start).map_err(|_| invalid_input("read too large"))?;
    let skip = usize::try_from(offset - start).map_err(|_| invalid_input("read too large"))?;
    let mut stack = [0u8; STACK_BOUNCE];
    if span <= STACK_BOUNCE {
        let bounce = stack.get_mut(..span).unwrap_or_default();
        let got = read_full(file, start, bounce)?;
        let avail = got.saturating_sub(skip).min(want);
        if let (Some(d), Some(s)) = (buf.get_mut(..avail), bounce.get(skip..skip + avail)) {
            d.copy_from_slice(s);
        }
        return Ok(avail);
    }
    let block = usize::try_from(align).map_err(|_| invalid_input("alignment too large"))?;
    let mut heap = Vec::new();
    let bounce: &mut [u8] = if block <= STACK_BOUNCE {
        stack.get_mut(..block).unwrap_or_default()
    } else {
        heap.resize(block, 0);
        &mut heap
    };
    let mut done = 0usize;
    while done < want {
        let pos = offset + done as u64;
        let within = (pos % align) as usize;
        let left = want - done;
        if within == 0 && left >= block {
            // Aligned middle: read directly into the caller's buffer.
            let n = left - left % block;
            let dst = buf.get_mut(done..done + n).unwrap_or_default();
            let got = read_full(file, pos, dst)?;
            done += got;
            if got < n {
                break;
            }
            continue;
        }
        let got = read_full(file, pos - within as u64, bounce)?;
        let take = got.saturating_sub(within).min(left).min(block - within);
        if let (Some(d), Some(s)) = (
            buf.get_mut(done..done + take),
            bounce.get(within..within + take),
        ) {
            d.copy_from_slice(s);
        }
        done += take;
        if take < (block - within).min(left) {
            break;
        }
    }
    Ok(done)
}

fn read_full(file: &PositionalFile, offset: u64, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let rest = buf.get_mut(done..).unwrap_or_default();
        match file.read_at(offset + done as u64, rest) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Positional (pread-style) reads without a shared cursor.
#[derive(Debug)]
struct PositionalFile {
    #[cfg(any(unix, windows))]
    file: File,
    #[cfg(not(any(unix, windows)))]
    file: Mutex<File>,
}

impl PositionalFile {
    fn new(file: File) -> Self {
        #[cfg(any(unix, windows))]
        {
            Self { file }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self {
                file: Mutex::new(file),
            }
        }
    }

    #[cfg(unix)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(&self.file, buf, offset)
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(&self.file, buf, offset)
    }

    #[cfg(not(any(unix, windows)))]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = self
            .file
            .lock()
            .map_err(|_| std::io::Error::other("file lock poisoned"))?;
        f.seek(SeekFrom::Start(offset))?;
        f.read(buf)
    }
}

/// A window `[offset, offset + len)` of another device, e.g. one partition.
#[derive(Debug, Clone)]
pub struct SliceBlockDevice<D> {
    inner: D,
    offset: u64,
    len: u64,
}

impl<D: BlockDevice> SliceBlockDevice<D> {
    /// Creates a slice; the window is clamped to the end of `inner`.
    pub fn new(inner: D, offset: u64, len: u64) -> Self {
        let total = inner.len();
        let offset = offset.min(total);
        let len = len.min(total - offset);
        Self { inner, offset, len }
    }

    /// Byte offset of this slice within the inner device.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The wrapped device.
    pub fn inner(&self) -> &D {
        &self.inner
    }
}

impl<D: BlockDevice> BlockDevice for SliceBlockDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.len - offset) as usize;
        let Some(buf) = buf.get_mut(..n) else {
            return Ok(0);
        };
        self.inner.read_at(self.offset + offset, buf)
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        if self.offset == 0 && self.len == self.inner.len() {
            self.inner.optical_layout()
        } else {
            None
        }
    }
    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        if self.offset == 0 && self.len == self.inner.len() {
            self.inner.read_raw_optical_sector(lba, buf)
        } else {
            None
        }
    }
}

/// Returns `true` when an I/O error indicates the device disappeared or its transport
/// died (unplugged USB drive, exited privileged helper, revoked access), rather than a
/// localized unreadable region.
///
/// `NotFound` and `UnexpectedEof` are *not* fatal: assembled devices report a missing
/// RAID / LVM member or an unmapped extent as `NotFound`, and a truncated image file
/// or member area as a short read (`UnexpectedEof`). Those are holes to zero-fill and
/// record, not reasons to abort a scan or an imaging run. A helper whose process
/// exits answers `BrokenPipe` from then on, which stays fatal.
pub fn is_fatal_device_error(e: &std::io::Error) -> bool {
    if matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(6 | 9 | 19)) {
        // ENXIO (6), EBADF (9), ENODEV (19)
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(21 | 433 | 1167)) {
        // ERROR_NOT_READY (21), ERROR_NO_SUCH_DEVICE (433), ERROR_DEVICE_NOT_CONNECTED (1167)
        return true;
    }
    false
}

/// Cap on stored bad-sector interval entries so a completely failing drive cannot OOM.
const MAX_BAD_RANGES: usize = 65_536;
/// After this many consecutive failed sectors within one read, the reader stops
/// retrying sector by sector and starts skipping ahead (see [`TolerantBlockDevice`]).
const MAX_CONSECUTIVE_BAD_SECTORS: usize = 64;
/// First skip-ahead window inside a dead region (rounded up to whole sectors).
const MIN_SKIP_BYTES: u64 = 16 << 10;
/// Largest skip-ahead window: the window doubles after every failed probe up to this.
const MAX_SKIP_BYTES: u64 = 1 << 20;
/// The slow path handles a failing read in windows of this many bytes.
const SLOW_PATH_WINDOW: u64 = 1 << 20;

/// Sorted, non-overlapping, coalesced half-open byte ranges `[start, end)`, capped at
/// [`MAX_BAD_RANGES`] entries.
#[derive(Debug, Default)]
struct RangeSet(Vec<(u64, u64)>);

impl RangeSet {
    fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let ranges = &mut self.0;
        let idx = ranges.partition_point(|&(s, _)| s < start);
        let mut merge_start = start;
        let mut merge_end = end;
        let mut first = idx;
        if first > 0 {
            if let Some(&(ps, pe)) = ranges.get(first - 1) {
                if pe >= merge_start {
                    merge_start = ps;
                    merge_end = merge_end.max(pe);
                    first -= 1;
                }
            }
        }
        let mut last = idx;
        while let Some(&(ns, ne)) = ranges.get(last) {
            if ns <= merge_end {
                merge_end = merge_end.max(ne);
                last += 1;
            } else {
                break;
            }
        }
        if first == last && ranges.len() >= MAX_BAD_RANGES {
            return;
        }
        ranges.splice(first..last, [(merge_start, merge_end)]);
    }

    /// Removes `[start, end)`, splitting ranges that straddle it.
    fn remove(&mut self, start: u64, end: u64) {
        if start >= end || self.0.is_empty() {
            return;
        }
        let ranges = &mut self.0;
        let first = ranges.partition_point(|&(_, e)| e <= start);
        let mut last = first;
        while ranges.get(last).is_some_and(|&(s, _)| s < end) {
            last += 1;
        }
        if first == last {
            return;
        }
        let mut keep = Vec::with_capacity(2);
        if let Some(&(s, _)) = ranges.get(first) {
            if s < start {
                keep.push((s, start));
            }
        }
        if let Some(&(_, e)) = last.checked_sub(1).and_then(|l| ranges.get(l)) {
            if e > end {
                keep.push((end, e));
            }
        }
        ranges.splice(first..last, keep);
    }

    fn next_overlap(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let idx = self.0.partition_point(|&(_, e)| e <= start);
        self.0.get(idx).copied().filter(|&(s, _)| s < end)
    }

    fn total(&self) -> u64 {
        self.0
            .iter()
            .map(|&(s, e)| e - s)
            .fold(0u64, u64::saturating_add)
    }
}

/// Per-read state of the slow path: how many sectors failed in a row and how far the
/// next skip-ahead jumps.
#[derive(Debug)]
struct BadRun {
    consecutive: usize,
    /// Size of the next skip window.
    skip: u64,
    /// Bytes of the current skip window still to zero-fill before the next probe.
    skip_left: u64,
    min_skip: u64,
}

impl BadRun {
    fn new(sector: u64) -> Self {
        let min_skip = MIN_SKIP_BYTES
            .div_ceil(sector)
            .max(1)
            .saturating_mul(sector);
        Self {
            consecutive: 0,
            skip: min_skip,
            skip_left: 0,
            min_skip,
        }
    }

    fn success(&mut self) {
        self.consecutive = 0;
        self.skip = self.min_skip;
        self.skip_left = 0;
    }

    /// Records one more failed sector; entering a dead region arms the first skip.
    fn failed(&mut self) {
        self.consecutive = self.consecutive.saturating_add(1);
        if self.consecutive == MAX_CONSECUTIVE_BAD_SECTORS {
            self.skip_left = self.skip;
        }
    }
}

/// Wraps a failing device and keeps going: unreadable sectors are zero-filled and
/// recorded as coalesced byte ranges instead of aborting the whole read.
///
/// A failing read is binary-subdivided down to single sectors, so every readable sector
/// is still returned. Inside a long dead region (more than 64 consecutive failed
/// sectors in one read) the reader skips ahead like `ddrescue`: it zero-fills a small
/// window (16 KiB, doubling up to 1 MiB while probes keep failing), probes the next
/// sector, and resumes normal reading as soon as a probe succeeds. Skipped bytes were
/// never attempted, so they are **not** recorded as bad: they are reported separately
/// by [`skipped_ranges`](Self::skipped_ranges) and read again by later reads.
///
/// Fatal transport / device-unplugged errors (`ENXIO`, `ENODEV`, `BrokenPipe`, etc.)
/// propagate immediately so scans fail cleanly instead of zero-filling terabytes.
#[derive(Debug)]
pub struct TolerantBlockDevice<D> {
    inner: D,
    sector_size: u32,
    /// Sectors that were read and failed.
    bad: Mutex<RangeSet>,
    /// Bytes zero-filled by skip-ahead without being attempted.
    skipped: Mutex<RangeSet>,
    any_skipped: AtomicBool,
}

impl<D: BlockDevice> TolerantBlockDevice<D> {
    /// Wraps `inner`, using its reported block size as the retry granularity.
    pub fn new(inner: D) -> Self {
        let sector = inner.block_size().max(1);
        Self::with_sector_size(inner, sector)
    }

    /// Wraps `inner` with an explicit retry granularity.
    pub fn with_sector_size(inner: D, sector_size: u32) -> Self {
        Self {
            inner,
            sector_size: sector_size.max(1),
            bad: Mutex::new(RangeSet::default()),
            skipped: Mutex::new(RangeSet::default()),
            any_skipped: AtomicBool::new(false),
        }
    }

    /// Byte offsets of bad sectors recorded so far (capped to avoid huge allocations
    /// if millions of sectors failed).
    pub fn bad_sectors(&self) -> Vec<u64> {
        let sector = u64::from(self.sector_size);
        let Ok(ranges) = self.bad.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &(start, end) in ranges.0.iter() {
            let mut pos = start;
            while pos < end && out.len() < 100_000 {
                out.push(pos);
                pos = pos.saturating_add(sector);
            }
            if out.len() >= 100_000 {
                break;
            }
        }
        out
    }

    /// Number of bad sectors recorded so far.
    pub fn bad_sector_count(&self) -> usize {
        let sector = u64::from(self.sector_size);
        self.bad
            .lock()
            .map(|ranges| {
                ranges
                    .0
                    .iter()
                    .map(|&(s, e)| usize::try_from((e - s) / sector).unwrap_or(usize::MAX))
                    .fold(0usize, usize::saturating_add)
            })
            .unwrap_or(0)
    }

    /// Coalesced `[start, end)` byte ranges of sectors that were read and failed.
    pub fn bad_ranges(&self) -> Vec<(u64, u64)> {
        self.bad.lock().map(|r| r.0.clone()).unwrap_or_default()
    }

    /// Coalesced `[start, end)` byte ranges that skip-ahead zero-filled **without
    /// reading** them (inside a dead region). They are retried by later reads and drop
    /// out of this list once read successfully.
    pub fn skipped_ranges(&self) -> Vec<(u64, u64)> {
        self.skipped.lock().map(|r| r.0.clone()).unwrap_or_default()
    }

    /// Total bytes currently in [`skipped_ranges`](Self::skipped_ranges).
    pub fn skipped_bytes(&self) -> u64 {
        self.skipped.lock().map(|r| r.total()).unwrap_or(0)
    }

    /// Size of the retry granularity in bytes.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// The wrapped device.
    pub fn inner(&self) -> &D {
        &self.inner
    }

    fn next_known_bad_overlap(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        self.bad.lock().ok()?.next_overlap(start, end)
    }

    fn range_has_known_bad(&self, start: u64, end: u64) -> bool {
        self.next_known_bad_overlap(start, end).is_some()
    }

    fn mark_bad_range(&self, start: u64, end: u64) {
        if let Ok(mut ranges) = self.bad.lock() {
            ranges.insert(start, end);
        }
        self.clear_skipped(start, end);
    }

    fn mark_skipped(&self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        if let Ok(mut ranges) = self.skipped.lock() {
            ranges.insert(start, end);
            self.any_skipped.store(true, Ordering::Relaxed);
        }
    }

    /// Forgets skipped bytes in `[start, end)` (they were read, or found bad).
    fn clear_skipped(&self, start: u64, end: u64) {
        if !self.any_skipped.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(mut ranges) = self.skipped.lock() {
            ranges.remove(start, end);
            if ranges.0.is_empty() {
                self.any_skipped.store(false, Ordering::Relaxed);
            }
        }
    }

    /// Reads a span with no known-bad sectors in windows of at most
    /// [`SLOW_PATH_WINDOW`] bytes, which bounds the recursion of
    /// [`read_subdivide`](Self::read_subdivide) and [`skip_ahead`](Self::skip_ahead)
    /// however large the request is.
    fn read_span(
        &self,
        pos: u64,
        dst: &mut [u8],
        sector: u64,
        already_failed: bool,
        run: &mut BadRun,
    ) -> Result<()> {
        let window = SLOW_PATH_WINDOW
            .div_ceil(sector)
            .max(1)
            .saturating_mul(sector);
        if dst.len() as u64 <= window {
            return self.read_subdivide(pos, dst, sector, already_failed, run);
        }
        let end = pos + dst.len() as u64;
        let mut p = pos;
        while p < end {
            let w_end = (p - p % window).saturating_add(window).min(end);
            if let Some(d) = dst.get_mut((p - pos) as usize..(w_end - pos) as usize) {
                self.read_subdivide(p, d, sector, false, run)?;
            }
            p = w_end;
        }
        Ok(())
    }

    fn read_subdivide(
        &self,
        pos: u64,
        dst: &mut [u8],
        sector: u64,
        already_failed: bool,
        run: &mut BadRun,
    ) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        let end = pos + dst.len() as u64;
        let sector_start = pos - pos % sector;
        if run.consecutive >= MAX_CONSECUTIVE_BAD_SECTORS {
            return self.skip_ahead(pos, dst, sector, run);
        }
        if !already_failed {
            match self.inner.read_exact_at(pos, dst) {
                Ok(()) => {
                    run.success();
                    self.clear_skipped(pos, end);
                    return Ok(());
                }
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => {}
            }
        }
        let first_boundary = sector_start.saturating_add(sector);
        if first_boundary >= end {
            // Isolated single bad sector.
            dst.fill(0);
            self.mark_bad_range(sector_start, first_boundary);
            run.failed();
            return Ok(());
        }
        let mid_raw = pos + (dst.len() as u64) / 2;
        let mut split = mid_raw - mid_raw % sector;
        if split <= pos {
            split = first_boundary;
        }
        let left_len = (split - pos) as usize;
        let (left, right) = dst.split_at_mut(left_len);
        self.read_subdivide(pos, left, sector, false, run)?;
        self.read_subdivide(split, right, sector, false, run)?;
        Ok(())
    }

    /// Inside a dead region: zero-fill what is left of the current skip window
    /// (recorded as skipped, not bad), then probe one sector. A good probe resumes
    /// normal reading; a bad one doubles the window (up to [`MAX_SKIP_BYTES`]). The
    /// window carries over between calls, so it spans subdivision boundaries.
    fn skip_ahead(&self, pos: u64, dst: &mut [u8], sector: u64, run: &mut BadRun) -> Result<()> {
        let end = pos + dst.len() as u64;
        let mut cur = pos;
        while cur < end {
            if run.skip_left > 0 {
                let skip_end = cur
                    .saturating_add(run.skip_left)
                    .div_ceil(sector)
                    .saturating_mul(sector)
                    .clamp(cur, end);
                if let Some(d) = dst.get_mut((cur - pos) as usize..(skip_end - pos) as usize) {
                    d.fill(0);
                }
                self.mark_skipped(
                    cur - cur % sector,
                    skip_end.div_ceil(sector).saturating_mul(sector),
                );
                // Rounding up to a sector boundary can only finish the window early.
                run.skip_left = run.skip_left.saturating_sub(skip_end - cur);
                cur = skip_end;
                continue;
            }
            // Probe the next sector.
            let probe_sector = cur - cur % sector;
            let probe_end = probe_sector.saturating_add(sector).min(end);
            let Some(pdst) = dst.get_mut((cur - pos) as usize..(probe_end - pos) as usize) else {
                break;
            };
            match self.inner.read_exact_at(cur, pdst) {
                Ok(()) => {
                    run.success();
                    self.clear_skipped(cur, probe_end);
                    let rest = dst
                        .get_mut((probe_end - pos) as usize..)
                        .unwrap_or_default();
                    return self.read_subdivide(probe_end, rest, sector, false, run);
                }
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => {
                    pdst.fill(0);
                    self.mark_bad_range(probe_sector, probe_sector.saturating_add(sector));
                    run.consecutive = run.consecutive.saturating_add(1);
                    run.skip = run
                        .skip
                        .saturating_mul(2)
                        .min(MAX_SKIP_BYTES.max(run.min_skip));
                    run.skip_left = run.skip;
                    cur = probe_end;
                }
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for TolerantBlockDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let total = self.inner.len();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(total - offset) as usize;
        let Some(buf) = buf.get_mut(..n) else {
            return Ok(0);
        };
        let sector = u64::from(self.sector_size);
        let first_sector = offset - offset % sector;
        let end = offset + n as u64;
        let has_known_bad = self.range_has_known_bad(first_sector, end);
        let mut top_failed = false;
        if !has_known_bad {
            match self.inner.read_at(offset, buf) {
                Ok(got) if got == n => {
                    self.clear_skipped(offset, end);
                    return Ok(n);
                }
                Ok(_) => {}
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => top_failed = true,
            }
        }
        // Slow path: skip already-known bad ranges and binary-subdivide failing spans
        // down to individual sectors, zero-filling localized media failures while
        // propagating fatal disconnect errors immediately.
        let mut pos = offset;
        let mut run = BadRun::new(sector);
        while pos < end {
            let dst_off = (pos - offset) as usize;
            if let Some((bad_start, bad_end)) = self.next_known_bad_overlap(pos, end) {
                if bad_start > pos {
                    let span_end = bad_start.min(end);
                    let span_len = (span_end - pos) as usize;
                    if let Some(dst) = buf.get_mut(dst_off..dst_off + span_len) {
                        self.read_span(pos, dst, sector, false, &mut run)?;
                    }
                    pos = span_end;
                    continue;
                }
                let zero_end = bad_end.min(end);
                let zero_len = (zero_end - pos) as usize;
                if let Some(dst) = buf.get_mut(dst_off..dst_off + zero_len) {
                    dst.fill(0);
                }
                pos = zero_end;
                continue;
            }
            let span_len = (end - pos) as usize;
            let already_failed = top_failed && pos == offset && span_len == n;
            if let Some(dst) = buf.get_mut(dst_off..dst_off + span_len) {
                self.read_span(pos, dst, sector, already_failed, &mut run)?;
            }
            pos = end;
        }
        Ok(n)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        self.inner.optical_layout()
    }
    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        match self.inner.read_raw_optical_sector(lba, buf)? {
            Ok(()) => Some(Ok(())),
            Err(e) if is_fatal_device_error(&e) => Some(Err(e)),
            Err(_) => {
                buf.fill(0);
                let start = lba.saturating_mul(2048);
                let span = u64::from(self.sector_size).max(2048);
                self.mark_bad_range(start, start.saturating_add(span));
                Some(Ok(()))
            }
        }
    }
}

/// Default memory budget of [`CachedBlockDevice`] (32 MiB).
pub const DEFAULT_CACHE_BYTES: usize = 32 << 20;
/// Aligned page size cached by [`CachedBlockDevice`] (16 KiB — a multiple of both 512 B
/// and 4 KiB sectors, prefetching nearby metadata blocks without wasting bandwidth).
const CACHE_PAGE_SIZE: usize = 16 << 10;
/// Reads strictly larger than this bypass the metadata cache so sequential carving,
/// imaging and bitmap sweeps never thrash cached B-tree / OMAP / MFT pages.
const MAX_CACHED_READ: usize = 64 << 10;

struct CacheSlot {
    page_idx: u64,
    data: Arc<[u8]>,
    referenced: bool,
}

/// Most page indices remembered as unreadable by [`CachedBlockDevice`] (oldest
/// forgotten first).
const MAX_FAILED_PAGES: usize = 4096;

struct PageCache {
    map: HashMap<u64, usize>,
    slots: Vec<CacheSlot>,
    max_pages: usize,
    hand: usize,
    /// Pages whose widened read failed: served by exact reads from then on.
    failed: HashSet<u64>,
    failed_order: VecDeque<u64>,
}

impl PageCache {
    fn new(max_pages: usize) -> Self {
        let cap = max_pages.max(1);
        Self {
            map: HashMap::with_capacity(cap.min(4096)),
            slots: Vec::with_capacity(cap.min(4096)),
            max_pages: cap,
            hand: 0,
            failed: HashSet::new(),
            failed_order: VecDeque::new(),
        }
    }

    fn mark_failed(&mut self, page_idx: u64) {
        if !self.failed.insert(page_idx) {
            return;
        }
        self.failed_order.push_back(page_idx);
        while self.failed_order.len() > MAX_FAILED_PAGES {
            if let Some(old) = self.failed_order.pop_front() {
                self.failed.remove(&old);
            }
        }
    }

    fn get(&mut self, page_idx: u64) -> Option<Arc<[u8]>> {
        let &idx = self.map.get(&page_idx)?;
        let slot = self.slots.get_mut(idx)?;
        slot.referenced = true;
        Some(Arc::clone(&slot.data))
    }

    fn insert(&mut self, page_idx: u64, data: Arc<[u8]>) -> Arc<[u8]> {
        if let Some(&idx) = self.map.get(&page_idx) {
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.referenced = true;
                return Arc::clone(&slot.data);
            }
        }
        if self.slots.len() < self.max_pages {
            let idx = self.slots.len();
            self.slots.push(CacheSlot {
                page_idx,
                data: Arc::clone(&data),
                referenced: true,
            });
            self.map.insert(page_idx, idx);
            return data;
        }
        // CLOCK (second-chance) eviction: O(1) amortized, zero linked-list allocations.
        let n = self.slots.len();
        for _ in 0..(n * 2) {
            let idx = self.hand % n;
            self.hand = (idx + 1) % n;
            if let Some(slot) = self.slots.get_mut(idx) {
                if slot.referenced {
                    slot.referenced = false;
                } else {
                    self.map.remove(&slot.page_idx);
                    slot.page_idx = page_idx;
                    slot.data = Arc::clone(&data);
                    slot.referenced = true;
                    self.map.insert(page_idx, idx);
                    return data;
                }
            }
        }
        data
    }
}

/// Thread-safe, bounded read-only metadata block cache around any [`BlockDevice`].
///
/// Small random metadata reads (`<= 64 KiB`, such as B-tree nodes, object maps, MFT
/// records, superblocks and directory blocks) are served from aligned 16 KiB cached
/// pages, eliminating redundant syscalls and helper-IPC round trips on raw devices like
/// macOS `/dev/rdiskN` that bypass the OS buffer cache. Large sequential reads
/// (`> 64 KiB`, such as carving chunks, bitmap runs and imaging passes) bypass the cache
/// directly so streaming sweeps never evict hot metadata.
///
/// If a widened 16 KiB page read fails (e.g. due to a bad sector in a neighboring block),
/// the read falls back to an exact uncached read on the underlying device so error
/// boundaries remain identical, and the page is remembered (up to 4096 pages) so later
/// reads go straight to exact reads instead of re-issuing the failing page read.
pub struct CachedBlockDevice<D> {
    inner: D,
    len: u64,
    cache: Mutex<PageCache>,
}

impl<D: std::fmt::Debug> std::fmt::Debug for CachedBlockDevice<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedBlockDevice")
            .field("inner", &self.inner)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl<D: BlockDevice> CachedBlockDevice<D> {
    /// Wraps `inner` with the default 32 MiB metadata cache.
    pub fn new(inner: D) -> Self {
        Self::with_capacity(inner, DEFAULT_CACHE_BYTES)
    }

    /// Wraps `inner` with a metadata cache capped at approximately `max_bytes`.
    pub fn with_capacity(inner: D, max_bytes: usize) -> Self {
        let len = inner.len();
        let max_pages = (max_bytes / CACHE_PAGE_SIZE).max(1);
        Self {
            inner,
            len,
            cache: Mutex::new(PageCache::new(max_pages)),
        }
    }

    /// Returns a reference to the wrapped device.
    pub fn inner(&self) -> &D {
        &self.inner
    }

    /// Fetches aligned page `page_idx` from the cache or the underlying device.
    ///
    /// Returns `Ok(None)` when the page is known to be unreadable as a whole (a bad
    /// sector somewhere in it, or a short read before the end of the device): the
    /// caller then reads exactly the bytes it needs, uncached. A page that fails is
    /// remembered (in a bounded set) so it is not re-read as a whole on every access.
    /// Only the last page of the device may be cached short.
    fn fetch_page(&self, page_idx: u64) -> Result<Option<Arc<[u8]>>> {
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(hit) = guard.get(page_idx) {
                return Ok(Some(hit));
            }
            if guard.failed.contains(&page_idx) {
                return Ok(None);
            }
        }
        let page_off = page_idx
            .checked_mul(CACHE_PAGE_SIZE as u64)
            .ok_or_else(|| invalid_input("cache page offset overflows"))?;
        let want = self
            .len
            .saturating_sub(page_off)
            .min(CACHE_PAGE_SIZE as u64) as usize;
        let mut buf = vec![0u8; want];
        let mut done = 0usize;
        let mut failed = false;
        while done < want {
            let dst = buf.get_mut(done..).unwrap_or_default();
            match self.inner.read_at(page_off + done as u64, dst) {
                Ok(0) => {
                    failed = true; // short before the device's reported end
                    break;
                }
                Ok(n) => done += n,
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            if let Ok(mut guard) = self.cache.lock() {
                guard.mark_failed(page_idx);
            }
            return Ok(None);
        }
        let data: Arc<[u8]> = Arc::from(buf);
        if let Ok(mut guard) = self.cache.lock() {
            return Ok(Some(guard.insert(page_idx, data)));
        }
        Ok(Some(data))
    }
}

impl<D: BlockDevice> BlockDevice for CachedBlockDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset);
        let want = usize::try_from(want).unwrap_or(buf.len());
        if want > MAX_CACHED_READ {
            return self.inner.read_at(offset, buf);
        }
        let ps = CACHE_PAGE_SIZE as u64;
        let mut done = 0usize;
        while done < want {
            let pos = offset.saturating_add(done as u64);
            let page_idx = pos / ps;
            let within = (pos % ps) as usize;
            let page = match self.fetch_page(page_idx)? {
                Some(p) => p,
                None => {
                    // The page cannot be read whole (e.g. a bad sector elsewhere in
                    // it): read exactly the requested bytes inside this page, uncached,
                    // so error boundaries stay those of the underlying device.
                    let page_end = page_idx.saturating_add(1).saturating_mul(ps);
                    let take = usize::try_from(page_end - pos)
                        .unwrap_or(usize::MAX)
                        .min(want - done);
                    let piece = buf.get_mut(done..done + take).unwrap_or_default();
                    let n = self.inner.read_at(pos, piece)?;
                    done += n;
                    if n < take {
                        break;
                    }
                    continue;
                }
            };
            let avail = page.len().saturating_sub(within);
            if avail == 0 {
                break;
            }
            let take = avail.min(want - done);
            if let (Some(dst), Some(src)) = (
                buf.get_mut(done..done + take),
                page.get(within..within + take),
            ) {
                dst.copy_from_slice(src);
            }
            done += take;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn optical_layout(&self) -> Option<&crate::images::OpticalLayout> {
        self.inner.optical_layout()
    }

    fn read_raw_optical_sector(&self, lba: u64, buf: &mut [u8; 2352]) -> Option<Result<()>> {
        self.inner.read_raw_optical_sector(lba, buf)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Faulty {
        data: Vec<u8>,
        bad: std::ops::Range<u64>,
    }
    impl BlockDevice for Faulty {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("injected"));
            }
            Ok(read_from_slice(&self.data, offset, buf))
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn memory_and_slice() {
        let dev = MemoryBlockDevice::new((0u8..=255).collect::<Vec<_>>());
        let s = SliceBlockDevice::new(&dev, 16, 32);
        let mut b = [0u8; 8];
        assert_eq!(s.read_at(0, &mut b).unwrap(), 8);
        assert_eq!(b[0], 16);
        assert_eq!(s.read_at(28, &mut b).unwrap(), 4);
        assert_eq!(s.read_at(40, &mut b).unwrap(), 0);
        assert!(s.read_exact_at(30, &mut b).is_err());
        let s2 = SliceBlockDevice::new(&dev, 1000, 10);
        assert_eq!(s2.len(), 0);
    }

    #[test]
    fn tolerant_zero_fills_bad_sectors() {
        let dev = Faulty {
            data: vec![0xAB; 4096],
            bad: 1024..1536,
        };
        let t = TolerantBlockDevice::with_sector_size(dev, 512);
        let mut buf = vec![0u8; 4096];
        assert_eq!(t.read_at(0, &mut buf).unwrap(), 4096);
        assert!(buf[..1024].iter().all(|&b| b == 0xAB));
        assert!(buf[1024..1536].iter().all(|&b| b == 0));
        assert!(buf[1536..].iter().all(|&b| b == 0xAB));
        assert_eq!(t.bad_sectors(), vec![1024]);
        // Unaligned read crossing the bad sector.
        let mut small = vec![1u8; 100];
        t.read_at(1000, &mut small).unwrap();
        assert!(small[..24].iter().all(|&b| b == 0xAB));
        assert!(small[24..].iter().all(|&b| b == 0));
    }

    /// A device assembled from members where one region belongs to a missing member
    /// (`NotFound`) and the tail is a truncated image (`UnexpectedEof`).
    struct Holey {
        data: Vec<u8>,
    }
    impl BlockDevice for Holey {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < 2048 && end > 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "RAID member 1 is missing",
                ));
            }
            if end > 3584 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "image truncated",
                ));
            }
            Ok(read_from_slice(&self.data, offset, buf))
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn missing_members_and_truncation_are_holes_not_disconnects() {
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::InvalidData,
        ] {
            assert!(!is_fatal_device_error(&std::io::Error::new(kind, "x")));
        }
        assert!(is_fatal_device_error(&std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "helper exited"
        )));
        let t = TolerantBlockDevice::with_sector_size(
            Holey {
                data: vec![0x5A; 4096],
            },
            512,
        );
        let mut buf = vec![1u8; 4096];
        assert_eq!(t.read_at(0, &mut buf).unwrap(), 4096);
        assert!(buf[..1024].iter().all(|&b| b == 0x5A));
        assert!(buf[1024..2048].iter().all(|&b| b == 0));
        assert!(buf[2048..3584].iter().all(|&b| b == 0x5A));
        assert!(buf[3584..].iter().all(|&b| b == 0));
        assert_eq!(t.bad_sectors(), vec![1024, 1536, 3584]);
    }

    #[test]
    fn file_device_is_read_only_and_aligned() {
        let dir = std::env::temp_dir().join(format!("bib-io-device-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img.bin");
        std::fs::write(&path, (0..10000u32).map(|i| i as u8).collect::<Vec<_>>()).unwrap();
        let f = FileBlockDevice::open_with_alignment(&path, 512).unwrap();
        assert_eq!(f.len(), 10000);
        let mut b = [0u8; 10];
        assert_eq!(f.read_at(509, &mut b).unwrap(), 10);
        assert_eq!(b[0], (509u32 % 256) as u8);
        assert_eq!(f.read_at(9995, &mut b).unwrap(), 5);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cached_device_hits_evicts_bypasses_and_handles_bad_neighbors() {
        struct CountingMem {
            data: Vec<u8>,
            reads: AtomicUsize,
        }
        impl BlockDevice for CountingMem {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                Ok(read_from_slice(&self.data, offset, buf))
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
        }

        let data: Vec<u8> = (0..(256 << 10)).map(|i| (i % 251) as u8).collect();
        let inner = CountingMem {
            data: data.clone(),
            reads: AtomicUsize::new(0),
        };
        // Small 2-page (32 KiB) cache to exercise hits and eviction.
        let cached = CachedBlockDevice::with_capacity(inner, 2 * CACHE_PAGE_SIZE);

        let mut b = vec![0u8; 4096];
        // Four 4 KiB reads inside the first 16 KiB page -> only 1 underlying read!
        for k in 0..4u64 {
            cached.read_exact_at(k * 4096, &mut b).unwrap();
            assert_eq!(b, data[(k * 4096) as usize..((k + 1) * 4096) as usize]);
        }
        assert_eq!(cached.inner().reads.load(Ordering::Relaxed), 1);

        // Unaligned read crossing page 0 -> page 1 boundary.
        let mut cross = vec![0u8; 8192];
        cached.read_exact_at(12288, &mut cross).unwrap();
        assert_eq!(cross, data[12288..12288 + 8192]);
        assert_eq!(cached.inner().reads.load(Ordering::Relaxed), 2);

        // Large sequential read (> 64 KiB) bypasses cache without evicting pages 0 & 1.
        let mut big = vec![0u8; 128 << 10];
        cached.read_exact_at(64 << 10, &mut big).unwrap();
        assert_eq!(big, data[(64 << 10)..(192 << 10)]);
        assert_eq!(cached.inner().reads.load(Ordering::Relaxed), 3);
        cached.read_exact_at(0, &mut b).unwrap();
        assert_eq!(cached.inner().reads.load(Ordering::Relaxed), 3);

        // Bad sector in neighboring 4 KiB block inside a 16 KiB page must not break
        // a valid read of the first 4 KiB block!
        let faulty = Faulty {
            data: vec![0xCD; 32768],
            bad: 8192..12288,
        };
        let cf = CachedBlockDevice::new(faulty);
        let mut ok_blk = vec![0u8; 4096];
        cf.read_exact_at(0, &mut ok_blk).unwrap();
        assert!(ok_blk.iter().all(|&x| x == 0xCD));
        assert!(cf.read_exact_at(8192, &mut ok_blk).is_err());
    }

    /// Counts reads and fails any read touching `bad`.
    struct CountingFaulty {
        data: Vec<u8>,
        bad: std::ops::Range<u64>,
        reads: AtomicUsize,
    }
    impl BlockDevice for CountingFaulty {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("injected"));
            }
            Ok(read_from_slice(&self.data, offset, buf))
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn tolerant_dead_region_keeps_good_tail() {
        // 1 MiB read: 100 bad sectors (50 KiB) at the start, then good data. The old
        // reader gave up after 64 bad sectors and zero-filled (and marked bad) the
        // remaining ~990 KiB.
        let data: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 249) as u8 + 1).collect();
        let bad_end = 100 * 512;
        let t = TolerantBlockDevice::with_sector_size(
            CountingFaulty {
                data: data.clone(),
                bad: 0..bad_end,
                reads: AtomicUsize::new(0),
            },
            512,
        );
        let mut buf = vec![0xEEu8; 1 << 20];
        assert_eq!(t.read_at(0, &mut buf).unwrap(), 1 << 20);
        assert!(buf[..bad_end as usize].iter().all(|&b| b == 0));
        // Everything after the skip window that crossed the end of the dead region is
        // real data: at most one skip window (<= 1 MiB cap, here 16-64 KiB) is lost.
        let first_good = buf
            .iter()
            .enumerate()
            .skip(bad_end as usize)
            .find(|(_, &b)| b != 0)
            .map(|(i, _)| i)
            .unwrap();
        assert!(first_good < 256 << 10, "lost {first_good} bytes");
        assert_eq!(buf[first_good..], data[first_good..]);
        // Only attempted sectors are bad; skipped ones are reported separately and
        // nothing past the dead region is recorded as bad.
        let bad = t.bad_ranges();
        assert!(bad.iter().all(|&(_, e)| e <= bad_end), "{bad:?}");
        let skipped = t.skipped_ranges();
        assert!(!skipped.is_empty());
        assert!(t.skipped_bytes() > 0);
        // The skipped bytes are retried by a later read: the good ones are recovered
        // and drop out of the skipped list.
        let tail_skipped: Vec<(u64, u64)> = skipped
            .iter()
            .filter(|&&(_, e)| e > bad_end)
            .copied()
            .collect();
        for (s, e) in tail_skipped {
            let s = s.max(bad_end);
            let mut b = vec![0u8; (e - s) as usize];
            t.read_exact_at(s, &mut b).unwrap();
            assert_eq!(b, data[s as usize..e as usize]);
        }
        assert!(t.skipped_ranges().iter().all(|&(_, e)| e <= bad_end));
        // The number of underlying reads stays bounded (no per-sector storm over the
        // whole dead region, no unbounded retries).
        assert!(t.inner().reads.load(Ordering::Relaxed) < 2000);
    }

    #[test]
    fn tolerant_fully_dead_read_is_bounded() {
        let t = TolerantBlockDevice::with_sector_size(
            CountingFaulty {
                data: vec![1u8; 8 << 20],
                bad: 0..(8 << 20),
                reads: AtomicUsize::new(0),
            },
            512,
        );
        let mut buf = vec![1u8; 8 << 20];
        assert_eq!(t.read_at(0, &mut buf).unwrap(), 8 << 20);
        assert!(buf.iter().all(|&b| b == 0));
        // ~64 sectors per 1 MiB window plus logarithmic probes, not 16384 sectors.
        let reads = t.inner().reads.load(Ordering::Relaxed);
        assert!(reads < 8 * 400, "{reads} reads");
        assert!(t.bad_sector_count() < 16384);
        assert!(t.skipped_bytes() > 0);
    }

    #[test]
    fn range_set_insert_and_remove() {
        let mut r = RangeSet::default();
        r.insert(10, 20);
        r.insert(30, 40);
        r.insert(20, 30);
        assert_eq!(r.0, vec![(10, 40)]);
        r.remove(15, 25);
        assert_eq!(r.0, vec![(10, 15), (25, 40)]);
        r.remove(0, 12);
        assert_eq!(r.0, vec![(12, 15), (25, 40)]);
        r.remove(14, 100);
        assert_eq!(r.0, vec![(12, 14)]);
        assert_eq!(r.total(), 2);
        assert_eq!(r.next_overlap(0, 13), Some((12, 14)));
        assert_eq!(r.next_overlap(14, 20), None);
    }

    #[test]
    fn cached_device_remembers_failed_pages() {
        let cf = CachedBlockDevice::new(CountingFaulty {
            data: vec![0xCD; 64 << 10],
            bad: 8192..12288,
            reads: AtomicUsize::new(0),
        });
        let mut blk = vec![0u8; 4096];
        cf.read_exact_at(0, &mut blk).unwrap();
        // One failed page read + one exact read.
        assert_eq!(cf.inner().reads.load(Ordering::Relaxed), 2);
        for _ in 0..10 {
            cf.read_exact_at(0, &mut blk).unwrap();
            cf.read_exact_at(4096, &mut blk).unwrap();
        }
        // Exact reads only from then on: no repeated full-page attempts.
        assert_eq!(cf.inner().reads.load(Ordering::Relaxed), 22);
        assert!(cf.read_exact_at(8192, &mut blk).is_err());
        // Other pages are still cached normally.
        cf.read_exact_at(16384, &mut blk).unwrap();
        let before = cf.inner().reads.load(Ordering::Relaxed);
        cf.read_exact_at(20480, &mut blk).unwrap();
        assert_eq!(cf.inner().reads.load(Ordering::Relaxed), before);
    }

    #[test]
    fn cached_device_caches_short_last_page_only() {
        let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        let cached = CachedBlockDevice::new(MemoryBlockDevice::new(data.clone()));
        let mut b = vec![0u8; 8000];
        assert_eq!(cached.read_at(16_384, &mut b).unwrap(), 20_000 - 16_384);
        assert_eq!(b[..20_000 - 16_384], data[16_384..]);
    }

    #[test]
    fn file_device_unaligned_large_and_small_reads() {
        let dir = std::env::temp_dir().join(format!("bib-io-device-ua-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        for align in [512u32, 2048, 4096, 32768] {
            let f = FileBlockDevice::open_with_alignment(&path, align).unwrap();
            assert_eq!(f.block_size(), align.max(512));
            for (off, len) in [
                (1usize, 10usize),
                (511, 2),
                (2047, 500),
                (4095, 20_000),
                (100, 100_000),
                (199_990, 100),
                (198_656, 2048),
                (0, 200_000),
                (12_345, 150_000),
            ] {
                let mut b = vec![0u8; len];
                let n = f.read_at(off as u64, &mut b).unwrap();
                let expect = len.min(data.len() - off);
                assert_eq!(n, expect, "align {align} off {off} len {len}");
                assert_eq!(b[..n], data[off..off + n]);
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
