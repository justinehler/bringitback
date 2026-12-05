//! Read-only block device abstractions.
//!
//! Every BringItBack driver reads through [`BlockDevice`]. Implementations never write
//! to the underlying storage. Errors are plain [`std::io::Error`]s so that every crate can
//! convert them with `?`.

use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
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
        let start = offset - offset % align;
        let end = offset
            .checked_add(want as u64)
            .and_then(|e| e.checked_add(align - 1))
            .map(|e| e - e % align)
            .ok_or_else(|| invalid_input("read range overflows"))?;
        let span = usize::try_from(end - start).map_err(|_| invalid_input("read too large"))?;
        let mut bounce = vec![0u8; span];
        let got = read_full(&self.file, start, &mut bounce)?;
        let skip = (offset - start) as usize;
        let avail = got.saturating_sub(skip).min(want);
        if let (Some(d), Some(s)) = (buf.get_mut(..avail), bounce.get(skip..skip + avail)) {
            d.copy_from_slice(s);
        }
        Ok(avail)
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.alignment.max(512)
    }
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
/// Stop retrying individual sectors within one read after this many consecutive failures.
const MAX_CONSECUTIVE_BAD_SECTORS: usize = 64;

/// Wraps a failing device and keeps going: unreadable sectors are zero-filled and
/// recorded as coalesced byte ranges instead of aborting the whole read.
///
/// Fatal transport / device-unplugged errors (`ENXIO`, `ENODEV`, `BrokenPipe`, etc.)
/// propagate immediately so scans fail cleanly instead of zero-filling terabytes.
#[derive(Debug)]
pub struct TolerantBlockDevice<D> {
    inner: D,
    sector_size: u32,
    /// Sorted, non-overlapping, coalesced half-open bad byte ranges `[start, end)`.
    bad: Mutex<Vec<(u64, u64)>>,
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
            bad: Mutex::new(Vec::new()),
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
        for &(start, end) in ranges.iter() {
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
                    .iter()
                    .map(|&(s, e)| usize::try_from((e - s) / sector).unwrap_or(usize::MAX))
                    .fold(0usize, usize::saturating_add)
            })
            .unwrap_or(0)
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
        let Ok(ranges) = self.bad.lock() else {
            return None;
        };
        let idx = ranges.partition_point(|&(_, e)| e <= start);
        ranges.get(idx).copied().filter(|&(s, _)| s < end)
    }

    fn read_subdivide(
        &self,
        pos: u64,
        dst: &mut [u8],
        sector: u64,
        already_failed: bool,
        consecutive_bad: &mut usize,
    ) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        let end = pos + dst.len() as u64;
        let sector_start = pos - pos % sector;
        if *consecutive_bad >= MAX_CONSECUTIVE_BAD_SECTORS {
            // Avoid thousands of consecutive hardware timeouts inside one dead region.
            dst.fill(0);
            let rem_end = end.div_ceil(sector).saturating_mul(sector);
            self.mark_bad_range(sector_start, rem_end);
            return Ok(());
        }
        if !already_failed {
            match self.inner.read_exact_at(pos, dst) {
                Ok(()) => {
                    *consecutive_bad = 0;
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
            *consecutive_bad += 1;
            return Ok(());
        }
        let mid_raw = pos + (dst.len() as u64) / 2;
        let mut split = mid_raw - mid_raw % sector;
        if split <= pos {
            split = first_boundary;
        }
        let left_len = (split - pos) as usize;
        let (left, right) = dst.split_at_mut(left_len);
        self.read_subdivide(pos, left, sector, false, consecutive_bad)?;
        self.read_subdivide(split, right, sector, false, consecutive_bad)?;
        Ok(())
    }

    fn mark_bad_range(&self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let Ok(mut ranges) = self.bad.lock() else {
            return;
        };
        let idx = ranges.partition_point(|&(s, _)| s < start);
        // Merge with predecessor if overlapping/adjacent.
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

    fn range_has_known_bad(&self, start: u64, end: u64) -> bool {
        let Ok(ranges) = self.bad.lock() else {
            return false;
        };
        let idx = ranges.partition_point(|&(_, e)| e <= start);
        ranges.get(idx).is_some_and(|&(s, _)| s < end)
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
                Ok(got) if got == n => return Ok(n),
                Ok(_) => {}
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => top_failed = true,
            }
        }
        // Slow path: skip already-known bad ranges and binary-subdivide failing spans
        // down to individual sectors, zero-filling localized media failures while
        // propagating fatal disconnect errors immediately.
        let mut pos = offset;
        let mut consecutive_bad = 0usize;
        while pos < end {
            let dst_off = (pos - offset) as usize;
            if let Some((bad_start, bad_end)) = self.next_known_bad_overlap(pos, end) {
                if bad_start > pos {
                    let span_end = bad_start.min(end);
                    let span_len = (span_end - pos) as usize;
                    if let Some(dst) = buf.get_mut(dst_off..dst_off + span_len) {
                        self.read_subdivide(pos, dst, sector, false, &mut consecutive_bad)?;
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
                self.read_subdivide(pos, dst, sector, already_failed, &mut consecutive_bad)?;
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

struct PageCache {
    map: HashMap<u64, usize>,
    slots: Vec<CacheSlot>,
    max_pages: usize,
    hand: usize,
}

impl PageCache {
    fn new(max_pages: usize) -> Self {
        let cap = max_pages.max(1);
        Self {
            map: HashMap::with_capacity(cap.min(4096)),
            slots: Vec::with_capacity(cap.min(4096)),
            max_pages: cap,
            hand: 0,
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
/// boundaries remain identical.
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

    /// Fetches aligned page `page_idx` from the cache or underlying device.
    /// Returns `Ok(None)` if the widened read could not cover the requested bytes cleanly
    /// (caller should fall back to a direct uncached read).
    fn fetch_page(&self, page_idx: u64) -> Result<Arc<[u8]>> {
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(hit) = guard.get(page_idx) {
                return Ok(hit);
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
        while done < want {
            let dst = buf.get_mut(done..).unwrap_or_default();
            match self.inner.read_at(page_off + done as u64, dst) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) => return Err(e),
            }
        }
        buf.truncate(done);
        let data: Arc<[u8]> = Arc::from(buf);
        if let Ok(mut guard) = self.cache.lock() {
            return Ok(guard.insert(page_idx, data));
        }
        Ok(data)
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
            let page = match self.fetch_page(page_idx) {
                Ok(p) => p,
                Err(_) => {
                    // Widened read hit a bad sector (possibly outside `[offset, offset+want)`):
                    // retry the exact remaining range directly without caching.
                    let rest = buf.get_mut(done..want).unwrap_or_default();
                    let n = self.inner.read_at(pos, rest)?;
                    return Ok(done + n);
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
}
