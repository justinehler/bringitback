//! Read-only block device abstractions.
//!
//! Every BringItBack driver reads through [`BlockDevice`]. Implementations never write
//! to the underlying storage. Errors are plain [`std::io::Error`]s so that every crate can
//! convert them with `?`.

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
/// localized unreadable media sector (`EIO`).
pub fn is_fatal_device_error(e: &std::io::Error) -> bool {
    if matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::NotFound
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

    fn is_known_bad(&self, sector_offset: u64) -> bool {
        let Ok(ranges) = self.bad.lock() else {
            return false;
        };
        let idx = ranges.partition_point(|&(s, _)| s <= sector_offset);
        idx > 0 && ranges.get(idx - 1).is_some_and(|&(_, e)| sector_offset < e)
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
        if !self.range_has_known_bad(first_sector, end) {
            match self.inner.read_at(offset, buf) {
                Ok(got) if got == n => return Ok(n),
                Ok(_) => {}
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => {}
            }
        }
        // Slow path: sector by sector, zero-filling localized media failures while
        // propagating fatal disconnect errors immediately.
        let mut pos = offset;
        let mut consecutive_bad = 0usize;
        while pos < end {
            let sector_start = pos - pos % sector;
            let chunk_end = (sector_start + sector).min(end);
            let len = (chunk_end - pos) as usize;
            let dst_off = (pos - offset) as usize;
            let Some(dst) = buf.get_mut(dst_off..dst_off + len) else {
                break;
            };
            if self.is_known_bad(sector_start) {
                dst.fill(0);
                pos = chunk_end;
                continue;
            }
            if consecutive_bad >= MAX_CONSECUTIVE_BAD_SECTORS {
                // Avoid thousands of consecutive hardware timeouts inside one dead region.
                if let Some(rest) = buf.get_mut(dst_off..) {
                    rest.fill(0);
                }
                let rem_end = end.div_ceil(sector).saturating_mul(sector);
                self.mark_bad_range(sector_start, rem_end);
                break;
            }
            match self.inner.read_exact_at(pos, dst) {
                Ok(()) => {
                    consecutive_bad = 0;
                }
                Err(e) if is_fatal_device_error(&e) => return Err(e),
                Err(_) => {
                    dst.fill(0);
                    self.mark_bad_range(sector_start, sector_start.saturating_add(sector));
                    consecutive_bad += 1;
                }
            }
            pos = chunk_end;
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

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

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
}
