//! Split raw images (`disk.001`, `disk.002`, ... or `disk.part01`, `disk.part02`, ...)
//! exposed as one seamless device, plus the general [`ConcatBlockDevice`].

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::util::{add, corrupt};
use crate::{BlockDevice, FileBlockDevice, Result};

/// Several devices laid end to end, each contributing a fixed number of bytes.
pub struct ConcatBlockDevice {
    /// `(start offset, declared length, device)`, sorted by start.
    segments: Vec<(u64, u64, Arc<dyn BlockDevice>)>,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for ConcatBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConcatBlockDevice")
            .field("segments", &self.segments.len())
            .field("len", &self.len)
            .finish()
    }
}

impl ConcatBlockDevice {
    /// Concatenates whole devices, each contributing its full length.
    pub fn new(devices: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        let parts = devices.into_iter().map(|d| (d.len(), d)).collect();
        Self::with_lengths(parts)
    }

    /// Concatenates `(declared length, device)` pairs. Reading inside a segment beyond
    /// the end of its device fails with `UnexpectedEof` (a truncated extent) rather
    /// than silently returning zeros.
    pub fn with_lengths(parts: Vec<(u64, Arc<dyn BlockDevice>)>) -> Result<Self> {
        let mut segments = Vec::with_capacity(parts.len());
        let mut start = 0u64;
        let mut block_size = 512;
        for (i, (len, dev)) in parts.into_iter().enumerate() {
            if i == 0 {
                block_size = dev.block_size();
            }
            if len == 0 {
                continue;
            }
            segments.push((start, len, dev));
            start = add(start, len)?;
        }
        Ok(Self {
            segments,
            len: start,
            block_size,
        })
    }

    /// Number of non-empty segments.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }
}

impl BlockDevice for ConcatBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let n = usize::try_from((buf.len() as u64).min(self.len - offset)).unwrap_or(buf.len());
        let mut done = 0usize;
        let mut idx = self
            .segments
            .partition_point(|(start, _, _)| *start <= offset)
            .saturating_sub(1);
        while done < n {
            let pos = offset + done as u64;
            let Some((start, len, dev)) = self.segments.get(idx) else {
                break;
            };
            let within = pos - start;
            let take = usize::try_from((len - within).min((n - done) as u64)).unwrap_or(0);
            let dst = buf
                .get_mut(done..done + take)
                .ok_or_else(|| corrupt("segment split out of range"))?;
            dev.read_exact_at(within, dst).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("segment {} (bytes {start}..): {e}", idx + 1),
                )
            })?;
            done += take;
            idx += 1;
        }
        Ok(done)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }
}

/// A raw disk image split across sequentially numbered files.
#[derive(Debug)]
pub struct SplitRawBlockDevice {
    paths: Vec<PathBuf>,
    inner: ConcatBlockDevice,
}

impl SplitRawBlockDevice {
    /// Opens a split image from any one of its segments (normally `.001`, `.000` or
    /// `.part01`): the numbering is followed backwards to the first segment and forwards
    /// until a segment is missing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let paths = discover_segments(path.as_ref())?;
        Self::from_paths(paths)
    }

    /// Opens an explicit, ordered list of segment files.
    pub fn from_paths(paths: Vec<PathBuf>) -> Result<Self> {
        if paths.is_empty() {
            return Err(crate::invalid_input(
                "a split image needs at least one segment",
            ));
        }
        let mut devices: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(paths.len());
        for p in &paths {
            let dev = FileBlockDevice::open(p)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())))?;
            devices.push(Arc::new(dev));
        }
        Ok(Self {
            paths,
            inner: ConcatBlockDevice::new(devices)?,
        })
    }

    /// The segment files, in order.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

impl BlockDevice for SplitRawBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

/// How a split-image file name is numbered: `prefix` + zero-padded `number` (`width`
/// digits) + `suffix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SplitName {
    prefix: String,
    number: u64,
    width: usize,
    suffix: String,
}

impl SplitName {
    /// Recognizes `name.001` (3+ digits) and `name.part1` / `name.part01` (any width,
    /// case-insensitive `part`, optionally followed by an extension such as `.dd`).
    pub(crate) fn parse(file_name: &str) -> Option<Self> {
        // `.NNN` at the very end.
        if let Some(dot) = file_name.rfind('.') {
            let digits = file_name.get(dot + 1..)?;
            if digits.len() >= 3 && digits.bytes().all(|b| b.is_ascii_digit()) && dot > 0 {
                return Some(Self {
                    prefix: file_name.get(..=dot)?.to_string(),
                    number: digits.parse().ok()?,
                    width: digits.len(),
                    suffix: String::new(),
                });
            }
        }
        // `.partNN`, optionally followed by `.ext`.
        let lower = file_name.to_ascii_lowercase();
        let at = lower.rfind(".part")?;
        let after = at + ".part".len();
        let tail = file_name.get(after..)?;
        let width = tail.bytes().take_while(u8::is_ascii_digit).count();
        if width == 0 {
            return None;
        }
        let suffix = tail.get(width..)?;
        if !(suffix.is_empty() || suffix.starts_with('.')) {
            return None;
        }
        Some(Self {
            prefix: file_name.get(..after)?.to_string(),
            number: tail.get(..width)?.parse().ok()?,
            width,
            suffix: suffix.to_string(),
        })
    }

    pub(crate) fn with_number(&self, number: u64) -> String {
        format!(
            "{}{:0width$}{}",
            self.prefix,
            number,
            self.suffix,
            width = self.width
        )
    }
}

/// Finds every segment of the split image that `path` belongs to, in order.
pub(crate) fn discover_segments(path: &Path) -> io::Result<Vec<PathBuf>> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| crate::invalid_input("split image path has no file name"))?;
    let Some(name) = SplitName::parse(file_name) else {
        return Ok(vec![path.to_path_buf()]);
    };
    let dir = path.parent().unwrap_or_else(|| Path::new(""));
    let at = |n: u64| dir.join(name.with_number(n));
    let mut first = name.number;
    while first > 0 && at(first - 1).is_file() {
        first -= 1;
    }
    let mut paths = Vec::new();
    let mut n = first;
    while at(n).is_file() {
        paths.push(at(n));
        n = n
            .checked_add(1)
            .ok_or_else(|| corrupt("segment numbering overflows"))?;
        if paths.len() > 100_000 {
            return Err(corrupt("too many split image segments"));
        }
    }
    if paths.is_empty() {
        paths.push(path.to_path_buf());
    }
    Ok(paths)
}

/// `true` if `path` looks like a split segment and a neighbouring segment exists.
pub(crate) fn looks_split(path: &Path) -> bool {
    discover_segments(path).is_ok_and(|p| p.len() > 1)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{pattern, scratch_dir};
    use crate::MemoryBlockDevice;

    #[test]
    fn name_parsing() {
        let n = SplitName::parse("disk.dd.001").unwrap();
        assert_eq!(n.with_number(2), "disk.dd.002");
        assert_eq!(
            SplitName::parse("x.0000").unwrap().with_number(12),
            "x.0012"
        );
        let p = SplitName::parse("Disk.Part01.img").unwrap();
        assert_eq!(p.with_number(10), "Disk.Part10.img");
        assert_eq!(
            SplitName::parse("a.part7").unwrap().with_number(8),
            "a.part8"
        );
        assert!(SplitName::parse("disk.img").is_none());
        assert!(SplitName::parse("disk.01").is_none());
        assert!(SplitName::parse("disk.partx").is_none());
        assert!(SplitName::parse(".001").is_none());
    }

    #[test]
    fn concat_reads_across_segments() {
        let data = pattern(10_000);
        let parts: Vec<Arc<dyn BlockDevice>> = [0..3000, 3000..3001, 3001..7000, 7000..10_000]
            .into_iter()
            .map(|r| Arc::new(MemoryBlockDevice::new(data[r].to_vec())) as Arc<dyn BlockDevice>)
            .collect();
        let c = ConcatBlockDevice::new(parts).unwrap();
        assert_eq!(c.len(), 10_000);
        for (off, len) in [
            (0usize, 10_000usize),
            (2999, 3),
            (3000, 1),
            (1, 9998),
            (6999, 2000),
        ] {
            let mut b = vec![0u8; len];
            c.read_exact_at(off as u64, &mut b).unwrap();
            assert_eq!(b, &data[off..off + len], "read {off}+{len}");
        }
        let mut b = vec![0u8; 100];
        assert_eq!(c.read_at(9950, &mut b).unwrap(), 50);
        assert_eq!(c.read_at(10_000, &mut b).unwrap(), 0);
        assert_eq!(c.read_at(u64::MAX, &mut b).unwrap(), 0);

        // A declared length longer than the device is a truncation error, not zeros.
        let short = ConcatBlockDevice::with_lengths(vec![(
            200,
            Arc::new(MemoryBlockDevice::new(vec![1u8; 100])) as Arc<dyn BlockDevice>,
        )])
        .unwrap();
        assert!(short.read_at(50, &mut [0u8; 100]).is_err());
    }

    #[test]
    fn split_files_on_disk() {
        let dir = scratch_dir("split");
        let data = pattern(5000);
        for (i, chunk) in data.chunks(2048).enumerate() {
            std::fs::write(dir.join(format!("disk.{:03}", i + 1)), chunk).unwrap();
        }
        // Opening any segment finds them all.
        for start in ["disk.001", "disk.002", "disk.003"] {
            let d = SplitRawBlockDevice::open(dir.join(start)).unwrap();
            assert_eq!(d.paths().len(), 3);
            assert_eq!(d.len(), 5000);
            let mut b = vec![0u8; 5000];
            d.read_exact_at(0, &mut b).unwrap();
            assert_eq!(b, data);
        }
        assert!(looks_split(&dir.join("disk.001")));
        let explicit =
            SplitRawBlockDevice::from_paths(vec![dir.join("disk.002"), dir.join("disk.001")])
                .unwrap();
        let mut b = vec![0u8; 4];
        explicit.read_exact_at(2046, &mut b).unwrap();
        assert_eq!(b, [data[4094], data[4095], data[0], data[1]]);
        assert!(SplitRawBlockDevice::from_paths(vec![]).is_err());
        assert!(SplitRawBlockDevice::from_paths(vec![dir.join("missing.001")]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
