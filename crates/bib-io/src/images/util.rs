//! Shared helpers for the image readers: bounds-checked field access, block-mapped read
//! loops, bounded metadata reads and a small LRU cache.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::BlockDevice;

/// Maximum depth of a differencing / backing-file image chain (child -> parent -> ...).
pub(crate) const MAX_CHAIN_DEPTH: usize = 32;

/// Largest metadata table (BAT, L1, grain directory, plist, ...) loaded into memory.
pub(crate) const MAX_TABLE_BYTES: u64 = 256 << 20;

/// Largest single decompressed unit (cluster, grain, DMG chunk).
pub(crate) const MAX_UNIT_BYTES: u64 = 64 << 20;

/// An [`io::ErrorKind::InvalidData`] error: the image is damaged or not what it claims.
pub(crate) fn corrupt(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// An [`io::ErrorKind::Unsupported`] error: a valid image using a feature we don't read.
pub(crate) fn unsupported(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, msg.into())
}

fn array<const N: usize>(buf: &[u8], off: usize) -> io::Result<[u8; N]> {
    let s = off
        .checked_add(N)
        .and_then(|end| buf.get(off..end))
        .ok_or_else(|| {
            corrupt(format!(
                "{N}-byte field at offset {off} exceeds the {}-byte structure",
                buf.len()
            ))
        })?;
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    Ok(a)
}

pub(crate) fn be_u32(buf: &[u8], off: usize) -> io::Result<u32> {
    array(buf, off).map(u32::from_be_bytes)
}
pub(crate) fn be_u64(buf: &[u8], off: usize) -> io::Result<u64> {
    array(buf, off).map(u64::from_be_bytes)
}
pub(crate) fn le_u16(buf: &[u8], off: usize) -> io::Result<u16> {
    array(buf, off).map(u16::from_le_bytes)
}
pub(crate) fn le_u32(buf: &[u8], off: usize) -> io::Result<u32> {
    array(buf, off).map(u32::from_le_bytes)
}
pub(crate) fn le_u64(buf: &[u8], off: usize) -> io::Result<u64> {
    array(buf, off).map(u64::from_le_bytes)
}

/// Decodes a table of big-endian `u32`s (a trailing partial entry is ignored).
pub(crate) fn be_u32_table(raw: &[u8]) -> Vec<u32> {
    raw.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_be_bytes(*c))
        .collect()
}
/// Decodes a table of little-endian `u32`s (a trailing partial entry is ignored).
pub(crate) fn le_u32_table(raw: &[u8]) -> Vec<u32> {
    raw.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}
/// Decodes a table of big-endian `u64`s (a trailing partial entry is ignored).
pub(crate) fn be_u64_table(raw: &[u8]) -> Vec<u64> {
    raw.as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect()
}
/// Decodes a table of little-endian `u64`s (a trailing partial entry is ignored).
pub(crate) fn le_u64_table(raw: &[u8]) -> Vec<u64> {
    raw.as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect()
}

/// `buf[off..off + len]`, or a corruption error.
pub(crate) fn sub(buf: &[u8], off: usize, len: usize) -> io::Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| buf.get(off..end))
        .ok_or_else(|| {
            corrupt(format!(
                "{len} bytes at offset {off} exceed the {}-byte structure",
                buf.len()
            ))
        })
}

/// Checked `a * b` for on-disk offsets.
pub(crate) fn mul(a: u64, b: u64) -> io::Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| corrupt("offset arithmetic overflows"))
}

/// Checked `a + b` for on-disk offsets.
pub(crate) fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| corrupt("offset arithmetic overflows"))
}

/// Reads `len` bytes at `offset` of `dev` into a new buffer. The range must lie inside the
/// device and `len` must not exceed `max`, so a hostile header cannot force a huge
/// allocation.
pub(crate) fn read_vec(
    dev: &dyn BlockDevice,
    offset: u64,
    len: u64,
    max: u64,
    what: &str,
) -> io::Result<Vec<u8>> {
    if len > max {
        return Err(corrupt(format!("{what} claims {len} bytes (limit {max})")));
    }
    let end = add(offset, len)?;
    if end > dev.len() {
        return Err(corrupt(format!(
            "{what} at {offset}..{end} lies beyond the end of the {}-byte image",
            dev.len()
        )));
    }
    let len = usize::try_from(len).map_err(|_| corrupt(format!("{what} too large")))?;
    let mut v = vec![0u8; len];
    dev.read_exact_at(offset, &mut v)?;
    Ok(v)
}

/// Reads up to `N` bytes at `offset`; bytes beyond the end of `dev` are zero.
pub(crate) fn read_head<const N: usize>(dev: &dyn BlockDevice, offset: u64) -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    let mut done = 0usize;
    while done < N {
        let rest = buf.get_mut(done..).unwrap_or_default();
        let n = dev.read_at(add(offset, done as u64)?, rest)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(buf)
}

/// Serves a read of `buf.len()` bytes at `offset` from a device of `len` bytes that is
/// mapped in fixed `unit`-byte pieces (clusters, blocks, grains). The request is clamped
/// to `len` and split so that no piece crosses a unit boundary; `fill(unit_index,
/// offset_in_unit, dst)` must fill `dst` completely. Returns the number of bytes read.
pub(crate) fn read_mapped(
    len: u64,
    unit: u64,
    offset: u64,
    buf: &mut [u8],
    mut fill: impl FnMut(u64, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<usize> {
    if offset >= len || buf.is_empty() || unit == 0 {
        return Ok(0);
    }
    let n = usize::try_from((buf.len() as u64).min(len - offset)).unwrap_or(buf.len());
    let mut done = 0usize;
    while done < n {
        let pos = offset + done as u64;
        let (index, within) = (pos / unit, pos % unit);
        let take = usize::try_from((unit - within).min((n - done) as u64)).unwrap_or(n - done);
        let dst = buf
            .get_mut(done..done + take)
            .ok_or_else(|| corrupt("read split out of range"))?;
        fill(index, within, dst)?;
        done += take;
    }
    Ok(n)
}

/// Copies `src[within..within + dst.len()]` into `dst`, zero-filling whatever `src` lacks.
pub(crate) fn copy_padded(src: &[u8], within: u64, dst: &mut [u8]) {
    let start = usize::try_from(within).unwrap_or(usize::MAX);
    let avail = src.get(start..).unwrap_or_default();
    let n = avail.len().min(dst.len());
    if let (Some(d), Some(s)) = (dst.get_mut(..n), avail.get(..n)) {
        d.copy_from_slice(s);
    }
    if let Some(rest) = dst.get_mut(n..) {
        rest.fill(0);
    }
}

/// Reads from a parent/backing [`BlockDevice`] at `offset` into `dst`, zero-filling any
/// bytes that lie past the end of `parent`.
pub(crate) fn read_parent_padded(
    parent: &dyn BlockDevice,
    offset: u64,
    dst: &mut [u8],
) -> io::Result<()> {
    let avail = usize::try_from((dst.len() as u64).min(parent.len().saturating_sub(offset)))
        .unwrap_or(dst.len());
    if avail > 0 {
        if let Some(head) = dst.get_mut(..avail) {
            parent.read_exact_at(offset, head)?;
        }
    }
    if let Some(tail) = dst.get_mut(avail..) {
        tail.fill(0);
    }
    Ok(())
}

/// Tracks recursion depth and canonicalized paths while opening a differencing /
/// backing-file image chain, preventing cycles and unbounded recursion.
#[derive(Debug, Default)]
pub(crate) struct ChainGuard {
    visited: HashSet<PathBuf>,
    depth: usize,
}

impl ChainGuard {
    /// Creates an empty guard for the root (leaf) image of a chain.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Validates `path` (regular file, depth limit, cycle check), records its canonical
    /// path, and returns the canonical path.
    pub(crate) fn enter(&mut self, path: &Path) -> io::Result<PathBuf> {
        if self.depth >= MAX_CHAIN_DEPTH {
            return Err(corrupt(format!(
                "image parent/backing chain exceeds maximum depth of {MAX_CHAIN_DEPTH}"
            )));
        }
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err(unsupported(format!(
                "image `{}` is not a regular file",
                path.display()
            )));
        }
        let canon = std::fs::canonicalize(path)?;
        if !self.visited.insert(canon.clone()) {
            return Err(corrupt(format!(
                "image parent/backing chain contains a cycle at `{}`",
                path.display()
            )));
        }
        self.depth = self.depth.saturating_add(1);
        Ok(canon)
    }

    /// Resolves a relative parent/backing path `raw_hint` against `child_path`'s
    /// directory. Rejects path traversal (`..`), absolute paths, control characters,
    /// non-regular files and symlinks that escape the child's directory.
    pub(crate) fn resolve_parent(
        child_path: &Path,
        raw_hint: &str,
        kind: &str,
    ) -> io::Result<PathBuf> {
        if raw_hint.is_empty() || raw_hint.chars().any(|c| c.is_control()) {
            return Err(corrupt(format!("{kind} parent path is empty or invalid")));
        }
        // Normalize Windows backslashes so Hyper-V / VMware relative hints (e.g. `.\base.vhdx`)
        // resolve cleanly on Unix hosts as well.
        let normalized = raw_hint.replace('\\', "/");
        // Reject Windows drive-letter prefixes (e.g. `C:/...`) even on Unix where `Path`
        // treats `C:` as a normal component.
        if normalized.as_bytes().get(1) == Some(&b':') {
            return Err(unsupported(format!(
                "{kind} parent path `{raw_hint}` must be a plain relative path"
            )));
        }
        let rel = Path::new(&normalized);
        let mut clean = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => clean.push(seg),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(unsupported(format!(
                        "{kind} parent path `{raw_hint}` must be a plain relative path"
                    )));
                }
            }
        }
        if clean.as_os_str().is_empty() {
            return Err(corrupt(format!("{kind} parent path `{raw_hint}` is empty")));
        }
        let child_dir = match child_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir_canon = std::fs::canonicalize(child_dir).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{kind} parent directory `{}`: {e}", child_dir.display()),
            )
        })?;
        let full = child_dir.join(&clean);
        let meta = std::fs::metadata(&full).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{kind} parent image `{raw_hint}` not found or unreadable: {e}"),
            )
        })?;
        if !meta.is_file() {
            return Err(unsupported(format!(
                "{kind} parent image `{raw_hint}` is not a regular file"
            )));
        }
        let full_canon = std::fs::canonicalize(&full).map_err(|e| {
            io::Error::new(e.kind(), format!("{kind} parent image `{raw_hint}`: {e}"))
        })?;
        if !full_canon.starts_with(&dir_canon) {
            return Err(unsupported(format!(
                "{kind} parent path `{raw_hint}` escapes the image directory"
            )));
        }
        Ok(full_canon)
    }
}

/// Default byte budget of an [`Lru`]: decoded units of image formats can be large
/// (E01 chunks, VMDK grains and DMG chunks are header-controlled, up to tens of MiB
/// each), so caches are bounded by total bytes as well as by entry count.
pub(crate) const DEFAULT_CACHE_MAX_BYTES: usize = 128 << 20;

/// Approximate heap size of a cached value.
pub(crate) trait Weigh {
    /// Bytes held.
    fn weight(&self) -> usize;
}

impl<T> Weigh for Vec<T> {
    fn weight(&self) -> usize {
        self.capacity().saturating_mul(std::mem::size_of::<T>())
    }
}

impl Weigh for u32 {
    fn weight(&self) -> usize {
        4
    }
}

/// A tiny thread-safe LRU cache of decoded units keyed by a `u64`, bounded by entry
/// count and by total bytes.
#[derive(Debug)]
pub(crate) struct Lru<V> {
    capacity: usize,
    max_bytes: usize,
    slots: Mutex<LruSlots<V>>,
}

#[derive(Debug)]
struct LruSlots<V> {
    entries: VecDeque<(u64, Arc<V>, usize)>,
    bytes: usize,
}

impl<V: Weigh> Lru<V> {
    /// At most `capacity` entries and [`DEFAULT_CACHE_MAX_BYTES`] bytes.
    pub(crate) fn new(capacity: usize) -> Self {
        Self::with_max_bytes(capacity, DEFAULT_CACHE_MAX_BYTES)
    }

    /// At most `capacity` entries and `max_bytes` bytes. A single value larger than
    /// `max_bytes` is returned but not cached.
    pub(crate) fn with_max_bytes(capacity: usize, max_bytes: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            max_bytes,
            slots: Mutex::new(LruSlots {
                entries: VecDeque::new(),
                bytes: 0,
            }),
        }
    }

    /// Returns the cached value for `key`, loading (and caching) it on a miss.
    pub(crate) fn get_or_load(
        &self,
        key: u64,
        load: impl FnOnce() -> io::Result<V>,
    ) -> io::Result<Arc<V>> {
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(pos) = slots.entries.iter().position(|(k, _, _)| *k == key) {
                if let Some(entry) = slots.entries.remove(pos) {
                    let v = Arc::clone(&entry.1);
                    slots.entries.push_front(entry);
                    return Ok(v);
                }
            }
        }
        let v = Arc::new(load()?);
        let w = v.weight();
        if w > self.max_bytes {
            return Ok(v);
        }
        if let Ok(mut slots) = self.slots.lock() {
            // Another thread may have loaded the same key meanwhile.
            if let Some(pos) = slots.entries.iter().position(|(k, _, _)| *k == key) {
                if let Some((_, _, old)) = slots.entries.remove(pos) {
                    slots.bytes = slots.bytes.saturating_sub(old);
                }
            }
            slots.entries.push_front((key, Arc::clone(&v), w));
            slots.bytes = slots.bytes.saturating_add(w);
            while slots.entries.len() > self.capacity || slots.bytes > self.max_bytes {
                let Some((_, _, old)) = slots.entries.pop_back() else {
                    break;
                };
                slots.bytes = slots.bytes.saturating_sub(old);
            }
        }
        Ok(v)
    }

    /// Bytes currently cached.
    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.slots.lock().map(|s| s.bytes).unwrap_or(0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn read_mapped_splits_on_units() {
        let mut calls = Vec::new();
        let mut buf = [0u8; 10];
        let n = read_mapped(20, 4, 3, &mut buf, |i, w, d| {
            calls.push((i, w, d.len()));
            d.fill(i as u8);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 10);
        assert_eq!(calls, vec![(0, 3, 1), (1, 0, 4), (2, 0, 4), (3, 0, 1)]);
        assert_eq!(buf, [0, 1, 1, 1, 1, 2, 2, 2, 2, 3]);
        assert_eq!(
            read_mapped(20, 4, 18, &mut buf, |_, _, _| Ok(())).unwrap(),
            2
        );
        assert_eq!(
            read_mapped(20, 4, 20, &mut buf, |_, _, _| Ok(())).unwrap(),
            0
        );
    }

    #[test]
    fn lru_evicts_oldest() {
        let lru: Lru<u32> = Lru::new(2);
        let mut loads = 0;
        for k in [1u64, 2, 1, 3, 1, 2] {
            lru.get_or_load(k, || {
                loads += 1;
                Ok(k as u32)
            })
            .unwrap();
        }
        // 1, 2 miss; 1 hit; 3 miss (evicts 2); 1 hit; 2 miss.
        assert_eq!(loads, 4);
        assert!(lru.get_or_load(9, || Err(corrupt("x"))).is_err());
    }

    #[test]
    fn lru_is_bounded_by_bytes() {
        // 64 entries allowed, but only 3 MiB: 1 MiB values keep at most 3 cached.
        let lru: Lru<Vec<u8>> = Lru::with_max_bytes(64, 3 << 20);
        let mut loads = 0;
        for k in 0..10u64 {
            lru.get_or_load(k, || {
                loads += 1;
                Ok(vec![0u8; 1 << 20])
            })
            .unwrap();
            assert!(lru.cached_bytes() <= 3 << 20);
        }
        assert_eq!(loads, 10);
        // The three most recent are still cached.
        for k in 7..10u64 {
            lru.get_or_load(k, || Err(corrupt("evicted"))).unwrap();
        }
        // A value larger than the whole budget is returned but never cached.
        let big = lru.get_or_load(99, || Ok(vec![1u8; 4 << 20])).unwrap();
        assert_eq!(big.len(), 4 << 20);
        assert!(lru.cached_bytes() <= 3 << 20);
        // The default budget applies to plain `new`.
        let d: Lru<Vec<u8>> = Lru::new(1000);
        for k in 0..5u64 {
            d.get_or_load(k, || Ok(vec![0u8; 64 << 20])).unwrap();
        }
        assert!(d.cached_bytes() <= DEFAULT_CACHE_MAX_BYTES);
    }
}
