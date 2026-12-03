//! Shared helpers for the image readers: bounds-checked field access, block-mapped read
//! loops, bounded metadata reads and a small LRU cache.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use crate::BlockDevice;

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

/// A tiny thread-safe LRU cache of decoded units keyed by a `u64`.
#[derive(Debug)]
pub(crate) struct Lru<V> {
    capacity: usize,
    slots: Mutex<VecDeque<(u64, Arc<V>)>>,
}

impl<V> Lru<V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            slots: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns the cached value for `key`, loading (and caching) it on a miss.
    pub(crate) fn get_or_load(
        &self,
        key: u64,
        load: impl FnOnce() -> io::Result<V>,
    ) -> io::Result<Arc<V>> {
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(pos) = slots.iter().position(|(k, _)| *k == key) {
                if let Some(entry) = slots.remove(pos) {
                    let v = Arc::clone(&entry.1);
                    slots.push_front(entry);
                    return Ok(v);
                }
            }
        }
        let v = Arc::new(load()?);
        if let Ok(mut slots) = self.slots.lock() {
            slots.push_front((key, Arc::clone(&v)));
            slots.truncate(self.capacity);
        }
        Ok(v)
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
}
