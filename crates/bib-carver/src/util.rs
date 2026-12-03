//! Small bounded-read and byte-decoding helpers shared by the analysis
//! modules (RAW previews, archive peeking, SQLite carving, video
//! reassembly).

use crate::reader::{ReadAt, read_best_effort};

/// Reads exactly `len` bytes at `offset`, or `None` if the source is shorter
/// or unreadable there. `len` must already be bounded by the caller.
pub(crate) fn read_exact_vec(reader: &dyn ReadAt, offset: u64, len: usize) -> Option<Vec<u8>> {
    let end = offset.checked_add(len as u64)?;
    if end > reader.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    (read_best_effort(reader, offset, &mut v) == len).then_some(v)
}

/// Reads up to `len` bytes at `offset` (shorter at the end of the source or
/// before an unreadable region).
pub(crate) fn read_upto_vec(reader: &dyn ReadAt, offset: u64, len: usize) -> Vec<u8> {
    let avail = reader.len().saturating_sub(offset).min(len as u64) as usize;
    let mut v = vec![0u8; avail];
    let n = read_best_effort(reader, offset, &mut v);
    v.truncate(n);
    v
}

/// Reads a fixed-size array at `offset`.
pub(crate) fn read_array<const N: usize>(reader: &dyn ReadAt, offset: u64) -> Option<[u8; N]> {
    let mut a = [0u8; N];
    (read_best_effort(reader, offset, &mut a) == N).then_some(a)
}

#[inline]
pub(crate) fn be16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn be32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn be64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn le16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn le32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn le64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Interns a string for the lifetime of the process, so dynamically defined
/// formats (custom rules) can produce the `&'static str` fields of
/// [`crate::CarvedFile`]. Each distinct string is leaked at most once.
pub(crate) fn intern(s: &str) -> &'static str {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static POOL: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let pool = POOL.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = match pool.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(existing) = guard.get(s) {
        return existing;
    }
    let leaked: &'static str = Box::leak(s.to_owned().into_boxed_str());
    guard.insert(leaked);
    leaked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_are_bounded() {
        let data: Vec<u8> = (0..16).collect();
        assert_eq!(be16_at(&data, 14), Some(0x0e0f));
        assert_eq!(be16_at(&data, 15), None);
        assert_eq!(le32_at(&data, usize::MAX), None);
        assert_eq!(read_exact_vec(&data, 12, 4), Some(vec![12, 13, 14, 15]));
        assert_eq!(read_exact_vec(&data, 12, 5), None);
        assert_eq!(read_exact_vec(&data, u64::MAX, 5), None);
        assert_eq!(read_upto_vec(&data, 14, 10), vec![14, 15]);
        assert_eq!(read_array::<2>(&data, 3), Some([3, 4]));
        let a = intern("custom-ext");
        let b = intern("custom-ext");
        assert!(std::ptr::eq(a, b));
    }
}
