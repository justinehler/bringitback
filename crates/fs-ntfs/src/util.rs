//! Bounds-checked little-endian field readers and small helpers.

use bib_fs::BibFsError;

/// Result type used throughout the crate.
pub(crate) type Result<T> = std::result::Result<T, BibFsError>;

/// Builds a [`BibFsError::Corrupt`].
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
}

#[inline]
pub(crate) fn slice(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    buf.get(offset..offset.checked_add(len)?)
}

#[inline]
pub(crate) fn array<const N: usize>(buf: &[u8], offset: usize) -> Option<[u8; N]> {
    let s = slice(buf, offset, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Some(out)
}

#[inline]
pub(crate) fn u8_at(buf: &[u8], offset: usize) -> Option<u8> {
    buf.get(offset).copied()
}

#[inline]
pub(crate) fn u16_at(buf: &[u8], offset: usize) -> Option<u16> {
    array(buf, offset).map(u16::from_le_bytes)
}

#[inline]
pub(crate) fn u32_at(buf: &[u8], offset: usize) -> Option<u32> {
    array(buf, offset).map(u32::from_le_bytes)
}

#[inline]
pub(crate) fn u64_at(buf: &[u8], offset: usize) -> Option<u64> {
    array(buf, offset).map(u64::from_le_bytes)
}

#[inline]
pub(crate) fn i64_at(buf: &[u8], offset: usize) -> Option<i64> {
    array(buf, offset).map(i64::from_le_bytes)
}

/// Decodes UTF-16LE code units, replacing unpaired surrogates.
pub(crate) fn utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Makes `name` safe as one path component: `/` and NUL become `_`; empty, `.` and `..`
/// become `fallback`.
pub(crate) fn sanitize_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Copies `src[offset..]` into `buf`, returning the number of bytes copied.
pub(crate) fn copy_from(src: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    let Ok(start) = usize::try_from(offset) else {
        return 0;
    };
    let src = src.get(start..).unwrap_or_default();
    let n = src.len().min(buf.len());
    if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
        d.copy_from_slice(s);
    }
    n
}

/// Formats a FILETIME-derived millisecond value, or `None` for the raw "unset" value 0.
pub(crate) fn filetime_ms(ft: u64) -> Option<i64> {
    if ft == 0 {
        None
    } else {
        bib_fs::time::from_windows_filetime(ft)
    }
}
