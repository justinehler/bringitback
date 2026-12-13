//! Bounds-checked little-endian field readers (from [`bib_io::bytes`]) and small helpers.

use bib_fs::BibFsError;

/// Result type used throughout the crate.
pub(crate) type Result<T> = std::result::Result<T, BibFsError>;

/// Builds a [`BibFsError::Corrupt`].
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
}

// Field readers: the shared `Option`-returning `bib_io::bytes` readers.
pub(crate) use bib_io::bytes::sub as slice;
pub(crate) use bib_io::bytes::try_le16 as u16_at;
pub(crate) use bib_io::bytes::try_le32 as u32_at;
pub(crate) use bib_io::bytes::try_le64 as u64_at;
pub(crate) use bib_io::bytes::try_le_i64 as i64_at;

/// Byte at `offset`, `None` past the end.
#[inline]
pub(crate) fn u8_at(buf: &[u8], offset: usize) -> Option<u8> {
    buf.get(offset).copied()
}

/// Decodes UTF-16LE code units, replacing unpaired surrogates. NTFS names are counted,
/// not NUL-terminated, so (unlike [`bib_io::bytes::utf16le`]) a NUL unit is kept.
pub(crate) fn utf16le(bytes: &[u8]) -> String {
    bib_io::bytes::utf16_units(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c)),
    )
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
