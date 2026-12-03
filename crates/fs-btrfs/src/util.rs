//! Bounds-checked little-endian readers and small helpers shared by the parsers.

use bib_fs::BibFsError;

/// Reads `N` bytes at `off`, or `None` when out of bounds.
pub(crate) fn bytes<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}

pub(crate) fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

pub(crate) fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    bytes::<2>(b, off).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    bytes::<4>(b, off).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    bytes::<8>(b, off).map(u64::from_le_bytes)
}

/// `Corrupt` error helper.
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
}

/// Formats a 16-byte UUID as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn format_uuid(u: &[u8; 16]) -> String {
    let h: Vec<String> = u.iter().map(|b| format!("{b:02x}")).collect();
    let s = h.concat();
    format!(
        "{}-{}-{}-{}-{}",
        s.get(0..8).unwrap_or_default(),
        s.get(8..12).unwrap_or_default(),
        s.get(12..16).unwrap_or_default(),
        s.get(16..20).unwrap_or_default(),
        s.get(20..32).unwrap_or_default()
    )
}

/// Lowercase hex encoding.
pub(crate) fn to_hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(
            HEX.get(usize::from(x >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(x & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

/// Decodes lowercase/uppercase hex; `None` on malformed input.
pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|[h, l]| Some((nib(*h)? << 4) | nib(*l)?))
        .collect()
}

/// Replaces characters that cannot appear in a path component.
pub(crate) fn sanitize_name(raw: &[u8], fallback: &str) -> String {
    let s = String::from_utf8_lossy(raw);
    let cleaned: String = s
        .chars()
        .map(|c| if c == '/' || c == '\0' { ':' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// FNV-1a over a list of words, used for deterministic synthetic ids.
pub(crate) fn fnv64(words: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for w in words {
        for b in w.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(u16_at(&b, 0), Some(0x0201));
        assert_eq!(u64_at(&b, 1), Some(0x0908_0706_0504_0302));
        assert_eq!(u64_at(&b, 2), None);
        assert_eq!(u32_at(&b, usize::MAX), None);
        assert_eq!(from_hex(&to_hex(&b)).unwrap(), b.to_vec());
        assert_eq!(from_hex("abc"), None);
        assert_eq!(sanitize_name(b"a/b", "x"), "a:b");
        assert_eq!(sanitize_name(b"..", "x"), "x");
        assert_eq!(
            format_uuid(&[0x11; 16]),
            "11111111-1111-1111-1111-111111111111"
        );
    }
}
