//! Bounds-checked little- and big-endian field readers. Out-of-range reads yield zero.

/// `N` bytes at `off`, or zeros when the range is out of bounds.
pub(crate) fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(s) = off.checked_add(N).and_then(|end| b.get(off..end)) {
        out.copy_from_slice(s);
    }
    out
}

pub(crate) fn u8_at(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

pub(crate) fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(rd(b, off))
}

pub(crate) fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(rd(b, off))
}

pub(crate) fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes(rd(b, off))
}

pub(crate) fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(rd(b, off))
}

pub(crate) fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(rd(b, off))
}

/// The bytes of `b[off..off + len]`, clamped to `b`.
pub(crate) fn slice(b: &[u8], off: usize, len: usize) -> &[u8] {
    let end = off.saturating_add(len).min(b.len());
    b.get(off.min(end)..end).unwrap_or_default()
}

/// Formats 16 bytes as a lowercase RFC 4122 UUID string.
pub(crate) fn format_uuid(u: &[u8; 16]) -> String {
    let hex: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        hex.get(0..8).unwrap_or_default(),
        hex.get(8..12).unwrap_or_default(),
        hex.get(12..16).unwrap_or_default(),
        hex.get(16..20).unwrap_or_default(),
        hex.get(20..32).unwrap_or_default()
    )
}

/// NUL-terminated, lossily decoded fixed-size string field.
pub(crate) fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default())
        .trim()
        .to_string()
}

/// Lowercase hex encoding.
pub(crate) fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decodes [`to_hex`] output; `None` on malformed input.
pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| {
            let t = std::str::from_utf8(p).ok()?;
            u8::from_str_radix(t, 16).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounds_checked() {
        let b = [1u8, 2, 3, 4, 5];
        assert_eq!(le16(&b, 0), 0x0201);
        assert_eq!(be32(&b, 1), 0x0203_0405);
        assert_eq!(le32(&b, 2), 0);
        assert_eq!(le32(&b, usize::MAX), 0);
        assert_eq!(slice(&b, 3, 10), &[4, 5]);
        assert_eq!(slice(&b, 9, 10), &[] as &[u8]);
        assert_eq!(cstr(b"ab\0cd"), "ab");
        assert_eq!(from_hex(&to_hex(&b)), Some(b.to_vec()));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(
            format_uuid(&[0x11; 16]),
            "11111111-1111-1111-1111-111111111111"
        );
    }
}
