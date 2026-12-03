//! Bounds-checked, endian-aware readers and small helpers shared by the parsers.
//!
//! ZFS writes every structure in the native byte order of the host that wrote it and
//! records that order (block pointer `BYTEORDER` bit, magic numbers), so every reader
//! takes an [`Endian`]. Out-of-bounds reads return `0` / `None`; callers validate sizes
//! up front.

use bib_fs::BibFsError;

/// Byte order of an on-disk structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Endian {
    /// Little endian (x86, ARM): block pointer `BYTEORDER` bit set.
    #[default]
    Little,
    /// Big endian (SPARC, POWER): block pointer `BYTEORDER` bit clear.
    Big,
}

impl Endian {
    /// Reads `N` bytes at `off`.
    fn arr<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
        b.get(off..off.checked_add(N)?)?.try_into().ok()
    }

    /// `u16` at `off` (0 when out of bounds).
    pub fn u16(self, b: &[u8], off: usize) -> u16 {
        Self::arr::<2>(b, off)
            .map(|a| match self {
                Endian::Little => u16::from_le_bytes(a),
                Endian::Big => u16::from_be_bytes(a),
            })
            .unwrap_or(0)
    }

    /// `u32` at `off` (0 when out of bounds).
    pub fn u32(self, b: &[u8], off: usize) -> u32 {
        Self::arr::<4>(b, off)
            .map(|a| match self {
                Endian::Little => u32::from_le_bytes(a),
                Endian::Big => u32::from_be_bytes(a),
            })
            .unwrap_or(0)
    }

    /// `u64` at `off` (0 when out of bounds).
    pub fn u64(self, b: &[u8], off: usize) -> u64 {
        Self::arr::<8>(b, off)
            .map(|a| match self {
                Endian::Little => u64::from_le_bytes(a),
                Endian::Big => u64::from_be_bytes(a),
            })
            .unwrap_or(0)
    }

    /// Encodes a `u16`.
    pub fn put_u16(self, v: u16) -> [u8; 2] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    /// Encodes a `u32`.
    pub fn put_u32(self, v: u32) -> [u8; 4] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    /// Encodes a `u64`.
    pub fn put_u64(self, v: u64) -> [u8; 8] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    /// The other byte order.
    pub fn swapped(self) -> Self {
        match self {
            Endian::Little => Endian::Big,
            Endian::Big => Endian::Little,
        }
    }

    /// Short name (`"little"` / `"big"`).
    pub fn name(self) -> &'static str {
        match self {
            Endian::Little => "little",
            Endian::Big => "big",
        }
    }
}

/// Writes `bytes` at `off` in `buf` if it fits (silently ignored otherwise).
pub fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    if let Some(dst) = off
        .checked_add(bytes.len())
        .and_then(|end| buf.get_mut(off..end))
    {
        dst.copy_from_slice(bytes);
    }
}

/// `Corrupt` error helper.
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
}

/// Lowercase hex encoding.
pub fn to_hex(b: &[u8]) -> String {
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

/// Decodes hex; `None` on malformed input.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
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

/// 64-bit FNV-1a over a list of words (stable synthetic ids).
pub fn fnv64(words: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for w in words {
        for b in w.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

/// Turns raw on-disk name bytes into a safe single path component: invalid UTF-8 is
/// replaced, `/` and NUL become `_`, and empty / `.` / `..` names use `fallback`.
pub fn sanitize_name(raw: &[u8], fallback: &str) -> String {
    let s = String::from_utf8_lossy(raw);
    let s: String = s
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        fallback.to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endian_readers() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(Endian::Little.u32(&b, 0), 0x0403_0201);
        assert_eq!(Endian::Big.u32(&b, 0), 0x0102_0304);
        assert_eq!(Endian::Big.u64(&b, 0), 0x0102_0304_0506_0708);
        assert_eq!(Endian::Little.u64(&b, 1), 0);
        assert_eq!(Endian::Big.u16(&b, 6), 0x0708);
        assert_eq!(from_hex(&to_hex(&b)), Some(b.to_vec()));
        assert_eq!(from_hex("zz"), None);
        assert_eq!(sanitize_name(b"a/b", "x"), "a_b");
        assert_eq!(sanitize_name(b"..", "x"), "x");
    }
}
