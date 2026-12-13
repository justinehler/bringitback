//! Bounds-checked, endian-aware readers and small helpers shared by the parsers.
//!
//! ZFS writes every structure in the native byte order of the host that wrote it and
//! records that order (block pointer `BYTEORDER` bit, magic numbers), so every reader
//! takes an [`Endian`]. Out-of-bounds reads return `0` / `None`; callers validate sizes
//! up front. Byte-order-neutral helpers come from [`bib_io::bytes`].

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

pub(crate) use bib_io::bytes::{fnv64_words as fnv64, sanitize_component as sanitize_name};
pub use bib_io::bytes::{from_hex, put, to_hex};

/// `Corrupt` error helper.
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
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
