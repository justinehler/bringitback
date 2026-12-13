//! bcachefs checksums (`bch2_checksum`): CRC-32C and CRC-64 (ECMA-182, MSB first), in
//! their plain and `_nonzero` (inverted) variants, and xxHash64 (seed 0), all computed
//! by [`bib_io::checksum`]. The ChaCha20/Poly1305 MACs of encrypted volumes live in
//! [`crate::crypt`].

use bib_io::checksum::{crc32c_update, crc64_ecma182_update, xxhash64};

/// `BCH_CSUM_*` types.
pub mod kind {
    /// No checksum.
    pub const NONE: u8 = 0;
    /// CRC-32C, inverted.
    pub const CRC32C_NONZERO: u8 = 1;
    /// CRC-64, inverted.
    pub const CRC64_NONZERO: u8 = 2;
    /// ChaCha20/Poly1305, 80-bit tag (encrypted volumes).
    pub const CHACHA20_POLY1305_80: u8 = 3;
    /// ChaCha20/Poly1305, 128-bit tag.
    pub const CHACHA20_POLY1305_128: u8 = 4;
    /// CRC-32C.
    pub const CRC32C: u8 = 5;
    /// CRC-64.
    pub const CRC64: u8 = 6;
    /// xxHash64.
    pub const XXHASH: u8 = 7;
}

/// Checksum of `data` with checksum type `ty` as stored in a `bch_csum` (`lo`, `hi`),
/// or `None` when the type cannot be computed here (encryption MACs need the key).
pub fn checksum(ty: u8, data: &[u8]) -> Option<(u64, u64)> {
    match ty {
        kind::NONE => Some((0, 0)),
        kind::CRC32C_NONZERO => Some((u64::from(!crc32c_update(u32::MAX, data)), 0)),
        kind::CRC32C => Some((u64::from(crc32c_update(0, data)), 0)),
        kind::CRC64_NONZERO => Some((!crc64_ecma182_update(u64::MAX, data), 0)),
        kind::CRC64 => Some((crc64_ecma182_update(0, data), 0)),
        kind::XXHASH => Some((xxhash64(data, 0), 0)),
        _ => None,
    }
}

/// Verifies a stored `(lo, hi)` checksum: `Some(true / false)`, or `None` when the type
/// is not verifiable here.
pub fn verify(ty: u8, data: &[u8], lo: u64, hi: u64) -> Option<bool> {
    checksum(ty, data).map(|(l, h)| l == lo && h == hi)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // CRC-32C("123456789") with standard init / final inversion.
        assert_eq!(
            checksum(kind::CRC32C_NONZERO, b"123456789"),
            Some((0xE306_9283, 0))
        );
        // CRC-64/ECMA-182 (no inversion) of "123456789".
        assert_eq!(
            checksum(kind::CRC64, b"123456789"),
            Some((0x6C40_DF5F_0B49_7347, 0))
        );
        assert_eq!(
            verify(kind::CRC32C, b"x", u64::from(crc32c_update(0, b"x")), 0),
            Some(true)
        );
        assert_eq!(verify(kind::CHACHA20_POLY1305_80, b"x", 0, 0), None);
        assert_eq!(
            checksum(kind::XXHASH, b"abc"),
            Some((0x44BC_2CF5_AD77_0999, 0))
        );
        assert_eq!(
            verify(kind::XXHASH, b"abd", 0x44BC_2CF5_AD77_0999, 0),
            Some(false)
        );
    }
}
