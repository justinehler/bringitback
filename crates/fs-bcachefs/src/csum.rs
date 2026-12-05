//! bcachefs checksums (`bch2_checksum`): CRC-32C and CRC-64 (ECMA-182, MSB first), in
//! their plain and `_nonzero` (inverted) variants.

// The const table builders index fixed-size arrays with in-range loop counters, and
// the lookups mask their index to 0..=255.
#![allow(clippy::indexing_slicing)]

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

const fn crc32c_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const fn crc64_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u64) << 56;
        let mut k = 0;
        while k < 8 {
            c = if c & (1 << 63) != 0 {
                (c << 1) ^ 0x42F0_E1EB_A9EA_3693
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC32C: [u32; 256] = crc32c_table();
static CRC64: [u64; 256] = crc64_table();

/// Raw CRC-32C update (no pre / post inversion), like the kernel's `crc32c()`.
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32C[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Raw CRC-64 (ECMA-182, MSB first) update, like the kernel's `crc64_be()`.
pub fn crc64_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = CRC64[(((crc >> 56) ^ u64::from(b)) & 0xFF) as usize] ^ (crc << 8);
    }
    crc
}

/// Checksum of `data` with checksum type `ty` as stored in a `bch_csum` (`lo`, `hi`),
/// or `None` when the type cannot be computed here (encryption MACs, xxHash).
pub fn checksum(ty: u8, data: &[u8]) -> Option<(u64, u64)> {
    match ty {
        kind::NONE => Some((0, 0)),
        kind::CRC32C_NONZERO => Some((u64::from(crc32c_update(u32::MAX, data) ^ u32::MAX), 0)),
        kind::CRC32C => Some((u64::from(crc32c_update(0, data)), 0)),
        kind::CRC64_NONZERO => Some((crc64_update(u64::MAX, data) ^ u64::MAX, 0)),
        kind::CRC64 => Some((crc64_update(0, data), 0)),
        _ => None,
    }
}

/// Verifies a stored `(lo, hi)` checksum: `Some(true / false)`, or `None` when the type
/// is not verifiable here.
pub fn verify(ty: u8, data: &[u8], lo: u64, hi: u64) -> Option<bool> {
    checksum(ty, data).map(|(l, h)| l == lo && h == hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // CRC-32C("123456789") with standard init / final inversion.
        assert_eq!(
            crc32c_update(u32::MAX, b"123456789") ^ u32::MAX,
            0xE306_9283
        );
        // CRC-64/ECMA-182 (no inversion) of "123456789".
        assert_eq!(crc64_update(0, b"123456789"), 0x6C40_DF5F_0B49_7347);
        assert_eq!(
            verify(kind::CRC32C, b"x", u64::from(crc32c_update(0, b"x")), 0),
            Some(true)
        );
        assert_eq!(verify(kind::XXHASH, b"x", 0, 0), None);
    }
}
