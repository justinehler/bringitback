//! bcachefs checksums (`bch2_checksum`): CRC-32C and CRC-64 (ECMA-182, MSB first), in
//! their plain and `_nonzero` (inverted) variants, and xxHash64 (seed 0). The
//! ChaCha20/Poly1305 MACs of encrypted volumes live in [`crate::crypt`].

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

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn xxh_merge(acc: u64, val: u64) -> u64 {
    (acc ^ xxh_round(0, val)).wrapping_mul(P1).wrapping_add(P4)
}

fn le64(b: &[u8]) -> u64 {
    b.iter()
        .take(8)
        .rev()
        .fold(0, |a, &x| (a << 8) | u64::from(x))
}

/// xxHash64 of `data` with `seed` (the kernel's `xxh64()`).
pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let len = data.len() as u64;
    let mut rest = data;
    let mut h = if data.len() >= 32 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        let mut stripes = data.chunks_exact(32);
        for stripe in &mut stripes {
            for (acc, lane) in v.iter_mut().zip(stripe.chunks_exact(8)) {
                *acc = xxh_round(*acc, le64(lane));
            }
        }
        rest = stripes.remainder();
        let [v1, v2, v3, v4] = v;
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for x in v {
            h = xxh_merge(h, x);
        }
        h
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(len);
    let mut words = rest.chunks_exact(8);
    for w in &mut words {
        h = (h ^ xxh_round(0, le64(w)))
            .rotate_left(27)
            .wrapping_mul(P1)
            .wrapping_add(P4);
    }
    let mut rest = words.remainder();
    if rest.len() >= 4 {
        let (w, r) = rest.split_at(4);
        h = (h ^ le64(w).wrapping_mul(P1))
            .rotate_left(23)
            .wrapping_mul(P2)
            .wrapping_add(P3);
        rest = r;
    }
    for &b in rest {
        h = (h ^ u64::from(b).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// Checksum of `data` with checksum type `ty` as stored in a `bch_csum` (`lo`, `hi`),
/// or `None` when the type cannot be computed here (encryption MACs need the key).
pub fn checksum(ty: u8, data: &[u8]) -> Option<(u64, u64)> {
    match ty {
        kind::NONE => Some((0, 0)),
        kind::CRC32C_NONZERO => Some((u64::from(crc32c_update(u32::MAX, data) ^ u32::MAX), 0)),
        kind::CRC32C => Some((u64::from(crc32c_update(0, data)), 0)),
        kind::CRC64_NONZERO => Some((crc64_update(u64::MAX, data) ^ u64::MAX, 0)),
        kind::CRC64 => Some((crc64_update(0, data), 0)),
        kind::XXHASH => Some((xxh64(data, 0), 0)),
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
        assert_eq!(verify(kind::CHACHA20_POLY1305_80, b"x", 0, 0), None);
    }

    #[test]
    fn xxhash64_vectors() {
        // Reference xxHash64 digests (seed 0), covering the short path, the 4- and
        // 8-byte tails and the 32-byte stripes.
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
        assert_eq!(
            xxh64(b"Nobody inspects the spammish repetition", 0),
            0xFBCE_A83C_8A37_8BF1
        );
        assert_eq!(
            checksum(kind::XXHASH, b"abc"),
            Some((0x44BC_2CF5_AD77_0999, 0))
        );
        assert_eq!(
            verify(kind::XXHASH, b"abc", 0x44BC_2CF5_AD77_0999, 0),
            Some(true)
        );
        assert_eq!(
            verify(kind::XXHASH, b"abd", 0x44BC_2CF5_AD77_0999, 0),
            Some(false)
        );
    }
}
