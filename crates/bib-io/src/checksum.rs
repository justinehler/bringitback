//! Checksums used by on-disk formats, in one audited, table-accelerated place.
//!
//! | function                          | algorithm                         | used by                          |
//! |-----------------------------------|-----------------------------------|----------------------------------|
//! | [`crc32c`], [`crc32c_update`]     | CRC-32C (Castagnoli, `0x82F63B78`) | ext4, XFS, Btrfs, ReFS, bcachefs, F2FS, VHDX, md RAID, GPT-like headers |
//! | [`crc32_ieee`], [`crc32_ieee_update`] | CRC-32 (IEEE 802.3, `0xEDB88320`) | zlib, GPT, UDIF, ZIP, HFS+ journal |
//! | [`crc32_bzip2`], [`Crc32Bzip2`]   | CRC-32/BZIP2 (MSB-first `0x04C11DB7`) | bzip2 blocks                  |
//! | [`crc64_ecma182`], [`crc64_ecma182_update`] | CRC-64/ECMA-182 (MSB-first) | bcachefs, kernel `crc64_be`   |
//! | [`crc64_xz`], [`crc64_xz_update`] | CRC-64/XZ (reflected ECMA-182)    | ReFS, xz                         |
//! | [`xxhash64`]                      | xxHash64                          | bcachefs, zstd                   |
//! | [`xxhash32`]                      | xxHash32                          | LZ4 frames                       |
//! | [`adler32`]                       | Adler-32                          | EWF (E01), zlib                  |
//!
//! # Conventions
//!
//! `*_update(crc, data)` functions are the **raw** register update (no pre- or
//! post-inversion), like the Linux kernel's `crc32c()` / `crc64_be()`, so callers can
//! start from any seed (`0` or `!0`) and invert or not as their format requires. The
//! plain functions ([`crc32c`], [`crc32_ieee`], [`crc64_xz`], ...) compute the
//! standard catalogued CRC (with its standard init / xorout), and the `*_append`
//! functions continue a standard CRC: `crc32c_append(crc32c(a), b) == crc32c(a ++ b)`.
//!
//! The reflected CRC-32 variants use slicing-by-8 tables (eight table lookups per
//! eight input bytes); all tables are built at compile time.

#![allow(clippy::indexing_slicing)] // const table builders and masked (`& 0xFF`) lookups

/// Reflected CRC-32C polynomial (Castagnoli).
pub const CRC32C_POLY: u32 = 0x82F6_3B78;
/// Reflected CRC-32 polynomial (IEEE 802.3).
pub const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;
/// Initial register value of the standard CRC-32 / CRC-32C (`!0`).
pub const CRC32_INIT: u32 = 0xFFFF_FFFF;
/// ECMA-182 polynomial (MSB-first form).
pub const CRC64_ECMA182_POLY: u64 = 0x42F0_E1EB_A9EA_3693;
/// ECMA-182 polynomial, reflected (CRC-64/XZ).
pub const CRC64_XZ_POLY: u64 = 0xC96C_5795_D787_0F42;

const fn slice8_tables(poly: u32) -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut s = 1;
    while s < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            i += 1;
        }
        s += 1;
    }
    t
}

const fn msb32_table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ poly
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

const fn msb64_table(poly: u64) -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u64) << 56;
        let mut k = 0;
        while k < 8 {
            c = if c & (1 << 63) != 0 {
                (c << 1) ^ poly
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

const fn reflected64_table(poly: u64) -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC32C_TABLES: [[u32; 256]; 8] = slice8_tables(CRC32C_POLY);
static CRC32_IEEE_TABLES: [[u32; 256]; 8] = slice8_tables(CRC32_IEEE_POLY);
static CRC32_BZIP2_TABLE: [u32; 256] = msb32_table(0x04C1_1DB7);
static CRC64_ECMA_TABLE: [u64; 256] = msb64_table(CRC64_ECMA182_POLY);
static CRC64_XZ_TABLE: [u64; 256] = reflected64_table(CRC64_XZ_POLY);

/// Raw reflected CRC-32 update with slicing-by-8.
#[inline]
fn reflected32_update(t: &[[u32; 256]; 8], mut crc: u32, data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let lo = crc ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][usize::from(w[4])]
            ^ t[2][usize::from(w[5])]
            ^ t[1][usize::from(w[6])]
            ^ t[0][usize::from(w[7])];
    }
    for &b in rest {
        crc = t[0][((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Raw CRC-32C register update (no inversion), like the Linux kernel's `crc32c(crc,
/// data, len)`. Btrfs, ext4 and XFS seed it with `!0`; bcachefs' plain `CRC32C` type
/// seeds it with `0`.
pub fn crc32c_update(crc: u32, data: &[u8]) -> u32 {
    reflected32_update(&CRC32C_TABLES, crc, data)
}

/// Standard CRC-32C (`init = !0`, `xorout = !0`; check value of `"123456789"` is
/// `0xE3069283`).
pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(CRC32_INIT, data)
}

/// Continues a standard [`crc32c`]: `crc32c_append(crc32c(a), b) == crc32c(a ++ b)`.
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    !crc32c_update(!crc, data)
}

/// Finalizes a raw CRC-32 register seeded with [`CRC32_INIT`] (bitwise NOT).
pub const fn crc32_finalize(crc: u32) -> u32 {
    !crc
}

/// Raw CRC-32 (IEEE) register update (no inversion).
pub fn crc32_ieee_update(crc: u32, data: &[u8]) -> u32 {
    reflected32_update(&CRC32_IEEE_TABLES, crc, data)
}

/// Standard CRC-32 (IEEE 802.3 / zlib / PKZIP / GPT; check value `0xCBF43926`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_ieee_update(CRC32_INIT, data)
}

/// Continues a standard [`crc32_ieee`].
pub fn crc32_ieee_append(crc: u32, data: &[u8]) -> u32 {
    !crc32_ieee_update(!crc, data)
}

/// Incremental CRC-32/BZIP2 (MSB-first, polynomial `0x04C11DB7`, init and xorout
/// `!0`), as used by bzip2 blocks and streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32Bzip2(u32);

impl Default for Crc32Bzip2 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32Bzip2 {
    /// A fresh register.
    pub const fn new() -> Self {
        Self(!0)
    }

    /// Feeds one byte.
    #[inline]
    pub fn update_byte(&mut self, b: u8) {
        let idx = (((self.0 >> 24) ^ u32::from(b)) & 0xFF) as usize;
        self.0 = (self.0 << 8) ^ CRC32_BZIP2_TABLE[idx];
    }

    /// Feeds `data`.
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.update_byte(b);
        }
    }

    /// The finished checksum.
    pub const fn finish(self) -> u32 {
        !self.0
    }
}

/// CRC-32/BZIP2 of `data` (check value `0xFC891918`).
pub fn crc32_bzip2(data: &[u8]) -> u32 {
    let mut c = Crc32Bzip2::new();
    c.update(data);
    c.finish()
}

/// Raw MSB-first CRC-64/ECMA-182 register update, like the Linux kernel's `crc64_be()`.
pub fn crc64_ecma182_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = CRC64_ECMA_TABLE[(((crc >> 56) ^ u64::from(b)) & 0xFF) as usize] ^ (crc << 8);
    }
    crc
}

/// CRC-64/ECMA-182 (MSB-first, `init = 0`, no xorout; check value
/// `0x6C40DF5F0B497347`). bcachefs' `CRC64` type; its `CRC64_NONZERO` type is
/// `crc64_ecma182_update(!0, data) ^ !0`.
pub fn crc64_ecma182(data: &[u8]) -> u64 {
    crc64_ecma182_update(0, data)
}

/// Raw reflected CRC-64 (ECMA-182 polynomial) register update.
pub fn crc64_xz_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = CRC64_XZ_TABLE[((crc ^ u64::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// CRC-64/XZ (reflected ECMA-182, `init = xorout = !0`; check value
/// `0x995DC9BBDF1939FA`), as used by ReFS block references and xz.
pub fn crc64_xz(data: &[u8]) -> u64 {
    !crc64_xz_update(!0, data)
}

const P64_1: u64 = 0x9E37_79B1_85EB_CA87;
const P64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P64_3: u64 = 0x1656_67B1_9E37_79F9;
const P64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const P64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P64_2))
        .rotate_left(31)
        .wrapping_mul(P64_1)
}

#[inline]
fn xxh64_merge(acc: u64, val: u64) -> u64 {
    (acc ^ xxh64_round(0, val))
        .wrapping_mul(P64_1)
        .wrapping_add(P64_4)
}

/// xxHash64 of `data` with `seed` (the kernel's `xxh64()`; zstd's content checksum is
/// its low 32 bits with seed 0).
pub fn xxhash64(data: &[u8], seed: u64) -> u64 {
    let len = data.len() as u64;
    let (stripes, rest) = data.as_chunks::<32>();
    let mut h = if stripes.is_empty() {
        seed.wrapping_add(P64_5)
    } else {
        let mut v = [
            seed.wrapping_add(P64_1).wrapping_add(P64_2),
            seed.wrapping_add(P64_2),
            seed,
            seed.wrapping_sub(P64_1),
        ];
        for stripe in stripes {
            for (acc, lane) in v.iter_mut().zip(stripe.as_chunks::<8>().0) {
                *acc = xxh64_round(*acc, u64::from_le_bytes(*lane));
            }
        }
        let [v1, v2, v3, v4] = v;
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for x in v {
            h = xxh64_merge(h, x);
        }
        h
    };
    h = h.wrapping_add(len);
    let (words, mut tail) = rest.as_chunks::<8>();
    for w in words {
        h = (h ^ xxh64_round(0, u64::from_le_bytes(*w)))
            .rotate_left(27)
            .wrapping_mul(P64_1)
            .wrapping_add(P64_4);
    }
    if let Some((w, r)) = tail.split_first_chunk::<4>() {
        h = (h ^ u64::from(u32::from_le_bytes(*w)).wrapping_mul(P64_1))
            .rotate_left(23)
            .wrapping_mul(P64_2)
            .wrapping_add(P64_3);
        tail = r;
    }
    for &b in tail {
        h = (h ^ u64::from(b).wrapping_mul(P64_5))
            .rotate_left(11)
            .wrapping_mul(P64_1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(P64_3);
    h ^ (h >> 32)
}

const P32_1: u32 = 0x9E37_79B1;
const P32_2: u32 = 0x85EB_CA77;
const P32_3: u32 = 0xC2B2_AE3D;
const P32_4: u32 = 0x27D4_EB2F;
const P32_5: u32 = 0x1656_67B1;

#[inline]
fn xxh32_round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(P32_2))
        .rotate_left(13)
        .wrapping_mul(P32_1)
}

/// xxHash32 of `data` with `seed` (LZ4 frame header, block and content checksums).
pub fn xxhash32(data: &[u8], seed: u32) -> u32 {
    let (stripes, rest) = data.as_chunks::<16>();
    let mut h = if stripes.is_empty() {
        seed.wrapping_add(P32_5)
    } else {
        let mut v = [
            seed.wrapping_add(P32_1).wrapping_add(P32_2),
            seed.wrapping_add(P32_2),
            seed,
            seed.wrapping_sub(P32_1),
        ];
        for stripe in stripes {
            for (acc, lane) in v.iter_mut().zip(stripe.as_chunks::<4>().0) {
                *acc = xxh32_round(*acc, u32::from_le_bytes(*lane));
            }
        }
        let [v1, v2, v3, v4] = v;
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    };
    // The format folds the length in modulo 2^32.
    h = h.wrapping_add(data.len() as u32);
    let (words, tail) = rest.as_chunks::<4>();
    for w in words {
        h = h
            .wrapping_add(u32::from_le_bytes(*w).wrapping_mul(P32_3))
            .rotate_left(17)
            .wrapping_mul(P32_4);
    }
    for &b in tail {
        h = h
            .wrapping_add(u32::from(b).wrapping_mul(P32_5))
            .rotate_left(11)
            .wrapping_mul(P32_1);
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P32_2);
    h ^= h >> 13;
    h = h.wrapping_mul(P32_3);
    h ^ (h >> 16)
}

/// Adler-32 of `data` (zlib trailer, EWF descriptors, tables and stored chunks).
pub fn adler32(data: &[u8]) -> u32 {
    adler32_update(1, data)
}

/// Continues an Adler-32 (`adler32_update(adler32(a), b) == adler32(a ++ b)`).
pub fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    let (mut a, mut b) = (adler & 0xFFFF, adler >> 16);
    // 5552 is the largest block for which the sums cannot overflow 32 bits.
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn bitwise_reflected32(poly: u32, mut crc: u32, data: &[u8]) -> u32 {
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ poly
                } else {
                    crc >> 1
                };
            }
        }
        crc
    }

    #[test]
    fn crc_check_values() {
        let check = b"123456789";
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(check), 0xE306_9283);
        assert_eq!(crc32_ieee(check), 0xCBF4_3926);
        assert_eq!(crc32_bzip2(check), 0xFC89_1918);
        assert_eq!(crc64_ecma182(check), 0x6C40_DF5F_0B49_7347);
        assert_eq!(crc64_xz(check), 0x995D_C9BB_DF19_39FA);
        // iSCSI (RFC 3720 B.4) CRC-32C vectors.
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0..32u8).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
        // Raw updates and the inversion conventions.
        assert_eq!(
            crc32_finalize(crc32c_update(CRC32_INIT, check)),
            0xE306_9283
        );
        assert_eq!(
            crc64_ecma182_update(!0, check) ^ !0,
            0x62EC_59E3_F1A4_F00A // CRC-64/WE
        );
    }

    #[test]
    fn slicing_matches_bitwise_and_append() {
        let data: Vec<u8> = (0..1031u32).map(|i| (i * 31 + 7) as u8).collect();
        for split in [0usize, 1, 7, 8, 9, 500, 1031] {
            let (a, b) = data.split_at(split);
            assert_eq!(crc32c_append(crc32c(a), b), crc32c(&data));
            assert_eq!(crc32_ieee_append(crc32_ieee(a), b), crc32_ieee(&data));
            assert_eq!(adler32_update(adler32(a), b), adler32(&data));
        }
        for len in 0..40 {
            let d = &data[..len];
            assert_eq!(
                crc32c_update(0x1234_5678, d),
                bitwise_reflected32(CRC32C_POLY, 0x1234_5678, d)
            );
            assert_eq!(
                crc32_ieee_update(!0, d),
                bitwise_reflected32(CRC32_IEEE_POLY, !0, d)
            );
        }
    }

    #[test]
    fn xxhash_vectors() {
        assert_eq!(xxhash64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxhash64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxhash64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
        assert_eq!(
            xxhash64(b"Nobody inspects the spammish repetition", 0),
            0xFBCE_A83C_8A37_8BF1
        );
        assert_eq!(xxhash32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxhash32(b"a", 0), 0x550D_7456);
        assert_eq!(xxhash32(b"abc", 0), 0x32D1_53FF);
        assert_eq!(
            xxhash32(b"Nobody inspects the spammish repetition", 0),
            0xE229_3B2F
        );
    }

    #[test]
    fn adler32_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let big = vec![0xFFu8; 100_000];
        let (mut a, mut b) = (1u64, 0u64);
        for &x in &big {
            a = (a + u64::from(x)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(adler32(&big), ((b << 16) | a) as u32);
    }
}
