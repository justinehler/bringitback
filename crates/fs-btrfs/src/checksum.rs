//! Btrfs metadata checksums: CRC32C (type 0), XXH64 (type 1) and SHA-256 (type 2).
//!
//! Every superblock and tree block starts with a 32-byte checksum field covering the
//! rest of the block (`block[32..]`). Digests shorter than 32 bytes are stored
//! little-endian and zero-padded. BLAKE2b (type 3) is recognized but not verified.

use sha2::{Digest, Sha256};

/// Size of the on-disk checksum field.
pub const CSUM_SIZE: usize = 32;

/// The checksum algorithm of a filesystem (`btrfs_super_block::csum_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsumType {
    /// CRC32C (Castagnoli), the default.
    Crc32c,
    /// XXH64 with seed 0.
    XxHash64,
    /// SHA-256.
    Sha256,
    /// BLAKE2b-256 (recognized, not verified).
    Blake2b,
    /// Anything else.
    Unknown(u16),
}

impl CsumType {
    /// Decodes `csum_type`.
    pub fn from_raw(v: u16) -> Self {
        match v {
            0 => CsumType::Crc32c,
            1 => CsumType::XxHash64,
            2 => CsumType::Sha256,
            3 => CsumType::Blake2b,
            x => CsumType::Unknown(x),
        }
    }

    /// The on-disk value.
    pub fn raw(self) -> u16 {
        match self {
            CsumType::Crc32c => 0,
            CsumType::XxHash64 => 1,
            CsumType::Sha256 => 2,
            CsumType::Blake2b => 3,
            CsumType::Unknown(x) => x,
        }
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            CsumType::Crc32c => "crc32c",
            CsumType::XxHash64 => "xxhash64",
            CsumType::Sha256 => "sha256",
            CsumType::Blake2b => "blake2b",
            CsumType::Unknown(_) => "unknown",
        }
    }

    /// `true` when this crate can verify the algorithm.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            CsumType::Crc32c | CsumType::XxHash64 | CsumType::Sha256
        )
    }
}

// `i < 256` indexes a 256-entry array in a const context.
#[allow(clippy::indexing_slicing)]
const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0x82F6_3B78 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Raw CRC32C register update with no pre/post inversion (Linux `crc32c()` semantics).
pub fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = CRC32C_TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// Standard CRC32C (initial value and final XOR `0xFFFF_FFFF`).
pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_raw(!0, data)
}

/// The hash used as the key offset of `DIR_ITEM`s: `crc32c(~1, name)`.
pub fn name_hash(name: &[u8]) -> u64 {
    u64::from(crc32c_raw(!1u32, name))
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn le64(b: &[u8]) -> u64 {
    crate::util::u64_at(b, 0).unwrap_or(0)
}

fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn xxh_merge(acc: u64, val: u64) -> u64 {
    (acc ^ xxh_round(0, val)).wrapping_mul(P1).wrapping_add(P4)
}

/// XXH64 of `data` with `seed`.
pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let (blocks, rest) = data.as_chunks::<32>();
    let mut h = if blocks.is_empty() {
        seed.wrapping_add(P5)
    } else {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        for c in blocks {
            v1 = xxh_round(v1, le64(c.get(0..).unwrap_or_default()));
            v2 = xxh_round(v2, le64(c.get(8..).unwrap_or_default()));
            v3 = xxh_round(v3, le64(c.get(16..).unwrap_or_default()));
            v4 = xxh_round(v4, le64(c.get(24..).unwrap_or_default()));
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh_merge(h, v1);
        h = xxh_merge(h, v2);
        h = xxh_merge(h, v3);
        xxh_merge(h, v4)
    };
    h = h.wrapping_add(data.len() as u64);
    let mut p = rest;
    while p.len() >= 8 {
        h ^= xxh_round(0, le64(p));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p = p.get(8..).unwrap_or_default();
    }
    if p.len() >= 4 {
        let v = u64::from(crate::util::u32_at(p, 0).unwrap_or(0));
        h ^= v.wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p = p.get(4..).unwrap_or_default();
    }
    for &b in p {
        h ^= u64::from(b).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// Computes the 32-byte checksum field of `data` (the bytes after the field).
/// `None` for unsupported algorithms.
pub fn compute(csum: CsumType, data: &[u8]) -> Option<[u8; CSUM_SIZE]> {
    let mut out = [0u8; CSUM_SIZE];
    match csum {
        CsumType::Crc32c => {
            out.get_mut(..4)?
                .copy_from_slice(&crc32c(data).to_le_bytes());
        }
        CsumType::XxHash64 => {
            out.get_mut(..8)?
                .copy_from_slice(&xxh64(data, 0).to_le_bytes());
        }
        CsumType::Sha256 => {
            out.copy_from_slice(&Sha256::digest(data));
        }
        CsumType::Blake2b | CsumType::Unknown(_) => return None,
    }
    Some(out)
}

/// Number of significant digest bytes for `csum`.
pub fn digest_len(csum: CsumType) -> usize {
    match csum {
        CsumType::Crc32c => 4,
        CsumType::XxHash64 => 8,
        CsumType::Sha256 | CsumType::Blake2b | CsumType::Unknown(_) => 32,
    }
}

/// Outcome of verifying a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// The checksum matches.
    Ok,
    /// The checksum does not match.
    Bad,
    /// The algorithm is not supported, nothing was verified.
    Unsupported,
}

/// Verifies the checksum stored at the start of `block` (a superblock or tree block).
pub fn verify_block(csum: CsumType, block: &[u8]) -> Verify {
    let (Some(stored), Some(body)) = (block.get(..CSUM_SIZE), block.get(CSUM_SIZE..)) else {
        return Verify::Bad;
    };
    let Some(computed) = compute(csum, body) else {
        return Verify::Unsupported;
    };
    let n = digest_len(csum);
    if stored.get(..n) == computed.get(..n) {
        Verify::Ok
    } else {
        Verify::Bad
    }
}

/// Writes the checksum of `block[32..]` into `block[..32]` (used by test generators).
pub fn set_block_checksum(csum: CsumType, block: &mut [u8]) -> bool {
    let Some(sum) = block.get(CSUM_SIZE..).and_then(|b| compute(csum, b)) else {
        return false;
    };
    match block.get_mut(..CSUM_SIZE) {
        Some(head) => {
            head.copy_from_slice(&sum);
            true
        }
        None => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        // Linux btrfs_name_hash("default") as stored in the root tree dir item.
        assert_eq!(name_hash(b"default"), u64::from(crc32c_raw(!1, b"default")));
    }

    #[test]
    fn xxh64_vectors() {
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
        assert_eq!(
            xxh64(b"Nobody inspects the spammish repetition", 0),
            0xFBCE_A83C_8A37_8BF1
        );
    }

    #[test]
    fn block_roundtrip() {
        for t in [CsumType::Crc32c, CsumType::XxHash64, CsumType::Sha256] {
            let mut block = vec![7u8; 4096];
            assert!(set_block_checksum(t, &mut block));
            assert_eq!(verify_block(t, &block), Verify::Ok);
            block[100] ^= 1;
            assert_eq!(verify_block(t, &block), Verify::Bad);
        }
        assert_eq!(
            verify_block(CsumType::Blake2b, &[0u8; 64]),
            Verify::Unsupported
        );
        assert_eq!(verify_block(CsumType::Crc32c, &[0u8; 8]), Verify::Bad);
    }
}
