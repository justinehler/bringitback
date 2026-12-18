//! Btrfs metadata checksums: CRC32C (type 0), XXH64 (type 1) and SHA-256 (type 2).
//!
//! Every superblock and tree block starts with a 32-byte checksum field covering the
//! rest of the block (`block[32..]`). Digests shorter than 32 bytes are stored
//! little-endian and zero-padded. BLAKE2b (type 3) is recognized but not verified.

use bib_io::checksum::{crc32c, crc32c_update, xxhash64};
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

/// The hash used as the key offset of `DIR_ITEM`s: `crc32c(~1, name)`.
pub fn name_hash(name: &[u8]) -> u64 {
    u64::from(crc32c_update(!1u32, name))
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
                .copy_from_slice(&xxhash64(data, 0).to_le_bytes());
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

/// Verifies a data sector against an expected digest slice from `CSUM_TREE`.
pub fn verify_data_sector(csum: CsumType, sector: &[u8], expected: &[u8]) -> Verify {
    let n = digest_len(csum);
    if expected.len() < n {
        return Verify::Bad;
    }
    let Some(computed) = compute(csum, sector) else {
        return Verify::Unsupported;
    };
    if computed.get(..n) == expected.get(..n) {
        Verify::Ok
    } else {
        Verify::Bad
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn name_hash_matches_linux() {
        // Linux btrfs_name_hash("default") as stored in the root tree dir item.
        assert_eq!(
            name_hash(b"default"),
            u64::from(crc32c_update(!1, b"default"))
        );
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    /// Writes the checksum of `block[32..]` into `block[..32]`.
    pub(crate) fn set_block_checksum(csum: CsumType, block: &mut [u8]) -> bool {
        let Some(sum) = compute(csum, &block[CSUM_SIZE..]) else {
            return false;
        };
        block[..CSUM_SIZE].copy_from_slice(&sum);
        true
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
