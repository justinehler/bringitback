//! APFS object checksums (Fletcher-64 variant from the Apple File System Reference).
//!
//! Every APFS object begins with an `obj_phys_t` whose first eight bytes (`o_cksum`) hold
//! a Fletcher-64 checksum computed over the rest of the object (bytes `8..block_size`),
//! treating it as an array of little-endian 32-bit words, with sums taken modulo
//! `2^32 - 1`.

const MOD: u64 = 0xFFFF_FFFF;
/// Number of words that can be summed before 64-bit accumulators must be reduced.
/// With both sums below 2^32 at chunk start, after `n` words sum2 < 2^32 * (1 + n + n^2/2),
/// which stays below 2^64 for n = 4096.
const CHUNK_WORDS: usize = 4096;

/// Computes the raw Fletcher-64 checksum of `data` as Apple does, returning the value that
/// would be stored in `o_cksum`. Trailing bytes that do not form a whole 32-bit word are
/// ignored (APFS objects are always a multiple of 4 bytes long).
pub fn fletcher64(data: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for chunk in data.chunks(CHUNK_WORDS * 4) {
        for &word in chunk.as_chunks::<4>().0 {
            sum1 += u64::from(u32::from_le_bytes(word));
            sum2 += sum1;
        }
        sum1 %= MOD;
        sum2 %= MOD;
    }
    let c1 = MOD - ((sum1 + sum2) % MOD);
    let c2 = MOD - ((sum1 + c1) % MOD);
    (c2 << 32) | c1
}

/// Computes the checksum of an APFS object block (over bytes `8..`).
/// Returns `None` if the block is too small to hold an object header.
pub fn compute_block_checksum(block: &[u8]) -> Option<u64> {
    block.get(8..).map(fletcher64)
}

/// Verifies the Fletcher-64 checksum stored in the first eight bytes of an object.
///
/// Blocks shorter than an object header, and all-zero blocks, never verify.
pub fn verify_block_checksum(block: &[u8]) -> bool {
    let Some(stored) = block.get(..8) else {
        return false;
    };
    let mut s = [0u8; 8];
    s.copy_from_slice(stored);
    let stored = u64::from_le_bytes(s);
    match compute_block_checksum(block) {
        Some(c) => c == stored && block.len() >= 32,
        None => false,
    }
}

/// Computes and stores the checksum of an object in place (used by fixture generators).
pub fn set_block_checksum(block: &mut [u8]) {
    if let Some(c) = compute_block_checksum(block) {
        if let Some(dst) = block.get_mut(..8) {
            dst.copy_from_slice(&c.to_le_bytes());
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn naive(data: &[u8]) -> u64 {
        let mut sum1: u64 = 0;
        let mut sum2: u64 = 0;
        for &w in data.as_chunks::<4>().0 {
            let w = u32::from_le_bytes(w) as u64;
            sum1 = (sum1 + w) % MOD;
            sum2 = (sum2 + sum1) % MOD;
        }
        let c1 = MOD - ((sum1 + sum2) % MOD);
        let c2 = MOD - ((sum1 + c1) % MOD);
        (c2 << 32) | c1
    }

    #[test]
    fn matches_naive_reference() {
        let mut x: u32 = 0x1234_5678;
        for len in [0usize, 4, 8, 64, 4096, 16384, 65536, 70000] {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            assert_eq!(fletcher64(&data), naive(&data), "len {len}");
            let ff = vec![0xFFu8; len];
            assert_eq!(fletcher64(&ff), naive(&ff), "ff len {len}");
        }
    }

    #[test]
    fn roundtrip_and_zero_block() {
        let mut block = vec![0u8; 4096];
        assert!(!verify_block_checksum(&block));
        block[32..36].copy_from_slice(b"NXSB");
        set_block_checksum(&mut block);
        assert!(verify_block_checksum(&block));
        block[100] ^= 1;
        assert!(!verify_block_checksum(&block));
        assert!(!verify_block_checksum(&[1, 2, 3]));
    }
}
