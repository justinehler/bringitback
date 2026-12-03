//! ZFS block checksums: Fletcher-2, Fletcher-4, SHA-256 and SHA-512/256, plus the
//! self-describing *embedded* checksums (`zio_eck_t`) of vdev labels, uberblocks and
//! gang headers.
//!
//! A checksum is four 64-bit words. Fletcher sums are computed over the block's native
//! words (read in the block's byte order); SHA digests are stored as four big-endian
//! words.

use sha2::{Digest, Sha256, Sha512_256};

use crate::bytes::{put, Endian};

/// Four checksum words.
pub type Cksum = [u64; 4];

/// `enum zio_checksum` values.
pub mod kind {
    /// Inherit (never valid on disk).
    pub const INHERIT: u8 = 0;
    /// "on" (resolved before writing).
    pub const ON: u8 = 1;
    /// Checksum disabled.
    pub const OFF: u8 = 2;
    /// Embedded SHA-256 of labels / uberblocks.
    pub const LABEL: u8 = 3;
    /// Embedded SHA-256 of gang headers.
    pub const GANG_HEADER: u8 = 4;
    /// ZIL (embedded Fletcher-2).
    pub const ZILOG: u8 = 5;
    /// Fletcher-2.
    pub const FLETCHER_2: u8 = 6;
    /// Fletcher-4 (the default).
    pub const FLETCHER_4: u8 = 7;
    /// SHA-256.
    pub const SHA256: u8 = 8;
    /// ZIL (embedded Fletcher-4).
    pub const ZILOG2: u8 = 9;
    /// No parity (no checksum).
    pub const NOPARITY: u8 = 10;
    /// SHA-512/256.
    pub const SHA512: u8 = 11;
    /// Skein.
    pub const SKEIN: u8 = 12;
    /// Edon-R.
    pub const EDONR: u8 = 13;
    /// BLAKE3.
    pub const BLAKE3: u8 = 14;
}

/// Display name of a checksum algorithm.
pub fn name(k: u8) -> &'static str {
    match k {
        kind::INHERIT => "inherit",
        kind::ON => "on",
        kind::OFF => "off",
        kind::LABEL => "label",
        kind::GANG_HEADER => "gang_header",
        kind::ZILOG => "zilog",
        kind::FLETCHER_2 => "fletcher2",
        kind::FLETCHER_4 => "fletcher4",
        kind::SHA256 => "sha256",
        kind::ZILOG2 => "zilog2",
        kind::NOPARITY => "noparity",
        kind::SHA512 => "sha512",
        kind::SKEIN => "skein",
        kind::EDONR => "edonr",
        kind::BLAKE3 => "blake3",
        _ => "unknown",
    }
}

/// Result of verifying a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// The checksum matches.
    Ok,
    /// The checksum does not match.
    Mismatch,
    /// The algorithm is disabled or not implemented (Skein, Edon-R, BLAKE3).
    Unchecked,
}

/// Fletcher-2 over 64-bit words in `e` byte order.
pub fn fletcher2(data: &[u8], e: Endian) -> Cksum {
    let (mut a0, mut a1, mut b0, mut b1) = (0u64, 0u64, 0u64, 0u64);
    for c in data.as_chunks::<16>().0 {
        a0 = a0.wrapping_add(e.u64(c, 0));
        a1 = a1.wrapping_add(e.u64(c, 8));
        b0 = b0.wrapping_add(a0);
        b1 = b1.wrapping_add(a1);
    }
    [a0, a1, b0, b1]
}

/// Fletcher-4 over 32-bit words in `e` byte order.
pub fn fletcher4(data: &[u8], e: Endian) -> Cksum {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for w in data.as_chunks::<4>().0 {
        a = a.wrapping_add(u64::from(e.u32(w, 0)));
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

fn be_words(digest: &[u8]) -> Cksum {
    let mut out = [0u64; 4];
    for (i, w) in out.iter_mut().enumerate() {
        *w = Endian::Big.u64(digest, i * 8);
    }
    out
}

/// SHA-256 as four big-endian words.
pub fn sha256(data: &[u8]) -> Cksum {
    be_words(&Sha256::digest(data))
}

/// SHA-512/256 as four big-endian words.
pub fn sha512_256(data: &[u8]) -> Cksum {
    be_words(&Sha512_256::digest(data))
}

/// Computes checksum `k` of `data` whose words are in `e` order; `None` when the
/// algorithm is disabled or not implemented.
pub fn compute(k: u8, data: &[u8], e: Endian) -> Option<Cksum> {
    match k {
        kind::FLETCHER_2 | kind::ZILOG => Some(fletcher2(data, e)),
        kind::FLETCHER_4 | kind::ZILOG2 | kind::ON => Some(fletcher4(data, e)),
        kind::SHA256 | kind::LABEL | kind::GANG_HEADER => Some(sha256(data)),
        kind::SHA512 => Some(sha512_256(data)),
        _ => None,
    }
}

/// Verifies `data` against `expected`. With `mac_only` (encrypted / authenticated
/// blocks, whose last two words hold a MAC) only the first two words are compared.
pub fn verify(k: u8, data: &[u8], e: Endian, expected: &Cksum, mac_only: bool) -> Verify {
    match compute(k, data, e) {
        None => Verify::Unchecked,
        Some(c) => {
            let n = if mac_only { 2 } else { 4 };
            if c.get(..n) == expected.get(..n) {
                Verify::Ok
            } else {
                Verify::Mismatch
            }
        }
    }
}

/// `ZEC_MAGIC` of an embedded checksum trailer.
pub const ZEC_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
/// Size of a `zio_eck_t` trailer (magic + four words).
pub const ECK_SIZE: usize = 40;

/// Verifies a block that carries an embedded SHA-256 trailer in its last 40 bytes,
/// computed with `verifier` in place of the stored checksum. Returns the block's byte
/// order on success.
pub fn verify_embedded(block: &[u8], verifier: &Cksum) -> Option<Endian> {
    let tail = block.len().checked_sub(ECK_SIZE)?;
    let magic_le = Endian::Little.u64(block, tail);
    let e = if magic_le == ZEC_MAGIC {
        Endian::Little
    } else if magic_le == ZEC_MAGIC.swap_bytes() {
        Endian::Big
    } else {
        return None;
    };
    let mut expected = [0u64; 4];
    for (i, w) in expected.iter_mut().enumerate() {
        *w = e.u64(block, tail + 8 + i * 8);
    }
    let mut copy = block.to_vec();
    for (i, w) in verifier.iter().enumerate() {
        put(&mut copy, tail + 8 + i * 8, &e.put_u64(*w));
    }
    (sha256(&copy) == expected).then_some(e)
}

/// Writes an embedded SHA-256 trailer into `block` (test image generators).
pub fn seal_embedded(block: &mut [u8], verifier: &Cksum, e: Endian) {
    let Some(tail) = block.len().checked_sub(ECK_SIZE) else {
        return;
    };
    put(block, tail, &e.put_u64(ZEC_MAGIC));
    for (i, w) in verifier.iter().enumerate() {
        put(block, tail + 8 + i * 8, &e.put_u64(*w));
    }
    let c = sha256(block);
    for (i, w) in c.iter().enumerate() {
        put(block, tail + 8 + i * 8, &e.put_u64(*w));
    }
}

/// Verifier of label / uberblock checksums: the block's absolute device offset.
pub fn label_verifier(offset: u64) -> Cksum {
    [offset, 0, 0, 0]
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // SHA-256("abc")
        assert_eq!(
            sha256(b"abc")[0],
            0xba78_16bf_8f01_cfea,
            "SHA-256 words are big-endian"
        );
        let data: Vec<u8> = (0..64u8).collect();
        let f4 = fletcher4(&data, Endian::Little);
        // a = sum of the 16 LE words.
        let a: u64 = data
            .chunks(4)
            .map(|c| u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
            .sum();
        assert_eq!(f4[0], a);
        // Byte-swapped data with the swapped reader gives the same sums.
        let swapped: Vec<u8> = data
            .chunks(4)
            .flat_map(|c| [c[3], c[2], c[1], c[0]])
            .collect();
        assert_eq!(fletcher4(&swapped, Endian::Big), f4);
        let f2 = fletcher2(&data, Endian::Little);
        assert_eq!(
            f2[0],
            0x0706_0504_0302_0100
                + 0x1716_1514_1312_1110
                + 0x2726_2524_2322_2120
                + 0x3736_3534_3332_3130
        );
        assert_eq!(
            verify(kind::FLETCHER_4, &data, Endian::Little, &f4, false),
            Verify::Ok
        );
        assert_eq!(
            verify(kind::FLETCHER_2, &data, Endian::Little, &f4, false),
            Verify::Mismatch
        );
        assert_eq!(
            verify(kind::SKEIN, &data, Endian::Little, &f4, false),
            Verify::Unchecked
        );
    }

    #[test]
    fn embedded_roundtrip() {
        for e in [Endian::Little, Endian::Big] {
            let mut block = vec![7u8; 1024];
            seal_embedded(&mut block, &label_verifier(0x2_0000), e);
            assert_eq!(verify_embedded(&block, &label_verifier(0x2_0000)), Some(e));
            assert_eq!(verify_embedded(&block, &label_verifier(0x2_0400)), None);
            block[3] ^= 1;
            assert_eq!(verify_embedded(&block, &label_verifier(0x2_0000)), None);
        }
    }
}
