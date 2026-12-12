//! Key-derivation functions used by filesystem-native encryption:
//!
//! - [`pbkdf2`]: PBKDF2-HMAC-SHA1 / SHA-256 / SHA-512 (ZFS passphrases use SHA-1).
//! - [`scrypt`]: scrypt (RFC 7914), as used by bcachefs passphrases.
//! - [`hkdf_sha256`] / [`hkdf_sha512`]: HKDF (RFC 5869); ZFS derives every block's
//!   encryption key with HKDF-SHA512 from the dataset master key and the block's salt.
//!
//! Work factors read from disk are bounded before any memory is allocated, so a hostile
//! header fails cleanly instead of exhausting memory. Outputs are [`Zeroizing`].

use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::primitives::{self, HashAlg};

/// The PRF of [`pbkdf2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    /// HMAC-SHA1.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// PBKDF2 (RFC 8018) with `iterations` rounds of `prf` (1 ..= 100 000 000 iterations,
/// 1 ..= 1024 output bytes).
pub fn pbkdf2(
    prf: Prf,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let h = match prf {
        Prf::Sha1 => HashAlg::Sha1,
        Prf::Sha256 => HashAlg::Sha256,
        Prf::Sha512 => HashAlg::Sha512,
    };
    primitives::pbkdf2(h, password, salt, iterations, out_len)
}

/// Largest scrypt memory (`128 · r · N` bytes) accepted: 1 GiB.
pub const MAX_SCRYPT_MEMORY: u64 = 1 << 30;
/// Largest scrypt work (`p · r · N` BlockMix rounds of 128 bytes each, times two).
pub const MAX_SCRYPT_WORK: u64 = 1 << 32;

/// Salsa20/8 core (RFC 7914 §3), in place on 16 little-endian words.
#[allow(clippy::indexing_slicing)] // fixed-size state, constant indices
fn salsa20_8(b: &mut [u32; 16]) {
    let mut x = *b;
    macro_rules! r {
        ($a:expr, $b:expr, $c:expr, $n:expr) => {
            x[$a] ^= x[$b].wrapping_add(x[$c]).rotate_left($n)
        };
    }
    for _ in 0..4 {
        r!(4, 0, 12, 7);
        r!(8, 4, 0, 9);
        r!(12, 8, 4, 13);
        r!(0, 12, 8, 18);
        r!(9, 5, 1, 7);
        r!(13, 9, 5, 9);
        r!(1, 13, 9, 13);
        r!(5, 1, 13, 18);
        r!(14, 10, 6, 7);
        r!(2, 14, 10, 9);
        r!(6, 2, 14, 13);
        r!(10, 6, 2, 18);
        r!(3, 15, 11, 7);
        r!(7, 3, 15, 9);
        r!(11, 7, 3, 13);
        r!(15, 11, 7, 18);
        r!(1, 0, 3, 7);
        r!(2, 1, 0, 9);
        r!(3, 2, 1, 13);
        r!(0, 3, 2, 18);
        r!(6, 5, 4, 7);
        r!(7, 6, 5, 9);
        r!(4, 7, 6, 13);
        r!(5, 4, 7, 18);
        r!(11, 10, 9, 7);
        r!(8, 11, 10, 9);
        r!(9, 8, 11, 13);
        r!(10, 9, 8, 18);
        r!(12, 15, 14, 7);
        r!(13, 12, 15, 9);
        r!(14, 13, 12, 13);
        r!(15, 14, 13, 18);
    }
    for (o, i) in b.iter_mut().zip(x.iter()) {
        *o = o.wrapping_add(*i);
    }
    x.zeroize();
}

/// scryptBlockMix (RFC 7914 §4) of `input` (`2r` 64-byte blocks as words) into `out`.
fn block_mix(input: &[u32], out: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    if let Some(last) = input.get((2 * r - 1) * 16..2 * r * 16) {
        x.copy_from_slice(last);
    }
    for (i, blk) in input.chunks_exact(16).enumerate() {
        for (a, b) in x.iter_mut().zip(blk) {
            *a ^= b;
        }
        salsa20_8(&mut x);
        // Even blocks go to the first half, odd blocks to the second.
        let dst = (i / 2 + (i % 2) * r) * 16;
        if let Some(d) = out.get_mut(dst..dst + 16) {
            d.copy_from_slice(&x);
        }
    }
    x.zeroize();
}

/// scryptROMix (RFC 7914 §5) in place on one `128 · r`-byte block of words.
fn ro_mix(b: &mut [u32], r: usize, n: usize, v: &mut [u32]) {
    let words = 32 * r;
    let mut x = b.to_vec();
    let mut y = vec![0u32; words];
    for i in 0..n {
        if let Some(slot) = v.get_mut(i * words..(i + 1) * words) {
            slot.copy_from_slice(&x);
        }
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    for _ in 0..n {
        let j = x.get((2 * r - 1) * 16).copied().unwrap_or(0) as usize & (n - 1);
        if let Some(vj) = v.get(j * words..(j + 1) * words) {
            for (a, b) in x.iter_mut().zip(vj) {
                *a ^= b;
            }
        }
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    b.copy_from_slice(&x);
    x.zeroize();
    y.zeroize();
}

/// scrypt (RFC 7914) with cost `N = 2^log_n`, block size `r` and parallelism `p`.
///
/// Memory and work are bounded ([`MAX_SCRYPT_MEMORY`], [`MAX_SCRYPT_WORK`]); larger
/// parameters are refused as [`CryptoError::Unsupported`].
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    log_n: u32,
    r: u32,
    p: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if log_n == 0 || log_n >= 63 || r == 0 || p == 0 || out_len == 0 || out_len > 1024 {
        return Err(CryptoError::Corrupt(format!(
            "scrypt parameters out of range (log2 N {log_n}, r {r}, p {p}, {out_len} bytes)"
        )));
    }
    let n = 1u64 << log_n;
    let block = 128u64 * u64::from(r);
    let memory = block.saturating_mul(n);
    let work = memory.saturating_mul(u64::from(p)) / 64;
    if memory > MAX_SCRYPT_MEMORY || work > MAX_SCRYPT_WORK || u64::from(p) * block > 1 << 30 {
        return Err(CryptoError::Unsupported(format!(
            "scrypt cost (N 2^{log_n}, r {r}, p {p}) exceeds the safety limits"
        )));
    }
    let (r, p, n) = (r as usize, p as usize, n as usize);
    let block = block as usize;
    let mut b = Zeroizing::new(vec![0u8; p * block]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);
    let mut words = Zeroizing::new(vec![0u32; block / 4]);
    let mut v = Zeroizing::new(vec![0u32; n * block / 4]);
    for chunk in b.chunks_exact_mut(block) {
        for (w, c) in words.iter_mut().zip(chunk.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        ro_mix(&mut words, r, n, &mut v);
        for (w, c) in words.iter().zip(chunk.chunks_exact_mut(4)) {
            c.copy_from_slice(&w.to_le_bytes());
        }
    }
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, &b, 1, &mut out);
    Ok(out)
}

macro_rules! hkdf_impl {
    ($name:ident, $hash:ty, $len:expr, $doc:expr) => {
        #[doc = $doc]
        pub fn $name(
            ikm: &[u8],
            salt: &[u8],
            info: &[u8],
            out_len: usize,
        ) -> Result<Zeroizing<Vec<u8>>> {
            if out_len == 0 || out_len > 255 * $len {
                return Err(CryptoError::Corrupt(format!(
                    "HKDF output of {out_len} bytes"
                )));
            }
            let bad = |_| CryptoError::Corrupt("HKDF key".into());
            let zeros = [0u8; $len];
            let mut ex =
                <Hmac<$hash> as Mac>::new_from_slice(if salt.is_empty() { &zeros } else { salt })
                    .map_err(bad)?;
            ex.update(ikm);
            let prk = Zeroizing::new(ex.finalize().into_bytes().to_vec());
            let mut out = Zeroizing::new(Vec::with_capacity(out_len + $len));
            let mut t: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            let mut i = 1u8;
            while out.len() < out_len {
                let mut m = <Hmac<$hash> as Mac>::new_from_slice(&prk).map_err(bad)?;
                m.update(&t);
                m.update(info);
                m.update(&[i]);
                t = Zeroizing::new(m.finalize().into_bytes().to_vec());
                out.extend_from_slice(&t);
                i = i.wrapping_add(1);
            }
            out.truncate(out_len);
            Ok(out)
        }
    };
}

hkdf_impl!(
    hkdf_sha256,
    Sha256,
    32,
    "HKDF-SHA256 (RFC 5869): extract with `salt` (empty: zeros), expand with `info`."
);
hkdf_impl!(
    hkdf_sha512,
    Sha512,
    64,
    "HKDF-SHA512 (RFC 5869): extract with `salt` (empty: zeros), expand with `info`."
);

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn salsa20_8_rfc7914_vector() {
        // RFC 7914 §8.
        let input = unhex(
            "7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d\
             ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e",
        );
        let mut w = [0u32; 16];
        for (i, c) in input.chunks(4).enumerate() {
            w[i] = u32::from_le_bytes(c.try_into().unwrap());
        }
        salsa20_8(&mut w);
        let out: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        assert_eq!(
            out,
            unhex(
                "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29\
                 b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81"
            )
        );
    }

    #[test]
    fn scrypt_rfc7914_vectors() {
        // §12, vectors 1 and 2 (vector 2 is the bcachefs-sized N = 1024, r = 8).
        assert_eq!(
            &scrypt(b"", b"", 4, 1, 1, 64).unwrap()[..],
            &unhex(
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
                 fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
            )[..]
        );
        assert_eq!(
            &scrypt(b"password", b"NaCl", 10, 8, 16, 64).unwrap()[..],
            &unhex(
                "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
                 2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
            )[..]
        );
    }

    #[test]
    fn scrypt_refuses_hostile_costs() {
        assert!(matches!(
            scrypt(b"pw", b"salt", 40, 8, 1, 32),
            Err(CryptoError::Unsupported(_))
        ));
        assert!(matches!(
            scrypt(b"pw", b"salt", 0, 8, 1, 32),
            Err(CryptoError::Corrupt(_))
        ));
    }

    #[test]
    fn hkdf_rfc5869_and_sha512_vectors() {
        // RFC 5869 test case 1 (SHA-256).
        let okm = hkdf_sha256(
            &unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            &unhex("000102030405060708090a0b0c"),
            &unhex("f0f1f2f3f4f5f6f7f8f9"),
            42,
        )
        .unwrap();
        assert_eq!(
            &okm[..],
            &unhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )[..]
        );
        // RFC 5869 test case 3 (SHA-256, empty salt and info).
        let okm = hkdf_sha256(
            &unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            b"",
            b"",
            42,
        )
        .unwrap();
        assert_eq!(
            &okm[..],
            &unhex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8"
            )[..]
        );
        // HKDF-SHA512 as ZFS uses it (no salt, the block salt as info), cross-checked
        // with pyca/cryptography.
        let okm = hkdf_sha512(&[0x42; 32], b"", &unhex("0102030405060708"), 32).unwrap();
        assert_eq!(&okm[..], &unhex(HKDF_SHA512_ZFS_PROFILE)[..]);
    }

    /// `HKDF(SHA512, length=32, salt=None, info=0102030405060708).derive(b"\x42"*32)`.
    const HKDF_SHA512_ZFS_PROFILE: &str =
        "0db742afbfdb1c116e3de15e96563d607d0108c385c03a1e5d3754fa1566d9e1";

    #[test]
    fn pbkdf2_public_wrapper() {
        // RFC 6070 #2.
        assert_eq!(
            &pbkdf2(Prf::Sha1, b"password", b"salt", 2, 20).unwrap()[..],
            &unhex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")[..]
        );
    }
}
