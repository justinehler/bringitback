//! Cryptographic building blocks shared by every container format.
//!
//! The AES block cipher comes from the RustCrypto `aes` crate; the modes of operation
//! (XTS, CBC, ESSIV IV generation, CCM) are implemented here so they can be audited in
//! one place. Key-derivation functions are PBKDF2 (`pbkdf2` crate) and Argon2 (`argon2`
//! crate). Every key schedule is wiped on drop by the `aes` crate's `zeroize` feature and
//! intermediate key buffers are wrapped in [`Zeroizing`].

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};

/// AES with a 128-, 192- or 256-bit key.
#[derive(Clone)]
pub(crate) enum Aes {
    A128(Box<Aes128>),
    A192(Box<Aes192>),
    A256(Box<Aes256>),
}

impl std::fmt::Debug for Aes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aes{}(<redacted>)", self.bits())
    }
}

impl Aes {
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        let bad = |_| CryptoError::Corrupt("invalid AES key".into());
        Ok(match key.len() {
            16 => Self::A128(Box::new(Aes128::new_from_slice(key).map_err(bad)?)),
            24 => Self::A192(Box::new(Aes192::new_from_slice(key).map_err(bad)?)),
            32 => Self::A256(Box::new(Aes256::new_from_slice(key).map_err(bad)?)),
            n => return Err(CryptoError::Unsupported(format!("AES key of {n} bytes"))),
        })
    }

    pub(crate) fn bits(&self) -> u32 {
        match self {
            Self::A128(_) => 128,
            Self::A192(_) => 192,
            Self::A256(_) => 256,
        }
    }

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.encrypt_block(b),
            Self::A192(c) => c.encrypt_block(b),
            Self::A256(c) => c.encrypt_block(b),
        }
    }

    pub(crate) fn decrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.decrypt_block(b),
            Self::A192(c) => c.decrypt_block(b),
            Self::A256(c) => c.decrypt_block(b),
        }
    }
}

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// Multiplies an XTS tweak by α in GF(2^128) (little-endian convention).
fn gf_mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for b in t.iter_mut() {
        let next = *b >> 7;
        *b = (*b << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

/// An XTS-AES key (data key + tweak key).
#[derive(Clone, Debug)]
pub(crate) struct Xts {
    data: Aes,
    tweak: Aes,
}

impl Xts {
    /// `key1 || key2`: 32 bytes for XTS-AES-128, 64 for XTS-AES-256 (48 for AES-192).
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        if !matches!(key.len(), 32 | 48 | 64) {
            return Err(CryptoError::Unsupported(format!(
                "XTS key of {} bytes",
                key.len()
            )));
        }
        let (k1, k2) = key.split_at(key.len() / 2);
        Ok(Self {
            data: Aes::new(k1)?,
            tweak: Aes::new(k2)?,
        })
    }

    pub(crate) fn bits(&self) -> u32 {
        self.data.bits()
    }

    /// Processes one data unit (any multiple of 16 bytes) whose initial tweak is `iv`.
    pub(crate) fn process(&self, buf: &mut [u8], iv: [u8; 16], decrypt: bool) {
        let mut t = iv;
        self.tweak.encrypt(&mut t);
        for block in buf.as_chunks_mut::<16>().0 {
            xor16(block, &t);
            if decrypt {
                self.data.decrypt(block);
            } else {
                self.data.encrypt(block);
            }
            xor16(block, &t);
            gf_mul_alpha(&mut t);
        }
        t.zeroize();
    }
}

/// CBC decryption of whole blocks in place.
pub(crate) fn cbc_decrypt(aes: &Aes, iv: [u8; 16], buf: &mut [u8]) {
    let mut prev = iv;
    for block in buf.as_chunks_mut::<16>().0 {
        let ct = *block;
        aes.decrypt(block);
        xor16(block, &prev);
        prev = ct;
    }
}

/// CBC encryption of whole blocks in place (test fixtures only).
#[cfg(test)]
pub(crate) fn cbc_encrypt(aes: &Aes, iv: [u8; 16], buf: &mut [u8]) {
    let mut prev = iv;
    for block in buf.as_chunks_mut::<16>().0 {
        xor16(block, &prev);
        aes.encrypt(block);
        prev = *block;
    }
}

/// A 16-byte little-endian IV holding `n`.
pub(crate) fn le_iv(n: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&n.to_le_bytes());
    iv
}

/// Hash functions named by LUKS headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    pub(crate) fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(CryptoError::Unsupported(format!("hash {other}"))),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub(crate) fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn hash(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            Zeroizing::new(h.finalize().to_vec())
        }
        match self {
            Self::Sha1 => run::<Sha1>(parts),
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha512 => run::<Sha512>(parts),
        }
    }
}

/// Upper bound on PBKDF2 iterations accepted from disk (far above any real header).
pub(crate) const MAX_PBKDF2_ITERATIONS: u32 = 100_000_000;

/// PBKDF2-HMAC with the given hash.
pub(crate) fn pbkdf2(
    hash: HashAlg,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::Corrupt(format!(
            "PBKDF2 iteration count {iterations} out of range"
        )));
    }
    if out_len == 0 || out_len > 1024 {
        return Err(CryptoError::Corrupt(format!(
            "PBKDF2 output of {out_len} bytes"
        )));
    }
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    match hash {
        HashAlg::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iterations, &mut out),
        HashAlg::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out),
        HashAlg::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut out),
    }
    Ok(out)
}

/// Argon2 variant of a LUKS2 keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Argon2Kind {
    I,
    Id,
}

/// Largest Argon2 memory cost accepted from disk: 1 GiB (cryptsetup's default
/// ceiling). Larger costs are refused as unsupported instead of risking an
/// out-of-memory abort on a hostile header.
pub(crate) const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
/// Largest Argon2 time cost accepted from disk.
pub(crate) const MAX_ARGON2_TIME: u32 = 1000;

/// Argon2i / Argon2id (version 0x13).
pub(crate) fn argon2(
    kind: Argon2Kind,
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory_kib: u32,
    lanes: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if time == 0 || time > MAX_ARGON2_TIME || lanes == 0 {
        return Err(CryptoError::Corrupt(format!(
            "Argon2 parameters out of range (time {time}, memory {memory_kib} KiB, lanes {lanes})"
        )));
    }
    if memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(CryptoError::Unsupported(format!(
            "Argon2 memory cost of {memory_kib} KiB exceeds the {MAX_ARGON2_MEMORY_KIB} KiB \
             safety limit"
        )));
    }
    let params = argon2::Params::new(memory_kib, time, lanes.min(64), Some(out_len))
        .map_err(|e| CryptoError::Corrupt(format!("Argon2 parameters: {e}")))?;
    let alg = match kind {
        Argon2Kind::I => argon2::Algorithm::Argon2i,
        Argon2Kind::Id => argon2::Algorithm::Argon2id,
    };
    let a = argon2::Argon2::new(alg, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    a.hash_password_into(password, salt, &mut out)
        .map_err(|e| CryptoError::Corrupt(format!("Argon2: {e}")))?;
    Ok(out)
}

/// Total PBKDF2 iterations one unlock attempt may spend across every keyslot and
/// digest (two worst-case keyslots; real headers use a few million per slot).
pub(crate) const PBKDF2_BUDGET: u64 = 2 * MAX_PBKDF2_ITERATIONS as u64;
/// Total Argon2 work (time cost x memory KiB) one unlock attempt may spend: 16 GiB of
/// memory passes, e.g. four 1 GiB / 4-pass keyslots.
pub(crate) const ARGON2_BUDGET: u64 = 16 * 1024 * 1024;

/// Key-derivation work left for one unlock attempt. A hostile header listing many
/// expensive keyslots (or many digests per keyslot) fails cleanly once it is spent
/// instead of keeping the caller busy for hours.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KdfBudget {
    pbkdf2_left: u64,
    argon2_left: u64,
}

impl Default for KdfBudget {
    fn default() -> Self {
        Self {
            pbkdf2_left: PBKDF2_BUDGET,
            argon2_left: ARGON2_BUDGET,
        }
    }
}

impl KdfBudget {
    /// Charges `iterations` PBKDF2 rounds.
    /// Out-of-range counts are not charged: [`pbkdf2`] refuses them without work.
    pub(crate) fn pbkdf2(&mut self, iterations: u32) -> Result<()> {
        if iterations > MAX_PBKDF2_ITERATIONS {
            return Ok(());
        }
        self.pbkdf2_left = self
            .pbkdf2_left
            .checked_sub(u64::from(iterations))
            .ok_or_else(|| {
                CryptoError::Unsupported(
                    "key-derivation work budget exhausted (too many or too expensive \
                     PBKDF2 keyslots)"
                        .into(),
                )
            })?;
        Ok(())
    }

    /// Charges one Argon2 run.
    /// Out-of-range costs are not charged: [`argon2`] refuses them without work.
    pub(crate) fn argon2(&mut self, time: u32, memory_kib: u32) -> Result<()> {
        if time > MAX_ARGON2_TIME || memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Ok(());
        }
        let cost = u64::from(time).saturating_mul(u64::from(memory_kib));
        self.argon2_left = self.argon2_left.checked_sub(cost).ok_or_else(|| {
            CryptoError::Unsupported(
                "key-derivation work budget exhausted (too many or too expensive Argon2 \
                 keyslots)"
                    .into(),
            )
        })?;
        Ok(())
    }
}

/// The LUKS anti-forensic diffusion function.
fn af_diffuse(hash: HashAlg, buf: &mut [u8]) {
    let dl = hash.digest_len();
    for (i, chunk) in buf.chunks_mut(dl).enumerate() {
        let h = hash.hash(&[&(i as u32).to_be_bytes(), chunk]);
        let n = chunk.len();
        if let Some(src) = h.get(..n) {
            chunk.copy_from_slice(src);
        }
    }
}

/// Merges `stripes` anti-forensic stripes of `key_len` bytes back into the key (LUKS
/// `AF_merge`).
pub(crate) fn af_merge(
    material: &[u8],
    key_len: usize,
    stripes: usize,
    hash: HashAlg,
) -> Result<Zeroizing<Vec<u8>>> {
    let need = key_len
        .checked_mul(stripes)
        .ok_or_else(|| CryptoError::Corrupt("AF size overflows".into()))?;
    if stripes == 0 || material.len() < need {
        return Err(CryptoError::Corrupt("truncated AF key material".into()));
    }
    let mut d = Zeroizing::new(vec![0u8; key_len]);
    let mut blocks = material.chunks_exact(key_len).take(stripes);
    for _ in 0..stripes - 1 {
        if let Some(b) = blocks.next() {
            for (x, y) in d.iter_mut().zip(b) {
                *x ^= y;
            }
        }
        af_diffuse(hash, &mut d);
    }
    if let Some(last) = blocks.next() {
        for (x, y) in d.iter_mut().zip(last) {
            *x ^= y;
        }
    }
    Ok(d)
}

/// Splits `key` into `stripes` anti-forensic stripes (`AF_split`; test fixtures only).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) fn af_split(key: &[u8], stripes: usize, hash: HashAlg, seed: u64) -> Vec<u8> {
    let n = key.len();
    let mut out = vec![0u8; n * stripes];
    let mut d = vec![0u8; n];
    let mut x = seed | 1;
    for s in 0..stripes - 1 {
        let block = &mut out[s * n..(s + 1) * n];
        for b in block.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        for (a, b) in d.iter_mut().zip(block.iter()) {
            *a ^= b;
        }
        af_diffuse(hash, &mut d);
    }
    let last = &mut out[(stripes - 1) * n..];
    for ((o, a), k) in last.iter_mut().zip(&d).zip(key) {
        *o = a ^ k;
    }
    out
}

/// AES-CCM as used by BitLocker: 12-byte nonce (L = 3), 16-byte tag, no associated
/// data. The input is `tag || ciphertext` (the tag itself CTR-encrypted with counter 0).
/// Returns the plaintext, or `None` when the tag does not verify (wrong key).
pub(crate) fn ccm_open(key: &Aes, nonce: &[u8; 12], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (tag, ct) = data.split_at_checked(16)?;
    let mut pt = Zeroizing::new(ct.to_vec());
    ccm_ctr(key, nonce, &mut pt, 1);
    let mut s0 = ccm_counter(nonce, 0);
    key.encrypt(&mut s0);
    let mut expect = ccm_mac(key, nonce, &pt);
    xor16(&mut expect, &s0);
    let ok = expect
        .iter()
        .zip(tag)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;
    ok.then_some(pt)
}

/// AES-CCM encryption producing `tag || ciphertext` (test fixtures only).
#[cfg(test)]
pub(crate) fn ccm_seal(key: &Aes, nonce: &[u8; 12], pt: &[u8]) -> Vec<u8> {
    let mut tag = ccm_mac(key, nonce, pt);
    let mut s0 = ccm_counter(nonce, 0);
    key.encrypt(&mut s0);
    xor16(&mut tag, &s0);
    let mut ct = pt.to_vec();
    ccm_ctr(key, nonce, &mut ct, 1);
    let mut out = tag.to_vec();
    out.extend(ct);
    out
}

fn ccm_counter(nonce: &[u8; 12], i: u32) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 2; // L - 1
    a[1..13].copy_from_slice(nonce);
    a[13..16].copy_from_slice(&i.to_be_bytes()[1..]);
    a
}

fn ccm_ctr(key: &Aes, nonce: &[u8; 12], buf: &mut [u8], first: u32) {
    for (i, chunk) in buf.chunks_mut(16).enumerate() {
        let mut s = ccm_counter(nonce, first.wrapping_add(i as u32));
        key.encrypt(&mut s);
        for (b, k) in chunk.iter_mut().zip(s.iter()) {
            *b ^= k;
        }
    }
}

fn ccm_mac(key: &Aes, nonce: &[u8; 12], pt: &[u8]) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    b0[0] = (((16 - 2) / 2) << 3) | 2; // M' = 7, L' = 2, no Adata
    b0[1..13].copy_from_slice(nonce);
    b0[13..16].copy_from_slice(&(pt.len() as u32).to_be_bytes()[1..]);
    let mut x = b0;
    key.encrypt(&mut x);
    for chunk in pt.chunks(16) {
        for (a, b) in x.iter_mut().zip(chunk) {
            *a ^= b;
        }
        key.encrypt(&mut x);
    }
    x
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn xts_ieee1619_vector_2() {
        // IEEE P1619 XTS-AES-128 test vector 2.
        let key = unhex(&format!("{}{}", "11".repeat(16), "22".repeat(16)));
        let x = Xts::new(&key).unwrap();
        let mut buf = unhex(&"44".repeat(32));
        let mut iv = [0u8; 16];
        iv[0] = 0x33;
        iv[1] = 0x33;
        iv[2] = 0x33;
        iv[3] = 0x33;
        iv[4] = 0x33;
        x.process(&mut buf, iv, false);
        assert_eq!(
            buf,
            unhex("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0")
        );
        x.process(&mut buf, iv, true);
        assert_eq!(buf, unhex(&"44".repeat(32)));
    }

    #[test]
    fn ccm_rfc3610_style_roundtrip_and_tamper() {
        let key = Aes::new(&[7u8; 32]).unwrap();
        let nonce = [9u8; 12];
        let pt = b"the volume master key, 44 bytes long........".to_vec();
        let sealed = ccm_seal(&key, &nonce, &pt);
        assert_eq!(&*ccm_open(&key, &nonce, &sealed).unwrap(), &pt[..]);
        let mut bad = sealed.clone();
        bad[20] ^= 1;
        assert!(ccm_open(&key, &nonce, &bad).is_none());
        let other = Aes::new(&[8u8; 32]).unwrap();
        assert!(ccm_open(&other, &nonce, &sealed).is_none());
    }

    #[test]
    fn ccm_nist_sp800_38c_example() {
        // NIST SP 800-38C Example 1 uses a 7-byte nonce; here we only check the CBC-MAC
        // flags byte layout for our L = 3 / M = 16 profile.
        let key = Aes::new(&[0u8; 16]).unwrap();
        let mac = ccm_mac(&key, &[0u8; 12], &[]);
        let mut b0 = [0u8; 16];
        b0[0] = 0x3A;
        key.encrypt(&mut b0);
        assert_eq!(mac, b0);
    }

    #[test]
    fn af_split_merge_roundtrip() {
        for hash in [HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha512] {
            let key: Vec<u8> = (0..64u8).collect();
            let m = af_split(&key, 4000, hash, 42);
            assert_eq!(&*af_merge(&m, 64, 4000, hash).unwrap(), &key[..]);
        }
    }

    #[test]
    fn pbkdf2_rfc6070_vector() {
        let out = pbkdf2(HashAlg::Sha1, b"password", b"salt", 2, 20).unwrap();
        assert_eq!(
            &*out,
            &unhex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")[..]
        );
    }

    #[test]
    fn argon2id_rfc9106_shape() {
        let a = argon2(Argon2Kind::Id, b"pw", b"saltsalt", 1, 64, 1, 32).unwrap();
        let b = argon2(Argon2Kind::Id, b"pw", b"saltsalt", 1, 64, 1, 32).unwrap();
        let c = argon2(Argon2Kind::I, b"pw", b"saltsalt", 1, 64, 1, 32).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(argon2(Argon2Kind::Id, b"pw", b"saltsalt", 0, 64, 1, 32).is_err());
    }
}
