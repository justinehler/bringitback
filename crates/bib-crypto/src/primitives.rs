//! Cryptographic building blocks shared by every container format and by
//! filesystem-native encryption (APFS, ZFS, bcachefs drivers).
//!
//! The AES block cipher comes from the RustCrypto `aes` crate; the modes of operation
//! (XTS, CBC, ESSIV IV generation, CCM, RFC 3394 key wrap) are implemented here so they
//! can be audited in one place. Key-derivation functions are PBKDF2 (`pbkdf2` crate) and
//! Argon2 (`argon2` crate). Every key schedule is wiped on drop by the `aes` crate's
//! `zeroize` feature and intermediate key buffers are wrapped in [`Zeroizing`].
//!
//! Public API: [`Aes`] (raw block cipher), [`Xts`] (XTS-AES with numbered data units),
//! [`pbkdf2_sha256`], [`hmac_sha256`], [`aes_key_wrap`] / [`aes_key_unwrap`] (RFC 3394)
//! and [`ct_eq`] (constant-time comparison).

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use hmac::{Hmac, Mac};

pub use crate::aead::ct_eq;
use crate::error::{CryptoError, Result};

#[derive(Clone)]
enum AesInner {
    A128(Box<Aes128>),
    A192(Box<Aes192>),
    A256(Box<Aes256>),
}

/// The AES block cipher with a 128-, 192- or 256-bit key (key schedule wiped on drop).
#[derive(Clone)]
pub struct Aes(AesInner);

impl std::fmt::Debug for Aes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aes{}(<redacted>)", self.bits())
    }
}

impl Aes {
    /// A cipher for a 16-, 24- or 32-byte key.
    pub fn new(key: &[u8]) -> Result<Self> {
        let bad = |_| CryptoError::Corrupt("invalid AES key".into());
        Ok(Self(match key.len() {
            16 => AesInner::A128(Box::new(Aes128::new_from_slice(key).map_err(bad)?)),
            24 => AesInner::A192(Box::new(Aes192::new_from_slice(key).map_err(bad)?)),
            32 => AesInner::A256(Box::new(Aes256::new_from_slice(key).map_err(bad)?)),
            n => return Err(CryptoError::Unsupported(format!("AES key of {n} bytes"))),
        }))
    }

    /// Key size in bits (128, 192 or 256).
    pub fn bits(&self) -> u32 {
        match &self.0 {
            AesInner::A128(_) => 128,
            AesInner::A192(_) => 192,
            AesInner::A256(_) => 256,
        }
    }

    /// Encrypts one block in place.
    pub fn encrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match &self.0 {
            AesInner::A128(c) => c.encrypt_block(b),
            AesInner::A192(c) => c.encrypt_block(b),
            AesInner::A256(c) => c.encrypt_block(b),
        }
    }

    /// Decrypts one block in place.
    pub fn decrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match &self.0 {
            AesInner::A128(c) => c.decrypt_block(b),
            AesInner::A192(c) => c.decrypt_block(b),
            AesInner::A256(c) => c.decrypt_block(b),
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

/// An XTS-AES key (data key + tweak key), IEEE P1619.
#[derive(Clone, Debug)]
pub struct Xts {
    data: Aes,
    tweak: Aes,
}

impl Xts {
    /// `key1 || key2`: 32 bytes for XTS-AES-128, 64 for XTS-AES-256 (48 for AES-192).
    pub fn new(key: &[u8]) -> Result<Self> {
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

    /// AES key size in bits (of each half).
    pub fn bits(&self) -> u32 {
        self.data.bits()
    }

    /// Processes one data unit (whole 16-byte blocks; a trailing partial block is left
    /// untouched) whose initial tweak is `iv`.
    pub fn process(&self, buf: &mut [u8], iv: [u8; 16], decrypt: bool) {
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

impl Xts {
    fn units(&self, buf: &mut [u8], first_unit: u64, unit: usize, decrypt: bool) -> Result<()> {
        if unit == 0 || !unit.is_multiple_of(16) || !buf.len().is_multiple_of(unit) {
            return Err(CryptoError::Unsupported(format!(
                "XTS buffer of {} bytes in units of {unit}",
                buf.len()
            )));
        }
        for (i, chunk) in buf.chunks_mut(unit).enumerate() {
            self.process(chunk, le_iv(first_unit.wrapping_add(i as u64)), decrypt);
        }
        Ok(())
    }

    /// Decrypts `buf` in place as consecutive data units of `unit` bytes (a multiple of
    /// 16); unit `k` uses the little-endian tweak `first_unit + k` (dm-crypt `plain64`,
    /// APFS with 512-byte units, VeraCrypt).
    pub fn decrypt_units(&self, buf: &mut [u8], first_unit: u64, unit: usize) -> Result<()> {
        self.units(buf, first_unit, unit, true)
    }

    /// Encrypts `buf` in place (see [`decrypt_units`](Self::decrypt_units)).
    pub fn encrypt_units(&self, buf: &mut [u8], first_unit: u64, unit: usize) -> Result<()> {
        self.units(buf, first_unit, unit, false)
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
pub const MAX_PBKDF2_ITERATIONS: u32 = 100_000_000;

/// PBKDF2-HMAC-SHA256 (RFC 8018) filling `out`. Refuses `0` or more than
/// [`MAX_PBKDF2_ITERATIONS`] iterations (callers with a tighter on-disk bound check it
/// first) and outputs longer than 1 KiB.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u64, out: &mut [u8]) -> Result<()> {
    let iters = u32::try_from(iterations)
        .ok()
        .filter(|&i| (1..=MAX_PBKDF2_ITERATIONS).contains(&i))
        .ok_or_else(|| {
            CryptoError::Corrupt(format!("PBKDF2 iteration count {iterations} out of range"))
        })?;
    if out.len() > 1024 {
        return Err(CryptoError::Unsupported(format!(
            "PBKDF2 output of {} bytes",
            out.len()
        )));
    }
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iters, out);
    Ok(())
}

/// HMAC-SHA256 of `data` under `key` (any key length).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // HMAC accepts keys of any length, so construction cannot fail.
    if let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// HMAC-SHA1 of `data` under `key` (any key length).
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    // HMAC accepts keys of any length, so construction cannot fail.
    if let Ok(mut mac) = <Hmac<Sha1> as Mac>::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// RFC 3394 default initial value.
const KW_IV: [u8; 8] = [0xA6; 8];
/// Largest wrapped key accepted by [`aes_key_unwrap`].
pub const MAX_WRAPPED_KEY: usize = 1024;

/// Unwraps an RFC 3394 AES key wrap with the 16-, 24- or 32-byte `kek`. Returns `None`
/// when the integrity check fails (wrong key), an error for malformed input (not a
/// multiple of 8 bytes, shorter than 24 or longer than [`MAX_WRAPPED_KEY`]).
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) || wrapped.len() > MAX_WRAPPED_KEY {
        return Err(CryptoError::Corrupt(format!(
            "wrapped key of {} bytes",
            wrapped.len()
        )));
    }
    let cipher = Aes::new(kek)?;
    let (a0, rest) = wrapped.split_at(8);
    let n = rest.len() / 8;
    let mut a = [0u8; 8];
    a.copy_from_slice(a0);
    let mut r = Zeroizing::new(rest.to_vec());
    let mut b = Zeroizing::new([0u8; 16]);
    for j in (0..6u64).rev() {
        for (i, ri) in r.as_chunks_mut::<8>().0.iter_mut().enumerate().rev() {
            let t = (n as u64) * j + i as u64 + 1;
            let (hi, lo) = b.split_at_mut(8);
            for (d, (x, y)) in hi.iter_mut().zip(a.iter().zip(t.to_be_bytes())) {
                *d = x ^ y;
            }
            lo.copy_from_slice(ri);
            cipher.decrypt(&mut b);
            let (hi, lo) = b.split_at(8);
            a.copy_from_slice(hi);
            ri.copy_from_slice(lo);
        }
    }
    Ok(ct_eq(&a, &KW_IV).then_some(r))
}

/// Wraps `key` (at least 16 bytes, a multiple of 8) with RFC 3394 under `kek`.
pub fn aes_key_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if key.len() < 16 || !key.len().is_multiple_of(8) || key.len() + 8 > MAX_WRAPPED_KEY {
        return Err(CryptoError::Unsupported(format!(
            "cannot wrap a {}-byte key",
            key.len()
        )));
    }
    let cipher = Aes::new(kek)?;
    let n = key.len() / 8;
    let mut a = KW_IV;
    let mut r = Zeroizing::new(key.to_vec());
    let mut b = Zeroizing::new([0u8; 16]);
    for j in 0..6u64 {
        for (i, ri) in r.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let t = (n as u64) * j + i as u64 + 1;
            let (hi, lo) = b.split_at_mut(8);
            hi.copy_from_slice(&a);
            lo.copy_from_slice(ri);
            cipher.encrypt(&mut b);
            let (hi, lo) = b.split_at(8);
            for (d, (x, y)) in a.iter_mut().zip(hi.iter().zip(t.to_be_bytes())) {
                *d = x ^ y;
            }
            ri.copy_from_slice(lo);
        }
    }
    let mut out = a.to_vec();
    out.extend_from_slice(&r);
    Ok(out)
}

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
/// Most Argon2 work (time cost x memory KiB) a single keyslot may cost: 32 passes over
/// 1 GiB. A costlier slot is skipped (reported as unsupported), not attempted.
pub(crate) const ARGON2_SLOT_MAX: u64 = 32 * MAX_ARGON2_MEMORY_KIB as u64;
/// Total Argon2 work one unlock attempt may spend: 32 keyslots (the LUKS2 maximum) of
/// 1 GiB x 4 passes, so a legitimate fully populated header is never locked out.
pub(crate) const ARGON2_BUDGET: u64 = 32 * 4 * MAX_ARGON2_MEMORY_KIB as u64;

/// Rough cost of one key derivation in microseconds on a current CPU (PBKDF2: ~2
/// million iterations a second; Argon2: ~1 GiB pass a second), used to try cheap
/// keyslots first.
pub(crate) fn kdf_cost_estimate(pbkdf2_iterations: u64, argon2_time: u32, argon2_kib: u32) -> u64 {
    (pbkdf2_iterations / 2)
        .saturating_add(u64::from(argon2_time).saturating_mul(u64::from(argon2_kib)))
}

/// Key-derivation work left for one unlock attempt. A hostile header listing many
/// expensive keyslots (or many digests per keyslot) is cut off once it is spent instead
/// of keeping the caller busy for hours; a refused slot is skipped, so callers can still
/// try cheaper ones.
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

    /// Charges one Argon2 run; a run costing more than [`ARGON2_SLOT_MAX`] is refused
    /// without being charged.
    /// Out-of-range costs are not charged: [`argon2`] refuses them without work.
    pub(crate) fn argon2(&mut self, time: u32, memory_kib: u32) -> Result<()> {
        if time > MAX_ARGON2_TIME || memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Ok(());
        }
        let cost = u64::from(time).saturating_mul(u64::from(memory_kib));
        if cost > ARGON2_SLOT_MAX {
            return Err(CryptoError::Unsupported(format!(
                "Argon2 keyslot cost ({time} passes over {memory_kib} KiB) exceeds the \
                 per-keyslot safety limit"
            )));
        }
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
    let mut s0 = Zeroizing::new(ccm_counter(nonce, 0));
    key.encrypt(&mut s0);
    let mut expect = Zeroizing::new(ccm_mac(key, nonce, &pt));
    xor16(&mut expect, &s0);
    ct_eq(&expect[..], tag).then_some(pt)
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
        s.zeroize();
    }
}

fn ccm_mac(key: &Aes, nonce: &[u8; 12], pt: &[u8]) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    b0[0] = (((16 - 2) / 2) << 3) | 2; // M' = 7, L' = 2, no Adata
    b0[1..13].copy_from_slice(nonce);
    b0[13..16].copy_from_slice(&(pt.len() as u32).to_be_bytes()[1..]);
    // `x` (the CBC-MAC state) is returned; callers wipe it.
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

// ---------------------------------------------------------------------------- 3DES (FIPS 46-3)

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn des_permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let shift = in_bits.saturating_sub(u32::from(pos));
        out = (out << 1) | ((input >> shift) & 1);
    }
    out
}

/// Single-DES key schedule (zeroized on drop).
#[derive(Clone)]
struct DesKey {
    subkeys: [u64; 16],
}

impl Drop for DesKey {
    fn drop(&mut self) {
        self.subkeys.zeroize();
    }
}

impl DesKey {
    fn new(key: [u8; 8]) -> Self {
        let raw = u64::from_be_bytes(key);
        let cd = des_permute(raw, 64, &DES_PC1);
        let mut c = (cd >> 28) & 0x0FFF_FFFF;
        let mut d = cd & 0x0FFF_FFFF;
        let mut subkeys = [0u64; 16];
        for (slot, &shift) in subkeys.iter_mut().zip(&DES_SHIFTS) {
            c = ((c << shift) | (c >> (28 - shift))) & 0x0FFF_FFFF;
            d = ((d << shift) | (d >> (28 - shift))) & 0x0FFF_FFFF;
            *slot = des_permute((c << 28) | d, 56, &DES_PC2);
        }
        Self { subkeys }
    }

    fn process_u64(&self, block: u64, decrypt: bool) -> u64 {
        let ip = des_permute(block, 64, &DES_IP);
        let mut l = (ip >> 32) as u32;
        let mut r = ip as u32;
        for round in 0..16 {
            let idx = if decrypt { 15 - round } else { round };
            let sk = self.subkeys.get(idx).copied().unwrap_or(0);
            let x = des_permute(u64::from(r), 32, &DES_E) ^ sk;
            let mut s_out = 0u32;
            for (i, sbox) in DES_SBOX.iter().enumerate() {
                let b = ((x >> (42 - i * 6)) & 0x3F) as usize;
                let row = ((b & 0x20) >> 4) | (b & 0x01);
                let col = (b >> 1) & 0x0F;
                let val = sbox.get(row * 16 + col).copied().unwrap_or(0);
                s_out = (s_out << 4) | u32::from(val);
            }
            let f = des_permute(u64::from(s_out), 32, &DES_P) as u32;
            let next_r = l ^ f;
            l = r;
            r = next_r;
        }
        des_permute((u64::from(r) << 32) | u64::from(l), 64, &DES_FP)
    }
}

/// Triple-DES (3DES-EDE3, FIPS 46-3 / NIST SP 800-67) with 24-byte keying material,
/// zeroized on drop. Used for unwrapping Apple encrypted DMG v2 (`encrcdsa`) keyblobs.
#[derive(Clone)]
pub(crate) struct TripleDes {
    k1: DesKey,
    k2: DesKey,
    k3: DesKey,
}

impl std::fmt::Debug for TripleDes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TripleDes(<redacted>)")
    }
}

impl TripleDes {
    /// Builds a 3DES-EDE3 cipher from a 24-byte key (`K1 || K2 || K3`).
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        let (Some(a), Some(b), Some(c)) = (
            key.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()),
            key.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()),
            key.get(16..24).and_then(|s| <[u8; 8]>::try_from(s).ok()),
        ) else {
            return Err(CryptoError::Unsupported(format!(
                "3DES key of {} bytes (expected 24)",
                key.len()
            )));
        };
        if key.len() != 24 {
            return Err(CryptoError::Unsupported(format!(
                "3DES key of {} bytes (expected 24)",
                key.len()
            )));
        }
        Ok(Self {
            k1: DesKey::new(a),
            k2: DesKey::new(b),
            k3: DesKey::new(c),
        })
    }

    /// Decrypts one 8-byte block in place: `D_K1(E_K2(D_K3(block)))`.
    pub(crate) fn decrypt_block(&self, block: &mut [u8; 8]) {
        let x = u64::from_be_bytes(*block);
        let x = self.k3.process_u64(x, true);
        let x = self.k2.process_u64(x, false);
        let x = self.k1.process_u64(x, true);
        *block = x.to_be_bytes();
    }

    /// Encrypts one 8-byte block in place: `E_K3(D_K2(E_K1(block)))`.
    #[cfg(test)]
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 8]) {
        let x = u64::from_be_bytes(*block);
        let x = self.k1.process_u64(x, false);
        let x = self.k2.process_u64(x, true);
        let x = self.k3.process_u64(x, false);
        *block = x.to_be_bytes();
    }

    /// 3DES-EDE3-CBC decryption of whole 8-byte blocks in place.
    pub(crate) fn cbc_decrypt(&self, iv: [u8; 8], buf: &mut [u8]) {
        let mut prev = iv;
        for block in buf.as_chunks_mut::<8>().0 {
            let ct = *block;
            self.decrypt_block(block);
            for (a, b) in block.iter_mut().zip(&prev) {
                *a ^= *b;
            }
            prev = ct;
        }
    }

    /// 3DES-EDE3-CBC encryption of whole 8-byte blocks in place (test fixtures only).
    #[cfg(test)]
    pub(crate) fn cbc_encrypt(&self, iv: [u8; 8], buf: &mut [u8]) {
        let mut prev = iv;
        for block in buf.as_chunks_mut::<8>().0 {
            for (a, b) in block.iter_mut().zip(&prev) {
                *a ^= *b;
            }
            self.encrypt_block(block);
            prev = *block;
        }
    }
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
    fn rfc3394_vectors() {
        // RFC 3394 4.1: 128-bit KEK, 128-bit key.
        let kek = unhex("000102030405060708090A0B0C0D0E0F");
        let key = unhex("00112233445566778899AABBCCDDEEFF");
        let w = aes_key_wrap(&kek, &key).unwrap();
        assert_eq!(w, unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"));
        assert_eq!(&*aes_key_unwrap(&kek, &w).unwrap().unwrap(), &key[..]);
        // RFC 3394 4.6: 256-bit KEK, 256-bit key.
        let kek = unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let key = unhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let w = aes_key_wrap(&kek, &key).unwrap();
        assert_eq!(
            w,
            unhex(
                "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43B\
                 FB988B9B7A02DD21"
            )
        );
        assert_eq!(&*aes_key_unwrap(&kek, &w).unwrap().unwrap(), &key[..]);
        let mut bad = w.clone();
        bad[30] ^= 1;
        assert!(aes_key_unwrap(&kek, &bad).unwrap().is_none());
        assert!(aes_key_unwrap(&kek, &w[..20]).is_err());
        assert!(aes_key_wrap(&kek, &[0u8; 12]).is_err());
    }

    #[test]
    fn public_helpers() {
        // RFC 4231 test case 2.
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(),
            unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        // RFC 7914 section 11 (PBKDF2-HMAC-SHA256, 1 iteration).
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            unhex(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            )
        );
        assert!(pbkdf2_sha256(b"p", b"s", 0, &mut out).is_err());
        assert!(pbkdf2_sha256(b"p", b"s", u64::from(u32::MAX) + 1, &mut out).is_err());
        // Units: same as processing each unit with its own tweak.
        let x = Xts::new(&[3u8; 64]).unwrap();
        assert_eq!(x.bits(), 256);
        let plain: Vec<u8> = (0..2048u32).map(|i| i as u8).collect();
        let mut a = plain.clone();
        x.encrypt_units(&mut a, 7, 512).unwrap();
        let mut b = plain.clone();
        for (i, c) in b.chunks_mut(512).enumerate() {
            x.process(c, le_iv(7 + i as u64), false);
        }
        assert_eq!(a, b);
        x.decrypt_units(&mut a, 7, 512).unwrap();
        assert_eq!(a, plain);
        assert!(x.decrypt_units(&mut a[..100], 0, 512).is_err());
        assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"a", b"ab"));
        let aes = Aes::new(&[1u8; 24]).unwrap();
        assert_eq!(aes.bits(), 192);
        let mut blk = [5u8; 16];
        aes.encrypt(&mut blk);
        aes.decrypt(&mut blk);
        assert_eq!(blk, [5u8; 16]);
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

    #[test]
    fn hmac_sha1_rfc2202_vector() {
        // RFC 2202 test case 2.
        assert_eq!(
            hmac_sha1(b"Jefe", b"what do ya want for nothing?").to_vec(),
            unhex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
        );
    }

    #[test]
    fn des_and_3des_fips_vectors() {
        // FIPS 46-3 / NIST SP 800-17 standard DES vector.
        let k = DesKey::new(unhex("133457799bbcdff1").try_into().unwrap());
        let pt = u64::from_be_bytes(unhex("0123456789abcdef").try_into().unwrap());
        let ct = k.process_u64(pt, false);
        assert_eq!(ct.to_be_bytes().to_vec(), unhex("85e813540f0ab405"));
        assert_eq!(k.process_u64(ct, true), pt);

        // NBS SP 500-20 known-answer vector.
        let k2 = DesKey::new(unhex("0101010101010101").try_into().unwrap());
        let pt2 = u64::from_be_bytes(unhex("95f8a5e5dd31d900").try_into().unwrap());
        assert_eq!(
            k2.process_u64(pt2, false).to_be_bytes().to_vec(),
            unhex("8000000000000000")
        );

        // 3DES-EDE3 with K1 == K2 == K3 equals single DES.
        let mut key24 = Vec::new();
        for _ in 0..3 {
            key24.extend_from_slice(&unhex("133457799bbcdff1"));
        }
        let tdes = TripleDes::new(&key24).unwrap();
        let mut blk: [u8; 8] = unhex("0123456789abcdef").try_into().unwrap();
        tdes.encrypt_block(&mut blk);
        assert_eq!(blk.to_vec(), unhex("85e813540f0ab405"));
        tdes.decrypt_block(&mut blk);
        assert_eq!(blk.to_vec(), unhex("0123456789abcdef"));

        // 3DES-EDE3-CBC roundtrip with 3 distinct keys.
        let tdes3 =
            TripleDes::new(&unhex("0123456789abcdef23456789abcdef01456789abcdef0123")).unwrap();
        let iv: [u8; 8] = unhex("1234567890abcdef").try_into().unwrap();
        let orig = b"0123456789abcdefABCDEFGH".to_vec();
        let mut buf = orig.clone();
        tdes3.cbc_encrypt(iv, &mut buf);
        assert_ne!(buf, orig);
        tdes3.cbc_decrypt(iv, &mut buf);
        assert_eq!(buf, orig);
        assert!(TripleDes::new(&[0u8; 16]).is_err());
    }
}
