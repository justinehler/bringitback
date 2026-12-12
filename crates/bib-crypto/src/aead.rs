//! Authenticated encryption and stream ciphers used by filesystem-native encryption:
//!
//! - **AES-GCM** (NIST SP 800-38D) with 128-, 192- or 256-bit keys, any IV length and
//!   4–16 byte tags: ZFS native encryption (`aes-*-gcm`).
//! - **AES-CCM** (NIST SP 800-38C / RFC 3610) with 7–13 byte nonces, associated data and
//!   4–16 byte tags: ZFS native encryption (`aes-*-ccm`).
//! - **ChaCha20** and **Poly1305** (RFC 8439), and the ChaCha20-Poly1305 AEAD built from
//!   them: bcachefs encryption (ChaCha20 stream + Poly1305 MACs keyed per nonce).
//!
//! Everything is pure Rust on top of the RustCrypto AES block cipher. Key schedules,
//! GHASH subkeys, ChaCha20 states and Poly1305 accumulators are wiped when dropped.
//! Tag comparisons run in constant time; decryption never returns unauthenticated
//! plaintext (the buffer is zeroed when the tag does not verify).

use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::primitives::Aes;

/// The tag (MAC) did not verify: wrong key, or the data or associated data is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagMismatch;

impl std::fmt::Display for TagMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authentication tag mismatch")
    }
}

impl std::error::Error for TagMismatch {}

/// Constant-time equality of two byte strings of the same length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------------------- AES key

/// An AES key schedule (128, 192 or 256 bits) usable for GCM and CCM.
#[derive(Clone)]
pub struct AesKey {
    aes: Aes,
    /// GHASH subkey `H = E_K(0^128)`.
    h: u128,
}

impl std::fmt::Debug for AesKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AesKey{}(<redacted>)", self.aes.bits())
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        self.h.zeroize();
    }
}

impl AesKey {
    /// Builds the key schedule of a 16-, 24- or 32-byte key.
    pub fn new(key: &[u8]) -> Result<Self> {
        let aes = Aes::new(key)?;
        let mut zero = [0u8; 16];
        aes.encrypt(&mut zero);
        let h = u128::from_be_bytes(zero);
        zero.zeroize();
        Ok(Self { aes, h })
    }

    /// Key size in bits.
    pub fn bits(&self) -> u32 {
        self.aes.bits()
    }

    fn block(&self, b: &mut [u8; 16]) {
        self.aes.encrypt(b);
    }
}

// ------------------------------------------------------------------------- GCM

/// Multiplication in GF(2^128) with the GCM bit order (SP 800-38D, algorithm 1), in
/// constant time.
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE1 << 120;
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(lsb));
    }
    z
}

struct Ghash {
    h: u128,
    y: u128,
}

impl Drop for Ghash {
    fn drop(&mut self) {
        self.h.zeroize();
        self.y.zeroize();
    }
}

impl Ghash {
    fn new(h: u128) -> Self {
        Self { h, y: 0 }
    }

    /// Absorbs `data`, zero-padded to a whole number of blocks.
    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut b = [0u8; 16];
            if let Some(dst) = b.get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            self.y = gf128_mul(self.y ^ u128::from_be_bytes(b), self.h);
        }
    }

    fn update_lengths(&mut self, aad_len: usize, ct_len: usize) {
        let l = (u128::from(aad_len as u64 * 8) << 64) | u128::from(ct_len as u64 * 8);
        self.y = gf128_mul(self.y ^ l, self.h);
    }
}

fn inc32(cb: &mut [u8; 16]) {
    let mut c = [0u8; 4];
    c.copy_from_slice(cb.get(12..16).unwrap_or(&[0; 4]));
    let n = u32::from_be_bytes(c).wrapping_add(1);
    if let Some(dst) = cb.get_mut(12..16) {
        dst.copy_from_slice(&n.to_be_bytes());
    }
}

fn gcm_j0(key: &AesKey, iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut j0 = [0u8; 16];
        if let Some(dst) = j0.get_mut(..12) {
            dst.copy_from_slice(iv);
        }
        j0[15] = 1;
        j0
    } else {
        let mut g = Ghash::new(key.h);
        g.update_padded(iv);
        g.update_lengths(0, iv.len());
        g.y.to_be_bytes()
    }
}

/// GCTR keystream application starting at counter block `icb`.
fn gctr(key: &AesKey, icb: [u8; 16], buf: &mut [u8]) {
    let mut cb = icb;
    for chunk in buf.chunks_mut(16) {
        let mut ks = cb;
        key.block(&mut ks);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        ks.zeroize();
        inc32(&mut cb);
    }
    cb.zeroize();
}

fn gcm_tag(key: &AesKey, j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut g = Ghash::new(key.h);
    g.update_padded(aad);
    g.update_padded(ct);
    g.update_lengths(aad.len(), ct.len());
    let mut s = g.y.to_be_bytes();
    let mut ek = *j0;
    key.block(&mut ek);
    for (a, b) in s.iter_mut().zip(ek.iter()) {
        *a ^= b;
    }
    s
}

fn check_gcm(iv: &[u8], tag_len: usize) -> Result<()> {
    if iv.is_empty() || !(4..=16).contains(&tag_len) {
        return Err(CryptoError::Unsupported(format!(
            "GCM with a {}-byte IV and a {tag_len}-byte tag",
            iv.len()
        )));
    }
    Ok(())
}

/// AES-GCM encryption of `buf` in place; returns the full 16-byte tag (truncate it for
/// shorter tags).
pub fn gcm_encrypt(key: &AesKey, iv: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16]> {
    check_gcm(iv, 16)?;
    let mut j0 = gcm_j0(key, iv);
    let mut icb = j0;
    inc32(&mut icb);
    gctr(key, icb, buf);
    let tag = gcm_tag(key, &j0, aad, buf);
    j0.zeroize();
    Ok(tag)
}

/// AES-GCM decryption of `buf` in place, verifying `tag` (4–16 bytes) first. On a
/// mismatch `buf` is left untouched (still ciphertext).
pub fn gcm_decrypt(
    key: &AesKey,
    iv: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<std::result::Result<(), TagMismatch>> {
    check_gcm(iv, tag.len())?;
    let mut j0 = gcm_j0(key, iv);
    let expect = gcm_tag(key, &j0, aad, buf);
    if !ct_eq(expect.get(..tag.len()).unwrap_or_default(), tag) {
        j0.zeroize();
        return Ok(Err(TagMismatch));
    }
    let mut icb = j0;
    inc32(&mut icb);
    gctr(key, icb, buf);
    j0.zeroize();
    Ok(Ok(()))
}

// ------------------------------------------------------------------------- CCM

fn check_ccm(nonce: &[u8], tag_len: usize, len: usize) -> Result<usize> {
    let n = nonce.len();
    if !(7..=13).contains(&n) || !(4..=16).contains(&tag_len) || !tag_len.is_multiple_of(2) {
        return Err(CryptoError::Unsupported(format!(
            "CCM with a {n}-byte nonce and a {tag_len}-byte tag"
        )));
    }
    let q = 15 - n;
    if q < 8 && (len as u64) >> (8 * q) != 0 {
        return Err(CryptoError::Unsupported(format!(
            "CCM payload of {len} bytes exceeds the {q}-byte length field"
        )));
    }
    Ok(q)
}

fn ccm_ctr_block(nonce: &[u8], q: usize, i: u64) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = (q - 1) as u8;
    if let Some(dst) = a.get_mut(1..1 + nonce.len()) {
        dst.copy_from_slice(nonce);
    }
    let be = i.to_be_bytes();
    for k in 0..q.min(8) {
        if let (Some(d), Some(s)) = (a.get_mut(15 - k), be.get(7 - k)) {
            *d = *s;
        }
    }
    a
}

fn ccm_ctr(key: &AesKey, nonce: &[u8], q: usize, buf: &mut [u8]) {
    for (i, chunk) in buf.chunks_mut(16).enumerate() {
        let mut s = ccm_ctr_block(nonce, q, i as u64 + 1);
        key.block(&mut s);
        for (b, k) in chunk.iter_mut().zip(s.iter()) {
            *b ^= k;
        }
        s.zeroize();
    }
}

/// CBC-MAC over the formatted `B0 || encoded AAD || payload` (SP 800-38C A.2).
fn ccm_mac(
    key: &AesKey,
    nonce: &[u8],
    q: usize,
    tag_len: usize,
    aad: &[u8],
    pt: &[u8],
) -> [u8; 16] {
    let mut x = [0u8; 16];
    let flags =
        (u8::from(!aad.is_empty()) << 6) | ((((tag_len - 2) / 2) as u8) << 3) | (q - 1) as u8;
    x[0] = flags;
    if let Some(dst) = x.get_mut(1..1 + nonce.len()) {
        dst.copy_from_slice(nonce);
    }
    let len = (pt.len() as u64).to_be_bytes();
    for k in 0..q.min(8) {
        if let (Some(d), Some(s)) = (x.get_mut(15 - k), len.get(7 - k)) {
            *d = *s;
        }
    }
    key.block(&mut x);
    let absorb = |x: &mut [u8; 16], data: &[u8]| {
        for chunk in data.chunks(16) {
            for (a, b) in x.iter_mut().zip(chunk) {
                *a ^= b;
            }
            key.block(x);
        }
    };
    if !aad.is_empty() {
        let a = aad.len() as u64;
        let mut enc: Vec<u8> = if a < 0xFF00 {
            (a as u16).to_be_bytes().to_vec()
        } else if a <= u64::from(u32::MAX) {
            let mut v = vec![0xFF, 0xFE];
            v.extend_from_slice(&(a as u32).to_be_bytes());
            v
        } else {
            let mut v = vec![0xFF, 0xFF];
            v.extend_from_slice(&a.to_be_bytes());
            v
        };
        enc.extend_from_slice(aad);
        enc.resize(enc.len().div_ceil(16) * 16, 0);
        absorb(&mut x, &enc);
        enc.zeroize();
    }
    absorb(&mut x, pt);
    x
}

/// AES-CCM encryption of `buf` in place; returns the `tag_len`-byte tag.
pub fn ccm_encrypt(
    key: &AesKey,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag_len: usize,
) -> Result<Vec<u8>> {
    let q = check_ccm(nonce, tag_len, buf.len())?;
    let mut t = ccm_mac(key, nonce, q, tag_len, aad, buf);
    let mut s0 = ccm_ctr_block(nonce, q, 0);
    key.block(&mut s0);
    for (a, b) in t.iter_mut().zip(s0.iter()) {
        *a ^= b;
    }
    s0.zeroize();
    ccm_ctr(key, nonce, q, buf);
    Ok(t.get(..tag_len).unwrap_or_default().to_vec())
}

/// AES-CCM decryption of `buf` in place, verifying `tag`. On a mismatch `buf` is
/// zeroed (CCM authenticates the plaintext, so it is decrypted first).
pub fn ccm_decrypt(
    key: &AesKey,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<std::result::Result<(), TagMismatch>> {
    let q = check_ccm(nonce, tag.len(), buf.len())?;
    ccm_ctr(key, nonce, q, buf);
    let mut t = ccm_mac(key, nonce, q, tag.len(), aad, buf);
    let mut s0 = ccm_ctr_block(nonce, q, 0);
    key.block(&mut s0);
    for (a, b) in t.iter_mut().zip(s0.iter()) {
        *a ^= b;
    }
    s0.zeroize();
    let ok = ct_eq(t.get(..tag.len()).unwrap_or_default(), tag);
    t.zeroize();
    if ok {
        Ok(Ok(()))
    } else {
        buf.zeroize();
        Ok(Err(TagMismatch))
    }
}

// ------------------------------------------------------------------------- ChaCha20

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
#[allow(clippy::indexing_slicing)] // fixed-size 16-word ChaCha20 state, constant indices 0..16
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le32_at(b: &[u8], o: usize) -> u32 {
    let mut w = [0u8; 4];
    if let Some(s) = b.get(o..o + 4) {
        w.copy_from_slice(s);
    }
    u32::from_le_bytes(w)
}

/// A ChaCha20 key (RFC 8439), wiped on drop.
#[derive(Clone)]
pub struct ChaCha20 {
    key: Zeroizing<[u32; 8]>,
}

impl std::fmt::Debug for ChaCha20 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChaCha20(<redacted>)")
    }
}

impl ChaCha20 {
    /// Loads a 32-byte key.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut k = Zeroizing::new([0u32; 8]);
        for (i, w) in k.iter_mut().enumerate() {
            *w = le32_at(key, i * 4);
        }
        Self { key: k }
    }

    /// The keystream block for `counter` and the 96-bit `nonce`.
    #[allow(clippy::indexing_slicing)] // fixed-size state, constant indices
    pub fn block(&self, counter: u32, nonce: &[u8; 12]) -> Zeroizing<[u8; 64]> {
        let mut init = [0u32; 16];
        init[..4].copy_from_slice(&SIGMA);
        init[4..12].copy_from_slice(&self.key[..]);
        init[12] = counter;
        init[13] = le32_at(nonce, 0);
        init[14] = le32_at(nonce, 4);
        init[15] = le32_at(nonce, 8);
        let mut s = init;
        for _ in 0..10 {
            qr(&mut s, 0, 4, 8, 12);
            qr(&mut s, 1, 5, 9, 13);
            qr(&mut s, 2, 6, 10, 14);
            qr(&mut s, 3, 7, 11, 15);
            qr(&mut s, 0, 5, 10, 15);
            qr(&mut s, 1, 6, 11, 12);
            qr(&mut s, 2, 7, 8, 13);
            qr(&mut s, 3, 4, 9, 14);
        }
        let mut out = Zeroizing::new([0u8; 64]);
        for i in 0..16 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
        }
        s.zeroize();
        init.zeroize();
        out
    }

    /// XORs the keystream starting at block `counter` into `buf` (the counter wraps
    /// modulo 2^32, like the Linux and libsodium implementations).
    pub fn apply(&self, counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
        for (i, chunk) in buf.chunks_mut(64).enumerate() {
            let ks = self.block(counter.wrapping_add(i as u32), nonce);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
        }
    }
}

// ------------------------------------------------------------------------- Poly1305

/// Incremental Poly1305 (RFC 8439 §2.5) with a one-time 32-byte key.
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    used: usize,
}

impl std::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Poly1305(<redacted>)")
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
        self.buf.zeroize();
    }
}

impl Poly1305 {
    /// Starts a MAC with the one-time key `r || s`.
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            r: [
                le32_at(key, 0) & 0x03FF_FFFF,
                (le32_at(key, 3) >> 2) & 0x03FF_FF03,
                (le32_at(key, 6) >> 4) & 0x03FF_C0FF,
                (le32_at(key, 9) >> 6) & 0x03F0_3FFF,
                (le32_at(key, 12) >> 8) & 0x000F_FFFF,
            ],
            s: [
                le32_at(key, 16),
                le32_at(key, 20),
                le32_at(key, 24),
                le32_at(key, 28),
            ],
            h: [0; 5],
            buf: [0; 16],
            used: 0,
        }
    }

    #[allow(clippy::indexing_slicing)] // fixed-size limbs, constant indices
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let h = &mut self.h;
        h[0] += le32_at(m, 0) & 0x03FF_FFFF;
        h[1] += (le32_at(m, 3) >> 2) & 0x03FF_FFFF;
        h[2] += (le32_at(m, 6) >> 4) & 0x03FF_FFFF;
        h[3] += (le32_at(m, 9) >> 6) & 0x03FF_FFFF;
        h[4] += (le32_at(m, 12) >> 8) | hibit;
        let [h0, h1, h2, h3, h4] = h.map(u64::from);
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
        let mut c = d0 >> 26;
        h[0] = (d0 & 0x03FF_FFFF) as u32;
        d1 += c;
        c = d1 >> 26;
        h[1] = (d1 & 0x03FF_FFFF) as u32;
        d2 += c;
        c = d2 >> 26;
        h[2] = (d2 & 0x03FF_FFFF) as u32;
        d3 += c;
        c = d3 >> 26;
        h[3] = (d3 & 0x03FF_FFFF) as u32;
        d4 += c;
        c = d4 >> 26;
        h[4] = (d4 & 0x03FF_FFFF) as u32;
        h[0] += (c * 5) as u32;
        let c = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] += c;
    }

    /// Absorbs `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let take = (16 - self.used).min(data.len());
            let (head, rest) = data.split_at(take);
            if let Some(dst) = self.buf.get_mut(self.used..self.used + take) {
                dst.copy_from_slice(head);
            }
            self.used += take;
            data = rest;
            if self.used < 16 {
                return;
            }
            let b = self.buf;
            self.block(&b, 1 << 24);
            self.used = 0;
        }
        let (blocks, tail) = data.as_chunks::<16>();
        for b in blocks {
            self.block(b, 1 << 24);
        }
        if let Some(dst) = self.buf.get_mut(..tail.len()) {
            dst.copy_from_slice(tail);
        }
        self.used = tail.len();
    }

    /// Absorbs zero bytes up to the next 16-byte boundary (RFC 8439 AEAD padding).
    pub fn pad16(&mut self) {
        if self.used > 0 {
            let z = [0u8; 16];
            self.update(z.get(..16 - self.used).unwrap_or_default());
        }
    }

    /// The 16-byte tag.
    #[allow(clippy::indexing_slicing)] // fixed-size limbs, constant indices
    pub fn finalize(mut self) -> [u8; 16] {
        if self.used > 0 {
            let mut b = [0u8; 16];
            b[..self.used].copy_from_slice(&self.buf[..self.used]);
            b[self.used] = 1;
            self.block(&b, 0);
        }
        let mut h = self.h;
        let mut c = h[1] >> 26;
        h[1] &= 0x03FF_FFFF;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x03FF_FFFF;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x03FF_FFFF;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x03FF_FFFF;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] += c;
        // g = h + 5 - 2^130
        let mut g = [0u32; 5];
        g[0] = h[0].wrapping_add(5);
        c = g[0] >> 26;
        g[0] &= 0x03FF_FFFF;
        g[1] = h[1].wrapping_add(c);
        c = g[1] >> 26;
        g[1] &= 0x03FF_FFFF;
        g[2] = h[2].wrapping_add(c);
        c = g[2] >> 26;
        g[2] &= 0x03FF_FFFF;
        g[3] = h[3].wrapping_add(c);
        c = g[3] >> 26;
        g[3] &= 0x03FF_FFFF;
        g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);
        // Select h when g went negative.
        let mask = (g[4] >> 31).wrapping_sub(1);
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }
        let w0 = h[0] | (h[1] << 26);
        let w1 = (h[1] >> 6) | (h[2] << 20);
        let w2 = (h[2] >> 12) | (h[3] << 14);
        let w3 = (h[3] >> 18) | (h[4] << 8);
        let mut out = [0u8; 16];
        let mut f = u64::from(w0) + u64::from(self.s[0]);
        out[0..4].copy_from_slice(&(f as u32).to_le_bytes());
        f = u64::from(w1) + u64::from(self.s[1]) + (f >> 32);
        out[4..8].copy_from_slice(&(f as u32).to_le_bytes());
        f = u64::from(w2) + u64::from(self.s[2]) + (f >> 32);
        out[8..12].copy_from_slice(&(f as u32).to_le_bytes());
        f = u64::from(w3) + u64::from(self.s[3]) + (f >> 32);
        out[12..16].copy_from_slice(&(f as u32).to_le_bytes());
        h.zeroize();
        g.zeroize();
        out
    }

    /// One-shot MAC of `msg`.
    pub fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
        let mut p = Self::new(key);
        p.update(msg);
        p.finalize()
    }
}

// ------------------------------------------------------------- ChaCha20-Poly1305

fn chacha_poly_key(c: &ChaCha20, nonce: &[u8; 12]) -> Zeroizing<[u8; 32]> {
    let b = c.block(0, nonce);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(b.get(..32).unwrap_or(&[0u8; 32]));
    k
}

fn chacha_poly_tag(c: &ChaCha20, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let k = chacha_poly_key(c, nonce);
    let mut p = Poly1305::new(&k);
    p.update(aad);
    p.pad16();
    p.update(ct);
    p.pad16();
    p.update(&(aad.len() as u64).to_le_bytes());
    p.update(&(ct.len() as u64).to_le_bytes());
    p.finalize()
}

/// ChaCha20-Poly1305 AEAD encryption (RFC 8439 §2.8) of `buf` in place; returns the tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let c = ChaCha20::new(key);
    c.apply(1, nonce, buf);
    chacha_poly_tag(&c, nonce, aad, buf)
}

/// ChaCha20-Poly1305 AEAD decryption of `buf` in place, verifying `tag` first.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> std::result::Result<(), TagMismatch> {
    let c = ChaCha20::new(key);
    let expect = chacha_poly_tag(&c, nonce, aad, buf);
    if !ct_eq(&expect, tag) {
        return Err(TagMismatch);
    }
    c.apply(1, nonce, buf);
    Ok(())
}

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

    fn gcm_case(key: &str, iv: &str, pt: &str, aad: &str, ct: &str, tag: &str) {
        let k = AesKey::new(&unhex(key)).unwrap();
        let (iv, aad) = (unhex(iv), unhex(aad));
        let mut buf = unhex(pt);
        let t = gcm_encrypt(&k, &iv, &aad, &mut buf).unwrap();
        assert_eq!(buf, unhex(ct));
        assert_eq!(&t[..], &unhex(tag)[..]);
        gcm_decrypt(&k, &iv, &aad, &mut buf, &t).unwrap().unwrap();
        assert_eq!(buf, unhex(pt));
        let mut bad = t;
        bad[3] ^= 0x40;
        let mut ct2 = unhex(ct);
        assert_eq!(
            gcm_decrypt(&k, &iv, &aad, &mut ct2, &bad).unwrap(),
            Err(TagMismatch)
        );
        assert_eq!(ct2, unhex(ct), "ciphertext untouched on a mismatch");
    }

    /// The test cases of "The Galois/Counter Mode of Operation (GCM)" (McGrew & Viega),
    /// as used by NIST's GCM validation (AES-128 / 192 / 256).
    #[test]
    fn gcm_nist_vectors() {
        // Test case 1 and 2 (AES-128, zero key).
        gcm_case(
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a",
        );
        gcm_case(
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
        );
        // Test case 4 (AES-128 with AAD, 60-byte plaintext).
        let pt4 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                   1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
        gcm_case(
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            pt4,
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        );
        // Test case 6 (AES-128, 60-byte IV: the GHASH-derived J0 path).
        gcm_case(
            "feffe9928665731c6d6a8f9467308308",
            "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
             c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
            pt4,
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
             01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
            "619cc5aefffe0bfa462af43c1699d050",
        );
        // Test case 10 (AES-192 with AAD).
        gcm_case(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c",
            "cafebabefacedbaddecaf888",
            pt4,
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c\
             7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
            "2519498e80f1478f37ba55bd6d27618c",
        );
        // Test case 16 (AES-256 with AAD).
        gcm_case(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            pt4,
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        );
    }

    fn ccm_case(key: &str, nonce: &str, aad: &str, pt: &str, ct_tag: &str, tag_len: usize) {
        let k = AesKey::new(&unhex(key)).unwrap();
        let (nonce, aad) = (unhex(nonce), unhex(aad));
        let mut buf = unhex(pt);
        let tag = ccm_encrypt(&k, &nonce, &aad, &mut buf, tag_len).unwrap();
        let mut got = buf.clone();
        got.extend_from_slice(&tag);
        assert_eq!(got, unhex(ct_tag));
        ccm_decrypt(&k, &nonce, &aad, &mut buf, &tag)
            .unwrap()
            .unwrap();
        assert_eq!(buf, unhex(pt));
        let mut bad = tag.clone();
        bad[0] ^= 1;
        let mut ct = got[..got.len() - tag_len].to_vec();
        assert_eq!(
            ccm_decrypt(&k, &nonce, &aad, &mut ct, &bad).unwrap(),
            Err(TagMismatch)
        );
        assert!(ct.iter().all(|&b| b == 0), "plaintext wiped on a mismatch");
    }

    /// NIST SP 800-38C appendix C examples 1–3 and RFC 3610 packet vector #1.
    #[test]
    fn ccm_sp800_38c_and_rfc3610_vectors() {
        let key = "404142434445464748494a4b4c4d4e4f";
        ccm_case(
            key,
            "10111213141516",
            "0001020304050607",
            "20212223",
            "7162015b4dac255d",
            4,
        );
        ccm_case(
            key,
            "1011121314151617",
            "000102030405060708090a0b0c0d0e0f",
            "202122232425262728292a2b2c2d2e2f",
            "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd",
            6,
        );
        ccm_case(
            key,
            "101112131415161718191a1b",
            "000102030405060708090a0b0c0d0e0f10111213",
            "202122232425262728292a2b2c2d2e2f3031323334353637",
            "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951",
            8,
        );
        ccm_case(
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
            "00000003020100a0a1a2a3a4a5",
            "0001020304050607",
            "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0",
            8,
        );
    }

    /// The BitLocker profile (12-byte nonce, 16-byte tag, no AAD) agrees with the
    /// existing `primitives::ccm_open` used for FVEK unwrapping.
    #[test]
    fn ccm_matches_bitlocker_profile() {
        let raw = [7u8; 32];
        let k = AesKey::new(&raw).unwrap();
        let nonce = [9u8; 12];
        let pt = b"the volume master key, 44 bytes long........".to_vec();
        let mut buf = pt.clone();
        let tag = ccm_encrypt(&k, &nonce, &[], &mut buf, 16).unwrap();
        let mut sealed = tag.clone();
        sealed.extend_from_slice(&buf);
        let legacy = crate::primitives::Aes::new(&raw).unwrap();
        assert_eq!(
            &*crate::primitives::ccm_open(&legacy, &nonce, &sealed).unwrap(),
            &pt[..]
        );
    }

    #[test]
    fn chacha20_rfc8439_block_and_encryption() {
        // §2.3.2 block function.
        let key: [u8; 32] =
            unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let c = ChaCha20::new(&key);
        let nonce: [u8; 12] = unhex("000000090000004a00000000").try_into().unwrap();
        assert_eq!(
            &c.block(1, &nonce)[..],
            &unhex(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
                 d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            )[..]
        );
        // §2.4.2 encryption ("Ladies and Gentlemen ..."), counter 1.
        let nonce: [u8; 12] = unhex("000000000000004a00000000").try_into().unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = pt.to_vec();
        c.apply(1, &nonce, &mut buf);
        assert_eq!(
            buf,
            unhex(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
                 f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
                 07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
                 5af90bbf74a35be6b40b8eedf2785e42874d"
            )
        );
        c.apply(1, &nonce, &mut buf);
        assert_eq!(&buf[..], &pt[..]);
    }

    #[test]
    fn poly1305_rfc8439_vectors() {
        // §2.5.2.
        let key: [u8; 32] =
            unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        assert_eq!(
            Poly1305::mac(&key, msg).to_vec(),
            unhex("a8061dc1305136c6c22b8baf0c0127a9")
        );
        // Incremental updates of odd sizes give the same tag.
        let mut p = Poly1305::new(&key);
        for part in msg.chunks(5) {
            p.update(part);
        }
        assert_eq!(p.finalize(), Poly1305::mac(&key, msg));
        // Appendix A.3 test vector #1 (all-zero key and message) and #5 (h = 2^130-5
        // edge case: full reduction).
        assert_eq!(Poly1305::mac(&[0u8; 32], &[0u8; 64]), [0u8; 16]);
        let mut k5 = [0u8; 32];
        k5[0] = 2;
        let tag = Poly1305::mac(&k5, &[0xFF; 16]);
        assert_eq!(tag.to_vec(), unhex("03000000000000000000000000000000"));
        // #6: s overflow wraps.
        let mut k6 = [0u8; 32];
        k6[0] = 2;
        k6[16..].fill(0xFF);
        let mut m6 = [0u8; 16];
        m6[0] = 2;
        assert_eq!(
            Poly1305::mac(&k6, &m6).to_vec(),
            unhex("03000000000000000000000000000000")
        );
    }

    #[test]
    fn chacha20_poly1305_rfc8439_aead_vector() {
        // §2.8.2.
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = pt.to_vec();
        let tag = chacha20_poly1305_encrypt(&key, &nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            unhex(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
                 3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
                 92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
                 3ff4def08e4b7a9de576d26586cec64b6116"
            )
        );
        assert_eq!(tag.to_vec(), unhex("1ae10b594f09e26a7e902ecbd0600691"));
        chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(&buf[..], &pt[..]);
        let mut bad = tag;
        bad[15] ^= 1;
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut buf, &bad),
            Err(TagMismatch)
        );
    }
}
