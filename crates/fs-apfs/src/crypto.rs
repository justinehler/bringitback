//! Cryptographic primitives used by APFS native encryption.
//!
//! * **AES-XTS** with 512-byte data units ([`XtsKey`]). APFS encrypts every 512-byte
//!   sector separately; the tweak of a sector is its *unit number*: the byte offset of
//!   the sector from the start of the container divided by 512 (for file data the base
//!   comes from the extent's `crypto_id` instead of its physical address). A 32-byte key
//!   selects XTS-AES-128 and a 64-byte key XTS-AES-256.
//! * **RFC 3394 AES key wrap** ([`aes_unwrap`], [`aes_wrap`]) protecting the KEK and VEK.
//! * **PBKDF2-HMAC-SHA256** ([`pbkdf2_sha256`]) turning a password or personal recovery
//!   key into the key that unwraps a KEK.
//!
//! The block cipher itself comes from the RustCrypto `aes` crate; the modes are built
//! here so they can be audited in one place. All key material is wiped on drop.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Size of one XTS data unit (an APFS "crypto sector").
pub const XTS_UNIT: usize = 512;
/// RFC 3394 default initial value.
const KW_IV: [u8; 8] = [0xA6; 8];
/// Upper bound on PBKDF2 iterations accepted from disk (Apple uses well under 10^7).
pub const MAX_PBKDF2_ITERATIONS: u64 = 50_000_000;

#[derive(Clone)]
enum Aes {
    A128(Box<Aes128>),
    A256(Box<Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(|c| Self::A128(Box::new(c)))
                .map_err(|_| Error::InvalidArgument("bad AES-128 key".into())),
            32 => Aes256::new_from_slice(key)
                .map(|c| Self::A256(Box::new(c)))
                .map_err(|_| Error::InvalidArgument("bad AES-256 key".into())),
            n => Err(Error::InvalidArgument(format!("AES key of {n} bytes"))),
        }
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.encrypt_block(b),
            Self::A256(c) => c.encrypt_block(b),
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.decrypt_block(b),
            Self::A256(c) => c.decrypt_block(b),
        }
    }
}

/// An AES-XTS key (data key + tweak key) operating on 512-byte units.
#[derive(Clone)]
pub struct XtsKey {
    data: Aes,
    tweak: Aes,
    bits: u32,
}

impl std::fmt::Debug for XtsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XtsKey(AES-{}-XTS, <redacted>)", self.bits)
    }
}

/// Multiplies an XTS tweak by the primitive element α of GF(2^128) (little-endian).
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

impl XtsKey {
    /// Creates a key from `key1 || key2`: 32 bytes for XTS-AES-128, 64 for XTS-AES-256.
    pub fn new(key: &[u8]) -> Result<Self> {
        let half = match key.len() {
            32 => 16,
            64 => 32,
            n => return Err(Error::InvalidArgument(format!("XTS key of {n} bytes"))),
        };
        let (k1, k2) = key.split_at(half);
        Ok(Self {
            data: Aes::new(k1)?,
            tweak: Aes::new(k2)?,
            bits: (half * 8) as u32,
        })
    }

    /// The key APFS uses for keybags: the 16-byte UUID as both data and tweak key.
    pub fn from_uuid(uuid: &[u8; 16]) -> Result<Self> {
        let mut k = Zeroizing::new([0u8; 32]);
        let (a, b) = k.split_at_mut(16);
        a.copy_from_slice(uuid);
        b.copy_from_slice(uuid);
        Self::new(&k[..])
    }

    /// AES key size in bits (128 or 256).
    pub fn bits(&self) -> u32 {
        self.bits
    }

    fn process(&self, buf: &mut [u8], first_unit: u64, decrypt: bool) -> Result<()> {
        if !buf.len().is_multiple_of(XTS_UNIT) {
            return Err(Error::InvalidArgument(format!(
                "XTS buffer of {} bytes is not a multiple of {XTS_UNIT}",
                buf.len()
            )));
        }
        for (i, unit) in buf.as_chunks_mut::<XTS_UNIT>().0.iter_mut().enumerate() {
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&first_unit.wrapping_add(i as u64).to_le_bytes());
            self.tweak.encrypt(&mut t);
            for block in unit.as_chunks_mut::<16>().0 {
                let mut b = [0u8; 16];
                for (d, (s, k)) in b.iter_mut().zip(block.iter().zip(t.iter())) {
                    *d = s ^ k;
                }
                if decrypt {
                    self.data.decrypt(&mut b);
                } else {
                    self.data.encrypt(&mut b);
                }
                for (d, (s, k)) in block.iter_mut().zip(b.iter().zip(t.iter())) {
                    *d = s ^ k;
                }
                b.zeroize();
                gf_mul_alpha(&mut t);
            }
        }
        Ok(())
    }

    /// Decrypts `buf` in place; unit `k` of the buffer uses tweak `first_unit + k`.
    pub fn decrypt(&self, buf: &mut [u8], first_unit: u64) -> Result<()> {
        self.process(buf, first_unit, true)
    }

    /// Encrypts `buf` in place (used by fixture generators).
    pub fn encrypt(&self, buf: &mut [u8], first_unit: u64) -> Result<()> {
        self.process(buf, first_unit, false)
    }
}

/// Constant-time equality for equal-length authentication tags and key-wrap IVs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Unwraps an RFC 3394 AES key wrap. Returns `None` when the integrity check fails
/// (wrong key), an error for malformed input.
pub fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) || wrapped.len() > 1024 {
        return Err(Error::corrupt(format!(
            "wrapped key of {} bytes",
            wrapped.len()
        )));
    }
    let cipher = Aes::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(wrapped.get(..8).unwrap_or(&[0; 8]));
    let mut r = Zeroizing::new(wrapped.get(8..).unwrap_or_default().to_vec());
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * j + i as u64;
            let mut b = [0u8; 16];
            for (d, (x, y)) in b.iter_mut().zip(a.iter().zip(t.to_be_bytes())) {
                *d = x ^ y;
            }
            let ri = r
                .get_mut((i - 1) * 8..i * 8)
                .ok_or_else(|| Error::corrupt("key wrap index"))?;
            b[8..].copy_from_slice(ri);
            cipher.decrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            ri.copy_from_slice(&b[8..]);
            b.zeroize();
        }
    }
    if ct_eq(&a, &KW_IV) {
        Ok(Some(r))
    } else {
        Ok(None)
    }
}

/// Wraps `key` with RFC 3394 (used by fixture generators).
pub fn aes_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if key.len() < 16 || !key.len().is_multiple_of(8) {
        return Err(Error::InvalidArgument(format!(
            "cannot wrap a {}-byte key",
            key.len()
        )));
    }
    let cipher = Aes::new(kek)?;
    let n = key.len() / 8;
    let mut a = KW_IV;
    let mut r = key.to_vec();
    for j in 0..6u64 {
        for i in 1..=n {
            let t = (n as u64) * j + i as u64;
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            let ri = r
                .get_mut((i - 1) * 8..i * 8)
                .ok_or_else(|| Error::corrupt("key wrap index"))?;
            b[8..].copy_from_slice(ri);
            cipher.encrypt(&mut b);
            for (d, x) in a.iter_mut().zip(b[..8].iter().zip(t.to_be_bytes())) {
                *d = x.0 ^ x.1;
            }
            ri.copy_from_slice(&b[8..]);
        }
    }
    let mut out = a.to_vec();
    out.extend_from_slice(&r);
    r.zeroize();
    Ok(out)
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of any length, so construction cannot fail.
    let mut out = [0u8; 32];
    if let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) filling `out`.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u64, out: &mut [u8]) -> Result<()> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(Error::corrupt(format!(
            "PBKDF2 iteration count {iterations}"
        )));
    }
    let prf = <Hmac<Sha256> as Mac>::new_from_slice(password)
        .map_err(|_| Error::InvalidArgument("PBKDF2 password".into()))?;
    for (block_index, chunk) in out.chunks_mut(32).enumerate() {
        let mut mac = prf.clone();
        mac.update(salt);
        mac.update(&(block_index as u32 + 1).to_be_bytes());
        let mut u = Zeroizing::new([0u8; 32]);
        u.copy_from_slice(&mac.finalize().into_bytes());
        let mut acc = Zeroizing::new(*u);
        for _ in 1..iterations {
            let mut mac = prf.clone();
            mac.update(&u[..]);
            u.copy_from_slice(&mac.finalize().into_bytes());
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let n = chunk.len();
        chunk.copy_from_slice(acc.get(..n).unwrap_or_default());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc3394_vectors() {
        // RFC 3394 §4.1 (128-bit KEK, 128-bit key) and §4.6 (256-bit KEK, 256-bit key).
        let kek = hex("000102030405060708090A0B0C0D0E0F");
        let key = hex("00112233445566778899AABBCCDDEEFF");
        let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(aes_wrap(&kek, &key).unwrap(), wrapped);
        assert_eq!(&aes_unwrap(&kek, &wrapped).unwrap().unwrap()[..], &key[..]);
        let kek = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let key = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let wrapped =
            hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
        assert_eq!(aes_wrap(&kek, &key).unwrap(), wrapped);
        assert_eq!(&aes_unwrap(&kek, &wrapped).unwrap().unwrap()[..], &key[..]);
        let mut bad = wrapped.clone();
        bad[5] ^= 1;
        assert!(aes_unwrap(&kek, &bad).unwrap().is_none());
        assert!(aes_unwrap(&kek, &wrapped[..20]).is_err());
    }

    #[test]
    fn pbkdf2_vectors() {
        // RFC 7914 §11 PBKDF2-HMAC-SHA256 test vectors.
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            hex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
        );
        let mut out = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 4096, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            hex("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
        );
        assert!(pbkdf2_sha256(b"p", b"s", 0, &mut out).is_err());
    }

    #[test]
    fn xts_ieee_vector() {
        // IEEE 1619-2007 XTS-AES-128 vector 4 (512-byte data unit, sequence number 0).
        let key = hex("2718281828459045235360287471352631415926535897932384626433832795");
        let pt: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let x = XtsKey::new(&key).unwrap();
        let mut buf = pt.clone();
        x.encrypt(&mut buf, 0).unwrap();
        assert_eq!(
            &buf[..32],
            &hex("27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c")[..]
        );
        x.decrypt(&mut buf, 0).unwrap();
        assert_eq!(buf, pt);
        // Units use consecutive tweaks.
        let mut two = [pt.clone(), pt.clone()].concat();
        x.encrypt(&mut two, 7).unwrap();
        let mut second = pt.clone();
        x.encrypt(&mut second, 8).unwrap();
        assert_eq!(&two[512..], &second[..]);
        assert!(x.decrypt(&mut [0u8; 100], 0).is_err());
        assert_eq!(format!("{x:?}"), "XtsKey(AES-128-XTS, <redacted>)");
    }
}
