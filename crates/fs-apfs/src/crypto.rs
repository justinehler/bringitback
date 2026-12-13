//! Cryptographic primitives used by APFS native encryption, as thin adapters over the
//! audited implementations in [`bib_crypto::primitives`].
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
//! All key material is wiped on drop (the shared primitives wrap key schedules and
//! intermediate buffers in `zeroize`).

use bib_crypto::primitives::{self, Xts};
use bib_crypto::CryptoError;
use zeroize::Zeroizing;

pub use bib_crypto::primitives::{ct_eq, hmac_sha256};

use crate::error::{Error, Result};

/// Size of one XTS data unit (an APFS "crypto sector").
pub const XTS_UNIT: usize = 512;
/// Upper bound on PBKDF2 iterations accepted from disk (Apple uses well under 10^7).
pub const MAX_PBKDF2_ITERATIONS: u64 = 50_000_000;

fn map_err(e: CryptoError) -> Error {
    match e {
        CryptoError::Io(e) => Error::Io(e),
        CryptoError::Corrupt(m) => Error::Corrupt(m),
        CryptoError::Unsupported(m) => Error::InvalidArgument(m),
        CryptoError::WrongCredentials => Error::BadCredentials,
        other => Error::InvalidArgument(other.to_string()),
    }
}

/// An AES-XTS key (data key + tweak key) operating on 512-byte units.
#[derive(Clone)]
pub struct XtsKey {
    inner: Xts,
}

impl std::fmt::Debug for XtsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XtsKey(AES-{}-XTS, <redacted>)", self.bits())
    }
}

impl XtsKey {
    /// Creates a key from `key1 || key2`: 32 bytes for XTS-AES-128, 64 for XTS-AES-256.
    pub fn new(key: &[u8]) -> Result<Self> {
        if !matches!(key.len(), 32 | 64) {
            return Err(Error::InvalidArgument(format!(
                "XTS key of {} bytes",
                key.len()
            )));
        }
        Ok(Self {
            inner: Xts::new(key).map_err(map_err)?,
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
        self.inner.bits()
    }

    fn check(buf: &[u8]) -> Result<()> {
        if buf.len().is_multiple_of(XTS_UNIT) {
            Ok(())
        } else {
            Err(Error::InvalidArgument(format!(
                "XTS buffer of {} bytes is not a multiple of {XTS_UNIT}",
                buf.len()
            )))
        }
    }

    /// Decrypts `buf` in place; unit `k` of the buffer uses tweak `first_unit + k`.
    pub fn decrypt(&self, buf: &mut [u8], first_unit: u64) -> Result<()> {
        Self::check(buf)?;
        self.inner
            .decrypt_units(buf, first_unit, XTS_UNIT)
            .map_err(map_err)
    }

    /// Encrypts `buf` in place (used by fixture generators).
    pub fn encrypt(&self, buf: &mut [u8], first_unit: u64) -> Result<()> {
        Self::check(buf)?;
        self.inner
            .encrypt_units(buf, first_unit, XTS_UNIT)
            .map_err(map_err)
    }
}

/// Unwraps an RFC 3394 AES key wrap. Returns `None` when the integrity check fails
/// (wrong key), an error for malformed input.
pub fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    primitives::aes_key_unwrap(kek, wrapped).map_err(map_err)
}

/// Wraps `key` with RFC 3394 (used by fixture generators).
pub fn aes_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    primitives::aes_key_wrap(kek, key).map_err(map_err)
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) filling `out`; refuses `0` or more than
/// [`MAX_PBKDF2_ITERATIONS`] iterations.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u64, out: &mut [u8]) -> Result<()> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(Error::corrupt(format!(
            "PBKDF2 iteration count {iterations}"
        )));
    }
    primitives::pbkdf2_sha256(password, salt, iterations, out).map_err(map_err)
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
