//! bcachefs encryption: the superblock key (`bch_sb_field_crypt`), ChaCha20 and the
//! Poly1305 MACs of encrypted btree nodes, journal entries and data extents.
//!
//! * The passphrase gives a user key through scrypt (salt `"bcache\0"`, `N`, `r` and
//!   `p` stored as base-2 logarithms). ChaCha20 under the user key, with the nonce
//!   `[0, 0, uuid[0..4], uuid[4..8]]`, decrypts the 40-byte `bch_encrypted_key`;
//!   the right passphrase yields the magic `"bch**key"` and the 32-byte master key.
//!   A key stored with that magic in the clear (encryption switched off) needs no
//!   passphrase.
//! * Everything else is encrypt-then-MAC under the master key: a 128-bit `nonce`
//!   whose first word is the ChaCha20 block counter, and a Poly1305 key taken from
//!   the keystream of the same nonce with `BCH_NONCE_POLY` in its last word. The MAC
//!   is truncated to 10 (`chacha20_poly1305_80`) or 16 bytes and stored as a
//!   `bch_csum` (`lo`, `hi`, little-endian).

use bib_crypto::aead::{ChaCha20, Poly1305};
use bib_crypto::kdf;
use bib_crypto::zeroize::{Zeroize, Zeroizing};
use bib_fs::BibFsError;

use crate::csum::kind;
use crate::sb::{Crypt, BCH_KEY_MAGIC};

/// `BCH_NONCE_EXTENT`.
pub const NONCE_EXTENT: u32 = 1 << 28;
/// `BCH_NONCE_BTREE`.
pub const NONCE_BTREE: u32 = 2 << 28;
/// `BCH_NONCE_JOURNAL`.
pub const NONCE_JOURNAL: u32 = 3 << 28;
/// `BCH_NONCE_POLY`.
pub const NONCE_POLY: u32 = 1 << 31;
/// scrypt salt of `derive_passphrase` (`"bcache"` with its terminating NUL).
pub const SCRYPT_SALT: &[u8] = b"bcache\0";
/// Size of `bch_encrypted_key` (magic + 32-byte key).
pub const ENCRYPTED_KEY_LEN: usize = 40;
/// `BCH_KDF_SCRYPT`.
pub const KDF_SCRYPT: u8 = 0;

/// `struct nonce`: four little-endian words; `d[0]` is the ChaCha20 block counter.
pub type Nonce = [u32; 4];

/// Whether checksum type `ty` is ChaCha20/Poly1305.
pub fn is_encryption(ty: u8) -> bool {
    matches!(ty, kind::CHACHA20_POLY1305_80 | kind::CHACHA20_POLY1305_128)
}

/// `nonce_add`: advances the block counter by `bytes / 64`.
pub fn nonce_add(n: Nonce, bytes: u64) -> Nonce {
    let [d0, d1, d2, d3] = n;
    [d0.wrapping_add((bytes / 64) as u32), d1, d2, d3]
}

/// `btree_nonce`: of a bset (`seq`, `journal_seq`) written at byte `offset` of its
/// node.
pub fn btree_nonce(seq: u64, journal_seq: u64, offset: u64) -> Nonce {
    [
        offset as u32,
        seq as u32,
        (seq >> 32) as u32,
        (journal_seq as u32) ^ NONCE_BTREE,
    ]
}

/// `journal_nonce` of the jset with sequence number `seq`.
pub fn journal_nonce(seq: u64) -> Nonce {
    [0, seq as u32, (seq >> 32) as u32, NONCE_JOURNAL]
}

/// `extent_nonce`: of an extent with version (`hi`, `lo`) whose CRC entry has
/// `compression` (0 when uncompressed), uncompressed size `usize` (sectors) and
/// `nonce` (sectors).
pub fn extent_nonce(version: (u32, u64), compression: u8, usize: u32, nonce: u32) -> Nonce {
    let size = if compression != 0 { usize } else { 0 };
    let n = [
        size << 22,
        version.1 as u32,
        (version.1 >> 32) as u32,
        (version.0 | (u32::from(compression) << 24)) ^ NONCE_EXTENT,
    ];
    nonce_add(n, u64::from(nonce) << 9)
}

fn nonce_bytes(n: &Nonce) -> [u8; 12] {
    let mut out = [0u8; 12];
    for (d, s) in out
        .iter_mut()
        .zip(n.iter().skip(1).flat_map(|w| w.to_le_bytes()))
    {
        *d = s;
    }
    out
}

/// The unwrapped master key.
#[derive(Clone)]
pub struct Key {
    chacha: ChaCha20,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bcachefs::Key(<redacted>)")
    }
}

impl Key {
    /// Loads a 32-byte key.
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            chacha: ChaCha20::new(key),
        }
    }

    /// Encrypts or decrypts `buf` in place with the keystream of `nonce`
    /// (`bch2_encrypt`).
    pub fn crypt(&self, nonce: Nonce, buf: &mut [u8]) {
        self.chacha.apply(nonce[0], &nonce_bytes(&nonce), buf);
    }

    /// `bch2_checksum` of `data` for an encryption checksum type: the Poly1305 MAC,
    /// truncated to the type's width, as (`lo`, `hi`). `None` for other types.
    pub fn mac(&self, ty: u8, nonce: Nonce, data: &[u8]) -> Option<(u64, u64)> {
        let width = match ty {
            kind::CHACHA20_POLY1305_80 => 10,
            kind::CHACHA20_POLY1305_128 => 16,
            _ => return None,
        };
        let [d0, d1, d2, d3] = nonce;
        let mut pk = Zeroizing::new([0u8; 32]);
        self.crypt([d0, d1, d2, d3 ^ NONCE_POLY], pk.as_mut_slice());
        let tag = Poly1305::mac(&pk, data);
        let mut b = [0u8; 16];
        for (d, s) in b.iter_mut().zip(tag.iter()).take(width) {
            *d = *s;
        }
        let (lo, hi) = b.split_at(8);
        let word = |x: &[u8]| x.iter().rev().fold(0u64, |a, &v| (a << 8) | u64::from(v));
        Some((word(lo), word(hi)))
    }

    /// Verifies a stored (`lo`, `hi`) MAC; `None` for non-encryption types.
    pub fn verify(&self, ty: u8, nonce: Nonce, data: &[u8], lo: u64, hi: u64) -> Option<bool> {
        self.mac(ty, nonce, data).map(|(l, h)| {
            // Constant-time comparison of the 16 stored bytes.
            ((l ^ lo) | (h ^ hi)) == 0
        })
    }
}

/// The 32-byte master key of an encrypted key that decrypted correctly.
fn key_of(plain: &[u8; ENCRYPTED_KEY_LEN]) -> Option<Key> {
    let (magic, key) = plain.split_at(8);
    let magic: [u8; 8] = magic.try_into().ok()?;
    if u64::from_le_bytes(magic) != BCH_KEY_MAGIC {
        return None;
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(key.get(..32)?);
    Some(Key::new(&k))
}

/// `bch2_sb_key_nonce`: from the first 8 bytes of the internal UUID.
pub fn sb_key_nonce(uuid: &[u8; 16]) -> Nonce {
    let w = |i: usize| {
        u32::from_le_bytes([
            uuid.get(i).copied().unwrap_or(0),
            uuid.get(i + 1).copied().unwrap_or(0),
            uuid.get(i + 2).copied().unwrap_or(0),
            uuid.get(i + 3).copied().unwrap_or(0),
        ])
    };
    [0, 0, w(0), w(4)]
}

/// The master key when the superblock stores it unencrypted.
pub fn plaintext_key(c: &Crypt) -> Option<Key> {
    key_of(&c.key)
}

/// `derive_passphrase`: the user key of `passphrase`.
pub fn user_key(c: &Crypt, passphrase: &str) -> Result<Zeroizing<[u8; 32]>, BibFsError> {
    if c.kdf != KDF_SCRYPT {
        return Err(BibFsError::Unsupported(format!(
            "bcachefs key derivation function {}",
            c.kdf
        )));
    }
    let (n, r, p) = c.scrypt;
    let pow = |x: u16| -> Result<u32, BibFsError> {
        1u32.checked_shl(u32::from(x))
            .filter(|_| x < 31)
            .ok_or_else(|| BibFsError::Corrupt(format!("scrypt parameter 2^{x} out of range")))
    };
    let k = kdf::scrypt(
        passphrase.as_bytes(),
        SCRYPT_SALT,
        u32::from(n),
        pow(r)?,
        pow(p)?,
        32,
    )
    .map_err(|e| match e {
        bib_crypto::CryptoError::Unsupported(m) => BibFsError::Unsupported(m),
        other => BibFsError::Corrupt(other.to_string()),
    })?;
    let mut out = Zeroizing::new([0u8; 32]);
    for (d, s) in out.iter_mut().zip(k.iter()) {
        *d = *s;
    }
    Ok(out)
}

/// Decrypts the superblock key with a user key; `None` when it is the wrong key.
pub fn unwrap_key(c: &Crypt, uuid: &[u8; 16], user: &[u8; 32]) -> Option<Key> {
    let mut buf = Zeroizing::new(c.key);
    Key::new(user).crypt(sb_key_nonce(uuid), buf.as_mut_slice());
    key_of(&buf)
}

/// Wraps `master` under `user` (test image generators): the 40 bytes of the
/// superblock's `bch_encrypted_key`.
pub fn wrap_key(uuid: &[u8; 16], user: &[u8; 32], master: &[u8; 32]) -> [u8; ENCRYPTED_KEY_LEN] {
    let mut buf = [0u8; ENCRYPTED_KEY_LEN];
    for (d, s) in buf
        .iter_mut()
        .zip(BCH_KEY_MAGIC.to_le_bytes().iter().chain(master.iter()))
    {
        *d = *s;
    }
    Key::new(user).crypt(sb_key_nonce(uuid), &mut buf);
    buf
}

/// Unlocks with `passphrase`: the master key, or `BadCredentials`.
pub fn unlock(c: &Crypt, uuid: &[u8; 16], passphrase: &str) -> Result<Key, BibFsError> {
    let mut user = user_key(c, passphrase)?;
    let k = unwrap_key(c, uuid, &user);
    user.zeroize();
    k.ok_or(BibFsError::BadCredentials)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn crypt_field(key: [u8; 40]) -> Crypt {
        Crypt {
            kdf: 0,
            scrypt: (4, 0, 0),
            passphrase: true,
            key,
        }
    }

    #[test]
    fn chacha_counter_layout() {
        // The keystream of nonce [1, 0, 0x4a000000, 0] at counter 1 is RFC 8439
        // §2.4.2's.
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let k = Key::new(&key);
        let mut buf = *b"Ladies and Gentlemen of the class of '99: If I could offer you o";
        k.crypt([1, 0, 0x4a00_0000, 0], &mut buf);
        assert_eq!(
            &buf[..16],
            &[
                0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
                0x69, 0x81
            ]
        );
        // nonce_add moves whole blocks.
        let mut whole = [0u8; 192];
        k.crypt([7, 1, 2, 3], &mut whole);
        let mut tail = [0u8; 64];
        k.crypt(nonce_add([7, 1, 2, 3], 128), &mut tail);
        assert_eq!(&whole[128..], &tail[..]);
    }

    #[test]
    fn nonces() {
        assert_eq!(
            btree_nonce(0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 512),
            [512, 0x3333_4444, 0x1111_2222, 0x7777_8888 ^ (2 << 28)]
        );
        assert_eq!(journal_nonce(0x1_0000_0002), [0, 2, 1, 3 << 28]);
        // Uncompressed: no size; the CRC nonce (sectors) advances 8 blocks each.
        assert_eq!(extent_nonce((0, 5), 0, 8, 2), [16, 5, 0, 1 << 28]);
        assert_eq!(
            extent_nonce((1, 1 << 32), 3, 8, 0),
            [8 << 22, 0, 1, (1 | (3 << 24)) ^ (1 << 28)]
        );
    }

    #[test]
    fn macs_are_truncated_and_verified() {
        let k = Key::new(&[9u8; 32]);
        let n = [0, 1, 2, NONCE_JOURNAL];
        let (lo, hi) = k.mac(kind::CHACHA20_POLY1305_80, n, b"data").unwrap();
        assert!(hi <= 0xFFFF);
        let (lo2, hi2) = k.mac(kind::CHACHA20_POLY1305_128, n, b"data").unwrap();
        assert_eq!(lo, lo2);
        assert_eq!(hi, hi2 & 0xFFFF);
        // Poly1305 under the keystream-derived key.
        let mut pk = [0u8; 32];
        k.crypt([0, 1, 2, NONCE_JOURNAL ^ NONCE_POLY], &mut pk);
        let tag = Poly1305::mac(&pk, b"data");
        assert_eq!(lo2.to_le_bytes(), tag[..8]);
        assert_eq!(hi2.to_le_bytes(), tag[8..]);
        assert_eq!(
            k.verify(kind::CHACHA20_POLY1305_80, n, b"data", lo, hi),
            Some(true)
        );
        assert_eq!(
            k.verify(kind::CHACHA20_POLY1305_80, n, b"date", lo, hi),
            Some(false)
        );
        assert_eq!(k.verify(kind::CRC32C, n, b"data", lo, hi), None);
    }

    #[test]
    fn superblock_key_round_trip() {
        let uuid: [u8; 16] = std::array::from_fn(|i| 0x30 + i as u8);
        let master = [0x42u8; 32];
        let c0 = crypt_field([0; 40]);
        let user = user_key(&c0, "secret").unwrap();
        let c = crypt_field(wrap_key(&uuid, &user, &master));
        assert!(plaintext_key(&c).is_none());
        let k = unlock(&c, &uuid, "secret").unwrap();
        let mut a = [0u8; 64];
        k.crypt([0, 0, 0, 0], &mut a);
        let mut b = [0u8; 64];
        Key::new(&master).crypt([0, 0, 0, 0], &mut b);
        assert_eq!(a, b);
        assert!(matches!(
            unlock(&c, &uuid, "wrong"),
            Err(BibFsError::BadCredentials)
        ));
        // Another filesystem's UUID gives another nonce.
        let mut other = uuid;
        other[0] ^= 1;
        assert!(unlock(&c, &other, "secret").is_err());
        // A key stored in the clear.
        let mut clear = [0u8; 40];
        clear[..8].copy_from_slice(&BCH_KEY_MAGIC.to_le_bytes());
        clear[8..].copy_from_slice(&master);
        assert!(plaintext_key(&crypt_field(clear)).is_some());
        // Unknown KDFs and absurd costs are refused.
        let mut bad = c;
        bad.kdf = 1;
        assert!(matches!(
            user_key(&bad, "x"),
            Err(BibFsError::Unsupported(_))
        ));
        bad.kdf = 0;
        bad.scrypt = (40, 3, 0);
        assert!(user_key(&bad, "x").is_err());
    }

    #[test]
    fn matches_upstream_bcachefs_tools_scrypt_vector() {
        // Vector from koverstreet/bcachefs-tools fs/data/checksum.rs::tests::derive_passphrase
        let mut c = crypt_field([0; 40]);
        c.scrypt = (10, 3, 1);
        let key = user_key(&c, "bcachefs").unwrap();
        assert_eq!(
            *key,
            [
                0x4d, 0xb6, 0x7a, 0x7e, 0x9b, 0x9e, 0x94, 0x6f, 0xfc, 0xa4, 0xde, 0xcb, 0x72, 0x20,
                0x05, 0xed, 0x3a, 0x76, 0xac, 0xcd, 0x35, 0x19, 0x56, 0xa3, 0x34, 0x73, 0x5b, 0x9f,
                0x74, 0x45, 0xf8, 0x1e,
            ]
        );
    }
}
