//! ZFS native encryption (`com.datto:encryption`), read-only.
//!
//! * Every encrypted dataset has a DSL crypto key object (`DMU_OT_DSL_KEYCHAIN`, a ZAP
//!   named by its zapified DSL directory's `com.datto:crypto_key_obj`) holding the
//!   cipher suite, the dataset's master key and HMAC key wrapped (AES-256 in the
//!   suite's GCM / CCM mode, 12-byte IV, 16-byte MAC, `guid || crypt || version` as
//!   associated data) and, at the encryption root, how the wrapping key is obtained:
//!   `keyformat` (raw, hex or passphrase), `pbkdf2salt` and `pbkdf2iters`
//!   (PBKDF2-HMAC-SHA1 over the passphrase with the salt as 8 little-endian bytes).
//! * Level-0 blocks of encrypted object types carry their 8-byte salt and 12-byte IV in
//!   the third DVA (and the upper half of `blk_fill`) and their 16-byte MAC in checksum
//!   words 2 and 3. The block key is `HKDF-SHA512(master key, info = salt)`; the
//!   physical (compressed) bytes are AES-GCM / AES-CCM ciphertext without associated
//!   data.
//! * Dnode blocks are special: dnode cores and block pointers stay readable and are
//!   authenticated as associated data; only the bonus buffers of dnodes with an
//!   encrypted bonus type (system attributes) are encrypted, as one stream.
//! * Indirect blocks and object sets are authenticated, not encrypted; the first two
//!   checksum words of every `BP_USES_CRYPT` block (but object sets) hold the checksum,
//!   XOR-folded for non-dedup checksums. An indirect block's MAC (checksum words 2
//!   and 3) is the truncated SHA-512 of its children's portable block-pointer fields
//!   and MACs ([`indirect_mac_ok`], verifiable without the key); an object set carries
//!   two HMAC-SHA512 MACs (portable: type and meta dnode; local: user accounting
//!   dnodes) keyed with the dataset's HMAC key ([`MasterKey::objset_macs_ok`]); other
//!   level-0 blocks of unencrypted object types carry an HMAC of their physical bytes
//!   ([`MasterKey::block_mac_ok`]).
//!
//! Everything here only reads; key material is wiped when dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bib_crypto::aead::{self, AesKey};
use bib_crypto::kdf;
use bib_crypto::zeroize::{Zeroize, Zeroizing};
use bib_fs::{BibFsError, UnlockCredentials};
use sha2::{Digest, Sha512};

use crate::blkptr::{BlkPtr, BLKPTR_SIZE};
use crate::bytes::{corrupt, Endian};
use crate::checksum::{self, kind as ck, Cksum, Verify};
use crate::dnode::{ot, DNODE_CORE, DNODE_FLAG_SPILL_BLKPTR, DNODE_SIZE};
use crate::zap::Zap;

/// `DSL_CRYPTO_SUITE` values of the supported suites.
pub mod suite {
    /// `aes-128-ccm`.
    pub const AES_128_CCM: u64 = 3;
    /// `aes-192-ccm`.
    pub const AES_192_CCM: u64 = 4;
    /// `aes-256-ccm`.
    pub const AES_256_CCM: u64 = 5;
    /// `aes-128-gcm`.
    pub const AES_128_GCM: u64 = 6;
    /// `aes-192-gcm`.
    pub const AES_192_GCM: u64 = 7;
    /// `aes-256-gcm` (the default of `encryption=on`).
    pub const AES_256_GCM: u64 = 8;
}

/// `keyformat` values.
pub mod keyformat {
    /// 32 raw bytes.
    pub const RAW: u64 = 1;
    /// 64 hexadecimal digits.
    pub const HEX: u64 = 2;
    /// A passphrase (PBKDF2-HMAC-SHA1).
    pub const PASSPHRASE: u64 = 3;
}

/// AEAD mode of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// AES-CCM (16-byte MAC, 12-byte nonce).
    Ccm,
    /// AES-GCM (16-byte tag, 96-bit IV).
    Gcm,
}

/// Mode and key length of suite `crypt`.
pub fn suite_params(crypt: u64) -> Option<(Mode, usize)> {
    Some(match crypt {
        suite::AES_128_CCM => (Mode::Ccm, 16),
        suite::AES_192_CCM => (Mode::Ccm, 24),
        suite::AES_256_CCM => (Mode::Ccm, 32),
        suite::AES_128_GCM => (Mode::Gcm, 16),
        suite::AES_192_GCM => (Mode::Gcm, 24),
        suite::AES_256_GCM => (Mode::Gcm, 32),
        _ => return None,
    })
}

/// Wrapping-key length (always AES-256).
pub const WRAPPING_KEY_LEN: usize = 32;
/// IV length of blocks and wrapped keys.
pub const IV_LEN: usize = 12;
/// MAC length of blocks and wrapped keys.
pub const MAC_LEN: usize = 16;
/// HMAC key length.
pub const HMAC_KEY_LEN: usize = 64;
/// Largest master key.
pub const MASTER_KEY_MAX_LEN: usize = 32;
/// Current `DSL_CRYPTO_VERSION`.
pub const KEY_VERSION: u64 = 1;

/// `DMU_OT_IS_ENCRYPTED`: whether level-0 blocks (and bonus buffers) of object type
/// `t` are encrypted (otherwise they are only authenticated).
pub fn ot_is_encrypted(t: u8) -> bool {
    if t & ot::NEWTYPE != 0 {
        return t & ot::NEWTYPE_ENCRYPTED != 0;
    }
    // dmu_ot[].ot_encrypt: ZIL, dnodes, ACLs, file / zvol contents, directories, the
    // unlinked set, other uint8 / uint64 arrays, FUID tables, system attributes and
    // their registration / layout ZAPs, and dedup'd blocks.
    matches!(
        t,
        9 | 10 | 18 | 19 | 20 | 22 | 23 | 25 | 26 | 33 | 34 | 35 | 44 | 45 | 46 | 47 | 49
    )
}

/// `BP_IS_ENCRYPTED`.
pub fn bp_is_encrypted(bp: &BlkPtr) -> bool {
    bp.uses_crypt() && !bp.is_embedded() && bp.level() == 0 && ot_is_encrypted(bp.typ())
}

/// Number of DVAs a block pointer may use (the third holds the salt and IV of
/// encrypted blocks).
pub fn dva_count(bp: &BlkPtr) -> usize {
    if bp_is_encrypted(bp) {
        2
    } else {
        3
    }
}

fn word_bytes(w: u64, e: Endian) -> [u8; 8] {
    match e {
        Endian::Little => w.to_le_bytes(),
        Endian::Big => w.to_be_bytes(),
    }
}

/// Salt, IV and MAC of an encrypted block pointer (as raw bytes, in the order the
/// writing host stored them).
pub fn bp_params(bp: &BlkPtr) -> ([u8; 8], [u8; IV_LEN], [u8; MAC_LEN]) {
    let e = bp.byteorder();
    let w = |i: usize| bp.words.get(i).copied().unwrap_or(0);
    let salt = word_bytes(w(4), e);
    let iv2 = (w(11) >> 32) as u32;
    let iv2 = match e {
        Endian::Little => iv2.to_le_bytes(),
        Endian::Big => iv2.to_be_bytes(),
    };
    let mut iv = [0u8; IV_LEN];
    for (d, s) in iv
        .iter_mut()
        .zip(word_bytes(w(5), e).iter().chain(iv2.iter()))
    {
        *d = *s;
    }
    let mut mac = [0u8; MAC_LEN];
    for (d, s) in mac.iter_mut().zip(
        word_bytes(w(14), e)
            .iter()
            .chain(word_bytes(w(15), e).iter()),
    ) {
        *d = *s;
    }
    (salt, iv, mac)
}

/// Whether checksum `k` is dedup-capable (its full width is kept; otherwise the
/// checksum words 2 and 3 are folded into words 0 and 1 under a MAC).
fn dedup_capable(k: u8) -> bool {
    matches!(k, ck::SHA256 | ck::SHA512 | ck::SKEIN | ck::BLAKE3)
}

/// Folds a computed checksum the way `zio_checksum_handle_crypt` stores it: words 0 and
/// 1 (XORed with words 2 and 3 for non-dedup checksums); words 2 and 3 are the MAC.
pub fn crypt_checksum(k: u8, c: &Cksum) -> [u64; 2] {
    if dedup_capable(k) {
        [c[0], c[1]]
    } else {
        [c[0] ^ c[2], c[1] ^ c[3]]
    }
}

/// Verifies the physical bytes of a `BP_USES_CRYPT` block (but not an object set).
pub fn verify_crypt_checksum(bp: &BlkPtr, raw: &[u8]) -> Verify {
    match checksum::compute(bp.checksum(), raw, bp.byteorder()) {
        None => Verify::Unchecked,
        Some(c) => {
            let got = crypt_checksum(bp.checksum(), &c);
            let want = bp.cksum();
            if got[0] == want[0] && got[1] == want[1] {
                Verify::Ok
            } else {
                Verify::Mismatch
            }
        }
    }
}

/// The DSL crypto key object of one dataset.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct KeyObject {
    /// `DSL_CRYPTO_SUITE`.
    pub suite: u64,
    /// `DSL_CRYPTO_GUID`.
    pub guid: u64,
    /// `DSL_CRYPTO_VERSION` (0 or 1).
    pub version: u64,
    /// `DSL_CRYPTO_IV`.
    pub iv: [u8; IV_LEN],
    /// `DSL_CRYPTO_MAC`.
    pub mac: [u8; MAC_LEN],
    /// `DSL_CRYPTO_MASTER_KEY_1` (wrapped).
    pub master: Vec<u8>,
    /// `DSL_CRYPTO_HMAC_KEY_1` (wrapped).
    pub hmac: Vec<u8>,
    /// `DSL_CRYPTO_ROOT_DDOBJ`: the encryption root's DSL directory.
    pub root_ddobj: u64,
    /// `keyformat`.
    pub keyformat: Option<u64>,
    /// `pbkdf2salt`.
    pub pbkdf2_salt: Option<u64>,
    /// `pbkdf2iters`.
    pub pbkdf2_iters: Option<u64>,
}

impl std::fmt::Debug for KeyObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyObject")
            .field("suite", &self.suite)
            .field("guid", &self.guid)
            .field("version", &self.version)
            .field("root_ddobj", &self.root_ddobj)
            .field("keyformat", &self.keyformat)
            .field("pbkdf2_iters", &self.pbkdf2_iters)
            .finish_non_exhaustive()
    }
}

fn zap_bytes<const N: usize>(z: &Zap, name: &str) -> Option<[u8; N]> {
    let e = z.entry(name)?;
    if e.int_len != 1 || e.values.len() < N {
        return None;
    }
    let mut out = [0u8; N];
    for (o, v) in out.iter_mut().zip(&e.values) {
        *o = *v as u8;
    }
    Some(out)
}

fn zap_vec(z: &Zap, name: &str, len: usize) -> Option<Vec<u8>> {
    let e = z.entry(name)?;
    (e.int_len == 1 && e.values.len() >= len)
        .then(|| e.values.iter().take(len).map(|v| *v as u8).collect())
}

impl KeyObject {
    /// Decodes the ZAP of a DSL crypto key object.
    pub fn from_zap(z: &Zap) -> Result<Self, String> {
        let suite = z
            .get("DSL_CRYPTO_SUITE")
            .ok_or("crypto key object has no DSL_CRYPTO_SUITE")?;
        Ok(Self {
            suite,
            guid: z.get("DSL_CRYPTO_GUID").unwrap_or(0),
            version: z.get("DSL_CRYPTO_VERSION").unwrap_or(0),
            iv: zap_bytes(z, "DSL_CRYPTO_IV").ok_or("crypto key object has no IV")?,
            mac: zap_bytes(z, "DSL_CRYPTO_MAC").ok_or("crypto key object has no MAC")?,
            master: zap_vec(z, "DSL_CRYPTO_MASTER_KEY_1", MASTER_KEY_MAX_LEN)
                .ok_or("crypto key object has no master key")?,
            hmac: zap_vec(z, "DSL_CRYPTO_HMAC_KEY_1", HMAC_KEY_LEN)
                .ok_or("crypto key object has no HMAC key")?,
            root_ddobj: z.get("DSL_CRYPTO_ROOT_DDOBJ").unwrap_or(0),
            keyformat: z.get("keyformat"),
            pbkdf2_salt: z.get("pbkdf2salt"),
            pbkdf2_iters: z.get("pbkdf2iters"),
        })
    }

    /// Associated data of the wrapped keys.
    fn wrap_aad(&self) -> Vec<u8> {
        let mut aad = self.guid.to_le_bytes().to_vec();
        if self.version != 0 {
            aad.extend_from_slice(&self.suite.to_le_bytes());
            aad.extend_from_slice(&self.version.to_le_bytes());
        }
        aad
    }
}

fn crypto_err(e: bib_crypto::CryptoError) -> BibFsError {
    match e {
        bib_crypto::CryptoError::Unsupported(m) => BibFsError::Unsupported(m),
        other => corrupt(other.to_string()),
    }
}

fn from_hex32(s: &str) -> Option<Zeroizing<[u8; WRAPPING_KEY_LEN]>> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != 2 * WRAPPING_KEY_LEN {
        return None;
    }
    let mut out = Zeroizing::new([0u8; WRAPPING_KEY_LEN]);
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Wrapping keys to try for an encryption root with the given parameters:
/// `password` as a passphrase (`keyformat=passphrase`), as 64 hex digits
/// (`keyformat=hex`) or as 32 raw bytes (`keyformat=raw`); `recovery_key` as the
/// 32-byte wrapping key in 64 hex digits (any key format).
pub fn wrapping_keys(
    creds: &UnlockCredentials,
    params: &KeyObject,
) -> Result<Vec<Zeroizing<[u8; WRAPPING_KEY_LEN]>>, BibFsError> {
    let mut out = Vec::new();
    if let Some(pw) = &creds.password {
        match params.keyformat.unwrap_or(keyformat::PASSPHRASE) {
            keyformat::PASSPHRASE => {
                let salt = params.pbkdf2_salt.unwrap_or(0).to_le_bytes();
                let iters = params.pbkdf2_iters.unwrap_or(0);
                let iters = u32::try_from(iters)
                    .map_err(|_| corrupt(format!("pbkdf2iters {iters} out of range")))?;
                let k = kdf::pbkdf2(
                    kdf::Prf::Sha1,
                    pw.as_bytes(),
                    &salt,
                    iters,
                    WRAPPING_KEY_LEN,
                )
                .map_err(crypto_err)?;
                let mut w = Zeroizing::new([0u8; WRAPPING_KEY_LEN]);
                w.copy_from_slice(&k);
                out.push(w);
            }
            keyformat::HEX => out.extend(from_hex32(pw)),
            _ => {
                if pw.len() == WRAPPING_KEY_LEN {
                    let mut w = Zeroizing::new([0u8; WRAPPING_KEY_LEN]);
                    w.copy_from_slice(pw.as_bytes());
                    out.push(w);
                }
                out.extend(from_hex32(pw));
            }
        }
    }
    if let Some(rk) = &creds.recovery_key {
        out.extend(from_hex32(rk));
    }
    Ok(out)
}

/// An unwrapped dataset master key with its per-salt block-key cache.
pub struct MasterKey {
    /// Cipher suite.
    pub suite: u64,
    mode: Mode,
    master: Zeroizing<Vec<u8>>,
    /// The dataset's HMAC key (object set and authenticated-block MACs).
    hmac: Zeroizing<Vec<u8>>,
    /// DSL directory the key was loaded for.
    pub dir_obj: u64,
    cache: Mutex<HashMap<[u8; 8], Arc<AesKey>>>,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("suite", &self.suite)
            .field("dir_obj", &self.dir_obj)
            .finish_non_exhaustive()
    }
}

fn aead_open(
    mode: Mode,
    key: &AesKey,
    iv: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    mac: &[u8],
) -> Result<bool, BibFsError> {
    let r = match mode {
        Mode::Gcm => aead::gcm_decrypt(key, iv, aad, buf, mac),
        Mode::Ccm => aead::ccm_decrypt(key, iv, aad, buf, mac),
    }
    .map_err(crypto_err)?;
    Ok(r.is_ok())
}

fn aead_seal(
    mode: Mode,
    key: &AesKey,
    iv: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; MAC_LEN], BibFsError> {
    let tag = match mode {
        Mode::Gcm => aead::gcm_encrypt(key, iv, aad, buf).map(|t| t.to_vec()),
        Mode::Ccm => aead::ccm_encrypt(key, iv, aad, buf, MAC_LEN),
    }
    .map_err(crypto_err)?;
    let mut mac = [0u8; MAC_LEN];
    for (d, s) in mac.iter_mut().zip(tag.iter()) {
        *d = *s;
    }
    Ok(mac)
}

/// Unwraps the master key of `obj` with `wkey`; `Ok(None)` when the MAC does not
/// verify (wrong passphrase or key).
pub fn unwrap_master_key(
    obj: &KeyObject,
    wkey: &[u8; WRAPPING_KEY_LEN],
    dir_obj: u64,
) -> Result<Option<MasterKey>, BibFsError> {
    let (mode, keylen) = suite_params(obj.suite)
        .ok_or_else(|| BibFsError::Unsupported(format!("ZFS crypto suite {}", obj.suite)))?;
    let kek = AesKey::new(wkey).map_err(crypto_err)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(keylen + HMAC_KEY_LEN));
    buf.extend_from_slice(
        obj.master
            .get(..keylen)
            .ok_or_else(|| corrupt("short master key"))?,
    );
    buf.extend_from_slice(
        obj.hmac
            .get(..HMAC_KEY_LEN)
            .ok_or_else(|| corrupt("short HMAC key"))?,
    );
    if !aead_open(mode, &kek, &obj.iv, &obj.wrap_aad(), &mut buf, &obj.mac)? {
        return Ok(None);
    }
    let master = Zeroizing::new(buf.get(..keylen).unwrap_or_default().to_vec());
    let hmac = Zeroizing::new(buf.get(keylen..).unwrap_or_default().to_vec());
    Ok(Some(MasterKey {
        suite: obj.suite,
        mode,
        master,
        hmac,
        dir_obj,
        cache: Mutex::new(HashMap::new()),
    }))
}

/// Wrapped `(master_key, hmac_key, mac)` produced by [`wrap_master_key`].
pub type WrappedMasterKey = (Vec<u8>, Vec<u8>, [u8; MAC_LEN]);

/// Wraps `master || hmac` for a key object (test image generators). Returns the
/// wrapped master key (padded to 32 bytes), the wrapped HMAC key and the MAC.
pub fn wrap_master_key(
    obj: &KeyObject,
    wkey: &[u8; WRAPPING_KEY_LEN],
    master: &[u8],
    hmac: &[u8; HMAC_KEY_LEN],
) -> Result<WrappedMasterKey, BibFsError> {
    let (mode, keylen) = suite_params(obj.suite)
        .ok_or_else(|| BibFsError::Unsupported(format!("ZFS crypto suite {}", obj.suite)))?;
    let kek = AesKey::new(wkey).map_err(crypto_err)?;
    let mut buf = master
        .get(..keylen)
        .ok_or_else(|| corrupt("short master key"))?
        .to_vec();
    buf.extend_from_slice(hmac);
    let mac = aead_seal(mode, &kek, &obj.iv, &obj.wrap_aad(), &mut buf)?;
    let mut m = buf.get(..keylen).unwrap_or_default().to_vec();
    m.resize(MASTER_KEY_MAX_LEN, 0);
    Ok((m, buf.get(keylen..).unwrap_or_default().to_vec(), mac))
}

impl MasterKey {
    /// Builds a key from a raw master key and HMAC key (test image generators).
    pub fn from_raw(
        suite: u64,
        master: &[u8],
        hmac: &[u8; HMAC_KEY_LEN],
        dir_obj: u64,
    ) -> Result<Self, BibFsError> {
        let (mode, keylen) = suite_params(suite)
            .ok_or_else(|| BibFsError::Unsupported(format!("ZFS crypto suite {suite}")))?;
        Ok(Self {
            suite,
            mode,
            master: Zeroizing::new(
                master
                    .get(..keylen)
                    .ok_or_else(|| corrupt("short key"))?
                    .to_vec(),
            ),
            hmac: Zeroizing::new(hmac.to_vec()),
            dir_obj,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// The block key for `salt`: `HKDF-SHA512(master, info = salt)`.
    pub fn block_key(&self, salt: [u8; 8]) -> Result<Arc<AesKey>, BibFsError> {
        if let Some(k) = self.cache.lock().ok().and_then(|c| c.get(&salt).cloned()) {
            return Ok(k);
        }
        let raw =
            kdf::hkdf_sha512(&self.master, &[], &salt, self.master.len()).map_err(crypto_err)?;
        let k = Arc::new(AesKey::new(&raw).map_err(crypto_err)?);
        if let Ok(mut c) = self.cache.lock() {
            if c.len() > 4096 {
                c.clear();
            }
            c.insert(salt, Arc::clone(&k));
        }
        Ok(k)
    }

    /// Decrypts the physical bytes of encrypted block `bp`; `Ok(None)` when the MAC
    /// does not verify with this key.
    pub fn decrypt_block(&self, bp: &BlkPtr, raw: &[u8]) -> Result<Option<Vec<u8>>, BibFsError> {
        let (salt, iv, mac) = bp_params(bp);
        let key = self.block_key(salt)?;
        let mut buf = raw.to_vec();
        if bp.typ() == ot::DNODE {
            let ok = dnode_crypt(self.mode, &key, &iv, Some(&mac), &mut buf, bp.byteorder())?;
            return Ok(ok.is_some().then_some(buf));
        }
        Ok(aead_open(self.mode, &key, &iv, &[], &mut buf, &mac)?.then_some(buf))
    }

    /// Encrypts `buf` (the physical bytes of a block of type `typ`) with `salt` / `iv`
    /// and returns the MAC (test image generators).
    pub fn encrypt_block(
        &self,
        typ: u8,
        salt: [u8; 8],
        iv: [u8; IV_LEN],
        buf: &mut [u8],
        e: Endian,
    ) -> Result<[u8; MAC_LEN], BibFsError> {
        let key = self.block_key(salt)?;
        if typ == ot::DNODE {
            return dnode_crypt(self.mode, &key, &iv, None, buf, e)?
                .ok_or_else(|| corrupt("dnode block encryption failed"));
        }
        aead_seal(self.mode, &key, &iv, &[], buf)
    }
}

impl MasterKey {
    /// `HMAC-SHA512(hmac key, parts)`.
    fn hmac(&self, parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
        hmac_sha512(&self.hmac, parts)
    }

    /// The MAC of a level-0 block of an unencrypted object type (`spa_do_crypt_mac_abd`:
    /// the truncated HMAC of its physical bytes).
    pub fn block_mac(&self, raw: &[u8]) -> [u8; MAC_LEN] {
        let d = self.hmac(&[raw]);
        let mut mac = [0u8; MAC_LEN];
        mac.copy_from_slice(d.get(..MAC_LEN).unwrap_or(&[0u8; MAC_LEN]));
        mac
    }

    /// Whether the MAC of authenticated level-0 block `bp` matches its physical bytes.
    pub fn block_mac_ok(&self, bp: &BlkPtr, raw: &[u8]) -> bool {
        self.block_mac(raw) == bp_params(bp).2
    }

    /// The portable and local MACs of object set block `b`
    /// (`zio_crypt_do_objset_hmacs`).
    pub fn objset_macs(&self, b: &[u8], e: Endian) -> ([u8; OBJSET_MAC_LEN], [u8; OBJSET_MAC_LEN]) {
        let flags = e.u64(b, OS_FLAGS_OFF);
        let mut portable_in = Vec::with_capacity(1024);
        // `os_type` is authenticated big-endian, the (currently empty) portable flags
        // and every dnode core little-endian.
        portable_in.extend_from_slice(&e.u64(b, OS_TYPE_OFF).to_be_bytes());
        portable_in.extend_from_slice(&(flags & OBJSET_CRYPT_PORTABLE_FLAGS_MASK).to_le_bytes());
        dnode_hmac_input(b.get(..DNODE_SIZE).unwrap_or_default(), e, &mut portable_in);
        let mut portable = [0u8; OBJSET_MAC_LEN];
        portable.copy_from_slice(
            self.hmac(&[&portable_in])
                .get(..OBJSET_MAC_LEN)
                .unwrap_or_default(),
        );
        let typ = |off: usize| b.get(off).copied().unwrap_or(0);
        let (user, group, project) = (
            typ(OS_USERUSED_OFF),
            typ(OS_GROUPUSED_OFF),
            typ(OS_PROJECTUSED_OFF),
        );
        let mut local = [0u8; OBJSET_MAC_LEN];
        if flags & OBJSET_FLAG_USERACCOUNTING_COMPLETE == 0
            || (b.len() >= OBJSET_PHYS_SIZE_V3 && user == 0 && group == 0 && project == 0)
            || (b.len() >= OBJSET_PHYS_SIZE_V2 && user == 0 && group == 0)
            || b.len() <= OBJSET_PHYS_SIZE_V1
        {
            return (portable, local);
        }
        let mut local_in = Vec::with_capacity(2048);
        local_in.extend_from_slice(&(flags & !OBJSET_CRYPT_PORTABLE_FLAGS_MASK).to_le_bytes());
        for (off, t, min_len) in [
            (OS_USERUSED_OFF, user, 0),
            (OS_GROUPUSED_OFF, group, 0),
            (OS_PROJECTUSED_OFF, project, OBJSET_PHYS_SIZE_V3),
        ] {
            if t != 0 && b.len() >= min_len {
                dnode_hmac_input(
                    b.get(off..off + DNODE_SIZE).unwrap_or_default(),
                    e,
                    &mut local_in,
                );
            }
        }
        local.copy_from_slice(
            self.hmac(&[&local_in])
                .get(..OBJSET_MAC_LEN)
                .unwrap_or_default(),
        );
        (portable, local)
    }

    /// Verifies the MACs object set block `b` stores: `(portable ok, local ok)`.
    pub fn objset_macs_ok(&self, b: &[u8], e: Endian) -> (bool, bool) {
        let (p, l) = self.objset_macs(b, e);
        (
            b.get(OS_PORTABLE_MAC_OFF..OS_PORTABLE_MAC_OFF + OBJSET_MAC_LEN) == Some(&p[..]),
            b.get(OS_LOCAL_MAC_OFF..OS_LOCAL_MAC_OFF + OBJSET_MAC_LEN) == Some(&l[..]),
        )
    }

    /// Stores both MACs into object set block `b` (test image generators).
    pub fn seal_objset(&self, b: &mut [u8], e: Endian) {
        let (p, l) = self.objset_macs(b, e);
        crate::bytes::put(b, OS_PORTABLE_MAC_OFF, &p);
        crate::bytes::put(b, OS_LOCAL_MAC_OFF, &l);
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        self.master.zeroize();
        self.hmac.zeroize();
    }
}

/// Object set MAC length (`ZIO_OBJSET_MAC_LEN`).
pub const OBJSET_MAC_LEN: usize = 32;
const OS_TYPE_OFF: usize = 704;
const OS_FLAGS_OFF: usize = 712;
const OS_PORTABLE_MAC_OFF: usize = 720;
const OS_LOCAL_MAC_OFF: usize = 752;
const OS_USERUSED_OFF: usize = 1024;
const OS_GROUPUSED_OFF: usize = 1536;
const OS_PROJECTUSED_OFF: usize = 2048;
const OBJSET_PHYS_SIZE_V1: usize = 1024;
const OBJSET_PHYS_SIZE_V2: usize = 2048;
const OBJSET_PHYS_SIZE_V3: usize = 4096;
const OBJSET_FLAG_USERACCOUNTING_COMPLETE: u64 = 1;
/// No object set flag is portable yet.
const OBJSET_CRYPT_PORTABLE_FLAGS_MASK: u64 = 0;

/// HMAC-SHA512 (RFC 2104) of the concatenation of `parts`.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    const BLOCK: usize = 128;
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let h = Sha512::digest(key);
        k.get_mut(..64).unwrap_or_default().copy_from_slice(&h);
    } else {
        k.get_mut(..key.len())
            .unwrap_or_default()
            .copy_from_slice(key);
    }
    let mut inner = Sha512::new();
    inner.update(k.map(|b| b ^ 0x36));
    for p in parts {
        inner.update(p);
    }
    let ih = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(k.map(|b| b ^ 0x5C));
    outer.update(ih);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&outer.finalize());
    out
}

/// `zio_crypt_do_dnode_hmac_updates`: the portable core of one dnode (little-endian,
/// non-portable flags and `dn_used` masked) and the authentication buffers of its
/// block pointers.
fn dnode_hmac_input(dn: &[u8], e: Endian, out: &mut Vec<u8>) {
    let Some(core) = dn.get(..DNODE_CORE) else {
        return;
    };
    let mut c = core.to_vec();
    if e == Endian::Big {
        for (off, len) in [(8usize, 2usize), (10, 2), (16, 8)] {
            if let Some(f) = c.get_mut(off..off + len) {
                f.reverse();
            }
        }
    }
    if let Some(f) = c.get_mut(7) {
        *f &= DNODE_FLAG_SPILL_BLKPTR;
    }
    c.get_mut(24..32).unwrap_or_default().fill(0);
    out.extend_from_slice(&c);
    let nblkptr = usize::from(core.get(3).copied().unwrap_or(0)).min(3);
    for j in 0..nblkptr {
        let o = DNODE_CORE + j * BLKPTR_SIZE;
        if let Some(raw) = dn.get(o..o + BLKPTR_SIZE) {
            bp_auth(raw, e, KEY_VERSION, out);
        }
    }
    if core.get(7).copied().unwrap_or(0) & DNODE_FLAG_SPILL_BLKPTR != 0 {
        let o = DNODE_SIZE - BLKPTR_SIZE;
        if let Some(raw) = dn.get(o..o + BLKPTR_SIZE) {
            bp_auth(raw, e, KEY_VERSION, out);
        }
    }
}

/// The MAC of an indirect block (`zio_crypt_do_indirect_mac_checksum`): the truncated
/// SHA-512 of the authentication buffers of its block pointers, in format `version`.
pub fn indirect_mac(block: &[u8], e: Endian, version: u64) -> [u8; MAC_LEN] {
    let mut h = Sha512::new();
    let mut bab = Vec::with_capacity(32);
    for raw in block.as_chunks::<BLKPTR_SIZE>().0 {
        bab.clear();
        bp_auth(raw, e, version, &mut bab);
        h.update(&bab);
    }
    let d = h.finalize();
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(d.get(..MAC_LEN).unwrap_or(&[0u8; MAC_LEN]));
    mac
}

/// Whether the decompressed indirect block `block` matches the MAC its block pointer
/// `bp` stores (both on-disk formats are tried, as ZFS does). Needs no key.
pub fn indirect_mac_ok(bp: &BlkPtr, block: &[u8]) -> bool {
    let want = bp_params(bp).2;
    let e = bp.byteorder();
    indirect_mac(block, e, KEY_VERSION) == want || indirect_mac(block, e, 0) == want
}

/// Whether `bp` is a level-0 block of an unencrypted object type in an encrypted
/// dataset (`BP_IS_AUTHENTICATED`).
pub fn bp_is_authenticated(bp: &BlkPtr) -> bool {
    bp.uses_crypt() && !bp.is_embedded() && bp.level() == 0 && !ot_is_encrypted(bp.typ())
}

/// `blkptr_auth_buf_t` of a block pointer inside a dnode (raw bytes `raw`, read in
/// byte order `e`).
fn bp_auth(raw: &[u8], e: Endian, version: u64, out: &mut Vec<u8>) {
    let bp = BlkPtr::parse(raw, e);
    let mut prop = bp.prop();
    if version == 0 {
        // Dedup, checksum and psize (= SPA_MINBLOCKSIZE) cleared.
        prop &= !(1 << 62);
        prop &= !(0xFF << 40);
        prop &= !(0xFFFF << 16);
    } else if bp.is_hole() {
        prop = 0;
    } else {
        if bp.level() != 0 {
            prop &= !(1 << 63); // byte order
            prop &= !(0x7F << 32); // compression
            prop &= !(0xFFFF << 16); // psize = SPA_MINBLOCKSIZE
        }
        prop &= !(1 << 62); // dedup
        prop &= !(0xFF << 40); // checksum
    }
    out.extend_from_slice(&prop.to_le_bytes());
    out.extend_from_slice(raw.get(112..128).unwrap_or(&[0u8; 16]));
    if version != 0 {
        out.extend_from_slice(&[0u8; 8]);
    }
}

/// Encrypts (`mac == None`, returning the new MAC) or verifies and decrypts a dnode
/// block in place (`zio_crypt_init_uios_dnode`). Returns `None` when the MAC does not
/// verify.
fn dnode_crypt(
    mode: Mode,
    key: &AesKey,
    iv: &[u8; IV_LEN],
    mac: Option<&[u8; MAC_LEN]>,
    block: &mut [u8],
    e: Endian,
) -> Result<Option<[u8; MAC_LEN]>, BibFsError> {
    let version = KEY_VERSION;
    let n = block.len() / DNODE_SIZE;
    let mut aad: Vec<u8> = Vec::with_capacity(block.len());
    let mut regions: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < n {
        let base = i * DNODE_SIZE;
        let Some(core) = block.get(base..base + DNODE_CORE) else {
            break;
        };
        let at = |o: usize| core.get(o).copied().unwrap_or(0);
        let typ = at(0);
        let nblkptr = usize::from(at(3));
        let bonustype = at(4);
        let flags = at(7);
        let bonuslen = e.u16(core, 10);
        let slots = 1 + usize::from(at(12));
        let end = (base + slots * DNODE_SIZE).min(block.len());
        // Core fields, with the non-portable flags and `dn_used` masked out.
        for (o, &b) in core.iter().enumerate() {
            aad.push(match o {
                7 => b & DNODE_FLAG_SPILL_BLKPTR,
                24..=31 => 0,
                _ => b,
            });
        }
        let spill = flags & DNODE_FLAG_SPILL_BLKPTR != 0;
        for j in 0..nblkptr {
            let o = base + DNODE_CORE + j * BLKPTR_SIZE;
            match block.get(o..o + BLKPTR_SIZE) {
                Some(raw) => bp_auth(raw, e, version, &mut aad),
                None => return Err(corrupt("dnode block pointers run past the block")),
            }
        }
        let spill_off = end.saturating_sub(BLKPTR_SIZE);
        if spill {
            if let Some(raw) = block.get(spill_off..end) {
                bp_auth(raw, e, version, &mut aad);
            }
        }
        let bonus_off = base + DNODE_CORE + nblkptr * BLKPTR_SIZE;
        let bonus_end = if spill { spill_off } else { end };
        if bonus_off < bonus_end {
            if typ != ot::NONE && ot_is_encrypted(bonustype) && bonuslen != 0 {
                regions.push((bonus_off, bonus_end - bonus_off));
            } else if let Some(b) = block.get(bonus_off..bonus_end) {
                aad.extend_from_slice(b);
            }
        }
        i += slots;
    }
    let mut stream: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    for &(o, l) in &regions {
        stream.extend_from_slice(block.get(o..o + l).unwrap_or_default());
    }
    let tag = match mac {
        Some(m) => {
            if !aead_open(mode, key, iv, &aad, &mut stream, m)? {
                return Ok(None);
            }
            *m
        }
        None => aead_seal(mode, key, iv, &aad, &mut stream)?,
    };
    let mut pos = 0usize;
    for &(o, l) in &regions {
        if let (Some(dst), Some(src)) = (block.get_mut(o..o + l), stream.get(pos..pos + l)) {
            dst.copy_from_slice(src);
        }
        pos += l;
    }
    Ok(Some(tag))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::blkptr::{BpSpec, Dva};

    #[test]
    fn object_type_table() {
        assert!(ot_is_encrypted(ot::PLAIN_FILE_CONTENTS));
        assert!(ot_is_encrypted(ot::DIRECTORY_CONTENTS));
        assert!(ot_is_encrypted(ot::DNODE));
        assert!(ot_is_encrypted(ot::SA));
        assert!(!ot_is_encrypted(ot::OBJSET));
        assert!(!ot_is_encrypted(ot::MASTER_NODE));
        assert!(!ot_is_encrypted(ot::ZAP_METADATA));
        assert!(ot_is_encrypted(0x80 | 0x20 | 4));
    }

    #[test]
    fn wrapped_keys_round_trip_and_reject_wrong_keys() {
        for s in [
            suite::AES_128_CCM,
            suite::AES_256_CCM,
            suite::AES_192_GCM,
            suite::AES_256_GCM,
        ] {
            let mut obj = KeyObject {
                suite: s,
                guid: 0x1234,
                version: 1,
                iv: [3; IV_LEN],
                ..KeyObject::default()
            };
            let master = [0x5Au8; 32];
            let (m, h, mac) = wrap_master_key(&obj, &[9; 32], &master, &[7; 64]).unwrap();
            obj.master = m;
            obj.hmac = h;
            obj.mac = mac;
            let k = unwrap_master_key(&obj, &[9; 32], 1).unwrap().unwrap();
            let (_, keylen) = suite_params(s).unwrap();
            assert_eq!(&k.master[..], &master[..keylen]);
            assert!(unwrap_master_key(&obj, &[8; 32], 1).unwrap().is_none());
            let mut other = obj.clone();
            other.guid ^= 1;
            assert!(unwrap_master_key(&other, &[9; 32], 1).unwrap().is_none());
        }
    }

    fn encrypted_bp(salt: [u8; 8], iv: [u8; 12], mac: [u8; 16], typ: u8) -> BlkPtr {
        let mut bp = BpSpec {
            dvas: [
                Dva {
                    asize: 512,
                    offset: 0x1000,
                    ..Dva::default()
                },
                Dva::default(),
                Dva::default(),
            ],
            lsize: 512,
            psize: 512,
            typ,
            level: 0,
            endian: Endian::Little,
            birth: 5,
            fill: 1,
            checksum: ck::FLETCHER_4,
            ..BpSpec::default()
        }
        .build();
        bp.words[6] |= 1 << 61;
        bp.words[4] = u64::from_le_bytes(salt);
        bp.words[5] = u64::from_le_bytes(iv[..8].try_into().unwrap());
        bp.words[11] = 1 | (u64::from(u32::from_le_bytes(iv[8..].try_into().unwrap())) << 32);
        bp.words[14] = u64::from_le_bytes(mac[..8].try_into().unwrap());
        bp.words[15] = u64::from_le_bytes(mac[8..].try_into().unwrap());
        bp
    }

    #[test]
    fn data_and_dnode_blocks_round_trip() {
        for s in [suite::AES_256_GCM, suite::AES_128_CCM] {
            let k = MasterKey::from_raw(s, &[0x42; 32], &[7; HMAC_KEY_LEN], 1).unwrap();
            let plain: Vec<u8> = (0..512u32).map(|i| (i * 7) as u8).collect();
            let mut ct = plain.clone();
            let mac = k
                .encrypt_block(
                    ot::PLAIN_FILE_CONTENTS,
                    [1; 8],
                    [2; 12],
                    &mut ct,
                    Endian::Little,
                )
                .unwrap();
            assert_ne!(ct, plain);
            let bp = encrypted_bp([1; 8], [2; 12], mac, ot::PLAIN_FILE_CONTENTS);
            assert!(bp_is_encrypted(&bp));
            assert_eq!(dva_count(&bp), 2);
            assert_eq!(k.decrypt_block(&bp, &ct).unwrap().unwrap(), plain);
            let other = MasterKey::from_raw(s, &[0x43; 32], &[7; HMAC_KEY_LEN], 1).unwrap();
            assert!(other.decrypt_block(&bp, &ct).unwrap().is_none());

            // A dnode block: one SA file dnode (bonus encrypted), one free slot, one
            // directory with an unencrypted bonus type.
            let mut blk = vec![0u8; 3 * DNODE_SIZE];
            blk[0] = ot::PLAIN_FILE_CONTENTS;
            blk[3] = 1;
            blk[4] = ot::SA;
            blk[7] = 1 | 2; // non-portable flags are not authenticated
            blk[10] = 100;
            blk[24] = 9; // dn_used is not authenticated
            for (i, b) in blk[192..512].iter_mut().enumerate() {
                *b = i as u8;
            }
            blk[1024] = ot::DIRECTORY_CONTENTS;
            blk[1024 + 3] = 1;
            blk[1024 + 4] = 0;
            blk[1024 + 300] = 0xEE;
            let orig = blk.clone();
            let mac = k
                .encrypt_block(ot::DNODE, [4; 8], [5; 12], &mut blk, Endian::Little)
                .unwrap();
            assert_ne!(blk[192..512], orig[192..512], "SA bonus is encrypted");
            assert_eq!(
                blk[..192],
                orig[..192],
                "core and block pointers stay plain"
            );
            assert_eq!(blk[512..], orig[512..], "other bonus buffers stay plain");
            let bp = encrypted_bp([4; 8], [5; 12], mac, ot::DNODE);
            assert_eq!(k.decrypt_block(&bp, &blk).unwrap().unwrap(), orig);
            // dn_used and the accounting flags may change without breaking the MAC.
            let mut moved = blk.clone();
            moved[24] = 77;
            moved[7] = 1;
            assert_eq!(
                k.decrypt_block(&bp, &moved).unwrap().unwrap()[192..512],
                orig[192..512]
            );
            // Authenticated plaintext may not.
            let mut tampered = blk.clone();
            tampered[1024 + 300] ^= 1;
            assert!(k.decrypt_block(&bp, &tampered).unwrap().is_none());
        }
    }

    #[test]
    fn crypt_checksums_fold_non_dedup_algorithms() {
        let c = [1, 2, 4, 8];
        assert_eq!(crypt_checksum(ck::FLETCHER_4, &c), [5, 10]);
        assert_eq!(crypt_checksum(ck::SHA256, &c), [1, 2]);
    }

    #[test]
    fn credentials_map_to_wrapping_keys() {
        let params = KeyObject {
            keyformat: Some(keyformat::PASSPHRASE),
            pbkdf2_salt: Some(0x0102_0304_0506_0708),
            pbkdf2_iters: Some(1000),
            ..KeyObject::default()
        };
        let creds = UnlockCredentials {
            password: Some("hunter22".into()),
            recovery_key: Some("ab".repeat(32)),
        };
        let keys = wrapping_keys(&creds, &params).unwrap();
        assert_eq!(keys.len(), 2);
        let want = kdf::pbkdf2(
            kdf::Prf::Sha1,
            b"hunter22",
            &0x0102_0304_0506_0708u64.to_le_bytes(),
            1000,
            32,
        )
        .unwrap();
        assert_eq!(&keys[0][..], &want[..]);
        assert_eq!(&keys[1][..], &[0xAB; 32][..]);
        let raw = KeyObject {
            keyformat: Some(keyformat::RAW),
            ..KeyObject::default()
        };
        let creds = UnlockCredentials {
            password: Some("0123456789abcdef0123456789abcdef".into()),
            recovery_key: None,
        };
        assert_eq!(
            &wrapping_keys(&creds, &raw).unwrap()[0][..],
            b"0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn hmac_sha512_matches_rfc4231() {
        // RFC 4231 test case 2.
        let d = hmac_sha512(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(&d[..8], &[0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2]);
    }

    #[test]
    fn indirect_macs_cover_child_macs_and_properties() {
        let kids = [
            encrypted_bp([1; 8], [2; 12], [3; 16], ot::PLAIN_FILE_CONTENTS),
            encrypted_bp([4; 8], [5; 12], [6; 16], ot::PLAIN_FILE_CONTENTS),
        ];
        let mut block = Vec::new();
        for k in &kids {
            block.extend_from_slice(&k.encode(Endian::Little));
        }
        let mut parent = encrypted_bp([0; 8], [0; 12], [0; 16], ot::PLAIN_FILE_CONTENTS);
        parent.words[6] |= 1 << 56; // level 1
        let mac = indirect_mac(&block, Endian::Little, KEY_VERSION);
        parent.words[14] = u64::from_le_bytes(mac[..8].try_into().unwrap());
        parent.words[15] = u64::from_le_bytes(mac[8..].try_into().unwrap());
        assert!(indirect_mac_ok(&parent, &block));
        // A child's MAC, size or type changes the MAC.
        for at in [112usize, 120, 48, 128 + 50] {
            let mut b = block.clone();
            b[at] ^= 1;
            assert!(!indirect_mac_ok(&parent, &b), "byte {at}");
        }
        // DVAs and birth txgs are not covered (ZFS's design): the child MACs catch a
        // redirected read.
        let mut b = block.clone();
        b[8] ^= 1;
        assert!(indirect_mac_ok(&parent, &b));
        // Pools written with the version-0 layout verify too.
        let v0 = indirect_mac(&block, Endian::Little, 0);
        parent.words[14] = u64::from_le_bytes(v0[..8].try_into().unwrap());
        parent.words[15] = u64::from_le_bytes(v0[8..].try_into().unwrap());
        assert!(indirect_mac_ok(&parent, &block));
    }

    #[test]
    fn objset_macs_cover_type_meta_dnode_and_accounting() {
        let key =
            MasterKey::from_raw(suite::AES_256_GCM, &[0x42; 32], &[9; HMAC_KEY_LEN], 1).unwrap();
        let mut os = vec![0u8; OBJSET_PHYS_SIZE_V3];
        os[0] = ot::DNODE; // meta dnode type
        os[3] = 1; // one block pointer
        os[OS_TYPE_OFF] = 2;
        os[OS_FLAGS_OFF] = 1; // user accounting complete
        os[OS_USERUSED_OFF] = 0x40; // a user accounting dnode
        key.seal_objset(&mut os, Endian::Little);
        assert_eq!(key.objset_macs_ok(&os, Endian::Little), (true, true));
        assert_ne!(os[OS_LOCAL_MAC_OFF..OS_LOCAL_MAC_OFF + 32], [0u8; 32]);
        let flip = |at: usize| {
            let mut b = os.clone();
            b[at] ^= 1;
            key.objset_macs_ok(&b, Endian::Little)
        };
        assert_eq!(flip(OS_TYPE_OFF), (false, true));
        assert_eq!(flip(3), (false, true));
        assert_eq!(flip(OS_USERUSED_OFF + 1), (true, false));
        // dn_used is not authenticated.
        assert_eq!(flip(24), (true, true));
        // Another key's MACs do not verify.
        let other =
            MasterKey::from_raw(suite::AES_256_GCM, &[0x42; 32], &[8; HMAC_KEY_LEN], 1).unwrap();
        assert_eq!(other.objset_macs_ok(&os, Endian::Little), (false, false));
    }
}
