//! APFS keybags and volume unlocking.
//!
//! An encrypted APFS volume's data and metadata are encrypted with its **volume
//! encryption key** (VEK, AES-XTS). The VEK is stored wrapped (RFC 3394) by a **key
//! encryption key** (KEK); each KEK is in turn wrapped by a key derived from a user's
//! password or the personal recovery key (PBKDF2-HMAC-SHA256).
//!
//! * The **container keybag** (`nx_keylocker`, object type `'keys'`) is encrypted with
//!   AES-XTS keyed by the container UUID. Per volume (entry UUID = volume UUID) it holds
//!   the wrapped VEK (`KB_TAG_VOLUME_KEY`) and the location of the volume keybag
//!   (`KB_TAG_VOLUME_UNLOCK_RECORDS`).
//! * The **volume keybag** (object type `'recs'`) is encrypted with AES-XTS keyed by the
//!   volume UUID. Per crypto user (entry UUID = user UUID, or the well-known personal
//!   recovery key UUID) it holds a wrapped KEK (`KB_TAG_VOLUME_UNLOCK_RECORDS`), plus the
//!   optional passphrase hint.
//!
//! Wrapped keys are DER-encoded blobs: `SEQUENCE { [0] version, [1] hmac, [2] salt, [3] SEQUENCE {
//! [0] version, [1] uuid, [2] flags, [3] wrapped key, [4] iterations, [5] kdf salt } }`
//! (VEK blobs stop after `[3]`).
//!
//! Volumes whose KEKs are wrapped by a Secure Enclave / T2 hardware key (internal disks
//! of Apple silicon and T2 Macs) have no record that a password alone can unwrap;
//! [`VolumeEncryption::hardware_locked_reason`] reports this honestly instead of trying.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::checksum::verify_block_checksum;
use crate::crypto::{aes_unwrap, ct_eq, hmac_sha256, pbkdf2_sha256, XtsKey, XTS_UNIT};
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::types::{obj_type, ObjPhys, PRange};
use crate::util::{block_offset, slice, u16_at, u64_at};

/// Keybag entry tag: wrapped volume encryption key (container keybag).
pub const KB_TAG_VOLUME_KEY: u16 = 2;
/// Keybag entry tag: volume keybag location (container keybag) or wrapped KEK (volume
/// keybag).
pub const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
/// Keybag entry tag: passphrase hint (volume keybag).
pub const KB_TAG_VOLUME_PASSPHRASE_HINT: u16 = 4;
/// Keybag entry tag: wrapping key of a media keybag.
pub const KB_TAG_WRAPPING_M_KEY: u16 = 5;
/// Keybag entry tag: volume media key.
pub const KB_TAG_VOLUME_M_KEY: u16 = 6;
/// Supported `kl_version`.
pub const APFS_KEYBAG_VERSION: u16 = 2;
/// UUID of the institutional / personal recovery key crypto user
/// (`EBC6C064-0000-11AA-AA11-00306543ECAC`).
pub const PERSONAL_RECOVERY_KEY_UUID: [u8; 16] = [
    0xEB, 0xC6, 0xC0, 0x64, 0x00, 0x00, 0x11, 0xAA, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
/// KEK / VEK blob flag: the wrapped key is a 128-bit AES key (otherwise 256-bit).
pub const KEY_FLAG_AES128: u8 = 0x02;
/// Prefix of the HMAC key used to authenticate key blobs.
const BLOB_HMAC_PREFIX: [u8; 6] = [0x01, 0x16, 0x20, 0x17, 0x15, 0x05];
/// Largest keybag we read, in blocks.
const MAX_KEYBAG_BLOCKS: u64 = 16;

/// One `keybag_entry_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeybagEntry {
    /// Volume UUID (container keybag) or crypto user UUID (volume keybag).
    pub uuid: [u8; 16],
    /// `KB_TAG_*`.
    pub tag: u16,
    /// Key data.
    pub data: Vec<u8>,
}

/// A decrypted keybag (`kb_locker_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keybag {
    /// Object type (`CONTAINER_KEYBAG` or `VOLUME_KEYBAG`).
    pub object_type: u32,
    /// `kl_version`.
    pub version: u16,
    /// Entries.
    pub entries: Vec<KeybagEntry>,
}

impl Keybag {
    /// Parses a decrypted keybag object.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "kb_locker_t";
        let o = ObjPhys::parse(b)?;
        let version = u16_at(b, 32, C)?;
        let nkeys = u16_at(b, 34, C)? as usize;
        let nbytes = crate::util::u32_at(b, 36, C)? as usize;
        if version != APFS_KEYBAG_VERSION {
            return Err(Error::Unsupported(format!("keybag version {version}")));
        }
        let area = slice(b, 48, nbytes.min(b.len().saturating_sub(48)), C)?;
        let mut entries = Vec::with_capacity(nkeys.min(256));
        let mut off = 0usize;
        for _ in 0..nkeys.min(4096) {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(slice(area, off, 16, C)?);
            let tag = u16_at(area, off + 16, C)?;
            let len = u16_at(area, off + 18, C)? as usize;
            let data = slice(area, off + 24, len, C)?.to_vec();
            entries.push(KeybagEntry { uuid, tag, data });
            off = (off + 24 + len).div_ceil(16) * 16;
        }
        Ok(Self {
            object_type: o.type_and_flags,
            version,
            entries,
        })
    }

    /// Entries with `tag` (and, if given, `uuid`).
    pub fn find<'a>(
        &'a self,
        tag: u16,
        uuid: Option<&'a [u8; 16]>,
    ) -> impl Iterator<Item = &'a KeybagEntry> + 'a {
        self.entries
            .iter()
            .filter(move |e| e.tag == tag && uuid.is_none_or(|u| &e.uuid == u))
    }
}

/// Reads and decrypts the keybag in `range` (AES-XTS keyed by `uuid`).
pub fn read_keybag(
    dev: &dyn BlockDevice,
    block_size: u32,
    range: PRange,
    uuid: &[u8; 16],
    expected_type: u32,
) -> Result<Keybag> {
    let start = u64::try_from(range.start_paddr)
        .ok()
        .filter(|&s| s != 0)
        .ok_or_else(|| Error::NotFound("keybag location".into()))?;
    if range.block_count == 0 || range.block_count > MAX_KEYBAG_BLOCKS {
        return Err(Error::corrupt(format!(
            "keybag of {} blocks",
            range.block_count
        )));
    }
    let len = range.block_count as usize * block_size as usize;
    let mut buf = vec![0u8; len];
    dev.read_exact_at(block_offset(start, block_size)?, &mut buf)?;
    let units_per_block = u64::from(block_size) / XTS_UNIT as u64;
    let key = XtsKey::from_uuid(uuid)?;
    key.decrypt(&mut buf, start.saturating_mul(units_per_block))?;
    let first = buf.get(..block_size as usize).unwrap_or_default();
    if !verify_block_checksum(&buf) && !verify_block_checksum(first) {
        return Err(Error::BadChecksum {
            context: "keybag",
            paddr: start,
        });
    }
    let bag = Keybag::parse(&buf)?;
    if bag.object_type != expected_type {
        return Err(Error::UnexpectedType {
            context: "keybag",
            expected: expected_type,
            found: bag.object_type,
        });
    }
    Ok(bag)
}

/// One DER element: tag, value and the whole encoded element.
#[derive(Clone, Copy)]
struct Der<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

/// A minimal DER reader: the elements at one nesting level.
fn der_items(mut b: &[u8]) -> Result<Vec<Der<'_>>> {
    const C: &str = "DER key blob";
    let mut out = Vec::new();
    while !b.is_empty() {
        let tag = *b.first().ok_or_else(|| Error::corrupt(C))?;
        let first = *b.get(1).ok_or_else(|| Error::corrupt(C))?;
        let (len, hdr) = if first & 0x80 == 0 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return Err(Error::corrupt("DER length"));
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(*b.get(2 + i).ok_or_else(|| Error::corrupt(C))?);
            }
            (len, 2 + n)
        };
        let value = slice(b, hdr, len, C)?;
        let raw = slice(b, 0, hdr + len, C)?;
        out.push(Der { tag, value, raw });
        b = b.get(hdr + len..).unwrap_or_default();
        if out.len() > 64 {
            return Err(Error::corrupt("DER blob with too many items"));
        }
    }
    Ok(out)
}

fn der_uint(v: &[u8]) -> Result<u64> {
    if v.len() > 9 || (v.len() == 9 && v.first() != Some(&0)) {
        return Err(Error::corrupt("DER integer too large"));
    }
    Ok(v.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

/// A decoded KEK or VEK blob.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyBlob {
    /// UUID inside the blob (crypto user for KEKs, volume for VEKs).
    pub uuid: [u8; 16],
    /// Flags (`KEY_FLAG_*` in the first byte).
    pub flags: [u8; 8],
    /// The RFC 3394-wrapped key.
    pub wrapped: Vec<u8>,
    /// PBKDF2 iterations (KEK blobs only).
    pub iterations: u64,
    /// PBKDF2 salt (KEK blobs only).
    pub kdf_salt: Vec<u8>,
    /// `true` if the blob's HMAC verified.
    pub hmac_valid: bool,
}

impl std::fmt::Debug for KeyBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyBlob")
            .field("uuid", &crate::types::format_uuid(&self.uuid))
            .field("flags", &self.flags)
            .field("wrapped_len", &self.wrapped.len())
            .field("iterations", &self.iterations)
            .field("hmac_valid", &self.hmac_valid)
            .finish()
    }
}

impl KeyBlob {
    /// Decodes a DER key blob.
    pub fn parse(der: &[u8]) -> Result<Self> {
        let top = der_items(der)?;
        let outer = match top.as_slice() {
            [d] if d.tag == 0x30 => der_items(d.value)?,
            _ => return Err(Error::corrupt("key blob is not a DER SEQUENCE")),
        };
        let mut hmac = None;
        let mut salt = None;
        let mut inner = None;
        for d in &outer {
            match d.tag {
                0x81 => hmac = Some(d.value),
                0x82 => salt = Some(d.value),
                0xA3 => inner = Some(*d),
                _ => {}
            }
        }
        let inner = inner.ok_or_else(|| Error::corrupt("key blob without key data"))?;
        let mut blob = KeyBlob {
            uuid: [0; 16],
            flags: [0; 8],
            wrapped: Vec::new(),
            iterations: 0,
            kdf_salt: Vec::new(),
            hmac_valid: false,
        };
        for Der { tag, value: v, .. } in der_items(inner.value)? {
            match tag {
                0x81 if v.len() == 16 => blob.uuid.copy_from_slice(v),
                0x82 => {
                    let n = v.len().min(8);
                    if let (Some(d), Some(s)) = (blob.flags.get_mut(..n), v.get(..n)) {
                        d.copy_from_slice(s);
                    }
                }
                0x83 => blob.wrapped = v.to_vec(),
                0x84 => blob.iterations = der_uint(v)?,
                0x85 => blob.kdf_salt = v.to_vec(),
                _ => {}
            }
        }
        if blob.wrapped.is_empty() {
            return Err(Error::corrupt("key blob without a wrapped key"));
        }
        if let (Some(mac), Some(salt)) = (hmac, salt) {
            let mut key_src = BLOB_HMAC_PREFIX.to_vec();
            key_src.extend_from_slice(salt);
            let key = Sha256::digest(&key_src);
            // The HMAC covers the encoded `[3]` element.
            blob.hmac_valid = ct_eq(&hmac_sha256(&key, inner.raw), mac);
        }
        Ok(blob)
    }

    /// `true` for a 128-bit wrapped key.
    pub fn is_aes128(&self) -> bool {
        self.flags.first().is_some_and(|f| f & KEY_FLAG_AES128 != 0) || self.wrapped.len() == 24
    }

    /// `true` if a password-derived key can unwrap this KEK (a PBKDF2 salt and iteration
    /// count are present and the key size is one software can handle).
    pub fn is_software_unwrappable(&self) -> bool {
        self.iterations > 0
            && !self.kdf_salt.is_empty()
            && matches!(self.wrapped.len(), 24 | 40)
            && self
                .flags
                .first()
                .is_some_and(|f| f & !KEY_FLAG_AES128 == 0)
    }
}

/// An unwrapped volume encryption key.
pub struct VolumeKey {
    raw: Zeroizing<Vec<u8>>,
    xts: XtsKey,
}

impl std::fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VolumeKey({:?})", self.xts)
    }
}

impl VolumeKey {
    /// Builds a key from raw VEK bytes (32 bytes: XTS-AES-128; 64: XTS-AES-256).
    pub fn new(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            xts: XtsKey::new(raw)?,
            raw: Zeroizing::new(raw.to_vec()),
        })
    }

    /// The AES-XTS key.
    pub fn xts(&self) -> &XtsKey {
        &self.xts
    }

    /// Raw key bytes (used to unwrap per-file keys of non-"one key" volumes).
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
}

/// One crypto user that can unlock a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockRecord {
    /// Crypto user UUID.
    pub user_uuid: [u8; 16],
    /// `true` for the personal / institutional recovery key record.
    pub is_recovery_key: bool,
    /// The wrapped KEK.
    pub kek: KeyBlob,
}

/// Everything needed to unlock one encrypted volume.
#[derive(Debug, Clone)]
pub struct VolumeEncryption {
    /// Volume UUID.
    pub volume_uuid: [u8; 16],
    /// The wrapped VEK, if the container keybag holds one.
    pub vek: Option<KeyBlob>,
    /// KEK records from the volume keybag.
    pub records: Vec<UnlockRecord>,
    /// Passphrase hint, if any.
    pub hint: Option<String>,
    /// Why the keys could not be loaded (missing/damaged keybags).
    pub problem: Option<String>,
}

impl VolumeEncryption {
    /// Loads the key records of volume `volume_uuid` from the container keybag at
    /// `keylocker`. Damaged or missing keybags are reported in `problem`.
    pub fn load(
        dev: &dyn BlockDevice,
        block_size: u32,
        keylocker: PRange,
        container_uuid: &[u8; 16],
        volume_uuid: &[u8; 16],
    ) -> Self {
        let mut out = Self {
            volume_uuid: *volume_uuid,
            vek: None,
            records: Vec::new(),
            hint: None,
            problem: None,
        };
        if keylocker.start_paddr == 0 || keylocker.block_count == 0 {
            out.problem = Some(
                "the container has no keybag (keys are held by the Secure Enclave / T2 \
                 hardware of the original Mac)"
                    .into(),
            );
            return out;
        }
        let cbag = match read_keybag(
            dev,
            block_size,
            keylocker,
            container_uuid,
            obj_type::CONTAINER_KEYBAG,
        ) {
            Ok(b) => b,
            Err(e) => {
                out.problem = Some(format!("container keybag unreadable: {e}"));
                return out;
            }
        };
        out.vek = cbag
            .find(KB_TAG_VOLUME_KEY, Some(volume_uuid))
            .find_map(|e| KeyBlob::parse(&e.data).ok());
        let Some(loc) = cbag
            .find(KB_TAG_VOLUME_UNLOCK_RECORDS, Some(volume_uuid))
            .next()
        else {
            out.problem = Some("the container keybag has no unlock records for this volume".into());
            return out;
        };
        let range = match (
            u64_at(&loc.data, 0, "prange_t"),
            u64_at(&loc.data, 8, "prange_t"),
        ) {
            (Ok(s), Ok(n)) => PRange {
                start_paddr: s as i64,
                block_count: n,
            },
            _ => {
                out.problem = Some("malformed volume keybag location".into());
                return out;
            }
        };
        let vbag = match read_keybag(dev, block_size, range, volume_uuid, obj_type::VOLUME_KEYBAG) {
            Ok(b) => b,
            Err(e) => {
                out.problem = Some(format!("volume keybag unreadable: {e}"));
                return out;
            }
        };
        for e in vbag.find(KB_TAG_VOLUME_UNLOCK_RECORDS, None) {
            if let Ok(kek) = KeyBlob::parse(&e.data) {
                out.records.push(UnlockRecord {
                    user_uuid: e.uuid,
                    is_recovery_key: e.uuid == PERSONAL_RECOVERY_KEY_UUID,
                    kek,
                });
            }
        }
        out.hint = vbag
            .find(KB_TAG_VOLUME_PASSPHRASE_HINT, None)
            .next()
            .map(|e| crate::util::c_string(&e.data))
            .filter(|h| !h.is_empty());
        if out.vek.is_none() {
            out.problem = Some("the container keybag holds no volume key for this volume".into());
        }
        out
    }

    /// `true` if a user password can unlock the volume in software.
    pub fn unlockable_with_password(&self) -> bool {
        self.vek.is_some()
            && self
                .records
                .iter()
                .any(|r| !r.is_recovery_key && r.kek.is_software_unwrappable())
    }

    /// `true` if a personal recovery key can unlock the volume in software.
    pub fn unlockable_with_recovery_key(&self) -> bool {
        self.vek.is_some()
            && self
                .records
                .iter()
                .any(|r| r.is_recovery_key && r.kek.is_software_unwrappable())
    }

    /// Why the volume cannot be unlocked in software at all, if that is the case.
    pub fn hardware_locked_reason(&self) -> Option<String> {
        if self.unlockable_with_password() || self.unlockable_with_recovery_key() {
            return None;
        }
        if let Some(p) = &self.problem {
            return Some(p.clone());
        }
        if self.records.is_empty() {
            return Some(
                "the volume keybag has no password or recovery-key records; its keys are \
                 bound to the Secure Enclave / T2 of the Mac that created it"
                    .into(),
            );
        }
        Some(
            "every key-encryption-key record is wrapped by a hardware key (Secure Enclave / \
             T2), so no password or recovery key can unlock this volume on another computer"
                .into(),
        )
    }

    /// Unwraps the volume encryption key with `secret` (a password or personal recovery
    /// key). Fails with [`Error::BadCredentials`] if no record accepts it.
    pub fn unlock(&self, secret: &[u8], recovery_key: bool) -> Result<VolumeKey> {
        let vek_blob = self.vek.as_ref().ok_or_else(|| {
            Error::Locked(
                self.problem
                    .clone()
                    .unwrap_or_else(|| "no wrapped volume key".into()),
            )
        })?;
        let normalized_prk = normalize_recovery_key(secret);
        let mut tried = false;
        // A damaged record (say, an impossible PBKDF2 iteration count) must not stop the
        // others from being tried: remember its error and move on.
        let mut rejected = false;
        let mut first_error: Option<Error> = None;
        // Prefer records of the requested kind, then try the others.
        let mut order: Vec<&UnlockRecord> = self.records.iter().collect();
        order.sort_by_key(|r| r.is_recovery_key != recovery_key);
        for rec in order {
            if !rec.kek.is_software_unwrappable() {
                continue;
            }
            tried = true;
            let mut candidates: Vec<&[u8]> = vec![secret];
            if (recovery_key || rec.is_recovery_key) && normalized_prk.is_some() {
                if let Some(norm) = normalized_prk.as_deref() {
                    if norm != secret {
                        candidates.push(norm);
                    }
                }
            }
            for cand in candidates {
                let kek = match unwrap_kek(&rec.kek, cand) {
                    Ok(Some(kek)) => kek,
                    Ok(None) => {
                        rejected = true;
                        continue;
                    }
                    Err(e) => {
                        first_error.get_or_insert(e);
                        continue;
                    }
                };
                match unwrap_vek(vek_blob, &kek) {
                    Ok(Some(vek)) => return VolumeKey::new(&vek[..]),
                    Ok(None) => rejected = true,
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
        }
        if !tried {
            return Err(Error::Locked(
                self.hardware_locked_reason()
                    .unwrap_or_else(|| "no software-unwrappable key records".into()),
            ));
        }
        match first_error {
            Some(e) if !rejected => Err(e),
            _ => Err(Error::BadCredentials),
        }
    }
}

/// Normalizes a 24-character macOS FileVault Personal Recovery Key to uppercase
/// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, stripping whitespace and hyphens first.
fn normalize_recovery_key(raw: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let s = std::str::from_utf8(raw).ok()?;
    // Every intermediate copy of the key is wiped on drop; the buffers are sized up
    // front so no reallocation leaves an unwiped copy behind.
    let mut alnum = Zeroizing::new(String::with_capacity(raw.len()));
    alnum.extend(
        s.chars()
            .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\r' | '\n')),
    );
    if alnum.len() != 24 || !alnum.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let upper = Zeroizing::new(alnum.to_ascii_uppercase());
    let mut formatted = Zeroizing::new(Vec::with_capacity(29));
    for (i, chunk) in upper.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            formatted.push(b'-');
        }
        formatted.extend_from_slice(chunk);
    }
    Some(formatted)
}

/// Derives the password key and unwraps a KEK; `None` if the password is wrong.
pub fn unwrap_kek(blob: &KeyBlob, secret: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let key_len = if blob.wrapped.len() == 24 { 16 } else { 32 };
    let mut dk = Zeroizing::new(vec![0u8; key_len]);
    pbkdf2_sha256(secret, &blob.kdf_salt, blob.iterations, &mut dk)?;
    aes_unwrap(&dk, &blob.wrapped)
}

/// Unwraps a VEK with a KEK; `None` if the KEK does not fit. A 128-bit VEK is expanded
/// to an XTS key pair with `SHA-256(vek || uuid)` as the tweak key.
pub fn unwrap_vek(blob: &KeyBlob, kek: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let wrapping_key = if blob.wrapped.len() == 24 && kek.len() == 32 {
        kek.get(..16).unwrap_or(kek)
    } else {
        kek
    };
    let Some(vek) = aes_unwrap(wrapping_key, &blob.wrapped)? else {
        return Ok(None);
    };
    if vek.len() == 16 {
        let mut h = Sha256::new();
        h.update(&vek[..]);
        h.update(blob.uuid);
        // The tweak half is key material too: wipe the digest, and build the 32-byte
        // key in a buffer that never reallocates.
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
        let mut full = Zeroizing::new(Vec::with_capacity(32));
        full.extend_from_slice(&vek[..]);
        full.extend_from_slice(digest.get(..16).unwrap_or_default());
        return Ok(Some(full));
    }
    Ok(Some(vek))
}

/// Encodes a DER length.
fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

fn der_tlv(tag: u8, v: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    der_len(v.len(), out);
    out.extend_from_slice(v);
}

/// Encodes a key blob the way Apple does (used by fixture generators).
pub fn encode_key_blob(blob: &KeyBlob, blob_salt: &[u8; 8], with_kdf: bool) -> Vec<u8> {
    let mut inner = Vec::new();
    der_tlv(0x80, &[0], &mut inner);
    der_tlv(0x81, &blob.uuid, &mut inner);
    der_tlv(0x82, &blob.flags, &mut inner);
    der_tlv(0x83, &blob.wrapped, &mut inner);
    if with_kdf {
        let it = blob.iterations.to_be_bytes();
        let skip = it.iter().take_while(|&&b| b == 0).count().min(7);
        der_tlv(0x84, it.get(skip..).unwrap_or_default(), &mut inner);
        der_tlv(0x85, &blob.kdf_salt, &mut inner);
    }
    let mut a3 = Vec::new();
    der_tlv(0xA3, &inner, &mut a3);
    let mut key_src = BLOB_HMAC_PREFIX.to_vec();
    key_src.extend_from_slice(blob_salt);
    let key = Sha256::digest(&key_src);
    let mac = hmac_sha256(&key, &a3);
    let mut body = Vec::new();
    der_tlv(0x80, &[0], &mut body);
    der_tlv(0x81, &mac, &mut body);
    der_tlv(0x82, blob_salt, &mut body);
    body.extend_from_slice(&a3);
    let mut out = Vec::new();
    der_tlv(0x30, &body, &mut out);
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::crypto::aes_wrap;

    #[test]
    fn blob_roundtrip_and_unlock() {
        let vek = [7u8; 32];
        let kek = [9u8; 32];
        let salt = [3u8; 16];
        let mut dk = [0u8; 32];
        pbkdf2_sha256(b"hunter2", &salt, 1000, &mut dk).unwrap();
        let kek_blob = KeyBlob {
            uuid: [1; 16],
            flags: [0; 8],
            wrapped: aes_wrap(&dk, &kek).unwrap(),
            iterations: 1000,
            kdf_salt: salt.to_vec(),
            hmac_valid: true,
        };
        let vek_blob = KeyBlob {
            uuid: [2; 16],
            flags: [0; 8],
            wrapped: aes_wrap(&kek, &vek).unwrap(),
            iterations: 0,
            kdf_salt: Vec::new(),
            hmac_valid: true,
        };
        let k = KeyBlob::parse(&encode_key_blob(&kek_blob, &[5; 8], true)).unwrap();
        assert_eq!(k, kek_blob);
        let v = KeyBlob::parse(&encode_key_blob(&vek_blob, &[6; 8], false)).unwrap();
        assert_eq!(v, vek_blob);
        let enc = VolumeEncryption {
            volume_uuid: [2; 16],
            vek: Some(v),
            records: vec![UnlockRecord {
                user_uuid: [1; 16],
                is_recovery_key: false,
                kek: k,
            }],
            hint: None,
            problem: None,
        };
        assert!(enc.unlockable_with_password());
        assert!(!enc.unlockable_with_recovery_key());
        assert!(enc.hardware_locked_reason().is_none());
        assert!(enc.unlock(b"hunter2", false).is_ok());
        assert!(matches!(
            enc.unlock(b"wrong", false),
            Err(Error::BadCredentials)
        ));
    }

    #[test]
    fn recovery_key_normalization_unlocks() {
        let prk = b"ABCD-EF12-3456-7890-WXYZ-1234";
        let vek = [7u8; 32];
        let kek = [9u8; 32];
        let salt = [3u8; 16];
        let mut dk = [0u8; 32];
        pbkdf2_sha256(prk, &salt, 500, &mut dk).unwrap();
        let kek_blob = KeyBlob {
            uuid: PERSONAL_RECOVERY_KEY_UUID,
            flags: [0; 8],
            wrapped: aes_wrap(&dk, &kek).unwrap(),
            iterations: 500,
            kdf_salt: salt.to_vec(),
            hmac_valid: true,
        };
        let vek_blob = KeyBlob {
            uuid: [2; 16],
            flags: [0; 8],
            wrapped: aes_wrap(&kek, &vek).unwrap(),
            iterations: 0,
            kdf_salt: Vec::new(),
            hmac_valid: true,
        };
        let enc = VolumeEncryption {
            volume_uuid: [2; 16],
            vek: Some(vek_blob),
            records: vec![UnlockRecord {
                user_uuid: PERSONAL_RECOVERY_KEY_UUID,
                is_recovery_key: true,
                kek: kek_blob,
            }],
            hint: None,
            problem: None,
        };
        assert!(enc.unlockable_with_recovery_key());
        assert!(enc.unlock(b"abcdef1234567890wxyz1234", true).is_ok());
        assert!(enc.unlock(b"abcd ef12 3456 7890 wxyz 1234", true).is_ok());
        assert!(matches!(
            enc.unlock(b"0000-0000-0000-0000-0000-0000", true),
            Err(Error::BadCredentials)
        ));
    }

    #[test]
    fn garbage_blobs_never_panic() {
        let mut x = 0x1234_5678u32;
        for len in 0..300usize {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = KeyBlob::parse(&data);
            let mut seq = vec![0x30, 0x82, (len >> 8) as u8, len as u8];
            seq.extend_from_slice(&data);
            let _ = KeyBlob::parse(&seq);
            let _ = Keybag::parse(&data);
        }
    }
}
