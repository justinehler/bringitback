//! Encrypted virtual disk image containers:
//!
//! - **Encrypted Apple DMG v2 (`encrcdsa`)**: [`probe_encrypted_dmg`],
//!   [`EncrcdsaHeader`], [`EncryptedDmgDevice`]. Supports PBKDF2-HMAC-SHA1 key derivation,
//!   3DES-EDE3-CBC (`blob_enc_algorithm == 17`) and AES-128/256-CBC
//!   (`blob_enc_algorithm == 14`) keyblob unwrapping, and per-chunk AES-128/256-CBC
//!   decryption with `HMAC-SHA1(hmac_key, chunk_index_be32)[..16]` IVs. Output feeds
//!   directly into [`bib_io::images::dmg::DmgBlockDevice`] or raw filesystem drivers.
//! - **Encrypted Apple `.sparsebundle`**: [`probe_encrypted_sparsebundle`],
//!   [`EncryptedSparsebundleInfo`], [`EncryptedSparsebundleDevice`]. Parses `token`
//!   (`encrcdsa` v2) and `Info.plist` (falling back to `Info.bckup`) and transparently
//!   decrypts chunks across `bands/<hex>` files while preserving sparse holes.
//! - **Encrypted QCOW2 (LUKS embedded)**: [`probe_encrypted_qcow2`],
//!   [`EncryptedQcow2Info`], [`EncryptedQcow2Device`]. Parses QCOW2 v2/v3 with
//!   `crypt_method == 2` (`QCOW_CRYPT_LUKS`) and crypto header extension `0x0537be77`,
//!   unlocks the embedded LUKS header via [`crate::luks`], and decrypts allocated clusters
//!   with QEMU host-offset sector IVs.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bib_io::{BlockDevice, FileBlockDevice, SliceBlockDevice};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::luks::{self, LuksDevice, LuksHeader};
use crate::primitives::{
    cbc_decrypt, hmac_sha1, pbkdf2, Aes, HashAlg, TripleDes, MAX_PBKDF2_ITERATIONS,
};
use crate::util::{be32, be64, read_vec};

// ============================================================================
// Apple `encrcdsa` v2 (Encrypted DMG & Encrypted .sparsebundle token)
// ============================================================================

/// Magic bytes at offset 0 of an Apple encrypted disk image v2 (`encrcdsa`).
pub const ENCRCDSA_MAGIC: &[u8; 8] = b"encrcdsa";

/// Minimum byte length of an `encrcdsa` v2 header with compact (`0x60`) pwheader.
const ENCRCDSA_MIN_COMPACT_HEADER: usize = 200;
/// Offset of `cencrypted_v2_pwheader` in compact `encrcdsa` v2 (`vfdecrypt` / `hdiutil`).
const ENCRCDSA_PW_OFF_COMPACT: usize = 96;
/// Offset of `cencrypted_v2_pwheader` in extended `encrcdsa` v2 (`0x260` filler / `dmg2john`).
const ENCRCDSA_PW_OFF_EXTENDED: usize = 680;
/// Maximum `encrypted_keyblob_size` accepted from disk.
const ENCRCDSA_MAX_KEYBLOB: usize = 256;
/// Maximum bytes read when probing an `encrcdsa` v2 header (covers 4 KiB header + keybags).
const ENCRCDSA_PROBE_READ: usize = 4096;
/// Maximum `block_size` accepted from disk (16 MiB).
const ENCRCDSA_MAX_BLOCK_SIZE: u32 = 16 * 1024 * 1024;
/// CSSM algorithm ID for PBKDF2-HMAC-SHA1 (`CSSM_ALGID_PKCS5_PBKDF2`).
pub const ENCRCDSA_KDF_PBKDF2_SHA1: u32 = 103;
/// CSSM algorithm ID for 3DES-EDE3 (`CSSM_ALGID_3DES_3KEY_EDE`).
pub const ENCRCDSA_ALG_3DES: u32 = 17;
/// CSSM algorithm ID for AES (`CSSM_ALGID_AES`).
pub const ENCRCDSA_ALG_AES: u32 = 14;
/// Apple CDSA vendor-defined algorithm ID for AES (`CSSM_ALGID_VENDOR_DEFINED + 1`,
/// used by modern macOS `hdiutil` for AES-128/AES-256 encrypted DMGs and sparsebundles).
pub const ENCRCDSA_ALG_APPLE_AES: u32 = 0x8000_0001;
/// CSSM padding ID for PKCS#7 (`CSSM_PADDING_PKCS7`).
pub const ENCRCDSA_PADDING_PKCS7: u32 = 7;
/// CSSM mode ID for CBC (`CSSM_ALGMODE_CBCPadIV8`).
pub const ENCRCDSA_MODE_CBC: u32 = 6;

/// Parsed metadata from an Apple `encrcdsa` v2 header (DMG or `.sparsebundle/token`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncrcdsaHeader {
    /// Format version (always `2`).
    pub version: u32,
    /// Image UUID formatted in canonical 8-4-4-4-12 hex.
    pub uuid: String,
    /// Encrypted chunk size in bytes (typically `4096`).
    pub block_size: u32,
    /// Logical decrypted payload size in bytes.
    pub data_size: u64,
    /// Byte offset where encrypted chunks start (typically `4096` for DMG, `0` for
    /// sparsebundle tokens).
    pub data_offset: u64,
    /// KDF algorithm identifier (103 = PBKDF2-HMAC-SHA1).
    pub kdf_algorithm: u32,
    /// PBKDF2 iteration count.
    pub kdf_iteration_count: u32,
    /// PBKDF2 salt bytes.
    pub kdf_salt: Vec<u8>,
    /// Keyblob wrapping algorithm (`17` = 3DES-EDE3-CBC, `14` = AES-CBC).
    pub blob_enc_algorithm: u32,
    /// Keyblob wrapping key length in bits (`192` for 3DES, `128` or `256` for AES).
    pub blob_enc_key_bits: u32,
    /// Keyblob CBC IV bytes.
    pub blob_enc_iv: Vec<u8>,
    /// Ciphertext keyblob containing the wrapped AES key and HMAC-SHA1 key.
    pub encrypted_keyblob: Vec<u8>,
}

/// Formats a big-endian 16-byte RFC 4122 UUID.
fn format_be_uuid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let hex = |s: &[u8]| -> String { s.iter().map(|x| format!("{x:02x}")).collect() };
    format!(
        "{}-{}-{}-{}-{}",
        hex(b.get(0..4).unwrap_or_default()),
        hex(b.get(4..6).unwrap_or_default()),
        hex(b.get(6..8).unwrap_or_default()),
        hex(b.get(8..10).unwrap_or_default()),
        hex(b.get(10..16).unwrap_or_default()),
    )
}

impl EncrcdsaHeader {
    /// Parses a `cencrypted_v2_pwheader` block at byte offset `off` inside `buf`.
    fn parse_pwheader_at(
        buf: &[u8],
        off: usize,
        version: u32,
        uuid: String,
        block_size: u32,
        data_size: u64,
        data_offset: u64,
    ) -> Result<Self> {
        let bad = |m: &str| CryptoError::Corrupt(format!("encrcdsa header: {m}"));
        if buf.len() < off + 104 {
            return Err(bad("truncated pwheader"));
        }
        let kdf_algorithm = be32(buf, off).ok_or_else(|| bad("kdf_algorithm"))?;
        if kdf_algorithm != ENCRCDSA_KDF_PBKDF2_SHA1 {
            return Err(CryptoError::Unsupported(format!(
                "encrcdsa KDF algorithm {kdf_algorithm}"
            )));
        }
        let kdf_iteration_count = be32(buf, off + 8).ok_or_else(|| bad("kdf_iteration_count"))?;
        if kdf_iteration_count == 0 || kdf_iteration_count > MAX_PBKDF2_ITERATIONS {
            return Err(bad("kdf_iteration_count out of range"));
        }
        let kdf_salt_len = be32(buf, off + 12).ok_or_else(|| bad("kdf_salt_len"))? as usize;
        if kdf_salt_len == 0 || kdf_salt_len > 32 {
            return Err(bad("kdf_salt_len out of range"));
        }
        let kdf_salt = buf
            .get(off + 16..off + 16 + kdf_salt_len)
            .ok_or_else(|| bad("kdf_salt"))?
            .to_vec();

        let blob_iv_size = be32(buf, off + 48).ok_or_else(|| bad("blob_enc_iv_size"))? as usize;
        if blob_iv_size == 0 || blob_iv_size > 32 {
            return Err(bad("blob_enc_iv_size out of range"));
        }
        let blob_enc_iv = buf
            .get(off + 52..off + 52 + blob_iv_size)
            .ok_or_else(|| bad("blob_enc_iv"))?
            .to_vec();
        let blob_enc_key_bits = be32(buf, off + 84).ok_or_else(|| bad("blob_enc_key_bits"))?;
        let blob_enc_algorithm = be32(buf, off + 88).ok_or_else(|| bad("blob_enc_algorithm"))?;
        let blob_enc_padding = be32(buf, off + 92).ok_or_else(|| bad("blob_enc_padding"))?;
        let blob_enc_mode = be32(buf, off + 96).ok_or_else(|| bad("blob_enc_mode"))?;
        if blob_enc_padding != ENCRCDSA_PADDING_PKCS7 {
            return Err(CryptoError::Unsupported(format!(
                "encrcdsa keyblob padding {blob_enc_padding}"
            )));
        }
        if blob_enc_mode != ENCRCDSA_MODE_CBC {
            return Err(CryptoError::Unsupported(format!(
                "encrcdsa keyblob mode {blob_enc_mode}"
            )));
        }
        let blob_size = be32(buf, off + 100).ok_or_else(|| bad("encrypted_keyblob_size"))? as usize;
        if blob_size == 0 || blob_size > ENCRCDSA_MAX_KEYBLOB {
            return Err(bad("encrypted_keyblob_size out of range"));
        }
        let encrypted_keyblob = buf
            .get(off + 104..off + 104 + blob_size)
            .ok_or_else(|| bad("truncated encrypted_keyblob"))?
            .to_vec();

        Ok(Self {
            version,
            uuid,
            block_size,
            data_size,
            data_offset,
            kdf_algorithm,
            kdf_iteration_count,
            kdf_salt,
            blob_enc_algorithm,
            blob_enc_key_bits,
            blob_enc_iv,
            encrypted_keyblob,
        })
    }

    /// Parses an `encrcdsa` v2 header from raw bytes.
    ///
    /// Supports both the compact `cencrypted_v2_pwheader` offset (`0x60` / 96 bytes,
    /// `vfdecrypt` / `hdiutil`) and the extended offset (`0x2A8` / 680 bytes), as well as
    /// modern macOS multi-key `keycount` descriptors pointing to a password key slot.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.get(..8) != Some(ENCRCDSA_MAGIC) {
            return Err(CryptoError::NotEncrypted);
        }
        let bad = |m: &str| CryptoError::Corrupt(format!("encrcdsa header: {m}"));
        if buf.len() < ENCRCDSA_MIN_COMPACT_HEADER {
            return Err(bad("truncated header"));
        }
        let version = be32(buf, 8).ok_or_else(|| bad("version"))?;
        if version != 2 {
            return Err(CryptoError::Unsupported(format!(
                "encrcdsa version {version} (only version 2 is supported)"
            )));
        }
        let uuid = format_be_uuid(buf.get(36..52).ok_or_else(|| bad("uuid"))?);
        let block_size = be32(buf, 52).ok_or_else(|| bad("block_size"))?;
        if block_size == 0 || !block_size.is_multiple_of(16) || block_size > ENCRCDSA_MAX_BLOCK_SIZE
        {
            return Err(bad("invalid block_size"));
        }
        let data_size = be64(buf, 56).ok_or_else(|| bad("data_size"))?;
        let data_offset = be64(buf, 64).ok_or_else(|| bad("data_offset"))?;

        // Build candidate pwheader offsets:
        // 1. Extended `0x2A8` (680) — standard `filler1[0x260]` layout
        // 2. Compact `0x60` (96) — `filler1[0x18]` layout
        // 3. Modern macOS key-header table: `keycount` at `0x48` or `0x60` with
        //    `{ key_type: u32, key_offset: u32, key_len: u32 }` entries (type 1 = password)
        // 4. `0x400` (1024) fallback
        let mut candidates: Vec<usize> = Vec::with_capacity(8);
        candidates.push(ENCRCDSA_PW_OFF_EXTENDED);
        candidates.push(ENCRCDSA_PW_OFF_COMPACT);
        // Check Apple key-table descriptors at offset 0x60 (keycount, then 12-byte or 16-byte entries)
        for &tbl_off in &[0x48usize, 0x60usize] {
            if let Some(kc) = be32(buf, tbl_off) {
                if (1..=8).contains(&kc) {
                    for entry_stride in [12usize, 16usize] {
                        for k in 0..kc as usize {
                            let eoff = tbl_off + 4 + k * entry_stride;
                            if let (Some(ktype), Some(koff)) =
                                (be32(buf, eoff), be32(buf, eoff + 4))
                            {
                                let koff = koff as usize;
                                if ktype == 1 && koff >= 72 && koff + 104 <= buf.len() {
                                    candidates.push(koff);
                                }
                            }
                        }
                    }
                }
            }
        }
        candidates.push(0x400);
        // Also scan 4-byte-aligned offsets inside the header for CSSM_ALGID_PKCS5_PBKDF2 (103)
        // followed by PRNG=0, salt_len in 1..=32, and padding=7/mode=6.
        let scan_end = buf.len().saturating_sub(104).min(ENCRCDSA_PROBE_READ);
        let mut pos = 72usize;
        while pos <= scan_end {
            if be32(buf, pos) == Some(ENCRCDSA_KDF_PBKDF2_SHA1)
                && be32(buf, pos + 4) == Some(0)
                && be32(buf, pos + 92) == Some(ENCRCDSA_PADDING_PKCS7)
                && be32(buf, pos + 96) == Some(ENCRCDSA_MODE_CBC)
                && !candidates.contains(&pos)
            {
                candidates.push(pos);
            }
            pos += 4;
        }

        let mut last_err = bad("no valid encrcdsa password key header found");
        for off in candidates {
            match Self::parse_pwheader_at(
                buf,
                off,
                version,
                uuid.clone(),
                block_size,
                data_size,
                data_offset,
            ) {
                Ok(hdr) => return Ok(hdr),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Reads an `encrcdsa` v2 header from the start of `dev`.
    pub fn read(dev: &dyn BlockDevice) -> Result<Self> {
        let len = dev.len().min(ENCRCDSA_PROBE_READ as u64) as usize;
        if len < 8 {
            return Err(CryptoError::NotEncrypted);
        }
        let buf = read_vec(dev, 0, len)?;
        Self::parse(&buf)
    }

    /// Unwraps the AES payload cipher and 20-byte HMAC-SHA1 IV key with `passphrase`.
    fn unwrap_keys(&self, passphrase: &[u8]) -> Result<EncrcdsaKeys> {
        let mut pt = Zeroizing::new(self.encrypted_keyblob.clone());
        let block_len = match self.blob_enc_algorithm {
            ENCRCDSA_ALG_3DES => {
                if self.blob_enc_key_bits != 192
                    || !pt.len().is_multiple_of(8)
                    || self.blob_enc_iv.len() < 8
                {
                    return Err(CryptoError::Corrupt(
                        "invalid 3DES keyblob parameters".into(),
                    ));
                }
                let dk = pbkdf2(
                    HashAlg::Sha1,
                    passphrase,
                    &self.kdf_salt,
                    self.kdf_iteration_count,
                    24,
                )?;
                let mut iv = [0u8; 8];
                if let Some(src) = self.blob_enc_iv.get(..8) {
                    iv.copy_from_slice(src);
                }
                let tdes = TripleDes::new(&dk)?;
                tdes.cbc_decrypt(iv, &mut pt);
                8usize
            }
            ENCRCDSA_ALG_AES | ENCRCDSA_ALG_APPLE_AES => {
                let key_len = match self.blob_enc_key_bits {
                    128 => 16usize,
                    192 => 24usize,
                    256 => 32usize,
                    b => {
                        return Err(CryptoError::Unsupported(format!(
                            "encrcdsa AES keyblob key size {b} bits"
                        )))
                    }
                };
                // Modern macOS `hdiutil` (`0x80000001`, AES-192-CBC) writes an 8-byte
                // `blob_enc_iv_size` into the 32-byte zero-padded IV slot, so accept
                // IVs of 8..=32 bytes and zero-pad short IVs to the 16-byte AES block.
                if !pt.len().is_multiple_of(16) || self.blob_enc_iv.len() < 8 {
                    return Err(CryptoError::Corrupt(
                        "invalid AES keyblob parameters".into(),
                    ));
                }
                let dk = pbkdf2(
                    HashAlg::Sha1,
                    passphrase,
                    &self.kdf_salt,
                    self.kdf_iteration_count,
                    key_len,
                )?;
                let mut iv = [0u8; 16];
                let iv_take = self.blob_enc_iv.len().min(16);
                if let (Some(dst), Some(src)) =
                    (iv.get_mut(..iv_take), self.blob_enc_iv.get(..iv_take))
                {
                    dst.copy_from_slice(src);
                }
                let aes = Aes::new(&dk)?;
                cbc_decrypt(&aes, iv, &mut pt);
                16usize
            }
            other => {
                return Err(CryptoError::Unsupported(format!(
                    "encrcdsa keyblob algorithm {other}"
                )))
            }
        };

        // Validate PKCS#7 padding in constant-ish time; invalid padding means wrong password.
        // Modern macOS `hdiutil` (`0x80000001` AES-192-CBC) appends a 5-byte `"CKIE\0"`
        // magic trailer after `aes_key || hmac_key` before PKCS#7 padding (41 bytes ->
        // 48-byte ciphertext for AES-128; 57 bytes -> 64-byte ciphertext for AES-256),
        // while legacy v1/v2 `3DES-EDE-CBC` keyblobs omit the trailer (36 or 52 bytes).
        let unpadded = pkcs7_unpad(&pt, block_len).ok_or(CryptoError::WrongCredentials)?;
        let (aes_len, hmac_len) = match unpadded.len() {
            36 => (16usize, 20usize), // AES-128 + HMAC-SHA1
            52 => (32usize, 20usize), // AES-256 + HMAC-SHA1
            41 if unpadded.get(36..41) == Some(b"CKIE\0") => (16usize, 20usize),
            57 if unpadded.get(52..57) == Some(b"CKIE\0") => (32usize, 20usize),
            _ => return Err(CryptoError::WrongCredentials),
        };
        let aes = Aes::new(
            unpadded
                .get(..aes_len)
                .ok_or(CryptoError::WrongCredentials)?,
        )?;
        let mut hmac_key = Zeroizing::new([0u8; 20]);
        if let Some(src) = unpadded.get(aes_len..aes_len + hmac_len) {
            hmac_key.copy_from_slice(src);
        }
        Ok(EncrcdsaKeys { aes, hmac_key })
    }
}

fn pkcs7_unpad(buf: &[u8], block_len: usize) -> Option<&[u8]> {
    let &pad = buf.last()?;
    let pad_len = usize::from(pad);
    if pad_len == 0 || pad_len > block_len || pad_len > buf.len() {
        return None;
    }
    let split = buf.len() - pad_len;
    let tail = buf.get(split..)?;
    let mut diff = 0u8;
    for &b in tail {
        diff |= b ^ pad;
    }
    if diff != 0 {
        return None;
    }
    buf.get(..split)
}

#[derive(Clone)]
struct EncrcdsaKeys {
    aes: Aes,
    hmac_key: Zeroizing<[u8; 20]>,
}

impl EncrcdsaKeys {
    fn decrypt_chunk(&self, chunk_index: u32, buf: &mut [u8]) {
        let mac = hmac_sha1(&self.hmac_key[..], &chunk_index.to_be_bytes());
        let mut iv = [0u8; 16];
        if let Some(src) = mac.get(..16) {
            iv.copy_from_slice(src);
        }
        cbc_decrypt(&self.aes, iv, buf);
    }

    fn key_bits(&self) -> u32 {
        self.aes.bits()
    }
}

/// Probes `dev` for an encrypted Apple DMG v2 (`encrcdsa`) header.
pub fn probe_encrypted_dmg(dev: &dyn BlockDevice) -> Option<EncrcdsaHeader> {
    let mut magic = [0u8; 8];
    if dev.read_exact_at(0, &mut magic).is_err() || &magic != ENCRCDSA_MAGIC {
        return None;
    }
    EncrcdsaHeader::read(dev).ok()
}

/// Read-only decrypted view of an encrypted Apple DMG v2 (`encrcdsa`) container.
///
/// The decrypted bytes can be passed directly into
/// [`bib_io::images::dmg::DmgBlockDevice::new`] (when the inner payload is a UDIF `.dmg`)
/// or directly into partition/filesystem drivers.
pub struct EncryptedDmgDevice {
    inner: Arc<dyn BlockDevice>,
    header: EncrcdsaHeader,
    keys: EncrcdsaKeys,
}

impl std::fmt::Debug for EncryptedDmgDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedDmgDevice")
            .field("uuid", &self.header.uuid)
            .field("block_size", &self.header.block_size)
            .field("data_size", &self.header.data_size)
            .field("aes_bits", &self.keys.key_bits())
            .finish_non_exhaustive()
    }
}

impl EncryptedDmgDevice {
    /// Unlocks an encrypted DMG v2 container on `inner` with `passphrase`.
    pub fn unlock(inner: Arc<dyn BlockDevice>, passphrase: &[u8]) -> Result<Self> {
        let header = EncrcdsaHeader::read(&*inner)?;
        let keys = header.unwrap_keys(passphrase)?;
        Ok(Self {
            inner,
            header,
            keys,
        })
    }

    /// Parsed `encrcdsa` header.
    pub fn header(&self) -> &EncrcdsaHeader {
        &self.header
    }

    /// Payload AES key size in bits (`128` or `256`).
    pub fn key_bits(&self) -> u32 {
        self.keys.key_bits()
    }
}

impl BlockDevice for EncryptedDmgDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let len = self.header.data_size;
        let bs = u64::from(self.header.block_size);
        if offset >= len || buf.is_empty() || bs == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(len - offset);
        let mut done = 0u64;
        let mut chunk_buf = Zeroizing::new(vec![0u8; bs as usize]);
        while done < want {
            let pos = offset + done;
            let chunk_idx = pos / bs;
            let chunk_u32 = u32::try_from(chunk_idx).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "encrypted DMG chunk index exceeds u32",
                )
            })?;
            let in_chunk = (pos % bs) as usize;
            let phys = self
                .header
                .data_offset
                .checked_add(chunk_idx.saturating_mul(bs))
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "DMG offset overflow")
                })?;

            let inner_avail = self.inner.len().saturating_sub(phys).min(bs) as usize;
            let ct_len = inner_avail - (inner_avail % 16);
            chunk_buf.fill(0);
            if ct_len > 0 {
                if let Some(slice) = chunk_buf.get_mut(..ct_len) {
                    self.inner.read_exact_at(phys, slice)?;
                    self.keys.decrypt_chunk(chunk_u32, slice);
                }
            }
            let take = ((bs as usize).saturating_sub(in_chunk)).min((want - done) as usize);
            let (Some(dst), Some(src)) = (
                buf.get_mut(done as usize..done as usize + take),
                chunk_buf.get(in_chunk..in_chunk + take),
            ) else {
                break;
            };
            dst.copy_from_slice(src);
            done += take as u64;
        }
        Ok(done as usize)
    }

    fn len(&self) -> u64 {
        self.header.data_size
    }

    fn block_size(&self) -> u32 {
        self.header.block_size
    }
}

// ============================================================================
// Encrypted Apple `.sparsebundle`
// ============================================================================

/// Maximum `Info.plist` / `token` size read from disk (1 MiB).
const MAX_BUNDLE_META: u64 = 1 << 20;
/// Maximum simultaneously open band file handles.
const SPARSEBUNDLE_MAX_HANDLES: usize = 32;

/// Metadata parsed from an encrypted Apple `.sparsebundle` directory (`Info.plist` + `token`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSparsebundleInfo {
    /// Virtual disk size in bytes (`size` in `Info.plist`).
    pub size: u64,
    /// Bytes per band file (`band-size` in `Info.plist`).
    pub band_size: u64,
    /// Parsed `encrcdsa` v2 header from the `token` file.
    pub token: EncrcdsaHeader,
    /// `true` if `Info.bckup` was used because `Info.plist` was missing or damaged.
    pub from_backup_plist: bool,
}

/// Fails unless `path` itself is a real directory (never a symbolic link).
fn real_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_symlink() && meta.is_dir() {
        Ok(())
    } else {
        Err(CryptoError::Unsupported(format!(
            "refusing symlinked or non-directory path in sparsebundle: {}",
            path.display()
        )))
    }
}

/// Resolves the root directory of a `.sparsebundle` from a path to the bundle or one of
/// its top-level files (`Info.plist`, `Info.bckup`, `token`).
fn sparsebundle_root(path: &Path) -> Option<PathBuf> {
    let is_bundle = |dir: &Path| {
        dir.is_dir()
            && (dir.join("Info.plist").is_file() || dir.join("Info.bckup").is_file())
            && dir.join("token").is_file()
            && real_dir(&dir.join("bands")).is_ok()
    };
    if path.is_dir() {
        return is_bundle(path).then(|| path.to_path_buf());
    }
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    if matches!(name, "Info.plist" | "Info.bckup" | "token") && is_bundle(parent) {
        return Some(parent.to_path_buf());
    }
    None
}

/// Reads a regular file (refusing symlinks/FIFOs) up to `max_bytes`.
fn read_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CryptoError::Unsupported(format!(
            "refusing non-regular file in sparsebundle: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CryptoError::Corrupt(format!(
            "sparsebundle metadata file too large ({} bytes)",
            meta.len()
        )));
    }
    Ok(fs::read(path)?)
}

/// Extracts an integer value for `<key>key_name</key>` from an XML Apple property list.
fn parse_xml_plist_u64(xml: &str, key_name: &str) -> Option<u64> {
    let needle = format!("<key>{key_name}</key>");
    let pos = xml.find(&needle)?;
    let rest = xml.get(pos + needle.len()..)?;
    let open = rest.find("<integer>")?;
    let after_open = rest.get(open + "<integer>".len()..)?;
    let close = after_open.find("</integer>")?;
    after_open.get(..close)?.trim().parse::<u64>().ok()
}

/// Parses `(size, band_size)` from `Info.plist` (falling back to `Info.bckup`).
fn load_sparsebundle_plist(root: &Path) -> Result<(u64, u64, bool)> {
    let parse_one = |p: &Path| -> Result<(u64, u64)> {
        let raw = read_regular_file(p, MAX_BUNDLE_META)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CryptoError::Corrupt("Info.plist is not valid UTF-8 XML".into()))?;
        let size = parse_xml_plist_u64(text, "size")
            .ok_or_else(|| CryptoError::Corrupt("Info.plist missing `size`".into()))?;
        let band_size = parse_xml_plist_u64(text, "band-size")
            .ok_or_else(|| CryptoError::Corrupt("Info.plist missing `band-size`".into()))?;
        if size == 0 || !(512..=(1u64 << 36)).contains(&band_size) {
            return Err(CryptoError::Corrupt(
                "Info.plist size or band-size out of range".into(),
            ));
        }
        Ok((size, band_size))
    };

    match parse_one(&root.join("Info.plist")) {
        Ok((s, b)) => Ok((s, b, false)),
        Err(first_err) => {
            let bck = root.join("Info.bckup");
            if bck.exists() {
                let (s, b) = parse_one(&bck)?;
                Ok((s, b, true))
            } else {
                Err(first_err)
            }
        }
    }
}

/// Probes `path` for an encrypted Apple `.sparsebundle` directory.
pub fn probe_encrypted_sparsebundle(path: impl AsRef<Path>) -> Option<EncryptedSparsebundleInfo> {
    let root = sparsebundle_root(path.as_ref())?;
    let root_canon = fs::canonicalize(&root).ok()?;
    let bands_path = root_canon.join("bands");
    real_dir(&bands_path).ok()?;
    let bands_dir = fs::canonicalize(&bands_path).ok()?;
    if !bands_dir.starts_with(&root_canon) {
        return None;
    }
    let token_raw = read_regular_file(&root_canon.join("token"), MAX_BUNDLE_META).ok()?;
    let token = EncrcdsaHeader::parse(&token_raw).ok()?;
    let (size, band_size, from_backup_plist) = load_sparsebundle_plist(&root_canon).ok()?;
    Some(EncryptedSparsebundleInfo {
        size,
        band_size,
        token,
        from_backup_plist,
    })
}

/// Bounded cache of open band [`FileBlockDevice`] handles.
struct BandHandleCache {
    root_canon: PathBuf,
    bands_dir: PathBuf,
    entries: Vec<(u64, Arc<FileBlockDevice>)>,
}

impl BandHandleCache {
    fn new(root_canon: PathBuf, bands_dir: PathBuf) -> Self {
        Self {
            root_canon,
            bands_dir,
            entries: Vec::new(),
        }
    }

    fn get_or_open(&mut self, band_idx: u64, path: &Path) -> bib_io::Result<Arc<FileBlockDevice>> {
        if let Some(pos) = self.entries.iter().position(|(id, _)| *id == band_idx) {
            if let Some(entry) = self.entries.get(pos).cloned() {
                return Ok(entry.1);
            }
        }
        let bands_meta = fs::symlink_metadata(&self.bands_dir)?;
        if bands_meta.file_type().is_symlink() || !bands_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "refusing symlinked or non-directory sparsebundle bands folder",
            ));
        }
        let bands_now = fs::canonicalize(&self.bands_dir)?;
        if bands_now != self.bands_dir || !bands_now.starts_with(&self.root_canon) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "sparsebundle bands directory escaped bundle root",
            ));
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "refusing non-regular band file",
            ));
        }
        let band_canon = fs::canonicalize(path)?;
        if !band_canon.starts_with(&self.bands_dir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "sparsebundle band file escaped bands directory",
            ));
        }
        let dev = Arc::new(FileBlockDevice::open(&band_canon)?);
        if self.entries.len() >= SPARSEBUNDLE_MAX_HANDLES {
            self.entries.remove(0);
        }
        self.entries.push((band_idx, dev.clone()));
        Ok(dev)
    }
}

/// Read-only decrypted [`BlockDevice`] over an encrypted Apple `.sparsebundle` directory.
pub struct EncryptedSparsebundleDevice {
    info: EncryptedSparsebundleInfo,
    keys: EncrcdsaKeys,
    bands: HashMap<u64, PathBuf>,
    handles: Mutex<BandHandleCache>,
}

impl std::fmt::Debug for EncryptedSparsebundleDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedSparsebundleDevice")
            .field("size", &self.info.size)
            .field("band_size", &self.info.band_size)
            .field("block_size", &self.info.token.block_size)
            .field("bands_present", &self.bands.len())
            .field("aes_bits", &self.keys.key_bits())
            .finish_non_exhaustive()
    }
}

impl EncryptedSparsebundleDevice {
    /// Opens and unlocks an encrypted `.sparsebundle` at `path` with `passphrase`.
    pub fn open(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self> {
        let root = sparsebundle_root(path.as_ref()).ok_or(CryptoError::NotEncrypted)?;
        let root_canon = fs::canonicalize(&root)?;
        let bands_path = root_canon.join("bands");
        real_dir(&bands_path)?;
        let bands_dir = fs::canonicalize(&bands_path)?;
        if !bands_dir.starts_with(&root_canon) {
            return Err(CryptoError::Unsupported(format!(
                "sparsebundle bands directory escapes root: {}",
                bands_path.display()
            )));
        }
        let token_raw = read_regular_file(&root_canon.join("token"), MAX_BUNDLE_META)?;
        let token = EncrcdsaHeader::parse(&token_raw)?;
        let (size, band_size, from_backup_plist) = load_sparsebundle_plist(&root_canon)?;
        let keys = token.unwrap_keys(passphrase)?;

        let mut bands = HashMap::new();
        for entry in fs::read_dir(&bands_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            if let Ok(idx) = u64::from_str_radix(s, 16) {
                bands.insert(idx, entry.path());
            }
        }

        Ok(Self {
            info: EncryptedSparsebundleInfo {
                size,
                band_size,
                token,
                from_backup_plist,
            },
            keys,
            bands,
            handles: Mutex::new(BandHandleCache::new(root_canon, bands_dir)),
        })
    }

    /// Returns the parsed sparsebundle metadata.
    pub fn info(&self) -> &EncryptedSparsebundleInfo {
        &self.info
    }

    /// Reads raw ciphertext bytes for `[byte_off, byte_off + out.len())` across bands,
    /// zero-filling any absent tail. Returns the contiguous present prefix length
    /// starting at `out[0]` (`0` for a pure sparse hole).
    fn read_raw_from_bands(&self, byte_off: u64, out: &mut [u8]) -> bib_io::Result<usize> {
        out.fill(0);
        let band_size = self.info.band_size;
        let mut present_prefix = 0usize;
        let mut cursor = 0usize;
        while cursor < out.len() {
            let pos = byte_off + cursor as u64;
            let band_idx = pos / band_size;
            let in_band = pos % band_size;
            let take = ((band_size - in_band) as usize).min(out.len() - cursor);
            let mut got = 0usize;
            if let Some(band_path) = self.bands.get(&band_idx) {
                let dev = {
                    let mut guard = self
                        .handles
                        .lock()
                        .map_err(|_| std::io::Error::other("band handle cache poisoned"))?;
                    guard.get_or_open(band_idx, band_path)?
                };
                if in_band < dev.len() {
                    let avail = (dev.len() - in_band).min(take as u64) as usize;
                    if let Some(dst) = out.get_mut(cursor..cursor + avail) {
                        dev.read_exact_at(in_band, dst)?;
                        got = avail;
                    }
                }
            }
            if present_prefix == cursor {
                present_prefix += got;
            }
            if got < take {
                break;
            }
            cursor += take;
        }
        Ok(present_prefix)
    }
}

impl BlockDevice for EncryptedSparsebundleDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let len = self.info.size;
        let bs = u64::from(self.info.token.block_size);
        if offset >= len || buf.is_empty() || bs == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(len - offset);
        let mut done = 0u64;
        let mut chunk_buf = Zeroizing::new(vec![0u8; bs as usize]);
        while done < want {
            let pos = offset + done;
            let chunk_idx = pos / bs;
            let chunk_start = chunk_idx * bs;
            // Apple encrypted `.sparsebundle` encrypts each band file independently,
            // resetting the HMAC-SHA1 IV chunk index to 0 at the start of every band.
            let in_band_chunk = (chunk_start % self.info.band_size) / bs;
            let chunk_u32 = u32::try_from(in_band_chunk).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sparsebundle chunk index exceeds u32",
                )
            })?;
            let in_chunk = (pos % bs) as usize;
            let present = self.read_raw_from_bands(chunk_start, &mut chunk_buf)?;
            let ct_len = present - (present % 16);
            if ct_len > 0 {
                if let Some(slice) = chunk_buf.get_mut(..ct_len) {
                    self.keys.decrypt_chunk(chunk_u32, slice);
                }
            }
            if let Some(tail) = chunk_buf.get_mut(ct_len..) {
                tail.fill(0);
            }
            let take = ((bs as usize).saturating_sub(in_chunk)).min((want - done) as usize);
            let (Some(dst), Some(src)) = (
                buf.get_mut(done as usize..done as usize + take),
                chunk_buf.get(in_chunk..in_chunk + take),
            ) else {
                break;
            };
            dst.copy_from_slice(src);
            done += take as u64;
        }
        Ok(done as usize)
    }

    fn len(&self) -> u64 {
        self.info.size
    }

    fn block_size(&self) -> u32 {
        self.info.token.block_size
    }
}

// ============================================================================
// Encrypted QCOW2 (LUKS v1/v2 embedded via header extension 0x0537be77)
// ============================================================================

/// QCOW2 magic (`QFI\xFB`).
pub const QCOW2_MAGIC: &[u8; 4] = b"QFI\xFB";
/// QCOW2 `crypt_method` value for embedded LUKS encryption (`QCOW_CRYPT_LUKS`).
pub const QCOW2_CRYPT_LUKS: u32 = 2;
/// QCOW2 header extension magic for the Full Disk Encryption (LUKS) crypto header.
pub const QCOW2_EXT_CRYPTO_HEADER: u32 = 0x0537_BE77;

const QCOW2_L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW2_L2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW2_L2_COMPRESSED: u64 = 1 << 62;
const QCOW2_L2_ZERO: u64 = 1;
const QCOW2_MAX_TABLE_BYTES: u64 = 64 << 20;
const QCOW2_L2_CACHE_MAX: usize = 32;

/// Metadata extracted from an encrypted QCOW2-LUKS image without unlocking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedQcow2Info {
    /// QCOW2 format version (`2` or `3`).
    pub version: u32,
    /// Virtual disk size in bytes.
    pub virtual_size: u64,
    /// Cluster size in bytes.
    pub cluster_size: u64,
    /// Byte offset of the embedded LUKS header inside the QCOW2 image.
    pub crypto_header_offset: u64,
    /// Byte length of the embedded LUKS header + keyslot area.
    pub crypto_header_length: u64,
    /// Parsed embedded LUKS header.
    pub luks_header: LuksHeader,
}

struct ParsedQcow2 {
    version: u32,
    size: u64,
    cluster_bits: u32,
    l1_size: u64,
    l1_offset: u64,
    crypto_header_offset: u64,
    crypto_header_length: u64,
}

fn parse_qcow2_luks_header(dev: &dyn BlockDevice) -> Result<ParsedQcow2> {
    if dev.len() < 72 {
        return Err(CryptoError::NotEncrypted);
    }
    let head_len = dev.len().min(112) as usize;
    let h = read_vec(dev, 0, head_len)?;
    if h.get(..4) != Some(QCOW2_MAGIC) {
        return Err(CryptoError::NotEncrypted);
    }
    let bad = |m: &str| CryptoError::Corrupt(format!("QCOW2: {m}"));
    let version = be32(&h, 4).ok_or_else(|| bad("version"))?;
    if version != 2 && version != 3 {
        return Err(CryptoError::Unsupported(format!("QCOW version {version}")));
    }
    let crypt_method = be32(&h, 32).ok_or_else(|| bad("crypt_method"))?;
    if crypt_method != QCOW2_CRYPT_LUKS {
        return Err(if crypt_method == 0 {
            CryptoError::NotEncrypted
        } else {
            CryptoError::Unsupported(format!(
                "QCOW2 crypt_method {crypt_method} (only LUKS method 2 is supported)"
            ))
        });
    }
    if be64(&h, 8).unwrap_or(0) != 0 {
        return Err(CryptoError::Unsupported(
            "encrypted QCOW2 with backing file".into(),
        ));
    }
    let cluster_bits = be32(&h, 20).ok_or_else(|| bad("cluster_bits"))?;
    if !(9..=21).contains(&cluster_bits) {
        return Err(bad("invalid cluster_bits"));
    }
    let size = be64(&h, 24).ok_or_else(|| bad("size"))?;
    let l1_size = u64::from(be32(&h, 36).ok_or_else(|| bad("l1_size"))?);
    let l1_offset = be64(&h, 40).ok_or_else(|| bad("l1_offset"))?;

    let mut ext_off = 72u64;
    if version == 3 {
        if h.len() < 104 {
            return Err(bad("truncated v3 header"));
        }
        let incompatible = be64(&h, 72).ok_or_else(|| bad("incompatible_features"))?;
        if incompatible & (1 << 2) != 0 {
            return Err(CryptoError::Unsupported("QCOW2 external data file".into()));
        }
        if incompatible & (1 << 4) != 0 {
            return Err(CryptoError::Unsupported("QCOW2 extended L2 entries".into()));
        }
        let hdr_len = u64::from(be32(&h, 100).ok_or_else(|| bad("header_length"))?);
        if hdr_len < 104 {
            return Err(bad("v3 header_length < 104"));
        }
        ext_off = hdr_len;
    }

    // Walk QCOW2 header extensions to find `0x0537be77` (crypto header extension).
    let cluster_size = 1u64 << cluster_bits;
    let ext_limit = cluster_size.min(dev.len());
    let mut crypto_ext: Option<(u64, u64)> = None;
    let mut steps = 0usize;
    while ext_off.saturating_add(8) <= ext_limit && steps < 64 {
        steps += 1;
        let eh = read_vec(dev, ext_off, 8)?;
        let magic = be32(&eh, 0).ok_or_else(|| bad("ext magic"))?;
        let ext_len = u64::from(be32(&eh, 4).ok_or_else(|| bad("ext length"))?);
        if magic == 0 {
            break;
        }
        let data_off = ext_off + 8;
        let data_end = data_off
            .checked_add(ext_len)
            .ok_or_else(|| bad("ext overflow"))?;
        if data_end > dev.len() {
            return Err(bad("truncated header extension"));
        }
        if magic == QCOW2_EXT_CRYPTO_HEADER {
            if ext_len < 16 {
                return Err(bad("crypto header extension shorter than 16 bytes"));
            }
            let body = read_vec(dev, data_off, 16)?;
            let c_off = be64(&body, 0).ok_or_else(|| bad("crypto offset"))?;
            let c_len = be64(&body, 8).ok_or_else(|| bad("crypto length"))?;
            if c_len == 0 || c_off.saturating_add(c_len) > dev.len() {
                return Err(bad("crypto header extension out of bounds"));
            }
            crypto_ext = Some((c_off, c_len));
            break;
        }
        // Header extensions are padded to 8-byte boundaries.
        let padded = (ext_len.saturating_add(7)) & !7;
        ext_off = data_off
            .checked_add(padded)
            .ok_or_else(|| bad("ext offset overflow"))?;
    }

    let (crypto_header_offset, crypto_header_length) =
        crypto_ext.ok_or_else(|| bad("missing QCOW2 LUKS crypto header extension (0x0537be77)"))?;

    Ok(ParsedQcow2 {
        version,
        size,
        cluster_bits,
        l1_size,
        l1_offset,
        crypto_header_offset,
        crypto_header_length,
    })
}

/// Probes `dev` for an encrypted QCOW2 (`crypt_method == 2` / LUKS) container.
pub fn probe_encrypted_qcow2(dev: &dyn BlockDevice) -> Option<EncryptedQcow2Info> {
    let parsed = parse_qcow2_luks_header(dev).ok()?;
    let slice_buf = read_vec(
        dev,
        parsed.crypto_header_offset,
        usize::try_from(parsed.crypto_header_length.min(4 << 20)).ok()?,
    )
    .ok()?;
    let mem_slice = bib_io::MemoryBlockDevice::new(slice_buf);
    let luks_header = luks::read_header(&mem_slice).ok()?;
    Some(EncryptedQcow2Info {
        version: parsed.version,
        virtual_size: parsed.size,
        cluster_size: 1u64 << parsed.cluster_bits,
        crypto_header_offset: parsed.crypto_header_offset,
        crypto_header_length: parsed.crypto_header_length,
        luks_header,
    })
}

/// Read-only decrypted [`BlockDevice`] over an encrypted QCOW2 (`QCOW_CRYPT_LUKS`) image.
pub struct EncryptedQcow2Device {
    inner: Arc<dyn BlockDevice>,
    info: EncryptedQcow2Info,
    cluster_bits: u32,
    l1: Vec<u64>,
    l2_cache: Mutex<Vec<(u64, Arc<Vec<u64>>)>>,
    luks: LuksDevice,
}

impl std::fmt::Debug for EncryptedQcow2Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedQcow2Device")
            .field("version", &self.info.version)
            .field("virtual_size", &self.info.virtual_size)
            .field("cluster_size", &self.info.cluster_size)
            .field("cipher", &self.luks.cipher_spec())
            .finish_non_exhaustive()
    }
}

impl EncryptedQcow2Device {
    /// Unlocks an encrypted QCOW2-LUKS image on `inner` with `passphrase`.
    pub fn unlock(inner: Arc<dyn BlockDevice>, passphrase: &[u8]) -> Result<Self> {
        let parsed = parse_qcow2_luks_header(&*inner)?;
        let l1_bytes = parsed
            .l1_size
            .checked_mul(8)
            .ok_or_else(|| CryptoError::Corrupt("QCOW2 L1 size overflow".into()))?;
        if l1_bytes > QCOW2_MAX_TABLE_BYTES {
            return Err(CryptoError::Corrupt("QCOW2 L1 table exceeds limit".into()));
        }
        let l1_raw = read_vec(&*inner, parsed.l1_offset, l1_bytes as usize)?;
        let l1: Vec<u64> = l1_raw
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_be_bytes(*c))
            .collect();

        let luks_slice = SliceBlockDevice::new(
            inner.clone(),
            parsed.crypto_header_offset,
            parsed.crypto_header_length,
        );
        let luks = luks::unlock(Arc::new(luks_slice), passphrase)?;
        let cluster_size = 1u64 << parsed.cluster_bits;
        let ss = luks.crypto_sector_size();
        if ss == 0 || cluster_size < ss || !cluster_size.is_multiple_of(ss) {
            return Err(CryptoError::Corrupt(format!(
                "QCOW2 cluster size ({cluster_size}) is incompatible with LUKS sector size ({ss})"
            )));
        }
        let info = EncryptedQcow2Info {
            version: parsed.version,
            virtual_size: parsed.size,
            cluster_size,
            crypto_header_offset: parsed.crypto_header_offset,
            crypto_header_length: parsed.crypto_header_length,
            luks_header: luks.header().clone(),
        };

        Ok(Self {
            inner,
            info,
            cluster_bits: parsed.cluster_bits,
            l1,
            l2_cache: Mutex::new(Vec::new()),
            luks,
        })
    }

    /// Returns parsed QCOW2-LUKS metadata.
    pub fn info(&self) -> &EncryptedQcow2Info {
        &self.info
    }

    fn cluster_size(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    fn l2_entry(&self, cluster_idx: u64) -> bib_io::Result<u64> {
        let per_l2 = self.cluster_size() / 8;
        let l1_idx = usize::try_from(cluster_idx / per_l2).ok();
        let l1e = l1_idx.and_then(|i| self.l1.get(i)).copied().unwrap_or(0);
        let l2_off = l1e & QCOW2_L1_OFFSET_MASK;
        if l2_off == 0 {
            return Ok(0);
        }
        {
            let guard = self
                .l2_cache
                .lock()
                .map_err(|_| std::io::Error::other("QCOW2 L2 cache poisoned"))?;
            if let Some((_, table)) = guard.iter().find(|(o, _)| *o == l2_off) {
                return Ok(table
                    .get((cluster_idx % per_l2) as usize)
                    .copied()
                    .unwrap_or(0));
            }
        }
        let raw = read_vec(&*self.inner, l2_off, self.cluster_size() as usize)?;
        let table: Arc<Vec<u64>> = Arc::new(
            raw.as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_be_bytes(*c))
                .collect(),
        );
        let val = table
            .get((cluster_idx % per_l2) as usize)
            .copied()
            .unwrap_or(0);
        let mut guard = self
            .l2_cache
            .lock()
            .map_err(|_| std::io::Error::other("QCOW2 L2 cache poisoned"))?;
        if guard.len() >= QCOW2_L2_CACHE_MAX {
            guard.remove(0);
        }
        guard.push((l2_off, table));
        Ok(val)
    }
}

impl BlockDevice for EncryptedQcow2Device {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let len = self.info.virtual_size;
        if offset >= len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(len - offset);
        let cluster_size = self.cluster_size();
        let ss = self.luks.crypto_sector_size();
        let mut done = 0u64;
        let mut sec_buf = Zeroizing::new(vec![0u8; ss as usize]);

        while done < want {
            let guest_pos = offset + done;
            let cluster_idx = guest_pos / cluster_size;
            let in_cluster = guest_pos % cluster_size;
            let cluster_rem = cluster_size - in_cluster;
            let span = cluster_rem.min(want - done);

            let l2e = self.l2_entry(cluster_idx)?;
            if l2e & QCOW2_L2_COMPRESSED != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "compressed clusters inside encrypted QCOW2 are unsupported",
                ));
            }
            let host_cluster = l2e & QCOW2_L2_OFFSET_MASK;
            let is_zero =
                host_cluster == 0 || (self.info.version == 3 && (l2e & QCOW2_L2_ZERO) != 0);
            if is_zero {
                if let Some(dst) = buf.get_mut(done as usize..(done + span) as usize) {
                    dst.fill(0);
                }
                done += span;
                continue;
            }

            // Decrypt sector-by-sector inside this host cluster using QEMU's host-offset
            // sector IV convention: `iv_sector = host_byte_offset / 512`.
            let mut sub = 0u64;
            while sub < span {
                let c_off = in_cluster + sub;
                let sec_off_in_cluster = (c_off / ss) * ss;
                let in_sec = (c_off - sec_off_in_cluster) as usize;
                let host_sec_off =
                    host_cluster
                        .checked_add(sec_off_in_cluster)
                        .ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "QCOW2 host cluster offset overflow",
                            )
                        })?;
                self.inner.read_exact_at(host_sec_off, &mut sec_buf)?;
                // QEMU QCOW2-LUKS derives the per-sector IV from the physical host byte
                // offset divided by 512 (`host_offset >> BDRV_SECTOR_BITS`).
                let iv_sector = host_sec_off / 512;
                self.luks.decrypt_sector(&mut sec_buf, iv_sector);

                let take = ((ss as usize).saturating_sub(in_sec)).min((span - sub) as usize);
                if let (Some(dst), Some(src)) = (
                    buf.get_mut((done + sub) as usize..(done + sub) as usize + take),
                    sec_buf.get(in_sec..in_sec + take),
                ) {
                    dst.copy_from_slice(src);
                }
                sub += take as u64;
            }
            done += span;
        }
        Ok(done as usize)
    }

    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn block_size(&self) -> u32 {
        self.luks.crypto_sector_size() as u32
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::primitives::{af_split, cbc_encrypt};
    use crate::sector::SectorCipher;
    use bib_io::MemoryBlockDevice;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// Builds an `encrcdsa` v2 header bytes (4096 bytes) for either 3DES or AES keyblob
    /// wrapping and AES-128 or AES-256 chunk encryption.
    fn build_encrcdsa_header(
        passphrase: &[u8],
        block_size: u32,
        data_size: u64,
        data_offset: u64,
        aes_key: &[u8],
        hmac_key: &[u8; 20],
        wrap_with_3des: bool,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 4096];
        h[..8].copy_from_slice(ENCRCDSA_MAGIC);
        h[8..12].copy_from_slice(&2u32.to_be_bytes());
        h[12..16].copy_from_slice(&16u32.to_be_bytes());
        h[36..52].copy_from_slice(&noise(16, 0xD111));
        h[52..56].copy_from_slice(&block_size.to_be_bytes());
        h[56..64].copy_from_slice(&data_size.to_be_bytes());
        h[64..72].copy_from_slice(&data_offset.to_be_bytes());

        let salt = noise(20, 0x5A17);
        let iters = 128u32;
        h[680..684].copy_from_slice(&ENCRCDSA_KDF_PBKDF2_SHA1.to_be_bytes());
        h[688..692].copy_from_slice(&iters.to_be_bytes());
        h[692..696].copy_from_slice(&(salt.len() as u32).to_be_bytes());
        h[696..696 + salt.len()].copy_from_slice(&salt);

        let mut raw_blob = Vec::new();
        raw_blob.extend_from_slice(aes_key);
        raw_blob.extend_from_slice(hmac_key);

        if wrap_with_3des {
            let iv: [u8; 8] = noise(8, 0x3D35).try_into().unwrap();
            let dk = pbkdf2(HashAlg::Sha1, passphrase, &salt, iters, 24).unwrap();
            let pad_len = 8 - (raw_blob.len() % 8);
            raw_blob.resize(raw_blob.len() + pad_len, pad_len as u8);
            let tdes = TripleDes::new(&dk).unwrap();
            tdes.cbc_encrypt(iv, &mut raw_blob);

            h[728..732].copy_from_slice(&8u32.to_be_bytes());
            h[732..740].copy_from_slice(&iv);
            h[764..768].copy_from_slice(&192u32.to_be_bytes());
            h[768..772].copy_from_slice(&ENCRCDSA_ALG_3DES.to_be_bytes());
        } else {
            let iv: [u8; 16] = noise(16, 0xAE50).try_into().unwrap();
            let dk = pbkdf2(HashAlg::Sha1, passphrase, &salt, iters, 16).unwrap();
            let pad_len = 16 - (raw_blob.len() % 16);
            raw_blob.resize(raw_blob.len() + pad_len, pad_len as u8);
            let aes = Aes::new(&dk).unwrap();
            cbc_encrypt(&aes, iv, &mut raw_blob);

            h[728..732].copy_from_slice(&16u32.to_be_bytes());
            h[732..748].copy_from_slice(&iv);
            h[764..768].copy_from_slice(&128u32.to_be_bytes());
            h[768..772].copy_from_slice(&ENCRCDSA_ALG_AES.to_be_bytes());
        }
        h[772..776].copy_from_slice(&ENCRCDSA_PADDING_PKCS7.to_be_bytes());
        h[776..780].copy_from_slice(&ENCRCDSA_MODE_CBC.to_be_bytes());
        h[780..784].copy_from_slice(&(raw_blob.len() as u32).to_be_bytes());
        h[784..784 + raw_blob.len()].copy_from_slice(&raw_blob);
        h
    }

    fn encrypt_encrcdsa_chunks(
        plain: &[u8],
        block_size: usize,
        aes_key: &[u8],
        hmac_key: &[u8; 20],
    ) -> Vec<u8> {
        let aes = Aes::new(aes_key).unwrap();
        let mut out = Vec::new();
        for (i, chunk) in plain.chunks(block_size).enumerate() {
            let mut ct = chunk.to_vec();
            let padded_len = ct.len().div_ceil(16) * 16;
            ct.resize(padded_len, 0);
            let mac = hmac_sha1(hmac_key, &(i as u32).to_be_bytes());
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&mac[..16]);
            cbc_encrypt(&aes, iv, &mut ct);
            out.extend_from_slice(&ct);
        }
        out
    }

    #[test]
    fn encrypted_dmg_v2_3des_aes128_and_aes256_roundtrip() {
        // Non-block-aligned payload size to also exercise partial final chunk handling.
        let plain = noise(4096 * 5 + 777, 0xD00D);
        let hmac_key: [u8; 20] = noise(20, 0xAAAA).try_into().unwrap();

        for (aes_len, wrap_3des) in [(16usize, true), (32usize, true), (16usize, false)] {
            let aes_key = noise(aes_len, 0xBEEF + aes_len as u64);
            let mut dmg = build_encrcdsa_header(
                b"apple-dmg-pass",
                4096,
                plain.len() as u64,
                4096,
                &aes_key,
                &hmac_key,
                wrap_3des,
            );
            dmg.extend_from_slice(&encrypt_encrcdsa_chunks(&plain, 4096, &aes_key, &hmac_key));

            let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(dmg));
            let hdr = probe_encrypted_dmg(&*dev).unwrap();
            assert_eq!(hdr.version, 2);
            assert_eq!(hdr.block_size, 4096);
            assert_eq!(hdr.data_size, plain.len() as u64);

            assert!(matches!(
                EncryptedDmgDevice::unlock(dev.clone(), b"wrong-pass"),
                Err(CryptoError::WrongCredentials)
            ));

            let open = EncryptedDmgDevice::unlock(dev, b"apple-dmg-pass").unwrap();
            assert_eq!(open.key_bits(), (aes_len * 8) as u32);
            assert_eq!(open.len(), plain.len() as u64);
            let mut got = vec![0u8; plain.len()];
            open.read_exact_at(0, &mut got).unwrap();
            assert_eq!(got, plain);

            // Straddling unaligned read across chunk boundaries.
            let mut sub = [0u8; 2500];
            open.read_exact_at(3500, &mut sub).unwrap();
            assert_eq!(&sub[..], &plain[3500..6000]);
        }
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn encrypted_sparsebundle_roundtrip_with_sparse_hole_and_backup_plist() {
        let dir = std::env::temp_dir().join(format!(
            "bib_crypto_sparsebundle_{}_{}",
            std::process::id(),
            0x71A2u32
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bands")).unwrap();
        let _guard = TempDirGuard(dir.clone());

        let band_size = 16 * 1024usize; // 4 chunks of 4096 bytes per band
        let total_size = band_size * 4; // 4 bands: bands 0, 2 present; band 1 hole; band 3 truncated
        let aes_key = noise(32, 0x5B01);
        let hmac_key: [u8; 20] = noise(20, 0x5B02).try_into().unwrap();

        let mut expected = vec![0u8; total_size];
        // Band 0: full 16 KiB data.
        let b0 = noise(band_size, 0x1000);
        expected[0..band_size].copy_from_slice(&b0);
        // Band 1: missing (sparse hole -> zeros).
        // Band 2: full 16 KiB data.
        let b2 = noise(band_size, 0x2000);
        expected[2 * band_size..3 * band_size].copy_from_slice(&b2);
        // Band 3: truncated to first 4 KiB chunk.
        let b3_first_chunk = noise(4096, 0x3000);
        expected[3 * band_size..3 * band_size + 4096].copy_from_slice(&b3_first_chunk);

        // Encrypt each allocated band with per-band chunk indices starting at 0,
        // matching Apple `hdiutil`'s independent per-band encryption.
        let enc_band = |data: &[u8]| -> Vec<u8> {
            let aes = Aes::new(&aes_key).unwrap();
            let mut out = Vec::new();
            for (i, ch) in data.chunks(4096).enumerate() {
                let mut ct = ch.to_vec();
                let mac = hmac_sha1(&hmac_key, &(i as u32).to_be_bytes());
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&mac[..16]);
                cbc_encrypt(&aes, iv, &mut ct);
                out.extend_from_slice(&ct);
            }
            out
        };

        fs::write(dir.join("bands/0"), enc_band(&b0)).unwrap();
        // Skip bands/1 (sparse hole).
        fs::write(dir.join("bands/2"), enc_band(&b2)).unwrap();
        fs::write(dir.join("bands/3"), enc_band(&b3_first_chunk)).unwrap();

        let token = build_encrcdsa_header(
            b"timemachine-pw",
            4096,
            total_size as u64,
            0,
            &aes_key,
            &hmac_key,
            true,
        );
        fs::write(dir.join("token"), &token).unwrap();

        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>band-size</key>
    <integer>{band_size}</integer>
    <key>size</key>
    <integer>{total_size}</integer>
</dict>
</plist>"#
        );
        // Write only Info.bckup to also exercise Info.bckup fallback!
        fs::write(dir.join("Info.bckup"), plist.as_bytes()).unwrap();

        let info = probe_encrypted_sparsebundle(&dir).unwrap();
        assert_eq!(info.size, total_size as u64);
        assert_eq!(info.band_size, band_size as u64);
        assert!(info.from_backup_plist);

        assert!(matches!(
            EncryptedSparsebundleDevice::open(&dir, b"bad"),
            Err(CryptoError::WrongCredentials)
        ));

        let dev = EncryptedSparsebundleDevice::open(&dir, b"timemachine-pw").unwrap();
        assert_eq!(dev.len(), total_size as u64);
        let mut got = vec![0u8; total_size];
        dev.read_exact_at(0, &mut got).unwrap();
        assert_eq!(got, expected);

        // Straddling read across band 0 -> hole band 1 -> band 2.
        let mut cross = vec![0u8; band_size + 2000];
        dev.read_exact_at((band_size - 1000) as u64, &mut cross)
            .unwrap();
        assert_eq!(
            &cross[..],
            &expected[band_size - 1000..2 * band_size + 1000]
        );
    }

    #[test]
    fn encrypted_qcow2_luks1_roundtrip_with_host_offset_ivs_and_holes() {
        let cluster_bits = 16u32; // 64 KiB clusters
        let cluster_size = 1usize << cluster_bits;
        let virtual_size = (cluster_size * 4) as u64; // 4 guest clusters: 0 alloc, 1 hole, 2 zero-flag, 3 alloc

        // Layout inside QCOW2 file:
        // Cluster 0 (0x00000): QCOW2 v3 header + 0x0537be77 crypto header extension
        // Cluster 1 (0x10000): L1 table
        // Cluster 2 (0x20000): L2 table
        // Clusters 3..7 (0x30000..0x70000): Embedded LUKS1 header + keyslot area (256 KiB)
        // Cluster 7 (0x70000): Host data for guest cluster 3 (deliberately out of order!)
        // Cluster 8 (0x80000): Host data for guest cluster 0
        let l1_off = cluster_size as u64;
        let l2_off = (cluster_size * 2) as u64;
        let luks_off = (cluster_size * 3) as u64;
        let luks_len = (cluster_size * 4) as u64;
        let host_c3 = (cluster_size * 7) as u64;
        let host_c0 = (cluster_size * 8) as u64;
        let file_len = cluster_size * 9;

        let mut img = vec![0u8; file_len];

        // Build QCOW2 v3 header.
        img[..4].copy_from_slice(QCOW2_MAGIC);
        img[4..8].copy_from_slice(&3u32.to_be_bytes());
        img[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
        img[24..32].copy_from_slice(&virtual_size.to_be_bytes());
        img[32..36].copy_from_slice(&QCOW2_CRYPT_LUKS.to_be_bytes());
        img[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
        img[40..48].copy_from_slice(&l1_off.to_be_bytes());
        img[100..104].copy_from_slice(&104u32.to_be_bytes()); // v3 header_length

        // Extension 0x0537be77 at offset 104.
        img[104..108].copy_from_slice(&QCOW2_EXT_CRYPTO_HEADER.to_be_bytes());
        img[108..112].copy_from_slice(&16u32.to_be_bytes());
        img[112..120].copy_from_slice(&luks_off.to_be_bytes());
        img[120..128].copy_from_slice(&luks_len.to_be_bytes());
        // End-of-extensions marker (magic 0, len 0) is already zeros at 128..136.

        // L1[0] -> L2 table.
        img[l1_off as usize..l1_off as usize + 8].copy_from_slice(&l2_off.to_be_bytes());
        // L2[0] -> host_c0, L2[1] -> 0 (unallocated), L2[2] -> QCOW2_L2_ZERO, L2[3] -> host_c3.
        let l2 = &mut img[l2_off as usize..l2_off as usize + 32];
        l2[0..8].copy_from_slice(&host_c0.to_be_bytes());
        l2[8..16].copy_from_slice(&0u64.to_be_bytes());
        l2[16..24].copy_from_slice(&QCOW2_L2_ZERO.to_be_bytes());
        l2[24..32].copy_from_slice(&host_c3.to_be_bytes());

        // Build embedded LUKS1 header at `luks_off` (aes-xts-plain64, 64-byte master key).
        let mk = noise(64, 0x9C01);
        let stripes = 2000usize;
        let pass = b"qcow2-luks-pass";
        let luks_h = &mut img[luks_off as usize..luks_off as usize + luks_len as usize];
        luks_h[..6].copy_from_slice(crate::luks::LUKS_MAGIC);
        luks_h[6..8].copy_from_slice(&1u16.to_be_bytes());
        luks_h[8..11].copy_from_slice(b"aes");
        luks_h[40..51].copy_from_slice(b"xts-plain64");
        luks_h[72..78].copy_from_slice(b"sha256");
        let payload_sectors = (luks_len / 512) as u32;
        luks_h[104..108].copy_from_slice(&payload_sectors.to_be_bytes());
        luks_h[108..112].copy_from_slice(&64u32.to_be_bytes());
        let mk_salt = noise(32, 0x9C02);
        luks_h[132..164].copy_from_slice(&mk_salt);
        luks_h[164..168].copy_from_slice(&64u32.to_be_bytes());
        let mk_digest = pbkdf2(HashAlg::Sha256, &mk, &mk_salt, 64, 20).unwrap();
        luks_h[112..132].copy_from_slice(&mk_digest);
        luks_h[168..204].copy_from_slice(b"11111111-2222-3333-4444-555555555555");

        let slot_salt = noise(32, 0x9C03);
        let o = 208;
        luks_h[o..o + 4].copy_from_slice(&crate::luks::LUKS1_KEY_ENABLED.to_be_bytes());
        luks_h[o + 4..o + 8].copy_from_slice(&128u32.to_be_bytes());
        luks_h[o + 8..o + 40].copy_from_slice(&slot_salt);
        luks_h[o + 40..o + 44].copy_from_slice(&8u32.to_be_bytes()); // offset = 4096 bytes
        luks_h[o + 44..o + 48].copy_from_slice(&(stripes as u32).to_be_bytes());

        let dk = pbkdf2(HashAlg::Sha256, pass, &slot_salt, 128, 64).unwrap();
        let mut af = af_split(&mk, stripes, HashAlg::Sha256, 55);
        af.resize(af.len().div_ceil(512) * 512, 0);
        let slot_cipher = SectorCipher::new("aes", "xts-plain64", &dk).unwrap();
        for (i, s) in af.chunks_mut(512).enumerate() {
            slot_cipher.encrypt(s, i as u64);
        }
        luks_h[4096..4096 + af.len()].copy_from_slice(&af);

        // Encrypt guest cluster 0 at `host_c0` and guest cluster 3 at `host_c3` using
        // HOST-OFFSET sector IVs (`host_byte_offset / 512`)!
        let mut expected = vec![0u8; virtual_size as usize];
        let c0_plain = noise(cluster_size, 0xC000);
        let c3_plain = noise(cluster_size, 0xC003);
        expected[0..cluster_size].copy_from_slice(&c0_plain);
        expected[3 * cluster_size..4 * cluster_size].copy_from_slice(&c3_plain);

        let payload_cipher = SectorCipher::new("aes", "xts-plain64", &mk).unwrap();
        let mut c0_enc = c0_plain;
        for (i, sec) in c0_enc.chunks_mut(512).enumerate() {
            payload_cipher.encrypt(sec, (host_c0 / 512) + i as u64);
        }
        img[host_c0 as usize..host_c0 as usize + cluster_size].copy_from_slice(&c0_enc);

        let mut c3_enc = c3_plain;
        for (i, sec) in c3_enc.chunks_mut(512).enumerate() {
            payload_cipher.encrypt(sec, (host_c3 / 512) + i as u64);
        }
        img[host_c3 as usize..host_c3 as usize + cluster_size].copy_from_slice(&c3_enc);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let info = probe_encrypted_qcow2(&*dev).unwrap();
        assert_eq!(info.version, 3);
        assert_eq!(info.virtual_size, virtual_size);
        assert_eq!(info.crypto_header_offset, luks_off);
        assert_eq!(info.luks_header.version, 1);

        assert!(matches!(
            EncryptedQcow2Device::unlock(dev.clone(), b"wrong"),
            Err(CryptoError::WrongCredentials)
        ));

        let open = EncryptedQcow2Device::unlock(dev, pass).unwrap();
        assert_eq!(open.len(), virtual_size);
        let mut got = vec![0u8; virtual_size as usize];
        open.read_exact_at(0, &mut got).unwrap();
        assert_eq!(got, expected);

        // Unaligned read straddling allocated cluster 0 -> hole cluster 1 -> zero cluster 2 -> cluster 3.
        let mut cross = vec![0u8; cluster_size * 2 + 1234];
        open.read_exact_at((cluster_size - 600) as u64, &mut cross)
            .unwrap();
        assert_eq!(
            &cross[..],
            &expected[cluster_size - 600..cluster_size * 3 + 634]
        );
    }

    #[test]
    fn encrypted_dmg_v2_apple_vendor_aes_alg_id_roundtrip() {
        let plain = noise(4096 * 2 + 123, 0xA991);
        let hmac_key: [u8; 20] = noise(20, 0xBBBB).try_into().unwrap();
        let aes_key = noise(32, 0xCCCC);
        let pass = b"apple-cdsa-pass";
        let mut hdr = build_encrcdsa_header(
            pass,
            4096,
            plain.len() as u64,
            4096,
            &aes_key,
            &hmac_key,
            false,
        );
        // Patch blob_enc_algorithm to Apple CDSA's `0x80000001` (`CSSM_ALGID_AES`).
        hdr[768..772].copy_from_slice(&ENCRCDSA_ALG_APPLE_AES.to_be_bytes());
        let ct = encrypt_encrcdsa_chunks(&plain, 4096, &aes_key, &hmac_key);
        let mut img = hdr;
        img.extend_from_slice(&ct);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        assert!(matches!(
            EncryptedDmgDevice::unlock(dev.clone(), b"wrong-pass"),
            Err(CryptoError::WrongCredentials)
        ));
        let open = EncryptedDmgDevice::unlock(dev, pass).unwrap();
        let mut got = vec![0u8; plain.len()];
        open.read_exact_at(0, &mut got).unwrap();
        assert_eq!(got, plain);
    }

    #[test]
    fn encrypted_dmg_v2_real_macos15_ckie_keyblob_unwrap() {
        // Real macOS 15 `hdiutil` AES-256 sparsebundle token `pwheader` (`0x80000001`,
        // AES-192-CBC, 8-byte zero-padded IV, 57-byte plaintext = 32B AES-256 key ||
        // 20B HMAC-SHA1 key || "CKIE\0" + 7 bytes of 0x07 PKCS#7 padding).
        let hdr = EncrcdsaHeader {
            version: 2,
            uuid: "2477adfc-53c9-496b-93cd-679236503b76".to_string(),
            block_size: 4096,
            data_offset: 0,
            data_size: 4096,
            kdf_algorithm: 103,
            kdf_iteration_count: 263_157,
            kdf_salt: vec![
                0xd1, 0x30, 0xb3, 0x02, 0xbd, 0x36, 0xfc, 0x81, 0x1b, 0xaa, 0x0e, 0x93, 0xc8, 0x1c,
                0xf0, 0x0c, 0xd1, 0x99, 0xe4, 0xb9,
            ],
            blob_enc_iv: vec![0xa3, 0x65, 0x37, 0x35, 0xb7, 0xd7, 0xe2, 0x58],
            blob_enc_key_bits: 192,
            blob_enc_algorithm: ENCRCDSA_ALG_APPLE_AES,
            encrypted_keyblob: vec![
                0x02, 0xb6, 0x89, 0xf9, 0x9b, 0xca, 0x52, 0x54, 0x4c, 0x62, 0xfe, 0xa1, 0x25, 0x0c,
                0xa4, 0x3d, 0xad, 0x22, 0x75, 0x2b, 0xeb, 0xc2, 0x9d, 0x9e, 0x5c, 0xb2, 0x4b, 0x38,
                0x0c, 0xee, 0x7e, 0x97, 0x02, 0x55, 0x50, 0xf2, 0x8d, 0x7f, 0xcc, 0x0a, 0xf6, 0x0c,
                0xaa, 0x79, 0x0f, 0xe8, 0x64, 0xae, 0x72, 0xd5, 0x8e, 0x57, 0x7b, 0x3f, 0xd4, 0xe7,
                0xd5, 0xec, 0x76, 0x22, 0xe6, 0x7b, 0xb7, 0xba,
            ],
        };

        assert!(matches!(
            hdr.unwrap_keys(b"wrong-passphrase-for-bringitback"),
            Err(CryptoError::WrongCredentials)
        ));
        let keys = hdr.unwrap_keys(b"bringitback-real-macos-aes256").unwrap();
        assert_eq!(keys.key_bits(), 256);
    }

    #[test]
    fn encrypted_sparsebundle_short_band_tail_stays_zero_without_cbc_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "bib_crypto_sparsebundle_short_{}_{}",
            std::process::id(),
            0x5B00u32
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bands")).unwrap();
        let _guard = TempDirGuard(dir.clone());

        let aes_key = noise(16, 0x5B01);
        let hmac_key: [u8; 20] = noise(20, 0x5B02).try_into().unwrap();
        let band_size = 65536usize;
        let total_size = 8192usize;

        let chunk0 = noise(4096, 0x5B03);
        let chunk1 = noise(4096, 0x5B04);
        let mut full_plain = Vec::with_capacity(total_size);
        full_plain.extend_from_slice(&chunk0);
        full_plain.extend_from_slice(&chunk1);

        let aes = Aes::new(&aes_key).unwrap();
        let mut ct = Vec::new();
        for (i, ch) in full_plain.chunks(4096).enumerate() {
            let mut block = ch.to_vec();
            let mac = hmac_sha1(&hmac_key, &(i as u32).to_be_bytes());
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&mac[..16]);
            cbc_encrypt(&aes, iv, &mut block);
            ct.extend_from_slice(&block);
        }
        // Truncate band 0 to 5125 bytes: full 4096 B chunk 0 + 1029 B of chunk 1
        // (1024 B of complete 16-byte AES blocks + 5 partial trailing bytes).
        fs::write(dir.join("bands/0"), &ct[..5125]).unwrap();

        let token = build_encrcdsa_header(
            b"short-band-pw",
            4096,
            total_size as u64,
            0,
            &aes_key,
            &hmac_key,
            true,
        );
        fs::write(dir.join("token"), &token).unwrap();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>band-size</key><integer>{band_size}</integer>
<key>size</key><integer>{total_size}</integer>
</dict></plist>"#
        );
        fs::write(dir.join("Info.plist"), plist.as_bytes()).unwrap();

        let dev = EncryptedSparsebundleDevice::open(&dir, b"short-band-pw").unwrap();
        let mut got = vec![0xAAu8; total_size];
        dev.read_exact_at(0, &mut got).unwrap();

        assert_eq!(&got[..4096], &chunk0[..]);
        assert_eq!(&got[4096..5120], &chunk1[..1024]);
        assert!(
            got[5120..].iter().all(|&b| b == 0),
            "trimmed/short band tail [5120..8192) must remain zero-filled, not CBC garbage"
        );
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_sparsebundle_rejects_symlinked_bands_dir_and_band_file() {
        let base = std::env::temp_dir().join(format!(
            "bib_crypto_sparsebundle_sym_{}_{}",
            std::process::id(),
            0x5C00u32
        ));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let _guard = TempDirGuard(base.clone());
        fs::write(outside.join("0"), vec![0x5Au8; 4096]).unwrap();

        let aes_key = noise(16, 0x5C01);
        let hmac_key: [u8; 20] = noise(20, 0x5C02).try_into().unwrap();
        let token = build_encrcdsa_header(b"sym-pw", 4096, 65536, 0, &aes_key, &hmac_key, true);
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>band-size</key><integer>65536</integer>
<key>size</key><integer>65536</integer>
</dict></plist>"#;

        // 1. Symlinked `bands` directory pointing outside the bundle root.
        let bundle_sym_dir = base.join("symdir.sparsebundle");
        fs::create_dir_all(&bundle_sym_dir).unwrap();
        fs::write(bundle_sym_dir.join("token"), &token).unwrap();
        fs::write(bundle_sym_dir.join("Info.plist"), plist.as_bytes()).unwrap();
        std::os::unix::fs::symlink(&outside, bundle_sym_dir.join("bands")).unwrap();

        assert!(
            probe_encrypted_sparsebundle(&bundle_sym_dir).is_none(),
            "probe must reject symlinked bands directory"
        );
        assert!(
            EncryptedSparsebundleDevice::open(&bundle_sym_dir, b"sym-pw").is_err(),
            "open must reject symlinked bands directory"
        );

        // 2. Real `bands` directory containing a symlinked band file `0 -> outside/0`.
        let bundle_sym_band = base.join("symband.sparsebundle");
        fs::create_dir_all(bundle_sym_band.join("bands")).unwrap();
        fs::write(bundle_sym_band.join("token"), &token).unwrap();
        fs::write(bundle_sym_band.join("Info.plist"), plist.as_bytes()).unwrap();
        std::os::unix::fs::symlink(outside.join("0"), bundle_sym_band.join("bands/0")).unwrap();

        let dev = EncryptedSparsebundleDevice::open(&bundle_sym_band, b"sym-pw").unwrap();
        let mut buf = [0u8; 512];
        assert!(
            dev.read_at(0, &mut buf).is_err(),
            "reading symlinked band file must fail"
        );
    }
}
