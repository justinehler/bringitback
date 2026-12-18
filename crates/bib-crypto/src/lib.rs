//! # bib-crypto
//!
//! Read-only access to encrypted volume containers for BringItBack:
//!
//! - [`luks`]: LUKS1 and LUKS2 (PBKDF2-SHA1/256/512, Argon2i, Argon2id keyslots,
//!   anti-forensic stripes, `aes-xts-plain64`, `aes-cbc-essiv:sha256`, ...).
//! - [`bitlocker`]: BitLocker / BitLocker To Go (user password, 48-digit recovery
//!   password, clear key; AES-XTS and AES-CBC with or without the Elephant diffuser).
//! - [`veracrypt`]: VeraCrypt / TrueCrypt standard and hidden volumes (AES, PBKDF2
//!   SHA-512/SHA-256, default or custom PIM, primary and backup headers).
//!
//! Filesystem-native encryption (ZFS, bcachefs) uses the building blocks in [`aead`]
//! (AES-GCM, AES-CCM, ChaCha20, Poly1305, ChaCha20-Poly1305) and [`kdf`] (PBKDF2,
//! scrypt, HKDF), all pure Rust and checked against the NIST / RFC test vectors, and
//! [`primitives`] (raw AES, XTS-AES with numbered data units, PBKDF2-HMAC-SHA256,
//! HMAC-SHA256, RFC 3394 AES key wrap, constant-time comparison).
//!
//! [`probe_encrypted_container`] identifies a container; [`unlock_container`] opens it
//! with [`ContainerCredentials`] and returns the plaintext as an `Arc<dyn BlockDevice>`,
//! so every filesystem driver and the file carver work on top of it unchanged.
//!
//! Nothing here writes to a device: unlocking only reads headers and decrypts sectors on
//! demand. Key material is wiped from memory when dropped. Sizes and iteration counts read
//! from disk are bounded before anything is allocated or derived.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod aead;
pub mod bitlocker;
pub mod disk_image;
pub mod error;
pub mod kdf;
pub mod luks;
pub mod primitives;
mod sector;
mod util;
pub mod veracrypt;
pub mod wd_bridge;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use bitlocker::{
    detect_interrupted_boundary, BitLockerDevice, BitLockerInfo, BitLockerVolume, ConversionState,
    InterruptedConversion,
};
pub use disk_image::{
    probe_encrypted_dmg, probe_encrypted_qcow2, probe_encrypted_sparsebundle, EncrcdsaHeader,
    EncryptedDmgDevice, EncryptedQcow2Device, EncryptedQcow2Info, EncryptedSparsebundleDevice,
    EncryptedSparsebundleInfo,
};
pub use error::{CryptoError, Result};
pub use luks::{LuksDevice, LuksHeader};
pub use veracrypt::VeraCryptDevice;
pub use wd_bridge::{
    probe_wd_bridge, unlock_wd_bridge, WdBridgeChipset, WdBridgeDevice, WdBridgeInfo, WdCipherMode,
    WdKeySector,
};
/// Re-exported so dependants can hold key material in [`zeroize::Zeroizing`] buffers.
pub use zeroize;

/// Kind of encrypted container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContainerKind {
    /// LUKS version 1.
    Luks1,
    /// LUKS version 2.
    Luks2,
    /// BitLocker / BitLocker To Go.
    BitLocker,
    /// VeraCrypt or TrueCrypt (only confirmed by a successful unlock).
    VeraCrypt,
    /// Western Digital USB-to-SATA hardware bridge encryption (`My Book`, `My Passport`).
    WdBridge,
    /// Encrypted Apple DMG v2 (`encrcdsa`).
    EncryptedDmg,
    /// Encrypted QEMU QCOW2 with embedded LUKS header (`QCOW_CRYPT_LUKS`).
    EncryptedQcow2,
}

/// One way to unlock a container (a LUKS keyslot or a BitLocker protector).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlotInfo {
    /// Slot number or protector GUID.
    pub id: String,
    /// KDF (`pbkdf2-sha256`, `argon2id`) or protector type (`password`,
    /// `recovery_password`, `tpm`, ...).
    pub kind: String,
    /// Whether the slot is in use.
    pub active: bool,
}

/// What [`probe_encrypted_container`] learned without credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedContainerInfo {
    /// Container format.
    pub kind: ContainerKind,
    /// `false` for a VeraCrypt/TrueCrypt guess (random-looking first sector).
    pub certain: bool,
    /// Container UUID / volume GUID.
    pub uuid: Option<String>,
    /// Label or BitLocker description.
    pub label: Option<String>,
    /// Payload cipher (`aes-xts-plain64`, `aes-cbc-256-elephant`, ...), if known.
    pub cipher: Option<String>,
    /// Byte offset of the encrypted payload, if known.
    pub payload_offset: Option<u64>,
    /// Keyslots / protectors.
    pub key_slots: Vec<KeySlotInfo>,
    /// `true` when the container opens without credentials (BitLocker clear key).
    pub unlocks_without_credentials: bool,
    /// Non-fatal problems found while parsing.
    pub warnings: Vec<String>,
}

/// Secrets used to unlock a container. `Debug` never prints them and they are wiped on
/// drop.
#[derive(Clone, Default)]
pub struct ContainerCredentials {
    /// Passphrase (LUKS, VeraCrypt) or BitLocker user password.
    pub passphrase: Option<Zeroizing<String>>,
    /// BitLocker 48-digit recovery password.
    pub recovery_password: Option<Zeroizing<String>>,
    /// VeraCrypt Personal Iterations Multiplier (`None` or 0 = default).
    pub pim: Option<u32>,
}

impl std::fmt::Debug for ContainerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerCredentials")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "recovery_password",
                &self.recovery_password.as_ref().map(|_| "<redacted>"),
            )
            .field("pim", &self.pim)
            .finish()
    }
}

impl ContainerCredentials {
    /// Credentials holding a passphrase.
    pub fn passphrase(p: impl Into<String>) -> Self {
        Self {
            passphrase: Some(Zeroizing::new(p.into())),
            ..Self::default()
        }
    }

    /// Credentials holding a BitLocker recovery password.
    pub fn recovery_password(p: impl Into<String>) -> Self {
        Self {
            recovery_password: Some(Zeroizing::new(p.into())),
            ..Self::default()
        }
    }

    /// Sets the VeraCrypt PIM.
    pub fn with_pim(mut self, pim: u32) -> Self {
        self.pim = Some(pim);
        self
    }
}

/// Identifies the encrypted container on `dev` (LUKS1/2 and BitLocker by signature;
/// VeraCrypt/TrueCrypt only as an uncertain guess for random-looking volumes).
pub fn probe_encrypted_container(dev: &dyn BlockDevice) -> Option<EncryptedContainerInfo> {
    if luks::detect(dev).is_some() {
        return Some(match luks::read_header(dev) {
            Ok(h) => EncryptedContainerInfo {
                kind: if h.version == 1 {
                    ContainerKind::Luks1
                } else {
                    ContainerKind::Luks2
                },
                certain: true,
                uuid: Some(h.uuid.clone()).filter(|s| !s.is_empty()),
                label: Some(h.label.clone()).filter(|s| !s.is_empty()),
                cipher: Some(h.cipher.clone()),
                payload_offset: Some(h.payload_offset),
                key_slots: h
                    .keyslots
                    .iter()
                    .map(|k| KeySlotInfo {
                        id: k.index.to_string(),
                        kind: k.kdf.clone(),
                        active: k.active,
                    })
                    .collect(),
                unlocks_without_credentials: false,
                warnings: h.warnings,
            },
            Err(e) => EncryptedContainerInfo {
                kind: if luks::detect(dev) == Some(1) {
                    ContainerKind::Luks1
                } else {
                    ContainerKind::Luks2
                },
                certain: true,
                uuid: None,
                label: None,
                cipher: None,
                payload_offset: None,
                key_slots: Vec::new(),
                unlocks_without_credentials: false,
                warnings: vec![e.to_string()],
            },
        });
    }
    if bitlocker::detect(dev) {
        return Some(match BitLockerVolume::read(dev) {
            Ok(v) => EncryptedContainerInfo {
                kind: ContainerKind::BitLocker,
                certain: true,
                uuid: Some(v.guid.clone()),
                label: v.description.clone(),
                cipher: Some(v.method.name().to_string()),
                payload_offset: Some(0),
                key_slots: v
                    .protectors
                    .iter()
                    .map(|p| KeySlotInfo {
                        id: p.id.clone(),
                        kind: serde_json::to_value(p.kind)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| format!("{:?}", p.kind)),
                        active: true,
                    })
                    .collect(),
                unlocks_without_credentials: v.has_clear_key(),
                warnings: Vec::new(),
            },
            Err(e) => EncryptedContainerInfo {
                kind: ContainerKind::BitLocker,
                certain: true,
                uuid: None,
                label: None,
                cipher: None,
                payload_offset: None,
                key_slots: Vec::new(),
                unlocks_without_credentials: false,
                warnings: vec![e.to_string()],
            },
        });
    }
    if let Some(dmg) = disk_image::probe_encrypted_dmg(dev) {
        return Some(EncryptedContainerInfo {
            kind: ContainerKind::EncryptedDmg,
            certain: true,
            uuid: Some(dmg.uuid).filter(|s| !s.is_empty()),
            label: None,
            cipher: Some("aes-cbc-hmac-sha1".into()),
            payload_offset: Some(dmg.data_offset),
            key_slots: vec![KeySlotInfo {
                id: "0".into(),
                kind: "pbkdf2-sha1".into(),
                active: true,
            }],
            unlocks_without_credentials: false,
            warnings: Vec::new(),
        });
    }
    if let Some(qcow) = disk_image::probe_encrypted_qcow2(dev) {
        return Some(EncryptedContainerInfo {
            kind: ContainerKind::EncryptedQcow2,
            certain: true,
            uuid: Some(qcow.luks_header.uuid.clone()).filter(|s| !s.is_empty()),
            label: Some(qcow.luks_header.label.clone()).filter(|s| !s.is_empty()),
            cipher: Some(qcow.luks_header.cipher.clone()),
            payload_offset: Some(qcow.crypto_header_offset),
            key_slots: qcow
                .luks_header
                .keyslots
                .iter()
                .map(|k| KeySlotInfo {
                    id: k.index.to_string(),
                    kind: k.kdf.clone(),
                    active: k.active,
                })
                .collect(),
            unlocks_without_credentials: false,
            warnings: qcow.luks_header.warnings,
        });
    }
    if let Some(wd) = wd_bridge::probe_wd_bridge(dev) {
        return Some(EncryptedContainerInfo {
            kind: ContainerKind::WdBridge,
            certain: true,
            uuid: None,
            label: Some(wd.chipset.name().into()),
            cipher: Some(wd.cipher_mode.name().into()),
            payload_offset: Some(0),
            key_slots: vec![KeySlotInfo {
                id: format!("lba-{}", wd.key_sector_lba),
                kind: if wd.user_password_required {
                    "wd-password".into()
                } else {
                    "wd-default-empty".into()
                },
                active: true,
            }],
            unlocks_without_credentials: !wd.user_password_required,
            warnings: Vec::new(),
        });
    }
    if veracrypt::looks_encrypted(dev) {
        return Some(EncryptedContainerInfo {
            kind: ContainerKind::VeraCrypt,
            certain: false,
            uuid: None,
            label: None,
            cipher: None,
            payload_offset: None,
            key_slots: Vec::new(),
            unlocks_without_credentials: false,
            warnings: vec![
                "no plaintext signature: possibly VeraCrypt/TrueCrypt or other encrypted data"
                    .into(),
            ],
        });
    }
    None
}

/// Unlocks the container on `dev` and returns its plaintext as a block device.
///
/// LUKS and VeraCrypt use [`ContainerCredentials::passphrase`]; BitLocker tries the
/// recovery password, then the passphrase as a user password, then a clear key.
pub fn unlock_container(
    dev: Arc<dyn BlockDevice>,
    creds: &ContainerCredentials,
) -> Result<Arc<dyn BlockDevice>> {
    if luks::detect(&*dev).is_some() {
        let pass = creds
            .passphrase
            .as_ref()
            .ok_or_else(|| CryptoError::MissingCredentials("LUKS passphrase".into()))?;
        return Ok(Arc::new(luks::unlock(dev, pass.as_bytes())?));
    }
    if bitlocker::detect(&*dev) {
        let vol = BitLockerVolume::read(&*dev)?;
        let mut last = None;
        if let Some(r) = &creds.recovery_password {
            match vol.unlock_recovery_password(dev.clone(), r) {
                Ok(d) => return Ok(Arc::new(d)),
                Err(e) => last = Some(e),
            }
        }
        if let Some(p) = &creds.passphrase {
            match vol.unlock_password(dev.clone(), p) {
                Ok(d) => return Ok(Arc::new(d)),
                Err(e) => last = Some(e),
            }
        }
        if vol.has_clear_key() {
            return Ok(Arc::new(vol.unlock_clear_key(dev)?));
        }
        return Err(last.unwrap_or_else(|| {
            CryptoError::MissingCredentials("BitLocker password or recovery password".into())
        }));
    }
    if disk_image::probe_encrypted_dmg(&*dev).is_some() {
        let pass = creds
            .passphrase
            .as_ref()
            .ok_or_else(|| CryptoError::MissingCredentials("encrypted DMG passphrase".into()))?;
        return Ok(Arc::new(EncryptedDmgDevice::unlock(dev, pass.as_bytes())?));
    }
    if disk_image::probe_encrypted_qcow2(&*dev).is_some() {
        let pass = creds
            .passphrase
            .as_ref()
            .ok_or_else(|| CryptoError::MissingCredentials("encrypted QCOW2 passphrase".into()))?;
        return Ok(Arc::new(EncryptedQcow2Device::unlock(
            dev,
            pass.as_bytes(),
        )?));
    }
    if wd_bridge::probe_wd_bridge(&*dev).is_some() {
        let pw = creds.passphrase.as_deref().map(String::as_str);
        return Ok(Arc::new(wd_bridge::unlock_wd_bridge(dev, pw)?));
    }
    let pass = creds.passphrase.as_ref().ok_or(CryptoError::NotEncrypted)?;
    Ok(Arc::new(veracrypt::unlock(
        dev,
        pass.as_bytes(),
        creds.pim,
    )?))
}
