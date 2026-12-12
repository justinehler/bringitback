//! BitLocker (Windows 7 and later, including BitLocker To Go) volumes.
//!
//! Layout handled here:
//!
//! * The **FVE boot sector** (`-FVE-FS-` at byte 3) names three copies of the **FVE
//!   metadata block** (offsets at 176, 184 and 192). A **BitLocker To Go** volume
//!   instead starts with a FAT32 "discovery volume" boot sector (`MSWIN4.1` at byte 3)
//!   carrying the To Go GUID at 424 and the three offsets at 440, 448 and 456. Each block starts with a 64-byte
//!   block header (version 2: encrypted volume size, number of relocated volume-header
//!   sectors, the three metadata offsets and the relocated volume-header offset) followed
//!   by a 48-byte metadata header (size, volume GUID, encryption method) and a list of
//!   **FVE entries** (`size`, `entry type`, `value type`, `version`, data).
//! * **VMK** entries (value type 8) carry a protector type and nested properties: a
//!   stretch key (salt) and an AES-CCM encrypted key holding the volume master key.
//! * The **FVEK** entry (entry type 3) is AES-CCM encrypted with the VMK.
//!
//! Supported protectors: user **password** (`SHA-256(SHA-256(UTF-16LE(password)))`),
//! the 48-digit **recovery password** (8 groups of 6 digits, each divisible by 11, giving
//! a 16-byte key hashed with SHA-256), both stretched with 0x100000 chained SHA-256 rounds,
//! and **clear keys** (suspended protection). Sector ciphers: AES-128/256-XTS (tweak =
//! sector number) and AES-128/256-CBC with or without the **Elephant diffuser** (IV and
//! sector key derived from the byte offset).
//!
//! The decrypted view ([`BitLockerDevice`]) maps the first sectors back to the relocated
//! original volume header, reads the FVE metadata areas as zeros, and passes through
//! sectors beyond the encrypted size (a volume whose conversion was interrupted).

use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::primitives::{cbc_decrypt, ccm_open, le_iv, Aes, Xts};
use crate::sector::read_sectors;
use crate::util::{array, le16, le32, le64, read_vec, utf16le};

/// BitLocker boot-sector / metadata signature.
pub const FVE_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
/// Size of one FVE metadata area.
pub const METADATA_AREA: u64 = 64 * 1024;
/// SHA-256 rounds of BitLocker key stretching.
pub const STRETCH_ROUNDS: u64 = 0x10_0000;
/// Most VMK protectors parsed from one metadata block (each password / recovery
/// protector costs a full key stretch on unlock).
pub const MAX_PROTECTORS: usize = 16;

/// FVE entry types.
pub mod entry_type {
    /// Property (nested entry).
    pub const PROPERTY: u16 = 0x0000;
    /// Volume master key.
    pub const VMK: u16 = 0x0002;
    /// Full volume encryption key.
    pub const FVEK: u16 = 0x0003;
    /// Description string.
    pub const DESCRIPTION: u16 = 0x0007;
    /// Relocated volume header block.
    pub const VOLUME_HEADER_BLOCK: u16 = 0x000F;
}

/// FVE value types.
pub mod value_type {
    /// Raw key (method + key bytes).
    pub const KEY: u16 = 0x0001;
    /// UTF-16LE string.
    pub const STRING: u16 = 0x0002;
    /// Stretch key (method + salt + nested entries).
    pub const STRETCH_KEY: u16 = 0x0003;
    /// AES-CCM encrypted key (nonce + tag + ciphertext).
    pub const AES_CCM_KEY: u16 = 0x0005;
    /// Volume master key.
    pub const VMK: u16 = 0x0008;
    /// Offset and size.
    pub const OFFSET_SIZE: u16 = 0x000F;
}

/// Volume encryption method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMethod {
    /// AES-128-CBC with Elephant diffuser (0x8000).
    AesCbc128Diffuser,
    /// AES-256-CBC with Elephant diffuser (0x8001).
    AesCbc256Diffuser,
    /// AES-128-CBC (0x8002).
    AesCbc128,
    /// AES-256-CBC (0x8003).
    AesCbc256,
    /// XTS-AES-128 (0x8004).
    AesXts128,
    /// XTS-AES-256 (0x8005).
    AesXts256,
}

impl EncryptionMethod {
    /// Decodes the on-disk method code.
    pub fn from_code(c: u32) -> Option<Self> {
        Some(match c & 0xFFFF {
            0x8000 => Self::AesCbc128Diffuser,
            0x8001 => Self::AesCbc256Diffuser,
            0x8002 => Self::AesCbc128,
            0x8003 => Self::AesCbc256,
            0x8004 => Self::AesXts128,
            0x8005 => Self::AesXts256,
            _ => return None,
        })
    }

    /// The on-disk method code.
    pub fn code(self) -> u32 {
        match self {
            Self::AesCbc128Diffuser => 0x8000,
            Self::AesCbc256Diffuser => 0x8001,
            Self::AesCbc128 => 0x8002,
            Self::AesCbc256 => 0x8003,
            Self::AesXts128 => 0x8004,
            Self::AesXts256 => 0x8005,
        }
    }

    /// Human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::AesCbc128Diffuser => "aes-cbc-128-elephant",
            Self::AesCbc256Diffuser => "aes-cbc-256-elephant",
            Self::AesCbc128 => "aes-cbc-128",
            Self::AesCbc256 => "aes-cbc-256",
            Self::AesXts128 => "aes-xts-128",
            Self::AesXts256 => "aes-xts-256",
        }
    }

    /// AES key size in bits.
    pub fn key_bits(self) -> u32 {
        match self {
            Self::AesCbc128Diffuser | Self::AesCbc128 | Self::AesXts128 => 128,
            _ => 256,
        }
    }
}

/// Kind of key protector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectorKind {
    /// Unprotected clear key (BitLocker suspended).
    ClearKey,
    /// TPM only (needs the original machine).
    Tpm,
    /// Startup key on a USB drive (`.BEK` file).
    StartupKey,
    /// TPM and PIN.
    TpmPin,
    /// 48-digit recovery password.
    RecoveryPassword,
    /// User password.
    Password,
    /// Another protector type code.
    Other(u16),
}

impl ProtectorKind {
    fn from_code(c: u16) -> Self {
        match c {
            0x0000 => Self::ClearKey,
            0x0100 => Self::Tpm,
            0x0200 => Self::StartupKey,
            0x0500 => Self::TpmPin,
            0x0800 => Self::RecoveryPassword,
            0x2000 => Self::Password,
            o => Self::Other(o),
        }
    }

    /// On-disk protection type code.
    pub fn code(self) -> u16 {
        match self {
            Self::ClearKey => 0x0000,
            Self::Tpm => 0x0100,
            Self::StartupKey => 0x0200,
            Self::TpmPin => 0x0500,
            Self::RecoveryPassword => 0x0800,
            Self::Password => 0x2000,
            Self::Other(c) => c,
        }
    }
}

/// One VMK protector, as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectorInfo {
    /// Key identifier GUID.
    pub id: String,
    /// Protector type.
    pub kind: ProtectorKind,
}

#[derive(Clone)]
struct Protector {
    info: ProtectorInfo,
    salt: Option<[u8; 16]>,
    enc_vmk: Option<([u8; 12], Vec<u8>)>,
    clear_key: Option<Zeroizing<Vec<u8>>>,
}

/// Parsed BitLocker volume metadata.
#[derive(Clone)]
pub struct BitLockerVolume {
    /// Volume GUID.
    pub guid: String,
    /// Encryption method.
    pub method: EncryptionMethod,
    /// Description string (computer name, drive letter, date).
    pub description: Option<String>,
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Size of the encrypted part of the volume in bytes.
    pub encrypted_size: u64,
    /// Offset of the relocated original volume header.
    pub header_offset: u64,
    /// Size of the relocated volume header in bytes.
    pub header_size: u64,
    /// Offsets of the three FVE metadata areas.
    pub metadata_offsets: [u64; 3],
    /// Key protectors.
    pub protectors: Vec<ProtectorInfo>,
    prot: Vec<Protector>,
    fvek: Option<([u8; 12], Vec<u8>)>,
}

impl std::fmt::Debug for BitLockerVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BitLockerVolume")
            .field("guid", &self.guid)
            .field("method", &self.method)
            .field("description", &self.description)
            .field("protectors", &self.protectors)
            .finish_non_exhaustive()
    }
}

/// OEM name of a BitLocker To Go discovery volume's boot sector.
pub const TO_GO_OEM: &[u8; 8] = b"MSWIN4.1";
/// BitLocker To Go identifier `4967D63B-2E29-4AD8-8399-F6A339E3D001` as stored at byte
/// 424 of the boot sector.
pub const TO_GO_GUID: [u8; 16] = [
    0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0, 0x01,
];
const TO_GO_GUID_OFFSET: usize = 424;
/// Byte offset of the first FVE metadata block offset in a regular boot sector.
const FVE_OFFSETS: usize = 176;
/// ... and in a BitLocker To Go boot sector.
const TO_GO_OFFSETS: usize = 440;

/// Where the three FVE metadata offsets are in `boot` (a BitLocker or BitLocker To Go
/// boot sector), or `None` for anything else.
fn metadata_offsets_at(boot: &[u8]) -> Option<usize> {
    match boot.get(3..11)? {
        s if s == FVE_SIGNATURE => Some(FVE_OFFSETS),
        s if s == TO_GO_OEM
            && boot.get(TO_GO_GUID_OFFSET..TO_GO_GUID_OFFSET + 16) == Some(&TO_GO_GUID[..]) =>
        {
            Some(TO_GO_OFFSETS)
        }
        _ => None,
    }
}

/// Recognizes a BitLocker (or BitLocker To Go) boot sector.
pub fn detect(dev: &dyn BlockDevice) -> bool {
    let mut b = [0u8; 512];
    dev.read_exact_at(0, &mut b).is_ok() && metadata_offsets_at(&b).is_some()
}

/// Recognizes a BitLocker To Go boot sector.
pub fn is_to_go(dev: &dyn BlockDevice) -> bool {
    let mut b = [0u8; 512];
    dev.read_exact_at(0, &mut b).is_ok() && metadata_offsets_at(&b) == Some(TO_GO_OFFSETS)
}

struct Entry<'a> {
    etype: u16,
    vtype: u16,
    data: &'a [u8],
}

fn entries(buf: &[u8]) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while out.len() < 1024 {
        let Some(size) = le16(buf, o).map(usize::from) else {
            break;
        };
        if size < 8 {
            break;
        }
        let Some(e) = buf.get(o..o + size) else {
            break;
        };
        out.push(Entry {
            etype: le16(e, 2).unwrap_or(0),
            vtype: le16(e, 4).unwrap_or(0),
            data: e.get(8..).unwrap_or_default(),
        });
        o += size;
    }
    out
}

fn ccm_entry(data: &[u8]) -> Option<([u8; 12], Vec<u8>)> {
    Some((array::<12>(data, 0)?, data.get(12..)?.to_vec()))
}

impl BitLockerVolume {
    /// Parses the boot sector and the first readable FVE metadata block of `dev`.
    pub fn read(dev: &dyn BlockDevice) -> Result<Self> {
        let boot = read_vec(dev, 0, 512)?;
        let Some(offsets) = metadata_offsets_at(&boot) else {
            return Err(CryptoError::NotEncrypted);
        };
        let bps = u32::from(le16(&boot, 11).unwrap_or(512));
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return Err(CryptoError::Corrupt(format!("bytes per sector {bps}")));
        }
        let mut last = CryptoError::Corrupt("no readable FVE metadata block".into());
        for slot in 0..3 {
            let Some(off) = le64(&boot, offsets + slot * 8) else {
                continue;
            };
            if off == 0 {
                continue;
            }
            match Self::parse_block(dev, off, bps) {
                Ok(v) => return Ok(v),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn parse_block(dev: &dyn BlockDevice, off: u64, bps: u32) -> Result<Self> {
        let blk = read_vec(dev, off, 64 + 48)?;
        let bad = |m: &str| CryptoError::Corrupt(format!("FVE metadata: {m}"));
        if blk.get(..8) != Some(FVE_SIGNATURE) {
            return Err(bad("signature"));
        }
        let version = le16(&blk, 10).unwrap_or(0);
        if version != 2 {
            return Err(CryptoError::Unsupported(format!(
                "FVE metadata version {version} (Windows Vista BitLocker)"
            )));
        }
        let msize = le32(&blk, 64).unwrap_or(0) as usize;
        if !(48..=(METADATA_AREA as usize - 64)).contains(&msize) {
            return Err(bad("metadata size"));
        }
        let all = read_vec(dev, off, 64 + msize)?;
        let hdr = all.get(64..).unwrap_or_default();
        let method_code = le32(hdr, 36).unwrap_or(0);
        let method = EncryptionMethod::from_code(method_code).ok_or_else(|| {
            CryptoError::Unsupported(format!("encryption method {method_code:#x}"))
        })?;
        let guid = crate::util::guid_text(&array::<16>(hdr, 16).ok_or_else(|| bad("guid"))?);
        let mut v = Self {
            guid,
            method,
            description: None,
            bytes_per_sector: bps,
            encrypted_size: le64(&all, 16).unwrap_or(0),
            header_offset: le64(&all, 56).unwrap_or(0),
            header_size: u64::from(le32(&all, 28).unwrap_or(0)) * u64::from(bps),
            metadata_offsets: [
                le64(&all, 32).unwrap_or(0),
                le64(&all, 40).unwrap_or(0),
                le64(&all, 48).unwrap_or(0),
            ],
            protectors: Vec::new(),
            prot: Vec::new(),
            fvek: None,
        };
        for e in entries(hdr.get(48..).unwrap_or_default()) {
            match (e.etype, e.vtype) {
                (entry_type::VMK, value_type::VMK) => {
                    if v.prot.len() >= MAX_PROTECTORS {
                        continue;
                    }
                    let Some(id) = array::<16>(e.data, 0) else {
                        continue;
                    };
                    let kind = ProtectorKind::from_code(le16(e.data, 26).unwrap_or(0xFFFF));
                    let mut p = Protector {
                        info: ProtectorInfo {
                            id: crate::util::guid_text(&id),
                            kind,
                        },
                        salt: None,
                        enc_vmk: None,
                        clear_key: None,
                    };
                    for prop in entries(e.data.get(28..).unwrap_or_default()) {
                        match prop.vtype {
                            value_type::STRETCH_KEY => p.salt = array::<16>(prop.data, 4),
                            value_type::AES_CCM_KEY => p.enc_vmk = ccm_entry(prop.data),
                            value_type::KEY => {
                                p.clear_key = Some(Zeroizing::new(
                                    prop.data.get(4..).unwrap_or_default().to_vec(),
                                ));
                            }
                            _ => {}
                        }
                    }
                    v.protectors.push(p.info.clone());
                    v.prot.push(p);
                }
                (entry_type::FVEK, value_type::AES_CCM_KEY) => v.fvek = ccm_entry(e.data),
                (entry_type::DESCRIPTION, value_type::STRING) => {
                    v.description = Some(utf16le(e.data)).filter(|s| !s.is_empty());
                }
                (entry_type::VOLUME_HEADER_BLOCK, value_type::OFFSET_SIZE) => {
                    if let (Some(o), Some(s)) = (le64(e.data, 0), le64(e.data, 8)) {
                        v.header_offset = o;
                        v.header_size = s;
                    }
                }
                _ => {}
            }
        }
        if v.header_size == 0 || v.header_size > 1 << 20 {
            v.header_size = 16 * u64::from(bps);
        }
        if v.fvek.is_none() {
            return Err(bad("no FVEK entry"));
        }
        Ok(v)
    }

    /// Unlocks with a user password.
    pub fn unlock_password(
        &self,
        dev: Arc<dyn BlockDevice>,
        password: &str,
    ) -> Result<BitLockerDevice> {
        let utf16: Zeroizing<Vec<u8>> =
            Zeroizing::new(password.encode_utf16().flat_map(u16::to_le_bytes).collect());
        let mut inner = Zeroizing::new([0u8; 32]);
        sha256_into(&[&utf16[..]], &mut inner);
        let mut initial = Zeroizing::new([0u8; 32]);
        sha256_into(&[&inner[..]], &mut initial);
        self.unlock_with(dev, ProtectorKind::Password, &initial[..])
    }

    /// Unlocks with a 48-digit recovery password (`123456-123456-...`).
    pub fn unlock_recovery_password(
        &self,
        dev: Arc<dyn BlockDevice>,
        recovery: &str,
    ) -> Result<BitLockerDevice> {
        let key = parse_recovery_password(recovery)?;
        let mut initial = Zeroizing::new([0u8; 32]);
        sha256_into(&[&key[..]], &mut initial);
        self.unlock_with(dev, ProtectorKind::RecoveryPassword, &initial[..])
    }

    /// Unlocks a volume whose protection is suspended (clear key stored on disk).
    pub fn unlock_clear_key(&self, dev: Arc<dyn BlockDevice>) -> Result<BitLockerDevice> {
        for p in self
            .prot
            .iter()
            .filter(|p| p.info.kind == ProtectorKind::ClearKey)
        {
            let (Some(key), Some((nonce, data))) = (&p.clear_key, &p.enc_vmk) else {
                continue;
            };
            if let Ok(aes) = Aes::new(key) {
                if let Some(vmk) = open_key(&aes, nonce, data) {
                    return self.with_vmk(dev, &vmk);
                }
            }
        }
        Err(CryptoError::MissingCredentials(
            "no clear key; a password or recovery password is required".into(),
        ))
    }

    /// `true` if protection is suspended (a clear key is stored on disk).
    pub fn has_clear_key(&self) -> bool {
        self.prot
            .iter()
            .any(|p| p.info.kind == ProtectorKind::ClearKey)
    }

    fn unlock_with(
        &self,
        dev: Arc<dyn BlockDevice>,
        kind: ProtectorKind,
        initial: &[u8],
    ) -> Result<BitLockerDevice> {
        let mut any = false;
        for p in self.prot.iter().filter(|p| p.info.kind == kind) {
            let (Some(salt), Some((nonce, data))) = (&p.salt, &p.enc_vmk) else {
                continue;
            };
            any = true;
            let key = stretch_key(initial, salt);
            let aes = Aes::new(&key[..])?;
            if let Some(vmk) = open_key(&aes, nonce, data) {
                return self.with_vmk(dev, &vmk);
            }
        }
        if any {
            Err(CryptoError::WrongCredentials)
        } else {
            Err(CryptoError::MissingCredentials(format!(
                "the volume has no {kind:?} protector"
            )))
        }
    }

    fn with_vmk(&self, dev: Arc<dyn BlockDevice>, vmk: &[u8]) -> Result<BitLockerDevice> {
        let (nonce, data) = self
            .fvek
            .as_ref()
            .ok_or_else(|| CryptoError::Corrupt("no FVEK".into()))?;
        let aes = Aes::new(vmk)?;
        let key = open_key(&aes, nonce, data)
            .ok_or_else(|| CryptoError::Corrupt("FVEK does not decrypt with the VMK".into()))?;
        BitLockerDevice::new(dev, self.clone(), &key)
    }
}

/// Decrypts an AES-CCM key entry and returns the key bytes of the embedded key entry.
fn open_key(aes: &Aes, nonce: &[u8; 12], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let pt = ccm_open(aes, nonce, data)?;
    let size = usize::from(le16(&pt, 0)?);
    if le16(&pt, 4)? != value_type::KEY || size < 12 || size > pt.len() {
        return None;
    }
    Some(Zeroizing::new(pt.get(12..size)?.to_vec()))
}

/// BitLocker key stretching: 0x100000 chained SHA-256 rounds over
/// `last || initial || salt || counter`.
pub(crate) fn stretch_key(initial: &[u8], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    // last (32) || initial (32) || salt (16) || counter (8, little-endian)
    let mut last = Zeroizing::new([0u8; 32]);
    let mut init = Zeroizing::new([0u8; 32]);
    for (d, s) in init.iter_mut().zip(initial) {
        *d = *s;
    }
    let mut next = Zeroizing::new([0u8; 32]);
    for i in 0..STRETCH_ROUNDS {
        sha256_into(&[&last[..], &init[..], salt, &i.to_le_bytes()], &mut next);
        last.copy_from_slice(&next[..]);
    }
    last
}

/// SHA-256 of the concatenated `parts` into `out`, without leaving a copy of the
/// digest in an unzeroized stack temporary.
fn sha256_into(parts: &[&[u8]], out: &mut [u8; 32]) {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize_into(sha2::digest::Output::<Sha256>::from_mut_slice(&mut out[..]));
}

/// Converts a 48-digit recovery password into its 16-byte key.
pub fn parse_recovery_password(s: &str) -> Result<Zeroizing<[u8; 16]>> {
    let digits: Zeroizing<String> = Zeroizing::new(
        s.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect(),
    );
    let bad = || CryptoError::Corrupt("recovery password must be 8 groups of 6 digits".into());
    if digits.len() != 48 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let mut key = Zeroizing::new([0u8; 16]);
    for (i, group) in digits.as_bytes().chunks(6).enumerate() {
        let v: u32 = group.iter().fold(0, |a, &d| a * 10 + u32::from(d - b'0'));
        if (v / 11) * 11 != v || v / 11 > 0xFFFF {
            return Err(CryptoError::Corrupt(format!(
                "recovery password group {} is invalid",
                i + 1
            )));
        }
        let w = ((v / 11) as u16).to_le_bytes();
        if let Some(dst) = key.get_mut(i * 2..i * 2 + 2) {
            dst.copy_from_slice(&w);
        }
    }
    Ok(key)
}

const RA: [u32; 4] = [9, 0, 13, 0];
const RB: [u32; 4] = [0, 10, 0, 25];

fn words(buf: &[u8]) -> Vec<u32> {
    buf.as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect()
}

fn unwords(d: &[u32], buf: &mut [u8]) {
    for (w, b) in d.iter().zip(buf.as_chunks_mut::<4>().0) {
        *b = w.to_le_bytes();
    }
}

fn get(d: &[u32], i: usize) -> u32 {
    d.get(i).copied().unwrap_or(0)
}

/// Elephant diffuser A, decryption direction.
fn diffuser_a_decrypt(d: &mut [u32]) {
    let n = d.len();
    for _ in 0..5 {
        for i in 0..n {
            let v = get(d, (i + n - 2) % n) ^ get(d, (i + n - 5) % n).rotate_left(get(&RA, i % 4));
            if let Some(x) = d.get_mut(i) {
                *x = x.wrapping_add(v);
            }
        }
    }
}

/// Elephant diffuser B, decryption direction.
fn diffuser_b_decrypt(d: &mut [u32]) {
    let n = d.len();
    for _ in 0..3 {
        for i in 0..n {
            let v = get(d, (i + 2) % n) ^ get(d, (i + 5) % n).rotate_left(get(&RB, i % 4));
            if let Some(x) = d.get_mut(i) {
                *x = x.wrapping_add(v);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
fn diffuser_a_encrypt(d: &mut [u32]) {
    let n = d.len();
    for _ in 0..5 {
        for i in (0..n).rev() {
            let v = get(d, (i + n - 2) % n) ^ get(d, (i + n - 5) % n).rotate_left(get(&RA, i % 4));
            d[i] = d[i].wrapping_sub(v);
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
fn diffuser_b_encrypt(d: &mut [u32]) {
    let n = d.len();
    for _ in 0..3 {
        for i in (0..n).rev() {
            let v = get(d, (i + 2) % n) ^ get(d, (i + 5) % n).rotate_left(get(&RB, i % 4));
            d[i] = d[i].wrapping_sub(v);
        }
    }
}

#[derive(Clone)]
pub(crate) enum SectorKey {
    Xts(Xts),
    Cbc { fvek: Aes, tweak: Option<Aes> },
}

impl SectorKey {
    pub(crate) fn new(method: EncryptionMethod, key: &[u8]) -> Result<Self> {
        let short = || CryptoError::Corrupt("FVEK too short for the encryption method".into());
        Ok(match method {
            EncryptionMethod::AesXts128 => Self::Xts(Xts::new(key.get(..32).ok_or_else(short)?)?),
            EncryptionMethod::AesXts256 => Self::Xts(Xts::new(key.get(..64).ok_or_else(short)?)?),
            EncryptionMethod::AesCbc128 => Self::Cbc {
                fvek: Aes::new(key.get(..16).ok_or_else(short)?)?,
                tweak: None,
            },
            EncryptionMethod::AesCbc256 => Self::Cbc {
                fvek: Aes::new(key.get(..32).ok_or_else(short)?)?,
                tweak: None,
            },
            EncryptionMethod::AesCbc128Diffuser => Self::Cbc {
                fvek: Aes::new(key.get(..16).ok_or_else(short)?)?,
                tweak: Some(Aes::new(key.get(32..48).ok_or_else(short)?)?),
            },
            EncryptionMethod::AesCbc256Diffuser => Self::Cbc {
                fvek: Aes::new(key.get(..32).ok_or_else(short)?)?,
                tweak: Some(Aes::new(key.get(32..64).ok_or_else(short)?)?),
            },
        })
    }

    fn sector_key(tweak: &Aes, offset: u64) -> [u8; 32] {
        let mut a = le_iv(offset);
        let mut b = le_iv(offset);
        b[15] = 0x80;
        tweak.encrypt(&mut a);
        tweak.encrypt(&mut b);
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(&a);
        k[16..].copy_from_slice(&b);
        k
    }

    /// Decrypts the sector stored at physical byte `offset` (sector size `ss`).
    fn decrypt(&self, buf: &mut [u8], offset: u64, ss: u64) {
        match self {
            Self::Xts(x) => x.process(buf, le_iv(offset / ss), true),
            Self::Cbc { fvek, tweak } => {
                let mut iv = le_iv(offset);
                fvek.encrypt(&mut iv);
                cbc_decrypt(fvek, iv, buf);
                if let Some(t) = tweak {
                    let mut d = words(buf);
                    diffuser_b_decrypt(&mut d);
                    diffuser_a_decrypt(&mut d);
                    unwords(&d, buf);
                    d.zeroize();
                    let mut k = Self::sector_key(t, offset);
                    for (b, s) in buf.iter_mut().zip(k.iter().cycle()) {
                        *b ^= s;
                    }
                    k.zeroize();
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn encrypt(&self, buf: &mut [u8], offset: u64, ss: u64) {
        match self {
            Self::Xts(x) => x.process(buf, le_iv(offset / ss), false),
            Self::Cbc { fvek, tweak } => {
                if let Some(t) = tweak {
                    let k = Self::sector_key(t, offset);
                    for (b, s) in buf.iter_mut().zip(k.iter().cycle()) {
                        *b ^= s;
                    }
                    let mut d = words(buf);
                    diffuser_a_encrypt(&mut d);
                    diffuser_b_encrypt(&mut d);
                    unwords(&d, buf);
                }
                let mut iv = le_iv(offset);
                fvek.encrypt(&mut iv);
                crate::primitives::cbc_encrypt(fvek, iv, buf);
            }
        }
    }
}

/// The decrypted view of an unlocked BitLocker volume.
pub struct BitLockerDevice {
    inner: Arc<dyn BlockDevice>,
    volume: BitLockerVolume,
    key: SectorKey,
    len: u64,
}

impl std::fmt::Debug for BitLockerDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BitLockerDevice")
            .field("method", &self.volume.method)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl BitLockerDevice {
    fn new(inner: Arc<dyn BlockDevice>, volume: BitLockerVolume, fvek: &[u8]) -> Result<Self> {
        let key = SectorKey::new(volume.method, fvek)?;
        let ss = u64::from(volume.bytes_per_sector);
        let len = inner.len() - inner.len() % ss;
        Ok(Self {
            inner,
            volume,
            key,
            len,
        })
    }

    /// Volume metadata.
    pub fn volume(&self) -> &BitLockerVolume {
        &self.volume
    }

    fn in_metadata(&self, off: u64) -> bool {
        self.volume
            .metadata_offsets
            .iter()
            .any(|&m| m != 0 && off >= m && off < m.saturating_add(METADATA_AREA))
    }
}

impl BlockDevice for BitLockerDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let ss = u64::from(self.volume.bytes_per_sector);
        let hdr = self.volume.header_size;
        let enc_end = if self.volume.encrypted_size == 0 {
            self.len
        } else {
            self.volume.encrypted_size
        };
        read_sectors(self.len, ss, offset, buf, |first, out| {
            self.inner.read_exact_at(first * ss, out)?;
            for (i, sec) in out.chunks_mut(ss as usize).enumerate() {
                let off = (first + i as u64) * ss;
                if off < hdr {
                    let phys = self.volume.header_offset.checked_add(off).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "BitLocker header offset overflows",
                        )
                    })?;
                    self.inner.read_exact_at(phys, sec)?;
                    self.key.decrypt(sec, phys, ss);
                } else if self.in_metadata(off) {
                    sec.fill(0);
                } else if off < enc_end {
                    self.key.decrypt(sec, off, ss);
                }
            }
            Ok(())
        })
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.volume.bytes_per_sector
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn diffusers_invert() {
        let orig: Vec<u32> = (0..128u32).map(|i| i.wrapping_mul(0x9E37_79B9)).collect();
        let mut d = orig.clone();
        diffuser_a_encrypt(&mut d);
        diffuser_b_encrypt(&mut d);
        assert_ne!(d, orig);
        diffuser_b_decrypt(&mut d);
        diffuser_a_decrypt(&mut d);
        assert_eq!(d, orig);
    }

    #[test]
    fn recovery_password_parsing() {
        let k = parse_recovery_password("000011-000022-000033-000044-000055-000066-000077-720885")
            .unwrap();
        assert_eq!(&k[..2], &1u16.to_le_bytes());
        assert_eq!(&k[14..], &65535u16.to_le_bytes());
        assert!(
            parse_recovery_password("000012-000022-000033-000044-000055-000066-000077-000088")
                .is_err()
        );
        assert!(parse_recovery_password("123").is_err());
        assert!(
            parse_recovery_password("720896-000022-000033-000044-000055-000066-000077-000088")
                .is_err()
        );
    }
}
