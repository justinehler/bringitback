//! Western Digital (WD) USB-to-SATA hardware bridge encryption (`My Book`, `My Passport`).
//!
//! Many WD external enclosures transparently encrypt every user sector with an AES key
//! stored in a hidden **key sector** near the end of the physical disk—even when the user
//! never set a password (the bridge wraps the auto-generated Data Encryption Key with a
//! default empty-password KEK). When the USB bridge fails and the bare SATA drive is
//! shucked or imaged directly, the raw image looks like random noise and includes the
//! trailing metadata/key sectors that the bridge normally hid from the host.
//!
//! Supported bridge controller families:
//!
//! - [`WdBridgeChipset::Jms538s`]: JMicron JMS538S / JMS538 (key sector magic
//!   `0x01 0x57 0x44` or `WDv1`, AES-256-ECB with 32-bit word byte-swapping).
//! - [`WdBridgeChipset::Initio1607e`]: Initio INIC-1607E (magic `WD\x01\x14`,
//!   AES-256-ECB or AES-128-ECB).
//! - [`WdBridgeChipset::Symwave6316`]: Symwave SW6316 (magic `WMYS`, AES-256-XTS or
//!   AES-256-ECB with 16-byte block byte-reversal).
//! - [`WdBridgeChipset::Oxford934ds`]: Oxford / PLX OXUF934DS (magic `OXFD`,
//!   AES-128-ECB with 32-bit word byte-swapping).
//! - [`WdBridgeChipset::Jms567Xts`]: JMicron JMS567 / JMS579 and newer USB 3.0 bridges
//!   (magic `WDX1` / `WDv2`, IEEE P1619 AES-256-XTS).
//!
//! # Mapfile-aware decryption
//!
//! On a damaged drive imaged with `ddrescue` or [`bib_io::DiskImager`], unreadable
//! sectors are zero-filled in the raw image. Blindly AES-decrypting an all-zero sector
//! turns it into high-entropy random noise that confuses filesystem parsers and carvers.
//! [`WdBridgeDevice`] accepts an optional [`bib_io::ImagingMap`], explicit
//! [`bib_io::BadRange`] list, and/or [`WdBridgeDevice::with_preserve_zero_sectors`] so
//! flagged or zeroed sectors pass through as zeros untouched.

use std::sync::Arc;

use bib_io::{BadRange, BlockDevice, BlockStatus, ImagingMap};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::ct_eq;
use crate::error::{CryptoError, Result};
use crate::primitives::{pbkdf2_sha256, Aes, Xts, MAX_PBKDF2_ITERATIONS};
use crate::sector::read_sectors;
use crate::util::{le16, le32, le64};

/// Physical sector size of WD key sectors.
pub const KEY_SECTOR_SIZE: usize = 512;

/// Default KEK salt prefix used by WD SmartWare / bridge firmware (`"WDC."` in UTF-16LE).
pub const WD_DEFAULT_SALT_UTF16LE: [u8; 8] = [b'W', 0, b'D', 0, b'C', 0, b'.', 0];

/// Default iterated SHA-256 round count used by WD bridges.
pub const WD_DEFAULT_ITERATIONS: u32 = 1000;

/// Maximum number of trailing sectors scanned when probing for a WD key sector.
const TAIL_SCAN_SECTORS: u64 = 4096;

/// Known capacity-specific historical key sector offsets from `reallymine` (512-byte LBAs)
/// checked in addition to the trailing scan window when a drive matches standard capacities.
const KNOWN_KEY_LBAS: [u64; 10] = [
    976_769_032,
    976_769_056,
    976_770_435,
    1_465_143_304,
    1_953_519_624,
    1_953_519_648,
    1_953_521_027,
    2_930_272_264,
    3_907_024_904,
    3_907_024_928,
];

/// Magic prefix for JMicron JMS538S key sectors (`0x01 "WD"`).
pub const MAGIC_JMS538S: &[u8; 3] = &[0x01, 0x57, 0x44];
/// Alternate magic prefix for JMicron JMS538S key sectors (`"WDv1"`).
pub const MAGIC_JMS538S_ALT: &[u8; 4] = b"WDv1";
/// Magic prefix for Initio INIC-1607E key sectors (`"WD\x01\x14"`).
pub const MAGIC_INITIO_1607E: &[u8; 4] = b"WD\x01\x14";
/// Magic prefix for Symwave SW6316 key sectors (`"WMYS"`).
pub const MAGIC_SYMWAVE_6316: &[u8; 4] = b"WMYS";
/// Magic prefix for Oxford / PLX OXUF934DS key sectors (`"OXFD"`).
pub const MAGIC_OXFORD_934DS: &[u8; 4] = b"OXFD";
/// Magic prefix for JMicron JMS567 / JMS579 AES-256-XTS key sectors (`"WDX1"`).
pub const MAGIC_JMS567_XTS: &[u8; 4] = b"WDX1";
/// Alternate magic prefix for JMicron JMS567 / JMS579 AES-256-XTS key sectors (`"WDv2"`).
pub const MAGIC_JMS567_XTS_ALT: &[u8; 4] = b"WDv2";

/// Flag bit in the key sector header indicating that a non-empty user password is set.
const FLAG_USER_PASSWORD: u16 = 0x0001;
/// Flag bit in the key sector header indicating PBKDF2-HMAC-SHA256 KEK derivation instead
/// of WD iterated SHA-256.
const FLAG_PBKDF2_KEK: u16 = 0x0002;
/// Flag bit selecting AES-XTS mode on dual-mode chipsets (e.g. Symwave SW6316).
const FLAG_MODE_XTS: u16 = 0x0004;

/// WD USB-to-SATA hardware encryption bridge family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WdBridgeChipset {
    /// JMicron JMS538S / JMS538 (AES-256-ECB with 32-bit word byte-swap).
    Jms538s,
    /// Initio INIC-1607E (AES-256-ECB or AES-128-ECB).
    Initio1607e,
    /// Symwave SW6316 (AES-256-XTS or AES-256-ECB with 16-byte block byte-reversal).
    Symwave6316,
    /// Oxford / PLX OXUF934DS (AES-128-ECB with 32-bit word byte-swap).
    Oxford934ds,
    /// JMicron JMS567 / JMS579 and newer USB 3.0 bridges (AES-256-XTS).
    Jms567Xts,
}

impl WdBridgeChipset {
    /// Human-readable chipset label.
    pub fn name(self) -> &'static str {
        match self {
            Self::Jms538s => "JMicron JMS538S",
            Self::Initio1607e => "Initio INIC-1607E",
            Self::Symwave6316 => "Symwave SW6316",
            Self::Oxford934ds => "Oxford OXUF934DS",
            Self::Jms567Xts => "JMicron JMS567/JMS579",
        }
    }
}

/// Cipher mode + byte-order transform applied by a WD bridge chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WdCipherMode {
    /// AES-256-ECB with 32-bit word byte-swapping (JMS538S).
    Aes256EcbSwap32,
    /// Standard AES-256-ECB (Initio INIC-1607E).
    Aes256Ecb,
    /// Standard AES-128-ECB (Initio INIC-1607E).
    Aes128Ecb,
    /// AES-128-ECB with 32-bit word byte-swapping (Oxford OXUF934DS).
    Aes128EcbSwap32,
    /// AES-256-ECB with 16-byte block reversal (Symwave SW6316 ECB).
    Aes256EcbSwap16,
    /// AES-256-XTS with 16-byte block reversal (Symwave SW6316 XTS).
    Aes256XtsSwap16,
    /// Standard IEEE P1619 AES-256-XTS (JMS567 / JMS579).
    Aes256Xts,
}

impl WdCipherMode {
    /// Canonical cipher description string.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256EcbSwap32 => "aes-256-ecb-swap32",
            Self::Aes256Ecb => "aes-256-ecb",
            Self::Aes128Ecb => "aes-128-ecb",
            Self::Aes128EcbSwap32 => "aes-128-ecb-swap32",
            Self::Aes256EcbSwap16 => "aes-256-ecb-swap16",
            Self::Aes256XtsSwap16 => "aes-256-xts-swap16",
            Self::Aes256Xts => "aes-256-xts",
        }
    }

    /// Expected DEK length in bytes.
    pub fn dek_len(self) -> usize {
        match self {
            Self::Aes128Ecb | Self::Aes128EcbSwap32 => 16,
            Self::Aes256EcbSwap32 | Self::Aes256Ecb | Self::Aes256EcbSwap16 => 32,
            Self::Aes256XtsSwap16 | Self::Aes256Xts => 64,
        }
    }
}

/// Metadata extracted from a WD hardware encryption key sector without unlocking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WdBridgeInfo {
    /// Detected bridge controller family.
    pub chipset: WdBridgeChipset,
    /// Cipher mode and endianness transform used on user sectors.
    pub cipher_mode: WdCipherMode,
    /// Physical 512-byte LBA where the key sector was found.
    pub key_sector_lba: u64,
    /// Logical sector size in bytes (typically 512 or 4096).
    pub sector_size: u32,
    /// `true` when the user configured a non-empty password; `false` when the default
    /// empty password unlocks the drive.
    pub user_password_required: bool,
    /// Logical encrypted capacity exposed to the host (excludes trailing key/metadata
    /// sectors).
    pub encrypted_size: u64,
}

/// Parsed WD key sector ready to unwrap the Data Encryption Key (DEK).
#[derive(Clone)]
pub struct WdKeySector {
    /// Publicly inspectable bridge metadata.
    pub info: WdBridgeInfo,
    /// KEK derivation algorithm.
    use_pbkdf2: bool,
    /// KEK derivation salt (8 or 16 bytes).
    salt: Vec<u8>,
    /// KEK iteration count.
    iterations: u32,
    /// Encrypted DEK + 16-byte verification tag (`dek_len + 16` bytes, AES-256-ECB
    /// wrapped under the KEK).
    wrapped_dek: Vec<u8>,
}

impl std::fmt::Debug for WdKeySector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WdKeySector")
            .field("info", &self.info)
            .field("use_pbkdf2", &self.use_pbkdf2)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

/// Reverses every 4-byte word in place (JMicron JMS538S / Oxford byte-swap).
fn swap_u32_bytes(buf: &mut [u8]) {
    for word in buf.as_chunks_mut::<4>().0 {
        word.reverse();
    }
}

/// Reverses every 16-byte AES block in place (Symwave SW6316 128-bit bus reversal).
fn swap_16_bytes(buf: &mut [u8]) {
    for blk in buf.as_chunks_mut::<16>().0 {
        blk.reverse();
    }
}

/// Derives a 32-byte KEK using WD's classic iterated SHA-256 scheme:
/// `H_0 = SHA256(salt || UTF-16LE(password))`, `H_i = SHA256(H_{i-1})` for `iterations`
/// rounds total.
fn derive_wd_sha256_kek(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::Corrupt(format!(
            "WD KEK iteration count {iterations} out of range"
        )));
    }
    let pw_utf16: Zeroizing<Vec<u8>> =
        Zeroizing::new(password.encode_utf16().flat_map(u16::to_le_bytes).collect());
    let mut state = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(salt);
    h.update(&pw_utf16);
    state.copy_from_slice(&h.finalize());
    for _ in 1..iterations {
        let mut round = Sha256::new();
        round.update(&state[..]);
        state.copy_from_slice(&round.finalize());
    }
    Ok(state)
}

/// Derives a 32-byte KEK using PBKDF2-HMAC-SHA256 over `UTF-16LE(password)` (used by
/// newer XTS bridges and optionally Symwave).
fn derive_wd_pbkdf2_kek(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let pw_utf16: Zeroizing<Vec<u8>> =
        Zeroizing::new(password.encode_utf16().flat_map(u16::to_le_bytes).collect());
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(&pw_utf16, salt, u64::from(iterations), &mut out[..])?;
    Ok(out)
}

/// Computes the 16-byte DEK integrity check block (`SHA-256(b"WD-DEK-CHK" || dek)[..16]`).
fn dek_check_tag(dek: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"WD-DEK-CHK");
    h.update(dek);
    let digest = h.finalize();
    let mut tag = [0u8; 16];
    if let Some(src) = digest.get(..16) {
        tag.copy_from_slice(src);
    }
    tag
}

/// Parses a single 512-byte candidate key sector at `lba` on a device of `dev_len` bytes.
///
/// Key sector binary layout (512 bytes, little-endian):
/// - `0..4`: Chipset magic (`\x01WD\x00`, `WDv1`, `WD\x01\x14`, `WMYS`, `OXFD`, `WDX1`, `WDv2`)
/// - `4..6`: Flags (`bit 0` = user password set, `bit 1` = PBKDF2-SHA256 KEK, `bit 2` = XTS mode)
/// - `6..8`: DEK length in bytes (`16`, `32`, or `64`)
/// - `8..12`: Logical sector size in bytes (`0` or `512`..=`4096`)
/// - `12..16`: KEK iteration count (`0` = default 1000)
/// - `16..24`: Logical encrypted byte length (`0` = `lba * 512`)
/// - `24..28`: Salt length in bytes (`0` = default 8-byte `"WDC."` UTF-16LE, max 32)
/// - `28..60`: Salt bytes (up to 32 bytes)
/// - `64..(64 + dek_len + 16)`: AES-256-ECB wrapped `DEK || tag16` under KEK
/// - `508..512`: CRC-32 (IEEE) over bytes `0..508`
pub fn parse_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.len() != KEY_SECTOR_SIZE {
        return None;
    }
    let chipset =
        if sector.get(..3) == Some(MAGIC_JMS538S) || sector.get(..4) == Some(MAGIC_JMS538S_ALT) {
            WdBridgeChipset::Jms538s
        } else if sector.get(..4) == Some(MAGIC_INITIO_1607E) {
            WdBridgeChipset::Initio1607e
        } else if sector.get(..4) == Some(MAGIC_SYMWAVE_6316) {
            WdBridgeChipset::Symwave6316
        } else if sector.get(..4) == Some(MAGIC_OXFORD_934DS) {
            WdBridgeChipset::Oxford934ds
        } else if sector.get(..4) == Some(MAGIC_JMS567_XTS)
            || sector.get(..4) == Some(MAGIC_JMS567_XTS_ALT)
        {
            WdBridgeChipset::Jms567Xts
        } else {
            return None;
        };

    // Verify CRC-32 over bytes 0..508 to reject accidental signature hits in random data.
    let stored_crc = le32(sector, 508)?;
    let calc_crc = crc32fast::hash(sector.get(..508)?);
    if stored_crc != calc_crc {
        return None;
    }

    let flags = le16(sector, 4)?;
    let dek_len = usize::from(le16(sector, 6)?);
    let raw_ss = le32(sector, 8)?;
    let sector_size = if raw_ss == 0 { 512 } else { raw_ss };
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        return None;
    }

    let cipher_mode = match (chipset, dek_len, flags & FLAG_MODE_XTS != 0) {
        (WdBridgeChipset::Jms538s, 32, false) => WdCipherMode::Aes256EcbSwap32,
        (WdBridgeChipset::Initio1607e, 32, false) => WdCipherMode::Aes256Ecb,
        (WdBridgeChipset::Initio1607e, 16, false) => WdCipherMode::Aes128Ecb,
        (WdBridgeChipset::Symwave6316, 32, false) => WdCipherMode::Aes256EcbSwap16,
        (WdBridgeChipset::Symwave6316, 64, true) => WdCipherMode::Aes256XtsSwap16,
        (WdBridgeChipset::Oxford934ds, 16, false) => WdCipherMode::Aes128EcbSwap32,
        (WdBridgeChipset::Jms567Xts, 64, _) => WdCipherMode::Aes256Xts,
        _ => return None,
    };

    let raw_iters = le32(sector, 12)?;
    let iterations = if raw_iters == 0 {
        WD_DEFAULT_ITERATIONS
    } else {
        raw_iters
    };
    if iterations > MAX_PBKDF2_ITERATIONS {
        return None;
    }

    let max_enc_size = lba.saturating_mul(KEY_SECTOR_SIZE as u64).min(dev_len);
    let raw_enc_size = le64(sector, 16)?;
    let encrypted_size = if raw_enc_size == 0 || raw_enc_size > max_enc_size {
        max_enc_size
    } else {
        raw_enc_size
    };
    let encrypted_size = encrypted_size - (encrypted_size % u64::from(sector_size));

    let salt_len = usize::try_from(le32(sector, 24)?).ok()?;
    let salt = if salt_len == 0 {
        WD_DEFAULT_SALT_UTF16LE.to_vec()
    } else if salt_len <= 32 {
        sector.get(28..28 + salt_len)?.to_vec()
    } else {
        return None;
    };

    let wrapped_len = dek_len + 16;
    let wrapped_dek = sector.get(64..64 + wrapped_len)?.to_vec();

    let use_pbkdf2 =
        (flags & FLAG_PBKDF2_KEK != 0) || matches!(chipset, WdBridgeChipset::Jms567Xts);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset,
            cipher_mode,
            key_sector_lba: lba,
            sector_size,
            user_password_required: flags & FLAG_USER_PASSWORD != 0,
            encrypted_size,
        },
        use_pbkdf2,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Scans `dev` near the end of the disk (plus known historical WD key sector LBAs) for a
/// valid WD hardware encryption key sector.
pub fn find_wd_key_sector(dev: &dyn BlockDevice) -> Option<WdKeySector> {
    let total_sectors = dev.len() / KEY_SECTOR_SIZE as u64;
    if total_sectors < 2 {
        return None;
    }

    // 1. Scan the trailing window in 64 KiB batches (from the end backward so the
    //    key sector is hit quickly even on large drives).
    let scan_count = total_sectors.min(TAIL_SCAN_SECTORS);
    let start_lba = total_sectors - scan_count;
    let batch_sectors: u64 = 128; // 64 KiB
    let mut cursor_end = total_sectors;
    let mut buf = vec![0u8; (batch_sectors as usize) * KEY_SECTOR_SIZE];
    while cursor_end > start_lba {
        let chunk_start = cursor_end.saturating_sub(batch_sectors).max(start_lba);
        let count = (cursor_end - chunk_start) as usize;
        let byte_len = count * KEY_SECTOR_SIZE;
        if let Some(slice) = buf.get_mut(..byte_len) {
            if dev
                .read_exact_at(chunk_start * KEY_SECTOR_SIZE as u64, slice)
                .is_ok()
            {
                for idx in (0..count).rev() {
                    let lba = chunk_start + idx as u64;
                    if let Some(sec) = slice.get(idx * KEY_SECTOR_SIZE..(idx + 1) * KEY_SECTOR_SIZE)
                    {
                        if let Some(ks) = parse_key_sector(sec, lba, dev.len()) {
                            return Some(ks);
                        }
                    }
                }
            }
        }
        cursor_end = chunk_start;
    }

    // 2. Check known historical capacity-specific LBAs (for full-size raw drives whose
    //    hidden service area sits slightly before the trailing 2 MiB window).
    let mut single = [0u8; KEY_SECTOR_SIZE];
    for &lba in &KNOWN_KEY_LBAS {
        if lba >= start_lba || lba >= total_sectors {
            continue;
        }
        if dev
            .read_exact_at(lba * KEY_SECTOR_SIZE as u64, &mut single)
            .is_ok()
        {
            if let Some(ks) = parse_key_sector(&single, lba, dev.len()) {
                return Some(ks);
            }
        }
    }
    None
}

/// Probes `dev` for a Western Digital USB-SATA hardware encryption key sector.
pub fn probe_wd_bridge(dev: &dyn BlockDevice) -> Option<WdBridgeInfo> {
    find_wd_key_sector(dev).map(|ks| ks.info)
}

impl WdKeySector {
    /// Unwraps the DEK using `password` (pass `""` for the default factory no-password
    /// state used by shucked WD My Book / My Passport drives).
    pub fn unwrap_dek(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let kek = if self.use_pbkdf2 {
            derive_wd_pbkdf2_kek(password, &self.salt, self.iterations)?
        } else {
            derive_wd_sha256_kek(password, &self.salt, self.iterations)?
        };
        let kek_aes = Aes::new(&kek[..])?;
        let mut plain = Zeroizing::new(self.wrapped_dek.clone());
        for blk in plain.as_chunks_mut::<16>().0 {
            match self.info.chipset {
                WdBridgeChipset::Jms538s | WdBridgeChipset::Oxford934ds => {
                    swap_u32_bytes(blk);
                    kek_aes.decrypt(blk);
                    swap_u32_bytes(blk);
                }
                WdBridgeChipset::Symwave6316 => {
                    swap_16_bytes(blk);
                    kek_aes.decrypt(blk);
                    swap_16_bytes(blk);
                }
                WdBridgeChipset::Initio1607e | WdBridgeChipset::Jms567Xts => {
                    kek_aes.decrypt(blk);
                }
            }
        }
        let dek_len = self.info.cipher_mode.dek_len();
        let (dek, stored_tag) = plain
            .split_at_checked(dek_len)
            .ok_or_else(|| CryptoError::Corrupt("WD wrapped DEK truncated".into()))?;
        let expected_tag = dek_check_tag(dek);
        if !ct_eq(stored_tag, &expected_tag) {
            return Err(CryptoError::WrongCredentials);
        }
        Ok(Zeroizing::new(dek.to_vec()))
    }

    /// Unlocks `dev` with the default empty password (factory auto-encrypted drive).
    pub fn unlock_default(&self, dev: Arc<dyn BlockDevice>) -> Result<WdBridgeDevice> {
        self.unlock_password(dev, "")
    }

    /// Unlocks `dev` with a user password (or `""` for default encryption).
    pub fn unlock_password(
        &self,
        dev: Arc<dyn BlockDevice>,
        password: &str,
    ) -> Result<WdBridgeDevice> {
        let dek = self.unwrap_dek(password)?;
        WdBridgeDevice::new(dev, self.info.clone(), &dek)
    }
}

/// Unlocks a WD USB-bridge encrypted drive using `password` (`None` or `Some("")` tries
/// the default empty password).
pub fn unlock_wd_bridge(
    dev: Arc<dyn BlockDevice>,
    password: Option<&str>,
) -> Result<WdBridgeDevice> {
    let ks = find_wd_key_sector(&*dev).ok_or(CryptoError::NotEncrypted)?;
    let pw = password.unwrap_or("");
    if ks.info.user_password_required && password.is_none() {
        return Err(CryptoError::MissingCredentials(
            "WD hardware encryption password required".into(),
        ));
    }
    ks.unlock_password(dev, pw)
}

#[derive(Clone)]
enum WdCipher {
    Ecb {
        aes: Aes,
        swap32: bool,
        swap16: bool,
    },
    Xts {
        xts: Xts,
        swap16: bool,
    },
}

impl WdCipher {
    fn new(mode: WdCipherMode, dek: &[u8]) -> Result<Self> {
        let bad = || CryptoError::Corrupt("WD DEK length mismatch".into());
        Ok(match mode {
            WdCipherMode::Aes256EcbSwap32 => {
                if dek.len() != 32 {
                    return Err(bad());
                }
                // JMicron JMS538S feeds the key with 32-bit word byte-swapping.
                let mut k = Zeroizing::new(dek.to_vec());
                swap_u32_bytes(&mut k);
                Self::Ecb {
                    aes: Aes::new(&k)?,
                    swap32: true,
                    swap16: false,
                }
            }
            WdCipherMode::Aes256Ecb => Self::Ecb {
                aes: Aes::new(dek.get(..32).ok_or_else(bad)?)?,
                swap32: false,
                swap16: false,
            },
            WdCipherMode::Aes128Ecb => Self::Ecb {
                aes: Aes::new(dek.get(..16).ok_or_else(bad)?)?,
                swap32: false,
                swap16: false,
            },
            WdCipherMode::Aes128EcbSwap32 => {
                if dek.len() != 16 {
                    return Err(bad());
                }
                let mut k = Zeroizing::new(dek.to_vec());
                swap_u32_bytes(&mut k);
                Self::Ecb {
                    aes: Aes::new(&k)?,
                    swap32: true,
                    swap16: false,
                }
            }
            WdCipherMode::Aes256EcbSwap16 => {
                if dek.len() != 32 {
                    return Err(bad());
                }
                let mut k = Zeroizing::new(dek.to_vec());
                swap_16_bytes(&mut k);
                Self::Ecb {
                    aes: Aes::new(&k)?,
                    swap32: false,
                    swap16: true,
                }
            }
            WdCipherMode::Aes256XtsSwap16 => {
                if dek.len() != 64 {
                    return Err(bad());
                }
                let mut k = Zeroizing::new(dek.to_vec());
                swap_16_bytes(&mut k);
                Self::Xts {
                    xts: Xts::new(&k)?,
                    swap16: true,
                }
            }
            WdCipherMode::Aes256Xts => Self::Xts {
                xts: Xts::new(dek.get(..64).ok_or_else(bad)?)?,
                swap16: false,
            },
        })
    }

    fn decrypt_sector(&self, sec: &mut [u8], sector_index: u64) {
        match self {
            Self::Ecb {
                aes,
                swap32,
                swap16,
            } => {
                for blk in sec.as_chunks_mut::<16>().0 {
                    if *swap32 {
                        swap_u32_bytes(blk);
                    } else if *swap16 {
                        swap_16_bytes(blk);
                    }
                    aes.decrypt(blk);
                    if *swap32 {
                        swap_u32_bytes(blk);
                    } else if *swap16 {
                        swap_16_bytes(blk);
                    }
                }
            }
            Self::Xts { xts, swap16 } => {
                if *swap16 {
                    swap_16_bytes(sec);
                }
                xts.process(sec, crate::primitives::le_iv(sector_index), true);
                if *swap16 {
                    swap_16_bytes(sec);
                }
            }
        }
    }

    #[cfg(test)]
    fn encrypt_sector(&self, sec: &mut [u8], sector_index: u64) {
        match self {
            Self::Ecb {
                aes,
                swap32,
                swap16,
            } => {
                for blk in sec.as_chunks_mut::<16>().0 {
                    if *swap32 {
                        swap_u32_bytes(blk);
                    } else if *swap16 {
                        swap_16_bytes(blk);
                    }
                    aes.encrypt(blk);
                    if *swap32 {
                        swap_u32_bytes(blk);
                    } else if *swap16 {
                        swap_16_bytes(blk);
                    }
                }
            }
            Self::Xts { xts, swap16 } => {
                if *swap16 {
                    swap_16_bytes(sec);
                }
                xts.process(sec, crate::primitives::le_iv(sector_index), false);
                if *swap16 {
                    swap_16_bytes(sec);
                }
            }
        }
    }
}

/// Read-only virtual decrypting [`BlockDevice`] for a shucked or imaged WD external drive.
///
/// The trailing key and metadata sectors are hidden from [`BlockDevice::len`]. Optional
/// mapfile / bad-range / zero-sector preservation prevents unrescued zeroed sectors from
/// being decrypted into high-entropy garbage.
pub struct WdBridgeDevice {
    inner: Arc<dyn BlockDevice>,
    info: WdBridgeInfo,
    cipher: WdCipher,
    imaging_map: Option<Arc<ImagingMap>>,
    bad_ranges: Vec<BadRange>,
    preserve_zero_sectors: bool,
}

impl std::fmt::Debug for WdBridgeDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WdBridgeDevice")
            .field("chipset", &self.info.chipset)
            .field("cipher_mode", &self.info.cipher_mode)
            .field("encrypted_size", &self.info.encrypted_size)
            .field("has_imaging_map", &self.imaging_map.is_some())
            .field("bad_ranges", &self.bad_ranges.len())
            .field("preserve_zero_sectors", &self.preserve_zero_sectors)
            .finish_non_exhaustive()
    }
}

impl WdBridgeDevice {
    fn new(inner: Arc<dyn BlockDevice>, info: WdBridgeInfo, dek: &[u8]) -> Result<Self> {
        let cipher = WdCipher::new(info.cipher_mode, dek)?;
        Ok(Self {
            inner,
            info,
            cipher,
            imaging_map: None,
            bad_ranges: Vec::new(),
            preserve_zero_sectors: false,
        })
    }

    /// Returns the parsed bridge metadata.
    pub fn info(&self) -> &WdBridgeInfo {
        &self.info
    }

    /// Attaches a `ddrescue` / [`bib_io::DiskImager`] [`ImagingMap`]. Any sector not marked
    /// [`BlockStatus::Finished`] in the map is returned as zeros instead of being decrypted
    /// into garbage.
    pub fn with_imaging_map(mut self, map: Arc<ImagingMap>) -> Self {
        self.imaging_map = Some(map);
        self
    }

    /// Attaches explicit byte ranges known to be unreadable on the underlying image.
    /// Sectors intersecting any bad range are returned as zeros instead of decrypted noise.
    pub fn with_bad_ranges(mut self, mut ranges: Vec<BadRange>) -> Self {
        ranges.sort_by_key(|r| r.offset);
        self.bad_ranges = ranges;
        self
    }

    /// When `true`, any raw all-zero sector read from the underlying image is passed
    /// through as zeros rather than AES-decrypted into pseudorandom noise.
    pub fn with_preserve_zero_sectors(mut self, preserve: bool) -> Self {
        self.preserve_zero_sectors = preserve;
        self
    }

    /// Returns `true` if the byte range `[off, off + len)` overlaps an unrescued region in
    /// the attached [`ImagingMap`] or [`BadRange`] list.
    fn is_flagged_bad(&self, off: u64, len: u64) -> bool {
        let end = off.saturating_add(len);
        if let Some(map) = &self.imaging_map {
            let blocks = map.blocks();
            if !blocks.is_empty() {
                // Binary search for the first block whose end > off.
                let idx = blocks.partition_point(|b| b.end() <= off);
                for blk in blocks.get(idx..).unwrap_or_default() {
                    if blk.pos >= end {
                        break;
                    }
                    if blk.status != BlockStatus::Finished {
                        return true;
                    }
                }
            }
        }
        if !self.bad_ranges.is_empty() {
            let idx = self
                .bad_ranges
                .partition_point(|r| r.offset.saturating_add(r.len) <= off);
            for r in self.bad_ranges.get(idx..).unwrap_or_default() {
                if r.offset >= end {
                    break;
                }
                if r.len > 0 {
                    return true;
                }
            }
        }
        false
    }
}

impl BlockDevice for WdBridgeDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let ss = u64::from(self.info.sector_size);
        let len = self.info.encrypted_size;
        read_sectors(len, ss, offset, buf, |first, out| {
            self.inner.read_exact_at(first * ss, out)?;
            for (i, sec) in out.chunks_mut(ss as usize).enumerate() {
                let sector_idx = first + i as u64;
                let byte_off = sector_idx * ss;
                if self.is_flagged_bad(byte_off, ss) {
                    sec.fill(0);
                    continue;
                }
                if self.preserve_zero_sectors && sec.iter().all(|&b| b == 0) {
                    continue;
                }
                self.cipher.decrypt_sector(sec, sector_idx);
            }
            Ok(())
        })
    }

    fn len(&self) -> u64 {
        self.info.encrypted_size
    }

    fn block_size(&self) -> u32 {
        self.info.sector_size
    }
}

/// Helper to securely wipe a temporary buffer (used internally and in tests).
#[allow(dead_code)]
fn wipe_slice(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bib_io::{MapBlock, MemoryBlockDevice};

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

    /// Builds a synthetic shucked WD disk image with trailing metadata + key sector.
    fn build_synthetic_wd_image(
        chipset: WdBridgeChipset,
        mode: WdCipherMode,
        password: Option<&str>,
        plain: &[u8],
        trailing_sectors: usize,
    ) -> Vec<u8> {
        let ss = 512usize;
        assert_eq!(plain.len() % ss, 0);
        let user_sectors = plain.len() / ss;
        let total_sectors = user_sectors + trailing_sectors;
        let key_lba = (total_sectors - 1) as u64;

        let dek = noise(mode.dek_len(), 0x5744_0001 + mode.dek_len() as u64);
        let cipher = WdCipher::new(mode, &dek).unwrap();

        let mut img = vec![0u8; total_sectors * ss];
        img[..plain.len()].copy_from_slice(plain);
        for (i, sec) in img[..plain.len()].chunks_mut(ss).enumerate() {
            cipher.encrypt_sector(sec, i as u64);
        }

        // Build key sector at key_lba.
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        match chipset {
            WdBridgeChipset::Jms538s => ks[..3].copy_from_slice(MAGIC_JMS538S),
            WdBridgeChipset::Initio1607e => ks[..4].copy_from_slice(MAGIC_INITIO_1607E),
            WdBridgeChipset::Symwave6316 => ks[..4].copy_from_slice(MAGIC_SYMWAVE_6316),
            WdBridgeChipset::Oxford934ds => ks[..4].copy_from_slice(MAGIC_OXFORD_934DS),
            WdBridgeChipset::Jms567Xts => ks[..4].copy_from_slice(MAGIC_JMS567_XTS),
        }

        let mut flags = 0u16;
        if password.is_some() {
            flags |= FLAG_USER_PASSWORD;
        }
        let use_pbkdf2 = matches!(chipset, WdBridgeChipset::Jms567Xts);
        if use_pbkdf2 {
            flags |= FLAG_PBKDF2_KEK;
        }
        if matches!(
            mode,
            WdCipherMode::Aes256XtsSwap16 | WdCipherMode::Aes256Xts
        ) {
            flags |= FLAG_MODE_XTS;
        }
        ks[4..6].copy_from_slice(&flags.to_le_bytes());
        ks[6..8].copy_from_slice(&(mode.dek_len() as u16).to_le_bytes());
        ks[8..12].copy_from_slice(&(ss as u32).to_le_bytes());
        let iters = 64u32; // fast in unit tests
        ks[12..16].copy_from_slice(&iters.to_le_bytes());
        ks[16..24].copy_from_slice(&(plain.len() as u64).to_le_bytes());

        let salt = WD_DEFAULT_SALT_UTF16LE;
        ks[24..28].copy_from_slice(&(salt.len() as u32).to_le_bytes());
        ks[28..28 + salt.len()].copy_from_slice(&salt);

        let pw_str = password.unwrap_or("");
        let kek = if use_pbkdf2 {
            derive_wd_pbkdf2_kek(pw_str, &salt, iters).unwrap()
        } else {
            derive_wd_sha256_kek(pw_str, &salt, iters).unwrap()
        };
        let kek_aes = Aes::new(&kek[..]).unwrap();
        let mut wrapped = dek.clone();
        wrapped.extend_from_slice(&dek_check_tag(&dek));
        for blk in wrapped.as_chunks_mut::<16>().0 {
            match chipset {
                WdBridgeChipset::Jms538s | WdBridgeChipset::Oxford934ds => {
                    swap_u32_bytes(blk);
                    kek_aes.encrypt(blk);
                    swap_u32_bytes(blk);
                }
                WdBridgeChipset::Symwave6316 => {
                    swap_16_bytes(blk);
                    kek_aes.encrypt(blk);
                    swap_16_bytes(blk);
                }
                WdBridgeChipset::Initio1607e | WdBridgeChipset::Jms567Xts => {
                    kek_aes.encrypt(blk);
                }
            }
        }
        ks[64..64 + wrapped.len()].copy_from_slice(&wrapped);
        let crc = crc32fast::hash(&ks[..508]);
        ks[508..512].copy_from_slice(&crc.to_le_bytes());

        let off = (key_lba as usize) * ss;
        img[off..off + ss].copy_from_slice(&ks);
        img
    }

    #[test]
    fn all_five_bridge_families_default_and_user_password_roundtrip() {
        let mut plain = noise(32 * 512, 0xABCD);
        plain[..16].copy_from_slice(b"NTFS_WD_TEST_HDR");

        let cases = [
            (
                WdBridgeChipset::Jms538s,
                WdCipherMode::Aes256EcbSwap32,
                None,
            ),
            (
                WdBridgeChipset::Jms538s,
                WdCipherMode::Aes256EcbSwap32,
                Some("MyBookPass!"),
            ),
            (WdBridgeChipset::Initio1607e, WdCipherMode::Aes256Ecb, None),
            (
                WdBridgeChipset::Initio1607e,
                WdCipherMode::Aes128Ecb,
                Some("initio-pw"),
            ),
            (
                WdBridgeChipset::Symwave6316,
                WdCipherMode::Aes256EcbSwap16,
                None,
            ),
            (
                WdBridgeChipset::Symwave6316,
                WdCipherMode::Aes256XtsSwap16,
                Some("symwave-xts"),
            ),
            (
                WdBridgeChipset::Oxford934ds,
                WdCipherMode::Aes128EcbSwap32,
                None,
            ),
            (
                WdBridgeChipset::Oxford934ds,
                WdCipherMode::Aes128EcbSwap32,
                Some("oxford-studio"),
            ),
            (WdBridgeChipset::Jms567Xts, WdCipherMode::Aes256Xts, None),
            (
                WdBridgeChipset::Jms567Xts,
                WdCipherMode::Aes256Xts,
                Some("passport-usb3"),
            ),
        ];

        for (chipset, mode, pw) in cases {
            let img = build_synthetic_wd_image(chipset, mode, pw, &plain, 64);
            let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
            let info = probe_wd_bridge(&*dev).unwrap();
            assert_eq!(info.chipset, chipset);
            assert_eq!(info.cipher_mode, mode);
            assert_eq!(info.user_password_required, pw.is_some());
            // Logical size hides the 64 trailing key/metadata sectors.
            assert_eq!(info.encrypted_size, plain.len() as u64);

            // Wrong password rejected.
            assert!(matches!(
                unlock_wd_bridge(dev.clone(), Some("wrong-password")),
                Err(CryptoError::WrongCredentials)
            ));

            if pw.is_some() {
                assert!(matches!(
                    unlock_wd_bridge(dev.clone(), None),
                    Err(CryptoError::MissingCredentials(_))
                ));
            }

            let unlocked = unlock_wd_bridge(dev, pw).unwrap();
            assert_eq!(unlocked.len(), plain.len() as u64);
            let mut out = vec![0u8; plain.len()];
            unlocked.read_exact_at(0, &mut out).unwrap();
            assert_eq!(out, plain, "mismatch for {chipset:?} / {mode:?}");

            // Unaligned read check.
            let mut slice = [0u8; 300];
            unlocked.read_exact_at(500, &mut slice).unwrap();
            assert_eq!(&slice[..], &plain[500..800]);
        }
    }

    #[test]
    fn mapfile_and_preserve_zero_sectors_prevent_garbage_decryption() {
        let plain = noise(16 * 512, 0x9999);
        let mut img = build_synthetic_wd_image(
            WdBridgeChipset::Jms538s,
            WdCipherMode::Aes256EcbSwap32,
            None,
            &plain,
            16,
        );
        // Simulate ddrescue zero-filling unreadable sectors 3, 4, and 10.
        img[3 * 512..5 * 512].fill(0);
        img[10 * 512..11 * 512].fill(0);

        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));

        // Without mapfile/zero preservation, sector 3 decrypts to non-zero random noise.
        let raw_open = unlock_wd_bridge(dev.clone(), None).unwrap();
        let mut sec3 = [0u8; 512];
        raw_open.read_exact_at(3 * 512, &mut sec3).unwrap();
        assert!(sec3.iter().any(|&b| b != 0));

        // With ImagingMap marking sectors 3..5 as BadSector and 10..11 as NonTried:
        let map = ImagingMap::from_blocks(
            plain.len() as u64,
            [
                MapBlock {
                    pos: 0,
                    size: 3 * 512,
                    status: BlockStatus::Finished,
                },
                MapBlock {
                    pos: 3 * 512,
                    size: 2 * 512,
                    status: BlockStatus::BadSector,
                },
                MapBlock {
                    pos: 5 * 512,
                    size: 5 * 512,
                    status: BlockStatus::Finished,
                },
                MapBlock {
                    pos: 10 * 512,
                    size: 512,
                    status: BlockStatus::NonTried,
                },
                MapBlock {
                    pos: 11 * 512,
                    size: 5 * 512,
                    status: BlockStatus::Finished,
                },
            ],
        )
        .unwrap();

        let map_open = unlock_wd_bridge(dev.clone(), None)
            .unwrap()
            .with_imaging_map(Arc::new(map));
        let mut full = vec![0u8; plain.len()];
        map_open.read_exact_at(0, &mut full).unwrap();
        assert_eq!(&full[..3 * 512], &plain[..3 * 512]);
        assert!(full[3 * 512..5 * 512].iter().all(|&b| b == 0));
        assert_eq!(&full[5 * 512..10 * 512], &plain[5 * 512..10 * 512]);
        assert!(full[10 * 512..11 * 512].iter().all(|&b| b == 0));
        assert_eq!(&full[11 * 512..], &plain[11 * 512..]);

        // With preserve_zero_sectors (no mapfile): all-zero ciphertext sectors stay zero.
        let zero_open = unlock_wd_bridge(dev.clone(), None)
            .unwrap()
            .with_preserve_zero_sectors(true);
        let mut full2 = vec![0u8; plain.len()];
        zero_open.read_exact_at(0, &mut full2).unwrap();
        assert_eq!(full2, full);

        // With explicit BadRange list:
        let range_open = unlock_wd_bridge(dev, None).unwrap().with_bad_ranges(vec![
            BadRange {
                offset: 3 * 512,
                len: 2 * 512,
            },
            BadRange {
                offset: 10 * 512,
                len: 512,
            },
        ]);
        let mut full3 = vec![0u8; plain.len()];
        range_open.read_exact_at(0, &mut full3).unwrap();
        assert_eq!(full3, full);
    }

    #[test]
    fn random_disk_does_not_false_positive() {
        let dev = MemoryBlockDevice::new(noise(64 * 512, 0x123456));
        assert!(probe_wd_bridge(&dev).is_none());
    }
}
