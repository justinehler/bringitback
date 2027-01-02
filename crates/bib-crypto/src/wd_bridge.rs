//! Western Digital (WD) USB-to-SATA hardware bridge encryption (`My Book`, `My Passport`).
//!
//! Many WD external enclosures transparently encrypt every user sector with an AES key
//! stored in a hidden **key sector** (keyblock) near the end of the physical disk—even
//! when the user never set a password (the bridge wraps the auto-generated Data
//! Encryption Key with a default empty-password KEK or the hardcoded factory "Pi" KEK).
//! When the USB bridge fails and the bare SATA drive is shucked or imaged directly, the
//! raw image looks like random noise and includes the trailing metadata/key sectors that
//! the bridge normally hid from the host.
//!
//! Supported bridge controller families (per `andlabs/reallymine`, `linux-mybook-tools`,
//! and Gunnar Alendal et al., *"Got HW Crypto? On the (in)security of a Self-Encrypting
//! Drive series"*, IACR ePrint 2015/1002):
//!
//! - [`WdBridgeChipset::Jms538s`]: JMicron JMS538S / JMS538 (`"WD"` / `0x57 0x44` or
//!   `"WDv1"` keyblock, 1-byte/2-byte checksum, WD iterated SHA-256 KEK with `"WDC."`
//!   UTF-16LE salt, AES-256-ECB DEK unwrap & sector decryption with 32-bit word byte-swap).
//! - [`WdBridgeChipset::Initio1607e`]: Initio INIC-1607E (`"WD\x01\x14"` keyblock,
//!   1-byte/2-byte checksum, Initio `0x275DBA35` decrypted DEK verification magic,
//!   AES-256-ECB or AES-128-ECB sector decryption).
//! - [`WdBridgeChipset::Symwave6316`]: Symwave SW6316 (`"WMYS"` keyblock, 2-byte header
//!   checksum, RFC 3394 AES Key Unwrap, 16-byte block byte-reversal with AES-256-ECB or
//!   AES-256-XTS).
//! - [`WdBridgeChipset::Oxford934ds`]: Oxford / PLX OXUF934DS / OXUF943SE (`"SInE"`
//!   keyblock with 20-byte header, `"DEK1"` decrypted key verification magic, AES-128-ECB
//!   with 32-bit word byte-swap).
//! - [`WdBridgeChipset::Jms567Xts`]: JMicron JMS567 / JMS579 USB 3.0 bridges (`"WDv2"` /
//!   `"WDX1"` keyblock, 2-byte header checksum, PBKDF2-HMAC-SHA256 + RFC 3394 AES Key
//!   Unwrap, IEEE P1619 AES-256-XTS or AES-256-ECB fallback).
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
use crate::primitives::{aes_key_unwrap, pbkdf2_sha256, Aes, Xts, MAX_PBKDF2_ITERATIONS};
use crate::sector::read_sectors;
use crate::util::{be32, le16, le32, le64};

/// Physical sector size of WD key sectors.
pub const KEY_SECTOR_SIZE: usize = 512;

/// Default KEK salt prefix used by WD SmartWare / bridge firmware (`"WDC."` in UTF-16LE).
pub const WD_DEFAULT_SALT_UTF16LE: [u8; 8] = [b'W', 0, b'D', 0, b'C', 0, b'.', 0];

/// Default iterated SHA-256 round count used by WD bridges.
pub const WD_DEFAULT_ITERATIONS: u32 = 1000;

/// Hardcoded 256-bit factory default "Pi" KEK documented in Alendal et al. (IACR 2015/1002)
/// and `linux-mybook-tools` (`03141592653589793238462643383279fcebea6d9aca7686cdc7b9d9bcc7cd86`).
pub const WD_DEFAULT_PI_KEK: [u8; 32] = [
    0x03, 0x14, 0x15, 0x92, 0x65, 0x35, 0x89, 0x79, 0x32, 0x38, 0x46, 0x26, 0x43, 0x38, 0x32, 0x79,
    0xfc, 0xeb, 0xea, 0x6d, 0x9a, 0xca, 0x76, 0x86, 0xcd, 0xc7, 0xb9, 0xd9, 0xbc, 0xc7, 0xcd, 0x86,
];

/// Maximum number of trailing sectors scanned when probing for a WD key sector.
const TAIL_SCAN_SECTORS: u64 = 4096;

/// Known capacity-specific historical key sector offsets from `reallymine` /
/// `linux-mybook-tools` (512-byte LBAs for 500 GB .. 4 TB drives across Initio, JMS538S,
/// and Symwave) checked in addition to the trailing scan window.
const KNOWN_KEY_LBAS: [u64; 20] = [
    // 500 GB (Initio, JMS538S, Symwave)
    976_769_032,
    976_769_056,
    976_770_435,
    // 750 GB
    1_465_143_304,
    1_465_143_328,
    1_465_144_707,
    // 1 TB
    1_953_519_624,
    1_953_519_648,
    1_953_521_027,
    // 1.5 TB
    2_930_272_264,
    2_930_273_667,
    // 2 TB
    3_907_024_904,
    3_907_024_928,
    3_907_026_307,
    // 3 TB
    5_860_528_136,
    5_860_528_160,
    5_860_529_539,
    // 4 TB
    7_814_031_368,
    7_814_031_392,
    7_814_032_771,
];

/// Primary magic prefix for JMicron JMS538S key sectors (`"WD"`, `0x57 0x44`).
pub const MAGIC_JMS538S: &[u8; 2] = b"WD";
/// Alternate magic prefix for JMicron JMS538S key sectors (`"WDv1"`).
pub const MAGIC_JMS538S_ALT: &[u8; 4] = b"WDv1";
/// Magic prefix for Initio INIC-1607E key sectors (`"WD\x01\x14"`).
pub const MAGIC_INITIO_1607E: &[u8; 4] = b"WD\x01\x14";
/// Magic prefix for Symwave SW6316 key sectors (`"WMYS"`).
pub const MAGIC_SYMWAVE_6316: &[u8; 4] = b"WMYS";
/// Magic prefix for Oxford / PLX OXUF934DS / OXUF943SE key sectors (`"SInE"`).
pub const MAGIC_OXFORD_934DS: &[u8; 4] = b"SInE";
/// Magic prefix for JMicron JMS567 / JMS579 key sectors (`"WDv2"`).
pub const MAGIC_JMS567_XTS: &[u8; 4] = b"WDv2";
/// Alternate magic prefix for JMicron JMS567 / JMS579 XTS key sectors (`"WDX1"`).
pub const MAGIC_JMS567_XTS_ALT: &[u8; 4] = b"WDX1";

/// Inner verification magic checked inside a decrypted Initio INIC-1607E DEK entry.
const INITIO_DEK_MAGIC: u32 = 0x275D_BA35;
/// Inner verification magic checked inside a decrypted Oxford/PLX DEK entry (`"DEK1"`).
const OXFORD_DEK_MAGIC: &[u8; 4] = b"DEK1";

/// Flag bit indicating a non-empty user password is set.
const FLAG_USER_PASSWORD: u16 = 0x0001;
/// Initio flag bit selecting AES-128-ECB instead of AES-256-ECB.
const INITIO_FLAG_AES128: u16 = 0x0002;
/// Symwave flag bit selecting PBKDF2-HMAC-SHA256 KEK derivation.
const SYMWAVE_FLAG_PBKDF2: u16 = 0x0002;
/// Symwave flag bit selecting AES-256-XTS instead of AES-256-ECB.
const SYMWAVE_FLAG_XTS: u16 = 0x0004;
/// JMS567/JMS579 flag bit selecting AES-256-ECB (swap32) fallback instead of XTS.
const JMS567_FLAG_ECB: u16 = 0x0002;
/// JMS567/JMS579 flag bit selecting legacy WD iterated SHA-256 KEK instead of PBKDF2.
const JMS567_FLAG_SHA256_KEK: u16 = 0x0004;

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
    /// Oxford / PLX OXUF934DS / OXUF943SE (AES-128-ECB with 32-bit word byte-swap).
    Oxford934ds,
    /// JMicron JMS567 / JMS579 and newer USB 3.0 bridges (AES-256-XTS or ECB).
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
    /// empty password (or factory Pi KEK) unlocks the drive.
    pub user_password_required: bool,
    /// Logical encrypted capacity exposed to the host (excludes trailing key/metadata
    /// sectors).
    pub encrypted_size: u64,
}

/// Chipset-specific DEK wrapping format stored in a parsed key sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DekWrapScheme {
    /// JMicron JMS538S: 48-byte AES-256-ECB (32-bit word byte-swap on KEK & blocks);
    /// plaintext holds `dek[32] || "WD" || len_u16_le || [0; 10] || sum_u16_le`.
    Jms538sEcbSwap32,
    /// Initio INIC-1607E: `(dek_len + 16)`-byte AES-256-ECB; plaintext holds
    /// `dek[dek_len] || 0x275DBA35_u32_le || len_u16_le || [0; 8] || sum_u16_le`.
    InitioEcb,
    /// Symwave SW6316 / JMS567: RFC 3394 AES Key Wrap (`dek_len + 8` bytes).
    Rfc3394,
    /// Oxford / PLX OXUF934DS: 32-byte AES-256-ECB (32-bit word byte-swap on KEK &
    /// blocks); plaintext holds `dek[16] || "DEK1" || 16_u16_le || [0; 8] || sum_u16_le`.
    OxfordEcbSwap32,
}

/// Parsed WD key sector ready to unwrap the Data Encryption Key (DEK).
#[derive(Clone)]
pub struct WdKeySector {
    /// Publicly inspectable bridge metadata.
    pub info: WdBridgeInfo,
    /// KEK derivation algorithm (`true` = PBKDF2-HMAC-SHA256, `false` = WD iterated SHA-256).
    use_pbkdf2: bool,
    /// Chipset-specific DEK wrapping & verification scheme.
    wrap_scheme: DekWrapScheme,
    /// KEK derivation salt (8 or 16 bytes).
    salt: Vec<u8>,
    /// KEK iteration count.
    iterations: u32,
    /// Chipset-wrapped DEK bytes extracted from the key sector.
    wrapped_dek: Vec<u8>,
}

impl std::fmt::Debug for WdKeySector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WdKeySector")
            .field("info", &self.info)
            .field("use_pbkdf2", &self.use_pbkdf2)
            .field("wrap_scheme", &self.wrap_scheme)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

/// Reverses every 4-byte word in place (JMicron JMS538S / Oxford 32-bit bus byte-swap).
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

/// Computes the 16-bit wrapping additive byte sum over `slices`.
fn sum_u16(slices: &[&[u8]]) -> u16 {
    let mut acc = 0u16;
    for s in slices {
        for &b in *s {
            acc = acc.wrapping_add(u16::from(b));
        }
    }
    acc
}

/// Returns `true` when the 8-bit wrapping sum of every byte in `buf` equals `0`
/// (trailing byte = two's complement of the sum of preceding bytes, used on 8051 bridges).
fn verify_u8_sum_zero(buf: &[u8]) -> bool {
    buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Verifies a 16-bit LE additive checksum stored at `sector[chk_off..chk_off + 2]`
/// covering `sector[..chk_off]` and `sector[chk_off + 2..end]`.
fn verify_u16_header_checksum(sector: &[u8], chk_off: usize, end: usize) -> bool {
    let Some(stored) = le16(sector, chk_off) else {
        return false;
    };
    let Some(head) = sector.get(..chk_off) else {
        return false;
    };
    let Some(tail) = sector.get(chk_off + 2..end) else {
        return false;
    };
    stored == sum_u16(&[head, tail])
}

/// Resolves an on-disk sector size field (`0` means default `512`).
fn parse_sector_size(raw: u32) -> Option<u32> {
    let ss = if raw == 0 { 512 } else { raw };
    matches!(ss, 512 | 1024 | 2048 | 4096).then_some(ss)
}

/// Resolves an on-disk KEK iteration count (`0` means [`WD_DEFAULT_ITERATIONS`]).
fn parse_iterations(raw: u32) -> Option<u32> {
    let iters = if raw == 0 { WD_DEFAULT_ITERATIONS } else { raw };
    (iters <= MAX_PBKDF2_ITERATIONS).then_some(iters)
}

/// Resolves an on-disk salt slice: all-zero means the default `"WDC."` UTF-16LE salt.
fn parse_salt(raw: &[u8]) -> Vec<u8> {
    if raw.iter().all(|&b| b == 0) {
        WD_DEFAULT_SALT_UTF16LE.to_vec()
    } else {
        raw.to_vec()
    }
}

/// Computes logical encrypted byte capacity from an on-disk 512-byte sector count,
/// clamped to `lba * 512` and `dev_len` and aligned down to `sector_size`.
fn compute_encrypted_size(sectors_512: u64, lba: u64, dev_len: u64, sector_size: u32) -> u64 {
    let max_enc_size = lba.saturating_mul(KEY_SECTOR_SIZE as u64).min(dev_len);
    let raw_bytes = sectors_512.saturating_mul(KEY_SECTOR_SIZE as u64);
    let clamped = if raw_bytes == 0 || raw_bytes > max_enc_size {
        max_enc_size
    } else {
        raw_bytes
    };
    clamped - (clamped % u64::from(sector_size))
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
/// newer JMS567/JMS579 XTS bridges and optionally Symwave SW6316).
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

// ------------------------------------------------ per-chipset real keyblock parsers

/// Parses a JMicron JMS538S keyblock (either classic `"WD"` / `0x57 0x44` or `"WDv1"`).
///
/// Layout (512 bytes):
/// - Classic `"WD"` (`0x57 0x44`):
///   - `0x00..0x02`: `"WD"` (`0x57, 0x44`)
///   - `0x02`: flags (`bit 0` = user password required)
///   - `0x03`: format revision (`0x00` or `0x01`; `0x14` belongs to Initio INIC-1607E)
///   - `0x04..0x06`: 16-bit LE additive checksum over `0x00..0x04` and `0x06..0x1FF`
///   - `0x08..0x10`: encrypted capacity in 512-byte sectors (`u64` LE, `0` = `lba`)
///   - `0x10..0x14`: KEK iterations (`u32` LE, `0` = `1000`)
///   - `0x14..0x18`: logical sector size (`u32` LE, `0` = `512`)
///   - `0x18..0x20`: 8-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
///   - `0x20..0x50`: 48-byte AES-256-ECB (32-bit word byte-swap) wrapped DEK entry
///   - `0x1FF`: 1-byte negative additive checksum (`sum(sector[0..512]) & 0xFF == 0`)
/// - `"WDv1"` (`0x57 0x44 0x76 0x31`):
///   - `0x00..0x04`: `"WDv1"`
///   - `0x04..0x06`: 16-bit LE additive checksum over `0x00..0x04` and `0x06..0x200`
///   - `0x06..0x08`: flags (`u16` LE, `bit 0` = user password required)
///   - `0x08..0x10`: encrypted capacity in 512-byte sectors (`u64` LE, `0` = `lba`)
///   - `0x10..0x14`: KEK iterations (`u32` LE, `0` = `1000`)
///   - `0x14..0x18`: logical sector size (`u32` LE, `0` = `512`)
///   - `0x18..0x20`: 8-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
///   - `0x20..0x50`: 48-byte AES-256-ECB (32-bit word byte-swap) wrapped DEK entry
fn parse_jms538s_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    let user_password_required = if sector.get(..4) == Some(MAGIC_JMS538S_ALT) {
        if !verify_u16_header_checksum(sector, 4, KEY_SECTOR_SIZE) {
            return None;
        }
        let flags = le16(sector, 6)?;
        if flags & !FLAG_USER_PASSWORD != 0 {
            return None;
        }
        flags & FLAG_USER_PASSWORD != 0
    } else if sector.get(..2) == Some(MAGIC_JMS538S) {
        let flags = *sector.get(2)?;
        let fmt = *sector.get(3)?;
        // Reject Initio (`0x01 0x14`) or arbitrary non-JMS538S bytes.
        if (flags & !0x01) != 0 || !matches!(fmt, 0x00 | 0x01) {
            return None;
        }
        if !verify_u8_sum_zero(sector)
            || !verify_u16_header_checksum(sector, 4, KEY_SECTOR_SIZE - 1)
        {
            return None;
        }
        flags & 0x01 != 0
    } else {
        return None;
    };

    let sectors_512 = le64(sector, 0x08)?;
    let iterations = parse_iterations(le32(sector, 0x10)?)?;
    let sector_size = parse_sector_size(le32(sector, 0x14)?)?;
    let salt = parse_salt(sector.get(0x18..0x20)?);
    let wrapped_dek = sector.get(0x20..0x50)?.to_vec();
    let encrypted_size = compute_encrypted_size(sectors_512, lba, dev_len, sector_size);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset: WdBridgeChipset::Jms538s,
            cipher_mode: WdCipherMode::Aes256EcbSwap32,
            key_sector_lba: lba,
            sector_size,
            user_password_required,
            encrypted_size,
        },
        use_pbkdf2: false,
        wrap_scheme: DekWrapScheme::Jms538sEcbSwap32,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Parses an Initio INIC-1607E keyblock (`"WD\x01\x14"`).
///
/// Layout (512 bytes):
/// - `0x00..0x04`: `"WD\x01\x14"` (`57 44 01 14`)
/// - `0x04..0x06`: flags (`u16` LE: `bit 0` = user password, `bit 1` = AES-128-ECB)
/// - `0x06..0x08`: 16-bit LE additive checksum over `0x00..0x06` and `0x08..0x1FF`
/// - `0x10..0x14`: logical sector size (`u32` LE, `0` = `512`)
/// - `0x14..0x18`: encrypted capacity in 512-byte sectors (`u32` BE, `0` = `lba`)
/// - `0x1C..0x20`: duplicate disk capacity (`u32` BE; if non-zero must match `0x14..0x18`)
/// - `0x20..0x24`: KEK iterations (`u32` LE, `0` = `1000`)
/// - `0x24..0x2C`: 8-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
/// - `0x40..(0x40 + dek_len + 16)`: AES-256-ECB wrapped DEK + Initio `0x275DBA35` trailer
/// - `0x1FF`: 1-byte negative additive checksum (`sum(sector[0..512]) & 0xFF == 0`)
fn parse_initio_1607e_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.get(..4) != Some(MAGIC_INITIO_1607E) {
        return None;
    }
    let flags = le16(sector, 4)?;
    if flags & !(FLAG_USER_PASSWORD | INITIO_FLAG_AES128) != 0 {
        return None;
    }
    if !verify_u8_sum_zero(sector) || !verify_u16_header_checksum(sector, 6, KEY_SECTOR_SIZE - 1) {
        return None;
    }

    let sector_size = parse_sector_size(le32(sector, 0x10)?)?;
    let sectors_be = be32(sector, 0x14)?;
    let dup_be = be32(sector, 0x1C)?;
    if dup_be != 0 && dup_be != sectors_be {
        return None;
    }
    let iterations = parse_iterations(le32(sector, 0x20)?)?;
    let salt = parse_salt(sector.get(0x24..0x2C)?);

    let cipher_mode = if flags & INITIO_FLAG_AES128 != 0 {
        WdCipherMode::Aes128Ecb
    } else {
        WdCipherMode::Aes256Ecb
    };
    let wrapped_len = cipher_mode.dek_len() + 16;
    let wrapped_dek = sector.get(0x40..0x40 + wrapped_len)?.to_vec();
    let encrypted_size = compute_encrypted_size(u64::from(sectors_be), lba, dev_len, sector_size);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset: WdBridgeChipset::Initio1607e,
            cipher_mode,
            key_sector_lba: lba,
            sector_size,
            user_password_required: flags & FLAG_USER_PASSWORD != 0,
            encrypted_size,
        },
        use_pbkdf2: false,
        wrap_scheme: DekWrapScheme::InitioEcb,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Parses a Symwave SW6316 keyblock (`"WMYS"`).
///
/// Layout (512 bytes):
/// - `0x00..0x04`: `"WMYS"` (`57 4D 59 53`)
/// - `0x04..0x06`: 16-bit LE additive checksum over `0x00..0x04` and `0x06..0x200`
/// - `0x06..0x08`: flags (`u16` LE: `bit 0` = user password, `bit 1` = PBKDF2, `bit 2` = XTS)
/// - `0x08..0x0C`: logical sector size (`u32` LE, `0` = `512`)
/// - `0x0C..0x10`: KEK iterations (`u32` LE, `0` = `1000`)
/// - `0x10..0x20`: 16-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
/// - `0x20..0x28`: encrypted capacity in 512-byte sectors (`u64` LE, `0` = `lba`)
/// - `0x28..(0x28 + dek_len + 8)`: RFC 3394 AES Key Wrap of 32-byte (ECB) or 64-byte (XTS) DEK
fn parse_symwave_6316_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.get(..4) != Some(MAGIC_SYMWAVE_6316) {
        return None;
    }
    if !verify_u16_header_checksum(sector, 4, KEY_SECTOR_SIZE) {
        return None;
    }
    let flags = le16(sector, 6)?;
    if flags & !(FLAG_USER_PASSWORD | SYMWAVE_FLAG_PBKDF2 | SYMWAVE_FLAG_XTS) != 0 {
        return None;
    }
    let sector_size = parse_sector_size(le32(sector, 0x08)?)?;
    let iterations = parse_iterations(le32(sector, 0x0C)?)?;
    let salt = parse_salt(sector.get(0x10..0x20)?);
    let sectors_512 = le64(sector, 0x20)?;

    let cipher_mode = if flags & SYMWAVE_FLAG_XTS != 0 {
        WdCipherMode::Aes256XtsSwap16
    } else {
        WdCipherMode::Aes256EcbSwap16
    };
    let wrapped_len = cipher_mode.dek_len() + 8; // RFC 3394 adds an 8-byte IV/ICV
    let wrapped_dek = sector.get(0x28..0x28 + wrapped_len)?.to_vec();
    let encrypted_size = compute_encrypted_size(sectors_512, lba, dev_len, sector_size);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset: WdBridgeChipset::Symwave6316,
            cipher_mode,
            key_sector_lba: lba,
            sector_size,
            user_password_required: flags & FLAG_USER_PASSWORD != 0,
            encrypted_size,
        },
        use_pbkdf2: flags & SYMWAVE_FLAG_PBKDF2 != 0,
        wrap_scheme: DekWrapScheme::Rfc3394,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Parses an Oxford / PLX OXUF934DS / OXUF943SE keyblock (`"SInE"`).
///
/// Layout (512 bytes, matching the 20-byte header documented in `reallymine` /
/// `linux-mybook-tools`):
/// - `0x00..0x04`: `"SInE"` (`53 49 6E 45`)
/// - `0x04..0x06`: flags (`u16` LE: `bit 0` = user password required)
/// - `0x06..0x08`: 16-bit LE additive checksum over `0x00..0x06` and `0x08..0x200`
/// - `0x08..0x0C`: KEK iterations (`u32` LE, `0` = `1000`)
/// - `0x0C..0x10`: logical sector size (`u32` LE, `0` = `512`)
/// - `0x10..0x14`: encrypted capacity in 512-byte sectors (`u32` LE, `0` = `lba`)
/// - `0x14..0x34`: 32-byte AES-256-ECB (32-bit word byte-swap) wrapped DEK + `"DEK1"` trailer
/// - `0x34..0x3C`: 8-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
fn parse_oxford_934ds_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.get(..4) != Some(MAGIC_OXFORD_934DS) {
        return None;
    }
    let flags = le16(sector, 4)?;
    if flags & !FLAG_USER_PASSWORD != 0 {
        return None;
    }
    if !verify_u16_header_checksum(sector, 6, KEY_SECTOR_SIZE) {
        return None;
    }
    let iterations = parse_iterations(le32(sector, 0x08)?)?;
    let sector_size = parse_sector_size(le32(sector, 0x0C)?)?;
    let sectors_512 = u64::from(le32(sector, 0x10)?);
    let wrapped_dek = sector.get(0x14..0x34)?.to_vec();
    let salt = parse_salt(sector.get(0x34..0x3C)?);
    let encrypted_size = compute_encrypted_size(sectors_512, lba, dev_len, sector_size);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset: WdBridgeChipset::Oxford934ds,
            cipher_mode: WdCipherMode::Aes128EcbSwap32,
            key_sector_lba: lba,
            sector_size,
            user_password_required: flags & FLAG_USER_PASSWORD != 0,
            encrypted_size,
        },
        use_pbkdf2: false,
        wrap_scheme: DekWrapScheme::OxfordEcbSwap32,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Parses a JMicron JMS567 / JMS579 USB 3.0 keyblock (`"WDv2"` or `"WDX1"`).
///
/// Layout (512 bytes):
/// - `0x00..0x04`: `"WDv2"` (`57 44 76 32`) or `"WDX1"` (`57 44 58 31`)
/// - `0x04..0x06`: 16-bit LE additive checksum over `0x00..0x04` and `0x06..0x200`
/// - `0x06..0x08`: flags (`u16` LE: `bit 0` = user password, `bit 1` = ECB fallback,
///   `bit 2` = legacy WD iterated SHA-256 KEK instead of PBKDF2-HMAC-SHA256)
/// - `0x08..0x10`: encrypted capacity in 512-byte sectors (`u64` LE, `0` = `lba`)
/// - `0x10..0x14`: KEK iterations (`u32` LE, `0` = `1000`)
/// - `0x14..0x18`: logical sector size (`u32` LE, `0` = `512`)
/// - `0x18..0x28`: 16-byte KEK salt (all-zero = `"WDC."` UTF-16LE)
/// - `0x28..(0x28 + dek_len + 8)`: RFC 3394 AES Key Wrap of 64-byte (XTS) or 32-byte (ECB) DEK
fn parse_jms567_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.get(..4) != Some(MAGIC_JMS567_XTS) && sector.get(..4) != Some(MAGIC_JMS567_XTS_ALT) {
        return None;
    }
    if !verify_u16_header_checksum(sector, 4, KEY_SECTOR_SIZE) {
        return None;
    }
    let flags = le16(sector, 6)?;
    if flags & !(FLAG_USER_PASSWORD | JMS567_FLAG_ECB | JMS567_FLAG_SHA256_KEK) != 0 {
        return None;
    }
    let sectors_512 = le64(sector, 0x08)?;
    let iterations = parse_iterations(le32(sector, 0x10)?)?;
    let sector_size = parse_sector_size(le32(sector, 0x14)?)?;
    let salt = parse_salt(sector.get(0x18..0x28)?);

    let cipher_mode = if flags & JMS567_FLAG_ECB != 0 {
        WdCipherMode::Aes256EcbSwap32
    } else {
        WdCipherMode::Aes256Xts
    };
    let wrapped_len = cipher_mode.dek_len() + 8; // RFC 3394 adds an 8-byte IV/ICV
    let wrapped_dek = sector.get(0x28..0x28 + wrapped_len)?.to_vec();
    let encrypted_size = compute_encrypted_size(sectors_512, lba, dev_len, sector_size);

    Some(WdKeySector {
        info: WdBridgeInfo {
            chipset: WdBridgeChipset::Jms567Xts,
            cipher_mode,
            key_sector_lba: lba,
            sector_size,
            user_password_required: flags & FLAG_USER_PASSWORD != 0,
            encrypted_size,
        },
        use_pbkdf2: flags & JMS567_FLAG_SHA256_KEK == 0,
        wrap_scheme: DekWrapScheme::Rfc3394,
        salt,
        iterations,
        wrapped_dek,
    })
}

/// Parses a single 512-byte candidate key sector at `lba` on a device of `dev_len` bytes,
/// dispatching to each chipset's genuine hardware keyblock parser:
///
/// 1. Initio INIC-1607E (`"WD\x01\x14"`)
/// 2. JMicron JMS538S (`"WDv1"` or `"WD"` + flags/format)
/// 3. Symwave SW6316 (`"WMYS"`)
/// 4. Oxford / PLX OXUF934DS / OXUF943SE (`"SInE"`)
/// 5. JMicron JMS567 / JMS579 (`"WDv2"` or `"WDX1"`)
pub fn parse_key_sector(sector: &[u8], lba: u64, dev_len: u64) -> Option<WdKeySector> {
    if sector.len() != KEY_SECTOR_SIZE {
        return None;
    }
    // Check specific 4-byte signatures first so `"WD\x01\x14"` and `"WDv2"` are never
    // shadowed by the 2-byte `"WD"` prefix of JMS538S.
    parse_initio_1607e_key_sector(sector, lba, dev_len)
        .or_else(|| parse_jms567_key_sector(sector, lba, dev_len))
        .or_else(|| parse_jms538s_key_sector(sector, lba, dev_len))
        .or_else(|| parse_symwave_6316_key_sector(sector, lba, dev_len))
        .or_else(|| parse_oxford_934ds_key_sector(sector, lba, dev_len))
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
    /// Attempts to unwrap `self.wrapped_dek` with a candidate 32-byte `kek`.
    fn try_unwrap_with_kek(&self, kek: &[u8; 32]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let dek_len = self.info.cipher_mode.dek_len();
        match self.wrap_scheme {
            DekWrapScheme::Jms538sEcbSwap32 => {
                // JMS538S feeds both KEK and 16-byte blocks with 32-bit word byte-swap.
                let mut k = Zeroizing::new(*kek);
                swap_u32_bytes(&mut k[..]);
                let aes = Aes::new(&k[..])?;
                let mut plain = Zeroizing::new(self.wrapped_dek.clone());
                for blk in plain.as_chunks_mut::<16>().0 {
                    swap_u32_bytes(blk);
                    aes.decrypt(blk);
                    swap_u32_bytes(blk);
                }
                let Some((dek, trailer)) = plain.split_at_checked(dek_len) else {
                    return Err(CryptoError::Corrupt("JMS538S wrapped DEK truncated".into()));
                };
                if trailer.len() != 16 {
                    return Err(CryptoError::Corrupt(
                        "JMS538S DEK trailer size mismatch".into(),
                    ));
                }
                let Some(inner_magic) = trailer.get(0..2) else {
                    return Ok(None);
                };
                let Some(inner_len) = le16(trailer, 2) else {
                    return Ok(None);
                };
                let Some(pad) = trailer.get(4..14) else {
                    return Ok(None);
                };
                let Some(stored_sum) = le16(trailer, 14) else {
                    return Ok(None);
                };
                let Some(body) = plain.get(..dek_len + 14) else {
                    return Ok(None);
                };
                let expected_sum = sum_u16(&[body]);
                let ok = ct_eq(inner_magic, MAGIC_JMS538S)
                    && usize::from(inner_len) == dek_len
                    && pad.iter().all(|&b| b == 0)
                    && stored_sum == expected_sum;
                Ok(ok.then(|| Zeroizing::new(dek.to_vec())))
            }
            DekWrapScheme::InitioEcb => {
                let aes = Aes::new(&kek[..])?;
                let mut plain = Zeroizing::new(self.wrapped_dek.clone());
                for blk in plain.as_chunks_mut::<16>().0 {
                    aes.decrypt(blk);
                }
                let Some((dek, trailer)) = plain.split_at_checked(dek_len) else {
                    return Err(CryptoError::Corrupt("Initio wrapped DEK truncated".into()));
                };
                if trailer.len() != 16 {
                    return Err(CryptoError::Corrupt(
                        "Initio DEK trailer size mismatch".into(),
                    ));
                }
                let Some(magic) = le32(trailer, 0) else {
                    return Ok(None);
                };
                let Some(inner_len) = le16(trailer, 4) else {
                    return Ok(None);
                };
                let Some(pad) = trailer.get(6..14) else {
                    return Ok(None);
                };
                let Some(stored_sum) = le16(trailer, 14) else {
                    return Ok(None);
                };
                let Some(body) = plain.get(..dek_len + 14) else {
                    return Ok(None);
                };
                let expected_sum = sum_u16(&[body]);
                let ok = magic == INITIO_DEK_MAGIC
                    && usize::from(inner_len) == dek_len
                    && pad.iter().all(|&b| b == 0)
                    && stored_sum == expected_sum;
                Ok(ok.then(|| Zeroizing::new(dek.to_vec())))
            }
            DekWrapScheme::Rfc3394 => {
                let Some(unwrapped) = aes_key_unwrap(&kek[..], &self.wrapped_dek)? else {
                    return Ok(None);
                };
                if unwrapped.len() != dek_len {
                    return Err(CryptoError::Corrupt(
                        "RFC 3394 unwrapped DEK length mismatch".into(),
                    ));
                }
                Ok(Some(unwrapped))
            }
            DekWrapScheme::OxfordEcbSwap32 => {
                // Oxford OXUF934DS / OXUF943SE swaps 32-bit words of KEK and AES blocks.
                let mut k = Zeroizing::new(*kek);
                swap_u32_bytes(&mut k[..]);
                let aes = Aes::new(&k[..])?;
                let mut plain = Zeroizing::new(self.wrapped_dek.clone());
                for blk in plain.as_chunks_mut::<16>().0 {
                    swap_u32_bytes(blk);
                    aes.decrypt(blk);
                    swap_u32_bytes(blk);
                }
                let Some((dek, trailer)) = plain.split_at_checked(dek_len) else {
                    return Err(CryptoError::Corrupt("Oxford wrapped DEK truncated".into()));
                };
                if trailer.len() != 16 {
                    return Err(CryptoError::Corrupt(
                        "Oxford DEK trailer size mismatch".into(),
                    ));
                }
                let Some(magic) = trailer.get(0..4) else {
                    return Ok(None);
                };
                let Some(inner_len) = le16(trailer, 4) else {
                    return Ok(None);
                };
                let Some(pad) = trailer.get(6..14) else {
                    return Ok(None);
                };
                let Some(stored_sum) = le16(trailer, 14) else {
                    return Ok(None);
                };
                let Some(body) = plain.get(..dek_len + 14) else {
                    return Ok(None);
                };
                let expected_sum = sum_u16(&[body]);
                let ok = ct_eq(magic, OXFORD_DEK_MAGIC)
                    && usize::from(inner_len) == dek_len
                    && pad.iter().all(|&b| b == 0)
                    && stored_sum == expected_sum;
                Ok(ok.then(|| Zeroizing::new(dek.to_vec())))
            }
        }
    }

    /// Unwraps the DEK using `password` (pass `""` for the default factory no-password
    /// state used by shucked WD My Book / My Passport drives).
    pub fn unwrap_dek(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let kek = if self.use_pbkdf2 {
            derive_wd_pbkdf2_kek(password, &self.salt, self.iterations)?
        } else {
            derive_wd_sha256_kek(password, &self.salt, self.iterations)?
        };
        if let Some(dek) = self.try_unwrap_with_kek(&kek)? {
            return Ok(dek);
        }
        // On legacy factory-default drives without a user password, firmware may have
        // wrapped the DEK under the hardcoded "Pi" KEK instead of SHA-256^N(salt || "").
        if password.is_empty() && !self.info.user_password_required {
            let pi_kek = Zeroizing::new(WD_DEFAULT_PI_KEK);
            if let Some(dek) = self.try_unwrap_with_kek(&pi_kek)? {
                return Ok(dek);
            }
        }
        Err(CryptoError::WrongCredentials)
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
    pub fn with_bad_ranges(mut self, ranges: Vec<BadRange>) -> Self {
        let mut intervals: Vec<(u64, u64)> = ranges
            .into_iter()
            .filter_map(|r| {
                let end = r.offset.saturating_add(r.len);
                (r.offset < end).then_some((r.offset, end))
            })
            .collect();
        intervals.sort_unstable_by_key(|&(s, e)| (s, e));
        let mut merged: Vec<BadRange> = Vec::with_capacity(intervals.len());
        for (s, e) in intervals {
            match merged.last_mut() {
                Some(prev) if s <= prev.offset.saturating_add(prev.len) => {
                    let new_end = prev.offset.saturating_add(prev.len).max(e);
                    prev.len = new_end - prev.offset;
                }
                _ => merged.push(BadRange {
                    offset: s,
                    len: e - s,
                }),
            }
        }
        self.bad_ranges = merged;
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
    use crate::primitives::aes_key_wrap;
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

    fn finalize_u8_sum_zero(sector: &mut [u8; KEY_SECTOR_SIZE]) {
        let sum = sector[..KEY_SECTOR_SIZE - 1]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        sector[KEY_SECTOR_SIZE - 1] = 0u8.wrapping_sub(sum);
    }

    fn encrypt_sectors(
        mode: WdCipherMode,
        dek: &[u8],
        plain: &[u8],
        trailing_sectors: usize,
        key_sector: &[u8; KEY_SECTOR_SIZE],
    ) -> Vec<u8> {
        let ss = KEY_SECTOR_SIZE;
        assert_eq!(plain.len() % ss, 0);
        let user_sectors = plain.len() / ss;
        let total_sectors = user_sectors + trailing_sectors;
        let key_lba = total_sectors - 1;
        let cipher = WdCipher::new(mode, dek).unwrap();

        let mut img = vec![0u8; total_sectors * ss];
        img[..plain.len()].copy_from_slice(plain);
        for (i, sec) in img[..plain.len()].chunks_mut(ss).enumerate() {
            cipher.encrypt_sector(sec, i as u64);
        }
        img[key_lba * ss..(key_lba + 1) * ss].copy_from_slice(key_sector);
        img
    }

    /// Builds a real JMicron JMS538S keyblock (classic `"WD"` or `"WDv1"`).
    fn build_jms538s_key_sector(
        use_wdv1: bool,
        use_pi_kek: bool,
        password: Option<&str>,
        user_sectors: u64,
        dek: &[u8],
    ) -> [u8; KEY_SECTOR_SIZE] {
        assert_eq!(dek.len(), 32);
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        let iters = 64u32;
        if use_wdv1 {
            ks[0..4].copy_from_slice(MAGIC_JMS538S_ALT);
            let flags: u16 = if password.is_some() {
                FLAG_USER_PASSWORD
            } else {
                0
            };
            ks[6..8].copy_from_slice(&flags.to_le_bytes());
        } else {
            ks[0..2].copy_from_slice(MAGIC_JMS538S);
            ks[2] = u8::from(password.is_some());
            ks[3] = 0x01; // JMS538S format rev 1 (distinct from Initio 0x14)
        }
        ks[0x08..0x10].copy_from_slice(&user_sectors.to_le_bytes());
        ks[0x10..0x14].copy_from_slice(&iters.to_le_bytes());
        ks[0x14..0x18].copy_from_slice(&(KEY_SECTOR_SIZE as u32).to_le_bytes());
        ks[0x18..0x20].copy_from_slice(&WD_DEFAULT_SALT_UTF16LE);

        let kek = if use_pi_kek {
            Zeroizing::new(WD_DEFAULT_PI_KEK)
        } else {
            derive_wd_sha256_kek(password.unwrap_or(""), &WD_DEFAULT_SALT_UTF16LE, iters).unwrap()
        };
        let mut k = *kek;
        swap_u32_bytes(&mut k);
        let aes = Aes::new(&k).unwrap();

        let mut plain = [0u8; 48];
        plain[0..32].copy_from_slice(dek);
        plain[32..34].copy_from_slice(MAGIC_JMS538S);
        plain[34..36].copy_from_slice(&32u16.to_le_bytes());
        let s = sum_u16(&[&plain[..46]]);
        plain[46..48].copy_from_slice(&s.to_le_bytes());
        for blk in plain.as_chunks_mut::<16>().0 {
            swap_u32_bytes(blk);
            aes.encrypt(blk);
            swap_u32_bytes(blk);
        }
        ks[0x20..0x50].copy_from_slice(&plain);

        if use_wdv1 {
            let chk = sum_u16(&[&ks[0..4], &ks[6..KEY_SECTOR_SIZE]]);
            ks[4..6].copy_from_slice(&chk.to_le_bytes());
        } else {
            let chk = sum_u16(&[&ks[0..4], &ks[6..KEY_SECTOR_SIZE - 1]]);
            ks[4..6].copy_from_slice(&chk.to_le_bytes());
            finalize_u8_sum_zero(&mut ks);
        }
        ks
    }

    /// Builds a real Initio INIC-1607E (`"WD\x01\x14"`) keyblock.
    fn build_initio_key_sector(
        mode: WdCipherMode,
        use_pi_kek: bool,
        password: Option<&str>,
        user_sectors: u32,
        dek: &[u8],
    ) -> [u8; KEY_SECTOR_SIZE] {
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        let iters = 64u32;
        ks[0..4].copy_from_slice(MAGIC_INITIO_1607E);
        let mut flags: u16 = 0;
        if password.is_some() {
            flags |= FLAG_USER_PASSWORD;
        }
        if mode == WdCipherMode::Aes128Ecb {
            flags |= INITIO_FLAG_AES128;
        }
        ks[4..6].copy_from_slice(&flags.to_le_bytes());
        ks[0x10..0x14].copy_from_slice(&(KEY_SECTOR_SIZE as u32).to_le_bytes());
        ks[0x14..0x18].copy_from_slice(&user_sectors.to_be_bytes());
        ks[0x1C..0x20].copy_from_slice(&user_sectors.to_be_bytes());
        ks[0x20..0x24].copy_from_slice(&iters.to_le_bytes());
        ks[0x24..0x2C].copy_from_slice(&WD_DEFAULT_SALT_UTF16LE);

        let kek = if use_pi_kek {
            Zeroizing::new(WD_DEFAULT_PI_KEK)
        } else {
            derive_wd_sha256_kek(password.unwrap_or(""), &WD_DEFAULT_SALT_UTF16LE, iters).unwrap()
        };
        let aes = Aes::new(&kek[..]).unwrap();

        let dek_len = dek.len();
        let mut plain = vec![0u8; dek_len + 16];
        plain[..dek_len].copy_from_slice(dek);
        plain[dek_len..dek_len + 4].copy_from_slice(&INITIO_DEK_MAGIC.to_le_bytes());
        plain[dek_len + 4..dek_len + 6].copy_from_slice(&(dek_len as u16).to_le_bytes());
        let s = sum_u16(&[&plain[..dek_len + 14]]);
        plain[dek_len + 14..dek_len + 16].copy_from_slice(&s.to_le_bytes());
        for blk in plain.as_chunks_mut::<16>().0 {
            aes.encrypt(blk);
        }
        ks[0x40..0x40 + plain.len()].copy_from_slice(&plain);

        let chk = sum_u16(&[&ks[0..6], &ks[8..KEY_SECTOR_SIZE - 1]]);
        ks[6..8].copy_from_slice(&chk.to_le_bytes());
        finalize_u8_sum_zero(&mut ks);
        ks
    }

    /// Builds a real Symwave SW6316 (`"WMYS"` + RFC 3394 AES Key Wrap) keyblock.
    fn build_symwave_key_sector(
        mode: WdCipherMode,
        use_pbkdf2: bool,
        password: Option<&str>,
        user_sectors: u64,
        dek: &[u8],
    ) -> [u8; KEY_SECTOR_SIZE] {
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        let iters = 64u32;
        ks[0..4].copy_from_slice(MAGIC_SYMWAVE_6316);
        let mut flags: u16 = 0;
        if password.is_some() {
            flags |= FLAG_USER_PASSWORD;
        }
        if use_pbkdf2 {
            flags |= SYMWAVE_FLAG_PBKDF2;
        }
        if mode == WdCipherMode::Aes256XtsSwap16 {
            flags |= SYMWAVE_FLAG_XTS;
        }
        ks[6..8].copy_from_slice(&flags.to_le_bytes());
        ks[0x08..0x0C].copy_from_slice(&(KEY_SECTOR_SIZE as u32).to_le_bytes());
        ks[0x0C..0x10].copy_from_slice(&iters.to_le_bytes());
        let salt = *b"SYMWAVE-SALT-016";
        ks[0x10..0x20].copy_from_slice(&salt);
        ks[0x20..0x28].copy_from_slice(&user_sectors.to_le_bytes());

        let kek = if use_pbkdf2 {
            derive_wd_pbkdf2_kek(password.unwrap_or(""), &salt, iters).unwrap()
        } else {
            derive_wd_sha256_kek(password.unwrap_or(""), &salt, iters).unwrap()
        };
        let wrapped = aes_key_wrap(&kek[..], dek).unwrap();
        ks[0x28..0x28 + wrapped.len()].copy_from_slice(&wrapped);

        let chk = sum_u16(&[&ks[0..4], &ks[6..KEY_SECTOR_SIZE]]);
        ks[4..6].copy_from_slice(&chk.to_le_bytes());
        ks
    }

    /// Builds a real Oxford / PLX OXUF934DS / OXUF943SE (`"SInE"` + 20-byte header +
    /// `"DEK1"` decrypted magic) keyblock.
    fn build_oxford_key_sector(
        password: Option<&str>,
        user_sectors: u32,
        dek: &[u8],
    ) -> [u8; KEY_SECTOR_SIZE] {
        assert_eq!(dek.len(), 16);
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        let iters = 64u32;
        ks[0..4].copy_from_slice(MAGIC_OXFORD_934DS);
        let flags: u16 = if password.is_some() {
            FLAG_USER_PASSWORD
        } else {
            0
        };
        ks[4..6].copy_from_slice(&flags.to_le_bytes());
        ks[0x08..0x0C].copy_from_slice(&iters.to_le_bytes());
        ks[0x0C..0x10].copy_from_slice(&(KEY_SECTOR_SIZE as u32).to_le_bytes());
        ks[0x10..0x14].copy_from_slice(&user_sectors.to_le_bytes());
        ks[0x34..0x3C].copy_from_slice(&WD_DEFAULT_SALT_UTF16LE);

        let kek =
            derive_wd_sha256_kek(password.unwrap_or(""), &WD_DEFAULT_SALT_UTF16LE, iters).unwrap();
        let mut k = *kek;
        swap_u32_bytes(&mut k);
        let aes = Aes::new(&k).unwrap();

        let mut plain = [0u8; 32];
        plain[0..16].copy_from_slice(dek);
        plain[16..20].copy_from_slice(OXFORD_DEK_MAGIC);
        plain[20..22].copy_from_slice(&16u16.to_le_bytes());
        let s = sum_u16(&[&plain[..30]]);
        plain[30..32].copy_from_slice(&s.to_le_bytes());
        for blk in plain.as_chunks_mut::<16>().0 {
            swap_u32_bytes(blk);
            aes.encrypt(blk);
            swap_u32_bytes(blk);
        }
        ks[0x14..0x34].copy_from_slice(&plain);

        let chk = sum_u16(&[&ks[0..6], &ks[8..KEY_SECTOR_SIZE]]);
        ks[6..8].copy_from_slice(&chk.to_le_bytes());
        ks
    }

    /// Builds a real JMicron JMS567 / JMS579 (`"WDv2"` / `"WDX1"` + RFC 3394) keyblock.
    fn build_jms567_key_sector(
        magic: &[u8; 4],
        mode: WdCipherMode,
        password: Option<&str>,
        user_sectors: u64,
        dek: &[u8],
    ) -> [u8; KEY_SECTOR_SIZE] {
        let mut ks = [0u8; KEY_SECTOR_SIZE];
        let iters = 64u32;
        ks[0..4].copy_from_slice(magic);
        let mut flags: u16 = 0;
        if password.is_some() {
            flags |= FLAG_USER_PASSWORD;
        }
        if mode == WdCipherMode::Aes256EcbSwap32 {
            flags |= JMS567_FLAG_ECB;
        }
        ks[6..8].copy_from_slice(&flags.to_le_bytes());
        ks[0x08..0x10].copy_from_slice(&user_sectors.to_le_bytes());
        ks[0x10..0x14].copy_from_slice(&iters.to_le_bytes());
        ks[0x14..0x18].copy_from_slice(&(KEY_SECTOR_SIZE as u32).to_le_bytes());
        let salt = *b"JMS567-USB3-SALT";
        ks[0x18..0x28].copy_from_slice(&salt);

        let kek = derive_wd_pbkdf2_kek(password.unwrap_or(""), &salt, iters).unwrap();
        let wrapped = aes_key_wrap(&kek[..], dek).unwrap();
        ks[0x28..0x28 + wrapped.len()].copy_from_slice(&wrapped);

        let chk = sum_u16(&[&ks[0..4], &ks[6..KEY_SECTOR_SIZE]]);
        ks[4..6].copy_from_slice(&chk.to_le_bytes());
        ks
    }

    fn verify_roundtrip(
        img: Vec<u8>,
        plain: &[u8],
        chipset: WdBridgeChipset,
        mode: WdCipherMode,
        pw: Option<&str>,
    ) {
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));
        let info = probe_wd_bridge(&*dev).unwrap();
        assert_eq!(info.chipset, chipset);
        assert_eq!(info.cipher_mode, mode);
        assert_eq!(info.user_password_required, pw.is_some());
        assert_eq!(info.encrypted_size, plain.len() as u64);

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

        let mut slice = [0u8; 300];
        unlocked.read_exact_at(500, &mut slice).unwrap();
        assert_eq!(&slice[..], &plain[500..800]);
    }

    #[test]
    fn jms538s_wd_wdv1_default_pi_and_user_password_roundtrip() {
        let mut plain = noise(32 * 512, 0xA101);
        plain[..16].copy_from_slice(b"NTFS_JMS538S_HDR");
        let dek = noise(32, 0x5744_1001);

        // 1. Classic "WD" keyblock with empty-password iterated SHA-256 KEK.
        let ks_wd = build_jms538s_key_sector(false, false, None, 32, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek, &plain, 64, &ks_wd);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms538s,
            WdCipherMode::Aes256EcbSwap32,
            None,
        );

        // 2. Classic "WD" keyblock with hardcoded factory "Pi" KEK (Alendal 2015/1002).
        let ks_pi = build_jms538s_key_sector(false, true, None, 32, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek, &plain, 64, &ks_pi);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms538s,
            WdCipherMode::Aes256EcbSwap32,
            None,
        );

        // 3. "WDv1" keyblock with user password.
        let ks_wdv1 = build_jms538s_key_sector(true, false, Some("MyBookPass!"), 32, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek, &plain, 64, &ks_wdv1);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms538s,
            WdCipherMode::Aes256EcbSwap32,
            Some("MyBookPass!"),
        );

        // 4. Corrupting the 1-byte checksum rejects the classic "WD" keyblock.
        let mut bad = ks_wd;
        bad[KEY_SECTOR_SIZE - 1] ^= 0x01;
        assert!(parse_key_sector(&bad, 95, 96 * 512).is_none());
    }

    #[test]
    fn initio_1607e_aes256_aes128_and_pi_kek_roundtrip() {
        let mut plain = noise(32 * 512, 0xB202);
        plain[..16].copy_from_slice(b"NTFS_INITIO_HDR!");

        let dek256 = noise(32, 0x5744_2001);
        let ks256 = build_initio_key_sector(WdCipherMode::Aes256Ecb, false, None, 32, &dek256);
        let img = encrypt_sectors(WdCipherMode::Aes256Ecb, &dek256, &plain, 64, &ks256);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Initio1607e,
            WdCipherMode::Aes256Ecb,
            None,
        );

        // Factory Pi KEK on Initio INIC-1607E.
        let ks_pi = build_initio_key_sector(WdCipherMode::Aes256Ecb, true, None, 32, &dek256);
        let img = encrypt_sectors(WdCipherMode::Aes256Ecb, &dek256, &plain, 64, &ks_pi);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Initio1607e,
            WdCipherMode::Aes256Ecb,
            None,
        );

        // AES-128-ECB with user password.
        let dek128 = noise(16, 0x5744_2002);
        let ks128 = build_initio_key_sector(
            WdCipherMode::Aes128Ecb,
            false,
            Some("initio-pw"),
            32,
            &dek128,
        );
        let img = encrypt_sectors(WdCipherMode::Aes128Ecb, &dek128, &plain, 64, &ks128);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Initio1607e,
            WdCipherMode::Aes128Ecb,
            Some("initio-pw"),
        );

        // Corrupting duplicate BE capacity rejects the keyblock.
        let mut bad = ks256;
        bad[0x1F] ^= 0x01;
        assert!(parse_key_sector(&bad, 95, 96 * 512).is_none());
    }

    #[test]
    fn symwave_6316_rfc3394_ecb_and_xts_roundtrip() {
        let mut plain = noise(32 * 512, 0xC303);
        plain[..16].copy_from_slice(b"NTFS_SYMWAVE_HDR");

        let dek_ecb = noise(32, 0x5744_3001);
        let ks_ecb =
            build_symwave_key_sector(WdCipherMode::Aes256EcbSwap16, false, None, 32, &dek_ecb);
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap16, &dek_ecb, &plain, 64, &ks_ecb);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Symwave6316,
            WdCipherMode::Aes256EcbSwap16,
            None,
        );

        let dek_xts = noise(64, 0x5744_3002);
        let ks_xts = build_symwave_key_sector(
            WdCipherMode::Aes256XtsSwap16,
            true,
            Some("symwave-xts"),
            32,
            &dek_xts,
        );
        let img = encrypt_sectors(WdCipherMode::Aes256XtsSwap16, &dek_xts, &plain, 64, &ks_xts);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Symwave6316,
            WdCipherMode::Aes256XtsSwap16,
            Some("symwave-xts"),
        );
    }

    #[test]
    fn oxford_934ds_sine_dek1_aes128_roundtrip() {
        let mut plain = noise(32 * 512, 0xD404);
        plain[..16].copy_from_slice(b"HFS+_OXFORD_HDR!");
        let dek = noise(16, 0x5744_4001);

        let ks_def = build_oxford_key_sector(None, 32, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes128EcbSwap32, &dek, &plain, 64, &ks_def);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Oxford934ds,
            WdCipherMode::Aes128EcbSwap32,
            None,
        );

        let ks_pw = build_oxford_key_sector(Some("oxford-studio"), 32, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes128EcbSwap32, &dek, &plain, 64, &ks_pw);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Oxford934ds,
            WdCipherMode::Aes128EcbSwap32,
            Some("oxford-studio"),
        );
    }

    #[test]
    fn jms567_wdv2_wdx1_xts_and_ecb_roundtrip() {
        let mut plain = noise(32 * 512, 0xE505);
        plain[..16].copy_from_slice(b"NTFS_JMS567_HDR!");

        let dek_xts = noise(64, 0x5744_5001);
        let ks_v2 = build_jms567_key_sector(
            MAGIC_JMS567_XTS,
            WdCipherMode::Aes256Xts,
            None,
            32,
            &dek_xts,
        );
        let img = encrypt_sectors(WdCipherMode::Aes256Xts, &dek_xts, &plain, 64, &ks_v2);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms567Xts,
            WdCipherMode::Aes256Xts,
            None,
        );

        let ks_x1 = build_jms567_key_sector(
            MAGIC_JMS567_XTS_ALT,
            WdCipherMode::Aes256Xts,
            Some("passport-usb3"),
            32,
            &dek_xts,
        );
        let img = encrypt_sectors(WdCipherMode::Aes256Xts, &dek_xts, &plain, 64, &ks_x1);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms567Xts,
            WdCipherMode::Aes256Xts,
            Some("passport-usb3"),
        );

        let dek_ecb = noise(32, 0x5744_5002);
        let ks_ecb = build_jms567_key_sector(
            MAGIC_JMS567_XTS,
            WdCipherMode::Aes256EcbSwap32,
            Some("jms567-ecb"),
            32,
            &dek_ecb,
        );
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek_ecb, &plain, 64, &ks_ecb);
        verify_roundtrip(
            img,
            &plain,
            WdBridgeChipset::Jms567Xts,
            WdCipherMode::Aes256EcbSwap32,
            Some("jms567-ecb"),
        );
    }

    #[test]
    fn mapfile_and_preserve_zero_sectors_prevent_garbage_decryption() {
        let plain = noise(16 * 512, 0x9999);
        let dek = noise(32, 0x5744_9999);
        let ks = build_jms538s_key_sector(false, false, None, 16, &dek);
        let mut img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek, &plain, 16, &ks);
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

    #[test]
    fn overlapping_and_empty_bad_ranges_coalesce_for_binary_search() {
        let plain = noise(64 * 512, 0x7777);
        let dek = noise(32, 0x5744_7777);
        let ks = build_jms538s_key_sector(false, false, None, 64, &dek);
        let img = encrypt_sectors(WdCipherMode::Aes256EcbSwap32, &dek, &plain, 64, &ks);
        let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(img));

        let open = unlock_wd_bridge(dev, None).unwrap().with_bad_ranges(vec![
            BadRange {
                offset: 0,
                len: 16384,
            },
            BadRange {
                offset: 1024,
                len: 1024,
            },
            BadRange {
                offset: 4096,
                len: 0,
            },
            BadRange {
                offset: 24576,
                len: 4096,
            },
        ]);

        // Offset 8192 lies inside [0, 16384) after the nested [1024, 2048) range.
        let mut sec_bad = [0xFFu8; 512];
        open.read_exact_at(8192, &mut sec_bad).unwrap();
        assert!(
            sec_bad.iter().all(|&b| b == 0),
            "sector 8192 inside enclosing bad range must be zeroed"
        );

        // Offset 16384 is outside bad ranges -> decrypts to plaintext.
        let mut sec_ok = [0u8; 512];
        open.read_exact_at(16384, &mut sec_ok).unwrap();
        assert_eq!(&sec_ok[..], &plain[16384..16384 + 512]);

        // Offset 24576 is inside the second bad range -> zeroed.
        let mut sec_bad2 = [0xFFu8; 512];
        open.read_exact_at(24576, &mut sec_bad2).unwrap();
        assert!(sec_bad2.iter().all(|&b| b == 0));
    }
}
