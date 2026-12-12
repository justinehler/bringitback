//! VeraCrypt and TrueCrypt volumes (AES only).
//!
//! A VeraCrypt volume has no plaintext signature: the 512-byte header starts with a
//! 64-byte salt and the remaining 448 bytes are encrypted with a key derived from the
//! password. Header locations tried, in order:
//!
//! | offset            | header                         |
//! |-------------------|--------------------------------|
//! | 0                 | standard (outer) volume        |
//! | 65536             | hidden volume                  |
//! | end − 131072      | backup of the standard header  |
//! | end − 65536       | backup of the hidden header    |
//!
//! Header keys are PBKDF2-HMAC-SHA-512 or -SHA-256 with VeraCrypt's iteration counts
//! (500 000 by default, `15 000 + PIM × 1000` with a custom PIM), or TrueCrypt's
//! (SHA-512, 1000 iterations). The decrypted header (`VERA`/`TRUE` magic, CRC-32 checked)
//! holds the master key; data is XTS-AES-256 with 512-byte data units numbered from the
//! start of the host volume. Cascades (AES-Twofish-Serpent, ...) and the Whirlpool,
//! RIPEMD-160 and Streebog PRFs are not supported.

use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::primitives::{le_iv, pbkdf2, HashAlg, Xts};
use crate::sector::read_sectors;
use crate::util::{be16, be32, be64, read_vec};

/// Size of one VeraCrypt header.
pub const HEADER_SIZE: usize = 512;
/// Offset of the hidden-volume header.
pub const HIDDEN_HEADER_OFFSET: u64 = 65_536;
/// XTS data unit size.
pub const DATA_UNIT: u64 = 512;

/// Which header opened the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderLocation {
    /// Standard header at offset 0.
    Standard,
    /// Hidden-volume header at offset 65536.
    Hidden,
    /// Backup standard header at end − 131072.
    StandardBackup,
    /// Backup hidden header at end − 65536.
    HiddenBackup,
}

/// Header key derivation function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prf {
    /// HMAC-SHA-512.
    Sha512,
    /// HMAC-SHA-256.
    Sha256,
}

/// Decrypted header fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeraCryptHeader {
    /// `true` for a TrueCrypt (`TRUE`) header.
    pub truecrypt: bool,
    /// Header format version.
    pub version: u16,
    /// Header location that decrypted.
    pub location: HeaderLocation,
    /// PRF that decrypted it.
    pub prf: Prf,
    /// PBKDF2 iterations used.
    pub iterations: u32,
    /// Hidden volume size (outer header) or 0.
    pub hidden_volume_size: u64,
    /// Volume size.
    pub volume_size: u64,
    /// Offset of the encrypted data area within the host.
    pub data_offset: u64,
    /// Size of the encrypted data area.
    pub data_size: u64,
    /// Sector size.
    pub sector_size: u32,
}

fn iterations(prf: Prf, pim: Option<u32>, truecrypt: bool) -> u32 {
    if truecrypt {
        return 1000;
    }
    match (prf, pim) {
        (_, Some(p)) if p > 0 => 15_000u32.saturating_add(p.saturating_mul(1000)),
        _ => 500_000,
    }
}

/// Tries to decrypt the 512-byte header `raw` with `password`.
fn try_header(
    raw: &[u8],
    password: &[u8],
    prf: Prf,
    iters: u32,
    location: HeaderLocation,
) -> Result<Option<(VeraCryptHeader, Zeroizing<Vec<u8>>)>> {
    let salt = raw
        .get(..64)
        .ok_or_else(|| CryptoError::Corrupt("short header".into()))?;
    let hash = match prf {
        Prf::Sha512 => HashAlg::Sha512,
        Prf::Sha256 => HashAlg::Sha256,
    };
    let dk = pbkdf2(hash, password, salt, iters, 64)?;
    let xts = Xts::new(&dk)?;
    let mut h = Zeroizing::new(raw.to_vec());
    if let Some(body) = h.get_mut(64..HEADER_SIZE) {
        xts.process(body, le_iv(0), true);
    }
    let magic = h.get(64..68);
    let truecrypt = match magic {
        Some(b"VERA") => false,
        Some(b"TRUE") => true,
        _ => return Ok(None),
    };
    let crc = |a: usize, b: usize| crc32fast::hash(h.get(a..b).unwrap_or_default());
    if be32(&h, 72) != Some(crc(256, 512)) || be32(&h, 252) != Some(crc(64, 252)) {
        return Ok(None);
    }
    let sector_size = match be32(&h, 128) {
        Some(0) | None => 512,
        Some(s) => s,
    };
    let hdr = VeraCryptHeader {
        truecrypt,
        version: be16(&h, 68).unwrap_or(0),
        location,
        prf,
        iterations: iters,
        hidden_volume_size: be64(&h, 92).unwrap_or(0),
        volume_size: be64(&h, 100).unwrap_or(0),
        data_offset: be64(&h, 108).unwrap_or(0),
        data_size: be64(&h, 116).unwrap_or(0),
        sector_size,
    };
    let keys = Zeroizing::new(h.get(256..320).unwrap_or_default().to_vec());
    Ok(Some((hdr, keys)))
}

/// Tries every header location and PRF with `password` (and optional `pim`).
pub fn unlock(
    dev: Arc<dyn BlockDevice>,
    password: &[u8],
    pim: Option<u32>,
) -> Result<VeraCryptDevice> {
    let len = dev.len();
    if len < 2 * HIDDEN_HEADER_OFFSET + 4096 {
        return Err(CryptoError::NotEncrypted);
    }
    let mut locs = vec![
        (0u64, HeaderLocation::Standard),
        (HIDDEN_HEADER_OFFSET, HeaderLocation::Hidden),
    ];
    if let Some(o) = len.checked_sub(2 * HIDDEN_HEADER_OFFSET) {
        locs.push((o, HeaderLocation::StandardBackup));
    }
    if let Some(o) = len.checked_sub(HIDDEN_HEADER_OFFSET) {
        locs.push((o, HeaderLocation::HiddenBackup));
    }
    // Most likely combinations first: each attempt costs a full PBKDF2 run.
    let mut attempts = Vec::new();
    for &(prf, tc) in &[
        (Prf::Sha512, false),
        (Prf::Sha256, false),
        (Prf::Sha512, true),
    ] {
        if tc && pim.is_some_and(|p| p > 0) {
            continue;
        }
        for &(off, loc) in &locs {
            attempts.push((off, loc, prf, iterations(prf, pim, tc)));
        }
    }
    // Read every header location once. An unreadable location (a bad sector 0, say)
    // is skipped: the backup header at the end of the volume may still open it.
    let mut headers: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut read_err = None;
    for &(off, _) in &locs {
        match read_vec(&*dev, off, HEADER_SIZE) {
            Ok(r) => headers.push((off, r)),
            Err(e) => read_err = Some(e),
        }
    }
    if headers.is_empty() {
        return Err(read_err.unwrap_or(CryptoError::NotEncrypted));
    }
    for (off, loc, prf, iters) in attempts {
        let Some((_, raw)) = headers.iter().find(|(o, _)| *o == off) else {
            continue;
        };
        if let Some((hdr, keys)) = try_header(raw, password, prf, iters, loc)? {
            return VeraCryptDevice::new(dev, hdr, &keys);
        }
    }
    Err(CryptoError::WrongCredentials)
}

/// Heuristic: the first sector looks like ciphertext (VeraCrypt volumes have no
/// signature, so this only says "possibly VeraCrypt/TrueCrypt").
pub fn looks_encrypted(dev: &dyn BlockDevice) -> bool {
    if dev.len() < 2 * HIDDEN_HEADER_OFFSET + 4096 {
        return false;
    }
    let mut b = [0u8; 512];
    if dev.read_exact_at(0, &mut b).is_err() {
        return false;
    }
    let mut seen = [false; 256];
    for &x in &b {
        if let Some(s) = seen.get_mut(usize::from(x)) {
            *s = true;
        }
    }
    // 512 uniformly random bytes cover ~222 distinct values; text or structures far fewer.
    seen.iter().filter(|&&s| s).count() >= 190
}

/// The decrypted data area of an unlocked VeraCrypt / TrueCrypt volume.
pub struct VeraCryptDevice {
    inner: Arc<dyn BlockDevice>,
    header: VeraCryptHeader,
    xts: Xts,
    len: u64,
}

impl std::fmt::Debug for VeraCryptDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VeraCryptDevice")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl VeraCryptDevice {
    fn new(inner: Arc<dyn BlockDevice>, header: VeraCryptHeader, keys: &[u8]) -> Result<Self> {
        let xts = Xts::new(keys)?;
        let avail = inner.len().saturating_sub(header.data_offset);
        let mut len = header.data_size.min(avail);
        len -= len % DATA_UNIT;
        if header.data_offset == 0 || len == 0 {
            return Err(CryptoError::Corrupt("VeraCrypt data area is empty".into()));
        }
        Ok(Self {
            inner,
            header,
            xts,
            len,
        })
    }

    /// The decrypted header.
    pub fn header(&self) -> &VeraCryptHeader {
        &self.header
    }
}

impl BlockDevice for VeraCryptDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let base = self.header.data_offset;
        read_sectors(self.len, DATA_UNIT, offset, buf, |first, out| {
            let phys = base + first * DATA_UNIT;
            self.inner.read_exact_at(phys, out)?;
            for (i, unit) in out.chunks_mut(DATA_UNIT as usize).enumerate() {
                let n = phys / DATA_UNIT + i as u64;
                self.xts.process(unit, le_iv(n), true);
            }
            Ok(())
        })
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        // The header value is attacker-controlled: keep it to sane sector sizes.
        self.header.sector_size.clamp(512, 4096)
    }
}

/// Builds a VeraCrypt header (test fixtures only): returns the 512 encrypted bytes.
#[cfg(test)]
#[allow(clippy::too_many_arguments, clippy::indexing_slicing)]
pub(crate) fn build_header(
    password: &[u8],
    salt: &[u8; 64],
    prf: Prf,
    iters: u32,
    keys: &[u8; 64],
    volume_size: u64,
    data_offset: u64,
    data_size: u64,
    hidden_size: u64,
) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..64].copy_from_slice(salt);
    h[64..68].copy_from_slice(b"VERA");
    h[68..70].copy_from_slice(&5u16.to_be_bytes());
    h[70..72].copy_from_slice(&0x010Bu16.to_be_bytes());
    h[92..100].copy_from_slice(&hidden_size.to_be_bytes());
    h[100..108].copy_from_slice(&volume_size.to_be_bytes());
    h[108..116].copy_from_slice(&data_offset.to_be_bytes());
    h[116..124].copy_from_slice(&data_size.to_be_bytes());
    h[128..132].copy_from_slice(&512u32.to_be_bytes());
    h[256..320].copy_from_slice(keys);
    let c1 = crc32fast::hash(&h[256..512]);
    h[72..76].copy_from_slice(&c1.to_be_bytes());
    let c2 = crc32fast::hash(&h[64..252]);
    h[252..256].copy_from_slice(&c2.to_be_bytes());
    let hash = match prf {
        Prf::Sha512 => HashAlg::Sha512,
        Prf::Sha256 => HashAlg::Sha256,
    };
    let dk = pbkdf2(hash, password, salt, iters, 64).unwrap_or_else(|_| unreachable!());
    let xts = Xts::new(&dk).unwrap_or_else(|_| unreachable!());
    xts.process(&mut h[64..512], le_iv(0), false);
    h
}

/// Encrypts one data unit (test fixtures only).
#[cfg(test)]
pub(crate) fn encrypt_unit(keys: &[u8; 64], buf: &mut [u8], unit: u64) {
    let xts = Xts::new(keys).unwrap_or_else(|_| unreachable!());
    xts.process(buf, le_iv(unit), false);
}

/// Iteration count used for `prf` / `pim` (exposed for fixtures and diagnostics).
pub fn iteration_count(prf: Prf, pim: Option<u32>) -> u32 {
    iterations(prf, pim, false)
}
