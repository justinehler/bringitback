//! dm-crypt style sector ciphers (`aes-xts-plain64`, `aes-cbc-essiv:sha256`, ...) and the
//! shared sector-aligned read loop used by every decrypted device.

use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::primitives::{cbc_decrypt, le_iv, Aes, HashAlg, Xts};

/// How the per-sector IV is derived from the sector number.
#[derive(Debug, Clone)]
enum IvGen {
    /// Sector number truncated to 32 bits, little-endian.
    Plain,
    /// Sector number as a 64-bit little-endian integer.
    Plain64,
    /// Sector number as a 64-bit big-endian integer at the end of the IV.
    Plain64Be,
    /// AES(hash(key)) of the little-endian sector number.
    Essiv(Aes),
    /// All-zero IV.
    Null,
}

#[derive(Debug, Clone)]
enum Mode {
    Xts(Xts),
    Cbc(Aes),
}

/// A sector cipher as named by dm-crypt / LUKS (`<cipher>-<mode>-<iv>`).
#[derive(Debug, Clone)]
pub(crate) struct SectorCipher {
    mode: Mode,
    iv: IvGen,
    spec: String,
}

impl SectorCipher {
    /// Builds the cipher from a LUKS cipher name (`aes`) and mode (`xts-plain64`,
    /// `cbc-essiv:sha256`, `cbc-plain`, ...) with the given key.
    pub(crate) fn new(cipher: &str, mode: &str, key: &[u8]) -> Result<Self> {
        if !cipher.eq_ignore_ascii_case("aes") {
            return Err(CryptoError::Unsupported(format!("cipher {cipher}")));
        }
        let (chain, ivspec) = mode.split_once('-').unwrap_or((mode, "plain"));
        let chain = chain.to_ascii_lowercase();
        let ivspec_l = ivspec.to_ascii_lowercase();
        let iv = match ivspec_l.as_str() {
            "plain" => IvGen::Plain,
            "plain64" => IvGen::Plain64,
            "plain64be" => IvGen::Plain64Be,
            "null" => IvGen::Null,
            s if s.starts_with("essiv:") => {
                let h = HashAlg::parse(s.trim_start_matches("essiv:"))?;
                let salt = h.hash(&[key]);
                let salt = match salt.len() {
                    16 | 24 | 32 => salt,
                    _ => {
                        return Err(CryptoError::Unsupported(format!(
                            "ESSIV hash {} (digest is not an AES key size)",
                            h.name()
                        )))
                    }
                };
                IvGen::Essiv(Aes::new(&salt)?)
            }
            other => return Err(CryptoError::Unsupported(format!("IV generator {other}"))),
        };
        let mode = match chain.as_str() {
            "xts" => Mode::Xts(Xts::new(key)?),
            "cbc" => Mode::Cbc(Aes::new(key)?),
            other => return Err(CryptoError::Unsupported(format!("cipher mode {other}"))),
        };
        Ok(Self {
            mode,
            iv,
            spec: format!("aes-{chain}-{ivspec_l}"),
        })
    }

    /// Parses a combined LUKS2 / dm-crypt spec such as `aes-xts-plain64`.
    pub(crate) fn from_spec(spec: &str, key: &[u8]) -> Result<Self> {
        let (cipher, mode) = spec
            .split_once('-')
            .ok_or_else(|| CryptoError::Unsupported(format!("cipher spec {spec}")))?;
        Self::new(cipher, mode, key)
    }

    /// Canonical spec string, e.g. `aes-xts-plain64`.
    pub(crate) fn spec(&self) -> &str {
        &self.spec
    }

    /// AES key size in bits.
    pub(crate) fn key_bits(&self) -> u32 {
        match &self.mode {
            Mode::Xts(x) => x.bits(),
            Mode::Cbc(a) => a.bits(),
        }
    }

    fn iv(&self, sector: u64) -> [u8; 16] {
        match &self.iv {
            IvGen::Plain => le_iv(sector & 0xFFFF_FFFF),
            IvGen::Plain64 => le_iv(sector),
            IvGen::Plain64Be => {
                let mut iv = [0u8; 16];
                iv[8..].copy_from_slice(&sector.to_be_bytes());
                iv
            }
            IvGen::Essiv(a) => {
                let mut iv = le_iv(sector);
                a.encrypt(&mut iv);
                iv
            }
            IvGen::Null => [0u8; 16],
        }
    }

    /// Decrypts one sector in place.
    pub(crate) fn decrypt(&self, buf: &mut [u8], sector: u64) {
        let iv = self.iv(sector);
        match &self.mode {
            Mode::Xts(x) => x.process(buf, iv, true),
            Mode::Cbc(a) => cbc_decrypt(a, iv, buf),
        }
    }

    /// Encrypts one sector in place (test fixtures only).
    #[cfg(test)]
    pub(crate) fn encrypt(&self, buf: &mut [u8], sector: u64) {
        let iv = self.iv(sector);
        match &self.mode {
            Mode::Xts(x) => x.process(buf, iv, false),
            Mode::Cbc(a) => crate::primitives::cbc_encrypt(a, iv, buf),
        }
    }

    /// Decrypts consecutive `sector_size` sectors, the first numbered `first`.
    pub(crate) fn decrypt_sectors(&self, buf: &mut [u8], sector_size: usize, first: u64) {
        for (i, s) in buf.chunks_mut(sector_size).enumerate() {
            self.decrypt(s, first.wrapping_add(i as u64));
        }
    }
}

/// Largest span decrypted per inner read.
const BATCH: u64 = 512 * 1024;

/// Sector-aligned read loop shared by every decrypted device.
///
/// Serves `buf` from logical `offset` of a device of `len` bytes made of `ss`-byte
/// sectors. `fetch(first_sector, sectors)` must fill `sectors` (a whole number of
/// sectors) with plaintext.
pub(crate) fn read_sectors<F>(
    len: u64,
    ss: u64,
    offset: u64,
    buf: &mut [u8],
    mut fetch: F,
) -> std::io::Result<usize>
where
    F: FnMut(u64, &mut [u8]) -> std::io::Result<()>,
{
    if offset >= len || buf.is_empty() || ss == 0 {
        return Ok(0);
    }
    let want = (buf.len() as u64).min(len - offset);
    let mut done = 0u64;
    let mut scratch = Zeroizing::new(Vec::new());
    while done < want {
        let pos = offset + done;
        let first = pos / ss;
        let skip = pos - first * ss;
        let span_end = (pos + (want - done)).min(len);
        let last = span_end.div_ceil(ss);
        let sectors = (last - first).min((BATCH / ss).max(1));
        let bytes =
            usize::try_from(sectors * ss).map_err(|_| bib_io::invalid_input("read too large"))?;
        scratch.resize(bytes, 0);
        fetch(first, &mut scratch)?;
        let avail = (sectors * ss - skip).min(want - done);
        let (Some(dst), Some(src)) = (
            buf.get_mut(done as usize..(done + avail) as usize),
            scratch.get(skip as usize..(skip + avail) as usize),
        ) else {
            break;
        };
        dst.copy_from_slice(src);
        done += avail;
    }
    Ok(done as usize)
}
