//! LUKS1 and LUKS2 (Linux Unified Key Setup) containers.
//!
//! * **LUKS1**: the 592-byte big-endian binary header with eight PBKDF2 keyslots.
//! * **LUKS2**: the 4 KiB binary header (primary at 0, secondary at `hdr_size`, both
//!   SHA-256 checksummed; the valid copy with the highest `seqid` wins) followed by the
//!   JSON metadata area describing keyslots (PBKDF2, Argon2i, Argon2id), digests and
//!   segments.
//!
//! Unlocking derives the keyslot key, decrypts the anti-forensic key material, merges the
//! stripes (`AF_merge`) and checks the candidate master key against the stored digest.
//! The payload is exposed as a [`LuksDevice`]; sectors are decrypted on demand with
//! `aes-xts-plain64`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64` and related specs.

use std::sync::Arc;

use base64::Engine;
use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::aead::ct_eq;
use crate::error::{CryptoError, Result};
use crate::primitives::{
    af_merge, argon2, kdf_cost_estimate, pbkdf2, Argon2Kind, HashAlg, KdfBudget,
};
use crate::sector::{read_sectors, SectorCipher};
use crate::util::{be16, be32, be64, read_vec, text};

/// LUKS magic (`LUKS\xba\xbe`).
pub const LUKS_MAGIC: &[u8; 6] = b"LUKS\xBA\xBE";
/// LUKS2 secondary-header magic (`SKUL\xba\xbe`).
pub const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xBA\xBE";
/// LUKS1 keyslot "enabled" marker.
pub const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;

const MAX_STRIPES: u32 = 64_000;
const MAX_KEY_BYTES: usize = 128;
const MAX_JSON: u64 = 4 << 20;
/// LUKS2 defines 32 keyslots (ids 0–31); anything beyond is ignored.
pub(crate) const MAX_KEYSLOTS: usize = 32;
/// Most LUKS2 digests considered.
const MAX_DIGESTS: usize = 32;
/// Shortest and longest LUKS2 digest accepted (SHA-1 to SHA-512 output).
const DIGEST_LEN: std::ops::RangeInclusive<usize> = 20..=64;
/// Offsets where cryptsetup may place the LUKS2 secondary (`SKUL`) header: the
/// primary's `hdr_size`, which is one of these.
pub const LUKS2_SECONDARY_OFFSETS: [u64; 9] = [
    16384,
    32768,
    65536,
    131_072,
    262_144,
    524_288,
    1 << 20,
    2 << 20,
    4 << 20,
];

/// One keyslot as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksKeyslot {
    /// Slot number.
    pub index: u32,
    /// Key-derivation function (`pbkdf2-sha256`, `argon2id`, ...).
    pub kdf: String,
    /// Whether the slot holds a key.
    pub active: bool,
}

/// Parsed LUKS header (either version).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksHeader {
    /// 1 or 2.
    pub version: u16,
    /// Container UUID.
    pub uuid: String,
    /// LUKS2 label (empty for LUKS1).
    pub label: String,
    /// Payload cipher spec, e.g. `aes-xts-plain64`.
    pub cipher: String,
    /// Master key length in bytes.
    pub key_bytes: usize,
    /// Byte offset of the encrypted payload.
    pub payload_offset: u64,
    /// Payload length in bytes (`None` = to the end of the device).
    pub payload_len: Option<u64>,
    /// Payload sector size (512 for LUKS1).
    pub sector_size: u32,
    /// Keyslots.
    pub keyslots: Vec<LuksKeyslot>,
    /// Non-fatal problems (bad secondary header, ...).
    pub warnings: Vec<String>,
}

/// Recognizes a LUKS header and returns its version. A LUKS2 container whose primary
/// header is unreadable or overwritten is still recognized by its secondary (`SKUL`)
/// header at one of [`LUKS2_SECONDARY_OFFSETS`].
pub fn detect(dev: &dyn BlockDevice) -> Option<u16> {
    let mut h = [0u8; 8];
    if dev.read_exact_at(0, &mut h).is_ok() && h.get(..6) == Some(LUKS_MAGIC) {
        let v = be16(&h, 6)?;
        return matches!(v, 1 | 2).then_some(v);
    }
    LUKS2_SECONDARY_OFFSETS.iter().find_map(|&off| {
        let mut h = [0u8; 8];
        dev.read_exact_at(off, &mut h).ok()?;
        (h.get(..6) == Some(LUKS2_SECONDARY_MAGIC) && be16(&h, 6) == Some(2)).then_some(2)
    })
}

/// Reads the header of the LUKS container on `dev`.
pub fn read_header(dev: &dyn BlockDevice) -> Result<LuksHeader> {
    match detect(dev) {
        Some(1) => Ok(Luks1::read(dev)?.info()),
        Some(2) => Ok(Luks2::read(dev)?.info),
        _ => Err(CryptoError::NotEncrypted),
    }
}

/// Unlocks the LUKS container on `dev` with `passphrase`.
pub fn unlock(dev: Arc<dyn BlockDevice>, passphrase: &[u8]) -> Result<LuksDevice> {
    match detect(&*dev) {
        Some(1) => Luks1::read(&*dev)?.unlock(dev, passphrase),
        Some(2) => Luks2::read(&*dev)?.unlock(dev, passphrase),
        _ => Err(CryptoError::NotEncrypted),
    }
}

// ---------------------------------------------------------------------------- LUKS1

struct Luks1Slot {
    active: bool,
    iterations: u32,
    salt: [u8; 32],
    material_offset: u64,
    stripes: u32,
}

struct Luks1 {
    cipher_name: String,
    cipher_mode: String,
    hash: HashAlg,
    payload_offset: u64,
    key_bytes: usize,
    mk_digest: [u8; 20],
    mk_salt: [u8; 32],
    mk_iter: u32,
    uuid: String,
    slots: Vec<Luks1Slot>,
}

impl Luks1 {
    fn read(dev: &dyn BlockDevice) -> Result<Self> {
        let h = read_vec(dev, 0, 592)?;
        let bad = |m: &str| CryptoError::Corrupt(format!("LUKS1 header: {m}"));
        if h.get(..6) != Some(LUKS_MAGIC) || be16(&h, 6) != Some(1) {
            return Err(CryptoError::NotEncrypted);
        }
        let field = |a: usize, b: usize| h.get(a..b).map(text).unwrap_or_default();
        let key_bytes = be32(&h, 108).ok_or_else(|| bad("truncated"))? as usize;
        if key_bytes == 0 || key_bytes > MAX_KEY_BYTES {
            return Err(bad("key size"));
        }
        let arr32 = |o: usize| -> Result<[u8; 32]> {
            h.get(o..o + 32)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| bad("truncated"))
        };
        let mut slots = Vec::new();
        for i in 0..8usize {
            let o = 208 + i * 48;
            let active = be32(&h, o).ok_or_else(|| bad("truncated"))?;
            slots.push(Luks1Slot {
                active: active == LUKS1_KEY_ENABLED,
                iterations: be32(&h, o + 4).unwrap_or(0),
                salt: arr32(o + 8)?,
                material_offset: u64::from(be32(&h, o + 40).unwrap_or(0)) * 512,
                stripes: be32(&h, o + 44).unwrap_or(0),
            });
        }
        Ok(Self {
            cipher_name: field(8, 40),
            cipher_mode: field(40, 72),
            hash: HashAlg::parse(&field(72, 104))?,
            payload_offset: u64::from(be32(&h, 104).ok_or_else(|| bad("truncated"))?) * 512,
            key_bytes,
            mk_digest: h
                .get(112..132)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| bad("truncated"))?,
            mk_salt: arr32(132)?,
            mk_iter: be32(&h, 164).ok_or_else(|| bad("truncated"))?,
            uuid: field(168, 208),
            slots,
        })
    }

    fn spec(&self) -> String {
        format!(
            "{}-{}",
            self.cipher_name.to_ascii_lowercase(),
            self.cipher_mode.to_ascii_lowercase()
        )
    }

    fn info(&self) -> LuksHeader {
        LuksHeader {
            version: 1,
            uuid: self.uuid.clone(),
            label: String::new(),
            cipher: self.spec(),
            key_bytes: self.key_bytes,
            payload_offset: self.payload_offset,
            payload_len: None,
            sector_size: 512,
            keyslots: self
                .slots
                .iter()
                .enumerate()
                .map(|(i, s)| LuksKeyslot {
                    index: i as u32,
                    kdf: format!("pbkdf2-{}", self.hash.name()),
                    active: s.active,
                })
                .collect(),
            warnings: Vec::new(),
        }
    }

    fn unlock(&self, dev: Arc<dyn BlockDevice>, pass: &[u8]) -> Result<LuksDevice> {
        let mut last_err = CryptoError::WrongCredentials;
        let mut budget = KdfBudget::default();
        // Cheapest slots first: a hostile slot cannot spend the budget of real ones.
        let mut slots: Vec<&Luks1Slot> = self.slots.iter().filter(|s| s.active).collect();
        slots.sort_by_key(|s| s.iterations);
        for s in slots {
            if s.stripes == 0 || s.stripes > MAX_STRIPES {
                last_err = CryptoError::Corrupt("LUKS1 keyslot stripes".into());
                continue;
            }
            if let Err(e) = budget.pbkdf2(s.iterations) {
                last_err = e;
                continue;
            }
            let res = (|| -> Result<Option<Zeroizing<Vec<u8>>>> {
                let dk = pbkdf2(self.hash, pass, &s.salt, s.iterations, self.key_bytes)?;
                let mk = decrypt_af(
                    &*dev,
                    &self.spec(),
                    &dk,
                    s.material_offset,
                    self.key_bytes,
                    s.stripes as usize,
                    self.hash,
                )?;
                budget.pbkdf2(self.mk_iter)?;
                let check = pbkdf2(self.hash, &mk, &self.mk_salt, self.mk_iter, 20)?;
                Ok(ct_eq(&check, &self.mk_digest).then_some(mk))
            })();
            match res {
                Ok(Some(mk)) => {
                    let cipher = SectorCipher::new(&self.cipher_name, &self.cipher_mode, &mk)?;
                    return LuksDevice::new(dev, cipher, self.info(), 0);
                }
                Ok(None) => {}
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

/// Reads and decrypts anti-forensic key material and merges it into a candidate key.
fn decrypt_af(
    dev: &dyn BlockDevice,
    spec: &str,
    key: &[u8],
    offset: u64,
    key_len: usize,
    stripes: usize,
    hash: HashAlg,
) -> Result<Zeroizing<Vec<u8>>> {
    let size = key_len
        .checked_mul(stripes)
        .ok_or_else(|| CryptoError::Corrupt("AF size".into()))?;
    let padded = size.div_ceil(512) * 512;
    let mut buf = Zeroizing::new(read_vec(dev, offset, padded)?);
    let c = SectorCipher::from_spec(spec, key)?;
    c.decrypt_sectors(&mut buf, 512, 0);
    af_merge(&buf, key_len, stripes, hash)
}

// ---------------------------------------------------------------------------- LUKS2

#[derive(Debug, Clone)]
enum Kdf {
    Pbkdf2 {
        hash: HashAlg,
        iterations: u32,
        salt: Vec<u8>,
    },
    Argon2 {
        kind: Argon2Kind,
        time: u32,
        memory: u32,
        cpus: u32,
        salt: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
struct Keyslot2 {
    id: u32,
    key_size: usize,
    area_offset: u64,
    area_encryption: String,
    area_key_size: usize,
    stripes: usize,
    af_hash: HashAlg,
    kdf: Kdf,
    priority: i64,
}

#[derive(Debug, Clone)]
struct Digest2 {
    keyslots: Vec<u32>,
    segments: Vec<u32>,
    hash: HashAlg,
    iterations: u32,
    salt: Vec<u8>,
    digest: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Segment2 {
    id: u32,
    offset: u64,
    size: Option<u64>,
    iv_tweak: u64,
    encryption: String,
    sector_size: u32,
}

impl Keyslot2 {
    /// Estimated derivation cost (see [`kdf_cost_estimate`]).
    fn cost(&self) -> u64 {
        match &self.kdf {
            Kdf::Pbkdf2 { iterations, .. } => kdf_cost_estimate(u64::from(*iterations), 0, 0),
            Kdf::Argon2 { time, memory, .. } => kdf_cost_estimate(0, *time, *memory),
        }
    }
}

/// The keyslots an unlock tries, in order: priority 0 (ignore) skipped, higher
/// priority first, then the cheapest key derivation, then the id.
fn unlock_order(keyslots: &[Keyslot2]) -> Vec<&Keyslot2> {
    let mut order: Vec<&Keyslot2> = keyslots.iter().filter(|k| k.priority != 0).collect();
    order.sort_by_key(|k| (std::cmp::Reverse(k.priority), k.cost(), k.id));
    order
}

struct Luks2 {
    info: LuksHeader,
    keyslots: Vec<Keyslot2>,
    digests: Vec<Digest2>,
    segment: Segment2,
}

fn b64(v: &Value) -> Result<Vec<u8>> {
    let s = v
        .as_str()
        .ok_or_else(|| CryptoError::Corrupt("LUKS2: expected base64 string".into()))?;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| CryptoError::Corrupt(format!("LUKS2 base64: {e}")))
}

/// LUKS2 stores 64-bit numbers as decimal strings; small ones may be JSON numbers.
fn num(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn ids(v: Option<&Value>) -> Vec<u32> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| num(Some(x)).and_then(|n| u32::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// Parses and checks one binary header + JSON area at `off`; returns (seqid, json).
fn luks2_header_at(
    dev: &dyn BlockDevice,
    off: u64,
    secondary: bool,
) -> Result<(u64, Vec<u8>, Vec<u8>)> {
    let bin = read_vec(dev, off, 4096)?;
    let magic: &[u8] = if secondary {
        LUKS2_SECONDARY_MAGIC
    } else {
        LUKS_MAGIC
    };
    if bin.get(..6) != Some(magic) || be16(&bin, 6) != Some(2) {
        return Err(CryptoError::Corrupt("LUKS2 header magic".into()));
    }
    let hdr_size = be64(&bin, 8).unwrap_or(0);
    if !(16384..=MAX_JSON).contains(&hdr_size) || hdr_size & 4095 != 0 {
        return Err(CryptoError::Corrupt(format!(
            "LUKS2 header size {hdr_size}"
        )));
    }
    if be64(&bin, 256) != Some(off) {
        return Err(CryptoError::Corrupt("LUKS2 header offset mismatch".into()));
    }
    let mut all = read_vec(dev, off, hdr_size as usize)?;
    let alg = bin.get(72..104).map(text).unwrap_or_default();
    let stored = bin.get(448..512).map(<[u8]>::to_vec).unwrap_or_default();
    if let Some(c) = all.get_mut(448..512) {
        c.fill(0);
    }
    let hash = HashAlg::parse(&alg)?;
    let sum = hash.hash(&[&all]);
    if stored.get(..sum.len()) != Some(&sum[..]) {
        return Err(CryptoError::Corrupt(
            "LUKS2 header checksum mismatch".into(),
        ));
    }
    let json = all.split_off(4096);
    let end = json.iter().position(|&c| c == 0).unwrap_or(json.len());
    let seq = be64(&bin, 16).unwrap_or(0);
    Ok((seq, bin, json.get(..end).unwrap_or_default().to_vec()))
}

impl Luks2 {
    fn read(dev: &dyn BlockDevice) -> Result<Self> {
        let mut warnings = Vec::new();
        let primary = luks2_header_at(dev, 0, false);
        // The secondary header lives at the primary's hdr_size; probe the usual sizes too.
        let mut secondary = Err(CryptoError::Corrupt("no LUKS2 secondary header".into()));
        let mut offs = vec![];
        if let Ok(b) = read_vec(dev, 0, 16) {
            if let Some(s) = be64(&b, 8).filter(|_| b.get(..6) == Some(LUKS_MAGIC)) {
                offs.push(s);
            }
        }
        offs.extend(LUKS2_SECONDARY_OFFSETS);
        offs.dedup();
        for o in offs {
            if let Ok(s) = luks2_header_at(dev, o, true) {
                secondary = Ok(s);
                break;
            }
        }
        let (bin, json) = match (primary, secondary) {
            (Ok(p), Ok(s)) => {
                if s.0 > p.0 {
                    warnings.push("secondary LUKS2 header is newer; using it".into());
                    (s.1, s.2)
                } else {
                    (p.1, p.2)
                }
            }
            (Ok(p), Err(_)) => {
                warnings.push("secondary LUKS2 header missing or damaged".into());
                (p.1, p.2)
            }
            (Err(e), Ok(s)) => {
                warnings.push(format!(
                    "primary LUKS2 header unusable ({e}); using secondary"
                ));
                (s.1, s.2)
            }
            (Err(e), Err(_)) => return Err(e),
        };
        let v: Value = serde_json::from_slice(&json)
            .map_err(|e| CryptoError::Corrupt(format!("LUKS2 JSON: {e}")))?;
        let bad = |m: &str| CryptoError::Corrupt(format!("LUKS2 JSON: {m}"));

        let mut keyslots = Vec::new();
        let mut slot_info = Vec::new();
        if let Some(obj) = v.get("keyslots").and_then(Value::as_object) {
            let mut ignored = 0usize;
            for (k, s) in obj {
                let id: u32 = k.parse().map_err(|_| bad("keyslot id"))?;
                if id as usize >= MAX_KEYSLOTS || slot_info.len() >= MAX_KEYSLOTS {
                    ignored += 1;
                    continue;
                }
                let kdf_v = s.get("kdf");
                let kdf_type = kdf_v
                    .and_then(|x| x.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string();
                let parsed = (|| -> Result<Keyslot2> {
                    if s.get("type").and_then(Value::as_str) != Some("luks2") {
                        return Err(CryptoError::Unsupported("keyslot type".into()));
                    }
                    let area = s.get("area").ok_or_else(|| bad("area"))?;
                    if area.get("type").and_then(Value::as_str) != Some("raw") {
                        return Err(CryptoError::Unsupported("keyslot area type".into()));
                    }
                    let af = s.get("af").ok_or_else(|| bad("af"))?;
                    if af.get("type").and_then(Value::as_str) != Some("luks1") {
                        return Err(CryptoError::Unsupported("AF type".into()));
                    }
                    let kdf_obj = kdf_v.ok_or_else(|| bad("kdf"))?;
                    let salt = b64(kdf_obj.get("salt").ok_or_else(|| bad("salt"))?)?;
                    let u32f = |o: &Value, k: &str| {
                        num(o.get(k))
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| bad(k))
                    };
                    let kdf = match kdf_type.as_str() {
                        "pbkdf2" => Kdf::Pbkdf2 {
                            hash: HashAlg::parse(
                                kdf_obj.get("hash").and_then(Value::as_str).unwrap_or(""),
                            )?,
                            iterations: u32f(kdf_obj, "iterations")?,
                            salt,
                        },
                        "argon2i" | "argon2id" => Kdf::Argon2 {
                            kind: if kdf_type == "argon2i" {
                                Argon2Kind::I
                            } else {
                                Argon2Kind::Id
                            },
                            time: u32f(kdf_obj, "time")?,
                            memory: u32f(kdf_obj, "memory")?,
                            cpus: u32f(kdf_obj, "cpus")?,
                            salt,
                        },
                        other => return Err(CryptoError::Unsupported(format!("KDF {other}"))),
                    };
                    let key_size = num(s.get("key_size")).ok_or_else(|| bad("key_size"))?;
                    let stripes = num(af.get("stripes")).ok_or_else(|| bad("stripes"))?;
                    let area_key_size =
                        num(area.get("key_size")).ok_or_else(|| bad("area key_size"))?;
                    let key_ok = |k: u64| (1..=MAX_KEY_BYTES as u64).contains(&k);
                    if !key_ok(key_size)
                        || !key_ok(area_key_size)
                        || stripes == 0
                        || stripes > u64::from(MAX_STRIPES)
                    {
                        return Err(bad("keyslot sizes"));
                    }
                    Ok(Keyslot2 {
                        id,
                        key_size: key_size as usize,
                        area_offset: num(area.get("offset")).ok_or_else(|| bad("area offset"))?,
                        area_encryption: area
                            .get("encryption")
                            .and_then(Value::as_str)
                            .ok_or_else(|| bad("area encryption"))?
                            .to_string(),
                        area_key_size: area_key_size as usize,
                        stripes: stripes as usize,
                        af_hash: HashAlg::parse(
                            af.get("hash").and_then(Value::as_str).unwrap_or(""),
                        )?,
                        kdf,
                        priority: s.get("priority").and_then(Value::as_i64).unwrap_or(1),
                    })
                })();
                let kdf_name = match &parsed {
                    Ok(Keyslot2 {
                        kdf: Kdf::Pbkdf2 { hash, .. },
                        ..
                    }) => format!("pbkdf2-{}", hash.name()),
                    _ => kdf_type.clone(),
                };
                slot_info.push(LuksKeyslot {
                    index: id,
                    kdf: kdf_name,
                    active: parsed.is_ok(),
                });
                match parsed {
                    Ok(k) => keyslots.push(k),
                    Err(e) => warnings.push(format!("keyslot {id}: {e}")),
                }
            }
            if ignored > 0 {
                warnings.push(format!(
                    "{ignored} keyslot(s) beyond the LUKS2 limit of {MAX_KEYSLOTS} ignored"
                ));
            }
        }
        slot_info.sort_by_key(|s| s.index);
        // Higher priority first (2 = prefer, 0 = ignore unless named).
        keyslots.sort_by_key(|k| (std::cmp::Reverse(k.priority), k.id));

        let mut digests = Vec::new();
        if let Some(obj) = v.get("digests").and_then(Value::as_object) {
            if obj.len() > MAX_DIGESTS {
                warnings.push(format!(
                    "{} digests; only the first {MAX_DIGESTS} are used",
                    obj.len()
                ));
            }
            for (k, d) in obj.iter().take(MAX_DIGESTS) {
                if d.get("type").and_then(Value::as_str) != Some("pbkdf2") {
                    warnings.push("non-PBKDF2 digest ignored".into());
                    continue;
                }
                let parsed = (|| -> Result<Digest2> {
                    let digest = b64(d.get("digest").ok_or_else(|| bad("digest"))?)?;
                    if !DIGEST_LEN.contains(&digest.len()) {
                        return Err(bad("digest length"));
                    }
                    Ok(Digest2 {
                        keyslots: ids(d.get("keyslots")),
                        segments: ids(d.get("segments")),
                        hash: HashAlg::parse(d.get("hash").and_then(Value::as_str).unwrap_or(""))?,
                        iterations: num(d.get("iterations"))
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| bad("digest iterations"))?,
                        salt: b64(d.get("salt").ok_or_else(|| bad("digest salt"))?)?,
                        digest,
                    })
                })();
                match parsed {
                    Ok(x) => digests.push(x),
                    Err(e) => warnings.push(format!("digest {k} ignored: {e}")),
                }
            }
        }

        let segs = v
            .get("segments")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("segments"))?;
        let mut segments = Vec::new();
        for (k, s) in segs {
            if s.get("type").and_then(Value::as_str) != Some("crypt") {
                warnings.push(format!("segment {k} is not a crypt segment"));
                continue;
            }
            if s.get("integrity").is_some() {
                return Err(CryptoError::Unsupported(
                    "LUKS2 authenticated (dm-integrity) segment".into(),
                ));
            }
            let size = match s.get("size") {
                Some(Value::String(x)) if x == "dynamic" => None,
                other => Some(num(other).ok_or_else(|| bad("segment size"))?),
            };
            segments.push(Segment2 {
                id: k.parse().map_err(|_| bad("segment id"))?,
                offset: num(s.get("offset")).ok_or_else(|| bad("segment offset"))?,
                size,
                iv_tweak: num(s.get("iv_tweak")).unwrap_or(0),
                encryption: s
                    .get("encryption")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("segment encryption"))?
                    .to_string(),
                sector_size: num(s.get("sector_size")).unwrap_or(512) as u32,
            });
        }
        segments.sort_by_key(|s| s.id);
        if segments.len() > 1 {
            warnings.push("multiple segments (reencryption in progress?); using the first".into());
        }
        let segment = segments
            .into_iter()
            .next()
            .ok_or_else(|| bad("no crypt segment"))?;
        if !matches!(segment.sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(bad("segment sector size"));
        }
        let key_bytes = keyslots.first().map(|k| k.key_size).unwrap_or(0);
        let info = LuksHeader {
            version: 2,
            uuid: bin.get(168..208).map(text).unwrap_or_default(),
            label: bin.get(24..72).map(text).unwrap_or_default(),
            cipher: segment.encryption.clone(),
            key_bytes,
            payload_offset: segment.offset,
            payload_len: segment.size,
            sector_size: segment.sector_size,
            keyslots: slot_info,
            warnings,
        };
        Ok(Self {
            info,
            keyslots,
            digests,
            segment,
        })
    }

    fn unlock(&self, dev: Arc<dyn BlockDevice>, pass: &[u8]) -> Result<LuksDevice> {
        let mut last_err = CryptoError::WrongCredentials;
        let mut budget = KdfBudget::default();
        // Preferred slots first, then the cheapest: a few hostile expensive slots
        // cannot spend the budget legitimate ones need. Over-limit slots are skipped.
        for ks in unlock_order(&self.keyslots) {
            let charged = match &ks.kdf {
                Kdf::Pbkdf2 { iterations, .. } => budget.pbkdf2(*iterations),
                Kdf::Argon2 { time, memory, .. } => budget.argon2(*time, *memory),
            };
            if let Err(e) = charged {
                last_err = e;
                continue;
            }
            let res = (|| -> Result<Option<Zeroizing<Vec<u8>>>> {
                let dk = match &ks.kdf {
                    Kdf::Pbkdf2 {
                        hash,
                        iterations,
                        salt,
                    } => pbkdf2(*hash, pass, salt, *iterations, ks.area_key_size)?,
                    Kdf::Argon2 {
                        kind,
                        time,
                        memory,
                        cpus,
                        salt,
                    } => argon2(*kind, pass, salt, *time, *memory, *cpus, ks.area_key_size)?,
                };
                let mk = decrypt_af(
                    &*dev,
                    &ks.area_encryption,
                    &dk,
                    ks.area_offset,
                    ks.key_size,
                    ks.stripes,
                    ks.af_hash,
                )?;
                for d in self.digests.iter().filter(|d| d.keyslots.contains(&ks.id)) {
                    budget.pbkdf2(d.iterations)?;
                    let c = pbkdf2(d.hash, &mk, &d.salt, d.iterations, d.digest.len())?;
                    if ct_eq(&c, &d.digest) {
                        if !d.segments.is_empty() && !d.segments.contains(&self.segment.id) {
                            return Err(CryptoError::Unsupported(
                                "keyslot does not unlock the data segment".into(),
                            ));
                        }
                        return Ok(Some(mk));
                    }
                }
                Ok(None)
            })();
            match res {
                Ok(Some(mk)) => {
                    let cipher = SectorCipher::from_spec(&self.segment.encryption, &mk)?;
                    return LuksDevice::new(dev, cipher, self.info.clone(), self.segment.iv_tweak);
                }
                Ok(None) => {}
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

// ---------------------------------------------------------------------------- device

/// The decrypted payload of an unlocked LUKS container.
pub struct LuksDevice {
    inner: Arc<dyn BlockDevice>,
    cipher: SectorCipher,
    offset: u64,
    len: u64,
    sector_size: u64,
    iv_tweak: u64,
    header: LuksHeader,
}

impl std::fmt::Debug for LuksDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LuksDevice")
            .field("version", &self.header.version)
            .field("cipher", &self.cipher.spec())
            .field("offset", &self.offset)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl LuksDevice {
    fn new(
        inner: Arc<dyn BlockDevice>,
        cipher: SectorCipher,
        header: LuksHeader,
        iv_tweak: u64,
    ) -> Result<Self> {
        let offset = header.payload_offset;
        let avail = inner.len().saturating_sub(offset);
        let len = header.payload_len.map_or(avail, |l| l.min(avail));
        let sector_size = u64::from(header.sector_size.max(512));
        Ok(Self {
            inner,
            cipher,
            offset,
            len: len - len % sector_size,
            sector_size,
            iv_tweak,
            header,
        })
    }

    /// The header the device was unlocked from.
    pub fn header(&self) -> &LuksHeader {
        &self.header
    }

    /// Payload cipher spec actually in use.
    pub fn cipher_spec(&self) -> &str {
        self.cipher.spec()
    }

    /// AES key size in bits.
    pub fn key_bits(&self) -> u32 {
        self.cipher.key_bits()
    }

    /// Decrypts one data unit in place using an explicit 512-byte-unit IV sector number
    /// (used by embedded LUKS containers such as QEMU QCOW2-LUKS).
    pub(crate) fn decrypt_sector(&self, buf: &mut [u8], iv_sector: u64) {
        self.cipher.decrypt(buf, iv_sector);
    }

    /// Underlying encryption sector size in bytes.
    pub(crate) fn crypto_sector_size(&self) -> u64 {
        self.sector_size
    }
}

impl BlockDevice for LuksDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let ss = self.sector_size;
        let iv_step = (ss / 512).max(1);
        read_sectors(self.len, ss, offset, buf, |first, out| {
            self.inner.read_exact_at(self.offset + first * ss, out)?;
            // dm-crypt counts LUKS1/LUKS2 plain/plain64/essiv IVs in 512-byte sector
            // units even when the data encryption unit (`sector_size`) is 4096 bytes.
            for (i, chunk) in out.chunks_mut(ss as usize).enumerate() {
                let iv_sector = first
                    .wrapping_add(i as u64)
                    .wrapping_mul(iv_step)
                    .wrapping_add(self.iv_tweak);
                self.cipher.decrypt(chunk, iv_sector);
            }
            Ok(())
        })
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.sector_size as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(id: u32, priority: i64, kdf: Kdf) -> Keyslot2 {
        Keyslot2 {
            id,
            key_size: 64,
            area_offset: 0,
            area_encryption: "aes-xts-plain64".into(),
            area_key_size: 64,
            stripes: 4000,
            af_hash: HashAlg::Sha256,
            kdf,
            priority,
        }
    }

    #[test]
    fn cheap_preferred_slots_are_tried_first() {
        let argon = |time, memory| Kdf::Argon2 {
            kind: Argon2Kind::Id,
            time,
            memory,
            cpus: 4,
            salt: Vec::new(),
        };
        let pbkdf = |iterations| Kdf::Pbkdf2 {
            hash: HashAlg::Sha256,
            iterations,
            salt: Vec::new(),
        };
        let slots = vec![
            slot(0, 1, argon(32, 1 << 20)),
            slot(1, 1, pbkdf(2_000_000)),
            slot(2, 1, argon(4, 1 << 20)),
            slot(3, 0, pbkdf(1000)),
            slot(4, 2, argon(10, 1 << 20)),
            slot(5, 1, pbkdf(2_000_000)),
        ];
        let ids: Vec<u32> = unlock_order(&slots).iter().map(|k| k.id).collect();
        assert_eq!(ids, vec![4, 1, 5, 2, 0]);
    }
}
