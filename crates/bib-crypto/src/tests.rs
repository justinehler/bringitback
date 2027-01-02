//! Round-trip tests: build encrypted images with independent encryptors, then probe,
//! unlock and read them back through the public API.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::sync::Arc;

use base64::Engine;
use bib_io::{BlockDevice, MemoryBlockDevice};

use crate::bitlocker::{self, EncryptionMethod, ProtectorKind, SectorKey};
use crate::primitives::{af_split, ccm_seal, pbkdf2, Aes, HashAlg};
use crate::sector::SectorCipher;
use crate::veracrypt::{self, Prf};
use crate::{
    probe_encrypted_container, unlock_container, ContainerCredentials, ContainerKind, CryptoError,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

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

/// Plaintext with recognizable markers at every 4 KiB.
fn plaintext(len: usize) -> Vec<u8> {
    let mut p = noise(len, 0xC0FFEE);
    for (i, chunk) in p.chunks_mut(4096).enumerate() {
        let m = format!("BLOCK{i:08}");
        chunk[..m.len()].copy_from_slice(m.as_bytes());
    }
    p
}

fn read_all(dev: &dyn BlockDevice) -> Vec<u8> {
    let mut v = vec![0u8; dev.len() as usize];
    dev.read_exact_at(0, &mut v).unwrap();
    v
}

/// Unaligned reads must agree with the plaintext too.
fn check_unaligned(dev: &dyn BlockDevice, plain: &[u8]) {
    for &(off, len) in &[
        (1usize, 10usize),
        (511, 2),
        (4000, 9000),
        (plain.len() - 7, 7),
    ] {
        let mut b = vec![0u8; len];
        dev.read_exact_at(off as u64, &mut b).unwrap();
        assert_eq!(b, plain[off..off + len], "read at {off}+{len}");
    }
    let mut tail = [0u8; 16];
    assert_eq!(dev.read_at(plain.len() as u64, &mut tail).unwrap(), 0);
}

fn mem(d: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(d))
}

/// A device whose reads touching `[bad.0, bad.1)` fail (a bad sector).
struct FailingDev {
    inner: MemoryBlockDevice,
    bad: Vec<(u64, u64)>,
}

impl BlockDevice for FailingDev {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let end = offset + buf.len() as u64;
        if self.bad.iter().any(|&(a, b)| offset < b && a < end) {
            return Err(std::io::Error::other("bad sector"));
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

fn failing(d: Vec<u8>, bad: &[(u64, u64)]) -> Arc<dyn BlockDevice> {
    Arc::new(FailingDev {
        inner: MemoryBlockDevice::new(d),
        bad: bad.to_vec(),
    })
}

// ------------------------------------------------------------------------- LUKS1

fn build_luks1(pass: &str, hash: HashAlg, mode: &str, key_bytes: usize, plain: &[u8]) -> Vec<u8> {
    let mk = noise(key_bytes, 1);
    let stripes = 4000usize;
    let payload = 4096u32; // sectors
    let mut d = vec![0u8; payload as usize * 512 + plain.len()];
    let h = &mut d[..592];
    h[..6].copy_from_slice(crate::luks::LUKS_MAGIC);
    h[6..8].copy_from_slice(&1u16.to_be_bytes());
    h[8..11].copy_from_slice(b"aes");
    h[40..40 + mode.len()].copy_from_slice(mode.as_bytes());
    h[72..72 + hash.name().len()].copy_from_slice(hash.name().as_bytes());
    h[104..108].copy_from_slice(&payload.to_be_bytes());
    h[108..112].copy_from_slice(&(key_bytes as u32).to_be_bytes());
    let mk_salt = noise(32, 2);
    h[132..164].copy_from_slice(&mk_salt);
    h[164..168].copy_from_slice(&1000u32.to_be_bytes());
    let digest = pbkdf2(hash, &mk, &mk_salt, 1000, 20).unwrap();
    h[112..132].copy_from_slice(&digest);
    h[168..204].copy_from_slice(b"12345678-9abc-def0-1234-56789abcdef0");
    let salt = noise(32, 3);
    for i in 0..8usize {
        let o = 208 + i * 48;
        let active = if i == 0 {
            crate::luks::LUKS1_KEY_ENABLED
        } else {
            0x0000_DEAD
        };
        h[o..o + 4].copy_from_slice(&active.to_be_bytes());
        h[o + 4..o + 8].copy_from_slice(&2000u32.to_be_bytes());
        h[o + 8..o + 40].copy_from_slice(&salt);
        h[o + 40..o + 44].copy_from_slice(&(8 + i as u32 * 512).to_be_bytes());
        h[o + 44..o + 48].copy_from_slice(&(stripes as u32).to_be_bytes());
    }
    // Keyslot 0 material.
    let dk = pbkdf2(hash, pass.as_bytes(), &salt, 2000, key_bytes).unwrap();
    let mut af = af_split(&mk, stripes, hash, 77);
    af.resize(af.len().div_ceil(512) * 512, 0);
    let c = SectorCipher::new("aes", mode, &dk).unwrap();
    for (i, s) in af.chunks_mut(512).enumerate() {
        c.encrypt(s, i as u64);
    }
    d[8 * 512..8 * 512 + af.len()].copy_from_slice(&af);
    // Payload.
    let c = SectorCipher::new("aes", mode, &mk).unwrap();
    let base = payload as usize * 512;
    d[base..].copy_from_slice(plain);
    for (i, s) in d[base..].chunks_mut(512).enumerate() {
        c.encrypt(s, i as u64);
    }
    d
}

#[test]
fn luks1_pbkdf2_xts_roundtrip() {
    let plain = plaintext(256 * KIB);
    let img = build_luks1("correct horse", HashAlg::Sha256, "xts-plain64", 64, &plain);
    let dev = mem(img);
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.kind, ContainerKind::Luks1);
    assert_eq!(info.cipher.as_deref(), Some("aes-xts-plain64"));
    assert_eq!(info.payload_offset, Some(2 * MIB as u64));
    assert_eq!(info.key_slots.iter().filter(|k| k.active).count(), 1);
    assert_eq!(info.key_slots[0].kind, "pbkdf2-sha256");
    let open = unlock_container(
        dev.clone(),
        &ContainerCredentials::passphrase("correct horse"),
    )
    .unwrap();
    assert_eq!(open.len(), plain.len() as u64);
    assert_eq!(read_all(&*open), plain);
    check_unaligned(&*open, &plain);
    let err = unlock_container(dev, &ContainerCredentials::passphrase("wrong")).unwrap_err();
    assert!(matches!(err, CryptoError::WrongCredentials), "{err}");
}

#[test]
fn luks1_sha1_cbc_essiv_and_sha512_variants() {
    let plain = plaintext(64 * KIB);
    for (hash, mode, kb) in [
        (HashAlg::Sha1, "cbc-essiv:sha256", 16),
        (HashAlg::Sha512, "xts-plain64", 32),
        (HashAlg::Sha256, "cbc-plain64", 32),
    ] {
        let dev = mem(build_luks1("pw", hash, mode, kb, &plain));
        let open = unlock_container(dev, &ContainerCredentials::passphrase("pw")).unwrap();
        assert_eq!(read_all(&*open), plain, "{mode}");
    }
}

// ------------------------------------------------------------------------- LUKS2

enum Kdf2 {
    Pbkdf2,
    Argon2(&'static str),
}

fn build_luks2(pass: &str, kdf: Kdf2, sector_size: usize, plain: &[u8], label: &str) -> Vec<u8> {
    build_luks2_with(pass, kdf, sector_size, plain, label, &|j| j)
}

/// Like [`build_luks2`], with `edit` applied to the JSON metadata before it is written.
fn build_luks2_with(
    pass: &str,
    kdf: Kdf2,
    sector_size: usize,
    plain: &[u8],
    label: &str,
    edit: &dyn Fn(String) -> String,
) -> Vec<u8> {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let mk = noise(64, 11);
    let stripes = 4000usize;
    let area_off = 32_768usize;
    let area_size = (64 * stripes).div_ceil(4096) * 4096;
    let seg_off = MIB;
    let salt = noise(32, 12);
    let (kdf_json, dk) = match kdf {
        Kdf2::Pbkdf2 => (
            format!(
                r#"{{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"{}"}}"#,
                b64(&salt)
            ),
            pbkdf2(HashAlg::Sha256, pass.as_bytes(), &salt, 1000, 64).unwrap(),
        ),
        Kdf2::Argon2(t) => {
            let kind = if t == "argon2i" {
                crate::primitives::Argon2Kind::I
            } else {
                crate::primitives::Argon2Kind::Id
            };
            (
                format!(
                    r#"{{"type":"{t}","time":2,"memory":256,"cpus":2,"salt":"{}"}}"#,
                    b64(&salt)
                ),
                crate::primitives::argon2(kind, pass.as_bytes(), &salt, 2, 256, 2, 64).unwrap(),
            )
        }
    };
    let dsalt = noise(32, 13);
    let digest = pbkdf2(HashAlg::Sha256, &mk, &dsalt, 1000, 32).unwrap();
    let json = format!(
        r#"{{"keyslots":{{"0":{{"type":"luks2","key_size":64,"af":{{"type":"luks1","stripes":{stripes},"hash":"sha256"}},"area":{{"type":"raw","offset":"{area_off}","size":"{area_size}","encryption":"aes-xts-plain64","key_size":64}},"kdf":{kdf_json}}}}},"tokens":{{}},"segments":{{"0":{{"type":"crypt","offset":"{seg_off}","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":{sector_size}}}}},"digests":{{"0":{{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":1000,"salt":"{}","digest":"{}"}}}},"config":{{"json_size":"12288","keyslots_size":"{}"}}}}"#,
        b64(&dsalt),
        b64(&digest),
        seg_off - area_off
    );
    let json = edit(json);
    let mut d = vec![0u8; seg_off + plain.len()];
    for (off, magic) in [
        (0usize, crate::luks::LUKS_MAGIC),
        (16384, crate::luks::LUKS2_SECONDARY_MAGIC),
    ] {
        let mut h = vec![0u8; 16384];
        h[..6].copy_from_slice(magic);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&16384u64.to_be_bytes());
        h[16..24].copy_from_slice(&1u64.to_be_bytes());
        h[24..24 + label.len()].copy_from_slice(label.as_bytes());
        h[72..78].copy_from_slice(b"sha256");
        h[104..168].copy_from_slice(&noise(64, 14 + off as u64));
        h[168..204].copy_from_slice(b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        h[256..264].copy_from_slice(&(off as u64).to_be_bytes());
        h[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
        let sum = HashAlg::Sha256.hash(&[&h]);
        h[448..480].copy_from_slice(&sum);
        d[off..off + 16384].copy_from_slice(&h);
    }
    let mut af = af_split(&mk, stripes, HashAlg::Sha256, 99);
    af.resize(af.len().div_ceil(512) * 512, 0);
    let c = SectorCipher::from_spec("aes-xts-plain64", &dk).unwrap();
    for (i, s) in af.chunks_mut(512).enumerate() {
        c.encrypt(s, i as u64);
    }
    d[area_off..area_off + af.len()].copy_from_slice(&af);
    let c = SectorCipher::from_spec("aes-xts-plain64", &mk).unwrap();
    d[seg_off..].copy_from_slice(plain);
    let iv_step = (sector_size / 512).max(1) as u64;
    for (i, s) in d[seg_off..].chunks_mut(sector_size).enumerate() {
        c.encrypt(s, (i as u64) * iv_step);
    }
    d
}

#[test]
fn luks2_pbkdf2_roundtrip_and_secondary_header_fallback() {
    let plain = plaintext(128 * KIB);
    let mut img = build_luks2("hunter2", Kdf2::Pbkdf2, 512, &plain, "backup-disk");
    {
        let dev = mem(img.clone());
        let info = probe_encrypted_container(&*dev).unwrap();
        assert_eq!(info.kind, ContainerKind::Luks2);
        assert_eq!(info.label.as_deref(), Some("backup-disk"));
        assert_eq!(info.key_slots[0].kind, "pbkdf2-sha256");
        assert!(info.warnings.is_empty(), "{:?}", info.warnings);
        let open = unlock_container(dev, &ContainerCredentials::passphrase("hunter2")).unwrap();
        assert_eq!(read_all(&*open), plain);
        check_unaligned(&*open, &plain);
    }
    // Corrupt the primary JSON area: the secondary header takes over.
    img[5000] ^= 0xFF;
    let dev = mem(img);
    let info = probe_encrypted_container(&*dev).unwrap();
    assert!(
        info.warnings.iter().any(|w| w.contains("primary")),
        "{:?}",
        info.warnings
    );
    let open = unlock_container(dev.clone(), &ContainerCredentials::passphrase("hunter2")).unwrap();
    assert_eq!(read_all(&*open), plain);
    assert!(matches!(
        unlock_container(dev, &ContainerCredentials::passphrase("nope")),
        Err(CryptoError::WrongCredentials)
    ));
}

#[test]
fn luks2_argon2_keyslots_with_4k_sectors() {
    let plain = plaintext(64 * KIB);
    for t in ["argon2id", "argon2i"] {
        let dev = mem(build_luks2("s3cret", Kdf2::Argon2(t), 4096, &plain, ""));
        let info = probe_encrypted_container(&*dev).unwrap();
        assert_eq!(info.key_slots[0].kind, t);
        let open = unlock_container(dev, &ContainerCredentials::passphrase("s3cret")).unwrap();
        assert_eq!(open.block_size(), 4096);
        assert_eq!(read_all(&*open), plain);
        check_unaligned(&*open, &plain);
    }
}

#[test]
fn luks2_keyslot_count_is_capped() {
    let plain = plaintext(16 * KIB);
    // 40 extra (unusable) keyslots with ids 1..=40 next to the real keyslot 0.
    let extra: String = (1..=40)
        .map(|i| format!(r#""{i}":{{"type":"luks2"}},"#))
        .collect();
    let dev = mem(build_luks2_with(
        "pw",
        Kdf2::Pbkdf2,
        512,
        &plain,
        "",
        &|j| j.replacen(r#"{"keyslots":{"#, &format!(r#"{{"keyslots":{{{extra}"#), 1),
    ));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.key_slots.len(), crate::luks::MAX_KEYSLOTS);
    assert!(
        info.warnings.iter().any(|w| w.contains("limit of 32")),
        "{:?}",
        info.warnings
    );
    // The genuine keyslot still unlocks.
    let open = unlock_container(dev, &ContainerCredentials::passphrase("pw")).unwrap();
    assert_eq!(read_all(&*open), plain);
}

#[test]
fn luks2_excessive_argon2_memory_is_refused_cleanly() {
    let plain = plaintext(16 * KIB);
    // 2 GiB Argon2 memory cost: refused as unsupported without allocating it.
    let dev = mem(build_luks2_with(
        "pw",
        Kdf2::Argon2("argon2id"),
        512,
        &plain,
        "",
        &|j| j.replace(r#""memory":256"#, r#""memory":2097152"#),
    ));
    let t = std::time::Instant::now();
    let r = unlock_container(dev, &ContainerCredentials::passphrase("pw"));
    assert!(matches!(r, Err(CryptoError::Unsupported(_))), "{r:?}");
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
    assert!(matches!(
        crate::primitives::argon2(
            crate::primitives::Argon2Kind::Id,
            b"pw",
            &[0u8; 16],
            1,
            crate::primitives::MAX_ARGON2_MEMORY_KIB + 1,
            1,
            32
        ),
        Err(CryptoError::Unsupported(_))
    ));
}

#[test]
fn kdf_work_budget_is_bounded() {
    use crate::primitives::{KdfBudget, MAX_ARGON2_MEMORY_KIB, MAX_PBKDF2_ITERATIONS};
    let mut b = KdfBudget::default();
    b.pbkdf2(MAX_PBKDF2_ITERATIONS).unwrap();
    b.pbkdf2(MAX_PBKDF2_ITERATIONS).unwrap();
    assert!(matches!(b.pbkdf2(1), Err(CryptoError::Unsupported(_))));
    // Out-of-range costs are refused by the KDF itself and not charged.
    let mut b = KdfBudget::default();
    for _ in 0..1000 {
        b.argon2(1, MAX_ARGON2_MEMORY_KIB + 1).unwrap();
    }
    // A single slot above the per-slot ceiling is refused without being charged...
    for _ in 0..1000 {
        assert!(matches!(
            b.argon2(33, MAX_ARGON2_MEMORY_KIB),
            Err(CryptoError::Unsupported(_))
        ));
    }
    // ... so 32 legitimate 1 GiB / 4-pass keyslots still fit.
    for _ in 0..32 {
        b.argon2(4, MAX_ARGON2_MEMORY_KIB).unwrap();
    }
    assert!(matches!(b.argon2(1, 8), Err(CryptoError::Unsupported(_))));
}

#[test]
fn luks2_primary_header_lost_or_unreadable_uses_secondary() {
    let plain = plaintext(64 * KIB);
    let img = build_luks2("pw2", Kdf2::Pbkdf2, 512, &plain, "lbl");
    // Overwritten primary binary header: still recognized through `SKUL`.
    let mut zeroed = img.clone();
    zeroed[..4096].fill(0);
    for dev in [mem(zeroed), failing(img, &[(0, 512)])] {
        assert_eq!(crate::luks::detect(&*dev), Some(2));
        let info = probe_encrypted_container(&*dev).unwrap();
        assert_eq!(info.kind, ContainerKind::Luks2);
        assert!(
            info.warnings.iter().any(|w| w.contains("primary")),
            "{:?}",
            info.warnings
        );
        let open = unlock_container(dev, &ContainerCredentials::passphrase("pw2")).unwrap();
        assert_eq!(read_all(&*open), plain);
    }
    // Nothing at all: not LUKS.
    assert_eq!(crate::luks::detect(&*mem(vec![0u8; 8 * MIB])), None);
}

#[test]
fn luks2_oversized_area_key_and_bad_digest_length_are_rejected_at_parse() {
    let plain = plaintext(16 * KIB);
    let dev = mem(build_luks2_with(
        "pw",
        Kdf2::Pbkdf2,
        512,
        &plain,
        "",
        &|j| {
            j.replace(
                r#""aes-xts-plain64","key_size":64"#,
                r#""aes-xts-plain64","key_size":4096"#,
            )
        },
    ));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert!(!info.key_slots[0].active);
    assert!(
        info.warnings.iter().any(|w| w.contains("keyslot 0")),
        "{:?}",
        info.warnings
    );
    assert!(unlock_container(dev, &ContainerCredentials::passphrase("pw")).is_err());

    // A 3-byte digest can never match a real key and is ignored with a warning.
    let dev = mem(build_luks2_with(
        "pw",
        Kdf2::Pbkdf2,
        512,
        &plain,
        "",
        &|j| {
            let at = j.find(r#""digest":""#).unwrap() + 10;
            let end = at + j[at..].find('"').unwrap();
            format!("{}AAAA{}", &j[..at], &j[end..])
        },
    ));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert!(
        info.warnings.iter().any(|w| w.contains("digest")),
        "{:?}",
        info.warnings
    );
    assert!(matches!(
        unlock_container(dev, &ContainerCredentials::passphrase("pw")),
        Err(CryptoError::WrongCredentials)
    ));
}

#[test]
fn luks2_over_limit_argon2_slot_is_skipped_not_fatal() {
    let plain = plaintext(16 * KIB);
    // A preferred keyslot demanding 1000 passes over 1 GiB next to the real one.
    let dev = mem(build_luks2_with(
        "pw",
        Kdf2::Pbkdf2,
        512,
        &plain,
        "",
        &|j| {
            let start = j.find(r#""0":{"#).unwrap() + 4;
            let end = j.find(r#"},"tokens""#).unwrap();
            let slot = &j[start..end];
            let kdf_at = slot.find(r#""kdf":"#).unwrap();
            let evil = format!(
                r#"{}"kdf":{{"type":"argon2id","time":1000,"memory":1048576,"cpus":4,"salt":"AAAAAAAAAAAAAAAAAAAAAA=="}},"priority":2}}"#,
                &slot[..kdf_at]
            );
            format!(r#"{},"1":{evil}{}"#, &j[..end], &j[end..])
        },
    ));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.key_slots.len(), 2);
    let t = std::time::Instant::now();
    let open = unlock_container(dev.clone(), &ContainerCredentials::passphrase("pw")).unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(read_all(&*open), plain);
    // With a wrong password, the skipped slot is reported (it could not be tried).
    assert!(unlock_container(dev, &ContainerCredentials::passphrase("x")).is_err());
}

// --------------------------------------------------------------------- BitLocker

fn fve_entry(etype: u16, vtype: u16, data: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend(((8 + data.len()) as u16).to_le_bytes());
    e.extend(etype.to_le_bytes());
    e.extend(vtype.to_le_bytes());
    e.extend(1u16.to_le_bytes());
    e.extend(data);
    e
}

fn key_entry(method: u32, key: &[u8]) -> Vec<u8> {
    let mut d = method.to_le_bytes().to_vec();
    d.extend(key);
    fve_entry(0, bitlocker::value_type::KEY, &d)
}

fn ccm_key_entry(etype: u16, key: &Aes, nonce: [u8; 12], payload: &[u8]) -> Vec<u8> {
    let mut d = nonce.to_vec();
    d.extend(ccm_seal(key, &nonce, payload));
    fve_entry(etype, bitlocker::value_type::AES_CCM_KEY, &d)
}

enum Prot<'a> {
    Password(&'a str),
    Recovery(&'a str),
    Clear,
}

fn vmk_entry(prot: &Prot<'_>, vmk: &[u8], seq: u8) -> Vec<u8> {
    let (kind, mut props, key) = match prot {
        Prot::Password(p) | Prot::Recovery(p) => {
            let initial = if let Prot::Password(_) = prot {
                let u: Vec<u8> = p.encode_utf16().flat_map(u16::to_le_bytes).collect();
                HashAlg::Sha256
                    .hash(&[&HashAlg::Sha256.hash(&[&u])])
                    .to_vec()
            } else {
                let k = bitlocker::parse_recovery_password(p).unwrap();
                HashAlg::Sha256.hash(&[&k[..]]).to_vec()
            };
            let salt: [u8; 16] = noise(16, 40 + u64::from(seq)).try_into().unwrap();
            let stretched = bitlocker::stretch_key(&initial, &salt);
            let mut sk = 0x1000u32.to_le_bytes().to_vec();
            sk.extend(salt);
            let kind = if let Prot::Password(_) = prot {
                ProtectorKind::Password
            } else {
                ProtectorKind::RecoveryPassword
            };
            (
                kind,
                fve_entry(0, bitlocker::value_type::STRETCH_KEY, &sk),
                stretched.to_vec(),
            )
        }
        Prot::Clear => {
            let k = noise(32, 50);
            (ProtectorKind::ClearKey, key_entry(0x2000, &k), k)
        }
    };
    let aes = Aes::new(&key).unwrap();
    props.extend(ccm_key_entry(0, &aes, [seq; 12], &key_entry(0x2000, vmk)));
    let mut d = vec![seq; 16]; // key GUID
    d.extend([0u8; 8]);
    d.extend([0u8; 2]);
    d.extend(kind.code().to_le_bytes());
    d.extend(props);
    fve_entry(bitlocker::entry_type::VMK, bitlocker::value_type::VMK, &d)
}

/// Builds a BitLocker volume whose decrypted contents equal `plain` (except the FVE
/// metadata areas, which must be zero in `plain`).
fn build_bitlocker(method: EncryptionMethod, prots: &[Prot<'_>], plain: &mut [u8]) -> Vec<u8> {
    let len = plain.len();
    let ss = 512usize;
    let meta = [MIB, 2 * MIB, 3 * MIB];
    let hdr_off = 4 * MIB;
    let hdr_sectors = 16usize;
    for &m in &meta {
        plain[m..m + 64 * KIB].fill(0);
    }
    let (head, rest) = plain.split_at_mut(hdr_off);
    rest[..hdr_sectors * ss].copy_from_slice(&head[..hdr_sectors * ss]);

    let vmk = noise(32, 60);
    let fvek = noise(64, 61);
    let mut ents = Vec::new();
    for (i, p) in prots.iter().enumerate() {
        ents.extend(vmk_entry(p, &vmk, i as u8 + 1));
    }
    let vmk_aes = Aes::new(&vmk).unwrap();
    let fvek_len = match method {
        EncryptionMethod::AesXts128 => 32,
        EncryptionMethod::AesCbc128 => 16,
        EncryptionMethod::AesCbc256 => 32,
        _ => 64,
    };
    ents.extend(ccm_key_entry(
        bitlocker::entry_type::FVEK,
        &vmk_aes,
        [0xEE; 12],
        &key_entry(method.code(), &fvek[..fvek_len]),
    ));
    let desc: Vec<u8> = "DESKTOP-TEST E: 2026-12-04\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    ents.extend(fve_entry(
        bitlocker::entry_type::DESCRIPTION,
        bitlocker::value_type::STRING,
        &desc,
    ));

    let mut block = vec![0u8; 64 + 48];
    block[..8].copy_from_slice(bitlocker::FVE_SIGNATURE);
    block[10..12].copy_from_slice(&2u16.to_le_bytes());
    block[16..24].copy_from_slice(&(len as u64).to_le_bytes());
    block[28..32].copy_from_slice(&(hdr_sectors as u32).to_le_bytes());
    for (i, m) in meta.iter().enumerate() {
        block[32 + i * 8..40 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
    }
    block[56..64].copy_from_slice(&(hdr_off as u64).to_le_bytes());
    let msize = 48 + ents.len();
    block[64..68].copy_from_slice(&(msize as u32).to_le_bytes());
    block[68..72].copy_from_slice(&1u32.to_le_bytes());
    block[72..76].copy_from_slice(&48u32.to_le_bytes());
    block[76..80].copy_from_slice(&(msize as u32).to_le_bytes());
    block[80..96].copy_from_slice(&[0x5A; 16]);
    block[100..104].copy_from_slice(&method.code().to_le_bytes());
    block.extend(ents);

    let key = SectorKey::new(method, &fvek[..fvek_len]).unwrap();
    let mut img = plain.to_vec();
    for (i, sec) in img.chunks_mut(ss).enumerate() {
        let off = (i * ss) as u64;
        if meta
            .iter()
            .any(|&m| (i * ss) >= m && (i * ss) < m + 64 * KIB)
        {
            continue;
        }
        key.encrypt(sec, off, ss as u64);
    }
    // New boot sector over the (relocated) original header.
    img[..hdr_sectors * ss].fill(0);
    img[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    img[3..11].copy_from_slice(bitlocker::FVE_SIGNATURE);
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[13] = 8;
    for (i, m) in meta.iter().enumerate() {
        img[176 + i * 8..184 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
    }
    img[510] = 0x55;
    img[511] = 0xAA;
    for &m in &meta {
        img[m..m + block.len()].copy_from_slice(&block);
    }
    img
}

const RECOVERY: &str = "236808-089419-192665-495704-618299-073414-538373-542366";

fn ntfs_like_plain(len: usize) -> Vec<u8> {
    let mut p = plaintext(len);
    p[3..11].copy_from_slice(b"NTFS    ");
    p
}

#[test]
fn bitlocker_password_and_recovery_password_xts() {
    let mut plain = ntfs_like_plain(6 * MIB);
    let img = build_bitlocker(
        EncryptionMethod::AesXts128,
        &[Prot::Password("Pa55word!"), Prot::Recovery(RECOVERY)],
        &mut plain,
    );
    let dev = mem(img);
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.kind, ContainerKind::BitLocker);
    assert_eq!(info.cipher.as_deref(), Some("aes-xts-128"));
    assert_eq!(info.label.as_deref(), Some("DESKTOP-TEST E: 2026-12-04"));
    let kinds: Vec<_> = info.key_slots.iter().map(|k| k.kind.as_str()).collect();
    assert_eq!(kinds, ["password", "recovery_password"]);
    assert!(!info.unlocks_without_credentials);

    let open =
        unlock_container(dev.clone(), &ContainerCredentials::passphrase("Pa55word!")).unwrap();
    assert_eq!(read_all(&*open), plain);
    check_unaligned(&*open, &plain);
    let mut boot = [0u8; 11];
    open.read_exact_at(0, &mut boot).unwrap();
    assert_eq!(&boot[3..], b"NTFS    ");

    let open = unlock_container(
        dev.clone(),
        &ContainerCredentials::recovery_password(RECOVERY),
    )
    .unwrap();
    assert_eq!(read_all(&*open), plain);

    let err = unlock_container(dev, &ContainerCredentials::passphrase("wrong")).unwrap_err();
    assert!(matches!(err, CryptoError::WrongCredentials), "{err}");
}

#[test]
fn bitlocker_cbc_with_and_without_elephant_diffuser() {
    for method in [
        EncryptionMethod::AesCbc256Diffuser,
        EncryptionMethod::AesCbc128Diffuser,
        EncryptionMethod::AesCbc256,
        EncryptionMethod::AesXts256,
    ] {
        let mut plain = ntfs_like_plain(5 * MIB);
        let img = build_bitlocker(method, &[Prot::Clear], &mut plain);
        let dev = mem(img);
        let info = probe_encrypted_container(&*dev).unwrap();
        assert!(info.unlocks_without_credentials);
        let open = unlock_container(dev, &ContainerCredentials::default()).unwrap();
        assert_eq!(read_all(&*open), plain, "{method:?}");
    }
}

#[test]
fn bitlocker_recovery_password_with_diffuser() {
    let mut plain = ntfs_like_plain(5 * MIB);
    let img = build_bitlocker(
        EncryptionMethod::AesCbc128Diffuser,
        &[Prot::Recovery(RECOVERY)],
        &mut plain,
    );
    let dev = mem(img);
    let open = unlock_container(
        dev.clone(),
        &ContainerCredentials::recovery_password(RECOVERY.replace('-', " ")),
    )
    .unwrap();
    assert_eq!(read_all(&*open), plain);
    // A recovery password with a valid shape but wrong value.
    let wrong = "000000-000011-000022-000033-000044-000055-000066-000077";
    assert!(matches!(
        unlock_container(dev.clone(), &ContainerCredentials::recovery_password(wrong)),
        Err(CryptoError::WrongCredentials)
    ));
    assert!(matches!(
        unlock_container(dev, &ContainerCredentials::default()),
        Err(CryptoError::MissingCredentials(_))
    ));
}

#[test]
fn bitlocker_to_go_discovery_volume() {
    let mut plain = ntfs_like_plain(6 * MIB);
    let mut img = build_bitlocker(
        EncryptionMethod::AesXts128,
        &[Prot::Password("ToGo pass")],
        &mut plain,
    );
    let offsets: Vec<u8> = img[176..200].to_vec();
    img[3..11].copy_from_slice(bitlocker::TO_GO_OEM);
    img[176..200].fill(0);
    img[424..440].copy_from_slice(&bitlocker::TO_GO_GUID);
    img[440..464].copy_from_slice(&offsets);
    let dev = mem(img.clone());
    assert!(bitlocker::detect(&*dev) && bitlocker::is_to_go(&*dev));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.kind, ContainerKind::BitLocker);
    let open = unlock_container(dev, &ContainerCredentials::passphrase("ToGo pass")).unwrap();
    assert_eq!(read_all(&*open), plain);
    // A plain FAT32 volume with the same OEM name but no To Go GUID is not BitLocker.
    img[424..440].fill(0);
    assert!(!bitlocker::detect(&*mem(img)));
}

// --------------------------------------------------------------------- VeraCrypt

struct Vc {
    img: Vec<u8>,
    outer_plain: Vec<u8>,
}

fn build_veracrypt(pass: &str, prf: Prf, pim: Option<u32>, len: usize) -> Vc {
    let iters = veracrypt::iteration_count(prf, pim);
    let keys: [u8; 64] = noise(64, 70).try_into().unwrap();
    let data_off = 131_072usize;
    let data_size = len - 2 * 131_072;
    let mut img = noise(len, 71);
    let salt: [u8; 64] = noise(64, 72).try_into().unwrap();
    let h = veracrypt::build_header(
        pass.as_bytes(),
        &salt,
        prf,
        iters,
        &keys,
        data_size as u64,
        data_off as u64,
        data_size as u64,
        0,
    );
    img[..512].copy_from_slice(&h);
    let salt2: [u8; 64] = noise(64, 73).try_into().unwrap();
    let hb = veracrypt::build_header(
        pass.as_bytes(),
        &salt2,
        prf,
        iters,
        &keys,
        data_size as u64,
        data_off as u64,
        data_size as u64,
        0,
    );
    img[len - 131_072..len - 131_072 + 512].copy_from_slice(&hb);
    let outer_plain = plaintext(data_size);
    img[data_off..data_off + data_size].copy_from_slice(&outer_plain);
    for (i, u) in img[data_off..data_off + data_size]
        .chunks_mut(512)
        .enumerate()
    {
        veracrypt::encrypt_unit(&keys, u, (data_off / 512 + i) as u64);
    }
    Vc { img, outer_plain }
}

#[test]
fn veracrypt_standard_volume_default_pim() {
    let vc = build_veracrypt("vera pass", Prf::Sha512, None, MIB);
    let dev = mem(vc.img);
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.kind, ContainerKind::VeraCrypt);
    assert!(!info.certain);
    let open = veracrypt::unlock(dev.clone(), b"vera pass", None).unwrap();
    assert_eq!(open.header().iterations, 500_000);
    assert_eq!(open.header().location, veracrypt::HeaderLocation::Standard);
    assert_eq!(read_all(&open), vc.outer_plain);
    check_unaligned(&open, &vc.outer_plain);
}

#[test]
fn veracrypt_custom_pim_sha256_and_backup_header() {
    let mut vc = build_veracrypt("pim pass", Prf::Sha256, Some(7), MIB);
    // Destroy the primary header: the backup at end - 128 KiB takes over.
    vc.img[..512].copy_from_slice(&noise(512, 99));
    let dev = mem(vc.img);
    let creds = ContainerCredentials::passphrase("pim pass").with_pim(7);
    let open = unlock_container(dev.clone(), &creds).unwrap();
    assert_eq!(read_all(&*open), vc.outer_plain);
    let vd = veracrypt::unlock(dev.clone(), b"pim pass", Some(7)).unwrap();
    assert_eq!(
        vd.header().location,
        veracrypt::HeaderLocation::StandardBackup
    );
    assert_eq!(vd.header().prf, Prf::Sha256);
    assert_eq!(vd.header().iterations, 22_000);
    assert!(matches!(
        unlock_container(
            dev,
            &ContainerCredentials::passphrase("pim pass").with_pim(8)
        ),
        Err(CryptoError::WrongCredentials)
    ));
    assert!(format!("{creds:?}").contains("<redacted>"));
    assert!(!format!("{creds:?}").contains("pim pass"));
}

#[test]
fn veracrypt_unreadable_first_sector_uses_backup_header() {
    let vc = build_veracrypt("bad sector", Prf::Sha512, Some(1), MIB);
    let len = vc.img.len() as u64;
    let dev = failing(vc.img.clone(), &[(0, 512)]);
    let open = veracrypt::unlock(dev, b"bad sector", Some(1)).unwrap();
    assert_eq!(
        open.header().location,
        veracrypt::HeaderLocation::StandardBackup
    );
    // Every header location unreadable: the read error is reported.
    let dev = failing(vc.img, &[(0, 2 * 65_536), (len - 2 * 65_536, len)]);
    assert!(matches!(
        veracrypt::unlock(dev, b"bad sector", Some(1)),
        Err(CryptoError::Io(_))
    ));
}

#[test]
fn veracrypt_hidden_volume() {
    let len = MIB;
    let mut vc = build_veracrypt("outer", Prf::Sha512, Some(1), len);
    // Hidden volume inside the outer data area, header at 64 KiB.
    let keys: [u8; 64] = noise(64, 80).try_into().unwrap();
    let hidden_size = 256 * KIB;
    let hidden_off = len - 131_072 - hidden_size;
    let salt: [u8; 64] = noise(64, 81).try_into().unwrap();
    let h = veracrypt::build_header(
        b"hidden",
        &salt,
        Prf::Sha512,
        16_000,
        &keys,
        hidden_size as u64,
        hidden_off as u64,
        hidden_size as u64,
        0,
    );
    vc.img[65_536..65_536 + 512].copy_from_slice(&h);
    let hidden_plain = plaintext(hidden_size);
    vc.img[hidden_off..hidden_off + hidden_size].copy_from_slice(&hidden_plain);
    for (i, u) in vc.img[hidden_off..hidden_off + hidden_size]
        .chunks_mut(512)
        .enumerate()
    {
        veracrypt::encrypt_unit(&keys, u, (hidden_off / 512 + i) as u64);
    }
    let dev = mem(vc.img);
    let open = veracrypt::unlock(dev.clone(), b"hidden", Some(1)).unwrap();
    assert_eq!(open.header().location, veracrypt::HeaderLocation::Hidden);
    assert_eq!(read_all(&open), hidden_plain);
    // The outer volume still opens with its own password.
    let outer = veracrypt::unlock(dev, b"outer", Some(1)).unwrap();
    assert_eq!(outer.header().location, veracrypt::HeaderLocation::Standard);
    assert_eq!(&read_all(&outer)[..4096], &vc.outer_plain[..4096]);
}

// ------------------------------------------------------------------------- misc

#[test]
fn plain_data_is_not_a_container() {
    let mut d = vec![0u8; 512 * KIB];
    d[3..11].copy_from_slice(b"NTFS    ");
    let dev = mem(d);
    assert!(probe_encrypted_container(&*dev).is_none());
    assert!(matches!(
        unlock_container(dev, &ContainerCredentials::default()),
        Err(CryptoError::NotEncrypted)
    ));
}

#[test]
fn truncated_luks_header_is_an_error_not_a_panic() {
    let plain = plaintext(16 * KIB);
    let img = build_luks1("pw", HashAlg::Sha256, "xts-plain64", 64, &plain);
    let dev = mem(img[..600].to_vec());
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.kind, ContainerKind::Luks1);
    assert!(unlock_container(dev, &ContainerCredentials::passphrase("pw")).is_err());
}

#[test]
fn bitlocker_protector_count_is_capped() {
    let mut plain = ntfs_like_plain(6 * MIB);
    let prots: Vec<Prot<'_>> = (0..20).map(|_| Prot::Clear).collect();
    let dev = mem(build_bitlocker(
        EncryptionMethod::AesXts128,
        &prots,
        &mut plain,
    ));
    let info = probe_encrypted_container(&*dev).unwrap();
    assert_eq!(info.key_slots.len(), bitlocker::MAX_PROTECTORS);
    // A capped list still unlocks through one of the kept clear keys.
    let open = unlock_container(dev, &ContainerCredentials::default()).unwrap();
    assert_eq!(read_all(&*open), plain);
}

// ------------------------------------------------ BitLocker interrupted conversion

/// Builds a BitLocker volume where ONLY sectors inside `actually_encrypted` are encrypted,
/// while FVE metadata records `curr_state`, `next_state`, `recorded_enc_size`, and optional
/// extra FVE entries (e.g. `CONVERSION_INFO`).
#[allow(clippy::too_many_arguments)]
fn build_interrupted_bitlocker(
    method: EncryptionMethod,
    plain: &mut [u8],
    curr_state: u16,
    next_state: u16,
    recorded_enc_size: u64,
    extra_entries: &[u8],
    actually_encrypted: &dyn Fn(u64) -> bool,
) -> Vec<u8> {
    let ss = 512usize;
    let meta = [MIB, 2 * MIB, 3 * MIB];
    let hdr_off = 5 * MIB;
    let hdr_sectors = 16usize;
    for &m in &meta {
        plain[m..m + 64 * KIB].fill(0);
    }
    let (head, rest) = plain.split_at_mut(hdr_off);
    rest[..hdr_sectors * ss].copy_from_slice(&head[..hdr_sectors * ss]);

    let vmk = noise(32, 600);
    let fvek = noise(64, 601);
    let mut ents = vmk_entry(&Prot::Clear, &vmk, 1);
    let vmk_aes = Aes::new(&vmk).unwrap();
    let fvek_len = match method {
        EncryptionMethod::AesXts128 => 32,
        EncryptionMethod::AesCbc128 => 16,
        EncryptionMethod::AesCbc256 => 32,
        _ => 64,
    };
    ents.extend(ccm_key_entry(
        bitlocker::entry_type::FVEK,
        &vmk_aes,
        [0xEE; 12],
        &key_entry(method.code(), &fvek[..fvek_len]),
    ));
    ents.extend_from_slice(extra_entries);

    let mut block = vec![0u8; 64 + 48];
    block[..8].copy_from_slice(bitlocker::FVE_SIGNATURE);
    block[10..12].copy_from_slice(&2u16.to_le_bytes());
    block[12..14].copy_from_slice(&curr_state.to_le_bytes());
    block[14..16].copy_from_slice(&next_state.to_le_bytes());
    block[16..24].copy_from_slice(&recorded_enc_size.to_le_bytes());
    block[28..32].copy_from_slice(&(hdr_sectors as u32).to_le_bytes());
    for (i, m) in meta.iter().enumerate() {
        block[32 + i * 8..40 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
    }
    block[56..64].copy_from_slice(&(hdr_off as u64).to_le_bytes());
    let msize = 48 + ents.len();
    block[64..68].copy_from_slice(&(msize as u32).to_le_bytes());
    block[68..72].copy_from_slice(&1u32.to_le_bytes());
    block[72..76].copy_from_slice(&48u32.to_le_bytes());
    block[76..80].copy_from_slice(&(msize as u32).to_le_bytes());
    block[80..96].copy_from_slice(&[0x5A; 16]);
    block[100..104].copy_from_slice(&method.code().to_le_bytes());
    block.extend(ents);

    let key = SectorKey::new(method, &fvek[..fvek_len]).unwrap();
    let mut img = plain.to_vec();
    for (i, sec) in img.chunks_mut(ss).enumerate() {
        let off = (i * ss) as u64;
        if meta
            .iter()
            .any(|&m| (i * ss) >= m && (i * ss) < m + 64 * KIB)
        {
            continue;
        }
        // Windows BitLocker always encrypts the relocated volume header block at
        // `hdr_off..hdr_off + hdr_sectors * ss` before writing `-FVE-FS-` at sector 0.
        let in_relocated_hdr = (i * ss) >= hdr_off && (i * ss) < hdr_off + hdr_sectors * ss;
        if in_relocated_hdr || actually_encrypted(off) {
            key.encrypt(sec, off, ss as u64);
        }
    }
    img[..hdr_sectors * ss].fill(0);
    img[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    img[3..11].copy_from_slice(bitlocker::FVE_SIGNATURE);
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[13] = 8;
    for (i, m) in meta.iter().enumerate() {
        img[176 + i * 8..184 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
    }
    img[510] = 0x55;
    img[511] = 0xAA;
    for &m in &meta {
        img[m..m + block.len()].copy_from_slice(&block);
    }
    img
}

/// Generates structured, low-entropy NTFS-like plaintext (realistic MFT records + text).
fn structured_ntfs_plain(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[3..11].copy_from_slice(b"NTFS    ");
    for (i, sec) in p.chunks_mut(512).enumerate().skip(16) {
        if i % 3 == 0 {
            sec[..4].copy_from_slice(b"FILE");
            let tag = format!("MFT-REC-{i:06}");
            sec[16..16 + tag.len()].copy_from_slice(tag.as_bytes());
        } else if i % 3 == 1 {
            let line = format!("USER-DOC-SECTOR-{i:06} ");
            for chunk in sec.chunks_mut(line.len()) {
                chunk.copy_from_slice(&line.as_bytes()[..chunk.len()]);
            }
        }
        // i % 3 == 2 stays all-zero free space.
    }
    p
}

#[test]
fn bitlocker_interrupted_encrypting_and_straddling_reads() {
    let total = 8 * MIB;
    let boundary = (total / 2) as u64; // 4 MiB = exact 50%
    let mut plain = structured_ntfs_plain(total);
    let img = build_interrupted_bitlocker(
        EncryptionMethod::AesXts256,
        &mut plain,
        bitlocker::conversion_state::SWITCHING,
        bitlocker::conversion_state::ENCRYPTED,
        boundary,
        &[],
        &|off| off < boundary,
    );
    let dev = mem(img);
    let vol = bitlocker::BitLockerVolume::read(&*dev).unwrap();
    let info = vol.info();
    assert_eq!(
        info.conversion.mode,
        bitlocker::ConversionState::EncryptingAt(boundary)
    );
    assert!(info.conversion.is_interrupted());
    assert!(info.conversion.is_encrypted(boundary - 512));
    assert!(!info.conversion.is_encrypted(boundary));

    let open = vol.unlock_clear_key(dev).unwrap();
    assert_eq!(read_all(&open), plain);

    // Unaligned read straddling the exact 50% conversion boundary!
    let mut straddle = vec![0u8; 4096];
    let start = boundary - 1777;
    open.read_exact_at(start, &mut straddle).unwrap();
    assert_eq!(&straddle[..], &plain[start as usize..start as usize + 4096]);
}

#[test]
fn bitlocker_interrupted_decrypting_and_straddling_reads() {
    let total = 8 * MIB;
    let boundary = (total / 2) as u64; // first 50% plaintext, rest encrypted
    let mut plain = structured_ntfs_plain(total);
    let img = build_interrupted_bitlocker(
        EncryptionMethod::AesXts128,
        &mut plain,
        bitlocker::conversion_state::DECRYPTING,
        bitlocker::conversion_state::DECRYPTED,
        boundary,
        &[],
        &|off| off >= boundary,
    );
    let dev = mem(img);
    let vol = bitlocker::BitLockerVolume::read(&*dev).unwrap();
    assert_eq!(
        vol.conversion.mode,
        bitlocker::ConversionState::DecryptingAt(boundary)
    );
    assert!(!vol.conversion.is_encrypted(boundary - 512));
    assert!(vol.conversion.is_encrypted(boundary));

    let open = vol.unlock_clear_key(dev).unwrap();
    assert_eq!(read_all(&open), plain);

    // Unaligned read straddling the exact 50% decryption boundary!
    let mut straddle = vec![0u8; 3333];
    let start = boundary - 1111;
    open.read_exact_at(start, &mut straddle).unwrap();
    assert_eq!(&straddle[..], &plain[start as usize..start as usize + 3333]);
}

#[test]
fn bitlocker_heuristic_detects_stale_metadata_interrupted_boundaries() {
    let total = 8 * MIB;
    // Pick a non-power-of-two sector boundary (4 MiB + 37 * 512 bytes) to verify
    // binary search pinpoints the exact sector!
    let boundary = (4 * MIB + 37 * 512) as u64;

    // Case 1: Interrupted encryption whose metadata is stale (claims FullyEncrypted).
    let mut plain_enc = structured_ntfs_plain(total);
    let img_enc = build_interrupted_bitlocker(
        EncryptionMethod::AesXts256,
        &mut plain_enc,
        bitlocker::conversion_state::ENCRYPTED,
        bitlocker::conversion_state::ENCRYPTED,
        total as u64,
        &[],
        &|off| off < boundary,
    );
    let dev_enc = mem(img_enc);
    let open_enc = bitlocker::BitLockerVolume::read(&*dev_enc)
        .unwrap()
        .unlock_clear_key(dev_enc)
        .unwrap();
    assert_eq!(
        open_enc.conversion().mode,
        bitlocker::ConversionState::FullyEncrypted
    );
    let detected = bitlocker::detect_interrupted_boundary(&open_enc, 64)
        .unwrap()
        .unwrap();
    assert_eq!(
        detected.mode,
        bitlocker::ConversionState::EncryptingAt(boundary)
    );
    let stitched = open_enc.with_conversion(detected);
    assert_eq!(read_all(&stitched), plain_enc);

    // Case 2: Interrupted decryption whose metadata is stale (claims FullyEncrypted).
    let mut plain_dec = structured_ntfs_plain(total);
    let img_dec = build_interrupted_bitlocker(
        EncryptionMethod::AesXts128,
        &mut plain_dec,
        bitlocker::conversion_state::ENCRYPTED,
        bitlocker::conversion_state::ENCRYPTED,
        total as u64,
        &[],
        &|off| off >= boundary,
    );
    let dev_dec = mem(img_dec);
    let open_dec = bitlocker::BitLockerVolume::read(&*dev_dec)
        .unwrap()
        .unlock_clear_key(dev_dec)
        .unwrap();
    let detected = bitlocker::detect_interrupted_boundary(&open_dec, 64)
        .unwrap()
        .unwrap();
    assert_eq!(
        detected.mode,
        bitlocker::ConversionState::DecryptingAt(boundary)
    );
    let stitched = open_dec.with_conversion(detected);
    assert_eq!(read_all(&stitched), plain_dec);
}

#[test]
fn bitlocker_paused_conversion_explicit_eow_range_entry() {
    let total = 8 * MIB;
    let range_start = (4 * MIB) as u64;
    let range_len = (2 * MIB) as u64;
    let mut range_data = Vec::new();
    range_data.extend_from_slice(&range_start.to_le_bytes());
    range_data.extend_from_slice(&range_len.to_le_bytes());
    let conv_entry = fve_entry(
        bitlocker::entry_type::CONVERSION_INFO,
        bitlocker::value_type::OFFSET_SIZE,
        &range_data,
    );

    let mut plain = structured_ntfs_plain(total);
    let img = build_interrupted_bitlocker(
        EncryptionMethod::AesXts128,
        &mut plain,
        bitlocker::conversion_state::PAUSED_ENCRYPTING,
        bitlocker::conversion_state::ENCRYPTED,
        range_start + range_len,
        &conv_entry,
        &|off| off >= range_start && off < range_start + range_len,
    );
    let dev = mem(img);
    let vol = bitlocker::BitLockerVolume::read(&*dev).unwrap();
    assert_eq!(
        vol.conversion.mode,
        bitlocker::ConversionState::PausedAt(range_start + range_len)
    );
    assert_eq!(
        vol.conversion.encrypted_ranges,
        vec![(range_start, range_start + range_len)]
    );
    let open = vol.unlock_clear_key(dev).unwrap();
    assert_eq!(read_all(&open), plain);
}

#[test]
fn encrypted_qcow2_rejects_cluster_smaller_than_luks_sector_size() {
    use crate::disk_image::{
        EncryptedQcow2Device, QCOW2_CRYPT_LUKS, QCOW2_EXT_CRYPTO_HEADER, QCOW2_MAGIC,
    };

    // Build a valid LUKS2 header with crypto sector_size = 4096 bytes.
    let luks2 = build_luks2("qcow2-pass", Kdf2::Pbkdf2, 4096, &[], "");
    let cluster_bits = 9u32; // 512-byte QCOW2 clusters (< 4096-byte LUKS2 sector size!)
    let cluster_size = 1usize << cluster_bits;
    let l1_off = cluster_size as u64;
    let luks_off = (cluster_size * 2) as u64;
    let luks_len = luks2.len() as u64;
    let mut img = vec![0u8; luks_off as usize + luks2.len()];

    img[..4].copy_from_slice(QCOW2_MAGIC);
    img[4..8].copy_from_slice(&3u32.to_be_bytes());
    img[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
    img[24..32].copy_from_slice(&(4096u64).to_be_bytes());
    img[32..36].copy_from_slice(&QCOW2_CRYPT_LUKS.to_be_bytes());
    img[36..40].copy_from_slice(&1u32.to_be_bytes());
    img[40..48].copy_from_slice(&l1_off.to_be_bytes());
    img[100..104].copy_from_slice(&104u32.to_be_bytes());
    img[104..108].copy_from_slice(&QCOW2_EXT_CRYPTO_HEADER.to_be_bytes());
    img[108..112].copy_from_slice(&16u32.to_be_bytes());
    img[112..120].copy_from_slice(&luks_off.to_be_bytes());
    img[120..128].copy_from_slice(&luks_len.to_be_bytes());
    img[luks_off as usize..].copy_from_slice(&luks2);

    let dev = mem(img);
    let res = EncryptedQcow2Device::unlock(dev, b"qcow2-pass");
    assert!(
        matches!(res, Err(CryptoError::Corrupt(_))),
        "QCOW2 cluster_size (512) < LUKS2 sector_size (4096) must be rejected in unlock, got {res:?}"
    );
}
