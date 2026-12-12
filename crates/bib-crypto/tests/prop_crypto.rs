//! Deterministic property-based & fuzz suite for `bib-crypto` containers and primitives
//! (Track A6).
//!
//! Covers LUKS1, LUKS2, BitLocker (including BitLocker To Go), VeraCrypt (standard,
//! hidden, and backup header fallback), hostile LUKS2 DoS/OOM bounds, and randomized
//! AEAD / RFC 3394 key-wrap / XTS round-trip & 1-bit tamper rejection.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use bib_crypto::aead::{
    ccm_decrypt, ccm_encrypt, chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, gcm_decrypt,
    gcm_encrypt, AesKey, TagMismatch,
};
use bib_crypto::bitlocker::{self, EncryptionMethod, ProtectorKind};
use bib_crypto::kdf::{self, Prf as KdfPrf};
use bib_crypto::luks::{
    self, LUKS1_KEY_ENABLED, LUKS2_SECONDARY_MAGIC, LUKS2_SECONDARY_OFFSETS, LUKS_MAGIC,
};
use bib_crypto::primitives::{aes_key_unwrap, aes_key_wrap, Aes, Xts, MAX_PBKDF2_ITERATIONS};
use bib_crypto::veracrypt::{self, HeaderLocation, Prf as VcPrf};
use bib_crypto::{
    probe_encrypted_container, unlock_container, ContainerCredentials, ContainerKind, CryptoError,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use sha2::{Digest, Sha256, Sha512};

const KIB: usize = 1024;

// ------------------------------------------------------------------ deterministic PRNG

#[derive(Clone, Copy, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn range_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        lo + self.next_usize(hi_inclusive - lo + 1)
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for b in &mut out {
            *b = self.next_u64() as u8;
        }
        out
    }

    fn nonzero_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for b in &mut out {
            *b = (self.next_u64() as u8) % 255 + 1;
        }
        out
    }
}

fn mem(bytes: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(bytes))
}

/// Device whose reads touching any `[a, b)` in `bad` fail with an I/O error.
struct FailingDev {
    inner: MemoryBlockDevice,
    bad: Vec<(u64, u64)>,
}

impl BlockDevice for FailingDev {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        if self.bad.iter().any(|&(a, b)| offset < b && a < end) {
            return Err(std::io::Error::other("injected sector I/O error"));
        }
        self.inner.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

fn failing(data: Vec<u8>, bad: &[(u64, u64)]) -> Arc<dyn BlockDevice> {
    Arc::new(FailingDev {
        inner: MemoryBlockDevice::new(data),
        bad: bad.to_vec(),
    })
}

fn assert_ragged_roundtrip(
    dev: &dyn BlockDevice,
    plain: &[u8],
    sector_size: usize,
    rng: &mut SplitMix64,
    label: &str,
) {
    assert_eq!(dev.len(), plain.len() as u64, "{label}: length mismatch");
    let mut full = vec![0xAAu8; plain.len()];
    dev.read_exact_at(0, &mut full)
        .unwrap_or_else(|e| panic!("{label}: full read failed: {e}"));
    assert_eq!(full, plain, "{label}: full plaintext mismatch");

    let mut probes = vec![
        (0usize, 0usize),
        (0, 1),
        (sector_size - 1, 2),
        (sector_size - 13, 29),
        (plain.len() - 1, 1),
        (plain.len() - 17, 64),
        (plain.len(), 32),
        (plain.len() + 1024, 16),
    ];
    for _ in 0..32 {
        let off = rng.next_usize(plain.len());
        let len = rng.range_usize(1, (sector_size * 4).min(plain.len()).max(1));
        probes.push((off, len));
    }

    for (off, req) in probes {
        let mut buf = vec![0x55u8; req];
        let got = dev
            .read_at(off as u64, &mut buf)
            .unwrap_or_else(|e| panic!("{label}: read_at({off}, {req}) failed: {e}"));
        let want = if off >= plain.len() {
            0
        } else {
            req.min(plain.len() - off)
        };
        assert_eq!(got, want, "{label}: short read at {off}+{req}");
        if want > 0 {
            assert_eq!(
                buf[..got],
                plain[off..off + got],
                "{label}: byte mismatch at {off}+{req}"
            );
        }
    }
}

// ------------------------------------------------------------------ inline container builders

fn le_iv(n: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&n.to_le_bytes());
    iv
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn af_diffuse_sha256(buf: &mut [u8]) {
    for (i, chunk) in buf.chunks_mut(32).enumerate() {
        let h = sha256_parts(&[&(i as u32).to_be_bytes(), chunk]);
        let n = chunk.len();
        chunk.copy_from_slice(&h[..n]);
    }
}

fn af_split_sha256(key: &[u8], stripes: usize, rng: &mut SplitMix64) -> Vec<u8> {
    let n = key.len();
    let mut out = vec![0u8; n * stripes];
    let mut d = vec![0u8; n];
    for s in 0..stripes - 1 {
        let block = &mut out[s * n..(s + 1) * n];
        for b in block.iter_mut() {
            *b = rng.next_u64() as u8;
        }
        for (a, b) in d.iter_mut().zip(block.iter()) {
            *a ^= b;
        }
        af_diffuse_sha256(&mut d);
    }
    let last = &mut out[(stripes - 1) * n..];
    for ((o, a), k) in last.iter_mut().zip(&d).zip(key) {
        *o = a ^ k;
    }
    out
}

fn build_luks1_xts(pass: &str, key_bytes: usize, plain: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mk = rng.bytes(key_bytes);
    let stripes = 256usize;
    let payload_sectors = 256u32; // 128 KiB header + keyslot area
    let base = payload_sectors as usize * 512;
    let mut d = vec![0u8; base + plain.len()];

    let h = &mut d[..592];
    h[..6].copy_from_slice(LUKS_MAGIC);
    h[6..8].copy_from_slice(&1u16.to_be_bytes());
    h[8..11].copy_from_slice(b"aes");
    h[40..51].copy_from_slice(b"xts-plain64");
    h[72..78].copy_from_slice(b"sha256");
    h[104..108].copy_from_slice(&payload_sectors.to_be_bytes());
    h[108..112].copy_from_slice(&(key_bytes as u32).to_be_bytes());

    let mk_salt = rng.bytes(32);
    h[132..164].copy_from_slice(&mk_salt);
    h[164..168].copy_from_slice(&100u32.to_be_bytes());
    let digest = kdf::pbkdf2(KdfPrf::Sha256, &mk, &mk_salt, 100, 20).unwrap();
    h[112..132].copy_from_slice(&digest);
    h[168..204].copy_from_slice(b"11111111-2222-3333-4444-555555555555");

    let salt = rng.bytes(32);
    for i in 0..8usize {
        let o = 208 + i * 48;
        let active = if i == 0 {
            LUKS1_KEY_ENABLED
        } else {
            0x0000_DEAD
        };
        h[o..o + 4].copy_from_slice(&active.to_be_bytes());
        h[o + 4..o + 8].copy_from_slice(&150u32.to_be_bytes());
        h[o + 8..o + 40].copy_from_slice(&salt);
        h[o + 40..o + 44].copy_from_slice(&(8 + i as u32 * 64).to_be_bytes());
        h[o + 44..o + 48].copy_from_slice(&(stripes as u32).to_be_bytes());
    }

    let dk = kdf::pbkdf2(KdfPrf::Sha256, pass.as_bytes(), &salt, 150, key_bytes).unwrap();
    let mut af = af_split_sha256(&mk, stripes, rng);
    af.resize(af.len().div_ceil(512) * 512, 0);
    let xts_ks = Xts::new(&dk).unwrap();
    xts_ks.encrypt_units(&mut af, 0, 512).unwrap();
    d[8 * 512..8 * 512 + af.len()].copy_from_slice(&af);

    let xts_pl = Xts::new(&mk).unwrap();
    d[base..].copy_from_slice(plain);
    xts_pl.encrypt_units(&mut d[base..], 0, 512).unwrap();
    d
}

enum Luks2Kdf {
    Pbkdf2,
    Argon2id,
    Argon2i,
}

fn build_luks2_with(
    pass: &str,
    kdf_kind: Luks2Kdf,
    sector_size: usize,
    hdr_size: usize,
    plain: &[u8],
    rng: &mut SplitMix64,
    edit_json: &dyn Fn(String) -> String,
) -> Vec<u8> {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let mk = rng.bytes(64);
    let stripes = 256usize;
    let area_off = hdr_size * 2;
    let area_size = (64 * stripes).div_ceil(4096) * 4096;
    let seg_off = (area_off + area_size).div_ceil(4096) * 4096;
    let salt = rng.bytes(32);

    let (kdf_json, dk) = match kdf_kind {
        Luks2Kdf::Pbkdf2 => {
            let dk = kdf::pbkdf2(KdfPrf::Sha256, pass.as_bytes(), &salt, 150, 64)
                .unwrap()
                .to_vec();
            (
                format!(
                    r#"{{"type":"pbkdf2","hash":"sha256","iterations":150,"salt":"{}"}}"#,
                    b64(&salt)
                ),
                dk,
            )
        }
        Luks2Kdf::Argon2id | Luks2Kdf::Argon2i => {
            let (name, alg) = match kdf_kind {
                Luks2Kdf::Argon2i => ("argon2i", argon2::Algorithm::Argon2i),
                _ => ("argon2id", argon2::Algorithm::Argon2id),
            };
            let params = argon2::Params::new(128, 1, 1, Some(64)).unwrap();
            let a = argon2::Argon2::new(alg, argon2::Version::V0x13, params);
            let mut dk = vec![0u8; 64];
            a.hash_password_into(pass.as_bytes(), &salt, &mut dk)
                .unwrap();
            (
                format!(
                    r#"{{"type":"{name}","time":1,"memory":128,"cpus":1,"salt":"{}"}}"#,
                    b64(&salt)
                ),
                dk,
            )
        }
    };

    let dsalt = rng.bytes(32);
    let digest = kdf::pbkdf2(KdfPrf::Sha256, &mk, &dsalt, 100, 32).unwrap();

    let json = format!(
        r#"{{"keyslots":{{"0":{{"type":"luks2","key_size":64,"af":{{"type":"luks1","stripes":{stripes},"hash":"sha256"}},"area":{{"type":"raw","offset":"{area_off}","size":"{area_size}","encryption":"aes-xts-plain64","key_size":64}},"kdf":{kdf_json}}}}},"tokens":{{}},"segments":{{"0":{{"type":"crypt","offset":"{seg_off}","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":{sector_size}}}}},"digests":{{"0":{{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":100,"salt":"{}","digest":"{}"}}}},"config":{{"json_size":"{}","keyslots_size":"{}"}}}}"#,
        b64(&dsalt),
        b64(&digest),
        hdr_size - 4096,
        seg_off - area_off
    );
    let json = edit_json(json);

    let mut d = vec![0u8; seg_off + plain.len()];
    for (off, magic) in [(0usize, LUKS_MAGIC), (hdr_size, LUKS2_SECONDARY_MAGIC)] {
        let mut h = vec![0u8; hdr_size];
        h[..6].copy_from_slice(magic);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        h[16..24].copy_from_slice(&1u64.to_be_bytes());
        h[24..34].copy_from_slice(b"prop-luks2");
        h[72..78].copy_from_slice(b"sha256");
        let hsalt = rng.bytes(64);
        h[104..168].copy_from_slice(&hsalt);
        h[168..204].copy_from_slice(b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        h[256..264].copy_from_slice(&(off as u64).to_be_bytes());
        h[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
        let sum = sha256_parts(&[&h]);
        h[448..480].copy_from_slice(&sum);
        d[off..off + hdr_size].copy_from_slice(&h);
    }

    let mut af = af_split_sha256(&mk, stripes, rng);
    af.resize(af.len().div_ceil(512) * 512, 0);
    let xts_ks = Xts::new(&dk).unwrap();
    xts_ks.encrypt_units(&mut af, 0, 512).unwrap();
    d[area_off..area_off + af.len()].copy_from_slice(&af);

    let xts_pl = Xts::new(&mk).unwrap();
    d[seg_off..].copy_from_slice(plain);
    let iv_step = (sector_size / 512).max(1) as u64;
    for (i, sec) in d[seg_off..].chunks_mut(sector_size).enumerate() {
        xts_pl.process(sec, le_iv((i as u64) * iv_step), false);
    }
    d
}

// --- BitLocker builder ---

fn fve_entry(etype: u16, vtype: u16, data: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend(((8 + data.len()) as u16).to_le_bytes());
    e.extend(etype.to_le_bytes());
    e.extend(vtype.to_le_bytes());
    e.extend(1u16.to_le_bytes());
    e.extend(data);
    e
}

fn fve_key_entry(method: u32, key: &[u8]) -> Vec<u8> {
    let mut d = method.to_le_bytes().to_vec();
    d.extend(key);
    fve_entry(0, bitlocker::value_type::KEY, &d)
}

fn fve_ccm_entry(etype: u16, key: &[u8], nonce: [u8; 12], payload: &[u8]) -> Vec<u8> {
    let aes = AesKey::new(key).unwrap();
    let mut ct = payload.to_vec();
    let tag = ccm_encrypt(&aes, &nonce, &[], &mut ct, 16).unwrap();
    let mut d = nonce.to_vec();
    d.extend_from_slice(&tag);
    d.extend_from_slice(&ct);
    fve_entry(etype, bitlocker::value_type::AES_CCM_KEY, &d)
}

fn cbc_encrypt(aes: &Aes, mut iv: [u8; 16], buf: &mut [u8]) {
    let (blocks, _) = buf.as_chunks_mut::<16>();
    for block in blocks {
        for (b, c) in block.iter_mut().zip(iv.iter()) {
            *b ^= *c;
        }
        aes.encrypt(block);
        iv = *block;
    }
}

fn diffuser_a_encrypt(d: &mut [u32]) {
    const RA: [u32; 4] = [9, 0, 13, 0];
    let n = d.len();
    for _ in 0..5 {
        for i in (0..n).rev() {
            let v = d[(i + n - 2) % n] ^ d[(i + n - 5) % n].rotate_left(RA[i % 4]);
            d[i] = d[i].wrapping_sub(v);
        }
    }
}

fn diffuser_b_encrypt(d: &mut [u32]) {
    const RB: [u32; 4] = [0, 10, 0, 25];
    let n = d.len();
    for _ in 0..3 {
        for i in (0..n).rev() {
            let v = d[(i + 2) % n] ^ d[(i + 5) % n].rotate_left(RB[i % 4]);
            d[i] = d[i].wrapping_sub(v);
        }
    }
}

fn encrypt_bitlocker_sector(
    method: EncryptionMethod,
    fvek: &[u8],
    sec: &mut [u8],
    off: u64,
    ss: u64,
) {
    match method {
        EncryptionMethod::AesXts128 => {
            let xts = Xts::new(&fvek[..32]).unwrap();
            xts.process(sec, le_iv(off / ss), false);
        }
        EncryptionMethod::AesXts256 => {
            let xts = Xts::new(&fvek[..64]).unwrap();
            xts.process(sec, le_iv(off / ss), false);
        }
        EncryptionMethod::AesCbc128
        | EncryptionMethod::AesCbc256
        | EncryptionMethod::AesCbc128Diffuser
        | EncryptionMethod::AesCbc256Diffuser => {
            let klen = match method {
                EncryptionMethod::AesCbc128 | EncryptionMethod::AesCbc128Diffuser => 16,
                _ => 32,
            };
            let aes = Aes::new(&fvek[..klen]).unwrap();
            let has_diff = matches!(
                method,
                EncryptionMethod::AesCbc128Diffuser | EncryptionMethod::AesCbc256Diffuser
            );
            if has_diff {
                let tweak = Aes::new(&fvek[32..32 + klen]).unwrap();
                let mut a = le_iv(off);
                let mut b = le_iv(off);
                b[15] = 0x80;
                tweak.encrypt(&mut a);
                tweak.encrypt(&mut b);
                let mut sk = [0u8; 32];
                sk[..16].copy_from_slice(&a);
                sk[16..].copy_from_slice(&b);
                for (byte, s) in sec.iter_mut().zip(sk.iter().cycle()) {
                    *byte ^= *s;
                }
                let mut words: Vec<u32> = sec
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
                diffuser_a_encrypt(&mut words);
                diffuser_b_encrypt(&mut words);
                for (w, dst) in words.iter().zip(sec.as_chunks_mut::<4>().0) {
                    *dst = w.to_le_bytes();
                }
            }
            let mut iv = le_iv(off);
            aes.encrypt(&mut iv);
            cbc_encrypt(&aes, iv, sec);
        }
    }
}

enum BlProt {
    Clear,
    /// Password protector encrypted under a random 32-byte key (exercising real
    /// `STRETCH_ROUNDS` derivation and AES-CCM tag verification on wrong-key rejection
    /// without paying triple stretch cost in CI).
    PasswordRandomWrap,
}

fn build_bitlocker(
    method: EncryptionMethod,
    sector_size: usize,
    prot: BlProt,
    to_go: bool,
    plain: &mut [u8],
    rng: &mut SplitMix64,
) -> Vec<u8> {
    let len = plain.len();
    let ss = sector_size;
    let meta = [128 * KIB, 256 * KIB, 384 * KIB];
    let hdr_off = 512 * KIB;
    let hdr_sectors = (8 * KIB) / ss;
    for &m in &meta {
        plain[m..m + 64 * KIB].fill(0);
    }
    let (head, rest) = plain.split_at_mut(hdr_off);
    rest[..hdr_sectors * ss].copy_from_slice(&head[..hdr_sectors * ss]);

    let vmk = rng.bytes(32);
    let fvek = rng.bytes(64);
    let mut ents = Vec::new();

    let (pkind, mut props, wrap_key) = match prot {
        BlProt::Clear => {
            let ck = rng.bytes(32);
            (ProtectorKind::ClearKey, fve_key_entry(0x2000, &ck), ck)
        }
        BlProt::PasswordRandomWrap => {
            let salt: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let wrap_key = rng.bytes(32);
            let mut sk = 0x1000u32.to_le_bytes().to_vec();
            sk.extend_from_slice(&salt);
            (
                ProtectorKind::Password,
                fve_entry(0, bitlocker::value_type::STRETCH_KEY, &sk),
                wrap_key,
            )
        }
    };
    props.extend(fve_ccm_entry(
        0,
        &wrap_key,
        [0x11; 12],
        &fve_key_entry(0x2000, &vmk),
    ));
    let mut vmk_data = vec![0x22u8; 16];
    vmk_data.extend([0u8; 10]);
    vmk_data.extend(pkind.code().to_le_bytes());
    vmk_data.extend(props);
    ents.extend(fve_entry(
        bitlocker::entry_type::VMK,
        bitlocker::value_type::VMK,
        &vmk_data,
    ));

    let fvek_len = match method {
        EncryptionMethod::AesXts128 => 32,
        EncryptionMethod::AesCbc128 => 16,
        EncryptionMethod::AesCbc256 => 32,
        _ => 64,
    };
    ents.extend(fve_ccm_entry(
        bitlocker::entry_type::FVEK,
        &vmk,
        [0xEE; 12],
        &fve_key_entry(method.code(), &fvek[..fvek_len]),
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

    let mut img = plain.to_vec();
    for (i, sec) in img.chunks_mut(ss).enumerate() {
        let off = (i * ss) as u64;
        if meta
            .iter()
            .any(|&m| (i * ss) >= m && (i * ss) < m + 64 * KIB)
        {
            continue;
        }
        encrypt_bitlocker_sector(method, &fvek[..fvek_len], sec, off, ss as u64);
    }

    img[..hdr_sectors * ss].fill(0);
    img[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    img[11..13].copy_from_slice(&(ss as u16).to_le_bytes());
    img[13] = 8;
    if to_go {
        img[3..11].copy_from_slice(bitlocker::TO_GO_OEM);
        img[424..440].copy_from_slice(&bitlocker::TO_GO_GUID);
        for (i, m) in meta.iter().enumerate() {
            img[440 + i * 8..448 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
        }
    } else {
        img[3..11].copy_from_slice(bitlocker::FVE_SIGNATURE);
        for (i, m) in meta.iter().enumerate() {
            img[176 + i * 8..184 + i * 8].copy_from_slice(&(*m as u64).to_le_bytes());
        }
    }
    img[510] = 0x55;
    img[511] = 0xAA;
    for &m in &meta {
        img[m..m + block.len()].copy_from_slice(&block);
    }
    img
}

// --- VeraCrypt builder ---

struct VcGeom {
    data_offset: u64,
    data_size: u64,
    sector_size: u32,
}

fn build_veracrypt_header(
    password: &[u8],
    salt: &[u8; 64],
    prf: VcPrf,
    iters: u32,
    keys: &[u8; 64],
    geom: VcGeom,
) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..64].copy_from_slice(salt);
    h[64..68].copy_from_slice(b"VERA");
    h[68..70].copy_from_slice(&5u16.to_be_bytes());
    h[70..72].copy_from_slice(&0x010Bu16.to_be_bytes());
    h[100..108].copy_from_slice(&geom.data_size.to_be_bytes());
    h[108..116].copy_from_slice(&geom.data_offset.to_be_bytes());
    h[116..124].copy_from_slice(&geom.data_size.to_be_bytes());
    h[128..132].copy_from_slice(&geom.sector_size.to_be_bytes());
    h[256..320].copy_from_slice(keys);
    let c1 = crc32fast::hash(&h[256..512]);
    h[72..76].copy_from_slice(&c1.to_be_bytes());
    let c2 = crc32fast::hash(&h[64..252]);
    h[252..256].copy_from_slice(&c2.to_be_bytes());

    let mut dk = [0u8; 64];
    match prf {
        VcPrf::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iters, &mut dk),
        VcPrf::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iters, &mut dk),
    }
    let xts = Xts::new(&dk).unwrap();
    xts.process(&mut h[64..512], le_iv(0), false);
    h
}

fn build_veracrypt(
    pass: &str,
    prf: VcPrf,
    pim: u32,
    sector_size: u32,
    data_size: usize,
    rng: &mut SplitMix64,
) -> (Vec<u8>, Vec<u8>) {
    let iters = veracrypt::iteration_count(prf, Some(pim));
    let data_off = 131_072usize;
    let total_len = data_off * 2 + data_size;
    let keys: [u8; 64] = rng.bytes(64).try_into().unwrap();
    let salt1: [u8; 64] = rng.bytes(64).try_into().unwrap();
    let salt2: [u8; 64] = rng.bytes(64).try_into().unwrap();

    let mut img = rng.bytes(total_len);
    let h1 = build_veracrypt_header(
        pass.as_bytes(),
        &salt1,
        prf,
        iters,
        &keys,
        VcGeom {
            data_offset: data_off as u64,
            data_size: data_size as u64,
            sector_size,
        },
    );
    let h2 = build_veracrypt_header(
        pass.as_bytes(),
        &salt2,
        prf,
        iters,
        &keys,
        VcGeom {
            data_offset: data_off as u64,
            data_size: data_size as u64,
            sector_size,
        },
    );
    img[..512].copy_from_slice(&h1);
    img[total_len - 131_072..total_len - 131_072 + 512].copy_from_slice(&h2);

    let plain = rng.nonzero_bytes(data_size);
    img[data_off..data_off + data_size].copy_from_slice(&plain);
    let xts = Xts::new(&keys).unwrap();
    for (i, u) in img[data_off..data_off + data_size]
        .chunks_mut(512)
        .enumerate()
    {
        xts.process(u, le_iv((data_off / 512 + i) as u64), false);
    }
    (img, plain)
}

// ------------------------------------------------------------------ tests

#[test]
fn prop_containers_roundtrip_and_wrong_key_rejection() {
    let mut rng = SplitMix64::new(0xA6_0001_C497_0001);

    // 1. LUKS1 (32-byte & 64-byte XTS keys)
    for key_bytes in [32usize, 64] {
        let plain = rng.nonzero_bytes(32 * KIB);
        let img = build_luks1_xts("luks1-secret", key_bytes, &plain, &mut rng);
        let dev = mem(img);
        let info = probe_encrypted_container(dev.as_ref()).unwrap();
        assert_eq!(info.kind, ContainerKind::Luks1);
        let open = unlock_container(
            dev.clone(),
            &ContainerCredentials::passphrase("luks1-secret"),
        )
        .unwrap();
        assert_ragged_roundtrip(open.as_ref(), &plain, 512, &mut rng, "luks1");
        let err = unlock_container(dev, &ContainerCredentials::passphrase("wrong-pw")).unwrap_err();
        assert!(matches!(err, CryptoError::WrongCredentials), "{err:?}");
    }

    // 2. LUKS2 across random sector sizes (512, 4096) and KDFs (PBKDF2, Argon2id, Argon2i)
    for (sector_size, kdf_kind, label) in [
        (512usize, Luks2Kdf::Pbkdf2, "luks2-512-pbkdf2"),
        (4096, Luks2Kdf::Argon2id, "luks2-4096-argon2id"),
        (4096, Luks2Kdf::Argon2i, "luks2-4096-argon2i"),
    ] {
        let plain = rng.nonzero_bytes(40 * KIB);
        let img = build_luks2_with(
            "luks2-pass",
            kdf_kind,
            sector_size,
            16_384,
            &plain,
            &mut rng,
            &|j| j,
        );
        let dev = mem(img);
        let info = probe_encrypted_container(dev.as_ref()).unwrap();
        assert_eq!(info.kind, ContainerKind::Luks2);
        let open =
            unlock_container(dev.clone(), &ContainerCredentials::passphrase("luks2-pass")).unwrap();
        assert_eq!(open.block_size(), sector_size as u32);
        assert_ragged_roundtrip(open.as_ref(), &plain, sector_size, &mut rng, label);
        let err = unlock_container(dev, &ContainerCredentials::passphrase("bad-pass")).unwrap_err();
        assert!(matches!(err, CryptoError::WrongCredentials), "{err:?}");
    }

    // 3. BitLocker across sector sizes (512, 4096) and encryption methods (XTS / CBC / Elephant)
    for (sector_size, method) in [
        (512usize, EncryptionMethod::AesXts128),
        (4096, EncryptionMethod::AesXts256),
        (512, EncryptionMethod::AesCbc256),
        (4096, EncryptionMethod::AesCbc128Diffuser),
        (512, EncryptionMethod::AesCbc256Diffuser),
    ] {
        let mut plain = rng.nonzero_bytes(576 * KIB);
        plain[3..11].copy_from_slice(b"NTFS    ");
        let img = build_bitlocker(
            method,
            sector_size,
            BlProt::Clear,
            false,
            &mut plain,
            &mut rng,
        );
        let dev = mem(img);
        let info = probe_encrypted_container(dev.as_ref()).unwrap();
        assert_eq!(info.kind, ContainerKind::BitLocker);
        assert!(info.unlocks_without_credentials);
        let open = unlock_container(dev, &ContainerCredentials::default()).unwrap();
        assert_eq!(open.block_size(), sector_size as u32);
        assert_ragged_roundtrip(
            open.as_ref(),
            &plain,
            sector_size,
            &mut rng,
            &format!("bitlocker-{method:?}-{sector_size}"),
        );
    }

    // 4. VeraCrypt across sector sizes (512, 4096) and PRFs (SHA-512, SHA-256)
    for (idx, (sector_size, prf)) in [(512u32, VcPrf::Sha512), (4096u32, VcPrf::Sha256)]
        .into_iter()
        .enumerate()
    {
        let (img, plain) = build_veracrypt("vc-prop-pw", prf, 1, sector_size, 64 * KIB, &mut rng);
        let dev = mem(img);
        let open = veracrypt::unlock(dev.clone(), b"vc-prop-pw", Some(1)).unwrap();
        assert_eq!(open.block_size(), sector_size);
        assert_eq!(open.header().location, HeaderLocation::Standard);
        assert_ragged_roundtrip(&open, &plain, sector_size as usize, &mut rng, "veracrypt");
        if idx == 0 {
            let err = veracrypt::unlock(dev, b"wrong-vc-pw", Some(1)).unwrap_err();
            assert!(matches!(err, CryptoError::WrongCredentials), "{err:?}");
        }
    }
}

#[test]
fn prop_luks2_hostile_headers_rejected_under_10ms() {
    let mut rng = SplitMix64::new(0xA6_0002_B04B_5AFE);
    let plain = rng.nonzero_bytes(8 * KIB);

    // 1. area.key_size > 128 must be rejected cleanly in < 10 ms.
    for bad_ks in [129usize, 256, 4096, 1_048_576] {
        let img = build_luks2_with(
            "pw",
            Luks2Kdf::Pbkdf2,
            512,
            16_384,
            &plain,
            &mut rng,
            &|j| {
                j.replace(
                    r#""aes-xts-plain64","key_size":64"#,
                    &format!(r#""aes-xts-plain64","key_size":{bad_ks}"#),
                )
            },
        );
        let dev = mem(img);
        let started = Instant::now();
        let res = unlock_container(dev, &ContainerCredentials::passphrase("pw"));
        let elapsed = started.elapsed();
        assert!(res.is_err(), "area.key_size={bad_ks} must fail");
        assert!(
            elapsed < Duration::from_millis(10),
            "area.key_size={bad_ks} took {elapsed:?} (>= 10 ms)"
        );
    }

    // 2. Digest length < 20 or > 64 must be rejected cleanly in < 10 ms.
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    for bad_dlen in [0usize, 1, 3, 19, 65, 128] {
        let fake_digest = b64(&vec![0x42u8; bad_dlen]);
        let img = build_luks2_with(
            "pw",
            Luks2Kdf::Pbkdf2,
            512,
            16_384,
            &plain,
            &mut rng,
            &|j| {
                let at = j.find(r#""digest":""#).unwrap() + 10;
                let end = at + j[at..].find('"').unwrap();
                format!("{}{fake_digest}{}", &j[..at], &j[end..])
            },
        );
        let dev = mem(img);
        let started = Instant::now();
        let res = unlock_container(dev, &ContainerCredentials::passphrase("pw"));
        let elapsed = started.elapsed();
        assert!(res.is_err(), "digest len {bad_dlen} must fail");
        assert!(
            elapsed < Duration::from_millis(10),
            "digest len {bad_dlen} took {elapsed:?} (>= 10 ms)"
        );
    }

    // 3. Excessive Argon2 memory or excessive Argon2 time*memory / PBKDF2 iterations must
    //    return an error in < 10 ms without allocating or burning CPU.
    let hostile_kdfs = [
        // > 1 GiB Argon2 memory ceiling (1048576 KiB + 1)
        r#""time":1,"memory":1048577,"cpus":1"#,
        // 4 GiB Argon2 memory
        r#""time":2,"memory":4194304,"cpus":4"#,
        // Exceeds per-slot work ceiling (time * memory > 32 * 1048576)
        r#""time":100,"memory":1048576,"cpus":4"#,
        // Exceeds MAX_ARGON2_TIME (1000)
        r#""time":1001,"memory":128,"cpus":1"#,
    ];
    for hostile in hostile_kdfs {
        let img = build_luks2_with(
            "pw",
            Luks2Kdf::Argon2id,
            512,
            16_384,
            &plain,
            &mut rng,
            &|j| j.replace(r#""time":1,"memory":128,"cpus":1"#, hostile),
        );
        let dev = mem(img);
        let started = Instant::now();
        let res = unlock_container(dev, &ContainerCredentials::passphrase("pw"));
        let elapsed = started.elapsed();
        assert!(res.is_err(), "hostile Argon2 ({hostile}) must fail");
        assert!(
            elapsed < Duration::from_millis(10),
            "hostile Argon2 ({hostile}) took {elapsed:?} (>= 10 ms)"
        );
    }

    // Excessive PBKDF2 iteration count (> MAX_PBKDF2_ITERATIONS) rejected in < 10 ms.
    let img = build_luks2_with(
        "pw",
        Luks2Kdf::Pbkdf2,
        512,
        16_384,
        &plain,
        &mut rng,
        &|j| {
            j.replace(
                r#""iterations":150"#,
                &format!(r#""iterations":{}"#, MAX_PBKDF2_ITERATIONS + 1),
            )
        },
    );
    let dev = mem(img);
    let started = Instant::now();
    let res = unlock_container(dev, &ContainerCredentials::passphrase("pw"));
    let elapsed = started.elapsed();
    assert!(res.is_err(), "excessive PBKDF2 iterations must fail");
    assert!(
        elapsed < Duration::from_millis(10),
        "excessive PBKDF2 took {elapsed:?} (>= 10 ms)"
    );
}

#[test]
fn prop_backup_header_fallback_on_sector_zero_io_error() {
    let mut rng = SplitMix64::new(0xA6_0003_5EED_BAC0);

    // 1. LUKS2 backup header fallback across multiple SKUL secondary offsets when sector 0
    //    returns an io::Error.
    for &sec_off in &LUKS2_SECONDARY_OFFSETS[..3] {
        let plain = rng.nonzero_bytes(24 * KIB);
        let img = build_luks2_with(
            "skul-fallback",
            Luks2Kdf::Pbkdf2,
            512,
            sec_off as usize,
            &plain,
            &mut rng,
            &|j| j,
        );
        let dev = failing(img, &[(0, 512)]);
        assert_eq!(luks::detect(dev.as_ref()), Some(2), "SKUL at {sec_off}");
        let info = probe_encrypted_container(dev.as_ref()).unwrap();
        assert_eq!(info.kind, ContainerKind::Luks2);
        assert!(
            info.warnings.iter().any(|w| w.contains("primary")),
            "expected primary warning for SKUL at {sec_off}: {:?}",
            info.warnings
        );
        let open =
            unlock_container(dev, &ContainerCredentials::passphrase("skul-fallback")).unwrap();
        assert_ragged_roundtrip(
            open.as_ref(),
            &plain,
            512,
            &mut rng,
            &format!("luks2-backup-{sec_off}"),
        );
    }

    // 2. VeraCrypt backup header fallback when sector 0 returns an io::Error.
    let (img, plain) = build_veracrypt("vc-backup", VcPrf::Sha512, 1, 512, 64 * KIB, &mut rng);
    let dev = failing(img, &[(0, 512)]);
    let open = veracrypt::unlock(dev, b"vc-backup", Some(1)).unwrap();
    assert_eq!(open.header().location, HeaderLocation::StandardBackup);
    assert_ragged_roundtrip(&open, &plain, 512, &mut rng, "veracrypt-backup");
}

#[test]
fn prop_bitlocker_to_go_detection_and_wrong_key_rejection() {
    let mut rng = SplitMix64::new(0xA6_0004_7060_F0E5);

    // 1. BitLocker To Go detection + full decrypted round-trip (ClearKey protector).
    let mut plain_clear = rng.nonzero_bytes(576 * KIB);
    plain_clear[3..11].copy_from_slice(b"EXFAT   ");
    let img_clear = build_bitlocker(
        EncryptionMethod::AesXts128,
        512,
        BlProt::Clear,
        true,
        &mut plain_clear,
        &mut rng,
    );
    let dev_clear = mem(img_clear.clone());
    assert!(bitlocker::detect(dev_clear.as_ref()));
    assert!(bitlocker::is_to_go(dev_clear.as_ref()));
    let info = probe_encrypted_container(dev_clear.as_ref()).unwrap();
    assert_eq!(info.kind, ContainerKind::BitLocker);
    assert!(info.unlocks_without_credentials);
    let open = unlock_container(dev_clear, &ContainerCredentials::default()).unwrap();
    assert_ragged_roundtrip(
        open.as_ref(),
        &plain_clear,
        512,
        &mut rng,
        "bitlocker-to-go",
    );

    // 2. BitLocker To Go with Password protector: wrong passphrase MUST fail with
    //    WrongCredentials and missing credentials MUST fail with MissingCredentials.
    let mut plain_pw = rng.nonzero_bytes(576 * KIB);
    plain_pw[3..11].copy_from_slice(b"EXFAT   ");
    let img_pw = build_bitlocker(
        EncryptionMethod::AesXts128,
        512,
        BlProt::PasswordRandomWrap,
        true,
        &mut plain_pw,
        &mut rng,
    );
    let dev_pw = mem(img_pw.clone());
    assert!(bitlocker::detect(dev_pw.as_ref()));
    assert!(bitlocker::is_to_go(dev_pw.as_ref()));
    let info_pw = probe_encrypted_container(dev_pw.as_ref()).unwrap();
    assert_eq!(info_pw.kind, ContainerKind::BitLocker);
    assert!(!info_pw.unlocks_without_credentials);

    let err = unlock_container(
        dev_pw.clone(),
        &ContainerCredentials::passphrase("Wrong-Pass"),
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::WrongCredentials), "{err:?}");

    let err = unlock_container(dev_pw, &ContainerCredentials::default()).unwrap_err();
    assert!(matches!(err, CryptoError::MissingCredentials(_)), "{err:?}");

    // 3. Flipping any bit in TO_GO_GUID at offset 424..440 breaks BitLocker To Go detection.
    for bit_idx in [0usize, 7, 63, 127] {
        let mut tampered = img_pw.clone();
        tampered[424 + bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        let tdev = mem(tampered);
        assert!(!bitlocker::is_to_go(tdev.as_ref()));
        assert!(!bitlocker::detect(tdev.as_ref()));
    }
}

#[test]
fn prop_aead_keywrap_xts_roundtrip_and_one_bit_tamper_rejection() {
    let mut rng = SplitMix64::new(0xA6_0005_AEAD_3394);

    // 1. AES-GCM (128/192/256-bit keys, varied IV/AAD/plaintext/tag lengths)
    for case in 0..40 {
        let key_len = [16usize, 24, 32][case % 3];
        let key = AesKey::new(&rng.bytes(key_len)).unwrap();
        let iv_len = if rng.bool() {
            12
        } else {
            rng.range_usize(1, 24)
        };
        let iv = rng.bytes(iv_len);
        let aad_len = rng.range_usize(0, 96);
        let aad = rng.bytes(aad_len);
        let pt_len = rng.range_usize(0, 200);
        let pt = rng.bytes(pt_len);
        let tag_len = rng.range_usize(4, 16);

        let mut ct = pt.clone();
        let full_tag = gcm_encrypt(&key, &iv, &aad, &mut ct).unwrap();
        let tag = &full_tag[..tag_len];

        // Round-trip
        let mut dec = ct.clone();
        assert_eq!(gcm_decrypt(&key, &iv, &aad, &mut dec, tag).unwrap(), Ok(()));
        assert_eq!(dec, pt);

        // 1-bit tag flip -> TagMismatch, buffer untouched (never leaks plaintext)
        let mut bad_tag = tag.to_vec();
        let ti = rng.next_usize(tag_len);
        bad_tag[ti] ^= 1u8 << rng.next_usize(8);
        let mut out = ct.clone();
        assert_eq!(
            gcm_decrypt(&key, &iv, &aad, &mut out, &bad_tag).unwrap(),
            Err(TagMismatch)
        );
        assert_eq!(out, ct, "GCM must leave ciphertext untouched on tag flip");

        // 1-bit ciphertext flip (when non-empty)
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let ci = rng.next_usize(bad_ct.len());
            bad_ct[ci] ^= 1u8 << rng.next_usize(8);
            let orig_bad_ct = bad_ct.clone();
            assert_eq!(
                gcm_decrypt(&key, &iv, &aad, &mut bad_ct, tag).unwrap(),
                Err(TagMismatch)
            );
            assert_eq!(bad_ct, orig_bad_ct);
        }

        // 1-bit AAD flip (when non-empty)
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let ai = rng.next_usize(bad_aad.len());
            bad_aad[ai] ^= 1u8 << rng.next_usize(8);
            let mut out = ct.clone();
            assert_eq!(
                gcm_decrypt(&key, &iv, &bad_aad, &mut out, tag).unwrap(),
                Err(TagMismatch)
            );
            assert_eq!(out, ct);
        }
    }

    // 2. AES-CCM (128/192/256-bit keys, nonce 7..=13, even tag 4..=16)
    for case in 0..40 {
        let key_len = [16usize, 24, 32][case % 3];
        let key = AesKey::new(&rng.bytes(key_len)).unwrap();
        let nonce_len = rng.range_usize(7, 13);
        let nonce = rng.bytes(nonce_len);
        let aad_len = rng.range_usize(0, 96);
        let aad = rng.bytes(aad_len);
        let pt_len = rng.range_usize(0, 200);
        let pt = rng.bytes(pt_len);
        let tag_len = [4usize, 6, 8, 10, 12, 14, 16][rng.next_usize(7)];

        let mut ct = pt.clone();
        let tag = ccm_encrypt(&key, &nonce, &aad, &mut ct, tag_len).unwrap();

        let mut dec = ct.clone();
        assert_eq!(
            ccm_decrypt(&key, &nonce, &aad, &mut dec, &tag).unwrap(),
            Ok(())
        );
        assert_eq!(dec, pt);

        // 1-bit tag flip -> TagMismatch AND buffer zeroed (never leaks plaintext)
        let mut bad_tag = tag.clone();
        let ti = rng.next_usize(tag_len);
        bad_tag[ti] ^= 1u8 << rng.next_usize(8);
        let mut out = ct.clone();
        assert_eq!(
            ccm_decrypt(&key, &nonce, &aad, &mut out, &bad_tag).unwrap(),
            Err(TagMismatch)
        );
        assert!(
            out.iter().all(|&b| b == 0),
            "CCM must zero buffer on tag mismatch"
        );

        // 1-bit ciphertext flip
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let ci = rng.next_usize(bad_ct.len());
            bad_ct[ci] ^= 1u8 << rng.next_usize(8);
            assert_eq!(
                ccm_decrypt(&key, &nonce, &aad, &mut bad_ct, &tag).unwrap(),
                Err(TagMismatch)
            );
            assert!(bad_ct.iter().all(|&b| b == 0));
        }

        // 1-bit AAD flip
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let ai = rng.next_usize(bad_aad.len());
            bad_aad[ai] ^= 1u8 << rng.next_usize(8);
            let mut out = ct.clone();
            assert_eq!(
                ccm_decrypt(&key, &nonce, &bad_aad, &mut out, &tag).unwrap(),
                Err(TagMismatch)
            );
            assert!(out.iter().all(|&b| b == 0));
        }
    }

    // 3. ChaCha20-Poly1305
    for _ in 0..40 {
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let aad_len = rng.range_usize(0, 96);
        let aad = rng.bytes(aad_len);
        let pt_len = rng.range_usize(0, 260);
        let pt = rng.bytes(pt_len);

        let mut ct = pt.clone();
        let tag = chacha20_poly1305_encrypt(&key, &nonce, &aad, &mut ct);

        let mut dec = ct.clone();
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut dec, &tag),
            Ok(())
        );
        assert_eq!(dec, pt);

        // 1-bit tag flip -> Err(TagMismatch), ciphertext untouched
        let mut bad_tag = tag;
        bad_tag[rng.next_usize(16)] ^= 1u8 << rng.next_usize(8);
        let mut out = ct.clone();
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut out, &bad_tag),
            Err(TagMismatch)
        );
        assert_eq!(out, ct);

        // 1-bit ciphertext flip
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let ci = rng.next_usize(bad_ct.len());
            bad_ct[ci] ^= 1u8 << rng.next_usize(8);
            let orig = bad_ct.clone();
            assert_eq!(
                chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut bad_ct, &tag),
                Err(TagMismatch)
            );
            assert_eq!(bad_ct, orig);
        }

        // 1-bit AAD flip
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let ai = rng.next_usize(bad_aad.len());
            bad_aad[ai] ^= 1u8 << rng.next_usize(8);
            let mut out = ct.clone();
            assert_eq!(
                chacha20_poly1305_decrypt(&key, &nonce, &bad_aad, &mut out, &tag),
                Err(TagMismatch)
            );
            assert_eq!(out, ct);
        }
    }

    // 4. RFC 3394 AES Key Wrap / Unwrap
    for case in 0..36 {
        let kek_len = [16usize, 24, 32][case % 3];
        let kek = rng.bytes(kek_len);
        let key_len = [16usize, 24, 32, 48, 64, 128][case % 6];
        let key = rng.bytes(key_len);

        let wrapped = aes_key_wrap(&kek, &key).unwrap();
        assert_eq!(wrapped.len(), key_len + 8);
        let unwrapped = aes_key_unwrap(&kek, &wrapped)
            .unwrap()
            .expect("valid unwrap");
        assert_eq!(unwrapped.as_slice(), key.as_slice());

        // 1-bit flip in wrapped output must fail ICV check (return Ok(None)).
        let mut bad_wrapped = wrapped.clone();
        let wi = rng.next_usize(bad_wrapped.len());
        bad_wrapped[wi] ^= 1u8 << rng.next_usize(8);
        assert!(
            aes_key_unwrap(&kek, &bad_wrapped).unwrap().is_none(),
            "RFC 3394 unwrap must reject 1-bit flip in wrapped key"
        );

        // 1-bit flip in KEK must fail ICV check.
        let mut bad_kek = kek.clone();
        let ki = rng.next_usize(bad_kek.len());
        bad_kek[ki] ^= 1u8 << rng.next_usize(8);
        assert!(
            aes_key_unwrap(&bad_kek, &wrapped).unwrap().is_none(),
            "RFC 3394 unwrap must reject 1-bit flip in KEK"
        );
    }

    // 5. XTS-AES (128 & 256, multi-unit + CTS non-block-multiple lengths)
    for case in 0..32 {
        let key_len = if case % 2 == 0 { 32usize } else { 64usize };
        let xts = Xts::new(&rng.bytes(key_len)).unwrap();
        let unit = if rng.bool() { 512usize } else { 4096usize };
        let n_units = rng.range_usize(1, 4);
        let first_unit = rng.next_u64() & 0xFFFF_FFFF;
        let pt = rng.bytes(unit * n_units);

        let mut buf = pt.clone();
        xts.encrypt_units(&mut buf, first_unit, unit).unwrap();
        assert_ne!(buf, pt, "XTS ciphertext must differ from plaintext");

        // Different unit tweak must produce different ciphertext.
        let mut buf_alt = pt.clone();
        xts.encrypt_units(&mut buf_alt, first_unit.wrapping_add(1), unit)
            .unwrap();
        assert_ne!(buf, buf_alt, "XTS tweak must affect ciphertext");

        xts.decrypt_units(&mut buf, first_unit, unit).unwrap();
        assert_eq!(buf, pt, "XTS encrypt_units/decrypt_units round-trip");

        // Non-16-byte-multiple buffer (ciphertext stealing, >= 16 bytes)
        let cts_len = rng.range_usize(17, 255);
        let cts_pt = rng.bytes(cts_len);
        let iv = le_iv(first_unit);
        let mut cts_buf = cts_pt.clone();
        xts.process(&mut cts_buf, iv, false);
        assert_ne!(cts_buf, cts_pt);
        xts.process(&mut cts_buf, iv, true);
        assert_eq!(cts_buf, cts_pt, "XTS CTS round-trip len={cts_len}");
    }
}
