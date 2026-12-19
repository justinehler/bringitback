//! Real macOS `hdiutil` AES-256 encrypted UDIF `.dmg` and `.sparsebundle`
//! integration tests for `bib_crypto::disk_image`.
//!
//! Invoked automatically on `macos-latest` in `.github/workflows/real-fs-tests.yml`
//! after creating real Apple-encrypted containers with:
//! `hdiutil create -encryption AES-256 -stdinpass ...`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_crypto::disk_image::{
    probe_encrypted_dmg, probe_encrypted_sparsebundle, EncrcdsaHeader, EncryptedDmgDevice,
    EncryptedSparsebundleDevice,
};
use bib_crypto::{probe_encrypted_container, ContainerKind, CryptoError};
use bib_io::bytes::{le32, le64};
use bib_io::images::dmg::DmgBlockDevice;
use bib_io::{BlockDevice, FileBlockDevice};

fn require_real_os_tests() -> bool {
    std::env::var("BIB_REQUIRE_REAL_OS_TESTS").as_deref() == Ok("1")
}

fn read_exact_opt(dev: &dyn BlockDevice, offset: u64, len: usize) -> Option<Vec<u8>> {
    if offset.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    dev.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

/// Checks that `disk` contains a valid GPT (`EFI PART`) or Apple/HFS+/APFS filesystem signature.
fn assert_contains_macos_filesystem(disk: &dyn BlockDevice, label: &str) {
    let mut found_gpt = false;
    let mut found_fs = false;

    for ss in [512u64, 4096] {
        let Some(hdr) = read_exact_opt(disk, ss, 512) else {
            continue;
        };
        if &hdr[..8] != b"EFI PART" {
            continue;
        }
        found_gpt = true;
        let entries_lba = le64(&hdr, 72);
        let count = u64::from(le32(&hdr, 80)).min(1024);
        let esize = u64::from(le32(&hdr, 84));
        if !(128..=4096).contains(&esize) {
            continue;
        }
        let Some(table_off) = entries_lba.checked_mul(ss) else {
            continue;
        };
        let Some(table_len) = count
            .checked_mul(esize)
            .and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Some(table) = read_exact_opt(disk, table_off, table_len) else {
            continue;
        };
        let sectors = disk.len() / ss;
        for entry in table.chunks_exact(esize as usize) {
            if entry[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first = le64(entry, 32);
            let last = le64(entry, 40);
            if first == 0 || first > last || last >= sectors {
                continue;
            }
            let part_off = first * ss;
            // APFS NXSB magic at partition offset 32.
            if read_exact_opt(disk, part_off + 32, 4).as_deref() == Some(b"NXSB") {
                eprintln!("  OK [{label}]: verified decrypted APFS container superblock (NXSB) at {part_off:#x}");
                found_fs = true;
            }
            // HFS+ / HFSX volume header (`H+` / `HX`) at partition offset 1024.
            if let Some(hfs) = read_exact_opt(disk, part_off + 1024, 2) {
                if hfs == b"H+" || hfs == b"HX" {
                    eprintln!(
                        "  OK [{label}]: verified decrypted HFS+ volume header ({:?}) at {part_off:#x}",
                        String::from_utf8_lossy(&hfs)
                    );
                    found_fs = true;
                }
            }
        }
    }

    // Also allow unpartitioned HFS+ / APFS volumes (e.g. `-layout NONE`).
    if !found_fs {
        if read_exact_opt(disk, 32, 4).as_deref() == Some(b"NXSB") {
            eprintln!("  OK [{label}]: verified raw APFS container superblock (NXSB)");
            found_fs = true;
        } else if let Some(hfs) = read_exact_opt(disk, 1024, 2) {
            if hfs == b"H+" || hfs == b"HX" {
                eprintln!("  OK [{label}]: verified raw HFS+ volume header");
                found_fs = true;
            }
        }
    }

    assert!(
        found_fs,
        "[{label}] decrypted image ({} bytes, gpt={found_gpt}) contained neither APFS (NXSB) nor HFS+ (H+/HX) signatures",
        disk.len()
    );
}

/// Compares `decrypted` byte-for-byte against Apple's own `hdiutil convert -format UDTO` oracle.
fn compare_against_plain_oracle(decrypted: &dyn BlockDevice, oracle_path: &Path, label: &str) {
    let oracle = FileBlockDevice::open(oracle_path).unwrap_or_else(|e| {
        panic!(
            "[{label}] failed to open plaintext oracle {}: {e}",
            oracle_path.display()
        )
    });
    assert_eq!(
        decrypted.len(),
        oracle.len(),
        "[{label}] decrypted length ({}) != hdiutil UDTO oracle length ({})",
        decrypted.len(),
        oracle.len()
    );

    let chunk = 1 << 20;
    let mut a = vec![0u8; chunk];
    let mut b = vec![0u8; chunk];
    let mut offset = 0u64;
    let total = decrypted.len();
    while offset < total {
        let take = ((total - offset) as usize).min(chunk);
        decrypted
            .read_exact_at(offset, &mut a[..take])
            .unwrap_or_else(|e| panic!("[{label}] decrypted read failed at {offset:#x}: {e}"));
        oracle
            .read_exact_at(offset, &mut b[..take])
            .unwrap_or_else(|e| panic!("[{label}] oracle read failed at {offset:#x}: {e}"));
        if a[..take] != b[..take] {
            let rel = a[..take]
                .iter()
                .zip(b[..take].iter())
                .position(|(x, y)| x != y)
                .unwrap_or(0);
            let abs = offset + rel as u64;
            let end = (rel + 32).min(take);
            panic!(
                "[{label}] byte mismatch against Apple hdiutil oracle at {abs:#x}:\n  bib-crypto: {:02x?}\n  hdiutil:    {:02x?}",
                &a[rel..end],
                &b[rel..end]
            );
        }
        offset += take as u64;
    }
    eprintln!(
        "  OK [{label}]: 100% byte-for-byte identical to hdiutil UDTO oracle ({total} bytes)"
    );
}

fn assert_contains_marker(disk: &dyn BlockDevice, marker: &[u8], label: &str) {
    if marker.is_empty() {
        return;
    }
    let chunk = 1 << 20;
    let overlap = marker.len().saturating_sub(1);
    let mut buf = Vec::new();
    let mut offset = 0u64;
    let total = disk.len();
    while offset < total {
        let take = ((total - offset) as usize).min(chunk);
        let tail_start = buf.len().saturating_sub(overlap);
        let tail = buf[tail_start..].to_vec();
        buf.clear();
        buf.extend_from_slice(&tail);
        let base = buf.len();
        buf.resize(base + take, 0);
        disk.read_exact_at(offset, &mut buf[base..])
            .unwrap_or_else(|e| panic!("[{label}] read failed at {offset:#x}: {e}"));
        if buf.windows(marker.len()).any(|w| w == marker) {
            eprintln!(
                "  OK [{label}]: verified plaintext file marker {:?}",
                String::from_utf8_lossy(marker)
            );
            return;
        }
        offset += take as u64;
    }
    panic!(
        "[{label}] plaintext marker {:?} not found anywhere in decrypted image ({total} bytes)",
        String::from_utf8_lossy(marker)
    );
}

#[test]
#[ignore = "requires a real macOS hdiutil AES-256 encrypted DMG via BIB_REAL_MACOS_ENC_DMG"]
fn real_macos_encrypted_dmg() {
    let Some(dmg_path) = std::env::var_os("BIB_REAL_MACOS_ENC_DMG").map(PathBuf::from) else {
        if require_real_os_tests() {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_MACOS_ENC_DMG is not set");
        }
        eprintln!("skipping real_macos_encrypted_dmg: BIB_REAL_MACOS_ENC_DMG not set");
        return;
    };
    let passphrase =
        std::env::var("BIB_REAL_MACOS_PASSPHRASE").expect("BIB_REAL_MACOS_PASSPHRASE must be set");

    let raw: Arc<dyn BlockDevice> = Arc::new(
        FileBlockDevice::open(&dmg_path)
            .unwrap_or_else(|e| panic!("failed to open {}: {e}", dmg_path.display())),
    );

    // Probe both directly and through the top-level container probe.
    let hdr = match EncrcdsaHeader::read(raw.as_ref()) {
        Ok(h) => h,
        Err(e) => {
            let mut head = vec![0u8; raw.len().min(256) as usize];
            let _ = raw.read_exact_at(0, &mut head);
            panic!(
                "EncrcdsaHeader::read failed on real macOS DMG: {e:?}; head[0..128]={:02x?}",
                &head[..head.len().min(128)]
            );
        }
    };
    let _ = probe_encrypted_dmg(raw.as_ref())
        .expect("probe_encrypted_dmg must recognize real macOS AES-256 DMG");
    assert_eq!(hdr.version, 2, "expected encrcdsa v2");
    assert!(hdr.block_size >= 512 && hdr.data_size > 0);
    let info = probe_encrypted_container(raw.as_ref())
        .expect("probe_encrypted_container must recognize encrypted DMG");
    assert_eq!(info.kind, ContainerKind::EncryptedDmg);
    assert!(info.certain);

    // Wrong passphrase must be cleanly rejected.
    let wrong = EncryptedDmgDevice::unlock(raw.clone(), b"wrong-passphrase-for-bringitback");
    assert!(
        matches!(wrong, Err(CryptoError::WrongCredentials)),
        "expected WrongCredentials for bad passphrase, got {wrong:?}"
    );

    // Unlock with the real passphrase.
    let decrypted = EncryptedDmgDevice::unlock(raw, passphrase.as_bytes())
        .expect("EncryptedDmgDevice::unlock must unlock real macOS AES-256 DMG");
    assert_eq!(
        decrypted.key_bits(),
        256,
        "expected AES-256 key size on -encryption AES-256 DMG"
    );
    let decrypted_arc: Arc<dyn BlockDevice> = Arc::new(decrypted);

    // If the decrypted payload is a UDIF container (`koly` trailer), open it with DmgBlockDevice.
    let inner_disk: Arc<dyn BlockDevice> = match DmgBlockDevice::new(decrypted_arc.clone()) {
        Ok(udif) => {
            eprintln!(
                "  OK [encrypted DMG]: opened decrypted UDIF container ({} bytes, {} chunks)",
                udif.len(),
                udif.chunk_count()
            );
            Arc::new(udif)
        }
        Err(_) => decrypted_arc,
    };

    assert_contains_macos_filesystem(inner_disk.as_ref(), "encrypted DMG");

    if let Some(plain_path) = std::env::var_os("BIB_REAL_MACOS_DMG_PLAIN").map(PathBuf::from) {
        compare_against_plain_oracle(inner_disk.as_ref(), &plain_path, "encrypted DMG");
    }
    if let Ok(marker) = std::env::var("BIB_REAL_MACOS_MARKER") {
        assert_contains_marker(inner_disk.as_ref(), marker.as_bytes(), "encrypted DMG");
    }
}

#[test]
#[ignore = "requires a real macOS hdiutil AES-256 encrypted sparsebundle via BIB_REAL_MACOS_ENC_SPARSEBUNDLE"]
fn real_macos_encrypted_sparsebundle() {
    let Some(sb_path) = std::env::var_os("BIB_REAL_MACOS_ENC_SPARSEBUNDLE").map(PathBuf::from)
    else {
        if require_real_os_tests() {
            panic!("BIB_REQUIRE_REAL_OS_TESTS=1 but BIB_REAL_MACOS_ENC_SPARSEBUNDLE is not set");
        }
        eprintln!(
            "skipping real_macos_encrypted_sparsebundle: BIB_REAL_MACOS_ENC_SPARSEBUNDLE not set"
        );
        return;
    };
    let passphrase =
        std::env::var("BIB_REAL_MACOS_PASSPHRASE").expect("BIB_REAL_MACOS_PASSPHRASE must be set");

    let info = probe_encrypted_sparsebundle(&sb_path)
        .expect("probe_encrypted_sparsebundle must recognize real macOS AES-256 sparsebundle");
    assert_eq!(info.token.version, 2, "expected encrcdsa v2 token");
    assert!(info.size > 0 && info.band_size > 0);
    eprintln!(
        "probed encrypted sparsebundle: size={} band_size={} block_size={} kdf_iters={} blob_alg=0x{:x} blob_bits={} iv_len={} blob_len={}",
        info.size,
        info.band_size,
        info.token.block_size,
        info.token.kdf_iteration_count,
        info.token.blob_enc_algorithm,
        info.token.blob_enc_key_bits,
        info.token.blob_enc_iv.len(),
        info.token.encrypted_keyblob.len(),
    );

    let wrong = EncryptedSparsebundleDevice::open(&sb_path, b"wrong-passphrase-for-bringitback");
    assert!(
        matches!(wrong, Err(CryptoError::WrongCredentials)),
        "expected WrongCredentials for bad passphrase, got {wrong:?}"
    );

    let decrypted = match EncryptedSparsebundleDevice::open(&sb_path, passphrase.as_bytes()) {
        Ok(d) => d,
        Err(e) => {
            if let Ok(tok) = std::fs::read(sb_path.join("token")) {
                eprintln!(
                    "  SB TOKEN DIAG len={} kdf_salt_len={} iters={} alg=0x{:x} bits={} iv_len={} blob_len={} head[0..128]={:02x?}",
                    tok.len(),
                    info.token.kdf_salt.len(),
                    info.token.kdf_iteration_count,
                    info.token.blob_enc_algorithm,
                    info.token.blob_enc_key_bits,
                    info.token.blob_enc_iv.len(),
                    info.token.encrypted_keyblob.len(),
                    &tok[..tok.len().min(128)]
                );
                // Also dump the raw pwheader region around where kdf_algorithm=103 sits.
                if let Some(pos) = tok.windows(4).position(|w| w == [0, 0, 0, 103]) {
                    let end = (pos + 176).min(tok.len());
                    eprintln!("  SB TOKEN PWHEADER @0x{pos:x}: {:02x?}", &tok[pos..end]);
                }
            }
            panic!(
                "EncryptedSparsebundleDevice::open must unlock real macOS AES-256 sparsebundle: {e:?}"
            );
        }
    };
    assert_eq!(decrypted.len(), info.size);

    assert_contains_macos_filesystem(&decrypted, "encrypted sparsebundle");

    if let Some(plain_path) = std::env::var_os("BIB_REAL_MACOS_SB_PLAIN").map(PathBuf::from) {
        compare_against_plain_oracle(&decrypted, &plain_path, "encrypted sparsebundle");
    }
    if let Ok(marker) = std::env::var("BIB_REAL_MACOS_MARKER") {
        assert_contains_marker(&decrypted, marker.as_bytes(), "encrypted sparsebundle");
    }
}
