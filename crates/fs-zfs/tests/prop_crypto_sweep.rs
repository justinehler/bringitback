//! Property tests for native encryption and the dnode sweep:
//!
//! * (a) flipping any bit of any block of an encrypted dataset (all of its copies, in
//!   a pool whose blocks carry no checksums, so only the MACs stand in the way) never
//!   yields wrong content: every listed file reads back exactly or fails with
//!   [`BibFsError::Corrupt`] — never zeros, never ciphertext, never another file;
//! * (b) in a pool mixing plaintext and encrypted datasets, a dnode found by the raw
//!   sweep is never attributed to an encrypted dataset, locked or unlocked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashMap;
use std::sync::OnceLock;

use bib_fs::conformance::{read_all, Prng, TestDriverExt, TestMountedExt};
use bib_fs::{BibFsError, EntryKind, FsEntry, MountedFs, ScanMode, ScanOptions, UnlockCredentials};
use common::mos::{SECRET_DIR, VAULT_DIR};
use common::{build, Fixture, Options, Tag, FINAL_TXG, SECRET_PASSPHRASE, VAULT_KEY_HEX};
use fs_zfs::blkptr::VDEV_LABEL_START;
use fs_zfs::ZfsDriver;

const ENCRYPTED_DIRS: [u64; 2] = [SECRET_DIR, VAULT_DIR];

/// The copies (image offset, length) of one block.
type Copies = Vec<(usize, usize)>;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        build(Options {
            encrypted_dataset: true,
            no_checksums: true,
            ..Options::default()
        })
    })
}

fn unlocked(image: Vec<u8>) -> Box<dyn MountedFs> {
    let mut fs = ZfsDriver.open_image(image).expect("opens");
    for creds in [
        UnlockCredentials {
            password: Some(SECRET_PASSPHRASE.into()),
            recovery_key: None,
        },
        UnlockCredentials {
            password: None,
            recovery_key: Some(VAULT_KEY_HEX.into()),
        },
    ] {
        // A tampered key object may refuse; the dataset then stays locked.
        let _ = fs.unlock(&creds);
    }
    fs
}

fn is_encrypted_path(path: &str) -> bool {
    path.starts_with("/tank/secret/") || path.starts_with("/tank/vault/")
}

/// Every block (by DVA offset) of the encrypted datasets, grouped with its ditto copies
/// (same owner and identical bytes). With `current`, only the data blocks and the
/// metadata of the final txg (what the live state references).
fn encrypted_blocks(f: &Fixture, current: bool) -> Vec<Copies> {
    let mut groups: HashMap<(Tag, Vec<u8>), Copies> = HashMap::new();
    for &(off, len, tag) in &f.allocs {
        let (dir, stale) = match tag {
            Tag::Meta(dir, txg) => (dir, txg != FINAL_TXG),
            Tag::Data(dir, _, _) => (dir, false),
        };
        if !ENCRYPTED_DIRS.contains(&dir) || (current && stale) {
            continue;
        }
        let at = (VDEV_LABEL_START + off) as usize;
        let len = len as usize;
        groups
            .entry((tag, f.image[at..at + len].to_vec()))
            .or_default()
            .push((at, len));
    }
    let mut out: Vec<Copies> = groups.into_values().collect();
    out.sort_unstable();
    out
}

/// Checks (a) on a scan of `fs`: every encrypted file listed reads back exactly or
/// fails with `Corrupt`. Returns how many reads failed.
fn check_reads(fs: &dyn MountedFs, entries: &[FsEntry], what: &str) -> usize {
    let f = fixture();
    let mut failed = 0;
    for e in entries
        .iter()
        .filter(|e| e.kind == EntryKind::File && is_encrypted_path(&e.path))
    {
        let want = f
            .encrypted
            .get(&e.path)
            .unwrap_or_else(|| panic!("{what}: unexpected encrypted file {}", e.path));
        match read_all(fs, e) {
            Ok(got) => assert!(&got == want, "{what}: {} read back wrong content", e.path),
            Err(BibFsError::Corrupt(_)) => failed += 1,
            Err(err) => panic!("{what}: {} failed with {err:?}, not Corrupt", e.path),
        }
    }
    failed
}

/// Checks (b): no dnode found by the sweep is attributed to an encrypted dataset.
fn check_sweep_attribution(entries: &[FsEntry], what: &str) -> usize {
    let swept: Vec<&FsEntry> = entries
        .iter()
        .filter(|e| e.fs_meta["found_in"] == "dnode sweep")
        .collect();
    for e in &swept {
        let dir = e.fs_meta["dsl_dir"].as_u64();
        assert!(
            dir.is_none_or(|d| !ENCRYPTED_DIRS.contains(&d)),
            "{what}: swept {} attributed to encrypted DSL dir {dir:?}",
            e.path
        );
        assert!(!is_encrypted_path(&e.path), "{what}: swept {}", e.path);
        assert_ne!(e.fs_meta["encrypted"], true, "{what}: swept {}", e.path);
    }
    swept.len()
}

#[test]
fn baseline_reads_every_encrypted_file_without_checksums() {
    let f = fixture();
    let fs = unlocked(f.image.clone());
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
    let files: Vec<&FsEntry> = out
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File && is_encrypted_path(&e.path))
        .collect();
    assert_eq!(files.len(), f.encrypted.len(), "{:?}", out.warnings);
    assert_eq!(check_reads(fs.as_ref(), &out.entries, "baseline"), 0);
}

#[test]
fn bit_flips_in_encrypted_blocks_never_yield_wrong_content() {
    let f = fixture();
    let blocks = encrypted_blocks(f, true);
    assert!(blocks.len() >= 10, "{} blocks", blocks.len());
    let mut rng = Prng::new(0xC0FF_EE15_DEAD_10CC);
    let mut detected = 0usize;
    let rounds = 64;
    for round in 0..rounds {
        let copies = &blocks[rng.index(blocks.len())];
        let (_, len) = copies[0];
        let rel = rng.index(len);
        let bit = 1u8 << rng.below(8);
        let mut img = f.image.clone();
        for &(at, _) in copies {
            img[at + rel] ^= bit;
        }
        let what = format!("round {round} (block at {:#x} + {rel})", copies[0].0);
        let fs = unlocked(img);
        let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
        let listed = out
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::File && is_encrypted_path(&e.path))
            .count();
        let failed = check_reads(fs.as_ref(), &out.entries, &what);
        if failed > 0 || listed < f.encrypted.len() {
            detected += 1;
        }
    }
    // Most bits are covered by a MAC (block pointer DVAs and birth txgs are not).
    assert!(
        detected * 2 >= rounds,
        "only {detected}/{rounds} flips detected"
    );
}

#[test]
fn bit_flips_in_encrypted_data_blocks_are_corrupt_errors() {
    let f = fixture();
    let data: Vec<Copies> = encrypted_blocks(f, true)
        .into_iter()
        .filter(|copies| {
            f.allocs.iter().any(|&(off, _, tag)| {
                matches!(tag, Tag::Data(..)) && (VDEV_LABEL_START + off) as usize == copies[0].0
            })
        })
        .collect();
    assert!(!data.is_empty());
    let fs = unlocked(f.image.clone());
    let base = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
    let mut rng = Prng::new(77);
    let mut failed = 0;
    for copies in &data {
        let mut img = f.image.clone();
        let (at, len) = copies[0];
        let rel = rng.index(len);
        for &(at, _) in copies {
            img[at + rel] ^= 1 << rng.below(8);
        }
        // The listing (from intact metadata) is unchanged; the data must not decrypt.
        let fs = unlocked(img);
        failed += check_reads(fs.as_ref(), &base.entries, &format!("data block {at:#x}"));
    }
    assert!(failed >= data.len().min(2), "{failed} failed reads");
}

#[test]
fn swept_plaintext_dnodes_never_join_encrypted_datasets() {
    let f = fixture();
    let mut rng = Prng::new(0x5EED);
    let blocks = encrypted_blocks(f, false);
    for round in 0..6 {
        let mut img = f.image.clone();
        if round > 0 {
            // Damage the encrypted datasets too: attribution must not drift to them.
            let copies = &blocks[rng.index(blocks.len())];
            let rel = rng.index(copies[0].1);
            for &(at, _) in copies {
                img[at + rel] ^= 1 << rng.below(8);
            }
        }
        for unlock in [false, true] {
            let fs = if unlock {
                unlocked(img.clone())
            } else {
                ZfsDriver.open_image(img.clone()).unwrap()
            };
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::FullWithCarve));
            let what = format!("round {round} unlocked={unlock}");
            let swept = check_sweep_attribution(&out.entries, &what);
            if round == 0 {
                // `/ancient.txt` (tank) survives only as a stale plaintext dnode.
                assert!(swept > 0, "{what}: nothing swept");
                assert!(
                    out.entries
                        .iter()
                        .any(|e| e.fs_meta["found_in"] == "dnode sweep"
                            && read_all(fs.as_ref(), e).is_ok_and(|d| d == f.ancient)),
                    "{what}: ancient.txt not swept"
                );
            }
            if unlock {
                check_reads(fs.as_ref(), &out.entries, &what);
            }
        }
    }
}

#[test]
fn sweep_chunking_does_not_change_results() {
    let f = fixture();
    let dev: std::sync::Arc<dyn bib_fs::BlockDevice> =
        std::sync::Arc::new(bib_io::MemoryBlockDevice::new(f.image.clone()));
    let fs = unlocked(f.image.clone());
    bib_fs::conformance::assert_sweep_chunk_invariance(
        fs.as_ref(),
        dev.as_ref(),
        &bib_fs::conformance::SweepCheck {
            reference_mode: ScanMode::FullWithCarve,
            rounds: 2,
            ..bib_fs::conformance::SweepCheck::default()
        },
    );
}
