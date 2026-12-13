//! Deterministic property suite of the safe export (Track A8): name sanitizing,
//! same-run collisions under every conflict policy, resume after crashes and
//! tampering, and the same-device guards.
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod prop_support;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;

use bib_engine::export::sanitize_component;
use bib_engine::{
    export_entries, ConflictPolicy, ExportOptions, ExportReport, RecoveryContext, MANIFEST_NAME,
    REPORT_NAME,
};
use prop_support::{carved_context, carved_ids, Hit, Rng};

const RESERVED: [&str; 24] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$",
    "CONOUT$",
];
const FORBIDDEN: [char; 9] = ['/', '\\', '<', '>', ':', '"', '|', '?', '*'];

// ------------------------------------------------------------------ name sanitizing

fn random_name(rng: &mut Rng) -> String {
    const PIECES: [&str; 22] = [
        "a", "Z", "report", ".", " ", "..", "é", "漢字", "😀", "\u{0}", "\u{1b}", "\u{85}", "\t",
        "/", "\\", ":", "*", "?", "\"", "<>|", "\u{202e}", "\u{fffd}",
    ];
    let mut s = String::new();
    match rng.below(6) {
        // A reserved device name, in any case, maybe with an extension or spaces.
        0 => {
            let r = *rng.pick(&RESERVED);
            let r: String = r
                .chars()
                .map(|c| {
                    if rng.chance(1, 2) {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect();
            s.push_str(&r);
            if rng.chance(1, 3) {
                s.push_str(&" ".repeat(rng.usize(3)));
            }
            if rng.chance(1, 2) {
                s.push_str(rng.pick_str(&[".txt", ".tar.gz", ".", "..", ". ", ".jpg  "]));
            }
        }
        // Long names around the 240-byte limit, multi-byte characters at the cut.
        1 => {
            let unit = *rng.pick(&["a", "é", "漢", "😀", ". ", "x."]);
            let n = rng.range(60, 320) as usize;
            while s.len() < n {
                s.push_str(unit);
            }
            if rng.chance(1, 2) {
                s.push_str(rng.pick_str(&[".jpeg", ".x", ".verylongextension123", "...", ".  "]));
            }
        }
        _ => {
            for _ in 0..rng.range(0, 12) {
                s.push_str(rng.pick_str(&PIECES));
            }
        }
    }
    s
}

fn reserved_stem(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or_default().trim_end();
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem))
}

#[test]
fn sanitized_names_are_safe_bounded_and_idempotent() {
    let mut rng = Rng::new(0xA8_0001);
    for i in 0..6000 {
        let raw = random_name(&mut rng);
        let s = sanitize_component(&raw);
        let ctx = format!("case {i}: {raw:?} -> {s:?}");
        assert!(!s.is_empty(), "{ctx}");
        assert!(s.len() <= 240, "{ctx}: {} bytes", s.len());
        assert!(
            !s.chars().any(|c| FORBIDDEN.contains(&c) || c.is_control()),
            "{ctx}"
        );
        assert!(!s.ends_with('.') && !s.ends_with(' '), "{ctx}");
        assert!(s != "." && s != "..", "{ctx}");
        assert!(!reserved_stem(&s), "{ctx}");
        assert_eq!(sanitize_component(&s), s, "not idempotent: {ctx}");
        // A name that is already safe is kept as it is.
        let safe = !raw.is_empty()
            && raw.len() <= 240
            && !raw
                .chars()
                .any(|c| FORBIDDEN.contains(&c) || c.is_control())
            && !raw.ends_with('.')
            && !raw.ends_with(' ')
            && !raw.chars().all(|c| c == '.')
            && !reserved_stem(&raw);
        if safe {
            assert_eq!(s, raw, "{ctx}");
        }
    }
}

// ------------------------------------------------------------------ collisions

/// An image of random bytes with `names.len()` carved files of 1..3 KiB.
fn collision_fixture(rng: &mut Rng, names: &[String]) -> (Vec<u8>, Vec<Hit>) {
    let mut img = rng.bytes(64 << 10);
    let mut hits = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let off = 4096 * (i as u64 + 1);
        let size = rng.range(1, 3000);
        // Make every hit's content unique even if the random bytes repeated.
        img[off as usize] = i as u8;
        hits.push((off, size, n.clone()));
    }
    (img, hits)
}

fn content(img: &[u8], hit: &Hit) -> Vec<u8> {
    img[hit.0 as usize..(hit.0 + hit.1) as usize].to_vec()
}

fn opts(conflict: ConflictPolicy) -> ExportOptions {
    ExportOptions {
        conflict,
        set_times: false,
        ..ExportOptions::default()
    }
}

fn export(ctx: &RecoveryContext, ids: &[i64], out: &Path, o: &ExportOptions) -> ExportReport {
    export_entries(ctx, ids, out, o, &mut |_| {}).unwrap()
}

/// Every regular file under `root` (relative path -> bytes), temporary files included.
fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(root).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            out.insert(
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            );
        }
    }
    out
}

const POOL: [&str; 12] = [
    "Foo.txt",
    "foo.txt",
    "FOO.TXT",
    "foo (1).txt",
    "bar.jpg",
    "Bar.JPG",
    "a/b.jpg",
    "a_b.jpg",
    "con.txt",
    "_con.txt",
    "x.",
    "x",
];

#[test]
fn same_run_collisions_never_lose_data_under_any_policy() {
    let mut rng = Rng::new(0xA8_0002);
    for trial in 0..18 {
        let policy = [
            ConflictPolicy::KeepBoth,
            ConflictPolicy::Skip,
            ConflictPolicy::Overwrite,
        ][trial % 3];
        let n = rng.range(3, 9) as usize;
        let names: Vec<String> = (0..n).map(|_| rng.pick(&POOL).to_string()).collect();
        let (img, hits) = collision_fixture(&mut rng, &names);
        let ctx = carved_context(img.clone(), &hits);
        let ids = carved_ids(&ctx);
        assert_eq!(ids.len(), n);
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        // Probe whether the temp filesystem is case-insensitive (macOS APFS / Windows NTFS).
        let case_insensitive = {
            let probe = out.join(".bib_case_probe");
            std::fs::write(&probe, b"").unwrap();
            let ci = out.join(".BIB_CASE_PROBE").exists();
            let _ = std::fs::remove_file(&probe);
            ci
        };
        let fs_key = |s: &str| {
            if case_insensitive {
                s.to_lowercase()
            } else {
                s.to_string()
            }
        };
        // Files of the user already in the destination.
        let mut user: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for _ in 0..rng.below(4) {
            let name = sanitize_component(rng.pick_str(&POOL));
            let bytes = format!("user file {name}").into_bytes();
            std::fs::write(out.join(&name), &bytes).unwrap();
            user.insert(fs_key(&name), bytes);
        }
        let report = export(&ctx, &ids, &out, &opts(policy));
        let ctx_msg = format!("trial {trial} {policy:?} names {names:?} user {user:?}");
        assert!(report.errors.is_empty(), "{ctx_msg}: {:?}", report.errors);
        assert!(!report.cancelled);
        let after = snapshot(&out);
        assert!(
            !after.keys().any(|k| k.starts_with(".bib-recover-")),
            "{ctx_msg}: temporary file left: {after:?}"
        );
        let after_keyed: BTreeMap<String, Vec<u8>> =
            after.iter().map(|(k, v)| (fs_key(k), v.clone())).collect();
        // Every written file holds its own entry's content, under a name no other
        // entry of the run got (case-insensitively).
        let by_id: BTreeMap<i64, &Hit> = ids.iter().copied().zip(hits.iter()).collect();
        let mut folded = HashSet::new();
        for f in &report.files {
            assert!(
                folded.insert(f.path.to_lowercase()),
                "{ctx_msg}: {}",
                f.path
            );
            let want = content(&img, by_id[&f.entry_id]);
            assert_eq!(
                after_keyed.get(&fs_key(&f.path)),
                Some(&want),
                "{ctx_msg}: {}",
                f.path
            );
        }
        let written: HashSet<String> = report.files.iter().map(|f| fs_key(&f.path)).collect();
        assert_eq!(
            report.files.len() + report.skipped.len(),
            n,
            "{ctx_msg}: every entry is written or skipped"
        );
        match policy {
            ConflictPolicy::KeepBoth => {
                assert_eq!(report.files.len(), n, "{ctx_msg}");
            }
            ConflictPolicy::Skip => {
                // Only a file of the user's makes an entry skip.
                for s in &report.skipped {
                    let name = sanitize_component(&by_id[&s.entry_id].2);
                    assert!(
                        user.contains_key(&fs_key(&name)),
                        "{ctx_msg}: skipped {name}"
                    );
                }
            }
            ConflictPolicy::Overwrite => {
                assert_eq!(report.files.len(), n, "{ctx_msg}");
            }
        }
        // Files of the user are untouched unless Overwrite replaced them by name.
        for (k, bytes) in &user {
            if policy == ConflictPolicy::Overwrite && written.contains(k) {
                continue;
            }
            assert_eq!(after_keyed.get(k), Some(bytes), "{ctx_msg}: user file {k}");
        }
    }
}

#[test]
fn read_errors_and_cancellation_leave_existing_files_untouched() {
    let mut rng = Rng::new(0xA8_0003);
    let img = rng.bytes(32 << 10);
    // The second hit runs past the end of the disk: its read fails.
    let hits: Vec<Hit> = vec![
        (4096, 1000, "good.jpg".into()),
        (30 << 10, 8192, "broken.jpg".into()),
    ];
    let ctx = carved_context(img.clone(), &hits);
    let ids = carved_ids(&ctx);
    for policy in [
        ConflictPolicy::Overwrite,
        ConflictPolicy::KeepBoth,
        ConflictPolicy::Skip,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("broken.jpg"), b"precious").unwrap();
        let report = export(&ctx, &ids, &out, &opts(policy));
        let after = snapshot(&out);
        assert_eq!(after["broken.jpg"], b"precious", "{policy:?}");
        assert!(!after.keys().any(|k| k.starts_with(".bib-recover-")));
        if policy != ConflictPolicy::Skip {
            assert_eq!(report.errors.len(), 1, "{policy:?}: {report:?}");
        }
        assert_eq!(after["good.jpg"], content(&img, &hits[0]));

        // Cancelled before it starts: nothing is written or replaced.
        let o = opts(policy);
        o.stop_flag.store(true, Ordering::Relaxed);
        std::fs::write(out.join("good.jpg"), b"mine now").unwrap();
        let report = export(&ctx, &ids, &out, &o);
        assert!(report.cancelled, "{policy:?}");
        assert_eq!(report.files_recovered, 0);
        let again = snapshot(&out);
        assert_eq!(again["good.jpg"], b"mine now");
        assert_eq!(again["broken.jpg"], b"precious");
        assert_eq!(again.len(), after.len(), "{policy:?}: {again:?}");
    }
}

// ------------------------------------------------------------------ resume

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Damage {
    None,
    Deleted,
    Truncated,
    MiddleCorrupted,
    Emptied,
}

#[test]
fn resume_restores_damaged_files_and_never_replaces_user_files() {
    let mut rng = Rng::new(0xA8_0004);
    for trial in 0..8 {
        let policy = [ConflictPolicy::KeepBoth, ConflictPolicy::Skip][trial % 2];
        let with_manifest = trial % 4 < 2;
        let n = rng.range(3, 7) as usize;
        let names: Vec<String> = (0..n).map(|i| format!("f{i}.jpg")).collect();
        let (img, mut hits) = collision_fixture(&mut rng, &names);
        for h in &mut hits {
            h.1 = rng.range(16, 3000);
        }
        let ctx = carved_context(img.clone(), &hits);
        let ids = carved_ids(&ctx);
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let o = ExportOptions {
            write_manifest: with_manifest,
            ..opts(policy)
        };
        let first = export(&ctx, &ids, &out, &o);
        assert_eq!(first.files_recovered, n as u64);
        // An interrupted run: some files damaged or gone, a crash's temporary file.
        let mut damage = Vec::new();
        for h in &hits {
            let p = out.join(&h.2);
            let d = *rng.pick(&[
                Damage::None,
                Damage::Deleted,
                Damage::Truncated,
                Damage::MiddleCorrupted,
                Damage::Emptied,
            ]);
            let bytes = std::fs::read(&p).unwrap();
            match d {
                Damage::None => {}
                Damage::Deleted => std::fs::remove_file(&p).unwrap(),
                Damage::Truncated => std::fs::write(&p, &bytes[..bytes.len() / 2]).unwrap(),
                Damage::MiddleCorrupted => {
                    let mut b = bytes.clone();
                    let mid = b.len() / 2;
                    b[mid] ^= 0x5A;
                    std::fs::write(&p, b).unwrap();
                }
                Damage::Emptied => std::fs::write(&p, b"").unwrap(),
            }
            damage.push(d);
        }
        std::fs::write(out.join(".bib-recover-1-1.tmp"), b"half a file").unwrap();
        // Files of the user (or of an unrecorded run) at names entries map to.
        let before = snapshot(&out);
        let r = ExportOptions {
            resume: true,
            ..o.clone()
        };
        let second = export(&ctx, &ids, &out, &r);
        let msg = format!("trial {trial} {policy:?} manifest {with_manifest} {damage:?}");
        assert!(second.errors.is_empty(), "{msg}: {:?}", second.errors);
        let after = snapshot(&out);
        assert!(!after.contains_key(".bib-recover-1-1.tmp"), "{msg}");
        for (i, h) in hits.iter().enumerate() {
            let want = content(&img, h);
            let name = &h.2;
            let original = &before.get(name);
            match damage[i] {
                Damage::None => assert_eq!(after[name], want, "{msg}: {name}"),
                // Gone: written again in place.
                Damage::Deleted => assert_eq!(after[name], want, "{msg}: {name}"),
                // Recorded by the earlier run's manifest: provably ours, rewritten.
                Damage::Truncated | Damage::MiddleCorrupted if with_manifest => {
                    assert_eq!(after[name], want, "{msg}: {name}")
                }
                // Not provably ours (no manifest), or emptied by someone else: kept.
                _ => assert_eq!(after.get(name), *original, "{msg}: {name}"),
            }
            // Every entry is recovered somewhere, or skipped because of a kept file.
            let recovered = second.files.iter().find(|f| f.entry_id == ids[i]);
            match recovered {
                Some(f) => assert_eq!(after[&f.path], want, "{msg}: {name}"),
                None => {
                    assert_eq!(policy, ConflictPolicy::Skip, "{msg}: {name} lost");
                    assert!(second.skipped.iter().any(|s| s.entry_id == ids[i]));
                }
            }
        }
        // Run it again: everything is verified, nothing is written.
        let third = export(&ctx, &ids, &out, &r);
        assert_eq!(third.files_recovered, 0, "{msg}: {third:?}");
        assert!(third.errors.is_empty(), "{msg}");
        let settled = snapshot(&out);
        for (k, v) in &settled {
            if k != MANIFEST_NAME && k != REPORT_NAME {
                assert_eq!(after.get(k), Some(v), "{msg}: {k} changed");
            }
        }
        assert_eq!(
            settled.len(),
            after.len(),
            "{msg}: a second resume wrote new files"
        );
    }
}

// ------------------------------------------------------------------ same-device guards

#[cfg(unix)]
mod guards {
    use std::path::PathBuf;
    use std::sync::Arc;

    use bib_engine::{
        check_destination, check_destination_for_source_path, guard_output_file, EngineError,
        Source, SourceOrigin,
    };

    fn same_device(r: bib_engine::Result<()>) -> bool {
        matches!(r, Err(EngineError::SameDevice(_)))
    }

    /// `(tempdir, folder holding the image, image path, opened source)`.
    fn image_source() -> (tempfile::TempDir, PathBuf, PathBuf, Source) {
        let tmp = tempfile::tempdir().unwrap();
        let images = tmp.path().join("images");
        std::fs::create_dir_all(&images).unwrap();
        let img = images.join("disk.img");
        std::fs::write(&img, vec![0u8; 1 << 20]).unwrap();
        let source = Source::open(&img).unwrap();
        (tmp, images, img, source)
    }

    #[test]
    fn dangling_and_chained_symlinks_onto_the_source_folder_are_refused() {
        let (tmp, images, _img, source) = image_source();
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        // A dangling link whose target would be created inside the image folder.
        std::os::unix::fs::symlink(images.join("not-yet"), other.join("dangling")).unwrap();
        assert!(same_device(check_destination(
            &source,
            &other.join("dangling/deeper"),
            false
        )));
        // A chain of links ending in the image folder.
        std::os::unix::fs::symlink(&images, other.join("hop1")).unwrap();
        std::os::unix::fs::symlink(other.join("hop1"), other.join("hop2")).unwrap();
        assert!(same_device(check_destination(
            &source,
            &other.join("hop2/x"),
            false
        )));
        // `..` through a missing folder cannot climb back into it.
        assert!(check_destination(&source, &other.join("missing/../../images/x"), false).is_err());
        // Outside the image folder: allowed, and the override always allows.
        assert!(check_destination(&source, &other.join("fine"), false).is_ok());
        assert!(check_destination(&source, &other.join("hop2/x"), true).is_ok());
    }

    #[test]
    fn output_files_never_replace_the_source_or_follow_links() {
        let (tmp, images, img, source) = image_source();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        assert!(guard_output_file(&source, &out.join("report.html"), false).is_ok());
        // A symbolic link at the target file, even pointing somewhere harmless.
        let harmless = out.join("harmless.txt");
        std::fs::write(&harmless, b"x").unwrap();
        std::os::unix::fs::symlink(&harmless, out.join("link.html")).unwrap();
        assert!(matches!(
            guard_output_file(&source, &out.join("link.html"), false),
            Err(EngineError::InvalidArgument(_))
        ));
        // A folder in the way.
        std::fs::create_dir_all(out.join("dir.html")).unwrap();
        assert!(guard_output_file(&source, &out.join("dir.html"), false).is_err());
        // The image itself, directly or through a linked folder, even when allowed.
        std::os::unix::fs::symlink(&images, out.join("imgs")).unwrap();
        assert!(guard_output_file(&source, &img, false).is_err());
        assert!(same_device(guard_output_file(
            &source,
            &out.join("imgs/disk.img"),
            true
        )));
    }

    #[test]
    fn provided_devices_and_unlocked_container_paths_are_guarded() {
        let (tmp, images, img, _) = image_source();
        let dev: Arc<dyn bib_io::BlockDevice> =
            Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 1 << 16]));
        let plain = Source::from_device("raid", Arc::clone(&dev)).unwrap();
        let backed =
            Source::from_device_with_backing("raid", dev, [SourceOrigin::ImageFile(img.clone())])
                .unwrap();
        let inside = images.join("recovered");
        let outside = tmp.path().join("recovered");
        assert!(check_destination(&plain, &inside, false).is_ok());
        assert!(same_device(check_destination(&backed, &inside, false)));
        assert!(check_destination(&backed, &outside, false).is_ok());
        // A session of an unlocked container records `<outer>::<scheme>@<part>`.
        let virt = PathBuf::from(format!("{}::luks2@p1", img.display()));
        assert!(same_device(check_destination_for_source_path(
            &virt, &inside, false
        )));
        assert!(check_destination_for_source_path(&virt, &outside, false).is_ok());
        assert!(check_destination_for_source_path(&virt, &inside, true).is_ok());
        // A source that is gone cannot be written through.
        let gone = tmp.path().join("gone.img::luks2@p1");
        assert!(check_destination_for_source_path(&gone, &inside, false).is_ok());
    }
}
