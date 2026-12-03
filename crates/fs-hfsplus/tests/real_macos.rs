//! Verifies `fs-hfsplus` against a real Journaled HFS+ image written by macOS
//! (`tests/fixtures/generate-macos.sh`).
//!
//! The image is not committed. The test looks for it at `$BIB_HFS_REAL_IMAGE`, then
//! `/tmp/bib-hfs-real/hfs-real.img`, with its manifest next to it
//! (`hfs-real.manifest`). Without an image the test is skipped, unless
//! `BIB_REQUIRE_REAL_IMAGE=1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use bib_fs::{
    conformance, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry, MountedFs,
    ProbeConfidence, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, FileBlockDevice};
use fs_hfsplus::HfsPlusDriver;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

fn image() -> Option<PathBuf> {
    let mut c = Vec::new();
    if let Ok(p) = std::env::var("BIB_HFS_REAL_IMAGE") {
        c.push(PathBuf::from(p));
    }
    c.push(PathBuf::from("/tmp/bib-hfs-real/hfs-real.img"));
    let found = c.into_iter().find(|p| p.is_file());
    if found.is_none() && std::env::var("BIB_REQUIRE_REAL_IMAGE").as_deref() == Ok("1") {
        panic!("real HFS+ image required but not found");
    }
    found
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn scan(fs: &dyn MountedFs, mode: ScanMode) -> (Vec<FsEntry>, Vec<String>) {
    let (mut entries, mut warnings) = (Vec::new(), Vec::new());
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    (entries, warnings)
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 50_000];
    loop {
        let n = fs
            .read_entry_at(e, out.len() as u64, &mut buf)
            .expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn real_macos_hfsplus_image() {
    let Some(path) = image() else {
        eprintln!("skipping: no real HFS+ image (see tests/fixtures/generate-macos.sh)");
        return;
    };
    let manifest = std::fs::read_to_string(path.with_extension("manifest")).expect("manifest");
    let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open(&path).unwrap());
    let probe = HfsPlusDriver.probe(dev.as_ref()).expect("probe");
    assert_eq!(probe.kind, FilesystemKind::HfsPlus);
    assert_eq!(probe.confidence, ProbeConfidence::High);
    assert_eq!(probe.label.as_deref(), Some("RealHFS"));
    assert_eq!(probe.details["journaled"], true);
    let fs = HfsPlusDriver.open(dev).expect("open");

    let (live, warnings) = scan(fs.as_ref(), ScanMode::FastOnly);
    eprintln!("fast scan: {} entries, warnings {warnings:?}", live.len());
    let by_path: HashMap<&str, &FsEntry> = live
        .iter()
        .filter(|e| !e.deleted)
        .map(|e| (e.path.as_str(), e))
        .collect();
    let mut deleted_expected = Vec::new();
    for line in manifest.lines() {
        let mut parts = line.splitn(3, ' ');
        let (Some(kind), Some(val), Some(p)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let p: String = p.nfc().collect();
        match kind {
            "live" => {
                let e = by_path
                    .get(p.as_str())
                    .unwrap_or_else(|| panic!("{p} missing from the live tree"));
                assert_eq!(sha(&read_all(fs.as_ref(), e)), val, "{p}");
            }
            "symlink" => {
                let e = by_path[p.as_str()];
                assert_eq!(e.kind, EntryKind::Symlink);
                assert_eq!(e.fs_meta["link_target"], val);
            }
            "deleted" => deleted_expected.push((p, val.to_string())),
            _ => {}
        }
    }
    for p in ["/Compressed/big.txt", "/Compressed/small.txt"] {
        let t = &by_path[p].fs_meta["compression"]["type"];
        eprintln!("{p}: decmpfs type {t}");
        assert!(t.is_u64(), "{p} is not reported as compressed");
    }
    for p in ["/frag1.bin", "/frag2.bin"] {
        eprintln!("{p}: {} extents", by_path[p].extents.len());
    }
    assert!(by_path["/Docs/hardlink.txt"].fs_meta["hard_link_inode"].is_u64());

    let points = fs.history_points().unwrap();
    eprintln!("journal history points: {}", points.len());
    assert!(!points.is_empty());
    // Every journal view is a consistent tree; some still hold the deleted folder.
    let mut views_with_gone = 0;
    for p in &points {
        let mut o = ScanOptions::new(ScanMode::FastOnly);
        o.history_id = Some(p.id.clone());
        let mut entries = Vec::new();
        fs.scan(&o, &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        })
        .expect("history scan");
        let problems = conformance::check_entries(&entries);
        assert!(problems.is_empty(), "{}: {problems:#?}", p.id);
        if entries
            .iter()
            .any(|e| e.path == "/Gone/note.txt" && e.deleted)
        {
            views_with_gone += 1;
        }
    }
    eprintln!("journal views holding /Gone/note.txt: {views_with_gone}");
    assert!(views_with_gone > 0);
    let (deep, warnings) = scan(fs.as_ref(), ScanMode::DeepMetadata);
    eprintln!("deep scan: {} entries, warnings {warnings:?}", deep.len());
    let mut recovered = 0;
    for (p, hash) in &deleted_expected {
        match deep.iter().find(|e| e.deleted && &e.path == p) {
            Some(e) => {
                let ok = sha(&read_all(fs.as_ref(), e)) == *hash;
                eprintln!(
                    "{p}: {:?} {:?} content {}",
                    e.source,
                    e.health,
                    if ok { "ok" } else { "differs" }
                );
                assert_ne!(e.source, EntrySource::Live);
                if ok {
                    recovered += 1;
                }
            }
            None => eprintln!("{p}: not recovered"),
        }
    }
    // Every deleted file is recovered by name, with its content, from the journal or
    // orphaned catalog nodes.
    assert_eq!(recovered, deleted_expected.len());

    // With the primary volume header wiped, the alternate one still opens the volume.
    let mut img = std::fs::read(&path).unwrap();
    img[1024..1536].fill(0);
    let dev: Arc<dyn BlockDevice> = Arc::new(bib_io::MemoryBlockDevice::new(img));
    let p = HfsPlusDriver
        .probe(dev.as_ref())
        .expect("probe via alternate header");
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    let fs2 = HfsPlusDriver.open(dev).expect("open via alternate header");
    let (alt, _) = scan(fs2.as_ref(), ScanMode::FastOnly);
    assert_eq!(alt.len(), live.len());
}
