//! Fixtures made by real tools: `mkfs.fat` / `mkfs.exfat` volumes are parsed, and the
//! synthetic builders' images are validated with `fsck.fat` / `fsck.exfat`. With
//! `mtools` installed, files are also copied in and deleted with real tools. Each test
//! is skipped (with a note on stderr) when its tools are not installed.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bib_fs::{FilesystemDriver, FilesystemKind, ProbeConfidence, RecoveryHealth, ScanMode};
use bib_io::MemoryBlockDevice;
use common::exfat::{ExFatImage, ExFatParams};
use common::fat::{FatImage, FatParams, ROOT};
use common::{open, pattern, read_all, scan};
use fs_fat::FatDriver;

fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/sbin", "/usr/local/sbin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// A scratch directory under Cargo's per-target temporary directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fs-fat-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn file(&self, name: &str, len: u64) -> PathBuf {
        let p = self.0.join(name);
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(len).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(cmd: &Path, args: &[&str]) -> std::process::Output {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {args:?} failed: {}\n{}",
        cmd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn mkfs_fat_volumes() {
    let Some(mkfs) = tool("mkfs.fat").or_else(|| tool("mkfs.vfat")) else {
        eprintln!("skipped: mkfs.fat is not installed");
        return;
    };
    let dir = Scratch::new("mkfs-fat");
    for (bits, kib, kind, extra) in [
        ("12", 1440u64, FilesystemKind::Fat12, vec![]),
        ("16", 16 * 1024, FilesystemKind::Fat16, vec![]),
        ("32", 64 * 1024, FilesystemKind::Fat32, vec!["-s", "1"]),
    ] {
        let p = dir.file(&format!("fat{bits}.img"), kib * 1024);
        let ps = p.to_str().unwrap();
        let mut args = vec!["-F", bits, "-n", "BIBTEST", "-i", "1234ABCD"];
        args.extend(extra);
        args.push(ps);
        run(&mkfs, &args);
        let img = std::fs::read(&p).unwrap();
        let probe = FatDriver::new()
            .probe(&MemoryBlockDevice::new(img.clone()))
            .expect("probe");
        assert_eq!(probe.kind, kind, "FAT{bits}");
        assert_eq!(probe.confidence, ProbeConfidence::High);
        assert_eq!(probe.label.as_deref(), Some("BIBTEST"));
        assert_eq!(probe.uuid.as_deref(), Some("1234-ABCD"));
        let fs = open(img);
        assert_eq!(fs.info().label.as_deref(), Some("BIBTEST"));
        let out = scan(fs.as_ref(), ScanMode::DeepMetadata);
        assert!(out.entries.is_empty(), "FAT{bits}: {:#?}", out.entries);
        assert!(out.warnings.is_empty(), "FAT{bits}: {:#?}", out.warnings);
    }
}

#[test]
fn mkfs_exfat_volume() {
    let Some(mkfs) = tool("mkfs.exfat") else {
        eprintln!("skipped: mkfs.exfat is not installed");
        return;
    };
    let dir = Scratch::new("mkfs-exfat");
    let p = dir.file("exfat.img", 64 << 20);
    run(&mkfs, &["-L", "BIBTEST", p.to_str().unwrap()]);
    let img = std::fs::read(&p).unwrap();
    let probe = FatDriver::new()
        .probe(&MemoryBlockDevice::new(img.clone()))
        .expect("probe");
    assert_eq!(probe.kind, FilesystemKind::ExFat);
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    let fs = open(img);
    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some("BIBTEST"));
    assert_eq!(info.details["allocation_map"], "exfat_bitmap");
    assert_eq!(info.details["upcase_checksum_valid"], true);
    let bm = fs.allocation_bitmap().unwrap().expect("bitmap");
    assert_eq!(bm.block_size(), info.block_size);
    let out = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(out.entries.is_empty(), "{:#?}", out.entries);
    assert!(out.warnings.is_empty(), "{:#?}", out.warnings);
}

/// The synthetic builders produce volumes the reference checkers accept.
#[test]
fn fsck_accepts_synthetic_images() {
    let dir = Scratch::new("fsck");
    if let Some(fsck) = tool("fsck.fat").or_else(|| tool("dosfsck")) {
        for params in [FatParams::fat12(), FatParams::fat16(), FatParams::fat32()] {
            let mut b = FatImage::new(params.clone());
            let cs = b.cs;
            let d = b.mkdir(ROOT, "Some Folder");
            b.add_file(d.dir(), "A long name.txt", &pattern(1, cs * 2 + 1));
            b.add_file(ROOT, "SHORT.TXT", &pattern(2, 5));
            let gone = b.add_file(ROOT, "deleted one.bin", &pattern(3, cs));
            b.delete(&gone);
            let p = dir.0.join(format!("{:?}.img", params.fat_type));
            std::fs::write(&p, b.finish()).unwrap();
            let out = run(&fsck, &["-n", "-l", p.to_str().unwrap()]);
            let listing = String::from_utf8_lossy(&out.stdout);
            assert!(
                listing.contains("Some Folder") || listing.contains("SOMEFO~1"),
                "{listing}"
            );
        }
    } else {
        eprintln!("skipped: fsck.fat is not installed");
    }
    if let Some(fsck) = tool("fsck.exfat") {
        let mut b = ExFatImage::new(ExFatParams::default());
        let d = b.mkdir(common::exfat::ROOT, "Ordner", 1);
        b.add_file(d.dir(), "Café.txt", &pattern(4, 3000));
        let gone = b.add_file(common::exfat::ROOT, "gone.bin", &pattern(5, 9000));
        b.delete(&gone);
        let p = dir.0.join("exfat.img");
        std::fs::write(&p, b.finish()).unwrap();
        run(&fsck, &["-n", p.to_str().unwrap()]);
    } else {
        eprintln!("skipped: fsck.exfat is not installed");
    }
}

/// Files written and deleted by mtools are recovered.
#[test]
fn mtools_round_trip() {
    let (Some(mkfs), Some(mmd), Some(mcopy), Some(mdel), Some(mdeltree)) = (
        tool("mkfs.fat"),
        tool("mmd"),
        tool("mcopy"),
        tool("mdel"),
        tool("mdeltree"),
    ) else {
        eprintln!("skipped: mkfs.fat and mtools (mmd, mcopy, mdel, mdeltree) are required");
        return;
    };
    let dir = Scratch::new("mtools");
    let p = dir.file("mtools.img", 64 << 20);
    let ps = p.to_str().unwrap();
    run(&mkfs, &["-F", "32", "-s", "1", "-n", "MTOOLS", ps]);
    let keep = pattern(10, 70_000);
    let gone = pattern(11, 45_000);
    let nested = pattern(12, 12_345);
    let src = |name: &str, data: &[u8]| {
        let f = dir.0.join(name);
        std::fs::write(&f, data).unwrap();
        f
    };
    let keep_f = src("keep", &keep);
    let gone_f = src("gone", &gone);
    let nested_f = src("nested", &nested);
    let img = ps.to_string();
    run(&mmd, &["-i", &img, "::/Holiday Photos"]);
    run(&mmd, &["-i", &img, "::/Old Stuff"]);
    run(
        &mcopy,
        &[
            "-i",
            &img,
            keep_f.to_str().unwrap(),
            "::/Holiday Photos/Kept picture.jpg",
        ],
    );
    run(
        &mcopy,
        &[
            "-i",
            &img,
            gone_f.to_str().unwrap(),
            "::/Holiday Photos/Deleted picture.jpg",
        ],
    );
    run(
        &mcopy,
        &[
            "-i",
            &img,
            nested_f.to_str().unwrap(),
            "::/Old Stuff/nested document.pdf",
        ],
    );
    run(
        &mdel,
        &["-i", &img, "::/Holiday Photos/Deleted picture.jpg"],
    );
    run(&mdeltree, &["-i", &img, "::/Old Stuff"]);
    let fs = open(std::fs::read(&p).unwrap());
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(
        read_all(fs.as_ref(), out.get("/Holiday Photos/Kept picture.jpg")),
        keep
    );
    let d = out.deleted("/Holiday Photos/Deleted picture.jpg");
    assert_eq!(d.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), d), gone);
    let n = out.deleted("/Old Stuff/nested document.pdf");
    assert_eq!(read_all(fs.as_ref(), n), nested);
}
