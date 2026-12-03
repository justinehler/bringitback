//! exFAT recovery on synthetic images.

mod common;

use bib_fs::{
    EntryKind, EntrySource, FilesystemDriver, FilesystemKind, ProbeConfidence, RecoveryHealth,
    ScanMode, ScanOptions, ORPHAN_DIR,
};
use bib_io::MemoryBlockDevice;
use common::exfat::{ExFatImage, ExFatParams, Layout, ROOT};
use common::{open, pattern, ratio, read_all, scan, scan_with};
use fs_fat::FatDriver;

struct Scenario {
    img: Vec<u8>,
    live: Vec<(String, Vec<u8>)>,
    intact_deleted: Vec<(String, Vec<u8>)>,
    cafe_times: common::exfat::ExTimes,
}

fn scenario() -> Scenario {
    let mut b = ExFatImage::new(ExFatParams::default());
    let cs = b.cs;
    let mut live = Vec::new();
    let mut intact_deleted = Vec::new();

    let dcim = b.mkdir(ROOT, "DCIM", 1);
    let cam = b.mkdir(dcim.dir(), "100MEDIA", 2);
    for i in 0..4u64 {
        let data = pattern(10 + i, cs * (i as usize + 1) + 33);
        let name = format!("DJI_{:04}.MP4", i + 1);
        b.add_file(cam.dir(), &name, &data);
        live.push((format!("/DCIM/100MEDIA/{name}"), data));
    }
    let cafe = pattern(20, 1000);
    let cn = b.add_file(ROOT, "Café ☕ notes.txt", &cafe);
    live.push(("/Café ☕ notes.txt".into(), cafe));
    let jp = pattern(21, cs * 2);
    b.add_file(
        ROOT,
        "日本語のファイル名はとても長いことがあります.txt",
        &jp,
    );
    live.push((
        "/日本語のファイル名はとても長いことがあります.txt".into(),
        jp,
    ));
    let empty = Vec::new();
    b.add_file(ROOT, "empty", &empty);
    live.push(("/empty".into(), empty));
    // FAT-chained, fragmented.
    let base = b.cluster_count / 2;
    let frag = pattern(22, cs * 3 - 5);
    b.add_file_layout(
        ROOT,
        "fragmented.mov",
        &frag,
        &Layout::Chained(vec![base + 7, base, base + 3]),
    );
    live.push(("/fragmented.mov".into(), frag));

    // To be deleted.
    let clip = pattern(30, cs * 5 + 1);
    let clip_n = b.add_file(cam.dir(), "DJI_0099.MP4", &clip);
    intact_deleted.push(("/DCIM/100MEDIA/DJI_0099.MP4".into(), clip));
    let chained = pattern(31, cs * 3);
    let chained_n = b.add_file_layout(
        ROOT,
        "deleted fragmented.bin",
        &chained,
        &Layout::Chained(vec![base + 20, base + 12, base + 16]),
    );
    intact_deleted.push(("/deleted fragmented.bin".into(), chained));
    let part = pattern(32, cs * 4);
    let part_n = b.add_file(ROOT, "partly reused.dat", &part);
    let old = b.mkdir(ROOT, "Old Trip", 1);
    let day = b.mkdir(old.dir(), "Day 1 – Ürümqi", 1);
    let pic = pattern(33, cs * 2 + 9);
    b.add_file(day.dir(), "sunset.heic", &pic);
    intact_deleted.push(("/Old Trip/Day 1 – Ürümqi/sunset.heic".into(), pic));

    b.delete(&clip_n);
    b.delete(&chained_n);
    b.delete(&part_n);
    b.delete(&old);
    let reuse = pattern(34, cs);
    b.add_file_layout(ROOT, "reuse.bin", &reuse, &Layout::At(part_n.clusters[1]));
    live.push(("/reuse.bin".into(), reuse));
    Scenario {
        img: b.finish(),
        live,
        intact_deleted,
        cafe_times: cn.times,
    }
}

#[test]
fn exfat_scenario() {
    let s = scenario();
    let probe = FatDriver::new()
        .probe(&MemoryBlockDevice::new(s.img.clone()))
        .expect("probe");
    assert_eq!(probe.kind, FilesystemKind::ExFat);
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    assert_eq!(probe.uuid.as_deref(), Some("5D5D-0001"));
    let fs = open(s.img.clone());
    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some("SDCARD"));
    assert_eq!(info.details["allocation_map"], "exfat_bitmap");
    assert_eq!(info.details["boot_checksum_valid"], true);
    assert_eq!(info.details["upcase_checksum_valid"], true);
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(out.warnings.is_empty(), "{:#?}", out.warnings);

    for (path, data) in &s.live {
        let e = out.get(path);
        assert!(!e.deleted, "{path}");
        assert_eq!(e.size, data.len() as u64);
        assert_eq!(&read_all(fs.as_ref(), e), data, "{path}");
        assert_eq!(e.fs_meta["set_checksum_valid"], true);
        assert_eq!(e.fs_meta["name_hash_valid"], true, "{path}");
    }
    assert_eq!(out.get("/fragmented.mov").fs_meta["no_fat_chain"], false);
    assert_eq!(out.get("/DCIM/100MEDIA").kind, EntryKind::Directory);

    // Timestamps are converted to UTC with their offsets and 10 ms increments.
    let t = s.cafe_times;
    let e = out.get("/Café ☕ notes.txt");
    let local = |ts: u32, ms: u8| {
        bib_fs::time::from_dos_datetime((ts >> 16) as u16, ts as u16, ms).unwrap()
    };
    assert_eq!(
        e.created,
        Some(local(t.create, t.create_10ms) - 2 * 3_600_000)
    );
    assert_eq!(
        e.modified,
        Some(local(t.modify, t.modify_10ms) + 5 * 3_600_000)
    );
    assert_eq!(e.accessed, Some(local(t.access, 0)));
    assert_eq!(e.fs_meta["create_utc_offset_min"], 120);
    assert_eq!(e.fs_meta["modify_utc_offset_min"], -300);

    for (path, data) in &s.intact_deleted {
        let e = out.deleted(path);
        assert_eq!(e.source, EntrySource::DeletedFast, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{path}");
        assert_eq!(e.fs_meta["set_checksum_valid"], true);
    }
    assert_eq!(
        out.deleted("/deleted fragmented.bin").fs_meta["allocation"],
        "fat_chain"
    );
    assert_eq!(out.deleted("/Old Trip").kind, EntryKind::Directory);
    let p = out.deleted("/partly reused.dat");
    assert!((ratio(p) - 0.75).abs() < 1e-6, "{:?}", p.health);

    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.include_live = false;
    let del = scan_with(fs.as_ref(), &opts);
    assert!(bib_fs::conformance::check_entries(&del.entries).is_empty());
    assert!(del.find("/empty").is_none());
    assert!(!del.get("/DCIM/100MEDIA").deleted);

    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(deep.find(ORPHAN_DIR).is_none(), "{:#?}", deep.entries);
}

#[test]
fn exfat_backup_boot_region() {
    let s = scenario();
    let mut img = s.img.clone();
    img[..12 * 512].fill(0);
    let probe = FatDriver::new()
        .probe(&MemoryBlockDevice::new(img.clone()))
        .expect("probe from backup");
    assert_eq!(probe.kind, FilesystemKind::ExFat);
    assert_eq!(probe.confidence, ProbeConfidence::High);
    let fs = open(img);
    assert_eq!(fs.info().details["boot_sector_source"], "backup");
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(out
        .warnings
        .iter()
        .any(|w| w.contains("backup boot region")));
    for (path, data) in &s.live {
        assert_eq!(&read_all(fs.as_ref(), out.get(path)), data, "{path}");
    }

    // A main region with a bad checksum loses to a good backup.
    let mut img = s.img.clone();
    img[200] ^= 0xFF;
    let fs = open(img);
    assert_eq!(fs.info().details["boot_sector_source"], "backup");

    // Both damaged: the main region is still used, with lower confidence.
    let mut img = s.img.clone();
    img[200] ^= 0xFF;
    img[12 * 512 + 200] ^= 0xFF;
    let probe = FatDriver::new()
        .probe(&MemoryBlockDevice::new(img.clone()))
        .expect("probe");
    assert_eq!(probe.confidence, ProbeConfidence::Medium);
    let fs = open(img);
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(out.warnings.iter().any(|w| w.contains("checksum")));
}

#[test]
fn exfat_quick_format_orphans() {
    let mut b = ExFatImage::new(ExFatParams::default());
    let cs = b.cs;
    let dcim = b.mkdir(ROOT, "DCIM", 1);
    let cam = b.mkdir(dcim.dir(), "100GOPRO", 1);
    let mut files = Vec::new();
    for i in 0..3u64 {
        let data = pattern(40 + i, cs * 3 + 11);
        let name = format!("GOPR{:04}.MP4", i);
        b.add_file(cam.dir(), &name, &data);
        files.push((name, data));
    }
    let base = b.cluster_count / 2;
    let chained = pattern(50, cs * 2);
    b.add_file_layout(
        dcim.dir(),
        "chained thumbnail.thm",
        &chained,
        &Layout::Chained(vec![base + 5, base + 2]),
    );
    b.quick_format(0x1111_2222);
    let img = b.finish();
    let fs = open(img);
    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(fast.entries.is_empty(), "{:#?}", fast.entries);
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let top = format!("{ORPHAN_DIR}/Folder_{}", dcim.dir());
    assert_eq!(deep.get(&top).source, EntrySource::DeletedOrphan);
    for (name, data) in &files {
        let e = deep.get(&format!("{top}/100GOPRO/{name}"));
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(&read_all(fs.as_ref(), e), data, "{name}");
    }
    // The quick format zeroed the FAT: the chained file falls back to contiguous
    // clusters, which are not its real content.
    let thm = deep.get(&format!("{top}/chained thumbnail.thm"));
    assert_eq!(thm.fs_meta["allocation"], "contiguous");
}
