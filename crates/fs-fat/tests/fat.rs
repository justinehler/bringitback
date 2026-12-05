//! FAT12 / FAT16 / FAT32 recovery on synthetic images.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use bib_fs::ScanEvent;
use bib_fs::{
    EntryKind, EntrySource, FilesystemDriver, FilesystemKind, ProbeConfidence, RecoveryHealth,
    ScanMode, ScanOptions, ORPHAN_DIR,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::fat::{FatImage, FatParams, FatType, Placement, ROOT};
use common::{
    assert_parents_first, device, last_versions, open, pattern, ratio, read_all, scan, scan_with,
};
use fs_fat::FatDriver;

/// What the standard scenario created.
struct Scenario {
    img: Vec<u8>,
    live: Vec<(String, Vec<u8>)>,
    intact_deleted: Vec<(String, Vec<u8>)>,
    img1_times: common::fat::Times,
    kind: FilesystemKind,
    label: &'static str,
    serial: u32,
}

fn free_clusters(b: &FatImage, n: usize) -> Vec<u32> {
    (2..b.cluster_count + 2)
        .filter(|&c| b.is_free(c))
        .take(n)
        .collect()
}

fn scenario(params: FatParams) -> Scenario {
    let label = params.label;
    let serial = params.serial;
    let kind = match params.fat_type {
        FatType::Fat12 => FilesystemKind::Fat12,
        FatType::Fat16 => FilesystemKind::Fat16,
        FatType::Fat32 => FilesystemKind::Fat32,
    };
    let mut b = FatImage::new(params);
    let cs = b.cs;
    let mut live = Vec::new();
    let mut intact_deleted = Vec::new();

    let photos = b.mkdir(ROOT, "Photos");
    let img1 = pattern(1, cs * 3 + 100);
    let n1 = b.add_file(photos.dir(), "IMG_0001.JPG", &img1);
    live.push(("/Photos/IMG_0001.JPG".to_string(), img1));
    let long = pattern(2, 777);
    b.add_file(photos.dir(), "A very long file name with spaces.txt", &long);
    live.push(("/Photos/A very long file name with spaces.txt".into(), long));
    let notes = pattern(3, 10);
    b.add_file(ROOT, "notes.txt", &notes);
    live.push(("/notes.txt".into(), notes));
    let uni = pattern(4, cs + 1);
    b.add_file(ROOT, "Résumé – 2024 ✓.doc", &uni);
    live.push(("/Résumé – 2024 ✓.doc".into(), uni));
    let y2024 = b.mkdir(photos.dir(), "2024");
    let summer = b.mkdir(y2024.dir(), "Summer Trip");
    let beach = pattern(5, 2 * cs);
    b.add_file(summer.dir(), "beach.png", &beach);
    live.push(("/Photos/2024/Summer Trip/beach.png".into(), beach));
    let empty = Vec::new();
    b.add_file(summer.dir(), "EMPTY.TXT", &empty);
    live.push(("/Photos/2024/Summer Trip/EMPTY.TXT".into(), empty));
    // Fragmented, out of order.
    let f = free_clusters(&b, 10);
    let frag = pattern(6, 3 * cs - 7);
    b.add_file_at(
        ROOT,
        "fragmented.bin",
        &frag,
        &Placement::At(vec![f[9], f[2], f[6]]),
    );
    live.push(("/fragmented.bin".into(), frag));
    // Fill the gaps so later first-fit allocations are contiguous.
    let gaps: Vec<u32> = [0, 1, 3, 4, 5, 7, 8].iter().map(|&i| f[i]).collect();
    let filler = pattern(15, gaps.len() * cs);
    b.add_file_at(ROOT, "filler.bin", &filler, &Placement::At(gaps));
    live.push(("/filler.bin".into(), filler));

    // To be deleted.
    let video = pattern(7, 4 * cs + 3);
    let vn = b.add_file(photos.dir(), "Deleted holiday video.mp4", &video);
    intact_deleted.push(("/Photos/Deleted holiday video.mp4".into(), video));
    let part = pattern(8, 4 * cs);
    let pn = b.add_file(ROOT, "Partial file.dat", &part);
    let gone = pattern(9, 2 * cs);
    let gn = b.add_file(ROOT, "GONE.BIN", &gone);
    let old = b.mkdir(ROOT, "Old Projects");
    let rep = b.mkdir(old.dir(), "Report 2023");
    let draft = pattern(10, cs * 2 + 5);
    b.add_file(rep.dir(), "final draft.docx", &draft);
    intact_deleted.push(("/Old Projects/Report 2023/final draft.docx".into(), draft));
    let readme = pattern(11, 50);
    b.add_file(old.dir(), "ReadMe.txt", &readme);
    intact_deleted.push(("/Old Projects/ReadMe.txt".into(), readme));
    let f = free_clusters(&b, 8);
    let lost = pattern(12, 3 * cs);
    let ln = b.add_file_at(
        ROOT,
        "lost chain.dat",
        &lost,
        &Placement::At(vec![f[7], f[1], f[4]]),
    );
    intact_deleted.push(("/lost chain.dat".into(), lost));

    b.delete(&vn);
    b.delete(&pn);
    b.delete(&gn);
    b.delete(&old);
    b.delete_with(&ln, false);
    // Reuse: half of "Partial file.dat", all of "GONE.BIN".
    let newer = pattern(13, 2 * cs);
    b.add_file_at(
        ROOT,
        "new.dat",
        &newer,
        &Placement::At(pn.clusters[..2].to_vec()),
    );
    live.push(("/new.dat".into(), newer));
    let newest = pattern(14, 2 * cs);
    b.add_file_at(
        ROOT,
        "NEWER.DAT",
        &newest,
        &Placement::At(gn.clusters.clone()),
    );
    live.push(("/NEWER.DAT".into(), newest));

    Scenario {
        img1_times: n1.times,
        img: b.finish(),
        live,
        intact_deleted,
        kind,
        label,
        serial,
    }
}

fn check_scenario(params: FatParams) {
    let s = scenario(params);
    let driver = FatDriver::new();
    let probe = driver
        .probe(&MemoryBlockDevice::new(s.img.clone()))
        .expect("probe");
    assert_eq!(probe.kind, s.kind);
    assert_eq!(probe.confidence, ProbeConfidence::High);
    assert_eq!(probe.label.as_deref(), Some(s.label));
    assert_eq!(
        probe.uuid,
        Some(format!("{:04X}-{:04X}", s.serial >> 16, s.serial & 0xFFFF))
    );

    let fs = open(s.img.clone());
    assert_eq!(fs.info().kind, s.kind);
    assert_eq!(fs.info().label.as_deref(), Some(s.label));
    assert!(fs.history_points().unwrap().is_empty());
    assert!(fs.allocation_bitmap().unwrap().is_some());
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(out.warnings.is_empty(), "{:#?}", out.warnings);

    for (path, data) in &s.live {
        let e = out.get(path);
        assert!(!e.deleted && e.source == EntrySource::Live, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact);
        assert_eq!(e.size, data.len() as u64, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{path}");
    }
    for dir in ["/Photos", "/Photos/2024", "/Photos/2024/Summer Trip"] {
        assert_eq!(out.get(dir).kind, EntryKind::Directory);
    }
    // Timestamps: creation with 10 ms units, modification, access date.
    let t = s.img1_times;
    let e = out.get("/Photos/IMG_0001.JPG");
    assert_eq!(
        e.created,
        bib_fs::time::from_dos_datetime(t.create_date, t.create_time, t.create_10ms)
    );
    assert_eq!(e.created.unwrap() % 1000, 230);
    assert_eq!(
        e.modified,
        bib_fs::time::from_dos_datetime(t.modify_date, t.modify_time, 0)
    );
    assert_eq!(
        e.accessed,
        bib_fs::time::from_dos_datetime(t.access_date, 0, 0)
    );
    assert_eq!(e.fs_meta["short_name"], "IMG_0001.JPG");
    let n = out.get("/notes.txt");
    assert_eq!(n.fs_meta["nt_flags"], 0x18);
    assert!(n.fs_meta["long_name"].is_null());

    for (path, data) in &s.intact_deleted {
        let e = out.deleted(path);
        assert_eq!(e.source, EntrySource::DeletedFast, "{path}");
        assert_eq!(e.health, RecoveryHealth::Intact, "{path}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{path}");
    }
    assert_eq!(
        out.deleted("/lost chain.dat").fs_meta["allocation"],
        "fat_chain"
    );
    let dir = out.deleted("/Old Projects");
    assert_eq!(dir.kind, EntryKind::Directory);
    assert_eq!(dir.health, RecoveryHealth::Intact);
    assert!(out.deleted("/Old Projects/Report 2023").deleted);

    let partial = out.deleted("/Partial file.dat");
    assert!((ratio(partial) - 0.5).abs() < 1e-6, "{:?}", partial.health);
    // Short-name-only deleted entry: the first character is gone.
    let gone = out.deleted("/_ONE.BIN");
    assert_eq!(gone.health, RecoveryHealth::Overwritten);
    assert_eq!(gone.fs_meta["first_char_lost"], true);

    // Deleted-only scans keep the live ancestors needed to place deleted entries.
    let mut opts = ScanOptions::new(ScanMode::FastOnly);
    opts.include_live = false;
    let del = scan_with(fs.as_ref(), &opts);
    assert!(bib_fs::conformance::check_entries(&del.entries).is_empty());
    assert!(del.find("/notes.txt").is_none());
    assert!(!del.get("/Photos").deleted);
    assert!(del.get("/Photos/Deleted holiday video.mp4").deleted);
    assert!(del.entries.iter().filter(|e| !e.deleted).count() == 1);

    // Deep scan of an intact volume adds no orphans.
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(deep.find(ORPHAN_DIR).is_none(), "{:#?}", deep.entries);
    assert_eq!(deep.entries.len(), out.entries.len());

    // Cancellation.
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    let r = fs.scan(&opts, &mut |_| {});
    assert!(matches!(r, Err(bib_fs::BibFsError::Cancelled)));
    // History ids do not exist.
    let opts = ScanOptions {
        history_id: Some("x".into()),
        ..ScanOptions::default()
    };
    assert!(fs.scan(&opts, &mut |_| {}).is_err());
}

#[test]
fn fat12_scenario() {
    check_scenario(FatParams::fat12());
}

#[test]
fn fat16_scenario() {
    check_scenario(FatParams::fat16());
}

#[test]
fn fat32_scenario() {
    check_scenario(FatParams::fat32());
}

#[test]
fn fat32_backup_boot_sector() {
    let mut s = scenario(FatParams::fat32());
    s.img[..512].fill(0);
    let probe = FatDriver::new()
        .probe(&MemoryBlockDevice::new(s.img.clone()))
        .expect("probe from backup");
    assert_eq!(probe.kind, FilesystemKind::Fat32);
    assert_eq!(probe.confidence, ProbeConfidence::Medium);
    let fs = open(s.img.clone());
    assert_eq!(fs.info().details["boot_sector_source"], "backup");
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(out
        .warnings
        .iter()
        .any(|w| w.contains("backup boot sector")));
    for (path, data) in &s.live {
        assert_eq!(&read_all(fs.as_ref(), out.get(path)), data, "{path}");
    }
}

#[test]
fn damaged_first_fat_falls_back_to_second() {
    for params in [FatParams::fat12(), FatParams::fat16(), FatParams::fat32()] {
        let b = FatImage::new(params.clone());
        let (fat_offset, fat_size) = (b.fat_offset, b.fat_size);
        let mut s = scenario(params);
        let junk = pattern(99, fat_size);
        s.img[fat_offset..fat_offset + fat_size].copy_from_slice(&junk);
        let fs = open(s.img.clone());
        assert_eq!(fs.info().details["fat_copy_in_use"], 2);
        let out = scan(fs.as_ref(), ScanMode::FastOnly);
        assert!(out.warnings.iter().any(|w| w.contains("FAT copy 2")));
        for (path, data) in &s.live {
            assert_eq!(&read_all(fs.as_ref(), out.get(path)), data, "{path}");
        }
    }
}

/// Builds a camera-like tree, quick-formats the volume and recovers it from free space.
fn quick_format_case(params: FatParams) {
    let mut b = FatImage::new(params);
    let cs = b.cs;
    let dcim = b.mkdir(ROOT, "DCIM");
    let cam = b.mkdir(dcim.dir(), "100CANON");
    let mut files = Vec::new();
    for i in 0..5u64 {
        let name = format!("IMG_{:04}.JPG", 100 + i);
        let data = pattern(100 + i, cs * (1 + i as usize) + 17);
        b.add_file(cam.dir(), &name, &data);
        files.push((name, data));
    }
    let docs = b.mkdir(ROOT, "My Documents");
    let letter = pattern(200, 3 * cs);
    b.add_file(docs.dir(), "Letter to the bank.odt", &letter);
    b.quick_format(0x0000_0042);
    let img = b.finish();

    let fs = open(img);
    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    assert!(fast.entries.is_empty(), "{:#?}", fast.entries);
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let orphans = deep.get(ORPHAN_DIR);
    assert_eq!(orphans.source, EntrySource::DeletedOrphan);
    let dcim_path = format!("{ORPHAN_DIR}/Folder_{}", dcim.dir());
    assert_eq!(deep.get(&dcim_path).kind, EntryKind::Directory);
    for (name, data) in &files {
        let e = deep.get(&format!("{dcim_path}/100CANON/{name}"));
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(e.health, RecoveryHealth::Intact, "{name}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{name}");
    }
    let e = deep.get(&format!(
        "{ORPHAN_DIR}/Folder_{}/Letter to the bank.odt",
        docs.dir()
    ));
    assert_eq!(&read_all(fs.as_ref(), e), &letter);
    // The full mode includes the same metadata sweep.
    let full = scan(fs.as_ref(), ScanMode::FullWithCarve);
    assert_eq!(full.entries.len(), deep.entries.len());
}

#[test]
fn quick_format_fat12() {
    quick_format_case(FatParams::fat12());
}

#[test]
fn quick_format_fat16() {
    quick_format_case(FatParams::fat16());
}

#[test]
fn quick_format_fat32() {
    quick_format_case(FatParams::fat32());
}

/// An earlier FAT32 volume that started 1 MiB into today's volume.
fn shifted_old_volume(keep_old_boot: bool) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let mut old = FatImage::new(FatParams {
        total_sectors: 34 * 2048,
        label: "OLDVOL",
        ..FatParams::fat32()
    });
    let cs = old.cs;
    let mut expect = Vec::new();
    let music = old.mkdir(ROOT, "Music");
    let album = old.mkdir(music.dir(), "Best Of");
    for i in 0..3u64 {
        let data = pattern(300 + i, cs * 4 + 9);
        let name = format!("Track {i}.flac");
        old.add_file(album.dir(), &name, &data);
        expect.push((format!("/Music/Best Of/{name}"), data));
    }
    let top = pattern(400, cs * 2);
    old.add_file(ROOT, "top level.txt", &top);
    let mut old_img = old.finish();
    if !keep_old_boot {
        old_img[..512].fill(0);
        old_img[6 * 512..7 * 512].fill(0);
    }
    let mut new = FatImage::new(FatParams {
        total_sectors: 40 * 2048,
        label: "NEWVOL",
        serial: 0x7777_0000,
        ..FatParams::fat32()
    });
    let mut img = new.finish();
    assert!(new.data_offset + new.cs < 1 << 20);
    img[1 << 20..(1 << 20) + old_img.len()].copy_from_slice(&old_img);
    expect.push(("/top level.txt".to_string(), top));
    (img, expect)
}

#[test]
fn lost_boot_sector_maps_old_clusters() {
    let (img, expect) = shifted_old_volume(true);
    let fs = open(img);
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(
        deep.warnings
            .iter()
            .any(|w| w.contains("lost FAT32 boot sector at byte 1048576")),
        "{:#?}",
        deep.warnings
    );
    for (suffix, data) in &expect {
        let e = deep
            .entries
            .iter()
            .find(|e| e.path.starts_with(ORPHAN_DIR) && e.path.ends_with(suffix.as_str()))
            .unwrap_or_else(|| panic!("{suffix} not recovered: {:#?}", deep.entries));
        assert_eq!(
            e.fs_meta["geometry"], "lost_boot_sector@1048576",
            "{suffix}"
        );
        assert_eq!(&read_all(fs.as_ref(), e), data, "{suffix}");
    }
}

#[test]
fn inferred_geometry_without_boot_sector() {
    let (img, expect) = shifted_old_volume(false);
    let fs = open(img);
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(
        deep.warnings.iter().any(|w| w.contains("inferred")),
        "{:#?}",
        deep.warnings
    );
    for (suffix, data) in &expect {
        let e = deep
            .entries
            .iter()
            .find(|e| e.path.starts_with(ORPHAN_DIR) && e.path.ends_with(suffix.as_str()))
            .unwrap_or_else(|| panic!("{suffix} not recovered: {:#?}", deep.entries));
        assert_eq!(e.fs_meta["geometry"], "inferred", "{suffix}");
        assert_eq!(&read_all(fs.as_ref(), e), data, "{suffix}");
    }
}

#[test]
fn fat32_cleared_high_cluster_word() {
    let mut b = FatImage::new(FatParams::fat32());
    let cs = b.cs;
    assert!(b.cluster_count > 70_010);
    let big = b.mkdir_at(ROOT, "High Dir", &Placement::At(vec![70_000]));
    let data = pattern(500, cs * 3);
    b.add_file_at(
        big.dir(),
        "deep file.raw",
        &data,
        &Placement::At(vec![70_001, 70_002, 70_003]),
    );
    b.delete(&big);
    b.clear_high_word(&big);
    let img = b.finish();
    let fs = open(img);
    let out = scan(fs.as_ref(), ScanMode::FastOnly);
    let d = out.deleted("/High Dir");
    assert_eq!(d.fs_meta["first_cluster"], 70_000);
    assert_eq!(d.fs_meta["cluster_high_recovered"], true);
    let f = out.deleted("/High Dir/deep file.raw");
    assert_eq!(f.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), f), data);
}

#[test]
fn orphaned_directory_of_lost_parent() {
    // A deleted directory whose own entry was overwritten: its cluster is found by the
    // sweep and placed under /$Orphans.
    let mut b = FatImage::new(FatParams::fat16());
    let cs = b.cs;
    let parent = b.mkdir(ROOT, "Parent");
    let child = b.mkdir(parent.dir(), "Child Folder");
    let data = pattern(600, cs * 2 + 3);
    b.add_file(child.dir(), "Kept File.bin", &data);
    b.delete(&parent);
    // Wipe the parent's directory cluster (and with it the child's entry).
    let po = b.cluster_offset(parent.dir());
    b.img[po..po + cs].fill(0xAB);
    let img = b.finish();
    let fs = open(img);
    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(fast.deleted("/Parent").health, RecoveryHealth::Overwritten);
    assert!(fast.find("/Parent/Child Folder").is_none());
    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let e = deep.get(&format!(
        "{ORPHAN_DIR}/Folder_{}/Kept File.bin",
        child.dir()
    ));
    assert_eq!(e.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), e), data);
    let folder = deep.get(&format!("{ORPHAN_DIR}/Folder_{}", child.dir()));
    assert_eq!(folder.fs_meta["parent_cluster"], parent.dir());
}

#[test]
fn garbage_is_not_fat() {
    let results = bib_fs::conformance::probe_garbage(&FatDriver::new());
    assert!(results.iter().all(|&r| !r), "{results:?}");
    assert_eq!(FatDriver::new().supported_kinds().len(), 4);
}

#[test]
fn deleted_directory_reused_by_new_directory() {
    let mut b = FatImage::new(FatParams::fat16());
    let old = b.mkdir(ROOT, "Old Folder");
    b.add_file(old.dir(), "inside.txt", &pattern(700, 100));
    b.delete(&old);
    let new = b.mkdir_at(ROOT, "New Folder", &Placement::At(old.clusters.clone()));
    b.add_file(new.dir(), "fresh.txt", &pattern(701, 10));
    let fs = open(b.finish());
    let out = scan(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(out.warnings.is_empty(), "{:#?}", out.warnings);
    assert_eq!(
        out.deleted("/Old Folder").health,
        RecoveryHealth::Overwritten
    );
    assert!(!out.get("/New Folder/fresh.txt").deleted);
    assert!(out.find("/Old Folder/fresh.txt").is_none());
}

/// Feeds the device to a fused-sweep observer in fixed chunks, flagging while it runs.
struct ChunkSweep {
    dev: Arc<dyn BlockDevice>,
    chunk: usize,
    running: Arc<std::sync::atomic::AtomicBool>,
}

impl bib_fs::BlockSweep for ChunkSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, bib_fs::BibFsError> {
        self.running.store(true, Ordering::SeqCst);
        let len = self.dev.len();
        let mut buf = vec![0u8; self.chunk];
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        self.running.store(false, Ordering::SeqCst);
        Ok(bib_fs::SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn quick_format_streams_orphans_mid_sweep() {
    let mut b = FatImage::new(FatParams::fat32());
    let cs = b.cs;
    let mut want = Vec::new();
    for d in 0..12u64 {
        let dir = b.mkdir(ROOT, &format!("Album {d}"));
        for f in 0..2u64 {
            let data = pattern(500 + d * 10 + f, cs * 2 + 5);
            want.push((format!("photo{f}.jpg"), data.clone()));
            b.add_file(dir.dir(), &format!("photo{f}.jpg"), &data);
        }
    }
    b.quick_format(0x0000_0077);
    let img = b.finish();
    let dev = device(img);
    let fs = FatDriver.open(Arc::clone(&dev)).unwrap();
    let running = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut sweep = ChunkSweep {
        dev,
        chunk: 64 * 1024,
        running: Arc::clone(&running),
    };
    let mut mid = 0usize;
    let mut log = Vec::new();
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                if running.load(Ordering::SeqCst) {
                    mid += 1;
                }
                log.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    assert!(mid >= 1, "no orphaned folders streamed during the sweep");
    let es = last_versions(log);
    let problems = bib_fs::conformance::check_entries(&es);
    assert!(problems.is_empty(), "{problems:#?}");
    assert_parents_first(&es);
    // Albums whose entries survive in the old root's continuation cluster are adopted
    // under it with their real names; the others stay `Folder_<cluster>`.
    for (name, data) in &want {
        let hit = es.iter().any(|e| {
            &e.name == name
                && e.path.starts_with(ORPHAN_DIR)
                && e.source == EntrySource::DeletedOrphan
                && &read_all(fs.as_ref(), e) == data
        });
        assert!(hit, "{name} not recovered");
    }
    assert!(es.iter().any(|e| e.path.ends_with("/Album 9/photo1.jpg")));
    assert!(es
        .iter()
        .any(|e| e.path.starts_with(&format!("{ORPHAN_DIR}/Folder_"))));
}
