//! End-to-end tests of the NTFS driver against synthetic volumes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use bib_fs::{
    conformance, BibFsError, EntryKind, EntrySource, FilesystemDriver, FsEntry, HistoryKind,
    HistoryPoint, MountedFs, ProbeConfidence, RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use common::layout::*;
use common::*;
use fs_ntfs::NtfsDriver;

struct ScanOutput {
    entries: Vec<FsEntry>,
    warnings: Vec<String>,
    history: Vec<HistoryPoint>,
    phases: Vec<String>,
}

fn dev(img: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn open(img: Vec<u8>) -> Box<dyn MountedFs> {
    NtfsDriver.open(dev(img)).expect("open")
}

fn scan(fs: &dyn MountedFs, opts: &ScanOptions) -> Result<ScanOutput, BibFsError> {
    let mut out = ScanOutput {
        entries: Vec::new(),
        warnings: Vec::new(),
        history: Vec::new(),
        phases: Vec::new(),
    };
    fs.scan(opts, &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => {
            assert!(!b.is_empty() && b.len() <= bib_fs::DEFAULT_BATCH_SIZE);
            out.entries.extend(b);
        }
        ScanEvent::Warning(w) => out.warnings.push(w),
        ScanEvent::HistoryPoints(h) => out.history.extend(h),
        ScanEvent::PhaseChanged { phase } => out.phases.push(phase),
        ScanEvent::Progress { .. } => {}
    })?;
    let problems = conformance::check_entries(&out.entries);
    assert!(problems.is_empty(), "{problems:#?}");
    // Parents are emitted before their children.
    let mut seen = std::collections::HashSet::new();
    for e in &out.entries {
        if let Some(p) = e.parent_id {
            assert!(seen.contains(&p), "{} emitted before its parent", e.path);
        }
        seen.insert(e.id);
    }
    Ok(out)
}

fn scan_mode(fs: &dyn MountedFs, mode: ScanMode) -> ScanOutput {
    scan(fs, &ScanOptions::new(mode)).expect("scan")
}

fn find<'a>(entries: &'a [FsEntry], path: &str) -> &'a FsEntry {
    entries.iter().find(|e| e.path == path).unwrap_or_else(|| {
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        panic!("{path} not found in {paths:#?}")
    })
}

fn has(entries: &[FsEntry], path: &str) -> bool {
    entries.iter().any(|e| e.path == path)
}

/// Reads an entry in odd-sized pieces to exercise offsets.
fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1000];
    loop {
        let n = fs
            .read_entry_at(e, out.len() as u64, &mut buf)
            .expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        assert!(out.len() as u64 <= e.size);
    }
    assert_eq!(out.len() as u64, e.size, "{}", e.path);
    out
}

fn t0_ms() -> i64 {
    bib_fs::time::from_windows_filetime(T0).unwrap()
}

#[test]
fn probe_and_info() {
    let img = standard_volume();
    let d = MemoryBlockDevice::new(img.clone());
    let p = NtfsDriver.probe(&d).expect("probe");
    assert_eq!(p.kind, bib_fs::FilesystemKind::Ntfs);
    assert_eq!(p.confidence, ProbeConfidence::High);
    assert_eq!(p.block_size, 4096);
    assert_eq!(p.uuid.as_deref(), Some("9ABC-DEF0"));
    let fs = open(img);
    let info = fs.info();
    assert_eq!(info.label.as_deref(), Some("BIBTEST"));
    assert_eq!(info.details["ntfs_version"], "3.1");
    assert_eq!(info.details["mft_source"], "mft");
    assert_eq!(info.details["mft_records"], 64);
    assert_eq!(info.details["usn_journal"], true);
    assert_eq!(info.total_bytes, (TOTAL_CLUSTERS * 8 - 1) * 512);
}

#[test]
fn garbage_is_not_ntfs() {
    let results = conformance::probe_garbage(&NtfsDriver);
    assert!(results.iter().all(|&r| !r));
    assert!(NtfsDriver.open(dev(vec![0u8; 1 << 20])).is_err());
}

#[test]
fn live_tree_and_content() {
    let fs = open(standard_volume());
    let out = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    let e = &out.entries;
    let root = find(e, "/");
    assert_eq!(
        (root.id, root.kind, root.parent_id),
        (5, EntryKind::Directory, None)
    );
    assert_eq!(out.phases.first().map(String::as_str), Some("mft"));

    // System metadata stays hidden.
    for hidden in [
        "/$MFT",
        "/$Bitmap",
        "/$Extend",
        "/$Volume",
        "/$Extend/$UsnJrnl",
    ] {
        assert!(!has(e, hidden), "{hidden} should be hidden");
    }

    let docs = find(e, "/Documents");
    assert_eq!(
        (docs.kind, docs.deleted, docs.source),
        (EntryKind::Directory, false, EntrySource::Live)
    );

    let notes = find(e, "/Documents/notes.txt");
    assert_eq!(notes.parent_id, Some(docs.id));
    assert_eq!(notes.size, NOTES_TEXT.len() as u64);
    assert!(notes.extents.is_empty());
    assert_eq!(notes.fs_meta["resident"], true);
    assert_eq!(read_all(fs.as_ref(), notes), NOTES_TEXT);
    assert_eq!(notes.created, Some(t0_ms()));
    assert_eq!(notes.modified, Some(t0_ms() + 10_000));
    assert_eq!(notes.accessed, Some(t0_ms() + 20_000));

    let big = find(e, "/Documents/big.bin");
    assert_eq!(big.size, BIG_SIZE as u64);
    assert_eq!(big.extents.len(), 3);
    assert_eq!(big.extents[2].phys_offset, Some(305 * 4096));
    assert_eq!(read_all(fs.as_ref(), big), big_content());

    let sparse = find(e, "/sparse.dat");
    assert!(sparse.extents.iter().any(|x| x.phys_offset.is_none()));
    assert_eq!(sparse.fs_meta["sparse"], true);
    assert_eq!(read_all(fs.as_ref(), sparse), sparse_content());

    let report = find(e, "/Documents/report.docx");
    assert_eq!(read_all(fs.as_ref(), report), pattern(6, REPORT_SIZE));
    let ads = find(e, "/Documents/report.docx:Zone.Identifier");
    assert_eq!(ads.parent_id, Some(docs.id));
    assert_eq!(ads.fs_meta["stream"], "Zone.Identifier");
    assert_eq!(read_all(fs.as_ref(), ads), ZONE_ID);

    let listed = find(e, "/Documents/listed.bin");
    assert_eq!(
        listed.fs_meta["extension_records"],
        serde_json::json!([LISTED_EXT])
    );
    assert_eq!(read_all(fs.as_ref(), listed), pattern(7, LISTED_SIZE));

    let packed = find(e, "/packed.txt");
    assert_eq!(packed.fs_meta["compressed"], true);
    assert!(packed.extents.is_empty());
    assert_eq!(read_all(fs.as_ref(), packed), compressed_content());

    let link = find(e, "/public-link");
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(read_all(fs.as_ref(), link), b"C:\\Users\\Public");

    // Win32 names beat DOS 8.3 names.
    assert!(has(e, "/Documents/Long File Name.txt"));
    assert!(!e.iter().any(|x| x.name == "LONGFI~1.TXT"));

    // Live entries are intact; directories cannot be read.
    assert!(e
        .iter()
        .filter(|x| !x.deleted)
        .all(|x| x.health == RecoveryHealth::Intact));
    assert!(fs.read_entry_at(docs, 0, &mut [0u8; 4]).is_err());
}

#[test]
fn deleted_files_and_health() {
    let fs = open(standard_volume());
    let out = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    let e = &out.entries;

    let old = find(e, "/Old");
    assert_eq!(
        (old.kind, old.deleted, old.source),
        (EntryKind::Directory, true, EntrySource::DeletedFast)
    );

    let intact = find(e, "/Old/deleted-intact.txt");
    assert_eq!(intact.parent_id, Some(old.id));
    assert!(intact.deleted);
    assert_eq!(intact.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), intact), pattern(4, INTACT_SIZE));

    let partial = find(e, "/Old/deleted-partial.bin");
    assert_eq!(
        partial.health,
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );

    let tiny = find(e, "/Old/Nested/tiny.txt");
    assert_eq!(tiny.health, RecoveryHealth::Intact);
    assert_eq!(tiny.parent_id, Some(find(e, "/Old/Nested").id));
    assert_eq!(read_all(fs.as_ref(), tiny), TINY_TEXT);
    assert_eq!(tiny.created, Some(t0_ms()));

    let over = find(e, "/overwritten.bin");
    assert_eq!(over.health, RecoveryHealth::Overwritten);

    // Its parent's record now belongs to another directory: orphaned.
    let lost = find(e, "/$Orphans/lost.txt");
    assert_eq!(lost.parent_id, None);
    assert!(lost.deleted);
    assert_eq!(read_all(fs.as_ref(), lost), b"parent is gone");
    assert!(has(e, "/Reused"));

    // The allocation bitmap agrees.
    let bm = fs.allocation_bitmap().unwrap().expect("bitmap");
    assert_eq!(bm.block_size(), 4096);
    assert_eq!(
        bm.is_range_allocated(INTACT_LCN * 4096, 8192),
        RecoveryHealth::Intact
    );
    assert_eq!(
        bm.is_range_allocated(OVERWRITTEN_LCN * 4096, 8192),
        RecoveryHealth::Overwritten
    );
}

#[test]
fn deleted_only_scan_keeps_ancestors() {
    let fs = open(standard_volume());
    let opts = ScanOptions {
        include_live: false,
        ..ScanOptions::new(ScanMode::FastOnly)
    };
    let out = scan(fs.as_ref(), &opts).unwrap();
    let e = &out.entries;
    assert!(has(e, "/Old/Nested/tiny.txt"));
    assert!(e
        .iter()
        .filter(|x| !x.deleted)
        .all(|x| x.kind == EntryKind::Directory));
    assert!(!has(e, "/Documents/notes.txt"));
    assert!(!has(e, "/Documents"));
}

#[test]
fn usn_journal_history() {
    let fs = open(standard_volume());
    let points = fs.history_points().unwrap();
    assert_eq!(points.len(), 1);
    let p = &points[0];
    assert_eq!(p.kind, HistoryKind::Journal);
    assert_eq!(p.entry_count, Some(3));

    let out = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(out.history, points);
    let intact = find(&out.entries, "/Old/deleted-intact.txt");
    let reasons = intact.fs_meta["usn"]["reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|r| r == "file_delete"));
    assert!(intact.fs_meta["usn"]["deleted_ms"].is_i64());
    let partial = find(&out.entries, "/Old/deleted-partial.bin");
    assert_eq!(
        partial.fs_meta["usn"]["previous_names"],
        serde_json::json!(["draft.bin"])
    );

    // Scanning the journal point lists the files it mentions, placed in the tree.
    let opts = ScanOptions {
        history_id: Some(p.id.clone()),
        ..ScanOptions::default()
    };
    let j = scan(fs.as_ref(), &opts).unwrap();
    let files: Vec<&str> = j
        .entries
        .iter()
        .filter(|x| x.kind == EntryKind::File)
        .map(|x| x.path.as_str())
        .collect();
    assert_eq!(
        files,
        vec![
            "/Documents/notes.txt",
            "/Old/deleted-intact.txt",
            "/Old/deleted-partial.bin"
        ]
    );
    let bad = ScanOptions {
        history_id: Some("nope".into()),
        ..ScanOptions::default()
    };
    assert!(matches!(
        scan(fs.as_ref(), &bad),
        Err(BibFsError::NotFound(_))
    ));
}

#[test]
fn backup_boot_sector_recovers_zeroed_sector_zero() {
    let mut img = standard_volume();
    let reference = {
        let fs = open(img.clone());
        scan_mode(fs.as_ref(), ScanMode::FastOnly).entries
    };
    img[..512].fill(0);
    let p = NtfsDriver
        .probe(&MemoryBlockDevice::new(img.clone()))
        .expect("probe");
    assert_eq!(p.details["boot_sector"], "backup");
    assert_eq!(p.confidence, ProbeConfidence::Medium);
    let fs = open(img);
    assert_eq!(fs.info().details["boot_sector"], "backup");
    let out = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(out.entries, reference);
    let big = find(&out.entries, "/Documents/big.bin");
    assert_eq!(read_all(fs.as_ref(), big), big_content());
}

#[test]
fn mirror_replaces_damaged_record_zero() {
    let mut img = standard_volume();
    let rec0 = MFT_A_LCN as usize * CS;
    img[rec0..rec0 + RS].fill(0xEE);
    let fs = open(img);
    assert_eq!(fs.info().details["mft_source"], "mftmirr");
    let out = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    assert!(has(&out.entries, "/Documents/big.bin"));
    assert!(has(&out.entries, "/Old/Nested/tiny.txt"));
}

#[test]
fn deep_sweep_rebuilds_tree_when_record_zero_and_mirror_are_gone() {
    let mut img = standard_volume();
    let rec0 = MFT_A_LCN as usize * CS;
    img[rec0..rec0 + RS].fill(0);
    let mirr = 2 * CS;
    img[mirr..mirr + RS].fill(0);
    let fs = open(img);
    assert_eq!(fs.info().details["mft_source"], "linear");

    // Only the first fragment is reachable without record 0.
    let fast = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    assert!(!has(&fast.entries, "/Documents"));

    let deep = scan_mode(fs.as_ref(), ScanMode::DeepMetadata);
    assert!(deep.phases.iter().any(|p| p == "orphan sweep"));
    let e = &deep.entries;
    let notes = find(e, "/Documents/notes.txt");
    assert_eq!(notes.source, EntrySource::DeletedOrphan);
    assert_eq!(notes.fs_meta["recovered_from"], "mft_sweep");
    assert_eq!(read_all(fs.as_ref(), notes), NOTES_TEXT);
    let big = find(e, "/Documents/big.bin");
    assert_eq!(read_all(fs.as_ref(), big), big_content());
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/Documents/listed.bin")),
        pattern(7, LISTED_SIZE)
    );
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/Old/Nested/tiny.txt")),
        TINY_TEXT
    );
    assert_eq!(
        find(e, "/Old/deleted-partial.bin").health,
        RecoveryHealth::Partial { intact_ratio: 0.5 }
    );
    // Records that were in use when the MFT broke: allocated clusters are not proof of
    // reuse.
    assert_eq!(big.health, RecoveryHealth::Unknown);
    assert!(has(e, "/$Orphans/lost.txt"));
    assert!(!e.iter().any(|x| x.path.contains("$UsnJrnl")));
}

#[test]
fn quick_format_recovered_by_orphan_sweep() {
    let fs = open(quick_formatted_volume());
    assert_eq!(fs.info().details["mft_records"], 16);
    let fast = scan_mode(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(fast.entries.len(), 1, "only the new root is live");
    assert!(fast.history.is_empty());

    let deep = scan_mode(fs.as_ref(), ScanMode::FullWithCarve);
    let e = &deep.entries;
    let docs = find(e, "/Documents");
    assert!(docs.deleted);
    assert_eq!(docs.parent_id, Some(5));
    let big = find(e, "/Documents/big.bin");
    assert_eq!(big.parent_id, Some(docs.id));
    assert_eq!(big.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), big), big_content());
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/Documents/notes.txt")),
        NOTES_TEXT
    );
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/packed.txt")),
        compressed_content()
    );
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/sparse.dat")),
        sparse_content()
    );
    assert_eq!(
        read_all(
            fs.as_ref(),
            find(e, "/Documents/report.docx:Zone.Identifier")
        ),
        ZONE_ID
    );
    // Everything is free in the new bitmap.
    assert_eq!(
        find(e, "/Old/deleted-partial.bin").health,
        RecoveryHealth::Intact
    );
    assert_eq!(
        read_all(fs.as_ref(), find(e, "/Old/Nested/tiny.txt")),
        TINY_TEXT
    );
    assert!(e.iter().filter(|x| x.id != 5).all(|x| x.deleted));
}

#[test]
fn cancellation() {
    let fs = open(standard_volume());
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    opts.stop_flag.store(true, Ordering::Relaxed);
    assert!(matches!(
        scan(fs.as_ref(), &opts),
        Err(BibFsError::Cancelled)
    ));

    // Cancelled from inside the sweep.
    let opts = ScanOptions::new(ScanMode::DeepMetadata);
    let flag = Arc::clone(&opts.stop_flag);
    let r = fs.scan(&opts, &mut |ev| {
        if let ScanEvent::PhaseChanged { phase } = ev {
            if phase == "orphan sweep" {
                flag.store(true, Ordering::Relaxed);
            }
        }
    });
    assert!(matches!(r, Err(BibFsError::Cancelled)));
}

/// xorshift64* for deterministic fuzzing.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn exercise(img: Vec<u8>) {
    let d = dev(img);
    let _ = NtfsDriver.probe(d.as_ref());
    let Ok(fs) = NtfsDriver.open(d) else {
        return;
    };
    let _ = fs.history_points();
    let _ = fs.allocation_bitmap();
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let mut entries = Vec::new();
        let r = fs.scan(&ScanOptions::new(mode), &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                entries.extend(b);
            }
        });
        if r.is_ok() {
            let problems = conformance::check_entries(&entries);
            assert!(problems.is_empty(), "{problems:#?}");
        }
        let mut buf = vec![0u8; 8192];
        for e in &entries {
            let _ = fs.read_entry_at(e, 0, &mut buf);
            let _ = fs.read_entry_at(e, e.size.saturating_sub(10), &mut buf);
        }
    }
}

#[test]
fn fuzzed_volumes_never_panic() {
    let base = standard_volume();
    let mft_a = MFT_A_LCN as usize * CS;
    let mft_b = MFT_B_LCN as usize * CS;
    let mut rng = Rng(0x005E_ED0F_F00D);
    // BIB_NTFS_FUZZ_ROUNDS raises the round count for longer local runs.
    let rounds: u64 = std::env::var("BIB_NTFS_FUZZ_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    for round in 0..rounds {
        let mut img = base.clone();
        let flips = 1 + rng.below(40);
        for _ in 0..flips {
            // Mostly hit metadata: boot sector, both MFT fragments, the journal.
            let region = match rng.below(5) {
                0 => (0, 512),
                1 => (mft_a, 16 * RS),
                2 => (mft_b, 48 * RS),
                3 => (USN_LCN as usize * CS, CS),
                _ => (0, img.len()),
            };
            let at = region.0 + rng.below(region.1 as u64) as usize;
            img[at] = rng.next() as u8;
        }
        if round % 10 == 0 {
            // Smash whole records with random bytes.
            let r = 16 + rng.below(48) as usize;
            let at = mft_b + (r - 16) * RS;
            for b in &mut img[at + 0x18..at + RS] {
                *b = rng.next() as u8;
            }
        }
        exercise(img);
    }
    // Quick-formatted volume with damage in the orphaned records.
    let mut q = quick_formatted_volume();
    for _ in 0..64 {
        let at = mft_b + rng.below(48 * RS as u64) as usize;
        q[at] = rng.next() as u8;
    }
    exercise(q);
}

#[test]
fn fuzzed_records_never_panic() {
    use fs_ntfs::record::{MftRecord, ParseOptions};
    let base = standard_volume();
    let mft_b = MFT_B_LCN as usize * CS;
    let mut rng = Rng(42);
    for _ in 0..3000 {
        let r = rng.below(48) as usize;
        let mut rec = base[mft_b + r * RS..mft_b + (r + 1) * RS].to_vec();
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(RS as u64) as usize;
            rec[at] = rng.next() as u8;
        }
        for opts in [
            ParseOptions::FULL,
            ParseOptions::LEAN,
            ParseOptions::STRICT_LEAN,
        ] {
            let mut copy = rec.clone();
            if let Ok(p) = MftRecord::parse(&mut copy, opts) {
                for a in &p.attributes {
                    if let Some(v) = a.value() {
                        let _ = fs_ntfs::attr::parse_file_name(v);
                        let _ = fs_ntfs::attr::parse_attribute_list(v);
                        let _ = fs_ntfs::attr::parse_reparse_point(v);
                        let _ = fs_ntfs::index::parse_index_root(v);
                    }
                }
            }
        }
        let mut random: Vec<u8> = (0..RS).map(|_| rng.next() as u8).collect();
        random[..4].copy_from_slice(b"FILE");
        let _ = MftRecord::parse(&mut random, ParseOptions::FULL);
        let mut indx = random.clone();
        indx[..4].copy_from_slice(b"INDX");
        let _ = fs_ntfs::index::parse_indx_block(&mut indx);
        let _ = fs_ntfs::runs::decode_runs(&random[8..], 0);
        let _ = fs_ntfs::usn::parse_usn_records(&random, 100);
        let _ = fs_ntfs::lznt1::decompress(&random, 1 << 16);
    }
}

#[test]
fn parent_cycles_and_self_parents_become_orphans() {
    let mut v = standard_builder();
    // Two deleted directories that name each other as parent, a file inside one of
    // them, and a directory that is its own parent.
    v.put(
        Rec::new(41, 2, false, true)
            .si(T0)
            .name(fref(42, 1), "LoopA", 1, T0),
    );
    v.put(
        Rec::new(42, 2, false, true)
            .si(T0)
            .name(fref(41, 1), "LoopB", 1, T0),
    );
    v.put(
        Rec::new(43, 2, false, false)
            .si(T0)
            .name(fref(41, 1), "inside.txt", 1, T0)
            .resident_data("", b"in a loop"),
    );
    v.put(
        Rec::new(44, 2, false, true)
            .si(T0)
            .name(fref(44, 2), "Selfish", 1, T0),
    );
    let fs = open(v.finish(BITMAP_LCN));
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let out = scan_mode(fs.as_ref(), mode);
        let e = &out.entries;
        let inside = e
            .iter()
            .find(|x| x.name == "inside.txt")
            .expect("inside.txt");
        assert!(inside.path.starts_with("/$Orphans/"), "{}", inside.path);
        assert_eq!(read_all(fs.as_ref(), inside), b"in a loop");
        let a = e.iter().find(|x| x.name == "LoopA").unwrap();
        let b = e.iter().find(|x| x.name == "LoopB").unwrap();
        // Exactly one of the two heads the orphaned chain.
        assert_eq!(
            usize::from(a.parent_id.is_none()) + usize::from(b.parent_id.is_none()),
            1
        );
        assert_eq!(inside.parent_id, Some(a.id));
        assert_eq!(find(e, "/$Orphans/Selfish").parent_id, None);
    }
}

/// Feeds the device to a fused-sweep observer in chunks that records straddle.
struct ChunkSweep {
    dev: Arc<dyn BlockDevice>,
    chunk: usize,
    chunks: usize,
}

impl bib_fs::BlockSweep for ChunkSweep {
    fn run(
        &mut self,
        observer: &mut dyn bib_fs::SweepObserver,
    ) -> Result<bib_fs::SweepReport, BibFsError> {
        let len = self.dev.len();
        let mut buf = vec![0u8; self.chunk];
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            self.chunks += 1;
            off += n as u64;
        }
        Ok(bib_fs::SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn quick_format_recovered_through_fused_sweep() {
    let d = dev(quick_formatted_volume());
    let fs = NtfsDriver.open(Arc::clone(&d)).unwrap();
    let mut sweep = ChunkSweep {
        dev: d,
        chunk: 3 * 1024 + 512,
        chunks: 0,
    };
    let mut log: Vec<FsEntry> = Vec::new();
    let mut root_first = None;
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                if root_first.is_none() {
                    root_first = Some(b.iter().any(|e| e.id == 5));
                }
                log.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    assert!(sweep.chunks > 0);
    // The MFT's own tree goes out before the sweep.
    assert_eq!(root_first, Some(true));
    let mut last = std::collections::HashMap::new();
    for e in &log {
        last.insert(e.id, e.clone());
    }
    let e: Vec<FsEntry> = last.into_values().collect();
    let problems = conformance::check_entries(&e);
    assert!(problems.is_empty(), "{problems:#?}");
    let docs = find(&e, "/Documents");
    assert!(docs.deleted);
    assert_eq!(docs.source, EntrySource::DeletedOrphan);
    let big = find(&e, "/Documents/big.bin");
    assert_eq!(big.parent_id, Some(docs.id));
    assert_eq!(read_all(fs.as_ref(), big), big_content());
    assert_eq!(
        read_all(fs.as_ref(), find(&e, "/Old/Nested/tiny.txt")),
        TINY_TEXT
    );
    // Same result as the driver's own sweep.
    let plain = scan_mode(fs.as_ref(), ScanMode::FullWithCarve);
    let mut a: Vec<&str> = plain.entries.iter().map(|x| x.path.as_str()).collect();
    let mut b: Vec<&str> = e.iter().map(|x| x.path.as_str()).collect();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
}
