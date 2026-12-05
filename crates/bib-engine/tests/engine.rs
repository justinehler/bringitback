//! End-to-end engine tests: open → inspect → scan → save → reopen → query → preview →
//! export, on synthetic APFS disks and raw carving images.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use apfs_testgen::{fixtures, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_engine::{
    default_registry, export_entries, ConflictPolicy, EngineError, EngineEvent, EntryCategory,
    ExportOptions, HealthState, RecoveryContext, ScanConfig, ScanMode, ScanSession, ScanStatus,
    Scanner, SessionFilter, SortKey, Source, TargetChoice,
};
use bib_fs::{EntryKind, EntrySource, FilesystemKind, ProbeConfidence};
use bib_io::MemoryBlockDevice;
use bib_partitions::PartitionScheme;
use common::{pdf, png, raw_carve_image, sha256, sqlite, tree_hashes};

/// Writes an image into `dir/images/` (exports go elsewhere in `dir`: the same-folder
/// guard refuses the image's own folder).
fn write_image(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let images = dir.join("images");
    std::fs::create_dir_all(&images).unwrap();
    let p = images.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn scan(
    source: &Source,
    cfg: &ScanConfig,
    session: &mut ScanSession,
) -> (bib_engine::ScanSummary, Vec<EngineEvent>) {
    let mut events = Vec::new();
    let summary = Scanner::with_default_drivers()
        .run(source, cfg, session, &mut |e| events.push(e))
        .unwrap();
    (summary, events)
}

fn cfg(mode: ScanMode) -> ScanConfig {
    ScanConfig {
        mode,
        ..ScanConfig::default()
    }
}

fn read_all(ctx: &RecoveryContext, id: i64) -> Vec<u8> {
    let mut r = ctx.open_entry_reader(id).unwrap();
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn scan_save_reload_query_preview_and_export() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "standard.img", &f.image);
    let src_dir = tmp.path().join("images");
    let session_path = tmp.path().join("standard.bibscan");
    let vol = format!("/{}", f.volume_name);

    // Inspect: GPT with one APFS partition and its checkpoints.
    let source = Source::open(&img).unwrap();
    let info = source.inspect(&default_registry());
    assert_eq!(info.scheme, PartitionScheme::Gpt);
    assert_eq!(info.volumes.len(), 1);
    let v = &info.volumes[0];
    assert_eq!(v.partition, Some(1));
    assert_eq!(v.offset_bytes, f.container_offset);
    let fsinfo = v.filesystem.as_ref().unwrap();
    assert_eq!(fsinfo.kind, FilesystemKind::Apfs);
    assert_eq!(fsinfo.confidence, ProbeConfidence::Definite);
    assert!(!v.history_points.is_empty());
    assert!(serde_json::to_string(&info).unwrap().contains("\"apfs\""));

    // Scan into a session file.
    {
        let mut session = ScanSession::create(&session_path).unwrap();
        // Recognizable while still open (and being written).
        assert!(ScanSession::is_session_file(&session_path));
        let (summary, events) = scan(&source, &cfg(ScanMode::FastOnly), &mut session);
        assert_eq!(summary.status, ScanStatus::Completed);
        assert!(summary.entries_found as usize >= f.files.len());
        assert!(matches!(events.first(), Some(EngineEvent::Started(_))));
        assert!(matches!(events.last(), Some(EngineEvent::Completed(_))));
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::EntriesBatch(b) if !b.is_empty())));
        // Events serialize for the desktop UI.
        let json = serde_json::to_string(&events[0]).unwrap();
        assert!(json.starts_with("{\"type\":\"started\""), "{json}");
    }
    assert!(ScanSession::is_session_file(&session_path));
    assert!(!ScanSession::is_session_file(&img));

    // Reopen and query.
    let session = ScanSession::open(&session_path).unwrap();
    let meta = session.scan_meta().unwrap().unwrap();
    assert_eq!(meta.status, ScanStatus::Completed);
    assert_eq!(meta.target.partition, Some(1));
    assert_eq!(meta.metadata_mode, Some(ScanMode::FastOnly));
    assert_eq!(
        session.volume().unwrap().unwrap().kind,
        FilesystemKind::Apfs
    );
    let stats = session.get_stats().unwrap();
    assert!(stats.files as usize >= f.files.len() - f.hardlinks.len());
    assert_eq!(stats.deleted_files, 0);
    assert_eq!(stats.carved_files, 0);

    let hits = session
        .query_entries(&SessionFilter {
            search: Some("NOTES".into()),
            ..SessionFilter::default()
        })
        .unwrap();
    assert_eq!(hits.total, 1);
    assert_eq!(
        hits.entries[0].path,
        format!("{vol}/Documents/Projects/alpha/notes.md")
    );
    assert_eq!(hits.entries[0].category, EntryCategory::Text);

    // Literal LIKE metacharacters are escaped.
    let none = session
        .query_entries(&SessionFilter {
            search: Some("%".into()),
            ..SessionFilter::default()
        })
        .unwrap();
    assert_eq!(none.total, 0);

    let many = session.find_by_path(&format!("{vol}/Many")).unwrap();
    assert_eq!(many.len(), 1);
    let mut seen = BTreeSet::new();
    for page in 0..4 {
        let p = session
            .query_entries(&SessionFilter {
                parent_id: Some(many[0].id),
                sort: SortKey::Name,
                offset: page * 12,
                limit: 12,
                ..SessionFilter::default()
            })
            .unwrap();
        assert_eq!(p.total, 40);
        for e in p.entries {
            assert!(seen.insert(e.name.clone()));
        }
    }
    assert_eq!(seen.len(), 40);
    assert_eq!(seen.first().unwrap(), "file-000.txt");

    let photos = session
        .query_entries(&SessionFilter {
            category: Some(EntryCategory::Photo),
            ..SessionFilter::default()
        })
        .unwrap();
    assert_eq!(photos.total, 1);
    assert_eq!(photos.entries[0].name, "photo.raw");
    let intact = session
        .query_entries(&SessionFilter {
            health: Some(HealthState::Intact),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    assert!(intact.total > 0);

    let tree = session.get_folder_tree().unwrap();
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].path, vol);
    let docs = tree[0]
        .children
        .iter()
        .find(|c| c.name == "Documents")
        .unwrap();
    assert!(docs.children.iter().any(|c| c.name == "Projects"));
    let many_node = tree[0].children.iter().find(|c| c.name == "Many").unwrap();
    assert_eq!(many_node.file_count, 40);

    // Previews read straight from the image.
    let ctx = RecoveryContext::open(&default_registry(), session, None).unwrap();
    let data_bin = &ctx
        .session()
        .find_by_path(&format!("{vol}/Documents/Projects/alpha/data.bin"))
        .unwrap()[0];
    let expected = &f.files["Documents/Projects/alpha/data.bin"];
    let range = ctx.read_entry_range(data_bin.id, 1000, 5000).unwrap();
    assert_eq!(range, expected[1000..6000]);
    let tail = ctx
        .read_entry_range(data_bin.id, expected.len() as u64 - 10, 4096)
        .unwrap();
    assert_eq!(tail, expected[expected.len() - 10..]);
    assert!(ctx.read_entry_range(data_bin.id, 0, 1 << 30).is_err());
    for (p, content) in [
        ("Compressed/large.txt", &f.files["Compressed/large.txt"]),
        ("Media/sparse.img", &f.files["Media/sparse.img"]),
        ("Media/fragmented.bin", &f.files["Media/fragmented.bin"]),
    ] {
        let e = &ctx.session().find_by_path(&format!("{vol}/{p}")).unwrap()[0];
        assert_eq!(sha256(&read_all(&ctx, e.id)), sha256(content), "{p}");
    }
    // Hex view: the first extent of data.bin on the scanned partition.
    let ext = &f.extents["Documents/Projects/alpha/data.bin"][0];
    let hex = ctx
        .read_hex_block(ext.phys * u64::from(f.block_size), 512)
        .unwrap();
    assert_eq!(hex, expected[..512]);
    assert!(ctx.read_hex_block(0, 2 << 20).is_err());
    let end = ctx.target().spec.len_bytes;
    assert_eq!(ctx.read_hex_block(end - 100, 4096).unwrap().len(), 100);

    // Recursive folder export preserves the hierarchy and contents.
    let out = tmp.path().join("recovered");
    let docs_id = ctx
        .session()
        .find_by_path(&format!("{vol}/Documents"))
        .unwrap()[0]
        .id;
    let mut progress_calls = 0;
    let report = export_entries(
        &ctx,
        &[docs_id],
        &out,
        &ExportOptions::default(),
        &mut |_| progress_calls += 1,
    )
    .unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(progress_calls > 0);
    let got = tree_hashes(&out);
    let want: BTreeMap<String, String> = f
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("Documents/") && !p.contains("hardlink"))
        .map(|(p, d)| (p.clone(), sha256(d)))
        .collect();
    assert_eq!(got, want);
    assert_eq!(report.files_recovered as usize, want.len());
    assert!(out
        .join("Documents/Projects/beta/deep/deeper/deepest")
        .is_dir());
    // Modification times are restored.
    let readme = &ctx
        .session()
        .find_by_path(&format!("{vol}/Documents/readme.txt"))
        .unwrap()[0];
    let mtime = std::fs::metadata(out.join("Documents/readme.txt"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert_eq!(Some(mtime), readme.modified);

    // Conflict policies.
    let again = export_entries(
        &ctx,
        &[readme.id],
        &out.join("Documents"),
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(again.files_recovered, 1);
    assert!(out.join("Documents/readme (1).txt").is_file());
    let skip = ExportOptions {
        conflict: ConflictPolicy::Skip,
        ..ExportOptions::default()
    };
    let skipped = export_entries(&ctx, &[docs_id], &out, &skip, &mut |_| {}).unwrap();
    assert_eq!(skipped.files_recovered, 0);
    assert_eq!(skipped.skipped.len(), want.len());
    std::fs::write(out.join("Documents/readme.txt"), b"clobbered").unwrap();
    let overwrite = ExportOptions {
        conflict: ConflictPolicy::Overwrite,
        ..ExportOptions::default()
    };
    export_entries(
        &ctx,
        &[readme.id],
        &out.join("Documents"),
        &overwrite,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(
        std::fs::read(out.join("Documents/readme.txt")).unwrap(),
        f.files["Documents/readme.txt"]
    );

    // Full-path export of a single file and of a symlink (skipped, not recreated).
    let full = tmp.path().join("full");
    let link = &ctx
        .session()
        .find_by_path(&format!("{vol}/link-to-readme"))
        .unwrap()[0];
    let r = export_entries(
        &ctx,
        &[readme.id, link.id],
        &full,
        &ExportOptions {
            preserve_paths: true,
            ..ExportOptions::default()
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(r.files_recovered, 1);
    assert_eq!(r.skipped.len(), 1);
    assert!(full
        .join(&f.volume_name)
        .join("Documents/readme.txt")
        .is_file());

    // The same-folder guard refuses the image's own folder.
    let err = export_entries(
        &ctx,
        &[docs_id],
        &src_dir.join("out"),
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::SameDevice(_)), "{err}");
    assert!(!src_dir.join("out").exists());
    let allowed = ExportOptions {
        allow_same_device: true,
        ..ExportOptions::default()
    };
    let ok = export_entries(
        &ctx,
        &[readme.id],
        &src_dir.join("out"),
        &allowed,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(ok.files_recovered, 1);

    // Cancellation stops before writing anything.
    let stop = ExportOptions {
        stop_flag: Arc::new(AtomicBool::new(true)),
        ..ExportOptions::default()
    };
    let c = export_entries(
        &ctx,
        &[docs_id],
        &tmp.path().join("cancelled"),
        &stop,
        &mut |_| {},
    )
    .unwrap();
    assert!(c.cancelled);
    assert_eq!(c.files_recovered, 0);
}

#[test]
fn deep_scan_recovers_deleted_checkpoint_files() {
    let f = fixtures::multi_checkpoint();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "multi.img", &f.image);
    let source = Source::open(&img).unwrap();
    let mut session = ScanSession::create(tmp.path().join("multi.bibscan")).unwrap();

    // A fast scan does not see the deleted tree; upgrading to deep in the same session
    // adds it without duplicating live entries.
    let (fast, _) = scan(&source, &cfg(ScanMode::FastOnly), &mut session);
    assert_eq!(fast.deleted_found, 0);
    let live_entries = fast.entries_found;
    let (deep, events) = scan(&source, &cfg(ScanMode::DeepMetadata), &mut session);
    assert!(deep.resumed);
    assert_eq!(deep.status, ScanStatus::Completed);
    assert!(deep.deleted_found >= f.deleted.len() as u64);
    assert!(events
        .iter()
        .any(|e| matches!(e, EngineEvent::HistoryPoints(h) if h.len() >= 3)));
    assert!(session.history_points().unwrap().len() >= 3);
    let stats = session.get_stats().unwrap();
    assert_eq!(stats.total_entries, live_entries + deep.entries_found);

    let deleted = session
        .query_entries(&SessionFilter {
            deleted_only: true,
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    assert_eq!(deleted.total as usize, f.deleted.len());
    assert!(deleted
        .entries
        .iter()
        .all(|e| e.source == EntrySource::DeletedCheckpoint));

    // Export the whole volume, deleted files only, and verify every byte.
    let ctx = RecoveryContext::with_source(&default_registry(), session, source, None).unwrap();
    let root = ctx
        .session()
        .query_entries(&SessionFilter {
            roots_only: true,
            ..SessionFilter::default()
        })
        .unwrap();
    let out = tmp.path().join("out");
    let opts = ExportOptions {
        deleted_only: true,
        ..ExportOptions::default()
    };
    let ids: Vec<i64> = root.entries.iter().map(|e| e.id).collect();
    let report = export_entries(&ctx, &ids, &out, &opts, &mut |_| {}).unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let want: BTreeMap<String, String> = f
        .deleted
        .iter()
        .map(|(p, d)| (format!("{}/{p}", f.volume_name), sha256(d)))
        .collect();
    assert_eq!(tree_hashes(&out), want);
}

/// An APFS disk with a live PNG, plus a PNG and a PDF left in free space. Offsets are
/// relative to the APFS partition.
struct CarveFixture {
    image: Vec<u8>,
    live_at: u64,
    live: Vec<u8>,
    png_at: u64,
    lost_png: Vec<u8>,
    pdf_at: u64,
    lost_pdf: Vec<u8>,
}

fn carve_fixture() -> CarveFixture {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "CarveTest", true);
    let live = png(1, 20_000);
    v.add_file(&mut cb, "Pictures/live.png", &live, Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    let orphan = |cb: &mut ContainerBuilder, data: &[u8]| -> u64 {
        let blocks = (data.len() as u64).div_ceil(4096) + 1;
        let start = cb.alloc_blocks(blocks);
        cb.write_at_block(start, data);
        cb.free_blocks(start, blocks);
        start * 4096
    };
    let lost_png = png(2, 30_000);
    let lost_png_at = orphan(&mut cb, &lost_png);
    let lost_pdf = pdf(3);
    let lost_pdf_at = orphan(&mut cb, &lost_pdf);
    cb.commit(&mut [&mut v]);
    let live_at = v.file_extents("Pictures/live.png")[0].phys * 4096;
    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"CarveTest-Disk!!", *b"CarveTest-Part!!");
    CarveFixture {
        image,
        live_at,
        live,
        png_at: lost_png_at,
        lost_png,
        pdf_at: lost_pdf_at,
        lost_pdf,
    }
}

#[test]
fn full_scan_carves_and_deduplicates_against_metadata() {
    let CarveFixture {
        image,
        live_at,
        live,
        png_at,
        lost_png,
        pdf_at,
        lost_pdf,
    } = carve_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "carve.img", &image);
    let source = Source::open(&img).unwrap();
    let mut session = ScanSession::create(tmp.path().join("carve.bibscan")).unwrap();
    let (summary, events) = scan(&source, &cfg(ScanMode::FullWithCarve), &mut session);
    assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);
    assert!(summary.entries_found > 0);
    assert!(summary.carved_found >= 3);
    assert!(summary.carved_duplicates >= 1);
    assert!(events
        .iter()
        .any(|e| matches!(e, EngineEvent::CarvedBatch(b) if !b.is_empty())));
    assert!(events
        .iter()
        .any(|e| matches!(e, EngineEvent::Progress(p) if p.phase == "carving")));

    let carved = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    let by_offset: BTreeMap<u64, _> = carved
        .entries
        .iter()
        .map(|e| (e.carved.as_ref().unwrap().offset, e))
        .collect();
    let live_hit = by_offset[&live_at];
    assert!(live_hit.carved.as_ref().unwrap().overlaps_known_extent);
    assert_eq!(live_hit.size, live.len() as u64);
    let png_hit = by_offset[&png_at];
    assert!(!png_hit.carved.as_ref().unwrap().overlaps_known_extent);
    assert_eq!(png_hit.size, lost_png.len() as u64);
    assert_eq!(png_hit.path, format!("/$Carved/Photos/{}", png_hit.name));
    assert_eq!(png_hit.category, EntryCategory::Photo);
    let pdf_hit = by_offset[&pdf_at];
    assert_eq!(pdf_hit.size, lost_pdf.len() as u64);

    // The deduplicated view hides the copy of the live file.
    let dedup = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            hide_duplicates: true,
            ..SessionFilter::default()
        })
        .unwrap();
    assert!(dedup
        .entries
        .iter()
        .all(|e| e.carved.as_ref().unwrap().offset != live_at));
    assert!(dedup
        .entries
        .iter()
        .any(|e| e.carved.as_ref().unwrap().offset == png_at));

    // Carved content previews and exports byte-exact.
    let (png_id, pdf_id) = (png_hit.id, pdf_hit.id);
    let ctx = RecoveryContext::with_source(&default_registry(), session, source, None).unwrap();
    assert_eq!(ctx.read_entry_range(png_id, 0, 1 << 20).unwrap(), lost_png);
    let out = tmp.path().join("out");
    let report = export_entries(
        &ctx,
        &[png_id, pdf_id],
        &out,
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.files_recovered, 2);
    let hashes: BTreeSet<String> = tree_hashes(&out).into_values().collect();
    assert_eq!(
        hashes,
        BTreeSet::from([sha256(&lost_png), sha256(&lost_pdf)])
    );
}

#[test]
fn carve_only_raw_image_and_resume() {
    // 20 MiB, so carving spans several read chunks; files at 512-aligned offsets.
    let files = vec![
        (512 * 3, png(7, 10_000)),
        (5 * 1024 * 1024 + 512, pdf(8)),
        (9 * 1024 * 1024 + 1536, sqlite()),
        (17 * 1024 * 1024 + 2560, png(9, 50_000)),
    ];
    let image = raw_carve_image(20 << 20, &files);
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "raw.dd", &image);
    let source = Source::open(&img).unwrap();
    assert_eq!(source.partition_table().scheme, PartitionScheme::None);

    // Without a filesystem, metadata modes refuse and point to carving.
    let mut s0 = ScanSession::in_memory().unwrap();
    let err = Scanner::with_default_drivers()
        .run(&source, &cfg(ScanMode::FastOnly), &mut s0, &mut |_| {})
        .unwrap_err();
    assert!(err.to_string().contains("carve"), "{err}");

    // Stop deterministically mid-image once carving passes 6 MiB, then resume from the checkpoint.
    struct CancelAfter {
        inner: Arc<dyn bib_io::BlockDevice>,
        limit: u64,
        stop: Arc<AtomicBool>,
    }
    impl bib_io::BlockDevice for CancelAfter {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            if offset >= self.limit {
                self.stop.store(true, Ordering::Relaxed);
            }
            self.inner.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.inner.len()
        }
    }

    let path = tmp.path().join("raw.bibscan");
    let stop = Arc::new(AtomicBool::new(false));
    {
        let cancel_source = Source::from_device(
            "raw.dd",
            Arc::new(CancelAfter {
                inner: Arc::new(MemoryBlockDevice::new(image.clone())),
                limit: 6 << 20,
                stop: Arc::clone(&stop),
            }),
        )
        .unwrap();
        let mut session = ScanSession::create(&path).unwrap();
        let config = ScanConfig {
            mode: ScanMode::CarveOnly,
            target: TargetChoice::WholeDevice,
            stop_flag: Arc::clone(&stop),
            ..ScanConfig::default()
        };
        let s = Scanner::with_default_drivers()
            .run(&cancel_source, &config, &mut session, &mut |_| {})
            .unwrap();
        assert_eq!(s.status, ScanStatus::Cancelled);
        let meta = session.scan_meta().unwrap().unwrap();
        assert!(!meta.carve_done);
        assert!(meta.carve_checkpoint < image.len() as u64);
    }
    let resume_source =
        Source::from_device("raw.dd", Arc::new(MemoryBlockDevice::new(image.clone()))).unwrap();
    let mut session = ScanSession::open(&path).unwrap();
    let (resumed, _) = scan(&resume_source, &cfg(ScanMode::CarveOnly), &mut session);
    assert!(resumed.resumed);
    assert_eq!(resumed.status, ScanStatus::Completed);
    let carved = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    let found: BTreeMap<u64, u64> = carved
        .entries
        .iter()
        .map(|e| (e.carved.as_ref().unwrap().offset, e.size))
        .collect();
    for (off, data) in &files {
        assert_eq!(
            found.get(&(*off as u64)),
            Some(&(data.len() as u64)),
            "hit at {off}"
        );
    }
    assert_eq!(found.len(), files.len());
    // A completed session has nothing left to do.
    let (again, _) = scan(&source, &cfg(ScanMode::CarveOnly), &mut session);
    assert_eq!(again.carved_found, 0);
    assert_eq!(again.status, ScanStatus::Completed);

    let ctx = RecoveryContext::with_source(&default_registry(), session, source, None).unwrap();
    for e in &carved.entries {
        let off = e.carved.as_ref().unwrap().offset as usize;
        let data = &files.iter().find(|(o, _)| *o == off).unwrap().1;
        assert_eq!(
            &ctx.read_entry_range(e.id, 0, data.len() + 10).unwrap(),
            data
        );
    }
    let out = tmp.path().join("out");
    let report = export_entries(
        &ctx,
        &[carved.entries[0].parent_id.unwrap()],
        &out,
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert!(report.files_recovered >= 1);
    assert!(report.errors.is_empty());
}

#[test]
fn provided_device_and_session_mismatch() {
    let f = fixtures::standard_raw_container();
    let source =
        Source::from_device("memory", Arc::new(MemoryBlockDevice::new(f.image.clone()))).unwrap();
    let info = source.inspect(&default_registry());
    // A bare container: no partition table, the whole device is the volume.
    assert_eq!(info.volumes.len(), 1);
    assert_eq!(info.volumes[0].partition, None);
    assert_eq!(
        info.volumes[0].filesystem.as_ref().unwrap().kind,
        FilesystemKind::Apfs
    );
    let mut session = ScanSession::in_memory().unwrap();
    let (s, _) = scan(&source, &cfg(ScanMode::FastOnly), &mut session);
    assert_eq!(s.status, ScanStatus::Completed);
    assert_eq!(s.target.partition, None);

    // The same session cannot be resumed against a different source.
    let other = Source::from_device(
        "other",
        Arc::new(MemoryBlockDevice::new(vec![0u8; 1 << 20])),
    )
    .unwrap();
    let err = Scanner::with_default_drivers()
        .run(&other, &cfg(ScanMode::FastOnly), &mut session, &mut |_| {})
        .unwrap_err();
    assert!(err.to_string().contains("session"), "{err}");
    assert!(RecoveryContext::with_source(&default_registry(), session, other, None).is_err());

    // A partition that does not exist is an error, not a whole-disk scan.
    let mut s2 = ScanSession::in_memory().unwrap();
    let bad = ScanConfig {
        target: TargetChoice::Partition(7),
        ..ScanConfig::default()
    };
    assert!(Scanner::with_default_drivers()
        .run(&source, &bad, &mut s2, &mut |_| {})
        .is_err());
}

#[test]
fn session_files_are_validated() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("x.bibscan");
    drop(ScanSession::create(&p).unwrap());
    assert!(ScanSession::create(&p).is_err());
    assert!(ScanSession::open(&p).is_ok());
    let junk = tmp.path().join("junk.bibscan");
    std::fs::write(&junk, b"not a database at all, definitely not").unwrap();
    assert!(ScanSession::open(&junk).is_err());
    assert!(ScanSession::open(tmp.path().join("missing.bibscan")).is_err());
    // A plain SQLite database is not a session.
    let plain = tmp.path().join("plain.db");
    plain_sqlite(&plain);
    assert!(ScanSession::open(&plain).is_err());
}

/// Writes a minimal valid SQLite file without the session application id.
fn plain_sqlite(path: &Path) {
    let mut page = sqlite();
    page.resize(4096, 0);
    std::fs::write(path, page).unwrap();
}

#[test]
fn deep_scan_emits_live_entries_before_carving_and_skips_live_extents() {
    let CarveFixture {
        image,
        live_at,
        png_at,
        pdf_at,
        ..
    } = carve_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "ordered.img", &image);
    let source = Source::open(&img).unwrap();
    let mut session = ScanSession::create(tmp.path().join("ordered.bibscan")).unwrap();
    let mut config = cfg(ScanMode::FullWithCarve);
    config.skip_live_extents = true;
    let (summary, events) = scan(&source, &config, &mut session);
    assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);

    let first_entries_idx = events
        .iter()
        .position(|e| matches!(e, EngineEvent::EntriesBatch(b) if !b.is_empty()))
        .expect("live entries must be emitted");
    let first_orphan_sweep_idx = events.iter().position(|e| {
        matches!(e, EngineEvent::PhaseChanged { phase } if phase.contains("scanning container blocks"))
    });
    let first_carve_idx = events
        .iter()
        .position(|e| matches!(e, EngineEvent::Progress(p) if p.phase == "carving"))
        .expect("carving progress must be emitted");

    if let Some(sweep_idx) = first_orphan_sweep_idx {
        assert!(
            first_entries_idx < sweep_idx,
            "live tree & folders must be emitted before container block carving begins"
        );
    }
    assert!(
        first_entries_idx < first_carve_idx,
        "metadata phase must emit entries before signature carving begins"
    );

    let carved = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    let offsets: Vec<u64> = carved
        .entries
        .iter()
        .filter_map(|e| e.carved.as_ref().map(|c| c.offset))
        .collect();
    assert!(
        !offsets.contains(&live_at),
        "live file extent should be skipped during raw carving when skip_live_extents is true"
    );
    assert!(offsets.contains(&png_at), "lost PNG should still be carved");
    assert!(offsets.contains(&pdf_at), "lost PDF should still be carved");
}

/// Counts every byte read from the wrapped device, and raises `stop` when a sweep-sized
/// read (1 MiB or more) starts at or past `stop_at`: deterministic mid-sweep cancellation
/// that small probe reads (GPT backup header, superblock probes) never trigger.
struct CountingDevice {
    inner: MemoryBlockDevice,
    read: Arc<std::sync::atomic::AtomicU64>,
    stop_at: u64,
    stop: Arc<AtomicBool>,
}

impl bib_io::BlockDevice for CountingDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.stop_at && buf.len() >= 1 << 20 {
            self.stop.store(true, Ordering::Relaxed);
        }
        let n = self.inner.read_at(offset, buf)?;
        self.read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

/// A 32 MiB APFS disk whose deleted `Doomed/` tree survives only as orphaned fs-tree
/// leaves, plus a PNG and a PDF left in free space early on and a second PNG near the end.
struct FusedFixture {
    image: Vec<u8>,
    container_offset: u64,
    container_len: u64,
    volume: String,
    doomed: Vec<&'static str>,
    raw: Vec<(u64, Vec<u8>)>,
}

fn fused_fixture() -> FusedFixture {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 8192,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Fused", true);
    v.max_leaf_records = 6;
    v.max_index_records = 4;
    v.add_file(&mut cb, "Keep/a.txt", b"kept file\n", Layout::Contiguous);
    v.add_file(
        &mut cb,
        "Keep/live.png",
        &png(1, 20_000),
        Layout::Contiguous,
    );
    let doomed = vec![
        "Doomed/report.txt",
        "Doomed/notes.txt",
        "Doomed/Sub/inner.txt",
    ];
    for (i, p) in doomed.iter().enumerate() {
        let body = format!("doomed file {i}\n").repeat(300 + 50 * i);
        v.add_file(&mut cb, p, body.as_bytes(), Layout::Contiguous);
    }
    cb.commit(&mut [&mut v]);
    let mut raw = Vec::new();
    for data in [png(2, 30_000), pdf(3)] {
        let blocks = (data.len() as u64).div_ceil(4096) + 1;
        let start = cb.alloc_blocks(blocks);
        cb.write_at_block(start, &data);
        cb.free_blocks(start, blocks);
        raw.push((start * 4096, data));
    }
    // Never-allocated free space near the end of the container.
    let late = png(4, 25_000);
    assert!(cb.bytes()[7000 * 4096..7010 * 4096].iter().all(|&b| b == 0));
    cb.write_at_block(7000, &late);
    raw.push((7000 * 4096, late));
    // Delete the tree and push its checkpoint out of the descriptor ring.
    v.remove(&mut cb, "Doomed");
    for _ in 0..6 {
        cb.commit(&mut [&mut v]);
    }
    let container_len = cb.bytes().len() as u64;
    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"FusedSweep-Disk!", *b"FusedSweep-Part!");
    let container_offset = image
        .windows(container_len as usize)
        .position(|w| w == cb.bytes())
        .unwrap() as u64;
    FusedFixture {
        image,
        container_offset,
        container_len,
        volume: "Fused".into(),
        doomed,
        raw,
    }
}

fn counting_source(
    image: &[u8],
    stop_at: u64,
    stop: &Arc<AtomicBool>,
) -> (Source, Arc<std::sync::atomic::AtomicU64>) {
    let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let dev = CountingDevice {
        inner: MemoryBlockDevice::new(image.to_vec()),
        read: Arc::clone(&read),
        stop_at,
        stop: Arc::clone(stop),
    };
    (
        Source::from_device("fused.img", Arc::new(dev)).unwrap(),
        read,
    )
}

/// Regression test for the v0.0.3 APFS deep-scan "0 raw carved" stall: a full scan must
/// read the free space ONCE, carving raw signatures and classifying orphaned APFS
/// metadata from the same chunks, instead of an orphaned-metadata sweep followed by a
/// second carving sweep.
#[test]
fn apfs_full_scan_carves_and_finds_orphans_in_a_single_sweep() {
    let f = fused_fixture();
    let never = u64::MAX;

    let run = |mode: ScanMode| {
        let stop = Arc::new(AtomicBool::new(false));
        let (source, read) = counting_source(&f.image, never, &stop);
        let mut session = ScanSession::in_memory().unwrap();
        let (summary, events) = scan(&source, &cfg(mode), &mut session);
        assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);
        (session, events, read.load(Ordering::Relaxed))
    };
    let (session, events, full_read) = run(ScanMode::FullWithCarve);
    let (_, _, deep_read) = run(ScanMode::DeepMetadata);
    let (_, _, carve_read) = run(ScanMode::CarveOnly);

    // One pass: about one container's worth of reads, not the deep sweep plus the carve
    // sweep (each of which alone reads about one container).
    let len = f.container_len;
    assert!(
        deep_read >= len * 9 / 10,
        "deep scan alone read {deep_read} of {len}"
    );
    assert!(
        carve_read >= len * 9 / 10,
        "carving alone read {carve_read} of {len}"
    );
    assert!(
        full_read >= len * 9 / 10 && full_read < len * 13 / 10,
        "full scan read {full_read} bytes of a {len}-byte container (expected ~1x)"
    );
    assert!(
        full_read + len / 2 < deep_read + carve_read,
        "full scan read {full_read}, deep {deep_read} + carve {carve_read}: not fused"
    );

    // Both kinds of results came out of that one pass.
    let orphans = session
        .query_entries(&SessionFilter {
            deleted_only: true,
            ..SessionFilter::default()
        })
        .unwrap();
    for p in &f.doomed {
        let path = format!("/{}/{p}", f.volume);
        let e = orphans
            .entries
            .iter()
            .find(|e| e.path == path)
            .unwrap_or_else(|| panic!("{path} not recovered from orphaned metadata"));
        assert_eq!(e.source, EntrySource::DeletedOrphan, "{path}");
    }
    let carved = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    let carved_at: BTreeMap<u64, u64> = carved
        .entries
        .iter()
        .map(|e| (e.carved.as_ref().unwrap().offset, e.size))
        .collect();
    for (off, data) in &f.raw {
        assert_eq!(
            carved_at.get(off),
            Some(&(data.len() as u64)),
            "raw hit at {off}"
        );
    }

    // Order: live folders first, then the fused sweep streaming BOTH raw hits and
    // incremental orphans during the sweep (before the final carving progress / completion).
    let pos = |pred: &dyn Fn(&EngineEvent) -> bool| events.iter().position(pred);
    let first_live =
        pos(&|e| matches!(e, EngineEvent::EntriesBatch(b) if b.iter().any(|x| !x.deleted)))
            .expect("live entries");
    let sweep = pos(&|e| {
        matches!(e, EngineEvent::PhaseChanged { phase } if phase == bib_engine::FUSED_SWEEP_PHASE)
    })
    .expect("fused sweep phase");
    let first_carving = pos(&|e| matches!(e, EngineEvent::Progress(p) if p.phase == "carving"))
        .expect("carving progress");
    let last_carving = events
        .iter()
        .rposition(|e| matches!(e, EngineEvent::Progress(p) if p.phase == "carving"))
        .expect("last carving progress");
    let first_hit =
        pos(&|e| matches!(e, EngineEvent::CarvedBatch(b) if !b.is_empty())).expect("carved hits");
    let first_orphan = pos(&|e| {
        matches!(e, EngineEvent::EntriesBatch(b)
            if b.iter().any(|x| x.source == EntrySource::DeletedOrphan))
    })
    .expect("orphan entries");
    assert!(first_live < sweep, "live entries must precede the sweep");
    assert!(sweep < first_carving && first_carving < first_hit);
    assert!(
        sweep < first_orphan && first_orphan < last_carving,
        "orphans must stream incrementally during the fused sweep, not wait until 100%"
    );
    assert!(
        !events.iter().any(|e| matches!(e,
            EngineEvent::PhaseChanged { phase } if phase.contains("scanning container blocks"))),
        "no separate full-container APFS carve pass"
    );
}

/// A full scan stopped mid-sweep keeps the orphans found so far, and resuming it sweeps
/// only the rest of the disk (once) to finish both carving and orphan recovery.
#[test]
fn apfs_fused_sweep_stops_and_resumes_cleanly() {
    let f = fused_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("fused.bibscan");
    // Stop once the sweep reaches 16 MiB into the container (past every metadata block).
    let stop_at = f.container_offset + (16 << 20);
    {
        let stop = Arc::new(AtomicBool::new(false));
        let (source, _) = counting_source(&f.image, stop_at, &stop);
        let mut session = ScanSession::create(&path).unwrap();
        let config = ScanConfig {
            stop_flag: Arc::clone(&stop),
            ..cfg(ScanMode::FullWithCarve)
        };
        let s = Scanner::with_default_drivers()
            .run(&source, &config, &mut session, &mut |_| {})
            .unwrap();
        assert_eq!(s.status, ScanStatus::Cancelled, "{:?}", s.error);
        let meta = session.scan_meta().unwrap().unwrap();
        assert!(!meta.carve_done);
        assert_eq!(
            meta.metadata_mode, None,
            "an incomplete sweep is not a complete deep scan"
        );
        assert!(meta.carve_checkpoint > 0 && meta.carve_checkpoint < f.container_len);
        // Orphans before the stop point were placed anyway.
        let deleted = session
            .query_entries(&SessionFilter {
                source: Some(EntrySource::DeletedOrphan),
                kind: Some(EntryKind::File),
                ..SessionFilter::default()
            })
            .unwrap();
        assert_eq!(deleted.total as usize, f.doomed.len());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (source, read) = counting_source(&f.image, u64::MAX, &stop);
    let mut session = ScanSession::open(&path).unwrap();
    let checkpoint = session.scan_meta().unwrap().unwrap().carve_checkpoint;
    let (resumed, events) = scan(&source, &cfg(ScanMode::FullWithCarve), &mut session);
    assert!(resumed.resumed);
    assert_eq!(resumed.status, ScanStatus::Completed, "{:?}", resumed.error);
    let meta = session.scan_meta().unwrap().unwrap();
    assert!(meta.carve_done);
    assert_eq!(meta.metadata_mode, Some(ScanMode::FullWithCarve));
    assert!(events.iter().any(|e| matches!(e,
        EngineEvent::PhaseChanged { phase } if phase == bib_engine::FUSED_SWEEP_PHASE)));
    // Only the remainder was swept (plus metadata), not the whole disk again.
    let remainder = f.container_len - checkpoint;
    let got = read.load(Ordering::Relaxed);
    assert!(
        got < remainder + f.container_len / 4,
        "resume read {got} bytes for a {remainder}-byte remainder"
    );

    // Everything is there exactly once.
    let all = session.query_entries(&SessionFilter::default()).unwrap();
    let mut paths = BTreeSet::new();
    for e in &all.entries {
        assert!(paths.insert(e.path.clone()), "duplicate entry {}", e.path);
    }
    for p in &f.doomed {
        assert!(paths.contains(&format!("/{}/{p}", f.volume)), "{p}");
    }
    let carved = session
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    let carved_at: BTreeSet<u64> = carved
        .entries
        .iter()
        .map(|e| e.carved.as_ref().unwrap().offset)
        .collect();
    for (off, _) in &f.raw {
        assert!(carved_at.contains(off), "raw hit at {off}");
    }
}

/// End-to-end `Scanner::run` check: an APFS container with deleted folders and files in
/// orphaned leaves streams recovered folders mid-sweep and produces the exact same
/// complete, parent-linked tree in both `FullWithCarve` and `DeepMetadata` modes.
#[test]
fn apfs_incremental_orphans_stream_mid_sweep_and_match_final_tree() {
    let f = fused_fixture();

    let run_mode = |mode: ScanMode| {
        let stop = Arc::new(AtomicBool::new(false));
        let (source, _) = counting_source(&f.image, u64::MAX, &stop);
        let mut session = ScanSession::in_memory().unwrap();
        let (summary, events) = scan(&source, &cfg(mode), &mut session);
        assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);
        (session, summary, events)
    };

    let (full_session, full_summary, full_events) = run_mode(ScanMode::FullWithCarve);
    let (deep_session, _, deep_events) = run_mode(ScanMode::DeepMetadata);

    // Mid-sweep folder streaming in FullWithCarve: orphan folders arrive strictly after
    // FUSED_SWEEP_PHASE and strictly before the final carving progress event.
    let sweep_idx = full_events
        .iter()
        .position(|e| {
            matches!(e, EngineEvent::PhaseChanged { phase } if phase == bib_engine::FUSED_SWEEP_PHASE)
        })
        .expect("fused sweep phase");
    let last_carve_idx = full_events
        .iter()
        .rposition(|e| matches!(e, EngineEvent::Progress(p) if p.phase == "carving"))
        .expect("final carving progress");
    let first_orphan_dir = full_events
        .iter()
        .position(|e| {
            matches!(
                e,
                EngineEvent::EntriesBatch(b)
                    if b.iter().any(|x| x.source == EntrySource::DeletedOrphan && x.kind == EntryKind::Directory)
            )
        })
        .expect("orphan directory emitted");
    assert!(
        sweep_idx < first_orphan_dir && first_orphan_dir < last_carve_idx,
        "orphan folder must emit mid-sweep (sweep={sweep_idx}, dir={first_orphan_dir}, last_carve={last_carve_idx})"
    );

    // Mid-sweep folder streaming in standalone DeepMetadata too!
    let deep_scan_phase = deep_events
        .iter()
        .position(|e| {
            matches!(
                e,
                EngineEvent::PhaseChanged { phase } if phase.contains("scanning container blocks")
            )
        })
        .expect("container scan phase");
    let deep_last_progress = deep_events
        .iter()
        .rposition(|e| {
            matches!(
                e,
                EngineEvent::Progress(p) if p.phase.contains("scanning container blocks")
            )
        })
        .expect("final container progress");
    let deep_first_orphan_dir = deep_events
        .iter()
        .position(|e| {
            matches!(
                e,
                EngineEvent::EntriesBatch(b)
                    if b.iter().any(|x| x.source == EntrySource::DeletedOrphan && x.kind == EntryKind::Directory)
            )
        })
        .expect("orphan directory emitted in deep mode");
    assert!(
        deep_scan_phase < deep_first_orphan_dir && deep_first_orphan_dir < deep_last_progress,
        "orphan folder must emit mid-sweep in DeepMetadata too"
    );

    // Exact same complete orphan tree in both modes, with every child linked to its parent.
    let orphan_tree = |s: &ScanSession| -> BTreeMap<String, (EntryKind, Option<String>)> {
        let page = s
            .query_entries(&SessionFilter {
                source: Some(EntrySource::DeletedOrphan),
                ..SessionFilter::default()
            })
            .unwrap();
        let mut map = BTreeMap::new();
        for e in page.entries {
            let parent_path = e
                .parent_id
                .map(|pid| s.get_entry(pid).unwrap().expect("parent row exists").path);
            assert!(
                map.insert(e.path.clone(), (e.kind, parent_path)).is_none(),
                "duplicate orphan row for {}",
                e.path
            );
        }
        map
    };

    let full_tree = orphan_tree(&full_session);
    let deep_tree = orphan_tree(&deep_session);
    assert_eq!(full_tree, deep_tree);
    assert_eq!(
        full_tree.get(&format!("/{}/Doomed", f.volume)),
        Some(&(EntryKind::Directory, Some(format!("/{}", f.volume))))
    );
    assert_eq!(
        full_tree.get(&format!("/{}/Doomed/Sub", f.volume)),
        Some(&(EntryKind::Directory, Some(format!("/{}/Doomed", f.volume))))
    );
    for p in &f.doomed {
        let full_path = format!("/{}/{p}", f.volume);
        let (kind, parent_path) = full_tree.get(&full_path).expect("doomed file present");
        assert_eq!(*kind, EntryKind::File);
        assert!(parent_path.is_some(), "{full_path} must be parent-linked");
    }
    // Verify summary counts match SQLite (no double-counting from upgrades).
    let stats = full_session.get_stats().unwrap();
    assert_eq!(
        full_summary.entries_found,
        stats.total_entries - stats.carved_files - 3 // exclude /$Carved, /$Carved/Photos, /$Carved/Documents
    );
}
