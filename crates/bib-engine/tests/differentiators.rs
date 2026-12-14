//! Content verification (TRIM-zeroed blocks, header checks), cross-tier deduplication
//! and the SHA-256 recovery manifest, end to end on synthetic APFS disks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_engine::verify::verify_deleted;
use bib_engine::{
    deduplicate, default_registry, export_entries, verify_entry_content, ContentStatus,
    ExportOptions, RecoveryContext, ScanConfig, ScanMode, ScanSession, ScanStatus, Scanner,
    SessionFilter, Source, MANIFEST_NAME, REPORT_NAME,
};
use bib_fs::{EntryKind, EntrySource};
use common::{png, sha256};

const VOL: &str = "Verify";

fn jpeg(seed: u64, len: usize) -> Vec<u8> {
    let mut v = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
    v.extend(random_bytes(seed, len));
    v.extend_from_slice(b"\xFF\xD9");
    v
}

struct Disk {
    image: Vec<u8>,
    trimmed: Vec<u8>,
    survivor: Vec<u8>,
    readme: Vec<u8>,
}

/// `Photos/trimmed.jpg` and `Photos/survivor.png` exist at xid 1 and are deleted at
/// xid 2; afterwards the blocks of `trimmed.jpg` are zeroed, as an SSD does after TRIM.
/// Live: `Docs/readme.txt`, and `Docs/fake.pdf` whose bytes are not a PDF.
fn disk() -> Disk {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, VOL, true);
    v.keep_omap_history = true;
    let readme = b"Read me: this file stays.\n".repeat(300);
    v.add_file(&mut cb, "Docs/readme.txt", &readme, Layout::Contiguous);
    v.add_file(
        &mut cb,
        "Docs/fake.pdf",
        &random_bytes(7, 9000),
        Layout::Contiguous,
    );
    let trimmed = jpeg(1, 20_000);
    let survivor = png(2, 15_000);
    v.add_file(&mut cb, "Photos/trimmed.jpg", &trimmed, Layout::Contiguous);
    v.add_file(
        &mut cb,
        "Photos/survivor.png",
        &survivor,
        Layout::Contiguous,
    );
    let trimmed_extents = v.file_extents("Photos/trimmed.jpg");
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Photos");
    cb.commit(&mut [&mut v]);
    for e in trimmed_extents {
        cb.write_at_block(e.phys, &vec![0u8; e.len as usize]);
    }
    let image =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Verify-Disk-0001", *b"Verify-Part-0001");
    Disk {
        image,
        trimmed,
        survivor,
        readme,
    }
}

fn scanned(dir: &Path, mode: ScanMode) -> (RecoveryContext, Disk) {
    let d = disk();
    let images = dir.join("images");
    std::fs::create_dir_all(&images).unwrap();
    let img = images.join("verify.img");
    std::fs::write(&img, &d.image).unwrap();
    let source = Source::open(&img).unwrap();
    let mut session = ScanSession::create(dir.join("verify.bibscan")).unwrap();
    let summary = Scanner::with_default_drivers()
        .run(
            &source,
            &ScanConfig {
                mode,
                ..ScanConfig::default()
            },
            &mut session,
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(summary.status, ScanStatus::Completed, "{:?}", summary.error);
    let ctx = RecoveryContext::with_source(&default_registry(), session, source, None).unwrap();
    (ctx, d)
}

fn by_name(ctx: &RecoveryContext, name: &str) -> Vec<bib_engine::SessionEntry> {
    ctx.session()
        .query_entries(&SessionFilter {
            search: Some(name.into()),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap()
        .entries
        .into_iter()
        .filter(|e| e.name == name)
        .collect()
}

#[test]
fn trimmed_blocks_and_header_mismatches_are_detected() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, d) = scanned(tmp.path(), ScanMode::DeepMetadata);

    let trimmed = by_name(&ctx, "trimmed.jpg");
    assert!(!trimmed.is_empty());
    assert!(trimmed.iter().all(|e| e.deleted));
    for e in &trimmed {
        assert_eq!(e.size, d.trimmed.len() as u64);
        assert_eq!(verify_entry_content(&ctx, e), ContentStatus::ZeroedTrim);
    }
    let survivor = &by_name(&ctx, "survivor.png")[0];
    assert!(survivor.deleted);
    assert_eq!(
        ctx.read_entry_range(survivor.id, 0, d.survivor.len())
            .unwrap(),
        d.survivor
    );
    assert_eq!(
        verify_entry_content(&ctx, survivor),
        ContentStatus::Verified
    );
    let readme = &by_name(&ctx, "readme.txt")[0];
    assert_eq!(readme.size, d.readme.len() as u64);
    assert_eq!(verify_entry_content(&ctx, readme), ContentStatus::Verified);
    let fake = &by_name(&ctx, "fake.pdf")[0];
    assert_eq!(
        verify_entry_content(&ctx, fake),
        ContentStatus::HeaderMismatch
    );
    let folder = ctx
        .session()
        .query_entries(&SessionFilter {
            kind: Some(EntryKind::Directory),
            ..SessionFilter::default()
        })
        .unwrap()
        .entries
        .remove(0);
    assert_eq!(
        verify_entry_content(&ctx, &folder),
        ContentStatus::Unchecked
    );

    // Recorded in the session for every deleted file.
    let report = verify_deleted(&ctx, u64::MAX, &|| false).unwrap();
    assert!(report.checked >= 2);
    assert!(report.zeroed >= 1);
    assert!(report.verified >= 1);
    assert_eq!(
        ctx.session().content_status(trimmed[0].id).unwrap(),
        Some(ContentStatus::ZeroedTrim)
    );
    let details = ctx.session().entry_details(survivor.id).unwrap().unwrap();
    assert_eq!(details.content_status, Some(ContentStatus::Verified));
    assert!(!details.extents.is_empty());
    assert!(details.fs_meta.get("inode").is_some());
    let counts = ctx.session().content_status_counts().unwrap();
    assert!(counts["zeroed_trim"] >= 1);
    // A limit is honoured.
    assert_eq!(verify_deleted(&ctx, 1, &|| false).unwrap().checked, 1);
}

#[test]
fn carved_copies_of_recovered_files_are_deduplicated() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, d) = scanned(tmp.path(), ScanMode::FullWithCarve);
    let carved = ctx
        .session()
        .query_entries(&SessionFilter {
            source: Some(EntrySource::RawCarved),
            kind: Some(EntryKind::File),
            ..SessionFilter::default()
        })
        .unwrap();
    // The deleted PNG is found twice: from checkpoint metadata and by carving, at the
    // same offset with the same size.
    let meta_png = by_name(&ctx, "survivor.png")
        .into_iter()
        .find(|e| !e.is_carved())
        .unwrap();
    assert_eq!(meta_png.source, EntrySource::DeletedCheckpoint);
    let first = ctx
        .session()
        .entry_details(meta_png.id)
        .unwrap()
        .unwrap()
        .extents[0];
    let hit = carved
        .entries
        .iter()
        .find(|e| e.carved.as_ref().unwrap().offset == first.phys_offset.unwrap())
        .expect("the deleted PNG is carved too");
    assert_eq!(hit.size, d.survivor.len() as u64);
    // The zeroed JPEG has no header left, so carving cannot find it.
    assert!(carved
        .entries
        .iter()
        .all(|e| e.extension.as_deref() != Some("jpg")));

    let report = deduplicate(&ctx).unwrap();
    assert!(report.fingerprinted >= 2);
    assert!(report.duplicates >= 1);
    assert_eq!(
        ctx.session().duplicate_of(hit.id).unwrap(),
        Some(meta_png.id)
    );
    assert_eq!(ctx.session().duplicate_of(meta_png.id).unwrap(), None);
    // Every link points at an entry of a better (or carved-free) tier, never at itself.
    let links = ctx.session().duplicate_links().unwrap();
    for (dup, canonical) in &links {
        assert_ne!(dup, canonical);
        let dup_e = ctx.session().get_entry(*dup).unwrap().unwrap();
        let can_e = ctx.session().get_entry(*canonical).unwrap().unwrap();
        assert_eq!(dup_e.size, can_e.size);
        assert!(
            bib_engine::dedup::tier_rank(can_e.source)
                <= bib_engine::dedup::tier_rank(dup_e.source)
        );
    }
    // The deduplicated view hides every flagged entry; the full view keeps them.
    let all = ctx
        .session()
        .query_entries(&SessionFilter {
            kind: Some(EntryKind::File),
            limit: 10_000,
            ..SessionFilter::default()
        })
        .unwrap();
    let clean = ctx
        .session()
        .query_entries(&SessionFilter {
            kind: Some(EntryKind::File),
            hide_duplicates: true,
            limit: 10_000,
            ..SessionFilter::default()
        })
        .unwrap();
    assert!(clean.total < all.total);
    assert!(clean.entries.iter().all(|e| !links.contains_key(&e.id)));
    // Running again is idempotent.
    let again = deduplicate(&ctx).unwrap();
    assert_eq!(again.duplicates, report.duplicates);
}

#[test]
fn metadata_only_dedup_needs_no_reads_and_keeps_unique_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, _) = scanned(tmp.path(), ScanMode::FullWithCarve);
    let report = bib_engine::deduplicate_session(ctx.session()).unwrap();
    assert_eq!(report.fingerprinted, 0);
    assert!(report.duplicates >= 1);
    // Files found once are never flagged.
    for name in ["readme.txt", "fake.pdf", "trimmed.jpg"] {
        for e in by_name(&ctx, name) {
            assert_eq!(ctx.session().duplicate_of(e.id).unwrap(), None, "{name}");
        }
    }
}

#[test]
fn export_writes_a_verifiable_manifest_and_report() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, d) = scanned(tmp.path(), ScanMode::DeepMetadata);
    let survivor = by_name(&ctx, "survivor.png")[0].id;
    let readme = by_name(&ctx, "readme.txt")[0].id;
    let out = tmp.path().join("recovered");
    let report = export_entries(
        &ctx,
        &[survivor, readme],
        &out,
        &ExportOptions {
            write_manifest: true,
            ..ExportOptions::default()
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.files_recovered, 2);
    assert_eq!(report.files.len(), 2);

    let manifest = std::fs::read_to_string(out.join(MANIFEST_NAME)).unwrap();
    let lines: BTreeMap<String, String> = manifest
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let (h, p) = l.split_once("  ").unwrap();
            (p.to_string(), h.to_string())
        })
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines["survivor.png"], sha256(&d.survivor));
    assert_eq!(lines["readme.txt"], sha256(&d.readme));
    // Byte-for-byte: the manifest matches the files on disk.
    for (p, h) in &lines {
        assert_eq!(&sha256(&std::fs::read(out.join(p)).unwrap()), h);
    }
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(REPORT_NAME)).unwrap()).unwrap();
    assert_eq!(json["files_recovered"], 2);
    assert_eq!(json["files"].as_array().unwrap().len(), 2);
    assert_eq!(json["tool"], "BringItBack");
    assert!(report.manifest_path.unwrap().ends_with(MANIFEST_NAME));

    // Without the option nothing extra is written; a second manifest never replaces a
    // recovered file of the same name.
    let plain = tmp.path().join("plain");
    export_entries(
        &ctx,
        &[readme],
        &plain,
        &ExportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert!(!plain.join(MANIFEST_NAME).exists());
    std::fs::write(out.join(REPORT_NAME), b"user file").unwrap();
    let again = export_entries(
        &ctx,
        &[readme],
        &out,
        &ExportOptions {
            write_manifest: true,
            ..ExportOptions::default()
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(std::fs::read(out.join(REPORT_NAME)).unwrap(), b"user file");
    assert!(again
        .report_path
        .unwrap()
        .ends_with("recovery-report (1).json"));
}

#[test]
fn sessions_can_be_saved_while_open() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, _) = scanned(tmp.path(), ScanMode::FastOnly);
    let copy = tmp.path().join("copy.bibscan");
    ctx.session().save_copy(&copy).unwrap();
    assert!(ScanSession::is_session_file(&copy));
    assert!(ctx.session().save_copy(&copy).is_err());
    let reopened = ScanSession::open(&copy).unwrap();
    assert_eq!(
        reopened.get_stats().unwrap().total_entries,
        ctx.session().get_stats().unwrap().total_entries
    );
    let first = reopened.entries_after(0, 5).unwrap();
    assert!(!first.is_empty() && first.len() <= 5);
    assert!(first.windows(2).all(|w| w[0].0.id < w[1].0.id));
    let ids: Vec<i64> = first.iter().map(|e| e.0.id).chain([i64::MAX]).collect();
    assert_eq!(reopened.entries_by_ids(&ids).unwrap().len(), first.len());
}
