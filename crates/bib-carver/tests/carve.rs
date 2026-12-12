//! End-to-end carving tests over synthetic disks.

mod common;

use std::sync::Arc;

use bib_carver::{
    CarveConfig, CarvedFile, Carver, CategorySet, Confidence, ExtentIndex, ExtentRange,
    FileCategory, OverlapPolicy, SignatureKind,
};
use common::*;

const DISK: usize = 8 << 20;

fn payloads(rng: &mut Rng) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    vec![
        ("jpeg with exif thumbnail", "jpg", jpeg(rng)),
        ("png", "png", png(rng)),
        ("gif", "gif", gif(rng)),
        ("webp", "webp", webp(rng)),
        ("bmp", "bmp", bmp(rng)),
        ("tiff", "tif", tiff(rng, None)),
        ("nikon raw", "nef", tiff(rng, Some("NIKON CORPORATION"))),
        ("heic", "heic", heic(rng, b"heic", &[b"mif1", b"heic"])),
        (
            "heif mif1 major",
            "heic",
            heic(rng, b"mif1", &[b"mif1", b"heic"]),
        ),
        ("avif", "avif", heic(rng, b"avif", &[b"avif", b"mif1"])),
        ("mp4", "mp4", mp4(rng, b"isom", &[b"vide", b"soun"])),
        ("mp4 largesize mdat", "mp4", mp4_largesize(rng)),
        ("m4v", "m4v", mp4(rng, b"M4V ", &[b"vide"])),
        ("m4a brand", "m4a", mp4(rng, b"M4A ", &[b"soun"])),
        ("audio-only isom", "m4a", mp4(rng, b"isom", &[b"soun"])),
        ("mov with ftyp", "mov", mov(rng, true)),
        ("mov without ftyp", "mov", mov(rng, false)),
        ("mkv", "mkv", matroska(rng, "matroska")),
        ("webm", "webm", matroska(rng, "webm")),
        ("avi", "avi", avi(rng)),
        ("pdf with incremental update", "pdf", pdf(rng)),
        (
            "zip",
            "zip",
            zip_of(rng, &["readme.txt", "data/blob.bin"], false),
        ),
        (
            "zip with data descriptors",
            "zip",
            zip_of(rng, &["a.bin", "b.bin", "c.bin"], true),
        ),
        (
            "docx",
            "docx",
            zip_of(
                rng,
                &[
                    "[Content_Types].xml",
                    "_rels/.rels",
                    "word/document.xml",
                    "docProps/core.xml",
                ],
                false,
            ),
        ),
        (
            "xlsx",
            "xlsx",
            zip_of(rng, &["[Content_Types].xml", "xl/workbook.xml"], false),
        ),
        (
            "pptx",
            "pptx",
            zip_of(rng, &["[Content_Types].xml", "ppt/presentation.xml"], false),
        ),
        (
            "pages",
            "pages",
            zip_of(
                rng,
                &["Index/Document.iwa", "Metadata/Properties.plist"],
                false,
            ),
        ),
        (
            "numbers",
            "numbers",
            zip_of(
                rng,
                &["Index/Document.iwa", "Index/CalculationEngine.iwa"],
                false,
            ),
        ),
        (
            "keynote",
            "key",
            zip_of(rng, &["Index/Document.iwa", "Index/Slide-1234.iwa"], false),
        ),
        (
            "epub",
            "epub",
            zip_of(
                rng,
                &["mimetype", "META-INF/container.xml", "OEBPS/content.opf"],
                true,
            ),
        ),
        ("rtf", "rtf", rtf(rng)),
        ("sqlite", "sqlite", sqlite(rng, 4096, 5)),
        ("sqlite 64k pages", "sqlite", sqlite(rng, 65536, 2)),
        ("flac", "flac", flac(rng)),
        ("id3 + flac", "flac", id3_flac(rng)),
        ("wav", "wav", wav(rng)),
        ("ogg vorbis", "ogg", ogg(rng, false)),
        ("ogg opus", "opus", ogg(rng, true)),
        ("mp3", "mp3", mp3(rng)),
        ("olympus raw", "orf", tiff_flavour(rng, b"IIRO")),
        ("panasonic raw", "rw2", tiff_flavour(rng, b"IIU\0")),
        ("fuji raw", "raf", raf(rng)),
        ("canon cr3", "cr3", cr3(rng)),
        ("photoshop rle", "psd", psd(rng, false)),
        ("photoshop large raw", "psb", psd(rng, true)),
        ("openexr scanline", "exr", exr(rng, false)),
        ("openexr tiled", "exr", exr(rng, true)),
        ("7-zip", "7z", sevenz(rng)),
        ("rar4", "rar", rar4(rng)),
        ("rar5", "rar", rar5(rng)),
        ("gzip two members", "gz", gzip(rng)),
        ("zstd frames", "zst", zstd(rng)),
        ("xz", "xz", xz(rng)),
        ("bzip2", "bz2", bzip2(rng)),
        ("tar", "tar", tar(rng)),
        ("binary plist", "plist", bplist()),
        ("outlook pst", "pst", pst(rng)),
        ("word 97", "doc", ole2(rng, "WordDocument")),
        ("excel 97", "xls", ole2(rng, "Workbook")),
        ("powerpoint 97", "ppt", ole2(rng, "PowerPoint Document")),
        ("outlook msg", "msg", ole2(rng, "__substg1.0_0037001F")),
        ("generic ole", "ole", ole2(rng, "Contents")),
        ("keepass", "kdbx", kdbx(rng)),
        ("pgp message", "gpg", pgp_message(rng)),
        ("pgp public key", "gpg", pgp_public_key(rng)),
        ("pgp armor", "asc", pgp_armor(rng)),
        ("blender", "blend", blend(rng)),
        ("fl studio", "flp", flp(rng)),
        ("ableton live set", "als", als(rng)),
        (
            "procreate",
            "procreate",
            zip_of(
                rng,
                &[
                    "Document.archive",
                    "QuickLook/Thumbnail.png",
                    "7A1C2B/0~0.chunk",
                ],
                false,
            ),
        ),
        (
            "sketch",
            "sketch",
            zip_of(
                rng,
                &["document.json", "meta.json", "user.json", "pages/A1.json"],
                false,
            ),
        ),
    ]
}

fn build(seed: u64) -> (Vec<u8>, Vec<Expected>) {
    let mut rng = Rng::new(seed);
    let p = payloads(&mut rng);
    layout(&mut rng, DISK, p)
}

fn assert_matches(found: &[CarvedFile], expected: &[Expected]) {
    for e in expected {
        let hit = found.iter().find(|h| h.offset == e.offset);
        let Some(hit) = hit else {
            panic!("{} at {} not found; got {:#?}", e.name, e.offset, found);
        };
        assert_eq!(hit.size, e.len, "size of {}", e.name);
        assert_eq!(hit.extension, e.ext, "extension of {}", e.name);
        assert!(hit.size_validated, "{} not validated: {hit:?}", e.name);
        assert!(
            hit.confidence >= Confidence::Medium,
            "{} low confidence: {hit:?}",
            e.name
        );
    }
    let extra: Vec<_> = found
        .iter()
        .filter(|h| !expected.iter().any(|e| e.offset == h.offset))
        .collect();
    assert!(extra.is_empty(), "false positives: {extra:#?}");
}

#[test]
fn carves_every_format_with_exact_offsets_and_sizes() {
    let (disk, expected) = build(0xC0FFEE);
    let found = Carver::new()
        .carve(disk.as_slice(), &CarveConfig::default())
        .unwrap();
    assert_matches(&found, &expected);
    assert_eq!(found.len(), expected.len());

    let category = |ext: &str| found.iter().find(|h| h.extension == ext).unwrap().category;
    assert_eq!(category("jpg"), FileCategory::Photo);
    assert_eq!(category("nef"), FileCategory::Photo);
    assert_eq!(category("mov"), FileCategory::Video);
    assert_eq!(category("m4a"), FileCategory::Audio);
    assert_eq!(category("docx"), FileCategory::Document);
    assert_eq!(category("pages"), FileCategory::Document);
    assert_eq!(category("zip"), FileCategory::Archive);
    assert_eq!(category("sqlite"), FileCategory::Database);
    assert_eq!(category("ogg"), FileCategory::Audio);
    let jpg = found.iter().find(|h| h.extension == "jpg").unwrap();
    assert_eq!(jpg.mime_type, "image/jpeg");
    assert_eq!(jpg.kind, SignatureKind::Jpeg);
    assert_eq!(jpg.confidence, Confidence::High);
    assert_eq!(
        jpg.suggested_name,
        format!("carved_{:012x}.jpg", jpg.offset)
    );
    let pdf = found.iter().find(|h| h.extension == "pdf").unwrap();
    assert_eq!(pdf.confidence, Confidence::High);
    for (i, h) in found.iter().enumerate() {
        assert_eq!(h.id, i as u64);
        assert!(!h.overlaps_known_extent);
    }
}

#[test]
fn results_are_identical_through_a_file_reader() {
    let (disk, expected) = build(7);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("file-reader-test");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("disk.img");
    std::fs::write(&path, &disk).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let config = CarveConfig {
        read_chunk_size: 300_000, // not a multiple of the block size
        ..CarveConfig::default()
    };
    let from_file = Carver::new().carve(&file, &config).unwrap();
    let from_slice = Carver::new().carve(disk.as_slice(), &config).unwrap();
    drop(file);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(from_file, from_slice);
    assert_matches(&from_file, &expected);
}

#[test]
fn results_are_identical_through_bib_io_block_devices() {
    use bib_carver::DeviceSource;
    use bib_io::{BlockDevice, MemoryBlockDevice, SliceBlockDevice};
    use std::sync::Arc;

    let (disk, expected) = build(11);
    let config = CarveConfig::default();
    let from_slice = Carver::new().carve(disk.as_slice(), &config).unwrap();
    // Through `dyn BlockDevice` (as the engine holds devices).
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(disk.clone()));
    let from_dyn = Carver::new().carve(&dev, &config).unwrap();
    assert_eq!(from_dyn, from_slice);
    // Through a concrete device adapter, offset by a partition slice.
    let mut padded = vec![0u8; 1 << 20];
    padded.extend_from_slice(&disk);
    let part = SliceBlockDevice::new(MemoryBlockDevice::new(padded), 1 << 20, disk.len() as u64);
    let from_adapter = Carver::new().carve(&DeviceSource(part), &config).unwrap();
    assert_eq!(from_adapter, from_slice);
    assert_matches(&from_dyn, &expected);
}

#[test]
fn streaming_delivers_hits_in_order_before_the_scan_finishes() {
    #[derive(Debug)]
    enum Event {
        Hit(u64, u64),
        Progress(u64),
    }
    let (disk, expected) = build(11);
    let config = CarveConfig {
        read_chunk_size: 128 * 1024,
        ..CarveConfig::default()
    };
    let events = std::cell::RefCell::new(Vec::new());
    let mut hits = 0;
    let summary = Carver::new()
        .carve_stream(
            disk.as_slice(),
            &config,
            |h| {
                hits += 1;
                events.borrow_mut().push(Event::Hit(h.id, h.offset));
            },
            |p| {
                assert_eq!(p.total_bytes, disk.len() as u64);
                events.borrow_mut().push(Event::Progress(p.bytes_scanned));
            },
        )
        .unwrap();
    let events = events.into_inner();
    assert_eq!(hits, expected.len());
    assert_eq!(summary.files_found, expected.len() as u64);
    assert_eq!(summary.bytes_scanned, disk.len() as u64);
    assert!(!summary.cancelled);

    let mut last_progress = 0;
    let mut last_offset = None;
    let mut next_id = 0;
    let mut pending: Vec<u64> = Vec::new();
    for e in &events {
        match *e {
            Event::Hit(id, offset) => {
                assert_eq!(id, next_id);
                next_id += 1;
                assert!(last_offset.is_none_or(|o| offset > o), "out of order");
                last_offset = Some(offset);
                // Delivered while its chunk is being scanned, not afterwards.
                assert!(offset >= last_progress);
                pending.push(offset);
            }
            Event::Progress(p) => {
                assert!(p >= last_progress);
                for o in pending.drain(..) {
                    assert!(o < p, "hit at {o} reported after progress {p}");
                }
                last_progress = p;
            }
        }
    }
    let progress_events = events
        .iter()
        .filter(|e| matches!(e, Event::Progress(_)))
        .count();
    assert!(progress_events > 10);
    // The first hit arrives long before the scan completes.
    let first_hit = events
        .iter()
        .position(|e| matches!(e, Event::Hit(..)))
        .unwrap();
    assert!(first_hit < events.len() / 2);
}

#[test]
fn stop_flag_cancels_from_a_callback() {
    let (disk, _) = build(3);
    let config = CarveConfig {
        read_chunk_size: 64 * 1024,
        ..CarveConfig::default()
    };
    let flag = Arc::clone(&config.stop_flag);
    let mut found = Vec::new();
    let summary = Carver::new()
        .carve_stream(
            disk.as_slice(),
            &config,
            |h| {
                found.push(h);
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            },
            |_| {},
        )
        .unwrap();
    assert!(summary.cancelled);
    assert_eq!(found.len(), 1);
    assert_eq!(summary.files_found, 1);
    assert!(summary.bytes_scanned < summary.total_bytes);
}

#[test]
fn stop_flag_cancels_before_and_during_progress() {
    let (disk, _) = build(3);
    let config = CarveConfig::default();
    config.request_stop();
    let mut found = 0;
    let summary = Carver::new()
        .carve_stream(disk.as_slice(), &config, |_| found += 1, |_| {})
        .unwrap();
    assert!(summary.cancelled);
    assert_eq!(found, 0);
    assert_eq!(summary.bytes_scanned, 0);

    let config = CarveConfig {
        read_chunk_size: 256 * 1024,
        ..CarveConfig::default()
    };
    let mut progress_calls = 0;
    let summary = Carver::new()
        .carve_stream(
            disk.as_slice(),
            &config,
            |_| {},
            |_| {
                progress_calls += 1;
                config.request_stop();
            },
        )
        .unwrap();
    assert!(summary.cancelled);
    // The first chunk may end past its nominal end when a carved file crosses
    // the boundary and is skipped.
    assert!(summary.bytes_scanned >= 256 * 1024);
    assert!(summary.bytes_scanned < summary.total_bytes);
    assert_eq!(progress_calls, 2); // first chunk + final report
}

#[test]
fn known_extents_flag_and_filter_overlapping_hits() {
    let (disk, expected) = build(21);
    let jpg = expected.iter().find(|e| e.ext == "jpg").unwrap();
    let png = expected.iter().find(|e| e.ext == "png").unwrap();
    let index = Arc::new(ExtentIndex::new([
        // Whole JPEG, split over two adjacent extents.
        ExtentRange::new(jpg.offset, jpg.len / 2),
        ExtentRange::new(jpg.offset + jpg.len / 2, jpg.len - jpg.len / 2),
        // First half of the PNG.
        ExtentRange::new(png.offset, png.len / 2),
    ]));
    assert_eq!(index.len(), 2);

    let mut config = CarveConfig {
        known_extents: Some(Arc::clone(&index)),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), expected.len());
    for h in &found {
        if h.offset == jpg.offset {
            assert!(h.overlaps_known_extent);
            assert_eq!(h.known_extent_overlap_bytes, jpg.len);
            assert_eq!(h.known_extent_overlap_fraction(), 1.0);
        } else if h.offset == png.offset {
            assert!(h.overlaps_known_extent);
            assert_eq!(h.known_extent_overlap_bytes, png.len / 2);
        } else {
            assert!(!h.overlaps_known_extent, "{h:?}");
            assert_eq!(h.known_extent_overlap_bytes, 0);
        }
    }

    config.overlap_policy = OverlapPolicy::ExcludeAny;
    let mut found = Vec::new();
    let summary = Carver::new()
        .carve_stream(disk.as_slice(), &config, |h| found.push(h), |_| {})
        .unwrap();
    assert_eq!(found.len(), expected.len() - 2);
    assert_eq!(summary.files_filtered, 2);
    assert!(found.iter().all(|h| !h.overlaps_known_extent));

    config.overlap_policy = OverlapPolicy::ExcludeAtLeast(0.9);
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), expected.len() - 1);
    assert!(found.iter().any(|h| h.offset == png.offset));
    assert!(!found.iter().any(|h| h.offset == jpg.offset));
}

#[test]
fn category_filter_limits_results() {
    let (disk, expected) = build(5);
    let config = CarveConfig {
        enabled_categories: CategorySet::empty().with(FileCategory::Photo),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert!(!found.is_empty());
    assert!(found.iter().all(|h| h.category == FileCategory::Photo));
    let photos = expected
        .iter()
        .filter(|e| {
            matches!(
                e.ext,
                "jpg"
                    | "png"
                    | "gif"
                    | "webp"
                    | "bmp"
                    | "tif"
                    | "nef"
                    | "heic"
                    | "avif"
                    | "orf"
                    | "rw2"
                    | "raf"
                    | "cr3"
                    | "psd"
                    | "psb"
                    | "exr"
                    | "procreate"
            )
        })
        .count();
    assert_eq!(found.len(), photos);
}

#[test]
fn unaligned_scan_finds_embedded_files() {
    let mut rng = Rng::new(99);
    let mut disk = rng.bytes(2 << 20);
    let png_data = png(&mut rng);
    let zip_data = zip_of(&mut rng, &["word/document.xml"], false);
    let png_at = 4096 * 10 + 123;
    let zip_at = 4096 * 40 + 7;
    disk[png_at..png_at + png_data.len()].copy_from_slice(&png_data);
    disk[zip_at..zip_at + zip_data.len()].copy_from_slice(&zip_data);

    let aligned = Carver::new()
        .carve(disk.as_slice(), &CarveConfig::default())
        .unwrap();
    assert!(aligned.is_empty(), "{aligned:?}");

    let config = CarveConfig {
        scan_unaligned: true,
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(
        (found[0].offset, found[0].size),
        (png_at as u64, png_data.len() as u64)
    );
    assert_eq!(found[0].extension, "png");
    assert_eq!(
        (found[1].offset, found[1].size),
        (zip_at as u64, zip_data.len() as u64)
    );
    assert_eq!(found[1].extension, "docx");
}

#[test]
fn unaligned_scan_skips_embedded_thumbnails() {
    let mut rng = Rng::new(4);
    let mut disk = vec![0u8; 1 << 20];
    let data = jpeg(&mut rng);
    disk[8192..8192 + data.len()].copy_from_slice(&data);
    let config = CarveConfig {
        scan_unaligned: true,
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].size, data.len() as u64);

    // Without region skipping, the EXIF thumbnail is reported on its own.
    let config = CarveConfig {
        skip_carved_regions: false,
        ..config
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[1].offset > found[0].offset && found[1].end() < found[0].end());
}

#[test]
fn max_size_clamps_and_marks_unvalidated() {
    let mut rng = Rng::new(8);
    let mut disk = vec![0u8; 256 * 1024];
    let data = pdf(&mut rng);
    disk[4096..4096 + data.len()].copy_from_slice(&data);
    let mut config = CarveConfig::default();
    config.set_max_file_size(SignatureKind::Pdf, 2000);
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].size, 2000);
    assert!(!found[0].size_validated);
    assert_eq!(found[0].confidence, Confidence::Low);
}

#[test]
fn scan_range_limits_candidates() {
    let (disk, expected) = build(13);
    let start = expected[5].offset;
    let end = expected[10].offset + 1;
    let config = CarveConfig {
        start_offset: start - 100,
        end_offset: Some(end),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    let offsets: Vec<u64> = found.iter().map(|h| h.offset).collect();
    let want: Vec<u64> = expected[5..=10].iter().map(|e| e.offset).collect();
    assert_eq!(offsets, want);
    // Files may extend beyond the scan range.
    assert_eq!(found.last().unwrap().size, expected[10].len);
}

#[test]
fn text_heuristic_is_opt_in() {
    let mut disk = Rng::new(1).bytes(64 * 1024);
    let json =
        r#"{"name": "APFS Rescue", "files": [1, 2, 3], "nested": {"ok": true}, "note": "café ☃"}"#
            .as_bytes();
    let md =
        "# Recovery notes\n\nSome *markdown* text with UTF-8: café, ☃.\n\n## Steps\n- one\n- two\n";
    disk[4096..8192].fill(0);
    disk[4096..4096 + json.len()].copy_from_slice(json);
    disk[16384..20480].fill(0);
    disk[16384..16384 + md.len()].copy_from_slice(md.as_bytes());

    let found = Carver::new()
        .carve(disk.as_slice(), &CarveConfig::default())
        .unwrap();
    assert!(found.is_empty());

    let config = CarveConfig {
        enabled_categories: CategorySet::all(),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(
        (found[0].offset, found[0].size, found[0].extension),
        (4096, json.len() as u64, "json")
    );
    assert_eq!(
        (found[1].offset, found[1].size, found[1].extension),
        (16384, md.len() as u64, "md")
    );
    assert!(found.iter().all(|h| h.category == FileCategory::Text
        && h.confidence == Confidence::Low
        && h.size_validated));
}

#[test]
fn email_is_opt_in_and_extends_over_its_body() {
    let mut disk = Rng::new(2).bytes(64 * 1024);
    let mail = eml();
    disk[8192..12288].fill(0);
    disk[8192..8192 + mail.len()].copy_from_slice(&mail);
    let mut mbox = b"From alice@example.com Mon Jan  1 10:00:00 2024\n".to_vec();
    mbox.extend(mail.iter().filter(|&&b| b != b'\r'));
    mbox.extend_from_slice(b"\nFrom bob@example.org Tue Jan  2 10:00:00 2024\nFrom: Bob <bob@example.org>\nTo: a@example.com\nSubject: Re\nDate: Tue, 2 Jan 2024\n\nThanks!\n");
    disk[20480..24576].fill(0);
    disk[20480..20480 + mbox.len()].copy_from_slice(&mbox);

    let found = Carver::new()
        .carve(disk.as_slice(), &CarveConfig::default())
        .unwrap();
    assert!(found.is_empty(), "{found:#?}");
    let config = CarveConfig {
        enabled_categories: CategorySet::all(),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(
        (found[0].offset, found[0].size, found[0].extension),
        (8192, mail.len() as u64, "eml")
    );
    assert_eq!(found[0].kind, SignatureKind::Email);
    assert_eq!(
        (found[1].offset, found[1].size, found[1].extension),
        (20480, mbox.len() as u64, "mbox")
    );
}

#[test]
fn new_formats_report_kinds_and_mime_types() {
    let (disk, _) = build(0xBEEF);
    let found = Carver::new()
        .carve(disk.as_slice(), &CarveConfig::default())
        .unwrap();
    let get = |ext: &str| found.iter().find(|h| h.extension == ext).unwrap();
    assert_eq!(get("raf").kind, SignatureKind::Raf);
    assert_eq!(get("orf").kind, SignatureKind::Tiff);
    assert_eq!(get("rw2").mime_type, "image/x-panasonic-rw2");
    assert_eq!(get("cr3").mime_type, "image/x-canon-cr3");
    assert_eq!(get("cr3").category, FileCategory::Photo);
    assert_eq!(get("psd").kind, SignatureKind::Psd);
    assert_eq!(get("exr").kind, SignatureKind::Exr);
    assert_eq!(get("7z").kind, SignatureKind::SevenZip);
    assert_eq!(get("7z").confidence, Confidence::High);
    assert_eq!(get("rar").category, FileCategory::Archive);
    assert_eq!(get("gz").confidence, Confidence::High);
    assert_eq!(get("zst").kind, SignatureKind::Zstd);
    assert_eq!(get("xz").kind, SignatureKind::Xz);
    assert_eq!(get("bz2").confidence, Confidence::High);
    assert_eq!(get("tar").kind, SignatureKind::Tar);
    assert_eq!(get("plist").kind, SignatureKind::Bplist);
    assert_eq!(get("pst").category, FileCategory::Document);
    assert_eq!(get("doc").mime_type, "application/msword");
    assert_eq!(get("msg").kind, SignatureKind::Ole2);
    assert_eq!(get("kdbx").category, FileCategory::Database);
    assert_eq!(get("gpg").kind, SignatureKind::Pgp);
    assert_eq!(get("asc").mime_type, "application/pgp-encrypted");
    assert_eq!(get("blend").kind, SignatureKind::Blend);
    assert_eq!(get("blend").confidence, Confidence::High);
    assert_eq!(get("flp").kind, SignatureKind::Flp);
    assert_eq!(get("flp").category, FileCategory::Audio);
    assert_eq!(get("als").kind, SignatureKind::Gzip);
    assert_eq!(get("als").category, FileCategory::Audio);
    assert_eq!(get("procreate").category, FileCategory::Photo);
    assert_eq!(get("sketch").kind, SignatureKind::Zip);
}

/// A disk densely packed with plausible headers of the newer signatures
/// (each followed by garbage) must cost a bounded number of bytes read per
/// byte scanned: validators may not walk far for every false header.
#[test]
fn dense_false_positive_headers_stay_linear() {
    use bib_carver::ReadAt;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Counting<'a>(&'a [u8], AtomicU64);
    impl ReadAt for Counting<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read_at(offset, buf)?;
            self.1.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
    }

    let fakes: Vec<Vec<u8>> = vec![
        b"BLENDER-v405REND\x10\0\0\0".to_vec(),
        {
            // FLdt claims 32 MiB of (garbage) events.
            let mut f = b"FLhd\x06\0\0\0\0\0\x0c\0\x60\0FLdt".to_vec();
            f.extend_from_slice(&(32u32 << 20).to_le_bytes());
            f.push(5);
            f
        },
        b"RIFF\xf0\xff\xff\x00WEBPVP8X\x0a\0\0\0\x10\0\0\0".to_vec(),
        b"\0\0\0\x18ftypcrx \0\0\0\x01crx isom\xff\xff\xff\xffmdat".to_vec(),
        b"II*\0\x10\0\0\0CR\x02\0\x08\0\0\0".to_vec(),
        b"PK\x03\x04\x14\0\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x10\0\0\0Document.archive".to_vec(),
        b"Received: from x by y; Mon, 1 Jan 2024 10:00:00 +0000\nFrom: a@b\nTo: c@d\nDate: Mon, 1 Jan 2024\nSubject: s\n\n".to_vec(),
    ];
    for (size, unaligned) in [(64usize << 20, false), (8 << 20, true)] {
        let mut disk = Rng::new(size as u64).bytes(size);
        let mut at = 0;
        let mut k = 0;
        while at + 512 < size {
            let f = &fakes[k % fakes.len()];
            disk[at..at + f.len()].copy_from_slice(f);
            at += if unaligned { 1024 + 3 } else { 4096 };
            k += 1;
        }
        let config = CarveConfig {
            enabled_categories: CategorySet::all(),
            scan_unaligned: unaligned,
            ..CarveConfig::default()
        };
        let src = Counting(&disk, AtomicU64::new(0));
        Carver::new()
            .carve_stream(&src, &config, |_| {}, |_| {})
            .unwrap();
        let read = src.1.load(Ordering::Relaxed);
        assert!(
            read <= 16 * size as u64,
            "{read} bytes read for a {size}-byte scan (unaligned: {unaligned})"
        );
    }
}

#[test]
fn random_noise_produces_no_hits() {
    let disk = Rng::new(0xDEAD_BEEF).bytes(4 << 20);
    let config = CarveConfig {
        enabled_categories: CategorySet::all(),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    let zeros = vec![0u8; 1 << 20];
    assert!(
        Carver::new()
            .carve(zeros.as_slice(), &config)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn truncated_and_corrupted_payloads_never_panic() {
    let mut rng = Rng::new(31337);
    let all = payloads(&mut rng);
    let config = CarveConfig {
        enabled_categories: CategorySet::all(),
        ..CarveConfig::default()
    };
    let carver = Carver::new();
    for (name, _, data) in &all {
        let len = data.len();
        let mut cuts = vec![1, 2, 3, 4, 7, 8, 12, 16, 17, 31, 33, 64, 100, 200];
        cuts.extend([len / 4, len / 2, len - len / 3, len - 2, len - 1]);
        for cut in cuts.into_iter().filter(|&c| c > 0 && c < len) {
            let mut disk = vec![0u8; 4096];
            disk.extend_from_slice(&data[..cut]);
            for h in carver.carve(disk.as_slice(), &config).unwrap() {
                assert!(h.end() <= disk.len() as u64, "{name} cut {cut}: {h:?}");
                assert!(h.size > 0);
                if h.offset == 4096 && h.size_validated {
                    assert!(h.size <= cut as u64, "{name} cut {cut}: {h:?}");
                }
            }
        }
        for round in 0..20 {
            let mut corrupt = data.clone();
            for _ in 0..(1 + round) {
                let i = rng.below(len as u64) as usize;
                corrupt[i] = rng.next_u64() as u8;
            }
            // Corrupt length-like fields near the start more aggressively.
            if round % 2 == 0 {
                let i = rng.below(len.min(64) as u64) as usize;
                corrupt[i] ^= 0xFF;
            }
            let mut disk = vec![0u8; 4096];
            disk.extend_from_slice(&corrupt);
            disk.extend(rng.bytes(8192));
            for h in carver.carve(disk.as_slice(), &config).unwrap() {
                assert!(h.end() <= disk.len() as u64, "{name}: {h:?}");
            }
        }
    }
}

#[test]
fn rejects_zero_block_size_and_handles_empty_sources() {
    let config = CarveConfig {
        block_size: 0,
        ..CarveConfig::default()
    };
    assert!(Carver::new().carve(&[0u8; 10][..], &config).is_err());

    let mut progress = Vec::new();
    let summary = Carver::new()
        .carve_stream(
            &[][..],
            &CarveConfig::default(),
            |_| {},
            |p| progress.push(p),
        )
        .unwrap();
    assert_eq!(summary.total_bytes, 0);
    assert_eq!(progress.len(), 1);
    assert_eq!(progress[0].fraction(), 1.0);
}

#[test]
fn unreadable_regions_are_skipped_not_fatal() {
    use bib_carver::ReadAt;
    struct Flaky(Vec<u8>);
    impl ReadAt for Flaky {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            // Bytes [1 MiB, 1 MiB + 8 KiB) are a bad region.
            let bad = (1 << 20)..(1 << 20) + 8192;
            let end = offset + buf.len() as u64;
            if offset < bad.end && end > bad.start {
                return Err(std::io::Error::other("bad sector"));
            }
            self.0.as_slice().read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
    }
    let (disk, expected) = build(17);
    let summary = Carver::new()
        .carve_stream(&Flaky(disk), &CarveConfig::default(), |_| {}, |_| {})
        .unwrap();
    assert_eq!(summary.unreadable_bytes, 8192);
    assert!(summary.files_found as usize >= expected.len() - 2);
}

#[test]
fn aligned_carve_issues_block_aligned_reads_and_skips_live_extents() {
    use bib_carver::ReadAt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RecordingReader {
        data: Vec<u8>,
        unaligned_reads: AtomicUsize,
        skipped_region_reads: AtomicUsize,
        skip_range: (u64, u64),
    }
    impl ReadAt for RecordingReader {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = offset + buf.len() as u64;
            if offset & 4095 != 0 || (buf.len() & 4095 != 0 && end != self.len()) {
                self.unaligned_reads.fetch_add(1, Ordering::Relaxed);
            }
            if offset < self.skip_range.1 && end > self.skip_range.0 {
                self.skipped_region_reads.fetch_add(1, Ordering::Relaxed);
            }
            self.data.as_slice().read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    let (disk, expected) = build(23);
    assert!(expected.len() >= 4);
    // Mark the first 2 payloads' aligned block region as skipped (live file data).
    let skip_start = expected[0].offset;
    let skip_end = (expected[1].offset + expected[1].len).div_ceil(4096) * 4096;
    let reader = RecordingReader {
        data: disk,
        unaligned_reads: AtomicUsize::new(0),
        skipped_region_reads: AtomicUsize::new(0),
        skip_range: (skip_start, skip_end),
    };
    let skip_idx = Arc::new(ExtentIndex::new([ExtentRange::new(
        skip_start,
        skip_end - skip_start,
    )]));
    let config = CarveConfig {
        block_size: 4096,
        read_chunk_size: 64 * 1024,
        skip_extents: Some(skip_idx),
        min_io_skip_bytes: 0,
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(&reader, &config).unwrap();
    assert_eq!(
        reader.unaligned_reads.load(Ordering::Relaxed),
        0,
        "every block-aligned carver read must stay block-aligned"
    );
    assert_eq!(
        reader.skipped_region_reads.load(Ordering::Relaxed),
        0,
        "skipped live extents must not be read from disk"
    );
    assert!(
        found
            .iter()
            .all(|h| h.offset >= skip_end || h.offset < skip_start)
    );
    assert!(found.len() >= expected.len() - 2);
}

/// `carve_stream_observed` reports the same hits as `carve_stream` while handing every
/// byte of the range to the observer exactly once, in order, even where a validated hit
/// lets detection jump past the end of a read chunk.
#[test]
fn observed_carving_shows_every_byte_once_and_finds_the_same_hits() {
    let mut rng = Rng::new(77);
    let mut disk = vec![0u8; 2 << 20];
    let mut at = 4096usize;
    for (_, _, data) in payloads(&mut rng).into_iter().take(12) {
        if at + data.len() >= disk.len() {
            break;
        }
        disk[at..at + data.len()].copy_from_slice(&data);
        at = (at + data.len()).next_multiple_of(4096) + 8192;
    }
    let config = CarveConfig {
        block_size: 512,
        read_chunk_size: 16 * 1024,
        start_offset: 1024,
        ..CarveConfig::default()
    };
    let carver = Carver::new();
    let plain = carver.carve(disk.as_slice(), &config).unwrap();
    assert!(
        plain
            .iter()
            .any(|h| h.offset / 16_384 != (h.offset + h.size - 1) / 16_384),
        "the test needs a hit spanning read chunks"
    );
    let mut observed = Vec::new();
    let mut next = config.start_offset;
    let summary = carver
        .carve_stream_observed(
            disk.as_slice(),
            &config,
            |h| observed.push(h),
            |_| {},
            |offset, data| {
                assert_eq!(offset, next, "chunks must be contiguous");
                assert_eq!(data, &disk[offset as usize..offset as usize + data.len()]);
                next += data.len() as u64;
            },
        )
        .unwrap();
    assert_eq!(next, disk.len() as u64);
    assert!(!summary.cancelled);
    assert_eq!(
        summary.bytes_scanned,
        disk.len() as u64 - config.start_offset
    );
    let key = |h: &CarvedFile| (h.offset, h.size, h.kind);
    assert_eq!(
        observed.iter().map(key).collect::<Vec<_>>(),
        plain.iter().map(key).collect::<Vec<_>>()
    );
}

/// Fragmented small live extents (< 4 MiB) must be skipped in RAM without shattering
/// 8 MiB sequential disk reads into hundreds of tiny seeks, while large (>= 4 MiB)
/// live extents are still skipped completely at the I/O layer.
#[test]
fn fragmented_small_skip_extents_preserve_sequential_reads() {
    use bib_carver::ReadAt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingReader {
        data: Vec<u8>,
        read_calls: AtomicUsize,
        big_skip_reads: AtomicUsize,
        big_skip: (u64, u64),
    }
    impl ReadAt for CountingReader {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            let end = offset.saturating_add(buf.len() as u64);
            if offset < self.big_skip.1 && end > self.big_skip.0 {
                self.big_skip_reads.fetch_add(1, Ordering::Relaxed);
            }
            let start = offset as usize;
            if start >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - start);
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    let mut disk = vec![0u8; 16 << 20];
    let mut rng = Rng::new(99);
    let sample = payloads(&mut rng);
    let (_, _, jpeg) = sample
        .iter()
        .find(|(_, ext, _)| *ext == "jpg")
        .expect("jpeg payload");

    // 500 small 4 KiB live extents separated by 4 KiB gaps across the first 4 MiB,
    // plus one big 5 MiB live extent at [9 MiB, 14 MiB).
    let mut skip_ranges = Vec::new();
    for i in 0..500u64 {
        let off = i * 8192;
        skip_ranges.push(ExtentRange::new(off, 4096));
        // Put a valid JPEG inside a skipped small extent: must NOT be carved.
        if i == 10 && jpeg.len() <= 4096 {
            disk[off as usize..off as usize + jpeg.len()].copy_from_slice(jpeg);
        }
    }
    // Put a valid JPEG in a free gap between small skipped extents: MUST be carved.
    let free_off = 10 * 8192 + 4096;
    disk[free_off..free_off + jpeg.len()].copy_from_slice(jpeg);

    let big_skip = (9u64 << 20, 14u64 << 20);
    skip_ranges.push(ExtentRange::new(big_skip.0, big_skip.1 - big_skip.0));
    disk[big_skip.0 as usize..big_skip.0 as usize + jpeg.len()].copy_from_slice(jpeg);

    let reader = CountingReader {
        data: disk,
        read_calls: AtomicUsize::new(0),
        big_skip_reads: AtomicUsize::new(0),
        big_skip,
    };
    let config = CarveConfig {
        block_size: 4096,
        skip_extents: Some(Arc::new(ExtentIndex::new(skip_ranges))),
        ..CarveConfig::default()
    };
    let mut found = Vec::new();
    Carver::new()
        .carve_stream_observed_pipelined(&reader, &config, |h| found.push(h), |_| {}, |_, _| {})
        .unwrap();

    // Without the min-IO-skip threshold, 500 small extents caused >500 tiny reads;
    // with 4 MiB threshold, the whole 16 MiB disk takes ~3 sequential reads!
    let reads = reader.read_calls.load(Ordering::Relaxed);
    assert!(
        reads <= 6,
        "expected <= 6 sequential reads across fragmented live extents, got {reads}"
    );
    assert_eq!(
        reader.big_skip_reads.load(Ordering::Relaxed),
        0,
        "large (>= 4 MiB) skipped extent must not be read from disk"
    );
    assert!(
        found.iter().any(|h| h.offset == free_off as u64),
        "free-space hit between small live extents must still be carved"
    );
    assert!(
        found
            .iter()
            .all(|h| h.offset != 10 * 8192 && (h.offset < big_skip.0 || h.offset >= big_skip.1)),
        "hits inside skipped extents (small or large) must never be reported"
    );
}
