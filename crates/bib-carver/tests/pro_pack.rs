//! End-to-end tests for the Pro Pack analysis modules: RAW previews, archive
//! peeking, SQLite deleted-record carving, raw search, custom signature
//! rules and fragmented camera-video reassembly.

mod common;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bib_carver::archive_peek::{ArchiveKind, peek_archive};
use bib_carver::camera_video::{
    ReassembledReader, VideoScanOptions, export_reassembled, read_reassembled_range,
    scan_camera_videos,
};
use bib_carver::custom_rules::{compile_custom_rules, parse_custom_rules};
use bib_carver::raw_thumb::extract_raw_preview;
use bib_carver::search::{SearchOptions, SearchQuery, search_raw};
use bib_carver::sqlite_carve::{RecordSource, SqliteValue, carve_sqlite_deleted};
use bib_carver::{CarveConfig, Carver, Confidence, FileCategory, ReadAt, SignatureKind};
use common::{Rng, boxed};

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn temp_file(name: &str, data: &[u8]) -> (PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!("bib-carver-pro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(data)
        .unwrap();
    let f = std::fs::File::open(&path).unwrap();
    (path, f)
}

// ------------------------------------------------------------ raw_thumb --

/// Baseline JPEG with `fill` bytes of entropy data.
fn jpeg(rng: &mut Rng, w: u16, h: u16, fill: usize) -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
    j.extend((0..64).map(|i| i as u8 + 1));
    j.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
    j.extend_from_slice(&h.to_be_bytes());
    j.extend_from_slice(&w.to_be_bytes());
    j.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    j.extend((0..fill).map(|_| (rng.next_u64() % 0xFF) as u8));
    j.extend_from_slice(&[0xFF, 0xD9]);
    j
}

#[test]
fn raw_preview_from_a_fuji_raf_file_on_disk() {
    let mut rng = Rng::new(41);
    let preview = jpeg(&mut rng, 6240, 4160, 120_000);
    let mut raf = b"FUJIFILMCCD-RAW 0201FF129502".to_vec();
    raf.resize(0x200, 0);
    let off = raf.len() as u32;
    raf.extend_from_slice(&preview);
    raf.extend(rng.bytes(64 * 1024)); // sensor data
    raf[84..88].copy_from_slice(&off.to_be_bytes());
    raf[88..92].copy_from_slice(&(preview.len() as u32 + 64).to_be_bytes());
    let (path, file) = temp_file("photo.raf", &raf);
    let p = extract_raw_preview(&file, 16 << 20).unwrap();
    assert_eq!(p.source_format, "RAF");
    assert_eq!(p.jpeg_bytes, preview, "trimmed to the end marker");
    assert_eq!((p.width, p.height), (Some(6240), Some(4160)));
    // Previews above the cap are ignored.
    assert!(extract_raw_preview(&file, 1000).is_none());
    drop(file);
    let _ = std::fs::remove_file(path);
}

// --------------------------------------------------------- archive_peek --

#[test]
fn carved_docx_and_truncated_zip_can_be_peeked() {
    let mut rng = Rng::new(7);
    let docx = common::zip_of(
        &mut rng,
        &[
            "[Content_Types].xml",
            "_rels/.rels",
            "word/document.xml",
            "word/media/image1.png",
            "docProps/core.xml",
        ],
        false,
    );
    let mut disk = rng.bytes(64 * 1024);
    let at = 16 * 4096;
    disk.resize(at, 0);
    disk.extend_from_slice(&docx);
    disk.resize(disk.len().next_multiple_of(4096) + 8192, 0);
    let hits = Carver::new().carve(&disk, &CarveConfig::default()).unwrap();
    let hit = hits
        .iter()
        .find(|h| h.offset == at as u64)
        .expect("docx carved");
    let carved = &disk[hit.offset as usize..hit.end() as usize];
    let s = peek_archive(&carved, 100).unwrap();
    assert_eq!(s.kind, ArchiveKind::Docx);
    assert!(!s.recovered_from_local_headers);
    assert_eq!(s.entries.len(), 5);
    assert_eq!(s.entries[2].name, "word/document.xml");

    // A carve that lost the central directory still lists its members.
    let cut = &carved[..carved.len() * 2 / 3];
    let s = peek_archive(&cut, 100).unwrap();
    assert!(s.recovered_from_local_headers);
    assert!(s.entries.len() >= 2);
    assert_eq!(s.entries[0].name, "[Content_Types].xml");
}

fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    h[136..148].copy_from_slice(b"14707135260\0");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

#[test]
fn tar_gz_listing_through_a_file_reader() {
    let mut tar = Vec::new();
    for i in 0..50 {
        tar.extend(tar_entry(
            &format!("logs/day{i:02}.log"),
            &vec![b'x'; 100 * i + 1],
        ));
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    gz.extend(miniz_oxide::deflate::compress_to_vec(&tar, 6));
    gz.extend_from_slice(&[0u8; 8]);
    let (path, file) = temp_file("logs.tar.gz", &gz);
    let s = peek_archive(&file, 1000).unwrap();
    assert_eq!(s.kind, ArchiveKind::TarGz);
    assert_eq!(s.entries.len(), 50);
    assert_eq!(s.entries[49].name, "logs/day49.log");
    assert_eq!(s.entries[49].uncompressed_size, 4901);
    assert_eq!(
        s.total_uncompressed_size(),
        (0..50u64).map(|i| 100 * i + 1).sum::<u64>()
    );
    drop(file);
    let _ = std::fs::remove_file(path);
}

// --------------------------------------------------------- sqlite_carve --

fn text(v: &SqliteValue) -> &str {
    match v {
        SqliteValue::Text(s) => s,
        other => panic!("expected text, got {other:?}"),
    }
}

/// `deleted_rows.db` (see `fixtures/make_sqlite_fixtures.py`): contacts
/// 3, 4, 9 and 15 were deleted from a live page; messages 120..=260 were
/// deleted, emptying whole pages onto the freelist.
#[test]
fn sqlite_deleted_rows_are_recovered_from_a_real_database() {
    let db = fixture("deleted_rows.db");
    let r = carve_sqlite_deleted(&db, None, 10_000);
    assert_eq!(r.page_size, 4096);
    assert_eq!(r.text_encoding, 1);
    let names: Vec<&str> = r.tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["sqlite_master", "contacts", "messages", "sqlite_sequence"]
    );
    let contacts = r.tables.iter().find(|t| t.name == "contacts").unwrap();
    assert_eq!(
        contacts.columns,
        vec!["id", "name", "email", "age", "balance", "avatar"]
    );
    assert_eq!(contacts.rowid_alias, Some(0));
    assert_eq!(r.freelist_pages, 2);

    let mut deleted_contacts: Vec<_> = r
        .records
        .iter()
        .filter(|rec| rec.table_name == "contacts")
        .collect();
    deleted_contacts.sort_by_key(|rec| text(&rec.values[1]).to_owned());
    assert_eq!(deleted_contacts.len(), 4, "{deleted_contacts:#?}");
    for (rec, i) in deleted_contacts.iter().zip([3i64, 4, 9, 15]) {
        assert_eq!(rec.page_num, 2);
        assert_eq!(rec.source, RecordSource::Freeblock);
        assert!(rec.header_reconstructed);
        assert_eq!(
            rec.values[1..],
            [
                SqliteValue::Text(format!("Contact {i:02}")),
                SqliteValue::Text(format!("person{i:02}@example.com")),
                SqliteValue::Integer(20 + i),
                SqliteValue::Real(i as f64 * 10.25),
                SqliteValue::Blob(vec![i as u8; 4]),
            ]
        );
        // The cell offset points at the record's bytes in the file.
        let needle = format!("Contact {i:02}");
        let at = rec.offset as usize;
        assert!(
            db[at..at + 64]
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        );
    }

    let mut message_ids = BTreeSet::new();
    for rec in r.records.iter().filter(|rec| rec.table_name == "messages") {
        let body = text(&rec.values[2]);
        let n: i64 = body["Message number ".len()..][..3].parse().unwrap();
        assert!((120..=260).contains(&n), "live row {n} reported as deleted");
        assert_eq!(
            body,
            format!("Message number {n:03}: the quick brown fox jumps over the lazy dog")
        );
        assert_eq!(text(&rec.values[1]), format!("sender{}", n % 7));
        assert_eq!(rec.values[3], SqliteValue::Integer(1_700_000_000 + n * 60));
        if let Some(rowid) = rec.rowid {
            assert_eq!(rowid, n);
            assert_eq!(rec.values[0], SqliteValue::Integer(n));
        }
        assert!(message_ids.insert(n), "duplicate record {n}");
    }
    // Every deleted message whose bytes survive on disk is recovered; the
    // rest were overwritten when SQLite rebalanced the b-tree.
    let surviving: Vec<i64> = (120..=260)
        .filter(|n| {
            let full =
                format!("Message number {n:03}: the quick brown fox jumps over the lazy dog");
            db.windows(full.len()).any(|w| w == full.as_bytes())
        })
        .collect();
    assert!(surviving.len() >= 70, "fixture sanity: {}", surviving.len());
    let missing: Vec<i64> = surviving
        .iter()
        .copied()
        .filter(|n| !message_ids.contains(n))
        .collect();
    assert!(missing.is_empty(), "not recovered: {missing:?}");
    assert!(
        r.records
            .iter()
            .any(|rec| rec.source == RecordSource::FreelistPage && rec.rowid.is_some())
    );
    assert!(
        r.records
            .iter()
            .any(|rec| rec.source == RecordSource::UnallocatedSpace)
    );
    // Live rows are never reported.
    assert!(
        r.records
            .iter()
            .all(|rec| rec.table_name != "sqlite_master")
    );

    let capped = carve_sqlite_deleted(&db, None, 5);
    assert_eq!(capped.records.len(), 5);
    assert!(capped.truncated);
}

/// `wal_deleted.db` + `-wal`: the deletion of contacts 5, 6, 7 and of row
/// 22 (inserted after the last checkpoint) exists only in WAL frames.
#[test]
fn sqlite_wal_frames_reveal_deleted_and_wal_only_rows() {
    let db = fixture("wal_deleted.db");
    let wal = fixture("wal_deleted.db-wal");
    // Without the WAL, the database file still holds those rows live.
    assert!(carve_sqlite_deleted(&db, None, 100).records.is_empty());

    let r = carve_sqlite_deleted(&db, Some(&wal), 100);
    assert_eq!(r.wal_frames, 2);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let mut got: Vec<(i64, String, bool)> = r
        .records
        .iter()
        .map(|rec| {
            assert_eq!(rec.table_name, "contacts");
            (
                rec.rowid.unwrap(),
                text(&rec.values[1]).to_owned(),
                rec.from_wal,
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            (5, "Contact 05".into(), false),
            (6, "Contact 06".into(), false),
            (7, "Contact 07".into(), false),
            (22, "Wal Contact 22".into(), true),
        ]
    );
    let r22 = r.records.iter().find(|rec| rec.rowid == Some(22)).unwrap();
    assert_eq!(r22.values[0], SqliteValue::Integer(22));
    assert_eq!(r22.values[4], SqliteValue::Real(-33.0));
    assert_eq!(r22.values[5], SqliteValue::Null);
    assert_eq!(r22.source, RecordSource::SupersededPage);
    assert!(r22.offset >= 32 && r22.offset < wal.len() as u64);
}

// --------------------------------------------------------------- search --

#[test]
fn search_finds_utf16_names_across_chunks_in_a_file() {
    let mut rng = Rng::new(5);
    let mut disk = rng.bytes(3 << 20);
    // A UTF-16LE file name straddling a 1 MiB chunk edge, as in an NTFS
    // directory entry.
    let name: Vec<u8> = "Quarterly Report.xlsx"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let at = (1 << 20) - 9;
    disk[at..at + name.len()].copy_from_slice(&name);
    let utf8_at = (2 << 20) + 77;
    disk[utf8_at..utf8_at + 21].copy_from_slice(b"QUARTERLY report.XLSX");
    let (path, file) = temp_file("disk.img", &disk);
    let opts = SearchOptions {
        chunk_size: 1 << 20,
        context_bytes: 8,
        ..SearchOptions::default()
    };
    let mut hits = Vec::new();
    let q = SearchQuery::Utf16Le {
        text: "quarterly report.xlsx".into(),
        case_insensitive: true,
    };
    let s = search_raw(&file, &q, &opts, |h| hits.push(h)).unwrap();
    assert_eq!(s.bytes_scanned, disk.len() as u64);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].offset, at as u64);
    assert_eq!(hits[0].matched(), &name[..]);
    assert_eq!(hits[0].context.len(), name.len() + 16);

    let q = SearchQuery::Utf8 {
        text: "Quarterly Report.xlsx".into(),
        case_insensitive: true,
    };
    let mut hits = Vec::new();
    search_raw(&file, &q, &opts, |h| hits.push(h.offset)).unwrap();
    assert_eq!(hits, vec![utf8_at as u64]);

    // Cancellation from another thread's flag.
    let flag = Arc::new(AtomicBool::new(true));
    let opts = SearchOptions {
        stop_flag: Some(Arc::clone(&flag)),
        ..opts
    };
    let s = search_raw(&file, &SearchQuery::HexBytes(vec![0x00]), &opts, |_| {}).unwrap();
    assert!(s.cancelled);
    flag.store(false, Ordering::Relaxed);
    drop(file);
    let _ = std::fs::remove_file(path);
}

// --------------------------------------------------------- custom_rules --

const RULES: &str = r#"
# A proprietary CAD drawing: magic, a version byte we do not care about,
# and an explicit end marker.
[[rule]]
name = "Example CAD drawing"
extension = "cadx"
category = "document"
mime_type = "application/x-example-cad"
header_hex = "43 41 44 58 ?? 00 0D 0A"
footer_hex = "45 4E 44 43 41 44 58 21"
max_size = "1 MiB"

# An Ableton-style live set whose magic sits 8 bytes into the file and
# which has no footer (carved to max_size).
[[rule]]
name = "Synthetic Ableton set"
extension = "ableton"
category = "audio"
mime_type = "application/x-ableton"
header_hex = "41 42 4C 54 4E 21"
header_offset = 8
max_size = 8192
"#;

#[test]
fn custom_rules_carve_end_to_end() {
    let rules = parse_custom_rules(RULES).unwrap();
    assert_eq!(rules.len(), 2);
    let compiled = compile_custom_rules(RULES).unwrap();
    let mut rng = Rng::new(99);
    let mut disk = vec![0u8; 512 * 1024];
    // CAD file at an aligned offset.
    let mut cad = b"CADX\x07\x00\r\n".to_vec();
    cad.extend(rng.bytes(10_000).iter().map(|b| b & 0x3f));
    cad.extend_from_slice(b"ENDCADX!");
    disk[40_960..40_960 + cad.len()].copy_from_slice(&cad);
    // Ableton set at another aligned offset.
    let mut als = rng.bytes(8);
    als.extend_from_slice(b"ABLTN!");
    als.extend(rng.bytes(2000));
    disk[200_704..200_704 + als.len()].copy_from_slice(&als);
    // A built-in format still carves alongside the rules.
    let png = common::png(&mut rng);
    disk[300_000 - 300_000 % 4096..][..png.len()].copy_from_slice(&png);

    let config = CarveConfig {
        custom_rules: compiled,
        ..CarveConfig::default()
    };
    let hits = Carver::new().carve(&disk, &config).unwrap();
    let cad_hit = hits.iter().find(|h| h.extension == "cadx").unwrap();
    assert_eq!(cad_hit.offset, 40_960);
    assert_eq!(cad_hit.size, cad.len() as u64);
    assert_eq!(cad_hit.kind, SignatureKind::Custom);
    assert_eq!(cad_hit.category, FileCategory::Document);
    assert_eq!(cad_hit.mime_type, "application/x-example-cad");
    assert_eq!(cad_hit.confidence, Confidence::Medium);
    assert!(cad_hit.size_validated);
    assert_eq!(cad_hit.suggested_name, "carved_00000000a000.cadx");
    let als_hit = hits.iter().find(|h| h.extension == "ableton").unwrap();
    assert_eq!(als_hit.offset, 200_704);
    assert_eq!(als_hit.size, 8192);
    assert!(!als_hit.size_validated);
    assert_eq!(als_hit.confidence, Confidence::Low);
    assert!(hits.iter().any(|h| h.extension == "png"));

    // Category filters apply to custom rules too.
    let mut config = config;
    config.enabled_categories.remove(FileCategory::Audio);
    let hits = Carver::new().carve(&disk, &config).unwrap();
    assert!(hits.iter().all(|h| h.extension != "ableton"));
    assert!(hits.iter().any(|h| h.extension == "cadx"));

    // Unaligned scans find rule hits at arbitrary offsets.
    let mut disk2 = vec![0u8; 64 * 1024];
    disk2[1234..1234 + cad.len()].copy_from_slice(&cad);
    let config = CarveConfig {
        scan_unaligned: true,
        custom_rules: compile_custom_rules(RULES).unwrap(),
        ..CarveConfig::default()
    };
    let hits = Carver::new().carve(&disk2, &config).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].offset, hits[0].size), (1234, cad.len() as u64));
}

/// C-M4: a custom rule's footer is a weak end marker; its hit must not make the carver
/// skip the built-in files inside the region it spans.
#[test]
fn custom_rule_hits_never_hide_builtin_files_inside_them() {
    let rules = compile_custom_rules(
        r#"
[[rule]]
name = "Container"
extension = "box"
header_hex = "42 4F 58 21 42 4F 58 21"
footer_hex = "45 4E 44 21 45 4E 44 21"
max_size = "1 MiB"
"#,
    )
    .unwrap();
    let mut rng = Rng::new(7);
    let mut disk = vec![0u8; 512 * 1024];
    disk[4096..4104].copy_from_slice(b"BOX!BOX!");
    let png = common::png(&mut rng);
    disk[65_536..65_536 + png.len()].copy_from_slice(&png);
    disk[400_000..400_008].copy_from_slice(b"END!END!");
    let config = CarveConfig {
        custom_rules: rules,
        ..CarveConfig::default()
    };
    let hits = Carver::new().carve(&disk, &config).unwrap();
    let b = hits.iter().find(|h| h.extension == "box").unwrap();
    assert_eq!((b.offset, b.size), (4096, 400_008 - 4096));
    assert!(b.size_validated);
    assert!(
        hits.iter()
            .any(|h| h.extension == "png" && h.offset == 65_536),
        "{hits:?}"
    );
}

// --------------------------------------------------------- camera_video --

/// A synthetic HEVC camera MP4: `frames` video samples (length-prefixed NAL
/// units) interleaved with audio chunks, then the `moov`.
fn hevc_camera_mp4(rng: &mut Rng, frames: usize, w: u16, h: u16) -> Vec<u8> {
    let ftyp = common::ftyp(b"mp41", &[b"mp41", b"isom"]);
    let base = ftyp.len() as u64 + 8;
    let mut media = Vec::new();
    let (mut vs, mut vc, mut aus, mut ac) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for f in (0..frames).step_by(2) {
        vc.push(base + media.len() as u64);
        for i in f..(f + 2).min(frames) {
            let mut sample = Vec::new();
            let nals: Vec<([u8; 2], usize)> = if i % 10 == 0 {
                vec![
                    ([0x4E, 0x01], 30),
                    ([0x26, 0x01], 1500 + rng.below(1500) as usize),
                ]
            } else {
                vec![([0x02, 0x01], 200 + rng.below(1600) as usize)]
            };
            for (hdr, len) in nals {
                sample.extend_from_slice(&(len as u32 + 2).to_be_bytes());
                sample.extend_from_slice(&hdr);
                sample.extend(rng.bytes(len));
            }
            vs.push(sample.len() as u32);
            media.extend_from_slice(&sample);
        }
        ac.push(base + media.len() as u64);
        let alen = 240 + rng.below(200) as usize;
        let a = rng.bytes(alen);
        aus.push(a.len() as u32);
        media.extend_from_slice(&a);
    }
    let full = |t: &[u8; 4], body: &[u8]| {
        let mut p = vec![0u8; 4];
        p.extend_from_slice(body);
        boxed(t, &p)
    };
    let stbl = |entry: Vec<u8>, sizes: &[u32], chunks: &[u64], per: u32| {
        let mut stsz = vec![0u8; 4];
        stsz.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        sizes
            .iter()
            .for_each(|s| stsz.extend_from_slice(&s.to_be_bytes()));
        let mut co64 = (chunks.len() as u32).to_be_bytes().to_vec();
        chunks
            .iter()
            .for_each(|c| co64.extend_from_slice(&c.to_be_bytes()));
        let mut stsc = 1u32.to_be_bytes().to_vec();
        for v in [1, per, 1] {
            stsc.extend_from_slice(&v.to_be_bytes());
        }
        let mut stsd = 1u32.to_be_bytes().to_vec();
        stsd.extend_from_slice(&entry);
        boxed(
            b"stbl",
            &[
                full(b"stsd", &stsd),
                full(b"stsc", &stsc),
                full(b"stsz", &stsz),
                full(b"co64", &co64),
            ]
            .concat(),
        )
    };
    let mut hvc1 = vec![0u8; 78];
    hvc1[24..26].copy_from_slice(&w.to_be_bytes());
    hvc1[26..28].copy_from_slice(&h.to_be_bytes());
    let mut hvcc = vec![1u8; 23];
    hvcc[21] = 0x0F;
    hvc1.extend_from_slice(&boxed(b"hvcC", &hvcc));
    let trak = |handler: &[u8; 4], stbl: Vec<u8>| {
        let mut hdlr = vec![0u8; 4];
        hdlr.extend_from_slice(handler);
        hdlr.extend_from_slice(&[0; 13]);
        let mut mdhd = vec![0u8; 20];
        mdhd[8..12].copy_from_slice(&90_000u32.to_be_bytes());
        boxed(
            b"trak",
            &boxed(
                b"mdia",
                &[
                    full(b"mdhd", &mdhd),
                    full(b"hdlr", &hdlr),
                    boxed(b"minf", &stbl),
                ]
                .concat(),
            ),
        )
    };
    let mut mvhd = vec![0u8; 96];
    mvhd[8..12].copy_from_slice(&600u32.to_be_bytes());
    mvhd[12..16].copy_from_slice(&(frames as u32 * 20).to_be_bytes());
    let moov = boxed(
        b"moov",
        &[
            full(b"mvhd", &mvhd),
            trak(b"vide", stbl(boxed(b"hvc1", &hvc1), &vs, &vc, 2)),
            trak(b"soun", stbl(boxed(b"sowt", &[0; 28]), &aus, &ac, 1)),
        ]
        .concat(),
    );
    [ftyp, boxed(b"mdat", &media), moov].concat()
}

/// Writes the media clusters of `main` and `lrv` alternately in runs of one
/// to four clusters (as a camera recording both at once does), then each
/// file's tail clusters holding its `moov`.
fn interleave(rng: &mut Rng, main: &[u8], lrv: &[u8], cs: usize) -> (Vec<u8>, u64, u64) {
    let tail_start = |f: &[u8]| {
        let moov = f.windows(4).rposition(|w| w == b"moov").unwrap() - 4;
        moov / cs
    };
    let (mt, lt) = (tail_start(main), tail_start(lrv));
    let mut disk = rng.bytes(7 * cs);
    let (mut mi, mut li) = (0usize, 0usize);
    let (mut main_at, mut lrv_at) = (None, None);
    let put = |disk: &mut Vec<u8>, f: &[u8], k: usize| {
        let c = &f[k * cs..((k + 1) * cs).min(f.len())];
        disk.extend_from_slice(c);
        disk.resize(disk.len().next_multiple_of(cs), 0xA5);
    };
    while mi < mt || li < lt {
        let run = 1 + rng.below(4);
        for _ in 0..run {
            if mi < mt {
                main_at.get_or_insert(disk.len() as u64);
                put(&mut disk, main, mi);
                mi += 1;
            }
        }
        let run = 1 + rng.below(4);
        for _ in 0..run {
            if li < lt {
                lrv_at.get_or_insert(disk.len() as u64);
                put(&mut disk, lrv, li);
                li += 1;
            }
        }
        // Telemetry / other files' clusters (high-entropy junk).
        if rng.below(3) == 0 {
            let n = (1 + rng.below(2) as usize) * cs;
            let junk = rng.bytes(n);
            disk.extend(junk);
        }
    }
    disk.extend(rng.bytes(3 * cs));
    for k in lt..lrv.len().div_ceil(cs) {
        put(&mut disk, lrv, k);
    }
    disk.extend(rng.bytes(cs));
    for k in mt..main.len().div_ceil(cs) {
        put(&mut disk, main, k);
    }
    (disk, main_at.unwrap(), lrv_at.unwrap())
}

#[test]
fn interleaved_gopro_style_recordings_are_rebuilt_byte_for_byte() {
    let mut rng = Rng::new(2026);
    let main = hevc_camera_mp4(&mut rng, 160, 3840, 2160);
    let lrv = hevc_camera_mp4(&mut rng, 80, 864, 480);
    let cs = 8192;
    let (disk, main_at, lrv_at) = interleave(&mut rng, &main, &lrv, cs);
    let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
    assert_eq!(scan.videos.len(), 2, "{scan:#?}");
    assert!(scan.orphan_ftyp_offsets.is_empty() && scan.orphan_moov_offsets.is_empty());
    for (orig, at, dims) in [(&main, main_at, (3840, 2160)), (&lrv, lrv_at, (864, 480))] {
        let v = scan.videos.iter().find(|v| v.ftyp_offset == at).unwrap();
        assert!(v.complete);
        assert!(v.is_fragmented());
        assert_eq!(v.cluster_size, cs as u64, "auto-detected cluster size");
        assert_eq!(v.confidence, Confidence::High);
        assert_eq!(v.codec.as_deref(), Some("hvc1"));
        assert_eq!((v.width, v.height), (Some(dims.0), Some(dims.1)));
        assert_eq!(v.verified_samples, v.total_samples);
        assert_eq!(v.extension(), "mp4");
        assert_eq!(v.total_size, orig.len() as u64);
        let mut out = Vec::new();
        assert_eq!(
            export_reassembled(&disk, v, &mut out).unwrap(),
            orig.len() as u64
        );
        assert!(out == **orig, "reassembled bytes differ");
        // Random access across segment boundaries.
        let mut buf = vec![0u8; 3 * cs];
        let n = read_reassembled_range(&disk, v, cs as u64 - 100, &mut buf).unwrap();
        assert_eq!(&buf[..n], &orig[cs - 100..cs - 100 + n]);
        // The reassembled stream is itself a valid source for the carver.
        let view = ReassembledReader::new(&disk, v);
        assert_eq!(view.len(), orig.len() as u64);
        let hits = Carver::new().carve(&view, &CarveConfig::default()).unwrap();
        assert_eq!(hits[0].offset, 0);
        assert_eq!(hits[0].size, orig.len() as u64);
        assert!(hits[0].size_validated);
    }
}

/// Many random interleavings: at 4 KiB and larger clusters every video is
/// rebuilt byte for byte with high confidence. At 2 KiB, a lone cluster in
/// the middle of one large NAL unit between two fragment boundaries cannot
/// be placed structurally; such videos must be flagged, never reported as
/// high confidence.
#[test]
fn reassembly_is_exact_or_honestly_flagged() {
    for seed in 1..=40u64 {
        let mut rng = Rng::new(seed * 7919);
        let cs = [4096usize, 8192, 32768, 16384, 2048][seed as usize % 5];
        let main = hevc_camera_mp4(&mut rng, 100 + (seed as usize * 13) % 200, 3840, 2160);
        let lrv = hevc_camera_mp4(&mut rng, 40 + (seed as usize * 7) % 100, 864, 480);
        let (disk, main_at, lrv_at) = interleave(&mut rng, &main, &lrv, cs);
        let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
        for (orig, at) in [(&main, main_at), (&lrv, lrv_at)] {
            let v = scan
                .videos
                .iter()
                .find(|v| v.ftyp_offset == at)
                .unwrap_or_else(|| panic!("seed {seed}: video at {at} not found"));
            assert!(v.complete, "seed {seed}");
            assert_eq!(v.verified_samples, v.total_samples, "seed {seed}");
            let mut out = Vec::new();
            export_reassembled(&disk, v, &mut out).unwrap();
            let exact = out == **orig;
            if cs >= 4096 {
                assert!(exact, "seed {seed} cs {cs}: bytes differ");
                assert_eq!(v.confidence, Confidence::High, "seed {seed} cs {cs}");
            } else if !exact {
                assert_eq!(v.confidence, Confidence::Medium, "seed {seed}: unflagged");
            }
        }
    }
}
