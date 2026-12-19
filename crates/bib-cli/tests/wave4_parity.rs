//! Integration tests for Wave 4B `bib-cli` parity subcommands and flags.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use apfs_testgen::fixtures;
use bib_engine::ScanSession;
use bib_io::{BlockStatus, ImagingMap};
use serde_json::Value;

fn bib() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bib"))
}

fn run(args: &[&str]) -> Output {
    bib().args(args).output().unwrap()
}

fn json(args: &[&str]) -> Value {
    let out = run(args);
    assert!(
        out.status.success(),
        "bib {args:?} failed (code {:?}):\nstderr: {}\nstdout: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bib {args:?}: invalid JSON ({e})\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write_image(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let d = dir.join("images");
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

// ------------------------------------------------------------------ --help checks

#[test]
fn help_lists_all_wave4_subcommands_and_flags() {
    let top = run(&["--help"]);
    assert!(top.status.success());
    let text = String::from_utf8_lossy(&top.stdout);
    for cmd in [
        "triage",
        "raid",
        "video-reassemble",
        "sqlite-carve",
        "repair",
        "chk",
        "esd",
        "image",
        "mapfile",
        "scan",
        "dedup",
        "diff",
        "mount",
    ] {
        assert!(text.contains(cmd), "top-level --help missing `{cmd}`");
    }

    let cases: &[(&[&str], &[&str])] = &[
        (
            &["triage", "--help"],
            &["--flash", "--time-budget-ms", "--json"],
        ),
        (&["raid", "detect", "--help"], &["--max-results", "--json"]),
        (
            &["raid", "assemble", "--help"],
            &["--passphrase", "--recovery-key"],
        ),
        (
            &["video-reassemble", "--help"],
            &["--mode", "--reference", "--out", "--json"],
        ),
        (
            &["sqlite-carve", "--help"],
            &["--limit", "--offset", "--length", "--wal", "--json"],
        ),
        (&["repair", "--help"], &["--reference", "heic", "--json"]),
        (&["chk", "--help"], &["--out", "--json"]),
        (&["esd", "--help"], &["--out", "--json"]),
        (
            &["image", "--help"],
            &["--min-read-rate", "--slow-timeout-ms", "--pause-on-cliff"],
        ),
        (&["mapfile", "--help"], &["health", "domain", "retry"]),
        (
            &["mapfile", "health", "--help"],
            &["--mapfile", "--partition-offset", "--json"],
        ),
        (
            &["mapfile", "domain", "--help"],
            &["--mapfile", "--ids", "--out"],
        ),
        (
            &["mapfile", "retry", "--help"],
            &["--image", "--mapfile", "--session", "--ids", "--retries"],
        ),
        (
            &["scan", "--help"],
            &["--auto-name", "--pool", "--wd-bridge", "--stitch"],
        ),
        (&["dedup", "--help"], &["--perceptual", "--max-distance"]),
        (&["diff", "--help"], &["--from", "--to", "--json"]),
        (&["mount", "--help"], &["--webdav", "WebDAV"]),
    ];

    for (args, expected) in cases {
        let out = run(args);
        assert!(
            out.status.success(),
            "bib {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for flag in *expected {
            assert!(
                stdout.contains(flag),
                "bib {args:?} missing `{flag}` in:\n{stdout}"
            );
        }
    }
}

// ------------------------------------------------------------------ bib triage

#[test]
fn triage_json_detects_zeroed_flash_and_healthy_image() {
    let tmp = tempfile::tempdir().unwrap();
    let wiped = write_image(tmp.path(), "wiped_sd.img", &vec![0u8; 512 * 1024]);
    let report = json(&[
        "triage",
        s(&wiped),
        "--flash",
        "--time-budget-ms",
        "5000",
        "--json",
    ]);
    assert!(report["sample_stats"]["samples_taken"].as_u64().unwrap() > 0);
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "sd_erase_zeroed" || f["code"] == "trim_zeroed"),
        "expected sd_erase_zeroed finding, got {findings:?}"
    );

    let f = fixtures::standard();
    let healthy = write_image(tmp.path(), "healthy.img", &f.image);
    let hrep = json(&["triage", s(&healthy), "--json"]);
    assert_eq!(hrep["recommended_action"], "proceed");
    assert!(hrep["sample_stats"]["samples_taken"].as_u64().unwrap() > 0);

    // Human-readable output smoke check.
    let human = run(&["triage", s(&wiped), "--flash"]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("Recommended action:"));
}

// ------------------------------------------------------------------ bib raid detect

#[test]
fn raid_detect_json_identifies_raid5_geometry() {
    let tmp = tempfile::tempdir().unwrap();
    let chunk: usize = 64 * 1024;
    let stripes: usize = 12;
    let n_disks: usize = 3;
    let data_per_stripe = (n_disks - 1) * chunk;

    // Logical volume with valid MBR + NTFS boot sector at LBA 0 + varied non-zero stripes.
    let mut logical = vec![0u8; stripes * data_per_stripe];
    // Write a valid NTFS boot sector at offset 0 so FS signature probing hits NTFS.
    logical[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    logical[3..11].copy_from_slice(b"NTFS    ");
    logical[11..13].copy_from_slice(&512u16.to_le_bytes());
    logical[13] = 8; // 4 KiB clusters
    let total_sectors = (logical.len() as u64 / 512) - 1;
    logical[40..48].copy_from_slice(&total_sectors.to_le_bytes());
    logical[48..56].copy_from_slice(&4u64.to_le_bytes());
    logical[56..64].copy_from_slice(&8u64.to_le_bytes());
    logical[64] = 0xF6; // 1024-byte MFT record
    logical[68] = 1;
    logical[510..512].copy_from_slice(&[0x55, 0xAA]);
    for (i, b) in logical.iter_mut().enumerate().skip(512) {
        *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8 | 1;
    }

    // Encode 3-disk RAID 5 left-symmetric.
    let mut disks = vec![vec![0u8; stripes * chunk]; n_disks];
    for stripe in 0..stripes {
        let p_disk = (n_disks - 1) - (stripe % n_disks);
        let mut data_slots = Vec::with_capacity(n_disks - 1);
        for k in 1..n_disks {
            data_slots.push((p_disk + k) % n_disks);
        }
        let mut parity = vec![0u8; chunk];
        for (slot_idx, &d) in data_slots.iter().enumerate() {
            let src_off = stripe * data_per_stripe + slot_idx * chunk;
            let dst_off = stripe * chunk;
            disks[d][dst_off..dst_off + chunk].copy_from_slice(&logical[src_off..src_off + chunk]);
            for j in 0..chunk {
                parity[j] ^= logical[src_off + j];
            }
        }
        let dst_off = stripe * chunk;
        disks[p_disk][dst_off..dst_off + chunk].copy_from_slice(&parity);
    }

    let d0 = write_image(tmp.path(), "r5_0.img", &disks[0]);
    let d1 = write_image(tmp.path(), "r5_1.img", &disks[1]);
    let d2 = write_image(tmp.path(), "r5_2.img", &disks[2]);

    // Pass shuffled order to verify order recovery as well.
    let rep = json(&[
        "raid",
        "detect",
        s(&d2),
        s(&d0),
        s(&d1),
        "--max-results",
        "5",
        "--json",
    ]);
    let cands = rep["candidates"].as_array().unwrap();
    assert!(!cands.is_empty(), "expected RAID 5 candidate, got none");
    let top = &cands[0];
    assert_eq!(top["geometry"]["level"], "raid5");
    assert_eq!(top["geometry"]["chunk_size"], 65536);
    assert!(top["parity_match_rate"].as_f64().unwrap() > 0.99);
    assert!(top["confidence"].as_f64().unwrap() > 0.5);
}

// ------------------------------------------------------------------ bib sqlite-carve

/// Builds a minimal 2-page SQLite 3 database with a `notes(id INTEGER, body TEXT)` table
/// where one deleted row lives in a freelist/freeblock on page 2.
fn build_sqlite_with_deleted_row() -> Vec<u8> {
    const PS: usize = 4096;
    let mut db = vec![0u8; 2 * PS];

    // Page 1 header (100 bytes).
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&(PS as u16).to_be_bytes());
    db[18] = 1;
    db[19] = 1;
    db[21] = 64;
    db[22] = 32;
    db[23] = 32;
    db[24..28].copy_from_slice(&1u32.to_be_bytes());
    db[28..32].copy_from_slice(&2u32.to_be_bytes());
    db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    db[92..96].copy_from_slice(&1u32.to_be_bytes());
    db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());

    // Helper: encode a simple SQLite record with small varints (< 128).
    fn encode_record(fields: &[(&str, bool, i64)]) -> Vec<u8> {
        // bool true => text, false => int8
        let mut hdr = Vec::new();
        let mut body = Vec::new();
        for &(txt, is_text, num) in fields {
            if is_text {
                let st = txt.len() * 2 + 13;
                if st < 128 {
                    hdr.push(st as u8);
                } else {
                    hdr.push(((st >> 7) as u8) | 0x80);
                    hdr.push((st & 0x7F) as u8);
                }
                body.extend_from_slice(txt.as_bytes());
            } else {
                hdr.push(1); // 1-byte signed int
                body.push(num as u8);
            }
        }
        let hlen = hdr.len() + 1;
        let mut out = vec![hlen as u8];
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
        out
    }

    // Page 1 b-tree leaf (sqlite_master) with 1 row:
    // ('table', 'notes', 'notes', 2, 'CREATE TABLE notes(id INTEGER, body TEXT)')
    let sql = "CREATE TABLE notes(id INTEGER, body TEXT)";
    let sm_rec = encode_record(&[
        ("table", true, 0),
        ("notes", true, 0),
        ("notes", true, 0),
        ("", false, 2),
        (sql, true, 0),
    ]);
    let mut sm_cell = vec![sm_rec.len() as u8, 1]; // payload len, rowid=1
    sm_cell.extend_from_slice(&sm_rec);
    let sm_off = PS - sm_cell.len();
    db[sm_off..PS].copy_from_slice(&sm_cell);

    db[100] = 0x0D; // table leaf
    db[101..103].copy_from_slice(&0u16.to_be_bytes()); // no freeblock
    db[103..105].copy_from_slice(&1u16.to_be_bytes()); // 1 cell
    db[105..107].copy_from_slice(&(sm_off as u16).to_be_bytes());
    db[108..110].copy_from_slice(&(sm_off as u16).to_be_bytes()); // cell pointer 0

    // Page 2: table leaf for `notes` with 1 live row AND 1 deleted row in unallocated space!
    let live_rec = encode_record(&[("", false, 1), ("still-live-note", true, 0)]);
    let mut live_cell = vec![live_rec.len() as u8, 1];
    live_cell.extend_from_slice(&live_rec);
    let live_off = PS - live_cell.len();
    db[PS + live_off..2 * PS].copy_from_slice(&live_cell);

    let del_rec = encode_record(&[("", false, 42), ("secret-deleted-row", true, 0)]);
    let mut del_cell = vec![del_rec.len() as u8, 2];
    del_cell.extend_from_slice(&del_rec);
    // Place deleted intact cell in the unallocated gap before `live_off`.
    let del_off = live_off - del_cell.len() - 16;
    db[PS + del_off..PS + del_off + del_cell.len()].copy_from_slice(&del_cell);

    db[PS] = 0x0D; // table leaf
    db[PS + 1..PS + 3].copy_from_slice(&0u16.to_be_bytes());
    db[PS + 3..PS + 5].copy_from_slice(&1u16.to_be_bytes()); // only live cell is linked
    db[PS + 5..PS + 7].copy_from_slice(&(live_off as u16).to_be_bytes());
    db[PS + 8..PS + 10].copy_from_slice(&(live_off as u16).to_be_bytes());

    db
}

#[test]
fn sqlite_carve_json_recovers_deleted_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let db_bytes = build_sqlite_with_deleted_row();
    let db_path = write_image(tmp.path(), "notes.sqlite", &db_bytes);

    let rep = json(&["sqlite-carve", s(&db_path), "--limit", "50", "--json"]);
    assert_eq!(rep["databases_scanned"], 1);
    assert_eq!(rep["page_size"], 4096);
    let recs = rep["records"].as_array().unwrap();
    assert!(
        recs.iter().any(|r| {
            r["table"] == "notes"
                && r["values"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "secret-deleted-row")
        }),
        "expected deleted row in {recs:?}"
    );

    // Also test --offset and --length slicing inside a larger blob.
    let mut padded = vec![0u8; 8192];
    padded.extend_from_slice(&db_bytes);
    padded.extend_from_slice(&vec![0u8; 4096]);
    let img_path = write_image(tmp.path(), "embedded.img", &padded);
    let sliced = json(&[
        "sqlite-carve",
        s(&img_path),
        "--offset",
        "8192",
        "--length",
        "8192",
        "--json",
    ]);
    assert_eq!(sliced["databases_scanned"], 1);
    assert!(!sliced["records"].as_array().unwrap().is_empty());
}

// ------------------------------------------------------------------ bib repair (JPEG, HEIC, MP4+audio)

fn boxed(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(payload);
    out
}

fn full_box(typ: &[u8; 4], vf: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.extend_from_slice(&vf.to_be_bytes());
    body.extend_from_slice(payload);
    boxed(typ, &body)
}

fn push_nal(out: &mut Vec<u8>, hdr: &[u8], body_len: usize, seed: u8) {
    out.extend_from_slice(&((hdr.len() + body_len) as u32).to_be_bytes());
    out.extend_from_slice(hdr);
    for i in 0..body_len {
        out.push(((i.wrapping_mul(19).wrapping_add(usize::from(seed))) % 251) as u8 | 1);
    }
}

fn minimal_hvcc() -> Vec<u8> {
    let mut v = vec![0u8; 23];
    v[0] = 1;
    v[21] = 0xFC | 3; // 4-byte NAL lengths
    v[22] = 0;
    v
}

#[test]
fn repair_heic_and_jpeg_with_reference_and_mp4_audio_json() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. HEIC with --reference
    let ftyp = boxed(b"ftyp", b"heic\x00\x00\x00\x00mif1heic");
    let hdlr = full_box(b"hdlr", 0, &[&[0u8; 4][..], b"pict", &[0u8; 13]].concat());
    let pitm = full_box(b"pitm", 0, &1u16.to_be_bytes());
    let infe = full_box(
        b"infe",
        2 << 24,
        &[&1u16.to_be_bytes()[..], &0u16.to_be_bytes(), b"hvc1", b"\0"].concat(),
    );
    let iinf = full_box(b"iinf", 0, &[&1u16.to_be_bytes()[..], &infe].concat());
    let mut ispe_body = Vec::new();
    ispe_body.extend_from_slice(&4032u32.to_be_bytes());
    ispe_body.extend_from_slice(&3024u32.to_be_bytes());
    let ispe = full_box(b"ispe", 0, &ispe_body);
    let hvcc_box = boxed(b"hvcC", &minimal_hvcc());
    let ipco = boxed(b"ipco", &[ispe, hvcc_box].concat());
    let ipma = full_box(b"ipma", 0, &[0, 0, 0, 1, 0, 1, 2, 0x81, 0x82]);
    let iprp = boxed(b"iprp", &[ipco, ipma].concat());
    let mut iloc_body = vec![0x44, 0x00, 0x00, 0x01]; // offset_size=4, len_size=4, count=1
    iloc_body.extend_from_slice(&1u16.to_be_bytes());
    iloc_body.extend_from_slice(&0u16.to_be_bytes());
    iloc_body.extend_from_slice(&1u16.to_be_bytes());
    iloc_body.extend_from_slice(&999u32.to_be_bytes());
    iloc_body.extend_from_slice(&64u32.to_be_bytes());
    let iloc = full_box(b"iloc", 0, &iloc_body);
    let meta = full_box(b"meta", 0, &[hdlr, pitm, iinf, iprp, iloc].concat());
    let ref_heic = [ftyp, meta, boxed(b"mdat", &[0u8; 64])].concat();

    let mut hevc_payload = Vec::new();
    push_nal(&mut hevc_payload, &[0x40, 0x01], 16, 1);
    push_nal(&mut hevc_payload, &[0x42, 0x01], 24, 2);
    push_nal(&mut hevc_payload, &[0x44, 0x01], 8, 3);
    push_nal(&mut hevc_payload, &[0x26, 0x01, 0x80], 420, 4);
    let broken_heic = boxed(b"mdat", &hevc_payload);

    let ref_heic_path = tmp.path().join("donor.heic");
    let broken_heic_path = tmp.path().join("broken.heic");
    let out_heic_path = tmp.path().join("fixed.heic");
    std::fs::write(&ref_heic_path, &ref_heic).unwrap();
    std::fs::write(&broken_heic_path, &broken_heic).unwrap();

    let heic_rep = json(&[
        "repair",
        s(&broken_heic_path),
        "--reference",
        s(&ref_heic_path),
        "-o",
        s(&out_heic_path),
        "--json",
    ]);
    assert_eq!(heic_rep["format"], "heic");
    assert_eq!(heic_rep["header_transplanted"], true);
    assert_eq!(heic_rep["width"], 4032);
    assert_eq!(heic_rep["height"], 3024);
    assert!(out_heic_path.exists());

    // 2. JPEG with --reference (minimal valid reference JPEG + zeroed-header target)
    let mut ref_jpg = vec![0xFF, 0xD8];
    // DQT (length 67: 2 + 1 + 64)
    ref_jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    ref_jpg.extend_from_slice(&[16u8; 64]);
    // SOF0 (length 11: 1-component 16x16)
    ref_jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
    ]);
    // DHT (length 21: 2 + 1 + 16 + 2)
    ref_jpg.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x15, 0x00]);
    ref_jpg.extend_from_slice(&[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01]);
    // SOS (length 8)
    ref_jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    let scan_start = ref_jpg.len();
    ref_jpg.extend_from_slice(&[0x55, 0xAA, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]);
    ref_jpg.extend_from_slice(&[0xFF, 0xD9]);

    let mut broken_jpg = vec![0u8; scan_start];
    broken_jpg.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xFF, 0xD9]);

    let ref_jpg_path = tmp.path().join("donor.jpg");
    let broken_jpg_path = tmp.path().join("broken.jpg");
    let out_jpg_path = tmp.path().join("fixed.jpg");
    std::fs::write(&ref_jpg_path, &ref_jpg).unwrap();
    std::fs::write(&broken_jpg_path, &broken_jpg).unwrap();

    let jpg_rep = json(&[
        "repair",
        s(&broken_jpg_path),
        "--reference",
        s(&ref_jpg_path),
        "-o",
        s(&out_jpg_path),
        "--json",
    ]);
    assert_eq!(jpg_rep["format"], "jpeg");
    assert_eq!(jpg_rep["header_transplanted"], true);
    assert_eq!(jpg_rep["width"], 16);
    assert_eq!(jpg_rep["height"], 16);
    let fixed_jpg_bytes = std::fs::read(&out_jpg_path).unwrap();
    assert!(fixed_jpg_bytes.starts_with(&[0xFF, 0xD8]));
    assert!(fixed_jpg_bytes.ends_with(&[0xFF, 0xD9]));

    // 3. MP4 with --reference + AAC-LC audio track -> verifies `audio_codec` & `audio_frames_recovered`.
    let aac_frames: Vec<Vec<u8>> = [260usize, 288, 272, 296]
        .iter()
        .enumerate()
        .map(|(k, &sz)| {
            let mut f = vec![0x21u8, 0x10 + k as u8];
            f.extend((0..sz - 2).map(|i| ((i * 29 + k * 7) % 251) as u8 | 1));
            f
        })
        .collect();
    let ref_mp4 = build_reference_mp4_with_aac(&aac_frames[..2]);
    let mut mdat_body = Vec::new();
    for (i, aac) in aac_frames.iter().enumerate() {
        let hdr: &[u8] = if i % 2 == 0 {
            &[0x65, 0x88, 0x84]
        } else {
            &[0x41, 0x9A]
        };
        push_nal(&mut mdat_body, hdr, 400 + i * 30, i as u8);
        mdat_body.extend_from_slice(aac);
    }
    let mut mp4_broken = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42");
    mp4_broken.extend_from_slice(&0u32.to_be_bytes());
    mp4_broken.extend_from_slice(b"mdat");
    mp4_broken.extend_from_slice(&mdat_body);

    let mp4_ref = tmp.path().join("donor.mp4");
    let mp4_in = tmp.path().join("unfinalized.mp4");
    let mp4_out = tmp.path().join("fixed.mp4");
    std::fs::write(&mp4_ref, &ref_mp4).unwrap();
    std::fs::write(&mp4_in, &mp4_broken).unwrap();

    let mp4_rep = json(&[
        "repair",
        s(&mp4_in),
        "--reference",
        s(&mp4_ref),
        "-o",
        s(&mp4_out),
        "--json",
    ]);
    assert_eq!(mp4_rep["format"], "mp4");
    assert_eq!(mp4_rep["codec"], "H.264");
    assert_eq!(mp4_rep["audio_codec"], "AAC");
    assert!(
        mp4_rep["audio_frames_recovered"].as_u64().unwrap() >= 2,
        "expected recovered AAC audio frames, got {mp4_rep}"
    );
}

fn build_reference_mp4_with_aac(aac_samples: &[Vec<u8>]) -> Vec<u8> {
    let ftyp = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42");

    // Video sample entry (`avc1` + `avcC` with 4-byte NAL length prefix).
    let mut avcc = vec![
        1, 0x64, 0x00, 0x28, 0xFF, 0xE1, 0, 5, 0x67, 0x64, 0, 0x28, 0xAC, 1, 0, 4, 0x68, 0xEE,
        0x3C, 0xB0,
    ];
    let _ = &mut avcc;
    let mut avc1_body = vec![0u8; 78];
    avc1_body[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index
    avc1_body[24..26].copy_from_slice(&1920u16.to_be_bytes());
    avc1_body[26..28].copy_from_slice(&1080u16.to_be_bytes());
    avc1_body[28..32].copy_from_slice(&0x0048_0000u32.to_be_bytes());
    avc1_body[32..36].copy_from_slice(&0x0048_0000u32.to_be_bytes());
    avc1_body[40..42].copy_from_slice(&1u16.to_be_bytes());
    avc1_body[74..76].copy_from_slice(&24u16.to_be_bytes());
    avc1_body[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes());
    avc1_body.extend_from_slice(&boxed(b"avcC", &avcc));
    let avc1 = boxed(b"avc1", &avc1_body);

    let v_stsd = full_box(b"stsd", 0, &[&1u32.to_be_bytes()[..], &avc1].concat());
    let v_stts = full_box(
        b"stts",
        0,
        &[
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1001u32.to_be_bytes(),
        ]
        .concat(),
    );
    let v_stsc = full_box(
        b"stsc",
        0,
        &[
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
        ]
        .concat(),
    );
    let v_stsz = full_box(
        b"stsz",
        0,
        &[0u32.to_be_bytes(), 1u32.to_be_bytes(), 16u32.to_be_bytes()].concat(),
    );
    let v_stco = full_box(
        b"stco",
        0,
        &[1u32.to_be_bytes(), 0u32.to_be_bytes()].concat(),
    );
    let v_stbl = boxed(b"stbl", &[v_stsd, v_stts, v_stsc, v_stsz, v_stco].concat());
    let v_minf = boxed(b"minf", &v_stbl);
    let mut v_mdhd_body = vec![0u8; 20];
    v_mdhd_body[8..12].copy_from_slice(&30_000u32.to_be_bytes());
    v_mdhd_body[12..16].copy_from_slice(&1001u32.to_be_bytes());
    let v_mdhd = full_box(b"mdhd", 0, &v_mdhd_body);
    let v_hdlr = full_box(b"hdlr", 0, &[&[0u8; 4][..], b"vide", &[0u8; 13]].concat());
    let v_mdia = boxed(b"mdia", &[v_mdhd, v_hdlr, v_minf].concat());
    let v_trak = boxed(b"trak", &v_mdia);

    // Audio sample entry (`mp4a` + `esds` for AAC-LC 48kHz stereo: ASC = 0x11 0x90).
    let esds_payload: &[u8] = &[
        0x03, 0x19, 0x00, 0x00, 0x00, // ES_Descriptor
        0x04, 0x11, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x02, 0xEE, 0x00, 0x00, 0x02, 0xEE,
        0x00, // DecoderConfigDescriptor
        0x05, 0x02, 0x11, 0x90, // DecoderSpecificInfo: AAC-LC, 48kHz, stereo
        0x06, 0x01, 0x02, // SLConfigDescriptor
    ];
    let mut mp4a_body = vec![0u8; 28];
    mp4a_body[6..8].copy_from_slice(&1u16.to_be_bytes());
    mp4a_body[16..18].copy_from_slice(&2u16.to_be_bytes()); // 2 channels
    mp4a_body[18..20].copy_from_slice(&16u16.to_be_bytes()); // 16-bit
    mp4a_body[24..28].copy_from_slice(&(48_000u32 << 16).to_be_bytes());
    mp4a_body.extend_from_slice(&full_box(b"esds", 0, esds_payload));
    let mp4a = boxed(b"mp4a", &mp4a_body);

    let a_stsd = full_box(b"stsd", 0, &[&1u32.to_be_bytes()[..], &mp4a].concat());
    let a_count = aac_samples.len() as u32;
    let a_stts = full_box(
        b"stts",
        0,
        &[
            1u32.to_be_bytes(),
            a_count.to_be_bytes(),
            1024u32.to_be_bytes(),
        ]
        .concat(),
    );
    let a_stsc = full_box(
        b"stsc",
        0,
        &[
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
        ]
        .concat(),
    );
    let mut a_stsz_body = Vec::new();
    a_stsz_body.extend_from_slice(&0u32.to_be_bytes());
    a_stsz_body.extend_from_slice(&a_count.to_be_bytes());
    for s in aac_samples {
        a_stsz_body.extend_from_slice(&(s.len() as u32).to_be_bytes());
    }
    let a_stsz = full_box(b"stsz", 0, &a_stsz_body);
    let mut a_stco_body = Vec::new();
    a_stco_body.extend_from_slice(&a_count.to_be_bytes());
    for _ in aac_samples {
        a_stco_body.extend_from_slice(&0u32.to_be_bytes());
    }
    let a_stco = full_box(b"stco", 0, &a_stco_body);
    let a_stbl = boxed(b"stbl", &[a_stsd, a_stts, a_stsc, a_stsz, a_stco].concat());
    let a_minf = boxed(b"minf", &a_stbl);
    let mut a_mdhd_body = vec![0u8; 20];
    a_mdhd_body[8..12].copy_from_slice(&48_000u32.to_be_bytes());
    a_mdhd_body[12..16].copy_from_slice(&(a_count * 1024).to_be_bytes());
    let a_mdhd = full_box(b"mdhd", 0, &a_mdhd_body);
    let a_hdlr = full_box(b"hdlr", 0, &[&[0u8; 4][..], b"soun", &[0u8; 13]].concat());
    let a_mdia = boxed(b"mdia", &[a_mdhd, a_hdlr, a_minf].concat());
    let a_trak = boxed(b"trak", &a_mdia);

    let mvhd = full_box(b"mvhd", 0, &[0u8; 96]);
    let moov = boxed(b"moov", &[mvhd, v_trak, a_trak].concat());
    let mut mdat_data = vec![0, 0, 0, 12, 0x65, 0x88, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    for s in aac_samples {
        mdat_data.extend_from_slice(s);
    }
    let mdat = boxed(b"mdat", &mdat_data);
    [ftyp, moov, mdat].concat()
}

// ------------------------------------------------------------------ bib diff

#[test]
fn diff_json_compares_history_points_in_session() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "apfs_hist.img", &f.image);

    let info = json(&["inspect", s(&img), "--json"]);
    let hps = info["volumes"][0]["history_points"].as_array().unwrap();
    assert!(!hps.is_empty(), "expected APFS history points");
    let oldest_id = hps[0]["id"].as_str().unwrap().to_string();

    let session_path = tmp.path().join("history.bibscan");
    let scan = json(&[
        "scan",
        s(&img),
        "-m",
        "deep",
        "--session",
        s(&session_path),
        "--json",
    ]);
    assert_eq!(scan["summary"]["status"], "completed");

    // Diff oldest checkpoint against live tree (--to omitted = live).
    let diff = json(&["diff", s(&session_path), "--from", &oldest_id, "--json"]);
    assert_eq!(diff["baseline_history_id"], oldest_id);
    assert!(diff["target_history_id"].is_null());
    assert!(diff["added"].is_array());
    assert!(diff["deleted"].is_array());
    assert!(diff["modified"].is_array());

    let human = run(&["diff", s(&session_path), "--from", &oldest_id]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("Diff "));
}

// ------------------------------------------------------------------ bib image & bib mapfile

#[test]
fn image_new_flags_and_mapfile_health_domain_retry() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let src_img = write_image(tmp.path(), "src.img", &f.image);
    let dest_img = tmp.path().join("rescued.img");
    let mapfile = tmp.path().join("rescued.map");

    // 1. Run `bib image` with the new latency/rate flags.
    let img_rep = json(&[
        "image",
        s(&src_img),
        s(&dest_img),
        "--mapfile",
        s(&mapfile),
        "--min-read-rate",
        "64K",
        "--slow-timeout-ms",
        "5000",
        "--pause-on-cliff",
        "--json",
    ]);
    assert_eq!(img_rep["completed"], true);
    assert!(mapfile.exists());

    // 2. Scan the rescued image into a session with `--auto-name`.
    let session = tmp.path().join("scan.bibscan");
    let scan_rep = json(&[
        "scan",
        s(&dest_img),
        "--auto-name",
        "--session",
        s(&session),
        "--json",
    ]);
    assert_eq!(scan_rep["summary"]["status"], "completed");

    // Pick a file entry with physical extents and mark its disk range as bad in the mapfile.
    let listed = json(&["list", s(&session), "--limit", "100", "--json"]);
    let sess = ScanSession::open(&session).unwrap();
    let part_off = sess.scan_meta().unwrap().unwrap().target.offset_bytes;
    let (entry_id, first_phys) = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|e| {
            let id = e["id"].as_i64()?;
            let d = sess.entry_details(id).ok()??;
            let phys = d.extents.iter().find_map(|x| x.phys_offset)?;
            Some((id, phys))
        })
        .expect("expected at least one file with physical extents");
    let entry_id_str = entry_id.to_string();
    drop(sess);

    let mut m = ImagingMap::load(&mapfile).unwrap();
    m.set_range(part_off + first_phys, 512, BlockStatus::BadSector);
    m.save(&mapfile).unwrap();

    // 3. `bib mapfile health --json` attributes the bad sector to that file.
    let health = json(&[
        "mapfile",
        "health",
        s(&session),
        "--mapfile",
        s(&mapfile),
        "--json",
    ]);
    assert!(health["damaged_files"].as_u64().unwrap() >= 1);
    let target_health = health["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == entry_id)
        .unwrap();
    assert_eq!(target_health["is_clean"], false);
    assert!(target_health["bad_bytes"].as_u64().unwrap() >= 512);

    // 4. `bib mapfile domain` exports a ddrescue -m domain mapfile.
    let domain_map = tmp.path().join("domain.map");
    let dom = json(&[
        "mapfile",
        "domain",
        s(&session),
        "--mapfile",
        s(&mapfile),
        "--ids",
        &entry_id_str,
        "--out",
        s(&domain_map),
        "--allow-same-device",
        "--json",
    ]);
    assert!(dom["bytes_written"].as_u64().unwrap() > 0);
    assert!(std::fs::read_to_string(&domain_map).unwrap().contains('+'));

    // 5. `bib mapfile retry` re-reads the bad sector from `src_img` and clears it.
    let retry = json(&[
        "mapfile",
        "retry",
        s(&src_img),
        "--image",
        s(&dest_img),
        "--mapfile",
        s(&mapfile),
        "--session",
        s(&session),
        "--ids",
        &entry_id_str,
        "--retries",
        "2",
        "--json",
    ]);
    assert_eq!(retry["completed"], true);
    assert_eq!(retry["bad_bytes"], 0);

    // Confirm health is now clean!
    let health_after = json(&[
        "mapfile",
        "health",
        s(&session),
        "--mapfile",
        s(&mapfile),
        "--json",
    ]);
    assert_eq!(health_after["damaged_files"], 0);
}

// ------------------------------------------------------------------ bib video-reassemble (MPEG)

#[test]
fn video_reassemble_mpeg_json_and_export() {
    let tmp = tempfile::tempdir().unwrap();

    // Build 10 valid 2048-byte MPEG-2 Program Stream packs.
    let mut mpeg = Vec::with_capacity(10 * 2048);
    for i in 0u64..10 {
        let mut pack = vec![0u8; 2048];
        // Pack start code 00 00 01 BA
        pack[0..4].copy_from_slice(&[0x00, 0x00, 0x01, 0xBA]);
        // Valid MPEG-2 SCR (marker bits set, increasing SCR base)
        let scr = i * 3003;
        pack[4] = 0x44 | (((scr >> 30) as u8 & 0x07) << 3) | (((scr >> 28) as u8) & 0x03);
        pack[5] = (scr >> 20) as u8;
        pack[6] = (((scr >> 15) as u8 & 0x1F) << 3) | 0x04 | (((scr >> 13) as u8) & 0x03);
        pack[7] = (scr >> 5) as u8;
        pack[8] = (((scr as u8) & 0x1F) << 3) | 0x04;
        pack[9] = 0x01; // scr_ext=0 + marker
        pack[10] = 0x01;
        pack[11] = 0x89;
        pack[12] = 0xC3; // mux rate + marker bits
        pack[13] = 0xF8; // stuffing length = 0
                         // PES video packet 00 00 01 E0 covering remaining 2028 bytes
        pack[14..18].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0]);
        pack[18..20].copy_from_slice(&2028u16.to_be_bytes());
        pack[20] = 0x80; // MPEG-2 PES marker
        pack[21] = 0x00;
        pack[22] = 0x00;
        // Include an MPEG sequence header in pack 0 (720x480 @ 29.97 fps)
        if i == 0 {
            pack[23..35].copy_from_slice(&[
                0x00, 0x00, 0x01, 0xB3, // sequence_header_code
                0x2D, 0x01, 0xE0, // width=720, height=480
                0x24, // 4:3 aspect, 29.97 fps
                0x09, 0xC4, 0x20, 0x00, // bitrate + marker bit 0x20
            ]);
        }
        mpeg.extend_from_slice(&pack);
    }

    let vro = write_image(tmp.path(), "VR_MOVIE.VRO", &mpeg);
    let out_dir = tmp.path().join("clips");
    let rep = json(&[
        "video-reassemble",
        s(&vro),
        "--mode",
        "mpeg",
        "--out",
        s(&out_dir),
        "--json",
    ]);
    assert_eq!(rep["mode"], "mpeg");
    let clips = rep["mpeg_clips"].as_array().unwrap();
    assert_eq!(clips.len(), 1);
    assert_eq!(clips[0]["standard"], "mpeg2");
    assert_eq!(clips[0]["width"], 720);
    assert_eq!(clips[0]["height"], 480);
    assert_eq!(rep["exported_files"], 1);
    assert!(out_dir.join("mpeg_clip_0001.mpg").exists());
}

// ------------------------------------------------------------------ bib dedup --perceptual & bib mount --webdav & bib esd

#[test]
fn dedup_perceptual_mount_webdav_and_esd_smoke() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = write_image(tmp.path(), "disk.img", &f.image);
    let session = tmp.path().join("disk.bibscan");
    let _ = json(&["scan", s(&img), "--session", s(&session), "--json"]);

    // 1. `bib dedup --perceptual --max-distance 8 --json`
    let dedup = json(&[
        "dedup",
        s(&session),
        "--perceptual",
        "--max-distance",
        "8",
        "--json",
    ]);
    assert_eq!(dedup["mode"], "perceptual");
    assert_eq!(dedup["max_distance"], 8);
    assert!(dedup["groups"].is_array());

    // 2. `bib mount --webdav --no-mount --json` (stdin closed immediately -> clean exit 0)
    let out = bib()
        .args(["mount", s(&session), "--webdav", "--no-mount", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bib mount --webdav failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mjson: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(mjson["protocol"], "webdav");
    assert!(mjson["url"]
        .as_str()
        .unwrap()
        .starts_with("http://127.0.0.1:"));

    // 3. `bib esd --json` on non-ESD disk returns exit 3 and `detected: false`.
    let esd_out = run(&["esd", s(&img), "--json"]);
    assert_eq!(esd_out.status.code(), Some(3));
    let esd_json: Value = serde_json::from_slice(&esd_out.stdout).unwrap();
    assert_eq!(esd_json["detected"], false);
}
