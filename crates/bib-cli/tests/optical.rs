//! End-to-end CLI tests for Optical Disc & Legacy Media Rescue (`bib inspect`,
//! `bib partitions`, `bib scan --history-id`, `bib recover`, `bib image --optical`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bib_io::images::optical::CD_SYNC_PATTERN;
use serde_json::Value;

const SS: usize = 2048;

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
        "bib {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bib {args:?}: {e}\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn both16(v: u16) -> [u8; 4] {
    let mut b = [0u8; 4];
    b[0..2].copy_from_slice(&v.to_le_bytes());
    b[2..4].copy_from_slice(&v.to_be_bytes());
    b
}

fn both32(v: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&v.to_le_bytes());
    b[4..8].copy_from_slice(&v.to_be_bytes());
    b
}

fn iso_rec(lba: u32, len: u32, flags: u8, name: &[u8]) -> Vec<u8> {
    let rec_len = (33 + name.len() + ((33 + name.len()) & 1)) as u8;
    let mut r = vec![0u8; rec_len as usize];
    r[0] = rec_len;
    r[2..10].copy_from_slice(&both32(lba));
    r[10..18].copy_from_slice(&both32(len));
    r[18..25].copy_from_slice(&[124, 6, 15, 12, 0, 0, 0]);
    r[25] = flags;
    r[28..32].copy_from_slice(&both16(1));
    r[32] = name.len() as u8;
    r[33..33 + name.len()].copy_from_slice(name);
    r
}

fn write_iso_pvd(img: &mut [u8], sector: usize, volume_space: u32, root: &[u8], label: &str) {
    let mut pvd = vec![0u8; SS];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    let lb = label.as_bytes();
    let n = lb.len().min(32);
    pvd[40..40 + n].copy_from_slice(&lb[..n]);
    pvd[40 + n..72].fill(b' ');
    pvd[80..88].copy_from_slice(&both32(volume_space));
    pvd[128..132].copy_from_slice(&both16(SS as u16));
    pvd[156..156 + root.len()].copy_from_slice(root);
    img[sector * SS..(sector + 1) * SS].copy_from_slice(&pvd);

    let mut term = vec![0u8; SS];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;
    img[(sector + 1) * SS..(sector + 2) * SS].copy_from_slice(&term);
}

fn write_iso_dir(img: &mut [u8], sector: usize, records: &[Vec<u8>]) {
    let mut off = 0usize;
    for rec in records {
        img[sector * SS + off..sector * SS + off + rec.len()].copy_from_slice(rec);
        off += rec.len();
    }
}

fn to_mode1_bin(logical: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((logical.len() / SS) * 2352);
    for sec in logical.as_chunks::<SS>().0 {
        let mut raw = [0u8; 2352];
        raw[0..12].copy_from_slice(&CD_SYNC_PATTERN);
        raw[15] = 1;
        raw[16..16 + SS].copy_from_slice(sec);
        out.extend_from_slice(&raw);
    }
    out
}

fn expected_wav(pcm: &[u8]) -> Vec<u8> {
    let data_size = u32::try_from(pcm.len()).unwrap();
    let riff_size = data_size + 36;
    let mut wav = Vec::with_capacity(44 + pcm.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&44_100u32.to_le_bytes());
    wav.extend_from_slice(&176_400u32.to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_size.to_le_bytes());
    wav.extend_from_slice(pcm);
    wav
}

fn write_multisession_iso_cue(dir: &Path) -> PathBuf {
    let s1_sectors = 64usize;
    let pregap = 150u32;
    let s2_start = s1_sectors as u32 + pregap;
    let total = s2_start as usize + 64;
    let mut full = vec![0u8; total * SS];

    let old_data = b"session 1 secret";
    let new_data = b"session 2 file";
    full[39 * SS..39 * SS + old_data.len()].copy_from_slice(old_data);
    let s1_root = iso_rec(20, SS as u32, 2, &[0]);
    write_iso_dir(
        &mut full,
        20,
        &[
            s1_root.clone(),
            iso_rec(20, SS as u32, 2, &[1]),
            iso_rec(39, old_data.len() as u32, 0, b"OLD.TXT;1"),
        ],
    );
    write_iso_pvd(&mut full, 16, s1_sectors as u32, &s1_root, "SESSION1");

    let new_lba = s2_start + 30;
    let s2_root_lba = s2_start + 20;
    full[new_lba as usize * SS..new_lba as usize * SS + new_data.len()].copy_from_slice(new_data);
    let s2_root = iso_rec(s2_root_lba, SS as u32, 2, &[0]);
    write_iso_dir(
        &mut full,
        s2_root_lba as usize,
        &[
            s2_root.clone(),
            iso_rec(s2_root_lba, SS as u32, 2, &[1]),
            iso_rec(new_lba, new_data.len() as u32, 0, b"NEW.TXT;1"),
        ],
    );
    write_iso_pvd(
        &mut full,
        s2_start as usize + 16,
        total as u32,
        &s2_root,
        "SESSION2",
    );

    let mut bin = to_mode1_bin(&full[0..s1_sectors * SS]);
    bin.extend_from_slice(&to_mode1_bin(
        &full[s2_start as usize * SS..(s2_start as usize + 64) * SS],
    ));

    let img_dir = dir.join("images");
    std::fs::create_dir_all(&img_dir).unwrap();
    std::fs::write(img_dir.join("multi.bin"), &bin).unwrap();
    let cue_path = img_dir.join("multi.cue");
    std::fs::write(
        &cue_path,
        format!(
            "FILE \"multi.bin\" BINARY\n\
             REM SESSION 1\n\
             TRACK 01 MODE1/2352\n\
             INDEX 01 00:00:00\n\
             REM SESSION 2\n\
             TRACK 02 MODE1/2352\n\
             PREGAP 00:02:00\n\
             INDEX 01 00:00:{s1_sectors:02}\n"
        ),
    )
    .unwrap();
    cue_path
}

#[test]
fn cli_audio_cd_inspect_partitions_scan_and_recover() {
    let tmp = tempfile::tempdir().unwrap();
    let img_dir = tmp.path().join("images");
    std::fs::create_dir_all(&img_dir).unwrap();

    let pcm: Vec<u8> = (0..(3 * 2352)).map(|i| (i % 199) as u8).collect();
    std::fs::write(img_dir.join("cd.bin"), &pcm).unwrap();
    let cue = img_dir.join("cd.cue");
    std::fs::write(
        &cue,
        "TITLE \"Live Tape\"\n\
         PERFORMER \"The Band\"\n\
         FILE \"cd.bin\" BINARY\n\
           TRACK 01 AUDIO\n\
             TITLE \"Intro\"\n\
             INDEX 01 00:00:00\n",
    )
    .unwrap();

    // `bib inspect --json` includes optical_layout and AudioCd filesystem.
    let info = json(&["inspect", s(&cue), "--json"]);
    assert_eq!(info["scheme"], "optical_toc");
    assert_eq!(info["descriptor"]["is_optical"], true);
    assert_eq!(info["optical_layout"]["disc_title"], "Live Tape");
    assert_eq!(info["optical_layout"]["tracks"][0]["title"], "Intro");
    assert_eq!(info["volumes"][0]["filesystem"]["kind"], "audiocd");

    // Human `bib inspect` displays Optical TOC and track title.
    let inspect_human = run(&["inspect", s(&cue)]);
    assert!(inspect_human.status.success());
    let inspect_text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(inspect_text.contains("Optical TOC"), "{inspect_text}");
    assert!(inspect_text.contains("Live Tape"), "{inspect_text}");
    assert!(inspect_text.contains("Intro"), "{inspect_text}");

    // `bib partitions --json` and human output report Optical TOC + optical_layout.
    let parts = json(&["partitions", s(&cue), "--json"]);
    assert_eq!(parts["live_scheme"], "optical_toc");
    assert_eq!(
        parts["optical_layout"]["tracks"].as_array().unwrap().len(),
        1
    );
    let parts_human = run(&["partitions", s(&cue)]);
    assert!(parts_human.status.success());
    assert!(String::from_utf8_lossy(&parts_human.stdout).contains("Optical TOC"));

    // `bib scan` + `bib recover` recovers exact `.wav` file.
    let session = tmp.path().join("cd.bibscan");
    let scan = json(&["scan", s(&cue), "--session", s(&session), "--json"]);
    assert_eq!(scan["summary"]["status"], "completed");

    let out = tmp.path().join("out");
    let rec = json(&["recover", s(&session), "--out", s(&out), "--json"]);
    assert_eq!(rec["files_recovered"], 1);
    assert!(rec["errors"].as_array().unwrap().is_empty());
    assert_eq!(
        std::fs::read(out.join("01 - Intro.wav")).unwrap(),
        expected_wav(&pcm)
    );
}

#[test]
fn cli_multisession_history_id_and_optical_imaging() {
    let tmp = tempfile::tempdir().unwrap();
    let cue = write_multisession_iso_cue(tmp.path());

    // Human inspect shows `--history-id iso-session:0`.
    let inspect_human = run(&["inspect", s(&cue)]);
    assert!(inspect_human.status.success());
    let text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(text.contains("--history-id iso-session:0"), "{text}");

    // Scan Session 1 via `--history-id iso-session:0` and recover `OLD.TXT`.
    let session = tmp.path().join("s1.bibscan");
    let scan = json(&[
        "scan",
        s(&cue),
        "--history-id",
        "iso-session:0",
        "--session",
        s(&session),
        "--json",
    ]);
    assert_eq!(scan["summary"]["status"], "completed");

    let out = tmp.path().join("out_s1");
    let rec = json(&["recover", s(&session), "--out", s(&out), "--json"]);
    assert_eq!(rec["files_recovered"], 1);
    assert_eq!(
        std::fs::read(out.join("OLD.TXT")).unwrap(),
        b"session 1 secret"
    );

    // `bib image --optical` with explicit overrides works cleanly on a `.iso` image.
    let iso_path = tmp.path().join("images/disc.iso");
    let iso_bytes: Vec<u8> = (0..(16 * SS)).map(|i| (i % 239) as u8).collect();
    std::fs::write(&iso_path, &iso_bytes).unwrap();
    let imaged = tmp.path().join("rescued.img");
    let img_res = json(&[
        "image",
        s(&iso_path),
        s(&imaged),
        "--optical",
        "--chunk-size",
        "32K",
        "--retries",
        "1",
        "--json",
    ]);
    assert_eq!(img_res["completed"], true);
    assert_eq!(std::fs::read(&imaged).unwrap(), iso_bytes);
}
