//! Runs the real `bib` binary against generated images and checks its JSON output.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use apfs_testgen::fixtures;
use bib_engine::helper::HelperClient;
use bib_engine::{ScanConfig, ScanMode, ScanSession, ScanStatus, Scanner, Source};
use serde_json::Value;
use sha2::{Digest, Sha256};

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

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn tree_hashes(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, sha256(&std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// Writes `bytes` to `<dir>/images/<name>` (outputs go elsewhere: the guard refuses the
/// image's own folder).
fn image(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let d = dir.join("images");
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn inspect_scan_list_recover() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "disk.img", &f.image);
    let vol = format!("/{}", f.volume_name);

    let info = json(&["inspect", s(&img), "--json"]);
    assert_eq!(info["scheme"], "gpt");
    assert_eq!(info["volumes"][0]["partition"], 1);
    assert_eq!(info["volumes"][0]["filesystem"]["kind"], "apfs");
    assert!(!info["volumes"][0]["history_points"]
        .as_array()
        .unwrap()
        .is_empty());
    let text = run(&["inspect", s(&img)]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("APFS"));

    let session = tmp.path().join("disk.bibscan");
    let scan = json(&["scan", s(&img), "--session", s(&session), "--json"]);
    assert_eq!(scan["summary"]["status"], "completed");
    assert_eq!(scan["summary"]["target"]["partition"], 1);
    assert!(scan["stats"]["files"].as_u64().unwrap() as usize >= f.files.len() - 1);

    let found = json(&["list", s(&session), "--search", "notes", "--json"]);
    assert_eq!(found["total"], 1);
    assert_eq!(
        found["entries"][0]["path"],
        format!("{vol}/Documents/Projects/alpha/notes.md")
    );
    let page = json(&[
        "list",
        s(&session),
        "--limit",
        "5",
        "--sort",
        "size",
        "--desc",
        "--json",
    ]);
    assert_eq!(page["entries"].as_array().unwrap().len(), 5);
    assert!(page["total"].as_u64().unwrap() > 5);
    assert_eq!(page["entries"][0]["name"], "sparse.img");
    let human = run(&["list", s(&session), "--limit", "3"]);
    assert!(String::from_utf8_lossy(&human.stdout).contains("Showing 1–3 of"));

    // Recover a folder by path; hashes must match the fixture.
    let out = tmp.path().join("out");
    let r = json(&[
        "recover",
        s(&session),
        "--out",
        s(&out),
        "--path",
        &format!("{vol}/Documents/Projects"),
        "--json",
    ]);
    let want: BTreeMap<String, String> = f
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("Documents/Projects/"))
        .map(|(p, d)| (p.trim_start_matches("Documents/").to_string(), sha256(d)))
        .collect();
    assert_eq!(r["files_recovered"].as_u64().unwrap() as usize, want.len());
    assert!(r["errors"].as_array().unwrap().is_empty());
    assert_eq!(tree_hashes(&out), want);

    // Recover by id; then again with --conflict skip.
    let id = found["entries"][0]["id"].as_i64().unwrap().to_string();
    let out2 = tmp.path().join("out2");
    let r = json(&[
        "recover",
        s(&session),
        "--out",
        s(&out2),
        "--id",
        &id,
        "--json",
    ]);
    assert_eq!(r["files_recovered"], 1);
    let r = json(&[
        "recover",
        s(&session),
        "--out",
        s(&out2),
        "--id",
        &id,
        "--conflict",
        "skip",
        "--json",
    ]);
    assert_eq!(r["files_recovered"], 0);
    assert_eq!(r["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(
        std::fs::read(out2.join("notes.md")).unwrap(),
        f.files["Documents/Projects/alpha/notes.md"]
    );

    // The same-folder guard: refuse the image's folder unless explicitly allowed.
    let unsafe_out = img.parent().unwrap().join("recovered");
    let denied = run(&["recover", s(&session), "--out", s(&unsafe_out), "--id", &id]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("refusing"));
    assert!(!unsafe_out.exists());
    let allowed = json(&[
        "recover",
        s(&session),
        "--out",
        s(&unsafe_out),
        "--id",
        &id,
        "--allow-same-device",
        "--json",
    ]);
    assert_eq!(allowed["files_recovered"], 1);

    // Unknown paths are reported clearly.
    let missing = run(&["recover", s(&session), "--out", s(&out2), "--path", "/nope"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no entry at /nope"));
}

#[test]
fn deep_scan_and_deleted_recovery() {
    let f = fixtures::multi_checkpoint();
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "multi.img", &f.image);
    let session = tmp.path().join("multi.bibscan");
    let scan = json(&[
        "scan",
        s(&img),
        "-s",
        s(&session),
        "--mode",
        "deep",
        "--json",
    ]);
    assert_eq!(scan["summary"]["status"], "completed");
    assert_eq!(
        scan["stats"]["deleted_files"].as_u64().unwrap() as usize,
        f.deleted.len()
    );

    let deleted = json(&["list", s(&session), "--deleted-only", "--json"]);
    assert_eq!(deleted["total"].as_u64().unwrap() as usize, f.deleted.len());
    assert!(deleted["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["source"] == "deleted_checkpoint"));

    let out = tmp.path().join("out");
    let r = json(&[
        "recover",
        s(&session),
        "--out",
        s(&out),
        "--deleted-only",
        "--json",
    ]);
    assert_eq!(
        r["files_recovered"].as_u64().unwrap() as usize,
        f.deleted.len()
    );
    let want: BTreeMap<String, String> = f
        .deleted
        .iter()
        .map(|(p, d)| (format!("{}/{p}", f.volume_name), sha256(d)))
        .collect();
    assert_eq!(tree_hashes(&out), want);

    // Re-running the same scan resumes the session and adds nothing.
    let again = json(&[
        "scan",
        s(&img),
        "-s",
        s(&session),
        "--mode",
        "deep",
        "--json",
    ]);
    assert_eq!(again["summary"]["resumed"], true);
    assert_eq!(again["summary"]["entries_found"], 0);
    // --new starts over.
    let fresh = json(&[
        "scan",
        s(&img),
        "-s",
        s(&session),
        "--mode",
        "fast",
        "--new",
        "--json",
    ]);
    assert_eq!(fresh["summary"]["resumed"], false);
    assert_eq!(fresh["stats"]["deleted_files"], 0);
}

fn png(seed: u8, len: usize) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let mut c = 0xFFFF_FFFFu32;
        for &b in &out[start..] {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        out.extend_from_slice(&(!c).to_be_bytes());
    }
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = 32u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&32u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut v, b"IHDR", &ihdr);
    let idat: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    chunk(&mut v, b"IDAT", &idat);
    chunk(&mut v, b"IEND", &[]);
    v
}

#[test]
fn one_shot_carve_recovery() {
    let a = png(1, 9_000);
    let b = png(2, 40_000);
    let mut raw = vec![0u8; 4 << 20];
    raw[1024..1024 + a.len()].copy_from_slice(&a);
    raw[(2 << 20) + 512..(2 << 20) + 512 + b.len()].copy_from_slice(&b);
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "raw.dd", &raw);

    // A metadata scan of a raw image explains what to do.
    let fast = run(&["scan", s(&img), "-s", s(&tmp.path().join("x.bibscan"))]);
    assert_eq!(fast.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fast.stderr).contains("carve mode"));

    let out = tmp.path().join("out");
    let r = json(&[
        "recover",
        s(&img),
        "--out",
        s(&out),
        "--mode",
        "carve",
        "--raw",
        "--json",
    ]);
    assert_eq!(r["files_recovered"], 2);
    let got: Vec<String> = tree_hashes(&out).into_values().collect();
    let mut want = vec![sha256(&a), sha256(&b)];
    want.sort();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    assert_eq!(got_sorted, want);
    assert!(out.join("$Carved/Photos/carved_000000000400.png").is_file());

    // One-shot mode checks the destination before scanning.
    let denied = run(&[
        "recover",
        s(&img),
        "--out",
        s(&img.parent().unwrap().join("o")),
        "--mode",
        "carve",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("refusing"));
}

#[test]
fn image_command_copies_and_maps() {
    let f = fixtures::standard_raw_container();
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "src.img", &f.image);
    let dest = tmp.path().join("copy.img");
    let map = tmp.path().join("copy.map.json");
    let r = json(&["image", s(&img), s(&dest), "--map", s(&map), "--json"]);
    assert_eq!(r["completed"], true);
    assert_eq!(r["bad_bytes"], 0);
    assert_eq!(std::fs::read(&dest).unwrap(), f.image);
    let m: Value = serde_json::from_slice(&std::fs::read(&map).unwrap()).unwrap();
    assert_eq!(m["source_len"].as_u64().unwrap(), f.image.len() as u64);
    // Never clobbers an existing file without --overwrite.
    let again = run(&["image", s(&img), s(&dest)]);
    assert_eq!(again.status.code(), Some(1));
    // Never next to the source image.
    let near = run(&[
        "image",
        s(&img),
        s(&img.parent().unwrap().join("copy2.img")),
    ]);
    assert_eq!(near.status.code(), Some(1));
}

#[test]
fn helper_serves_reads_to_a_scan() {
    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "disk.img", &f.image);

    // --read-only is mandatory.
    assert!(!run(&["helper"]).status.success());

    // Without --allow-files only device nodes may be opened.
    let mut cmd = bib();
    cmd.args(["helper", "--read-only"]);
    let client = Arc::new(HelperClient::spawn(cmd).unwrap());
    let err = client.open_device(s(&img)).unwrap_err();
    assert!(err.to_string().contains("not a disk device"), "{err}");
    drop(client);

    let mut cmd = bib();
    cmd.args(["helper", "--read-only", "--allow-files"]);
    let client = Arc::new(HelperClient::spawn(cmd).unwrap());
    let dev = client.open_device(s(&img)).unwrap();
    let source = Source::from_device("helper", Arc::new(dev)).unwrap();
    let mut session = ScanSession::in_memory().unwrap();
    let summary = Scanner::with_default_drivers()
        .run(
            &source,
            &ScanConfig {
                mode: ScanMode::FastOnly,
                ..ScanConfig::default()
            },
            &mut session,
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(summary.status, ScanStatus::Completed);
    assert!(summary.entries_found as usize >= f.files.len() - 1);
    // The image was only read.
    assert_eq!(sha256(&std::fs::read(&img).unwrap()), sha256(&f.image));
}

#[test]
fn devices_json_is_always_valid() {
    let v = json(&["devices", "--json"]);
    assert!(v.is_array());
}

#[test]
fn exit_codes_and_json_errors_follow_the_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing.bibscan");

    // A hard error: exit 1, and `--json` callers still get a JSON object on stdout.
    let err = run(&["list", s(&missing), "--json"]);
    assert_eq!(err.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&err.stdout).unwrap_or_else(|e| {
        panic!("{e}: {}", String::from_utf8_lossy(&err.stdout));
    });
    assert!(v["error"].as_str().is_some_and(|m| !m.is_empty()));
    assert_eq!(v["exitCode"], 1);
    assert!(!err.stderr.is_empty());

    // Without --json, stdout stays empty.
    let plain = run(&["list", s(&missing)]);
    assert_eq!(plain.status.code(), Some(1));
    assert!(plain.stdout.is_empty());

    // Invalid arguments: exit 2 (clap's usage-error convention), JSON too when asked.
    let usage = run(&["list", "--no-such-flag", "--json"]);
    assert_eq!(usage.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&usage.stdout).unwrap();
    assert_eq!(v["exitCode"], 2);
    assert!(v["error"]
        .as_str()
        .is_some_and(|m| m.contains("no-such-flag")));
    assert_eq!(run(&["frobnicate"]).status.code(), Some(2));

    // Help and version are not errors.
    assert_eq!(run(&["--help"]).status.code(), Some(0));
    assert_eq!(run(&["--version"]).status.code(), Some(0));
}
