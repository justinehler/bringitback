//! CLI coverage of lost-partition scanning, encrypted containers, RAID assembly,
//! resumable imaging, content dedup, media repair and the session index.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use apfs_testgen::fixtures;
use serde_json::Value;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

fn bib() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bib"));
    // Never pick up credentials from the developer's environment.
    c.env_remove("BIB_PASSWORD").env_remove("BIB_RECOVERY_KEY");
    c
}

fn run(args: &[&str]) -> Output {
    bib().args(args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn parse(args: &[&str], out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("bib {args:?}: {e}\n{}\n{}", stdout(out), stderr(out)))
}

fn json(args: &[&str]) -> Value {
    let out = run(args);
    assert!(
        out.status.success(),
        "bib {args:?} failed ({:?}): {}",
        out.status.code(),
        stderr(&out)
    );
    parse(args, &out)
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

fn out_dir(dir: &Path) -> PathBuf {
    let d = dir.join("out");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// The standard APFS container padded to a multiple of `align`.
fn container(align: usize) -> Vec<u8> {
    let mut c = fixtures::standard_raw_container().image;
    c.resize(c.len().div_ceil(align) * align, 0);
    c
}

// ------------------------------------------------------------------ partitions

#[test]
fn partitions_finds_a_lost_container_and_live_ones() {
    let c = container(4096);
    let mut disk = vec![0u8; MIB];
    disk.extend_from_slice(&c);
    disk.resize(disk.len() + MIB, 0);
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "wiped.img", &disk);

    let r = json(&["partitions", s(&img), "--json"]);
    let parts = r["partitions"].as_array().unwrap();
    assert_eq!(parts.len(), 1, "{r}");
    assert_eq!(parts[0]["kind"], "apfs");
    assert_eq!(parts[0]["offset_bytes"], MIB as u64);
    assert_eq!(parts[0]["len_bytes"], c.len() as u64);
    assert_eq!(parts[0]["in_live_table"], false);
    assert!(parts[0]["confidence"].as_u64().unwrap() >= 50);
    assert!(r["live_scheme"].is_null() || r["live_scheme"] == "none");

    let text = run(&["partitions", s(&img)]);
    assert!(text.status.success());
    let t = stdout(&text);
    assert!(
        t.contains("APFS") && t.contains("lost") && t.contains("1048576"),
        "{t}"
    );

    // A deep scan finds it too.
    let deep = json(&["partitions", s(&img), "--deep", "--step", "4K", "--json"]);
    assert_eq!(deep["partitions"][0]["offset_bytes"], MIB as u64);

    // A partition the live GPT already lists is only shown with --include-live.
    let gpt = image(tmp.path(), "gpt.img", &fixtures::standard().image);
    let hidden = json(&["partitions", s(&gpt), "--json"]);
    assert!(hidden["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["in_live_table"] == false));
    let live = json(&["partitions", s(&gpt), "--include-live", "--json"]);
    assert_eq!(live["live_scheme"], "gpt");
    assert!(live["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["kind"] == "apfs" && p["in_live_table"] == true));
    // --step only makes sense with --deep.
    assert!(!run(&["partitions", s(&gpt), "--step", "4K"])
        .status
        .success());
}

// ------------------------------------------------------------------ LUKS

/// AES-XTS with `plain64` sector numbers (`key` = data key ‖ tweak key).
fn xts_encrypt(key: &[u8], data: &mut [u8], first_sector: u64) {
    let k1 = Aes256::new_from_slice(&key[..32]).unwrap();
    let k2 = Aes256::new_from_slice(&key[32..64]).unwrap();
    for (i, sector) in data.chunks_mut(512).enumerate() {
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&(first_sector + i as u64).to_le_bytes());
        let mut tb = aes::Block::from(t);
        k2.encrypt_block(&mut tb);
        let mut t: [u8; 16] = tb.into();
        for block in sector.chunks_mut(16) {
            let mut b = [0u8; 16];
            for j in 0..16 {
                b[j] = block[j] ^ t[j];
            }
            let mut bb = aes::Block::from(b);
            k1.encrypt_block(&mut bb);
            for j in 0..16 {
                block[j] = bb[j] ^ t[j];
            }
            // t *= x in GF(2^128), little-endian.
            let carry = t[15] >> 7;
            for j in (1..16).rev() {
                t[j] = (t[j] << 1) | (t[j - 1] >> 7);
            }
            t[0] = (t[0] << 1) ^ if carry == 1 { 0x87 } else { 0 };
        }
    }
}

fn pbkdf2_sha256(pass: &[u8], salt: &[u8], iters: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass, salt, iters, &mut out);
    out
}

/// A LUKS1 `aes-xts-plain64` / `sha256` container holding `plain`, built independently
/// of bib-crypto (one keyslot, a single anti-forensic stripe).
fn luks1(pass: &str, plain: &[u8]) -> Vec<u8> {
    let mk: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let payload = 4096u32; // sectors
    let mut d = vec![0u8; payload as usize * 512 + plain.len()];
    let h = &mut d[..592];
    h[..6].copy_from_slice(b"LUKS\xBA\xBE");
    h[6..8].copy_from_slice(&1u16.to_be_bytes());
    h[8..11].copy_from_slice(b"aes");
    h[40..51].copy_from_slice(b"xts-plain64");
    h[72..78].copy_from_slice(b"sha256");
    h[104..108].copy_from_slice(&payload.to_be_bytes());
    h[108..112].copy_from_slice(&64u32.to_be_bytes());
    let mk_salt = [0x5Au8; 32];
    h[112..132].copy_from_slice(&pbkdf2_sha256(&mk, &mk_salt, 1000, 20));
    h[132..164].copy_from_slice(&mk_salt);
    h[164..168].copy_from_slice(&1000u32.to_be_bytes());
    h[168..204].copy_from_slice(b"0b5e55ed-1234-4cde-8f00-0123456789ab");
    let salt = [0xA5u8; 32];
    for i in 0..8usize {
        let o = 208 + i * 48;
        let active: u32 = if i == 0 { 0x00AC_71F3 } else { 0x0000_DEAD };
        h[o..o + 4].copy_from_slice(&active.to_be_bytes());
        h[o + 4..o + 8].copy_from_slice(&2000u32.to_be_bytes());
        h[o + 8..o + 40].copy_from_slice(&salt);
        h[o + 40..o + 44].copy_from_slice(&(8 + i as u32 * 8).to_be_bytes());
        h[o + 44..o + 48].copy_from_slice(&1u32.to_be_bytes());
    }
    let dk = pbkdf2_sha256(pass.as_bytes(), &salt, 2000, 64);
    let mut slot = mk.clone();
    slot.resize(512, 0);
    xts_encrypt(&dk, &mut slot, 0);
    d[8 * 512..9 * 512].copy_from_slice(&slot);
    let base = payload as usize * 512;
    d[base..].copy_from_slice(plain);
    xts_encrypt(&mk, &mut d[base..], 0);
    d
}

#[test]
fn luks_containers_unlock_for_inspect_scan_unlock_and_recover() {
    let plain = container(4096);
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "luks.img", &luks1("correct horse", &plain));
    let pw = tmp.path().join("pw.txt");
    std::fs::write(&pw, "correct horse\n").unwrap();
    let bad = tmp.path().join("bad.txt");
    std::fs::write(&bad, "wrong\n").unwrap();

    // Locked: inspect shows the container without credentials.
    let locked = json(&["inspect", s(&img), "--json"]);
    let c = &locked["encrypted_containers"][0];
    assert_eq!(c["kind"], "luks1");
    assert_eq!(c["unlocked"], false);
    assert_eq!(c["cipher"], "aes-xts-plain64");
    let text = stdout(&run(&["inspect", s(&img)]));
    assert!(
        text.contains("LUKS1 container") && text.contains("bib unlock"),
        "{text}"
    );

    // Unlocked: the APFS volume inside is listed.
    let open = json(&["inspect", s(&img), "--password-file", s(&pw), "--json"]);
    let c = &open["encrypted_containers"][0];
    assert_eq!(c["unlocked"], true, "{c}");
    assert_eq!(c["plaintext_bytes"], plain.len() as u64);
    assert_eq!(c["contents"]["volumes"][0]["filesystem"]["kind"], "apfs");

    // Wrong or missing credentials fail clearly and never echo the secret.
    let wrong = run(&[
        "scan",
        s(&img),
        "--password-file",
        s(&bad),
        "-s",
        s(&tmp.path().join("w.bibscan")),
    ]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(
        stderr(&wrong).contains("wrong password"),
        "{}",
        stderr(&wrong)
    );
    assert!(!stderr(&wrong).contains("wrong\n") && !stdout(&wrong).contains("correct horse"));
    let none = run(&["scan", s(&img), "-s", s(&tmp.path().join("n.bibscan"))]);
    assert_eq!(none.status.code(), Some(1));
    assert!(stderr(&none).contains("locked"), "{}", stderr(&none));

    // Scan inside it (password from the environment) and recover from the session.
    let session = tmp.path().join("luks.bibscan");
    let args = ["scan", s(&img), "-s", s(&session), "--json"];
    let out = bib()
        .args(args)
        .env("BIB_PASSWORD", "correct horse")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let scan = parse(&args, &out);
    assert_eq!(scan["summary"]["status"], "completed");
    assert!(scan["stats"]["files"].as_u64().unwrap() > 10);

    let rec_out = out_dir(tmp.path()).join("recovered");
    let r = json(&[
        "recover",
        s(&session),
        "--out",
        s(&rec_out),
        "--search",
        "notes",
        "--password-file",
        s(&pw),
        "--json",
    ]);
    assert_eq!(r["files_recovered"], 1, "{r}");
    // Reopening the session needs the credentials again.
    let again = run(&[
        "recover",
        s(&session),
        "--out",
        s(&rec_out),
        "--search",
        "notes",
    ]);
    assert_eq!(again.status.code(), Some(1));

    // bib unlock verifies the password and can export the plaintext.
    let plain_img = out_dir(tmp.path()).join("plain.img");
    let u = json(&[
        "unlock",
        s(&img),
        "--password-file",
        s(&pw),
        "--output",
        s(&plain_img),
        "--json",
    ]);
    assert_eq!(u["container"]["kind"], "luks1");
    assert_eq!(u["image"]["completed"], true);
    assert_eq!(std::fs::read(&plain_img).unwrap(), plain);
    // Not next to the source image.
    let near = run(&[
        "unlock",
        s(&img),
        "--password-file",
        s(&pw),
        "--output",
        s(&img.parent().unwrap().join("p.img")),
    ]);
    assert_eq!(near.status.code(), Some(1));
    // A plain image has no container.
    let apfs = image(tmp.path(), "apfs.img", &plain);
    let nothing = run(&["unlock", s(&apfs), "--password-file", s(&pw)]);
    assert_eq!(nothing.status.code(), Some(1));
    assert!(stderr(&nothing).contains("no encrypted container"));
}

// ------------------------------------------------------------------ RAID

/// An md 1.2 superblock (4 KiB, written 4 KiB into the member).
#[allow(clippy::too_many_arguments)]
fn md_v12(
    uuid: [u8; 16],
    level: i32,
    chunk: u64,
    n: u32,
    role: u16,
    data_offset: u64,
    data_size: u64,
) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(&0xA92B_4EFCu32.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[16..32].copy_from_slice(&uuid);
    b[32..40].copy_from_slice(b"host:md0");
    b[72..76].copy_from_slice(&(level as u32).to_le_bytes());
    b[80..88].copy_from_slice(&(data_size / 512).to_le_bytes());
    b[88..92].copy_from_slice(&((chunk / 512) as u32).to_le_bytes());
    b[92..96].copy_from_slice(&n.to_le_bytes());
    b[128..136].copy_from_slice(&(data_offset / 512).to_le_bytes());
    b[136..144].copy_from_slice(&(data_size / 512).to_le_bytes());
    b[144..152].copy_from_slice(&8u64.to_le_bytes());
    b[160..164].copy_from_slice(&u32::from(role).to_le_bytes());
    b[168..184].copy_from_slice(&[role as u8 + 0x10; 16]);
    b[200..208].copy_from_slice(&7u64.to_le_bytes());
    b[220..224].copy_from_slice(&n.to_le_bytes());
    for i in 0..n as usize {
        b[256 + i * 2..258 + i * 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    let len = 256 + n as usize * 2;
    let mut sum = 0u64;
    for w in b[..len].as_chunks::<4>().0 {
        sum += u64::from(u32::from_le_bytes(*w));
    }
    if len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes([b[len - 2], b[len - 1]]));
    }
    let folded = ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32;
    b[216..220].copy_from_slice(&folded.to_le_bytes());
    b
}

/// Splits `data` into RAID 0 stripes over `n` members.
fn stripe(data: &[u8], n: usize, chunk: usize) -> Vec<Vec<u8>> {
    let mut m = vec![Vec::new(); n];
    for (i, c) in data.chunks(chunk).enumerate() {
        m[i % n].extend_from_slice(c);
    }
    m
}

#[test]
fn raid_probe_and_assemble_md_and_manual_arrays() {
    let chunk = 64 * KIB;
    let logical = container(2 * chunk);
    let stripes = stripe(&logical, 2, chunk);
    let tmp = tempfile::tempdir().unwrap();
    let uuid = [0x42u8; 16];
    let members: Vec<PathBuf> = stripes
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let mut d = vec![0u8; MIB];
            d[4096..8192].copy_from_slice(&md_v12(
                uuid,
                0,
                chunk as u64,
                2,
                i as u16,
                MIB as u64,
                data.len() as u64,
            ));
            d.extend_from_slice(data);
            image(tmp.path(), &format!("md{i}.img"), &d)
        })
        .collect();

    let p = json(&["raid", "probe", s(&members[0]), s(&members[1]), "--json"]);
    let m = p["members"].as_array().unwrap();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0]["kind"], "md");
    assert_eq!(m[1]["md"]["role"], 1);
    let v = &p["volumes"][0];
    assert_eq!(v["kind"], "md");
    assert_eq!(v["available"], true);
    assert_eq!(v["size_bytes"], logical.len() as u64);
    assert_eq!(v["contents"]["volumes"][0]["filesystem"]["kind"], "apfs");
    let text = stdout(&run(&["raid", "probe", s(&members[0]), s(&members[1])]));
    assert!(text.contains("RAID 0") && text.contains("APFS"), "{text}");

    // Automatic assembly to an image.
    let out = out_dir(tmp.path());
    let array = out.join("array.img");
    let a = json(&[
        "raid",
        "assemble",
        s(&members[0]),
        s(&members[1]),
        "--output",
        s(&array),
        "--json",
    ]);
    assert_eq!(a["image"]["completed"], true);
    assert_eq!(std::fs::read(&array).unwrap(), logical);
    // Inspecting without --output shows what the array holds.
    let i = json(&["raid", "assemble", s(&members[0]), s(&members[1]), "--json"]);
    assert_eq!(
        i["volume"]["contents"]["volumes"][0]["filesystem"]["kind"],
        "apfs"
    );

    // Manual assembly of bare stripes (metadata lost), in member order.
    let bare: Vec<PathBuf> = stripes
        .iter()
        .enumerate()
        .map(|(i, d)| image(tmp.path(), &format!("bare{i}.img"), d))
        .collect();
    assert!(
        json(&["raid", "probe", s(&bare[0]), s(&bare[1]), "--json"])["members"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let manual = out.join("manual.img");
    let r = json(&[
        "raid",
        "assemble",
        s(&bare[0]),
        s(&bare[1]),
        "--level",
        "raid0",
        "--chunk",
        "64K",
        "--output",
        s(&manual),
        "--json",
    ]);
    assert_eq!(r["image"]["completed"], true);
    assert_eq!(std::fs::read(&manual).unwrap(), logical);
    // Wrong member order gives different bytes; a degraded mirror still assembles.
    let mirror = json(&[
        "raid",
        "assemble",
        s(&members[0]),
        "missing",
        "--level",
        "raid1",
        "--data-offset",
        "1M",
        "--json",
    ]);
    assert_eq!(mirror["volume"]["available"], true);
    assert!(mirror["volume"]["warnings"][0]
        .as_str()
        .unwrap()
        .contains("missing"));
    // RAID 0 cannot run without a member.
    let broken = run(&[
        "raid",
        "assemble",
        s(&bare[0]),
        "missing",
        "--level",
        "raid0",
    ]);
    assert_eq!(broken.status.code(), Some(1));
}

// ------------------------------------------------------------------ imaging

#[test]
fn image_mapfile_resumes_and_reverse_copies() {
    let src_bytes = container(4096);
    let tmp = tempfile::tempdir().unwrap();
    let src = image(tmp.path(), "src.img", &src_bytes);
    let out = out_dir(tmp.path());

    // Fresh run with a ddrescue mapfile.
    let dest = out.join("copy.img");
    let map = out.join("copy.map");
    let r = json(&[
        "image",
        s(&src),
        s(&dest),
        "--mapfile",
        s(&map),
        "--retries",
        "2",
        "--skip-size",
        "1M",
        "--json",
    ]);
    assert_eq!(r["completed"], true);
    assert_eq!(r["resumed"], false);
    assert_eq!(r["rescued_bytes"], src_bytes.len() as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), src_bytes);
    let text = std::fs::read_to_string(&map).unwrap();
    assert!(text.starts_with("# Mapfile"), "{text}");
    assert!(
        text.contains(&format!("0x00000000  0x{:08X}  +", src_bytes.len())),
        "{text}"
    );

    // Resume: the first half is already rescued (its image bytes are a marker that a
    // resumed run must not overwrite); only the rest is read.
    let half = src_bytes.len() / 2;
    let dest2 = out.join("resume.img");
    let mut partial = vec![0xEEu8; half];
    partial.resize(src_bytes.len(), 0);
    std::fs::write(&dest2, &partial).unwrap();
    let map2 = out.join("resume.map");
    std::fs::write(
        &map2,
        format!(
            "# Mapfile. Created by GNU ddrescue\n# current_pos  current_status  current_pass\n\
             0x{half:08X}     ?               1\n#      pos        size  status\n\
             0x00000000  0x{half:08X}  +\n0x{half:08X}  0x{:08X}  ?\n",
            src_bytes.len() - half
        ),
    )
    .unwrap();
    let r = json(&["image", s(&src), s(&dest2), "--mapfile", s(&map2), "--json"]);
    assert_eq!(r["resumed"], true);
    assert_eq!(r["completed"], true);
    let got = std::fs::read(&dest2).unwrap();
    assert!(got[..half].iter().all(|&b| b == 0xEE));
    assert_eq!(got[half..], src_bytes[half..]);
    let human = run(&["image", s(&src), s(&dest2), "--mapfile", s(&map2)]);
    assert!(human.status.success());
    assert!(stdout(&human).contains("Mapfile"));

    // A mapfile without its image cannot resume.
    let orphan = run(&[
        "image",
        s(&src),
        s(&out.join("gone.img")),
        "--mapfile",
        s(&map2),
    ]);
    assert_eq!(orphan.status.code(), Some(1));
    assert!(stderr(&orphan).contains("cannot resume"));

    // Reverse first pass, JSON mapfile.
    let dest3 = out.join("reverse.img");
    let map3 = out.join("reverse.map.json");
    let r = json(&[
        "image",
        s(&src),
        s(&dest3),
        "--mapfile",
        s(&map3),
        "--reverse",
        "--json",
    ]);
    assert_eq!(r["completed"], true);
    assert_eq!(std::fs::read(&dest3).unwrap(), src_bytes);
    let m: Value = serde_json::from_slice(&std::fs::read(&map3).unwrap()).unwrap();
    assert!(m.is_object());

    // Existing destination without a mapfile is never clobbered.
    let again = run(&["image", s(&src), s(&dest)]);
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr(&again).contains("already exists"));
}

// ------------------------------------------------------------------ dedup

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
fn dedup_folds_identical_carved_files() {
    let a = png(1, 20_000);
    let b = png(2, 30_000);
    let mut raw = vec![0u8; 4 * MIB];
    raw[4096..4096 + a.len()].copy_from_slice(&a);
    raw[MIB..MIB + a.len()].copy_from_slice(&a);
    raw[3 * MIB..3 * MIB + b.len()].copy_from_slice(&b);
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "raw.dd", &raw);
    let session = tmp.path().join("raw.bibscan");
    let scan = json(&[
        "scan",
        s(&img),
        "--mode",
        "carve",
        "-s",
        s(&session),
        "--json",
    ]);
    assert_eq!(scan["stats"]["carved_files"], 3);

    let d = json(&["dedup", s(&session), "--json"]);
    assert_eq!(d["files_considered"], 3);
    let groups = d["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "{d}");
    assert_eq!(groups[0]["size"], a.len() as u64);
    assert_eq!(groups[0]["duplicates"].as_array().unwrap().len(), 1);
    assert_eq!(d["reclaimable_bytes"], a.len() as u64);
    assert_eq!(d["duplicate_files"], 1);
    // The earliest copy is kept.
    assert!(groups[0]["canonical"]["path"]
        .as_str()
        .unwrap()
        .contains("000000001000"));

    let text = stdout(&run(&["dedup", s(&session)]));
    assert!(
        text.contains("reclaimable") && text.contains("keep"),
        "{text}"
    );
    // Filters narrow the candidates.
    let none = json(&[
        "dedup",
        s(&session),
        "--search",
        "nothing-matches",
        "--json",
    ]);
    assert_eq!(none["groups"].as_array().unwrap().len(), 0);
}

// ------------------------------------------------------------------ repair

fn truncated_jpeg() -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8];
    // APP0 / JFIF.
    j.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    j.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    // SOS header (one component).
    j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    // Entropy-coded data, then zeros where the rest of the file was never written.
    j.extend((0..3000u32).map(|i| (i * 7 % 251) as u8 & 0x7F));
    j.extend_from_slice(&[0u8; 700]);
    j
}

#[test]
fn repair_fixes_jpegs_and_explains_videos() {
    let tmp = tempfile::tempdir().unwrap();
    let broken = truncated_jpeg();
    let input = image(tmp.path(), "photo.jpg", &broken);
    let out = out_dir(tmp.path());
    let fixed = out.join("photo-fixed.jpg");

    let r = json(&["repair", s(&input), "-o", s(&fixed), "--json"]);
    assert_eq!(r["format"], "jpeg");
    let data = std::fs::read(&fixed).unwrap();
    assert_eq!(&data[data.len() - 2..], &[0xFF, 0xD9]);
    assert_eq!(data.len(), broken.len() - 700 + 2);
    let actions: Vec<&str> = r["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert!(
        actions.iter().any(|a| a.contains("end-of-image")),
        "{actions:?}"
    );
    assert!(
        actions.iter().any(|a| a.contains("trimmed 700")),
        "{actions:?}"
    );
    // The input is untouched; the output is never overwritten by accident.
    assert_eq!(std::fs::read(&input).unwrap(), broken);
    let exists = run(&["repair", s(&input), "-o", s(&fixed)]);
    assert_eq!(exists.status.code(), Some(1));
    assert!(stderr(&exists).contains("already exists"));
    let human = run(&["repair", s(&input), "-o", s(&fixed), "--overwrite"]);
    assert!(human.status.success());
    assert!(stdout(&human).contains("end-of-image"));
    assert_eq!(
        run(&["repair", s(&input), "-o", s(&input)]).status.code(),
        Some(1)
    );

    // A complete JPEG needs nothing (exit 2).
    let ok = image(tmp.path(), "fine.jpg", &data);
    let none = run(&["repair", s(&ok), "-o", s(&out.join("x.jpg"))]);
    assert_eq!(none.status.code(), Some(2));
    assert!(!out.join("x.jpg").exists());

    // A video without its index needs a reference recording.
    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom\0\0\x02\0isomavc1");
    mp4.extend_from_slice(&0u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    mp4.extend_from_slice(&[0x00, 0x00, 0x00, 0x05, 0x65, 0x88, 0x84, 0x00, 0x10]);
    let video = image(tmp.path(), "clip.MOV", &mp4);
    let v = run(&["repair", s(&video), "-o", s(&out.join("clip.mov"))]);
    assert_eq!(v.status.code(), Some(1));
    assert!(stderr(&v).contains("--reference"), "{}", stderr(&v));
    // Unknown formats are refused.
    let txt = image(tmp.path(), "notes.txt", b"hello");
    let u = run(&["repair", s(&txt), "-o", s(&out.join("n.txt"))]);
    assert_eq!(u.status.code(), Some(1));
}

// ------------------------------------------------------------------ sessions

#[test]
fn sessions_list_flags_interrupted_scans_and_prunes() {
    use bib_engine::{EngineEvent, ScanConfig, ScanSession, Scanner, Source};

    let f = fixtures::standard();
    let tmp = tempfile::tempdir().unwrap();
    let img = image(tmp.path(), "disk.img", &f.image);
    let dir = tmp.path().join("sessions");
    std::fs::create_dir_all(&dir).unwrap();
    let done = dir.join("disk.bibscan");
    json(&["scan", s(&img), "-s", s(&done), "--json"]);
    assert!(dir.join("recent-sessions.json").is_file());

    // A scan that dies mid-way stays marked running on disk.
    let crashed = dir.join("crashed.bibscan");
    let res = std::panic::catch_unwind(|| {
        let source = Source::open(&img).unwrap();
        let mut session = ScanSession::open_or_create(&crashed).unwrap();
        let _ = Scanner::with_default_drivers().run(
            &source,
            &ScanConfig::default(),
            &mut session,
            &mut |ev| {
                if matches!(ev, EngineEvent::Progress(_) | EngineEvent::EntriesBatch(_)) {
                    panic!("simulated crash");
                }
            },
        );
    });
    assert!(res.is_err());

    let list = json(&["sessions", "list", "--dir", s(&dir), "--json"]);
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    let find = |name: &str| {
        rows.iter()
            .find(|r| r["session_path"].as_str().unwrap().ends_with(name))
            .unwrap()
            .clone()
    };
    let ok = find("disk.bibscan");
    assert_eq!(ok["status"], "completed");
    assert_eq!(ok["resumable"], false);
    let bad = find("crashed.bibscan");
    assert_eq!(bad["interrupted"], true);
    assert_eq!(bad["resumable"], true);
    assert!(bad["resume_command"]
        .as_str()
        .unwrap()
        .starts_with("bib scan "));
    let only = json(&[
        "sessions",
        "list",
        "--dir",
        s(&dir),
        "--resumable",
        "--json",
    ]);
    assert_eq!(only.as_array().unwrap().len(), 1);
    let text = stdout(&run(&["sessions", "list", "--dir", s(&dir)]));
    assert!(
        text.contains("interrupted") && text.contains("resumable"),
        "{text}"
    );

    std::fs::remove_file(&done).unwrap();
    let p = json(&["sessions", "prune", "--dir", s(&dir), "--json"]);
    assert_eq!(p["pruned"], 1);
    let list = json(&["sessions", "list", "--dir", s(&dir), "--json"]);
    assert_eq!(list.as_array().unwrap().len(), 1);
    // A missing folder is an error, not an empty list.
    assert!(
        !run(&["sessions", "list", "--dir", s(&tmp.path().join("nope"))])
            .status
            .success()
    );
}
