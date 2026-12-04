//! Validation against files written by real tools.
//!
//! Each case shells out to a common tool (gzip, pigz, zstd, xz, bzip2, tar, 7z, gpg,
//! python3, ffmpeg) to produce a real file, then checks that the carver finds it at
//! its exact offset and size, that damaged camera videos are repaired into files
//! ffmpeg decodes, and that raster previews decode real encoder output. Cases whose
//! tool is missing are skipped with a note, so the suite passes on minimal machines.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bib_carver::raster_preview::transcode_preview_to_png;
use bib_carver::repair::{RepairAction, repair_mp4};
use bib_carver::{CarveConfig, Carver, CategorySet};
use common::Rng;

fn tmp(tag: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("real-tools-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs a command; `None` when the program is missing or fails.
fn run(dir: &Path, program: &str, args: &[&str]) -> Option<()> {
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "{program} {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(())
}

fn sh(dir: &Path, script: &str) -> Option<()> {
    run(dir, "sh", &["-c", script])
}

fn sample_text(rng: &mut Rng, n: usize) -> Vec<u8> {
    let words: [&[u8]; 8] = [
        b"recover ",
        b"photos ",
        b"from ",
        b"the ",
        b"apfs ",
        b"volume ",
        b"today\n",
        b"42 ",
    ];
    let mut v = Vec::new();
    while v.len() < n {
        v.extend_from_slice(words[rng.below(8) as usize]);
        if rng.below(50) == 0 {
            v.extend(rng.bytes(16));
        }
    }
    v.truncate(n);
    v
}

#[test]
fn carver_finds_real_tool_output_exactly() {
    let dir = tmp("carve");
    let mut rng = Rng::new(77);
    std::fs::write(dir.join("text.txt"), sample_text(&mut rng, 400_000)).unwrap();
    std::fs::write(dir.join("small.txt"), sample_text(&mut rng, 9_000)).unwrap();
    std::fs::write(dir.join("noise.bin"), rng.bytes(120_000)).unwrap();

    // (file, expected extension, command producing it)
    let cases: &[(&str, &str, &str)] = &[
        ("a.gz", "gz", "gzip -9 -c text.txt > a.gz"),
        (
            "multi.gz",
            "gz",
            "gzip -c small.txt > m1 && gzip -c noise.bin > m2 && cat m1 m2 > multi.gz",
        ),
        ("p.gz", "gz", "pigz -c -p 2 -b 128 text.txt > p.gz"),
        ("a.zst", "zst", "zstd -q -19 -c text.txt > a.zst"),
        (
            "multi.zst",
            "zst",
            "zstd -q -c small.txt > z1 && zstd -q --no-check -c noise.bin > z2 && cat z1 z2 > multi.zst",
        ),
        ("a.xz", "xz", "xz -c text.txt > a.xz"),
        (
            "blocks.xz",
            "xz",
            "xz -c --check=sha256 -T2 --block-size=65536 text.txt > blocks.xz",
        ),
        (
            "multi.xz",
            "xz",
            "xz -c small.txt > x1 && xz -c --check=crc32 noise.bin > x2 && cat x1 x2 > multi.xz",
        ),
        ("a.bz2", "bz2", "bzip2 -1 -c text.txt > a.bz2"),
        (
            "multi.bz2",
            "bz2",
            "bzip2 -c small.txt > b1 && bzip2 -c noise.bin > b2 && cat b1 b2 > multi.bz2",
        ),
        (
            "gnu.tar",
            "tar",
            "tar --format=gnu -cf gnu.tar text.txt noise.bin",
        ),
        (
            "posix.tar",
            "tar",
            "tar --format=posix -cf posix.tar small.txt noise.bin",
        ),
        (
            "a.7z",
            "7z",
            "7z a -bd -y a.7z text.txt noise.bin > /dev/null",
        ),
        (
            "enc.7z",
            "7z",
            "7z a -bd -y -psecret -mhe=on enc.7z small.txt > /dev/null",
        ),
        (
            "copy.7z",
            "7z",
            "7z a -bd -y -m0=copy copy.7z small.txt > /dev/null",
        ),
        (
            "a.plist",
            "plist",
            "python3 -c \"import plistlib,datetime;open('a.plist','wb').write(plistlib.dumps({'name':'BringItBack','n':42,'f':1.5,'when':datetime.datetime(2024,1,2),'data':bytes(range(256))*20,'list':list(range(300)),'nested':{'k%d'%i:'v'*i for i in range(50)}},fmt=plistlib.FMT_BINARY))\"",
        ),
        (
            "sym.gpg",
            "gpg",
            "gpg --batch --homedir gh --pinentry-mode loopback --passphrase pw -o sym.gpg --symmetric small.txt",
        ),
        (
            "sym.asc",
            "asc",
            "gpg --batch --homedir gh --pinentry-mode loopback --passphrase pw --armor -o sym.asc --symmetric small.txt",
        ),
        (
            "pub.gpg",
            "gpg",
            "gpg --batch --homedir gh --pinentry-mode loopback --passphrase '' --quick-gen-key 'Test <t@example.org>' default default never 2>/dev/null; gpg --batch --homedir gh -o pub.gpg --export t@example.org",
        ),
        (
            "pub.asc",
            "asc",
            "gpg --batch --homedir gh --armor -o pub.asc --export t@example.org",
        ),
        (
            "file.sig",
            "sig",
            "gpg --batch --homedir gh --pinentry-mode loopback --passphrase '' -o file.sig --detach-sign small.txt",
        ),
        (
            "enc.gpg",
            "gpg",
            "gpg --batch --homedir gh --trust-model always -r t@example.org -o enc.gpg --encrypt small.txt",
        ),
        (
            "img.exr",
            "exr",
            "ffmpeg -v error -f lavfi -i testsrc=size=96x64:rate=1 -frames:v 1 -pix_fmt gbrpf32le -compression zip16 img.exr",
        ),
        (
            "rle.exr",
            "exr",
            "ffmpeg -v error -f lavfi -i testsrc=size=80x40:rate=1 -frames:v 1 -pix_fmt gbrapf32le -compression rle rle.exr",
        ),
    ];
    std::fs::create_dir_all(dir.join("gh")).unwrap();
    let _ = sh(&dir, "chmod 700 gh");

    let mut produced: Vec<(&str, &str, Vec<u8>)> = Vec::new();
    for (file, ext, script) in cases {
        if sh(&dir, script).is_none() {
            eprintln!("{file}: tool unavailable or failed, skipped");
            continue;
        }
        let Ok(bytes) = std::fs::read(dir.join(file)) else {
            eprintln!("{file}: not produced, skipped");
            continue;
        };
        produced.push((file, ext, bytes));
    }
    if produced.is_empty() {
        eprintln!("no tools available; skipping");
        return;
    }

    // Lay the files out at block-aligned offsets inside noise.
    let total: usize = produced.iter().map(|(_, _, b)| b.len() + 3 * 4096).sum();
    let mut disk = rng.bytes(total + 8192);
    let mut at = 4096usize;
    let mut expected = Vec::new();
    for (file, ext, bytes) in &produced {
        disk[at..at + bytes.len()].copy_from_slice(bytes);
        expected.push((*file, *ext, at as u64, bytes.len() as u64));
        at = (at + bytes.len()).next_multiple_of(4096) + 4096;
    }
    let config = CarveConfig {
        enabled_categories: CategorySet::default(),
        ..CarveConfig::default()
    };
    let found = Carver::new().carve(disk.as_slice(), &config).unwrap();
    let mut failures = Vec::new();
    for (file, ext, off, len) in &expected {
        match found.iter().find(|h| h.offset == *off) {
            Some(h) if h.size == *len && h.extension == *ext && h.size_validated => {
                eprintln!("{file}: ok ({len} bytes, {:?})", h.confidence);
            }
            Some(h) => failures.push(format!(
                "{file}: expected {ext} {len} validated, got {} {} validated={} {:?}",
                h.extension, h.size, h.size_validated, h.confidence
            )),
            None => failures.push(format!("{file}: not found")),
        }
    }
    let extra: Vec<_> = found
        .iter()
        .filter(|h| !expected.iter().any(|e| e.2 == h.offset))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(extra.is_empty(), "false positives: {extra:#?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn ffmpeg_decodes(path: &Path) -> Option<u64> {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-count_frames",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=nb_read_frames",
            "-of",
            "csv=p=0",
        ])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

#[test]
fn repaired_camera_videos_decode_in_ffmpeg() {
    let dir = tmp("repair");
    let encoders: &[(&str, &str)] = &[
        (
            "h264",
            "-c:v libx264 -preset ultrafast -g 12 -pix_fmt yuv420p",
        ),
        (
            "h264b",
            "-c:v libx264 -preset veryfast -bf 3 -g 24 -pix_fmt yuv420p",
        ),
        (
            "hevc",
            "-c:v libx265 -preset ultrafast -x265-params log-level=none:keyint=12 -tag:v hvc1 -pix_fmt yuv420p",
        ),
    ];
    let mut ran = false;
    for (name, codec) in encoders {
        let make = |out: &str, src: &str, audio: bool| {
            let a = if audio {
                "-f lavfi -i sine=frequency=440:sample_rate=48000 -c:a aac -shortest"
            } else {
                "-an"
            };
            format!(
                "ffmpeg -v error -y -f lavfi -i {src}=size=320x240:rate=30 {a} -t 3 {codec} {out}"
            )
        };
        if sh(&dir, &make(&format!("{name}_ref.mp4"), "testsrc", false)).is_none() {
            eprintln!("{name}: ffmpeg/encoder unavailable, skipped");
            continue;
        }
        ran = true;
        let reference = std::fs::read(dir.join(format!("{name}_ref.mp4"))).unwrap();
        for audio in [false, true] {
            let rec = format!("{name}_rec_{audio}.mp4");
            sh(&dir, &make(&rec, "testsrc2", audio)).unwrap();
            let full = std::fs::read(dir.join(&rec)).unwrap();
            let full_frames = ffmpeg_decodes(&dir.join(&rec)).unwrap();
            // A recording cut off before the moov index was written: keep 70% of mdat.
            let moov = find_top(&full, b"moov").unwrap();
            let mdat = find_top(&full, b"mdat").unwrap();
            assert!(moov > mdat, "ffmpeg writes moov last by default");
            let cut = mdat + (moov - mdat) * 7 / 10;
            let broken = full[..cut].to_vec();
            let r = repair_mp4(&broken, Some(&reference)).unwrap();
            let out = dir.join(format!("{name}_fixed_{audio}.mp4"));
            std::fs::write(&out, r.to_vec(&broken).unwrap()).unwrap();
            let frames = ffmpeg_decodes(&out).unwrap_or_else(|| panic!("{name}: undecodable"));
            let errors = ffmpeg_errors(&out);
            // The recovered frames are the original's, in presentation order.
            let want = frame_hashes(&dir.join(&rec));
            let got = frame_hashes(&out);
            let n = (frames as usize).saturating_sub(8);
            assert!(n > 20);
            assert_eq!(got[..n], want[..n], "{name} audio={audio}: frames differ");
            assert!(
                errors.is_empty(),
                "{name} audio={audio}: decode errors: {errors}"
            );
            eprintln!(
                "{name} audio={audio}: {frames}/{full_frames} frames, {:?}",
                r.actions
            );
            assert!(frames >= full_frames / 2, "{name}: only {frames} frames");
            assert!(frames < full_frames);
            assert_eq!(
                r.actions
                    .iter()
                    .any(|a| matches!(a, RepairAction::SkippedNonVideoData { .. })),
                audio,
                "{name}"
            );
        }
        // Fast-start file (moov first) whose mdat was truncated.
        let fs = format!("{name}_faststart.mp4");
        sh(
            &dir,
            &format!(
                "ffmpeg -v error -y -f lavfi -i testsrc=size=320x240:rate=30 -t 2 {codec} -movflags +faststart {fs}"
            ),
        )
        .unwrap();
        let full = std::fs::read(dir.join(&fs)).unwrap();
        let broken = full[..full.len() - 5000].to_vec();
        let r = repair_mp4(&broken, None).unwrap();
        assert!(matches!(r.actions[0], RepairAction::PatchedMdatSize { .. }));
        let out = dir.join(format!("{name}_faststart_fixed.mp4"));
        std::fs::write(&out, r.to_vec(&broken).unwrap()).unwrap();
        assert!(
            ffmpeg_decodes(&out).is_some_and(|f| f > 0),
            "{name} faststart"
        );
    }
    if !ran {
        eprintln!("no video encoder available; skipping");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// MD5 of every decoded video frame, in presentation order.
fn frame_hashes(path: &Path) -> Vec<String> {
    let out = Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(path)
        .args(["-map", "0:v:0", "-f", "framemd5", "-"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.rsplit(',').next().map(|h| h.trim().to_string()))
        .collect()
}

/// Decoder errors reported while decoding every frame of `path`.
fn ffmpeg_errors(path: &Path) -> String {
    let out = Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(path)
        .args(["-f", "null", "-"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn find_top(data: &[u8], typ: &[u8; 4]) -> Option<usize> {
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        if &data[pos + 4..pos + 8] == typ {
            return Some(pos);
        }
        let size = if size == 1 {
            u64::from_be_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize
        } else {
            size
        };
        if size < 8 {
            return None;
        }
        pos += size;
    }
    None
}

#[test]
fn previews_decode_real_encoder_output() {
    let dir = tmp("preview");
    let cases: &[(&str, &str)] = &[
        (
            "img.exr",
            "ffmpeg -v error -y -f lavfi -i testsrc=size=200x100:rate=1 -frames:v 1 -pix_fmt gbrpf32le -compression zip16 img.exr",
        ),
        (
            "img.tif",
            "python3 -c \"from PIL import Image;Image.effect_mandelbrot((300,200),(-2,-1.2,1,1.2),64).convert('RGB').save('img.tif',compression='tiff_lzw')\"",
        ),
        (
            "img.webp",
            "python3 -c \"from PIL import Image;Image.effect_mandelbrot((300,200),(-2,-1.2,1,1.2),64).convert('RGB').save('img.webp',quality=80)\"",
        ),
        (
            "img.bmp",
            "python3 -c \"from PIL import Image;Image.effect_mandelbrot((300,200),(-2,-1.2,1,1.2),64).convert('RGB').save('img.bmp')\"",
        ),
    ];
    for (file, script) in cases {
        if sh(&dir, script).is_none() {
            eprintln!("{file}: tool unavailable, skipped");
            continue;
        }
        let bytes = std::fs::read(dir.join(file)).unwrap();
        let ext = file.rsplit('.').next().unwrap();
        let p = transcode_preview_to_png(ext, &bytes, 128)
            .unwrap_or_else(|| panic!("{file}: no preview"));
        assert_eq!(p.mime, "image/png");
        assert!(p.width <= 128 && p.height <= 128 && p.width > 0, "{file}");
        assert!(p.source_width.unwrap() >= 200, "{file}");
        eprintln!("{file}: {}x{} preview", p.width, p.height);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
