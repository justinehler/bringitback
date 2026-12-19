//! `bib repair`: make truncated/header-damaged photos (JPEG, HEIC) and unfinalized
//! videos (MP4/MOV) viewable again.

use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_carver::repair::{
    repair_heic_with_reference, repair_jpeg, repair_jpeg_with_reference, repair_mp4, RepairError,
};
use bib_carver::ReadAt;
use bib_engine::EngineError;
use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

/// Photos are repaired in memory; larger inputs are refused.
const MAX_PHOTO: u64 = 512 << 20;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaFormat {
    Jpeg,
    Heic,
    Mp4,
}

#[derive(Args)]
pub struct RepairArgs {
    /// Damaged photo (.jpg, .heic) or video (.mp4, .mov, .m4v)
    input: PathBuf,
    /// Where to write the repaired copy (the input is never modified)
    #[arg(long, short = 'o')]
    output: PathBuf,
    /// Healthy photo (.jpg, .heic) or video (.mp4, .mov) from the same camera and
    /// settings, used to transplant damaged JPEG/HEIC headers or rebuild a missing MP4
    /// moov index
    #[arg(long, value_name = "DONOR")]
    reference: Option<PathBuf>,
    /// Input format (default: from the extension, then the file's contents)
    #[arg(long, value_enum)]
    format: Option<MediaFormat>,
    /// Replace an existing output file
    #[arg(long)]
    overwrite: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct RepairJson<'a> {
    input: &'a Path,
    output: &'a Path,
    format: MediaFormat,
    bytes_written: u64,
    actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audio_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audio_frames_recovered: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header_transplanted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tables_injected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    height: Option<u32>,
}

fn is_heic_brand(brand: &[u8]) -> bool {
    matches!(
        brand,
        b"heic"
            | b"heix"
            | b"hevc"
            | b"hevx"
            | b"heim"
            | b"heis"
            | b"hevm"
            | b"hevs"
            | b"mif1"
            | b"msf1"
    )
}

fn detect(path: &Path) -> CliResult<MediaFormat> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" => return Ok(MediaFormat::Jpeg),
        "heic" | "heif" | "hif" => return Ok(MediaFormat::Heic),
        "mp4" | "mov" | "m4v" | "3gp" | "qt" => return Ok(MediaFormat::Mp4),
        _ => {}
    }
    let mut head = [0u8; 16];
    let n = File::open(path)?.read(&mut head)?;
    let head = head.get(..n).unwrap_or_default();
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok(MediaFormat::Jpeg);
    }
    if head.get(4..8) == Some(b"ftyp") && head.get(8..12).is_some_and(is_heic_brand) {
        return Ok(MediaFormat::Heic);
    }
    if head
        .get(4..8)
        .is_some_and(|t| matches!(t, b"ftyp" | b"mdat" | b"moov" | b"wide" | b"free"))
    {
        return Ok(MediaFormat::Mp4);
    }
    Err(EngineError::Unsupported(format!(
        "{}: only JPEG/HEIC photos and MP4/MOV videos can be repaired (use --format to override)",
        path.display()
    )))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn create_output(path: &Path, overwrite: bool) -> CliResult<File> {
    let mut oo = std::fs::OpenOptions::new();
    oo.write(true);
    if overwrite {
        oo.create(true).truncate(true);
    } else {
        oo.create_new(true);
    }
    oo.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            EngineError::InvalidArgument(format!(
                "{} already exists (pass --overwrite to replace it)",
                path.display()
            ))
        } else {
            EngineError::Io(e)
        }
    })
}

/// Exit code 3 ([`crate::EXIT_PARTIAL`]): the file needs no repair (or cannot be helped).
fn nothing(json: bool, why: &str) -> CliResult {
    if json {
        print_json(&serde_json::json!({ "repaired": false, "reason": why }))?;
    } else {
        println!("Nothing repaired: {why}.");
    }
    Ok(crate::partial_exit())
}

fn read_bounded_photo(path: &Path, label: &str) -> CliResult<Vec<u8>> {
    let len = std::fs::metadata(path)?.len();
    if len > MAX_PHOTO {
        return Err(EngineError::Unsupported(format!(
            "{} is larger than {}: not a {label}",
            path.display(),
            fmt::bytes(MAX_PHOTO)
        )));
    }
    Ok(std::fs::read(path)?)
}

pub fn repair(a: RepairArgs) -> CliResult {
    if same_file(&a.input, &a.output)
        || a.reference
            .as_deref()
            .is_some_and(|r| same_file(r, &a.output))
    {
        return Err(EngineError::InvalidArgument(
            "the output must be a new file: the input and reference are never modified".into(),
        ));
    }
    let format = match a.format {
        Some(f) => f,
        None => detect(&a.input)?,
    };
    let mut codec = None;
    let mut audio_codec = None;
    let mut audio_frames_recovered = None;
    let mut header_transplanted = None;
    let mut tables_injected = None;
    let mut width = None;
    let mut height = None;
    let (bytes_written, actions) = match format {
        MediaFormat::Jpeg => {
            let data = read_bounded_photo(&a.input, "photo")?;
            if let Some(ref_path) = &a.reference {
                let ref_data = read_bounded_photo(ref_path, "reference photo")?;
                let mut out_buf = Vec::new();
                let report = repair_jpeg_with_reference(&data, &ref_data, &mut out_buf)
                    .map_err(|e| EngineError::InvalidArgument(e.to_string()))?;
                let mut out = create_output(&a.output, a.overwrite)?;
                out.write_all(&out_buf)?;
                out.sync_all()?;
                header_transplanted = Some(report.header_transplanted);
                tables_injected = Some(report.tables_injected);
                width = report.width;
                height = report.height;
                (
                    report.bytes_written,
                    report.actions.iter().map(ToString::to_string).collect(),
                )
            } else {
                let Some(fixed) = repair_jpeg(&data) else {
                    return nothing(
                        a.json,
                        "not a JPEG, already complete, or damaged before any image data \
                         (pass --reference <donor.jpg> to repair damaged headers)",
                    );
                };
                let mut out = create_output(&a.output, a.overwrite)?;
                out.write_all(&fixed.data)?;
                out.sync_all()?;
                (
                    fixed.data.len() as u64,
                    fixed.actions.iter().map(ToString::to_string).collect(),
                )
            }
        }
        MediaFormat::Heic => {
            let Some(ref_path) = &a.reference else {
                return Err(EngineError::InvalidArgument(
                    "HEIC repair requires --reference <healthy HEIC from the same camera>".into(),
                ));
            };
            let data = read_bounded_photo(&a.input, "HEIC photo")?;
            let ref_data = read_bounded_photo(ref_path, "reference HEIC photo")?;
            let mut out_buf = Vec::new();
            let report = repair_heic_with_reference(&data, &ref_data, &mut out_buf)
                .map_err(|e| EngineError::InvalidArgument(e.to_string()))?;
            let mut out = create_output(&a.output, a.overwrite)?;
            out.write_all(&out_buf)?;
            out.sync_all()?;
            header_transplanted = Some(report.header_transplanted);
            tables_injected = Some(report.tables_injected);
            width = report.width;
            height = report.height;
            (
                report.bytes_written,
                report.actions.iter().map(ToString::to_string).collect(),
            )
        }
        MediaFormat::Mp4 => {
            let broken = File::open(&a.input)?;
            let reference = a.reference.as_ref().map(File::open).transpose()?;
            let fixed = match repair_mp4(&broken, reference.as_ref().map(|r| r as &dyn ReadAt)) {
                Ok(f) => f,
                Err(RepairError::NotDamaged) => {
                    return nothing(a.json, "the video index is intact")
                }
                Err(RepairError::NeedsReference) => {
                    return Err(EngineError::InvalidArgument(
                        "the video index (moov) is missing: pass --reference <healthy video \
                         recorded by the same camera with the same settings>"
                            .into(),
                    ))
                }
                Err(RepairError::Io(e)) => return Err(EngineError::Io(e)),
                Err(e) => return Err(EngineError::InvalidArgument(e.to_string())),
            };
            let file = create_output(&a.output, a.overwrite)?;
            let mut w = BufWriter::new(file);
            let n = fixed.write_to(&broken, &mut w)?;
            let file = w
                .into_inner()
                .map_err(|e| EngineError::Io(e.into_error()))?;
            file.sync_all()?;
            codec = fixed.codec.map(|c| c.to_string());
            audio_codec = fixed.audio_codec.map(|c| c.to_string());
            audio_frames_recovered = Some(fixed.audio_frames_recovered);
            (n, fixed.actions.iter().map(ToString::to_string).collect())
        }
    };
    if a.json {
        print_json(&RepairJson {
            input: &a.input,
            output: &a.output,
            format,
            bytes_written,
            actions,
            codec,
            audio_codec,
            audio_frames_recovered,
            header_transplanted,
            tables_injected,
            width,
            height,
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Repaired {} → {} ({})",
        a.input.display(),
        a.output.display(),
        fmt::bytes(bytes_written)
    );
    for act in &actions {
        println!("  • {act}");
    }
    if let (Some(w), Some(h)) = (width, height) {
        println!("  dimensions: {w}x{h}");
    }
    if let Some(c) = codec {
        println!("  video track: {c}");
    }
    if let Some(ac) = audio_codec {
        println!(
            "  audio track: {ac} ({} frames recovered)",
            fmt::count(audio_frames_recovered.unwrap_or(0))
        );
    }
    Ok(ExitCode::SUCCESS)
}
