//! `bib repair`: make truncated photos and unfinalized videos viewable again.

use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_carver::repair::{repair_jpeg, repair_mp4, RepairError};
use bib_carver::ReadAt;
use bib_engine::EngineError;
use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

/// JPEGs are repaired in memory; larger inputs are refused.
const MAX_JPEG: u64 = 512 << 20;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaFormat {
    Jpeg,
    Mp4,
}

#[derive(Args)]
pub struct RepairArgs {
    /// Damaged photo (.jpg) or video (.mp4, .mov, .m4v)
    input: PathBuf,
    /// Where to write the repaired copy (the input is never modified)
    #[arg(long, short = 'o')]
    output: PathBuf,
    /// Healthy video from the same camera and settings, needed to rebuild a missing
    /// MP4/MOV index
    #[arg(long, value_name = "VIDEO")]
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
}

fn detect(path: &Path) -> CliResult<MediaFormat> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" => return Ok(MediaFormat::Jpeg),
        "mp4" | "mov" | "m4v" | "3gp" | "qt" => return Ok(MediaFormat::Mp4),
        _ => {}
    }
    let mut head = [0u8; 12];
    let n = File::open(path)?.read(&mut head)?;
    let head = head.get(..n).unwrap_or_default();
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok(MediaFormat::Jpeg);
    }
    if head
        .get(4..8)
        .is_some_and(|t| matches!(t, b"ftyp" | b"mdat" | b"moov" | b"wide" | b"free"))
    {
        return Ok(MediaFormat::Mp4);
    }
    Err(EngineError::Unsupported(format!(
        "{}: only JPEG photos and MP4/MOV videos can be repaired (use --format to override)",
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
    let (bytes_written, actions, codec) = match format {
        MediaFormat::Jpeg => {
            let len = std::fs::metadata(&a.input)?.len();
            if len > MAX_JPEG {
                return Err(EngineError::Unsupported(format!(
                    "{} is larger than {}: not a photo",
                    a.input.display(),
                    fmt::bytes(MAX_JPEG)
                )));
            }
            let data = std::fs::read(&a.input)?;
            let Some(fixed) = repair_jpeg(&data) else {
                return nothing(
                    a.json,
                    "not a JPEG, already complete, or damaged before any image data",
                );
            };
            let mut out = create_output(&a.output, a.overwrite)?;
            out.write_all(&fixed.data)?;
            out.sync_all()?;
            (
                fixed.data.len() as u64,
                fixed.actions.iter().map(ToString::to_string).collect(),
                None,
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
            (
                n,
                fixed.actions.iter().map(ToString::to_string).collect(),
                fixed.codec.map(|c| c.to_string()),
            )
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
    if let Some(c) = codec {
        println!("  video track: {c}");
    }
    Ok(ExitCode::SUCCESS)
}
