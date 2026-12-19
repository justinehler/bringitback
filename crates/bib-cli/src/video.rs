//! `bib video-reassemble`: reconstruct fragmented camera MP4/MOV recordings (with or
//! without `moov`) and legacy camcorder / optical MPEG-1/2 clips (`.VRO`, `.VOB`, `.DAT`).

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bib_carver::camera_video::{
    export_reassembled, CameraVideoOptions, CameraVideoReassembler, CameraVideoScan,
    ReassembledClip, ReassembledVideo, VideoScanOptions,
};
use bib_carver::mpeg_video::{
    export_mpeg_clip, scan_mpeg_clips, MpegAudioCodec, MpegClip, MpegClipSource, MpegScanOptions,
    MpegStreamStandard,
};
use bib_carver::Confidence;
use bib_engine::{EngineError, Source};
use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

/// Maximum donor reference MP4/MOV loaded into memory (256 MiB).
const MAX_REFERENCE_BYTES: u64 = 256 << 20;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoMode {
    /// Run both camera MP4/MOV (including missing-moov) and MPEG-1/2 camcorder scans
    Auto,
    /// Fragmented camera/drone MP4/MOV (GoPro, DJI, Insta360, Sony, Canon)
    Camera,
    /// Legacy camcorder / optical MPEG-1/2 Program Stream (.VRO, .VOB, .DAT, .mpg)
    Mpeg,
}

#[derive(Args)]
pub struct VideoReassembleArgs {
    /// Disk image, memory card image, or device
    source: PathBuf,
    /// Reassembly mode
    #[arg(long, value_enum, default_value = "auto")]
    mode: VideoMode,
    /// Healthy MP4/MOV recorded by the same camera/settings for missing-moov reconstruction
    #[arg(long, value_name = "DONOR_MP4")]
    reference: Option<PathBuf>,
    /// Write recovered video clips into this directory
    #[arg(long, short = 'o', value_name = "DIR")]
    out: Option<PathBuf>,
    /// Override cluster size for camera reassembly (e.g. 32K, 64K, 128K)
    #[arg(long, value_name = "BYTES", value_parser = fmt::parse_size)]
    cluster_size: Option<u64>,
    /// Maximum clips to recover per engine
    #[arg(long, default_value_t = 256)]
    max_clips: usize,
    /// Allow writing to the source drive (unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// JSON output
    #[arg(long)]
    json: bool,
}

fn confidence_label(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

fn mpeg_std_label(s: MpegStreamStandard) -> &'static str {
    match s {
        MpegStreamStandard::Mpeg1 => "mpeg1",
        MpegStreamStandard::Mpeg2 => "mpeg2",
    }
}

fn mpeg_source_label(s: MpegClipSource) -> &'static str {
    match s {
        MpegClipSource::DvdVr => "dvd_vr",
        MpegClipSource::DvdVideo => "dvd_video",
        MpegClipSource::VcdSvcd => "vcd_svcd",
        MpegClipSource::ProgramStream => "program_stream",
    }
}

fn mpeg_audio_label(a: MpegAudioCodec) -> &'static str {
    match a {
        MpegAudioCodec::Ac3 => "AC-3",
        MpegAudioCodec::Mp2 => "MP2",
        MpegAudioCodec::Lpcm => "LPCM",
        MpegAudioCodec::Dts => "DTS",
        MpegAudioCodec::Unknown => "unknown",
    }
}

#[derive(Serialize)]
struct CameraVideoJson {
    index: usize,
    extension: &'static str,
    brand: String,
    codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
    total_size: u64,
    segments: usize,
    fragmented: bool,
    ftyp_offset: u64,
    moov_offset: u64,
    cluster_size: u64,
    verified_samples: u64,
    total_samples: u64,
    complete: bool,
    confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<PathBuf>,
}

#[derive(Serialize)]
struct UnfinalizedClipJson {
    index: usize,
    profile: String,
    stream_index: u8,
    video_codec: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    audio_codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    video_frames: u64,
    keyframes: u64,
    audio_frames: u64,
    cluster_size: u64,
    total_size: u64,
    video_clusters: usize,
    audio_clusters: usize,
    confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<PathBuf>,
}

#[derive(Serialize)]
struct MpegClipJson {
    index: usize,
    extension: &'static str,
    standard: &'static str,
    source_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    audio_codec: Option<&'static str>,
    width: Option<u16>,
    height: Option<u16>,
    fps_x100: Option<u32>,
    duration_ms: Option<u64>,
    size: u64,
    segments: usize,
    pack_count: u64,
    zero_gap_sectors: u64,
    css_encrypted: bool,
    confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<PathBuf>,
}

#[derive(Serialize)]
struct VideoReassembleReport {
    source: PathBuf,
    mode: VideoMode,
    camera_videos: Vec<CameraVideoJson>,
    unfinalized_clips: Vec<UnfinalizedClipJson>,
    mpeg_clips: Vec<MpegClipJson>,
    orphan_ftyp_offsets: Vec<u64>,
    orphan_moov_offsets: Vec<u64>,
    exported_files: usize,
}

fn read_reference(path: &Path) -> CliResult<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_REFERENCE_BYTES {
        return Err(EngineError::InvalidArgument(format!(
            "reference video {} exceeds {}: pass a shorter healthy clip from the same camera",
            path.display(),
            fmt::bytes(MAX_REFERENCE_BYTES)
        )));
    }
    Ok(std::fs::read(path)?)
}

fn profile_slug(p: &str) -> String {
    p.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn video_reassemble(a: VideoReassembleArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    if let Some(out) = &a.out {
        bib_engine::check_destination(&source, out, a.allow_same_device)?;
        std::fs::create_dir_all(out)?;
    }
    let reference = a.reference.as_deref().map(read_reference).transpose()?;
    let dev = source.device();

    let run_camera = matches!(a.mode, VideoMode::Auto | VideoMode::Camera);
    let run_mpeg = matches!(a.mode, VideoMode::Auto | VideoMode::Mpeg);

    let camera_scan: CameraVideoScan = if run_camera {
        let scan_opts = VideoScanOptions {
            cluster_size: a.cluster_size,
            max_videos: a.max_clips.max(1),
            reference: reference.clone(),
            ..VideoScanOptions::default()
        };
        let moovless_opts = CameraVideoOptions {
            cluster_size: a.cluster_size,
            max_clips: a.max_clips.max(1),
            ..CameraVideoOptions::default()
        };
        let mut reassembler = CameraVideoReassembler::new()
            .with_scan_options(scan_opts)
            .with_moovless_options(moovless_opts);
        if let Some(r) = reference {
            reassembler = reassembler.with_reference(r);
        }
        reassembler.scan(&dev)?
    } else {
        CameraVideoScan::default()
    };

    let mpeg_clips_raw: Vec<MpegClip> = if run_mpeg {
        let mut progress = fmt::Progress::new(a.json);
        let opts = MpegScanOptions {
            max_clips: a.max_clips.max(1),
            ..MpegScanOptions::default()
        };
        let clips = scan_mpeg_clips(dev.as_ref(), &opts, |p| {
            progress.update(
                &format!(
                    "Scanning MPEG {} · {} clip(s)",
                    fmt::percent(p.bytes_done, p.bytes_total),
                    p.clips_found
                ),
                false,
            );
        })?;
        progress.finish();
        clips
    } else {
        Vec::new()
    };

    let mut exported = 0usize;
    let mut camera_videos = Vec::with_capacity(camera_scan.videos.len());
    for (i, v) in camera_scan.videos.iter().enumerate() {
        let out_path = if let Some(dir) = &a.out {
            let p = dir.join(format!("camera_video_{:04}.{}", i + 1, v.extension()));
            let mut w = BufWriter::new(File::create(&p)?);
            export_reassembled(&dev, v, &mut w)?;
            let f = w
                .into_inner()
                .map_err(|e| EngineError::Io(e.into_error()))?;
            f.sync_all()?;
            exported += 1;
            Some(p)
        } else {
            None
        };
        camera_videos.push(camera_video_json(i + 1, v, out_path));
    }

    let mut unfinalized_clips = Vec::with_capacity(camera_scan.unfinalized_clips.len());
    for (i, clip) in camera_scan.unfinalized_clips.iter().enumerate() {
        let out_path = if let Some(dir) = &a.out {
            let slug = profile_slug(&clip.profile.to_string());
            let p = dir.join(format!(
                "camera_unfinalized_{:04}_{slug}_s{}.mp4",
                i + 1,
                clip.stream_index
            ));
            let mut w = BufWriter::new(File::create(&p)?);
            clip.write_to(&dev, &mut w)?;
            let f = w
                .into_inner()
                .map_err(|e| EngineError::Io(e.into_error()))?;
            f.sync_all()?;
            exported += 1;
            Some(p)
        } else {
            None
        };
        unfinalized_clips.push(unfinalized_clip_json(i + 1, clip, out_path));
    }

    let mut mpeg_clips = Vec::with_capacity(mpeg_clips_raw.len());
    for (i, clip) in mpeg_clips_raw.iter().enumerate() {
        let out_path = if let Some(dir) = &a.out {
            let p = dir.join(format!("mpeg_clip_{:04}.{}", i + 1, clip.extension));
            let mut w = BufWriter::new(File::create(&p)?);
            export_mpeg_clip(dev.as_ref(), clip, &mut w, None)?;
            let f = w
                .into_inner()
                .map_err(|e| EngineError::Io(e.into_error()))?;
            f.sync_all()?;
            exported += 1;
            Some(p)
        } else {
            None
        };
        mpeg_clips.push(mpeg_clip_json(i + 1, clip, out_path));
    }

    let report = VideoReassembleReport {
        source: a.source.clone(),
        mode: a.mode,
        camera_videos,
        unfinalized_clips,
        mpeg_clips,
        orphan_ftyp_offsets: camera_scan.orphan_ftyp_offsets,
        orphan_moov_offsets: camera_scan.orphan_moov_offsets,
        exported_files: exported,
    };

    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    let total =
        report.camera_videos.len() + report.unfinalized_clips.len() + report.mpeg_clips.len();
    if total == 0 {
        println!(
            "No reassemblable camera or MPEG videos found in {}.",
            a.source.display()
        );
        if !report.orphan_ftyp_offsets.is_empty() && a.reference.is_none() {
            println!(
                "Found {} unfinalized ftyp start(s) without moov: pass --reference <healthy.mp4> \
                 from the same camera.",
                report.orphan_ftyp_offsets.len()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if !report.camera_videos.is_empty() {
        println!(
            "Camera videos (intact moov): {}",
            report.camera_videos.len()
        );
        for v in &report.camera_videos {
            let dims = match (v.width, v.height) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => "-".into(),
            };
            println!(
                "  #{:<3} .{:<3}  {:>10}  {:<6} {:<10} {} seg(s)  {}/{} samples  {}",
                v.index,
                v.extension,
                fmt::bytes(v.total_size),
                v.codec.as_deref().unwrap_or("-"),
                dims,
                v.segments,
                v.verified_samples,
                v.total_samples,
                v.confidence
            );
            if let Some(p) = &v.output_path {
                println!("       -> {}", p.display());
            }
        }
    }

    if !report.unfinalized_clips.is_empty() {
        println!(
            "Unfinalized camera clips (synthesized moov): {}",
            report.unfinalized_clips.len()
        );
        for c in &report.unfinalized_clips {
            let dims = match (c.width, c.height) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => "-".into(),
            };
            let audio = match &c.audio_codec {
                Some(ac) => format!(" + {ac} ({} frames)", c.audio_frames),
                None => String::new(),
            };
            println!(
                "  #{:<3} {:<14} {:>10}  {} {dims}  {} frames ({} IDR){audio}  {}",
                c.index,
                c.profile,
                fmt::bytes(c.total_size),
                c.video_codec,
                c.video_frames,
                c.keyframes,
                c.confidence
            );
            if let Some(p) = &c.output_path {
                println!("       -> {}", p.display());
            }
        }
    }

    if !report.mpeg_clips.is_empty() {
        println!("MPEG-1/2 clips: {}", report.mpeg_clips.len());
        for m in &report.mpeg_clips {
            let dims = match (m.width, m.height) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => "-".into(),
            };
            let audio = m.audio_codec.unwrap_or("-");
            let css = if m.css_encrypted {
                " [CSS encrypted]"
            } else {
                ""
            };
            println!(
                "  #{:<3} .{:<3}  {:>10}  {:<5} {:<14} {dims:<10} audio:{audio:<4} {} packs  {}{css}",
                m.index,
                m.extension,
                fmt::bytes(m.size),
                m.standard,
                m.source_kind,
                m.pack_count,
                m.confidence
            );
            if let Some(p) = &m.output_path {
                println!("       -> {}", p.display());
            }
        }
    }

    if let Some(dir) = &a.out {
        println!(
            "\nExported {} clip(s) to {}.",
            report.exported_files,
            dir.display()
        );
    } else {
        println!("\nPass --out <dir> to write the recovered clip(s).");
    }

    Ok(ExitCode::SUCCESS)
}

fn camera_video_json(
    index: usize,
    v: &ReassembledVideo,
    output_path: Option<PathBuf>,
) -> CameraVideoJson {
    CameraVideoJson {
        index,
        extension: v.extension(),
        brand: v.brand.clone(),
        codec: v.codec.clone(),
        width: v.width,
        height: v.height,
        duration_ms: v.duration_ms,
        total_size: v.total_size,
        segments: v.segments.len(),
        fragmented: v.is_fragmented(),
        ftyp_offset: v.ftyp_offset,
        moov_offset: v.moov_offset,
        cluster_size: v.cluster_size,
        verified_samples: v.verified_samples,
        total_samples: v.total_samples,
        complete: v.complete,
        confidence: confidence_label(v.confidence),
        output_path,
    }
}

fn unfinalized_clip_json(
    index: usize,
    c: &ReassembledClip,
    output_path: Option<PathBuf>,
) -> UnfinalizedClipJson {
    UnfinalizedClipJson {
        index,
        profile: c.profile.to_string(),
        stream_index: c.stream_index,
        video_codec: c.video_codec.to_string(),
        audio_codec: c.audio_codec.map(|a| a.to_string()),
        width: c.width,
        height: c.height,
        video_frames: c.video_frames,
        keyframes: c.keyframes,
        audio_frames: c.audio_frames,
        cluster_size: c.cluster_size,
        total_size: c.total_size(),
        video_clusters: c.video_clusters.len(),
        audio_clusters: c.audio_clusters.len(),
        confidence: confidence_label(c.confidence),
        output_path,
    }
}

fn mpeg_clip_json(index: usize, c: &MpegClip, output_path: Option<PathBuf>) -> MpegClipJson {
    MpegClipJson {
        index,
        extension: c.extension,
        standard: mpeg_std_label(c.standard),
        source_kind: mpeg_source_label(c.source_kind),
        audio_codec: c.audio_codec.map(mpeg_audio_label),
        width: c.width,
        height: c.height,
        fps_x100: c.fps_x100,
        duration_ms: c.duration_ms,
        size: c.size,
        segments: c.segments.len(),
        pack_count: c.pack_count,
        zero_gap_sectors: c.zero_gap_sectors,
        css_encrypted: c.css_encrypted,
        confidence: confidence_label(c.confidence),
        output_path,
    }
}
