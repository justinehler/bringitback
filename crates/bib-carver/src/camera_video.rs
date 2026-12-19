//! Fragmented camera and drone video reconstruction.
//!
//! Action cameras and drones (GoPro, DJI, Sony, Canon) record several files
//! at once to FAT32/exFAT cards: the main MP4, a low-resolution `.LRV`
//! proxy, and telemetry. Their clusters interleave, so after the file system
//! is lost a plain signature carve of the main video returns a file whose
//! media data is spliced with proxy frames and whose `moov` (written last)
//! sits somewhere else entirely.
//!
//! This module reassembles such videos:
//!
//! 1. it scans the device for `ftyp` boxes (file starts, with the following
//!    `mdat` header) and for `moov` boxes anywhere, including ones detached
//!    from their `ftyp`;
//! 2. it parses each `moov` (`trak → mdia → minf → stbl`: `stco`/`co64`,
//!    `stsz`, `stsc`, and the `avc1`/`hvc1` sample descriptions) to learn the
//!    exact byte layout the original file had: where every sample sits and
//!    how long it is;
//! 3. it pairs each `moov` with the `ftyp` whose data matches that layout,
//!    then maps the file cluster by cluster, verifying H.264/HEVC samples —
//!    length-prefixed NAL units must tile every sample exactly — at each
//!    cluster. When the next contiguous cluster does not fit, the matching
//!    cluster is searched for on the device, skipping clusters that belong
//!    to other files.
//!
//! The result is a [`ReassembledVideo`]: an ordered list of device segments
//! that, read in sequence ([`read_reassembled_range`], [`ReassembledReader`]
//! or [`export_reassembled`]), reproduce the original file byte for byte,
//! so the `moov` chunk offsets stay valid and the file plays.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::bmff::{self, Movie};
use crate::reader::{ReadAt, read_full_at};
use crate::repair::{
    self, AudioCodec, AudioReferenceConfig, Bits, MuxAudioChunk, MuxVideoSample, Piece,
    ReferenceConfig, RepairAction, RepairedMedia, VideoCodec,
};
use crate::types::Confidence;
use crate::util::{be32_at, be64_at, read_upto_vec};

/// A reassembled video and its `(device offset, verified)` clusters.
type Reassembled = (ReassembledVideo, Vec<(u64, bool)>);

/// Options for [`scan_camera_videos`].
#[derive(Debug, Clone)]
pub struct VideoScanOptions {
    /// Allocation unit of the card's file system. `None` tries common sizes
    /// from 128 KiB down to 512 bytes and keeps the best reconstruction.
    pub cluster_size: Option<u64>,
    /// First byte of the scan range.
    pub start_offset: u64,
    /// One past the last byte of the scan range (`None` = end of device).
    pub end_offset: Option<u64>,
    /// File starts (`ftyp`) are only accepted at multiples of this
    /// alignment (default 512, a sector).
    pub ftyp_alignment: u64,
    /// Largest `moov` accepted (default 64 MiB).
    pub max_moov_size: u64,
    /// How far from the previous cluster to search for a missing one
    /// (default 2 GiB, in both directions).
    pub search_window: u64,
    /// Maximum number of videos to reconstruct (default 10 000).
    pub max_videos: usize,
    /// Optional healthy reference video from the same camera used by the
    /// missing-`moov` fallback when unfinalized recordings are encountered.
    pub reference: Option<Vec<u8>>,
    /// Cooperative cancellation flag.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for VideoScanOptions {
    fn default() -> Self {
        VideoScanOptions {
            cluster_size: None,
            start_offset: 0,
            end_offset: None,
            ftyp_alignment: 512,
            max_moov_size: 64 << 20,
            search_window: 2 << 30,
            max_videos: 10_000,
            reference: None,
            stop_flag: None,
        }
    }
}

impl VideoScanOptions {
    fn stopped(&self) -> bool {
        self.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }
}

/// Camera / recorder interleaving profile detected during cluster analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CameraProfile {
    /// GoPro (`GH*.MP4` high-res H.264/HEVC interleaved with `.LRV` preview
    /// and `gpmd` GPMF `DEVC`/`DVID`/`STRM` telemetry).
    GoPro,
    /// DJI drone or Osmo (interleaved H.264/HEVC video, `djmd` telemetry,
    /// subtitles, and audio clusters).
    Dji,
    /// Insta360 `.insv` (dual-lens fisheye H.264/HEVC streams interleaved
    /// across adjacent clusters).
    Insta360,
    /// Sony XAVC / MXF (interleaved H.264/HEVC video and uncompressed LPCM
    /// audio clusters).
    SonyXavc,
    /// Generic unfinalized H.264/HEVC (+ optional AAC/PCM/AC-3) camera stream.
    Generic,
}

impl fmt::Display for CameraProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CameraProfile::GoPro => "GoPro",
            CameraProfile::Dji => "DJI",
            CameraProfile::Insta360 => "Insta360",
            CameraProfile::SonyXavc => "Sony XAVC",
            CameraProfile::Generic => "Generic Camera",
        })
    }
}

/// Options for missing-`moov` fragmented camera video reassembly
/// ([`reassemble_fragmented_without_moov`]).
#[derive(Debug, Clone)]
pub struct CameraVideoOptions {
    /// Cluster size in bytes. `None` auto-detects from common camera card
    /// cluster sizes (`128 KiB`, `64 KiB`, `32 KiB`, `16 KiB`, `8 KiB`, `4 KiB`).
    pub cluster_size: Option<u64>,
    /// First byte offset to scan.
    pub start_offset: u64,
    /// Optional explicit camera interleaving profile (`None` auto-detects).
    pub profile: Option<CameraProfile>,
    /// Minimum recovered video frames required to emit a clip (default `2`).
    pub min_frames: usize,
    /// Maximum number of clips returned (default `256`).
    pub max_clips: usize,
    /// Default frame rate when no donor reference supplies timing (default `30`).
    pub default_fps: u32,
    /// Cooperative cancellation flag.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for CameraVideoOptions {
    fn default() -> Self {
        CameraVideoOptions {
            cluster_size: None,
            start_offset: 0,
            profile: None,
            min_frames: 2,
            max_clips: 256,
            default_fps: 30,
            stop_flag: None,
        }
    }
}

impl CameraVideoOptions {
    fn stopped(&self) -> bool {
        self.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }
}

/// A fragmented camera recording recovered without a `moov` index, re-muxed
/// with a freshly synthesized dual-track `moov` ready for playback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledClip {
    /// Detected camera interleaving profile.
    pub profile: CameraProfile,
    /// Stream / lens index (`0` for primary stream; `0` and `1` for Insta360 dual-lens).
    pub stream_index: u8,
    /// Video codec of the recovered clip.
    pub video_codec: VideoCodec,
    /// Audio codec if an interleaved audio stream was recovered.
    pub audio_codec: Option<AudioCodec>,
    /// Video width in pixels (from SPS or donor reference).
    pub width: Option<u32>,
    /// Video height in pixels (from SPS or donor reference).
    pub height: Option<u32>,
    /// Ordered `(device_offset, length)` cluster runs belonging to this clip's video stream.
    pub video_clusters: Vec<(u64, u64)>,
    /// Ordered `(device_offset, length)` cluster runs belonging to this clip's audio stream.
    pub audio_clusters: Vec<(u64, u64)>,
    /// Number of video access units (frames) recovered.
    pub video_frames: u64,
    /// Number of IDR / IRAP keyframes recovered.
    pub keyframes: u64,
    /// Number of audio frames (or PCM sample frames) recovered.
    pub audio_frames: u64,
    /// Cluster size used during reassembly.
    pub cluster_size: u64,
    /// Structural confidence in the recovered clip.
    pub confidence: Confidence,
    /// Playable MP4 representation (`ftyp` + synthesized `moov` + `mdat` pieces).
    pub media: RepairedMedia,
}

impl ReassembledClip {
    /// Total byte size of the synthesized playable MP4.
    pub fn total_size(&self) -> u64 {
        self.media.len()
    }

    /// Streams the synthesized playable MP4 to `out`, reading media slices from `src`.
    ///
    /// # Errors
    ///
    /// Passes through source read and writer errors.
    pub fn write_to(&self, src: &dyn ReadAt, out: &mut dyn Write) -> io::Result<u64> {
        self.media.write_to(src, out)
    }

    /// Materializes the synthesized playable MP4 into a byte vector (for tests
    /// and small clips; prefer [`Self::write_to`] for large recordings).
    ///
    /// # Errors
    ///
    /// Passes through source read errors.
    pub fn to_vec(&self, src: &dyn ReadAt) -> io::Result<Vec<u8>> {
        self.media.to_vec(src)
    }
}

/// Unified camera video reassembler supporting both intact-`moov` fragmented
/// videos and unfinalized missing-`moov` recordings.
#[derive(Debug, Clone, Default)]
pub struct CameraVideoReassembler {
    scan_opts: VideoScanOptions,
    moovless_opts: CameraVideoOptions,
}

impl CameraVideoReassembler {
    /// Creates a reassembler with default scan and missing-`moov` options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Supplies a healthy same-camera reference MP4/MOV for missing-`moov` fallback.
    pub fn with_reference(mut self, reference: Vec<u8>) -> Self {
        self.scan_opts.reference = Some(reference);
        self
    }

    /// Overrides the intact-`moov` scan options.
    pub fn with_scan_options(mut self, opts: VideoScanOptions) -> Self {
        self.scan_opts = opts;
        self
    }

    /// Overrides the missing-`moov` reassembly options.
    pub fn with_moovless_options(mut self, opts: CameraVideoOptions) -> Self {
        self.moovless_opts = opts;
        self
    }

    /// Runs intact-`moov` reassembly followed automatically by missing-`moov`
    /// recovery on any unfinalized orphan clusters.
    ///
    /// # Errors
    ///
    /// Propagates device read errors from scanning.
    pub fn scan(&self, reader: &dyn ReadAt) -> io::Result<CameraVideoScan> {
        let mut scan =
            scan_camera_videos_inner(reader, &self.scan_opts, Some(&self.moovless_opts))?;
        if !scan.cancelled && scan.unfinalized_clips.is_empty() && scan.videos.is_empty() {
            let end = self
                .scan_opts
                .end_offset
                .unwrap_or_else(|| reader.len())
                .min(reader.len());
            let mut mopts = self.moovless_opts.clone();
            if mopts.cluster_size.is_none() {
                mopts.cluster_size = self.scan_opts.cluster_size;
            }
            if mopts.start_offset == 0 {
                mopts.start_offset = self.scan_opts.start_offset;
            }
            if mopts.stop_flag.is_none() {
                mopts.stop_flag = self.scan_opts.stop_flag.clone();
            }
            scan.unfinalized_clips = reassemble_fragmented_without_moov(
                reader,
                end,
                self.scan_opts.reference.as_deref(),
                &mopts,
            )?;
        }
        Ok(scan)
    }
}

/// A video rebuilt from (possibly non-contiguous) device clusters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledVideo {
    /// `(device_offset, length)` runs that, concatenated in order, form the
    /// original file.
    pub segments: Vec<(u64, u64)>,
    /// Size of the reassembled file in bytes.
    pub total_size: u64,
    /// Major brand from `ftyp` (for example `"mp41"`, `"avc1"`, `"qt  "`).
    pub brand: String,
    /// Video codec four-character code (`"avc1"`, `"hvc1"`, ...).
    pub codec: Option<String>,
    /// Video width in pixels.
    pub width: Option<u32>,
    /// Video height in pixels.
    pub height: Option<u32>,
    /// Movie duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// [`Confidence::High`] when every video sample was verified,
    /// [`Confidence::Medium`] when some placements could not be verified
    /// (no sample boundary inside a cluster), [`Confidence::Low`] when the
    /// file could not be completed.
    pub confidence: Confidence,
    /// Device offset of the `ftyp` box (the file start).
    pub ftyp_offset: u64,
    /// Device offset of the `moov` box.
    pub moov_offset: u64,
    /// Cluster size used for reassembly.
    pub cluster_size: u64,
    /// Video samples whose structure was verified.
    pub verified_samples: u64,
    /// Video samples in the movie.
    pub total_samples: u64,
    /// Whether every byte of the file was placed. When `false`,
    /// [`Self::total_size`] covers only the recovered prefix.
    pub complete: bool,
}

impl ReassembledVideo {
    /// Whether the file was split across more than one device run.
    pub fn is_fragmented(&self) -> bool {
        self.segments.len() > 1
    }

    /// Conventional extension: `"mov"` for QuickTime brands, else `"mp4"`.
    pub fn extension(&self) -> &'static str {
        if self.brand == "qt  " { "mov" } else { "mp4" }
    }
}

/// Result of [`scan_camera_videos`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CameraVideoScan {
    /// Reassembled videos with intact `moov` boxes, ordered by `ftyp` offset.
    pub videos: Vec<ReassembledVideo>,
    /// Unfinalized fragmented videos recovered without a `moov` box (re-muxed
    /// with a freshly synthesized dual-track `moov`).
    pub unfinalized_clips: Vec<ReassembledClip>,
    /// `moov` boxes no file start could be matched to.
    pub orphan_moov_offsets: Vec<u64>,
    /// `ftyp` boxes no `moov` could be matched to (unfinished recordings).
    pub orphan_ftyp_offsets: Vec<u64>,
    /// The stop flag ended the scan early.
    pub cancelled: bool,
}

/// Scans `reader` for ISOBMFF videos and reassembles every one whose `ftyp`
/// and `moov` can be matched, falling back to missing-`moov` cluster-aware
/// reassembly whenever unfinalized `ftyp`/`mdat` clusters (or a donor reference
/// in [`VideoScanOptions::reference`]) exist without a matching `moov`.
///
/// # Errors
///
/// Only I/O errors from the initial sequential scan are returned; damaged
/// or unmatched structures are skipped (and listed as orphans).
pub fn scan_camera_videos(
    reader: &dyn ReadAt,
    opts: &VideoScanOptions,
) -> io::Result<CameraVideoScan> {
    scan_camera_videos_inner(reader, opts, None)
}

fn scan_camera_videos_inner(
    reader: &dyn ReadAt,
    opts: &VideoScanOptions,
    moovless_override: Option<&CameraVideoOptions>,
) -> io::Result<CameraVideoScan> {
    let mut out = CameraVideoScan::default();
    let (ftyps, moovs, cancelled) = find_boxes(reader, opts)?;
    out.cancelled = cancelled;
    let ftyps: Vec<FileStart> = ftyps
        .into_iter()
        .filter_map(|off| FileStart::parse(reader, off))
        .collect();
    let moovs: Vec<MoovCand> = moovs
        .into_iter()
        .filter_map(|off| MoovCand::parse(reader, off, opts.max_moov_size))
        .filter(|m| !m.movie.tracks.is_empty())
        .collect();
    let mut pairs = pair_up(reader, &ftyps, &moovs, opts);
    pairs.truncate(opts.max_videos);
    // Reassemble every pair; then, where two videos claim the same device
    // cluster, the one whose samples were verified inside it keeps it and
    // the other is rebuilt without it.
    let mut extra: Vec<Vec<(u64, u64)>> = vec![Vec::new(); pairs.len()];
    let mut results: Vec<Option<Reassembled>> = vec![None; pairs.len()];
    let mut dirty = vec![true; pairs.len()];
    for _round in 0..4 {
        for (pi, &(fi, mi)) in pairs.iter().enumerate() {
            if !dirty[pi] || opts.stopped() {
                continue;
            }
            // Clusters holding other files' headers must not be borrowed.
            let mut claimed: Vec<(u64, u64)> = ftyps
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != fi)
                .map(|(_, f)| (f.offset, f.offset + 1))
                .collect();
            claimed.extend(
                moovs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != mi)
                    .map(|(_, m)| (m.offset, m.offset + m.size)),
            );
            claimed.extend_from_slice(&extra[pi]);
            results[pi] = reassemble(reader, &ftyps[fi], &moovs[mi], &claimed, opts);
            dirty[pi] = false;
        }
        let mut intervals: Vec<(u64, u64, usize, bool)> = Vec::new();
        for (pi, r) in results.iter().enumerate() {
            if let Some((v, clusters)) = r {
                for &(dev, verified) in clusters {
                    intervals.push((dev, dev + v.cluster_size, pi, verified));
                }
            }
        }
        intervals.sort_unstable();
        let mut active: Vec<(u64, u64, usize, bool)> = Vec::new();
        for iv in intervals {
            active.retain(|a| a.1 > iv.0);
            for a in &active {
                if a.2 == iv.2 || a.3 == iv.3 {
                    continue;
                }
                let loser = if a.3 { iv } else { *a };
                if !extra[loser.2].contains(&(loser.0, loser.1)) {
                    extra[loser.2].push((loser.0, loser.1));
                    dirty[loser.2] = true;
                }
            }
            active.push(iv);
        }
        if !dirty.iter().any(|d| *d) {
            break;
        }
    }
    out.cancelled |= opts.stopped();
    let mut used_f = HashSet::new();
    let mut used_m = HashSet::new();
    for (pi, r) in results.into_iter().enumerate() {
        if let Some((v, _)) = r {
            used_f.insert(pairs[pi].0);
            used_m.insert(pairs[pi].1);
            out.videos.push(v);
        }
    }
    out.videos.sort_by_key(|v| v.ftyp_offset);
    out.orphan_ftyp_offsets = (0..ftyps.len())
        .filter(|i| !used_f.contains(i))
        .map(|i| ftyps[i].offset)
        .collect();
    out.orphan_moov_offsets = (0..moovs.len())
        .filter(|i| !used_m.contains(i))
        .map(|i| moovs[i].offset)
        .collect();

    // Missing-`moov` fallback: when unfinalized `ftyp`/`mdat` clusters exist
    // without a matching `moov` (or when a donor reference is explicitly
    // supplied), attempt cluster-aware missing-`moov` reassembly on unclaimed
    // regions of the scan range.
    if !out.cancelled && (!out.orphan_ftyp_offsets.is_empty() || opts.reference.is_some()) {
        let mut claimed: Vec<(u64, u64)> = Vec::new();
        for v in &out.videos {
            for &(seg_off, seg_len) in &v.segments {
                claimed.push((seg_off, seg_off.saturating_add(seg_len)));
            }
        }
        let scan_end = opts
            .end_offset
            .unwrap_or_else(|| reader.len())
            .min(reader.len());
        let mut mopts = moovless_override.cloned().unwrap_or_default();
        if mopts.cluster_size.is_none() {
            mopts.cluster_size = opts.cluster_size;
        }
        if mopts.start_offset == 0 {
            mopts.start_offset = opts.start_offset;
        }
        if mopts.stop_flag.is_none() {
            mopts.stop_flag = opts.stop_flag.clone();
        }
        out.unfinalized_clips = reassemble_fragmented_without_moov_excluding(
            reader,
            scan_end,
            opts.reference.as_deref(),
            &mopts,
            &claimed,
        )?;
    }
    Ok(out)
}

/// Reassembles the video whose file starts at `ftyp_offset` and whose
/// `moov` box is at `moov_offset` (both device offsets).
pub fn reassemble_video(
    reader: &dyn ReadAt,
    ftyp_offset: u64,
    moov_offset: u64,
    opts: &VideoScanOptions,
) -> Option<ReassembledVideo> {
    let f = FileStart::parse(reader, ftyp_offset)?;
    let m = MoovCand::parse(reader, moov_offset, opts.max_moov_size)?;
    reassemble(reader, &f, &m, &[], opts).map(|(v, _)| v)
}

/// Reads bytes of the reassembled file at `offset` into `buf`. Returns the
/// number of bytes read (short at the end of the file).
///
/// # Errors
///
/// Passes through device read errors.
pub fn read_reassembled_range(
    reader: &dyn ReadAt,
    video: &ReassembledVideo,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut done = 0usize;
    let mut seg_start = 0u64;
    for &(dev, len) in &video.segments {
        let seg_end = seg_start + len;
        let pos = offset + done as u64;
        if done == buf.len() {
            break;
        }
        if pos < seg_end && pos >= seg_start {
            let within = pos - seg_start;
            let n = ((len - within) as usize).min(buf.len() - done);
            let got = read_full_at(reader, dev + within, &mut buf[done..done + n])?;
            done += got;
            if got < n {
                break;
            }
        }
        seg_start = seg_end;
    }
    Ok(done)
}

/// Writes the reassembled file to `out`. Returns the bytes written.
///
/// # Errors
///
/// Passes through device read and writer errors.
pub fn export_reassembled<W: Write + ?Sized>(
    reader: &dyn ReadAt,
    video: &ReassembledVideo,
    out: &mut W,
) -> io::Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut written = 0u64;
    for &(dev, len) in &video.segments {
        let mut done = 0u64;
        while done < len {
            let n = ((len - done) as usize).min(buf.len());
            let got = read_full_at(reader, dev + done, &mut buf[..n])?;
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "device ended inside a video segment",
                ));
            }
            out.write_all(&buf[..got])?;
            done += got as u64;
            written += got as u64;
        }
    }
    Ok(written)
}

/// A [`ReadAt`] view of a reassembled video, so it can be handed to other
/// readers (thumbnailers, the carver, an exporter).
pub struct ReassembledReader<'a> {
    reader: &'a dyn ReadAt,
    video: &'a ReassembledVideo,
}

impl<'a> ReassembledReader<'a> {
    /// Wraps `video` on `reader`.
    pub fn new(reader: &'a dyn ReadAt, video: &'a ReassembledVideo) -> Self {
        ReassembledReader { reader, video }
    }
}

impl ReadAt for ReassembledReader<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_reassembled_range(self.reader, self.video, offset, buf)
    }

    fn len(&self) -> u64 {
        self.video.total_size
    }
}

// ------------------------------------------------------------ scanning --

/// Finds candidate `ftyp` and `moov` box offsets with one sequential pass.
fn find_boxes(
    reader: &dyn ReadAt,
    opts: &VideoScanOptions,
) -> io::Result<(Vec<u64>, Vec<u64>, bool)> {
    let dev_len = reader.len();
    let start = opts.start_offset.min(dev_len);
    let end = opts.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
    let align = opts.ftyp_alignment.max(1);
    const CHUNK: usize = 8 << 20;
    let mut buf = vec![0u8; CHUNK + 16];
    let ftyp_f = memmem::Finder::new(b"ftyp");
    let moov_f = memmem::Finder::new(b"moov");
    let mut ftyps = Vec::new();
    let mut moovs = Vec::new();
    // Box starts are four bytes before the type; begin early enough to see
    // a box whose size field starts at `start`.
    let mut pos = start;
    while pos < end {
        if opts.stopped() {
            return Ok((ftyps, moovs, true));
        }
        let chunk_end = (pos + CHUNK as u64).min(end);
        let want = ((chunk_end - pos) as usize + 16).min((dev_len - pos) as usize);
        let n = match read_full_at(reader, pos, &mut buf[..want]) {
            Ok(n) => n,
            Err(_) => {
                // Unreadable chunk: skip it (videos crossing it will be
                // incomplete and reported as such).
                pos = chunk_end;
                continue;
            }
        };
        let data = &buf[..n];
        let main_len = (chunk_end - pos) as usize;
        // Only boxes starting inside this chunk; the 16-byte overlap lets a
        // box starting near the end show its type.
        let owned = |i: usize| i >= 4 && i - 4 < main_len;
        for i in ftyp_f.find_iter(data) {
            if !owned(i) {
                continue;
            }
            let bs = pos + i as u64 - 4;
            if !bs.is_multiple_of(align) {
                continue;
            }
            let size = be32_at(data, i - 4).unwrap_or(0);
            let brand = data.get(i + 4..i + 8).unwrap_or(&[]);
            if (12..=1024).contains(&size)
                && size.is_multiple_of(4)
                && bmff::plausible_fourcc(brand)
            {
                ftyps.push(bs);
            }
        }
        for i in moov_f.find_iter(data) {
            if !owned(i) {
                continue;
            }
            let bs = pos + i as u64 - 4;
            let size = u64::from(be32_at(data, i - 4).unwrap_or(0));
            if size < 16 || size > opts.max_moov_size {
                continue;
            }
            // The first child is normally mvhd (or another moov-level box).
            let child = data.get(i + 8..i + 12).unwrap_or(&[]);
            if child.len() < 4
                || matches!(
                    child,
                    b"mvhd" | b"trak" | b"udta" | b"meta" | b"iods" | b"mvex" | b"prfl" | b"uuid"
                )
            {
                moovs.push(bs);
            }
        }
        pos = chunk_end;
    }
    ftyps.sort_unstable();
    ftyps.dedup();
    moovs.sort_unstable();
    moovs.dedup();
    Ok((ftyps, moovs, false))
}

/// A file start: `ftyp` and the top-level boxes that follow it.
struct FileStart {
    offset: u64,
    brand: [u8; 4],
    /// `(file offset, header length, total size or 0 = to end)` of `mdat`.
    mdat: Option<(u64, u64, u64)>,
    /// File offset of a `moov` found before `mdat` (moov-first layout).
    inline_moov: Option<u64>,
}

impl FileStart {
    fn parse(reader: &dyn ReadAt, offset: u64) -> Option<Self> {
        let head = read_upto_vec(reader, offset, 64 * 1024);
        let size = be32_at(&head, 0)? as usize;
        if head.get(4..8)? != b"ftyp" || size > head.len() {
            return None;
        }
        let brand: [u8; 4] = head.get(8..12)?.try_into().ok()?;
        let mut f = FileStart {
            offset,
            brand,
            mdat: None,
            inline_moov: None,
        };
        let mut p = size as u64;
        for _ in 0..32 {
            let hdr = read_upto_vec(reader, offset + p, 16);
            let s32 = u64::from(be32_at(&hdr, 0)?);
            let typ = hdr.get(4..8)?;
            if !bmff::plausible_fourcc(typ) {
                break;
            }
            let (hl, sz) = match s32 {
                0 => (8, 0),
                1 => (16, be64_at(&hdr, 8)?),
                n => (8, n),
            };
            if sz != 0 && sz < hl {
                break;
            }
            match typ {
                b"mdat" => {
                    f.mdat = Some((p, hl, sz));
                    break;
                }
                b"moov" => f.inline_moov = Some(p),
                _ => {}
            }
            if sz == 0 {
                break;
            }
            p = p.checked_add(sz)?;
        }
        Some(f)
    }
}

struct MoovCand {
    offset: u64,
    size: u64,
    movie: Movie,
}

impl MoovCand {
    fn parse(reader: &dyn ReadAt, offset: u64, max: u64) -> Option<Self> {
        let hdr = read_upto_vec(reader, offset, 8);
        let size = u64::from(be32_at(&hdr, 0)?);
        if hdr.get(4..8)? != b"moov" || size < 16 || size > max {
            return None;
        }
        let data = read_upto_vec(reader, offset + 8, (size - 8) as usize);
        if (data.len() as u64) < size - 8 {
            return None;
        }
        let movie = bmff::parse_movie(&data)?;
        Some(MoovCand {
            offset,
            size,
            movie,
        })
    }
}

// ----------------------------------------------------------- validation --

/// How a video track's samples are verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validator {
    /// Length-prefixed H.264 NAL units with the given prefix size.
    Avc(u8),
    /// Length-prefixed HEVC NAL units.
    Hevc(u8),
    /// Every sample is a JPEG (`FF D8`).
    Jpeg,
}

struct Plan {
    validator: Option<Validator>,
    /// Video samples `(file offset, size)`, sorted.
    samples: Vec<(u64, u64)>,
}

impl Plan {
    fn new(movie: &Movie) -> Plan {
        let track = movie.nal_video_track().or_else(|| {
            movie
                .tracks
                .iter()
                .find(|t| matches!(&t.codec, b"jpeg" | b"mjpa" | b"mjpb" | b"MJPG"))
        });
        let Some(t) = track else {
            return Plan {
                validator: None,
                samples: Vec::new(),
            };
        };
        let validator = match (&t.codec, t.nal_length_size) {
            (b"hvc1" | b"hev1", Some(l)) => Some(Validator::Hevc(l)),
            (_, Some(l)) => Some(Validator::Avc(l)),
            _ => Some(Validator::Jpeg),
        };
        let mut samples: Vec<(u64, u64)> = t
            .samples()
            .into_iter()
            .filter(|(_, s)| *s > 0)
            .map(|(o, s)| (o, u64::from(s)))
            .collect();
        samples.sort_unstable();
        Plan { validator, samples }
    }
}

/// Position of the next structure to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
    sample: usize,
    pos: u64,
}

/// Result of walking sample structure through one cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    Fail,
    Ok(u32),
}

/// Reads file bytes through a cluster mapping, with a small cluster cache.
struct Mapper<'a> {
    reader: &'a dyn ReadAt,
    cs: u64,
    cache: HashMap<u64, Rc<Vec<u8>>>,
    order: VecDeque<u64>,
    /// Read uncached clusters byte-exact instead of whole (used while
    /// probing many candidate clusters).
    light: bool,
}

impl<'a> Mapper<'a> {
    fn new(reader: &'a dyn ReadAt, cs: u64) -> Self {
        Mapper {
            reader,
            cs,
            cache: HashMap::new(),
            order: VecDeque::new(),
            light: false,
        }
    }

    fn cluster(&mut self, dev: u64) -> Rc<Vec<u8>> {
        if let Some(c) = self.cache.get(&dev) {
            return Rc::clone(c);
        }
        let data = Rc::new(read_upto_vec(self.reader, dev, self.cs as usize));
        if self.order.len() >= 16
            && let Some(old) = self.order.pop_front()
        {
            self.cache.remove(&old);
        }
        self.order.push_back(dev);
        self.cache.insert(dev, Rc::clone(&data));
        data
    }

    /// Reads `len` file bytes at `pos`; `dev_of(k)` gives the device offset
    /// of file cluster `k`. `None` if any byte is unmapped or unreadable.
    fn read(
        &mut self,
        pos: u64,
        len: usize,
        dev_of: &dyn Fn(u64) -> Option<u64>,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut p = pos;
        while out.len() < len {
            let k = p / self.cs;
            let within = (p % self.cs) as usize;
            let dev = dev_of(k)?;
            let take = (len - out.len()).min(self.cs as usize - within);
            if self.light && !self.cache.contains_key(&dev) {
                let b = read_upto_vec(self.reader, dev + within as u64, take);
                if b.len() < take {
                    return None;
                }
                out.extend_from_slice(&b);
            } else {
                let c = self.cluster(dev);
                out.extend_from_slice(c.get(within..within + take)?);
            }
            p += take as u64;
        }
        Some(out)
    }
}

/// Walks sample structure from `cur` while every byte needed lies before
/// `upto` (exclusive, a file offset). Mapped clusters come from `dev_of`.
fn walk(
    plan: &Plan,
    mapper: &mut Mapper<'_>,
    cur: &mut Cursor,
    upto: u64,
    dev_of: &dyn Fn(u64) -> Option<u64>,
) -> Walk {
    let Some(v) = plan.validator else {
        return Walk::Ok(0);
    };
    let mut verified = 0u32;
    loop {
        let Some(&(s_off, s_len)) = plan.samples.get(cur.sample) else {
            return Walk::Ok(verified);
        };
        let s_end = s_off + s_len;
        if cur.pos < s_off {
            cur.pos = s_off;
        }
        if cur.pos >= s_end {
            if cur.pos != s_end {
                return Walk::Fail;
            }
            cur.sample += 1;
            continue;
        }
        match v {
            Validator::Jpeg => {
                if cur.pos + 2 > upto {
                    return Walk::Ok(verified);
                }
                match mapper.read(cur.pos, 2, dev_of) {
                    Some(b) if b == [0xFF, 0xD8] => {}
                    Some(_) => return Walk::Fail,
                    None => return Walk::Ok(verified),
                }
                verified += 1;
                cur.pos = s_end;
            }
            Validator::Avc(l) | Validator::Hevc(l) => {
                let l = u64::from(l);
                if cur.pos + l > upto {
                    return Walk::Ok(verified);
                }
                // Length prefix plus the NAL header bytes that are mapped.
                let hdr_want = if matches!(v, Validator::Hevc(_)) {
                    2
                } else {
                    1
                };
                let avail = (upto - cur.pos).min(l + hdr_want) as usize;
                let Some(b) = mapper.read(cur.pos, avail, dev_of) else {
                    return Walk::Ok(verified);
                };
                let n = b[..l as usize]
                    .iter()
                    .fold(0u64, |a, x| (a << 8) | u64::from(*x));
                if n == 0 || cur.pos + l + n > s_end {
                    return Walk::Fail;
                }
                if let Some(&h0) = b.get(l as usize) {
                    if h0 & 0x80 != 0 {
                        return Walk::Fail;
                    }
                    let ok = match v {
                        Validator::Avc(_) => (1..=23).contains(&(h0 & 0x1f)),
                        _ => {
                            ((h0 >> 1) & 0x3f) <= 47
                                && b.get(l as usize + 1).is_none_or(|h1| h1 & 7 != 0)
                        }
                    };
                    if !ok {
                        return Walk::Fail;
                    }
                }
                verified += 1;
                cur.pos += l + n;
            }
        }
    }
}

// -------------------------------------------------------------- pairing --

/// Expected file offset of the `moov` and total file size for a pairing.
fn layout(f: &FileStart, m: &MoovCand) -> Option<(u64, u64)> {
    if let Some(p) = f.inline_moov {
        let mdat_end = f.mdat.map_or(0, |(o, _, s)| if s == 0 { 0 } else { o + s });
        let end = mdat_end.max(p + m.size).max(m.movie.media_end());
        return Some((p, end));
    }
    let (mo, mh, ms) = f.mdat?;
    let media_end = m.movie.media_end();
    let first = m.movie.all_chunks().first().map_or(mo + mh, |(o, _)| *o);
    if first < mo + mh {
        return None;
    }
    let moov_file = if ms == 0 { media_end } else { mo + ms };
    if media_end > moov_file {
        return None;
    }
    Some((moov_file, moov_file + m.size))
}

/// Pairs moov candidates with file starts. Returns `(ftyp idx, moov idx)`.
///
/// Only file starts before a `moov` and within [`VideoScanOptions::search_window`] of
/// it are tried (each try reads up to 64 KiB), so a device full of camera clips does
/// not cost `ftyps × moovs` walks; the stop flag is honoured between tries.
fn pair_up(
    reader: &dyn ReadAt,
    ftyps: &[FileStart],
    moovs: &[MoovCand],
    opts: &VideoScanOptions,
) -> Vec<(usize, usize)> {
    let mut by_offset: Vec<usize> = (0..ftyps.len()).collect();
    by_offset.sort_by_key(|&fi| ftyps[fi].offset);
    let mut scored: Vec<(i64, usize, usize)> = Vec::new();
    'moovs: for (mi, m) in moovs.iter().enumerate() {
        if opts.stopped() {
            break;
        }
        let plan = Plan::new(&m.movie);
        let lo = m.offset.saturating_sub(opts.search_window);
        let first = by_offset.partition_point(|&fi| ftyps[fi].offset < lo);
        let last = by_offset.partition_point(|&fi| ftyps[fi].offset <= m.offset);
        for &fi in by_offset.get(first..last).unwrap_or_default() {
            if opts.stopped() {
                break 'moovs;
            }
            let f = &ftyps[fi];
            if let Some(p) = f.inline_moov {
                if f.offset + p == m.offset {
                    scored.push((i64::MAX, fi, mi));
                }
                continue;
            }
            if layout(f, m).is_none() {
                continue;
            }
            // Assume the file starts contiguously and count the sample
            // structures that verify, 4 KiB at a time, until the first
            // mismatch (a fragment boundary or the wrong file).
            let mut mapper = Mapper::new(reader, 512);
            let base = f.offset;
            let dev_of = move |k: u64| (k < 128).then(|| base + k * 512);
            let mut cur = Cursor { sample: 0, pos: 0 };
            let mut score = 0i64;
            let mut rejected = false;
            for j in 0..128u64 {
                match walk(&plan, &mut mapper, &mut cur, (j + 1) * 512, &dev_of) {
                    Walk::Fail => {
                        rejected = score == 0;
                        break;
                    }
                    Walk::Ok(n) => score += i64::from(n),
                }
            }
            if rejected || (score == 0 && plan.validator.is_some() && cur.pos < 4096) {
                continue;
            }
            // Prefer verified matches, then the nearest preceding file start.
            let distance = (m.offset - f.offset).min(i64::MAX as u64 / 4) as i64;
            scored.push((score * (1 << 40) - distance, fi, mi));
        }
    }
    scored.sort_by_key(|s| std::cmp::Reverse(s.0));
    let mut used_f = HashSet::new();
    let mut used_m = HashSet::new();
    let mut out = Vec::new();
    for (_, fi, mi) in scored {
        if used_f.contains(&fi) || used_m.contains(&mi) {
            continue;
        }
        used_f.insert(fi);
        used_m.insert(mi);
        out.push((fi, mi));
    }
    out
}

// ----------------------------------------------------------- reassembly --

const CLUSTER_SIZES: [u64; 9] = [131_072, 65_536, 32_768, 16_384, 8192, 4096, 2048, 1024, 512];
/// Upper bound on clusters per file (keeps the mapping table bounded).
const MAX_CLUSTERS: u64 = 16 << 20;

fn reassemble(
    reader: &dyn ReadAt,
    f: &FileStart,
    m: &MoovCand,
    claimed: &[(u64, u64)],
    opts: &VideoScanOptions,
) -> Option<Reassembled> {
    let (moov_file, total) = layout(f, m)?;
    let plan = Plan::new(&m.movie);
    let sizes: Vec<u64> = match opts.cluster_size {
        Some(cs) => vec![cs.max(1)],
        None => CLUSTER_SIZES.to_vec(),
    };
    let mut best: Option<Attempt> = None;
    for cs in sizes {
        if opts.stopped() {
            break;
        }
        // A detached moov must sit on the same cluster grid as the ftyp.
        let delta = i128::from(m.offset) - i128::from(moov_file) - i128::from(f.offset);
        if delta.rem_euclid(i128::from(cs)) != 0 || total.div_ceil(cs) > MAX_CLUSTERS {
            continue;
        }
        let a = attempt(reader, f, m, moov_file, total, cs, &plan, claimed, opts);
        let done = a.complete
            && a.verified == plan.samples.len() as u64
            && a.blind_jumps == 0
            && a.ambiguous == 0;
        if best.as_ref().is_none_or(|b| a.better_than(b)) {
            best = Some(a);
        }
        if done && opts.cluster_size.is_none() {
            break;
        }
    }
    let a = best?;
    let video_track = m
        .movie
        .nal_video_track()
        .or_else(|| m.movie.tracks.iter().find(|t| t.handler == *b"vide"));
    let confidence = if !a.complete {
        Confidence::Low
    } else if a.verified == plan.samples.len() as u64
        && a.blind_jumps == 0
        && a.ambiguous == 0
        && plan.validator.is_some()
    {
        Confidence::High
    } else {
        Confidence::Medium
    };
    let video = ReassembledVideo {
        segments: a.segments,
        total_size: a.size,
        brand: String::from_utf8_lossy(&f.brand).into_owned(),
        codec: video_track.map(|t| String::from_utf8_lossy(&t.codec).into_owned()),
        width: video_track.map(|t| t.width).filter(|w| *w > 0),
        height: video_track.map(|t| t.height).filter(|h| *h > 0),
        duration_ms: m.movie.duration_ms(),
        confidence,
        ftyp_offset: f.offset,
        moov_offset: m.offset,
        cluster_size: a.cs,
        verified_samples: a.verified,
        total_samples: plan.samples.len() as u64,
        complete: a.complete,
    };
    Some((video, a.clusters))
}

struct Attempt {
    cs: u64,
    segments: Vec<(u64, u64)>,
    size: u64,
    complete: bool,
    verified: u64,
    /// Fragment jumps chosen without any verified structure.
    blind_jumps: u32,
    /// Fragment boundaries next to clusters that could not be verified, so
    /// the exact boundary position is uncertain.
    ambiguous: u32,
    /// `(device offset, verified)` of every placed cluster, in file order.
    clusters: Vec<(u64, bool)>,
}

impl Attempt {
    fn better_than(&self, other: &Attempt) -> bool {
        let key = |a: &Attempt| {
            (
                a.complete,
                a.verified,
                std::cmp::Reverse(a.blind_jumps + a.ambiguous),
                a.cs,
            )
        };
        key(self) > key(other)
    }
}

const NONE: u64 = u64::MAX;

#[allow(clippy::too_many_arguments)]
fn attempt(
    reader: &dyn ReadAt,
    f: &FileStart,
    m: &MoovCand,
    moov_file: u64,
    total: u64,
    cs: u64,
    plan: &Plan,
    claimed: &[(u64, u64)],
    opts: &VideoScanOptions,
) -> Attempt {
    let n = total.div_ceil(cs) as usize;
    let mut map = vec![NONE; n];
    // Whether a sample structure was verified inside each placed cluster.
    let mut verified_at = vec![false; n];
    let mut fixed = vec![false; n];
    map[0] = f.offset;
    // The moov's clusters are known from where it was found.
    let fixed_from = (moov_file / cs) as usize;
    if f.inline_moov.is_none() {
        for k in fixed_from.max(1)..n {
            if let Some(dev) = (m.offset + k as u64 * cs).checked_sub(moov_file) {
                map[k] = dev;
                fixed[k] = true;
            }
        }
    }
    let dev_len = reader.len();
    let is_claimed = |dev: u64| {
        claimed
            .iter()
            .any(|&(s, e)| s < dev.saturating_add(cs) && e > dev)
    };
    let mut used: HashSet<u64> = map.iter().copied().filter(|d| *d != NONE).collect();
    let mut mapper = Mapper::new(reader, cs);
    let mut cur = Cursor { sample: 0, pos: 0 };
    let mut blind_jumps = 0u32;
    let mut ambiguous = 0u32;
    let mut complete = true;
    let mut mapped_upto = n;
    {
        let first = map[0];
        let dev_of = move |k: u64| (k == 0).then_some(first);
        match walk(plan, &mut mapper, &mut cur, cs.min(total), &dev_of) {
            Walk::Fail => {
                complete = false;
                mapped_upto = 1;
            }
            Walk::Ok(v) => verified_at[0] = v > 0,
        }
    }
    let mut k = 1usize;
    while complete && k < n {
        if opts.stopped() {
            complete = false;
            mapped_upto = k;
            break;
        }
        let upto = ((k as u64 + 1) * cs).min(total);
        if fixed[k] {
            // Fixed (moov) cluster: continue the structural walk through it.
            let map_ref = &map;
            let dev_of = |j: u64| {
                map_ref
                    .get(j as usize)
                    .copied()
                    .filter(|d| *d != NONE && j as usize <= k)
            };
            let mut c = cur;
            if let Walk::Ok(v) = walk(plan, &mut mapper, &mut c, upto, &dev_of) {
                cur = c;
                verified_at[k] = v > 0;
            }
            k += 1;
            continue;
        }
        let prev = map[k - 1];
        let contiguous = prev.saturating_add(cs);
        let valid_len = (total - k as u64 * cs).min(cs) as usize;
        // Evaluates placing cluster k at `dev`, looking ahead over up to
        // three following clusters placed contiguously after it. Returns the
        // boundaries verified (in total and in cluster k) and the cursor
        // after cluster k. A placement whose lookahead fails before anything
        // was verified is rejected.
        let evaluate = |dev: u64, mapper: &mut Mapper<'_>| -> Option<(u32, u32, Cursor)> {
            if dev >= dev_len || is_claimed(dev) || used.contains(&dev) {
                return None;
            }
            let mut c = cur;
            let mut total_ok = 0u32;
            let mut first = None;
            for la in 0..4usize {
                let kk = k + la;
                if kk >= n || (la > 0 && map[kk] != NONE) {
                    break;
                }
                let up = ((kk as u64 + 1) * cs).min(total);
                let map_ref = &map;
                let dev_of = |j: u64| {
                    let j = j as usize;
                    if j >= k && j <= kk {
                        Some(dev + (j - k) as u64 * cs)
                    } else if j < k {
                        map_ref.get(j).copied().filter(|d| *d != NONE)
                    } else {
                        None
                    }
                };
                match walk(plan, mapper, &mut c, up, &dev_of) {
                    Walk::Fail => {
                        if la == 0 || total_ok == 0 {
                            return None;
                        }
                        break;
                    }
                    Walk::Ok(v) => {
                        total_ok += v;
                        if la == 0 {
                            first = Some((v, c));
                        }
                    }
                }
            }
            let (v0, c0) = first?;
            Some((total_ok, v0, c0))
        };
        let mut choice: Option<(u64, Cursor, bool)> = None;
        if let Some((_, v0, c0)) = evaluate(contiguous, &mut mapper)
            && !looks_empty(&mut mapper, contiguous, valid_len)
        {
            choice = Some((contiguous, c0, v0 > 0));
        }
        if choice.is_none() {
            // A fragment boundary. If the clusters just before it could not
            // be verified, the boundary may really lie earlier.
            if !verified_at[k - 1] && !fixed[k - 1] {
                ambiguous += 1;
            }
            let max_steps = (opts.search_window / cs).max(1);
            // Evidence inside cluster k itself decides; a placement verified
            // only by the clusters after it is a fallback.
            let mut best: Option<(u32, u64, Cursor, u32)> = None;
            mapper.light = true;
            'search: for step in 1..=max_steps {
                let fwd = (step + 1).checked_mul(cs).and_then(|d| prev.checked_add(d));
                let back = step.checked_mul(cs).and_then(|d| prev.checked_sub(d));
                let fwd = fwd.filter(|d| *d < dev_len);
                if fwd.is_none() && back.is_none() {
                    break;
                }
                for cand in [fwd, back].into_iter().flatten() {
                    if let Some((score, v0, c0)) = evaluate(cand, &mut mapper)
                        && score > 0
                        && !looks_empty(&mut mapper, cand, valid_len)
                    {
                        if v0 > 0 {
                            best = Some((score, cand, c0, v0));
                            break 'search;
                        }
                        if best.as_ref().is_none_or(|b| score > b.0) {
                            best = Some((score, cand, c0, v0));
                        }
                    }
                }
                if step % 4096 == 0 && opts.stopped() {
                    break;
                }
            }
            mapper.light = false;
            if best.as_ref().is_some_and(|b| b.3 == 0) {
                ambiguous += 1;
            }
            choice = best.map(|(_, d, c, v0)| (d, c, v0 > 0));
            if choice.is_none() && contiguous < dev_len && !used.contains(&contiguous) {
                // Nothing verifiable anywhere (a lone cluster inside one
                // large NAL unit between two fragment boundaries): keep the
                // contiguous guess so the rest of the file is still placed
                // and verified.
                blind_jumps += 1;
                choice = Some((contiguous, cur, false));
            }
        }
        match choice {
            Some((dev, c, v)) => {
                map[k] = dev;
                verified_at[k] = v;
                used.insert(dev);
                cur = c;
            }
            None => {
                complete = false;
                mapped_upto = k;
            }
        }
        k += 1;
    }
    let verified = cur.sample.min(plan.samples.len()) as u64;
    let mapped_upto = if complete { n } else { mapped_upto };
    let size = if complete {
        total
    } else {
        (mapped_upto as u64 * cs).min(total)
    };
    let mut segments: Vec<(u64, u64)> = Vec::new();
    for (i, &dev) in map.iter().take(mapped_upto).enumerate() {
        let len = cs.min(size - i as u64 * cs);
        if let Some(last) = segments.last_mut()
            && last.0 + last.1 == dev
        {
            last.1 += len;
        } else {
            segments.push((dev, len));
        }
    }
    let clusters = map
        .iter()
        .zip(&verified_at)
        .take(mapped_upto)
        .map(|(d, v)| (*d, *v))
        .collect();
    Attempt {
        cs,
        segments,
        size,
        complete,
        verified,
        blind_jumps,
        ambiguous,
        clusters,
    }
}

/// A cluster that is mostly zeros, or that starts another file, is not a
/// continuation of compressed media.
fn looks_empty(mapper: &mut Mapper<'_>, dev: u64, valid_len: usize) -> bool {
    let c = mapper.cluster(dev);
    let c = &c[..c.len().min(valid_len)];
    if c.is_empty() {
        return true;
    }
    if c.len() >= 12 && &c[4..8] == b"ftyp" {
        return true;
    }
    let sample = &c[..c.len().min(4096)];
    let zeros = sample.iter().filter(|b| **b == 0).count();
    zeros * 2 > sample.len()
}

// ----------------------------------------- missing-moov reassembly --

/// Maximum number of clusters walked during a single missing-`moov` pass.
const MAX_MOOVLESS_CLUSTERS: usize = 262_144;
/// Maximum number of simultaneous open video stream buckets during scanning.
const MAX_STREAM_BUCKETS: usize = 32;
/// Maximum NAL units parsed per cluster.
const MAX_NALS_PER_CLUSTER: usize = 4096;
/// Common camera SD/CFexpress card cluster sizes probed during auto-detection.
const MOOVLESS_CLUSTER_SIZES: [u64; 6] = [131_072, 65_536, 32_768, 16_384, 8_192, 4_096];

/// Reassembles unfinalized / missing-`moov` fragmented camera recordings from
/// aligned clusters across `src[opts.start_offset..len]`.
///
/// Scans aligned clusters to classify high-res video NAL clusters, low-res
/// `.LRV` proxies, telemetry (`gpmd`/`DEVC`, `djmd`), and audio (AAC / LPCM /
/// AC-3), chains fragmented video clusters across gaps using codec profile/SPS
/// matching, NAL length-prefix continuity, and slice `frame_num`/`poc_lsb`
/// monotonicity, collects interleaved audio in lockstep, and re-muxes each
/// recovered clip with a fresh valid dual-track `moov`.
///
/// # Errors
///
/// Propagates I/O errors from reading `src`.
pub fn reassemble_fragmented_without_moov(
    src: &dyn ReadAt,
    len: u64,
    reference: Option<&[u8]>,
    opts: &CameraVideoOptions,
) -> io::Result<Vec<ReassembledClip>> {
    reassemble_fragmented_without_moov_excluding(src, len, reference, opts, &[])
}

fn reassemble_fragmented_without_moov_excluding(
    src: &dyn ReadAt,
    len: u64,
    reference: Option<&[u8]>,
    opts: &CameraVideoOptions,
    claimed: &[(u64, u64)],
) -> io::Result<Vec<ReassembledClip>> {
    let scan_end = len.min(src.len());
    let scan_start = opts.start_offset.min(scan_end);
    if scan_end <= scan_start + 32 {
        return Ok(Vec::new());
    }

    let donor = reference.and_then(|r| ReferenceConfig::parse(&r).ok());
    let cs = match opts.cluster_size {
        Some(c) => c.max(512),
        None => detect_moovless_cluster_size(src, scan_start, scan_end, donor.as_ref()),
    };

    let total_clusters = ((scan_end - scan_start).div_ceil(cs) as usize).min(MAX_MOOVLESS_CLUSTERS);
    if total_clusters == 0 {
        return Ok(Vec::new());
    }

    let is_claimed = |dev: u64, clen: u64| {
        claimed
            .iter()
            .any(|&(s, e)| s < dev.saturating_add(clen) && e > dev)
    };

    let mut state = MoovlessScanState::new(cs, donor.as_ref(), opts);
    let mut buf = vec![0u8; cs as usize];

    for ci in 0..total_clusters {
        if opts.stopped() {
            break;
        }
        let dev_off = scan_start + (ci as u64) * cs;
        let clen = (scan_end - dev_off).min(cs) as usize;
        if clen < 16 || is_claimed(dev_off, clen as u64) {
            continue;
        }
        let got = read_full_at(src, dev_off, &mut buf[..clen])?;
        if got < 16 {
            continue;
        }
        state.process_cluster(dev_off, &buf[..got]);
    }

    Ok(state.finalize(opts))
}

/// Auto-detects the most plausible camera card cluster size by checking where
/// `ftyp` boxes, telemetry markers (`DEVC`, `djmd`), and NAL cluster starts align.
fn detect_moovless_cluster_size(
    src: &dyn ReadAt,
    start: u64,
    end: u64,
    donor: Option<&ReferenceConfig>,
) -> u64 {
    let span = end.saturating_sub(start);
    let probe_len = span.min(4 << 20) as usize;
    let probe = read_upto_vec(src, start, probe_len);
    if probe.len() < 4096 {
        return 4096.min(probe.len().max(512) as u64);
    }

    let mut anchors: Vec<u64> = Vec::new();
    for i in memmem::find_iter(&probe, b"ftyp") {
        if i >= 4 {
            let off = (i - 4) as u64;
            if off.is_multiple_of(512) {
                anchors.push(off);
            }
        }
    }
    for needle in [&b"DEVC"[..], &b"djmd"[..]] {
        for i in memmem::find_iter(&probe, needle) {
            let off = i as u64;
            if off.is_multiple_of(512) {
                anchors.push(off);
            }
        }
    }

    let nal_len = donor.map_or(4, |d| d.nal_len);
    let mut best_cs = 4096u64;
    let mut best_score = 0i64;
    for &cs in &MOOVLESS_CLUSTER_SIZES {
        if cs > span {
            continue;
        }
        let mut score = 0i64;
        for &a in &anchors {
            if a.is_multiple_of(cs) {
                score += 100;
            }
        }
        // Check how many aligned cluster boundaries begin with valid headers,
        // telemetry, ADTS/AC-3 syncwords, or length-prefixed NAL units.
        let max_c = (probe.len() as u64 / cs).min(128);
        for k in 0..max_c {
            let off = (k * cs) as usize;
            let slice = &probe[off..(off + cs as usize).min(probe.len())];
            if slice.len() < 16 || is_mostly_zero(slice) {
                continue;
            }
            if is_gopro_telemetry(slice) || is_dji_telemetry(slice) {
                score += 60;
            } else if parse_cluster_ftyp(slice).is_some() {
                score += 80;
            } else if repair::adts_frame_info(slice).is_some()
                || repair::ac3_frame_size(slice).is_some()
            {
                score += 50;
            } else if probe_nal_at(slice, 0, VideoCodec::H264, nal_len).is_some()
                || probe_nal_at(slice, 0, VideoCodec::Hevc, nal_len).is_some()
            {
                score += 40;
            }
        }
        // Prefer larger cluster sizes on ties (modern SD cards use 32-128 KiB).
        if score > best_score {
            best_score = score;
            best_cs = cs;
        }
    }
    best_cs
}

fn is_mostly_zero(buf: &[u8]) -> bool {
    let sample = &buf[..buf.len().min(2048)];
    sample.iter().all(|&b| b == 0) || sample.iter().all(|&b| b == 0xFF)
}

/// Detects GoPro GPMF telemetry (`DEVC` nested container + `DVID`/`DVNM`/`STRM`/`SCAL`/`TICK`).
fn is_gopro_telemetry(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(2048)];
    let Some(pos) = memmem::find(head, b"DEVC") else {
        return false;
    };
    if pos > 64 {
        return false;
    }
    let after = &head[pos + 4..];
    memmem::find(after, b"DVID").is_some()
        || memmem::find(after, b"DVNM").is_some()
        || memmem::find(after, b"STRM").is_some()
        || memmem::find(after, b"SCAL").is_some()
        || memmem::find(after, b"TICK").is_some()
        || (after.len() >= 4 && after[0] == 0x00 && after[1] >= 1)
}

/// Detects DJI telemetry / subtitle clusters (`djmd`, `$GPRMC`, `DJI.`).
fn is_dji_telemetry(buf: &[u8]) -> bool {
    let head = &buf[..buf.len().min(2048)];
    if let Some(pos) = memmem::find(head, b"djmd")
        && pos <= 128
    {
        return true;
    }
    memmem::find(head, b"$GPRMC").is_some() || memmem::find(head, b"DJI.").is_some()
}

/// Parses an `ftyp` (+ optional `free`/`wide` + `mdat`) prefix at the start of
/// a cluster, returning `(major_brand, compatible_brands_hint, media_payload_start)`.
fn parse_cluster_ftyp(buf: &[u8]) -> Option<([u8; 4], Option<CameraProfile>, usize)> {
    if buf.len() < 16 || &buf[4..8] != b"ftyp" {
        return None;
    }
    let ftyp_size = be32_at(buf, 0)? as usize;
    if !(12..=1024).contains(&ftyp_size) || !ftyp_size.is_multiple_of(4) || ftyp_size > buf.len() {
        return None;
    }
    let brand: [u8; 4] = buf[8..12].try_into().ok()?;
    if !bmff::plausible_fourcc(&brand) {
        return None;
    }
    let ftyp_body = &buf[8..ftyp_size];
    let profile_hint = if memmem::find(ftyp_body, b"XAVC").is_some()
        || memmem::find(ftyp_body, b"xavc").is_some()
    {
        Some(CameraProfile::SonyXavc)
    } else if memmem::find(ftyp_body, b"insv").is_some()
        || memmem::find(ftyp_body, b"IN36").is_some()
    {
        Some(CameraProfile::Insta360)
    } else {
        None
    };

    let mut p = ftyp_size;
    let mut media_start = ftyp_size;
    for _ in 0..8 {
        if p + 8 > buf.len() {
            break;
        }
        let s32 = be32_at(buf, p)? as usize;
        let typ = &buf[p + 4..p + 8];
        if !bmff::plausible_fourcc(typ) {
            break;
        }
        let hl = if s32 == 1 { 16 } else { 8 };
        if p + hl > buf.len() {
            break;
        }
        if typ == b"mdat" {
            media_start = p + hl;
            break;
        }
        let sz = if s32 == 1 {
            be64_at(buf, p + 8)? as usize
        } else {
            s32
        };
        if sz < hl || p.saturating_add(sz) > buf.len() {
            break;
        }
        p += sz;
        media_start = p;
    }
    Some((brand, profile_hint, media_start))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Checks if a valid length-prefixed NAL unit header starts at `buf[off..]`.
/// Returns `(nal_payload_len, nal_info)`.
fn probe_nal_at(
    buf: &[u8],
    off: usize,
    codec: VideoCodec,
    nal_len: u8,
) -> Option<(usize, repair::NalInfo)> {
    let lw = usize::from(nal_len);
    let min_len = if codec == VideoCodec::Hevc { 2 } else { 1 };
    if off.checked_add(lw + min_len).is_none_or(|e| e > buf.len()) {
        return None;
    }
    let len = buf[off..off + lw]
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    if len < min_len as u64 || len > (64 << 20) {
        return None;
    }
    let hdr_end = (off + lw + 3).min(buf.len());
    let info = repair::classify_nal(codec, &buf[off + lw..hdr_end])?;
    Some((len as usize, info))
}

/// Parsed slice header continuity clues extracted from a VCL NAL unit.
#[derive(Debug, Clone, Copy, Default)]
struct SliceClue {
    pps_id: Option<u32>,
    frame_num: Option<u32>,
    is_idr: bool,
}

fn parse_slice_clue(
    codec: VideoCodec,
    nal: &[u8],
    log2_max_frame_num: Option<u32>,
) -> Option<SliceClue> {
    match codec {
        VideoCodec::H264 => {
            let t = *nal.first()? & 0x1F;
            if !matches!(t, 1 | 5) {
                return None;
            }
            let rbsp = repair::unescape(nal.get(1..)?, 32);
            let mut b = Bits::new(&rbsp);
            let first_mb = b.ue()?;
            let slice_type = b.ue()?;
            if first_mb > 65_535 || slice_type > 9 {
                return None;
            }
            let pps_id = b.ue()?;
            if pps_id > 255 {
                return None;
            }
            let frame_num = log2_max_frame_num.and_then(|bits| b.u(bits));
            Some(SliceClue {
                pps_id: Some(pps_id),
                frame_num,
                is_idr: t == 5,
            })
        }
        VideoCodec::Hevc => {
            let t = (*nal.first()? >> 1) & 0x3F;
            if !matches!(t, 0..=9 | 16..=21) {
                return None;
            }
            let rbsp = repair::unescape(nal.get(2..)?, 32);
            let mut b = Bits::new(&rbsp);
            let first_slice = b.u1()?;
            if first_slice != 1 {
                return None;
            }
            if (16..=23).contains(&t) {
                b.u1()?; // no_output_of_prior_pics_flag
            }
            let pps_id = b.ue()?;
            if pps_id > 63 {
                return None;
            }
            Some(SliceClue {
                pps_id: Some(pps_id),
                frame_num: None,
                is_idr: (16..=21).contains(&t),
            })
        }
    }
}

/// One NAL unit assembled across one or more (possibly non-contiguous) clusters.
#[derive(Debug, Clone)]
struct AssembledNal {
    pieces: Vec<Piece>,
    total_len: u64,
    info: repair::NalInfo,
}

/// Summary of NAL units parsed inside a single cluster starting at `start_off`.
struct ParsedClusterNals {
    codec: VideoCodec,
    nals: Vec<AssembledNal>,
    /// If the final NAL in this cluster extended past the cluster end, this
    /// holds the partial NAL and how many remaining bytes are needed in the
    /// next cluster of this stream.
    trailing: Option<(AssembledNal, u64)>,
    /// Inline non-video gaps inside this cluster (for interleaved audio).
    inline_gaps: Vec<(u64, usize, usize)>,
    vps_list: Vec<Vec<u8>>,
    sps_list: Vec<Vec<u8>>,
    pps_list: Vec<Vec<u8>>,
    dims: Option<(u32, u32)>,
    sps_hash: Option<u64>,
    sps_id: Option<u32>,
    log2_max_frame_num: Option<u32>,
    pps_ids: Vec<u32>,
    first_slice: Option<SliceClue>,
    last_frame_num: Option<u32>,
    vcl_bytes: u64,
    vcl_count: u64,
}

impl ParsedClusterNals {
    fn inspect_nal(&mut self, nal_payload: &[u8], info: repair::NalInfo) {
        if nal_payload.is_empty() {
            return;
        }
        match self.codec {
            VideoCodec::H264 => {
                let t = nal_payload[0] & 0x1F;
                if t == 7 && nal_payload.len() >= 4 {
                    let rbsp = repair::unescape(&nal_payload[1..], 512);
                    if let Some((sid, sps)) = repair::parse_avc_sps(&rbsp) {
                        self.sps_id = Some(sid);
                        self.log2_max_frame_num = Some(sps.log2_max_frame_num);
                        if sps.width > 0 && sps.height > 0 {
                            self.dims = Some((sps.width, sps.height));
                        }
                    }
                    self.sps_hash = Some(fnv1a_64(nal_payload));
                    if self.sps_list.len() < 4 && !self.sps_list.iter().any(|x| x == nal_payload) {
                        self.sps_list.push(nal_payload.to_vec());
                    }
                } else if t == 8 && nal_payload.len() >= 2 {
                    let rbsp = repair::unescape(&nal_payload[1..], 64);
                    if let Some(pid) = Bits::new(&rbsp).ue()
                        && pid <= 255
                        && !self.pps_ids.contains(&pid)
                    {
                        self.pps_ids.push(pid);
                    }
                    if self.pps_list.len() < 4 && !self.pps_list.iter().any(|x| x == nal_payload) {
                        self.pps_list.push(nal_payload.to_vec());
                    }
                } else if info.vcl
                    && let Some(clue) =
                        parse_slice_clue(self.codec, nal_payload, self.log2_max_frame_num)
                {
                    if let Some(pid) = clue.pps_id
                        && !self.pps_ids.contains(&pid)
                    {
                        self.pps_ids.push(pid);
                    }
                    if self.first_slice.is_none() {
                        self.first_slice = Some(clue);
                    }
                    if clue.frame_num.is_some() {
                        self.last_frame_num = clue.frame_num;
                    }
                }
            }
            VideoCodec::Hevc => {
                let t = (nal_payload[0] >> 1) & 0x3F;
                if t == 32 && nal_payload.len() >= 4 {
                    if self.vps_list.len() < 4 && !self.vps_list.iter().any(|x| x == nal_payload) {
                        self.vps_list.push(nal_payload.to_vec());
                    }
                } else if t == 33 && nal_payload.len() >= 8 {
                    let rbsp = repair::unescape(&nal_payload[2..], 512);
                    if let Some((sid, sps)) = repair::parse_hevc_sps(&rbsp) {
                        self.sps_id = Some(sid);
                        if sps.width > 0 && sps.height > 0 {
                            self.dims = Some((sps.width, sps.height));
                        }
                    }
                    self.sps_hash = Some(fnv1a_64(nal_payload));
                    if self.sps_list.len() < 4 && !self.sps_list.iter().any(|x| x == nal_payload) {
                        self.sps_list.push(nal_payload.to_vec());
                    }
                } else if t == 34 && nal_payload.len() >= 3 {
                    let rbsp = repair::unescape(&nal_payload[2..], 64);
                    if let Some(pid) = Bits::new(&rbsp).ue()
                        && pid <= 63
                        && !self.pps_ids.contains(&pid)
                    {
                        self.pps_ids.push(pid);
                    }
                    if self.pps_list.len() < 4 && !self.pps_list.iter().any(|x| x == nal_payload) {
                        self.pps_list.push(nal_payload.to_vec());
                    }
                } else if info.vcl
                    && let Some(clue) = parse_slice_clue(self.codec, nal_payload, None)
                {
                    if let Some(pid) = clue.pps_id
                        && !self.pps_ids.contains(&pid)
                    {
                        self.pps_ids.push(pid);
                    }
                    if self.first_slice.is_none() {
                        self.first_slice = Some(clue);
                    }
                }
            }
        }
    }
}

/// Walks length-prefixed NAL units inside `buf[start_off..]` for `codec`.
fn parse_cluster_nals(
    dev_off: u64,
    buf: &[u8],
    start_off: usize,
    codec: VideoCodec,
    nal_len: u8,
    known_log2_fn: Option<u32>,
) -> Option<ParsedClusterNals> {
    let lw = usize::from(nal_len);
    let mut p = start_off;
    let mut out = ParsedClusterNals {
        codec,
        nals: Vec::new(),
        trailing: None,
        inline_gaps: Vec::new(),
        vps_list: Vec::new(),
        sps_list: Vec::new(),
        pps_list: Vec::new(),
        dims: None,
        sps_hash: None,
        sps_id: None,
        log2_max_frame_num: known_log2_fn,
        pps_ids: Vec::new(),
        first_slice: None,
        last_frame_num: None,
        vcl_bytes: 0,
        vcl_count: 0,
    };
    let mut valid_bytes = 0usize;

    for _ in 0..MAX_NALS_PER_CLUSTER {
        if p + lw >= buf.len() {
            break;
        }
        if let Some((plen, info)) = probe_nal_at(buf, p, codec, nal_len) {
            let total = lw + plen;
            if p + total <= buf.len() {
                let payload = &buf[p + lw..p + total];
                out.inspect_nal(payload, info);
                if info.vcl {
                    out.vcl_bytes += total as u64;
                    out.vcl_count += 1;
                }
                out.nals.push(AssembledNal {
                    pieces: vec![Piece::Source {
                        offset: dev_off + p as u64,
                        len: total as u64,
                    }],
                    total_len: total as u64,
                    info,
                });
                valid_bytes += total;
                p += total;
                continue;
            }
            // NAL extends across the cluster boundary into a later cluster!
            // Require a plausible header (parameter set, AUD/SEI, or valid first slice)
            // so random bytes with a huge length prefix are never mistaken for a split NAL.
            let avail_payload = &buf[p + lw..buf.len().min(p + lw + 64)];
            let plausible_split = info.prefix
                || parse_slice_clue(codec, avail_payload, out.log2_max_frame_num).is_some()
                || !out.nals.is_empty();
            if plausible_split && plen <= (4 << 20) {
                out.inspect_nal(avail_payload, info);
                let have = (buf.len() - p) as u64;
                let need = (total as u64).saturating_sub(have);
                if info.vcl {
                    out.vcl_bytes += total as u64;
                    out.vcl_count += 1;
                }
                out.trailing = Some((
                    AssembledNal {
                        pieces: vec![Piece::Source {
                            offset: dev_off + p as u64,
                            len: have,
                        }],
                        total_len: total as u64,
                        info,
                    },
                    need,
                ));
                valid_bytes += buf.len() - p;
                break;
            }
        }

        // Stop on trailing zero-padding at the end of a cluster.
        if buf[p..].iter().all(|&b| b == 0) {
            break;
        }

        // Try resynchronizing past an inline audio chunk inside this cluster!
        let mut resync_to = None;
        let search_limit = buf.len().min(p + 16_384);
        let mut q = p + 1;
        while q + lw + 2 <= search_limit {
            if let Some((plen, info)) = probe_nal_at(buf, q, codec, nal_len) {
                let next = q + lw + plen;
                let chains = next == buf.len()
                    || (next < buf.len() && probe_nal_at(buf, next, codec, nal_len).is_some())
                    || (next <= buf.len()
                        && (info.prefix
                            || parse_slice_clue(
                                codec,
                                &buf[q + lw..next.min(q + lw + 32)],
                                out.log2_max_frame_num,
                            )
                            .is_some()));
                if chains {
                    resync_to = Some(q);
                    break;
                }
            }
            q += 1;
        }
        match resync_to {
            Some(q) => {
                out.inline_gaps.push((dev_off + p as u64, p, q));
                p = q;
            }
            None => {
                // Remaining tail in this cluster might be an inline trailing audio chunk
                // if we already found valid video NALs in this cluster.
                if !out.nals.is_empty() && p < buf.len() {
                    out.inline_gaps.push((dev_off + p as u64, p, buf.len()));
                }
                break;
            }
        }
    }

    // Reject false positives on random garbage or LPCM zero-crossings:
    // require at least 2 NALs, OR a parsed parameter set (SPS/PPS), OR a valid
    // VCL slice header with substantial bytes, AND when the cluster did not
    // begin with a video NAL, require video NALs to cover at least half of the
    // non-zero cluster bytes.
    let active_end = buf
        .iter()
        .rposition(|&b| b != 0)
        .map_or(start_off, |last| (last + 1).max(start_off));
    let active_len = active_end.saturating_sub(start_off);
    let started_with_nal = out
        .nals
        .first()
        .and_then(|n| n.pieces.first())
        .or_else(|| out.trailing.as_ref().and_then(|(n, _)| n.pieces.first()))
        .is_some_and(
            |p| matches!(p, Piece::Source { offset, .. } if *offset == dev_off + start_off as u64),
        );
    if !started_with_nal && valid_bytes * 2 < active_len {
        return None;
    }
    let strong_single = (out.nals.len() == 1 || out.trailing.is_some())
        && (out.first_slice.is_some() || !out.sps_list.is_empty())
        && valid_bytes >= 32;
    let strong_chain = out.nals.len() >= 2 && (out.vcl_count > 0 || !out.sps_list.is_empty());
    if !strong_chain && !strong_single {
        return None;
    }

    Some(out)
}

/// Dedicated audio cluster detected between video clusters.
#[derive(Debug, Clone)]
struct DetectedAudioCluster {
    dev_off: u64,
    codec: AudioCodec,
    sample_rate: u32,
    channels: u16,
    chunks: Vec<MuxAudioChunk>,
}

/// Checks whether `buf` looks like smooth 16-bit LE LPCM audio rather than
/// high-entropy compressed or random junk data.
fn looks_like_lpcm_16le(buf: &[u8]) -> bool {
    let usable = (buf.len() / 4) * 4;
    if usable < 256 {
        return false;
    }
    let frames = (usable / 4).min(512);
    let mut prev_l = i16::from_le_bytes([buf[0], buf[1]]);
    let mut prev_r = i16::from_le_bytes([buf[2], buf[3]]);
    let mut sum_delta = 0u64;
    let mut non_zero = 0usize;
    let mut changes = 0usize;
    for i in 1..frames {
        let base = i * 4;
        let l = i16::from_le_bytes([buf[base], buf[base + 1]]);
        let r = i16::from_le_bytes([buf[base + 2], buf[base + 3]]);
        if l != 0 || r != 0 {
            non_zero += 1;
        }
        if l != prev_l || r != prev_r {
            changes += 1;
        }
        sum_delta += (i32::from(l) - i32::from(prev_l)).unsigned_abs() as u64;
        sum_delta += (i32::from(r) - i32::from(prev_r)).unsigned_abs() as u64;
        prev_l = l;
        prev_r = r;
    }
    if non_zero < frames / 8 || changes < frames / 8 {
        return false;
    }
    let mean_delta = sum_delta / ((frames - 1) as u64 * 2);
    // Uniform random 16-bit noise averages ~21845; genuine 48 kHz PCM waveforms
    // average well below 12000.
    mean_delta < 12_000
}

fn classify_dedicated_audio_cluster(
    dev_off: u64,
    buf: &[u8],
    donor_audio: Option<&AudioReferenceConfig>,
    sony_hint: bool,
) -> Option<DetectedAudioCluster> {
    if buf.len() < 16 || is_mostly_zero(buf) {
        return None;
    }
    // Trim trailing zero padding at cluster tail for frame coverage calculation.
    let trimmed_len = buf.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1);
    if trimmed_len < 16 {
        return None;
    }
    let active = &buf[..trimmed_len];

    // 1. ADTS AAC (`0xFFFx`).
    if let Some((_, _, sr, ch)) = repair::adts_frame_info(active) {
        let mut pos = 0usize;
        let mut chunks = Vec::new();
        while pos + 7 <= active.len() && chunks.len() < 2048 {
            let Some((hdr_len, frame_len, _, _)) = repair::adts_frame_info(&active[pos..]) else {
                break;
            };
            if pos + frame_len > active.len() {
                break;
            }
            let raw_len = (frame_len - hdr_len) as u32;
            chunks.push(MuxAudioChunk {
                pieces: vec![Piece::Source {
                    offset: dev_off + (pos + hdr_len) as u64,
                    len: u64::from(raw_len),
                }],
                byte_len: raw_len,
                sample_count: 1,
            });
            pos += frame_len;
        }
        if !chunks.is_empty() && pos * 10 >= active.len() * 6 {
            return Some(DetectedAudioCluster {
                dev_off,
                codec: AudioCodec::Aac,
                sample_rate: sr,
                channels: u16::from(ch),
                chunks,
            });
        }
    }

    // 2. Dolby AC-3 / E-AC-3 (`0x0B 0x77`).
    if repair::ac3_frame_size(active).is_some() {
        let mut pos = 0usize;
        let mut chunks = Vec::new();
        let is_eac3 = (active[5] >> 3) > 10;
        let sr = match active[4] >> 6 {
            1 => 44_100,
            2 => 32_000,
            _ => 48_000,
        };
        while pos + 6 <= active.len() && chunks.len() < 1024 {
            let Some(flen) = repair::ac3_frame_size(&active[pos..]) else {
                break;
            };
            if pos + flen > active.len() {
                break;
            }
            chunks.push(MuxAudioChunk {
                pieces: vec![Piece::Source {
                    offset: dev_off + pos as u64,
                    len: flen as u64,
                }],
                byte_len: flen as u32,
                sample_count: 1,
            });
            pos += flen;
        }
        if !chunks.is_empty() && pos * 10 >= active.len() * 6 {
            return Some(DetectedAudioCluster {
                dev_off,
                codec: if is_eac3 {
                    AudioCodec::Eac3
                } else {
                    AudioCodec::Ac3
                },
                sample_rate: sr,
                channels: 2,
                chunks,
            });
        }
    }

    // 3. Donor-guided raw AAC-LC or LPCM.
    if let Some(acfg) = donor_audio {
        match acfg.codec {
            AudioCodec::Aac => {
                let (samples, consumed) = repair::classify_audio_gap(dev_off, active, acfg);
                if !samples.is_empty() && consumed as usize * 10 >= active.len() * 7 {
                    let chunks = samples
                        .into_iter()
                        .map(|a| MuxAudioChunk {
                            pieces: vec![Piece::Source {
                                offset: a.offset,
                                len: u64::from(a.len),
                            }],
                            byte_len: a.len,
                            sample_count: a.sample_count,
                        })
                        .collect();
                    return Some(DetectedAudioCluster {
                        dev_off,
                        codec: AudioCodec::Aac,
                        sample_rate: acfg.timescale,
                        channels: acfg.channels,
                        chunks,
                    });
                }
            }
            AudioCodec::Lpcm | AudioCodec::Ulaw | AudioCodec::Alaw => {
                let fb = acfg.pcm_frame_bytes.max(1) as usize;
                let usable = (buf.len() / fb) * fb;
                if usable >= fb && (sony_hint || looks_like_lpcm_16le(buf)) {
                    return Some(DetectedAudioCluster {
                        dev_off,
                        codec: acfg.codec,
                        sample_rate: acfg.timescale,
                        channels: acfg.channels,
                        chunks: vec![MuxAudioChunk {
                            pieces: vec![Piece::Source {
                                offset: dev_off,
                                len: usable as u64,
                            }],
                            byte_len: usable as u32,
                            sample_count: (usable / fb) as u32,
                        }],
                    });
                }
            }
            _ => {}
        }
    }

    // 4. Standalone LPCM cluster detection (e.g. Sony XAVC without donor reference).
    if looks_like_lpcm_16le(buf) {
        let fb = 4usize; // 48 kHz 16-bit stereo LPCM default
        let usable = (buf.len() / fb) * fb;
        return Some(DetectedAudioCluster {
            dev_off,
            codec: AudioCodec::Lpcm,
            sample_rate: 48_000,
            channels: 2,
            chunks: vec![MuxAudioChunk {
                pieces: vec![Piece::Source {
                    offset: dev_off,
                    len: usable as u64,
                }],
                byte_len: usable as u32,
                sample_count: (usable / fb) as u32,
            }],
        });
    }

    None
}

/// An active video stream being reassembled across non-contiguous clusters.
struct StreamBucket {
    codec: VideoCodec,
    nal_len: u8,
    vps_list: Vec<Vec<u8>>,
    sps_list: Vec<Vec<u8>>,
    pps_list: Vec<Vec<u8>>,
    dims: Option<(u32, u32)>,
    sps_hash: Option<u64>,
    sps_id: Option<u32>,
    log2_max_frame_num: Option<u32>,
    pps_ids: Vec<u32>,
    last_frame_num: Option<u32>,
    nals: Vec<AssembledNal>,
    /// In-flight NAL unit whose payload spilled past the end of the previous
    /// cluster belonging to this bucket: `(partial_nal, remaining_bytes_needed)`.
    pending_nal: Option<(AssembledNal, u64)>,
    video_clusters: Vec<(u64, u64)>,
    inline_audio: Vec<MuxAudioChunk>,
    inline_audio_codec: Option<(AudioCodec, u32, u16)>,
    total_vcl_bytes: u64,
    total_vcl_count: u64,
    first_off: u64,
    last_off: u64,
    brand: Option<[u8; 4]>,
}

impl StreamBucket {
    fn avg_vcl_size(&self) -> u64 {
        self.total_vcl_bytes
            .checked_div(self.total_vcl_count)
            .unwrap_or(0)
    }

    fn push_cluster_run(&mut self, dev_off: u64, clen: u64) {
        if let Some(last) = self.video_clusters.last_mut()
            && last.0.saturating_add(last.1) == dev_off
        {
            last.1 = last.1.saturating_add(clen);
        } else {
            self.video_clusters.push((dev_off, clen));
        }
        self.last_off = dev_off.saturating_add(clen);
    }

    fn absorb(
        &mut self,
        dev_off: u64,
        clen: u64,
        parsed: ParsedClusterNals,
        buf: &[u8],
        donor_audio: Option<&AudioReferenceConfig>,
    ) {
        self.push_cluster_run(dev_off, clen);
        for v in parsed.vps_list {
            if self.vps_list.len() < 4 && !self.vps_list.contains(&v) {
                self.vps_list.push(v);
            }
        }
        for s in parsed.sps_list {
            if self.sps_list.len() < 4 && !self.sps_list.contains(&s) {
                self.sps_list.push(s);
            }
        }
        for p in parsed.pps_list {
            if self.pps_list.len() < 4 && !self.pps_list.contains(&p) {
                self.pps_list.push(p);
            }
        }
        if parsed.dims.is_some() {
            self.dims = parsed.dims;
        }
        if parsed.sps_hash.is_some() {
            self.sps_hash = parsed.sps_hash;
        }
        if parsed.sps_id.is_some() {
            self.sps_id = parsed.sps_id;
        }
        if parsed.log2_max_frame_num.is_some() {
            self.log2_max_frame_num = parsed.log2_max_frame_num;
        }
        for pid in parsed.pps_ids {
            if !self.pps_ids.contains(&pid) {
                self.pps_ids.push(pid);
            }
        }
        if parsed.last_frame_num.is_some() {
            self.last_frame_num = parsed.last_frame_num;
        }
        self.total_vcl_bytes += parsed.vcl_bytes;
        self.total_vcl_count += parsed.vcl_count;
        self.nals.extend(parsed.nals);
        self.pending_nal = parsed.trailing;

        // Classify any inline non-video gaps inside this cluster for interleaved audio!
        for (gap_dev, s, e) in parsed.inline_gaps {
            let slice = &buf[s..e];
            if let Some(acfg) = donor_audio {
                let (found, _) = repair::classify_audio_gap(gap_dev, slice, acfg);
                if !found.is_empty() {
                    self.inline_audio_codec.get_or_insert((
                        acfg.codec,
                        acfg.timescale,
                        acfg.channels,
                    ));
                    for a in found {
                        self.inline_audio.push(MuxAudioChunk {
                            pieces: vec![Piece::Source {
                                offset: a.offset,
                                len: u64::from(a.len),
                            }],
                            byte_len: a.len,
                            sample_count: a.sample_count,
                        });
                    }
                    continue;
                }
            }
            if let Some(det) = classify_dedicated_audio_cluster(gap_dev, slice, donor_audio, false)
            {
                self.inline_audio_codec
                    .get_or_insert((det.codec, det.sample_rate, det.channels));
                self.inline_audio.extend(det.chunks);
            }
        }
    }
}

struct MoovlessScanState<'a> {
    cs: u64,
    donor: Option<&'a ReferenceConfig>,
    profile_override: Option<CameraProfile>,
    saw_gopro_telemetry: bool,
    saw_dji_telemetry: bool,
    saw_sony_brand: bool,
    saw_insta360_brand: bool,
    buckets: Vec<StreamBucket>,
    audio_clusters: Vec<DetectedAudioCluster>,
}

impl<'a> MoovlessScanState<'a> {
    fn new(cs: u64, donor: Option<&'a ReferenceConfig>, opts: &CameraVideoOptions) -> Self {
        MoovlessScanState {
            cs,
            donor,
            profile_override: opts.profile,
            saw_gopro_telemetry: false,
            saw_dji_telemetry: false,
            saw_sony_brand: false,
            saw_insta360_brand: false,
            buckets: Vec::new(),
            audio_clusters: Vec::new(),
        }
    }

    fn process_cluster(&mut self, dev_off: u64, buf: &[u8]) {
        if is_mostly_zero(buf) {
            return;
        }
        // 1. Telemetry clusters are cleanly recognized and skipped.
        if is_gopro_telemetry(buf) {
            self.saw_gopro_telemetry = true;
            return;
        }
        if is_dji_telemetry(buf) {
            self.saw_dji_telemetry = true;
            return;
        }

        // 2. Check for container start (`ftyp` + `mdat`).
        let ftyp_info = parse_cluster_ftyp(buf);
        if let Some((_, hint, _)) = ftyp_info {
            match hint {
                Some(CameraProfile::SonyXavc) => self.saw_sony_brand = true,
                Some(CameraProfile::Insta360) => self.saw_insta360_brand = true,
                _ => {}
            }
        }

        let donor_audio = self.donor.and_then(|d| d.audio.as_ref());

        // 3. Highest-priority chaining: check if this cluster continues an
        //    in-flight NAL unit that spanned across a cluster boundary!
        if ftyp_info.is_none()
            && let Some((bi, need)) = self.match_pending_nal_continuation(buf)
        {
            let (mut partial, _) = self.buckets[bi].pending_nal.take().unwrap();
            let take = (need as usize).min(buf.len());
            partial.pieces.push(Piece::Source {
                offset: dev_off,
                len: take as u64,
            });
            let remaining = need.saturating_sub(take as u64);
            if remaining == 0 {
                self.buckets[bi].nals.push(partial);
                let codec = self.buckets[bi].codec;
                let nal_len = self.buckets[bi].nal_len;
                let log2_fn = self.buckets[bi].log2_max_frame_num;
                if take < buf.len()
                    && let Some(rest) =
                        parse_cluster_nals(dev_off, buf, take, codec, nal_len, log2_fn)
                {
                    self.buckets[bi].absorb(dev_off, buf.len() as u64, rest, buf, donor_audio);
                } else {
                    self.buckets[bi].push_cluster_run(dev_off, buf.len() as u64);
                }
            } else {
                self.buckets[bi].pending_nal = Some((partial, remaining));
                self.buckets[bi].push_cluster_run(dev_off, buf.len() as u64);
            }
            return;
        }

        // 4. Probe as a fresh Video NAL cluster (H.264 / HEVC). If the cluster
        //    has no `ftyp` and does not begin with a valid video NAL, test
        //    dedicated audio clusters first so smooth LPCM zero-crossings or
        //    ADTS/AC-3 bytes are never misclassified as mid-cluster NAL resyncs.
        let media_start = ftyp_info.map_or(0, |(_, _, s)| s);
        let nal_len = self.donor.map_or(4, |d| d.nal_len);
        let codecs_to_try: [VideoCodec; 2] = match self.donor.map(|d| d.codec) {
            Some(VideoCodec::Hevc) => [VideoCodec::Hevc, VideoCodec::H264],
            _ => [VideoCodec::H264, VideoCodec::Hevc],
        };
        let starts_like_video = codecs_to_try
            .iter()
            .any(|&c| probe_nal_at(buf, media_start, c, nal_len).is_some());
        if ftyp_info.is_none()
            && !starts_like_video
            && let Some(audio) = classify_dedicated_audio_cluster(
                dev_off,
                buf,
                donor_audio,
                self.saw_sony_brand || self.profile_override == Some(CameraProfile::SonyXavc),
            )
        {
            self.audio_clusters.push(audio);
            return;
        }

        let known_fn = self.buckets.first().and_then(|b| b.log2_max_frame_num);

        let mut parsed_video = None;
        for codec in codecs_to_try {
            if let Some(p) = parse_cluster_nals(dev_off, buf, media_start, codec, nal_len, known_fn)
            {
                parsed_video = Some(p);
                break;
            }
        }

        if let Some(parsed) = parsed_video {
            let brand = ftyp_info.map(|(b, _, _)| b);
            self.route_video_cluster(dev_off, buf, parsed, brand, nal_len);
            return;
        }

        // 5. Not telemetry and not a video NAL cluster -> test for dedicated audio cluster.
        if ftyp_info.is_none()
            && let Some(audio) = classify_dedicated_audio_cluster(
                dev_off,
                buf,
                donor_audio,
                self.saw_sony_brand || self.profile_override == Some(CameraProfile::SonyXavc),
            )
        {
            self.audio_clusters.push(audio);
        }
    }

    /// Checks whether `buf` completes an open cross-cluster NAL unit for any
    /// active bucket by verifying a valid NAL unit starts at exact offset `need`.
    fn match_pending_nal_continuation(&self, buf: &[u8]) -> Option<(usize, u64)> {
        let mut best: Option<(usize, u64, i32)> = None;
        for (bi, b) in self.buckets.iter().enumerate() {
            let Some((_, need)) = b.pending_nal.as_ref() else {
                continue;
            };
            let need = *need;
            if need == 0 || need as usize > buf.len() {
                continue;
            }
            let off = need as usize;
            if off == buf.len() {
                // Exact cluster end match (only if buffer isn't another stream's NAL start).
                if probe_nal_at(buf, 0, b.codec, b.nal_len).is_none() {
                    best = best.or(Some((bi, need, 10)));
                }
                continue;
            }
            if let Some((plen, info)) = probe_nal_at(buf, off, b.codec, b.nal_len) {
                let lw = usize::from(b.nal_len);
                let next = off + lw + plen;
                let chains = next == buf.len()
                    || (next < buf.len() && probe_nal_at(buf, next, b.codec, b.nal_len).is_some());
                let slice_ok = info.vcl
                    && parse_slice_clue(
                        b.codec,
                        &buf[off + lw..buf.len().min(off + lw + 32)],
                        b.log2_max_frame_num,
                    )
                    .is_some_and(|c| {
                        b.pps_ids.is_empty() || c.pps_id.is_none_or(|pid| b.pps_ids.contains(&pid))
                    });
                if chains || slice_ok || info.prefix {
                    let score = if chains {
                        100
                    } else if slice_ok {
                        80
                    } else {
                        50
                    };
                    if best.is_none_or(|cur| score > cur.2) {
                        best = Some((bi, need, score));
                    }
                }
            }
        }
        best.map(|(bi, need, _)| (bi, need))
    }

    /// Routes a classified video NAL cluster to the matching `StreamBucket`
    /// (or opens a new bucket if it represents a distinct resolution/SPS/lens).
    fn route_video_cluster(
        &mut self,
        dev_off: u64,
        buf: &[u8],
        parsed: ParsedClusterNals,
        brand: Option<[u8; 4]>,
        nal_len: u8,
    ) {
        let donor_audio = self.donor.and_then(|d| d.audio.as_ref());
        let mut best_match: Option<(usize, i64)> = None;

        for (bi, b) in self.buckets.iter().enumerate() {
            if b.codec != parsed.codec {
                continue;
            }
            // Never mix streams with known conflicting resolutions!
            if let (Some(d1), Some(d2)) = (b.dims, parsed.dims)
                && d1 != d2
            {
                continue;
            }
            // Never mix streams with distinct SPS hashes (e.g. Insta360 Lens 0 vs Lens 1)!
            if let (Some(h1), Some(h2)) = (b.sps_hash, parsed.sps_hash)
                && h1 != h2
            {
                continue;
            }
            // Never mix streams with distinct SPS IDs!
            if let (Some(s1), Some(s2)) = (b.sps_id, parsed.sps_id)
                && s1 != s2
            {
                continue;
            }
            // Never mix streams whose slice PPS IDs don't overlap when both have known PPS IDs!
            if !b.pps_ids.is_empty()
                && !parsed.pps_ids.is_empty()
                && !parsed.pps_ids.iter().any(|p| b.pps_ids.contains(p))
            {
                continue;
            }
            // A fresh `ftyp` with a new SPS starts a separate file/stream unless it
            // matches an existing bucket's exact SPS hash AND resolution.
            if brand.is_some() && parsed.sps_hash.is_some() && b.sps_hash != parsed.sps_hash {
                continue;
            }

            let mut score = 0i64;
            if let (Some(h1), Some(h2)) = (b.sps_hash, parsed.sps_hash)
                && h1 == h2
            {
                score += 500;
            }
            if let (Some(d1), Some(d2)) = (b.dims, parsed.dims)
                && d1 == d2
            {
                score += 300;
            }
            if !b.pps_ids.is_empty()
                && !parsed.pps_ids.is_empty()
                && parsed.pps_ids.iter().any(|p| b.pps_ids.contains(p))
            {
                score += 200;
            }
            // Frame-number monotonicity reward.
            if let (Some(prev_fn), Some(clue)) = (b.last_frame_num, parsed.first_slice)
                && let Some(next_fn) = clue.frame_num
            {
                let mod_fn = 1u32 << b.log2_max_frame_num.unwrap_or(4).min(16);
                let expected = (prev_fn + 1) % mod_fn;
                if next_fn == expected || (clue.is_idr && next_fn == 0) {
                    score += 180;
                } else if next_fn > prev_fn && next_fn - prev_fn <= 8 {
                    score += 60;
                } else {
                    score -= 40;
                }
            }
            // VCL NAL average size affinity (separates high-res vs .LRV when SPS isn't repeated!).
            let b_avg = b.avg_vcl_size();
            let p_avg = parsed.vcl_bytes.checked_div(parsed.vcl_count).unwrap_or(0);
            if b_avg > 0 && p_avg > 0 {
                let ratio = b_avg.max(p_avg) / b_avg.min(p_avg).max(1);
                if ratio <= 2 {
                    score += 120;
                } else if ratio >= 4 {
                    score -= 150;
                }
            }

            if score >= 0 && best_match.is_none_or(|cur| score > cur.1) {
                best_match = Some((bi, score));
            }
        }

        if let Some((bi, _)) = best_match {
            self.buckets[bi].absorb(dev_off, buf.len() as u64, parsed, buf, donor_audio);
        } else if self.buckets.len() < MAX_STREAM_BUCKETS {
            let mut b = StreamBucket {
                codec: parsed.codec,
                nal_len,
                vps_list: Vec::new(),
                sps_list: Vec::new(),
                pps_list: Vec::new(),
                dims: None,
                sps_hash: None,
                sps_id: None,
                log2_max_frame_num: None,
                pps_ids: Vec::new(),
                last_frame_num: None,
                nals: Vec::new(),
                pending_nal: None,
                video_clusters: Vec::new(),
                inline_audio: Vec::new(),
                inline_audio_codec: None,
                total_vcl_bytes: 0,
                total_vcl_count: 0,
                first_off: dev_off,
                last_off: dev_off + buf.len() as u64,
                brand,
            };
            b.absorb(dev_off, buf.len() as u64, parsed, buf, donor_audio);
            self.buckets.push(b);
        }
    }

    fn finalize(self, opts: &CameraVideoOptions) -> Vec<ReassembledClip> {
        // Keep only buckets with enough video access units.
        let mut candidates: Vec<(StreamBucket, Vec<MuxVideoSample>)> = self
            .buckets
            .into_iter()
            .filter_map(|b| {
                let samples = group_assembled_nals(&b.nals);
                (samples.len() >= opts.min_frames).then_some((b, samples))
            })
            .collect();

        if candidates.is_empty() {
            return Vec::new();
        }

        // Infer CameraProfile.
        let has_lpcm_audio = self
            .audio_clusters
            .iter()
            .any(|a| a.codec == AudioCodec::Lpcm)
            || self
                .donor
                .and_then(|d| d.audio.as_ref())
                .is_some_and(|a| a.codec == AudioCodec::Lpcm);
        let two_equal_res_interleaved = candidates.len() >= 2 && {
            let d0 = candidates[0].0.dims;
            let d1 = candidates[1].0.dims;
            let overlap = candidates[0].0.first_off < candidates[1].0.last_off
                && candidates[1].0.first_off < candidates[0].0.last_off;
            overlap
                && match (d0, d1) {
                    (Some((w0, h0)), Some((w1, h1))) => {
                        let a0 = u64::from(w0) * u64::from(h0);
                        let a1 = u64::from(w1) * u64::from(h1);
                        a0 > 0 && a1 > 0 && a0.max(a1) <= a0.min(a1) * 2
                    }
                    _ => false,
                }
        };

        let inferred_profile = if self.saw_gopro_telemetry {
            CameraProfile::GoPro
        } else if self.saw_dji_telemetry {
            CameraProfile::Dji
        } else if self.saw_insta360_brand || two_equal_res_interleaved {
            CameraProfile::Insta360
        } else if self.saw_sony_brand || has_lpcm_audio {
            CameraProfile::SonyXavc
        } else {
            CameraProfile::Generic
        };
        let profile = self.profile_override.unwrap_or(inferred_profile);

        // For GoPro / DJI / Generic: filter out interleaved low-res `.LRV`
        // proxy streams when a higher-resolution primary stream overlaps them!
        if profile != CameraProfile::Insta360 && candidates.len() > 1 {
            let mut is_proxy = vec![false; candidates.len()];
            for i in 0..candidates.len() {
                let area_i = candidates[i]
                    .0
                    .dims
                    .map_or(candidates[i].0.avg_vcl_size(), |(w, h)| {
                        u64::from(w) * u64::from(h)
                    });
                for j in 0..candidates.len() {
                    if i == j {
                        continue;
                    }
                    let overlap = candidates[i].0.first_off < candidates[j].0.last_off
                        && candidates[j].0.first_off < candidates[i].0.last_off;
                    if !overlap {
                        continue;
                    }
                    let area_j = candidates[j]
                        .0
                        .dims
                        .map_or(candidates[j].0.avg_vcl_size(), |(w, h)| {
                            u64::from(w) * u64::from(h)
                        });
                    if area_i > 0 && area_j >= area_i.saturating_mul(3) {
                        is_proxy[i] = true;
                        break;
                    }
                }
            }
            let mut idx = 0usize;
            candidates.retain(|_| {
                let keep = !is_proxy[idx];
                idx += 1;
                keep
            });
        }

        // Order primary streams deterministically by first cluster offset.
        candidates.sort_by_key(|(b, _)| b.first_off);
        candidates.truncate(opts.max_clips);

        let mut clips = Vec::with_capacity(candidates.len());
        let mut used_audio_clusters = vec![false; self.audio_clusters.len()];

        for (stream_idx, (bucket, video_samples)) in candidates.into_iter().enumerate() {
            // Collect dedicated audio clusters interleaved within this clip's span
            // (for Insta360 dual-lens, attach shared audio to primary lens stream 0).
            let mut audio_chunks: Vec<MuxAudioChunk> = Vec::new();
            let mut audio_cluster_runs: Vec<(u64, u64)> = Vec::new();
            let mut detected_audio_meta: Option<(AudioCodec, u32, u16)> = bucket.inline_audio_codec;
            audio_chunks.extend(bucket.inline_audio);

            if profile != CameraProfile::Insta360 || stream_idx == 0 {
                let span_lo = bucket.first_off.saturating_sub(self.cs * 2);
                let span_hi = bucket.last_off.saturating_add(self.cs * 2);
                for (ai, ac) in self.audio_clusters.iter().enumerate() {
                    if used_audio_clusters[ai] {
                        continue;
                    }
                    if ac.dev_off >= span_lo && ac.dev_off <= span_hi {
                        if let Some((cur_codec, _, _)) = detected_audio_meta
                            && cur_codec != ac.codec
                        {
                            continue;
                        }
                        detected_audio_meta.get_or_insert((ac.codec, ac.sample_rate, ac.channels));
                        used_audio_clusters[ai] = true;
                        if let Some(last) = audio_cluster_runs.last_mut()
                            && last.0 + last.1 == ac.dev_off
                        {
                            last.1 += self.cs;
                        } else {
                            audio_cluster_runs.push((ac.dev_off, self.cs));
                        }
                        audio_chunks.extend(ac.chunks.iter().cloned());
                    }
                }
            }

            // Build `ReferenceConfig` from donor (if matching codec) or in-stream SPS/PPS/VPS!
            let audio_cfg = if audio_chunks.is_empty() {
                None
            } else if let Some(d_audio) = self.donor.and_then(|d| d.audio.as_ref())
                && detected_audio_meta.is_none_or(|(c, _, _)| c == d_audio.codec)
            {
                Some(d_audio.clone())
            } else {
                detected_audio_meta.map(|(codec, sr, ch)| match codec {
                    AudioCodec::Aac => AudioReferenceConfig::default_aac(sr, ch),
                    AudioCodec::Lpcm => AudioReferenceConfig::default_lpcm(sr, ch, 16),
                    AudioCodec::Ac3 => AudioReferenceConfig::default_ac3(sr, ch),
                    AudioCodec::Eac3 => AudioReferenceConfig::default_eac3(sr, ch),
                    AudioCodec::Ulaw | AudioCodec::Alaw => {
                        AudioReferenceConfig::default_lpcm(sr, ch, 8)
                    }
                })
            };

            let (w, h) = bucket
                .dims
                .or_else(|| {
                    self.donor
                        .filter(|d| d.codec == bucket.codec && d.width > 0 && d.height > 0)
                        .map(|d| (d.width, d.height))
                })
                .unwrap_or((1920, 1080));

            let cfg = if let Some(d) = self.donor
                && d.codec == bucket.codec
                && bucket.sps_list.is_empty()
            {
                let mut cloned = d.clone();
                cloned.audio = audio_cfg;
                cloned
            } else {
                match bucket.codec {
                    VideoCodec::H264 => ReferenceConfig::from_avc_params(
                        &bucket.sps_list,
                        &bucket.pps_list,
                        w,
                        h,
                        opts.default_fps,
                        audio_cfg,
                    ),
                    VideoCodec::Hevc => ReferenceConfig::from_hevc_params(
                        &bucket.vps_list,
                        &bucket.sps_list,
                        &bucket.pps_list,
                        w,
                        h,
                        opts.default_fps,
                        audio_cfg,
                    ),
                }
            };

            let ftyp = if let Some(brand) = bucket.brand {
                let mut p = brand.to_vec();
                p.extend_from_slice(&0u32.to_be_bytes());
                p.extend_from_slice(&brand);
                p.extend_from_slice(b"isom");
                bmff::bx(b"ftyp", &p)
            } else {
                cfg.ftyp.clone()
            };

            let keyframes = video_samples.iter().filter(|s| s.key).count() as u64;
            let video_frames = video_samples.len() as u64;
            let media = repair::build_repaired_mp4_from_streams(
                &cfg,
                ftyp,
                &video_samples,
                None,
                &audio_chunks,
                Vec::<RepairAction>::new(),
            );
            let audio_frames = media.audio_frames_recovered;
            let audio_codec = media.audio_codec;
            let confidence =
                if keyframes > 0 && (!bucket.sps_list.is_empty() || self.donor.is_some()) {
                    Confidence::High
                } else if keyframes > 0 {
                    Confidence::Medium
                } else {
                    Confidence::Low
                };

            clips.push(ReassembledClip {
                profile,
                stream_index: stream_idx as u8,
                video_codec: bucket.codec,
                audio_codec,
                width: Some(w),
                height: Some(h),
                video_clusters: bucket.video_clusters,
                audio_clusters: audio_cluster_runs,
                video_frames,
                keyframes,
                audio_frames,
                cluster_size: self.cs,
                confidence,
                media,
            });
        }

        clips
    }
}

/// Groups a stream bucket's assembled NAL units into H.264/HEVC access units.
fn group_assembled_nals(nals: &[AssembledNal]) -> Vec<MuxVideoSample> {
    let mut out: Vec<MuxVideoSample> = Vec::new();
    let mut open = false;
    let mut has_vcl = false;
    for n in nals {
        let starts_new =
            !open || (has_vcl && (n.info.prefix || (n.info.vcl && n.info.first_slice)));
        if starts_new {
            if out.len() >= 1_000_000 {
                break;
            }
            out.push(MuxVideoSample {
                pieces: Vec::new(),
                size: 0,
                key: false,
            });
            open = true;
            has_vcl = false;
        }
        if let Some(s) = out.last_mut() {
            s.pieces.extend(n.pieces.iter().cloned());
            s.size += n.total_len;
            s.key |= n.info.key;
        }
        has_vcl |= n.info.vcl;
    }
    // Keep only access units that contain VCL slice data.
    if !has_vcl {
        out.pop();
    }
    out.retain(|s| s.size > 0);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bmff::build::{bx, cat, full};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// A synthetic camera MP4: interleaved H.264 (AVCC NAL units) and audio
    /// chunks in `mdat`, followed by the `moov` describing them.
    pub(crate) fn camera_mp4(seed: u64, frames: usize, width: u16, height: u16) -> Vec<u8> {
        let mut rng = Rng(seed | 1);
        let ftyp = bx(b"ftyp", b"mp41\x00\x00\x00\x00mp41isom");
        let mut media = Vec::new();
        let mut v_sizes = Vec::new();
        let mut a_sizes = Vec::new();
        let mut v_chunks = Vec::new();
        let mut a_chunks = Vec::new();
        let mdat_hdr = 8u64;
        let base = ftyp.len() as u64 + mdat_hdr;
        let per_chunk = 3;
        for f in (0..frames).step_by(per_chunk) {
            v_chunks.push(base + media.len() as u64);
            for i in f..(f + per_chunk).min(frames) {
                let mut sample = Vec::new();
                let nals: &[(u8, usize)] = if i % 15 == 0 {
                    &[(0x06, 20), (0x65, 1100 + (rng.next() % 900) as usize)]
                } else {
                    &[(0x41, 300 + (rng.next() % 1200) as usize)]
                };
                for &(h, len) in nals {
                    sample.extend_from_slice(&(len as u32 + 1).to_be_bytes());
                    sample.push(h);
                    sample.extend(rng.bytes(len));
                }
                v_sizes.push(sample.len() as u32);
                media.extend_from_slice(&sample);
            }
            a_chunks.push(base + media.len() as u64);
            for _ in 0..2 {
                let mut a = vec![0x21, 0x10];
                let len = 180 + (rng.next() % 200) as usize;
                a.extend(rng.bytes(len));
                a_sizes.push(a.len() as u32);
                media.extend_from_slice(&a);
            }
        }
        let mdat = bx(b"mdat", &media);
        let stbl = |entry: Vec<u8>, sizes: &[u32], chunks: &[u64], per: u32| {
            let mut stsz = 0u32.to_be_bytes().to_vec();
            stsz.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            for s in sizes {
                stsz.extend_from_slice(&s.to_be_bytes());
            }
            let mut stco = (chunks.len() as u32).to_be_bytes().to_vec();
            for c in chunks {
                stco.extend_from_slice(&(*c as u32).to_be_bytes());
            }
            let mut stsc = 1u32.to_be_bytes().to_vec();
            stsc.extend_from_slice(&1u32.to_be_bytes());
            stsc.extend_from_slice(&per.to_be_bytes());
            stsc.extend_from_slice(&1u32.to_be_bytes());
            let mut stsd = 1u32.to_be_bytes().to_vec();
            stsd.extend_from_slice(&entry);
            bx(
                b"stbl",
                &cat(&[
                    full(b"stsd", 0, &stsd),
                    full(b"stts", 0, &[0; 4]),
                    full(b"stsc", 0, &stsc),
                    full(b"stsz", 0, &stsz),
                    full(b"stco", 0, &stco),
                ]),
            )
        };
        let mut avc1 = vec![0u8; 78];
        avc1[6..8].copy_from_slice(&1u16.to_be_bytes());
        avc1[24..26].copy_from_slice(&width.to_be_bytes());
        avc1[26..28].copy_from_slice(&height.to_be_bytes());
        avc1.extend_from_slice(&bx(b"avcC", &[1, 0x64, 0, 0x28, 0xFF, 0xE0, 0x00]));
        let mut mp4a = vec![0u8; 28];
        mp4a.extend_from_slice(&bx(b"esds", &[0; 8]));
        let trak = |handler: &[u8; 4], stbl: Vec<u8>| {
            let mut tkhd = vec![0u8; 80];
            tkhd[72..74].copy_from_slice(&width.to_be_bytes());
            tkhd[76..78].copy_from_slice(&height.to_be_bytes());
            let mut mdhd = vec![0u8; 20];
            mdhd[8..12].copy_from_slice(&30_000u32.to_be_bytes());
            let mut hdlr = vec![0u8; 4];
            hdlr.extend_from_slice(handler);
            hdlr.extend_from_slice(&[0; 13]);
            bx(
                b"trak",
                &cat(&[
                    full(b"tkhd", 3, &tkhd),
                    bx(
                        b"mdia",
                        &cat(&[
                            full(b"mdhd", 0, &mdhd),
                            full(b"hdlr", 0, &hdlr),
                            bx(b"minf", &stbl),
                        ]),
                    ),
                ]),
            )
        };
        let mut mvhd = vec![0u8; 96];
        mvhd[8..12].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[12..16].copy_from_slice(&((frames as u32 * 1000) / 30).to_be_bytes());
        let moov = bx(
            b"moov",
            &cat(&[
                full(b"mvhd", 0, &mvhd),
                trak(
                    b"vide",
                    stbl(bx(b"avc1", &avc1), &v_sizes, &v_chunks, per_chunk as u32),
                ),
                trak(b"soun", stbl(bx(b"mp4a", &mp4a), &a_sizes, &a_chunks, 2)),
            ]),
        );
        cat(&[ftyp, mdat, moov])
    }

    #[test]
    fn contiguous_video_is_found_whole() {
        let mp4 = camera_mp4(7, 60, 1920, 1080);
        let mut disk = vec![0u8; 8192];
        disk.extend_from_slice(&mp4);
        disk.resize(disk.len() + 10_000, 0);
        let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
        assert_eq!(scan.videos.len(), 1);
        let v = &scan.videos[0];
        assert_eq!(v.segments, vec![(8192, mp4.len() as u64)]);
        assert_eq!(v.confidence, Confidence::High);
        assert_eq!(v.codec.as_deref(), Some("avc1"));
        assert_eq!((v.width, v.height), (Some(1920), Some(1080)));
        assert_eq!(v.duration_ms, Some(2000));
        assert_eq!(v.brand, "mp41");
        assert_eq!(v.verified_samples, 60);
        let mut out = Vec::new();
        export_reassembled(&disk, v, &mut out).unwrap();
        assert_eq!(out, mp4);
    }

    /// C-M5: pairing only tries file starts before a `moov` and within the search
    /// window, and stops when asked to.
    #[test]
    fn pairing_honours_the_search_window_and_the_stop_flag() {
        let mp4 = camera_mp4(5, 20, 640, 480);
        let mut disk = vec![0u8; 4096];
        disk.extend_from_slice(&mp4);
        let moov_at = 4096 + memmem::find(&mp4, b"moov").unwrap() as u64 - 4;
        let ftyps: Vec<FileStart> = [4096u64]
            .into_iter()
            .filter_map(|o| FileStart::parse(&disk, o))
            .collect();
        let moovs: Vec<MoovCand> = MoovCand::parse(&disk, moov_at, 1 << 20)
            .into_iter()
            .collect();
        assert_eq!((ftyps.len(), moovs.len()), (1, 1));
        let opts = VideoScanOptions::default();
        assert_eq!(pair_up(&disk, &ftyps, &moovs, &opts), vec![(0, 0)]);
        // The file start is farther from the moov than the window allows.
        let narrow = VideoScanOptions {
            search_window: moov_at - 4096 - 1,
            ..VideoScanOptions::default()
        };
        assert!(pair_up(&disk, &ftyps, &moovs, &narrow).is_empty());
        // A moov never pairs with a file start after it.
        let later: Vec<FileStart> = [4096u64]
            .into_iter()
            .filter_map(|o| FileStart::parse(&disk, o))
            .map(|mut f| {
                f.offset = moov_at + 512;
                f
            })
            .collect();
        assert!(pair_up(&disk, &later, &moovs, &opts).is_empty());
        let stopped = VideoScanOptions {
            stop_flag: Some(Arc::new(AtomicBool::new(true))),
            ..VideoScanOptions::default()
        };
        assert!(pair_up(&disk, &ftyps, &moovs, &stopped).is_empty());
    }

    #[test]
    fn parse_movie_layout() {
        let mp4 = camera_mp4(3, 10, 640, 480);
        let moov_at = memmem::find(&mp4, b"moov").unwrap() - 4;
        let m = MoovCand::parse(&mp4, moov_at as u64, 1 << 20).unwrap();
        let plan = Plan::new(&m.movie);
        assert_eq!(plan.validator, Some(Validator::Avc(4)));
        assert_eq!(plan.samples.len(), 10);
        assert_eq!(m.movie.media_end(), moov_at as u64);
        let f = FileStart::parse(&mp4, 0).unwrap();
        assert_eq!(f.mdat.map(|(o, h, _)| (o, h)), Some((24, 8)));
        assert_eq!(layout(&f, &m), Some((moov_at as u64, mp4.len() as u64)));
    }

    /// Lays out `mp4` (cut into 4 KiB clusters) on a disk in the classic
    /// action-camera pattern: ftyp + first media clusters, the LRV proxy,
    /// the rest of the media, junk, then the clusters holding the moov.
    fn interleaved_disk(main: &[u8], lrv: &[u8], cs: usize) -> (Vec<u8>, u64, u64) {
        let mut rng = Rng(0xD1CE);
        let clusters: Vec<&[u8]> = main.chunks(cs).collect();
        let moov_at = memmem::find(main, b"moov").unwrap() - 4;
        let moov_cluster = moov_at / cs;
        let split = moov_cluster / 3;
        let mut disk = vec![0u8; 3 * cs];
        let main_start = disk.len() as u64;
        let push = |disk: &mut Vec<u8>, c: &[u8]| {
            disk.extend_from_slice(c);
            disk.resize(disk.len().next_multiple_of(cs), 0);
        };
        for c in &clusters[..split] {
            push(&mut disk, c);
        }
        let lrv_start = disk.len() as u64;
        push(&mut disk, lrv);
        for c in &clusters[split..moov_cluster] {
            push(&mut disk, c);
        }
        let junk = rng.bytes(5 * cs);
        disk.extend_from_slice(&junk);
        for c in &clusters[moov_cluster..] {
            push(&mut disk, c);
        }
        disk.extend_from_slice(&rng.bytes(2 * cs));
        (disk, main_start, lrv_start)
    }

    #[test]
    fn interleaved_lrv_and_detached_moov_are_reassembled() {
        let main = camera_mp4(11, 90, 3840, 2160);
        let lrv = camera_mp4(12, 30, 864, 480);
        let (disk, main_start, lrv_start) = interleaved_disk(&main, &lrv, 4096);
        for cs in [Some(4096), None] {
            let opts = VideoScanOptions {
                cluster_size: cs,
                ..VideoScanOptions::default()
            };
            let scan = scan_camera_videos(&disk, &opts).unwrap();
            assert_eq!(scan.videos.len(), 2, "{cs:?}: {scan:?}");
            assert!(scan.orphan_moov_offsets.is_empty());
            let v = scan
                .videos
                .iter()
                .find(|v| v.ftyp_offset == main_start)
                .unwrap();
            assert!(v.complete);
            assert!(v.is_fragmented());
            assert_eq!(v.segments.len(), 3, "{:?}", v.segments);
            assert_eq!(v.confidence, Confidence::High);
            assert_eq!(v.total_size, main.len() as u64);
            assert_eq!((v.width, v.height), (Some(3840), Some(2160)));
            let mut out = Vec::new();
            export_reassembled(&disk, v, &mut out).unwrap();
            assert!(out == main, "{cs:?}: reassembled bytes differ");
            let p = scan
                .videos
                .iter()
                .find(|v| v.ftyp_offset == lrv_start)
                .unwrap();
            assert_eq!(p.segments, vec![(lrv_start, lrv.len() as u64)]);
            assert_eq!(p.width, Some(864));
        }
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut rng = Rng(99);
        let mut disk = rng.bytes(200_000);
        disk[4096..4104].copy_from_slice(b"\x00\x00\x00\x14ftyp");
        disk[9000..9012].copy_from_slice(b"\x00\x00\x01\x00moovmvhd");
        let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
        assert!(scan.videos.is_empty());
        assert!(scan.unfinalized_clips.is_empty());
        assert!(reassemble_video(&disk, 4096, 8996, &VideoScanOptions::default()).is_none());
    }

    // --------------------- Wave 3: Missing-moov fragmented reassembly tests --

    struct BitWriter {
        bytes: Vec<u8>,
        bit_pos: usize,
    }

    impl BitWriter {
        fn new() -> Self {
            BitWriter {
                bytes: Vec::new(),
                bit_pos: 0,
            }
        }
        fn push_bit(&mut self, bit: u32) {
            if self.bit_pos.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if bit != 0 {
                let last = self.bytes.last_mut().unwrap();
                *last |= 1 << (7 - (self.bit_pos % 8));
            }
            self.bit_pos += 1;
        }
        fn push_u(&mut self, val: u32, bits: u32) {
            for i in (0..bits).rev() {
                self.push_bit((val >> i) & 1);
            }
        }
        fn push_ue(&mut self, val: u32) {
            let code_num = val + 1;
            let leading = 31 - code_num.leading_zeros();
            for _ in 0..leading {
                self.push_bit(0);
            }
            self.push_u(code_num, leading + 1);
        }
        fn finish(mut self) -> Vec<u8> {
            self.push_bit(1); // RBSP stop bit
            self.bytes
        }
    }

    /// Encodes a spec-compliant H.264 Baseline SPS NAL unit (header + RBSP)
    /// with exact `sps_id`, `width`, and `height` (including H.264 cropping
    /// when dimensions are not multiples of 16, such as 1920x1080).
    fn synth_avc_sps(sps_id: u32, width: u32, height: u32) -> Vec<u8> {
        let mb_w = width.div_ceil(16);
        let mb_h = height.div_ceil(16);
        let crop_right = (mb_w * 16 - width) / 2;
        let crop_bottom = (mb_h * 16 - height) / 2;
        let mut bw = BitWriter::new();
        bw.push_u(66, 8); // Baseline profile
        bw.push_u(0, 8); // constraint flags
        bw.push_u(41, 8); // level 4.1
        bw.push_ue(sps_id);
        bw.push_ue(0); // log2_max_frame_num_minus4 = 0 -> 4 bits
        bw.push_ue(0); // pic_order_cnt_type = 0
        bw.push_ue(2); // log2_max_pic_order_cnt_lsb_minus4 = 2 -> 6 bits
        bw.push_ue(2); // max_num_ref_frames
        bw.push_bit(0); // gaps_in_frame_num_value_allowed_flag
        bw.push_ue(mb_w - 1);
        bw.push_ue(mb_h - 1);
        bw.push_bit(1); // frame_mbs_only_flag
        bw.push_bit(1); // direct_8x8_inference_flag
        if crop_right > 0 || crop_bottom > 0 {
            bw.push_bit(1); // frame_cropping_flag
            bw.push_ue(0);
            bw.push_ue(crop_right);
            bw.push_ue(0);
            bw.push_ue(crop_bottom);
        } else {
            bw.push_bit(0); // frame_cropping_flag
        }
        bw.push_bit(0); // vui_parameters_present_flag
        let mut nal = vec![0x67u8];
        nal.extend_from_slice(&bw.finish());
        nal
    }

    /// Encodes a spec-compliant H.264 PPS NAL unit referencing `sps_id`.
    fn synth_avc_pps(pps_id: u32, sps_id: u32) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.push_ue(pps_id);
        bw.push_ue(sps_id);
        bw.push_bit(0); // entropy_coding_mode_flag
        bw.push_bit(0); // bottom_field_pic_order_in_frame_present_flag
        let mut nal = vec![0x68u8];
        nal.extend_from_slice(&bw.finish());
        nal
    }

    /// Encodes an H.264 VCL slice NAL unit with valid `first_mb_in_slice=0`,
    /// `slice_type`, `pps_id`, and `frame_num` (4-bit), padded to `body_len`.
    fn synth_avc_slice(
        idr: bool,
        pps_id: u32,
        frame_num: u32,
        body_len: usize,
        seed: u8,
    ) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.push_ue(0); // first_mb_in_slice = 0
        bw.push_ue(if idr { 7 } else { 5 }); // slice_type (I=7, P=5)
        bw.push_ue(pps_id);
        bw.push_u(frame_num & 0x0F, 4);
        if idr {
            bw.push_ue(0); // idr_pic_id
        }
        bw.push_u((frame_num * 2) & 0x3F, 6); // pic_order_cnt_lsb
        let mut nal = vec![if idr { 0x65u8 } else { 0x41u8 }];
        nal.extend_from_slice(&bw.finish());
        while nal.len() < body_len {
            let idx = nal.len();
            nal.push((idx as u8).wrapping_mul(37).wrapping_add(seed) | 1);
        }
        nal
    }

    fn push_avcc_nal(out: &mut Vec<u8>, nal: &[u8]) {
        out.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        out.extend_from_slice(nal);
    }

    fn make_adts_aac_frame(payload: &[u8]) -> Vec<u8> {
        let total_len = payload.len() + 7;
        // 48 kHz (sr_idx=3), stereo (ch=2), AAC-LC (profile=1), protection_absent=1.
        let hdr = [
            0xFFu8,
            0xF1,
            (1 << 6) | (3 << 2),
            (2 << 6) | (((total_len >> 11) as u8) & 0x03),
            (total_len >> 3) as u8,
            (((total_len as u8) & 0x07) << 5) | 0x1F,
            0xFC,
        ];
        let mut f = hdr.to_vec();
        f.extend_from_slice(payload);
        f
    }

    fn make_gopro_gpmd_cluster(cs: usize) -> Vec<u8> {
        let mut c = vec![0u8; cs];
        c[0..8].copy_from_slice(&[b'D', b'E', b'V', b'C', 0x00, 0x01, 0x00, 0x40]);
        c[8..16].copy_from_slice(&[b'D', b'V', b'I', b'D', b'L', 0x04, 0x00, 0x01]);
        c[20..28].copy_from_slice(&[b'S', b'T', b'R', b'M', 0x00, 0x01, 0x00, 0x20]);
        c[28..36].copy_from_slice(&[b'A', b'C', b'C', b'L', b's', 0x06, 0x00, 0x04]);
        c
    }

    #[test]
    fn moovless_gopro_fragmented_with_lrv_telemetry_and_aac_reassembles() {
        let cs = 8192usize;
        let hi_sps = synth_avc_sps(0, 3840, 2160);
        let hi_pps = synth_avc_pps(0, 0);
        let lrv_sps = synth_avc_sps(0, 864, 480);
        let lrv_pps = synth_avc_pps(0, 0);

        // Build High-Res H.264 stream (6 frames, sized so Frame 2 spans across a cluster boundary!).
        let mut hi_stream = Vec::new();
        let mut expected_v_aus: Vec<Vec<u8>> = Vec::new();
        {
            let mut au0 = Vec::new();
            push_avcc_nal(&mut au0, &hi_sps);
            push_avcc_nal(&mut au0, &hi_pps);
            push_avcc_nal(&mut au0, &synth_avc_slice(true, 0, 0, 3500, 11));
            expected_v_aus.push(au0.clone());
            hi_stream.extend_from_slice(&au0);
        }
        for fn_idx in 1..6u32 {
            let mut au = Vec::new();
            let sz = if fn_idx == 2 { 5500 } else { 2800 };
            push_avcc_nal(
                &mut au,
                &synth_avc_slice(false, 0, fn_idx, sz, 20 + fn_idx as u8),
            );
            expected_v_aus.push(au.clone());
            hi_stream.extend_from_slice(&au);
        }

        // Prefix High-Res with ftyp + open mdat (NO moov!).
        let mut hi_file = bx(b"ftyp", b"mp41\x00\x00\x00\x00mp41isom");
        hi_file.extend_from_slice(&0u32.to_be_bytes());
        hi_file.extend_from_slice(b"mdat");
        hi_file.extend_from_slice(&hi_stream);
        let hi_clusters: Vec<Vec<u8>> = hi_file
            .chunks(cs)
            .map(|ch| {
                let mut c = ch.to_vec();
                c.resize(cs, 0);
                c
            })
            .collect();
        assert!(hi_clusters.len() >= 3);

        // Build interleaved `.LRV` low-res stream (864x480).
        let mut lrv_file = bx(b"ftyp", b"mp41\x00\x00\x00\x00mp41isom");
        lrv_file.extend_from_slice(&0u32.to_be_bytes());
        lrv_file.extend_from_slice(b"mdat");
        push_avcc_nal(&mut lrv_file, &lrv_sps);
        push_avcc_nal(&mut lrv_file, &lrv_pps);
        push_avcc_nal(&mut lrv_file, &synth_avc_slice(true, 0, 0, 700, 99));
        for fn_idx in 1..5u32 {
            push_avcc_nal(
                &mut lrv_file,
                &synth_avc_slice(false, 0, fn_idx, 500, 100 + fn_idx as u8),
            );
        }
        let mut lrv_c0 = lrv_file;
        lrv_c0.resize(cs, 0);

        // Build ADTS AAC audio clusters (3 frames per cluster across 2 clusters).
        let mut expected_aac_raw: Vec<Vec<u8>> = Vec::new();
        let mut make_aac_cluster = |seed: u8| {
            let mut c = Vec::new();
            for k in 0..3u8 {
                let raw: Vec<u8> = (0..320)
                    .map(|i| ((i * 19 + usize::from(seed) * 7 + usize::from(k)) % 251) as u8 | 1)
                    .collect();
                expected_aac_raw.push(raw.clone());
                c.extend_from_slice(&make_adts_aac_frame(&raw));
            }
            c.resize(cs, 0);
            c
        };
        let aac_c0 = make_aac_cluster(1);
        let aac_c1 = make_aac_cluster(2);

        // Lay out scattered clusters on disk:
        // [zero] [Hi 0] [LRV 0] [GPMF telemetry] [AAC 0] [Hi 1] [GPMF telemetry] [AAC 1] [Hi 2..]
        let mut disk = vec![0u8; cs];
        disk.extend_from_slice(&hi_clusters[0]);
        disk.extend_from_slice(&lrv_c0);
        disk.extend_from_slice(&make_gopro_gpmd_cluster(cs));
        disk.extend_from_slice(&aac_c0);
        disk.extend_from_slice(&hi_clusters[1]);
        disk.extend_from_slice(&make_gopro_gpmd_cluster(cs));
        disk.extend_from_slice(&aac_c1);
        for c in &hi_clusters[2..] {
            disk.extend_from_slice(c);
        }
        // Confirm NO `moov` box exists anywhere on disk!
        assert!(memmem::find(&disk, b"moov").is_none());

        let opts = CameraVideoOptions {
            cluster_size: Some(cs as u64),
            ..CameraVideoOptions::default()
        };
        let clips =
            reassemble_fragmented_without_moov(&disk, disk.len() as u64, None, &opts).unwrap();
        assert_eq!(
            clips.len(),
            1,
            "LRV proxy and GPMF telemetry must be skipped"
        );
        let clip = &clips[0];
        assert_eq!(clip.profile, CameraProfile::GoPro);
        assert_eq!(clip.video_codec, VideoCodec::H264);
        assert_eq!(clip.audio_codec, Some(AudioCodec::Aac));
        assert_eq!((clip.width, clip.height), (Some(3840), Some(2160)));
        assert_eq!(clip.video_frames, expected_v_aus.len() as u64);
        assert_eq!(clip.keyframes, 1);
        assert_eq!(clip.audio_frames, expected_aac_raw.len() as u64);
        assert_eq!(clip.confidence, Confidence::High);

        // Verify the synthesized MP4 parses cleanly with 2 tracks and byte-exact payloads!
        let mp4 = clip.to_vec(&disk).unwrap();
        let moov = bmff::child(&mp4, b"moov").expect("synthesized moov missing");
        let movie = bmff::parse_movie(moov).unwrap();
        assert_eq!(movie.tracks.len(), 2);
        assert_eq!(movie.tracks[0].handler, *b"vide");
        assert_eq!(
            (movie.tracks[0].width, movie.tracks[0].height),
            (3840, 2160)
        );
        assert_eq!(movie.tracks[1].handler, *b"soun");
        assert_eq!(movie.tracks[1].codec, *b"mp4a");
        assert!(movie.media_end() <= mp4.len() as u64);

        let v_samples = movie.tracks[0].samples();
        assert_eq!(v_samples.len(), expected_v_aus.len());
        for (i, &(off, sz)) in v_samples.iter().enumerate() {
            assert_eq!(
                &mp4[off as usize..(off + u64::from(sz)) as usize],
                &expected_v_aus[i][..],
                "video frame {i} mismatch"
            );
        }
        let a_samples = movie.tracks[1].samples();
        assert_eq!(a_samples.len(), expected_aac_raw.len());
        for (i, &(off, sz)) in a_samples.iter().enumerate() {
            assert_eq!(
                &mp4[off as usize..(off + u64::from(sz)) as usize],
                &expected_aac_raw[i][..],
                "AAC frame {i} mismatch"
            );
        }

        // Also verify automatic fallback in `scan_camera_videos`!
        let scan = scan_camera_videos(
            &disk,
            &VideoScanOptions {
                cluster_size: Some(cs as u64),
                ..VideoScanOptions::default()
            },
        )
        .unwrap();
        assert!(scan.videos.is_empty());
        assert_eq!(scan.unfinalized_clips.len(), 1);
        assert_eq!(scan.unfinalized_clips[0].profile, CameraProfile::GoPro);
    }

    #[test]
    fn moovless_insta360_dual_lens_demuxes_track0_and_track1_cleanly() {
        let cs = 8192usize;
        // Lens 0 (2880x2880, sps_id=0, pps_id=0) and Lens 1 (2880x2880, sps_id=1, pps_id=1).
        let sps0 = synth_avc_sps(0, 2880, 2880);
        let pps0 = synth_avc_pps(0, 0);
        let sps1 = synth_avc_sps(1, 2880, 2880);
        let pps1 = synth_avc_pps(1, 1);

        let make_lens_clusters = |sps: &[u8], pps: &[u8], pps_id: u32, seed: u8| {
            let mut clusters = Vec::new();
            let mut aus = Vec::new();
            // Cluster 0: ftyp(insv) + mdat + SPS/PPS/IDR + P1
            let mut c0 = bx(b"ftyp", b"insv\x00\x00\x00\x00insvisom");
            c0.extend_from_slice(&0u32.to_be_bytes());
            c0.extend_from_slice(b"mdat");
            let mut au0 = Vec::new();
            push_avcc_nal(&mut au0, sps);
            push_avcc_nal(&mut au0, pps);
            push_avcc_nal(&mut au0, &synth_avc_slice(true, pps_id, 0, 2400, seed));
            c0.extend_from_slice(&au0);
            aus.push(au0);
            let mut au1 = Vec::new();
            push_avcc_nal(&mut au1, &synth_avc_slice(false, pps_id, 1, 1800, seed + 1));
            c0.extend_from_slice(&au1);
            aus.push(au1);
            c0.resize(cs, 0);
            clusters.push(c0);

            // Cluster 1: P2 + P3
            let mut c1 = Vec::new();
            for fn_idx in 2..4u32 {
                let mut au = Vec::new();
                push_avcc_nal(
                    &mut au,
                    &synth_avc_slice(false, pps_id, fn_idx, 1900, seed + fn_idx as u8),
                );
                c1.extend_from_slice(&au);
                aus.push(au);
            }
            c1.resize(cs, 0);
            clusters.push(c1);
            (clusters, aus)
        };

        let (lens0_clusters, lens0_aus) = make_lens_clusters(&sps0, &pps0, 0, 10);
        let (lens1_clusters, lens1_aus) = make_lens_clusters(&sps1, &pps1, 1, 70);

        // Interleave Lens 0 & Lens 1 clusters in lockstep: [L0_0] [L1_0] [L0_1] [L1_1]
        let mut disk = Vec::new();
        disk.extend_from_slice(&lens0_clusters[0]);
        disk.extend_from_slice(&lens1_clusters[0]);
        disk.extend_from_slice(&lens0_clusters[1]);
        disk.extend_from_slice(&lens1_clusters[1]);

        let opts = CameraVideoOptions {
            cluster_size: Some(cs as u64),
            ..CameraVideoOptions::default()
        };
        let clips =
            reassemble_fragmented_without_moov(&disk, disk.len() as u64, None, &opts).unwrap();
        assert_eq!(clips.len(), 2, "must demux both Insta360 lenses");
        assert_eq!(clips[0].profile, CameraProfile::Insta360);
        assert_eq!(clips[1].profile, CameraProfile::Insta360);
        assert_eq!(clips[0].stream_index, 0);
        assert_eq!(clips[1].stream_index, 1);
        assert_eq!((clips[0].width, clips[0].height), (Some(2880), Some(2880)));
        assert_eq!((clips[1].width, clips[1].height), (Some(2880), Some(2880)));

        for (clip, expected) in [(&clips[0], &lens0_aus), (&clips[1], &lens1_aus)] {
            let mp4 = clip.to_vec(&disk).unwrap();
            let movie = bmff::parse_movie(bmff::child(&mp4, b"moov").unwrap()).unwrap();
            let samples = movie.tracks[0].samples();
            assert_eq!(samples.len(), expected.len());
            for (i, &(off, sz)) in samples.iter().enumerate() {
                assert_eq!(
                    &mp4[off as usize..(off + u64::from(sz)) as usize],
                    &expected[i][..]
                );
            }
        }
    }

    #[test]
    fn moovless_sony_xavc_with_lpcm_reassembles_dual_track() {
        let cs = 8192usize;
        let sps = synth_avc_sps(0, 1920, 1080);
        let pps = synth_avc_pps(0, 0);

        let mut v_c0 = bx(b"ftyp", b"XAVC\x00\x00\x00\x00XAVCmp42");
        v_c0.extend_from_slice(&0u32.to_be_bytes());
        v_c0.extend_from_slice(b"mdat");
        let mut expected_v = Vec::new();
        let mut au0 = Vec::new();
        push_avcc_nal(&mut au0, &sps);
        push_avcc_nal(&mut au0, &pps);
        push_avcc_nal(&mut au0, &synth_avc_slice(true, 0, 0, 2600, 3));
        v_c0.extend_from_slice(&au0);
        expected_v.push(au0);
        let mut au1 = Vec::new();
        push_avcc_nal(&mut au1, &synth_avc_slice(false, 0, 1, 2000, 4));
        v_c0.extend_from_slice(&au1);
        expected_v.push(au1);
        v_c0.resize(cs, 0);

        let mut v_c1 = Vec::new();
        for fn_idx in 2..4u32 {
            let mut au = Vec::new();
            push_avcc_nal(
                &mut au,
                &synth_avc_slice(false, 0, fn_idx, 2100, 5 + fn_idx as u8),
            );
            v_c1.extend_from_slice(&au);
            expected_v.push(au);
        }
        v_c1.resize(cs, 0);

        // Smooth 48 kHz stereo 16-bit LE LPCM (`sowt`) sine-like triangle waveform cluster.
        let mut lpcm_c = Vec::with_capacity(cs);
        for i in 0..(cs / 4) {
            let phase = (i % 96) as i32;
            let amp = if phase < 48 {
                (phase - 24) * 400
            } else {
                (72 - phase) * 400
            } as i16;
            lpcm_c.extend_from_slice(&amp.to_le_bytes());
            lpcm_c.extend_from_slice(&amp.wrapping_neg().to_le_bytes());
        }
        assert_eq!(lpcm_c.len(), cs);

        let mut rng = Rng(0x0050_4E59);
        let junk = rng.bytes(cs);

        // Disk: [Video 0] [LPCM] [Junk] [Video 1] — NO moov anywhere!
        let mut disk = Vec::new();
        disk.extend_from_slice(&v_c0);
        disk.extend_from_slice(&lpcm_c);
        disk.extend_from_slice(&junk);
        disk.extend_from_slice(&v_c1);

        let reassembler = CameraVideoReassembler::new().with_moovless_options(CameraVideoOptions {
            cluster_size: Some(cs as u64),
            ..CameraVideoOptions::default()
        });
        let scan = reassembler.scan(&disk).unwrap();
        assert_eq!(scan.unfinalized_clips.len(), 1);
        let clip = &scan.unfinalized_clips[0];
        assert_eq!(clip.profile, CameraProfile::SonyXavc);
        assert_eq!(clip.video_codec, VideoCodec::H264);
        assert_eq!(clip.audio_codec, Some(AudioCodec::Lpcm));
        assert_eq!((clip.width, clip.height), (Some(1920), Some(1080)));
        assert_eq!(clip.video_frames, 4);
        assert_eq!(clip.audio_frames, (cs / 4) as u64);

        let mp4 = clip.to_vec(&disk).unwrap();
        let movie = bmff::parse_movie(bmff::child(&mp4, b"moov").unwrap()).unwrap();
        assert_eq!(movie.tracks.len(), 2);
        assert_eq!(movie.tracks[0].handler, *b"vide");
        assert_eq!(movie.tracks[1].handler, *b"soun");
        assert_eq!(movie.tracks[1].codec, *b"sowt");
        assert_eq!(movie.tracks[1].chunks.len(), 1);
        let c0 = movie.tracks[1].chunks[0];
        let c0_len = movie.tracks[1].chunk_size(0) as usize;
        assert_eq!(c0_len, lpcm_c.len());
        assert_eq!(
            &mp4[c0.offset as usize..c0.offset as usize + c0_len],
            &lpcm_c[..]
        );
    }
}
