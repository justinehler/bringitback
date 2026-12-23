//! Pure-Rust Matroska (`.mkv` / `.webm`) metadata inspection and bounded
//! MKV-to-MP4 preview transmuxing.
//!
//! macOS `WKWebView` (AVFoundation) does not support the Matroska container
//! natively, even though it hardware-decodes H.264, HEVC, VP9, AV1, AAC, Opus,
//! MP3, FLAC, and AC-3 inside ISO BMFF (MP4). Rather than bundling FFmpeg or
//! software video codecs, this module parses EBML headers and remuxes a bounded
//! slice of compressed Matroska frames directly into a fast-start (`ftyp` +
//! `moov` + `mdat`) MP4 buffer in memory.
//!
//! * **Zero decoding / zero re-encoding** — compressed packets are copied as-is.
//! * **Bounded I/O and memory** — safe on multi-gigabyte and corrupt recovered files.
//! * **Audio resilience** — if an MKV pairs playable video (e.g. H.264/HEVC) with
//!   an unsupported audio codec (e.g. DTS or TrueHD), the audio track is omitted
//!   so the preview still plays video and generates thumbnails.

use crate::reader::ReadAt;

// EBML / Matroska element IDs.
const ID_EBML: u32 = 0x1A45_DFA3;
const ID_DOC_TYPE: u32 = 0x4282;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_SEEK_HEAD: u32 = 0x114D_9B74;
const ID_SEEK: u32 = 0x4DBB;
const ID_SEEK_ID: u32 = 0x53AB;
const ID_SEEK_POSITION: u32 = 0x53AC;
const ID_INFO: u32 = 0x1549_A966;
const ID_TIMESTAMP_SCALE: u32 = 0x002A_D7B1;
const ID_DURATION: u32 = 0x4489;
const ID_TRACKS: u32 = 0x1654_AE6B;
const ID_TRACK_ENTRY: u32 = 0xAE;
const ID_TRACK_NUMBER: u32 = 0xD7;
const ID_TRACK_TYPE: u32 = 0x83;
const ID_FLAG_DEFAULT: u32 = 0x88;
const ID_DEFAULT_DURATION: u32 = 0x0023_E383;
const ID_CODEC_ID: u32 = 0x86;
const ID_CODEC_PRIVATE: u32 = 0x63A2;
const ID_VIDEO: u32 = 0xE0;
const ID_PIXEL_WIDTH: u32 = 0xB0;
const ID_PIXEL_HEIGHT: u32 = 0xBA;
const ID_DISPLAY_WIDTH: u32 = 0x54B0;
const ID_DISPLAY_HEIGHT: u32 = 0x54BA;
const ID_AUDIO: u32 = 0xE1;
const ID_SAMPLING_FREQ: u32 = 0xB5;
const ID_OUTPUT_SAMPLING_FREQ: u32 = 0x78B5;
const ID_CHANNELS: u32 = 0x9F;
const ID_CONTENT_ENCODINGS: u32 = 0x6D80;
const ID_CONTENT_ENCODING: u32 = 0x6240;
const ID_CONTENT_ENCODING_TYPE: u32 = 0x5033;
const ID_CONTENT_COMPRESSION: u32 = 0x5034;
const ID_CONTENT_COMP_ALGO: u32 = 0x4254;
const ID_CONTENT_COMP_SETTINGS: u32 = 0x4255;
const ID_ATTACHMENTS: u32 = 0x1941_A469;
const ID_ATTACHED_FILE: u32 = 0x61A7;
const ID_FILE_NAME: u32 = 0x466E;
const ID_FILE_MIME_TYPE: u32 = 0x4660;
const ID_FILE_DATA: u32 = 0x465C;
const ID_CUES: u32 = 0x1C53_BB6B;
const ID_CUE_POINT: u32 = 0xBB;
const ID_CUE_TIME: u32 = 0xB3;
const ID_CUE_TRACK_POSITIONS: u32 = 0xB7;
const ID_CUE_TRACK: u32 = 0xF7;
const ID_CUE_CLUSTER_POSITION: u32 = 0xF1;
const ID_CLUSTER: u32 = 0x1F43_B675;
const ID_CLUSTER_TIMESTAMP: u32 = 0xE7;
const ID_SIMPLE_BLOCK: u32 = 0xA3;
const ID_BLOCK_GROUP: u32 = 0xA0;
const ID_BLOCK: u32 = 0xA1;
const ID_REFERENCE_BLOCK: u32 = 0xFB;

const TRACK_TYPE_VIDEO: u64 = 1;
const TRACK_TYPE_AUDIO: u64 = 2;

/// Maximum metadata element read (`Info`, `Tracks`, `SeekHead`, `Cues`).
const MAX_META_ELEM_BYTES: u64 = 4 << 20;
/// Maximum `Attachments` element read when probing cover art.
const MAX_ATTACHMENTS_BYTES: u64 = 8 << 20;
/// Maximum embedded cover image size kept in memory.
const MAX_COVER_ART_BYTES: usize = 4 << 20;
/// Maximum leading scan window when looking for top-level metadata elements before
/// the first cluster.
const MAX_HEADER_SCAN_ELEMS: usize = 64;
/// Maximum single block / cluster read during remuxing.
const MAX_CLUSTER_READ_BYTES: u64 = 16 << 20;
/// Maximum codec-private blob accepted.
const MAX_CODEC_PRIVATE_BYTES: usize = 256 << 10;

/// Metadata extracted from a Matroska / WebM header.
#[derive(Debug, Clone, PartialEq)]
pub struct MkvInfo {
    /// Total duration in seconds (`0.0` when unknown).
    pub duration_sec: f64,
    /// Primary video track width in pixels (`0` if none).
    pub width: u32,
    /// Primary video track height in pixels (`0` if none).
    pub height: u32,
    /// Human-readable primary video codec name (e.g. `"H.264"`, `"HEVC"`, `"VP9"`).
    pub video_codec: Option<String>,
    /// Human-readable primary audio codec name (e.g. `"AAC"`, `"Opus"`, `"AC-3"`).
    pub audio_codec: Option<String>,
    /// `true` when the primary video track can be transmuxed to MP4 for in-app preview.
    pub playable_preview: bool,
    /// Embedded JPEG/PNG cover art (`(mime, bytes)`), if attached to the file.
    pub cover_art: Option<(&'static str, Vec<u8>)>,
}

/// Limits controlling [`remux_mkv_preview`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MkvRemuxOptions {
    /// Maximum cluster payload bytes read from the source.
    pub max_input_bytes: u64,
    /// Maximum preview clip duration in milliseconds.
    pub max_duration_ms: u64,
    /// Maximum total samples (video + audio) copied into the MP4.
    pub max_samples: usize,
    /// When `true` and the MKV has `Cues`, jump near the middle (`~50%`) of the file
    /// to build a fast representative thumbnail clip instead of starting at `0:00`.
    pub seek_middle_for_thumbnail: bool,
}

impl Default for MkvRemuxOptions {
    fn default() -> Self {
        Self::full_preview()
    }
}

impl MkvRemuxOptions {
    /// Options for full interactive preview playback (up to 45 s / 24 MiB from `0:00`).
    pub const fn full_preview() -> Self {
        Self {
            max_input_bytes: 24 << 20,
            max_duration_ms: 45_000,
            max_samples: 12_000,
            seek_middle_for_thumbnail: false,
        }
    }

    /// Options for fast grid thumbnail extraction (short clip, seeking near the middle
    /// via `Cues` when available so large movies don't need full reads).
    pub const fn thumbnail() -> Self {
        Self {
            max_input_bytes: 6 << 20,
            max_duration_ms: 6_000,
            max_samples: 1_500,
            seek_middle_for_thumbnail: true,
        }
    }
}

/// Output of [`remux_mkv_preview`]: a fast-start ISO BMFF MP4 buffer ready for `<video>`.
#[derive(Debug, Clone)]
pub struct MkvPreviewMp4 {
    /// Complete MP4 bytes (`ftyp` + `moov` + `mdat`).
    pub mp4_bytes: Vec<u8>,
    /// Parsed Matroska metadata.
    pub info: MkvInfo,
    /// `true` when the preview stops before the end of the source file.
    pub truncated: bool,
    /// Duration of the remuxed MP4 clip in seconds.
    pub clip_duration_sec: f64,
}

/* ---------------------------- low-level EBML ---------------------------- */

struct SliceCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_id(&mut self) -> Option<u32> {
        let b = self.read_u8()?;
        if b == 0 {
            return None;
        }
        let len = b.leading_zeros() as usize + 1;
        if len > 4 || self.remaining() < len - 1 {
            return None;
        }
        let mut id = u32::from(b);
        for _ in 1..len {
            id = (id << 8) | u32::from(self.read_u8()?);
        }
        Some(id)
    }

    /// Reads an EBML VINT value (marker bit masked off). Returns `(value, unknown)`.
    fn read_vint(&mut self) -> Option<(u64, bool)> {
        let b = self.read_u8()?;
        if b == 0 {
            return None;
        }
        let bits = b.leading_zeros() + 1;
        let len = bits as usize;
        if len > 8 || self.remaining() < len - 1 {
            return None;
        }
        let mask = 0xFFu8.checked_shr(bits).unwrap_or(0);
        let mut val = u64::from(b & mask);
        for _ in 1..len {
            val = (val << 8) | u64::from(self.read_u8()?);
        }
        let unknown = len < 8 && val == (1u64 << (7 * len)) - 1;
        Some((val, unknown))
    }

    /// Reads a signed EBML VINT (used for EBML lacing size deltas).
    fn read_svint(&mut self) -> Option<i64> {
        let b = self.read_u8()?;
        if b == 0 {
            return None;
        }
        let bits = b.leading_zeros() + 1;
        let len = bits as usize;
        if len > 8 || self.remaining() < len - 1 {
            return None;
        }
        let mask = 0xFFu8.checked_shr(bits).unwrap_or(0);
        let mut val = u64::from(b & mask);
        for _ in 1..len {
            val = (val << 8) | u64::from(self.read_u8()?);
        }
        let bias = if len < 8 {
            (1i64 << (7 * len - 1)) - 1
        } else {
            (1i64 << 55) - 1
        };
        Some(val as i64 - bias)
    }

    fn read_element(&mut self) -> Option<(u32, &'a [u8])> {
        let id = self.read_id()?;
        let (size, unknown) = self.read_vint()?;
        if unknown {
            let body = self.buf.get(self.pos..)?;
            self.pos = self.buf.len();
            return Some((id, body));
        }
        let sz = usize::try_from(size).ok()?;
        let end = self.pos.checked_add(sz)?.min(self.buf.len());
        let body = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some((id, body))
    }
}

fn ebml_uint(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v = 0u64;
    for &x in b {
        v = (v << 8) | u64::from(x);
    }
    Some(v)
}

fn ebml_float(b: &[u8]) -> Option<f64> {
    match b.len() {
        4 => Some(f64::from(f32::from_be_bytes(b.try_into().ok()?))),
        8 => Some(f64::from_be_bytes(b.try_into().ok()?)),
        _ => None,
    }
}

fn read_exact_bounded(reader: &dyn ReadAt, offset: u64, len: usize) -> Option<Vec<u8>> {
    let avail = usize::try_from(reader.len().saturating_sub(offset)).unwrap_or(usize::MAX);
    let want = avail.min(len);
    let mut buf = vec![0u8; want];
    let mut done = 0usize;
    while done < want {
        match reader.read_at(offset.saturating_add(done as u64), &mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(_) => return None,
        }
    }
    buf.truncate(done);
    Some(buf)
}

/// Reads an EBML element header `(id, body_offset, body_size, unknown_size)` from `reader` at `pos`.
fn read_elem_header(reader: &dyn ReadAt, pos: u64) -> Option<(u32, u64, u64, bool)> {
    let hdr = read_exact_bounded(reader, pos, 16)?;
    let mut c = SliceCursor::new(&hdr);
    let id = c.read_id()?;
    let (size, unknown) = c.read_vint()?;
    let body_offset = pos.checked_add(c.pos as u64)?;
    Some((id, body_offset, size, unknown))
}

/* ------------------------- parsed container state ------------------------ */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VideoCodec {
    Avc,
    Hevc,
    Vp9,
    Av1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioCodec {
    Aac,
    Mp3,
    Opus,
    Ac3,
    Eac3,
    Flac,
}

#[derive(Debug, Clone)]
struct TrackMeta {
    number: u64,
    track_type: u64,
    is_default: bool,
    default_duration_ns: Option<u64>,
    codec_id: String,
    codec_private: Vec<u8>,
    pixel_width: u32,
    pixel_height: u32,
    display_width: u32,
    display_height: u32,
    sample_rate: f64,
    channels: u32,
    /// When `ContentCompAlgo == 3`, bytes stripped from the front of every frame.
    header_strip: Vec<u8>,
    /// `true` if zlib compression or encryption is active (unsupported for direct remux).
    unsupported_encoding: bool,
}

impl TrackMeta {
    fn video_codec(&self) -> Option<VideoCodec> {
        if self.unsupported_encoding {
            return None;
        }
        match self.codec_id.as_str() {
            "V_MPEG4/ISO/AVC" if self.codec_private.len() >= 7 && self.codec_private[0] == 1 => {
                Some(VideoCodec::Avc)
            }
            "V_MPEGH/ISO/HEVC" if self.codec_private.len() >= 23 && self.codec_private[0] == 1 => {
                Some(VideoCodec::Hevc)
            }
            "V_VP9" => Some(VideoCodec::Vp9),
            "V_AV1" if self.codec_private.len() >= 4 && (self.codec_private[0] & 0x80) == 0x80 => {
                Some(VideoCodec::Av1)
            }
            _ => None,
        }
    }

    fn audio_codec(&self) -> Option<AudioCodec> {
        if self.unsupported_encoding {
            return None;
        }
        match self.codec_id.as_str() {
            c if c == "A_AAC" || c.starts_with("A_AAC/") => Some(AudioCodec::Aac),
            "A_MPEG/L3" => Some(AudioCodec::Mp3),
            "A_OPUS"
                if self.codec_private.len() >= 19
                    && self.codec_private.starts_with(b"OpusHead") =>
            {
                Some(AudioCodec::Opus)
            }
            "A_AC3" => Some(AudioCodec::Ac3),
            "A_EAC3" => Some(AudioCodec::Eac3),
            "A_FLAC"
                if self.codec_private.len() >= 42 && self.codec_private.starts_with(b"fLaC") =>
            {
                Some(AudioCodec::Flac)
            }
            _ => None,
        }
    }

    fn friendly_codec_name(&self) -> String {
        match self.codec_id.as_str() {
            "V_MPEG4/ISO/AVC" => "H.264".into(),
            "V_MPEGH/ISO/HEVC" => "HEVC".into(),
            "V_VP9" => "VP9".into(),
            "V_VP8" => "VP8".into(),
            "V_AV1" => "AV1".into(),
            "V_MPEG2" => "MPEG-2".into(),
            "V_MPEG1" => "MPEG-1".into(),
            c if c.starts_with("V_MPEG4/ISO/ASP") || c.starts_with("V_MPEG4/ISO/SP") => {
                "MPEG-4".into()
            }
            "V_MS/VFW/FOURCC" => "AVI/VFW".into(),
            c if c == "A_AAC" || c.starts_with("A_AAC/") => "AAC".into(),
            "A_OPUS" => "Opus".into(),
            "A_VORBIS" => "Vorbis".into(),
            "A_MPEG/L3" => "MP3".into(),
            "A_MPEG/L2" => "MP2".into(),
            "A_AC3" => "AC-3".into(),
            "A_EAC3" => "E-AC-3".into(),
            "A_DTS" | "A_DTS/EXPRESS" | "A_DTS/LOSSLESS" => "DTS".into(),
            "A_TRUEHD" => "TrueHD".into(),
            "A_FLAC" => "FLAC".into(),
            c if c.starts_with("A_PCM/") => "PCM".into(),
            other => other.to_string(),
        }
    }
}

struct ParsedMkvHeader {
    segment_data_start: u64,
    segment_end: u64,
    timestamp_scale_ns: u64,
    duration_ticks: Option<f64>,
    tracks: Vec<TrackMeta>,
    first_cluster_offset: Option<u64>,
    cues_offset: Option<u64>,
    attachments_offset: Option<u64>,
    cover_art: Option<(&'static str, Vec<u8>)>,
}

impl ParsedMkvHeader {
    fn duration_sec(&self) -> f64 {
        match self.duration_ticks {
            Some(d) if d.is_finite() && d > 0.0 => d * (self.timestamp_scale_ns as f64) / 1e9,
            _ => 0.0,
        }
    }

    fn primary_video(&self) -> Option<&TrackMeta> {
        let mut videos = self
            .tracks
            .iter()
            .filter(|t| t.track_type == TRACK_TYPE_VIDEO);
        let first = videos.next()?;
        if first.is_default && first.video_codec().is_some() {
            return Some(first);
        }
        // Prefer a default playable video track, else any playable, else default, else first.
        self.tracks
            .iter()
            .find(|t| t.track_type == TRACK_TYPE_VIDEO && t.is_default && t.video_codec().is_some())
            .or_else(|| {
                self.tracks
                    .iter()
                    .find(|t| t.track_type == TRACK_TYPE_VIDEO && t.video_codec().is_some())
            })
            .or_else(|| {
                self.tracks
                    .iter()
                    .find(|t| t.track_type == TRACK_TYPE_VIDEO && t.is_default)
            })
            .or(Some(first))
    }

    fn primary_audio(&self) -> Option<&TrackMeta> {
        self.tracks
            .iter()
            .find(|t| t.track_type == TRACK_TYPE_AUDIO && t.is_default && t.audio_codec().is_some())
            .or_else(|| {
                self.tracks
                    .iter()
                    .find(|t| t.track_type == TRACK_TYPE_AUDIO && t.audio_codec().is_some())
            })
            .or_else(|| {
                self.tracks
                    .iter()
                    .find(|t| t.track_type == TRACK_TYPE_AUDIO && t.is_default)
            })
            .or_else(|| {
                self.tracks
                    .iter()
                    .find(|t| t.track_type == TRACK_TYPE_AUDIO)
            })
    }

    fn to_info(&self) -> MkvInfo {
        let v = self.primary_video();
        let a = self.primary_audio();
        let (width, height) = v
            .map(|t| {
                let w = if t.pixel_width > 0 {
                    t.pixel_width
                } else {
                    t.display_width
                };
                let h = if t.pixel_height > 0 {
                    t.pixel_height
                } else {
                    t.display_height
                };
                (w, h)
            })
            .unwrap_or((0, 0));
        MkvInfo {
            duration_sec: self.duration_sec(),
            width,
            height,
            video_codec: v.map(TrackMeta::friendly_codec_name),
            audio_codec: a.map(TrackMeta::friendly_codec_name),
            playable_preview: v.is_some_and(|t| t.video_codec().is_some()),
            cover_art: self.cover_art.clone(),
        }
    }
}

fn parse_info(body: &[u8], scale_ns: &mut u64, duration_ticks: &mut Option<f64>) {
    let mut c = SliceCursor::new(body);
    while c.remaining() > 0 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        match id {
            ID_TIMESTAMP_SCALE => {
                if let Some(s) = ebml_uint(data).filter(|&s| s > 0) {
                    *scale_ns = s;
                }
            }
            ID_DURATION => {
                if let Some(d) = ebml_float(data).filter(|d| d.is_finite() && *d >= 0.0) {
                    *duration_ticks = Some(d);
                }
            }
            _ => {}
        }
    }
}

fn parse_track_entry(body: &[u8]) -> Option<TrackMeta> {
    let mut track = TrackMeta {
        number: 0,
        track_type: 0,
        is_default: true,
        default_duration_ns: None,
        codec_id: String::new(),
        codec_private: Vec::new(),
        pixel_width: 0,
        pixel_height: 0,
        display_width: 0,
        display_height: 0,
        sample_rate: 8000.0,
        channels: 1,
        header_strip: Vec::new(),
        unsupported_encoding: false,
    };
    let mut c = SliceCursor::new(body);
    while c.remaining() > 0 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        match id {
            ID_TRACK_NUMBER => track.number = ebml_uint(data).unwrap_or(0),
            ID_TRACK_TYPE => track.track_type = ebml_uint(data).unwrap_or(0),
            ID_FLAG_DEFAULT => track.is_default = ebml_uint(data).unwrap_or(1) != 0,
            ID_DEFAULT_DURATION => {
                track.default_duration_ns = ebml_uint(data).filter(|&d| d > 0);
            }
            ID_CODEC_ID => {
                let s = String::from_utf8_lossy(data);
                track.codec_id = s.trim_end_matches('\0').to_string();
            }
            ID_CODEC_PRIVATE => {
                if data.len() <= MAX_CODEC_PRIVATE_BYTES {
                    track.codec_private = data.to_vec();
                }
            }
            ID_VIDEO => {
                let mut vc = SliceCursor::new(data);
                while vc.remaining() > 0 {
                    let Some((vid, vdata)) = vc.read_element() else {
                        break;
                    };
                    match vid {
                        ID_PIXEL_WIDTH => {
                            track.pixel_width = ebml_uint(vdata)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(0);
                        }
                        ID_PIXEL_HEIGHT => {
                            track.pixel_height = ebml_uint(vdata)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(0);
                        }
                        ID_DISPLAY_WIDTH => {
                            track.display_width = ebml_uint(vdata)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(0);
                        }
                        ID_DISPLAY_HEIGHT => {
                            track.display_height = ebml_uint(vdata)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(0);
                        }
                        _ => {}
                    }
                }
            }
            ID_AUDIO => {
                let mut ac = SliceCursor::new(data);
                let mut out_sr = None;
                while ac.remaining() > 0 {
                    let Some((aid, adata)) = ac.read_element() else {
                        break;
                    };
                    match aid {
                        ID_SAMPLING_FREQ => {
                            if let Some(f) = ebml_float(adata).filter(|f| f.is_finite() && *f > 0.0)
                            {
                                track.sample_rate = f;
                            }
                        }
                        ID_OUTPUT_SAMPLING_FREQ => {
                            if let Some(f) = ebml_float(adata).filter(|f| f.is_finite() && *f > 0.0)
                            {
                                out_sr = Some(f);
                            }
                        }
                        ID_CHANNELS => {
                            track.channels = ebml_uint(adata)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(1);
                        }
                        _ => {}
                    }
                }
                if let Some(sr) = out_sr {
                    track.sample_rate = sr;
                }
            }
            ID_CONTENT_ENCODINGS => {
                parse_content_encodings(data, &mut track);
            }
            _ => {}
        }
    }
    (track.number > 0 && track.track_type > 0).then_some(track)
}

fn parse_content_encodings(body: &[u8], track: &mut TrackMeta) {
    let mut c = SliceCursor::new(body);
    while c.remaining() > 0 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        if id != ID_CONTENT_ENCODING {
            continue;
        }
        let mut enc_type = 0u64;
        let mut comp_algo = 0u64;
        let mut comp_settings: Vec<u8> = Vec::new();
        let mut has_comp = false;

        let mut ec = SliceCursor::new(data);
        while ec.remaining() > 0 {
            let Some((eid, edata)) = ec.read_element() else {
                break;
            };
            match eid {
                ID_CONTENT_ENCODING_TYPE => enc_type = ebml_uint(edata).unwrap_or(0),
                ID_CONTENT_COMPRESSION => {
                    has_comp = true;
                    let mut cc = SliceCursor::new(edata);
                    while cc.remaining() > 0 {
                        let Some((cid, cdata)) = cc.read_element() else {
                            break;
                        };
                        match cid {
                            ID_CONTENT_COMP_ALGO => comp_algo = ebml_uint(cdata).unwrap_or(0),
                            ID_CONTENT_COMP_SETTINGS if cdata.len() <= 256 => {
                                comp_settings = cdata.to_vec();
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if enc_type != 0 {
            track.unsupported_encoding = true;
        } else if has_comp {
            if comp_algo == 3 {
                track.header_strip = comp_settings;
            } else {
                track.unsupported_encoding = true;
            }
        }
    }
}

fn parse_tracks(body: &[u8], out: &mut Vec<TrackMeta>) {
    let mut c = SliceCursor::new(body);
    while c.remaining() > 0 && out.len() < 64 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        if id == ID_TRACK_ENTRY
            && let Some(t) = parse_track_entry(data)
        {
            out.push(t);
        }
    }
}

fn parse_seek_head(body: &[u8], segment_data_start: u64, out: &mut Vec<(u32, u64)>) {
    let mut c = SliceCursor::new(body);
    while c.remaining() > 0 && out.len() < 32 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        if id != ID_SEEK {
            continue;
        }
        let mut seek_id = None;
        let mut seek_pos = None;
        let mut sc = SliceCursor::new(data);
        while sc.remaining() > 0 {
            let Some((sid, sdata)) = sc.read_element() else {
                break;
            };
            match sid {
                ID_SEEK_ID => {
                    if (1..=4).contains(&sdata.len()) {
                        let mut v = 0u32;
                        for &b in sdata {
                            v = (v << 8) | u32::from(b);
                        }
                        seek_id = Some(v);
                    }
                }
                ID_SEEK_POSITION => seek_pos = ebml_uint(sdata),
                _ => {}
            }
        }
        if let (Some(target_id), Some(rel)) = (seek_id, seek_pos)
            && let Some(abs) = segment_data_start.checked_add(rel)
        {
            out.push((target_id, abs));
        }
    }
}

fn parse_cover_art(body: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let mut best: Option<(u8, &'static str, Vec<u8>)> = None;
    let mut c = SliceCursor::new(body);
    let mut seen = 0usize;
    while c.remaining() > 0 && seen < 32 {
        let Some((id, data)) = c.read_element() else {
            break;
        };
        if id != ID_ATTACHED_FILE {
            continue;
        }
        seen += 1;
        let mut name = String::new();
        let mut mime_raw = String::new();
        let mut file_data: Option<&[u8]> = None;
        let mut ac = SliceCursor::new(data);
        while ac.remaining() > 0 {
            let Some((aid, adata)) = ac.read_element() else {
                break;
            };
            match aid {
                ID_FILE_NAME => name = String::from_utf8_lossy(adata).to_ascii_lowercase(),
                ID_FILE_MIME_TYPE => mime_raw = String::from_utf8_lossy(adata).to_ascii_lowercase(),
                ID_FILE_DATA => file_data = Some(adata),
                _ => {}
            }
        }
        let Some(bytes) = file_data else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > MAX_COVER_ART_BYTES {
            continue;
        }
        let mime: &'static str = if bytes.starts_with(b"\xFF\xD8\xFF") {
            "image/jpeg"
        } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            "image/png"
        } else if mime_raw.contains("jpeg") || mime_raw.contains("jpg") {
            "image/jpeg"
        } else if mime_raw.contains("png") {
            "image/png"
        } else {
            continue;
        };
        let rank = if name.contains("cover") {
            3
        } else if name.contains("poster") || name.contains("thumb") {
            2
        } else {
            1
        };
        if best.as_ref().is_none_or(|(r, _, _)| rank > *r) {
            best = Some((rank, mime, bytes.to_vec()));
        }
    }
    best.map(|(_, mime, bytes)| (mime, bytes))
}

fn parse_mkv_header(reader: &dyn ReadAt, want_cover: bool) -> Option<ParsedMkvHeader> {
    let file_len = reader.len();
    if file_len < 16 {
        return None;
    }
    let (ebml_id, ebml_body, ebml_size, ebml_unknown) = read_elem_header(reader, 0)?;
    if ebml_id != ID_EBML || ebml_unknown || !(4..=65_536).contains(&ebml_size) {
        return None;
    }
    let hdr_bytes = read_exact_bounded(reader, ebml_body, ebml_size as usize)?;
    let mut doc_type: Option<String> = None;
    let mut hc = SliceCursor::new(&hdr_bytes);
    while hc.remaining() > 0 {
        let Some((id, data)) = hc.read_element() else {
            break;
        };
        if id == ID_DOC_TYPE && data.len() <= 32 {
            doc_type = Some(
                String::from_utf8_lossy(data)
                    .trim_end_matches('\0')
                    .to_string(),
            );
        }
    }
    if !matches!(doc_type.as_deref(), Some("matroska" | "webm")) {
        return None;
    }

    let seg_pos = ebml_body.checked_add(ebml_size)?;
    let (seg_id, seg_data_start, seg_size, seg_unknown) = read_elem_header(reader, seg_pos)?;
    if seg_id != ID_SEGMENT {
        return None;
    }
    let seg_end = if seg_unknown {
        file_len
    } else {
        seg_data_start.saturating_add(seg_size).min(file_len)
    };

    let mut parsed = ParsedMkvHeader {
        segment_data_start: seg_data_start,
        segment_end: seg_end,
        timestamp_scale_ns: 1_000_000,
        duration_ticks: None,
        tracks: Vec::new(),
        first_cluster_offset: None,
        cues_offset: None,
        attachments_offset: None,
        cover_art: None,
    };

    let mut seeks: Vec<(u32, u64)> = Vec::new();
    let mut pos = seg_data_start;
    let mut has_info = false;
    let mut has_tracks = false;

    for _ in 0..MAX_HEADER_SCAN_ELEMS {
        if pos >= seg_end {
            break;
        }
        let Some((id, body_off, size, unknown)) = read_elem_header(reader, pos) else {
            break;
        };
        if id == ID_CLUSTER {
            parsed.first_cluster_offset = Some(pos);
            break;
        }
        if unknown {
            break;
        }
        let next_pos = body_off.saturating_add(size).min(seg_end);
        match id {
            ID_SEEK_HEAD if size <= MAX_META_ELEM_BYTES => {
                if let Some(buf) = read_exact_bounded(reader, body_off, size as usize) {
                    parse_seek_head(&buf, seg_data_start, &mut seeks);
                }
            }
            ID_INFO if size <= MAX_META_ELEM_BYTES => {
                if let Some(buf) = read_exact_bounded(reader, body_off, size as usize) {
                    parse_info(
                        &buf,
                        &mut parsed.timestamp_scale_ns,
                        &mut parsed.duration_ticks,
                    );
                    has_info = true;
                }
            }
            ID_TRACKS if size <= MAX_META_ELEM_BYTES => {
                if let Some(buf) = read_exact_bounded(reader, body_off, size as usize) {
                    parse_tracks(&buf, &mut parsed.tracks);
                    has_tracks = !parsed.tracks.is_empty();
                }
            }
            ID_CUES => parsed.cues_offset = Some(pos),
            ID_ATTACHMENTS => {
                parsed.attachments_offset = Some(pos);
                if want_cover
                    && parsed.cover_art.is_none()
                    && size <= MAX_ATTACHMENTS_BYTES
                    && let Some(buf) = read_exact_bounded(reader, body_off, size as usize)
                {
                    parsed.cover_art = parse_cover_art(&buf);
                }
            }
            _ => {}
        }
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    // Follow SeekHead entries for any metadata elements stored at the end of the file
    // (common for Cues, Attachments, and occasionally Info/Tracks).
    for &(target_id, target_off) in &seeks {
        if target_off >= seg_end {
            continue;
        }
        match target_id {
            ID_INFO if !has_info => {
                if let Some((id, body_off, size, false)) = read_elem_header(reader, target_off)
                    && id == ID_INFO
                    && size <= MAX_META_ELEM_BYTES
                    && let Some(buf) = read_exact_bounded(reader, body_off, size as usize)
                {
                    parse_info(
                        &buf,
                        &mut parsed.timestamp_scale_ns,
                        &mut parsed.duration_ticks,
                    );
                    has_info = true;
                }
            }
            ID_TRACKS if !has_tracks => {
                if let Some((id, body_off, size, false)) = read_elem_header(reader, target_off)
                    && id == ID_TRACKS
                    && size <= MAX_META_ELEM_BYTES
                    && let Some(buf) = read_exact_bounded(reader, body_off, size as usize)
                {
                    parse_tracks(&buf, &mut parsed.tracks);
                    has_tracks = !parsed.tracks.is_empty();
                }
            }
            ID_CUES if parsed.cues_offset.is_none() => {
                parsed.cues_offset = Some(target_off);
            }
            ID_ATTACHMENTS if want_cover && parsed.cover_art.is_none() => {
                parsed.attachments_offset = Some(target_off);
                if let Some((id, body_off, size, false)) = read_elem_header(reader, target_off)
                    && id == ID_ATTACHMENTS
                    && size <= MAX_ATTACHMENTS_BYTES
                    && let Some(buf) = read_exact_bounded(reader, body_off, size as usize)
                {
                    parsed.cover_art = parse_cover_art(&buf);
                }
            }
            _ => {}
        }
    }

    Some(parsed)
}

/// Inspects a Matroska (`.mkv` / `.webm`) entry's header for duration, dimensions,
/// codecs, remuxability, and embedded cover art without scanning the media payload.
pub fn inspect_mkv(reader: &dyn ReadAt) -> Option<MkvInfo> {
    let hdr = parse_mkv_header(reader, true)?;
    Some(hdr.to_info())
}

/* ------------------------- Cues lookup (for thumbs) ---------------------- */

fn find_middle_cluster_offset(
    reader: &dyn ReadAt,
    hdr: &ParsedMkvHeader,
    video_track: u64,
) -> Option<u64> {
    let cues_off = hdr.cues_offset?;
    let duration_ticks = hdr.duration_ticks.filter(|d| d.is_finite() && *d > 0.0)?;
    let (id, body_off, size, unknown) = read_elem_header(reader, cues_off)?;
    if id != ID_CUES || unknown || size == 0 || size > MAX_META_ELEM_BYTES {
        return None;
    }
    let buf = read_exact_bounded(reader, body_off, size as usize)?;
    let target_tick = (duration_ticks * 0.5) as u64;
    let mut best: Option<(u64, u64)> = None; // (distance, abs_cluster_offset)
    let mut c = SliceCursor::new(&buf);
    let mut points = 0usize;
    while c.remaining() > 0 && points < 50_000 {
        let Some((pid, pdata)) = c.read_element() else {
            break;
        };
        if pid != ID_CUE_POINT {
            continue;
        }
        points += 1;
        let mut cue_time: Option<u64> = None;
        let mut cluster_pos: Option<u64> = None;
        let mut pc = SliceCursor::new(pdata);
        while pc.remaining() > 0 {
            let Some((cid, cdata)) = pc.read_element() else {
                break;
            };
            match cid {
                ID_CUE_TIME => cue_time = ebml_uint(cdata),
                ID_CUE_TRACK_POSITIONS => {
                    let mut track = None;
                    let mut cpos = None;
                    let mut tc = SliceCursor::new(cdata);
                    while tc.remaining() > 0 {
                        let Some((tid, tdata)) = tc.read_element() else {
                            break;
                        };
                        match tid {
                            ID_CUE_TRACK => track = ebml_uint(tdata),
                            ID_CUE_CLUSTER_POSITION => cpos = ebml_uint(tdata),
                            _ => {}
                        }
                    }
                    if (track == Some(video_track) || cluster_pos.is_none())
                        && let Some(rel) = cpos
                    {
                        cluster_pos = Some(rel);
                    }
                }
                _ => {}
            }
        }
        if let (Some(t), Some(rel)) = (cue_time, cluster_pos)
            && let Some(abs) = hdr.segment_data_start.checked_add(rel)
            && abs < hdr.segment_end
        {
            let dist = t.abs_diff(target_tick);
            if best.is_none_or(|(bd, _)| dist < bd) {
                best = Some((dist, abs));
            }
        }
    }
    best.map(|(_, off)| off)
}

/* -------------------------- block & lace demux --------------------------- */

struct DemuxSample {
    pts_ms: i64,
    keyframe: bool,
    data: Vec<u8>,
}

fn unpack_block_frames(payload: &[u8], lacing: u8) -> Option<Vec<&[u8]>> {
    match lacing {
        0 => Some(vec![payload]),
        // Xiph lacing
        1 => {
            let frame_count = usize::from(*payload.first()?) + 1;
            let mut pos = 1usize;
            let mut sizes = Vec::with_capacity(frame_count);
            let mut sum = 0usize;
            for _ in 0..(frame_count - 1) {
                let mut sz = 0usize;
                loop {
                    let b = *payload.get(pos)?;
                    pos += 1;
                    sz = sz.checked_add(usize::from(b))?;
                    if b < 255 {
                        break;
                    }
                }
                sum = sum.checked_add(sz)?;
                sizes.push(sz);
            }
            let data = payload.get(pos..)?;
            if sum > data.len() {
                return None;
            }
            sizes.push(data.len() - sum);
            let mut out = Vec::with_capacity(frame_count);
            let mut off = 0usize;
            for sz in sizes {
                out.push(data.get(off..off + sz)?);
                off += sz;
            }
            Some(out)
        }
        // Fixed-size lacing
        2 => {
            let frame_count = usize::from(*payload.first()?) + 1;
            let data = payload.get(1..)?;
            if frame_count == 0 || data.len() % frame_count != 0 {
                return None;
            }
            let each = data.len() / frame_count;
            Some(data.chunks_exact(each).collect())
        }
        // EBML lacing
        3 => {
            let frame_count = usize::from(*payload.first()?) + 1;
            let mut c = SliceCursor::new(payload.get(1..)?);
            let mut sizes = Vec::with_capacity(frame_count);
            let (first_sz, unknown) = c.read_vint()?;
            if unknown {
                return None;
            }
            let mut cur = usize::try_from(first_sz).ok()?;
            let mut sum = cur;
            sizes.push(cur);
            for _ in 1..(frame_count - 1) {
                let delta = c.read_svint()?;
                let next = i64::try_from(cur).ok()?.checked_add(delta)?;
                if next < 0 {
                    return None;
                }
                cur = usize::try_from(next).ok()?;
                sum = sum.checked_add(cur)?;
                sizes.push(cur);
            }
            let data = payload.get(1 + c.pos..)?;
            if sum > data.len() {
                return None;
            }
            sizes.push(data.len() - sum);
            let mut out = Vec::with_capacity(frame_count);
            let mut off = 0usize;
            for sz in sizes {
                out.push(data.get(off..off + sz)?);
                off += sz;
            }
            Some(out)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_block(
    block: &[u8],
    cluster_ts_ticks: i64,
    scale_ns: u64,
    is_simple: bool,
    group_keyframe: bool,
    video_track: &TrackMeta,
    audio_track: Option<&TrackMeta>,
    video_samples: &mut Vec<DemuxSample>,
    audio_samples: &mut Vec<DemuxSample>,
    max_samples: usize,
) {
    if video_samples.len() + audio_samples.len() >= max_samples {
        return;
    }
    let mut c = SliceCursor::new(block);
    let Some((track_num, unknown)) = c.read_vint() else {
        return;
    };
    if unknown {
        return;
    }
    let is_video = track_num == video_track.number;
    let is_audio = audio_track.is_some_and(|a| a.number == track_num);
    if !is_video && !is_audio {
        return;
    }
    let Some(hdr_rest) = block.get(c.pos..c.pos + 3) else {
        return;
    };
    let rel_ts = i16::from_be_bytes([hdr_rest[0], hdr_rest[1]]);
    let flags = hdr_rest[2];
    let keyframe = if is_simple {
        (flags & 0x80) != 0
    } else {
        group_keyframe
    };
    let lacing = (flags >> 1) & 0x03;
    let payload = match block.get(c.pos + 3..) {
        Some(p) if !p.is_empty() => p,
        _ => return,
    };
    let Some(frames) = unpack_block_frames(payload, lacing) else {
        return;
    };

    let ticks = cluster_ts_ticks.saturating_add(i64::from(rel_ts));
    let base_pts_ms = ((i128::from(ticks) * i128::from(scale_ns)) / 1_000_000) as i64;
    let track = if is_video {
        video_track
    } else if let Some(a) = audio_track {
        a
    } else {
        return;
    };
    let frame_step_ms = track
        .default_duration_ns
        .map(|ns| (ns / 1_000_000) as i64)
        .unwrap_or(0);

    let target_vec = if is_video {
        video_samples
    } else {
        audio_samples
    };
    for (i, frame) in frames.into_iter().enumerate() {
        if frame.is_empty() {
            continue;
        }
        let mut data = Vec::with_capacity(track.header_strip.len() + frame.len());
        data.extend_from_slice(&track.header_strip);
        data.extend_from_slice(frame);
        let pts_ms = base_pts_ms.saturating_add(frame_step_ms.saturating_mul(i as i64));
        target_vec.push(DemuxSample {
            pts_ms,
            keyframe: keyframe && i == 0,
            data,
        });
    }
}

/* ----------------------------- MP4 muxing -------------------------------- */

fn mp4_box(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(body.len().saturating_add(8)).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(body.len() + 8);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(body);
    out
}

fn mp4_full_box(tag: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(4 + body.len());
    full.push(version);
    full.push(((flags >> 16) & 0xFF) as u8);
    full.push(((flags >> 8) & 0xFF) as u8);
    full.push((flags & 0xFF) as u8);
    full.extend_from_slice(body);
    mp4_box(tag, &full)
}

fn encode_esds_len(out: &mut Vec<u8>, len: usize) {
    let mut stack = [0u8; 4];
    let mut n = 0usize;
    let mut v = len;
    loop {
        stack[n] = (v & 0x7F) as u8;
        n += 1;
        v >>= 7;
        if v == 0 || n == 4 {
            break;
        }
    }
    for i in (0..n).rev() {
        let mut b = stack[i];
        if i > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

fn build_esds(object_type: u8, dec_specific: Option<&[u8]>) -> Vec<u8> {
    let mut dsi = Vec::new();
    if let Some(cfg) = dec_specific.filter(|c| !c.is_empty()) {
        dsi.push(0x05); // DecSpecificInfoTag
        encode_esds_len(&mut dsi, cfg.len());
        dsi.extend_from_slice(cfg);
    }
    let mut dcd_body = Vec::with_capacity(13 + dsi.len());
    dcd_body.push(object_type);
    dcd_body.push(0x15); // streamType = audio (5 << 2 | 1)
    dcd_body.extend_from_slice(&[0x00, 0x00, 0x00]); // bufferSizeDB
    dcd_body.extend_from_slice(&256_000u32.to_be_bytes()); // maxBitrate
    dcd_body.extend_from_slice(&128_000u32.to_be_bytes()); // avgBitrate
    dcd_body.extend_from_slice(&dsi);

    let mut dcd = Vec::with_capacity(5 + dcd_body.len());
    dcd.push(0x04); // DecoderConfigDescrTag
    encode_esds_len(&mut dcd, dcd_body.len());
    dcd.extend_from_slice(&dcd_body);

    let sl = [0x06, 0x01, 0x02]; // SLConfigDescrTag
    let mut es_body = Vec::with_capacity(3 + dcd.len() + sl.len());
    es_body.extend_from_slice(&[0x00, 0x02, 0x00]); // ES_ID=2, flags=0
    es_body.extend_from_slice(&dcd);
    es_body.extend_from_slice(&sl);

    let mut es = Vec::with_capacity(5 + es_body.len());
    es.push(0x03); // ES_DescrTag
    encode_esds_len(&mut es, es_body.len());
    es.extend_from_slice(&es_body);
    mp4_full_box(b"esds", 0, 0, &es)
}

fn aac_sr_index(sr: u32) -> u8 {
    const RATES: [u32; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    RATES
        .iter()
        .enumerate()
        .min_by_key(|&(_, &r)| r.abs_diff(sr))
        .map_or(3, |(i, _)| i as u8)
}

fn build_video_stsd(track: &TrackMeta, codec: VideoCodec) -> Vec<u8> {
    let w = (if track.pixel_width > 0 {
        track.pixel_width
    } else {
        track.display_width
    })
    .clamp(1, u32::from(u16::MAX)) as u16;
    let h = (if track.pixel_height > 0 {
        track.pixel_height
    } else {
        track.display_height
    })
    .clamp(1, u32::from(u16::MAX)) as u16;

    // 78-byte VisualSampleEntry fixed header.
    let mut entry = vec![0u8; 78];
    entry[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry[24..26].copy_from_slice(&w.to_be_bytes());
    entry[26..28].copy_from_slice(&h.to_be_bytes());
    entry[28..32].copy_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72 dpi
    entry[32..36].copy_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72 dpi
    entry[40..42].copy_from_slice(&1u16.to_be_bytes()); // frame_count
    entry[74..76].copy_from_slice(&0x0018u16.to_be_bytes()); // depth = 24
    entry[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1

    let fourcc: &[u8; 4] = match codec {
        VideoCodec::Avc => {
            entry.extend_from_slice(&mp4_box(b"avcC", &track.codec_private));
            b"avc1"
        }
        VideoCodec::Hevc => {
            entry.extend_from_slice(&mp4_box(b"hvcC", &track.codec_private));
            b"hvc1"
        }
        VideoCodec::Av1 => {
            entry.extend_from_slice(&mp4_box(b"av1C", &track.codec_private));
            b"av01"
        }
        VideoCodec::Vp9 => {
            let mut profile = 0u8;
            let mut level = 31u8;
            let mut bit_depth = 8u8;
            let mut chroma = 1u8;
            // Parse Matroska VP9 CodecPrivate feature TLVs (ID 1B, len 1B, val).
            let mut i = 0usize;
            while i + 2 <= track.codec_private.len() {
                let fid = track.codec_private[i];
                let flen = usize::from(track.codec_private[i + 1]);
                if i + 2 + flen > track.codec_private.len() {
                    break;
                }
                if flen == 1 {
                    let val = track.codec_private[i + 2];
                    match fid {
                        1 => profile = val,
                        2 => level = val,
                        3 => bit_depth = val,
                        4 => chroma = val,
                        _ => {}
                    }
                }
                i += 2 + flen;
            }
            let vpcc_body = [
                profile,
                level,
                (bit_depth << 4) | ((chroma & 0x07) << 1),
                1, // colourPrimaries BT.709
                1, // transferCharacteristics BT.709
                1, // matrixCoefficients BT.709
                0,
                0, // codecInitializationDataSize = 0
            ];
            entry.extend_from_slice(&mp4_full_box(b"vpcC", 1, 0, &vpcc_body));
            b"vp09"
        }
    };
    let sample_entry = mp4_box(fourcc, &entry);
    let mut body = Vec::with_capacity(4 + sample_entry.len());
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&sample_entry);
    mp4_full_box(b"stsd", 0, 0, &body)
}

fn build_audio_stsd(track: &TrackMeta, codec: AudioCodec) -> Vec<u8> {
    let sr = match codec {
        AudioCodec::Opus => 48_000u32,
        _ => (track.sample_rate.round() as u32).clamp(8_000, 192_000),
    };
    let ch = (track.channels.clamp(1, 8)) as u16;
    let mut entry = vec![0u8; 28];
    entry[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry[16..18].copy_from_slice(&ch.to_be_bytes());
    entry[18..20].copy_from_slice(&16u16.to_be_bytes()); // sample_size
    let sr_fixed = if sr <= u32::from(u16::MAX) {
        sr << 16
    } else {
        48_000u32 << 16
    };
    entry[24..28].copy_from_slice(&sr_fixed.to_be_bytes());

    let fourcc: &[u8; 4] = match codec {
        AudioCodec::Aac => {
            let asc = if !track.codec_private.is_empty() {
                track.codec_private.clone()
            } else {
                let idx = aac_sr_index(sr);
                let w = ((2u16) << 11) | (u16::from(idx) << 7) | ((ch & 0x0F) << 3);
                w.to_be_bytes().to_vec()
            };
            entry.extend_from_slice(&build_esds(0x40, Some(&asc)));
            b"mp4a"
        }
        AudioCodec::Mp3 => {
            let obj = if sr < 32_000 { 0x69 } else { 0x6B };
            entry.extend_from_slice(&build_esds(obj, None));
            b"mp4a"
        }
        AudioCodec::Opus => {
            // Convert Matroska OpusHead (little-endian) to MP4 dOps (big-endian).
            let p = &track.codec_private;
            let mut dops = Vec::with_capacity(11 + p.len().saturating_sub(19));
            dops.push(0); // version
            dops.push(p.get(9).copied().unwrap_or(ch as u8)); // OutputChannelCount
            let pre_skip = u16::from_le_bytes([
                p.get(10).copied().unwrap_or(0),
                p.get(11).copied().unwrap_or(0),
            ]);
            dops.extend_from_slice(&pre_skip.to_be_bytes());
            let in_sr = u32::from_le_bytes([
                p.get(12).copied().unwrap_or(0),
                p.get(13).copied().unwrap_or(0),
                p.get(14).copied().unwrap_or(0),
                p.get(15).copied().unwrap_or(0),
            ]);
            dops.extend_from_slice(&in_sr.to_be_bytes());
            let gain = i16::from_le_bytes([
                p.get(16).copied().unwrap_or(0),
                p.get(17).copied().unwrap_or(0),
            ]);
            dops.extend_from_slice(&gain.to_be_bytes());
            let fam = p.get(18).copied().unwrap_or(0);
            dops.push(fam);
            if fam != 0 && p.len() > 19 {
                dops.extend_from_slice(&p[19..]);
            }
            entry.extend_from_slice(&mp4_box(b"dOps", &dops));
            b"Opus"
        }
        AudioCodec::Ac3 => {
            let fscod = match sr {
                44_100 => 1u8,
                32_000 => 2u8,
                _ => 0u8,
            };
            let (acmod, lfeon) = match ch {
                1 => (1u8, 0u8),
                2 => (2, 0),
                3 => (3, 0),
                4 => (6, 0),
                5 => (7, 0),
                _ => (7, 1),
            };
            let bits: u32 = (u32::from(fscod) << 22)
                | (8u32 << 17)
                | (u32::from(acmod) << 11)
                | (u32::from(lfeon) << 10)
                | (10u32 << 5);
            let dac3 = [(bits >> 16) as u8, (bits >> 8) as u8, bits as u8];
            entry.extend_from_slice(&mp4_box(b"dac3", &dac3));
            b"ac-3"
        }
        AudioCodec::Eac3 => {
            let fscod = match sr {
                44_100 => 1u8,
                32_000 => 2u8,
                _ => 0u8,
            };
            let (acmod, lfeon) = match ch {
                1 => (1u8, 0u8),
                2 => (2, 0),
                3 => (3, 0),
                4 => (6, 0),
                5 => (7, 0),
                _ => (7, 1),
            };
            let hdr: u16 = 384u16 << 3;
            let sub: u32 = (u32::from(fscod) << 22)
                | (16u32 << 17)
                | (u32::from(acmod) << 9)
                | (u32::from(lfeon) << 8);
            let dec3 = [
                (hdr >> 8) as u8,
                hdr as u8,
                (sub >> 16) as u8,
                (sub >> 8) as u8,
                sub as u8,
            ];
            entry.extend_from_slice(&mp4_box(b"dec3", &dec3));
            b"ec-3"
        }
        AudioCodec::Flac => {
            let mut blocks = track.codec_private[4..].to_vec();
            // Ensure the first STREAMINFO block is marked last if it's the only block.
            if blocks.len() == 38 {
                blocks[0] |= 0x80;
            }
            entry.extend_from_slice(&mp4_full_box(b"dfLa", 0, 0, &blocks));
            b"fLaC"
        }
    };
    let sample_entry = mp4_box(fourcc, &entry);
    let mut body = Vec::with_capacity(4 + sample_entry.len());
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&sample_entry);
    mp4_full_box(b"stsd", 0, 0, &body)
}

struct TimingTables {
    stts_deltas: Vec<u32>,
    ctts_offsets: Option<Vec<u32>>,
    duration_ms: u32,
}

/// Computes monotonic DTS deltas (`stts`) and non-negative composition offsets (`ctts`)
/// from Matroska decode-order presentation timestamps (`pts_ms`), handling both normal
/// monotonic streams and B-frame reordered streams.
fn compute_timing(samples: &[DemuxSample], fallback_delta_ms: u32) -> TimingTables {
    let n = samples.len();
    if n == 0 {
        return TimingTables {
            stts_deltas: Vec::new(),
            ctts_offsets: None,
            duration_ms: 0,
        };
    }
    let min_pts = samples.iter().map(|s| s.pts_ms).min().unwrap_or(0);
    let pts: Vec<i64> = samples.iter().map(|s| s.pts_ms - min_pts).collect();
    let monotonic = pts.windows(2).all(|w| w[1] >= w[0]);

    let (dts, ctts): (Vec<i64>, Option<Vec<u32>>) = if monotonic {
        (pts, None)
    } else {
        let mut sorted = pts.clone();
        sorted.sort_unstable();
        let max_neg = pts
            .iter()
            .zip(sorted.iter())
            .map(|(&p, &s)| (s - p).max(0))
            .max()
            .unwrap_or(0);
        let ctts_vec: Vec<u32> = pts
            .iter()
            .zip(sorted.iter())
            .map(|(&p, &s)| u32::try_from((p - s + max_neg).max(0)).unwrap_or(0))
            .collect();
        (sorted, Some(ctts_vec))
    };

    // Estimate a reasonable fallback delta from median positive step when available.
    let mut positive_steps: Vec<i64> = dts
        .windows(2)
        .map(|w| w[1] - w[0])
        .filter(|&d| d > 0 && d < 5_000)
        .collect();
    let default_delta = if !positive_steps.is_empty() {
        positive_steps.sort_unstable();
        u32::try_from(positive_steps[positive_steps.len() / 2])
            .unwrap_or(fallback_delta_ms)
            .max(1)
    } else {
        fallback_delta_ms.max(1)
    };

    let mut deltas = Vec::with_capacity(n);
    let mut total = 0u64;
    for i in 0..n {
        let d = if i + 1 < n {
            let diff = dts[i + 1] - dts[i];
            if diff > 0 && diff < 30_000 {
                diff as u32
            } else {
                default_delta
            }
        } else {
            default_delta
        };
        deltas.push(d);
        total = total.saturating_add(u64::from(d));
    }
    TimingTables {
        stts_deltas: deltas,
        ctts_offsets: ctts,
        duration_ms: u32::try_from(total).unwrap_or(u32::MAX),
    }
}

fn rle_stts(deltas: &[u32]) -> Vec<u8> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &d in deltas {
        if let Some(last) = runs.last_mut().filter(|(_, v)| *v == d) {
            last.0 += 1;
        } else {
            runs.push((1, d));
        }
    }
    let mut body = Vec::with_capacity(4 + runs.len() * 8);
    body.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (count, delta) in runs {
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&delta.to_be_bytes());
    }
    mp4_full_box(b"stts", 0, 0, &body)
}

fn rle_ctts(offsets: &[u32]) -> Vec<u8> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &o in offsets {
        if let Some(last) = runs.last_mut().filter(|(_, v)| *v == o) {
            last.0 += 1;
        } else {
            runs.push((1, o));
        }
    }
    let mut body = Vec::with_capacity(4 + runs.len() * 8);
    body.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (count, off) in runs {
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&off.to_be_bytes());
    }
    mp4_full_box(b"ctts", 0, 0, &body)
}

#[allow(clippy::too_many_arguments)]
fn build_trak(
    track_id: u32,
    is_video: bool,
    width: u32,
    height: u32,
    stsd: &[u8],
    timing: &TimingTables,
    samples: &[DemuxSample],
    chunk_offset: u32,
) -> Vec<u8> {
    // tkhd (version 0, flags = 3: enabled + in_movie).
    let mut tkhd = vec![0u8; 80];
    tkhd[8..12].copy_from_slice(&track_id.to_be_bytes());
    tkhd[16..20].copy_from_slice(&timing.duration_ms.to_be_bytes());
    if !is_video {
        tkhd[32..34].copy_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    }
    // Identity matrix [0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000]
    tkhd[36..40].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    tkhd[52..56].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    tkhd[68..72].copy_from_slice(&0x4000_0000u32.to_be_bytes());
    if is_video {
        tkhd[72..76].copy_from_slice(&(width.min(u32::from(u16::MAX)) << 16).to_be_bytes());
        tkhd[76..80].copy_from_slice(&(height.min(u32::from(u16::MAX)) << 16).to_be_bytes());
    }
    let tkhd_box = mp4_full_box(b"tkhd", 0, 3, &tkhd);

    // mdhd (version 0, timescale = 1000).
    let mut mdhd = vec![0u8; 20];
    mdhd[8..12].copy_from_slice(&1000u32.to_be_bytes());
    mdhd[12..16].copy_from_slice(&timing.duration_ms.to_be_bytes());
    mdhd[16..18].copy_from_slice(&0x55C4u16.to_be_bytes()); // language = "und"
    let mdhd_box = mp4_full_box(b"mdhd", 0, 0, &mdhd);

    // hdlr
    let mut hdlr = vec![0u8; 21];
    hdlr[4..8].copy_from_slice(if is_video { b"vide" } else { b"soun" });
    hdlr[20] = 0; // null-terminated empty name
    let hdlr_box = mp4_full_box(b"hdlr", 0, 0, &hdlr);

    // vmhd / smhd
    let media_hdr = if is_video {
        mp4_full_box(b"vmhd", 0, 1, &[0u8; 8])
    } else {
        mp4_full_box(b"smhd", 0, 0, &[0u8; 4])
    };

    // dinf -> dref -> url (self-contained)
    let url_box = mp4_full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url_box);
    let dinf_box = mp4_box(b"dinf", &mp4_full_box(b"dref", 0, 0, &dref_body));

    // stts, optional ctts, optional stss (keyframes for video).
    let stts_box = rle_stts(&timing.stts_deltas);
    let ctts_box = timing.ctts_offsets.as_deref().map(rle_ctts);
    let stss_box = if is_video {
        let keys: Vec<u32> = samples
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.keyframe.then_some(i as u32 + 1))
            .collect();
        if !keys.is_empty() && keys.len() < samples.len() {
            let mut body = Vec::with_capacity(4 + keys.len() * 4);
            body.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for k in keys {
                body.extend_from_slice(&k.to_be_bytes());
            }
            Some(mp4_full_box(b"stss", 0, 0, &body))
        } else {
            None
        }
    } else {
        None
    };

    // stsc: 1 contiguous chunk holding all samples of this track.
    let mut stsc_body = Vec::with_capacity(16);
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes()); // first_chunk = 1
    stsc_body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index = 1
    let stsc_box = mp4_full_box(b"stsc", 0, 0, &stsc_body);

    // stsz
    let mut stsz_body = Vec::with_capacity(8 + samples.len() * 4);
    stsz_body.extend_from_slice(&0u32.to_be_bytes()); // variable sizes
    stsz_body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    for s in samples {
        stsz_body.extend_from_slice(&(s.data.len() as u32).to_be_bytes());
    }
    let stsz_box = mp4_full_box(b"stsz", 0, 0, &stsz_body);

    // stco: 1 chunk offset.
    let mut stco_body = Vec::with_capacity(8);
    stco_body.extend_from_slice(&1u32.to_be_bytes());
    stco_body.extend_from_slice(&chunk_offset.to_be_bytes());
    let stco_box = mp4_full_box(b"stco", 0, 0, &stco_body);

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(stsd);
    stbl_body.extend_from_slice(&stts_box);
    if let Some(c) = ctts_box {
        stbl_body.extend_from_slice(&c);
    }
    if let Some(s) = stss_box {
        stbl_body.extend_from_slice(&s);
    }
    stbl_body.extend_from_slice(&stsc_box);
    stbl_body.extend_from_slice(&stsz_box);
    stbl_body.extend_from_slice(&stco_box);
    let stbl_box = mp4_box(b"stbl", &stbl_body);

    let mut minf_body = Vec::new();
    minf_body.extend_from_slice(&media_hdr);
    minf_body.extend_from_slice(&dinf_box);
    minf_body.extend_from_slice(&stbl_box);
    let minf_box = mp4_box(b"minf", &minf_body);

    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd_box);
    mdia_body.extend_from_slice(&hdlr_box);
    mdia_body.extend_from_slice(&minf_box);
    let mdia_box = mp4_box(b"mdia", &mdia_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd_box);
    trak_body.extend_from_slice(&mdia_box);
    mp4_box(b"trak", &trak_body)
}

fn assemble_mp4(
    v_track: &TrackMeta,
    v_codec: VideoCodec,
    v_samples: &[DemuxSample],
    a_track: Option<(&TrackMeta, AudioCodec)>,
    a_samples: &[DemuxSample],
) -> Option<(Vec<u8>, f64)> {
    if v_samples.is_empty() {
        return None;
    }
    let v_fallback = v_track
        .default_duration_ns
        .map(|ns| (ns / 1_000_000) as u32)
        .unwrap_or(33)
        .max(1);
    let v_timing = compute_timing(v_samples, v_fallback);
    let a_timing = a_track.filter(|_| !a_samples.is_empty()).map(|(at, _)| {
        let fb = at
            .default_duration_ns
            .map(|ns| (ns / 1_000_000) as u32)
            .unwrap_or(21)
            .max(1);
        compute_timing(a_samples, fb)
    });

    let movie_duration_ms = v_timing
        .duration_ms
        .max(a_timing.as_ref().map_or(0, |t| t.duration_ms));

    // ftyp
    let mut ftyp_body = Vec::with_capacity(24);
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&512u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(b"iso2");
    ftyp_body.extend_from_slice(match v_codec {
        VideoCodec::Hevc => b"hvc1",
        VideoCodec::Av1 => b"av01",
        VideoCodec::Vp9 => b"vp09",
        VideoCodec::Avc => b"avc1",
    });
    ftyp_body.extend_from_slice(b"mp41");
    let ftyp = mp4_box(b"ftyp", &ftyp_body);

    // mvhd (version 0, timescale = 1000).
    let mut mvhd = vec![0u8; 96];
    mvhd[8..12].copy_from_slice(&1000u32.to_be_bytes());
    mvhd[12..16].copy_from_slice(&movie_duration_ms.to_be_bytes());
    mvhd[16..20].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // rate = 1.0
    mvhd[20..22].copy_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    mvhd[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    mvhd[48..52].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    mvhd[64..68].copy_from_slice(&0x4000_0000u32.to_be_bytes());
    let next_track_id: u32 = if a_timing.is_some() { 3 } else { 2 };
    mvhd[92..96].copy_from_slice(&next_track_id.to_be_bytes());
    let mvhd_box = mp4_full_box(b"mvhd", 0, 0, &mvhd);

    let v_stsd = build_video_stsd(v_track, v_codec);
    let a_stsd = a_track.map(|(at, ac)| build_audio_stsd(at, ac));

    let v_width = if v_track.pixel_width > 0 {
        v_track.pixel_width
    } else {
        v_track.display_width
    };
    let v_height = if v_track.pixel_height > 0 {
        v_track.pixel_height
    } else {
        v_track.display_height
    };

    let v_mdat_len: usize = v_samples.iter().map(|s| s.data.len()).sum();
    let a_mdat_len: usize = if a_timing.is_some() {
        a_samples.iter().map(|s| s.data.len()).sum()
    } else {
        0
    };

    // Build moov once with placeholder offsets (0) to learn its exact byte length, then
    // rebuild with final `mdat` offsets (exact to the byte, fast-start layout).
    let build_moov = |v_off: u32, a_off: u32| {
        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&mvhd_box);
        moov_body.extend_from_slice(&build_trak(
            1, true, v_width, v_height, &v_stsd, &v_timing, v_samples, v_off,
        ));
        if let (Some(at), Some(stsd)) = (&a_timing, &a_stsd) {
            moov_body.extend_from_slice(&build_trak(2, false, 0, 0, stsd, at, a_samples, a_off));
        }
        mp4_box(b"moov", &moov_body)
    };

    let moov_len = build_moov(0, 0).len();
    let mdat_header_start = ftyp.len().checked_add(moov_len)?;
    let v_chunk_off = u32::try_from(mdat_header_start.checked_add(8)?).ok()?;
    let a_chunk_off =
        u32::try_from(usize::try_from(v_chunk_off).ok()?.checked_add(v_mdat_len)?).ok()?;
    let mdat_total =
        u32::try_from(8usize.checked_add(v_mdat_len)?.checked_add(a_mdat_len)?).ok()?;

    let moov = build_moov(v_chunk_off, a_chunk_off);
    let mut mp4 = Vec::with_capacity(ftyp.len() + moov.len() + mdat_total as usize);
    mp4.extend_from_slice(&ftyp);
    mp4.extend_from_slice(&moov);
    mp4.extend_from_slice(&mdat_total.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    for s in v_samples {
        mp4.extend_from_slice(&s.data);
    }
    if a_timing.is_some() {
        for s in a_samples {
            mp4.extend_from_slice(&s.data);
        }
    }
    Some((mp4, f64::from(movie_duration_ms) / 1000.0))
}

/* ----------------------------- public remux ------------------------------ */

/// Remuxes a bounded clip of a Matroska (`.mkv` / `.webm`) entry into a fast-start
/// ISO BMFF MP4 buffer in memory so webviews without native Matroska support can play
/// it and extract thumbnails using the OS's hardware codecs.
///
/// Returns `None` when the file is not a valid Matroska stream, its primary video track
/// uses a codec that cannot be placed in MP4 (e.g. MPEG-2), or no decodable video frames
/// were found within the read budget.
pub fn remux_mkv_preview(reader: &dyn ReadAt, opts: &MkvRemuxOptions) -> Option<MkvPreviewMp4> {
    let hdr = parse_mkv_header(reader, false)?;
    let v_track = hdr.primary_video()?;
    let v_codec = v_track.video_codec()?;
    let a_track = hdr
        .primary_audio()
        .and_then(|t| t.audio_codec().map(|c| (t, c)));

    let start_cluster = if opts.seek_middle_for_thumbnail && reader.len() > opts.max_input_bytes {
        find_middle_cluster_offset(reader, &hdr, v_track.number).or(hdr.first_cluster_offset)
    } else {
        hdr.first_cluster_offset
    }?;

    let mut video_samples: Vec<DemuxSample> = Vec::new();
    let mut audio_samples: Vec<DemuxSample> = Vec::new();
    let mut pos = start_cluster;
    let mut bytes_read = 0u64;
    let mut first_pts_ms: Option<i64> = None;
    let mut truncated = false;
    let mut clusters_seen = 0usize;

    while pos < hdr.segment_end
        && bytes_read < opts.max_input_bytes
        && video_samples.len() + audio_samples.len() < opts.max_samples
        && clusters_seen < 4096
    {
        let Some((id, body_off, size, unknown)) = read_elem_header(reader, pos) else {
            break;
        };
        if id != ID_CLUSTER {
            if unknown {
                break;
            }
            let next = body_off.saturating_add(size).min(hdr.segment_end);
            if next <= pos {
                break;
            }
            pos = next;
            continue;
        }
        clusters_seen += 1;
        let budget_left = opts.max_input_bytes.saturating_sub(bytes_read);
        let avail = hdr.segment_end.saturating_sub(body_off);
        let read_len = if unknown {
            avail.min(budget_left).min(MAX_CLUSTER_READ_BYTES)
        } else {
            size.min(avail).min(budget_left).min(MAX_CLUSTER_READ_BYTES)
        };
        if read_len == 0 {
            truncated = true;
            break;
        }
        let Some(cluster_buf) = read_exact_bounded(reader, body_off, read_len as usize) else {
            break;
        };
        bytes_read = bytes_read.saturating_add(cluster_buf.len() as u64);

        let mut cluster_ts_ticks = 0i64;
        let mut cc = SliceCursor::new(&cluster_buf);
        while cc.remaining() > 0 && video_samples.len() + audio_samples.len() < opts.max_samples {
            let Some((cid, cdata)) = cc.read_element() else {
                break;
            };
            match cid {
                ID_CLUSTER_TIMESTAMP => {
                    cluster_ts_ticks = ebml_uint(cdata)
                        .and_then(|v| i64::try_from(v).ok())
                        .unwrap_or(0);
                }
                ID_SIMPLE_BLOCK => {
                    ingest_block(
                        cdata,
                        cluster_ts_ticks,
                        hdr.timestamp_scale_ns,
                        true,
                        false,
                        v_track,
                        a_track.map(|(t, _)| t),
                        &mut video_samples,
                        &mut audio_samples,
                        opts.max_samples,
                    );
                }
                ID_BLOCK_GROUP => {
                    let mut block_bytes: Option<&[u8]> = None;
                    let mut has_ref = false;
                    let mut gc = SliceCursor::new(cdata);
                    while gc.remaining() > 0 {
                        let Some((gid, gdata)) = gc.read_element() else {
                            break;
                        };
                        match gid {
                            ID_BLOCK => block_bytes = Some(gdata),
                            ID_REFERENCE_BLOCK => has_ref = true,
                            _ => {}
                        }
                    }
                    if let Some(bb) = block_bytes {
                        ingest_block(
                            bb,
                            cluster_ts_ticks,
                            hdr.timestamp_scale_ns,
                            false,
                            !has_ref,
                            v_track,
                            a_track.map(|(t, _)| t),
                            &mut video_samples,
                            &mut audio_samples,
                            opts.max_samples,
                        );
                    }
                }
                _ => {}
            }
        }

        if let Some(first) = video_samples.first() {
            let base = *first_pts_ms.get_or_insert(first.pts_ms);
            if let Some(last) = video_samples.last()
                && last.pts_ms.saturating_sub(base) >= opts.max_duration_ms as i64
            {
                truncated = true;
                break;
            }
        }

        if unknown || (read_len < size) {
            truncated = true;
            break;
        }
        let next = body_off.saturating_add(size).min(hdr.segment_end);
        if next <= pos {
            break;
        }
        pos = next;
    }

    if pos < hdr.segment_end {
        truncated = true;
    }

    // Trim leading non-keyframes so playback always begins cleanly on an IDR/keyframe.
    if let Some(first_key) = video_samples.iter().position(|s| s.keyframe)
        && first_key > 0
    {
        video_samples.drain(..first_key);
    }
    if video_samples.is_empty() {
        return None;
    }
    // Keep audio aligned with the retained video window.
    if let Some(v_start) = video_samples.iter().map(|s| s.pts_ms).min() {
        audio_samples.retain(|a| a.pts_ms >= v_start.saturating_sub(100));
    }

    let (mp4_bytes, clip_duration_sec) =
        assemble_mp4(v_track, v_codec, &video_samples, a_track, &audio_samples)?;
    let info = hdr.to_info();
    Some(MkvPreviewMp4 {
        mp4_bytes,
        info,
        truncated,
        clip_duration_sec,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ebml_vint_size(n: usize) -> Vec<u8> {
        if n < 0x7F {
            vec![(n as u8) | 0x80]
        } else if n < 0x3FFF {
            let v = (n as u16) | 0x4000;
            v.to_be_bytes().to_vec()
        } else {
            let v = (n as u32) | 0x1000_0000;
            v.to_be_bytes().to_vec()
        }
    }

    fn elem(id: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(id.len() + 4 + payload.len());
        v.extend_from_slice(id);
        v.extend_from_slice(&ebml_vint_size(payload.len()));
        v.extend_from_slice(payload);
        v
    }

    fn synthetic_mkv(video_codec: &str, video_priv: &[u8], audio_codec: Option<&str>) -> Vec<u8> {
        let mut ebml_hdr = Vec::new();
        ebml_hdr.extend_from_slice(&elem(&[0x42, 0x82], b"matroska"));
        let ebml = elem(&[0x1A, 0x45, 0xDF, 0xA3], &ebml_hdr);

        let mut info_body = Vec::new();
        info_body.extend_from_slice(&elem(&[0x2A, 0xD7, 0xB1], &1_000_000u32.to_be_bytes()));
        info_body.extend_from_slice(&elem(&[0x44, 0x89], &10_000.0f64.to_be_bytes()));
        let info = elem(&[0x15, 0x49, 0xA9, 0x66], &info_body);

        let mut v_vid = Vec::new();
        v_vid.extend_from_slice(&elem(&[0xB0], &1920u16.to_be_bytes()));
        v_vid.extend_from_slice(&elem(&[0xBA], &1080u16.to_be_bytes()));
        let mut v_entry = Vec::new();
        v_entry.extend_from_slice(&elem(&[0xD7], &[1]));
        v_entry.extend_from_slice(&elem(&[0x83], &[1]));
        v_entry.extend_from_slice(&elem(&[0x23, 0xE3, 0x83], &33_333_333u32.to_be_bytes()));
        v_entry.extend_from_slice(&elem(&[0x86], video_codec.as_bytes()));
        if !video_priv.is_empty() {
            v_entry.extend_from_slice(&elem(&[0x63, 0xA2], video_priv));
        }
        v_entry.extend_from_slice(&elem(&[0xE0], &v_vid));
        let mut tracks_body = elem(&[0xAE], &v_entry);

        if let Some(ac) = audio_codec {
            let mut a_aud = Vec::new();
            a_aud.extend_from_slice(&elem(&[0xB5], &48_000.0f32.to_be_bytes()));
            a_aud.extend_from_slice(&elem(&[0x9F], &[2]));
            let mut a_entry = Vec::new();
            a_entry.extend_from_slice(&elem(&[0xD7], &[2]));
            a_entry.extend_from_slice(&elem(&[0x83], &[2]));
            a_entry.extend_from_slice(&elem(&[0x23, 0xE3, 0x83], &21_333_333u32.to_be_bytes()));
            a_entry.extend_from_slice(&elem(&[0x86], ac.as_bytes()));
            if ac == "A_AAC" {
                a_entry.extend_from_slice(&elem(&[0x63, 0xA2], &[0x11, 0x90])); // AAC-LC 48k stereo
            }
            a_entry.extend_from_slice(&elem(&[0xE1], &a_aud));
            tracks_body.extend_from_slice(&elem(&[0xAE], &a_entry));
        }
        let tracks = elem(&[0x16, 0x54, 0xAE, 0x6B], &tracks_body);

        // Cover art attachment
        let fake_jpeg =
            b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9";
        let mut att_file = Vec::new();
        att_file.extend_from_slice(&elem(&[0x46, 0x6E], b"cover.jpg"));
        att_file.extend_from_slice(&elem(&[0x46, 0x60], b"image/jpeg"));
        att_file.extend_from_slice(&elem(&[0x46, 0x5C], fake_jpeg));
        let attachments = elem(&[0x19, 0x41, 0xA4, 0x69], &elem(&[0x61, 0xA7], &att_file));

        // Cluster with B-frame reordered video PTS (0, 120, 40, 80) + EBML-laced audio!
        let mut cluster_body = Vec::new();
        cluster_body.extend_from_slice(&elem(&[0xE7], &[0])); // timestamp = 0
        for (idx, &(pts, key)) in [(0i16, true), (120, false), (40, false), (80, false)]
            .iter()
            .enumerate()
        {
            let mut sb = vec![0x81]; // track 1
            sb.extend_from_slice(&pts.to_be_bytes());
            sb.push(if key { 0x80 } else { 0x00 });
            sb.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x65, idx as u8, 0xAA, 0xBB]);
            cluster_body.extend_from_slice(&elem(&[0xA3], &sb));
        }
        if audio_codec.is_some() {
            // Fixed-size lacing (2 frames of 6 bytes each) on track 2.
            let mut sb = vec![0x82, 0x00, 0x00, 0x84]; // track 2, ts=0, keyframe + fixed lace (0b10 << 1 = 4)
            sb.push(1); // frame_count - 1 = 1 -> 2 frames
            sb.extend_from_slice(&[0x21; 6]);
            sb.extend_from_slice(&[0x22; 6]);
            cluster_body.extend_from_slice(&elem(&[0xA3], &sb));
        }
        let cluster = elem(&[0x1F, 0x43, 0xB6, 0x75], &cluster_body);

        let mut seg_body = Vec::new();
        seg_body.extend_from_slice(&info);
        seg_body.extend_from_slice(&tracks);
        seg_body.extend_from_slice(&attachments);
        seg_body.extend_from_slice(&cluster);
        let segment = elem(&[0x18, 0x53, 0x80, 0x67], &seg_body);

        let mut out = ebml;
        out.extend_from_slice(&segment);
        out
    }

    #[test]
    fn inspect_and_remux_avc_aac_mkv_with_bframes_and_cover() {
        let avcc = [
            1u8, 0x64, 0x00, 0x28, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x28,
        ];
        let mkv = synthetic_mkv("V_MPEG4/ISO/AVC", &avcc, Some("A_AAC"));
        let info = inspect_mkv(&mkv.as_slice()).unwrap();
        assert!((info.duration_sec - 10.0).abs() < 1e-6);
        assert_eq!((info.width, info.height), (1920, 1080));
        assert_eq!(info.video_codec.as_deref(), Some("H.264"));
        assert_eq!(info.audio_codec.as_deref(), Some("AAC"));
        assert!(info.playable_preview);
        assert_eq!(info.cover_art.as_ref().map(|(m, _)| *m), Some("image/jpeg"));

        let res = remux_mkv_preview(&mkv.as_slice(), &MkvRemuxOptions::full_preview()).unwrap();
        assert!(&res.mp4_bytes[4..8] == b"ftyp");
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"moov"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"avc1"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"avcC"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"ctts"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"mp4a"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"esds"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"mdat"));
        assert!(res.clip_duration_sec > 0.1);
    }

    #[test]
    fn drops_unsupported_dts_audio_but_still_remuxes_hevc_video() {
        let hvcc = [1u8; 25];
        let mkv = synthetic_mkv("V_MPEGH/ISO/HEVC", &hvcc, Some("A_DTS"));
        let info = inspect_mkv(&mkv.as_slice()).unwrap();
        assert_eq!(info.video_codec.as_deref(), Some("HEVC"));
        assert_eq!(info.audio_codec.as_deref(), Some("DTS"));
        assert!(info.playable_preview);

        let res = remux_mkv_preview(&mkv.as_slice(), &MkvRemuxOptions::full_preview()).unwrap();
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"hvc1"));
        assert!(res.mp4_bytes.windows(4).any(|w| w == b"hvcC"));
        assert!(!res.mp4_bytes.windows(4).any(|w| w == b"soun"));
    }

    #[test]
    fn reports_metadata_for_non_mp4_video_codec_without_panicking() {
        let mkv = synthetic_mkv("V_MPEG2", &[], Some("A_AC3"));
        let info = inspect_mkv(&mkv.as_slice()).unwrap();
        assert_eq!(info.video_codec.as_deref(), Some("MPEG-2"));
        assert_eq!(info.audio_codec.as_deref(), Some("AC-3"));
        assert!(!info.playable_preview);
        assert!(remux_mkv_preview(&mkv.as_slice(), &MkvRemuxOptions::full_preview()).is_none());
    }

    #[test]
    fn corrupt_or_truncated_inputs_never_panic() {
        let avcc = [
            1u8, 0x64, 0x00, 0x28, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x28,
        ];
        let mkv = synthetic_mkv("V_MPEG4/ISO/AVC", &avcc, Some("A_AAC"));
        for cut in (0..mkv.len()).step_by(7) {
            let slice = &mkv[..cut];
            let _ = inspect_mkv(&slice);
            let _ = remux_mkv_preview(&slice, &MkvRemuxOptions::full_preview());
        }
        assert!(inspect_mkv(&b"not an mkv file at all".as_slice()).is_none());
    }

    #[test]
    fn real_ffmpeg_mkv_remuxes_to_decodable_mp4() {
        use std::process::Command;
        if Command::new("ffmpeg").arg("-version").output().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("bib-mkv-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mkv_path = dir.join("sample.mkv");
        let mp4_path = dir.join("remuxed.mp4");

        // Generate a real 2-second 320x240 H.264 (with B-frames!) + AAC MKV.
        let mk = Command::new("ffmpeg")
            .args([
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=2:size=320x240:rate=25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=2",
                "-c:v",
                "libx264",
                "-bf",
                "2",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "64k",
            ])
            .arg(&mkv_path)
            .output();
        let Ok(mk) = mk else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        if !mk.status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        let mkv_bytes = std::fs::read(&mkv_path).unwrap();
        let info = inspect_mkv(&mkv_bytes.as_slice()).expect("inspect real ffmpeg mkv");
        assert_eq!((info.width, info.height), (320, 240));
        assert_eq!(info.video_codec.as_deref(), Some("H.264"));
        assert_eq!(info.audio_codec.as_deref(), Some("AAC"));
        assert!(info.playable_preview);
        assert!(info.duration_sec > 1.5 && info.duration_sec < 2.5);

        let remuxed = remux_mkv_preview(&mkv_bytes.as_slice(), &MkvRemuxOptions::full_preview())
            .expect("remux real ffmpeg mkv");
        std::fs::write(&mp4_path, &remuxed.mp4_bytes).unwrap();

        // Decode EVERY video & audio frame of our remuxed MP4 via ffmpeg with strict error level!
        let verify = Command::new("ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(&mp4_path)
            .args(["-f", "null", "-"])
            .output()
            .expect("verify remuxed mp4");
        let stderr = String::from_utf8_lossy(&verify.stderr);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            verify.status.success() && stderr.trim().is_empty(),
            "ffmpeg reported errors decoding remuxed MP4: {stderr}"
        );
    }
}
