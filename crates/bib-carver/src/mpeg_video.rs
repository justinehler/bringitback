//! Optical disc and legacy camcorder MPEG-1 / MPEG-2 Program Stream clip
//! reassembler.
//!
//! Rescues playable recordings from unfinalized camcorder mini-DVDs
//! (`DVD-VR` / `VR_MOVIE.VRO`), damaged `VIDEO_TS` (`VTS_*.VOB`), and
//! VCD/SVCD (`MPEGAV/AVSEQ*.DAT`) images even when filesystem metadata and
//! `.IFO` indices are missing or corrupt.
//!
//! The scanner streams through a [`ReadAt`] source in bounded chunks,
//! validates MPEG-1/2 pack headers (`00 00 01 BA`) and PES packet structure,
//! extracts video dimensions/frame-rate from sequence headers (`00 00 01 B3`),
//! detects audio codecs (`AC-3`, `MP2`, `LPCM`, `DTS`) and CSS scrambling,
//! bridges small runs of scratched/zero-filled sectors, and splits recordings
//! cleanly on SCR discontinuities, program end codes (`00 00 01 B9`), or
//! resolution changes.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::reader::{ReadAt, read_full_at};
use crate::types::Confidence;
use crate::util::be16_at;

/// Standard optical disc user-data sector size (DVD / DVD-VR / ISO 9660 / UDF).
pub(crate) const DVD_SECTOR_SIZE: u64 = 2048;
/// Mode 2 Form 2 pack size used by VCD and SVCD `.DAT` streams.
pub(crate) const VCD_PACK_SIZE: u64 = 2324;
/// Raw CD-ROM Mode 2 XA sector stride in 2352-byte-sectored RIFF/CDXA `.DAT` files
/// (24-byte XA header + 2324-byte MPEG pack payload + 4-byte EDC).
const CDXA_RAW_SECTOR_SIZE: u64 = 2352;

/// Streaming read chunk size (1 MiB, a multiple of 2048).
const SCAN_CHUNK_SIZE: usize = 1 << 20;
/// Maximum bytes inspected for a single pack (covers max 64 KiB PES + headers + sector pad).
const MAX_PACK_PEEK: usize = 70 * 1024;
/// Maximum PES packets walked inside a single pack to bound hostile inputs.
const MAX_PES_PER_PACK: usize = 64;
/// Export streaming buffer size (256 KiB).
const EXPORT_CHUNK_SIZE: usize = 256 * 1024;
/// 33-bit SCR/PTS modulus at 90 kHz (~26.5 hours).
const SCR_MOD: u64 = 1u64 << 33;
/// 90 kHz clock ticks per millisecond.
const TICKS_PER_MS: u64 = 90;

/// MPEG Program Stream standard version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MpegStreamStandard {
    /// MPEG-1 Program Stream (ISO/IEC 11172-1; VCD `.DAT`, legacy `.mpg`).
    Mpeg1,
    /// MPEG-2 Program Stream (ISO/IEC 13818-1; DVD `.VOB`, DVD-VR `.VRO`, SVCD).
    Mpeg2,
}

/// Audio codec detected inside an MPEG Program Stream clip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MpegAudioCodec {
    /// Dolby Digital AC-3 (`private_stream_1`, substream `0x80..=0x87`).
    Ac3,
    /// MPEG-1/2 Audio Layer II (`0xC0..=0xDF`).
    Mp2,
    /// DVD Linear PCM (`private_stream_1`, substream `0xA0..=0xA7`).
    Lpcm,
    /// DTS Coherent Acoustics (`private_stream_1`, substream `0x88..=0x8F`).
    Dts,
    /// Audio stream present, but codec could not be identified.
    Unknown,
}

/// Classification of the optical/legacy media origin of an [`MpegClip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MpegClipSource {
    /// Camcorder / recorder `DVD-VR` (`VR_MOVIE.VRO`), with RDI packs or
    /// 2048-byte MPEG-2 PS packs without DVD-Video PCI/DSI navigation packs.
    DvdVr,
    /// Standard `VIDEO_TS` (`VTS_*.VOB`) containing DVD PCI/DSI navigation packs.
    DvdVideo,
    /// Video CD or Super Video CD (`MPEGAV/AVSEQ*.DAT`, 2324-byte packs or VCD format).
    VcdSvcd,
    /// General MPEG-1 or MPEG-2 Program Stream (`.mpg`).
    ProgramStream,
}

/// Parsed MPEG-1 or MPEG-2 Program Stream pack header (`00 00 01 BA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackHeaderInfo {
    /// Whether this pack header follows the MPEG-1 or MPEG-2 syntax.
    pub standard: MpegStreamStandard,
    /// Total pack header length in bytes (`12` for MPEG-1, `14 + stuffing` for MPEG-2).
    pub header_len: usize,
    /// 33-bit System Clock Reference base in 90 kHz ticks.
    pub scr_base: u64,
    /// 9-bit SCR extension (always `0` for MPEG-1).
    pub scr_ext: u16,
    /// 22-bit program mux rate in units of 50 bytes/second.
    pub mux_rate: u32,
}

/// A reassembled MPEG-1/2 video clip discovered on a disc or image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpegClip {
    /// Ordered `(device_offset, length)` runs that concatenate into the playable clip.
    pub segments: Vec<(u64, u64)>,
    /// Total byte size of the clip (sum of all segment lengths).
    pub size: u64,
    /// Recommended lowercase file extension (`"mpg"` or `"vob"`).
    pub extension: &'static str,
    /// MPEG-1 or MPEG-2 Program Stream standard.
    pub standard: MpegStreamStandard,
    /// Inferred optical disc or program stream source type.
    pub source_kind: MpegClipSource,
    /// Audio codec identified inside the clip, if any.
    pub audio_codec: Option<MpegAudioCodec>,
    /// Video frame width in pixels parsed from an MPEG sequence header (`00 00 01 B3`).
    pub width: Option<u16>,
    /// Video frame height in pixels parsed from an MPEG sequence header (`00 00 01 B3`).
    pub height: Option<u16>,
    /// Frame rate multiplied by 100 (for example `2997` for 29.97 fps, `2500` for 25.00 fps).
    pub fps_x100: Option<u32>,
    /// Estimated clip duration in milliseconds derived from SCR/PTS span.
    pub duration_ms: Option<u64>,
    /// Number of valid MPEG packs included in the clip.
    pub pack_count: u64,
    /// Number of scratched/unreadable zero-filled sectors skipped inside the clip.
    pub zero_gap_sectors: u64,
    /// `true` if any MPEG-2 PES packet in the clip has `PES_scrambling_control != 0`
    /// (CSS-encrypted commercial DVD).
    pub css_encrypted: bool,
    /// Structural confidence in this recovered clip.
    pub confidence: Confidence,
}

/// Configuration options for [`scan_mpeg_clips`].
#[derive(Debug, Clone)]
pub struct MpegScanOptions {
    /// First byte offset of the scan range.
    pub start_offset: u64,
    /// One past the last byte offset of the scan range (`None` = end of source).
    pub end_offset: Option<u64>,
    /// Sector alignment step used while searching for pack starts (default `2048`).
    pub sector_size: u64,
    /// Maximum consecutive non-pack sectors tolerated inside a single recording
    /// before splitting (default `32`, i.e. 64 KiB on 2048-byte media).
    pub max_gap_sectors: u64,
    /// Forward SCR jump threshold in milliseconds that splits recordings
    /// (default `3000`; any backward SCR reset also splits).
    pub scr_discontinuity_ms: u64,
    /// Minimum number of valid packs required to report a clip (default `8`).
    pub min_clip_packs: u64,
    /// Maximum number of clips returned by a scan (default `4096`).
    pub max_clips: usize,
    /// Optional cooperative cancellation flag.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for MpegScanOptions {
    fn default() -> Self {
        Self {
            start_offset: 0,
            end_offset: None,
            sector_size: DVD_SECTOR_SIZE,
            max_gap_sectors: 32,
            scr_discontinuity_ms: 3000,
            min_clip_packs: 8,
            max_clips: 4096,
            stop_flag: None,
        }
    }
}

impl MpegScanOptions {
    fn stopped(&self) -> bool {
        self.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }
}

/// Periodic progress report emitted by [`scan_mpeg_clips`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MpegScanProgress {
    /// Bytes of the scan range processed so far.
    pub bytes_done: u64,
    /// Total bytes in the scan range.
    pub bytes_total: u64,
    /// Number of clips finalized so far.
    pub clips_found: usize,
}

/// Parses and validates an MPEG-1 or MPEG-2 Program Stream pack header at the
/// start of `buf` (`00 00 01 BA`).
///
/// Enforces all ISO/IEC 11172-1 (MPEG-1) and ISO/IEC 13818-1 (MPEG-2) marker
/// bits so stray `00 00 01 BA` byte sequences in arbitrary data are rejected.
pub fn parse_mpeg_pack_header(buf: &[u8]) -> Option<PackHeaderInfo> {
    if buf.len() < 12 || buf.get(0..4)? != [0x00, 0x00, 0x01, 0xBA] {
        return None;
    }
    let b4 = *buf.get(4)?;
    let b5 = *buf.get(5)?;
    let b6 = *buf.get(6)?;
    let b7 = *buf.get(7)?;
    let b8 = *buf.get(8)?;
    let b9 = *buf.get(9)?;
    let b10 = *buf.get(10)?;
    let b11 = *buf.get(11)?;

    if (b4 & 0xC0) == 0x40 {
        // MPEG-2 PS pack header (ISO/IEC 13818-1 Section 2.5.3.3)
        let b12 = *buf.get(12)?;
        let b13 = *buf.get(13)?;
        if (b4 & 0x04) == 0
            || (b6 & 0x04) == 0
            || (b8 & 0x04) == 0
            || (b9 & 0x01) == 0
            || (b12 & 0x03) != 0x03
        {
            return None;
        }
        let stuffing = usize::from(b13 & 0x07);
        let header_len = 14 + stuffing;
        if buf.len() < header_len {
            return None;
        }
        let scr_base = ((u64::from(b4 & 0x38) >> 3) << 30)
            | (u64::from(b4 & 0x03) << 28)
            | (u64::from(b5) << 20)
            | ((u64::from(b6 & 0xF8) >> 3) << 15)
            | (u64::from(b6 & 0x03) << 13)
            | (u64::from(b7) << 5)
            | (u64::from(b8 & 0xF8) >> 3);
        let scr_ext = (u16::from(b8 & 0x03) << 7) | (u16::from(b9) >> 1);
        let mux_rate = (u32::from(b10) << 14) | (u32::from(b11) << 6) | (u32::from(b12) >> 2);
        return Some(PackHeaderInfo {
            standard: MpegStreamStandard::Mpeg2,
            header_len,
            scr_base,
            scr_ext,
            mux_rate,
        });
    }

    if (b4 & 0xF0) == 0x20 {
        // MPEG-1 PS pack header (ISO/IEC 11172-1 Section 2.4.3.2)
        if (b4 & 0x01) == 0
            || (b6 & 0x01) == 0
            || (b8 & 0x01) == 0
            || (b9 & 0x80) == 0
            || (b11 & 0x01) == 0
        {
            return None;
        }
        let scr_base = ((u64::from(b4 & 0x0E) >> 1) << 30)
            | (u64::from(b5) << 22)
            | ((u64::from(b6 & 0xFE) >> 1) << 15)
            | (u64::from(b7) << 7)
            | (u64::from(b8 & 0xFE) >> 1);
        let mux_rate = (u32::from(b9 & 0x7F) << 15) | (u32::from(b10) << 7) | (u32::from(b11) >> 1);
        return Some(PackHeaderInfo {
            standard: MpegStreamStandard::Mpeg1,
            header_len: 12,
            scr_base,
            scr_ext: 0,
            mux_rate,
        });
    }

    None
}

/// Whether `stream_id` is a valid PES packet stream ID inside an MPEG Program Stream.
#[inline]
pub(crate) fn is_valid_ps_pes_stream_id(stream_id: u8) -> bool {
    stream_id >= 0xBC
}

/// Whether `stream_id` carries media or DVD navigation payload (video, audio, private).
#[inline]
pub(crate) fn is_media_pes_stream_id(stream_id: u8) -> bool {
    matches!(stream_id, 0xBD | 0xBF | 0xC0..=0xEF)
}

/// Whether `stream_id` has an optional MPEG-1/2 PES extension header after the length field.
#[inline]
fn has_pes_extension_header(stream_id: u8) -> bool {
    !matches!(
        stream_id,
        0xBC | 0xBE | 0xBF | 0xF0 | 0xF1 | 0xF2 | 0xF8 | 0xFF
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VideoSeqInfo {
    width: u16,
    height: u16,
    fps_x100: Option<u32>,
    is_mpeg2_ext: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavKind {
    None,
    DvdVideoPciDsi,
    DvdVrRdi,
}

#[derive(Debug, Clone, Copy)]
struct PackAnalysis {
    hdr: PackHeaderInfo,
    pack_len: u64,
    valid_structure: bool,
    saw_media_pes: bool,
    saw_program_end: bool,
    audio_codec: Option<MpegAudioCodec>,
    video_seq: Option<VideoSeqInfo>,
    pts: Option<u64>,
    nav_kind: NavKind,
    css_encrypted: bool,
    stride_hint: Option<u64>,
}

fn frame_rate_code_to_fps_x100(code: u8) -> Option<u32> {
    match code {
        1 => Some(2398),
        2 => Some(2400),
        3 => Some(2500),
        4 => Some(2997),
        5 => Some(3000),
        6 => Some(5000),
        7 => Some(5994),
        8 => Some(6000),
        _ => None,
    }
}

/// Parses a 33-bit 90 kHz PTS/DTS timestamp from a 5-byte PES timestamp field.
fn parse_pts_5bytes(b: &[u8]) -> Option<u64> {
    let b0 = *b.first()?;
    let b1 = *b.get(1)?;
    let b2 = *b.get(2)?;
    let b3 = *b.get(3)?;
    let b4 = *b.get(4)?;
    if (b0 & 0x01) == 0 || (b2 & 0x01) == 0 || (b4 & 0x01) == 0 {
        return None;
    }
    Some(
        ((u64::from(b0 & 0x0E) >> 1) << 30)
            | (u64::from(b1) << 22)
            | ((u64::from(b2 & 0xFE) >> 1) << 15)
            | (u64::from(b3) << 7)
            | (u64::from(b4 & 0xFE) >> 1),
    )
}

/// Parses a PES header (MPEG-2 or MPEG-1) and returns `(payload_offset, css_encrypted, pts)`.
fn parse_pes_header(pkt: &[u8], stream_id: u8) -> (usize, bool, Option<u64>) {
    if !has_pes_extension_header(stream_id) || pkt.len() < 7 {
        return (6, false, None);
    }
    let Some(&b6) = pkt.get(6) else {
        return (6, false, None);
    };
    if (b6 & 0xC0) == 0x80 {
        // MPEG-2 PES packet header.
        let css_encrypted = (b6 & 0x30) != 0;
        let (Some(&b7), Some(&b8)) = (pkt.get(7), pkt.get(8)) else {
            return (6, css_encrypted, None);
        };
        let hdr_data_len = usize::from(b8);
        let payload_start = 9usize.saturating_add(hdr_data_len).min(pkt.len());
        let pts = if (b7 & 0x80) != 0 && hdr_data_len >= 5 {
            pkt.get(9..14).and_then(parse_pts_5bytes)
        } else {
            None
        };
        return (payload_start, css_encrypted, pts);
    }

    // MPEG-1 PES packet header: optional 0xFF stuffing (up to 16 bytes),
    // optional STD buffer (2 bytes), then PTS/DTS or 0x0F marker.
    let mut i = 6usize;
    let max_stuff = pkt.len().min(6 + 16);
    while i < max_stuff && pkt.get(i) == Some(&0xFF) {
        i += 1;
    }
    if pkt.get(i).is_some_and(|&b| (b & 0xC0) == 0x40) {
        i = i.saturating_add(2);
    }
    let mut pts = None;
    if let Some(&b) = pkt.get(i) {
        if (b & 0xF0) == 0x20 {
            pts = pkt.get(i..i + 5).and_then(parse_pts_5bytes);
            i = i.saturating_add(5);
        } else if (b & 0xF0) == 0x30 {
            pts = pkt.get(i..i + 5).and_then(parse_pts_5bytes);
            i = i.saturating_add(10);
        } else if b == 0x0F {
            i = i.saturating_add(1);
        }
    }
    (i.min(pkt.len()), false, pts)
}

/// Searches a video PES payload for an MPEG-1/2 video sequence header (`00 00 01 B3`)
/// and optional MPEG-2 sequence extension (`00 00 01 B5`).
fn parse_video_sequence_header(payload: &[u8]) -> Option<VideoSeqInfo> {
    let mut search_from = 0usize;
    while search_from + 12 <= payload.len() {
        let rel = memmem::find(&payload[search_from..], &[0x00, 0x00, 0x01, 0xB3])?;
        let off = search_from + rel;
        let s = payload.get(off..off + 12)?;
        let width_lo = (u16::from(s[4]) << 4) | (u16::from(s[5]) >> 4);
        let height_lo = (u16::from(s[5] & 0x0F) << 8) | u16::from(s[6]);
        let aspect_info = s[7] >> 4;
        let fps_code = s[7] & 0x0F;
        let marker_ok = (s[10] & 0x20) != 0;

        if marker_ok
            && (16..=4095).contains(&width_lo)
            && (16..=4095).contains(&height_lo)
            && (1..=14).contains(&aspect_info)
            && let Some(fps_x100) = frame_rate_code_to_fps_x100(fps_code)
        {
            let mut width = width_lo;
            let mut height = height_lo;
            let mut is_mpeg2_ext = false;
            // Look for an MPEG-2 Sequence Extension (`00 00 01 B5` with ext_id == 1)
            // after the sequence header (skipping optional quantisation matrices).
            let ext_search_end = (off + 192).min(payload.len());
            if let Some(ext_rel) = memmem::find(
                &payload[off + 12..ext_search_end],
                &[0x00, 0x00, 0x01, 0xB5],
            ) {
                let ext_off = off + 12 + ext_rel;
                if let Some(ext) = payload.get(ext_off..ext_off + 10)
                    && (ext[4] >> 4) == 0x01
                {
                    is_mpeg2_ext = true;
                    if (ext[7] & 0x01) != 0 {
                        let h_ext = ((ext[5] & 0x01) << 1) | ((ext[6] >> 7) & 0x01);
                        let v_ext = (ext[6] >> 5) & 0x03;
                        width |= u16::from(h_ext) << 12;
                        height |= u16::from(v_ext) << 12;
                    }
                }
            }
            return Some(VideoSeqInfo {
                width,
                height,
                fps_x100: Some(fps_x100),
                is_mpeg2_ext,
            });
        }
        search_from = off + 4;
    }
    None
}

fn is_padding_slice(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0x00 || b == 0xFF)
}

fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0x00)
}

/// Analyzes a single MPEG-1/2 pack starting at `data[0]`.
fn analyze_pack(data: &[u8], preferred_stride: Option<u64>) -> Option<PackAnalysis> {
    let hdr = parse_mpeg_pack_header(data)?;
    let mut cur = hdr.header_len;
    let mut saw_sys = false;
    let mut saw_valid_pes = false;
    let mut saw_media_pes = false;
    let mut saw_unbounded_pes = false;
    let mut saw_program_end = false;
    let mut audio_codec: Option<MpegAudioCodec> = None;
    let mut video_seq: Option<VideoSeqInfo> = None;
    let mut pts: Option<u64> = None;
    let mut css_encrypted = false;
    let mut bf_count = 0u32;
    let mut saw_pci = false;
    let mut saw_dsi = false;
    let mut saw_rdi_hint = false;

    for _ in 0..MAX_PES_PER_PACK {
        let Some(prefix) = data.get(cur..cur + 4) else {
            break;
        };
        if prefix[0] != 0x00 || prefix[1] != 0x00 || prefix[2] != 0x01 {
            break;
        }
        let stream_id = prefix[3];
        if stream_id == 0xBA {
            // Reached the start of the next pack.
            break;
        }
        if stream_id == 0xB9 {
            // MPEG program end code.
            cur = cur.saturating_add(4);
            saw_program_end = true;
            break;
        }
        if stream_id == 0xBB {
            let Some(sys_len) = be16_at(data, cur + 4).map(usize::from) else {
                break;
            };
            if !(6..=1024).contains(&sys_len) {
                break;
            }
            let Some(next_cur) = cur.checked_add(6).and_then(|v| v.checked_add(sys_len)) else {
                break;
            };
            if next_cur > data.len() {
                break;
            }
            saw_sys = true;
            cur = next_cur;
            continue;
        }
        if !is_valid_ps_pes_stream_id(stream_id) {
            break;
        }
        let Some(pes_len) = be16_at(data, cur + 4).map(usize::from) else {
            break;
        };
        if pes_len == 0 {
            // Unbounded PES packet: inspect header/payload within the current sector, then stop.
            let end_probe = data.len().min(cur.saturating_add(DVD_SECTOR_SIZE as usize));
            let pkt = &data[cur..end_probe];
            let (payload_start, css, pkt_pts) = parse_pes_header(pkt, stream_id);
            css_encrypted |= css;
            if pts.is_none() {
                pts = pkt_pts;
            }
            if (0xE0..=0xEF).contains(&stream_id)
                && video_seq.is_none()
                && let Some(payload) = pkt.get(payload_start..)
            {
                video_seq = parse_video_sequence_header(payload);
            }
            saw_valid_pes = true;
            saw_media_pes |= is_media_pes_stream_id(stream_id);
            saw_unbounded_pes = true;
            break;
        }
        let Some(pkt_end) = cur.checked_add(6).and_then(|v| v.checked_add(pes_len)) else {
            break;
        };
        if pkt_end > data.len() {
            break;
        }
        let pkt = &data[cur..pkt_end];
        saw_valid_pes = true;
        saw_media_pes |= is_media_pes_stream_id(stream_id);

        if stream_id == 0xBF {
            bf_count = bf_count.saturating_add(1);
            let sub = pkt.get(6).copied();
            if pes_len == 0x03D4 && sub == Some(0x00) {
                saw_pci = true;
            } else if pes_len == 0x03FA && sub == Some(0x01) {
                saw_dsi = true;
            } else if pes_len == 0x07D4 || sub == Some(0x50) {
                saw_rdi_hint = true;
            }
        } else {
            let (payload_start, css, pkt_pts) = parse_pes_header(pkt, stream_id);
            css_encrypted |= css;
            if pts.is_none() {
                pts = pkt_pts;
            }
            if (0xC0..=0xDF).contains(&stream_id) {
                if audio_codec.is_none() {
                    audio_codec = Some(MpegAudioCodec::Mp2);
                }
            } else if stream_id == 0xBD {
                if audio_codec.is_none()
                    && let Some(&sub_id) = pkt.get(payload_start)
                {
                    audio_codec = match sub_id {
                        0x80..=0x87 => Some(MpegAudioCodec::Ac3),
                        0x88..=0x8F => Some(MpegAudioCodec::Dts),
                        0xA0..=0xA7 => Some(MpegAudioCodec::Lpcm),
                        _ => None,
                    };
                }
            } else if (0xE0..=0xEF).contains(&stream_id)
                && video_seq.is_none()
                && let Some(payload) = pkt.get(payload_start..)
            {
                video_seq = parse_video_sequence_header(payload);
            }
        }

        cur = pkt_end;
    }

    let valid_structure = saw_sys || saw_valid_pes || saw_program_end;
    if !valid_structure {
        return None;
    }

    let nav_kind = if (saw_pci && saw_dsi) || bf_count >= 2 || saw_pci {
        NavKind::DvdVideoPciDsi
    } else if saw_rdi_hint || bf_count == 1 {
        NavKind::DvdVrRdi
    } else {
        NavKind::None
    };

    // Determine exact pack length and fixed-sector stride hint.
    let dvd = DVD_SECTOR_SIZE as usize;
    let vcd = VCD_PACK_SIZE as usize;
    let mut pack_len = cur as u64;
    let mut stride_hint = None;

    if cur == dvd {
        stride_hint = Some(DVD_SECTOR_SIZE);
    } else if cur == vcd {
        stride_hint = Some(VCD_PACK_SIZE);
    } else if !saw_program_end {
        let fits_dvd = cur < dvd
            && data.len() >= dvd
            && (saw_unbounded_pes || is_padding_slice(&data[cur..dvd]))
            && (data.len() == dvd
                || preferred_stride == Some(DVD_SECTOR_SIZE)
                || parse_mpeg_pack_header(&data[dvd..]).is_some()
                || data.get(dvd..dvd + 4) == Some(&[0x00, 0x00, 0x01, 0xB9]));
        let fits_vcd = !fits_dvd
            && cur < vcd
            && data.len() >= vcd
            && (saw_unbounded_pes || is_padding_slice(&data[cur..vcd]))
            && (data.len() == vcd
                || preferred_stride == Some(VCD_PACK_SIZE)
                || parse_mpeg_pack_header(&data[vcd..]).is_some()
                || data.get(vcd..vcd + 4) == Some(&[0x00, 0x00, 0x01, 0xB9]));
        if fits_dvd {
            pack_len = DVD_SECTOR_SIZE;
            stride_hint = Some(DVD_SECTOR_SIZE);
        } else if fits_vcd {
            pack_len = VCD_PACK_SIZE;
            stride_hint = Some(VCD_PACK_SIZE);
        } else if saw_unbounded_pes {
            return None;
        }
    }

    if pack_len == 0 {
        return None;
    }

    Some(PackAnalysis {
        hdr,
        pack_len,
        valid_structure,
        saw_media_pes,
        saw_program_end,
        audio_codec,
        video_seq,
        pts,
        nav_kind,
        css_encrypted,
        stride_hint,
    })
}

fn is_scr_discontinuity(prev: u64, next: u64, threshold_ms: u64) -> bool {
    let threshold = threshold_ms.saturating_mul(TICKS_PER_MS);
    if next >= prev {
        next - prev > threshold
    } else {
        // Genuine 33-bit counter wraparound near 2^33 -> 0.
        let wrapped = (SCR_MOD - prev).saturating_add(next);
        wrapped > threshold
    }
}

fn scr_span_ticks(first: u64, last: u64) -> u64 {
    if last >= first {
        last - first
    } else {
        (SCR_MOD - first).saturating_add(last)
    }
}

struct ActiveClip {
    segments: Vec<(u64, u64)>,
    size: u64,
    pack_standard: MpegStreamStandard,
    video_standard: MpegStreamStandard,
    saw_pci_dsi: bool,
    saw_rdi: bool,
    saw_program_end: bool,
    from_cdxa: bool,
    stride: Option<u64>,
    audio_codec: Option<MpegAudioCodec>,
    width: Option<u16>,
    height: Option<u16>,
    fps_x100: Option<u32>,
    first_scr: u64,
    last_scr: u64,
    min_pts: Option<u64>,
    max_pts: Option<u64>,
    pack_count: u64,
    has_media_pes: bool,
    zero_gap_sectors: u64,
    pending_gap_sectors: u64,
    pending_zero_gap_sectors: u64,
    css_encrypted: bool,
}

impl ActiveClip {
    fn new(pos: u64, pa: &PackAnalysis, from_cdxa: bool) -> Self {
        let mut clip = Self {
            segments: vec![(pos, pa.pack_len)],
            size: pa.pack_len,
            pack_standard: pa.hdr.standard,
            video_standard: pa.hdr.standard,
            saw_pci_dsi: matches!(pa.nav_kind, NavKind::DvdVideoPciDsi),
            saw_rdi: matches!(pa.nav_kind, NavKind::DvdVrRdi),
            saw_program_end: pa.saw_program_end,
            from_cdxa,
            stride: pa.stride_hint,
            audio_codec: pa.audio_codec,
            width: pa.video_seq.map(|v| v.width),
            height: pa.video_seq.map(|v| v.height),
            fps_x100: pa.video_seq.and_then(|v| v.fps_x100),
            first_scr: pa.hdr.scr_base,
            last_scr: pa.hdr.scr_base,
            min_pts: pa.pts,
            max_pts: pa.pts,
            pack_count: 1,
            has_media_pes: pa.saw_media_pes,
            zero_gap_sectors: 0,
            pending_gap_sectors: 0,
            pending_zero_gap_sectors: 0,
            css_encrypted: pa.css_encrypted,
        };
        if let Some(vs) = pa.video_seq
            && vs.is_mpeg2_ext
        {
            clip.video_standard = MpegStreamStandard::Mpeg2;
        }
        clip
    }

    fn can_continue(&self, pa: &PackAnalysis, opts: &MpegScanOptions) -> bool {
        if self.pending_gap_sectors > opts.max_gap_sectors {
            return false;
        }
        if pa.hdr.standard != self.pack_standard {
            return false;
        }
        if is_scr_discontinuity(self.last_scr, pa.hdr.scr_base, opts.scr_discontinuity_ms) {
            return false;
        }
        if let (Some(w0), Some(h0), Some(vs)) = (self.width, self.height, pa.video_seq)
            && (vs.width != w0 || vs.height != h0)
        {
            return false;
        }
        true
    }

    fn push_pack(&mut self, pos: u64, pa: &PackAnalysis) {
        if self.pending_zero_gap_sectors > 0 {
            self.zero_gap_sectors = self
                .zero_gap_sectors
                .saturating_add(self.pending_zero_gap_sectors);
        }
        self.pending_gap_sectors = 0;
        self.pending_zero_gap_sectors = 0;

        if let Some(last) = self.segments.last_mut()
            && last.0.saturating_add(last.1) == pos
        {
            last.1 = last.1.saturating_add(pa.pack_len);
        } else {
            self.segments.push((pos, pa.pack_len));
        }
        self.size = self.size.saturating_add(pa.pack_len);
        self.last_scr = pa.hdr.scr_base;
        self.pack_count = self.pack_count.saturating_add(1);
        self.has_media_pes |= pa.saw_media_pes;
        self.css_encrypted |= pa.css_encrypted;
        self.saw_pci_dsi |= matches!(pa.nav_kind, NavKind::DvdVideoPciDsi);
        self.saw_rdi |= matches!(pa.nav_kind, NavKind::DvdVrRdi);
        self.saw_program_end |= pa.saw_program_end;
        if self.stride.is_none() {
            self.stride = pa.stride_hint;
        }
        if self.audio_codec.is_none() {
            self.audio_codec = pa.audio_codec;
        }
        if let Some(vs) = pa.video_seq {
            if vs.is_mpeg2_ext {
                self.video_standard = MpegStreamStandard::Mpeg2;
            }
            if self.width.is_none() {
                self.width = Some(vs.width);
                self.height = Some(vs.height);
            }
            if self.fps_x100.is_none() {
                self.fps_x100 = vs.fps_x100;
            }
        }
        if let Some(pts) = pa.pts {
            self.min_pts = Some(self.min_pts.map_or(pts, |m| m.min(pts)));
            self.max_pts = Some(self.max_pts.map_or(pts, |m| m.max(pts)));
        }
    }

    fn finalize(self, min_clip_packs: u64) -> Option<MpegClip> {
        if self.pack_count < min_clip_packs || !self.has_media_pes || self.size == 0 {
            return None;
        }

        let (source_kind, extension) = if self.saw_pci_dsi {
            (MpegClipSource::DvdVideo, "vob")
        } else if self.saw_rdi {
            (MpegClipSource::DvdVr, "mpg")
        } else if self.from_cdxa
            || self.stride == Some(VCD_PACK_SIZE)
            || (self.video_standard == MpegStreamStandard::Mpeg1
                && self.audio_codec == Some(MpegAudioCodec::Mp2)
                && matches!((self.width, self.height), (Some(352), Some(240 | 288))))
        {
            (MpegClipSource::VcdSvcd, "mpg")
        } else if self.video_standard == MpegStreamStandard::Mpeg2
            && self.stride == Some(DVD_SECTOR_SIZE)
            && matches!(
                self.audio_codec,
                Some(MpegAudioCodec::Ac3 | MpegAudioCodec::Lpcm | MpegAudioCodec::Dts)
            )
        {
            (MpegClipSource::DvdVr, "mpg")
        } else {
            (MpegClipSource::ProgramStream, "mpg")
        };

        let scr_ticks = scr_span_ticks(self.first_scr, self.last_scr);
        let pts_ticks = match (self.min_pts, self.max_pts) {
            (Some(lo), Some(hi)) if hi >= lo => hi - lo,
            _ => 0,
        };
        let duration_ms = if scr_ticks > 0 {
            Some(scr_ticks / TICKS_PER_MS)
        } else if pts_ticks > 0 {
            Some(pts_ticks / TICKS_PER_MS)
        } else {
            None
        };

        let nav_seen = self.saw_pci_dsi || self.saw_rdi;
        let confidence = if self.width.is_some()
            && self.zero_gap_sectors == 0
            && (self.audio_codec.is_some() || self.saw_program_end || nav_seen)
        {
            Confidence::High
        } else if self.width.is_some() || self.audio_codec.is_some() || nav_seen {
            Confidence::Medium
        } else {
            Confidence::Low
        };

        Some(MpegClip {
            segments: self.segments,
            size: self.size,
            extension,
            standard: self.video_standard,
            source_kind,
            audio_codec: self.audio_codec,
            width: self.width,
            height: self.height,
            fps_x100: self.fps_x100,
            duration_ms,
            pack_count: self.pack_count,
            zero_gap_sectors: self.zero_gap_sectors,
            css_encrypted: self.css_encrypted,
            confidence,
        })
    }
}

fn is_fatal_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::InvalidInput
    )
}

/// Sliding buffered reader over a [`ReadAt`] source with sector-level fallback
/// on unreadable optical media sectors.
struct ChunkWindow<'a, R: ReadAt + ?Sized> {
    src: &'a R,
    end: u64,
    sector_size: usize,
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl<'a, R: ReadAt + ?Sized> ChunkWindow<'a, R> {
    fn new(src: &'a R, end: u64, sector_size: u64) -> Self {
        Self {
            src,
            end,
            sector_size: (sector_size.clamp(512, 65_536)) as usize,
            buf: vec![0u8; SCAN_CHUNK_SIZE],
            buf_start: 0,
            buf_len: 0,
        }
    }

    /// Returns a slice starting at `pos` with up to `want` bytes (clamped to `self.end`).
    fn view(&mut self, pos: u64, want: usize) -> io::Result<&[u8]> {
        if pos >= self.end || want == 0 {
            return Ok(&[]);
        }
        let avail = (self.end - pos).min(want as u64) as usize;
        let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
        if pos >= self.buf_start && pos.saturating_add(avail as u64) <= buf_end {
            let rel = (pos - self.buf_start) as usize;
            return Ok(&self.buf[rel..rel + avail]);
        }

        let to_read = (self.end - pos).min(self.buf.len() as u64) as usize;
        let filled = match read_full_at(self.src, pos, &mut self.buf[..to_read]) {
            Ok(n) => n,
            Err(e) if is_fatal_io_error(&e) => return Err(e),
            Err(_) => {
                // Scratched disc fallback: read sector-by-sector and zero-fill bad sectors.
                let mut done = 0usize;
                while done < to_read {
                    let take = (to_read - done).min(self.sector_size);
                    match read_full_at(
                        self.src,
                        pos.saturating_add(done as u64),
                        &mut self.buf[done..done + take],
                    ) {
                        Ok(0) => break,
                        Ok(n) => done += n,
                        Err(e) if is_fatal_io_error(&e) => return Err(e),
                        Err(_) => {
                            self.buf[done..done + take].fill(0);
                            done += take;
                        }
                    }
                }
                done
            }
        };
        self.buf_start = pos;
        self.buf_len = filled;
        let got = filled.min(avail);
        Ok(&self.buf[..got])
    }
}

/// Scans `src` for MPEG-1 / MPEG-2 Program Stream recordings and reassembles
/// them into individual [`MpegClip`]s.
///
/// Works without filesystem metadata or `.IFO` indices: supports unfinalized
/// camcorder `DVD-VR` (`.VRO`), `VIDEO_TS` (`.VOB`), VCD/SVCD (`.DAT`), and
/// general MPEG-1/2 `.mpg` streams.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `opts.sector_size == 0`, or
/// propagates fatal device I/O errors. Individual bad/unreadable sectors are
/// treated as zero-filled gaps so scratched discs can still be rescued.
pub fn scan_mpeg_clips<R: ReadAt + ?Sized>(
    src: &R,
    opts: &MpegScanOptions,
    mut on_progress: impl FnMut(MpegScanProgress),
) -> io::Result<Vec<MpegClip>> {
    if opts.sector_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sector_size must be greater than zero",
        ));
    }

    let dev_len = src.len();
    let start = opts.start_offset.min(dev_len);
    let end = opts.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
    let total = end.saturating_sub(start);

    if opts.max_clips == 0 || start >= end {
        on_progress(MpegScanProgress {
            bytes_done: total,
            bytes_total: total,
            clips_found: 0,
        });
        return Ok(Vec::new());
    }

    let mut win = ChunkWindow::new(src, end, opts.sector_size);
    let mut clips: Vec<MpegClip> = Vec::new();
    let mut active: Option<ActiveClip> = None;
    let mut pos = start;
    let mut in_cdxa = false;
    let mut cdxa_xa_stride = false;
    let mut last_reported = start;
    const PROGRESS_INTERVAL: u64 = SCAN_CHUNK_SIZE as u64;

    while pos < end {
        if opts.stopped() || clips.len() >= opts.max_clips {
            break;
        }
        if pos.saturating_sub(last_reported) >= PROGRESS_INTERVAL {
            on_progress(MpegScanProgress {
                bytes_done: pos.saturating_sub(start).min(total),
                bytes_total: total,
                clips_found: clips.len(),
            });
            last_reported = pos;
        }

        let preferred_stride = if cdxa_xa_stride {
            Some(VCD_PACK_SIZE)
        } else {
            active.as_ref().and_then(|a| a.stride)
        };
        let slice = win.view(pos, MAX_PACK_PEEK)?;
        if slice.is_empty() {
            break;
        }
        let pack_slice = if cdxa_xa_stride {
            &slice[..slice.len().min(VCD_PACK_SIZE as usize)]
        } else {
            slice
        };

        if let Some(pa) = analyze_pack(pack_slice, preferred_stride)
            && pa.valid_structure
        {
            if let Some(a) = active.as_mut() {
                if a.can_continue(&pa, opts) {
                    a.push_pack(pos, &pa);
                } else {
                    if let Some(finished) =
                        active.take().and_then(|c| c.finalize(opts.min_clip_packs))
                    {
                        clips.push(finished);
                        if clips.len() >= opts.max_clips {
                            break;
                        }
                    }
                    active = Some(ActiveClip::new(pos, &pa, in_cdxa));
                }
            } else {
                active = Some(ActiveClip::new(pos, &pa, in_cdxa));
            }

            let step = if cdxa_xa_stride {
                CDXA_RAW_SECTOR_SIZE
            } else {
                pa.pack_len
            };

            if pa.saw_program_end {
                if let Some(finished) = active.take().and_then(|c| c.finalize(opts.min_clip_packs))
                {
                    clips.push(finished);
                }
                in_cdxa = false;
                cdxa_xa_stride = false;
            }

            pos = pos.saturating_add(step);
            continue;
        }

        // Check for a RIFF/CDXA VCD `.DAT` wrapper (44-byte header before first pack).
        if active.is_none()
            && slice.len() >= 44 + 12
            && slice.get(0..4) == Some(b"RIFF")
            && slice.get(8..12) == Some(b"CDXA")
        {
            if parse_mpeg_pack_header(&slice[44..]).is_some() {
                in_cdxa = true;
                cdxa_xa_stride = false;
                pos = pos.saturating_add(44);
                continue;
            }
            // Some Mode 2 XA dumps include a 24-byte CD-ROM XA sector header before each
            // 2324-byte pack payload (2352-byte sector stride: 24 B header + 2324 B pack + 4 B EDC).
            if slice.len() >= 44 + 24 + 12 && parse_mpeg_pack_header(&slice[44 + 24..]).is_some() {
                in_cdxa = true;
                cdxa_xa_stride = true;
                pos = pos.saturating_add(44 + 24);
                continue;
            }
        }

        let gap_step = if cdxa_xa_stride {
            CDXA_RAW_SECTOR_SIZE
        } else {
            active
                .as_ref()
                .and_then(|a| a.stride)
                .unwrap_or(opts.sector_size)
                .max(1)
        };

        if let Some(a) = active.as_mut() {
            let check_len = (gap_step as usize).min(slice.len());
            let zero_sector = check_len > 0 && is_all_zero(&slice[..check_len]);
            a.pending_gap_sectors = a.pending_gap_sectors.saturating_add(1);
            if zero_sector {
                a.pending_zero_gap_sectors = a.pending_zero_gap_sectors.saturating_add(1);
            }
            if a.pending_gap_sectors > opts.max_gap_sectors {
                if let Some(finished) = active.take().and_then(|c| c.finalize(opts.min_clip_packs))
                {
                    clips.push(finished);
                }
                in_cdxa = false;
                cdxa_xa_stride = false;
            }
            pos = pos.saturating_add(gap_step);
        } else {
            in_cdxa = false;
            cdxa_xa_stride = false;
            let step = opts.sector_size.max(1);
            let rem = pos % step;
            let advance = if rem == 0 { step } else { step - rem };
            pos = pos.saturating_add(advance);
        }
    }

    if clips.len() < opts.max_clips
        && let Some(finished) = active.take().and_then(|c| c.finalize(opts.min_clip_packs))
    {
        clips.push(finished);
    }

    on_progress(MpegScanProgress {
        bytes_done: pos.saturating_sub(start).min(total),
        bytes_total: total,
        clips_found: clips.len(),
    });

    Ok(clips)
}

/// Streams a recovered [`MpegClip`]'s segments from `src` into `dst` in 256 KiB
/// chunks, returning the total number of bytes written.
///
/// # Errors
///
/// Returns [`io::ErrorKind::Interrupted`] if `stop_flag` is raised,
/// [`io::ErrorKind::UnexpectedEof`] if `src` ends before a segment completes,
/// or propagates read/write I/O errors.
pub fn export_mpeg_clip<R: ReadAt + ?Sized, W: Write>(
    src: &R,
    clip: &MpegClip,
    dst: &mut W,
    stop_flag: Option<&AtomicBool>,
) -> io::Result<u64> {
    let mut buf = vec![0u8; EXPORT_CHUNK_SIZE];
    let mut written = 0u64;
    for &(dev_off, seg_len) in &clip.segments {
        let mut done = 0u64;
        while done < seg_len {
            if stop_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "mpeg clip export cancelled",
                ));
            }
            let take = (seg_len - done).min(buf.len() as u64) as usize;
            let got = read_full_at(src, dev_off.saturating_add(done), &mut buf[..take])?;
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source ended inside an MPEG clip segment",
                ));
            }
            dst.write_all(&buf[..got])?;
            done = done.saturating_add(got as u64);
            written = written.saturating_add(got as u64);
        }
    }
    Ok(written)
}

#[cfg(test)]
pub(crate) mod test_builders {
    /// Encodes a 14-byte MPEG-2 PS pack header (`00 00 01 BA`) with the given 33-bit SCR base.
    pub(crate) fn mpeg2_pack_header(scr_base: u64, mux_rate: u32, stuffing: u8) -> Vec<u8> {
        let s = scr_base & ((1u64 << 33) - 1);
        let ext: u16 = 0;
        let b4 = 0x40 | (((s >> 30) as u8 & 0x07) << 3) | 0x04 | ((s >> 28) as u8 & 0x03);
        let b5 = ((s >> 20) & 0xFF) as u8;
        let b6 = (((s >> 15) as u8 & 0x1F) << 3) | 0x04 | ((s >> 13) as u8 & 0x03);
        let b7 = ((s >> 5) & 0xFF) as u8;
        let b8 = ((s as u8 & 0x1F) << 3) | 0x04 | ((ext >> 7) as u8 & 0x03);
        let b9 = ((ext as u8 & 0x7F) << 1) | 0x01;
        let b10 = ((mux_rate >> 14) & 0xFF) as u8;
        let b11 = ((mux_rate >> 6) & 0xFF) as u8;
        let b12 = (((mux_rate & 0x3F) as u8) << 2) | 0x03;
        let st = stuffing & 0x07;
        let b13 = 0xF8 | st;
        let mut out = vec![
            0x00, 0x00, 0x01, 0xBA, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13,
        ];
        out.extend(std::iter::repeat_n(0xFFu8, usize::from(st)));
        out
    }

    /// Encodes a 12-byte MPEG-1 PS pack header (`00 00 01 BA`) with the given 33-bit SCR base.
    pub(crate) fn mpeg1_pack_header(scr_base: u64, mux_rate: u32) -> Vec<u8> {
        let s = scr_base & ((1u64 << 33) - 1);
        let b4 = 0x20 | (((s >> 30) as u8 & 0x07) << 1) | 0x01;
        let b5 = ((s >> 22) & 0xFF) as u8;
        let b6 = (((s >> 15) as u8 & 0x7F) << 1) | 0x01;
        let b7 = ((s >> 7) & 0xFF) as u8;
        let b8 = ((s as u8 & 0x7F) << 1) | 0x01;
        let b9 = 0x80 | (((mux_rate >> 15) & 0x7F) as u8);
        let b10 = ((mux_rate >> 7) & 0xFF) as u8;
        let b11 = (((mux_rate & 0x7F) as u8) << 1) | 0x01;
        vec![0x00, 0x00, 0x01, 0xBA, b4, b5, b6, b7, b8, b9, b10, b11]
    }

    /// Encodes a 12-byte MPEG-1/2 video sequence header (`00 00 01 B3`) plus optional MPEG-2
    /// sequence extension (`00 00 01 B5`).
    pub(crate) fn video_seq_header(
        width: u16,
        height: u16,
        fps_code: u8,
        mpeg2_ext: bool,
    ) -> Vec<u8> {
        let mut out = vec![
            0x00,
            0x00,
            0x01,
            0xB3,
            ((width >> 4) & 0xFF) as u8,
            (((width & 0x0F) << 4) | ((height >> 8) & 0x0F)) as u8,
            (height & 0xFF) as u8,
            (2 << 4) | (fps_code & 0x0F), // 4:3 aspect ratio + frame_rate_code
            0x09,
            0xC4,
            0x20, // marker bit 0x20 set
            0x00,
        ];
        if mpeg2_ext {
            out.extend_from_slice(&[0x00, 0x00, 0x01, 0xB5, 0x14, 0x82, 0x00, 0x01, 0x00, 0x00]);
        }
        out
    }

    /// Encodes a 5-byte PTS field (prefix nibble `0x20`).
    fn encode_pts(pts: u64) -> [u8; 5] {
        let p = pts & ((1u64 << 33) - 1);
        [
            0x20 | (((p >> 30) as u8 & 0x07) << 1) | 0x01,
            ((p >> 22) & 0xFF) as u8,
            (((p >> 15) as u8 & 0x7F) << 1) | 0x01,
            ((p >> 7) & 0xFF) as u8,
            ((p as u8 & 0x7F) << 1) | 0x01,
        ]
    }

    /// Encodes an MPEG-2 PES packet padded to `total_len` bytes (must be `>= 9 + payload.len()`).
    pub(crate) fn mpeg2_pes(
        stream_id: u8,
        payload: &[u8],
        scrambling: u8,
        pts: Option<u64>,
        total_len: usize,
    ) -> Vec<u8> {
        let pts_bytes: Vec<u8> = pts.map(|p| encode_pts(p).to_vec()).unwrap_or_default();
        let pes_hdr_data_len = pts_bytes.len();
        let pes_len = total_len - 6;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
        out.extend_from_slice(&(pes_len as u16).to_be_bytes());
        out.push(0x80 | ((scrambling & 0x03) << 4));
        out.push(if pts.is_some() { 0x80 } else { 0x00 });
        out.push(pes_hdr_data_len as u8);
        out.extend_from_slice(&pts_bytes);
        out.extend_from_slice(payload);
        out.resize(total_len, 0xAA);
        out
    }

    /// Encodes an MPEG-1 PES packet padded to `total_len` bytes.
    pub(crate) fn mpeg1_pes(stream_id: u8, payload: &[u8], total_len: usize) -> Vec<u8> {
        let pes_len = total_len - 6;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
        out.extend_from_slice(&(pes_len as u16).to_be_bytes());
        out.push(0x0F); // no STD, no PTS/DTS
        out.extend_from_slice(payload);
        out.resize(total_len, 0x55);
        out
    }

    /// Builds a 2048-byte DVD-Video Navigation Pack (NV_PCK) containing system header +
    /// PCI (`0xBF`, 980 bytes) + DSI (`0xBF`, 1018 bytes).
    pub(crate) fn dvd_nav_pack(scr_base: u64) -> Vec<u8> {
        let mut pack = mpeg2_pack_header(scr_base, 25_200, 0);
        // System header: 6 + 18 = 24 bytes
        pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBB, 0x00, 0x12]);
        pack.extend_from_slice(&[0x80, 0xC4, 0xE1, 0x04, 0xE1, 0x7F]);
        pack.resize(14 + 24, 0x00);
        // PCI private_stream_2: 6 + 980 = 986 bytes, substream 0x00
        pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBF, 0x03, 0xD4, 0x00]);
        pack.resize(14 + 24 + 986, 0x00);
        // DSI private_stream_2: 6 + 1018 = 1024 bytes, substream 0x01
        pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBF, 0x03, 0xFA, 0x01]);
        pack.resize(2048, 0x00);
        assert_eq!(pack.len(), 2048);
        pack
    }

    /// Builds a 2048-byte DVD-VR RDI Pack (`0xBF`, 2004 bytes, substream `0x50`).
    pub(crate) fn dvd_vr_rdi_pack(scr_base: u64) -> Vec<u8> {
        let mut pack = mpeg2_pack_header(scr_base, 25_200, 0);
        pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBB, 0x00, 0x12]);
        pack.resize(14 + 24, 0x00);
        pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xBF, 0x07, 0xD4, 0x50]);
        pack.resize(2048, 0x00);
        assert_eq!(pack.len(), 2048);
        pack
    }

    /// Builds a 2048-byte MPEG-2 video pack with an optional sequence header and CSS scrambling.
    pub(crate) fn mpeg2_video_pack_2048(
        scr_base: u64,
        seq: Option<(u16, u16, u8)>,
        scrambling: u8,
    ) -> Vec<u8> {
        let mut pack = mpeg2_pack_header(scr_base, 25_200, 0);
        let payload = seq
            .map(|(w, h, fps)| video_seq_header(w, h, fps, true))
            .unwrap_or_else(|| vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x0F]);
        let pes = mpeg2_pes(
            0xE0,
            &payload,
            scrambling,
            Some(scr_base + 9000),
            2048 - pack.len(),
        );
        pack.extend_from_slice(&pes);
        assert_eq!(pack.len(), 2048);
        pack
    }

    /// Builds a 2048-byte MPEG-2 AC-3 audio pack (`private_stream_1`, substream `0x80`).
    pub(crate) fn mpeg2_ac3_pack_2048(scr_base: u64, scrambling: u8) -> Vec<u8> {
        let mut pack = mpeg2_pack_header(scr_base, 25_200, 0);
        // Substream 0x80 (AC-3) + 3-byte DVD AC-3 header + AC-3 syncword 0x0B77
        let payload = [0x80, 0x01, 0x00, 0x01, 0x0B, 0x77];
        let pes = mpeg2_pes(
            0xBD,
            &payload,
            scrambling,
            Some(scr_base + 9000),
            2048 - pack.len(),
        );
        pack.extend_from_slice(&pes);
        assert_eq!(pack.len(), 2048);
        pack
    }

    /// Builds a 2324-byte MPEG-1 VCD video or MP2 audio pack.
    pub(crate) fn mpeg1_vcd_pack_2324(
        scr_base: u64,
        video_seq: Option<(u16, u16, u8)>,
        is_audio: bool,
    ) -> Vec<u8> {
        let mut pack = mpeg1_pack_header(scr_base, 3528);
        let (stream_id, payload) = if is_audio {
            (0xC0, vec![0xFF, 0xFD, 0x84, 0x00])
        } else {
            let p = video_seq
                .map(|(w, h, fps)| video_seq_header(w, h, fps, false))
                .unwrap_or_else(|| vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x0F]);
            (0xE0, p)
        };
        let pes = mpeg1_pes(stream_id, &payload, 2324 - pack.len());
        pack.extend_from_slice(&pes);
        assert_eq!(pack.len(), 2324);
        pack
    }
}

#[cfg(test)]
mod tests {
    use super::test_builders::*;
    use super::*;

    #[test]
    fn parse_mpeg2_and_mpeg1_pack_headers() {
        let m2 = mpeg2_pack_header(0x1_2345_6789, 25_200, 3);
        let info2 = parse_mpeg_pack_header(&m2).unwrap();
        assert_eq!(info2.standard, MpegStreamStandard::Mpeg2);
        assert_eq!(info2.header_len, 17);
        assert_eq!(info2.scr_base, 0x1_2345_6789);
        assert_eq!(info2.mux_rate, 25_200);

        let m1 = mpeg1_pack_header(0x1_ABCD_EF01, 3528);
        let info1 = parse_mpeg_pack_header(&m1).unwrap();
        assert_eq!(info1.standard, MpegStreamStandard::Mpeg1);
        assert_eq!(info1.header_len, 12);
        assert_eq!(info1.scr_base, 0x1_ABCD_EF01);
        assert_eq!(info1.mux_rate, 3528);

        // Corrupt marker bit must be rejected.
        let mut bad = m2.clone();
        bad[4] &= !0x04;
        assert!(parse_mpeg_pack_header(&bad).is_none());

        let mut bad1 = m1.clone();
        bad1[9] &= !0x80;
        assert!(parse_mpeg_pack_header(&bad1).is_none());
    }

    #[test]
    fn vro_splits_two_camcorder_recordings_and_exports_exact_bytes() {
        let mut clip1_bytes = Vec::new();
        // Clip 1: 720x480 @ 29.97 fps, AC-3 audio, RDI pack + 9 media packs (10 packs = 20480 B)
        clip1_bytes.extend_from_slice(&dvd_vr_rdi_pack(0));
        for i in 1..10u64 {
            let scr = i * 9000; // 100 ms per pack -> 900 ms span
            if i % 3 == 0 {
                clip1_bytes.extend_from_slice(&mpeg2_ac3_pack_2048(scr, 0));
            } else {
                let seq = (i == 1).then_some((720, 480, 4));
                clip1_bytes.extend_from_slice(&mpeg2_video_pack_2048(scr, seq, 0));
            }
        }

        let mut clip2_bytes = Vec::new();
        // Clip 2: resets SCR to 0, changes resolution to 352x480 @ 29.97 fps, AC-3 audio
        clip2_bytes.extend_from_slice(&dvd_vr_rdi_pack(0));
        for i in 1..12u64 {
            let scr = i * 18_000; // 200 ms per pack -> 2200 ms span
            if i % 4 == 0 {
                clip2_bytes.extend_from_slice(&mpeg2_ac3_pack_2048(scr, 0));
            } else {
                let seq = (i == 1).then_some((352, 480, 4));
                clip2_bytes.extend_from_slice(&mpeg2_video_pack_2048(scr, seq, 0));
            }
        }

        let mut disc = vec![0u8; 4096]; // leading unallocated space
        let clip1_off = disc.len() as u64;
        disc.extend_from_slice(&clip1_bytes);
        let clip2_off = disc.len() as u64;
        disc.extend_from_slice(&clip2_bytes);
        disc.extend_from_slice(&vec![0u8; 4096]);

        let opts = MpegScanOptions::default();
        let mut progress_calls = 0usize;
        let clips = scan_mpeg_clips(&disc, &opts, |_| progress_calls += 1).unwrap();
        assert!(progress_calls >= 1);
        assert_eq!(clips.len(), 2);

        let c1 = &clips[0];
        assert_eq!(c1.segments, vec![(clip1_off, clip1_bytes.len() as u64)]);
        assert_eq!(c1.size, clip1_bytes.len() as u64);
        assert_eq!(c1.extension, "mpg");
        assert_eq!(c1.standard, MpegStreamStandard::Mpeg2);
        assert_eq!(c1.source_kind, MpegClipSource::DvdVr);
        assert_eq!(c1.audio_codec, Some(MpegAudioCodec::Ac3));
        assert_eq!(c1.width, Some(720));
        assert_eq!(c1.height, Some(480));
        assert_eq!(c1.fps_x100, Some(2997));
        assert_eq!(c1.duration_ms, Some(900));
        assert_eq!(c1.pack_count, 10);
        assert_eq!(c1.zero_gap_sectors, 0);
        assert!(!c1.css_encrypted);
        assert_eq!(c1.confidence, Confidence::High);

        let c2 = &clips[1];
        assert_eq!(c2.segments, vec![(clip2_off, clip2_bytes.len() as u64)]);
        assert_eq!(c2.size, clip2_bytes.len() as u64);
        assert_eq!(c2.source_kind, MpegClipSource::DvdVr);
        assert_eq!(c2.audio_codec, Some(MpegAudioCodec::Ac3));
        assert_eq!(c2.width, Some(352));
        assert_eq!(c2.height, Some(480));
        assert_eq!(c2.fps_x100, Some(2997));
        assert_eq!(c2.duration_ms, Some(2200));
        assert_eq!(c2.pack_count, 12);
        assert!(!c2.css_encrypted);

        let mut exported1 = Vec::new();
        let n1 = export_mpeg_clip(&disc, c1, &mut exported1, None).unwrap();
        assert_eq!(n1, clip1_bytes.len() as u64);
        assert_eq!(exported1, clip1_bytes);

        let mut exported2 = Vec::new();
        let n2 = export_mpeg_clip(&disc, c2, &mut exported2, None).unwrap();
        assert_eq!(n2, clip2_bytes.len() as u64);
        assert_eq!(exported2, clip2_bytes);
    }

    #[test]
    fn scratched_disc_bridges_zero_gap_sectors() {
        let mut disc = Vec::new();
        // 5 packs before scratch
        for i in 0..5u64 {
            let seq = (i == 0).then_some((720, 576, 3)); // PAL 25 fps
            disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, seq, 0));
        }
        // 4 zero-filled 2048-byte scratched sectors
        disc.extend_from_slice(&vec![0u8; 4 * 2048]);
        // 6 packs after scratch (SCR continues smoothly across the 4-sector scratch)
        for i in 9..15u64 {
            if i == 10 {
                disc.extend_from_slice(&mpeg2_ac3_pack_2048(i * 9000, 0));
            } else {
                disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, None, 0));
            }
        }

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let c = &clips[0];
        assert_eq!(c.pack_count, 11);
        assert_eq!(c.zero_gap_sectors, 4);
        assert_eq!(c.segments, vec![(0, 5 * 2048), (9 * 2048, 6 * 2048)]);
        assert_eq!(c.size, 11 * 2048);
        assert_eq!(c.width, Some(720));
        assert_eq!(c.height, Some(576));
        assert_eq!(c.fps_x100, Some(2500));
        assert_eq!(c.audio_codec, Some(MpegAudioCodec::Ac3));
    }

    #[test]
    fn css_encrypted_dvd_is_flagged() {
        let mut disc = Vec::new();
        disc.extend_from_slice(&dvd_nav_pack(0));
        for i in 1..10u64 {
            let seq = (i == 1).then_some((720, 480, 4));
            // PES_scrambling_control = 0b11 on sector 3
            let scram = if i == 3 { 0b11 } else { 0 };
            disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, seq, scram));
        }

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let c = &clips[0];
        assert_eq!(c.source_kind, MpegClipSource::DvdVideo);
        assert_eq!(c.extension, "vob");
        assert!(c.css_encrypted);
    }

    #[test]
    fn mpeg1_vcd_stream_detected() {
        let mut disc = Vec::new();
        for i in 0..10u64 {
            let is_audio = i % 3 == 2;
            let seq = (i == 0).then_some((352, 240, 4));
            disc.extend_from_slice(&mpeg1_vcd_pack_2324(i * 9000, seq, is_audio));
        }

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let c = &clips[0];
        assert_eq!(c.standard, MpegStreamStandard::Mpeg1);
        assert_eq!(c.source_kind, MpegClipSource::VcdSvcd);
        assert_eq!(c.audio_codec, Some(MpegAudioCodec::Mp2));
        assert_eq!(c.width, Some(352));
        assert_eq!(c.height, Some(240));
        assert_eq!(c.fps_x100, Some(2997));
        assert_eq!(c.size, 10 * 2324);
    }

    #[test]
    fn random_and_stray_pack_codes_produce_zero_clips() {
        let mut state = 0xCAFE_BABE_1234_5678u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut noise: Vec<u8> = (0..64 * 1024).map(|_| next() as u8).collect();
        // Inject stray 00 00 01 BA sequences on sector boundaries.
        for off in (0..noise.len()).step_by(2048) {
            noise[off..off + 4].copy_from_slice(&[0x00, 0x00, 0x01, 0xBA]);
        }
        let clips = scan_mpeg_clips(&noise, &MpegScanOptions::default(), |_| {}).unwrap();
        assert!(clips.is_empty());
    }

    #[test]
    fn export_honours_stop_flag() {
        let mut disc = Vec::new();
        for i in 0..10u64 {
            let seq = (i == 0).then_some((720, 480, 4));
            disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, seq, 0));
        }
        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let stop = AtomicBool::new(true);
        let mut out = Vec::new();
        let err = export_mpeg_clip(&disc, &clips[0], &mut out, Some(&stop)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(out.is_empty());
    }

    #[test]
    fn splits_on_forward_scr_jump_and_program_end_code() {
        let mut disc = Vec::new();
        // Clip 1: 8 packs, SCR 0..700 ms, followed by a 5-second forward SCR jump (> 3000 ms)
        for i in 0..8u64 {
            let seq = (i == 0).then_some((720, 480, 4));
            disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, seq, 0));
        }
        // Clip 2: starts at SCR = 6000 ms (jump > 5000 ms) with LPCM audio, ends with 00 00 01 B9
        for i in 0..8u64 {
            let scr = 540_000 + i * 9000;
            if i == 2 {
                let mut pack = mpeg2_pack_header(scr, 25_200, 0);
                let pes = mpeg2_pes(
                    0xBD,
                    &[0xA0, 0x01, 0x00, 0x01],
                    0,
                    Some(scr + 9000),
                    2048 - pack.len(),
                );
                pack.extend_from_slice(&pes);
                disc.extend_from_slice(&pack);
            } else {
                let seq = (i == 0).then_some((720, 480, 4));
                disc.extend_from_slice(&mpeg2_video_pack_2048(scr, seq, 0));
            }
        }
        // Clip 3: preceded by a pack ending with 00 00 01 B9 (already ends clip 2 if in same pack,
        // so append a 9th pack to clip 2 ending with 00 00 01 B9, then start clip 3 with DTS)
        let mut end_pack = mpeg2_pack_header(540_000 + 8 * 9000, 25_200, 0);
        end_pack.extend_from_slice(&mpeg2_pes(0xE0, &[0x11, 0x22], 0, None, 2048 - 14 - 4));
        end_pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xB9]);
        assert_eq!(end_pack.len(), 2048);
        disc.extend_from_slice(&end_pack);

        // Clip 3 continues SCR monotonically right after clip 2, so ONLY 00 00 01 B9 splits them.
        for i in 0..8u64 {
            let scr = 540_000 + (9 + i) * 9000;
            if i == 1 {
                let mut pack = mpeg2_pack_header(scr, 25_200, 0);
                let pes = mpeg2_pes(
                    0xBD,
                    &[0x88, 0x01, 0x00, 0x01],
                    0,
                    Some(scr + 9000),
                    2048 - pack.len(),
                );
                pack.extend_from_slice(&pes);
                disc.extend_from_slice(&pack);
            } else {
                let seq = (i == 0).then_some((720, 480, 4));
                disc.extend_from_slice(&mpeg2_video_pack_2048(scr, seq, 0));
            }
        }

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 3);
        assert_eq!(clips[0].pack_count, 8);
        assert_eq!(clips[1].pack_count, 9);
        assert_eq!(clips[1].audio_codec, Some(MpegAudioCodec::Lpcm));
        assert_eq!(clips[2].pack_count, 8);
        assert_eq!(clips[2].audio_codec, Some(MpegAudioCodec::Dts));
    }

    #[test]
    fn riff_cdxa_wrapped_vcd_dat_is_scanned() {
        let mut dat = Vec::new();
        // 44-byte RIFF CDXA header
        dat.extend_from_slice(b"RIFF");
        dat.extend_from_slice(&(10 * 2324 + 36u32).to_le_bytes());
        dat.extend_from_slice(b"CDXAfmt ");
        dat.extend_from_slice(&16u32.to_le_bytes());
        dat.extend_from_slice(&[0u8; 16]);
        dat.extend_from_slice(b"data");
        dat.extend_from_slice(&(10 * 2324u32).to_le_bytes());
        assert_eq!(dat.len(), 44);

        for i in 0..10u64 {
            let seq = (i == 0).then_some((352, 288, 3));
            dat.extend_from_slice(&mpeg1_vcd_pack_2324(i * 9000, seq, i % 4 == 3));
        }

        let clips = scan_mpeg_clips(&dat, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        assert_eq!(clips[0].standard, MpegStreamStandard::Mpeg1);
        assert_eq!(clips[0].source_kind, MpegClipSource::VcdSvcd);
        assert_eq!(clips[0].audio_codec, Some(MpegAudioCodec::Mp2));
        assert_eq!(clips[0].width, Some(352));
        assert_eq!(clips[0].height, Some(288));
        assert_eq!(clips[0].fps_x100, Some(2500));
        assert_eq!(clips[0].segments, vec![(44, 10 * 2324)]);
    }

    #[test]
    fn truncated_and_zero_sector_size_handled_safely() {
        let err = scan_mpeg_clips(
            &[0u8; 4096][..],
            &MpegScanOptions {
                sector_size: 0,
                ..MpegScanOptions::default()
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Truncated pack headers of every length 0..24 must never panic.
        let hdr = mpeg2_pack_header(12345, 25_200, 5);
        for len in 0..=hdr.len() {
            let _ = parse_mpeg_pack_header(&hdr[..len]);
            let clips = scan_mpeg_clips(&hdr[..len], &MpegScanOptions::default(), |_| {}).unwrap();
            assert!(clips.is_empty());
        }
    }

    #[test]
    fn mpeg2_unbounded_pes_length_zero_recovers_full_clip() {
        let mut expected = Vec::new();
        for i in 0..10u64 {
            let scr = i * 9000;
            if i == 3 {
                expected.extend_from_slice(&mpeg2_ac3_pack_2048(scr, 0));
            } else {
                let mut pack = mpeg2_pack_header(scr, 25_200, 0);
                let payload = if i == 0 {
                    video_seq_header(720, 480, 4, true)
                } else {
                    vec![0x00, 0x00, 0x01, 0x00, 0x12, 0x34]
                };
                // Build a video PES packet with PES_packet_length == 0 (unbounded, valid in ISO/IEC 13818-1).
                let mut pes = mpeg2_pes(0xE0, &payload, 0, Some(scr + 9000), 2048 - pack.len());
                pes[4] = 0x00;
                pes[5] = 0x00;
                pack.extend_from_slice(&pes);
                assert_eq!(pack.len(), 2048);
                expected.extend_from_slice(&pack);
            }
        }

        let mut disc = vec![0u8; 4096];
        let start_off = disc.len() as u64;
        disc.extend_from_slice(&expected);
        disc.extend_from_slice(&vec![0u8; 4096]);

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let c = &clips[0];
        assert_eq!(c.pack_count, 10);
        assert_eq!(c.size, expected.len() as u64);
        assert_eq!(c.segments, vec![(start_off, expected.len() as u64)]);
        assert_eq!(c.standard, MpegStreamStandard::Mpeg2);
        assert_eq!(c.width, Some(720));
        assert_eq!(c.height, Some(480));
        assert_eq!(c.fps_x100, Some(2997));
        assert_eq!(c.audio_codec, Some(MpegAudioCodec::Ac3));

        let mut exported = Vec::new();
        let written = export_mpeg_clip(&disc, c, &mut exported, None).unwrap();
        assert_eq!(written, expected.len() as u64);
        assert_eq!(exported, expected);
    }

    #[test]
    fn riff_cdxa_2352_xa_sectored_dat_recovers_all_packs_and_exports_cleanly() {
        let num_packs = 10u64;
        let data_bytes = (num_packs * 2352) as u32;
        let mut dat = Vec::new();
        dat.extend_from_slice(b"RIFF");
        dat.extend_from_slice(&(data_bytes + 36).to_le_bytes());
        dat.extend_from_slice(b"CDXAfmt ");
        dat.extend_from_slice(&16u32.to_le_bytes());
        dat.extend_from_slice(&[0u8; 16]);
        dat.extend_from_slice(b"data");
        dat.extend_from_slice(&data_bytes.to_le_bytes());
        assert_eq!(dat.len(), 44);

        let mut expected_mpeg = Vec::new();
        let mut expected_segments = Vec::new();
        for i in 0..num_packs {
            // 24-byte CD-ROM Mode 2 Form 2 XA sector header
            let mut xa_hdr = [0u8; 24];
            xa_hdr[0..12].copy_from_slice(&[
                0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
            ]);
            xa_hdr[15] = 0x02; // Mode 2
            xa_hdr[18] = 0x62; // Form 2 + real-time + video
            xa_hdr[22] = 0x62;
            dat.extend_from_slice(&xa_hdr);

            let pack_off = dat.len() as u64;
            let seq = (i == 0).then_some((352, 240, 4));
            let pack = mpeg1_vcd_pack_2324(i * 9000, seq, i % 3 == 2);
            dat.extend_from_slice(&pack);
            expected_mpeg.extend_from_slice(&pack);
            expected_segments.push((pack_off, 2324));

            // 4-byte EDC trailer
            dat.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }

        let clips = scan_mpeg_clips(&dat, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        let c = &clips[0];
        assert_eq!(c.pack_count, num_packs);
        assert_eq!(c.size, num_packs * 2324);
        assert_eq!(c.standard, MpegStreamStandard::Mpeg1);
        assert_eq!(c.source_kind, MpegClipSource::VcdSvcd);
        assert_eq!(c.audio_codec, Some(MpegAudioCodec::Mp2));
        assert_eq!(c.width, Some(352));
        assert_eq!(c.height, Some(240));
        assert_eq!(c.fps_x100, Some(2997));
        assert_eq!(c.segments, expected_segments);

        let mut exported = Vec::new();
        let written = export_mpeg_clip(&dat, c, &mut exported, None).unwrap();
        assert_eq!(written, expected_mpeg.len() as u64);
        assert_eq!(exported, expected_mpeg);
    }

    #[test]
    fn mpeg1_packs_with_mpeg2_seq_extension_do_not_split() {
        let mut stream = Vec::new();
        for i in 0..10u64 {
            let mut pack = mpeg1_pack_header(i * 9000, 3528);
            let payload = if i == 0 {
                // Sequence header followed by MPEG-2 sequence extension `00 00 01 B5 14 ...`
                video_seq_header(352, 240, 4, true)
            } else {
                vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x0F]
            };
            let pes = mpeg1_pes(0xE0, &payload, 2324 - pack.len());
            pack.extend_from_slice(&pes);
            assert_eq!(pack.len(), 2324);
            stream.extend_from_slice(&pack);
        }

        let clips = scan_mpeg_clips(&stream, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        assert_eq!(clips[0].pack_count, 10);
        assert_eq!(clips[0].size, 10 * 2324);
        assert_eq!(clips[0].standard, MpegStreamStandard::Mpeg2);
        assert_eq!(clips[0].width, Some(352));
        assert_eq!(clips[0].height, Some(240));
    }

    #[test]
    fn short_cdxa_program_end_resets_cdxa_state() {
        let mut disc = Vec::new();
        // Short 1-pack (< min_clip_packs) RIFF/CDXA clip ending with 00 00 01 B9.
        let mut short_pack = mpeg1_pack_header(0, 3528);
        short_pack.extend_from_slice(&mpeg1_pes(0xE0, &[0x11, 0x22], 200));
        short_pack.extend_from_slice(&[0x00, 0x00, 0x01, 0xB9]);
        disc.extend_from_slice(b"RIFF");
        disc.extend_from_slice(&((short_pack.len() as u32) + 36).to_le_bytes());
        disc.extend_from_slice(b"CDXAfmt ");
        disc.extend_from_slice(&16u32.to_le_bytes());
        disc.extend_from_slice(&[0u8; 16]);
        disc.extend_from_slice(b"data");
        disc.extend_from_slice(&(short_pack.len() as u32).to_le_bytes());
        disc.extend_from_slice(&short_pack);
        // Pad to next 2048-byte sector boundary.
        disc.resize(2048, 0);

        // Follow with a normal 10-pack MPEG-2 video-only stream (no audio, no nav -> ProgramStream).
        for i in 0..10u64 {
            let seq = (i == 0).then_some((720, 480, 4));
            disc.extend_from_slice(&mpeg2_video_pack_2048(i * 9000, seq, 0));
        }

        let clips = scan_mpeg_clips(&disc, &MpegScanOptions::default(), |_| {}).unwrap();
        assert_eq!(clips.len(), 1);
        assert_eq!(clips[0].pack_count, 10);
        assert_eq!(clips[0].source_kind, MpegClipSource::ProgramStream);
    }
}
