//! Best-effort repair of damaged photos and videos on export.
//!
//! Carved and recovered media is often *almost* intact: a JPEG whose header or
//! last sectors were overwritten, a HEIC missing its `meta` box, or a camera
//! video whose recording was cut off before the `moov` index was written.
//! Standard viewers reject all of them. The functions here make them viewable
//! or playable again without touching the source:
//!
//! * [`repair_jpeg`] cuts a truncated or partially overwritten JPEG at the
//!   last intact point of its entropy-coded scan, drops trailing padding and
//!   incomplete escape sequences, and appends a clean `FF D9` end-of-image
//!   marker, so viewers show the intact top part of the photo.
//! * [`repair_jpeg_with_reference`] uses a healthy same-camera reference JPEG
//!   to transplant a damaged/overwritten header chain or inject missing
//!   quantization (`DQT`) and Huffman (`DHT`) tables without clobbering
//!   surviving frame geometry.
//! * [`repair_heic_with_reference`] transplants `ftyp` and `meta` (`hdlr`,
//!   `pitm`, `iinf`, `iprp`/`hvcC`/`ispe`) from a healthy same-camera HEIC and
//!   rewrites `iloc` to point accurately to the surviving HEVC payload.
//! * [`repair_mp4`] patches the size of a truncated or open-ended `mdat` box
//!   when the index survived, and otherwise rebuilds a complete dual-track
//!   `moov` box: video (`avcC`/`hvcC`) and audio (`mp4a` AAC-LC, uncompressed
//!   PCM `sowt`/`twos`/`lpcm`/`in24`/`fl32`, `ac-3`/`ec-3`, `ulaw`/`alaw`)
//!   configurations and timings are transplanted from a healthy reference video
//!   recorded by the same camera, and fresh sample tables (`stts`, `stss`,
//!   `stsc`, `stsz`, `stco`/`co64`) are built by walking `mdat`.
//!
//! Video repairs are described as a list of [`Piece`]s (new bytes and byte
//! ranges of the damaged source), so multi-gigabyte files are never loaded
//! into memory; [`RepairedMedia::write_to`] streams the result.

use std::fmt;
use std::io::{self, Write};

use memchr::memmem;

use crate::bmff::{self, bx as boxed, full, path};
use crate::reader::{ReadAt, read_best_effort};
use crate::util::{be16_at, be32_at, be64_at, read_exact_vec};

/// Audio codec of a rebuilt audio track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AudioCodec {
    /// AAC-LC (`mp4a` with `esds`).
    Aac,
    /// Uncompressed Linear PCM (`sowt`, `twos`, `lpcm`, `in24`, `in32`, `fl32`).
    Lpcm,
    /// Dolby Digital AC-3 (`ac-3`).
    Ac3,
    /// Dolby Digital Plus E-AC-3 (`ec-3`).
    Eac3,
    /// G.711 mu-law (`ulaw`).
    Ulaw,
    /// G.711 A-law (`alaw`).
    Alaw,
}

impl AudioCodec {
    /// Conventional ISOBMFF sample-entry four-character code for this codec.
    pub fn fourcc(self) -> &'static [u8; 4] {
        match self {
            AudioCodec::Aac => b"mp4a",
            AudioCodec::Lpcm => b"sowt",
            AudioCodec::Ac3 => b"ac-3",
            AudioCodec::Eac3 => b"ec-3",
            AudioCodec::Ulaw => b"ulaw",
            AudioCodec::Alaw => b"alaw",
        }
    }
}

impl fmt::Display for AudioCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AudioCodec::Aac => "AAC",
            AudioCodec::Lpcm => "LPCM",
            AudioCodec::Ac3 => "AC-3",
            AudioCodec::Eac3 => "E-AC-3",
            AudioCodec::Ulaw => "u-law",
            AudioCodec::Alaw => "A-law",
        })
    }
}

/// One change made by a repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairAction {
    /// Bytes removed from the end of a truncated JPEG (incomplete escape
    /// sequences, padding, or data after the point of corruption).
    TrimmedJpegTail {
        /// Number of bytes removed.
        bytes: u64,
    },
    /// An `FF D9` end-of-image marker was appended.
    AppendedJpegEoi,
    /// A damaged or missing photo header was transplanted from a reference.
    TransplantedPhotoHeader,
    /// Missing JPEG quantization or Huffman tables were injected from a reference.
    InjectedJpegTables,
    /// A HEIC `meta`/`iloc` index was rewritten for the recovered HEVC payload.
    RebuiltHeicIndex {
        /// Bytes of HEVC payload indexed in `mdat`.
        payload_bytes: u64,
    },
    /// The `mdat` box size was rewritten to cover the data actually present.
    PatchedMdatSize {
        /// Size the header claimed (0 means "to the end of the file").
        old: u64,
        /// Size written.
        new: u64,
    },
    /// A new `moov` index was built from the NAL units in `mdat`.
    RebuiltIndex {
        /// Video samples (access units) indexed.
        samples: u64,
        /// Of which key frames (IDR / IRAP).
        keyframes: u64,
    },
    /// An interleaved audio track was recovered and indexed in `moov`.
    RebuiltAudioIndex {
        /// Audio frames (or PCM sample frames) indexed.
        samples: u64,
        /// Recovered audio codec.
        codec: AudioCodec,
    },
    /// The codec configuration was transplanted from the reference video.
    TransplantedCodecConfig {
        /// Codec of the reference track.
        codec: VideoCodec,
    },
    /// Annex-B start codes were converted to length-prefixed NAL units.
    ConvertedAnnexB {
        /// NAL units converted.
        nal_units: u64,
    },
    /// Bytes of `mdat` that were not part of the video NAL chain (audio,
    /// metadata or garbage) and were left out of the video track.
    SkippedNonVideoData {
        /// Number of bytes skipped.
        bytes: u64,
    },
    /// An incomplete NAL unit at the end of the data was dropped.
    DroppedIncompleteTail {
        /// Number of bytes dropped.
        bytes: u64,
    },
}

impl fmt::Display for RepairAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepairAction::TrimmedJpegTail { bytes } => {
                write!(f, "trimmed {bytes} damaged trailing bytes")
            }
            RepairAction::AppendedJpegEoi => f.write_str("appended JPEG end-of-image marker"),
            RepairAction::TransplantedPhotoHeader => {
                f.write_str("transplanted photo header chain from reference")
            }
            RepairAction::InjectedJpegTables => {
                f.write_str("injected missing JPEG tables from reference")
            }
            RepairAction::RebuiltHeicIndex { payload_bytes } => {
                write!(
                    f,
                    "rebuilt HEIC iloc index for {payload_bytes} bytes of HEVC data"
                )
            }
            RepairAction::PatchedMdatSize { old, new } => {
                write!(f, "patched mdat size from {old} to {new} bytes")
            }
            RepairAction::RebuiltIndex { samples, keyframes } => write!(
                f,
                "rebuilt video index with {samples} frames ({keyframes} key frames)"
            ),
            RepairAction::RebuiltAudioIndex { samples, codec } => {
                write!(f, "rebuilt {codec} audio index with {samples} frames")
            }
            RepairAction::TransplantedCodecConfig { codec } => {
                write!(f, "transplanted {codec} codec configuration from reference")
            }
            RepairAction::ConvertedAnnexB { nal_units } => {
                write!(f, "converted {nal_units} Annex-B NAL units")
            }
            RepairAction::SkippedNonVideoData { bytes } => {
                write!(f, "skipped {bytes} bytes of non-video data")
            }
            RepairAction::DroppedIncompleteTail { bytes } => {
                write!(f, "dropped {bytes} bytes of an incomplete final frame")
            }
        }
    }
}

// ----------------------------------------------------------------- JPEG --

/// A repaired file held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairedFile {
    /// The repaired bytes.
    pub data: Vec<u8>,
    /// What was changed.
    pub actions: Vec<RepairAction>,
}

/// Shortest run of trailing zero bytes treated as padding rather than scan
/// data.
const MIN_ZERO_PADDING: usize = 8;

/// Repairs a truncated or partially overwritten JPEG.
///
/// Returns `None` if `data` is not a JPEG, is already complete (an `FF D9`
/// end-of-image marker is reached), or was damaged before its first scan
/// (no image data to show).
pub fn repair_jpeg(data: &[u8]) -> Option<RepairedFile> {
    if data.len() < 4 || data[..3] != [0xFF, 0xD8, 0xFF] {
        return None;
    }
    let mut pos = 2usize;
    // End of the last SOS header: cuts never go before it.
    let mut scan_floor: Option<usize> = None;
    let cut = 'outer: loop {
        if pos >= data.len() || data[pos] != 0xFF {
            break pos;
        }
        let mut m = pos + 1;
        while m < data.len() && data[m] == 0xFF {
            m += 1;
        }
        let Some(&marker) = data.get(m) else {
            break pos;
        };
        match marker {
            0xD9 => return None,
            0x01 | 0xD0..=0xD7 => {
                pos = m + 1;
                continue;
            }
            0xC0..=0xFE if marker != 0xD8 => {}
            _ => break pos,
        }
        let Some(len) = be16_at(data, m + 1).map(usize::from) else {
            break pos;
        };
        let seg_end = m + 1 + len;
        if len < 2 || seg_end > data.len() {
            break pos;
        }
        if marker != 0xDA {
            pos = seg_end;
            continue;
        }
        scan_floor = Some(seg_end);
        // Entropy-coded data: FF is followed by a stuffed 00, a restart
        // marker, fill, or the next marker.
        let mut i = seg_end;
        loop {
            let Some(k) = memchr::memchr(0xFF, &data[i..]) else {
                break 'outer data.len();
            };
            let f = i + k;
            match data.get(f + 1) {
                None => break 'outer f,
                Some(0x00 | 0xD0..=0xD7) => i = f + 2,
                Some(0xFF) => i = f + 1,
                Some(0xD9) => return None,
                Some(0xC0..=0xFE) if data[f + 1] != 0xD8 => {
                    pos = f;
                    continue 'outer;
                }
                Some(_) => break 'outer f,
            }
        }
    };
    let floor = scan_floor?;
    let mut end = cut.max(floor);
    // Drop trailing fill bytes and zero padding left by unwritten sectors.
    while end > floor && data[end - 1] == 0xFF {
        end -= 1;
    }
    let zeros = data[floor..end]
        .iter()
        .rev()
        .take_while(|&&b| b == 0)
        .count();
    if zeros >= MIN_ZERO_PADDING {
        end -= zeros;
    }
    let mut out = Vec::with_capacity(end + 2);
    out.extend_from_slice(&data[..end]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    let mut actions = Vec::new();
    if end < data.len() {
        actions.push(RepairAction::TrimmedJpegTail {
            bytes: (data.len() - end) as u64,
        });
    }
    actions.push(RepairAction::AppendedJpegEoi);
    Some(RepairedFile { data: out, actions })
}

/// Report produced by [`repair_jpeg_with_reference`] and [`repair_heic_with_reference`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoRepairReport {
    /// Total bytes written to `out`.
    pub bytes_written: u64,
    /// Actions performed during repair.
    pub actions: Vec<RepairAction>,
    /// Whether the full header chain (or `ftyp`+`meta`) was transplanted from the reference.
    pub header_transplanted: bool,
    /// Whether missing JPEG `DQT` or `DHT` tables were injected from the reference.
    pub tables_injected: bool,
    /// Image width in pixels when known from `SOF` or `ispe`.
    pub width: Option<u32>,
    /// Image height in pixels when known from `SOF` or `ispe`.
    pub height: Option<u32>,
}

/// Maximum number of JPEG marker segments walked before `SOS`.
const MAX_JPEG_MARKERS: usize = 512;

/// Parsed header chain of a JPEG image up to and including the first `SOS`.
struct JpegHeaderChain<'a> {
    /// Individual `(marker_byte, raw_segment_including_ff_marker)` segments before `SOS`.
    pre_sos: Vec<(u8, &'a [u8])>,
    /// The `SOS` (`FF DA ...`) segment bytes, if reached.
    sos: Option<&'a [u8]>,
    /// Byte offset right after `SOS` where entropy scan starts.
    scan_start: Option<usize>,
    /// Extracted `(width, height)` from `SOF0`..`SOF3`.
    dims: Option<(u32, u32)>,
    has_dqt: bool,
    has_dht: bool,
    has_sof: bool,
}

fn parse_jpeg_header_chain(data: &[u8]) -> Option<JpegHeaderChain<'_>> {
    if data.len() < 4 || data[..2] != [0xFF, 0xD8] {
        return None;
    }
    let mut chain = JpegHeaderChain {
        pre_sos: Vec::new(),
        sos: None,
        scan_start: None,
        dims: None,
        has_dqt: false,
        has_dht: false,
        has_sof: false,
    };
    let mut pos = 2usize;
    for _ in 0..MAX_JPEG_MARKERS {
        if pos >= data.len() || data[pos] != 0xFF {
            break;
        }
        let seg_start = pos;
        let mut m = pos + 1;
        while m < data.len() && data[m] == 0xFF {
            m += 1;
        }
        let Some(&marker) = data.get(m) else {
            break;
        };
        if marker == 0xD9 {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos = m + 1;
            continue;
        }
        if !(0xC0..=0xFE).contains(&marker) || marker == 0xD8 {
            break;
        }
        let Some(len) = be16_at(data, m + 1).map(usize::from) else {
            break;
        };
        let seg_end = m + 1 + len;
        if len < 2 || seg_end > data.len() {
            break;
        }
        // Normalise any fill 0xFF bytes by slicing from `m - 1`.
        let seg = &data[m - 1..seg_end];
        let _ = seg_start;
        match marker {
            0xDB => {
                chain.has_dqt = true;
                chain.pre_sos.push((marker, seg));
            }
            0xC4 => {
                chain.has_dht = true;
                chain.pre_sos.push((marker, seg));
            }
            0xC0..=0xC3 => {
                chain.has_sof = true;
                if let (Some(h), Some(w)) = (be16_at(seg, 5), be16_at(seg, 7))
                    && w > 0
                    && h > 0
                {
                    chain.dims = Some((u32::from(w), u32::from(h)));
                }
                chain.pre_sos.push((marker, seg));
            }
            0xDA => {
                chain.sos = Some(seg);
                chain.scan_start = Some(seg_end);
                break;
            }
            _ => {
                chain.pre_sos.push((marker, seg));
            }
        }
        pos = seg_end;
    }
    Some(chain)
}

/// Walks a JPEG entropy-coded scan starting at `start`, stopping at `FF D9`
/// (returning `(clean_end, saw_eoi, trimmed_bytes)`) or the first invalid
/// marker / incomplete escape, and strips trailing fill/zero padding.
fn clean_jpeg_scan(data: &[u8], start: usize) -> (usize, bool, u64) {
    let mut i = start;
    let mut saw_eoi = false;
    let cut = loop {
        let Some(k) = memchr::memchr(0xFF, &data[i..]) else {
            break data.len();
        };
        let f = i + k;
        match data.get(f + 1) {
            None => break f,
            Some(0x00 | 0xD0..=0xD7) => i = f + 2,
            Some(0xFF) => i = f + 1,
            Some(0xD9) => {
                saw_eoi = true;
                break f;
            }
            Some(m) if (0xC0..=0xFE).contains(m) && *m != 0xD8 => {
                // Another scan (progressive) or trailing marker; keep walking if valid segment.
                if let Some(len) = be16_at(data, f + 2).map(usize::from)
                    && len >= 2
                    && f + 2 + len <= data.len()
                {
                    i = f + 2 + len;
                    continue;
                }
                break f;
            }
            Some(_) => break f,
        }
    };
    let mut end = cut.max(start);
    while end > start && data[end - 1] == 0xFF {
        end -= 1;
    }
    if !saw_eoi {
        let zeros = data[start..end]
            .iter()
            .rev()
            .take_while(|&&b| b == 0)
            .count();
        if zeros >= MIN_ZERO_PADDING {
            end -= zeros;
        }
    }
    let expected_end = if saw_eoi { cut + 2 } else { end };
    let trimmed =
        (data.len().saturating_sub(expected_end)).saturating_add(cut.saturating_sub(end)) as u64;
    (end, saw_eoi, trimmed)
}

/// Locates the best surviving JPEG entropy-coded scan slice inside `broken`
/// when the JPEG header itself was overwritten or stripped.
fn locate_surviving_jpeg_scan(broken: &[u8]) -> Option<(usize, usize, bool)> {
    // 1. If an intact SOS marker (`FF DA`) survived somewhere inside `broken`,
    // prefer the scan right after it.
    let mut search = 0usize;
    while search + 10 <= broken.len() {
        let Some(rel) = memmem::find(&broken[search..], &[0xFF, 0xDA]) else {
            break;
        };
        let at = search + rel;
        if let Some(len) = be16_at(broken, at + 2).map(usize::from)
            && (6..=32).contains(&len)
            && at + 2 + len < broken.len()
        {
            let ns = broken[at + 4];
            if (1..=4).contains(&ns) && len == 6 + 2 * usize::from(ns) {
                let scan_start = at + 2 + len;
                let (end, saw_eoi, _) = clean_jpeg_scan(broken, scan_start);
                if end > scan_start {
                    return Some((scan_start, end, saw_eoi));
                }
            }
        }
        search = at + 2;
    }

    // 2. Otherwise partition `broken` into maximal valid entropy-coded runs
    // (where every 0xFF is followed by 0x00, 0xD0..=0xD7, or 0xFF, ending at
    // 0xFF 0xD9 or any invalid marker) and pick the best surviving scan run.
    let mut best: Option<(usize, usize, bool, usize)> = None; // (start, end, saw_eoi, score)
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < broken.len() && steps < 65_536 {
        steps += 1;
        // Skip leading runs of zeros or 0xFF padding (>= 8 identical bytes).
        if broken[pos] == 0x00 || broken[pos] == 0xFF {
            let b = broken[pos];
            let run = broken[pos..].iter().take_while(|&&x| x == b).count();
            if run >= MIN_ZERO_PADDING {
                pos += run;
                continue;
            }
        }
        // Skip leading non-scan invalid FF xx marker bytes.
        if broken[pos] == 0xFF {
            match broken.get(pos + 1) {
                Some(0x00 | 0xD0..=0xD7) => {}
                Some(_) => {
                    pos += 2;
                    continue;
                }
                None => break,
            }
        }
        let run_start = pos;
        let mut i = pos;
        let mut saw_eoi = false;
        let run_end = loop {
            let Some(k) = memchr::memchr(0xFF, &broken[i..]) else {
                break broken.len();
            };
            let f = i + k;
            match broken.get(f + 1) {
                None => break f,
                Some(0x00 | 0xD0..=0xD7) => i = f + 2,
                Some(0xFF) => i = f + 1,
                Some(0xD9) => {
                    saw_eoi = true;
                    break f;
                }
                Some(_) => break f,
            }
        };
        let mut s = run_start;
        let mut e = run_end;
        // Trim leading constant-byte overwrite blocks inside the run.
        while e.saturating_sub(s) >= MIN_ZERO_PADDING {
            let first = broken[s];
            let same = broken[s..e].iter().take_while(|&&x| x == first).count();
            if same >= MIN_ZERO_PADDING {
                s += same;
            } else {
                break;
            }
        }
        while e > s && broken[e - 1] == 0xFF {
            e -= 1;
        }
        if !saw_eoi {
            let zeros = broken[s..e].iter().rev().take_while(|&&b| b == 0).count();
            if zeros >= MIN_ZERO_PADDING {
                e -= zeros;
            }
        }
        let len = e.saturating_sub(s);
        if len > 0 {
            // Prefer runs ending cleanly at EOI, weighted by byte length.
            let score = len.saturating_add(if saw_eoi && len >= 16 { len / 2 } else { 0 });
            if best.is_none_or(|b| score > b.3) {
                best = Some((s, e, saw_eoi, score));
            }
        }
        pos = if run_end >= broken.len() {
            broken.len()
        } else {
            run_end + 2
        };
    }
    best.map(|(s, e, eoi, _)| (s, e, eoi))
}

/// Repairs a damaged JPEG using a healthy reference JPEG from the same camera.
///
/// Handles both:
/// * **Case A (header damaged/overwritten, raw entropy scan survives):** splices
///   the reference JPEG's complete header chain (`SOI` + `APP*` + `DQT` + `SOF` +
///   `DHT` + `DRI` + `SOS`) onto the surviving entropy-coded scan body,
///   handling `FF 00` stuffing and `RST` markers, trimming trailing garbage, and
///   emitting a valid `FF D9` `EOI`.
/// * **Case B (partial header survives, missing `DQT`/`DHT` or missing `EOI`):**
///   preserves the broken JPEG's surviving `SOF` geometry and metadata, injects
///   only the missing `DQT`/`DHT` tables from `reference`, cleans the scan tail,
///   and ensures a clean `FF D9` `EOI`.
///
/// # Errors
///
/// Returns `InvalidInput` if `reference` is not a valid JPEG, `InvalidData` if
/// no entropy-coded scan survives in `broken`, or propagates writer I/O errors.
pub fn repair_jpeg_with_reference(
    broken: &[u8],
    reference: &[u8],
    out: &mut dyn Write,
) -> io::Result<PhotoRepairReport> {
    let ref_hdr = parse_jpeg_header_chain(reference).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "reference is not a valid JPEG")
    })?;
    let ref_sos = ref_hdr.sos.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference JPEG is missing SOS header",
        )
    })?;
    if !ref_hdr.has_sof || !ref_hdr.has_dqt {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference JPEG is missing SOF or DQT tables",
        ));
    }

    let mut actions = Vec::new();
    let mut buf = Vec::with_capacity(broken.len().saturating_add(reference.len().min(65_536)) + 16);

    // Check Case B: intact SOI + SOF + SOS survived in `broken`.
    if let Some(brk_hdr) = parse_jpeg_header_chain(broken)
        && brk_hdr.has_sof
        && let (Some(brk_sos), Some(scan_start)) = (brk_hdr.sos, brk_hdr.scan_start)
    {
        let (scan_end, saw_eoi, trimmed) = clean_jpeg_scan(broken, scan_start);
        if scan_end > scan_start {
            let need_dqt = !brk_hdr.has_dqt;
            let need_dht = !brk_hdr.has_dht && ref_hdr.has_dht;

            buf.extend_from_slice(&[0xFF, 0xD8]);
            for &(_, seg) in &brk_hdr.pre_sos {
                buf.extend_from_slice(seg);
            }
            if need_dqt {
                for &(m, seg) in &ref_hdr.pre_sos {
                    if m == 0xDB {
                        buf.extend_from_slice(seg);
                    }
                }
            }
            if need_dht {
                for &(m, seg) in &ref_hdr.pre_sos {
                    if m == 0xC4 {
                        buf.extend_from_slice(seg);
                    }
                }
            }
            if need_dqt || need_dht {
                actions.push(RepairAction::InjectedJpegTables);
            }
            buf.extend_from_slice(brk_sos);
            buf.extend_from_slice(&broken[scan_start..scan_end]);
            buf.extend_from_slice(&[0xFF, 0xD9]);
            if trimmed > 0 {
                actions.push(RepairAction::TrimmedJpegTail { bytes: trimmed });
            }
            if !saw_eoi {
                actions.push(RepairAction::AppendedJpegEoi);
            }
            out.write_all(&buf)?;
            let dims = brk_hdr.dims.or(ref_hdr.dims);
            return Ok(PhotoRepairReport {
                bytes_written: buf.len() as u64,
                actions,
                header_transplanted: false,
                tables_injected: need_dqt || need_dht,
                width: dims.map(|d| d.0),
                height: dims.map(|d| d.1),
            });
        }
    }

    // Case A: Header damaged/overwritten; splice reference header chain onto
    // surviving entropy scan body.
    let (scan_start, scan_end, saw_eoi) = locate_surviving_jpeg_scan(broken).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no surviving JPEG entropy scan found in damaged file",
        )
    })?;

    buf.extend_from_slice(&[0xFF, 0xD8]);
    for &(_, seg) in &ref_hdr.pre_sos {
        buf.extend_from_slice(seg);
    }
    buf.extend_from_slice(ref_sos);
    buf.extend_from_slice(&broken[scan_start..scan_end]);
    buf.extend_from_slice(&[0xFF, 0xD9]);

    actions.push(RepairAction::TransplantedPhotoHeader);
    let tail_removed = broken
        .len()
        .saturating_sub(if saw_eoi { scan_end + 2 } else { scan_end })
        as u64;
    if tail_removed > 0 {
        actions.push(RepairAction::TrimmedJpegTail {
            bytes: tail_removed,
        });
    }
    if !saw_eoi {
        actions.push(RepairAction::AppendedJpegEoi);
    }
    out.write_all(&buf)?;
    Ok(PhotoRepairReport {
        bytes_written: buf.len() as u64,
        actions,
        header_transplanted: true,
        tables_injected: false,
        width: ref_hdr.dims.map(|d| d.0),
        height: ref_hdr.dims.map(|d| d.1),
    })
}

/// Looks up the 4-byte `item_type` (e.g. `b"hvc1"` or `b"grid"`) for `item_id` inside
/// a HEIF `meta` box's `iinf` child.
fn heic_item_type(meta_children: &[u8], item_id: u32) -> Option<[u8; 4]> {
    let iinf = bmff::child(meta_children, b"iinf")?;
    let entries = match iinf.first()? {
        0 => iinf.get(6..)?,
        _ => iinf.get(8..)?,
    };
    for b in bmff::boxes(entries) {
        if &b.typ != b"infe" {
            continue;
        }
        let (id, itype) = match b.payload.first()? {
            2 => (be16_at(b.payload, 4).map(u32::from)?, b.payload.get(8..12)?),
            3 => (be32_at(b.payload, 4)?, b.payload.get(10..14)?),
            _ => continue,
        };
        if id == item_id {
            let arr: [u8; 4] = itype.try_into().ok()?;
            return Some(arr);
        }
    }
    None
}

/// Builds clean single-item `hvc1` `meta` child boxes (`hdlr`, optional `dinf`, `pitm`,
/// `iinf`, `iprp` with `hvcC` and optional `ispe`) for item ID 1. Used when the reference
/// HEIC's primary item is a tiled `grid` derived image so the repaired raw HEVC payload
/// is declared as an `hvc1` image item instead of a broken `grid` descriptor.
fn build_single_hvc1_meta_children(
    hdlr_payload: &[u8],
    dinf_payload: Option<&[u8]>,
    hvcc_payload: &[u8],
    ispe_payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(boxed(b"hdlr", hdlr_payload));
    if let Some(dinf) = dinf_payload {
        out.extend(boxed(b"dinf", dinf));
    }
    out.extend(full(b"pitm", 0, &1u16.to_be_bytes()));

    let mut infe_body = Vec::with_capacity(9);
    infe_body.extend_from_slice(&1u16.to_be_bytes()); // item_ID = 1
    infe_body.extend_from_slice(&0u16.to_be_bytes()); // item_protection_index = 0
    infe_body.extend_from_slice(b"hvc1"); // item_type
    infe_body.push(0); // empty null-terminated item_name
    let infe = full(b"infe", 2 << 24, &infe_body);
    let mut iinf_body = Vec::with_capacity(2 + infe.len());
    iinf_body.extend_from_slice(&1u16.to_be_bytes()); // entry_count = 1
    iinf_body.extend_from_slice(&infe);
    out.extend(full(b"iinf", 0, &iinf_body));

    let mut ipco_inner = boxed(b"hvcC", hvcc_payload);
    let mut ipma_body = Vec::with_capacity(12);
    ipma_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    ipma_body.extend_from_slice(&1u16.to_be_bytes()); // item_ID = 1
    if let Some(ispe) = ispe_payload {
        ipco_inner.extend(boxed(b"ispe", ispe));
        ipma_body.push(2); // association_count = 2
        ipma_body.push(0x81); // property 1 (hvcC), essential = 1
        ipma_body.push(0x02); // property 2 (ispe), essential = 0
    } else {
        ipma_body.push(1); // association_count = 1
        ipma_body.push(0x81); // property 1 (hvcC), essential = 1
    }
    let ipco = boxed(b"ipco", &ipco_inner);
    let ipma = full(b"ipma", 0, &ipma_body);
    let mut iprp_inner = Vec::with_capacity(ipco.len() + ipma.len());
    iprp_inner.extend_from_slice(&ipco);
    iprp_inner.extend_from_slice(&ipma);
    out.extend(boxed(b"iprp", &iprp_inner));
    out
}

/// Builds a clean HEIF `iloc` box pointing `item_id` to `(offset, length)`.
fn build_heic_iloc(item_id: u32, offset: u64, length: u64, wide: bool) -> Vec<u8> {
    let use_v2 = item_id > u32::from(u16::MAX);
    let version: u32 = if use_v2 { 2 << 24 } else { 0 };
    let field_size: u8 = if wide { 8 } else { 4 };
    let mut body = Vec::with_capacity(32);
    body.push((field_size << 4) | field_size); // offset_size | length_size
    body.push(0); // base_offset_size = 0, index_size = 0
    if use_v2 {
        body.extend_from_slice(&1u32.to_be_bytes()); // item_count
        body.extend_from_slice(&item_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // construction_method = file offset
    } else {
        body.extend_from_slice(&1u16.to_be_bytes()); // item_count
        body.extend_from_slice(&(item_id as u16).to_be_bytes());
    }
    body.extend_from_slice(&0u16.to_be_bytes()); // data_reference_index = this file
    body.extend_from_slice(&1u16.to_be_bytes()); // extent_count = 1
    if wide {
        body.extend_from_slice(&offset.to_be_bytes());
        body.extend_from_slice(&length.to_be_bytes());
    } else {
        body.extend_from_slice(&(offset as u32).to_be_bytes());
        body.extend_from_slice(&(length as u32).to_be_bytes());
    }
    full(b"iloc", version, &body)
}

/// Locates surviving HEVC payload inside a damaged HEIC buffer.
///
/// Supports `mdat`-wrapped length-prefixed HEVC NALs, raw length-prefixed HEVC
/// NALs, and Annex-B start-code HEVC NALs (converted to `nal_len`-prefixed).
fn extract_heic_hevc_payload(broken: &[u8], nal_len: u8) -> Option<Vec<u8>> {
    // 1. Check if `broken` has an `mdat` box (possibly after `ftyp` or at offset 0).
    let raw_slice: &[u8] = if let Some(mdat) = bmff::boxes(broken).find(|b| &b.typ == b"mdat") {
        mdat.payload
    } else if let Some(rel) = memmem::find(broken, b"mdat")
        && rel >= 4
    {
        let size32 = be32_at(broken, rel - 4).unwrap_or(0);
        let hdr_len = if size32 == 1 && rel + 12 <= broken.len() {
            12
        } else {
            4
        };
        let payload_start = rel + hdr_len;
        let payload_end = match size32 {
            0 => broken.len(),
            1 => {
                let sz = be64_at(broken, rel + 4).unwrap_or(0) as usize;
                (rel - 4).saturating_add(sz).min(broken.len())
            }
            s if s >= 8 => (rel - 4).saturating_add(s as usize).min(broken.len()),
            _ => broken.len(),
        };
        if payload_start < payload_end {
            &broken[payload_start..payload_end]
        } else {
            broken
        }
    } else {
        broken
    };

    if raw_slice.len() < 4 {
        return None;
    }

    let mut cur = Cursor::new(&raw_slice);
    let end = raw_slice.len() as u64;

    // 2. Annex-B HEVC check.
    if raw_slice.starts_with(&[0, 0, 1]) || raw_slice.starts_with(&[0, 0, 0, 1]) {
        let scan = scan_annex_b(&mut cur, VideoCodec::Hevc, 0, end, false);
        if scan.nals.iter().any(|n| n.info.vcl) {
            let mut out = Vec::with_capacity(raw_slice.len());
            for n in &scan.nals {
                let be = n.len.to_be_bytes();
                out.extend_from_slice(&be[8 - usize::from(nal_len)..]);
                out.extend_from_slice(&raw_slice[n.offset as usize..(n.offset + n.len) as usize]);
            }
            return Some(out);
        }
    }

    // 3. Length-prefixed HEVC NAL scan.
    let scan = scan_length_prefixed(&mut cur, VideoCodec::Hevc, nal_len, &[], 0, end);
    if scan.nals.iter().any(|n| n.info.vcl) {
        let mut out = Vec::with_capacity(raw_slice.len());
        for n in &scan.nals {
            let s = n.prefix_at as usize;
            let e = (n.offset + n.len) as usize;
            if e <= raw_slice.len() {
                out.extend_from_slice(&raw_slice[s..e]);
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }

    None
}

/// Repairs a damaged HEIC photo using a healthy reference HEIC from the same
/// camera.
///
/// Extracts `ftyp` and `meta` (`hdlr`, `pitm`, `iinf`, `iprp`/`hvcC`/`ispe`)
/// from `reference`, locates surviving HEVC NAL units (`mdat` or raw
/// length-prefixed / Annex-B HEVC slice data) inside `broken`, rewrites `iloc`
/// so the primary item points to the exact repaired `mdat` extent, and writes
/// a structurally valid HEIC file to `out`.
///
/// # Errors
///
/// Returns `InvalidInput` if `reference` is not a valid HEIC (`ftyp` + `meta`
/// with `pict` handler and `hvcC`), `InvalidData` if no HEVC image payload
/// survives in `broken`, or propagates writer I/O errors.
pub fn repair_heic_with_reference(
    broken: &[u8],
    reference: &[u8],
    out: &mut dyn Write,
) -> io::Result<PhotoRepairReport> {
    let ref_ftyp_box = bmff::boxes(reference)
        .find(|b| &b.typ == b"ftyp")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference HEIC is missing ftyp box",
            )
        })?;
    let ref_ftyp = boxed(b"ftyp", ref_ftyp_box.payload);

    let ref_meta = bmff::boxes(reference)
        .find(|b| &b.typ == b"meta")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference HEIC is missing meta box",
            )
        })?;
    let meta_children = ref_meta.payload.get(4..).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference HEIC meta box is truncated",
        )
    })?;
    let hdlr = bmff::child(meta_children, b"hdlr").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference HEIC meta is missing hdlr",
        )
    })?;
    if hdlr.get(8..12) != Some(b"pict") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference HEIC meta handler is not pict",
        ));
    }

    // Extract primary item ID from `pitm`.
    let primary_id: u32 = bmff::child(meta_children, b"pitm")
        .and_then(|p| match p.first() {
            Some(0) => be16_at(p, 4).map(u32::from),
            Some(1) => be32_at(p, 4),
            _ => None,
        })
        .unwrap_or(1);

    // Extract `hvcC` NAL length size and `ispe` dimensions from `iprp -> ipco`.
    let ipco = bmff::path(meta_children, &[b"iprp", b"ipco"]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference HEIC is missing iprp/ipco",
        )
    })?;
    let hvcc = bmff::child(ipco, b"hvcC").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reference HEIC is missing hvcC configuration",
        )
    })?;
    let nal_len = hvcc.get(21).map_or(4, |b| (b & 3) + 1);
    let nal_len = if nal_len == 3 { 4 } else { nal_len };
    let ispe = bmff::child(ipco, b"ispe");
    let dims = ispe.and_then(|ispe| {
        let w = be32_at(ispe, 4)?;
        let h = be32_at(ispe, 8)?;
        (w > 0 && h > 0).then_some((w, h))
    });

    let payload = extract_heic_hevc_payload(broken, nal_len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no surviving HEVC image data found in damaged HEIC",
        )
    })?;

    // If the reference primary item is a tiled `grid` derived image (standard iPhone/Android
    // HEIC), pointing that `grid` item directly at raw HEVC NALs produces an invalid file
    // because decoders expect an 8-byte ImageGrid header + `dimg` tile references.
    // Synthesize a clean single-item `hvc1` `pitm`/`iinf`/`ipma` referencing `hvcC` & `ispe`.
    let is_grid_primary = heic_item_type(meta_children, primary_id) == Some(*b"grid");
    let (effective_primary_id, kept_meta_children) = if is_grid_primary {
        let dinf = bmff::child(meta_children, b"dinf");
        (
            1u32,
            build_single_hvc1_meta_children(hdlr, dinf, hvcc, ispe),
        )
    } else {
        // Collect non-location child boxes from reference `meta` (keep hdlr, pitm,
        // iinf, iprp, dinf; drop stale iloc / idat / iref that would reference
        // offsets from the reference file).
        let mut kept = Vec::with_capacity(meta_children.len());
        for b in bmff::boxes(meta_children) {
            if matches!(&b.typ, b"iloc" | b"idat" | b"iref") {
                continue;
            }
            kept.extend(boxed(&b.typ, b.payload));
        }
        (primary_id, kept)
    };

    let mdat_box = boxed(b"mdat", &payload);
    let mdat_hdr_len = mdat_box.len() - payload.len();

    let build_meta = |offset: u64, wide: bool| -> Vec<u8> {
        let mut inner = kept_meta_children.clone();
        inner.extend(build_heic_iloc(
            effective_primary_id,
            offset,
            payload.len() as u64,
            wide,
        ));
        full(b"meta", 0, &inner)
    };

    // Pass 1: measure with 32-bit iloc offsets; switch to 64-bit if needed.
    let probe_meta = build_meta(0, false);
    let mdat_payload_off = (ref_ftyp.len() + probe_meta.len() + mdat_hdr_len) as u64;
    let wide = mdat_payload_off.saturating_add(payload.len() as u64) > u64::from(u32::MAX);
    let final_meta = if wide {
        let probe64 = build_meta(0, true);
        let off64 = (ref_ftyp.len() + probe64.len() + mdat_hdr_len) as u64;
        build_meta(off64, true)
    } else {
        build_meta(mdat_payload_off, false)
    };

    out.write_all(&ref_ftyp)?;
    out.write_all(&final_meta)?;
    out.write_all(&mdat_box)?;

    let bytes_written = (ref_ftyp.len() + final_meta.len() + mdat_box.len()) as u64;
    Ok(PhotoRepairReport {
        bytes_written,
        actions: vec![
            RepairAction::TransplantedPhotoHeader,
            RepairAction::RebuiltHeicIndex {
                payload_bytes: payload.len() as u64,
            },
        ],
        header_transplanted: true,
        tables_injected: false,
        width: dims.map(|d| d.0),
        height: dims.map(|d| d.1),
    })
}

// ------------------------------------------------------------------ MP4 --

/// Video codec of a rebuilt track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    /// H.264 / AVC (`avc1`, `avc3`).
    H264,
    /// H.265 / HEVC (`hvc1`, `hev1`).
    Hevc,
}

impl fmt::Display for VideoCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VideoCodec::H264 => "H.264",
            VideoCodec::Hevc => "HEVC",
        })
    }
}

/// One piece of a repaired file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// New bytes.
    Bytes(Vec<u8>),
    /// A byte range of the damaged source.
    Source {
        /// Source offset.
        offset: u64,
        /// Length.
        len: u64,
    },
    /// A NAL unit of the damaged source written with a big-endian length
    /// prefix of `prefix` bytes (Annex-B conversion).
    Nal {
        /// Source offset of the NAL unit (after its start code).
        offset: u64,
        /// NAL unit length.
        len: u64,
        /// Length-prefix width in bytes (1, 2 or 4).
        prefix: u8,
    },
}

impl Piece {
    /// Output length of the piece.
    pub fn len(&self) -> u64 {
        match self {
            Piece::Bytes(b) => b.len() as u64,
            Piece::Source { len, .. } => *len,
            Piece::Nal { len, prefix, .. } => len + u64::from(*prefix),
        }
    }

    /// Whether the piece is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A repaired video, described as pieces of new bytes and source ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairedMedia {
    /// The output, in order.
    pub pieces: Vec<Piece>,
    /// What was changed.
    pub actions: Vec<RepairAction>,
    /// Codec of the rebuilt video track, when the index was rebuilt.
    pub codec: Option<VideoCodec>,
    /// Codec of the rebuilt audio track, when audio was also recovered.
    pub audio_codec: Option<AudioCodec>,
    /// Number of audio frames (or PCM sample frames) recovered.
    pub audio_frames_recovered: u64,
}

impl RepairedMedia {
    /// Total output length in bytes.
    pub fn len(&self) -> u64 {
        self.pieces.iter().map(Piece::len).sum()
    }

    /// Whether the output is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Streams the repaired file to `out`, reading source ranges from
    /// `broken` (the same source passed to [`repair_mp4`]). Returns the
    /// number of bytes written.
    pub fn write_to(&self, broken: &dyn ReadAt, out: &mut dyn Write) -> io::Result<u64> {
        let mut buf = vec![0u8; 1 << 20];
        let mut written = 0u64;
        for p in &self.pieces {
            match p {
                Piece::Bytes(b) => out.write_all(b)?,
                Piece::Source { offset, len } => copy_range(broken, *offset, *len, &mut buf, out)?,
                Piece::Nal {
                    offset,
                    len,
                    prefix,
                } => {
                    let be = len.to_be_bytes();
                    out.write_all(&be[8 - usize::from(*prefix)..])?;
                    copy_range(broken, *offset, *len, &mut buf, out)?;
                }
            }
            written += p.len();
        }
        Ok(written)
    }

    /// The repaired file in memory. Intended for small files and tests;
    /// prefer [`RepairedMedia::write_to`].
    pub fn to_vec(&self, broken: &dyn ReadAt) -> io::Result<Vec<u8>> {
        let mut v = Vec::with_capacity(usize::try_from(self.len()).unwrap_or(0).min(1 << 30));
        self.write_to(broken, &mut v)?;
        Ok(v)
    }
}

fn copy_range(
    src: &dyn ReadAt,
    offset: u64,
    len: u64,
    buf: &mut [u8],
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(buf.len() as u64) as usize;
        let got = read_best_effort(src, offset + done, &mut buf[..n]);
        if got < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("source unreadable at {}", offset + done + got as u64),
            ));
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
    }
    Ok(())
}

/// Why a video could not be repaired.
#[derive(Debug)]
pub enum RepairError {
    /// The input is not an ISO base media file with an `mdat` box.
    NotRecognized,
    /// Nothing to repair: the index and `mdat` are intact.
    NotDamaged,
    /// The index is missing and no reference video was given.
    NeedsReference,
    /// The reference video has no usable H.264 / HEVC video track.
    BadReference(&'static str),
    /// No decodable video NAL units were found in `mdat`.
    NoVideoData,
    /// Reading a source failed.
    Io(io::Error),
}

impl fmt::Display for RepairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepairError::NotRecognized => f.write_str("not an MP4/MOV file with media data"),
            RepairError::NotDamaged => f.write_str("the video index is intact"),
            RepairError::NeedsReference => f.write_str(
                "the video index is missing; a healthy reference video from the same camera is needed",
            ),
            RepairError::BadReference(why) => write!(f, "unusable reference video: {why}"),
            RepairError::NoVideoData => f.write_str("no video frames found in the media data"),
            RepairError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for RepairError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RepairError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RepairError {
    fn from(e: io::Error) -> Self {
        RepairError::Io(e)
    }
}

/// Largest `moov` (or reference `moov`) loaded into memory.
const MAX_MOOV: u64 = 64 << 20;
/// Largest NAL unit accepted while walking `mdat`.
const MAX_NAL: u64 = 64 << 20;
/// Largest access unit (frame).
const MAX_SAMPLE: u64 = 256 << 20;
/// Bound on indexed samples and converted NAL units.
const MAX_SAMPLES: usize = 8 << 20;
const MAX_NALS: usize = 4 << 20;
/// How far ahead the NAL walker searches to resynchronise after non-video
/// data.
const MAX_RESYNC: u64 = 16 << 20;

/// A top-level box.
#[derive(Debug, Clone, Copy)]
struct TopBox {
    typ: [u8; 4],
    start: u64,
    header: u64,
    /// Declared total size (0 means "to the end of the file").
    declared: u64,
    /// End, clamped to the end of the source.
    end: u64,
    overrun: bool,
}

fn top_boxes(r: &dyn ReadAt) -> Vec<TopBox> {
    let len = r.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    while pos + 8 <= len && out.len() < 4096 {
        let mut h = [0u8; 16];
        let n = read_best_effort(r, pos, &mut h);
        if n < 8 || !bmff::plausible_fourcc(&h[4..8]) {
            break;
        }
        let typ = [h[4], h[5], h[6], h[7]];
        let size32 = u64::from(u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
        let (declared, header, size) = match size32 {
            0 => (0, 8, len - pos),
            1 => {
                if n < 16 {
                    break;
                }
                let l = u64::from_be_bytes(h[8..16].try_into().unwrap_or([0; 8]));
                if l < 16 {
                    break;
                }
                (l, 16, l)
            }
            s if s < 8 => break,
            s => (s, 8, s),
        };
        let raw_end = pos.saturating_add(size);
        let overrun = raw_end > len;
        let end = raw_end.min(len);
        out.push(TopBox {
            typ,
            start: pos,
            header,
            declared,
            end,
            overrun,
        });
        if overrun || end <= pos {
            break;
        }
        pos = end;
    }
    out
}

/// Repairs a truncated or unfinalized MP4 / MOV / camera video.
///
/// * If the `moov` index is present but `mdat` is open-ended (size 0) or
///   claims more bytes than exist, the `mdat` size is patched.
/// * If the `moov` index is missing or unusable, `reference` (a healthy
///   video from the same camera and settings) is required: its video and audio
///   codec configurations and timing are combined with fresh sample tables
///   rebuilt from the H.264 / HEVC NAL units and interleaved audio frames
///   (AAC-LC, LPCM, AC-3 / E-AC-3, u-law / A-law) in the damaged `mdat`.
pub fn repair_mp4(
    broken: &dyn ReadAt,
    reference: Option<&dyn ReadAt>,
) -> Result<RepairedMedia, RepairError> {
    let boxes = top_boxes(broken);
    let mdat = boxes
        .iter()
        .find(|b| &b.typ == b"mdat")
        .copied()
        .ok_or(RepairError::NotRecognized)?;
    let moov_ok = boxes.iter().any(|b| {
        &b.typ == b"moov"
            && !b.overrun
            && b.end - b.start <= MAX_MOOV
            && read_exact_vec(
                broken,
                b.start + b.header,
                (b.end - b.start - b.header) as usize,
            )
            .and_then(|m| bmff::parse_movie(&m))
            .is_some_and(|m| !m.tracks.is_empty())
    });
    if moov_ok {
        return patch_mdat(broken, mdat);
    }
    let reference = reference.ok_or(RepairError::NeedsReference)?;
    let config = ReferenceConfig::parse(reference)?;
    let ftyp = boxes
        .iter()
        .find(|b| &b.typ == b"ftyp" && !b.overrun && b.end - b.start <= 4096)
        .and_then(|b| read_exact_vec(broken, b.start, (b.end - b.start) as usize))
        .unwrap_or_else(|| config.ftyp.clone());
    rebuild(broken, mdat, &config, ftyp)
}

fn patch_mdat(broken: &dyn ReadAt, mdat: TopBox) -> Result<RepairedMedia, RepairError> {
    if mdat.declared != 0 && !mdat.overrun {
        return Err(RepairError::NotDamaged);
    }
    let len = broken.len();
    let new = len - mdat.start;
    let header = if mdat.header == 8 {
        let Ok(s) = u32::try_from(new) else {
            // An open-ended 32-bit box cannot hold this size in place.
            return Err(RepairError::NotDamaged);
        };
        let mut h = s.to_be_bytes().to_vec();
        h.extend_from_slice(b"mdat");
        h
    } else {
        let mut h = 1u32.to_be_bytes().to_vec();
        h.extend_from_slice(b"mdat");
        h.extend_from_slice(&new.to_be_bytes());
        h
    };
    let body = mdat.start + mdat.header;
    Ok(RepairedMedia {
        pieces: vec![
            Piece::Source {
                offset: 0,
                len: mdat.start,
            },
            Piece::Bytes(header),
            Piece::Source {
                offset: body,
                len: len - body,
            },
        ],
        actions: vec![RepairAction::PatchedMdatSize {
            old: mdat.declared,
            new,
        }],
        codec: None,
        audio_codec: None,
        audio_frames_recovered: 0,
    })
}

/// Audio track configuration extracted from a healthy reference MP4/MOV or
/// synthesized from in-stream audio headers.
#[derive(Debug, Clone)]
pub(crate) struct AudioReferenceConfig {
    /// Complete `stsd` box for the audio track.
    pub(crate) stsd: Vec<u8>,
    pub(crate) codec: AudioCodec,
    #[allow(dead_code)]
    pub(crate) fourcc: [u8; 4],
    /// Audio media timescale (e.g. 48000 or 44100 Hz).
    pub(crate) timescale: u32,
    /// Sample duration in media timescale ticks (1024 for AAC-LC, 1536 for AC-3, 1 for PCM).
    pub(crate) delta: u32,
    pub(crate) channels: u16,
    #[allow(dead_code)]
    pub(crate) sample_bits: u16,
    /// Bytes per uncompressed sample frame (`channels * bytes_per_sample`), or 0 for compressed codecs.
    pub(crate) pcm_frame_bytes: u32,
    /// Observed sample size stats from reference `stsz`.
    pub(crate) min_sample_size: u32,
    pub(crate) max_sample_size: u32,
    pub(crate) typical_sample_size: u32,
    /// Bitmask of valid AAC 3-bit syntactic element IDs (`1 << id_syn_ele`).
    pub(crate) aac_lead_ids: u8,
    /// Observed exact first bytes of AAC samples from the reference `mdat`.
    pub(crate) aac_lead_bytes: Vec<u8>,
}

impl AudioReferenceConfig {
    /// Builds a default AAC-LC audio configuration (used when reconstructing
    /// audio without a donor reference file).
    pub(crate) fn default_aac(sample_rate: u32, channels: u16) -> Self {
        let sr = if sample_rate > 0 { sample_rate } else { 48_000 };
        let ch = channels.clamp(1, 6);
        let sr_idx = adts_sample_rate_index(sr);
        let asc = ((2u16) << 11) | ((u16::from(sr_idx)) << 7) | ((ch & 0x0F) << 3);
        let asc_bytes = asc.to_be_bytes();
        // Minimal valid ISO/IEC 14496-1 ES_Descriptor wrapping AudioSpecificConfig.
        let esds_body = vec![
            0x03,
            0x19, // ES_DescrTag, len=25
            0x00,
            0x02,
            0x00, // ES_ID=2, flags=0
            0x04,
            0x11, // DecoderConfigDescrTag, len=17
            0x40, // objectTypeIndication = MPEG-4 Audio
            0x15, // streamType = audio (5<<2 | 1)
            0x00,
            0x00,
            0x00, // bufferSizeDB
            0x00,
            0x01,
            0xF4,
            0x00, // maxBitrate = 128 kbps
            0x00,
            0x01,
            0xF4,
            0x00, // avgBitrate = 128 kbps
            0x05,
            0x02,
            asc_bytes[0],
            asc_bytes[1], // DecSpecificInfoTag
            0x06,
            0x01,
            0x02, // SLConfigDescrTag
        ];
        let mut mp4a = vec![0u8; 28];
        mp4a[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index
        mp4a[16..18].copy_from_slice(&ch.to_be_bytes());
        mp4a[18..20].copy_from_slice(&16u16.to_be_bytes());
        mp4a[24..28].copy_from_slice(&(sr << 16).to_be_bytes());
        mp4a.extend_from_slice(&full(b"esds", 0, &esds_body));
        let entry = boxed(b"mp4a", &mp4a);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        let aac_lead_ids = default_aac_lead_mask(ch);
        AudioReferenceConfig {
            stsd,
            codec: AudioCodec::Aac,
            fourcc: *b"mp4a",
            timescale: sr,
            delta: 1024,
            channels: ch,
            sample_bits: 16,
            pcm_frame_bytes: 0,
            min_sample_size: 16,
            max_sample_size: 1536,
            typical_sample_size: 384,
            aac_lead_ids,
            aac_lead_bytes: Vec::new(),
        }
    }

    /// Builds a default 16-bit little-endian LPCM (`sowt`) audio configuration.
    pub(crate) fn default_lpcm(sample_rate: u32, channels: u16, sample_bits: u16) -> Self {
        let sr = if sample_rate > 0 { sample_rate } else { 48_000 };
        let ch = channels.clamp(1, 8);
        let bits = match sample_bits {
            8 | 16 | 24 | 32 => sample_bits,
            _ => 16,
        };
        let fourcc = match bits {
            24 => *b"in24",
            32 => *b"in32",
            _ => *b"sowt",
        };
        let mut entry_body = vec![0u8; 28];
        entry_body[6..8].copy_from_slice(&1u16.to_be_bytes());
        entry_body[16..18].copy_from_slice(&ch.to_be_bytes());
        entry_body[18..20].copy_from_slice(&bits.to_be_bytes());
        entry_body[24..28].copy_from_slice(&(sr << 16).to_be_bytes());
        let entry = boxed(&fourcc, &entry_body);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        let frame_bytes = u32::from(ch) * u32::from(bits / 8);
        AudioReferenceConfig {
            stsd,
            codec: AudioCodec::Lpcm,
            fourcc,
            timescale: sr,
            delta: 1,
            channels: ch,
            sample_bits: bits,
            pcm_frame_bytes: frame_bytes.max(1),
            min_sample_size: frame_bytes.max(1),
            max_sample_size: frame_bytes.max(1),
            typical_sample_size: frame_bytes.max(1),
            aac_lead_ids: 0,
            aac_lead_bytes: Vec::new(),
        }
    }

    /// Maps channel count `1..=6` to Dolby Digital `(acmod, lfeon)`.
    fn dolby_acmod_lfe(ch: u16) -> (u8, u8) {
        match ch {
            1 => (1, 0), // 1/0 (C)
            2 => (2, 0), // 2/0 (L, R)
            3 => (3, 0), // 3/0 (L, C, R)
            4 => (6, 0), // 2/2 (L, R, Ls, Rs)
            5 => (7, 0), // 3/2 (L, C, R, Ls, Rs)
            _ => (7, 1), // 3/2 + LFE (5.1)
        }
    }

    /// Builds a default Dolby Digital AC-3 (`ac-3`) audio configuration.
    pub(crate) fn default_ac3(sample_rate: u32, channels: u16) -> Self {
        let sr = if sample_rate > 0 { sample_rate } else { 48_000 };
        let ch = channels.clamp(1, 6);
        let mut entry_body = vec![0u8; 28];
        entry_body[6..8].copy_from_slice(&1u16.to_be_bytes());
        entry_body[16..18].copy_from_slice(&ch.to_be_bytes());
        entry_body[18..20].copy_from_slice(&16u16.to_be_bytes());
        entry_body[24..28].copy_from_slice(&(sr << 16).to_be_bytes());
        let fscod = match sr {
            44_100 => 1u8,
            32_000 => 2u8,
            _ => 0u8,
        };
        let (acmod, lfeon) = Self::dolby_acmod_lfe(ch);
        // ETSI TS 102 366 Annex F.4.1 24-bit `dac3`:
        // fscod(2) | bsid(5)=8 | bsmod(3)=0 | acmod(3) | lfeon(1) | bit_rate_code(5)=10 | reserved(5)=0.
        let dac3_bits: u32 = (u32::from(fscod) << 22)
            | (8u32 << 17)
            | (u32::from(acmod) << 11)
            | (u32::from(lfeon) << 10)
            | (10u32 << 5);
        let dac3 = [
            (dac3_bits >> 16) as u8,
            (dac3_bits >> 8) as u8,
            dac3_bits as u8,
        ];
        entry_body.extend_from_slice(&boxed(b"dac3", &dac3));
        let entry = boxed(b"ac-3", &entry_body);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        AudioReferenceConfig {
            stsd,
            codec: AudioCodec::Ac3,
            fourcc: *b"ac-3",
            timescale: sr,
            delta: 1536,
            channels: ch,
            sample_bits: 16,
            pcm_frame_bytes: 0,
            min_sample_size: 128,
            max_sample_size: 3840,
            typical_sample_size: 768,
            aac_lead_ids: 0,
            aac_lead_bytes: Vec::new(),
        }
    }

    /// Builds a default Enhanced AC-3 / Dolby Digital Plus (`ec-3`) audio configuration.
    pub(crate) fn default_eac3(sample_rate: u32, channels: u16) -> Self {
        let sr = if sample_rate > 0 { sample_rate } else { 48_000 };
        let ch = channels.clamp(1, 6);
        let mut entry_body = vec![0u8; 28];
        entry_body[6..8].copy_from_slice(&1u16.to_be_bytes());
        entry_body[16..18].copy_from_slice(&ch.to_be_bytes());
        entry_body[18..20].copy_from_slice(&16u16.to_be_bytes());
        entry_body[24..28].copy_from_slice(&(sr << 16).to_be_bytes());
        let fscod = match sr {
            44_100 => 1u8,
            32_000 => 2u8,
            _ => 0u8,
        };
        let (acmod, lfeon) = Self::dolby_acmod_lfe(ch);
        // ETSI TS 102 366 Annex F.6 `dec3`:
        // 16-bit header: data_rate(13)=384 | num_ind_sub(3)=0 (1 independent substream)
        // 24-bit ind_sub: fscod(2) | bsid(5)=16 | reserved(1)=0 | asvc(1)=0 | bsmod(3)=0 |
        //                 acmod(3) | lfeon(1) | reserved(3)=0 | num_dep_sub(4)=0 | reserved(1)=0.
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
        entry_body.extend_from_slice(&boxed(b"dec3", &dec3));
        let entry = boxed(b"ec-3", &entry_body);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        AudioReferenceConfig {
            stsd,
            codec: AudioCodec::Eac3,
            fourcc: *b"ec-3",
            timescale: sr,
            delta: 1536,
            channels: ch,
            sample_bits: 16,
            pcm_frame_bytes: 0,
            min_sample_size: 128,
            max_sample_size: 4096,
            typical_sample_size: 768,
            aac_lead_ids: 0,
            aac_lead_bytes: Vec::new(),
        }
    }

    pub(crate) fn is_pcm_like(&self) -> bool {
        matches!(
            self.codec,
            AudioCodec::Lpcm | AudioCodec::Ulaw | AudioCodec::Alaw
        )
    }
}

fn default_aac_lead_mask(channels: u16) -> u8 {
    // Bitmask of AAC syntactic element IDs (0=SCE, 1=CPE, 2=CCE, 3=LFE, 4=DSE, 5=PCE, 6=FIL).
    match channels {
        1 => (1 << 0) | (1 << 4) | (1 << 6),
        2 => (1 << 1) | (1 << 0) | (1 << 4) | (1 << 6),
        _ => (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6),
    }
}

/// What is taken from the reference video.
#[derive(Debug, Clone)]
pub(crate) struct ReferenceConfig {
    pub(crate) ftyp: Vec<u8>,
    /// The complete `stsd` box.
    pub(crate) stsd: Vec<u8>,
    pub(crate) codec: VideoCodec,
    pub(crate) nal_len: u8,
    /// Picture parameter set ids declared in `avcC` / `hvcC`.
    pub(crate) pps_ids: Vec<u32>,
    /// Parameter set NAL units (VPS/SPS/PPS) from `avcC` / `hvcC`.
    pub(crate) param_sets: Vec<Vec<u8>>,
    pub(crate) timescale: u32,
    pub(crate) delta: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    /// Optional audio track configuration parsed from the reference `moov`.
    pub(crate) audio: Option<AudioReferenceConfig>,
}

/// Parses an ISO/IEC 14496-1 `esds` box payload to extract AAC-LC
/// `(sample_rate, channels)` from its `AudioSpecificConfig` (tag `0x05`).
fn parse_esds_audio_specific_config(esds: &[u8]) -> Option<(u32, u16)> {
    // FullBox: skip 4-byte version/flags.
    let body = esds.get(4..)?;
    // Walk descriptors boundedly looking for tag 0x05 (DecSpecificInfoTag).
    let mut i = 0usize;
    for _ in 0..16 {
        let &tag = body.get(i)?;
        i += 1;
        // Variable-length size (1..=4 bytes, MSB = continuation bit).
        let mut size = 0usize;
        for _ in 0..4 {
            let &b = body.get(i)?;
            i += 1;
            size = (size << 7) | usize::from(b & 0x7F);
            if b & 0x80 == 0 {
                break;
            }
        }
        match tag {
            0x03 => {
                // ES_Descriptor: skip ES_ID (2) + flags (1) + optional fields.
                let &flags = body.get(i + 2)?;
                i += 3;
                if flags & 0x80 != 0 {
                    i += 2;
                }
                if flags & 0x40 != 0 {
                    let url_len = usize::from(*body.get(i)?);
                    i += 1 + url_len;
                }
                if flags & 0x20 != 0 {
                    i += 2;
                }
            }
            0x04 => {
                // DecoderConfigDescriptor: 13 bytes fixed header before child descriptors.
                i += 13;
            }
            0x05 => {
                let asc = body.get(i..i + size.min(body.len().saturating_sub(i)))?;
                if asc.len() < 2 {
                    return None;
                }
                let word = u16::from_be_bytes([asc[0], asc[1]]);
                let sr_idx = ((word >> 7) & 0x0F) as usize;
                let ch_cfg = (word >> 3) & 0x0F;
                let sr = *ADTS_SAMPLE_RATES.get(sr_idx).unwrap_or(&48_000);
                let ch = if ch_cfg == 7 { 8 } else { ch_cfg.max(1) };
                return Some((sr, ch));
            }
            _ => {
                i = i.saturating_add(size);
            }
        }
    }
    None
}

fn parse_audio_track(r: &dyn ReadAt, mdia: &[u8], stbl: &[u8]) -> Option<AudioReferenceConfig> {
    let stsd = bmff::child(stbl, b"stsd")?;
    let entry = bmff::boxes(stsd.get(8..)?).next()?;
    let codec = match &entry.typ {
        b"mp4a" => AudioCodec::Aac,
        b"sowt" | b"twos" | b"lpcm" | b"raw " | b"in24" | b"in32" | b"fl32" => AudioCodec::Lpcm,
        b"ac-3" => AudioCodec::Ac3,
        b"ec-3" => AudioCodec::Eac3,
        b"ulaw" => AudioCodec::Ulaw,
        b"alaw" => AudioCodec::Alaw,
        _ => return None,
    };

    let p = entry.payload;
    let version = be16_at(p, 8).unwrap_or(0);
    let mut channels = be16_at(p, 16).filter(|&c| c > 0).unwrap_or(2);
    let mut sample_bits = be16_at(p, 18).filter(|&b| b > 0).unwrap_or(16);
    let mut sample_rate = be32_at(p, 24).map(|v| v >> 16).filter(|&s| s > 0);
    if version == 2 && p.len() >= 56 {
        // QuickTime Sound Sample Description v2 (common for `lpcm`).
        if let Some(ch32) = be32_at(p, 40)
            && (1..=16).contains(&ch32)
        {
            channels = ch32 as u16;
        }
        if let Some(b32) = be32_at(p, 44)
            && (8..=64).contains(&b32)
        {
            sample_bits = b32 as u16;
        }
    }
    match &entry.typ {
        b"in24" => sample_bits = 24,
        b"in32" | b"fl32" => sample_bits = 32,
        b"ulaw" | b"alaw" => sample_bits = 8,
        _ => {}
    }

    // Refine AAC sample_rate/channels from `esds` AudioSpecificConfig if present.
    if codec == AudioCodec::Aac {
        let kids_off = match version {
            1 => 44,
            2 => 64,
            _ => 28,
        };
        if let Some(kids) = p.get(kids_off..)
            && let Some(esds) = bmff::child(kids, b"esds")
            && let Some((sr, ch)) = parse_esds_audio_specific_config(esds)
        {
            sample_rate = Some(sr);
            channels = ch;
        }
    }

    let mdhd_ts = bmff::child(mdia, b"mdhd")
        .and_then(|mdhd| match mdhd.first() {
            Some(1) => be32_at(mdhd, 20),
            _ => be32_at(mdhd, 12),
        })
        .filter(|&t| t > 0);
    let timescale = mdhd_ts.or(sample_rate).unwrap_or(48_000);
    let default_delta = match codec {
        AudioCodec::Aac => 1024,
        AudioCodec::Ac3 | AudioCodec::Eac3 => 1536,
        AudioCodec::Lpcm | AudioCodec::Ulaw | AudioCodec::Alaw => 1,
    };
    let delta = bmff::child(stbl, b"stts")
        .and_then(|s| (be32_at(s, 4)? > 0).then(|| be32_at(s, 12))?)
        .filter(|&d| d > 0)
        .unwrap_or(default_delta);

    // Inspect reference `stsz` distribution (bounded to 4096 entries).
    let (mut min_sz, mut max_sz, mut typical_sz) = (0u32, 0u32, 0u32);
    let mut sample_sizes_head = Vec::new();
    if let Some(stsz) = bmff::child(stbl, b"stsz") {
        let fixed = be32_at(stsz, 4).unwrap_or(0);
        let count = be32_at(stsz, 8).unwrap_or(0) as usize;
        if fixed != 0 {
            min_sz = fixed;
            max_sz = fixed;
            typical_sz = fixed;
        } else {
            let n = count.min(4096).min(stsz.len().saturating_sub(12) / 4);
            let mut vals: Vec<u32> = (0..n)
                .filter_map(|i| be32_at(stsz, 12 + i * 4))
                .filter(|&s| s > 0)
                .collect();
            sample_sizes_head = vals.iter().copied().take(16).collect();
            if !vals.is_empty() {
                vals.sort_unstable();
                min_sz = vals[0];
                max_sz = vals[vals.len() - 1];
                typical_sz = vals[vals.len() / 2];
            }
        }
    }

    let pcm_frame_bytes = match codec {
        AudioCodec::Lpcm => {
            if min_sz > 0 && min_sz == max_sz && min_sz <= 64 {
                min_sz
            } else {
                (u32::from(channels) * u32::from((sample_bits / 8).max(1))).max(1)
            }
        }
        AudioCodec::Ulaw | AudioCodec::Alaw => u32::from(channels.max(1)),
        _ => 0,
    };

    // For AAC, sample up to 16 audio frames in the reference `mdat` to learn
    // the camera encoder's exact syntactic element IDs and leading bytes.
    let mut aac_lead_ids = default_aac_lead_mask(channels);
    let mut aac_lead_bytes = Vec::new();
    if codec == AudioCodec::Aac {
        let chunk_offs: Vec<u64> = if let Some(stco) = bmff::child(stbl, b"stco") {
            let n = (be32_at(stco, 4).unwrap_or(0) as usize)
                .min(16)
                .min(stco.len().saturating_sub(8) / 4);
            (0..n)
                .filter_map(|i| be32_at(stco, 8 + i * 4).map(u64::from))
                .collect()
        } else if let Some(co64) = bmff::child(stbl, b"co64") {
            let n = (be32_at(co64, 4).unwrap_or(0) as usize)
                .min(16)
                .min(co64.len().saturating_sub(8) / 8);
            (0..n).filter_map(|i| be64_at(co64, 8 + i * 8)).collect()
        } else {
            Vec::new()
        };
        let mut observed_mask = 0u8;
        for (idx, &off) in chunk_offs.iter().enumerate() {
            let mut b = [0u8; 1];
            if read_best_effort(r, off, &mut b) == 1 {
                let id = b[0] >> 5;
                if id <= 6 {
                    observed_mask |= 1 << id;
                    if !aac_lead_bytes.contains(&b[0]) {
                        aac_lead_bytes.push(b[0]);
                    }
                }
            }
            if idx + 1 < sample_sizes_head.len() && chunk_offs.len() == 1 {
                let next_off = off.saturating_add(u64::from(sample_sizes_head[idx]));
                if read_best_effort(r, next_off, &mut b) == 1 && (b[0] >> 5) <= 6 {
                    observed_mask |= 1 << (b[0] >> 5);
                    if !aac_lead_bytes.contains(&b[0]) {
                        aac_lead_bytes.push(b[0]);
                    }
                }
            }
        }
        if observed_mask != 0 {
            // Keep default channel elements plus any encoder-specific elements observed.
            aac_lead_ids |= observed_mask;
        }
    }

    Some(AudioReferenceConfig {
        stsd: full(b"stsd", 0, stsd.get(4..).unwrap_or_default()),
        codec,
        fourcc: entry.typ,
        timescale,
        delta: delta.max(1),
        channels,
        sample_bits,
        pcm_frame_bytes,
        min_sample_size: min_sz,
        max_sample_size: max_sz,
        typical_sample_size: typical_sz,
        aac_lead_ids,
        aac_lead_bytes,
    })
}

impl ReferenceConfig {
    pub(crate) fn parse(r: &dyn ReadAt) -> Result<Self, RepairError> {
        let boxes = top_boxes(r);
        let load = |typ: &[u8; 4], whole: bool| {
            boxes
                .iter()
                .find(|b| &b.typ == typ && !b.overrun && b.end - b.start <= MAX_MOOV)
                .and_then(|b| {
                    let from = if whole { b.start } else { b.start + b.header };
                    read_exact_vec(r, from, (b.end - from) as usize)
                })
        };
        let moov = load(b"moov", false).ok_or(RepairError::BadReference("no moov box"))?;
        let ftyp = load(b"ftyp", true).unwrap_or_else(|| {
            let mut p = b"isom".to_vec();
            p.extend_from_slice(&0x200u32.to_be_bytes());
            p.extend_from_slice(b"isomiso2avc1mp41");
            boxed(b"ftyp", &p)
        });

        let mut video_cfg: Option<ReferenceConfig> = None;
        let mut audio_cfg: Option<AudioReferenceConfig> = None;

        for trak in bmff::boxes(&moov).filter(|b| &b.typ == b"trak").take(64) {
            let Some(mdia) = bmff::child(trak.payload, b"mdia") else {
                continue;
            };
            let Some(hdlr) = bmff::child(mdia, b"hdlr") else {
                continue;
            };
            let Some(stbl) = path(mdia, &[b"minf", b"stbl"]) else {
                continue;
            };

            if video_cfg.is_none() && hdlr.get(8..12) == Some(b"vide") {
                let Some(stsd) = bmff::child(stbl, b"stsd") else {
                    continue;
                };
                let Some((codec, nal_len, pps_ids, param_sets)) = sample_entry_codec(stsd) else {
                    continue;
                };
                let mdhd = bmff::child(mdia, b"mdhd")
                    .ok_or(RepairError::BadReference("video track without mdhd"))?;
                let timescale = match mdhd.first() {
                    Some(1) => be32_at(mdhd, 20),
                    _ => be32_at(mdhd, 12),
                }
                .filter(|t| *t > 0)
                .unwrap_or(30_000);
                let delta = bmff::child(stbl, b"stts")
                    .and_then(|s| (be32_at(s, 4)? > 0).then(|| be32_at(s, 12))?)
                    .filter(|d| *d > 0)
                    .unwrap_or(timescale / 30);
                let (width, height) = bmff::child(trak.payload, b"tkhd")
                    .and_then(|t| {
                        let n = t.len().checked_sub(8)?;
                        Some((be32_at(t, n)? >> 16, be32_at(t, n + 4)? >> 16))
                    })
                    .unwrap_or((0, 0));
                video_cfg = Some(ReferenceConfig {
                    ftyp: ftyp.clone(),
                    stsd: full(b"stsd", 0, stsd.get(4..).unwrap_or_default()),
                    codec,
                    nal_len,
                    pps_ids,
                    param_sets,
                    timescale,
                    delta: delta.max(1),
                    width,
                    height,
                    audio: None,
                });
            } else if audio_cfg.is_none() && hdlr.get(8..12) == Some(b"soun") {
                audio_cfg = parse_audio_track(r, mdia, stbl);
            }
        }

        let mut cfg = video_cfg.ok_or(RepairError::BadReference(
            "no H.264 or HEVC video track with avcC/hvcC",
        ))?;
        cfg.audio = audio_cfg;
        Ok(cfg)
    }

    /// Synthesizes an H.264 `ReferenceConfig` directly from in-stream SPS and
    /// PPS NAL units (used by missing-`moov` reassembly when no donor file is
    /// available).
    pub(crate) fn from_avc_params(
        sps_list: &[Vec<u8>],
        pps_list: &[Vec<u8>],
        width: u32,
        height: u32,
        fps: u32,
        audio: Option<AudioReferenceConfig>,
    ) -> Self {
        let sps0 = sps_list
            .first()
            .map(Vec::as_slice)
            .unwrap_or(&[0x67, 0x64, 0x00, 0x28]);
        let profile = sps0.get(1).copied().unwrap_or(0x64);
        let compat = sps0.get(2).copied().unwrap_or(0x00);
        let level = sps0.get(3).copied().unwrap_or(0x28);
        let mut avcc = vec![1u8, profile, compat, level, 0xFF];
        let sps_n = sps_list.len().min(31);
        avcc.push(0xE0 | (sps_n as u8));
        for s in sps_list.iter().take(sps_n) {
            avcc.extend_from_slice(&(s.len() as u16).to_be_bytes());
            avcc.extend_from_slice(s);
        }
        let pps_n = pps_list.len().min(255);
        avcc.push(pps_n as u8);
        for p in pps_list.iter().take(pps_n) {
            avcc.extend_from_slice(&(p.len() as u16).to_be_bytes());
            avcc.extend_from_slice(p);
        }
        let entry = build_visual_entry(b"avc1", b"avcC", &avcc, width, height);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        let mut param_sets = Vec::new();
        param_sets.extend(sps_list.iter().cloned());
        param_sets.extend(pps_list.iter().cloned());
        let pps_ids = pps_list
            .iter()
            .filter_map(|p| {
                let rbsp = unescape(p.get(1..)?, 64);
                Bits::new(&rbsp).ue()
            })
            .collect();
        let fps = fps.max(1);
        let timescale = fps.saturating_mul(1000);
        let ftyp = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42avc1");
        ReferenceConfig {
            ftyp,
            stsd,
            codec: VideoCodec::H264,
            nal_len: 4,
            pps_ids,
            param_sets,
            timescale,
            delta: 1000,
            width,
            height,
            audio,
        }
    }

    /// Synthesizes an HEVC `ReferenceConfig` directly from in-stream VPS, SPS,
    /// and PPS NAL units.
    pub(crate) fn from_hevc_params(
        vps_list: &[Vec<u8>],
        sps_list: &[Vec<u8>],
        pps_list: &[Vec<u8>],
        width: u32,
        height: u32,
        fps: u32,
        audio: Option<AudioReferenceConfig>,
    ) -> Self {
        let mut hvcc = vec![0u8; 23];
        hvcc[0] = 1; // configurationVersion
        hvcc[1] = 0x01; // Main profile
        hvcc[12] = 93; // level 3.1 fallback
        hvcc[13] = 0xF0;
        hvcc[15] = 0xFC;
        hvcc[16] = 0xFD; // chromaFormat = 4:2:0
        hvcc[17] = 0xF8;
        hvcc[18] = 0xF8;
        hvcc[21] = 0x0F; // lengthSizeMinusOne = 3 (4-byte NAL length)
        let mut arrays = 0u8;
        let mut arr_bytes = Vec::new();
        for (nal_t, list) in [(32u8, vps_list), (33u8, sps_list), (34u8, pps_list)] {
            if list.is_empty() {
                continue;
            }
            arrays += 1;
            arr_bytes.push(0x80 | nal_t);
            arr_bytes.extend_from_slice(&(list.len() as u16).to_be_bytes());
            for n in list {
                arr_bytes.extend_from_slice(&(n.len() as u16).to_be_bytes());
                arr_bytes.extend_from_slice(n);
            }
        }
        hvcc[22] = arrays;
        hvcc.extend_from_slice(&arr_bytes);
        let entry = build_visual_entry(b"hvc1", b"hvcC", &hvcc, width, height);
        let stsd = full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat());
        let mut param_sets = Vec::new();
        param_sets.extend(vps_list.iter().cloned());
        param_sets.extend(sps_list.iter().cloned());
        param_sets.extend(pps_list.iter().cloned());
        let pps_ids = pps_list
            .iter()
            .filter_map(|p| {
                let rbsp = unescape(p.get(2..)?, 64);
                Bits::new(&rbsp).ue()
            })
            .collect();
        let fps = fps.max(1);
        let timescale = fps.saturating_mul(1000);
        let ftyp = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42hvc1");
        ReferenceConfig {
            ftyp,
            stsd,
            codec: VideoCodec::Hevc,
            nal_len: 4,
            pps_ids,
            param_sets,
            timescale,
            delta: 1000,
            width,
            height,
            audio,
        }
    }
}

fn build_visual_entry(
    typ: &[u8; 4],
    config_typ: &[u8; 4],
    config: &[u8],
    width: u32,
    height: u32,
) -> Vec<u8> {
    let w = u16::try_from(width).unwrap_or(1920);
    let h = u16::try_from(height).unwrap_or(1080);
    let mut e = vec![0u8; 6];
    e.extend_from_slice(&1u16.to_be_bytes());
    e.extend_from_slice(&[0; 16]);
    e.extend_from_slice(&w.to_be_bytes());
    e.extend_from_slice(&h.to_be_bytes());
    e.extend_from_slice(&0x0048_0000u32.to_be_bytes());
    e.extend_from_slice(&0x0048_0000u32.to_be_bytes());
    e.extend_from_slice(&[0; 4]);
    e.extend_from_slice(&1u16.to_be_bytes());
    e.extend_from_slice(&[0; 32]);
    e.extend_from_slice(&0x18u16.to_be_bytes());
    e.extend_from_slice(&0xFFFFu16.to_be_bytes());
    e.extend(boxed(config_typ, config));
    boxed(typ, &e)
}

/// What a sample entry provides: codec, NAL length size, PPS ids and the
/// parameter set NAL units.
type EntryConfig = (VideoCodec, u8, Vec<u32>, Vec<Vec<u8>>);

/// Codec configuration from the first entry of an `stsd` payload.
fn sample_entry_codec(stsd: &[u8]) -> Option<EntryConfig> {
    let entry = bmff::boxes(stsd.get(8..)?).next()?;
    let codec = match &entry.typ {
        b"avc1" | b"avc3" => VideoCodec::H264,
        b"hvc1" | b"hev1" => VideoCodec::Hevc,
        _ => return None,
    };
    // Visual sample entry: 78 bytes of fixed fields before child boxes.
    let kids = entry.payload.get(78..)?;
    let (nal_len, nals) = match codec {
        VideoCodec::H264 => {
            let c = bmff::child(kids, b"avcC")?;
            ((c.get(4)? & 3) + 1, avcc_nals(c))
        }
        VideoCodec::Hevc => {
            let c = bmff::child(kids, b"hvcC")?;
            ((c.get(21)? & 3) + 1, hvcc_nals(c))
        }
    };
    let ids = nals
        .iter()
        .filter(|n| nal_type(codec, n) == Some(pps_type(codec)))
        .filter_map(|n| {
            let rbsp = unescape(n.get(header_len(codec)..)?, 64);
            Bits::new(&rbsp).ue()
        })
        .collect();
    let nals = nals.into_iter().map(<[u8]>::to_vec).collect();
    (nal_len != 3).then_some((codec, nal_len, ids, nals))
}

fn header_len(codec: VideoCodec) -> usize {
    match codec {
        VideoCodec::H264 => 1,
        VideoCodec::Hevc => 2,
    }
}

fn nal_type(codec: VideoCodec, nal: &[u8]) -> Option<u8> {
    let b = *nal.first()?;
    Some(match codec {
        VideoCodec::H264 => b & 0x1F,
        VideoCodec::Hevc => (b >> 1) & 0x3F,
    })
}

fn sps_type(codec: VideoCodec) -> u8 {
    match codec {
        VideoCodec::H264 => 7,
        VideoCodec::Hevc => 33,
    }
}

fn pps_type(codec: VideoCodec) -> u8 {
    match codec {
        VideoCodec::H264 => 8,
        VideoCodec::Hevc => 34,
    }
}

/// SPS and PPS NAL units listed in an `avcC` payload.
fn avcc_nals(c: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut at = 5usize;
    for mask in [0x1F, 0xFF] {
        let Some(&n) = c.get(at) else {
            return out;
        };
        at += 1;
        for _ in 0..(n & mask) {
            let Some(len) = be16_at(c, at).map(usize::from) else {
                return out;
            };
            if let Some(nal) = c.get(at + 2..at + 2 + len) {
                out.push(nal);
            }
            at += 2 + len;
        }
    }
    out
}

/// Parameter set NAL units listed in an `hvcC` payload.
fn hvcc_nals(c: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let Some(&arrays) = c.get(22) else {
        return out;
    };
    let mut at = 23usize;
    for _ in 0..arrays {
        let Some(n) = be16_at(c, at + 1) else {
            break;
        };
        at += 3;
        for _ in 0..n {
            let Some(len) = be16_at(c, at).map(usize::from) else {
                return out;
            };
            if let Some(nal) = c.get(at + 2..at + 2 + len) {
                out.push(nal);
            }
            at += 2 + len;
        }
    }
    out
}

/// Removes emulation prevention bytes (`00 00 03` -> `00 00`), keeping at
/// most `max` output bytes.
pub(crate) fn unescape(nal: &[u8], max: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len().min(max));
    let mut zeros = 0;
    for &b in nal {
        if out.len() >= max {
            break;
        }
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

/// MSB-first bit reader for Exp-Golomb coded header fields.
pub(crate) struct Bits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> Bits<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Bits { data, bit: 0 }
    }

    pub(crate) fn u1(&mut self) -> Option<u32> {
        let b = self.data.get(self.bit / 8)?;
        let v = (b >> (7 - self.bit % 8)) & 1;
        self.bit += 1;
        Some(u32::from(v))
    }

    pub(crate) fn u(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n.min(32) {
            v = (v << 1) | self.u1()?;
        }
        Some(v)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Option<()> {
        self.bit += n;
        (self.bit <= self.data.len() * 8).then_some(())
    }

    pub(crate) fn se(&mut self) -> Option<i64> {
        let k = i64::from(self.ue()?);
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }

    pub(crate) fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.u1()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        let mut v = 0u32;
        for _ in 0..zeros {
            v = (v << 1) | self.u1()?;
        }
        Some((1u32 << zeros) - 1 + v)
    }
}

/// Whether `nal` (header included) is the first slice of a picture with a
/// plausible slice header referencing a known PPS. Used to accept a lone NAL
/// unit after interleaved non-video data, where no second NAL follows.
fn plausible_first_slice(codec: VideoCodec, nal: &[u8], pps_ids: &[u32]) -> bool {
    let pps_ok = |id: u32| {
        if pps_ids.is_empty() {
            id <= 63
        } else {
            pps_ids.contains(&id)
        }
    };
    match codec {
        VideoCodec::H264 => {
            let t = nal.first().map_or(0, |b| b & 0x1F);
            if !matches!(t, 1 | 5) {
                return false;
            }
            let mut b = Bits::new(nal.get(1..).unwrap_or_default());
            b.ue() == Some(0) && b.ue().is_some_and(|st| st <= 9) && b.ue().is_some_and(pps_ok)
        }
        VideoCodec::Hevc => {
            let t = nal.first().map_or(0, |b| (b >> 1) & 0x3F);
            if !matches!(t, 0..=9 | 16..=21) {
                return false;
            }
            let mut b = Bits::new(nal.get(2..).unwrap_or_default());
            if b.u1() != Some(1) {
                return false;
            }
            if (16..=23).contains(&t) && b.u1().is_none() {
                return false;
            }
            b.ue().is_some_and(|id| id <= 63 && pps_ok(id))
        }
    }
}

/// Cached sequential reader over a source.
struct Cursor<'a> {
    r: &'a dyn ReadAt,
    buf: Vec<u8>,
    base: u64,
}

impl<'a> Cursor<'a> {
    fn new(r: &'a dyn ReadAt) -> Self {
        Cursor {
            r,
            buf: Vec::new(),
            base: 0,
        }
    }

    /// Up to `n` bytes at `pos` (fewer at the end of the source).
    fn get(&mut self, pos: u64, n: usize) -> &[u8] {
        let end = pos.saturating_add(n as u64);
        let buf_end = self.base + self.buf.len() as u64;
        if pos < self.base || end > buf_end {
            let want = n.max(1 << 20);
            let avail = self.r.len().saturating_sub(pos).min(want as u64) as usize;
            self.buf.resize(avail, 0);
            let got = read_best_effort(self.r, pos, &mut self.buf);
            self.buf.truncate(got);
            self.base = pos;
        }
        let s = (pos - self.base) as usize;
        let e = (s + n).min(self.buf.len());
        self.buf.get(s..e).unwrap_or_default()
    }
}

/// NAL unit classification.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NalInfo {
    pub(crate) vcl: bool,
    /// Starts a new access unit when one with VCL data is open.
    pub(crate) prefix: bool,
    /// First slice of a picture.
    pub(crate) first_slice: bool,
    pub(crate) key: bool,
}

/// Classifies the NAL unit whose header starts `h`, or `None` if the header
/// is invalid.
pub(crate) fn classify_nal(codec: VideoCodec, h: &[u8]) -> Option<NalInfo> {
    match codec {
        VideoCodec::H264 => {
            let b = *h.first()?;
            if b & 0x80 != 0 {
                return None;
            }
            let ref_idc = (b >> 5) & 3;
            let t = b & 0x1F;
            let ok = match t {
                1 | 2 | 3 | 4 | 11 | 13 | 19 => true,
                5 | 7 | 8 => ref_idc != 0,
                6 | 9 | 10 | 12 => ref_idc == 0,
                _ => false,
            };
            if !ok {
                return None;
            }
            let vcl = (1..=5).contains(&t);
            Some(NalInfo {
                vcl,
                prefix: matches!(t, 6..=9 | 13),
                first_slice: vcl && h.get(1).is_some_and(|x| x & 0x80 != 0),
                key: t == 5,
            })
        }
        VideoCodec::Hevc => {
            let (b0, b1) = (*h.first()?, *h.get(1)?);
            let t = (b0 >> 1) & 0x3F;
            let layer = ((b0 & 1) << 5) | (b1 >> 3);
            if b0 & 0x80 != 0 || layer != 0 || b1 & 7 == 0 {
                return None;
            }
            if !matches!(t, 0..=9 | 16..=21 | 32..=40) {
                return None;
            }
            let vcl = t < 32;
            Some(NalInfo {
                vcl,
                prefix: matches!(t, 32..=35 | 39),
                first_slice: vcl && h.get(2).is_some_and(|x| x & 0x80 != 0),
                key: (16..=21).contains(&t),
            })
        }
    }
}

/// A located NAL unit: payload offset and length, plus the offset of its
/// length prefix (equal to `offset` for Annex-B input).
#[derive(Debug, Clone, Copy)]
struct Nal {
    prefix_at: u64,
    offset: u64,
    len: u64,
    info: NalInfo,
}

struct Scan {
    nals: Vec<Nal>,
    /// Non-video byte ranges `[start, end)` encountered between video NALs.
    gaps: Vec<(u64, u64)>,
    /// Trailing range `[start, end)` after the last video NAL, if any.
    tail: Option<(u64, u64)>,
    skipped: u64,
    dropped: u64,
    annex_b: bool,
}

/// Walks length-prefixed NAL units in `[start, end)`.
fn scan_length_prefixed(
    cur: &mut Cursor<'_>,
    codec: VideoCodec,
    l: u8,
    pps_ids: &[u32],
    start: u64,
    end: u64,
) -> Scan {
    let lw = u64::from(l);
    let min_len = if codec == VideoCodec::Hevc { 2 } else { 1 };
    // `Some((len, info, complete))` if a NAL with a valid header starts at p.
    let probe = |cur: &mut Cursor<'_>, p: u64| -> Option<(u64, NalInfo, bool)> {
        let h = cur.get(p, usize::from(l) + 3);
        if h.len() < usize::from(l) + min_len {
            return None;
        }
        let len = h[..usize::from(l)]
            .iter()
            .fold(0u64, |v, &b| (v << 8) | u64::from(b));
        if len < min_len as u64 || len > MAX_NAL {
            return None;
        }
        let info = classify_nal(codec, &h[usize::from(l)..])?;
        Some((len, info, p + lw + len <= end))
    };
    let mut scan = Scan {
        nals: Vec::new(),
        gaps: Vec::new(),
        tail: None,
        skipped: 0,
        dropped: 0,
        annex_b: false,
    };
    let mut p = start;
    while p + lw < end && scan.nals.len() < MAX_NALS * 2 {
        match probe(cur, p) {
            Some((len, info, true)) => {
                scan.nals.push(Nal {
                    prefix_at: p,
                    offset: p + lw,
                    len,
                    info,
                });
                p += lw + len;
            }
            _ => {
                // Not a complete NAL unit here: interleaved non-video data (audio
                // chunks), damage, or a frame cut off by the end of the data.
                // Resynchronise on the next position where two NAL units chain;
                // if there is none, the rest is an incomplete tail.
                let limit = (p + MAX_RESYNC).min(end);
                let mut q = p + 1;
                let found = loop {
                    if q + lw >= limit {
                        break None;
                    }
                    if let Some((len, _, true)) = probe(cur, q) {
                        let next = q + lw + len;
                        if next == end
                            || probe(cur, next).is_some()
                            || plausible_first_slice(codec, cur.get(q + lw, 16), pps_ids)
                        {
                            break Some(q);
                        }
                    }
                    q += 1;
                };
                match found {
                    Some(q) => {
                        if scan.gaps.len() < MAX_SAMPLES {
                            scan.gaps.push((p, q));
                        }
                        scan.skipped += q - p;
                        p = q;
                    }
                    None => {
                        scan.tail = Some((p, end));
                        scan.dropped += end - p;
                        p = end;
                    }
                }
            }
        }
    }
    if p < end {
        scan.tail = Some((p, end));
        scan.dropped += end - p;
    }
    scan
}

/// Walks Annex-B start-code-delimited NAL units in `[start, end)`.
fn scan_annex_b(
    cur: &mut Cursor<'_>,
    codec: VideoCodec,
    start: u64,
    end: u64,
    truncated: bool,
) -> Scan {
    let mut starts = Vec::new();
    let mut pos = start;
    while pos < end && starts.len() < MAX_NALS {
        let want = (end - pos).min(1 << 20) as usize;
        let window = cur.get(pos, want).to_vec();
        if window.len() < 3 {
            break;
        }
        for i in memmem::find_iter(&window, &[0, 0, 1]) {
            starts.push(pos + i as u64 + 3);
            if starts.len() >= MAX_NALS {
                break;
            }
        }
        if window.len() < want || pos + window.len() as u64 >= end {
            break;
        }
        // Overlap so start codes across windows are found exactly once.
        pos += window.len() as u64 - 2;
    }
    starts.dedup();
    let mut scan = Scan {
        nals: Vec::new(),
        gaps: Vec::new(),
        tail: None,
        skipped: 0,
        dropped: 0,
        annex_b: true,
    };
    if let Some(&first) = starts.first() {
        // Bytes before the first start code (other than its zero prefix).
        let lead = first.saturating_sub(start + 3);
        if lead > 0 && cur.get(start, lead as usize).iter().any(|&b| b != 0) {
            scan.skipped += lead;
        }
    }
    for (i, &s) in starts.iter().enumerate() {
        let last = i + 1 == starts.len();
        let mut e = if last { end } else { starts[i + 1] - 3 };
        // Trailing zero bytes belong to the next (4-byte) start code.
        while e > s && cur.get(e - 1, 1) == [0] {
            e -= 1;
        }
        if last && truncated {
            scan.dropped += end - s;
            break;
        }
        let h = cur.get(s, 3).to_vec();
        match classify_nal(codec, &h) {
            Some(info) if e > s && e - s <= MAX_NAL => scan.nals.push(Nal {
                prefix_at: s,
                offset: s,
                len: e - s,
                info,
            }),
            _ => scan.skipped += e.saturating_sub(s),
        }
    }
    scan
}

// ------------------------------------------------ audio frame detection --

/// ISO/IEC 14496-3 ADTS sampling frequency table.
const ADTS_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

fn adts_sample_rate_index(sr: u32) -> u8 {
    ADTS_SAMPLE_RATES
        .iter()
        .enumerate()
        .min_by_key(|&(_, &r)| r.abs_diff(sr))
        .map_or(3, |(i, _)| i as u8)
}

/// Parses an ADTS AAC frame header (`0xFFFx`) at the start of `buf`.
///
/// Returns `(header_len, total_frame_len, sample_rate, channels)`.
pub(crate) fn adts_frame_info(buf: &[u8]) -> Option<(usize, usize, u32, u8)> {
    if buf.len() < 7 || buf[0] != 0xFF || (buf[1] & 0xF6) != 0xF0 {
        return None;
    }
    let protection_absent = (buf[1] & 0x01) != 0;
    let hdr_len = if protection_absent { 7 } else { 9 };
    let sr_idx = usize::from((buf[2] >> 2) & 0x0F);
    let sr = *ADTS_SAMPLE_RATES.get(sr_idx)?;
    let ch_cfg = ((buf[2] & 0x01) << 2) | (buf[3] >> 6);
    let channels = if ch_cfg == 7 { 8 } else { ch_cfg };
    if channels == 0 {
        return None;
    }
    let frame_len =
        (usize::from(buf[3] & 0x03) << 11) | (usize::from(buf[4]) << 3) | usize::from(buf[5] >> 5);
    if frame_len <= hdr_len || frame_len > 8192 {
        return None;
    }
    Some((hdr_len, frame_len, sr, channels))
}

/// ETSI TS 102 366 Table 5.18 AC-3 frame sizes in 16-bit words (`[fscod][frmsizecod]`).
const AC3_FRAME_WORDS: [[u16; 38]; 3] = [
    // fscod = 0 (48 kHz)
    [
        64, 64, 80, 80, 96, 96, 112, 112, 128, 128, 160, 160, 192, 192, 224, 224, 256, 256, 320,
        320, 384, 384, 448, 448, 512, 512, 640, 640, 768, 768, 896, 896, 1024, 1024, 1152, 1152,
        1280, 1280,
    ],
    // fscod = 1 (44.1 kHz)
    [
        69, 70, 87, 88, 104, 105, 121, 122, 139, 140, 174, 175, 208, 209, 243, 244, 278, 279, 348,
        349, 417, 418, 487, 488, 557, 558, 696, 697, 835, 836, 975, 976, 1114, 1115, 1253, 1254,
        1393, 1394,
    ],
    // fscod = 2 (32 kHz)
    [
        96, 96, 120, 120, 144, 144, 168, 168, 192, 192, 240, 240, 288, 288, 336, 336, 384, 384,
        480, 480, 576, 576, 672, 672, 768, 768, 960, 960, 1152, 1152, 1344, 1344, 1536, 1536, 1728,
        1728, 1920, 1920,
    ],
];

/// Parses an AC-3 or E-AC-3 syncframe header (`0x0B 0x77`) and returns the exact
/// frame length in bytes.
pub(crate) fn ac3_frame_size(buf: &[u8]) -> Option<usize> {
    if buf.len() < 6 || buf[0] != 0x0B || buf[1] != 0x77 {
        return None;
    }
    let bsid = buf[5] >> 3;
    if bsid <= 10 {
        let fscod = usize::from(buf[4] >> 6);
        let frmsizecod = usize::from(buf[4] & 0x3F);
        let words = *AC3_FRAME_WORDS.get(fscod)?.get(frmsizecod)?;
        Some(usize::from(words) * 2)
    } else if (11..=16).contains(&bsid) {
        // E-AC-3: frmsiz is 11 bits in bytes 2..4.
        let frmsiz = (usize::from(buf[2] & 0x07) << 8) | usize::from(buf[3]);
        let bytes = (frmsiz + 1) * 2;
        (bytes >= 8).then_some(bytes)
    } else {
        None
    }
}

/// One recovered audio frame (AAC / AC-3) or PCM chunk from the broken source.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AudioSample {
    pub(crate) offset: u64,
    pub(crate) len: u32,
    /// Number of media samples represented (1 for AAC/AC-3 frames, N sample
    /// frames for a PCM chunk).
    pub(crate) sample_count: u32,
}

fn looks_like_telemetry_or_padding(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf.starts_with(b"DEVC")
        || buf.starts_with(b"djmd")
        || buf.starts_with(b"free")
        || buf.starts_with(b"wide")
        || buf.starts_with(b"skip")
    {
        return true;
    }
    if buf.len() >= 16 && (buf.iter().all(|&b| b == 0) || buf.iter().all(|&b| b == 0xFF)) {
        return true;
    }
    false
}

/// Classifies a non-video byte gap `[gap_start, gap_start + buf.len())` into
/// recovered audio frames/chunks matching `acfg`, returning `(samples, consumed_bytes)`.
pub(crate) fn classify_audio_gap(
    gap_start: u64,
    buf: &[u8],
    acfg: &AudioReferenceConfig,
) -> (Vec<AudioSample>, u64) {
    if buf.is_empty() || looks_like_telemetry_or_padding(buf) {
        return (Vec::new(), 0);
    }
    let mut out = Vec::new();
    let mut consumed = 0u64;

    match acfg.codec {
        AudioCodec::Ac3 | AudioCodec::Eac3 => {
            let mut pos = 0usize;
            while pos + 6 <= buf.len() && out.len() < 4096 {
                if let Some(frame_len) = ac3_frame_size(&buf[pos..])
                    && pos + frame_len <= buf.len()
                {
                    out.push(AudioSample {
                        offset: gap_start + pos as u64,
                        len: frame_len as u32,
                        sample_count: 1,
                    });
                    consumed += frame_len as u64;
                    pos += frame_len;
                    continue;
                }
                // Advance to next potential 0x0B 0x77 syncword.
                if let Some(rel) = memmem::find(&buf[pos + 1..], &[0x0B, 0x77]) {
                    pos += 1 + rel;
                } else {
                    break;
                }
            }
        }
        AudioCodec::Lpcm | AudioCodec::Ulaw | AudioCodec::Alaw => {
            let frame_bytes = acfg.pcm_frame_bytes.max(1) as usize;
            let usable = (buf.len() / frame_bytes) * frame_bytes;
            if usable >= frame_bytes {
                // Split very large chunks into bounded <= 1 MiB pieces so stsz/stsc stay clean.
                let max_chunk = (1usize << 20) / frame_bytes * frame_bytes;
                let mut pos = 0usize;
                while pos < usable && out.len() < 4096 {
                    let take = (usable - pos).min(max_chunk);
                    let frames = (take / frame_bytes) as u32;
                    out.push(AudioSample {
                        offset: gap_start + pos as u64,
                        len: take as u32,
                        sample_count: frames,
                    });
                    consumed += take as u64;
                    pos += take;
                }
            }
        }
        AudioCodec::Aac => {
            // 1. Check ADTS-framed AAC (`0xFFFx`).
            if adts_frame_info(buf).is_some() {
                let mut pos = 0usize;
                while pos + 7 <= buf.len() && out.len() < 4096 {
                    let Some((hdr_len, frame_len, _, _)) = adts_frame_info(&buf[pos..]) else {
                        break;
                    };
                    if pos + frame_len > buf.len() {
                        break;
                    }
                    let raw_len = frame_len - hdr_len;
                    out.push(AudioSample {
                        offset: gap_start + (pos + hdr_len) as u64,
                        len: raw_len as u32,
                        sample_count: 1,
                    });
                    consumed += frame_len as u64;
                    pos += frame_len;
                }
                if !out.is_empty() {
                    return (out, consumed);
                }
            }

            // 2. Raw MP4 AAC-LC access unit(s) calibrated by reference `stsz`
            //    and AAC syntactic element IDs (`ID_SCE`, `ID_CPE`, `ID_FIL`, etc.).
            let is_valid_aac_start = |b: u8| -> bool {
                let id = b >> 5;
                id <= 6 && ((acfg.aac_lead_ids & (1 << id)) != 0)
            };
            if !is_valid_aac_start(buf[0]) {
                return (Vec::new(), 0);
            }
            let min_ref = acfg.min_sample_size;
            let max_ref = acfg.max_sample_size;
            let typical = if acfg.typical_sample_size > 0 {
                acfg.typical_sample_size as usize
            } else {
                384
            };
            let lo = if min_ref > 0 {
                (min_ref as usize / 2).max(6)
            } else {
                8
            };
            let hi = if max_ref > 0 {
                (max_ref as usize).saturating_mul(3).clamp(1024, 8192)
            } else {
                2048
            };

            // 2a. Constant-bitrate exact multiple from reference.
            if min_ref >= 6
                && min_ref == max_ref
                && buf.len() > min_ref as usize
                && buf.len().is_multiple_of(min_ref as usize)
            {
                let step = min_ref as usize;
                let count = buf.len() / step;
                if count <= 512 && (0..count).all(|i| is_valid_aac_start(buf[i * step])) {
                    for i in 0..count {
                        out.push(AudioSample {
                            offset: gap_start + (i * step) as u64,
                            len: step as u32,
                            sample_count: 1,
                        });
                    }
                    return (out, buf.len() as u64);
                }
            }

            // 2b. Single raw AAC-LC frame covering the exact gap between video NALs.
            if (lo..=hi).contains(&buf.len()) {
                out.push(AudioSample {
                    offset: gap_start,
                    len: buf.len() as u32,
                    sample_count: 1,
                });
                return (out, buf.len() as u64);
            }

            // 2c. Multi-frame raw AAC chunk: split using reference typical size
            //     and observed encoder lead bytes (`aac_lead_bytes`) / valid element IDs.
            if buf.len() > hi && typical >= 16 {
                let k = ((buf.len() + typical / 2) / typical).clamp(2, 128);
                let mut pos = 0usize;
                let mut parts = Vec::with_capacity(k);
                let mut ok = true;
                for idx in 0..k {
                    let rem_frames = k - idx;
                    let rem_bytes = buf.len() - pos;
                    if rem_frames == 1 {
                        if (lo..=hi).contains(&rem_bytes) {
                            parts.push((pos, rem_bytes));
                        } else {
                            ok = false;
                        }
                        break;
                    }
                    let target = (rem_bytes / rem_frames).clamp(lo, hi);
                    let search_lo = lo.max(target.saturating_sub(target / 2));
                    let search_hi = hi
                        .min(target.saturating_add(target / 2))
                        .min(rem_bytes.saturating_sub(lo * (rem_frames - 1)));
                    if search_lo > search_hi {
                        ok = false;
                        break;
                    }
                    let mut best_len: Option<(usize, usize)> = None; // (len, penalty)
                    for cand_len in search_lo..=search_hi {
                        let next_byte = buf[pos + cand_len];
                        let strong = !acfg.aac_lead_bytes.is_empty()
                            && acfg.aac_lead_bytes.contains(&next_byte);
                        let valid = strong || is_valid_aac_start(next_byte);
                        if !valid {
                            continue;
                        }
                        let dist = cand_len.abs_diff(target);
                        let penalty = dist + if strong { 0 } else { 256 };
                        if best_len.is_none_or(|b| penalty < b.1) {
                            best_len = Some((cand_len, penalty));
                        }
                    }
                    match best_len {
                        Some((chosen, _)) => {
                            parts.push((pos, chosen));
                            pos += chosen;
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && parts.len() == k {
                    for (off, len) in parts {
                        out.push(AudioSample {
                            offset: gap_start + off as u64,
                            len: len as u32,
                            sample_count: 1,
                        });
                    }
                    return (out, buf.len() as u64);
                }
            }
        }
    }

    (out, consumed)
}

/// An access unit: a run of NAL indices.
struct Sample {
    first: usize,
    count: usize,
    size: u64,
    key: bool,
}

fn group_samples(nals: &[Nal], l: u8, annex_b: bool) -> Vec<Sample> {
    let mut out: Vec<Sample> = Vec::new();
    let mut open = false;
    let mut has_vcl = false;
    for (i, n) in nals.iter().enumerate() {
        let size = if annex_b {
            n.len + u64::from(l)
        } else {
            n.offset - n.prefix_at + n.len
        };
        let starts_new =
            !open || (has_vcl && (n.info.prefix || (n.info.vcl && n.info.first_slice)));
        let too_big = out.last().is_some_and(|s| s.size + size > MAX_SAMPLE);
        if starts_new || too_big {
            if out.len() >= MAX_SAMPLES {
                break;
            }
            out.push(Sample {
                first: i,
                count: 0,
                size: 0,
                key: false,
            });
            open = true;
            has_vcl = false;
        }
        if let Some(s) = out.last_mut() {
            s.count += 1;
            s.size += size;
            s.key |= n.info.key;
        }
        has_vcl |= n.info.vcl;
    }
    // Access units without any picture data are not samples.
    out.retain(|s| nals[s.first..s.first + s.count].iter().any(|n| n.info.vcl));
    out
}

// ------------------------------------------------- picture order counts --

/// Fields of an H.264 SPS needed to read a slice's picture order count and dimensions.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AvcSps {
    pub(crate) log2_max_frame_num: u32,
    pub(crate) poc_type: u32,
    pub(crate) log2_max_poc_lsb: u32,
    pub(crate) frame_mbs_only: bool,
    pub(crate) separate_colour_plane: bool,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

/// Fields of an HEVC SPS needed to read a slice's picture order count and dimensions.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HevcSps {
    pub(crate) log2_max_poc_lsb: u32,
    pub(crate) separate_colour_plane: bool,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

#[derive(Debug, Clone, Copy)]
struct HevcPps {
    sps: u32,
    output_flag_present: bool,
    extra_bits: u32,
}

fn skip_scaling_list(b: &mut Bits<'_>, size: usize) -> Option<()> {
    let (mut last, mut next) = (8i64, 8i64);
    for _ in 0..size {
        if next != 0 {
            next = (last + b.se()? + 256).rem_euclid(256);
        }
        if next != 0 {
            last = next;
        }
    }
    Some(())
}

pub(crate) fn parse_avc_sps(rbsp: &[u8]) -> Option<(u32, AvcSps)> {
    let mut b = Bits::new(rbsp);
    let profile = b.u(8)?;
    b.skip(16)?;
    let id = b.ue()?;
    let mut chroma = 1u32;
    let mut separate = false;
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma = b.ue()?;
        if chroma == 3 {
            separate = b.u1()? == 1;
        }
        b.ue()?;
        b.ue()?;
        b.u1()?;
        if b.u1()? == 1 {
            for i in 0..(if chroma == 3 { 12 } else { 8 }) {
                if b.u1()? == 1 {
                    skip_scaling_list(&mut b, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    let log2_max_frame_num = b.ue()? + 4;
    let poc_type = b.ue()?;
    let mut log2_max_poc_lsb = 0;
    if poc_type == 0 {
        log2_max_poc_lsb = b.ue()? + 4;
    } else if poc_type == 1 {
        b.u1()?;
        b.se()?;
        b.se()?;
        for _ in 0..b.ue()?.min(255) {
            b.se()?;
        }
    }
    b.ue()?;
    b.u1()?;
    let pic_width_in_mbs_minus1 = b.ue()?;
    let pic_height_in_map_units_minus1 = b.ue()?;
    let frame_mbs_only = b.u1()? == 1;
    let raw_w = pic_width_in_mbs_minus1.saturating_add(1).saturating_mul(16);
    let raw_h = pic_height_in_map_units_minus1
        .saturating_add(1)
        .saturating_mul(16)
        .saturating_mul(2 - u32::from(frame_mbs_only));
    let mut width = raw_w;
    let mut height = raw_h;
    // Optional cropping fields (short truncated SPS buffers still parse).
    let crop = (|| -> Option<(u32, u32)> {
        if !frame_mbs_only {
            b.u1()?;
        }
        b.u1()?; // direct_8x8_inference_flag
        if b.u1()? == 1 {
            let left = b.ue()?;
            let right = b.ue()?;
            let top = b.ue()?;
            let bottom = b.ue()?;
            let (sub_w, sub_h) = match chroma {
                0 => (1, 1),
                1 => (2, 2),
                2 => (2, 1),
                _ => (1, 1),
            };
            let unit_x = if chroma == 0 || separate { 1 } else { sub_w };
            let unit_y = if chroma == 0 || separate {
                2 - u32::from(frame_mbs_only)
            } else {
                sub_h * (2 - u32::from(frame_mbs_only))
            };
            Some((
                raw_w.saturating_sub(left.saturating_add(right).saturating_mul(unit_x)),
                raw_h.saturating_sub(top.saturating_add(bottom).saturating_mul(unit_y)),
            ))
        } else {
            Some((raw_w, raw_h))
        }
    })();
    if let Some((w, h)) = crop
        && w > 0
        && h > 0
    {
        width = w;
        height = h;
    }
    (log2_max_frame_num <= 16 && log2_max_poc_lsb <= 16).then_some((
        id,
        AvcSps {
            log2_max_frame_num,
            poc_type,
            log2_max_poc_lsb,
            frame_mbs_only,
            separate_colour_plane: separate,
            width,
            height,
        },
    ))
}

pub(crate) fn parse_hevc_sps(rbsp: &[u8]) -> Option<(u32, HevcSps)> {
    let mut b = Bits::new(rbsp);
    b.skip(4)?;
    let max_sub_layers = b.u(3)? as usize;
    b.skip(1)?;
    // profile_tier_level: general profile (88 bits) and level (8 bits).
    b.skip(96)?;
    let mut flags = [(false, false); 8];
    for f in flags.iter_mut().take(max_sub_layers) {
        *f = (b.u1()? == 1, b.u1()? == 1);
    }
    if max_sub_layers > 0 {
        b.skip(2 * (8 - max_sub_layers))?;
    }
    for &(profile, level) in flags.iter().take(max_sub_layers) {
        if profile {
            b.skip(88)?;
        }
        if level {
            b.skip(8)?;
        }
    }
    let id = b.ue()?;
    let chroma = b.ue()?;
    let separate = chroma == 3 && b.u1()? == 1;
    let pic_w = b.ue()?;
    let pic_h = b.ue()?;
    let mut width = pic_w;
    let mut height = pic_h;
    if b.u1()? == 1 {
        let left = b.ue()?;
        let right = b.ue()?;
        let top = b.ue()?;
        let bottom = b.ue()?;
        let (sub_w, sub_h) = match chroma {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        };
        let cw = pic_w.saturating_sub(left.saturating_add(right).saturating_mul(sub_w));
        let ch = pic_h.saturating_sub(top.saturating_add(bottom).saturating_mul(sub_h));
        if cw > 0 && ch > 0 {
            width = cw;
            height = ch;
        }
    }
    b.ue()?;
    b.ue()?;
    let log2_max_poc_lsb = b.ue()? + 4;
    (log2_max_poc_lsb <= 16).then_some((
        id,
        HevcSps {
            log2_max_poc_lsb,
            separate_colour_plane: separate,
            width,
            height,
        },
    ))
}

/// Decoded picture order state (`PicOrderCntMsb` / lsb of the previous
/// reference picture).
#[derive(Default)]
struct PocState {
    prev_msb: i64,
    prev_lsb: i64,
    first: bool,
}

impl PocState {
    fn next(&mut self, lsb: i64, log2_max: u32, reset: bool, update: bool) -> i64 {
        let max = 1i64 << log2_max;
        let msb = if reset {
            0
        } else if lsb < self.prev_lsb && self.prev_lsb - lsb >= max / 2 {
            self.prev_msb + max
        } else if lsb > self.prev_lsb && lsb - self.prev_lsb > max / 2 {
            self.prev_msb - max
        } else {
            self.prev_msb
        };
        if update || reset {
            self.prev_msb = msb;
            self.prev_lsb = lsb;
        }
        msb + lsb
    }
}

/// Parameter sets seen so far, by id.
#[derive(Default)]
struct ParamSets {
    avc_sps: Vec<(u32, AvcSps)>,
    avc_pps: Vec<(u32, u32)>,
    hevc_sps: Vec<(u32, HevcSps)>,
    hevc_pps: Vec<(u32, HevcPps)>,
}

impl ParamSets {
    fn learn(&mut self, codec: VideoCodec, nal: &[u8]) {
        let hl = header_len(codec);
        let Some(t) = nal_type(codec, nal) else {
            return;
        };
        let rbsp = unescape(nal.get(hl..).unwrap_or_default(), 512);
        match (codec, t) {
            (VideoCodec::H264, 7) => {
                if let Some((id, sps)) = parse_avc_sps(&rbsp) {
                    self.avc_sps.retain(|(i, _)| *i != id);
                    self.avc_sps.push((id, sps));
                }
            }
            (VideoCodec::H264, 8) => {
                let mut b = Bits::new(&rbsp);
                if let (Some(id), Some(sps)) = (b.ue(), b.ue()) {
                    self.avc_pps.retain(|(i, _)| *i != id);
                    self.avc_pps.push((id, sps));
                }
            }
            (VideoCodec::Hevc, 33) => {
                if let Some((id, sps)) = parse_hevc_sps(&rbsp) {
                    self.hevc_sps.retain(|(i, _)| *i != id);
                    self.hevc_sps.push((id, sps));
                }
            }
            (VideoCodec::Hevc, 34) => {
                let mut b = Bits::new(&rbsp);
                let parsed = (|| {
                    let id = b.ue()?;
                    let sps = b.ue()?;
                    b.u1()?;
                    let output_flag_present = b.u1()? == 1;
                    let extra_bits = b.u(3)?;
                    Some((
                        id,
                        HevcPps {
                            sps,
                            output_flag_present,
                            extra_bits,
                        },
                    ))
                })();
                if let Some((id, pps)) = parsed {
                    self.hevc_pps.retain(|(i, _)| *i != id);
                    self.hevc_pps.push((id, pps));
                }
            }
            _ => {}
        }
    }
}

/// Picture order counts of every sample, with a flag marking samples that
/// start a new coded video sequence (POC reset). `None` when output order
/// equals decode order or the headers cannot be read.
fn picture_orders(
    cur: &mut Cursor<'_>,
    cfg: &ReferenceConfig,
    nals: &[Nal],
    samples: &[Sample],
) -> Option<Vec<(i64, bool)>> {
    let codec = cfg.codec;
    let hl = header_len(codec);
    let mut ps = ParamSets::default();
    for n in &cfg.param_sets {
        ps.learn(codec, n);
    }
    let mut state = PocState {
        first: true,
        ..PocState::default()
    };
    let mut out = Vec::with_capacity(samples.len());
    for s in samples {
        let mut poc = None;
        for n in &nals[s.first..s.first + s.count] {
            let head = cur.get(n.offset, n.len.min(256) as usize).to_vec();
            let t = nal_type(codec, &head)?;
            if t == sps_type(codec) || t == pps_type(codec) {
                let full = cur.get(n.offset, n.len.min(4096) as usize).to_vec();
                ps.learn(codec, &full);
                continue;
            }
            if !n.info.vcl || poc.is_some() {
                continue;
            }
            let rbsp = unescape(head.get(hl..)?, 64);
            let mut b = Bits::new(&rbsp);
            poc = Some(match codec {
                VideoCodec::H264 => {
                    b.ue()?;
                    b.ue()?;
                    let pps = b.ue()?;
                    let sps_id = ps.avc_pps.iter().find(|(i, _)| *i == pps)?.1;
                    let sps = ps.avc_sps.iter().find(|(i, _)| *i == sps_id)?.1;
                    if sps.poc_type != 0 {
                        // Types 1 and 2 follow decode order for frames.
                        return None;
                    }
                    if sps.separate_colour_plane {
                        b.skip(2)?;
                    }
                    b.u(sps.log2_max_frame_num)?;
                    if !sps.frame_mbs_only && b.u1()? == 1 {
                        return None; // field coding
                    }
                    let idr = t == 5;
                    if idr {
                        b.ue()?;
                    }
                    let lsb = i64::from(b.u(sps.log2_max_poc_lsb)?);
                    let is_ref = head.first().is_some_and(|h| h & 0x60 != 0);
                    let reset = idr || state.first;
                    (state.next(lsb, sps.log2_max_poc_lsb, reset, is_ref), reset)
                }
                VideoCodec::Hevc => {
                    if b.u1()? != 1 {
                        return None;
                    }
                    let irap = (16..=23).contains(&t);
                    if irap {
                        b.u1()?;
                    }
                    let pps_id = b.ue()?;
                    let pps = ps.hevc_pps.iter().find(|(i, _)| *i == pps_id)?.1;
                    let sps = ps.hevc_sps.iter().find(|(i, _)| *i == pps.sps)?.1;
                    b.skip(pps.extra_bits as usize)?;
                    b.ue()?;
                    if pps.output_flag_present {
                        b.u1()?;
                    }
                    if sps.separate_colour_plane {
                        b.skip(2)?;
                    }
                    let idr = matches!(t, 19 | 20);
                    let lsb = if idr {
                        0
                    } else {
                        i64::from(b.u(sps.log2_max_poc_lsb)?)
                    };
                    let tid0 = head.get(1).is_some_and(|x| x & 7 == 1);
                    let sub_layer_non_ref = t <= 14 && t % 2 == 0;
                    let leading = (6..=9).contains(&t);
                    let reset = idr || (16..=18).contains(&t) || (irap && state.first);
                    let update = tid0 && !sub_layer_non_ref && !leading;
                    (state.next(lsb, sps.log2_max_poc_lsb, reset, update), reset)
                }
            });
            state.first = false;
        }
        out.push(poc?);
    }
    Some(out)
}

/// Composition offsets (in media timescale units, shifted to be
/// non-negative) and the shift, from picture order counts. `None` when
/// presentation order equals decode order.
fn composition_offsets(pocs: &[(i64, bool)], delta: u32) -> Option<(Vec<u32>, u32)> {
    let n = pocs.len();
    let mut cts_index = vec![0usize; n];
    let mut start = 0;
    while start < n {
        let mut end = start + 1;
        while end < n && !pocs[end].1 {
            end += 1;
        }
        let mut order: Vec<usize> = (start..end).collect();
        order.sort_by_key(|&i| (pocs[i].0, i));
        for (rank, &i) in order.iter().enumerate() {
            cts_index[i] = start + rank;
        }
        start = end;
    }
    if cts_index.iter().enumerate().all(|(i, &c)| i == c) {
        return None;
    }
    let shift = cts_index
        .iter()
        .enumerate()
        .map(|(i, &c)| i.saturating_sub(c))
        .max()
        .unwrap_or(0);
    let offs = cts_index
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let o = (c + shift - i) as u64 * u64::from(delta);
            u32::try_from(o).unwrap_or(u32::MAX)
        })
        .collect();
    let shift = u32::try_from(shift as u64 * u64::from(delta)).unwrap_or(u32::MAX);
    Some((offs, shift))
}

/// A video access unit ready for muxing into a rebuilt MP4.
#[derive(Debug, Clone)]
pub(crate) struct MuxVideoSample {
    pub(crate) pieces: Vec<Piece>,
    pub(crate) size: u64,
    pub(crate) key: bool,
}

/// An audio frame (AAC/AC-3) or PCM chunk ready for muxing into a rebuilt MP4.
#[derive(Debug, Clone)]
pub(crate) struct MuxAudioChunk {
    pub(crate) pieces: Vec<Piece>,
    pub(crate) byte_len: u32,
    pub(crate) sample_count: u32,
}

fn push_merged_piece(out: &mut Vec<Piece>, piece: Piece) {
    match (out.last_mut(), &piece) {
        (
            Some(Piece::Source { offset, len: l }),
            Piece::Source {
                offset: off,
                len: add,
            },
        ) if *offset + *l == *off => {
            *l += *add;
        }
        _ => out.push(piece),
    }
}

/// Builds a complete playable MP4 (single video track, or dual-track video +
/// audio when `cfg.audio` and `audio_chunks` are non-empty) from pre-classified
/// video samples and audio chunks.
pub(crate) fn build_repaired_mp4_from_streams(
    cfg: &ReferenceConfig,
    ftyp: Vec<u8>,
    video_samples: &[MuxVideoSample],
    ctts: Option<(&[u32], u32)>,
    audio_chunks: &[MuxAudioChunk],
    extra_actions: Vec<RepairAction>,
) -> RepairedMedia {
    let mut media: Vec<Piece> = Vec::new();
    let mut v_rel_offs = Vec::with_capacity(video_samples.len());
    let mut a_rel_offs = Vec::with_capacity(audio_chunks.len());
    let mut cursor = 0u64;

    // Interleave video and audio proportionally in `mdat` so playback streams
    // smoothly while keeping exact per-sample offsets.
    let total_v = video_samples.len();
    let total_a = audio_chunks.len();
    let mut ai = 0usize;
    for (vi, vs) in video_samples.iter().enumerate() {
        v_rel_offs.push(cursor);
        for p in &vs.pieces {
            cursor += p.len();
            push_merged_piece(&mut media, p.clone());
        }
        if total_a > 0 && total_v > 0 {
            let target_a = ((vi + 1) * total_a) / total_v;
            while ai < target_a && ai < total_a {
                a_rel_offs.push(cursor);
                for p in &audio_chunks[ai].pieces {
                    cursor += p.len();
                    push_merged_piece(&mut media, p.clone());
                }
                ai += 1;
            }
        }
    }
    while ai < total_a {
        a_rel_offs.push(cursor);
        for p in &audio_chunks[ai].pieces {
            cursor += p.len();
            push_merged_piece(&mut media, p.clone());
        }
        ai += 1;
    }

    let payload = cursor;
    let mdat_hdr = if payload + 8 > u64::from(u32::MAX) {
        let mut h = 1u32.to_be_bytes().to_vec();
        h.extend_from_slice(b"mdat");
        h.extend_from_slice(&(payload + 16).to_be_bytes());
        h
    } else {
        let mut h = ((payload + 8) as u32).to_be_bytes().to_vec();
        h.extend_from_slice(b"mdat");
        h
    };

    let audio_table = cfg
        .audio
        .as_ref()
        .filter(|_| !audio_chunks.is_empty())
        .map(|acfg| (acfg, audio_chunks, a_rel_offs.as_slice()));

    let mut moov = build_moov_dual(cfg, video_samples, &v_rel_offs, ctts, audio_table, 0, false);
    let base = (ftyp.len() + moov.len() + mdat_hdr.len()) as u64;
    let wide = base + payload > u64::from(u32::MAX);
    let first = |m: &Vec<u8>| (ftyp.len() + m.len() + mdat_hdr.len()) as u64;
    moov = build_moov_dual(
        cfg,
        video_samples,
        &v_rel_offs,
        ctts,
        audio_table,
        first(&moov),
        wide,
    );
    if wide {
        let b = first(&moov);
        moov = build_moov_dual(cfg, video_samples, &v_rel_offs, ctts, audio_table, b, true);
    }

    let keyframes = video_samples.iter().filter(|s| s.key).count() as u64;
    let audio_frames_recovered: u64 = audio_chunks.iter().map(|c| u64::from(c.sample_count)).sum();
    let audio_codec = audio_table.map(|(acfg, _, _)| acfg.codec);

    let mut actions = vec![
        RepairAction::TransplantedCodecConfig { codec: cfg.codec },
        RepairAction::RebuiltIndex {
            samples: video_samples.len() as u64,
            keyframes,
        },
    ];
    if let Some(ac) = audio_codec {
        actions.push(RepairAction::RebuiltAudioIndex {
            samples: audio_frames_recovered,
            codec: ac,
        });
    }
    actions.extend(extra_actions);

    let mut pieces = vec![
        Piece::Bytes(ftyp),
        Piece::Bytes(moov),
        Piece::Bytes(mdat_hdr),
    ];
    pieces.extend(media);
    RepairedMedia {
        pieces,
        actions,
        codec: Some(cfg.codec),
        audio_codec,
        audio_frames_recovered,
    }
}

fn rebuild(
    broken: &dyn ReadAt,
    mdat: TopBox,
    cfg: &ReferenceConfig,
    ftyp: Vec<u8>,
) -> Result<RepairedMedia, RepairError> {
    let start = mdat.start + mdat.header;
    let end = mdat.end;
    let mut cur = Cursor::new(broken);
    let head = cur.get(start, 8).to_vec();
    let annex_b = if head.starts_with(&[0, 0, 0, 1]) {
        classify_nal(cfg.codec, head.get(4..).unwrap_or_default()).is_some()
    } else if head.starts_with(&[0, 0, 1]) {
        let ab3_hdr = classify_nal(cfg.codec, head.get(3..).unwrap_or_default()).is_some();
        let lp_hdr = cfg.nal_len == 4 && head.len() >= 5 && {
            let l = u64::from(u32::from_be_bytes([head[0], head[1], head[2], head[3]]));
            start + 4 + l <= end
                && classify_nal(cfg.codec, head.get(4..).unwrap_or_default()).is_some()
        };
        ab3_hdr && !lp_hdr
    } else {
        false
    };
    let truncated = mdat.overrun || mdat.declared == 0;
    let scan = if annex_b {
        scan_annex_b(&mut cur, cfg.codec, start, end, truncated)
    } else {
        scan_length_prefixed(&mut cur, cfg.codec, cfg.nal_len, &cfg.pps_ids, start, end)
    };
    let samples = group_samples(&scan.nals, cfg.nal_len, scan.annex_b);
    if samples.is_empty() {
        return Err(RepairError::NoVideoData);
    }
    let timing = picture_orders(&mut cur, cfg, &scan.nals, &samples)
        .and_then(|p| composition_offsets(&p, cfg.delta));

    // When the reference video has an audio track, classify non-video gaps
    // (and any non-video trailing audio chunk) into audio frames/chunks instead
    // of dropping audio.
    let mut audio_chunks: Vec<MuxAudioChunk> = Vec::new();
    let mut remaining_skipped = scan.skipped;
    let mut remaining_dropped = scan.dropped;
    if let Some(acfg) = cfg.audio.as_ref() {
        for &(g_start, g_end) in &scan.gaps {
            let glen = g_end.saturating_sub(g_start);
            if glen == 0 || glen > MAX_RESYNC {
                continue;
            }
            let buf = cur.get(g_start, glen as usize).to_vec();
            let (found, consumed) = classify_audio_gap(g_start, &buf, acfg);
            if !found.is_empty() {
                remaining_skipped = remaining_skipped.saturating_sub(consumed);
                for a in found {
                    if audio_chunks.len() >= MAX_SAMPLES {
                        break;
                    }
                    audio_chunks.push(MuxAudioChunk {
                        pieces: vec![Piece::Source {
                            offset: a.offset,
                            len: u64::from(a.len),
                        }],
                        byte_len: a.len,
                        sample_count: a.sample_count,
                    });
                }
            }
        }
        // Check whether a trailing block after the last video NAL is a final
        // intact audio chunk (only if it does not look like a truncated video NAL).
        if let Some((t_start, t_end)) = scan.tail {
            let tlen = t_end.saturating_sub(t_start);
            if tlen > 0 && tlen <= MAX_RESYNC {
                let buf = cur.get(t_start, tlen as usize).to_vec();
                let looks_truncated_video = buf.len() >= usize::from(cfg.nal_len) + 2
                    && classify_nal(cfg.codec, &buf[usize::from(cfg.nal_len)..]).is_some();
                if !looks_truncated_video {
                    let (found, consumed) = classify_audio_gap(t_start, &buf, acfg);
                    if !found.is_empty() {
                        remaining_dropped = remaining_dropped.saturating_sub(consumed);
                        for a in found {
                            if audio_chunks.len() >= MAX_SAMPLES {
                                break;
                            }
                            audio_chunks.push(MuxAudioChunk {
                                pieces: vec![Piece::Source {
                                    offset: a.offset,
                                    len: u64::from(a.len),
                                }],
                                byte_len: a.len,
                                sample_count: a.sample_count,
                            });
                        }
                    }
                }
            }
        }
    }

    let mux_video: Vec<MuxVideoSample> = samples
        .iter()
        .map(|s| {
            let mut pieces = Vec::new();
            for n in &scan.nals[s.first..s.first + s.count] {
                if scan.annex_b {
                    pieces.push(Piece::Nal {
                        offset: n.offset,
                        len: n.len,
                        prefix: cfg.nal_len,
                    });
                } else {
                    push_merged_piece(
                        &mut pieces,
                        Piece::Source {
                            offset: n.prefix_at,
                            len: n.offset - n.prefix_at + n.len,
                        },
                    );
                }
            }
            MuxVideoSample {
                pieces,
                size: s.size,
                key: s.key,
            }
        })
        .collect();

    let mut extra_actions = Vec::new();
    if scan.annex_b {
        extra_actions.push(RepairAction::ConvertedAnnexB {
            nal_units: samples.iter().map(|s| s.count as u64).sum(),
        });
    }
    if remaining_skipped > 0 {
        extra_actions.push(RepairAction::SkippedNonVideoData {
            bytes: remaining_skipped,
        });
    }
    if remaining_dropped > 0 {
        extra_actions.push(RepairAction::DroppedIncompleteTail {
            bytes: remaining_dropped,
        });
    }

    let ctts = timing.as_ref().map(|(o, s)| (o.as_slice(), *s));
    Ok(build_repaired_mp4_from_streams(
        cfg,
        ftyp,
        &mux_video,
        ctts,
        &audio_chunks,
        extra_actions,
    ))
}

const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

type AudioMuxTable<'a> = (&'a AudioReferenceConfig, &'a [MuxAudioChunk], &'a [u64]);

fn build_moov_dual(
    cfg: &ReferenceConfig,
    samples: &[MuxVideoSample],
    video_rel_offsets: &[u64],
    ctts: Option<(&[u32], u32)>,
    audio: Option<AudioMuxTable<'_>>,
    data_start: u64,
    wide: bool,
) -> Vec<u8> {
    let n = samples.len() as u64;
    let media_duration = n * u64::from(cfg.delta);
    let movie_ts = 1000u32;
    let video_movie_duration =
        media_duration.saturating_mul(u64::from(movie_ts)) / u64::from(cfg.timescale.max(1));

    let audio_movie_duration = audio.map_or(0, |(acfg, chunks, _)| {
        let total_audio_samples: u64 = chunks.iter().map(|c| u64::from(c.sample_count)).sum();
        let audio_media_dur = total_audio_samples.saturating_mul(u64::from(acfg.delta));
        audio_media_dur.saturating_mul(u64::from(movie_ts)) / u64::from(acfg.timescale.max(1))
    });
    let movie_duration = video_movie_duration.max(audio_movie_duration);
    let next_track_id: u32 = if audio.is_some() { 3 } else { 2 };

    let dur32 = |d: u64| u32::try_from(d).unwrap_or(u32::MAX);
    let matrix: Vec<u8> = MATRIX.iter().flat_map(|m| m.to_be_bytes()).collect();

    let mut mvhd = Vec::new();
    mvhd.extend_from_slice(&[0; 8]);
    mvhd.extend_from_slice(&movie_ts.to_be_bytes());
    mvhd.extend_from_slice(&dur32(movie_duration).to_be_bytes());
    mvhd.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    mvhd.extend_from_slice(&0x0100u16.to_be_bytes());
    mvhd.extend_from_slice(&[0; 10]);
    mvhd.extend_from_slice(&matrix);
    mvhd.extend_from_slice(&[0; 24]);
    mvhd.extend_from_slice(&next_track_id.to_be_bytes());

    let mut tkhd = Vec::new();
    tkhd.extend_from_slice(&[0; 8]);
    tkhd.extend_from_slice(&1u32.to_be_bytes());
    tkhd.extend_from_slice(&[0; 4]);
    tkhd.extend_from_slice(&dur32(video_movie_duration).to_be_bytes());
    tkhd.extend_from_slice(&[0; 16]);
    tkhd.extend_from_slice(&matrix);
    tkhd.extend_from_slice(&(cfg.width << 16).to_be_bytes());
    tkhd.extend_from_slice(&(cfg.height << 16).to_be_bytes());

    let mut mdhd = Vec::new();
    mdhd.extend_from_slice(&[0; 8]);
    mdhd.extend_from_slice(&cfg.timescale.to_be_bytes());
    mdhd.extend_from_slice(&dur32(media_duration).to_be_bytes());
    mdhd.extend_from_slice(&0x55C4u16.to_be_bytes());
    mdhd.extend_from_slice(&[0; 2]);

    let mut hdlr = vec![0; 4];
    hdlr.extend_from_slice(b"vide");
    hdlr.extend_from_slice(&[0; 12]);
    hdlr.extend_from_slice(b"VideoHandler\0");

    let mut stts = Vec::new();
    stts.extend_from_slice(&1u32.to_be_bytes());
    stts.extend_from_slice(&(n as u32).to_be_bytes());
    stts.extend_from_slice(&cfg.delta.to_be_bytes());

    let keys: Vec<u32> = samples
        .iter()
        .enumerate()
        .filter(|(_, s)| s.key)
        .map(|(i, _)| i as u32 + 1)
        .collect();

    let mut stsc = Vec::new();
    stsc.extend_from_slice(&1u32.to_be_bytes());
    for v in [1u32, 1, 1] {
        stsc.extend_from_slice(&v.to_be_bytes());
    }

    let mut stsz = Vec::with_capacity(8 + samples.len() * 4);
    stsz.extend_from_slice(&0u32.to_be_bytes());
    stsz.extend_from_slice(&(n as u32).to_be_bytes());
    for s in samples {
        stsz.extend_from_slice(&(s.size as u32).to_be_bytes());
    }

    let mut offs = Vec::with_capacity(4 + samples.len() * if wide { 8 } else { 4 });
    offs.extend_from_slice(&(n as u32).to_be_bytes());
    for &rel in video_rel_offsets {
        let at = data_start + rel;
        if wide {
            offs.extend_from_slice(&at.to_be_bytes());
        } else {
            offs.extend_from_slice(&(at as u32).to_be_bytes());
        }
    }

    let mut stbl = cfg.stsd.clone();
    stbl.extend(full(b"stts", 0, &stts));
    if let Some((offs, _)) = ctts {
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for &o in offs {
            match runs.last_mut() {
                Some((n, v)) if *v == o => *n += 1,
                _ => runs.push((1, o)),
            }
        }
        let mut body = (runs.len() as u32).to_be_bytes().to_vec();
        for (n, v) in runs {
            body.extend_from_slice(&n.to_be_bytes());
            body.extend_from_slice(&v.to_be_bytes());
        }
        stbl.extend(full(b"ctts", 0, &body));
    }
    if keys.len() < samples.len() {
        let mut stss = (keys.len() as u32).to_be_bytes().to_vec();
        for k in &keys {
            stss.extend_from_slice(&k.to_be_bytes());
        }
        stbl.extend(full(b"stss", 0, &stss));
    }
    stbl.extend(full(b"stsc", 0, &stsc));
    stbl.extend(full(b"stsz", 0, &stsz));
    stbl.extend(full(if wide { b"co64" } else { b"stco" }, 0, &offs));

    let dref = full(
        b"dref",
        0,
        &[&1u32.to_be_bytes()[..], &full(b"url ", 1, &[])].concat(),
    );
    let mut minf = full(b"vmhd", 1, &[0; 8]);
    minf.extend(boxed(b"dinf", &dref));
    minf.extend(boxed(b"stbl", &stbl));

    let mut mdia = full(b"mdhd", 0, &mdhd);
    mdia.extend(full(b"hdlr", 0, &hdlr));
    mdia.extend(boxed(b"minf", &minf));

    let mut trak = full(b"tkhd", 3, &tkhd);
    if let Some((_, shift)) = ctts {
        // Start presentation at the first displayed frame.
        let mut elst = 1u32.to_be_bytes().to_vec();
        elst.extend_from_slice(&dur32(video_movie_duration).to_be_bytes());
        elst.extend_from_slice(&shift.to_be_bytes());
        elst.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        trak.extend(boxed(b"edts", &full(b"elst", 0, &elst)));
    }
    trak.extend(boxed(b"mdia", &mdia));

    let mut moov = full(b"mvhd", 0, &mvhd);
    moov.extend(boxed(b"trak", &trak));

    if let Some((acfg, chunks, a_rel_offsets)) = audio {
        moov.extend(build_audio_trak(
            acfg,
            chunks,
            a_rel_offsets,
            audio_movie_duration,
            data_start,
            wide,
            &matrix,
            &dref,
        ));
    }

    boxed(b"moov", &moov)
}

#[allow(clippy::too_many_arguments)]
fn build_audio_trak(
    acfg: &AudioReferenceConfig,
    chunks: &[MuxAudioChunk],
    rel_offsets: &[u64],
    audio_movie_duration: u64,
    data_start: u64,
    wide: bool,
    matrix: &[u8],
    dref: &[u8],
) -> Vec<u8> {
    let dur32 = |d: u64| u32::try_from(d).unwrap_or(u32::MAX);
    let total_samples: u64 = chunks.iter().map(|c| u64::from(c.sample_count)).sum();
    let media_duration = total_samples.saturating_mul(u64::from(acfg.delta));

    let mut tkhd = Vec::with_capacity(80);
    tkhd.extend_from_slice(&[0; 8]); // creation + modification
    tkhd.extend_from_slice(&2u32.to_be_bytes()); // track_id = 2
    tkhd.extend_from_slice(&[0; 4]); // reserved
    tkhd.extend_from_slice(&dur32(audio_movie_duration).to_be_bytes());
    tkhd.extend_from_slice(&[0; 12]); // reserved (8) + layer (2) + alt_group (2)
    tkhd.extend_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    tkhd.extend_from_slice(&[0; 2]); // reserved
    tkhd.extend_from_slice(matrix);
    tkhd.extend_from_slice(&0u32.to_be_bytes()); // width = 0
    tkhd.extend_from_slice(&0u32.to_be_bytes()); // height = 0

    let mut mdhd = Vec::new();
    mdhd.extend_from_slice(&[0; 8]);
    mdhd.extend_from_slice(&acfg.timescale.to_be_bytes());
    mdhd.extend_from_slice(&dur32(media_duration).to_be_bytes());
    mdhd.extend_from_slice(&0x55C4u16.to_be_bytes());
    mdhd.extend_from_slice(&[0; 2]);

    let mut hdlr = vec![0; 4];
    hdlr.extend_from_slice(b"soun");
    hdlr.extend_from_slice(&[0; 12]);
    hdlr.extend_from_slice(b"SoundHandler\0");

    let mut stts = Vec::new();
    stts.extend_from_slice(&1u32.to_be_bytes());
    stts.extend_from_slice(&dur32(total_samples).to_be_bytes());
    stts.extend_from_slice(&acfg.delta.to_be_bytes());

    // Run-length encode `stsc` so PCM chunks with varying frame counts stay compact.
    let mut stsc_runs: Vec<(u32, u32)> = Vec::new();
    for (idx, c) in chunks.iter().enumerate() {
        let count = c.sample_count.max(1);
        if stsc_runs.last().is_none_or(|&(_, prev)| prev != count) {
            stsc_runs.push((idx as u32 + 1, count));
        }
    }
    let mut stsc = Vec::with_capacity(4 + stsc_runs.len() * 12);
    stsc.extend_from_slice(&(stsc_runs.len() as u32).to_be_bytes());
    for (first_chunk, samples_per_chunk) in stsc_runs {
        stsc.extend_from_slice(&first_chunk.to_be_bytes());
        stsc.extend_from_slice(&samples_per_chunk.to_be_bytes());
        stsc.extend_from_slice(&1u32.to_be_bytes());
    }

    let mut stsz = Vec::new();
    if acfg.is_pcm_like() && acfg.pcm_frame_bytes > 0 {
        stsz.extend_from_slice(&acfg.pcm_frame_bytes.to_be_bytes());
        stsz.extend_from_slice(&dur32(total_samples).to_be_bytes());
    } else {
        stsz.reserve(8 + chunks.len() * 4);
        stsz.extend_from_slice(&0u32.to_be_bytes());
        stsz.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
        for c in chunks {
            stsz.extend_from_slice(&c.byte_len.to_be_bytes());
        }
    }

    let mut offs = Vec::with_capacity(4 + rel_offsets.len() * if wide { 8 } else { 4 });
    offs.extend_from_slice(&(rel_offsets.len() as u32).to_be_bytes());
    for &rel in rel_offsets {
        let at = data_start + rel;
        if wide {
            offs.extend_from_slice(&at.to_be_bytes());
        } else {
            offs.extend_from_slice(&(at as u32).to_be_bytes());
        }
    }

    let mut stbl = acfg.stsd.clone();
    stbl.extend(full(b"stts", 0, &stts));
    stbl.extend(full(b"stsc", 0, &stsc));
    stbl.extend(full(b"stsz", 0, &stsz));
    stbl.extend(full(if wide { b"co64" } else { b"stco" }, 0, &offs));

    let mut minf = full(b"smhd", 0, &[0; 4]);
    minf.extend(boxed(b"dinf", dref));
    minf.extend(boxed(b"stbl", &stbl));

    let mut mdia = full(b"mdhd", 0, &mdhd);
    mdia.extend(full(b"hdlr", 0, &hdlr));
    mdia.extend(boxed(b"minf", &minf));

    let mut trak = full(b"tkhd", 3, &tkhd);
    trak.extend(boxed(b"mdia", &mdia));
    boxed(b"trak", &trak)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------ JPEG --

    fn jpeg_with_scan(scan: &[u8], eoi: bool) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        v.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        v.extend_from_slice(b"JFIF\0\x01\x01\0\0\x48\0\x48\0\0");
        v.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        v.extend((0..64).map(|i| i as u8 + 1));
        v.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
        v.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0x00, 0, 63, 0]);
        v.extend_from_slice(scan);
        if eoi {
            v.extend_from_slice(&[0xFF, 0xD9]);
        }
        v
    }

    fn scan_bytes(n: usize) -> Vec<u8> {
        // Entropy data with stuffed FF 00 bytes and a restart marker.
        (0..n)
            .flat_map(|i| match i % 97 {
                10 => vec![0xFF, 0x00],
                50 => vec![0xFF, 0xD0],
                _ => vec![(i * 7 % 251) as u8 | 1],
            })
            .collect()
    }

    #[test]
    fn complete_jpeg_needs_no_repair() {
        assert!(repair_jpeg(&jpeg_with_scan(&scan_bytes(500), true)).is_none());
        assert!(repair_jpeg(b"not a jpeg").is_none());
        assert!(repair_jpeg(&[0xFF, 0xD8]).is_none());
    }

    #[test]
    fn truncated_scan_gets_end_marker() {
        let full = jpeg_with_scan(&scan_bytes(500), false);
        let r = repair_jpeg(&full).unwrap();
        assert_eq!(&r.data[..full.len()], &full[..]);
        assert_eq!(&r.data[full.len()..], &[0xFF, 0xD9]);
        assert_eq!(r.actions, vec![RepairAction::AppendedJpegEoi]);
    }

    #[test]
    fn incomplete_escape_and_padding_are_trimmed() {
        let scan = scan_bytes(300);
        let mut data = jpeg_with_scan(&scan, false);
        let good = data.len();
        data.push(0xFF); // cut inside an escape
        let r = repair_jpeg(&data).unwrap();
        assert_eq!(r.data.len(), good + 2);
        assert_eq!(r.actions[0], RepairAction::TrimmedJpegTail { bytes: 1 });

        let mut padded = jpeg_with_scan(&scan, false);
        padded.extend(vec![0u8; 4000]);
        let r = repair_jpeg(&padded).unwrap();
        assert_eq!(r.data.len(), good + 2);
        assert_eq!(r.actions[0], RepairAction::TrimmedJpegTail { bytes: 4000 });
    }

    #[test]
    fn overwritten_tail_is_cut_at_the_first_invalid_marker() {
        let scan = scan_bytes(300);
        let mut data = jpeg_with_scan(&scan, false);
        let good = data.len();
        // Foreign data overwrote the rest: an invalid FF xx sequence.
        data.extend_from_slice(&[0xFF, 0x13, 1, 2, 3, 0xFF, 0xD9]);
        let r = repair_jpeg(&data).unwrap();
        assert_eq!(r.data.len(), good + 2);
        assert!(r.data.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn progressive_truncated_in_a_later_header_keeps_earlier_scans() {
        let scan = scan_bytes(200);
        let mut data = jpeg_with_scan(&scan, false);
        let good = data.len();
        // A DHT segment cut off half way.
        data.extend_from_slice(&[0xFF, 0xC4, 0x01, 0x00, 0x10, 0x01]);
        let r = repair_jpeg(&data).unwrap();
        assert_eq!(r.data.len(), good + 2);
    }

    #[test]
    fn damage_before_the_first_scan_is_not_repairable() {
        let data = jpeg_with_scan(&scan_bytes(100), false);
        // Cut inside the DQT segment.
        assert!(repair_jpeg(&data[..30]).is_none());
        for cut in 0..data.len() {
            if let Some(r) = repair_jpeg(&data[..cut]) {
                assert!(r.data.ends_with(&[0xFF, 0xD9]));
                assert!(r.data.len() <= cut + 2);
            }
        }
    }

    // ------------------------------------------------------------- MP4 --

    fn avcc(nal_len: u8) -> Vec<u8> {
        let mut c = vec![1, 0x64, 0, 0x1F, 0xFC | (nal_len - 1), 0xE1];
        let sps = [0x67, 0x64, 0x00, 0x1F, 0xAC];
        c.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        c.extend_from_slice(&sps);
        c.push(1);
        let pps = [0x68, 0xEE, 0x3C, 0x80];
        c.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        c.extend_from_slice(&pps);
        c
    }

    fn hvcc(nal_len: u8) -> Vec<u8> {
        let mut c = vec![0u8; 23];
        c[0] = 1;
        c[21] = 0xFC | (nal_len - 1);
        c
    }

    fn visual_entry(typ: &[u8; 4], config_typ: &[u8; 4], config: &[u8]) -> Vec<u8> {
        let mut e = vec![0u8; 6];
        e.extend_from_slice(&1u16.to_be_bytes());
        e.extend_from_slice(&[0; 16]);
        e.extend_from_slice(&640u16.to_be_bytes());
        e.extend_from_slice(&480u16.to_be_bytes());
        e.extend_from_slice(&0x0048_0000u32.to_be_bytes());
        e.extend_from_slice(&0x0048_0000u32.to_be_bytes());
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(&1u16.to_be_bytes());
        e.extend_from_slice(&[0; 32]);
        e.extend_from_slice(&0x18u16.to_be_bytes());
        e.extend_from_slice(&0xFFFFu16.to_be_bytes());
        e.extend(boxed(config_typ, config));
        boxed(typ, &e)
    }

    /// A healthy reference MP4 with one video track and a small mdat.
    fn reference(codec: VideoCodec) -> Vec<u8> {
        let entry = match codec {
            VideoCodec::H264 => visual_entry(b"avc1", b"avcC", &avcc(4)),
            VideoCodec::Hevc => visual_entry(b"hvc1", b"hvcC", &hvcc(4)),
        };
        let cfg = ReferenceConfig {
            ftyp: {
                let mut p = b"mp42".to_vec();
                p.extend_from_slice(&0u32.to_be_bytes());
                p.extend_from_slice(b"isommp42");
                boxed(b"ftyp", &p)
            },
            stsd: full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat()),
            codec,
            nal_len: 4,
            pps_ids: vec![0],
            param_sets: Vec::new(),
            timescale: 30_000,
            delta: 1001,
            width: 640,
            height: 480,
            audio: None,
        };
        let samples = vec![MuxVideoSample {
            pieces: vec![Piece::Bytes(vec![0u8; 16])],
            size: 16,
            key: true,
        }];
        let moov = build_moov_dual(&cfg, &samples, &[0], None, None, 0, false);
        let mut v = cfg.ftyp.clone();
        v.extend(moov);
        v.extend(boxed(b"mdat", &[0u8; 16]));
        v
    }

    fn nal(out: &mut Vec<u8>, header: &[u8], body_len: usize, seed: u8) {
        let len = header.len() + body_len;
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(header);
        out.extend((0..body_len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) | 1));
    }

    /// Length-prefixed H.264 access units: (expected sample bytes ranges are
    /// recomputed by the test from the returned layout).
    fn h264_stream(with_audio: bool) -> (Vec<u8>, Vec<(usize, usize)>) {
        let mut v = Vec::new();
        let mut aus = Vec::new();
        let mut au = |v: &mut Vec<u8>, nals: &[(&[u8], usize)]| {
            let s = v.len();
            for (i, (h, n)) in nals.iter().enumerate() {
                nal(v, h, *n, i as u8);
            }
            aus.push((s, v.len()));
        };
        // IDR with SPS/PPS, then P frames (the third split in two slices).
        au(
            &mut v,
            &[
                (&[0x09, 0xF0], 0),
                (&[0x67, 0x64], 6),
                (&[0x68, 0xEE], 3),
                (&[0x65, 0x88], 900),
            ],
        );
        if with_audio {
            v.extend((0..333).map(|i| (i % 7) as u8 | 0xE0)); // AAC-ish chunk
        }
        au(&mut v, &[(&[0x41, 0x9A], 300)]);
        au(&mut v, &[(&[0x41, 0x9A], 200), (&[0x41, 0x1A], 150)]);
        if with_audio {
            v.extend((0..211).map(|i| (i % 5) as u8 | 0xF0));
        }
        au(&mut v, &[(&[0x06, 0x05], 10), (&[0x65, 0x88], 700)]);
        (v, aus)
    }

    /// Recursive box lookup for the tests.
    fn find_box<'a>(data: &'a [u8], path: &[&[u8; 4]]) -> &'a [u8] {
        let mut cur = data;
        for t in path {
            cur = bmff::child(cur, t).unwrap_or_else(|| panic!("missing {t:?}"));
        }
        cur
    }

    fn check_rebuilt(out: &[u8], stream: &[u8], aus: &[(usize, usize)]) {
        let moov = find_box(out, &[b"moov"]);
        let stbl = find_box(moov, &[b"trak", b"mdia", b"minf", b"stbl"]);
        let stsz = bmff::child(stbl, b"stsz").unwrap();
        let stco = bmff::child(stbl, b"stco").unwrap();
        let n = be32_at(stsz, 8).unwrap() as usize;
        assert_eq!(n, aus.len());
        assert_eq!(be32_at(stco, 4).unwrap() as usize, n);
        for (i, (s, e)) in aus.iter().enumerate() {
            let size = be32_at(stsz, 12 + i * 4).unwrap() as usize;
            let off = be32_at(stco, 8 + i * 4).unwrap() as usize;
            assert_eq!(size, e - s, "sample {i} size");
            assert_eq!(&out[off..off + size], &stream[*s..*e], "sample {i} data");
        }
        let stss = bmff::child(stbl, b"stss").unwrap();
        assert_eq!(be32_at(stss, 4), Some(2));
        assert_eq!(be32_at(stss, 8), Some(1));
        assert_eq!(be32_at(stss, 12), Some(aus.len() as u32));
        let mdhd = find_box(moov, &[b"trak", b"mdia", b"mdhd"]);
        assert_eq!(be32_at(mdhd, 12), Some(30_000));
        assert!(
            bmff::child(stbl, b"stsd")
                .unwrap()
                .windows(4)
                .any(|w| w == b"avcC")
        );
        // The output parses as a movie whose media lies inside the file.
        let movie = bmff::parse_movie(moov).unwrap();
        assert!(movie.media_end() <= out.len() as u64);
    }

    #[test]
    fn rebuilds_index_of_unfinalized_h264_recording() {
        let reference = reference(VideoCodec::H264);
        for with_audio in [false, true] {
            let (stream, aus) = h264_stream(with_audio);
            // Camera wrote ftyp and an mdat header with a placeholder size,
            // then stopped before the moov.
            let mut broken = b"\0\0\0\x18ftypisom\0\0\x02\0isomavc1".to_vec();
            broken.extend_from_slice(&0u32.to_be_bytes());
            broken.extend_from_slice(b"mdat");
            let base = broken.len();
            broken.extend_from_slice(&stream);
            // An incomplete final frame.
            broken.extend_from_slice(&5000u32.to_be_bytes());
            broken.extend_from_slice(&[0x41, 0x9A, 1, 2, 3]);

            let r = repair_mp4(&broken, Some(&reference)).unwrap();
            assert_eq!(r.codec, Some(VideoCodec::H264));
            let out = r.to_vec(&broken).unwrap();
            assert_eq!(out.len() as u64, r.len());
            let rel: Vec<(usize, usize)> = aus.to_vec();
            check_rebuilt(&out, &broken[base..], &rel);
            assert!(r.actions.contains(&RepairAction::RebuiltIndex {
                samples: 4,
                keyframes: 2
            }));
            assert!(
                r.actions
                    .iter()
                    .any(|a| matches!(a, RepairAction::DroppedIncompleteTail { bytes: 9 }))
            );
            assert_eq!(
                r.actions
                    .iter()
                    .any(|a| matches!(a, RepairAction::SkippedNonVideoData { bytes: 544 })),
                with_audio
            );
            // The rebuilt file is a well-formed top-level box sequence.
            let tops: Vec<_> = bmff::boxes(&out).map(|b| b.typ).collect();
            assert_eq!(tops, vec![*b"ftyp", *b"moov", *b"mdat"]);
        }
    }

    #[test]
    fn converts_annex_b_hevc() {
        let reference = reference(VideoCodec::Hevc);
        // Two pictures: VPS/SPS/PPS + IDR, then a trailing picture.
        let nals: [(&[u8], usize); 5] = [
            (&[0x40, 0x01], 20),
            (&[0x42, 0x01], 30),
            (&[0x44, 0x01], 8),
            (&[0x26, 0x01, 0x80], 500),
            (&[0x02, 0x01, 0x80], 300),
        ];
        let mut stream = Vec::new();
        let mut bodies = Vec::new();
        for (i, (h, n)) in nals.iter().enumerate() {
            stream.extend_from_slice(if i == 0 {
                &[0, 0, 0, 1][..]
            } else {
                &[0, 0, 1][..]
            });
            let mut body = h.to_vec();
            body.extend((0..*n).map(|k| (k as u8 % 200) + 2));
            stream.extend_from_slice(&body);
            bodies.push(body);
        }
        let mut broken = boxed(b"mdat", &stream);
        let mut moovless = b"\0\0\0\x10ftypmp42\0\0\0\0".to_vec();
        moovless.append(&mut broken);
        let r = repair_mp4(&moovless, Some(&reference)).unwrap();
        assert!(
            r.actions
                .contains(&RepairAction::ConvertedAnnexB { nal_units: 5 })
        );
        assert_eq!(r.codec, Some(VideoCodec::Hevc));
        let out = r.to_vec(&moovless).unwrap();
        let stbl = find_box(&out, &[b"moov", b"trak", b"mdia", b"minf", b"stbl"]);
        let stsz = bmff::child(stbl, b"stsz").unwrap();
        let stco = bmff::child(stbl, b"stco").unwrap();
        assert_eq!(be32_at(stsz, 8), Some(2));
        let first = be32_at(stco, 8).unwrap() as usize;
        // The first sample is VPS, SPS, PPS and the IDR slice, each with a
        // 4-byte length prefix.
        let mut expect = Vec::new();
        for b in &bodies[..4] {
            expect.extend_from_slice(&(b.len() as u32).to_be_bytes());
            expect.extend_from_slice(b);
        }
        assert_eq!(be32_at(stsz, 12), Some(expect.len() as u32));
        assert_eq!(&out[first..first + expect.len()], &expect[..]);
        // Every sample is a key frame or not: one IDR, one trailing picture.
        let stss = bmff::child(stbl, b"stss").unwrap();
        assert_eq!(be32_at(stss, 4), Some(1));
    }

    #[test]
    fn patches_open_ended_and_overrunning_mdat() {
        let reference = reference(VideoCodec::H264);
        // A finalized file whose moov precedes mdat.
        let moov_at = bmff::boxes(&reference)
            .position(|b| &b.typ == b"moov")
            .unwrap();
        assert_eq!(moov_at, 1);
        let mdat_start = reference.len() - 24;
        for declared in [0u32, 1_000_000] {
            let mut broken = reference.clone();
            broken[mdat_start..mdat_start + 4].copy_from_slice(&declared.to_be_bytes());
            broken.extend_from_slice(&[7u8; 100]);
            let r = repair_mp4(&broken, None).unwrap();
            assert_eq!(
                r.actions,
                vec![RepairAction::PatchedMdatSize {
                    old: u64::from(declared),
                    new: 124
                }]
            );
            let out = r.to_vec(&broken).unwrap();
            assert_eq!(out.len(), broken.len());
            assert_eq!(be32_at(&out, mdat_start), Some(124));
            assert_eq!(&out[mdat_start + 4..], &broken[mdat_start + 4..]);
        }
        assert!(matches!(
            repair_mp4(&reference, None),
            Err(RepairError::NotDamaged)
        ));
    }

    #[test]
    fn missing_index_needs_a_usable_reference() {
        let (stream, _) = h264_stream(false);
        let broken = boxed(b"mdat", &stream);
        assert!(matches!(
            repair_mp4(&broken, None),
            Err(RepairError::NeedsReference)
        ));
        let junk = vec![0u8; 100];
        assert!(matches!(
            repair_mp4(&broken, Some(&junk)),
            Err(RepairError::BadReference(_))
        ));
        assert!(matches!(
            repair_mp4(&junk, None),
            Err(RepairError::NotRecognized)
        ));
        let empty = boxed(b"mdat", &[0xEE; 64]);
        assert!(matches!(
            repair_mp4(&empty, Some(&reference(VideoCodec::H264))),
            Err(RepairError::NoVideoData)
        ));
    }

    #[test]
    fn composition_offsets_follow_picture_order() {
        // Decode order I0 P4 B2 B1 B3 | I0 P2 B1 (POC reset at the second IDR).
        let pocs = [
            (0, true),
            (8, false),
            (4, false),
            (2, false),
            (6, false),
            (0, true),
            (4, false),
            (2, false),
        ];
        let (offs, shift) = composition_offsets(&pocs, 10).unwrap();
        // Presentation index - decode index: 0 3 0 -2 -1 | 0 1 -1, shifted by 2.
        assert_eq!(shift, 20);
        assert_eq!(offs, vec![20, 50, 20, 0, 10, 20, 30, 10]);
        // No reordering, no table.
        assert!(composition_offsets(&[(0, true), (2, false), (4, false)], 10).is_none());
    }

    #[test]
    fn bit_reader_and_unescaping() {
        assert_eq!(
            unescape(&[0, 0, 3, 1, 0, 0, 3, 0], 16),
            vec![0, 0, 1, 0, 0, 0]
        );
        assert_eq!(unescape(&[1, 2, 3, 4], 2), vec![1, 2]);
        // 1 | 010 | 011 | 00100 -> ue 0, 1, 2, 3
        let mut b = Bits::new(&[0b1010_0110, 0b0100_0000]);
        assert_eq!(
            (b.ue(), b.ue(), b.ue(), b.ue()),
            (Some(0), Some(1), Some(2), Some(3))
        );
        // 010 | 011 | 00100 -> se +1, -1, +2
        let mut b = Bits::new(&[0b0100_1100, 0b1000_0000]);
        assert_eq!((b.se(), b.se(), b.se()), (Some(1), Some(-1), Some(2)));
        assert!(Bits::new(&[0, 0, 0, 0, 0]).ue().is_none());
        // H.264 SPS (High profile, 4:2:0, POC type 0) from x264.
        let sps = [
            0x64, 0x00, 0x1F, 0xAC, 0xD9, 0x40, 0x50, 0x05, 0xBB, 0x01, 0x10,
        ];
        let (id, s) = parse_avc_sps(&sps).unwrap();
        assert_eq!(id, 0);
        assert_eq!(
            (s.poc_type, s.log2_max_frame_num, s.log2_max_poc_lsb),
            (0, 4, 6)
        );
    }

    #[test]
    fn garbage_never_panics() {
        let reference = reference(VideoCodec::H264);
        let (stream, _) = h264_stream(true);
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for round in 0..300 {
            let mut broken = boxed(b"mdat", &stream);
            for _ in 0..(1 + round % 20) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let i = (state % broken.len() as u64) as usize;
                broken[i] = (state >> 32) as u8;
            }
            let cut = (state >> 40) as usize % broken.len();
            broken.truncate(cut.max(1));
            if let Ok(r) = repair_mp4(&broken, Some(&reference)) {
                let out = r.to_vec(&broken).unwrap();
                assert_eq!(out.len() as u64, r.len());
            }
            let _ = repair_jpeg(&broken);
        }
    }

    // ----------------------------- Wave 3: Dual-track audio + photo tests --

    fn reference_with_audio(
        codec: VideoCodec,
        audio: AudioReferenceConfig,
        ref_audio_payloads: &[Vec<u8>],
    ) -> Vec<u8> {
        let entry = match codec {
            VideoCodec::H264 => visual_entry(b"avc1", b"avcC", &avcc(4)),
            VideoCodec::Hevc => visual_entry(b"hvc1", b"hvcC", &hvcc(4)),
        };
        let ftyp = {
            let mut p = b"mp42".to_vec();
            p.extend_from_slice(&0u32.to_be_bytes());
            p.extend_from_slice(b"isommp42");
            boxed(b"ftyp", &p)
        };
        let is_pcm = audio.is_pcm_like();
        let frame_bytes = audio.pcm_frame_bytes.max(1);
        let cfg = ReferenceConfig {
            ftyp: ftyp.clone(),
            stsd: full(b"stsd", 0, &[&1u32.to_be_bytes()[..], &entry].concat()),
            codec,
            nal_len: 4,
            pps_ids: vec![0],
            param_sets: Vec::new(),
            timescale: 30_000,
            delta: 1001,
            width: 1920,
            height: 1080,
            audio: Some(audio),
        };
        let v_sample = MuxVideoSample {
            pieces: vec![Piece::Bytes(vec![
                0, 0, 0, 12, 0x65, 0x88, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
            ])],
            size: 16,
            key: true,
        };
        let a_chunks: Vec<MuxAudioChunk> = ref_audio_payloads
            .iter()
            .map(|p| MuxAudioChunk {
                pieces: vec![Piece::Bytes(p.clone())],
                byte_len: p.len() as u32,
                sample_count: if is_pcm {
                    (p.len() as u32 / frame_bytes).max(1)
                } else {
                    1
                },
            })
            .collect();
        let built =
            build_repaired_mp4_from_streams(&cfg, ftyp, &[v_sample], None, &a_chunks, vec![]);
        let empty: &[u8] = &[];
        built.to_vec(&empty).unwrap()
    }

    fn make_ac3_frame(fscod: u8, frmsizecod: u8, seed: u8) -> Vec<u8> {
        let words = AC3_FRAME_WORDS[usize::from(fscod)][usize::from(frmsizecod)];
        let len = usize::from(words) * 2;
        let mut frame = vec![0u8; len];
        frame[0] = 0x0B;
        frame[1] = 0x77;
        frame[4] = (fscod << 6) | (frmsizecod & 0x3F);
        frame[5] = 8 << 3; // bsid = 8 (standard AC-3)
        for (i, b) in frame[6..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(seed) | 1;
        }
        frame
    }

    #[test]
    fn repair_mp4_preserves_aac_lc_audio_with_h264() {
        // Stereo AAC-LC frames starting with ID_CPE (0x21).
        let aac_frames: Vec<Vec<u8>> = [260usize, 288, 272, 296]
            .iter()
            .enumerate()
            .map(|(k, &sz)| {
                let mut f = vec![0x21u8, 0x10 + k as u8];
                f.extend((0..sz - 2).map(|i| ((i * 29 + k * 7) % 251) as u8 | 1));
                f
            })
            .collect();
        let ref_mp4 = reference_with_audio(
            VideoCodec::H264,
            AudioReferenceConfig::default_aac(48_000, 2),
            &aac_frames[..2],
        );

        // Build unfinalized broken MP4 (ftyp + open mdat, NO moov) with
        // interleaved H.264 AUs and raw AAC-LC frames.
        let mut mdat_body = Vec::new();
        let mut expected_v: Vec<Vec<u8>> = Vec::new();
        for (i, aac) in aac_frames.iter().enumerate() {
            let mut au = Vec::new();
            let hdr: &[u8] = if i % 2 == 0 {
                &[0x65, 0x88, 0x84]
            } else {
                &[0x41, 0x9A]
            };
            nal(&mut au, hdr, 400 + i * 30, i as u8);
            expected_v.push(au.clone());
            mdat_body.extend_from_slice(&au);
            mdat_body.extend_from_slice(aac);
        }
        let mut broken = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42");
        broken.extend_from_slice(&0u32.to_be_bytes());
        broken.extend_from_slice(b"mdat");
        broken.extend_from_slice(&mdat_body);

        let r = repair_mp4(&broken, Some(&ref_mp4)).unwrap();
        assert_eq!(r.codec, Some(VideoCodec::H264));
        assert_eq!(r.audio_codec, Some(AudioCodec::Aac));
        assert_eq!(r.audio_frames_recovered, aac_frames.len() as u64);
        assert!(r.actions.contains(&RepairAction::RebuiltAudioIndex {
            samples: aac_frames.len() as u64,
            codec: AudioCodec::Aac,
        }));

        let out = r.to_vec(&broken).unwrap();
        let moov = find_box(&out, &[b"moov"]);
        let movie = bmff::parse_movie(moov).unwrap();
        assert_eq!(movie.tracks.len(), 2);
        assert_eq!(movie.tracks[0].handler, *b"vide");
        assert_eq!(movie.tracks[1].handler, *b"soun");
        assert_eq!(movie.tracks[1].codec, *b"mp4a");
        assert_eq!(movie.tracks[1].timescale, 48_000);
        assert!(movie.media_end() <= out.len() as u64);

        let v_samples = movie.tracks[0].samples();
        assert_eq!(v_samples.len(), expected_v.len());
        for (i, &(off, sz)) in v_samples.iter().enumerate() {
            assert_eq!(
                &out[off as usize..(off + u64::from(sz)) as usize],
                &expected_v[i][..]
            );
        }

        let a_samples = movie.tracks[1].samples();
        assert_eq!(a_samples.len(), aac_frames.len());
        for (i, &(off, sz)) in a_samples.iter().enumerate() {
            assert_eq!(
                &out[off as usize..(off + u64::from(sz)) as usize],
                &aac_frames[i][..]
            );
        }
    }

    #[test]
    fn repair_mp4_preserves_lpcm_audio_with_hevc() {
        // Stereo 16-bit LE LPCM (`sowt`, 4 bytes per sample frame) interleaved with HEVC.
        let pcm_chunks: Vec<Vec<u8>> = (0..3)
            .map(|k| {
                // 256 stereo 16-bit PCM frames = 1024 bytes per chunk.
                (0..256i16)
                    .flat_map(|s| {
                        let sample = (s.wrapping_mul(97 + k as i16 * 13)).to_le_bytes();
                        [sample[0], sample[1], sample[0] ^ 0x11, sample[1]]
                    })
                    .collect()
            })
            .collect();
        let ref_mp4 = reference_with_audio(
            VideoCodec::Hevc,
            AudioReferenceConfig::default_lpcm(48_000, 2, 16),
            &pcm_chunks[..1],
        );

        let mut mdat_body = Vec::new();
        let mut expected_v: Vec<Vec<u8>> = Vec::new();
        for (i, pcm) in pcm_chunks.iter().enumerate() {
            let mut au = Vec::new();
            let hdr: &[u8] = if i == 0 {
                &[0x26, 0x01, 0xA0]
            } else {
                &[0x02, 0x01, 0xC0]
            };
            nal(&mut au, hdr, 500 + i * 40, i as u8 + 5);
            expected_v.push(au.clone());
            mdat_body.extend_from_slice(&au);
            mdat_body.extend_from_slice(pcm);
        }
        let mut broken = boxed(b"ftyp", b"qt  \x00\x00\x00\x00qt  ");
        broken.extend(boxed(b"mdat", &mdat_body));

        let r = repair_mp4(&broken, Some(&ref_mp4)).unwrap();
        assert_eq!(r.codec, Some(VideoCodec::Hevc));
        assert_eq!(r.audio_codec, Some(AudioCodec::Lpcm));
        assert_eq!(r.audio_frames_recovered, 3 * 256);

        let out = r.to_vec(&broken).unwrap();
        let moov = find_box(&out, &[b"moov"]);
        let movie = bmff::parse_movie(moov).unwrap();
        assert_eq!(movie.tracks.len(), 2);
        assert_eq!(movie.tracks[0].handler, *b"vide");
        assert_eq!(movie.tracks[1].handler, *b"soun");
        assert_eq!(movie.tracks[1].codec, *b"sowt");
        assert_eq!(movie.tracks[1].chunks.len(), pcm_chunks.len());
        for (i, c) in movie.tracks[1].chunks.iter().enumerate() {
            let len = movie.tracks[1].chunk_size(i) as usize;
            assert_eq!(len, pcm_chunks[i].len());
            assert_eq!(
                &out[c.offset as usize..c.offset as usize + len],
                &pcm_chunks[i][..]
            );
        }
    }

    #[test]
    fn repair_mp4_preserves_ac3_audio_with_h264() {
        // 48 kHz 192 kbps AC-3 frames (fscod=0, frmsizecod=20 -> 768 bytes exact).
        let ac3_frames: Vec<Vec<u8>> = (0..3).map(|k| make_ac3_frame(0, 20, k as u8 + 3)).collect();
        let ref_mp4 = reference_with_audio(
            VideoCodec::H264,
            AudioReferenceConfig::default_ac3(48_000, 2),
            &ac3_frames[..1],
        );

        let mut mdat_body = Vec::new();
        for (i, ac3) in ac3_frames.iter().enumerate() {
            let hdr: &[u8] = if i == 0 { &[0x65, 0x88] } else { &[0x41, 0x9A] };
            nal(&mut mdat_body, hdr, 350, i as u8 + 1);
            mdat_body.extend_from_slice(ac3);
        }
        let mut broken = boxed(b"ftyp", b"mp42\x00\x00\x00\x00isommp42");
        broken.extend(boxed(b"mdat", &mdat_body));

        let r = repair_mp4(&broken, Some(&ref_mp4)).unwrap();
        assert_eq!(r.audio_codec, Some(AudioCodec::Ac3));
        assert_eq!(r.audio_frames_recovered, 3);

        let out = r.to_vec(&broken).unwrap();
        let movie = bmff::parse_movie(find_box(&out, &[b"moov"])).unwrap();
        assert_eq!(movie.tracks.len(), 2);
        assert_eq!(movie.tracks[1].codec, *b"ac-3");
        let a_samples = movie.tracks[1].samples();
        assert_eq!(a_samples.len(), 3);
        for (i, &(off, sz)) in a_samples.iter().enumerate() {
            assert_eq!(sz as usize, 768);
            assert_eq!(&out[off as usize..off as usize + 768], &ac3_frames[i][..]);
        }
    }

    fn encode_test_jpeg(w: u32, h: u32, seed: u8) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([
                ((x * 7 + y * 3 + u32::from(seed)) % 256) as u8,
                ((x * 5 + y * 11 + u32::from(seed) * 3) % 256) as u8,
                ((x * 13 + y * 2 + 40) % 256) as u8,
            ])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut out, image::ImageFormat::Jpeg)
            .unwrap();
        out.into_inner()
    }

    #[test]
    fn repair_jpeg_with_reference_fixes_overwritten_header_and_missing_dht() {
        let reference = encode_test_jpeg(64, 48, 1);
        let target = encode_test_jpeg(64, 48, 77);
        let chain = parse_jpeg_header_chain(&target).unwrap();
        let scan_start = chain.scan_start.unwrap();

        // Case A: Entire JPEG header overwritten with zeros + trailing garbage after EOI.
        let mut overwritten = vec![0u8; scan_start];
        overwritten.extend_from_slice(&target[scan_start..]);
        overwritten.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00]);
        let mut repaired_a = Vec::new();
        let rep_a = repair_jpeg_with_reference(&overwritten, &reference, &mut repaired_a).unwrap();
        assert!(rep_a.header_transplanted);
        assert_eq!((rep_a.width, rep_a.height), (Some(64), Some(48)));
        assert!(repaired_a.ends_with(&[0xFF, 0xD9]));
        let decoded_a = image::load_from_memory_with_format(&repaired_a, image::ImageFormat::Jpeg)
            .expect("Case A repaired JPEG must decode cleanly");
        assert_eq!((decoded_a.width(), decoded_a.height()), (64, 48));

        // Case B: Partial header survives (SOI + APP + DQT + SOF + SOS), DHT stripped, tail truncated (no EOI).
        let mut no_dht = vec![0xFF, 0xD8];
        for &(m, seg) in &chain.pre_sos {
            if m != 0xC4 {
                no_dht.extend_from_slice(seg);
            }
        }
        no_dht.extend_from_slice(chain.sos.unwrap());
        let eoi_pos = target.len() - 2;
        no_dht.extend_from_slice(&target[scan_start..eoi_pos]);
        // Confirm broken JPEG fails to decode without DHT.
        assert!(image::load_from_memory_with_format(&no_dht, image::ImageFormat::Jpeg).is_err());

        let mut repaired_b = Vec::new();
        let rep_b = repair_jpeg_with_reference(&no_dht, &reference, &mut repaired_b).unwrap();
        assert!(!rep_b.header_transplanted);
        assert!(rep_b.tables_injected);
        assert!(rep_b.actions.contains(&RepairAction::InjectedJpegTables));
        assert!(rep_b.actions.contains(&RepairAction::AppendedJpegEoi));
        let decoded_b = image::load_from_memory_with_format(&repaired_b, image::ImageFormat::Jpeg)
            .expect("Case B repaired JPEG must decode cleanly");
        assert_eq!((decoded_b.width(), decoded_b.height()), (64, 48));
    }

    #[test]
    fn repair_heic_with_reference_rebuilds_meta_and_iloc() {
        // Construct a minimal valid reference HEIC (ftyp + meta + mdat).
        let ftyp = boxed(b"ftyp", b"heic\x00\x00\x00\x00mif1heic");
        let hdlr = full(b"hdlr", 0, &[&[0u8; 4][..], b"pict", &[0u8; 13]].concat());
        let pitm = full(b"pitm", 0, &1u16.to_be_bytes());
        let infe = full(
            b"infe",
            2 << 24,
            &[&1u16.to_be_bytes()[..], &0u16.to_be_bytes(), b"hvc1", b"\0"].concat(),
        );
        let iinf = full(b"iinf", 0, &[&1u16.to_be_bytes()[..], &infe].concat());
        let mut ispe_body = Vec::new();
        ispe_body.extend_from_slice(&4032u32.to_be_bytes());
        ispe_body.extend_from_slice(&3024u32.to_be_bytes());
        let ispe = full(b"ispe", 0, &ispe_body);
        let hvcc_box = boxed(b"hvcC", &hvcc(4));
        let ipco = boxed(b"ipco", &[ispe, hvcc_box].concat());
        let ipma = full(b"ipma", 0, &[0, 0, 0, 1, 0, 1, 2, 0x81, 0x82]);
        let iprp = boxed(b"iprp", &[ipco, ipma].concat());
        let old_iloc = build_heic_iloc(1, 9999, 123, false);
        let meta = full(b"meta", 0, &[hdlr, pitm, iinf, iprp, old_iloc].concat());
        let ref_heic = [ftyp, meta, boxed(b"mdat", &[0u8; 64])].concat();

        // Broken HEIC: missing `meta` box completely, only raw HEVC `mdat` payload!
        let mut hevc_payload = Vec::new();
        nal(&mut hevc_payload, &[0x40, 0x01], 16, 1); // VPS
        nal(&mut hevc_payload, &[0x42, 0x01], 24, 2); // SPS
        nal(&mut hevc_payload, &[0x44, 0x01], 8, 3); // PPS
        nal(&mut hevc_payload, &[0x26, 0x01, 0x80], 420, 4); // IDR_W_RADL
        let broken = boxed(b"mdat", &hevc_payload);

        let mut repaired = Vec::new();
        let rep = repair_heic_with_reference(&broken, &ref_heic, &mut repaired).unwrap();
        assert!(rep.header_transplanted);
        assert_eq!((rep.width, rep.height), (Some(4032), Some(3024)));
        assert_eq!(rep.bytes_written, repaired.len() as u64);

        let tops: Vec<_> = bmff::boxes(&repaired).map(|b| b.typ).collect();
        assert_eq!(tops, vec![*b"ftyp", *b"meta", *b"mdat"]);

        // Parse rewritten `iloc` inside `meta` and verify it points to the exact HEVC payload!
        let out_meta = bmff::child(&repaired, b"meta").unwrap();
        let iloc = bmff::child(&out_meta[4..], b"iloc").unwrap();
        // version=0, flags=0 (4 bytes), sizes=0x44, base=0x00, count=1 (2), item_id=1 (2),
        // dref=0 (2), extent_count=1 (2), offset (4), length (4).
        assert_eq!(iloc[4], 0x44);
        let ext_offset = be32_at(iloc, 14).unwrap() as usize;
        let ext_length = be32_at(iloc, 18).unwrap() as usize;
        assert_eq!(ext_length, hevc_payload.len());
        assert_eq!(
            &repaired[ext_offset..ext_offset + ext_length],
            &hevc_payload[..]
        );
    }

    #[test]
    fn repair_heic_with_tiled_grid_reference_synthesizes_single_hvc1_item() {
        // Construct a tiled `grid` reference HEIC (like standard iPhone/Android HEICs):
        // primary item 49 is type `grid`, tiles 1..=2 are `hvc1`, with `iref` dimg refs.
        let ftyp = boxed(b"ftyp", b"heic\x00\x00\x00\x00mif1heic");
        let hdlr = full(b"hdlr", 0, &[&[0u8; 4][..], b"pict", &[0u8; 13]].concat());
        let pitm = full(b"pitm", 0, &49u16.to_be_bytes());
        let infe_tile = full(
            b"infe",
            2 << 24,
            &[&1u16.to_be_bytes()[..], &0u16.to_be_bytes(), b"hvc1", b"\0"].concat(),
        );
        let infe_grid = full(
            b"infe",
            2 << 24,
            &[
                &49u16.to_be_bytes()[..],
                &0u16.to_be_bytes(),
                b"grid",
                b"\0",
            ]
            .concat(),
        );
        let iinf = full(
            b"iinf",
            0,
            &[&2u16.to_be_bytes()[..], &infe_tile, &infe_grid].concat(),
        );
        let mut ispe_body = Vec::new();
        ispe_body.extend_from_slice(&4032u32.to_be_bytes());
        ispe_body.extend_from_slice(&3024u32.to_be_bytes());
        let ispe = full(b"ispe", 0, &ispe_body);
        let hvcc_box = boxed(b"hvcC", &hvcc(4));
        let ipco = boxed(b"ipco", &[ispe, hvcc_box].concat());
        let ipma = full(
            b"ipma",
            0,
            &[0, 0, 0, 2, 0, 1, 2, 0x81, 0x82, 0, 49, 1, 0x01],
        );
        let iprp = boxed(b"iprp", &[ipco, ipma].concat());
        let iref = full(b"iref", 0, &boxed(b"dimg", &[0, 49, 0, 1, 0, 1]));
        let old_iloc = build_heic_iloc(49, 9999, 8, false);
        let meta = full(
            b"meta",
            0,
            &[hdlr, pitm, iinf, iprp, iref, old_iloc].concat(),
        );
        let ref_heic = [ftyp, meta, boxed(b"mdat", &[0u8; 64])].concat();

        let mut hevc_payload = Vec::new();
        nal(&mut hevc_payload, &[0x40, 0x01], 16, 1); // VPS
        nal(&mut hevc_payload, &[0x42, 0x01], 24, 2); // SPS
        nal(&mut hevc_payload, &[0x44, 0x01], 8, 3); // PPS
        nal(&mut hevc_payload, &[0x26, 0x01, 0x80], 300, 4); // IDR
        let broken = boxed(b"mdat", &hevc_payload);

        let mut repaired = Vec::new();
        let rep = repair_heic_with_reference(&broken, &ref_heic, &mut repaired).unwrap();
        assert_eq!((rep.width, rep.height), (Some(4032), Some(3024)));

        let out_meta = bmff::child(&repaired, b"meta").unwrap();
        let out_children = &out_meta[4..];
        // Primary item must now be item 1 of type `hvc1` (NOT `grid`!).
        let out_pitm = bmff::child(out_children, b"pitm").unwrap();
        assert_eq!(be16_at(out_pitm, 4), Some(1));
        assert_eq!(heic_item_type(out_children, 1), Some(*b"hvc1"));
        assert!(bmff::child(out_children, b"iref").is_none());

        // `iprp` must contain `ipco` with `hvcC` + `ispe` and `ipma` binding both to item 1.
        let out_ipco = bmff::path(out_children, &[b"iprp", b"ipco"]).unwrap();
        assert!(bmff::child(out_ipco, b"hvcC").is_some());
        assert!(bmff::child(out_ipco, b"ispe").is_some());
        let out_ipma = bmff::path(out_children, &[b"iprp", b"ipma"]).unwrap();
        assert_eq!(&out_ipma[4..], &[0, 0, 0, 1, 0, 1, 2, 0x81, 0x02]);

        // `iloc` must point item 1 directly to the exact HEVC NAL payload in `mdat`.
        let out_iloc = bmff::child(out_children, b"iloc").unwrap();
        assert_eq!(be16_at(out_iloc, 8), Some(1)); // item_ID = 1
        let ext_offset = be32_at(out_iloc, 14).unwrap() as usize;
        let ext_length = be32_at(out_iloc, 18).unwrap() as usize;
        assert_eq!(
            &repaired[ext_offset..ext_offset + ext_length],
            &hevc_payload[..]
        );
    }

    #[test]
    fn default_ac3_and_eac3_box_bitfields_are_spec_compliant() {
        // Stereo 48 kHz AC-3: fscod=0, bsid=8, bsmod=0, acmod=2, lfeon=0, bit_rate_code=10
        let ac3_stereo = AudioReferenceConfig::default_ac3(48_000, 2);
        assert_eq!(ac3_stereo.codec, AudioCodec::Ac3);
        assert_eq!(ac3_stereo.fourcc, *b"ac-3");
        let ac3_entry = bmff::child(&ac3_stereo.stsd[16..], b"ac-3").unwrap();
        let dac3 = bmff::child(&ac3_entry[28..], b"dac3").unwrap();
        assert_eq!(dac3, &[0x10, 0x11, 0x40]);

        // 5.1 44.1 kHz AC-3: fscod=1, bsid=8, bsmod=0, acmod=7, lfeon=1, bit_rate_code=10
        let ac3_51 = AudioReferenceConfig::default_ac3(44_100, 6);
        let ac3_51_entry = bmff::child(&ac3_51.stsd[16..], b"ac-3").unwrap();
        let dac3_51 = bmff::child(&ac3_51_entry[28..], b"dac3").unwrap();
        let bits =
            (u32::from(dac3_51[0]) << 16) | (u32::from(dac3_51[1]) << 8) | u32::from(dac3_51[2]);
        assert_eq!((bits >> 22) & 0x3, 1); // fscod=44.1kHz
        assert_eq!((bits >> 17) & 0x1f, 8); // bsid=8
        assert_eq!((bits >> 14) & 0x7, 0); // bsmod=0
        assert_eq!((bits >> 11) & 0x7, 7); // acmod=3/2
        assert_eq!((bits >> 10) & 0x1, 1); // lfeon=1
        assert_eq!((bits >> 5) & 0x1f, 10); // bit_rate_code=10

        // 5.1 48 kHz E-AC-3: ec-3 + dec3 with bsid=16, acmod=7, lfeon=1
        let eac3 = AudioReferenceConfig::default_eac3(48_000, 6);
        assert_eq!(eac3.codec, AudioCodec::Eac3);
        assert_eq!(eac3.fourcc, *b"ec-3");
        let ec3_entry = bmff::child(&eac3.stsd[16..], b"ec-3").unwrap();
        let dec3 = bmff::child(&ec3_entry[28..], b"dec3").unwrap();
        assert_eq!(dec3.len(), 5);
        let sub = (u32::from(dec3[2]) << 16) | (u32::from(dec3[3]) << 8) | u32::from(dec3[4]);
        assert_eq!((sub >> 22) & 0x3, 0); // fscod=48kHz
        assert_eq!((sub >> 17) & 0x1f, 16); // bsid=16 (E-AC-3)
        assert_eq!((sub >> 9) & 0x7, 7); // acmod=3/2
        assert_eq!((sub >> 8) & 0x1, 1); // lfeon=1
    }
}
