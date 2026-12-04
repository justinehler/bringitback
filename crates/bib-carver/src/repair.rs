//! Best-effort repair of damaged photos and videos on export.
//!
//! Carved and recovered media is often *almost* intact: a JPEG whose last
//! sectors were overwritten, or a camera video whose recording was cut off
//! before the `moov` index was written. Standard viewers reject both. The
//! functions here make them playable again without touching the source:
//!
//! * [`repair_jpeg`] cuts a truncated or partially overwritten JPEG at the
//!   last intact point of its entropy-coded scan, drops trailing padding and
//!   incomplete escape sequences, and appends a clean `FF D9` end-of-image
//!   marker, so viewers show the intact top part of the photo.
//! * [`repair_mp4`] patches the size of a truncated or open-ended `mdat` box
//!   when the index survived, and otherwise rebuilds a complete `moov` box:
//!   the codec configuration (`stsd` with `avcC`/`hvcC`), timescale and frame
//!   duration are transplanted from a healthy reference video recorded by the
//!   same camera, and a fresh sample table (`stts`, `stss`, `stsc`, `stsz`,
//!   `stco`/`co64`) is built by walking the H.264 / HEVC NAL units in `mdat`
//!   (length-prefixed or Annex-B start codes). Interleaved non-video data
//!   such as audio chunks is skipped by resynchronising on the NAL chain.
//!
//! Video repairs are described as a list of [`Piece`]s (new bytes and byte
//! ranges of the damaged source), so multi-gigabyte files are never loaded
//! into memory; [`RepairedMedia::write_to`] streams the result.

use std::fmt;
use std::io::{self, Write};

use memchr::memmem;

use crate::bmff;
use crate::reader::{ReadAt, read_best_effort};
use crate::util::{be16_at, be32_at, read_exact_vec};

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
            RepairAction::PatchedMdatSize { old, new } => {
                write!(f, "patched mdat size from {old} to {new} bytes")
            }
            RepairAction::RebuiltIndex { samples, keyframes } => write!(
                f,
                "rebuilt video index with {samples} frames ({keyframes} key frames)"
            ),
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
///   video from the same camera and settings) is required: its video codec
///   configuration and timing are combined with a sample table rebuilt from
///   the H.264 / HEVC NAL units in the damaged `mdat`. The result holds the
///   video track only.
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
    })
}

/// What is taken from the reference video.
#[derive(Debug, Clone)]
struct ReferenceConfig {
    ftyp: Vec<u8>,
    /// The complete `stsd` box.
    stsd: Vec<u8>,
    codec: VideoCodec,
    nal_len: u8,
    /// Picture parameter set ids declared in `avcC` / `hvcC`.
    pps_ids: Vec<u32>,
    /// Parameter set NAL units (VPS/SPS/PPS) from `avcC` / `hvcC`.
    param_sets: Vec<Vec<u8>>,
    timescale: u32,
    delta: u32,
    width: u32,
    height: u32,
}

/// Payload of the full box `typ` inside `data` and its children.
fn path<'a>(data: &'a [u8], typs: &[&[u8; 4]]) -> Option<&'a [u8]> {
    let mut cur = data;
    for t in typs {
        cur = bmff::child(cur, t)?;
    }
    Some(cur)
}

fn boxed(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 8);
    v.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

fn full(typ: &[u8; 4], version_flags: u32, body: &[u8]) -> Vec<u8> {
    let mut p = version_flags.to_be_bytes().to_vec();
    p.extend_from_slice(body);
    boxed(typ, &p)
}

impl ReferenceConfig {
    fn parse(r: &dyn ReadAt) -> Result<Self, RepairError> {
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
        for trak in bmff::boxes(&moov).filter(|b| &b.typ == b"trak") {
            let Some(mdia) = bmff::child(trak.payload, b"mdia") else {
                continue;
            };
            let Some(hdlr) = bmff::child(mdia, b"hdlr") else {
                continue;
            };
            if hdlr.get(8..12) != Some(b"vide") {
                continue;
            }
            let Some(stbl) = path(mdia, &[b"minf", b"stbl"]) else {
                continue;
            };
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
            return Ok(ReferenceConfig {
                ftyp,
                stsd: full(b"stsd", 0, stsd.get(4..).unwrap_or_default()),
                codec,
                nal_len,
                pps_ids,
                param_sets,
                timescale,
                delta: delta.max(1),
                width,
                height,
            });
        }
        Err(RepairError::BadReference(
            "no H.264 or HEVC video track with avcC/hvcC",
        ))
    }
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
fn unescape(nal: &[u8], max: usize) -> Vec<u8> {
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
struct Bits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits { data, bit: 0 }
    }

    fn u1(&mut self) -> Option<u32> {
        let b = self.data.get(self.bit / 8)?;
        let v = (b >> (7 - self.bit % 8)) & 1;
        self.bit += 1;
        Some(u32::from(v))
    }

    fn u(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n.min(32) {
            v = (v << 1) | self.u1()?;
        }
        Some(v)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.bit += n;
        (self.bit <= self.data.len() * 8).then_some(())
    }

    fn se(&mut self) -> Option<i64> {
        let k = i64::from(self.ue()?);
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }

    fn ue(&mut self) -> Option<u32> {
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
struct NalInfo {
    vcl: bool,
    /// Starts a new access unit when one with VCL data is open.
    prefix: bool,
    /// First slice of a picture.
    first_slice: bool,
    key: bool,
}

/// Classifies the NAL unit whose header starts `h`, or `None` if the header
/// is invalid.
fn classify_nal(codec: VideoCodec, h: &[u8]) -> Option<NalInfo> {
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
                        scan.skipped += q - p;
                        p = q;
                    }
                    None => {
                        scan.dropped += end - p;
                        p = end;
                    }
                }
            }
        }
    }
    if p < end {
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

/// Fields of an H.264 SPS needed to read a slice's picture order count.
#[derive(Debug, Clone, Copy)]
struct AvcSps {
    log2_max_frame_num: u32,
    poc_type: u32,
    log2_max_poc_lsb: u32,
    frame_mbs_only: bool,
    separate_colour_plane: bool,
}

/// Fields of an HEVC SPS / PPS needed to read a slice's picture order count.
#[derive(Debug, Clone, Copy)]
struct HevcSps {
    log2_max_poc_lsb: u32,
    separate_colour_plane: bool,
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

fn parse_avc_sps(rbsp: &[u8]) -> Option<(u32, AvcSps)> {
    let mut b = Bits::new(rbsp);
    let profile = b.u(8)?;
    b.skip(16)?;
    let id = b.ue()?;
    let mut separate = false;
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        let chroma = b.ue()?;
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
    b.ue()?;
    b.ue()?;
    let frame_mbs_only = b.u1()? == 1;
    (log2_max_frame_num <= 16 && log2_max_poc_lsb <= 16).then_some((
        id,
        AvcSps {
            log2_max_frame_num,
            poc_type,
            log2_max_poc_lsb,
            frame_mbs_only,
            separate_colour_plane: separate,
        },
    ))
}

fn parse_hevc_sps(rbsp: &[u8]) -> Option<(u32, HevcSps)> {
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
    b.ue()?;
    b.ue()?;
    if b.u1()? == 1 {
        for _ in 0..4 {
            b.ue()?;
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

fn rebuild(
    broken: &dyn ReadAt,
    mdat: TopBox,
    cfg: &ReferenceConfig,
    ftyp: Vec<u8>,
) -> Result<RepairedMedia, RepairError> {
    let start = mdat.start + mdat.header;
    let end = mdat.end;
    let mut cur = Cursor::new(broken);
    let head = cur.get(start, 4).to_vec();
    let annex_b = head.starts_with(&[0, 0, 1]) || head.starts_with(&[0, 0, 0, 1]);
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

    // Media data pieces, merging contiguous source ranges.
    let mut media: Vec<Piece> = Vec::new();
    for s in &samples {
        for n in &scan.nals[s.first..s.first + s.count] {
            if scan.annex_b {
                media.push(Piece::Nal {
                    offset: n.offset,
                    len: n.len,
                    prefix: cfg.nal_len,
                });
                continue;
            }
            let (off, len) = (n.prefix_at, n.offset - n.prefix_at + n.len);
            match media.last_mut() {
                Some(Piece::Source { offset, len: l }) if *offset + *l == off => *l += len,
                _ => media.push(Piece::Source { offset: off, len }),
            }
        }
    }
    let payload: u64 = samples.iter().map(|s| s.size).sum();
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

    // Build the index; switch to 64-bit chunk offsets if needed.
    let ctts = timing.as_ref().map(|(o, s)| (o.as_slice(), *s));
    let mut moov = build_moov(cfg, &samples, ctts, 0, false);
    let base = (ftyp.len() + moov.len() + mdat_hdr.len()) as u64;
    let wide = base + payload > u64::from(u32::MAX);
    let first = |moov: &Vec<u8>| (ftyp.len() + moov.len() + mdat_hdr.len()) as u64;
    moov = build_moov(cfg, &samples, ctts, first(&moov), wide);
    if wide {
        // co64 changes the moov size: rebuild with the final base.
        let b = first(&moov);
        moov = build_moov(cfg, &samples, ctts, b, true);
    }

    let keyframes = samples.iter().filter(|s| s.key).count() as u64;
    let mut actions = vec![
        RepairAction::TransplantedCodecConfig { codec: cfg.codec },
        RepairAction::RebuiltIndex {
            samples: samples.len() as u64,
            keyframes,
        },
    ];
    if scan.annex_b {
        actions.push(RepairAction::ConvertedAnnexB {
            nal_units: samples.iter().map(|s| s.count as u64).sum(),
        });
    }
    if scan.skipped > 0 {
        actions.push(RepairAction::SkippedNonVideoData {
            bytes: scan.skipped,
        });
    }
    if scan.dropped > 0 {
        actions.push(RepairAction::DroppedIncompleteTail {
            bytes: scan.dropped,
        });
    }
    let mut pieces = vec![
        Piece::Bytes(ftyp),
        Piece::Bytes(moov),
        Piece::Bytes(mdat_hdr),
    ];
    pieces.extend(media);
    Ok(RepairedMedia {
        pieces,
        actions,
        codec: Some(cfg.codec),
    })
}

const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

fn build_moov(
    cfg: &ReferenceConfig,
    samples: &[Sample],
    ctts: Option<(&[u32], u32)>,
    data_start: u64,
    wide: bool,
) -> Vec<u8> {
    let n = samples.len() as u64;
    let media_duration = n * u64::from(cfg.delta);
    let movie_ts = 1000u32;
    let movie_duration = media_duration * u64::from(movie_ts) / u64::from(cfg.timescale);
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
    mvhd.extend_from_slice(&2u32.to_be_bytes());

    let mut tkhd = Vec::new();
    tkhd.extend_from_slice(&[0; 8]);
    tkhd.extend_from_slice(&1u32.to_be_bytes());
    tkhd.extend_from_slice(&[0; 4]);
    tkhd.extend_from_slice(&dur32(movie_duration).to_be_bytes());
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
    let mut at = data_start;
    for s in samples {
        if wide {
            offs.extend_from_slice(&at.to_be_bytes());
        } else {
            offs.extend_from_slice(&(at as u32).to_be_bytes());
        }
        at += s.size;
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
        elst.extend_from_slice(&dur32(movie_duration).to_be_bytes());
        elst.extend_from_slice(&shift.to_be_bytes());
        elst.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        trak.extend(boxed(b"edts", &full(b"elst", 0, &elst)));
    }
    trak.extend(boxed(b"mdia", &mdia));

    let mut moov = full(b"mvhd", 0, &mvhd);
    moov.extend(boxed(b"trak", &trak));
    boxed(b"moov", &moov)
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
        };
        let samples = vec![Sample {
            first: 0,
            count: 1,
            size: 16,
            key: true,
        }];
        let moov = build_moov(&cfg, &samples, None, 0, false);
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
}
