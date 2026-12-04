//! FLAC: STREAMINFO validation, metadata block walk, then a frame walk.
//!
//! Frames are located by their sync code, sequence number and header CRC-8.
//! The last frame (by STREAMINFO total samples, or when no further frame
//! follows) is closed by the position where the running frame CRC-16 becomes
//! zero, which is exactly the end of the stream.

use super::{Detection, Detector, Format, Lead};
use crate::crc::{FlacCrc16, flac_crc8};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Flac;

pub(super) const FORMAT: Format = Format::new(FileCategory::Audio, "flac", "audio/flac");

struct StreamInfo {
    max_block: u64,
    min_frame: u64,
    max_frame: u64,
    channels: u64,
    bits: u64,
    total_samples: u64,
}

struct FrameHeader {
    len: u64,
    block_size: u64,
    number: u64,
    variable: bool,
}

impl Detector for Flac {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Flac
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"f")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Audio]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 42 && &head[..4] == b"fLaC"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 42 || &head[..4] != b"fLaC" {
            return None;
        }
        detect_at(src, 0)
    }
}

/// Validates a FLAC stream starting at `start` (used directly and after an
/// ID3v2 tag). The returned size counts from offset zero of `src`.
pub(super) fn detect_at(src: &mut Src<'_>, start: u64) -> Option<Detection> {
    if src.array::<4>(start)? != *b"fLaC" {
        return None;
    }
    let block = src.array::<4>(start + 4)?;
    if block[0] & 0x7F != 0 || block[1..4] != [0, 0, 34] {
        return None;
    }
    let info = parse_stream_info(&src.array::<34>(start + 8)?)?;

    // Walk metadata blocks.
    let mut pos = start + 4;
    let mut blocks = 0;
    loop {
        let h = src.array::<4>(pos)?;
        let typ = h[0] & 0x7F;
        if typ == 127 || (blocks > 0 && typ == 0) {
            return None;
        }
        let len = u64::from(u32::from_be_bytes([0, h[1], h[2], h[3]]));
        pos += 4 + len;
        blocks += 1;
        if h[0] & 0x80 != 0 {
            break;
        }
        if blocks > 1024 || pos > src.limit() {
            return FORMAT.partial(src.limit());
        }
    }
    let audio_start = pos;
    if audio_start >= src.limit() {
        return FORMAT.partial(src.limit());
    }
    walk_frames(src, &info, audio_start)
}

fn parse_stream_info(s: &[u8; 34]) -> Option<StreamInfo> {
    let min_block = u64::from(u16::from_be_bytes([s[0], s[1]]));
    let max_block = u64::from(u16::from_be_bytes([s[2], s[3]]));
    let min_frame = u64::from(u32::from_be_bytes([0, s[4], s[5], s[6]]));
    let max_frame = u64::from(u32::from_be_bytes([0, s[7], s[8], s[9]]));
    let packed = u64::from_be_bytes(s[10..18].try_into().ok()?);
    let rate = packed >> 44;
    let channels = ((packed >> 41) & 7) + 1;
    let bits = ((packed >> 36) & 31) + 1;
    let total_samples = packed & ((1 << 36) - 1);
    if min_block < 16
        || max_block < min_block
        || rate == 0
        || rate > 655_350
        || bits < 4
        || (max_frame != 0 && max_frame < min_frame)
    {
        return None;
    }
    Some(StreamInfo {
        max_block,
        min_frame,
        max_frame,
        channels,
        bits,
        total_samples,
    })
}

/// Decodes the UTF-8-style coded frame/sample number.
fn coded_number(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    if first < 0x80 {
        return Some((u64::from(first), 1));
    }
    let n = first.leading_ones() as usize;
    if !(2..=7).contains(&n) {
        return None;
    }
    let mut v = u64::from(first & (0x7F >> n));
    for i in 1..n {
        let c = *b.get(i)?;
        if c & 0xC0 != 0x80 {
            return None;
        }
        v = (v << 6) | u64::from(c & 0x3F);
    }
    Some((v, n))
}

fn parse_frame_header(src: &mut Src<'_>, pos: u64, info: &StreamInfo) -> Option<FrameHeader> {
    let mut h = [0u8; 16];
    let n = src.read(pos, &mut h);
    if n < 6 || h[0] != 0xFF || h[1] & 0xFE != 0xF8 {
        return None;
    }
    let variable = h[1] & 1 == 1;
    let bs_code = h[2] >> 4;
    let sr_code = h[2] & 0x0F;
    let channel_code = h[3] >> 4;
    let size_code = (h[3] >> 1) & 7;
    if bs_code == 0 || sr_code == 15 || channel_code > 10 || size_code == 3 || h[3] & 1 != 0 {
        return None;
    }
    let (number, nlen) = coded_number(&h[4..n])?;
    if !variable && nlen > 6 {
        return None;
    }
    let mut idx = 4 + nlen;
    let block_size = match bs_code {
        1 => 192,
        2..=5 => 576u64 << (bs_code - 2),
        6 => {
            idx += 1;
            u64::from(*h.get(idx - 1)?) + 1
        }
        7 => {
            idx += 2;
            u64::from(u16::from_be_bytes([*h.get(idx - 2)?, *h.get(idx - 1)?])) + 1
        }
        _ => 256u64 << (bs_code - 8),
    };
    match sr_code {
        12 => idx += 1,
        13 | 14 => idx += 2,
        _ => {}
    }
    if idx >= n || flac_crc8(&h[..idx]) != h[idx] {
        return None;
    }
    if block_size > info.max_block.max(16) {
        return None;
    }
    Some(FrameHeader {
        len: idx as u64 + 1,
        block_size,
        number,
        variable,
    })
}

fn walk_frames(src: &mut Src<'_>, info: &StreamInfo, audio_start: u64) -> Option<Detection> {
    let Some(mut cur) = parse_frame_header(src, audio_start, info).filter(|h| h.number == 0) else {
        return FORMAT.partial(audio_start);
    };
    let max_frame = if info.max_frame > 0 {
        info.max_frame + 64
    } else {
        info.max_block * info.channels * info.bits.div_ceil(8) + 1024
    }
    .min(16 << 20);
    let min_frame = info.min_frame.max(cur.len + 2);
    let mut cur_pos = audio_start;
    let mut samples = 0u64;
    loop {
        if src.cancelled() {
            return None;
        }
        let after = samples + cur.block_size;
        let is_last = info.total_samples > 0 && after >= info.total_samples;
        if !is_last {
            let expected = if cur.variable { after } else { cur.number + 1 };
            let from = cur_pos + cur.len + 2;
            match find_next_frame(src, from, cur_pos + max_frame, expected, info) {
                Some((p, h)) => {
                    samples = after;
                    cur_pos = p;
                    cur = h;
                    continue;
                }
                None if src.cancelled() => return None,
                None if info.total_samples > 0 => return FORMAT.partial(cur_pos),
                None => {}
            }
        }
        let bound = (cur_pos + max_frame).min(src.limit());
        return match crc_end(src, cur_pos, bound, min_frame) {
            Some(end) => FORMAT.validated(end, Confidence::High),
            None if src.cancelled() => None,
            None => FORMAT.partial(cur_pos),
        };
    }
}

fn find_next_frame(
    src: &mut Src<'_>,
    mut from: u64,
    to: u64,
    expected: u64,
    info: &StreamInfo,
) -> Option<(u64, FrameHeader)> {
    loop {
        let p = src.find_byte(from, to, 0xFF)?;
        if let Some(h) = parse_frame_header(src, p, info)
            && h.number == expected
        {
            return Some((p, h));
        }
        from = p + 1;
    }
}

/// First position `end` in `(start + min_len, bound]` where the CRC-16 of
/// `[start, end)` is zero.
fn crc_end(src: &mut Src<'_>, start: u64, bound: u64, min_len: u64) -> Option<u64> {
    let mut crc = FlacCrc16::default();
    let mut pos = start;
    while pos < bound {
        if src.cancelled() {
            return None;
        }
        let want = (bound - pos).min(WINDOW_SIZE as u64) as usize;
        let v = src.view(pos, want);
        if v.is_empty() {
            return None;
        }
        for (i, &b) in v.iter().enumerate() {
            crc.update_byte(b);
            let consumed = pos + i as u64 + 1;
            if crc.value() == 0 && consumed - start >= min_len {
                return Some(consumed);
            }
        }
        pos += v.len() as u64;
    }
    None
}
