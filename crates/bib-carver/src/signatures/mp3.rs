//! MP3: ID3v2 tag followed by a run of consistent MPEG audio frames (and an
//! optional ID3v1 trailer), or a long run of frames with no tag. An ID3v2 tag
//! followed by `fLaC` is handed to the FLAC validator.

use super::{Detection, Detector, Format, Lead, flac};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Mp3;

const FORMAT: Format = Format::new(FileCategory::Audio, "mp3", "audio/mpeg");

/// Frames required to accept a stream that has no ID3v2 tag.
const UNTAGGED_MIN_FRAMES: u32 = 16;
/// Frames required after an ID3v2 tag.
const TAGGED_MIN_FRAMES: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
struct FrameKind {
    version: u8,
    layer: u8,
    rate_index: u8,
}

const BITRATES_V1: [[u16; 15]; 3] = [
    [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ],
    [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ],
    [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ],
];
const BITRATES_V2: [[u16; 15]; 2] = [
    [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ],
    [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
];
const SAMPLE_RATES: [[u32; 3]; 3] = [
    [11025, 12000, 8000],  // MPEG 2.5
    [22050, 24000, 16000], // MPEG 2
    [44100, 48000, 32000], // MPEG 1
];

/// Parses a 4-byte MPEG audio frame header. Returns its kind and length.
fn frame(h: &[u8; 4]) -> Option<(FrameKind, u64)> {
    if h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 3; // 0 = 2.5, 1 = reserved, 2 = 2, 3 = 1
    let layer = (h[1] >> 1) & 3; // 1 = III, 2 = II, 3 = I
    let bitrate_index = usize::from(h[2] >> 4);
    let rate_index = (h[2] >> 2) & 3;
    let padding = u64::from((h[2] >> 1) & 1);
    if version == 1 || layer == 0 || bitrate_index == 0 || bitrate_index == 15 || rate_index == 3 {
        return None;
    }
    if h[3] & 3 == 2 {
        return None; // reserved emphasis
    }
    let kbps = if version == 3 {
        BITRATES_V1[usize::from(3 - layer)][bitrate_index]
    } else {
        BITRATES_V2[usize::from(layer != 3)][bitrate_index]
    };
    let rate_row = if version == 0 {
        0
    } else {
        usize::from(version - 1)
    };
    let rate = u64::from(SAMPLE_RATES[rate_row][usize::from(rate_index)]);
    let bps = u64::from(kbps) * 1000;
    let len = match layer {
        3 => (12 * bps / rate + padding) * 4,
        2 => 144 * bps / rate + padding,
        _ if version == 3 => 144 * bps / rate + padding,
        _ => 72 * bps / rate + padding,
    };
    Some((
        FrameKind {
            version,
            layer,
            rate_index,
        },
        len,
    ))
}

impl Detector for Mp3 {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Mp3
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"I\xFF")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Audio]
    }

    fn probe(&self, head: &[u8]) -> bool {
        if head.len() < 10 {
            return false;
        }
        if &head[..3] == b"ID3" {
            let (major, minor, flags) = (head[3], head[4], head[5]);
            return (2..=4).contains(&major)
                && minor != 0xFF
                && flags & 0x0F == 0
                && head[6..10].iter().all(|&b| b & 0x80 == 0);
        }
        head[0] == 0xFF && frame(&[head[0], head[1], head[2], head[3]]).is_some()
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 10 {
            return None;
        }
        if &head[..3] == b"ID3" {
            let (major, minor, flags) = (head[3], head[4], head[5]);
            if !(2..=4).contains(&major) || minor == 0xFF || flags & 0x0F != 0 {
                return None;
            }
            if head[6..10].iter().any(|&b| b & 0x80 != 0) {
                return None;
            }
            let size = head[6..10]
                .iter()
                .fold(0u64, |acc, &b| (acc << 7) | u64::from(b));
            let mut start = 10 + size + if flags & 0x10 != 0 { 10 } else { 0 };
            // Tolerate padding written beyond the declared tag size.
            let mut skipped = 0;
            while src.u8(start) == Some(0) && skipped < 4096 {
                start += 1;
                skipped += 1;
            }
            if src.array::<4>(start) == Some(*b"fLaC") {
                return flac::detect_at(src, start).map(|d| Detection {
                    category: flac::FORMAT.category,
                    extension: flac::FORMAT.extension,
                    mime: flac::FORMAT.mime,
                    ..d
                });
            }
            return walk(src, start, TAGGED_MIN_FRAMES);
        }
        if head[0] == 0xFF {
            return walk(src, 0, UNTAGGED_MIN_FRAMES);
        }
        None
    }
}

fn walk(src: &mut Src<'_>, start: u64, min_frames: u32) -> Option<Detection> {
    let limit = src.limit();
    let mut pos = start;
    let mut kind = None;
    let mut frames = 0u32;
    let mut truncated = false;
    loop {
        if src.cancelled() {
            return None;
        }
        let Some(h) = src.array::<4>(pos) else {
            truncated = pos < limit;
            break;
        };
        let Some((k, len)) = frame(&h) else {
            break;
        };
        if *kind.get_or_insert(k) != k || len < 4 {
            break;
        }
        if pos + len > limit {
            truncated = true;
            break;
        }
        pos += len;
        frames += 1;
    }
    if frames < min_frames {
        return None;
    }
    if truncated {
        return FORMAT.partial(limit);
    }
    if src.array::<3>(pos) == Some(*b"TAG") && pos + 128 <= limit {
        pos += 128;
    }
    let conf = if min_frames == UNTAGGED_MIN_FRAMES {
        Confidence::Medium
    } else {
        Confidence::High
    };
    FORMAT.validated(pos, conf)
}
