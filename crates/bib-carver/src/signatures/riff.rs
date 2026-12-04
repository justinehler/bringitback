//! RIFF containers: WebP, AVI (with OpenDML `AVIX` extensions) and WAV/RF64.
//!
//! The RIFF size field gives the exact length; a walk over the top-level
//! chunks confirms it and raises confidence.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct WebP;
pub(crate) struct Avi;
pub(crate) struct Wav;

const WEBP: Format = Format::new(FileCategory::Photo, "webp", "image/webp");
const AVI: Format = Format::new(FileCategory::Video, "avi", "video/x-msvideo");
const WAV: Format = Format::new(FileCategory::Audio, "wav", "audio/wav");

/// Walks chunks in `[pos, end)` and reports whether they tile it exactly
/// (tolerating one missing pad byte on the final chunk).
fn chunks_tile(src: &mut Src<'_>, mut pos: u64, end: u64) -> bool {
    let mut count = 0u32;
    while pos + 8 <= end {
        if src.cancelled() || count > 1_000_000 {
            return false;
        }
        let Some(h) = src.array::<8>(pos) else {
            return false;
        };
        if !h[..4].iter().all(|b| (0x20..=0x7E).contains(b)) {
            return false;
        }
        let size = u64::from(le32(&h[4..8]));
        pos += 8 + size + (size & 1);
        count += 1;
    }
    pos == end || pos == end + 1
}

fn finish(src: &mut Src<'_>, format: Format, total: u64) -> Option<Detection> {
    if total > src.limit() {
        return format.partial(src.limit());
    }
    let conf = if chunks_tile(src, 12, total) {
        Confidence::High
    } else {
        Confidence::Medium
    };
    format.validated(total, conf)
}

impl Detector for WebP {
    fn kind(&self) -> SignatureKind {
        SignatureKind::WebP
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"R")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 30 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 30 || &head[..4] != b"RIFF" || &head[8..12] != b"WEBP" {
            return None;
        }
        let riff = u64::from(le32(&head[4..8]));
        let chunk_size = u64::from(le32(&head[16..20]));
        if riff < 4 + 8 + chunk_size {
            return None;
        }
        let data = &head[20..];
        let ok = match &head[12..16] {
            b"VP8 " => data[0] & 1 == 0 && data[3..6] == [0x9D, 0x01, 0x2A],
            b"VP8L" => data[0] == 0x2F,
            b"VP8X" => chunk_size >= 10 && data[0] & 0xC1 == 0 && data[1..4] == [0, 0, 0],
            _ => false,
        };
        if !ok {
            return None;
        }
        finish(src, WEBP, riff + 8)
    }
}

impl Detector for Avi {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Avi
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"R")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Video]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 24
            && &head[..4] == b"RIFF"
            && &head[8..12] == b"AVI "
            && &head[12..16] == b"LIST"
            && &head[20..24] == b"hdrl"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 24
            || &head[..4] != b"RIFF"
            || &head[8..12] != b"AVI "
            || &head[12..16] != b"LIST"
            || &head[20..24] != b"hdrl"
        {
            return None;
        }
        let riff = u64::from(le32(&head[4..8]));
        if riff < 16 {
            return None;
        }
        let mut total = riff + 8 + (riff & 1);
        if total > src.limit() {
            return AVI.partial(src.limit());
        }
        let exact = chunks_tile(src, 12, riff + 8);
        // OpenDML files > 1 GiB continue in consecutive RIFF 'AVIX' chunks.
        let mut extensions = 0;
        while let Some(h) = src.array::<12>(total) {
            if &h[..4] != b"RIFF" || &h[8..12] != b"AVIX" || extensions > 4096 {
                break;
            }
            let size = u64::from(le32(&h[4..8]));
            total += 8 + size + (size & 1);
            extensions += 1;
            if total > src.limit() {
                return AVI.partial(src.limit());
            }
        }
        let conf = if exact {
            Confidence::High
        } else {
            Confidence::Medium
        };
        AVI.validated(total, conf)
    }
}

impl Detector for Wav {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Wav
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"R")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Audio]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 36
            && &head[8..12] == b"WAVE"
            && (&head[..4] == b"RIFF" || &head[..4] == b"RF64")
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 36 || &head[8..12] != b"WAVE" {
            return None;
        }
        let total = match &head[..4] {
            b"RIFF" => u64::from(le32(&head[4..8])) + 8,
            b"RF64" => {
                if le32(&head[4..8]) != u32::MAX || &head[12..16] != b"ds64" {
                    return None;
                }
                u64::from_le_bytes(head[20..28].try_into().ok()?).checked_add(8)?
            }
            _ => return None,
        };
        if total < 12 + 8 + 16 || !has_valid_fmt(src, total) {
            return None;
        }
        finish(src, WAV, total)
    }
}

/// Finds the `fmt ` chunk among the first chunks and sanity-checks it.
fn has_valid_fmt(src: &mut Src<'_>, end: u64) -> bool {
    let mut pos = 12;
    for _ in 0..16 {
        let Some(h) = src.array::<8>(pos) else {
            return false;
        };
        let size = u64::from(le32(&h[4..8]));
        if &h[..4] == b"fmt " {
            if size < 14 {
                return false;
            }
            let Some(f) = src.array::<16>(pos + 8) else {
                return false;
            };
            let tag = le16(&f[0..2]);
            let channels = le16(&f[2..4]);
            let rate = le32(&f[4..8]);
            let align = le16(&f[12..14]);
            return matches!(
                tag,
                0x0001
                    | 0x0002
                    | 0x0003
                    | 0x0006
                    | 0x0007
                    | 0x0011
                    | 0x0031
                    | 0x0050
                    | 0x0055
                    | 0x00FF
                    | 0x0161
                    | 0x1610
                    | 0xFFFE
            ) && (1..=64).contains(&channels)
                && (1..=1_536_000).contains(&rate)
                && align > 0;
        }
        if !h[..4].iter().all(|b| (0x20..=0x7E).contains(b)) {
            return false;
        }
        pos += 8 + size + (size & 1);
        if pos >= end {
            return false;
        }
    }
    false
}
