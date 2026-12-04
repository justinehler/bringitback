//! Matroska / WebM: EBML header with DocType, then the Segment size. Segments
//! of unknown size (live recordings) are measured by walking level-1 elements
//! and unknown-size clusters.

use super::{Detection, Detector, Format, Lead};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Matroska;

const MKV: Format = Format::new(FileCategory::Video, "mkv", "video/x-matroska");
const WEBM: Format = Format::new(FileCategory::Video, "webm", "video/webm");

const EBML: u32 = 0x1A45_DFA3;
const DOC_TYPE: u32 = 0x4282;
const SEGMENT: u32 = 0x1853_8067;
const CLUSTER: u32 = 0x1F43_B675;
const LEVEL1: &[u32] = &[
    0x114D_9B74, // SeekHead
    0x1549_A966, // Info
    0x1654_AE6B, // Tracks
    CLUSTER,
    0x1C53_BB6B, // Cues
    0x1043_A770, // Chapters
    0x1941_A469, // Attachments
    0x1254_C367, // Tags
    0xEC,        // Void
    0xBF,        // CRC-32
];
const CLUSTER_CHILDREN: &[u32] = &[0xE7, 0xA7, 0xAB, 0xA3, 0xA0, 0xAF, 0x5854, 0xEC, 0xBF];

/// Reads an element ID (1-4 bytes, marker bits kept). Returns `(id, len)`.
fn read_id(src: &mut Src<'_>, pos: u64) -> Option<(u32, u64)> {
    let b = src.u8(pos)?;
    let len = b.leading_zeros() + 1;
    if len > 4 {
        return None;
    }
    let mut id = u32::from(b);
    for i in 1..u64::from(len) {
        id = (id << 8) | u32::from(src.u8(pos + i)?);
    }
    Some((id, u64::from(len)))
}

/// Reads a size vint. Returns `(value, len, unknown)`.
fn read_size(src: &mut Src<'_>, pos: u64) -> Option<(u64, u64, bool)> {
    let b = src.u8(pos)?;
    if b == 0 {
        return None;
    }
    let bits = b.leading_zeros() + 1;
    let len = u64::from(bits);
    let mut value = u64::from(b & 0xFFu8.checked_shr(bits).unwrap_or(0));
    for i in 1..len {
        value = (value << 8) | u64::from(src.u8(pos + i)?);
    }
    let unknown = value == (1u64 << (7 * len)) - 1;
    Some((value, len, unknown))
}

impl Detector for Matroska {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Matroska
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x1A])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Video]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 8 && head[..4] == EBML.to_be_bytes()
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 8 || head[..4] != EBML.to_be_bytes() {
            return None;
        }
        let (hsize, hlen, unknown) = read_size(src, 4)?;
        if unknown || !(4..=4096).contains(&hsize) {
            return None;
        }
        let hdr_start = 4 + hlen;
        let hdr_end = hdr_start + hsize;
        let mut doc_type = None;
        let mut pos = hdr_start;
        while pos < hdr_end {
            let (id, il) = read_id(src, pos)?;
            let (size, sl, unknown) = read_size(src, pos + il)?;
            if unknown {
                return None;
            }
            let data = pos + il + sl;
            if id == DOC_TYPE && size <= 32 {
                doc_type = Some(src.bytes(data, size as usize)?);
            }
            pos = data.checked_add(size)?;
        }
        if pos != hdr_end {
            return None;
        }
        let doc_type = doc_type?;
        let format = match doc_type.split(|&b| b == 0).next()? {
            b"matroska" => MKV,
            b"webm" => WEBM,
            _ => return None,
        };

        let (seg_id, seg_il) = read_id(src, hdr_end)?;
        if seg_id != SEGMENT {
            return None;
        }
        let (seg_size, seg_sl, seg_unknown) = read_size(src, hdr_end + seg_il)?;
        let data = hdr_end + seg_il + seg_sl;
        let (first, _) = read_id(src, data)?;
        if !LEVEL1.contains(&first) {
            return None;
        }
        let limit = src.limit();
        if !seg_unknown {
            let end = data.checked_add(seg_size)?;
            return if end > limit {
                format.partial(limit)
            } else {
                format.validated(end, Confidence::High)
            };
        }
        let end = walk_level1(src, data)?;
        if end >= limit {
            return format.partial(limit);
        }
        format.validated(end, Confidence::Medium)
    }
}

fn walk_level1(src: &mut Src<'_>, mut pos: u64) -> Option<u64> {
    let limit = src.limit();
    while pos < limit {
        if src.cancelled() {
            return None;
        }
        let Some((id, il)) = read_id(src, pos).filter(|(id, _)| LEVEL1.contains(id)) else {
            break;
        };
        let Some((size, sl, unknown)) = read_size(src, pos + il) else {
            break;
        };
        let data = pos + il + sl;
        if unknown {
            if id != CLUSTER {
                break;
            }
            pos = walk_cluster(src, data)?;
            continue;
        }
        pos = data.saturating_add(size).min(limit);
    }
    Some(pos.min(limit))
}

fn walk_cluster(src: &mut Src<'_>, mut pos: u64) -> Option<u64> {
    let limit = src.limit();
    while pos < limit {
        if src.cancelled() {
            return None;
        }
        let Some((_, il)) = read_id(src, pos).filter(|(id, _)| CLUSTER_CHILDREN.contains(id))
        else {
            break;
        };
        let Some((size, sl, unknown)) = read_size(src, pos + il) else {
            break;
        };
        if unknown {
            break;
        }
        pos = (pos + il + sl).saturating_add(size).min(limit);
    }
    Some(pos)
}
