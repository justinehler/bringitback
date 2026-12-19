//! Adobe Photoshop PSD (version 1) and large-document PSB (version 2).
//!
//! The file is a fixed 26-byte header followed by four length-prefixed
//! sections (color mode data, image resources, layer and mask information)
//! and the merged image data. The image resources are walked block by block
//! (`8BIM` signatures) to confirm the structure; the merged image size comes
//! from the dimensions (raw) or the per-row byte-count table (PackBits RLE).

use super::{Detection, Detector, Format, Lead, be16, be32};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Psd;

const PSD: Format = Format::new(FileCategory::Photo, "psd", "image/vnd.adobe.photoshop");
const PSB: Format = Format::new(FileCategory::Photo, "psb", "image/vnd.adobe.photoshop");

/// Maximum number of image resource blocks walked.
const MAX_RESOURCES: usize = 8192;

/// Validated header fields of a PSD/PSB file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PsdHeader {
    pub large: bool,
    pub channels: u16,
    pub height: u32,
    pub width: u32,
    pub depth: u16,
    pub mode: u16,
}

/// Parses and validates the 26-byte header.
pub(crate) fn parse_header(h: &[u8]) -> Option<PsdHeader> {
    if h.len() < 26 || &h[..4] != b"8BPS" {
        return None;
    }
    let large = match be16(&h[4..6]) {
        1 => false,
        2 => true,
        _ => return None,
    };
    if h[6..12].iter().any(|&b| b != 0) {
        return None;
    }
    let channels = be16(&h[12..14]);
    let height = be32(&h[14..18]);
    let width = be32(&h[18..22]);
    let depth = be16(&h[22..24]);
    let mode = be16(&h[24..26]);
    let max_dim = if large { 300_000 } else { 30_000 };
    if !(1..=56).contains(&channels)
        || !(1..=max_dim).contains(&height)
        || !(1..=max_dim).contains(&width)
        || !matches!(depth, 1 | 8 | 16 | 32)
        || !matches!(mode, 0 | 1 | 2 | 3 | 4 | 7 | 8 | 9)
        || (depth == 1 && mode != 0)
    {
        return None;
    }
    Some(PsdHeader {
        large,
        channels,
        height,
        width,
        depth,
        mode,
    })
}

impl PsdHeader {
    /// Bytes per row of one channel of uncompressed image data.
    pub(crate) fn row_bytes(&self) -> u64 {
        if self.depth == 1 {
            u64::from(self.width).div_ceil(8)
        } else {
            u64::from(self.width) * u64::from(self.depth / 8)
        }
    }
}

impl Detector for Psd {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Psd
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"8")
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(b"8BPS")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        let hdr = parse_header(head)?;
        let format = if hdr.large { PSB } else { PSD };
        let limit = src.limit();
        let mut pos = 26u64;

        // Color mode data: exactly a 768-byte palette for indexed images.
        let cm_len = u64::from(src.be32(pos)?);
        if (hdr.mode == 2 && cm_len != 768) || (!matches!(hdr.mode, 2 | 8) && cm_len != 0) {
            return None;
        }
        pos = pos.checked_add(4)?.checked_add(cm_len)?;

        // Image resources: a sequence of `8BIM` blocks that must fill the
        // section exactly.
        let ir_len = u64::from(src.be32(pos)?);
        let ir_start = pos.checked_add(4)?;
        let ir_end = ir_start.checked_add(ir_len)?;
        if ir_end > limit {
            return format.partial(limit);
        }
        walk_resources(src, ir_start, ir_end)?;
        pos = ir_end;

        // Layer and mask information.
        let lm_len = if hdr.large {
            let v = src.be64(pos)?;
            pos = pos.checked_add(8)?;
            v
        } else {
            let v = u64::from(src.be32(pos)?);
            pos = pos.checked_add(4)?;
            v
        };
        pos = pos.checked_add(lm_len)?;
        if pos.checked_add(2)? > limit {
            return format.partial(limit);
        }

        // Merged image data.
        let compression = src.be16(pos)?;
        pos = pos.checked_add(2)?;
        let rows = u64::from(hdr.height).checked_mul(u64::from(hdr.channels))?;
        match compression {
            0 => pos = pos.checked_add(rows.checked_mul(hdr.row_bytes())?)?,
            1 => {
                let entry = if hdr.large { 4u64 } else { 2 };
                let table = rows.checked_mul(entry)?;
                if pos.checked_add(table)? > limit {
                    return format.partial(limit);
                }
                let max_row = hdr.row_bytes() + hdr.row_bytes().div_ceil(128) + 1;
                let data = sum_counts(src, pos, rows, entry, max_row)?;
                pos = pos.checked_add(table)?.checked_add(data)?;
            }
            // ZIP-compressed merged data has no length: it runs to the end.
            2 | 3 => return format.partial(limit),
            _ => return None,
        }
        if pos > limit {
            return format.partial(limit);
        }
        format.validated(pos, Confidence::High)
    }
}

/// Walks image resource blocks in `[start, end)`; they must fill it exactly.
fn walk_resources(src: &mut Src<'_>, start: u64, end: u64) -> Option<()> {
    let mut pos = start;
    let mut n = 0;
    while pos < end {
        if n >= MAX_RESOURCES || src.cancelled() {
            return None;
        }
        let sig = src.array::<4>(pos)?;
        if !matches!(&sig, b"8BIM" | b"MeSa" | b"PHUT" | b"AgHg" | b"DCSR") {
            return None;
        }
        // Pascal name, padded so length byte + name is even.
        let name_len = u64::from(src.u8(pos + 6)?);
        let name_total = (name_len + 1).next_multiple_of(2);
        let size_at = pos + 6 + name_total;
        let size = u64::from(src.be32(size_at)?);
        pos = (size_at + 4).checked_add(size.next_multiple_of(2))?;
        n += 1;
    }
    (pos == end).then_some(())
}

/// Sums a big-endian table of `count` byte counts of `entry` bytes each,
/// rejecting rows longer than `max_row`.
fn sum_counts(src: &mut Src<'_>, at: u64, count: u64, entry: u64, max_row: u64) -> Option<u64> {
    let mut total = 0u64;
    let mut done = 0u64;
    while done < count {
        if src.cancelled() {
            return None;
        }
        let want = ((count - done) * entry).min(WINDOW_SIZE as u64) as usize;
        let want = want - want % entry as usize;
        let v = src.view(at + done * entry, want);
        let usable = v.len() - v.len() % entry as usize;
        if usable == 0 {
            return None;
        }
        for c in v[..usable].chunks_exact(entry as usize) {
            let n = if entry == 2 {
                u64::from(be16(c))
            } else {
                u64::from(be32(c))
            };
            if n > max_row {
                return None;
            }
            total = total.checked_add(n)?;
        }
        done += (usable / entry as usize) as u64;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    fn crafted_psb(lm_len: u64) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(b"8BPS");
        d.extend_from_slice(&2u16.to_be_bytes()); // PSB (large)
        d.extend_from_slice(&[0u8; 6]); // reserved
        d.extend_from_slice(&3u16.to_be_bytes()); // channels
        d.extend_from_slice(&10u32.to_be_bytes()); // height
        d.extend_from_slice(&10u32.to_be_bytes()); // width
        d.extend_from_slice(&8u16.to_be_bytes()); // depth
        d.extend_from_slice(&3u16.to_be_bytes()); // RGB mode
        d.extend_from_slice(&0u32.to_be_bytes()); // color mode data len
        d.extend_from_slice(&0u32.to_be_bytes()); // image resources len
        d.extend_from_slice(&lm_len.to_be_bytes()); // layer/mask len (u64 for PSB)
        d.extend_from_slice(&[0u8; 32]);
        d
    }

    #[test]
    fn psb_overflowing_layer_mask_len_does_not_panic() {
        for lm_len in [u64::MAX - 30, u64::MAX - 42, u64::MAX - 43, u64::MAX] {
            let d = crafted_psb(lm_len);
            let head = d[..64].to_vec();
            let hit = with_src(&d, 0, u64::MAX, 0, |src| Psd.detect(&head, src));
            if let Some(h) = hit {
                assert!(!h.size_validated);
                assert!(h.size <= d.len() as u64);
            }
        }

        // Realistic truncated PSB still returns a partial hit.
        let truncated = crafted_psb(1_000_000);
        let head = truncated[..64].to_vec();
        let hit = with_src(&truncated, 0, u64::MAX, 0, |src| Psd.detect(&head, src))
            .expect("truncated PSB should return partial");
        assert!(!hit.size_validated);
        assert_eq!(hit.extension, "psb");
        assert_eq!(hit.size, truncated.len() as u64);
    }
}
