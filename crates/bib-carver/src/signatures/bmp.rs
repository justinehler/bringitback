//! BMP: DIB header validation and a cross-check of the declared file size
//! against the pixel array (and embedded ICC profile) extent.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Bmp;

const FORMAT: Format = Format::new(FileCategory::Photo, "bmp", "image/bmp");

impl Detector for Bmp {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Bmp
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"B")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 54
            && &head[..2] == b"BM"
            && le16(&head[6..8]) == 0
            && le16(&head[8..10]) == 0
            && matches!(le32(&head[14..18]), 12 | 40 | 52 | 56 | 64 | 108 | 124)
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 54 || &head[..2] != b"BM" {
            return None;
        }
        let declared = u64::from(le32(&head[2..6]));
        if le16(&head[6..8]) != 0 || le16(&head[8..10]) != 0 {
            return None;
        }
        let data_offset = u64::from(le32(&head[10..14]));
        let dib = le32(&head[14..18]);
        if !matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
            return None;
        }
        let (width, height, planes, bpp, compression, image_size) = if dib == 12 {
            (
                u64::from(le16(&head[18..20])),
                u64::from(le16(&head[20..22])),
                le16(&head[22..24]),
                le16(&head[24..26]),
                0,
                0,
            )
        } else {
            let w = le32(&head[18..22]) as i32;
            let h = le32(&head[22..26]) as i32;
            if w <= 0 || h == 0 {
                return None;
            }
            (
                u64::from(w.unsigned_abs()),
                u64::from(h.unsigned_abs()),
                le16(&head[26..28]),
                le16(&head[28..30]),
                le32(&head[30..34]),
                u64::from(le32(&head[34..38])),
            )
        };
        if width == 0
            || height == 0
            || width > 1 << 17
            || height > 1 << 17
            || planes != 1
            || !matches!(bpp, 0 | 1 | 2 | 4 | 8 | 16 | 24 | 32 | 48 | 64)
            || !matches!(compression, 0..=6 | 11..=13)
            || data_offset < 14 + u64::from(dib)
            || data_offset > 1 << 24
        {
            return None;
        }
        let uncompressed = matches!(compression, 0 | 3 | 6);
        if uncompressed && bpp == 0 {
            return None;
        }
        let pixels = if uncompressed {
            (width * u64::from(bpp)).div_ceil(32) * 4 * height
        } else {
            image_size
        };
        let mut expected = data_offset + pixels;
        if dib >= 124 {
            // BITMAPV5HEADER: an embedded ICC profile may follow the pixels.
            let profile = src.array::<8>(14 + 112)?;
            let profile_offset = u64::from(le32(&profile[0..4]));
            let profile_size = u64::from(le32(&profile[4..8]));
            if profile_offset > 0 && profile_size > 0 && profile_size < 1 << 24 {
                expected = expected.max(14 + profile_offset + profile_size);
            }
        }
        if pixels == 0 && declared <= data_offset {
            return None;
        }
        let (size, conf) = if declared >= expected && declared - expected <= 4096 {
            (declared, Confidence::High)
        } else if pixels > 0 {
            (expected, Confidence::Medium)
        } else {
            (declared, Confidence::Medium)
        };
        if size > src.limit() {
            return FORMAT.partial(src.limit());
        }
        FORMAT.validated(size, conf)
    }
}
