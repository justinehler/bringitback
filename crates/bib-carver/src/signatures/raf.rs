//! Fujifilm RAF camera RAW.
//!
//! The 108-byte big-endian header (`FUJIFILMCCD-RAW `) holds an offset and
//! length table for the embedded JPEG preview, the CFA header (metadata
//! records) and the CFA sensor data. The file ends at the furthest of those
//! regions; the JPEG must start with `FF D8 FF`.

use super::{Detection, Detector, Format, Lead, be32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Raf;

const FORMAT: Format = Format::new(FileCategory::Photo, "raf", "image/x-fuji-raf");
const MAGIC: &[u8; 16] = b"FUJIFILMCCD-RAW ";
const HEADER_LEN: u64 = 108;

impl Detector for Raf {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Raf
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"F")
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(MAGIC)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 60 || &head[..16] != MAGIC {
            return None;
        }
        // Format version ("0100", "0201", ...) is four ASCII digits.
        if !head[16..20].iter().all(u8::is_ascii_digit) {
            return None;
        }
        // Camera model: printable ASCII, NUL padded, not empty.
        let model = &head[28..60];
        let model_len = model.iter().position(|&b| b == 0).unwrap_or(model.len());
        if model_len == 0 || !model[..model_len].iter().all(|b| (0x20..0x7F).contains(b)) {
            return None;
        }
        let h = src.bytes(0, HEADER_LEN as usize)?;
        let mut end = HEADER_LEN;
        let mut regions = 0;
        for at in [84usize, 92, 100] {
            let off = u64::from(be32(&h[at..at + 4]));
            let len = u64::from(be32(&h[at + 4..at + 8]));
            if off == 0 && len == 0 {
                continue;
            }
            if off < HEADER_LEN || len == 0 {
                return None;
            }
            end = end.max(off + len);
            regions += 1;
        }
        let jpeg_off = u64::from(be32(&h[84..88]));
        if regions < 2 || jpeg_off == 0 {
            return None;
        }
        if jpeg_off >= src.limit() {
            return FORMAT.partial(src.limit());
        }
        if src.array::<3>(jpeg_off)? != [0xFF, 0xD8, 0xFF] {
            return None;
        }
        if end > src.limit() {
            return FORMAT.partial(src.limit());
        }
        FORMAT.validated(end, Confidence::High)
    }
}
