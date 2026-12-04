//! PNG: IHDR validation (including CRC) and a chunk walk to IEND + CRC.

use super::{Detection, Detector, Format, Lead, be32};
use crate::crc::crc32;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Png;

const FORMAT: Format = Format::new(FileCategory::Photo, "png", "image/png");
const SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const IEND_CRC: u32 = 0xAE42_6082;

impl Detector for Png {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Png
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x89])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 33 && head[..8] == SIG && head[8..16] == *b"\x00\x00\x00\x0dIHDR"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 33 || head[..8] != SIG || head[8..16] != *b"\x00\x00\x00\x0dIHDR" {
            return None;
        }
        let ihdr = &head[16..29];
        let width = be32(&ihdr[0..4]);
        let height = be32(&ihdr[4..8]);
        let (depth, color, compression, filter, interlace) =
            (ihdr[8], ihdr[9], ihdr[10], ihdr[11], ihdr[12]);
        if width == 0
            || height == 0
            || width > 0x7FFF_FFFF
            || height > 0x7FFF_FFFF
            || !matches!(depth, 1 | 2 | 4 | 8 | 16)
            || !matches!(color, 0 | 2 | 3 | 4 | 6)
            || compression != 0
            || filter != 0
            || interlace > 1
            || be32(&head[29..33]) != crc32(&head[12..29])
        {
            return None;
        }
        walk(src)
    }
}

fn walk(src: &mut Src<'_>) -> Option<Detection> {
    let limit = src.limit();
    let mut pos: u64 = 33;
    let mut seen_idat = false;
    loop {
        if src.cancelled() {
            return None;
        }
        let Some(hdr) = src.array::<8>(pos) else {
            return FORMAT.partial(limit);
        };
        let len = u64::from(be32(&hdr[..4]));
        let typ = &hdr[4..8];
        if len > 0x7FFF_FFFF || !typ.iter().all(u8::is_ascii_alphabetic) {
            return FORMAT.partial(pos);
        }
        let end = pos + 12 + len;
        if end > limit {
            return FORMAT.partial(limit);
        }
        match typ {
            b"IDAT" => seen_idat = true,
            b"IEND" => {
                if len != 0 || src.be32(pos + 8) != Some(IEND_CRC) {
                    return FORMAT.partial(pos);
                }
                let conf = if seen_idat {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                return FORMAT.validated(end, conf);
            }
            _ => {}
        }
        pos = end;
    }
}
