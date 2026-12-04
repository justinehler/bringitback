//! GIF: logical screen descriptor, then a walk over extensions and image
//! blocks (with their sub-block chains) to the `;` trailer.

use super::{Detection, Detector, Format, Lead, le16};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Gif;

const FORMAT: Format = Format::new(FileCategory::Photo, "gif", "image/gif");

impl Detector for Gif {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Gif
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"G")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 13 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a")
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 13 || (&head[..6] != b"GIF87a" && &head[..6] != b"GIF89a") {
            return None;
        }
        let width = le16(&head[6..8]);
        let height = le16(&head[8..10]);
        if width == 0 || height == 0 {
            return None;
        }
        let flags = head[10];
        let mut pos: u64 = 13;
        if flags & 0x80 != 0 {
            pos += 3u64 << ((flags & 7) + 1);
        }
        walk(src, pos)
    }
}

enum Stop {
    Truncated,
    Corrupt(u64),
}

fn walk(src: &mut Src<'_>, start: u64) -> Option<Detection> {
    let mut images = 0u32;
    match walk_inner(src, start, &mut images) {
        Ok(end) => {
            let conf = if images > 0 {
                Confidence::High
            } else {
                Confidence::Medium
            };
            FORMAT.validated(end, conf)
        }
        Err(_) if src.cancelled() || images == 0 => None,
        Err(Stop::Truncated) => FORMAT.partial(src.limit()),
        Err(Stop::Corrupt(at)) => FORMAT.partial(at),
    }
}

fn walk_inner(src: &mut Src<'_>, mut pos: u64, images: &mut u32) -> Result<u64, Stop> {
    loop {
        if src.cancelled() {
            return Err(Stop::Truncated);
        }
        let b = src.u8(pos).ok_or(Stop::Truncated)?;
        match b {
            0x3B => return Ok(pos + 1),
            0x21 => {
                src.u8(pos + 1).ok_or(Stop::Truncated)?;
                pos = skip_sub_blocks(src, pos + 2)?;
            }
            0x2C => {
                let desc = src.array::<9>(pos + 1).ok_or(Stop::Truncated)?;
                if le16(&desc[4..6]) == 0 || le16(&desc[6..8]) == 0 {
                    return Err(Stop::Corrupt(pos));
                }
                let packed = desc[8];
                pos += 10;
                if packed & 0x80 != 0 {
                    pos += 3u64 << ((packed & 7) + 1);
                }
                let lzw = src.u8(pos).ok_or(Stop::Truncated)?;
                if !(1..=12).contains(&lzw) {
                    return Err(Stop::Corrupt(pos));
                }
                pos = skip_sub_blocks(src, pos + 1)?;
                *images += 1;
            }
            _ => return Err(Stop::Corrupt(pos)),
        }
    }
}

fn skip_sub_blocks(src: &mut Src<'_>, mut pos: u64) -> Result<u64, Stop> {
    loop {
        let n = src.u8(pos).ok_or(Stop::Truncated)?;
        pos += 1 + u64::from(n);
        if n == 0 {
            return Ok(pos);
        }
        if pos > src.limit() {
            return Err(Stop::Truncated);
        }
    }
}
