//! POSIX ustar / GNU tar archives.
//!
//! The `ustar` magic sits at offset 257 of every 512-byte header. Headers
//! are checksum-validated and walked with their (octal or base-256) sizes to
//! the end-of-archive marker of two zero blocks; zero blocks padding the
//! final 10 KiB record are included.

use super::{Detection, Detector, Format, Lead};
use crate::archive_peek::{parse_octal, tar_header_valid};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Tar;

const FORMAT: Format = Format::new(FileCategory::Archive, "tar", "application/x-tar");
const BLOCK: u64 = 512;
const RECORD: u64 = 10_240;
const MAX_HEADERS: u64 = 16 << 20;

fn has_magic(h: &[u8]) -> bool {
    h.len() >= 265 && (&h[257..265] == b"ustar\x0000" || &h[257..265] == b"ustar  \0")
}

fn typeflag_valid(t: u8) -> bool {
    matches!(
        t,
        0 | b'0'..=b'7' | b'x' | b'g' | b'L' | b'K' | b'S' | b'D' | b'M' | b'N' | b'V' | b'A'..=b'Z'
    )
}

const ASCII_GRAPHIC: &[u8] =
    b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

impl Detector for Tar {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Tar
    }

    fn lead(&self) -> Lead<'_> {
        // The first header's name is a non-empty printable ASCII path, and `aligned_only`
        // keeps unaligned scans fast.
        Lead::Bytes(ASCII_GRAPHIC)
    }

    fn aligned_only(&self) -> bool {
        true
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn probe(&self, head: &[u8]) -> bool {
        // The first header's name is a non-empty printable path; when the caller passes
        // >= 262 bytes of in-chunk lookahead, verify the `ustar` magic directly in memory.
        head.first().is_some_and(|&b| b.is_ascii_graphic())
            && head.get(257..262).is_none_or(|m| m == b"ustar")
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) || src.view(257, 8).get(..5) != Some(b"ustar") {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        let mut headers = 0u64;
        loop {
            if headers >= MAX_HEADERS || (headers.is_multiple_of(4096) && src.cancelled()) {
                return None;
            }
            let Some(h) = src.bytes(pos, BLOCK as usize) else {
                return (headers > 0).then(|| FORMAT.partial(limit))?;
            };
            if h.iter().all(|&b| b == 0) {
                if headers == 0 {
                    return None;
                }
                // End of archive: a second zero block, then record padding.
                let mut end = pos + BLOCK;
                if src
                    .bytes(end, BLOCK as usize)
                    .is_some_and(|b| b.iter().all(|&x| x == 0))
                {
                    end += BLOCK;
                    let record_end = end.next_multiple_of(RECORD);
                    let mut p = end;
                    while p < record_end
                        && src
                            .bytes(p, BLOCK as usize)
                            .is_some_and(|b| b.iter().all(|&x| x == 0))
                    {
                        p += BLOCK;
                    }
                    if p == record_end {
                        end = p;
                    }
                    return FORMAT.validated(end, Confidence::High);
                }
                return FORMAT.validated(end, Confidence::Medium);
            }
            if !has_magic(&h) || !tar_header_valid(&h) || !typeflag_valid(h[156]) {
                if headers == 0 {
                    return None;
                }
                // No end-of-archive marker (truncated by the writer).
                return FORMAT.validated(pos, Confidence::Medium);
            }
            let size = parse_octal(&h[124..136])?;
            let data = if matches!(h[156], b'1'..=b'6') {
                0
            } else {
                size
            };
            headers += 1;
            pos = pos
                .checked_add(BLOCK)?
                .checked_add(data.checked_next_multiple_of(BLOCK)?)?;
            if pos > limit {
                return FORMAT.partial(limit);
            }
        }
    }
}
