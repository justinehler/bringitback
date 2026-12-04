//! RAR archives: RAR 1.5-4.x (`Rar!\x1A\x07\x00`) and RAR 5
//! (`Rar!\x1A\x07\x01\x00`).
//!
//! Both formats are a chain of CRC-protected block headers, each followed by
//! an optional data area of known size. The walker follows the chain to the
//! end-of-archive block. Archives with encrypted headers cannot be walked and
//! are reported unvalidated.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::crc::crc32;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Rar;

const FORMAT: Format = Format::new(FileCategory::Archive, "rar", "application/vnd.rar");
const MAX_BLOCKS: usize = 4 << 20;

impl Detector for Rar {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Rar
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"R")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 16 && &head[..6] == b"Rar!\x1A\x07"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 || &head[..6] != b"Rar!\x1A\x07" {
            return None;
        }
        match head[6] {
            0x00 => walk_v4(src),
            0x01 if head[7] == 0 => walk_v5(src),
            _ => None,
        }
    }
}

fn walk_v4(src: &mut Src<'_>) -> Option<Detection> {
    let limit = src.limit();
    let mut pos = 7u64;
    let mut blocks = 0usize;
    let mut files = 0usize;
    loop {
        if blocks >= MAX_BLOCKS || src.cancelled() {
            return None;
        }
        let Some(h) = src.array::<7>(pos) else {
            return if blocks > 0 {
                FORMAT.partial(limit)
            } else {
                None
            };
        };
        let crc = le16(&h[0..2]);
        let typ = h[2];
        let flags = le16(&h[3..5]);
        let head_size = u64::from(le16(&h[5..7]));
        let valid_type = (0x73..=0x7B).contains(&typ);
        if !valid_type || head_size < 7 {
            break;
        }
        let Some(hdr) = src.bytes(pos, head_size as usize) else {
            return FORMAT.partial(limit);
        };
        if (crc32(&hdr[2..]) & 0xFFFF) as u16 != crc {
            if blocks == 0 {
                return None;
            }
            break;
        }
        if blocks == 0 {
            if typ != 0x73 {
                return None;
            }
            // MHD_PASSWORD: every following header is encrypted.
            if flags & 0x0080 != 0 {
                return FORMAT.partial(limit);
            }
        }
        let mut data = 0u64;
        if flags & 0x8000 != 0 || matches!(typ, 0x74 | 0x7A) {
            if hdr.len() < 11 {
                break;
            }
            data = u64::from(le32(&hdr[7..11]));
            if matches!(typ, 0x74 | 0x7A) && flags & 0x0100 != 0 {
                if hdr.len() < 36 {
                    break;
                }
                data |= u64::from(le32(&hdr[32..36])) << 32;
            }
        }
        if typ == 0x74 {
            files += 1;
        }
        blocks += 1;
        let next = pos.checked_add(head_size)?.checked_add(data)?;
        if typ == 0x7B {
            return FORMAT.validated(pos + head_size, Confidence::High);
        }
        if next > limit {
            return FORMAT.partial(limit);
        }
        pos = next;
    }
    // Old archives may lack the end-of-archive block.
    if files > 0 {
        FORMAT.validated(pos, Confidence::Medium)
    } else {
        None
    }
}

/// Reads a RAR 5 variable-length integer; returns `(value, length)`.
fn vint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        v |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

fn walk_v5(src: &mut Src<'_>) -> Option<Detection> {
    let limit = src.limit();
    let mut pos = 8u64;
    let mut blocks = 0usize;
    let mut files = 0usize;
    loop {
        if blocks >= MAX_BLOCKS || src.cancelled() {
            return None;
        }
        let Some(pre) = src.bytes(pos, 7).or_else(|| src.bytes(pos, 5)) else {
            return if blocks > 0 {
                FORMAT.partial(limit)
            } else {
                None
            };
        };
        let crc = le32(&pre[0..4]);
        let Some((head_size, n)) = vint(&pre[4..]) else {
            break;
        };
        if head_size == 0 || head_size > 2 << 20 {
            break;
        }
        let total = 4 + n as u64 + head_size;
        let Some(hdr) = src.bytes(pos, total as usize) else {
            return FORMAT.partial(limit);
        };
        if crc32(&hdr[4..]) != crc {
            if blocks == 0 {
                return None;
            }
            break;
        }
        let body = &hdr[4 + n..];
        let (typ, a) = vint(body)?;
        let (flags, b) = vint(&body[a..])?;
        let mut at = a + b;
        if flags & 1 != 0 {
            let (_, c) = vint(&body[at..])?;
            at += c;
        }
        let mut data = 0u64;
        if flags & 2 != 0 {
            let (d, _) = vint(&body[at..])?;
            data = d;
        }
        if !(1..=5).contains(&typ) {
            break;
        }
        if blocks == 0 {
            match typ {
                1 => {}
                // Archive encryption header: the rest is encrypted.
                4 => return FORMAT.partial(limit),
                _ => return None,
            }
        }
        if typ == 2 {
            files += 1;
        }
        blocks += 1;
        if typ == 5 {
            return FORMAT.validated(pos + total, Confidence::High);
        }
        let next = pos.checked_add(total)?.checked_add(data)?;
        if next > limit {
            return FORMAT.partial(limit);
        }
        pos = next;
    }
    if files > 0 { FORMAT.partial(pos) } else { None }
}
