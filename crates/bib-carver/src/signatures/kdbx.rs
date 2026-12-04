//! KeePass 2.x password databases (KDBX 3.1 and 4.x).
//!
//! Both versions start with two signatures and a version, followed by a list
//! of typed header fields ending with an end-of-header field. KDBX 4 then
//! stores the header SHA-256 and HMAC and an HMAC-protected block stream
//! terminated by an empty block, which gives the exact size. KDBX 3.1
//! payloads are a bare cipher stream with no length, so they are reported
//! unvalidated up to the first zero-filled block.

use super::{Detection, Detector, Format, Lead, le16};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Kdbx;

const FORMAT: Format = Format::new(FileCategory::Database, "kdbx", "application/x-keepass2");
const SIG: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
const MAX_FIELD: u32 = 1 << 20;
const MAX_BLOCK: u32 = 256 << 20;

impl Detector for Kdbx {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Kdbx
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x03])
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(&SIG)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Database]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 || head[..8] != SIG {
            return None;
        }
        let major = le16(&head[10..12]);
        let v4 = match major {
            3 => false,
            4 => true,
            _ => return None,
        };
        let limit = src.limit();
        let mut pos = 12u64;
        let mut cipher = false;
        let mut seed = false;
        for _ in 0..64 {
            let id = src.u8(pos)?;
            let (size, hdr) = if v4 {
                (src.le32(pos + 1)?, 5)
            } else {
                (u32::from(src.le16(pos + 1)?), 3)
            };
            if size > MAX_FIELD {
                return None;
            }
            match id {
                0 => {
                    pos += hdr + u64::from(size);
                    if !(cipher && seed) {
                        return None;
                    }
                    return if v4 {
                        block_stream(src, pos)
                    } else {
                        cipher_run(src, pos)
                    };
                }
                2 => cipher = size == 16,
                4 => seed = size == 32,
                // 1 comment, 3 compression, 5-10 v3 fields, 11 KDF
                // parameters, 12 public custom data.
                1 | 3 | 5..=12 => {}
                _ => return None,
            }
            pos += hdr + u64::from(size);
            if pos > limit {
                return FORMAT.partial(limit);
            }
        }
        None
    }
}

/// KDBX 4: header SHA-256 and HMAC, then `[HMAC 32][size u32][data]` blocks
/// ending with an empty block.
fn block_stream(src: &mut Src<'_>, header_end: u64) -> Option<Detection> {
    let limit = src.limit();
    let mut pos = header_end + 64;
    let mut blocks = 0u64;
    loop {
        if blocks.is_multiple_of(1024) && src.cancelled() {
            return None;
        }
        let Some(size) = src.le32(pos + 32) else {
            return FORMAT.partial(limit);
        };
        if size > MAX_BLOCK {
            return if blocks == 0 {
                None
            } else {
                FORMAT.partial(pos)
            };
        }
        pos += 36 + u64::from(size);
        blocks += 1;
        if size == 0 {
            return FORMAT.validated(pos, Confidence::High);
        }
        if pos > limit {
            return FORMAT.partial(limit);
        }
    }
}

/// KDBX 3.1: the encrypted payload has no length; stop at the first
/// zero-filled 512-byte block (or a 16-byte boundary before it).
fn cipher_run(src: &mut Src<'_>, start: u64) -> Option<Detection> {
    let limit = src.limit();
    let mut pos = start;
    while pos < limit {
        if src.cancelled() {
            return None;
        }
        let v = src.view(pos, 512);
        if v.is_empty() || v.iter().all(|&b| b == 0) {
            break;
        }
        pos += v.len() as u64;
    }
    // AES/Twofish payloads are a multiple of 16 bytes.
    let payload = (pos - start) - (pos - start) % 16;
    FORMAT.partial((start + payload.max(16)).min(limit))
}
