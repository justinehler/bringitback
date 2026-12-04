//! Outlook personal folders (PST) and offline stores (OST).
//!
//! The `!BDN` header carries a partial CRC over its first 471 bytes after
//! the magic and CRC fields, and the file size (`ibFileEof`) in its root
//! structure (32-bit in ANSI files, 64-bit in Unicode files).

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::crc::crc32_update;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Pst;

const PST: Format = Format::new(FileCategory::Document, "pst", "application/vnd.ms-outlook");
const OST: Format = Format::new(FileCategory::Document, "ost", "application/vnd.ms-outlook");

impl Detector for Pst {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Pst
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"!")
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(b"!BDN")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 16 || &head[..4] != b"!BDN" {
            return None;
        }
        let format = match &head[8..10] {
            b"SM" => PST,
            b"SO" => OST,
            _ => return None,
        };
        let ver = le16(&head[10..12]);
        let unicode = match ver {
            14 | 15 => false,
            21..=40 => true,
            _ => return None,
        };
        let h = src.bytes(0, 512)?;
        if crc32_update(0, &h[8..8 + 471]) != le32(&h[4..8]) {
            return None;
        }
        let eof = if unicode {
            u64::from_le_bytes(h[184..192].try_into().ok()?)
        } else {
            u64::from(le32(&h[168..172]))
        };
        if eof < 512 {
            return None;
        }
        if eof > src.limit() {
            return format.partial(src.limit());
        }
        format.validated(eof, Confidence::High)
    }
}
