//! SQLite 3: exact size from the in-header database size and page size.

use super::{Detection, Detector, Format, Lead, be16, be32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Sqlite;

const FORMAT: Format = Format::new(FileCategory::Database, "sqlite", "application/vnd.sqlite3");

impl Detector for Sqlite {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Sqlite
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"S")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Database]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 32 && &head[..16] == b"SQLite format 3\0"
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 32 || &head[..16] != b"SQLite format 3\0" {
            return None;
        }
        let h = src.array::<101>(0)?;
        let page_size: u64 = match be16(&h[16..18]) {
            1 => 65536,
            p if p.is_power_of_two() && (512..=32768).contains(&p) => u64::from(p),
            _ => return None,
        };
        let reserved = u64::from(h[20]);
        if !matches!(h[18], 1 | 2)
            || !matches!(h[19], 1 | 2)
            || page_size - reserved < 480
            || h[21] != 64
            || h[22] != 32
            || h[23] != 32
            || be32(&h[44..48]) > 4
            || be32(&h[56..60]) > 3
            || !matches!(h[100], 0x05 | 0x0D)
        {
            return None;
        }
        let pages = u64::from(be32(&h[28..32]));
        let change_counter = be32(&h[24..28]);
        let valid_for = be32(&h[92..96]);
        if pages == 0 {
            // Legacy writers did not maintain the size field.
            return FORMAT.partial(page_size.min(src.limit()));
        }
        let size = pages * page_size;
        if size > src.limit() {
            return FORMAT.partial(src.limit());
        }
        if change_counter == valid_for {
            FORMAT.validated(size, Confidence::High)
        } else {
            FORMAT.partial(size)
        }
    }
}
