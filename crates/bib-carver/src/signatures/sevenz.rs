//! 7-Zip archives.
//!
//! The 32-byte signature header holds the offset and size of the next
//! (end) header, protected by the start-header CRC. The archive ends exactly
//! after the next header, whose own CRC is verified when it is small enough.

use super::{Detection, Detector, Format, Lead, le32};
use crate::crc::crc32_update;
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct SevenZip;

const FORMAT: Format = Format::new(FileCategory::Archive, "7z", "application/x-7z-compressed");
const MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
/// Next headers larger than this are not CRC-checked.
const MAX_CRC_LEN: u64 = 256 << 20;

/// CRC-32 of `len` bytes at `at`, streamed through the source.
pub(crate) fn crc_range(src: &mut Src<'_>, at: u64, len: u64) -> Option<u32> {
    let mut c = !0u32;
    let mut done = 0u64;
    while done < len {
        if src.cancelled() {
            return None;
        }
        let want = (len - done).min(WINDOW_SIZE as u64) as usize;
        let v = src.view(at + done, want);
        if v.is_empty() {
            return None;
        }
        c = crc32_update(c, v);
        done += v.len() as u64;
    }
    Some(!c)
}

impl Detector for SevenZip {
    fn kind(&self) -> SignatureKind {
        SignatureKind::SevenZip
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x37])
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.starts_with(&MAGIC)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 32 || head[..6] != MAGIC || head[6] != 0 || head[7] > 4 {
            return None;
        }
        if le32(&head[8..12]) != crate::crc::crc32(&head[12..32]) {
            return None;
        }
        let next_off = u64::from_le_bytes(head[12..20].try_into().ok()?);
        let next_size = u64::from_le_bytes(head[20..28].try_into().ok()?);
        let next_crc = le32(&head[28..32]);
        let start = 32u64.checked_add(next_off)?;
        let end = start.checked_add(next_size)?;
        if next_size == 0 {
            // An empty archive is just the signature header.
            return (next_off == 0).then(|| FORMAT.validated(32, Confidence::Medium))?;
        }
        if end > src.limit() {
            return FORMAT.partial(src.limit());
        }
        // The next header is a Header (0x01) or an EncodedHeader (0x17).
        if !matches!(src.u8(start)?, 0x01 | 0x17) {
            return FORMAT.partial(end);
        }
        if next_size <= MAX_CRC_LEN {
            if crc_range(src, start, next_size)? != next_crc {
                return FORMAT.partial(end);
            }
            return FORMAT.validated(end, Confidence::High);
        }
        FORMAT.validated(end, Confidence::Medium)
    }
}
