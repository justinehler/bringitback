//! RTF: balanced-brace scan (honouring backslash escapes) to the closing
//! brace of the outer group.

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Rtf;

const FORMAT: Format = Format::new(FileCategory::Document, "rtf", "application/rtf");

impl Detector for Rtf {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Rtf
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"{")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 7 && &head[..5] == b"{\\rtf" && head[5].is_ascii_digit()
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 7 || &head[..5] != b"{\\rtf" || !head[5].is_ascii_digit() {
            return None;
        }
        let mut depth = 0u64;
        let mut escaped = false;
        let mut pos = 0u64;
        loop {
            if src.cancelled() {
                return None;
            }
            let v = src.view(pos, WINDOW_SIZE);
            if v.is_empty() {
                return FORMAT.partial(src.limit());
            }
            let mut close = None;
            for (i, &b) in v.iter().enumerate() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match b {
                    b'\\' => escaped = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close = Some(Ok(pos + i as u64 + 1));
                            break;
                        }
                    }
                    0 => {
                        close = Some(Err(pos + i as u64));
                        break;
                    }
                    _ => {}
                }
            }
            let len = v.len() as u64;
            match close {
                Some(Ok(mut end)) => {
                    if src.u8(end) == Some(b'\r') {
                        end += 1;
                    }
                    if src.u8(end) == Some(b'\n') {
                        end += 1;
                    }
                    return FORMAT.validated(end, Confidence::High);
                }
                Some(Err(at)) => return FORMAT.partial(at),
                None => pos += len,
            }
        }
    }
}
