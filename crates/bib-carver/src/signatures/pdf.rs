//! PDF: forward scan for `%%EOF`, following incremental updates and
//! linearized sections.
//!
//! After each `%%EOF` (plus its end-of-line), the scan continues only if the
//! next bytes start another PDF section (`N G obj` or `xref`). Otherwise that
//! `%%EOF` ends the file. A new `%PDF-` header at a block boundary ends the
//! search, so a truncated PDF never swallows the next document.

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Pdf;

const FORMAT: Format = Format::new(FileCategory::Document, "pdf", "application/pdf");

enum Marker {
    Eof,
    Header,
}

impl Detector for Pdf {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Pdf
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"%")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 9
            && &head[..5] == b"%PDF-"
            && matches!(head[5], b'1' | b'2')
            && head[6] == b'.'
            && head[7].is_ascii_digit()
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 9
            || &head[..5] != b"%PDF-"
            || !matches!(head[5], b'1' | b'2')
            || head[6] != b'.'
            || !head[7].is_ascii_digit()
        {
            return None;
        }
        let mut pos = 8;
        let mut last: Option<(u64, u64)> = None;
        let mut boundary = None;
        while let Some((p, marker)) = next_marker(src, pos) {
            match marker {
                Marker::Header => {
                    if src.is_block_aligned(p) {
                        boundary = Some(p);
                        break;
                    }
                    pos = p + 5;
                }
                Marker::Eof => {
                    let mut end = p + 5;
                    if src.u8(end) == Some(b'\r') {
                        end += 1;
                    }
                    if src.u8(end) == Some(b'\n') {
                        end += 1;
                    }
                    last = Some((end, p));
                    if !continues_with_update(src, end) {
                        break;
                    }
                    pos = end;
                }
            }
        }
        if src.cancelled() {
            return None;
        }
        match last {
            Some((end, eof_at)) => {
                let from = eof_at.saturating_sub(1024);
                let conf = if src.find(from, eof_at, b"startxref").is_some() {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                FORMAT.validated(end, conf)
            }
            None => FORMAT.partial(boundary.unwrap_or(src.limit())),
        }
    }
}

/// Next `%%EOF` or `%PDF-` at or after `pos`, bounded by the shared search budget.
fn next_marker(src: &mut Src<'_>, mut pos: u64) -> Option<(u64, Marker)> {
    let want = src.limit().saturating_sub(pos);
    let granted = src.take_budget(want);
    if granted == 0 {
        return None;
    }
    let bound = pos + granted;
    while pos < bound {
        if src.cancelled() {
            src.return_budget(bound - pos);
            return None;
        }
        let want_view = (bound - pos).min(WINDOW_SIZE as u64) as usize;
        let v = src.view(pos, want_view);
        if v.len() < 5 {
            src.return_budget(bound - pos);
            return None;
        }
        let mut i = 0;
        let mut resume = v.len();
        while let Some(j) = memchr::memchr(b'%', &v[i..]) {
            let k = i + j;
            if k + 5 > v.len() {
                resume = k;
                break;
            }
            match &v[k..k + 5] {
                b"%%EOF" => {
                    let at = pos + k as u64;
                    src.return_budget(bound.saturating_sub(at + 5));
                    return Some((at, Marker::Eof));
                }
                b"%PDF-" => {
                    let at = pos + k as u64;
                    src.return_budget(bound.saturating_sub(at + 5));
                    return Some((at, Marker::Header));
                }
                _ => i = k + 1,
            }
        }
        if resume == 0 {
            src.return_budget(bound - pos);
            return None;
        }
        pos += resume as u64;
    }
    None
}

/// Whether the bytes at `pos` begin an incremental update or another section
/// of the same document: optional whitespace, then `xref` or `N G obj`.
fn continues_with_update(src: &mut Src<'_>, pos: u64) -> bool {
    let mut buf = [0u8; 48];
    let n = src.read(pos, &mut buf);
    let s = &buf[..n];
    let mut i = s
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c'))
        .unwrap_or(s.len());
    if s[i..].starts_with(b"xref") {
        return true;
    }
    // N G obj
    for _ in 0..2 {
        let digits = s[i..].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 || digits > 10 {
            return false;
        }
        i += digits;
        let ws = s[i..]
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        if ws == 0 {
            return false;
        }
        i += ws;
    }
    s[i..].starts_with(b"obj")
}
