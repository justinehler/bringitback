//! RFC 5322 e-mail messages (`.eml`) and mbox mailboxes.
//!
//! Part of the opt-in text category. A hit needs a block-aligned header
//! section of at least four well-formed fields, including `From:` and two
//! other typical message headers, terminated by a blank line. An mbox starts
//! with a `From ` separator line. The message extends over the following run
//! of text, exactly like the plain-text heuristic.

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Email;

const EML: Format = Format::new(FileCategory::Text, "eml", "message/rfc822");
const MBOX: Format = Format::new(FileCategory::Text, "mbox", "application/mbox");
const MAX_HEADER: usize = 64 * 1024;

const TYPICAL: &[&str] = &[
    "date",
    "message-id",
    "subject",
    "to",
    "received",
    "mime-version",
    "return-path",
    "delivered-to",
    "content-type",
    "reply-to",
    "cc",
];

fn is_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) || (0x20..0x7F).contains(&b) || b >= 0x80
}

/// Validates the header block; returns whether it is an mbox.
fn headers_valid(h: &[u8]) -> Option<bool> {
    let mut lines = h
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut mbox = false;
    let mut fields = 0;
    let mut has_from = false;
    let mut typical = 0;
    let mut first = true;
    for line in lines.by_ref() {
        if line.is_empty() {
            return (fields >= 4 && has_from && typical >= 2).then_some(mbox);
        }
        if first && line.starts_with(b"From ") {
            // mbox separator: "From <sender> <asctime date>".
            if line.len() < 20 || !line.iter().all(|&b| (0x20..0x7F).contains(&b)) {
                return None;
            }
            mbox = true;
            first = false;
            continue;
        }
        first = false;
        if line[0] == b' ' || line[0] == b'\t' {
            if fields == 0 {
                return None;
            }
            continue;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        if name.is_empty()
            || name.len() > 76
            || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let name = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
        if name == "from" {
            has_from = true;
        } else if TYPICAL.contains(&name.as_str()) {
            typical += 1;
        }
        fields += 1;
    }
    None
}

impl Detector for Email {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Email
    }

    fn lead(&self) -> Lead<'_> {
        // Probed only at block boundaries (see `aligned_only`), so the header
        // letters do not slow down unaligned scans.
        Lead::Bytes(b"ABCDFMRSTXbdfmrstx")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Text]
    }

    fn aligned_only(&self) -> bool {
        true
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 32
            && b"ABCDFMRSTXbdfmrstx".contains(&head[0])
            && head[..16].iter().all(|&b| (0x20..0x7F).contains(&b))
            && (head.starts_with(b"From ")
                || head[..32].contains(&b':') && head[..32].iter().all(|&b| is_text_byte(b)))
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let view = src.view(0, MAX_HEADER).to_vec();
        let blank = find_blank(&view)?;
        if !view[..blank].iter().all(|&b| is_text_byte(b)) {
            return None;
        }
        let mbox = headers_valid(&view[..blank + 1])?;
        let format = if mbox { MBOX } else { EML };
        // The body: a run of text bytes up to a NUL or binary data.
        let limit = src.limit();
        let mut pos = blank as u64;
        loop {
            if src.cancelled() {
                return None;
            }
            let v = src.view(pos, WINDOW_SIZE);
            if v.is_empty() {
                return format.partial(pos);
            }
            if let Some(i) = v.iter().position(|&b| !is_text_byte(b)) {
                let end = pos + i as u64;
                return if v[i] == 0 {
                    format.validated(end, Confidence::Low)
                } else {
                    format.partial(end)
                };
            }
            pos += v.len() as u64;
            if pos >= limit {
                return format.partial(limit);
            }
        }
    }
}

/// Index of the `\n` that ends the header block (`\n\n` or `\n\r\n`).
fn find_blank(v: &[u8]) -> Option<usize> {
    let mut i = 0;
    while let Some(p) = memchr::memchr(b'\n', &v[i..]) {
        let at = i + p;
        match v.get(at + 1..at + 3) {
            Some([b'\n', _]) => return Some(at + 1),
            Some([b'\r', b'\n']) => return Some(at + 2),
            _ => {}
        }
        if v.get(at + 1) == Some(&b'\n') {
            return Some(at + 1);
        }
        i = at + 1;
    }
    None
}
