//! RFC 5322 e-mail messages (`.eml`) and mbox mailboxes.
//!
//! Part of the opt-in text category. A hit needs a block-aligned header
//! section of at least four well-formed fields, including `From:`, two other
//! typical message headers and at least one header only real messages carry
//! (`Received`, `Date`, `Message-ID`, `MIME-Version`, `Return-Path`,
//! `Delivered-To`), terminated by a blank line. An mbox starts with a
//! `From <sender> <asctime date>` separator line whose date must carry a time
//! and a year.
//!
//! The end of the message:
//!
//! * a multipart `.eml` ends after the closing delimiter of its top-level
//!   MIME boundary (`--boundary--`);
//! * otherwise an `.eml` ends where the run of text ends (a NUL or binary
//!   byte), or earlier at a block boundary where another message (an mbox
//!   separator or a complete header section) begins;
//! * an mbox extends over the run of text, across its `From ` separators.
//!
//! Searches beyond the text run itself are charged to the run's shared
//! search budget so dense header-like data stays linear to scan.

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Email;

const EML: Format = Format::new(FileCategory::Text, "eml", "message/rfc822");
const MBOX: Format = Format::new(FileCategory::Text, "mbox", "application/mbox");
const MAX_HEADER: usize = 64 * 1024;
/// Most block-boundary "next message" checks per candidate.
const MAX_SPLIT_CHECKS: usize = 4096;
const LEAD: &[u8] = b"ABCDFMRSTXbdfmrstx";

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

/// Headers that only real messages carry (not, say, HTTP or a form).
const STRONG: &[&str] = &[
    "date",
    "message-id",
    "received",
    "mime-version",
    "return-path",
    "delivered-to",
];

fn is_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) || (0x20..0x7F).contains(&b) || b >= 0x80
}

/// What the header block says about the message.
#[derive(Debug, Default, PartialEq, Eq)]
struct Headers {
    mbox: bool,
    /// Top-level MIME boundary of a multipart message.
    boundary: Option<Vec<u8>>,
}

/// `From <sender> <date>` with a `hh:mm` time and a four-digit year.
fn mbox_separator_ok(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"From ") else {
        return false;
    };
    if line.len() < 20 || !line.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        return false;
    }
    let Some(sp) = rest.iter().position(|&b| b == b' ') else {
        return false;
    };
    let (sender, date) = (&rest[..sp], &rest[sp + 1..]);
    if sender.is_empty() {
        return false;
    }
    let time = date.windows(5).any(|w| {
        w[0].is_ascii_digit()
            && w[1].is_ascii_digit()
            && w[2] == b':'
            && w[3].is_ascii_digit()
            && w[4].is_ascii_digit()
    });
    let year = date
        .windows(4)
        .any(|w| w.iter().all(u8::is_ascii_digit) && matches!(w[0], b'1' | b'2'));
    time && year
}

/// Extracts `boundary=` from a `multipart/*` Content-Type value.
fn parse_boundary(value: &[u8]) -> Option<Vec<u8>> {
    let lower = value.to_ascii_lowercase();
    if !lower.trim_ascii_start().starts_with(b"multipart/") {
        return None;
    }
    let at = memchr::memmem::find(&lower, b"boundary=")? + 9;
    let raw = &value[at..];
    let b: Vec<u8> = if let Some(q) = raw.strip_prefix(b"\"") {
        q.iter().take_while(|&&c| c != b'"').copied().collect()
    } else {
        raw.iter()
            .take_while(|&&c| c != b';' && !c.is_ascii_whitespace())
            .copied()
            .collect()
    };
    (1..=70).contains(&b.len()).then_some(b)
}

/// Validates the header block.
fn headers_valid(h: &[u8]) -> Option<Headers> {
    let lines = h
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut out = Headers::default();
    let mut fields = 0;
    let mut has_from = false;
    let mut typical = 0;
    let mut strong = false;
    let mut first = true;
    let mut content_type: Option<Vec<u8>> = None;
    let mut in_content_type = false;
    for line in lines {
        if line.is_empty() {
            if let Some(ct) = &content_type {
                out.boundary = parse_boundary(ct);
            }
            return (fields >= 4 && has_from && typical >= 2 && strong).then_some(out);
        }
        if first && line.starts_with(b"From ") {
            if !mbox_separator_ok(line) {
                return None;
            }
            out.mbox = true;
            first = false;
            continue;
        }
        first = false;
        if line[0] == b' ' || line[0] == b'\t' {
            if fields == 0 {
                return None;
            }
            if in_content_type && let Some(ct) = content_type.as_mut() {
                ct.push(b' ');
                ct.extend_from_slice(line.trim_ascii());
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
        in_content_type = name == "content-type";
        if in_content_type && content_type.is_none() {
            content_type = Some(line[colon + 1..].trim_ascii().to_vec());
        }
        if name == "from" {
            has_from = true;
        } else if TYPICAL.contains(&name.as_str()) {
            typical += 1;
        }
        strong |= STRONG.contains(&name.as_str());
        fields += 1;
    }
    None
}

/// Cheap pre-check of the first bytes of a header block.
fn looks_like_header(head: &[u8]) -> bool {
    head.len() >= 32
        && LEAD.contains(&head[0])
        && head[..16].iter().all(|&b| (0x20..0x7F).contains(&b))
        && (head.starts_with(b"From ")
            || head[..32].contains(&b':') && head[..32].iter().all(|&b| is_text_byte(b)))
}

/// Parses the header section of a message starting at `rel`. `budgeted`
/// charges the read to the shared search budget.
fn message_at(src: &mut Src<'_>, rel: u64, budgeted: bool) -> Option<(Headers, u64)> {
    let want = if budgeted {
        let granted = src.take_budget(MAX_HEADER as u64);
        if granted < 64 {
            src.return_budget(granted);
            return None;
        }
        granted as usize
    } else {
        MAX_HEADER
    };
    let view = src.view(rel, want).to_vec();
    if budgeted {
        src.return_budget((want - view.len()) as u64);
    }
    let blank = find_blank(&view)?;
    if !view[..blank].iter().all(|&b| is_text_byte(b)) {
        return None;
    }
    let h = headers_valid(&view[..blank + 1])?;
    Some((h, blank as u64))
}

impl Detector for Email {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Email
    }

    fn lead(&self) -> Lead<'_> {
        // Probed only at block boundaries (see `aligned_only`), so the header
        // letters do not slow down unaligned scans.
        Lead::Bytes(LEAD)
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Text]
    }

    fn aligned_only(&self) -> bool {
        true
    }

    fn probe(&self, head: &[u8]) -> bool {
        looks_like_header(head)
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let (hdr, blank) = message_at(src, 0, false)?;
        let format = if hdr.mbox { MBOX } else { EML };
        let body = blank + 1;
        let (text_end, terminated, split) = scan_text(src, body, !hdr.mbox)?;
        let end = split.unwrap_or(text_end);
        if let Some(b) = &hdr.boundary
            && !hdr.mbox
            && let Some(close) = closing_delimiter(src, body, end, b)
        {
            return format.validated(close, Confidence::Medium);
        }
        if split.is_some() || terminated {
            format.validated(end, Confidence::Low)
        } else {
            format.partial(end)
        }
    }
}

/// Scans the run of text bytes from `from`. Returns `(end, ended_by_nul,
/// next_message)`, where `next_message` is the first block boundary (when
/// `split` is set) at which another message begins.
fn scan_text(src: &mut Src<'_>, from: u64, split: bool) -> Option<(u64, bool, Option<u64>)> {
    let limit = src.limit();
    let mut pos = from;
    let mut checks = 0usize;
    let mut candidates: Vec<u64> = Vec::new();
    loop {
        if src.cancelled() {
            return None;
        }
        let first_boundary = src.next_block_boundary(pos);
        let bs = src.block_size();
        let (stop, nul, len) = {
            let v = src.view(pos, WINDOW_SIZE);
            if v.is_empty() {
                return Some((pos, false, None));
            }
            let stop = v.iter().position(|&b| !is_text_byte(b));
            let run = stop.unwrap_or(v.len());
            if split && checks < MAX_SPLIT_CHECKS {
                candidates.clear();
                let mut a = first_boundary;
                while a < pos + run as u64 && checks + candidates.len() < MAX_SPLIT_CHECKS {
                    let i = (a - pos) as usize;
                    if i > 0 && v[i - 1] == b'\n' && LEAD.contains(&v[i]) {
                        candidates.push(a);
                    }
                    a += bs;
                }
            }
            (stop, stop.is_some_and(|i| v[i] == 0), v.len())
        };
        if split {
            let found = std::mem::take(&mut candidates);
            for a in &found {
                checks += 1;
                let head = src.view(*a, 64).to_vec();
                if looks_like_header(&head) && message_at(src, *a, true).is_some() {
                    return Some((*a, false, Some(*a)));
                }
            }
            candidates = found;
        }
        if let Some(i) = stop {
            return Some((pos + i as u64, nul, None));
        }
        pos += len as u64;
        if pos >= limit {
            return Some((limit, false, None));
        }
    }
}

/// End of the line holding the closing delimiter `--boundary--` in
/// `[from, to)`, charged to the search budget.
fn closing_delimiter(src: &mut Src<'_>, from: u64, to: u64, boundary: &[u8]) -> Option<u64> {
    let mut needle = b"\n--".to_vec();
    needle.extend_from_slice(boundary);
    needle.extend_from_slice(b"--");
    let at = src.find_budgeted(from.saturating_sub(1), to, &needle)?;
    let mut end = at + needle.len() as u64;
    // Include trailing whitespace and the line break.
    for _ in 0..8 {
        match src.u8(end) {
            Some(b' ' | b'\t' | b'\r') if end < to => end += 1,
            Some(b'\n') if end < to => return Some(end + 1),
            _ => break,
        }
    }
    Some(end)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    const EML_TEXT: &[u8] = b"Return-Path: <alice@example.com>\r\n\
Received: from mail.example.com by mx.example.org;\r\n\
\tMon, 1 Jan 2024 10:00:00 +0000\r\n\
From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.org>\r\n\
Subject: Holiday photos\r\n\
Date: Mon, 1 Jan 2024 10:00:00 +0000\r\n\
Message-ID: <1234@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hi Bob,\r\n\r\nThe photos are back.\r\n";

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Email.detect(&head, src))
    }

    #[test]
    fn plain_message_ends_at_nul() {
        let mut disk = EML_TEXT.to_vec();
        disk.resize(8192, 0);
        let d = detect(&disk).unwrap();
        assert_eq!((d.extension, d.size), ("eml", EML_TEXT.len() as u64));
        assert!(d.size_validated);
    }

    #[test]
    fn multipart_ends_after_the_closing_boundary() {
        let mut m = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\nDate: Tue, 2 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n\tboundary=\"=_part_42\"\r\n\r\n".to_vec();
        m.extend_from_slice(b"--=_part_42\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
        m.extend_from_slice(b"--=_part_42\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n");
        m.extend_from_slice(b"--=_part_42--\r\n");
        let len = m.len() as u64;
        // Unrelated text directly after the message.
        m.extend_from_slice(b"some other text file that follows without a gap\n");
        m.resize(8192, 0);
        let d = detect(&m).unwrap();
        assert_eq!(d.size, len);
        assert_eq!(d.confidence, Confidence::Medium);
        assert!(d.size_validated);
    }

    #[test]
    fn next_message_on_a_block_boundary_ends_the_first() {
        let mut disk = EML_TEXT.to_vec();
        while disk.len() < 4096 {
            disk.extend_from_slice(b"more body text\r\n");
        }
        disk.truncate(4094);
        disk.extend_from_slice(b"\r\n");
        disk.extend_from_slice(EML_TEXT);
        disk.resize(12288, 0);
        let d = detect(&disk).unwrap();
        assert_eq!((d.extension, d.size), ("eml", 4096));
        assert!(d.size_validated);
    }

    #[test]
    fn strict_guards() {
        // No strong header: an HTTP-like or form-like block.
        let weak = b"From: a\r\nTo: b\r\nSubject: c\r\nCc: d\r\nContent-Type: text/plain\r\n\r\nbody\r\n\0";
        assert!(detect(weak).is_none());
        // mbox separator without a date.
        let mut bad = b"From alice@example.com yesterday-ish\n".to_vec();
        bad.extend(EML_TEXT.iter().filter(|&&b| b != b'\r'));
        bad.push(0);
        assert!(detect(&bad).is_none());
        let mut good = b"From alice@example.com Mon Jan  1 10:00:00 2024\n".to_vec();
        good.extend(EML_TEXT.iter().filter(|&&b| b != b'\r'));
        let len = good.len() as u64;
        good.push(0);
        let d = detect(&good).unwrap();
        assert_eq!((d.extension, d.size), ("mbox", len));
    }

    #[test]
    fn boundary_parsing() {
        assert_eq!(
            parse_boundary(b"multipart/alternative; boundary=abc123; charset=x"),
            Some(b"abc123".to_vec())
        );
        assert_eq!(
            parse_boundary(b"Multipart/Mixed; BOUNDARY=\"a b\""),
            Some(b"a b".to_vec())
        );
        assert_eq!(parse_boundary(b"text/plain; boundary=abc"), None);
    }
}
