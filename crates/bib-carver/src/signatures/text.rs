//! Low-priority UTF-8 text heuristic.
//!
//! Only probes block-aligned positions. A hit is a run of valid UTF-8 with no
//! control characters other than common whitespace, at least
//! [`MIN_TEXT_LEN`] bytes long. A run that ends at a NUL byte (the zeroed
//! slack of a file's last block) is size-validated; a run that ends at binary
//! data or the size limit is not. Every text hit is [`Confidence::Low`].

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Text;

const MIN_TEXT_LEN: u64 = 64;
const SNIFF_LEN: usize = 4096;

fn is_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) || (0x20..0x7F).contains(&b) || b >= 0x80
}

impl Detector for Text {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Text
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Any
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Text]
    }

    fn aligned_only(&self) -> bool {
        true
    }

    fn probe(&self, head: &[u8]) -> bool {
        let Some(sample) = head.get(..MIN_TEXT_LEN as usize) else {
            return false;
        };
        let first = sample[0];
        if !(first.is_ascii_graphic() || first.is_ascii_whitespace() || first == 0xEF) {
            return false;
        }
        if !sample.iter().all(|&b| is_text_byte(b)) {
            return false;
        }
        match std::str::from_utf8(sample) {
            Ok(_) => true,
            Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 >= sample.len(),
        }
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        // `probe` already checked the head; the walk below re-checks every
        // byte (from the start) in a single UTF-8 pass, so only the cheap
        // first-byte test is repeated here.
        let first = *head.first()?;
        if !(first.is_ascii_graphic() || first.is_ascii_whitespace() || first == 0xEF) {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        // The classification sniff is copied from the first view instead of
        // being read again afterwards.
        let mut sniff: Vec<u8> = Vec::new();
        let (end, terminated) = loop {
            if src.cancelled() {
                return None;
            }
            let v = src.view(pos, WINDOW_SIZE);
            if v.is_empty() {
                break (pos, false);
            }
            // Views may overlap (a character split at a view edge is
            // re-read), so append only the bytes past what is held.
            let have = sniff.len() as u64;
            if have < SNIFF_LEN as u64 && have >= pos && have < pos + v.len() as u64 {
                let from = (have - pos) as usize;
                let take = (SNIFF_LEN - sniff.len()).min(v.len() - from);
                sniff.extend_from_slice(&v[from..from + take]);
            }
            let stop = v.iter().position(|&b| !is_text_byte(b)).unwrap_or(v.len());
            match std::str::from_utf8(&v[..stop]) {
                Ok(_) if stop < v.len() => break (pos + stop as u64, v[stop] == 0),
                Ok(_) => pos += stop as u64,
                Err(e) if e.error_len().is_none() && stop == v.len() && e.valid_up_to() > 0 => {
                    // A multi-byte character crosses the view boundary.
                    pos += e.valid_up_to() as u64;
                }
                Err(e) => break (pos + e.valid_up_to() as u64, false),
            }
        };
        if end < MIN_TEXT_LEN {
            return None;
        }
        sniff.truncate((end as usize).min(SNIFF_LEN));
        let format = classify(&sniff);
        if terminated && end < limit {
            Some(Detection {
                category: format.category,
                extension: format.extension,
                mime: format.mime,
                size: end,
                confidence: Confidence::Low,
                size_validated: true,
            })
        } else {
            format.partial(end)
        }
    }
}

fn classify(sniff: &[u8]) -> Format {
    let text = String::from_utf8_lossy(sniff);
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let lower = t.get(..t.len().min(256)).unwrap_or("").to_ascii_lowercase();
    let f = |ext, mime| Format::new(FileCategory::Text, ext, mime);
    if t.starts_with("<?xml") {
        if t.contains("<plist") {
            return f("plist", "application/x-plist");
        }
        if t.contains("<svg") {
            return f("svg", "image/svg+xml");
        }
        return f("xml", "application/xml");
    }
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return f("html", "text/html");
    }
    if t.starts_with("<svg") {
        return f("svg", "image/svg+xml");
    }
    if t.starts_with('{') || t.starts_with('[') {
        let inner = t[1..].trim_start();
        if inner.starts_with('"')
            || inner.starts_with('{')
            || inner.starts_with('[')
            || inner.starts_with('}')
            || inner.starts_with(']')
        {
            return f("json", "application/json");
        }
    }
    if t.starts_with("BEGIN:VCARD") {
        return f("vcf", "text/vcard");
    }
    if t.starts_with("BEGIN:VCALENDAR") {
        return f("ics", "text/calendar");
    }
    if t.starts_with("#!") {
        if t.lines().next().is_some_and(|l| l.contains("python")) {
            return f("py", "text/x-python");
        }
        return f("sh", "text/x-shellscript");
    }
    if t.contains("#include") {
        return f("c", "text/x-c");
    }
    if t.contains("fn ") && (t.contains("let ") || t.contains("use ")) {
        return f("rs", "text/x-rust");
    }
    if t.contains("import Foundation") || t.contains("import SwiftUI") {
        return f("swift", "text/x-swift");
    }
    if t.contains("def ") && (t.contains("import ") || t.contains("self")) {
        return f("py", "text/x-python");
    }
    if t.starts_with("package ") && t.contains("func ") {
        return f("go", "text/x-go");
    }
    if t.contains("function ") || t.contains("const ") && t.contains("=>") {
        return f("js", "text/javascript");
    }
    let markdown = t.lines().take(64).any(|l| {
        l.starts_with("# ") || l.starts_with("## ") || l.starts_with("```") || l.starts_with("- [")
    });
    if markdown {
        return f("md", "text/markdown");
    }
    f("txt", "text/plain")
}
