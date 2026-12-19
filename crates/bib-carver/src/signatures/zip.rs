//! ZIP and ZIP-based documents.
//!
//! Local file headers are walked by their compressed sizes (entries with data
//! descriptors are measured by locating the matching descriptor), then the
//! central directory and End of Central Directory record (including ZIP64)
//! give the exact archive end. Entry names classify OOXML, iWork, EPUB, ODF,
//! Procreate, Sketch, JAR and APK packages.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Zip;

const LOCAL: [u8; 4] = *b"PK\x03\x04";
const CENTRAL: [u8; 4] = *b"PK\x01\x02";
const EOCD: [u8; 4] = *b"PK\x05\x06";
const ZIP64_EOCD: [u8; 4] = *b"PK\x06\x06";
const ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";
const DATA_DESCRIPTOR: [u8; 4] = *b"PK\x07\x08";
const DIGITAL_SIGNATURE: [u8; 4] = *b"PK\x05\x05";

const MAX_NAMES: usize = 4096;
/// Most local headers walked in one archive.
const MAX_LOCAL_ENTRIES: u64 = 4 << 20;
const MAX_NAME_LEN: usize = 1024;

const ZIP: Format = Format::new(FileCategory::Archive, "zip", "application/zip");
const DOCX: Format = Format::new(
    FileCategory::Document,
    "docx",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
);
const XLSX: Format = Format::new(
    FileCategory::Document,
    "xlsx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
);
const PPTX: Format = Format::new(
    FileCategory::Document,
    "pptx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
);
const PAGES: Format = Format::new(
    FileCategory::Document,
    "pages",
    "application/vnd.apple.pages",
);
const NUMBERS: Format = Format::new(
    FileCategory::Document,
    "numbers",
    "application/vnd.apple.numbers",
);
const KEY: Format = Format::new(
    FileCategory::Document,
    "key",
    "application/vnd.apple.keynote",
);
const EPUB: Format = Format::new(FileCategory::Document, "epub", "application/epub+zip");
const ODT: Format = Format::new(
    FileCategory::Document,
    "odt",
    "application/vnd.oasis.opendocument.text",
);
const ODS: Format = Format::new(
    FileCategory::Document,
    "ods",
    "application/vnd.oasis.opendocument.spreadsheet",
);
const ODP: Format = Format::new(
    FileCategory::Document,
    "odp",
    "application/vnd.oasis.opendocument.presentation",
);
const ODG: Format = Format::new(
    FileCategory::Document,
    "odg",
    "application/vnd.oasis.opendocument.graphics",
);
const PROCREATE: Format = Format::new(FileCategory::Photo, "procreate", "application/x-procreate");
const SKETCH: Format = Format::new(FileCategory::Document, "sketch", "application/x-sketch");
const JAR: Format = Format::new(FileCategory::Archive, "jar", "application/java-archive");
const APK: Format = Format::new(
    FileCategory::Archive,
    "apk",
    "application/vnd.android.package-archive",
);

fn valid_method(method: u16) -> bool {
    matches!(
        method,
        0..=6 | 8 | 9 | 10 | 12 | 14 | 18 | 19 | 93 | 94 | 95 | 96 | 97 | 98 | 99
    )
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_LEN && !name.iter().any(|&b| b < 0x20)
}

#[derive(Default)]
struct Scan {
    names: Vec<String>,
    mimetype: Option<Vec<u8>>,
}

impl Scan {
    fn add_name(&mut self, name: &[u8]) {
        if self.names.len() < MAX_NAMES {
            self.names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
}

enum LocalEnd {
    /// Local entries ended at a central-directory-type record.
    Central(u64),
    /// Data ran out or became invalid at this position.
    Stopped(u64),
}

impl Detector for Zip {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Zip
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"P")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[
            FileCategory::Document,
            FileCategory::Archive,
            FileCategory::Photo,
        ]
    }

    fn probe(&self, head: &[u8]) -> bool {
        if head.len() < 30 || head[..4] != LOCAL {
            return false;
        }
        let version = le16(&head[4..6]);
        let method = le16(&head[8..10]);
        let name_len = le16(&head[26..28]) as usize;
        version & 0xFF <= 63 && valid_method(method) && (1..=MAX_NAME_LEN).contains(&name_len)
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 30 || head[..4] != LOCAL {
            return None;
        }
        let version = le16(&head[4..6]);
        let method = le16(&head[8..10]);
        let name_len = le16(&head[26..28]) as usize;
        if version & 0xFF > 63 || !valid_method(method) || name_len == 0 || name_len > MAX_NAME_LEN
        {
            return None;
        }
        let mut scan = Scan::default();
        let local_end = walk_local(src, &mut scan)?;
        let limit = src.limit();
        match local_end {
            LocalEnd::Central(cd_start) => match parse_central(src, cd_start, &mut scan) {
                Some((end, consistent)) => {
                    let format = classify(&scan);
                    if end > limit {
                        return format.partial(limit);
                    }
                    let conf = if consistent {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    format.validated(end, conf)
                }
                None if src.cancelled() => None,
                None => classify(&scan).partial(cd_start),
            },
            LocalEnd::Stopped(at) => {
                if scan.names.is_empty() {
                    return None;
                }
                classify(&scan).partial(at.min(limit))
            }
        }
    }
}

fn walk_local(src: &mut Src<'_>, scan: &mut Scan) -> Option<LocalEnd> {
    let limit = src.limit();
    let mut pos = 0u64;
    let mut entries = 0u64;
    loop {
        if src.cancelled() {
            return None;
        }
        let Some(sig) = src.array::<4>(pos) else {
            return Some(LocalEnd::Stopped(pos.min(limit)));
        };
        if sig != LOCAL {
            return Some(
                if entries > 0 && [CENTRAL, DIGITAL_SIGNATURE, ZIP64_EOCD, EOCD].contains(&sig) {
                    LocalEnd::Central(pos)
                } else {
                    LocalEnd::Stopped(pos)
                },
            );
        }
        let Some(h) = src.array::<30>(pos) else {
            return Some(LocalEnd::Stopped(limit));
        };
        let version = le16(&h[4..6]);
        let flags = le16(&h[6..8]);
        let method = le16(&h[8..10]);
        let mut csize = u64::from(le32(&h[18..22]));
        let usize_ = le32(&h[22..26]);
        let name_len = le16(&h[26..28]) as u64;
        let extra_len = le16(&h[28..30]) as u64;
        if version & 0xFF > 63 || !valid_method(method) {
            return Some(LocalEnd::Stopped(pos));
        }
        let Some(name) = src.bytes(pos + 30, name_len as usize) else {
            return Some(LocalEnd::Stopped(limit));
        };
        if !valid_name(&name) {
            return Some(LocalEnd::Stopped(pos));
        }
        let Some(extra) = src.bytes(pos + 30 + name_len, extra_len as usize) else {
            return Some(LocalEnd::Stopped(limit));
        };
        let zip64 = zip64_sizes(&extra);
        if let Some((_, c)) = zip64
            && (csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF)
        {
            csize = c;
        }
        let data_start = pos + 30 + name_len + extra_len;
        if entries == 0 && name == b"mimetype" && method == 0 && csize <= 128 {
            scan.mimetype = src.bytes(data_start, csize as usize);
        }
        scan.add_name(&name);
        entries += 1;

        let has_descriptor = flags & 0x0008 != 0;
        let next = if has_descriptor && csize == 0 {
            match find_descriptor_end(src, data_start, zip64.is_some()) {
                Some(end) => end,
                None => return Some(LocalEnd::Stopped(if src.cancelled() { 0 } else { limit })),
            }
        } else {
            // A crafted ZIP64 size can be anything up to `u64::MAX`: an
            // overflowing end is a member running past the data.
            let Some(mut end) = data_start.checked_add(csize) else {
                return Some(LocalEnd::Stopped(limit));
            };
            if has_descriptor && end <= limit {
                let body = if zip64.is_some() { 20 } else { 12 };
                end += if src.array::<4>(end) == Some(DATA_DESCRIPTOR) {
                    4 + body
                } else {
                    body
                };
            }
            end
        };
        if next > limit {
            return Some(LocalEnd::Stopped(limit));
        }
        // Every member advances the walk (the header alone is 30 bytes), so
        // the loop is bounded by the data; refuse anything else outright.
        if next <= pos || entries > MAX_LOCAL_ENTRIES {
            return Some(LocalEnd::Stopped(pos));
        }
        pos = next;
    }
}

/// ZIP64 extended information extra field in a local header:
/// `(uncompressed, compressed)` sizes.
fn zip64_sizes(extra: &[u8]) -> Option<(u64, u64)> {
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = le16(&extra[i..i + 2]);
        let len = le16(&extra[i + 2..i + 4]) as usize;
        let body = extra.get(i + 4..i + 4 + len)?;
        if id == 0x0001 {
            if body.len() < 16 {
                return None;
            }
            let u = u64::from_le_bytes(body[0..8].try_into().ok()?);
            let c = u64::from_le_bytes(body[8..16].try_into().ok()?);
            return Some((u, c));
        }
        i += 4 + len;
    }
    None
}

/// Finds the end of an entry whose sizes are only in its data descriptor.
fn find_descriptor_end(src: &mut Src<'_>, data_start: u64, zip64: bool) -> Option<u64> {
    let limit = src.limit();
    let size_len: u64 = if zip64 { 8 } else { 4 };
    let body = 4 + 2 * size_len;
    let mut from = data_start;
    loop {
        let p = src.find_budgeted(from, limit, b"PK")?;
        let sig = src.array::<4>(p)?;
        let read_size = |src: &mut Src<'_>, at: u64| -> Option<u64> {
            if zip64 {
                src.le64(at)
            } else {
                src.le32(at).map(u64::from)
            }
        };
        if sig == DATA_DESCRIPTOR {
            if read_size(src, p + 8).and_then(|c| data_start.checked_add(c)) == Some(p) {
                return Some(p + 4 + body);
            }
        } else if (sig == LOCAL || sig == CENTRAL)
            && p >= data_start + body
            && read_size(src, p - body + 4).and_then(|c| data_start.checked_add(c))
                == Some(p - body)
        {
            return Some(p);
        }
        from = p + 1;
    }
}

/// Parses the central directory and EOCD. Returns `(end, consistent)`.
fn parse_central(src: &mut Src<'_>, cd_start: u64, scan: &mut Scan) -> Option<(u64, bool)> {
    let mut pos = cd_start;
    let mut cd_entries = 0u64;
    let mut cd_end = cd_start;
    let mut central_names = Vec::new();
    loop {
        if src.cancelled() {
            return None;
        }
        let sig = src.array::<4>(pos)?;
        match sig {
            CENTRAL => {
                let h = src.array::<46>(pos)?;
                let n = le16(&h[28..30]) as u64;
                let x = le16(&h[30..32]) as u64;
                let c = le16(&h[32..34]) as u64;
                if central_names.len() < MAX_NAMES {
                    let name = src.bytes(pos + 46, n as usize)?;
                    if !valid_name(&name) {
                        return None;
                    }
                    central_names.push(name);
                }
                pos += 46 + n + x + c;
                cd_entries += 1;
                cd_end = pos;
            }
            DIGITAL_SIGNATURE => {
                pos += 6 + u64::from(src.le16(pos + 4)?);
                cd_end = pos;
            }
            ZIP64_EOCD => {
                let rec_len = 12u64.checked_add(src.le64(pos + 4)?)?;
                pos = pos.checked_add(rec_len)?;
                if pos > src.limit() {
                    return None;
                }
            }
            ZIP64_LOCATOR => pos += 20,
            EOCD => {
                let e = src.array::<22>(pos)?;
                let total = le16(&e[10..12]);
                let cd_size = le32(&e[12..16]);
                let cd_offset = le32(&e[16..20]);
                let comment = u64::from(le16(&e[20..22]));
                let consistent = (total == 0xFFFF || u64::from(total) == cd_entries & 0xFFFF)
                    && (cd_size == u32::MAX || u64::from(cd_size) == cd_end - cd_start)
                    && (cd_offset == u32::MAX || u64::from(cd_offset) == cd_start);
                if cd_entries > 0 {
                    scan.names.clear();
                    for n in central_names {
                        scan.add_name(&n);
                    }
                }
                return Some((pos + 22 + comment, consistent));
            }
            _ => return None,
        }
    }
}

fn classify(scan: &Scan) -> Format {
    if let Some(m) = &scan.mimetype {
        let m = String::from_utf8_lossy(m);
        match m.trim() {
            "application/epub+zip" => return EPUB,
            "application/vnd.oasis.opendocument.text" => return ODT,
            "application/vnd.oasis.opendocument.spreadsheet" => return ODS,
            "application/vnd.oasis.opendocument.presentation" => return ODP,
            "application/vnd.oasis.opendocument.graphics" => return ODG,
            _ => {}
        }
    }
    let names = &scan.names;
    let has = |prefix: &str| names.iter().any(|n| n.starts_with(prefix));
    let exact = |name: &str| names.iter().any(|n| n == name);
    // Procreate: an NSKeyedArchiver `Document.archive` at the root, beside
    // per-layer UUID folders and a QuickLook thumbnail.
    if exact("Document.archive") {
        return PROCREATE;
    }
    // Sketch 43+: JSON documents with a `pages/` folder.
    if exact("document.json") && (exact("meta.json") || has("pages/")) {
        return SKETCH;
    }
    let ooxml = exact("[Content_Types].xml");
    if has("word/") && (ooxml || exact("word/document.xml")) {
        return DOCX;
    }
    if has("xl/") && (ooxml || exact("xl/workbook.xml")) {
        return XLSX;
    }
    if has("ppt/") && (ooxml || exact("ppt/presentation.xml")) {
        return PPTX;
    }
    if has("word/") {
        return DOCX;
    }
    if has("xl/") {
        return XLSX;
    }
    if has("ppt/") {
        return PPTX;
    }
    if has("Index/") && names.iter().any(|n| n.ends_with(".iwa")) {
        if has("Index/Slide") || has("Index/MasterSlide") {
            return KEY;
        }
        if has("Index/CalculationEngine") || has("Index/Tables/") {
            return NUMBERS;
        }
        return PAGES;
    }
    if has("AndroidManifest.xml") && has("classes") {
        return APK;
    }
    if has("META-INF/MANIFEST.MF") {
        return JAR;
    }
    ZIP
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(names: &[&str], mimetype: Option<&[u8]>) -> Scan {
        Scan {
            names: names.iter().map(|n| n.to_string()).collect(),
            mimetype: mimetype.map(<[u8]>::to_vec),
        }
    }

    #[test]
    fn classifies_creative_and_office_packages() {
        type ZipCase<'a> = (&'a [&'a str], Option<&'a [u8]>, &'a str);
        let cases: &[ZipCase<'_>] = &[
            (
                &[
                    "Document.archive",
                    "QuickLook/Thumbnail.png",
                    "8E1F/0~0.chunk",
                ],
                None,
                "procreate",
            ),
            (
                &[
                    "document.json",
                    "meta.json",
                    "pages/A1.json",
                    "previews/preview.png",
                ],
                None,
                "sketch",
            ),
            (
                &["[Content_Types].xml", "_rels/.rels", "word/document.xml"],
                None,
                "docx",
            ),
            (
                &[
                    "[Content_Types].xml",
                    "xl/workbook.xml",
                    "xl/worksheets/sheet1.xml",
                ],
                None,
                "xlsx",
            ),
            (
                &["[Content_Types].xml", "ppt/presentation.xml"],
                None,
                "pptx",
            ),
            (
                &["mimetype", "content.xml"],
                Some(b"application/vnd.oasis.opendocument.text"),
                "odt",
            ),
            (
                &["mimetype"],
                Some(b"application/vnd.oasis.opendocument.spreadsheet"),
                "ods",
            ),
            (
                &["mimetype"],
                Some(b"application/vnd.oasis.opendocument.presentation"),
                "odp",
            ),
            (
                &["mimetype"],
                Some(b"application/vnd.oasis.opendocument.graphics"),
                "odg",
            ),
            (
                &["mimetype", "OEBPS/content.opf"],
                Some(b"application/epub+zip"),
                "epub",
            ),
            (&["readme.txt"], None, "zip"),
        ];
        for (names, mime, ext) in cases {
            assert_eq!(classify(&scan(names, *mime)).extension, *ext, "{names:?}");
        }
        assert_eq!(
            classify(&scan(&["Document.archive"], None)).category,
            FileCategory::Photo
        );
    }

    /// A local header whose ZIP64 compressed size makes `data_start + size`
    /// wrap around (it used to loop forever in release builds).
    fn zip64_wrapping(csize: u64) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&LOCAL);
        d.extend_from_slice(&45u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&[0u8; 8]);
        d.extend_from_slice(&u32::MAX.to_le_bytes());
        d.extend_from_slice(&u32::MAX.to_le_bytes());
        d.extend_from_slice(&5u16.to_le_bytes());
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(b"a.txt");
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&16u16.to_le_bytes());
        d.extend_from_slice(&5u64.to_le_bytes());
        d.extend_from_slice(&csize.to_le_bytes());
        d.extend_from_slice(b"hello");
        d.resize(8192, 0);
        d
    }

    #[test]
    fn zip64_size_overflow_terminates() {
        use crate::source::testing::with_src;
        // data_start is 55: these wrap to 0, to 14, and to just past the header.
        for csize in [u64::MAX - 54, u64::MAX - 40, u64::MAX - 4, u64::MAX] {
            let d = zip64_wrapping(csize);
            let head = d[..64].to_vec();
            let r = with_src(&d, 0, u64::MAX, 0, |src| Zip.detect(&head, src));
            if let Some(hit) = r {
                assert!(!hit.size_validated);
                assert!(hit.size <= d.len() as u64);
            }
        }
    }

    /// A minimal ZIP whose central directory is followed by a ZIP64 EOCD record
    /// with an attacker-controlled `size_of_zip64_eocd` that overflows `12 + size`.
    #[test]
    fn zip64_eocd_size_overflow_terminates() {
        use crate::source::testing::with_src;

        for z64_size in [u64::MAX - 11, u64::MAX - 10, u64::MAX - 1, u64::MAX] {
            let mut d = Vec::new();
            // Local file header for "a.txt" containing "hello".
            d.extend_from_slice(&LOCAL);
            d.extend_from_slice(&20u16.to_le_bytes()); // version needed
            d.extend_from_slice(&0u16.to_le_bytes()); // flags
            d.extend_from_slice(&0u16.to_le_bytes()); // method: store
            d.extend_from_slice(&[0u8; 8]); // time, date, crc
            d.extend_from_slice(&5u32.to_le_bytes()); // compressed size
            d.extend_from_slice(&5u32.to_le_bytes()); // uncompressed size
            d.extend_from_slice(&5u16.to_le_bytes()); // name len
            d.extend_from_slice(&0u16.to_le_bytes()); // extra len
            d.extend_from_slice(b"a.txt");
            d.extend_from_slice(b"hello");

            // Central directory header for "a.txt".
            d.extend_from_slice(&CENTRAL);
            d.extend_from_slice(&20u16.to_le_bytes()); // version made by
            d.extend_from_slice(&20u16.to_le_bytes()); // version needed
            d.extend_from_slice(&0u16.to_le_bytes()); // flags
            d.extend_from_slice(&0u16.to_le_bytes()); // method
            d.extend_from_slice(&[0u8; 8]); // time, date, crc
            d.extend_from_slice(&5u32.to_le_bytes()); // csize
            d.extend_from_slice(&5u32.to_le_bytes()); // usize
            d.extend_from_slice(&5u16.to_le_bytes()); // name len
            d.extend_from_slice(&0u16.to_le_bytes()); // extra len
            d.extend_from_slice(&0u16.to_le_bytes()); // comment len
            d.extend_from_slice(&[0u8; 12]); // disk, attrs, local offset
            d.extend_from_slice(b"a.txt");

            // Hostile ZIP64 EOCD record.
            d.extend_from_slice(&ZIP64_EOCD);
            d.extend_from_slice(&z64_size.to_le_bytes());
            d.extend_from_slice(&[0u8; 64]);

            let head = d[..64].to_vec();
            let r = with_src(&d, 0, u64::MAX, 0, |src| Zip.detect(&head, src));
            if let Some(hit) = r {
                assert!(!hit.size_validated);
                assert!(hit.size <= d.len() as u64);
            }
        }
    }
}
