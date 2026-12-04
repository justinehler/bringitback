//! List the contents of ZIP-based and TAR archives without extracting them.
//!
//! [`peek_archive`] reads only metadata: the ZIP central directory (or, when
//! the end of a carved ZIP is missing, the chain of local file headers) and
//! the USTAR/GNU/PAX headers of a TAR stream, optionally inside gzip. It is
//! meant for previewing carved or recovered archives in a UI.

use std::fmt;
use std::io;

use memchr::memmem;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::reader::ReadAt;
use crate::util::{le16_at, le32_at, le64_at, read_exact_vec, read_upto_vec};

/// The kind of archive (or ZIP-based document) that was peeked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveKind {
    /// A generic ZIP archive.
    Zip,
    /// Word document (OOXML).
    Docx,
    /// Excel workbook (OOXML).
    Xlsx,
    /// PowerPoint presentation (OOXML).
    Pptx,
    /// Apple Pages document (iWork ZIP package).
    Pages,
    /// Apple Numbers spreadsheet (iWork ZIP package).
    Numbers,
    /// Apple Keynote presentation (iWork ZIP package).
    Keynote,
    /// EPUB e-book.
    Epub,
    /// Uncompressed TAR.
    Tar,
    /// Gzip-compressed TAR.
    TarGz,
}

impl ArchiveKind {
    /// Conventional file extension, without the dot.
    pub const fn extension(self) -> &'static str {
        match self {
            ArchiveKind::Zip => "zip",
            ArchiveKind::Docx => "docx",
            ArchiveKind::Xlsx => "xlsx",
            ArchiveKind::Pptx => "pptx",
            ArchiveKind::Pages => "pages",
            ArchiveKind::Numbers => "numbers",
            ArchiveKind::Keynote => "key",
            ArchiveKind::Epub => "epub",
            ArchiveKind::Tar => "tar",
            ArchiveKind::TarGz => "tar.gz",
        }
    }
}

/// One archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Path inside the archive, `/`-separated.
    pub name: String,
    /// Uncompressed size in bytes.
    pub uncompressed_size: u64,
    /// Stored (compressed) size in bytes. Equal to the uncompressed size for
    /// TAR members.
    pub compressed_size: u64,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Offset of the entry's header: the ZIP local file header relative to
    /// the start of the source, or the TAR header in the (decompressed) TAR
    /// stream.
    pub header_offset: u64,
    /// ZIP compression method (0 stored, 8 deflate, ...); `None` for TAR.
    pub compression_method: Option<u16>,
}

/// The listing produced by [`peek_archive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSummary {
    /// Detected archive kind.
    pub kind: ArchiveKind,
    /// Listed entries, at most `max_entries`.
    pub entries: Vec<ArchiveEntry>,
    /// Entries seen in total (may exceed `entries.len()` when truncated).
    pub total_entries: u64,
    /// The listing was cut off at `max_entries`.
    pub truncated: bool,
    /// The ZIP listing was rebuilt from local file headers because the
    /// central directory is missing or damaged.
    pub recovered_from_local_headers: bool,
}

impl ArchiveSummary {
    /// Sum of the listed entries' uncompressed sizes.
    pub fn total_uncompressed_size(&self) -> u64 {
        self.entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.uncompressed_size))
    }
}

/// Why an archive could not be listed.
#[derive(Debug)]
pub enum PeekError {
    /// The source could not be read.
    Io(io::Error),
    /// The source does not start with a supported archive signature.
    NotAnArchive,
    /// The archive is recognised but too damaged to list.
    Corrupt(&'static str),
}

impl fmt::Display for PeekError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeekError::Io(e) => write!(f, "archive read failed: {e}"),
            PeekError::NotAnArchive => f.write_str("not a supported archive"),
            PeekError::Corrupt(why) => write!(f, "corrupt archive: {why}"),
        }
    }
}

impl std::error::Error for PeekError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PeekError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PeekError {
    fn from(e: io::Error) -> Self {
        PeekError::Io(e)
    }
}

const LFH_SIG: &[u8; 4] = b"PK\x03\x04";
const CDH_SIG: &[u8; 4] = b"PK\x01\x02";
const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const EOCD64_SIG: &[u8; 4] = b"PK\x06\x06";
const EOCD64_LOC_SIG: &[u8; 4] = b"PK\x06\x07";
const DD_SIG: &[u8; 4] = b"PK\x07\x08";
/// Cap on names examined for kind detection beyond `max_entries`.
const KIND_SCAN_LIMIT: u64 = 200_000;

/// Lists the entries of the archive at the start of `reader` (ZIP, OOXML,
/// iWork, EPUB, TAR or gzip-compressed TAR) without extracting anything.
///
/// # Errors
///
/// [`PeekError::NotAnArchive`] when no supported signature is present,
/// [`PeekError::Corrupt`] when the structure cannot be listed at all, and
/// [`PeekError::Io`] when the source cannot be read.
pub fn peek_archive(reader: &dyn ReadAt, max_entries: usize) -> Result<ArchiveSummary, PeekError> {
    let head = read_upto_vec(reader, 0, 512);
    if head.len() >= 4 && (&head[..4] == LFH_SIG || &head[..4] == b"PK\x05\x06") {
        return peek_zip(reader, max_entries);
    }
    if head.len() >= 3 && head[..3] == [0x1f, 0x8b, 0x08] {
        let mut gz = GzSource::new(reader)?;
        let mut summary = peek_tar(&mut gz, max_entries)?;
        summary.kind = ArchiveKind::TarGz;
        return Ok(summary);
    }
    if head.len() == 512 && tar_header_valid(&head) {
        let mut src = PlainSource { reader, pos: 0 };
        return peek_tar(&mut src, max_entries);
    }
    Err(PeekError::NotAnArchive)
}

// ---------------------------------------------------------------- ZIP ----

/// Classifies ZIP-based documents by their member names.
#[derive(Default)]
struct KindSniffer {
    content_types: bool,
    word: bool,
    xl: bool,
    ppt: bool,
    iwa_document: bool,
    calc_engine: bool,
    slides: bool,
    legacy_iwork: bool,
    epub_container: bool,
}

impl KindSniffer {
    fn see(&mut self, name: &str) {
        match name {
            "[Content_Types].xml" => self.content_types = true,
            "Index/Document.iwa" => self.iwa_document = true,
            "Index/CalculationEngine.iwa" => self.calc_engine = true,
            "META-INF/container.xml" => self.epub_container = true,
            "index.xml" | "index.xml.gz" | "QuickLook/Thumbnail.jpg" => self.legacy_iwork = true,
            _ => {}
        }
        if name.starts_with("word/") {
            self.word = true;
        } else if name.starts_with("xl/") {
            self.xl = true;
        } else if name.starts_with("ppt/") {
            self.ppt = true;
        } else if name.starts_with("Index/Slide") || name.starts_with("Index/MasterSlide") {
            self.slides = true;
        }
    }

    fn kind(&self, mimetype: Option<&[u8]>) -> ArchiveKind {
        if let Some(m) = mimetype {
            match m {
                b"application/epub+zip" => return ArchiveKind::Epub,
                b"application/vnd.apple.pages" => return ArchiveKind::Pages,
                b"application/vnd.apple.numbers" => return ArchiveKind::Numbers,
                b"application/vnd.apple.keynote" => return ArchiveKind::Keynote,
                _ => {}
            }
        }
        if self.content_types {
            if self.word {
                return ArchiveKind::Docx;
            }
            if self.xl {
                return ArchiveKind::Xlsx;
            }
            if self.ppt {
                return ArchiveKind::Pptx;
            }
        }
        if self.iwa_document {
            if self.calc_engine {
                return ArchiveKind::Numbers;
            }
            if self.slides {
                return ArchiveKind::Keynote;
            }
            return ArchiveKind::Pages;
        }
        if self.legacy_iwork {
            return ArchiveKind::Pages;
        }
        if self.epub_container && mimetype.is_none() {
            return ArchiveKind::Epub;
        }
        ArchiveKind::Zip
    }
}

fn decode_name(raw: &[u8], utf8_flag: bool) -> String {
    if utf8_flag || raw.is_ascii() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => raw.iter().map(|&b| cp437(b)).collect(),
    }
}

/// IBM code page 437, the legacy ZIP file name encoding.
fn cp437(b: u8) -> char {
    const HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
    if b < 0x80 {
        char::from(b)
    } else {
        HIGH.chars().nth(usize::from(b - 0x80)).unwrap_or('?')
    }
}

/// ZIP64 extended information extra field (header id 0x0001): replaces the
/// 32-bit fields that are saturated, in this order.
fn apply_zip64(extra: &[u8], usize_: &mut u64, csize: &mut u64, offset: Option<&mut u64>) {
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = le16_at(extra, i).unwrap_or(0);
        let len = usize::from(le16_at(extra, i + 2).unwrap_or(0));
        let body = extra.get(i + 4..i + 4 + len).unwrap_or(&[]);
        if id == 0x0001 {
            let mut p = 0;
            let mut take = |v: &mut u64| {
                if *v == 0xFFFF_FFFF
                    && let Some(x) = le64_at(body, p)
                {
                    *v = x;
                    p += 8;
                }
            };
            take(usize_);
            take(csize);
            if let Some(o) = offset {
                take(o);
            }
            return;
        }
        i += 4 + len;
    }
}

fn peek_zip(reader: &dyn ReadAt, max_entries: usize) -> Result<ArchiveSummary, PeekError> {
    if let Some(summary) = zip_from_central_directory(reader, max_entries)? {
        return Ok(summary);
    }
    zip_from_local_headers(reader, max_entries)
}

struct Eocd {
    cd_offset: u64,
    cd_size: u64,
    entries: u64,
    /// Where the central directory actually is in the source (corrects for
    /// prefixed data such as self-extractor stubs).
    cd_actual: u64,
}

fn find_eocd(reader: &dyn ReadAt) -> Option<Eocd> {
    let len = reader.len();
    let tail_len = len.min(65_557) as usize;
    let tail_start = len - tail_len as u64;
    let tail = read_upto_vec(reader, tail_start, tail_len);
    let pos = memmem::rfind(&tail, EOCD_SIG)?;
    let rec = tail.get(pos..pos + 22)?;
    let eocd_abs = tail_start + pos as u64;
    let mut entries = u64::from(le16_at(rec, 10)?);
    let mut cd_size = u64::from(le32_at(rec, 12)?);
    let mut cd_offset = u64::from(le32_at(rec, 16)?);
    let mut record_start = eocd_abs;
    // ZIP64: the locator sits immediately before the EOCD.
    if eocd_abs >= 20
        && let Some(loc) = read_exact_vec(reader, eocd_abs - 20, 20)
        && &loc[..4] == EOCD64_LOC_SIG
    {
        let z64_off = le64_at(&loc, 8)?;
        if let Some(z) = read_exact_vec(reader, z64_off, 56)
            && &z[..4] == EOCD64_SIG
        {
            entries = le64_at(&z, 32)?;
            cd_size = le64_at(&z, 40)?;
            cd_offset = le64_at(&z, 48)?;
            record_start = z64_off;
        } else if let Some(z) = eocd_abs
            .checked_sub(20 + 56)
            .and_then(|o| read_exact_vec(reader, o, 56))
            && &z[..4] == EOCD64_SIG
        {
            entries = le64_at(&z, 32)?;
            cd_size = le64_at(&z, 40)?;
            cd_offset = le64_at(&z, 48)?;
            record_start = eocd_abs - 76;
        }
    }
    let cd_actual = record_start.checked_sub(cd_size)?;
    Some(Eocd {
        cd_offset,
        cd_size,
        entries,
        cd_actual,
    })
}

fn zip_from_central_directory(
    reader: &dyn ReadAt,
    max_entries: usize,
) -> Result<Option<ArchiveSummary>, PeekError> {
    let Some(eocd) = find_eocd(reader) else {
        return Ok(None);
    };
    // Prefer the declared offset when it points at a central directory;
    // otherwise use the position implied by the EOCD location.
    let declared_ok = read_exact_vec(reader, eocd.cd_offset, 4).is_some_and(|s| &s[..] == CDH_SIG);
    let (cd_start, bias) = if declared_ok || eocd.entries == 0 {
        (eocd.cd_offset, 0i128)
    } else {
        (
            eocd.cd_actual,
            i128::from(eocd.cd_actual) - i128::from(eocd.cd_offset),
        )
    };
    if eocd.entries > 0 && !read_exact_vec(reader, cd_start, 4).is_some_and(|s| &s[..] == CDH_SIG) {
        return Ok(None);
    }
    let cd_size = eocd.cd_size.min(reader.len().saturating_sub(cd_start));
    const MAX_CD_READ: u64 = 16 << 20;
    if cd_size > 1 << 30 {
        return Err(PeekError::Corrupt("central directory is implausibly large"));
    }
    let cd = read_upto_vec(reader, cd_start, cd_size.min(MAX_CD_READ) as usize);
    let mut sniff = KindSniffer::default();
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut p = 0usize;
    while p + 46 <= cd.len() && &cd[p..p + 4] == CDH_SIG {
        let flags = le16_at(&cd, p + 8).unwrap_or(0);
        let method = le16_at(&cd, p + 10).unwrap_or(0);
        let mut csize = u64::from(le32_at(&cd, p + 20).unwrap_or(0));
        let mut usize_ = u64::from(le32_at(&cd, p + 24).unwrap_or(0));
        let nlen = usize::from(le16_at(&cd, p + 28).unwrap_or(0));
        let xlen = usize::from(le16_at(&cd, p + 30).unwrap_or(0));
        let clen = usize::from(le16_at(&cd, p + 32).unwrap_or(0));
        let ext_attr = le32_at(&cd, p + 38).unwrap_or(0);
        let mut lho = u64::from(le32_at(&cd, p + 42).unwrap_or(0));
        let Some(raw_name) = cd.get(p + 46..p + 46 + nlen) else {
            break;
        };
        let extra = cd.get(p + 46 + nlen..p + 46 + nlen + xlen).unwrap_or(&[]);
        apply_zip64(extra, &mut usize_, &mut csize, Some(&mut lho));
        let name = decode_name(raw_name, flags & 0x0800 != 0);
        total += 1;
        if total <= KIND_SCAN_LIMIT {
            sniff.see(&name);
        }
        if entries.len() < max_entries {
            let is_dir = name.ends_with('/') || (ext_attr & 0x10 != 0 && usize_ == 0);
            let header_offset = u64::try_from(i128::from(lho) + bias).unwrap_or(lho);
            entries.push(ArchiveEntry {
                name,
                uncompressed_size: usize_,
                compressed_size: csize,
                is_dir,
                header_offset,
                compression_method: Some(method),
            });
        } else if total >= KIND_SCAN_LIMIT {
            break;
        }
        p += 46 + nlen + xlen + clen;
    }
    if total == 0 && eocd.entries > 0 {
        return Ok(None);
    }
    let total = total.max(eocd.entries);
    let mimetype = entries
        .first()
        .filter(|e| e.name == "mimetype" && e.compression_method == Some(0))
        .and_then(|e| stored_member_bytes(reader, e.header_offset, e.compressed_size));
    Ok(Some(ArchiveSummary {
        kind: sniff.kind(mimetype.as_deref()),
        truncated: total > entries.len() as u64,
        total_entries: total,
        entries,
        recovered_from_local_headers: false,
    }))
}

/// Reads a small stored member's data via its local header.
fn stored_member_bytes(reader: &dyn ReadAt, lho: u64, size: u64) -> Option<Vec<u8>> {
    if size > 256 {
        return None;
    }
    let h = read_exact_vec(reader, lho, 30)?;
    if &h[..4] != LFH_SIG {
        return None;
    }
    let skip = 30 + u64::from(le16_at(&h, 26)?) + u64::from(le16_at(&h, 28)?);
    read_exact_vec(reader, lho + skip, size as usize)
}

/// Walks local file headers from the start of the source. Used when the
/// central directory was not recovered (a truncated carve).
fn zip_from_local_headers(
    reader: &dyn ReadAt,
    max_entries: usize,
) -> Result<ArchiveSummary, PeekError> {
    let len = reader.len();
    let mut sniff = KindSniffer::default();
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut pos = 0u64;
    let mut mimetype = None;
    while pos + 30 <= len {
        let Some(h) = read_exact_vec(reader, pos, 30) else {
            break;
        };
        if &h[..4] != LFH_SIG {
            // Resynchronise on the next local header (skipping junk or a
            // member whose size we got wrong).
            match find_forward(reader, pos + 1, LFH_SIG) {
                Some(next) => {
                    pos = next;
                    continue;
                }
                None => break,
            }
        }
        let flags = le16_at(&h, 6).unwrap_or(0);
        let method = le16_at(&h, 8).unwrap_or(0);
        let mut csize = u64::from(le32_at(&h, 18).unwrap_or(0));
        let mut usize_ = u64::from(le32_at(&h, 22).unwrap_or(0));
        let nlen = usize::from(le16_at(&h, 26).unwrap_or(0));
        let xlen = usize::from(le16_at(&h, 28).unwrap_or(0));
        let Some(nx) = read_exact_vec(reader, pos + 30, nlen + xlen) else {
            break;
        };
        apply_zip64(&nx[nlen..], &mut usize_, &mut csize, None);
        let name = decode_name(&nx[..nlen], flags & 0x0800 != 0);
        let data_start = pos + 30 + (nlen + xlen) as u64;
        let mut next = data_start.saturating_add(csize);
        if flags & 0x0008 != 0 && csize == 0 {
            // Sizes follow the data in a data descriptor: find the next
            // record signature and read the descriptor just before it.
            let after = find_forward_any(reader, data_start, &[LFH_SIG, CDH_SIG, DD_SIG]);
            match after {
                Some((at, sig)) if sig == DD_SIG => {
                    if let Some(dd) = read_exact_vec(reader, at, 16) {
                        csize = u64::from(le32_at(&dd, 8).unwrap_or(0));
                        usize_ = u64::from(le32_at(&dd, 12).unwrap_or(0));
                    }
                    next = at + 16;
                }
                Some((at, _)) => {
                    // Signature-less descriptor: 12 bytes before the record.
                    if let Some(dd) = at
                        .checked_sub(12)
                        .and_then(|o| read_exact_vec(reader, o, 12))
                    {
                        csize = u64::from(le32_at(&dd, 4).unwrap_or(0));
                        usize_ = u64::from(le32_at(&dd, 8).unwrap_or(0));
                    }
                    next = at;
                }
                None => {
                    csize = len - data_start;
                    next = len;
                }
            }
        } else if flags & 0x0008 != 0 {
            next = next.saturating_add(
                if read_exact_vec(reader, next, 4).is_some_and(|s| &s[..] == DD_SIG) {
                    16
                } else {
                    12
                },
            );
        }
        if total == 0 && name == "mimetype" && method == 0 && csize <= 256 {
            mimetype = read_exact_vec(reader, data_start, csize as usize);
        }
        total += 1;
        if total <= KIND_SCAN_LIMIT {
            sniff.see(&name);
        }
        if entries.len() < max_entries {
            entries.push(ArchiveEntry {
                is_dir: name.ends_with('/'),
                name,
                uncompressed_size: usize_,
                compressed_size: csize,
                header_offset: pos,
                compression_method: Some(method),
            });
        } else {
            break;
        }
        if next <= pos {
            break;
        }
        pos = next;
        // The central directory (or its remains) ends the member list.
        if read_exact_vec(reader, pos, 4).is_some_and(|s| &s[..] == CDH_SIG || &s[..] == EOCD_SIG) {
            break;
        }
    }
    if total == 0 {
        return Err(PeekError::Corrupt("no readable ZIP entries"));
    }
    Ok(ArchiveSummary {
        kind: sniff.kind(mimetype.as_deref()),
        truncated: entries.len() as u64 >= max_entries as u64 && pos + 30 <= len,
        total_entries: total,
        entries,
        recovered_from_local_headers: true,
    })
}

fn find_forward(reader: &dyn ReadAt, from: u64, needle: &[u8]) -> Option<u64> {
    find_forward_any(reader, from, &[needle]).map(|(at, _)| at)
}

/// First occurrence of any of `needles` at or after `from` (bounded to 16 MiB so a
/// truncated or corrupt multi-gigabyte archive never stalls preview generation).
fn find_forward_any<'n>(
    reader: &dyn ReadAt,
    from: u64,
    needles: &[&'n [u8]],
) -> Option<(u64, &'n [u8])> {
    const STEP: usize = 1 << 20;
    const MAX_SCAN: u64 = 16 << 20;
    let limit = reader.len().min(from.saturating_add(MAX_SCAN));
    let mut pos = from;
    while pos < limit {
        let remain = usize::try_from(limit - pos).unwrap_or(STEP + 3);
        let buf = read_upto_vec(reader, pos, remain.min(STEP + 3));
        if buf.len() < 4 {
            return None;
        }
        let best = needles
            .iter()
            .filter_map(|n| memmem::find(&buf, n).map(|i| (i, *n)))
            .min_by_key(|(i, _)| *i);
        if let Some((i, n)) = best {
            return Some((pos + i as u64, n));
        }
        pos += (buf.len() - 3) as u64;
    }
    None
}

// ---------------------------------------------------------------- TAR ----

/// Sequential byte source for TAR parsing.
trait SeqSource {
    /// Fills `buf` completely or returns the number of bytes available.
    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Skips `n` bytes; returns how many were skipped.
    fn skip(&mut self, n: u64) -> io::Result<u64>;
}

struct PlainSource<'a> {
    reader: &'a dyn ReadAt,
    pos: u64,
}

impl SeqSource for PlainSource<'_> {
    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = crate::reader::read_full_at(self.reader, self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn skip(&mut self, n: u64) -> io::Result<u64> {
        let k = n.min(self.reader.len().saturating_sub(self.pos));
        self.pos += k;
        Ok(k)
    }
}

/// Cap on total decompressed bytes streamed when peeking a `.tar.gz` archive,
/// preventing gzip bombs from stalling preview generation.
const MAX_GZIP_DECOMPRESSED: u64 = 32 << 20;

/// Streaming gzip decoder over a [`ReadAt`].
struct GzSource<'a> {
    reader: &'a dyn ReadAt,
    in_pos: u64,
    inbuf: Vec<u8>,
    in_start: usize,
    in_end: usize,
    state: Box<InflateState>,
    out: Vec<u8>,
    out_start: usize,
    out_end: usize,
    total_out: u64,
    done: bool,
}

impl<'a> GzSource<'a> {
    fn new(reader: &'a dyn ReadAt) -> Result<Self, PeekError> {
        let h = read_exact_vec(reader, 0, 10).ok_or(PeekError::Corrupt("truncated gzip header"))?;
        let flags = h[3];
        let mut pos = 10u64;
        if flags & 0x04 != 0 {
            let x = read_exact_vec(reader, pos, 2).ok_or(PeekError::Corrupt("truncated gzip"))?;
            pos += 2 + u64::from(le16_at(&x, 0).unwrap_or(0));
        }
        for bit in [0x08u8, 0x10] {
            if flags & bit != 0 {
                let z =
                    find_forward(reader, pos, &[0]).ok_or(PeekError::Corrupt("truncated gzip"))?;
                pos = z + 1;
            }
        }
        if flags & 0x02 != 0 {
            pos += 2;
        }
        Ok(GzSource {
            reader,
            in_pos: pos,
            inbuf: vec![0; 64 * 1024],
            in_start: 0,
            in_end: 0,
            state: InflateState::new_boxed(DataFormat::Raw),
            out: vec![0; 64 * 1024],
            out_start: 0,
            out_end: 0,
            total_out: 0,
            done: false,
        })
    }

    /// Makes decompressed bytes available; returns false at the end.
    fn fill(&mut self) -> io::Result<bool> {
        while self.out_start == self.out_end {
            if self.done || self.total_out >= MAX_GZIP_DECOMPRESSED {
                self.done = true;
                return Ok(false);
            }
            if self.in_start == self.in_end {
                let n = crate::reader::read_full_at(self.reader, self.in_pos, &mut self.inbuf)?;
                self.in_pos += n as u64;
                self.in_start = 0;
                self.in_end = n;
            }
            let eof = self.in_start == self.in_end;
            let flush = if eof { MZFlush::Finish } else { MZFlush::None };
            let r = inflate(
                &mut self.state,
                &self.inbuf[self.in_start..self.in_end],
                &mut self.out,
                flush,
            );
            self.in_start += r.bytes_consumed;
            self.out_start = 0;
            self.out_end = r.bytes_written;
            self.total_out = self.total_out.saturating_add(r.bytes_written as u64);
            match r.status {
                Ok(MZStatus::StreamEnd) => self.done = true,
                Ok(_) => {}
                Err(MZError::Buf) if r.bytes_written == 0 && eof => self.done = true,
                Err(MZError::Buf) => {}
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt gzip stream",
                    ));
                }
            }
            if eof && r.bytes_written == 0 {
                self.done = true;
            }
        }
        Ok(true)
    }
}

impl SeqSource for GzSource<'_> {
    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            if !self.fill()? {
                break;
            }
            let n = (self.out_end - self.out_start).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&self.out[self.out_start..self.out_start + n]);
            self.out_start += n;
            done += n;
        }
        Ok(done)
    }

    fn skip(&mut self, n: u64) -> io::Result<u64> {
        let mut left = n;
        while left > 0 {
            if !self.fill()? {
                break;
            }
            let k = ((self.out_end - self.out_start) as u64).min(left) as usize;
            self.out_start += k;
            left -= k as u64;
        }
        Ok(n - left)
    }
}

pub(crate) fn parse_octal(field: &[u8]) -> Option<u64> {
    // GNU base-256 for large values.
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        let mut v = u64::from(first & 0x7f);
        for &b in &field[1..] {
            v = v.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let s = field
        .iter()
        .skip_while(|b| **b == b' ')
        .take_while(|b| (b'0'..=b'7').contains(*b));
    let mut v = 0u64;
    let mut any = false;
    for &b in s {
        v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
        any = true;
    }
    if !any && field.iter().any(|b| !matches!(b, 0 | b' ')) {
        return None;
    }
    Some(v)
}

pub(crate) fn tar_header_valid(h: &[u8]) -> bool {
    if h.len() < 512 || h.iter().all(|b| *b == 0) {
        return false;
    }
    let Some(stored) = parse_octal(&h[148..156]) else {
        return false;
    };
    let sum: u64 = h[..512]
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(*b)
            }
        })
        .sum();
    // Some old tars computed a signed sum.
    let signed: i64 = h[..512]
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                i64::from(*b as i8)
            }
        })
        .sum();
    stored == sum || i64::try_from(stored).is_ok_and(|s| s == signed)
}

fn cstr(field: &[u8]) -> &[u8] {
    let end = memchr::memchr(0, field).unwrap_or(field.len());
    &field[..end]
}

/// Parses PAX extended header records (`"<len> key=value\n"`).
fn pax_records(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < data.len() {
        let Some(sp) = memchr::memchr(b' ', &data[p..]) else {
            break;
        };
        let Some(len) = std::str::from_utf8(&data[p..p + sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if len <= sp + 1 || p.checked_add(len).is_none_or(|e| e > data.len()) {
            break;
        }
        let rec = &data[p + sp + 1..p + len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = memchr::memchr(b'=', rec) {
            out.push((
                String::from_utf8_lossy(&rec[..eq]).into_owned(),
                String::from_utf8_lossy(&rec[eq + 1..]).into_owned(),
            ));
        }
        p += len;
    }
    out
}

fn peek_tar(src: &mut dyn SeqSource, max_entries: usize) -> Result<ArchiveSummary, PeekError> {
    const MAX_META: u64 = 1 << 20;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut pos = 0u64;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut truncated = false;
    let mut header = [0u8; 512];
    loop {
        let n = src.read_full(&mut header)?;
        if n < 512 {
            break;
        }
        let here = pos;
        pos += 512;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        if !tar_header_valid(&header) {
            if total == 0 {
                return Err(PeekError::NotAnArchive);
            }
            break;
        }
        let size = parse_octal(&header[124..136]).ok_or(PeekError::Corrupt("bad TAR size"))?;
        let padded = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or(PeekError::Corrupt("TAR size overflow"))?;
        let typeflag = header[156];
        match typeflag {
            b'L' | b'x' | b'g' if size <= MAX_META => {
                let mut data = vec![0u8; padded as usize];
                let got = src.read_full(&mut data)?;
                pos += got as u64;
                if (got as u64) < padded {
                    break;
                }
                data.truncate(size as usize);
                if typeflag == b'L' {
                    long_name = Some(String::from_utf8_lossy(cstr(&data)).into_owned());
                } else if typeflag == b'x' {
                    for (k, v) in pax_records(&data) {
                        match k.as_str() {
                            "path" => pax_path = Some(v),
                            "size" => pax_size = v.parse().ok(),
                            _ => {}
                        }
                    }
                }
                continue;
            }
            _ => {}
        }
        let ustar = &header[257..262] == b"ustar";
        let mut name = String::from_utf8_lossy(cstr(&header[..100])).into_owned();
        if ustar {
            let prefix = cstr(&header[345..500]);
            if !prefix.is_empty() {
                name = format!("{}/{}", String::from_utf8_lossy(prefix), name);
            }
        }
        if let Some(n) = long_name.take() {
            name = n;
        }
        if let Some(p) = pax_path.take() {
            name = p;
        }
        let real_size = pax_size.take().unwrap_or(size);
        let data_len = if real_size != size {
            real_size
                .div_ceil(512)
                .checked_mul(512)
                .ok_or(PeekError::Corrupt("TAR PAX size overflow"))?
        } else {
            padded
        };
        let is_dir = typeflag == b'5' || (typeflag == 0 || typeflag == b'0') && name.ends_with('/');
        let content_size = match typeflag {
            b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => 0,
            _ => real_size,
        };
        total += 1;
        if entries.len() < max_entries {
            entries.push(ArchiveEntry {
                name,
                uncompressed_size: content_size,
                compressed_size: content_size,
                is_dir,
                header_offset: here,
                compression_method: None,
            });
        } else {
            truncated = true;
            break;
        }
        let skipped = src.skip(data_len)?;
        pos += skipped;
        if skipped < data_len {
            break;
        }
    }
    if total == 0 {
        return Err(PeekError::NotAnArchive);
    }
    Ok(ArchiveSummary {
        kind: ArchiveKind::Tar,
        entries,
        total_entries: total,
        truncated,
        recovered_from_local_headers: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a ZIP with the given (name, data, deflate) members.
    pub(crate) fn build_zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in members {
            let lho = out.len() as u32;
            let (method, payload) = if *deflate {
                (8u16, miniz_oxide::deflate::compress_to_vec(data, 6))
            } else {
                (0u16, data.to_vec())
            };
            let crc = crate::crc::crc32(data);
            let mut lfh = Vec::new();
            lfh.extend_from_slice(LFH_SIG);
            lfh.extend_from_slice(&20u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&method.to_le_bytes());
            lfh.extend_from_slice(&[0, 0, 0x21, 0]);
            lfh.extend_from_slice(&crc.to_le_bytes());
            lfh.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(data.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(name.len() as u16).to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&lfh);
            out.extend_from_slice(&payload);
            cd.extend_from_slice(CDH_SIG);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&lfh[4..30]);
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal
            let ext: u32 = if name.ends_with('/') { 0x10 } else { 0 };
            cd.extend_from_slice(&ext.to_le_bytes());
            cd.extend_from_slice(&lho.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(EOCD_SIG);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn tar_header(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[108..115].copy_from_slice(b"0001750");
        h[116..123].copy_from_slice(b"0001750");
        let s = format!("{size:011o}");
        h[124..135].copy_from_slice(s.as_bytes());
        h[136..147].copy_from_slice(b"14707135260");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        let c = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(c.as_bytes());
        h
    }

    pub(crate) fn build_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in members {
            if name.len() > 100 {
                out.extend_from_slice(&tar_header("././@LongLink", name.len() as u64 + 1, b'L'));
                let mut n = name.as_bytes().to_vec();
                n.push(0);
                n.resize(n.len().div_ceil(512) * 512, 0);
                out.extend_from_slice(&n);
                out.extend_from_slice(&tar_header(&name[..99], data.len(), b'0'));
            } else if name.ends_with('/') {
                out.extend_from_slice(&tar_header(name, 0, b'5'));
            } else {
                out.extend_from_slice(&tar_header(name, data.len(), b'0'));
            }
            let mut d = data.to_vec();
            d.resize(d.len().div_ceil(512) * 512, 0);
            out.extend_from_slice(&d);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
        out.extend_from_slice(b"archive.tar\0");
        out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
        out.extend_from_slice(&crate::crc::crc32(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn zip_central_directory() {
        let big = vec![b'x'; 5000];
        let zip = build_zip(&[
            ("docs/", b"", false),
            ("docs/readme.txt", b"hello zip", false),
            ("docs/big.bin", &big, true),
        ]);
        let s = peek_archive(&zip, 100).unwrap();
        assert_eq!(s.kind, ArchiveKind::Zip);
        assert!(!s.recovered_from_local_headers);
        assert_eq!(s.total_entries, 3);
        assert!(s.entries[0].is_dir);
        assert_eq!(s.entries[1].name, "docs/readme.txt");
        assert_eq!(s.entries[1].uncompressed_size, 9);
        assert_eq!(s.entries[2].uncompressed_size, 5000);
        assert!(s.entries[2].compressed_size < 200);
        assert_eq!(s.entries[2].compression_method, Some(8));
        let s = peek_archive(&zip, 1).unwrap();
        assert_eq!(s.entries.len(), 1);
        assert!(s.truncated);
        assert_eq!(s.total_entries, 3);
    }

    #[test]
    fn office_and_iwork_kinds() {
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("_rels/.rels", b"<Relationships/>", true),
            ("word/document.xml", b"<w:document/>", true),
        ]);
        assert_eq!(peek_archive(&docx, 10).unwrap().kind, ArchiveKind::Docx);
        let xlsx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("xl/workbook.xml", b"<workbook/>", true),
        ]);
        assert_eq!(peek_archive(&xlsx, 10).unwrap().kind, ArchiveKind::Xlsx);
        let pptx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("ppt/presentation.xml", b"<p/>", true),
        ]);
        assert_eq!(peek_archive(&pptx, 10).unwrap().kind, ArchiveKind::Pptx);
        let pages = build_zip(&[
            ("Index/Document.iwa", b"\x00\x01", false),
            ("Metadata/Properties.plist", b"plist", false),
        ]);
        assert_eq!(peek_archive(&pages, 10).unwrap().kind, ArchiveKind::Pages);
        let numbers = build_zip(&[
            ("Index/Document.iwa", b"\x00", false),
            ("Index/CalculationEngine.iwa", b"\x00", false),
        ]);
        assert_eq!(
            peek_archive(&numbers, 10).unwrap().kind,
            ArchiveKind::Numbers
        );
        let epub = build_zip(&[
            ("mimetype", b"application/epub+zip", false),
            ("META-INF/container.xml", b"<container/>", true),
        ]);
        assert_eq!(peek_archive(&epub, 10).unwrap().kind, ArchiveKind::Epub);
    }

    #[test]
    fn truncated_zip_falls_back_to_local_headers() {
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("word/document.xml", &vec![b'w'; 3000], true),
            ("word/styles.xml", b"<styles/>", false),
        ]);
        let cd_start = memmem::find(&docx, CDH_SIG).unwrap();
        let cut = &docx[..cd_start + 10];
        let s = peek_archive(&cut, 100).unwrap();
        assert!(s.recovered_from_local_headers);
        assert_eq!(s.kind, ArchiveKind::Docx);
        let names: Vec<_> = s.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "[Content_Types].xml",
                "word/document.xml",
                "word/styles.xml"
            ]
        );
        assert_eq!(s.entries[1].uncompressed_size, 3000);
        // Even with the last member cut short, earlier members are listed.
        let cut = &docx[..cd_start - 4];
        let s = peek_archive(&cut, 100).unwrap();
        assert_eq!(s.entries.len(), 3);
    }

    #[test]
    fn tar_and_tar_gz() {
        let long = format!("{}/file.txt", "deep".repeat(30));
        let tar = build_tar(&[
            ("photos/", b""),
            ("photos/a.jpg", &[0xFFu8; 700]),
            ("notes.txt", b"hello tar"),
            (&long, b"long name"),
        ]);
        let s = peek_archive(&tar, 100).unwrap();
        assert_eq!(s.kind, ArchiveKind::Tar);
        assert_eq!(s.total_entries, 4);
        assert!(s.entries[0].is_dir);
        assert_eq!(s.entries[1].name, "photos/a.jpg");
        assert_eq!(s.entries[1].uncompressed_size, 700);
        assert_eq!(s.entries[2].header_offset, 512 * 4);
        assert_eq!(s.entries[3].name, long);

        let tgz = gzip(&tar);
        let s = peek_archive(&tgz, 100).unwrap();
        assert_eq!(s.kind, ArchiveKind::TarGz);
        assert_eq!(s.entries.len(), 4);
        assert_eq!(s.entries[3].name, long);
        assert_eq!(s.entries[2].uncompressed_size, 9);

        let s = peek_archive(&tgz, 2).unwrap();
        assert!(s.truncated);
        assert_eq!(s.entries.len(), 2);
    }

    #[test]
    fn rejects_non_archives_and_garbage() {
        assert!(matches!(
            peek_archive(&vec![0u8; 4096], 10),
            Err(PeekError::NotAnArchive)
        ));
        let gz_not_tar = gzip(b"just some text, not a tar");
        assert!(peek_archive(&gz_not_tar, 10).is_err());
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in [4usize, 30, 100, 600, 3000] {
            let mut junk = b"PK\x03\x04".to_vec();
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                junk.push(state as u8);
            }
            let _ = peek_archive(&junk, 10);
            junk[..3].copy_from_slice(&[0x1f, 0x8b, 0x08]);
            let _ = peek_archive(&junk, 10);
        }
        // Malformed PAX record whose declared length is shorter than its prefix must not panic.
        assert!(pax_records(b"1 x\n").is_empty());
        assert!(pax_records(b"2 a=b\n").is_empty());
        assert!(pax_records(b"999999999999999999999 a=b\n").is_empty());
    }
}
