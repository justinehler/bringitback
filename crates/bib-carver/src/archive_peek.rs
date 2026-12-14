//! List the contents of ZIP-based, TAR and gzip archives without extracting
//! them, and read ZIP members held in memory.
//!
//! [`peek_archive`] reads only metadata: the ZIP central directory (or, when
//! the end of a carved ZIP is missing, the chain of local file headers), the
//! USTAR/GNU/PAX headers of a TAR stream, optionally inside gzip, and the
//! header of a plain (single-member) gzip file. It is meant for previewing
//! carved or recovered archives in a UI.
//!
//! [`ZipArchive`] parses a ZIP (or ZIP64) central directory from bytes in
//! memory and extracts members with bounded, CRC-checked decompression, for
//! previews of ZIP-based documents and for deep payload validation.

use std::fmt;
use std::io;

use memchr::memmem;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::crc::{crc32, crc32_update};
use crate::reader::ReadAt;
use crate::util::{inflate_all, le16_at, le32_at, le64_at, read_exact_vec, read_upto_vec};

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
    /// A single gzip-compressed file (not a TAR).
    Gzip,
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
            ArchiveKind::Gzip => "gz",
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
    /// stream. Zero for a plain gzip member.
    pub header_offset: u64,
    /// ZIP compression method (0 stored, 8 deflate, ...); `None` for TAR.
    /// A plain gzip member reports 8 (deflate).
    pub compression_method: Option<u16>,
    /// Modification time in seconds since the Unix epoch, when recorded
    /// (ZIP DOS time read as UTC or its extended timestamp, TAR/PAX `mtime`,
    /// gzip `MTIME`).
    pub modified: Option<i64>,
    /// Whether the member is encrypted (ZIP general purpose flag bit 0).
    pub encrypted: bool,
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
    /// The listing may be incomplete: it was cut off at `max_entries`, or the data
    /// ended early or is damaged (a TAR header, a gzip stream or its trailer), in
    /// which case `warnings` says why.
    pub truncated: bool,
    /// The ZIP listing was rebuilt from local file headers because the
    /// central directory is missing or damaged.
    pub recovered_from_local_headers: bool,
    /// Problems met while listing (damaged headers, decompression limits).
    pub warnings: Vec<String>,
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
/// iWork, EPUB, TAR, gzip-compressed TAR or a plain gzip file) without
/// extracting anything. See [`peek_archive_named`] to name the member of a
/// plain gzip file that does not store its original name.
///
/// # Errors
///
/// [`PeekError::NotAnArchive`] when no supported signature is present,
/// [`PeekError::Corrupt`] when the structure cannot be listed at all, and
/// [`PeekError::Io`] when the source cannot be read.
pub fn peek_archive(reader: &dyn ReadAt, max_entries: usize) -> Result<ArchiveSummary, PeekError> {
    peek_archive_named(reader, max_entries, "")
}

/// [`peek_archive`] for a source whose own file name is `archive_name`: a
/// plain gzip file without a stored name lists its member as `archive_name`
/// minus `.gz` (or `archive_name.out`; `data` when no name is known).
///
/// # Errors
///
/// See [`peek_archive`].
pub fn peek_archive_named(
    reader: &dyn ReadAt,
    max_entries: usize,
    archive_name: &str,
) -> Result<ArchiveSummary, PeekError> {
    let head = read_upto_vec(reader, 0, 512);
    if head.len() >= 4 && (&head[..4] == LFH_SIG || &head[..4] == b"PK\x05\x06") {
        return peek_zip(reader, max_entries);
    }
    if head.len() >= 3 && head[..3] == [0x1f, 0x8b, 0x08] {
        return peek_gzip(reader, max_entries, archive_name);
    }
    if head.len() == 512 && tar_header_valid(&head) {
        let mut src = PlainSource { reader, pos: 0 };
        let (mut summary, end) = peek_tar(&mut src, max_entries)?;
        push_tar_end_warning(&mut summary.warnings, &end);
        return Ok(summary);
    }
    Err(PeekError::NotAnArchive)
}

// ------------------------------------------------------------- shared ZIP --

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// MS-DOS date and time (as stored by ZIP; local time, read as UTC) in Unix
/// seconds.
pub fn dos_time_to_unix(date: u16, time: u16) -> Option<i64> {
    let day = i64::from(date & 0x1F);
    let month = i64::from((date >> 5) & 0x0F);
    let year = 1980 + i64::from(date >> 9);
    if day == 0 || month == 0 || month > 12 {
        return None;
    }
    let secs = i64::from(time & 0x1F) * 2;
    let mins = i64::from((time >> 5) & 0x3F);
    let hours = i64::from(time >> 11);
    if hours > 23 || mins > 59 || secs > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 24 + hours) * 60 + mins) * 60 + secs)
}

/// The fixed fields of a ZIP central directory or local file header, after
/// ZIP64 and extended-timestamp extra fields were applied.
#[derive(Debug, Clone, Copy, Default)]
struct ZipFields {
    flags: u16,
    method: u16,
    crc: u32,
    csize: u64,
    usize_: u64,
    lho: u64,
    ext_attr: u32,
    modified: Option<i64>,
    name_len: usize,
    extra_len: usize,
    comment_len: usize,
}

impl ZipFields {
    /// Decodes the 46-byte fixed part of a central directory header.
    fn central(h: &[u8]) -> ZipFields {
        let g16 = |o: usize| le16_at(h, o).unwrap_or(0);
        let g32 = |o: usize| le32_at(h, o).unwrap_or(0);
        ZipFields {
            flags: g16(8),
            method: g16(10),
            crc: g32(16),
            csize: u64::from(g32(20)),
            usize_: u64::from(g32(24)),
            lho: u64::from(g32(42)),
            ext_attr: g32(38),
            modified: dos_time_to_unix(g16(14), g16(12)),
            name_len: usize::from(g16(28)),
            extra_len: usize::from(g16(30)),
            comment_len: usize::from(g16(32)),
        }
    }

    /// Decodes the 30-byte fixed part of a local file header.
    fn local(h: &[u8]) -> ZipFields {
        let g16 = |o: usize| le16_at(h, o).unwrap_or(0);
        let g32 = |o: usize| le32_at(h, o).unwrap_or(0);
        ZipFields {
            flags: g16(6),
            method: g16(8),
            crc: g32(14),
            csize: u64::from(g32(18)),
            usize_: u64::from(g32(22)),
            lho: 0,
            ext_attr: 0,
            modified: dos_time_to_unix(g16(12), g16(10)),
            name_len: usize::from(g16(26)),
            extra_len: usize::from(g16(28)),
            comment_len: 0,
        }
    }

    /// Applies the ZIP64 extended information field (0x0001: replaces the
    /// saturated 32-bit sizes and, in the central directory, the local
    /// header offset, in that order) and the extended timestamp (0x5455).
    fn apply_extra(&mut self, extra: &[u8], central: bool) {
        let mut i = 0usize;
        while i + 4 <= extra.len() {
            let id = le16_at(extra, i).unwrap_or(0);
            let len = usize::from(le16_at(extra, i + 2).unwrap_or(0));
            let Some(body) = extra.get(i + 4..i + 4 + len) else {
                return;
            };
            match id {
                0x0001 => {
                    let mut p = 0usize;
                    let mut take = |v: &mut u64| {
                        if *v == 0xFFFF_FFFF
                            && let Some(x) = le64_at(body, p)
                        {
                            *v = x;
                            p += 8;
                        }
                    };
                    take(&mut self.usize_);
                    take(&mut self.csize);
                    if central {
                        take(&mut self.lho);
                    }
                }
                0x5455 if body.first().is_some_and(|f| f & 1 != 0) => {
                    if let Some(t) = le32_at(body, 1) {
                        self.modified = Some(i64::from(t));
                    }
                }
                _ => {}
            }
            i += 4 + len;
        }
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

// ---------------------------------------------------------- in-memory ZIP --

/// Why a ZIP held in memory could not be parsed, or a member read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    /// The data ends before the structure does (missing tail).
    Truncated(String),
    /// The structure is present but inconsistent (overwritten or damaged).
    Corrupt(String),
    /// The member is encrypted.
    Encrypted(String),
    /// The member uses a compression method other than stored or deflate.
    UnsupportedMethod {
        /// Member name.
        name: String,
        /// ZIP compression method id.
        method: u16,
    },
    /// The member inflates to more than the caller's limit.
    TooLarge {
        /// Member name.
        name: String,
        /// Declared uncompressed size.
        size: u64,
        /// The caller's limit.
        limit: usize,
    },
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZipError::Truncated(why) | ZipError::Corrupt(why) => f.write_str(why),
            ZipError::Encrypted(name) => write!(f, "{name} is encrypted"),
            ZipError::UnsupportedMethod { name, method } => {
                write!(f, "{name} uses compression method {method}")
            }
            ZipError::TooLarge { name, size, limit } => {
                write!(
                    f,
                    "{name} inflates to {size} bytes, over the {limit}-byte limit"
                )
            }
        }
    }
}

impl std::error::Error for ZipError {}

/// One member listed in a ZIP central directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipMember {
    /// Name, decoded as UTF-8 (general purpose flag 11, or valid UTF-8) or
    /// code page 437.
    pub name: String,
    /// Name bytes as stored.
    pub raw_name: Vec<u8>,
    /// Compression method (0 stored, 8 deflate, ...).
    pub method: u16,
    /// General purpose bit flags.
    pub flags: u16,
    /// CRC-32 of the uncompressed data.
    pub crc32: u32,
    /// Stored (compressed) size.
    pub compressed_size: u64,
    /// Uncompressed size.
    pub uncompressed_size: u64,
    /// Offset of the local file header from the start of the archive,
    /// corrected for bytes prefixed to the archive (self-extractor stubs).
    pub local_header_offset: u64,
    /// Modification time in Unix seconds (DOS time read as UTC, or the
    /// extended timestamp field).
    pub modified: Option<i64>,
    /// External file attributes.
    pub external_attributes: u32,
}

impl ZipMember {
    fn from_fields(f: &ZipFields, raw_name: &[u8], prefix: u64) -> ZipMember {
        ZipMember {
            name: decode_name(raw_name, f.flags & 0x0800 != 0),
            raw_name: raw_name.to_vec(),
            method: f.method,
            flags: f.flags,
            crc32: f.crc,
            compressed_size: f.csize,
            uncompressed_size: f.usize_,
            local_header_offset: f.lho.saturating_add(prefix),
            modified: f.modified,
            external_attributes: f.ext_attr,
        }
    }

    /// Whether the member is encrypted (general purpose flag bit 0).
    pub fn is_encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    /// Whether the member is a directory.
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
            || (self.external_attributes & 0x10 != 0 && self.uncompressed_size == 0)
    }

    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.raw_name).into_owned()
    }
}

/// A ZIP (or ZIP64) central directory parsed from bytes in memory, with
/// bounded member extraction.
///
/// ```
/// use bib_carver::archive_peek::ZipArchive;
///
/// # let zip = {
/// #     // A stored member "a.txt" containing "hi".
/// #     let mut z = Vec::new();
/// #     let crc = 0xD8932AACu32;
/// #     z.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x21\x00");
/// #     z.extend_from_slice(&crc.to_le_bytes());
/// #     z.extend_from_slice(&2u32.to_le_bytes());
/// #     z.extend_from_slice(&2u32.to_le_bytes());
/// #     z.extend_from_slice(&5u16.to_le_bytes());
/// #     z.extend_from_slice(&0u16.to_le_bytes());
/// #     z.extend_from_slice(b"a.txthi");
/// #     let cd = z.len() as u32;
/// #     z.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x21\x00");
/// #     z.extend_from_slice(&crc.to_le_bytes());
/// #     z.extend_from_slice(&2u32.to_le_bytes());
/// #     z.extend_from_slice(&2u32.to_le_bytes());
/// #     z.extend_from_slice(&5u16.to_le_bytes());
/// #     z.extend_from_slice(&[0u8; 12]);
/// #     z.extend_from_slice(&0u32.to_le_bytes());
/// #     z.extend_from_slice(b"a.txt");
/// #     let cd_len = z.len() as u32 - cd;
/// #     z.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
/// #     z.extend_from_slice(&cd_len.to_le_bytes());
/// #     z.extend_from_slice(&cd.to_le_bytes());
/// #     z.extend_from_slice(&0u16.to_le_bytes());
/// #     z
/// # };
/// let archive = ZipArchive::parse(&zip, 0, 100).unwrap();
/// let member = archive.find("a.txt").unwrap();
/// assert_eq!(archive.read(member, 1 << 20).unwrap(), b"hi");
/// ```
#[derive(Debug, Clone)]
pub struct ZipArchive<'a> {
    /// The archive bytes from `base` on.
    data: &'a [u8],
    /// Archive offset of `data[0]` (non-zero when only the tail was read).
    base: u64,
    /// Archive offset of the central directory (corrected for any prefix).
    cd_offset: u64,
    /// Strict parsing (deep validation): local headers must also match.
    strict: bool,
    /// Members in central directory order (at most `max_members`).
    pub members: Vec<ZipMember>,
    /// Entries the archive declares, or that were walked if more.
    pub declared: u64,
    /// The listing stopped early (member limit or a damaged directory).
    pub truncated: bool,
    /// Problems met while parsing.
    pub warnings: Vec<String>,
}

/// Offset of the end-of-central-directory record: the last signature whose
/// comment fits in the data (trailing junk after the comment is tolerated, as
/// unzip does).
fn find_eocd_in(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(22)?;
    let lowest = last.saturating_sub(0xFFFF);
    (lowest..=last).rev().find(|&i| {
        data.get(i..i + 4) == Some(EOCD_SIG)
            && le16_at(data, i + 20).is_some_and(|c| i + 22 + usize::from(c) <= data.len())
    })
}

impl<'a> ZipArchive<'a> {
    /// Parses the central directory of an archive whose bytes from archive
    /// offset `base` to its end are `data` (`base == 0` for a whole archive;
    /// a large archive can be listed from its tail). At most `max_members`
    /// members are kept. Damage after the first members is reported in
    /// [`ZipArchive::warnings`] rather than failing.
    ///
    /// # Errors
    ///
    /// [`ZipError::Truncated`] when no end-of-central-directory record is
    /// found, [`ZipError::Corrupt`] when the directory cannot be located
    /// inside `data`.
    pub fn parse(data: &'a [u8], base: u64, max_members: usize) -> Result<Self, ZipError> {
        let eocd = find_eocd_in(data)
            .ok_or_else(|| ZipError::Truncated("no ZIP end-of-central-directory record".into()))?;
        let mut declared = u64::from(le16_at(data, eocd + 10).unwrap_or(0));
        let mut cd_size = u64::from(le32_at(data, eocd + 12).unwrap_or(0));
        let mut cd_off = u64::from(le32_at(data, eocd + 16).unwrap_or(0));
        let mut warnings = Vec::new();
        let eocd_abs = base + eocd as u64;
        // Where the central directory ends: the ZIP64 record when there is
        // one, otherwise the classic record.
        let mut cd_end_abs = eocd_abs;
        let locator = eocd
            .checked_sub(20)
            .filter(|&l| data.get(l..l + 4) == Some(EOCD64_LOC_SIG));
        let saturated = declared == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF;
        // The declared record offset is relative to the archive start; with
        // prefixed bytes it is off, so fall back to the usual position right
        // before the locator.
        let is_rec = |r: usize| data.get(r..r + 4) == Some(EOCD64_SIG);
        let record = locator.and_then(|l| {
            le64_at(data, l + 8)
                .and_then(|r| r.checked_sub(base))
                .and_then(|r| usize::try_from(r).ok())
                .filter(|&r| r < l && is_rec(r))
                .or_else(|| l.checked_sub(56).filter(|&r| is_rec(r)))
        });
        match (record, locator) {
            // Even when the classic fields are not saturated, a ZIP64 record
            // means the central directory ends there, not at the classic record.
            (Some(rec), _) => {
                declared = le64_at(data, rec + 32).unwrap_or(0);
                cd_size = le64_at(data, rec + 40).unwrap_or(0);
                cd_off = le64_at(data, rec + 48).unwrap_or(0);
                cd_end_abs = base + rec as u64;
            }
            (None, Some(_)) if saturated => {
                return Err(ZipError::Corrupt(
                    "ZIP64 end-of-central-directory record not found".into(),
                ));
            }
            (None, None) if saturated => {
                warnings.push("ZIP64 fields without a ZIP64 locator".into());
            }
            (None, _) => {}
        }
        // A self-extractor or a carved hit may have bytes in front of the
        // archive: the central directory then sits right before its end
        // record, not at `cd_off`.
        let mut prefix = 0u64;
        if cd_off.checked_add(cd_size) != Some(cd_end_abs)
            && let Some(start) = cd_end_abs.checked_sub(cd_size)
            && start >= base
            && start > cd_off
        {
            prefix = start - cd_off;
        }
        let cd_abs = cd_off
            .checked_add(prefix)
            .ok_or_else(|| ZipError::Corrupt("central directory offset overflows".into()))?;
        let start = cd_abs
            .checked_sub(base)
            .and_then(|s| usize::try_from(s).ok())
            .filter(|&s| s <= data.len())
            .ok_or_else(|| {
                ZipError::Corrupt("the ZIP central directory is outside the data read".into())
            })?;
        let end = usize::try_from(cd_size)
            .ok()
            .and_then(|n| start.checked_add(n))
            .filter(|&e| e <= data.len())
            .ok_or_else(|| {
                ZipError::Corrupt("the ZIP central directory runs past the end".into())
            })?;
        let mut members = Vec::new();
        let mut pos = start;
        let mut truncated = false;
        let mut walked = 0u64;
        while pos + 46 <= end {
            if data.get(pos..pos + 4) != Some(CDH_SIG) {
                warnings.push(format!("corrupt central directory header at {pos}"));
                truncated = true;
                break;
            }
            let mut f = ZipFields::central(&data[pos..pos + 46]);
            let name_end = pos + 46 + f.name_len;
            let extra_end = name_end + f.extra_len;
            let next = extra_end + f.comment_len;
            if next > end {
                warnings.push("a central directory entry runs past its end".into());
                truncated = true;
                break;
            }
            walked += 1;
            f.apply_extra(&data[name_end..extra_end], true);
            if members.len() < max_members {
                members.push(ZipMember::from_fields(
                    &f,
                    &data[pos + 46..name_end],
                    prefix,
                ));
            } else {
                truncated = true;
            }
            pos = next;
        }
        if walked < declared && !truncated {
            warnings.push(format!(
                "the archive declares {declared} entries but {walked} were found"
            ));
        }
        Ok(ZipArchive {
            data,
            base,
            cd_offset: cd_abs,
            strict: false,
            members,
            declared: declared.max(walked),
            truncated,
            warnings,
        })
    }

    /// Parses a complete archive strictly: the end record must close the
    /// data exactly (its comment ending at the last byte), the directory
    /// must lie before it and hold exactly the declared entries and size,
    /// and [`ZipArchive::verify`] then also checks each local header.
    ///
    /// # Errors
    ///
    /// [`ZipError::Truncated`] when the data ends before the structure does,
    /// [`ZipError::Corrupt`] for any inconsistency.
    pub fn parse_strict(d: &'a [u8]) -> Result<Self, ZipError> {
        let trunc = |s: &str| ZipError::Truncated(s.to_owned());
        let corrupt = |s: String| ZipError::Corrupt(s);
        if d.len() < 22 {
            return Err(trunc(
                "data ends before the end of central directory record",
            ));
        }
        // EOCD: the last `PK\5\6` whose comment ends exactly at the data end.
        let lo = d.len().saturating_sub(22 + 65_535);
        let mut eocd = None;
        let mut any = false;
        let mut p = d.len() - 22;
        loop {
            if &d[p..p + 4] == EOCD_SIG {
                any = true;
                let comment = usize::from(le16_at(d, p + 20).unwrap_or(0));
                if p + 22 + comment == d.len() {
                    eocd = Some(p);
                    break;
                }
            }
            if p == lo {
                break;
            }
            p -= 1;
        }
        let Some(eocd) = eocd else {
            return Err(if any {
                trunc("end of central directory comment runs past the data")
            } else {
                trunc("no end of central directory record (missing tail)")
            });
        };
        if le16_at(d, eocd + 4).unwrap_or(0) != 0 || le16_at(d, eocd + 6).unwrap_or(0) != 0 {
            return Err(corrupt("multi-volume archives are not supported".into()));
        }
        let mut entries = u64::from(le16_at(d, eocd + 10).unwrap_or(0));
        let mut cd_size = u64::from(le32_at(d, eocd + 12).unwrap_or(0));
        let mut cd_off = u64::from(le32_at(d, eocd + 16).unwrap_or(0));
        let mut cd_limit = eocd as u64;
        if (entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF)
            && eocd >= 20
            && &d[eocd - 20..eocd - 16] == EOCD64_LOC_SIG
        {
            let z = le64_at(d, eocd - 12)
                .and_then(|z| usize::try_from(z).ok())
                .filter(|&z| z.checked_add(56).is_some_and(|e| e <= eocd - 20))
                .filter(|&z| d.get(z..z + 4) == Some(EOCD64_SIG))
                .ok_or_else(|| {
                    corrupt("ZIP64 end of central directory record is missing".into())
                })?;
            entries = le64_at(d, z + 32).unwrap_or(0);
            cd_size = le64_at(d, z + 40).unwrap_or(0);
            cd_off = le64_at(d, z + 48).unwrap_or(0);
            cd_limit = z as u64;
        }
        let cd_end = cd_off
            .checked_add(cd_size)
            .filter(|&e| e <= cd_limit)
            .ok_or_else(|| corrupt("central directory lies outside the archive".into()))?;
        // `cd_end <= cd_limit <= d.len()`, so both fit in usize.
        let cd_end = cd_end as usize;
        let mut members = Vec::new();
        let mut pos = cd_off as usize;
        for _ in 0..entries {
            let h = need_zip(d, pos, 46, "the central directory")?;
            if &h[..4] != CDH_SIG {
                return Err(corrupt(format!(
                    "bad central directory entry at offset {pos}"
                )));
            }
            let mut f = ZipFields::central(h);
            let name = need_zip(d, pos + 46, f.name_len, "a central directory name")?;
            let extra = need_zip(
                d,
                pos + 46 + f.name_len,
                f.extra_len,
                "a central directory extra field",
            )?;
            f.apply_extra(extra, true);
            pos += 46 + f.name_len + f.extra_len + f.comment_len;
            if pos > cd_end {
                return Err(corrupt("central directory entries overrun its size".into()));
            }
            members.push(ZipMember::from_fields(&f, name, 0));
        }
        if pos != cd_end {
            return Err(corrupt(
                "central directory size does not match its entries".into(),
            ));
        }
        Ok(ZipArchive {
            data: d,
            base: 0,
            cd_offset: cd_off,
            strict: true,
            declared: members.len() as u64,
            members,
            truncated: false,
            warnings: Vec::new(),
        })
    }

    /// A member by exact name.
    pub fn find(&self, name: &str) -> Option<&ZipMember> {
        self.members.iter().find(|m| m.name == name)
    }

    /// The stored (still compressed) bytes of `m`, located through its local
    /// file header.
    ///
    /// # Errors
    ///
    /// [`ZipError::Truncated`] when the data ends inside the member,
    /// [`ZipError::Corrupt`] when its local header is missing or (for a
    /// strictly parsed archive) inconsistent with the central directory.
    pub fn raw_data(&self, m: &ZipMember) -> Result<&'a [u8], ZipError> {
        let shown = m.shown();
        if self.strict && m.local_header_offset >= self.cd_offset {
            return Err(ZipError::Corrupt(format!(
                "local header of {shown} lies past the central directory"
            )));
        }
        let lfh = m
            .local_header_offset
            .checked_sub(self.base)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or_else(|| ZipError::Corrupt(format!("local header of {shown} not found")))?;
        let lh = need_zip(self.data, lfh, 30, "a local header")?;
        if &lh[..4] != LFH_SIG {
            return Err(ZipError::Corrupt(format!(
                "local header of {shown} is missing (overwritten)"
            )));
        }
        let ln = usize::from(le16_at(lh, 26).unwrap_or(0));
        let lx = usize::from(le16_at(lh, 28).unwrap_or(0));
        if self.strict && need_zip(self.data, lfh + 30, ln, "a local file name")? != m.raw_name {
            return Err(ZipError::Corrupt(format!(
                "local header name differs for {shown}"
            )));
        }
        let start = lfh + 30 + ln + lx;
        let end_abs = (start as u64)
            .saturating_add(self.base)
            .saturating_add(m.compressed_size);
        if self.strict && end_abs > self.cd_offset {
            return Err(ZipError::Corrupt(format!(
                "data of {shown} overruns the central directory"
            )));
        }
        usize::try_from(m.compressed_size)
            .ok()
            .and_then(|c| self.data.get(start..start.checked_add(c)?))
            .ok_or_else(|| ZipError::Truncated(format!("{shown} runs past the end of the archive")))
    }

    /// The uncompressed content of `m`, at most `limit` bytes.
    ///
    /// Decompression never produces more than `min(declared size + 1,
    /// limit)` bytes, whatever the member claims (zip-bomb safe), and the
    /// result must match the declared size and CRC-32.
    ///
    /// # Errors
    ///
    /// [`ZipError::Encrypted`], [`ZipError::UnsupportedMethod`],
    /// [`ZipError::TooLarge`] when the declared size exceeds `limit`, and
    /// [`ZipError::Corrupt`] / [`ZipError::Truncated`] when the data is
    /// damaged.
    pub fn read(&self, m: &ZipMember, limit: usize) -> Result<Vec<u8>, ZipError> {
        let shown = m.shown();
        if m.is_encrypted() {
            return Err(ZipError::Encrypted(shown));
        }
        if m.uncompressed_size > limit as u64 {
            return Err(ZipError::TooLarge {
                name: shown,
                size: m.uncompressed_size,
                limit,
            });
        }
        let raw = self.raw_data(m)?;
        let out = match m.method {
            0 => raw.to_vec(),
            8 => {
                // Ask for one byte more than declared, so a lying size is caught.
                let cap = usize::try_from(m.uncompressed_size)
                    .unwrap_or(limit)
                    .saturating_add(1)
                    .min(limit);
                miniz_oxide::inflate::decompress_to_vec_with_limit(raw, cap)
                    .map_err(|e| ZipError::Corrupt(format!("{shown} cannot be inflated: {e}")))?
            }
            method => {
                return Err(ZipError::UnsupportedMethod {
                    name: shown,
                    method,
                });
            }
        };
        if out.len() as u64 != m.uncompressed_size {
            return Err(ZipError::Corrupt(format!(
                "{shown} inflated to {} bytes instead of {}",
                out.len(),
                m.uncompressed_size
            )));
        }
        if crc32(&out) != m.crc32 {
            return Err(ZipError::Corrupt(format!("{shown} fails its CRC-32 check")));
        }
        Ok(out)
    }

    /// Checks `m` without keeping its content: the local header (and, for a
    /// strictly parsed archive, its consistency with the central directory)
    /// and the CRC-32 of stored members and of deflated members while their
    /// sizes fit `budget` (which is reduced by the bytes inflated). Encrypted
    /// members and other compression methods only get the header checks.
    ///
    /// # Errors
    ///
    /// [`ZipError::Truncated`] or [`ZipError::Corrupt`].
    pub fn verify(&self, m: &ZipMember, budget: &mut u64) -> Result<(), ZipError> {
        let data = self.raw_data(m)?;
        if m.is_encrypted() {
            return Ok(());
        }
        let shown = m.shown();
        match m.method {
            0 => {
                if m.compressed_size != m.uncompressed_size || crc32(data) != m.crc32 {
                    return Err(ZipError::Corrupt(format!("CRC mismatch in {shown}")));
                }
            }
            8 if m.uncompressed_size <= *budget => {
                *budget -= m.uncompressed_size;
                let mut crc = !0u32;
                let res = inflate_all(
                    DataFormat::Raw,
                    std::iter::once(data),
                    m.uncompressed_size,
                    |_, chunk| crc = crc32_update(crc, chunk),
                );
                match res {
                    Ok((true, n)) if n == m.uncompressed_size && !crc == m.crc32 => {}
                    _ => {
                        return Err(ZipError::Corrupt(format!(
                            "{shown} does not decompress to its CRC"
                        )));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// `d[at..at + n]`, or a truncation naming `what`.
fn need_zip<'d>(d: &'d [u8], at: usize, n: usize, what: &str) -> Result<&'d [u8], ZipError> {
    at.checked_add(n)
        .and_then(|e| d.get(at..e))
        .ok_or_else(|| ZipError::Truncated(format!("data ends inside {what}")))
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
        let mut f = ZipFields::central(&cd[p..p + 46]);
        let name_end = p + 46 + f.name_len;
        let Some(raw_name) = cd.get(p + 46..name_end) else {
            break;
        };
        let extra = cd.get(name_end..name_end + f.extra_len).unwrap_or(&[]);
        f.apply_extra(extra, true);
        let name = decode_name(raw_name, f.flags & 0x0800 != 0);
        total += 1;
        if total <= KIND_SCAN_LIMIT {
            sniff.see(&name);
        }
        if entries.len() < max_entries {
            let is_dir = name.ends_with('/') || (f.ext_attr & 0x10 != 0 && f.usize_ == 0);
            let header_offset = u64::try_from(i128::from(f.lho) + bias).unwrap_or(f.lho);
            entries.push(ArchiveEntry {
                name,
                uncompressed_size: f.usize_,
                compressed_size: f.csize,
                is_dir,
                header_offset,
                compression_method: Some(f.method),
                modified: f.modified,
                encrypted: f.flags & 1 != 0,
            });
        } else if total >= KIND_SCAN_LIMIT {
            break;
        }
        p = name_end + f.extra_len + f.comment_len;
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
        warnings: Vec::new(),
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
        let mut f = ZipFields::local(&h);
        let (flags, method) = (f.flags, f.method);
        let (nlen, xlen) = (f.name_len, f.extra_len);
        let Some(nx) = read_exact_vec(reader, pos + 30, nlen + xlen) else {
            break;
        };
        f.apply_extra(&nx[nlen..], false);
        let (mut csize, mut usize_) = (f.csize, f.usize_);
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
                modified: f.modified,
                encrypted: flags & 1 != 0,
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
        warnings: Vec::new(),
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
/// Most gzip members followed in one file (`gzip` and `bgzip` can concatenate
/// members), bounding the per-member work hostile input can cause.
const MAX_GZIP_MEMBERS: u64 = 4096;

/// Streaming gzip decoder over a [`ReadAt`]. Members concatenated after the first
/// are decoded as one stream (as `gunzip` does), and every member's trailer
/// (CRC-32 and `ISIZE`) is checked.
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
    /// The last member's deflate stream reached its end marker.
    ended: bool,
    /// Inflating failed: the deflate data is corrupt (reported by the failed read).
    failed: bool,
    /// Running CRC-32 register of the current member's output.
    crc: u32,
    /// Bytes output by the current member.
    member_out: u64,
    /// Members whose deflate stream ended.
    members: u64,
    /// Damaged member trailers or headers.
    damage: Vec<String>,
}

/// The parsed header of a gzip member.
struct GzHeader {
    /// Offset of the deflate stream.
    data_start: u64,
    /// `FNAME`, decoded as UTF-8 or ISO-8859-1.
    name: Option<String>,
    /// `MTIME` (Unix seconds), when set.
    mtime: Option<i64>,
}

/// Offset of the first NUL byte at or after `from`, looking at most `max` bytes
/// ahead. Reads start small and grow, so a short field costs a short read.
fn find_nul(reader: &dyn ReadAt, from: u64, max: u64) -> Option<u64> {
    let limit = reader.len().min(from.saturating_add(max));
    let mut pos = from;
    let mut step = 256usize;
    while pos < limit {
        let want = usize::try_from(limit - pos).unwrap_or(usize::MAX).min(step);
        let buf = read_upto_vec(reader, pos, want);
        if buf.is_empty() {
            return None;
        }
        if let Some(i) = memchr::memchr(0, &buf) {
            return Some(pos + i as u64);
        }
        pos += buf.len() as u64;
        step = step.saturating_mul(2).min(1 << 20);
    }
    None
}

/// Parses the header of the gzip member at `start` (whose magic the caller checked).
fn gzip_header_at(reader: &dyn ReadAt, start: u64) -> Result<GzHeader, PeekError> {
    let h = read_exact_vec(reader, start, 10).ok_or(PeekError::Corrupt("truncated gzip header"))?;
    let flags = h[3];
    let mtime = le32_at(&h, 4).filter(|&t| t != 0).map(i64::from);
    let mut pos = start + 10;
    if flags & 0x04 != 0 {
        let x = read_exact_vec(reader, pos, 2).ok_or(PeekError::Corrupt("truncated gzip"))?;
        pos += 2 + u64::from(le16_at(&x, 0).unwrap_or(0));
    }
    let mut name = None;
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            let z = find_nul(reader, pos, 16 << 20).ok_or(PeekError::Corrupt("truncated gzip"))?;
            if bit == 0x08 {
                let raw = read_upto_vec(reader, pos, (z - pos).min(4096) as usize);
                name = Some(match String::from_utf8(raw) {
                    Ok(s) => s,
                    Err(e) => e.into_bytes().iter().map(|&b| char::from(b)).collect(),
                });
            }
            pos = z + 1;
        }
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    Ok(GzHeader {
        data_start: pos,
        name,
        mtime,
    })
}

/// Name for the member of a plain gzip file without a stored name.
fn gzip_member_name(archive_name: &str) -> String {
    if archive_name.is_empty() {
        return "data".into();
    }
    let lower = archive_name.to_ascii_lowercase();
    for ext in [".gz", ".gzip", ".z"] {
        if lower.ends_with(ext) && archive_name.len() > ext.len() {
            return archive_name[..archive_name.len() - ext.len()].to_owned();
        }
    }
    if lower.ends_with(".tgz") && archive_name.len() > 4 {
        return format!("{}.tar", &archive_name[..archive_name.len() - 4]);
    }
    format!("{archive_name}.out")
}

/// Lists a gzip file: the TAR inside a `.tar.gz`, or the single member of a
/// plain gzip file (its size counted by inflating at most
/// [`MAX_GZIP_DECOMPRESSED`] bytes, past which the trailer's `ISIZE` is used).
fn peek_gzip(
    reader: &dyn ReadAt,
    max_entries: usize,
    archive_name: &str,
) -> Result<ArchiveSummary, PeekError> {
    let header = gzip_header_at(reader, 0)?;
    let mut first = [0u8; 512];
    let n = GzSource::new(reader, header.data_start)
        .read_full(&mut first)
        .unwrap_or(0);
    if n == 512 && tar_header_valid(&first) {
        return peek_tar_gz(reader, header.data_start, max_entries);
    }
    let mut gz = GzSource::new(reader, header.data_start);
    let skipped = gz.skip(u64::MAX);
    let mut warnings = Vec::new();
    let counted = gz.total_out;
    if let Err(e) = &skipped {
        if counted == 0 {
            return Err(PeekError::Corrupt("gzip stream cannot be inflated"));
        }
        warnings.push(format!("the gzip stream is damaged ({e})"));
    }
    let size = if gz.ended {
        counted
    } else {
        // ISIZE is the size modulo 2^32: only a hint past the inflate cap.
        let isize = reader
            .len()
            .checked_sub(4)
            .and_then(|o| read_exact_vec(reader, o, 4))
            .and_then(|t| le32_at(&t, 0))
            .map(u64::from)
            .unwrap_or(0);
        counted.max(isize)
    };
    warnings.extend(gz.problems());
    let entry = ArchiveEntry {
        name: header
            .name
            .clone()
            .unwrap_or_else(|| gzip_member_name(archive_name)),
        uncompressed_size: size,
        compressed_size: reader
            .len()
            .saturating_sub(header.data_start.saturating_add(8)),
        is_dir: false,
        header_offset: 0,
        compression_method: Some(8),
        modified: header.mtime,
        encrypted: false,
    };
    Ok(ArchiveSummary {
        kind: ArchiveKind::Gzip,
        truncated: !gz.ended || !gz.damage.is_empty(),
        entries: if max_entries > 0 {
            vec![entry]
        } else {
            Vec::new()
        },
        total_entries: 1,
        recovered_from_local_headers: false,
        warnings,
    })
}

/// Lists the TAR inside a `.tar.gz` whose deflate data starts at `data_start`. The
/// members read before any damage are kept; a gzip stream that is cut short,
/// corrupt, capped, or has a missing or mismatched trailer marks the listing
/// truncated, as does a damaged or cut-short TAR inside it.
fn peek_tar_gz(
    reader: &dyn ReadAt,
    data_start: u64,
    max_entries: usize,
) -> Result<ArchiveSummary, PeekError> {
    let mut gz = GzSource::new(reader, data_start);
    let (mut summary, end) = peek_tar(&mut gz, max_entries)?;
    summary.kind = ArchiveKind::TarGz;
    if end == TarEnd::Marker {
        // Inflate what follows the end-of-archive block (the second zero block and
        // the record padding) to reach and check the gzip trailer.
        if let Err(e) = gz.skip(u64::MAX) {
            summary.truncated = true;
            summary.warnings.push(format!(
                "the gzip stream is damaged after the TAR end-of-archive marker ({e})"
            ));
        }
    }
    let problems = gz.problems();
    match &end {
        // The TAR stops where decompression stopped at the cap: reported once below.
        TarEnd::Cut(_) if gz.capped() => {}
        // Without its marker, the TAR ends where the damaged gzip data ends.
        TarEnd::Eof if !problems.is_empty() => {}
        end => push_tar_end_warning(&mut summary.warnings, end),
    }
    if !problems.is_empty() {
        summary.truncated = true;
        summary.warnings.extend(problems);
    }
    Ok(summary)
}

impl<'a> GzSource<'a> {
    fn new(reader: &'a dyn ReadAt, data_start: u64) -> Self {
        GzSource {
            reader,
            in_pos: data_start,
            inbuf: vec![0; 64 * 1024],
            in_start: 0,
            in_end: 0,
            state: InflateState::new_boxed(DataFormat::Raw),
            out: vec![0; 64 * 1024],
            out_start: 0,
            out_end: 0,
            total_out: 0,
            done: false,
            ended: false,
            failed: false,
            crc: 0xFFFF_FFFF,
            member_out: 0,
            members: 0,
            damage: Vec::new(),
        }
    }

    /// Decompression stopped at [`MAX_GZIP_DECOMPRESSED`] before the end.
    fn capped(&self) -> bool {
        !self.ended && self.total_out >= MAX_GZIP_DECOMPRESSED
    }

    /// Why the stream read so far is not a complete, intact gzip file: damaged
    /// member trailers or headers and, once decompression has stopped, the
    /// decompression cap or a stream cut short. Empty when nothing is wrong (a
    /// corrupt deflate stream is reported by the read that failed).
    fn problems(&self) -> Vec<String> {
        let mut out = self.damage.clone();
        if self.done && !self.ended && !self.failed {
            out.push(if self.capped() {
                format!("only the first {MAX_GZIP_DECOMPRESSED} decompressed bytes were read")
            } else {
                "the gzip stream is cut short".into()
            });
        }
        out
    }

    /// Called when a member's deflate stream ends: checks the member's trailer,
    /// then moves on to a member concatenated after it, if there is one.
    fn end_member(&mut self) {
        self.ended = true;
        self.members += 1;
        // The trailer follows the last byte the inflater consumed.
        let at = self.in_pos - (self.in_end - self.in_start) as u64;
        let Some(trailer) = read_exact_vec(self.reader, at, 8) else {
            self.damage.push("the gzip trailer is missing".into());
            self.done = true;
            return;
        };
        let crc = self.crc ^ 0xFFFF_FFFF;
        // ISIZE is the member's size modulo 2^32.
        if le32_at(&trailer, 0) != Some(crc) || le32_at(&trailer, 4) != Some(self.member_out as u32)
        {
            self.damage.push(format!(
                "the gzip trailer at byte {at} does not match the data (CRC-32 or size)"
            ));
        }
        let next = at + 8;
        // Anything else after the trailer (often zero padding) is ignored, as by gunzip.
        if read_upto_vec(self.reader, next, 3) != [0x1f, 0x8b, 0x08] {
            self.done = true;
            return;
        }
        if self.members >= MAX_GZIP_MEMBERS {
            self.damage.push(format!(
                "the gzip file has more than {MAX_GZIP_MEMBERS} members: the rest was not read"
            ));
            self.done = true;
            return;
        }
        match gzip_header_at(self.reader, next) {
            Ok(h) => {
                self.state.reset(DataFormat::Raw);
                self.in_pos = h.data_start;
                self.in_start = 0;
                self.in_end = 0;
                self.crc = 0xFFFF_FFFF;
                self.member_out = 0;
                self.ended = false;
            }
            Err(_) => {
                self.damage
                    .push(format!("the gzip member header at byte {next} is damaged"));
                self.done = true;
            }
        }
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
            self.crc = crc32_update(self.crc, &self.out[..r.bytes_written]);
            self.member_out = self.member_out.wrapping_add(r.bytes_written as u64);
            self.total_out = self.total_out.saturating_add(r.bytes_written as u64);
            match r.status {
                Ok(MZStatus::StreamEnd) => {
                    self.end_member();
                    continue;
                }
                Ok(_) => {}
                Err(MZError::Buf) if r.bytes_written == 0 && eof => self.done = true,
                Err(MZError::Buf) => {}
                Err(_) => {
                    self.out_end = 0;
                    self.done = true;
                    self.failed = true;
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

/// Most bytes of a GNU long name (`L`) or long link target (`K`) kept; the rest of
/// a longer payload is skipped (Linux paths are at most 4 KiB).
const MAX_GNU_LONG_NAME: u64 = 4096;
/// Largest PAX extended header parsed; bigger ones are skipped unread.
const MAX_PAX_HEADER: u64 = 1 << 20;

/// How a TAR walk ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TarEnd {
    /// At an end-of-archive (all-zero) block.
    Marker,
    /// The data ended right after a complete member, without an end-of-archive
    /// marker: complete as far as it goes (carved archives often stop there).
    Eof,
    /// At `max_entries`.
    Limit,
    /// The data ended inside a header, an extended header or a member's data.
    Cut(String),
    /// A header after the first is damaged, or the data could not be read.
    Damaged(String),
}

/// Records why a TAR walk stopped short (nothing at the end marker or entry limit).
fn push_tar_end_warning(warnings: &mut Vec<String>, end: &TarEnd) {
    match end {
        TarEnd::Cut(why) | TarEnd::Damaged(why) => {
            warnings.push(format!("{why}: the listing stops there"));
        }
        TarEnd::Eof => warnings.push(
            "the TAR end-of-archive marker is missing: the archive may continue past the data"
                .into(),
        ),
        TarEnd::Marker | TarEnd::Limit => {}
    }
}

/// GNU long-name and PAX extended-header values waiting for the member they
/// describe (the next header that is not itself an extended header).
#[derive(Default)]
struct PendingMeta {
    long_name: Option<String>,
    path: Option<String>,
    size: Option<u64>,
    mtime: Option<i64>,
    /// An extended header was read since the last member.
    any: bool,
}

impl PendingMeta {
    /// Takes in the records of a PAX extended header (`x`).
    fn apply_pax(&mut self, data: &[u8]) {
        for (k, v) in pax_records(data) {
            match k.as_str() {
                "path" if !v.is_empty() && !v.contains('\0') => self.path = Some(v),
                "size" => self.size = v.parse().ok(),
                "mtime" => self.mtime = v.split('.').next().and_then(|t| t.parse().ok()),
                _ => {}
            }
        }
    }
}

/// Reads `n` bytes from `src`, returning the first `keep` of them; `None` when the
/// data ends first.
fn read_payload(src: &mut dyn SeqSource, n: u64, keep: u64) -> io::Result<Option<Vec<u8>>> {
    let keep = keep.min(n).min(MAX_PAX_HEADER);
    let mut data = vec![0u8; keep as usize];
    if src.read_full(&mut data)? < data.len() {
        return Ok(None);
    }
    let rest = n - keep;
    if src.skip(rest)? < rest {
        return Ok(None);
    }
    Ok(Some(data))
}

/// Walks the TAR headers of `src`, listing at most `max_entries` members. GNU
/// long-name (`L`), long-link (`K`) and PAX (`x`, `g`) headers describe the member
/// after them and are not listed themselves.
///
/// Damage before the first member is an error (the data is not a TAR); after it,
/// the members listed so far are returned, marked truncated, with the reason in
/// the returned [`TarEnd`] (callers turn it into a warning).
fn peek_tar(
    src: &mut dyn SeqSource,
    max_entries: usize,
) -> Result<(ArchiveSummary, TarEnd), PeekError> {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut total = 0u64;
    let mut pos = 0u64;
    let mut meta = PendingMeta::default();
    let mut header = [0u8; 512];
    let end = loop {
        let here = pos;
        let n = match src.read_full(&mut header) {
            Ok(n) => n,
            Err(e) if total == 0 => return Err(e.into()),
            Err(e) => {
                break TarEnd::Damaged(format!("the TAR data cannot be read at byte {here} ({e})"));
            }
        };
        pos += n as u64;
        if n == 0 && !meta.any {
            break TarEnd::Eof;
        }
        if n < 512 {
            break TarEnd::Cut(if n == 0 {
                format!("the TAR data ends at byte {here}, after an extended header")
            } else {
                format!("the TAR data ends inside the header at byte {here}")
            });
        }
        if header.iter().all(|b| *b == 0) {
            break TarEnd::Marker;
        }
        if !tar_header_valid(&header) {
            if total == 0 {
                return Err(PeekError::NotAnArchive);
            }
            break TarEnd::Damaged(format!(
                "the TAR header at byte {here} is damaged (bad checksum)"
            ));
        }
        let size = parse_octal(&header[124..136]);
        let padded = size.and_then(|s| s.div_ceil(512).checked_mul(512));
        let (Some(size), Some(padded)) = (size, padded) else {
            if total == 0 {
                return Err(PeekError::Corrupt(if size.is_none() {
                    "bad TAR size"
                } else {
                    "TAR size overflow"
                }));
            }
            break TarEnd::Damaged(format!(
                "the TAR header at byte {here} has a corrupt size field"
            ));
        };
        let typeflag = header[156];
        if matches!(typeflag, b'L' | b'K' | b'x' | b'X' | b'g') {
            let pax = matches!(typeflag, b'x' | b'X');
            let keep = match typeflag {
                b'L' | b'K' => MAX_GNU_LONG_NAME,
                _ if pax && size <= MAX_PAX_HEADER => size,
                _ => 0,
            };
            let data = match read_payload(src, padded, keep.min(size)) {
                Ok(Some(data)) => data,
                Ok(None) => {
                    break TarEnd::Cut(format!(
                        "the TAR data ends inside the extended header at byte {here}"
                    ));
                }
                Err(e) if total == 0 => return Err(e.into()),
                Err(e) => {
                    break TarEnd::Damaged(format!(
                        "the TAR data cannot be read after byte {here} ({e})"
                    ));
                }
            };
            pos += padded;
            meta.any = true;
            match typeflag {
                b'L' => {
                    let name = String::from_utf8_lossy(cstr(&data)).into_owned();
                    meta.long_name = (!name.is_empty()).then_some(name);
                }
                _ if pax && size <= MAX_PAX_HEADER => meta.apply_pax(&data),
                _ if pax => warnings.push(format!(
                    "the {size}-byte PAX header at byte {here} was skipped"
                )),
                // `K` names a link target and `g` holds global defaults: neither is
                // a member.
                _ => {}
            }
            continue;
        }
        let mut name = String::from_utf8_lossy(cstr(&header[..100])).into_owned();
        // POSIX ustar splits long paths into a prefix; old GNU headers ("ustar  ")
        // keep access and change times in those bytes instead.
        if &header[257..263] == b"ustar\0" {
            let prefix = cstr(&header[345..500]);
            if !prefix.is_empty() {
                name = format!("{}/{}", String::from_utf8_lossy(prefix), name);
            }
        }
        let PendingMeta {
            long_name,
            path,
            size: pax_size,
            mtime: pax_mtime,
            ..
        } = std::mem::take(&mut meta);
        if let Some(n) = path.or(long_name) {
            name = n;
        }
        let real_size = pax_size.unwrap_or(size);
        let modified = pax_mtime
            .or_else(|| parse_octal(&header[136..148]).and_then(|t| i64::try_from(t).ok()));
        let data_len = if real_size == size {
            Some(padded)
        } else {
            real_size.div_ceil(512).checked_mul(512)
        };
        let Some(data_len) = data_len else {
            if total == 0 {
                return Err(PeekError::Corrupt("TAR PAX size overflow"));
            }
            break TarEnd::Damaged(format!(
                "the PAX size of the member at byte {here} is out of range"
            ));
        };
        let is_dir = typeflag == b'5' || (typeflag == 0 || typeflag == b'0') && name.ends_with('/');
        let content_size = match typeflag {
            b'1'..=b'6' => 0,
            _ => real_size,
        };
        total += 1;
        if entries.len() >= max_entries {
            break TarEnd::Limit;
        }
        entries.push(ArchiveEntry {
            name,
            uncompressed_size: content_size,
            compressed_size: content_size,
            is_dir,
            header_offset: here,
            compression_method: None,
            modified,
            encrypted: false,
        });
        match src.skip(data_len) {
            Ok(k) if k == data_len => pos += k,
            Ok(_) => {
                break TarEnd::Cut(format!(
                    "the TAR data ends inside the member whose header is at byte {here}"
                ));
            }
            Err(e) => {
                break TarEnd::Damaged(format!(
                    "the TAR data cannot be read after byte {here} ({e})"
                ));
            }
        }
    };
    if total == 0 {
        return Err(PeekError::NotAnArchive);
    }
    let truncated = matches!(end, TarEnd::Limit | TarEnd::Cut(_) | TarEnd::Damaged(_));
    Ok((
        ArchiveSummary {
            kind: ArchiveKind::Tar,
            entries,
            total_entries: total,
            truncated,
            recovered_from_local_headers: false,
            warnings,
        },
        end,
    ))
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
        // A gzip that does not hold a TAR lists as a single member.
        let gz_not_tar = gzip(b"just some text, not a tar");
        let s = peek_archive(&gz_not_tar, 10).unwrap();
        assert_eq!(s.kind, ArchiveKind::Gzip);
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

    /// A gzip member with an optional stored name and `MTIME`.
    fn gzip_member(data: &[u8], name: Option<&str>, mtime: u32) -> Vec<u8> {
        let flags = if name.is_some() { 0x08 } else { 0 };
        let mut out = vec![0x1f, 0x8b, 8, flags];
        out.extend_from_slice(&mtime.to_le_bytes());
        out.extend_from_slice(&[0, 3]);
        if let Some(n) = name {
            out.extend_from_slice(n.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
        out.extend_from_slice(&crate::crc::crc32(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn plain_gzip_lists_its_member() {
        let body = vec![b'z'; 70_000];
        let gz = gzip_member(&body, Some("notes.txt"), 1_700_000_000);
        let s = peek_archive(&gz, 10).unwrap();
        assert_eq!(s.kind, ArchiveKind::Gzip);
        assert_eq!(s.kind.extension(), "gz");
        assert_eq!(s.total_entries, 1);
        assert!(!s.truncated);
        let e = &s.entries[0];
        assert_eq!(e.name, "notes.txt");
        assert_eq!(e.uncompressed_size, 70_000);
        assert_eq!(e.compressed_size, gz.len() as u64 - 10 - 10 - 8);
        assert_eq!(e.modified, Some(1_700_000_000));
        assert_eq!(e.compression_method, Some(8));
        assert!(!e.encrypted && !e.is_dir);

        // Without a stored name, the archive's own name gives one.
        let gz = gzip_member(b"hello", None, 0);
        let s = peek_archive_named(&gz, 10, "Report.CSV.gz").unwrap();
        assert_eq!(s.entries[0].name, "Report.CSV");
        assert_eq!(s.entries[0].modified, None);
        assert_eq!(peek_archive(&gz, 10).unwrap().entries[0].name, "data");
        assert_eq!(gzip_member_name("x.tgz"), "x.tar");
        assert_eq!(gzip_member_name("blob"), "blob.out");

        // A stream cut short is listed, flagged and sized from what inflated.
        let gz = gzip_member(
            &(0..200_000u32)
                .map(|i| (i * 7 % 251) as u8)
                .collect::<Vec<_>>(),
            Some("a"),
            0,
        );
        let cut = &gz[..gz.len() / 2];
        let s = peek_archive(&cut, 10).unwrap();
        assert!(s.truncated);
        assert!(!s.warnings.is_empty());
        assert!(s.entries[0].uncompressed_size > 0);
        // A tar inside is still listed as a TAR.
        let tgz = gzip_member(&build_tar(&[("a.txt", b"x")]), None, 0);
        assert_eq!(peek_archive(&tgz, 10).unwrap().kind, ArchiveKind::TarGz);
    }

    #[test]
    fn entries_carry_times_and_encryption() {
        let mut zip = build_zip(&[("a.txt", b"secret", false), ("b.txt", b"plain", false)]);
        // Mark "a.txt" encrypted in its local and central headers.
        zip[6] |= 1;
        let cd = memmem::find(&zip, CDH_SIG).unwrap();
        zip[cd + 8] |= 1;
        let s = peek_archive(&zip, 10).unwrap();
        // DOS date 0x0021 = 1980-01-01, read as UTC.
        assert_eq!(s.entries[0].modified, Some(315_532_800));
        assert!(s.entries[0].encrypted);
        assert!(!s.entries[1].encrypted);
        let cut = &zip[..cd];
        let s = peek_archive(&cut, 10).unwrap();
        assert!(s.recovered_from_local_headers);
        assert!(s.entries[0].encrypted);
        assert_eq!(s.entries[1].modified, Some(315_532_800));

        let tar = build_tar(&[("x.txt", b"x")]);
        let s = peek_archive(&tar, 10).unwrap();
        assert_eq!(s.entries[0].modified, Some(0o14707135260));
        assert!(!s.entries[0].encrypted);

        // Extended timestamp (0x5455) wins over the DOS time.
        let mut f = ZipFields::default();
        let mut extra = vec![0x55, 0x54, 5, 0, 1];
        extra.extend_from_slice(&1_234_567_890u32.to_le_bytes());
        f.apply_extra(&extra, true);
        assert_eq!(f.modified, Some(1_234_567_890));
        assert_eq!(dos_time_to_unix(0x5630, 0x6734), Some(1_673_873_860));
        assert_eq!(dos_time_to_unix(0, 0), None);
    }

    #[test]
    fn zip_archive_reads_members_with_bounds() {
        let big = vec![b'q'; 100_000];
        let zip = build_zip(&[
            ("dir/", b"", false),
            ("a.txt", b"stored text", false),
            ("big.bin", &big, true),
        ]);
        let a = ZipArchive::parse(&zip, 0, 10).unwrap();
        assert_eq!(a.members.len(), 3);
        assert_eq!(a.declared, 3);
        assert!(!a.truncated && a.warnings.is_empty());
        assert!(a.members[0].is_dir());
        assert_eq!(
            a.read(a.find("a.txt").unwrap(), 1 << 20).unwrap(),
            b"stored text"
        );
        let m = a.find("big.bin").unwrap();
        assert_eq!(a.read(m, 1 << 20).unwrap(), big);
        assert!(matches!(
            a.read(m, 1000),
            Err(ZipError::TooLarge { size: 100_000, .. })
        ));
        assert!(a.find("missing").is_none());
        let a1 = ZipArchive::parse(&zip, 0, 1).unwrap();
        assert!(a1.truncated);
        assert_eq!(a1.declared, 3);

        // A lying size (a bomb that inflates far past its declared size) is
        // cut at declared + 1 bytes and rejected.
        let mut lying = a.clone();
        lying.members[2].uncompressed_size = 10;
        let err = lying.read(&lying.members[2], 1 << 20).unwrap_err();
        assert!(matches!(err, ZipError::Corrupt(_)), "{err}");

        // CRC, encryption and method are all checked.
        let mut bad = a.clone();
        bad.members[1].crc32 ^= 1;
        assert!(matches!(
            bad.read(&bad.members[1], 1 << 20),
            Err(ZipError::Corrupt(_))
        ));
        bad.members[1].flags |= 1;
        assert!(matches!(
            bad.read(&bad.members[1], 1 << 20),
            Err(ZipError::Encrypted(_))
        ));
        bad.members[1].flags = 0;
        bad.members[1].method = 14;
        assert!(matches!(
            bad.read(&bad.members[1], 1 << 20),
            Err(ZipError::UnsupportedMethod { method: 14, .. })
        ));

        // Listing a large archive from its tail: members before `base` are
        // listed but cannot be read.
        let base = 40u64;
        let tail = ZipArchive::parse(&zip[base as usize..], base, 10).unwrap();
        assert_eq!(tail.members.len(), 3);
        assert!(tail.read(&tail.members[0], 100).is_err());
        assert_eq!(
            tail.read(tail.find("big.bin").unwrap(), 1 << 20).unwrap(),
            big
        );

        assert!(matches!(
            ZipArchive::parse(b"not a zip at all, no end record here", 0, 10),
            Err(ZipError::Truncated(_))
        ));
    }

    /// Rewrites a classic ZIP from [`build_zip`] as ZIP64 (ZIP64 end record,
    /// locator and a saturated classic end record).
    fn to_zip64(zip: &[u8]) -> Vec<u8> {
        let eocd = zip.len() - 22;
        let entries = u64::from(le16_at(zip, eocd + 10).unwrap());
        let cd_size = u64::from(le32_at(zip, eocd + 12).unwrap());
        let cd_off = u64::from(le32_at(zip, eocd + 16).unwrap());
        let mut out = zip[..eocd].to_vec();
        let rec = out.len() as u64;
        out.extend_from_slice(EOCD64_SIG);
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(EOCD64_LOC_SIG);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&rec.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(EOCD_SIG);
        out.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        out.extend_from_slice(&[0xFF; 8]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip64_offsets_with_and_without_a_prefix() {
        let zip = build_zip(&[
            ("one.txt", b"first", false),
            ("two.txt", &[b't'; 3000], true),
        ]);
        let z64 = to_zip64(&zip);
        let a = ZipArchive::parse(&z64, 0, 10).unwrap();
        assert_eq!(a.members.len(), 2);
        assert!(a.warnings.is_empty(), "{:?}", a.warnings);
        assert_eq!(a.read(&a.members[1], 1 << 20).unwrap(), vec![b't'; 3000]);
        assert!(ZipArchive::parse_strict(&z64).is_ok());

        // A self-extractor stub in front: every recorded offset (including
        // the ZIP64 record's) is short by the stub length. The directory ends
        // at the ZIP64 record, not at the classic end record.
        let mut sfx = vec![0x4Du8; 777];
        sfx.extend_from_slice(&z64);
        let a = ZipArchive::parse(&sfx, 0, 10).unwrap();
        assert_eq!(a.members[0].local_header_offset, 777);
        assert_eq!(a.read(&a.members[0], 100).unwrap(), b"first");
        assert_eq!(a.read(&a.members[1], 1 << 20).unwrap(), vec![b't'; 3000]);
        let s = peek_archive(&z64, 10).unwrap();
        assert_eq!(s.total_entries, 2);
        assert_eq!(s.entries[1].uncompressed_size, 3000);

        // Writers may also keep real values in the classic record: the
        // directory still ends at the ZIP64 record (no phantom prefix).
        let mut real = z64.clone();
        let eocd = real.len() - 22;
        real[eocd + 8..eocd + 22].copy_from_slice(&zip[zip.len() - 14..]);
        let a = ZipArchive::parse(&real, 0, 10).unwrap();
        assert_eq!(a.members[0].local_header_offset, 0);
        assert_eq!(a.read(&a.members[0], 100).unwrap(), b"first");
    }

    #[test]
    fn strict_parse_and_verify() {
        let zip = build_zip(&[("a.txt", b"alpha", false), ("b.bin", &[7u8; 5000], true)]);
        let a = ZipArchive::parse_strict(&zip).unwrap();
        let mut budget = u64::MAX;
        for m in &a.members {
            a.verify(m, &mut budget).unwrap();
        }
        assert_eq!(budget, u64::MAX - 5000);
        // Trailing junk after the end record: strict parsing calls it truncated.
        let mut junk = zip.clone();
        junk.extend_from_slice(b"xx");
        assert!(matches!(
            ZipArchive::parse_strict(&junk),
            Err(ZipError::Truncated(_))
        ));
        assert!(ZipArchive::parse(&junk, 0, 10).is_ok());
        // An overwritten local header.
        let mut bad = zip.clone();
        bad[0] = b'X';
        let a = ZipArchive::parse_strict(&bad).unwrap();
        let err = a.verify(&a.members[0], &mut budget).unwrap_err();
        assert_eq!(
            err.to_string(),
            "local header of a.txt is missing (overwritten)"
        );
    }

    /// Recomputes a TAR header's checksum after an edit.
    fn seal(h: &mut [u8]) {
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h[..512].iter().map(|b| u32::from(*b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }

    /// One TAR header and its payload, padded to whole blocks.
    fn record(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = tar_header(name, payload.len() as u64, typeflag).to_vec();
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    /// PAX extended header records (`"<len> key=value\n"`, the length counting
    /// itself).
    fn pax(records: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in records {
            let body = format!(" {k}={v}\n");
            let mut len = body.len();
            while len != body.len() + len.to_string().len() {
                len = body.len() + len.to_string().len();
            }
            out.extend_from_slice(format!("{len}{body}").as_bytes());
        }
        out
    }

    fn names(s: &ArchiveSummary) -> Vec<&str> {
        s.entries.iter().map(|e| e.name.as_str()).collect()
    }

    /// Peeks the first `n` bytes of `data`.
    fn peek_prefix(data: &[u8], n: usize) -> Result<ArchiveSummary, PeekError> {
        let cut = &data[..n];
        peek_archive(&cut, 100)
    }

    fn warned(s: &ArchiveSummary, needle: &str) -> bool {
        s.warnings.iter().any(|w| w.contains(needle))
    }

    #[test]
    fn truncated_tar_is_flagged_and_keeps_complete_members() {
        // Headers at 0, 1536 and 2560; data ends at 3584, then the end marker.
        let tar = build_tar(&[
            ("a.txt", &[b'a'; 700]),
            ("b.txt", b"bee"),
            ("c.txt", b"sea"),
        ]);
        let s = peek_archive(&tar, 100).unwrap();
        assert_eq!(names(&s), ["a.txt", "b.txt", "c.txt"]);
        assert!(!s.truncated && s.warnings.is_empty(), "{:?}", s.warnings);

        // Cut inside a header.
        let s = peek_prefix(&tar, 2560 + 100).unwrap();
        assert_eq!(names(&s), ["a.txt", "b.txt"]);
        assert!(s.truncated);
        assert!(
            warned(&s, "inside the header at byte 2560"),
            "{:?}",
            s.warnings
        );
        // Cut inside a member's data: the member is listed, the archive flagged.
        let s = peek_prefix(&tar, 1000).unwrap();
        assert_eq!(names(&s), ["a.txt"]);
        assert!(s.truncated);
        assert!(warned(&s, "inside the member whose header is at byte 0"));
        // Cut inside the padding of the last member.
        let s = peek_prefix(&tar, 3072 + 3).unwrap();
        assert_eq!(s.entries.len(), 3);
        assert!(s.truncated);

        // Ending on a member boundary without the end marker is complete as far as it
        // goes (carved TARs often end there): not truncated, but noted.
        let s = peek_prefix(&tar, 3584).unwrap();
        assert_eq!(s.entries.len(), 3);
        assert!(!s.truncated);
        assert!(warned(&s, "end-of-archive marker is missing"));
        // One zero block ends the archive, as for GNU tar.
        let s = peek_prefix(&tar, 3584 + 512).unwrap();
        assert!(!s.truncated && s.warnings.is_empty());
        // The entry limit truncates without a warning.
        let s = peek_archive(&tar, 2).unwrap();
        assert!(s.truncated && s.warnings.is_empty());
        assert_eq!((s.entries.len(), s.total_entries), (2, 3));
    }

    #[test]
    fn damaged_later_headers_keep_earlier_members() {
        // Headers at 0, 1024 and 2048.
        let tar = build_tar(&[
            ("a.txt", b"first"),
            ("b.txt", b"second"),
            ("c.txt", b"third"),
        ]);
        // A bad checksum.
        let mut t = tar.clone();
        t[1024 + 5] ^= 0x20;
        let s = peek_archive(&t, 100).unwrap();
        assert_eq!(names(&s), ["a.txt"]);
        assert!(s.truncated);
        assert!(
            warned(&s, "header at byte 1024 is damaged"),
            "{:?}",
            s.warnings
        );
        // An octal size field that does not parse, under a valid checksum.
        let mut t = tar.clone();
        t[1024 + 124..1024 + 136].copy_from_slice(b"zzzzzzzzzzz\0");
        seal(&mut t[1024..1536]);
        let s = peek_archive(&t, 100).unwrap();
        assert_eq!(names(&s), ["a.txt"]);
        assert!(s.truncated);
        assert!(warned(&s, "corrupt size field"), "{:?}", s.warnings);
        // A base-256 size too large for 64 bits.
        let mut t = tar.clone();
        t[2048 + 124..2048 + 136].fill(0xFF);
        seal(&mut t[2048..2560]);
        let s = peek_archive(&t, 100).unwrap();
        assert_eq!(names(&s), ["a.txt", "b.txt"]);
        assert!(s.truncated);
        // The same damage in the first header is an error.
        let mut t = tar.clone();
        t[124..136].copy_from_slice(b"zzzzzzzzzzz\0");
        seal(&mut t[..512]);
        assert!(matches!(
            peek_archive(&t, 100),
            Err(PeekError::Corrupt("bad TAR size"))
        ));
        let mut t = tar.clone();
        t[5] ^= 0x20;
        assert!(matches!(
            peek_archive(&t, 100),
            Err(PeekError::NotAnArchive)
        ));
        // Through gzip, a damaged later header also keeps the earlier members.
        let mut t = tar.clone();
        t[1024 + 5] ^= 0x20;
        let s = peek_archive(&gzip(&t), 100).unwrap();
        assert_eq!((s.kind, names(&s)), (ArchiveKind::TarGz, vec!["a.txt"]));
        assert!(s.truncated);
    }

    #[test]
    fn truncated_or_damaged_tar_gz_keeps_members() {
        let bodies: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                (0..150)
                    .flat_map(|j| format!("line {j} of member {i}\n").into_bytes())
                    .collect()
            })
            .collect();
        let names_owned: Vec<String> = (0..8).map(|i| format!("dir/f{i}.txt")).collect();
        let members: Vec<(&str, &[u8])> = names_owned
            .iter()
            .zip(&bodies)
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let tar = build_tar(&members);
        let tgz = gzip(&tar);
        let s = peek_archive(&tgz, 100).unwrap();
        assert_eq!(s.entries.len(), 8);
        assert!(!s.truncated && s.warnings.is_empty(), "{:?}", s.warnings);
        let n = tgz.len();

        // A stream cut short keeps the members inflated before the cut.
        let s = peek_prefix(&tgz, n / 2).unwrap();
        assert_eq!(s.kind, ArchiveKind::TarGz);
        assert!(s.truncated);
        assert!((1..8).contains(&s.entries.len()), "{}", s.entries.len());
        assert_eq!(s.entries[0].name, "dir/f0.txt");
        assert!(warned(&s, "gzip stream is cut short"), "{:?}", s.warnings);

        // A missing or mismatched trailer: every member is listed, the archive flagged.
        let s = peek_prefix(&tgz, n - 8).unwrap();
        assert_eq!(s.entries.len(), 8);
        assert!(
            s.truncated && warned(&s, "trailer is missing"),
            "{:?}",
            s.warnings
        );
        for at in [n - 8, n - 1] {
            let mut bad = tgz.clone();
            bad[at] ^= 1;
            let s = peek_archive(&bad, 100).unwrap();
            assert_eq!(s.entries.len(), 8);
            assert!(
                s.truncated && warned(&s, "does not match"),
                "{:?}",
                s.warnings
            );
        }

        // Corrupt deflate data past the first members.
        let mut bad = tgz.clone();
        let at = 22 + (n - 30) * 3 / 4;
        for b in &mut bad[at..at + 16] {
            *b ^= 0x5A;
        }
        let s = peek_archive(&bad, 100).unwrap();
        assert!(s.truncated && !s.warnings.is_empty());
        assert_eq!(s.entries[0].name, "dir/f0.txt");

        // A TAR cut short inside an intact gzip stream.
        let s = peek_archive(&gzip(&tar[..5000]), 100).unwrap();
        assert!(s.truncated && !s.entries.is_empty());
        assert!(warned(&s, "inside the member"), "{:?}", s.warnings);
        assert!(!warned(&s, "gzip"), "{:?}", s.warnings);

        // Concatenated gzip members are one stream, split anywhere; padding after the
        // last member is ignored.
        let mut multi = gzip_member(&tar[..700], Some("part1"), 0);
        multi.extend(gzip_member(&tar[700..], None, 0));
        multi.extend([0u8; 100]);
        let s = peek_archive(&multi, 100).unwrap();
        assert_eq!(s.entries.len(), 8);
        assert!(!s.truncated && s.warnings.is_empty(), "{:?}", s.warnings);
        // A later member cut short is flagged.
        let s = peek_prefix(&multi, multi.len() - 100 - 30).unwrap();
        assert!(s.truncated && warned(&s, "cut short"), "{:?}", s.warnings);
        // A damaged header of a later member is flagged.
        let second = gzip_member(&tar[..700], Some("part1"), 0).len();
        let mut bad = multi.clone();
        bad.truncate(second + 5);
        let s = peek_archive(&bad, 100).unwrap();
        assert!(
            s.truncated && warned(&s, "member header"),
            "{:?}",
            s.warnings
        );
    }

    #[test]
    fn plain_gzip_members_and_trailers() {
        let mut two = gzip_member(b"hello ", Some("greeting.txt"), 0);
        two.extend(gzip_member(b"world\n", None, 0));
        let s = peek_archive(&two, 10).unwrap();
        assert_eq!(s.kind, ArchiveKind::Gzip);
        assert_eq!(s.entries[0].name, "greeting.txt");
        assert_eq!(s.entries[0].uncompressed_size, 12);
        assert!(!s.truncated && s.warnings.is_empty(), "{:?}", s.warnings);
        let one = gzip_member(b"hello world\n", None, 0);
        let s = peek_prefix(&one, one.len() - 8).unwrap();
        assert_eq!(s.entries[0].uncompressed_size, 12);
        assert!(
            s.truncated && warned(&s, "trailer is missing"),
            "{:?}",
            s.warnings
        );
        let mut bad = one.clone();
        let n = bad.len();
        bad[n - 5] ^= 1;
        let s = peek_archive(&bad, 10).unwrap();
        assert!(
            s.truncated && warned(&s, "does not match"),
            "{:?}",
            s.warnings
        );
    }

    #[test]
    fn gnu_long_names_and_links_are_metadata() {
        let long = format!("{}/name.txt", "long-directory".repeat(12));
        let target = format!("{}/target", "t".repeat(150));
        let huge = format!("{}/huge.bin", "h".repeat(5000));
        let mut tar = Vec::new();
        tar.extend(record(
            "././@LongLink",
            b'L',
            format!("{long}\0").as_bytes(),
        ));
        tar.extend(record(&long[..99], b'0', b"content"));
        // A symlink with a long target (`K`) and a long name (`L`).
        tar.extend(record(
            "././@LongLink",
            b'K',
            format!("{target}\0").as_bytes(),
        ));
        tar.extend(record("././@LongLink", b'L', b"link-with-long-target\0"));
        tar.extend(record("short-link", b'2', b""));
        // A name past the 4 KiB cap keeps its first 4 KiB.
        tar.extend(record("././@LongLink", b'L', huge.as_bytes()));
        tar.extend(record("huge-short", b'0', b"x"));
        tar.extend(record("plain.txt", b'0', b"plain"));
        tar.extend([0u8; 1024]);
        let want = [
            long.as_str(),
            "link-with-long-target",
            &huge[..4096],
            "plain.txt",
        ];
        let s = peek_archive(&tar, 100).unwrap();
        assert_eq!(names(&s), want);
        assert_eq!(s.total_entries, 4);
        assert!(!s.truncated && s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(s.entries[0].uncompressed_size, 7);
        assert_eq!(s.entries[0].header_offset, 1024);
        assert_eq!(s.entries[1].uncompressed_size, 0);
        let s = peek_archive(&gzip(&tar), 100).unwrap();
        assert_eq!(s.kind, ArchiveKind::TarGz);
        assert_eq!(names(&s), want);

        // A long name the data ends after is not listed.
        let mut cut = record("a.txt", b'0', b"a");
        cut.extend(record("././@LongLink", b'L', b"orphan-name\0"));
        let s = peek_archive(&cut, 100).unwrap();
        assert_eq!(names(&s), ["a.txt"]);
        assert!(s.truncated && warned(&s, "after an extended header"));

        // Old GNU headers keep times where ustar keeps its path prefix.
        let mut h = tar_header("gnu.txt", 1, b'0');
        h[257..265].copy_from_slice(b"ustar  \0");
        h[345..356].copy_from_slice(b"14707135260");
        seal(&mut h);
        let mut t = h.to_vec();
        t.extend([b'g'; 512]);
        t.extend([0u8; 1024]);
        assert_eq!(names(&peek_archive(&t, 10).unwrap()), ["gnu.txt"]);
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[345..356].fill(0);
        h[345..348].copy_from_slice(b"pre");
        seal(&mut h);
        t[..512].copy_from_slice(&h);
        assert_eq!(names(&peek_archive(&t, 10).unwrap()), ["pre/gnu.txt"]);
    }

    #[test]
    fn pax_headers_are_applied_not_listed() {
        let long = format!("{}/pax-file.bin", "p".repeat(200));
        let mut tar = Vec::new();
        // A global header is not a member, and its path names no member.
        let global = pax(&[("path", "global-name"), ("comment", "defaults")]);
        tar.extend(record("pax_global_header", b'g', &global));
        // The PAX size stands in for the header's (here zero).
        let one = pax(&[("path", &long), ("mtime", "1600000000.75"), ("size", "12")]);
        tar.extend(record("PaxHeader/one", b'x', &one));
        let mut r = record("short-one", b'0', b"twelve bytes");
        r[124..136].copy_from_slice(b"00000000000\0");
        seal(&mut r[..512]);
        tar.extend(r);
        // An empty path is ignored: the header's name stands.
        let two = pax(&[("path", ""), ("mtime", "1500000000")]);
        tar.extend(record("PaxHeader/two", b'x', &two));
        tar.extend(record("two.txt", b'0', b"2"));
        // An oversized PAX header is skipped with a warning.
        let big = pax(&[("comment", &"c".repeat(MAX_PAX_HEADER as usize + 10))]);
        tar.extend(record("PaxHeader/three", b'x', &big));
        tar.extend(record("three.txt", b'0', b"3"));
        tar.extend([0u8; 1024]);
        let want = [long.as_str(), "two.txt", "three.txt"];
        for data in [tar.clone(), gzip(&tar)] {
            let s = peek_archive(&data, 100).unwrap();
            assert_eq!(names(&s), want);
            assert_eq!(s.total_entries, 3);
            assert_eq!(s.entries[0].uncompressed_size, 12);
            assert_eq!(s.entries[0].modified, Some(1_600_000_000));
            assert_eq!(s.entries[1].modified, Some(1_500_000_000));
            assert!(!s.truncated);
            assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
            assert!(warned(&s, "PAX header"));
        }
    }

    #[test]
    fn find_nul_scans_in_growing_reads() {
        let mut data = vec![b'n'; 5000];
        data.push(0);
        assert_eq!(find_nul(&data, 0, 1 << 20), Some(5000));
        assert_eq!(find_nul(&data, 4999, 1 << 20), Some(5000));
        assert_eq!(find_nul(&data, 0, 100), None);
        assert_eq!(find_nul(&data, 5001, 100), None);
    }
}
