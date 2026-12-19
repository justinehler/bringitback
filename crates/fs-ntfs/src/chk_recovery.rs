//! `chkdsk` `FOUND.000` / `.CHK` forensic splitter and journal correlator.
//!
//! When Windows `chkdsk /f` salvages orphaned cluster chains, it dumps them into
//! `FOUND.000`, `FOUND.001`, ... directories as `FILE0000.CHK`, `FILE0001.CHK`, etc.,
//! frequently concatenating multiple unrelated files into a single `.CHK` blob when their
//! cluster chains lay adjacent on disk.
//!
//! This module:
//! 1. Detects `FOUND.xxx` directories and `.CHK` files on an NTFS volume.
//! 2. Identifies real file formats by magic bytes and structural validation (JPEG, PNG,
//!    PDF, ZIP/DOCX/XLSX/PPTX, MP4/MOV, MP3, FLAC, WAV, SQLite, ELF, PE, RTF, XML/HTML,
//!    UTF-8 text) and extracts embedded metadata (EXIF date/camera model, OOXML
//!    `docProps/core.xml` title/creator, PDF `/Title`, ID3v2 title/artist).
//! 3. Splits concatenated multi-file `.CHK` blobs on cluster-aligned internal file headers
//!    and trims cluster slack when exact format bounds are known.
//! 4. Correlates each `.CHK` / sub-slice's size, cluster LBA, and timestamps against
//!    pre-`chkdsk` `$UsnJrnl`, `$LogFile`, and orphaned `$I30`/`INDX` entries to propose
//!    original filenames, paths, and confidence scores.

use std::collections::HashMap;
use std::sync::Arc;

use bib_fs::{EntryKind, FilesystemDriver, FsEntry, ScanEvent, ScanMode, ScanOptions};
use bib_io::BlockDevice;

use crate::attr::FileName;
use crate::driver::NtfsDriver;
use crate::logfile::LogFileAnalysis;
use crate::record::ref_record;
use crate::usn::{reason as usn_reason, Journal};
use crate::util::{filetime_ms, sanitize_name, slice, u16_at, u32_at, u8_at, Result};

/// Maximum bytes read from a single `.CHK` file during forensic analysis (32 MiB).
pub const MAX_CHK_ANALYZE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum sub-slices split from a single `.CHK` file.
const MAX_SLICES_PER_CHK: usize = 1024;

/// Returns `true` if `name` matches a `chkdsk` salvage directory (`FOUND.000`..`FOUND.999`).
pub fn is_found_dir_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 9 {
        return false;
    }
    let prefix = name.get(..6).unwrap_or_default();
    let suffix = name.get(6..9).unwrap_or_default();
    prefix.eq_ignore_ascii_case("FOUND.") && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` if `name` ends with `.CHK` (case-insensitive).
pub fn is_chk_file_name(name: &str) -> bool {
    name.len() > 4
        && name
            .get(name.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".chk"))
}

/// Identified file format of a `.CHK` file or split sub-slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChkFileFormat {
    /// Canonical lowercase extension (without leading dot), e.g. `"jpg"`, `"docx"`, `"pdf"`.
    pub extension: &'static str,
    /// MIME type.
    pub mime: &'static str,
    /// Human-readable description.
    pub description: &'static str,
}

impl ChkFileFormat {
    /// Unknown binary data.
    pub const UNKNOWN: Self = Self {
        extension: "bin",
        mime: "application/octet-stream",
        description: "Unknown binary data",
    };
}

/// Metadata extracted directly from inside a `.CHK` slice's file structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmbeddedMetadata {
    /// Document or track title (PDF `/Title`, OOXML `dc:title`, ID3v2 `TIT2`).
    pub title: Option<String>,
    /// Author or artist (OOXML `dc:creator`, ID3v2 `TPE1`).
    pub author: Option<String>,
    /// Creation/capture date string (JPEG EXIF `DateTimeOriginal`).
    pub date: Option<String>,
    /// Camera make/model (JPEG EXIF).
    pub camera_model: Option<String>,
}

/// Input describing one `.CHK` file to analyze.
#[derive(Debug, Clone)]
pub struct ChkInput {
    /// Original path on the NTFS volume (e.g. `"/FOUND.000/FILE0000.CHK"`).
    pub path: String,
    /// Optional `FsEntry::id` on the volume.
    pub entry_id: Option<u64>,
    /// First logical cluster number (LCN) of the `.CHK` file, if non-resident.
    pub first_lcn: Option<u64>,
    /// File creation timestamp (ms since Unix epoch).
    pub created_ms: Option<i64>,
    /// File modification timestamp (ms since Unix epoch).
    pub modified_ms: Option<i64>,
    /// Raw `.CHK` file bytes.
    pub data: Vec<u8>,
}

/// One candidate original file record gathered from `$UsnJrnl`, `$LogFile`, or orphaned `INDX`.
#[derive(Debug, Clone)]
pub struct CorrelationCandidate {
    /// Original filename.
    pub name: String,
    /// Parent directory MFT record number.
    pub parent_record: u64,
    /// Optional known file size in bytes (from `$LogFile` / `INDX` `$FILE_NAME`).
    pub real_size: Option<u64>,
    /// Optional timestamp (ms since Unix epoch).
    pub timestamp_ms: Option<i64>,
    /// Optional MFT record number.
    pub mft_record: Option<u64>,
    /// Associated LCNs (from `$LogFile` attribute fragments).
    pub lcns: Vec<u64>,
    /// Source label (`"usn_journal"`, `"logfile"`, `"indx_orphan"`).
    pub source: &'static str,
}

/// Correlation database built from pre-`chkdsk` NTFS journals and orphaned directory nodes.
#[derive(Debug, Clone, Default)]
pub struct ChkCorrelationContext {
    /// Candidate deleted/historical filenames.
    pub candidates: Vec<CorrelationCandidate>,
    /// Known directory paths keyed by MFT record number (e.g. `20 -> "/Documents"`).
    pub dir_paths: HashMap<u64, String>,
}

impl ChkCorrelationContext {
    /// Populates candidates from a parsed `$UsnJrnl` [`Journal`].
    pub fn add_usn_journal(&mut self, journal: &Journal) {
        for (&(rec, _seq), h) in &journal.files {
            if h.last_name.is_empty()
                || is_chk_file_name(&h.last_name)
                || is_found_dir_name(&h.last_name)
            {
                continue;
            }
            // Prefer deleted or modified user files.
            let ts = h.deleted_at.unwrap_or(h.last_timestamp);
            let is_relevant = h.reasons
                & (usn_reason::FILE_DELETE
                    | usn_reason::FILE_CREATE
                    | usn_reason::DATA_EXTEND
                    | usn_reason::DATA_OVERWRITE
                    | usn_reason::CLOSE)
                != 0;
            if !is_relevant {
                continue;
            }
            self.candidates.push(CorrelationCandidate {
                name: h.last_name.clone(),
                parent_record: ref_record(h.last_parent_ref),
                real_size: None,
                timestamp_ms: filetime_ms(ts),
                mft_record: Some(rec),
                lcns: Vec::new(),
                source: "usn_journal",
            });
        }
    }

    /// Populates candidates from a mined `$LogFile` ([`LogFileAnalysis`]).
    pub fn add_logfile(&mut self, logfile: &LogFileAnalysis) {
        // Index LCNs per MFT record from attribute fragments.
        let mut lcn_map: HashMap<u64, Vec<u64>> = HashMap::new();
        for frag in &logfile.attribute_fragments {
            if let Some(rec) = frag.mft_record {
                if !frag.lcns.is_empty() {
                    lcn_map
                        .entry(rec)
                        .or_default()
                        .extend_from_slice(&frag.lcns);
                }
            }
        }
        for r in &logfile.recovered_names {
            if r.file_name.name.is_empty()
                || is_chk_file_name(&r.file_name.name)
                || is_found_dir_name(&r.file_name.name)
            {
                continue;
            }
            let lcns = r
                .mft_record
                .and_then(|rec| lcn_map.get(&rec))
                .cloned()
                .unwrap_or_default();
            self.candidates.push(CorrelationCandidate {
                name: r.file_name.name.clone(),
                parent_record: ref_record(r.file_name.parent_ref),
                real_size: (r.file_name.real_size > 0).then_some(r.file_name.real_size),
                timestamp_ms: filetime_ms(r.file_name.modified)
                    .or_else(|| filetime_ms(r.file_name.created)),
                mft_record: r.mft_record,
                lcns,
                source: "logfile",
            });
        }
    }

    /// Populates candidates from orphaned `$I30` `INDX` `$FILE_NAME` records.
    pub fn add_orphan_indx_names(&mut self, names: &[FileName]) {
        for n in names {
            if n.name.is_empty() || is_chk_file_name(&n.name) || is_found_dir_name(&n.name) {
                continue;
            }
            self.candidates.push(CorrelationCandidate {
                name: n.name.clone(),
                parent_record: ref_record(n.parent_ref),
                real_size: (n.real_size > 0).then_some(n.real_size),
                timestamp_ms: filetime_ms(n.modified).or_else(|| filetime_ms(n.created)),
                mft_record: None,
                lcns: Vec::new(),
                source: "indx_orphan",
            });
        }
    }
}

/// One recovered file (or split sub-slice) from a `FOUND.xxx/FILExxxx.CHK` file.
#[derive(Debug, Clone)]
pub struct RecoveredChkEntry {
    /// Path of the source `.CHK` file on the NTFS volume.
    pub source_chk_path: String,
    /// `FsEntry::id` of the source `.CHK` file, if available.
    pub source_entry_id: Option<u64>,
    /// Byte offset of this slice within the `.CHK` file (`0` for non-split files).
    pub slice_offset: u64,
    /// Length of this slice in bytes (with cluster slack trimmed when exact length is known).
    pub slice_len: u64,
    /// Estimated first LCN of this slice, if the source `.CHK` LCN is known.
    pub first_lcn: Option<u64>,
    /// Identified real file format.
    pub format: ChkFileFormat,
    /// Proposed recovered filename.
    pub proposed_name: String,
    /// Proposed full volume path (when parent directory could be correlated).
    pub proposed_path: Option<String>,
    /// Confidence score in `0.0..=1.0`.
    pub confidence: f32,
    /// Evidence explaining how the name/format was determined.
    pub match_reasons: Vec<String>,
    /// Embedded metadata extracted from the file's own headers.
    pub embedded_meta: EmbeddedMetadata,
}

/// Result of inspecting a byte slice's header and internal structure.
#[derive(Debug, Clone)]
struct FormatInspection {
    format: ChkFileFormat,
    /// Exact structural byte length if determinable (used to trim cluster slack & prevent
    /// false splits inside a container).
    exact_len: Option<usize>,
    /// `true` for strong binary/structured headers suitable for splitting concatenated blobs.
    strong_header: bool,
    meta: EmbeddedMetadata,
}

/// Identifies the real file format, optional exact length, and embedded metadata of `data`.
pub fn identify_format(data: &[u8]) -> (ChkFileFormat, EmbeddedMetadata, Option<usize>) {
    let insp = inspect_format_with_cluster(data, None);
    (insp.format, insp.meta, insp.exact_len)
}

fn has_strong_magic_header(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    if data.get(..3) == Some(&[0xFF, 0xD8, 0xFF])
        && data
            .get(3)
            .is_some_and(|&m| matches!(m, 0xE0..=0xEF | 0xDB | 0xC0 | 0xC2 | 0xFE))
    {
        return true;
    }
    if data.get(..8) == Some(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    if data.get(..5) == Some(b"%PDF-") {
        return true;
    }
    if data.get(..4) == Some(&[b'P', b'K', 0x03, 0x04]) {
        return true;
    }
    if data.len() >= 12
        && data.get(4..8) == Some(b"ftyp")
        && matches!(
            data.get(8..12).unwrap_or_default(),
            b"qt  "
                | b"M4A "
                | b"M4B "
                | b"isom"
                | b"iso2"
                | b"mp41"
                | b"mp42"
                | b"avc1"
                | b"M4V "
                | b"3gp4"
                | b"3gp5"
        )
    {
        return true;
    }
    if data.get(..4) == Some(b"fLaC") {
        return true;
    }
    if data.len() >= 12 && data.get(..4) == Some(b"RIFF") && data.get(8..12) == Some(b"WAVE") {
        return true;
    }
    if data.len() >= 10
        && data.get(..3) == Some(b"ID3")
        && data.get(3).is_some_and(|&v| matches!(v, 2..=4))
    {
        return true;
    }
    if data.get(..16) == Some(b"SQLite format 3\0") {
        return true;
    }
    if data.get(..4) == Some(&[0x7F, b'E', b'L', b'F']) {
        return true;
    }
    if data.len() >= 0x40 && data.get(..2) == Some(b"MZ") {
        if let Some(pe_off) = u32_at(data, 0x3C).and_then(|v| usize::try_from(v).ok()) {
            if slice(data, pe_off, 4) == Some(b"PE\0\0") {
                return true;
            }
        }
    }
    if data.get(..5) == Some(b"{\\rtf") {
        return true;
    }
    false
}

fn next_cluster_magic_boundary(data: &[u8], start_min: usize, cluster_size: usize) -> usize {
    if cluster_size == 0 || data.len() <= cluster_size {
        return data.len();
    }
    let mut off = start_min
        .max(cluster_size)
        .div_ceil(cluster_size)
        .saturating_mul(cluster_size);
    while off < data.len() {
        if let Some(tail) = data.get(off..) {
            if has_strong_magic_header(tail) {
                return off;
            }
        }
        off = off.saturating_add(cluster_size);
    }
    data.len()
}

fn inspect_format_with_cluster(data: &[u8], cluster_size: Option<usize>) -> FormatInspection {
    if data.len() < 4 {
        return FormatInspection {
            format: ChkFileFormat::UNKNOWN,
            exact_len: None,
            strong_header: false,
            meta: EmbeddedMetadata::default(),
        };
    }

    // JPEG: FF D8 FF followed by a valid marker byte.
    if data.get(..3) == Some(&[0xFF, 0xD8, 0xFF])
        && data
            .get(3)
            .is_some_and(|&m| matches!(m, 0xE0..=0xEF | 0xDB | 0xC0 | 0xC2 | 0xFE))
    {
        let (exact_len, meta) = inspect_jpeg(data);
        return FormatInspection {
            format: ChkFileFormat {
                extension: "jpg",
                mime: "image/jpeg",
                description: "JPEG image",
            },
            exact_len,
            strong_header: true,
            meta,
        };
    }

    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if data.get(..8) == Some(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "png",
                mime: "image/png",
                description: "PNG image",
            },
            exact_len: find_png_end(data),
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // PDF: %PDF-
    if data.get(..5) == Some(b"%PDF-") {
        let (exact_len, meta) = inspect_pdf(data, cluster_size);
        return FormatInspection {
            format: ChkFileFormat {
                extension: "pdf",
                mime: "application/pdf",
                description: "PDF document",
            },
            exact_len,
            strong_header: true,
            meta,
        };
    }

    // ZIP / OOXML (DOCX / XLSX / PPTX): PK\x03\x04
    if data.get(..4) == Some(&[b'P', b'K', 0x03, 0x04]) {
        return inspect_zip_ooxml(data, cluster_size);
    }

    // MP4 / MOV / M4A: ISO BMFF `ftyp` box at offset 4.
    if data.len() >= 12 && data.get(4..8) == Some(b"ftyp") {
        let brand = data.get(8..12).unwrap_or_default();
        let format = match brand {
            b"qt  " => Some(ChkFileFormat {
                extension: "mov",
                mime: "video/quicktime",
                description: "QuickTime movie",
            }),
            b"M4A " | b"M4B " => Some(ChkFileFormat {
                extension: "m4a",
                mime: "audio/mp4",
                description: "MPEG-4 audio",
            }),
            b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"M4V " | b"3gp4" | b"3gp5" => {
                Some(ChkFileFormat {
                    extension: "mp4",
                    mime: "video/mp4",
                    description: "MP4 video",
                })
            }
            _ => None,
        };
        if let Some(fmt) = format {
            return FormatInspection {
                format: fmt,
                exact_len: find_isobmff_end(data),
                strong_header: true,
                meta: EmbeddedMetadata::default(),
            };
        }
    }

    // FLAC: fLaC
    if data.get(..4) == Some(b"fLaC") {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "flac",
                mime: "audio/flac",
                description: "FLAC audio",
            },
            exact_len: None,
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // WAV: RIFF....WAVE
    if data.len() >= 12 && data.get(..4) == Some(b"RIFF") && data.get(8..12) == Some(b"WAVE") {
        let exact_len = u32_at(data, 4)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| n.checked_add(8))
            .filter(|&n| n >= 12 && n <= data.len());
        return FormatInspection {
            format: ChkFileFormat {
                extension: "wav",
                mime: "audio/wav",
                description: "WAVE audio",
            },
            exact_len,
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // MP3 with ID3v2 header
    if data.len() >= 10
        && data.get(..3) == Some(b"ID3")
        && data.get(3).is_some_and(|&v| matches!(v, 2..=4))
    {
        let meta = inspect_id3v2(data);
        return FormatInspection {
            format: ChkFileFormat {
                extension: "mp3",
                mime: "audio/mpeg",
                description: "MP3 audio (ID3v2)",
            },
            exact_len: None,
            strong_header: true,
            meta,
        };
    }

    // SQLite 3 database
    if data.get(..16) == Some(b"SQLite format 3\0") {
        let exact_len = inspect_sqlite_len(data);
        return FormatInspection {
            format: ChkFileFormat {
                extension: "sqlite",
                mime: "application/vnd.sqlite3",
                description: "SQLite 3 database",
            },
            exact_len,
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // ELF binary
    if data.get(..4) == Some(&[0x7F, b'E', b'L', b'F']) {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "elf",
                mime: "application/x-elf",
                description: "ELF executable/library",
            },
            exact_len: None,
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // PE / EXE / DLL: MZ + valid e_lfanew -> "PE\0\0"
    if data.len() >= 0x40 && data.get(..2) == Some(b"MZ") {
        if let Some(pe_off) = u32_at(data, 0x3C).and_then(|v| usize::try_from(v).ok()) {
            if slice(data, pe_off, 4) == Some(b"PE\0\0") {
                let chars = u16_at(data, pe_off + 22).unwrap_or(0);
                let is_dll = chars & 0x2000 != 0;
                return FormatInspection {
                    format: if is_dll {
                        ChkFileFormat {
                            extension: "dll",
                            mime: "application/vnd.microsoft.portable-executable",
                            description: "Windows PE DLL",
                        }
                    } else {
                        ChkFileFormat {
                            extension: "exe",
                            mime: "application/vnd.microsoft.portable-executable",
                            description: "Windows PE executable",
                        }
                    },
                    exact_len: None,
                    strong_header: true,
                    meta: EmbeddedMetadata::default(),
                };
            }
        }
    }

    // RTF: {\rtf
    if data.get(..5) == Some(b"{\\rtf") {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "rtf",
                mime: "application/rtf",
                description: "Rich Text Format document",
            },
            exact_len: None,
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // XML / HTML / UTF-8 text (skip leading UTF-8 BOM if present).
    let trimmed = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let trimmed_ws = trim_leading_ascii_ws(trimmed);
    if trimmed_ws.get(..5) == Some(b"<?xml") {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "xml",
                mime: "application/xml",
                description: "XML document",
            },
            exact_len: trim_trailing_zeros(data),
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }
    if starts_with_ignore_ascii_case(trimmed_ws, b"<!doctype html")
        || starts_with_ignore_ascii_case(trimmed_ws, b"<html")
    {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "html",
                mime: "text/html",
                description: "HTML document",
            },
            exact_len: trim_trailing_zeros(data),
            strong_header: true,
            meta: EmbeddedMetadata::default(),
        };
    }

    // MPEG audio frame sync (FF FB / FF F3 / FF F2) without ID3 header.
    if matches!(data.get(..2), Some([0xFF, 0xFB | 0xF3 | 0xF2])) {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "mp3",
                mime: "audio/mpeg",
                description: "MP3 audio",
            },
            exact_len: None,
            strong_header: false,
            meta: EmbeddedMetadata::default(),
        };
    }

    // UTF-8 plain text heuristic.
    let text_end = trim_trailing_zeros(data).unwrap_or(data.len());
    let sample = data.get(..text_end.min(4096)).unwrap_or_default();
    if !sample.is_empty() && is_plausible_utf8_text(sample) {
        return FormatInspection {
            format: ChkFileFormat {
                extension: "txt",
                mime: "text/plain",
                description: "UTF-8 text file",
            },
            exact_len: (text_end > 0 && text_end < data.len()).then_some(text_end),
            strong_header: false,
            meta: EmbeddedMetadata::default(),
        };
    }

    FormatInspection {
        format: ChkFileFormat::UNKNOWN,
        exact_len: None,
        strong_header: false,
        meta: EmbeddedMetadata::default(),
    }
}

fn trim_leading_ascii_ws(s: &[u8]) -> &[u8] {
    let idx = s
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(s.len());
    s.get(idx..).unwrap_or_default()
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(needle))
}

fn trim_trailing_zeros(data: &[u8]) -> Option<usize> {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    (end > 0).then_some(end)
}

fn is_plausible_utf8_text(sample: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(sample) else {
        return false;
    };
    let mut total = 0usize;
    let mut good = 0usize;
    for ch in s.chars() {
        total += 1;
        if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
            good += 1;
        }
    }
    total > 0 && good * 10 >= total * 9
}

fn inspect_jpeg(data: &[u8]) -> (Option<usize>, EmbeddedMetadata) {
    let mut meta = EmbeddedMetadata::default();
    let mut pos = 2usize;
    let mut steps = 0usize;
    while pos + 2 <= data.len() && steps < 4096 {
        steps += 1;
        if data.get(pos).copied() != Some(0xFF) {
            // Scan forward inside entropy-coded data for EOI (FF D9).
            if let Some(rel) = find_subslice(data.get(pos..).unwrap_or_default(), &[0xFF, 0xD9]) {
                return (Some(pos + rel + 2), meta);
            }
            return (None, meta);
        }
        while pos < data.len() && data.get(pos).copied() == Some(0xFF) {
            pos += 1;
        }
        let Some(marker) = u8_at(data, pos) else {
            break;
        };
        pos += 1;
        if marker == 0xD9 {
            return (Some(pos), meta);
        }
        if marker == 0x00 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        let Some(seg_len_be) = slice(data, pos, 2) else {
            break;
        };
        let seg_len = usize::from(u16::from_be_bytes([
            seg_len_be.first().copied().unwrap_or(0),
            seg_len_be.get(1).copied().unwrap_or(0),
        ]));
        if seg_len < 2 || pos + seg_len > data.len() {
            break;
        }
        // APP1 EXIF segment
        if marker == 0xE1 {
            if let Some(payload) = slice(data, pos + 2, seg_len - 2) {
                parse_exif_payload(payload, &mut meta);
            }
        }
        pos += seg_len;
        if marker == 0xDA {
            // Start of Scan: entropy-coded data follows until FF D9.
            if let Some(rel) = find_subslice(data.get(pos..).unwrap_or_default(), &[0xFF, 0xD9]) {
                return (Some(pos + rel + 2), meta);
            }
            return (None, meta);
        }
    }
    (None, meta)
}

fn parse_exif_payload(payload: &[u8], meta: &mut EmbeddedMetadata) {
    let Some(tiff) = payload.strip_prefix(b"Exif\0\0") else {
        return;
    };
    let le = match tiff.get(..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return,
    };
    let r16 = |o: usize| -> Option<u16> {
        let s = slice(tiff, o, 2)?;
        let a = [s.first().copied()?, s.get(1).copied()?];
        Some(if le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    };
    let r32 = |o: usize| -> Option<u32> {
        let s = slice(tiff, o, 4)?;
        let a = [
            s.first().copied()?,
            s.get(1).copied()?,
            s.get(2).copied()?,
            s.get(3).copied()?,
        ];
        Some(if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    if r16(2) != Some(42) {
        return;
    }
    let Some(ifd0) = r32(4).and_then(|v| usize::try_from(v).ok()) else {
        return;
    };
    let mut make = None;
    let mut model = None;
    let mut exif_ifd = None;
    parse_tiff_ifd(tiff, ifd0, &r16, &r32, |tag, val_str, val_u32| match tag {
        0x010F => make = val_str,
        0x0110 => model = val_str,
        0x0132 if meta.date.is_none() => meta.date = val_str,
        0x8769 => exif_ifd = val_u32.and_then(|v| usize::try_from(v).ok()),
        _ => {}
    });
    if let Some(sub) = exif_ifd {
        parse_tiff_ifd(tiff, sub, &r16, &r32, |tag, val_str, _| {
            if tag == 0x9003 && val_str.is_some() {
                meta.date = val_str;
            }
        });
    }
    meta.camera_model = match (make, model) {
        (Some(mk), Some(md)) => {
            if md
                .to_ascii_lowercase()
                .starts_with(&mk.to_ascii_lowercase())
            {
                Some(md)
            } else {
                Some(format!("{mk} {md}"))
            }
        }
        (None, Some(md)) => Some(md),
        (Some(mk), None) => Some(mk),
        (None, None) => None,
    };
}

fn parse_tiff_ifd(
    tiff: &[u8],
    ifd_off: usize,
    r16: &dyn Fn(usize) -> Option<u16>,
    r32: &dyn Fn(usize) -> Option<u32>,
    mut on_tag: impl FnMut(u16, Option<String>, Option<u32>),
) {
    let Some(count) = r16(ifd_off) else {
        return;
    };
    for i in 0..usize::from(count).min(128) {
        let e = ifd_off + 2 + i * 12;
        let (Some(tag), Some(ty), Some(cnt)) = (r16(e), r16(e + 2), r32(e + 4)) else {
            break;
        };
        let val_u32 = r32(e + 8);
        let val_str = if ty == 2 && cnt > 0 && cnt <= 128 {
            let n = cnt as usize;
            let bytes = if n <= 4 {
                slice(tiff, e + 8, n)
            } else {
                val_u32
                    .and_then(|o| usize::try_from(o).ok())
                    .and_then(|o| slice(tiff, o, n))
            };
            bytes.and_then(|b| {
                let s = String::from_utf8_lossy(b)
                    .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                    .to_string();
                (!s.is_empty()).then_some(s)
            })
        } else {
            None
        };
        on_tag(tag, val_str, val_u32);
    }
}

fn find_png_end(data: &[u8]) -> Option<usize> {
    let mut pos = 8usize;
    let mut chunks = 0usize;
    while pos + 12 <= data.len() && chunks < 65_536 {
        chunks += 1;
        let len_s = slice(data, pos, 4)?;
        let len = usize::try_from(u32::from_be_bytes([
            len_s.first().copied()?,
            len_s.get(1).copied()?,
            len_s.get(2).copied()?,
            len_s.get(3).copied()?,
        ]))
        .ok()?;
        let kind = slice(data, pos + 4, 4)?;
        let next = pos.checked_add(12)?.checked_add(len)?;
        if next > data.len() {
            return None;
        }
        pos = next;
        if kind == b"IEND" {
            return Some(pos);
        }
    }
    None
}

fn inspect_pdf(data: &[u8], cluster_size: Option<usize>) -> (Option<usize>, EmbeddedMetadata) {
    let bound = cluster_size.map_or(data.len(), |cs| next_cluster_magic_boundary(data, cs, cs));
    let search = data.get(..bound).unwrap_or(data);
    let mut meta = EmbeddedMetadata::default();
    if let Some(pos) = find_subslice(search, b"/Title") {
        let rest = search.get(pos + 6..).unwrap_or_default();
        let rest = trim_leading_ascii_ws(rest);
        if rest.first() == Some(&b'(') {
            if let Some(end) = rest
                .get(1..)
                .and_then(|r| r.iter().position(|&b| b == b')'))
            {
                if let Some(raw) = rest.get(1..1 + end.min(256)) {
                    let t = String::from_utf8_lossy(raw).trim().to_string();
                    if !t.is_empty() {
                        meta.title = Some(t);
                    }
                }
            }
        }
    }
    // Bound end search to the first `%%EOF` marker before the next cluster-aligned magic header
    // (taking optional CR/LF after it) so concatenated PDFs split cleanly.
    let exact_len = find_subslice(search, b"%%EOF").map(|idx| {
        let mut end = idx + 5;
        while end < search.len() && matches!(search.get(end), Some(b'\r' | b'\n')) {
            end += 1;
        }
        end
    });
    (exact_len, meta)
}

fn find_first_valid_eocd(data: &[u8], start: usize, bound: usize) -> Option<usize> {
    let limit = bound.min(data.len());
    let mut cur = start;
    while cur + 22 <= limit {
        let rel = find_subslice(data.get(cur..limit)?, &[b'P', b'K', 0x05, 0x06])?;
        let eocd = cur + rel;
        if let Some(comment_len) = u16_at(data, eocd + 20).map(usize::from) {
            let end = eocd.saturating_add(22).saturating_add(comment_len);
            if end <= limit {
                return Some(end);
            }
        }
        cur = eocd + 4;
    }
    None
}

fn inspect_zip_ooxml(data: &[u8], cluster_size: Option<usize>) -> FormatInspection {
    let mut is_docx = false;
    let mut is_xlsx = false;
    let mut is_pptx = false;
    let mut meta = EmbeddedMetadata::default();

    // Walk local file headers (bounded) to classify OOXML and read stored docProps/core.xml.
    let mut pos = 0usize;
    let mut entries = 0usize;
    while pos + 30 <= data.len() && entries < 1024 {
        if data.get(pos..pos + 4) != Some(&[b'P', b'K', 0x03, 0x04]) {
            break;
        }
        entries += 1;
        let method = u16_at(data, pos + 8).unwrap_or(0);
        let comp_size = usize::try_from(u32_at(data, pos + 18).unwrap_or(0)).unwrap_or(0);
        let name_len = usize::from(u16_at(data, pos + 26).unwrap_or(0));
        let extra_len = usize::from(u16_at(data, pos + 28).unwrap_or(0));
        let Some(name_bytes) = slice(data, pos + 30, name_len) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes);
        if name.starts_with("word/") {
            is_docx = true;
        } else if name.starts_with("xl/") {
            is_xlsx = true;
        } else if name.starts_with("ppt/") {
            is_pptx = true;
        }
        let body_start = pos + 30 + name_len + extra_len;
        if name.eq_ignore_ascii_case("docProps/core.xml") && method == 0 && comp_size <= 65_536 {
            if let Some(xml_bytes) = slice(data, body_start, comp_size) {
                let xml = String::from_utf8_lossy(xml_bytes);
                meta.title = extract_xml_tag(&xml, "dc:title");
                meta.author = extract_xml_tag(&xml, "dc:creator");
            }
        }
        let Some(next) = body_start.checked_add(comp_size) else {
            break;
        };
        if next <= pos || next > data.len() {
            break;
        }
        pos = next;
    }

    // Locate first valid EOCD (`PK\x05\x06`) before the next cluster-aligned magic header
    // so two concatenated ZIP/OOXML files in one `.CHK` blob split cleanly.
    let bound = cluster_size.map_or(data.len(), |cs| {
        next_cluster_magic_boundary(data, pos.max(cs), cs)
    });
    let exact_len = find_first_valid_eocd(data, pos, bound);

    let format = if is_docx {
        ChkFileFormat {
            extension: "docx",
            mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            description: "Microsoft Word (DOCX)",
        }
    } else if is_xlsx {
        ChkFileFormat {
            extension: "xlsx",
            mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            description: "Microsoft Excel (XLSX)",
        }
    } else if is_pptx {
        ChkFileFormat {
            extension: "pptx",
            mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            description: "Microsoft PowerPoint (PPTX)",
        }
    } else {
        ChkFileFormat {
            extension: "zip",
            mime: "application/zip",
            description: "ZIP archive",
        }
    };

    FormatInspection {
        format,
        exact_len,
        strong_header: true,
        meta,
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let after_open = xml.get(start..)?;
    let gt = after_open.find('>')?;
    let content = after_open.get(gt + 1..)?;
    let end = content.find(&close)?;
    let val = content.get(..end)?.trim().to_string();
    (!val.is_empty()).then_some(val)
}

fn find_isobmff_end(data: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    let mut boxes = 0usize;
    while pos + 8 <= data.len() && boxes < 1024 {
        boxes += 1;
        let sz_s = slice(data, pos, 4)?;
        let sz = usize::try_from(u32::from_be_bytes([
            sz_s.first().copied()?,
            sz_s.get(1).copied()?,
            sz_s.get(2).copied()?,
            sz_s.get(3).copied()?,
        ]))
        .ok()?;
        let kind = slice(data, pos + 4, 4)?;
        if !kind.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            break;
        }
        if sz < 8 || pos.checked_add(sz).is_none_or(|e| e > data.len()) {
            break;
        }
        pos += sz;
    }
    (pos >= 16).then_some(pos)
}

fn inspect_id3v2(data: &[u8]) -> EmbeddedMetadata {
    let mut meta = EmbeddedMetadata::default();
    if data.len() < 10 {
        return meta;
    }
    let version = u8_at(data, 3).unwrap_or(0);
    let tag_size = ((usize::from(u8_at(data, 6).unwrap_or(0) & 0x7F)) << 21)
        | ((usize::from(u8_at(data, 7).unwrap_or(0) & 0x7F)) << 14)
        | ((usize::from(u8_at(data, 8).unwrap_or(0) & 0x7F)) << 7)
        | usize::from(u8_at(data, 9).unwrap_or(0) & 0x7F);
    let end = (10 + tag_size).min(data.len()).min(65_536);
    if version < 3 {
        return meta;
    }
    let mut pos = 10usize;
    let mut frames = 0usize;
    while pos + 10 <= end && frames < 128 {
        frames += 1;
        let Some(fid) = slice(data, pos, 4) else {
            break;
        };
        if fid == [0, 0, 0, 0] {
            break;
        }
        let Some(sz_s) = slice(data, pos + 4, 4) else {
            break;
        };
        let fsize = if version == 4 {
            ((usize::from(sz_s.first().copied().unwrap_or(0) & 0x7F)) << 21)
                | ((usize::from(sz_s.get(1).copied().unwrap_or(0) & 0x7F)) << 14)
                | ((usize::from(sz_s.get(2).copied().unwrap_or(0) & 0x7F)) << 7)
                | usize::from(sz_s.get(3).copied().unwrap_or(0) & 0x7F)
        } else {
            u32::from_be_bytes([
                sz_s.first().copied().unwrap_or(0),
                sz_s.get(1).copied().unwrap_or(0),
                sz_s.get(2).copied().unwrap_or(0),
                sz_s.get(3).copied().unwrap_or(0),
            ]) as usize
        };
        if fsize == 0 || pos + 10 + fsize > end {
            break;
        }
        if fid == b"TIT2" || fid == b"TPE1" {
            if let Some(body) = slice(data, pos + 10, fsize) {
                let text = decode_id3_text(body);
                if fid == b"TIT2" && meta.title.is_none() {
                    meta.title = text;
                } else if fid == b"TPE1" && meta.author.is_none() {
                    meta.author = text;
                }
            }
        }
        pos += 10 + fsize;
    }
    meta
}

fn decode_id3_text(body: &[u8]) -> Option<String> {
    let enc = body.first().copied()?;
    let raw = body.get(1..)?;
    let s = match enc {
        0 | 3 => String::from_utf8_lossy(raw)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string(),
        1 | 2 => {
            // UTF-16 with optional BOM.
            let (le, bytes) = match raw.get(..2) {
                Some([0xFF, 0xFE]) => (true, raw.get(2..).unwrap_or_default()),
                Some([0xFE, 0xFF]) => (false, raw.get(2..).unwrap_or_default()),
                _ => (enc == 1, raw),
            };
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&a| {
                    if le {
                        u16::from_le_bytes(a)
                    } else {
                        u16::from_be_bytes(a)
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_string()
        }
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

fn inspect_sqlite_len(data: &[u8]) -> Option<usize> {
    let ps_raw = u16::from_be_bytes([u8_at(data, 16)?, u8_at(data, 17)?]);
    let page_size = if ps_raw == 1 {
        65_536usize
    } else {
        usize::from(ps_raw)
    };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
        return None;
    }
    let pages = u32::from_be_bytes([
        u8_at(data, 28)?,
        u8_at(data, 29)?,
        u8_at(data, 30)?,
        u8_at(data, 31)?,
    ]) as usize;
    let total = page_size.checked_mul(pages)?;
    (total >= page_size && total <= data.len()).then_some(total)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Splits a `.CHK` blob into one or more `(offset, len)` sub-slices by detecting internal
/// cluster-aligned file headers when `chkdsk` concatenated adjacent cluster chains.
pub fn split_chk_blob(data: &[u8], cluster_size: u32) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }
    let cs = (cluster_size.max(512) as usize).min(1024 * 1024);
    let mut split_points: Vec<usize> = vec![0];
    let first_insp = inspect_format_with_cluster(data, Some(cs));
    let mut min_next_split = first_insp
        .exact_len
        .map_or(cs, |el| el.div_ceil(cs).saturating_mul(cs).max(cs));

    let mut off = cs;
    while off < data.len() && split_points.len() < MAX_SLICES_PER_CHK {
        if off >= min_next_split {
            if let Some(tail) = data.get(off..) {
                let insp = inspect_format_with_cluster(tail, Some(cs));
                if insp.strong_header {
                    split_points.push(off);
                    min_next_split = insp.exact_len.map_or(off + cs, |el| {
                        off + el.div_ceil(cs).saturating_mul(cs).max(cs)
                    });
                }
            }
        }
        off = off.saturating_add(cs);
    }

    let mut slices = Vec::with_capacity(split_points.len());
    for (idx, &start) in split_points.iter().enumerate() {
        let raw_end = split_points.get(idx + 1).copied().unwrap_or(data.len());
        let raw_len = raw_end.saturating_sub(start);
        if raw_len == 0 {
            continue;
        }
        let sub = data.get(start..raw_end).unwrap_or_default();
        let insp = inspect_format_with_cluster(sub, Some(cs));
        let final_len = insp.exact_len.map_or(raw_len, |el| el.min(raw_len));
        slices.push((start, final_len));
    }
    slices
}

fn ext_of(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    let ext = name.get(dot + 1..)?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn extension_compatible(cand_ext: &str, detected_ext: &str) -> bool {
    if cand_ext == detected_ext {
        return true;
    }
    matches!(
        (cand_ext, detected_ext),
        ("jpeg", "jpg")
            | ("jpg", "jpeg")
            | ("m4v", "mp4")
            | ("db" | "sqlite3" | "db3", "sqlite")
            | ("htm", "html")
            | (
                "csv" | "log" | "md" | "ini" | "cfg" | "json" | "yaml" | "yml",
                "txt"
            )
    )
}

/// Analyzes `.CHK` files: identifies formats, splits concatenated multi-file `.CHK` blobs,
/// and correlates each slice against `$UsnJrnl`, `$LogFile`, orphaned `$I30`/`INDX`, and
/// embedded metadata to propose original names, paths, and confidence scores.
pub fn analyze_chk_files(
    inputs: &[ChkInput],
    ctx: &ChkCorrelationContext,
    cluster_size: u32,
) -> Vec<RecoveredChkEntry> {
    let cs = u64::from(cluster_size.max(512));
    let mut results = Vec::new();

    for input in inputs {
        let parts = split_chk_blob(&input.data, cluster_size);
        let multi = parts.len() > 1;
        let chk_stem = input
            .path
            .rsplit('/')
            .next()
            .unwrap_or("FILE")
            .trim_end_matches('.')
            .split('.')
            .next()
            .unwrap_or("FILE");

        for (part_idx, (off, len)) in parts.into_iter().enumerate() {
            let sub = input.data.get(off..off + len).unwrap_or_default();
            let (format, meta, _) = identify_format(sub);
            let slice_lcn = input.first_lcn.map(|l| l.saturating_add(off as u64 / cs));

            let mut best_score = 0.0f32;
            let mut best_cand: Option<&CorrelationCandidate> = None;
            let mut best_reasons: Vec<String> = Vec::new();

            for cand in &ctx.candidates {
                let mut score = 0.0f32;
                let mut reasons = Vec::new();

                let ext_ok =
                    ext_of(&cand.name).is_some_and(|e| extension_compatible(&e, format.extension));
                if format != ChkFileFormat::UNKNOWN && !ext_ok {
                    continue;
                }
                if ext_ok {
                    score += 0.35;
                    reasons.push(format!(
                        "extension matches .{} ({})",
                        format.extension, cand.source
                    ));
                }

                // Exact or cluster-slack size correlation.
                if let Some(csize) = cand.real_size {
                    let s_len = len as u64;
                    if csize == s_len {
                        score += 0.45;
                        reasons.push(format!("exact size match ({csize} bytes)"));
                    } else if s_len >= csize && s_len - csize < cs {
                        score += 0.35;
                        reasons.push(format!(
                            "size matches within 1 cluster slack ({csize} vs {s_len})"
                        ));
                    } else if !multi && csize == input.data.len() as u64 {
                        score += 0.40;
                        reasons.push(format!("matches full CHK size ({csize} bytes)"));
                    } else {
                        // Strong size mismatch penalizes candidate.
                        score -= 0.25;
                    }
                }

                // Cluster LBA match from $LogFile attribute fragments.
                if let Some(lcn) = slice_lcn {
                    if cand.lcns.contains(&lcn) {
                        score += 0.50;
                        reasons.push(format!("cluster LCN {lcn} matched in $LogFile"));
                    }
                }

                // Timestamp proximity.
                if let (Some(cts), Some(chk_ts)) =
                    (cand.timestamp_ms, input.modified_ms.or(input.created_ms))
                {
                    let delta_ms = (cts - chk_ts).unsigned_abs();
                    if delta_ms <= 5 * 60 * 1000 {
                        score += 0.20;
                        reasons.push("timestamp within 5 minutes of CHK".into());
                    } else if delta_ms <= 24 * 3600 * 1000 {
                        score += 0.10;
                        reasons.push("timestamp within 24 hours of CHK".into());
                    }
                }

                // Embedded title/author bonus.
                if let Some(ref title) = meta.title {
                    let lower_cand = cand.name.to_ascii_lowercase();
                    let lower_title = title.to_ascii_lowercase();
                    if lower_title.len() >= 3 && lower_cand.contains(&lower_title) {
                        score += 0.25;
                        reasons.push(format!("embedded title {:?} matches filename", title));
                    }
                }

                if score > best_score {
                    best_score = score;
                    best_cand = Some(cand);
                    best_reasons = reasons;
                }
            }

            let (proposed_name, proposed_path, confidence, mut match_reasons) =
                if let Some(cand) = best_cand.filter(|_| best_score >= 0.30) {
                    let parent = ctx.dir_paths.get(&cand.parent_record);
                    let full_path = parent.map(|p| {
                        if p == "/" {
                            format!("/{}", cand.name)
                        } else {
                            format!("{p}/{}", cand.name)
                        }
                    });
                    (
                        cand.name.clone(),
                        full_path,
                        best_score.clamp(0.0, 0.99),
                        best_reasons,
                    )
                } else if let Some((meta_name, meta_reason)) =
                    synthesize_name_from_metadata(&meta, format.extension)
                {
                    (meta_name, None, 0.45, vec![meta_reason])
                } else {
                    let fallback = if multi {
                        format!("{chk_stem}_part{part_idx}.{}", format.extension)
                    } else {
                        format!("{chk_stem}.{}", format.extension)
                    };
                    let conf = if format == ChkFileFormat::UNKNOWN {
                        0.05
                    } else {
                        0.25
                    };
                    (
                        fallback,
                        None,
                        conf,
                        vec![format!("identified by header as {}", format.description)],
                    )
                };

            if multi {
                match_reasons.push(format!(
                    "split from concatenated CHK blob at offset {off:#x} ({len} bytes)"
                ));
            }

            results.push(RecoveredChkEntry {
                source_chk_path: input.path.clone(),
                source_entry_id: input.entry_id,
                slice_offset: off as u64,
                slice_len: len as u64,
                first_lcn: slice_lcn,
                format,
                proposed_name,
                proposed_path,
                confidence,
                match_reasons,
                embedded_meta: meta,
            });
        }
    }

    results
}

fn synthesize_name_from_metadata(meta: &EmbeddedMetadata, ext: &str) -> Option<(String, String)> {
    if let (Some(author), Some(title)) = (&meta.author, &meta.title) {
        let stem = sanitize_name(&format!("{author} - {title}"), "recovered");
        return Some((
            format!("{stem}.{ext}"),
            format!("derived from embedded author/title ({author} - {title})"),
        ));
    }
    if let Some(title) = &meta.title {
        let stem = sanitize_name(title, "recovered");
        return Some((
            format!("{stem}.{ext}"),
            format!("derived from embedded title ({title:?})"),
        ));
    }
    if let Some(date) = &meta.date {
        let clean: String = date
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let stem = sanitize_name(&format!("IMG_{clean}"), "IMG");
        return Some((
            format!("{stem}.{ext}"),
            format!("derived from EXIF date ({date})"),
        ));
    }
    None
}

/// Scans an NTFS volume for `FOUND.xxx/*.CHK` files, loads `$UsnJrnl` and `$LogFile`,
/// and runs [`analyze_chk_files`].
pub fn analyze_chk_files_on_volume(dev: Arc<dyn BlockDevice>) -> Result<Vec<RecoveredChkEntry>> {
    let mounted = NtfsDriver.open(Arc::clone(&dev))?;
    let cluster_size = mounted.info().block_size.max(512);
    let mut entries: Vec<FsEntry> = Vec::new();
    mounted.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(batch) = ev {
            entries.extend(batch);
        }
    })?;

    let mut found_dir_ids: HashMap<u64, String> = HashMap::new();
    let mut ctx = ChkCorrelationContext::default();

    for e in &entries {
        if e.kind == EntryKind::Directory {
            if let Some(rec) = e
                .fs_meta
                .get("mft_record")
                .and_then(serde_json::Value::as_u64)
            {
                ctx.dir_paths.insert(rec, e.path.clone());
            }
            if is_found_dir_name(&e.name) {
                found_dir_ids.insert(e.id, e.path.clone());
            }
        }
    }

    // Load $UsnJrnl and $LogFile directly for correlation.
    if let Ok(boot) = crate::boot::BootSector::locate(dev.as_ref()) {
        let mft = crate::mft::Mft::locate(dev.as_ref(), &boot);
        if let Ok(Some(lf)) = crate::logfile::read_logfile(dev.as_ref(), &boot, &mft) {
            ctx.add_logfile(&lf);
        }
    }
    // Also populate USN journal candidates from any entry's fs_meta.usn or by scanning journal.
    let mut journal_entries = Vec::new();
    let mut jopts = ScanOptions::new(ScanMode::FastOnly);
    jopts.history_id = Some(crate::driver::JOURNAL_HISTORY_ID.to_string());
    if mounted
        .scan(&jopts, &mut |ev| {
            if let ScanEvent::EntriesBatch(batch) = ev {
                journal_entries.extend(batch);
            }
        })
        .is_ok()
    {
        for je in &journal_entries {
            if is_chk_file_name(&je.name)
                || is_found_dir_name(&je.name)
                || je.kind == EntryKind::Directory
            {
                continue;
            }
            let parent_rec = je
                .fs_meta
                .get("parent_record")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(5);
            let mft_rec = je
                .fs_meta
                .get("mft_record")
                .and_then(serde_json::Value::as_u64);
            ctx.candidates.push(CorrelationCandidate {
                name: je.name.clone(),
                parent_record: parent_rec,
                real_size: (je.size > 0).then_some(je.size),
                timestamp_ms: je.modified.or(je.created),
                mft_record: mft_rec,
                lcns: Vec::new(),
                source: "usn_journal",
            });
        }
    }

    let mut inputs = Vec::new();
    for e in &entries {
        if e.kind != EntryKind::File || !is_chk_file_name(&e.name) {
            continue;
        }
        let in_found = e
            .parent_id
            .is_some_and(|pid| found_dir_ids.contains_key(&pid));
        if !in_found {
            continue;
        }
        let read_len = usize::try_from(e.size.min(MAX_CHK_ANALYZE_BYTES as u64)).unwrap_or(0);
        let mut data = vec![0u8; read_len];
        let mut done = 0usize;
        while done < read_len {
            match mounted.read_entry_at(e, done as u64, data.get_mut(done..).unwrap_or_default()) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(_) => break,
            }
        }
        data.truncate(done);
        let first_lcn = e
            .extents
            .first()
            .and_then(|ext| ext.phys_offset)
            .map(|p| p / u64::from(cluster_size));
        inputs.push(ChkInput {
            path: e.path.clone(),
            entry_id: Some(e.id),
            first_lcn,
            created_ms: e.created,
            modified_ms: e.modified,
            data,
        });
    }

    Ok(analyze_chk_files(&inputs, &ctx, cluster_size))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::usn::{encode_v2, parse_usn_records, reason, Journal};

    fn minimal_png() -> Vec<u8> {
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        // IHDR chunk (13 bytes)
        v.extend_from_slice(&13u32.to_be_bytes());
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&[0u8; 13]);
        v.extend_from_slice(&[0u8; 4]); // CRC
                                        // IEND chunk (0 bytes)
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(b"IEND");
        v.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        v
    }

    fn minimal_pdf_with_title(title: &str) -> Vec<u8> {
        format!("%PDF-1.7\n1 0 obj\n<< /Title ({title}) >>\nendobj\n%%EOF\n").into_bytes()
    }

    fn minimal_docx_with_core_title(title: &str, creator: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let add_entry = |buf: &mut Vec<u8>, name: &str, content: &[u8]| {
            buf.extend_from_slice(&[b'P', b'K', 0x03, 0x04]);
            buf.extend_from_slice(&20u16.to_le_bytes()); // version
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&0u16.to_le_bytes()); // method = store
            buf.extend_from_slice(&0u32.to_le_bytes()); // time/date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc
            buf.extend_from_slice(&(content.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(content.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(name.as_bytes());
            buf.extend_from_slice(content);
        };
        add_entry(&mut out, "word/document.xml", b"<w:document/>");
        let core = format!(
            "<cp:coreProperties><dc:title>{title}</dc:title><dc:creator>{creator}</dc:creator></cp:coreProperties>"
        );
        add_entry(&mut out, "docProps/core.xml", core.as_bytes());
        // Minimal EOCD
        out.extend_from_slice(&[b'P', b'K', 0x05, 0x06]);
        out.extend_from_slice(&[0u8; 18]);
        out
    }

    fn minimal_jpeg_with_exif(date: &str, model: &str) -> Vec<u8> {
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset
                                                     // 2 entries: Model (0x0110), DateTime (0x0132)
        tiff.extend_from_slice(&2u16.to_le_bytes());
        let str_base = 8 + 2 + 2 * 12 + 4;
        let model_bytes = format!("{model}\0").into_bytes();
        let date_bytes = format!("{date}\0").into_bytes();
        // Entry 0: Model
        tiff.extend_from_slice(&0x0110u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes()); // ASCII
        tiff.extend_from_slice(&(model_bytes.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&(str_base as u32).to_le_bytes());
        // Entry 1: DateTime
        tiff.extend_from_slice(&0x0132u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&(date_bytes.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&((str_base + model_bytes.len()) as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        tiff.extend_from_slice(&model_bytes);
        tiff.extend_from_slice(&date_bytes);

        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);
        let seg_len = (app1.len() + 2) as u16;
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        jpg.extend_from_slice(&seg_len.to_be_bytes());
        jpg.extend_from_slice(&app1);
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22, 0xFF, 0xD9]);
        jpg
    }

    #[test]
    fn splits_concatenated_chk_and_correlates_with_usn_journal_and_metadata() {
        let cs = 4096usize;
        let png = minimal_png();
        let pdf = minimal_pdf_with_title("Quarterly Budget 2025");
        let docx = minimal_docx_with_core_title("Project Spec", "Justin");
        let jpg = minimal_jpeg_with_exif("2025:06:15 14:30:00", "Canon EOS R5");

        // Concatenate all 4 files on 4 KiB cluster boundaries inside one FILE0000.CHK!
        let mut blob = vec![0u8; 4 * cs];
        blob[0..png.len()].copy_from_slice(&png);
        blob[cs..cs + pdf.len()].copy_from_slice(&pdf);
        blob[2 * cs..2 * cs + docx.len()].copy_from_slice(&docx);
        blob[3 * cs..3 * cs + jpg.len()].copy_from_slice(&jpg);

        // Build a $UsnJrnl containing pre-chkdsk deleted filenames!
        let t_ft = 133_900_000_000_000_000u64;
        let t_ms = filetime_ms(t_ft);
        let mut usn_raw = Vec::new();
        usn_raw.extend_from_slice(&encode_v2(
            (1 << 48) | 41,
            (1 << 48) | 20,
            100,
            t_ft,
            reason::FILE_DELETE | reason::CLOSE,
            "architecture_diagram.png",
        ));
        usn_raw.extend_from_slice(&encode_v2(
            (1 << 48) | 42,
            (1 << 48) | 20,
            200,
            t_ft,
            reason::FILE_DELETE | reason::CLOSE,
            "Quarterly Budget 2025.pdf",
        ));
        let journal = Journal::build(&parse_usn_records(&usn_raw, 100));

        let mut ctx = ChkCorrelationContext::default();
        ctx.add_usn_journal(&journal);
        ctx.dir_paths.insert(20, "/Documents".into());

        let chk = ChkInput {
            path: "/FOUND.000/FILE0000.CHK".into(),
            entry_id: Some(70),
            first_lcn: Some(500),
            created_ms: t_ms,
            modified_ms: t_ms,
            data: blob,
        };

        let recovered = analyze_chk_files(&[chk], &ctx, cs as u32);
        assert_eq!(recovered.len(), 4);

        // Slice 0: PNG correlated with USN journal!
        assert_eq!(recovered[0].slice_offset, 0);
        assert_eq!(recovered[0].slice_len, png.len() as u64);
        assert_eq!(recovered[0].format.extension, "png");
        assert_eq!(recovered[0].proposed_name, "architecture_diagram.png");
        assert_eq!(
            recovered[0].proposed_path.as_deref(),
            Some("/Documents/architecture_diagram.png")
        );
        assert!(recovered[0].confidence >= 0.50);

        // Slice 1: PDF correlated with USN journal + embedded /Title boost!
        assert_eq!(recovered[1].slice_offset, cs as u64);
        assert_eq!(recovered[1].slice_len, pdf.len() as u64);
        assert_eq!(recovered[1].format.extension, "pdf");
        assert_eq!(recovered[1].proposed_name, "Quarterly Budget 2025.pdf");
        assert_eq!(
            recovered[1].embedded_meta.title.as_deref(),
            Some("Quarterly Budget 2025")
        );
        assert!(recovered[1].confidence >= 0.75);

        // Slice 2: DOCX not in USN -> synthesized from embedded docProps/core.xml!
        assert_eq!(recovered[2].slice_offset, (2 * cs) as u64);
        assert_eq!(recovered[2].format.extension, "docx");
        assert_eq!(recovered[2].proposed_name, "Justin - Project Spec.docx");

        // Slice 3: JPEG with EXIF date & camera model!
        assert_eq!(recovered[3].slice_offset, (3 * cs) as u64);
        assert_eq!(recovered[3].format.extension, "jpg");
        assert_eq!(
            recovered[3].embedded_meta.camera_model.as_deref(),
            Some("Canon EOS R5")
        );
        assert!(recovered[3].proposed_name.starts_with("IMG_2025_06_15"));
    }

    #[test]
    fn recognizes_found_dirs_and_chk_names() {
        assert!(is_found_dir_name("FOUND.000"));
        assert!(is_found_dir_name("found.012"));
        assert!(!is_found_dir_name("FOUND.00"));
        assert!(!is_found_dir_name("FOUND.ABC"));
        assert!(is_chk_file_name("FILE0000.CHK"));
        assert!(is_chk_file_name("file1234.chk"));
        assert!(!is_chk_file_name(".chk"));
    }

    #[test]
    fn splits_two_concatenated_pdfs_and_two_concatenated_zips_in_one_chk() {
        let cs = 4096usize;
        let pdf1 = minimal_pdf_with_title("First Report");
        let pdf2 = minimal_pdf_with_title("Second Report");
        let mut pdf_blob = vec![0u8; 2 * cs];
        pdf_blob[0..pdf1.len()].copy_from_slice(&pdf1);
        pdf_blob[cs..cs + pdf2.len()].copy_from_slice(&pdf2);

        let pdf_parts = split_chk_blob(&pdf_blob, cs as u32);
        assert_eq!(pdf_parts, vec![(0, pdf1.len()), (cs, pdf2.len())]);

        let docx1 = minimal_docx_with_core_title("Alpha Doc", "Alice");
        let docx2 = minimal_docx_with_core_title("Beta Doc", "Bob");
        let mut zip_blob = vec![0u8; 2 * cs];
        zip_blob[0..docx1.len()].copy_from_slice(&docx1);
        zip_blob[cs..cs + docx2.len()].copy_from_slice(&docx2);

        let zip_parts = split_chk_blob(&zip_blob, cs as u32);
        assert_eq!(zip_parts, vec![(0, docx1.len()), (cs, docx2.len())]);

        // Also verify all 4 concatenated (2 PDFs + 2 ZIPs in a single .CHK blob) split cleanly!
        let mut all_blob = vec![0u8; 4 * cs];
        all_blob[0..pdf1.len()].copy_from_slice(&pdf1);
        all_blob[cs..cs + pdf2.len()].copy_from_slice(&pdf2);
        all_blob[2 * cs..2 * cs + docx1.len()].copy_from_slice(&docx1);
        all_blob[3 * cs..3 * cs + docx2.len()].copy_from_slice(&docx2);

        let all_parts = split_chk_blob(&all_blob, cs as u32);
        assert_eq!(
            all_parts,
            vec![
                (0, pdf1.len()),
                (cs, pdf2.len()),
                (2 * cs, docx1.len()),
                (3 * cs, docx2.len()),
            ]
        );
    }
}
