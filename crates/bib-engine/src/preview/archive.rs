//! Bounded archive listings for inline previews: ZIP (central directory, ZIP64,
//! self-extractor prefixes), TAR (ustar, GNU long names, pax headers) and gzip
//! (`.tar.gz` / `.tgz` and plain `.gz`).
//!
//! This is a thin adapter over [`bib_carver::archive_peek`], which owns the parsers:
//! here the listing is mapped onto the engine's wire types, entry names are cleaned
//! of control characters ([`clean_name`]) and times are converted to milliseconds.
//! Every listing works on an in-memory buffer of at most [`MAX_INPUT`] bytes and keeps
//! at most [`MAX_ENTRIES`] entries; decompression is bounded by the carver (a gzip
//! stream inflates at most 32 MiB, a ZIP member at most its declared size), so a
//! hostile or corrupt archive costs bounded time and memory. Nothing is written to
//! disk.

use bib_carver::archive_peek::{
    self, ArchiveKind, ArchiveSummary, PeekError, ZipArchive, ZipError, ZipMember,
};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Largest archive buffer accepted (16 MiB).
pub const MAX_INPUT: usize = 16 << 20;
/// Most entries listed per archive.
pub const MAX_ENTRIES: usize = 1_000;
/// Most bytes inflated from the parts of one Office document, all parts together.
pub const MAX_INFLATED: usize = 64 << 20;
/// Longest entry path kept (longer ones are cut, on a character boundary).
const MAX_PATH: usize = 4096;
/// Name the carver gives a GNU long-name or long-link pseudo-entry it does not fold.
const GNU_LONGLINK: &str = "././@LongLink";

/// Archive container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    /// PKZIP (also `.jar`, `.apk`, Office Open XML containers).
    Zip,
    /// POSIX / GNU tar.
    Tar,
    /// gzip-compressed tar.
    TarGz,
    /// A single gzip-compressed file.
    Gzip,
}

/// One archive member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    /// Path inside the archive (`/`-separated, as stored; never used as a file path).
    pub path: String,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// Stored (compressed) size, when the format records one.
    pub compressed_size: Option<u64>,
    /// `true` for folders.
    pub is_dir: bool,
    /// Modification time, milliseconds since the Unix epoch.
    pub modified: Option<i64>,
    /// `true` when the member is encrypted (ZIP).
    pub encrypted: bool,
}

/// The listing of an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePreview {
    /// Container format.
    pub format: ArchiveFormat,
    /// Listed entries (at most [`MAX_ENTRIES`]).
    pub entries: Vec<ArchiveEntry>,
    /// Entries the archive declares (ZIP) or that were walked (TAR); may exceed
    /// `entries.len()`.
    pub total_entries: u64,
    /// Sum of the listed entries' uncompressed sizes.
    pub total_size: u64,
    /// `true` when the listing stopped early (entry limit, input limit, damage).
    pub truncated: bool,
    /// Problems met while reading (corrupt headers, unsupported features).
    pub warnings: Vec<String>,
}

fn bad(msg: impl Into<String>) -> EngineError {
    EngineError::InvalidArgument(msg.into())
}

/// The engine error for a ZIP member or directory the carver refused.
pub(crate) fn zip_error(e: ZipError) -> EngineError {
    match e {
        ZipError::Encrypted(_) | ZipError::UnsupportedMethod { .. } => {
            EngineError::Unsupported(e.to_string())
        }
        _ => bad(e.to_string()),
    }
}

fn peek_error(e: PeekError) -> EngineError {
    match e {
        PeekError::Io(e) => EngineError::Io(e),
        other => bad(other.to_string()),
    }
}

/// A length-bounded name from archive metadata, with control characters replaced so a
/// name cannot smuggle terminal escapes into a listing.
pub(crate) fn clean_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    if out.len() > MAX_PATH {
        let mut cut = MAX_PATH;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// Unix seconds (as the carver reports them) in milliseconds.
fn ms(secs: Option<i64>) -> Option<i64> {
    secs.map(|s| s.saturating_mul(1000))
}

fn preview(
    format: ArchiveFormat,
    entries: Vec<ArchiveEntry>,
    total_entries: u64,
    truncated: bool,
    warnings: Vec<String>,
) -> ArchivePreview {
    ArchivePreview {
        format,
        total_size: entries
            .iter()
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add),
        total_entries,
        truncated: truncated || total_entries > entries.len() as u64,
        entries,
        warnings,
    }
}

fn zip_entry(m: &ZipMember) -> ArchiveEntry {
    ArchiveEntry {
        path: clean_name(&m.name),
        size: m.uncompressed_size,
        compressed_size: Some(m.compressed_size),
        is_dir: m.is_dir(),
        modified: ms(m.modified),
        encrypted: m.is_encrypted(),
    }
}

/// Maps a carver listing onto the engine's, dropping GNU pseudo-entries.
fn from_summary(format: ArchiveFormat, s: ArchiveSummary) -> ArchivePreview {
    let listed = s.entries.len();
    let entries: Vec<ArchiveEntry> = s
        .entries
        .into_iter()
        .filter(|e| e.name != GNU_LONGLINK)
        .map(|e| {
            let path = clean_name(&e.name);
            let is_dir = e.is_dir || path.ends_with('/');
            let tar = matches!(format, ArchiveFormat::Tar | ArchiveFormat::TarGz);
            ArchiveEntry {
                size: if is_dir { 0 } else { e.uncompressed_size },
                compressed_size: (!tar).then_some(e.compressed_size),
                is_dir,
                modified: ms(e.modified),
                encrypted: e.encrypted,
                path,
            }
        })
        .collect();
    let dropped = (listed - entries.len()) as u64;
    preview(
        format,
        entries,
        s.total_entries.saturating_sub(dropped),
        s.truncated,
        s.warnings,
    )
}

// ---------------------------------------------------------------------- ZIP

/// Lists a ZIP archive. `data` holds the archive bytes from offset `base` to its end
/// (`base == 0` for the whole archive; a larger file can be listed from its tail).
///
/// A whole archive without an end-of-central-directory record (a carved or cut-short
/// file) is listed from its local file headers and marked truncated.
pub fn list_zip(data: &[u8], base: u64) -> Result<ArchivePreview> {
    if data.len() > MAX_INPUT {
        return Err(bad("archive buffer over the preview limit"));
    }
    match ZipArchive::parse(data, base, MAX_ENTRIES) {
        Ok(zip) => Ok(preview(
            ArchiveFormat::Zip,
            zip.members.iter().map(zip_entry).collect(),
            zip.declared,
            zip.truncated,
            zip.warnings,
        )),
        Err(ZipError::Truncated(why)) if base == 0 => {
            let s = archive_peek::peek_archive(&data, MAX_ENTRIES)
                .ok()
                .filter(|s| {
                    !matches!(
                        s.kind,
                        ArchiveKind::Tar | ArchiveKind::TarGz | ArchiveKind::Gzip
                    )
                })
                .ok_or_else(|| bad(why))?;
            let mut p = from_summary(ArchiveFormat::Zip, s);
            p.truncated = true;
            p.warnings
                .push("the central directory is missing: listed from local file headers".into());
            Ok(p)
        }
        Err(e) => Err(zip_error(e)),
    }
}

// ---------------------------------------------------------------------- TAR

/// `true` when `data` starts with a tar header (ustar magic or a valid checksum).
pub fn looks_like_tar(data: &[u8]) -> bool {
    let Some(h) = data.get(..512) else {
        return false;
    };
    h.get(257..262) == Some(b"ustar".as_slice())
        || archive_peek::peek_archive(&h, 1).is_ok_and(|s| s.kind == ArchiveKind::Tar)
}

/// Where a TAR walk over `data` stopped short of its end-of-archive marker, if it
/// did: the carver ends a listing quietly at a damaged header or the end of the data.
fn tar_stop(data: &[u8], s: &ArchiveSummary) -> Option<u64> {
    if s.truncated {
        return None; // the entry limit, already reported
    }
    let last = s.entries.last()?;
    let next = last
        .uncompressed_size
        .div_ceil(512)
        .checked_mul(512)
        .and_then(|n| n.checked_add(last.header_offset)?.checked_add(512))
        .unwrap_or(u64::MAX);
    let len = data.len() as u64;
    if next == len {
        return None;
    }
    let block = usize::try_from(next)
        .ok()
        .and_then(|n| data.get(n..n.checked_add(512)?));
    match block {
        Some(b) if b.iter().all(|&x| x == 0) => None,
        _ => Some(next.min(len)),
    }
}

/// Lists a tar archive held in `data` (the input may be cut short: the listing then
/// stops at the last complete header and is marked truncated).
pub fn list_tar(data: &[u8]) -> Result<ArchivePreview> {
    if !looks_like_tar(data) {
        return Err(bad("not a tar archive"));
    }
    let s = archive_peek::peek_archive(&data, MAX_ENTRIES).map_err(peek_error)?;
    if s.kind != ArchiveKind::Tar {
        return Err(bad("not a tar archive"));
    }
    let stop = tar_stop(data, &s);
    let mut p = from_summary(ArchiveFormat::Tar, s);
    if let Some(at) = stop {
        p.truncated = true;
        p.warnings.push(format!(
            "the tar listing stops at byte {at}: the archive is damaged or cut short"
        ));
    }
    Ok(p)
}

// ---------------------------------------------------------------------- gzip

/// Lists a gzip file: the tar inside a `.tar.gz` / `.tgz`, or the single compressed
/// file otherwise. `name` is the archive's own file name (used for a plain `.gz`).
pub fn list_gzip(data: &[u8], name: &str) -> Result<ArchivePreview> {
    if data.len() > MAX_INPUT {
        return Err(bad("archive buffer over the preview limit"));
    }
    if data.get(..3) != Some([0x1f, 0x8b, 8].as_slice()) {
        return Err(bad("not a gzip stream"));
    }
    let s = archive_peek::peek_archive_named(&data, MAX_ENTRIES, name).map_err(peek_error)?;
    let format = match s.kind {
        ArchiveKind::TarGz => ArchiveFormat::TarGz,
        ArchiveKind::Gzip => ArchiveFormat::Gzip,
        _ => return Err(bad("not a gzip stream")),
    };
    let mut p = from_summary(format, s);
    if format == ArchiveFormat::Gzip {
        // The stored size of a plain `.gz` is the file itself.
        for e in &mut p.entries {
            e.compressed_size = Some(data.len() as u64);
        }
    }
    Ok(p)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
pub(crate) mod tests {
    use bib_io::checksum::crc32_ieee as crc32;

    use super::*;

    /// Builds a ZIP archive: `(name, content, deflate?)`.
    pub(crate) fn zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, content, deflate) in files {
            let (method, body) = if deflate {
                (8u16, miniz_oxide::deflate::compress_to_vec(content, 6))
            } else {
                (0u16, content.to_vec())
            };
            let crc = crc32(content);
            let off = out.len() as u32;
            // 2024-05-17 13:45:30 in DOS format.
            let date: u16 = ((2024 - 1980) << 9) | (5 << 5) | 17;
            let time: u16 = (13 << 11) | (45 << 5) | 15;
            let mut fixed = Vec::new();
            fixed.extend(0x0800u16.to_le_bytes());
            fixed.extend(method.to_le_bytes());
            fixed.extend(time.to_le_bytes());
            fixed.extend(date.to_le_bytes());
            fixed.extend(crc.to_le_bytes());
            fixed.extend((body.len() as u32).to_le_bytes());
            fixed.extend((content.len() as u32).to_le_bytes());
            fixed.extend((name.len() as u16).to_le_bytes());
            out.extend(b"PK\x03\x04");
            out.extend(20u16.to_le_bytes());
            out.extend(&fixed);
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&body);
            cd.extend(b"PK\x01\x02");
            cd.extend(20u16.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(&fixed);
            cd.extend([0u8; 8]);
            cd.extend(0u32.to_le_bytes());
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    /// Builds a ustar archive: `(path, content)`; a path ending in `/` is a folder.
    pub(crate) fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(path, content) in files {
            let mut h = [0u8; 512];
            let is_dir = path.ends_with('/');
            h[..path.len()].copy_from_slice(path.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let size = if is_dir { 0 } else { content.len() };
            h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
            h[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
            h[156] = if is_dir { b'5' } else { b'0' };
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend(h);
            if !is_dir {
                out.extend(content);
                out.resize(out.len().div_ceil(512) * 512, 0);
            }
        }
        out.extend([0u8; 1024]);
        out
    }

    pub(crate) fn gzip(data: &[u8], name: Option<&str>) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, if name.is_some() { 0x08 } else { 0 }];
        out.extend(1_700_000_000u32.to_le_bytes());
        out.extend([0, 3]);
        if let Some(n) = name {
            out.extend(n.as_bytes());
            out.push(0);
        }
        out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
        out.extend(crc32(data).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn zip_listing_reads_the_central_directory() {
        let z = zip(&[
            ("docs/", b"", false),
            ("docs/readme.txt", b"hello zip world", false),
            ("big.bin", &[7u8; 10_000], true),
        ]);
        let p = list_zip(&z, 0).unwrap();
        assert_eq!(p.format, ArchiveFormat::Zip);
        assert_eq!(p.total_entries, 3);
        assert!(!p.truncated);
        assert!(p.entries[0].is_dir);
        assert_eq!(p.entries[1].path, "docs/readme.txt");
        assert_eq!(p.entries[1].size, 15);
        assert_eq!(p.entries[2].size, 10_000);
        assert!(p.entries[2].compressed_size.unwrap() < 10_000);
        // 2024-05-17 13:45:30 UTC
        assert_eq!(p.entries[1].modified, Some(1_715_953_530_000));
        // Members inflate with CRC checks.
        let a = ZipArchive::parse(&z, 0, 10).unwrap();
        let m = a.find("big.bin").unwrap();
        assert_eq!(a.read(m, 1 << 20).unwrap(), vec![7u8; 10_000]);
    }

    #[test]
    fn zip_listing_from_the_tail_of_a_large_archive() {
        let mut z = vec![0u8; 5000];
        z.extend(zip(&[("a.txt", b"aaaa", false), ("b.txt", b"bbbb", false)]));
        // A prefix (self-extractor stub) shifts every offset; the tail still lists.
        let p = list_zip(&z, 0).unwrap();
        assert_eq!(p.entries.len(), 2);
        let a = ZipArchive::parse(&z, 0, 10).unwrap();
        assert_eq!(a.read(a.find("b.txt").unwrap(), 100).unwrap(), b"bbbb");
        // Only the central directory and the EOCD (2 × 51 + 22 bytes) are needed.
        let base = z.len() - (2 * 51 + 22);
        let p = list_zip(&z[base..], base as u64).unwrap();
        assert_eq!(p.entries.len(), 2);
    }

    #[test]
    fn zip_without_an_end_record_lists_local_headers() {
        let z = zip(&[("a.txt", b"aaaa", false), ("b.txt", b"bbbb", false)]);
        let cut = &z[..z.len() - 22];
        let p = list_zip(cut, 0).unwrap();
        assert!(p.truncated);
        assert_eq!(p.entries.len(), 2);
        assert_eq!(p.entries[1].path, "b.txt");
        assert!(p.warnings.iter().any(|w| w.contains("local file headers")));
        // From a tail, no local headers are in reach: an error.
        assert!(list_zip(&cut[10..], 10).is_err());
    }

    #[test]
    fn zip_entry_limit_and_bomb_guard() {
        let names: Vec<String> = (0..1100).map(|i| format!("f{i}.txt")).collect();
        let files: Vec<(&str, &[u8], bool)> = names
            .iter()
            .map(|n| (n.as_str(), &b"x"[..], false))
            .collect();
        let p = list_zip(&zip(&files), 0).unwrap();
        assert_eq!(p.entries.len(), MAX_ENTRIES);
        assert_eq!(p.total_entries, 1100);
        assert!(p.truncated);

        // A member that claims 1 KiB but inflates to 8 MiB is refused, not inflated.
        let bomb = vec![0u8; 8 << 20];
        let mut z = zip(&[("bomb.bin", &bomb, true)]);
        let a = ZipArchive::parse(&z, 0, 10).unwrap();
        assert!(a.read(&a.members[0], 1 << 20).is_err());
        // Lie about the size in the central directory: inflation stops at the cap.
        let cd = z.len() - 22 - (46 + 8);
        z[cd + 24..cd + 28].copy_from_slice(&1024u32.to_le_bytes());
        let a = ZipArchive::parse(&z, 0, 10).unwrap();
        let err = a.read(&a.members[0], 1 << 20).unwrap_err().to_string();
        assert!(err.contains("bomb.bin"), "{err}");
    }

    #[test]
    fn names_are_cleaned_of_control_characters() {
        let z = zip(&[("evil\x1b[31m\u{7}.txt", b"x", false)]);
        let p = list_zip(&z, 0).unwrap();
        assert_eq!(p.entries[0].path, "evil\u{FFFD}[31m\u{FFFD}.txt");
        let long = "n".repeat(5000);
        assert_eq!(clean_name(&long).len(), MAX_PATH);
        assert_eq!(clean_name(&"é".repeat(3000)).len(), MAX_PATH);
    }

    #[test]
    fn corrupt_zips_fail_cleanly() {
        assert!(list_zip(b"PK\x03\x04garbage", 0).is_err());
        assert!(list_zip(&[], 0).is_err());
        let mut z = zip(&[("a.txt", b"hello", false)]);
        // Point the central directory past the end.
        let n = z.len();
        z[n - 6..n - 2].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        assert!(list_zip(&z, 0).is_err());
        // Corrupt the central header signature: listing stops with a warning.
        let mut z = zip(&[("a.txt", b"hello", false), ("b.txt", b"x", false)]);
        let cd = u32::from_le_bytes(z[z.len() - 6..z.len() - 2].try_into().unwrap()) as usize;
        z[cd] = 0;
        let p = list_zip(&z, 0).unwrap();
        assert!(p.truncated && !p.warnings.is_empty());
        // A flipped content byte fails the CRC.
        let mut z = zip(&[("a.txt", b"hello", false)]);
        z[30 + 5] ^= 0xFF;
        let a = ZipArchive::parse(&z, 0, 10).unwrap();
        assert!(a.read(&a.members[0], 100).is_err());
        // Random noise never panics.
        let mut seed = 0x1234_5678u32;
        for _ in 0..200 {
            let noise: Vec<u8> = (0..600)
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (seed >> 16) as u8
                })
                .collect();
            let mut z = zip(&[("n.txt", b"n", false)]);
            z.splice(10..10, noise.iter().copied());
            let _ = list_zip(&z, 0);
            let _ = list_tar(&noise);
            let _ = list_gzip(&noise, "x.gz");
        }
    }

    #[test]
    fn tar_and_tgz_listings() {
        let t = tar(&[
            ("photos/", b""),
            ("photos/a.jpg", &[1u8; 700]),
            ("notes.txt", b"hi"),
        ]);
        let p = list_tar(&t).unwrap();
        assert_eq!(p.format, ArchiveFormat::Tar);
        assert_eq!(p.entries.len(), 3);
        assert!(p.entries[0].is_dir);
        assert_eq!(p.entries[1].size, 700);
        assert_eq!(p.entries[1].compressed_size, None);
        assert_eq!(p.entries[2].path, "notes.txt");
        assert_eq!(p.entries[2].modified, Some(1_700_000_000_000));
        assert!(!p.truncated && p.warnings.is_empty());

        let gz = gzip(&t, Some("bundle.tar"));
        let p = list_gzip(&gz, "bundle.tgz").unwrap();
        assert_eq!(p.format, ArchiveFormat::TarGz);
        assert_eq!(p.entries.len(), 3);

        // A cut-short tar lists what is complete.
        let p = list_tar(&t[..1200]).unwrap();
        assert!(p.truncated);
        assert_eq!(p.entries.len(), 2);
        // A tar without an end marker that ends on a member boundary is complete.
        let p = list_tar(&t[..t.len() - 1024]).unwrap();
        assert!(!p.truncated);

        // A plain .gz lists its single member.
        let g = gzip(b"plain text", None);
        let p = list_gzip(&g, "log.txt.gz").unwrap();
        assert_eq!(p.format, ArchiveFormat::Gzip);
        assert_eq!(p.entries[0].path, "log.txt");
        assert_eq!(p.entries[0].size, 10);
        assert_eq!(p.entries[0].compressed_size, Some(g.len() as u64));
        assert_eq!(p.entries[0].modified, Some(1_700_000_000_000));
        assert!(list_gzip(&t, "x.gz").is_err());
        assert!(list_tar(&g).is_err());
    }

    #[test]
    fn tar_rejects_bad_checksums_and_handles_long_names() {
        let mut t = tar(&[("a.txt", b"abc")]);
        t[0] = b'b';
        assert!(list_tar(&t).map(|p| p.entries.is_empty()).unwrap_or(true));

        // GNU long name.
        let long = "d/".repeat(80) + "file.txt";
        let mut l = tar(&[("././@LongLink", long.as_bytes())]);
        l.truncate(l.len() - 1024);
        l[156] = b'L';
        l[148..156].fill(b' ');
        let sum: u32 = l[..512].iter().map(|&b| u32::from(b)).sum();
        l[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        l.extend(tar(&[("short", b"x")]));
        let p = list_tar(&l).unwrap();
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.entries[0].path, long);

        // A GNU long link name ('K') is metadata, not an entry.
        l[156] = b'K';
        l[148..156].fill(b' ');
        let sum: u32 = l[..512].iter().map(|&b| u32::from(b)).sum();
        l[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let p = list_tar(&l).unwrap();
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.total_entries, 1);
        assert_eq!(p.entries[0].path, "short");

        // A damaged second header stops the listing with a warning.
        let mut t = tar(&[("a.txt", b"abc"), ("b.txt", b"def")]);
        t[1024] ^= 0x55;
        let p = list_tar(&t).unwrap();
        assert_eq!(p.entries.len(), 1);
        assert!(p.truncated && !p.warnings.is_empty());
    }

    #[test]
    fn gzip_bomb_is_bounded() {
        // 80 MiB of zeros compresses to ~80 KiB; the carver inflates at most 32 MiB.
        let zeros = vec![0u8; 80 << 20];
        let gz = gzip(&zeros, None);
        assert!(gz.len() < MAX_INPUT);
        let p = list_gzip(&gz, "zeros.gz").unwrap();
        assert!(p.truncated);
        assert!(!p.warnings.is_empty());
        assert!(p.entries[0].size >= 32 << 20);
    }
}
