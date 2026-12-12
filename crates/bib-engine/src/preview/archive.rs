//! Bounded, pure-Rust archive listings for inline previews: ZIP (central directory,
//! ZIP64), TAR (ustar, GNU long names, pax headers) and gzip (`.tar.gz` / `.tgz` and
//! plain `.gz`).
//!
//! Every parser works on an in-memory buffer of at most [`MAX_INPUT`] bytes, lists at
//! most [`MAX_ENTRIES`] entries and inflates at most [`MAX_INFLATED`] bytes, so a
//! hostile or corrupt archive (zip bomb, looping offsets, absurd sizes) costs bounded
//! time and memory. Nothing is ever written to disk.

use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Largest archive buffer accepted (16 MiB).
pub const MAX_INPUT: usize = 16 << 20;
/// Most entries listed per archive.
pub const MAX_ENTRIES: usize = 1_000;
/// Most bytes inflated from one compressed stream (gzip body or ZIP member).
pub const MAX_INFLATED: usize = 64 << 20;
/// Longest entry path kept (longer ones are cut, on a character boundary).
const MAX_PATH: usize = 4096;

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

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = d.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

/// A lossy, length-bounded string from archive metadata (control characters removed so
/// a name cannot smuggle terminal escapes into a listing).
fn clean_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out: String = s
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

// ---------------------------------------------------------------------- CRC-32

/// CRC-32 (IEEE 802.3, as used by ZIP and gzip).
pub(crate) fn crc32(data: &[u8]) -> u32 {
    // `i < 256` bounds every index of this compile-time table.
    #[allow(clippy::indexing_slicing)]
    const fn table() -> [u32; 256] {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    }
    const TABLE: [u32; 256] = table();
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((c ^ u32::from(b)) & 0xFF) as usize;
        c = TABLE.get(idx).copied().unwrap_or(0) ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------- dates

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

/// MS-DOS date and time (as stored by ZIP, local time taken as UTC) in Unix ms.
fn dos_time_ms(date: u16, time: u16) -> Option<i64> {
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
    Some(((days * 24 + hours) * 60 + mins) * 60_000 + secs * 1000)
}

// ---------------------------------------------------------------------- ZIP

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;

/// One member as read from the central directory.
#[derive(Debug, Clone)]
pub(crate) struct ZipMember {
    pub(crate) name: String,
    pub(crate) method: u16,
    pub(crate) flags: u16,
    pub(crate) crc: u32,
    pub(crate) compressed: u64,
    pub(crate) size: u64,
    /// Offset of the local header, relative to the start of the archive.
    pub(crate) local_offset: u64,
    pub(crate) modified: Option<i64>,
}

/// A parsed ZIP central directory over (part of) an archive.
#[derive(Debug)]
pub(crate) struct ZipArchive<'a> {
    /// The archive bytes from `base` on.
    data: &'a [u8],
    /// Archive offset of `data[0]` (non-zero when only the tail was read).
    base: u64,
    pub(crate) members: Vec<ZipMember>,
    pub(crate) declared: u64,
    pub(crate) truncated: bool,
    pub(crate) warnings: Vec<String>,
}

/// Offset of the end-of-central-directory record: the last signature whose comment
/// fits in the data (trailing junk after the comment is tolerated, as unzip does).
fn find_eocd(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(22)?;
    let lowest = last.saturating_sub(0xFFFF);
    (lowest..=last).rev().find(|&i| {
        u32_at(data, i) == Some(EOCD_SIG)
            && u16_at(data, i + 20).is_some_and(|c| i + 22 + usize::from(c) <= data.len())
    })
}

impl<'a> ZipArchive<'a> {
    /// Parses the central directory of an archive whose bytes from offset `base` to the
    /// end are `data` (`base == 0` for a whole archive). At most `max_members` members
    /// are kept.
    pub(crate) fn parse(data: &'a [u8], base: u64, max_members: usize) -> Result<Self> {
        let eocd = find_eocd(data).ok_or_else(|| bad("no ZIP end-of-central-directory record"))?;
        let mut declared = u64::from(u16_at(data, eocd + 10).unwrap_or(0));
        let mut cd_size = u64::from(u32_at(data, eocd + 12).unwrap_or(0));
        let mut cd_off = u64::from(u32_at(data, eocd + 16).unwrap_or(0));
        let mut warnings = Vec::new();
        if declared == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
            // ZIP64: the locator sits right before the classic record.
            let loc = eocd.checked_sub(20);
            match loc.filter(|&l| u32_at(data, l) == Some(ZIP64_LOCATOR_SIG)) {
                Some(l) => {
                    let rec = u64_at(data, l + 8).unwrap_or(u64::MAX);
                    let rec_rel = rec
                        .checked_sub(base)
                        .and_then(|r| usize::try_from(r).ok())
                        .filter(|&r| u32_at(data, r) == Some(ZIP64_EOCD_SIG))
                        .ok_or_else(|| bad("ZIP64 end-of-central-directory record not found"))?;
                    declared = u64_at(data, rec_rel + 32).unwrap_or(0);
                    cd_size = u64_at(data, rec_rel + 40).unwrap_or(0);
                    cd_off = u64_at(data, rec_rel + 48).unwrap_or(0);
                }
                None => warnings.push("ZIP64 fields without a ZIP64 locator".into()),
            }
        }
        // A self-extractor or a carved hit may have bytes in front of the archive: the
        // central directory then sits right before the EOCD, not at `cd_off`.
        let eocd_abs = base + eocd as u64;
        let mut prefix = 0u64;
        if cd_off.checked_add(cd_size) != Some(eocd_abs) {
            if let Some(start) = eocd_abs.checked_sub(cd_size) {
                if start >= base && start > cd_off {
                    prefix = start - cd_off;
                }
            }
        }
        let start = cd_off
            .checked_add(prefix)
            .and_then(|s| s.checked_sub(base))
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| bad("the ZIP central directory is outside the data read"))?;
        let end = start
            .checked_add(usize::try_from(cd_size).unwrap_or(usize::MAX))
            .filter(|&e| e <= data.len())
            .ok_or_else(|| bad("the ZIP central directory runs past the end"))?;
        let mut members = Vec::new();
        let mut pos = start;
        let mut truncated = false;
        let mut walked = 0u64;
        while pos + 46 <= end {
            if u32_at(data, pos) != Some(CDH_SIG) {
                warnings.push(format!("corrupt central directory header at {pos}"));
                truncated = true;
                break;
            }
            walked += 1;
            let g16 = |o: usize| u16_at(data, pos + o).unwrap_or(0);
            let g32 = |o: usize| u32_at(data, pos + o).unwrap_or(0);
            let flags = g16(8);
            let method = g16(10);
            let mtime = g16(12);
            let mdate = g16(14);
            let crc = g32(16);
            let mut compressed = u64::from(g32(20));
            let mut size = u64::from(g32(24));
            let name_len = usize::from(g16(28));
            let extra_len = usize::from(g16(30));
            let comment_len = usize::from(g16(32));
            let mut local = u64::from(g32(42));
            let name_end = pos + 46 + name_len;
            let extra_end = name_end + extra_len;
            let next = extra_end + comment_len;
            if next > end {
                warnings.push("a central directory entry runs past its end".into());
                truncated = true;
                break;
            }
            let name = clean_name(data.get(pos + 46..name_end).unwrap_or_default());
            let mut modified = dos_time_ms(mdate, mtime);
            // Extra fields: ZIP64 sizes and offsets, Unix extended timestamp.
            let extra = data.get(name_end..extra_end).unwrap_or_default();
            let mut e = 0usize;
            while e + 4 <= extra.len() {
                let id = u16_at(extra, e).unwrap_or(0);
                let len = usize::from(u16_at(extra, e + 2).unwrap_or(0));
                let body = extra.get(e + 4..e + 4 + len).unwrap_or_default();
                match id {
                    0x0001 => {
                        let mut f = 0usize;
                        let mut take = |field: &mut u64, max: u64| {
                            if *field == max {
                                if let Some(v) = u64_at(body, f) {
                                    *field = v;
                                    f += 8;
                                }
                            }
                        };
                        take(&mut size, 0xFFFF_FFFF);
                        take(&mut compressed, 0xFFFF_FFFF);
                        take(&mut local, 0xFFFF_FFFF);
                    }
                    0x5455 if body.first().is_some_and(|f| f & 1 != 0) => {
                        if let Some(t) = u32_at(body, 1) {
                            modified = Some(i64::from(t) * 1000);
                        }
                    }
                    _ => {}
                }
                e += 4 + len;
            }
            if members.len() < max_members {
                members.push(ZipMember {
                    name,
                    method,
                    flags,
                    crc,
                    compressed,
                    size,
                    local_offset: local.saturating_add(prefix),
                    modified,
                });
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
        Ok(Self {
            data,
            base,
            members,
            declared: declared.max(walked),
            truncated,
            warnings,
        })
    }

    /// A member by exact name.
    pub(crate) fn find(&self, name: &str) -> Option<&ZipMember> {
        self.members.iter().find(|m| m.name == name)
    }

    /// The uncompressed content of `m`, at most `limit` bytes (an error past it).
    pub(crate) fn read(&self, m: &ZipMember, limit: usize) -> Result<Vec<u8>> {
        if m.flags & 1 != 0 {
            return Err(EngineError::Unsupported(format!("{} is encrypted", m.name)));
        }
        if m.size > limit as u64 {
            return Err(bad(format!(
                "{} inflates to {} bytes, over the {limit}-byte preview limit",
                m.name, m.size
            )));
        }
        let lfh = m
            .local_offset
            .checked_sub(self.base)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| u32_at(self.data, o) == Some(LFH_SIG))
            .ok_or_else(|| bad(format!("local header of {} not found", m.name)))?;
        let name_len = usize::from(u16_at(self.data, lfh + 26).unwrap_or(0));
        let extra_len = usize::from(u16_at(self.data, lfh + 28).unwrap_or(0));
        let start = lfh + 30 + name_len + extra_len;
        let raw = usize::try_from(m.compressed)
            .ok()
            .and_then(|c| self.data.get(start..start.checked_add(c)?))
            .ok_or_else(|| bad(format!("{} runs past the end of the archive", m.name)))?;
        let out = match m.method {
            0 => raw.to_vec(),
            8 => {
                // Ask for one byte more than declared, so a lying size is caught.
                let cap = usize::try_from(m.size).unwrap_or(limit).saturating_add(1);
                miniz_oxide::inflate::decompress_to_vec_with_limit(raw, cap.min(limit))
                    .map_err(|e| bad(format!("{} cannot be inflated: {e}", m.name)))?
            }
            other => {
                return Err(EngineError::Unsupported(format!(
                    "{} uses compression method {other}",
                    m.name
                )))
            }
        };
        if out.len() as u64 != m.size {
            return Err(bad(format!(
                "{} inflated to {} bytes instead of {}",
                m.name,
                out.len(),
                m.size
            )));
        }
        if crc32(&out) != m.crc {
            return Err(bad(format!("{} fails its CRC-32 check", m.name)));
        }
        Ok(out)
    }
}

/// Lists a ZIP archive. `data` holds the archive bytes from offset `base` to its end
/// (`base == 0` for the whole archive; a larger file can be listed from its tail).
pub fn list_zip(data: &[u8], base: u64) -> Result<ArchivePreview> {
    if data.len() > MAX_INPUT {
        return Err(bad("archive buffer over the preview limit"));
    }
    let zip = ZipArchive::parse(data, base, MAX_ENTRIES)?;
    let entries: Vec<ArchiveEntry> = zip
        .members
        .iter()
        .map(|m| ArchiveEntry {
            is_dir: m.name.ends_with('/'),
            path: m.name.clone(),
            size: m.size,
            compressed_size: Some(m.compressed),
            modified: m.modified,
            encrypted: m.flags & 1 != 0,
        })
        .collect();
    Ok(ArchivePreview {
        format: ArchiveFormat::Zip,
        total_size: entries
            .iter()
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add),
        total_entries: zip.declared,
        truncated: zip.truncated || (zip.declared as usize) > entries.len(),
        entries,
        warnings: zip.warnings,
    })
}

// ---------------------------------------------------------------------- TAR

/// Parses an octal (or GNU base-256) numeric tar field.
fn tar_number(field: &[u8]) -> Option<u64> {
    let first = *field.first()?;
    if first & 0x80 != 0 {
        // Base-256: big-endian two's complement in the remaining bytes.
        let mut v = 0u64;
        for &b in field.get(1..)? {
            v = v.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let s = field
        .iter()
        .skip_while(|&&b| b == b' ')
        .take_while(|&&b| (b'0'..=b'7').contains(&b))
        .fold(Some(0u64), |acc, &b| {
            acc?.checked_mul(8)?.checked_add(u64::from(b - b'0'))
        })?;
    Some(s)
}

fn tar_str(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or_default()
}

fn tar_checksum_ok(h: &[u8]) -> bool {
    let Some(stored) = h.get(148..156).and_then(tar_number) else {
        return false;
    };
    let sum: u64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            }
        })
        .sum();
    // Some old writers summed signed bytes.
    let signed: i64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                i64::from(b' ')
            } else {
                i64::from(b as i8)
            }
        })
        .sum();
    stored == sum || i64::try_from(stored).ok() == Some(signed)
}

/// Parses pax extended-header records (`"<len> key=value\n"`).
fn pax_records(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Some(len) = std::str::from_utf8(rest.get(..sp).unwrap_or_default())
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if len <= sp + 1 || len > rest.len() {
            break;
        }
        let rec = rest.get(sp + 1..len).unwrap_or_default();
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(rec.get(..eq).unwrap_or_default()).into_owned();
            out.push((key, rec.get(eq + 1..).unwrap_or_default().to_vec()));
        }
        rest = rest.get(len..).unwrap_or_default();
    }
    out
}

/// `true` when `data` starts with a tar header (ustar magic or a valid checksum).
pub fn looks_like_tar(data: &[u8]) -> bool {
    let Some(h) = data.get(..512) else {
        return false;
    };
    let magic = h.get(257..262) == Some(b"ustar".as_slice());
    magic || (h.iter().any(|&b| b != 0) && tar_checksum_ok(h))
}

/// Lists a tar archive held in `data` (the input may be cut short: the listing then
/// stops at the last complete header and is marked truncated).
pub fn list_tar(data: &[u8]) -> Result<ArchivePreview> {
    list_tar_as(data, ArchiveFormat::Tar)
}

fn list_tar_as(data: &[u8], format: ArchiveFormat) -> Result<ArchivePreview> {
    if !looks_like_tar(data) {
        return Err(bad("not a tar archive"));
    }
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut total = 0u64;
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut pax_mtime: Option<i64> = None;
    // Every iteration advances `pos` by at least one block: the walk terminates.
    loop {
        let Some(h) = data.get(pos..pos + 512) else {
            if pos < data.len() {
                truncated = true;
            }
            break;
        };
        if h.iter().all(|&b| b == 0) {
            break; // end-of-archive marker
        }
        if !tar_checksum_ok(h) {
            warnings.push(format!("corrupt tar header at byte {pos}"));
            truncated = true;
            break;
        }
        let typeflag = *h.get(156).unwrap_or(&b'0');
        let header_size = h.get(124..136).and_then(tar_number).unwrap_or(0);
        let size = match typeflag {
            b'0' | 0 | b'7' => pax_size.unwrap_or(header_size),
            _ => header_size,
        };
        let data_start = pos + 512;
        let blocks = size.div_ceil(512);
        let next = usize::try_from(blocks.saturating_mul(512))
            .ok()
            .and_then(|b| data_start.checked_add(b));
        match typeflag {
            b'L' | b'x' | b'g' | b'K' => {
                let body = usize::try_from(size)
                    .ok()
                    .and_then(|s| data.get(data_start..data_start.checked_add(s)?));
                let Some(body) = body.filter(|_| size <= 1 << 20) else {
                    warnings.push("an extended tar header is cut short or too large".into());
                    truncated = true;
                    break;
                };
                match typeflag {
                    b'L' => long_name = Some(clean_name(tar_str(body))),
                    b'x' => {
                        for (k, v) in pax_records(body) {
                            match k.as_str() {
                                "path" => pax_path = Some(clean_name(&v)),
                                "size" => {
                                    pax_size =
                                        std::str::from_utf8(&v).ok().and_then(|s| s.parse().ok())
                                }
                                "mtime" => {
                                    pax_mtime = std::str::from_utf8(&v)
                                        .ok()
                                        .and_then(|s| s.split('.').next())
                                        .and_then(|s| s.parse::<i64>().ok())
                                        .map(|s| s.saturating_mul(1000))
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {
                total += 1;
                let name = tar_str(h.get(0..100).unwrap_or_default());
                let prefix = tar_str(h.get(345..500).unwrap_or_default());
                let is_ustar = h.get(257..262) == Some(b"ustar".as_slice());
                let header_path = if is_ustar && !prefix.is_empty() {
                    let mut p = clean_name(prefix);
                    p.push('/');
                    p.push_str(&clean_name(name));
                    p
                } else {
                    clean_name(name)
                };
                let path = pax_path.take().or(long_name.take()).unwrap_or(header_path);
                let modified = pax_mtime.take().or_else(|| {
                    h.get(136..148)
                        .and_then(tar_number)
                        .and_then(|s| i64::try_from(s).ok())
                        .map(|s| s.saturating_mul(1000))
                });
                pax_size = None;
                if entries.len() < MAX_ENTRIES {
                    let is_dir = typeflag == b'5' || path.ends_with('/');
                    entries.push(ArchiveEntry {
                        is_dir,
                        size: if is_dir { 0 } else { size },
                        compressed_size: None,
                        modified,
                        encrypted: false,
                        path,
                    });
                } else {
                    truncated = true;
                    break;
                }
            }
        }
        match next {
            Some(n) if n <= data.len() => pos = n,
            _ => {
                // The member's data runs past what was read.
                truncated = true;
                break;
            }
        }
    }
    Ok(ArchivePreview {
        format,
        total_size: entries
            .iter()
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add),
        total_entries: total,
        truncated,
        entries,
        warnings,
    })
}

// ---------------------------------------------------------------------- gzip

/// A decoded gzip member.
#[derive(Debug)]
struct Gunzipped {
    data: Vec<u8>,
    name: Option<String>,
    mtime: Option<i64>,
    /// The body was cut at [`MAX_INFLATED`] (or the input ended early).
    truncated: bool,
    warning: Option<String>,
}

fn gunzip(data: &[u8]) -> Result<Gunzipped> {
    if data.get(..3) != Some([0x1f, 0x8b, 8].as_slice()) {
        return Err(bad("not a gzip stream"));
    }
    let flags = *data.get(3).unwrap_or(&0);
    let mtime = u32_at(data, 4)
        .filter(|&t| t != 0)
        .map(|t| i64::from(t) * 1000);
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let xlen = usize::from(u16_at(data, pos).ok_or_else(|| bad("gzip header cut short"))?);
        pos += 2 + xlen;
    }
    let mut name = None;
    if flags & 0x08 != 0 {
        let rest = data
            .get(pos..)
            .ok_or_else(|| bad("gzip header cut short"))?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad("gzip file name is not terminated"))?;
        name = Some(clean_name(rest.get(..end).unwrap_or_default()));
        pos += end + 1;
    }
    if flags & 0x10 != 0 {
        let rest = data
            .get(pos..)
            .ok_or_else(|| bad("gzip header cut short"))?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad("gzip comment is not terminated"))?;
        pos += end + 1;
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    let body = data
        .get(pos..)
        .ok_or_else(|| bad("gzip header cut short"))?;
    match miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_INFLATED) {
        Ok(out) => Ok(Gunzipped {
            data: out,
            name,
            mtime,
            truncated: false,
            warning: None,
        }),
        Err(e) => {
            // Keep what was inflated: a cut-short or oversized stream still lists.
            let limit = matches!(e.status, miniz_oxide::inflate::TINFLStatus::HasMoreOutput);
            if e.output.is_empty() {
                return Err(bad(format!("the gzip stream cannot be inflated: {e}")));
            }
            let warning = if limit {
                format!("only the first {MAX_INFLATED} decompressed bytes were read")
            } else {
                format!("the gzip stream is damaged or cut short ({e})")
            };
            Ok(Gunzipped {
                data: e.output,
                name,
                mtime,
                truncated: true,
                warning: Some(warning),
            })
        }
    }
}

/// Lists a gzip file: the tar inside a `.tar.gz` / `.tgz`, or the single compressed
/// file otherwise. `name` is the archive's own file name (used for a plain `.gz`).
pub fn list_gzip(data: &[u8], name: &str) -> Result<ArchivePreview> {
    if data.len() > MAX_INPUT {
        return Err(bad("archive buffer over the preview limit"));
    }
    let gz = gunzip(data)?;
    if looks_like_tar(&gz.data) {
        let mut p = list_tar_as(&gz.data, ArchiveFormat::TarGz)?;
        p.truncated |= gz.truncated;
        p.warnings.extend(gz.warning);
        return Ok(p);
    }
    let inner = gz.name.clone().unwrap_or_else(|| {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".gz") {
            name.get(..name.len() - 3).unwrap_or(name).to_string()
        } else {
            format!("{name}.out")
        }
    });
    // ISIZE is the size modulo 2^32; trust the inflated length when complete.
    let size = if gz.truncated {
        data.len()
            .checked_sub(4)
            .and_then(|o| u32_at(data, o))
            .map(u64::from)
            .unwrap_or(gz.data.len() as u64)
            .max(gz.data.len() as u64)
    } else {
        gz.data.len() as u64
    };
    Ok(ArchivePreview {
        format: ArchiveFormat::Gzip,
        entries: vec![ArchiveEntry {
            path: inner,
            size,
            compressed_size: Some(data.len() as u64),
            is_dir: false,
            modified: gz.mtime,
            encrypted: false,
        }],
        total_entries: 1,
        total_size: size,
        truncated: gz.truncated,
        warnings: gz.warning.into_iter().collect(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
pub(crate) mod tests {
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
            let mut lfh = Vec::new();
            lfh.extend(LFH_SIG.to_le_bytes());
            lfh.extend(20u16.to_le_bytes());
            lfh.extend(0x0800u16.to_le_bytes());
            lfh.extend(method.to_le_bytes());
            lfh.extend(time.to_le_bytes());
            lfh.extend(date.to_le_bytes());
            lfh.extend(crc.to_le_bytes());
            lfh.extend((body.len() as u32).to_le_bytes());
            lfh.extend((content.len() as u32).to_le_bytes());
            lfh.extend((name.len() as u16).to_le_bytes());
            lfh.extend(0u16.to_le_bytes());
            lfh.extend(name.as_bytes());
            out.extend(&lfh);
            out.extend(&body);
            cd.extend(CDH_SIG.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(0x0800u16.to_le_bytes());
            cd.extend(method.to_le_bytes());
            cd.extend(time.to_le_bytes());
            cd.extend(date.to_le_bytes());
            cd.extend(crc.to_le_bytes());
            cd.extend((body.len() as u32).to_le_bytes());
            cd.extend((content.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 8]);
            cd.extend(0u32.to_le_bytes());
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend(EOCD_SIG.to_le_bytes());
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
    fn crc32_matches_the_reference_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_dates_convert() {
        // 1980-01-01 00:00:00
        assert_eq!(dos_time_ms((1 << 5) | 1, 0), Some(315_532_800_000));
        assert_eq!(dos_time_ms(0, 0), None);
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
        assert_eq!(p.entries[2].path, "notes.txt");
        assert_eq!(p.entries[2].modified, Some(1_700_000_000_000));
        assert!(!p.truncated);

        let gz = gzip(&t, Some("bundle.tar"));
        let p = list_gzip(&gz, "bundle.tgz").unwrap();
        assert_eq!(p.format, ArchiveFormat::TarGz);
        assert_eq!(p.entries.len(), 3);

        // A cut-short tar lists what is complete.
        let p = list_tar(&t[..1200]).unwrap();
        assert!(p.truncated);
        assert_eq!(p.entries.len(), 2);

        // A plain .gz lists its single member.
        let p = list_gzip(&gzip(b"plain text", None), "log.txt.gz").unwrap();
        assert_eq!(p.format, ArchiveFormat::Gzip);
        assert_eq!(p.entries[0].path, "log.txt");
        assert_eq!(p.entries[0].size, 10);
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
    }

    #[test]
    fn gzip_bomb_is_bounded() {
        // 80 MiB of zeros compresses to ~80 KiB; only MAX_INFLATED bytes are inflated.
        let zeros = vec![0u8; 80 << 20];
        let gz = gzip(&zeros, None);
        assert!(gz.len() < MAX_INPUT);
        let p = list_gzip(&gz, "zeros.gz").unwrap();
        assert!(p.truncated);
        assert!(!p.warnings.is_empty());
    }
}
