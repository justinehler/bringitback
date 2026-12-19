//! EnCase / Expert Witness Format forensic images (`.E01`, `.E02`, ...).
//!
//! An EWF image is split into segment files. Each starts with a 13-byte header (the
//! `EVF\x09\x0d\x0a\xff\x00` magic and the segment number) followed by a chain of
//! sections, each introduced by a 76-byte descriptor (type, absolute offset of the next
//! section, section size and an Adler-32 checksum):
//!
//! * `header` / `header2`: zlib-compressed acquisition notes (case number, examiner);
//! * `volume` / `disk` (first segment) and `data` (later segments): media geometry —
//!   chunk count, sectors per chunk, bytes per sector and sector count;
//! * `sectors`: the stored chunks (zlib-compressed, or raw followed by an Adler-32);
//! * `table` (and its backup `table2`): one 32-bit entry per chunk, whose low 31 bits
//!   are the chunk's offset (relative to the table's base offset) and whose top bit
//!   marks a compressed chunk;
//! * `hash` / `digest`: MD5 (and SHA-1) of the acquired media;
//! * `next` (more segments follow) or `done` (last segment).
//!
//! The reader indexes every `table` lazily (entries are loaded on demand into an LRU
//! cache), decompresses chunks through a second LRU cache, and exposes the acquired
//! media as a read-only [`BlockDevice`]. EWF2 (`.Ex01`) and logical evidence (`.L01`)
//! files are rejected as unsupported.
//!
//! Damage is handled the way `libewf` does:
//!
//! * a `table` whose header or entry Adler-32 does not verify is replaced by its
//!   `table2` backup when that one verifies;
//! * EnCase 6.7+ segments larger than 2 GiB overflow the 31-bit offsets: once an entry's
//!   masked offset drops below its predecessor's, the following entries are read as raw
//!   32-bit offsets (and compression is inferred from the stored size);
//! * a truncated segment or a broken section chain still opens (**degraded**): chunks
//!   whose table was lost fail with an [`io::Error`] when read, instead of the whole
//!   image failing to open. [`E01BlockDevice::warnings`] lists what was damaged.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::util::{
    add, corrupt, le_u32, le_u64, mul, read_head, read_mapped, read_vec, sub, unsupported, Lru,
    MAX_TABLE_BYTES, MAX_UNIT_BYTES,
};
use crate::{BlockDevice, FileBlockDevice, Result};

/// EWF-E01 segment file magic.
pub(crate) const MAGIC: [u8; 8] = *b"EVF\x09\x0d\x0a\xff\x00";
/// EWF2 (`.Ex01`) magic: not supported.
const MAGIC_V2: [u8; 8] = *b"EVF2\x0d\x0a\x81\x00";
/// Logical evidence file (`.L01`) magic: not a disk image.
const MAGIC_LOGICAL: [u8; 8] = *b"LVF\x09\x0d\x0a\xff\x00";

const FILE_HEADER: u64 = 13;
const DESCRIPTOR: u64 = 76;
const MAX_SECTIONS: usize = 1 << 20;
const MAX_TABLE_ENTRIES: u64 = 1 << 24;
const MAX_SEGMENTS: usize = 26 * 26 * 22 + 99;
const MAX_HEADER_TEXT: usize = 1 << 20;
const COMPRESSED: u32 = 1 << 31;

/// Adler-32 checksum, as used by EWF descriptors, tables and stored chunks.
pub(crate) fn adler32(data: &[u8]) -> u32 {
    crate::checksum::adler32(data)
}

/// Media geometry and acquisition metadata of an E01 image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct E01Info {
    /// EWF media type byte (0x00 removable, 0x01 fixed, 0x03 optical, 0x0e memory).
    pub media_type: u8,
    /// Number of chunks declared by the volume section.
    pub chunk_count: u64,
    /// Sectors per chunk.
    pub sectors_per_chunk: u32,
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Number of sectors of acquired media.
    pub sector_count: u64,
    /// The decompressed `header` section (tab-separated acquisition notes), if present.
    pub header_text: Option<String>,
    /// MD5 of the acquired media from the `hash` or `digest` section.
    pub md5: Option<[u8; 16]>,
    /// SHA-1 of the acquired media from the `digest` section.
    pub sha1: Option<[u8; 20]>,
}

/// Where one copy (`table` or `table2`) of a chunk table's entries lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TableCopy {
    entries_at: u64,
    base: u64,
    /// The section has room for the 4-byte Adler-32 of the entries.
    has_footer: bool,
    /// The 24-byte table header's Adler-32 verified.
    header_ok: bool,
}

/// One chunk table: `count` chunks starting at `first_chunk`.
#[derive(Debug, Clone, Copy)]
struct Table {
    first_chunk: u64,
    count: u64,
    segment: usize,
    primary: TableCopy,
    backup: Option<TableCopy>,
}

/// How a chunk is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    /// Raw, followed by an Adler-32.
    Raw,
    /// zlib-compressed.
    Compressed,
    /// Unknown (an overflowed 32-bit offset): decided from the stored size.
    Unknown,
}

/// A decoded table entry: the chunk's absolute offset in its segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkLoc {
    offset: u64,
    storage: Storage,
}

/// One segment file: its device and the byte ranges of its sections.
struct Segment {
    dev: Arc<dyn BlockDevice>,
    /// `(start, end)` of every section, sorted.
    sections: Vec<(u64, u64)>,
}

/// A read-only view of the media inside an EWF-E01 image (one or more segment files).
pub struct E01BlockDevice {
    segments: Vec<Segment>,
    paths: Vec<PathBuf>,
    info: E01Info,
    size: u64,
    chunk_size: u64,
    tables: Vec<Table>,
    table_cache: Lru<Vec<ChunkLoc>>,
    chunk_cache: Lru<Vec<u8>>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for E01BlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E01BlockDevice")
            .field("segments", &self.segments.len())
            .field("size", &self.size)
            .field("chunk_size", &self.chunk_size)
            .field("tables", &self.tables.len())
            .finish()
    }
}

/// What a segment contributes before the image is assembled.
#[derive(Default)]
struct SegmentScan {
    number: u16,
    sections: Vec<(u64, u64)>,
    /// `(chunk count, primary copy, table2 copy)` of each chunk table; `None` count
    /// for a table that could not be parsed (indexing stops there).
    tables: Vec<(Option<u64>, TableCopy, Option<TableCopy>)>,
    /// The previous section was a `table` (a following `table2` is its backup).
    last_table: Option<usize>,
    /// Why the section chain could not be followed to its end, if it could not.
    damage: Option<String>,
    volume: Option<E01Info>,
    header_text: Option<String>,
    md5: Option<[u8; 16]>,
    sha1: Option<[u8; 20]>,
}

fn check_magic(head: &[u8]) -> Result<()> {
    let magic = sub(head, 0, 8)?;
    if magic == MAGIC {
        Ok(())
    } else if magic == MAGIC_V2 {
        Err(unsupported("EWF2 (.Ex01) images are not supported"))
    } else if magic == MAGIC_LOGICAL {
        Err(unsupported(
            "logical evidence files (.L01) hold files, not a disk image",
        ))
    } else {
        Err(corrupt("EWF segment magic `EVF` not found"))
    }
}

fn parse_volume(data: &[u8]) -> Result<E01Info> {
    // EWF-E01 `volume`/`disk`/`data` sections hold 1052 bytes; the SMART (`.s01`)
    // variant holds 94 bytes with a 32-bit sector count.
    let smart = data.len() < 1052;
    let sector_count = if smart {
        u64::from(le_u32(data, 16)?)
    } else {
        le_u64(data, 16)?
    };
    Ok(E01Info {
        media_type: *data
            .first()
            .ok_or_else(|| corrupt("empty EWF volume section"))?,
        chunk_count: u64::from(le_u32(data, 4)?),
        sectors_per_chunk: le_u32(data, 8)?,
        bytes_per_sector: le_u32(data, 12)?,
        sector_count,
        ..E01Info::default()
    })
}

/// Parses a `table` / `table2` section header: `(count, copy)`; `count` is `None` when
/// the header is unusable (bad checksum and implausible count).
fn parse_table(
    dev: &dyn BlockDevice,
    data_at: u64,
    data_len: u64,
) -> Result<(Option<u64>, TableCopy)> {
    let th = read_vec(dev, data_at, 24.min(data_len), 24, "EWF table header")?;
    let count = u64::from(le_u32(&th, 0)?);
    let base = le_u64(&th, 8)?;
    let header_ok = le_u32(&th, 20)? == adler32(sub(&th, 0, 20)?);
    let entries_len = mul(count, 4)?;
    let fits = count <= MAX_TABLE_ENTRIES && add(24, entries_len)? <= data_len;
    let copy = TableCopy {
        entries_at: data_at + 24,
        base,
        has_footer: add(28, entries_len)? <= data_len,
        header_ok,
    };
    Ok((fits.then_some(count), copy))
}

fn section_type(desc: &[u8]) -> Result<String> {
    let raw = sub(desc, 0, 16)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let name = raw.get(..end).unwrap_or_default();
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic()) {
        return Err(corrupt("EWF section with an invalid type"));
    }
    Ok(String::from_utf8_lossy(name).to_ascii_lowercase())
}

fn scan_segment(dev: &dyn BlockDevice) -> Result<SegmentScan> {
    let head: [u8; 13] = read_head(dev, 0)?;
    check_magic(&head)?;
    let mut scan = SegmentScan {
        number: u16::from_le_bytes([head[9], head[10]]),
        ..SegmentScan::default()
    };
    if head[8] != 1 || scan.number == 0 {
        return Err(corrupt("invalid EWF segment file header"));
    }
    let len = dev.len();
    let mut pos = FILE_HEADER;
    for _ in 0..MAX_SECTIONS {
        match scan_section(dev, &mut scan, pos, len) {
            Ok(Some(next)) => pos = next,
            Ok(None) => return Ok(scan),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(e),
            Err(e) => {
                // A damaged or truncated chain: keep what was found so far.
                scan.damage = Some(format!("EWF segment {}: {e}", scan.number));
                return Ok(scan);
            }
        }
    }
    scan.damage = Some(format!("EWF segment {}: too many sections", scan.number));
    Ok(scan)
}

/// Reads the section at `pos`. Returns the next section's offset, or `None` at the end
/// of the segment.
fn scan_section(
    dev: &dyn BlockDevice,
    scan: &mut SegmentScan,
    pos: u64,
    len: u64,
) -> Result<Option<u64>> {
    if add(pos, DESCRIPTOR)? > len {
        return Err(corrupt(format!(
            "ends inside a section descriptor at {pos} (truncated?)"
        )));
    }
    let desc = read_vec(dev, pos, DESCRIPTOR, DESCRIPTOR, "EWF section descriptor")?;
    if le_u32(&desc, 72)? != adler32(sub(&desc, 0, 72)?) {
        return Err(corrupt(format!(
            "section descriptor checksum mismatch at offset {pos}"
        )));
    }
    let typ = section_type(&desc)?;
    let next = le_u64(&desc, 16)?;
    let size = le_u64(&desc, 24)?;
    let data_at = pos + DESCRIPTOR;
    let end = if size >= DESCRIPTOR {
        add(pos, size)?
    } else {
        data_at
    };
    if end > len {
        return Err(corrupt(format!(
            "`{typ}` section at {pos} runs past the end of the segment (truncated?)"
        )));
    }
    scan.sections.push((pos, end));
    let data_len = end - data_at;
    let mut last_table = None;
    match typ.as_str() {
        "volume" | "disk" | "data" if scan.volume.is_none() => {
            let data = read_vec(dev, data_at, data_len, 4096, "EWF volume section")?;
            scan.volume = Some(parse_volume(&data)?);
        }
        "header" if scan.header_text.is_none() => {
            let raw = read_vec(dev, data_at, data_len, MAX_TABLE_BYTES, "EWF header")?;
            if let Ok(text) =
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw, MAX_HEADER_TEXT)
            {
                scan.header_text = Some(String::from_utf8_lossy(&text).into_owned());
            }
        }
        "hash" | "digest" => {
            let data = read_vec(dev, data_at, data_len.min(36), 36, "EWF hash")?;
            if let Ok(md5) = sub(&data, 0, 16) {
                let mut a = [0u8; 16];
                a.copy_from_slice(md5);
                if a != [0; 16] {
                    scan.md5 = Some(a);
                }
            }
            if typ == "digest" {
                if let Ok(sha1) = sub(&data, 16, 20) {
                    let mut a = [0u8; 20];
                    a.copy_from_slice(sha1);
                    if a != [0; 20] {
                        scan.sha1 = Some(a);
                    }
                }
            }
        }
        "table" => {
            let (count, copy) = parse_table(dev, data_at, data_len)?;
            last_table = Some(scan.tables.len());
            scan.tables.push((count, copy, None));
        }
        "table2" => {
            let (count, copy) = parse_table(dev, data_at, data_len)?;
            match scan.last_table.and_then(|i| scan.tables.get_mut(i)) {
                Some(t) => {
                    // The backup's count stands in for a primary whose header is bad.
                    let primary_good = t.0.is_some() && t.1.header_ok;
                    if !primary_good && count.is_some() && (copy.header_ok || t.0.is_none()) {
                        t.0 = count;
                    }
                    t.2 = Some(copy);
                }
                // A `table2` with no `table` before it (the primary was lost).
                None => scan.tables.push((count, copy, None)),
            }
        }
        "next" | "done" => return Ok(None),
        _ => {}
    }
    scan.last_table = last_table;
    if next <= pos || next > len {
        // Some writers end the last segment without a `done` section.
        if next == len || (next <= pos && end == len) {
            return Ok(None);
        }
        return Err(corrupt(format!(
            "section chain broken at offset {pos} (next {next})"
        )));
    }
    Ok(Some(next))
}

/// The file name of segment `n` (1-based) next to `first`: `.E01`..`.E99`, then
/// `.EAA`..`.EZZ`, `.FAA`, ... preserving the case of the original extension.
pub(crate) fn segment_name(stem: &str, first_ext: &str, n: usize) -> Option<String> {
    let lower = first_ext.chars().next()?.is_ascii_lowercase();
    let letter = first_ext.chars().next()?.to_ascii_uppercase();
    let ext = if n == 0 {
        return None;
    } else if n <= 99 {
        format!("{letter}{n:02}")
    } else {
        let idx = n - 100;
        let first = u8::try_from(u32::from(letter) + u32::try_from(idx / 676).ok()?).ok()?;
        if first > b'Z' {
            return None;
        }
        let a = b'A' + u8::try_from((idx / 26) % 26).ok()?;
        let b = b'A' + u8::try_from(idx % 26).ok()?;
        String::from_utf8(vec![first, a, b]).ok()?
    };
    let ext = if lower { ext.to_ascii_lowercase() } else { ext };
    Some(format!("{stem}.{ext}"))
}

/// Segment number encoded by an `.E01`-style extension.
fn segment_number(ext: &str) -> Option<usize> {
    let up = ext.to_ascii_uppercase();
    let b = up.as_bytes();
    if b.len() != 3 || !b.first()?.is_ascii_uppercase() {
        return None;
    }
    let (c1, c2) = (*b.get(1)?, *b.get(2)?);
    if c1.is_ascii_digit() && c2.is_ascii_digit() {
        let n = usize::from(c1 - b'0') * 10 + usize::from(c2 - b'0');
        return (n > 0).then_some(n);
    }
    if c1.is_ascii_uppercase() && c2.is_ascii_uppercase() && *b.first()? >= b'E' {
        let major = usize::from(*b.first()? - b'E');
        return Some(100 + major * 676 + usize::from(c1 - b'A') * 26 + usize::from(c2 - b'A'));
    }
    None
}

/// Every segment file of the image that `path` belongs to, in order.
pub(crate) fn discover_segments(path: &Path) -> io::Result<Vec<PathBuf>> {
    let (Some(stem), Some(ext)) = (
        path.file_stem().and_then(|s| s.to_str()),
        path.extension().and_then(|e| e.to_str()),
    ) else {
        return Ok(vec![path.to_path_buf()]);
    };
    if segment_number(ext).is_none() {
        return Ok(vec![path.to_path_buf()]);
    }
    let dir = path.parent().unwrap_or_else(|| Path::new(""));
    // The first segment's letter: `E` for numbered extensions, else walk back.
    let first_ext = if ext.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        ext.to_string()
    } else if ext.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        "e01".to_string()
    } else {
        "E01".to_string()
    };
    let mut paths = Vec::new();
    for n in 1..=MAX_SEGMENTS {
        let Some(name) = segment_name(stem, &first_ext, n) else {
            break;
        };
        let p = dir.join(name);
        if !p.is_file() {
            break;
        }
        paths.push(p);
    }
    if !paths.iter().any(|p| p == path) {
        // `path` is not reachable from `.E01` (renamed or a gap): open it alone.
        return Ok(vec![path.to_path_buf()]);
    }
    Ok(paths)
}

/// Decodes raw 32-bit table entries into absolute chunk offsets (libewf semantics):
/// the low 31 bits are an offset relative to `base` and the top bit marks compression,
/// until an entry's masked offset drops below its predecessor's while its raw value
/// does not. That is EnCase 6.7's >2 GiB segment overflow: from there on entries are
/// raw 32-bit offsets and compression is inferred from the stored size.
fn decode_entries(raw: &[u8], base: u64) -> Vec<ChunkLoc> {
    let mut out = Vec::with_capacity(raw.len() / 4);
    let mut overflow = false;
    let mut prev = 0u64;
    for (i, e) in super::util::le_u32_table(raw).into_iter().enumerate() {
        let masked = u64::from(e & !COMPRESSED);
        if !overflow && i > 0 && masked < prev && u64::from(e) >= prev {
            overflow = true;
        }
        let (rel, storage) = if overflow {
            (u64::from(e), Storage::Unknown)
        } else if e & COMPRESSED != 0 {
            (masked, Storage::Compressed)
        } else {
            (masked, Storage::Raw)
        };
        prev = rel;
        out.push(ChunkLoc {
            offset: base.saturating_add(rel),
            storage,
        });
    }
    out
}

impl E01BlockDevice {
    /// Opens an E01 image from any of its segment files; the other segments (`.E02`,
    /// `.E03`, ...) are found next to it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let paths = discover_segments(path.as_ref())?;
        let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(paths.len());
        for p in &paths {
            let dev = FileBlockDevice::open(p)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())))?;
            devs.push(Arc::new(dev));
        }
        let mut me = Self::from_segments(devs)?;
        me.paths = paths;
        Ok(me)
    }

    /// Parses a single-segment E01 image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        Self::from_segments(vec![inner])
    }

    /// Parses an E01 image from its segment files, in any order (they are sorted by the
    /// segment number in their headers).
    pub fn from_segments(devices: Vec<Arc<dyn BlockDevice>>) -> Result<Self> {
        if devices.is_empty() {
            return Err(crate::invalid_input(
                "an E01 image needs at least one segment",
            ));
        }
        let mut scanned = Vec::with_capacity(devices.len());
        for dev in devices {
            let scan = scan_segment(dev.as_ref())?;
            scanned.push((scan, dev));
        }
        scanned.sort_by_key(|(s, _)| s.number);
        for (i, (s, _)) in scanned.iter().enumerate() {
            if usize::from(s.number) != i + 1 {
                return Err(corrupt(format!(
                    "EWF segment {} is missing (found segment {} in position {})",
                    i + 1,
                    s.number,
                    i + 1
                )));
            }
        }
        let mut info = scanned
            .iter()
            .find_map(|(s, _)| s.volume.clone())
            .ok_or_else(|| corrupt("EWF image without a volume section"))?;
        info.header_text = scanned.iter().find_map(|(s, _)| s.header_text.clone());
        info.md5 = scanned.iter().find_map(|(s, _)| s.md5);
        info.sha1 = scanned.iter().find_map(|(s, _)| s.sha1);
        let bps = u64::from(info.bytes_per_sector);
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return Err(corrupt(format!("invalid EWF bytes per sector {bps}")));
        }
        let chunk_size = mul(u64::from(info.sectors_per_chunk), bps)?;
        if chunk_size == 0 || chunk_size > MAX_UNIT_BYTES {
            return Err(corrupt(format!("invalid EWF chunk size {chunk_size}")));
        }
        let size = mul(info.sector_count, bps)?;

        let mut tables = Vec::new();
        let mut segments = Vec::with_capacity(scanned.len());
        let mut warnings = Vec::new();
        let mut next_chunk = 0u64;
        // Once a table's chunk count is lost, later chunk numbers are unknown: indexing
        // stops there and the remaining chunks read as errors.
        let mut index_broken = false;
        for (i, (scan, dev)) in scanned.into_iter().enumerate() {
            if let Some(d) = &scan.damage {
                warnings.push(d.clone());
            }
            for &(count, primary, backup) in &scan.tables {
                if index_broken {
                    break;
                }
                let Some(count) = count else {
                    warnings.push(format!(
                        "EWF segment {}: unreadable chunk table; chunks from {next_chunk} on \
                         are unavailable",
                        scan.number
                    ));
                    index_broken = true;
                    break;
                };
                if !primary.header_ok && backup.is_none_or(|b| !b.header_ok) {
                    warnings.push(format!(
                        "EWF segment {}: chunk table header checksum mismatch (used anyway)",
                        scan.number
                    ));
                }
                if count == 0 {
                    continue;
                }
                tables.push(Table {
                    first_chunk: next_chunk,
                    count,
                    segment: i,
                    primary,
                    backup,
                });
                next_chunk = add(next_chunk, count)?;
            }
            if scan.damage.is_some() && scan.tables.is_empty() && !index_broken {
                // A truncated segment without its tables: nothing after it can be placed.
                index_broken = true;
            }
            let mut sections = scan.sections;
            sections.sort_unstable();
            segments.push(Segment { dev, sections });
        }
        let needed = size.div_ceil(chunk_size);
        if next_chunk < needed {
            warnings.push(format!(
                "EWF tables index {next_chunk} chunks but the media needs {needed} \
                 (missing or truncated segment files?): the rest reads as errors"
            ));
        }
        if tables.is_empty() && needed > 0 {
            return Err(corrupt(
                "EWF image without any readable chunk table (truncated or damaged)",
            ));
        }
        Ok(Self {
            segments,
            paths: Vec::new(),
            info,
            size,
            chunk_size,
            tables,
            table_cache: Lru::new(8),
            chunk_cache: Lru::new(64),
            warnings,
        })
    }

    /// Media geometry and acquisition metadata.
    pub fn info(&self) -> &E01Info {
        &self.info
    }

    /// Size of a chunk in bytes.
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }

    /// Number of segment files.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// The segment files, in order (empty when built from devices).
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Damage found while opening (truncated segments, unreadable or unverified
    /// chunk tables). Empty for a healthy image.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Number of chunks the chunk tables index (less than the media needs when the
    /// image was opened degraded).
    pub fn indexed_chunks(&self) -> u64 {
        self.tables
            .last()
            .map_or(0, |t| t.first_chunk.saturating_add(t.count))
    }

    fn table_entries(&self, t: usize, table: &Table) -> Result<Arc<Vec<ChunkLoc>>> {
        self.table_cache.get_or_load(t as u64, || {
            let seg = self
                .segments
                .get(table.segment)
                .ok_or_else(|| corrupt("EWF table segment out of range"))?;
            // Prefer the copy whose header verified; take the first copy whose entry
            // checksum verifies, else the preferred one as-is.
            let mut copies = vec![table.primary];
            if let Some(b) = table.backup {
                if b.header_ok && !table.primary.header_ok {
                    copies.insert(0, b);
                } else {
                    copies.push(b);
                }
            }
            let entries_len = mul(table.count, 4)?;
            let mut fallback: Option<(Vec<u8>, u64)> = None;
            let mut last_err = None;
            for copy in copies {
                let want = if copy.has_footer {
                    entries_len + 4
                } else {
                    entries_len
                };
                let raw = match read_vec(
                    seg.dev.as_ref(),
                    copy.entries_at,
                    want,
                    MAX_TABLE_BYTES + 4,
                    "EWF table entries",
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                };
                let entries = sub(&raw, 0, entries_len as usize)?.to_vec();
                let verified =
                    !copy.has_footer || le_u32(&raw, entries_len as usize)? == adler32(&entries);
                if verified {
                    return Ok(decode_entries(&entries, copy.base));
                }
                if fallback.is_none() {
                    fallback = Some((entries, copy.base));
                }
            }
            match fallback {
                // Neither copy verifies: use the preferred one as-is (like libewf).
                Some((entries, base)) => Ok(decode_entries(&entries, base)),
                None => Err(last_err.unwrap_or_else(|| corrupt("EWF table unreadable"))),
            }
        })
    }

    /// Decodes chunk `index` (exactly `chunk_size` bytes, or fewer for the final chunk).
    fn chunk(&self, index: u64) -> Result<Arc<Vec<u8>>> {
        self.chunk_cache
            .get_or_load(index, || self.load_chunk(index))
    }

    fn load_chunk(&self, index: u64) -> Result<Vec<u8>> {
        let t = self
            .tables
            .partition_point(|t| t.first_chunk <= index)
            .checked_sub(1)
            .ok_or_else(|| corrupt(format!("EWF chunk {index} is not in any table")))?;
        let table = *self
            .tables
            .get(t)
            .ok_or_else(|| corrupt("EWF table index out of range"))?;
        let i = index - table.first_chunk;
        if i >= table.count {
            return Err(corrupt(format!("EWF chunk {index} is not in any table")));
        }
        let entries = self.table_entries(t, &table)?;
        let entry = |k: u64| -> Result<ChunkLoc> {
            usize::try_from(k)
                .ok()
                .and_then(|k| entries.get(k).copied())
                .ok_or_else(|| corrupt("EWF table entry out of range"))
        };
        let e = entry(i)?;
        let seg = self
            .segments
            .get(table.segment)
            .ok_or_else(|| corrupt("EWF segment out of range"))?;
        let start = e.offset;
        // The stored chunk ends where the next one starts, or at the end of the section
        // that holds it.
        let end = if i + 1 < table.count {
            entry(i + 1)?.offset
        } else {
            let k = seg.sections.partition_point(|(s, _)| *s <= start);
            match k.checked_sub(1).and_then(|k| seg.sections.get(k)) {
                Some(&(_, e)) if e > start => e,
                _ => seg.dev.len(),
            }
        };
        if end <= start {
            return Err(corrupt(format!("EWF chunk {index} has no stored data")));
        }
        let want = self
            .chunk_size
            .min(self.size.saturating_sub(mul(index, self.chunk_size)?));
        let stored = end - start;
        let compressed = match e.storage {
            Storage::Compressed => true,
            Storage::Raw => false,
            // Raw chunks are stored with a 4-byte Adler-32 (possibly padded to chunk_size
            // for a partial final chunk, or without a footer); anything else is compressed.
            Storage::Unknown => {
                stored != want.saturating_add(4)
                    && stored != want
                    && !(want < self.chunk_size && stored == self.chunk_size.saturating_add(4))
            }
        };
        if compressed {
            let raw = read_vec(
                seg.dev.as_ref(),
                start,
                stored,
                MAX_UNIT_BYTES + 4096,
                "EWF compressed chunk",
            )?;
            let limit = usize::try_from(self.chunk_size).unwrap_or(usize::MAX);
            let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw, limit)
                .map_err(|e| corrupt(format!("EWF chunk {index}: zlib error {:?}", e.status)))?;
            if (out.len() as u64) < want {
                return Err(corrupt(format!(
                    "EWF chunk {index} decompresses to {} bytes, expected {want}",
                    out.len()
                )));
            }
            Ok(out)
        } else {
            if stored < want {
                return Err(corrupt(format!(
                    "EWF chunk {index} stores {stored} bytes, expected {want}"
                )));
            }
            let want_usize =
                usize::try_from(want).map_err(|_| corrupt("EWF chunk length exceeds usize"))?;
            if stored >= want.saturating_add(4) {
                let padded = want < self.chunk_size && stored >= self.chunk_size.saturating_add(4);
                let read_len = if padded {
                    self.chunk_size.saturating_add(4)
                } else {
                    want.saturating_add(4)
                };
                let mut raw = read_vec(
                    seg.dev.as_ref(),
                    start,
                    read_len,
                    MAX_UNIT_BYTES + 4,
                    "EWF chunk",
                )?;
                let want_ok = le_u32(&raw, want_usize)? == adler32(sub(&raw, 0, want_usize)?);
                let padded_ok = if padded && !want_ok {
                    let full = usize::try_from(self.chunk_size)
                        .map_err(|_| corrupt("EWF chunk length exceeds usize"))?;
                    le_u32(&raw, full)? == adler32(sub(&raw, 0, full)?)
                } else {
                    false
                };
                if !want_ok && !padded_ok {
                    return Err(corrupt(format!(
                        "EWF chunk {index} Adler-32 checksum mismatch"
                    )));
                }
                raw.truncate(want_usize);
                Ok(raw)
            } else {
                read_vec(seg.dev.as_ref(), start, want, MAX_UNIT_BYTES, "EWF chunk")
            }
        }
    }
}

impl BlockDevice for E01BlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.size,
            self.chunk_size,
            offset,
            buf,
            |index, within, dst| {
                let data = self.chunk(index)?;
                super::util::copy_padded(&data, within, dst);
                Ok(())
            },
        )
    }

    fn len(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.info.bytes_per_sector
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, scratch_dir};

    #[test]
    fn adler32_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let big = vec![0xFFu8; 100_000];
        // Cross-check the blocked modulo against a direct computation.
        let (mut a, mut b) = (1u64, 0u64);
        for &x in &big {
            a = (a + u64::from(x)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(adler32(&big), ((b << 16) | a) as u32);
    }

    #[test]
    fn segment_names() {
        assert_eq!(segment_name("img", "E01", 1).unwrap(), "img.E01");
        assert_eq!(segment_name("img", "e01", 42).unwrap(), "img.e42");
        assert_eq!(segment_name("img", "E01", 99).unwrap(), "img.E99");
        assert_eq!(segment_name("img", "E01", 100).unwrap(), "img.EAA");
        assert_eq!(segment_name("img", "E01", 101).unwrap(), "img.EAB");
        assert_eq!(segment_name("img", "E01", 100 + 676).unwrap(), "img.FAA");
        for n in [1, 9, 99, 100, 777, 5000] {
            let name = segment_name("x", "E01", n).unwrap();
            assert_eq!(segment_number(&name[2..]), Some(n), "{name}");
        }
        assert_eq!(segment_number("E00"), None);
        assert_eq!(segment_number("dd"), None);
        assert_eq!(segment_number("E1X"), None);
        assert!(segment_name("x", "E01", 0).is_none());
    }

    #[test]
    fn single_segment_round_trip() {
        let mut data = pattern(1 << 20);
        data.truncate((1 << 20) - 3 * 512); // final chunk is partial
        for spc in [64u32, 8] {
            let segs = testgen::e01(&data, spc, usize::MAX);
            assert_eq!(segs.len(), 1);
            let dev = E01BlockDevice::new(mem(segs[0].clone())).unwrap();
            assert_eq!(dev.chunk_size(), u64::from(spc) * 512);
            assert_eq!(dev.segment_count(), 1);
            assert_eq!(dev.info().sector_count, (data.len() / 512) as u64);
            assert!(dev
                .info()
                .header_text
                .as_deref()
                .unwrap()
                .contains("BringItBack"));
            assert_eq!(dev.info().md5, Some([0xAB; 16]));
            assert_eq!(dev.block_size(), 512);
            assert_reads_match(&dev, &data);
        }
    }

    #[test]
    fn multi_segment_discovery_and_round_trip() {
        let dir = scratch_dir("e01");
        let data = pattern(3 << 20);
        let segs = testgen::e01(&data, 64, 20);
        assert!(segs.len() >= 3, "{}", segs.len());
        for (i, s) in segs.iter().enumerate() {
            let name = segment_name("evidence", "E01", i + 1).unwrap();
            std::fs::write(dir.join(name), s).unwrap();
        }
        // Opened from the first segment or a later one.
        for start in ["evidence.E01", "evidence.E02"] {
            let dev = E01BlockDevice::open(dir.join(start)).unwrap();
            assert_eq!(dev.segment_count(), segs.len());
            assert_eq!(dev.paths().len(), segs.len());
            assert_reads_match(&dev, &data);
        }
        // Through the generic image entry points.
        let (dev, fmt) = super::super::open_image(&dir.join("evidence.E01")).unwrap();
        assert_eq!(fmt, super::super::ImageFormat::E01);
        assert_reads_match(dev.as_ref(), &data);
        // From devices in shuffled order.
        let mut devs: Vec<Arc<dyn BlockDevice>> = segs.iter().map(|s| mem(s.clone())).collect();
        devs.reverse();
        assert_reads_match(&E01BlockDevice::from_segments(devs).unwrap(), &data);

        // A missing middle segment: the segments before the gap open degraded (their
        // chunks read correctly, the rest fail cleanly); a gap among explicitly given
        // segments is an error, since later chunk numbers cannot be placed.
        std::fs::remove_file(dir.join("evidence.E02")).unwrap();
        let dev = E01BlockDevice::open(dir.join("evidence.E01")).unwrap();
        assert_eq!(dev.segment_count(), 1);
        assert!(!dev.warnings().is_empty());
        let mut buf = vec![0u8; 4096];
        dev.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(buf, data[..4096]);
        let err = dev
            .read_exact_at(data.len() as u64 - 4096, &mut buf)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let gap = vec![mem(segs[0].clone()), mem(segs[2].clone())];
        let err = E01BlockDevice::from_segments(gap).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unsupported_and_damaged_images_fail_cleanly() {
        let data = pattern(256 << 10);
        let seg = testgen::e01(&data, 16, usize::MAX).remove(0);

        let mut v2 = seg.clone();
        v2[..8].copy_from_slice(&MAGIC_V2);
        assert_eq!(
            E01BlockDevice::new(mem(v2)).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut l01 = seg.clone();
        l01[..8].copy_from_slice(&MAGIC_LOGICAL);
        assert_eq!(
            E01BlockDevice::new(mem(l01)).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut bad_desc = seg.clone();
        bad_desc[13 + 20] ^= 1;
        assert!(E01BlockDevice::new(mem(bad_desc)).is_err());
        // A truncated segment opens degraded (or not at all), never with wrong data:
        // every chunk that reads matches, the lost ones fail.
        if let Ok(dev) = E01BlockDevice::new(mem(seg[..seg.len() / 2].to_vec())) {
            assert!(!dev.warnings().is_empty());
            let cs = dev.chunk_size() as usize;
            let mut buf = vec![0u8; cs];
            let mut failed = 0;
            for (k, chunk) in data.chunks(cs).enumerate() {
                match dev.read_exact_at((k * cs) as u64, &mut buf[..chunk.len()]) {
                    Ok(()) => assert_eq!(&buf[..chunk.len()], chunk, "chunk {k}"),
                    Err(_) => failed += 1,
                }
            }
            assert!(failed > 0);
        }
        assert!(E01BlockDevice::new(mem(seg[..10].to_vec())).is_err());

        // Random damage: opening or reading may fail, but never panics.
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        for round in 0..300 {
            let mut d = seg.clone();
            for _ in 0..(1 + round % 8) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x % d.len() as u64) as usize;
                d[i] = (x >> 32) as u8;
            }
            if let Ok(dev) = E01BlockDevice::new(mem(d)) {
                let mut buf = vec![0u8; 70_000];
                let mut off = 0;
                while off < dev.len() {
                    let _ = dev.read_at(off, &mut buf);
                    off += buf.len() as u64;
                }
            }
        }
    }

    /// Offsets of the section descriptors named `typ` in a segment.
    fn sections_named(seg: &[u8], typ: &str) -> Vec<usize> {
        let mut name = [0u8; 16];
        name[..typ.len()].copy_from_slice(typ.as_bytes());
        seg.windows(16)
            .enumerate()
            .filter(|(i, w)| {
                *w == name && adler32(&seg[*i..*i + 72]) == le_u32(seg, *i + 72).unwrap()
            })
            .map(|(i, _)| i)
            .collect()
    }

    #[test]
    fn damaged_primary_tables_fall_back_to_table2() {
        let data = pattern(512 << 10);
        let seg = testgen::e01(&data, 16, usize::MAX).remove(0);
        let tables = sections_named(&seg, "table");
        assert_eq!(tables.len(), 2);
        // Damaged entries (entry checksum mismatch) in the first table.
        let mut bad_entries = seg.clone();
        let at = tables[0] + 76 + 24;
        bad_entries[at] ^= 0x55;
        bad_entries[at + 1] ^= 0x55;
        let dev = E01BlockDevice::new(mem(bad_entries)).unwrap();
        assert_reads_match(&dev, &data);
        // Damaged header (bad count, header checksum mismatch) in the second table.
        let mut bad_header = seg.clone();
        let at = tables[1] + 76;
        bad_header[at..at + 4].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        let dev = E01BlockDevice::new(mem(bad_header)).unwrap();
        assert_reads_match(&dev, &data);
        // Both copies of a table lost: the image still opens; earlier chunks read,
        // later ones fail cleanly.
        let mut both = seg.clone();
        for t in sections_named(&seg, "table2")
            .into_iter()
            .chain([tables[1]])
        {
            both[t + 76..t + 80].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        }
        let dev = E01BlockDevice::new(mem(both)).unwrap();
        assert!(!dev.warnings().is_empty());
        assert!(dev.indexed_chunks() > 0);
        let cs = dev.chunk_size() as usize;
        let mut buf = vec![0u8; cs];
        dev.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(buf, data[..cs]);
        assert!(dev
            .read_exact_at(data.len() as u64 - 512, &mut buf[..512])
            .is_err());
    }

    #[test]
    fn missing_trailing_segments_open_degraded() {
        let data = pattern(3 << 20);
        let segs = testgen::e01(&data, 64, 20);
        assert!(segs.len() >= 3);
        let dev = E01BlockDevice::from_segments(vec![mem(segs[0].clone())]).unwrap();
        assert!(!dev.warnings().is_empty());
        let indexed = dev.indexed_chunks() as usize * dev.chunk_size() as usize;
        assert!(indexed > 0 && indexed < data.len());
        let mut head = vec![0u8; indexed];
        dev.read_exact_at(0, &mut head).unwrap();
        assert_eq!(head, data[..indexed]);
        let mut tail = vec![0u8; 512];
        assert!(dev.read_exact_at(indexed as u64, &mut tail).is_err());
    }

    #[test]
    fn overflowed_offsets_switch_to_raw_32_bit() {
        let c = COMPRESSED;
        // Two compressed chunks below 2 GiB, then EnCase 6.7 overflow: offsets past
        // 2^31 are stored raw (top bit set, but not meaning "compressed").
        let entries = [0x7FFF_0000 | c, 0x7FFF_8000 | c, 0x8000_1000, 0x8000_9000];
        let raw: Vec<u8> = entries.iter().flat_map(|e| e.to_le_bytes()).collect();
        let locs = decode_entries(&raw, 100);
        assert_eq!(
            locs[0],
            ChunkLoc {
                offset: 100 + 0x7FFF_0000,
                storage: Storage::Compressed
            }
        );
        assert_eq!(locs[1].offset, 100 + 0x7FFF_8000);
        assert_eq!(
            locs[2],
            ChunkLoc {
                offset: 100 + 0x8000_1000,
                storage: Storage::Unknown
            }
        );
        assert_eq!(
            locs[3],
            ChunkLoc {
                offset: 100 + 0x8000_9000,
                storage: Storage::Unknown
            }
        );
        // An ordinary table (top bit = compression) is not mistaken for an overflow,
        // and neither is a damaged entry that goes backwards in raw value too.
        let normal = [0x1000 | c, 0x2000, 0x3000 | c, 0x10, 0x4000];
        let raw: Vec<u8> = normal.iter().flat_map(|e| e.to_le_bytes()).collect();
        let locs = decode_entries(&raw, 0);
        assert_eq!(locs[0].storage, Storage::Compressed);
        assert_eq!(locs[1].storage, Storage::Raw);
        assert_eq!(
            locs[3],
            ChunkLoc {
                offset: 0x10,
                storage: Storage::Raw
            }
        );
        assert_eq!(
            locs[4],
            ChunkLoc {
                offset: 0x4000,
                storage: Storage::Raw
            }
        );
    }

    #[test]
    fn raw_chunk_adler32_corruption_is_rejected() {
        let spc = 16u32;
        let cs = spc as usize * 512;
        // 6 full chunks: testgen stores every 3rd chunk (index 2 in first half) raw + Adler-32.
        let data = pattern(cs * 6);
        let seg = testgen::e01(&data, spc, usize::MAX).remove(0);
        let raw_chunk_slice = &data[2 * cs..3 * cs];
        let pos = seg.windows(cs).position(|w| w == raw_chunk_slice).unwrap();

        // Flip 1 byte in the raw chunk payload -> read must fail with InvalidData.
        let mut bad_payload = seg.clone();
        bad_payload[pos + 123] ^= 0x01;
        let dev = E01BlockDevice::new(mem(bad_payload)).unwrap();
        let mut buf = vec![0u8; cs];
        let err = dev.read_exact_at((2 * cs) as u64, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Flip 1 byte in the trailing 4-byte Adler-32 footer -> read must fail with InvalidData.
        let mut bad_footer = seg.clone();
        bad_footer[pos + cs] ^= 0x80;
        let dev = E01BlockDevice::new(mem(bad_footer)).unwrap();
        let err = dev.read_exact_at((2 * cs) as u64, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Untouched segment reads cleanly.
        let good = E01BlockDevice::new(mem(seg)).unwrap();
        good.read_exact_at((2 * cs) as u64, &mut buf).unwrap();
        assert_eq!(buf, raw_chunk_slice);
    }

    // ------------------------------------------------------------ libewf interop --
    //
    // Acquires a raw test disk into E01 images of several EWF flavours (EnCase 5/6/7,
    // FTK, linen), compression levels, chunk sizes and segment sizes (multi-segment
    // `.E01`, `.E02`, ...) with libewf's `ewfacquire`, then checks that `open_image`
    // detects each one and reads back exactly the original bytes. Uses `$EWFACQUIRE`
    // or `ewfacquire` from `PATH`; skipped (with a note) when neither exists.

    use std::path::PathBuf;
    use std::process::Command;

    fn ewfacquire() -> Option<PathBuf> {
        let candidate = std::env::var_os("EWFACQUIRE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("ewfacquire"));
        Command::new(&candidate)
            .arg("-V")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|_| candidate)
    }

    fn interop_disk(len: usize) -> Vec<u8> {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut v: Vec<u8> = (0..len)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if (i / 5000) % 4 == 0 {
                    x as u8
                } else {
                    (i % 253) as u8
                }
            })
            .collect();
        // Empty blocks (stored as compressed zero chunks by `empty-block`).
        v[1 << 20..2 << 20].fill(0);
        v
    }

    fn acquire(tool: &Path, raw: &Path, target: &Path, args: &[&str]) {
        let out = Command::new(tool)
            .args(["-u", "-q", "-C", "CASE-42", "-e", "Examiner", "-t"])
            .arg(target)
            .args(args)
            .arg(raw)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ewfacquire {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn reads_images_written_by_ewfacquire() {
        let Some(tool) = ewfacquire() else {
            eprintln!("ewfacquire not found (set EWFACQUIRE); skipping EWF interop test");
            return;
        };
        let dir = scratch_dir("ewf-interop");
        let data = interop_disk((5 << 20) + 7 * 512);
        let raw = dir.join("disk.raw");
        std::fs::write(&raw, &data).unwrap();

        let cases: &[(&str, &[&str], &str)] = &[
            ("encase6_best", &["-f", "encase6", "-c", "best"], "E01"),
            ("encase6_none", &["-f", "encase6", "-c", "none"], "E01"),
            (
                "encase5_fast",
                &["-f", "encase5", "-c", "fast", "-b", "16"],
                "E01",
            ),
            (
                "encase7_empty",
                &["-f", "encase7", "-c", "empty-block"],
                "E01",
            ),
            ("ftk_best", &["-f", "ftk", "-c", "best"], "E01"),
            ("linen6_best", &["-f", "linen6", "-c", "best"], "E01"),
            (
                "encase6_multi",
                &["-f", "encase6", "-c", "none", "-S", "1048576"],
                "E01",
            ),
            ("smart_best", &["-f", "smart", "-c", "best"], "s01"),
            (
                "encase5_multi",
                &["-f", "encase5", "-c", "fast", "-S", "1048576", "-b", "128"],
                "E01",
            ),
        ];
        for (name, args, ext) in cases {
            let target = dir.join(name);
            acquire(&tool, &raw, &target, args);
            let first = target.with_extension(ext);
            let (dev, format) =
                super::super::open_image(&first).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(format, super::super::ImageFormat::E01, "{name}");
            assert_eq!(dev.len(), data.len() as u64, "{name}");
            let mut got = vec![0u8; data.len()];
            dev.read_exact_at(0, &mut got).unwrap();
            assert!(got == data, "{name}: contents differ");
            // Unaligned reads across chunk boundaries.
            for off in [1u64, 32_767, 65_535, (3 << 20) - 5] {
                let mut b = vec![0u8; 70_001];
                let n = dev.read_at(off, &mut b).unwrap();
                assert_eq!(
                    &b[..n],
                    &data[off as usize..off as usize + n],
                    "{name} @{off}"
                );
            }
            let e01 = E01BlockDevice::open(&first).unwrap();
            if name.ends_with("multi") {
                assert!(e01.segment_count() > 1, "{name}: {}", e01.segment_count());
            }
            assert!(e01.info().md5.is_some(), "{name}: no MD5");
            if let Some(text) = &e01.info().header_text {
                assert!(text.contains("CASE-42"), "{name}: {text}");
            }
            eprintln!(
                "{name}: {} segment(s), chunk {} bytes, ok",
                e01.segment_count(),
                e01.chunk_size()
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
