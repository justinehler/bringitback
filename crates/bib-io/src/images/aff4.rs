//! AFF4 forensic containers (`.aff4`, and pre-standard `.af4`): read-only disk images.
//!
//! An AFF4 volume is a ZIP (usually ZIP64) archive. Its `information.turtle` member
//! describes the objects inside as RDF. A disk image is an `aff4:Image` whose
//! `aff4:dataStream` is either
//!
//! * an **`aff4:ImageStream`**: the bytes, cut into `aff4:chunkSize` chunks (default
//!   32 KiB), compressed one by one (`aff4:compressionMethod`: deflate/zlib, Snappy, LZ4
//!   or none) and grouped `aff4:chunksInSegment` at a time into *bevies*: member
//!   `<stream>/00000000` holds the compressed chunks and `<stream>/00000000.index` one
//!   `(u64 offset, u32 length)` entry per chunk. A chunk whose stored length equals the
//!   chunk size is stored uncompressed; or
//! * an **`aff4:Map`**: `<map>/map` lists `(u64 image offset, u64 length, u64 target
//!   offset, u32 target)` ranges, `<map>/idx` names the targets (image streams or the
//!   symbolic streams `aff4:Zero`, `aff4:UnknownData`, `aff4:UnreadableData`,
//!   `aff4:SymbolicStreamXX`), and unmapped gaps read from `aff4:mapGapDefaultStream`
//!   (zeros by default). This is how sparse and partial acquisitions are stored.
//!
//! Member names are the object URNs, URL-encoded (`aff4%3A%2F%2F<uuid>/00000000`).
//! Pre-standard volumes (Evimetry 2.0/2.1, early pyaff4) use the `afflib.org/2009/aff4#`
//! vocabulary with snake-case names (`chunk_size`), `<stream>/00000000/index` bevy
//! indexes of little-endian `u32` *end* offsets and `aff4#FF`-style symbolic targets; both
//! generations are read.
//!
//! Every table read is bounded, decompressed chunks are cached in a bounded LRU, and a
//! volume whose ZIP directory is lost (an interrupted acquisition) is recovered by
//! walking its local headers. Encrypted streams and images that span several volumes
//! fail with [`std::io::ErrorKind::Unsupported`] (the latter only when their missing part
//! is read).

mod turtle;
mod zip;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use self::turtle::Graph;
use self::zip::Entry;
use super::util::{
    add, copy_padded, corrupt, le_u32_table, le_u64, read_mapped, read_vec, sub, unsupported, Lru,
    Weigh, MAX_TABLE_BYTES, MAX_UNIT_BYTES,
};
use crate::codec::{lz4, snappy};
use crate::{BlockDevice, FileBlockDevice, Result};

/// Largest `information.turtle` member read (real metadata is a few KiB to a few
/// hundred KiB); also the cap on all such members together.
const MAX_TURTLE_BYTES: u64 = 4 << 20;
const MAX_IDX_BYTES: u64 = 1 << 20;
const DEFAULT_CHUNK_SIZE: u64 = 32 * 1024;
const DEFAULT_CHUNKS_PER_SEGMENT: u64 = 1024;
const MAX_CHUNKS_PER_SEGMENT: u64 = 1 << 24;
const MAX_RESOLVE_DEPTH: usize = 4;

/// The chunk compression of an AFF4 image stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aff4Compression {
    /// No compression (`aff4:NullCompressor`).
    Stored,
    /// zlib (RFC 1950), as pyaff4 writes for "deflate".
    Zlib,
    /// Raw deflate (RFC 1951).
    Deflate,
    /// Snappy (Evimetry's default).
    Snappy,
    /// LZ4 block format.
    Lz4,
}

impl Aff4Compression {
    fn from_uri(uri: &str) -> Result<Self> {
        let u = uri.to_ascii_lowercase();
        Ok(if u.contains("snappy") {
            Self::Snappy
        } else if u.contains("lz4") {
            Self::Lz4
        } else if u.contains("rfc1951") {
            Self::Deflate
        } else if u.contains("rfc1950") || u.contains("zlib") || u.contains("deflate") {
            Self::Zlib
        } else if u.contains("nullcompressor") || u.contains("stored") || u.is_empty() {
            Self::Stored
        } else {
            return Err(unsupported(format!(
                "AFF4 compression method `{uri}` is not supported"
            )));
        })
    }
}

/// One image stream of the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aff4StreamInfo {
    /// The stream's URN.
    pub urn: String,
    /// Stream length in bytes.
    pub size: u64,
    /// Bytes per chunk.
    pub chunk_size: u64,
    /// Chunks per bevy.
    pub chunks_per_segment: u64,
    /// Chunk compression.
    pub compression: Aff4Compression,
}

/// What the reader found in the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aff4Info {
    /// The volume URN (from the ZIP comment, `container.description` or the graph).
    pub volume_urn: String,
    /// The URN of the image object that was opened.
    pub image_urn: String,
    /// `true` if the image is an `aff4:Map` (sparse / partial acquisition).
    pub mapped: bool,
    /// The image streams the image reads from.
    pub streams: Vec<Aff4StreamInfo>,
    /// `true` for pre-standard (`afflib.org/2009/aff4#`) metadata.
    pub pre_standard: bool,
    /// `true` if the ZIP directory was damaged and members were found by scanning.
    pub recovered_directory: bool,
    /// Map ranges ignored because they were empty or named no valid target.
    pub invalid_map_entries: usize,
}

/// `true` if `head`/`tail` (the first and last bytes of a file) look like an AFF4 volume:
/// a ZIP archive mentioning `aff4` (its first member is `container.description`, holding
/// the volume URN, and the archive comment repeats it).
pub(crate) fn looks_like_aff4(head: &[u8], tail: &[u8]) -> bool {
    let has = |b: &[u8]| b.windows(4).any(|w| w.eq_ignore_ascii_case(b"aff4"));
    head.starts_with(b"PK\x03\x04") && (has(head) || has(tail))
}

/// A decoded bevy index plus where the bevy's data lives.
#[derive(Debug)]
struct BevyIndex {
    data_offset: u64,
    data_len: u64,
    /// `(offset in bevy, stored length)` per chunk.
    chunks: Vec<(u64, u64)>,
}

impl Weigh for BevyIndex {
    fn weight(&self) -> usize {
        self.chunks.capacity().saturating_mul(16)
    }
}

#[derive(Debug, Clone, Copy)]
enum IndexKind {
    /// `<bevy>.index`: `(u64 offset, u32 length)` entries.
    Standard,
    /// `<bevy>/index`: `u32` end offsets.
    Legacy,
}

#[derive(Debug, Default, Clone, Copy)]
struct BevyRefs {
    data: Option<usize>,
    index: Option<(usize, IndexKind)>,
}

struct Stream {
    inner: Arc<dyn BlockDevice>,
    info: Aff4StreamInfo,
    entries: Arc<Vec<Entry>>,
    bevies: HashMap<u64, BevyRefs>,
    indexes: Lru<BevyIndex>,
    chunks: Lru<Vec<u8>>,
}

impl Stream {
    fn bevy(&self, n: u64) -> Result<Arc<BevyIndex>> {
        self.indexes.get_or_load(n, || {
            let refs = self.bevies.get(&n).copied().unwrap_or_default();
            let (Some(data), Some((index, kind))) = (refs.data, refs.index) else {
                return Err(corrupt(format!(
                    "AFF4 stream {}: bevy {n} is missing from the volume (truncated container?)",
                    self.info.urn
                )));
            };
            let entry = |i: usize| {
                self.entries
                    .get(i)
                    .ok_or_else(|| corrupt("AFF4 member index out of range"))
            };
            let (data_offset, data_len) = zip::stored_range(self.inner.as_ref(), entry(data)?)?;
            let raw = zip::read_member(self.inner.as_ref(), entry(index)?, MAX_TABLE_BYTES)?;
            let chunks = match kind {
                IndexKind::Standard => raw
                    .as_chunks::<12>()
                    .0
                    .iter()
                    .map(|c| {
                        let off = le_u64(c, 0).unwrap_or(0);
                        let len = super::util::le_u32(c, 8).unwrap_or(0);
                        (off, u64::from(len))
                    })
                    .collect(),
                IndexKind::Legacy => {
                    let ends = le_u32_table(&raw);
                    let mut prev = 0u64;
                    ends.iter()
                        .map(|&end| {
                            let end = u64::from(end);
                            let r = (prev, end.saturating_sub(prev));
                            prev = end;
                            r
                        })
                        .collect()
                }
            };
            Ok(BevyIndex {
                data_offset,
                data_len,
                chunks,
            })
        })
    }

    fn decode(&self, raw: Vec<u8>, expected: usize) -> Result<Vec<u8>> {
        let chunk = usize::try_from(self.info.chunk_size).unwrap_or(usize::MAX);
        if raw.len() == chunk || self.info.compression == Aff4Compression::Stored {
            return Ok(raw);
        }
        let inflate = |zlib: bool| {
            let r = if zlib {
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw, chunk)
            } else {
                miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, chunk)
            };
            r.map_err(|e| corrupt(format!("AFF4 chunk inflate failed: {e:?}")))
        };
        let out = match self.info.compression {
            Aff4Compression::Stored => Ok(raw.clone()),
            Aff4Compression::Zlib => inflate(true).or_else(|_| inflate(false)),
            Aff4Compression::Deflate => inflate(false).or_else(|_| inflate(true)),
            Aff4Compression::Snappy => snappy::decode(&raw, chunk),
            Aff4Compression::Lz4 => {
                // Some writers (python-lz4's default) prefix the block with its
                // decompressed size; accept that form only when the prefix is exact.
                let prefixed = super::util::le_u32(&raw, 0)
                    .ok()
                    .map(|d| d as usize)
                    .filter(|&d| d <= chunk && d >= expected)
                    .and_then(|d| {
                        lz4::decode_block(raw.get(4..).unwrap_or_default(), chunk)
                            .ok()
                            .filter(|o| o.len() == d)
                    });
                match prefixed {
                    Some(o) => Ok(o),
                    None => lz4::decode_block(&raw, chunk),
                }
            }
        };
        match out {
            Ok(o) if o.len() >= expected => Ok(o),
            // A short final chunk may be stored as-is.
            _ if raw.len() == expected => Ok(raw),
            Ok(o) => Err(corrupt(format!(
                "AFF4 chunk decompressed to {} bytes, expected {expected}",
                o.len()
            ))),
            Err(e) => Err(e),
        }
    }

    fn chunk(&self, i: u64) -> Result<Arc<Vec<u8>>> {
        self.chunks.get_or_load(i, || {
            let cps = self.info.chunks_per_segment;
            let bevy = self.bevy(i / cps)?;
            let k = usize::try_from(i % cps).unwrap_or(usize::MAX);
            let &(off, len) = bevy.chunks.get(k).ok_or_else(|| {
                corrupt(format!(
                    "AFF4 stream {}: chunk {i} missing from its bevy index",
                    self.info.urn
                ))
            })?;
            let start = i * self.info.chunk_size;
            let expected = usize::try_from(
                self.info
                    .chunk_size
                    .min(self.info.size.saturating_sub(start)),
            )
            .unwrap_or(0);
            if len == 0 {
                return Ok(vec![0u8; expected]);
            }
            if add(off, len)? > bevy.data_len {
                return Err(corrupt(format!(
                    "AFF4 stream {}: chunk {i} lies outside its bevy",
                    self.info.urn
                )));
            }
            let raw = read_vec(
                self.inner.as_ref(),
                add(bevy.data_offset, off)?,
                len,
                MAX_UNIT_BYTES,
                "AFF4 chunk",
            )?;
            self.decode(raw, expected)
        })
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.info.size,
            self.info.chunk_size,
            offset,
            buf,
            |i, within, dst| {
                copy_padded(&self.chunk(i)?, within, dst);
                Ok(())
            },
        )
    }
}

enum Target {
    Stream(Arc<Stream>),
    Fill(u8),
    Pattern(&'static [u8]),
    Missing(String),
}

impl Target {
    fn read(&self, offset: u64, dst: &mut [u8]) -> Result<()> {
        match self {
            Target::Fill(b) => dst.fill(*b),
            Target::Pattern(p) => {
                let n = p.len().max(1) as u64;
                for (i, d) in dst.iter_mut().enumerate() {
                    let k = (offset.wrapping_add(i as u64) % n) as usize;
                    *d = p.get(k).copied().unwrap_or(0);
                }
            }
            Target::Stream(s) => {
                let mut done = 0usize;
                while let Some(rest) = dst.get_mut(done..).filter(|r| !r.is_empty()) {
                    let n = s.read_at(add(offset, done as u64)?, rest)?;
                    if n == 0 {
                        return Err(corrupt(format!(
                            "AFF4 map reads past the end of stream {}",
                            s.info.urn
                        )));
                    }
                    done += n;
                }
            }
            Target::Missing(urn) => {
                return Err(unsupported(format!(
                    "AFF4 data stored in `{urn}`, which is not in this volume \
                     (multi-volume images are not supported)"
                )))
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Range {
    start: u64,
    len: u64,
    target_offset: u64,
    target: usize,
}

enum Source {
    Stream(Arc<Stream>),
    Map {
        ranges: Vec<Range>,
        targets: Vec<Target>,
        gap: Target,
    },
}

/// A read-only view of the disk image inside an AFF4 container.
pub struct Aff4BlockDevice {
    info: Aff4Info,
    size: u64,
    source: Source,
}

impl std::fmt::Debug for Aff4BlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aff4BlockDevice")
            .field("size", &self.size)
            .field("info", &self.info)
            .finish()
    }
}

/// The parsed volume: its members (by URN) and metadata graph.
struct Volume {
    inner: Arc<dyn BlockDevice>,
    entries: Arc<Vec<Entry>>,
    by_urn: HashMap<String, usize>,
    graph: Graph,
    urn: String,
    streams: HashMap<String, Arc<Stream>>,
}

fn has_type(types: &[String], wanted: &[&str]) -> bool {
    types.iter().any(|t| wanted.contains(&t.as_str()))
}

impl Volume {
    fn open(inner: Arc<dyn BlockDevice>) -> Result<(Self, bool)> {
        let archive = zip::read(inner.as_ref())?;
        let names = zip::index(&archive.entries);
        let mut urn = String::from_utf8_lossy(&archive.comment)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_owned();
        if !urn.contains("://") {
            urn = names
                .get("container.description")
                .and_then(|&i| archive.entries.get(i))
                .and_then(|e| zip::read_member(inner.as_ref(), e, 4096).ok())
                .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                .unwrap_or_default();
        }
        let mut graph = Graph::default();
        let mut found = false;
        let mut turtle_left = MAX_TURTLE_BYTES;
        for e in archive
            .entries
            .iter()
            .filter(|e| e.name == "information.turtle")
        {
            if turtle_left == 0 {
                break;
            }
            let text = match zip::read_member(inner.as_ref(), e, turtle_left) {
                Ok(t) => t,
                // An extra (e.g. appended) metadata member that is damaged or over the
                // remaining budget does not hide the ones already read.
                Err(_) if found => continue,
                Err(err) => return Err(err),
            };
            turtle_left = turtle_left.saturating_sub(text.len() as u64);
            graph.add(turtle::parse(&String::from_utf8_lossy(&text)));
            found = true;
        }
        if !found {
            return Err(corrupt(
                "AFF4 volume has no information.turtle (not an AFF4 image, or its metadata \
                 was never written)",
            ));
        }
        if urn.is_empty() {
            urn = graph
                .subjects()
                .iter()
                .find(|s| has_type(&graph.types(s), &["zipvolume"]))
                .cloned()
                .unwrap_or_default();
        }
        let mut by_urn = HashMap::new();
        for (i, e) in archive.entries.iter().enumerate() {
            let decoded = zip::percent_decode(&e.name);
            let full = if decoded.contains("://") || urn.is_empty() {
                decoded
            } else {
                format!("{urn}/{decoded}")
            };
            by_urn.insert(full, i);
        }
        Ok((
            Self {
                inner,
                entries: Arc::new(archive.entries),
                by_urn,
                graph,
                urn,
                streams: HashMap::new(),
            },
            archive.recovered,
        ))
    }

    fn member(&self, urn: &str) -> Option<usize> {
        self.by_urn.get(urn).copied()
    }

    fn is_stream(&self, urn: &str) -> bool {
        has_type(&self.graph.types(urn), &["imagestream", "stream"])
            || self.member(&format!("{urn}/00000000")).is_some()
    }

    fn stream(&mut self, urn: &str) -> Result<Arc<Stream>> {
        if let Some(s) = self.streams.get(urn) {
            return Ok(Arc::clone(s));
        }
        let g = &self.graph;
        if has_type(&g.types(urn), &["encryptedstream"]) {
            return Err(unsupported("encrypted AFF4 streams are not supported"));
        }
        let size = g
            .u64(urn, "size")
            .ok_or_else(|| corrupt(format!("AFF4 stream {urn} has no aff4:size")))?;
        let chunk_size = g.u64(urn, "chunksize").unwrap_or(DEFAULT_CHUNK_SIZE);
        if chunk_size == 0 || chunk_size > MAX_UNIT_BYTES {
            return Err(corrupt(format!(
                "AFF4 stream {urn}: chunk size {chunk_size}"
            )));
        }
        let cps = g
            .u64(urn, "chunksinsegment")
            .unwrap_or(DEFAULT_CHUNKS_PER_SEGMENT);
        if cps == 0 || cps > MAX_CHUNKS_PER_SEGMENT {
            return Err(corrupt(format!(
                "AFF4 stream {urn}: {cps} chunks per segment"
            )));
        }
        let method = g
            .first(urn, "compressionmethod")
            .or_else(|| g.first(urn, "compression"))
            .map(str::to_owned);
        let compression = match method {
            Some(m) => Aff4Compression::from_uri(&m)?,
            None => Aff4Compression::Zlib,
        };
        // Bevy members: `<urn>/NNNNNNNN`, `<urn>/NNNNNNNN.index`, `<urn>/NNNNNNNN/index`.
        let prefix = format!("{urn}/");
        let mut bevies: HashMap<u64, BevyRefs> = HashMap::new();
        for (name, &i) in &self.by_urn {
            let Some(rest) = name.strip_prefix(&prefix) else {
                continue;
            };
            let (num, kind) = if let Some(n) = rest.strip_suffix(".index") {
                (n, Some(IndexKind::Standard))
            } else if let Some(n) = rest.strip_suffix("/index") {
                (n, Some(IndexKind::Legacy))
            } else {
                (rest, None)
            };
            if num.is_empty() || num.len() > 16 || !num.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(n) = num.parse::<u64>() else {
                continue;
            };
            let refs = bevies.entry(n).or_default();
            match kind {
                Some(k) => refs.index = Some((i, k)),
                None => refs.data = Some(i),
            }
        }
        let s = Arc::new(Stream {
            inner: Arc::clone(&self.inner),
            info: Aff4StreamInfo {
                urn: urn.to_owned(),
                size,
                chunk_size,
                chunks_per_segment: cps,
                compression,
            },
            entries: Arc::clone(&self.entries),
            bevies,
            indexes: Lru::new(16),
            chunks: Lru::new(64),
        });
        self.streams.insert(urn.to_owned(), Arc::clone(&s));
        Ok(s)
    }

    fn target(&mut self, urn: &str) -> Result<Target> {
        if let Some((_, frag)) = urn.rsplit_once('#') {
            let f = frag.to_ascii_lowercase();
            let byte = |h: &str| {
                (h.len() == 2)
                    .then(|| u8::from_str_radix(h, 16).ok())
                    .flatten()
            };
            match f.as_str() {
                "zero" => return Ok(Target::Fill(0)),
                "unknowndata" => return Ok(Target::Pattern(b"UNKNOWN")),
                "unreadabledata" => return Ok(Target::Pattern(b"UNREADABLEDATA")),
                _ => {}
            }
            if let Some(b) = byte(f.strip_prefix("symbolicstream").unwrap_or(&f)) {
                return Ok(Target::Fill(b));
            }
        }
        if self.is_stream(urn) {
            return Ok(Target::Stream(self.stream(urn)?));
        }
        Ok(Target::Missing(urn.to_owned()))
    }

    fn map(&mut self, urn: &str, outer_size: Option<u64>) -> Result<(Source, u64, usize)> {
        let entry = |v: &Self, name: &str| {
            v.member(&format!("{urn}/{name}"))
                .and_then(|i| v.entries.get(i))
                .cloned()
                .ok_or_else(|| corrupt(format!("AFF4 map {urn} has no `{name}` member")))
        };
        let raw = zip::read_member(self.inner.as_ref(), &entry(self, "map")?, MAX_TABLE_BYTES)?;
        let idx = zip::read_member(self.inner.as_ref(), &entry(self, "idx")?, MAX_IDX_BYTES)?;
        let names: Vec<String> = String::from_utf8_lossy(&idx)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        let mut targets = Vec::with_capacity(names.len());
        for n in &names {
            targets.push(self.target(n)?);
        }
        let gap = match self
            .graph
            .first(urn, "mapgapdefaultstream")
            .map(str::to_owned)
        {
            Some(g) => self.target(&g)?,
            None => Target::Fill(0),
        };
        let mut invalid = 0usize;
        let mut ranges: Vec<Range> = Vec::with_capacity(raw.len() / 28);
        for i in 0..raw.len() / 28 {
            let r = sub(&raw, i * 28, 28)?;
            let range = Range {
                start: le_u64(r, 0)?,
                len: le_u64(r, 8)?,
                target_offset: le_u64(r, 16)?,
                target: super::util::le_u32(r, 24)? as usize,
            };
            if range.len == 0
                || range.target >= targets.len()
                || range.start.checked_add(range.len).is_none()
                || range.target_offset.checked_add(range.len).is_none()
            {
                invalid += 1;
                continue;
            }
            ranges.push(range);
        }
        ranges.sort_by_key(|r| r.start);
        // Overlaps: the earlier range keeps its bytes.
        let mut clean: Vec<Range> = Vec::with_capacity(ranges.len());
        for mut r in ranges {
            if let Some(last) = clean.last() {
                let end = last.start + last.len;
                if r.start < end {
                    let cut = end - r.start;
                    if cut >= r.len {
                        invalid += 1;
                        continue;
                    }
                    r.start += cut;
                    r.target_offset += cut;
                    r.len -= cut;
                }
            }
            clean.push(r);
        }
        let size = self
            .graph
            .u64(urn, "size")
            .or(outer_size)
            .unwrap_or_else(|| clean.last().map_or(0, |r| r.start + r.len));
        Ok((
            Source::Map {
                ranges: clean,
                targets,
                gap,
            },
            size,
            invalid,
        ))
    }

    /// Resolves an image object to something readable: a map, a stream, or (through
    /// `aff4:dataStream`) one of those.
    fn resolve(
        &mut self,
        urn: &str,
        outer_size: Option<u64>,
        depth: usize,
    ) -> Result<(Source, u64, usize)> {
        if depth > MAX_RESOLVE_DEPTH {
            return Err(corrupt("AFF4 image references nest too deeply"));
        }
        let size = self.graph.u64(urn, "size").or(outer_size);
        if self.member(&format!("{urn}/map")).is_some() {
            return self.map(urn, size);
        }
        if self.is_stream(urn) {
            let s = self.stream(urn)?;
            let n = s.info.size;
            return Ok((Source::Stream(s), n, 0));
        }
        let next: Vec<String> = self
            .graph
            .values(urn, "datastream")
            .map(|t| t.text().to_owned())
            .collect();
        let mut first_err = None;
        for d in next {
            match self.resolve(&d, size, depth + 1) {
                Ok(r) => return Ok(r),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        Err(first_err.unwrap_or_else(|| corrupt(format!("AFF4 object {urn} holds no image data"))))
    }
}

impl Aff4BlockDevice {
    /// Opens an `.aff4` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses the AFF4 volume held by `inner` and opens its disk image.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let (mut vol, recovered) = Volume::open(inner)?;
        // Candidates: images first, then maps, then bare streams; larger first.
        let mut candidates: Vec<(u8, u64, usize, String)> = Vec::new();
        for (order, s) in vol.graph.subjects().iter().enumerate() {
            let types = vol.graph.types(s);
            let rank = if has_type(
                &types,
                &[
                    "diskimage",
                    "contiguousimage",
                    "discontiguousimage",
                    "image",
                ],
            ) {
                0
            } else if has_type(&types, &["map"]) {
                1
            } else if has_type(&types, &["imagestream", "stream"]) {
                2
            } else {
                continue;
            };
            let size = vol.graph.u64(s, "size").unwrap_or(0);
            candidates.push((rank, u64::MAX - size, order, s.clone()));
        }
        candidates.sort();
        let mut first_err = None;
        for (_, _, _, urn) in candidates {
            match vol.resolve(&urn, None, 0) {
                Ok((source, size, invalid)) => {
                    let mut streams: Vec<Aff4StreamInfo> =
                        vol.streams.values().map(|s| s.info.clone()).collect();
                    streams.sort_by(|a, b| a.urn.cmp(&b.urn));
                    let pre_standard = vol.graph.subjects().iter().any(|s| {
                        vol.graph
                            .values(s, "type")
                            .any(|t| t.text().contains("afflib.org"))
                    });
                    let mapped = matches!(source, Source::Map { .. });
                    return Ok(Self {
                        info: Aff4Info {
                            volume_urn: vol.urn.clone(),
                            image_urn: urn,
                            mapped,
                            streams,
                            pre_standard,
                            recovered_directory: recovered,
                            invalid_map_entries: invalid,
                        },
                        size,
                        source,
                    });
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        Err(first_err.unwrap_or_else(|| {
            unsupported("the AFF4 volume holds no disk image (logical-file AFF4-L containers are not disk images)")
        }))
    }

    /// What was found in the container.
    pub fn info(&self) -> &Aff4Info {
        &self.info
    }
}

impl BlockDevice for Aff4BlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let n = usize::try_from((buf.len() as u64).min(self.size - offset)).unwrap_or(buf.len());
        let buf = buf.get_mut(..n).unwrap_or_default();
        let (ranges, targets, gap) = match &self.source {
            Source::Stream(s) => {
                // The stream may be shorter than the declared image: zero-fill the rest.
                let mut done = 0usize;
                while let Some(rest) = buf.get_mut(done..).filter(|r| !r.is_empty()) {
                    let got = s.read_at(offset + done as u64, rest)?;
                    if got == 0 {
                        rest.fill(0);
                        break;
                    }
                    done += got;
                }
                return Ok(n);
            }
            Source::Map {
                ranges,
                targets,
                gap,
            } => (ranges, targets, gap),
        };
        let mut done = 0usize;
        while done < n {
            let pos = offset + done as u64;
            let idx = ranges.partition_point(|r| r.start <= pos);
            let current = idx
                .checked_sub(1)
                .and_then(|i| ranges.get(i))
                .filter(|r| pos < r.start + r.len);
            let (take, target, at) = match current {
                Some(r) => (
                    (r.start + r.len - pos).min((n - done) as u64),
                    targets
                        .get(r.target)
                        .ok_or_else(|| corrupt("AFF4 map target"))?,
                    r.target_offset + (pos - r.start),
                ),
                None => {
                    let next = ranges.get(idx).map_or(u64::MAX, |r| r.start);
                    ((next - pos).min((n - done) as u64), gap, pos)
                }
            };
            let take = usize::try_from(take).unwrap_or(n - done);
            let dst = buf
                .get_mut(done..done + take)
                .ok_or_else(|| corrupt("AFF4 read split out of range"))?;
            target.read(at, dst)?;
            done += take;
        }
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, Aff4Comp, Aff4Opts};

    fn sample(len: usize, chunk: usize) -> Vec<u8> {
        let mut data = pattern(len);
        data[chunk * 2..chunk * 4].fill(0); // zero chunks (mapped to aff4:Zero)
        data[chunk * 5..chunk * 6].fill(0xFF); // a symbolic 0xFF run
        data[chunk * 7 + 100..chunk * 8].fill(0x61);
        data
    }

    #[test]
    fn streams_with_every_compression() {
        let chunk = 4096usize;
        let data = sample(chunk * 37 + 1000, chunk);
        for comp in [
            Aff4Comp::Stored,
            Aff4Comp::Zlib,
            Aff4Comp::Deflate,
            Aff4Comp::Snappy,
            Aff4Comp::Lz4,
            Aff4Comp::Lz4SizePrefixed,
        ] {
            for map in [false, true] {
                let opts = Aff4Opts {
                    chunk_size: chunk,
                    chunks_per_segment: 5,
                    compression: comp,
                    map,
                    ..Aff4Opts::default()
                };
                let img = testgen::aff4(&data, &opts);
                let dev = Aff4BlockDevice::new(mem(img))
                    .unwrap_or_else(|e| panic!("{comp:?} {map}: {e}"));
                assert_eq!(dev.info().mapped, map);
                assert!(!dev.info().pre_standard);
                assert_eq!(dev.info().streams.len(), 1);
                assert_eq!(dev.info().volume_urn, testgen::AFF4_VOLUME);
                assert_reads_match(&dev, &data);
            }
        }
    }

    #[test]
    fn pre_standard_zip64_and_symbolic_targets() {
        let chunk = 2048usize;
        let data = sample(chunk * 20, chunk);
        for (pre_standard, zip64) in [(true, false), (true, true), (false, true)] {
            let opts = Aff4Opts {
                chunk_size: chunk,
                chunks_per_segment: 3,
                compression: Aff4Comp::Snappy,
                map: true,
                pre_standard,
                zip64,
                ..Aff4Opts::default()
            };
            let dev = Aff4BlockDevice::new(mem(testgen::aff4(&data, &opts))).unwrap();
            assert_eq!(dev.info().pre_standard, pre_standard);
            assert_reads_match(&dev, &data);
        }
    }

    #[test]
    fn unreadable_regions_and_gaps() {
        let chunk = 1024usize;
        let data = pattern(chunk * 10);
        let opts = Aff4Opts {
            chunk_size: chunk,
            chunks_per_segment: 4,
            map: true,
            unreadable_chunk: Some(3),
            gap_chunk: Some(6),
            ..Aff4Opts::default()
        };
        let dev = Aff4BlockDevice::new(mem(testgen::aff4(&data, &opts))).unwrap();
        let mut expect = data.clone();
        for (i, b) in expect[chunk * 3..chunk * 4].iter_mut().enumerate() {
            *b = b"UNREADABLEDATA"[(chunk * 3 + i) % 14];
        }
        expect[chunk * 6..chunk * 7].fill(0);
        assert_reads_match(&dev, &expect);
    }

    #[test]
    fn damaged_containers_fail_cleanly() {
        let chunk = 1024usize;
        let data = sample(chunk * 12, chunk);
        let opts = Aff4Opts {
            chunk_size: chunk,
            chunks_per_segment: 4,
            compression: Aff4Comp::Zlib,
            map: true,
            ..Aff4Opts::default()
        };
        let img = testgen::aff4(&data, &opts);
        // Every truncation: either a clean open error, or reads that succeed or fail
        // cleanly. Never a panic.
        let step = (img.len() / 300).max(1);
        for cut in (0..img.len()).step_by(step) {
            if let Ok(dev) = Aff4BlockDevice::new(mem(img[..cut].to_vec())) {
                let mut b = vec![0u8; 3 * chunk + 17];
                for off in (0..data.len()).step_by(chunk + 7) {
                    let _ = dev.read_at(off as u64, &mut b);
                }
            }
        }
        // Byte flips across the whole container.
        let mut x = 0x9E37u32;
        for _ in 0..400 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let mut bad = img.clone();
            let i = x as usize % bad.len();
            bad[i] ^= (x >> 8) as u8 | 1;
            if let Ok(dev) = Aff4BlockDevice::new(mem(bad)) {
                let mut b = vec![0u8; data.len()];
                let _ = dev.read_at(0, &mut b);
            }
        }
        // Not AFF4 at all / plain ZIP without metadata.
        assert!(Aff4BlockDevice::new(mem(vec![0u8; 4096])).is_err());
        let plain = testgen::zip(
            &[testgen::ZipMember::stored("a.txt", b"hi".to_vec())],
            b"",
            false,
        );
        assert!(Aff4BlockDevice::new(mem(plain)).is_err());
        // Encrypted streams and unknown compressions are unsupported.
        let enc = Aff4Opts {
            extra_turtle: Some("<aff4://stream> a aff4:EncryptedStream .\n".into()),
            ..opts.clone()
        };
        let err = Aff4BlockDevice::new(mem(testgen::aff4(&data, &enc))).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
        let lzma = Aff4Opts {
            compression: Aff4Comp::Custom("https://tukaani.org/xz/lzma"),
            ..opts.clone()
        };
        let err = Aff4BlockDevice::new(mem(testgen::aff4(&data, &lzma))).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
        // A map pointing at a stream in another volume opens, but that range fails.
        let spanned = Aff4Opts {
            foreign_target: true,
            ..opts.clone()
        };
        let dev = Aff4BlockDevice::new(mem(testgen::aff4(&data, &spanned))).unwrap();
        let mut b = vec![0u8; data.len()];
        assert_eq!(
            dev.read_exact_at(0, &mut b).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn detection() {
        let img = testgen::aff4(&pattern(4096), &Aff4Opts::default());
        assert!(looks_like_aff4(&img[..512], &img[img.len() - 512..]));
        let plain = testgen::zip(
            &[testgen::ZipMember::stored("a.txt", b"hi".to_vec())],
            b"",
            false,
        );
        assert!(!looks_like_aff4(&plain, &plain));
        assert!(!looks_like_aff4(b"aff4", b"aff4"));
        assert_eq!(
            Aff4Compression::from_uri("http://code.google.com/p/snappy/").unwrap(),
            Aff4Compression::Snappy
        );
        assert_eq!(
            Aff4Compression::from_uri("https://code.google.com/p/lz4/").unwrap(),
            Aff4Compression::Lz4
        );
        assert_eq!(
            Aff4Compression::from_uri("https://tools.ietf.org/html/rfc1950").unwrap(),
            Aff4Compression::Zlib
        );
        assert_eq!(
            Aff4Compression::from_uri("https://tools.ietf.org/html/rfc1951").unwrap(),
            Aff4Compression::Deflate
        );
        assert_eq!(
            Aff4Compression::from_uri("http://aff4.org/Schema#NullCompressor").unwrap(),
            Aff4Compression::Stored
        );
    }
}
