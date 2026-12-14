//! Minimal, bounds-checked ISO base media file format (MP4/MOV/CR3) parsing
//! over in-memory box payloads: box iteration and `moov` sample tables.
//!
//! The read-only box helpers ([`header_at`], [`boxes`], [`walk_strict`],
//! [`child`], [`path`] and the type checks) are public; they only slice the
//! buffer they are given and never read past it. Sample-table parsing and box
//! serialisation stay internal to the carver.

use crate::util::{be16_at, be32_at, be64_at};

/// One box inside a parent payload.
#[derive(Debug, Clone, Copy)]
pub struct BoxRef<'a> {
    /// Four-character box type.
    pub typ: [u8; 4],
    /// Payload (after the size/type/largesize header).
    pub payload: &'a [u8],
}

/// Why a box header at some position cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderError {
    /// Fewer than 8 bytes (16 with a `largesize`) remain before `end`.
    Short,
    /// `size == 1` but the 64-bit `largesize` does not fit before `end`.
    ShortLarge,
    /// The declared size is smaller than the header.
    TooSmall(u64),
    /// The box extends past `end`.
    Overrun,
}

/// Decodes the box header at `pos` of a parent spanning `d[..end]`:
/// `(type, header_len, box_size)`. A size of 0 extends the box to `end`.
pub fn header_at(d: &[u8], pos: usize, end: usize) -> Result<([u8; 4], usize, u64), HeaderError> {
    let end = end.min(d.len());
    if pos.checked_add(8).is_none_or(|h| h > end) {
        return Err(HeaderError::Short);
    }
    let size32 = be32_at(d, pos).ok_or(HeaderError::Short)?;
    let typ: [u8; 4] = d[pos + 4..pos + 8]
        .try_into()
        .map_err(|_| HeaderError::Short)?;
    let (size, hdr) = match size32 {
        0 => ((end - pos) as u64, 8usize),
        1 => match be64_at(d, pos + 8) {
            Some(l) if pos + 16 <= end => (l, 16usize),
            _ => return Err(HeaderError::ShortLarge),
        },
        n => (u64::from(n), 8usize),
    };
    if size < hdr as u64 {
        return Err(HeaderError::TooSmall(size));
    }
    if (pos as u64).saturating_add(size) > end as u64 {
        return Err(HeaderError::Overrun);
    }
    Ok((typ, hdr, size))
}

/// Iterates the boxes of `data`; stops at the first malformed header.
pub fn boxes(data: &[u8]) -> impl Iterator<Item = BoxRef<'_>> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        let (typ, hdr, size) = header_at(data, pos, data.len()).ok()?;
        let size = size as usize;
        let b = BoxRef {
            typ,
            payload: &data[pos + hdr..pos + size],
        };
        pos += size;
        Some(b)
    })
}

/// A box located by [`walk_strict`], as offsets into the walked buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxSpan {
    /// Four-character box type.
    pub typ: [u8; 4],
    /// First byte of the box header.
    pub start: usize,
    /// First byte of the payload.
    pub payload: usize,
    /// One past the last byte of the box.
    pub end: usize,
}

/// Why [`walk_strict`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalkError {
    /// More than the allowed number of boxes.
    TooMany,
    /// A box header is cut short by the end of the parent.
    ShortHeader {
        /// Offset of the box.
        at: usize,
    },
    /// A box type is not printable.
    BadType {
        /// Offset of the box.
        at: usize,
    },
    /// A `largesize` header is cut short.
    ShortLarge {
        /// Offset of the box.
        at: usize,
    },
    /// A box declares a size smaller than its header.
    BadSize {
        /// Offset of the box.
        at: usize,
        /// Its type.
        typ: [u8; 4],
        /// The declared size.
        size: u64,
    },
    /// A box runs past the end of its parent.
    Overrun {
        /// Offset of the box.
        at: usize,
        /// Its type.
        typ: [u8; 4],
    },
}

/// Whether `t` is a box type a validator accepts (printable ASCII or `©`).
pub fn printable_type(t: &[u8; 4]) -> bool {
    t.iter().all(|b| (0x20..0x7F).contains(b) || *b == 0xA9)
}

/// Strictly walks the boxes tiling `d[start..end]`, rejecting anything that
/// does not tile the range exactly (used by deep payload validation).
pub fn walk_strict(
    d: &[u8],
    start: usize,
    end: usize,
    max_boxes: usize,
) -> Result<Vec<BoxSpan>, WalkError> {
    let end = end.min(d.len());
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if out.len() >= max_boxes {
            return Err(WalkError::TooMany);
        }
        if pos + 8 > end {
            return Err(WalkError::ShortHeader { at: pos });
        }
        let typ: [u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or([0; 4]);
        if !printable_type(&typ) {
            return Err(WalkError::BadType { at: pos });
        }
        let (_, hdr, size) = match header_at(d, pos, end) {
            Ok(h) => h,
            Err(HeaderError::Short | HeaderError::ShortLarge) => {
                return Err(WalkError::ShortLarge { at: pos });
            }
            Err(HeaderError::TooSmall(size)) => {
                return Err(WalkError::BadSize { at: pos, typ, size });
            }
            Err(HeaderError::Overrun) => return Err(WalkError::Overrun { at: pos, typ }),
        };
        let box_end = pos + size as usize;
        out.push(BoxSpan {
            typ,
            start: pos,
            payload: pos + hdr,
            end: box_end,
        });
        pos = box_end;
    }
    Ok(out)
}

/// Payload of the first child box of type `typ`.
pub fn child<'a>(data: &'a [u8], typ: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(data).find(|b| &b.typ == typ).map(|b| b.payload)
}

/// Payload of the box reached by following `typs` (first match at each
/// level) from the children of `data`.
pub fn path<'a>(data: &'a [u8], typs: &[&[u8; 4]]) -> Option<&'a [u8]> {
    let mut cur = data;
    for t in typs {
        cur = child(cur, t)?;
    }
    Some(cur)
}

/// Serialises a box (`largesize` form when the payload does not fit a 32-bit
/// size).
pub(crate) fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 16);
    match u32::try_from(payload.len() + 8) {
        Ok(size) => v.extend_from_slice(&size.to_be_bytes()),
        Err(_) => {
            v.extend_from_slice(&1u32.to_be_bytes());
            v.extend_from_slice(typ);
            v.extend_from_slice(&(payload.len() as u64 + 16).to_be_bytes());
            v.extend_from_slice(payload);
            return v;
        }
    }
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

/// Serialises a full box (version and flags before `body`).
pub(crate) fn full(typ: &[u8; 4], version_flags: u32, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(body.len() + 4);
    p.extend_from_slice(&version_flags.to_be_bytes());
    p.extend_from_slice(body);
    bx(typ, &p)
}

/// Whether a four-character code looks like a real box type.
pub fn plausible_fourcc(t: &[u8]) -> bool {
    t.len() == 4
        && t.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b' ' || c == b'-' || c == b'_' || c == 0xA9)
}

/// Parsed `moov` box.
#[derive(Debug, Clone, Default)]
pub(crate) struct Movie {
    pub timescale: u32,
    pub duration: u64,
    pub tracks: Vec<Track>,
}

impl Movie {
    pub(crate) fn duration_ms(&self) -> Option<u64> {
        (self.timescale > 0).then(|| self.duration.saturating_mul(1000) / u64::from(self.timescale))
    }

    /// The first video track with an H.264/HEVC (length-prefixed NAL) codec.
    pub(crate) fn nal_video_track(&self) -> Option<&Track> {
        self.tracks
            .iter()
            .filter(|t| t.nal_length_size.is_some())
            .max_by_key(|t| u64::from(t.width) * u64::from(t.height))
    }

    /// All chunks of all tracks as `(file_offset, size)`, sorted by offset.
    pub(crate) fn all_chunks(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = self
            .tracks
            .iter()
            .flat_map(|t| (0..t.chunks.len()).map(move |i| (t.chunks[i].offset, t.chunk_size(i))))
            .collect();
        v.sort_unstable();
        v
    }

    /// One past the last byte referenced by any chunk.
    pub(crate) fn media_end(&self) -> u64 {
        self.tracks
            .iter()
            .flat_map(|t| {
                (0..t.chunks.len()).map(move |i| t.chunks[i].offset.saturating_add(t.chunk_size(i)))
            })
            .max()
            .unwrap_or(0)
    }
}

/// One chunk of a track: a file offset and a run of samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub offset: u64,
    pub first_sample: u32,
    pub samples: u32,
}

/// A track's sample sizes: one size shared by every sample (`stsz` with a
/// non-zero `sample_size`, typical of PCM audio with millions of samples) is
/// kept compact instead of being expanded into a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SampleSizes {
    /// `count` samples of `size` bytes each.
    Uniform { size: u32, count: u32 },
    /// One entry per sample.
    Table(Vec<u32>),
}

impl Default for SampleSizes {
    fn default() -> Self {
        SampleSizes::Table(Vec::new())
    }
}

impl SampleSizes {
    /// Number of samples.
    pub(crate) fn len(&self) -> usize {
        match self {
            SampleSizes::Uniform { count, .. } => *count as usize,
            SampleSizes::Table(v) => v.len(),
        }
    }

    /// Size of sample `i`.
    pub(crate) fn get(&self, i: usize) -> Option<u32> {
        match self {
            SampleSizes::Uniform { size, count } => (i < *count as usize).then_some(*size),
            SampleSizes::Table(v) => v.get(i).copied(),
        }
    }

    /// Size of the first sample.
    pub(crate) fn first(&self) -> Option<u32> {
        self.get(0)
    }

    /// Total size of samples `start..end` (clamped to the sample count).
    pub(crate) fn sum(&self, start: usize, end: usize) -> u64 {
        let end = end.min(self.len());
        if start >= end {
            return 0;
        }
        match self {
            SampleSizes::Uniform { size, .. } => u64::from(*size) * (end - start) as u64,
            SampleSizes::Table(v) => v[start..end].iter().map(|x| u64::from(*x)).sum(),
        }
    }
}

/// One `trak`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Track {
    pub handler: [u8; 4],
    pub codec: [u8; 4],
    pub width: u32,
    pub height: u32,
    pub timescale: u32,
    pub duration: u64,
    /// NAL length prefix size for `avc1`/`avc3`/`hvc1`/`hev1`.
    pub nal_length_size: Option<u8>,
    pub sample_sizes: SampleSizes,
    pub chunks: Vec<Chunk>,
}

impl Track {
    pub(crate) fn chunk_size(&self, i: usize) -> u64 {
        let c = &self.chunks[i];
        let s = c.first_sample as usize;
        self.sample_sizes
            .sum(s, s.saturating_add(c.samples as usize))
    }

    /// `(file_offset, size)` of every sample, in decode order (at most
    /// [`MAX_EXPANDED_SAMPLES`]).
    pub(crate) fn samples(&self) -> Vec<(u64, u32)> {
        let mut out = Vec::with_capacity(self.sample_sizes.len().min(MAX_EXPANDED_SAMPLES));
        for c in &self.chunks {
            let mut off = c.offset;
            for k in 0..c.samples {
                if out.len() >= MAX_EXPANDED_SAMPLES {
                    return out;
                }
                let Some(sz) = self.sample_sizes.get(c.first_sample as usize + k as usize) else {
                    break;
                };
                out.push((off, sz));
                off = off.saturating_add(u64::from(sz));
            }
        }
        out
    }
}

/// Upper bound on samples per track, to keep hostile tables bounded.
const MAX_SAMPLES: usize = 20_000_000;
/// Most `trak` boxes parsed per movie.
pub(crate) const MAX_TRAKS: usize = 64;
/// Movie-wide budget for materialised sample tables (sample-size entries,
/// chunk offsets and chunk records, across every track), in bytes. A crafted
/// few-KiB `moov` can declare billions of entries; only what fits this
/// budget is ever allocated.
pub(crate) const MAX_TABLE_BYTES: u64 = 32 << 20;
/// Most samples [`Track::samples`] expands.
pub(crate) const MAX_EXPANDED_SAMPLES: usize = 4_000_000;

/// Reserves room for `want` entries of `entry_bytes` each from `budget`,
/// returning how many entries fit.
fn reserve(budget: &mut u64, want: usize, entry_bytes: u64) -> usize {
    let fit = (*budget / entry_bytes.max(1)).min(want as u64) as usize;
    *budget -= fit as u64 * entry_bytes;
    fit
}

/// Parses the payload of a `moov` box.
pub(crate) fn parse_movie(moov: &[u8]) -> Option<Movie> {
    let mut movie = Movie::default();
    if let Some(mvhd) = child(moov, b"mvhd") {
        if mvhd.first() == Some(&1) {
            movie.timescale = be32_at(mvhd, 20)?;
            movie.duration = be64_at(mvhd, 24)?;
        } else {
            movie.timescale = be32_at(mvhd, 12)?;
            movie.duration = u64::from(be32_at(mvhd, 16)?);
        }
    }
    let mut budget = MAX_TABLE_BYTES;
    for trak in boxes(moov).filter(|b| &b.typ == b"trak").take(MAX_TRAKS) {
        if let Some(t) = parse_track(trak.payload, &mut budget) {
            movie.tracks.push(t);
        }
    }
    (!movie.tracks.is_empty() || movie.timescale > 0).then_some(movie)
}

fn parse_track(trak: &[u8], budget: &mut u64) -> Option<Track> {
    let mut t = Track::default();
    if let Some(tkhd) = child(trak, b"tkhd") {
        let base = if tkhd.first() == Some(&1) { 88 } else { 76 };
        t.width = be32_at(tkhd, base).unwrap_or(0) >> 16;
        t.height = be32_at(tkhd, base + 4).unwrap_or(0) >> 16;
    }
    let mdia = child(trak, b"mdia")?;
    if let Some(mdhd) = child(mdia, b"mdhd") {
        if mdhd.first() == Some(&1) {
            t.timescale = be32_at(mdhd, 20).unwrap_or(0);
            t.duration = be64_at(mdhd, 24).unwrap_or(0);
        } else {
            t.timescale = be32_at(mdhd, 12).unwrap_or(0);
            t.duration = u64::from(be32_at(mdhd, 16).unwrap_or(0));
        }
    }
    if let Some(hdlr) = child(mdia, b"hdlr") {
        t.handler = hdlr.get(8..12)?.try_into().ok()?;
    }
    let stbl = path(mdia, &[b"minf", b"stbl"])?;
    if let Some(stsd) = child(stbl, b"stsd")
        && let Some(entry) = stsd.get(8..).and_then(|e| boxes(e).next())
    {
        t.codec = entry.typ;
        let p = entry.payload;
        if t.handler == *b"vide" || matches!(&entry.typ, b"avc1" | b"avc3" | b"hvc1" | b"hev1") {
            if let (Some(w), Some(h)) = (be16_at(p, 24), be16_at(p, 26))
                && w > 0
                && h > 0
            {
                t.width = u32::from(w);
                t.height = u32::from(h);
            }
            let children = p.get(78..).unwrap_or(&[]);
            if let Some(avcc) = child(children, b"avcC") {
                t.nal_length_size = avcc.get(4).map(|b| (b & 3) + 1);
            } else if let Some(hvcc) = child(children, b"hvcC") {
                t.nal_length_size = hvcc.get(21).map(|b| (b & 3) + 1);
            }
        }
    }
    // Sample sizes. A shared size stays compact whatever the count; explicit
    // tables are bounded by what the box holds and by the movie budget.
    if let Some(stsz) = child(stbl, b"stsz") {
        let fixed = be32_at(stsz, 4)?;
        let count = be32_at(stsz, 8)?;
        if fixed != 0 {
            t.sample_sizes = SampleSizes::Uniform {
                size: fixed,
                count: count.min(MAX_SAMPLES as u32),
            };
        } else {
            let n = (count as usize)
                .min(MAX_SAMPLES)
                .min(stsz.len().saturating_sub(12) / 4);
            let n = reserve(budget, n, 4);
            t.sample_sizes =
                SampleSizes::Table((0..n).filter_map(|i| be32_at(stsz, 12 + i * 4)).collect());
        }
    } else if let Some(stz2) = child(stbl, b"stz2") {
        let field = *stz2.get(7)?;
        let count = (be32_at(stz2, 8)? as usize).min(MAX_SAMPLES);
        let body = stz2.get(12..).unwrap_or(&[]);
        let available = match field {
            4 => body.len() * 2,
            8 => body.len(),
            16 => body.len() / 2,
            _ => 0,
        };
        let n = reserve(budget, count.min(available), 4);
        t.sample_sizes = SampleSizes::Table(match field {
            4 => (0..n)
                .map(|i| {
                    u32::from(if i % 2 == 0 {
                        body[i / 2] >> 4
                    } else {
                        body[i / 2] & 15
                    })
                })
                .collect(),
            8 => body.iter().take(n).map(|b| u32::from(*b)).collect(),
            16 => (0..n)
                .filter_map(|i| be16_at(body, i * 2).map(u32::from))
                .collect(),
            _ => Vec::new(),
        });
    }
    // Chunk offsets (each also becomes a 16-byte chunk record).
    let offsets: Vec<u64> = if let Some(stco) = child(stbl, b"stco") {
        let n = (be32_at(stco, 4)? as usize).min(stco.len().saturating_sub(8) / 4);
        let n = reserve(budget, n, 8 + 16);
        (0..n)
            .filter_map(|i| be32_at(stco, 8 + i * 4).map(u64::from))
            .collect()
    } else if let Some(co64) = child(stbl, b"co64") {
        let n = (be32_at(co64, 4)? as usize).min(co64.len().saturating_sub(8) / 8);
        let n = reserve(budget, n, 8 + 16);
        (0..n).filter_map(|i| be64_at(co64, 8 + i * 8)).collect()
    } else {
        Vec::new()
    };
    // Sample-to-chunk runs: (first_chunk (1-based), samples_per_chunk).
    let mut runs: Vec<(u32, u32)> = Vec::new();
    if let Some(stsc) = child(stbl, b"stsc") {
        let n = (be32_at(stsc, 4)? as usize).min(stsc.len().saturating_sub(8) / 12);
        let n = reserve(budget, n, 8);
        for i in 0..n {
            let first = be32_at(stsc, 8 + i * 12)?;
            let per = be32_at(stsc, 12 + i * 12)?;
            if first == 0 || runs.last().is_some_and(|(f, _)| *f >= first) {
                break;
            }
            runs.push((first, per));
        }
    }
    if runs.is_empty() && !offsets.is_empty() {
        runs.push((1, 1));
    }
    let total_samples = t.sample_sizes.len() as u64;
    let mut next_sample = 0u64;
    let mut run = 0usize;
    t.chunks.reserve(offsets.len());
    for (i, &off) in offsets.iter().enumerate() {
        let chunk_no = i as u32 + 1;
        while run + 1 < runs.len() && runs[run + 1].0 <= chunk_no {
            run += 1;
        }
        let per = u64::from(runs.get(run).map_or(1, |r| r.1));
        if next_sample >= total_samples {
            break;
        }
        let n = per.min(total_samples - next_sample);
        t.chunks.push(Chunk {
            offset: off,
            first_sample: next_sample as u32,
            samples: n as u32,
        });
        next_sample += n;
    }
    Some(t)
}

#[cfg(test)]
pub(crate) mod build {
    //! Box builders shared by unit tests.

    pub(crate) use super::{bx, full};

    pub(crate) fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn box_iteration_is_bounded() {
        let data = cat(&[bx(b"free", &[0; 4]), bx(b"skip", &[1; 2])]);
        let v: Vec<_> = boxes(&data).map(|b| (b.typ, b.payload.len())).collect();
        assert_eq!(v, vec![(*b"free", 4), (*b"skip", 2)]);
        let mut bad = data.clone();
        bad[3] = 200;
        assert_eq!(boxes(&bad).count(), 0);
        assert_eq!(boxes(&[0, 0, 0, 1, b'a', b'b', b'c', b'd']).count(), 0);
        assert!(plausible_fourcc(b"moov"));
        assert!(!plausible_fourcc(&[0, 1, 2, 3]));
    }

    #[test]
    fn strict_walk_reports_each_failure() {
        let data = cat(&[bx(b"free", &[0; 4]), bx(b"mdat", &[1; 8])]);
        let spans = walk_strict(&data, 0, data.len(), 10).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(
            (spans[1].start, spans[1].payload, spans[1].end),
            (12, 20, 28)
        );
        assert_eq!(
            walk_strict(&data, 0, data.len() - 1, 10),
            Err(WalkError::Overrun {
                at: 12,
                typ: *b"mdat"
            })
        );
        assert_eq!(
            walk_strict(&data, 0, data.len(), 1),
            Err(WalkError::TooMany)
        );
        assert_eq!(
            walk_strict(&data, 0, 15, 10),
            Err(WalkError::ShortHeader { at: 12 })
        );
        let mut bad = data.clone();
        bad[16] = 0x01;
        assert_eq!(
            walk_strict(&bad, 0, bad.len(), 10),
            Err(WalkError::BadType { at: 12 })
        );
        let large = bx(b"free", &[]);
        let mut l = large.clone();
        l[..4].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            walk_strict(&l, 0, l.len(), 10),
            Err(WalkError::ShortLarge { at: 0 })
        );
        let mut tiny = large;
        tiny[..4].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(
            walk_strict(&tiny, 0, tiny.len(), 10),
            Err(WalkError::BadSize {
                at: 0,
                typ: *b"free",
                size: 4
            })
        );
    }

    /// A `trak` whose `stsz` declares `count` samples of `fixed` bytes and
    /// whose `stco` holds one chunk.
    fn bomb_trak(fixed: u32, count: u32) -> Vec<u8> {
        let mut stsz = fixed.to_be_bytes().to_vec();
        stsz.extend_from_slice(&count.to_be_bytes());
        let stco = [1u32.to_be_bytes(), 64u32.to_be_bytes()].concat();
        let stsc = [
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            count.to_be_bytes(),
            1u32.to_be_bytes(),
        ]
        .concat();
        let stbl = cat(&[
            full(b"stsz", 0, &stsz),
            full(b"stsc", 0, &stsc),
            full(b"stco", 0, &stco),
        ]);
        let hdlr = [[0u8; 4], [0u8; 4], *b"soun"].concat();
        let mdia = cat(&[full(b"hdlr", 0, &hdlr), bx(b"minf", &bx(b"stbl", &stbl))]);
        bx(b"trak", &bx(b"mdia", &mdia))
    }

    #[test]
    fn uniform_sample_size_bomb_stays_compact() {
        // 100 traks of 20M fixed-size samples: ~8 GiB if expanded.
        let mvhd = full(b"mvhd", 0, &[0u8; 96]);
        let mut moov = mvhd;
        for _ in 0..100 {
            moov.extend(bomb_trak(1, 20_000_000));
        }
        assert!(moov.len() < 16 << 10);
        let movie = parse_movie(&moov).unwrap();
        assert_eq!(movie.tracks.len(), MAX_TRAKS);
        let t = &movie.tracks[0];
        assert!(matches!(
            t.sample_sizes,
            SampleSizes::Uniform {
                size: 1,
                count: 20_000_000
            }
        ));
        assert_eq!(t.chunks.len(), 1);
        assert_eq!(t.chunk_size(0), 20_000_000);
        assert_eq!(movie.media_end(), 64 + 20_000_000);
        assert_eq!(t.samples().len(), MAX_EXPANDED_SAMPLES);
    }

    #[test]
    fn explicit_tables_share_one_budget() {
        // Every track declares far more entries than it holds.
        let mut stsz = 0u32.to_be_bytes().to_vec();
        stsz.extend_from_slice(&u32::MAX.to_be_bytes());
        stsz.extend(std::iter::repeat_n(7u8, 4 * 1000));
        let stbl = full(b"stsz", 0, &stsz);
        let trak = bx(b"trak", &bx(b"mdia", &bx(b"minf", &bx(b"stbl", &stbl))));
        let mut budget = 4 * 10;
        let t = parse_track(&trak[8..], &mut budget).unwrap();
        assert_eq!(t.sample_sizes.len(), 10);
        assert_eq!(budget, 0);
        let mut budget = MAX_TABLE_BYTES;
        let t = parse_track(&trak[8..], &mut budget).unwrap();
        assert_eq!(t.sample_sizes.len(), 1000);
        assert_eq!(t.sample_sizes.get(3), Some(0x0707_0707));
    }

    #[test]
    fn large_boxes_use_largesize() {
        let b = bx(b"mdat", &[1, 2, 3]);
        assert_eq!(&b[..8], &[0, 0, 0, 11, b'm', b'd', b'a', b't']);
        assert_eq!(
            path(
                &cat(&[bx(b"moov", &bx(b"trak", b"x"))]),
                &[b"moov", b"trak"]
            ),
            Some(&b"x"[..])
        );
    }
}
