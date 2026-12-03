//! Minimal, bounds-checked ISO base media file format (MP4/MOV/CR3) parsing
//! over in-memory box payloads: box iteration and `moov` sample tables.

use crate::util::{be16_at, be32_at, be64_at};

/// One box inside a parent payload.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BoxRef<'a> {
    pub typ: [u8; 4],
    /// Payload (after the size/type/largesize header).
    pub payload: &'a [u8],
}

/// Iterates the boxes of `data`; stops at the first malformed header.
pub(crate) fn boxes(data: &[u8]) -> impl Iterator<Item = BoxRef<'_>> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        let size32 = be32_at(data, pos)?;
        let typ: [u8; 4] = data.get(pos + 4..pos + 8)?.try_into().ok()?;
        let (hdr, size) = match size32 {
            0 => (8usize, data.len() - pos),
            1 => (16usize, usize::try_from(be64_at(data, pos + 8)?).ok()?),
            n => (8usize, n as usize),
        };
        if size < hdr || pos.checked_add(size)? > data.len() {
            return None;
        }
        let b = BoxRef {
            typ,
            payload: &data[pos + hdr..pos + size],
        };
        pos += size;
        Some(b)
    })
}

/// Payload of the first child box of type `typ`.
pub(crate) fn child<'a>(data: &'a [u8], typ: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(data).find(|b| &b.typ == typ).map(|b| b.payload)
}

/// Whether a four-character code looks like a real box type.
pub(crate) fn plausible_fourcc(t: &[u8]) -> bool {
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
        self.all_chunks()
            .iter()
            .map(|(o, s)| o.saturating_add(*s))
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
    pub sample_sizes: Vec<u32>,
    pub chunks: Vec<Chunk>,
}

impl Track {
    pub(crate) fn chunk_size(&self, i: usize) -> u64 {
        let c = &self.chunks[i];
        let s = c.first_sample as usize;
        let e = s
            .saturating_add(c.samples as usize)
            .min(self.sample_sizes.len());
        self.sample_sizes
            .get(s..e)
            .unwrap_or(&[])
            .iter()
            .map(|x| u64::from(*x))
            .sum()
    }

    /// `(file_offset, size)` of every sample, in decode order.
    pub(crate) fn samples(&self) -> Vec<(u64, u32)> {
        let mut out = Vec::with_capacity(self.sample_sizes.len());
        for c in &self.chunks {
            let mut off = c.offset;
            for k in 0..c.samples {
                let Some(&sz) = self.sample_sizes.get((c.first_sample + k) as usize) else {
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
    for trak in boxes(moov).filter(|b| &b.typ == b"trak") {
        if let Some(t) = parse_track(trak.payload) {
            movie.tracks.push(t);
        }
    }
    (!movie.tracks.is_empty() || movie.timescale > 0).then_some(movie)
}

fn parse_track(trak: &[u8]) -> Option<Track> {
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
    let stbl = child(child(mdia, b"minf")?, b"stbl")?;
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
    // Sample sizes.
    if let Some(stsz) = child(stbl, b"stsz") {
        let fixed = be32_at(stsz, 4)?;
        let count = (be32_at(stsz, 8)? as usize).min(MAX_SAMPLES);
        if fixed != 0 {
            t.sample_sizes = vec![fixed; count];
        } else {
            let n = count.min(stsz.len().saturating_sub(12) / 4);
            t.sample_sizes = (0..n).filter_map(|i| be32_at(stsz, 12 + i * 4)).collect();
        }
    } else if let Some(stz2) = child(stbl, b"stz2") {
        let field = *stz2.get(7)?;
        let count = (be32_at(stz2, 8)? as usize).min(MAX_SAMPLES);
        let body = stz2.get(12..).unwrap_or(&[]);
        t.sample_sizes = match field {
            4 => (0..count.min(body.len() * 2))
                .map(|i| {
                    u32::from(if i % 2 == 0 {
                        body[i / 2] >> 4
                    } else {
                        body[i / 2] & 15
                    })
                })
                .collect(),
            8 => body.iter().take(count).map(|b| u32::from(*b)).collect(),
            16 => (0..count.min(body.len() / 2))
                .filter_map(|i| be16_at(body, i * 2).map(u32::from))
                .collect(),
            _ => Vec::new(),
        };
    }
    // Chunk offsets.
    let offsets: Vec<u64> = if let Some(stco) = child(stbl, b"stco") {
        let n = (be32_at(stco, 4)? as usize).min(stco.len().saturating_sub(8) / 4);
        (0..n)
            .filter_map(|i| be32_at(stco, 8 + i * 4).map(u64::from))
            .collect()
    } else if let Some(co64) = child(stbl, b"co64") {
        let n = (be32_at(co64, 4)? as usize).min(co64.len().saturating_sub(8) / 8);
        (0..n).filter_map(|i| be64_at(co64, 8 + i * 8)).collect()
    } else {
        Vec::new()
    };
    // Sample-to-chunk runs: (first_chunk (1-based), samples_per_chunk).
    let mut runs: Vec<(u32, u32)> = Vec::new();
    if let Some(stsc) = child(stbl, b"stsc") {
        let n = (be32_at(stsc, 4)? as usize).min(stsc.len().saturating_sub(8) / 12);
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

    pub(crate) fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(payload.len() + 8);
        v.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }

    pub(crate) fn full(typ: &[u8; 4], version_flags: u32, body: &[u8]) -> Vec<u8> {
        let mut p = version_flags.to_be_bytes().to_vec();
        p.extend_from_slice(body);
        bx(typ, &p)
    }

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
}
