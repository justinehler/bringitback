//! Fragmented camera and drone video reconstruction.
//!
//! Action cameras and drones (GoPro, DJI, Sony, Canon) record several files
//! at once to FAT32/exFAT cards: the main MP4, a low-resolution `.LRV`
//! proxy, and telemetry. Their clusters interleave, so after the file system
//! is lost a plain signature carve of the main video returns a file whose
//! media data is spliced with proxy frames and whose `moov` (written last)
//! sits somewhere else entirely.
//!
//! This module reassembles such videos:
//!
//! 1. it scans the device for `ftyp` boxes (file starts, with the following
//!    `mdat` header) and for `moov` boxes anywhere, including ones detached
//!    from their `ftyp`;
//! 2. it parses each `moov` (`trak → mdia → minf → stbl`: `stco`/`co64`,
//!    `stsz`, `stsc`, and the `avc1`/`hvc1` sample descriptions) to learn the
//!    exact byte layout the original file had: where every sample sits and
//!    how long it is;
//! 3. it pairs each `moov` with the `ftyp` whose data matches that layout,
//!    then maps the file cluster by cluster, verifying H.264/HEVC samples —
//!    length-prefixed NAL units must tile every sample exactly — at each
//!    cluster. When the next contiguous cluster does not fit, the matching
//!    cluster is searched for on the device, skipping clusters that belong
//!    to other files.
//!
//! The result is a [`ReassembledVideo`]: an ordered list of device segments
//! that, read in sequence ([`read_reassembled_range`], [`ReassembledReader`]
//! or [`export_reassembled`]), reproduce the original file byte for byte,
//! so the `moov` chunk offsets stay valid and the file plays.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::bmff::{self, Movie};
use crate::reader::{ReadAt, read_full_at};
use crate::types::Confidence;
use crate::util::{be32_at, be64_at, read_upto_vec};

/// A reassembled video and its `(device offset, verified)` clusters.
type Reassembled = (ReassembledVideo, Vec<(u64, bool)>);

/// Options for [`scan_camera_videos`].
#[derive(Debug, Clone)]
pub struct VideoScanOptions {
    /// Allocation unit of the card's file system. `None` tries common sizes
    /// from 128 KiB down to 512 bytes and keeps the best reconstruction.
    pub cluster_size: Option<u64>,
    /// First byte of the scan range.
    pub start_offset: u64,
    /// One past the last byte of the scan range (`None` = end of device).
    pub end_offset: Option<u64>,
    /// File starts (`ftyp`) are only accepted at multiples of this
    /// alignment (default 512, a sector).
    pub ftyp_alignment: u64,
    /// Largest `moov` accepted (default 64 MiB).
    pub max_moov_size: u64,
    /// How far from the previous cluster to search for a missing one
    /// (default 2 GiB, in both directions).
    pub search_window: u64,
    /// Maximum number of videos to reconstruct (default 10 000).
    pub max_videos: usize,
    /// Cooperative cancellation flag.
    pub stop_flag: Option<Arc<AtomicBool>>,
}

impl Default for VideoScanOptions {
    fn default() -> Self {
        VideoScanOptions {
            cluster_size: None,
            start_offset: 0,
            end_offset: None,
            ftyp_alignment: 512,
            max_moov_size: 64 << 20,
            search_window: 2 << 30,
            max_videos: 10_000,
            stop_flag: None,
        }
    }
}

impl VideoScanOptions {
    fn stopped(&self) -> bool {
        self.stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }
}

/// A video rebuilt from (possibly non-contiguous) device clusters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledVideo {
    /// `(device_offset, length)` runs that, concatenated in order, form the
    /// original file.
    pub segments: Vec<(u64, u64)>,
    /// Size of the reassembled file in bytes.
    pub total_size: u64,
    /// Major brand from `ftyp` (for example `"mp41"`, `"avc1"`, `"qt  "`).
    pub brand: String,
    /// Video codec four-character code (`"avc1"`, `"hvc1"`, ...).
    pub codec: Option<String>,
    /// Video width in pixels.
    pub width: Option<u32>,
    /// Video height in pixels.
    pub height: Option<u32>,
    /// Movie duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// [`Confidence::High`] when every video sample was verified,
    /// [`Confidence::Medium`] when some placements could not be verified
    /// (no sample boundary inside a cluster), [`Confidence::Low`] when the
    /// file could not be completed.
    pub confidence: Confidence,
    /// Device offset of the `ftyp` box (the file start).
    pub ftyp_offset: u64,
    /// Device offset of the `moov` box.
    pub moov_offset: u64,
    /// Cluster size used for reassembly.
    pub cluster_size: u64,
    /// Video samples whose structure was verified.
    pub verified_samples: u64,
    /// Video samples in the movie.
    pub total_samples: u64,
    /// Whether every byte of the file was placed. When `false`,
    /// [`Self::total_size`] covers only the recovered prefix.
    pub complete: bool,
}

impl ReassembledVideo {
    /// Whether the file was split across more than one device run.
    pub fn is_fragmented(&self) -> bool {
        self.segments.len() > 1
    }

    /// Conventional extension: `"mov"` for QuickTime brands, else `"mp4"`.
    pub fn extension(&self) -> &'static str {
        if self.brand == "qt  " { "mov" } else { "mp4" }
    }
}

/// Result of [`scan_camera_videos`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CameraVideoScan {
    /// Reassembled videos, ordered by `ftyp` offset.
    pub videos: Vec<ReassembledVideo>,
    /// `moov` boxes no file start could be matched to.
    pub orphan_moov_offsets: Vec<u64>,
    /// `ftyp` boxes no `moov` could be matched to (unfinished recordings).
    pub orphan_ftyp_offsets: Vec<u64>,
    /// The stop flag ended the scan early.
    pub cancelled: bool,
}

/// Scans `reader` for ISOBMFF videos and reassembles every one whose `ftyp`
/// and `moov` can be matched.
///
/// # Errors
///
/// Only I/O errors from the initial sequential scan are returned; damaged
/// or unmatched structures are skipped (and listed as orphans).
pub fn scan_camera_videos(
    reader: &dyn ReadAt,
    opts: &VideoScanOptions,
) -> io::Result<CameraVideoScan> {
    let mut out = CameraVideoScan::default();
    let (ftyps, moovs, cancelled) = find_boxes(reader, opts)?;
    out.cancelled = cancelled;
    let ftyps: Vec<FileStart> = ftyps
        .into_iter()
        .filter_map(|off| FileStart::parse(reader, off))
        .collect();
    let moovs: Vec<MoovCand> = moovs
        .into_iter()
        .filter_map(|off| MoovCand::parse(reader, off, opts.max_moov_size))
        .filter(|m| !m.movie.tracks.is_empty())
        .collect();
    let mut pairs = pair_up(reader, &ftyps, &moovs, opts);
    pairs.truncate(opts.max_videos);
    // Reassemble every pair; then, where two videos claim the same device
    // cluster, the one whose samples were verified inside it keeps it and
    // the other is rebuilt without it.
    let mut extra: Vec<Vec<(u64, u64)>> = vec![Vec::new(); pairs.len()];
    let mut results: Vec<Option<Reassembled>> = vec![None; pairs.len()];
    let mut dirty = vec![true; pairs.len()];
    for _round in 0..4 {
        for (pi, &(fi, mi)) in pairs.iter().enumerate() {
            if !dirty[pi] || opts.stopped() {
                continue;
            }
            // Clusters holding other files' headers must not be borrowed.
            let mut claimed: Vec<(u64, u64)> = ftyps
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != fi)
                .map(|(_, f)| (f.offset, f.offset + 1))
                .collect();
            claimed.extend(
                moovs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != mi)
                    .map(|(_, m)| (m.offset, m.offset + m.size)),
            );
            claimed.extend_from_slice(&extra[pi]);
            results[pi] = reassemble(reader, &ftyps[fi], &moovs[mi], &claimed, opts);
            dirty[pi] = false;
        }
        let mut intervals: Vec<(u64, u64, usize, bool)> = Vec::new();
        for (pi, r) in results.iter().enumerate() {
            if let Some((v, clusters)) = r {
                for &(dev, verified) in clusters {
                    intervals.push((dev, dev + v.cluster_size, pi, verified));
                }
            }
        }
        intervals.sort_unstable();
        let mut active: Vec<(u64, u64, usize, bool)> = Vec::new();
        for iv in intervals {
            active.retain(|a| a.1 > iv.0);
            for a in &active {
                if a.2 == iv.2 || a.3 == iv.3 {
                    continue;
                }
                let loser = if a.3 { iv } else { *a };
                if !extra[loser.2].contains(&(loser.0, loser.1)) {
                    extra[loser.2].push((loser.0, loser.1));
                    dirty[loser.2] = true;
                }
            }
            active.push(iv);
        }
        if !dirty.iter().any(|d| *d) {
            break;
        }
    }
    out.cancelled |= opts.stopped();
    let mut used_f = HashSet::new();
    let mut used_m = HashSet::new();
    for (pi, r) in results.into_iter().enumerate() {
        if let Some((v, _)) = r {
            used_f.insert(pairs[pi].0);
            used_m.insert(pairs[pi].1);
            out.videos.push(v);
        }
    }
    out.videos.sort_by_key(|v| v.ftyp_offset);
    out.orphan_ftyp_offsets = (0..ftyps.len())
        .filter(|i| !used_f.contains(i))
        .map(|i| ftyps[i].offset)
        .collect();
    out.orphan_moov_offsets = (0..moovs.len())
        .filter(|i| !used_m.contains(i))
        .map(|i| moovs[i].offset)
        .collect();
    Ok(out)
}

/// Reassembles the video whose file starts at `ftyp_offset` and whose
/// `moov` box is at `moov_offset` (both device offsets).
pub fn reassemble_video(
    reader: &dyn ReadAt,
    ftyp_offset: u64,
    moov_offset: u64,
    opts: &VideoScanOptions,
) -> Option<ReassembledVideo> {
    let f = FileStart::parse(reader, ftyp_offset)?;
    let m = MoovCand::parse(reader, moov_offset, opts.max_moov_size)?;
    reassemble(reader, &f, &m, &[], opts).map(|(v, _)| v)
}

/// Reads bytes of the reassembled file at `offset` into `buf`. Returns the
/// number of bytes read (short at the end of the file).
///
/// # Errors
///
/// Passes through device read errors.
pub fn read_reassembled_range(
    reader: &dyn ReadAt,
    video: &ReassembledVideo,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut done = 0usize;
    let mut seg_start = 0u64;
    for &(dev, len) in &video.segments {
        let seg_end = seg_start + len;
        let pos = offset + done as u64;
        if done == buf.len() {
            break;
        }
        if pos < seg_end && pos >= seg_start {
            let within = pos - seg_start;
            let n = ((len - within) as usize).min(buf.len() - done);
            let got = read_full_at(reader, dev + within, &mut buf[done..done + n])?;
            done += got;
            if got < n {
                break;
            }
        }
        seg_start = seg_end;
    }
    Ok(done)
}

/// Writes the reassembled file to `out`. Returns the bytes written.
///
/// # Errors
///
/// Passes through device read and writer errors.
pub fn export_reassembled<W: Write + ?Sized>(
    reader: &dyn ReadAt,
    video: &ReassembledVideo,
    out: &mut W,
) -> io::Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut written = 0u64;
    for &(dev, len) in &video.segments {
        let mut done = 0u64;
        while done < len {
            let n = ((len - done) as usize).min(buf.len());
            let got = read_full_at(reader, dev + done, &mut buf[..n])?;
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "device ended inside a video segment",
                ));
            }
            out.write_all(&buf[..got])?;
            done += got as u64;
            written += got as u64;
        }
    }
    Ok(written)
}

/// A [`ReadAt`] view of a reassembled video, so it can be handed to other
/// readers (thumbnailers, the carver, an exporter).
pub struct ReassembledReader<'a> {
    reader: &'a dyn ReadAt,
    video: &'a ReassembledVideo,
}

impl<'a> ReassembledReader<'a> {
    /// Wraps `video` on `reader`.
    pub fn new(reader: &'a dyn ReadAt, video: &'a ReassembledVideo) -> Self {
        ReassembledReader { reader, video }
    }
}

impl ReadAt for ReassembledReader<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_reassembled_range(self.reader, self.video, offset, buf)
    }

    fn len(&self) -> u64 {
        self.video.total_size
    }
}

// ------------------------------------------------------------ scanning --

/// Finds candidate `ftyp` and `moov` box offsets with one sequential pass.
fn find_boxes(
    reader: &dyn ReadAt,
    opts: &VideoScanOptions,
) -> io::Result<(Vec<u64>, Vec<u64>, bool)> {
    let dev_len = reader.len();
    let start = opts.start_offset.min(dev_len);
    let end = opts.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
    let align = opts.ftyp_alignment.max(1);
    const CHUNK: usize = 8 << 20;
    let mut buf = vec![0u8; CHUNK + 16];
    let ftyp_f = memmem::Finder::new(b"ftyp");
    let moov_f = memmem::Finder::new(b"moov");
    let mut ftyps = Vec::new();
    let mut moovs = Vec::new();
    // Box starts are four bytes before the type; begin early enough to see
    // a box whose size field starts at `start`.
    let mut pos = start;
    while pos < end {
        if opts.stopped() {
            return Ok((ftyps, moovs, true));
        }
        let chunk_end = (pos + CHUNK as u64).min(end);
        let want = ((chunk_end - pos) as usize + 16).min((dev_len - pos) as usize);
        let n = match read_full_at(reader, pos, &mut buf[..want]) {
            Ok(n) => n,
            Err(_) => {
                // Unreadable chunk: skip it (videos crossing it will be
                // incomplete and reported as such).
                pos = chunk_end;
                continue;
            }
        };
        let data = &buf[..n];
        let main_len = (chunk_end - pos) as usize;
        // Only boxes starting inside this chunk; the 16-byte overlap lets a
        // box starting near the end show its type.
        let owned = |i: usize| i >= 4 && i - 4 < main_len;
        for i in ftyp_f.find_iter(data) {
            if !owned(i) {
                continue;
            }
            let bs = pos + i as u64 - 4;
            if !bs.is_multiple_of(align) {
                continue;
            }
            let size = be32_at(data, i - 4).unwrap_or(0);
            let brand = data.get(i + 4..i + 8).unwrap_or(&[]);
            if (12..=1024).contains(&size)
                && size.is_multiple_of(4)
                && bmff::plausible_fourcc(brand)
            {
                ftyps.push(bs);
            }
        }
        for i in moov_f.find_iter(data) {
            if !owned(i) {
                continue;
            }
            let bs = pos + i as u64 - 4;
            let size = u64::from(be32_at(data, i - 4).unwrap_or(0));
            if size < 16 || size > opts.max_moov_size {
                continue;
            }
            // The first child is normally mvhd (or another moov-level box).
            let child = data.get(i + 8..i + 12).unwrap_or(&[]);
            if child.len() < 4
                || matches!(
                    child,
                    b"mvhd" | b"trak" | b"udta" | b"meta" | b"iods" | b"mvex" | b"prfl" | b"uuid"
                )
            {
                moovs.push(bs);
            }
        }
        pos = chunk_end;
    }
    ftyps.sort_unstable();
    ftyps.dedup();
    moovs.sort_unstable();
    moovs.dedup();
    Ok((ftyps, moovs, false))
}

/// A file start: `ftyp` and the top-level boxes that follow it.
struct FileStart {
    offset: u64,
    brand: [u8; 4],
    /// `(file offset, header length, total size or 0 = to end)` of `mdat`.
    mdat: Option<(u64, u64, u64)>,
    /// File offset of a `moov` found before `mdat` (moov-first layout).
    inline_moov: Option<u64>,
}

impl FileStart {
    fn parse(reader: &dyn ReadAt, offset: u64) -> Option<Self> {
        let head = read_upto_vec(reader, offset, 64 * 1024);
        let size = be32_at(&head, 0)? as usize;
        if head.get(4..8)? != b"ftyp" || size > head.len() {
            return None;
        }
        let brand: [u8; 4] = head.get(8..12)?.try_into().ok()?;
        let mut f = FileStart {
            offset,
            brand,
            mdat: None,
            inline_moov: None,
        };
        let mut p = size as u64;
        for _ in 0..32 {
            let hdr = read_upto_vec(reader, offset + p, 16);
            let s32 = u64::from(be32_at(&hdr, 0)?);
            let typ = hdr.get(4..8)?;
            if !bmff::plausible_fourcc(typ) {
                break;
            }
            let (hl, sz) = match s32 {
                0 => (8, 0),
                1 => (16, be64_at(&hdr, 8)?),
                n => (8, n),
            };
            if sz != 0 && sz < hl {
                break;
            }
            match typ {
                b"mdat" => {
                    f.mdat = Some((p, hl, sz));
                    break;
                }
                b"moov" => f.inline_moov = Some(p),
                _ => {}
            }
            if sz == 0 {
                break;
            }
            p = p.checked_add(sz)?;
        }
        Some(f)
    }
}

struct MoovCand {
    offset: u64,
    size: u64,
    movie: Movie,
}

impl MoovCand {
    fn parse(reader: &dyn ReadAt, offset: u64, max: u64) -> Option<Self> {
        let hdr = read_upto_vec(reader, offset, 8);
        let size = u64::from(be32_at(&hdr, 0)?);
        if hdr.get(4..8)? != b"moov" || size < 16 || size > max {
            return None;
        }
        let data = read_upto_vec(reader, offset + 8, (size - 8) as usize);
        if (data.len() as u64) < size - 8 {
            return None;
        }
        let movie = bmff::parse_movie(&data)?;
        Some(MoovCand {
            offset,
            size,
            movie,
        })
    }
}

// ----------------------------------------------------------- validation --

/// How a video track's samples are verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validator {
    /// Length-prefixed H.264 NAL units with the given prefix size.
    Avc(u8),
    /// Length-prefixed HEVC NAL units.
    Hevc(u8),
    /// Every sample is a JPEG (`FF D8`).
    Jpeg,
}

struct Plan {
    validator: Option<Validator>,
    /// Video samples `(file offset, size)`, sorted.
    samples: Vec<(u64, u64)>,
}

impl Plan {
    fn new(movie: &Movie) -> Plan {
        let track = movie.nal_video_track().or_else(|| {
            movie
                .tracks
                .iter()
                .find(|t| matches!(&t.codec, b"jpeg" | b"mjpa" | b"mjpb" | b"MJPG"))
        });
        let Some(t) = track else {
            return Plan {
                validator: None,
                samples: Vec::new(),
            };
        };
        let validator = match (&t.codec, t.nal_length_size) {
            (b"hvc1" | b"hev1", Some(l)) => Some(Validator::Hevc(l)),
            (_, Some(l)) => Some(Validator::Avc(l)),
            _ => Some(Validator::Jpeg),
        };
        let mut samples: Vec<(u64, u64)> = t
            .samples()
            .into_iter()
            .filter(|(_, s)| *s > 0)
            .map(|(o, s)| (o, u64::from(s)))
            .collect();
        samples.sort_unstable();
        Plan { validator, samples }
    }
}

/// Position of the next structure to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
    sample: usize,
    pos: u64,
}

/// Result of walking sample structure through one cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    Fail,
    Ok(u32),
}

/// Reads file bytes through a cluster mapping, with a small cluster cache.
struct Mapper<'a> {
    reader: &'a dyn ReadAt,
    cs: u64,
    cache: HashMap<u64, Rc<Vec<u8>>>,
    order: VecDeque<u64>,
    /// Read uncached clusters byte-exact instead of whole (used while
    /// probing many candidate clusters).
    light: bool,
}

impl<'a> Mapper<'a> {
    fn new(reader: &'a dyn ReadAt, cs: u64) -> Self {
        Mapper {
            reader,
            cs,
            cache: HashMap::new(),
            order: VecDeque::new(),
            light: false,
        }
    }

    fn cluster(&mut self, dev: u64) -> Rc<Vec<u8>> {
        if let Some(c) = self.cache.get(&dev) {
            return Rc::clone(c);
        }
        let data = Rc::new(read_upto_vec(self.reader, dev, self.cs as usize));
        if self.order.len() >= 16
            && let Some(old) = self.order.pop_front()
        {
            self.cache.remove(&old);
        }
        self.order.push_back(dev);
        self.cache.insert(dev, Rc::clone(&data));
        data
    }

    /// Reads `len` file bytes at `pos`; `dev_of(k)` gives the device offset
    /// of file cluster `k`. `None` if any byte is unmapped or unreadable.
    fn read(
        &mut self,
        pos: u64,
        len: usize,
        dev_of: &dyn Fn(u64) -> Option<u64>,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut p = pos;
        while out.len() < len {
            let k = p / self.cs;
            let within = (p % self.cs) as usize;
            let dev = dev_of(k)?;
            let take = (len - out.len()).min(self.cs as usize - within);
            if self.light && !self.cache.contains_key(&dev) {
                let b = read_upto_vec(self.reader, dev + within as u64, take);
                if b.len() < take {
                    return None;
                }
                out.extend_from_slice(&b);
            } else {
                let c = self.cluster(dev);
                out.extend_from_slice(c.get(within..within + take)?);
            }
            p += take as u64;
        }
        Some(out)
    }
}

/// Walks sample structure from `cur` while every byte needed lies before
/// `upto` (exclusive, a file offset). Mapped clusters come from `dev_of`.
fn walk(
    plan: &Plan,
    mapper: &mut Mapper<'_>,
    cur: &mut Cursor,
    upto: u64,
    dev_of: &dyn Fn(u64) -> Option<u64>,
) -> Walk {
    let Some(v) = plan.validator else {
        return Walk::Ok(0);
    };
    let mut verified = 0u32;
    loop {
        let Some(&(s_off, s_len)) = plan.samples.get(cur.sample) else {
            return Walk::Ok(verified);
        };
        let s_end = s_off + s_len;
        if cur.pos < s_off {
            cur.pos = s_off;
        }
        if cur.pos >= s_end {
            if cur.pos != s_end {
                return Walk::Fail;
            }
            cur.sample += 1;
            continue;
        }
        match v {
            Validator::Jpeg => {
                if cur.pos + 2 > upto {
                    return Walk::Ok(verified);
                }
                match mapper.read(cur.pos, 2, dev_of) {
                    Some(b) if b == [0xFF, 0xD8] => {}
                    Some(_) => return Walk::Fail,
                    None => return Walk::Ok(verified),
                }
                verified += 1;
                cur.pos = s_end;
            }
            Validator::Avc(l) | Validator::Hevc(l) => {
                let l = u64::from(l);
                if cur.pos + l > upto {
                    return Walk::Ok(verified);
                }
                // Length prefix plus the NAL header bytes that are mapped.
                let hdr_want = if matches!(v, Validator::Hevc(_)) {
                    2
                } else {
                    1
                };
                let avail = (upto - cur.pos).min(l + hdr_want) as usize;
                let Some(b) = mapper.read(cur.pos, avail, dev_of) else {
                    return Walk::Ok(verified);
                };
                let n = b[..l as usize]
                    .iter()
                    .fold(0u64, |a, x| (a << 8) | u64::from(*x));
                if n == 0 || cur.pos + l + n > s_end {
                    return Walk::Fail;
                }
                if let Some(&h0) = b.get(l as usize) {
                    if h0 & 0x80 != 0 {
                        return Walk::Fail;
                    }
                    let ok = match v {
                        Validator::Avc(_) => (1..=23).contains(&(h0 & 0x1f)),
                        _ => {
                            ((h0 >> 1) & 0x3f) <= 47
                                && b.get(l as usize + 1).is_none_or(|h1| h1 & 7 != 0)
                        }
                    };
                    if !ok {
                        return Walk::Fail;
                    }
                }
                verified += 1;
                cur.pos += l + n;
            }
        }
    }
}

// -------------------------------------------------------------- pairing --

/// Expected file offset of the `moov` and total file size for a pairing.
fn layout(f: &FileStart, m: &MoovCand) -> Option<(u64, u64)> {
    if let Some(p) = f.inline_moov {
        let mdat_end = f.mdat.map_or(0, |(o, _, s)| if s == 0 { 0 } else { o + s });
        let end = mdat_end.max(p + m.size).max(m.movie.media_end());
        return Some((p, end));
    }
    let (mo, mh, ms) = f.mdat?;
    let media_end = m.movie.media_end();
    let first = m.movie.all_chunks().first().map_or(mo + mh, |(o, _)| *o);
    if first < mo + mh {
        return None;
    }
    let moov_file = if ms == 0 { media_end } else { mo + ms };
    if media_end > moov_file {
        return None;
    }
    Some((moov_file, moov_file + m.size))
}

/// Pairs moov candidates with file starts. Returns `(ftyp idx, moov idx)`.
///
/// Only file starts before a `moov` and within [`VideoScanOptions::search_window`] of
/// it are tried (each try reads up to 64 KiB), so a device full of camera clips does
/// not cost `ftyps × moovs` walks; the stop flag is honoured between tries.
fn pair_up(
    reader: &dyn ReadAt,
    ftyps: &[FileStart],
    moovs: &[MoovCand],
    opts: &VideoScanOptions,
) -> Vec<(usize, usize)> {
    let mut by_offset: Vec<usize> = (0..ftyps.len()).collect();
    by_offset.sort_by_key(|&fi| ftyps[fi].offset);
    let mut scored: Vec<(i64, usize, usize)> = Vec::new();
    'moovs: for (mi, m) in moovs.iter().enumerate() {
        if opts.stopped() {
            break;
        }
        let plan = Plan::new(&m.movie);
        let lo = m.offset.saturating_sub(opts.search_window);
        let first = by_offset.partition_point(|&fi| ftyps[fi].offset < lo);
        let last = by_offset.partition_point(|&fi| ftyps[fi].offset <= m.offset);
        for &fi in by_offset.get(first..last).unwrap_or_default() {
            if opts.stopped() {
                break 'moovs;
            }
            let f = &ftyps[fi];
            if let Some(p) = f.inline_moov {
                if f.offset + p == m.offset {
                    scored.push((i64::MAX, fi, mi));
                }
                continue;
            }
            if layout(f, m).is_none() {
                continue;
            }
            // Assume the file starts contiguously and count the sample
            // structures that verify, 4 KiB at a time, until the first
            // mismatch (a fragment boundary or the wrong file).
            let mut mapper = Mapper::new(reader, 512);
            let base = f.offset;
            let dev_of = move |k: u64| (k < 128).then(|| base + k * 512);
            let mut cur = Cursor { sample: 0, pos: 0 };
            let mut score = 0i64;
            let mut rejected = false;
            for j in 0..128u64 {
                match walk(&plan, &mut mapper, &mut cur, (j + 1) * 512, &dev_of) {
                    Walk::Fail => {
                        rejected = score == 0;
                        break;
                    }
                    Walk::Ok(n) => score += i64::from(n),
                }
            }
            if rejected || (score == 0 && plan.validator.is_some() && cur.pos < 4096) {
                continue;
            }
            // Prefer verified matches, then the nearest preceding file start.
            let distance = (m.offset - f.offset).min(i64::MAX as u64 / 4) as i64;
            scored.push((score * (1 << 40) - distance, fi, mi));
        }
    }
    scored.sort_by_key(|s| std::cmp::Reverse(s.0));
    let mut used_f = HashSet::new();
    let mut used_m = HashSet::new();
    let mut out = Vec::new();
    for (_, fi, mi) in scored {
        if used_f.contains(&fi) || used_m.contains(&mi) {
            continue;
        }
        used_f.insert(fi);
        used_m.insert(mi);
        out.push((fi, mi));
    }
    out
}

// ----------------------------------------------------------- reassembly --

const CLUSTER_SIZES: [u64; 9] = [131_072, 65_536, 32_768, 16_384, 8192, 4096, 2048, 1024, 512];
/// Upper bound on clusters per file (keeps the mapping table bounded).
const MAX_CLUSTERS: u64 = 16 << 20;

fn reassemble(
    reader: &dyn ReadAt,
    f: &FileStart,
    m: &MoovCand,
    claimed: &[(u64, u64)],
    opts: &VideoScanOptions,
) -> Option<Reassembled> {
    let (moov_file, total) = layout(f, m)?;
    let plan = Plan::new(&m.movie);
    let sizes: Vec<u64> = match opts.cluster_size {
        Some(cs) => vec![cs.max(1)],
        None => CLUSTER_SIZES.to_vec(),
    };
    let mut best: Option<Attempt> = None;
    for cs in sizes {
        if opts.stopped() {
            break;
        }
        // A detached moov must sit on the same cluster grid as the ftyp.
        let delta = i128::from(m.offset) - i128::from(moov_file) - i128::from(f.offset);
        if delta.rem_euclid(i128::from(cs)) != 0 || total.div_ceil(cs) > MAX_CLUSTERS {
            continue;
        }
        let a = attempt(reader, f, m, moov_file, total, cs, &plan, claimed, opts);
        let done = a.complete
            && a.verified == plan.samples.len() as u64
            && a.blind_jumps == 0
            && a.ambiguous == 0;
        if best.as_ref().is_none_or(|b| a.better_than(b)) {
            best = Some(a);
        }
        if done && opts.cluster_size.is_none() {
            break;
        }
    }
    let a = best?;
    let video_track = m
        .movie
        .nal_video_track()
        .or_else(|| m.movie.tracks.iter().find(|t| t.handler == *b"vide"));
    let confidence = if !a.complete {
        Confidence::Low
    } else if a.verified == plan.samples.len() as u64
        && a.blind_jumps == 0
        && a.ambiguous == 0
        && plan.validator.is_some()
    {
        Confidence::High
    } else {
        Confidence::Medium
    };
    let video = ReassembledVideo {
        segments: a.segments,
        total_size: a.size,
        brand: String::from_utf8_lossy(&f.brand).into_owned(),
        codec: video_track.map(|t| String::from_utf8_lossy(&t.codec).into_owned()),
        width: video_track.map(|t| t.width).filter(|w| *w > 0),
        height: video_track.map(|t| t.height).filter(|h| *h > 0),
        duration_ms: m.movie.duration_ms(),
        confidence,
        ftyp_offset: f.offset,
        moov_offset: m.offset,
        cluster_size: a.cs,
        verified_samples: a.verified,
        total_samples: plan.samples.len() as u64,
        complete: a.complete,
    };
    Some((video, a.clusters))
}

struct Attempt {
    cs: u64,
    segments: Vec<(u64, u64)>,
    size: u64,
    complete: bool,
    verified: u64,
    /// Fragment jumps chosen without any verified structure.
    blind_jumps: u32,
    /// Fragment boundaries next to clusters that could not be verified, so
    /// the exact boundary position is uncertain.
    ambiguous: u32,
    /// `(device offset, verified)` of every placed cluster, in file order.
    clusters: Vec<(u64, bool)>,
}

impl Attempt {
    fn better_than(&self, other: &Attempt) -> bool {
        let key = |a: &Attempt| {
            (
                a.complete,
                a.verified,
                std::cmp::Reverse(a.blind_jumps + a.ambiguous),
                a.cs,
            )
        };
        key(self) > key(other)
    }
}

const NONE: u64 = u64::MAX;

#[allow(clippy::too_many_arguments)]
fn attempt(
    reader: &dyn ReadAt,
    f: &FileStart,
    m: &MoovCand,
    moov_file: u64,
    total: u64,
    cs: u64,
    plan: &Plan,
    claimed: &[(u64, u64)],
    opts: &VideoScanOptions,
) -> Attempt {
    let n = total.div_ceil(cs) as usize;
    let mut map = vec![NONE; n];
    // Whether a sample structure was verified inside each placed cluster.
    let mut verified_at = vec![false; n];
    let mut fixed = vec![false; n];
    map[0] = f.offset;
    // The moov's clusters are known from where it was found.
    let fixed_from = (moov_file / cs) as usize;
    if f.inline_moov.is_none() {
        for k in fixed_from.max(1)..n {
            if let Some(dev) = (m.offset + k as u64 * cs).checked_sub(moov_file) {
                map[k] = dev;
                fixed[k] = true;
            }
        }
    }
    let dev_len = reader.len();
    let is_claimed = |dev: u64| {
        claimed
            .iter()
            .any(|&(s, e)| s < dev.saturating_add(cs) && e > dev)
    };
    let mut used: HashSet<u64> = map.iter().copied().filter(|d| *d != NONE).collect();
    let mut mapper = Mapper::new(reader, cs);
    let mut cur = Cursor { sample: 0, pos: 0 };
    let mut blind_jumps = 0u32;
    let mut ambiguous = 0u32;
    let mut complete = true;
    let mut mapped_upto = n;
    {
        let first = map[0];
        let dev_of = move |k: u64| (k == 0).then_some(first);
        match walk(plan, &mut mapper, &mut cur, cs.min(total), &dev_of) {
            Walk::Fail => {
                complete = false;
                mapped_upto = 1;
            }
            Walk::Ok(v) => verified_at[0] = v > 0,
        }
    }
    let mut k = 1usize;
    while complete && k < n {
        if opts.stopped() {
            complete = false;
            mapped_upto = k;
            break;
        }
        let upto = ((k as u64 + 1) * cs).min(total);
        if fixed[k] {
            // Fixed (moov) cluster: continue the structural walk through it.
            let map_ref = &map;
            let dev_of = |j: u64| {
                map_ref
                    .get(j as usize)
                    .copied()
                    .filter(|d| *d != NONE && j as usize <= k)
            };
            let mut c = cur;
            if let Walk::Ok(v) = walk(plan, &mut mapper, &mut c, upto, &dev_of) {
                cur = c;
                verified_at[k] = v > 0;
            }
            k += 1;
            continue;
        }
        let prev = map[k - 1];
        let contiguous = prev.saturating_add(cs);
        let valid_len = (total - k as u64 * cs).min(cs) as usize;
        // Evaluates placing cluster k at `dev`, looking ahead over up to
        // three following clusters placed contiguously after it. Returns the
        // boundaries verified (in total and in cluster k) and the cursor
        // after cluster k. A placement whose lookahead fails before anything
        // was verified is rejected.
        let evaluate = |dev: u64, mapper: &mut Mapper<'_>| -> Option<(u32, u32, Cursor)> {
            if dev >= dev_len || is_claimed(dev) || used.contains(&dev) {
                return None;
            }
            let mut c = cur;
            let mut total_ok = 0u32;
            let mut first = None;
            for la in 0..4usize {
                let kk = k + la;
                if kk >= n || (la > 0 && map[kk] != NONE) {
                    break;
                }
                let up = ((kk as u64 + 1) * cs).min(total);
                let map_ref = &map;
                let dev_of = |j: u64| {
                    let j = j as usize;
                    if j >= k && j <= kk {
                        Some(dev + (j - k) as u64 * cs)
                    } else if j < k {
                        map_ref.get(j).copied().filter(|d| *d != NONE)
                    } else {
                        None
                    }
                };
                match walk(plan, mapper, &mut c, up, &dev_of) {
                    Walk::Fail => {
                        if la == 0 || total_ok == 0 {
                            return None;
                        }
                        break;
                    }
                    Walk::Ok(v) => {
                        total_ok += v;
                        if la == 0 {
                            first = Some((v, c));
                        }
                    }
                }
            }
            let (v0, c0) = first?;
            Some((total_ok, v0, c0))
        };
        let mut choice: Option<(u64, Cursor, bool)> = None;
        if let Some((_, v0, c0)) = evaluate(contiguous, &mut mapper)
            && !looks_empty(&mut mapper, contiguous, valid_len)
        {
            choice = Some((contiguous, c0, v0 > 0));
        }
        if choice.is_none() {
            // A fragment boundary. If the clusters just before it could not
            // be verified, the boundary may really lie earlier.
            if !verified_at[k - 1] && !fixed[k - 1] {
                ambiguous += 1;
            }
            let max_steps = (opts.search_window / cs).max(1);
            // Evidence inside cluster k itself decides; a placement verified
            // only by the clusters after it is a fallback.
            let mut best: Option<(u32, u64, Cursor, u32)> = None;
            mapper.light = true;
            'search: for step in 1..=max_steps {
                let fwd = (step + 1).checked_mul(cs).and_then(|d| prev.checked_add(d));
                let back = step.checked_mul(cs).and_then(|d| prev.checked_sub(d));
                let fwd = fwd.filter(|d| *d < dev_len);
                if fwd.is_none() && back.is_none() {
                    break;
                }
                for cand in [fwd, back].into_iter().flatten() {
                    if let Some((score, v0, c0)) = evaluate(cand, &mut mapper)
                        && score > 0
                        && !looks_empty(&mut mapper, cand, valid_len)
                    {
                        if v0 > 0 {
                            best = Some((score, cand, c0, v0));
                            break 'search;
                        }
                        if best.as_ref().is_none_or(|b| score > b.0) {
                            best = Some((score, cand, c0, v0));
                        }
                    }
                }
                if step % 4096 == 0 && opts.stopped() {
                    break;
                }
            }
            mapper.light = false;
            if best.as_ref().is_some_and(|b| b.3 == 0) {
                ambiguous += 1;
            }
            choice = best.map(|(_, d, c, v0)| (d, c, v0 > 0));
            if choice.is_none() && contiguous < dev_len && !used.contains(&contiguous) {
                // Nothing verifiable anywhere (a lone cluster inside one
                // large NAL unit between two fragment boundaries): keep the
                // contiguous guess so the rest of the file is still placed
                // and verified.
                blind_jumps += 1;
                choice = Some((contiguous, cur, false));
            }
        }
        match choice {
            Some((dev, c, v)) => {
                map[k] = dev;
                verified_at[k] = v;
                used.insert(dev);
                cur = c;
            }
            None => {
                complete = false;
                mapped_upto = k;
            }
        }
        k += 1;
    }
    let verified = cur.sample.min(plan.samples.len()) as u64;
    let mapped_upto = if complete { n } else { mapped_upto };
    let size = if complete {
        total
    } else {
        (mapped_upto as u64 * cs).min(total)
    };
    let mut segments: Vec<(u64, u64)> = Vec::new();
    for (i, &dev) in map.iter().take(mapped_upto).enumerate() {
        let len = cs.min(size - i as u64 * cs);
        if let Some(last) = segments.last_mut()
            && last.0 + last.1 == dev
        {
            last.1 += len;
        } else {
            segments.push((dev, len));
        }
    }
    let clusters = map
        .iter()
        .zip(&verified_at)
        .take(mapped_upto)
        .map(|(d, v)| (*d, *v))
        .collect();
    Attempt {
        cs,
        segments,
        size,
        complete,
        verified,
        blind_jumps,
        ambiguous,
        clusters,
    }
}

/// A cluster that is mostly zeros, or that starts another file, is not a
/// continuation of compressed media.
fn looks_empty(mapper: &mut Mapper<'_>, dev: u64, valid_len: usize) -> bool {
    let c = mapper.cluster(dev);
    let c = &c[..c.len().min(valid_len)];
    if c.is_empty() {
        return true;
    }
    if c.len() >= 12 && &c[4..8] == b"ftyp" {
        return true;
    }
    let sample = &c[..c.len().min(4096)];
    let zeros = sample.iter().filter(|b| **b == 0).count();
    zeros * 2 > sample.len()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bmff::build::{bx, cat, full};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// A synthetic camera MP4: interleaved H.264 (AVCC NAL units) and audio
    /// chunks in `mdat`, followed by the `moov` describing them.
    pub(crate) fn camera_mp4(seed: u64, frames: usize, width: u16, height: u16) -> Vec<u8> {
        let mut rng = Rng(seed | 1);
        let ftyp = bx(b"ftyp", b"mp41\x00\x00\x00\x00mp41isom");
        let mut media = Vec::new();
        let mut v_sizes = Vec::new();
        let mut a_sizes = Vec::new();
        let mut v_chunks = Vec::new();
        let mut a_chunks = Vec::new();
        let mdat_hdr = 8u64;
        let base = ftyp.len() as u64 + mdat_hdr;
        let per_chunk = 3;
        for f in (0..frames).step_by(per_chunk) {
            v_chunks.push(base + media.len() as u64);
            for i in f..(f + per_chunk).min(frames) {
                let mut sample = Vec::new();
                let nals: &[(u8, usize)] = if i % 15 == 0 {
                    &[(0x06, 20), (0x65, 1100 + (rng.next() % 900) as usize)]
                } else {
                    &[(0x41, 300 + (rng.next() % 1200) as usize)]
                };
                for &(h, len) in nals {
                    sample.extend_from_slice(&(len as u32 + 1).to_be_bytes());
                    sample.push(h);
                    sample.extend(rng.bytes(len));
                }
                v_sizes.push(sample.len() as u32);
                media.extend_from_slice(&sample);
            }
            a_chunks.push(base + media.len() as u64);
            for _ in 0..2 {
                let mut a = vec![0x21, 0x10];
                let len = 180 + (rng.next() % 200) as usize;
                a.extend(rng.bytes(len));
                a_sizes.push(a.len() as u32);
                media.extend_from_slice(&a);
            }
        }
        let mdat = bx(b"mdat", &media);
        let stbl = |entry: Vec<u8>, sizes: &[u32], chunks: &[u64], per: u32| {
            let mut stsz = 0u32.to_be_bytes().to_vec();
            stsz.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            for s in sizes {
                stsz.extend_from_slice(&s.to_be_bytes());
            }
            let mut stco = (chunks.len() as u32).to_be_bytes().to_vec();
            for c in chunks {
                stco.extend_from_slice(&(*c as u32).to_be_bytes());
            }
            let mut stsc = 1u32.to_be_bytes().to_vec();
            stsc.extend_from_slice(&1u32.to_be_bytes());
            stsc.extend_from_slice(&per.to_be_bytes());
            stsc.extend_from_slice(&1u32.to_be_bytes());
            let mut stsd = 1u32.to_be_bytes().to_vec();
            stsd.extend_from_slice(&entry);
            bx(
                b"stbl",
                &cat(&[
                    full(b"stsd", 0, &stsd),
                    full(b"stts", 0, &[0; 4]),
                    full(b"stsc", 0, &stsc),
                    full(b"stsz", 0, &stsz),
                    full(b"stco", 0, &stco),
                ]),
            )
        };
        let mut avc1 = vec![0u8; 78];
        avc1[6..8].copy_from_slice(&1u16.to_be_bytes());
        avc1[24..26].copy_from_slice(&width.to_be_bytes());
        avc1[26..28].copy_from_slice(&height.to_be_bytes());
        avc1.extend_from_slice(&bx(b"avcC", &[1, 0x64, 0, 0x28, 0xFF, 0xE0, 0x00]));
        let mut mp4a = vec![0u8; 28];
        mp4a.extend_from_slice(&bx(b"esds", &[0; 8]));
        let trak = |handler: &[u8; 4], stbl: Vec<u8>| {
            let mut tkhd = vec![0u8; 80];
            tkhd[72..74].copy_from_slice(&width.to_be_bytes());
            tkhd[76..78].copy_from_slice(&height.to_be_bytes());
            let mut mdhd = vec![0u8; 20];
            mdhd[8..12].copy_from_slice(&30_000u32.to_be_bytes());
            let mut hdlr = vec![0u8; 4];
            hdlr.extend_from_slice(handler);
            hdlr.extend_from_slice(&[0; 13]);
            bx(
                b"trak",
                &cat(&[
                    full(b"tkhd", 3, &tkhd),
                    bx(
                        b"mdia",
                        &cat(&[
                            full(b"mdhd", 0, &mdhd),
                            full(b"hdlr", 0, &hdlr),
                            bx(b"minf", &stbl),
                        ]),
                    ),
                ]),
            )
        };
        let mut mvhd = vec![0u8; 96];
        mvhd[8..12].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[12..16].copy_from_slice(&((frames as u32 * 1000) / 30).to_be_bytes());
        let moov = bx(
            b"moov",
            &cat(&[
                full(b"mvhd", 0, &mvhd),
                trak(
                    b"vide",
                    stbl(bx(b"avc1", &avc1), &v_sizes, &v_chunks, per_chunk as u32),
                ),
                trak(b"soun", stbl(bx(b"mp4a", &mp4a), &a_sizes, &a_chunks, 2)),
            ]),
        );
        cat(&[ftyp, mdat, moov])
    }

    #[test]
    fn contiguous_video_is_found_whole() {
        let mp4 = camera_mp4(7, 60, 1920, 1080);
        let mut disk = vec![0u8; 8192];
        disk.extend_from_slice(&mp4);
        disk.resize(disk.len() + 10_000, 0);
        let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
        assert_eq!(scan.videos.len(), 1);
        let v = &scan.videos[0];
        assert_eq!(v.segments, vec![(8192, mp4.len() as u64)]);
        assert_eq!(v.confidence, Confidence::High);
        assert_eq!(v.codec.as_deref(), Some("avc1"));
        assert_eq!((v.width, v.height), (Some(1920), Some(1080)));
        assert_eq!(v.duration_ms, Some(2000));
        assert_eq!(v.brand, "mp41");
        assert_eq!(v.verified_samples, 60);
        let mut out = Vec::new();
        export_reassembled(&disk, v, &mut out).unwrap();
        assert_eq!(out, mp4);
    }

    /// C-M5: pairing only tries file starts before a `moov` and within the search
    /// window, and stops when asked to.
    #[test]
    fn pairing_honours_the_search_window_and_the_stop_flag() {
        let mp4 = camera_mp4(5, 20, 640, 480);
        let mut disk = vec![0u8; 4096];
        disk.extend_from_slice(&mp4);
        let moov_at = 4096 + memmem::find(&mp4, b"moov").unwrap() as u64 - 4;
        let ftyps: Vec<FileStart> = [4096u64]
            .into_iter()
            .filter_map(|o| FileStart::parse(&disk, o))
            .collect();
        let moovs: Vec<MoovCand> = MoovCand::parse(&disk, moov_at, 1 << 20)
            .into_iter()
            .collect();
        assert_eq!((ftyps.len(), moovs.len()), (1, 1));
        let opts = VideoScanOptions::default();
        assert_eq!(pair_up(&disk, &ftyps, &moovs, &opts), vec![(0, 0)]);
        // The file start is farther from the moov than the window allows.
        let narrow = VideoScanOptions {
            search_window: moov_at - 4096 - 1,
            ..VideoScanOptions::default()
        };
        assert!(pair_up(&disk, &ftyps, &moovs, &narrow).is_empty());
        // A moov never pairs with a file start after it.
        let later: Vec<FileStart> = [4096u64]
            .into_iter()
            .filter_map(|o| FileStart::parse(&disk, o))
            .map(|mut f| {
                f.offset = moov_at + 512;
                f
            })
            .collect();
        assert!(pair_up(&disk, &later, &moovs, &opts).is_empty());
        let stopped = VideoScanOptions {
            stop_flag: Some(Arc::new(AtomicBool::new(true))),
            ..VideoScanOptions::default()
        };
        assert!(pair_up(&disk, &ftyps, &moovs, &stopped).is_empty());
    }

    #[test]
    fn parse_movie_layout() {
        let mp4 = camera_mp4(3, 10, 640, 480);
        let moov_at = memmem::find(&mp4, b"moov").unwrap() - 4;
        let m = MoovCand::parse(&mp4, moov_at as u64, 1 << 20).unwrap();
        let plan = Plan::new(&m.movie);
        assert_eq!(plan.validator, Some(Validator::Avc(4)));
        assert_eq!(plan.samples.len(), 10);
        assert_eq!(m.movie.media_end(), moov_at as u64);
        let f = FileStart::parse(&mp4, 0).unwrap();
        assert_eq!(f.mdat.map(|(o, h, _)| (o, h)), Some((24, 8)));
        assert_eq!(layout(&f, &m), Some((moov_at as u64, mp4.len() as u64)));
    }

    /// Lays out `mp4` (cut into 4 KiB clusters) on a disk in the classic
    /// action-camera pattern: ftyp + first media clusters, the LRV proxy,
    /// the rest of the media, junk, then the clusters holding the moov.
    fn interleaved_disk(main: &[u8], lrv: &[u8], cs: usize) -> (Vec<u8>, u64, u64) {
        let mut rng = Rng(0xD1CE);
        let clusters: Vec<&[u8]> = main.chunks(cs).collect();
        let moov_at = memmem::find(main, b"moov").unwrap() - 4;
        let moov_cluster = moov_at / cs;
        let split = moov_cluster / 3;
        let mut disk = vec![0u8; 3 * cs];
        let main_start = disk.len() as u64;
        let push = |disk: &mut Vec<u8>, c: &[u8]| {
            disk.extend_from_slice(c);
            disk.resize(disk.len().next_multiple_of(cs), 0);
        };
        for c in &clusters[..split] {
            push(&mut disk, c);
        }
        let lrv_start = disk.len() as u64;
        push(&mut disk, lrv);
        for c in &clusters[split..moov_cluster] {
            push(&mut disk, c);
        }
        let junk = rng.bytes(5 * cs);
        disk.extend_from_slice(&junk);
        for c in &clusters[moov_cluster..] {
            push(&mut disk, c);
        }
        disk.extend_from_slice(&rng.bytes(2 * cs));
        (disk, main_start, lrv_start)
    }

    #[test]
    fn interleaved_lrv_and_detached_moov_are_reassembled() {
        let main = camera_mp4(11, 90, 3840, 2160);
        let lrv = camera_mp4(12, 30, 864, 480);
        let (disk, main_start, lrv_start) = interleaved_disk(&main, &lrv, 4096);
        for cs in [Some(4096), None] {
            let opts = VideoScanOptions {
                cluster_size: cs,
                ..VideoScanOptions::default()
            };
            let scan = scan_camera_videos(&disk, &opts).unwrap();
            assert_eq!(scan.videos.len(), 2, "{cs:?}: {scan:?}");
            assert!(scan.orphan_moov_offsets.is_empty());
            let v = scan
                .videos
                .iter()
                .find(|v| v.ftyp_offset == main_start)
                .unwrap();
            assert!(v.complete);
            assert!(v.is_fragmented());
            assert_eq!(v.segments.len(), 3, "{:?}", v.segments);
            assert_eq!(v.confidence, Confidence::High);
            assert_eq!(v.total_size, main.len() as u64);
            assert_eq!((v.width, v.height), (Some(3840), Some(2160)));
            let mut out = Vec::new();
            export_reassembled(&disk, v, &mut out).unwrap();
            assert!(out == main, "{cs:?}: reassembled bytes differ");
            let p = scan
                .videos
                .iter()
                .find(|v| v.ftyp_offset == lrv_start)
                .unwrap();
            assert_eq!(p.segments, vec![(lrv_start, lrv.len() as u64)]);
            assert_eq!(p.width, Some(864));
        }
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut rng = Rng(99);
        let mut disk = rng.bytes(200_000);
        disk[4096..4104].copy_from_slice(b"\x00\x00\x00\x14ftyp");
        disk[9000..9012].copy_from_slice(b"\x00\x00\x01\x00moovmvhd");
        let scan = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();
        assert!(scan.videos.is_empty());
        assert!(reassemble_video(&disk, 4096, 8996, &VideoScanOptions::default()).is_none());
    }
}
