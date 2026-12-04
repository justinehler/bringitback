//! The single-pass scanning engine.

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

/// Emit mid-chunk progress when validators keep a single read chunk busy longer than this.
const MID_CHUNK_PROGRESS: Duration = Duration::from_millis(500);

use crate::config::CarveConfig;
use crate::reader::{ReadAt, read_full_at};
use crate::signatures::{Detector, HEAD_LEN, Lead, registry};
use crate::source::{Src, SrcEnv, Window};
use crate::types::{CarveProgress, CarveSummary, CarvedFile, SignatureKind};

/// The carving engine. Holds the detector registry; cheap to share and
/// reusable across runs (`Send + Sync`).
pub struct Carver {
    detectors: Vec<Box<dyn Detector>>,
}

impl Default for Carver {
    fn default() -> Self {
        Carver::new()
    }
}

impl fmt::Debug for Carver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Carver")
            .field("detectors", &self.signature_kinds())
            .finish()
    }
}

/// Adapts any `ReadAt` (including unsized ones such as `[u8]`) to a trait
/// object.
struct DynReader<'a, R: ?Sized>(&'a R);

impl<R: ReadAt + ?Sized> ReadAt for DynReader<'_, R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.0.len()
    }
}

/// Receives `(offset, bytes)` for each chunk read ([`Carver::carve_stream_observed`]).
type ChunkObserver<'a> = dyn FnMut(u64, &[u8]) + 'a;

fn align_up(x: u64, block: u64) -> u64 {
    x.checked_next_multiple_of(block).unwrap_or(u64::MAX)
}

impl Carver {
    /// Creates a carver with every built-in detector.
    pub fn new() -> Self {
        Carver {
            detectors: registry(),
        }
    }

    /// Detector families in priority order.
    pub fn signature_kinds(&self) -> Vec<SignatureKind> {
        self.detectors.iter().map(|d| d.kind()).collect()
    }

    /// Scans `reader` and delivers each carved file to `on_hit` as soon as it
    /// is validated, in increasing offset order. `on_progress` is called after
    /// each read chunk and once at the end.
    ///
    /// The scan stops early, with [`CarveSummary::cancelled`] set, when
    /// [`CarveConfig::stop_flag`] is raised (including from inside either
    /// callback). Unreadable regions are treated as zeros and counted in
    /// [`CarveSummary::unreadable_bytes`] rather than aborting the scan.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the block size is zero.
    pub fn carve_stream<R, H, P>(
        &self,
        reader: &R,
        config: &CarveConfig,
        on_hit: H,
        on_progress: P,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + ?Sized,
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
    {
        self.carve_inner(reader, config, on_hit, on_progress, None)
    }

    /// Like [`Carver::carve_stream`], but also hands every chunk it reads to
    /// `on_chunk(offset, bytes)` before scanning it, so another consumer (such as a
    /// filesystem driver hunting for orphaned metadata) can inspect the same bytes
    /// without reading the device a second time.
    ///
    /// Chunks arrive in increasing offset order and cover `[start_offset, end_offset)`
    /// except for [`CarveConfig::skip_extents`] ranges. Unlike a plain scan, regions
    /// covered by a validated hit ([`CarveConfig::skip_carved_regions`]) are still read
    /// and observed; only signature detection skips them. Unreadable regions are
    /// observed as zeros, and a stopped scan ends early.
    ///
    /// # Errors
    ///
    /// See [`Carver::carve_stream`].
    pub fn carve_stream_observed<R, H, P, O>(
        &self,
        reader: &R,
        config: &CarveConfig,
        on_hit: H,
        on_progress: P,
        mut on_chunk: O,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + ?Sized,
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
        O: FnMut(u64, &[u8]),
    {
        self.carve_inner(reader, config, on_hit, on_progress, Some(&mut on_chunk))
    }

    fn carve_inner<R, H, P>(
        &self,
        reader: &R,
        config: &CarveConfig,
        mut on_hit: H,
        mut on_progress: P,
        mut on_chunk: Option<&mut ChunkObserver<'_>>,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + ?Sized,
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
    {
        let block = config.block_size;
        if block == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "block_size must be greater than zero",
            ));
        }
        let adapter = DynReader(reader);
        let rd: &dyn ReadAt = &adapter;
        let dev_len = rd.len();
        let start = config.start_offset.min(dev_len);
        let end = config.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
        let total = end - start;
        let unaligned = config.scan_unaligned;
        let step = if unaligned { 1 } else { block };

        // First-byte dispatch tables over the enabled detectors, in priority
        // order: `table` at block boundaries, `unaligned_table` between them.
        let mut table: Vec<Vec<usize>> = vec![Vec::new(); 256];
        let mut unaligned_table: Vec<Vec<usize>> = vec![Vec::new(); 256];
        // For unaligned scans: bytes that can start a non-aligned-only signature,
        // and bytes required at a fixed offset, used to skip uninteresting positions.
        let mut hot_first = [false; 256];
        let mut hot_at: Vec<(usize, [bool; 256])> = Vec::new();
        let mut fast_skip = unaligned;
        // Detectors for this run: preferred custom rules, the built-ins,
        // then the remaining custom rules.
        let dets: Vec<&dyn Detector> = config
            .custom_rules
            .iter()
            .filter(|r| r.prefer_over_builtin())
            .map(|r| r as &dyn Detector)
            .chain(self.detectors.iter().map(|d| d.as_ref()))
            .chain(
                config
                    .custom_rules
                    .iter()
                    .filter(|r| !r.prefer_over_builtin())
                    .map(|r| r as &dyn Detector),
            )
            .collect();
        for (i, det) in dets.iter().enumerate() {
            if !det
                .categories()
                .iter()
                .any(|c| config.enabled_categories.contains(*c))
            {
                continue;
            }
            let aligned_only_det = det.aligned_only();
            match det.lead() {
                Lead::Bytes(bytes) => {
                    for &b in bytes {
                        table[usize::from(b)].push(i);
                        if !aligned_only_det {
                            unaligned_table[usize::from(b)].push(i);
                            hot_first[usize::from(b)] = true;
                        }
                    }
                }
                Lead::At { offset, bytes } => {
                    table.iter_mut().for_each(|t| t.push(i));
                    if !aligned_only_det {
                        unaligned_table.iter_mut().for_each(|t| t.push(i));
                        let mut hot = [false; 256];
                        for &b in bytes {
                            hot[usize::from(b)] = true;
                        }
                        hot_at.push((offset, hot));
                    }
                }
                Lead::Any => {
                    table.iter_mut().for_each(|t| t.push(i));
                    if !aligned_only_det {
                        unaligned_table.iter_mut().for_each(|t| t.push(i));
                    }
                    // Byte skipping is only sound if this detector never
                    // fires between block boundaries.
                    fast_skip &= aligned_only_det;
                }
            }
        }
        let max_sizes: Vec<u64> = dets.iter().map(|d| d.max_size(config)).collect();

        let chunk_len = ((config.read_chunk_size as u64 / block).max(1) * block).min(1 << 30);
        // Reserve one extra block so both aligned scans with a non-block-aligned `end_offset`
        // and unaligned scans always read an exact multiple of `block` without unaligned copies.
        let tail_extra = align_up(HEAD_LEN as u64, block) as usize;
        let mut buf = vec![0u8; chunk_len as usize + tail_extra];
        let mut window = Window::new();
        let env = SrcEnv {
            reader: rd,
            dev_len,
            stop: &config.stop_flag,
            block_size: block,
        };
        let mut summary = CarveSummary {
            total_bytes: total,
            ..CarveSummary::default()
        };
        let mut next_id = 0u64;
        let mut cand = if unaligned {
            start
        } else {
            align_up(start, block)
        };
        let mut reported = false;
        let mut last_progress = Instant::now();
        let skip_extents = config.skip_extents.as_deref();
        // With an observer every byte must be read once, so a validated hit that runs
        // past the chunk only defers detection (to `detect_from`), not reading.
        let mut detect_from = cand;

        'scan: while cand < end {
            if config.is_stop_requested() {
                summary.cancelled = true;
                break;
            }
            if let Some((_, se)) = skip_extents.and_then(|s| s.containing_range(cand)) {
                let jumped = if unaligned { se } else { align_up(se, block) };
                cand = jumped.max(cand + step).min(end);
                summary.bytes_scanned = cand.min(end) - start;
                if last_progress.elapsed() >= MID_CHUNK_PROGRESS || cand >= end {
                    on_progress(progress(&summary));
                    last_progress = Instant::now();
                    reported = true;
                }
                continue 'scan;
            }
            let chunk_start = cand;
            let mut chunk_end = chunk_start.saturating_add(chunk_len).min(end);
            if let Some((ss, _)) = skip_extents
                .and_then(|s| s.next_range_from(chunk_start))
                .filter(|&(ss, _)| ss > chunk_start && ss < chunk_end)
            {
                let cut = if unaligned { ss } else { ss - (ss % block) };
                if cut > chunk_start {
                    chunk_end = cut;
                }
            }
            let main_len = (chunk_end - chunk_start) as usize;
            let want = if unaligned {
                align_up(main_len as u64 + HEAD_LEN as u64, block).min(dev_len - chunk_start)
                    as usize
            } else {
                align_up(main_len as u64, block).min(dev_len - chunk_start) as usize
            };
            let (filled, unreadable) =
                read_chunk(rd, chunk_start, &mut buf[..want], main_len, block);
            summary.unreadable_bytes += unreadable;
            let data = &buf[..filled];
            if let Some(observe) = on_chunk.as_mut() {
                observe(chunk_start, &data[..main_len.min(data.len())]);
            }

            let mut c = cand.max(detect_from);
            while c < chunk_end {
                if let Some((_, se)) = skip_extents.and_then(|s| s.containing_range(c)) {
                    let jumped = if unaligned { se } else { align_up(se, block) };
                    c = jumped.max(c + step);
                    continue;
                }
                let rel = (c - chunk_start) as usize;
                if rel >= data.len() {
                    c = chunk_end;
                    break;
                }
                if fast_skip && c % block != 0 {
                    let stop_at = align_up(c, block).min(chunk_end) - chunk_start;
                    let stop_at = (stop_at as usize).min(data.len());
                    let skipped = skip_cold(data, rel, stop_at, &hot_first, &hot_at);
                    if skipped > rel {
                        c = chunk_start + skipped as u64;
                        continue;
                    }
                }
                let head = &data[rel..(rel + HEAD_LEN).min(data.len())];
                let mut next = c + step;
                // Validators may run long and `on_hit` may raise the stop
                // flag, so check it after any detector ran (and periodically).
                let mut check_stop = c % 65_536 < step;
                let bucket = if c % block == 0 {
                    &table[usize::from(head[0])]
                } else {
                    &unaligned_table[usize::from(head[0])]
                };
                for &di in bucket {
                    let det = dets[di];
                    if !det.probe(head) {
                        continue;
                    }
                    check_stop = true;
                    let mut src = Src::new(&env, c, max_sizes[di], data, chunk_start, &mut window);
                    let Some(d) = det.detect(head, &mut src) else {
                        continue;
                    };
                    if config.is_stop_requested() {
                        break;
                    }
                    let size = d.size.min(dev_len - c);
                    if d.size_validated && config.skip_carved_regions {
                        let skip_to = c + size;
                        let skip_to = if unaligned {
                            skip_to
                        } else {
                            align_up(skip_to, block)
                        };
                        next = next.max(skip_to);
                    }
                    if !config.enabled_categories.contains(d.category) {
                        summary.files_filtered += 1;
                        break;
                    }
                    let overlap = config
                        .known_extents
                        .as_ref()
                        .map_or(0, |idx| idx.overlap_bytes(c, size));
                    if config.overlap_policy.excludes(overlap, size) {
                        summary.files_filtered += 1;
                        break;
                    }
                    let hit = CarvedFile {
                        id: next_id,
                        kind: det.kind(),
                        category: d.category,
                        extension: d.extension,
                        mime_type: d.mime,
                        offset: c,
                        size,
                        confidence: d.confidence,
                        size_validated: d.size_validated,
                        suggested_name: format!("carved_{c:012x}.{}", d.extension),
                        overlaps_known_extent: overlap > 0,
                        known_extent_overlap_bytes: overlap,
                    };
                    next_id += 1;
                    summary.files_found += 1;
                    on_hit(hit);
                    break;
                }
                if check_stop {
                    if config.is_stop_requested() {
                        summary.cancelled = true;
                        summary.bytes_scanned = c.min(end) - start;
                        break 'scan;
                    }
                    if last_progress.elapsed() >= MID_CHUNK_PROGRESS {
                        summary.bytes_scanned = c.min(end) - start;
                        on_progress(progress(&summary));
                        last_progress = Instant::now();
                        reported = true;
                    }
                }
                c = next;
            }
            if on_chunk.is_some() {
                detect_from = c;
                cand = chunk_end;
            } else {
                cand = c.max(chunk_end);
            }
            summary.bytes_scanned = cand.min(end) - start;
            on_progress(progress(&summary));
            last_progress = Instant::now();
            reported = true;
        }
        if !reported || summary.cancelled {
            on_progress(progress(&summary));
        }
        Ok(summary)
    }

    /// Convenience wrapper around [`Carver::carve_stream`] that collects every
    /// hit.
    ///
    /// # Errors
    ///
    /// See [`Carver::carve_stream`].
    pub fn carve<R: ReadAt + ?Sized>(
        &self,
        reader: &R,
        config: &CarveConfig,
    ) -> io::Result<Vec<CarvedFile>> {
        let mut out = Vec::new();
        self.carve_stream(reader, config, |hit| out.push(hit), |_| {})?;
        Ok(out)
    }
}

/// Returns the first position in `[from, to)` whose byte can start a
/// signature (or `to`).
fn skip_cold(
    data: &[u8],
    from: usize,
    to: usize,
    hot_first: &[bool; 256],
    hot_at: &[(usize, [bool; 256])],
) -> usize {
    let mut r = from;
    while r < to {
        if hot_first[usize::from(data[r])]
            || hot_at
                .iter()
                .any(|(o, hot)| data.get(r + o).is_none_or(|&b| hot[usize::from(b)]))
        {
            break;
        }
        r += 1;
    }
    r
}

fn progress(summary: &CarveSummary) -> CarveProgress {
    CarveProgress {
        bytes_scanned: summary.bytes_scanned,
        total_bytes: summary.total_bytes,
        files_found: summary.files_found,
    }
}

/// Reads a scan chunk. On an I/O error the chunk is re-read in block-sized
/// pieces; unreadable pieces are zero-filled. Returns the number of bytes
/// filled and the unreadable byte count within the first `main_len` bytes.
fn read_chunk(
    rd: &dyn ReadAt,
    offset: u64,
    buf: &mut [u8],
    main_len: usize,
    block: u64,
) -> (usize, u64) {
    if let Ok(n) = read_full_at(rd, offset, buf) {
        return (n, 0);
    }
    let piece = block.clamp(512, 1 << 20) as usize;
    let mut filled = 0;
    let mut bad = 0u64;
    let mut i = 0;
    while i < buf.len() {
        let n = (buf.len() - i).min(piece);
        match read_full_at(rd, offset + i as u64, &mut buf[i..i + n]) {
            Ok(got) if got < n => {
                filled = i + got;
                break;
            }
            Ok(_) => filled = i + n,
            Err(_) => {
                buf[i..i + n].fill(0);
                if i < main_len {
                    bad += (n.min(main_len - i)) as u64;
                }
                filled = i + n;
            }
        }
        i += n;
    }
    (filled, bad)
}

/// Scans `reader` with the default detector set. See
/// [`Carver::carve_stream`].
///
/// # Errors
///
/// See [`Carver::carve_stream`].
pub fn carve_stream<R, H, P>(
    reader: &R,
    config: &CarveConfig,
    on_hit: H,
    on_progress: P,
) -> io::Result<CarveSummary>
where
    R: ReadAt + ?Sized,
    H: FnMut(CarvedFile),
    P: FnMut(CarveProgress),
{
    Carver::new().carve_stream(reader, config, on_hit, on_progress)
}

/// Scans `reader` with the default detector set and collects every hit.
///
/// # Errors
///
/// See [`Carver::carve_stream`].
pub fn carve<R: ReadAt + ?Sized>(reader: &R, config: &CarveConfig) -> io::Result<Vec<CarvedFile>> {
    Carver::new().carve(reader, config)
}
