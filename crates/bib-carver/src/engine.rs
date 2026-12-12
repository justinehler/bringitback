//! The single-pass scanning engine.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

/// Emit mid-chunk progress when validators keep a single read chunk busy longer than this.
const MID_CHUNK_PROGRESS: Duration = Duration::from_millis(500);
/// Lookahead slice length passed to `Detector::probe` (covers TAR's `ustar` magic at 257..262).
const PROBE_HEAD_LEN: usize = 264;
/// Most candidate-discovery threads chosen automatically.
const MAX_AUTO_SCAN_THREADS: usize = 4;
/// Fewest scan positions per candidate-discovery worker: aligned scans
/// (thousands of positions per chunk) stay on one thread, unaligned scans
/// (millions) are split.
const MIN_PARALLEL_POSITIONS: u64 = 256 * 1024;
/// Prefetch reads are issued in pieces of this size, so a validator's
/// window refill waits for at most one piece (~30 ms on a hard disk) while
/// read-ahead stays large and sequential.
const PREFETCH_PIECE: usize = 4 << 20;
/// Longest a prefetch piece waits for a validator's device read to finish.
const PREFETCH_GATE_WAIT: Duration = Duration::from_millis(250);

use crate::config::CarveConfig;
use crate::dedup::{ExtentCursor, ExtentIndex};
use crate::reader::{ReadAt, read_full_at};
use crate::signatures::{Detector, HEAD_LEN, Lead, registry};
use crate::source::{Src, SrcEnv, Window, search_budget_for};
use crate::types::{CarveProgress, CarveSummary, CarvedFile, SignatureKind};

/// The carving engine. Holds the detector registry; cheap to share and
/// reusable across runs (`Send + Sync`).
pub struct Carver {
    detectors: Vec<Box<dyn Detector>>,
    /// Candidate-discovery worker threads (0 = automatic).
    scan_threads: usize,
    /// Fewest candidate positions per worker before a chunk is split.
    min_parallel_positions: u64,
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
            scan_threads: 0,
            min_parallel_positions: MIN_PARALLEL_POSITIONS,
        }
    }

    /// Sets how many threads look for candidate positions inside each read
    /// chunk (`1` scans on the calling thread only). By default
    /// `min(available_parallelism - 1, 4)` threads are used, and only for
    /// chunks with enough positions to be worth splitting (unaligned scans).
    /// Results are identical either way: validation always runs on the
    /// calling thread, in offset order.
    pub fn with_scan_threads(mut self, threads: usize) -> Self {
        self.scan_threads = threads.max(1);
        self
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

    /// Like [`Carver::carve_stream`], but overlaps reading the next chunk from `reader`
    /// on a background thread with signature scanning of the current chunk when the scan
    /// spans multiple chunks.
    ///
    /// # Errors
    ///
    /// See [`Carver::carve_stream`].
    pub fn carve_stream_pipelined<R, H, P>(
        &self,
        reader: &R,
        config: &CarveConfig,
        on_hit: H,
        on_progress: P,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + Sync + ?Sized,
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
    {
        self.carve_inner_pipelined(reader, config, on_hit, on_progress, None)
    }

    /// Like [`Carver::carve_stream_observed`], overlapping reading chunk N+1 on a
    /// background thread with chunk observation and signature carving of chunk N.
    ///
    /// # Errors
    ///
    /// See [`Carver::carve_stream`].
    pub fn carve_stream_observed_pipelined<R, H, P, O>(
        &self,
        reader: &R,
        config: &CarveConfig,
        on_hit: H,
        on_progress: P,
        mut on_chunk: O,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + Sync + ?Sized,
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
        O: FnMut(u64, &[u8]),
    {
        self.carve_inner_pipelined(reader, config, on_hit, on_progress, Some(&mut on_chunk))
    }

    fn build_dispatch<'a>(&'a self, config: &'a CarveConfig) -> Dispatch<'a> {
        let mut table: Vec<Vec<usize>> = vec![Vec::new(); 256];
        let mut unaligned_table: Vec<Vec<usize>> = vec![Vec::new(); 256];
        let mut at_leads: Vec<AtLead> = Vec::new();
        let mut unaligned_at_leads: Vec<AtLead> = Vec::new();
        let mut hot_first = [false; 256];
        let mut hot_at: Vec<(usize, [bool; 256])> = Vec::new();
        let mut fast_skip = config.scan_unaligned;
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
                    // Checked inline on the byte at `offset` (ISOBMFF's box
                    // type), instead of sitting in all 256 buckets.
                    let mut hot = [false; 256];
                    for &b in bytes {
                        hot[usize::from(b)] = true;
                    }
                    let lead = AtLead {
                        det: i,
                        offset,
                        hot,
                    };
                    if !aligned_only_det {
                        unaligned_at_leads.push(lead.clone());
                        hot_at.push((offset, hot));
                    }
                    at_leads.push(lead);
                }
                Lead::Any => {
                    table.iter_mut().for_each(|t| t.push(i));
                    if !aligned_only_det {
                        unaligned_table.iter_mut().for_each(|t| t.push(i));
                    }
                    fast_skip &= aligned_only_det;
                }
            }
        }
        let max_sizes: Vec<u64> = dets.iter().map(|d| d.max_size(config)).collect();
        // No built-in signature can match a block whose first 8 bytes are all zero
        // (ISOBMFF requires a box type at bytes 4..8, and every other built-in rejects
        // 0x00). Custom rules only disable the shortcut when an enabled one could match
        // such a block.
        let skip_zero_blocks = !config.custom_rules.iter().any(|r| {
            config.enabled_categories.contains(r.category()) && r.may_match_zero_prefix(8)
        });
        Dispatch {
            dets,
            table,
            unaligned_table,
            at_leads,
            unaligned_at_leads,
            cold: ColdSkipper::new(&hot_first, &hot_at),
            fast_skip,
            max_sizes,
            skip_zero_blocks,
        }
    }

    /// Worker threads for candidate discovery: `min(available_parallelism - 1,
    /// 4)` unless set with [`Carver::with_scan_threads`].
    fn scan_workers(&self) -> usize {
        if self.scan_threads > 0 {
            return self.scan_threads;
        }
        std::thread::available_parallelism()
            .map_or(1, |n| n.get().saturating_sub(1))
            .clamp(1, MAX_AUTO_SCAN_THREADS)
    }

    /// Finds every candidate position of `[c0, chunk_end)` on worker threads
    /// (as offsets from the chunk start), or `None` when the range is too
    /// small to be worth splitting. Candidacy depends only on the bytes and
    /// the static skip extents, so the list equals what a sequential walk
    /// would visit.
    fn parallel_candidates(
        &self,
        dispatch: &Dispatch<'_>,
        cx: &ChunkCtx<'_>,
        c0: u64,
        skip_extents: Option<&ExtentIndex>,
        stop: &AtomicBool,
        workers: usize,
    ) -> Option<Vec<u32>> {
        let positions = cx.chunk_end.saturating_sub(c0) / cx.step;
        let n = workers.min(
            usize::try_from(positions / self.min_parallel_positions.max(1)).unwrap_or(usize::MAX),
        );
        if n < 2 || cx.data.len() > u32::MAX as usize {
            return None;
        }
        let span = (cx.chunk_end - c0).div_ceil(n as u64);
        let bounds: Vec<u64> = (0..=n as u64)
            .map(|i| {
                if i == n as u64 {
                    cx.chunk_end
                } else {
                    align_up(c0 + i * span, cx.step).min(cx.chunk_end)
                }
            })
            .collect();
        let run = |lo: u64, hi: u64| -> Vec<u32> {
            let mut cursor = skip_extents.map(|s| s.cursor_at(lo));
            let mut out = Vec::new();
            let mut c = lo;
            while let Next::At(p) = dispatch.next_candidate(cx, c, hi, &mut cursor, stop, false) {
                out.push((p - cx.chunk_start) as u32);
                c = p + cx.step;
            }
            out
        };
        Some(std::thread::scope(|scope| {
            let handles: Vec<_> = bounds[1..]
                .windows(2)
                .map(|w| {
                    let (lo, hi) = (w[0], w[1]);
                    scope.spawn(move || run(lo, hi))
                })
                .collect();
            let mut all = run(bounds[0], bounds[1]);
            for h in handles {
                match h.join() {
                    Ok(part) => all.extend(part),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
            all
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_chunk_data<H, P>(
        &self,
        dispatch: &Dispatch<'_>,
        env: &SrcEnv<'_>,
        config: &CarveConfig,
        window: &mut Window,
        data: &[u8],
        chunk_start: u64,
        chunk_end: u64,
        start: u64,
        end: u64,
        dev_len: u64,
        block: u64,
        step: u64,
        unaligned: bool,
        mut c: u64,
        workers: usize,
        next_id: &mut u64,
        summary: &mut CarveSummary,
        last_progress: &mut Instant,
        reported: &mut bool,
        on_hit: &mut H,
        on_progress: &mut P,
    ) -> (u64, bool)
    where
        H: FnMut(CarvedFile),
        P: FnMut(CarveProgress),
    {
        let skip_extents = config.skip_extents.as_deref();
        let stop: &AtomicBool = &config.stop_flag;
        let cx = ChunkCtx {
            data,
            chunk_start,
            chunk_end,
            block,
            step,
            unaligned,
        };
        let mut detect_calls = 0u32;
        // Candidate discovery (the per-position probe) runs on worker threads for
        // large chunks; validation below always runs here, in offset order.
        let precomputed = if workers > 1 {
            self.parallel_candidates(dispatch, &cx, c, skip_extents, stop, workers)
        } else {
            None
        };
        if precomputed.is_some() && config.is_stop_requested() {
            summary.cancelled = true;
            summary.bytes_scanned = c.min(end) - start;
            return (c, true);
        }
        let mut pre_i = 0usize;
        let mut cursor = skip_extents.map(|s| s.cursor_at(c));
        let mut order: Vec<usize> = Vec::new();

        loop {
            let p = match &precomputed {
                Some(list) => {
                    while list
                        .get(pre_i)
                        .is_some_and(|&r| chunk_start + u64::from(r) < c)
                    {
                        pre_i += 1;
                    }
                    let Some(&r) = list.get(pre_i) else {
                        break;
                    };
                    pre_i += 1;
                    chunk_start + u64::from(r)
                }
                None => match dispatch.next_candidate(&cx, c, chunk_end, &mut cursor, stop, true) {
                    Next::At(p) => p,
                    Next::Periodic(p) => {
                        // A non-candidate 64 KiB boundary: poll for cancellation and
                        // emit progress while a long chunk is walked.
                        if config.is_stop_requested() {
                            summary.cancelled = true;
                            summary.bytes_scanned = p.min(end) - start;
                            return (p, true);
                        }
                        if last_progress.elapsed() >= MID_CHUNK_PROGRESS {
                            summary.bytes_scanned = p.min(end) - start;
                            on_progress(progress(summary));
                            *last_progress = Instant::now();
                            *reported = true;
                        }
                        c = p + step;
                        continue;
                    }
                    Next::End(p) => {
                        c = p;
                        break;
                    }
                },
            };
            c = p;
            let rel = (c - chunk_start) as usize;
            let at_block = !unaligned || c.is_multiple_of(block);
            let probe_head = &data[rel..(rel + PROBE_HEAD_LEN).min(data.len())];
            let head = &data[rel..(rel + HEAD_LEN).min(data.len())];
            let mut next = c + step;
            let mut ran_detector = false;
            dispatch.detectors_at(data, rel, at_block, &mut order);
            for &di in &order {
                let det = dispatch.dets[di];
                if !det.probe(probe_head) {
                    continue;
                }
                ran_detector = true;
                detect_calls = detect_calls.wrapping_add(1);
                let mut src = Src::new(env, c, dispatch.max_sizes[di], data, chunk_start, window);
                let Some(d) = det.detect(head, &mut src) else {
                    continue;
                };
                if config.is_stop_requested() {
                    break;
                }
                let size = d.size.min(dev_len - c);
                // A custom rule's footer is a weak end marker (a short byte string a
                // user picked), so its hits never hide the region they span from the
                // built-in, structurally validated detectors.
                if d.size_validated
                    && config.skip_carved_regions
                    && det.kind() != SignatureKind::Custom
                {
                    // The region is skipped, so whatever this validator searched is
                    // never searched again: its search budget goes back to the pool,
                    // which then only drains on false positives.
                    src.refund_search_budget();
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
                    id: *next_id,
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
                *next_id += 1;
                summary.files_found += 1;
                on_hit(hit);
                break;
            }
            let periodic = c % 65_536 < step;
            if ran_detector || periodic {
                if config.is_stop_requested() {
                    summary.cancelled = true;
                    summary.bytes_scanned = c.min(end) - start;
                    return (c, true);
                }
                // Avoid calling `Instant::now()` on every false-positive detector probe;
                // only poll the clock at 64 KiB intervals or every 256 detector calls.
                if (periodic || (ran_detector && detect_calls.is_multiple_of(256)))
                    && last_progress.elapsed() >= MID_CHUNK_PROGRESS
                {
                    summary.bytes_scanned = c.min(end) - start;
                    on_progress(progress(summary));
                    *last_progress = Instant::now();
                    *reported = true;
                }
            }
            c = next;
        }
        (c, false)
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

        let dispatch = self.build_dispatch(config);
        let workers = self.scan_workers();
        let chunk_len = ((config.read_chunk_size as u64 / block).max(1) * block).min(1 << 30);
        let tail_extra = align_up(PROBE_HEAD_LEN as u64, block) as usize;
        let mut buf = vec![0u8; chunk_len as usize + tail_extra];
        let mut window = Window::new();
        let search_budget = AtomicU64::new(search_budget_for(total));
        let env = SrcEnv {
            reader: rd,
            dev_len,
            stop: &config.stop_flag,
            block_size: block,
            search_budget: &search_budget,
            io_gate: None,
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
        let min_io_skip = config.min_io_skip_bytes;
        let mut detect_from = cand;

        while cand < end {
            if config.is_stop_requested() {
                summary.cancelled = true;
                break;
            }
            let Some((chunk_start, chunk_end, main_len, want)) = next_chunk_plan(
                cand,
                end,
                dev_len,
                chunk_len,
                block,
                step,
                unaligned,
                skip_extents,
                min_io_skip,
            ) else {
                summary.bytes_scanned = end - start;
                break;
            };
            cand = chunk_start;
            let (filled, unreadable) = read_chunk(
                rd,
                chunk_start,
                &mut buf[..want],
                main_len,
                block,
                &config.stop_flag,
            )?;
            if chunk_start > start {
                search_budget.fetch_add((main_len as u64) / 2, Ordering::Relaxed);
            }
            summary.unreadable_bytes += unreadable;
            let data = &buf[..filled];
            if let Some(observe) = on_chunk.as_mut() {
                observe(chunk_start, &data[..main_len.min(data.len())]);
            }

            let (c, stopped) = self.scan_chunk_data(
                &dispatch,
                &env,
                config,
                &mut window,
                data,
                chunk_start,
                chunk_end,
                start,
                end,
                dev_len,
                block,
                step,
                unaligned,
                cand.max(detect_from),
                workers,
                &mut next_id,
                &mut summary,
                &mut last_progress,
                &mut reported,
                &mut on_hit,
                &mut on_progress,
            );
            if stopped {
                break;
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

    fn carve_inner_pipelined<R, H, P>(
        &self,
        reader: &R,
        config: &CarveConfig,
        mut on_hit: H,
        mut on_progress: P,
        mut on_chunk: Option<&mut ChunkObserver<'_>>,
    ) -> io::Result<CarveSummary>
    where
        R: ReadAt + Sync + ?Sized,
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
        let dev_len = reader.len();
        let start = config.start_offset.min(dev_len);
        let end = config.end_offset.unwrap_or(dev_len).clamp(start, dev_len);
        let total = end - start;
        let chunk_len = ((config.read_chunk_size as u64 / block).max(1) * block).min(1 << 30);

        // Single-chunk scans have nothing to overlap; avoid spawning a thread.
        if total <= chunk_len {
            return self.carve_inner(reader, config, on_hit, on_progress, on_chunk);
        }

        let unaligned = config.scan_unaligned;
        let step = if unaligned { 1 } else { block };
        let dispatch = self.build_dispatch(config);
        let workers = self.scan_workers();
        let tail_extra = align_up(PROBE_HEAD_LEN as u64, block) as usize;
        let buf_cap = chunk_len as usize + tail_extra;
        let adapter = DynReader(reader);
        let rd: &dyn ReadAt = &adapter;
        let mut window = Window::new();
        let search_budget = AtomicU64::new(search_budget_for(total));
        // Raised by validators while they read the device, so the prefetch of the
        // next chunk does not make a spinning disk seek back and forth.
        let io_gate = AtomicBool::new(false);
        let env = SrcEnv {
            reader: rd,
            dev_len,
            stop: &config.stop_flag,
            block_size: block,
            search_budget: &search_budget,
            io_gate: Some(&io_gate),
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
        let min_io_skip = config.min_io_skip_bytes;
        let mut detect_from = cand;

        struct ReadReq {
            chunk_start: u64,
            main_len: usize,
            want: usize,
            buf: Vec<u8>,
        }
        struct ReadDone {
            result: io::Result<(usize, u64)>,
            buf: Vec<u8>,
        }

        let mut fatal_err: Option<io::Error> = None;
        std::thread::scope(|scope| {
            let (req_tx, req_rx) = sync_channel::<ReadReq>(2);
            let (done_tx, done_rx) = sync_channel::<ReadDone>(2);
            let stop_flag = &config.stop_flag;
            let gate = &io_gate;

            scope.spawn(move || {
                let r_adapter = DynReader(reader);
                let r_rd: &dyn ReadAt = &r_adapter;
                while let Ok(mut req) = req_rx.recv() {
                    let result = read_chunk_gated(
                        r_rd,
                        req.chunk_start,
                        &mut req.buf[..req.want],
                        req.main_len,
                        block,
                        stop_flag,
                        gate,
                    );
                    let is_err = result.is_err();
                    if done_tx
                        .send(ReadDone {
                            result,
                            buf: req.buf,
                        })
                        .is_err()
                        || is_err
                    {
                        break;
                    }
                }
            });

            let mut spare_buf: Option<Vec<u8>> = Some(vec![0u8; buf_cap]);
            let mut inflight: Option<u64> = None;

            // Seed the first chunk read immediately on a second buffer.
            if let Some((cs, _, main_len, want)) = next_chunk_plan(
                cand,
                end,
                dev_len,
                chunk_len,
                block,
                step,
                unaligned,
                skip_extents,
                min_io_skip,
            ) {
                let sent = req_tx.send(ReadReq {
                    chunk_start: cs,
                    main_len,
                    want,
                    buf: vec![0u8; buf_cap],
                });
                if sent.is_ok() {
                    inflight = Some(cs);
                }
            }

            while cand < end {
                if config.is_stop_requested() {
                    summary.cancelled = true;
                    break;
                }
                let Some((chunk_start, chunk_end, main_len, want)) = next_chunk_plan(
                    cand,
                    end,
                    dev_len,
                    chunk_len,
                    block,
                    step,
                    unaligned,
                    skip_extents,
                    min_io_skip,
                ) else {
                    cand = end;
                    summary.bytes_scanned = end - start;
                    break;
                };
                cand = chunk_start;

                // Obtain the buffer for `chunk_start` (reusing the prefetched chunk when
                // its offset matches, or issuing a fresh read if a carved hit jumped ahead).
                let reader_gone =
                    || io::Error::other("the carving read-ahead thread stopped unexpectedly");
                let done = if inflight == Some(chunk_start) {
                    inflight = None;
                    match done_rx.recv() {
                        Ok(d) => d,
                        Err(_) => {
                            fatal_err = Some(reader_gone());
                            break;
                        }
                    }
                } else {
                    if inflight.take().is_some() {
                        // A carved hit jumped past the prefetched chunk. Its data is
                        // not needed, but a fatal device error it met (disconnect,
                        // revoked access) still ends the scan: the reader thread has
                        // stopped, and the device is gone for the next read too.
                        match done_rx.recv() {
                            Ok(ReadDone { result: Err(e), .. }) => {
                                fatal_err = Some(e);
                                break;
                            }
                            Ok(d) => spare_buf = Some(d.buf),
                            Err(_) => {
                                fatal_err = Some(reader_gone());
                                break;
                            }
                        }
                    }
                    let buf = spare_buf.take().unwrap_or_else(|| vec![0u8; buf_cap]);
                    if req_tx
                        .send(ReadReq {
                            chunk_start,
                            main_len,
                            want,
                            buf,
                        })
                        .is_err()
                    {
                        fatal_err = Some(reader_gone());
                        break;
                    }
                    match done_rx.recv() {
                        Ok(d) => d,
                        Err(_) => {
                            fatal_err = Some(reader_gone());
                            break;
                        }
                    }
                };

                // Immediately kick off reading the predicted next chunk while we observe
                // and carve the current chunk on this thread.
                let next_plan = if inflight.is_none() && !config.is_stop_requested() {
                    next_chunk_plan(
                        chunk_end,
                        end,
                        dev_len,
                        chunk_len,
                        block,
                        step,
                        unaligned,
                        skip_extents,
                        min_io_skip,
                    )
                } else {
                    None
                };
                if let (Some((ns, _, nmain, nwant)), Some(buf)) = (next_plan, spare_buf.take()) {
                    let sent = req_tx.send(ReadReq {
                        chunk_start: ns,
                        main_len: nmain,
                        want: nwant,
                        buf,
                    });
                    if sent.is_ok() {
                        inflight = Some(ns);
                    }
                }

                let (filled, unreadable) = match done.result {
                    Ok(v) => v,
                    Err(e) => {
                        fatal_err = Some(e);
                        break;
                    }
                };
                if chunk_start > start {
                    search_budget.fetch_add((main_len as u64) / 2, Ordering::Relaxed);
                }
                summary.unreadable_bytes += unreadable;
                let data = &done.buf[..filled];
                if let Some(observe) = on_chunk.as_mut() {
                    observe(chunk_start, &data[..main_len.min(data.len())]);
                }

                let (c, stopped) = self.scan_chunk_data(
                    &dispatch,
                    &env,
                    config,
                    &mut window,
                    data,
                    chunk_start,
                    chunk_end,
                    start,
                    end,
                    dev_len,
                    block,
                    step,
                    unaligned,
                    cand.max(detect_from),
                    workers,
                    &mut next_id,
                    &mut summary,
                    &mut last_progress,
                    &mut reported,
                    &mut on_hit,
                    &mut on_progress,
                );
                spare_buf = Some(done.buf);
                if stopped {
                    break;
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
            drop(req_tx);
            drop(done_rx);
        });

        if let Some(err) = fatal_err {
            return Err(err);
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

/// A detector whose lead byte sits at a non-zero `offset` (ISOBMFF box types,
/// custom rules with a header offset), checked inline per position.
#[derive(Clone)]
struct AtLead {
    det: usize,
    offset: usize,
    hot: [bool; 256],
}

struct Dispatch<'a> {
    dets: Vec<&'a dyn Detector>,
    /// Detectors by first byte (aligned positions).
    table: Vec<Vec<usize>>,
    /// Detectors by first byte (unaligned positions).
    unaligned_table: Vec<Vec<usize>>,
    at_leads: Vec<AtLead>,
    unaligned_at_leads: Vec<AtLead>,
    cold: ColdSkipper,
    fast_skip: bool,
    max_sizes: Vec<u64>,
    skip_zero_blocks: bool,
}

/// The chunk being scanned.
struct ChunkCtx<'d> {
    data: &'d [u8],
    chunk_start: u64,
    chunk_end: u64,
    block: u64,
    step: u64,
    unaligned: bool,
}

/// Outcome of [`Dispatch::next_candidate`].
enum Next {
    /// A position where at least one detector's probe passes.
    At(u64),
    /// A non-candidate 64 KiB boundary (only when asked to yield them).
    Periodic(u64),
    /// No candidate before the limit (or the stop flag was raised).
    End(u64),
}

impl Dispatch<'_> {
    #[inline]
    fn leads(&self, at_block: bool) -> (&[Vec<usize>], &[AtLead]) {
        if at_block {
            (&self.table, &self.at_leads)
        } else {
            (&self.unaligned_table, &self.unaligned_at_leads)
        }
    }

    /// Whether any detector's probe passes at `rel`.
    #[inline]
    fn may_start(&self, data: &[u8], rel: usize, at_block: bool) -> bool {
        let head = &data[rel..(rel + PROBE_HEAD_LEN).min(data.len())];
        let (table, ats) = self.leads(at_block);
        table[usize::from(head[0])]
            .iter()
            .any(|&di| self.dets[di].probe(head))
            || ats.iter().any(|a| {
                data.get(rel + a.offset)
                    .is_none_or(|&b| a.hot[usize::from(b)])
                    && self.dets[a.det].probe(head)
            })
    }

    /// The detectors to try at `rel`, in priority order, into `out`.
    fn detectors_at(&self, data: &[u8], rel: usize, at_block: bool, out: &mut Vec<usize>) {
        let (table, ats) = self.leads(at_block);
        out.clear();
        out.extend_from_slice(&table[usize::from(data[rel])]);
        let bucket = out.len();
        for a in ats {
            if data
                .get(rel + a.offset)
                .is_none_or(|&b| a.hot[usize::from(b)])
            {
                out.push(a.det);
            }
        }
        if bucket > 0 && out.len() > bucket {
            out.sort_unstable();
        }
    }

    /// The first candidate position in `[c, limit)`, applying the static
    /// filters (skip extents, cold bytes, zero blocks) and the probes.
    /// `yield_periodic` reports non-candidate 64 KiB boundaries so a caller
    /// can poll for cancellation and progress; otherwise the stop flag is
    /// polled here and ends the walk.
    fn next_candidate(
        &self,
        cx: &ChunkCtx<'_>,
        mut c: u64,
        limit: u64,
        cursor: &mut Option<ExtentCursor<'_>>,
        stop: &AtomicBool,
        yield_periodic: bool,
    ) -> Next {
        let data = cx.data;
        while c < limit {
            if let Some(se) = cursor.as_mut().and_then(|k| k.containing_end(c)) {
                let jumped = if cx.unaligned {
                    se
                } else {
                    align_up(se, cx.block)
                };
                c = jumped.max(c + cx.step);
                continue;
            }
            let rel = (c - cx.chunk_start) as usize;
            if rel >= data.len() {
                return Next::End(limit);
            }
            if self.fast_skip && !c.is_multiple_of(cx.block) {
                let stop_at = align_up(c, cx.block).min(limit) - cx.chunk_start;
                let stop_at = (stop_at as usize).min(data.len());
                let skipped = self.cold.skip(data, rel, stop_at);
                if skipped > rel {
                    c = cx.chunk_start + skipped as u64;
                    continue;
                }
            }
            let at_block = !cx.unaligned || c.is_multiple_of(cx.block);
            // Zeroed/TRIMmed blocks are dismissed with one 8-byte comparison when no
            // enabled detector could match a zero prefix.
            let zero = self.skip_zero_blocks
                && at_block
                && data.get(rel..rel + 8).is_some_and(|z| z == [0u8; 8]);
            if !zero && self.may_start(data, rel, at_block) {
                return Next::At(c);
            }
            if c % 65_536 < cx.step {
                if yield_periodic {
                    return Next::Periodic(c);
                }
                if stop.load(Ordering::Relaxed) {
                    return Next::End(c);
                }
            }
            c += cx.step;
        }
        Next::End(c)
    }
}

/// A set of bytes, searched with `memchr` when it is small.
#[derive(Clone)]
enum ByteSet {
    Empty,
    One(u8),
    Two(u8, u8),
    Three(u8, u8, u8),
    Many(Box<[bool; 256]>),
}

impl ByteSet {
    fn new(hot: &[bool; 256]) -> Self {
        let members: Vec<u8> = (0..=255u8).filter(|&b| hot[usize::from(b)]).collect();
        match members[..] {
            [] => ByteSet::Empty,
            [a] => ByteSet::One(a),
            [a, b] => ByteSet::Two(a, b),
            [a, b, c] => ByteSet::Three(a, b, c),
            _ => ByteSet::Many(Box::new(*hot)),
        }
    }

    #[inline]
    fn find(&self, hay: &[u8]) -> Option<usize> {
        match self {
            ByteSet::Empty => None,
            ByteSet::One(a) => memchr::memchr(*a, hay),
            ByteSet::Two(a, b) => memchr::memchr2(*a, *b, hay),
            ByteSet::Three(a, b, c) => memchr::memchr3(*a, *b, *c, hay),
            ByteSet::Many(t) => hay.iter().position(|&b| t[usize::from(b)]),
        }
    }
}

/// Finds the next position whose bytes could start a signature in an
/// unaligned scan: the first byte is a lead byte, or the byte at a detector's
/// lead offset is one of its lead bytes.
#[derive(Clone)]
struct ColdSkipper {
    first: ByteSet,
    at: Vec<(usize, ByteSet)>,
}

impl ColdSkipper {
    fn new(hot_first: &[bool; 256], hot_at: &[(usize, [bool; 256])]) -> Self {
        ColdSkipper {
            first: ByteSet::new(hot_first),
            at: hot_at.iter().map(|(o, h)| (*o, ByteSet::new(h))).collect(),
        }
    }

    /// Returns the first position in `[from, to)` whose byte can start a
    /// signature (or `to`). A lead offset past the end of `data` counts as
    /// hot (the detector decides).
    fn skip(&self, data: &[u8], from: usize, to: usize) -> usize {
        let mut best = to;
        if let Some(i) = self.first.find(&data[from..best]) {
            best = from + i;
        }
        for (o, set) in &self.at {
            if best == from {
                break;
            }
            let lo = from + o;
            if lo >= data.len() {
                return from;
            }
            let hi = best + o;
            match set.find(&data[lo..hi.min(data.len())]) {
                Some(i) => best = from + i,
                None if hi > data.len() => best = data.len() - o,
                None => {}
            }
        }
        best
    }
}

#[allow(clippy::too_many_arguments)]
fn next_chunk_plan(
    mut cand: u64,
    end: u64,
    dev_len: u64,
    chunk_len: u64,
    block: u64,
    step: u64,
    unaligned: bool,
    skip_extents: Option<&ExtentIndex>,
    min_io_skip: u64,
) -> Option<(u64, u64, usize, usize)> {
    while cand < end {
        if let Some((_, se)) = skip_extents
            .and_then(|s| s.containing_range(cand))
            .filter(|&(_, se)| se.saturating_sub(cand) >= min_io_skip)
        {
            let jumped = if unaligned { se } else { align_up(se, block) };
            cand = jumped.max(cand + step).min(end);
            continue;
        }
        let chunk_start = cand;
        let mut chunk_end = chunk_start.saturating_add(chunk_len).min(end);
        // Only split the sequential read before a skipped extent when that extent is
        // large enough (`>= min_io_skip`) to justify a seek; shorter live extents inside
        // the chunk are read straight through sequentially and skipped in RAM by
        // `scan_chunk_data` (and `BlockSweepCollector::observe_run`).
        if let Some((ss, _)) = skip_extents
            .and_then(|s| s.next_range_of_min_len_before(chunk_start, chunk_end, min_io_skip))
            .filter(|&(ss, _)| ss > chunk_start && ss < chunk_end)
        {
            let cut = if unaligned { ss } else { ss - (ss % block) };
            if cut > chunk_start {
                chunk_end = cut;
            }
        }
        let main_len = (chunk_end - chunk_start) as usize;
        let want = if unaligned {
            align_up(main_len as u64 + PROBE_HEAD_LEN as u64, block).min(dev_len - chunk_start)
                as usize
        } else {
            align_up(main_len as u64, block).min(dev_len - chunk_start) as usize
        };
        return Some((chunk_start, chunk_end, main_len, want));
    }
    None
}

fn progress(summary: &CarveSummary) -> CarveProgress {
    CarveProgress {
        bytes_scanned: summary.bytes_scanned,
        total_bytes: summary.total_bytes,
        files_found: summary.files_found,
    }
}

/// Returns `true` for fatal device errors (disconnect, revocation, missing device,
/// permission loss) that must abort carving immediately rather than being zero-filled.
fn is_fatal_io_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(6 | 9 | 19)) {
        // ENXIO (6), EBADF (9), ENODEV (19)
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(21 | 433 | 1167)) {
        // ERROR_NOT_READY, ERROR_NO_SUCH_DEVICE, ERROR_DEVICE_NOT_CONNECTED
        return true;
    }
    false
}

/// Cap consecutive unreadable pieces inside a single chunk before zero-filling the
/// remainder of the failing span to prevent multi-minute timeout storms.
const MAX_CONSECUTIVE_BAD_PIECES: usize = 32;

/// [`read_chunk`] in [`PREFETCH_PIECE`] pieces, each first waiting (up to
/// [`PREFETCH_GATE_WAIT`]) while `gate` says a validator is reading the
/// device, so read-ahead and validation do not interleave seeks on a spinning
/// disk.
#[allow(clippy::too_many_arguments)]
fn read_chunk_gated(
    rd: &dyn ReadAt,
    offset: u64,
    buf: &mut [u8],
    main_len: usize,
    block: u64,
    stop: &AtomicBool,
    gate: &AtomicBool,
) -> io::Result<(usize, u64)> {
    let piece = (PREFETCH_PIECE as u64)
        .max(block)
        .next_multiple_of(block.max(1)) as usize;
    let mut done = 0usize;
    let mut bad = 0u64;
    while done < buf.len() {
        if gate.load(Ordering::Acquire) {
            let waited = Instant::now();
            while gate.load(Ordering::Acquire)
                && !stop.load(Ordering::Relaxed)
                && waited.elapsed() < PREFETCH_GATE_WAIT
            {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        let n = piece.min(buf.len() - done);
        let piece_main = main_len.saturating_sub(done).min(n);
        let (filled, unreadable) = read_chunk(
            rd,
            offset + done as u64,
            &mut buf[done..done + n],
            piece_main,
            block,
            stop,
        )?;
        bad += unreadable;
        if filled < n {
            return Ok((done + filled, bad));
        }
        done += n;
    }
    Ok((done, bad))
}

/// Reads a scan chunk. On a fatal device disconnect, returns `Err(e)` immediately.
/// On localized media errors, binary-subdivides down to block-sized pieces and
/// zero-fills unreadable pieces. Returns `(bytes_filled, unreadable_bytes_in_main_len)`.
fn read_chunk(
    rd: &dyn ReadAt,
    offset: u64,
    buf: &mut [u8],
    main_len: usize,
    block: u64,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<(usize, u64)> {
    match read_full_at(rd, offset, buf) {
        Ok(n) => return Ok((n, 0)),
        Err(e) if is_fatal_io_error(&e) => return Err(e),
        Err(_) => {}
    }
    let piece = block.clamp(512, 1 << 20) as usize;
    let mut filled = 0usize;
    let mut bad = 0u64;
    let mut consecutive_bad = 0usize;
    let mut eof_hit = false;

    #[allow(clippy::too_many_arguments)]
    fn subdivide(
        rd: &dyn ReadAt,
        base: u64,
        rel: usize,
        dst: &mut [u8],
        main_len: usize,
        piece: usize,
        already_failed: bool,
        stop: &std::sync::atomic::AtomicBool,
        filled: &mut usize,
        bad: &mut u64,
        consecutive_bad: &mut usize,
        eof_hit: &mut bool,
    ) -> io::Result<()> {
        if dst.is_empty() || *eof_hit || stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        if *consecutive_bad >= MAX_CONSECUTIVE_BAD_PIECES {
            dst.fill(0);
            if rel < main_len {
                *bad += dst.len().min(main_len - rel) as u64;
            }
            *filled = (*filled).max(rel + dst.len());
            return Ok(());
        }
        if !already_failed {
            match read_full_at(rd, base + rel as u64, dst) {
                Ok(got) => {
                    *consecutive_bad = 0;
                    *filled = (*filled).max(rel + got);
                    if got < dst.len() {
                        *eof_hit = true;
                    }
                    return Ok(());
                }
                Err(e) if is_fatal_io_error(&e) => return Err(e),
                Err(_) => {}
            }
        }
        if dst.len() <= piece {
            dst.fill(0);
            if rel < main_len {
                *bad += dst.len().min(main_len - rel) as u64;
            }
            *filled = (*filled).max(rel + dst.len());
            *consecutive_bad += 1;
            return Ok(());
        }
        let half = ((dst.len() / 2) / piece).max(1) * piece;
        let split = half.min(dst.len() - 1);
        let (left, right) = dst.split_at_mut(split);
        subdivide(
            rd,
            base,
            rel,
            left,
            main_len,
            piece,
            false,
            stop,
            filled,
            bad,
            consecutive_bad,
            eof_hit,
        )?;
        subdivide(
            rd,
            base,
            rel + split,
            right,
            main_len,
            piece,
            false,
            stop,
            filled,
            bad,
            consecutive_bad,
            eof_hit,
        )
    }

    subdivide(
        rd,
        offset,
        0,
        buf,
        main_len,
        piece,
        true,
        stop,
        &mut filled,
        &mut bad,
        &mut consecutive_bad,
        &mut eof_hit,
    )?;
    Ok((filled, bad))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_peek::tests::build_zip;
    use crate::bmff::{bx, full};
    use crate::custom_rules::CustomRule;
    use crate::dedup::ExtentRange;
    use crate::types::FileCategory;
    use std::sync::Arc;

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed | 1;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    /// Noise with ZIPs, MP4s and SQLite headers at aligned and unaligned
    /// offsets, including some straddling chunk boundaries.
    fn sample_disk(seed: u64, len: usize) -> Vec<u8> {
        let mut next = rng(seed);
        let mut d: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let zip = build_zip(&[("a.txt", &[b'a'; 3000], false), ("b/", b"", false)]);
        let mut mp4 = bx(b"ftyp", b"isom\0\0\0\0isommp41");
        mp4.extend(bx(b"moov", &full(b"mvhd", 0, &[0u8; 96])));
        mp4.extend(bx(b"mdat", &[7u8; 5000]));
        let mut at = 1000usize;
        let mut k = 0;
        while at + 20_000 < len {
            let payload: &[u8] = if k % 2 == 0 { &zip } else { &mp4 };
            d[at..at + payload.len()].copy_from_slice(payload);
            k += 1;
            at += payload.len() + (next() % 40_000) as usize;
            if k % 3 == 0 {
                at = at.next_multiple_of(4096);
            }
        }
        // Zero runs (TRIMmed blocks) and dense false-positive lead bytes.
        d[200_000..260_000].fill(0);
        for b in d[300_000..340_000].iter_mut().step_by(3) {
            *b = 0xFF;
        }
        d
    }

    fn run(
        carver: &Carver,
        data: &[u8],
        config: &CarveConfig,
        mode: u8,
    ) -> Vec<(u64, u64, &'static str, bool)> {
        let mut out = Vec::new();
        let mut chunks = Vec::new();
        let hit = |h: CarvedFile| out.push((h.offset, h.size, h.extension, h.size_validated));
        match mode {
            0 => carver.carve_stream(data, config, hit, |_| {}).unwrap(),
            1 => carver
                .carve_stream_pipelined(data, config, hit, |_| {})
                .unwrap(),
            _ => carver
                .carve_stream_observed_pipelined(
                    data,
                    config,
                    hit,
                    |_| {},
                    |o, b| chunks.push((o, b.len())),
                )
                .unwrap(),
        };
        if mode == 2 {
            assert!(
                chunks.windows(2).all(|w| w[0].0 + w[0].1 as u64 <= w[1].0),
                "ascending chunks"
            );
        }
        out
    }

    #[test]
    fn parallel_candidate_discovery_matches_sequential() {
        let data = sample_disk(7, 3 << 20);
        let sequential = Carver::new().with_scan_threads(1);
        let mut parallel = Carver::new().with_scan_threads(4);
        parallel.min_parallel_positions = 64;
        let skip = ExtentIndex::new([
            ExtentRange::new(500_000, 70_000),
            ExtentRange::new(1_200_123, 9),
            ExtentRange::new(2_000_000, 300_000),
        ]);
        for unaligned in [true, false] {
            for skip_extents in [None, Some(Arc::new(skip.clone()))] {
                let config = CarveConfig {
                    scan_unaligned: unaligned,
                    block_size: if unaligned { 4096 } else { 512 },
                    read_chunk_size: 256 * 1024,
                    skip_extents: skip_extents.clone(),
                    min_io_skip_bytes: 100_000,
                    ..CarveConfig::default()
                };
                let expected = run(&sequential, &data, &config, 0);
                assert!(expected.len() > 20, "{unaligned}: {}", expected.len());
                for mode in 0..3 {
                    assert_eq!(
                        run(&parallel, &data, &config, mode),
                        expected,
                        "unaligned={unaligned} skip={} mode={mode}",
                        skip_extents.is_some()
                    );
                }
                assert_eq!(run(&sequential, &data, &config, 1), expected);
            }
        }
    }

    /// The former per-byte implementation, as a reference.
    fn skip_cold_reference(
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

    #[test]
    fn cold_skipper_matches_reference() {
        let mut next = rng(99);
        for round in 0..300 {
            let mut hot_first = [false; 256];
            let firsts = [0, 1, 2, 3, 9][round % 5];
            for _ in 0..firsts {
                hot_first[(next() % 256) as usize] = true;
            }
            let hot_at: Vec<(usize, [bool; 256])> = (0..round % 3)
                .map(|_| {
                    let mut h = [false; 256];
                    for _ in 0..1 + next() % 6 {
                        h[(next() % 256) as usize] = true;
                    }
                    ((next() % 300) as usize, h)
                })
                .collect();
            let len = 1 + (next() % 2000) as usize;
            let data: Vec<u8> = (0..len).map(|_| (next() % 64) as u8 * 4).collect();
            let from = (next() as usize) % len;
            let to = from + (next() as usize) % (len - from + 1);
            let skipper = ColdSkipper::new(&hot_first, &hot_at);
            assert_eq!(
                skipper.skip(&data, from, to),
                skip_cold_reference(&data, from, to, &hot_first, &hot_at),
                "round {round}"
            );
        }
    }

    fn rule(header_hex: &str, header_offset: u64) -> CustomRule {
        CustomRule {
            name: "r".into(),
            extension: "rr".into(),
            category: FileCategory::Document,
            mime_type: String::new(),
            header_hex: header_hex.into(),
            header_offset,
            footer_hex: None,
            max_size: 4096,
            min_size: 0,
            prefer_over_builtin: false,
        }
    }

    #[test]
    fn zero_block_skip_survives_rules_that_cannot_match_zeros() {
        let carver = Carver::new();
        let with = |rules: &[CustomRule]| {
            let config = CarveConfig {
                custom_rules: rules.iter().map(|r| r.compile().unwrap()).collect(),
                ..CarveConfig::default()
            };
            carver.build_dispatch(&config).skip_zero_blocks
        };
        assert!(with(&[]));
        assert!(with(&[rule("AB CD", 0)]));
        assert!(with(&[rule("00 00 7F", 5)]), "a non-zero byte at 7");
        assert!(!with(&[rule("00 00 00", 0)]));
        assert!(!with(&[rule("AB", 8)]), "header past the zero prefix");
        assert!(
            !with(&[rule("?? 00 ?? 42", 6)]),
            "only zeros or wildcards before 8"
        );
        // Rules in disabled categories do not count.
        let mut disabled = rule("00", 0);
        disabled.category = FileCategory::Text;
        assert!(with(&[disabled]));

        // Hits of a rule that cannot match zeros are still found.
        let mut data = vec![0u8; 64 * 1024];
        data[8192..8194].copy_from_slice(&[0xAB, 0xCD]);
        let config = CarveConfig {
            custom_rules: vec![rule("AB CD", 0).compile().unwrap()],
            ..CarveConfig::default()
        };
        let hits = carver.carve(data.as_slice(), &config).unwrap();
        assert_eq!(
            hits.iter().map(|h| h.offset).collect::<Vec<_>>(),
            vec![8192]
        );
    }

    /// Fails reads of `[bad, bad + len)` with a fatal (disconnect) error.
    struct Disconnecting<'a> {
        data: &'a [u8],
        bad: std::ops::Range<u64>,
    }

    impl ReadAt for Disconnecting<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if offset < self.bad.end && offset + buf.len() as u64 > self.bad.start {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            self.data.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn pipelined_scan_reports_a_fatal_error_in_a_skipped_prefetch() {
        // A 300 KiB ZIP at 0 is validated and skipped, so the prefetched second
        // chunk is never used; the device disconnected while reading it.
        let chunk = 64 * 1024;
        let mut data = vec![0u8; 1 << 20];
        let zip = build_zip(&[("big.bin", &vec![b'z'; 300 * 1024], false)]);
        data[..zip.len()].copy_from_slice(&zip);
        let dev = Disconnecting {
            data: &data,
            bad: chunk as u64..2 * chunk as u64,
        };
        let config = CarveConfig {
            read_chunk_size: chunk,
            ..CarveConfig::default()
        };
        let mut hits = Vec::new();
        let err = Carver::new()
            .carve_stream_pipelined(&dev, &config, |h| hits.push(h.offset), |_| {})
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(hits, vec![0]);
    }

    /// A ZIP of one stored member whose sizes are only in a data descriptor,
    /// so validating it searches the whole member for the descriptor.
    fn descriptor_zip(len: usize) -> Vec<u8> {
        let body = vec![b'z'; len];
        let crc = crate::crc::crc32(&body);
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04\x14\x00\x08\x00\x00\x00\x00\x00\x21\x00");
        z.extend_from_slice(&[0u8; 12]);
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"a.bin");
        z.extend_from_slice(&body);
        z.extend_from_slice(b"PK\x07\x08");
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(len as u32).to_le_bytes());
        z.extend_from_slice(&(len as u32).to_le_bytes());
        let cd = z.len() as u32;
        z.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x08\x00\x00\x00\x00\x00\x21\x00");
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(len as u32).to_le_bytes());
        z.extend_from_slice(&(len as u32).to_le_bytes());
        z.extend_from_slice(&5u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 16]);
        z.extend_from_slice(b"a.bin");
        let cd_len = z.len() as u32 - cd;
        z.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
        z.extend_from_slice(&cd_len.to_le_bytes());
        z.extend_from_slice(&cd.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn validated_hits_do_not_drain_the_search_budget() {
        // 72 MiB of 1 MiB descriptor ZIPs: validating them searches 72 MiB,
        // more than the run's budget (32 MiB plus half of each later chunk).
        // Their regions are skipped, so the searches are refunded and every
        // ZIP is still found.
        let zip = descriptor_zip((1 << 20) - 200);
        let slot = 1usize << 20;
        let n = 72;
        let mut data = vec![0u8; n * slot];
        for i in 0..n {
            data[i * slot..i * slot + zip.len()].copy_from_slice(&zip);
        }
        let hits = Carver::new()
            .carve(data.as_slice(), &CarveConfig::default())
            .unwrap();
        assert_eq!(hits.len(), n);
        assert!(
            hits.iter()
                .all(|h| h.size_validated && h.size == zip.len() as u64)
        );
    }
}
