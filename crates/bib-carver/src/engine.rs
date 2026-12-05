//! The single-pass scanning engine.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

/// Emit mid-chunk progress when validators keep a single read chunk busy longer than this.
const MID_CHUNK_PROGRESS: Duration = Duration::from_millis(500);
/// Lookahead slice length passed to `Detector::probe` (covers TAR's `ustar` magic at 257..262).
const PROBE_HEAD_LEN: usize = 264;

use crate::config::CarveConfig;
use crate::dedup::ExtentIndex;
use crate::reader::{ReadAt, read_full_at};
use crate::signatures::{Detector, HEAD_LEN, Lead, registry};
use crate::source::{Src, SrcEnv, Window, search_budget_for};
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
                    fast_skip &= aligned_only_det;
                }
            }
        }
        let max_sizes: Vec<u64> = dets.iter().map(|d| d.max_size(config)).collect();
        // No built-in signature can match a block whose first 8 bytes are all zero
        // (ISOBMFF requires `ftyp` at bytes 4..8, and every other built-in rejects 0x00).
        let skip_zero_blocks = config.custom_rules.is_empty();
        Dispatch {
            dets,
            table,
            unaligned_table,
            hot_first,
            hot_at,
            fast_skip,
            max_sizes,
            skip_zero_blocks,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_chunk_data<H, P>(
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
        let mut detect_calls = 0u32;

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
            if dispatch.fast_skip && !c.is_multiple_of(block) {
                let stop_at = align_up(c, block).min(chunk_end) - chunk_start;
                let stop_at = (stop_at as usize).min(data.len());
                let skipped = skip_cold(data, rel, stop_at, &dispatch.hot_first, &dispatch.hot_at);
                if skipped > rel {
                    c = chunk_start + skipped as u64;
                    continue;
                }
            }
            let at_block = !unaligned || c.is_multiple_of(block);
            // Fast path: skip zeroed/TRIMmed blocks in a single 8-byte comparison when
            // no custom rule could match a zero prefix.
            if dispatch.skip_zero_blocks
                && at_block
                && data.get(rel..rel + 8).is_some_and(|z| z == [0u8; 8])
            {
                if c % 65_536 < step && config.is_stop_requested() {
                    summary.cancelled = true;
                    summary.bytes_scanned = c.min(end) - start;
                    return (c, true);
                }
                c += step;
                continue;
            }
            let probe_head = &data[rel..(rel + PROBE_HEAD_LEN).min(data.len())];
            let head = &data[rel..(rel + HEAD_LEN).min(data.len())];
            let mut next = c + step;
            let mut ran_detector = false;
            let bucket = if at_block {
                &dispatch.table[usize::from(head[0])]
            } else {
                &dispatch.unaligned_table[usize::from(head[0])]
            };
            for &di in bucket {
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

            let (c, stopped) = Self::scan_chunk_data(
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
        let tail_extra = align_up(PROBE_HEAD_LEN as u64, block) as usize;
        let buf_cap = chunk_len as usize + tail_extra;
        let adapter = DynReader(reader);
        let rd: &dyn ReadAt = &adapter;
        let mut window = Window::new();
        let search_budget = AtomicU64::new(search_budget_for(total));
        let env = SrcEnv {
            reader: rd,
            dev_len,
            stop: &config.stop_flag,
            block_size: block,
            search_budget: &search_budget,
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

            scope.spawn(move || {
                let r_adapter = DynReader(reader);
                let r_rd: &dyn ReadAt = &r_adapter;
                while let Ok(mut req) = req_rx.recv() {
                    let result = read_chunk(
                        r_rd,
                        req.chunk_start,
                        &mut req.buf[..req.want],
                        req.main_len,
                        block,
                        stop_flag,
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
                let done = if inflight == Some(chunk_start) {
                    inflight = None;
                    match done_rx.recv() {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                } else {
                    if inflight.take().is_some() {
                        let stale = done_rx.recv().ok();
                        if let Some(d) = stale {
                            spare_buf = Some(d.buf);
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
                        break;
                    }
                    match done_rx.recv() {
                        Ok(d) => d,
                        Err(_) => break,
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

                let (c, stopped) = Self::scan_chunk_data(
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

struct Dispatch<'a> {
    dets: Vec<&'a dyn Detector>,
    table: Vec<Vec<usize>>,
    unaligned_table: Vec<Vec<usize>>,
    hot_first: [bool; 256],
    hot_at: Vec<(usize, [bool; 256])>,
    fast_skip: bool,
    max_sizes: Vec<u64>,
    skip_zero_blocks: bool,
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
