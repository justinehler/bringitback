//! Read-only disk imaging with multi-pass, `ddrescue`-style bad-sector recovery.
//!
//! [`DiskImager`] copies any [`BlockDevice`] to a raw image. The image always keeps the
//! exact geometry of the source: unreadable bytes stay zero, so recovery can continue on
//! the copy instead of a failing drive.
//!
//! # Rescue strategy
//!
//! [`DiskImager::rescue`] (used by [`DiskImager::image_to_path`]) follows the strategy of
//! GNU `ddrescue`, tracking every byte of the source in an [`ImagingMap`]:
//!
//! 1. **Copying** ([`ImagingPhase::Copying`]): large reads ([`ImagingOptions::chunk_size`]).
//!    A failing chunk is marked [`BlockStatus::NonTrimmed`] and the imager *skips ahead*
//!    (doubling from [`ImagingOptions::min_skip_size`] up to
//!    [`ImagingOptions::skip_size`]), so the healthy parts of a dying disk are rescued
//!    before it gets worse. Pass 1 runs forward, pass 2 backward over the skipped areas
//!    (still skipping), pass 3 forward without skipping.
//! 2. **Trimming** ([`ImagingPhase::Trimming`]): each non-trimmed area is read sector by
//!    sector from its leading edge forward and from its trailing edge backward until a
//!    sector fails. The failing edge sectors become [`BlockStatus::BadSector`] and the
//!    untouched interior [`BlockStatus::NonSplit`].
//! 3. **Splitting** ([`ImagingPhase::Splitting`]): non-split areas are read in halves,
//!    recursively, down to single sectors, so every readable sector between bad spots is
//!    rescued with few reads; single unreadable sectors become bad sectors.
//! 4. **Retrying** ([`ImagingPhase::Retrying`]): up to [`ImagingOptions::max_retries`]
//!    passes over the bad sectors, alternating direction.
//!
//! When [`ImagingOptions::mapfile_path`] is set, the map is checkpointed periodically
//! (after syncing the image) and at the end, and an existing map there resumes the job
//! where it stopped, even after a crash. Maps are written as GNU `ddrescue` mapfiles
//! (interoperable with `ddrescue` itself) or as JSON when the path ends in `.json`.
//!
//! [`DiskImager::image_to_writer`] keeps the older single-pass streaming mode for
//! destinations that cannot seek.
//!
//! The source is only ever read. A fresh destination is created with `create_new` unless
//! [`ImagingOptions::overwrite`] is set, so an existing file (or device node) is never
//! clobbered by accident; resuming reopens the existing image without truncating it.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::device::{is_fatal_device_error, BlockDevice};
use crate::{invalid_input, Result};

/// A run of unreadable bytes on the source device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadRange {
    /// Byte offset on the source.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

// ------------------------------------------------------------------ map

/// State of a range of the source in an [`ImagingMap`] (the GNU `ddrescue` block
/// statuses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockStatus {
    /// Not read yet (`?`).
    NonTried,
    /// A large read failed; the edges have not been trimmed yet (`*`).
    NonTrimmed,
    /// Edges trimmed; the interior has not been split yet (`/`).
    NonSplit,
    /// A single sector that could not be read (`-`).
    BadSector,
    /// Read and written to the image (`+`).
    Finished,
}

impl BlockStatus {
    /// Every status, in `ddrescue` order.
    pub const ALL: [BlockStatus; 5] = [
        BlockStatus::NonTried,
        BlockStatus::NonTrimmed,
        BlockStatus::NonSplit,
        BlockStatus::BadSector,
        BlockStatus::Finished,
    ];

    /// The status character of a `ddrescue` mapfile.
    pub fn ddrescue_char(self) -> char {
        match self {
            BlockStatus::NonTried => '?',
            BlockStatus::NonTrimmed => '*',
            BlockStatus::NonSplit => '/',
            BlockStatus::BadSector => '-',
            BlockStatus::Finished => '+',
        }
    }

    /// Parses a `ddrescue` mapfile status character.
    pub fn from_ddrescue_char(c: char) -> Option<Self> {
        Some(match c {
            '?' => BlockStatus::NonTried,
            '*' => BlockStatus::NonTrimmed,
            '/' => BlockStatus::NonSplit,
            '-' => BlockStatus::BadSector,
            '+' => BlockStatus::Finished,
            _ => return None,
        })
    }

    /// `true` for bytes that were tried and could not be read (yet).
    pub fn is_unreadable(self) -> bool {
        matches!(
            self,
            BlockStatus::NonTrimmed | BlockStatus::NonSplit | BlockStatus::BadSector
        )
    }

    fn index(self) -> usize {
        match self {
            BlockStatus::NonTried => 0,
            BlockStatus::NonTrimmed => 1,
            BlockStatus::NonSplit => 2,
            BlockStatus::BadSector => 3,
            BlockStatus::Finished => 4,
        }
    }
}

/// Phase of a rescue run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImagingPhase {
    /// Large forward/backward reads with skip-ahead.
    #[default]
    Copying,
    /// Sector-by-sector reads of the edges of failed areas.
    Trimming,
    /// Binary splitting of the interior of failed areas.
    Splitting,
    /// Retry passes over bad sectors.
    Retrying,
    /// Every phase has run.
    Finished,
}

impl ImagingPhase {
    /// The `current_status` character of a `ddrescue` mapfile.
    pub fn ddrescue_char(self) -> char {
        match self {
            ImagingPhase::Copying => '?',
            ImagingPhase::Trimming => '*',
            ImagingPhase::Splitting => '/',
            ImagingPhase::Retrying => '-',
            ImagingPhase::Finished => '+',
        }
    }

    /// Parses a `ddrescue` `current_status` character. `ddrescue`'s fill (`F`) and
    /// generate (`G`) modes resume as [`ImagingPhase::Copying`].
    pub fn from_ddrescue_char(c: char) -> Option<Self> {
        Some(match c {
            '?' | 'F' | 'G' => ImagingPhase::Copying,
            '*' => ImagingPhase::Trimming,
            '/' => ImagingPhase::Splitting,
            '-' => ImagingPhase::Retrying,
            '+' => ImagingPhase::Finished,
            _ => return None,
        })
    }

    fn label(self) -> &'static str {
        match self {
            ImagingPhase::Copying => "Copying non-tried blocks",
            ImagingPhase::Trimming => "Trimming non-trimmed blocks",
            ImagingPhase::Splitting => "Splitting non-split blocks",
            ImagingPhase::Retrying => "Retrying bad sectors",
            ImagingPhase::Finished => "Finished",
        }
    }
}

/// One contiguous range of an [`ImagingMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapBlock {
    /// Byte offset on the source.
    pub pos: u64,
    /// Length in bytes.
    pub size: u64,
    /// State of the range.
    pub status: BlockStatus,
}

impl MapBlock {
    /// One past the last byte.
    pub fn end(&self) -> u64 {
        self.pos.saturating_add(self.size)
    }
}

/// Serialized form of an [`ImagingMap`] (validated on load).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MapJson {
    format: String,
    size: u64,
    #[serde(default)]
    current_pos: u64,
    #[serde(default)]
    phase: ImagingPhase,
    #[serde(default)]
    pass: u32,
    blocks: Vec<MapBlock>,
}

const MAP_JSON_FORMAT: &str = "bringitback-imaging-map/1";

/// Alias for [`ImagingMap`], matching GNU `ddrescue` mapfile terminology.
pub type Mapfile = ImagingMap;

/// Alias for [`ImagingReport`], used as the summary returned by targeted re-imaging
/// operations such as [`DiskImager::retry_ranges`].
pub type ImagingStats = ImagingReport;

/// Health summary of a file's byte extents against an [`ImagingMap`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MapfileFileHealth {
    /// Total distinct bytes covered by the file's extents (clamped to the map size).
    pub total_bytes: u64,
    /// Bytes marked [`BlockStatus::Finished`].
    pub finished_bytes: u64,
    /// Bytes marked unreadable ([`BlockStatus::NonTrimmed`], [`BlockStatus::NonSplit`],
    /// or [`BlockStatus::BadSector`]).
    pub bad_bytes: u64,
    /// Bytes still [`BlockStatus::NonTried`].
    pub non_tried_bytes: u64,
    /// Estimated number of sectors affected by non-finished ranges.
    pub bad_sector_count: u64,
    /// Merged non-finished `(offset, len)` byte intervals intersecting the file's extents.
    pub bad_ranges: Vec<(u64, u64)>,
    /// `true` when every byte of the file's extents is [`BlockStatus::Finished`].
    pub is_clean: bool,
}

/// Alert raised by [`LatencyTracker`] when drive read latency abruptly degrades
/// ("latency cliff"), indicating thermal throttling, head degradation, or severe media
/// damage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyCliffAlert {
    /// Healthy baseline median read latency in milliseconds before the cliff.
    pub baseline_p50_ms: u64,
    /// Recent 99th-percentile read latency in milliseconds.
    pub recent_p99_ms: u64,
    /// Number of consecutive slow reads observed.
    pub consecutive_slow: u32,
    /// Human-readable recommendation for the operator.
    pub recommendation: String,
}

/// Sliding-window read latency monitor and latency-cliff detector.
///
/// Reusable by both [`DiskImager`] and pre-scan triage logic to catch drives whose read
/// latency abruptly degrades from a healthy baseline (e.g. `p50 < 50 ms`) into sustained
/// multi-second stalls (`>= 5` consecutive slow reads `> 1500 ms` or `> 20x` baseline, or
/// sustained `p99 > 2000 ms`).
#[derive(Debug, Clone)]
pub struct LatencyTracker {
    window: VecDeque<u64>,
    window_size: usize,
    baseline_p50: Option<u64>,
    baseline_fast_ms: u64,
    slow_abs_ms: u64,
    slow_multiplier: u64,
    consecutive_trigger: u32,
    sustained_p99_ms: u64,
    min_samples: usize,
    consecutive_slow: u32,
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyTracker {
    /// Creates a tracker with production defaults: 64-sample window, fast baseline
    /// `< 50 ms`, slow read `> 1500 ms` or `> 20x` baseline for `>= 5` consecutive reads,
    /// or sustained `p99 > 2000 ms`.
    pub fn new() -> Self {
        Self::with_thresholds(64, 50, 1500, 20, 5, 2000)
    }

    /// Creates a tracker with explicit detection thresholds.
    pub fn with_thresholds(
        window_size: usize,
        baseline_fast_ms: u64,
        slow_abs_ms: u64,
        slow_multiplier: u64,
        consecutive_trigger: u32,
        sustained_p99_ms: u64,
    ) -> Self {
        let window_size = window_size.max(8);
        Self {
            window: VecDeque::with_capacity(window_size),
            window_size,
            baseline_p50: None,
            baseline_fast_ms,
            slow_abs_ms,
            slow_multiplier: slow_multiplier.max(2),
            consecutive_trigger: consecutive_trigger.max(1),
            sustained_p99_ms,
            min_samples: 8.min(window_size),
            consecutive_slow: 0,
        }
    }

    /// Records one completed read duration in milliseconds and returns an alert if a
    /// latency cliff is active.
    pub fn record(&mut self, duration_ms: u64) -> Option<LatencyCliffAlert> {
        let is_slow = self.is_slow_sample(duration_ms);
        if is_slow {
            self.consecutive_slow = self.consecutive_slow.saturating_add(1);
        } else {
            self.consecutive_slow = 0;
        }
        if self.window.len() >= self.window_size {
            self.window.pop_front();
        }
        self.window.push_back(duration_ms);
        // Establish or refresh healthy baseline only when not inside a slow streak.
        if self.consecutive_slow == 0 && self.window.len() >= self.min_samples {
            let p50 = self.p50_ms();
            if self.baseline_p50.is_none() || p50 < self.baseline_fast_ms {
                self.baseline_p50 = Some(p50);
            }
        }
        self.check_cliff()
    }

    fn is_slow_sample(&self, duration_ms: u64) -> bool {
        if duration_ms > self.slow_abs_ms {
            return true;
        }
        if let Some(base) = self.baseline_p50 {
            if base < self.baseline_fast_ms {
                let rel_threshold = base.max(5).saturating_mul(self.slow_multiplier);
                if duration_ms > rel_threshold {
                    return true;
                }
            }
        }
        false
    }

    fn percentile(&self, pct: usize) -> u64 {
        if self.window.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u64> = self.window.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len().saturating_sub(1)) * pct) / 100;
        sorted.get(idx).copied().unwrap_or(0)
    }

    /// Current median (p50) latency across the sliding window, in milliseconds.
    pub fn p50_ms(&self) -> u64 {
        self.percentile(50)
    }

    /// Current 99th-percentile (p99) latency across the sliding window, in milliseconds.
    pub fn p99_ms(&self) -> u64 {
        self.percentile(99)
    }

    /// Healthy baseline p50 latency recorded before any slow streak, in milliseconds.
    pub fn baseline_p50_ms(&self) -> u64 {
        self.baseline_p50.unwrap_or_else(|| self.p50_ms())
    }

    /// Number of consecutive slow reads currently observed.
    pub fn consecutive_slow(&self) -> u32 {
        self.consecutive_slow
    }

    /// Number of read samples currently held in the sliding window.
    pub fn sample_count(&self) -> usize {
        self.window.len()
    }

    /// Evaluates whether the current window exhibits a latency cliff.
    pub fn check_cliff(&self) -> Option<LatencyCliffAlert> {
        let recent_p99_ms = self.p99_ms();
        let baseline_p50_ms = self.baseline_p50_ms();

        let abrupt_jump = self.baseline_p50.is_some_and(|b| b < self.baseline_fast_ms)
            && self.consecutive_slow >= self.consecutive_trigger;
        let sustained_high = self.window.len() >= self.min_samples
            && recent_p99_ms > self.sustained_p99_ms
            && self
                .window
                .iter()
                .filter(|&&ms| ms > self.sustained_p99_ms)
                .count()
                >= 3;

        if abrupt_jump || sustained_high {
            let recommendation = if abrupt_jump {
                format!(
                    "Read latency jumped from {baseline_p50_ms} ms baseline to {recent_p99_ms} ms \
                     p99 ({} consecutive slow reads). Pause imaging to let the drive cool or \
                     inspect SMART/cables, then resume from the mapfile.",
                    self.consecutive_slow
                )
            } else {
                format!(
                    "Sustained high read latency ({recent_p99_ms} ms p99). Consider skipping \
                     this region, cooling the drive, or switching to reverse pass."
                )
            };
            Some(LatencyCliffAlert {
                baseline_p50_ms,
                recent_p99_ms,
                consecutive_slow: self.consecutive_slow,
                recommendation,
            })
        } else {
            None
        }
    }

    /// Clears all samples and resets the baseline and slow-read counter.
    pub fn reset(&mut self) {
        self.window.clear();
        self.baseline_p50 = None;
        self.consecutive_slow = 0;
    }
}

/// Which byte of the source is in which state: the resumable mapfile of a rescue.
///
/// Blocks are kept sorted, contiguous from `0` to [`ImagingMap::size`], and merged
/// (no two neighbors share a status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MapJson", into = "MapJson")]
pub struct ImagingMap {
    size: u64,
    current_pos: u64,
    phase: ImagingPhase,
    pass: u32,
    blocks: Vec<MapBlock>,
    totals: [u64; 5],
}

impl From<ImagingMap> for MapJson {
    fn from(m: ImagingMap) -> Self {
        MapJson {
            format: MAP_JSON_FORMAT.into(),
            size: m.size,
            current_pos: m.current_pos,
            phase: m.phase,
            pass: m.pass,
            blocks: m.blocks,
        }
    }
}

impl TryFrom<MapJson> for ImagingMap {
    type Error = std::io::Error;
    fn try_from(j: MapJson) -> Result<Self> {
        if j.format != MAP_JSON_FORMAT {
            return Err(invalid_input(format!(
                "unsupported imaging map format {:?}",
                j.format
            )));
        }
        let mut m = ImagingMap::from_blocks(j.size, j.blocks)?;
        m.set_current(j.current_pos.min(j.size), j.phase, j.pass);
        Ok(m)
    }
}

impl ImagingMap {
    /// A map of `size` bytes, all [`BlockStatus::NonTried`].
    pub fn new(size: u64) -> Self {
        let mut m = Self {
            size,
            current_pos: 0,
            phase: ImagingPhase::Copying,
            pass: 1,
            blocks: Vec::new(),
            totals: [0; 5],
        };
        if size > 0 {
            m.blocks.push(MapBlock {
                pos: 0,
                size,
                status: BlockStatus::NonTried,
            });
            m.totals[0] = size;
        }
        m
    }

    /// A map of `size` bytes from ascending, non-overlapping blocks; gaps are
    /// [`BlockStatus::NonTried`].
    pub fn from_blocks(size: u64, blocks: impl IntoIterator<Item = MapBlock>) -> Result<Self> {
        let mut m = Self::new(size);
        let mut prev_end = 0u64;
        for b in blocks {
            let end = b
                .pos
                .checked_add(b.size)
                .ok_or_else(|| invalid_input("map block overflows"))?;
            if b.pos < prev_end {
                return Err(invalid_input(format!(
                    "map blocks overlap or are out of order at 0x{:X}",
                    b.pos
                )));
            }
            if end > size {
                return Err(invalid_input(format!(
                    "map block 0x{:X}+0x{:X} ends past the map size 0x{size:X}",
                    b.pos, b.size
                )));
            }
            m.set_range(b.pos, b.size, b.status);
            prev_end = end;
        }
        Ok(m)
    }

    /// Size of the source in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Position of the last operation.
    pub fn current_pos(&self) -> u64 {
        self.current_pos
    }

    /// Phase of the last operation.
    pub fn phase(&self) -> ImagingPhase {
        self.phase
    }

    /// Pass number (1-based) within [`ImagingMap::phase`].
    pub fn pass(&self) -> u32 {
        self.pass
    }

    /// Records where the rescue is.
    pub fn set_current(&mut self, pos: u64, phase: ImagingPhase, pass: u32) {
        self.current_pos = pos;
        self.phase = phase;
        self.pass = pass.max(1);
    }

    /// The blocks, ascending and merged.
    pub fn blocks(&self) -> &[MapBlock] {
        &self.blocks
    }

    /// Total bytes in `status`.
    pub fn bytes(&self, status: BlockStatus) -> u64 {
        self.totals.get(status.index()).copied().unwrap_or(0)
    }

    /// Number of distinct areas in `status`.
    pub fn areas(&self, status: BlockStatus) -> u64 {
        self.blocks.iter().filter(|b| b.status == status).count() as u64
    }

    /// The blocks in `status`, as `(pos, end)`.
    pub fn ranges(&self, status: BlockStatus) -> Vec<(u64, u64)> {
        self.ranges_where(|s| s == status)
    }

    fn ranges_where(&self, pred: impl Fn(BlockStatus) -> bool) -> Vec<(u64, u64)> {
        self.blocks
            .iter()
            .filter(|b| pred(b.status))
            .map(|b| (b.pos, b.end()))
            .collect()
    }

    /// Status of byte `pos`, or `None` past the end.
    pub fn status_at(&self, pos: u64) -> Option<BlockStatus> {
        let i = self.blocks.partition_point(|b| b.end() <= pos);
        self.blocks
            .get(i)
            .filter(|b| b.pos <= pos && pos < b.end())
            .map(|b| b.status)
    }

    /// `true` when every byte was rescued.
    pub fn is_complete(&self) -> bool {
        self.bytes(BlockStatus::Finished) == self.size
    }

    /// Merged unreadable ranges (non-trimmed, non-split and bad sectors).
    pub fn unreadable_ranges(&self) -> Vec<BadRange> {
        let mut out: Vec<BadRange> = Vec::new();
        for (pos, end) in self.ranges_where(BlockStatus::is_unreadable) {
            match out.last_mut() {
                Some(last) if last.offset.saturating_add(last.len) == pos => {
                    last.len = last.len.saturating_add(end - pos);
                }
                _ => out.push(BadRange {
                    offset: pos,
                    len: end - pos,
                }),
            }
        }
        out
    }

    /// Returns all non-finished `(offset, len)` byte intervals intersecting
    /// `[offset, offset + len)` (clamped to the map size), merged where adjacent.
    pub fn bad_ranges_in(&self, offset: u64, len: u64) -> Vec<(u64, u64)> {
        let end = offset.saturating_add(len).min(self.size);
        if offset >= end {
            return Vec::new();
        }
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut i = self.blocks.partition_point(|b| b.end() <= offset);
        while let Some(b) = self.blocks.get(i) {
            if b.pos >= end {
                break;
            }
            if b.status != BlockStatus::Finished {
                let s = b.pos.max(offset);
                let e = b.end().min(end);
                if s < e {
                    match out.last_mut() {
                        Some((lo, l)) if lo.saturating_add(*l) == s => {
                            *l = l.saturating_add(e - s);
                        }
                        _ => out.push((s, e - s)),
                    }
                }
            }
            i += 1;
        }
        out
    }

    /// Computes a [`MapfileFileHealth`] summary over a file's `(offset, len)` byte
    /// extents using 512-byte sectors for `bad_sector_count`.
    pub fn file_health(&self, extents: &[(u64, u64)]) -> MapfileFileHealth {
        self.file_health_with_sector_size(extents, 512)
    }

    /// Like [`ImagingMap::file_health`], using an explicit `sector_size` for
    /// `bad_sector_count`.
    pub fn file_health_with_sector_size(
        &self,
        extents: &[(u64, u64)],
        sector_size: u64,
    ) -> MapfileFileHealth {
        let sector = sector_size.max(1);
        let merged = normalize_ranges(extents, self.size);
        let mut health = MapfileFileHealth::default();
        for (start, end) in merged {
            health.total_bytes = health.total_bytes.saturating_add(end - start);
            let mut i = self.blocks.partition_point(|b| b.end() <= start);
            while let Some(b) = self.blocks.get(i) {
                if b.pos >= end {
                    break;
                }
                let s = b.pos.max(start);
                let e = b.end().min(end);
                if s < e {
                    let n = e - s;
                    match b.status {
                        BlockStatus::Finished => {
                            health.finished_bytes = health.finished_bytes.saturating_add(n);
                        }
                        BlockStatus::NonTried => {
                            health.non_tried_bytes = health.non_tried_bytes.saturating_add(n);
                            push_merged_range(&mut health.bad_ranges, s, n);
                        }
                        BlockStatus::NonTrimmed
                        | BlockStatus::NonSplit
                        | BlockStatus::BadSector => {
                            health.bad_bytes = health.bad_bytes.saturating_add(n);
                            push_merged_range(&mut health.bad_ranges, s, n);
                        }
                    }
                }
                i += 1;
            }
        }
        health.bad_sector_count = health
            .bad_ranges
            .iter()
            .map(|&(_, len)| len.div_ceil(sector))
            .fold(0u64, u64::saturating_add);
        health.is_clean = health.bad_bytes == 0 && health.non_tried_bytes == 0;
        health
    }

    /// Emits a valid GNU `ddrescue -m` domain mapfile covering `[0, total_size)` where
    /// only `ranges` (`(offset, len)`) are marked `+` (in-domain) and everything else is
    /// `?` (out-of-domain).
    pub fn export_domain_map(&self, ranges: &[(u64, u64)], total_size: u64) -> String {
        let mut domain = ImagingMap::new(total_size);
        for &(offset, len) in ranges {
            domain.set_range(offset, len, BlockStatus::Finished);
        }
        domain.set_current(0, ImagingPhase::Finished, 1);
        domain.to_ddrescue()
    }

    /// Sets `[pos, pos + len)` (clamped to the map) to `status`.
    pub fn set_range(&mut self, pos: u64, len: u64, status: BlockStatus) {
        let end = pos.saturating_add(len).min(self.size);
        if pos >= end {
            return;
        }
        let first = self.blocks.partition_point(|b| b.end() <= pos);
        let mut last = first;
        let mut replacement: Vec<MapBlock> = Vec::with_capacity(3);
        while let Some(b) = self.blocks.get(last).copied() {
            if b.pos >= end {
                break;
            }
            let ov_start = b.pos.max(pos);
            let ov_end = b.end().min(end);
            if let Some(t) = self.totals.get_mut(b.status.index()) {
                *t = t.saturating_sub(ov_end - ov_start);
            }
            if b.pos < pos {
                replacement.push(MapBlock {
                    pos: b.pos,
                    size: pos - b.pos,
                    status: b.status,
                });
            }
            if replacement.last().is_none_or(|r| r.end() <= pos) {
                replacement.push(MapBlock {
                    pos,
                    size: end - pos,
                    status,
                });
            }
            if b.end() > end {
                replacement.push(MapBlock {
                    pos: end,
                    size: b.end() - end,
                    status: b.status,
                });
            }
            last += 1;
        }
        if let Some(t) = self.totals.get_mut(status.index()) {
            *t = t.saturating_add(end - pos);
        }
        let inserted = replacement.len();
        self.blocks.splice(first..last, replacement);
        // Merge with equal neighbors around the replaced window.
        let lo = first.saturating_sub(1);
        let mut hi = (first + inserted).min(self.blocks.len().saturating_sub(1));
        let mut i = lo;
        while i < hi {
            let (Some(a), Some(b)) = (self.blocks.get(i).copied(), self.blocks.get(i + 1).copied())
            else {
                break;
            };
            if a.status == b.status {
                if let Some(x) = self.blocks.get_mut(i) {
                    x.size = x.size.saturating_add(b.size);
                }
                self.blocks.remove(i + 1);
                hi = hi.saturating_sub(1);
            } else {
                i += 1;
            }
        }
    }

    /// Makes the map cover exactly `len` bytes: a shorter map (for example a `ddrescue`
    /// mapfile of an interrupted first pass) is extended with non-tried bytes; a longer
    /// one is an error (it belongs to another source).
    pub fn fit_to(&mut self, len: u64) -> Result<()> {
        if self.size == len {
            return Ok(());
        }
        if self.size > len {
            return Err(invalid_input(format!(
                "the imaging map covers {} bytes but the source has {len}",
                self.size
            )));
        }
        let old = self.size;
        self.size = len;
        match self.blocks.last_mut() {
            Some(b) if b.status == BlockStatus::NonTried => b.size += len - old,
            _ => self.blocks.push(MapBlock {
                pos: old,
                size: len - old,
                status: BlockStatus::NonTried,
            }),
        }
        self.totals[0] = self.totals[0].saturating_add(len - old);
        Ok(())
    }

    // -------------------------------------------------------------- ddrescue format

    /// The map as a GNU `ddrescue` mapfile.
    pub fn to_ddrescue(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(160 + self.blocks.len() * 32);
        let _ = writeln!(
            s,
            "# Mapfile. Created by BringItBack {}",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(s, "# Command line: bringitback image");
        let _ = writeln!(s, "# {}", self.phase.label());
        let _ = writeln!(s, "# current_pos  current_status  current_pass");
        let _ = writeln!(
            s,
            "0x{:08X}     {}               {}",
            self.current_pos,
            self.phase.ddrescue_char(),
            self.pass.max(1)
        );
        let _ = writeln!(s, "#      pos        size  status");
        for b in &self.blocks {
            let _ = writeln!(
                s,
                "0x{:08X}  0x{:08X}  {}",
                b.pos,
                b.size,
                b.status.ddrescue_char()
            );
        }
        s
    }

    /// Parses a GNU `ddrescue` mapfile. The map covers up to the end of its last block;
    /// use [`ImagingMap::fit_to`] to match it to the source.
    pub fn parse_ddrescue(text: &str) -> Result<Self> {
        let mut header: Option<(u64, ImagingPhase, u32)> = None;
        let mut blocks = Vec::new();
        let mut size = 0u64;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || invalid_input(format!("ddrescue mapfile line {}: {line:?}", n + 1));
            let tok: Vec<&str> = line.split_whitespace().collect();
            if header.is_none() {
                let (pos, st, pass) = match tok.as_slice() {
                    [p, s] => (*p, *s, None),
                    [p, s, pass] => (*p, *s, Some(*pass)),
                    _ => return Err(bad()),
                };
                let pos = parse_num(pos).ok_or_else(bad)?;
                let phase = single_char(st)
                    .and_then(ImagingPhase::from_ddrescue_char)
                    .ok_or_else(bad)?;
                let pass = match pass {
                    Some(p) => u32::try_from(parse_num(p).ok_or_else(bad)?).map_err(|_| bad())?,
                    None => 1,
                };
                header = Some((pos, phase, pass));
                continue;
            }
            let [pos, len, st] = tok.as_slice() else {
                return Err(bad());
            };
            let pos = parse_num(pos).ok_or_else(bad)?;
            let len = parse_num(len).ok_or_else(bad)?;
            let status = single_char(st)
                .and_then(BlockStatus::from_ddrescue_char)
                .ok_or_else(bad)?;
            let end = pos.checked_add(len).ok_or_else(bad)?;
            size = size.max(end);
            if len > 0 {
                blocks.push(MapBlock {
                    pos,
                    size: len,
                    status,
                });
            }
        }
        let (pos, phase, pass) =
            header.ok_or_else(|| invalid_input("ddrescue mapfile has no status line"))?;
        let mut m = Self::from_blocks(size, blocks)?;
        m.set_current(pos.min(size), phase, pass);
        Ok(m)
    }

    /// The map as pretty JSON.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).map_err(std::io::Error::other)
    }

    /// Parses a JSON map.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|e| invalid_input(e.to_string()))
    }

    /// Saves the map atomically: JSON when `path` ends in `.json`, otherwise a GNU
    /// `ddrescue` mapfile.
    pub fn save(&self, path: &Path) -> Result<()> {
        let is_json = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let bytes = if is_json {
            self.to_json()?
        } else {
            self.to_ddrescue().into_bytes()
        };
        write_atomic(path, &bytes)
    }

    /// Loads a map saved by [`ImagingMap::save`] (or by `ddrescue`), detecting the
    /// format from the content. Rejects files larger than [`MAX_MAPFILE_BYTES`].
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read as _;

        let file = File::open(path)?;
        let meta = file.metadata()?;
        if meta.len() > MAX_MAPFILE_BYTES {
            return Err(invalid_input(format!(
                "imaging mapfile exceeds maximum size ({} bytes > {MAX_MAPFILE_BYTES} bytes)",
                meta.len()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_MAPFILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MAPFILE_BYTES {
            return Err(invalid_input(format!(
                "imaging mapfile exceeds maximum size ({MAX_MAPFILE_BYTES} bytes)"
            )));
        }
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
            Self::from_json(&bytes)
        } else {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| invalid_input("the mapfile is not valid UTF-8"))?;
            Self::parse_ddrescue(text)
        }
    }
}

/// Maximum size in bytes accepted by [`ImagingMap::load`] (256 MiB, aligned with
/// `bib-engine`'s `MAX_AUTO_DISCOVER_BYTES` so large failing-drive maps can still resume).
pub const MAX_MAPFILE_BYTES: u64 = 256 << 20;

fn push_merged_range(out: &mut Vec<(u64, u64)>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    match out.last_mut() {
        Some((lo, l)) if lo.saturating_add(*l) >= offset => {
            let new_end = lo.saturating_add(*l).max(offset.saturating_add(len));
            *l = new_end - *lo;
        }
        _ => out.push((offset, len)),
    }
}

/// Clamps `(offset, len)` ranges to `limit`, sorts them, and merges overlapping or
/// adjacent `[start, end)` intervals.
fn normalize_ranges(ranges: &[(u64, u64)], limit: u64) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|&(off, len)| {
            let s = off.min(limit);
            let e = off.saturating_add(len).min(limit);
            (s < e).then_some((s, e))
        })
        .collect();
    intervals.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        match merged.last_mut() {
            Some((_, last_e)) if s <= *last_e => {
                *last_e = (*last_e).max(e);
            }
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn single_char(s: &str) -> Option<char> {
    let mut it = s.chars();
    let c = it.next()?;
    it.next().is_none().then_some(c)
}

/// `ddrescue` numbers: `0x` hexadecimal or decimal.
fn parse_num(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Writes `bytes` to `path` through an exclusively created, synced temporary file and
/// an atomic rename, retrying on name collision and cleaning up on failure.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::AtomicU64;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    const MAX_ATTEMPTS: usize = 64;

    let pid = std::process::id();
    let mut last_err = None;
    for _ in 0..MAX_ATTEMPTS {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let rand = RandomState::new().build_hasher().finish();
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".{pid}.{seq:x}.{rand:016x}.tmp"));
        let tmp = PathBuf::from(tmp);

        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp);
        let mut f = match file {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };

        let res = (|| -> Result<()> {
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)
        })();

        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(());
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create unique temporary file",
        )
    }))
}

// ------------------------------------------------------------------ options & reports

/// Options for [`DiskImager`].
#[derive(Debug, Clone)]
pub struct ImagingOptions {
    /// Bytes read per I/O in the copying phase (default 1 MiB). Rounded up to a whole
    /// number of sectors.
    pub chunk_size: usize,
    /// Retry and bad-sector granularity in bytes; `0` uses the device block size.
    pub sector_size: u32,
    /// Trim, split and retry failed areas (default `true`). When `false`, only the
    /// copying phase runs: failed chunks stay zero-filled and are reported as bad, which
    /// is much faster on dying media.
    pub retry_bad_sectors: bool,
    /// Run the trimming phase (default `true`).
    pub trim: bool,
    /// Run the splitting phase (default `true`).
    pub split: bool,
    /// Retry passes over bad sectors after splitting (default `0`).
    pub max_retries: u32,
    /// First skip after a read error in the copying phase (default 64 KiB).
    pub min_skip_size: u64,
    /// Largest skip after consecutive read errors (default 64 MiB); `0` disables
    /// skipping.
    pub skip_size: u64,
    /// Allow replacing an existing destination file (default `false`).
    pub overwrite: bool,
    /// Run the first copying pass backward from the end of the device (and the second
    /// pass forward). Useful when the start of a failing drive is the damaged area, or to
    /// read the end first after a forward run stalled (default `false`).
    pub reverse: bool,
    /// Where to write the JSON [`ImagingReport`] (bad-range summary); `None` writes none.
    pub mapfile: Option<PathBuf>,
    /// Resumable rescue map ([`ImagingMap`]): checkpointed during the run, and resumed
    /// from when it already exists. JSON when it ends in `.json`, otherwise a GNU
    /// `ddrescue` mapfile.
    pub mapfile_path: Option<PathBuf>,
    /// How often the rescue map is checkpointed (default 30 s; also at every phase
    /// change, on cancellation and at the end).
    pub checkpoint_interval: Duration,
    /// Cooperative cancellation: set to `true` to stop after the current read.
    pub stop_flag: Arc<AtomicBool>,
    /// Minimum read throughput in bytes/sec during Pass 1/2 copying before skipping ahead
    /// over a slow region (analogous to `ddrescue --min-read-rate`). `None` disables.
    pub min_read_rate_bps: Option<u64>,
    /// Single-read latency threshold in milliseconds above which a copying chunk is
    /// treated as slow and triggers skip-ahead in Pass 1/2. `None` disables.
    pub slow_read_timeout_ms: Option<u64>,
    /// Pause the rescue cleanly (like cooperative cancellation, after checkpointing the
    /// mapfile) if [`LatencyTracker`] detects a latency cliff (default `false`).
    pub pause_on_latency_cliff: bool,
}

impl Default for ImagingOptions {
    fn default() -> Self {
        Self {
            chunk_size: 1 << 20,
            sector_size: 0,
            retry_bad_sectors: true,
            trim: true,
            split: true,
            max_retries: 0,
            min_skip_size: 64 << 10,
            skip_size: 64 << 20,
            overwrite: false,
            reverse: false,
            mapfile: None,
            mapfile_path: None,
            checkpoint_interval: Duration::from_secs(30),
            stop_flag: Arc::new(AtomicBool::new(false)),
            min_read_rate_bps: None,
            slow_read_timeout_ms: None,
            pause_on_latency_cliff: false,
        }
    }
}

impl ImagingOptions {
    /// Rescue preset tuned for failing mechanical HDDs: skips slow regions (< 512 KiB/s
    /// or > 1500 ms per chunk) during Pass 1/2 and pauses cleanly on a latency cliff.
    pub fn cautious_hdd() -> Self {
        Self {
            min_read_rate_bps: Some(512 << 10),
            slow_read_timeout_ms: Some(1500),
            pause_on_latency_cliff: true,
            ..Self::default()
        }
    }

    /// Rescue preset tuned for scratched optical discs (CD, DVD, Blu-ray).
    ///
    /// Uses 64 KiB copying reads (so a single scratched sector does not poison a 1 MiB
    /// read), 2048-byte optical sector granularity, edge trimming, binary splitting,
    /// 2 retry passes over bad sectors and a 1 MiB skip cap suited to localized scratches.
    pub fn optical_rescue() -> Self {
        Self {
            chunk_size: 64 << 10,
            sector_size: 2048,
            retry_bad_sectors: true,
            trim: true,
            split: true,
            max_retries: 2,
            min_skip_size: 64 << 10,
            skip_size: 1 << 20,
            ..Self::default()
        }
    }
}

/// Progress of an imaging run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImagingProgress {
    /// Bytes processed (tried at least once) so far.
    pub bytes_done: u64,
    /// Total bytes to process.
    pub bytes_total: u64,
    /// Bytes in bad sectors (single unreadable sectors) so far. The streaming
    /// [`DiskImager::image_to_writer`] counts every zero-filled byte here.
    pub bad_bytes: u64,
    /// Number of distinct bad areas so far (same as [`ImagingProgress::bad_areas`]).
    pub bad_ranges: u64,
    /// Current phase.
    pub phase: ImagingPhase,
    /// Pass within the phase (1-based).
    pub pass: u32,
    /// Position of the last read.
    pub current_pos: u64,
    /// Bytes read and written to the image.
    pub rescued_bytes: u64,
    /// Bytes not read yet.
    pub non_tried_bytes: u64,
    /// Bytes of failed areas whose edges are not trimmed yet.
    pub non_trimmed_bytes: u64,
    /// Bytes of failed areas not split yet.
    pub non_split_bytes: u64,
    /// Number of distinct bad-sector areas.
    pub bad_areas: u64,
    /// Average rescue rate of this run, in bytes per second.
    pub read_rate_bps: u64,
    /// Active latency-cliff alert, if read latency abruptly degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_cliff: Option<LatencyCliffAlert>,
    /// Bytes skipped ahead during Pass 1/2 due to slow reads (`min_read_rate_bps` /
    /// `slow_read_timeout_ms`).
    #[serde(default)]
    pub skipped_slow_bytes: u64,
}

/// Outcome of an imaging run; also the content of the JSON report file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImagingReport {
    /// Size of the source device in bytes.
    pub source_len: u64,
    /// Bad-sector granularity used.
    pub sector_size: u32,
    /// Bytes processed (written to the image, including zero-filled bad sectors).
    pub bytes_done: u64,
    /// Bytes that could not be read and were zero-filled.
    pub bad_bytes: u64,
    /// Unreadable ranges, ascending and merged.
    pub bad_ranges: Vec<BadRange>,
    /// `true` when the whole source was processed.
    pub completed: bool,
    /// `true` when the run stopped because the stop flag was set.
    pub cancelled: bool,
    /// Bytes read successfully.
    #[serde(default)]
    pub rescued_bytes: u64,
    /// Phase the run ended in.
    #[serde(default)]
    pub phase: ImagingPhase,
}

impl ImagingReport {
    fn record_bad(&mut self, offset: u64, len: u64) {
        self.bad_bytes = self.bad_bytes.saturating_add(len);
        if let Some(last) = self.bad_ranges.last_mut() {
            if last.offset.saturating_add(last.len) == offset {
                last.len = last.len.saturating_add(len);
                return;
            }
        }
        self.bad_ranges.push(BadRange { offset, len });
    }

    fn from_map(map: &ImagingMap, sector: u32, completed: bool, cancelled: bool) -> Self {
        let bad_ranges = map.unreadable_ranges();
        Self {
            source_len: map.size(),
            sector_size: sector,
            bytes_done: map.size() - map.bytes(BlockStatus::NonTried),
            bad_bytes: bad_ranges.iter().map(|r| r.len).sum(),
            bad_ranges,
            completed,
            cancelled,
            rescued_bytes: map.bytes(BlockStatus::Finished),
            phase: map.phase(),
        }
    }

    /// Writes this report as pretty JSON, atomically (temporary file + rename).
    pub fn write_mapfile(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        write_atomic(path, &json)
    }
}

/// A seekable image destination for [`DiskImager::rescue`].
pub trait ImageSink: Write + Seek {
    /// Makes written data durable before a map checkpoint claims it (files `fsync`).
    fn sync_image(&mut self) -> Result<()> {
        self.flush()
    }
}

impl ImageSink for File {
    fn sync_image(&mut self) -> Result<()> {
        self.flush()?;
        self.sync_data()
    }
}

impl<T: AsRef<[u8]>> ImageSink for Cursor<T> where Cursor<T>: Write {}

/// Extends `out` to at least `len` bytes (sparse zeros where the platform allows).
fn ensure_len(out: &mut dyn ImageSink, len: u64) -> Result<()> {
    let cur = out.seek(SeekFrom::End(0))?;
    if cur < len {
        out.seek(SeekFrom::Start(len - 1))?;
        out.write_all(&[0])?;
    }
    Ok(())
}

fn align_down(x: u64, a: u64) -> u64 {
    x - x % a
}

/// O(1)-memory iterator yielding sector-aligned sub-ranges `[a, b)` covering `[start, end)`,
/// either forward (`backward == false`) or in exact reverse order (`backward == true`).
struct SectorRangeIter {
    start: u64,
    end: u64,
    sector: u64,
    backward: bool,
}

impl SectorRangeIter {
    fn new(start: u64, end: u64, sector: u64, backward: bool) -> Self {
        Self {
            start,
            end,
            sector: sector.max(1),
            backward,
        }
    }
}

impl Iterator for SectorRangeIter {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        if self.start >= self.end {
            return None;
        }
        if self.backward {
            let b = self.end;
            let a = align_down(b - 1, self.sector).max(self.start);
            self.end = a;
            Some((a, b))
        } else {
            let a = self.start;
            let b = align_down(a, self.sector)
                .saturating_add(self.sector)
                .min(self.end);
            self.start = b;
            Some((a, b))
        }
    }
}

// ------------------------------------------------------------------ imager

/// Copies a [`BlockDevice`] to a raw image, rescuing as much as possible around bad
/// sectors.
#[derive(Debug, Clone, Default)]
pub struct DiskImager {
    opts: ImagingOptions,
}

impl DiskImager {
    /// Creates an imager with `opts`.
    pub fn new(opts: ImagingOptions) -> Self {
        Self { opts }
    }

    /// The options in use.
    pub fn options(&self) -> &ImagingOptions {
        &self.opts
    }

    fn geometry(&self, dev: &dyn BlockDevice) -> Result<(u64, u64)> {
        let sector = match self.opts.sector_size {
            0 => dev.block_size().max(1),
            s => s,
        };
        let sector64 = u64::from(sector);
        let chunk = (self.opts.chunk_size.max(1) as u64)
            .div_ceil(sector64)
            .checked_mul(sector64)
            .ok_or_else(|| invalid_input("chunk size overflows"))?;
        usize::try_from(chunk).map_err(|_| invalid_input("chunk size too large"))?;
        Ok((sector64, chunk))
    }

    /// Images `dev` into the file at `dest` with the multi-pass rescue, then writes the
    /// JSON report if [`ImagingOptions::mapfile`] is set.
    ///
    /// When [`ImagingOptions::mapfile_path`] names an existing map, the job resumes:
    /// `dest` must exist and is updated in place. Otherwise a new image is created.
    pub fn image_to_path(
        &self,
        dev: &dyn BlockDevice,
        dest: &Path,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingReport> {
        let resume = match &self.opts.mapfile_path {
            Some(p) if p.exists() => Some(ImagingMap::load(p)?),
            _ => None,
        };
        let mut oo = std::fs::OpenOptions::new();
        oo.write(true);
        if resume.is_some() {
            if !dest.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "cannot resume: the rescue map exists but the image {} does not",
                        dest.display()
                    ),
                ));
            }
        } else if self.opts.overwrite {
            oo.create(true).truncate(true);
        } else {
            oo.create_new(true);
        }
        let mut file = oo.open(dest)?;
        let mut map = resume.unwrap_or_else(|| ImagingMap::new(dev.len()));
        let result = self.rescue(dev, &mut file, &mut map, progress);
        let flushed = file.sync_all();
        let report = result?;
        flushed?;
        if let Some(path) = &self.opts.mapfile {
            report.write_mapfile(path)?;
        }
        Ok(report)
    }

    /// Runs (or resumes) the multi-pass rescue of `dev` into `out`, driven by `map`
    /// (start with [`ImagingMap::new`], or a loaded map to resume). Only the bytes the
    /// map does not mark finished are read. `out` is extended to the device size; bytes
    /// never rescued are left as they are (zeros in a new image).
    pub fn rescue(
        &self,
        dev: &dyn BlockDevice,
        out: &mut dyn ImageSink,
        map: &mut ImagingMap,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingReport> {
        let (sector, chunk) = self.geometry(dev)?;
        map.fit_to(dev.len())?;
        ensure_len(out, dev.len())?;
        let now = Instant::now();
        let mut run = Rescue {
            opts: &self.opts,
            dev,
            out,
            rescued_at_start: map.bytes(BlockStatus::Finished),
            map,
            progress,
            sector,
            chunk,
            buf: vec![0u8; usize::try_from(chunk).unwrap_or(0)],
            started: now,
            last_save: now,
            last_report: now,
            latency: LatencyTracker::new(),
            latency_cliff: None,
            skipped_slow_bytes: 0,
        };
        let sector32 = u32::try_from(sector).unwrap_or(u32::MAX);
        match run.run() {
            Ok(cancelled) => {
                run.out.flush()?;
                run.checkpoint(true)?;
                run.report(true);
                Ok(ImagingReport::from_map(
                    run.map, sector32, !cancelled, cancelled,
                ))
            }
            Err(e) => {
                // Keep what was rescued resumable, then surface the error.
                let _ = run.checkpoint(true);
                Err(e)
            }
        }
    }

    /// Targeted file-sector re-imaging: re-reads ONLY the non-finished sectors within
    /// `ranges` (`(offset, len)` byte intervals) from `dev`, patching `out` and updating
    /// `map` in place.
    ///
    /// Runs up to `max_retries` passes (alternating forward/backward direction on even
    /// passes), stopping early as soon as every byte in `ranges` is
    /// [`BlockStatus::Finished`].
    pub fn retry_ranges(
        &self,
        dev: &dyn BlockDevice,
        out: &mut dyn ImageSink,
        map: &mut ImagingMap,
        ranges: &[(u64, u64)],
        max_retries: u32,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingStats> {
        let (sector, chunk) = self.geometry(dev)?;
        map.fit_to(dev.len())?;
        ensure_len(out, dev.len())?;
        let target_intervals = normalize_ranges(ranges, dev.len());
        let now = Instant::now();
        let mut run = Rescue {
            opts: &self.opts,
            dev,
            out,
            rescued_at_start: map.bytes(BlockStatus::Finished),
            map,
            progress,
            sector,
            chunk,
            buf: vec![0u8; usize::try_from(chunk).unwrap_or(0)],
            started: now,
            last_save: now,
            last_report: now,
            latency: LatencyTracker::new(),
            latency_cliff: None,
            skipped_slow_bytes: 0,
        };
        let sector32 = u32::try_from(sector).unwrap_or(u32::MAX);
        let passes = max_retries.max(1);
        let mut cancelled = false;

        'passes: for pass in 1..=passes {
            let mut pending: Vec<(u64, u64)> = Vec::new();
            for &(s, e) in &target_intervals {
                for (off, len) in run.map.bad_ranges_in(s, e - s) {
                    push_merged_range(&mut pending, off, len);
                }
            }
            if pending.is_empty() {
                break;
            }
            let backward = pass % 2 == 0;
            if backward {
                pending.reverse();
            }
            run.enter(
                ImagingPhase::Retrying,
                pass,
                pending.first().map_or(0, |r| r.0),
            )?;
            for (start, len) in pending {
                let end = start.saturating_add(len);
                for (a, b) in SectorRangeIter::new(start, end, sector, backward) {
                    if run.stopped() {
                        cancelled = true;
                        break 'passes;
                    }
                    run.attempt(a, b - a, BlockStatus::BadSector)?;
                    run.tick(false)?;
                }
            }
        }

        run.out.flush()?;
        run.checkpoint(true)?;
        run.report(true);
        Ok(ImagingReport::from_map(
            run.map, sector32, !cancelled, cancelled,
        ))
    }

    /// Images `dev` sequentially into `out` in a single streaming pass (every byte of
    /// the source is written, bad sectors as zeros): a failed chunk is retried sector by
    /// sector at once. For destinations that cannot seek; prefer
    /// [`DiskImager::rescue`] / [`DiskImager::image_to_path`] for failing media. Does not
    /// write the map file.
    pub fn image_to_writer(
        &self,
        dev: &dyn BlockDevice,
        out: &mut dyn Write,
        progress: &mut dyn FnMut(&ImagingProgress),
    ) -> Result<ImagingReport> {
        let (sector64, chunk) = self.geometry(dev)?;
        let chunk = usize::try_from(chunk).map_err(|_| invalid_input("chunk size too large"))?;
        let total = dev.len();
        let mut report = ImagingReport {
            source_len: total,
            sector_size: u32::try_from(sector64).unwrap_or(u32::MAX),
            ..ImagingReport::default()
        };
        let started = Instant::now();
        let emit = |r: &ImagingReport| {
            let rescued = r.bytes_done.saturating_sub(r.bad_bytes);
            ImagingProgress {
                bytes_done: r.bytes_done,
                bytes_total: r.source_len,
                bad_bytes: r.bad_bytes,
                bad_ranges: r.bad_ranges.len() as u64,
                phase: ImagingPhase::Copying,
                pass: 1,
                current_pos: r.bytes_done,
                rescued_bytes: rescued,
                non_tried_bytes: r.source_len.saturating_sub(r.bytes_done),
                non_trimmed_bytes: 0,
                non_split_bytes: 0,
                bad_areas: r.bad_ranges.len() as u64,
                read_rate_bps: rate(rescued, started),
                latency_cliff: None,
                skipped_slow_bytes: 0,
            }
        };
        let mut buf = vec![0u8; chunk];
        let mut pos = 0u64;
        progress(&emit(&report));
        while pos < total {
            if self.opts.stop_flag.load(Ordering::Relaxed) {
                let _ = out.flush();
                report.cancelled = true;
                return Ok(report);
            }
            let want = usize::try_from((chunk as u64).min(total - pos)).unwrap_or(chunk);
            let Some(b) = buf.get_mut(..want) else {
                break;
            };
            if let Err(e) = dev.read_exact_at(pos, b) {
                if is_fatal_device_error(&e) {
                    let _ = out.flush();
                    return Err(e);
                }
                if self.recover_chunk(dev, pos, b, sector64, &mut report)? {
                    let _ = out.flush();
                    report.cancelled = true;
                    return Ok(report);
                }
            }
            out.write_all(b)?;
            pos += want as u64;
            report.bytes_done = pos;
            report.rescued_bytes = pos.saturating_sub(report.bad_bytes);
            progress(&emit(&report));
        }
        out.flush()?;
        report.completed = true;
        report.phase = ImagingPhase::Finished;
        Ok(report)
    }

    /// Re-reads a failed chunk sector by sector, zero-filling and recording failures.
    /// Returns `Ok(true)` if cancelled mid-chunk, or `Err` on a fatal device disconnect.
    fn recover_chunk(
        &self,
        dev: &dyn BlockDevice,
        pos: u64,
        buf: &mut [u8],
        sector: u64,
        report: &mut ImagingReport,
    ) -> Result<bool> {
        if !self.opts.retry_bad_sectors {
            buf.fill(0);
            report.record_bad(pos, buf.len() as u64);
            return Ok(false);
        }
        let len = buf.len() as u64;
        let mut off = 0u64;
        while off < len {
            if self.opts.stop_flag.load(Ordering::Relaxed) {
                return Ok(true);
            }
            // Sectors are aligned to the device, not to the chunk.
            let abs = pos + off;
            let next = (align_down(abs, sector) + sector).min(pos + len);
            let n = next - abs;
            let (Ok(s), Ok(e)) = (usize::try_from(off), usize::try_from(off + n)) else {
                break;
            };
            let Some(dst) = buf.get_mut(s..e) else {
                break;
            };
            if let Err(err) = dev.read_exact_at(abs, dst) {
                if is_fatal_device_error(&err) {
                    return Err(err);
                }
                dst.fill(0);
                report.record_bad(abs, n);
            }
            off += n;
        }
        Ok(false)
    }
}

fn rate(bytes: u64, since: Instant) -> u64 {
    let secs = since.elapsed().as_secs_f64();
    if secs > 0.0 {
        (bytes as f64 / secs) as u64
    } else {
        0
    }
}

/// Progress reports in the sector-level phases are throttled to this interval.
const REPORT_INTERVAL: Duration = Duration::from_millis(100);

/// One multi-pass rescue run.
struct Rescue<'a> {
    opts: &'a ImagingOptions,
    dev: &'a dyn BlockDevice,
    out: &'a mut dyn ImageSink,
    map: &'a mut ImagingMap,
    progress: &'a mut dyn FnMut(&ImagingProgress),
    sector: u64,
    chunk: u64,
    buf: Vec<u8>,
    rescued_at_start: u64,
    started: Instant,
    last_save: Instant,
    last_report: Instant,
    latency: LatencyTracker,
    latency_cliff: Option<LatencyCliffAlert>,
    skipped_slow_bytes: u64,
}

impl Rescue<'_> {
    /// Runs every phase. `Ok(true)` when cancelled or paused on a latency cliff.
    fn run(&mut self) -> Result<bool> {
        self.report(true);
        let (resume_phase, resume_pass, resume_pos) =
            (self.map.phase(), self.map.pass(), self.map.current_pos());
        let deep = self.opts.retry_bad_sectors;
        if self.copy_phase(resume_phase, resume_pass, resume_pos)? {
            return Ok(true);
        }
        if deep && self.opts.trim && self.trim_phase()? {
            return Ok(true);
        }
        if deep && self.opts.split && self.split_phase()? {
            return Ok(true);
        }
        if deep && self.opts.max_retries > 0 {
            let first = if resume_phase == ImagingPhase::Retrying {
                resume_pass.max(1)
            } else {
                1
            };
            if self.retry_phase(first)? {
                return Ok(true);
            }
        }
        self.map.set_current(0, ImagingPhase::Finished, 1);
        Ok(false)
    }

    fn stopped(&self) -> bool {
        self.opts.stop_flag.load(Ordering::Relaxed)
            || (self.opts.pause_on_latency_cliff && self.latency_cliff.is_some())
    }

    /// Reads `[pos, pos + len)` and writes it to the image, returning `(ok, elapsed)`.
    /// `ok` is `false` on a non-fatal media error.
    fn read_timed(&mut self, pos: u64, len: u64) -> Result<(bool, Duration)> {
        let n = usize::try_from(len).map_err(|_| invalid_input("read too large"))?;
        let Some(b) = self.buf.get_mut(..n) else {
            return Err(invalid_input("read larger than the chunk buffer"));
        };
        let t0 = Instant::now();
        let res = self.dev.read_exact_at(pos, b);
        let elapsed = t0.elapsed();
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if let Some(alert) = self.latency.record(elapsed_ms) {
            self.latency_cliff = Some(alert);
        }
        match res {
            Ok(()) => {
                self.out.seek(SeekFrom::Start(pos))?;
                self.out.write_all(b)?;
                Ok((true, elapsed))
            }
            Err(e) if is_fatal_device_error(&e) => Err(e),
            Err(_) => Ok((false, elapsed)),
        }
    }

    fn is_slow_read(&self, len: u64, elapsed: Duration) -> bool {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if self
            .opts
            .slow_read_timeout_ms
            .is_some_and(|lim| elapsed_ms >= lim)
        {
            return true;
        }
        if let Some(min_bps) = self.opts.min_read_rate_bps.filter(|&r| r > 0) {
            let secs = elapsed.as_secs_f64();
            if secs > 0.0 && ((len as f64 / secs) as u64) < min_bps {
                return true;
            }
        }
        false
    }

    /// Reads one range and marks it finished, or `fail` on a media error.
    fn attempt(&mut self, pos: u64, len: u64, fail: BlockStatus) -> Result<bool> {
        self.attempt_timed(pos, len, fail).map(|(ok, _)| ok)
    }

    fn attempt_timed(&mut self, pos: u64, len: u64, fail: BlockStatus) -> Result<(bool, Duration)> {
        self.map.current_pos = pos;
        let (ok, elapsed) = self.read_timed(pos, len)?;
        let status = if ok { BlockStatus::Finished } else { fail };
        self.map.set_range(pos, len, status);
        Ok((ok, elapsed))
    }

    fn progress_snapshot(&self) -> ImagingProgress {
        let m = &*self.map;
        let bad_areas = m.areas(BlockStatus::BadSector);
        let rescued = m.bytes(BlockStatus::Finished);
        ImagingProgress {
            bytes_done: m.size() - m.bytes(BlockStatus::NonTried),
            bytes_total: m.size(),
            bad_bytes: m.bytes(BlockStatus::BadSector),
            bad_ranges: bad_areas,
            phase: m.phase(),
            pass: m.pass(),
            current_pos: m.current_pos(),
            rescued_bytes: rescued,
            non_tried_bytes: m.bytes(BlockStatus::NonTried),
            non_trimmed_bytes: m.bytes(BlockStatus::NonTrimmed),
            non_split_bytes: m.bytes(BlockStatus::NonSplit),
            bad_areas,
            read_rate_bps: rate(rescued.saturating_sub(self.rescued_at_start), self.started),
            latency_cliff: self.latency_cliff.clone(),
            skipped_slow_bytes: self.skipped_slow_bytes,
        }
    }

    fn report(&mut self, force: bool) {
        if force || self.last_report.elapsed() >= REPORT_INTERVAL {
            self.last_report = Instant::now();
            let p = self.progress_snapshot();
            (self.progress)(&p);
        }
    }

    /// Saves the map (after syncing the image) when due, or always with `force`.
    fn checkpoint(&mut self, force: bool) -> Result<()> {
        let Some(path) = &self.opts.mapfile_path else {
            return Ok(());
        };
        if force || self.last_save.elapsed() >= self.opts.checkpoint_interval {
            self.out.sync_image()?;
            self.map.save(path)?;
            self.last_save = Instant::now();
        }
        Ok(())
    }

    fn tick(&mut self, force_report: bool) -> Result<()> {
        self.report(force_report);
        self.checkpoint(false)
    }

    fn enter(&mut self, phase: ImagingPhase, pass: u32, pos: u64) -> Result<()> {
        self.map.set_current(pos, phase, pass);
        self.checkpoint(true)?;
        self.report(true);
        Ok(())
    }

    // -------------------------------------------------------------- copying

    fn copy_phase(
        &mut self,
        resume_phase: ImagingPhase,
        resume_pass: u32,
        resume_pos: u64,
    ) -> Result<bool> {
        let (first_pass, first_pos) = if resume_phase == ImagingPhase::Copying {
            (resume_pass.clamp(1, 3), resume_pos)
        } else {
            (1, 0)
        };
        let skipping = self.opts.skip_size > 0;
        for pass in first_pass..=3 {
            if self.map.bytes(BlockStatus::NonTried) == 0 {
                break;
            }
            let from = if pass == first_pass { first_pos } else { 0 };
            self.enter(ImagingPhase::Copying, pass, from)?;
            let stopped = match (pass, self.opts.reverse) {
                (1, false) => self.copy_forward(from, skipping)?,
                (2, false) | (1, true) => self.copy_backward(skipping)?,
                (2, true) => self.copy_forward(0, skipping)?,
                _ => self.copy_forward(0, false)?,
            };
            if stopped {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn skip_bounds(&self) -> (u64, u64) {
        let round = |v: u64| v.div_ceil(self.sector).saturating_mul(self.sector);
        let max = round(self.opts.skip_size.max(1));
        let min = round(self.opts.min_skip_size.max(1)).min(max);
        (min, max)
    }

    /// Forward copy over the non-tried areas from `from`, skipping ahead after errors.
    fn copy_forward(&mut self, from: u64, skipping: bool) -> Result<bool> {
        let (min_skip, max_skip) = self.skip_bounds();
        let mut skip = min_skip;
        for (s, e) in self.map.ranges(BlockStatus::NonTried) {
            if e <= from {
                continue;
            }
            let mut pos = s.max(from);
            while pos < e {
                if self.stopped() {
                    return Ok(true);
                }
                // Reads end on chunk boundaries so later passes stay aligned.
                let next = (align_down(pos, self.chunk) + self.chunk).min(e);
                let len = next - pos;
                let (ok, elapsed) = self.attempt_timed(pos, len, BlockStatus::NonTrimmed)?;
                if ok {
                    if skipping && self.is_slow_read(len, elapsed) {
                        let jumped = next.saturating_add(skip).min(e);
                        self.skipped_slow_bytes =
                            self.skipped_slow_bytes.saturating_add(jumped - next);
                        pos = jumped;
                        skip = skip.saturating_mul(2).min(max_skip);
                    } else {
                        skip = min_skip;
                        pos = next;
                    }
                } else {
                    pos = next;
                    if skipping {
                        pos = pos.saturating_add(skip).min(e);
                        skip = skip.saturating_mul(2).min(max_skip);
                    }
                }
                self.tick(true)?;
            }
        }
        Ok(false)
    }

    /// Backward copy over the non-tried areas, skipping back after errors.
    fn copy_backward(&mut self, skipping: bool) -> Result<bool> {
        let (min_skip, max_skip) = self.skip_bounds();
        let mut skip = min_skip;
        for (s, e) in self.map.ranges(BlockStatus::NonTried).into_iter().rev() {
            let mut end = e;
            while end > s {
                if self.stopped() {
                    return Ok(true);
                }
                let pos = align_down(end - 1, self.chunk).max(s);
                let len = end - pos;
                let (ok, elapsed) = self.attempt_timed(pos, len, BlockStatus::NonTrimmed)?;
                if ok {
                    if skipping && self.is_slow_read(len, elapsed) {
                        let jumped = pos.saturating_sub(skip).max(s);
                        self.skipped_slow_bytes =
                            self.skipped_slow_bytes.saturating_add(pos - jumped);
                        end = jumped;
                        skip = skip.saturating_mul(2).min(max_skip);
                    } else {
                        skip = min_skip;
                        end = pos;
                    }
                } else {
                    end = pos;
                    if skipping {
                        end = end.saturating_sub(skip).max(s);
                        skip = skip.saturating_mul(2).min(max_skip);
                    }
                }
                self.tick(true)?;
            }
        }
        Ok(false)
    }

    // -------------------------------------------------------------- trimming

    fn trim_phase(&mut self) -> Result<bool> {
        let ranges = self.map.ranges(BlockStatus::NonTrimmed);
        if ranges.is_empty() {
            return Ok(false);
        }
        self.enter(ImagingPhase::Trimming, 1, ranges.first().map_or(0, |r| r.0))?;
        for (s, e) in ranges {
            // Leading edge, forward.
            let mut lo = s;
            while lo < e {
                if self.stopped() {
                    return Ok(true);
                }
                let next = (align_down(lo, self.sector) + self.sector).min(e);
                let ok = self.attempt(lo, next - lo, BlockStatus::BadSector)?;
                lo = next;
                self.tick(false)?;
                if !ok {
                    break;
                }
            }
            // Trailing edge, backward.
            let mut hi = e;
            while hi > lo {
                if self.stopped() {
                    // Keep the untouched interior resumable as non-trimmed.
                    return Ok(true);
                }
                let start = align_down(hi - 1, self.sector).max(lo);
                let ok = self.attempt(start, hi - start, BlockStatus::BadSector)?;
                hi = start;
                self.tick(false)?;
                if !ok {
                    break;
                }
            }
            if lo < hi {
                self.map.set_range(lo, hi - lo, BlockStatus::NonSplit);
            }
        }
        Ok(false)
    }

    // -------------------------------------------------------------- splitting

    fn split_phase(&mut self) -> Result<bool> {
        let trimmed = self.opts.trim;
        let ranges = self.map.ranges_where(|st| {
            st == BlockStatus::NonSplit || (!trimmed && st == BlockStatus::NonTrimmed)
        });
        if ranges.is_empty() {
            return Ok(false);
        }
        self.enter(
            ImagingPhase::Splitting,
            1,
            ranges.first().map_or(0, |r| r.0),
        )?;
        for (s, e) in ranges {
            let mut stack = vec![(s, e)];
            while let Some((a, b)) = stack.pop() {
                if self.stopped() {
                    return Ok(true);
                }
                let single = align_down(a, self.sector) == align_down(b - 1, self.sector);
                if b - a > self.chunk {
                    // Too large to read at once: split without reading.
                    let mid = self.split_point(a, b);
                    stack.push((mid, b));
                    stack.push((a, mid));
                    continue;
                }
                let fail = if single {
                    BlockStatus::BadSector
                } else {
                    // Keep the range resumable until its halves are tried.
                    BlockStatus::NonSplit
                };
                let ok = self.attempt(a, b - a, fail)?;
                if !ok && !single {
                    let mid = self.split_point(a, b);
                    stack.push((mid, b));
                    stack.push((a, mid));
                }
                self.tick(false)?;
            }
        }
        Ok(false)
    }

    /// A sector boundary strictly inside `[a, b)` (which spans at least two sectors).
    fn split_point(&self, a: u64, b: u64) -> u64 {
        let mid = align_down(a + (b - a) / 2, self.sector);
        if mid > a {
            mid
        } else {
            (align_down(a, self.sector) + self.sector).min(b - 1)
        }
    }

    // -------------------------------------------------------------- retrying

    fn retry_phase(&mut self, first_pass: u32) -> Result<bool> {
        for pass in first_pass..=self.opts.max_retries {
            let mut ranges = self.map.ranges(BlockStatus::BadSector);
            if ranges.is_empty() {
                break;
            }
            let backward = pass % 2 == 0;
            if backward {
                ranges.reverse();
            }
            self.enter(
                ImagingPhase::Retrying,
                pass,
                ranges.first().map_or(0, |r| r.0),
            )?;
            for (s, e) in ranges {
                for (a, b) in SectorRangeIter::new(s, e, self.sector, backward) {
                    if self.stopped() {
                        return Ok(true);
                    }
                    self.attempt(a, b - a, BlockStatus::BadSector)?;
                    self.tick(false)?;
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::device::MemoryBlockDevice;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Mutex;

    struct Faulty {
        inner: MemoryBlockDevice,
        bad: std::ops::Range<u64>,
    }
    impl BlockDevice for Faulty {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("injected media error"));
            }
            self.inner.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.inner.len()
        }
    }

    /// A simulated failing disk: permanently bad sectors, intermittent sectors that
    /// fail a number of times before reading, and a log of every read.
    struct SimDisk {
        data: Vec<u8>,
        sector: u64,
        bad: BTreeSet<u64>,
        flaky: Mutex<HashMap<u64, u32>>,
        log: Mutex<Vec<(u64, u64, bool)>>,
    }

    impl SimDisk {
        fn new(data: Vec<u8>, bad: impl IntoIterator<Item = u64>) -> Self {
            Self {
                data,
                sector: 512,
                bad: bad.into_iter().collect(),
                flaky: Mutex::new(HashMap::new()),
                log: Mutex::new(Vec::new()),
            }
        }
        fn with_flaky(self, sector: u64, failures: u32) -> Self {
            self.flaky.lock().unwrap().insert(sector, failures);
            self
        }
        fn log(&self) -> Vec<(u64, u64, bool)> {
            self.log.lock().unwrap().clone()
        }
        /// The image a perfect rescue produces: data with bad sectors zeroed.
        fn expected(&self) -> Vec<u8> {
            let mut out = self.data.clone();
            for &s in &self.bad {
                let a = (s * self.sector) as usize;
                let b = (a + self.sector as usize).min(out.len());
                out[a..b].fill(0);
            }
            out
        }
    }

    impl BlockDevice for SimDisk {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = (offset + buf.len() as u64).min(self.data.len() as u64);
            if offset >= end {
                return Ok(0);
            }
            let first = offset / self.sector;
            let last = (end - 1) / self.sector;
            let mut fail = self.bad.range(first..=last).next().is_some();
            {
                let mut flaky = self.flaky.lock().unwrap();
                for s in first..=last {
                    if let Some(n) = flaky.get_mut(&s) {
                        if *n > 0 {
                            *n -= 1;
                            fail = true;
                        }
                    }
                }
            }
            self.log.lock().unwrap().push((offset, end - offset, !fail));
            if fail {
                return Err(std::io::Error::other("injected media error"));
            }
            let n = (end - offset) as usize;
            buf[..n].copy_from_slice(&self.data[offset as usize..end as usize]);
            Ok(n)
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8 + 1).collect()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bib-io-imager-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn opts(chunk: usize) -> ImagingOptions {
        ImagingOptions {
            chunk_size: chunk,
            sector_size: 512,
            ..ImagingOptions::default()
        }
    }

    fn rescue_mem(
        imager: &DiskImager,
        dev: &dyn BlockDevice,
    ) -> (Vec<u8>, ImagingMap, ImagingReport, Vec<ImagingProgress>) {
        let mut out = Cursor::new(Vec::new());
        let mut map = ImagingMap::new(dev.len());
        let mut seen = Vec::new();
        let report = imager
            .rescue(dev, &mut out, &mut map, &mut |p| seen.push(p.clone()))
            .unwrap();
        (out.into_inner(), map, report, seen)
    }

    #[test]
    fn reverse_rescue_reads_the_end_first_and_matches_forward() {
        let data = pattern(64 * 1024 + 700);
        let dev = Faulty {
            inner: MemoryBlockDevice::new(data.clone()),
            bad: 9000..9100,
        };
        let forward = DiskImager::new(opts(4096));
        let reverse = DiskImager::new(ImagingOptions {
            reverse: true,
            ..opts(4096)
        });
        let (fwd, _, fwd_report, _) = rescue_mem(&forward, &dev);
        let (rev, map, rev_report, seen) = rescue_mem(&reverse, &dev);
        assert_eq!(fwd, rev);
        assert_eq!(fwd_report.bad_ranges, rev_report.bad_ranges);
        assert_eq!(map.bytes(BlockStatus::NonTried), 0);
        // The first read of the reverse copying pass is at the tail of the device.
        let first = seen
            .iter()
            .find(|p| p.phase == ImagingPhase::Copying && p.rescued_bytes > 0)
            .unwrap();
        assert!(first.current_pos >= 60 * 1024, "{}", first.current_pos);
    }

    // ---------------------------------------------------------- legacy streaming

    #[test]
    fn copies_and_maps_bad_sectors() {
        let data = pattern(10_000);
        let dev = Faulty {
            inner: MemoryBlockDevice::new(data.clone()),
            bad: 1500..2100,
        };
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            sector_size: 512,
            ..ImagingOptions::default()
        });
        let mut out = Vec::new();
        let mut calls = 0;
        let report = imager
            .image_to_writer(&dev, &mut out, &mut |_| calls += 1)
            .unwrap();
        assert!(report.completed && !report.cancelled);
        assert_eq!(out.len(), data.len());
        // Sectors 1024..1536, 1536..2048 and 2048..2560 overlap the bad range.
        assert_eq!(
            report.bad_ranges,
            vec![BadRange {
                offset: 1024,
                len: 1536
            }]
        );
        assert_eq!(report.bad_bytes, 1536);
        assert!(out[1024..2560].iter().all(|&b| b == 0));
        assert_eq!(&out[..1024], &data[..1024]);
        assert_eq!(&out[2560..], &data[2560..]);
        assert_eq!(calls, 4); // initial + 3 chunks
    }

    #[test]
    fn missing_member_holes_are_zero_filled_not_fatal() {
        // A RAID member is missing for one region (`NotFound`): imaging records the
        // hole and continues instead of aborting as if the device were unplugged.
        struct MissingMember(MemoryBlockDevice);
        impl BlockDevice for MissingMember {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let end = offset + buf.len() as u64;
                if offset < 6144 && end > 5120 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "RAID member 2 is missing",
                    ));
                }
                self.0.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.0.len()
            }
        }
        let data = pattern(16_384);
        let dev = MissingMember(MemoryBlockDevice::new(data.clone()));
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            sector_size: 512,
            ..ImagingOptions::default()
        });
        let mut out = Vec::new();
        let report = imager.image_to_writer(&dev, &mut out, &mut |_| {}).unwrap();
        assert!(report.completed);
        assert_eq!(report.bad_bytes, 1024);
        assert!(out[5120..6144].iter().all(|&b| b == 0));
        assert_eq!(&out[..5120], &data[..5120]);
        assert_eq!(&out[6144..], &data[6144..]);

        let (img, _, report, _) = rescue_mem(&DiskImager::new(opts(4096)), &dev);
        assert_eq!(report.bad_bytes, 1024);
        assert_eq!(&img[..5120], &data[..5120]);
        assert_eq!(&img[6144..], &data[6144..]);
    }

    #[test]
    fn cancellation_stops_early() {
        let dev = MemoryBlockDevice::new(pattern(64 * 1024));
        let stop = Arc::new(AtomicBool::new(false));
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            stop_flag: Arc::clone(&stop),
            ..ImagingOptions::default()
        });
        let mut out = Vec::new();
        let report = imager
            .image_to_writer(&dev, &mut out, &mut |p| {
                if p.bytes_done >= 8192 {
                    stop.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
        assert!(report.cancelled && !report.completed);
        assert_eq!(out.len(), 8192);
    }

    #[test]
    fn image_to_path_writes_json_map_and_refuses_overwrite() {
        let dir = temp_dir("json");
        let img = dir.join("out.img");
        let map = dir.join("out.map.json");
        let data = pattern(5000);
        let dev = Faulty {
            inner: MemoryBlockDevice::new(data),
            bad: 0..10,
        };
        let imager = DiskImager::new(ImagingOptions {
            mapfile: Some(map.clone()),
            ..ImagingOptions::default()
        });
        let report = imager.image_to_path(&dev, &img, &mut |_| {}).unwrap();
        assert!(report.completed);
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 5000);
        let parsed: ImagingReport = serde_json::from_slice(&std::fs::read(&map).unwrap()).unwrap();
        assert_eq!(parsed, report);
        assert_eq!(
            parsed.bad_ranges,
            vec![BadRange {
                offset: 0,
                len: 512
            }]
        );
        // A second run must not clobber the existing image.
        assert!(imager.image_to_path(&dev, &img, &mut |_| {}).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---------------------------------------------------------- map

    #[test]
    fn map_splits_merges_and_counts() {
        let mut m = ImagingMap::new(10_000);
        m.set_range(1000, 500, BlockStatus::Finished);
        m.set_range(1500, 500, BlockStatus::Finished);
        m.set_range(4000, 100, BlockStatus::BadSector);
        assert_eq!(
            m.blocks()
                .iter()
                .map(|b| (b.pos, b.size, b.status))
                .collect::<Vec<_>>(),
            vec![
                (0, 1000, BlockStatus::NonTried),
                (1000, 1000, BlockStatus::Finished),
                (2000, 2000, BlockStatus::NonTried),
                (4000, 100, BlockStatus::BadSector),
                (4100, 5900, BlockStatus::NonTried),
            ]
        );
        assert_eq!(m.bytes(BlockStatus::Finished), 1000);
        assert_eq!(m.bytes(BlockStatus::NonTried), 8900);
        // Overwrite across several blocks, then merge everything back.
        m.set_range(500, 9000, BlockStatus::Finished);
        m.set_range(0, 500, BlockStatus::Finished);
        m.set_range(9500, 1_000_000, BlockStatus::Finished);
        assert_eq!(m.blocks().len(), 1);
        assert!(m.is_complete());
        assert_eq!(m.status_at(9999), Some(BlockStatus::Finished));
        assert_eq!(m.status_at(10_000), None);
        let total: u64 = BlockStatus::ALL.iter().map(|s| m.bytes(*s)).sum();
        assert_eq!(total, 10_000);
    }

    #[test]
    fn ddrescue_mapfile_round_trips_and_parses_gnu_output() {
        let mut m = ImagingMap::new(0x10_0000);
        m.set_range(0, 0x8000, BlockStatus::Finished);
        m.set_range(0x8000, 0x200, BlockStatus::BadSector);
        m.set_range(0x8200, 0x1000, BlockStatus::NonSplit);
        m.set_range(0x9200, 0x10000, BlockStatus::NonTrimmed);
        m.set_current(0x9200, ImagingPhase::Trimming, 1);
        let text = m.to_ddrescue();
        assert!(text.starts_with("# Mapfile."));
        assert!(text.contains("0x00008000  0x00000200  -"));
        assert_eq!(ImagingMap::parse_ddrescue(&text).unwrap(), m);

        // As written by GNU ddrescue 1.27 (interrupted first pass: map shorter than
        // the device), with a decimal field thrown in.
        let gnu = "# Mapfile. Created by GNU ddrescue version 1.27\n\
                   # Command line: ddrescue /dev/sdb disk.img disk.map\n\
                   # Start time:   2026-11-01 10:00:00\n\
                   # Current time: 2026-11-01 10:05:00\n\
                   # Copying non-tried blocks... Pass 1 (forwards)\n\
                   # current_pos  current_status  current_pass\n\
                   0x00020000     ?               1\n\
                   #      pos        size  status\n\
                   0x00000000  0x00010000  +\n\
                   0x00010000  0x00000400  *\n\
                   0x00010400  64512  +\n";
        let mut g = ImagingMap::parse_ddrescue(gnu).unwrap();
        assert_eq!(g.size(), 0x20000);
        assert_eq!(g.current_pos(), 0x20000);
        assert_eq!(g.phase(), ImagingPhase::Copying);
        assert_eq!(g.bytes(BlockStatus::NonTrimmed), 0x400);
        g.fit_to(0x40000).unwrap();
        assert_eq!(g.bytes(BlockStatus::NonTried), 0x20000);
        assert!(g.fit_to(0x100).is_err());

        assert!(ImagingMap::parse_ddrescue("0x0 ?\n0x0 0x10 +\n0x8 0x10 +\n").is_err());
        assert!(ImagingMap::parse_ddrescue("0x0 ?\n0x0 0x10 X\n").is_err());
        assert!(ImagingMap::parse_ddrescue("# only comments\n").is_err());
    }

    #[test]
    fn json_map_round_trips_and_load_sniffs_format() {
        let dir = temp_dir("mapfmt");
        let mut m = ImagingMap::new(4096);
        m.set_range(512, 512, BlockStatus::BadSector);
        m.set_current(512, ImagingPhase::Retrying, 2);
        let json = dir.join("job.json");
        let text = dir.join("job.map");
        m.save(&json).unwrap();
        m.save(&text).unwrap();
        assert!(std::fs::read_to_string(&json)
            .unwrap()
            .contains(MAP_JSON_FORMAT));
        assert!(std::fs::read_to_string(&text).unwrap().starts_with('#'));
        assert_eq!(ImagingMap::load(&json).unwrap(), m);
        assert_eq!(ImagingMap::load(&text).unwrap(), m);
        // Overlapping blocks are rejected on load.
        let bad = br#"{"format":"bringitback-imaging-map/1","size":100,
            "blocks":[{"pos":0,"size":60,"status":"finished"},
                      {"pos":50,"size":50,"status":"bad_sector"}]}"#;
        assert!(ImagingMap::from_json(bad).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---------------------------------------------------------- rescue

    #[test]
    fn skip_ahead_rescues_healthy_regions_first() {
        const MIB: u64 = 1 << 20;
        // 8 MiB disk with a dead 2 MiB zone at 1..3 MiB.
        let dev = SimDisk::new(pattern(8 << 20), (MIB / 512)..(3 * MIB / 512));
        let imager = DiskImager::new(ImagingOptions {
            min_skip_size: 64 << 10,
            skip_size: 1 << 20,
            ..opts(64 << 10)
        });
        let mut rescued_when_trimming = None;
        let mut out = Cursor::new(Vec::new());
        let mut map = ImagingMap::new(dev.len());
        let report = imager
            .rescue(&dev, &mut out, &mut map, &mut |p| {
                if p.phase == ImagingPhase::Trimming && rescued_when_trimming.is_none() {
                    rescued_when_trimming = Some(p.rescued_bytes);
                }
            })
            .unwrap();
        assert!(report.completed);
        let log = dev.log();
        let first_good_past_zone = log
            .iter()
            .position(|&(off, _, ok)| ok && off >= 3 * MIB)
            .unwrap();
        let failures_before = log[..first_good_past_zone].iter().filter(|r| !r.2).count();
        // The zone spans 32 chunks; exponential skipping crosses it in a handful.
        assert!(
            failures_before <= 6,
            "{failures_before} failed reads before rescuing past the bad zone"
        );
        // Every healthy byte was rescued by the copying passes, before any sector work.
        assert_eq!(rescued_when_trimming, Some(6 * MIB));
        assert_eq!(out.into_inner(), dev.expected());
        assert_eq!(
            report.bad_ranges,
            vec![BadRange {
                offset: MIB,
                len: 2 * MIB
            }]
        );
        assert_eq!(map.ranges(BlockStatus::BadSector), vec![(MIB, 3 * MIB)]);
    }

    #[test]
    fn trimming_and_splitting_isolate_exact_bad_sectors() {
        // 1 MiB disk (2048 sectors) with scattered bad sectors, including the last one.
        let bad = [5u64, 6, 300, 1024, 1025, 1026, 2047];
        let dev = SimDisk::new(pattern(1 << 20), bad);
        let imager = DiskImager::new(opts(64 << 10));
        let (image, map, report, seen) = rescue_mem(&imager, &dev);
        assert!(report.completed && !report.cancelled);
        assert_eq!(report.phase, ImagingPhase::Finished);
        assert_eq!(image, dev.expected());
        assert_eq!(
            map.ranges(BlockStatus::BadSector),
            vec![
                (5 * 512, 7 * 512),
                (300 * 512, 301 * 512),
                (1024 * 512, 1027 * 512),
                (2047 * 512, 2048 * 512)
            ]
        );
        assert_eq!(map.bytes(BlockStatus::NonTrimmed), 0);
        assert_eq!(map.bytes(BlockStatus::NonSplit), 0);
        assert_eq!(map.bytes(BlockStatus::NonTried), 0);
        assert_eq!(report.bad_bytes, 7 * 512);
        assert_eq!(report.rescued_bytes, (1 << 20) - 7 * 512);
        let phases: BTreeSet<_> = seen.iter().map(|p| p.phase as u8).collect();
        assert!(phases.contains(&(ImagingPhase::Trimming as u8)));
        let last = seen.last().unwrap();
        assert_eq!(last.bad_areas, 4);
        assert_eq!(last.bad_bytes, 7 * 512);
        assert_eq!(last.non_tried_bytes, 0);
        // Edges are trimmed sector by sector, but healthy chunks and split halves are
        // read whole: far fewer reads than one per sector.
        assert!(dev.log().len() < 1024, "{} reads", dev.log().len());
    }

    #[test]
    fn splitting_runs_on_wide_interiors() {
        // Bad sectors at both edges of a chunk, healthy middle: trimming stops at the
        // edges at once, splitting rescues the interior.
        let dev = SimDisk::new(pattern(256 << 10), [128u64, 255, 200]);
        let imager = DiskImager::new(opts(64 << 10));
        let mut phases = Vec::new();
        let mut out = Cursor::new(Vec::new());
        let mut map = ImagingMap::new(dev.len());
        imager
            .rescue(&dev, &mut out, &mut map, &mut |p| {
                if phases.last() != Some(&p.phase) {
                    phases.push(p.phase);
                }
            })
            .unwrap();
        assert_eq!(
            phases,
            vec![
                ImagingPhase::Copying,
                ImagingPhase::Trimming,
                ImagingPhase::Splitting,
                ImagingPhase::Finished
            ]
        );
        assert_eq!(out.into_inner(), dev.expected());
        assert_eq!(map.areas(BlockStatus::BadSector), 3);
    }

    #[test]
    fn retries_recover_intermittent_sectors() {
        let make = || SimDisk::new(pattern(128 << 10), []).with_flaky(100, 3);
        // Without retries the sector stays bad.
        let dev = make();
        let (_, map, report, _) = rescue_mem(&DiskImager::new(opts(64 << 10)), &dev);
        assert_eq!(map.ranges(BlockStatus::BadSector), vec![(51_200, 51_712)]);
        assert_eq!(report.bad_bytes, 512);
        // Copy, trim and one retry fail; the second retry reads it.
        let dev = make();
        let imager = DiskImager::new(ImagingOptions {
            max_retries: 3,
            ..opts(64 << 10)
        });
        let (image, map, report, seen) = rescue_mem(&imager, &dev);
        assert!(map.is_complete());
        assert_eq!(report.bad_bytes, 0);
        assert_eq!(image, dev.data);
        assert!(seen
            .iter()
            .any(|p| p.phase == ImagingPhase::Retrying && p.pass == 2));
    }

    #[test]
    fn no_retry_mode_only_copies() {
        let dev = SimDisk::new(pattern(128 << 10), [10u64]);
        let imager = DiskImager::new(ImagingOptions {
            retry_bad_sectors: false,
            ..opts(64 << 10)
        });
        let (_, map, report, _) = rescue_mem(&imager, &dev);
        assert!(report.completed);
        assert_eq!(map.ranges(BlockStatus::NonTrimmed), vec![(0, 64 << 10)]);
        assert_eq!(report.bad_bytes, 64 << 10);
    }

    #[test]
    fn cancel_and_resume_produce_identical_image() {
        const MIB: u64 = 1 << 20;
        let bad: Vec<u64> = (600u64..700).chain([5, 2000, 3001, 4095]).collect();
        let make = || SimDisk::new(pattern(2 << 20), bad.clone());
        // Reference: one uninterrupted run.
        let reference_dev = make();
        let (reference, reference_map, _, _) =
            rescue_mem(&DiskImager::new(opts(64 << 10)), &reference_dev);
        assert_eq!(reference, reference_dev.expected());

        let dir = temp_dir("resume");
        let img = dir.join("disk.img");
        let mapfile = dir.join("disk.map");
        let dev = make();
        let stop = Arc::new(AtomicBool::new(false));
        let imager = DiskImager::new(ImagingOptions {
            mapfile_path: Some(mapfile.clone()),
            stop_flag: Arc::clone(&stop),
            ..opts(64 << 10)
        });

        // Run 1: cancelled during the copying phase.
        let r1 = imager
            .image_to_path(&dev, &img, &mut |p| {
                if p.phase == ImagingPhase::Copying && p.rescued_bytes >= MIB / 2 {
                    stop.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
        assert!(r1.cancelled && !r1.completed);
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 2 * MIB);
        let m1 = ImagingMap::load(&mapfile).unwrap();
        assert!(m1.bytes(BlockStatus::NonTried) > 0);
        assert_eq!(m1.bytes(BlockStatus::Finished), r1.rescued_bytes);
        assert!(std::fs::read_to_string(&mapfile)
            .unwrap()
            .starts_with("# Mapfile."));

        // Run 2: resumes, cancelled once trimming starts.
        stop.store(false, Ordering::Relaxed);
        let reads_before = dev.log().len();
        let r2 = imager
            .image_to_path(&dev, &img, &mut |p| {
                if p.phase == ImagingPhase::Trimming {
                    stop.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
        assert!(r2.cancelled);
        // Nothing finished in run 1 was read again.
        for &(off, len, _) in &dev.log()[reads_before..] {
            for (s, e) in m1.ranges(BlockStatus::Finished) {
                assert!(off + len <= s || off >= e, "re-read {off}+{len}");
            }
        }
        let m2 = ImagingMap::load(&mapfile).unwrap();
        assert_eq!(m2.bytes(BlockStatus::NonTried), 0);
        assert_eq!(m2.phase(), ImagingPhase::Trimming);

        // Run 3: completes.
        stop.store(false, Ordering::Relaxed);
        let r3 = imager.image_to_path(&dev, &img, &mut |_| {}).unwrap();
        assert!(r3.completed && !r3.cancelled);
        assert_eq!(std::fs::read(&img).unwrap(), reference);
        let m3 = ImagingMap::load(&mapfile).unwrap();
        assert_eq!(m3.blocks(), reference_map.blocks());
        assert_eq!(m3.phase(), ImagingPhase::Finished);

        // A map without its image cannot be resumed.
        std::fs::remove_file(&img).unwrap();
        assert!(imager.image_to_path(&dev, &img, &mut |_| {}).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resume_from_json_map_and_mismatched_size_fails() {
        let dir = temp_dir("jsonresume");
        let img = dir.join("disk.img");
        let mapfile = dir.join("disk.json");
        let dev = SimDisk::new(pattern(256 << 10), [7u64]);
        let stop = Arc::new(AtomicBool::new(false));
        let imager = DiskImager::new(ImagingOptions {
            mapfile_path: Some(mapfile.clone()),
            stop_flag: Arc::clone(&stop),
            ..opts(32 << 10)
        });
        let r = imager
            .image_to_path(&dev, &img, &mut |p| {
                if p.rescued_bytes >= 64 << 10 {
                    stop.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
        assert!(r.cancelled);
        assert!(std::fs::read_to_string(&mapfile)
            .unwrap()
            .trim_start()
            .starts_with('{'));
        stop.store(false, Ordering::Relaxed);
        let r = imager.image_to_path(&dev, &img, &mut |_| {}).unwrap();
        assert!(r.completed);
        assert_eq!(std::fs::read(&img).unwrap(), dev.expected());
        // The same map against a smaller source is refused.
        let smaller = SimDisk::new(pattern(128 << 10), []);
        assert!(imager.image_to_path(&smaller, &img, &mut |_| {}).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn optical_rescue_preset_recovers_scratched_2048_byte_disc() {
        let opts = ImagingOptions::optical_rescue();
        assert_eq!(opts.chunk_size, 64 << 10);
        assert_eq!(opts.sector_size, 2048);
        assert!(opts.retry_bad_sectors);
        assert!(opts.trim);
        assert!(opts.split);
        assert_eq!(opts.max_retries, 2);
        assert_eq!(opts.min_skip_size, 64 << 10);
        assert_eq!(opts.skip_size, 1 << 20);

        // Simulated 512 KiB (256 x 2048-byte sectors) scratched CD/DVD:
        // - Radial scratch across sectors 30..33 (3 permanently unreadable 2048-byte sectors)
        // - Single marginal sector 100 that fails initially but succeeds on retry.
        struct ScratchedOptical {
            data: Vec<u8>,
            perm_bad: std::ops::Range<u64>,
            flaky_lba: u64,
            flaky_attempts: std::sync::atomic::AtomicU32,
        }
        impl BlockDevice for ScratchedOptical {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                if offset >= self.data.len() as u64 {
                    return Ok(0);
                }
                let n = (buf.len() as u64).min(self.data.len() as u64 - offset) as usize;
                let first_lba = offset / 2048;
                let last_lba = (offset + n as u64 - 1) / 2048;
                if first_lba < self.perm_bad.end && last_lba >= self.perm_bad.start {
                    return Err(std::io::Error::other("optical media read error"));
                }
                if first_lba <= self.flaky_lba && self.flaky_lba <= last_lba {
                    let attempt = self.flaky_attempts.fetch_add(1, Ordering::Relaxed);
                    // Fail copying (0), trimming (1), and retry pass 1 (2); succeed on retry pass 2 (3).
                    if attempt < 3 {
                        return Err(std::io::Error::other("marginal optical sector"));
                    }
                }
                buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
            fn block_size(&self) -> u32 {
                2048
            }
        }

        let total = 256 * 2048;
        let data = pattern(total);
        let dev = ScratchedOptical {
            data: data.clone(),
            perm_bad: 30..33,
            flaky_lba: 100,
            flaky_attempts: std::sync::atomic::AtomicU32::new(0),
        };
        let imager = DiskImager::new(opts);
        let (out, map, report, _) = rescue_mem(&imager, &dev);
        assert!(report.completed);
        assert!(!report.cancelled);
        assert_eq!(report.sector_size, 2048);
        assert_eq!(report.bad_bytes, 3 * 2048);
        assert_eq!(
            report.bad_ranges,
            vec![BadRange {
                offset: 30 * 2048,
                len: 3 * 2048,
            }]
        );
        assert_eq!(report.rescued_bytes, (256 - 3) * 2048);
        assert_eq!(map.bytes(BlockStatus::BadSector), 3 * 2048);
        // Every non-scratched sector (including retried LBA 100) matches exactly!
        assert_eq!(&out[..30 * 2048], &data[..30 * 2048]);
        assert!(out[30 * 2048..33 * 2048].iter().all(|&b| b == 0));
        assert_eq!(&out[33 * 2048..], &data[33 * 2048..]);
    }

    #[test]
    fn latency_tracker_detects_cliff_and_sustained_high_p99() {
        let mut tracker = LatencyTracker::new();
        // 12 healthy reads of 5..12 ms establish a fast baseline (< 50 ms).
        for ms in [6, 8, 5, 10, 7, 9, 12, 8, 6, 7, 11, 8] {
            assert!(tracker.record(ms).is_none());
        }
        assert!(tracker.baseline_p50_ms() < 50);
        assert_eq!(tracker.consecutive_slow(), 0);

        // A single transient spike does not trigger a cliff.
        assert!(tracker.record(2500).is_none());
        assert_eq!(tracker.consecutive_slow(), 1);
        assert!(tracker.record(7).is_none());
        assert_eq!(tracker.consecutive_slow(), 0);

        // 5 consecutive slow reads (> 1500 ms or > 20x baseline) trigger a cliff alert!
        for _ in 0..4 {
            assert!(tracker.record(1600).is_none());
        }
        let alert = tracker.record(1700).unwrap();
        assert!(alert.baseline_p50_ms < 50);
        assert!(alert.recent_p99_ms >= 1700);
        assert_eq!(alert.consecutive_slow, 5);
        assert!(!alert.recommendation.is_empty());

        // Sustained high p99 (> 2000 ms) also triggers even without 5 consecutive slow reads.
        tracker.reset();
        for _ in 0..8 {
            assert!(tracker.record(80).is_none());
        }
        assert!(tracker.record(2200).is_none());
        assert!(tracker.record(80).is_none());
        assert!(tracker.record(2400).is_none());
        assert!(tracker.record(80).is_none());
        let sustained = tracker.record(2500).unwrap();
        assert!(sustained.recent_p99_ms >= 2200);
    }

    #[test]
    fn slow_read_timeout_skips_ahead_in_pass_1_then_finishes() {
        struct SlowZoneDisk {
            data: Vec<u8>,
            slow_range: std::ops::Range<u64>,
            delay: Duration,
            order: Mutex<Vec<u64>>,
        }
        impl BlockDevice for SlowZoneDisk {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let end = (offset + buf.len() as u64).min(self.data.len() as u64);
                if offset >= end {
                    return Ok(0);
                }
                self.order.lock().unwrap().push(offset);
                if offset < self.slow_range.end && end > self.slow_range.start {
                    std::thread::sleep(self.delay);
                }
                let n = (end - offset) as usize;
                buf[..n].copy_from_slice(&self.data[offset as usize..end as usize]);
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
        }

        let chunk = 4096usize;
        let data = pattern(chunk * 8);
        let dev = SlowZoneDisk {
            data: data.clone(),
            slow_range: (chunk as u64)..(chunk as u64 * 3),
            delay: Duration::from_millis(25),
            order: Mutex::new(Vec::new()),
        };
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: chunk,
            sector_size: 512,
            min_skip_size: (chunk * 2) as u64,
            skip_size: (chunk * 4) as u64,
            slow_read_timeout_ms: Some(15),
            ..ImagingOptions::default()
        });
        let (out, map, report, seen) = rescue_mem(&imager, &dev);
        assert!(report.completed && !report.cancelled);
        assert_eq!(out, data);
        assert!(map.is_complete());
        // Pass 1 saw slow read at chunk 1, skipped chunks 2..4, and recorded skipped_slow_bytes!
        let max_skipped = seen.iter().map(|p| p.skipped_slow_bytes).max().unwrap_or(0);
        assert!(max_skipped >= (chunk * 2) as u64, "skipped={max_skipped}");
        // Verify chunk 4 was read BEFORE chunk 2 (proving skip-ahead jumped past the slow zone).
        let order = dev.order.lock().unwrap();
        let pos_c4 = order.iter().position(|&o| o == (chunk * 4) as u64).unwrap();
        let pos_c2 = order.iter().position(|&o| o == (chunk * 2) as u64).unwrap();
        assert!(pos_c4 < pos_c2, "read order={order:?}");
    }

    #[test]
    fn mapfile_file_health_domain_map_and_targeted_retry_ranges() {
        let sector = 512u64;
        let data = pattern(64 * 1024);
        // Sectors 10, 11 (in file A), sector 40 (in file A's second extent), and sector 100
        // (outside file A) fail initially; sectors 10 and 40 succeed on retry, while 11 and
        // 100 remain permanently bad.
        let dev = SimDisk::new(data.clone(), [11, 100])
            .with_flaky(10, 1)
            .with_flaky(40, 1);

        // Initial fast pass (no retry/trim/split): chunks covering 10..12, 40, 100 are NonTrimmed.
        let mut out = Cursor::new(Vec::new());
        let mut map = ImagingMap::new(data.len() as u64);
        let fast = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            sector_size: 512,
            retry_bad_sectors: false,
            skip_size: 0,
            ..ImagingOptions::default()
        });
        let r1 = fast.rescue(&dev, &mut out, &mut map, &mut |_| {}).unwrap();
        assert!(r1.completed);
        assert!(!map.is_complete());

        // File A spans two extents: [8*512, 16*512) (4 KiB) and [38*512, 42*512) (2 KiB).
        let file_extents = [(8 * sector, 8 * sector), (38 * sector, 4 * sector)];
        let bad_in_first = map.bad_ranges_in(8 * sector, 8 * sector);
        assert!(!bad_in_first.is_empty());

        let h_before = map.file_health(&file_extents);
        assert_eq!(h_before.total_bytes, 12 * sector);
        assert!(!h_before.is_clean);
        assert!(h_before.bad_bytes > 0);
        assert!(h_before.bad_sector_count > 0);

        // Export GNU ddrescue domain mapfile for just File A's extents and verify round-trip!
        let domain_txt = map.export_domain_map(&file_extents, data.len() as u64);
        let parsed_domain = ImagingMap::parse_ddrescue(&domain_txt).unwrap();
        assert_eq!(parsed_domain.bytes(BlockStatus::Finished), 12 * sector);
        assert_eq!(
            parsed_domain.bytes(BlockStatus::NonTried),
            data.len() as u64 - 12 * sector
        );
        assert_eq!(
            parsed_domain.status_at(8 * sector),
            Some(BlockStatus::Finished)
        );
        assert_eq!(parsed_domain.status_at(0), Some(BlockStatus::NonTried));

        // Targeted re-imaging of ONLY File A's extents!
        let retrier = DiskImager::new(opts(4096));
        let stats = retrier
            .retry_ranges(&dev, &mut out, &mut map, &file_extents, 2, &mut |_| {})
            .unwrap();
        assert!(stats.completed && !stats.cancelled);

        // File A now has ONLY sector 11 bad (sectors 10 and 40 recovered!).
        let h_after = map.file_health(&file_extents);
        assert_eq!(h_after.total_bytes, 12 * sector);
        assert_eq!(h_after.bad_bytes, sector);
        assert_eq!(h_after.finished_bytes, 11 * sector);
        assert_eq!(h_after.bad_sector_count, 1);
        assert_eq!(h_after.bad_ranges, vec![(11 * sector, sector)]);
        assert!(!h_after.is_clean);

        // Verify patched destination bytes for recovered sectors 10 and 40 match source!
        let img = out.into_inner();
        assert_eq!(
            &img[(10 * sector) as usize..(11 * sector) as usize],
            &data[(10 * sector) as usize..(11 * sector) as usize]
        );
        assert_eq!(
            &img[(40 * sector) as usize..(41 * sector) as usize],
            &data[(40 * sector) as usize..(41 * sector) as usize]
        );
        // Verify sector 100 outside File A's extents was NOT touched (still NonTrimmed)!
        assert_eq!(map.status_at(100 * sector), Some(BlockStatus::NonTrimmed));
    }

    #[test]
    fn pause_on_latency_cliff_stops_cleanly_and_reports_alert() {
        struct CliffDisk {
            data: Vec<u8>,
            cliff_after: u64,
        }
        impl BlockDevice for CliffDisk {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let end = (offset + buf.len() as u64).min(self.data.len() as u64);
                if offset >= end {
                    return Ok(0);
                }
                if offset >= self.cliff_after {
                    // > 20x the 5 ms floor (100 ms), triggering abrupt cliff after 5 reads.
                    std::thread::sleep(Duration::from_millis(110));
                }
                let n = (end - offset) as usize;
                buf[..n].copy_from_slice(&self.data[offset as usize..end as usize]);
                Ok(n)
            }
            fn len(&self) -> u64 {
                self.data.len() as u64
            }
        }

        let chunk = 4096usize;
        let data = pattern(chunk * 20);
        let dev = CliffDisk {
            data,
            cliff_after: (chunk * 10) as u64,
        };
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: chunk,
            sector_size: 512,
            skip_size: 0,
            pause_on_latency_cliff: true,
            ..ImagingOptions::default()
        });
        let (_out, map, report, seen) = rescue_mem(&imager, &dev);
        assert!(report.cancelled && !report.completed);
        assert!(map.bytes(BlockStatus::NonTried) > 0);
        let alert = seen
            .iter()
            .rev()
            .find_map(|p| p.latency_cliff.as_ref())
            .unwrap();
        assert!(alert.baseline_p50_ms < 50);
        assert!(alert.consecutive_slow >= 5);
        assert!(alert.recent_p99_ms >= 100);
    }

    #[test]
    fn retry_ranges_handles_terabyte_range_in_o1_memory_forward_and_backward() {
        // 1. Verify exact forward/backward symmetry on unaligned boundaries.
        let fwd: Vec<(u64, u64)> = SectorRangeIter::new(100, 1200, 512, false).collect();
        let mut rev: Vec<(u64, u64)> = SectorRangeIter::new(100, 1200, 512, true).collect();
        assert_eq!(fwd, vec![(100, 512), (512, 1024), (1024, 1200)]);
        rev.reverse();
        assert_eq!(rev, fwd);

        // 2. Run DiskImager::retry_ranges over a 1 TiB bad range (2^31 sectors, which
        //    would require >32 GiB and OOM if collected into a Vec) and stop after a few
        //    reads, proving O(1) memory iteration on both forward (pass 1) and backward
        //    (pass 2) sweeps.
        struct HugeSparseDisk {
            len: u64,
            stop: Arc<AtomicBool>,
            stop_after: usize,
            reads: Mutex<Vec<u64>>,
        }
        impl BlockDevice for HugeSparseDisk {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let mut log = self.reads.lock().unwrap();
                log.push(offset);
                if log.len() >= self.stop_after {
                    self.stop.store(true, Ordering::Relaxed);
                }
                buf.fill(0x5A);
                Ok(buf.len())
            }
            fn len(&self) -> u64 {
                self.len
            }
        }
        struct NullSink(u64);
        impl Write for NullSink {
            fn write(&mut self, buf: &[u8]) -> Result<usize> {
                self.0 = self.0.saturating_add(buf.len() as u64);
                Ok(buf.len())
            }
            fn flush(&mut self) -> Result<()> {
                Ok(())
            }
        }
        impl Seek for NullSink {
            fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
                self.0 = match pos {
                    SeekFrom::Start(n) => n,
                    SeekFrom::End(d) => (1u64 << 40).saturating_add_signed(d),
                    SeekFrom::Current(d) => self.0.saturating_add_signed(d),
                };
                Ok(self.0)
            }
        }
        impl ImageSink for NullSink {}

        let one_tib: u64 = 1 << 40;
        let stop = Arc::new(AtomicBool::new(false));
        let dev = HugeSparseDisk {
            len: one_tib,
            stop: Arc::clone(&stop),
            stop_after: 4,
            reads: Mutex::new(Vec::new()),
        };
        let mut map = ImagingMap::from_blocks(
            one_tib,
            [MapBlock {
                pos: 0,
                size: one_tib,
                status: BlockStatus::BadSector,
            }],
        )
        .unwrap();
        let imager = DiskImager::new(ImagingOptions {
            chunk_size: 4096,
            sector_size: 512,
            stop_flag: stop,
            ..ImagingOptions::default()
        });
        let mut sink = NullSink(0);
        let stats = imager
            .retry_ranges(&dev, &mut sink, &mut map, &[(0, one_tib)], 2, &mut |_| {})
            .unwrap();
        assert!(stats.cancelled);
        assert_eq!(*dev.reads.lock().unwrap(), vec![0, 512, 1024, 1536]);

        // Also check backward pass behavior on a 1 TiB range via SectorRangeIter directly:
        let last_three: Vec<(u64, u64)> = SectorRangeIter::new(0, one_tib, 512, true)
            .take(3)
            .collect();
        assert_eq!(
            last_three,
            vec![
                (one_tib - 512, one_tib),
                (one_tib - 1024, one_tib - 512),
                (one_tib - 1536, one_tib - 1024),
            ]
        );
    }

    #[test]
    fn imaging_map_load_rejects_oversized_file() {
        let dir = std::env::temp_dir().join(format!(
            "bib_io_map_cap_{}_{}",
            std::process::id(),
            0x5108u32
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("huge.map");
        let f = File::create(&big).unwrap();
        // MAX_MAPFILE_BYTES + 4 KiB sparse file.
        f.set_len(MAX_MAPFILE_BYTES + 4096).unwrap();
        drop(f);

        let err = ImagingMap::load(&big).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("exceeds maximum size"),
            "expected size-cap error, got: {err}"
        );
    }

    #[test]
    fn write_atomic_does_not_clobber_planted_dot_tmp_and_cleans_up_on_rename_failure() {
        let dir = std::env::temp_dir().join(format!(
            "bib_io_atomic_{}_{}",
            std::process::id(),
            0x5111u32
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let map_path = dir.join("rescue.json");
        let planted_tmp = dir.join("rescue.json.tmp");
        std::fs::write(&planted_tmp, b"do-not-clobber").unwrap();

        let m = ImagingMap::new(4096);
        m.save(&map_path).unwrap();
        assert_eq!(ImagingMap::load(&map_path).unwrap(), m);
        assert_eq!(
            std::fs::read(&planted_tmp).unwrap(),
            b"do-not-clobber",
            "write_atomic must not use or overwrite a predictable .tmp path"
        );

        #[cfg(unix)]
        {
            let map2 = dir.join("rescue2.json");
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, b"precious").unwrap();
            std::os::unix::fs::symlink(&victim, dir.join("rescue2.json.tmp")).unwrap();
            m.save(&map2).unwrap();
            assert_eq!(ImagingMap::load(&map2).unwrap(), m);
            assert_eq!(
                std::fs::read(&victim).unwrap(),
                b"precious",
                "symlink planted at .tmp must never be followed"
            );
        }

        // Rename failure (destination is a directory) must clean up its unique temp file.
        let sub = dir.join("fail_dir");
        let target_is_dir = sub.join("as_dir.json");
        std::fs::create_dir_all(&target_is_dir).unwrap();
        assert!(m.save(&target_is_dir).is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&sub)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            leftovers.is_empty(),
            "failed write_atomic left temp files behind: {leftovers:?}"
        );
    }

    #[test]
    fn rescue_retry_phase_streams_1tib_bad_range_without_oom() {
        struct HugeBadDisk {
            len: u64,
            stop: Arc<AtomicBool>,
            stop_after: usize,
            reads: Mutex<Vec<u64>>,
        }
        impl BlockDevice for HugeBadDisk {
            fn read_at(&self, offset: u64, _buf: &mut [u8]) -> Result<usize> {
                let mut log = self.reads.lock().unwrap();
                log.push(offset);
                if log.len() >= self.stop_after {
                    self.stop.store(true, Ordering::Relaxed);
                }
                Err(std::io::Error::other("injected media error"))
            }
            fn len(&self) -> u64 {
                self.len
            }
        }
        struct NoopSink;
        impl Write for NoopSink {
            fn write(&mut self, buf: &[u8]) -> Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> Result<()> {
                Ok(())
            }
        }
        impl Seek for NoopSink {
            fn seek(&mut self, _pos: SeekFrom) -> Result<u64> {
                Ok(0)
            }
        }
        impl ImageSink for NoopSink {}

        let one_tib: u64 = 1 << 40;
        for (first_pass, expected) in [
            (1u32, vec![0u64, 512, 1024]),
            (2u32, vec![one_tib - 512, one_tib - 1024, one_tib - 1536]),
        ] {
            let stop = Arc::new(AtomicBool::new(false));
            let dev = HugeBadDisk {
                len: one_tib,
                stop: Arc::clone(&stop),
                stop_after: 3,
                reads: Mutex::new(Vec::new()),
            };
            let mut map = ImagingMap::from_blocks(
                one_tib,
                [MapBlock {
                    pos: 0,
                    size: one_tib,
                    status: BlockStatus::BadSector,
                }],
            )
            .unwrap();
            let opts = ImagingOptions {
                chunk_size: 4096,
                sector_size: 512,
                max_retries: 2,
                stop_flag: stop,
                ..ImagingOptions::default()
            };
            let mut sink = NoopSink;
            let mut cb = |_: &ImagingProgress| {};
            let now = Instant::now();
            let mut rescue = Rescue {
                opts: &opts,
                dev: &dev,
                out: &mut sink,
                map: &mut map,
                progress: &mut cb,
                sector: 512,
                chunk: 4096,
                buf: vec![0u8; 4096],
                rescued_at_start: 0,
                started: now,
                last_save: now,
                last_report: now,
                latency: LatencyTracker::default(),
                latency_cliff: None,
                skipped_slow_bytes: 0,
            };
            let cancelled = rescue.retry_phase(first_pass).unwrap();
            assert!(cancelled);
            assert_eq!(*dev.reads.lock().unwrap(), expected);
        }
    }
}
