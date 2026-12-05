//! Carving configuration.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::custom_rules::CompiledRule;
use crate::dedup::ExtentIndex;
use crate::types::{CategorySet, SignatureKind};

/// What to do with hits that overlap extents already recovered from APFS
/// metadata (see [`CarveConfig::known_extents`]).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum OverlapPolicy {
    /// Deliver every hit, flagging overlaps with
    /// [`crate::CarvedFile::overlaps_known_extent`].
    #[default]
    Retain,
    /// Suppress hits that overlap any known extent.
    ExcludeAny,
    /// Suppress hits whose overlapped fraction is at least the given value
    /// (0.0 to 1.0).
    ExcludeAtLeast(f64),
}

impl OverlapPolicy {
    pub(crate) fn excludes(self, overlap_bytes: u64, size: u64) -> bool {
        match self {
            OverlapPolicy::Retain => false,
            OverlapPolicy::ExcludeAny => overlap_bytes > 0,
            OverlapPolicy::ExcludeAtLeast(threshold) => {
                size > 0 && overlap_bytes > 0 && overlap_bytes as f64 / size as f64 >= threshold
            }
        }
    }
}

/// Configuration for a carving run.
#[derive(Debug, Clone)]
pub struct CarveConfig {
    /// Block size used for aligned scanning, in bytes. Defaults to 4096, the
    /// APFS block size.
    pub block_size: u64,
    /// Scan every byte offset instead of only block-aligned offsets.
    ///
    /// APFS allocates file extents on block boundaries, so aligned scanning
    /// finds every file that starts an extent and is orders of magnitude
    /// faster. Unaligned scanning finds files embedded at arbitrary offsets
    /// (inside containers, other file systems or disk images).
    pub scan_unaligned: bool,
    /// Categories to report. Defaults to everything except text.
    pub enabled_categories: CategorySet,
    /// Maximum size of a single carved file, per detector family. Kinds
    /// missing from the map use [`SignatureKind::default_max_file_size`].
    pub max_file_size: BTreeMap<SignatureKind, u64>,
    /// Cooperative cancellation flag. Raising it stops the scan at the next
    /// check (every read chunk, and periodically inside long validators).
    pub stop_flag: Arc<AtomicBool>,
    /// First byte of the scan range (candidate start positions).
    pub start_offset: u64,
    /// One past the last byte of the scan range, or `None` for the end of the
    /// source. Files that start inside the range may extend past it.
    pub end_offset: Option<u64>,
    /// After a hit whose size was validated, continue scanning after its end
    /// instead of at the next block. This avoids reporting embedded thumbnails
    /// and container members as separate files.
    pub skip_carved_regions: bool,
    /// Extents already recovered from APFS metadata.
    pub known_extents: Option<Arc<ExtentIndex>>,
    /// Byte ranges (e.g. live intact file data) to skip completely without running
    /// signature detectors. Ranges at least [`Self::min_io_skip_bytes`] long are also
    /// skipped at the I/O layer without reading them from disk; shorter ranges are read
    /// straight through as part of the enclosing sequential chunk so fragmented small
    /// live files never shatter multi-megabyte sequential reads into random HDD seeks.
    pub skip_extents: Option<Arc<ExtentIndex>>,
    /// Shortest coalesced [`Self::skip_extents`] range worth seeking past at the I/O
    /// layer. Defaults to 4 MiB (on spinning disks, seeking past smaller ranges is
    /// dramatically slower than reading straight through sequentially and skipping in RAM).
    pub min_io_skip_bytes: u64,
    /// What to do with hits overlapping [`Self::known_extents`].
    pub overlap_policy: OverlapPolicy,
    /// Size of each sequential read during the scan, in bytes. Rounded down to
    /// a multiple of the block size.
    pub read_chunk_size: usize,
    /// User-defined signature rules (see [`crate::custom_rules`]), carved
    /// alongside the built-in detectors. Rules run after the built-in
    /// detectors at the same position unless
    /// [`crate::custom_rules::CustomRule::prefer_over_builtin`] is set.
    pub custom_rules: Vec<CompiledRule>,
}

impl Default for CarveConfig {
    fn default() -> Self {
        CarveConfig {
            block_size: 4096,
            scan_unaligned: false,
            enabled_categories: CategorySet::default(),
            max_file_size: SignatureKind::ALL
                .iter()
                .map(|k| (*k, k.default_max_file_size()))
                .collect(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            start_offset: 0,
            end_offset: None,
            skip_carved_regions: true,
            known_extents: None,
            skip_extents: None,
            min_io_skip_bytes: 4 << 20,
            overlap_policy: OverlapPolicy::Retain,
            read_chunk_size: 8 << 20,
            custom_rules: Vec::new(),
        }
    }
}

impl CarveConfig {
    /// Same as [`CarveConfig::default`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Maximum carved size for `kind`.
    pub fn max_file_size_for(&self, kind: SignatureKind) -> u64 {
        self.max_file_size
            .get(&kind)
            .copied()
            .unwrap_or_else(|| kind.default_max_file_size())
    }

    /// Sets the maximum carved size for `kind`.
    pub fn set_max_file_size(&mut self, kind: SignatureKind, bytes: u64) {
        self.max_file_size.insert(kind, bytes);
    }

    /// Raises the stop flag.
    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    /// Whether the stop flag is raised.
    pub fn is_stop_requested(&self) -> bool {
        self.stop_flag.load(Ordering::Relaxed)
    }
}
