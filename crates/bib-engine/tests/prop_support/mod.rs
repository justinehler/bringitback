//! Shared support of the engine's deterministic property suites (`prop_*.rs`): a
//! SplitMix64 generator (no dependencies, same sequence on every platform) and a
//! builder of scanned sessions made of carved hits over an in-memory disk.
#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
use bib_engine::{
    default_registry, testing, RecoveryContext, ScanMeta, ScanMode, ScanSession, ScanStatus, Source,
};

/// SplitMix64: a tiny, high-quality, fully deterministic generator.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`0` when `n == 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    pub fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + self.below(hi_inclusive - lo + 1)
    }

    pub fn usize(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }

    /// `true` with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize(items.len())]
    }

    #[allow(dead_code)]
    pub fn pick_str<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.usize(items.len())]
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.usize(i + 1);
            items.swap(i, j);
        }
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 8);
        while out.len() < n {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(n);
        out
    }
}

/// One carved hit of [`carved_context`]: `(offset, size, suggested name)`.
pub type Hit = (u64, u64, String);

/// The scan meta of a completed carve-only scan of `source`.
pub fn carve_meta(source: &Source) -> ScanMeta {
    ScanMeta {
        source_path: "mem".into(),
        source_size: source.len(),
        target: source.target(None).unwrap().spec,
        mode: ScanMode::CarveOnly,
        history_id: None,
        status: ScanStatus::Completed,
        started_at: 1_700_000_000_000,
        updated_at: 0,
        finished_at: None,
        metadata_mode: None,
        carve_done: true,
        carve_checkpoint: 0,
        carve_total: 0,
        error: None,
    }
}

pub fn carved_file(i: usize, offset: u64, size: u64, name: &str) -> CarvedFile {
    CarvedFile {
        id: i as u64 + 1,
        kind: SignatureKind::Jpeg,
        category: FileCategory::Photo,
        extension: "jpg",
        mime_type: "image/jpeg",
        offset,
        size,
        confidence: Confidence::High,
        size_validated: true,
        suggested_name: name.to_string(),
        overlaps_known_extent: false,
        known_extent_overlap_bytes: 0,
    }
}

/// A recovery context over the in-memory disk `img` whose session holds `hits` as
/// carved files (all in `/$Carved/Photos`).
pub fn carved_context(img: Vec<u8>, hits: &[Hit]) -> RecoveryContext {
    let source = Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
    let mut session = ScanSession::in_memory().unwrap();
    testing::put_scan_meta(&mut session, &carve_meta(&source)).unwrap();
    let carved: Vec<(CarvedFile, u64)> = hits
        .iter()
        .enumerate()
        .map(|(i, (off, size, name))| (carved_file(i, *off, *size, name), 0))
        .collect();
    testing::insert_carved(&mut session, &carved).unwrap();
    RecoveryContext::with_source(&default_registry(), session, source, None).unwrap()
}

/// Ids of the carved files of `ctx`, in hit order (by offset).
pub fn carved_ids(ctx: &RecoveryContext) -> Vec<i64> {
    let page = ctx
        .session()
        .query_viewport(&bib_engine::ViewportQuery {
            scope: bib_engine::ViewScope::Carved,
            sort: bib_engine::ViewSortKey::Name,
            limit: 10_000,
            ..bib_engine::ViewportQuery::default()
        })
        .unwrap();
    let mut entries = page.entries;
    entries.sort_by_key(|e| e.carved.as_ref().map(|c| c.offset));
    entries.into_iter().map(|e| e.id).collect()
}
