//! Cross-tier deduplication.
//!
//! A deep scan finds the same file many times: in the live tree, in older checkpoints
//! and snapshots, in orphaned metadata and again as a raw carved hit. Showing every copy
//! buries what the user is looking for, so [`deduplicate`] groups entries that are the
//! same data and flags all but one as duplicates:
//!
//! - entries whose first byte sits at the same target offset with the same size
//!   (`(primary_phys_offset, size)`), across every tier including carved hits;
//! - entries without a physical location (inline, resident or compressed data) that
//!   share a path and size across tiers.
//!
//! Candidates are first split by a fast fingerprint: SHA-256 over the size and the first
//! and last 4 KiB of content, read from the source. That is enough to fold a raw carved
//! hit into a metadata entry, but two *metadata* entries from different tiers (a live
//! file and its snapshot copy, say) are folded only when they provably hold the same
//! bytes: identical complete extent lists, or equal full-content SHA-256. A
//! copy-on-write edit in the middle of a file keeps its size, first block and last
//! 4 KiB, and must not hide the older version.
//!
//! The healthiest copy is kept (intact, partial, unknown, overwritten; an unscored live
//! file counts as intact), then the most trustworthy tier (live, then deleted-in-place,
//! snapshot, checkpoint, journal, orphan); the rest link to it, and carved hits link to
//! the best metadata copy. Copies from the same metadata tier as the kept entry (hard
//! links, for instance) are distinct names and are not flagged.
//!
//! Links are stored in the session; [`SessionFilter::hide_duplicates`] hides them, so the
//! default view shows one clean file while the full list stays available.
//!
//! # Content-hash folding
//!
//! [`find_content_duplicates`] answers a different question: which of a set of entries
//! (a selection, a folder, a whole scan) hold *byte-identical* content, wherever they
//! sit on disk. It works in three stages so that it never hashes a file whose size is
//! unique:
//!
//! 1. group by exact size, with no I/O; sizes seen once are dropped at once;
//! 2. for same-size files, SHA-256 of the first and last 4 KiB (files up to 8 KiB are
//!    read whole and get their full hash here);
//! 3. only files whose partial hashes collide are streamed through a full SHA-256.
//!
//! Each [`DuplicateGroup`] names the best copy as `canonical_id`: the best health
//! (intact, partial, unknown, overwritten; an unscored live file counts as intact), then
//! the most trustworthy tier ([`tier_rank`]), then a clean path (no `$`-prefixed synthetic folder such as `/$Carved`), then the
//! shortest path.
//!
//! [`SessionFilter::hide_duplicates`]: crate::session::SessionFilter::hide_duplicates

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use bib_carver::phash::{compute_perceptual_hash, group_near_duplicates, PerceptualItem};
use bib_fs::{EntryKind, EntrySource};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::category::{extension_of, EntryCategory};
use crate::error::{EngineError, Result};
use crate::preview::RecoveryContext;
use crate::session::{
    ContentLocation, DedupCandidate, HealthState, ScanSession, SessionEntry, SessionFilter,
};
use crate::verify::{ContentStatus, PROBE_LEN};

/// A content fingerprint: SHA-256 of the size and the first and last 4 KiB.
pub type Fingerprint = [u8; 32];

/// Totals of a [`deduplicate`] run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DedupReport {
    /// Groups holding at least one duplicate.
    pub groups: u64,
    /// Entries flagged as duplicates.
    pub duplicates: u64,
    /// Fingerprints computed.
    pub fingerprinted: u64,
}

/// Preference order of tiers (lower is kept).
pub fn tier_rank(source: EntrySource) -> u8 {
    match source {
        EntrySource::Live => 0,
        EntrySource::DeletedFast => 1,
        EntrySource::DeletedSnapshot => 2,
        EntrySource::DeletedCheckpoint => 3,
        EntrySource::DeletedJournal => 4,
        EntrySource::DeletedOrphan => 5,
        EntrySource::RawCarved => 6,
    }
}

/// The fingerprint of entry `id` (`size` bytes), or `None` when it cannot be read.
pub fn fingerprint(ctx: &RecoveryContext, id: i64, size: u64) -> Option<Fingerprint> {
    // One location lookup for both ends.
    let loc = ctx.session().content_location(id).ok()?;
    let mut read = |_: i64, offset: u64, dst: &mut [u8]| ctx.read_location(&loc, offset, dst);
    let head_len = usize::try_from(size.min(PROBE_LEN as u64)).ok()?;
    let mut buf = vec![0u8; head_len];
    if !read_full(&mut read, id, 0, &mut buf).ok()? {
        return None;
    }
    let mut h = Sha256::new();
    h.update(size.to_le_bytes());
    h.update(&buf);
    if size > PROBE_LEN as u64 {
        buf.resize(PROBE_LEN, 0);
        if !read_full(&mut read, id, size - PROBE_LEN as u64, &mut buf).ok()? {
            return None;
        }
        h.update(&buf);
    }
    Some(h.finalize().into())
}

/// Finds duplicates with fingerprint confirmation and records them in the session.
pub fn deduplicate(ctx: &RecoveryContext) -> Result<DedupReport> {
    let mut computed = 0u64;
    let never = AtomicBool::new(false);
    let mut buf: Vec<u8> = Vec::new();
    let mut fp = |c: &DedupCandidate, depth: HashDepth| -> Option<Fingerprint> {
        computed += 1;
        match depth {
            HashDepth::Edges => fingerprint(ctx, c.id, c.size),
            HashDepth::Full => {
                if buf.is_empty() {
                    buf = vec![0u8; FULL_HASH_BUF];
                }
                let loc = ctx.session().content_location(c.id).ok()?;
                let mut read = |_: i64, offset: u64, dst: &mut [u8]| -> Result<usize> {
                    ctx.read_location(&loc, offset, dst)
                };
                full_hash(c.id, c.size, &mut read, &mut buf, &never).ok()?
            }
        }
    };
    let mut report = run(ctx.session(), Some(&mut fp))?;
    report.fingerprinted = computed;
    Ok(report)
}

/// Finds duplicates from metadata alone (same first-byte offset and size; no content is
/// read) and records them in the session. Entries without a physical location are not
/// grouped, since only a fingerprint can confirm them, and copies from different
/// metadata tiers are folded only when their complete extent lists are identical.
pub fn deduplicate_session(session: &ScanSession) -> Result<DedupReport> {
    run(session, None)
}

/// How much content a fingerprint covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashDepth {
    /// Size plus the first and last 4 KiB ([`fingerprint`]).
    Edges,
    /// The whole content.
    Full,
}

type FingerprintFn<'a> = &'a mut dyn FnMut(&DedupCandidate, HashDepth) -> Option<Fingerprint>;

/// Coarse health of a candidate for choosing the copy to keep (lower is better). A live
/// file is allocated in the current tree, so an unscored live copy counts as intact.
fn dedup_health_rank(c: &DedupCandidate) -> u8 {
    if c.source == EntrySource::Live && c.health == HealthState::Unknown {
        return health_rank(HealthState::Intact);
    }
    health_rank(c.health)
}

/// Sort key of a cross-tier copy: lower is kept. Health comes first, so an intact
/// snapshot or checkpoint copy is never hidden behind a damaged live or deleted one.
fn dedup_rank(c: &DedupCandidate) -> (u8, u8, i64) {
    let tier = if c.carved {
        tier_rank(EntrySource::RawCarved)
    } else {
        tier_rank(c.source)
    };
    (dedup_health_rank(c), tier, c.id)
}

/// `true` when two metadata entries from different tiers are proven to hold the same
/// bytes: identical complete extent lists, or equal full-content hashes. Matching edges
/// are not enough: a copy-on-write edit in the middle of a file keeps its size, its
/// first block and its last 4 KiB.
fn same_content(
    a: &DedupCandidate,
    b: &DedupCandidate,
    fp: &mut Option<FingerprintFn<'_>>,
    full: &mut HashMap<i64, Option<Fingerprint>>,
) -> bool {
    if a.size != b.size {
        return false;
    }
    if let (Some(x), Some(y)) = (&a.extents, &b.extents) {
        if x == y {
            return true;
        }
    }
    let Some(f) = fp.as_mut() else {
        return false;
    };
    let mut hash = |c: &DedupCandidate| -> Option<Fingerprint> {
        *full.entry(c.id).or_insert_with(|| f(c, HashDepth::Full))
    };
    match (hash(a), hash(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn run(session: &ScanSession, mut fp: Option<FingerprintFn<'_>>) -> Result<DedupReport> {
    let mut by_phys: HashMap<(u64, u64), Vec<DedupCandidate>> = HashMap::new();
    let mut by_path: HashMap<(String, u64), Vec<DedupCandidate>> = HashMap::new();
    for c in session.dedup_candidates()? {
        match c.primary_phys {
            Some(p) => by_phys.entry((p, c.size)).or_default().push(c),
            None => by_path.entry((c.path.clone(), c.size)).or_default().push(c),
        }
    }
    let mut links: Vec<(i64, i64, String)> = Vec::new();
    let mut report = DedupReport::default();
    let mut groups: Vec<(String, Vec<DedupCandidate>, bool)> = Vec::new();
    for ((p, size), g) in by_phys {
        if g.len() >= 2 && spans_tiers(&g) {
            groups.push((format!("phys:{p}:{size}"), g, false));
        }
    }
    for ((path, size), g) in by_path {
        if g.len() >= 2 && spans_tiers(&g) {
            groups.push((format!("path:{size}:{path}"), g, true));
        }
    }
    // Groups (and the copies inside them) are fingerprinted in on-disk order, so a
    // spinning disk reads forward instead of seeking at random.
    let first_phys = |g: &[DedupCandidate]| g.iter().filter_map(|c| c.primary_phys).min();
    groups.sort_by(|a, b| {
        (first_phys(&a.1).unwrap_or(u64::MAX), &a.0)
            .cmp(&(first_phys(&b.1).unwrap_or(u64::MAX), &b.0))
    });
    for (_, g, _) in &mut groups {
        g.sort_by_key(|c| (c.primary_phys.unwrap_or(u64::MAX), c.id));
    }
    let mut full: HashMap<i64, Option<Fingerprint>> = HashMap::new();
    for (key, group, needs_fp) in groups {
        // Split the group by fingerprint. Without a fingerprint function, physical
        // groups are taken as they are (same first byte on disk) and path groups skipped.
        let subgroups: Vec<Vec<DedupCandidate>> = match fp.as_mut() {
            Some(f) => {
                let mut split: HashMap<Fingerprint, Vec<DedupCandidate>> = HashMap::new();
                for c in group {
                    if let Some(h) = f(&c, HashDepth::Edges) {
                        split.entry(h).or_default().push(c);
                    }
                }
                split.into_values().collect()
            }
            None if needs_fp => continue,
            None => vec![group],
        };
        for mut sub in subgroups {
            if sub.len() < 2 || !spans_tiers(&sub) {
                continue;
            }
            sub.sort_by_key(dedup_rank);
            // Metadata copies first: each joins the best kept copy from another tier
            // that provably holds the same bytes, or is kept itself. Copies from the
            // same tier (hard links, for instance) are distinct names, never folded.
            let mut keepers: Vec<&DedupCandidate> = Vec::new();
            let mut canonicals: HashSet<i64> = HashSet::new();
            let mut flagged = 0u64;
            for c in sub.iter().filter(|c| !c.carved) {
                let mut target = None;
                for k in &keepers {
                    if k.source != c.source && same_content(k, c, &mut fp, &mut full) {
                        target = Some(k.id);
                        break;
                    }
                }
                match target {
                    Some(k) => {
                        links.push((c.id, k, key.clone()));
                        canonicals.insert(k);
                        flagged += 1;
                    }
                    None => keepers.push(c),
                }
            }
            // Carved hits (same first byte and size, matching edges) fold into the best
            // metadata copy; metadata copies are never hidden behind a raw carved hit.
            let mut carved_keep: Option<i64> = keepers.first().map(|k| k.id);
            for c in sub.iter().filter(|c| c.carved) {
                match carved_keep {
                    Some(k) => {
                        links.push((c.id, k, key.clone()));
                        canonicals.insert(k);
                        flagged += 1;
                    }
                    None => carved_keep = Some(c.id),
                }
            }
            if flagged > 0 {
                report.groups += canonicals.len() as u64;
                report.duplicates += flagged;
            }
        }
    }
    session.replace_duplicates(&links)?;
    Ok(report)
}

/// `true` when a group mixes tiers (or holds a carved hit), i.e. could hold duplicates.
fn spans_tiers(group: &[DedupCandidate]) -> bool {
    let Some(first) = group.first() else {
        return false;
    };
    group.iter().any(|c| c.carved || c.source != first.source)
}

// ------------------------------------------------------------------ content hashing

/// Bytes hashed at each end of a file by the partial-hash stage.
pub const PARTIAL_HASH_LEN: usize = 4096;
/// Buffer used to stream a full hash (bounded memory, whatever the file size).
const FULL_HASH_BUF: usize = 1 << 20;

/// Entries with byte-identical content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Lowercase hex SHA-256 of the content.
    pub sha256: String,
    /// Size of each copy in bytes.
    pub size: u64,
    /// The copy to keep (see the [module docs](self) for the ranking).
    pub canonical_id: i64,
    /// The other copies, best first.
    pub duplicate_ids: Vec<i64>,
}

impl DuplicateGroup {
    /// Bytes saved by recovering only the canonical copy.
    pub fn redundant_bytes(&self) -> u64 {
        self.size.saturating_mul(self.duplicate_ids.len() as u64)
    }
}

/// What content deduplication needs to know about an entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ContentCandidate {
    /// Session id.
    pub id: i64,
    /// Content size in bytes.
    pub size: u64,
    /// How it was found.
    pub source: EntrySource,
    /// Coarse recovery health.
    pub health: HealthState,
    /// Absolute path in the session.
    pub path: String,
    /// `true` for raw carved hits.
    pub carved: bool,
}

/// Reads up to `buf.len()` bytes of entry `id` at `offset`; `0` at the end.
pub type ContentReadFn<'a> = &'a mut dyn FnMut(i64, u64, &mut [u8]) -> Result<usize>;

fn health_rank(h: HealthState) -> u8 {
    match h {
        HealthState::Intact => 0,
        HealthState::Partial => 1,
        HealthState::Unknown => 2,
        HealthState::Overwritten => 3,
    }
}

/// `false` for paths through synthetic folders (`/$Carved`, `$Orphans`, NTFS `$Extend`).
fn path_is_clean(path: &str) -> bool {
    !path.split('/').any(|c| c.starts_with('$'))
}

/// Sort key of a copy: lower is kept.
fn keep_rank(c: &ContentCandidate) -> (u8, u8, bool, usize, i64) {
    let tier = if c.carved {
        tier_rank(EntrySource::RawCarved)
    } else {
        tier_rank(c.source)
    };
    let health = if c.source == EntrySource::Live && c.health == HealthState::Unknown {
        HealthState::Intact
    } else {
        c.health
    };
    (
        health_rank(health),
        tier,
        !path_is_clean(&c.path),
        c.path.len(),
        c.id,
    )
}

/// Finds byte-identical files among `entry_ids` (directories, empty files and unknown
/// ids are ignored), reading content from the source through `ctx`. See the
/// [module docs](self) for the three stages and the ranking.
///
/// `on_progress(done, total)` counts files hashed: `total` is the number of same-size
/// candidates, and grows once by the number of files that need a full hash. Returns
/// [`EngineError::Cancelled`] when `stop` is set. Files that cannot be read are left
/// out.
pub fn find_content_duplicates(
    ctx: &RecoveryContext,
    entry_ids: &[i64],
    stop: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Vec<DuplicateGroup>> {
    let session = ctx.session();
    let mut seen = HashSet::with_capacity(entry_ids.len());
    let mut candidates = Vec::with_capacity(entry_ids.len());
    for &id in entry_ids {
        if !seen.insert(id) {
            continue;
        }
        if stop.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        let Some(e) = session.get_entry(id)? else {
            continue;
        };
        if e.kind != EntryKind::File || e.size == 0 {
            continue;
        }
        candidates.push(ContentCandidate {
            id: e.id,
            size: e.size,
            source: e.source,
            health: HealthState::of(&e.health),
            carved: e.is_carved(),
            path: e.path,
        });
    }
    // Hash in on-disk order (unknown locations last).
    let ids: Vec<i64> = candidates.iter().map(|c| c.id).collect();
    let phys = session.first_phys_offsets(&ids)?;
    candidates.sort_by_key(|c| (phys.get(&c.id).copied().unwrap_or(u64::MAX), c.id));
    // Keep the current file's location so streaming it does not re-query SQLite.
    let mut current: Option<(i64, ContentLocation)> = None;
    let mut read = |id: i64, offset: u64, buf: &mut [u8]| -> Result<usize> {
        if current.as_ref().is_none_or(|(cid, _)| *cid != id) {
            current = Some((id, session.content_location(id)?));
        }
        match &current {
            Some((_, loc)) => ctx.read_location(loc, offset, buf),
            None => Ok(0),
        }
    };
    group_content_duplicates(&candidates, &mut read, stop, on_progress)
}

/// The engine of [`find_content_duplicates`] over any content reader.
pub fn group_content_duplicates(
    candidates: &[ContentCandidate],
    read: ContentReadFn<'_>,
    stop: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Vec<DuplicateGroup>> {
    // Stage 1: exact size, no I/O.
    let mut size_count: HashMap<u64, usize> = HashMap::new();
    for c in candidates.iter().filter(|c| c.size > 0) {
        *size_count.entry(c.size).or_default() += 1;
    }
    // Stages 2 and 3 read files in the order given (callers pass them in disk order).
    let same_size: Vec<&ContentCandidate> = candidates
        .iter()
        .filter(|c| c.size > 0 && size_count.get(&c.size).copied().unwrap_or(0) >= 2)
        .collect();
    let mut total = same_size.len() as u64;
    let mut done = 0u64;
    on_progress(done, total);

    // Stage 2: head + tail hash (the full hash for files up to 2 x PARTIAL_HASH_LEN).
    let mut split: HashMap<(u64, [u8; 32]), Vec<usize>> = HashMap::new();
    let mut head = vec![0u8; PARTIAL_HASH_LEN * 2];
    for (i, c) in same_size.iter().enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        if let Some(h) = partial_hash(c, read, &mut head)? {
            split.entry((c.size, h)).or_default().push(i);
        }
        done += 1;
        on_progress(done, total);
    }
    let mut full: HashMap<(u64, [u8; 32]), Vec<&ContentCandidate>> = HashMap::new();
    let mut needs_full: Vec<usize> = Vec::new();
    for ((size, h), g) in split {
        if g.len() < 2 {
            continue;
        }
        if size <= (PARTIAL_HASH_LEN * 2) as u64 {
            full.entry((size, h))
                .or_default()
                .extend(g.iter().filter_map(|&i| same_size.get(i).copied()));
        } else {
            needs_full.extend(g);
        }
    }
    needs_full.sort_unstable();

    // Stage 3: full hash, only where the partial hashes collide.
    total += needs_full.len() as u64;
    on_progress(done, total);
    let mut buf = vec![0u8; FULL_HASH_BUF];
    for c in needs_full.iter().filter_map(|&i| same_size.get(i).copied()) {
        if let Some(h) = full_hash(c.id, c.size, read, &mut buf, stop)? {
            full.entry((c.size, h)).or_default().push(c);
        }
        done += 1;
        on_progress(done, total);
    }

    let mut out: Vec<DuplicateGroup> = full
        .into_iter()
        .filter(|(_, g)| g.len() >= 2)
        .filter_map(|((size, h), mut g)| {
            g.sort_by_key(|c| keep_rank(c));
            let (keep, rest) = g.split_first()?;
            Some(DuplicateGroup {
                sha256: hex(&h),
                size,
                canonical_id: keep.id,
                duplicate_ids: rest.iter().map(|c| c.id).collect(),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.redundant_bytes()
            .cmp(&a.redundant_bytes())
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    Ok(out)
}

/// Reads exactly `buf.len()` bytes at `offset`; `Ok(false)` when the entry ends early
/// or cannot be read.
fn read_full(read: ContentReadFn<'_>, id: i64, offset: u64, buf: &mut [u8]) -> Result<bool> {
    let mut done = 0usize;
    while done < buf.len() {
        let Some(dst) = buf.get_mut(done..) else {
            return Ok(false);
        };
        match read(id, offset.saturating_add(done as u64), dst) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(EngineError::Cancelled) => return Err(EngineError::Cancelled),
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

/// SHA-256 of the first and last [`PARTIAL_HASH_LEN`] bytes (of the whole content for
/// small files, which is then the full hash).
fn partial_hash(
    c: &ContentCandidate,
    read: ContentReadFn<'_>,
    buf: &mut [u8],
) -> Result<Option<[u8; 32]>> {
    let mut h = Sha256::new();
    if c.size <= (PARTIAL_HASH_LEN * 2) as u64 {
        let n = usize::try_from(c.size).unwrap_or(0);
        let Some(all) = buf.get_mut(..n) else {
            return Ok(None);
        };
        if !read_full(read, c.id, 0, all)? {
            return Ok(None);
        }
        h.update(&*all);
    } else {
        let Some(edge) = buf.get_mut(..PARTIAL_HASH_LEN) else {
            return Ok(None);
        };
        if !read_full(read, c.id, 0, edge)? {
            return Ok(None);
        }
        h.update(&*edge);
        if !read_full(read, c.id, c.size - PARTIAL_HASH_LEN as u64, edge)? {
            return Ok(None);
        }
        h.update(&*edge);
    }
    Ok(Some(h.finalize().into()))
}

/// Streams the whole content through SHA-256.
fn full_hash(
    id: i64,
    size: u64,
    read: ContentReadFn<'_>,
    buf: &mut [u8],
    stop: &AtomicBool,
) -> Result<Option<[u8; 32]>> {
    let mut h = Sha256::new();
    let mut pos = 0u64;
    while pos < size {
        if stop.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        let n = usize::try_from(size - pos)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(dst) = buf.get_mut(..n) else {
            return Ok(None);
        };
        if !read_full(read, id, pos, dst)? {
            return Ok(None);
        }
        h.update(&*dst);
        pos += n as u64;
    }
    Ok(Some(h.finalize().into()))
}

use bib_io::bytes::to_hex as hex;

// ------------------------------------------------------------------ perceptual hashing

/// Maximum image file size read into memory for perceptual near-duplicate hashing (32 MiB).
pub const MAX_PERCEPTUAL_IMAGE_BYTES: u64 = 32 << 20;

/// A cluster of visually near-duplicate images found by [`find_perceptual_duplicates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptualDuplicateGroup {
    /// Session id of the representative primary image (intact, highest resolution, named,
    /// largest).
    pub primary_id: i64,
    /// Session ids of the other visually near-duplicate copies (thumbnails, re-saved
    /// copies, etc.).
    pub duplicate_ids: Vec<i64>,
    /// Maximum combined Hamming distance (`max(H(dHash), H(pHash))`) from `primary_id` to
    /// any duplicate in this group.
    pub max_distance: u32,
}

/// Returns `true` when `ext` is a raster image format supported by perceptual hashing.
fn is_perceptual_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "bmp" | "webp" | "tif" | "tiff"
    )
}

/// Finds visually near-duplicate images (such as a full-resolution photo and its
/// thumbnails or re-saved copies) in `session`, reading image bytes through `ctx`.
///
/// Only non-empty JPEG, PNG, BMP, WebP, and TIFF files up to
/// [`MAX_PERCEPTUAL_IMAGE_BYTES`] (32 MiB) are decoded and hashed via
/// [`bib_carver::phash::compute_perceptual_hash`], up to `max_images` images total.
/// Entries are read in on-disk physical order where known, then clustered with
/// [`bib_carver::phash::group_near_duplicates`], selecting the highest-resolution intact
/// named image as `primary_id`.
pub fn find_perceptual_duplicates(
    session: &ScanSession,
    ctx: &RecoveryContext,
    max_distance: u32,
    max_images: usize,
) -> Result<Vec<PerceptualDuplicateGroup>> {
    if max_images == 0 {
        return Ok(Vec::new());
    }

    const PAGE_SIZE: u64 = 500;
    let mut candidates: Vec<SessionEntry> = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = session.query_entries(&SessionFilter {
            kind: Some(EntryKind::File),
            category: Some(EntryCategory::Photo),
            offset,
            limit: PAGE_SIZE,
            ..SessionFilter::default()
        })?;
        if page.entries.is_empty() {
            break;
        }
        let fetched = page.entries.len() as u64;
        for entry in page.entries {
            if entry.size == 0 || entry.size > MAX_PERCEPTUAL_IMAGE_BYTES {
                continue;
            }
            let ext = entry
                .extension
                .as_deref()
                .map(str::to_ascii_lowercase)
                .or_else(|| extension_of(&entry.name));
            if ext.as_deref().is_some_and(is_perceptual_image_ext) {
                candidates.push(entry);
                if candidates.len() >= max_images {
                    break;
                }
            }
        }
        if candidates.len() >= max_images || fetched < PAGE_SIZE {
            break;
        }
        offset = offset.saturating_add(fetched);
    }

    if candidates.len() < 2 {
        return Ok(Vec::new());
    }

    // Read in on-disk physical order to minimize seeks on spinning media.
    let ids: Vec<i64> = candidates.iter().map(|e| e.id).collect();
    let phys = session.first_phys_offsets(&ids)?;
    candidates.sort_by_key(|e| (phys.get(&e.id).copied().unwrap_or(u64::MAX), e.id));

    let mut items: Vec<PerceptualItem> = Vec::with_capacity(candidates.len());
    for entry in &candidates {
        let Ok(uid) = u64::try_from(entry.id) else {
            continue;
        };
        let Ok(len) = usize::try_from(entry.size) else {
            continue;
        };
        let Ok(loc) = session.content_location(entry.id) else {
            continue;
        };
        let mut buf = vec![0u8; len];
        let mut read = |_: i64, off: u64, dst: &mut [u8]| ctx.read_location(&loc, off, dst);
        if !read_full(&mut read, entry.id, 0, &mut buf)? {
            continue;
        }
        let Some(hash) = compute_perceptual_hash(&buf) else {
            continue;
        };
        let content_status = session.content_status(entry.id).ok().flatten();
        let health = HealthState::of(&entry.health);
        let is_intact = match content_status {
            Some(ContentStatus::Verified) => true,
            Some(ContentStatus::ZeroedTrim | ContentStatus::HeaderMismatch) => false,
            Some(ContentStatus::Unchecked) | None => match health {
                HealthState::Intact => true,
                HealthState::Unknown => entry.source == EntrySource::Live,
                HealthState::Partial | HealthState::Overwritten => false,
            },
        };
        let is_named = (!entry.is_carved() && path_is_clean(&entry.path))
            || (entry.is_carved() && !entry.name.starts_with("carved_"));

        items.push(PerceptualItem {
            id: uid,
            hash,
            size: entry.size,
            is_named,
            is_intact,
        });
    }

    let groups = group_near_duplicates(&items, max_distance);
    let out = groups
        .into_iter()
        .filter_map(|g| {
            let primary_id = i64::try_from(g.primary_id).ok()?;
            let duplicate_ids: Vec<i64> = g
                .duplicate_ids
                .into_iter()
                .filter_map(|id| i64::try_from(id).ok())
                .collect();
            if duplicate_ids.is_empty() {
                return None;
            }
            Some(PerceptualDuplicateGroup {
                primary_id,
                duplicate_ids,
                max_distance: g.max_distance,
            })
        })
        .collect();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_are_ordered() {
        let order = [
            EntrySource::Live,
            EntrySource::DeletedFast,
            EntrySource::DeletedSnapshot,
            EntrySource::DeletedCheckpoint,
            EntrySource::DeletedJournal,
            EntrySource::DeletedOrphan,
            EntrySource::RawCarved,
        ];
        for w in order.windows(2) {
            if let [a, b] = w {
                assert!(tier_rank(*a) < tier_rank(*b));
            }
        }
    }

    #[test]
    fn hard_links_in_one_tier_are_not_duplicates() {
        let c = |id, source, carved| DedupCandidate {
            id,
            source,
            size: 10,
            path: format!("/f{id}"),
            primary_phys: Some(4096),
            carved,
            health: HealthState::Unknown,
            extents: None,
        };
        assert!(!spans_tiers(&[
            c(1, EntrySource::Live, false),
            c(2, EntrySource::Live, false)
        ]));
        assert!(spans_tiers(&[
            c(1, EntrySource::Live, false),
            c(2, EntrySource::DeletedCheckpoint, false)
        ]));
        assert!(spans_tiers(&[
            c(1, EntrySource::RawCarved, true),
            c(2, EntrySource::RawCarved, true)
        ]));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod cross_tier_tests {
    use super::*;
    use bib_fs::{ExtentRun, FsEntry, RecoveryHealth};

    const BLOCK: u64 = 4096;

    fn file(id: u64, source: EntrySource, health: RecoveryHealth, blocks: &[u64]) -> FsEntry {
        FsEntry {
            id,
            parent_id: None,
            name: "doc.bin".into(),
            path: "/doc.bin".into(),
            kind: EntryKind::File,
            size: BLOCK * blocks.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            deleted: source != EntrySource::Live,
            source,
            health,
            extents: blocks
                .iter()
                .enumerate()
                .map(|(i, &b)| ExtentRun {
                    logical_offset: i as u64 * BLOCK,
                    phys_offset: Some(b * BLOCK),
                    len: BLOCK,
                })
                .collect(),
            fs_meta: serde_json::Value::Null,
        }
    }

    /// Inserts `entries` and returns the session ids of the files, in order.
    fn insert(session: &mut ScanSession, entries: &[FsEntry]) -> Vec<i64> {
        session
            .insert_fs_entries(entries)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.id)
            .collect()
    }

    /// Simulated reads: each id's content, hashed by edges or whole.
    fn hasher(
        content: HashMap<i64, Vec<u8>>,
    ) -> impl FnMut(&DedupCandidate, HashDepth) -> Option<Fingerprint> {
        move |c, depth| {
            let d = content.get(&c.id)?;
            let mut h = Sha256::new();
            h.update(c.size.to_le_bytes());
            match depth {
                HashDepth::Edges => {
                    let n = d.len().min(PROBE_LEN);
                    h.update(&d[..n]);
                    h.update(&d[d.len() - n..]);
                }
                HashDepth::Full => h.update(d),
            }
            Some(h.finalize().into())
        }
    }

    /// C-H2: a copy-on-write edit in the middle of a file keeps its size, its first
    /// block (so the same first-byte offset) and its first and last 4 KiB. The snapshot
    /// version must stay visible next to the live one.
    #[test]
    fn cow_edit_in_the_middle_is_not_folded_into_the_snapshot_copy() {
        let mut session = ScanSession::in_memory().unwrap();
        let ids = insert(
            &mut session,
            &[
                file(1, EntrySource::Live, RecoveryHealth::Intact, &[10, 11, 12]),
                file(
                    2,
                    EntrySource::DeletedSnapshot,
                    RecoveryHealth::Intact,
                    &[10, 40, 12],
                ),
            ],
        );
        assert_eq!(ids.len(), 2);
        let old: Vec<u8> = (0..3 * BLOCK as usize).map(|i| (i % 251) as u8).collect();
        let mut new = old.clone();
        new[BLOCK as usize + 100] ^= 0xFF;
        let content = HashMap::from([(ids[0], new), (ids[1], old)]);

        // Same edges: the fast fingerprint alone would have folded them.
        let mut fp = hasher(content);
        assert_eq!(
            fp(&cand_of(&session, ids[0]), HashDepth::Edges),
            fp(&cand_of(&session, ids[1]), HashDepth::Edges)
        );
        let report = run(&session, Some(&mut fp)).unwrap();
        assert_eq!(report.duplicates, 0);
        assert!(session.duplicate_links().unwrap().is_empty());

        // Metadata only: different extent lists are never folded either.
        let report = run(&session, None).unwrap();
        assert_eq!(report.duplicates, 0);
        assert!(session.duplicate_links().unwrap().is_empty());
    }

    #[test]
    fn identical_full_content_across_tiers_is_folded() {
        let mut session = ScanSession::in_memory().unwrap();
        let ids = insert(
            &mut session,
            &[
                file(1, EntrySource::Live, RecoveryHealth::Unknown, &[10, 11, 12]),
                file(
                    2,
                    EntrySource::DeletedSnapshot,
                    RecoveryHealth::Intact,
                    &[10, 40, 12],
                ),
            ],
        );
        let data: Vec<u8> = (0..3 * BLOCK as usize).map(|i| (i % 253) as u8).collect();
        let content = HashMap::from([(ids[0], data.clone()), (ids[1], data)]);
        let report = run(&session, Some(&mut hasher(content))).unwrap();
        assert_eq!(report.duplicates, 1);
        // An unscored live copy counts as intact and wins on tier.
        assert_eq!(
            session.duplicate_links().unwrap(),
            HashMap::from([(ids[1], ids[0])])
        );
    }

    /// C-H2: health ranks before tier, so an intact snapshot copy is kept and the
    /// damaged deleted-in-place copy of the same blocks links to it.
    #[test]
    fn intact_snapshot_copy_is_kept_over_a_damaged_deleted_copy() {
        let mut session = ScanSession::in_memory().unwrap();
        let ids = insert(
            &mut session,
            &[
                file(
                    1,
                    EntrySource::DeletedFast,
                    RecoveryHealth::Partial { intact_ratio: 0.5 },
                    &[10, 11, 12],
                ),
                file(
                    2,
                    EntrySource::DeletedSnapshot,
                    RecoveryHealth::Intact,
                    &[10, 11, 12],
                ),
            ],
        );
        // Identical extent lists prove identical bytes without reading anything.
        let report = run(&session, None).unwrap();
        assert_eq!(report.duplicates, 1);
        assert_eq!(
            session.duplicate_links().unwrap(),
            HashMap::from([(ids[0], ids[1])])
        );
    }

    fn cand_of(session: &ScanSession, id: i64) -> DedupCandidate {
        session
            .dedup_candidates()
            .unwrap()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod content_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    /// In-memory file contents with a log of every read.
    #[derive(Default)]
    struct Store {
        files: HashMap<i64, Vec<u8>>,
        unreadable: HashSet<i64>,
        reads: Vec<(i64, u64, usize)>,
    }

    impl Store {
        fn add(&mut self, id: i64, data: Vec<u8>) {
            self.files.insert(id, data);
        }
        fn bytes_read(&self) -> usize {
            self.reads.iter().map(|r| r.2).sum()
        }
        fn run(&mut self, cands: &[ContentCandidate]) -> Vec<DuplicateGroup> {
            let stop = AtomicBool::new(false);
            let Self {
                files,
                unreadable,
                reads,
            } = self;
            let mut read = |id: i64, off: u64, buf: &mut [u8]| -> Result<usize> {
                if unreadable.contains(&id) {
                    return Err(EngineError::Io(std::io::Error::other("bad sector")));
                }
                let data = &files[&id];
                let off = (off as usize).min(data.len());
                let n = buf.len().min(data.len() - off);
                buf[..n].copy_from_slice(&data[off..off + n]);
                reads.push((id, off as u64, n));
                Ok(n)
            };
            group_content_duplicates(cands, &mut read, &stop, &mut |d, t| assert!(d <= t)).unwrap()
        }
    }

    fn cand(
        id: i64,
        size: u64,
        source: EntrySource,
        health: HealthState,
        path: &str,
    ) -> ContentCandidate {
        ContentCandidate {
            id,
            size,
            source,
            health,
            path: path.into(),
            carved: source == EntrySource::RawCarved,
        }
    }

    fn data(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed)
            .collect()
    }

    fn sha(d: &[u8]) -> String {
        hex(&Sha256::digest(d))
    }

    #[test]
    fn unique_sizes_are_never_read() {
        let mut s = Store::default();
        let mut cands = Vec::new();
        for (id, n) in [(1, 10), (2, 5000), (3, 70_000), (4, 1 << 20)] {
            s.add(id, data(n, 0));
            cands.push(cand(
                id,
                n as u64,
                EntrySource::Live,
                HealthState::Intact,
                "/f",
            ));
        }
        // Empty files never group, even with each other.
        s.add(5, Vec::new());
        s.add(6, Vec::new());
        cands.push(cand(5, 0, EntrySource::Live, HealthState::Intact, "/e1"));
        cands.push(cand(6, 0, EntrySource::Live, HealthState::Intact, "/e2"));
        assert!(s.run(&cands).is_empty());
        assert!(s.reads.is_empty());
    }

    #[test]
    fn same_size_different_content_splits_at_the_partial_hash() {
        let mut s = Store::default();
        let n = 300_000;
        for id in 1..=3 {
            s.add(id, data(n, id as u8));
        }
        let cands: Vec<_> = (1..=3)
            .map(|id| cand(id, n as u64, EntrySource::Live, HealthState::Intact, "/x"))
            .collect();
        assert!(s.run(&cands).is_empty());
        // Two 4 KiB reads per file, nothing else.
        assert_eq!(s.reads.len(), 6);
        assert_eq!(s.bytes_read(), 3 * 2 * PARTIAL_HASH_LEN);
    }

    #[test]
    fn equal_edges_are_settled_by_the_full_hash() {
        let mut s = Store::default();
        let n = 3 * FULL_HASH_BUF + 123;
        let a = data(n, 9);
        let mut b = a.clone();
        b[n / 2] ^= 0xFF; // differs only in the middle
        s.add(1, a.clone());
        s.add(2, b);
        s.add(3, a.clone());
        let cands: Vec<_> = (1..=3)
            .map(|id| {
                cand(
                    id,
                    n as u64,
                    EntrySource::Live,
                    HealthState::Intact,
                    "/same",
                )
            })
            .collect();
        let groups = s.run(&cands);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sha256, sha(&a));
        assert_eq!(groups[0].canonical_id, 1);
        assert_eq!(groups[0].duplicate_ids, vec![3]);
        assert_eq!(groups[0].redundant_bytes(), n as u64);
        // Full hashing streams in bounded chunks.
        assert!(s.reads.iter().all(|r| r.2 <= FULL_HASH_BUF));
    }

    #[test]
    fn identical_copies_across_tiers_fold_to_the_intact_live_copy() {
        let mut s = Store::default();
        let photo = data(50_000, 1);
        let other = data(50_000, 2);
        let cands = vec![
            cand(
                10,
                50_000,
                EntrySource::RawCarved,
                HealthState::Unknown,
                "/$Carved/Photos/f0001.jpg",
            ),
            cand(
                11,
                50_000,
                EntrySource::DeletedOrphan,
                HealthState::Intact,
                "/$Orphans/IMG_1.jpg",
            ),
            cand(
                12,
                50_000,
                EntrySource::DeletedCheckpoint,
                HealthState::Intact,
                "/Users/me/Pictures/IMG_1.jpg",
            ),
            cand(
                13,
                50_000,
                EntrySource::Live,
                HealthState::Partial,
                "/Users/me/Desktop/IMG_1.jpg",
            ),
            cand(
                14,
                50_000,
                EntrySource::Live,
                HealthState::Intact,
                "/Users/me/Pictures/IMG_1 copy.jpg",
            ),
            cand(
                15,
                50_000,
                EntrySource::Live,
                HealthState::Intact,
                "/Users/me/Pictures/IMG_1.jpg",
            ),
            cand(
                16,
                50_000,
                EntrySource::Live,
                HealthState::Intact,
                "/Users/me/other.jpg",
            ),
        ];
        for c in &cands[..6] {
            s.add(c.id, photo.clone());
        }
        s.add(16, other);
        let groups = s.run(&cands);
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        assert_eq!(g.sha256, sha(&photo));
        assert_eq!(g.size, 50_000);
        // Intact + live + shortest clean path wins; health ranks before tier, so the
        // intact checkpoint and orphan copies come before the partial live one.
        assert_eq!(g.canonical_id, 15);
        assert_eq!(g.duplicate_ids, vec![14, 12, 11, 13, 10]);
    }

    #[test]
    fn small_files_are_read_once_and_unreadable_ones_left_out() {
        let mut s = Store::default();
        let small = data(3000, 4);
        for id in 1..=3 {
            s.add(id, small.clone());
        }
        s.unreadable.insert(3);
        let cands: Vec<_> = (1..=3)
            .map(|id| {
                cand(
                    id,
                    3000,
                    EntrySource::DeletedFast,
                    HealthState::Unknown,
                    "/s",
                )
            })
            .collect();
        let groups = s.run(&cands);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sha256, sha(&small));
        assert_eq!(
            (groups[0].canonical_id, groups[0].duplicate_ids.clone()),
            (1, vec![2])
        );
        assert_eq!(s.reads.len(), 2);
    }

    #[test]
    fn stop_flag_cancels() {
        let mut s = Store::default();
        s.add(1, data(10_000, 0));
        s.add(2, data(10_000, 0));
        let cands: Vec<_> = (1..=2)
            .map(|id| cand(id, 10_000, EntrySource::Live, HealthState::Intact, "/c"))
            .collect();
        let stop = AtomicBool::new(true);
        let mut read = |_: i64, _: u64, _: &mut [u8]| -> Result<usize> { Ok(0) };
        let err = group_content_duplicates(&cands, &mut read, &stop, &mut |_, _| {}).unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));
    }

    /// Counts reads that reach the device.
    struct Counting {
        inner: bib_io::MemoryBlockDevice,
        reads: Arc<AtomicU64>,
    }
    impl bib_io::BlockDevice for Counting {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.inner.len()
        }
    }

    #[test]
    fn finds_duplicates_through_a_recovery_context() {
        use crate::devices::Source;
        use crate::scanner::{ScanMode, ScanStatus};
        use crate::session::ScanMeta;
        use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};

        let a = data(20_000, 7);
        let mut b = a.clone();
        b[10_000] ^= 1;
        let unique = data(30_000, 8);
        let mut img = vec![0u8; 1 << 20];
        for (off, d) in [
            (64 << 10, &a),
            (256 << 10, &a),
            (512 << 10, &b),
            (768 << 10, &unique),
        ] {
            img[off..off + d.len()].copy_from_slice(d);
        }
        let reads = Arc::new(AtomicU64::new(0));
        let dev = Counting {
            inner: bib_io::MemoryBlockDevice::new(img),
            reads: Arc::clone(&reads),
        };
        let source = Source::from_device("mem", Arc::new(dev)).unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: "mem".into(),
                source_size: source.len(),
                target: spec,
                mode: ScanMode::CarveOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 0,
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        let hit = |id: u64, offset: u64, size: u64| CarvedFile {
            id,
            kind: SignatureKind::Jpeg,
            category: FileCategory::Photo,
            extension: "jpg",
            mime_type: "image/jpeg",
            offset,
            size,
            confidence: Confidence::High,
            size_validated: true,
            suggested_name: format!("f{id:04}.jpg"),
            overlaps_known_extent: false,
            known_extent_overlap_bytes: 0,
        };
        let stored = session
            .insert_carved(&[
                (hit(1, 64 << 10, 20_000), 0),
                (hit(2, 256 << 10, 20_000), 0),
                (hit(3, 512 << 10, 20_000), 0),
                (hit(4, 768 << 10, 30_000), 0),
            ])
            .unwrap();
        let ids: Vec<i64> = stored
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.id)
            .collect();
        let dirs: Vec<i64> = stored
            .iter()
            .filter(|e| e.kind == EntryKind::Directory)
            .map(|e| e.id)
            .collect();
        assert_eq!(ids.len(), 4);
        let ctx = RecoveryContext::with_source(&crate::default_registry(), session, source, None)
            .unwrap();
        let stop = AtomicBool::new(false);

        // Unique sizes (plus folders and unknown ids): no device reads at all.
        reads.store(0, Ordering::Relaxed);
        let mut only_unique = vec![ids[3], ids[3], 9_999];
        only_unique.extend(&dirs);
        let g = find_content_duplicates(&ctx, &only_unique, &stop, &mut |_, _| {}).unwrap();
        assert!(g.is_empty());
        assert_eq!(reads.load(Ordering::Relaxed), 0);

        let mut last = (0, 0);
        let g = find_content_duplicates(&ctx, &ids, &stop, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].sha256, sha(&a));
        assert_eq!(g[0].canonical_id, ids[0]);
        assert_eq!(g[0].duplicate_ids, vec![ids[1]]);
        // 3 same-size files partially hashed, all 3 then fully hashed.
        assert_eq!(last, (6, 6));
    }

    fn png_crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn push_png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        let crc = png_crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    fn encode_rgb_png(w: u32, h: u32, pixel: impl Fn(u32, u32) -> [u8; 3]) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        push_png_chunk(&mut out, b"IHDR", &ihdr);
        let mut raw = Vec::with_capacity(h as usize * (1 + w as usize * 3));
        for y in 0..h {
            raw.push(0);
            for x in 0..w {
                raw.extend_from_slice(&pixel(x, y));
            }
        }
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
        push_png_chunk(&mut out, b"IDAT", &z);
        push_png_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn landscape_pixel(w: u32, h: u32, x: u32, y: u32) -> [u8; 3] {
        let fx = f64::from(x) / f64::from(w);
        let fy = f64::from(y) / f64::from(h);
        let mountain = 0.55 - 0.22 * (fx * 4.5).sin().abs() - 0.08 * (fx * 11.0).cos();
        let dx = fx - 0.75;
        let dy = fy - 0.22;
        if (dx * dx + dy * dy).sqrt() < 0.11 {
            [255, 240, 170]
        } else if fy < mountain {
            [
                (30.0 + 170.0 * fy) as u8,
                (80.0 + 130.0 * fy) as u8,
                (210.0 - 50.0 * fy) as u8,
            ]
        } else {
            let shade = ((fy - mountain) * 280.0).clamp(0.0, 180.0);
            [
                (25.0 + shade * 0.4 + 20.0 * (fx * 9.0).sin().abs()) as u8,
                (55.0 + shade * 0.6) as u8,
                (30.0 + shade * 0.2) as u8,
            ]
        }
    }

    fn checker_pixel(w: u32, h: u32, x: u32, y: u32) -> [u8; 3] {
        let fx = f64::from(x) / f64::from(w);
        let fy = f64::from(y) / f64::from(h);
        let checker = ((fx * 6.0).floor() as i32 + (fy * 5.0).floor() as i32) % 2 == 0;
        let diag = ((fx + fy) * 14.0).sin() > 0.0;
        match (checker, diag) {
            (true, true) => [235, 35, 45],
            (true, false) => [20, 20, 30],
            (false, true) => [245, 245, 250],
            (false, false) => [30, 160, 220],
        }
    }

    #[test]
    fn find_perceptual_duplicates_groups_highres_png_and_thumbnail() {
        use std::sync::Arc;

        use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
        use bib_io::MemoryBlockDevice;

        use crate::devices::{Source, TargetSpec};
        use crate::scanner::{ScanMode, ScanStatus};
        use crate::session::ScanMeta;

        let highres = encode_rgb_png(256, 256, |x, y| landscape_pixel(256, 256, x, y));
        let thumb = encode_rgb_png(64, 64, |x, y| landscape_pixel(64, 64, x, y));
        let distinct = encode_rgb_png(128, 128, |x, y| checker_pixel(128, 128, x, y));

        let mut img = vec![0u8; 1 << 20];
        let off_thumb = 16 * 1024usize;
        let off_high = 128 * 1024usize;
        let off_distinct = 512 * 1024usize;
        img[off_thumb..off_thumb + thumb.len()].copy_from_slice(&thumb);
        img[off_high..off_high + highres.len()].copy_from_slice(&highres);
        img[off_distinct..off_distinct + distinct.len()].copy_from_slice(&distinct);

        let dev = Arc::new(MemoryBlockDevice::new(img));
        let source = Source::from_device("phash-test", dev).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: source.origin().display(),
                source_size: source.len(),
                target: TargetSpec {
                    partition: None,
                    offset_bytes: 0,
                    len_bytes: source.len(),
                },
                mode: ScanMode::CarveOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 1,
                updated_at: 1,
                finished_at: Some(1),
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: source.len(),
                carve_total: source.len(),
                error: None,
            })
            .unwrap();

        let make_hit = |id, offset, size, name: &str| CarvedFile {
            id,
            kind: SignatureKind::Png,
            category: FileCategory::Photo,
            extension: "png",
            mime_type: "image/png",
            offset,
            size,
            confidence: Confidence::High,
            size_validated: true,
            suggested_name: name.into(),
            overlaps_known_extent: false,
            known_extent_overlap_bytes: 0,
        };
        let stored = session
            .insert_carved(&[
                (
                    make_hit(1, off_thumb as u64, thumb.len() as u64, "thumb.png"),
                    0,
                ),
                (
                    make_hit(2, off_high as u64, highres.len() as u64, "photo_full.png"),
                    0,
                ),
                (
                    make_hit(
                        3,
                        off_distinct as u64,
                        distinct.len() as u64,
                        "distinct.png",
                    ),
                    0,
                ),
            ])
            .unwrap();
        let thumb_id = stored.iter().find(|e| e.name == "thumb.png").unwrap().id;
        let high_id = stored
            .iter()
            .find(|e| e.name == "photo_full.png")
            .unwrap()
            .id;

        // Mark both landscape copies verified so resolution decides primary_id.
        session
            .set_content_statuses(&[
                (thumb_id, ContentStatus::Verified),
                (high_id, ContentStatus::Verified),
            ])
            .unwrap();

        let ctx = RecoveryContext::with_source(&crate::default_registry(), session, source, None)
            .unwrap();
        let groups = find_perceptual_duplicates(ctx.session(), &ctx, 8, 100).unwrap();
        assert_eq!(groups.len(), 1, "{groups:?}");
        assert_eq!(groups[0].primary_id, high_id);
        assert_eq!(groups[0].duplicate_ids, vec![thumb_id]);
        assert!(groups[0].max_distance <= 8);
    }
}
