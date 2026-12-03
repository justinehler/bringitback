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
//! Candidates are confirmed with a fast fingerprint: SHA-256 over the size and the first
//! and last 4 KiB of content, read from the source. The copy from the most trustworthy
//! tier is kept (live, then deleted-in-place, snapshot, checkpoint, journal, orphan,
//! carved); the rest link to it. Copies from the same metadata tier as the kept entry
//! (hard links, for instance) are distinct names and are not flagged.
//!
//! Links are stored in the session; [`SessionFilter::hide_duplicates`] hides them, so the
//! default view shows one clean file while the full list stays available.
//!
//! [`SessionFilter::hide_duplicates`]: crate::session::SessionFilter::hide_duplicates

use std::collections::HashMap;

use bib_fs::EntrySource;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::preview::RecoveryContext;
use crate::session::{DedupCandidate, ScanSession};
use crate::verify::PROBE_LEN;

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
    let head_len = usize::try_from(size.min(PROBE_LEN as u64)).ok()?;
    let head = ctx.read_entry_range(id, 0, head_len).ok()?;
    if head.len() != head_len {
        return None;
    }
    let mut h = Sha256::new();
    h.update(size.to_le_bytes());
    h.update(&head);
    if size > PROBE_LEN as u64 {
        let tail = ctx
            .read_entry_range(id, size - PROBE_LEN as u64, PROBE_LEN)
            .ok()?;
        if tail.len() != PROBE_LEN {
            return None;
        }
        h.update(&tail);
    }
    Some(h.finalize().into())
}

/// Finds duplicates with fingerprint confirmation and records them in the session.
pub fn deduplicate(ctx: &RecoveryContext) -> Result<DedupReport> {
    let mut cache: HashMap<i64, Option<Fingerprint>> = HashMap::new();
    let mut computed = 0u64;
    let mut fp = |c: &DedupCandidate| -> Option<Fingerprint> {
        *cache.entry(c.id).or_insert_with(|| {
            computed += 1;
            fingerprint(ctx, c.id, c.size)
        })
    };
    let mut report = run(ctx.session(), Some(&mut fp))?;
    report.fingerprinted = computed;
    Ok(report)
}

/// Finds duplicates from metadata alone (same first-byte offset and size; no content is
/// read) and records them in the session. Entries without a physical location are not
/// grouped, since only a fingerprint can confirm them.
pub fn deduplicate_session(session: &ScanSession) -> Result<DedupReport> {
    run(session, None)
}

type FingerprintFn<'a> = &'a mut dyn FnMut(&DedupCandidate) -> Option<Fingerprint>;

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
        groups.push((format!("phys:{p}:{size}"), g, false));
    }
    for ((path, size), g) in by_path {
        groups.push((format!("path:{size}:{path}"), g, true));
    }
    for (key, group, needs_fp) in groups {
        if group.len() < 2 || !spans_tiers(&group) {
            continue;
        }
        // Split the group by fingerprint. Without a fingerprint function, physical
        // groups are taken as they are (same bytes on disk) and path groups skipped.
        let subgroups: Vec<Vec<DedupCandidate>> = match fp.as_mut() {
            Some(f) => {
                let mut split: HashMap<Fingerprint, Vec<DedupCandidate>> = HashMap::new();
                for c in group {
                    if let Some(h) = f(&c) {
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
            sub.sort_by_key(|c| (tier_rank(c.source), c.id));
            let Some((keep, rest)) = sub.split_first() else {
                continue;
            };
            let mut flagged = 0u64;
            for c in rest {
                let same_tier = c.source == keep.source && !c.carved && !keep.carved;
                if !same_tier {
                    links.push((c.id, keep.id, key.clone()));
                    flagged += 1;
                }
            }
            if flagged > 0 {
                report.groups += 1;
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
