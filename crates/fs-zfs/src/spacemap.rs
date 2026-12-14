//! Allocation state from metaslab space maps (and unflushed log space maps).
//!
//! The vdev's `metaslab_array` (a MOS object) lists one space map object per metaslab.
//! Each space map is a log of `ALLOC` / `FREE` records (one-word entries, or two-word
//! entries with the `spacemap_v2` feature) relative to the metaslab start in units of
//! `2^ashift`. Log space maps (`log_spacemap` feature) hold changes not yet flushed to
//! the metaslabs and are replayed on top.

use std::collections::HashSet;

use bib_fs::{BibFsError, BlockBitmap};

use crate::blkptr::VDEV_LABEL_START;
use crate::bytes::corrupt;
use crate::dnode::Dnode;
use crate::dsl::Mos;
use crate::nvlist::NvList;
use crate::pool::Pool;
use crate::zap;

/// Largest single space map accepted, after its `smp_length` is clamped to the blocks
/// the object actually has.
const MAX_SM_BYTES: u64 = 1 << 30;
/// Space-map bytes walked for the whole pool (every metaslab and log space map, holes
/// included). Real pools condense their space maps far below this; it bounds the I/O
/// and decoding a hostile MOS can demand.
pub const MAX_TOTAL_SM_BYTES: u64 = 2 << 30;
/// Bytes charged for each space map at least, so a flood of empty ones is bounded too.
const MIN_SM_CHARGE: u64 = 512;
/// Bitmap words all entries together may touch: one hostile entry can span a whole
/// metaslab, so the entry count alone does not bound the work.
const MAX_BITMAP_WORK: u64 = 1 << 32;
/// MOS object directory entry of the log space map ZAP.
pub const LOG_SPACEMAP_ZAP: &str = "com.delphix:log_spacemap_zap";

/// Space map entry kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmType {
    /// Allocated.
    Alloc,
    /// Freed.
    Free,
}

/// A decoded space map record: `(type, vdev or None, offset units, run units)`.
pub type SmEntry = (SmType, Option<u64>, u64, u64);

/// Incremental space map decoder: words are fed one at a time (block by block), so a
/// space map never has to be materialised; the first word of a two-word entry is
/// carried across a block boundary.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmDecoder {
    pending: Option<u64>,
}

impl SmDecoder {
    /// Feeds one word; returns the entry it completes, if any.
    pub fn push(&mut self, w: u64) -> Option<SmEntry> {
        if let Some(w1) = self.pending.take() {
            let run = ((w1 >> 24) & ((1 << 36) - 1)) + 1;
            let vdev = w1 & 0xFF_FFFF;
            let typ = if w >> 63 == 0 {
                SmType::Alloc
            } else {
                SmType::Free
            };
            return Some((typ, Some(vdev), w & !(1 << 63), run));
        }
        if w >> 63 == 0 {
            let run = (w & 0x7FFF) + 1;
            let typ = if (w >> 15) & 1 == 0 {
                SmType::Alloc
            } else {
                SmType::Free
            };
            let off = (w >> 16) & ((1 << 47) - 1);
            return Some((typ, None, off, run));
        }
        if w >> 62 == 3 {
            self.pending = Some(w);
        }
        // Debug entries (prefix 0b10) carry no allocation data.
        None
    }
}

/// Decodes a space map's entries.
pub fn decode_entries(words: &[u64]) -> Vec<SmEntry> {
    let mut d = SmDecoder::default();
    words.iter().filter_map(|&w| d.push(w)).collect()
}

/// Encodes one-word entries (test generators).
pub fn encode_one_word(entries: &[(SmType, u64, u64)]) -> Vec<u64> {
    entries
        .iter()
        .map(|&(t, off, run)| {
            (off << 16) | (u64::from(t == SmType::Free) << 15) | (run.saturating_sub(1) & 0x7FFF)
        })
        .collect()
}

/// Pool-wide limits on the space maps one bitmap build may walk.
#[derive(Debug, Default)]
struct Budget {
    bytes: u64,
    work: u64,
}

impl Budget {
    fn charge_bytes(&mut self, n: u64) -> Result<(), BibFsError> {
        self.bytes = self.bytes.saturating_add(n.max(MIN_SM_CHARGE));
        if self.bytes > MAX_TOTAL_SM_BYTES {
            return Err(BibFsError::LimitExceeded(format!(
                "space maps exceed {MAX_TOTAL_SM_BYTES} bytes in total"
            )));
        }
        Ok(())
    }

    fn charge_run(&mut self, run: u64) -> Result<(), BibFsError> {
        self.work = self.work.saturating_add(1 + run / 64);
        if self.work > MAX_BITMAP_WORK {
            return Err(BibFsError::LimitExceeded(
                "space map entries cover too much of the vdev".into(),
            ));
        }
        Ok(())
    }
}

/// Streams the entries of space map object `obj` into `apply`, one block at a time.
/// Its length is `smp_length` clamped to the blocks the object really has (a hostile
/// length over a hole-only object reads nothing), holes are skipped, and every byte
/// walked is charged to `budget`. Each entry's run, capped at `run_cap`, is charged
/// to the bitmap work budget before `apply` sees it.
fn for_each_entry(
    pool: &Pool,
    meta: &Dnode,
    obj: u64,
    run_cap: u64,
    budget: &mut Budget,
    apply: &mut dyn FnMut(SmEntry),
) -> Result<(), BibFsError> {
    let dn = pool
        .dnode(meta, obj)?
        .ok_or_else(|| corrupt(format!("space map object {obj} missing")))?;
    let bs = dn.data_block_size().max(512);
    // space_map_phys_t: smp_object, smp_length, smp_alloc.
    let smp_length = dn.endian.u64(&dn.bonus, 8);
    let len = smp_length.min(dn.maxblkid.saturating_add(1).saturating_mul(bs));
    if len > MAX_SM_BYTES {
        return Err(BibFsError::LimitExceeded(format!(
            "space map object {obj} of {len} bytes"
        )));
    }
    budget.charge_bytes(len)?;
    let mut dec = SmDecoder::default();
    for blkid in 0..len.div_ceil(bs) {
        let Some(b) = pool.read_object_block(&dn, blkid)? else {
            continue;
        };
        let want = usize::try_from((len - blkid * bs).min(bs)).unwrap_or(usize::MAX);
        let data = b.data.get(..want.min(b.data.len())).unwrap_or_default();
        // Each block's byte order is that of the block.
        for w in data.as_chunks::<8>().0 {
            if let Some(e) = dec.push(b.endian.u64(w, 0)) {
                budget.charge_run(e.3.min(run_cap))?;
                apply(e);
            }
        }
    }
    Ok(())
}

/// Builds the allocation bitmap of the pool's vdev from the MOS of the live txg.
///
/// Space maps are decoded block by block straight into the bitmap, each object at
/// most once, within pool-wide byte and work budgets: a hostile MOS (huge lengths,
/// one space map shared by a million metaslabs) cannot exhaust memory or stall.
pub fn build(pool: &Pool, mos: &Mos, vdev_tree: &NvList) -> Result<BlockBitmap, BibFsError> {
    let ashift = vdev_tree
        .u64("ashift")
        .filter(|a| (9..=16).contains(a))
        .unwrap_or(9);
    let ms_shift = vdev_tree
        .u64("metaslab_shift")
        .filter(|s| (ashift..=40).contains(s))
        .ok_or_else(|| corrupt("vdev has no metaslab_shift"))?;
    let asize = vdev_tree
        .u64("asize")
        .ok_or_else(|| corrupt("vdev has no asize"))?;
    let ms_array = vdev_tree
        .u64("metaslab_array")
        .ok_or_else(|| corrupt("vdev has no metaslab_array"))?;
    let meta = mos.meta();
    let arr = pool
        .dnode(meta, ms_array)?
        .ok_or_else(|| corrupt("metaslab array missing"))?;
    let count = asize >> ms_shift;
    if count > 1 << 20 {
        return Err(BibFsError::LimitExceeded("too many metaslabs".into()));
    }
    let raw = pool.read_object(
        &arr,
        0,
        usize::try_from(count * 8).map_err(|_| corrupt("size"))?,
    )?;
    let e = pool
        .object_l0_bp(&arr, 0)?
        .map(|b| b.byteorder())
        .unwrap_or(arr.endian);
    let unit = 1u64 << ashift;
    let mut bm = BlockBitmap::new(VDEV_LABEL_START, unit as u32, asize >> ashift, false)?;
    let ms_units = (1u64 << ms_shift) >> ashift;
    let mut budget = Budget::default();
    let mut seen: HashSet<u64> = HashSet::new();
    for ms in 0..count {
        let sm = e.u64(&raw, usize::try_from(ms * 8).unwrap_or(usize::MAX));
        if sm == 0 {
            continue;
        }
        let base = ms * ms_units;
        if !seen.insert(sm) {
            // OpenZFS never shares a space map between metaslabs: this metaslab's
            // state is unknown, so it is conservatively reported as allocated.
            budget.charge_run(ms_units)?;
            bm.set_range(base, ms_units, true);
            continue;
        }
        for_each_entry(pool, meta, sm, ms_units, &mut budget, &mut |(
            t,
            _,
            off,
            run,
        )| {
            // Entries are metaslab-relative; anything past the metaslab is damage.
            if off < ms_units {
                bm.set_range(base + off, run.min(ms_units - off), t == SmType::Alloc);
            }
        })?;
    }
    // Unflushed changes in log space maps (offsets in 512-byte units from vdev start).
    if let Some(zobj) = mos.objdir.get(LOG_SPACEMAP_ZAP) {
        if let Some(zdn) = pool.dnode(meta, zobj)? {
            let mut logs: Vec<(u64, u64)> = zap::read(pool, &zdn)?
                .entries
                .iter()
                .filter_map(|x| Some((x.key_u64()?, x.value()?)))
                .collect();
            logs.sort_unstable();
            let vdev_units = asize >> ashift;
            for (_, sm) in logs {
                if !seen.insert(sm) {
                    continue;
                }
                let r = for_each_entry(
                    pool,
                    meta,
                    sm,
                    vdev_units,
                    &mut budget,
                    &mut |(t, vdev, off, run)| {
                        if vdev.unwrap_or(0) != 0 {
                            return;
                        }
                        let start = off.saturating_mul(512) >> ashift;
                        let len = (run.saturating_mul(512) >> ashift).max(1);
                        bm.set_range(start, len, t == SmType::Alloc);
                    },
                );
                // Budgets bound the whole pool: never skip past them. Any other error
                // (an unreadable log space map) leaves the metaslab state as is.
                if let Err(e @ BibFsError::LimitExceeded(_)) = r {
                    return Err(e);
                }
            }
        }
    }
    Ok(bm)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn entries() {
        let w = encode_one_word(&[(SmType::Alloc, 10, 4), (SmType::Free, 11, 1)]);
        let mut words = w.clone();
        words.push((2 << 62) | 5); // debug entry
        words.push((3 << 62) | (99 << 24) | 7);
        words.push((1 << 63) | 1234);
        let d = decode_entries(&words);
        assert_eq!(d[0], (SmType::Alloc, None, 10, 4));
        assert_eq!(d[1], (SmType::Free, None, 11, 1));
        assert_eq!(d[2], (SmType::Free, Some(7), 1234, 100));
        assert_eq!(d.len(), 3);
    }

    #[test]
    fn streaming_decoder_carries_two_word_entries_across_blocks() {
        let mut words = encode_one_word(&[(SmType::Alloc, 1, 2)]);
        words.push((3 << 62) | (9 << 24) | 3);
        words.push(77);
        words.extend(encode_one_word(&[(SmType::Free, 5, 1)]));
        let whole = decode_entries(&words);
        assert_eq!(whole.len(), 3);
        // Fed in two "blocks" split between the two words of the second entry.
        let mut d = SmDecoder::default();
        let mut streamed: Vec<SmEntry> = words[..2].iter().filter_map(|&w| d.push(w)).collect();
        streamed.extend(words[2..].iter().filter_map(|&w| d.push(w)));
        assert_eq!(streamed, whole);
        assert_eq!(whole[1], (SmType::Alloc, Some(3), 77, 10));
        // A dangling first word yields nothing.
        assert!(decode_entries(&words[1..2]).is_empty());
    }

    #[test]
    fn budgets_are_enforced() {
        let mut b = Budget::default();
        b.charge_bytes(MAX_TOTAL_SM_BYTES - MIN_SM_CHARGE).unwrap();
        b.charge_bytes(0).unwrap();
        assert!(matches!(
            b.charge_bytes(0),
            Err(BibFsError::LimitExceeded(_))
        ));
        let mut b = Budget::default();
        // A million empty space maps still fit; a billion entries spanning whole
        // metaslabs do not.
        for _ in 0..1_000_000 {
            b.charge_bytes(0).unwrap();
        }
        let mut b2 = Budget::default();
        let mut failed = false;
        for _ in 0..1_000_000 {
            if b2.charge_run(1 << 31).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        assert!(b.charge_run(64).is_ok());
    }
}
