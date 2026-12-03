//! Allocation state from metaslab space maps (and unflushed log space maps).
//!
//! The vdev's `metaslab_array` (a MOS object) lists one space map object per metaslab.
//! Each space map is a log of `ALLOC` / `FREE` records (one-word entries, or two-word
//! entries with the `spacemap_v2` feature) relative to the metaslab start in units of
//! `2^ashift`. Log space maps (`log_spacemap` feature) hold changes not yet flushed to
//! the metaslabs and are replayed on top.

use bib_fs::{BibFsError, BlockBitmap};

use crate::blkptr::VDEV_LABEL_START;
use crate::bytes::corrupt;
use crate::dnode::Dnode;
use crate::dsl::Mos;
use crate::nvlist::NvList;
use crate::pool::Pool;
use crate::zap;

const MAX_SM_BYTES: u64 = 1 << 30;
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

/// Decodes a space map's entries.
pub fn decode_entries(words: &[u64]) -> Vec<SmEntry> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&w) = words.get(i) {
        i += 1;
        if w >> 63 == 0 {
            let run = (w & 0x7FFF) + 1;
            let typ = if (w >> 15) & 1 == 0 {
                SmType::Alloc
            } else {
                SmType::Free
            };
            let off = (w >> 16) & ((1 << 47) - 1);
            out.push((typ, None, off, run));
        } else if w >> 62 == 3 {
            let Some(&w2) = words.get(i) else { break };
            i += 1;
            let run = ((w >> 24) & ((1 << 36) - 1)) + 1;
            let vdev = w & 0xFF_FFFF;
            let typ = if w2 >> 63 == 0 {
                SmType::Alloc
            } else {
                SmType::Free
            };
            out.push((typ, Some(vdev), w2 & !(1 << 63), run));
        }
        // Debug entries (prefix 0b10) carry no allocation data.
    }
    out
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

fn read_space_map(pool: &Pool, meta: &Dnode, obj: u64) -> Result<Vec<u64>, BibFsError> {
    let dn = pool
        .dnode(meta, obj)?
        .ok_or_else(|| corrupt(format!("space map object {obj} missing")))?;
    // space_map_phys_t: smp_object, smp_length, smp_alloc.
    let len = dn.endian.u64(&dn.bonus, 8);
    if len > MAX_SM_BYTES {
        return Err(BibFsError::LimitExceeded("space map too large".into()));
    }
    let raw = pool.read_object(&dn, 0, usize::try_from(len).map_err(|_| corrupt("size"))?)?;
    let bs = dn.data_block_size().max(512);
    let mut words = Vec::with_capacity(raw.len() / 8);
    // Each block's byte order is that of the block; read per block.
    for (blkid, chunk) in raw.chunks(usize::try_from(bs).unwrap_or(512)).enumerate() {
        let e = pool
            .object_l0_bp(&dn, blkid as u64)?
            .map(|b| b.byteorder())
            .unwrap_or(dn.endian);
        for w in chunk.as_chunks::<8>().0 {
            words.push(e.u64(w, 0));
        }
    }
    Ok(words)
}

/// Builds the allocation bitmap of the pool's vdev from the MOS of the live txg.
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
    for ms in 0..count {
        let sm = e.u64(&raw, usize::try_from(ms * 8).unwrap_or(usize::MAX));
        if sm == 0 {
            continue;
        }
        let base = (ms << ms_shift) >> ashift;
        for (t, _, off, run) in decode_entries(&read_space_map(pool, meta, sm)?) {
            bm.set_range(base.saturating_add(off), run, t == SmType::Alloc);
        }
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
            for (_, sm) in logs {
                let Ok(words) = read_space_map(pool, meta, sm) else {
                    continue;
                };
                for (t, vdev, off, run) in decode_entries(&words) {
                    if vdev.unwrap_or(0) != 0 {
                        continue;
                    }
                    let start = (off << 9) >> ashift;
                    let len = ((run << 9) >> ashift).max(1);
                    bm.set_range(start, len, t == SmType::Alloc);
                }
            }
        }
    }
    Ok(bm)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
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
}
