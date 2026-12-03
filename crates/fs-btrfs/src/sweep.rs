//! Tier 2 recovery: sweep the device for orphaned copy-on-write leaf nodes.
//!
//! Btrfs never overwrites a tree block in place. Every commit writes modified leaves to
//! new locations and frees the old ones, so older versions of `INODE_ITEM`,
//! `INODE_REF`, `DIR_INDEX` and `EXTENT_DATA` records linger in free metadata space long
//! after the four superblock backup roots have rolled over. This module scans physical
//! ranges at sector granularity for blocks that carry this filesystem's UUID, pass their
//! checksum and are leaves of a filesystem tree, and merges their records per owning
//! tree (newest leaf generation wins per key).

use std::collections::{BTreeMap, HashSet};

use bib_fs::{BibFsError, BlockDevice};

use crate::btree::{Node, NodeCheck};
use crate::chunk::PhysRange;
use crate::fstree::TreeData;
use crate::structs::{key_type, objectid};

/// Bytes read per I/O.
const SWEEP_CHUNK: usize = 4 << 20;

/// What the sweep found.
#[derive(Debug, Clone, Default)]
pub struct SweepResult {
    /// Merged records per owning tree id.
    pub trees: BTreeMap<u64, TreeData>,
    /// Valid orphaned leaves found.
    pub leaves: u64,
    /// Bytes examined.
    pub bytes_scanned: u64,
    /// Unreadable regions skipped.
    pub read_errors: u64,
}

/// Merges, sorts and clips `ranges` to `[0, dev_len)`.
pub fn normalize_ranges(mut ranges: Vec<PhysRange>, dev_len: u64) -> Vec<PhysRange> {
    ranges.retain(|r| r.len > 0 && r.phys < dev_len);
    ranges.sort_by_key(|r| r.phys);
    let mut out: Vec<PhysRange> = Vec::new();
    for r in ranges {
        let end = r.phys.saturating_add(r.len).min(dev_len);
        match out.last_mut() {
            Some(last) if r.phys <= last.phys + last.len => {
                last.len = last.len.max(end - last.phys);
            }
            _ => out.push(PhysRange {
                phys: r.phys,
                len: end - r.phys,
            }),
        }
    }
    out
}

/// The gaps of `[0, dev_len)` not covered by `used` (normalized).
pub fn complement(used: &[PhysRange], dev_len: u64) -> Vec<PhysRange> {
    let mut out = Vec::new();
    let mut pos = 0u64;
    for r in used {
        if r.phys > pos {
            out.push(PhysRange {
                phys: pos,
                len: r.phys - pos,
            });
        }
        pos = pos.max(r.phys.saturating_add(r.len));
    }
    if pos < dev_len {
        out.push(PhysRange {
            phys: pos,
            len: dev_len - pos,
        });
    }
    out
}

fn read_best_effort(dev: &dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<usize, ()> {
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match dev.read_at(off + done as u64, rest) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(_) => return Err(()),
        }
    }
    Ok(done)
}

/// Is this item type worth keeping from an orphaned leaf?
fn wanted(ty: u8) -> bool {
    matches!(
        ty,
        key_type::INODE_ITEM
            | key_type::INODE_REF
            | key_type::INODE_EXTREF
            | key_type::DIR_INDEX
            | key_type::DIR_ITEM
            | key_type::EXTENT_DATA
    )
}

/// Sweeps `ranges` (normalized physical ranges) for orphaned filesystem-tree leaves.
///
/// Blocks whose logical address is in `live` (reachable from a live tree) are skipped.
/// `progress(done, total)` is called once per I/O chunk; the sweep stops with
/// [`BibFsError::Cancelled`] when `stop` returns `true`.
pub fn sweep(
    dev: &dyn BlockDevice,
    check: NodeCheck,
    sectorsize: u32,
    ranges: &[PhysRange],
    live: &HashSet<u64>,
    stop: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<SweepResult, BibFsError> {
    let mut res = SweepResult::default();
    let nodesize = check.nodesize as usize;
    let step = u64::from(sectorsize.max(512));
    let total: u64 = ranges.iter().map(|r| r.len).sum();
    let mut buf = vec![0u8; SWEEP_CHUNK + nodesize];
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    for r in ranges {
        let mut pos = r.phys.div_ceil(step) * step;
        let end = r.phys.saturating_add(r.len);
        while pos < end {
            if stop() {
                return Err(BibFsError::Cancelled);
            }
            let span = (SWEEP_CHUNK as u64).min(end - pos);
            let want = (span as usize).saturating_add(nodesize).min(buf.len());
            let Some(window) = buf.get_mut(..want) else {
                break;
            };
            let got = match read_best_effort(dev, pos, window) {
                Ok(n) => n,
                Err(()) => {
                    res.read_errors += 1;
                    pos += span;
                    res.bytes_scanned += span;
                    progress(res.bytes_scanned, total);
                    continue;
                }
            };
            let window = window.get(..got).unwrap_or_default();
            let mut off = 0usize;
            while (off as u64) < span {
                if let Some(block) = window.get(off..off + nodesize) {
                    if block.get(0x20..0x30) == Some(&check.fsid[..]) && block.get(0x64) == Some(&0)
                    {
                        consider(block, check, live, &mut seen, &mut res);
                    }
                } else {
                    break;
                }
                off += step as usize;
            }
            pos += span;
            res.bytes_scanned += span;
            progress(res.bytes_scanned, total);
        }
    }
    Ok(res)
}

fn consider(
    block: &[u8],
    check: NodeCheck,
    live: &HashSet<u64>,
    seen: &mut HashSet<(u64, u64)>,
    res: &mut SweepResult,
) {
    let Ok(h) = check.validate(block) else {
        return;
    };
    if h.level != 0 || !objectid::is_fs_tree(h.owner) || live.contains(&h.bytenr) {
        return;
    }
    // DUP copies of the same block are identical: merge once.
    if !seen.insert((h.bytenr, h.generation)) {
        return;
    }
    res.leaves += 1;
    let node = Node::new(h, block.to_vec());
    let tree = res.trees.entry(h.owner).or_default();
    for (key, data) in node.items() {
        if wanted(key.ty) {
            tree.add(h.generation, &key, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_helpers() {
        let r = |phys, len| PhysRange { phys, len };
        let n = normalize_ranges(vec![r(100, 50), r(0, 10), r(120, 100), r(5000, 10)], 1000);
        assert_eq!(n, vec![r(0, 10), r(100, 120)]);
        assert_eq!(complement(&n, 1000), vec![r(10, 90), r(220, 780)]);
        assert_eq!(complement(&[], 5), vec![r(0, 5)]);
    }
}
