//! Directories: the `dtroot` in the directory inode and `dtpage` B+-tree pages.
//!
//! Entries are 32-byte slots: a head (`ldtentry` in leaves, `idtentry` in internal
//! pages) followed by `dtslot` continuations holding the rest of the UTF-16LE name. The
//! sorted index table (`stbl`) lists the live heads; deleted entries go to the page's
//! free list. JFS overwrites the first two bytes of a freed head (the low 16 bits of the
//! inode number) with the free-list link, so deleted names survive but their inode
//! number does not.

use std::collections::HashSet;

use crate::inode::{bt, PageSource, MAX_TREE_DEPTH, MAX_TREE_PAGES};
use crate::sb::{Pxd, PSIZE};
use bib_io::bytes::{le16, le32, slice, u8_at, utf16_units};

/// Slot size.
pub const SLOT: usize = 32;
/// Slots in a `dtroot`.
pub const ROOT_SLOTS: usize = 9;

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEnt {
    /// Inode number (for deleted entries: only the high 16 bits survive).
    pub ino: u32,
    /// Name.
    pub name: String,
    /// The name was cut short (continuation slots lost).
    pub truncated: bool,
    /// Block of the page holding it (`None`: the in-inode root).
    pub page: Option<u64>,
    /// Head slot index.
    pub slot: usize,
}

/// A directory's entries.
#[derive(Debug, Clone, Default)]
pub struct DirListing {
    /// Live entries.
    pub live: Vec<DirEnt>,
    /// Deleted names found on free lists.
    pub deleted: Vec<DirEnt>,
    /// Parent directory (`idotdot` of the root).
    pub idotdot: u32,
    /// Pages that could not be read or did not validate.
    pub damaged: usize,
    /// Stopped at a limit.
    pub truncated: bool,
    /// Blocks of every page read.
    pub pages: Vec<u64>,
}

/// Name units in a leaf head slot.
pub fn head_units(dir_index: bool) -> usize {
    if dir_index {
        11
    } else {
        13
    }
}

fn i8_at(b: &[u8], off: usize) -> i8 {
    i8::from_le_bytes([u8_at(b, off)])
}

fn units(b: &[u8], off: usize, n: usize) -> Vec<u16> {
    (0..n).map(|k| le16(b, off + 2 * k)).collect()
}

/// A page's slot area and index.
struct Page<'a> {
    b: &'a [u8],
    nslots: usize,
    stbl: Vec<usize>,
    freelist: i8,
    leaf: bool,
}

impl Page<'_> {
    /// Reads the name of the head at slot `si`; returns (units, truncated) and records
    /// the slots used.
    fn name(
        &self,
        si: usize,
        head_off: usize,
        head_n: usize,
        next_off: usize,
        used: &mut HashSet<usize>,
    ) -> (Vec<u16>, bool) {
        let base = si * SLOT;
        let namlen = usize::from(u8_at(self.b, base + next_off + 1));
        let mut out = units(self.b, base + head_off, namlen.min(head_n));
        let mut n = i8_at(self.b, base + next_off);
        let mut steps = 0usize;
        while out.len() < namlen && n >= 0 && steps < self.nslots {
            let s = n as usize;
            if s >= self.nslots || s == 0 || !used.insert(s) {
                break;
            }
            let cnt = usize::try_from(i8_at(self.b, s * SLOT + 1).max(0)).unwrap_or(0);
            let take = cnt.min(15).min(namlen - out.len());
            out.extend(units(self.b, s * SLOT + 2, take));
            n = i8_at(self.b, s * SLOT);
            steps += 1;
        }
        let truncated = out.len() < namlen;
        (out, truncated)
    }
}

fn decode(u: &[u16]) -> String {
    utf16_units(u.iter().copied())
}

/// Live and deleted entries of one leaf page; child extents of an internal one.
struct Parsed {
    live: Vec<(u32, String, bool, usize)>,
    deleted: Vec<(u32, String, bool, usize)>,
    children: Vec<Pxd>,
}

fn parse_page(p: &Page<'_>, dir_index: bool) -> Parsed {
    let mut used: HashSet<usize> = HashSet::new();
    let mut out = Parsed {
        live: Vec::new(),
        deleted: Vec::new(),
        children: Vec::new(),
    };
    let hn = head_units(dir_index);
    for &si in &p.stbl {
        if si == 0 || si >= p.nslots || !used.insert(si) {
            continue;
        }
        if p.leaf {
            let ino = le32(p.b, si * SLOT);
            let (u, t) = p.name(si, 6, hn, 4, &mut used);
            out.live.push((ino, decode(&u), t, si));
        } else {
            let pxd = Pxd::parse(p.b, si * SLOT);
            let _ = p.name(si, 10, 11, 8, &mut used);
            out.children.push(pxd);
        }
    }
    if !p.leaf {
        return out;
    }
    // Free list: freed heads keep their name and the high half of the inode number.
    let mut free: Vec<usize> = Vec::new();
    let mut f = p.freelist;
    let mut seen = HashSet::new();
    while f >= 0 && free.len() < p.nslots {
        let s = f as usize;
        if s == 0 || s >= p.nslots || !seen.insert(s) {
            break;
        }
        free.push(s);
        f = i8_at(p.b, s * SLOT);
    }
    let free_set: HashSet<usize> = free.iter().copied().collect();
    for &s in &free {
        if used.contains(&s) {
            continue;
        }
        let base = s * SLOT;
        let namlen = usize::from(u8_at(p.b, base + 5));
        if namlen == 0 {
            continue;
        }
        let head = units(p.b, base + 6, namlen.min(hn));
        if head.iter().any(|&c| c == 0 || c == u16::from(b'/')) {
            continue;
        }
        let mut name = head;
        let mut n = i8_at(p.b, base + 4);
        let mut steps = 0;
        while name.len() < namlen && n >= 0 && steps < p.nslots {
            let c = n as usize;
            if !free_set.contains(&c) || used.contains(&c) {
                break;
            }
            let take = 15.min(namlen - name.len());
            let more = units(p.b, c * SLOT + 2, take);
            if more.contains(&0) {
                break;
            }
            used.insert(c);
            name.extend(more);
            n = i8_at(p.b, c * SLOT);
            steps += 1;
        }
        used.insert(s);
        let ino_hi = le32(p.b, base) & 0xFFFF_0000;
        let truncated = name.len() < namlen;
        out.deleted.push((ino_hi, decode(&name), truncated, s));
    }
    out
}

fn root_page(root: &[u8]) -> Page<'_> {
    let next = usize::from(u8_at(root, 17)).min(8);
    let stbl = (0..next)
        .map(|k| usize::try_from(i8_at(root, 24 + k)).unwrap_or(0))
        .collect();
    Page {
        b: root,
        nslots: ROOT_SLOTS.min(root.len() / SLOT),
        stbl,
        freelist: i8_at(root, 19),
        leaf: u8_at(root, 16) & bt::LEAF != 0,
    }
}

/// Validates a non-root `dtpage` image read from block `blk` (`None` disables the
/// self-address check) and returns its slot page.
fn dt_page(b: &[u8], blk: Option<u64>) -> Option<Page<'_>> {
    let flag = u8_at(b, 16);
    let next = usize::from(u8_at(b, 17));
    let maxslot = usize::from(u8_at(b, 20));
    let stblindex = usize::from(u8_at(b, 21));
    if flag & bt::ROOT != 0 || flag & (bt::LEAF | bt::INTERNAL) == 0 {
        return None;
    }
    if flag & bt::LEAF != 0 && flag & bt::INTERNAL != 0 {
        return None;
    }
    if !matches!(maxslot, 16 | 32 | 64 | 128) || maxslot * SLOT > b.len() {
        return None;
    }
    if stblindex == 0 || stblindex >= maxslot || next > maxslot {
        return None;
    }
    let stbl_bytes = slice(b, stblindex * SLOT, next);
    if stbl_bytes.len() < next {
        return None;
    }
    if let Some(blk) = blk {
        let selfp = Pxd::parse(b, 24);
        if selfp.addr != blk {
            return None;
        }
    }
    let stbl = stbl_bytes
        .iter()
        .map(|&x| usize::from(x))
        .collect::<Vec<_>>();
    if stbl.iter().any(|&s| s == 0 || s >= maxslot) {
        return None;
    }
    Some(Page {
        b,
        nslots: maxslot,
        stbl,
        freelist: i8_at(b, 19),
        leaf: flag & bt::LEAF != 0,
    })
}

/// Lists the directory whose `dtroot` is `root`.
pub fn read_dtree(root: &[u8], dir_index: bool, bsize: u32, src: &dyn PageSource) -> DirListing {
    let mut out = DirListing {
        idotdot: le32(root, 20),
        ..DirListing::default()
    };
    let p = root_page(root);
    let flag = u8_at(root, 16);
    if flag & (bt::LEAF | bt::INTERNAL) == 0 {
        out.damaged += 1;
        return out;
    }
    let parsed = parse_page(&p, dir_index);
    push_parsed(&mut out, parsed.live, parsed.deleted, None);
    let mut seen: HashSet<u64> = HashSet::new();
    let mut stack: Vec<(Pxd, usize)> = parsed.children.into_iter().map(|c| (c, 1)).collect();
    stack.reverse();
    while let Some((pxd, depth)) = stack.pop() {
        if depth > MAX_TREE_DEPTH || seen.len() >= MAX_TREE_PAGES {
            out.truncated = true;
            break;
        }
        if pxd.is_empty() || !seen.insert(pxd.addr) {
            out.damaged += 1;
            continue;
        }
        let len = (u64::from(pxd.len) * u64::from(bsize)).min(PSIZE as u64) as usize;
        let Some(b) = src.page(pxd.addr, len.max(512)) else {
            out.damaged += 1;
            continue;
        };
        let Some(pg) = dt_page(&b, Some(pxd.addr)) else {
            out.damaged += 1;
            continue;
        };
        out.pages.push(pxd.addr);
        let parsed = parse_page(&pg, dir_index);
        push_parsed(&mut out, parsed.live, parsed.deleted, Some(pxd.addr));
        let mut kids: Vec<(Pxd, usize)> = parsed
            .children
            .into_iter()
            .map(|c| (c, depth + 1))
            .collect();
        kids.reverse();
        stack.extend(kids);
    }
    out
}

type Raw = Vec<(u32, String, bool, usize)>;

fn push_parsed(out: &mut DirListing, live: Raw, deleted: Raw, page: Option<u64>) {
    for (ino, name, truncated, slot) in live {
        out.live.push(DirEnt {
            ino,
            name,
            truncated,
            page,
            slot,
        });
    }
    for (ino, name, truncated, slot) in deleted {
        out.deleted.push(DirEnt {
            ino,
            name,
            truncated,
            page,
            slot,
        });
    }
}

/// An orphaned leaf `dtpage` found in free space at block `blk`: its live and deleted
/// entries, or `None` when the block is not a leaf directory page.
pub fn orphan_leaf(b: &[u8], blk: u64, dir_index: bool) -> Option<DirListing> {
    let pg = dt_page(b, Some(blk))?;
    if !pg.leaf {
        return None;
    }
    let parsed = parse_page(&pg, dir_index);
    if parsed.live.is_empty() && parsed.deleted.is_empty() {
        return None;
    }
    let mut out = DirListing {
        pages: vec![blk],
        ..DirListing::default()
    };
    push_parsed(&mut out, parsed.live, parsed.deleted, Some(blk));
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct None_;
    impl PageSource for None_ {
        fn page(&self, _: u64, _: usize) -> Option<Vec<u8>> {
            None
        }
    }

    fn put_name(b: &mut [u8], off: usize, s: &[u16]) {
        for (i, u) in s.iter().enumerate() {
            b[off + 2 * i..off + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn root_leaf_with_continuation_and_freed_slot() {
        let mut r = vec![0u8; 288];
        r[16] = bt::ROOT | bt::LEAF;
        r[17] = 1;
        r[19] = 3u8; // freelist -> slot 3
        r[20..24].copy_from_slice(&2u32.to_le_bytes());
        r[24] = 1;
        let name: Vec<u16> = "a-rather-long-name.txt".encode_utf16().collect();
        // Head at slot 1, continuation at slot 2.
        r[32..36].copy_from_slice(&7u32.to_le_bytes());
        r[36] = 2;
        r[37] = name.len() as u8;
        put_name(&mut r, 38, &name[..11]);
        r[64] = 0xFF;
        r[65] = (name.len() - 11) as u8;
        put_name(&mut r, 66, &name[11..]);
        // Freed head at slot 3: low 16 bits of the inode replaced by (next, cnt).
        r[96] = 0xFF;
        r[97] = 1;
        r[98..100].copy_from_slice(&0u16.to_le_bytes());
        r[100] = 0xFF;
        r[101] = 7;
        put_name(&mut r, 102, &"old.txt".encode_utf16().collect::<Vec<_>>());
        let l = read_dtree(&r, true, 4096, &None_);
        assert_eq!(l.idotdot, 2);
        assert_eq!(l.live.len(), 1);
        assert_eq!(l.live[0].ino, 7);
        assert_eq!(l.live[0].name, "a-rather-long-name.txt");
        assert_eq!(l.deleted.len(), 1);
        assert_eq!(l.deleted[0].name, "old.txt");
    }
}
