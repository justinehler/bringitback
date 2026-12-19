//! `MSB+` B+ tree nodes ("ministore" tables).
//!
//! A node starts with a table/index-root header whose leading `u32` is its total
//! inclusive byte length in ReFS (`0x08` on non-root nodes, `>= 0x28` on root nodes;
//! `0` in synthetic images with only a 4-byte length field), followed by a 32-byte or
//! 40-byte (`0x28`) node header. Offsets in the node header are relative to the node
//! header itself:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | data area start (`0x20` or `0x28`) |
//! | 4 | 4 | data area end (first free byte) |
//! | 8 | 4 | free bytes |
//! | 12 | 1 | level (0 = leaf) |
//! | 13 | 1 | flags (1 = inner, 2 = root) |
//! | 16 | 4 | index start |
//! | 20 | 4 | index entry count |
//! | 24/32 | 4 | index end |
//!
//! The index is an array of 4-byte entries whose low 16 bits hold the row offset
//! (the upper 16 bits may hold flags or `0xFFFF` sentinels on real ReFS volumes). A
//! row is `size: u32`, `key offset: u16`, `key size: u16`, `flags: u16`, `value
//! offset: u16`, `value size: u16`, reserved `u16`, then key and value (offsets
//! relative to the row). Inner-node values are block references to child nodes.
//! Removing a row only drops its index entry, so the row bytes stay in the data area
//! until compaction: [`Node::slack`] returns them for recovery.
//!
//! [`walk`] / [`walk_mapped`] reads a tree level by level, translating virtual LCNs
//! through the Container Table when present, and assembles rows in depth-first order.

use std::collections::{BTreeMap, HashMap, HashSet};

use bib_fs::BlockDevice;
use bib_io::bytes::{le16, le32, slice, u8_at};

use crate::meta::{
    checked_header, checked_header_any, read_blocks, read_ref_block, BlockRef, ContainerMap,
};
use crate::vbr::Geometry;

/// Row flag marking a deleted row.
pub const ROW_DELETED: u16 = 0x0004;
/// Minimum bytes of the node header (32 in synthetic/v1, 40 = `0x28` in ReFS 3.x).
pub const NODE_HEADER: usize = 32;
/// Bytes of a row header.
pub const ROW_HEADER: usize = 16;
/// Most index entries per node.
pub const MAX_INDEX: usize = 1 << 16;
/// Deepest tree walked.
pub const MAX_LEVELS: usize = 32;

/// One row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Row {
    /// Key bytes.
    pub key: Vec<u8>,
    /// Value bytes.
    pub value: Vec<u8>,
    /// Row flags.
    pub flags: u16,
    /// Offset of the row within its node.
    pub offset: usize,
    /// Metadata block holding the row (`0` for embedded tables).
    pub block: u64,
}

/// A parsed node.
#[derive(Debug, Clone, Default)]
pub struct Node {
    /// Level (0 = leaf).
    pub level: u8,
    /// Node flags.
    pub flags: u8,
    /// Rows referenced by the index.
    pub rows: Vec<Row>,
    /// Rows left in the data area without an index entry, or flagged deleted.
    pub slack: Vec<Row>,
}

fn parse_row(b: &[u8], n: usize, o: usize, lo: usize, hi: usize) -> Option<Row> {
    let at = n.checked_add(o)?;
    if at < lo || at.checked_add(ROW_HEADER)? > hi {
        return None;
    }
    let size = le32(b, at) as usize;
    if size < ROW_HEADER || at.checked_add(size)? > hi {
        return None;
    }
    let ko = usize::from(le16(b, at + 4));
    let ks = usize::from(le16(b, at + 6));
    let vo = usize::from(le16(b, at + 10));
    let vs = usize::from(le16(b, at + 12));
    if ko.checked_add(ks)? > size || vo.checked_add(vs)? > size {
        return None;
    }
    Some(Row {
        key: slice(b, at + ko, ks).to_vec(),
        value: slice(b, at + vo, vs).to_vec(),
        flags: le16(b, at + 8),
        offset: o,
        block: 0,
    })
}

fn parse_node_at(b: &[u8], n: usize) -> Option<Node> {
    if n.checked_add(NODE_HEADER)? > b.len() {
        return None;
    }
    let ds = le32(b, n) as usize;
    let de = le32(b, n + 4) as usize;
    let level = u8_at(b, n + 12);
    let flags = u8_at(b, n + 13);
    let is = le32(b, n + 16) as usize;
    let count = le32(b, n + 20) as usize;
    let avail = b.len() - n;
    if ds < NODE_HEADER || de < ds || de > avail || count > MAX_INDEX {
        return None;
    }
    if is.checked_add(count.checked_mul(4)?)? > avail || usize::from(level) > MAX_LEVELS {
        return None;
    }
    let (lo, hi) = (n + ds, n + de);
    let mut used = HashSet::new();
    let mut node = Node {
        level,
        flags,
        ..Node::default()
    };
    let mut offsets = Vec::with_capacity(count.min(256));
    for i in 0..count {
        // Low 16 bits hold the row offset (upper 16 bits may be 0xFFFF or flags).
        let o = usize::from(le16(b, n + is + 4 * i));
        if !used.insert(o) {
            continue;
        }
        offsets.push(o);
        let Some(r) = parse_row(b, n, o, lo, hi) else {
            continue;
        };
        if r.flags & ROW_DELETED != 0 {
            node.slack.push(r);
        } else {
            node.rows.push(r);
        }
    }
    // ReFS 3.x compact Data Run Table leaf nodes (`flags & 0x08 != 0`, e.g. `0x0e`)
    // store raw 24-byte extent descriptors directly at each index offset without a
    // 16-byte `RowHeader`. When standard row parsing yields no non-empty rows, expose
    // each 24-byte descriptor as a keyless row value for `parse_extent_row`.
    if level == 0
        && (flags & 0x08) != 0
        && !offsets.is_empty()
        && node
            .rows
            .iter()
            .all(|r| r.key.is_empty() && r.value.is_empty())
        && offsets
            .iter()
            .all(|&o| o >= ds && o.checked_add(24).is_some_and(|e| e <= de))
    {
        node.rows.clear();
        for o in offsets {
            node.rows.push(Row {
                key: Vec::new(),
                value: slice(b, n + o, 24).to_vec(),
                flags: 0,
                offset: o,
                block: 0,
            });
        }
        return Some(node);
    }
    // Walk the data area for rows no index entry references.
    let mut o = ds;
    let mut guard = 0usize;
    while o + ROW_HEADER <= de && guard < MAX_INDEX {
        guard += 1;
        let size = le32(b, n + o) as usize;
        if size < ROW_HEADER || o.checked_add(size).is_none_or(|e| e > de) {
            break;
        }
        if !used.contains(&o) {
            if let Some(r) = parse_row(b, n, o, lo, hi) {
                node.slack.push(r);
            }
        }
        o += size;
    }
    Some(node)
}

impl Node {
    /// Parses the node starting at `start` of `b`, returning both the node and the
    /// leading table/index-root header bytes (`&b[start..node_header_start]`).
    pub fn parse_with_root(b: &[u8], start: usize) -> Option<(Self, &[u8])> {
        if start.checked_add(4)? > b.len() {
            return None;
        }
        let hdr_len = le32(b, start) as usize;
        if hdr_len == 0 {
            let n = start.checked_add(4)?;
            return parse_node_at(b, n).map(|node| (node, slice(b, start, 4)));
        }
        // Real ReFS: the 4-byte length at `start` is inclusive (0x08 on non-root
        // nodes, >= 0x28 on root nodes).
        if hdr_len >= 4 {
            if let Some(n) = start.checked_add(hdr_len) {
                if let Some(node) = parse_node_at(b, n) {
                    return Some((node, slice(b, start, hdr_len)));
                }
            }
        }
        // Fallback: exclusive length after the 4-byte field.
        let n = start.checked_add(4)?.checked_add(hdr_len)?;
        parse_node_at(b, n).map(|node| (node, slice(b, start, 4 + hdr_len)))
    }

    /// Parses the node starting at `start` of `b`.
    pub fn parse(b: &[u8], start: usize) -> Option<Self> {
        Self::parse_with_root(b, start).map(|(n, _)| n)
    }
}

/// Every leaf row of a tree.
#[derive(Debug, Clone, Default)]
pub struct TreeRows {
    /// Live rows.
    pub rows: Vec<Row>,
    /// Slack / deleted rows of leaf nodes.
    pub slack: Vec<Row>,
    /// Physical node blocks visited.
    pub blocks: Vec<u64>,
    /// Nodes that could not be read or parsed.
    pub damaged: u32,
    /// Nodes whose checksum did not match.
    pub bad_checksums: u32,
}

/// A node read ahead by [`prefetch`].
#[derive(Debug)]
struct Fetched {
    /// The reference it was read through (its checksum was verified against it).
    via: BlockRef,
    /// Physical block number read from.
    phys_block: u64,
    /// `None` when the block was unreadable or did not identify itself.
    read: Option<(Option<bool>, Option<Node>)>,
}

/// Reads and parses a single `MSB+` node via `r`, translating virtual LCNs through
/// `cmap` when present (with a physical fallback only if virtual lookup fails and
/// the raw block carries a matching `MSB+` header).
fn read_node_via_ref(
    dev: &dyn BlockDevice,
    g: &Geometry,
    r: &BlockRef,
    cmap: Option<&ContainerMap>,
) -> Option<(u64, Option<bool>, Option<Node>)> {
    let vlcn = r.block();
    if let Some((plcn, data)) = read_ref_block(dev, g, r, cmap) {
        if checked_header_any(&data, g, vlcn, plcn, b"MSB+").is_some() {
            return Some((
                plcn,
                r.verify(&data, None),
                Node::parse(&data, g.header_len),
            ));
        }
    }
    if let Some(m) = cmap.filter(|m| !m.is_empty()) {
        if m.translate(vlcn) != Some(vlcn) {
            if let Some((plcn, data)) = read_ref_block(dev, g, r, None) {
                if checked_header(&data, g, vlcn, b"MSB+").is_some() {
                    return Some((
                        plcn,
                        r.verify(&data, None),
                        Node::parse(&data, g.header_len),
                    ));
                }
            }
        }
    }
    None
}

/// Returns the contiguous physical block number if all clusters of `r` translate to a
/// single contiguous physical run of `g.mblock` bytes.
fn contiguous_phys(g: &Geometry, r: &BlockRef, cmap: Option<&ContainerMap>) -> Option<u64> {
    let translate = |lcn: u64| -> Option<u64> {
        match cmap {
            Some(m) if !m.is_empty() => m.translate(lcn),
            _ => Some(lcn),
        }
    };
    let v0 = r.block();
    if v0 == 0 {
        return None;
    }
    let p0 = translate(v0)?;
    if !g.v3 || g.clusters_per_block() <= 1 {
        return Some(p0);
    }
    for i in 1..g.clusters_per_block() {
        let vi = r.blocks.get(i).copied().unwrap_or(0);
        if vi == 0 {
            continue;
        }
        let pi = translate(vi)?;
        if pi != p0.checked_add(i as u64)? {
            return None;
        }
    }
    Some(p0)
}

/// Reads the nodes of the tree rooted at `root` level by level, each level in physical
/// block order (adjacent nodes in one slab read), up to `max_nodes` nodes.
fn prefetch(
    dev: &dyn BlockDevice,
    g: &Geometry,
    root: &BlockRef,
    cmap: Option<&ContainerMap>,
    max_nodes: usize,
) -> HashMap<u64, Fetched> {
    let mut out: HashMap<u64, Fetched> = HashMap::new();
    let mut level = vec![root.clone()];
    let mut depth = 0usize;
    while !level.is_empty() && depth <= MAX_LEVELS {
        let mut todo_phys: BTreeMap<u64, (u64, BlockRef)> = BTreeMap::new();
        let mut todo_slow: Vec<(u64, BlockRef)> = Vec::new();
        let mut queued: HashSet<u64> = HashSet::new();
        for r in level {
            let vblk = r.block();
            if vblk == 0 || out.contains_key(&vblk) || !queued.insert(vblk) {
                continue;
            }
            if out.len() + todo_phys.len() + todo_slow.len() >= max_nodes {
                break;
            }
            if let Some(pblk) = contiguous_phys(g, &r, cmap) {
                if let std::collections::btree_map::Entry::Vacant(e) = todo_phys.entry(pblk) {
                    e.insert((vblk, r));
                    continue;
                }
            }
            todo_slow.push((vblk, r));
        }
        let pblocks: Vec<u64> = todo_phys.keys().copied().collect();
        let mut next: Vec<BlockRef> = Vec::new();
        let mut next_seen: HashSet<u64> = HashSet::new();
        let mut push_children = |n: &Node, out_len: usize| {
            if n.level == 0 {
                return;
            }
            for row in &n.rows {
                if out_len.saturating_add(next.len()) >= max_nodes {
                    break;
                }
                let child = BlockRef::parse(&row.value, 0, g);
                let cblk = child.block();
                if cblk != 0 && next_seen.insert(cblk) {
                    next.push(child);
                }
            }
        };
        read_blocks(dev, g, &pblocks, |pblk, data| {
            let Some((vblk, via)) = todo_phys.remove(&pblk) else {
                return;
            };
            let mut phys_block = pblk;
            let mut read = data
                .filter(|d| checked_header_any(d, g, vblk, pblk, b"MSB+").is_some())
                .map(|d| {
                    let node = Node::parse(d, g.header_len);
                    (via.verify(d, None), node)
                });
            // Physical fallback if virtual translation pointed to a non-MSB+ block.
            if read.is_none() && cmap.is_some_and(|m| !m.is_empty() && pblk != vblk) {
                if let Some((fb_p, cksum, node)) = read_node_via_ref(dev, g, &via, cmap) {
                    phys_block = fb_p;
                    read = Some((cksum, node));
                }
            }
            if let Some((_, Some(n))) = read.as_ref() {
                push_children(n, out.len().saturating_add(1));
            }
            out.insert(
                vblk,
                Fetched {
                    via,
                    phys_block,
                    read,
                },
            );
        });
        for (vblk, via) in todo_slow {
            let (phys_block, read) = match read_node_via_ref(dev, g, &via, cmap) {
                Some((p, cksum, node)) => {
                    if let Some(n) = node.as_ref() {
                        push_children(n, out.len().saturating_add(1));
                    }
                    (p, Some((cksum, node)))
                }
                None => (vblk, None),
            };
            out.insert(
                vblk,
                Fetched {
                    via,
                    phys_block,
                    read,
                },
            );
        }
        next.retain(|r| !out.contains_key(&r.block()));
        level = next;
        depth += 1;
    }
    out
}

/// Walks the tree rooted at `root`, translating virtual LCNs through `cmap` when
/// provided, reading at most `max_nodes` nodes. Rows come out in depth-first order
/// (last child first).
pub fn walk_mapped(
    dev: &dyn BlockDevice,
    g: &Geometry,
    root: &BlockRef,
    cmap: Option<&ContainerMap>,
    max_nodes: usize,
) -> TreeRows {
    let mut out = TreeRows::default();
    let mut ahead = prefetch(dev, g, root, cmap, max_nodes);
    let mut seen = HashSet::new();
    let mut queued = HashSet::new();
    let mut stack = Vec::new();
    if root.block() != 0 && max_nodes > 0 {
        queued.insert(root.block());
        stack.push((root.clone(), 0usize));
    }
    while let Some((r, depth)) = stack.pop() {
        let blk = r.block();
        if blk == 0 || depth > MAX_LEVELS || !seen.insert(blk) || seen.len() > max_nodes {
            continue;
        }
        // Read ahead through the same reference, or read now.
        let (phys_blk, read) = match ahead.remove(&blk).filter(|f| f.via == r) {
            Some(f) => (f.phys_block, f.read),
            None => match read_node_via_ref(dev, g, &r, cmap) {
                Some((p, cksum, node)) => (p, Some((cksum, node))),
                None => (blk, None),
            },
        };
        let Some((checksum_ok, node)) = read else {
            out.damaged += 1;
            continue;
        };
        if checksum_ok == Some(false) {
            out.bad_checksums += 1;
        }
        let Some(node) = node else {
            out.damaged += 1;
            continue;
        };
        out.blocks.push(phys_blk);
        if node.level > 0 {
            for row in &node.rows {
                if queued.len() >= max_nodes {
                    break;
                }
                let child = BlockRef::parse(&row.value, 0, g);
                let cblk = child.block();
                if cblk != 0 && queued.insert(cblk) {
                    stack.push((child, depth + 1));
                }
            }
        } else {
            out.rows.extend(node.rows.into_iter().map(|mut x| {
                x.block = phys_blk;
                x
            }));
            out.slack.extend(node.slack.into_iter().map(|mut x| {
                x.block = phys_blk;
                x
            }));
        }
    }
    out
}

/// Walks the tree rooted at `root` without container translation, reading at most
/// `max_nodes` nodes. Rows come out in depth-first order (last child first).
pub fn walk(dev: &dyn BlockDevice, g: &Geometry, root: &BlockRef, max_nodes: usize) -> TreeRows {
    walk_mapped(dev, g, root, None, max_nodes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_index_offsets_are_deduplicated() {
        let mut buf = vec![0u8; 4096];
        // Inclusive table root header of 4 bytes (0 -> node header starts at 4).
        let n = 4usize;
        let ds = 32usize;
        let row_size = 24usize;
        let de = ds + row_size;
        let is = de;
        let count = 200usize;
        buf[n..n + 4].copy_from_slice(&(ds as u32).to_le_bytes());
        buf[n + 4..n + 8].copy_from_slice(&(de as u32).to_le_bytes());
        buf[n + 12] = 0; // leaf
        buf[n + 16..n + 20].copy_from_slice(&(is as u32).to_le_bytes());
        buf[n + 20..n + 24].copy_from_slice(&(count as u32).to_le_bytes());

        // Single valid row at offset `ds`.
        let r = n + ds;
        buf[r..r + 4].copy_from_slice(&(row_size as u32).to_le_bytes());
        buf[r + 4..r + 6].copy_from_slice(&16u16.to_le_bytes()); // ko
        buf[r + 6..r + 8].copy_from_slice(&4u16.to_le_bytes()); // ks
        buf[r + 8..r + 10].copy_from_slice(&0u16.to_le_bytes()); // flags
        buf[r + 10..r + 12].copy_from_slice(&20u16.to_le_bytes()); // vo
        buf[r + 12..r + 14].copy_from_slice(&4u16.to_le_bytes()); // vs
        buf[r + 16..r + 20].copy_from_slice(&[1, 2, 3, 4]);
        buf[r + 20..r + 24].copy_from_slice(&[5, 6, 7, 8]);

        // 200 duplicate index entries all pointing to the exact same row offset `ds`.
        for i in 0..count {
            buf[n + is + 4 * i..n + is + 4 * i + 4].copy_from_slice(&(ds as u32).to_le_bytes());
        }

        let node = Node::parse(&buf, 0).expect("valid node");
        assert_eq!(node.rows.len(), 1);
        assert!(node.slack.is_empty());
    }
}
