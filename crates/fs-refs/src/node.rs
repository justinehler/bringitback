//! `MSB+` B+ tree nodes ("ministore" tables).
//!
//! A node starts with `root_info_len: u32` and that many bytes of root information
//! (zero for non-root nodes), then a 32-byte node header. Offsets in the header are
//! relative to the header itself:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | data area start |
//! | 4 | 4 | data area end (first free byte) |
//! | 12 | 1 | level (0 = leaf) |
//! | 13 | 1 | flags (1 = inner, 2 = root) |
//! | 16 | 4 | index start |
//! | 20 | 4 | index entry count |
//! | 24 | 4 | index end |
//!
//! The index is an array of `u32` row offsets. A row is `size: u32`, `key offset:
//! u16`, `key size: u16`, `flags: u16`, `value offset: u16`, `value size: u32`, then
//! key and value (offsets relative to the row). Inner-node values are block references
//! to child nodes. Removing a row only drops its index entry, so the row bytes stay in
//! the data area until compaction: [`Node::slack`] returns them for recovery.

use std::collections::HashSet;

use bib_fs::BlockDevice;

use crate::bytes::{le16, le32, slice, u8_at};
use crate::meta::{read_checked, BlockRef};
use crate::vbr::Geometry;

/// Row flag marking a deleted row.
pub const ROW_DELETED: u16 = 0x0004;
/// Bytes of the node header.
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
    let vs = le32(b, at + 12) as usize;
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

impl Node {
    /// Parses the node starting at `start` of `b`.
    pub fn parse(b: &[u8], start: usize) -> Option<Self> {
        let root_len = le32(b, start) as usize;
        let n = start.checked_add(4)?.checked_add(root_len)?;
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
        if is.checked_add(count * 4)? > avail || usize::from(level) > MAX_LEVELS {
            return None;
        }
        let (lo, hi) = (n + ds, n + de);
        let mut used = HashSet::new();
        let mut node = Node {
            level,
            flags,
            ..Node::default()
        };
        for i in 0..count {
            let o = le32(b, n + is + 4 * i) as usize & 0x00FF_FFFF;
            let Some(r) = parse_row(b, n, o, lo, hi) else {
                continue;
            };
            used.insert(o);
            if r.flags & ROW_DELETED != 0 {
                node.slack.push(r);
            } else {
                node.rows.push(r);
            }
        }
        // Walk the data area for rows no index entry references.
        let mut o = ds;
        let mut guard = 0usize;
        while o + ROW_HEADER <= de && guard < MAX_INDEX {
            guard += 1;
            let size = le32(b, n + o) as usize;
            if size < ROW_HEADER || o + size > de {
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
}

/// Every leaf row of a tree.
#[derive(Debug, Clone, Default)]
pub struct TreeRows {
    /// Live rows.
    pub rows: Vec<Row>,
    /// Slack / deleted rows of leaf nodes.
    pub slack: Vec<Row>,
    /// Node blocks visited.
    pub blocks: Vec<u64>,
    /// Nodes that could not be read or parsed.
    pub damaged: u32,
    /// Nodes whose checksum did not match.
    pub bad_checksums: u32,
}

/// Walks the tree rooted at `root`, depth-first, reading at most `max_nodes` nodes.
pub fn walk(dev: &dyn BlockDevice, g: &Geometry, root: &BlockRef, max_nodes: usize) -> TreeRows {
    let mut out = TreeRows::default();
    let mut seen = HashSet::new();
    let mut stack = vec![(root.clone(), 0usize)];
    while let Some((r, depth)) = stack.pop() {
        let blk = r.block();
        if blk == 0 || depth > MAX_LEVELS || !seen.insert(blk) || seen.len() > max_nodes {
            continue;
        }
        let Some((_, data)) = read_checked(dev, g, blk, b"MSB+") else {
            out.damaged += 1;
            continue;
        };
        if r.verify(&data, None) == Some(false) {
            out.bad_checksums += 1;
        }
        let Some(node) = Node::parse(&data, g.header_len) else {
            out.damaged += 1;
            continue;
        };
        out.blocks.push(blk);
        if node.level > 0 {
            for row in &node.rows {
                stack.push((BlockRef::parse(&row.value, 0, g), depth + 1));
            }
        } else {
            out.rows.extend(node.rows.into_iter().map(|mut x| {
                x.block = blk;
                x
            }));
            out.slack.extend(node.slack.into_iter().map(|mut x| {
                x.block = blk;
                x
            }));
        }
    }
    out
}
