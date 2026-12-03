//! Little-endian encoders and APFS object / B-tree node serialization.

use fs_apfs::checksum::set_block_checksum;
use fs_apfs::types::{
    BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTOFF_INVALID, BTREE_INFO_SIZE,
    BTREE_NODE_HEADER_SIZE,
};

pub(crate) fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_bytes(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

pub(crate) fn align8(v: usize) -> usize {
    (v + 7) & !7
}

/// Writes an `obj_phys_t` header (checksum left for [`finish_object`]).
pub(crate) fn put_obj_header(b: &mut [u8], oid: u64, xid: u64, otype: u32, subtype: u32) {
    put_u64(b, 8, oid);
    put_u64(b, 16, xid);
    put_u32(b, 24, otype);
    put_u32(b, 28, subtype);
}

/// Stores the Fletcher-64 checksum of an object.
pub(crate) fn finish_object(b: &mut [u8]) {
    set_block_checksum(b);
}

/// Parameters of a B-tree, used for `btree_info_t` and node layout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TreeParams {
    pub storage: u32,
    pub subtype: u32,
    pub tree_flags: u32,
    pub fixed: Option<(usize, usize)>,
    pub block_size: usize,
}

/// Header values for one node.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NodeMeta {
    pub oid: u64,
    pub xid: u64,
    pub level: u16,
    pub is_root: bool,
}

/// Summary written into the root's `btree_info_t`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TreeStats {
    pub longest_key: u32,
    pub longest_val: u32,
    pub key_count: u64,
    pub node_count: u64,
}

/// Table-of-contents length, as Apple sizes it: fixed-size nodes reserve room for every
/// entry that could fit in the node; variable-size nodes grow in steps of 8 entries.
pub(crate) fn toc_len(p: &TreeParams, n: usize, is_leaf: bool) -> usize {
    match p.fixed {
        Some((k, v)) => {
            let v = if is_leaf { v } else { 8 };
            let per = 4 + k + v;
            ((p.block_size - BTREE_NODE_HEADER_SIZE) / per).max(n) * 4
        }
        None => n.div_ceil(8).max(1) * 8 * 8,
    }
}

/// Bytes needed to store `entries` in one node (excluding `btree_info_t`).
pub(crate) fn node_bytes_needed(
    p: &TreeParams,
    entries: &[(Vec<u8>, Vec<u8>)],
    is_leaf: bool,
) -> usize {
    let toc = toc_len(p, entries.len(), is_leaf);
    let kv: usize = entries
        .iter()
        .map(|(k, v)| align8(k.len()) + align8(v.len()))
        .sum();
    BTREE_NODE_HEADER_SIZE + toc + kv
}

/// Capacity of a node for key/value data.
pub(crate) fn node_capacity(p: &TreeParams, is_root: bool) -> usize {
    p.block_size - if is_root { BTREE_INFO_SIZE } else { 0 }
}

/// Serializes one B-tree node into a block.
pub(crate) fn encode_node(
    p: &TreeParams,
    meta: NodeMeta,
    entries: &[(Vec<u8>, Vec<u8>)],
    stats: Option<TreeStats>,
) -> Vec<u8> {
    let bs = p.block_size;
    let mut b = vec![0u8; bs];
    let is_leaf = meta.level == 0;
    let otype = if meta.is_root {
        fs_apfs::types::obj_type::BTREE
    } else {
        fs_apfs::types::obj_type::BTREE_NODE
    } | p.storage;
    put_obj_header(&mut b, meta.oid, meta.xid, otype, p.subtype);
    let mut flags = 0u16;
    if meta.is_root {
        flags |= BTNODE_ROOT;
    }
    if is_leaf {
        flags |= BTNODE_LEAF;
    }
    if p.fixed.is_some() {
        flags |= BTNODE_FIXED_KV_SIZE;
    }
    let n = entries.len();
    let toc_len = toc_len(p, n, is_leaf);
    let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
    let val_end = bs - if meta.is_root { BTREE_INFO_SIZE } else { 0 };
    let mut koff = 0usize;
    let mut voff = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        put_bytes(&mut b, key_area + koff, k);
        let new_voff = voff + align8(v.len());
        put_bytes(&mut b, val_end - new_voff, v);
        match p.fixed {
            Some(_) => {
                let t = BTREE_NODE_HEADER_SIZE + i * 4;
                put_u16(&mut b, t, koff as u16);
                put_u16(&mut b, t + 2, new_voff as u16);
            }
            None => {
                let t = BTREE_NODE_HEADER_SIZE + i * 8;
                put_u16(&mut b, t, koff as u16);
                put_u16(&mut b, t + 2, k.len() as u16);
                put_u16(&mut b, t + 4, new_voff as u16);
                put_u16(&mut b, t + 6, v.len() as u16);
            }
        }
        koff += align8(k.len());
        voff = new_voff;
    }
    let free_start = key_area + koff;
    let free_end = val_end - voff;
    assert!(free_start <= free_end, "B-tree node overflow");
    put_u16(&mut b, 32, flags);
    put_u16(&mut b, 34, meta.level);
    put_u32(&mut b, 36, n as u32);
    put_u16(&mut b, 40, 0);
    put_u16(&mut b, 42, toc_len as u16);
    put_u16(&mut b, 44, koff as u16);
    put_u16(&mut b, 46, (free_end - free_start) as u16);
    put_u16(&mut b, 48, BTOFF_INVALID);
    put_u16(&mut b, 50, 0);
    put_u16(&mut b, 52, BTOFF_INVALID);
    put_u16(&mut b, 54, 0);
    if meta.is_root {
        let s = stats.unwrap_or_default();
        let (ks, vs) = p.fixed.unwrap_or((0, 0));
        let info = val_end;
        put_u32(&mut b, info, p.tree_flags);
        put_u32(&mut b, info + 4, bs as u32);
        put_u32(&mut b, info + 8, ks as u32);
        put_u32(&mut b, info + 12, vs as u32);
        put_u32(&mut b, info + 16, s.longest_key);
        put_u32(&mut b, info + 20, s.longest_val);
        put_u64(&mut b, info + 24, s.key_count);
        put_u64(&mut b, info + 32, s.node_count);
    }
    finish_object(&mut b);
    b
}

/// Deterministic xorshift64* byte generator.
#[derive(Debug, Clone)]
pub struct Prng(u64);

impl Prng {
    /// Creates a generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// Next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `len` pseudo-random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

/// Deterministic pseudo-random content for a seed.
pub fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    Prng::new(seed).bytes(len)
}
