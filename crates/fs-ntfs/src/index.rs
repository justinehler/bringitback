//! `$I30` directory indexes: `$INDEX_ROOT` values and `INDX` blocks of
//! `$INDEX_ALLOCATION`.

use crate::attr::{parse_file_name, FileName};
use crate::fixup::apply_fixups;
use crate::util::{corrupt, slice, u16_at, u32_at, u64_at, Result};

/// Signature of an index allocation block.
pub const INDX_MAGIC: &[u8; 4] = b"INDX";
/// Most entries parsed from one index node.
pub const MAX_NODE_ENTRIES: usize = 8192;

const ENTRY_HAS_SUBNODE: u32 = 0x01;
const ENTRY_LAST: u32 = 0x02;

/// One `$I30` index entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// MFT reference of the named file.
    pub file_ref: u64,
    /// The `$FILE_NAME` key.
    pub name: FileName,
    /// VCN of the child node holding smaller keys, if any.
    pub subnode_vcn: Option<u64>,
}

/// Parses the entries of an index node. `node` starts at the node header (offset `0x10`
/// of `$INDEX_ROOT`, `0x18` of an `INDX` block).
pub fn parse_node(node: &[u8]) -> Result<Vec<IndexEntry>> {
    let entries_off = usize::try_from(u32_at(node, 0).ok_or_else(|| corrupt("short node"))?)
        .map_err(|_| corrupt("entries offset"))?;
    let used = usize::try_from(u32_at(node, 4).ok_or_else(|| corrupt("short node"))?)
        .map_err(|_| corrupt("index length"))?;
    if entries_off < 0x10 || used > node.len() || entries_off > used {
        return Err(corrupt("index node header out of bounds"));
    }
    let mut out = Vec::new();
    let mut off = entries_off;
    while out.len() < MAX_NODE_ENTRIES && off + 0x10 <= used {
        let len = usize::from(u16_at(node, off + 8).unwrap_or(0));
        let key_len = usize::from(u16_at(node, off + 10).unwrap_or(0));
        let flags = u32_at(node, off + 12).unwrap_or(ENTRY_LAST);
        if len < 0x10 || !len.is_multiple_of(8) || off + len > used {
            return Err(corrupt(format!("index entry at {off:#x} has length {len}")));
        }
        let subnode_vcn = if flags & ENTRY_HAS_SUBNODE != 0 && len >= 0x18 {
            u64_at(node, off + len - 8)
        } else {
            None
        };
        if flags & ENTRY_LAST != 0 {
            break;
        }
        let key = slice(node, off + 0x10, key_len)
            .filter(|_| 0x10 + key_len <= len)
            .and_then(parse_file_name)
            .ok_or_else(|| corrupt(format!("index entry key at {off:#x}")))?;
        out.push(IndexEntry {
            file_ref: u64_at(node, off).unwrap_or(0),
            name: key,
            subnode_vcn,
        });
        off += len;
    }
    Ok(out)
}

/// Parses an `$INDEX_ROOT` value, returning the index block size and the root node's
/// entries.
pub fn parse_index_root(v: &[u8]) -> Result<(u32, Vec<IndexEntry>)> {
    let block_size = u32_at(v, 0x08).ok_or_else(|| corrupt("short index root"))?;
    let node = v.get(0x10..).ok_or_else(|| corrupt("short index root"))?;
    Ok((block_size, parse_node(node)?))
}

/// Applies fixups to an `INDX` block and parses its entries.
pub fn parse_indx_block(buf: &mut [u8]) -> Result<Vec<IndexEntry>> {
    let report = apply_fixups(buf, INDX_MAGIC)?;
    if !report.is_clean() {
        return Err(corrupt("torn INDX block (fixup mismatch)"));
    }
    let node = buf.get(0x18..).ok_or_else(|| corrupt("short INDX block"))?;
    parse_node(node)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::fixup::protect;

    fn key(name: &str) -> Vec<u8> {
        let mut v = vec![0u8; 0x42];
        v[0..8].copy_from_slice(&11u64.to_le_bytes());
        v[0x40] = name.len() as u8;
        v[0x41] = 3;
        v.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    #[test]
    fn indx_block_round_trip() {
        let mut b = vec![0u8; 4096];
        b[..4].copy_from_slice(INDX_MAGIC);
        b[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        b[6..8].copy_from_slice(&9u16.to_le_bytes());
        let k = key("$UsnJrnl");
        let len = (0x10 + k.len()).div_ceil(8) * 8;
        let node = 0x18;
        let first = 0x28; // relative to the node header
        let used = first + len + 0x10;
        b[node..node + 4].copy_from_slice(&(first as u32).to_le_bytes());
        b[node + 4..node + 8].copy_from_slice(&(used as u32).to_le_bytes());
        b[node + 8..node + 12].copy_from_slice(&(4096u32 - 0x18).to_le_bytes());
        let e = node + first;
        b[e..e + 8].copy_from_slice(&((1u64 << 48) | 17).to_le_bytes());
        b[e + 8..e + 10].copy_from_slice(&(len as u16).to_le_bytes());
        b[e + 10..e + 12].copy_from_slice(&(k.len() as u16).to_le_bytes());
        b[e + 0x10..e + 0x10 + k.len()].copy_from_slice(&k);
        let last = e + len;
        b[last + 8..last + 10].copy_from_slice(&0x10u16.to_le_bytes());
        b[last + 12..last + 16].copy_from_slice(&2u32.to_le_bytes());
        b[1022] = 0xAB; // a stride trailer the fixups must restore
        protect(&mut b, 7).unwrap();
        let mut ok = b.clone();
        let entries = parse_indx_block(&mut ok).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.name, "$UsnJrnl");
        assert_eq!(entries[0].file_ref & 0xFFFF_FFFF_FFFF, 17);
        assert_eq!(ok[1022], 0xAB);
        // A torn stride is rejected.
        let mut torn = b.clone();
        torn[2046] ^= 1;
        assert!(parse_indx_block(&mut torn).is_err());
        // So is an entry running past the node.
        let mut bad = b;
        bad[e + 8] = 0xF8;
        bad[e + 9] = 0x0F;
        assert!(parse_indx_block(&mut bad).is_err());
    }
}
