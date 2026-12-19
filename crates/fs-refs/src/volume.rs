//! Superblocks, checkpoints, the container table, the object table, directory / file
//! rows and the cluster allocator.
//!
//! **Superblock** (`SUPB`, block 30; backups near the end of the volume), after the
//! metadata header: volume GUID (16 bytes), then at +32 the offset and count of the
//! checkpoint block numbers (`u64` each) and at +40 the offset and size of the
//! superblock's self reference.
//!
//! **Checkpoint** (`CHKP`): at +4 the format version (major, minor `u16`), at +8 the
//! self-reference offset and size, at +16 the checkpoint sequence number.
//! - ReFS 3.4–3.10: at `0x78` checkpoint flags (`u32`), at `0x90` root count (`u32`,
//!   typically 13), at `0x94` `count` × `u32` offsets to root block references.
//! - ReFS 3.11–3.14: when flag `0x0200` is set at `0x78`, `0x94` holds a `u32` offset
//!   to an indirect root offset table within the checkpoint cluster.
//! - ReFS 1.x / synthetic layout: at +32 root count (`u32`), at +36 `count` × `u32`
//!   offsets.
//!
//! Root indices in ReFS 3.x checkpoints: `#0` Object Table (`#5` copy 2), `#1` Medium
//! Allocator, `#7` Container Table (`#8` copy 2, addressed with physical LCNs).
//!
//! **Container table** rows (ReFS 3.x): key = container id, value = metadata with CPC
//! at `+0x18` and physical start LCN at `value[len - 16]` (valid for both 160-byte and
//! 224-byte row layouts). Translates Virtual LCNs (VLCNs) to Physical LCNs (PLCNs)
//! using `shift = log2(cpc) + 1` and `mask = cpc - 1`.
//!
//! **Object table** rows: key = 16-byte object id (`oid` at `+8`), value = block
//! reference of the object's table root (at `+0x20` on real ReFS 3.x after the 32-byte
//! row header, or `+0` in synthetic / 1.x images). Object `0x600` is the root
//! directory, `0x500` (`0x501` backup) the volume information table (label row
//! `0x0510`).
//!
//! **Directory table** rows: key = `0x0030: u16`, entry type (`1` file, `2`
//! directory) `: u16`, UTF-16LE name.
//! - Subdirectories carry a 16-byte child object id (`lo` at `+8` on real ReFS 3.x, or
//!   `+0` in synthetic images), four FILETIME timestamps at `+16`, and attributes at
//!   `+0x40` (real ReFS `0x10000000`) or `+48` (synthetic).
//! - Files in real ReFS 3.x embed a File Table B+ tree directly at value offset `0`
//!   whose index root element holds `$STANDARD_INFORMATION` at `+0x28` (timestamps,
//!   attributes, logical/allocated sizes, file id at `+0x80`) and whose `$DATA`
//!   (`0x80`) attribute holds either inline resident bytes (ReFS 3.11–3.14 `< 2 KiB`)
//!   or an embedded Data Run B+ tree of 24-byte extent descriptors. Synthetic files
//!   store fixed fields in the first 64 bytes followed by an embedded attribute node at
//!   offset 64.

use std::collections::HashMap;
use std::sync::Arc;

use bib_fs::tree::fnv64;
use bib_fs::{BibFsError, BlockBitmap, BlockDevice};
use bib_io::bytes::{format_uuid, le16, le32, le64, slice, utf16le};

use crate::meta::{checked_header, read_root_block, BlockRef, ContainerMap};
use crate::node::{walk_mapped, Node, Row, TreeRows};
use crate::vbr::{Geometry, Vbr};

/// Block number of the primary superblock.
pub const SUPERBLOCK_BLOCK: u64 = 30;
/// Object id of the root directory.
pub const ROOT_DIR_OID: u64 = 0x600;
/// Object id of the volume information table.
pub const VOLUME_INFO_OID: u64 = 0x500;
/// Failover copy of the volume information table.
pub const VOLUME_INFO_OID_DUP: u64 = 0x501;
/// Key type of file-name rows.
pub const KEY_FILE_NAME: u16 = 0x0030;
/// Key type of the volume label row.
pub const KEY_LABEL: u16 = 0x0510;
/// Entry type of files.
pub const ENTRY_FILE: u16 = 1;
/// Entry type of directories.
pub const ENTRY_DIR: u16 = 2;
/// `$DATA` attribute type.
pub const ATTR_DATA: u32 = 0x80;
/// Checkpoint flag word bit (`CHKP+0x78`) enabling the ReFS 3.11–3.14 indirect root
/// table list at `CHKP+0x94`.
pub const CHKP_FLAG_INDIRECT_ROOTS: u32 = 0x0200;
/// Checkpoint root index of the primary Object ID Table.
pub const ROOT_OBJECT_TABLE: usize = 0;
/// Checkpoint root index of the Medium / primary Allocator Table.
pub const ROOT_ALLOCATOR: usize = 1;
/// Checkpoint root index of the duplicate Object ID Table (ReFS 3.x).
pub const ROOT_OBJECT_TABLE_DUP: usize = 5;
/// Checkpoint root index of the primary Container Table (ReFS 3.x, physical LCNs).
pub const ROOT_CONTAINER_TABLE: usize = 7;
/// Checkpoint root index of the duplicate Container Table (ReFS 3.x, physical LCNs).
pub const ROOT_CONTAINER_TABLE_DUP: usize = 8;
/// Most nodes read per tree.
pub const MAX_NODES: usize = 1 << 20;
/// Most runs per file.
pub const MAX_RUNS: usize = 1 << 20;

/// A parsed superblock.
#[derive(Debug, Clone)]
pub struct Superblock {
    /// Block it was read from.
    pub block: u64,
    /// Volume GUID.
    pub guid: [u8; 16],
    /// Checkpoint block numbers.
    pub checkpoints: Vec<u64>,
    /// Self-reference checksum verified (`None` when absent).
    pub crc_ok: Option<bool>,
}

/// A parsed checkpoint.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    /// Block it was read from.
    pub block: u64,
    /// Sequence number (higher is newer).
    pub sequence: u64,
    /// Format version.
    pub version: (u16, u16),
    /// Root references (`#0` = object table, `#1` = allocator, `#7`/`#8` = container
    /// table on ReFS 3.x).
    pub roots: Vec<BlockRef>,
    /// Self-reference checksum verified.
    pub crc_ok: Option<bool>,
}

/// Verifies a `SUPB` or `CHKP` self-reference checksum.
///
/// On real Windows ReFS 3.x (`ComputeOrVerifySelfChecksumBlock`), `SUPB` and `CHKP`
/// self-checksums cover a single cluster (`g.cluster`, 4 KiB or 64 KiB) with the
/// checksum bytes (or full self-descriptor) zeroed. ReFS 1.x and synthetic images cover
/// the full `g.mblock` buffer with the checksum bytes zeroed.
fn self_check_block(b: &[u8], off: usize, sref_len: usize, g: &Geometry) -> Option<bool> {
    if off == 0 || off.checked_add(g.ref_len())? > b.len() {
        return None;
    }
    let r = BlockRef::parse(b, off, g);
    let clen = usize::try_from(g.cluster).ok().unwrap_or(b.len());
    if g.v3 && clen <= b.len() && r.checksum_at + r.checksum.len() <= clen {
        let single = slice(b, 0, clen);
        match r.verify(single, Some((r.checksum_at, r.checksum.len()))) {
            Some(true) => return Some(true),
            None => return None,
            Some(false) => {}
        }
        if sref_len > 0
            && off.checked_add(sref_len).is_some_and(|e| e <= clen)
            && r.verify(single, Some((off, sref_len))) == Some(true)
        {
            return Some(true);
        }
    }
    if b.len() != clen || !g.v3 {
        if let Some(res) = r.verify(b, Some((r.checksum_at, r.checksum.len()))) {
            return Some(res);
        }
        return None;
    }
    Some(false)
}

/// Parses the superblock at `block`.
pub fn read_superblock(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Superblock> {
    let b = read_root_block(dev, g, block)?;
    let _ = checked_header(&b, g, block, b"SUPB")?;
    let h = g.header_len;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(slice(&b, h, 16).get(..16)?);
    let cp_off = le32(&b, h + 32) as usize;
    let cp_n = (le32(&b, h + 36) as usize).min(8);
    let checkpoints: Vec<u64> = (0..cp_n)
        .map(|i| le64(&b, cp_off + 8 * i))
        .filter(|&x| x != 0)
        .collect();
    if checkpoints.is_empty() {
        return None;
    }
    let sref_off = le32(&b, h + 40) as usize;
    let sref_len = le32(&b, h + 44) as usize;
    Some(Superblock {
        block,
        guid,
        checkpoints,
        crc_ok: self_check_block(&b, sref_off, sref_len, g),
    })
}

/// Reads `count` `u32` offsets starting at `list_off` (interpreted relative to `base`)
/// and parses each pointed-to [`BlockRef`], returning `None` if any offset is out of
/// range or `roots[0]` is zero.
fn read_offset_list(
    b: &[u8],
    list_off: usize,
    count: usize,
    base: usize,
    g: &Geometry,
) -> Option<Vec<BlockRef>> {
    if count == 0 || count > 32 {
        return None;
    }
    if list_off.checked_add(count.checked_mul(4)?)? > b.len() {
        return None;
    }
    let mut roots = Vec::with_capacity(count);
    for i in 0..count {
        let raw_off = le32(b, list_off + 4 * i) as usize;
        let ref_off = base.checked_add(raw_off)?;
        if ref_off < g.header_len || ref_off.checked_add(g.ref_len())? > b.len() {
            return None;
        }
        let r = BlockRef::parse(b, ref_off, g);
        if r.cksum_type > 8 {
            return None;
        }
        roots.push(r);
    }
    if roots.first().is_none_or(|r| r.block() == 0) {
        return None;
    }
    Some(roots)
}

/// Extracts the root table [`BlockRef`] list from a `CHKP` block across ReFS 1.x,
/// synthetic 3.x, real ReFS 3.4–3.10 (direct offsets at `0x90`/`0x94`), and real ReFS
/// 3.11–3.14 (indirect root list via flag `0x0200` at `0x78` and pointer at `0x94`).
fn parse_checkpoint_roots(b: &[u8], g: &Geometry) -> Option<Vec<BlockRef>> {
    let o = g.header_len;
    if g.v3 && b.len() >= 0x98 {
        let flags = le32(b, 0x78);
        let cnt90 = le32(b, 0x90) as usize;
        // 1. ReFS 3.11–3.14 indirect root list (flag 0x0200 at CHKP+0x78).
        if flags & CHKP_FLAG_INDIRECT_ROOTS != 0 {
            let ptr = le32(b, 0x94) as usize;
            if ptr >= 0x98 && ptr.checked_add(4).is_some_and(|e| e <= b.len()) {
                for base in [0usize, ptr] {
                    let c0 = le32(b, ptr) as usize;
                    if (6..=32).contains(&c0) {
                        if let Some(roots) = read_offset_list(b, ptr + 4, c0, base, g) {
                            return Some(roots);
                        }
                    }
                    if ptr.checked_add(8).is_some_and(|e| e <= b.len()) {
                        let c1 = le32(b, ptr + 4) as usize;
                        if (6..=32).contains(&c1) {
                            if let Some(roots) = read_offset_list(b, ptr + 8, c1, base, g) {
                                return Some(roots);
                            }
                        }
                    }
                    let direct_count = if (6..=32).contains(&cnt90) { cnt90 } else { 13 };
                    if let Some(roots) = read_offset_list(b, ptr, direct_count, base, g) {
                        return Some(roots);
                    }
                }
            }
        }
        // 2. ReFS 3.4–3.10 direct root list at CHKP+0x90 (count) and CHKP+0x94 (offsets).
        if (6..=32).contains(&cnt90) {
            if let Some(roots) = read_offset_list(b, 0x94, cnt90, 0, g) {
                return Some(roots);
            }
        }
    }
    // 3. ReFS 1.x and synthetic layout: count at `header + 32`, offsets at `header + 36`.
    let n = (le32(b, o + 32) as usize).min(32);
    read_offset_list(b, o + 36, n, 0, g)
}

/// Parses the checkpoint at `block`.
pub fn read_checkpoint(dev: &dyn BlockDevice, g: &Geometry, block: u64) -> Option<Checkpoint> {
    let b = read_root_block(dev, g, block)?;
    let h = checked_header(&b, g, block, b"CHKP")?;
    let o = g.header_len;
    let roots = parse_checkpoint_roots(&b, g)?;
    let seq = le64(&b, o + 16);
    let sref_off = le32(&b, o + 8) as usize;
    let sref_len = le32(&b, o + 12) as usize;
    Some(Checkpoint {
        block,
        sequence: if seq == 0 { h.sequence } else { seq },
        version: (le16(&b, o + 4), le16(&b, o + 6)),
        roots,
        crc_ok: self_check_block(&b, sref_off, sref_len, g),
    })
}

/// Loads the ReFS 3.x Container Table (`CHKP` roots `#7` / `#8`) for `cp`.
///
/// The Container Table itself uses physical LCNs and is walked directly without
/// translation. For ReFS 1.x or synthetic volumes without a Container Table root, this
/// returns an empty [`ContainerMap`] (identity translation).
pub fn load_containers(
    dev: &dyn BlockDevice,
    g: &Geometry,
    container_bytes: u64,
    cp: &Checkpoint,
) -> ContainerMap {
    let mut cmap = ContainerMap::with_geometry(g.cluster, container_bytes);
    if !g.v3 || cp.roots.len() <= ROOT_CONTAINER_TABLE {
        return cmap;
    }
    let mut t = match cp.roots.get(ROOT_CONTAINER_TABLE) {
        Some(r) if r.block() != 0 => walk_mapped(dev, g, r, None, MAX_NODES),
        _ => TreeRows::default(),
    };
    if t.rows.is_empty() {
        if let Some(r) = cp
            .roots
            .get(ROOT_CONTAINER_TABLE_DUP)
            .filter(|r| r.block() != 0)
        {
            t = walk_mapped(dev, g, r, None, MAX_NODES);
        }
    }
    let default_cpc = cmap.cpc();
    for r in &t.rows {
        let cid = match r.key.len() {
            4 => u64::from(le32(&r.key, 0)),
            8 => le64(&r.key, 0),
            16.. => {
                let (hi, lo) = (le64(&r.key, 0), le64(&r.key, 8));
                if hi == 0 && lo != 0 {
                    lo
                } else {
                    hi
                }
            }
            _ => continue,
        };
        let v = &r.value;
        if v.len() < 40 {
            continue;
        }
        // Universal rule across 160-byte (4K/CRC) and 224-byte (64K/SHA-256) rows:
        // physical start LCN sits at `value[len - 16]` and cluster count at `len - 8`
        // (and CPC is also stored at `value + 0x18`).
        let phys_start = le64(v, v.len() - 16);
        let tail_cpc = le64(v, v.len() - 8);
        let hdr_cpc = le64(v, 0x18);
        let hdr_cpc32 = u64::from(le32(v, 0x18));
        let row_cpc = [tail_cpc, hdr_cpc, hdr_cpc32]
            .into_iter()
            .find(|&c| c.is_power_of_two() && (256..=1_048_576).contains(&c))
            .unwrap_or(default_cpc);
        cmap.insert(cid, phys_start, row_cpc);
    }
    cmap
}

/// A data run in clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First cluster within the file.
    pub vcn: u64,
    /// First physical cluster on the volume (`None` = sparse).
    pub lcn: Option<u64>,
    /// Clusters.
    pub count: u64,
}

/// A file's `$DATA`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Data {
    /// No data attribute found.
    #[default]
    None,
    /// Stored in the row.
    Resident(Vec<u8>),
    /// Stored in clusters.
    Runs(Vec<Run>),
}

/// Timestamps (FILETIME).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Times {
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
    pub accessed: u64,
}

fn times(v: &[u8], off: usize) -> Times {
    Times {
        created: le64(v, off),
        modified: le64(v, off + 8),
        changed: le64(v, off + 16),
        accessed: le64(v, off + 24),
    }
}

/// A directory-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A sub-directory.
    Dir {
        /// Name.
        name: String,
        /// Its table's object id.
        oid: u64,
        /// Timestamps.
        times: Times,
        /// Attributes.
        attrs: u32,
    },
    /// A file.
    File {
        /// Name.
        name: String,
        /// File id.
        file_id: u64,
        /// Logical size.
        size: u64,
        /// Allocated size.
        alloc: u64,
        /// Timestamps.
        times: Times,
        /// Attributes.
        attrs: u32,
        /// Content.
        data: Data,
    },
}

impl Entry {
    /// The entry's name.
    pub fn name(&self) -> &str {
        match self {
            Entry::Dir { name, .. } | Entry::File { name, .. } => name,
        }
    }
}

/// Parses the synthetic `$DATA` attribute payload used by synthetic test images.
fn parse_synthetic_data(v: &[u8]) -> Data {
    let size = le64(v, 0);
    let n = le32(v, 16) as usize;
    if le32(v, 20) & 1 != 0 {
        let len = usize::try_from(size)
            .unwrap_or(0)
            .min(v.len().saturating_sub(24));
        return Data::Resident(slice(v, 24, len).to_vec());
    }
    let n = n.min(v.len().saturating_sub(24) / 24).min(MAX_RUNS);
    Data::Runs(
        (0..n)
            .map(|i| {
                let o = 24 + 24 * i;
                let lcn = le64(v, o + 8);
                Run {
                    vcn: le64(v, o),
                    lcn: (lcn != u64::MAX).then_some(lcn),
                    count: le64(v, o + 16),
                }
            })
            .collect(),
    )
}

/// Returns the priority (lower = preferred) if `rk` is an unnamed default `$DATA`
/// (`0x80`) attribute key inside a real ReFS 3.x embedded File Table.
fn default_data_key_priority(rk: &[u8]) -> Option<u8> {
    if rk.len() == 16 && le32(rk, 12) == ATTR_DATA {
        return Some(0);
    }
    if rk.len() == 24 && le32(rk, 12) == ATTR_DATA && le64(rk, 16) == 0 {
        return Some(1);
    }
    if (8..=16).contains(&rk.len()) && le32(rk, 0) == 0 && le32(rk, 4) == ATTR_DATA {
        return Some(2);
    }
    if rk.len() >= 4 && le32(rk, 0) == ATTR_DATA && (rk.len() == 4 || le16(rk, 4) == 0) {
        return Some(3);
    }
    // Real Windows ReFS 3.14 non-resident `$DATA` attribute rows carry a 40-byte key:
    // `rk[8..12] == 0x8000_0002`, `le16(rk, 12) == 0x0080` (`ATTR_DATA`), with stream
    // kind at `rk[16..24]` (`0x1000` for the embedded Data Run Table B+ tree).
    if rk.len() >= 24 && le32(rk, 8) == 0x8000_0002 && u32::from(le16(rk, 12)) == ATTR_DATA {
        return Some(if le64(rk, 16) == 0x1000 { 4 } else { 5 });
    }
    None
}

/// Extracts resident/inline `$DATA` bytes (ReFS 3.11–3.14 `< 2 KiB` inline files) from
/// a `$DATA` attribute row value `av`.
fn parse_inline_data(av: &[u8], size: u64) -> Option<Vec<u8>> {
    if size == 0 {
        return Some(Vec::new());
    }
    let want = usize::try_from(size).ok()?;
    if want > av.len() {
        return None;
    }
    // 0. Real Windows ReFS 3.11–3.14 resident `$DATA` descriptor:
    //    `av[0x08]` = descriptor offset (`0x0C`), `av[desc_off]` = descriptor header
    //    length (`0x30`), `av[desc_off + 0x14]` = logical size (`u64`), and inline
    //    bytes start immediately at `desc_off + desc_hdr_len` (`0x3C`).
    if av.len() >= 0x3C {
        let desc_off = le32(av, 0x08) as usize;
        if desc_off >= 0x0C && desc_off.checked_add(0x28).is_some_and(|e| e <= av.len()) {
            let desc_hdr_len = le32(av, desc_off) as usize;
            let desc_size = le64(av, desc_off + 0x14);
            if desc_hdr_len >= 0x28 && desc_size == size {
                if let Some(data_off) = desc_off.checked_add(desc_hdr_len) {
                    if data_off.checked_add(want).is_some_and(|e| e <= av.len()) {
                        return Some(slice(av, data_off, want).to_vec());
                    }
                }
            }
        }
    }
    // 1. Explicit `(data_offset, data_size)` at `+0x04` and `+0x08`.
    if av.len() >= 12 {
        let off = le32(av, 4) as usize;
        let len = le32(av, 8) as usize;
        if len == want && off >= 12 && off.checked_add(len).is_some_and(|e| e <= av.len()) {
            return Some(slice(av, off, len).to_vec());
        }
    }
    // 2. Standalone resident `$DATA` sub-record: `u32` content length followed 20 bytes
    //    (`+0x14`) later by the inline bytes (e.g. `vd+0x118` length -> `vd+0x12c` data).
    for len_off in [0x08usize, 0x10, 0x18, 0x20, 0x28, 0x30] {
        let data_off = len_off + 0x14;
        if data_off.checked_add(want).is_some_and(|e| e <= av.len())
            && le32(av, len_off) as usize == want
            && av.len() - (data_off + want) < 16
        {
            return Some(slice(av, data_off, want).to_vec());
        }
    }
    // 3. 40-byte (`0x28`) sub-record header directly preceding inline payload.
    if 0x28usize.checked_add(want).is_some_and(|e| e <= av.len()) && av.len() - (0x28 + want) < 16 {
        return Some(slice(av, 0x28, want).to_vec());
    }
    // 4. Raw payload at offset 0.
    if av.len() - want < 16 {
        return Some(slice(av, 0, want).to_vec());
    }
    None
}

/// Parses a single 24-byte ReFS 3.x extent descriptor row from a Data Run Table.
fn parse_extent_row(
    ek: &[u8],
    ev: &[u8],
    g: Option<&Geometry>,
    cmap: Option<&ContainerMap>,
) -> Option<Run> {
    if ev.len() < 24 {
        return None;
    }
    let vlcn = le64(ev, 0);
    let vcn_in_val = u64::from(le32(ev, 0x0C));
    let count = u64::from(le32(ev, 0x14));
    if count == 0 {
        return None;
    }
    let vcn = if vcn_in_val != 0 || ek.len() < 4 {
        vcn_in_val
    } else if ek.len() >= 8 {
        let k = le64(ek, 0);
        if let Some(geo) = g {
            if k != 0
                && geo.cluster.is_power_of_two()
                && (k & (geo.cluster - 1)) == 0
                && (k / geo.cluster) < (1 << 40)
            {
                k / geo.cluster
            } else {
                k
            }
        } else {
            k
        }
    } else {
        u64::from(le32(ek, 0))
    };
    let lcn = if vlcn == 0 || vlcn == u64::MAX {
        None
    } else if let Some(cm) = cmap.filter(|m| !m.is_empty()) {
        cm.translate(vlcn)
    } else {
        Some(vlcn)
    };
    Some(Run { vcn, lcn, count })
}

/// Parses a real ReFS 3.x `$DATA` (`0x80`) attribute row value (non-resident Data Run
/// Table B+ tree or ReFS 3.11–3.14 inline resident data).
fn parse_v3_data(
    av: &[u8],
    size: &mut u64,
    alloc: &mut u64,
    dev: Option<&dyn BlockDevice>,
    g: Option<&Geometry>,
    cmap: Option<&ContainerMap>,
) -> Data {
    // Try non-resident Data Run Table (embedded B+ tree whose leaves hold 24-byte
    // extent descriptors), both at offset 0 and after the ReFS 3.14 12-byte attribute
    // wrapper (`av[0x08]` = descriptor offset, typically `0x0C`).
    let mut table_offsets = [0usize, 0usize];
    let mut table_count = 1usize;
    if av.len() >= 12 {
        let desc_off = le32(av, 0x08) as usize;
        if desc_off >= 8 && desc_off < av.len() && desc_off != 0 {
            table_offsets[1] = desc_off;
            table_count = 2;
        }
    }
    for start_off in table_offsets.into_iter().take(table_count) {
        if let Some((dr_node, dr_root)) = Node::parse_with_root(av, start_off) {
            if dr_root.len() >= 0x40 {
                let dr_alloc = le64(dr_root, 0x30);
                let dr_size = le64(dr_root, 0x38);
                if *alloc == 0 && dr_alloc > 0 {
                    *alloc = dr_alloc;
                }
                if *size == 0 && dr_size > 0 {
                    *size = dr_size;
                }
            }
            let mut extent_rows: Vec<Row> = Vec::new();
            if dr_node.level == 0 {
                extent_rows.extend(dr_node.rows);
            } else if let (Some(d), Some(geo)) = (dev, g) {
                for r in &dr_node.rows {
                    if extent_rows.len() >= MAX_RUNS {
                        break;
                    }
                    let child = BlockRef::parse(&r.value, 0, geo);
                    let t = walk_mapped(d, geo, &child, cmap, MAX_NODES);
                    extent_rows.extend(t.rows);
                }
            }
            let mut runs: Vec<Run> = extent_rows
                .iter()
                .take(MAX_RUNS)
                .filter_map(|r| parse_extent_row(&r.key, &r.value, g, cmap))
                .collect();
            if !runs.is_empty() {
                // ReFS extent rows may be stored out of VCN order.
                runs.sort_by_key(|r| r.vcn);
                return Data::Runs(runs);
            }
        }
    }
    // Resident / inline file data (ReFS 3.11–3.14, < 2 KiB, or empty file).
    // Note: Real ReFS 3.14 sets `alloc` to the 8-byte-aligned inline size (e.g. 32
    // for a 30-byte file), not 0, so always check inline data when no extent runs exist.
    if let Some(bytes) = parse_inline_data(av, *size) {
        return Data::Resident(bytes);
    }
    if *size == 0 && *alloc == 0 {
        return Data::Resident(Vec::new());
    }
    Data::None
}

/// Parses a directory-table row with full device/container context so real ReFS 3.x
/// files (including multi-level extent trees and VLCN-to-PLCN translation) are fully
/// decoded.
pub fn parse_entry_full(
    row: &Row,
    dev: Option<&dyn BlockDevice>,
    g: Option<&Geometry>,
    cmap: Option<&ContainerMap>,
) -> Option<Entry> {
    let k = &row.key;
    if le16(k, 0) != KEY_FILE_NAME || k.len() < 6 {
        return None;
    }
    let name = utf16le(slice(k, 4, k.len() - 4))
        .trim_end_matches('\0')
        .to_string();
    if name.is_empty() {
        return None;
    }
    let v = &row.value;
    match le16(k, 2) {
        ENTRY_DIR if v.len() >= 52 => {
            let (a, b) = (le64(v, 0), le64(v, 8));
            let oid = if a == 0 && b != 0 { b } else { a };
            if oid == 0 {
                return None;
            }
            let attrs = if v.len() >= 0x44 && le32(v, 0x40) != 0 {
                le32(v, 0x40)
            } else {
                le32(v, 48)
            };
            Some(Entry::Dir {
                name,
                oid,
                times: times(v, 16),
                attrs,
            })
        }
        ENTRY_FILE if v.len() >= 64 => {
            // Path 1: Real ReFS 3.x File row (embedded File Table B+ tree at offset 0
            // whose Index Root Element carries `$STANDARD_INFORMATION` at +0x28).
            let root_hdr_len = le32(v, 0) as usize;
            if root_hdr_len >= 0x88 && root_hdr_len < v.len() {
                if let Some((file_node, root_info)) = Node::parse_with_root(v, 0) {
                    if root_info.len() >= 0x88 {
                        let t = times(root_info, 0x28);
                        let attrs = le32(root_info, 0x48);
                        let mut size = le64(root_info, 0x58);
                        let mut alloc = le64(root_info, 0x60);
                        // Real ReFS 3.x does not store a volume-unique 64-bit file ID
                        // at `root_info + 0x80` (that field can be constant across
                        // distinct files, causing live files to collide in TreeStream).
                        // Hash `(created_time, key)` so distinct files stay distinct
                        // while live/slack/checkpoint copies of the same file match.
                        let file_id = if t.created != 0 {
                            fnv64(&[&t.created.to_le_bytes(), &row.key])
                        } else {
                            fnv64(&[
                                &row.block.to_le_bytes(),
                                &(row.offset as u64).to_le_bytes(),
                                &row.key,
                            ])
                        };
                        // Collect all candidate `$DATA` rows (live first, then slack),
                        // preferring lower key priority and larger values so ReFS 3.14
                        // multi-row `$DATA` attributes (40-byte stream metadata + 248-byte
                        // embedded Data Run Table) try the extent tree first.
                        let mut data_candidates: Vec<(u8, u8, std::cmp::Reverse<usize>, &Row)> =
                            file_node
                                .rows
                                .iter()
                                .filter_map(|r| {
                                    default_data_key_priority(&r.key)
                                        .map(|p| (0u8, p, std::cmp::Reverse(r.value.len()), r))
                                })
                                .chain(file_node.slack.iter().filter_map(|r| {
                                    default_data_key_priority(&r.key)
                                        .map(|p| (1u8, p, std::cmp::Reverse(r.value.len()), r))
                                }))
                                .collect();
                        data_candidates.sort_by_key(|(is_slack, prio, rev_len, _)| {
                            (*is_slack, *prio, *rev_len)
                        });
                        let mut data = Data::None;
                        for (_, _, _, dr) in data_candidates {
                            let parsed =
                                parse_v3_data(&dr.value, &mut size, &mut alloc, dev, g, cmap);
                            match parsed {
                                Data::Runs(ref runs) if !runs.is_empty() => {
                                    data = parsed;
                                    break;
                                }
                                Data::Resident(ref bytes) if !bytes.is_empty() => {
                                    data = parsed;
                                    break;
                                }
                                Data::Resident(_) => {
                                    if matches!(data, Data::None) {
                                        data = parsed;
                                    }
                                }
                                Data::Runs(_) | Data::None => {}
                            }
                        }
                        if matches!(data, Data::None) && size == 0 && alloc == 0 {
                            data = Data::Resident(Vec::new());
                        }
                        return Some(Entry::File {
                            name,
                            file_id,
                            size,
                            alloc,
                            times: t,
                            attrs,
                            data,
                        });
                    }
                }
            }

            // Path 2: Synthetic / ReFS 1.x File row (64-byte header + embedded node at 64).
            let mut data = Data::None;
            if let Some(attrs_node) = Node::parse(v, 64) {
                for r in attrs_node.rows.iter().chain(attrs_node.slack.iter()) {
                    if le32(&r.key, 0) == ATTR_DATA && le16(&r.key, 4) == 0 {
                        data = parse_synthetic_data(&r.value);
                        break;
                    }
                }
            }
            Some(Entry::File {
                name,
                file_id: le64(v, 40),
                size: le64(v, 48),
                alloc: le64(v, 56),
                times: times(v, 0),
                attrs: le32(v, 32),
                data,
            })
        }
        _ => None,
    }
}

/// Parses a directory-table row (`None` for other row types or damage).
pub fn parse_entry(row: &Row) -> Option<Entry> {
    parse_entry_full(row, None, None, None)
}

/// Where the superblock in use came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSource {
    /// Block 30.
    Primary,
    /// A backup near the end of the volume.
    Backup(u64),
}

/// The device-independent description of a ReFS volume.
#[derive(Debug, Clone)]
pub struct RefsMeta {
    /// Boot sector.
    pub vbr: Vbr,
    /// Metadata geometry.
    pub geo: Geometry,
    /// Superblock in use.
    pub sb: Superblock,
    /// Which superblock copy.
    pub sb_source: SuperblockSource,
    /// Valid checkpoints, newest first.
    pub checkpoints: Vec<Checkpoint>,
    /// Virtual-to-physical container translation map for the current checkpoint.
    pub containers: ContainerMap,
    /// Problems found while opening.
    pub warnings: Vec<String>,
}

/// Superblock candidates: block 30, then backup blocks near the end of the volume.
pub fn superblock_candidates(dev_len: u64, g: &Geometry) -> Vec<u64> {
    let units = dev_len / g.unit;
    let per = (g.mblock / g.unit).max(1);
    let mut v = vec![SUPERBLOCK_BLOCK];
    for k in 1..=8 {
        if let Some(b) = units.checked_sub(per * k) {
            if b > SUPERBLOCK_BLOCK && !v.contains(&b) {
                v.push(b);
            }
        }
    }
    if g.v3 {
        for k in 1..=4 {
            if let Some(b) = units.checked_sub(k) {
                if b > SUPERBLOCK_BLOCK && !v.contains(&b) {
                    v.push(b);
                }
            }
        }
    }
    v
}

impl RefsMeta {
    /// Locates the boot sector, superblock and checkpoints on `dev`.
    pub fn open(dev: &dyn BlockDevice) -> Result<Self, BibFsError> {
        let vbr =
            Vbr::find(dev).ok_or_else(|| BibFsError::NotFound("no ReFS boot sector".into()))?;
        let geo = vbr.geometry();
        let mut warnings = Vec::new();
        if vbr.from_backup {
            warnings.push("primary boot sector damaged; using the backup".to_string());
        }
        let dev_len = dev.len().min(vbr.total_bytes().max(dev.len()));
        let mut chosen: Option<(Superblock, SuperblockSource, Vec<Checkpoint>)> = None;
        for (i, blk) in superblock_candidates(dev_len, &geo).into_iter().enumerate() {
            let Some(sb) = read_superblock(dev, &geo, blk) else {
                if i == 0 {
                    warnings.push("primary superblock unreadable".into());
                }
                continue;
            };
            let mut cps: Vec<Checkpoint> = sb
                .checkpoints
                .iter()
                .filter_map(|&c| read_checkpoint(dev, &geo, c))
                .collect();
            if cps.is_empty() {
                warnings.push(format!("superblock at block {blk}: no valid checkpoint"));
                continue;
            }
            cps.sort_by_key(|c| std::cmp::Reverse(c.sequence));
            let missing = sb.checkpoints.len() - cps.len();
            if missing > 0 {
                warnings.push(format!("{missing} checkpoint(s) unreadable"));
            }
            let src = if i == 0 {
                SuperblockSource::Primary
            } else {
                SuperblockSource::Backup(blk)
            };
            chosen = Some((sb, src, cps));
            break;
        }
        let (sb, sb_source, checkpoints) =
            chosen.ok_or_else(|| BibFsError::Corrupt("no usable ReFS superblock".into()))?;
        let containers = match checkpoints.first() {
            Some(cp) => load_containers(dev, &geo, vbr.container_bytes, cp),
            None => ContainerMap::with_geometry(geo.cluster, vbr.container_bytes),
        };
        Ok(Self {
            vbr,
            geo,
            sb,
            sb_source,
            checkpoints,
            containers,
            warnings,
        })
    }

    /// The current (newest) checkpoint.
    pub fn current(&self) -> Option<&Checkpoint> {
        self.checkpoints.first()
    }

    /// Volume GUID formatted for display.
    pub fn guid(&self) -> String {
        format_uuid(&self.sb.guid)
    }

    /// The volume label of the current checkpoint.
    pub fn label(&self, dev: &dyn BlockDevice) -> Option<String> {
        let cp = self.current()?;
        let objs = objects_mapped(dev, &self.geo, cp, Some(&self.containers)).0;
        for oid in [VOLUME_INFO_OID, VOLUME_INFO_OID_DUP] {
            let Some(root) = objs.get(&oid) else {
                continue;
            };
            let t = walk_mapped(dev, &self.geo, root, Some(&self.containers), MAX_NODES);
            if let Some(lbl) = t
                .rows
                .iter()
                .find(|r| {
                    le16(&r.key, 0) == KEY_LABEL
                        || (r.key.len() >= 8 && le64(&r.key, 0) == u64::from(KEY_LABEL))
                })
                .map(|r| utf16le(&r.value).trim_end_matches('\0').to_string())
                .filter(|s| !s.is_empty())
            {
                return Some(lbl);
            }
        }
        None
    }
}

/// The object table of `cp` with container translation: object id → table root, and
/// the walk statistics.
pub fn objects_mapped(
    dev: &dyn BlockDevice,
    g: &Geometry,
    cp: &Checkpoint,
    cmap: Option<&ContainerMap>,
) -> (HashMap<u64, BlockRef>, TreeRows) {
    let Some(root) = cp.roots.get(ROOT_OBJECT_TABLE) else {
        return (HashMap::new(), TreeRows::default());
    };
    let mut t = walk_mapped(dev, g, root, cmap, MAX_NODES);
    if t.rows.is_empty() {
        if let Some(dup) = cp
            .roots
            .get(ROOT_OBJECT_TABLE_DUP)
            .filter(|r| r.block() != 0)
        {
            let t2 = walk_mapped(dev, g, dup, cmap, MAX_NODES);
            if !t2.rows.is_empty() {
                t = t2;
            }
        }
    }
    let map = t
        .rows
        .iter()
        .filter_map(|r| {
            let oid = if r.key.len() >= 16 {
                le64(&r.key, 8)
            } else if r.key.len() >= 8 {
                le64(&r.key, 0)
            } else {
                return None;
            };
            let bref = if g.v3 && r.value.len() >= 0x20 + g.ref_len() {
                BlockRef::parse(&r.value, 0x20, g)
            } else {
                BlockRef::parse(&r.value, 0, g)
            };
            (bref.block() != 0).then_some((oid, bref))
        })
        .collect();
    (map, t)
}

/// The object table of `cp`: object id → table root, and the walk statistics.
pub fn objects(
    dev: &dyn BlockDevice,
    g: &Geometry,
    cp: &Checkpoint,
) -> (HashMap<u64, BlockRef>, TreeRows) {
    objects_mapped(dev, g, cp, None)
}

/// An opened ReFS volume.
#[derive(Debug)]
pub struct RefsFs {
    dev: Arc<dyn BlockDevice>,
    meta: RefsMeta,
}

impl std::ops::Deref for RefsFs {
    type Target = RefsMeta;

    fn deref(&self) -> &RefsMeta {
        &self.meta
    }
}

impl RefsFs {
    /// Opens `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let meta = RefsMeta::open(dev.as_ref())?;
        Ok(Self { dev, meta })
    }

    /// The description.
    pub fn meta(&self) -> &RefsMeta {
        &self.meta
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev.as_ref()
    }

    /// Translates a Virtual LCN (`vlcn`) to a Physical LCN (`plcn`) using the current
    /// checkpoint's Container Table (identity if no Container Table is present).
    pub fn translate_vlcn(&self, vlcn: u64) -> Option<u64> {
        self.containers.translate(vlcn)
    }

    /// Loads the Container Table for checkpoint `cp` (reusing the cached map for the
    /// current checkpoint).
    pub fn containers_for(&self, cp: &Checkpoint) -> ContainerMap {
        if self.current().is_some_and(|c| c.block == cp.block) {
            return self.containers.clone();
        }
        load_containers(self.dev(), &self.geo, self.vbr.container_bytes, cp)
    }

    /// Walks a tree using the current checkpoint's container map.
    pub fn walk(&self, root: &BlockRef) -> TreeRows {
        walk_mapped(
            self.dev(),
            &self.geo,
            root,
            Some(&self.containers),
            MAX_NODES,
        )
    }

    /// Walks a tree using an explicit container map.
    pub fn walk_with(&self, root: &BlockRef, cmap: &ContainerMap) -> TreeRows {
        walk_mapped(self.dev(), &self.geo, root, Some(cmap), MAX_NODES)
    }

    /// Parses a directory-table row with this volume's device and container map.
    pub fn parse_entry(&self, row: &Row) -> Option<Entry> {
        parse_entry_full(
            row,
            Some(self.dev()),
            Some(&self.geo),
            Some(&self.containers),
        )
    }

    /// Parses a directory-table row with an explicit container map (e.g. for an older
    /// checkpoint).
    pub fn parse_entry_with(&self, row: &Row, cmap: &ContainerMap) -> Option<Entry> {
        parse_entry_full(row, Some(self.dev()), Some(&self.geo), Some(cmap))
    }

    /// The object table of `cp`.
    pub fn objects(&self, cp: &Checkpoint) -> (HashMap<u64, BlockRef>, TreeRows) {
        let cmap = self.containers_for(cp);
        objects_mapped(self.dev(), &self.geo, cp, Some(&cmap))
    }

    /// Cluster allocation from the current checkpoint's allocator table (clusters no
    /// allocator row covers count as in use).
    pub fn bitmap(&self) -> Result<Option<BlockBitmap>, BibFsError> {
        let Some(root) = self.current().and_then(|c| c.roots.get(ROOT_ALLOCATOR)) else {
            return Ok(None);
        };
        let t = self.walk(root);
        if t.rows.is_empty() {
            return Ok(None);
        }
        let clusters = self.vbr.total_bytes() / self.geo.cluster;
        let mut bm =
            BlockBitmap::new_bounded(0, self.geo.cluster as u32, clusters, true, self.dev.len())?;
        let mut applied = 0usize;
        for r in &t.rows {
            if r.key.len() < 16 || r.value.len() < 8 {
                continue;
            }
            let start = le64(&r.key, 0);
            let count = le64(&r.key, 8);
            let len = le32(&r.value, 4) as usize;
            if len == 0 || 8usize.checked_add(len).is_none_or(|e| e > r.value.len()) {
                continue;
            }
            bm.copy_lsb_bytes(start, count, slice(&r.value, 8, len));
            applied += 1;
        }
        if applied == 0 {
            return Ok(None);
        }
        Ok(Some(bm))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn real_windows_refs_3_14_compact_extent_table_parses_runs() {
        // Exact 616-byte directory-entry value for `/Media/payload.bin` (98,304 bytes)
        // captured from a real Windows Server 2025 ReFS 3.14 volume.
        let mut key = vec![0x30, 0x00, 0x01, 0x00];
        for ch in "payload.bin".encode_utf16() {
            key.extend_from_slice(&ch.to_le_bytes());
        }
        let val: Vec<u8> = vec![
            0xa8, 0x00, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0xe0, 0x01,
            0x00, 0x00, 0xe0, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x2c,
            0x12, 0x20, 0x6a, 0x8f, 0xdd, 0x01, 0xcb, 0x44, 0x11, 0x20, 0x6a, 0x8f, 0xdd, 0x01,
            0xcb, 0x44, 0x11, 0x20, 0x6a, 0x8f, 0xdd, 0x01, 0x62, 0x2c, 0x12, 0x20, 0x6a, 0x8f,
            0xdd, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0xd3, 0x61, 0x37,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x28, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
            0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xc0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00,
            0x00, 0x00, 0x10, 0x00, 0x28, 0x00, 0x00, 0x00, 0x38, 0x00, 0x28, 0x00, 0x00, 0x00,
            0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x80, 0x80, 0x00,
            0x0e, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x10,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x00,
            0x10, 0x00, 0x28, 0x00, 0x01, 0x00, 0x38, 0x00, 0xf8, 0x00, 0x00, 0x00, 0xf8, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x80, 0x80, 0x00, 0x0e, 0x00,
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x00, 0x00, 0x00,
            0x28, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
            0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00,
            0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x26, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x18, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x05, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
            0x00, 0x00, 0x40, 0x00, 0x01, 0x00, 0x28, 0x00, 0xff, 0xff, 0x88, 0x00, 0xff, 0xff,
        ];
        let row = Row {
            key,
            value: val,
            flags: 1,
            offset: 0,
            block: 0,
        };
        let entry = parse_entry(&row).expect("real ReFS 3.14 row must parse");
        match entry {
            Entry::File {
                name, size, data, ..
            } => {
                assert_eq!(name, "payload.bin");
                assert_eq!(size, 98_304);
                assert_eq!(
                    data,
                    Data::Runs(vec![
                        Run {
                            vcn: 0,
                            lcn: Some(0x52c00),
                            count: 1,
                        },
                        Run {
                            vcn: 1,
                            lcn: Some(0x52600),
                            count: 23,
                        },
                    ])
                );
            }
            other => panic!("expected File entry, got {other:?}"),
        }
    }
}
