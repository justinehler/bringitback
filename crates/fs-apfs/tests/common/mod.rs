//! A hand-rolled builder of minimal APFS containers (container and volume
//! superblocks, object maps and file-system tree leaves) for driver tests that need
//! orphaned metadata at exact block addresses.
#![allow(dead_code, clippy::indexing_slicing, clippy::unwrap_used)]

use std::sync::Arc;

use bib_fs::{BibFsError, BlockSweep, SweepObserver};
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::types::{
    ino, ino_ext, j_type, obj_type, InodeVal, JKey, APFS_FS_UNENCRYPTED, APFS_MAGIC,
    BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTOFF_INVALID, BTREE_INFO_SIZE,
    BTREE_NODE_HEADER_SIZE, CHECKPOINT_MAP_LAST, NX_MAGIC, S_IFDIR, S_IFREG,
};
use fs_apfs::BlockDevice;

pub const BS: usize = 4096;

pub fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn align8(n: usize) -> usize {
    (n + 7) & !7
}
pub fn put_obj(b: &mut [u8], oid: u64, xid: u64, otype: u32, subtype: u32) {
    put_u64(b, 8, oid);
    put_u64(b, 16, xid);
    put_u32(b, 24, otype);
    put_u32(b, 28, subtype);
}

pub fn encode_omap_leaf(paddr: u64, xid: u64, entries: &[(u64, u64, u64)]) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put_obj(
        &mut b,
        paddr,
        xid,
        obj_type::BTREE | obj_type::OBJ_PHYSICAL,
        obj_type::OMAP,
    );
    let flags = BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE;
    let toc_len = entries.len().max(1) * 4;
    let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
    let val_end = BS - BTREE_INFO_SIZE;
    let mut koff = 0usize;
    let mut voff = 0usize;
    for (i, &(oid, mxid, target_paddr)) in entries.iter().enumerate() {
        let mut k = [0u8; 16];
        put_u64(&mut k, 0, oid);
        put_u64(&mut k, 8, mxid);
        let mut v = [0u8; 16];
        put_u32(&mut v, 0, 0);
        put_u32(&mut v, 4, BS as u32);
        put_u64(&mut v, 8, target_paddr);
        b[key_area + koff..key_area + koff + 16].copy_from_slice(&k);
        voff += 16;
        b[val_end - voff..val_end - voff + 16].copy_from_slice(&v);
        let t = BTREE_NODE_HEADER_SIZE + i * 4;
        put_u16(&mut b, t, koff as u16);
        put_u16(&mut b, t + 2, voff as u16);
        koff += 16;
    }
    put_u16(&mut b, 32, flags);
    put_u16(&mut b, 34, 0);
    put_u32(&mut b, 36, entries.len() as u32);
    put_u16(&mut b, 40, 0);
    put_u16(&mut b, 42, toc_len as u16);
    put_u16(&mut b, 44, koff as u16);
    put_u16(&mut b, 46, (val_end - voff - (key_area + koff)) as u16);
    put_u16(&mut b, 48, BTOFF_INVALID);
    put_u16(&mut b, 52, BTOFF_INVALID);
    put_u32(&mut b, val_end, 1); // physical tree flags
    put_u32(&mut b, val_end + 4, BS as u32);
    put_u32(&mut b, val_end + 8, 16);
    put_u32(&mut b, val_end + 12, 16);
    put_u64(&mut b, val_end + 24, entries.len() as u64);
    put_u64(&mut b, val_end + 32, 1);
    set_block_checksum(&mut b);
    b
}

pub fn encode_omap_phys(paddr: u64, xid: u64, tree_paddr: u64) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put_obj(
        &mut b,
        paddr,
        xid,
        obj_type::OMAP | obj_type::OBJ_PHYSICAL,
        0,
    );
    put_u32(&mut b, 40, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
    put_u64(&mut b, 48, tree_paddr);
    set_block_checksum(&mut b);
    b
}

pub fn encode_var_leaf(
    oid: u64,
    xid: u64,
    subtype: u32,
    is_root: bool,
    storage: u32,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    let otype = if is_root {
        obj_type::BTREE
    } else {
        obj_type::BTREE_NODE
    } | storage;
    put_obj(&mut b, oid, xid, otype, subtype);
    let flags = BTNODE_LEAF | if is_root { BTNODE_ROOT } else { 0 };
    let toc_len = entries.len().div_ceil(8).max(1) * 64;
    let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
    let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
    let mut koff = 0usize;
    let mut voff = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        b[key_area + koff..key_area + koff + k.len()].copy_from_slice(k);
        let new_voff = voff + align8(v.len());
        b[val_end - new_voff..val_end - new_voff + v.len()].copy_from_slice(v);
        let t = BTREE_NODE_HEADER_SIZE + i * 8;
        put_u16(&mut b, t, koff as u16);
        put_u16(&mut b, t + 2, k.len() as u16);
        put_u16(&mut b, t + 4, new_voff as u16);
        put_u16(&mut b, t + 6, v.len() as u16);
        koff += align8(k.len());
        voff = new_voff;
    }
    put_u16(&mut b, 32, flags);
    put_u16(&mut b, 34, 0);
    put_u32(&mut b, 36, entries.len() as u32);
    put_u16(&mut b, 40, 0);
    put_u16(&mut b, 42, toc_len as u16);
    put_u16(&mut b, 44, koff as u16);
    put_u16(&mut b, 46, (val_end - voff - (key_area + koff)) as u16);
    put_u16(&mut b, 48, BTOFF_INVALID);
    put_u16(&mut b, 52, BTOFF_INVALID);
    if is_root {
        put_u32(&mut b, val_end + 4, BS as u32);
        put_u64(&mut b, val_end + 24, entries.len() as u64);
        put_u64(&mut b, val_end + 32, 1);
    }
    set_block_checksum(&mut b);
    b
}

pub fn inode_rec(
    ino_num: u64,
    parent_id: u64,
    name: &str,
    is_dir: bool,
    file_size: Option<u64>,
) -> (Vec<u8>, Vec<u8>) {
    let key = JKey {
        obj_id: ino_num,
        kind: j_type::INODE,
    }
    .to_raw()
    .to_le_bytes()
    .to_vec();

    let mut xfields: Vec<(u8, Vec<u8>)> = Vec::new();
    if !name.is_empty() {
        let mut nb = name.as_bytes().to_vec();
        nb.push(0);
        xfields.push((ino_ext::NAME, nb));
    }
    if let Some(sz) = file_size {
        let mut ds = vec![0u8; 40];
        put_u64(&mut ds, 0, sz);
        put_u64(&mut ds, 8, sz.div_ceil(BS as u64) * BS as u64);
        xfields.push((ino_ext::DSTREAM, ds));
    }
    let mut xf_data = Vec::new();
    for (_, d) in &xfields {
        xf_data.extend_from_slice(d);
        while !xf_data.len().is_multiple_of(8) {
            xf_data.push(0);
        }
    }
    let mut val = vec![0u8; InodeVal::XFIELDS_OFFSET + 4 + xfields.len() * 4 + xf_data.len()];
    put_u64(&mut val, 0, parent_id);
    put_u64(&mut val, 8, ino_num); // private_id
    let ts: u64 = 1_700_000_000_000_000_000;
    put_u64(&mut val, 16, ts);
    put_u64(&mut val, 24, ts);
    put_u64(&mut val, 32, ts);
    put_u64(&mut val, 40, ts);
    put_u16(
        &mut val,
        80,
        if is_dir {
            S_IFDIR | 0o755
        } else {
            S_IFREG | 0o644
        },
    );
    let xf_off = InodeVal::XFIELDS_OFFSET;
    put_u16(&mut val, xf_off, xfields.len() as u16);
    put_u16(&mut val, xf_off + 2, xf_data.len() as u16);
    for (i, (t, d)) in xfields.iter().enumerate() {
        let h = xf_off + 4 + i * 4;
        val[h] = *t;
        val[h + 1] = 0;
        put_u16(&mut val, h + 2, d.len() as u16);
    }
    let data_start = xf_off + 4 + xfields.len() * 4;
    val[data_start..data_start + xf_data.len()].copy_from_slice(&xf_data);
    (key, val)
}

pub fn file_extent_rec(
    stream_id: u64,
    logical: u64,
    phys_block: u64,
    len: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut key = vec![0u8; 16];
    put_u64(
        &mut key,
        0,
        JKey {
            obj_id: stream_id,
            kind: j_type::FILE_EXTENT,
        }
        .to_raw(),
    );
    put_u64(&mut key, 8, logical);
    let mut val = vec![0u8; 24];
    put_u64(&mut val, 0, len);
    put_u64(&mut val, 8, phys_block);
    put_u64(&mut val, 16, 0);
    (key, val)
}

pub fn phys_ext_rec(start_block: u64, block_count: u64, owner: u64) -> (Vec<u8>, Vec<u8>) {
    let key = JKey {
        obj_id: start_block,
        kind: j_type::EXTENT,
    }
    .to_raw()
    .to_le_bytes()
    .to_vec();
    let mut val = vec![0u8; 20];
    put_u64(&mut val, 0, block_count);
    put_u64(&mut val, 8, owner);
    put_u32(&mut val, 16, 1);
    (key, val)
}

pub fn encode_vol_sb(
    vol_oid: u64,
    xid: u64,
    fs_index: u32,
    omap_paddr: u64,
    root_tree_oid: u64,
    uuid: [u8; 16],
    name: &str,
) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put_obj(
        &mut b,
        vol_oid,
        xid,
        obj_type::FS | obj_type::OBJ_VIRTUAL,
        0,
    );
    put_u32(&mut b, 32, APFS_MAGIC);
    put_u32(&mut b, 36, fs_index);
    put_u32(&mut b, 116, obj_type::BTREE | obj_type::OBJ_VIRTUAL);
    put_u32(&mut b, 120, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
    put_u32(&mut b, 124, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
    put_u64(&mut b, 128, omap_paddr);
    put_u64(&mut b, 136, root_tree_oid);
    put_u64(&mut b, 176, 1000);
    b[240..256].copy_from_slice(&uuid);
    put_u64(&mut b, 264, APFS_FS_UNENCRYPTED);
    let nb = name.as_bytes();
    b[704..704 + nb.len()].copy_from_slice(nb);
    set_block_checksum(&mut b);
    b
}

/// Minimal valid APFS container image with `vol_names.len()` live volumes.
pub struct MiniContainer {
    pub buf: Vec<u8>,
    pub next_block: u64,
}

impl MiniContainer {
    pub fn new(total_blocks: usize, vol_names: &[&str]) -> Self {
        let mut buf = vec![0u8; total_blocks * BS];
        let xid = 10u64;
        let mut next_block = 10u64;

        // Checkpoint descriptor area: block 1 = checkpoint map, block 2 = NXSB copy.
        let mut cpm = vec![0u8; BS];
        put_obj(
            &mut cpm,
            1,
            xid,
            obj_type::CHECKPOINT_MAP | obj_type::OBJ_PHYSICAL,
            0,
        );
        put_u32(&mut cpm, 32, CHECKPOINT_MAP_LAST);
        put_u32(&mut cpm, 36, 0);
        set_block_checksum(&mut cpm);
        buf[BS..2 * BS].copy_from_slice(&cpm);

        let mut nx_omap_entries = Vec::new();
        let mut fs_oids = Vec::new();
        for (i, &name) in vol_names.iter().enumerate() {
            let vol_oid = 100 + i as u64;
            let root_oid = 200 + i as u64;
            let root_paddr = next_block;
            next_block += 1;
            let root_leaf = encode_var_leaf(
                root_oid,
                xid,
                obj_type::FSTREE,
                true,
                obj_type::OBJ_VIRTUAL,
                &[inode_rec(
                    ino::ROOT_DIR_INO_NUM,
                    ino::ROOT_DIR_PARENT,
                    "root",
                    true,
                    None,
                )],
            );
            buf[root_paddr as usize * BS..(root_paddr as usize + 1) * BS]
                .copy_from_slice(&root_leaf);

            let vol_omap_leaf_paddr = next_block;
            next_block += 1;
            let vol_omap_leaf =
                encode_omap_leaf(vol_omap_leaf_paddr, xid, &[(root_oid, xid, root_paddr)]);
            buf[vol_omap_leaf_paddr as usize * BS..(vol_omap_leaf_paddr as usize + 1) * BS]
                .copy_from_slice(&vol_omap_leaf);

            let vol_omap_paddr = next_block;
            next_block += 1;
            let vol_omap = encode_omap_phys(vol_omap_paddr, xid, vol_omap_leaf_paddr);
            buf[vol_omap_paddr as usize * BS..(vol_omap_paddr as usize + 1) * BS]
                .copy_from_slice(&vol_omap);

            let vol_sb_paddr = next_block;
            next_block += 1;
            let mut uuid = [0x10u8; 16];
            uuid[0] = (i + 1) as u8;
            let vsb = encode_vol_sb(vol_oid, xid, i as u32, vol_omap_paddr, root_oid, uuid, name);
            buf[vol_sb_paddr as usize * BS..(vol_sb_paddr as usize + 1) * BS].copy_from_slice(&vsb);

            nx_omap_entries.push((vol_oid, xid, vol_sb_paddr));
            fs_oids.push(vol_oid);
        }

        let nx_omap_leaf_paddr = next_block;
        next_block += 1;
        let nx_omap_leaf = encode_omap_leaf(nx_omap_leaf_paddr, xid, &nx_omap_entries);
        buf[nx_omap_leaf_paddr as usize * BS..(nx_omap_leaf_paddr as usize + 1) * BS]
            .copy_from_slice(&nx_omap_leaf);

        let nx_omap_paddr = next_block;
        next_block += 1;
        let nx_omap = encode_omap_phys(nx_omap_paddr, xid, nx_omap_leaf_paddr);
        buf[nx_omap_paddr as usize * BS..(nx_omap_paddr as usize + 1) * BS]
            .copy_from_slice(&nx_omap);

        let mut nx = vec![0u8; BS];
        put_obj(
            &mut nx,
            1,
            xid,
            obj_type::NX_SUPERBLOCK | obj_type::OBJ_EPHEMERAL,
            0,
        );
        put_u32(&mut nx, 32, NX_MAGIC);
        put_u32(&mut nx, 36, BS as u32);
        put_u64(&mut nx, 40, total_blocks as u64);
        nx[72..88].copy_from_slice(b"MiniAPFSCont0001");
        put_u64(&mut nx, 88, 1000);
        put_u64(&mut nx, 96, xid + 1);
        put_u32(&mut nx, 104, 4); // xp_desc_blocks
        put_u32(&mut nx, 108, 4); // xp_data_blocks
        put_u64(&mut nx, 112, 1); // xp_desc_base
        put_u64(&mut nx, 120, 5); // xp_data_base
        put_u32(&mut nx, 128, 2); // xp_desc_next
        put_u32(&mut nx, 136, 0); // xp_desc_index
        put_u32(&mut nx, 140, 2); // xp_desc_len
        put_u64(&mut nx, 160, nx_omap_paddr);
        for (i, oid) in fs_oids.iter().enumerate() {
            put_u64(&mut nx, 184 + i * 8, *oid);
        }
        set_block_checksum(&mut nx);
        buf[0..BS].copy_from_slice(&nx);
        buf[2 * BS..3 * BS].copy_from_slice(&nx);

        Self { buf, next_block }
    }

    pub fn write_block(&mut self, paddr: u64, data: &[u8]) {
        let off = paddr as usize * BS;
        self.buf[off..off + data.len()].copy_from_slice(data);
        if paddr >= self.next_block {
            self.next_block = paddr + 1;
        }
    }
}

/// Feeds chunks `(offset, len)` one by one and notifies a callback after each chunk so
/// tests can observe mid-sweep emissions before later chunks are read.
pub struct StepSweep {
    pub dev: Arc<dyn BlockDevice>,
    pub chunks: Vec<(u64, usize)>,
    pub after_chunk: Box<dyn FnMut(usize)>,
}

impl BlockSweep for StepSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<bib_fs::SweepReport, BibFsError> {
        let mut total = 0u64;
        for (idx, &(off, len)) in self.chunks.iter().enumerate() {
            let mut buf = vec![0u8; len];
            self.dev.read_exact_at(off, &mut buf)?;
            observer.on_chunk(off, &buf);
            total += len as u64;
            (self.after_chunk)(idx);
        }
        Ok(bib_fs::SweepReport {
            start_offset: 0,
            bytes_scanned: total,
            complete: true,
        })
    }
}
