//! End-to-end multi-device Btrfs RAID tests covering:
//! - 2-disk RAID0
//! - 2-disk RAID1, 3-disk RAID1C3, 4-disk RAID1C4 (healthy, degraded, corrupt-copy failover)
//! - 4-disk RAID10 (healthy, degraded, corrupt-copy failover)
//! - 3-disk RAID5 (healthy, 1 disk missing, 1 disk I/O error, corrupt-copy failover)
//! - 4-disk RAID6 (healthy, 1 disk missing, ALL 6 two-disk failure combinations:
//!   D+D, D+P, D+Q, P+Q, I/O errors, corrupt-copy failover)
//! - Single-device DUP corrupt-copy data & metadata failover via CSUM_TREE
//! - `MultiDevice::open` and `BtrfsDriver::open_multi` superblock selection (highest
//!   valid generation, 64 MiB backup superblock, mismatched FSID filtering, stale
//!   generation warning, shuffled member order, `dev_item.uuid` cross-check).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use bib_fs::{
    conformance, BibFsError, BlockDevice, EntryKind, FilesystemDriver, FsEntry, MountedFs,
    RecoveryHealth, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::MemoryBlockDevice;
use fs_btrfs::checksum::{self, CsumType};
use fs_btrfs::chunk::{ChunkMap, MultiDevice};
use fs_btrfs::structs::{
    chunk_type, key_type as kt, objectid, Key, SUPER_INFO_OFFSET, SUPER_INFO_SIZE, SUPER_MIRRORS,
};
use fs_btrfs::BtrfsDriver;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const STRIPE_LEN: u64 = 64 * KIB;
const NODESIZE: u32 = 16384;
const SECTORSIZE: u32 = 4096;

const SYS_LOGICAL: u64 = MIB;
const SYS_LEN: u64 = MIB;
const META_LOGICAL: u64 = 16 * MIB;
const META_LEN: u64 = 2 * MIB;
const DATA_LOGICAL: u64 = 64 * MIB;
const DATA_LEN: u64 = 4 * MIB;

const SYS_PHYS: u64 = MIB;
const META_PHYS: u64 = 2 * MIB;
const DATA_PHYS: u64 = 4 * MIB;
const DISK_LEN: u64 = 8 * MIB;

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

fn set_block_checksum(csum: CsumType, block: &mut [u8]) {
    let sum = checksum::compute(csum, &block[checksum::CSUM_SIZE..]).unwrap();
    block[..checksum::CSUM_SIZE].copy_from_slice(&sum);
}

fn gf_mul2(x: u8) -> u8 {
    if x & 0x80 != 0 {
        (x << 1) ^ 0x1d
    } else {
        x << 1
    }
}

/// Computes Linux RAID6 P and Q syndromes (`Q = sum(D_i * 2^i)` under `0x11d`).
fn compute_raid6_pq(data: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
    let len = data[0].len();
    let mut p = vec![0u8; len];
    let mut q = vec![0u8; len];
    for stripe in data.iter().rev() {
        for ((pb, qb), &db) in p.iter_mut().zip(q.iter_mut()).zip(stripe.iter()) {
            *pb ^= db;
            *qb = gf_mul2(*qb) ^ db;
        }
    }
    (p, q)
}

/// A member disk whose reads inside `bad` fail with an I/O error.
struct FlakyDisk {
    data: Vec<u8>,
    bad: Range<u64>,
}

impl BlockDevice for FlakyDisk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        if offset < self.bad.end && end > self.bad.start {
            return Err(std::io::Error::other("simulated disk I/O error"));
        }
        let start = (offset as usize).min(self.data.len());
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }
}

/// Specification of one chunk in the synthetic multi-device Btrfs pool.
#[derive(Clone)]
struct ChunkSpec {
    logical: u64,
    length: u64,
    ty: u64,
    sub_stripes: u16,
    /// `(disk_index_0_based, phys_offset)`.
    stripes: Vec<(usize, u64)>,
}

impl ChunkSpec {
    fn encode_item(&self, dev_uuids: &[[u8; 16]]) -> (Key, Vec<u8>) {
        let mut b = Vec::new();
        b.extend_from_slice(&self.length.to_le_bytes());
        b.extend_from_slice(&2u64.to_le_bytes()); // owner = EXTENT_TREE
        b.extend_from_slice(&STRIPE_LEN.to_le_bytes());
        b.extend_from_slice(&self.ty.to_le_bytes());
        b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
        b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
        b.extend_from_slice(&SECTORSIZE.to_le_bytes());
        b.extend_from_slice(&(self.stripes.len() as u16).to_le_bytes());
        b.extend_from_slice(&self.sub_stripes.to_le_bytes());
        for &(disk_idx, phys_off) in &self.stripes {
            let devid = (disk_idx + 1) as u64;
            b.extend_from_slice(&devid.to_le_bytes());
            b.extend_from_slice(&phys_off.to_le_bytes());
            b.extend_from_slice(&dev_uuids[disk_idx]);
        }
        (Key::new(256, kt::CHUNK_ITEM, self.logical), b)
    }

    /// Writes `logical_buf` (which covers `[logical, logical + logical_buf.len())` at the
    /// start of this chunk) onto `disks`, generating mirrors or RAID5/RAID6 rotating parity.
    fn write_logical_image(&self, logical_buf: &[u8], disks: &mut [Vec<u8>]) {
        let profile = self.ty & chunk_type::PROFILE_MASK;
        let su = STRIPE_LEN as usize;
        let n = self.stripes.len();
        if profile & chunk_type::RAID0 != 0 {
            for (unit, piece) in logical_buf.chunks(su).enumerate() {
                let (disk_idx, base) = self.stripes[unit % n];
                let row = unit / n;
                let off = base as usize + row * su;
                disks[disk_idx][off..off + piece.len()].copy_from_slice(piece);
            }
        } else if profile & chunk_type::RAID10 != 0 {
            let sub = usize::from(self.sub_stripes.max(1)).min(n);
            let factor = (n / sub).max(1);
            for (unit, piece) in logical_buf.chunks(su).enumerate() {
                let first = (unit % factor) * sub;
                let row = unit / factor;
                for i in first..(first + sub).min(n) {
                    let (disk_idx, base) = self.stripes[i];
                    let off = base as usize + row * su;
                    disks[disk_idx][off..off + piece.len()].copy_from_slice(piece);
                }
            }
        } else if profile & chunk_type::RAID5 != 0 {
            let data_stripes = n - 1;
            let total_units = logical_buf.len().div_ceil(su);
            let rows = total_units.div_ceil(data_stripes);
            for row in 0..rows {
                let rot = row % n;
                let mut parity = vec![0u8; su];
                for k in 0..data_stripes {
                    let unit = row * data_stripes + k;
                    let mut slice = vec![0u8; su];
                    let src_start = unit * su;
                    if src_start < logical_buf.len() {
                        let take = su.min(logical_buf.len() - src_start);
                        slice[..take].copy_from_slice(&logical_buf[src_start..src_start + take]);
                    }
                    for (p, &b) in parity.iter_mut().zip(&slice) {
                        *p ^= b;
                    }
                    let (disk_idx, base) = self.stripes[(rot + k) % n];
                    let off = base as usize + row * su;
                    disks[disk_idx][off..off + su].copy_from_slice(&slice);
                }
                let (p_disk, p_base) = self.stripes[(rot + data_stripes) % n];
                let off = p_base as usize + row * su;
                disks[p_disk][off..off + su].copy_from_slice(&parity);
            }
        } else if profile & chunk_type::RAID6 != 0 {
            let data_stripes = n - 2;
            let total_units = logical_buf.len().div_ceil(su);
            let rows = total_units.div_ceil(data_stripes);
            for row in 0..rows {
                let rot = row % n;
                let mut row_data: Vec<Vec<u8>> = Vec::with_capacity(data_stripes);
                for k in 0..data_stripes {
                    let unit = row * data_stripes + k;
                    let mut slice = vec![0u8; su];
                    let src_start = unit * su;
                    if src_start < logical_buf.len() {
                        let take = su.min(logical_buf.len() - src_start);
                        slice[..take].copy_from_slice(&logical_buf[src_start..src_start + take]);
                    }
                    let (disk_idx, base) = self.stripes[(rot + k) % n];
                    let off = base as usize + row * su;
                    disks[disk_idx][off..off + su].copy_from_slice(&slice);
                    row_data.push(slice);
                }
                let refs: Vec<&[u8]> = row_data.iter().map(Vec::as_slice).collect();
                let (p, q) = compute_raid6_pq(&refs);
                let (p_disk, p_base) = self.stripes[(rot + data_stripes) % n];
                let p_off = p_base as usize + row * su;
                disks[p_disk][p_off..p_off + su].copy_from_slice(&p);
                let (q_disk, q_base) = self.stripes[(rot + data_stripes + 1) % n];
                let q_off = q_base as usize + row * su;
                disks[q_disk][q_off..q_off + su].copy_from_slice(&q);
            }
        } else {
            // SINGLE, DUP, RAID1, RAID1C3, RAID1C4: full mirror on every stripe.
            for &(disk_idx, base) in &self.stripes {
                let off = base as usize;
                disks[disk_idx][off..off + logical_buf.len()].copy_from_slice(logical_buf);
            }
        }
    }
}

/// Deterministic multi-device synthetic Btrfs filesystem builder.
struct PoolBuilder {
    num_disks: usize,
    disk_len: u64,
    fsid: [u8; 16],
    chunk_uuid: [u8; 16],
    dev_uuids: Vec<[u8; 16]>,
    csum: CsumType,
    gen: u64,
    sys_chunk: ChunkSpec,
    meta_chunk: ChunkSpec,
    data_chunk: ChunkSpec,
    /// Raw logical byte images for the three chunks.
    sys_buf: Vec<u8>,
    meta_buf: Vec<u8>,
    data_buf: Vec<u8>,
    meta_next: u64,
    data_next: u64,
    files: Vec<(String, Vec<u8>, u64, u64, bool)>, // (name, plaintext, disk_bytenr, disk_len, compressed)
    csums: Vec<(u64, Vec<u8>)>,                    // (logical_start, packed_csums)
    root_bytenr: u64,
    chunk_root_bytenr: u64,
    fs_root_bytenr: u64,
}

impl PoolBuilder {
    fn new(
        num_disks: usize,
        sys_profile: u64,
        meta_profile: u64,
        data_profile: u64,
        fsid: [u8; 16],
    ) -> Self {
        Self::with_disk_len(
            num_disks,
            DISK_LEN,
            sys_profile,
            meta_profile,
            data_profile,
            fsid,
        )
    }

    fn with_disk_len(
        num_disks: usize,
        disk_len: u64,
        sys_profile: u64,
        meta_profile: u64,
        data_profile: u64,
        fsid: [u8; 16],
    ) -> Self {
        let dev_uuids: Vec<[u8; 16]> = (0..num_disks)
            .map(|i| {
                let mut u = *b"btrfs-dev-uuid00";
                u[14] = b'0' + ((i + 1) / 10) as u8;
                u[15] = b'0' + ((i + 1) % 10) as u8;
                u
            })
            .collect();
        let make_chunk = |logical: u64, length: u64, base_ty: u64, profile: u64, phys: u64| {
            let ty = base_ty | profile;
            let (stripes, sub_stripes) = if profile == chunk_type::DUP {
                // DUP puts 2 non-overlapping stripes on disk 0 (lower half + upper half).
                (vec![(0, phys), (0, phys + 8 * MIB)], 1)
            } else if profile == 0 {
                // SINGLE on disk 0.
                (vec![(0, phys)], 1)
            } else if profile == chunk_type::RAID10 {
                ((0..num_disks).map(|i| (i, phys)).collect(), 2)
            } else {
                ((0..num_disks).map(|i| (i, phys)).collect(), 1)
            };
            ChunkSpec {
                logical,
                length,
                ty,
                sub_stripes,
                stripes,
            }
        };
        let sys_chunk = make_chunk(
            SYS_LOGICAL,
            SYS_LEN,
            chunk_type::SYSTEM,
            sys_profile,
            SYS_PHYS,
        );
        let meta_chunk = make_chunk(
            META_LOGICAL,
            META_LEN,
            chunk_type::METADATA,
            meta_profile,
            META_PHYS,
        );
        let data_chunk = make_chunk(
            DATA_LOGICAL,
            DATA_LEN,
            chunk_type::DATA,
            data_profile,
            DATA_PHYS,
        );
        Self {
            num_disks,
            disk_len,
            fsid,
            chunk_uuid: *b"multi-chunk-uuid",
            dev_uuids,
            csum: CsumType::Crc32c,
            gen: 10,
            sys_chunk,
            meta_chunk,
            data_chunk,
            sys_buf: vec![0u8; SYS_LEN as usize],
            meta_buf: vec![0u8; META_LEN as usize],
            data_buf: vec![0u8; DATA_LEN as usize],
            meta_next: META_LOGICAL,
            data_next: DATA_LOGICAL,
            files: Vec::new(),
            csums: Vec::new(),
            root_bytenr: 0,
            chunk_root_bytenr: SYS_LOGICAL,
            fs_root_bytenr: 0,
        }
    }

    fn add_file(&mut self, name: &str, content: Vec<u8>) -> (u64, u64) {
        let padded_len = content.len().max(1).div_ceil(SECTORSIZE as usize) * SECTORSIZE as usize;
        let logical = self.data_next;
        self.data_next += padded_len as u64;
        let off = (logical - DATA_LOGICAL) as usize;
        self.data_buf[off..off + content.len()].copy_from_slice(&content);
        // Compute per-sector CRC32C checksums for CSUM_TREE.
        let mut packed = Vec::new();
        let csum_len = checksum::digest_len(self.csum);
        for sec in self.data_buf[off..off + padded_len].chunks(SECTORSIZE as usize) {
            let sum = checksum::compute(self.csum, sec).unwrap();
            packed.extend_from_slice(&sum[..csum_len]);
        }
        self.csums.push((logical, packed));
        self.files
            .push((name.to_string(), content, logical, padded_len as u64, false));
        (logical, padded_len as u64)
    }

    fn add_compressed_file(&mut self, name: &str, content: Vec<u8>) -> (u64, u64) {
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&content, 6);
        let disk_len = compressed.len().max(1).div_ceil(SECTORSIZE as usize) * SECTORSIZE as usize;
        let logical = self.data_next;
        self.data_next += disk_len as u64;
        let off = (logical - DATA_LOGICAL) as usize;
        self.data_buf[off..off + compressed.len()].copy_from_slice(&compressed);
        let mut packed = Vec::new();
        let csum_len = checksum::digest_len(self.csum);
        for sec in self.data_buf[off..off + disk_len].chunks(SECTORSIZE as usize) {
            let sum = checksum::compute(self.csum, sec).unwrap();
            packed.extend_from_slice(&sum[..csum_len]);
        }
        self.csums.push((logical, packed));
        self.files
            .push((name.to_string(), content, logical, disk_len as u64, true));
        (logical, disk_len as u64)
    }

    fn build_leaf(&self, bytenr: u64, owner: u64, items: &[(Key, Vec<u8>)]) -> Vec<u8> {
        let ns = NODESIZE as usize;
        let mut b = vec![0u8; ns];
        put(&mut b, 0x20, &self.fsid);
        put(&mut b, 0x30, &bytenr.to_le_bytes());
        put(&mut b, 0x38, &(1u64 | (1u64 << 56)).to_le_bytes());
        put(&mut b, 0x40, &self.chunk_uuid);
        put(&mut b, 0x50, &self.gen.to_le_bytes());
        put(&mut b, 0x58, &owner.to_le_bytes());
        put(&mut b, 0x60, &(items.len() as u32).to_le_bytes());
        b[0x64] = 0;
        let mut data_end = ns - 101;
        for (i, (k, d)) in items.iter().enumerate() {
            data_end -= d.len();
            let at = 101 + i * 25;
            put(&mut b, at, &k.encode());
            put(&mut b, at + 17, &(data_end as u32).to_le_bytes());
            put(&mut b, at + 21, &(d.len() as u32).to_le_bytes());
            put(&mut b, 101 + data_end, d);
        }
        set_block_checksum(self.csum, &mut b);
        b
    }

    fn alloc_meta_leaf(&mut self, owner: u64, mut items: Vec<(Key, Vec<u8>)>) -> u64 {
        items.sort_by_key(|(k, _)| *k);
        // Place metadata blocks at stripe-aligned boundaries too so RAID5/6 metadata spans multiple disks.
        let at = self.meta_next;
        self.meta_next += STRIPE_LEN;
        let leaf = self.build_leaf(at, owner, &items);
        let off = (at - META_LOGICAL) as usize;
        self.meta_buf[off..off + leaf.len()].copy_from_slice(&leaf);
        at
    }

    fn root_item(&self, bytenr: u64, level: u8, dirid: u64) -> Vec<u8> {
        let mut r = vec![0u8; 439];
        put(&mut r, 52, &(S_IFDIR | 0o755).to_le_bytes());
        put(&mut r, 160, &self.gen.to_le_bytes());
        put(&mut r, 168, &dirid.to_le_bytes());
        put(&mut r, 176, &bytenr.to_le_bytes());
        put(&mut r, 216, &1u32.to_le_bytes());
        r[238] = level;
        put(&mut r, 239, &self.gen.to_le_bytes());
        r
    }

    fn build_superblock(&self, disk_idx: usize, offset: u64, gen_override: Option<u64>) -> Vec<u8> {
        let gen = gen_override.unwrap_or(self.gen);
        let mut sb = vec![0u8; SUPER_INFO_SIZE];
        put(&mut sb, 0x20, &self.fsid);
        put(&mut sb, 0x30, &offset.to_le_bytes());
        put(&mut sb, 0x38, &1u64.to_le_bytes());
        put(&mut sb, 0x40, b"_BHRfS_M");
        put(&mut sb, 0x48, &gen.to_le_bytes());
        put(&mut sb, 0x50, &self.root_bytenr.to_le_bytes());
        put(&mut sb, 0x58, &self.chunk_root_bytenr.to_le_bytes());
        put(
            &mut sb,
            0x70,
            &(self.disk_len * self.num_disks as u64).to_le_bytes(),
        );
        put(&mut sb, 0x78, &(2 * MIB).to_le_bytes());
        put(&mut sb, 0x80, &6u64.to_le_bytes());
        put(&mut sb, 0x88, &(self.num_disks as u64).to_le_bytes());
        put(&mut sb, 0x90, &SECTORSIZE.to_le_bytes());
        put(&mut sb, 0x94, &NODESIZE.to_le_bytes());
        put(&mut sb, 0x98, &NODESIZE.to_le_bytes());
        put(&mut sb, 0x9c, &SECTORSIZE.to_le_bytes());
        // sys_chunk_array holds the SYSTEM chunk.
        let (sk, sd) = self.sys_chunk.encode_item(&self.dev_uuids);
        let mut sys_arr = Vec::new();
        sys_arr.extend_from_slice(&sk.encode());
        sys_arr.extend_from_slice(&sd);
        put(&mut sb, 0xa0, &(sys_arr.len() as u32).to_le_bytes());
        put(&mut sb, 0xa4, &self.gen.to_le_bytes());
        put(&mut sb, 0xc4, &self.csum.raw().to_le_bytes());
        sb[0xc6] = 0;
        sb[0xc7] = 0;
        // dev_item at 0xc9.
        let devid = (disk_idx + 1) as u64;
        put(&mut sb, 0xc9, &devid.to_le_bytes());
        put(&mut sb, 0xc9 + 8, &self.disk_len.to_le_bytes());
        put(&mut sb, 0xc9 + 66, &self.dev_uuids[disk_idx]);
        put(&mut sb, 0xc9 + 82, &self.fsid);
        put(&mut sb, 0x12b, b"multi-raid-test");
        put(&mut sb, 0x32b, &sys_arr);
        set_block_checksum(self.csum, &mut sb);
        sb
    }

    /// Finalizes all B-trees and writes all member disk images.
    fn finish(&mut self) -> Vec<Vec<u8>> {
        // 1. Chunk tree in SYSTEM chunk.
        let mut chunk_items = Vec::new();
        for i in 0..self.num_disks {
            let mut dev = vec![0u8; 98];
            put(&mut dev, 0, &((i + 1) as u64).to_le_bytes());
            put(&mut dev, 8, &self.disk_len.to_le_bytes());
            put(&mut dev, 66, &self.dev_uuids[i]);
            put(&mut dev, 82, &self.fsid);
            chunk_items.push((Key::new(1, kt::DEV_ITEM, (i + 1) as u64), dev));
        }
        chunk_items.push(self.sys_chunk.encode_item(&self.dev_uuids));
        chunk_items.push(self.meta_chunk.encode_item(&self.dev_uuids));
        chunk_items.push(self.data_chunk.encode_item(&self.dev_uuids));
        chunk_items.sort_by_key(|(k, _)| *k);
        let chunk_leaf = self.build_leaf(SYS_LOGICAL, objectid::CHUNK_TREE, &chunk_items);
        self.sys_buf[..chunk_leaf.len()].copy_from_slice(&chunk_leaf);
        self.chunk_root_bytenr = SYS_LOGICAL;

        // 2. FS tree (tree 5) in METADATA chunk.
        let mut fs_items = Vec::new();
        // Root dir inode 256.
        let mut dir_ino = vec![0u8; 160];
        put(&mut dir_ino, 0, &self.gen.to_le_bytes());
        put(&mut dir_ino, 8, &self.gen.to_le_bytes());
        put(&mut dir_ino, 40, &1u32.to_le_bytes());
        put(&mut dir_ino, 52, &(S_IFDIR | 0o755).to_le_bytes());
        fs_items.push((Key::new(256, kt::INODE_ITEM, 0), dir_ino));

        for (idx, (name, content, disk_bytenr, disk_len, compressed)) in
            self.files.iter().enumerate()
        {
            let ino = 257 + idx as u64;
            let mut inode = vec![0u8; 160];
            put(&mut inode, 0, &self.gen.to_le_bytes());
            put(&mut inode, 8, &self.gen.to_le_bytes());
            put(&mut inode, 16, &(content.len() as u64).to_le_bytes());
            put(&mut inode, 24, &disk_len.to_le_bytes());
            put(&mut inode, 40, &1u32.to_le_bytes());
            put(&mut inode, 52, &(S_IFREG | 0o644).to_le_bytes());
            fs_items.push((Key::new(ino, kt::INODE_ITEM, 0), inode));

            // INODE_REF
            let mut iref = Vec::new();
            iref.extend_from_slice(&((idx + 2) as u64).to_le_bytes());
            iref.extend_from_slice(&(name.len() as u16).to_le_bytes());
            iref.extend_from_slice(name.as_bytes());
            fs_items.push((Key::new(ino, kt::INODE_REF, 256), iref));

            // DIR_ITEM & DIR_INDEX
            let mut di = Key::new(ino, kt::INODE_ITEM, 0).encode().to_vec();
            di.extend_from_slice(&self.gen.to_le_bytes());
            di.extend_from_slice(&0u16.to_le_bytes());
            di.extend_from_slice(&(name.len() as u16).to_le_bytes());
            di.push(1); // regular file
            di.extend_from_slice(name.as_bytes());
            fs_items.push((
                Key::new(256, kt::DIR_ITEM, checksum::name_hash(name.as_bytes())),
                di.clone(),
            ));
            fs_items.push((Key::new(256, kt::DIR_INDEX, (idx + 2) as u64), di));

            // EXTENT_DATA
            let ram = if *compressed {
                content.len().div_ceil(SECTORSIZE as usize) as u64 * u64::from(SECTORSIZE)
            } else {
                *disk_len
            };
            let mut ed = Vec::new();
            ed.extend_from_slice(&self.gen.to_le_bytes());
            ed.extend_from_slice(&ram.to_le_bytes());
            ed.push(if *compressed { 1 } else { 0 }); // compression: zlib = 1
            ed.extend_from_slice(&[0, 0, 0]);
            ed.push(1); // regular extent
            ed.extend_from_slice(&disk_bytenr.to_le_bytes());
            ed.extend_from_slice(&disk_len.to_le_bytes());
            ed.extend_from_slice(&0u64.to_le_bytes()); // offset
            ed.extend_from_slice(&ram.to_le_bytes()); // num_bytes
            fs_items.push((Key::new(ino, kt::EXTENT_DATA, 0), ed));
        }
        self.fs_root_bytenr = self.alloc_meta_leaf(objectid::FS_TREE, fs_items);

        // 3. CSUM tree (tree 7) in METADATA chunk.
        let mut csum_items: Vec<(Key, Vec<u8>)> = self
            .csums
            .iter()
            .map(|(logical, packed)| {
                (
                    Key::new(objectid::EXTENT_CSUM, kt::EXTENT_CSUM, *logical),
                    packed.clone(),
                )
            })
            .collect();
        csum_items.sort_by_key(|(k, _)| *k);
        let csum_root_bytenr = self.alloc_meta_leaf(objectid::CSUM_TREE, csum_items);

        // 4. Empty EXTENT tree (tree 2) in METADATA chunk.
        let extent_root_bytenr = self.alloc_meta_leaf(objectid::EXTENT_TREE, Vec::new());

        // 5. ROOT tree (tree 1) in METADATA chunk.
        let root_items = vec![
            (
                Key::new(objectid::EXTENT_TREE, kt::ROOT_ITEM, 0),
                self.root_item(extent_root_bytenr, 0, 0),
            ),
            (
                Key::new(objectid::FS_TREE, kt::ROOT_ITEM, 0),
                self.root_item(self.fs_root_bytenr, 0, 256),
            ),
            (
                Key::new(objectid::CSUM_TREE, kt::ROOT_ITEM, 0),
                self.root_item(csum_root_bytenr, 0, 0),
            ),
        ];
        self.root_bytenr = self.alloc_meta_leaf(objectid::ROOT_TREE, root_items);

        // Write all chunks onto member disks.
        let mut disks = vec![vec![0u8; self.disk_len as usize]; self.num_disks];
        self.sys_chunk
            .write_logical_image(&self.sys_buf, &mut disks);
        self.meta_chunk
            .write_logical_image(&self.meta_buf, &mut disks);
        self.data_chunk
            .write_logical_image(&self.data_buf, &mut disks);

        // Write superblocks (64 KiB, and 64 MiB if disk is large enough) onto every disk.
        for (i, disk) in disks.iter_mut().enumerate() {
            for &off in &SUPER_MIRRORS {
                if off + SUPER_INFO_SIZE as u64 <= self.disk_len {
                    let sb = self.build_superblock(i, off, None);
                    put(disk, off as usize, &sb);
                }
            }
        }
        disks
    }
}

fn mem_devs(disks: &[Vec<u8>]) -> Vec<Arc<dyn BlockDevice>> {
    disks
        .iter()
        .map(|d| Arc::new(MemoryBlockDevice::new(d.clone())) as Arc<dyn BlockDevice>)
        .collect()
}

fn scan_live(fs: &dyn MountedFs) -> HashMap<String, FsEntry> {
    let mut entries = Vec::new();
    fs.scan(&ScanOptions::new(ScanMode::FastOnly), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            entries.extend(b);
        }
    })
    .expect("scan");
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "conformance errors: {problems:#?}");
    entries.into_iter().map(|e| (e.path.clone(), e)).collect()
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 13_337]; // odd chunk size to exercise cross-sector & cross-stripe reads
    loop {
        let n = fs.read_entry_at(e, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, e.size);
    out
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn raid0_two_disk_open_multi_scan_and_read() {
    let mut pool = PoolBuilder::new(
        2,
        chunk_type::RAID1,
        chunk_type::RAID1,
        chunk_type::RAID0,
        *b"Raid0PoolUuid001",
    );
    // 320 KiB spans 5 x 64 KiB stripes across both disks (dev1, dev2, dev1, dev2, dev1).
    let payload = pattern_bytes(1, 320 * 1024);
    let compressed = b"bringitback multi-device btrfs raid0 zlib test line\n".repeat(4000);
    pool.add_file("striped.bin", payload.clone());
    pool.add_compressed_file("notes.txt", compressed.clone());
    let disks = pool.finish();

    // Open in shuffled order ([disk2, disk1]) to verify devid indexing.
    let fs = BtrfsDriver
        .open_multi(vec![
            Arc::new(MemoryBlockDevice::new(disks[1].clone())),
            Arc::new(MemoryBlockDevice::new(disks[0].clone())),
        ])
        .expect("open_multi RAID0");
    let info = fs.info();
    assert_eq!(info.details["devices"]["profiles"]["data"], "RAID0");
    assert_eq!(info.details["devices"]["profiles"]["metadata"], "RAID1");
    assert_eq!(info.details["devices"]["degraded_chunks"], 0);

    let entries = scan_live(fs.as_ref());
    let e = &entries["/striped.bin"];
    assert_eq!(e.kind, EntryKind::File);
    assert_eq!(e.health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), e), payload);
    assert_eq!(read_all(fs.as_ref(), &entries["/notes.txt"]), compressed);

    // Degraded RAID0 (disk 2 missing): reports missing member & degraded chunk,
    // still opens metadata (RAID1) cleanly!
    let degraded = BtrfsDriver
        .open_multi(vec![Arc::new(MemoryBlockDevice::new(disks[0].clone()))])
        .expect("open degraded RAID0 metadata");
    let dinfo = degraded.info();
    assert_eq!(dinfo.details["devices"]["missing"], serde_json::json!([2]));
    assert_eq!(dinfo.details["devices"]["degraded_chunks"], 1);
    let dentries = scan_live(degraded.as_ref());
    assert_eq!(dentries["/striped.bin"].health, RecoveryHealth::Unknown);
}

#[test]
fn raid1_and_raid1c3_healthy_degraded_and_corrupt_copy_failover() {
    // --- 2-disk RAID1 ---
    let mut r1 = PoolBuilder::new(
        2,
        chunk_type::RAID1,
        chunk_type::RAID1,
        chunk_type::RAID1,
        *b"Raid1PoolUuid002",
    );
    let data = pattern_bytes(2, 192 * 1024);
    let zdata = b"raid1 compressed failover content!\n".repeat(3000);
    let (data_logical, _) = r1.add_file("mirror.bin", data.clone());
    let (z_logical, _) = r1.add_compressed_file("mirror.z", zdata.clone());
    let disks = r1.finish();

    // Healthy 2-disk RAID1.
    let fs = BtrfsDriver.open_multi(mem_devs(&disks)).unwrap();
    let entries = scan_live(fs.as_ref());
    assert_eq!(read_all(fs.as_ref(), &entries["/mirror.bin"]), data);
    assert_eq!(read_all(fs.as_ref(), &entries["/mirror.z"]), zdata);

    // Degraded: drop disk 1, read everything from disk 2 alone!
    let deg = BtrfsDriver
        .open_multi(vec![Arc::new(MemoryBlockDevice::new(disks[1].clone()))])
        .unwrap();
    assert_eq!(deg.info().details["devices"]["degraded_chunks"], 0);
    let de = scan_live(deg.as_ref());
    assert_eq!(de["/mirror.bin"].health, RecoveryHealth::Intact);
    assert_eq!(read_all(deg.as_ref(), &de["/mirror.bin"]), data);
    assert_eq!(read_all(deg.as_ref(), &de["/mirror.z"]), zdata);

    // Corrupt copy 0 on disk 1 (both metadata FS tree root AND data sectors AND compressed data!):
    // silent bitrot with NO I/O error — must fail over via tree header csum & CSUM_TREE!
    let mut corrupt_disks = disks.clone();
    let fs_root_phys = (META_PHYS + (r1.fs_root_bytenr - META_LOGICAL)) as usize;
    corrupt_disks[0][fs_root_phys + 200] ^= 0xFF; // corrupt FS tree leaf on disk 1
    let data_phys = (DATA_PHYS + (data_logical - DATA_LOGICAL)) as usize;
    corrupt_disks[0][data_phys + 4096 + 17] ^= 0xAA; // corrupt sector 1 of mirror.bin on disk 1
    let z_phys = (DATA_PHYS + (z_logical - DATA_LOGICAL)) as usize;
    corrupt_disks[0][z_phys + 10] ^= 0x55; // corrupt compressed stream on disk 1

    let healed = BtrfsDriver.open_multi(mem_devs(&corrupt_disks)).unwrap();
    let he = scan_live(healed.as_ref());
    assert_eq!(read_all(healed.as_ref(), &he["/mirror.bin"]), data);
    assert_eq!(read_all(healed.as_ref(), &he["/mirror.z"]), zdata);

    // --- 3-disk RAID1C3 ---
    let mut r1c3 = PoolBuilder::new(
        3,
        chunk_type::RAID1C3,
        chunk_type::RAID1C3,
        chunk_type::RAID1C3,
        *b"Raid1C3PoolUuid3",
    );
    let data3 = pattern_bytes(3, 160 * 1024);
    let (data3_logical, _) = r1c3.add_file("triple.bin", data3.clone());
    let disks3 = r1c3.finish();

    // Healthy 3-disk RAID1C3.
    let fs3 = BtrfsDriver.open_multi(mem_devs(&disks3)).unwrap();
    assert_eq!(fs3.info().details["devices"]["profiles"]["data"], "RAID1C3");
    assert_eq!(
        read_all(fs3.as_ref(), &scan_live(fs3.as_ref())["/triple.bin"]),
        data3
    );

    // Degraded: lose 2 of 3 disks (only disk 3 survives)!
    let deg3 = BtrfsDriver
        .open_multi(vec![Arc::new(MemoryBlockDevice::new(disks3[2].clone()))])
        .unwrap();
    assert_eq!(deg3.info().details["devices"]["degraded_chunks"], 0);
    assert_eq!(
        read_all(deg3.as_ref(), &scan_live(deg3.as_ref())["/triple.bin"]),
        data3
    );

    // Corrupt BOTH copy 0 (disk 1) AND copy 1 (disk 2) — must transparently fail over to copy 2 (disk 3)!
    let mut corrupt3 = disks3.clone();
    let fs3_phys = (META_PHYS + (r1c3.fs_root_bytenr - META_LOGICAL)) as usize;
    let d3_phys = (DATA_PHYS + (data3_logical - DATA_LOGICAL)) as usize;
    corrupt3[0][fs3_phys + 128] ^= 0xFF;
    corrupt3[1][fs3_phys + 128] ^= 0xFF;
    corrupt3[0][d3_phys + 8192 + 5] ^= 0xFF;
    corrupt3[1][d3_phys + 8192 + 5] ^= 0xFF;

    let healed3 = BtrfsDriver.open_multi(mem_devs(&corrupt3)).unwrap();
    let he3 = scan_live(healed3.as_ref());
    assert_eq!(read_all(healed3.as_ref(), &he3["/triple.bin"]), data3);

    // --- 4-disk RAID1C4 ---
    let mut r1c4 = PoolBuilder::new(
        4,
        chunk_type::RAID1C4,
        chunk_type::RAID1C4,
        chunk_type::RAID1C4,
        *b"Raid1C4PoolUuid4",
    );
    let data4 = pattern_bytes(4, 96 * 1024);
    let (data4_logical, _) = r1c4.add_file("quad.bin", data4.clone());
    let disks4 = r1c4.finish();
    // Lose 3 of 4 disks -> still readable from disk 4 alone!
    let deg4 = BtrfsDriver
        .open_multi(vec![Arc::new(MemoryBlockDevice::new(disks4[3].clone()))])
        .unwrap();
    assert_eq!(
        deg4.info().details["devices"]["profiles"]["data"],
        "RAID1C4"
    );
    assert_eq!(deg4.info().details["devices"]["degraded_chunks"], 0);
    assert_eq!(
        read_all(deg4.as_ref(), &scan_live(deg4.as_ref())["/quad.bin"]),
        data4
    );
    // Corrupt 3 of 4 copies -> still heals from copy 4!
    let mut corrupt4 = disks4.clone();
    let d4_phys = (DATA_PHYS + (data4_logical - DATA_LOGICAL)) as usize;
    for disk in corrupt4.iter_mut().take(3) {
        disk[d4_phys + 4096 + 11] ^= 0xFF;
    }
    let healed4 = BtrfsDriver.open_multi(mem_devs(&corrupt4)).unwrap();
    assert_eq!(
        read_all(healed4.as_ref(), &scan_live(healed4.as_ref())["/quad.bin"]),
        data4
    );
}

#[test]
fn raid10_four_disk_healthy_degraded_and_corrupt_copy_failover() {
    let mut pool = PoolBuilder::new(
        4,
        chunk_type::RAID10,
        chunk_type::RAID10,
        chunk_type::RAID10,
        *b"Raid10PoolUuid04",
    );
    // 320 KiB spans 5 x 64 KiB stripes across mirror pairs (disk1/disk2) and (disk3/disk4).
    let data = pattern_bytes(10, 320 * 1024);
    let (data_logical, _) = pool.add_file("r10.bin", data.clone());
    let disks = pool.finish();

    // Healthy 4-disk RAID10.
    let fs = BtrfsDriver.open_multi(mem_devs(&disks)).unwrap();
    assert_eq!(fs.info().details["devices"]["profiles"]["data"], "RAID10");
    assert_eq!(
        read_all(fs.as_ref(), &scan_live(fs.as_ref())["/r10.bin"]),
        data
    );

    // Degraded: lose 1 disk from EACH mirror pair (disk 1 and disk 4 missing; disk 2 & disk 3 survive)!
    let deg = BtrfsDriver
        .open_multi(vec![
            Arc::new(MemoryBlockDevice::new(disks[1].clone())),
            Arc::new(MemoryBlockDevice::new(disks[2].clone())),
        ])
        .unwrap();
    assert_eq!(deg.info().details["devices"]["degraded_chunks"], 0);
    let de = scan_live(deg.as_ref());
    assert_eq!(de["/r10.bin"].health, RecoveryHealth::Intact);
    assert_eq!(read_all(deg.as_ref(), &de["/r10.bin"]), data);

    // Corrupt primary copy of stripe 0 (disk 1) and stripe 1 (disk 3) -> fail over to disk 2 and disk 4!
    let mut corrupt = disks.clone();
    let d_off = (DATA_PHYS + (data_logical - DATA_LOGICAL)) as usize;
    corrupt[0][d_off + 33] ^= 0xFF; // stripe 0 copy 0 (disk 1)
    corrupt[2][d_off + 77] ^= 0xFF; // stripe 1 copy 0 (disk 3)
    let healed = BtrfsDriver.open_multi(mem_devs(&corrupt)).unwrap();
    let he = scan_live(healed.as_ref());
    assert_eq!(read_all(healed.as_ref(), &he["/r10.bin"]), data);
}

#[test]
fn raid5_three_disk_healthy_missing_io_error_and_corrupt_failover() {
    let mut pool = PoolBuilder::new(
        3,
        chunk_type::RAID5,
        chunk_type::RAID5,
        chunk_type::RAID5,
        *b"Raid5PoolUuid005",
    );
    // 512 KiB = 8 x 64 KiB stripes = 4 full RAID5 rows across 3 disks,
    // exercising every rotation rot = 0, 1, 2, 0!
    let data = pattern_bytes(5, 512 * 1024);
    let zdata = b"raid5 compressed data across rotating parity rows!\n".repeat(4500);
    pool.add_file("raid5.bin", data.clone());
    pool.add_compressed_file("raid5.z", zdata.clone());
    let disks = pool.finish();

    // 1. Healthy 3-disk RAID5.
    let fs = BtrfsDriver.open_multi(mem_devs(&disks)).unwrap();
    assert_eq!(fs.info().details["devices"]["profiles"]["data"], "RAID5");
    assert_eq!(fs.info().details["devices"]["profiles"]["system"], "RAID5");
    let entries = scan_live(fs.as_ref());
    assert_eq!(entries["/raid5.bin"].health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), &entries["/raid5.bin"]), data);
    assert_eq!(read_all(fs.as_ref(), &entries["/raid5.z"]), zdata);

    // 2. Every single-disk failure (missing disk 0, missing disk 1, missing disk 2):
    // system chunk tree, metadata trees, AND all file data rebuild transparently!
    for missing in 0..3usize {
        let surviving: Vec<Arc<dyn BlockDevice>> = disks
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != missing)
            .map(|(_, d)| Arc::new(MemoryBlockDevice::new(d.clone())) as Arc<dyn BlockDevice>)
            .collect();
        let deg = BtrfsDriver
            .open_multi(surviving)
            .unwrap_or_else(|e| panic!("RAID5 missing disk {missing}: {e}"));
        assert_eq!(deg.info().details["devices"]["degraded_chunks"], 0);
        let de = scan_live(deg.as_ref());
        assert_eq!(de["/raid5.bin"].health, RecoveryHealth::Intact);
        assert_eq!(
            read_all(deg.as_ref(), &de["/raid5.bin"]),
            data,
            "RAID5 missing disk {missing}"
        );
        assert_eq!(
            read_all(deg.as_ref(), &de["/raid5.z"]),
            zdata,
            "RAID5 compressed missing disk {missing}"
        );
    }

    // 3. 1 disk returns I/O errors across the data and metadata regions!
    let flaky_devs: Vec<Arc<dyn BlockDevice>> = vec![
        Arc::new(MemoryBlockDevice::new(disks[0].clone())),
        Arc::new(FlakyDisk {
            data: disks[1].clone(),
            bad: META_PHYS..(DATA_PHYS + 2 * MIB),
        }),
        Arc::new(MemoryBlockDevice::new(disks[2].clone())),
    ];
    let flaky_fs = BtrfsDriver.open_multi(flaky_devs).unwrap();
    let fe = scan_live(flaky_fs.as_ref());
    assert_eq!(read_all(flaky_fs.as_ref(), &fe["/raid5.bin"]), data);
    assert_eq!(read_all(flaky_fs.as_ref(), &fe["/raid5.z"]), zdata);

    // 4. Silent corruption on 1 disk (both metadata and data) -> CSUM_TREE & tree header
    // detect corruption and rebuild from RAID5 P parity!
    let mut corrupt = disks.clone();
    corrupt[0][META_PHYS as usize + 500] ^= 0xFF;
    corrupt[0][DATA_PHYS as usize + 123] ^= 0xFF;
    corrupt[1][DATA_PHYS as usize + 65536 + 77] ^= 0xFF; // different row
    let healed = BtrfsDriver.open_multi(mem_devs(&corrupt)).unwrap();
    let he = scan_live(healed.as_ref());
    assert_eq!(read_all(healed.as_ref(), &he["/raid5.bin"]), data);
}

#[test]
fn raid6_four_disk_healthy_1_missing_all_6_two_disk_combinations_and_corrupt_failover() {
    let mut pool = PoolBuilder::new(
        4,
        chunk_type::RAID6,
        chunk_type::RAID6,
        chunk_type::RAID6,
        *b"Raid6PoolUuid006",
    );
    // 512 KiB = 8 x 64 KiB stripes = 4 full RAID6 rows across 4 disks!
    // Across rows 0, 1, 2, 3, EVERY pair of disks plays ALL roles:
    //   row 0: [D0, D1, P,  Q ]
    //   row 1: [Q,  D0, D1, P ]
    //   row 2: [P,  Q,  D0, D1]
    //   row 3: [D1, P,  Q,  D0]
    // So testing all 6 two-disk drop pairs (0,1), (0,2), (0,3), (1,2), (1,3), (2,3)
    // exercises EVERY failure combination: D0+D1, D0+P, D1+P, D0+Q, D1+Q, and P+Q!
    let data = pattern_bytes(6, 512 * 1024);
    let zdata = b"raid6 dual-parity gf(2^8) reed-solomon recovery!\n".repeat(4500);
    pool.add_file("raid6.bin", data.clone());
    pool.add_compressed_file("raid6.z", zdata.clone());
    let disks = pool.finish();

    // 1. Healthy 4-disk RAID6.
    let fs = BtrfsDriver.open_multi(mem_devs(&disks)).unwrap();
    assert_eq!(fs.info().details["devices"]["profiles"]["data"], "RAID6");
    assert_eq!(
        fs.info().details["devices"]["profiles"]["metadata"],
        "RAID6"
    );
    assert_eq!(fs.info().details["devices"]["profiles"]["system"], "RAID6");
    let entries = scan_live(fs.as_ref());
    assert_eq!(entries["/raid6.bin"].health, RecoveryHealth::Intact);
    assert_eq!(read_all(fs.as_ref(), &entries["/raid6.bin"]), data);
    assert_eq!(read_all(fs.as_ref(), &entries["/raid6.z"]), zdata);

    // 2. Every 1-disk missing combination (4 cases).
    for missing in 0..4usize {
        let surviving: Vec<Arc<dyn BlockDevice>> = disks
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != missing)
            .map(|(_, d)| Arc::new(MemoryBlockDevice::new(d.clone())) as Arc<dyn BlockDevice>)
            .collect();
        let deg = BtrfsDriver
            .open_multi(surviving)
            .unwrap_or_else(|e| panic!("RAID6 1-missing disk {missing}: {e}"));
        assert_eq!(deg.info().details["devices"]["degraded_chunks"], 0);
        let de = scan_live(deg.as_ref());
        assert_eq!(
            read_all(deg.as_ref(), &de["/raid6.bin"]),
            data,
            "RAID6 1-missing disk {missing}"
        );
        assert_eq!(read_all(deg.as_ref(), &de["/raid6.z"]), zdata);
    }

    // 3. ALL 6 combinations of 2 disks missing: (0,1), (0,2), (0,3), (1,2), (1,3), (2,3)
    // covering D+D, D+P, D+Q, and P+Q across every stripe rotation!
    let mut pair_count = 0usize;
    for miss_a in 0..4usize {
        for miss_b in (miss_a + 1)..4usize {
            pair_count += 1;
            let surviving: Vec<Arc<dyn BlockDevice>> = disks
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != miss_a && i != miss_b)
                .map(|(_, d)| Arc::new(MemoryBlockDevice::new(d.clone())) as Arc<dyn BlockDevice>)
                .collect();
            let deg = BtrfsDriver
                .open_multi(surviving)
                .unwrap_or_else(|e| panic!("RAID6 2-missing ({miss_a}, {miss_b}): {e}"));
            assert_eq!(
                deg.info().details["devices"]["degraded_chunks"],
                0,
                "RAID6 pair ({miss_a}, {miss_b}) should have 0 degraded chunks"
            );
            let de = scan_live(deg.as_ref());
            assert_eq!(de["/raid6.bin"].health, RecoveryHealth::Intact);
            assert_eq!(
                read_all(deg.as_ref(), &de["/raid6.bin"]),
                data,
                "RAID6 2-missing ({miss_a}, {miss_b}) data mismatch"
            );
            assert_eq!(
                read_all(deg.as_ref(), &de["/raid6.z"]),
                zdata,
                "RAID6 2-missing ({miss_a}, {miss_b}) compressed mismatch"
            );
        }
    }
    assert_eq!(pair_count, 6);

    // 4. Dual silent corruption on 2 disks in the SAME row (row 0: D0 on disk 0 AND D1 on disk 1,
    // plus D0 on disk 0 AND P on disk 2 in row 0): CSUM_TREE detects corruption and heals via Q / P+Q!
    let mut corrupt_dp = disks.clone();
    corrupt_dp[0][DATA_PHYS as usize + 50] ^= 0xFF; // row 0 D0
    corrupt_dp[2][DATA_PHYS as usize + 50] ^= 0xFF; // row 0 P -> must heal D0 using Q!
    let healed_dp = BtrfsDriver.open_multi(mem_devs(&corrupt_dp)).unwrap();
    assert_eq!(
        read_all(
            healed_dp.as_ref(),
            &scan_live(healed_dp.as_ref())["/raid6.bin"]
        ),
        data
    );

    let mut corrupt_dd = disks.clone();
    corrupt_dd[0][DATA_PHYS as usize + 4096 + 7] ^= 0xFF; // row 0 D0
    corrupt_dd[1][DATA_PHYS as usize + 4096 + 7] ^= 0xFF; // row 0 D1 -> must heal both using P+Q!
    let healed_dd = BtrfsDriver.open_multi(mem_devs(&corrupt_dd)).unwrap();
    assert_eq!(
        read_all(
            healed_dd.as_ref(),
            &scan_live(healed_dd.as_ref())["/raid6.bin"]
        ),
        data
    );

    // 5. 3 of 4 disks missing: cannot reconstruct (exceeds RAID6 parity tolerance).
    let only_one = vec![Arc::new(MemoryBlockDevice::new(disks[0].clone())) as Arc<dyn BlockDevice>];
    // Chunk tree or root tree or data reads will fail cleanly without panicking.
    let res = BtrfsDriver.open_multi(only_one);
    if let Ok(fs1) = res {
        assert!(
            fs1.info().details["devices"]["degraded_chunks"]
                .as_u64()
                .unwrap()
                > 0
        );
    }
}

#[test]
fn dup_single_device_corrupt_copy_failover_via_csum_tree() {
    let mut pool = PoolBuilder::new(
        1,
        chunk_type::DUP,
        chunk_type::DUP,
        chunk_type::DUP,
        *b"DupSingleUuid007",
    );
    // Make disk large enough for 2 DUP copies of 4 MiB data chunk at 4 MiB and 8 MiB -> 16 MiB.
    pool.disk_len = 16 * MIB;
    let data = pattern_bytes(7, 64 * 1024);
    let (data_logical, _) = pool.add_file("dup.bin", data.clone());
    let mut disks = pool.finish();

    // Silently corrupt copy 0 of the FS tree leaf AND copy 0 of dup.bin (no I/O error!).
    let meta_copy0 = (META_PHYS + (pool.fs_root_bytenr - META_LOGICAL)) as usize;
    let data_copy0 = (DATA_PHYS + (data_logical - DATA_LOGICAL)) as usize;
    disks[0][meta_copy0 + 150] ^= 0xAA;
    disks[0][data_copy0 + 8192 + 9] ^= 0x55;

    let fs = BtrfsDriver
        .open(Arc::new(MemoryBlockDevice::new(disks[0].clone())))
        .unwrap();
    let entries = scan_live(fs.as_ref());
    assert_eq!(read_all(fs.as_ref(), &entries["/dup.bin"]), data);
}

#[test]
fn multi_device_superblock_selection_fsid_filter_stale_gen_and_backup_mirror() {
    // Build a 2-disk RAID1 pool with 68 MiB disks so the 64 MiB superblock mirror exists.
    let mut pool = PoolBuilder::with_disk_len(
        2,
        68 * MIB,
        chunk_type::RAID1,
        chunk_type::RAID1,
        chunk_type::RAID1,
        *b"PrimaryPoolFsid!",
    );
    let payload = pattern_bytes(9, 128 * 1024);
    pool.add_file("important.dat", payload.clone());
    let mut disks = pool.finish();

    // Make disk 0 have a STALE generation (gen = 8 vs pool gen = 10) on its 64 KiB copy,
    // and wipe its 64 MiB mirror so disk 0 genuinely looks stale.
    let stale_sb = pool.build_superblock(0, SUPER_INFO_OFFSET, Some(8));
    put(&mut disks[0], SUPER_INFO_OFFSET as usize, &stale_sb);
    disks[0][SUPER_MIRRORS[1] as usize..SUPER_MIRRORS[1] as usize + SUPER_INFO_SIZE].fill(0);

    // On disk 1, wipe the primary 64 KiB superblock so the winning gen = 10 superblock
    // MUST be discovered from disk 1's 64 MiB mirror!
    disks[1][SUPER_INFO_OFFSET as usize..SUPER_INFO_OFFSET as usize + SUPER_INFO_SIZE].fill(0);

    // Also build an alien 1-disk filesystem with a DIFFERENT fsid and an empty garbage disk.
    let mut alien_pool = PoolBuilder::new(1, 0, 0, 0, *b"AlienOtherFsid!!");
    alien_pool.gen = 5; // lower gen than primary pool
    let alien_disks = alien_pool.finish();
    let garbage_disk = vec![0x42u8; 2 * MIB as usize];

    let all_devs: Vec<Arc<dyn BlockDevice>> = vec![
        Arc::new(MemoryBlockDevice::new(garbage_disk)),
        Arc::new(MemoryBlockDevice::new(alien_disks[0].clone())),
        Arc::new(MemoryBlockDevice::new(disks[0].clone())),
        Arc::new(MemoryBlockDevice::new(disks[1].clone())),
    ];

    // Verify MultiDevice::open directly!
    let md = MultiDevice::open(all_devs.clone()).expect("MultiDevice::open");
    assert_eq!(md.fsid(), Some(*b"PrimaryPoolFsid!"));
    assert_eq!(md.devids().into_iter().collect::<Vec<_>>(), vec![1, 2]);
    assert!(
        md.warnings()
            .iter()
            .any(|w| w.contains("no Btrfs superblock")),
        "expected warning for garbage disk: {:?}",
        md.warnings()
    );
    assert!(
        md.warnings()
            .iter()
            .any(|w| w.contains("does not match pool fsid")),
        "expected warning for alien fsid: {:?}",
        md.warnings()
    );
    assert!(
        md.warnings()
            .iter()
            .any(|w| w.contains("stale superblock generation")),
        "expected warning for stale gen member: {:?}",
        md.warnings()
    );

    // Verify BtrfsDriver::open_multi picks gen=10 from disk 1's 64 MiB mirror and reads all data!
    let fs = BtrfsDriver.open_multi(all_devs).expect("open_multi");
    let info = fs.info();
    assert_eq!(info.details["generation"], 10);
    assert_eq!(info.details["superblock_mirror"], 1);
    let warnings = info.details["warnings"].as_array().unwrap();
    assert!(warnings
        .iter()
        .any(|w| w.as_str().unwrap().contains("stale superblock generation")));
    assert!(warnings
        .iter()
        .any(|w| w.as_str().unwrap().contains("does not match pool fsid")));
    let entries = scan_live(fs.as_ref());
    assert_eq!(read_all(fs.as_ref(), &entries["/important.dat"]), payload);

    // Cross-check dev_item.uuid mismatch warning when a member's superblock dev_uuid
    // disagrees with the chunk tree stripe's dev_uuid.
    let mut bad_uuid_disks = pool.finish();
    let mut sb_mod = pool.build_superblock(1, SUPER_INFO_OFFSET, None);
    put(&mut sb_mod, 0xc9 + 66, b"wrong-dev-uuid!!");
    set_block_checksum(CsumType::Crc32c, &mut sb_mod);
    put(&mut bad_uuid_disks[1], SUPER_INFO_OFFSET as usize, &sb_mod);
    bad_uuid_disks[1][SUPER_MIRRORS[1] as usize..SUPER_MIRRORS[1] as usize + SUPER_INFO_SIZE]
        .fill(0);
    let uuid_fs = BtrfsDriver
        .open_multi(mem_devs(&bad_uuid_disks))
        .expect("open_multi with mismatched dev_uuid still mounts with warning");
    let uuid_warnings = uuid_fs.info().details["warnings"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        uuid_warnings.iter().any(|w| w
            .as_str()
            .unwrap()
            .contains("does not match chunk stripe dev_uuid")),
        "expected dev_uuid mismatch warning, got {uuid_warnings:?}"
    );
}

#[test]
fn multi_device_open_rejects_empty_and_garbage_pools() {
    assert!(matches!(
        MultiDevice::open(Vec::new()),
        Err(BibFsError::InvalidArgument(_))
    ));
    assert!(matches!(
        BtrfsDriver.open_multi(Vec::new()),
        Err(BibFsError::InvalidArgument(_))
    ));
    let garbage =
        vec![Arc::new(MemoryBlockDevice::new(vec![0u8; 256 * 1024])) as Arc<dyn BlockDevice>];
    assert!(MultiDevice::open(garbage.clone()).is_err());
    assert!(BtrfsDriver.open_multi(garbage).is_err());

    // Sanity check ChunkMap::parity_row for 4-disk RAID6 rotations.
    let mut map = ChunkMap::new(1);
    let mut c = fs_btrfs::structs::Chunk {
        logical: 0,
        length: 8 * STRIPE_LEN,
        owner: 2,
        stripe_len: STRIPE_LEN,
        ty: chunk_type::DATA | chunk_type::RAID6,
        sector_size: SECTORSIZE,
        num_stripes: 4,
        sub_stripes: 1,
        stripes: (1..=4u64)
            .map(|devid| fs_btrfs::structs::Stripe {
                devid,
                offset: 0,
                dev_uuid: [0; 16],
            })
            .collect(),
    };
    assert!(map.insert(c.clone()));
    // Row 0 (logical 0..2*STRIPE_LEN): D0=dev1, D1=dev2, P=dev3, Q=dev4
    let r0 = map.parity_row(0).unwrap();
    assert_eq!(r0.target.devid, 1);
    assert_eq!(r0.target_index, 0);
    assert_eq!(r0.parity.devid, 3);
    assert_eq!(r0.parity_q.unwrap().devid, 4);
    // Row 1 (logical 2*STRIPE_LEN..4*STRIPE_LEN): rot=1 -> D0=dev2, D1=dev3, P=dev4, Q=dev1
    let r1 = map.parity_row(2 * STRIPE_LEN + 100).unwrap();
    assert_eq!(r1.target.devid, 2);
    assert_eq!(r1.target_index, 0);
    assert_eq!(r1.parity.devid, 4);
    assert_eq!(r1.parity_q.unwrap().devid, 1);
    // Row 2 (logical 4*STRIPE_LEN + STRIPE_LEN): rot=2 -> D0=dev3, D1=dev4, P=dev1, Q=dev2
    let r2 = map.parity_row(5 * STRIPE_LEN).unwrap();
    assert_eq!(r2.target.devid, 4);
    assert_eq!(r2.target_index, 1);
    assert_eq!(r2.parity.devid, 1);
    assert_eq!(r2.parity_q.unwrap().devid, 2);

    // Ensure coverage recognizes 2-disk tolerance on RAID6.
    c.stripes.truncate(4);
    let two_present = [1u64, 4].into_iter().collect();
    assert_eq!(ChunkMap::chunk_coverage(&c, &two_present), 1.0);
    let one_present = [1u64].into_iter().collect();
    assert_eq!(ChunkMap::chunk_coverage(&c, &one_present), 0.25);
}
