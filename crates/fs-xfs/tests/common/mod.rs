//! A synthetic XFS image builder (v4 and v5) and the standard test fixture.
//!
//! The builder lays out allocation groups the way `mkfs.xfs` does (superblock, AGF,
//! AGI and AGFL in the first sectors, btree roots in the next blocks, 64-inode chunks)
//! and simulates the kernel's deletion behaviour: freed inodes keep their extent
//! records with the mode, size and extent count zeroed, and removed directory entries
//! become `0xFFFF` free regions that keep the name.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use fs_xfs::bmap::Bmbt;
use fs_xfs::sb::xfs_cksum;

/// Computes and stores the XFS checksum of `buf` at `crc_off`.
pub fn set_cksum(buf: &mut [u8], crc_off: usize) {
    let c = xfs_cksum(buf, crc_off);
    buf[crc_off..crc_off + 4].copy_from_slice(&c.to_le_bytes());
}

pub const BS: u32 = 4096;
pub const AGBLOCKS: u32 = 1024;
pub const AGCOUNT: u32 = 4;
pub const SECT: usize = 512;
pub const NULL32: u32 = u32::MAX;
pub const UUID: [u8; 16] = *b"BringItBack-XFS!";
/// 2024-01-02T03:04:05Z
pub const T0: i64 = 1_704_164_645;
pub const LEAF_FSB: u64 = (32u64 << 30) / BS as u64;

pub const FT_REG: u8 = 1;
pub const FT_DIR: u8 = 2;
pub const FT_LNK: u8 = 7;

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_be_bytes());
}

/// Deterministic pseudo-random bytes.
pub fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ver {
    V4,
    V5,
}

/// A directory entry to write.
#[derive(Debug, Clone)]
pub struct Ent {
    pub name: String,
    pub ino: u64,
    pub ftype: u8,
    pub deleted: bool,
}

pub fn ent(name: &str, ino: u64, ftype: u8) -> Ent {
    Ent {
        name: name.into(),
        ino,
        ftype,
        deleted: false,
    }
}

pub fn gone(name: &str, ino: u64, ftype: u8) -> Ent {
    Ent {
        deleted: true,
        ..ent(name, ino, ftype)
    }
}

#[derive(Debug, Clone)]
struct Chunk {
    startino: u32,
    free: u64,
    /// Next never-used inode (freed inodes are not reused, so they stay recoverable).
    next: u32,
}

pub struct Builder {
    pub ver: Ver,
    pub img: Vec<u8>,
    pub isize: usize,
    pub inopblog: u32,
    pub agblklog: u32,
    pub dirblklog: u32,
    pub ftype: bool,
    used: Vec<Vec<bool>>,
    cursor: Vec<u32>,
    chunks: Vec<Vec<Chunk>>,
    /// (byte offset, length, crc offset) of v5 blocks whose CRC is set at finish.
    crc_blocks: Vec<(usize, usize, usize)>,
    pub rootino: u64,
    pub label: &'static str,
}

impl Builder {
    pub fn new(ver: Ver) -> Self {
        let isize = if ver == Ver::V5 { 512 } else { 256 };
        let size = (AGBLOCKS * AGCOUNT * BS) as usize;
        let mut b = Builder {
            ver,
            img: vec![0u8; size],
            isize,
            inopblog: (BS as usize / isize).trailing_zeros(),
            agblklog: AGBLOCKS.next_power_of_two().trailing_zeros(),
            dirblklog: if ver == Ver::V4 { 1 } else { 0 },
            ftype: ver == Ver::V5,
            used: vec![vec![false; AGBLOCKS as usize]; AGCOUNT as usize],
            cursor: vec![16; AGCOUNT as usize],
            chunks: vec![Vec::new(); AGCOUNT as usize],
            crc_blocks: Vec::new(),
            rootino: 0,
            label: "bibxfs",
        };
        for used_ag in &mut b.used {
            // Headers, btree roots, reserved blocks.
            used_ag[..8].fill(true);
        }
        // Internal log in AG 0.
        let log = b.alloc(0, 32);
        assert_eq!(log, 16);
        b.rootino = b.alloc_inode(0);
        b
    }

    pub fn v5(&self) -> bool {
        self.ver == Ver::V5
    }

    pub fn dbs(&self) -> usize {
        (BS as usize) << self.dirblklog
    }

    pub fn fsb(&self, ag: u32, agbno: u32) -> u64 {
        (u64::from(ag) << self.agblklog) | u64::from(agbno)
    }

    pub fn fsb_off(&self, fsb: u64) -> usize {
        let ag = (fsb >> self.agblklog) as usize;
        let agbno = (fsb & ((1 << self.agblklog) - 1)) as usize;
        (ag * AGBLOCKS as usize + agbno) * BS as usize
    }

    pub fn ino_off(&self, ino: u64) -> usize {
        let ib = self.inopblog;
        let ag = (ino >> (ib + self.agblklog)) as usize;
        let agbno = ((ino >> ib) & ((1 << self.agblklog) - 1)) as usize;
        let idx = (ino & ((1 << ib) - 1)) as usize;
        (ag * AGBLOCKS as usize + agbno) * BS as usize + idx * self.isize
    }

    /// Allocates `n` contiguous blocks in AG `ag` at the cursor.
    pub fn alloc(&mut self, ag: u32, n: u32) -> u64 {
        let a = ag as usize;
        let start = self.cursor[a];
        assert!(start + n <= AGBLOCKS, "AG {ag} full");
        for i in start..start + n {
            self.used[a][i as usize] = true;
        }
        self.cursor[a] = start + n;
        self.fsb(ag, start)
    }

    /// Allocates `n` blocks, leaving a one-block hole after them (fragmentation).
    pub fn alloc_frag(&mut self, ag: u32, n: u32) -> u64 {
        let f = self.alloc(ag, n);
        self.cursor[ag as usize] += 1;
        f
    }

    pub fn set_used(&mut self, fsb: u64, n: u64, used: bool) {
        for i in 0..n {
            let f = fsb + i;
            let ag = (f >> self.agblklog) as usize;
            let agbno = (f & ((1 << self.agblklog) - 1)) as usize;
            self.used[ag][agbno] = used;
        }
    }

    pub fn write(&mut self, off: usize, data: &[u8]) {
        self.img[off..off + data.len()].copy_from_slice(data);
    }

    /// Allocates an inode in AG `ag`, creating a chunk when needed.
    pub fn alloc_inode(&mut self, ag: u32) -> u64 {
        let a = ag as usize;
        for c in &mut self.chunks[a] {
            if c.next < 64 {
                let i = c.next;
                c.next += 1;
                c.free &= !(1 << i);
                let agino = c.startino + i;
                return (u64::from(ag) << (self.inopblog + self.agblklog)) | u64::from(agino);
            }
        }
        let cblocks = (64 * self.isize / BS as usize) as u32;
        // Align the chunk.
        let cur = self.cursor[a];
        self.cursor[a] = cur.div_ceil(cblocks) * cblocks;
        let first = self.alloc(ag, cblocks);
        let agbno = (first & ((1 << self.agblklog) - 1)) as u32;
        let startino = agbno << self.inopblog;
        self.chunks[a].push(Chunk {
            startino,
            free: u64::MAX,
            next: 0,
        });
        // Initialise every inode of the chunk the way mkfs / the kernel does.
        for i in 0..64u32 {
            let ino = (u64::from(ag) << (self.inopblog + self.agblklog)) | u64::from(startino + i);
            let off = self.ino_off(ino);
            let v5 = self.v5();
            let b = &mut self.img[off..off + self.isize];
            b.fill(0);
            put16(b, 0, 0x494E);
            b[4] = if v5 { 3 } else { 2 };
            b[5] = 2;
            put32(b, 0x60, NULL32);
            if v5 {
                put64(b, 0x98, ino);
                b[0xA0..0xB0].copy_from_slice(&UUID);
            }
        }
        self.alloc_inode(ag)
    }

    fn chunk_mut(&mut self, ino: u64) -> (&mut Chunk, u32) {
        let ag = (ino >> (self.inopblog + self.agblklog)) as usize;
        let agino = (ino & ((1 << (self.inopblog + self.agblklog)) - 1)) as u32;
        let c = self.chunks[ag]
            .iter_mut()
            .find(|c| agino >= c.startino && agino < c.startino + 64)
            .unwrap();
        let i = agino - c.startino;
        (c, i)
    }

    fn ts(&self, b: &mut [u8], off: usize, secs: i64) {
        if self.v5() {
            let ns = ((secs + (1i64 << 31)) as u64) * 1_000_000_000 + 123_000_000;
            put64(b, off, ns);
        } else {
            put32(b, off, secs as u32);
            put32(b, off + 4, 123_000_000);
        }
    }

    /// Writes an inode core and data fork.
    #[allow(clippy::too_many_arguments)]
    pub fn write_inode(
        &mut self,
        ino: u64,
        mode: u16,
        format: u8,
        size: u64,
        nextents: u64,
        nblocks: u64,
        fork: &[u8],
        mtime: i64,
    ) {
        let off = self.ino_off(ino);
        let isize = self.isize;
        let v5 = self.v5();
        let core = if v5 { 176 } else { 100 };
        let mut b = self.img[off..off + isize].to_vec();
        put16(&mut b, 2, mode);
        b[5] = format;
        put32(&mut b, 8, 1000);
        put32(&mut b, 12, 1000);
        put32(&mut b, 0x10, if mode & 0xF000 == 0x4000 { 2 } else { 1 });
        self.ts(&mut b, 0x20, mtime + 10);
        self.ts(&mut b, 0x28, mtime);
        self.ts(&mut b, 0x30, mtime + 5);
        put64(&mut b, 0x38, size);
        put64(&mut b, 0x40, nblocks);
        if v5 {
            put64(&mut b, 0x78, 0x18); // BIGTIME | NREXT64
            put64(&mut b, 0x18, nextents);
            self.ts(&mut b, 0x90, mtime - 100);
        } else {
            put32(&mut b, 0x4C, nextents as u32);
        }
        b[core..].fill(0);
        b[core..core + fork.len()].copy_from_slice(fork);
        self.img[off..off + isize].copy_from_slice(&b);
    }

    /// Frees an inode the way `xfs_ifree` + inactivation do: mode, size, extent count
    /// and block count zeroed, format reset to extents, literal area untouched.
    pub fn free_inode(&mut self, ino: u64) {
        let off = self.ino_off(ino);
        let b = &mut self.img[off..off + self.isize];
        put16(b, 2, 0);
        b[5] = 2;
        put64(b, 0x38, 0);
        put64(b, 0x40, 0);
        put64(b, 0x18, 0);
        put32(b, 0x4C, 0);
        b[0x52] = 0;
        let gen = u32::from_be_bytes(b[0x5C..0x60].try_into().unwrap());
        put32(b, 0x5C, gen + 1);
        let (c, i) = self.chunk_mut(ino);
        c.free |= 1 << i;
    }

    /// Writes `data` into the blocks of `extents` (in order).
    fn fill_extents(&mut self, extents: &[Bmbt], data: &[u8]) {
        for e in extents {
            if e.unwritten {
                continue;
            }
            let lo = (e.startoff * BS as u64) as usize;
            let hi = ((e.startoff + e.blockcount) * BS as u64) as usize;
            if lo >= data.len() {
                continue;
            }
            let chunk = &data[lo..hi.min(data.len())];
            let off = self.fsb_off(e.startblock);
            self.write(off, chunk);
        }
    }

    /// Builds the data fork for `extents`: inline when they fit, else a bmap btree
    /// with leaves of at most `per_leaf` records. Returns (format, fork, extra blocks).
    fn map_fork(
        &mut self,
        ino: u64,
        ag: u32,
        extents: &[Bmbt],
        per_leaf: usize,
    ) -> (u8, Vec<u8>, u64) {
        let core = if self.v5() { 176 } else { 100 };
        let lit = self.isize - core;
        if extents.len() * 16 <= lit && per_leaf >= extents.len() {
            let mut f = Vec::new();
            for e in extents {
                f.extend_from_slice(&e.encode());
            }
            return (2, f, 0);
        }
        let hdr = if self.v5() { 72 } else { 24 };
        let mut leaves = Vec::new();
        for group in extents.chunks(per_leaf) {
            let fsb = self.alloc(ag, 1);
            let off = self.fsb_off(fsb);
            let mut b = vec![0u8; BS as usize];
            put32(&mut b, 0, if self.v5() { 0x424D_4133 } else { 0x424D_4150 });
            put16(&mut b, 4, 0);
            put16(&mut b, 6, group.len() as u16);
            put64(&mut b, 8, u64::MAX);
            put64(&mut b, 16, u64::MAX);
            if self.v5() {
                put64(&mut b, 24, (off / SECT) as u64);
                b[40..56].copy_from_slice(&UUID);
                put64(&mut b, 56, ino);
                self.crc_blocks.push((off, BS as usize, 64));
            }
            for (i, e) in group.iter().enumerate() {
                b[hdr + i * 16..hdr + i * 16 + 16].copy_from_slice(&e.encode());
            }
            self.write(off, &b);
            leaves.push((group[0].startoff, fsb));
        }
        // In-inode root (xfs_bmdr_block), level 1.
        let maxrecs = (lit - 4) / 16;
        let mut f = vec![0u8; lit];
        put16(&mut f, 0, 1);
        put16(&mut f, 2, leaves.len() as u16);
        for (i, (k, p)) in leaves.iter().enumerate() {
            put64(&mut f, 4 + i * 8, *k);
            put64(&mut f, 4 + maxrecs * 8 + i * 8, *p);
        }
        (3, f, leaves.len() as u64)
    }

    /// A regular file stored in `frags` fragments in AG `ag`.
    pub fn file(&mut self, ag: u32, data: &[u8], frags: u32) -> (u64, Vec<Bmbt>) {
        self.file_leaves(ag, data, frags, usize::MAX)
    }

    /// Like [`file`], forcing a btree with `per_leaf` records per leaf.
    pub fn file_leaves(
        &mut self,
        ag: u32,
        data: &[u8],
        frags: u32,
        per_leaf: usize,
    ) -> (u64, Vec<Bmbt>) {
        let ino = self.alloc_inode(ag);
        let nb = (data.len() as u64).div_ceil(BS as u64) as u32;
        let mut extents = Vec::new();
        let frags = frags.max(1).min(nb.max(1));
        let mut startoff = 0u32;
        for i in 0..frags {
            let n = if i == frags - 1 {
                nb - startoff
            } else {
                nb / frags
            };
            if n == 0 {
                continue;
            }
            let fsb = self.alloc_frag(ag, n);
            extents.push(Bmbt {
                startoff: u64::from(startoff),
                startblock: fsb,
                blockcount: u64::from(n),
                unwritten: false,
            });
            startoff += n;
        }
        self.fill_extents(&extents, data);
        let (fmt, fork, extra) = self.map_fork(ino, ag, &extents, per_leaf);
        self.write_inode(
            ino,
            0o100644,
            fmt,
            data.len() as u64,
            extents.len() as u64,
            u64::from(nb) + extra,
            &fork,
            T0,
        );
        (ino, extents)
    }

    /// A file with explicit extents (holes, unwritten extents).
    pub fn file_with_extents(&mut self, ag: u32, size: u64, extents: &[Bmbt], data: &[u8]) -> u64 {
        let ino = self.alloc_inode(ag);
        self.fill_extents(extents, data);
        let (fmt, fork, extra) = self.map_fork(ino, ag, extents, usize::MAX);
        let nb: u64 = extents.iter().map(|e| e.blockcount).sum();
        self.write_inode(
            ino,
            0o100644,
            fmt,
            size,
            extents.len() as u64,
            nb + extra,
            &fork,
            T0,
        );
        ino
    }

    pub fn symlink(&mut self, ag: u32, target: &[u8]) -> u64 {
        let ino = self.alloc_inode(ag);
        let core = if self.v5() { 176 } else { 100 };
        if target.len() <= self.isize - core {
            self.write_inode(ino, 0o120777, 1, target.len() as u64, 0, 0, target, T0);
        } else {
            let fsb = self.alloc(ag, 1);
            let off = self.fsb_off(fsb);
            let mut b = vec![0u8; BS as usize];
            if self.v5() {
                put32(&mut b, 0, 0x5853_4C4D);
                put32(&mut b, 4, 0);
                put32(&mut b, 8, target.len() as u32);
                b[16..32].copy_from_slice(&UUID);
                put64(&mut b, 32, ino);
                put64(&mut b, 40, (off / SECT) as u64);
                b[56..56 + target.len()].copy_from_slice(target);
                self.crc_blocks.push((off, BS as usize, 12));
            } else {
                b[..target.len()].copy_from_slice(target);
            }
            self.write(off, &b);
            let e = Bmbt {
                startoff: 0,
                startblock: fsb,
                blockcount: 1,
                unwritten: false,
            };
            self.write_inode(ino, 0o120777, 2, target.len() as u64, 1, 1, &e.encode(), T0);
        }
        ino
    }

    /// Writes a shortform directory.
    pub fn dir_sf(&mut self, ino: u64, parent: u64, ents: &[Ent]) {
        let mut f = vec![0u8; 2];
        let live: Vec<&Ent> = ents.iter().filter(|e| !e.deleted).collect();
        f[0] = live.len() as u8;
        f.extend_from_slice(&(parent as u32).to_be_bytes());
        let mut offset = 0x60u16;
        // Live entries first; "deleted" ones are left as stale bytes past the end.
        for e in live
            .iter()
            .copied()
            .chain(ents.iter().filter(|e| e.deleted))
        {
            f.push(e.name.len() as u8);
            f.extend_from_slice(&offset.to_be_bytes());
            f.extend_from_slice(e.name.as_bytes());
            if self.ftype {
                f.push(e.ftype);
            }
            f.extend_from_slice(&(e.ino as u32).to_be_bytes());
            offset += 8 * (e.name.len() as u16 / 8 + 2);
        }
        let live_len = 6 + live
            .iter()
            .map(|e| 3 + e.name.len() + usize::from(self.ftype) + 4)
            .sum::<usize>();
        self.write_inode(ino, 0o40755, 1, live_len as u64, 0, 0, &f, T0);
    }

    fn entsize(&self, namelen: usize) -> usize {
        (8 + 1 + namelen + usize::from(self.ftype) + 2).div_ceil(8) * 8
    }

    /// Lays out one directory data block. `block_fmt` reserves the leaf area and tail.
    fn data_block(&mut self, owner: u64, off: usize, ents: &[Ent], block_fmt: bool) -> Vec<u8> {
        let dbs = self.dbs();
        let v5 = self.v5();
        let mut b = vec![0u8; dbs];
        let magic = match (v5, block_fmt) {
            (true, true) => 0x5844_4233,
            (true, false) => 0x5844_4433,
            (false, true) => 0x5844_3242,
            (false, false) => 0x5844_3244,
        };
        put32(&mut b, 0, magic);
        let hdr = if v5 { 64 } else { 16 };
        if v5 {
            put64(&mut b, 8, (off / SECT) as u64);
            b[24..40].copy_from_slice(&UUID);
            put64(&mut b, 40, owner);
        }
        let end = if block_fmt {
            let count = ents.len() as u32;
            put32(&mut b, dbs - 8, count);
            put32(
                &mut b,
                dbs - 4,
                ents.iter().filter(|e| e.deleted).count() as u32,
            );
            // Leaf entries: hash 0, address (offset / 8) or 0 for stale.
            dbs - 8 - ents.len() * 8
        } else {
            dbs
        };
        let mut pos = hdr;
        // (start of the current free run, if the previous entry was deleted)
        let mut run: Option<usize> = None;
        let mut leaf = Vec::new();
        for e in ents {
            let sz = self.entsize(e.name.len());
            assert!(pos + sz <= end, "directory block overflow");
            put64(&mut b, pos, e.ino);
            b[pos + 8] = e.name.len() as u8;
            b[pos + 9..pos + 9 + e.name.len()].copy_from_slice(e.name.as_bytes());
            if self.ftype {
                b[pos + 9 + e.name.len()] = e.ftype;
            }
            put16(&mut b, pos + sz - 2, pos as u16);
            if e.deleted {
                match run {
                    Some(s) => {
                        let len = (pos + sz - s) as u16;
                        put16(&mut b, s + 2, len);
                        put16(&mut b, pos + sz - 2, s as u16);
                    }
                    None => {
                        put16(&mut b, pos, 0xFFFF);
                        put16(&mut b, pos + 2, sz as u16);
                        put16(&mut b, pos + sz - 2, pos as u16);
                        run = Some(pos);
                    }
                }
                leaf.push(0u32);
            } else {
                run = None;
                leaf.push((pos / 8) as u32);
            }
            pos += sz;
        }
        if pos < end {
            match run {
                Some(s) => {
                    put16(&mut b, s + 2, (end - s) as u16);
                    put16(&mut b, end - 2, s as u16);
                }
                None => {
                    put16(&mut b, pos, 0xFFFF);
                    put16(&mut b, pos + 2, (end - pos) as u16);
                    put16(&mut b, end - 2, pos as u16);
                }
            }
        }
        if block_fmt {
            for (i, a) in leaf.iter().enumerate() {
                put32(&mut b, end + i * 8 + 4, *a);
            }
        }
        b
    }

    /// Writes a block or leaf directory in AG `ag`: `per_block` entries per data
    /// block (a single block uses the block format). Returns the data blocks' fsbs.
    pub fn dir_blocks(
        &mut self,
        ino: u64,
        parent: u64,
        ag: u32,
        ents: &[Ent],
        per_block: usize,
    ) -> Vec<u64> {
        let fpd = 1u32 << self.dirblklog;
        let mut all = vec![ent(".", ino, FT_DIR), ent("..", parent, FT_DIR)];
        all.extend(ents.iter().cloned());
        let groups: Vec<Vec<Ent>> = all.chunks(per_block.max(3)).map(|c| c.to_vec()).collect();
        let block_fmt = groups.len() == 1;
        let mut extents = Vec::new();
        let mut fsbs = Vec::new();
        for (i, g) in groups.iter().enumerate() {
            let fsb = self.alloc_frag(ag, fpd);
            let off = self.fsb_off(fsb);
            let b = self.data_block(ino, off, g, block_fmt);
            self.write(off, &b);
            if self.v5() {
                self.crc_blocks.push((off, self.dbs(), 4));
            }
            extents.push(Bmbt {
                startoff: i as u64 * u64::from(fpd),
                startblock: fsb,
                blockcount: u64::from(fpd),
                unwritten: false,
            });
            fsbs.push(fsb);
        }
        if !block_fmt {
            // A minimal leaf block (not parsed by the driver, present for realism).
            let fsb = self.alloc(ag, fpd);
            let off = self.fsb_off(fsb);
            let mut b = vec![0u8; self.dbs()];
            put16(&mut b, 8, if self.v5() { 0x3DF1 } else { 0xD2F1 });
            self.write(off, &b);
            extents.push(Bmbt {
                startoff: LEAF_FSB,
                startblock: fsb,
                blockcount: u64::from(fpd),
                unwritten: false,
            });
        }
        let size = (groups.len() * self.dbs()) as u64;
        let nb: u64 = extents.iter().map(|e| e.blockcount).sum();
        let mut fork = Vec::new();
        for e in &extents {
            fork.extend_from_slice(&e.encode());
        }
        self.write_inode(ino, 0o40755, 2, size, extents.len() as u64, nb, &fork, T0);
        fsbs
    }

    /// Finishes the image: free-space and inode btrees, AG headers, superblocks and
    /// every v5 checksum.
    pub fn finish(mut self) -> Vec<u8> {
        let v5 = self.v5();
        let shdr = if v5 { 56 } else { 16 };
        let mut total_free = 0u64;
        let mut icount = 0u64;
        let mut ifree = 0u64;
        for ag in 0..AGCOUNT {
            let a = ag as usize;
            let base = a * (AGBLOCKS * BS) as usize;
            // Free extents.
            let mut free = Vec::new();
            let mut i = 0usize;
            while i < AGBLOCKS as usize {
                if !self.used[a][i] {
                    let s = i;
                    while i < AGBLOCKS as usize && !self.used[a][i] {
                        i += 1;
                    }
                    free.push((s as u32, (i - s) as u32));
                } else {
                    i += 1;
                }
            }
            let freeblks: u32 = free.iter().map(|f| f.1).sum();
            total_free += u64::from(freeblks);
            let longest = free.iter().map(|f| f.1).max().unwrap_or(0);
            let mut by_cnt = free.clone();
            by_cnt.sort_by_key(|f| (f.1, f.0));
            let sblock = |magic: u32, agbno: u32, recs: &[Vec<u8>]| -> Vec<u8> {
                let mut b = vec![0u8; BS as usize];
                put32(&mut b, 0, magic);
                put16(&mut b, 4, 0);
                put16(&mut b, 6, recs.len() as u16);
                put32(&mut b, 8, NULL32);
                put32(&mut b, 12, NULL32);
                if v5 {
                    put64(
                        &mut b,
                        16,
                        ((base + agbno as usize * BS as usize) / SECT) as u64,
                    );
                    b[32..48].copy_from_slice(&UUID);
                    put32(&mut b, 48, ag);
                }
                let mut p = shdr;
                for r in recs {
                    b[p..p + r.len()].copy_from_slice(r);
                    p += r.len();
                }
                if v5 {
                    set_cksum(&mut b, 52);
                }
                b
            };
            let rec8 = |x: &(u32, u32)| {
                let mut r = x.0.to_be_bytes().to_vec();
                r.extend_from_slice(&x.1.to_be_bytes());
                r
            };
            let bno: Vec<Vec<u8>> = free.iter().map(rec8).collect();
            let cnt: Vec<Vec<u8>> = by_cnt.iter().map(rec8).collect();
            let b1 = sblock(if v5 { 0x4142_3342 } else { 0x4142_5442 }, 1, &bno);
            let b2 = sblock(if v5 { 0x4142_3343 } else { 0x4142_5443 }, 2, &cnt);
            self.write(base + BS as usize, &b1);
            self.write(base + 2 * BS as usize, &b2);
            let chunks = self.chunks[a].clone();
            let inorec = |c: &Chunk| {
                let nfree = c.free.count_ones();
                let mut r = c.startino.to_be_bytes().to_vec();
                if v5 {
                    r.extend_from_slice(&0u16.to_be_bytes());
                    r.push(64);
                    r.push(nfree as u8);
                } else {
                    r.extend_from_slice(&nfree.to_be_bytes());
                }
                r.extend_from_slice(&c.free.to_be_bytes());
                r
            };
            let ino_recs: Vec<Vec<u8>> = chunks.iter().map(inorec).collect();
            let fino_recs: Vec<Vec<u8>> =
                chunks.iter().filter(|c| c.free != 0).map(inorec).collect();
            let b3 = sblock(if v5 { 0x4941_4233 } else { 0x4941_4254 }, 3, &ino_recs);
            self.write(base + 3 * BS as usize, &b3);
            if v5 {
                let b4 = sblock(0x4649_4233, 4, &fino_recs);
                self.write(base + 4 * BS as usize, &b4);
            }
            let cnt_inodes = 64 * chunks.len() as u32;
            let free_inodes: u32 = chunks.iter().map(|c| c.free.count_ones()).sum();
            icount += u64::from(cnt_inodes);
            ifree += u64::from(free_inodes);
            // AGF.
            let mut agf = vec![0u8; SECT];
            put32(&mut agf, 0, 0x5841_4746);
            put32(&mut agf, 4, 1);
            put32(&mut agf, 8, ag);
            put32(&mut agf, 0x0C, AGBLOCKS);
            put32(&mut agf, 0x10, 1);
            put32(&mut agf, 0x14, 2);
            put32(&mut agf, 0x1C, 1);
            put32(&mut agf, 0x20, 1);
            put32(&mut agf, 0x2C, NULL32);
            put32(&mut agf, 0x34, freeblks);
            put32(&mut agf, 0x38, longest);
            if v5 {
                agf[0x40..0x50].copy_from_slice(&UUID);
                set_cksum(&mut agf, 0xD8);
            }
            self.write(base + SECT, &agf);
            // AGI.
            let mut agi = vec![0u8; SECT];
            put32(&mut agi, 0, 0x5841_4749);
            put32(&mut agi, 4, 1);
            put32(&mut agi, 8, ag);
            put32(&mut agi, 0x0C, AGBLOCKS);
            put32(&mut agi, 0x10, cnt_inodes);
            put32(&mut agi, 0x14, 3);
            put32(&mut agi, 0x18, 1);
            put32(&mut agi, 0x1C, free_inodes);
            put32(
                &mut agi,
                0x20,
                chunks.first().map_or(NULL32, |c| c.startino),
            );
            put32(&mut agi, 0x24, NULL32);
            for k in 0..64 {
                put32(&mut agi, 0x28 + 4 * k, NULL32);
            }
            if v5 {
                agi[0x128..0x138].copy_from_slice(&UUID);
                put32(&mut agi, 0x148, 4);
                put32(&mut agi, 0x14C, 1);
                set_cksum(&mut agi, 0x138);
            }
            self.write(base + 2 * SECT, &agi);
        }
        // Superblocks.
        let mut sb = vec![0u8; SECT];
        put32(&mut sb, 0, 0x5846_5342);
        put32(&mut sb, 4, BS);
        put64(&mut sb, 8, u64::from(AGBLOCKS * AGCOUNT));
        sb[0x20..0x30].copy_from_slice(&UUID);
        put64(&mut sb, 0x30, 16);
        put64(&mut sb, 0x38, self.rootino);
        put64(&mut sb, 0x40, u64::MAX);
        put64(&mut sb, 0x48, u64::MAX);
        put32(&mut sb, 0x50, 1);
        put32(&mut sb, 0x54, AGBLOCKS);
        put32(&mut sb, 0x58, AGCOUNT);
        put32(&mut sb, 0x60, 32);
        put16(&mut sb, 0x64, if v5 { 0xB4A5 } else { 0xB4A4 });
        put16(&mut sb, 0x66, SECT as u16);
        put16(&mut sb, 0x68, self.isize as u16);
        put16(&mut sb, 0x6A, (BS as usize / self.isize) as u16);
        sb[0x6C..0x6C + self.label.len()].copy_from_slice(self.label.as_bytes());
        sb[0x78] = BS.trailing_zeros() as u8;
        sb[0x79] = 9;
        sb[0x7A] = self.isize.trailing_zeros() as u8;
        sb[0x7B] = self.inopblog as u8;
        sb[0x7C] = self.agblklog as u8;
        sb[0x7F] = 25;
        put64(&mut sb, 0x80, icount);
        put64(&mut sb, 0x88, ifree);
        put64(&mut sb, 0x90, total_free);
        put64(&mut sb, 0xA0, u64::MAX);
        put64(&mut sb, 0xA8, u64::MAX);
        put32(&mut sb, 0xB4, (64 * self.isize / BS as usize) as u32);
        sb[0xC0] = self.dirblklog as u8;
        put32(&mut sb, 0xC8, if v5 { 0x18A } else { 0x8A });
        put32(&mut sb, 0xCC, if v5 { 0x18A } else { 0x8A });
        if v5 {
            put32(&mut sb, 0xD4, 1); // FINOBT
            put32(&mut sb, 0xD8, 1 | 2 | 8 | 32); // FTYPE SPINODES BIGTIME NREXT64
            put32(&mut sb, 0xE4, 4);
            put64(&mut sb, 0xE8, u64::MAX);
            set_cksum(&mut sb, 0xE0);
        }
        for ag in 0..AGCOUNT as usize {
            self.write(ag * (AGBLOCKS * BS) as usize, &sb);
        }
        // Checksums of inodes and blocks.
        if v5 {
            for a in 0..AGCOUNT as usize {
                for c in self.chunks[a].clone() {
                    for i in 0..64u64 {
                        let ino = ((a as u64) << (self.inopblog + self.agblklog))
                            | (u64::from(c.startino) + i);
                        let off = self.ino_off(ino);
                        let isize = self.isize;
                        set_cksum(&mut self.img[off..off + isize], 0x64);
                    }
                }
            }
            for (off, len, crc) in self.crc_blocks.clone() {
                set_cksum(&mut self.img[off..off + len], crc);
            }
        }
        self.img
    }
}

/// What the standard fixture contains.
pub struct Fixture {
    pub image: Vec<u8>,
    pub ver: Ver,
    /// Live path → content (files and symlink targets).
    pub live: BTreeMap<String, Vec<u8>>,
    pub live_dirs: Vec<String>,
    /// Deleted path → content prefix expected (block-rounded files).
    pub deleted: BTreeMap<String, Vec<u8>>,
    pub ino: BTreeMap<&'static str, u64>,
    pub deleted_a_extent: u64,
}

/// The standard fixture: live nested directories in every format, extent / btree /
/// sparse files, symlinks, deleted files (intact, partially and fully overwritten),
/// a deleted directory with children and a detached orphan directory.
pub fn standard(ver: Ver) -> Fixture {
    let mut b = Builder::new(ver);
    let root = b.rootino;
    let mut live = BTreeMap::new();
    let mut deleted = BTreeMap::new();
    let mut inos = BTreeMap::new();
    let bs = BS as usize;

    // /hello.txt, /empty.txt
    let hello = b"hello from xfs\n".to_vec();
    let (hello_ino, _) = b.file(0, &hello, 1);
    live.insert("/hello.txt".to_string(), hello);
    let (empty_ino, _) = b.file(0, &[], 1);
    live.insert("/empty.txt".to_string(), Vec::new());

    // /docs: block (single data block) directory.
    let docs = b.alloc_inode(0);
    let report = noise(1, 3 * bs + 100);
    let (report_ino, _) = b.file(0, &report, 3);
    live.insert("/docs/report.txt".into(), report);
    // A btree-format file: 30 fragments, 2 leaves.
    let big = noise(2, 30 * bs);
    let (big_ino, _) = b.file_leaves(0, &big, 30, 16);
    live.insert("/docs/big.bin".into(), big);
    // Sparse: hole, data, hole, unwritten, data.
    let s1 = b.alloc_frag(0, 2);
    let s2 = b.alloc_frag(0, 1);
    let s3 = b.alloc_frag(0, 1);
    let sparse_ext = [
        Bmbt {
            startoff: 2,
            startblock: s1,
            blockcount: 2,
            unwritten: false,
        },
        Bmbt {
            startoff: 6,
            startblock: s2,
            blockcount: 1,
            unwritten: true,
        },
        Bmbt {
            startoff: 9,
            startblock: s3,
            blockcount: 1,
            unwritten: false,
        },
    ];
    let mut sparse = vec![0u8; 9 * bs + 500];
    sparse[2 * bs..4 * bs].copy_from_slice(&noise(3, 2 * bs));
    sparse[9 * bs..].copy_from_slice(&noise(4, 500));
    // Garbage in the unwritten block must read as zeros.
    let s2off = b.fsb_off(s2);
    b.write(s2off, &noise(5, bs));
    let sparse_ino = b.file_with_extents(0, sparse.len() as u64, &sparse_ext, &sparse);
    live.insert("/docs/sparse.dat".into(), sparse);
    let link_ino = b.symlink(0, b"report.txt");
    live.insert("/docs/link".into(), b"report.txt".to_vec());
    let long_target: Vec<u8> = (0..400).map(|i| b'a' + (i % 26) as u8).collect();
    let longlink_ino = b.symlink(0, &long_target);
    live.insert("/docs/longlink".into(), long_target);

    // Deleted files in /docs.
    let del_a = noise(6, 2 * bs);
    let (del_a_ino, del_a_ext) = b.file(0, &del_a, 1);
    b.free_inode(del_a_ino);
    b.set_used(del_a_ext[0].startblock, del_a_ext[0].blockcount, false);
    deleted.insert("/docs/deleted_a.txt".into(), del_a);
    let del_b = noise(7, 4 * bs);
    let (del_b_ino, del_b_ext) = b.file(0, &del_b, 1);
    b.free_inode(del_b_ino);
    // Two of its four blocks are free, two were reused by /reuse.bin.
    b.set_used(del_b_ext[0].startblock + 2, 2, false);
    let reuse = noise(8, 2 * bs);
    let reuse_ino = b.alloc_inode(0);
    let r_ext = [Bmbt {
        startoff: 0,
        startblock: del_b_ext[0].startblock,
        blockcount: 2,
        unwritten: false,
    }];
    let fork = r_ext[0].encode();
    b.write(b.fsb_off(del_b_ext[0].startblock), &reuse);
    b.write_inode(reuse_ino, 0o100644, 2, reuse.len() as u64, 1, 2, &fork, T0);
    live.insert("/reuse.bin".into(), reuse);

    // A deleted directory /docs/olddir (block format) with two deleted children.
    let olddir = b.alloc_inode(0);
    let child1 = noise(9, bs + 10);
    let (c1_ino, c1_ext) = b.file(0, &child1, 1);
    let child2 = noise(10, 3 * bs);
    let (c2_ino, c2_ext) = b.file(0, &child2, 2);
    let od_blocks = b.dir_blocks(
        olddir,
        docs,
        0,
        &[
            gone("child1.txt", c1_ino, FT_REG),
            gone("child2.bin", c2_ino, FT_REG),
        ],
        64,
    );
    for (ino, ext) in [(c1_ino, &c1_ext), (c2_ino, &c2_ext)] {
        b.free_inode(ino);
        for e in ext {
            b.set_used(e.startblock, e.blockcount, false);
        }
    }
    b.free_inode(olddir);
    b.set_used(od_blocks[0], 1 << b.dirblklog, false);
    deleted.insert("/docs/olddir/child1.txt".into(), child1);
    deleted.insert("/docs/olddir/child2.bin".into(), child2);

    // A detached deleted directory: its parent is a freed inode with nothing left.
    let ghost_parent = b.alloc_inode(2);
    b.free_inode(ghost_parent);
    let lost = b.alloc_inode(2);
    let lost_child = noise(11, bs);
    let (lc_ino, lc_ext) = b.file(2, &lost_child, 1);
    let lost_blocks = b.dir_blocks(
        lost,
        ghost_parent,
        2,
        &[gone("orphan_child.txt", lc_ino, FT_REG)],
        64,
    );
    b.free_inode(lc_ino);
    b.set_used(lc_ext[0].startblock, 1, false);
    b.free_inode(lost);
    b.set_used(lost_blocks[0], 1 << b.dirblklog, false);
    deleted.insert(format!("/$Orphans/dir-{lost}/orphan_child.txt"), lost_child);

    let mut docs_ents = vec![
        ent("report.txt", report_ino, FT_REG),
        gone("deleted_a.txt", del_a_ino, FT_REG),
        gone("deleted_b.bin", del_b_ino, FT_REG),
        ent("big.bin", big_ino, FT_REG),
        gone("olddir", olddir, FT_DIR),
        ent("sparse.dat", sparse_ino, FT_REG),
        ent("link", link_ino, FT_LNK),
        ent("longlink", longlink_ino, FT_LNK),
    ];
    for i in 0..12 {
        let data = format!("small file {i}\n").into_bytes();
        let (ino, _) = b.file(0, &data, 1);
        docs_ents.push(ent(&format!("f{i:02}.txt"), ino, FT_REG));
        live.insert(format!("/docs/f{i:02}.txt"), data);
    }
    b.dir_blocks(docs, root, 0, &docs_ents, 1000);
    deleted.insert("/docs/deleted_b.bin".into(), del_b);

    // /many: a leaf directory in AG 1 with 3 data blocks and a fully overwritten
    // deleted file.
    let many = b.alloc_inode(1);
    let gone_data = noise(12, bs);
    let (gone_ino, gone_ext) = b.file(1, &gone_data, 1);
    b.free_inode(gone_ino);
    // Block reused by a live file.
    let over = noise(13, bs);
    let over_ino = b.alloc_inode(1);
    b.write(b.fsb_off(gone_ext[0].startblock), &over);
    let fork = gone_ext[0].encode();
    b.write_inode(over_ino, 0o100644, 2, over.len() as u64, 1, 1, &fork, T0);
    let mut many_ents = vec![ent("overwriter.bin", over_ino, FT_REG)];
    live.insert("/many/overwriter.bin".into(), over);
    for i in 0..60 {
        let data = format!("entry number {i} in a leaf directory\n").into_bytes();
        let (ino, _) = b.file(1, &data, 1);
        many_ents.push(ent(
            &format!("item-with-a-longer-name-{i:03}.txt"),
            ino,
            FT_REG,
        ));
        live.insert(format!("/many/item-with-a-longer-name-{i:03}.txt"), data);
        if i == 45 {
            many_ents.push(gone("gone.txt", gone_ino, FT_REG));
        }
    }
    let per_block = if b.dbs() == 4096 { 25 } else { 50 };
    b.dir_blocks(many, root, 1, &many_ents, per_block);
    deleted.insert("/many/gone.txt".into(), gone_data);

    // /sub/inner/deep.txt: nested shortform directories in AG 3.
    let sub = b.alloc_inode(3);
    let inner = b.alloc_inode(3);
    let deep = b"deep inside\n".to_vec();
    let (deep_ino, _) = b.file(3, &deep, 1);
    b.dir_sf(inner, sub, &[ent("deep.txt", deep_ino, FT_REG)]);
    b.dir_sf(sub, root, &[ent("inner", inner, FT_DIR)]);
    live.insert("/sub/inner/deep.txt".into(), deep);

    // An allocated inode nothing links to (found by deep scans only).
    let unreach = b"unreachable but allocated\n".to_vec();
    let (unreach_ino, _) = b.file(3, &unreach, 1);

    b.dir_sf(
        root,
        root,
        &[
            ent("hello.txt", hello_ino, FT_REG),
            ent("empty.txt", empty_ino, FT_REG),
            ent("docs", docs, FT_DIR),
            ent("reuse.bin", reuse_ino, FT_REG),
            ent("many", many, FT_DIR),
            ent("sub", sub, FT_DIR),
        ],
    );
    inos.insert("root", root);
    inos.insert("docs", docs);
    inos.insert("olddir", olddir);
    inos.insert("lost", lost);
    inos.insert("unreachable", unreach_ino);
    inos.insert("deleted_a", del_a_ino);
    inos.insert("deleted_b", del_b_ino);
    inos.insert("gone", gone_ino);
    let deleted_a_extent = b.fsb_off(del_a_ext[0].startblock) as u64;
    let image = b.finish();
    Fixture {
        image,
        ver,
        live,
        live_dirs: vec![
            "/docs".into(),
            "/many".into(),
            "/sub".into(),
            "/sub/inner".into(),
        ],
        deleted,
        ino: inos,
        deleted_a_extent,
    }
}
