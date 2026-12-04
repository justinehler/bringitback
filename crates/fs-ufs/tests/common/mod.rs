//! Synthetic UFS1 / UFS2 image builder (either byte order).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use fs_ufs::dir::{dirsiz, dtype, DIRBLKSIZ};
use fs_ufs::endian::Endian;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Ufs1Be,
    Ufs2Le,
}

#[derive(Debug, Clone, Copy)]
pub struct Geo {
    pub ufs2: bool,
    pub e: Endian,
    pub bsize: u32,
    pub fsize: u32,
    pub frag: u32,
    pub ncg: u32,
    pub fpg: u32,
    pub ipg: u32,
    pub sblkno: u32,
    pub cblkno: u32,
    pub iblkno: u32,
    pub dblkno: u32,
    pub sb_off: u64,
    pub size: u64,
}

impl Geo {
    pub fn new(f: Flavor) -> Self {
        match f {
            Flavor::Ufs2Le => Geo {
                ufs2: true,
                e: Endian::LITTLE,
                bsize: 32768,
                fsize: 4096,
                frag: 8,
                ncg: 2,
                fpg: 2048,
                ipg: 128,
                sblkno: 16,
                cblkno: 24,
                iblkno: 32,
                dblkno: 40,
                sb_off: 65536,
                size: 4096,
            },
            Flavor::Ufs1Be => Geo {
                ufs2: false,
                e: Endian::BIG,
                bsize: 8192,
                fsize: 1024,
                frag: 8,
                ncg: 2,
                fpg: 4096,
                ipg: 128,
                sblkno: 8,
                cblkno: 16,
                iblkno: 24,
                dblkno: 40,
                sb_off: 8192,
                size: 8192,
            },
        }
    }
    pub fn isize(&self) -> u32 {
        if self.ufs2 {
            256
        } else {
            128
        }
    }
    pub fn inopb(&self) -> u32 {
        self.bsize / self.isize()
    }
    pub fn psize(&self) -> u32 {
        if self.ufs2 {
            8
        } else {
            4
        }
    }
    pub fn nindir(&self) -> u64 {
        u64::from(self.bsize / self.psize())
    }
    pub fn inode_off(&self, ino: u64) -> usize {
        let ipg = u64::from(self.ipg);
        let cg = ino / ipg;
        let cgimin = cg * u64::from(self.fpg) + u64::from(self.iblkno);
        let inopb = u64::from(self.inopb());
        let frag = cgimin + ((ino % ipg) / inopb) * u64::from(self.frag);
        (frag * u64::from(self.fsize) + (ino % inopb) * u64::from(self.isize())) as usize
    }
}

#[derive(Debug, Clone, Default)]
pub struct Ino {
    pub mode: u16,
    pub size: u64,
    pub db: Vec<(usize, u64)>,
    pub ib: [u64; 3],
    pub inline: Option<Vec<u8>>,
    pub blocks: u64,
    pub nlink: u16,
    /// Leave the inode-used bit clear (freed inode whose contents survive).
    pub freed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St {
    Live,
    /// Deleted by folding into the previous record.
    Merged,
    /// Deleted first record of a chunk (`d_ino = 0`).
    Zeroed,
}

#[derive(Debug, Clone)]
pub struct Rec {
    pub name: &'static str,
    pub ino: u32,
    pub t: u8,
    pub st: St,
}

pub fn r(name: &'static str, ino: u32, t: u8) -> Rec {
    Rec {
        name,
        ino,
        t,
        st: St::Live,
    }
}

pub fn merged(name: &'static str, ino: u32, t: u8) -> Rec {
    Rec {
        name,
        ino,
        t,
        st: St::Merged,
    }
}

pub fn zeroed(name: &'static str, t: u8) -> Rec {
    Rec {
        name,
        ino: 0,
        t,
        st: St::Zeroed,
    }
}

pub const T0: i64 = 1_704_164_645;

#[derive(Debug)]
pub struct B {
    pub g: Geo,
    pub img: Vec<u8>,
    used: Vec<bool>,
    iused: Vec<bool>,
}

impl B {
    pub fn new(f: Flavor) -> Self {
        let g = Geo::new(f);
        let total = (g.size * u64::from(g.fsize)) as usize;
        let mut used = vec![false; g.size as usize];
        for c in 0..g.ncg {
            let base = (c * g.fpg) as usize;
            for u in used.iter_mut().skip(base).take(g.dblkno as usize) {
                *u = true;
            }
        }
        let mut iused = vec![false; (g.ncg * g.ipg) as usize];
        iused[0] = true;
        iused[1] = true;
        Self {
            g,
            img: vec![0u8; total],
            used,
            iused,
        }
    }

    fn put(&mut self, off: usize, b: &[u8]) {
        self.img[off..off + b.len()].copy_from_slice(b);
    }

    /// Allocates a block; `frags_used` of its fragments are marked in use.
    pub fn alloc_block(&mut self, frags_used: u32) -> u64 {
        let frag = self.g.frag as usize;
        let mut f = 0usize;
        while f + frag <= self.used.len() {
            if self.used[f..f + frag].iter().all(|u| !u) {
                for u in &mut self.used[f..f + frags_used as usize] {
                    *u = true;
                }
                // Keep the rest of the block reserved from further block allocation
                // by marking nothing: blocks are only handed out whole.
                return f as u64;
            }
            f += frag;
        }
        panic!("image full");
    }

    pub fn write_frag(&mut self, frag: u64, data: &[u8]) {
        let off = (frag * u64::from(self.g.fsize)) as usize;
        self.put(off, data);
    }

    pub fn mark(&mut self, frag: u64, n: u32, used: bool) {
        for k in 0..n {
            self.used[(frag + u64::from(k)) as usize] = used;
        }
    }

    /// Stores `data` in whole blocks; returns the direct pointers.
    pub fn file(&mut self, data: &[u8]) -> Vec<(usize, u64)> {
        let bs = self.g.bsize as usize;
        let mut out = Vec::new();
        for (i, chunk) in data.chunks(bs).enumerate() {
            let frags = (chunk.len() as u32).div_ceil(self.g.fsize);
            let f = self.alloc_block(frags);
            self.write_frag(f, chunk);
            out.push((i, f));
        }
        out
    }

    /// Writes a block of pointers (an indirect block).
    pub fn indirect(&mut self, ptrs: &[(usize, u64)]) -> u64 {
        let f = self.alloc_block(self.g.frag);
        let base = (f * u64::from(self.g.fsize)) as usize;
        for &(k, p) in ptrs {
            if self.g.ufs2 {
                let v = self.g.e.put64(p);
                self.put(base + 8 * k, &v);
            } else {
                let v = self.g.e.put32(p as u32);
                self.put(base + 4 * k, &v);
            }
        }
        f
    }

    pub fn inode(&mut self, ino: u64, s: &Ino) {
        let g = self.g;
        let e = g.e;
        let mut b = vec![0u8; g.isize() as usize];
        b[0..2].copy_from_slice(&e.put16(s.mode));
        b[2..4].copy_from_slice(&e.put16(s.nlink.max(1)));
        let blocks = if s.blocks > 0 {
            s.blocks
        } else {
            (s.db.len() as u64) * u64::from(g.bsize / 512)
        };
        if g.ufs2 {
            b[16..24].copy_from_slice(&e.put64(s.size));
            b[24..32].copy_from_slice(&e.put64(blocks));
            for off in [32, 40, 48, 56] {
                b[off..off + 8].copy_from_slice(&e.put64(T0 as u64));
            }
            b[64..68].copy_from_slice(&e.put32(123_000_000));
            b[68..72].copy_from_slice(&e.put32(500_000_000));
            b[80..84].copy_from_slice(&e.put32(77));
            for &(k, p) in &s.db {
                b[112 + 8 * k..120 + 8 * k].copy_from_slice(&e.put64(p));
            }
            for (k, &p) in s.ib.iter().enumerate() {
                b[208 + 8 * k..216 + 8 * k].copy_from_slice(&e.put64(p));
            }
            if let Some(t) = &s.inline {
                b[112..112 + t.len()].copy_from_slice(t);
            }
        } else {
            b[8..16].copy_from_slice(&e.put64(s.size));
            for off in [16, 24, 32] {
                b[off..off + 4].copy_from_slice(&e.put32(T0 as u32));
            }
            b[20..24].copy_from_slice(&e.put32(500_000_000));
            b[28..32].copy_from_slice(&e.put32(123_000_000));
            for &(k, p) in &s.db {
                b[40 + 4 * k..44 + 4 * k].copy_from_slice(&e.put32(p as u32));
            }
            for (k, &p) in s.ib.iter().enumerate() {
                b[88 + 4 * k..92 + 4 * k].copy_from_slice(&e.put32(p as u32));
            }
            b[104..108].copy_from_slice(&e.put32(blocks as u32));
            b[108..112].copy_from_slice(&e.put32(77));
            if let Some(t) = &s.inline {
                b[40..40 + t.len()].copy_from_slice(t);
            }
        }
        let off = g.inode_off(ino);
        self.put(off, &b);
        self.iused[ino as usize] = !s.freed;
    }

    /// Builds directory content from chunks of records.
    pub fn dir_content(&self, chunks: &[Vec<Rec>]) -> Vec<u8> {
        let e = self.g.e;
        let mut out = vec![0u8; chunks.len() * DIRBLKSIZ];
        for (ci, recs) in chunks.iter().enumerate() {
            let base = ci * DIRBLKSIZ;
            let mut pos = Vec::new();
            let mut p = 0usize;
            for rec in recs {
                pos.push(p);
                p += dirsiz(rec.name.len());
            }
            assert!(p <= DIRBLKSIZ);
            let mut reclen: Vec<usize> = (0..recs.len())
                .map(|i| pos.get(i + 1).copied().unwrap_or(DIRBLKSIZ) - pos[i])
                .collect();
            // Fold merged records into the previous surviving one.
            for i in 0..recs.len() {
                if recs[i].st == St::Merged {
                    let mut j = i - 1;
                    while recs[j].st == St::Merged {
                        j -= 1;
                    }
                    reclen[j] = pos[i] + reclen[i] - pos[j];
                }
            }
            for (i, rec) in recs.iter().enumerate() {
                let o = base + pos[i];
                out[o..o + 4].copy_from_slice(&e.put32(rec.ino));
                out[o + 4..o + 6].copy_from_slice(&e.put16(reclen[i] as u16));
                out[o + 6] = rec.t;
                out[o + 7] = rec.name.len() as u8;
                out[o + 8..o + 8 + rec.name.len()].copy_from_slice(rec.name.as_bytes());
            }
        }
        out
    }

    pub fn dir(&mut self, ino: u64, chunks: &[Vec<Rec>], freed: bool) {
        let content = self.dir_content(chunks);
        let db = self.file(&content);
        self.inode(
            ino,
            &Ino {
                mode: 0o040_755,
                size: content.len() as u64,
                db,
                nlink: 2,
                freed,
                ..Ino::default()
            },
        );
    }

    pub fn finish(mut self) -> Vec<u8> {
        let g = self.g;
        let e = g.e;
        // Superblock.
        let mut s = vec![0u8; 1376];
        let w = |s: &mut Vec<u8>, o: usize, v: u32| s[o..o + 4].copy_from_slice(&e.put32(v));
        w(&mut s, 8, g.sblkno);
        w(&mut s, 12, g.cblkno);
        w(&mut s, 16, g.iblkno);
        w(&mut s, 20, g.dblkno);
        w(&mut s, 28, 0xFFFF_FFFF);
        w(&mut s, 44, g.ncg);
        w(&mut s, 48, g.bsize);
        w(&mut s, 52, g.fsize);
        w(&mut s, 56, g.frag);
        w(&mut s, 96, 3);
        w(&mut s, 104, 4096);
        w(&mut s, 116, g.bsize / g.psize());
        w(&mut s, 120, g.inopb());
        w(&mut s, 144, 0x6269_6275);
        w(&mut s, 148, 0x0000_0001);
        w(&mut s, 160, g.fsize);
        w(&mut s, 184, g.ipg);
        w(&mut s, 188, g.fpg);
        s[209] = 1;
        s[212..222].copy_from_slice(b"/mnt/test\0");
        w(&mut s, 1320, (12 + 3) * g.psize());
        if g.ufs2 {
            s[680..686].copy_from_slice(b"bibufs");
            s[1000..1008].copy_from_slice(&e.put64(g.sb_off));
            s[1072..1080].copy_from_slice(&e.put64(T0 as u64));
            s[1080..1088].copy_from_slice(&e.put64(g.size));
            s[1088..1096].copy_from_slice(&e.put64(g.size));
            w(&mut s, 1372, 0x1954_0119);
        } else {
            w(&mut s, 32, T0 as u32);
            w(&mut s, 36, g.size as u32);
            w(&mut s, 40, g.size as u32);
            w(&mut s, 1372, 0x0001_1954);
        }
        let sb_off = g.sb_off as usize;
        self.put(sb_off, &s);
        // Cylinder groups.
        for c in 0..g.ncg {
            let base = u64::from(c * g.fpg);
            let ndblk = (g.size - base).min(u64::from(g.fpg)) as u32;
            let mut h = vec![0u8; g.fsize as usize];
            let w = |h: &mut Vec<u8>, o: usize, v: u32| h[o..o + 4].copy_from_slice(&e.put32(v));
            w(&mut h, 4, 0x0009_0255);
            w(&mut h, 12, c);
            w(&mut h, 20, ndblk);
            let iusedoff = 168usize;
            let freeoff = iusedoff + (g.ipg as usize).div_ceil(8);
            w(&mut h, 92, iusedoff as u32);
            w(&mut h, 96, freeoff as u32);
            w(&mut h, 100, (freeoff + (ndblk as usize).div_ceil(8)) as u32);
            w(&mut h, 120, g.ipg);
            for i in 0..g.ipg {
                if self.iused[(c * g.ipg + i) as usize] {
                    h[iusedoff + (i / 8) as usize] |= 1 << (i % 8);
                }
            }
            for f in 0..ndblk {
                if !self.used[(base + u64::from(f)) as usize] {
                    h[freeoff + (f / 8) as usize] |= 1 << (f % 8);
                }
            }
            let off = ((base + u64::from(g.cblkno)) * u64::from(g.fsize)) as usize;
            self.put(off, &h);
        }
        self.img
    }
}

pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

pub struct Fixture {
    pub image: Vec<u8>,
    pub g: Geo,
    pub live: Vec<(&'static str, Vec<u8>)>,
    /// Logical block numbers of the sparse file's allocated blocks and their seeds.
    pub big_blocks: Vec<(u64, u8)>,
    pub big_size: u64,
    pub slow_target: Vec<u8>,
}

/// The standard fixture (see the driver tests).
pub fn standard(f: Flavor) -> Fixture {
    let mut b = B::new(f);
    let g = b.g;
    let reg = 0o100_644u16;
    let file = |b: &mut B, ino: u64, data: &[u8], freed: bool| {
        let db = b.file(data);
        b.inode(
            ino,
            &Ino {
                mode: reg,
                size: data.len() as u64,
                db,
                freed,
                ..Ino::default()
            },
        );
    };
    let hello = b"Hello, UFS!\n".to_vec();
    file(&mut b, 3, &hello, false);
    let notes = pattern(20_000, 1);
    file(&mut b, 8, &notes, false);
    let after = b"after the zeroed head".to_vec();
    file(&mut b, 13, &after, false);
    // Freed inodes whose pointers survive.
    let gone = pattern(5000, 2);
    file(&mut b, 10, &gone, true);
    let child = b"child of a deleted directory".to_vec();
    file(&mut b, 14, &child, true);
    let o21 = b"freed, never named".to_vec();
    file(&mut b, 21, &o21, true);
    let kid = b"kid in an orphaned directory".to_vec();
    file(&mut b, 23, &kid, true);
    // Allocated but unreachable.
    let o20 = b"allocated but unreachable".to_vec();
    file(&mut b, 20, &o20, false);
    // reused.txt: two blocks, the second reused by new.dat.
    let reused = pattern(g.bsize as usize + 100, 3);
    let rdb = b.file(&reused);
    b.inode(
        11,
        &Ino {
            mode: reg,
            size: reused.len() as u64,
            db: rdb.clone(),
            freed: true,
            ..Ino::default()
        },
    );
    // new.dat takes over the (one-fragment) second block.
    let newd = pattern(100, 4);
    b.write_frag(rdb[1].1, &newd);
    b.inode(
        24,
        &Ino {
            mode: reg,
            size: newd.len() as u64,
            db: vec![(0, rdb[1].1)],
            ..Ino::default()
        },
    );
    // Fast and slow symlinks.
    let fast = b"hello.txt".to_vec();
    b.inode(
        6,
        &Ino {
            mode: 0o120_777,
            size: fast.len() as u64,
            inline: Some(fast),
            blocks: 0,
            ..Ino::default()
        },
    );
    let slow: Vec<u8> = std::iter::repeat_n(b"long/target/", 20)
        .flatten()
        .copied()
        .collect();
    let sdb = b.file(&slow);
    b.inode(
        7,
        &Ino {
            mode: 0o120_777,
            size: slow.len() as u64,
            db: sdb,
            ..Ino::default()
        },
    );
    // Sparse file: direct, single, double and triple indirect.
    let n = g.nindir();
    let lbns = [0u64, 12, 12 + n, 12 + n + n * n];
    let mut blocks = Vec::new();
    for (i, _) in lbns.iter().enumerate() {
        let data = pattern(g.bsize as usize, 40 + i as u8);
        let f = b.alloc_block(g.frag);
        b.write_frag(f, &data);
        blocks.push(f);
    }
    let single = b.indirect(&[(0, blocks[1])]);
    let d2 = b.indirect(&[(0, blocks[2])]);
    let double = b.indirect(&[(0, d2)]);
    let t3 = b.indirect(&[(0, blocks[3])]);
    let t2 = b.indirect(&[(0, t3)]);
    let triple = b.indirect(&[(0, t2)]);
    let big_size = (lbns[3] + 1) * u64::from(g.bsize);
    b.inode(
        5,
        &Ino {
            mode: reg,
            size: big_size,
            db: vec![(0, blocks[0])],
            ib: [single, double, triple],
            blocks: 64,
            ..Ino::default()
        },
    );
    // Directories.
    b.dir(
        9,
        &[vec![
            r(".", 9, dtype::DIR),
            r("..", 2, dtype::DIR),
            merged("child.txt", 14, dtype::REG),
        ]],
        true,
    );
    b.dir(
        22,
        &[vec![
            r(".", 22, dtype::DIR),
            r("..", 4, dtype::DIR),
            r("kid.txt", 23, dtype::REG),
        ]],
        true,
    );
    b.dir(
        4,
        &[
            vec![
                r(".", 4, dtype::DIR),
                r("..", 2, dtype::DIR),
                r("notes.txt", 8, dtype::REG),
                merged("gone.txt", 10, dtype::REG),
                merged("zeroed.txt", 12, dtype::REG),
            ],
            vec![zeroed("first-gone", dtype::REG), r("after", 13, dtype::REG)],
        ],
        false,
    );
    b.dir(
        2,
        &[vec![
            r(".", 2, dtype::DIR),
            r("..", 2, dtype::DIR),
            r("hello.txt", 3, dtype::REG),
            r("docs", 4, dtype::DIR),
            merged("olddir", 9, dtype::DIR),
            r("big.bin", 5, dtype::REG),
            r("fast", 6, dtype::LNK),
            r("slow", 7, dtype::LNK),
            merged("reused.txt", 11, dtype::REG),
            r("new.dat", 24, dtype::REG),
        ]],
        false,
    );
    // Release the blocks of every freed inode (their pointers stay in the inode).
    for ino in [9u64, 10, 14, 21, 22, 23] {
        let off = g.inode_off(ino);
        let e = g.e;
        for k in 0..12 {
            let p = if g.ufs2 {
                e.u64(&b.img, off + 112 + 8 * k)
            } else {
                u64::from(e.u32(&b.img, off + 40 + 4 * k))
            };
            if p != 0 {
                b.mark(p, g.frag, false);
            }
        }
    }
    // reused.txt's first block is free (its second now belongs to new.dat).
    b.mark(rdb[0].1, g.frag, false);
    let slow_target = slow;
    Fixture {
        image: b.finish(),
        g,
        live: vec![
            ("/hello.txt", hello),
            ("/docs/notes.txt", notes),
            ("/docs/after", after),
            ("/new.dat", newd),
        ],
        big_blocks: lbns
            .iter()
            .enumerate()
            .map(|(i, &l)| (l, 40 + i as u8))
            .collect(),
        big_size,
        slow_target,
    }
}
