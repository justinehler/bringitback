//! Synthetic JFS image builder (4 KiB blocks, Linux layout).
//!
//! ```text
//! /docs/                 dtroot leaf; also a freed head "old.txt" and a name for
//!                        inode 64, whose inode extent the IAG no longer lists
//! /docs/readme.txt       one block
//! /docs/big.bin          xtroot (internal) -> xtpage leaf with three extents
//! /docs/link             fast symlink -> readme.txt
//! /photos/               dtroot (internal) -> two leaf dtpages, 13 long UTF-16 names
//! inode 21 (freed)       old.txt's inode: nlink 0, intact xtroot
//! inode 22 (freed)       unnamed, intact
//! inode 23 (freed)       points into big.bin's blocks (overwritten)
//! blocks 40-43 (free)    a dropped inode extent: dir 64 "lost_dir" (idotdot = docs)
//!                        with 65 "recovered.txt" and 66 "notes.md", and file 70
//! block 44 (free)        an orphaned leaf dtpage naming 70 "stray.dat"
//! ```

#![allow(dead_code, clippy::indexing_slicing, clippy::unwrap_used)]

use std::collections::BTreeMap;

pub const BS: usize = 4096;
pub const TOTAL_BLOCKS: usize = 6144;
pub const AIT: usize = 11;
pub const AIT2: usize = 25;
pub const BMAP: usize = 16;
pub const IMAP: usize = 21;
pub const EXT0: usize = 29;
pub const EXT1: usize = 33;
pub const LOST_EXT: usize = 40;
pub const ORPHAN_PAGE: usize = 44;

const MODE_DIR: u32 = 0o040_755;
const MODE_REG: u32 = 0o100_644;
const MODE_LNK: u32 = 0o120_777;
const T0: u32 = 1_700_000_000;

pub struct Fixture {
    pub image: Vec<u8>,
    /// Expected content by path (live files) or by inode number (recovered).
    pub files: BTreeMap<String, Vec<u8>>,
    pub photo_names: Vec<String>,
}

pub fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u32)
                .wrapping_mul(31)
                .wrapping_add(u32::from(seed) * 7) as u8
        })
        .collect()
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn put_pxd(b: &mut [u8], o: usize, len: u32, addr: u64) {
    put32(b, o, (len & 0xFF_FFFF) | (((addr >> 32) as u32) << 24));
    put32(b, o + 4, addr as u32);
}
fn put_xad(b: &mut [u8], o: usize, flag: u8, off: u64, len: u32, addr: u64) {
    b[o] = flag;
    b[o + 3] = (off >> 32) as u8;
    put32(b, o + 4, off as u32);
    put_pxd(b, o + 8, len, addr);
}

/// An xtroot (288 bytes) leaf with `xads` (off, len, addr) in blocks.
pub fn xtroot_leaf(xads: &[(u64, u32, u64)]) -> Vec<u8> {
    let mut r = vec![0u8; 288];
    r[16] = 0x80 | 0x01 | 0x02;
    put16(&mut r, 18, (2 + xads.len()) as u16);
    put16(&mut r, 20, 18);
    for (i, &(off, len, addr)) in xads.iter().enumerate() {
        put_xad(&mut r, (2 + i) * 16, 0, off, len, addr);
    }
    r
}

/// An internal xtroot pointing at one child page.
fn xtroot_internal(child: u64) -> Vec<u8> {
    let mut r = vec![0u8; 288];
    r[16] = 0x80 | 0x01 | 0x04;
    put16(&mut r, 18, 3);
    put16(&mut r, 20, 18);
    put_xad(&mut r, 32, 0, 0, 1, child);
    r
}

fn xtpage_leaf(blk: u64, xads: &[(u64, u32, u64)]) -> Vec<u8> {
    let mut p = vec![0u8; BS];
    p[16] = 0x02;
    put16(&mut p, 18, (2 + xads.len()) as u16);
    put16(&mut p, 20, 256);
    put_pxd(&mut p, 24, 1, blk);
    for (i, &(off, len, addr)) in xads.iter().enumerate() {
        put_xad(&mut p, (2 + i) * 16, 0, off, len, addr);
    }
    p
}

/// Slot area writer shared by dtroot and dtpage.
struct Slots<'a> {
    b: &'a mut [u8],
    next_free: usize,
    limit: usize,
}

impl Slots<'_> {
    fn alloc(&mut self) -> usize {
        let s = self.next_free;
        assert!(s < self.limit, "directory slots exhausted");
        self.next_free += 1;
        s
    }

    /// Writes a leaf entry; returns its head slot.
    fn leaf(&mut self, ino: u32, name: &str, index: u32) -> usize {
        let u: Vec<u16> = name.encode_utf16().collect();
        let head = self.alloc();
        let h = head * 32;
        put32(self.b, h, ino);
        self.b[h + 5] = u.len() as u8;
        for (i, c) in u.iter().take(11).enumerate() {
            put16(self.b, h + 6 + 2 * i, *c);
        }
        put32(self.b, h + 28, index);
        let mut prev_next = h + 4;
        let mut rest: &[u16] = if u.len() > 11 { &u[11..] } else { &[] };
        self.b[h + 4] = 0xFF;
        while !rest.is_empty() {
            let s = self.alloc();
            let o = s * 32;
            self.b[prev_next] = s as u8;
            let take = rest.len().min(15);
            self.b[o] = 0xFF;
            self.b[o + 1] = take as u8;
            for (i, c) in rest[..take].iter().enumerate() {
                put16(self.b, o + 2 + 2 * i, *c);
            }
            prev_next = o;
            rest = &rest[take..];
        }
        head
    }

    /// Writes an internal entry pointing at `child`.
    fn internal(&mut self, child: u64, key: &str) -> usize {
        let u: Vec<u16> = key.encode_utf16().take(11).collect();
        let head = self.alloc();
        let h = head * 32;
        put_pxd(self.b, h, 1, child);
        self.b[h + 8] = 0xFF;
        self.b[h + 9] = u.len() as u8;
        for (i, c) in u.iter().enumerate() {
            put16(self.b, h + 10 + 2 * i, *c);
        }
        head
    }

    /// Writes a deleted entry as JFS leaves it: a freed head whose first two bytes
    /// (the low half of the inode number) hold the free-list link and `cnt = 1`.
    fn deleted(&mut self, ino: u32, name: &str) -> usize {
        let s = self.leaf(ino, name, 99);
        let h = s * 32;
        self.b[h] = 0xFF;
        self.b[h + 1] = 1;
        s
    }

    /// Chains the slots from `next_free` (plus `extra`) into a free list; returns the
    /// list head (-1 when empty) and count.
    fn free_list(&mut self, extra: &[usize]) -> (i8, i8) {
        let mut free: Vec<usize> = extra.to_vec();
        free.extend(self.next_free..self.limit);
        for w in 0..free.len() {
            let next = free.get(w + 1).map_or(0xFF, |&n| n as u8);
            // Keep the deleted head's name bytes; only the link byte changes.
            self.b[free[w] * 32] = next;
        }
        (free.first().map_or(-1, |&f| f as i8), free.len() as i8)
    }
}

/// A dtroot (288 bytes) leaf.
fn dtroot_leaf(idotdot: u32, entries: &[(u32, &str)], deleted: &[(u32, &str)]) -> Vec<u8> {
    let mut r = vec![0u8; 288];
    r[16] = 0x80 | 0x01 | 0x02;
    put32(&mut r, 20, idotdot);
    let mut stbl = Vec::new();
    let mut dels = Vec::new();
    {
        let mut s = Slots {
            b: &mut r,
            next_free: 1,
            limit: 9,
        };
        for (i, &(ino, name)) in entries.iter().enumerate() {
            stbl.push(s.leaf(ino, name, 2 + i as u32) as u8);
        }
        for &(ino, name) in deleted {
            dels.push(s.deleted(ino, name));
        }
        let (fl, fc) = s.free_list(&dels);
        r[19] = fl as u8;
        r[18] = fc as u8;
    }
    r[17] = stbl.len() as u8;
    r[24..24 + stbl.len()].copy_from_slice(&stbl);
    r
}

fn dtroot_internal(idotdot: u32, children: &[(u64, &str)]) -> Vec<u8> {
    let mut r = vec![0u8; 288];
    r[16] = 0x80 | 0x01 | 0x04;
    put32(&mut r, 20, idotdot);
    let mut stbl = Vec::new();
    {
        let mut s = Slots {
            b: &mut r,
            next_free: 1,
            limit: 9,
        };
        for &(c, key) in children {
            stbl.push(s.internal(c, key) as u8);
        }
        let (fl, fc) = s.free_list(&[]);
        r[19] = fl as u8;
        r[18] = fc as u8;
    }
    r[17] = stbl.len() as u8;
    r[24..24 + stbl.len()].copy_from_slice(&stbl);
    r
}

/// A 4 KiB leaf dtpage at block `blk`.
pub fn dtpage_leaf(blk: u64, entries: &[(u32, &str)]) -> Vec<u8> {
    let mut p = vec![0u8; BS];
    p[16] = 0x02;
    p[20] = 128;
    p[21] = 1; // stbl in slots 1..=4
    put_pxd(&mut p, 24, 1, blk);
    let mut stbl = Vec::new();
    {
        let mut s = Slots {
            b: &mut p,
            next_free: 5,
            limit: 128,
        };
        for (i, &(ino, name)) in entries.iter().enumerate() {
            stbl.push(s.leaf(ino, name, 2 + i as u32) as u8);
        }
        let (fl, fc) = s.free_list(&[]);
        p[19] = fl as u8;
        p[18] = fc as u8;
    }
    p[17] = stbl.len() as u8;
    p[32..32 + stbl.len()].copy_from_slice(&stbl);
    p
}

pub struct Img {
    pub b: Vec<u8>,
    pub alloc: Vec<bool>,
}

impl Img {
    fn blk(&mut self, n: usize) -> &mut [u8] {
        &mut self.b[n * BS..(n + 1) * BS]
    }
    fn write(&mut self, n: usize, data: &[u8]) {
        self.b[n * BS..n * BS + data.len()].copy_from_slice(data);
    }
    fn mark(&mut self, from: usize, count: usize) {
        for b in from..from + count {
            self.alloc[b] = true;
        }
    }
}

pub struct Ino {
    pub fileset: u32,
    pub number: u32,
    pub ext_addr: u64,
    pub size: u64,
    pub nlink: u32,
    pub mode: u32,
    pub root: Vec<u8>,
    pub inline: Option<Vec<u8>>,
}

pub fn dinode(i: &Ino) -> Vec<u8> {
    let mut d = vec![0u8; 512];
    put32(&mut d, 0, 0x8765);
    put32(&mut d, 4, i.fileset);
    put32(&mut d, 8, i.number);
    put32(&mut d, 12, 1);
    put_pxd(&mut d, 16, 4, i.ext_addr);
    put64(&mut d, 24, i.size);
    put64(&mut d, 32, i.size.div_ceil(BS as u64));
    put32(&mut d, 40, i.nlink);
    put32(&mut d, 44, 1000);
    put32(&mut d, 48, 1000);
    put32(&mut d, 52, i.mode);
    for (k, t) in [(56usize, T0 + 30), (64, T0 + 20), (72, T0 + 10), (80, T0)] {
        put32(&mut d, k, t + i.number);
        put32(&mut d, k + 4, 250_000_000);
    }
    d[224..224 + i.root.len()].copy_from_slice(&i.root);
    if let Some(t) = &i.inline {
        d[256..256 + t.len()].copy_from_slice(t);
    }
    d
}

impl Img {
    /// Writes fileset inode `i` into the extent at `ext_addr` (32 inodes from
    /// `first`).
    fn inode(&mut self, first: u32, i: Ino) {
        let off = i.ext_addr as usize * BS + (i.number - first) as usize * 512;
        let d = dinode(&i);
        self.b[off..off + 512].copy_from_slice(&d);
    }
}

pub fn file(number: u32, ext: usize, size: u64, xads: &[(u64, u32, u64)], nlink: u32) -> Ino {
    Ino {
        fileset: 16,
        number,
        ext_addr: ext as u64,
        size,
        nlink,
        mode: MODE_REG,
        root: xtroot_leaf(xads),
        inline: None,
    }
}

pub fn photo_name(i: usize) -> String {
    if i == 12 {
        "café ü — été.txt".to_string()
    } else {
        format!("photo_{i:02}_from_the_summer_holiday.jpg")
    }
}

/// Builds the standard fixture.
pub fn standard() -> Fixture {
    let mut img = Img {
        b: vec![0u8; TOTAL_BLOCKS * BS],
        alloc: vec![false; TOTAL_BLOCKS],
    };
    let mut files = BTreeMap::new();
    // Reserved area, superblocks, AITs, maps, inode extents 0 and 1.
    img.mark(0, 37);

    // ---- Superblocks.
    let mut sb = vec![0u8; 512];
    sb[..4].copy_from_slice(b"JFS1");
    put32(&mut sb, 4, 1);
    put64(&mut sb, 8, (TOTAL_BLOCKS * BS / 512) as u64);
    put32(&mut sb, 16, BS as u32);
    put16(&mut sb, 20, 12);
    put16(&mut sb, 22, 3);
    put32(&mut sb, 24, 512);
    put16(&mut sb, 28, 9);
    put32(&mut sb, 32, 8192);
    put32(&mut sb, 36, 0x1000_0000 | 0x0020_0000 | 0x100);
    put_pxd(&mut sb, 48, 4, AIT2 as u64);
    put_pxd(&mut sb, 56, 2, 23);
    put32(&mut sb, 88, T0);
    sb[136..152].copy_from_slice(&[
        0x5a, 0x3e, 0x11, 0x22, 0x33, 0x44, 0x45, 0x55, 0x86, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc,
    ]);
    sb[152..159].copy_from_slice(b"TESTJFS");
    img.write(8, &sb);
    img.write(15, &sb);

    // ---- Aggregate inodes (fileset 1): 2 = block map, 16 = fileset inode map.
    for base in [AIT, AIT2] {
        for (n, size, addr, len) in [
            (2u32, 5 * BS as u64, BMAP as u64, 5u32),
            (16, 2 * BS as u64, IMAP as u64, 2),
        ] {
            let i = Ino {
                fileset: 1,
                number: n,
                ext_addr: base as u64,
                size,
                nlink: 1,
                mode: 0o100_000,
                root: xtroot_leaf(&[(0, len, addr)]),
                inline: None,
            };
            let off = base * BS + n as usize * 512;
            let d = dinode(&i);
            img.b[off..off + 512].copy_from_slice(&d);
        }
    }

    // ---- Content.
    let readme = b"JFS readme: hello from the dtroot!\n".to_vec();
    img.write(48, &readme);
    img.mark(48, 1);
    files.insert("/docs/readme.txt".into(), readme.clone());

    let big_len = 6 * BS - 100;
    let big = pattern(6, big_len);
    let runs: [(u64, u32, u64); 3] = [(0, 2, 100), (2, 1, 110), (3, 3, 120)];
    for &(off, len, addr) in &runs {
        let lo = off as usize * BS;
        let hi = (lo + len as usize * BS).min(big_len);
        img.write(addr as usize, &big[lo..hi]);
        img.mark(addr as usize, len as usize);
    }
    let xtp = xtpage_leaf(49, &runs);
    img.write(49, &xtp);
    img.mark(49, 1);
    files.insert("/docs/big.bin".into(), big.clone());

    let old = pattern(21, 5000);
    img.write(130, &old);
    files.insert("ino:21".into(), old);
    let unnamed = pattern(22, 100);
    img.write(135, &unnamed);
    files.insert("ino:22".into(), unnamed);

    // Photos: 13 files in extent 1 (inodes 32..=44), data at blocks 200...
    let mut photo_names = Vec::new();
    let mut photo_entries: Vec<(u32, String)> = Vec::new();
    for k in 0..13usize {
        let name = photo_name(k);
        let data = pattern(100 + k as u8, 700 + k * 13);
        img.write(200 + k, &data);
        img.mark(200 + k, 1);
        files.insert(format!("/photos/{name}"), data.clone());
        photo_entries.push((32 + k as u32, name.clone()));
        photo_names.push(name);
        img.inode(
            32,
            file(
                32 + k as u32,
                EXT1,
                data.len() as u64,
                &[(0, 1, 200 + k as u64)],
                1,
            ),
        );
    }
    let (a, b) = photo_entries.split_at(7);
    let a: Vec<(u32, &str)> = a.iter().map(|(i, n)| (*i, n.as_str())).collect();
    let b: Vec<(u32, &str)> = b.iter().map(|(i, n)| (*i, n.as_str())).collect();
    img.write(60, &dtpage_leaf(60, &a));
    img.write(61, &dtpage_leaf(61, &b));
    img.mark(60, 2);

    // ---- Fileset inodes, extent 0.
    let mut i1 = file(1, EXT0, 0, &[], 1);
    i1.mode = 0;
    img.inode(0, i1);
    img.inode(
        0,
        Ino {
            fileset: 16,
            number: 2,
            ext_addr: EXT0 as u64,
            size: 256,
            nlink: 4,
            mode: MODE_DIR,
            root: dtroot_leaf(2, &[(4, "docs"), (8, "photos")], &[]),
            inline: None,
        },
    );
    img.inode(
        0,
        Ino {
            fileset: 16,
            number: 4,
            ext_addr: EXT0 as u64,
            size: 256,
            nlink: 2,
            mode: MODE_DIR,
            root: dtroot_leaf(
                2,
                &[
                    (5, "readme.txt"),
                    (6, "big.bin"),
                    (7, "link"),
                    (64, "lost_dir"),
                ],
                &[(21, "old.txt")],
            ),
            inline: None,
        },
    );
    img.inode(0, file(5, EXT0, readme.len() as u64, &[(0, 1, 48)], 1));
    let mut big_ino = file(6, EXT0, big_len as u64, &[], 1);
    big_ino.root = xtroot_internal(49);
    img.inode(0, big_ino);
    img.inode(
        0,
        Ino {
            fileset: 16,
            number: 7,
            ext_addr: EXT0 as u64,
            size: 10,
            nlink: 1,
            mode: MODE_LNK,
            root: vec![0u8; 32],
            inline: Some(b"readme.txt".to_vec()),
        },
    );
    img.inode(
        0,
        Ino {
            fileset: 16,
            number: 8,
            ext_addr: EXT0 as u64,
            size: 256,
            nlink: 2,
            mode: MODE_DIR,
            root: dtroot_internal(2, &[(60, ""), (61, "photo_07")]),
            inline: None,
        },
    );
    // Freed inodes with intact trees.
    img.inode(0, file(21, EXT0, 5000, &[(0, 2, 130)], 0));
    img.inode(0, file(22, EXT0, 100, &[(0, 1, 135)], 0));
    img.inode(0, file(23, EXT0, 8192, &[(0, 2, 100)], 0));

    // ---- The dropped inode extent (free blocks 40..=43): inodes 64..=95.
    let rec = pattern(65, 6000);
    img.write(140, &rec);
    files.insert("ino:65".into(), rec.clone());
    let notes = b"# notes\nrecovered from a dropped inode extent\n".to_vec();
    img.write(142, &notes);
    files.insert("ino:66".into(), notes.clone());
    let stray = pattern(70, 77);
    img.write(143, &stray);
    files.insert("ino:70".into(), stray.clone());
    img.inode(
        64,
        Ino {
            fileset: 16,
            number: 64,
            ext_addr: LOST_EXT as u64,
            size: 256,
            nlink: 2,
            mode: MODE_DIR,
            root: dtroot_leaf(4, &[(65, "recovered.txt"), (66, "notes.md")], &[]),
            inline: None,
        },
    );
    img.inode(64, file(65, LOST_EXT, rec.len() as u64, &[(0, 2, 140)], 1));
    img.inode(
        64,
        file(66, LOST_EXT, notes.len() as u64, &[(0, 1, 142)], 1),
    );
    img.inode(
        64,
        file(70, LOST_EXT, stray.len() as u64, &[(0, 1, 143)], 1),
    );
    img.write(
        ORPHAN_PAGE,
        &dtpage_leaf(ORPHAN_PAGE as u64, &[(70, "stray.dat")]),
    );

    // ---- Inode map: control page + IAG 0.
    {
        let c = img.blk(IMAP);
        put32(c, 0, u32::MAX);
        put32(c, 4, 1);
        put32(c, 8, 64);
    }
    {
        let g = img.blk(IMAP + 1);
        put32(g, 8, 0);
        let mut w0 = 0u32;
        for i in [0u32, 1, 2, 3, 4, 5, 6, 7, 8] {
            w0 |= 0x8000_0000 >> i;
        }
        let mut w1 = 0u32;
        for i in 0..13u32 {
            w1 |= 0x8000_0000 >> i;
        }
        put32(g, 2560, w0);
        put32(g, 2564, w1);
        put32(g, 2048, w0);
        put32(g, 2052, w1);
        put_pxd(g, 3072, 4, EXT0 as u64);
        put_pxd(g, 3080, 4, EXT1 as u64);
    }

    // ---- Block map: control page, L2/L1/L0 pages, dmap 0 (page 4).
    let alloc = img.alloc.clone();
    {
        let d = img.blk(BMAP + 4);
        put32(d, 0, TOTAL_BLOCKS as u32);
        put32(d, 4, alloc.iter().filter(|a| !**a).count() as u32);
        put64(d, 8, 0);
        for w in 0..256usize {
            let mut v = 0u32;
            for j in 0..32usize {
                let b = w * 32 + j;
                if b >= TOTAL_BLOCKS || alloc[b] {
                    v |= 0x8000_0000 >> j;
                }
            }
            put32(d, 2048 + 4 * w, v);
            put32(d, 3072 + 4 * w, v);
        }
    }
    Fixture {
        image: img.b,
        files,
        photo_names,
    }
}
