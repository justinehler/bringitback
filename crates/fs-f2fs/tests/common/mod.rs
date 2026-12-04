//! Synthetic F2FS image builder.
//!
//! Lays out a small but structurally faithful volume: two superblocks, two checkpoint
//! segments, double-copy SIT and NAT areas switched by the checkpoints' version
//! bitmaps, SSA, and a main area with node and data segments. Every metadata update
//! is copy-on-write (new node / dentry blocks, NAT and SIT written to the alternate
//! copy on each checkpoint), as on a real volume, so an older checkpoint still
//! describes its own tree.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};

use fs_f2fs::crc::{checksum, dentry_hash, F2FS_MAGIC};
use fs_f2fs::dir::{Layout, DIR_ENTRY_SIZE, SLOT_LEN};

pub const BS: usize = 4096;
pub const BPS: u32 = 512;
pub const SEG0: u32 = 512;
pub const CP_ADDR: u32 = SEG0;
pub const SIT_ADDR: u32 = CP_ADDR + 2 * BPS;
pub const NAT_ADDR: u32 = SIT_ADDR + 2 * BPS;
pub const SSA_ADDR: u32 = NAT_ADDR + 2 * BPS;
pub const MAIN_ADDR: u32 = SSA_ADDR + BPS;
pub const MAIN_SEGS: u32 = 6;
pub const BLOCKS: u32 = MAIN_ADDR + MAIN_SEGS * BPS;
pub const ROOT: u32 = 3;
/// Segment types written to the SIT.
pub const NODE_SEGS: [u32; 2] = [0, 3];
pub const MAX_INLINE: usize = 4 * (923 - 1);

pub const S_IFDIR: u16 = 0o040_755;
pub const S_IFREG: u16 = 0o100_644;
pub const S_IFLNK: u16 = 0o120_777;

#[derive(Clone, Debug)]
pub struct D {
    pub name: &'static str,
    pub ino: u32,
    pub ftype: u8,
    pub live: bool,
}

pub fn d(name: &'static str, ino: u32, ftype: u8) -> D {
    D {
        name,
        ino,
        ftype,
        live: true,
    }
}

pub fn dead(name: &'static str, ino: u32, ftype: u8) -> D {
    D {
        name,
        ino,
        ftype,
        live: false,
    }
}

#[derive(Clone, Debug, Default)]
pub struct InodeSpec {
    pub mode: u16,
    pub size: u64,
    pub name: &'static str,
    pub pino: u32,
    pub links: u32,
    pub generation: u32,
    pub mtime: u64,
    pub inline_data: Option<Vec<u8>>,
    pub inline_dentries: Option<Vec<D>>,
    pub addrs: Vec<(usize, u32)>,
    pub nids: [u32; 5],
}

pub fn write_dentries(area: &mut [u8], l: &Layout, entries: &[D], dots: Option<(u32, u32)>) {
    let mut slot = 0usize;
    let mut put = |area: &mut [u8], name: &[u8], ino: u32, ft: u8, live: bool| {
        let off = l.dentries + slot * DIR_ENTRY_SIZE;
        area[off..off + 4].copy_from_slice(&dentry_hash(name).to_le_bytes());
        area[off + 4..off + 8].copy_from_slice(&ino.to_le_bytes());
        area[off + 8..off + 10].copy_from_slice(&(name.len() as u16).to_le_bytes());
        area[off + 10] = ft;
        let n = l.names + slot * SLOT_LEN;
        area[n..n + name.len()].copy_from_slice(name);
        let slots = name.len().div_ceil(SLOT_LEN).max(1);
        if live {
            for s in slot..slot + slots {
                area[l.bitmap + s / 8] |= 1 << (s % 8);
            }
        }
        slot += slots;
    };
    if let Some((me, parent)) = dots {
        put(area, b".", me, 2, true);
        put(area, b"..", parent, 2, true);
    }
    for e in entries {
        put(area, e.name.as_bytes(), e.ino, e.ftype, e.live);
    }
}

#[derive(Debug)]
pub struct Builder {
    pub img: Vec<u8>,
    /// nid → (ino, block address).
    pub nat: BTreeMap<u32, (u32, u32)>,
    pub valid: BTreeSet<u32>,
    pub next_node: BTreeMap<u32, u32>,
    pub next_data: u32,
    pub ver: u64,
    nat_bit: bool,
    sit_bit: bool,
    commits: u32,
}

#[derive(Debug, Default, Clone)]
pub struct Commit {
    pub compact: bool,
    pub journal_nids: Vec<u32>,
    pub orphans: Vec<u32>,
}

impl Builder {
    pub fn new() -> Self {
        let mut b = Self {
            img: vec![0u8; BLOCKS as usize * BS],
            nat: BTreeMap::new(),
            valid: BTreeSet::new(),
            next_node: BTreeMap::from([(0, MAIN_ADDR), (3, MAIN_ADDR + 3 * BPS)]),
            next_data: MAIN_ADDR + BPS,
            ver: 0,
            nat_bit: false,
            sit_bit: false,
            commits: 0,
        };
        b.write_sb();
        b
    }

    fn write_sb(&mut self) {
        let mut s = vec![0u8; 3072];
        let w32 = |s: &mut Vec<u8>, o: usize, v: u32| s[o..o + 4].copy_from_slice(&v.to_le_bytes());
        w32(&mut s, 0, F2FS_MAGIC);
        s[4..6].copy_from_slice(&1u16.to_le_bytes());
        s[6..8].copy_from_slice(&15u16.to_le_bytes());
        w32(&mut s, 8, 9);
        w32(&mut s, 12, 3);
        w32(&mut s, 16, 12);
        w32(&mut s, 20, 9);
        w32(&mut s, 24, 1);
        w32(&mut s, 28, 1);
        w32(&mut s, 32, 3068);
        s[36..44].copy_from_slice(&u64::from(BLOCKS).to_le_bytes());
        w32(&mut s, 44, 13);
        w32(&mut s, 48, 13);
        w32(&mut s, 52, 2);
        w32(&mut s, 56, 2);
        w32(&mut s, 60, 2);
        w32(&mut s, 64, 1);
        w32(&mut s, 68, MAIN_SEGS);
        w32(&mut s, 72, SEG0);
        w32(&mut s, 76, CP_ADDR);
        w32(&mut s, 80, SIT_ADDR);
        w32(&mut s, 84, NAT_ADDR);
        w32(&mut s, 88, SSA_ADDR);
        w32(&mut s, 92, MAIN_ADDR);
        w32(&mut s, 96, ROOT);
        w32(&mut s, 100, 1);
        w32(&mut s, 104, 2);
        s[108..124].copy_from_slice(b"BringItBackF2FS!");
        for (i, c) in "bibf2fs".encode_utf16().enumerate() {
            s[124 + 2 * i..126 + 2 * i].copy_from_slice(&c.to_le_bytes());
        }
        s[1668..1668 + 12].copy_from_slice(b"6.1.0-test  ");
        w32(&mut s, 2180, 0x0800); // SB_CHKSUM
        let crc = checksum(&s[..3068]);
        w32(&mut s, 3068, crc);
        for blk in 0..2 {
            let o = blk * BS + 1024;
            self.img[o..o + 3072].copy_from_slice(&s);
        }
    }

    pub fn block_mut(&mut self, addr: u32) -> &mut [u8] {
        let o = addr as usize * BS;
        &mut self.img[o..o + BS]
    }

    pub fn block(&self, addr: u32) -> &[u8] {
        let o = addr as usize * BS;
        &self.img[o..o + BS]
    }

    /// Writes `bytes` into fresh data blocks (or at `at`), returns their addresses.
    pub fn data(&mut self, bytes: &[u8]) -> Vec<u32> {
        let mut out = Vec::new();
        for chunk in bytes.chunks(BS) {
            let a = self.next_data;
            self.next_data += 1;
            self.block_mut(a)[..chunk.len()].copy_from_slice(chunk);
            self.valid.insert(a);
            out.push(a);
        }
        out
    }

    /// Overwrites block `addr` with `bytes` and marks it valid (block reuse).
    pub fn data_at(&mut self, addr: u32, bytes: &[u8]) {
        let b = self.block_mut(addr);
        b.fill(0);
        b[..bytes.len()].copy_from_slice(bytes);
        self.valid.insert(addr);
    }

    pub fn free(&mut self, addr: u32) {
        self.valid.remove(&addr);
    }

    fn alloc_node(&mut self, seg: u32) -> u32 {
        let n = self.next_node.get_mut(&seg).unwrap();
        let a = *n;
        *n += 1;
        a
    }

    /// Writes a node block (copy-on-write); `in_nat` updates the NAT.
    pub fn node(
        &mut self,
        seg: u32,
        nid: u32,
        ino: u32,
        ofs: u32,
        body: &[u8],
        in_nat: bool,
    ) -> u32 {
        let a = self.alloc_node(seg);
        let ver = self.ver;
        let b = self.block_mut(a);
        b[..body.len().min(4072)].copy_from_slice(&body[..body.len().min(4072)]);
        b[4072..4076].copy_from_slice(&nid.to_le_bytes());
        b[4076..4080].copy_from_slice(&ino.to_le_bytes());
        b[4080..4084].copy_from_slice(&(ofs << 3).to_le_bytes());
        b[4084..4092].copy_from_slice(&ver.to_le_bytes());
        if in_nat {
            if let Some((_, old)) = self.nat.insert(nid, (ino, a)) {
                self.valid.remove(&old);
            }
            self.valid.insert(a);
        }
        a
    }

    pub fn inode_body(spec: &InodeSpec) -> Vec<u8> {
        let mut b = vec![0u8; 4072];
        b[0..2].copy_from_slice(&spec.mode.to_le_bytes());
        let mut inline = 0u8;
        b[12..16].copy_from_slice(&spec.links.max(1).to_le_bytes());
        b[16..24].copy_from_slice(&spec.size.to_le_bytes());
        b[24..32].copy_from_slice(&(spec.size.div_ceil(512)).to_le_bytes());
        for off in [32, 40, 48] {
            b[off..off + 8].copy_from_slice(&spec.mtime.to_le_bytes());
        }
        b[56..60].copy_from_slice(&500_000_000u32.to_le_bytes());
        b[64..68].copy_from_slice(&123_000_000u32.to_le_bytes());
        b[68..72].copy_from_slice(&spec.generation.to_le_bytes());
        b[84..88].copy_from_slice(&spec.pino.to_le_bytes());
        b[88..92].copy_from_slice(&(spec.name.len() as u32).to_le_bytes());
        b[92..92 + spec.name.len()].copy_from_slice(spec.name.as_bytes());
        if let Some(data) = &spec.inline_data {
            inline |= 0x02 | 0x08;
            b[364..364 + data.len()].copy_from_slice(data);
        }
        if let Some(ents) = &spec.inline_dentries {
            inline |= 0x04;
            let l = Layout::inline(MAX_INLINE);
            write_dentries(&mut b[364..364 + MAX_INLINE], &l, ents, None);
        }
        b[3] = inline;
        for &(i, a) in &spec.addrs {
            b[360 + 4 * i..364 + 4 * i].copy_from_slice(&a.to_le_bytes());
        }
        for (k, n) in spec.nids.iter().enumerate() {
            let o = 360 + 923 * 4 + 4 * k;
            b[o..o + 4].copy_from_slice(&n.to_le_bytes());
        }
        b
    }

    pub fn inode(&mut self, ino: u32, spec: &InodeSpec) -> u32 {
        let body = Self::inode_body(spec);
        self.node(0, ino, ino, 0, &body, true)
    }

    /// A direct node holding `addrs` at the given slots.
    pub fn direct(&mut self, nid: u32, ino: u32, ofs: u32, addrs: &[(usize, u32)]) -> u32 {
        let mut b = vec![0u8; 4072];
        for &(i, a) in addrs {
            b[4 * i..4 * i + 4].copy_from_slice(&a.to_le_bytes());
        }
        self.node(0, nid, ino, ofs, &b, true)
    }

    /// A dentry block (with `.` / `..`).
    pub fn dentry_block(&mut self, me: u32, parent: u32, entries: &[D]) -> u32 {
        let mut b = vec![0u8; BS];
        write_dentries(&mut b, &Layout::BLOCK, entries, Some((me, parent)));
        self.data(&b)[0]
    }

    pub fn nat_free(&mut self, nid: u32) {
        if let Some(e) = self.nat.get_mut(&nid) {
            self.valid.remove(&e.1);
            e.1 = 0;
        }
    }

    pub fn commit(&mut self, c: &Commit) {
        self.ver += 1;
        let pack = if self.commits & 1 == 0 { 1 } else { 2 };
        if self.commits > 0 {
            self.nat_bit = !self.nat_bit;
            self.sit_bit = !self.sit_bit;
        }
        self.commits += 1;
        // NAT block 0.
        let mut nat = vec![0u8; BS];
        for (&nid, &(ino, addr)) in &self.nat {
            let o = nid as usize * 9;
            let addr = if c.journal_nids.contains(&nid) {
                0
            } else {
                addr
            };
            nat[o] = 0;
            nat[o + 1..o + 5].copy_from_slice(&ino.to_le_bytes());
            nat[o + 5..o + 9].copy_from_slice(&addr.to_le_bytes());
        }
        let nat_addr = NAT_ADDR + if self.nat_bit { BPS } else { 0 };
        self.block_mut(nat_addr).copy_from_slice(&nat);
        // SIT block 0.
        let mut sit = vec![0u8; BS];
        for seg in 0..MAIN_SEGS {
            let o = seg as usize * 74;
            let start = MAIN_ADDR + seg * BPS;
            let mut count = 0u16;
            for i in 0..BPS {
                if self.valid.contains(&(start + i)) {
                    sit[o + 2 + (i / 8) as usize] |= 0x80 >> (i % 8);
                    count += 1;
                }
            }
            let ty: u16 = if NODE_SEGS.contains(&seg) { 4 } else { 1 };
            sit[o..o + 2].copy_from_slice(&(count | (ty << 10)).to_le_bytes());
        }
        let sit_addr = SIT_ADDR + if self.sit_bit { BPS } else { 0 };
        self.block_mut(sit_addr).copy_from_slice(&sit);
        // SSA: mark node segments.
        for seg in NODE_SEGS {
            self.block_mut(SSA_ADDR + seg)[4091] = 1;
        }
        // Checkpoint pack.
        let start = CP_ADDR + if pack == 2 { BPS } else { 0 };
        let n_orphan = u32::from(!c.orphans.is_empty());
        let n_sum = if c.compact { 1 } else { 3 };
        let total = 1 + n_orphan + n_sum + 1;
        let mut h = vec![0u8; BS];
        h[0..8].copy_from_slice(&self.ver.to_le_bytes());
        h[8..16].copy_from_slice(&u64::from(MAIN_SEGS * BPS).to_le_bytes());
        h[16..24].copy_from_slice(&(self.valid.len() as u64).to_le_bytes());
        h[36..40].copy_from_slice(&0u32.to_le_bytes());
        h[84..88].copy_from_slice(&1u32.to_le_bytes());
        let mut flags = 0x1u32;
        if c.compact {
            flags |= 0x4;
        }
        if n_orphan > 0 {
            flags |= 0x2;
        }
        h[132..136].copy_from_slice(&flags.to_le_bytes());
        h[136..140].copy_from_slice(&total.to_le_bytes());
        h[140..144].copy_from_slice(&(1 + n_orphan).to_le_bytes());
        h[148..152].copy_from_slice(&(self.nat.len() as u32).to_le_bytes());
        h[156..160].copy_from_slice(&64u32.to_le_bytes());
        h[160..164].copy_from_slice(&64u32.to_le_bytes());
        h[164..168].copy_from_slice(&4092u32.to_le_bytes());
        if self.sit_bit {
            h[192] = 0x80;
        }
        if self.nat_bit {
            h[192 + 64] = 0x80;
        }
        let crc = checksum(&h[..4092]);
        h[4092..4096].copy_from_slice(&crc.to_le_bytes());
        for i in 0..BPS.min(total + 4) {
            self.block_mut(start + i).fill(0);
        }
        self.block_mut(start).copy_from_slice(&h);
        self.block_mut(start + total - 1).copy_from_slice(&h);
        if n_orphan > 0 {
            let ob = self.block_mut(start + 1);
            for (k, ino) in c.orphans.iter().enumerate() {
                ob[4 * k..4 * k + 4].copy_from_slice(&ino.to_le_bytes());
            }
            ob[4088..4092].copy_from_slice(&(c.orphans.len() as u32).to_le_bytes());
        }
        let mut journal = vec![0u8; 507];
        journal[0..2].copy_from_slice(&(c.journal_nids.len() as u16).to_le_bytes());
        for (k, nid) in c.journal_nids.iter().enumerate() {
            let (ino, addr) = self.nat[nid];
            let o = 2 + k * 13;
            journal[o..o + 4].copy_from_slice(&nid.to_le_bytes());
            journal[o + 5..o + 9].copy_from_slice(&ino.to_le_bytes());
            journal[o + 9..o + 13].copy_from_slice(&addr.to_le_bytes());
        }
        let sum = start + 1 + n_orphan;
        if c.compact {
            self.block_mut(sum)[..507].copy_from_slice(&journal);
        } else {
            self.block_mut(sum)[3584..3584 + 507].copy_from_slice(&journal);
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.img
    }
}

pub const T0: u64 = 1_704_164_645; // 2024-01-02T03:04:05Z

pub struct Fixture {
    pub image: Vec<u8>,
    /// Live files: path → content.
    pub live: Vec<(&'static str, Vec<u8>)>,
    /// Addresses of interest.
    pub gone_blocks: Vec<u32>,
}

pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// The standard two-checkpoint fixture (see the driver tests for the expected view).
pub fn standard() -> Fixture {
    let mut b = Builder::new();
    let spec = |mode, size, name, pino| InodeSpec {
        mode,
        size,
        name,
        pino,
        links: 1,
        generation: 7,
        mtime: T0,
        ..InodeSpec::default()
    };
    // --- state at checkpoint 1 ---
    let hello = b"Hello, F2FS!\n".to_vec();
    b.inode(
        4,
        &InodeSpec {
            inline_data: Some(hello.clone()),
            ..spec(S_IFREG, hello.len() as u64, "hello.txt", ROOT)
        },
    );
    let notes = pattern(10_000, 1);
    let na = b.data(&notes);
    b.inode(
        6,
        &InodeSpec {
            addrs: na.iter().copied().enumerate().collect(),
            ..spec(S_IFREG, notes.len() as u64, "notes.txt", 5)
        },
    );
    let la = b.data(b"notes.txt");
    b.inode(
        7,
        &InodeSpec {
            addrs: vec![(0, la[0])],
            ..spec(S_IFLNK, 9, "link", 5)
        },
    );
    // Sparse big file: block 0 in the inode, 925 via a direct node, 2960 via
    // indirect → direct.
    let d0 = b.data(&pattern(BS, 10))[0];
    let d1 = b.data(&pattern(BS, 11))[0];
    let d2 = b.data(&pattern(BS, 12))[0];
    b.direct(100, 8, 1, &[(925 - 923, d1)]);
    b.direct(102, 8, 4, &[(1, d2)]);
    let mut ind = vec![0u8; 4072];
    ind[0..4].copy_from_slice(&102u32.to_le_bytes());
    b.node(0, 101, 8, 3, &ind, true);
    b.inode(
        8,
        &InodeSpec {
            addrs: vec![(0, d0)],
            nids: [100, 0, 101, 0, 0],
            ..spec(S_IFREG, 3000 * BS as u64, "big.bin", ROOT)
        },
    );
    let gone = pattern(6000, 20);
    let ga = b.data(&gone);
    b.inode(
        9,
        &InodeSpec {
            addrs: ga.iter().copied().enumerate().collect(),
            ..spec(S_IFREG, gone.len() as u64, "gone.txt", 5)
        },
    );
    let old = pattern(5000, 30);
    let oa = b.data(&old);
    b.inode(
        10,
        &InodeSpec {
            addrs: oa.iter().copied().enumerate().collect(),
            ..spec(S_IFREG, old.len() as u64, "old.txt", ROOT)
        },
    );
    b.inode(
        13,
        &InodeSpec {
            inline_data: Some(b"inner".to_vec()),
            ..spec(S_IFREG, 5, "inner.txt", 12)
        },
    );
    b.inode(
        12,
        &InodeSpec {
            inline_dentries: Some(vec![d("inner.txt", 13, 1)]),
            ..spec(S_IFDIR, 0, "sub", 5)
        },
    );
    let docs_v1 = vec![
        d("notes.txt", 6, 1),
        d("link", 7, 7),
        d("gone.txt", 9, 1),
        d("sub", 12, 2),
    ];
    b.inode(
        5,
        &InodeSpec {
            inline_dentries: Some(docs_v1),
            ..spec(S_IFDIR, 0, "docs", ROOT)
        },
    );
    let root_v1 = vec![
        d("hello.txt", 4, 1),
        d("docs", 5, 2),
        d("big.bin", 8, 1),
        d("old.txt", 10, 1),
    ];
    let r1 = b.dentry_block(ROOT, ROOT, &root_v1);
    b.inode(
        ROOT,
        &InodeSpec {
            addrs: vec![(0, r1)],
            ..spec(S_IFDIR, BS as u64, "", ROOT)
        },
    );
    b.commit(&Commit::default());

    // --- changes, then checkpoint 2 ---
    // rm old.txt
    for a in &oa {
        b.free(*a);
    }
    b.nat_free(10);
    // rm gone.txt, rm -r sub
    for a in &ga {
        b.free(*a);
    }
    b.nat_free(9);
    b.nat_free(13);
    b.nat_free(12);
    b.inode(
        5,
        &InodeSpec {
            inline_dentries: Some(vec![
                d("notes.txt", 6, 1),
                d("link", 7, 7),
                dead("gone.txt", 9, 1),
                dead("sub", 12, 2),
            ]),
            ..spec(S_IFDIR, 0, "docs", ROOT)
        },
    );
    // new.txt reuses gone.txt's second block; its NAT entry only in the journal.
    let newc = b"new file contents".to_vec();
    b.data_at(ga[1], &newc);
    b.inode(
        11,
        &InodeSpec {
            addrs: vec![(0, ga[1])],
            ..spec(S_IFREG, newc.len() as u64, "new.txt", ROOT)
        },
    );
    let r2 = b.dentry_block(
        ROOT,
        ROOT,
        &[
            d("hello.txt", 4, 1),
            d("docs", 5, 2),
            d("big.bin", 8, 1),
            dead("old.txt", 10, 1),
            d("new.txt", 11, 1),
        ],
    );
    b.free(r1);
    b.inode(
        ROOT,
        &InodeSpec {
            addrs: vec![(0, r2)],
            ..spec(S_IFDIR, BS as u64, "", ROOT)
        },
    );
    // Open-unlinked temp file on the orphan list.
    let tmp = b.data(b"temporary data");
    b.inode(
        21,
        &InodeSpec {
            addrs: vec![(0, tmp[0])],
            ..spec(S_IFREG, 14, "tmpfile", ROOT)
        },
    );
    // Allocated but unreachable inode whose parent is gone.
    let lost = b.data(b"lost and found");
    b.inode(
        22,
        &InodeSpec {
            addrs: vec![(0, lost[0])],
            ..spec(S_IFREG, 14, "lost.dat", 999)
        },
    );
    // A stale inode block in a free node segment, never in any NAT.
    let swept = b.data(b"swept from a node segment");
    let body = Builder::inode_body(&InodeSpec {
        addrs: vec![(0, swept[0])],
        ..spec(S_IFREG, 25, "swept.txt", 5)
    });
    b.node(3, 20, 20, 0, &body, false);
    b.free(swept[0]);
    b.commit(&Commit {
        compact: true,
        journal_nids: vec![11],
        orphans: vec![21],
    });

    Fixture {
        image: b.finish(),
        live: vec![
            ("/hello.txt", hello),
            ("/docs/notes.txt", notes),
            ("/new.txt", newc),
        ],
        gone_blocks: ga,
    }
}
