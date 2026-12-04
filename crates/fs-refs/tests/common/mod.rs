//! Synthetic ReFS 1.x / 3.x image builder following the layouts documented in
//! `fs_refs` (boot sector, superblock, two checkpoints, `MSB+` trees, object table,
//! directory and file rows, allocator).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;

use fs_refs::meta::checksum_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ver {
    V1,
    V3,
}

#[derive(Debug, Clone, Copy)]
pub struct G {
    pub v3: bool,
    pub sector: u64,
    pub spc: u64,
    pub cluster: u64,
    pub mblock: u64,
    pub unit: u64,
    pub header: usize,
    pub refs: usize,
    pub cksum: u8,
}

impl G {
    pub fn new(v: Ver) -> Self {
        match v {
            Ver::V3 => G {
                v3: true,
                sector: 512,
                spc: 8,
                cluster: 4096,
                mblock: 16384,
                unit: 4096,
                header: 80,
                refs: 4,
                cksum: 2,
            },
            Ver::V1 => G {
                v3: false,
                sector: 512,
                spc: 128,
                cluster: 65536,
                mblock: 16384,
                unit: 16384,
                header: 48,
                refs: 1,
                cksum: 1,
            },
        }
    }
    pub fn ref_len(&self) -> usize {
        self.refs * 8 + 16
    }
}

pub const SIZE: u64 = 16 << 20;
pub const T_FT: u64 = 133_486_382_451_230_000; // 2024-01-02T03:04:05.123Z
pub const T_MS: i64 = 1_704_164_645_123;

pub fn row(key: &[u8], value: &[u8], flags: u16) -> Vec<u8> {
    let size = (16 + key.len() + value.len()).div_ceil(8) * 8;
    let mut r = vec![0u8; size];
    r[0..4].copy_from_slice(&(size as u32).to_le_bytes());
    r[4..6].copy_from_slice(&16u16.to_le_bytes());
    r[6..8].copy_from_slice(&(key.len() as u16).to_le_bytes());
    r[8..10].copy_from_slice(&flags.to_le_bytes());
    r[10..12].copy_from_slice(&((16 + key.len()) as u16).to_le_bytes());
    r[12..16].copy_from_slice(&(value.len() as u32).to_le_bytes());
    r[16..16 + key.len()].copy_from_slice(key);
    r[16 + key.len()..16 + key.len() + value.len()].copy_from_slice(value);
    r
}

/// A node: `live` rows are indexed, `slack` rows only sit in the data area.
pub fn node(live: &[(Vec<u8>, Vec<u8>)], slack: &[(Vec<u8>, Vec<u8>)], level: u8) -> Vec<u8> {
    let mut data = Vec::new();
    let mut index = Vec::new();
    // Interleave: slack rows first so live rows follow them in the data area.
    for (k, v) in slack {
        data.extend(row(k, v, 0));
    }
    for (k, v) in live {
        index.push(32 + data.len() as u32);
        data.extend(row(k, v, 0));
    }
    let mut n = vec![0u8; 4 + 32];
    let ds = 32u32;
    let de = 32 + data.len() as u32;
    n[4..8].copy_from_slice(&ds.to_le_bytes());
    n[8..12].copy_from_slice(&de.to_le_bytes());
    n[16] = level;
    n[17] = if level > 0 { 3 } else { 2 };
    n[20..24].copy_from_slice(&de.to_le_bytes());
    n[24..28].copy_from_slice(&(index.len() as u32).to_le_bytes());
    n[28..32].copy_from_slice(&(de + 4 * index.len() as u32).to_le_bytes());
    n.extend(data);
    for i in index {
        n.extend_from_slice(&i.to_le_bytes());
    }
    n
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn name_key(etype: u16, name: &str) -> Vec<u8> {
    let mut k = 0x30u16.to_le_bytes().to_vec();
    k.extend_from_slice(&etype.to_le_bytes());
    k.extend(utf16(name));
    k
}

fn times(v: &mut Vec<u8>) {
    for _ in 0..4 {
        v.extend_from_slice(&T_FT.to_le_bytes());
    }
}

pub fn dir_row(name: &str, oid: u64) -> (Vec<u8>, Vec<u8>) {
    let mut v = oid.to_le_bytes().to_vec();
    v.extend_from_slice(&[0u8; 8]);
    times(&mut v);
    v.extend_from_slice(&0x10u32.to_le_bytes());
    v.extend_from_slice(&[0u8; 4]);
    (name_key(2, name), v)
}

pub enum Content {
    Resident(Vec<u8>),
    /// (vcn, lcn or None for sparse, count)
    Runs(Vec<(u64, Option<u64>, u64)>),
}

pub fn file_row(name: &str, file_id: u64, size: u64, c: &Content) -> (Vec<u8>, Vec<u8>) {
    let mut v = Vec::new();
    times(&mut v);
    v.extend_from_slice(&0x20u32.to_le_bytes());
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&file_id.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    let mut data = size.to_le_bytes().to_vec();
    data.extend_from_slice(&size.to_le_bytes());
    match c {
        Content::Resident(d) => {
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&1u32.to_le_bytes());
            data.extend_from_slice(d);
        }
        Content::Runs(runs) => {
            data.extend_from_slice(&(runs.len() as u32).to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
            for &(vcn, lcn, count) in runs {
                data.extend_from_slice(&vcn.to_le_bytes());
                data.extend_from_slice(&lcn.unwrap_or(u64::MAX).to_le_bytes());
                data.extend_from_slice(&count.to_le_bytes());
            }
        }
    }
    let mut akey = 0x80u32.to_le_bytes().to_vec();
    akey.extend_from_slice(&0u16.to_le_bytes());
    // A second, unrelated attribute row precedes $DATA.
    let si = (0x10u32.to_le_bytes().to_vec(), vec![1u8; 16]);
    v.extend(node(&[si, (akey, data)], &[], 0));
    (name_key(1, name), v)
}

pub struct B {
    pub g: G,
    pub img: Vec<u8>,
    pub next_meta: u64,
    pub next_cluster: u64,
    /// Allocated clusters.
    pub used: BTreeSet<u64>,
    pub seq: u64,
}

pub struct Ref(pub Vec<u8>);

impl B {
    pub fn new(v: Ver) -> Self {
        let g = G::new(v);
        let mut b = Self {
            g,
            img: vec![0u8; SIZE as usize],
            next_meta: 40 * (g.mblock / g.unit),
            next_cluster: (8 << 20) / g.cluster,
            used: BTreeSet::new(),
            seq: 1,
        };
        // Boot area and superblock.
        for c in 0..=(31 * g.unit + g.mblock) / g.cluster {
            b.used.insert(c);
        }
        b
    }

    fn mark_meta(&mut self, block: u64) {
        let start = block * self.g.unit / self.g.cluster;
        let end = (block * self.g.unit + self.g.mblock - 1) / self.g.cluster;
        for c in start..=end {
            self.used.insert(c);
        }
    }

    pub fn alloc_meta(&mut self) -> u64 {
        let b = self.next_meta;
        self.next_meta += (self.g.mblock / self.g.unit).max(1);
        b
    }

    pub fn header(&self, sig: &[u8; 4], block: u64, table: u64) -> Vec<u8> {
        let g = self.g;
        let mut h = vec![0u8; g.mblock as usize];
        if g.v3 {
            h[0..4].copy_from_slice(sig);
            h[4..8].copy_from_slice(&2u32.to_le_bytes());
            h[16..24].copy_from_slice(&self.seq.to_le_bytes());
            h[24..32].copy_from_slice(&self.seq.to_le_bytes());
            for i in 0..4 {
                h[32 + 8 * i..40 + 8 * i].copy_from_slice(&(block + i as u64).to_le_bytes());
            }
            h[72..80].copy_from_slice(&table.to_le_bytes());
        } else {
            h[0..8].copy_from_slice(&block.to_le_bytes());
            h[8..16].copy_from_slice(&self.seq.to_le_bytes());
            h[24..32].copy_from_slice(&table.to_le_bytes());
        }
        h
    }

    /// A block reference to `block` whose checksum covers `data`.
    pub fn bref(&self, block: u64, data: &[u8]) -> Vec<u8> {
        let g = self.g;
        let mut r = vec![0u8; g.ref_len()];
        for i in 0..g.refs {
            r[8 * i..8 * i + 8].copy_from_slice(&(block + i as u64).to_le_bytes());
        }
        let info = 8 * g.refs;
        let sum = checksum_bytes(g.cksum, data);
        r[info + 2] = g.cksum;
        r[info + 3] = 8;
        r[info + 4..info + 6].copy_from_slice(&(sum.len() as u16).to_le_bytes());
        r[info + 8..info + 8 + sum.len()].copy_from_slice(&sum);
        r
    }

    pub fn write_meta(&mut self, block: u64, data: &[u8]) {
        let o = (block * self.g.unit) as usize;
        self.img[o..o + data.len()].copy_from_slice(data);
    }

    /// Writes an `MSB+` node for `table` and returns a reference to it.
    pub fn put_node(&mut self, table: u64, body: &[u8], allocated: bool) -> Ref {
        let blk = self.alloc_meta();
        let mut b = self.header(b"MSB+", blk, table);
        let h = self.g.header;
        b[h..h + body.len()].copy_from_slice(body);
        self.write_meta(blk, &b);
        if allocated {
            self.mark_meta(blk);
        }
        Ref(self.bref(blk, &b))
    }

    /// A leaf table.
    pub fn table(
        &mut self,
        table: u64,
        live: &[(Vec<u8>, Vec<u8>)],
        slack: &[(Vec<u8>, Vec<u8>)],
    ) -> Ref {
        let body = node(live, slack, 0);
        self.put_node(table, &body, true)
    }

    /// A two-level table: the rows split over two leaves under an inner root.
    pub fn table2(
        &mut self,
        table: u64,
        live: &[(Vec<u8>, Vec<u8>)],
        slack: &[(Vec<u8>, Vec<u8>)],
    ) -> Ref {
        let mid = live.len() / 2;
        let a = self.table(table, &live[..mid], slack);
        let b = self.table(table, &live[mid..], &[]);
        let inner = node(
            &[(live[0].0.clone(), a.0), (live[mid].0.clone(), b.0)],
            &[],
            1,
        );
        self.put_node(table, &inner, true)
    }

    pub fn object_table(&mut self, objs: &[(u64, &Ref)]) -> Ref {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = objs
            .iter()
            .map(|(oid, r)| {
                let mut k = 0u64.to_le_bytes().to_vec();
                k.extend_from_slice(&oid.to_le_bytes());
                let mut v = r.0.clone();
                v.extend_from_slice(&[0u8; 8]);
                (k, v)
            })
            .collect();
        self.table(2, &rows, &[])
    }

    /// Writes data clusters; returns the first cluster.
    pub fn data(&mut self, bytes: &[u8]) -> u64 {
        let first = self.next_cluster;
        for chunk in bytes.chunks(self.g.cluster as usize) {
            let c = self.next_cluster;
            self.next_cluster += 1;
            let o = (c * self.g.cluster) as usize;
            self.img[o..o + chunk.len()].copy_from_slice(chunk);
            self.used.insert(c);
        }
        first
    }

    pub fn allocator(&mut self) -> Ref {
        let total = SIZE / self.g.cluster;
        let mut bits = vec![0u8; total.div_ceil(8) as usize];
        for &c in &self.used {
            bits[(c / 8) as usize] |= 1 << (c % 8);
        }
        let mut k = 0u64.to_le_bytes().to_vec();
        k.extend_from_slice(&total.to_le_bytes());
        let mut v = 0u32.to_le_bytes().to_vec();
        v.extend_from_slice(&(bits.len() as u32).to_le_bytes());
        v.extend(bits);
        self.table(3, &[(k, v)], &[])
    }

    /// Writes a checkpoint with root references (object table, allocator).
    pub fn checkpoint(&mut self, roots: &[&Ref]) -> u64 {
        let g = self.g;
        let blk = self.alloc_meta();
        self.mark_meta(blk);
        let mut b = self.header(b"CHKP", blk, 0);
        let h = g.header;
        b[h + 4..h + 6].copy_from_slice(&(if g.v3 { 3u16 } else { 1 }).to_le_bytes());
        b[h + 6..h + 8].copy_from_slice(&(if g.v3 { 4u16 } else { 2 }).to_le_bytes());
        let sref = h + 64;
        b[h + 8..h + 12].copy_from_slice(&(sref as u32).to_le_bytes());
        b[h + 12..h + 16].copy_from_slice(&(g.ref_len() as u32).to_le_bytes());
        b[h + 16..h + 24].copy_from_slice(&self.seq.to_le_bytes());
        b[h + 32..h + 36].copy_from_slice(&(roots.len() as u32).to_le_bytes());
        for (i, r) in roots.iter().enumerate() {
            let at = h + 128 + i * g.ref_len();
            b[h + 36 + 4 * i..h + 40 + 4 * i].copy_from_slice(&(at as u32).to_le_bytes());
            b[at..at + r.0.len()].copy_from_slice(&r.0);
        }
        self.seal_self_ref(&mut b, blk, sref);
        self.write_meta(blk, &b);
        blk
    }

    /// Fills in a self reference at `at` whose checksum covers `b` with the checksum
    /// bytes zeroed.
    fn seal_self_ref(&self, b: &mut [u8], blk: u64, at: usize) {
        let r = self.bref(blk, b);
        // Placeholder with the right type/length but zero checksum, then checksum.
        let info = 8 * self.g.refs;
        let mut zeroed = r.clone();
        for x in &mut zeroed[info + 8..] {
            *x = 0;
        }
        b[at..at + zeroed.len()].copy_from_slice(&zeroed);
        let sum = checksum_bytes(self.g.cksum, b);
        b[at + info + 8..at + info + 8 + sum.len()].copy_from_slice(&sum);
    }

    pub fn superblock(&mut self, block: u64, cps: &[u64]) {
        let g = self.g;
        let mut b = self.header(b"SUPB", block, 0);
        let h = g.header;
        b[h..h + 16].copy_from_slice(b"BringItBackReFS!");
        let cp_off = h + 64;
        b[h + 32..h + 36].copy_from_slice(&(cp_off as u32).to_le_bytes());
        b[h + 36..h + 40].copy_from_slice(&(cps.len() as u32).to_le_bytes());
        for (i, c) in cps.iter().enumerate() {
            b[cp_off + 8 * i..cp_off + 8 * i + 8].copy_from_slice(&c.to_le_bytes());
        }
        let sref = h + 128;
        b[h + 40..h + 44].copy_from_slice(&(sref as u32).to_le_bytes());
        b[h + 44..h + 48].copy_from_slice(&(g.ref_len() as u32).to_le_bytes());
        self.seal_self_ref(&mut b, block, sref);
        self.write_meta(block, &b);
    }

    pub fn vbr(&mut self) {
        let g = self.g;
        let mut v = vec![0u8; 512];
        v[3..11].copy_from_slice(b"ReFS\0\0\0\0");
        v[16..20].copy_from_slice(b"FSRS");
        v[20..22].copy_from_slice(&512u16.to_le_bytes());
        v[24..32].copy_from_slice(&(SIZE / g.sector).to_le_bytes());
        v[32..36].copy_from_slice(&(g.sector as u32).to_le_bytes());
        v[36..40].copy_from_slice(&(g.spc as u32).to_le_bytes());
        v[40] = if g.v3 { 3 } else { 1 };
        v[41] = if g.v3 { 4 } else { 2 };
        v[56..64].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
        self.img[..512].copy_from_slice(&v);
        let end = SIZE as usize - 512;
        self.img[end..].copy_from_slice(&v);
    }
}

pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect()
}

pub struct Fixture {
    pub image: Vec<u8>,
    pub g: G,
    pub big: Vec<u8>,
    pub notes: Vec<u8>,
    pub old: Vec<u8>,
    pub gone: Vec<u8>,
    pub gone_first: u64,
}

/// The standard two-checkpoint fixture (see the driver tests).
pub fn standard(v: Ver) -> Fixture {
    let mut b = B::new(v);
    let cs = b.g.cluster as usize;
    // Data.
    let notes = pattern(cs + 100, 1);
    let notes_at = b.data(&notes);
    let old = pattern(cs * 2, 2);
    let old_at = b.data(&old);
    let gone = pattern(cs * 2, 3);
    let gone_at = b.data(&gone);
    let big_a = pattern(2 * cs, 4);
    let big_b = pattern(cs / 2, 5);
    let a_at = b.data(&big_a);
    let b_at = b.data(&big_b);
    let mut big = big_a.clone();
    big.extend(vec![0u8; 3 * cs]);
    big.extend(&big_b);
    let big_runs = Content::Runs(vec![(0, Some(a_at), 2), (2, None, 3), (5, Some(b_at), 1)]);

    let hello = file_row(
        "hello.txt",
        11,
        13,
        &Content::Resident(b"Hello, ReFS!\n".to_vec()),
    );
    let big_row = file_row("big.bin", 12, big.len() as u64, &big_runs);
    let old_row = file_row(
        "old.txt",
        13,
        old.len() as u64,
        &Content::Runs(vec![(0, Some(old_at), 2)]),
    );
    let notes_row = file_row(
        "notes.txt",
        21,
        notes.len() as u64,
        &Content::Runs(vec![(0, Some(notes_at), 2)]),
    );
    let gone_row = file_row(
        "gone.txt",
        22,
        gone.len() as u64,
        &Content::Runs(vec![(0, Some(gone_at), 2)]),
    );
    let inner_row = file_row("inner.txt", 31, 5, &Content::Resident(b"inner".to_vec()));
    let label = {
        let mut k = 0x0510u16.to_le_bytes().to_vec();
        k.extend_from_slice(&[0, 0]);
        (k, utf16("BibReFS"))
    };

    // --- checkpoint 1 ---
    b.seq = 1;
    let sub1 = b.table(0x702, std::slice::from_ref(&inner_row), &[]);
    let docs1 = b.table(
        0x701,
        &[notes_row.clone(), gone_row.clone(), dir_row("sub", 0x702)],
        &[],
    );
    let root1 = b.table(
        0x600,
        &[
            hello.clone(),
            dir_row("docs", 0x701),
            big_row.clone(),
            old_row.clone(),
        ],
        &[],
    );
    let vol1 = b.table(0x500, std::slice::from_ref(&label), &[]);
    let ot1 = b.object_table(&[
        (0x500, &vol1),
        (0x600, &root1),
        (0x701, &docs1),
        (0x702, &sub1),
    ]);
    let alloc1 = b.allocator();
    let cp1 = b.checkpoint(&[&ot1, &alloc1]);

    // --- changes: rm old.txt, rm gone.txt, rm -r sub, new.txt reuses a gone cluster ---
    b.seq = 2;
    b.used.remove(&old_at);
    b.used.remove(&(old_at + 1));
    b.used.remove(&gone_at);
    let new_data = pattern(100, 9);
    let o = ((gone_at + 1) * b.g.cluster) as usize;
    b.img[o..o + cs].fill(0);
    b.img[o..o + 100].copy_from_slice(&new_data);
    let new_row = file_row(
        "new.txt",
        14,
        100,
        &Content::Runs(vec![(0, Some(gone_at + 1), 1)]),
    );
    let docs2 = b.table(
        0x701,
        std::slice::from_ref(&notes_row),
        // A stale copy of the live notes.txt row and the deleted gone.txt row.
        &[notes_row.clone(), gone_row.clone()],
    );
    let root2 = b.table2(
        0x600,
        &[
            hello.clone(),
            dir_row("docs", 0x701),
            big_row.clone(),
            new_row,
        ],
        std::slice::from_ref(&old_row),
    );
    let vol2 = b.table(0x500, &[label], &[]);
    let ot2 = b.object_table(&[(0x500, &vol2), (0x600, &root2), (0x701, &docs2)]);
    // An orphaned docs node in free space (alone in its cluster).
    let swept = file_row("swept.txt", 23, 5, &Content::Resident(b"swept".to_vec()));
    let body = node(&[swept], &[], 0);
    let per_cluster = (b.g.cluster / b.g.unit).max(1);
    b.next_meta = b.next_meta.div_ceil(per_cluster) * per_cluster;
    let _ = b.put_node(0x701, &body, false);
    b.next_meta = b.next_meta.div_ceil(per_cluster) * per_cluster;
    let alloc2 = b.allocator();
    let cp2 = b.checkpoint(&[&ot2, &alloc2]);

    // Superblocks: primary and two backups at the end.
    let per = b.g.mblock / b.g.unit;
    let units = SIZE / b.g.unit;
    for blk in [30, units - 2 * per, units - 3 * per] {
        b.superblock(blk, &[cp1, cp2]);
    }
    b.vbr();
    let g = b.g;
    Fixture {
        image: b.img,
        g,
        big,
        notes,
        old,
        gone,
        gone_first: gone_at,
    }
}
