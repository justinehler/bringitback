//! A small, self-contained HFS+ / HFSX image builder for tests.
//!
//! It lays out a volume header (and alternate), allocation file (MSB-first bitmap),
//! extents overflow, catalog and attributes B-trees (with index nodes when needed),
//! optional journal (info block, header, checksummed block lists) and file data, and
//! can leave deleted records behind in leaf slack, in freed catalog nodes and in
//! journal transactions.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity
)]

pub const BS: u32 = 4096;
pub const NODE: usize = 4096;
/// 2001-01-01 in HFS seconds.
pub const T0: u32 = 3_061_152_000;
pub const UF_COMPRESSED: u8 = 0x20;
pub const PRIVATE_DIR: &str = "\0\0\0\0HFS+ Private Data";
const JHDR: u32 = 512;
const BLHDR: u32 = 4096;

#[derive(Clone, Debug, Default)]
pub struct Fork {
    pub size: u64,
    pub extents: Vec<(u32, u32)>,
}

impl Fork {
    fn blocks(&self) -> u32 {
        self.extents.iter().map(|e| e.1).sum()
    }
}

#[derive(Clone, Debug)]
pub enum Kind {
    Folder,
    File {
        data: Fork,
        rsrc: Fork,
        owner_flags: u8,
        mode: u16,
        ftype: u32,
        creator: u32,
        special: u32,
    },
}

#[derive(Clone, Debug)]
pub struct Item {
    pub cnid: u32,
    pub parent: u32,
    pub name: String,
    pub kind: Kind,
    pub create: u32,
    pub deleted: bool,
}

/// Where deleted items' records are left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trace {
    /// Nowhere (only data blocks remain).
    None,
    /// In the slack of the last live catalog leaf.
    Slack,
    /// In a freed catalog node.
    FreedNode,
    /// In a journal transaction (the pre-deletion catalog).
    Journal,
}

pub struct Vol {
    pub bs: u32,
    pub total: u32,
    pub img: Vec<u8>,
    pub alloc: Vec<bool>,
    pub cursor: u32,
    pub hfsx: bool,
    pub name: String,
    pub items: Vec<Item>,
    pub next_cnid: u32,
    pub attrs: Vec<(u32, String, Vec<u8>)>,
    pub journal: bool,
    pub journal_le: bool,
    pub trace: Trace,
    /// Special file locations (start block, blocks).
    pub alloc_file: (u32, u32),
    pub ext_file: (u32, u32),
    pub cat_file: (u32, u32),
    pub attr_file: (u32, u32),
    pub jib_block: u32,
    pub jnl: (u32, u32),
    pub create_date: u32,
    /// Allocate the resource forks of compressed files one block at a time (with
    /// gaps), so they need extents overflow records.
    pub frag_rsrc: bool,
}

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

pub fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

pub fn cat_key(parent: u32, name: &str) -> Vec<u8> {
    let n = utf16(name);
    let mut k = Vec::new();
    k.extend(be16((6 + 2 * n.len()) as u16));
    k.extend(be32(parent));
    k.extend(be16(n.len() as u16));
    for u in n {
        k.extend(be16(u));
    }
    k
}

fn fork_bytes(f: &Fork) -> Vec<u8> {
    let mut b = Vec::with_capacity(80);
    b.extend(f.size.to_be_bytes());
    b.extend(be32(0));
    b.extend(be32(f.blocks()));
    for i in 0..8 {
        let (s, c) = f.extents.get(i).copied().unwrap_or((0, 0));
        b.extend(be32(s));
        b.extend(be32(c));
    }
    b
}

fn bsd(mode: u16, owner_flags: u8, special: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(be32(501));
    b.extend(be32(20));
    b.push(0);
    b.push(owner_flags);
    b.extend(be16(mode));
    b.extend(be32(special));
    b
}

pub fn folder_rec(it: &Item, valence: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend(be16(1));
    d.extend(be16(0));
    d.extend(be32(valence));
    d.extend(be32(it.cnid));
    for x in [
        it.create,
        it.create + 60,
        it.create + 60,
        it.create + 120,
        0,
    ] {
        d.extend(be32(x));
    }
    d.extend(bsd(0o40755, 0, 0));
    d.extend([0u8; 32]);
    d.extend(be32(0));
    d.extend(be32(0));
    assert_eq!(d.len(), 88);
    d
}

pub fn file_rec(it: &Item) -> Vec<u8> {
    let Kind::File {
        data,
        rsrc,
        owner_flags,
        mode,
        ftype,
        creator,
        special,
    } = &it.kind
    else {
        panic!("not a file")
    };
    let mut d = Vec::new();
    d.extend(be16(2));
    d.extend(be16(2));
    d.extend(be32(0));
    d.extend(be32(it.cnid));
    for x in [
        it.create,
        it.create + 60,
        it.create + 60,
        it.create + 120,
        0,
    ] {
        d.extend(be32(x));
    }
    d.extend(bsd(*mode, *owner_flags, *special));
    d.extend(be32(*ftype));
    d.extend(be32(*creator));
    d.extend([0u8; 8]);
    d.extend([0u8; 16]);
    d.extend(be32(0));
    d.extend(be32(0));
    d.extend(fork_bytes(data));
    d.extend(fork_bytes(rsrc));
    assert_eq!(d.len(), 248);
    d
}

pub fn thread_rec(folder: bool, parent: u32, name: &str) -> Vec<u8> {
    let n = utf16(name);
    let mut d = Vec::new();
    d.extend(be16(if folder { 3 } else { 4 }));
    d.extend(be16(0));
    d.extend(be32(parent));
    d.extend(be16(n.len() as u16));
    for u in n {
        d.extend(be16(u));
    }
    d
}

fn record(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut r = key.to_vec();
    if r.len() % 2 == 1 {
        r.push(0);
    }
    r.extend_from_slice(data);
    r
}

/// Writes a node with `records`; returns it.
pub fn make_node(
    kind: i8,
    height: u8,
    flink: u32,
    blink: u32,
    records: &[Vec<u8>],
    size: usize,
) -> Vec<u8> {
    let mut b = vec![0u8; size];
    b[0..4].copy_from_slice(&be32(flink));
    b[4..8].copy_from_slice(&be32(blink));
    b[8] = kind as u8;
    b[9] = height;
    b[10..12].copy_from_slice(&be16(records.len() as u16));
    let mut off = 14usize;
    for (i, r) in records.iter().enumerate() {
        b[off..off + r.len()].copy_from_slice(r);
        b[size - 2 * (i + 1)..size - 2 * i].copy_from_slice(&be16(off as u16));
        off += r.len();
    }
    let n = records.len();
    b[size - 2 * (n + 1)..size - 2 * n].copy_from_slice(&be16(off as u16));
    b
}

/// Tree flavour.
#[derive(Clone, Copy)]
pub struct TreeKind {
    pub max_key_len: u16,
    pub attributes: u32,
    pub compare: u8,
    /// Index keys padded to `max_key_len` (extents tree).
    pub fixed_index_keys: bool,
}

pub const CATALOG: TreeKind = TreeKind {
    max_key_len: 516,
    attributes: 6,
    compare: 0xCF,
    fixed_index_keys: false,
};
pub const EXTENTS: TreeKind = TreeKind {
    max_key_len: 10,
    attributes: 2,
    compare: 0,
    fixed_index_keys: true,
};
pub const ATTRIBUTES: TreeKind = TreeKind {
    max_key_len: 266,
    attributes: 6,
    compare: 0,
    fixed_index_keys: false,
};

/// Builds a B-tree of `total_nodes` nodes from sorted `(key, data)` records. Returns
/// every node (header first) and the number of leaf nodes.
pub fn build_tree(
    recs: &[(Vec<u8>, Vec<u8>)],
    total_nodes: u32,
    kind: TreeKind,
    ns: usize,
) -> (Vec<Vec<u8>>, Vec<u32>) {
    // Pack leaves.
    let mut leaves: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut cur: Vec<Vec<u8>> = Vec::new();
    let mut used = 14usize;
    for (k, d) in recs {
        let r = record(k, d);
        if used + r.len() + 2 * (cur.len() + 2) > ns && !cur.is_empty() {
            leaves.push(std::mem::take(&mut cur));
            used = 14;
        }
        used += r.len();
        cur.push(r);
    }
    if !cur.is_empty() {
        leaves.push(cur);
    }
    let mut nodes: Vec<Vec<u8>> = vec![Vec::new()];
    let mut level: Vec<(u32, Vec<u8>)> = Vec::new(); // (node, first key)
    let nleaves = leaves.len() as u32;
    let mut leaf_nums = Vec::new();
    for (i, l) in leaves.iter().enumerate() {
        let n = 1 + i as u32;
        let flink = if (i as u32) + 1 < nleaves { n + 1 } else { 0 };
        let blink = if i > 0 { n - 1 } else { 0 };
        nodes.push(make_node(-1, 1, flink, blink, l, ns));
        leaf_nums.push(n);
        let first = &recs_first_key(l);
        level.push((n, first.clone()));
    }
    let mut depth = u16::from(!leaves.is_empty());
    let mut height = 1u8;
    while level.len() > 1 {
        height += 1;
        depth += 1;
        let mut next: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut group: Vec<Vec<u8>> = Vec::new();
        let mut first_key: Option<Vec<u8>> = None;
        let mut used = 14usize;
        let mut pending: Vec<(Vec<Vec<u8>>, Vec<u8>)> = Vec::new();
        for (child, key) in &level {
            let mut k = key.clone();
            if kind.fixed_index_keys {
                k.resize(2 + kind.max_key_len as usize, 0);
                k[0..2].copy_from_slice(&be16(kind.max_key_len));
            }
            let r = record(&k, &be32(*child));
            if used + r.len() + 2 * (group.len() + 2) > ns && !group.is_empty() {
                pending.push((std::mem::take(&mut group), first_key.take().unwrap()));
                used = 14;
            }
            if first_key.is_none() {
                first_key = Some(key.clone());
            }
            used += r.len();
            group.push(r);
        }
        if !group.is_empty() {
            pending.push((group, first_key.take().unwrap()));
        }
        let base = nodes.len() as u32;
        let cnt = pending.len() as u32;
        for (i, (g, fk)) in pending.into_iter().enumerate() {
            let n = base + i as u32;
            let flink = if (i as u32) + 1 < cnt { n + 1 } else { 0 };
            let blink = if i > 0 { n - 1 } else { 0 };
            nodes.push(make_node(0, height, flink, blink, &g, ns));
            next.push((n, fk));
        }
        level = next;
    }
    let root = level.first().map(|x| x.0).unwrap_or(0);
    assert!(
        nodes.len() as u32 <= total_nodes,
        "tree needs {} nodes",
        nodes.len()
    );
    // Header node.
    let mut hdr = Vec::new();
    hdr.extend(be16(depth));
    hdr.extend(be32(root));
    hdr.extend(be32(recs.len() as u32));
    hdr.extend(be32(if nleaves > 0 { 1 } else { 0 }));
    hdr.extend(be32(nleaves));
    hdr.extend(be16(ns as u16));
    hdr.extend(be16(kind.max_key_len));
    hdr.extend(be32(total_nodes));
    hdr.extend(be32(total_nodes - nodes.len() as u32));
    hdr.extend(be16(0));
    hdr.extend(be32(ns as u32));
    hdr.push(0);
    hdr.push(kind.compare);
    hdr.extend(be32(kind.attributes));
    hdr.extend([0u8; 64]);
    assert_eq!(hdr.len(), 106);
    let user = vec![0u8; 128];
    let map_len = ns - 14 - 106 - 128 - 8;
    let mut map = vec![0u8; map_len];
    for n in 0..nodes.len() {
        map[n / 8] |= 0x80 >> (n % 8);
    }
    nodes[0] = make_node(1, 0, 0, 0, &[hdr, user, map], ns);
    (nodes, leaf_nums)
}

fn recs_first_key(l: &[Vec<u8>]) -> Vec<u8> {
    let r = &l[0];
    let kl = u16::from_be_bytes([r[0], r[1]]) as usize;
    r[..2 + kl].to_vec()
}

/// HFS+ case-folding order is approximated by lowercase UTF-16 (enough for tests).
fn name_order(n: &str) -> Vec<u16> {
    n.to_lowercase().encode_utf16().collect()
}

pub fn decmpfs_header(ctype: u32, size: u64) -> Vec<u8> {
    let mut h = b"fpmc".to_vec();
    h.extend(ctype.to_le_bytes());
    h.extend(size.to_le_bytes());
    h
}

/// LZVN encoder for tests: literals, plus distance matches for periodic input.
pub fn lzvn_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let period = 8usize;
    let periodic = data.len() > period + 3
        && data[period..]
            .iter()
            .enumerate()
            .all(|(i, &b)| b == data[i]);
    let lits: &[u8] = if periodic { &data[..period] } else { data };
    for c in lits.chunks(271) {
        if c.len() >= 16 {
            out.push(0xE0);
            out.push((c.len() - 16) as u8);
        } else {
            out.push(0xE0 | c.len() as u8);
        }
        out.extend_from_slice(c);
    }
    if periodic {
        let mut rest = data.len() - period;
        // sml_d: L=0, M=3..10, D=8.
        let m = rest.min(10);
        out.push(((m - 3) << 3) as u8);
        out.push(period as u8);
        rest -= m;
        while rest > 0 {
            if rest >= 16 {
                let m = rest.min(271);
                out.push(0xF0);
                out.push((m - 16) as u8);
                rest -= m;
            } else {
                out.push(0xF0 | rest as u8);
                rest = 0;
            }
        }
    }
    out.push(0x06);
    out.extend([0u8; 7]);
    out
}

impl Vol {
    /// A fresh volume of `total` blocks.
    pub fn new(total: u32, name: &str) -> Self {
        let mut v = Self::blank(vec![0u8; (total * BS) as usize], total, name, 1);
        v.layout(1);
        v
    }

    /// A new volume written over `old` (a quick format): new structures start at
    /// block `start`; old blocks are left untouched but free.
    pub fn format_over(old: Vec<u8>, total: u32, name: &str, start: u32) -> Self {
        let mut v = Self::blank(old, total, name, start);
        v.create_date = T0 + 1_000_000;
        v.items[0].create = v.create_date;
        v.layout(start);
        v
    }

    fn blank(img: Vec<u8>, total: u32, name: &str, cursor: u32) -> Self {
        let mut alloc = vec![false; total as usize];
        alloc[0] = true;
        alloc[total as usize - 1] = true;
        Self {
            bs: BS,
            total,
            img,
            alloc,
            cursor,
            hfsx: false,
            name: name.into(),
            items: vec![Item {
                cnid: 2,
                parent: 1,
                name: name.into(),
                kind: Kind::Folder,
                create: T0,
                deleted: false,
            }],
            next_cnid: 16,
            attrs: Vec::new(),
            journal: false,
            journal_le: true,
            trace: Trace::None,
            alloc_file: (0, 0),
            ext_file: (0, 0),
            cat_file: (0, 0),
            attr_file: (0, 0),
            jib_block: 0,
            jnl: (0, 0),
            create_date: T0,
            frag_rsrc: false,
        }
    }

    fn layout(&mut self, _start: u32) {
        let ab = (self.total as usize).div_ceil(8).div_ceil(BS as usize) as u32;
        self.alloc_file = (self.alloc_run(ab), ab);
        self.ext_file = (self.alloc_run(4), 4);
        self.cat_file = (self.alloc_run(32), 32);
        self.attr_file = (self.alloc_run(8), 8);
        self.jib_block = self.alloc_run(1);
        self.jnl = (self.alloc_run(128), 128);
    }

    pub fn alloc_run(&mut self, n: u32) -> u32 {
        let s = self.cursor;
        for b in s..s + n {
            assert!(b < self.total - 1, "volume full");
            self.alloc[b as usize] = true;
        }
        self.cursor += n;
        s
    }

    pub fn phys(&self, block: u32) -> usize {
        (block * self.bs) as usize
    }

    fn write_fork(&mut self, extents: &[(u32, u32)], content: &[u8]) {
        let mut off = 0usize;
        for &(s, c) in extents {
            let len = ((c * self.bs) as usize).min(content.len().saturating_sub(off));
            let p = self.phys(s);
            self.img[p..p + len].copy_from_slice(&content[off..off + len]);
            off += len;
        }
    }

    fn contiguous_fork(&mut self, content: &[u8]) -> Fork {
        let n = (content.len() as u32).div_ceil(self.bs);
        let extents = if n == 0 {
            vec![]
        } else {
            vec![(self.alloc_run(n), n)]
        };
        self.write_fork(&extents, content);
        Fork {
            size: content.len() as u64,
            extents,
        }
    }

    fn push(&mut self, parent: u32, name: &str, kind: Kind) -> u32 {
        let cnid = self.next_cnid;
        self.next_cnid += 1;
        self.items.push(Item {
            cnid,
            parent,
            name: name.into(),
            kind,
            create: self.create_date + cnid * 100,
            deleted: false,
        });
        cnid
    }

    pub fn folder(&mut self, parent: u32, name: &str) -> u32 {
        self.push(parent, name, Kind::Folder)
    }

    fn file_kind(data: Fork, rsrc: Fork, owner_flags: u8, mode: u16) -> Kind {
        Kind::File {
            data,
            rsrc,
            owner_flags,
            mode,
            ftype: 0,
            creator: 0,
            special: 0,
        }
    }

    pub fn file(&mut self, parent: u32, name: &str, content: &[u8]) -> u32 {
        let data = self.contiguous_fork(content);
        self.push(
            parent,
            name,
            Self::file_kind(data, Fork::default(), 0, 0o100644),
        )
    }

    pub fn symlink(&mut self, parent: u32, name: &str, target: &str) -> u32 {
        let data = self.contiguous_fork(target.as_bytes());
        self.push(
            parent,
            name,
            Self::file_kind(data, Fork::default(), 0, 0o120755),
        )
    }

    fn rsrc_fork(&mut self, content: &[u8]) -> Fork {
        if !self.frag_rsrc {
            return self.contiguous_fork(content);
        }
        let frags = (content.len() as u32).div_ceil(self.bs);
        let mut extents = Vec::new();
        for _ in 0..frags {
            extents.push((self.alloc_run(1), 1));
            self.alloc_run(1);
        }
        self.write_fork(&extents, content);
        Fork {
            size: content.len() as u64,
            extents,
        }
    }

    /// A file of `frags` one-block fragments separated by allocated filler blocks
    /// (more than eight extents → extents overflow records).
    pub fn fragmented(&mut self, parent: u32, name: &str, content: &[u8], rsrc: bool) -> u32 {
        let frags = (content.len() as u32).div_ceil(self.bs);
        let mut extents = Vec::new();
        for _ in 0..frags {
            extents.push((self.alloc_run(1), 1));
            self.alloc_run(1); // filler
        }
        self.write_fork(&extents, content);
        let fork = Fork {
            size: content.len() as u64,
            extents,
        };
        let kind = if rsrc {
            Self::file_kind(Fork::default(), fork, 0, 0o100644)
        } else {
            Self::file_kind(fork, Fork::default(), 0, 0o100644)
        };
        self.push(parent, name, kind)
    }

    /// A decmpfs-compressed file of type `ctype` (3, 4, 7 or 8).
    pub fn compressed(&mut self, parent: u32, name: &str, content: &[u8], ctype: u32) -> u32 {
        let size = content.len() as u64;
        let mut attr = decmpfs_header(ctype, size);
        let mut rsrc = Fork::default();
        match ctype {
            3 => attr.extend(miniz_oxide::deflate::compress_to_vec_zlib(content, 6)),
            7 => attr.extend(lzvn_encode(content)),
            4 => {
                let chunks: Vec<Vec<u8>> = content
                    .chunks(65_536)
                    .map(|c| miniz_oxide::deflate::compress_to_vec_zlib(c, 6))
                    .collect();
                let mut table = Vec::new();
                table.extend((chunks.len() as u32).to_le_bytes());
                let mut off = 4 + 8 * chunks.len() as u32;
                for c in &chunks {
                    table.extend(off.to_le_bytes());
                    table.extend((c.len() as u32).to_le_bytes());
                    off += c.len() as u32;
                }
                let mut body = table;
                for c in &chunks {
                    body.extend(c);
                }
                let mut fork = vec![0u8; 0x100];
                fork[0..4].copy_from_slice(&be32(0x100));
                fork[4..8].copy_from_slice(&be32(0x100 + 4 + body.len() as u32));
                fork[8..12].copy_from_slice(&be32(4 + body.len() as u32));
                fork[12..16].copy_from_slice(&be32(50));
                fork.extend(be32(body.len() as u32));
                fork.extend(body);
                fork.extend(vec![0u8; 50]); // resource map
                rsrc = self.rsrc_fork(&fork);
            }
            8 => {
                let chunks: Vec<Vec<u8>> = content
                    .chunks(65_536)
                    .enumerate()
                    .map(|(i, c)| {
                        if i % 2 == 1 {
                            // Stored uncompressed (marker byte 0x06).
                            let mut v = vec![0x06];
                            v.extend_from_slice(c);
                            v
                        } else {
                            lzvn_encode(c)
                        }
                    })
                    .collect();
                let mut fork = Vec::new();
                let mut off = 4 * (chunks.len() as u32 + 1);
                fork.extend(off.to_le_bytes());
                for c in &chunks {
                    off += c.len() as u32;
                    fork.extend(off.to_le_bytes());
                }
                for c in &chunks {
                    fork.extend(c);
                }
                rsrc = self.rsrc_fork(&fork);
            }
            _ => panic!("unsupported type"),
        }
        let cnid = self.push(
            parent,
            name,
            Self::file_kind(Fork::default(), rsrc, UF_COMPRESSED, 0o100644),
        );
        self.attrs.push((cnid, "com.apple.decmpfs".into(), attr));
        cnid
    }

    /// A file hard link to a new `iNode<n>` file in the private folder.
    pub fn hard_link(&mut self, parent: u32, name: &str, content: &[u8]) -> u32 {
        let private = match self.items.iter().find(|i| i.name == PRIVATE_DIR) {
            Some(i) => i.cnid,
            None => self.folder(2, PRIVATE_DIR),
        };
        let data = self.contiguous_fork(content);
        let inode = self.next_cnid;
        self.push(
            private,
            &format!("iNode{inode}"),
            Self::file_kind(data, Fork::default(), 0, 0o100644),
        );
        self.push(
            parent,
            name,
            Kind::File {
                data: Fork::default(),
                rsrc: Fork::default(),
                owner_flags: 0,
                mode: 0o100644,
                ftype: 0x686C_6E6B,
                creator: 0x6866_732B,
                special: inode,
            },
        )
    }

    /// Deletes an item (and a folder's descendants): records go away, blocks are freed
    /// but keep their contents.
    pub fn delete(&mut self, cnid: u32) {
        let mut todo = vec![cnid];
        while let Some(c) = todo.pop() {
            for i in 0..self.items.len() {
                if self.items[i].cnid == c {
                    self.items[i].deleted = true;
                    if let Kind::File { data, rsrc, .. } = &self.items[i].kind {
                        for &(s, n) in data.extents.iter().chain(rsrc.extents.iter()) {
                            for b in s..s + n {
                                self.alloc[b as usize] = false;
                            }
                        }
                    }
                }
                if self.items[i].parent == c && !self.items[i].deleted {
                    todo.push(self.items[i].cnid);
                }
            }
        }
    }

    /// Marks a deleted file's blocks allocated again (reused by other data).
    pub fn reuse_blocks(&mut self, cnid: u32) {
        let it = self.items.iter().find(|i| i.cnid == cnid).unwrap().clone();
        if let Kind::File { data, .. } = &it.kind {
            for &(s, n) in &data.extents {
                for b in s..s + n {
                    self.alloc[b as usize] = true;
                    let p = self.phys(b);
                    self.img[p..p + BS as usize].fill(0xEE);
                }
            }
        }
    }

    fn catalog_records(&self, include_deleted: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut recs: Vec<((u32, Vec<u16>), Vec<u8>, Vec<u8>)> = Vec::new();
        let live = |i: &Item| include_deleted || !i.deleted;
        for it in self.items.iter().filter(|i| live(i)) {
            let rec = match &it.kind {
                Kind::Folder => {
                    let valence = self
                        .items
                        .iter()
                        .filter(|c| c.parent == it.cnid && live(c))
                        .count() as u32;
                    folder_rec(it, valence)
                }
                Kind::File { .. } => file_rec(it),
            };
            recs.push((
                (it.parent, name_order(&it.name)),
                cat_key(it.parent, &it.name),
                rec,
            ));
            let folder = matches!(it.kind, Kind::Folder);
            recs.push((
                (it.cnid, Vec::new()),
                cat_key(it.cnid, ""),
                thread_rec(folder, it.parent, &it.name),
            ));
        }
        recs.sort_by_key(|a| a.0.clone());
        recs.into_iter().map(|(_, k, d)| (k, d)).collect()
    }

    fn overflow_records(&self, include_deleted: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut recs = Vec::new();
        for it in self.items.iter().filter(|i| include_deleted || !i.deleted) {
            if let Kind::File { data, rsrc, .. } = &it.kind {
                for (ft, f) in [(0u8, data), (0xFFu8, rsrc)] {
                    if f.extents.len() <= 8 {
                        continue;
                    }
                    let mut fb: u32 = f.extents[..8].iter().map(|e| e.1).sum();
                    for chunk in f.extents[8..].chunks(8) {
                        let mut k = Vec::new();
                        k.extend(be16(10));
                        k.push(ft);
                        k.push(0);
                        k.extend(be32(it.cnid));
                        k.extend(be32(fb));
                        let mut d = Vec::new();
                        for i in 0..8 {
                            let (s, c) = chunk.get(i).copied().unwrap_or((0, 0));
                            d.extend(be32(s));
                            d.extend(be32(c));
                        }
                        fb += chunk.iter().map(|e| e.1).sum::<u32>();
                        recs.push(((it.cnid, ft, fb), k, d));
                    }
                }
            }
        }
        recs.sort_by_key(|a| a.0);
        recs.into_iter().map(|(_, k, d)| (k, d)).collect()
    }

    fn attr_records(&self, include_deleted: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut recs = Vec::new();
        for (fid, name, val) in &self.attrs {
            let deleted = self.items.iter().any(|i| i.cnid == *fid && i.deleted);
            if deleted && !include_deleted {
                continue;
            }
            let n = utf16(name);
            let mut k = Vec::new();
            k.extend(be16((12 + 2 * n.len()) as u16));
            k.extend(be16(0));
            k.extend(be32(*fid));
            k.extend(be32(0));
            k.extend(be16(n.len() as u16));
            for u in &n {
                k.extend(be16(*u));
            }
            let mut d = Vec::new();
            d.extend(be32(0x10));
            d.extend([0u8; 8]);
            d.extend(be32(val.len() as u32));
            d.extend(val);
            if d.len() % 2 == 1 {
                d.push(0);
            }
            recs.push(((*fid, n), k, d));
        }
        recs.sort_by_key(|a| a.0.clone());
        recs.into_iter().map(|(_, k, d)| (k, d)).collect()
    }

    fn write_tree(&mut self, file: (u32, u32), nodes: &[Vec<u8>]) {
        for (i, n) in nodes.iter().enumerate() {
            let p = self.phys(file.0) + i * NODE;
            self.img[p..p + NODE].copy_from_slice(n);
        }
    }

    fn fork_of(&self, file: (u32, u32)) -> Fork {
        Fork {
            size: u64::from(file.1 * self.bs),
            extents: vec![file],
        }
    }

    /// Writes every structure; returns the image.
    pub fn finish(mut self) -> Vec<u8> {
        let cat_nodes = self.cat_file.1 * self.bs / NODE as u32;
        let live_recs = self.catalog_records(false);
        let (cat, leaves) = build_tree(&live_recs, cat_nodes, CATALOG, NODE);
        let all_recs = self.catalog_records(true);
        let (cat_all, all_leaves) = build_tree(&all_recs, cat_nodes, CATALOG, NODE);
        let mut cat = cat;
        let deleted_cnids: Vec<u32> = self
            .items
            .iter()
            .filter(|i| i.deleted)
            .map(|i| i.cnid)
            .collect();
        match self.trace {
            Trace::Slack => {
                // Put the deleted records in the free space of the last live leaf.
                let last = *leaves.last().unwrap() as usize;
                let node = &mut cat[last];
                let n = u16::from_be_bytes([node[10], node[11]]) as usize;
                let free =
                    u16::from_be_bytes([node[NODE - 2 * (n + 1)], node[NODE - 2 * (n + 1) + 1]])
                        as usize;
                let mut off = free;
                for (k, d) in self.catalog_records(true) {
                    let cnid = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
                    if !(d[1] == 1 || d[1] == 2) || !deleted_cnids.contains(&cnid) {
                        continue;
                    }
                    let r = record(&k, &d);
                    assert!(off + r.len() < NODE - 2 * (n + 1), "slack full");
                    node[off..off + r.len()].copy_from_slice(&r);
                    off += r.len();
                }
            }
            Trace::FreedNode => {
                // A leaf of the pre-deletion tree, in a free node slot (map bit clear).
                let slot = cat.len();
                let leaf = all_leaves
                    .iter()
                    .map(|&n| cat_all[n as usize].clone())
                    .find(|n| contains_cnid(n, &deleted_cnids))
                    .expect("deleted records in a leaf");
                cat.push(leaf);
                assert!(slot < cat_nodes as usize);
            }
            _ => {}
        }
        let cat_file = self.cat_file;
        self.write_tree(cat_file, &cat);
        let ext_nodes = self.ext_file.1 * self.bs / NODE as u32;
        let (ext, _) = build_tree(&self.overflow_records(false), ext_nodes, EXTENTS, NODE);
        let ext_file = self.ext_file;
        self.write_tree(ext_file, &ext);
        let attr_nodes = self.attr_file.1 * self.bs / NODE as u32;
        let (attr, _) = build_tree(&self.attr_records(false), attr_nodes, ATTRIBUTES, NODE);
        let attr_file = self.attr_file;
        self.write_tree(attr_file, &attr);
        if self.journal {
            let mut txns = Vec::new();
            if self.trace == Trace::Journal {
                let (attr_all, _) =
                    build_tree(&self.attr_records(true), attr_nodes, ATTRIBUTES, NODE);
                let (ext_all, _) =
                    build_tree(&self.overflow_records(true), ext_nodes, EXTENTS, NODE);
                let mut t1 = self.tree_blocks(cat_file, &cat_all);
                t1.extend(self.tree_blocks(attr_file, &attr_all));
                t1.extend(self.tree_blocks(ext_file, &ext_all));
                txns.push((10u32, t1));
            }
            txns.push((11, self.tree_blocks(cat_file, &cat)));
            self.write_journal(&txns);
        }
        // Allocation bitmap, MSB first.
        let mut bm = vec![0u8; (self.alloc_file.1 * self.bs) as usize];
        for (b, &a) in self.alloc.iter().enumerate() {
            if a {
                bm[b / 8] |= 0x80 >> (b % 8);
            }
        }
        let p = self.phys(self.alloc_file.0);
        self.img[p..p + bm.len()].copy_from_slice(&bm);
        let vh = self.volume_header();
        self.img[1024..1536].copy_from_slice(&vh);
        let end = (self.total * self.bs) as usize;
        self.img[end - 1024..end - 512].copy_from_slice(&vh);
        self.img
    }

    /// Journal blocks `(device offset, bytes)` for every node of a tree.
    fn tree_blocks(&self, file: (u32, u32), nodes: &[Vec<u8>]) -> Vec<(u64, Vec<u8>)> {
        nodes
            .iter()
            .enumerate()
            .map(|(i, n)| ((self.phys(file.0) + i * NODE) as u64, n.clone()))
            .collect()
    }

    fn write_journal(&mut self, txns: &[(u32, Vec<(u64, Vec<u8>)>)]) {
        let le = self.journal_le;
        let w32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let w64 = |v: u64| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let w16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let jstart = self.phys(self.jnl.0);
        let jsize = (self.jnl.1 * self.bs) as u64;
        // Journal info block.
        let jib = self.phys(self.jib_block);
        self.img[jib..jib + 4].copy_from_slice(&be32(1));
        self.img[jib + 36..jib + 44].copy_from_slice(&(jstart as u64).to_be_bytes());
        self.img[jib + 44..jib + 52].copy_from_slice(&jsize.to_be_bytes());
        let mut pos = u64::from(JHDR);
        for (seq, blocks) in txns {
            let max_blocks = (BLHDR / 16 - 1) as u16;
            let mut h = vec![0u8; BLHDR as usize];
            let used: u64 = u64::from(BLHDR) + blocks.iter().map(|b| b.1.len() as u64).sum::<u64>();
            h[0..2].copy_from_slice(&w16(max_blocks));
            h[2..4].copy_from_slice(&w16(blocks.len() as u16 + 1));
            h[4..8].copy_from_slice(&w32(used as u32));
            h[12..16].copy_from_slice(&w32(3));
            h[16 + 12..16 + 16].copy_from_slice(&w32(*seq));
            for (i, (off, data)) in blocks.iter().enumerate() {
                let e = 16 + 16 * (i + 1);
                h[e..e + 8].copy_from_slice(&w64(off / u64::from(JHDR)));
                h[e + 8..e + 12].copy_from_slice(&w32(data.len() as u32));
            }
            let ck = checksum(&h[..32]);
            h[8..12].copy_from_slice(&w32(ck));
            assert!(pos + used < jsize, "journal too small");
            let p = jstart + pos as usize;
            self.img[p..p + h.len()].copy_from_slice(&h);
            let mut d = p + h.len();
            for (_, data) in blocks {
                self.img[d..d + data.len()].copy_from_slice(data);
                d += data.len();
            }
            pos += used.div_ceil(u64::from(JHDR)) * u64::from(JHDR);
        }
        // Header: everything checkpointed (start == end), so all transactions are stale.
        let mut hdr = vec![0u8; JHDR as usize];
        hdr[0..4].copy_from_slice(&w32(0x4A4E_4C78));
        hdr[4..8].copy_from_slice(&w32(0x1234_5678));
        hdr[8..16].copy_from_slice(&w64(pos));
        hdr[16..24].copy_from_slice(&w64(pos));
        hdr[24..32].copy_from_slice(&w64(jsize));
        hdr[32..36].copy_from_slice(&w32(BLHDR));
        hdr[40..44].copy_from_slice(&w32(JHDR));
        hdr[44..48].copy_from_slice(&w32(12));
        let ck = checksum(&hdr[..44]);
        hdr[36..40].copy_from_slice(&w32(ck));
        self.img[jstart..jstart + JHDR as usize].copy_from_slice(&hdr);
    }

    fn volume_header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(512);
        h.extend(be16(if self.hfsx { 0x4858 } else { 0x482B }));
        h.extend(be16(if self.hfsx { 5 } else { 4 }));
        let mut attrs = 1u32 << 8;
        if self.journal {
            attrs |= 1 << 13;
        }
        h.extend(be32(attrs));
        h.extend(be32(if self.journal {
            0x4846_534A
        } else {
            0x3130_2E30
        }));
        h.extend(be32(if self.journal { self.jib_block } else { 0 }));
        for d in [
            self.create_date,
            self.create_date + 500,
            0,
            self.create_date + 500,
        ] {
            h.extend(be32(d));
        }
        let live = |k: bool| {
            self.items
                .iter()
                .filter(|i| !i.deleted && i.cnid != 2 && matches!(i.kind, Kind::Folder) == k)
                .count() as u32
        };
        h.extend(be32(live(false)));
        h.extend(be32(live(true)));
        h.extend(be32(self.bs));
        h.extend(be32(self.total));
        h.extend(be32(self.alloc.iter().filter(|a| !**a).count() as u32));
        h.extend(be32(self.cursor));
        h.extend(be32(65_536));
        h.extend(be32(65_536));
        h.extend(be32(self.next_cnid));
        h.extend(be32(7));
        h.extend(1u64.to_be_bytes());
        for i in 0..8u32 {
            h.extend(be32(if i == 6 {
                0x1234_5678
            } else if i == 7 {
                0x9ABC_DEF0
            } else {
                0
            }));
        }
        for f in [
            self.alloc_file,
            self.ext_file,
            self.cat_file,
            self.attr_file,
        ] {
            h.extend(fork_bytes(&self.fork_of(f)));
        }
        h.extend(fork_bytes(&Fork::default()));
        assert_eq!(h.len(), 512);
        h
    }
}

fn contains_cnid(node: &[u8], cnids: &[u32]) -> bool {
    let n = u16::from_be_bytes([node[10], node[11]]) as usize;
    (0..n).any(|i| {
        let o =
            u16::from_be_bytes([node[NODE - 2 * (i + 1)], node[NODE - 2 * (i + 1) + 1]]) as usize;
        let kl = u16::from_be_bytes([node[o], node[o + 1]]) as usize;
        let d = o + 2 + kl + ((2 + kl) & 1);
        let t = u16::from_be_bytes([node[d], node[d + 1]]);
        (t == 1 || t == 2)
            && cnids.contains(&u32::from_be_bytes([
                node[d + 8],
                node[d + 9],
                node[d + 10],
                node[d + 11],
            ]))
    })
}

/// xnu's journal checksum.
pub fn checksum(b: &[u8]) -> u32 {
    let mut c: i32 = 0;
    for &x in b {
        c = c.wrapping_shl(8) ^ c.wrapping_add(i32::from(x));
    }
    !c as u32
}

/// Wraps an HFS+ image in an HFS wrapper whose embedded volume starts at
/// `16 * 512 + 2 * 4096` bytes.
pub fn wrap(inner: &[u8], name: &str) -> Vec<u8> {
    let embed = 16 * 512 + 2 * 4096;
    let mut out = vec![0u8; embed];
    out.extend_from_slice(inner);
    // Room for the wrapper's alternate MDB.
    out.extend(vec![0u8; 4096]);
    let mdb = &mut out[1024..1536];
    mdb[0..2].copy_from_slice(&be16(0x4244));
    mdb[20..24].copy_from_slice(&be32(4096));
    mdb[28..30].copy_from_slice(&be16(16));
    mdb[36] = name.len() as u8;
    mdb[37..37 + name.len()].copy_from_slice(name.as_bytes());
    mdb[124..126].copy_from_slice(&be16(0x482B));
    mdb[126..128].copy_from_slice(&be16(2));
    mdb[128..130].copy_from_slice(&be16((inner.len() / 4096) as u16));
    out
}

/// Deterministic pseudo-random bytes.
pub fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}
