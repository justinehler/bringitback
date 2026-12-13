//! Deterministic generator of synthetic Btrfs images for tests.
//!
//! The image has one device with three chunks:
//!
//! | chunk    | profile | logical  | physical            | length |
//! |----------|---------|----------|---------------------|--------|
//! | SYSTEM   | single  | 1 MiB    | 1 MiB               | 4 MiB  |
//! | METADATA | DUP     | 32 MiB   | 5 MiB and 13 MiB    | 8 MiB  |
//! | DATA     | single  | 128 MiB  | 21 MiB              | 40 MiB |
//!
//! and is 68 MiB long so the superblock mirror at 64 MiB fits. Every commit rewrites
//! all trees at fresh metadata addresses (pure copy-on-write, nothing is ever reused),
//! so the leaves of older generations stay on disk as orphans.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, HashMap, HashSet};

use fs_btrfs::checksum::{self, CsumType};
use fs_btrfs::structs::{key_type as kt, Key};

/// Writes the checksum of `block[32..]` into `block[..32]` (superblocks and tree
/// blocks).
pub fn set_block_checksum(csum: CsumType, block: &mut [u8]) -> bool {
    let Some(sum) = checksum::compute(csum, &block[checksum::CSUM_SIZE..]) else {
        return false;
    };
    block[..checksum::CSUM_SIZE].copy_from_slice(&sum);
    true
}

pub const MIB: u64 = 1 << 20;
pub const SYS_LOGICAL: u64 = MIB;
pub const SYS_PHYS: u64 = MIB;
pub const SYS_LEN: u64 = 4 * MIB;
pub const META_LOGICAL: u64 = 32 * MIB;
pub const META_PHYS: [u64; 2] = [5 * MIB, 13 * MIB];
pub const META_LEN: u64 = 8 * MIB;
pub const DATA_LOGICAL: u64 = 128 * MIB;
pub const DATA_PHYS: u64 = 21 * MIB;
pub const DATA_LEN: u64 = 40 * MIB;
pub const IMAGE_LEN: u64 = 68 * MIB;
pub const BASE_TIME: i64 = 1_700_000_000;
pub const NODESIZE: u32 = 16384;
pub const SECTORSIZE: u32 = 4096;
pub const HOLE: u64 = 65536;

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

fn align(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

/// Compression used by [`Layout::Compressed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comp {
    Zlib,
    Lzo,
    Zstd,
}

impl Comp {
    fn raw(self) -> u8 {
        match self {
            Comp::Zlib => 1,
            Comp::Lzo => 2,
            Comp::Zstd => 3,
        }
    }
}

/// A literal-only LZO1X stream.
pub fn lzo_literal_stream(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if (4..=238).contains(&data.len()) {
        out.push(17 + data.len() as u8);
    } else {
        assert!(data.len() >= 19);
        out.push(0);
        let rest = data.len() - 18;
        let k = (rest - 1) / 255;
        out.extend(std::iter::repeat_n(0u8, k));
        out.push((rest - 255 * k) as u8);
    }
    out.extend_from_slice(data);
    out.extend_from_slice(&[0x11, 0, 0]);
    out
}

/// Btrfs-framed LZO of `data` (segments of one sector).
pub fn lzo_btrfs(data: &[u8]) -> Vec<u8> {
    let sector = SECTORSIZE as usize;
    let mut framed = vec![0u8; 4];
    for seg in data.chunks(sector) {
        let s = lzo_literal_stream(seg);
        let room = sector - framed.len() % sector;
        if room < 4 {
            framed.extend(std::iter::repeat_n(0u8, room));
        }
        framed.extend_from_slice(&(s.len() as u32).to_le_bytes());
        framed.extend_from_slice(&s);
    }
    let total = framed.len() as u32;
    framed[..4].copy_from_slice(&total.to_le_bytes());
    framed
}

pub fn compress(c: Comp, data: &[u8]) -> Vec<u8> {
    match c {
        Comp::Zlib => miniz_oxide::deflate::compress_to_vec_zlib(data, 6),
        Comp::Zstd => {
            ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
        }
        Comp::Lzo => lzo_btrfs(data),
    }
}

/// One file extent of the model.
#[derive(Debug, Clone)]
pub enum Ext {
    Inline {
        data: Vec<u8>,
        ram: u64,
        comp: u8,
    },
    Reg {
        off: u64,
        disk: u64,
        disk_len: u64,
        offset: u64,
        num: u64,
        ram: u64,
        comp: u8,
        gen: u64,
    },
    Hole {
        off: u64,
        len: u64,
    },
    Prealloc {
        off: u64,
        disk: u64,
        disk_len: u64,
        gen: u64,
    },
}

/// One inode of the model.
#[derive(Debug, Clone)]
pub struct Ino {
    pub mode: u32,
    pub size: u64,
    pub gen: u64,
    pub transid: u64,
    pub parent: u64,
    pub name: Vec<u8>,
    pub index: u64,
    pub exts: Vec<Ext>,
}

/// A filesystem tree (top level or subvolume).
#[derive(Debug, Clone)]
pub struct Tree {
    pub inodes: BTreeMap<u64, Ino>,
    pub next_ino: u64,
    pub next_index: HashMap<u64, u64>,
    pub links: Vec<(u64, Vec<u8>, u64, u64)>,
}

impl Tree {
    pub fn new(gen: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            256,
            Ino {
                mode: S_IFDIR | 0o755,
                size: 0,
                gen,
                transid: gen,
                parent: 256,
                name: b"..".to_vec(),
                index: 0,
                exts: Vec::new(),
            },
        );
        Self {
            inodes,
            next_ino: 257,
            next_index: HashMap::new(),
            links: Vec::new(),
        }
    }

    fn add(&mut self, parent: u64, name: &str, mode: u32, gen: u64) -> u64 {
        assert!(self.inodes.get(&parent).unwrap().mode & S_IFDIR != 0);
        let ino = self.next_ino;
        self.next_ino += 1;
        let idx = self.next_index.entry(parent).or_insert(2);
        let index = *idx;
        *idx += 1;
        self.inodes.insert(
            ino,
            Ino {
                mode,
                size: 0,
                gen,
                transid: gen,
                parent,
                name: name.as_bytes().to_vec(),
                index,
                exts: Vec::new(),
            },
        );
        ino
    }

    pub fn mkdir(&mut self, parent: u64, name: &str, gen: u64) -> u64 {
        self.add(parent, name, S_IFDIR | 0o755, gen)
    }

    pub fn symlink(&mut self, parent: u64, name: &str, target: &str, gen: u64) -> u64 {
        let ino = self.add(parent, name, S_IFLNK | 0o777, gen);
        let i = self.inodes.get_mut(&ino).unwrap();
        i.size = target.len() as u64;
        i.exts.push(Ext::Inline {
            data: target.as_bytes().to_vec(),
            ram: target.len() as u64,
            comp: 0,
        });
        ino
    }

    /// Inode at `path` (`/a/b`).
    pub fn find(&self, path: &str) -> Option<u64> {
        let mut cur = 256u64;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur = *self
                .inodes
                .iter()
                .find(|(&i, n)| i != 256 && n.parent == cur && n.name == part.as_bytes())?
                .0;
        }
        Some(cur)
    }

    /// Removes `ino` and, for directories, everything below it.
    pub fn remove(&mut self, ino: u64) {
        let children: Vec<u64> = self
            .inodes
            .iter()
            .filter(|(&i, n)| i != 256 && n.parent == ino && i != ino)
            .map(|(&i, _)| i)
            .collect();
        for c in children {
            self.remove(c);
        }
        self.inodes.remove(&ino);
    }

    pub fn link_subvol(&mut self, dir: u64, name: &str, subvol: u64) {
        let idx = self.next_index.entry(dir).or_insert(2);
        let index = *idx;
        *idx += 1;
        self.links
            .push((dir, name.as_bytes().to_vec(), subvol, index));
    }

    /// Every leaf item of the tree, sorted by key.
    pub fn items(&self) -> Vec<(Key, Vec<u8>)> {
        let mut items: Vec<(Key, Vec<u8>)> = Vec::new();
        for (&ino, n) in &self.inodes {
            items.push((Key::new(ino, kt::INODE_ITEM, 0), inode_item(n)));
            let mut r = Vec::new();
            r.extend_from_slice(&n.index.to_le_bytes());
            r.extend_from_slice(&(n.name.len() as u16).to_le_bytes());
            r.extend_from_slice(&n.name);
            items.push((Key::new(ino, kt::INODE_REF, n.parent), r));
            for e in &n.exts {
                let (off, data) = extent_item(e);
                items.push((Key::new(ino, kt::EXTENT_DATA, off), data));
            }
            if ino != 256 {
                let ft = match n.mode & 0o170_000 {
                    S_IFDIR => 2,
                    S_IFLNK => 7,
                    _ => 1,
                };
                let loc = Key::new(ino, kt::INODE_ITEM, 0);
                let d = dir_item(loc, n.gen, ft, &n.name);
                items.push((
                    Key::new(n.parent, kt::DIR_ITEM, checksum::name_hash(&n.name)),
                    d.clone(),
                ));
                items.push((Key::new(n.parent, kt::DIR_INDEX, n.index), d));
            }
        }
        for (dir, name, subvol, index) in &self.links {
            let loc = Key::new(*subvol, kt::ROOT_ITEM, u64::MAX);
            let d = dir_item(loc, 1, 2, name);
            items.push((
                Key::new(*dir, kt::DIR_ITEM, checksum::name_hash(name)),
                d.clone(),
            ));
            items.push((Key::new(*dir, kt::DIR_INDEX, *index), d));
        }
        items.sort_by_key(|(k, _)| *k);
        items.dedup_by_key(|(k, _)| *k);
        items
    }

    /// Data extents referenced by this tree: (disk, disk_len, gen).
    pub fn data_extents(&self) -> Vec<(u64, u64, u64)> {
        let mut v = Vec::new();
        for n in self.inodes.values() {
            for e in &n.exts {
                match e {
                    Ext::Reg {
                        disk,
                        disk_len,
                        gen,
                        ..
                    }
                    | Ext::Prealloc {
                        disk,
                        disk_len,
                        gen,
                        ..
                    } if *disk != 0 => v.push((*disk, *disk_len, *gen)),
                    _ => {}
                }
            }
        }
        v
    }
}

fn timespec(sec: i64, nsec: u32) -> Vec<u8> {
    let mut v = (sec as u64).to_le_bytes().to_vec();
    v.extend_from_slice(&nsec.to_le_bytes());
    v
}

pub fn inode_item(n: &Ino) -> Vec<u8> {
    let mut b = vec![0u8; 160];
    put(&mut b, 0, &n.gen.to_le_bytes());
    put(&mut b, 8, &n.transid.to_le_bytes());
    put(&mut b, 16, &n.size.to_le_bytes());
    put(&mut b, 24, &align(n.size, 4096).to_le_bytes());
    put(&mut b, 40, &1u32.to_le_bytes());
    put(&mut b, 44, &1000u32.to_le_bytes());
    put(&mut b, 48, &1000u32.to_le_bytes());
    put(&mut b, 52, &n.mode.to_le_bytes());
    let t = BASE_TIME + n.transid as i64 * 60;
    put(&mut b, 112, &timespec(t, 1_000_000));
    put(&mut b, 124, &timespec(t, 2_000_000));
    put(&mut b, 136, &timespec(t, 3_000_000));
    put(&mut b, 148, &timespec(BASE_TIME + n.gen as i64 * 60, 0));
    b
}

pub fn dir_item(loc: Key, transid: u64, ft: u8, name: &[u8]) -> Vec<u8> {
    let mut d = loc.encode().to_vec();
    d.extend_from_slice(&transid.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&(name.len() as u16).to_le_bytes());
    d.push(ft);
    d.extend_from_slice(name);
    d
}

pub fn extent_item(e: &Ext) -> (u64, Vec<u8>) {
    let mut b = Vec::new();
    match e {
        Ext::Inline { data, ram, comp } => {
            b.extend_from_slice(&1u64.to_le_bytes());
            b.extend_from_slice(&ram.to_le_bytes());
            b.push(*comp);
            b.extend_from_slice(&[0, 0, 0]); // encryption, other_encoding
            b.push(0);
            b.extend_from_slice(data);
            (0, b)
        }
        Ext::Reg {
            off,
            disk,
            disk_len,
            offset,
            num,
            ram,
            comp,
            gen,
        } => {
            b.extend_from_slice(&gen.to_le_bytes());
            b.extend_from_slice(&ram.to_le_bytes());
            b.push(*comp);
            b.extend_from_slice(&[0, 0, 0]);
            b.push(1);
            for v in [disk, disk_len, offset, num] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            (*off, b)
        }
        Ext::Hole { off, len } => {
            b.extend_from_slice(&1u64.to_le_bytes());
            b.extend_from_slice(&len.to_le_bytes());
            b.extend_from_slice(&[0, 0, 0, 0]);
            b.push(1);
            for v in [0, 0, 0, *len] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            (*off, b)
        }
        Ext::Prealloc {
            off,
            disk,
            disk_len,
            gen,
        } => {
            b.extend_from_slice(&gen.to_le_bytes());
            b.extend_from_slice(&disk_len.to_le_bytes());
            b.extend_from_slice(&[0, 0, 0, 0]);
            b.push(2);
            for v in [*disk, *disk_len, 0, *disk_len] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            (*off, b)
        }
    }
}

/// How [`Image::add_file`] stores content.
#[derive(Debug, Clone, Copy)]
pub enum Layout {
    /// Inline in the leaf.
    Inline,
    /// Inline, compressed.
    InlineCompressed(Comp),
    /// Regular extents of at most this many bytes.
    Extents(u64),
    /// Compressed extents of 128 KiB.
    Compressed(Comp),
    /// First half, a 64 KiB hole, second half, then a preallocated tail.
    Sparse,
}

/// A subvolume to include in a commit.
#[derive(Debug, Clone, Copy)]
pub struct Subvol<'a> {
    pub id: u64,
    pub tree: &'a Tree,
    /// `(parent tree, directory inode, name)`.
    pub link: Option<(u64, u64, &'a str)>,
    pub snapshot_of: Option<u64>,
    pub readonly: bool,
    pub otransid: u64,
}

impl<'a> Subvol<'a> {
    pub fn top(tree: &'a Tree) -> Self {
        Self {
            id: 5,
            tree,
            link: None,
            snapshot_of: None,
            readonly: false,
            otransid: 1,
        }
    }
}

/// A recorded commit (for backup roots).
#[derive(Debug, Clone, Copy)]
pub struct Commit {
    pub gen: u64,
    pub tree_root: u64,
    pub tree_level: u8,
    pub extent_root: u64,
    pub extent_level: u8,
    pub fs_root: u64,
    pub fs_level: u8,
    pub fs_gen: u64,
}

/// The image under construction.
pub struct Image {
    pub img: Vec<u8>,
    pub csum: CsumType,
    pub fsid: [u8; 16],
    pub chunk_uuid: [u8; 16],
    pub dev_uuid: [u8; 16],
    meta_next: u64,
    data_next: u64,
    pub gen: u64,
    pub commits: Vec<Commit>,
    chunk_root: u64,
    chunk_blocks: Vec<u64>,
    /// Every tree block written per commit generation.
    pub blocks_by_gen: BTreeMap<u64, Vec<u64>>,
    pub label: String,
}

fn uuid_for(tree: u64) -> [u8; 16] {
    let mut u = [0u8; 16];
    put(&mut u, 0, &0xB7F5_u64.to_le_bytes());
    put(&mut u, 8, &tree.to_le_bytes());
    u
}

impl Image {
    pub fn new(csum: CsumType) -> Self {
        let mut s = Self {
            img: vec![0u8; IMAGE_LEN as usize],
            csum,
            fsid: *b"BringItBackBtrfs",
            chunk_uuid: *b"chunk-tree-uuid!",
            dev_uuid: *b"device-uuid-0001",
            meta_next: META_LOGICAL,
            data_next: DATA_LOGICAL,
            gen: 1,
            commits: Vec::new(),
            chunk_root: 0,
            chunk_blocks: Vec::new(),
            blocks_by_gen: BTreeMap::new(),
            label: "synthetic".into(),
        };
        s.write_chunk_tree();
        s
    }

    fn chunk_item(logical: u64, len: u64, ty: u64, stripes: &[u64]) -> (Key, Vec<u8>) {
        let mut b = Vec::new();
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&2u64.to_le_bytes());
        b.extend_from_slice(&65536u64.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&65536u32.to_le_bytes());
        b.extend_from_slice(&65536u32.to_le_bytes());
        b.extend_from_slice(&SECTORSIZE.to_le_bytes());
        b.extend_from_slice(&(stripes.len() as u16).to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        for &s in stripes {
            b.extend_from_slice(&1u64.to_le_bytes());
            b.extend_from_slice(&s.to_le_bytes());
            b.extend_from_slice(b"device-uuid-0001");
        }
        (Key::new(256, kt::CHUNK_ITEM, logical), b)
    }

    fn chunks() -> Vec<(Key, Vec<u8>)> {
        vec![
            Self::chunk_item(SYS_LOGICAL, SYS_LEN, 2, &[SYS_PHYS]),
            Self::chunk_item(META_LOGICAL, META_LEN, 4 | 32, &META_PHYS),
            Self::chunk_item(DATA_LOGICAL, DATA_LEN, 1, &[DATA_PHYS]),
        ]
    }

    fn write_chunk_tree(&mut self) {
        let mut items = Vec::new();
        let mut dev = vec![0u8; 98];
        put(&mut dev, 0, &1u64.to_le_bytes());
        put(&mut dev, 8, &IMAGE_LEN.to_le_bytes());
        put(&mut dev, 66, &self.dev_uuid);
        put(&mut dev, 82, &self.fsid);
        items.push((Key::new(1, kt::DEV_ITEM, 1), dev));
        items.extend(Self::chunks());
        let mut logical = SYS_LOGICAL;
        let block = self.build_block(logical, 3, 1, 0, &items, &[]);
        self.write_phys(SYS_PHYS, &block);
        self.chunk_root = logical;
        self.chunk_blocks.push(logical);
        logical += u64::from(NODESIZE);
        let _ = logical;
    }

    fn write_phys(&mut self, phys: u64, data: &[u8]) {
        put(&mut self.img, phys as usize, data);
    }

    /// Physical copies of a logical address.
    pub fn phys_of(logical: u64) -> Vec<u64> {
        if (SYS_LOGICAL..SYS_LOGICAL + SYS_LEN).contains(&logical) {
            vec![SYS_PHYS + (logical - SYS_LOGICAL)]
        } else if (META_LOGICAL..META_LOGICAL + META_LEN).contains(&logical) {
            META_PHYS
                .iter()
                .map(|p| p + (logical - META_LOGICAL))
                .collect()
        } else if (DATA_LOGICAL..DATA_LOGICAL + DATA_LEN).contains(&logical) {
            vec![DATA_PHYS + (logical - DATA_LOGICAL)]
        } else {
            panic!("unmapped logical {logical}")
        }
    }

    /// Builds a tree block (leaf when `ptrs` is empty).
    fn build_block(
        &self,
        bytenr: u64,
        owner: u64,
        gen: u64,
        level: u8,
        items: &[(Key, Vec<u8>)],
        ptrs: &[(Key, u64, u64)],
    ) -> Vec<u8> {
        let ns = NODESIZE as usize;
        let mut b = vec![0u8; ns];
        put(&mut b, 0x20, &self.fsid);
        put(&mut b, 0x30, &bytenr.to_le_bytes());
        put(&mut b, 0x38, &(1u64 | (1u64 << 56)).to_le_bytes());
        put(&mut b, 0x40, &self.chunk_uuid);
        put(&mut b, 0x50, &gen.to_le_bytes());
        put(&mut b, 0x58, &owner.to_le_bytes());
        b[0x64] = level;
        if level == 0 {
            put(&mut b, 0x60, &(items.len() as u32).to_le_bytes());
            let mut data_end = ns - 101;
            for (i, (k, d)) in items.iter().enumerate() {
                data_end -= d.len();
                let at = 101 + i * 25;
                put(&mut b, at, &k.encode());
                put(&mut b, at + 17, &(data_end as u32).to_le_bytes());
                put(&mut b, at + 21, &(d.len() as u32).to_le_bytes());
                put(&mut b, 101 + data_end, d);
            }
        } else {
            put(&mut b, 0x60, &(ptrs.len() as u32).to_le_bytes());
            for (i, (k, ptr, g)) in ptrs.iter().enumerate() {
                let at = 101 + i * 33;
                put(&mut b, at, &k.encode());
                put(&mut b, at + 17, &ptr.to_le_bytes());
                put(&mut b, at + 25, &g.to_le_bytes());
            }
        }
        assert!(set_block_checksum(self.csum, &mut b));
        b
    }

    fn alloc_meta(&mut self) -> u64 {
        let l = self.meta_next;
        self.meta_next += u64::from(NODESIZE);
        assert!(
            self.meta_next <= META_LOGICAL + META_LEN,
            "metadata chunk full"
        );
        l
    }

    fn write_meta_block(&mut self, logical: u64, block: &[u8]) {
        for p in Self::phys_of(logical) {
            self.write_phys(p, block);
        }
    }

    /// Writes a whole tree; returns (root, level, blocks).
    pub fn write_tree(
        &mut self,
        owner: u64,
        gen: u64,
        items: &[(Key, Vec<u8>)],
    ) -> (u64, u8, Vec<u64>) {
        let room = NODESIZE as usize - 101;
        let mut leaves: Vec<Vec<(Key, Vec<u8>)>> = vec![Vec::new()];
        let mut used = 0usize;
        for (k, d) in items {
            let need = 25 + d.len();
            assert!(need <= room, "item too large");
            if used + need > room {
                leaves.push(Vec::new());
                used = 0;
            }
            leaves.last_mut().unwrap().push((*k, d.clone()));
            used += need;
        }
        let mut blocks = Vec::new();
        let mut level_ptrs: Vec<(Key, u64, u64)> = Vec::new();
        for leaf in &leaves {
            let at = self.alloc_meta();
            let b = self.build_block(at, owner, gen, 0, leaf, &[]);
            self.write_meta_block(at, &b);
            blocks.push(at);
            level_ptrs.push((leaf.first().map(|x| x.0).unwrap_or_default(), at, gen));
        }
        let mut level = 0u8;
        let per_node = room / 33;
        while level_ptrs.len() > 1 {
            level += 1;
            let mut next = Vec::new();
            for group in level_ptrs.chunks(per_node) {
                let at = self.alloc_meta();
                let b = self.build_block(at, owner, gen, level, &[], group);
                self.write_meta_block(at, &b);
                blocks.push(at);
                next.push((group[0].0, at, gen));
            }
            level_ptrs = next;
        }
        self.blocks_by_gen.entry(gen).or_default().extend(&blocks);
        (level_ptrs[0].1, level, blocks)
    }

    /// Writes a single orphaned leaf that no tree references.
    pub fn write_stale_leaf(
        &mut self,
        owner: u64,
        gen: u64,
        mut items: Vec<(Key, Vec<u8>)>,
    ) -> u64 {
        items.sort_by_key(|(k, _)| *k);
        let at = self.alloc_meta();
        let b = self.build_block(at, owner, gen, 0, &items, &[]);
        self.write_meta_block(at, &b);
        at
    }

    /// Allocates and writes data (zero-padded to a sector).
    pub fn alloc_data(&mut self, data: &[u8]) -> (u64, u64) {
        let len = align(data.len().max(1) as u64, u64::from(SECTORSIZE));
        let l = self.data_next;
        self.data_next += len;
        assert!(self.data_next <= DATA_LOGICAL + DATA_LEN, "data chunk full");
        self.write_data(l, data);
        (l, len)
    }

    /// Writes data at a logical data address (simulates reuse / overwrite).
    pub fn write_data(&mut self, logical: u64, data: &[u8]) {
        let p = Self::phys_of(logical)[0];
        self.write_phys(p, data);
    }

    /// Creates a file and returns (inode, expected content).
    pub fn add_file(
        &mut self,
        t: &mut Tree,
        parent: u64,
        name: &str,
        data: &[u8],
        layout: Layout,
        gen: u64,
    ) -> (u64, Vec<u8>) {
        let ino = t.add(parent, name, S_IFREG | 0o644, gen);
        let mut exts = Vec::new();
        let mut content = data.to_vec();
        match layout {
            Layout::Inline => exts.push(Ext::Inline {
                data: data.to_vec(),
                ram: data.len() as u64,
                comp: 0,
            }),
            Layout::InlineCompressed(c) => exts.push(Ext::Inline {
                data: compress(c, data),
                ram: data.len() as u64,
                comp: c.raw(),
            }),
            Layout::Extents(max) => {
                let mut off = 0u64;
                for piece in data.chunks(max as usize) {
                    let (disk, disk_len) = self.alloc_data(piece);
                    exts.push(Ext::Reg {
                        off,
                        disk,
                        disk_len,
                        offset: 0,
                        num: disk_len,
                        ram: disk_len,
                        comp: 0,
                        gen,
                    });
                    off += piece.len() as u64;
                }
            }
            Layout::Compressed(c) => {
                let mut off = 0u64;
                for piece in data.chunks(128 * 1024) {
                    let mut padded = piece.to_vec();
                    padded.resize(align(piece.len() as u64, u64::from(SECTORSIZE)) as usize, 0);
                    let z = compress(c, &padded);
                    let (disk, disk_len) = self.alloc_data(&z);
                    exts.push(Ext::Reg {
                        off,
                        disk,
                        disk_len,
                        offset: 0,
                        num: padded.len() as u64,
                        ram: padded.len() as u64,
                        comp: c.raw(),
                        gen,
                    });
                    off += padded.len() as u64;
                }
            }
            Layout::Sparse => {
                let half = align((data.len() / 2) as u64, u64::from(SECTORSIZE)) as usize;
                let (a, b) = data.split_at(half);
                let (d1, l1) = self.alloc_data(a);
                exts.push(Ext::Reg {
                    off: 0,
                    disk: d1,
                    disk_len: l1,
                    offset: 0,
                    num: l1,
                    ram: l1,
                    comp: 0,
                    gen,
                });
                exts.push(Ext::Hole { off: l1, len: HOLE });
                let (d2, l2) = self.alloc_data(b);
                exts.push(Ext::Reg {
                    off: l1 + HOLE,
                    disk: d2,
                    disk_len: l2,
                    offset: 0,
                    num: l2,
                    ram: l2,
                    comp: 0,
                    gen,
                });
                let (d3, l3) = self.alloc_data(&[0xEE; 4096]);
                exts.push(Ext::Prealloc {
                    off: l1 + HOLE + l2,
                    disk: d3,
                    disk_len: l3,
                    gen,
                });
                content = a.to_vec();
                content.resize(l1 as usize + HOLE as usize, 0);
                content.extend_from_slice(b);
                content.resize(content.len() + 1000, 0);
            }
        }
        let i = t.inodes.get_mut(&ino).unwrap();
        i.exts = exts;
        i.size = content.len() as u64;
        (ino, content)
    }

    /// Creates a file whose extents sit at the given logical data addresses.
    pub fn add_file_at(
        &mut self,
        t: &mut Tree,
        parent: u64,
        name: &str,
        parts: &[(u64, Vec<u8>)],
        gen: u64,
    ) -> (u64, Vec<u8>) {
        let ino = t.add(parent, name, S_IFREG | 0o644, gen);
        let mut exts = Vec::new();
        let mut content = Vec::new();
        for (logical, data) in parts {
            self.write_data(*logical, data);
            let len = align(data.len() as u64, u64::from(SECTORSIZE));
            exts.push(Ext::Reg {
                off: content.len() as u64,
                disk: *logical,
                disk_len: len,
                offset: 0,
                num: len,
                ram: len,
                comp: 0,
                gen,
            });
            content.extend_from_slice(data);
            content.resize(
                align(content.len() as u64, u64::from(SECTORSIZE)) as usize,
                0,
            );
        }
        let i = t.inodes.get_mut(&ino).unwrap();
        i.exts = exts;
        i.size = content.len() as u64;
        (ino, content)
    }

    fn root_item(&self, sv: &Subvol<'_>, bytenr: u64, level: u8, gen: u64) -> Vec<u8> {
        let mut b = vec![0u8; 439];
        put(&mut b, 0, &1u64.to_le_bytes());
        put(&mut b, 16, &3u64.to_le_bytes());
        put(&mut b, 40, &1u32.to_le_bytes());
        put(&mut b, 52, &(S_IFDIR | 0o755).to_le_bytes());
        put(&mut b, 160, &gen.to_le_bytes());
        put(&mut b, 168, &256u64.to_le_bytes());
        put(&mut b, 176, &bytenr.to_le_bytes());
        put(&mut b, 192, &(16384u64).to_le_bytes());
        let flags = u64::from(sv.readonly);
        put(&mut b, 208, &flags.to_le_bytes());
        put(&mut b, 216, &1u32.to_le_bytes());
        b[238] = level;
        put(&mut b, 239, &gen.to_le_bytes());
        put(&mut b, 247, &uuid_for(sv.id));
        if let Some(src) = sv.snapshot_of {
            put(&mut b, 263, &uuid_for(src));
        }
        put(&mut b, 295, &gen.to_le_bytes());
        put(&mut b, 303, &sv.otransid.to_le_bytes());
        put(&mut b, 327, &timespec(BASE_TIME + gen as i64 * 60, 0));
        put(
            &mut b,
            339,
            &timespec(BASE_TIME + sv.otransid as i64 * 60, 0),
        );
        b
    }

    /// Commits a new generation holding `subvols` (which must include tree 5).
    pub fn commit(&mut self, subvols: &[Subvol<'_>]) -> u64 {
        self.gen += 1;
        let g = self.gen;
        let mut fs_blocks: Vec<(u64, u8)> = Vec::new();
        let mut roots: Vec<(Subvol<'_>, u64, u8)> = Vec::new();
        let mut data: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for sv in subvols {
            let (root, level, blocks) = self.write_tree(sv.id, g, &sv.tree.items());
            fs_blocks.extend(blocks.iter().map(|&b| (b, 0)));
            roots.push((*sv, root, level));
            for (d, l, eg) in sv.tree.data_extents() {
                data.insert(d, (l, eg));
            }
        }
        // Extent tree: data extents and tree blocks of the filesystem and chunk trees.
        let mut ext_items = Vec::new();
        let mut seen = HashSet::new();
        let mut all_blocks = fs_blocks.clone();
        all_blocks.extend(self.chunk_blocks.iter().map(|&b| (b, 0u8)));
        for (b, level) in &all_blocks {
            if seen.insert(*b) {
                let mut v = Vec::new();
                v.extend_from_slice(&1u64.to_le_bytes());
                v.extend_from_slice(&g.to_le_bytes());
                v.extend_from_slice(&2u64.to_le_bytes());
                ext_items.push((Key::new(*b, kt::METADATA_ITEM, u64::from(*level)), v));
            }
        }
        for (d, (l, eg)) in &data {
            let mut v = Vec::new();
            v.extend_from_slice(&1u64.to_le_bytes());
            v.extend_from_slice(&eg.to_le_bytes());
            v.extend_from_slice(&1u64.to_le_bytes());
            ext_items.push((Key::new(*d, kt::EXTENT_ITEM, *l), v));
        }
        ext_items.sort_by_key(|(k, _)| *k);
        let (extent_root, extent_level, _) = self.write_tree(2, g, &ext_items);
        // Root tree.
        let mut items = Vec::new();
        let mut ext_root_sv = Subvol::top(subvols[0].tree);
        ext_root_sv.id = 2;
        items.push((
            Key::new(2, kt::ROOT_ITEM, 0),
            self.root_item(&ext_root_sv, extent_root, extent_level, g),
        ));
        let mut fs_root = (0, 0);
        for (sv, root, level) in &roots {
            let off = if sv.snapshot_of.is_some() {
                sv.otransid
            } else {
                0
            };
            items.push((
                Key::new(sv.id, kt::ROOT_ITEM, off),
                self.root_item(sv, *root, *level, g),
            ));
            if sv.id == 5 {
                fs_root = (*root, *level);
            }
            if let Some((ptree, dirid, name)) = sv.link {
                let mut r = Vec::new();
                r.extend_from_slice(&dirid.to_le_bytes());
                r.extend_from_slice(&3u64.to_le_bytes());
                r.extend_from_slice(&(name.len() as u16).to_le_bytes());
                r.extend_from_slice(name.as_bytes());
                items.push((Key::new(ptree, kt::ROOT_REF, sv.id), r.clone()));
                items.push((Key::new(sv.id, kt::ROOT_BACKREF, ptree), r));
            }
        }
        let def = dir_item(Key::new(5, kt::ROOT_ITEM, u64::MAX), g, 2, b"default");
        items.push((
            Key::new(6, kt::DIR_ITEM, checksum::name_hash(b"default")),
            def,
        ));
        items.sort_by_key(|(k, _)| *k);
        let (tree_root, tree_level, _) = self.write_tree(1, g, &items);
        self.commits.push(Commit {
            gen: g,
            tree_root,
            tree_level,
            extent_root,
            extent_level,
            fs_root: fs_root.0,
            fs_level: fs_root.1,
            fs_gen: g,
        });
        g
    }

    fn superblock(&self, at: u64) -> Vec<u8> {
        let last = *self.commits.last().expect("no commit");
        let mut b = vec![0u8; 4096];
        put(&mut b, 0x20, &self.fsid);
        put(&mut b, 0x30, &at.to_le_bytes());
        put(&mut b, 0x40, b"_BHRfS_M");
        put(&mut b, 0x48, &last.gen.to_le_bytes());
        put(&mut b, 0x50, &last.tree_root.to_le_bytes());
        put(&mut b, 0x58, &self.chunk_root.to_le_bytes());
        put(&mut b, 0x70, &IMAGE_LEN.to_le_bytes());
        put(&mut b, 0x78, &(8 * MIB).to_le_bytes());
        put(&mut b, 0x80, &6u64.to_le_bytes());
        put(&mut b, 0x88, &1u64.to_le_bytes());
        put(&mut b, 0x90, &SECTORSIZE.to_le_bytes());
        put(&mut b, 0x94, &NODESIZE.to_le_bytes());
        put(&mut b, 0x98, &NODESIZE.to_le_bytes());
        put(&mut b, 0x9c, &SECTORSIZE.to_le_bytes());
        put(&mut b, 0xa4, &1u64.to_le_bytes());
        put(&mut b, 0xbc, &0x161u64.to_le_bytes());
        put(&mut b, 0xc4, &self.csum.raw().to_le_bytes());
        b[0xc6] = last.tree_level;
        b[0xc7] = 0;
        // dev_item
        put(&mut b, 0xc9, &1u64.to_le_bytes());
        put(&mut b, 0xc9 + 8, &IMAGE_LEN.to_le_bytes());
        put(&mut b, 0xc9 + 32, &SECTORSIZE.to_le_bytes());
        put(&mut b, 0xc9 + 66, &self.dev_uuid);
        put(&mut b, 0xc9 + 82, &self.fsid);
        put(&mut b, 0x12b, self.label.as_bytes());
        // sys_chunk_array: the SYSTEM chunk.
        let (k, c) = Self::chunks().remove(0);
        let mut arr = k.encode().to_vec();
        arr.extend_from_slice(&c);
        put(&mut b, 0xa0, &(arr.len() as u32).to_le_bytes());
        put(&mut b, 0x32b, &arr);
        // Backup roots: the last four commits, in ring order.
        for c in self.commits.iter().rev().take(4) {
            let slot = (c.gen % 4) as usize;
            let at = 0xb2b + slot * 168;
            let vals = [
                c.tree_root,
                c.gen,
                self.chunk_root,
                1,
                c.extent_root,
                c.gen,
                c.fs_root,
                c.fs_gen,
                0,
                0,
                0,
                0,
                IMAGE_LEN,
                8 * MIB,
                1,
            ];
            for (i, v) in vals.iter().enumerate() {
                put(&mut b, at + i * 8, &v.to_le_bytes());
            }
            b[at + 152] = c.tree_level;
            b[at + 153] = 0;
            b[at + 154] = c.extent_level;
            b[at + 155] = c.fs_level;
        }
        assert!(set_block_checksum(self.csum, &mut b));
        b
    }

    /// The finished image (superblock at 64 KiB and its mirror at 64 MiB).
    pub fn finish(&self) -> Vec<u8> {
        let mut img = self.img.clone();
        for at in [0x1_0000u64, 0x400_0000] {
            let sb = self.superblock(at);
            put(&mut img, at as usize, &sb);
        }
        img
    }
}

/// Deterministic pseudo-random bytes.
pub fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Compressible text.
pub fn text(seed: u64, len: usize) -> Vec<u8> {
    let mut s = Vec::new();
    let mut i = seed;
    while s.len() < len {
        s.extend_from_slice(
            format!("line {i}: the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
        i += 1;
    }
    s.truncate(len);
    s
}

/// What the standard fixture contains.
pub struct Fixture {
    pub image: Vec<u8>,
    /// Live files: path → content.
    pub live: BTreeMap<String, Vec<u8>>,
    /// Live directories.
    pub dirs: Vec<String>,
    /// Deleted files: path → content.
    pub deleted: BTreeMap<String, Vec<u8>>,
    /// Logical address of the deleted report's data.
    pub report_extent: u64,
    pub current_gen: u64,
}

/// The standard scenario:
///
/// * gen 2: base tree, `/home` subvolume, `/projects/alpha/notes/ancient.txt` and
///   `/tmp/scratch.dat`;
/// * gen 3: `/projects` and `/tmp` deleted (only orphaned leaves remember them),
///   `/snaponly.txt` created and a read-only snapshot `/snap` (tree 257) taken;
/// * gen 4: `/snaponly.txt` deleted (only the snapshot remembers it); `/recent/*`
///   created;
/// * gen 5: `/docs/later.txt` added;
/// * gen 6: `/recent/report.txt`, `notes.txt` and `partial.bin` deleted;
/// * gen 7: `/docs/overwriter.bin` reuses the report's extent and half of partial.bin.
///
/// Backup roots hold generations 4–7. Two hand-made orphan leaves (gen 3) describe a
/// directory without a name (`#900`) and a file whose parent is unknown (`#950`).
pub fn standard(csum: CsumType) -> Fixture {
    let mut im = Image::new(csum);
    let mut live = BTreeMap::new();
    let mut deleted = BTreeMap::new();
    let mut t = Tree::new(2);
    let g = 2;
    let docs = t.mkdir(256, "docs", g);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "readme.txt",
        b"Hello Btrfs!\n",
        Layout::Inline,
        g,
    );
    live.insert("/docs/readme.txt".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "big.bin",
        &noise(1, 200_000),
        Layout::Extents(65536),
        g,
    );
    live.insert("/docs/big.bin".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "sparse.bin",
        &noise(2, 20_000),
        Layout::Sparse,
        g,
    );
    live.insert("/docs/sparse.bin".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "zlib.txt",
        &text(1, 300_000),
        Layout::Compressed(Comp::Zlib),
        g,
    );
    live.insert("/docs/zlib.txt".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "zstd.txt",
        &text(2, 300_000),
        Layout::Compressed(Comp::Zstd),
        g,
    );
    live.insert("/docs/zstd.txt".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "lzo.txt",
        &text(3, 150_000),
        Layout::Compressed(Comp::Lzo),
        g,
    );
    live.insert("/docs/lzo.txt".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "inline-zlib.txt",
        &text(4, 1500),
        Layout::InlineCompressed(Comp::Zlib),
        g,
    );
    live.insert("/docs/inline-zlib.txt".to_string(), c);
    let photos = t.mkdir(256, "photos", g);
    let y = t.mkdir(photos, "2024", g);
    let trip = t.mkdir(y, "trip", g);
    let (_, c) = im.add_file(
        &mut t,
        trip,
        "img001.jpg",
        &noise(3, 50_000),
        Layout::Extents(1 << 20),
        g,
    );
    live.insert("/photos/2024/trip/img001.jpg".to_string(), c);
    t.symlink(256, "link", "docs/readme.txt", g);
    live.insert("/link".to_string(), b"docs/readme.txt".to_vec());
    // Things that will be deleted at gen 3 and survive only in orphaned leaves.
    let projects = t.mkdir(256, "projects", g);
    let alpha = t.mkdir(projects, "alpha", g);
    let notes = t.mkdir(alpha, "notes", g);
    let (_, c) = im.add_file(
        &mut t,
        notes,
        "ancient.txt",
        &text(5, 10_000),
        Layout::Extents(1 << 20),
        g,
    );
    deleted.insert("/projects/alpha/notes/ancient.txt".to_string(), c);
    let (_, c) = im.add_file(
        &mut t,
        alpha,
        "plan.md",
        b"# plan\nship it\n",
        Layout::Inline,
        g,
    );
    deleted.insert("/projects/alpha/plan.md".to_string(), c);
    let tmp = t.mkdir(256, "tmp", g);
    let (_, c) = im.add_file(
        &mut t,
        tmp,
        "scratch.dat",
        &noise(4, 9000),
        Layout::Extents(1 << 20),
        g,
    );
    deleted.insert("/tmp/scratch.dat".to_string(), c);
    // The /home subvolume (tree 258).
    let mut home = Tree::new(2);
    let user = home.mkdir(256, "user", g);
    let (_, c) = im.add_file(
        &mut home,
        user,
        "doc.txt",
        &text(6, 5000),
        Layout::Extents(1 << 20),
        g,
    );
    live.insert("/home/user/doc.txt".to_string(), c);
    t.link_subvol(256, "home", 258);
    fn home_sv(h: &Tree) -> Subvol<'_> {
        Subvol {
            id: 258,
            tree: h,
            link: Some((5, 256, "home")),
            snapshot_of: None,
            readonly: false,
            otransid: 2,
        }
    }
    im.commit(&[Subvol::top(&t), home_sv(&home)]);

    // gen 3
    let g = 3;
    t.remove(projects);
    t.remove(tmp);
    let (_, c) = im.add_file(
        &mut t,
        256,
        "snaponly.txt",
        &text(7, 7000),
        Layout::Extents(1 << 20),
        g,
    );
    deleted.insert("/snaponly.txt".to_string(), c);
    let snap = t.clone();
    t.link_subvol(256, "snap", 257);
    fn snap_sv(s: &Tree) -> Subvol<'_> {
        Subvol {
            id: 257,
            tree: s,
            link: Some((5, 256, "snap")),
            snapshot_of: Some(5),
            readonly: true,
            otransid: 3,
        }
    }
    // Orphaned hand-made leaves.
    let mut lost = Vec::new();
    let dir_ino = Ino {
        mode: S_IFDIR | 0o755,
        size: 0,
        gen: 3,
        transid: 3,
        parent: 0,
        name: Vec::new(),
        index: 0,
        exts: Vec::new(),
    };
    lost.push((Key::new(900, kt::INODE_ITEM, 0), inode_item(&dir_ino)));
    for (ino, parent, name, body) in [
        (901u64, 900u64, "lost.txt", b"lost and found\n".to_vec()),
        (902, 950, "stray.txt", b"a stray file\n".to_vec()),
    ] {
        let f = Ino {
            mode: S_IFREG | 0o644,
            size: body.len() as u64,
            gen: 3,
            transid: 3,
            parent,
            name: name.as_bytes().to_vec(),
            index: 2,
            exts: Vec::new(),
        };
        lost.push((Key::new(ino, kt::INODE_ITEM, 0), inode_item(&f)));
        let mut r = 2u64.to_le_bytes().to_vec();
        r.extend_from_slice(&(name.len() as u16).to_le_bytes());
        r.extend_from_slice(name.as_bytes());
        lost.push((Key::new(ino, kt::INODE_REF, parent), r));
        let (_, e) = extent_item(&Ext::Inline {
            data: body.clone(),
            ram: body.len() as u64,
            comp: 0,
        });
        lost.push((Key::new(ino, kt::EXTENT_DATA, 0), e));
        let p = if parent == 900 { "#900" } else { "#950" };
        deleted.insert(format!("/$Orphans/top-level/{p}/{name}"), body);
    }
    im.write_stale_leaf(5, 3, lost);
    im.commit(&[Subvol::top(&t), home_sv(&home), snap_sv(&snap)]);

    // gen 4
    let g = 4;
    let s = t.find("/snaponly.txt").unwrap();
    t.remove(s);
    let recent = t.mkdir(256, "recent", g);
    let (report, c) = im.add_file(
        &mut t,
        recent,
        "report.txt",
        &noise(5, 16384),
        Layout::Extents(1 << 20),
        g,
    );
    deleted.insert("/recent/report.txt".to_string(), c);
    let report_extent = match &t.inodes[&report].exts[0] {
        Ext::Reg { disk, .. } => *disk,
        _ => unreachable!(),
    };
    let (_, c) = im.add_file(
        &mut t,
        recent,
        "notes.txt",
        &text(8, 200_000),
        Layout::Compressed(Comp::Zstd),
        g,
    );
    deleted.insert("/recent/notes.txt".to_string(), c);
    let (partial, c) = im.add_file(
        &mut t,
        recent,
        "partial.bin",
        &noise(6, 32768),
        Layout::Extents(16384),
        g,
    );
    deleted.insert("/recent/partial.bin".to_string(), c);
    let partial_b = match &t.inodes[&partial].exts[1] {
        Ext::Reg { disk, .. } => *disk,
        _ => unreachable!(),
    };
    im.commit(&[Subvol::top(&t), home_sv(&home), snap_sv(&snap)]);

    // gen 5
    let g = 5;
    let (_, c) = im.add_file(
        &mut t,
        docs,
        "later.txt",
        b"added later\n",
        Layout::Inline,
        g,
    );
    live.insert("/docs/later.txt".to_string(), c);
    im.commit(&[Subvol::top(&t), home_sv(&home), snap_sv(&snap)]);

    // gen 6
    for p in [
        "/recent/report.txt",
        "/recent/notes.txt",
        "/recent/partial.bin",
    ] {
        let i = t.find(p).unwrap();
        t.remove(i);
    }
    im.commit(&[Subvol::top(&t), home_sv(&home), snap_sv(&snap)]);

    // gen 7
    let g = 7;
    let (_, c) = im.add_file_at(
        &mut t,
        docs,
        "overwriter.bin",
        &[
            (report_extent, noise(7, 16384)),
            (partial_b, noise(8, 16384)),
        ],
        g,
    );
    live.insert("/docs/overwriter.bin".to_string(), c);
    let current_gen = im.commit(&[Subvol::top(&t), home_sv(&home), snap_sv(&snap)]);

    let dirs = [
        "/docs",
        "/photos",
        "/photos/2024",
        "/photos/2024/trip",
        "/home",
        "/home/user",
        "/recent",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    Fixture {
        image: im.finish(),
        live,
        dirs,
        deleted,
        report_extent,
        current_gen,
    }
}
