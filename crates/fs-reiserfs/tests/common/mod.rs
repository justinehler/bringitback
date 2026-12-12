//! Synthetic ReiserFS images (4 KiB blocks): the 3.6 format (superblock at 64 KiB,
//! v2 keys and stat data) and the old 3.5 format (superblock at 8 KiB, v1 keys and
//! stat data).
//!
//! ```text
//! root (1,2)  internal node 100 -> leaves 101, 102
//! /hello.txt (2,11)              direct item (tail only)
//! /docs (2,10)
//! /docs/tail.txt (10,12)         direct item
//! /docs/multi.bin (10,13)        indirect [200, 205, 206] + 500-byte direct tail
//! /docs/nested (10,14)
//! /docs/nested/deep.txt (14,15)  indirect [210]
//! /docs/nested/ln (14,16)        symlink -> ../tail.txt
//! /docs/nested/hidden.tmp (14,17) entry without DEH_Visible
//! object (10,18)                 stat data + tail, no directory entry
//! block 300 (free)   orphaned leaf: dir (10,20), file (20,21) [310, 311], file (2,22)
//! block 305 (free)   orphaned leaf: old docs item naming "old_photos" (10,20) and old
//!                    root item naming "gone.txt" (2,22)
//! block 40 (journal) copy of a leaf: file (10,23) and a docs item naming it
//! ```
//!
//! 3.6 stat data carries generation = object id. [`reused_ids`] adds leaves holding
//! two generations of one object id and stale copies of live objects.

#![allow(dead_code, clippy::indexing_slicing, clippy::unwrap_used)]

use std::collections::BTreeMap;

pub const BS: usize = 4096;
pub const BLOCKS: usize = 4096;
pub const ROOT: u32 = 100;
pub const ORPHAN_A: usize = 300;
pub const ORPHAN_B: usize = 305;
pub const JOURNAL_LEAF: usize = 40;
pub const REUSED_OLD: usize = 320;
pub const REUSED_NEW: usize = 322;
pub const STALE_LIVE: usize = 324;
const T0: u32 = 1_650_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    V36,
    V35,
}

pub struct Fixture {
    pub image: Vec<u8>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub format: Format,
}

pub fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u32)
                .wrapping_mul(13)
                .wrapping_add(u32::from(seed) * 101) as u8
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Ty {
    Sd,
    Indirect,
    Direct,
    Dirent,
}

struct It {
    dir_id: u32,
    oid: u32,
    offset: u64,
    ty: Ty,
    body: Vec<u8>,
    count: u16,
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

fn put_key(b: &mut [u8], o: usize, it: &It, f: Format) {
    put32(b, o, it.dir_id);
    put32(b, o + 4, it.oid);
    match f {
        Format::V36 => {
            let t: u64 = match it.ty {
                Ty::Sd => 0,
                Ty::Indirect => 1,
                Ty::Direct => 2,
                Ty::Dirent => 3,
            };
            put64(b, o + 8, (t << 60) | it.offset);
        }
        Format::V35 => {
            put32(b, o + 8, it.offset as u32);
            let u = match it.ty {
                Ty::Sd => 0,
                Ty::Indirect => 0xFFFF_FFFE,
                Ty::Direct => 0xFFFF_FFFF,
                Ty::Dirent => 500,
            };
            put32(b, o + 12, u);
        }
    }
}

fn leaf(items: &[It], f: Format) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put16(&mut b, 0, 1);
    put16(&mut b, 2, items.len() as u16);
    let mut loc = BS;
    for (i, it) in items.iter().enumerate() {
        loc -= it.body.len();
        b[loc..loc + it.body.len()].copy_from_slice(&it.body);
        let o = 24 + i * 24;
        put_key(&mut b, o, it, f);
        put16(&mut b, o + 16, it.count);
        put16(&mut b, o + 18, it.body.len() as u16);
        put16(&mut b, o + 20, loc as u16);
        put16(&mut b, o + 22, u16::from(f == Format::V36));
    }
    let free = loc - (24 + items.len() * 24);
    put16(&mut b, 4, free as u16);
    b
}

fn internal(children: &[(u32, usize)], keys: &[&It], f: Format) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put16(&mut b, 0, 2);
    put16(&mut b, 2, keys.len() as u16);
    for (i, k) in keys.iter().enumerate() {
        put_key(&mut b, 24 + i * 16, k, f);
    }
    let dc = 24 + keys.len() * 16;
    for (j, &(blk, used)) in children.iter().enumerate() {
        put32(&mut b, dc + j * 8, blk);
        put16(&mut b, dc + j * 8 + 4, used as u16);
    }
    let end = dc + children.len() * 8;
    put16(&mut b, 4, (BS - end) as u16);
    b
}

/// Stat data; `k` seeds the times (larger is newer), `generation` is stored on 3.6.
fn sd(f: Format, mode: u16, size: u64, nlink: u32, k: u32, generation: u32) -> Vec<u8> {
    match f {
        Format::V36 => {
            let mut b = vec![0u8; 44];
            put16(&mut b, 0, mode);
            put32(&mut b, 4, nlink);
            put64(&mut b, 8, size);
            put32(&mut b, 16, 1000);
            put32(&mut b, 20, 100);
            put32(&mut b, 24, T0 + 30 + k);
            put32(&mut b, 28, T0 + 10 + k);
            put32(&mut b, 32, T0 + 20 + k);
            put32(&mut b, 36, size.div_ceil(512) as u32);
            put32(&mut b, 40, generation);
            b
        }
        Format::V35 => {
            let mut b = vec![0u8; 32];
            put16(&mut b, 0, mode);
            put16(&mut b, 2, nlink as u16);
            put16(&mut b, 4, 1000);
            put16(&mut b, 6, 100);
            put32(&mut b, 8, size as u32);
            put32(&mut b, 12, T0 + 30 + k);
            put32(&mut b, 16, T0 + 10 + k);
            put32(&mut b, 20, T0 + 20 + k);
            put32(&mut b, 24, size.div_ceil(512) as u32);
            put32(&mut b, 28, 1);
            b
        }
    }
}

/// A directory item body: entries `(dir_id, objectid, name, visible)`.
fn dirents(f: Format, entries: &[(u32, u32, &str, bool)]) -> Vec<u8> {
    let n = entries.len();
    let names: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| {
            let mut v = e.2.as_bytes().to_vec();
            if f == Format::V36 {
                v.resize(v.len().div_ceil(8) * 8, 0);
            }
            v
        })
        .collect();
    let total = n * 16 + names.iter().map(Vec::len).sum::<usize>();
    let mut b = vec![0u8; total];
    let mut loc = total;
    for (i, (e, name)) in entries.iter().zip(&names).enumerate() {
        loc -= name.len();
        b[loc..loc + name.len()].copy_from_slice(name);
        let o = i * 16;
        let hash = match e.2 {
            "." => 1,
            ".." => 2,
            _ => ((i as u32 + 3) << 7) | 1,
        };
        put32(&mut b, o, hash);
        put32(&mut b, o + 4, e.0);
        put32(&mut b, o + 8, e.1);
        put16(&mut b, o + 12, loc as u16);
        put16(&mut b, o + 14, if e.3 { 4 | 1 } else { 1 });
    }
    b
}

const DIR: u16 = 0o040_755;
const REG: u16 = 0o100_644;
const LNK: u16 = 0o120_777;

fn sd_item(f: Format, dir_id: u32, oid: u32, mode: u16, size: u64) -> It {
    sd_item_gen(f, dir_id, oid, mode, size, oid, oid)
}

fn sd_item_gen(
    f: Format,
    dir_id: u32,
    oid: u32,
    mode: u16,
    size: u64,
    k: u32,
    generation: u32,
) -> It {
    It {
        dir_id,
        oid,
        offset: 0,
        ty: Ty::Sd,
        body: sd(
            f,
            mode,
            size,
            if mode == DIR { 2 } else { 1 },
            k,
            generation,
        ),
        count: 0xFFFF,
    }
}

fn dir_items(
    f: Format,
    dir_id: u32,
    oid: u32,
    parent: (u32, u32),
    kids: &[(u32, u32, &str, bool)],
) -> Vec<It> {
    let mut all = vec![(dir_id, oid, ".", true), (parent.0, parent.1, "..", true)];
    all.extend_from_slice(kids);
    let body = dirents(f, &all);
    vec![
        sd_item(f, dir_id, oid, DIR, body.len() as u64),
        It {
            dir_id,
            oid,
            offset: 1,
            ty: Ty::Dirent,
            count: all.len() as u16,
            body,
        },
    ]
}

/// A directory item only (an old version of a directory).
fn dir_item_only(
    f: Format,
    dir_id: u32,
    oid: u32,
    parent: (u32, u32),
    kids: &[(u32, u32, &str, bool)],
) -> It {
    let mut all = vec![(dir_id, oid, ".", true), (parent.0, parent.1, "..", true)];
    all.extend_from_slice(kids);
    let body = dirents(f, &all);
    It {
        dir_id,
        oid,
        offset: 1,
        ty: Ty::Dirent,
        count: all.len() as u16,
        body,
    }
}

fn direct(dir_id: u32, oid: u32, at: u64, data: &[u8], f: Format) -> It {
    let mut body = data.to_vec();
    if f == Format::V36 {
        body.resize(body.len().div_ceil(8) * 8, 0);
    }
    It {
        dir_id,
        oid,
        offset: at + 1,
        ty: Ty::Direct,
        body,
        count: 0xFFFF,
    }
}

fn indirect(dir_id: u32, oid: u32, ptrs: &[u32]) -> It {
    let mut body = Vec::new();
    for p in ptrs {
        body.extend_from_slice(&p.to_le_bytes());
    }
    It {
        dir_id,
        oid,
        offset: 1,
        ty: Ty::Indirect,
        body,
        count: 0,
    }
}

pub fn build(f: Format) -> Fixture {
    let mut img = vec![0u8; BLOCKS * BS];
    let mut alloc = vec![false; BLOCKS];
    let mut files = BTreeMap::new();
    let (sb_off, journal_start) = match f {
        Format::V36 => (65_536usize, 18usize),
        Format::V35 => (8192, 4),
    };
    let sb_blk = sb_off / BS;
    let journal_size = 63usize;
    for a in alloc.iter_mut().take(journal_start + journal_size + 1) {
        *a = true;
    }

    // ---- Content.
    let hello = b"hello from a ReiserFS tail!\n".to_vec();
    files.insert("/hello.txt".to_string(), hello.clone());
    let tail = pattern(12, 100);
    files.insert("/docs/tail.txt".to_string(), tail.clone());
    let multi = pattern(13, 3 * BS + 500);
    files.insert("/docs/multi.bin".to_string(), multi.clone());
    for (k, blk) in [200usize, 205, 206].iter().enumerate() {
        img[blk * BS..(blk + 1) * BS].copy_from_slice(&multi[k * BS..(k + 1) * BS]);
        alloc[*blk] = true;
    }
    let deep = pattern(15, BS);
    img[210 * BS..211 * BS].copy_from_slice(&deep);
    alloc[210] = true;
    files.insert("/docs/nested/deep.txt".to_string(), deep.clone());
    let target = b"../tail.txt".to_vec();
    let hidden = b"temporary".to_vec();
    files.insert("hidden".to_string(), hidden.clone());
    let unreach = b"unlinked but still in the tree".to_vec();
    files.insert("unreachable".to_string(), unreach.clone());

    // ---- Live tree: two leaves under one internal node.
    let mut l1: Vec<It> = Vec::new();
    l1.extend(dir_items(
        f,
        1,
        2,
        (0, 1),
        &[(2, 10, "docs", true), (2, 11, "hello.txt", true)],
    ));
    l1.extend(dir_items(
        f,
        2,
        10,
        (1, 2),
        &[
            (10, 12, "tail.txt", true),
            (10, 13, "multi.bin", true),
            (10, 14, "nested", true),
        ],
    ));
    l1.push(sd_item(f, 2, 11, REG, hello.len() as u64));
    l1.push(direct(2, 11, 0, &hello, f));
    let mut l2: Vec<It> = vec![
        sd_item(f, 10, 12, REG, tail.len() as u64),
        direct(10, 12, 0, &tail, f),
        sd_item(f, 10, 13, REG, multi.len() as u64),
        indirect(10, 13, &[200, 205, 206]),
        direct(10, 13, 3 * BS as u64, &multi[3 * BS..], f),
    ];
    l2.extend(dir_items(
        f,
        10,
        14,
        (2, 10),
        &[
            (14, 15, "deep.txt", true),
            (14, 16, "ln", true),
            (14, 17, "hidden.tmp", false),
        ],
    ));
    l2.push(sd_item(f, 14, 15, REG, deep.len() as u64));
    l2.push(indirect(14, 15, &[210]));
    l2.push(sd_item(f, 14, 16, LNK, target.len() as u64));
    l2.push(direct(14, 16, 0, &target, f));
    l2.push(sd_item(f, 14, 17, REG, hidden.len() as u64));
    l2.push(direct(14, 17, 0, &hidden, f));
    l2.push(sd_item(f, 10, 18, REG, unreach.len() as u64));
    l2.push(direct(10, 18, 0, &unreach, f));
    let b1 = leaf(&l1, f);
    let b2 = leaf(&l2, f);
    let used = |b: &[u8]| BS - u16::from_le_bytes([b[4], b[5]]) as usize;
    let root = internal(&[(101, used(&b1)), (102, used(&b2))], &[&l2[0]], f);
    for (blk, b) in [(100usize, &root), (101, &b1), (102, &b2)] {
        img[blk * BS..(blk + 1) * BS].copy_from_slice(b);
        alloc[blk] = true;
    }

    // ---- Orphaned leaves in free space.
    let sunset = pattern(21, 8000);
    img[310 * BS..310 * BS + BS].copy_from_slice(&sunset[..BS]);
    img[311 * BS..311 * BS + (8000 - BS)].copy_from_slice(&sunset[BS..]);
    files.insert("sunset".to_string(), sunset.clone());
    let gone = b"this file was deleted from the root".to_vec();
    files.insert("gone".to_string(), gone.clone());
    let mut a: Vec<It> = Vec::new();
    a.extend(dir_items(
        f,
        10,
        20,
        (2, 10),
        &[(20, 21, "sunset.jpg", true)],
    ));
    a.push(sd_item(f, 20, 21, REG, sunset.len() as u64));
    a.push(indirect(20, 21, &[310, 311]));
    a.push(sd_item(f, 2, 22, REG, gone.len() as u64));
    a.push(direct(2, 22, 0, &gone, f));
    img[ORPHAN_A * BS..(ORPHAN_A + 1) * BS].copy_from_slice(&leaf(&a, f));
    let bitems = vec![
        dir_item_only(
            f,
            1,
            2,
            (0, 1),
            &[
                (2, 10, "docs", true),
                (2, 11, "hello.txt", true),
                (2, 22, "gone.txt", true),
            ],
        ),
        dir_item_only(
            f,
            2,
            10,
            (1, 2),
            &[(10, 12, "tail.txt", true), (10, 20, "old_photos", true)],
        ),
    ];
    img[ORPHAN_B * BS..(ORPHAN_B + 1) * BS].copy_from_slice(&leaf(&bitems, f));

    // ---- A journal copy of a leaf.
    let journaled = b"only the journal remembers me".to_vec();
    files.insert("journaled".to_string(), journaled.clone());
    let j = vec![
        dir_item_only(
            f,
            2,
            10,
            (1, 2),
            &[(10, 12, "tail.txt", true), (10, 23, "journaled.txt", true)],
        ),
        sd_item(f, 10, 23, REG, journaled.len() as u64),
        direct(10, 23, 0, &journaled, f),
    ];
    img[JOURNAL_LEAF * BS..(JOURNAL_LEAF + 1) * BS].copy_from_slice(&leaf(&j, f));

    // ---- Bitmap and superblock.
    let bm_blk = sb_blk + 1;
    for (b, a) in alloc.iter().enumerate() {
        if *a {
            img[bm_blk * BS + b / 8] |= 1 << (b % 8);
        }
    }
    let free = alloc.iter().filter(|a| !**a).count() as u32;
    let mut s = vec![0u8; 204];
    put32(&mut s, 0, BLOCKS as u32);
    put32(&mut s, 4, free);
    put32(&mut s, 8, ROOT);
    put32(&mut s, 12, journal_start as u32);
    put32(&mut s, 20, journal_size as u32);
    put32(&mut s, 24, 1024);
    put16(&mut s, 44, BS as u16);
    put16(&mut s, 46, 1024);
    put16(&mut s, 48, 24);
    put16(&mut s, 50, 1);
    match f {
        Format::V36 => {
            s[52..61].copy_from_slice(b"ReIsEr2Fs");
            put16(&mut s, 72, 2);
            s[84..100].copy_from_slice(&[
                0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05,
                0x06, 0x07,
            ]);
            s[100..108].copy_from_slice(b"REISER36");
        }
        Format::V35 => {
            s[52..60].copy_from_slice(b"ReIsErFs");
            put16(&mut s, 72, 0);
        }
    }
    put32(&mut s, 64, 3);
    put16(&mut s, 68, 3);
    put16(&mut s, 70, 1);
    img[sb_off..sb_off + 204].copy_from_slice(&s);
    Fixture {
        image: img,
        files,
        format: f,
    }
}

/// [`build`] plus free-space leaves with two generations of object (2, 30): the older
/// one (generation 7) a one-block file at block 330, the newer one (generation 9) a
/// tail. On 3.6 also a stale leaf of live object (10, 12) from generation 3 and a copy
/// of live object (10, 13) from its own generation (an old copy, not another object).
pub fn reused_ids(f: Format) -> Fixture {
    let mut fx = build(f);
    let old = pattern(30, BS);
    let new = b"the object id was reused for this file".to_vec();
    let img = &mut fx.image;
    img[330 * BS..331 * BS].copy_from_slice(&old);
    let a = vec![
        sd_item_gen(f, 2, 30, REG, BS as u64, 30, 7),
        indirect(2, 30, &[330]),
    ];
    img[REUSED_OLD * BS..(REUSED_OLD + 1) * BS].copy_from_slice(&leaf(&a, f));
    let b = vec![
        sd_item_gen(f, 2, 30, REG, new.len() as u64, 40, 9),
        direct(2, 30, 0, &new, f),
    ];
    img[REUSED_NEW * BS..(REUSED_NEW + 1) * BS].copy_from_slice(&leaf(&b, f));
    fx.files.insert("reused_old".into(), old);
    fx.files.insert("reused_new".into(), new);
    if f == Format::V36 {
        let stale = b"an older file that had object id 12".to_vec();
        let c = vec![
            sd_item_gen(f, 10, 12, REG, stale.len() as u64, 1, 3),
            direct(10, 12, 0, &stale, f),
            sd_item_gen(f, 10, 13, REG, 10, 2, 13),
            direct(10, 13, 0, b"0123456789", f),
        ];
        img[STALE_LIVE * BS..(STALE_LIVE + 1) * BS].copy_from_slice(&leaf(&c, f));
        fx.files.insert("stale".into(), stale);
    }
    fx
}
