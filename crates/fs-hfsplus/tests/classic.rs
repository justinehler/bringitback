//! End-to-end tests on synthetic classic HFS ("Mac OS Standard") images.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bib_fs::{
    conformance, BibFsError, BlockSweep, EntryKind, EntrySource, FilesystemDriver, FilesystemKind,
    FsEntry, MountedFs, ProbeConfidence, ScanEvent, ScanMode, ScanOptions, SweepObserver,
    SweepReport, ORPHAN_DIR,
};
use bib_io::{BlockDevice, MemoryBlockDevice};
use fs_hfsplus::classic::encode_mac_roman;
use fs_hfsplus::HfsPlusDriver;

/// 2001-01-01 in HFS seconds.
const T0: u32 = 3_061_152_000;
const NODE: usize = 512;
const CT_NODES: u32 = 32;
const XT_NODES: u32 = 4;
const ALLOC_START: u16 = 4;

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

fn mr(s: &str) -> Vec<u8> {
    encode_mac_roman(s).expect("MacRoman name")
}

/// A catalog leaf key.
fn cat_key(parent: u32, name: &[u8]) -> Vec<u8> {
    let mut k = vec![(6 + name.len()) as u8, 0];
    k.extend_from_slice(&be32(parent));
    k.push(name.len() as u8);
    k.extend_from_slice(name);
    k
}

/// A catalog index key (padded to the maximum length).
fn index_key(parent: u32, name: &[u8]) -> Vec<u8> {
    let mut k = vec![0x25u8, 0];
    k.extend_from_slice(&be32(parent));
    k.push(name.len() as u8);
    k.extend_from_slice(name);
    k.resize(38, 0);
    k
}

fn record(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut r = key.to_vec();
    if r.len() % 2 == 1 {
        r.push(0);
    }
    r.extend_from_slice(data);
    r
}

fn folder_data(cnid: u32, valence: u16, create: u32) -> Vec<u8> {
    let mut d = vec![0u8; 70];
    d[0] = 1;
    d[4..6].copy_from_slice(&be16(valence));
    d[6..10].copy_from_slice(&be32(cnid));
    d[10..14].copy_from_slice(&be32(create));
    d[14..18].copy_from_slice(&be32(create + 60));
    d
}

fn ext_rec(ext: &[(u32, u32)]) -> [u8; 12] {
    let mut b = [0u8; 12];
    for (i, &(s, c)) in ext.iter().take(3).enumerate() {
        b[i * 4..i * 4 + 2].copy_from_slice(&be16(s as u16));
        b[i * 4 + 2..i * 4 + 4].copy_from_slice(&be16(c as u16));
    }
    b
}

fn file_data(cnid: u32, logical: u32, physical: u32, ext: &[(u32, u32)], create: u32) -> Vec<u8> {
    let mut d = vec![0u8; 102];
    d[0] = 2;
    d[4..8].copy_from_slice(b"TEXT");
    d[8..12].copy_from_slice(b"ttxt");
    d[20..24].copy_from_slice(&be32(cnid));
    d[26..30].copy_from_slice(&be32(logical));
    d[30..34].copy_from_slice(&be32(physical));
    d[44..48].copy_from_slice(&be32(create));
    d[48..52].copy_from_slice(&be32(create + 120));
    d[74..86].copy_from_slice(&ext_rec(ext));
    d
}

fn thread_data(folder: bool, parent: u32, name: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 46];
    d[0] = if folder { 3 } else { 4 };
    d[10..14].copy_from_slice(&be32(parent));
    d[14] = name.len() as u8;
    d[15..15 + name.len()].copy_from_slice(name);
    d
}

/// A B-tree node with `records`.
fn node(kind: u8, height: u8, records: &[Vec<u8>], flink: u32, blink: u32) -> Vec<u8> {
    let mut b = vec![0u8; NODE];
    b[0..4].copy_from_slice(&be32(flink));
    b[4..8].copy_from_slice(&be32(blink));
    b[8] = kind;
    b[9] = height;
    b[10..12].copy_from_slice(&be16(records.len() as u16));
    let mut off = 14usize;
    for (i, r) in records.iter().enumerate() {
        b[off..off + r.len()].copy_from_slice(r);
        b[NODE - 2 * (i + 1)..NODE - 2 * i].copy_from_slice(&be16(off as u16));
        off += r.len();
    }
    let n = records.len();
    b[NODE - 2 * (n + 1)..NODE - 2 * n].copy_from_slice(&be16(off as u16));
    assert!(off <= NODE - 2 * (n + 1), "node overflow");
    b
}

fn header_node(
    depth: u16,
    root: u32,
    leaf_recs: u32,
    first: u32,
    last: u32,
    nodes: u32,
    used: &[u32],
    max_key: u16,
) -> Vec<u8> {
    let mut hdr = vec![0u8; 106];
    hdr[0..2].copy_from_slice(&be16(depth));
    hdr[2..6].copy_from_slice(&be32(root));
    hdr[6..10].copy_from_slice(&be32(leaf_recs));
    hdr[10..14].copy_from_slice(&be32(first));
    hdr[14..18].copy_from_slice(&be32(last));
    hdr[18..20].copy_from_slice(&be16(NODE as u16));
    hdr[20..22].copy_from_slice(&be16(max_key));
    hdr[22..26].copy_from_slice(&be32(nodes));
    hdr[26..30].copy_from_slice(&be32(nodes - used.len() as u32));
    let mut map = vec![0u8; NODE - 14 - 106 - 128 - 8];
    for &u in used {
        map[(u / 8) as usize] |= 0x80 >> (u % 8);
    }
    node(1, 0, &[hdr, vec![0u8; 128], map], 0, 0)
}

/// A classic HFS image under construction.
struct Classic {
    abs: u32,
    nblocks: u16,
    img: Vec<u8>,
    used: Vec<bool>,
    next: u32,
    cnid: u32,
    name: Vec<u8>,
    xt_start: u32,
    xt_blocks: u32,
    ct_start: u32,
    ct_blocks: u32,
    /// Live catalog records (key, data).
    recs: Vec<(Vec<u8>, Vec<u8>)>,
    overflow: Vec<Vec<u8>>,
    /// Whole records left in the slack of the last catalog leaf.
    slack: Vec<Vec<u8>>,
    /// Records of catalog nodes freed from the tree (left in spare node slots).
    freed: Vec<Vec<Vec<u8>>>,
    files: u32,
    dirs: u32,
}

impl Classic {
    fn new(abs: u32, nblocks: u16, name: &str) -> Self {
        let len = ALLOC_START as usize * 512 + nblocks as usize * abs as usize + 1024;
        let mut v = Self {
            abs,
            nblocks,
            img: vec![0u8; len],
            used: vec![false; nblocks as usize],
            next: 0,
            cnid: 16,
            name: mr(name),
            xt_start: 0,
            xt_blocks: 0,
            ct_start: 0,
            ct_blocks: 0,
            recs: Vec::new(),
            overflow: Vec::new(),
            slack: Vec::new(),
            freed: Vec::new(),
            files: 0,
            dirs: 0,
        };
        v.xt_blocks = (XT_NODES * NODE as u32).div_ceil(abs);
        v.xt_start = v.alloc(v.xt_blocks);
        v.ct_blocks = (CT_NODES * NODE as u32).div_ceil(abs);
        v.ct_start = v.alloc(v.ct_blocks);
        let vn = v.name.clone();
        v.recs.push((cat_key(1, &vn), folder_data(2, 0, T0)));
        v.recs.push((cat_key(2, b""), thread_data(true, 1, &vn)));
        v
    }

    fn off(&self, block: u32) -> usize {
        ALLOC_START as usize * 512 + block as usize * self.abs as usize
    }

    fn alloc(&mut self, n: u32) -> u32 {
        let s = self.next;
        for b in s..s + n {
            self.used[b as usize] = true;
        }
        self.next += n;
        assert!(self.next <= u32::from(self.nblocks), "volume full");
        s
    }

    fn free(&mut self, start: u32, n: u32) {
        for b in start..start + n {
            self.used[b as usize] = false;
        }
    }

    fn write(&mut self, ext: &[(u32, u32)], content: &[u8]) {
        let mut pos = 0usize;
        for &(s, c) in ext {
            let n = (c * self.abs) as usize;
            let take = n.min(content.len().saturating_sub(pos));
            let o = self.off(s);
            self.img[o..o + take].copy_from_slice(&content[pos..pos + take]);
            pos += take;
        }
    }

    fn folder(&mut self, parent: u32, name: &str) -> u32 {
        let c = self.cnid;
        self.cnid += 1;
        let n = mr(name);
        self.recs
            .push((cat_key(parent, &n), folder_data(c, 0, T0 + c)));
        self.recs
            .push((cat_key(c, b""), thread_data(true, parent, &n)));
        self.dirs += 1;
        c
    }

    /// Allocates `pieces` extents (separated by one-block gaps) for `content`.
    fn extents_for(&mut self, content: &[u8], pieces: u32) -> Vec<(u32, u32)> {
        let blocks = (content.len() as u32).div_ceil(self.abs).max(1);
        let per = blocks.div_ceil(pieces);
        let mut ext = Vec::new();
        let mut left = blocks;
        while left > 0 {
            let n = per.min(left);
            let s = self.alloc(n);
            ext.push((s, n));
            left -= n;
            if pieces > 1 {
                self.alloc(1); // gap (allocated to something else)
            }
        }
        self.write(&ext, content);
        ext
    }

    fn file_rec(
        &mut self,
        parent: u32,
        name: &str,
        content: &[u8],
        pieces: u32,
    ) -> (u32, Vec<u8>, Vec<u8>, Vec<(u32, u32)>) {
        let c = self.cnid;
        self.cnid += 1;
        let ext = self.extents_for(content, pieces);
        let phys: u32 = ext.iter().map(|e| e.1).sum::<u32>() * self.abs;
        let key = cat_key(parent, &mr(name));
        let data = file_data(c, content.len() as u32, phys, &ext, T0 + c);
        (c, key, data, ext)
    }

    fn file(&mut self, parent: u32, name: &str, content: &[u8]) -> u32 {
        self.fragmented(parent, name, content, 1)
    }

    /// A file in `pieces` extents; extents past the third go to the extents overflow
    /// file.
    fn fragmented(&mut self, parent: u32, name: &str, content: &[u8], pieces: u32) -> u32 {
        let (c, key, data, ext) = self.file_rec(parent, name, content, pieces);
        let mut fb: u32 = ext.iter().take(3).map(|e| e.1).sum();
        for chunk in ext[ext.len().min(3)..].chunks(3) {
            let mut k = vec![7u8, 0];
            k.extend_from_slice(&be32(c));
            k.extend_from_slice(&be16(fb as u16));
            let mut r = k;
            r.extend_from_slice(&ext_rec(chunk));
            self.overflow.push(r);
            fb += chunk.iter().map(|e| e.1).sum::<u32>();
        }
        self.recs.push((key, data));
        self.files += 1;
        c
    }

    /// A deleted file whose record survives in catalog leaf slack.
    fn deleted_in_slack(&mut self, parent: u32, name: &str, content: &[u8]) -> u32 {
        let (c, key, data, ext) = self.file_rec(parent, name, content, 1);
        for &(s, n) in &ext {
            self.free(s, n);
        }
        self.slack.push(record(&key, &data));
        c
    }

    /// A deleted folder with one file, whose records survive in a freed catalog node.
    fn deleted_in_freed_node(
        &mut self,
        parent: u32,
        folder: &str,
        file: &str,
        content: &[u8],
    ) -> (u32, u32) {
        let d = self.cnid;
        self.cnid += 1;
        let (f, fkey, fdata, ext) = self.file_rec(d, file, content, 1);
        for &(s, n) in &ext {
            self.free(s, n);
        }
        let n = mr(folder);
        self.freed.push(vec![
            record(&cat_key(parent, &n), &folder_data(d, 1, T0 + d)),
            record(&cat_key(d, b""), &thread_data(true, parent, &n)),
            record(&fkey, &fdata),
        ]);
        (d, f)
    }

    /// Writes a classic catalog leaf node holding `records` into a block that is then
    /// left free (an orphaned node, e.g. from an earlier initialisation).
    fn orphan_node(&mut self, records: Vec<Vec<u8>>) -> u32 {
        let b = self.alloc((NODE as u32).div_ceil(self.abs));
        let n = node(0xFF, 1, &records, 0, 0);
        let o = self.off(b);
        self.img[o..o + NODE].copy_from_slice(&n);
        self.free(b, (NODE as u32).div_ceil(self.abs));
        b
    }

    /// File data written into free blocks (content of an orphaned record).
    fn orphan_data(&mut self, content: &[u8]) -> (u32, u32) {
        let n = (content.len() as u32).div_ceil(self.abs).max(1);
        let s = self.alloc(n);
        self.write(&[(s, n)], content);
        self.free(s, n);
        (s, n)
    }

    fn finish(mut self) -> Vec<u8> {
        // Catalog: sort live records, pack leaves.
        let upper = |n: &[u8]| {
            n.iter()
                .map(|c| c.to_ascii_uppercase())
                .collect::<Vec<u8>>()
        };
        self.recs.sort_by(|a, b| {
            let pa = u32::from_be_bytes(a.0[2..6].try_into().unwrap());
            let pb = u32::from_be_bytes(b.0[2..6].try_into().unwrap());
            pa.cmp(&pb)
                .then_with(|| upper(&a.0[7..]).cmp(&upper(&b.0[7..])))
        });
        let mut leaves: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        let mut first_keys: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut fill = 0usize;
        for (k, d) in &self.recs {
            let r = record(k, d);
            if fill + r.len() > 300 && !leaves.last().unwrap().is_empty() {
                leaves.push(Vec::new());
                fill = 0;
            }
            if leaves.last().unwrap().is_empty() {
                let p = u32::from_be_bytes(k[2..6].try_into().unwrap());
                first_keys.push((p, k[7..].to_vec()));
            }
            fill += r.len();
            leaves.last_mut().unwrap().push(r);
        }
        let nleaves = leaves.len() as u32;
        // Node numbers: 0 header, 1..=nleaves leaves, then the index node (if any),
        // then freed nodes.
        let index_node = (nleaves > 1).then_some(nleaves + 1);
        let mut next_node = nleaves + 1 + u32::from(index_node.is_some());
        let mut used: Vec<u32> = (0..=nleaves).collect();
        let mut nodes: Vec<(u32, Vec<u8>)> = Vec::new();
        for (i, l) in leaves.iter().enumerate() {
            let n = i as u32 + 1;
            let flink = if n < nleaves { n + 1 } else { 0 };
            let blink = n.saturating_sub(1);
            let mut b = node(0xFF, 1, l, flink, blink);
            if n == nleaves {
                // Deleted records in the slack of the last leaf.
                let free = u16::from_be_bytes(
                    b[NODE - 2 * (l.len() + 1)..NODE - 2 * l.len()]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let mut off = free;
                for s in &self.slack {
                    assert!(off + s.len() <= NODE - 2 * (l.len() + 1), "slack full");
                    b[off..off + s.len()].copy_from_slice(s);
                    off += s.len();
                }
            }
            nodes.push((n, b));
        }
        let (depth, root) = match index_node {
            Some(ix) => {
                used.push(ix);
                let recs: Vec<Vec<u8>> = first_keys
                    .iter()
                    .enumerate()
                    .map(|(i, (p, name))| {
                        let mut r = index_key(*p, name);
                        r.extend_from_slice(&be32(i as u32 + 1));
                        r
                    })
                    .collect();
                nodes.push((ix, node(0, 2, &recs, 0, 0)));
                (2, ix)
            }
            None => (1, 1),
        };
        for f in std::mem::take(&mut self.freed) {
            nodes.push((next_node, node(0xFF, 1, &f, 0, 0)));
            next_node += 1;
        }
        assert!(next_node <= CT_NODES);
        let total_recs = self.recs.len() as u32;
        nodes.push((
            0,
            header_node(depth, root, total_recs, 1, nleaves, CT_NODES, &used, 37),
        ));
        let ct = self.off(self.ct_start);
        for (n, b) in nodes {
            let o = ct + n as usize * NODE;
            self.img[o..o + NODE].copy_from_slice(&b);
        }
        // Extents overflow file.
        let xt = self.off(self.xt_start);
        if self.overflow.is_empty() {
            let h = header_node(0, 0, 0, 0, 0, XT_NODES, &[0], 7);
            self.img[xt..xt + NODE].copy_from_slice(&h);
        } else {
            let h = header_node(1, 1, self.overflow.len() as u32, 1, 1, XT_NODES, &[0, 1], 7);
            self.img[xt..xt + NODE].copy_from_slice(&h);
            let l = node(0xFF, 1, &self.overflow, 0, 0);
            self.img[xt + NODE..xt + 2 * NODE].copy_from_slice(&l);
        }
        // Volume bitmap (sector 3).
        for (b, &u) in self.used.iter().enumerate() {
            if u {
                self.img[3 * 512 + b / 8] |= 0x80 >> (b % 8);
            }
        }
        // MDB and alternate.
        let free = self.used.iter().filter(|u| !**u).count() as u16;
        let mut m = vec![0u8; 512];
        m[0..2].copy_from_slice(b"BD");
        m[2..6].copy_from_slice(&be32(T0));
        m[6..10].copy_from_slice(&be32(T0 + 1000));
        m[10..12].copy_from_slice(&be16(0x0100));
        m[14..16].copy_from_slice(&be16(3));
        m[18..20].copy_from_slice(&be16(self.nblocks));
        m[20..24].copy_from_slice(&be32(self.abs));
        m[24..28].copy_from_slice(&be32(self.abs * 4));
        m[28..30].copy_from_slice(&be16(ALLOC_START));
        m[30..34].copy_from_slice(&be32(self.cnid));
        m[34..36].copy_from_slice(&be16(free));
        m[36] = self.name.len() as u8;
        m[37..37 + self.name.len()].copy_from_slice(&self.name);
        m[84..88].copy_from_slice(&be32(self.files));
        m[88..92].copy_from_slice(&be32(self.dirs));
        m[130..134].copy_from_slice(&be32(XT_NODES * NODE as u32));
        m[134..146].copy_from_slice(&ext_rec(&[(self.xt_start, self.xt_blocks)]));
        m[146..150].copy_from_slice(&be32(CT_NODES * NODE as u32));
        m[150..162].copy_from_slice(&ext_rec(&[(self.ct_start, self.ct_blocks)]));
        self.img[1024..1536].copy_from_slice(&m);
        let alt = self.img.len() - 1024;
        self.img[alt..alt + 512].copy_from_slice(&m);
        self.img
    }
}

fn content(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn dev(img: Vec<u8>) -> Arc<MemoryBlockDevice> {
    Arc::new(MemoryBlockDevice::new(img))
}

fn mount(img: Vec<u8>) -> Box<dyn MountedFs> {
    HfsPlusDriver.open(dev(img)).expect("open")
}

/// Scans and keeps the last version of every id (deep scans stream recovered orphans
/// incrementally and re-send them when their placement improves).
fn scan(fs: &dyn MountedFs, mode: ScanMode) -> Vec<FsEntry> {
    let mut log = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| {
        if let ScanEvent::EntriesBatch(b) = ev {
            log.extend(b);
        }
    })
    .expect("scan");
    let out = last_wins(log);
    let problems = conformance::check_entries(&out);
    assert!(problems.is_empty(), "{problems:#?}");
    out
}

fn last_wins(log: Vec<FsEntry>) -> Vec<FsEntry> {
    let mut order: Vec<u64> = Vec::new();
    let mut last: HashMap<u64, FsEntry> = HashMap::new();
    for e in log {
        if !last.contains_key(&e.id) {
            order.push(e.id);
        }
        last.insert(e.id, e);
    }
    order
        .into_iter()
        .filter_map(|id| last.remove(&id))
        .collect()
}

fn find<'a>(es: &'a [FsEntry], path: &str) -> &'a FsEntry {
    es.iter().find(|e| e.path == path).unwrap_or_else(|| {
        let paths: Vec<_> = es.iter().map(|e| &e.path).collect();
        panic!("{path} not found in {paths:#?}")
    })
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size as usize];
    let mut pos = 0;
    while pos < out.len() {
        let n = fs.read_entry_at(e, pos as u64, &mut out[pos..]).unwrap();
        assert!(n > 0);
        pos += n;
    }
    out
}

fn sample() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut v = Classic::new(1024, 800, "Macintosh HD");
    let docs = v.folder(2, "Documents");
    let letters = v.folder(docs, "Lettres d’été");
    let a = content(1, 3000);
    v.file(letters, "Café crème", &a);
    let big = content(7, 40 * 1024 + 123);
    v.fragmented(docs, "Big/Report", &big, 7);
    v.file(2, "ReadMe", b"hello classic world");
    (v.finish(), a, big)
}

#[test]
fn probe_and_info() {
    let (img, _, _) = sample();
    let d = dev(img);
    let r = HfsPlusDriver.probe(d.as_ref()).expect("probe");
    assert_eq!(r.kind, FilesystemKind::Hfs);
    assert_eq!(r.confidence, ProbeConfidence::High);
    assert_eq!(r.label.as_deref(), Some("Macintosh HD"));
    assert_eq!(r.block_size, 1024);
    assert_eq!(r.details["signature"], "BD");
    assert_eq!(r.details["classic_hfs"], true);
    // Garbage and an HFS+ probe still behave.
    assert!(HfsPlusDriver
        .probe(&MemoryBlockDevice::new(vec![0u8; 1 << 16]))
        .is_none());
}

#[test]
fn live_tree_macroman_and_overflow_extents() {
    let (img, a, big) = sample();
    let fs = mount(img);
    assert_eq!(fs.info().details["classic_hfs"], true);
    let es = scan(fs.as_ref(), ScanMode::FastOnly);
    let root = find(&es, "/");
    assert_eq!(root.kind, EntryKind::Directory);
    let f = find(&es, "/Documents/Lettres d’été/Café crème");
    assert_eq!(f.size, 3000);
    assert!(!f.deleted);
    assert_eq!(f.source, EntrySource::Live);
    assert_eq!(read_all(fs.as_ref(), f), a);
    assert!(f.created.is_some() && f.modified.is_some());
    assert_eq!(f.fs_meta["file_type"], "TEXT");
    // `/` in an HFS name is shown as `:`.
    let b = find(&es, "/Documents/Big:Report");
    assert_eq!(b.size, big.len() as u64);
    assert!(b.extents.len() >= 7, "{:?}", b.extents);
    assert!(b.fs_meta.get("extents_incomplete").is_none());
    assert_eq!(read_all(fs.as_ref(), b), big);
    assert_eq!(
        read_all(fs.as_ref(), find(&es, "/ReadMe")),
        b"hello classic world"
    );
    assert!(!es.iter().any(|e| e.deleted));
}

#[test]
fn alternate_mdb_when_primary_damaged() {
    let (mut img, a, _) = sample();
    img[1024..1536].fill(0);
    let d = dev(img.clone());
    let r = HfsPlusDriver.probe(d.as_ref()).expect("probe");
    assert_eq!(r.confidence, ProbeConfidence::Medium);
    let fs = mount(img);
    let es = scan(fs.as_ref(), ScanMode::FastOnly);
    assert_eq!(
        read_all(
            fs.as_ref(),
            find(&es, "/Documents/Lettres d’été/Café crème")
        ),
        a
    );
}

#[test]
fn deleted_records_in_slack_and_freed_nodes() {
    let mut v = Classic::new(512, 1200, "Old Mac");
    let docs = v.folder(2, "Docs");
    v.file(docs, "keep.txt", b"kept");
    let gone = content(3, 1500);
    v.deleted_in_slack(docs, "gone.txt", &gone);
    let lost = content(9, 700);
    v.deleted_in_freed_node(2, "Trash Me", "inner.txt", &lost);
    let fs = mount(v.finish());

    let fast = scan(fs.as_ref(), ScanMode::FastOnly);
    let g = find(&fast, "/Docs/gone.txt");
    assert!(g.deleted);
    assert_eq!(g.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), g), gone);
    assert!(!fast.iter().any(|e| e.path.contains("Trash Me")));

    let deep = scan(fs.as_ref(), ScanMode::DeepMetadata);
    let d = find(&deep, "/Trash Me");
    assert!(d.deleted && d.kind == EntryKind::Directory);
    assert_eq!(d.source, EntrySource::DeletedOrphan);
    let i = find(&deep, "/Trash Me/inner.txt");
    assert_eq!(i.parent_id, Some(d.id));
    assert_eq!(read_all(fs.as_ref(), i), lost);
}

/// An "earlier initialisation" of the disk: catalog leaf nodes and file data left in
/// free blocks. Returns the image and the expected contents by path.
fn reinitialised() -> (Vec<u8>, HashMap<String, Vec<u8>>) {
    let mut v = Classic::new(1024, 2000, "Fresh");
    v.file(2, "new.txt", b"new volume");
    let mut want = HashMap::new();
    // Ten nodes of files whose folder (CNID 900) is only described at the end of the
    // sweep.
    let mut cnid = 1000u32;
    for n in 0..10 {
        let mut recs = Vec::new();
        for k in 0..2 {
            let body = content((n * 2 + k) as u8, 900 + 37 * (n * 2 + k) as usize);
            let (s, cnt) = v.orphan_data(&body);
            let name = format!("old{n}_{k}.dat");
            recs.push(record(
                &cat_key(900, &mr(&name)),
                &file_data(cnid, body.len() as u32, cnt * 1024, &[(s, cnt)], T0 + cnid),
            ));
            want.insert(format!("/Projets anciens/{name}"), body);
            cnid += 1;
        }
        v.orphan_node(recs);
    }
    // Spacer data so the folder's node is read well after the first flush.
    for _ in 0..40 {
        v.alloc(1);
    }
    v.orphan_node(vec![
        record(
            &cat_key(2, &mr("Projets anciens")),
            &folder_data(900, 20, T0 + 900),
        ),
        record(
            &cat_key(900, b""),
            &thread_data(true, 2, &mr("Projets anciens")),
        ),
    ]);
    (v.finish(), want)
}

#[test]
fn orphaned_catalog_in_free_space_plain_scan() {
    let (img, want) = reinitialised();
    let fs = mount(img);
    let es = scan(fs.as_ref(), ScanMode::DeepMetadata);
    for (path, body) in &want {
        let e = find(&es, path);
        assert!(e.deleted);
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(&read_all(fs.as_ref(), e), body, "{path}");
    }
    assert!(!find(&es, "/new.txt").deleted);
}

/// Feeds the whole device to the observer in small chunks.
struct TestSweep {
    dev: Arc<MemoryBlockDevice>,
    chunk: usize,
    running: Arc<AtomicBool>,
    stop_after: Option<u64>,
    ran: bool,
}

impl BlockSweep for TestSweep {
    fn run(&mut self, observer: &mut dyn SweepObserver) -> Result<SweepReport, BibFsError> {
        if self.ran {
            return Ok(SweepReport::default());
        }
        self.ran = true;
        self.running.store(true, Ordering::SeqCst);
        let len = self.dev.len();
        let mut off = 0u64;
        let mut buf = vec![0u8; self.chunk];
        while off < len {
            if self.stop_after.is_some_and(|s| off >= s) {
                self.running.store(false, Ordering::SeqCst);
                return Ok(SweepReport {
                    start_offset: 0,
                    bytes_scanned: off,
                    complete: false,
                });
            }
            let n = (len - off).min(self.chunk as u64) as usize;
            self.dev.read_exact_at(off, &mut buf[..n]).unwrap();
            observer.on_chunk(off, &buf[..n]);
            off += n as u64;
        }
        self.running.store(false, Ordering::SeqCst);
        Ok(SweepReport {
            start_offset: 0,
            bytes_scanned: len,
            complete: true,
        })
    }
}

#[test]
fn fused_sweep_streams_and_upgrades_orphans() {
    let (img, want) = reinitialised();
    let d = dev(img);
    let fs = HfsPlusDriver.open(d.clone()).unwrap();
    let running = Arc::new(AtomicBool::new(false));
    let mut sweep = TestSweep {
        dev: d,
        chunk: 3 * 1024 + 512, // nodes straddle chunk boundaries
        running: Arc::clone(&running),
        stop_after: None,
        ran: false,
    };
    let mid = Cell::new(0usize);
    let mut log: Vec<FsEntry> = Vec::new();
    fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                if running.load(Ordering::SeqCst) && !b.is_empty() {
                    mid.set(mid.get() + 1);
                }
                log.extend(b);
            }
        },
        &mut sweep,
    )
    .unwrap();
    assert!(sweep.ran);
    assert!(mid.get() >= 1, "nothing streamed during the sweep");
    // Last version of every id wins (the engine upgrades orphans in place).
    let mut sent: HashMap<u64, usize> = HashMap::new();
    for e in &log {
        *sent.entry(e.id).or_default() += 1;
    }
    let finals = last_wins(log.clone());
    let problems = conformance::check_entries(&finals);
    assert!(problems.is_empty(), "{problems:#?}");
    for (path, body) in &want {
        let e = find(&finals, path);
        assert_eq!(e.source, EntrySource::DeletedOrphan);
        assert_eq!(&read_all(fs.as_ref(), e), body);
        assert!(sent[&e.id] <= 2, "{path} sent {} times", sent[&e.id]);
    }
    // Files streamed before their folder turned up were first placed under
    // /$Orphans, then re-sent under the recovered folder.
    let upgraded = want
        .keys()
        .filter(|p| sent[&find(&finals, p).id] == 2)
        .count();
    assert!(upgraded >= 16, "only {upgraded} upgraded");
    let first = log
        .iter()
        .find(|e| e.name == "old0_0.dat")
        .expect("streamed early");
    assert!(first.path.starts_with(ORPHAN_DIR), "{}", first.path);
}

#[test]
fn fused_sweep_stopped_early_still_emits_and_cancels() {
    let (img, _) = reinitialised();
    let d = dev(img);
    let fs = HfsPlusDriver.open(d.clone()).unwrap();
    let mut sweep = TestSweep {
        dev: d,
        chunk: 4096,
        running: Arc::new(AtomicBool::new(false)),
        stop_after: Some(64 * 1024),
        ran: false,
    };
    let mut es = Vec::new();
    let r = fs.scan_with_sweep(
        &ScanOptions::new(ScanMode::FullWithCarve),
        &mut |ev| {
            if let ScanEvent::EntriesBatch(b) = ev {
                es.extend(b);
            }
        },
        &mut sweep,
    );
    assert!(matches!(r, Err(BibFsError::Cancelled)), "{r:?}");
    assert!(es.iter().any(|e| e.name == "old0_0.dat"));
    assert!(es.iter().any(|e| e.path == "/new.txt"));
}
