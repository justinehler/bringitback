//! A deterministic exFAT image builder: main and backup boot regions with checksums,
//! allocation bitmap, compressed up-case table, entry sets with checksums and name
//! hashes, contiguous (`NoFatChain`) and FAT-chained files, deletion that clears the
//! `InUse` bits and bitmap bits (leaving the FAT alone), and quick formatting.

#![allow(dead_code)]

use std::collections::HashMap;

pub const BPS: usize = 512;
pub const ROOT: u32 = 0;

#[derive(Debug, Clone)]
pub struct ExFatParams {
    pub total_sectors: u32,
    pub spc_shift: u8,
    pub label: &'static str,
    pub serial: u32,
}

impl Default for ExFatParams {
    fn default() -> Self {
        Self {
            total_sectors: 16 * 2048,
            spc_shift: 3,
            label: "SDCARD",
            serial: 0x5D5D_0001,
        }
    }
}

/// Simple upper-casing used by the builder's up-case table: ASCII and Latin-1.
pub fn upcase(u: u16) -> u16 {
    match u {
        0x61..=0x7A => u - 0x20,
        0xE0..=0xFE if u != 0xF7 => u - 0x20,
        _ => u,
    }
}

/// The compressed up-case table for [`upcase`].
pub fn upcase_table() -> Vec<u8> {
    let mut out: Vec<u16> = Vec::new();
    let mut i: u32 = 0;
    while i <= 0xFFFF {
        let u = i as u16;
        if upcase(u) != u {
            out.push(upcase(u));
            i += 1;
            continue;
        }
        let mut run = 0u32;
        while i + run <= 0xFFFF && upcase((i + run) as u16) == (i + run) as u16 && run < 0xFFFF {
            run += 1;
        }
        if run >= 3 {
            out.push(0xFFFF);
            out.push(run as u16);
        } else {
            for k in 0..run {
                out.push((i + k) as u16);
            }
        }
        i += run;
    }
    out.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn name_hash(name: &[u16]) -> u16 {
    let mut h = 0u16;
    for &u in name {
        for b in upcase(u).to_le_bytes() {
            h = h.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    h
}

pub fn set_checksum(entries: &[u8]) -> u16 {
    let mut sum = 0u16;
    for (i, &b) in entries.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u16::from(b));
    }
    sum
}

/// exFAT timestamp: (date << 16) | time.
pub fn ts(y: u32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> u32 {
    ((((y - 1980) << 9) | (mo << 5) | d) << 16) | ((h << 11) | (mi << 5) | (s / 2))
}

#[derive(Debug, Clone, Copy)]
pub struct ExTimes {
    pub create: u32,
    pub create_10ms: u8,
    pub create_utc: u8,
    pub modify: u32,
    pub modify_10ms: u8,
    pub modify_utc: u8,
    pub access: u32,
    pub access_utc: u8,
}

impl ExTimes {
    pub fn sample(n: u32) -> Self {
        Self {
            create: ts(2023, 4, 1 + n % 28, 10, n % 60, 20),
            create_10ms: 155,
            // UTC+02:00
            create_utc: 0x80 | 8,
            modify: ts(2024, 6, 1 + n % 28, 23, 15, 42),
            modify_10ms: 7,
            // UTC-05:00 (-20 quarters, 7-bit two's complement)
            modify_utc: 0x80 | (128 - 20),
            access: ts(2024, 8, 1 + n % 28, 6, 0, 0),
            // No offset recorded.
            access_utc: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Layout {
    /// Contiguous, NoFatChain.
    Contiguous,
    /// Exactly these clusters, chained in the FAT.
    Chained(Vec<u32>),
    /// Contiguous at a given first cluster, NoFatChain.
    At(u32),
}

#[derive(Debug, Clone)]
pub struct ExNode {
    pub slots: Vec<usize>,
    pub clusters: Vec<u32>,
    pub is_dir: bool,
    pub parent: u32,
    pub name: String,
    pub size: u64,
    pub times: ExTimes,
}

impl ExNode {
    pub fn dir(&self) -> u32 {
        self.clusters[0]
    }

    pub fn id(&self) -> u64 {
        self.slots[0] as u64
    }
}

pub struct ExFatImage {
    pub img: Vec<u8>,
    pub p: ExFatParams,
    pub cs: usize,
    pub fat_offset: usize,
    pub fat_len: usize,
    pub heap_offset: usize,
    pub cluster_count: u32,
    pub fat: Vec<u32>,
    pub bitmap: Vec<bool>,
    pub bitmap_clusters: Vec<u32>,
    pub upcase_clusters: Vec<u32>,
    pub root_cluster: u32,
    /// Directory cluster lists (by first cluster; root = 0).
    pub dirs: HashMap<u32, Vec<u32>>,
    pub children: HashMap<u32, Vec<ExNode>>,
    counter: u32,
}

impl ExFatImage {
    pub fn new(p: ExFatParams) -> Self {
        let total = p.total_sectors as usize;
        let spc = 1usize << p.spc_shift;
        let cs = spc * BPS;
        let fat_offset_s = 128usize;
        let mut fat_len_s = 1usize;
        let (heap_s, cc) = loop {
            let heap = (fat_offset_s + fat_len_s).div_ceil(spc) * spc;
            let cc = (total - heap) / spc;
            let need = ((cc + 2) * 4).div_ceil(BPS);
            if need <= fat_len_s {
                break (heap, cc as u32);
            }
            fat_len_s = need;
        };
        let mut me = Self {
            img: vec![0u8; total * BPS],
            cs,
            fat_offset: fat_offset_s * BPS,
            fat_len: fat_len_s * BPS,
            heap_offset: heap_s * BPS,
            cluster_count: cc,
            fat: vec![0; cc as usize + 2],
            bitmap: vec![false; cc as usize],
            bitmap_clusters: Vec::new(),
            upcase_clusters: Vec::new(),
            root_cluster: 0,
            dirs: HashMap::new(),
            children: HashMap::new(),
            counter: 0,
            p,
        };
        me.format();
        me
    }

    fn boot_region(&self) -> Vec<u8> {
        let mut r = vec![0u8; 12 * BPS];
        let bs = &mut r[..512];
        bs[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        bs[3..11].copy_from_slice(b"EXFAT   ");
        bs[64..72].copy_from_slice(&2048u64.to_le_bytes());
        bs[72..80].copy_from_slice(&u64::from(self.p.total_sectors).to_le_bytes());
        bs[80..84].copy_from_slice(&((self.fat_offset / BPS) as u32).to_le_bytes());
        bs[84..88].copy_from_slice(&((self.fat_len / BPS) as u32).to_le_bytes());
        bs[88..92].copy_from_slice(&((self.heap_offset / BPS) as u32).to_le_bytes());
        bs[92..96].copy_from_slice(&self.cluster_count.to_le_bytes());
        bs[96..100].copy_from_slice(&self.root_cluster.to_le_bytes());
        bs[100..104].copy_from_slice(&self.p.serial.to_le_bytes());
        bs[104..106].copy_from_slice(&0x0100u16.to_le_bytes());
        bs[106..108].copy_from_slice(&0u16.to_le_bytes());
        bs[108] = 9;
        bs[109] = self.p.spc_shift;
        bs[110] = 1;
        bs[111] = 0x80;
        bs[112] = 0xFF;
        bs[510] = 0x55;
        bs[511] = 0xAA;
        for s in 1..=8 {
            r[s * BPS + 510] = 0x55;
            r[s * BPS + 511] = 0xAA;
        }
        let mut sum = 0u32;
        for (i, &b) in r[..11 * BPS].iter().enumerate() {
            if i == 106 || i == 107 || i == 112 {
                continue;
            }
            sum = sum.rotate_right(1).wrapping_add(u32::from(b));
        }
        for k in 0..BPS / 4 {
            let o = 11 * BPS + k * 4;
            r[o..o + 4].copy_from_slice(&sum.to_le_bytes());
        }
        r
    }

    fn format(&mut self) {
        self.fat.iter_mut().for_each(|e| *e = 0);
        self.bitmap.iter_mut().for_each(|b| *b = false);
        self.dirs.clear();
        self.children.clear();
        self.fat[0] = 0xFFFF_FFF8;
        self.fat[1] = 0xFFFF_FFFF;
        let bm_len = (self.cluster_count as usize).div_ceil(8);
        self.bitmap_clusters = self.alloc_contig(bm_len.div_ceil(self.cs), None, true);
        let up = upcase_table();
        self.upcase_clusters = self.alloc_contig(up.len().div_ceil(self.cs), None, true);
        let root = self.alloc_contig(1, None, true);
        self.root_cluster = root[0];
        self.dirs.insert(ROOT, root.clone());
        for &c in self.upcase_clusters.clone().iter().chain(&root) {
            self.zero_cluster(c);
        }
        let uo = self.cluster_offset(self.upcase_clusters[0]);
        self.img[uo..uo + up.len()].copy_from_slice(&up);
        let up_sum = up
            .iter()
            .fold(0u32, |s, &b| s.rotate_right(1).wrapping_add(u32::from(b)));
        // Root metadata entries: label, bitmap, up-case.
        let mut label = [0u8; 32];
        label[0] = 0x83;
        let units: Vec<u16> = self.p.label.encode_utf16().take(11).collect();
        label[1] = units.len() as u8;
        for (i, u) in units.iter().enumerate() {
            label[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let mut bm = [0u8; 32];
        bm[0] = 0x81;
        bm[20..24].copy_from_slice(&self.bitmap_clusters[0].to_le_bytes());
        bm[24..32].copy_from_slice(&(bm_len as u64).to_le_bytes());
        let mut uc = [0u8; 32];
        uc[0] = 0x82;
        uc[4..8].copy_from_slice(&up_sum.to_le_bytes());
        uc[20..24].copy_from_slice(&self.upcase_clusters[0].to_le_bytes());
        uc[24..32].copy_from_slice(&(up.len() as u64).to_le_bytes());
        let ro = self.cluster_offset(self.root_cluster);
        self.img[ro..ro + 32].copy_from_slice(&label);
        self.img[ro + 32..ro + 64].copy_from_slice(&bm);
        self.img[ro + 64..ro + 96].copy_from_slice(&uc);
        let region = self.boot_region();
        self.img[..12 * BPS].copy_from_slice(&region);
        self.img[12 * BPS..24 * BPS].copy_from_slice(&region);
        self.flush();
    }

    pub fn quick_format(&mut self, serial: u32) {
        self.p.serial = serial;
        self.format();
    }

    pub fn cluster_offset(&self, c: u32) -> usize {
        self.heap_offset + (c as usize - 2) * self.cs
    }

    fn zero_cluster(&mut self, c: u32) {
        let o = self.cluster_offset(c);
        self.img[o..o + self.cs].fill(0);
    }

    pub fn is_free(&self, c: u32) -> bool {
        !self.bitmap[c as usize - 2]
    }

    /// Allocates `n` contiguous clusters (at `at` or first fit); `chain` also writes the
    /// FAT chain.
    fn alloc_contig(&mut self, n: usize, at: Option<u32>, chain: bool) -> Vec<u32> {
        let start = match at {
            Some(s) => s,
            None => (2..self.cluster_count + 2)
                .find(|&s| {
                    (0..n as u32).all(|k| s + k < self.cluster_count + 2 && self.is_free(s + k))
                })
                .expect("no contiguous space"),
        };
        let v: Vec<u32> = (start..start + n as u32).collect();
        self.claim(&v, chain);
        v
    }

    fn claim(&mut self, v: &[u32], chain: bool) {
        for (i, &c) in v.iter().enumerate() {
            assert!(self.is_free(c), "cluster {c} in use");
            self.bitmap[c as usize - 2] = true;
            if chain {
                self.fat[c as usize] = v.get(i + 1).copied().unwrap_or(0xFFFF_FFFF);
            }
        }
    }

    fn dir_slots(&self, dir: u32) -> Vec<usize> {
        let clusters = &self.dirs[&dir];
        clusters
            .iter()
            .flat_map(|&c| {
                let o = self.cluster_offset(c);
                (0..self.cs / 32).map(move |i| o + i * 32)
            })
            .collect()
    }

    fn free_slots(&mut self, dir: u32, n: usize) -> Vec<usize> {
        loop {
            let slots = self.dir_slots(dir);
            let mut run = 0;
            for (i, &s) in slots.iter().enumerate() {
                if self.img[s] == 0 {
                    run += 1;
                    if run == n {
                        return slots[i + 1 - n..=i].to_vec();
                    }
                } else {
                    run = 0;
                }
            }
            assert_eq!(
                dir, ROOT,
                "subdirectory is full; create it with more clusters"
            );
            // Grow the FAT-chained root.
            let last = *self.dirs[&ROOT].last().unwrap();
            let new = self.alloc_contig(1, None, true)[0];
            self.fat[last as usize] = new;
            self.zero_cluster(new);
            self.dirs.get_mut(&ROOT).unwrap().push(new);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_set(
        &mut self,
        dir: u32,
        name: &str,
        attr: u16,
        first: u32,
        len: u64,
        no_fat_chain: bool,
    ) -> (Vec<usize>, ExTimes) {
        self.counter += 1;
        let t = ExTimes::sample(self.counter);
        let units: Vec<u16> = name.encode_utf16().collect();
        let names = units.len().div_ceil(15);
        let total = 2 + names;
        let mut set = vec![0u8; total * 32];
        set[0] = 0x85;
        set[1] = (total - 1) as u8;
        set[4..6].copy_from_slice(&attr.to_le_bytes());
        set[8..12].copy_from_slice(&t.create.to_le_bytes());
        set[12..16].copy_from_slice(&t.modify.to_le_bytes());
        set[16..20].copy_from_slice(&t.access.to_le_bytes());
        set[20] = t.create_10ms;
        set[21] = t.modify_10ms;
        set[22] = t.create_utc;
        set[23] = t.modify_utc;
        set[24] = t.access_utc;
        let s = &mut set[32..64];
        s[0] = 0xC0;
        s[1] = 0x01 | if no_fat_chain { 0x02 } else { 0 };
        s[3] = units.len() as u8;
        s[4..6].copy_from_slice(&name_hash(&units).to_le_bytes());
        s[8..16].copy_from_slice(&len.to_le_bytes());
        s[20..24].copy_from_slice(&first.to_le_bytes());
        s[24..32].copy_from_slice(&len.to_le_bytes());
        for k in 0..names {
            let s = &mut set[64 + k * 32..96 + k * 32];
            s[0] = 0xC1;
            for j in 0..15 {
                let v = units.get(k * 15 + j).copied().unwrap_or(0);
                s[2 + j * 2..4 + j * 2].copy_from_slice(&v.to_le_bytes());
            }
        }
        let cs = set_checksum(&set);
        set[2..4].copy_from_slice(&cs.to_le_bytes());
        let slots = self.free_slots(dir, total);
        for (k, &slot) in slots.iter().enumerate() {
            self.img[slot..slot + 32].copy_from_slice(&set[k * 32..k * 32 + 32]);
        }
        (slots, t)
    }

    pub fn mkdir(&mut self, parent: u32, name: &str, clusters: usize) -> ExNode {
        self.mkdir_layout(parent, name, clusters, &Layout::Contiguous)
    }

    pub fn mkdir_layout(&mut self, parent: u32, name: &str, n: usize, layout: &Layout) -> ExNode {
        let (clusters, nfc) = self.place(n, layout);
        for &c in &clusters {
            self.zero_cluster(c);
        }
        let (slots, t) = self.add_set(parent, name, 0x10, clusters[0], (n * self.cs) as u64, nfc);
        self.dirs.insert(clusters[0], clusters.clone());
        let node = ExNode {
            slots,
            clusters,
            is_dir: true,
            parent,
            name: name.into(),
            size: 0,
            times: t,
        };
        self.children.entry(parent).or_default().push(node.clone());
        node
    }

    fn place(&mut self, n: usize, layout: &Layout) -> (Vec<u32>, bool) {
        match layout {
            Layout::Contiguous => (self.alloc_contig(n, None, false), true),
            Layout::At(s) => (self.alloc_contig(n, Some(*s), false), true),
            Layout::Chained(v) => {
                assert_eq!(v.len(), n);
                self.claim(v, true);
                (v.clone(), false)
            }
        }
    }

    pub fn add_file(&mut self, parent: u32, name: &str, data: &[u8]) -> ExNode {
        self.add_file_layout(parent, name, data, &Layout::Contiguous)
    }

    pub fn add_file_layout(
        &mut self,
        parent: u32,
        name: &str,
        data: &[u8],
        layout: &Layout,
    ) -> ExNode {
        let n = data.len().div_ceil(self.cs);
        let (clusters, nfc) = if n == 0 {
            (Vec::new(), false)
        } else {
            self.place(n, layout)
        };
        for (i, &c) in clusters.iter().enumerate() {
            let o = self.cluster_offset(c);
            let chunk = &data[i * self.cs..((i + 1) * self.cs).min(data.len())];
            self.img[o..o + self.cs].fill(0);
            self.img[o..o + chunk.len()].copy_from_slice(chunk);
        }
        let first = clusters.first().copied().unwrap_or(0);
        let (slots, t) = self.add_set(parent, name, 0x20, first, data.len() as u64, nfc);
        let node = ExNode {
            slots,
            clusters,
            is_dir: false,
            parent,
            name: name.into(),
            size: data.len() as u64,
            times: t,
        };
        self.children.entry(parent).or_default().push(node.clone());
        node
    }

    /// Deletes like Windows: `InUse` bits and bitmap bits are cleared, the FAT is kept.
    pub fn delete(&mut self, node: &ExNode) {
        if node.is_dir {
            let kids = self.children.get(&node.dir()).cloned().unwrap_or_default();
            for k in kids.iter().rev() {
                self.delete(k);
            }
        }
        for &s in &node.slots {
            self.img[s] &= 0x7F;
        }
        for &c in &node.clusters {
            self.bitmap[c as usize - 2] = false;
        }
        if let Some(list) = self.children.get_mut(&node.parent) {
            list.retain(|n| n.slots != node.slots);
        }
    }

    pub fn flush(&mut self) {
        for (n, &v) in self.fat.iter().enumerate() {
            let o = self.fat_offset + n * 4;
            self.img[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut bytes = vec![0u8; self.bitmap_clusters.len() * self.cs];
        for (i, &b) in self.bitmap.iter().enumerate() {
            if b {
                bytes[i / 8] |= 1 << (i % 8);
            }
        }
        let o = self.cluster_offset(self.bitmap_clusters[0]);
        self.img[o..o + bytes.len()].copy_from_slice(&bytes);
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.flush();
        self.img.clone()
    }
}
