//! A deterministic FAT12/16/32 image builder that behaves like Windows: VFAT long names,
//! NT case flags, first-fit allocation, deletion that marks slots `0xE5` and frees the
//! FAT chain, and quick formatting that rewrites only the boot sector, FATs and root.

#![allow(dead_code)]

use std::collections::HashMap;

pub const BPS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatType {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Debug, Clone)]
pub struct FatParams {
    pub fat_type: FatType,
    pub total_sectors: u32,
    pub sectors_per_cluster: u8,
    pub reserved: u16,
    pub num_fats: u8,
    pub root_entries: u16,
    pub label: &'static str,
    pub serial: u32,
    pub media: u8,
}

impl FatParams {
    /// 1.44 MB floppy layout.
    pub fn fat12() -> Self {
        Self {
            fat_type: FatType::Fat12,
            total_sectors: 2880,
            sectors_per_cluster: 1,
            reserved: 1,
            num_fats: 2,
            root_entries: 224,
            label: "FLOPPY",
            serial: 0x1234_ABCD,
            media: 0xF0,
        }
    }

    /// 8 MiB, 1 KiB clusters.
    pub fn fat16() -> Self {
        Self {
            fat_type: FatType::Fat16,
            total_sectors: 16384,
            sectors_per_cluster: 2,
            reserved: 4,
            num_fats: 2,
            root_entries: 512,
            label: "CARD16",
            serial: 0x0BAD_F00D,
            media: 0xF8,
        }
    }

    /// 36 MiB, 512-byte clusters (just above the FAT32 minimum cluster count).
    pub fn fat32() -> Self {
        Self {
            fat_type: FatType::Fat32,
            total_sectors: 36 * 2048,
            sectors_per_cluster: 1,
            reserved: 32,
            num_fats: 2,
            root_entries: 0,
            label: "CAMERA32",
            serial: 0xCAFE_BABE,
            media: 0xF8,
        }
    }
}

/// Where a file's clusters go.
#[derive(Debug, Clone)]
pub enum Placement {
    /// First-fit (contiguous on an unfragmented volume).
    Auto,
    /// Exactly these clusters, in order.
    At(Vec<u32>),
}

/// DOS timestamps of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    pub create_date: u16,
    pub create_time: u16,
    pub create_10ms: u8,
    pub modify_date: u16,
    pub modify_time: u16,
    pub access_date: u16,
}

pub fn dos_date(y: u16, m: u16, d: u16) -> u16 {
    ((y - 1980) << 9) | (m << 5) | d
}

pub fn dos_time(h: u16, mi: u16, s: u16) -> u16 {
    (h << 11) | (mi << 5) | (s / 2)
}

impl Times {
    pub fn sample(n: u16) -> Self {
        Self {
            create_date: dos_date(2021, 3, 1 + n % 28),
            create_time: dos_time(9, n % 60, 14),
            create_10ms: 123,
            modify_date: dos_date(2022, 7, 1 + n % 28),
            modify_time: dos_time(18, 30, (2 * n) % 60),
            access_date: dos_date(2023, 1, 1 + n % 28),
        }
    }
}

/// A created file or directory.
#[derive(Debug, Clone)]
pub struct Node {
    /// Absolute offsets of every slot (long-name slots first, 8.3 slot last).
    pub slots: Vec<usize>,
    pub clusters: Vec<u32>,
    pub is_dir: bool,
    pub parent: u32,
    pub name: String,
    pub size: u32,
    pub times: Times,
}

impl Node {
    /// The directory handle (first cluster) of a directory node.
    pub fn dir(&self) -> u32 {
        self.clusters[0]
    }

    /// Device offset of the 8.3 slot: the driver's entry id.
    pub fn id(&self) -> u64 {
        *self.slots.last().unwrap() as u64
    }
}

pub struct FatImage {
    pub img: Vec<u8>,
    pub p: FatParams,
    pub cs: usize,
    pub fat_offset: usize,
    pub fat_size: usize,
    pub root_offset: usize,
    pub data_offset: usize,
    pub cluster_count: u32,
    pub fat: Vec<u32>,
    pub root_cluster: u32,
    pub children: HashMap<u32, Vec<Node>>,
    counter: u16,
}

pub const ROOT: u32 = 0;

fn eoc(t: FatType) -> u32 {
    match t {
        FatType::Fat12 => 0xFFF,
        FatType::Fat16 => 0xFFFF,
        FatType::Fat32 => 0x0FFF_FFFF,
    }
}

pub fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

fn valid_83_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'()-@^_`{}~".contains(c)
}

/// Splits `name` into an 8.3 name with NT case flags if it fits without a long name.
fn exact_short(name: &str) -> Option<([u8; 11], u8)> {
    let (base, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 || ext.contains('.') {
        return None;
    }
    if !base.chars().all(valid_83_char) || !ext.chars().all(valid_83_char) {
        return None;
    }
    let case = |s: &str| -> Option<bool> {
        let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
        match (has_lower, has_upper) {
            (true, true) => None,
            (true, false) => Some(true),
            _ => Some(false),
        }
    };
    let bl = case(base)?;
    let el = case(ext)?;
    let mut raw = [b' '; 11];
    for (i, c) in base.bytes().enumerate() {
        raw[i] = c.to_ascii_uppercase();
    }
    for (i, c) in ext.bytes().enumerate() {
        raw[8 + i] = c.to_ascii_uppercase();
    }
    Some((
        raw,
        (if bl { 0x08 } else { 0 }) | (if el { 0x10 } else { 0 }),
    ))
}

/// A Windows-style numeric-tail short name for a long name.
fn generated_short(name: &str, n: usize) -> [u8; 11] {
    let (base, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    };
    let conv = |s: &str| -> Vec<u8> {
        s.chars()
            .filter(|c| *c != ' ' && *c != '.')
            .map(|c| {
                let u = c.to_ascii_uppercase();
                if u.is_ascii() && valid_83_char(u) {
                    u as u8
                } else {
                    b'_'
                }
            })
            .collect()
    };
    let b = conv(base);
    let e = conv(ext);
    let tail = format!("~{n}");
    let keep = 8 - tail.len();
    let mut raw = [b' '; 11];
    for (i, c) in b.iter().take(keep).enumerate() {
        raw[i] = *c;
    }
    let bl = b.len().min(keep);
    for (i, c) in tail.bytes().enumerate() {
        raw[bl + i] = c;
    }
    for (i, c) in e.iter().take(3).enumerate() {
        raw[8 + i] = *c;
    }
    raw
}

impl FatImage {
    pub fn new(p: FatParams) -> Self {
        let total = p.total_sectors as usize;
        let mut img = vec![0u8; total * BPS];
        let spc = p.sectors_per_cluster as usize;
        let cs = spc * BPS;
        let root_secs = (p.root_entries as usize * 32).div_ceil(BPS);
        let bits = match p.fat_type {
            FatType::Fat12 => 12,
            FatType::Fat16 => 16,
            FatType::Fat32 => 32,
        };
        // Iterate to a FAT size that covers the cluster count.
        let mut fat_secs = 1usize;
        let cluster_count = loop {
            let data = total - p.reserved as usize - p.num_fats as usize * fat_secs - root_secs;
            let cc = data / spc;
            let need = ((cc + 2) * bits).div_ceil(8).div_ceil(BPS);
            if need <= fat_secs {
                break cc as u32;
            }
            fat_secs = need;
        };
        let kind_ok = match p.fat_type {
            FatType::Fat12 => cluster_count < 4085,
            FatType::Fat16 => (4085..65525).contains(&cluster_count),
            FatType::Fat32 => cluster_count >= 65525,
        };
        assert!(
            kind_ok,
            "{:?} parameters give {cluster_count} clusters",
            p.fat_type
        );
        let fat_offset = p.reserved as usize * BPS;
        let fat_size = fat_secs * BPS;
        let root_offset = fat_offset + p.num_fats as usize * fat_size;
        let data_offset = root_offset + root_secs * BPS;
        let _ = &mut img;
        let mut me = Self {
            img,
            cs,
            fat_offset,
            fat_size,
            root_offset,
            data_offset,
            cluster_count,
            fat: vec![0; cluster_count as usize + 2],
            root_cluster: 0,
            children: HashMap::new(),
            counter: 0,
            p,
        };
        me.format();
        me
    }

    /// Writes boot sector(s), empty FATs and an empty root directory.
    fn format(&mut self) {
        let p = self.p.clone();
        let mut bs = [0u8; 512];
        bs[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bs[3..11].copy_from_slice(b"MSWIN4.1");
        bs[11..13].copy_from_slice(&(BPS as u16).to_le_bytes());
        bs[13] = p.sectors_per_cluster;
        bs[14..16].copy_from_slice(&p.reserved.to_le_bytes());
        bs[16] = p.num_fats;
        bs[17..19].copy_from_slice(&p.root_entries.to_le_bytes());
        if p.total_sectors < 0x10000 && p.fat_type != FatType::Fat32 {
            bs[19..21].copy_from_slice(&(p.total_sectors as u16).to_le_bytes());
        } else {
            bs[32..36].copy_from_slice(&p.total_sectors.to_le_bytes());
        }
        bs[21] = p.media;
        bs[24..26].copy_from_slice(&63u16.to_le_bytes());
        bs[26..28].copy_from_slice(&255u16.to_le_bytes());
        let fat_secs = (self.fat_size / BPS) as u32;
        let mut label = [b' '; 11];
        for (i, c) in p.label.bytes().take(11).enumerate() {
            label[i] = c;
        }
        let ebpb = if p.fat_type == FatType::Fat32 {
            bs[36..40].copy_from_slice(&fat_secs.to_le_bytes());
            bs[44..48].copy_from_slice(&2u32.to_le_bytes());
            bs[48..50].copy_from_slice(&1u16.to_le_bytes());
            bs[50..52].copy_from_slice(&6u16.to_le_bytes());
            64
        } else {
            bs[22..24].copy_from_slice(&(fat_secs as u16).to_le_bytes());
            36
        };
        bs[ebpb] = 0x80;
        bs[ebpb + 2] = 0x29;
        bs[ebpb + 3..ebpb + 7].copy_from_slice(&p.serial.to_le_bytes());
        bs[ebpb + 7..ebpb + 18].copy_from_slice(&label);
        let fs_type: &[u8; 8] = match p.fat_type {
            FatType::Fat12 => b"FAT12   ",
            FatType::Fat16 => b"FAT16   ",
            FatType::Fat32 => b"FAT32   ",
        };
        bs[ebpb + 18..ebpb + 26].copy_from_slice(fs_type);
        bs[510] = 0x55;
        bs[511] = 0xAA;
        self.img[..512].copy_from_slice(&bs);
        if p.fat_type == FatType::Fat32 {
            let mut fsi = [0u8; 512];
            fsi[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
            fsi[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
            fsi[488..492].copy_from_slice(&u32::MAX.to_le_bytes());
            fsi[492..496].copy_from_slice(&u32::MAX.to_le_bytes());
            fsi[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
            self.img[512..1024].copy_from_slice(&fsi);
            self.img[6 * 512..7 * 512].copy_from_slice(&bs);
            self.img[7 * 512..8 * 512].copy_from_slice(&fsi);
        }
        self.fat.iter_mut().for_each(|e| *e = 0);
        self.fat[0] = (eoc(p.fat_type) & !0xFF) | u32::from(p.media);
        self.fat[1] = eoc(p.fat_type);
        self.children.clear();
        if p.fat_type == FatType::Fat32 {
            self.root_cluster = 2;
            self.fat[2] = eoc(p.fat_type);
            self.zero_cluster(2);
        } else {
            let len = p.root_entries as usize * 32;
            self.img[self.root_offset..self.root_offset + len].fill(0);
        }
        // Volume label entry.
        let slot = self.free_slots(ROOT, 1)[0];
        self.img[slot..slot + 11].copy_from_slice(&label);
        self.img[slot + 11] = 0x08;
        self.write_fats();
    }

    /// Rewrites boot sector, FATs and root directory; data clusters are untouched.
    pub fn quick_format(&mut self, serial: u32) {
        self.p.serial = serial;
        self.format();
    }

    pub fn cluster_offset(&self, c: u32) -> usize {
        self.data_offset + (c as usize - 2) * self.cs
    }

    fn zero_cluster(&mut self, c: u32) {
        let o = self.cluster_offset(c);
        self.img[o..o + self.cs].fill(0);
    }

    pub fn is_free(&self, c: u32) -> bool {
        self.fat[c as usize] == 0
    }

    /// Allocates `n` clusters and links them.
    pub fn alloc(&mut self, n: usize, placement: &Placement) -> Vec<u32> {
        let clusters: Vec<u32> = match placement {
            Placement::At(v) => {
                assert_eq!(v.len(), n, "placement length");
                for &c in v {
                    assert!(self.is_free(c), "cluster {c} is in use");
                }
                v.clone()
            }
            Placement::Auto => (2..self.cluster_count + 2)
                .filter(|&c| self.is_free(c))
                .take(n)
                .collect(),
        };
        assert_eq!(clusters.len(), n, "volume full");
        let e = eoc(self.p.fat_type);
        for (i, &c) in clusters.iter().enumerate() {
            self.fat[c as usize] = clusters.get(i + 1).copied().unwrap_or(e);
        }
        clusters
    }

    /// Absolute offsets of all slots of directory `dir`.
    pub fn dir_slots(&self, dir: u32) -> Vec<usize> {
        if dir == ROOT && self.p.fat_type != FatType::Fat32 {
            return (0..self.p.root_entries as usize)
                .map(|i| self.root_offset + i * 32)
                .collect();
        }
        let first = if dir == ROOT { self.root_cluster } else { dir };
        let mut out = Vec::new();
        let mut c = first;
        loop {
            let o = self.cluster_offset(c);
            out.extend((0..self.cs / 32).map(|i| o + i * 32));
            let next = self.fat[c as usize];
            if next < 2 || next >= eoc(self.p.fat_type) - 8 {
                break;
            }
            c = next;
        }
        out
    }

    /// `n` consecutive never-used slots in `dir`, growing it when needed.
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
            assert!(
                !(dir == ROOT && self.p.fat_type != FatType::Fat32),
                "fixed root directory is full"
            );
            let first = if dir == ROOT { self.root_cluster } else { dir };
            let mut last = first;
            while self.fat[last as usize] >= 2 && self.fat[last as usize] < eoc(self.p.fat_type) - 8
            {
                last = self.fat[last as usize];
            }
            let new = self.alloc(1, &Placement::Auto)[0];
            self.fat[last as usize] = new;
            self.zero_cluster(new);
        }
    }

    fn short_taken(&self, dir: u32, raw: &[u8; 11]) -> bool {
        self.dir_slots(dir)
            .iter()
            .any(|&s| self.img[s] != 0 && self.img[s] != 0xE5 && &self.img[s..s + 11] == raw)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_short(
        &mut self,
        slot: usize,
        raw: &[u8; 11],
        a: u8,
        nt: u8,
        first: u32,
        size: u32,
        t: &Times,
    ) {
        let s = &mut self.img[slot..slot + 32];
        s.fill(0);
        s[..11].copy_from_slice(raw);
        s[11] = a;
        s[12] = nt;
        s[13] = t.create_10ms;
        s[14..16].copy_from_slice(&t.create_time.to_le_bytes());
        s[16..18].copy_from_slice(&t.create_date.to_le_bytes());
        s[18..20].copy_from_slice(&t.access_date.to_le_bytes());
        if self.p.fat_type == FatType::Fat32 {
            s[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        }
        s[22..24].copy_from_slice(&t.modify_time.to_le_bytes());
        s[24..26].copy_from_slice(&t.modify_date.to_le_bytes());
        s[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        s[28..32].copy_from_slice(&size.to_le_bytes());
    }

    /// Writes a directory entry (with long name when needed) into `dir`.
    fn add_entry(
        &mut self,
        dir: u32,
        name: &str,
        a: u8,
        first: u32,
        size: u32,
    ) -> (Vec<usize>, Times) {
        self.counter += 1;
        let t = Times::sample(self.counter);
        if let Some((raw, nt)) = exact_short(name) {
            if !self.short_taken(dir, &raw) {
                let slot = self.free_slots(dir, 1)[0];
                self.write_short(slot, &raw, a, nt, first, size, &t);
                return (vec![slot], t);
            }
        }
        let mut n = 1;
        let raw = loop {
            let r = generated_short(name, n);
            if !self.short_taken(dir, &r) {
                break r;
            }
            n += 1;
        };
        let units: Vec<u16> = name.encode_utf16().collect();
        let count = units.len().div_ceil(13);
        let slots = self.free_slots(dir, count + 1);
        let cs = lfn_checksum(&raw);
        let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (k, &slot) in slots[..count].iter().enumerate() {
            let seq = count - k;
            let s = &mut self.img[slot..slot + 32];
            s.fill(0);
            s[0] = seq as u8 | if seq == count { 0x40 } else { 0 };
            s[11] = 0x0F;
            s[13] = cs;
            for (j, &p) in positions.iter().enumerate() {
                let idx = (seq - 1) * 13 + j;
                let v = match idx.cmp(&units.len()) {
                    std::cmp::Ordering::Less => units[idx],
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 0xFFFF,
                };
                s[p..p + 2].copy_from_slice(&v.to_le_bytes());
            }
        }
        self.write_short(slots[count], &raw, a, 0, first, size, &t);
        (slots, t)
    }

    pub fn mkdir(&mut self, parent: u32, name: &str) -> Node {
        self.mkdir_at(parent, name, &Placement::Auto)
    }

    pub fn mkdir_at(&mut self, parent: u32, name: &str, placement: &Placement) -> Node {
        let c = self.alloc(1, placement)[0];
        self.zero_cluster(c);
        let (slots, t) = self.add_entry(parent, name, 0x10, c, 0);
        let o = self.cluster_offset(c);
        self.write_short(o, b".          ", 0x10, 0, c, 0, &t);
        let pc = if parent == ROOT { 0 } else { parent };
        self.write_short(o + 32, b"..         ", 0x10, 0, pc, 0, &t);
        let node = Node {
            slots,
            clusters: vec![c],
            is_dir: true,
            parent,
            name: name.to_string(),
            size: 0,
            times: t,
        };
        self.children.entry(parent).or_default().push(node.clone());
        node
    }

    pub fn add_file(&mut self, parent: u32, name: &str, data: &[u8]) -> Node {
        self.add_file_at(parent, name, data, &Placement::Auto)
    }

    pub fn add_file_at(
        &mut self,
        parent: u32,
        name: &str,
        data: &[u8],
        placement: &Placement,
    ) -> Node {
        let n = data.len().div_ceil(self.cs);
        let clusters = if n == 0 {
            Vec::new()
        } else {
            self.alloc(n, placement)
        };
        for (i, &c) in clusters.iter().enumerate() {
            let o = self.cluster_offset(c);
            let chunk = &data[i * self.cs..((i + 1) * self.cs).min(data.len())];
            self.img[o..o + self.cs].fill(0);
            self.img[o..o + chunk.len()].copy_from_slice(chunk);
        }
        let first = clusters.first().copied().unwrap_or(0);
        let (slots, t) = self.add_entry(parent, name, 0x20, first, data.len() as u32);
        let node = Node {
            slots,
            clusters,
            is_dir: false,
            parent,
            name: name.to_string(),
            size: data.len() as u32,
            times: t,
        };
        self.children.entry(parent).or_default().push(node.clone());
        node
    }

    /// Deletes like Windows: slots get `0xE5`, the chain is freed.
    pub fn delete(&mut self, node: &Node) {
        self.delete_with(node, true);
    }

    /// Deletes, optionally leaving the FAT chain in place (an orphaned "lost chain").
    pub fn delete_with(&mut self, node: &Node, free_chain: bool) {
        if node.is_dir {
            let kids = self.children.get(&node.dir()).cloned().unwrap_or_default();
            for k in kids.iter().rev() {
                self.delete_with(k, free_chain);
            }
        }
        for &s in &node.slots {
            self.img[s] = 0xE5;
        }
        if free_chain {
            for &c in &node.clusters {
                self.fat[c as usize] = 0;
            }
        }
        if let Some(list) = self.children.get_mut(&node.parent) {
            list.retain(|n| n.slots != node.slots);
        }
    }

    /// Clears the high cluster word of a (deleted) entry, as Windows does on FAT32.
    pub fn clear_high_word(&mut self, node: &Node) {
        let s = *node.slots.last().unwrap();
        self.img[s + 20..s + 22].fill(0);
    }

    fn put_fat(&self, buf: &mut [u8], n: usize, v: u32) {
        match self.p.fat_type {
            FatType::Fat12 => {
                let at = n + n / 2;
                let cur = u16::from_le_bytes([buf[at], buf[at + 1]]);
                let nv = if n & 1 == 1 {
                    (cur & 0x000F) | ((v as u16) << 4)
                } else {
                    (cur & 0xF000) | (v as u16 & 0x0FFF)
                };
                buf[at..at + 2].copy_from_slice(&nv.to_le_bytes());
            }
            FatType::Fat16 => buf[n * 2..n * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes()),
            FatType::Fat32 => buf[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes()),
        }
    }

    pub fn write_fats(&mut self) {
        let mut buf = vec![0u8; self.fat_size + 2];
        for (n, &v) in self.fat.iter().enumerate() {
            self.put_fat(&mut buf, n, v);
        }
        for i in 0..self.p.num_fats as usize {
            let o = self.fat_offset + i * self.fat_size;
            self.img[o..o + self.fat_size].copy_from_slice(&buf[..self.fat_size]);
        }
    }

    /// The finished image.
    pub fn finish(&mut self) -> Vec<u8> {
        self.write_fats();
        self.img.clone()
    }
}
