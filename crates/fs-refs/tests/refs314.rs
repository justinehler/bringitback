//! Real-format ReFS 3.14 (Windows Server 2022/2025) integration tests.
//!
//! Exercises every on-disk structure that differs between ReFS 1.x / synthetic v3 and
//! real Windows ReFS 3.4–3.14:
//! - 4 KiB clusters, 16 KiB `MSB+` pages, 64 MiB container geometry (`VBR+0x40`)
//! - Single-cluster (4 KiB) `SUPB` and `CHKP` self-checksums (`CRC-32C` zero-seeded
//!   and `CRC-64/NVME`)
//! - ReFS 3.14 `CHKP` indirect root list (`flags = 0x0682` / `0x0200` at `CHKP+0x78`,
//!   indirect pointer at `CHKP+0x94`, 13 root table pointers) and ReFS 3.4–3.10 direct
//!   root list (`0x90`/`0x94`)
//! - Container Table (`#7`) with 160-byte and 224-byte rows and `VLCN -> PLCN`
//!   translation (`shift = 15`, `mask = 0x3FFF`)
//! - Non-contiguous 4-cluster `MSB+` metadata pages
//! - Inclusive Index Root Elements (`0x28` root, `0x08` non-root), 40-byte node
//!   headers, `0xFFFF` high-word key-index entries, and non-zero `+0x0E` row header
//!   words
//! - Object Table rows with `BlockRef` at value offset `+0x20`
//! - Volume Information (`0x500`) volume label
//! - Subdirectory (`0x00020030`) with 16-byte OID (`lo` at `+8`) and `0x10000000` at
//!   `+0x40`
//! - File (`0x00010030`) with embedded File Table at offset 0 (`$STANDARD_INFORMATION`
//!   at `+0x28`, `file_id` at `+0x80`), ReFS 3.11–3.14 inline `< 2 KiB` resident
//!   `$DATA`, non-resident out-of-order + sparse 24-byte extent descriptors, and a
//!   2-level external extent B+ tree.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;

use bib_fs::{
    conformance, BlockDevice, EntryKind, EntrySource, FilesystemDriver, FilesystemKind, FsEntry,
    MountedFs, ProbeConfidence, ScanEvent, ScanMode, ScanOptions,
};
use bib_io::checksum::crc32c_update;
use bib_io::MemoryBlockDevice;
use fs_refs::meta::checksum_bytes_nvme;
use fs_refs::RefsDriver;

const CLUSTER: usize = 4096;
const MBLOCK: usize = 16384;
const CPC: u64 = 16384; // 64 MiB / 4 KiB -> shift = 15, mask = 0x3FFF
const SHIFT: u32 = 15;
const IMG_SIZE: usize = 16 << 20; // 16 MiB = 4096 clusters
const T_FT: u64 = 133_486_382_451_230_000; // 2024-01-02T03:04:05.123Z
const T_MS: i64 = 1_704_164_645_123;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(41).wrapping_add(seed))
        .collect()
}

/// Builds a real ReFS 3.x row header (16 bytes, `val_len` as `u16` at `+0x0C`,
/// non-zero reserved/flags word `0x0001` at `+0x0E` to verify `+0x0E` is ignored).
fn refs3_row(key: &[u8], value: &[u8], flags: u16) -> Vec<u8> {
    let size = (16 + key.len() + value.len()).div_ceil(8) * 8;
    let mut r = vec![0u8; size];
    r[0..4].copy_from_slice(&(size as u32).to_le_bytes());
    r[4..6].copy_from_slice(&16u16.to_le_bytes());
    r[6..8].copy_from_slice(&(key.len() as u16).to_le_bytes());
    r[8..10].copy_from_slice(&flags.to_le_bytes());
    r[10..12].copy_from_slice(&((16 + key.len()) as u16).to_le_bytes());
    r[12..14].copy_from_slice(&(value.len() as u16).to_le_bytes());
    r[14..16].copy_from_slice(&0x0001u16.to_le_bytes());
    r[16..16 + key.len()].copy_from_slice(key);
    r[16 + key.len()..16 + key.len() + value.len()].copy_from_slice(value);
    r
}

/// Builds a real ReFS 3.x node body: inclusive Index Root Element (`root_elem`, e.g.
/// `0x28` for root or `0x08` for non-root), 40-byte (`0x28`) Node Header, rows, and
/// key-index entries carrying the `0xFFFF` upper-16-bit sentinel (`28 00 ff ff`).
fn refs3_node(
    root_elem: &[u8],
    live: &[(Vec<u8>, Vec<u8>)],
    slack: &[(Vec<u8>, Vec<u8>)],
    level: u8,
) -> Vec<u8> {
    let mut data = Vec::new();
    let mut index = Vec::new();
    for (k, v) in slack {
        data.extend(refs3_row(k, v, 0));
    }
    for (k, v) in live {
        let off = 0x28u32 + data.len() as u32;
        // Real ReFS 3.x puts 0xFFFF sentinel in upper 16 bits.
        index.push(off | 0xFFFF_0000);
        data.extend(refs3_row(k, v, 0));
    }
    let ds = 0x28u32;
    let de = ds + data.len() as u32;
    // Put key-index array after a small free gap (like real Windows pages).
    let is = de + 16;
    let ie = is + 4 * index.len() as u32;
    let mut nh = vec![0u8; 0x28];
    nh[0..4].copy_from_slice(&ds.to_le_bytes());
    nh[4..8].copy_from_slice(&de.to_le_bytes());
    nh[8..12].copy_from_slice(&16u32.to_le_bytes());
    nh[12] = level;
    nh[13] = if level > 0 { 1 } else { 2 };
    nh[16..20].copy_from_slice(&is.to_le_bytes());
    nh[20..24].copy_from_slice(&(index.len() as u32).to_le_bytes());
    nh[32..36].copy_from_slice(&ie.to_le_bytes());

    let mut out = root_elem.to_vec();
    out.extend(nh);
    out.extend(data);
    out.extend(vec![0u8; 16]);
    for entry in index {
        out.extend_from_slice(&entry.to_le_bytes());
    }
    out
}

fn std_root_elem() -> Vec<u8> {
    let mut r = vec![0u8; 0x28];
    r[0..4].copy_from_slice(&0x28u32.to_le_bytes());
    r[4..6].copy_from_slice(&0x28u16.to_le_bytes());
    r
}

fn non_root_elem() -> Vec<u8> {
    let mut r = vec![0u8; 0x08];
    r[0..4].copy_from_slice(&0x08u32.to_le_bytes());
    r
}

fn name_key(etype: u16, name: &str) -> Vec<u8> {
    let mut k = 0x0030u16.to_le_bytes().to_vec();
    k.extend_from_slice(&etype.to_le_bytes());
    k.extend(utf16(name));
    k
}

fn refs3_dir_row(name: &str, child_oid: u64) -> (Vec<u8>, Vec<u8>) {
    let mut v = vec![0u8; 0x50];
    // 16-byte Object ID: hi = 0 at +0, lo = child_oid at +8.
    v[8..16].copy_from_slice(&child_oid.to_le_bytes());
    for i in 0..4 {
        v[16 + 8 * i..24 + 8 * i].copy_from_slice(&T_FT.to_le_bytes());
    }
    // Directory attribute bit 0x10000000 at +0x40.
    v[0x40..0x44].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    (name_key(2, name), v)
}

fn file_root_elem(size: u64, alloc: u64, file_id: u64) -> Vec<u8> {
    let mut r = vec![0u8; 0xA8];
    r[0..4].copy_from_slice(&0xA8u32.to_le_bytes());
    r[4..6].copy_from_slice(&0x28u16.to_le_bytes());
    // $STANDARD_INFORMATION at +0x28 (Table 4.30)
    for i in 0..4 {
        r[0x28 + 8 * i..0x30 + 8 * i].copy_from_slice(&T_FT.to_le_bytes());
    }
    r[0x48..0x4C].copy_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
    r[0x58..0x60].copy_from_slice(&size.to_le_bytes());
    r[0x60..0x68].copy_from_slice(&alloc.to_le_bytes());
    r[0x80..0x88].copy_from_slice(&file_id.to_le_bytes());
    r
}

fn data_attr_key() -> Vec<u8> {
    // 16-byte real ReFS 3.x attribute key with 0x80 ($DATA) at +0x0C.
    let mut k = vec![0u8; 16];
    k[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    k
}

/// Real ReFS 3.11–3.14 inline (< 2 KiB) resident file row.
fn refs3_inline_file_row(name: &str, file_id: u64, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let root = file_root_elem(payload.len() as u64, 0, file_id);
    // Standalone resident $DATA sub-record value: length at +0x28, payload at +0x3C
    // (gap = +0x14 = 20 bytes, matching forefst vd+0x118 -> vd+0x12c).
    let mut av = vec![0u8; 0x3C + payload.len()];
    av[0x28..0x2C].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    av[0x3C..0x3C + payload.len()].copy_from_slice(payload);
    // Include an unrelated $DATA stream-set metadata row (substream = 8) to make sure
    // the parser selects the unnamed default stream!
    let mut meta_key = vec![0u8; 24];
    meta_key[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    meta_key[16..24].copy_from_slice(&8u64.to_le_bytes());
    let body = refs3_node(
        &root,
        &[(meta_key, vec![0xAA; 16]), (data_attr_key(), av)],
        &[],
        0,
    );
    (name_key(1, name), body)
}

/// Builds a 24-byte ReFS 3.x extent descriptor row (`(vcn_key, 24-byte value)`).
fn extent_row(vcn: u32, vlcn: u64, run_len: u32) -> (Vec<u8>, Vec<u8>) {
    let k = (u64::from(vcn)).to_le_bytes().to_vec();
    let mut v = vec![0u8; 24];
    v[0..8].copy_from_slice(&vlcn.to_le_bytes());
    v[0x0C..0x10].copy_from_slice(&vcn.to_le_bytes());
    v[0x14..0x18].copy_from_slice(&run_len.to_le_bytes());
    (k, v)
}

/// Real ReFS 3.x non-resident file row with an embedded leaf Data Run Table.
fn refs3_extent_file_row(
    name: &str,
    file_id: u64,
    size: u64,
    alloc: u64,
    extents: &[(u32, u64, u32)],
) -> (Vec<u8>, Vec<u8>) {
    let root = file_root_elem(size, alloc, file_id);
    let mut dr_root = vec![0u8; 0x48];
    dr_root[0..4].copy_from_slice(&0x48u32.to_le_bytes());
    dr_root[4..6].copy_from_slice(&0x28u16.to_le_bytes());
    dr_root[0x30..0x38].copy_from_slice(&alloc.to_le_bytes());
    dr_root[0x38..0x40].copy_from_slice(&size.to_le_bytes());
    let rows: Vec<(Vec<u8>, Vec<u8>)> = extents
        .iter()
        .map(|&(vcn, vlcn, len)| extent_row(vcn, vlcn, len))
        .collect();
    let dr_tree = refs3_node(&dr_root, &rows, &[], 0);
    let body = refs3_node(&root, &[(data_attr_key(), dr_tree)], &[], 0);
    (name_key(1, name), body)
}

/// Real ReFS 3.x non-resident file row with a 2-level external extent B+ tree.
fn refs3_external_extent_file_row(
    name: &str,
    file_id: u64,
    size: u64,
    alloc: u64,
    leaf_bref: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let root = file_root_elem(size, alloc, file_id);
    let mut dr_root = vec![0u8; 0x48];
    dr_root[0..4].copy_from_slice(&0x48u32.to_le_bytes());
    dr_root[4..6].copy_from_slice(&0x28u16.to_le_bytes());
    dr_root[0x30..0x38].copy_from_slice(&alloc.to_le_bytes());
    dr_root[0x38..0x40].copy_from_slice(&size.to_le_bytes());
    let dr_tree = refs3_node(
        &dr_root,
        &[(0u64.to_le_bytes().to_vec(), leaf_bref.to_vec())],
        &[],
        1,
    );
    let body = refs3_node(&root, &[(data_attr_key(), dr_tree)], &[], 0);
    (name_key(1, name), body)
}

/// Container mapping used by the ReFS 3.14 test image builder.
struct Builder314 {
    img: Vec<u8>,
    /// Container 1 physical base cluster (metadata container).
    c1_phys: u64,
    /// Container 2 physical base cluster (data container).
    c2_phys: u64,
    next_phys_meta: u64,
    next_c1_off: u64,
    next_c2_off: u64,
    seq: u64,
    /// `true` => indirect CHKP root list (ReFS 3.14 `0x0682`); `false` => direct 3.4–3.10.
    indirect_chkp: bool,
    /// `true` => 224-byte container rows + CRC-64/NVME; `false` => 160-byte rows + CRC-32C.
    use_nvme_and_224: bool,
}

impl Builder314 {
    fn new(indirect_chkp: bool, use_nvme_and_224: bool) -> Self {
        Self {
            img: vec![0u8; IMG_SIZE],
            c1_phys: 256,  // container 1 starts at physical cluster 256
            c2_phys: 1024, // container 2 starts at physical cluster 1024
            next_phys_meta: 64,
            next_c1_off: 0,
            next_c2_off: 0,
            seq: 44,
            indirect_chkp,
            use_nvme_and_224,
        }
    }

    fn vlcn(cid: u64, off: u64) -> u64 {
        (cid << SHIFT) | off
    }

    fn alloc_phys_mblock(&mut self) -> u64 {
        let p = self.next_phys_meta;
        self.next_phys_meta += 4;
        p
    }

    fn alloc_c1_mblock(&mut self) -> (u64, u64) {
        let off = self.next_c1_off;
        self.next_c1_off += 4;
        (Self::vlcn(1, off), self.c1_phys + off)
    }

    fn write_cluster(&mut self, plcn: u64, data: &[u8]) {
        let o = plcn as usize * CLUSTER;
        self.img[o..o + data.len()].copy_from_slice(data);
    }

    fn write_mblock(&mut self, plcn: u64, data: &[u8]) {
        let o = plcn as usize * CLUSTER;
        self.img[o..o + data.len()].copy_from_slice(data);
    }

    fn write_data_c2(&mut self, bytes: &[u8]) -> u64 {
        let first_off = self.next_c2_off;
        for chunk in bytes.chunks(CLUSTER) {
            let plcn = self.c2_phys + self.next_c2_off;
            self.next_c2_off += 1;
            self.write_cluster(plcn, chunk);
        }
        Self::vlcn(2, first_off)
    }

    fn page_header(&self, sig: &[u8; 4], lcns: [u64; 4], table_lo: u64) -> Vec<u8> {
        let mut h = vec![0u8; MBLOCK];
        h[0..4].copy_from_slice(sig);
        h[4..8].copy_from_slice(&2u32.to_le_bytes());
        h[12..16].copy_from_slice(&0x5245_4653u32.to_le_bytes());
        h[16..24].copy_from_slice(&self.seq.to_le_bytes());
        h[24..32].copy_from_slice(&self.seq.to_le_bytes());
        for (i, lcn) in lcns.iter().enumerate() {
            h[32 + 8 * i..40 + 8 * i].copy_from_slice(&lcn.to_le_bytes());
        }
        h[72..80].copy_from_slice(&table_lo.to_le_bytes());
        h
    }

    fn make_bref(&self, lcns: [u64; 4], data: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 48];
        for (i, lcn) in lcns.iter().enumerate() {
            r[8 * i..8 * i + 8].copy_from_slice(&lcn.to_le_bytes());
        }
        if self.use_nvme_and_224 {
            let sum = checksum_bytes_nvme(data);
            r[34] = 2; // CRC-64
            r[35] = 8; // offset from info (+32)
            r[36..38].copy_from_slice(&8u16.to_le_bytes());
            r[40..48].copy_from_slice(&sum);
        } else {
            // Zero-seeded CRC-32C (Windows refs.sys 4 KiB cluster checksum).
            let sum = crc32c_update(0, data).to_le_bytes();
            r[34] = 1; // CRC-32C
            r[35] = 8;
            r[36..38].copy_from_slice(&4u16.to_le_bytes());
            r[40..44].copy_from_slice(&sum);
        }
        r
    }

    /// Writes a virtual `MSB+` page inside Container 1 (contiguous 4 clusters).
    fn put_virtual_node(&mut self, table_lo: u64, body: &[u8]) -> Vec<u8> {
        let (v0, p0) = self.alloc_c1_mblock();
        let lcns = [v0, v0 + 1, v0 + 2, v0 + 3];
        let mut page = self.page_header(b"MSB+", lcns, table_lo);
        page[80..80 + body.len()].copy_from_slice(body);
        self.write_mblock(p0, &page);
        self.make_bref(lcns, &page)
    }

    /// Writes a virtual `MSB+` page across 4 **non-contiguous** clusters inside Container 1.
    fn put_scattered_virtual_node(&mut self, table_lo: u64, body: &[u8]) -> Vec<u8> {
        // Reserve 8 slots and pick 4 non-contiguous offsets (0, 2, 5, 7).
        let base = self.next_c1_off;
        self.next_c1_off += 8;
        let offs = [base, base + 2, base + 5, base + 7];
        let vlcns = offs.map(|o| Self::vlcn(1, o));
        let mut page = self.page_header(b"MSB+", vlcns, table_lo);
        page[80..80 + body.len()].copy_from_slice(body);
        for (i, &o) in offs.iter().enumerate() {
            let chunk = &page[i * CLUSTER..(i + 1) * CLUSTER];
            self.write_cluster(self.c1_phys + o, chunk);
        }
        self.make_bref(vlcns, &page)
    }

    /// Writes a physical `MSB+` page (Container Table `#7`).
    fn put_phys_node(&mut self, table_lo: u64, body: &[u8]) -> Vec<u8> {
        let p0 = self.alloc_phys_mblock();
        let lcns = [p0, p0 + 1, p0 + 2, p0 + 3];
        let mut page = self.page_header(b"MSB+", lcns, table_lo);
        page[80..80 + body.len()].copy_from_slice(body);
        self.write_mblock(p0, &page);
        self.make_bref(lcns, &page)
    }

    fn build_container_table(&mut self) -> Vec<u8> {
        let row_len = if self.use_nvme_and_224 { 224 } else { 160 };
        let make_row = |cid: u32, phys_start: u64| -> (Vec<u8>, Vec<u8>) {
            let k = cid.to_le_bytes().to_vec();
            let mut v = vec![0u8; row_len];
            v[0x18..0x20].copy_from_slice(&CPC.to_le_bytes());
            v[row_len - 16..row_len - 8].copy_from_slice(&phys_start.to_le_bytes());
            v[row_len - 8..row_len].copy_from_slice(&CPC.to_le_bytes());
            (k, v)
        };
        let rows = vec![make_row(1, self.c1_phys), make_row(2, self.c2_phys)];
        let body = refs3_node(&std_root_elem(), &rows, &[], 0);
        self.put_phys_node(0x0B, &body)
    }

    fn build_object_table(&mut self, entries: &[(u64, &[u8])]) -> Vec<u8> {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|&(oid, bref)| {
                let mut k = vec![0u8; 16];
                k[8..16].copy_from_slice(&oid.to_le_bytes());
                // Real ReFS 3.x Object Table value: 32-byte header + PageRef at +0x20.
                let mut v = vec![0u8; 0x20 + bref.len()];
                v[0] = 0x02;
                v[0x10..0x14].copy_from_slice(&0x20u32.to_le_bytes());
                v[0x14..0x18].copy_from_slice(&(bref.len() as u32).to_le_bytes());
                v[0x20..0x20 + bref.len()].copy_from_slice(bref);
                (k, v)
            })
            .collect();
        let body = refs3_node(&std_root_elem(), &rows, &[], 0);
        self.put_virtual_node(2, &body)
    }

    /// Seals a 1-cluster (4 KiB) `SUPB` or `CHKP` self-descriptor (`ComputeOrVerifySelfChecksumBlock`).
    fn seal_single_cluster(&self, page: &mut [u8], blk: u64, sref_off: usize) {
        let single = &mut page[..CLUSTER];
        let placeholder = self.make_bref([blk, 0, 0, 0], &[]);
        single[sref_off..sref_off + placeholder.len()].copy_from_slice(&placeholder);
        // Zero checksum bytes before computing 1-cluster CRC.
        let clen = if self.use_nvme_and_224 { 8 } else { 4 };
        single[sref_off + 40..sref_off + 40 + clen].fill(0);
        let sealed = self.make_bref([blk, 0, 0, 0], single);
        single[sref_off..sref_off + sealed.len()].copy_from_slice(&sealed);
    }

    fn write_checkpoint(&mut self, obj_table: &[u8], container_table: &[u8]) -> u64 {
        let blk = self.alloc_phys_mblock();
        let mut page = self.page_header(b"CHKP", [blk, 0, 0, 0], 0);
        // CHKP header after 0x50:
        page[0x54..0x56].copy_from_slice(&3u16.to_le_bytes());
        page[0x56..0x58].copy_from_slice(&14u16.to_le_bytes());
        let sref_off = 0xD0usize;
        page[0x58..0x5C].copy_from_slice(&(sref_off as u32).to_le_bytes());
        page[0x5C..0x60].copy_from_slice(&48u32.to_le_bytes());
        page[0x60..0x68].copy_from_slice(&self.seq.to_le_bytes());
        // Oldest log record at 0x70 (non-zero, just like real Windows!).
        page[0x70..0x78].copy_from_slice(&0x0000_0001_0000_002Au64.to_le_bytes());

        // 13 global table roots: #0 = Object Table, #7 = Container Table.
        let dummy_ref = self.make_bref([10, 0, 0, 0], &[]);
        let mut root_refs: Vec<&[u8]> = vec![&dummy_ref; 13];
        root_refs[0] = obj_table;
        root_refs[5] = obj_table;
        root_refs[7] = container_table;
        root_refs[8] = container_table;

        let refs_base = 0x180usize;
        for (i, r) in root_refs.iter().enumerate() {
            let at = refs_base + i * 48;
            page[at..at + r.len()].copy_from_slice(r);
        }

        if self.indirect_chkp {
            // ReFS 3.14 native flags = 0x0682 (0x0080 native | 0x0200 indirect | 0x0400 rollback).
            page[0x78..0x7C].copy_from_slice(&0x0682u32.to_le_bytes());
            let indirect_off = 0x120usize;
            page[0x90..0x94].copy_from_slice(&13u32.to_le_bytes());
            page[0x94..0x98].copy_from_slice(&(indirect_off as u32).to_le_bytes());
            // Indirect list holds 13 u32 offsets to the BlockRefs.
            for i in 0..13 {
                let at = (refs_base + i * 48) as u32;
                page[indirect_off + 4 * i..indirect_off + 4 * i + 4]
                    .copy_from_slice(&at.to_le_bytes());
            }
        } else {
            // ReFS 3.4–3.10 direct root list at 0x90 (count) and 0x94 (13 offsets).
            page[0x78..0x7C].copy_from_slice(&0x0082u32.to_le_bytes());
            page[0x90..0x94].copy_from_slice(&13u32.to_le_bytes());
            for i in 0..13 {
                let at = (refs_base + i * 48) as u32;
                page[0x94 + 4 * i..0x98 + 4 * i].copy_from_slice(&at.to_le_bytes());
            }
        }

        self.seal_single_cluster(&mut page, blk, sref_off);
        // Only write the single 4 KiB cluster (leave trailing clusters untouched/non-zero!).
        self.write_cluster(blk, &page[..CLUSTER]);
        self.write_cluster(blk + 1, &[0xCCu8; CLUSTER]);
        blk
    }

    fn write_superblock(&mut self, blk: u64, cps: &[u64]) {
        let mut page = self.page_header(b"SUPB", [blk, 0, 0, 0], 0);
        page[0x50..0x60].copy_from_slice(b"Win2025ReFS314!!");
        let cp_off = 0xC0usize;
        page[0x70..0x74].copy_from_slice(&(cp_off as u32).to_le_bytes());
        page[0x74..0x78].copy_from_slice(&(cps.len() as u32).to_le_bytes());
        for (i, &c) in cps.iter().enumerate() {
            page[cp_off + 8 * i..cp_off + 8 * i + 8].copy_from_slice(&c.to_le_bytes());
        }
        let sref_off = 0xD0usize;
        page[0x78..0x7C].copy_from_slice(&(sref_off as u32).to_le_bytes());
        page[0x7C..0x80].copy_from_slice(&48u32.to_le_bytes());
        self.seal_single_cluster(&mut page, blk, sref_off);
        self.write_cluster(blk, &page[..CLUSTER]);
        // Put non-zero data in cluster 31 to prove self-checksum covers ONLY cluster 30!
        self.write_cluster(blk + 1, &[0xDDu8; CLUSTER]);
    }

    fn write_vbr(&mut self) {
        let mut v = vec![0u8; 512];
        v[3..11].copy_from_slice(b"ReFS\0\0\0\0");
        v[16..20].copy_from_slice(b"FSRS");
        v[20..22].copy_from_slice(&512u16.to_le_bytes());
        v[24..32].copy_from_slice(&((IMG_SIZE / 512) as u64).to_le_bytes());
        v[32..36].copy_from_slice(&512u32.to_le_bytes());
        v[36..40].copy_from_slice(&8u32.to_le_bytes()); // 4 KiB clusters
        v[40] = 3;
        v[41] = 14;
        v[56..64].copy_from_slice(&0x9692_14CF_9214_B5A9u64.to_le_bytes());
        v[64..72].copy_from_slice(&(64u64 << 20).to_le_bytes()); // 64 MiB container size
        self.img[..512].copy_from_slice(&v);
        let end = IMG_SIZE - 512;
        self.img[end..].copy_from_slice(&v);
    }
}

fn scan_entries(fs: &dyn MountedFs, mode: ScanMode) -> (Vec<FsEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    fs.scan(&ScanOptions::new(mode), &mut |ev| match ev {
        ScanEvent::EntriesBatch(b) => entries.extend(b),
        ScanEvent::Warning(w) => warnings.push(w),
        _ => {}
    })
    .expect("scan");
    let problems = conformance::check_entries(&entries);
    assert!(problems.is_empty(), "{problems:#?}");
    (entries, warnings)
}

fn read_all(fs: &dyn MountedFs, e: &FsEntry) -> Vec<u8> {
    let mut out = vec![0u8; e.size as usize];
    if e.size > 0 {
        let n = fs.read_entry_at(e, 0, &mut out).unwrap();
        assert_eq!(n, out.len());
    }
    out
}

fn find<'a>(entries: &'a [FsEntry], path: &str, deleted: bool) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.path == path && e.deleted == deleted)
        .unwrap_or_else(|| panic!("{path} (deleted={deleted}) missing from {entries:#?}"))
}

fn build_and_verify(indirect_chkp: bool, use_nvme_and_224: bool) {
    let mut b = Builder314::new(indirect_chkp, use_nvme_and_224);

    // 1. Write file data into Container 2.
    let small_bytes = b"hello\r\n".to_vec();
    let part_a = pattern(2 * CLUSTER, 11);
    let part_b = pattern(CLUSTER + 123, 29);
    let a_vlcn = b.write_data_c2(&part_a);
    let b_vlcn = b.write_data_c2(&part_b);
    let mut large_expected = part_a.clone();
    large_expected.extend(vec![0u8; CLUSTER]); // 1-cluster sparse hole at VCN 2
    large_expected.extend(&part_b);

    let ext_bytes = pattern(3 * CLUSTER + 77, 73);
    let ext_vlcn = b.write_data_c2(&ext_bytes);

    // External extent leaf page (non-root 0x08 header!) for `deep_extents.bin`.
    let ext_leaf_body = refs3_node(&non_root_elem(), &[extent_row(0, ext_vlcn, 4)], &[], 0);
    let ext_leaf_ref = b.put_virtual_node(0x701, &ext_leaf_body);

    // Build `/Documents` (OID 0x701) across 4 **non-contiguous** clusters!
    let small_row = refs3_inline_file_row("small.txt", 101, &small_bytes);
    // Deliberately store extent runs OUT OF ORDER (VCN 3 before VCN 0)!
    let large_row = refs3_extent_file_row(
        "large.bin",
        102,
        large_expected.len() as u64,
        (4 * CLUSTER) as u64,
        &[(3, b_vlcn, 2), (2, 0, 1), (0, a_vlcn, 2)],
    );
    let deep_ext_row = refs3_external_extent_file_row(
        "deep_extents.bin",
        103,
        ext_bytes.len() as u64,
        (4 * CLUSTER) as u64,
        &ext_leaf_ref,
    );
    let deleted_slack_row = refs3_inline_file_row("deleted.txt", 104, b"slack-secret");
    let docs_body = refs3_node(
        &std_root_elem(),
        &[small_row, large_row, deep_ext_row],
        &[deleted_slack_row],
        0,
    );
    let docs_ref = b.put_scattered_virtual_node(0x701, &docs_body);

    // Build Root Directory `/` (OID 0x600) as a 2-level B+ tree (root 0x28 -> leaf 0x08).
    let root_leaf_body = refs3_node(
        &non_root_elem(),
        &[
            refs3_dir_row("Documents", 0x701),
            refs3_inline_file_row("readme.txt", 105, b"root-readme"),
        ],
        &[],
        0,
    );
    let root_leaf_ref = b.put_virtual_node(0x600, &root_leaf_body);
    let root_inner_body = refs3_node(
        &std_root_elem(),
        &[(name_key(2, "Documents"), root_leaf_ref)],
        &[],
        1,
    );
    let root_ref = b.put_virtual_node(0x600, &root_inner_body);

    // Volume Information Table (`0x500`) with label `"Win2025ReFS"`.
    let vol_label_row = (0x0510u64.to_le_bytes().to_vec(), utf16("Win2025ReFS"));
    let vol_body = refs3_node(&std_root_elem(), &[vol_label_row], &[], 0);
    let vol_ref = b.put_virtual_node(0x500, &vol_body);

    // Orphaned `MSB+` node for `/Documents` (OID 0x701) placed in free space inside Container 1
    // (carries VLCN in its page header!).
    let orphan_row = refs3_inline_file_row("orphan.txt", 106, b"orphan-data");
    let orphan_body = refs3_node(&std_root_elem(), &[orphan_row], &[], 0);
    let _orphan_ref = b.put_virtual_node(0x701, &orphan_body);

    // Object Table (#0) & Container Table (#7).
    let obj_ref =
        b.build_object_table(&[(0x500, &vol_ref), (0x600, &root_ref), (0x701, &docs_ref)]);
    let cont_ref = b.build_container_table();

    // Checkpoint & Superblock & VBR.
    let cp1 = b.write_checkpoint(&obj_ref, &cont_ref);
    b.seq = 45;
    let cp2 = b.write_checkpoint(&obj_ref, &cont_ref);
    b.write_superblock(30, &[cp1, cp2]);
    b.write_vbr();

    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(b.img));

    // Probe must return Definite confidence with BOTH self-checksums valid + volume label!
    let probe = RefsDriver.probe(dev.as_ref()).expect("probe ReFS 3.14");
    assert_eq!(probe.kind, FilesystemKind::ReFS);
    assert_eq!(probe.confidence, ProbeConfidence::Definite);
    assert_eq!(probe.label.as_deref(), Some("Win2025ReFS"));
    assert_eq!(probe.block_size, 4096);
    assert_eq!(probe.details["version"], "3.14");
    assert_eq!(probe.details["checkpoint_format"], "3.14");
    assert_eq!(probe.details["checkpoint_sequence"], 45);
    assert_eq!(probe.details["superblock_checksum_valid"], true);
    assert_eq!(probe.details["checkpoint_checksum_valid"], true);
    assert_eq!(probe.details["checkpoint_roots"], 13);
    assert_eq!(probe.details["containers"], 2);

    let fs = RefsDriver.open(dev).expect("open ReFS 3.14");
    let (fast, fast_w) = scan_entries(fs.as_ref(), ScanMode::FastOnly);
    // No object table or directory table damage warnings!
    assert!(
        !fast_w
            .iter()
            .any(|w| w.contains("object table") || w.contains("directory tables")),
        "unexpected tree warnings: {fast_w:#?}"
    );

    assert_eq!(find(&fast, "/Documents", false).kind, EntryKind::Directory);
    let readme = find(&fast, "/readme.txt", false);
    assert_eq!(read_all(fs.as_ref(), readme), b"root-readme");

    let small = find(&fast, "/Documents/small.txt", false);
    assert_eq!(small.modified, Some(T_MS));
    assert_eq!(small.fs_meta["storage"], "resident");
    assert_eq!(read_all(fs.as_ref(), small), small_bytes);

    let large = find(&fast, "/Documents/large.bin", false);
    assert_eq!(large.size, large_expected.len() as u64);
    assert_eq!(read_all(fs.as_ref(), large), large_expected);

    let deep_ext = find(&fast, "/Documents/deep_extents.bin", false);
    assert_eq!(deep_ext.size, ext_bytes.len() as u64);
    assert_eq!(read_all(fs.as_ref(), deep_ext), ext_bytes);

    let del = find(&fast, "/Documents/deleted.txt", true);
    assert_eq!(del.source, EntrySource::DeletedFast);
    assert_eq!(read_all(fs.as_ref(), del), b"slack-secret");

    let (deep, _) = scan_entries(fs.as_ref(), ScanMode::DeepMetadata);
    let orphan = find(&deep, "/Documents/orphan.txt", true);
    assert_eq!(orphan.source, EntrySource::DeletedOrphan);
    assert_eq!(read_all(fs.as_ref(), orphan), b"orphan-data");
}

#[test]
fn refs_314_indirect_chkp_crc32c_160b_containers() {
    build_and_verify(true, false);
}

#[test]
fn refs_314_direct_chkp_crc64_nvme_224b_containers() {
    build_and_verify(false, true);
}
