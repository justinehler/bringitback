//! Synthetic image builders for tests: each writes a minimal but spec-conformant image of
//! a given format around known payload bytes.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::{BlockDevice, MemoryBlockDevice};

/// Deterministic test payload mixing compressible runs and noise.
pub(crate) fn pattern(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..n)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if (i / 777) % 3 == 0 {
                x as u8
            } else {
                ((i % 251) as u8) ^ ((i / 4096) as u8)
            }
        })
        .collect()
}

pub(crate) fn mem(v: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(v))
}

/// A fresh, empty directory under the system temp dir.
pub(crate) fn scratch_dir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "bib-io-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Checks `dev` against `expect`: whole reads, aligned and unaligned reads across unit
/// boundaries, end-of-device clamping and out-of-range reads.
pub(crate) fn assert_reads_match(dev: &dyn BlockDevice, expect: &[u8]) {
    let len = expect.len();
    assert_eq!(dev.len(), len as u64, "device length");
    let mut all = vec![0xA5u8; len];
    dev.read_exact_at(0, &mut all).unwrap();
    assert!(all == expect, "full read differs");

    let mut probes: Vec<(usize, usize)> = Vec::new();
    for unit in [512usize, 4096, 65536, 1 << 20] {
        let mut b = unit;
        while b < len && probes.len() < 400 {
            probes.push((b - 1, 2));
            probes.push((b.saturating_sub(300), 700));
            probes.push((b, 512));
            b += unit;
        }
    }
    let mut x = 0x1234_5678u32;
    for _ in 0..200 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let off = x as usize % len.max(1);
        let n = 1 + (x >> 7) as usize % 20_000;
        probes.push((off, n));
    }
    for (off, n) in probes {
        if off >= len {
            continue;
        }
        let want = n.min(len - off);
        let mut b = vec![0xA5u8; n];
        let got = dev.read_at(off as u64, &mut b).unwrap();
        assert_eq!(got, want, "read length at {off}+{n}");
        assert!(
            b[..got] == expect[off..off + got],
            "bytes differ at {off}+{n}"
        );
    }
    let mut tail = vec![0u8; 100];
    let near = len.saturating_sub(10);
    assert_eq!(dev.read_at(near as u64, &mut tail).unwrap(), len - near);
    assert_eq!(dev.read_at(len as u64, &mut tail).unwrap(), 0);
    assert_eq!(dev.read_at(u64::MAX, &mut tail).unwrap(), 0);
    assert!(dev.read_exact_at(near as u64, &mut tail).is_err());
}

fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}
fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_le64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn pad_to(v: &mut Vec<u8>, align: usize) {
    v.resize(v.len().div_ceil(align) * align, 0);
}

// ---------------------------------------------------------------------------- VHD

/// The VHD specification's CHS geometry for `sectors` (cylinders << 16 | heads << 8 |
/// sectors per track).
fn chs_geometry(sectors: u64) -> u32 {
    let total = sectors.min(65535 * 16 * 255);
    let (spt, heads, cth) = if total >= 65535 * 16 * 63 {
        (255, 16, total / 255)
    } else {
        let mut spt = 17;
        let mut cth = total / spt;
        let mut heads = cth.div_ceil(1024).max(4);
        if cth >= heads * 1024 || heads > 16 {
            spt = 31;
            heads = 16;
            cth = total / spt;
        }
        if cth >= heads * 1024 {
            spt = 63;
            heads = 16;
            cth = total / spt;
        }
        (spt, heads, cth)
    };
    let cyl = cth / heads;
    ((cyl as u32) << 16) | ((heads as u32) << 8) | spt as u32
}

fn vhd_footer(size: u64, disk_type: u32, data_offset: u64) -> Vec<u8> {
    use crate::images::vhd::vhd_checksum;
    let mut f = vec![0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    put_be32(&mut f, 8, 2);
    put_be32(&mut f, 12, 0x0001_0000);
    put_be64(&mut f, 16, data_offset);
    f[28..32].copy_from_slice(b"bib ");
    put_be32(&mut f, 32, 0x0001_0000);
    f[36..40].copy_from_slice(b"Wi2k");
    put_be64(&mut f, 40, size);
    put_be64(&mut f, 48, size);
    put_be32(&mut f, 56, chs_geometry(size / 512));
    put_be32(&mut f, 60, disk_type);
    f[68..84].copy_from_slice(&[7u8; 16]);
    let ck = vhd_checksum(&f, 64);
    put_be32(&mut f, 64, ck);
    f
}

pub(crate) fn vhd_fixed(data: &[u8]) -> Vec<u8> {
    let mut img = data.to_vec();
    img.extend_from_slice(&vhd_footer(data.len() as u64, 2, u64::MAX));
    img
}

/// A dynamic VHD; all-zero blocks are left unallocated and the bitmap bits of the
/// sectors at the byte offsets in `cleared` are cleared (their stored bytes remain).
pub(crate) fn vhd_dynamic(data: &[u8], block: u32, cleared: &[usize]) -> Vec<u8> {
    use crate::images::vhd::vhd_checksum;
    let bs = block as usize;
    let blocks = data.len().div_ceil(bs);
    let footer = vhd_footer(data.len() as u64, 3, 512);
    let mut img = footer.clone();
    let mut hdr = vec![0u8; 1024];
    hdr[..8].copy_from_slice(b"cxsparse");
    put_be64(&mut hdr, 8, u64::MAX);
    put_be64(&mut hdr, 16, 1536);
    put_be32(&mut hdr, 24, 0x0001_0000);
    put_be32(&mut hdr, 28, blocks as u32);
    put_be32(&mut hdr, 32, block);
    let ck = vhd_checksum(&hdr, 36);
    put_be32(&mut hdr, 36, ck);
    img.extend_from_slice(&hdr);
    let bat_at = img.len();
    img.resize(bat_at + blocks * 4, 0xFF);
    pad_to(&mut img, 512);
    let sectors = bs / 512;
    let bitmap_bytes = sectors.div_ceil(8).div_ceil(512) * 512;
    for (i, chunk) in data.chunks(bs).enumerate() {
        if chunk.iter().all(|&b| b == 0) {
            continue;
        }
        let sector = (img.len() / 512) as u32;
        put_be32(&mut img, bat_at + i * 4, sector);
        let mut bitmap = vec![0u8; bitmap_bytes];
        for s in 0..sectors {
            let abs = i * bs + s * 512;
            if !cleared.contains(&abs) {
                bitmap[s / 8] |= 0x80 >> (s % 8);
            }
        }
        img.extend_from_slice(&bitmap);
        let mut c = chunk.to_vec();
        c.resize(bs, 0);
        img.extend_from_slice(&c);
    }
    img.extend_from_slice(&footer);
    img
}

// ---------------------------------------------------------------------------- VHDX

pub(crate) fn vhdx(data: &[u8], block: u32, logical_sector: u32) -> Vec<u8> {
    use crate::images::vhdx::*;
    const MIB: usize = 1 << 20;
    let bs = block as usize;
    let blocks = data.len().div_ceil(bs);
    let chunk_ratio = ((1usize << 23) * logical_sector as usize) / bs;
    let bat_entries = blocks + blocks / chunk_ratio + 1;
    let log_at = MIB; // an empty 1 MiB log (log GUID zero: nothing to replay)
    let meta_at = 2 * MIB;
    let bat_at = 3 * MIB;
    let bat_len = (bat_entries * 8).div_ceil(MIB) * MIB;
    let mut img = vec![0u8; bat_at + bat_len];
    img[..8].copy_from_slice(b"vhdxfile");

    for (off, seq) in [(64 * 1024, 2u64), (128 * 1024, 1)] {
        let h = &mut img[off..off + 4096];
        h[..4].copy_from_slice(b"head");
        put_le64(h, 8, seq);
        h[16..32].copy_from_slice(&[1u8; 16]);
        h[32..48].copy_from_slice(&[2u8; 16]);
        put_le16(h, 66, 1);
        put_le32(h, 68, MIB as u32);
        put_le64(h, 72, log_at as u64);
        let ck = vhdx_checksum(h, 4);
        put_le32(h, 4, ck);
    }
    for off in [192 * 1024, 256 * 1024] {
        let r = &mut img[off..off + 65536];
        r[..4].copy_from_slice(b"regi");
        put_le32(r, 8, 2);
        r[16..32].copy_from_slice(&BAT_GUID);
        put_le64(r, 32, bat_at as u64);
        put_le32(r, 40, bat_len as u32);
        put_le32(r, 44, 1);
        r[48..64].copy_from_slice(&METADATA_GUID);
        put_le64(r, 64, meta_at as u64);
        put_le32(r, 72, MIB as u32);
        put_le32(r, 76, 1);
        let ck = vhdx_checksum(r, 4);
        put_le32(r, 4, ck);
    }
    {
        let m = &mut img[meta_at..meta_at + MIB];
        m[..8].copy_from_slice(b"metadata");
        let items: Vec<([u8; 16], Vec<u8>, u32)> = vec![
            (
                FILE_PARAMETERS,
                [block.to_le_bytes(), 0u32.to_le_bytes()].concat(),
                4,
            ),
            (
                VIRTUAL_DISK_SIZE,
                (data.len() as u64).to_le_bytes().to_vec(),
                6,
            ),
            (VIRTUAL_DISK_ID, vec![9u8; 16], 6),
            (
                LOGICAL_SECTOR_SIZE,
                logical_sector.to_le_bytes().to_vec(),
                6,
            ),
            (PHYSICAL_SECTOR_SIZE, 4096u32.to_le_bytes().to_vec(), 6),
        ];
        put_le16(m, 10, items.len() as u16);
        let mut item_off = 64 * 1024;
        for (i, (id, bytes, flags)) in items.iter().enumerate() {
            let e = 32 + i * 32;
            m[e..e + 16].copy_from_slice(id);
            put_le32(m, e + 16, item_off as u32);
            put_le32(m, e + 20, bytes.len() as u32);
            put_le32(m, e + 24, *flags);
            m[item_off..item_off + bytes.len()].copy_from_slice(bytes);
            item_off += 64;
        }
    }
    for (i, chunk) in data.chunks(bs).enumerate() {
        let entry_at = bat_at + (i + i / chunk_ratio) * 8;
        if chunk.iter().all(|&b| b == 0) {
            // Alternate between NOT_PRESENT (0) and ZERO (2).
            put_le64(&mut img, entry_at, if i % 2 == 0 { 2 } else { 0 });
            continue;
        }
        let file_off = img.len();
        put_le64(&mut img, entry_at, file_off as u64 | 6);
        let mut c = chunk.to_vec();
        c.resize(bs, 0);
        img.extend_from_slice(&c);
    }
    img
}

// ---------------------------------------------------------------------------- QCOW2

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QcowMode {
    Raw,
    Deflate,
    Zstd,
}

pub(crate) fn qcow2(data: &[u8], cluster_bits: u32, version: u32, mode: QcowMode) -> Vec<u8> {
    let cs = 1usize << cluster_bits;
    let per_l2 = cs / 8;
    let clusters = data.len().div_ceil(cs);
    let l1_entries = clusters.div_ceil(per_l2);
    let l1_clusters = (l1_entries * 8).div_ceil(cs).max(1);
    let mut img = vec![0u8; cs * (1 + l1_clusters)];
    img[..4].copy_from_slice(b"QFI\xFB");
    put_be32(&mut img, 4, version);
    put_be32(&mut img, 20, cluster_bits);
    put_be64(&mut img, 24, data.len() as u64);
    put_be32(&mut img, 36, l1_entries as u32);
    put_be64(&mut img, 40, cs as u64);
    if version == 3 {
        put_be32(&mut img, 96, 4);
        if mode == QcowMode::Zstd {
            put_be64(&mut img, 72, 1 << 3);
            put_be32(&mut img, 100, 112);
            img[104] = 1;
        } else {
            put_be32(&mut img, 100, 104);
        }
    }
    let x = 62 - (cluster_bits - 8);
    // Allocated byte ranges; every cluster a range touches gets one reference.
    let mut refs: Vec<(usize, usize)> = vec![(0, img.len())];
    for t in 0..l1_entries {
        let first = t * per_l2;
        let last = ((t + 1) * per_l2).min(clusters);
        let mut l2 = vec![0u8; cs];
        let mut any = false;
        let l2_at = img.len();
        img.resize(l2_at + cs, 0);
        for c in first..last {
            let mut chunk = data[c * cs..((c + 1) * cs).min(data.len())].to_vec();
            if chunk.iter().all(|&b| b == 0) {
                continue;
            }
            any = true;
            chunk.resize(cs, 0);
            let entry = match mode {
                QcowMode::Raw => {
                    pad_to(&mut img, cs);
                    let at = img.len() as u64;
                    img.extend_from_slice(&chunk);
                    refs.push((at as usize, cs));
                    at | (1 << 63)
                }
                QcowMode::Deflate | QcowMode::Zstd => {
                    let comp = if mode == QcowMode::Deflate {
                        miniz_oxide::deflate::compress_to_vec(&chunk, 6)
                    } else {
                        ruzstd::encoding::compress_to_vec(
                            &chunk[..],
                            ruzstd::encoding::CompressionLevel::Fastest,
                        )
                    };
                    // Pack compressed clusters at odd byte offsets, like QEMU does.
                    img.push(0xCC);
                    let at = img.len() as u64;
                    img.extend_from_slice(&comp);
                    refs.push((at as usize, comp.len()));
                    let extra = ((at + comp.len() as u64 - 1) >> 9) - (at >> 9);
                    (1 << 62) | (extra << x) | at
                }
            };
            let i = (c - first) * 8;
            l2[i..i + 8].copy_from_slice(&entry.to_be_bytes());
        }
        if any {
            img[l2_at..l2_at + cs].copy_from_slice(&l2);
            put_be64(&mut img, cs + t * 8, l2_at as u64 | (1 << 63));
            refs.push((l2_at, cs));
        } else {
            img.truncate(l2_at);
        }
    }
    // Refcount table and 16-bit refcount blocks, so `qemu-img check` accepts the image.
    pad_to(&mut img, cs);
    let n = img.len() / cs;
    let per_block = cs / 2;
    let (mut rb, mut rt) = (0usize, 0usize);
    loop {
        let nrb = (n + rb + rt).div_ceil(per_block);
        let nrt = (nrb * 8).div_ceil(cs);
        if (nrb, nrt) == (rb, rt) {
            break;
        }
        (rb, rt) = (nrb, nrt);
    }
    let mut counts = vec![0u16; n + rt + rb];
    for (start, len) in refs {
        for c in &mut counts[start / cs..=(start + len - 1) / cs] {
            *c += 1;
        }
    }
    for c in &mut counts[n..] {
        *c = 1;
    }
    img.resize((n + rt + rb) * cs, 0);
    for b in 0..rb {
        let block_at = (n + rt + b) * cs;
        put_be64(&mut img, n * cs + b * 8, block_at as u64);
        for (i, &c) in counts
            .iter()
            .skip(b * per_block)
            .take(per_block)
            .enumerate()
        {
            img[block_at + i * 2..block_at + i * 2 + 2].copy_from_slice(&c.to_be_bytes());
        }
    }
    put_be64(&mut img, 48, (n * cs) as u64);
    put_be32(&mut img, 56, rt as u32);
    img
}

pub(crate) fn qcow2_l1_offset(img: &[u8]) -> usize {
    u64::from_be_bytes(img[40..48].try_into().unwrap()) as usize
}

pub(crate) fn qcow2_first_l2_offset(img: &[u8]) -> usize {
    let l1 = qcow2_l1_offset(img);
    (u64::from_be_bytes(img[l1..l1 + 8].try_into().unwrap()) & 0x00FF_FFFF_FFFF_FE00) as usize
}

// ---------------------------------------------------------------------------- VMDK

fn vmdk_header(cap: u64, grain: u64, gtes: u32, gd: u64, flags: u32, compress: u16) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..4].copy_from_slice(b"KDMV");
    put_le32(&mut h, 4, if compress != 0 { 3 } else { 1 });
    put_le32(&mut h, 8, flags);
    put_le64(&mut h, 12, cap);
    put_le64(&mut h, 20, grain);
    put_le64(&mut h, 28, 1);
    put_le64(&mut h, 36, 20);
    put_le32(&mut h, 44, gtes);
    put_le64(&mut h, 48, 0);
    put_le64(&mut h, 56, gd);
    put_le64(&mut h, 64, 128);
    h[73..77].copy_from_slice(b"\n \r\n");
    put_le16(&mut h, 77, compress);
    h
}

pub(crate) fn vmdk_sparse(data: &[u8], grain_sectors: u64, stream: bool) -> Vec<u8> {
    vmdk_sparse_with(data, grain_sectors, 512, stream)
}

pub(crate) fn vmdk_sparse_with(data: &[u8], grain: u64, gtes: u32, stream: bool) -> Vec<u8> {
    let gb = grain as usize * 512;
    let cap = data.len().div_ceil(512) as u64;
    let grains = data.len().div_ceil(gb);
    let gt_count = grains.div_ceil(gtes as usize);
    let gt_bytes = (gtes as usize * 4).div_ceil(512) * 512;
    let create = if stream {
        "streamOptimized"
    } else {
        "monolithicSparse"
    };
    let desc = format!(
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n\
         createType=\"{create}\"\n\n# Extent description\nRW {cap} SPARSE \"test.vmdk\"\n"
    );
    let mut desc_bytes = desc.into_bytes();
    desc_bytes.resize(20 * 512, 0);
    let mut gt = vec![0u32; gt_count * gtes as usize];

    if !stream {
        let gd_sector = 21u64;
        let gd_bytes = (gt_count * 4).div_ceil(512) * 512;
        let first_gt = 21 * 512 + gd_bytes;
        let mut img = vmdk_header(cap, grain, gtes, gd_sector, 1 | 2, 0);
        img.extend_from_slice(&desc_bytes);
        img.resize(first_gt + gt_count * gt_bytes, 0);
        for t in 0..gt_count {
            put_le32(
                &mut img,
                21 * 512 + t * 4,
                ((first_gt + t * gt_bytes) / 512) as u32,
            );
        }
        pad_to(&mut img, gb);
        for (g, chunk) in data.chunks(gb).enumerate() {
            if chunk.iter().all(|&b| b == 0) {
                continue;
            }
            gt[g] = (img.len() / 512) as u32;
            let mut c = chunk.to_vec();
            c.resize(gb, 0);
            img.extend_from_slice(&c);
        }
        for (i, e) in gt.iter().enumerate() {
            let t = i / gtes as usize;
            put_le32(
                &mut img,
                first_gt + t * gt_bytes + (i % gtes as usize) * 4,
                *e,
            );
        }
        return img;
    }

    let flags = 1 | (1 << 16) | (1 << 17);
    let mut img = vmdk_header(cap, grain, gtes, u64::MAX, flags, 1);
    img.extend_from_slice(&desc_bytes);
    for (g, chunk) in data.chunks(gb).enumerate() {
        if chunk.iter().all(|&b| b == 0) {
            continue;
        }
        gt[g] = (img.len() / 512) as u32;
        let comp = miniz_oxide::deflate::compress_to_vec_zlib(chunk, 6);
        img.extend_from_slice(&((g as u64) * grain).to_le_bytes());
        img.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        img.extend_from_slice(&comp);
        pad_to(&mut img, 512);
    }
    let marker = |img: &mut Vec<u8>, sectors: u64, kind: u32| {
        let mut m = vec![0u8; 512];
        put_le64(&mut m, 0, sectors);
        put_le32(&mut m, 12, kind);
        img.extend_from_slice(&m);
    };
    let mut gt_sectors = Vec::new();
    for t in 0..gt_count {
        marker(&mut img, (gt_bytes / 512) as u64, 1);
        gt_sectors.push((img.len() / 512) as u32);
        let mut table = vec![0u8; gt_bytes];
        for i in 0..gtes as usize {
            put_le32(&mut table, i * 4, gt[t * gtes as usize + i]);
        }
        img.extend_from_slice(&table);
    }
    marker(&mut img, 1, 2);
    let gd_sector = (img.len() / 512) as u64;
    let mut gd = vec![0u8; (gt_count * 4).div_ceil(512) * 512];
    for (t, s) in gt_sectors.iter().enumerate() {
        put_le32(&mut gd, t * 4, *s);
    }
    img.extend_from_slice(&gd);
    marker(&mut img, 1, 3);
    img.extend_from_slice(&vmdk_header(cap, grain, gtes, gd_sector, flags, 1));
    img.extend_from_slice(&[0u8; 512]); // end-of-stream marker
    img
}

// ---------------------------------------------------------------------------- DMG

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmgPart {
    Raw,
    Zero,
    Ignored,
    Zlib,
    Adc,
    Lzfse,
    /// Uses the reference `bzip2` fixture; the chunk data must equal its input.
    Bzip2,
}

/// A UDIF image whose chunk `i` covers sectors `[i * spc, (i + 1) * spc)` (capped at
/// `covered` sectors) stored as `parts[i]`. Sectors beyond `covered` are left
/// unmapped. Chunks are split across two `blkx` tables.
pub(crate) fn dmg(data: &[u8], spc: u64, parts: &[DmgPart], covered: u64) -> Vec<u8> {
    let mut fork: Vec<u8> = Vec::new();
    let mut effective = data.to_vec();
    let mut chunks: Vec<(u32, u64, u64, u64, u64)> = Vec::new(); // type, sector, count, off, len
    for (i, part) in parts.iter().enumerate() {
        let s0 = i as u64 * spc;
        let s1 = ((i as u64 + 1) * spc).min(covered);
        if s0 >= s1 {
            break;
        }
        let bytes = &data[s0 as usize * 512..s1 as usize * 512];
        let (kind, payload): (u32, Vec<u8>) = match part {
            DmgPart::Raw => (1, bytes.to_vec()),
            DmgPart::Zero => (0, Vec::new()),
            DmgPart::Ignored => (2, Vec::new()),
            DmgPart::Zlib => (
                0x8000_0005,
                miniz_oxide::deflate::compress_to_vec_zlib(bytes, 6),
            ),
            DmgPart::Adc => (0x8000_0004, crate::images::codec::adc::encode(bytes)),
            DmgPart::Lzfse => {
                let mut out = Vec::new();
                lzfse_rust::encode_bytes(bytes, &mut out).unwrap();
                (0x8000_0007, out)
            }
            DmgPart::Bzip2 => {
                assert!(bytes == crate::images::codec::bzip2::tests::sample_input());
                (
                    0x8000_0006,
                    include_bytes!("codec/testdata/sample.bz2").to_vec(),
                )
            }
        };
        if matches!(part, DmgPart::Zero | DmgPart::Ignored) {
            // What the image actually holds there (checksums cover these bytes).
            effective[s0 as usize * 512..s1 as usize * 512].fill(0);
        }
        chunks.push((kind, s0, s1 - s0, fork.len() as u64, payload.len() as u64));
        fork.extend_from_slice(&payload);
    }
    let split = chunks.len().div_ceil(2);
    let mut tables = Vec::new();
    let mut part_crcs: Vec<u8> = Vec::new();
    for group in [&chunks[..split], &chunks[split..]] {
        if group.is_empty() {
            continue;
        }
        let first = group[0].1;
        let count: u64 = group.iter().map(|c| c.2).sum();
        let mut m = vec![0u8; 204];
        m[..4].copy_from_slice(b"mish");
        put_be32(&mut m, 4, 1);
        put_be64(&mut m, 8, first);
        put_be64(&mut m, 16, count);
        put_be32(&mut m, 32, 2056); // buffers needed, as hdiutil writes
        put_be32(&mut m, 36, 0xFFFF_FFFE);
        // CRC-32 of the partition's decompressed bytes.
        let crc = crate::images::codec::crc32(
            &effective[first as usize * 512..(first + count) as usize * 512],
        );
        put_be32(&mut m, 64, 2);
        put_be32(&mut m, 68, 32);
        put_be32(&mut m, 72, crc);
        part_crcs.extend_from_slice(&crc.to_be_bytes());
        put_be32(&mut m, 200, group.len() as u32 + 2);
        let mut entry = |kind: u32, sector: u64, n: u64, off: u64, len: u64| {
            let mut e = vec![0u8; 40];
            put_be32(&mut e, 0, kind);
            put_be64(&mut e, 8, sector);
            put_be64(&mut e, 16, n);
            put_be64(&mut e, 24, off);
            put_be64(&mut e, 32, len);
            m.extend_from_slice(&e);
        };
        entry(0x7FFF_FFFE, 0, 0, 0, 0); // comment
        for &(k, s, n, off, len) in group {
            entry(k, s - first, n, off, len);
        }
        entry(0xFFFF_FFFF, count, 0, 0, 0);
        tables.push(m);
    }
    let blkx: Vec<plist::Value> = tables
        .into_iter()
        .enumerate()
        .map(|(i, t)| {
            let mut d = plist::Dictionary::new();
            d.insert("Attributes".into(), plist::Value::String("0x0050".into()));
            d.insert("Data".into(), plist::Value::Data(t));
            d.insert("ID".into(), plist::Value::String(format!("{i}")));
            d.insert("Name".into(), plist::Value::String(format!("part {i}")));
            plist::Value::Dictionary(d)
        })
        .collect();
    let mut rf = plist::Dictionary::new();
    rf.insert("blkx".into(), plist::Value::Array(blkx));
    let mut root = plist::Dictionary::new();
    root.insert("resource-fork".into(), plist::Value::Dictionary(rf));
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();

    let mut img = fork.clone();
    let xml_at = img.len() as u64;
    img.extend_from_slice(&xml);
    let mut k = vec![0u8; 512];
    k[..4].copy_from_slice(b"koly");
    put_be32(&mut k, 4, 4);
    put_be32(&mut k, 8, 512);
    put_be32(&mut k, 12, 1);
    put_be64(&mut k, 32, fork.len() as u64);
    put_be32(&mut k, 56, 1);
    put_be32(&mut k, 60, 1);
    // Data fork and master checksums (CRC-32): Apple's tools refuse images without them.
    put_be32(&mut k, 80, 2);
    put_be32(&mut k, 84, 32);
    put_be32(&mut k, 88, crate::images::codec::crc32(&fork));
    put_be32(&mut k, 352, 2);
    put_be32(&mut k, 356, 32);
    put_be32(&mut k, 360, crate::images::codec::crc32(&part_crcs));
    put_be64(&mut k, 216, xml_at);
    put_be64(&mut k, 224, xml.len() as u64);
    put_be32(&mut k, 488, 2); // image variant, as hdiutil writes
    put_be64(&mut k, 492, (data.len() / 512) as u64);
    img.extend_from_slice(&k);
    img
}

// ------------------------------------------------------------------------ E01 --

fn e01_section(out: &mut Vec<u8>, typ: &str, data: &[u8], last: bool) {
    let start = out.len() as u64;
    let size = 76 + data.len() as u64;
    let mut d = vec![0u8; 76];
    d[..typ.len()].copy_from_slice(typ.as_bytes());
    let next = if last { start } else { start + size };
    d[16..24].copy_from_slice(&next.to_le_bytes());
    d[24..32].copy_from_slice(&size.to_le_bytes());
    let c = crate::images::e01::adler32(&d[..72]);
    d[72..76].copy_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&d);
    out.extend_from_slice(data);
}

/// EWF-E01 segment files holding `data` (a multiple of 512 bytes) in chunks of `spc`
/// sectors, at most `chunks_per_segment` chunks per segment. Compressible chunks are
/// stored zlib-compressed, the others raw with an Adler-32. Odd segments use absolute
/// table offsets (base 0), even segments EnCase 6 style base-relative offsets; the
/// first segment splits its chunks over two `sectors` + `table` pairs.
pub(crate) fn e01(data: &[u8], spc: u32, chunks_per_segment: usize) -> Vec<Vec<u8>> {
    assert_eq!(data.len() & 511, 0);
    let chunk = spc as usize * 512;
    let chunks: Vec<&[u8]> = data.chunks(chunk).collect();
    let mut volume = vec![0u8; 1052];
    volume[0] = 0x01;
    volume[4..8].copy_from_slice(&(chunks.len() as u32).to_le_bytes());
    volume[8..12].copy_from_slice(&spc.to_le_bytes());
    volume[12..16].copy_from_slice(&512u32.to_le_bytes());
    volume[16..24].copy_from_slice(&((data.len() / 512) as u64).to_le_bytes());
    let c = crate::images::e01::adler32(&volume[..1048]);
    volume[1048..1052].copy_from_slice(&c.to_le_bytes());

    let groups: Vec<&[&[u8]]> = chunks.chunks(chunks_per_segment.max(1)).collect();
    let mut out = Vec::new();
    for (si, group) in groups.iter().enumerate() {
        let number = si as u16 + 1;
        let mut seg = MAGIC_E01.to_vec();
        seg.push(1);
        seg.extend_from_slice(&number.to_le_bytes());
        seg.extend_from_slice(&[0, 0]);
        if si == 0 {
            let text =
                b"1\nmain\nc\tn\ta\te\tt\nCASE-1\tEV-1\tBringItBack test\tExaminer\tnotes\n\n";
            e01_section(
                &mut seg,
                "header",
                &miniz_oxide::deflate::compress_to_vec_zlib(text, 6),
                false,
            );
            e01_section(&mut seg, "volume", &volume, false);
        } else {
            e01_section(&mut seg, "data", &volume, false);
        }
        let halves: Vec<&[&[u8]]> = if si == 0 && group.len() > 1 {
            let (a, b) = group.split_at(group.len() / 2);
            vec![a, b]
        } else {
            vec![group]
        };
        for half in halves {
            let sectors_at = seg.len() as u64;
            let base = if si % 2 == 1 { sectors_at } else { 0 };
            let mut stored = Vec::new();
            let mut entries = Vec::new();
            for (ci, c) in half.iter().enumerate() {
                let at = sectors_at + 76 + stored.len() as u64 - base;
                let z = miniz_oxide::deflate::compress_to_vec_zlib(c, 6);
                // Every third chunk is stored raw regardless, to cover both paths.
                if z.len() < c.len() && ci % 3 != 2 {
                    entries.push(at as u32 | 0x8000_0000);
                    stored.extend_from_slice(&z);
                } else {
                    entries.push(at as u32);
                    stored.extend_from_slice(c);
                    stored.extend_from_slice(&crate::images::e01::adler32(c).to_le_bytes());
                }
            }
            e01_section(&mut seg, "sectors", &stored, false);
            let mut table = vec![0u8; 24];
            table[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            table[8..16].copy_from_slice(&base.to_le_bytes());
            let c = crate::images::e01::adler32(&table[..20]);
            table[20..24].copy_from_slice(&c.to_le_bytes());
            let mut raw = Vec::new();
            for e in &entries {
                raw.extend_from_slice(&e.to_le_bytes());
            }
            table.extend_from_slice(&raw);
            table.extend_from_slice(&crate::images::e01::adler32(&raw).to_le_bytes());
            e01_section(&mut seg, "table", &table, false);
            e01_section(&mut seg, "table2", &table, false);
        }
        let last = si + 1 == groups.len();
        if last {
            let mut hash = vec![0xABu8; 16];
            hash.extend_from_slice(&[0; 16]);
            let c = crate::images::e01::adler32(&hash);
            hash.extend_from_slice(&c.to_le_bytes());
            e01_section(&mut seg, "hash", &hash, false);
        }
        e01_section(&mut seg, if last { "done" } else { "next" }, &[], true);
        out.push(seg);
    }
    out
}

const MAGIC_E01: [u8; 8] = *b"EVF\x09\x0d\x0a\xff\x00";
