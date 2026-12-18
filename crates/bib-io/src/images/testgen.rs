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

/// Encodes `s` as UTF-16LE bytes (without a trailing NUL).
fn to_utf16le_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// One payload block override for [`vhdx_diff`].
pub(crate) enum VhdxDiffBlock<'a> {
    /// Block not present in child (`0`): read from parent.
    NotPresent,
    /// Block explicitly zeroed (`2`): read as zeros, overriding parent.
    Zero,
    /// Block fully present (`6`): read entirely from child.
    Full(&'a [u8]),
    /// Block partially present (`7`): `data` holds full block bytes and `present_sectors`
    /// lists logical sector indices (within the block) whose LSB bitmap bits are 1.
    Partial(&'a [u8], Vec<usize>),
}

/// Builds a differencing VHDX (`HasParent = 1`) with a `Parent Locator` metadata item.
pub(crate) fn vhdx_diff(
    virtual_size: usize,
    block: u32,
    logical_sector: u32,
    locator_kvs: &[(&str, &str)],
    blocks_spec: &[VhdxDiffBlock<'_>],
) -> Vec<u8> {
    use crate::images::vhdx::*;
    const MIB: usize = 1 << 20;
    let bs = block as usize;
    let lss = logical_sector as usize;
    let total_blocks = virtual_size.div_ceil(bs);
    let chunk_ratio = ((1usize << 23) * lss) / bs;
    let num_chunks = total_blocks.div_ceil(chunk_ratio).max(1);
    let bat_entries = num_chunks * (chunk_ratio + 1);
    let log_at = MIB;
    let meta_at = 2 * MIB;
    let bat_at = 3 * MIB;
    let bat_len = (bat_entries * 8).div_ceil(MIB) * MIB;
    let mut img = vec![0u8; bat_at + bat_len];
    img[..8].copy_from_slice(b"vhdxfile");

    for (off, seq) in [(64 * 1024, 2u64), (128 * 1024, 1)] {
        let h = &mut img[off..off + 4096];
        h[..4].copy_from_slice(b"head");
        put_le64(h, 8, seq);
        h[16..32].copy_from_slice(&[3u8; 16]);
        h[32..48].copy_from_slice(&[4u8; 16]);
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

    // Build Parent Locator item bytes: 20-byte header + N*12 entries + UTF-16LE strings.
    let mut loc = vec![0u8; 20 + locator_kvs.len() * 12];
    loc[..16].copy_from_slice(&PARENT_LOCATOR_TYPE_VHDX);
    put_le16(&mut loc, 18, locator_kvs.len() as u16);
    for (idx, &(k, v)) in locator_kvs.iter().enumerate() {
        let kb = to_utf16le_bytes(k);
        let vb = to_utf16le_bytes(v);
        let k_off = loc.len() as u32;
        loc.extend_from_slice(&kb);
        let v_off = loc.len() as u32;
        loc.extend_from_slice(&vb);
        let e = 20 + idx * 12;
        put_le32(&mut loc, e, k_off);
        put_le32(&mut loc, e + 4, v_off);
        put_le16(&mut loc, e + 8, kb.len() as u16);
        put_le16(&mut loc, e + 10, vb.len() as u16);
    }

    {
        let m = &mut img[meta_at..meta_at + MIB];
        m[..8].copy_from_slice(b"metadata");
        let items: Vec<([u8; 16], Vec<u8>, u32)> = vec![
            (
                FILE_PARAMETERS,
                // Flags = 2 (HasParent).
                [block.to_le_bytes(), 2u32.to_le_bytes()].concat(),
                4,
            ),
            (
                VIRTUAL_DISK_SIZE,
                (virtual_size as u64).to_le_bytes().to_vec(),
                6,
            ),
            (VIRTUAL_DISK_ID, vec![11u8; 16], 6),
            (
                LOGICAL_SECTOR_SIZE,
                logical_sector.to_le_bytes().to_vec(),
                6,
            ),
            (PHYSICAL_SECTOR_SIZE, 4096u32.to_le_bytes().to_vec(), 6),
            (PARENT_LOCATOR, loc, 4),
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
            item_off += bytes.len().div_ceil(64) * 64;
        }
    }

    // Track sector bitmaps per chunk (only allocate 1 MiB SB block for chunks that need one).
    let mut chunk_bitmaps: Vec<Option<Vec<u8>>> = vec![None; num_chunks];
    let sectors_per_block = bs / lss;
    let bitmap_bytes_per_block = sectors_per_block / 8;

    for (i, spec) in blocks_spec.iter().enumerate() {
        let entry_at = bat_at + (i + i / chunk_ratio) * 8;
        match spec {
            VhdxDiffBlock::NotPresent => {
                put_le64(&mut img, entry_at, 0);
            }
            VhdxDiffBlock::Zero => {
                put_le64(&mut img, entry_at, 2);
            }
            VhdxDiffBlock::Full(chunk) => {
                pad_to(&mut img, MIB);
                let file_off = img.len();
                put_le64(&mut img, entry_at, file_off as u64 | 6);
                let mut c = chunk.to_vec();
                c.resize(bs, 0);
                img.extend_from_slice(&c);
            }
            VhdxDiffBlock::Partial(chunk, present_sectors) => {
                pad_to(&mut img, MIB);
                let file_off = img.len();
                put_le64(&mut img, entry_at, file_off as u64 | 7);
                let mut c = chunk.to_vec();
                c.resize(bs, 0);
                img.extend_from_slice(&c);
                let chunk_idx = i / chunk_ratio;
                let block_in_chunk = i % chunk_ratio;
                let sb = chunk_bitmaps[chunk_idx].get_or_insert_with(|| vec![0u8; MIB]);
                let base = block_in_chunk * bitmap_bytes_per_block;
                for &s in present_sectors {
                    sb[base + s / 8] |= 1u8 << (s % 8);
                }
            }
        }
    }

    for (chunk_idx, sb_opt) in chunk_bitmaps.into_iter().enumerate() {
        if let Some(sb) = sb_opt {
            pad_to(&mut img, MIB);
            let sb_off = img.len();
            img.extend_from_slice(&sb);
            let sb_bat_idx = chunk_idx * (chunk_ratio + 1) + chunk_ratio;
            put_le64(&mut img, bat_at + sb_bat_idx * 8, sb_off as u64 | 6);
        }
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

/// One cluster state for [`qcow2_overlay`].
pub(crate) enum QcowCluster<'a> {
    /// Unallocated (L2 = 0): falls back to backing image.
    Unallocated,
    /// Explicitly zeroed (v3 `QCOW_OFLAG_ZERO`): reads as zero, overriding backing.
    Zero,
    /// Allocated data cluster (raw or compressed per `mode`).
    Data(&'a [u8]),
}

/// Builds a QCOW2 v3 overlay with `backing_name` in its header.
pub(crate) fn qcow2_overlay(
    virtual_size: usize,
    cluster_bits: u32,
    mode: QcowMode,
    backing_name: &str,
    clusters_spec: &[QcowCluster<'_>],
) -> Vec<u8> {
    let cs = 1usize << cluster_bits;
    let per_l2 = cs / 8;
    let total_clusters = virtual_size.div_ceil(cs);
    let l1_entries = total_clusters.div_ceil(per_l2);
    let l1_clusters = (l1_entries * 8).div_ceil(cs).max(1);
    let mut img = vec![0u8; cs * (1 + l1_clusters)];
    img[..4].copy_from_slice(b"QFI\xFB");
    put_be32(&mut img, 4, 3);
    // Place backing file name right after the 112-byte v3 header (inside cluster 0).
    let bf = backing_name.as_bytes();
    let bf_off = 128usize;
    img[bf_off..bf_off + bf.len()].copy_from_slice(bf);
    put_be64(&mut img, 8, bf_off as u64);
    put_be32(&mut img, 16, bf.len() as u32);
    put_be32(&mut img, 20, cluster_bits);
    put_be64(&mut img, 24, virtual_size as u64);
    put_be32(&mut img, 36, l1_entries as u32);
    put_be64(&mut img, 40, cs as u64);
    put_be32(&mut img, 96, 4);
    if mode == QcowMode::Zstd {
        put_be64(&mut img, 72, 1 << 3);
        put_be32(&mut img, 100, 112);
        img[104] = 1;
    } else {
        put_be32(&mut img, 100, 104);
    }

    let x = 62 - (cluster_bits - 8);
    for t in 0..l1_entries {
        let first = t * per_l2;
        let last = ((t + 1) * per_l2).min(clusters_spec.len());
        let mut l2 = vec![0u8; cs];
        let mut any = false;
        let l2_at = img.len();
        img.resize(l2_at + cs, 0);
        for (c, spec) in clusters_spec.iter().enumerate().take(last).skip(first) {
            let entry: u64 = match spec {
                QcowCluster::Unallocated => continue,
                QcowCluster::Zero => {
                    any = true;
                    1u64 // L2_ZERO
                }
                QcowCluster::Data(bytes) => {
                    any = true;
                    let mut chunk = bytes.to_vec();
                    chunk.resize(cs, 0);
                    match mode {
                        QcowMode::Raw => {
                            pad_to(&mut img, cs);
                            let at = img.len() as u64;
                            img.extend_from_slice(&chunk);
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
                            img.push(0xCC);
                            let at = img.len() as u64;
                            img.extend_from_slice(&comp);
                            let extra = ((at + comp.len() as u64 - 1) >> 9) - (at >> 9);
                            (1 << 62) | (extra << x) | at
                        }
                    }
                }
            };
            let i = (c - first) * 8;
            l2[i..i + 8].copy_from_slice(&entry.to_be_bytes());
        }
        if any {
            img[l2_at..l2_at + cs].copy_from_slice(&l2);
            put_be64(&mut img, cs + t * 8, l2_at as u64 | (1 << 63));
        } else {
            img.truncate(l2_at);
        }
    }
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

/// One grain state for [`vmdk_diff_sparse`].
pub(crate) enum VmdkGrain<'a> {
    /// Unallocated (`gte == 0`): delegates to parent.
    Unallocated,
    /// Explicitly zeroed (`gte == 1`): reads as zeros, overriding parent.
    Zero,
    /// Allocated data grain.
    Data(&'a [u8]),
}

/// Builds a differencing sparse (or streamOptimized) VMDK with an embedded descriptor
/// naming `parent_hint` and `parentCID=11223344`.
pub(crate) fn vmdk_diff_sparse(
    virtual_size: usize,
    grain: u64,
    gtes: u32,
    stream: bool,
    parent_hint: &str,
    grains_spec: &[VmdkGrain<'_>],
) -> Vec<u8> {
    let gb = grain as usize * 512;
    let cap = virtual_size.div_ceil(512) as u64;
    let grains = virtual_size.div_ceil(gb);
    let gt_count = grains.div_ceil(gtes as usize);
    let gt_bytes = (gtes as usize * 4).div_ceil(512) * 512;
    let create = if stream {
        "streamOptimized"
    } else {
        "monolithicSparse"
    };
    let desc = format!(
        "# Disk DescriptorFile\nversion=1\nCID=aabbccdd\nparentCID=11223344\n\
         parentFileNameHint=\"{parent_hint}\"\ncreateType=\"{create}\"\n\n\
         # Extent description\nRW {cap} SPARSE \"child.vmdk\"\n"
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
        for (g, spec) in grains_spec.iter().enumerate() {
            match spec {
                VmdkGrain::Unallocated => gt[g] = 0,
                VmdkGrain::Zero => gt[g] = 1,
                VmdkGrain::Data(chunk) => {
                    gt[g] = (img.len() / 512) as u32;
                    let mut c = chunk.to_vec();
                    c.resize(gb, 0);
                    img.extend_from_slice(&c);
                }
            }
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
    for (g, spec) in grains_spec.iter().enumerate() {
        match spec {
            VmdkGrain::Unallocated => gt[g] = 0,
            VmdkGrain::Zero => gt[g] = 1,
            VmdkGrain::Data(chunk) => {
                gt[g] = (img.len() / 512) as u32;
                let mut c = chunk.to_vec();
                c.resize(gb, 0);
                let comp = miniz_oxide::deflate::compress_to_vec_zlib(&c, 6);
                img.extend_from_slice(&((g as u64) * grain).to_le_bytes());
                img.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                img.extend_from_slice(&comp);
                pad_to(&mut img, 512);
            }
        }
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
    img.extend_from_slice(&[0u8; 512]);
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
            DmgPart::Adc => (0x8000_0004, crate::codec::adc::encode(bytes)),
            DmgPart::Lzfse => {
                let mut out = Vec::new();
                lzfse_rust::encode_bytes(bytes, &mut out).unwrap();
                (0x8000_0007, out)
            }
            DmgPart::Bzip2 => {
                assert!(bytes == crate::codec::bzip2::tests::sample_input());
                (
                    0x8000_0006,
                    include_bytes!("../codec/testdata/sample.bz2").to_vec(),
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
        let crc = crate::checksum::crc32_ieee(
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
    put_be32(&mut k, 88, crate::checksum::crc32_ieee(&fork));
    put_be32(&mut k, 352, 2);
    put_be32(&mut k, 356, 32);
    put_be32(&mut k, 360, crate::checksum::crc32_ieee(&part_crcs));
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

// ------------------------------------------------------------------ sparse bundle --

/// Options for [`sparsebundle`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BundleOpts {
    /// Write `Info.plist` / `Info.bckup` as binary plists.
    pub(crate) binary_plist: bool,
    /// Name band files in upper-case hex with a leading zero (non-canonical).
    pub(crate) upper_case_names: bool,
}

/// The XML `Info.plist` `hdiutil` writes for a sparse bundle.
pub(crate) fn sparsebundle_plist(size: u64, band: u64) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>band-size</key>
	<integer>{band}</integer>
	<key>bundle-backingstore-version</key>
	<integer>1</integer>
	<key>diskimage-bundle-type</key>
	<string>com.apple.diskimage.sparsebundle</string>
	<key>size</key>
	<integer>{size}</integer>
</dict>
</plist>
"#
    )
}

/// Writes `<dir>/<name>` as a sparse bundle holding `data`: all-zero bands are left out
/// and every band file is trimmed of trailing zeros (as `hdiutil compact` may leave it).
pub(crate) fn sparsebundle(
    dir: &std::path::Path,
    name: &str,
    data: &[u8],
    band: usize,
    opts: BundleOpts,
) -> PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(root.join("bands")).unwrap();
    let plist = if opts.binary_plist {
        let xml = sparsebundle_plist(data.len() as u64, band as u64);
        let v = plist::Value::from_reader_xml(std::io::Cursor::new(xml.as_bytes())).unwrap();
        let mut out = Vec::new();
        v.to_writer_binary(&mut out).unwrap();
        out
    } else {
        sparsebundle_plist(data.len() as u64, band as u64).into_bytes()
    };
    std::fs::write(root.join("Info.plist"), &plist).unwrap();
    std::fs::write(root.join("Info.bckup"), &plist).unwrap();
    std::fs::write(root.join("token"), b"").unwrap();
    for (i, chunk) in data.chunks(band).enumerate() {
        let end = chunk.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        if end == 0 {
            continue;
        }
        let file = if opts.upper_case_names {
            format!("0{i:X}")
        } else {
            format!("{i:x}")
        };
        std::fs::write(root.join("bands").join(file), &chunk[..end]).unwrap();
    }
    root
}

// ------------------------------------------------------------------ sparse image --

/// A `.sparseimage` (`sprs`) holding `data` (a whole number of sectors) with
/// `sectors_per_band`-sector bands. All-zero bands are left unallocated; `shuffle`
/// stores the allocated bands out of disk order, as written by a guest. Index blocks
/// overflow exactly as `hdiutil` does (1008 slots, then 1010 per overflow block).
pub(crate) fn sparseimage(data: &[u8], sectors_per_band: u32, shuffle: bool) -> Vec<u8> {
    assert_eq!(data.len() % 512, 0);
    let band = sectors_per_band as usize * 512;
    let mut alloc: Vec<usize> = data
        .chunks(band)
        .enumerate()
        .filter(|(_, c)| c.iter().any(|&b| b != 0))
        .map(|(i, _)| i)
        .collect();
    if shuffle {
        alloc.sort_by_key(|&b| (b as u64 * 2_654_435_761) % 1_000_003);
    }
    let sectors = (data.len() / 512) as u64;
    let mut out = Vec::new();
    let mut rest = &alloc[..];
    let mut block_index = 0u32;
    loop {
        let cap = if block_index == 0 { 1008 } else { 1010 };
        let (now, later) = rest.split_at(rest.len().min(cap));
        let start = out.len();
        let mut hdr = vec![0u8; 4096];
        hdr[..4].copy_from_slice(b"sprs");
        let next = if later.is_empty() {
            0
        } else {
            (start + 4096 + cap * band) as u64
        };
        let entries_at = if block_index == 0 {
            put_be32(&mut hdr, 4, 3);
            put_be32(&mut hdr, 8, sectors_per_band);
            put_be32(&mut hdr, 12, 1);
            put_be32(&mut hdr, 16, sectors as u32);
            put_be64(&mut hdr, 0x14, next);
            put_be64(&mut hdr, 0x1C, sectors);
            0x40
        } else {
            put_be32(&mut hdr, 4, block_index - 1);
            put_be32(&mut hdr, 8, 1);
            put_be64(&mut hdr, 0x0C, next);
            0x38
        };
        for (slot, &b) in now.iter().enumerate() {
            put_be32(&mut hdr, entries_at + slot * 4, b as u32 + 1);
        }
        out.extend_from_slice(&hdr);
        for &b in now {
            let chunk = &data[b * band..((b + 1) * band).min(data.len())];
            out.extend_from_slice(chunk);
            out.resize(out.len() + band - chunk.len(), 0);
        }
        if later.is_empty() {
            break;
        }
        rest = later;
        block_index += 1;
    }
    out
}

// ------------------------------------------------------------------------- VDI --

/// The kind of VDI [`vdi`] writes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum VdiKind {
    /// Version 1.1 dynamic image, blocks stored out of order.
    Dynamic,
    /// Version 1.1 fixed image.
    Fixed,
    /// Version 1.1 dynamic image with this many `block_extra` bytes per block.
    DynamicExtra(u32),
    /// Version 0.0 dynamic image.
    Version0,
}

/// A VirtualBox VDI holding `data`. All-zero blocks of dynamic images are left
/// unallocated (alternately "free" and "zero" entries).
pub(crate) fn vdi(data: &[u8], block: u32, kind: VdiKind) -> Vec<u8> {
    let bs = block as usize;
    let blocks = data.len().div_ceil(bs);
    let extra = match kind {
        VdiKind::DynamicExtra(e) => e as usize,
        _ => 0,
    };
    let fixed = matches!(kind, VdiKind::Fixed);
    let mut hdr = vec![0u8; 512];
    let banner = b"<<< Oracle VM VirtualBox Disk Image >>>\n";
    hdr[..banner.len()].copy_from_slice(banner);
    put_le32(&mut hdr, 0x40, 0xBEDA_107F);
    let comment = b"bib-io test disk";
    let (off_blocks, off_data) = if let VdiKind::Version0 = kind {
        put_le32(&mut hdr, 0x44, 0);
        put_le32(&mut hdr, 0x48, 1);
        hdr[0x50..0x50 + comment.len()].copy_from_slice(comment);
        put_le64(&mut hdr, 0x160, data.len() as u64);
        put_le32(&mut hdr, 0x168, block);
        put_le32(&mut hdr, 0x16C, blocks as u32);
        (420usize, 420 + blocks * 4)
    } else {
        let off_data = (512 + blocks * 4).div_ceil(4096) * 4096;
        put_le32(&mut hdr, 0x44, 0x0001_0001);
        put_le32(&mut hdr, 0x48, 0x190);
        put_le32(&mut hdr, 0x4C, if fixed { 2 } else { 1 });
        hdr[0x54..0x54 + comment.len()].copy_from_slice(comment);
        put_le32(&mut hdr, 0x154, 512);
        put_le32(&mut hdr, 0x158, off_data as u32);
        put_le32(&mut hdr, 0x168, 512);
        put_le64(&mut hdr, 0x170, data.len() as u64);
        put_le32(&mut hdr, 0x178, block);
        put_le32(&mut hdr, 0x17C, extra as u32);
        put_le32(&mut hdr, 0x180, blocks as u32);
        (512, off_data)
    };
    let mut order: Vec<usize> = (0..blocks)
        .filter(|&b| {
            fixed
                || data[b * bs..((b + 1) * bs).min(data.len())]
                    .iter()
                    .any(|&x| x != 0)
        })
        .collect();
    if !fixed {
        order.reverse();
    }
    let mut map = vec![0xFFFF_FFFFu32; blocks];
    for (b, m) in map.iter_mut().enumerate() {
        if b % 2 == 1 {
            *m = 0xFFFF_FFFE;
        }
    }
    for (slot, &b) in order.iter().enumerate() {
        map[b] = slot as u32;
    }
    let allocated = order.len() as u32;
    if !matches!(kind, VdiKind::Version0) {
        put_le32(&mut hdr, 0x184, allocated);
    } else {
        put_le32(&mut hdr, 0x170, allocated);
    }
    let mut out = hdr;
    out.resize(off_blocks, 0);
    for m in &map {
        out.extend_from_slice(&m.to_le_bytes());
    }
    out.resize(off_data, 0);
    for &b in &order {
        out.extend(std::iter::repeat_n(0xEEu8, extra));
        let chunk = &data[b * bs..((b + 1) * bs).min(data.len())];
        out.extend_from_slice(chunk);
        out.resize(out.len() + bs - chunk.len(), 0);
    }
    out
}

// ------------------------------------------------------------------------- ZIP --

/// One member for [`zip`].
#[derive(Debug, Clone)]
pub(crate) struct ZipMember {
    name: String,
    data: Vec<u8>,
    deflate: bool,
}

impl ZipMember {
    pub(crate) fn stored(name: &str, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            data,
            deflate: false,
        }
    }
    pub(crate) fn deflated(name: &str, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            data,
            deflate: true,
        }
    }
}

/// A ZIP archive (optionally with ZIP64 records and extra fields, as AFF4 writers emit).
pub(crate) fn zip(members: &[ZipMember], comment: &[u8], zip64: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for m in members {
        let body = if m.deflate {
            miniz_oxide::deflate::compress_to_vec(&m.data, 6)
        } else {
            m.data.clone()
        };
        let crc = crate::checksum::crc32_ieee(&m.data);
        let method: u16 = if m.deflate { 8 } else { 0 };
        let local_off = out.len() as u64;
        let mut local = vec![0u8; 30];
        put_le32(&mut local, 0, 0x0403_4B50);
        put_le16(&mut local, 4, if zip64 { 45 } else { 20 });
        put_le16(&mut local, 8, method);
        put_le32(&mut local, 14, crc);
        put_le32(
            &mut local,
            18,
            if zip64 { u32::MAX } else { body.len() as u32 },
        );
        put_le32(
            &mut local,
            22,
            if zip64 { u32::MAX } else { m.data.len() as u32 },
        );
        put_le16(&mut local, 26, m.name.len() as u16);
        put_le16(&mut local, 28, if zip64 { 20 } else { 0 });
        local.extend_from_slice(m.name.as_bytes());
        if zip64 {
            let mut x = vec![0u8; 20];
            put_le16(&mut x, 0, 1);
            put_le16(&mut x, 2, 16);
            put_le64(&mut x, 4, m.data.len() as u64);
            put_le64(&mut x, 12, body.len() as u64);
            local.extend_from_slice(&x);
        }
        out.extend_from_slice(&local);
        out.extend_from_slice(&body);

        let mut c = vec![0u8; 46];
        put_le32(&mut c, 0, 0x0201_4B50);
        put_le16(&mut c, 4, 45);
        put_le16(&mut c, 6, if zip64 { 45 } else { 20 });
        put_le16(&mut c, 10, method);
        put_le32(&mut c, 16, crc);
        put_le32(&mut c, 20, if zip64 { u32::MAX } else { body.len() as u32 });
        put_le32(
            &mut c,
            24,
            if zip64 { u32::MAX } else { m.data.len() as u32 },
        );
        put_le16(&mut c, 28, m.name.len() as u16);
        put_le16(&mut c, 30, if zip64 { 28 } else { 0 });
        put_le32(&mut c, 42, if zip64 { u32::MAX } else { local_off as u32 });
        c.extend_from_slice(m.name.as_bytes());
        if zip64 {
            let mut x = vec![0u8; 28];
            put_le16(&mut x, 0, 1);
            put_le16(&mut x, 2, 24);
            put_le64(&mut x, 4, m.data.len() as u64);
            put_le64(&mut x, 12, body.len() as u64);
            put_le64(&mut x, 20, local_off);
            c.extend_from_slice(&x);
        }
        central.extend_from_slice(&c);
    }
    let cd_off = out.len() as u64;
    let cd_size = central.len() as u64;
    out.extend_from_slice(&central);
    let n = members.len() as u64;
    if zip64 {
        let rec_off = out.len() as u64;
        let mut r = vec![0u8; 56];
        put_le32(&mut r, 0, 0x0606_4B50);
        put_le64(&mut r, 4, 44);
        put_le16(&mut r, 12, 45);
        put_le16(&mut r, 14, 45);
        put_le64(&mut r, 24, n);
        put_le64(&mut r, 32, n);
        put_le64(&mut r, 40, cd_size);
        put_le64(&mut r, 48, cd_off);
        out.extend_from_slice(&r);
        let mut l = vec![0u8; 20];
        put_le32(&mut l, 0, 0x0706_4B50);
        put_le64(&mut l, 8, rec_off);
        put_le32(&mut l, 16, 1);
        out.extend_from_slice(&l);
    }
    let mut e = vec![0u8; 22];
    put_le32(&mut e, 0, 0x0605_4B50);
    let n16 = if zip64 { u16::MAX } else { n as u16 };
    put_le16(&mut e, 8, n16);
    put_le16(&mut e, 10, n16);
    put_le32(&mut e, 12, if zip64 { u32::MAX } else { cd_size as u32 });
    put_le32(&mut e, 16, if zip64 { u32::MAX } else { cd_off as u32 });
    put_le16(&mut e, 20, comment.len() as u16);
    out.extend_from_slice(&e);
    out.extend_from_slice(comment);
    out
}

// ------------------------------------------------------- Snappy / LZ4 encoders --

fn hash4(b: &[u8]) -> usize {
    (u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_mul(2_654_435_761) >> 20) as usize
}

/// A greedy raw Snappy block encoder exercising literals and all three copy forms.
pub(crate) fn snappy_compress(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut n = src.len();
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    fn literal(out: &mut Vec<u8>, lit: &[u8]) {
        if lit.is_empty() {
            return;
        }
        let l = lit.len() - 1;
        if l < 60 {
            out.push((l as u8) << 2);
        } else {
            let bytes = l.to_le_bytes();
            let k = if l < 1 << 8 {
                1
            } else if l < 1 << 16 {
                2
            } else if l < 1 << 24 {
                3
            } else {
                4
            };
            out.push(((59 + k) as u8) << 2);
            out.extend_from_slice(&bytes[..k]);
        }
        out.extend_from_slice(lit);
    }
    let mut table = vec![usize::MAX; 4096];
    let (mut i, mut lit) = (0usize, 0usize);
    let mut flip = false;
    while i + 4 <= src.len() {
        let h = hash4(&src[i..]);
        let cand = table[h];
        table[h] = i;
        if cand != usize::MAX && src[cand..cand + 4] == src[i..i + 4] {
            literal(&mut out, &src[lit..i]);
            let off = i - cand;
            let mut m = 4;
            while i + m < src.len() && m < 64 && src[cand + m] == src[i + m] {
                m += 1;
            }
            if m <= 11 && off < 2048 {
                out.push((((off >> 8) as u8) << 5) | (((m - 4) as u8) << 2) | 1);
                out.push(off as u8);
            } else if flip {
                out.push((((m - 1) as u8) << 2) | 3);
                out.extend_from_slice(&(off as u32).to_le_bytes());
            } else {
                out.push((((m - 1) as u8) << 2) | 2);
                out.extend_from_slice(&(off as u16).to_le_bytes());
            }
            flip = !flip;
            i += m;
            lit = i;
        } else {
            i += 1;
        }
    }
    literal(&mut out, &src[lit..]);
    out
}

/// A greedy LZ4 block encoder (offsets below 64 KiB, overlapping matches allowed).
pub(crate) fn lz4_compress(src: &[u8]) -> Vec<u8> {
    fn length(out: &mut Vec<u8>, mut n: usize) {
        while n >= 255 {
            out.push(255);
            n -= 255;
        }
        out.push(n as u8);
    }
    fn sequence(out: &mut Vec<u8>, lit: &[u8], m: Option<(usize, usize)>) {
        let ml = m.map_or(0, |(_, len)| len - 4);
        out.push(((lit.len().min(15) as u8) << 4) | ml.min(15) as u8);
        if lit.len() >= 15 {
            length(out, lit.len() - 15);
        }
        out.extend_from_slice(lit);
        if let Some((off, _)) = m {
            out.extend_from_slice(&(off as u16).to_le_bytes());
            if ml >= 15 {
                length(out, ml - 15);
            }
        }
    }
    let mut out = Vec::new();
    let mut table = vec![usize::MAX; 4096];
    let (mut i, mut lit) = (0usize, 0usize);
    let limit = src.len().saturating_sub(12);
    while i < limit {
        let h = hash4(&src[i..]);
        let cand = table[h];
        table[h] = i;
        if cand != usize::MAX && i - cand < 65536 && src[cand..cand + 4] == src[i..i + 4] {
            let mut m = 4;
            while i + m < src.len() - 5 && src[cand + m] == src[i + m] {
                m += 1;
            }
            sequence(&mut out, &src[lit..i], Some((i - cand, m)));
            i += m;
            lit = i;
        } else {
            i += 1;
        }
    }
    sequence(&mut out, &src[lit..], None);
    out
}

// ------------------------------------------------------------------------ AFF4 --

/// The volume URN [`aff4`] writes.
pub(crate) const AFF4_VOLUME: &str = "aff4://volume";

/// Chunk compression for [`aff4`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum Aff4Comp {
    Stored,
    Zlib,
    Deflate,
    Snappy,
    Lz4,
    /// LZ4 blocks prefixed with their decompressed size (`lz4.block` default).
    Lz4SizePrefixed,
    /// Declares this compression URI (chunks are stored raw).
    Custom(&'static str),
}

/// Options for [`aff4`].
#[derive(Debug, Clone)]
pub(crate) struct Aff4Opts {
    pub(crate) chunk_size: usize,
    pub(crate) chunks_per_segment: usize,
    pub(crate) compression: Aff4Comp,
    /// Store the image as an `aff4:Map` over the stream (zero chunks -> `aff4:Zero`,
    /// 0xFF chunks -> `SymbolicStreamFF`).
    pub(crate) map: bool,
    /// Pre-standard (Evimetry 2.0/2.1) vocabulary and bevy indexes.
    pub(crate) pre_standard: bool,
    pub(crate) zip64: bool,
    /// Map this chunk to `aff4:UnreadableData` (needs `map`).
    pub(crate) unreadable_chunk: Option<usize>,
    /// Leave this chunk unmapped (needs `map`; the gap default is `aff4:Zero`).
    pub(crate) gap_chunk: Option<usize>,
    /// Extra Turtle statements appended to `information.turtle`.
    pub(crate) extra_turtle: Option<String>,
    /// Point the map at a stream that is not in this volume.
    pub(crate) foreign_target: bool,
}

impl Default for Aff4Opts {
    fn default() -> Self {
        Self {
            chunk_size: 4096,
            chunks_per_segment: 8,
            compression: Aff4Comp::Snappy,
            map: false,
            pre_standard: false,
            zip64: false,
            unreadable_chunk: None,
            gap_chunk: None,
            extra_turtle: None,
            foreign_target: false,
        }
    }
}

/// An AFF4 volume holding `data` as an image, laid out as Evimetry writes it.
pub(crate) fn aff4(data: &[u8], o: &Aff4Opts) -> Vec<u8> {
    #[derive(PartialEq, Clone, Copy)]
    enum Place {
        Stream,
        Zero,
        Ff,
        Unreadable,
        Gap,
    }
    let cs = o.chunk_size;
    let chunks: Vec<&[u8]> = data.chunks(cs).collect();
    let places: Vec<Place> = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if !o.map {
                Place::Stream
            } else if o.unreadable_chunk == Some(i) {
                Place::Unreadable
            } else if o.gap_chunk == Some(i) {
                Place::Gap
            } else if c.iter().all(|&b| b == 0) {
                Place::Zero
            } else if c.iter().all(|&b| b == 0xFF) {
                Place::Ff
            } else {
                Place::Stream
            }
        })
        .collect();
    let mut stream = Vec::new();
    // (image offset, length, target offset, target id)
    let mut map: Vec<(u64, u64, u64, u32)> = Vec::new();
    for (i, (c, &p)) in chunks.iter().zip(&places).enumerate() {
        let at = (i * cs) as u64;
        let entry = match p {
            Place::Gap => None,
            Place::Stream => {
                let off = stream.len() as u64;
                stream.extend_from_slice(c);
                Some((at, c.len() as u64, off, 0))
            }
            Place::Zero => Some((at, c.len() as u64, at, 1)),
            Place::Ff => Some((at, c.len() as u64, at, 2)),
            Place::Unreadable => Some((at, c.len() as u64, at, 3)),
        };
        if let Some(e) = entry {
            match map.last_mut() {
                Some(l) if l.3 == e.3 && l.0 + l.1 == e.0 && l.2 + l.1 == e.2 => l.1 += e.1,
                _ => map.push(e),
            }
        }
    }
    // Reverse so the map member is not sorted on disk.
    map.reverse();

    let comp = |c: &[u8]| -> Vec<u8> {
        let packed = match o.compression {
            Aff4Comp::Stored | Aff4Comp::Custom(_) => return c.to_vec(),
            Aff4Comp::Zlib => miniz_oxide::deflate::compress_to_vec_zlib(c, 6),
            Aff4Comp::Deflate => miniz_oxide::deflate::compress_to_vec(c, 6),
            Aff4Comp::Snappy => snappy_compress(c),
            Aff4Comp::Lz4 => lz4_compress(c),
            Aff4Comp::Lz4SizePrefixed => {
                let mut v = (c.len() as u32).to_le_bytes().to_vec();
                v.extend(lz4_compress(c));
                v
            }
        };
        if packed.len() >= cs {
            c.to_vec()
        } else {
            packed
        }
    };
    let enc = |urn: &str| urn.replace(':', "%3A").replace('/', "%2F");
    let stream_urn = "aff4://stream";
    let mut members = vec![ZipMember::stored(
        "container.description",
        AFF4_VOLUME.as_bytes().to_vec(),
    )];
    if !o.pre_standard {
        members.push(ZipMember::stored(
            "version.txt",
            b"major=1\nminor=0\ntool=bib-io testgen\n".to_vec(),
        ));
    }
    let stream_chunks: Vec<Vec<u8>> = stream.chunks(cs).map(comp).collect();
    for (b, bevy) in stream_chunks.chunks(o.chunks_per_segment).enumerate() {
        let mut body = Vec::new();
        let mut index = Vec::new();
        for c in bevy {
            if o.pre_standard {
                body.extend_from_slice(c);
                index.extend_from_slice(&(body.len() as u32).to_le_bytes());
            } else {
                index.extend_from_slice(&(body.len() as u64).to_le_bytes());
                index.extend_from_slice(&(c.len() as u32).to_le_bytes());
                body.extend_from_slice(c);
            }
        }
        let base = format!("{}/{b:08}", enc(stream_urn));
        members.push(ZipMember::stored(&base, body));
        let index_name = if o.pre_standard {
            format!("{base}/index")
        } else {
            format!("{base}.index")
        };
        members.push(ZipMember::stored(&index_name, index));
    }
    let (ns, zero, ff) = if o.pre_standard {
        (
            "http://afflib.org/2009/aff4#",
            "http://afflib.org/2009/aff4#Zero",
            "http://afflib.org/2009/aff4#FF",
        )
    } else {
        (
            "http://aff4.org/Schema#",
            "http://aff4.org/Schema#Zero",
            "http://aff4.org/Schema#SymbolicStreamFF",
        )
    };
    if o.map {
        let mut bin = Vec::new();
        for &(a, l, t, id) in &map {
            bin.extend_from_slice(&a.to_le_bytes());
            bin.extend_from_slice(&l.to_le_bytes());
            bin.extend_from_slice(&t.to_le_bytes());
            bin.extend_from_slice(&id.to_le_bytes());
        }
        let nl = if o.pre_standard { "\r\n" } else { "\n" };
        let target0 = if o.foreign_target {
            "aff4://elsewhere"
        } else {
            stream_urn
        };
        let idx = format!("{target0}{nl}{zero}{nl}{ff}{nl}{ns}UnreadableData{nl}");
        members.push(ZipMember::stored(
            &format!("{}/map", enc("aff4://map")),
            bin,
        ));
        members.push(ZipMember::deflated(
            &format!("{}/idx", enc("aff4://map")),
            idx.into_bytes(),
        ));
    }
    let uri = match o.compression {
        Aff4Comp::Stored => "http://aff4.org/Schema#NullCompressor",
        Aff4Comp::Zlib => "https://tools.ietf.org/html/rfc1950",
        Aff4Comp::Deflate => "https://tools.ietf.org/html/rfc1951",
        Aff4Comp::Snappy => "http://code.google.com/p/snappy/",
        Aff4Comp::Lz4 | Aff4Comp::Lz4SizePrefixed => "https://code.google.com/p/lz4/",
        Aff4Comp::Custom(u) => u,
    };
    let len = data.len();
    let slen = stream.len();
    let mut t = format!(
        "@prefix :      <{AFF4_VOLUME}> .\n\
         @prefix rdf:   <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix xsd:   <http://www.w3.org/2001/XMLSchema#> .\n\
         @prefix aff4:  <{ns}> .\n\n"
    );
    if o.pre_standard {
        if o.map {
            t += &format!(
                "<aff4://map>\n        a aff4:QueryMap , aff4:map , aff4:Image ;\n        \
                 aff4:size \"{len}\"^^xsd:long ;\n        aff4:stored : .\n\n"
            );
        }
        t += &format!(
            "<{stream_urn}>\n        a aff4:stream ;\n        aff4:CompressionMethod <{uri}> ;\n        \
             aff4:chunk_size \"{cs}\"^^xsd:int ;\n        aff4:chunks_in_segment \"{}\"^^xsd:int ;\n        \
             aff4:size \"{slen}\"^^xsd:long ;\n        aff4:stored : .\n\n:       a aff4:zip_volume .\n",
            o.chunks_per_segment
        );
    } else {
        let ds = if o.map { "aff4://map" } else { stream_urn };
        t += &format!(
            "<aff4://image>\n        a aff4:ContiguousImage , aff4:DiskImage , aff4:Image ;\n        \
             aff4:dataStream <{ds}> ;\n        aff4:size \"{len}\"^^xsd:long ;\n        aff4:stored : .\n\n"
        );
        if o.map {
            t += &format!(
                "<aff4://map>\n        a aff4:Map ;\n        aff4:dependentStream <{stream_urn}> ;\n        \
                 aff4:mapGapDefaultStream aff4:Zero ;\n        aff4:size \"{len}\"^^xsd:long ;\n        \
                 aff4:stored : .\n\n"
            );
        }
        t += &format!(
            "<{stream_urn}>\n        a aff4:ImageStream ;\n        aff4:chunkSize \"{cs}\"^^xsd:int ;\n        \
             aff4:chunksInSegment \"{}\"^^xsd:int ;\n        aff4:compressionMethod <{uri}> ;\n        \
             aff4:size \"{slen}\"^^xsd:long ;\n        aff4:stored : .\n\n\
             :       a aff4:ZipVolume ;\n        aff4:contains <aff4://image> .\n",
            o.chunks_per_segment
        );
    }
    if let Some(extra) = &o.extra_turtle {
        t += extra;
    }
    members.push(ZipMember::deflated("information.turtle", t.into_bytes()));
    let mut comment = AFF4_VOLUME.as_bytes().to_vec();
    comment.push(0);
    zip(&members, &comment, o.zip64)
}
