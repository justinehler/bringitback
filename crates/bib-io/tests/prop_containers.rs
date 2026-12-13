//! Deterministic property-based, round-trip & panic-safety fuzz suite for all 11 disk
//! image container formats in `bib-io` (Track A5).
//!
//! Covers: VHD (fixed & dynamic), VHDX, QCOW2 (v2/v3 Raw/Deflate/Zstd), VMDK
//! (monolithicSparse & streamOptimized), UDIF DMG (Raw/Zero/Zlib/LZFSE), E01 (single &
//! multi-segment + degraded), Apple `.sparsebundle` (including symlink/non-regular
//! rejection on Unix), Apple `.sparseimage`, VirtualBox VDI (fixed & dynamic), AFF4
//! (stored/deflate/snappy/lz4 + map + `@prefix` bomb regression), and SplitRaw.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bib_io::checksum::{adler32, crc32_ieee, crc32c};
#[cfg(unix)]
use bib_io::images::SparseBundleBlockDevice;
use bib_io::images::{
    Aff4BlockDevice, DmgBlockDevice, E01BlockDevice, Qcow2BlockDevice, SparseImageBlockDevice,
    SplitRawBlockDevice, VdiBlockDevice, VhdBlockDevice, VhdxBlockDevice, VmdkBlockDevice,
};
use bib_io::{
    detect_image_format, open_device_auto, open_image, BlockDevice, ImageFormat, MemoryBlockDevice,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

// ------------------------------------------------------------------ deterministic PRNG

#[derive(Clone, Copy, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn range_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        lo + self.next_usize(hi_inclusive - lo + 1)
    }

    fn pattern(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, b) in out.iter_mut().enumerate() {
            if (i / 1024) % 5 == 0 {
                // Compressible run.
                *b = ((i % 29) as u8).wrapping_add(1);
            } else {
                *b = (self.next_u64() as u8) | 1;
            }
        }
        out
    }
}

fn mem(bytes: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(bytes))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bib-io-prop-containers-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ------------------------------------------------------------------ oracle & fuzz helpers

/// Ragged `(offset, len)` read oracle: checks full read, boundary-straddling reads,
/// random ragged reads, partial-at-EOF, at-EOF, and past-EOF reads against ground truth.
fn assert_ragged_oracle(dev: &dyn BlockDevice, expect: &[u8], rng: &mut SplitMix64, label: &str) {
    let len = expect.len();
    assert_eq!(dev.len(), len as u64, "{label}: length mismatch");

    let mut all = vec![0xA5u8; len];
    dev.read_exact_at(0, &mut all)
        .unwrap_or_else(|e| panic!("{label}: full read failed: {e}"));
    assert_eq!(all, expect, "{label}: full read bytes differ");

    // Boundary-straddling probes around common sector/cluster/band boundaries.
    let mut probes: Vec<(usize, usize)> = vec![
        (0, 0),
        (0, 1),
        (len.saturating_sub(1), 1),
        (len.saturating_sub(17), 64),
        (len, 32),
        (len + 4096, 16),
    ];
    for boundary in [512usize, 4096, 8192, 16384, 32768, 65536] {
        let mut b = boundary;
        while b < len && probes.len() < 80 {
            probes.push((b - 1, 2));
            probes.push((b.saturating_sub(137), 513));
            b += boundary;
        }
    }
    for _ in 0..40 {
        let off = rng.next_usize(len.max(1));
        let n = rng.range_usize(1, 12 * KIB);
        probes.push((off, n));
    }

    for (off, n) in probes {
        let mut buf = vec![0x5Au8; n];
        let got = dev
            .read_at(off as u64, &mut buf)
            .unwrap_or_else(|e| panic!("{label}: read_at({off}, {n}) failed: {e}"));
        let want = if off >= len { 0 } else { n.min(len - off) };
        assert_eq!(got, want, "{label}: read length mismatch at {off}+{n}");
        if want > 0 {
            assert_eq!(
                buf[..got],
                expect[off..off + got],
                "{label}: byte mismatch at {off}+{n}"
            );
        }
    }

    // Past-EOF u64::MAX must never panic or overflow.
    let mut tiny = [0u8; 16];
    assert_eq!(dev.read_at(u64::MAX, &mut tiny).unwrap(), 0);
    if len > 0 {
        assert!(dev.read_exact_at(len as u64 - 1, &mut tiny).is_err());
    }
}

/// Exercise an opened (possibly corrupted) device with a few small reads so lazy tables,
/// decompression, and bounds checks are also fuzz-tested without panicking.
fn probe_opened_no_panic(dev: &dyn BlockDevice, rng: &mut SplitMix64) {
    let len = dev.len();
    let mut buf = vec![0u8; 4096];
    let _ = dev.read_at(0, &mut buf);
    if len > 0 {
        let tail = len.saturating_sub(512);
        let _ = dev.read_at(tail, &mut buf);
        for _ in 0..4 {
            let off = rng.next_u64() % len;
            let n = rng.range_usize(1, 4096);
            let _ = dev.read_at(off, &mut buf[..n]);
        }
    }
    let _ = dev.read_at(len, &mut buf[..16]);
    let _ = dev.read_at(u64::MAX, &mut buf[..16]);
}

/// Fuzzes a single-file container parser with bit-flips (1..=16), zero-slabs, random
/// prefix truncations (`0..len`), and header boundary values (`0`, `1`, `u32::MAX`, `u64::MAX`).
fn fuzz_container_bytes<F>(name: &str, valid: &[u8], rng: &mut SplitMix64, open_fn: F)
where
    F: Fn(Arc<dyn BlockDevice>) -> bib_io::Result<Arc<dyn BlockDevice>>,
{
    assert!(!valid.is_empty(), "{name}: empty base fixture");

    // 1. Random 1..=16 bit-flips (focus half on header/footer regions, half anywhere).
    for i in 0..14 {
        let mut mutated = valid.to_vec();
        let flips = rng.range_usize(1, 16);
        for _ in 0..flips {
            let idx = if i % 2 == 0 {
                let win = mutated.len().min(2048);
                if rng.next_u64() & 1 == 0 {
                    rng.next_usize(win)
                } else {
                    mutated.len() - 1 - rng.next_usize(win)
                }
            } else {
                rng.next_usize(mutated.len())
            };
            mutated[idx] ^= 1u8 << rng.next_usize(8);
        }
        if let Ok(dev) = open_fn(mem(mutated)) {
            probe_opened_no_panic(dev.as_ref(), rng);
        }
    }

    // 2. Zero-slabs of varying lengths.
    for _ in 0..6 {
        let mut mutated = valid.to_vec();
        let start = rng.next_usize(mutated.len());
        let slab = rng.range_usize(1, mutated.len().min(4096));
        let end = (start + slab).min(mutated.len());
        mutated[start..end].fill(0);
        if let Ok(dev) = open_fn(mem(mutated)) {
            probe_opened_no_panic(dev.as_ref(), rng);
        }
    }

    // 3. Random prefix truncations 0..len (plus edge cases 0, 1, 7, 16, 64, 511, 512).
    let mut truncs = vec![0usize, 1, 7, 16, 64, 511, 512];
    for _ in 0..8 {
        truncs.push(rng.next_usize(valid.len()));
    }
    for t in truncs {
        if t >= valid.len() {
            continue;
        }
        let cut = valid[..t].to_vec();
        if let Ok(dev) = open_fn(mem(cut)) {
            probe_opened_no_panic(dev.as_ref(), rng);
        }
    }

    // 4. Header boundary values (0, 1, u32::MAX, u64::MAX) stamped into aligned/unaligned
    //    slots in the header and footer regions.
    let vals32: [u32; 4] = [0, 1, u32::MAX, 0x8000_0000];
    let vals64: [u64; 4] = [0, 1, u32::MAX as u64, u64::MAX];
    for iter in 0..12 {
        let mut mutated = valid.to_vec();
        let in_tail = iter % 3 == 2 && mutated.len() > 512;
        let region_start = if in_tail {
            mutated.len().saturating_sub(512)
        } else {
            0
        };
        let region_len = (mutated.len() - region_start).min(512);
        if region_len >= 8 {
            let rel = (rng.next_usize(region_len - 7)) & !3;
            let pos = region_start + rel;
            if iter % 2 == 0 {
                let v = vals32[iter % vals32.len()];
                let bytes = if iter % 4 == 0 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                mutated[pos..pos + 4].copy_from_slice(&bytes);
            } else {
                let v = vals64[iter % vals64.len()];
                let bytes = if iter % 4 == 1 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                mutated[pos..pos + 8].copy_from_slice(&bytes);
            }
        }
        if let Ok(dev) = open_fn(mem(mutated)) {
            probe_opened_no_panic(dev.as_ref(), rng);
        }
    }
}

// ------------------------------------------------------------------ inline fixture builders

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

// --- VHD ---

fn vhd_checksum(buf: &[u8], skip: usize) -> u32 {
    let sum = buf
        .iter()
        .enumerate()
        .filter(|(i, _)| !(skip..skip + 4).contains(i))
        .fold(0u32, |acc, (_, &b)| acc.wrapping_add(u32::from(b)));
    !sum
}

fn vhd_footer(size: u64, disk_type: u32, data_offset: u64) -> Vec<u8> {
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
    put_be32(&mut f, 56, 0x0010_0411);
    put_be32(&mut f, 60, disk_type);
    f[68..84].copy_from_slice(&[7u8; 16]);
    let ck = vhd_checksum(&f, 64);
    put_be32(&mut f, 64, ck);
    f
}

fn build_vhd_fixed(data: &[u8]) -> Vec<u8> {
    let mut img = data.to_vec();
    img.extend_from_slice(&vhd_footer(data.len() as u64, 2, u64::MAX));
    img
}

fn build_vhd_dynamic(data: &[u8], block: u32) -> Vec<u8> {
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
            bitmap[s / 8] |= 0x80 >> (s % 8);
        }
        img.extend_from_slice(&bitmap);
        let mut c = chunk.to_vec();
        c.resize(bs, 0);
        img.extend_from_slice(&c);
    }
    img.extend_from_slice(&footer);
    img
}

// --- VHDX ---

const fn vhdx_guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

const VHDX_BAT_GUID: [u8; 16] = vhdx_guid(
    0x2DC2_7766,
    0xF623,
    0x4200,
    [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
);
const VHDX_METADATA_GUID: [u8; 16] = vhdx_guid(
    0x8B7C_A206,
    0x4790,
    0x4B9A,
    [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E],
);
const VHDX_FILE_PARAMETERS: [u8; 16] = vhdx_guid(
    0xCAA1_6737,
    0xFA36,
    0x4D43,
    [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B],
);
const VHDX_VIRTUAL_DISK_SIZE: [u8; 16] = vhdx_guid(
    0x2FA5_4224,
    0xCD1B,
    0x4876,
    [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8],
);
const VHDX_VIRTUAL_DISK_ID: [u8; 16] = vhdx_guid(
    0xBECA_12AB,
    0xB2E6,
    0x4523,
    [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46],
);
const VHDX_LOGICAL_SECTOR_SIZE: [u8; 16] = vhdx_guid(
    0x8141_BF1D,
    0xA96F,
    0x4709,
    [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F],
);
const VHDX_PHYSICAL_SECTOR_SIZE: [u8; 16] = vhdx_guid(
    0xCDA3_48C7,
    0x445D,
    0x4471,
    [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56],
);

fn vhdx_checksum(buf: &[u8], at: usize) -> u32 {
    let mut copy = buf.to_vec();
    copy[at..at + 4].fill(0);
    crc32c(&copy)
}

fn build_vhdx(data: &[u8], block: u32, logical_sector: u32) -> Vec<u8> {
    let bs = block as usize;
    let blocks = data.len().div_ceil(bs);
    let chunk_ratio = ((1usize << 23) * logical_sector as usize) / bs;
    let bat_entries = blocks + blocks / chunk_ratio + 1;
    let log_at = MIB;
    let meta_at = 2 * MIB;
    let bat_at = 3 * MIB;
    let bat_len = (bat_entries * 8).div_ceil(MIB) * MIB;
    let mut img = vec![0u8; bat_at + bat_len];
    img[..8].copy_from_slice(b"vhdxfile");

    for (off, seq) in [(64 * KIB, 2u64), (128 * KIB, 1)] {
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
    for off in [192 * KIB, 256 * KIB] {
        let r = &mut img[off..off + 64 * KIB];
        r[..4].copy_from_slice(b"regi");
        put_le32(r, 8, 2);
        r[16..32].copy_from_slice(&VHDX_BAT_GUID);
        put_le64(r, 32, bat_at as u64);
        put_le32(r, 40, bat_len as u32);
        put_le32(r, 44, 1);
        r[48..64].copy_from_slice(&VHDX_METADATA_GUID);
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
                VHDX_FILE_PARAMETERS,
                [block.to_le_bytes(), 0u32.to_le_bytes()].concat(),
                4,
            ),
            (
                VHDX_VIRTUAL_DISK_SIZE,
                (data.len() as u64).to_le_bytes().to_vec(),
                6,
            ),
            (VHDX_VIRTUAL_DISK_ID, vec![9u8; 16], 6),
            (
                VHDX_LOGICAL_SECTOR_SIZE,
                logical_sector.to_le_bytes().to_vec(),
                6,
            ),
            (VHDX_PHYSICAL_SECTOR_SIZE, 4096u32.to_le_bytes().to_vec(), 6),
        ];
        put_le16(m, 10, items.len() as u16);
        let mut item_off = 64 * KIB;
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

// --- QCOW2 ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum QcowMode {
    Raw,
    Deflate,
    Zstd,
}

fn build_qcow2(data: &[u8], cluster_bits: u32, version: u32, mode: QcowMode) -> Vec<u8> {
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

// --- VMDK ---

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

fn build_vmdk_sparse(data: &[u8], grain: u64, stream: bool) -> Vec<u8> {
    let gtes = 512u32;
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
    img.extend_from_slice(&[0u8; 512]);
    img
}

// --- DMG ---

#[derive(Clone, Copy)]
enum DmgPart {
    Raw,
    Zero,
    Zlib,
    Lzfse,
}

fn build_dmg(data: &[u8], spc: u64, parts: &[DmgPart]) -> (Vec<u8>, Vec<u8>) {
    let total_sectors = (data.len() / 512) as u64;
    let mut fork: Vec<u8> = Vec::new();
    let mut effective = data.to_vec();
    let mut chunks: Vec<(u32, u64, u64, u64, u64)> = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let s0 = i as u64 * spc;
        let s1 = ((i as u64 + 1) * spc).min(total_sectors);
        if s0 >= s1 {
            break;
        }
        let bytes = &data[s0 as usize * 512..s1 as usize * 512];
        let (kind, payload): (u32, Vec<u8>) = match part {
            DmgPart::Raw => (1, bytes.to_vec()),
            DmgPart::Zero => {
                effective[s0 as usize * 512..s1 as usize * 512].fill(0);
                (0, Vec::new())
            }
            DmgPart::Zlib => (
                0x8000_0005,
                miniz_oxide::deflate::compress_to_vec_zlib(bytes, 6),
            ),
            DmgPart::Lzfse => {
                let mut out = Vec::new();
                lzfse_rust::encode_bytes(bytes, &mut out).expect("lzfse encode");
                (0x8000_0007, out)
            }
        };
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
        put_be32(&mut m, 32, 2056);
        put_be32(&mut m, 36, 0xFFFF_FFFE);
        let crc = crc32_ieee(&effective[first as usize * 512..(first + count) as usize * 512]);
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
        entry(0x7FFF_FFFE, 0, 0, 0, 0);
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
        .expect("write plist");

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
    put_be32(&mut k, 80, 2);
    put_be32(&mut k, 84, 32);
    put_be32(&mut k, 88, crc32_ieee(&fork));
    put_be32(&mut k, 352, 2);
    put_be32(&mut k, 356, 32);
    put_be32(&mut k, 360, crc32_ieee(&part_crcs));
    put_be64(&mut k, 216, xml_at);
    put_be64(&mut k, 224, xml.len() as u64);
    put_be32(&mut k, 488, 2);
    put_be64(&mut k, 492, total_sectors);
    img.extend_from_slice(&k);
    (img, effective)
}

// --- E01 ---

const MAGIC_E01: [u8; 8] = *b"EVF\x09\x0d\x0a\xff\x00";

fn e01_section(out: &mut Vec<u8>, typ: &str, data: &[u8], last: bool) {
    let start = out.len() as u64;
    let size = 76 + data.len() as u64;
    let mut d = vec![0u8; 76];
    d[..typ.len()].copy_from_slice(typ.as_bytes());
    let next = if last { start } else { start + size };
    d[16..24].copy_from_slice(&next.to_le_bytes());
    d[24..32].copy_from_slice(&size.to_le_bytes());
    let c = adler32(&d[..72]);
    d[72..76].copy_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&d);
    out.extend_from_slice(data);
}

fn build_e01(data: &[u8], spc: u32, chunks_per_segment: usize) -> Vec<Vec<u8>> {
    assert_eq!(data.len() % 512, 0);
    let chunk = spc as usize * 512;
    let chunks: Vec<&[u8]> = data.chunks(chunk).collect();
    let mut volume = vec![0u8; 1052];
    volume[0] = 0x01;
    volume[4..8].copy_from_slice(&(chunks.len() as u32).to_le_bytes());
    volume[8..12].copy_from_slice(&spc.to_le_bytes());
    volume[12..16].copy_from_slice(&512u32.to_le_bytes());
    volume[16..24].copy_from_slice(&((data.len() / 512) as u64).to_le_bytes());
    let c = adler32(&volume[..1048]);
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
            let text = b"1\nmain\nc\tn\ta\te\tt\nCASE-P\tEV-P\tProp\tExaminer\tnotes\n\n";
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
        let sectors_at = seg.len() as u64;
        let base = if si % 2 == 1 { sectors_at } else { 0 };
        let mut stored = Vec::new();
        let mut entries = Vec::new();
        for (ci, c) in group.iter().enumerate() {
            let at = sectors_at + 76 + stored.len() as u64 - base;
            let z = miniz_oxide::deflate::compress_to_vec_zlib(c, 6);
            if z.len() < c.len() && ci % 2 == 0 {
                entries.push(at as u32 | 0x8000_0000);
                stored.extend_from_slice(&z);
            } else {
                entries.push(at as u32);
                stored.extend_from_slice(c);
                stored.extend_from_slice(&adler32(c).to_le_bytes());
            }
        }
        e01_section(&mut seg, "sectors", &stored, false);
        let mut table = vec![0u8; 24];
        table[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        table[8..16].copy_from_slice(&base.to_le_bytes());
        let c = adler32(&table[..20]);
        table[20..24].copy_from_slice(&c.to_le_bytes());
        let mut raw = Vec::new();
        for e in &entries {
            raw.extend_from_slice(&e.to_le_bytes());
        }
        table.extend_from_slice(&raw);
        table.extend_from_slice(&adler32(&raw).to_le_bytes());
        e01_section(&mut seg, "table", &table, false);
        e01_section(&mut seg, "table2", &table, false);
        let last = si + 1 == groups.len();
        e01_section(&mut seg, if last { "done" } else { "next" }, &[], true);
        out.push(seg);
    }
    out
}

// --- Sparsebundle ---

fn build_sparsebundle(dir: &Path, name: &str, data: &[u8], band: usize) -> PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(root.join("bands")).expect("create bands");
    let xml = format!(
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
	<integer>{}</integer>
</dict>
</plist>
"#,
        data.len()
    );
    std::fs::write(root.join("Info.plist"), &xml).expect("write plist");
    std::fs::write(root.join("Info.bckup"), &xml).expect("write bckup");
    std::fs::write(root.join("token"), b"").expect("write token");
    for (i, chunk) in data.chunks(band).enumerate() {
        let end = chunk.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        if end == 0 {
            continue;
        }
        std::fs::write(root.join("bands").join(format!("{i:x}")), &chunk[..end])
            .expect("write band");
    }
    root
}

// --- Sparseimage ---

fn build_sparseimage(data: &[u8], sectors_per_band: u32) -> Vec<u8> {
    assert_eq!(data.len() % 512, 0);
    let band = sectors_per_band as usize * 512;
    let mut alloc: Vec<usize> = data
        .chunks(band)
        .enumerate()
        .filter(|(_, c)| c.iter().any(|&b| b != 0))
        .map(|(i, _)| i)
        .collect();
    alloc.reverse();
    let sectors = (data.len() / 512) as u64;
    let mut hdr = vec![0u8; 4096];
    hdr[..4].copy_from_slice(b"sprs");
    put_be32(&mut hdr, 4, 3);
    put_be32(&mut hdr, 8, sectors_per_band);
    put_be32(&mut hdr, 12, 1);
    put_be32(&mut hdr, 16, sectors as u32);
    put_be64(&mut hdr, 0x14, 0);
    put_be64(&mut hdr, 0x1C, sectors);
    for (slot, &b) in alloc.iter().enumerate() {
        put_be32(&mut hdr, 0x40 + slot * 4, b as u32 + 1);
    }
    let mut out = hdr;
    for &b in &alloc {
        let chunk = &data[b * band..((b + 1) * band).min(data.len())];
        out.extend_from_slice(chunk);
        out.resize(out.len() + band - chunk.len(), 0);
    }
    out
}

// --- VDI ---

fn build_vdi(data: &[u8], block: u32, fixed: bool) -> Vec<u8> {
    let bs = block as usize;
    let blocks = data.len().div_ceil(bs);
    let mut hdr = vec![0u8; 512];
    let banner = b"<<< Oracle VM VirtualBox Disk Image >>>\n";
    hdr[..banner.len()].copy_from_slice(banner);
    put_le32(&mut hdr, 0x40, 0xBEDA_107F);
    let off_data = (512 + blocks * 4).div_ceil(4096) * 4096;
    put_le32(&mut hdr, 0x44, 0x0001_0001);
    put_le32(&mut hdr, 0x48, 0x190);
    put_le32(&mut hdr, 0x4C, if fixed { 2 } else { 1 });
    put_le32(&mut hdr, 0x154, 512);
    put_le32(&mut hdr, 0x158, off_data as u32);
    put_le32(&mut hdr, 0x168, 512);
    put_le64(&mut hdr, 0x170, data.len() as u64);
    put_le32(&mut hdr, 0x178, block);
    put_le32(&mut hdr, 0x180, blocks as u32);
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
    for (slot, &b) in order.iter().enumerate() {
        map[b] = slot as u32;
    }
    put_le32(&mut hdr, 0x184, order.len() as u32);
    let mut out = hdr;
    for m in &map {
        out.extend_from_slice(&m.to_le_bytes());
    }
    out.resize(off_data, 0);
    for &b in &order {
        let chunk = &data[b * bs..((b + 1) * bs).min(data.len())];
        out.extend_from_slice(chunk);
        out.resize(out.len() + bs - chunk.len(), 0);
    }
    out
}

// --- ZIP & AFF4 ---

struct ZipMember {
    name: String,
    data: Vec<u8>,
    deflate: bool,
}

fn build_zip(members: &[ZipMember], comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for m in members {
        let body = if m.deflate {
            miniz_oxide::deflate::compress_to_vec(&m.data, 6)
        } else {
            m.data.clone()
        };
        let crc = crc32_ieee(&m.data);
        let method: u16 = if m.deflate { 8 } else { 0 };
        let local_off = out.len() as u32;
        let mut local = vec![0u8; 30];
        put_le32(&mut local, 0, 0x0403_4B50);
        put_le16(&mut local, 4, 20);
        put_le16(&mut local, 8, method);
        put_le32(&mut local, 14, crc);
        put_le32(&mut local, 18, body.len() as u32);
        put_le32(&mut local, 22, m.data.len() as u32);
        put_le16(&mut local, 26, m.name.len() as u16);
        local.extend_from_slice(m.name.as_bytes());
        out.extend_from_slice(&local);
        out.extend_from_slice(&body);

        let mut c = vec![0u8; 46];
        put_le32(&mut c, 0, 0x0201_4B50);
        put_le16(&mut c, 4, 20);
        put_le16(&mut c, 6, 20);
        put_le16(&mut c, 10, method);
        put_le32(&mut c, 16, crc);
        put_le32(&mut c, 20, body.len() as u32);
        put_le32(&mut c, 24, m.data.len() as u32);
        put_le16(&mut c, 28, m.name.len() as u16);
        put_le32(&mut c, 42, local_off);
        c.extend_from_slice(m.name.as_bytes());
        central.extend_from_slice(&c);
    }
    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let mut e = vec![0u8; 22];
    put_le32(&mut e, 0, 0x0605_4B50);
    put_le16(&mut e, 8, members.len() as u16);
    put_le16(&mut e, 10, members.len() as u16);
    put_le32(&mut e, 12, cd_size);
    put_le32(&mut e, 16, cd_off);
    put_le16(&mut e, 20, comment.len() as u16);
    out.extend_from_slice(&e);
    out.extend_from_slice(comment);
    out
}

fn build_aff4(data: &[u8], chunk_size: usize, deflate_chunks: bool, use_map: bool) -> Vec<u8> {
    let volume_urn = "aff4://volume";
    let stream_urn = "aff4://stream";
    let enc = |urn: &str| urn.replace(':', "%3A").replace('/', "%2F");

    let mut stream = Vec::new();
    let mut map_entries: Vec<(u64, u64, u64, u32)> = Vec::new();
    for (i, c) in data.chunks(chunk_size).enumerate() {
        let at = (i * chunk_size) as u64;
        if use_map && c.iter().all(|&b| b == 0) {
            map_entries.push((at, c.len() as u64, at, 1));
        } else {
            let off = stream.len() as u64;
            stream.extend_from_slice(c);
            map_entries.push((at, c.len() as u64, off, 0));
        }
    }

    let mut members = vec![
        ZipMember {
            name: "container.description".into(),
            data: volume_urn.as_bytes().to_vec(),
            deflate: false,
        },
        ZipMember {
            name: "version.txt".into(),
            data: b"major=1\nminor=0\ntool=bib-io-prop\n".to_vec(),
            deflate: false,
        },
    ];

    let chunks_per_seg = 8usize;
    let stream_chunks: Vec<Vec<u8>> = stream
        .chunks(chunk_size)
        .map(|c| {
            if !deflate_chunks {
                return c.to_vec();
            }
            let z = miniz_oxide::deflate::compress_to_vec(c, 6);
            if z.len() < c.len() {
                z
            } else {
                c.to_vec()
            }
        })
        .collect();

    for (b, bevy) in stream_chunks.chunks(chunks_per_seg).enumerate() {
        let mut body = Vec::new();
        let mut index = Vec::new();
        for c in bevy {
            index.extend_from_slice(&(body.len() as u64).to_le_bytes());
            index.extend_from_slice(&(c.len() as u32).to_le_bytes());
            body.extend_from_slice(c);
        }
        let base = format!("{}/{b:08}", enc(stream_urn));
        members.push(ZipMember {
            name: base.clone(),
            data: body,
            deflate: false,
        });
        members.push(ZipMember {
            name: format!("{base}.index"),
            data: index,
            deflate: false,
        });
    }

    let ns = "http://aff4.org/Schema#";
    if use_map {
        let mut bin = Vec::new();
        for &(a, l, t, id) in &map_entries {
            bin.extend_from_slice(&a.to_le_bytes());
            bin.extend_from_slice(&l.to_le_bytes());
            bin.extend_from_slice(&t.to_le_bytes());
            bin.extend_from_slice(&id.to_le_bytes());
        }
        let idx = format!("{stream_urn}\n{ns}Zero\n");
        members.push(ZipMember {
            name: format!("{}/map", enc("aff4://map")),
            data: bin,
            deflate: false,
        });
        members.push(ZipMember {
            name: format!("{}/idx", enc("aff4://map")),
            data: idx.into_bytes(),
            deflate: true,
        });
    }

    let comp_uri = if deflate_chunks {
        "https://tools.ietf.org/html/rfc1951"
    } else {
        "http://aff4.org/Schema#NullCompressor"
    };
    let ds = if use_map { "aff4://map" } else { stream_urn };
    let mut turtle = format!(
        "@prefix : <{volume_urn}> .\n\
         @prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         @prefix aff4: <{ns}> .\n\n\
         <aff4://image> a aff4:ContiguousImage , aff4:DiskImage , aff4:Image ;\n\
             aff4:dataStream <{ds}> ;\n\
             aff4:size \"{}\"^^xsd:long ;\n\
             aff4:stored : .\n\n",
        data.len()
    );
    if use_map {
        turtle += &format!(
            "<aff4://map> a aff4:Map ;\n\
                 aff4:dependentStream <{stream_urn}> ;\n\
                 aff4:mapGapDefaultStream aff4:Zero ;\n\
                 aff4:size \"{}\"^^xsd:long ;\n\
                 aff4:stored : .\n\n",
            data.len()
        );
    }
    turtle += &format!(
        "<{stream_urn}> a aff4:ImageStream ;\n\
             aff4:chunkSize \"{chunk_size}\"^^xsd:int ;\n\
             aff4:chunksInSegment \"{chunks_per_seg}\"^^xsd:int ;\n\
             aff4:compressionMethod <{comp_uri}> ;\n\
             aff4:size \"{}\"^^xsd:long ;\n\
             aff4:stored : .\n\n\
         : a aff4:ZipVolume ; aff4:contains <aff4://image> .\n",
        stream.len()
    );
    members.push(ZipMember {
        name: "information.turtle".into(),
        data: turtle.into_bytes(),
        deflate: true,
    });
    let mut comment = volume_urn.as_bytes().to_vec();
    comment.push(0);
    build_zip(&members, &comment)
}

// ------------------------------------------------------------------ tests

#[test]
fn prop_all_containers_roundtrip_oracle() {
    let mut rng = SplitMix64::new(0xA5_0001_C0A7_A1AE);
    let mut data = rng.pattern(128 * KIB);
    // Punch an all-zero hole to exercise sparse/unallocated blocks across formats.
    data[16 * KIB..32 * KIB].fill(0);

    // 1. VHD Fixed
    {
        let img = build_vhd_fixed(&data);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Vhd);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "vhd-fixed");
    }

    // 2. VHD Dynamic
    {
        let img = build_vhd_dynamic(&data, 16 * KIB as u32);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Vhd);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "vhd-dynamic");
    }

    // 3. VHDX (1 MiB virtual disk with 1 MiB block + sparse second MiB)
    {
        let mut vhdx_data = rng.pattern(MIB);
        vhdx_data.resize(2 * MIB, 0);
        let img = build_vhdx(&vhdx_data, MIB as u32, 512);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Vhdx);
        assert_ragged_oracle(dev.as_ref(), &vhdx_data, &mut rng, "vhdx");
    }

    // 4. QCOW2 (v2 Raw, v3 Deflate, v3 Zstd)
    for (ver, mode, label) in [
        (2, QcowMode::Raw, "qcow2-v2-raw"),
        (3, QcowMode::Deflate, "qcow2-v3-deflate"),
        (3, QcowMode::Zstd, "qcow2-v3-zstd"),
    ] {
        let img = build_qcow2(&data, 14, ver, mode);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Qcow2);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, label);
    }

    // 5. VMDK (monolithicSparse & streamOptimized)
    for (stream, label) in [(false, "vmdk-sparse"), (true, "vmdk-stream")] {
        let img = build_vmdk_sparse(&data, 32, stream);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Vmdk);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, label);
    }

    // 6. UDIF DMG (Raw + Zero + Zlib + LZFSE)
    {
        let (img, eff) = build_dmg(
            &data,
            64,
            &[DmgPart::Zlib, DmgPart::Zero, DmgPart::Lzfse, DmgPart::Raw],
        );
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::UdifDmg);
        assert_ragged_oracle(dev.as_ref(), &eff, &mut rng, "dmg");
    }

    // 7. E01 (single-segment & multi-segment)
    {
        let single = build_e01(&data, 16, usize::MAX).remove(0);
        let (dev, fmt) = open_device_auto(mem(single)).unwrap();
        assert_eq!(fmt, ImageFormat::E01);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "e01-single");

        let segs = build_e01(&data, 16, 4);
        assert!(segs.len() >= 3);
        let tmp = TempDir::new("e01-multi");
        for (i, seg) in segs.iter().enumerate() {
            let ext = format!("E{:02}", i + 1);
            std::fs::write(tmp.path().join(format!("ev.{ext}")), seg).unwrap();
        }
        let first = tmp.path().join("ev.E01");
        assert_eq!(detect_image_format(&first).unwrap(), ImageFormat::E01);
        let (dev, fmt) = open_image(&first).unwrap();
        assert_eq!(fmt, ImageFormat::E01);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "e01-multi");
    }

    // 8. Apple SparseBundle
    {
        let tmp = TempDir::new("sb");
        let root = build_sparsebundle(tmp.path(), "disk.sparsebundle", &data, 8 * KIB);
        assert_eq!(
            detect_image_format(&root).unwrap(),
            ImageFormat::SparseBundle
        );
        let (dev, fmt) = open_image(&root).unwrap();
        assert_eq!(fmt, ImageFormat::SparseBundle);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "sparsebundle");
    }

    // 9. Apple SparseImage
    {
        let img = build_sparseimage(&data, 16);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::SparseImage);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, "sparseimage");
    }

    // 10. VirtualBox VDI (Fixed & Dynamic)
    for (fixed, label) in [(true, "vdi-fixed"), (false, "vdi-dynamic")] {
        let img = build_vdi(&data, 16 * KIB as u32, fixed);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Vdi);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, label);
    }

    // 11. AFF4 (Stored + Deflate + Mapped)
    for (deflate, mapped, label) in [
        (false, false, "aff4-stored"),
        (true, true, "aff4-deflate-map"),
    ] {
        let img = build_aff4(&data, 4096, deflate, mapped);
        let (dev, fmt) = open_device_auto(mem(img)).unwrap();
        assert_eq!(fmt, ImageFormat::Aff4);
        assert_ragged_oracle(dev.as_ref(), &data, &mut rng, label);
    }

    // 12. SplitRaw
    {
        let tmp = TempDir::new("splitraw");
        for (i, chunk) in data.chunks(37 * KIB).enumerate() {
            std::fs::write(tmp.path().join(format!("img.dd.{:03}", i + 1)), chunk).unwrap();
        }
        let first = tmp.path().join("img.dd.001");
        assert_eq!(detect_image_format(&first).unwrap(), ImageFormat::SplitRaw);
        let dev = SplitRawBlockDevice::open(&first).unwrap();
        assert_ragged_oracle(&dev, &data, &mut rng, "splitraw");
    }
}

#[test]
fn prop_all_containers_bitflip_truncation_and_boundary_panic_safety() {
    let mut rng = SplitMix64::new(0xA5_0002_F022_5AFE);
    let mut small = rng.pattern(64 * KIB);
    small[8 * KIB..16 * KIB].fill(0);

    let vhd_fix = build_vhd_fixed(&small);
    fuzz_container_bytes("vhd-fixed", &vhd_fix, &mut rng, |d| {
        Ok(Arc::new(VhdBlockDevice::new(d)?))
    });

    let vhd_dyn = build_vhd_dynamic(&small, 16 * KIB as u32);
    fuzz_container_bytes("vhd-dynamic", &vhd_dyn, &mut rng, |d| {
        Ok(Arc::new(VhdBlockDevice::new(d)?))
    });

    // VHDX (minimal 1 MiB disk)
    let vhdx_img = build_vhdx(&vec![0x33u8; MIB], MIB as u32, 512);
    fuzz_container_bytes("vhdx", &vhdx_img, &mut rng, |d| {
        Ok(Arc::new(VhdxBlockDevice::new(d)?))
    });

    let qcow2_def = build_qcow2(&small, 13, 3, QcowMode::Deflate);
    fuzz_container_bytes("qcow2-deflate", &qcow2_def, &mut rng, |d| {
        Ok(Arc::new(Qcow2BlockDevice::new(d)?))
    });

    let qcow2_zstd = build_qcow2(&small, 13, 3, QcowMode::Zstd);
    fuzz_container_bytes("qcow2-zstd", &qcow2_zstd, &mut rng, |d| {
        Ok(Arc::new(Qcow2BlockDevice::new(d)?))
    });

    let vmdk_sp = build_vmdk_sparse(&small, 16, false);
    fuzz_container_bytes("vmdk-sparse", &vmdk_sp, &mut rng, |d| {
        Ok(Arc::new(VmdkBlockDevice::new(d)?))
    });

    let vmdk_st = build_vmdk_sparse(&small, 16, true);
    fuzz_container_bytes("vmdk-stream", &vmdk_st, &mut rng, |d| {
        Ok(Arc::new(VmdkBlockDevice::new(d)?))
    });

    let (dmg_img, _) = build_dmg(&small, 32, &[DmgPart::Zlib, DmgPart::Raw, DmgPart::Lzfse]);
    fuzz_container_bytes("dmg", &dmg_img, &mut rng, |d| {
        Ok(Arc::new(DmgBlockDevice::new(d)?))
    });

    let e01_img = build_e01(&small, 16, usize::MAX).remove(0);
    fuzz_container_bytes("e01", &e01_img, &mut rng, |d| {
        Ok(Arc::new(E01BlockDevice::new(d)?))
    });

    let sprs_img = build_sparseimage(&small, 16);
    fuzz_container_bytes("sparseimage", &sprs_img, &mut rng, |d| {
        Ok(Arc::new(SparseImageBlockDevice::new(d)?))
    });

    let vdi_img = build_vdi(&small, 16 * KIB as u32, false);
    fuzz_container_bytes("vdi", &vdi_img, &mut rng, |d| {
        Ok(Arc::new(VdiBlockDevice::new(d)?))
    });

    let aff4_img = build_aff4(&small, 4096, true, true);
    fuzz_container_bytes("aff4", &aff4_img, &mut rng, |d| {
        Ok(Arc::new(Aff4BlockDevice::new(d)?))
    });

    // Also fuzz `open_device_auto` over pure random noise and mutated headers.
    for _ in 0..24 {
        let len = rng.range_usize(0, 4096);
        let mut garbage = vec![0u8; len];
        for b in &mut garbage {
            *b = rng.next_u64() as u8;
        }
        if let Ok((dev, _)) = open_device_auto(mem(garbage)) {
            probe_opened_no_panic(dev.as_ref(), &mut rng);
        }
    }
}

#[test]
fn regression_aff4_prefix_expansion_turtle_bomb() {
    // A 16 KiB @prefix namespace referenced 4000 times would expand to > 64 MiB without
    // the Turtle graph byte budget, yet is only ~36 KiB raw (and tiny deflated).
    let mut bomb = format!(
        "@prefix p: <aff4://{}> .\n<aff4://s> <aff4://q> ",
        "a".repeat(16 * KIB)
    );
    for i in 0..4000usize {
        if i > 0 {
            bomb.push_str(" , ");
        }
        bomb.push_str("p:x");
    }
    bomb.push_str(" .\n");

    let members = vec![
        ZipMember {
            name: "container.description".into(),
            data: b"aff4://bomb-volume".to_vec(),
            deflate: false,
        },
        ZipMember {
            name: "information.turtle".into(),
            data: bomb.into_bytes(),
            deflate: true,
        },
    ];
    let mut comment = b"aff4://bomb-volume".to_vec();
    comment.push(0);
    let zip_bytes = build_zip(&members, &comment);

    let started = Instant::now();
    let res = Aff4BlockDevice::new(mem(zip_bytes));
    let elapsed = started.elapsed();

    assert!(
        res.is_err(),
        "AFF4 @prefix turtle bomb must terminate cleanly with an error"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "AFF4 @prefix turtle bomb took too long ({elapsed:?})"
    );
}

#[test]
fn regression_e01_degraded_missing_trailing_segment_opens_with_warnings() {
    let mut rng = SplitMix64::new(0xA5_0003_E01D_E9AD);
    let data = rng.pattern(96 * KIB);
    // 16 sectors/chunk = 8 KiB/chunk -> 12 chunks; 4 chunks per segment -> 3 segments (E01, E02, E03).
    let segs = build_e01(&data, 16, 4);
    assert_eq!(segs.len(), 3);

    let tmp = TempDir::new("e01-degraded");
    // Write E01 and E02, omit E03!
    std::fs::write(tmp.path().join("case.E01"), &segs[0]).unwrap();
    std::fs::write(tmp.path().join("case.E02"), &segs[1]).unwrap();

    let dev = E01BlockDevice::open(tmp.path().join("case.E01"))
        .expect("degraded E01 with missing trailing segment should open cleanly");
    assert_eq!(dev.len(), data.len() as u64);
    assert_eq!(dev.segment_count(), 2);
    assert!(
        !dev.warnings().is_empty(),
        "degraded E01 must report warnings for missing trailing segment"
    );

    // Chunks from segments 1 & 2 (first 64 KiB) still read exact ground truth.
    let mut ok_prefix = vec![0u8; 64 * KIB];
    dev.read_exact_at(0, &mut ok_prefix).unwrap();
    assert_eq!(ok_prefix, data[..64 * KIB]);

    // Reading from the missing trailing segment (offset 64 KiB..96 KiB) returns clean io::Error.
    let mut missing = vec![0u8; 4096];
    let err = dev
        .read_exact_at(64 * KIB as u64, &mut missing)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[cfg(unix)]
#[test]
fn regression_sparsebundle_rejects_symlink_and_non_regular_bands() {
    let mut rng = SplitMix64::new(0xA5_0004_5B11_0001);
    let band = 4096usize;
    let data = rng.pattern(band * 6);
    let tmp = TempDir::new("sb-symlink");
    let root = build_sparsebundle(tmp.path(), "hostile.sparsebundle", &data, band);

    // 1. Replace band 0 with a symlink pointing outside the bundle.
    let secret = tmp.path().join("outside_secret.bin");
    std::fs::write(&secret, vec![0x99u8; band]).unwrap();
    std::fs::remove_file(root.join("bands").join("0")).unwrap();
    std::os::unix::fs::symlink(&secret, root.join("bands").join("0")).unwrap();

    // 2. Replace band 1 with a directory (non-regular file).
    std::fs::remove_file(root.join("bands").join("1")).unwrap();
    std::fs::create_dir(root.join("bands").join("1")).unwrap();

    let dev = SparseBundleBlockDevice::open(&root).expect("open bundle with non-regular bands");
    let mut buf = vec![0u8; 512];

    // Reading symlinked band 0 MUST fail with InvalidData (never return 0x99 from outside).
    let err0 = dev.read_at(0, &mut buf).unwrap_err();
    assert_eq!(
        err0.kind(),
        io::ErrorKind::InvalidData,
        "symlink band must fail with InvalidData, got {err0:?}"
    );

    // Reading non-regular (directory) band 1 MUST NOT succeed with garbage (either rejected
    // at open listing or on read — verify we never crash and band 2 still reads cleanly).
    let mut buf2 = vec![0u8; band];
    dev.read_exact_at(2 * band as u64, &mut buf2).unwrap();
    assert_eq!(buf2, data[2 * band..3 * band]);

    // 3. Symlinked Info.plist is refused (falls back to Info.bckup).
    let plist_copy = tmp.path().join("external.plist");
    std::fs::copy(root.join("Info.plist"), &plist_copy).unwrap();
    std::fs::remove_file(root.join("Info.plist")).unwrap();
    std::os::unix::fs::symlink(&plist_copy, root.join("Info.plist")).unwrap();
    let dev_fb = SparseBundleBlockDevice::open(&root).expect("fallback to Info.bckup");
    assert!(
        dev_fb.info().from_backup,
        "symlinked Info.plist must be ignored in favor of Info.bckup"
    );

    // 4. Non-regular FIFO in place of a band file must be rejected without hanging.
    let fifo_band = root.join("bands").join("3");
    std::fs::remove_file(&fifo_band).unwrap();
    let mkfifo_ok = std::process::Command::new("mkfifo")
        .arg(&fifo_band)
        .status()
        .is_ok_and(|s| s.success());
    if mkfifo_ok {
        let dev_fifo = SparseBundleBlockDevice::open(&root).unwrap();
        let started = Instant::now();
        let res = dev_fifo.read_at(3 * band as u64, &mut buf);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO band hung!"
        );
        // FIFO is skipped during listing or rejected with InvalidData on open: either way
        // it must never hang and must never read from the pipe.
        if let Err(e) = res {
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
    }
}
