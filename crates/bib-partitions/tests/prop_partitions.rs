//! Deterministic property-based & fuzz test suite for `bib-partitions`.
//!
//! Uses a zero-dependency SplitMix64 PRNG and deterministic shrinking harness so every
//! failure reproduces identically across platforms and CI runs.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::sync::atomic::{AtomicUsize, Ordering};

use bib_io::{BlockDevice, MemoryBlockDevice};
use bib_partitions::apm;
use bib_partitions::gpt::{self, crc32, Guid};
use bib_partitions::mbr;
use bib_partitions::{
    discover_partitions, scan_lost_partitions, PartitionScanOptions, PartitionScheme,
    PartitionSource, RecoveredFsKind,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const SS512: usize = 512;

// ------------------------------------------------------------------ deterministic PRNG & shrinking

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

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next_usize(items.len())]
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let (chunks, rem) = buf.as_chunks_mut::<8>();
        for c in chunks {
            *c = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }
}

fn check_prop<T, G, S, P>(
    name: &str,
    base_seed: u64,
    cases: usize,
    mut gen: G,
    mut shrink: S,
    mut prop: P,
) where
    T: Clone + std::fmt::Debug,
    G: FnMut(&mut SplitMix64) -> T,
    S: FnMut(&T) -> Vec<T>,
    P: FnMut(&T) -> Result<(), String>,
{
    for case in 0..cases {
        let case_seed = base_seed ^ (case as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rng = SplitMix64::new(case_seed);
        let initial = gen(&mut rng);
        if let Err(initial_err) = prop(&initial) {
            let mut best = initial;
            let mut best_err = initial_err;
            let mut shrinks = 0usize;
            for _ in 0..64 {
                let mut improved = false;
                for cand in shrink(&best) {
                    if let Err(err) = prop(&cand) {
                        best = cand;
                        best_err = err;
                        shrinks += 1;
                        improved = true;
                        break;
                    }
                }
                if !improved {
                    break;
                }
            }
            panic!(
                "property `{name}` failed (case {case}/{cases}, seed 0x{case_seed:016x}, \
                 {shrinks} shrink step(s)):\n  minimal input: {best:?}\n  error: {best_err}"
            );
        }
    }
}

// ------------------------------------------------------------------ byte & table builders

fn put(d: &mut [u8], off: usize, b: &[u8]) {
    d[off..off + b.len()].copy_from_slice(b);
}
fn put16(d: &mut [u8], off: usize, v: u16) {
    put(d, off, &v.to_le_bytes());
}
fn put32(d: &mut [u8], off: usize, v: u32) {
    put(d, off, &v.to_le_bytes());
}
fn put64(d: &mut [u8], off: usize, v: u64) {
    put(d, off, &v.to_le_bytes());
}
fn put32be(d: &mut [u8], off: usize, v: u32) {
    put(d, off, &v.to_be_bytes());
}
fn put64be(d: &mut [u8], off: usize, v: u64) {
    put(d, off, &v.to_be_bytes());
}
fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put_mbr_entry(
    disk: &mut [u8],
    sector_off: usize,
    slot: usize,
    status: u8,
    ty: u8,
    start: u32,
    count: u32,
) {
    let o = sector_off + 446 + slot * 16;
    disk[o] = status;
    disk[o + 4] = ty;
    disk[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    disk[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
    disk[sector_off + 510] = 0x55;
    disk[sector_off + 511] = 0xAA;
}

#[derive(Clone, Debug)]
struct GptSpec {
    ty: Guid,
    first_lba: u64,
    last_lba: u64,
    name: String,
    bootable: bool,
}

/// Writes a full GPT (protective MBR, primary header+array, backup array+header) for
/// logical sector size `ss` (512 or 4096).
fn write_gpt(disk: &mut [u8], ss: usize, parts: &[GptSpec], disk_guid: [u8; 16]) {
    let sectors = (disk.len() / ss) as u64;
    let prot_sectors = (sectors - 1).min(u64::from(u32::MAX)) as u32;
    put_mbr_entry(disk, 0, 0, 0, 0xEE, 1, prot_sectors);

    let mut entries = vec![0u8; 128 * 128];
    for (i, p) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&p.ty.0);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
        let attr = if p.bootable {
            gpt::GPT_ATTR_LEGACY_BIOS_BOOTABLE
        } else {
            0
        };
        e[48..56].copy_from_slice(&attr.to_le_bytes());
        for (j, u) in p.name.encode_utf16().take(36).enumerate() {
            e[56 + j * 2..58 + j * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    let array_sectors = (entries.len() / ss) as u64;
    let first_usable = 2 + array_sectors;
    let last_usable = sectors - 1 - array_sectors - 1;

    let build_hdr = |my: u64, alt: u64, entry_lba: u64| {
        let mut h = vec![0u8; ss];
        h[0..8].copy_from_slice(gpt::GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };
    let last = sectors - 1;
    let backup_array = last - array_sectors;
    disk[ss..2 * ss].copy_from_slice(&build_hdr(1, last, 2));
    disk[2 * ss..2 * ss + entries.len()].copy_from_slice(&entries);
    let bo = backup_array as usize * ss;
    disk[bo..bo + entries.len()].copy_from_slice(&entries);
    disk[last as usize * ss..(last as usize + 1) * ss].copy_from_slice(&build_hdr(
        last,
        1,
        backup_array,
    ));
}

#[allow(clippy::too_many_arguments)]
fn write_apm_entry(
    disk: &mut [u8],
    bs: usize,
    slot: usize,
    count: u32,
    start: u32,
    len: u32,
    name: &str,
    ty: &str,
) {
    let o = slot * bs;
    if o + 92 > disk.len() {
        return;
    }
    disk[o..o + 2].copy_from_slice(b"PM");
    disk[o + 4..o + 8].copy_from_slice(&count.to_be_bytes());
    disk[o + 8..o + 12].copy_from_slice(&start.to_be_bytes());
    disk[o + 12..o + 16].copy_from_slice(&len.to_be_bytes());
    let nb = name.as_bytes();
    let nl = nb.len().min(32);
    disk[o + 16..o + 16 + nl].copy_from_slice(&nb[..nl]);
    let tb = ty.as_bytes();
    let tl = tb.len().min(32);
    disk[o + 48..o + 48 + tl].copy_from_slice(&tb[..tl]);
    disk[o + 88..o + 92].copy_from_slice(&0x3Fu32.to_be_bytes());
}

// ------------------------------------------------------------------ filesystem writers

const BITLOCKER_GUID: [u8; 16] = [
    0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0, 0x01,
];

fn write_ntfs(d: &mut [u8], p: usize, len: usize, serial: u64, label: &str) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x52, 0x90]);
    put(&mut bs, 3, b"NTFS    ");
    put16(&mut bs, 11, 512);
    bs[13] = 8;
    put64(&mut bs, 0x28, (len / 512 - 1) as u64);
    put64(&mut bs, 0x30, 4);
    put64(&mut bs, 0x38, 2);
    bs[0x40] = 0xF6;
    put64(&mut bs, 0x48, serial);
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + len - 512, &bs);
    let mft = p + 4 * 4096;
    for i in 0..4 {
        put(d, mft + i * 1024, b"FILE");
    }
    let r = mft + 3 * 1024;
    put16(d, r + 4, 0x30);
    put16(d, r + 6, 3);
    put16(d, r + 0x14, 0x38);
    put16(d, r + 0x30, 0x0007);
    put16(d, r + 510, 0x0007);
    put16(d, r + 1022, 0x0007);
    let a = r + 0x38;
    let name = utf16le(label);
    put32(d, a, 0x60);
    put32(d, a + 4, (24 + name.len()).div_ceil(8) as u32 * 8);
    put32(d, a + 16, name.len() as u32);
    put16(d, a + 20, 24);
    put(d, a + 24, &name);
    let attr_len = (24 + name.len()).div_ceil(8) * 8;
    put32(d, a + attr_len, 0xFFFF_FFFF);
}

fn write_fat32(d: &mut [u8], p: usize, len: usize, serial: u32, label: &[u8; 11]) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x58, 0x90]);
    put(&mut bs, 3, b"MSDOS5.0");
    put16(&mut bs, 11, 512);
    bs[13] = 8;
    put16(&mut bs, 14, 32);
    bs[16] = 2;
    bs[21] = 0xF8;
    put32(&mut bs, 32, (len / 512) as u32);
    put32(&mut bs, 36, 16);
    put16(&mut bs, 50, 6);
    bs[66] = 0x29;
    put32(&mut bs, 67, serial);
    put(&mut bs, 71, label);
    put(&mut bs, 82, b"FAT32   ");
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + 6 * 512, &bs);
    put(d, p + 32 * 512, &[0xF8, 0xFF, 0xFF, 0x0F]);
}

fn write_fat16(d: &mut [u8], p: usize, len: usize, serial: u32, label: &[u8; 11]) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x3C, 0x90]);
    put(&mut bs, 3, b"MSDOS5.0");
    put16(&mut bs, 11, 512);
    bs[13] = 1;
    put16(&mut bs, 14, 4);
    bs[16] = 2;
    put16(&mut bs, 17, 512);
    put16(&mut bs, 19, (len / 512) as u16);
    bs[21] = 0xF8;
    put16(&mut bs, 22, 32);
    bs[38] = 0x29;
    put32(&mut bs, 39, serial);
    put(&mut bs, 43, label);
    put(&mut bs, 54, b"FAT16   ");
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + 4 * 512, &[0xF8, 0xFF, 0xFF, 0xFF]);
}

fn write_exfat(d: &mut [u8], p: usize, len: usize, serial: u32) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x76, 0x90]);
    put(&mut bs, 3, b"EXFAT   ");
    put64(&mut bs, 64, (p / 512) as u64);
    put64(&mut bs, 72, (len / 512) as u64);
    put32(&mut bs, 80, 128);
    put32(&mut bs, 84, 8);
    put32(&mut bs, 88, 256);
    put32(&mut bs, 92, ((len / 4096).saturating_sub(64)) as u32);
    put32(&mut bs, 96, 4);
    put32(&mut bs, 100, serial);
    put16(&mut bs, 104, 0x0100);
    bs[108] = 9;
    bs[109] = 3;
    bs[110] = 1;
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + 12 * 512, &bs);
    put(
        d,
        p + 128 * 512,
        &[0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    );
}

fn write_ext4(d: &mut [u8], p: usize, len: usize, uuid: [u8; 16]) {
    let make_sb = |group: u16| {
        let mut sb = [0u8; 1024];
        put32(&mut sb, 0, 256);
        put32(&mut sb, 4, (len / 1024) as u32);
        put32(&mut sb, 20, 1);
        put32(&mut sb, 24, 0);
        put32(&mut sb, 32, 1024);
        put32(&mut sb, 40, 64);
        put16(&mut sb, 56, 0xEF53);
        put32(&mut sb, 76, 1);
        put16(&mut sb, 90, group);
        put32(&mut sb, 96, 0x40);
        put(&mut sb, 104, &uuid);
        put(&mut sb, 120, b"ext4vol");
        sb
    };
    put(d, p + 1024, &make_sb(0));
    put(d, p + (1 + 1024) * 1024, &make_sb(1));
}

fn fletcher64_sign(block: &mut [u8]) {
    const M: u64 = 0xFFFF_FFFF;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block[8..].as_chunks::<4>().0 {
        s1 = (s1 + u64::from(u32::from_le_bytes(*w))) % M;
        s2 = (s2 + s1) % M;
    }
    let c1 = M - (s1 + s2) % M;
    let c2 = M - (s1 + c1) % M;
    block[..8].copy_from_slice(&((c2 << 32) | c1).to_le_bytes());
}

fn write_apfs(d: &mut [u8], p: usize, len: usize, uuid: [u8; 16]) {
    let mut b = vec![0u8; 4096];
    put64(&mut b, 8, 1);
    put64(&mut b, 16, 5);
    put32(&mut b, 24, 0x8000_0001);
    put(&mut b, 32, b"NXSB");
    put32(&mut b, 36, 4096);
    put64(&mut b, 40, (len / 4096) as u64);
    put(&mut b, 72, &uuid);
    put32(&mut b, 104, 8);
    put32(&mut b, 108, 16);
    put64(&mut b, 112, 1);
    put64(&mut b, 120, 9);
    put32(&mut b, 136, 0);
    put32(&mut b, 140, 2);
    fletcher64_sign(&mut b);
    put(d, p, &b);
    put(d, p + 2 * 4096, &b);
}

fn write_xfs(d: &mut [u8], p: usize, len: usize, uuid: [u8; 16]) {
    let agblocks = (len / 4096 / 4) as u32;
    let mut sb = [0u8; 512];
    put(&mut sb, 0, b"XFSB");
    put32be(&mut sb, 4, 4096);
    put64be(&mut sb, 8, (len / 4096) as u64);
    put(&mut sb, 32, &uuid);
    put32be(&mut sb, 84, agblocks);
    put32be(&mut sb, 88, 4);
    put(&mut sb, 102, &512u16.to_be_bytes());
    put(&mut sb, 108, b"xfsdata");
    for ag in 0..4usize {
        let o = p + ag * agblocks as usize * 4096;
        put(d, o, &sb);
        put(d, o + 512, b"XAGF");
        put32be(d, o + 512 + 8, ag as u32);
    }
}

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn write_btrfs(d: &mut [u8], p: usize, len: usize, uuid: [u8; 16]) {
    let mut sb = vec![0u8; 4096];
    put(&mut sb, 32, &uuid);
    put64(&mut sb, 48, 65_536);
    put(&mut sb, 64, b"_BHRfS_M");
    put64(&mut sb, 112, len as u64);
    put32(&mut sb, 144, 4096);
    put64(&mut sb, 0xC9 + 8, len as u64);
    put(&mut sb, 0x12B, b"btrfsdata");
    let c = crc32c(&sb[32..]);
    put32(&mut sb, 0, c);
    put(d, p + 65_536, &sb);
}

#[allow(clippy::too_many_arguments)]
fn write_bitlocker_to_go(
    d: &mut [u8],
    p: usize,
    len: usize,
    spc: u8,
    fve_offsets: [usize; 3],
    intact_mask: u8,
    vol_guid: [u8; 16],
    label: Option<&str>,
    include_fat_media_bytes: bool,
) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x58, 0x90]);
    put(&mut bs, 3, b"MSWIN4.1");
    put16(&mut bs, 11, 512);
    bs[13] = spc;
    put16(&mut bs, 14, 32);
    bs[16] = 2;
    bs[21] = 0xF8;
    put32(&mut bs, 32, (len / 512) as u32);
    put32(&mut bs, 36, 64);
    put(&mut bs, 82, b"FAT32   ");
    put(&mut bs, 424, &BITLOCKER_GUID);
    for (i, &off) in fve_offsets.iter().enumerate() {
        put64(&mut bs, 440 + i * 8, off as u64);
    }
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    if include_fat_media_bytes {
        // Even with a valid FAT32 media byte header at sector 32, BitLocker To Go must win!
        put(d, p + 32 * 512, &[0xF8, 0xFF, 0xFF, 0x0F]);
    }

    for (i, &off) in fve_offsets.iter().enumerate() {
        if (intact_mask & (1 << i)) == 0 {
            continue;
        }
        let m = p + off;
        put(d, m, b"-FVE-FS-");
        put16(d, m + 10, 2);
        put64(d, m + 16, len as u64);
        if let Some(lbl) = label {
            let desc = utf16le(lbl);
            let entry_len = 8 + desc.len();
            put32(d, m + 64, (48 + entry_len) as u32);
            put32(d, m + 68, 1);
            put32(d, m + 72, 48);
            put(d, m + 80, &vol_guid);
            let e = m + 64 + 48;
            put16(d, e, entry_len as u16);
            put16(d, e + 2, 0x0007);
            put16(d, e + 4, 0x0002);
            put16(d, e + 6, 1);
            put(d, e + 8, &desc);
        } else {
            put32(d, m + 64, 48);
            put(d, m + 80, &vol_guid);
        }
    }
}

// ------------------------------------------------------------------ Property 1: MBR vs stale backup GPT & 4Kn sector geometry

#[derive(Clone, Debug)]
enum LayoutScenario {
    RealMbrBeatsStaleBackupGpt {
        gpt_ss: usize,
        mbr_parts: Vec<(u8, u32, u32)>,
        gpt_parts: Vec<(u64, u64)>,
    },
    ProtectiveMbrUsesBackupGpt {
        gpt_ss: usize,
        gpt_parts: Vec<(u64, u64)>,
    },
    ValidPrimaryAndBackupGpt {
        gpt_ss: usize,
        native_4k: bool,
        gpt_parts: Vec<(u64, u64)>,
    },
    Mbr4Kn {
        native_4k_device: bool,
        mbr_parts: Vec<(u8, u32, u32)>,
        sig_kind: usize,
    },
    Mbr512WithSignatures {
        mbr_parts: Vec<(u8, u32, u32)>,
    },
}

#[derive(Clone, Debug)]
struct MbrGpt4kCase {
    disk_mib: usize,
    scenario: LayoutScenario,
    seed: u64,
}

fn gen_non_overlapping_ranges(
    rng: &mut SplitMix64,
    first: u64,
    last_excl: u64,
    min_len: u64,
    max_count: usize,
) -> Vec<(u64, u64)> {
    let count = rng.range_usize(1, max_count);
    let avail = last_excl.saturating_sub(first);
    let slot = avail / count as u64;
    if slot < min_len {
        return vec![(first, avail.min(min_len))];
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let lo = first + i as u64 * slot;
        let max_gap = (slot - min_len).min(64);
        let gap = if max_gap > 0 {
            rng.range_u64(0, max_gap)
        } else {
            0
        };
        let start = lo + gap;
        let max_len = (lo + slot) - start;
        let len = rng.range_u64(min_len, max_len);
        out.push((start, len));
    }
    out
}

fn stamp_volume_sig(disk: &mut [u8], off: usize, sig_kind: usize) {
    match sig_kind % 4 {
        0 => {
            put(disk, off + 3, b"NTFS    ");
        }
        1 => {
            put(disk, off + 3, b"EXFAT   ");
        }
        2 => {
            put(disk, off + 1080, &[0x53, 0xEF]);
        }
        _ => {
            put(disk, off, b"XFSB");
        }
    }
}

#[test]
fn prop_mbr_vs_stale_backup_gpt_and_4kn_geometry() {
    check_prop(
        "mbr_vs_stale_backup_gpt_and_4kn_geometry",
        0x4D42_5247_5054_344B,
        96,
        |rng| {
            let disk_mib = rng.range_usize(4, 10);
            let disk_bytes = disk_mib * MIB;
            let scenario = match rng.next_usize(5) {
                0 => {
                    let gpt_ss = *rng.choose(&[512usize, 4096]);
                    let sectors = (disk_bytes / gpt_ss) as u64;
                    let first = if gpt_ss == 512 { 40 } else { 8 };
                    let last_excl = sectors - if gpt_ss == 512 { 40 } else { 8 };
                    let gpt_parts = gen_non_overlapping_ranges(rng, first, last_excl, 16, 4);
                    let mbr_sectors = (disk_bytes / SS512) as u64;
                    let mbr_ranges =
                        gen_non_overlapping_ranges(rng, 2048, mbr_sectors - 128, 64, 3);
                    let mbr_parts = mbr_ranges
                        .into_iter()
                        .map(|(s, l)| (*rng.choose(&[0x07u8, 0x0C, 0x83]), s as u32, l as u32))
                        .collect();
                    LayoutScenario::RealMbrBeatsStaleBackupGpt {
                        gpt_ss,
                        mbr_parts,
                        gpt_parts,
                    }
                }
                1 => {
                    let gpt_ss = *rng.choose(&[512usize, 4096]);
                    let sectors = (disk_bytes / gpt_ss) as u64;
                    let first = if gpt_ss == 512 { 40 } else { 8 };
                    let last_excl = sectors - if gpt_ss == 512 { 40 } else { 8 };
                    let gpt_parts = gen_non_overlapping_ranges(rng, first, last_excl, 16, 4);
                    LayoutScenario::ProtectiveMbrUsesBackupGpt { gpt_ss, gpt_parts }
                }
                2 => {
                    let gpt_ss = *rng.choose(&[512usize, 4096]);
                    let native_4k = gpt_ss == 4096 && rng.bool();
                    let sectors = (disk_bytes / gpt_ss) as u64;
                    let first = if gpt_ss == 512 { 40 } else { 8 };
                    let last_excl = sectors - if gpt_ss == 512 { 40 } else { 8 };
                    let gpt_parts = gen_non_overlapping_ranges(rng, first, last_excl, 16, 4);
                    LayoutScenario::ValidPrimaryAndBackupGpt {
                        gpt_ss,
                        native_4k,
                        gpt_parts,
                    }
                }
                3 => {
                    let native_4k_device = rng.bool();
                    let sectors_4k = (disk_bytes / 4096) as u64;
                    let ranges = gen_non_overlapping_ranges(rng, 64, sectors_4k - 16, 16, 3);
                    let mbr_parts = ranges
                        .into_iter()
                        .map(|(s, l)| (*rng.choose(&[0x07u8, 0x83, 0x0C]), s as u32, l as u32))
                        .collect();
                    LayoutScenario::Mbr4Kn {
                        native_4k_device,
                        mbr_parts,
                        sig_kind: rng.next_usize(4),
                    }
                }
                _ => {
                    let sectors_512 = (disk_bytes / SS512) as u64;
                    let ranges = gen_non_overlapping_ranges(rng, 2048, sectors_512 - 128, 64, 3);
                    let mbr_parts = ranges
                        .into_iter()
                        .map(|(s, l)| (*rng.choose(&[0x07u8, 0x83]), s as u32, l as u32))
                        .collect();
                    LayoutScenario::Mbr512WithSignatures { mbr_parts }
                }
            };
            MbrGpt4kCase {
                disk_mib,
                scenario,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.disk_mib > 4 {
                let mut s = c.clone();
                s.disk_mib = 4;
                match &mut s.scenario {
                    LayoutScenario::RealMbrBeatsStaleBackupGpt {
                        mbr_parts,
                        gpt_parts,
                        ..
                    } => {
                        mbr_parts.truncate(1);
                        gpt_parts.truncate(1);
                    }
                    LayoutScenario::Mbr4Kn { mbr_parts, .. }
                    | LayoutScenario::Mbr512WithSignatures { mbr_parts } => {
                        mbr_parts.truncate(1);
                    }
                    LayoutScenario::ProtectiveMbrUsesBackupGpt { gpt_parts, .. }
                    | LayoutScenario::ValidPrimaryAndBackupGpt { gpt_parts, .. } => {
                        gpt_parts.truncate(1);
                    }
                }
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut disk = vec![0u8; c.disk_mib * MIB];
            let mut guid_bytes = [0u8; 16];
            SplitMix64::new(c.seed).fill_bytes(&mut guid_bytes);

            match &c.scenario {
                LayoutScenario::RealMbrBeatsStaleBackupGpt {
                    gpt_ss,
                    mbr_parts,
                    gpt_parts,
                } => {
                    let specs: Vec<GptSpec> = gpt_parts
                        .iter()
                        .enumerate()
                        .map(|(i, &(s, l))| GptSpec {
                            ty: gpt::LINUX_FILESYSTEM_GUID,
                            first_lba: s,
                            last_lba: s + l - 1,
                            name: format!("OldGpt{i}"),
                            bootable: false,
                        })
                        .collect();
                    write_gpt(&mut disk, *gpt_ss, &specs, guid_bytes);
                    // Repartition as MBR: wipe sector 0 and primary GPT header, leaving stale backup GPT.
                    disk[..2 * (*gpt_ss)].fill(0);
                    for (slot, &(ty, start, count)) in mbr_parts.iter().enumerate() {
                        put_mbr_entry(
                            &mut disk,
                            0,
                            slot,
                            if slot == 0 { 0x80 } else { 0 },
                            ty,
                            start,
                            count,
                        );
                    }
                    let dev = MemoryBlockDevice::new(disk);
                    let t = discover_partitions(&dev)
                        .map_err(|e| format!("discover_partitions failed: {e}"))?;
                    if t.scheme != PartitionScheme::Mbr {
                        return Err(format!(
                            "real MBR lost to stale backup GPT: scheme={:?}, warnings={:?}",
                            t.scheme, t.warnings
                        ));
                    }
                    if t.partitions.len() != mbr_parts.len() {
                        return Err(format!(
                            "MBR partition count {} != {}",
                            t.partitions.len(),
                            mbr_parts.len()
                        ));
                    }
                    if !t.warnings.iter().any(|w| w.contains("backup GPT")) {
                        return Err(format!(
                            "missing stale backup GPT warning: {:?}",
                            t.warnings
                        ));
                    }
                    for (got, &(_, start, count)) in t.partitions.iter().zip(mbr_parts) {
                        if got.offset_bytes != u64::from(start) * 512
                            || got.len_bytes != u64::from(count) * 512
                        {
                            return Err(format!("MBR partition mismatch: {got:?}"));
                        }
                    }
                }
                LayoutScenario::ProtectiveMbrUsesBackupGpt { gpt_ss, gpt_parts } => {
                    let specs: Vec<GptSpec> = gpt_parts
                        .iter()
                        .enumerate()
                        .map(|(i, &(s, l))| GptSpec {
                            ty: gpt::APFS_PARTITION_TYPE_GUID,
                            first_lba: s,
                            last_lba: s + l - 1,
                            name: format!("Bak{i}"),
                            bootable: false,
                        })
                        .collect();
                    write_gpt(&mut disk, *gpt_ss, &specs, guid_bytes);
                    // Destroy primary GPT header only; keep protective MBR.
                    disk[*gpt_ss..2 * (*gpt_ss)].fill(0);
                    let dev = MemoryBlockDevice::new(disk);
                    let t = discover_partitions(&dev)
                        .map_err(|e| format!("discover_partitions failed: {e}"))?;
                    if t.scheme != PartitionScheme::Gpt || t.sector_size != *gpt_ss as u32 {
                        return Err(format!(
                            "protective MBR + backup GPT failed: {:?} ss={}",
                            t.scheme, t.sector_size
                        ));
                    }
                    if t.partitions.len() != gpt_parts.len()
                        || !t
                            .partitions
                            .iter()
                            .all(|p| p.source == PartitionSource::Backup)
                    {
                        return Err(format!("backup GPT partitions wrong: {:?}", t.partitions));
                    }
                }
                LayoutScenario::ValidPrimaryAndBackupGpt {
                    gpt_ss,
                    native_4k,
                    gpt_parts,
                } => {
                    let specs: Vec<GptSpec> = gpt_parts
                        .iter()
                        .enumerate()
                        .map(|(i, &(s, l))| GptSpec {
                            ty: gpt::MICROSOFT_BASIC_DATA_GUID,
                            first_lba: s,
                            last_lba: s + l - 1,
                            name: format!("Pri{i}"),
                            bootable: i == 0,
                        })
                        .collect();
                    write_gpt(&mut disk, *gpt_ss, &specs, guid_bytes);
                    let dev = if *native_4k {
                        MemoryBlockDevice::with_block_size(disk, 4096)
                    } else {
                        MemoryBlockDevice::new(disk)
                    };
                    let t = discover_partitions(&dev)
                        .map_err(|e| format!("discover_partitions failed: {e}"))?;
                    if t.scheme != PartitionScheme::Gpt || t.sector_size != *gpt_ss as u32 {
                        return Err(format!("GPT mismatch: {:?} ss={}", t.scheme, t.sector_size));
                    }
                    if t.partitions.len() != gpt_parts.len()
                        || !t
                            .partitions
                            .iter()
                            .all(|p| p.source == PartitionSource::Primary)
                    {
                        return Err(format!("primary GPT partitions wrong: {:?}", t.partitions));
                    }
                }
                LayoutScenario::Mbr4Kn {
                    native_4k_device,
                    mbr_parts,
                    sig_kind,
                } => {
                    for (slot, &(ty, start, count)) in mbr_parts.iter().enumerate() {
                        put_mbr_entry(&mut disk, 0, slot, 0, ty, start, count);
                        if !*native_4k_device {
                            // 4Kn disk imaged through 512-byte device: real signatures sit at start * 4096.
                            stamp_volume_sig(&mut disk, start as usize * 4096, sig_kind + slot);
                        }
                    }
                    let dev = if *native_4k_device {
                        MemoryBlockDevice::with_block_size(disk, 4096)
                    } else {
                        MemoryBlockDevice::new(disk)
                    };
                    let t = discover_partitions(&dev)
                        .map_err(|e| format!("4Kn MBR discover failed: {e}"))?;
                    if t.scheme != PartitionScheme::Mbr || t.sector_size != 4096 {
                        return Err(format!(
                            "4Kn MBR expected sector_size=4096, got scheme={:?} ss={} warnings={:?}",
                            t.scheme, t.sector_size, t.warnings
                        ));
                    }
                    for (got, &(_, start, count)) in t.partitions.iter().zip(mbr_parts) {
                        if got.offset_bytes != u64::from(start) * 4096
                            || got.len_bytes != u64::from(count) * 4096
                        {
                            return Err(format!("4Kn MBR offsets mismatch: {got:?}"));
                        }
                    }
                }
                LayoutScenario::Mbr512WithSignatures { mbr_parts } => {
                    for (slot, &(ty, start, count)) in mbr_parts.iter().enumerate() {
                        put_mbr_entry(&mut disk, 0, slot, 0, ty, start, count);
                        stamp_volume_sig(&mut disk, start as usize * 512, slot);
                    }
                    let dev = MemoryBlockDevice::new(disk);
                    let t = discover_partitions(&dev)
                        .map_err(|e| format!("512B MBR discover failed: {e}"))?;
                    if t.scheme != PartitionScheme::Mbr || t.sector_size != 512 {
                        return Err(format!("expected 512B MBR, got ss={}", t.sector_size));
                    }
                    for (got, &(_, start, count)) in t.partitions.iter().zip(mbr_parts) {
                        if got.offset_bytes != u64::from(start) * 512
                            || got.len_bytes != u64::from(count) * 512
                        {
                            return Err(format!("512B MBR offsets mismatch: {got:?}"));
                        }
                    }
                }
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 2: Backup GPT at alternate_lba (cloned/resized disks)

#[derive(Clone, Debug)]
struct ResizedGptCase {
    ss: usize,
    orig_mib: usize,
    extra_mib: usize,
    extra_odd_sectors: usize,
    parts: Vec<(u64, u64)>,
    damage_offset: usize,
    seed: u64,
}

#[test]
fn prop_backup_gpt_discovered_at_alternate_lba_on_resized_disk() {
    check_prop(
        "backup_gpt_at_alternate_lba",
        0x414C_544C_4241_4750,
        64,
        |rng| {
            let ss = *rng.choose(&[512usize, 4096]);
            let orig_mib = rng.range_usize(2, 5);
            let extra_mib = rng.range_usize(1, 5);
            let extra_odd_sectors = rng.range_usize(0, 63);
            let orig_sectors = (orig_mib * MIB / ss) as u64;
            let first = if ss == 512 { 40 } else { 8 };
            let last_excl = orig_sectors - if ss == 512 { 40 } else { 8 };
            let parts = gen_non_overlapping_ranges(rng, first, last_excl, 16, 5);
            let damage_offset = rng.next_usize(128 * 128);
            ResizedGptCase {
                ss,
                orig_mib,
                extra_mib,
                extra_odd_sectors,
                parts,
                damage_offset,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.parts.len() > 1 {
                let mut s = c.clone();
                s.parts.truncate(1);
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let orig_bytes = c.orig_mib * MIB;
            let orig_last_lba = (orig_bytes / c.ss) as u64 - 1;
            let mut disk = vec![0u8; orig_bytes];
            let mut guid_bytes = [0u8; 16];
            SplitMix64::new(c.seed).fill_bytes(&mut guid_bytes);

            let specs: Vec<GptSpec> = c
                .parts
                .iter()
                .enumerate()
                .map(|(i, &(s, l))| GptSpec {
                    ty: if i % 2 == 0 {
                        gpt::APFS_PARTITION_TYPE_GUID
                    } else {
                        gpt::LINUX_FILESYSTEM_GUID
                    },
                    first_lba: s,
                    last_lba: s + l - 1,
                    name: format!("Cloned{i}"),
                    bootable: i == 0,
                })
                .collect();
            write_gpt(&mut disk, c.ss, &specs, guid_bytes);

            // Resize onto a larger disk: backup GPT stays at orig_last_lba < new_last_lba.
            let new_bytes = orig_bytes + c.extra_mib * MIB + c.extra_odd_sectors * c.ss;
            disk.resize(new_bytes, 0);

            // Damage primary partition entry array so primary entries CRC fails while primary
            // header at LBA 1 still points alternate_lba -> orig_last_lba.
            disk[2 * c.ss + c.damage_offset] ^= 0xFF;

            let dev = MemoryBlockDevice::new(disk);
            let g = gpt::read_gpt(&dev)
                .map_err(|e| format!("read_gpt failed: {e}"))?
                .ok_or_else(|| "read_gpt returned None".to_string())?;
            if !g.from_backup || !g.entries_crc_valid {
                return Err(format!(
                    "expected valid backup GPT, got from_backup={} crc={}",
                    g.from_backup, g.entries_crc_valid
                ));
            }
            if g.header.my_lba != orig_last_lba {
                return Err(format!(
                    "backup header my_lba {} != orig_last_lba {}",
                    g.header.my_lba, orig_last_lba
                ));
            }
            if g.sector_size != c.ss as u32 {
                return Err(format!("sector_size {} != {}", g.sector_size, c.ss));
            }

            let t = discover_partitions(&dev)
                .map_err(|e| format!("discover_partitions failed: {e}"))?;
            if t.scheme != PartitionScheme::Gpt || t.partitions.len() != specs.len() {
                return Err(format!(
                    "discover mismatch: scheme={:?} count={}",
                    t.scheme,
                    t.partitions.len()
                ));
            }
            for (got, want) in t.partitions.iter().zip(&specs) {
                if got.source != PartitionSource::Backup
                    || got.offset_bytes != want.first_lba * c.ss as u64
                    || got.len_bytes != (want.last_lba - want.first_lba + 1) * c.ss as u64
                    || got.name.as_deref() != Some(want.name.as_str())
                {
                    return Err(format!("partition mismatch: got={got:?} want={want:?}"));
                }
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 3: APM false-positive immunity

#[derive(Clone, Debug)]
enum StrayPmVariant {
    RawRandomAfterPm,
    WrongFirstType {
        ty: String,
        count: u32,
        start: u32,
        len: u32,
    },
    OutOfRangeMapCount {
        count: u32,
    },
    TruncatedMapEntries {
        declared: u32,
        written: u32,
    },
    EntryBeyondDeviceEnd,
    EntryStartsAtZero,
    BogusErHeader {
        bad_bs: u16,
    },
}

#[derive(Clone, Debug)]
struct ApmImmunityCase {
    disk_mib: usize,
    mbr_parts: Vec<(u8, u32, u32)>,
    variant: StrayPmVariant,
    seed: u64,
}

#[test]
fn prop_apm_false_positive_immunity_never_shadows_mbr() {
    check_prop(
        "apm_false_positive_immunity",
        0x4150_4D46_414C_5345,
        96,
        |rng| {
            let disk_mib = rng.range_usize(2, 6);
            let sectors = (disk_mib * MIB / SS512) as u64;
            let ranges = gen_non_overlapping_ranges(rng, 2048, sectors - 128, 64, 4);
            let mbr_parts: Vec<(u8, u32, u32)> = ranges
                .into_iter()
                .map(|(s, l)| (*rng.choose(&[0x07u8, 0x0C, 0x83, 0x82]), s as u32, l as u32))
                .collect();

            let variant = match rng.next_usize(7) {
                0 => StrayPmVariant::RawRandomAfterPm,
                1 => {
                    let bad_types = ["Apple_HFS", "garbage", "", "Linux", "Apple_Free"];
                    StrayPmVariant::WrongFirstType {
                        ty: (*rng.choose(&bad_types)).to_string(),
                        count: rng.range_u64(1, 8) as u32,
                        start: rng.range_u64(1, 200) as u32,
                        len: rng.range_u64(1, 200) as u32,
                    }
                }
                2 => StrayPmVariant::OutOfRangeMapCount {
                    count: *rng.choose(&[0u32, 257, 1000, 0x4000_0000, u32::MAX]),
                },
                3 => {
                    let declared = rng.range_u64(2, 8) as u32;
                    let written = rng.range_u64(1, u64::from(declared - 1)) as u32;
                    StrayPmVariant::TruncatedMapEntries { declared, written }
                }
                4 => StrayPmVariant::EntryBeyondDeviceEnd,
                5 => StrayPmVariant::EntryStartsAtZero,
                _ => StrayPmVariant::BogusErHeader {
                    bad_bs: *rng.choose(&[0u16, 128, 256, 513, 1500, 8192, u16::MAX]),
                },
            };

            ApmImmunityCase {
                disk_mib,
                mbr_parts,
                variant,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.mbr_parts.len() > 1 {
                let mut s = c.clone();
                s.mbr_parts.truncate(1);
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut disk = vec![0u8; c.disk_mib * MIB];
            let mut rng = SplitMix64::new(c.seed);
            for (slot, &(ty, start, count)) in c.mbr_parts.iter().enumerate() {
                put_mbr_entry(
                    &mut disk,
                    0,
                    slot,
                    if slot == 0 { 0x80 } else { 0 },
                    ty,
                    start,
                    count,
                );
            }
            let dev_blocks = (disk.len() / SS512) as u32;

            match &c.variant {
                StrayPmVariant::RawRandomAfterPm => {
                    rng.fill_bytes(&mut disk[512..1024]);
                    disk[512..514].copy_from_slice(b"PM");
                }
                StrayPmVariant::WrongFirstType {
                    ty,
                    count,
                    start,
                    len,
                } => {
                    write_apm_entry(&mut disk, SS512, 1, *count, *start, *len, "NotMap", ty);
                }
                StrayPmVariant::OutOfRangeMapCount { count } => {
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        1,
                        *count,
                        1,
                        63,
                        "Apple",
                        "Apple_partition_map",
                    );
                }
                StrayPmVariant::TruncatedMapEntries { declared, written } => {
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        1,
                        *declared,
                        1,
                        63,
                        "Apple",
                        "Apple_partition_map",
                    );
                    for slot in 2..=*written as usize {
                        write_apm_entry(
                            &mut disk,
                            SS512,
                            slot,
                            *declared,
                            64 + slot as u32 * 100,
                            50,
                            "Part",
                            "Apple_HFS",
                        );
                    }
                }
                StrayPmVariant::EntryBeyondDeviceEnd => {
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        1,
                        2,
                        1,
                        63,
                        "Apple",
                        "Apple_partition_map",
                    );
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        2,
                        2,
                        64,
                        dev_blocks + 500,
                        "Oversized",
                        "Apple_HFS",
                    );
                }
                StrayPmVariant::EntryStartsAtZero => {
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        1,
                        2,
                        1,
                        63,
                        "Apple",
                        "Apple_partition_map",
                    );
                    write_apm_entry(&mut disk, SS512, 2, 2, 0, 100, "ZeroStart", "Apple_HFS");
                }
                StrayPmVariant::BogusErHeader { bad_bs } => {
                    disk[0..2].copy_from_slice(b"ER");
                    disk[2..4].copy_from_slice(&bad_bs.to_be_bytes());
                    disk[512..514].copy_from_slice(b"PM");
                }
            }

            let dev = MemoryBlockDevice::new(disk);
            if let Some(false_apm) =
                apm::read_apm(&dev).map_err(|e| format!("read_apm err: {e}"))?
            {
                return Err(format!("false-positive APM accepted: {false_apm:?}"));
            }
            let t = discover_partitions(&dev)
                .map_err(|e| format!("discover_partitions failed: {e}"))?;
            if t.scheme != PartitionScheme::Mbr {
                return Err(format!(
                    "real MBR shadowed by {:?} (warnings: {:?})",
                    t.scheme, t.warnings
                ));
            }
            if t.partitions.len() != c.mbr_parts.len() {
                return Err(format!(
                    "expected {} MBR partitions, got {}",
                    c.mbr_parts.len(),
                    t.partitions.len()
                ));
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 4: BitLocker To Go vs FAT32 discrimination

#[derive(Clone, Debug)]
struct BitLockerToGoCase {
    disk_mib: usize,
    bl_offset: usize,
    bl_len: usize,
    spc: u8,
    fve_offsets: [usize; 3],
    intact_mask: u8,
    label: Option<String>,
    include_fat_media: bool,
    also_real_fat32_at: Option<(usize, usize)>,
    run_deep: bool,
    seed: u64,
}

#[test]
fn prop_bitlocker_to_go_vs_fat32_discrimination() {
    check_prop(
        "bitlocker_to_go_vs_fat32",
        0x424C_5447_4641_5433,
        64,
        |rng| {
            let run_deep = rng.next_usize(4) == 0;
            let also_fat = rng.bool();
            let disk_mib = if also_fat { 10 } else { rng.range_usize(6, 9) };
            let bl_start_mib = rng.range_usize(1, 2);
            // In deep mode also test non-MiB sector-aligned starts.
            let sub_offset = if run_deep && rng.bool() {
                rng.range_usize(1, 15) * 4096
            } else {
                0
            };
            let bl_offset = bl_start_mib * MIB + sub_offset;
            let bl_len = rng.range_usize(3, 4) * MIB;
            let spc = *rng.choose(&[1u8, 2, 4, 8]);
            // Place 3 distinct FVE metadata blocks inside [64 KiB .. bl_len - 128 KiB].
            let o0 = rng.range_usize(2, 12) * 64 * KIB;
            let o1 = MIB + rng.range_usize(1, 10) * 64 * KIB;
            let o2 = 2 * MIB + rng.range_usize(1, 10) * 64 * KIB;
            let intact_mask = rng.range_usize(1, 7) as u8; // 1..=3 intact blocks
            let label = if rng.bool() {
                Some(format!("ToGoVol{}", rng.next_usize(999)))
            } else {
                None
            };
            let also_real_fat32_at = if also_fat {
                Some((7 * MIB, 2 * MIB))
            } else {
                None
            };
            BitLockerToGoCase {
                disk_mib,
                bl_offset,
                bl_len,
                spc,
                fve_offsets: [o0, o1, o2],
                intact_mask,
                label,
                include_fat_media: rng.bool(),
                also_real_fat32_at,
                run_deep,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.also_real_fat32_at.is_some() {
                let mut s = c.clone();
                s.also_real_fat32_at = None;
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut disk = vec![0u8; c.disk_mib * MIB];
            let mut guid = [0u8; 16];
            SplitMix64::new(c.seed).fill_bytes(&mut guid);
            if guid.iter().all(|&b| b == 0) {
                guid[0] = 1;
            }
            write_bitlocker_to_go(
                &mut disk,
                c.bl_offset,
                c.bl_len,
                c.spc,
                c.fve_offsets,
                c.intact_mask,
                guid,
                c.label.as_deref(),
                c.include_fat_media,
            );
            if let Some((foff, flen)) = c.also_real_fat32_at {
                write_fat32(&mut disk, foff, flen, 0xCAFE_BABE, b"REALFAT32  ");
            }

            let dev = MemoryBlockDevice::new(disk);
            let opts = if c.run_deep {
                PartitionScanOptions::deep(4096)
            } else {
                PartitionScanOptions::default()
            };
            let scan = scan_lost_partitions(&dev, &opts, |_| {})
                .map_err(|e| format!("scan failed: {e}"))?;

            let at_bl: Vec<_> = scan
                .partitions
                .iter()
                .filter(|p| p.offset_bytes == c.bl_offset as u64)
                .collect();
            if at_bl.len() != 1 {
                return Err(format!(
                    "expected 1 partition at BitLocker To Go offset {}, got {at_bl:#?}",
                    c.bl_offset
                ));
            }
            let hit = at_bl[0];
            if hit.kind != RecoveredFsKind::BitLocker {
                return Err(format!(
                    "BitLocker To Go misclassified as {:?} (expected BitLocker)",
                    hit.kind
                ));
            }
            if hit.len_bytes != c.bl_len as u64 {
                return Err(format!(
                    "BitLocker To Go len {} != {}",
                    hit.len_bytes, c.bl_len
                ));
            }
            if !hit.evidence.iter().any(|e| e.contains("To Go")) {
                return Err(format!("missing To Go evidence: {:?}", hit.evidence));
            }
            if let Some(ref expected_lbl) = c.label {
                if hit.label.as_deref() != Some(expected_lbl.as_str()) {
                    return Err(format!(
                        "BitLocker label {:?} != {:?}",
                        hit.label, expected_lbl
                    ));
                }
            }
            // No FAT32 must ever be reported at the BitLocker To Go offset.
            if scan
                .partitions
                .iter()
                .any(|p| p.offset_bytes == c.bl_offset as u64 && p.kind == RecoveredFsKind::Fat32)
            {
                return Err("FAT32 erroneously reported at BitLocker To Go offset".into());
            }

            if let Some((foff, _)) = c.also_real_fat32_at {
                let real_fat = scan
                    .partitions
                    .iter()
                    .find(|p| p.offset_bytes == foff as u64 && p.nested_in.is_none());
                match real_fat {
                    Some(p) if p.kind == RecoveredFsKind::Fat32 => {}
                    other => {
                        return Err(format!(
                            "real FAT32 at {foff} not classified as Fat32: {other:?}"
                        ))
                    }
                }
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 5: Fatal ENXIO/ENODEV disconnect immediate abort

/// Virtual zero-backed disk of arbitrary length `len` that disconnects with `errno`
/// (ENXIO/ENODEV) for any read crossing `gone_at`.
struct DisconnectedDevice {
    len: u64,
    gone_at: u64,
    #[cfg_attr(not(unix), allow(dead_code))]
    errno: i32,
    failed_reads: AtomicUsize,
}

impl BlockDevice for DisconnectedDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.len - offset) as usize;
        if offset.saturating_add(n as u64) > self.gone_at {
            self.failed_reads.fetch_add(1, Ordering::Relaxed);
            #[cfg(unix)]
            return Err(std::io::Error::from_raw_os_error(self.errno));
            #[cfg(not(unix))]
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        buf[..n].fill(0);
        Ok(n)
    }
    fn len(&self) -> u64 {
        self.len
    }
}

#[derive(Clone, Debug)]
struct DisconnectCase {
    disk_mib: usize,
    gone_at: u64,
    errno: i32,
    deep_step: u64,
}

#[test]
fn prop_fatal_disconnect_aborts_smart_and_deep_scans_promptly() {
    check_prop(
        "fatal_disconnect_aborts_promptly",
        0x454E_5849_4F44_4556,
        64,
        |rng| {
            let disk_mib = rng.range_usize(6, 128);
            // Pick k strictly before the last 1 MiB grid boundary so both Smart (1 MiB grid)
            // and Deep scans are guaranteed to read past `gone_at`.
            let last_smart_grid = ((disk_mib - 1) * MIB) as u64;
            let gone_at = match rng.next_usize(4) {
                0 => 0,
                1 => rng.range_u64(512, 2 * MIB as u64),
                2 => rng.range_u64(0, last_smart_grid.min(6 * MIB as u64)),
                _ => rng.range_u64(MIB as u64, last_smart_grid.min(12 * MIB as u64)),
            };
            // Alternate ENXIO (6) and ENODEV (19).
            let errno = if rng.bool() { 6 } else { 19 };
            let deep_step = if gone_at <= 2 * MIB as u64 && rng.bool() {
                512
            } else {
                4096
            };
            DisconnectCase {
                disk_mib,
                gone_at,
                errno,
                deep_step,
            }
        },
        |c| {
            if c.disk_mib > 6 {
                let mut s = c.clone();
                s.disk_mib = 6;
                s.gone_at = s.gone_at.min(5 * MIB as u64);
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let disk_len = (c.disk_mib * MIB) as u64;
            for (label, opts) in [
                ("smart", PartitionScanOptions::default()),
                ("deep", PartitionScanOptions::deep(c.deep_step)),
            ] {
                let dev = DisconnectedDevice {
                    len: disk_len,
                    gone_at: c.gone_at,
                    errno: c.errno,
                    failed_reads: AtomicUsize::new(0),
                };
                match scan_lost_partitions(&dev, &opts, |_| {}) {
                    Ok(report) => {
                        return Err(format!(
                            "{label} scan swallowed fatal disconnect (errno={}, gone_at={}) \
                             and returned Ok({} parts)",
                            c.errno,
                            c.gone_at,
                            report.partitions.len()
                        ));
                    }
                    Err(e) => {
                        let failed = dev.failed_reads.load(Ordering::Relaxed);
                        if failed == 0 || failed > 32 {
                            return Err(format!(
                                "{label} scan did not abort promptly: {failed} failed reads \
                                 (err: {e})"
                            ));
                        }
                    }
                }
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 6: EBR chains & cycles, mutated/truncated tables, multi-FS invariants

#[derive(Clone, Debug)]
enum EbrEnding {
    Clean,
    SelfLoop,
    BackEdge(usize),
    OutOfBoundsNext,
    MissingSignature,
    OverLimitChain,
}

#[derive(Clone, Debug)]
struct EbrChainCase {
    primary_count: usize,
    ext_type: u8,
    logical_count: usize,
    ending: EbrEnding,
}

#[test]
fn prop_ebr_chains_and_cycles_terminate_within_bounds() {
    check_prop(
        "ebr_chains_and_cycles",
        0x4542_5243_5943_4C45,
        96,
        |rng| {
            let primary_count = rng.range_usize(0, 2);
            let ext_type = *rng.choose(&[0x05u8, 0x0F, 0x85]);
            let ending = match rng.next_usize(6) {
                0 => EbrEnding::Clean,
                1 => EbrEnding::SelfLoop,
                2 => {
                    let count = rng.range_usize(2, 12);
                    let target = rng.next_usize(count - 1);
                    return EbrChainCase {
                        primary_count,
                        ext_type,
                        logical_count: count,
                        ending: EbrEnding::BackEdge(target),
                    };
                }
                3 => EbrEnding::OutOfBoundsNext,
                4 => EbrEnding::MissingSignature,
                _ => {
                    return EbrChainCase {
                        primary_count: 0,
                        ext_type,
                        logical_count: mbr::MAX_LOGICAL_PARTITIONS + 6,
                        ending: EbrEnding::OverLimitChain,
                    };
                }
            };
            let logical_count = rng.range_usize(1, 14);
            EbrChainCase {
                primary_count,
                ext_type,
                logical_count,
                ending,
            }
        },
        |c| {
            if c.logical_count > 2 && !matches!(c.ending, EbrEnding::OverLimitChain) {
                let mut s = c.clone();
                s.logical_count = 2;
                if let EbrEnding::BackEdge(ref mut t) = s.ending {
                    *t = 0;
                }
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let slot_sectors = 64u32;
            let ext_start = 1024u32;
            let ext_len = (c.logical_count as u32 + 4) * slot_sectors;
            let total_sectors = (ext_start + ext_len + 256) as usize;
            let mut disk = vec![0u8; total_sectors * SS512];

            // Primary partitions before ext_start.
            for i in 0..c.primary_count {
                let start = 64 + (i as u32) * 300;
                put_mbr_entry(&mut disk, 0, i, 0, 0x83, start, 200);
            }
            put_mbr_entry(
                &mut disk,
                0,
                c.primary_count,
                0,
                c.ext_type,
                ext_start,
                ext_len,
            );

            for i in 0..c.logical_count {
                let rel_ebr = (i as u32) * slot_sectors;
                let abs_ebr = (ext_start + rel_ebr) as usize;
                let is_last = i + 1 == c.logical_count;

                if is_last && matches!(c.ending, EbrEnding::MissingSignature) {
                    // Leave sector zeroed (no 0x55AA).
                    break;
                }
                // Logical partition inside [abs_ebr + 8, abs_ebr + 8 + 40).
                put_mbr_entry(&mut disk, abs_ebr * SS512, 0, 0, 0x83, 8, 40);
                // Stamp a recognizable volume signature at the 512-byte start so 4Kn
                // heuristic detection stays on 512-byte sectors.
                put(&mut disk, (abs_ebr + 8) * SS512 + 3, b"NTFS    ");
                if !is_last {
                    let next_rel = ((i + 1) as u32) * slot_sectors;
                    put_mbr_entry(
                        &mut disk,
                        abs_ebr * SS512,
                        1,
                        0,
                        0x05,
                        next_rel,
                        slot_sectors,
                    );
                } else {
                    match c.ending {
                        EbrEnding::Clean | EbrEnding::MissingSignature => {}
                        EbrEnding::SelfLoop => {
                            put_mbr_entry(
                                &mut disk,
                                abs_ebr * SS512,
                                1,
                                0,
                                0x05,
                                rel_ebr,
                                slot_sectors,
                            );
                        }
                        EbrEnding::BackEdge(target) => {
                            let target_rel = (target as u32) * slot_sectors;
                            put_mbr_entry(
                                &mut disk,
                                abs_ebr * SS512,
                                1,
                                0,
                                0x05,
                                target_rel,
                                slot_sectors,
                            );
                        }
                        EbrEnding::OutOfBoundsNext => {
                            put_mbr_entry(
                                &mut disk,
                                abs_ebr * SS512,
                                1,
                                0,
                                0x05,
                                ext_len + 100,
                                slot_sectors,
                            );
                        }
                        EbrEnding::OverLimitChain => {}
                    }
                }
            }

            let dev = MemoryBlockDevice::new(disk);
            let t1 = discover_partitions(&dev)
                .map_err(|e| format!("discover_partitions failed: {e}"))?;
            let t2 = discover_partitions(&dev)
                .map_err(|e| format!("second discover_partitions failed: {e}"))?;
            if t1 != t2 {
                return Err("discover_partitions was non-deterministic on EBR chain".into());
            }
            if t1.scheme != PartitionScheme::Mbr {
                return Err(format!("expected Mbr, got {:?}", t1.scheme));
            }
            for p in &t1.partitions {
                if p.len_bytes == 0 || p.end_bytes() > dev.len() {
                    return Err(format!(
                        "partition out of bounds: {p:?} (dev.len()={})",
                        dev.len()
                    ));
                }
            }
            let logical_found = t1.partitions.len().saturating_sub(c.primary_count);
            if logical_found > mbr::MAX_LOGICAL_PARTITIONS {
                return Err(format!(
                    "logical count {logical_found} exceeded MAX_LOGICAL_PARTITIONS"
                ));
            }
            match c.ending {
                EbrEnding::SelfLoop | EbrEnding::BackEdge(_) => {
                    if !t1.warnings.iter().any(|w| w.contains("loops")) {
                        return Err(format!("missing cycle warning: {:?}", t1.warnings));
                    }
                    if logical_found != c.logical_count {
                        return Err(format!(
                            "cycle expected {} logical parts, got {logical_found}",
                            c.logical_count
                        ));
                    }
                }
                EbrEnding::OverLimitChain => {
                    if !t1.warnings.iter().any(|w| w.contains("longer than")) {
                        return Err(format!("missing max-chain warning: {:?}", t1.warnings));
                    }
                }
                EbrEnding::OutOfBoundsNext => {
                    if !t1.warnings.iter().any(|w| w.contains("outside")) {
                        return Err(format!("missing OOB EBR warning: {:?}", t1.warnings));
                    }
                }
                EbrEnding::MissingSignature => {
                    if !t1.warnings.iter().any(|w| w.contains("no boot signature")) {
                        return Err(format!("missing no-sig warning: {:?}", t1.warnings));
                    }
                }
                EbrEnding::Clean => {
                    if logical_found != c.logical_count {
                        return Err(format!(
                            "clean chain expected {} logical parts, got {logical_found}",
                            c.logical_count
                        ));
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct MutatedTableCase {
    base_kind: u8,
    truncate_len: usize,
    flips: Vec<(usize, u8)>,
    inject_sigs: u8,
    seed: u64,
}

#[test]
fn prop_mutated_and_truncated_tables_never_panic_and_are_deterministic() {
    check_prop(
        "mutated_and_truncated_tables",
        0x4D55_5441_5445_4454,
        128,
        |rng| {
            let base_kind = rng.next_usize(4) as u8; // 0=GPT, 1=MBR+EBR, 2=APM, 3=Random
            let base_len = 256 * KIB;
            let truncate_len = match rng.next_usize(5) {
                0 => rng.range_usize(0, 600),
                1 => rng.range_usize(512, 4096),
                2 => rng.range_usize(4096, base_len),
                _ => base_len,
            };
            let flip_count = rng.range_usize(0, 32);
            let flips: Vec<(usize, u8)> = (0..flip_count)
                .map(|_| {
                    let off = if rng.bool() {
                        // Bias flips toward header & partition table areas.
                        rng.next_usize(20 * KIB)
                    } else {
                        rng.next_usize(base_len)
                    };
                    (off, 1u8 << rng.next_usize(8))
                })
                .collect();
            MutatedTableCase {
                base_kind,
                truncate_len,
                flips,
                inject_sigs: rng.next_usize(8) as u8,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.flips.len() > 1 {
                let mut s = c.clone();
                s.flips.truncate(s.flips.len() / 2);
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let base_len = 256 * KIB;
            let mut disk = vec![0u8; base_len];
            let mut rng = SplitMix64::new(c.seed);
            match c.base_kind {
                0 => {
                    write_gpt(
                        &mut disk,
                        SS512,
                        &[GptSpec {
                            ty: gpt::LINUX_FILESYSTEM_GUID,
                            first_lba: 40,
                            last_lba: 400,
                            name: "P1".into(),
                            bootable: false,
                        }],
                        [0xAA; 16],
                    );
                }
                1 => {
                    put_mbr_entry(&mut disk, 0, 0, 0x80, 0x83, 64, 100);
                    put_mbr_entry(&mut disk, 0, 1, 0, 0x05, 200, 200);
                    put_mbr_entry(&mut disk, 200 * SS512, 0, 0, 0x07, 16, 64);
                }
                2 => {
                    disk[0..2].copy_from_slice(b"ER");
                    disk[2..4].copy_from_slice(&512u16.to_be_bytes());
                    write_apm_entry(
                        &mut disk,
                        SS512,
                        1,
                        2,
                        1,
                        63,
                        "Apple",
                        "Apple_partition_map",
                    );
                    write_apm_entry(&mut disk, SS512, 2, 2, 64, 200, "Data", "Apple_HFS");
                }
                _ => rng.fill_bytes(&mut disk),
            }

            for &(off, mask) in &c.flips {
                if off < disk.len() {
                    disk[off] ^= mask;
                }
            }
            if (c.inject_sigs & 1) != 0 && disk.len() >= 512 {
                disk[510] = 0x55;
                disk[511] = 0xAA;
            }
            if (c.inject_sigs & 2) != 0 && disk.len() >= 1024 {
                disk[512..520].copy_from_slice(gpt::GPT_SIGNATURE);
            }
            if (c.inject_sigs & 4) != 0 && disk.len() >= 1024 {
                disk[0..2].copy_from_slice(b"ER");
                disk[512..514].copy_from_slice(b"PM");
            }
            disk.truncate(c.truncate_len);

            let dev = MemoryBlockDevice::new(disk);
            let r1 = discover_partitions(&dev);
            let r2 = discover_partitions(&dev);
            match (&r1, &r2) {
                (Ok(t1), Ok(t2)) => {
                    if t1 != t2 {
                        return Err("discover_partitions non-deterministic".into());
                    }
                    if t1.partitions.len() > 260 {
                        return Err(format!(
                            "unbounded partition count: {}",
                            t1.partitions.len()
                        ));
                    }
                }
                (Err(_), Err(_)) => {}
                _ => return Err("discover_partitions Ok/Err flipped across identical calls".into()),
            }
            let _ = gpt::read_gpt(&dev);
            let _ = mbr::read_mbr(&dev, 512);
            let _ = apm::read_apm(&dev);

            // Smart scan on mutated/truncated image must never panic and must be deterministic.
            let s1 = scan_lost_partitions(&dev, &PartitionScanOptions::default(), |_| {});
            let s2 = scan_lost_partitions(&dev, &PartitionScanOptions::default(), |_| {});
            if let (Ok(a), Ok(b)) = (s1, s2) {
                if a.partitions != b.partitions {
                    return Err("scan_lost_partitions non-deterministic on mutated disk".into());
                }
                for p in &a.partitions {
                    if p.offset_bytes >= dev.len() {
                        return Err(format!(
                            "recovered partition offset {} >= dev.len() {}",
                            p.offset_bytes,
                            dev.len()
                        ));
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SynthFs {
    Ntfs,
    Fat32,
    Fat16,
    ExFat,
    Ext4,
    Apfs,
    Xfs,
    Btrfs,
    BitLockerToGo,
}

impl SynthFs {
    fn expected_kind(self) -> RecoveredFsKind {
        match self {
            Self::Ntfs => RecoveredFsKind::Ntfs,
            Self::Fat32 => RecoveredFsKind::Fat32,
            Self::Fat16 => RecoveredFsKind::Fat16,
            Self::ExFat => RecoveredFsKind::ExFat,
            Self::Ext4 => RecoveredFsKind::Ext4,
            Self::Apfs => RecoveredFsKind::Apfs,
            Self::Xfs => RecoveredFsKind::Xfs,
            Self::Btrfs => RecoveredFsKind::Btrfs,
            Self::BitLockerToGo => RecoveredFsKind::BitLocker,
        }
    }
}

#[derive(Clone, Debug)]
struct MultiFsCase {
    placements: Vec<(SynthFs, usize, usize)>,
    disk_mib: usize,
    wipe_first_and_last_mib: bool,
    run_deep: bool,
    seed: u64,
}

const SYNTH_POOL: [SynthFs; 9] = [
    SynthFs::Ntfs,
    SynthFs::Fat32,
    SynthFs::Fat16,
    SynthFs::ExFat,
    SynthFs::Ext4,
    SynthFs::Apfs,
    SynthFs::Xfs,
    SynthFs::Btrfs,
    SynthFs::BitLockerToGo,
];

#[test]
fn prop_multi_fs_wiped_image_invariants() {
    check_prop(
        "multi_fs_wiped_image_invariants",
        0x4D55_4C54_4946_5306,
        64,
        |rng| {
            let count = rng.range_usize(2, 4);
            let mut cursor_mib = 1usize;
            let mut placements = Vec::with_capacity(count);
            for _ in 0..count {
                let fs = *rng.choose(&SYNTH_POOL);
                let len_mib = match fs {
                    SynthFs::BitLockerToGo | SynthFs::Xfs => 4,
                    // FAT16 requires >= 4085 clusters (at 512B/cluster, >= 3 MiB).
                    SynthFs::Fat16 => rng.range_usize(3, 4),
                    _ => rng.range_usize(2, 3),
                };
                placements.push((fs, cursor_mib * MIB, len_mib * MIB));
                cursor_mib += len_mib + rng.range_usize(0, 1);
            }
            let disk_mib = cursor_mib + 1;
            MultiFsCase {
                placements,
                disk_mib,
                wipe_first_and_last_mib: rng.bool(),
                run_deep: rng.next_usize(4) == 0,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.placements.len() > 2 {
                let mut s = c.clone();
                s.placements.pop();
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut disk = vec![0u8; c.disk_mib * MIB];
            let mut rng = SplitMix64::new(c.seed);

            // Optionally write a GPT first, then wipe it to simulate wiped partition tables.
            let gpt_specs: Vec<GptSpec> = c
                .placements
                .iter()
                .enumerate()
                .map(|(i, &(_, off, len))| GptSpec {
                    ty: gpt::LINUX_FILESYSTEM_GUID,
                    first_lba: (off / SS512) as u64,
                    last_lba: ((off + len) / SS512 - 1) as u64,
                    name: format!("Vol{i}"),
                    bootable: false,
                })
                .collect();
            write_gpt(&mut disk, SS512, &gpt_specs, [0x55; 16]);
            if c.wipe_first_and_last_mib {
                let n = disk.len();
                disk[..MIB].fill(0);
                disk[n - MIB..].fill(0);
            }

            for (idx, &(fs, off, len)) in c.placements.iter().enumerate() {
                let mut uuid = [0u8; 16];
                rng.fill_bytes(&mut uuid);
                uuid[0] = (idx as u8) + 1;
                let serial64 = rng.next_u64() | 1;
                let serial32 = (rng.next_u64() as u32) | 1;
                match fs {
                    SynthFs::Ntfs => write_ntfs(&mut disk, off, len, serial64, "NtfsVol"),
                    SynthFs::Fat32 => write_fat32(&mut disk, off, len, serial32, b"FAT32VOL   "),
                    SynthFs::Fat16 => write_fat16(&mut disk, off, len, serial32, b"FAT16VOL   "),
                    SynthFs::ExFat => write_exfat(&mut disk, off, len, serial32),
                    SynthFs::Ext4 => write_ext4(&mut disk, off, len, uuid),
                    SynthFs::Apfs => write_apfs(&mut disk, off, len, uuid),
                    SynthFs::Xfs => write_xfs(&mut disk, off, len, uuid),
                    SynthFs::Btrfs => write_btrfs(&mut disk, off, len, uuid),
                    SynthFs::BitLockerToGo => write_bitlocker_to_go(
                        &mut disk,
                        off,
                        len,
                        8,
                        [MIB, 2 * MIB, 3 * MIB],
                        0b111,
                        uuid,
                        Some("BlToGo"),
                        false,
                    ),
                }
            }

            let dev = MemoryBlockDevice::new(disk);
            let opts = if c.run_deep {
                PartitionScanOptions::deep(4096)
            } else {
                PartitionScanOptions::default()
            };
            let r1 = scan_lost_partitions(&dev, &opts, |_| {})
                .map_err(|e| format!("scan 1 failed: {e}"))?;
            let r2 = scan_lost_partitions(&dev, &opts, |_| {})
                .map_err(|e| format!("scan 2 failed: {e}"))?;

            // 1. Determinism.
            if r1.partitions != r2.partitions {
                return Err("scan_lost_partitions is not deterministic".into());
            }

            // 2. Every discovered partition is strictly within dev.len().
            for p in &r1.partitions {
                if p.len_bytes == 0 || p.offset_bytes >= dev.len() || p.end_bytes() > dev.len() {
                    return Err(format!(
                        "partition out of bounds: {p:?} (dev.len()={})",
                        dev.len()
                    ));
                }
            }

            // 3. Top-level consolidated results are sorted and strictly non-overlapping.
            let top: Vec<_> = r1
                .partitions
                .iter()
                .filter(|p| p.nested_in.is_none())
                .collect();
            for pair in top.windows(2) {
                if pair[0].end_bytes() > pair[1].offset_bytes {
                    return Err(format!(
                        "overlapping top-level partitions: {:?} and {:?}",
                        pair[0], pair[1]
                    ));
                }
            }

            // 4. Every placed filesystem is recovered with its exact offset, length, and kind.
            for &(fs, off, len) in &c.placements {
                let hit = top
                    .iter()
                    .find(|p| p.offset_bytes == off as u64 && p.kind == fs.expected_kind())
                    .ok_or_else(|| {
                        format!("missing {:?} at offset {} MiB in {top:#?}", fs, off / MIB)
                    })?;
                if hit.len_bytes != len as u64 {
                    return Err(format!(
                        "{fs:?} len mismatch: got {}, expected {len}",
                        hit.len_bytes
                    ));
                }
            }
            if top.len() != c.placements.len() {
                return Err(format!(
                    "spurious top-level partition(s): got {}, expected {}: {top:#?}",
                    top.len(),
                    c.placements.len()
                ));
            }
            Ok(())
        },
    );
}
