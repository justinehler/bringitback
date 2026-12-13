//! Deterministic property-based & fuzz test suite for `bib-raid`.
//!
//! Uses a zero-dependency SplitMix64 PRNG and deterministic shrinking harness so every
//! failure reproduces identically across platforms and CI runs.

#![forbid(unsafe_code)]
#![allow(clippy::manual_is_multiple_of)]

use std::sync::Arc;

use bib_io::{BlockDevice, MemoryBlockDevice};
use bib_raid::apple::{self, AppleRaidLevel, AppleRaidMember, APPLE_RAID_HEADER_SIZE};
use bib_raid::ldm::{self, LdmVolumeKind, GPT_LDM_METADATA_TYPE, OFF_VMDB, PRIVHEAD_MAGIC};
use bib_raid::lvm::{self, lvm_crc};
use bib_raid::md::{self, MdVersion, MD_MAGIC};
use bib_raid::{
    assemble_all, MemberKind, ParityLayout, Raid10Layout, RaidArrayDevice, RaidError, RaidGeometry,
    RaidLevel, RaidMember,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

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

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

/// Runs `cases` deterministic property checks and shrinks any failing case.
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

fn mem(v: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(v))
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

fn read_all(dev: &dyn BlockDevice) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; dev.len() as usize];
    dev.read_exact_at(0, &mut buf)
        .map_err(|e| format!("read_all failed: {e}"))?;
    Ok(buf)
}

// ------------------------------------------------------------------ independent RAID encoders

/// GF(2^8) multiply over polynomial 0x11D, independent of `bib_raid`'s private tables.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

fn gpow(i: usize) -> u8 {
    (0..i).fold(1u8, |acc, _| gmul(acc, 2))
}

/// Independent md parity row calculation: returns `(p_disk, q_disk, data_disks)`.
fn md_row(
    level: RaidLevel,
    layout: ParityLayout,
    n: usize,
    stripe: usize,
) -> (usize, Option<usize>, Vec<usize>) {
    let s = stripe % n;
    let code = layout.md_code();
    if level == RaidLevel::Raid6 {
        let nd = n - 2;
        let (pd, qd) = match code {
            0 | 2 => {
                let pd = n - 1 - s;
                (pd, (pd + 1) % n)
            }
            1 | 3 => (s, (s + 1) % n),
            4 => (0, 1),
            _ => (nd, nd + 1),
        };
        let data = (0..nd)
            .map(|dd| match code {
                0 | 1 => {
                    if pd == n - 1 {
                        dd + 1
                    } else if dd >= pd {
                        dd + 2
                    } else {
                        dd
                    }
                }
                2 | 3 => (pd + 2 + dd) % n,
                4 => dd + 2,
                _ => dd,
            })
            .collect();
        (pd, Some(qd), data)
    } else {
        let nd = n - 1;
        let pd = match code {
            0 | 2 => nd - s,
            1 | 3 => s,
            4 => 0,
            _ => nd,
        };
        let data = (0..nd)
            .map(|dd| match code {
                0 | 1 => {
                    if dd >= pd {
                        dd + 1
                    } else {
                        dd
                    }
                }
                2 | 3 => (pd + 1 + dd) % n,
                4 => dd + 1,
                _ => dd,
            })
            .collect();
        (pd, None, data)
    }
}

fn encode_parity(
    level: RaidLevel,
    layout: ParityLayout,
    n: usize,
    chunk: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    let nd = n - if level == RaidLevel::Raid6 { 2 } else { 1 };
    let stripes = logical.len() / (chunk * nd);
    let mut members = vec![vec![0u8; stripes * chunk]; n];
    for s in 0..stripes {
        let (pd, qd, data) = md_row(level, layout, n, s);
        let row = s * chunk..(s + 1) * chunk;
        for (dd, &disk) in data.iter().enumerate() {
            let src = &logical[(s * nd + dd) * chunk..(s * nd + dd + 1) * chunk];
            members[disk][row.clone()].copy_from_slice(src);
        }
        for i in row.clone() {
            members[pd][i] = data.iter().fold(0u8, |acc, &d| acc ^ members[d][i]);
        }
        if let Some(qd) = qd {
            let d0 = if qd == n - 1 { 0 } else { qd + 1 };
            let order: Vec<usize> = (0..n)
                .map(|k| (d0 + k) % n)
                .filter(|&d| d != pd && d != qd)
                .collect();
            for i in row {
                members[qd][i] = order
                    .iter()
                    .enumerate()
                    .fold(0u8, |acc, (slot, &d)| acc ^ gmul(gpow(slot), members[d][i]));
            }
        }
    }
    members
}

fn encode_raid0(n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
    let mut members = vec![Vec::new(); n];
    for (c, piece) in logical.chunks(chunk).enumerate() {
        members[c % n].extend_from_slice(piece);
    }
    members
}

fn raid10_copy_locations(
    n: usize,
    layout: Raid10Layout,
    chunk: usize,
    dev_size: usize,
    logical_chunk: usize,
) -> Vec<(usize, usize)> {
    let near = layout.near as usize;
    let far = layout.far as usize;
    let dev_chunks = dev_size / chunk;
    let array_chunks = dev_chunks / far * n / near;
    let stride = if layout.offset {
        1
    } else {
        (array_chunks * near * far).div_ceil(n) / far
    };
    let mut chunkno = logical_chunk * near;
    let mut dev = chunkno % n;
    chunkno /= n;
    if layout.offset {
        chunkno *= far;
    }
    let mut row = chunkno;
    let mut out = Vec::with_capacity(near * far);
    for _ in 0..near {
        let (mut d, mut s) = (dev, row);
        out.push((d, s));
        for _ in 1..far {
            d = (d + near) % n;
            s += stride;
            out.push((d, s));
        }
        dev += 1;
        if dev >= n {
            dev = 0;
            row += 1;
        }
    }
    out
}

fn encode_raid10(
    n: usize,
    layout: Raid10Layout,
    chunk: usize,
    dev_size: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    let mut members = vec![vec![0u8; dev_size]; n];
    for (c, piece) in logical.chunks(chunk).enumerate() {
        for (d, s) in raid10_copy_locations(n, layout, chunk, dev_size, c) {
            members[d][s * chunk..(s + 1) * chunk].copy_from_slice(piece);
        }
    }
    members
}

fn wrap_members(
    raw: &[Vec<u8>],
    member_offset: usize,
    trailing_pad: usize,
    missing: &[usize],
    seed: u64,
) -> Vec<Option<RaidMember>> {
    raw.iter()
        .enumerate()
        .map(|(i, data)| {
            if missing.contains(&i) {
                return None;
            }
            // Fill prefix and suffix padding with distinct garbage to catch offset bugs.
            let mut full = pattern(
                member_offset + data.len() + trailing_pad,
                seed ^ ((i as u64 + 1) * 0xA5A5_5A5A),
            );
            full[member_offset..member_offset + data.len()].copy_from_slice(data);
            Some(RaidMember {
                dev: mem(full),
                data_offset: member_offset as u64,
                data_size: Some(data.len() as u64),
            })
        })
        .collect()
}

// ------------------------------------------------------------------ independent md builders

fn fold_checksum(sum: u64) -> u32 {
    ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32
}

fn sign_md_v1(sb: &mut [u8]) {
    let max_dev = u32::from_le_bytes([sb[220], sb[221], sb[222], sb[223]]) as usize;
    let len = 256 + max_dev * 2;
    let mut sum = 0u64;
    for (i, w) in sb[..len].as_chunks::<4>().0.iter().enumerate() {
        if i != 216 / 4 {
            sum += u64::from(u32::from_le_bytes(*w));
        }
    }
    if len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes([sb[len - 2], sb[len - 1]]));
    }
    sb[216..220].copy_from_slice(&fold_checksum(sum).to_le_bytes());
}

struct MdV1Spec {
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk: u64,
    raid_disks: u32,
    role: u16,
    data_offset: u64,
    data_size: u64,
    sb_offset: u64,
    events: u64,
    feature_map: u32,
    recovery_offset_sectors: u64,
    reshape_position_sectors: u64,
}

fn build_md_v1_sb(spec: &MdV1Spec) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(&MD_MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..12].copy_from_slice(&spec.feature_map.to_le_bytes());
    b[16..32].copy_from_slice(&spec.uuid);
    b[32..40].copy_from_slice(b"prop:md0");
    b[72..76].copy_from_slice(&(spec.level as u32).to_le_bytes());
    b[76..80].copy_from_slice(&spec.layout.to_le_bytes());
    b[80..88].copy_from_slice(&(spec.data_size / 512).to_le_bytes());
    b[88..92].copy_from_slice(&((spec.chunk / 512) as u32).to_le_bytes());
    b[92..96].copy_from_slice(&spec.raid_disks.to_le_bytes());
    b[104..112].copy_from_slice(&spec.reshape_position_sectors.to_le_bytes());
    b[128..136].copy_from_slice(&(spec.data_offset / 512).to_le_bytes());
    b[136..144].copy_from_slice(&(spec.data_size / 512).to_le_bytes());
    b[144..152].copy_from_slice(&(spec.sb_offset / 512).to_le_bytes());
    b[152..160].copy_from_slice(&spec.recovery_offset_sectors.to_le_bytes());
    b[160..164].copy_from_slice(&u32::from(spec.role).to_le_bytes());
    let dev_uuid = [spec.role as u8 ^ 0x3C; 16];
    b[168..184].copy_from_slice(&dev_uuid);
    b[200..208].copy_from_slice(&spec.events.to_le_bytes());
    let max_dev = spec.raid_disks.max(1);
    b[220..224].copy_from_slice(&max_dev.to_le_bytes());
    for i in 0..max_dev as usize {
        b[256 + i * 2..258 + i * 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    sign_md_v1(&mut b);
    b
}

fn build_md_v12_image(spec: &MdV1Spec, data: &[u8]) -> Vec<u8> {
    let data_offset = spec.data_offset as usize;
    let mut img = vec![0u8; data_offset + data.len()];
    let sb = build_md_v1_sb(spec);
    img[4096..8192].copy_from_slice(&sb);
    img[data_offset..].copy_from_slice(data);
    img
}

#[allow(clippy::too_many_arguments)]
fn build_md_v090_sb(
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk: u32,
    raid_disks: u32,
    role: u32,
    size_kb: u32,
    events: u64,
    big_endian: bool,
) -> Vec<u8> {
    let mut w = vec![0u32; 1024];
    w[0] = MD_MAGIC;
    w[2] = 90;
    w[5] = u32::from_be_bytes([uuid[0], uuid[1], uuid[2], uuid[3]]);
    w[13] = u32::from_be_bytes([uuid[4], uuid[5], uuid[6], uuid[7]]);
    w[14] = u32::from_be_bytes([uuid[8], uuid[9], uuid[10], uuid[11]]);
    w[15] = u32::from_be_bytes([uuid[12], uuid[13], uuid[14], uuid[15]]);
    w[7] = level as u32;
    w[8] = size_kb;
    w[9] = raid_disks;
    w[10] = raid_disks;
    if big_endian {
        w[39] = (events >> 32) as u32;
        w[40] = events as u32;
    } else {
        w[39] = events as u32;
        w[40] = (events >> 32) as u32;
    }
    w[64] = layout;
    w[65] = chunk;
    w[992] = role;
    w[992 + 3] = role;
    w[992 + 4] = (1 << 1) | (1 << 2);
    let sum: u64 = w.iter().map(|&x| u64::from(x)).sum();
    w[38] = fold_checksum(sum);
    w.iter()
        .flat_map(|x| {
            if big_endian {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            }
        })
        .collect()
}

// ------------------------------------------------------------------ independent LDM builders

fn ldm_vn(v: u64) -> Vec<u8> {
    let bytes: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();
    let mut out = vec![bytes.len() as u8];
    out.extend(bytes);
    out
}

fn ldm_vs(s: &str) -> Vec<u8> {
    let mut out = vec![s.len() as u8];
    out.extend_from_slice(s.as_bytes());
    out
}

fn ldm_record(ty: u8, flags: u8, body: Vec<u8>) -> Vec<u8> {
    let mut r = vec![0u8; 0x18];
    r[0x12] = flags;
    r[0x13] = ty;
    r[0x14..0x18].copy_from_slice(&(body.len() as u32).to_be_bytes());
    r.extend(body);
    r
}

fn ldm_disk_rec(id: u64, name: &str, guid: &str) -> Vec<u8> {
    let mut b = ldm_vn(id);
    b.extend(ldm_vs(name));
    b.extend(ldm_vs(guid));
    b.extend(ldm_vs(""));
    ldm_record(0x34, 0, b)
}

fn ldm_vol_rec(id: u64, name: &str, vtype: &str, children: u64, size: u64) -> Vec<u8> {
    let mut out = ldm_vn(id);
    out.extend(ldm_vs(name));
    out.extend(ldm_vs(vtype));
    out.extend(ldm_vs("0"));
    let ddl_end = out.len();
    out.resize(ddl_end + (0x2D - 0x18), 0);
    out.extend(ldm_vn(children));
    let child_end = out.len();
    out.resize(child_end + (0x3D - 0x2D), 0);
    out.extend(ldm_vn(size));
    let size_end = out.len();
    out.resize(size_end + (0x41 - 0x3D), 0);
    out.push(0x07);
    out.extend([0x22u8; 16]);
    ldm_record(0x51, 0, out)
}

fn ldm_comp_rec(
    id: u64,
    parent: u64,
    ctype: u8,
    children: u64,
    chunk_sectors: u64,
    columns: u64,
    state: &str,
) -> Vec<u8> {
    let mut out = ldm_vn(id);
    out.extend(ldm_vs(&format!("Vol{parent}-{id}")));
    out.extend(ldm_vs(state));
    let vstate_end = out.len();
    out.push(ctype);
    out.resize(vstate_end + (0x1D - 0x18), 0);
    out.extend(ldm_vn(children));
    let child_end = out.len();
    out.resize(child_end + (0x2D - 0x1D), 0);
    out.extend(ldm_vn(parent));
    let flags = if ctype == 1 || ctype == 3 {
        let parent_end = out.len();
        out.resize(parent_end + (0x2E - 0x2D), 0);
        out.extend(ldm_vn(chunk_sectors));
        out.extend(ldm_vn(columns));
        0x10
    } else {
        0
    };
    ldm_record(0x32, flags, out)
}

fn ldm_part_rec(
    id: u64,
    start: u64,
    vol_offset: u64,
    size: u64,
    parent: u64,
    disk: u64,
    index: Option<u8>,
) -> Vec<u8> {
    let mut out = ldm_vn(id);
    out.extend(ldm_vs(&format!("D{disk}-{id:02}")));
    let name_end = out.len();
    out.resize(name_end + (0x24 - 0x18), 0);
    out.extend_from_slice(&start.to_be_bytes());
    out.extend_from_slice(&vol_offset.to_be_bytes());
    out.extend(ldm_vn(size));
    out.extend(ldm_vn(parent));
    out.extend(ldm_vn(disk));
    let flags = if let Some(idx) = index {
        out.extend_from_slice(&[1u8, idx]);
        0x08
    } else {
        0
    };
    ldm_record(0x33, flags, out)
}

fn build_privhead_sector(
    disk_guid: &str,
    group_guid: &str,
    logical_start: u64,
    config_start: u64,
    config_size: u64,
) -> [u8; 512] {
    let mut ph = [0u8; 512];
    ph[..8].copy_from_slice(PRIVHEAD_MAGIC);
    ph[0x0C..0x0E].copy_from_slice(&2u16.to_be_bytes());
    ph[0x0E..0x10].copy_from_slice(&12u16.to_be_bytes());
    ph[0x30..0x30 + disk_guid.len()].copy_from_slice(disk_guid.as_bytes());
    ph[0xB0..0xB0 + group_guid.len()].copy_from_slice(group_guid.as_bytes());
    ph[0xF0..0xF0 + 6].copy_from_slice(b"PropDg");
    ph[0x11B..0x123].copy_from_slice(&logical_start.to_be_bytes());
    ph[0x123..0x12B].copy_from_slice(&(config_start.saturating_sub(logical_start)).to_be_bytes());
    ph[0x12B..0x133].copy_from_slice(&config_start.to_be_bytes());
    ph[0x133..0x13B].copy_from_slice(&config_size.to_be_bytes());
    ph
}

fn write_ldm_database(disk: &mut [u8], config_start: u64, records: &[Vec<u8>]) {
    let base = config_start as usize * 512;
    let toc = base + 512;
    disk[toc..toc + 8].copy_from_slice(ldm::TOCBLOCK_MAGIC);
    disk[toc + 0x24..toc + 0x2A].copy_from_slice(b"config");
    disk[toc + 0x2E..toc + 0x36].copy_from_slice(&OFF_VMDB.to_be_bytes());
    disk[toc + 0x36..toc + 0x3E].copy_from_slice(&1500u64.to_be_bytes());
    let vmdb = base + OFF_VMDB as usize * 512;
    let vblk_size = 128usize;
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for (g, r) in records.iter().enumerate() {
        let payload = vblk_size - 16;
        let body = &r[16..];
        let n = body.len().div_ceil(payload).max(1);
        for k in 0..n {
            let mut v = vec![0u8; vblk_size];
            v[..4].copy_from_slice(ldm::VBLK_MAGIC);
            v[8..12].copy_from_slice(&(g as u32 + 1).to_be_bytes());
            v[0x0C..0x0E].copy_from_slice(&(k as u16).to_be_bytes());
            v[0x0E..0x10].copy_from_slice(&(n as u16).to_be_bytes());
            let chunk = &body[k * payload..((k + 1) * payload).min(body.len())];
            v[16..16 + chunk.len()].copy_from_slice(chunk);
            blocks.push(v);
        }
    }
    let first = 4usize;
    let last_seq = first + blocks.len();
    disk[vmdb..vmdb + 4].copy_from_slice(ldm::VMDB_MAGIC);
    disk[vmdb + 4..vmdb + 8].copy_from_slice(&(last_seq as u32).to_be_bytes());
    disk[vmdb + 8..vmdb + 12].copy_from_slice(&(vblk_size as u32).to_be_bytes());
    disk[vmdb + 12..vmdb + 16].copy_from_slice(&512u32.to_be_bytes());
    disk[vmdb + 0x12..vmdb + 0x14].copy_from_slice(&4u16.to_be_bytes());
    disk[vmdb + 0x14..vmdb + 0x16].copy_from_slice(&10u16.to_be_bytes());
    for (i, b) in blocks.iter().enumerate() {
        let o = vmdb + (first + i) * vblk_size;
        disk[o..o + vblk_size].copy_from_slice(b);
    }
}

/// Writes an LDM PRIVHEAD into either MBR sector 6 or the last LBA of a GPT LDM metadata
/// partition (using `gpt_sector_size` 512 or 4096) located far from the last 2 MiB.
#[allow(clippy::too_many_arguments)]
fn write_ldm_disk(
    disk: &mut [u8],
    disk_guid: &str,
    group_guid: &str,
    logical_start: u64,
    config_start: u64,
    records: &[Vec<u8>],
    gpt_sector_size: Option<usize>,
) {
    let ph = build_privhead_sector(disk_guid, group_guid, logical_start, config_start, 2048);
    write_ldm_database(disk, config_start, records);
    match gpt_sector_size {
        None => {
            disk[6 * 512..7 * 512].copy_from_slice(&ph);
        }
        Some(ss) => {
            let meta_first_lba = 34u64;
            let meta_last_lba = if ss == 512 { 2047u64 } else { 255u64 };
            let ph_off = meta_last_lba as usize * ss;
            disk[ph_off..ph_off + 512].copy_from_slice(&ph);
            let h = ss;
            disk[h..h + 8].copy_from_slice(b"EFI PART");
            disk[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
            disk[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
            disk[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
            let e = 2 * ss + 128;
            disk[e..e + 16].copy_from_slice(&GPT_LDM_METADATA_TYPE);
            disk[e + 32..e + 40].copy_from_slice(&meta_first_lba.to_le_bytes());
            disk[e + 40..e + 48].copy_from_slice(&meta_last_lba.to_le_bytes());
        }
    }
}

// ------------------------------------------------------------------ independent AppleRAID & LVM builders

fn build_apple_raid_member_image(info: &AppleRaidMember, data: &[u8]) -> Vec<u8> {
    let lvl = match info.level {
        AppleRaidLevel::Stripe => "Stripe",
        AppleRaidLevel::Mirror => "Mirror",
        AppleRaidLevel::Concat => "Concat",
    };
    let members_xml: String = info
        .members
        .iter()
        .map(|u| format!("<string>{u}</string>"))
        .collect();
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>AppleRAID-SetUUID</key><string>{}</string>
<key>AppleRAID-MemberUUID</key><string>{}</string>
<key>AppleRAID-SetName</key><string>{}</string>
<key>AppleRAID-LevelName</key><string>{lvl}</string>
<key>AppleRAID-ChunkSize</key><integer>{}</integer>
<key>AppleRAID-ChunkCount</key><integer>{}</integer>
<key>AppleRAID-SequenceNumber</key><integer>{}</integer>
<key>AppleRAID-Members</key><array>{members_xml}</array>
</dict></plist>"#,
        info.set_uuid,
        info.member_uuid,
        info.set_name,
        info.chunk_size,
        info.chunk_count,
        info.sequence
    );
    let mut header = vec![0u8; APPLE_RAID_HEADER_SIZE as usize];
    header[..15].copy_from_slice(apple::APPLE_RAID_SIGNATURE);
    header[16..16 + info.set_uuid.len()].copy_from_slice(info.set_uuid.as_bytes());
    header[80..80 + info.member_uuid.len()].copy_from_slice(info.member_uuid.as_bytes());
    header[144..152].copy_from_slice(&info.data_size().to_be_bytes());
    header[152..152 + xml.len()].copy_from_slice(xml.as_bytes());

    let mut img = data.to_vec();
    img.resize(data.len() + 8 * KIB, 0);
    let off = apple::apple_raid_header_offset(img.len() as u64).unwrap() as usize;
    img[off..off + APPLE_RAID_HEADER_SIZE as usize].copy_from_slice(&header);
    img
}

fn dashed_lvm_uuid(u: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}-{}-{}",
        &u[..6],
        &u[6..10],
        &u[10..14],
        &u[14..18],
        &u[18..22],
        &u[22..26],
        &u[26..]
    )
}

fn build_lvm_pv_image(uuid: &str, text: &str, pe_data: &[u8], wrap: bool) -> Vec<u8> {
    let pe_start = MIB;
    let mut d = vec![0u8; pe_start + pe_data.len()];
    let l = 512;
    d[l..l + 8].copy_from_slice(lvm::LABEL_ID);
    d[l + 8..l + 16].copy_from_slice(&1u64.to_le_bytes());
    d[l + 20..l + 24].copy_from_slice(&32u32.to_le_bytes());
    d[l + 24..l + 32].copy_from_slice(lvm::LABEL_TYPE);
    let ph = l + 32;
    d[ph..ph + 32].copy_from_slice(uuid.as_bytes());
    let total = d.len() as u64;
    d[ph + 32..ph + 40].copy_from_slice(&total.to_le_bytes());
    d[ph + 40..ph + 48].copy_from_slice(&(pe_start as u64).to_le_bytes());
    let mda_start = 4096usize;
    let mda_size = pe_start - mda_start;
    d[ph + 72..ph + 80].copy_from_slice(&(mda_start as u64).to_le_bytes());
    d[ph + 80..ph + 88].copy_from_slice(&(mda_size as u64).to_le_bytes());
    let crc = lvm_crc(&d[l + 20..l + 512]);
    d[l + 16..l + 20].copy_from_slice(&crc.to_le_bytes());

    let m = mda_start;
    d[m + 4..m + 20].copy_from_slice(lvm::MDA_MAGIC);
    d[m + 20..m + 24].copy_from_slice(&1u32.to_le_bytes());
    d[m + 24..m + 32].copy_from_slice(&(mda_start as u64).to_le_bytes());
    d[m + 32..m + 40].copy_from_slice(&(mda_size as u64).to_le_bytes());
    let t = text.as_bytes();
    let off = if wrap { mda_size - t.len() / 2 } else { 512 };
    d[m + 40..m + 48].copy_from_slice(&(off as u64).to_le_bytes());
    d[m + 48..m + 56].copy_from_slice(&(t.len() as u64).to_le_bytes());
    d[m + 56..m + 60].copy_from_slice(&lvm_crc(t).to_le_bytes());
    let first = t.len().min(mda_size - off);
    d[m + off..m + off + first].copy_from_slice(&t[..first]);
    d[m + 512..m + 512 + t.len() - first].copy_from_slice(&t[first..]);
    let crc = lvm_crc(&d[m + 4..m + 512]);
    d[m..m + 4].copy_from_slice(&crc.to_le_bytes());
    d[pe_start..].copy_from_slice(pe_data);
    d
}

fn single_pv_vg_text(
    vg_name: &str,
    vg_id: &str,
    lv_name: &str,
    pv_uuid: &str,
    extents: u64,
) -> String {
    format!(
        r#"{vg_name} {{
id = "{vg_id}"
seqno = 2
extent_size = 128
physical_volumes {{
pv0 {{
id = "{p}"
pe_start = 2048
pe_count = {extents}
}}
}}
logical_volumes {{
{lv_name} {{
id = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-123456"
segment1 {{
start_extent = 0
extent_count = {extents}
type = "striped"
stripe_count = 1
stripes = [
"pv0", 0
]
}}
}}
}}
}}
"#,
        p = dashed_lvm_uuid(pv_uuid)
    )
}

// ------------------------------------------------------------------ shared read equivalence helper

fn verify_reads_and_bounds(
    dev: &dyn BlockDevice,
    logical: &[u8],
    chunk_size: usize,
    stripe_bytes: usize,
    reads: &[(usize, usize)],
) -> Result<(), String> {
    if dev.len() != logical.len() as u64 {
        return Err(format!(
            "length mismatch: dev.len()={} != logical.len()={}",
            dev.len(),
            logical.len()
        ));
    }

    // 1. Full coalesced multi-stripe read (hits read_degraded_parity_stripes when degraded).
    let full = read_all(dev)?;
    if full != logical {
        return Err("full coalesced read diverged from ground truth".into());
    }

    // 2. Aligned multi-stripe slice (when >= 2 stripes exist).
    if stripe_bytes > 0 && logical.len() >= 2 * stripe_bytes {
        let start = stripe_bytes;
        let len = (logical.len() - start) / stripe_bytes * stripe_bytes;
        if len >= stripe_bytes {
            let mut slice_buf = vec![0u8; len];
            dev.read_exact_at(start as u64, &mut slice_buf)
                .map_err(|e| format!("multi-stripe read failed: {e}"))?;
            if slice_buf != logical[start..start + len] {
                return Err("aligned multi-stripe read diverged from ground truth".into());
            }
        }
    }

    // 3. Single-chunk reads (hits single-chunk path, never triggers multi-stripe coalescing).
    let step = chunk_size.max(4096);
    let mut single_chunk_out = vec![0u8; logical.len()];
    let mut pos = 0usize;
    while pos < logical.len() {
        let take = step.min(logical.len() - pos);
        dev.read_exact_at(pos as u64, &mut single_chunk_out[pos..pos + take])
            .map_err(|e| format!("single-chunk read at {pos} failed: {e}"))?;
        pos += take;
    }
    if single_chunk_out != full {
        return Err("single-chunk read diverged from coalesced multi-stripe read".into());
    }

    // 4. Ragged (offset, len) reads across chunk & stripe boundaries.
    for &(off, len) in reads {
        if off >= logical.len() {
            continue;
        }
        let clamped_len = len.min(logical.len() - off);
        if clamped_len == 0 {
            continue;
        }
        let mut buf = vec![0u8; clamped_len];
        dev.read_exact_at(off as u64, &mut buf)
            .map_err(|e| format!("ragged read ({off}, {clamped_len}) failed: {e}"))?;
        if buf != logical[off..off + clamped_len] {
            return Err(format!(
                "ragged read ({off}, {clamped_len}) diverged from ground truth"
            ));
        }
    }

    // 5. Reads past logical size fail cleanly without panicking.
    let end = dev.len();
    let mut eof_buf = [0xCCu8; 64];
    match dev.read_at(end, &mut eof_buf) {
        Ok(0) => {}
        other => return Err(format!("read_at(len) expected Ok(0), got {other:?}")),
    }
    match dev.read_at(end.saturating_add(4096), &mut eof_buf) {
        Ok(0) => {}
        other => return Err(format!("read_at(len+4096) expected Ok(0), got {other:?}")),
    }
    if dev.read_exact_at(end, &mut eof_buf[..1]).is_ok() {
        return Err("read_exact_at(len, 1) unexpectedly succeeded".into());
    }
    if end >= 17 {
        let mut straddle = vec![0u8; 64];
        let got = dev
            .read_at(end - 17, &mut straddle)
            .map_err(|e| format!("straddling EOF read_at failed: {e}"))?;
        if got != 17 || straddle[..17] != logical[logical.len() - 17..] {
            return Err(format!(
                "straddling EOF read returned {got} bytes or mismatch"
            ));
        }
        if dev.read_exact_at(end - 17, &mut straddle).is_ok() {
            return Err("read_exact_at straddling EOF unexpectedly succeeded".into());
        }
    }

    Ok(())
}

// ------------------------------------------------------------------ Property 1: Degraded parity & coalesced equivalence

#[derive(Clone, Debug)]
struct ParityCase {
    level: RaidLevel,
    n: usize,
    layout: ParityLayout,
    chunk_size: usize,
    stripes: usize,
    member_offset: usize,
    trailing_pad: usize,
    missing: Vec<usize>,
    reads: Vec<(usize, usize)>,
    seed: u64,
}

const ALL_PARITY_LAYOUTS: [ParityLayout; 6] = [
    ParityLayout::LeftAsymmetric,
    ParityLayout::RightAsymmetric,
    ParityLayout::LeftSymmetric,
    ParityLayout::RightSymmetric,
    ParityLayout::ParityFirst,
    ParityLayout::ParityLast,
];

const CHUNK_SIZES: [usize; 3] = [4096, 16384, 65536];

#[test]
fn prop_parity_degraded_and_coalesced_equivalence() {
    check_prop(
        "parity_degraded_and_coalesced_equivalence",
        0x5241_4944_5035_3601,
        96,
        |rng| {
            let level = *rng.choose(&[RaidLevel::Raid4, RaidLevel::Raid5, RaidLevel::Raid6]);
            let n = rng.range_usize(3, 7);
            let layout = if level == RaidLevel::Raid4 {
                ParityLayout::ParityLast
            } else {
                *rng.choose(&ALL_PARITY_LAYOUTS)
            };
            let chunk_size = *rng.choose(&CHUNK_SIZES);
            let max_stripes = if chunk_size == 65536 { 3 } else { 5 };
            let stripes = rng.range_usize(2, max_stripes);
            let member_offset = *rng.choose(&[0usize, 512, 4096, 8192, 65536]);
            let trailing_pad = *rng.choose(&[0usize, 512, 4096]);

            // Choose tolerated missing set, explicitly exercising all 4 RAID-6 failure classes.
            let missing = match level {
                RaidLevel::Raid4 | RaidLevel::Raid5 => {
                    if rng.next_usize(6) == 0 {
                        Vec::new()
                    } else {
                        vec![rng.next_usize(n)]
                    }
                }
                RaidLevel::Raid6 => {
                    let (p0, q0_opt, d0) = md_row(RaidLevel::Raid6, layout, n, 0);
                    let q0 = q0_opt.unwrap();
                    match rng.next_usize(6) {
                        0 => Vec::new(),
                        1 => vec![rng.next_usize(n)],
                        // P + Q missing
                        2 => vec![p0, q0],
                        // P + data missing
                        3 => vec![p0, *rng.choose(&d0)],
                        // Q + data missing
                        4 => vec![q0, *rng.choose(&d0)],
                        // data + data missing (when n >= 4) or random pair (when n == 3)
                        _ => {
                            if d0.len() >= 2 {
                                let i = rng.next_usize(d0.len());
                                let mut j = rng.next_usize(d0.len() - 1);
                                if j >= i {
                                    j += 1;
                                }
                                vec![d0[i], d0[j]]
                            } else {
                                vec![p0, d0[0]]
                            }
                        }
                    }
                }
                _ => unreachable!(),
            };

            let nd = n - if level == RaidLevel::Raid6 { 2 } else { 1 };
            let total = stripes * nd * chunk_size;
            let reads: Vec<(usize, usize)> = (0..6)
                .map(|_| {
                    let off = rng.next_usize(total);
                    let len = rng.range_usize(1, (total - off).min(3 * nd * chunk_size).max(1));
                    (off, len)
                })
                .collect();

            ParityCase {
                level,
                n,
                layout,
                chunk_size,
                stripes,
                member_offset,
                trailing_pad,
                missing,
                reads,
                seed: rng.next_u64(),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.stripes > 2 {
                let mut s = c.clone();
                s.stripes = 2;
                out.push(s);
            }
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                out.push(s);
            }
            if c.member_offset > 0 {
                let mut s = c.clone();
                s.member_offset = 0;
                out.push(s);
            }
            if c.reads.len() > 1 {
                let mut s = c.clone();
                s.reads.truncate(1);
                out.push(s);
            }
            out
        },
        |c| {
            let nd = c.n - if c.level == RaidLevel::Raid6 { 2 } else { 1 };
            let logical_len = c.stripes * nd * c.chunk_size;
            let logical = pattern(logical_len, c.seed);
            let encoded = encode_parity(c.level, c.layout, c.n, c.chunk_size, &logical);
            let geom = RaidGeometry::new(c.level, c.n as u32, c.chunk_size as u64)
                .with_parity(c.layout)
                .with_member_size((c.stripes * c.chunk_size) as u64);

            let mems = wrap_members(
                &encoded,
                c.member_offset,
                c.trailing_pad,
                &c.missing,
                c.seed,
            );
            let dev = RaidArrayDevice::new(geom, mems)
                .map_err(|e| format!("RaidArrayDevice::new failed: {e}"))?;
            verify_reads_and_bounds(&dev, &logical, c.chunk_size, nd * c.chunk_size, &c.reads)?;

            // Also verify too many missing disks fails cleanly with TooManyMissing.
            let too_many: Vec<usize> = if c.level == RaidLevel::Raid6 {
                vec![0, 1, 2]
            } else {
                vec![0, 1]
            };
            let bad_mems =
                wrap_members(&encoded, c.member_offset, c.trailing_pad, &too_many, c.seed);
            match RaidArrayDevice::new(geom, bad_mems) {
                Err(RaidError::TooManyMissing { missing, tolerated })
                    if missing == too_many.len() && missing > tolerated => {}
                other => {
                    return Err(format!(
                        "expected TooManyMissing for {too_many:?}, got {other:?}"
                    ))
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct NonParityCase {
    level: RaidLevel,
    n: usize,
    chunk_size: usize,
    raid10: Raid10Layout,
    member_chunks: usize,
    member_offset: usize,
    missing: Vec<usize>,
    reads: Vec<(usize, usize)>,
    seed: u64,
}

#[test]
fn prop_raid0_raid1_raid10_equivalence_and_bounds() {
    check_prop(
        "raid0_raid1_raid10_equivalence_and_bounds",
        0x5241_4944_3031_3130,
        96,
        |rng| {
            let level = *rng.choose(&[RaidLevel::Raid0, RaidLevel::Raid1, RaidLevel::Raid10]);
            let n = rng.range_usize(3, 7);
            let chunk_size = *rng.choose(&CHUNK_SIZES);
            let member_chunks = if chunk_size == 65536 {
                rng.range_usize(2, 4) * 2
            } else {
                rng.range_usize(3, 6) * 2
            };
            let member_offset = *rng.choose(&[0usize, 512, 4096, 16384]);

            let raid10 = if level == RaidLevel::Raid10 {
                let mut candidates = vec![
                    Raid10Layout {
                        near: 2,
                        far: 1,
                        offset: false,
                    },
                    Raid10Layout {
                        near: 1,
                        far: 2,
                        offset: false,
                    },
                    Raid10Layout {
                        near: 1,
                        far: 2,
                        offset: true,
                    },
                ];
                if n >= 4 {
                    candidates.push(Raid10Layout {
                        near: 2,
                        far: 2,
                        offset: false,
                    });
                }
                if n >= 3 {
                    candidates.push(Raid10Layout {
                        near: 3,
                        far: 1,
                        offset: false,
                    });
                }
                *rng.choose(&candidates)
            } else {
                Raid10Layout {
                    near: 2,
                    far: 1,
                    offset: false,
                }
            };

            let missing = match level {
                RaidLevel::Raid0 => Vec::new(),
                RaidLevel::Raid1 => {
                    // Keep at least 1 surviving mirror leg.
                    let survivor = rng.next_usize(n);
                    let mut gone = Vec::new();
                    for d in 0..n {
                        if d != survivor && rng.bool() {
                            gone.push(d);
                        }
                    }
                    gone
                }
                RaidLevel::Raid10 => {
                    // Pick a subset of missing disks such that every logical chunk still has >= 1 surviving copy.
                    let dev_size = member_chunks * chunk_size;
                    let array_chunks =
                        member_chunks / raid10.far as usize * n / raid10.near as usize;
                    let mut order: Vec<usize> = (0..n).collect();
                    rng.shuffle(&mut order);
                    let mut gone = Vec::new();
                    for d in order {
                        let mut trial = gone.clone();
                        trial.push(d);
                        let all_survive = (0..array_chunks).all(|c| {
                            raid10_copy_locations(n, raid10, chunk_size, dev_size, c)
                                .iter()
                                .any(|(disk, _)| !trial.contains(disk))
                        });
                        if all_survive && rng.bool() {
                            gone = trial;
                        }
                    }
                    gone
                }
                _ => unreachable!(),
            };

            let geom = RaidGeometry::new(level, n as u32, chunk_size as u64).with_raid10(raid10);
            let total = geom.array_size((member_chunks * chunk_size) as u64) as usize;
            let reads: Vec<(usize, usize)> = (0..6)
                .map(|_| {
                    let off = rng.next_usize(total.max(1));
                    let len = rng.range_usize(1, (total - off).min(3 * chunk_size).max(1));
                    (off, len)
                })
                .collect();

            NonParityCase {
                level,
                n,
                chunk_size,
                raid10,
                member_chunks,
                member_offset,
                missing,
                reads,
                seed: rng.next_u64(),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                out.push(s);
            }
            if c.member_offset > 0 {
                let mut s = c.clone();
                s.member_offset = 0;
                out.push(s);
            }
            out
        },
        |c| {
            let dev_size = c.member_chunks * c.chunk_size;
            let geom = RaidGeometry::new(c.level, c.n as u32, c.chunk_size as u64)
                .with_raid10(c.raid10)
                .with_member_size(dev_size as u64);
            let logical_len = geom.array_size(dev_size as u64) as usize;
            let logical = pattern(logical_len, c.seed);

            let encoded = match c.level {
                RaidLevel::Raid0 => encode_raid0(c.n, c.chunk_size, &logical),
                RaidLevel::Raid1 => vec![logical.clone(); c.n],
                RaidLevel::Raid10 => encode_raid10(c.n, c.raid10, c.chunk_size, dev_size, &logical),
                _ => unreachable!(),
            };

            let mems = wrap_members(&encoded, c.member_offset, 512, &c.missing, c.seed);
            let dev = RaidArrayDevice::new(geom, mems)
                .map_err(|e| format!("RaidArrayDevice::new failed: {e}"))?;
            verify_reads_and_bounds(&dev, &logical, c.chunk_size, 0, &c.reads)?;

            // Verify failure when too many disks are missing (never panics).
            match c.level {
                RaidLevel::Raid0 => {
                    let bad = wrap_members(&encoded, c.member_offset, 0, &[0], c.seed);
                    if !matches!(
                        RaidArrayDevice::new(geom, bad),
                        Err(RaidError::TooManyMissing {
                            missing: 1,
                            tolerated: 0
                        })
                    ) {
                        return Err("RAID 0 with 1 missing disk must fail".into());
                    }
                }
                RaidLevel::Raid1 => {
                    let all_gone: Vec<usize> = (0..c.n).collect();
                    let bad = wrap_members(&encoded, c.member_offset, 0, &all_gone, c.seed);
                    if !matches!(
                        RaidArrayDevice::new(geom, bad),
                        Err(RaidError::TooManyMissing { .. })
                    ) {
                        return Err("RAID 1 with all disks missing must fail".into());
                    }
                }
                RaidLevel::Raid10 => {
                    // Kill every disk holding a copy of logical chunk 0: reading chunk 0 must error cleanly.
                    let mut chunk0_disks: Vec<usize> =
                        raid10_copy_locations(c.n, c.raid10, c.chunk_size, dev_size, 0)
                            .into_iter()
                            .map(|(d, _)| d)
                            .collect();
                    chunk0_disks.sort_unstable();
                    chunk0_disks.dedup();
                    let bad = wrap_members(&encoded, c.member_offset, 0, &chunk0_disks, c.seed);
                    match RaidArrayDevice::new(geom, bad) {
                        Err(RaidError::TooManyMissing { .. }) => {}
                        Ok(broken) => {
                            let mut probe = vec![0u8; 512];
                            if broken.read_exact_at(0, &mut probe).is_ok() {
                                return Err(
                                    "RAID 10 with all copies of chunk 0 missing must fail read"
                                        .into(),
                                );
                            }
                        }
                        Err(e) => return Err(format!("unexpected RAID 10 error: {e}")),
                    }
                }
                _ => unreachable!(),
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 2: Rebuilding recovery_offset & active reshape

#[derive(Clone, Debug)]
struct RebuildCase {
    level: RaidLevel,
    n: usize,
    layout: ParityLayout,
    chunk_size: usize,
    stripes: usize,
    rebuilding_role: usize,
    extra_missing: Option<usize>,
    recovery_offset: usize,
    seed: u64,
}

#[test]
fn prop_md_rebuilding_recovery_offset_never_returns_stale_bytes() {
    check_prop(
        "md_rebuilding_recovery_offset",
        0x5245_4255_494C_4401,
        64,
        |rng| {
            let level = *rng.choose(&[
                RaidLevel::Raid1,
                RaidLevel::Raid4,
                RaidLevel::Raid5,
                RaidLevel::Raid6,
            ]);
            let n = match level {
                RaidLevel::Raid1 => rng.range_usize(2, 4),
                RaidLevel::Raid4 | RaidLevel::Raid5 => rng.range_usize(3, 6),
                RaidLevel::Raid6 => rng.range_usize(4, 6),
                _ => unreachable!(),
            };
            let layout = if level == RaidLevel::Raid4 {
                ParityLayout::ParityLast
            } else {
                *rng.choose(&ALL_PARITY_LAYOUTS)
            };
            let chunk_size = *rng.choose(&[4096usize, 16384, 65536]);
            let stripes = if chunk_size == 65536 { 3 } else { 4 };
            let member_bytes = stripes * chunk_size;
            let rebuilding_role = rng.next_usize(n);
            let extra_missing = if level == RaidLevel::Raid6 && rng.bool() {
                let mut m = rng.next_usize(n - 1);
                if m >= rebuilding_role {
                    m += 1;
                }
                Some(m)
            } else {
                None
            };
            // Sector-aligned recovery_offset anywhere in [0, member_bytes], including 0 and mid-chunk.
            let max_sectors = member_bytes / 512;
            let recovery_sectors = match rng.next_usize(4) {
                0 => 0,
                1 => (chunk_size / 512) * rng.range_usize(0, stripes),
                _ => rng.range_usize(0, max_sectors),
            };
            RebuildCase {
                level,
                n,
                layout,
                chunk_size,
                stripes,
                rebuilding_role,
                extra_missing,
                recovery_offset: recovery_sectors * 512,
                seed: rng.next_u64(),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                s.recovery_offset = s.recovery_offset.min(s.stripes * 4096);
                out.push(s);
            }
            if c.extra_missing.is_some() {
                let mut s = c.clone();
                s.extra_missing = None;
                out.push(s);
            }
            out
        },
        |c| {
            let member_bytes = c.stripes * c.chunk_size;
            let (md_level, logical_len) = match c.level {
                RaidLevel::Raid1 => (1, member_bytes),
                RaidLevel::Raid4 => (4, c.stripes * (c.n - 1) * c.chunk_size),
                RaidLevel::Raid5 => (5, c.stripes * (c.n - 1) * c.chunk_size),
                RaidLevel::Raid6 => (6, c.stripes * (c.n - 2) * c.chunk_size),
                _ => unreachable!(),
            };
            let logical = pattern(logical_len, c.seed);
            let encoded = if c.level == RaidLevel::Raid1 {
                vec![logical.clone(); c.n]
            } else {
                encode_parity(c.level, c.layout, c.n, c.chunk_size, &logical)
            };

            let mut uuid = [0u8; 16];
            SplitMix64::new(c.seed ^ 0x1111).fill_bytes(&mut uuid);
            let data_offset = 64 * KIB as u64;

            let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::new();
            for (role, data) in encoded.iter().enumerate() {
                if c.extra_missing == Some(role) {
                    continue;
                }
                let mut member_data = data.clone();
                let (feat, ro_sectors) = if role == c.rebuilding_role {
                    // Corrupt every byte past recovery_offset so any stale read is caught.
                    for b in &mut member_data[c.recovery_offset..] {
                        *b ^= 0xA5;
                    }
                    (
                        md::feature::RECOVERY_OFFSET,
                        (c.recovery_offset / 512) as u64,
                    )
                } else {
                    (0, 0)
                };
                let spec = MdV1Spec {
                    uuid,
                    level: md_level,
                    layout: if c.level == RaidLevel::Raid1 {
                        0
                    } else {
                        c.layout.md_code()
                    },
                    chunk: if c.level == RaidLevel::Raid1 {
                        0
                    } else {
                        c.chunk_size as u64
                    },
                    raid_disks: c.n as u32,
                    role: role as u16,
                    data_offset,
                    data_size: member_data.len() as u64,
                    sb_offset: 4096,
                    events: 25,
                    feature_map: feat,
                    recovery_offset_sectors: ro_sectors,
                    reshape_position_sectors: 0,
                };
                devs.push(mem(build_md_v12_image(&spec, &member_data)));
            }

            let arrays = md::assemble_md(&devs);
            if arrays.len() != 1 {
                return Err(format!("expected 1 array, got {}", arrays.len()));
            }
            let a = &arrays[0];
            if !a.warnings.iter().any(|w| w.contains("rebuilt")) {
                return Err(format!("missing rebuild warning: {:?}", a.warnings));
            }
            let dev = a
                .device
                .as_ref()
                .map_err(|e| format!("assemble failed: {e}"))?;

            // Check full read + ragged reads straddling recovery_offset.
            let mut reads = Vec::new();
            let ro = c.recovery_offset.min(logical.len().saturating_sub(1));
            reads.push((ro.saturating_sub(137), 512));
            reads.push((ro, 1024.min(logical.len() - ro)));
            let nd = if c.level == RaidLevel::Raid1 {
                1
            } else {
                c.n - if c.level == RaidLevel::Raid6 { 2 } else { 1 }
            };
            verify_reads_and_bounds(
                &**dev,
                &logical,
                c.chunk_size,
                if c.level == RaidLevel::Raid1 {
                    0
                } else {
                    nd * c.chunk_size
                },
                &reads,
            )
        },
    );
}

#[derive(Clone, Debug)]
struct ReshapeCase {
    md_level: i32,
    n: usize,
    chunk_size: usize,
    reshape_sectors: u64,
    flag_all_members: bool,
    flagged_role: usize,
    seed: u64,
}

#[test]
fn prop_md_active_reshape_refuses_silent_mount() {
    check_prop(
        "md_active_reshape_refuses_silent_mount",
        0x5245_5348_4150_4502,
        64,
        |rng| {
            let md_level = *rng.choose(&[0, 1, 4, 5, 6, 10]);
            let n = match md_level {
                0 | 1 | 10 => rng.range_usize(2, 5),
                4 | 5 => rng.range_usize(3, 6),
                6 => rng.range_usize(4, 6),
                _ => unreachable!(),
            };
            let chunk_size = *rng.choose(&[4096usize, 16384, 65536]);
            let reshape_sectors = rng.range_u64(0, 65536);
            let flag_all_members = rng.bool();
            let flagged_role = rng.next_usize(n);
            ReshapeCase {
                md_level,
                n,
                chunk_size,
                reshape_sectors,
                flag_all_members,
                flagged_role,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut uuid = [0u8; 16];
            SplitMix64::new(c.seed).fill_bytes(&mut uuid);
            let member_len = 2 * c.chunk_size;
            let data_offset = 64 * KIB as u64;
            let layout = match c.md_level {
                5 | 6 => 2,
                10 => 0x0102,
                _ => 0,
            };
            let devs: Vec<Arc<dyn BlockDevice>> = (0..c.n)
                .map(|role| {
                    let flagged = c.flag_all_members || role == c.flagged_role;
                    let spec = MdV1Spec {
                        uuid,
                        level: c.md_level,
                        layout,
                        chunk: if c.md_level == 1 {
                            0
                        } else {
                            c.chunk_size as u64
                        },
                        raid_disks: c.n as u32,
                        role: role as u16,
                        data_offset,
                        data_size: member_len as u64,
                        sb_offset: 4096,
                        events: 50,
                        feature_map: if flagged {
                            md::feature::RESHAPE_ACTIVE
                        } else {
                            0
                        },
                        recovery_offset_sectors: 0,
                        reshape_position_sectors: if flagged { c.reshape_sectors } else { 0 },
                    };
                    mem(build_md_v12_image(&spec, &vec![0u8; member_len]))
                })
                .collect();

            let sb = md::read_md_superblock(&*devs[c.flagged_role])
                .ok_or_else(|| "superblock not parsed".to_string())?;
            if !sb.reshape_active() || sb.reshape_position != Some(c.reshape_sectors * 512) {
                return Err(format!(
                    "expected reshape_active with pos {}, got {:?}/{:?}",
                    c.reshape_sectors * 512,
                    sb.reshape_active(),
                    sb.reshape_position
                ));
            }
            let arrays = md::assemble_md(&devs);
            if arrays.len() != 1 {
                return Err(format!("expected 1 array, got {}", arrays.len()));
            }
            let a = &arrays[0];
            match &a.device {
                Err(msg) if msg.contains("reshape") => {}
                other => {
                    return Err(format!(
                        "active reshape must be refused, got {:?}",
                        other.as_ref().map(|d| d.len())
                    ))
                }
            }
            if !a.warnings.iter().any(|w| w.contains("reshape")) {
                return Err(format!("missing reshape warning: {:?}", a.warnings));
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 3: Windows LDM RAID-5, GPT dynamic disks, VBLK fuzzing, mirror staleness

#[derive(Clone, Debug)]
struct LdmRaid5Case {
    n: usize,
    chunk_size: usize,
    stripes: usize,
    gpt_sector_size: Option<usize>,
    shuffle_order: Vec<usize>,
    seed: u64,
}

#[test]
fn prop_ldm_raid5_left_symmetric_and_gpt_dynamic_disks() {
    check_prop(
        "ldm_raid5_left_symmetric_and_gpt_dynamic_disks",
        0x4C44_4D52_3547_5054,
        64,
        |rng| {
            let n = rng.range_usize(3, 5);
            let chunk_size = *rng.choose(&[4096usize, 16384, 65536]);
            let stripes = if chunk_size == 65536 { 3 } else { 4 };
            let gpt_sector_size = *rng.choose(&[None, Some(512usize), Some(4096usize)]);
            let mut shuffle_order: Vec<usize> = (0..n).collect();
            rng.shuffle(&mut shuffle_order);
            LdmRaid5Case {
                n,
                chunk_size,
                stripes,
                gpt_sector_size,
                shuffle_order,
                seed: rng.next_u64(),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                out.push(s);
            }
            if c.n > 3 {
                let mut s = c.clone();
                s.n = 3;
                s.shuffle_order = vec![0, 1, 2];
                out.push(s);
            }
            out
        },
        |c| {
            let nd = c.n - 1;
            let logical_len = c.stripes * nd * c.chunk_size;
            let logical = pattern(logical_len, c.seed);
            let cols = encode_parity(
                RaidLevel::Raid5,
                ParityLayout::LeftSymmetric,
                c.n,
                c.chunk_size,
                &logical,
            );
            let col_sectors = (cols[0].len() / 512) as u64;
            let ls = 4096u64; // 2 MiB logical disk start (leaves room for GPT metadata partition)
            let data_sectors = col_sectors + 2048;
            // Ensure disk is at least 4 MiB so GPT LDM metadata PRIVHEAD is outside the last 2 MiB tail scan.
            let total_sectors = (ls + data_sectors + 4096).max((4 * MIB / 512) as u64);
            let cs = total_sectors - 2048;
            let group_guid = format!("99999999-1111-2222-3333-{:012x}", c.seed & 0xFFFF_FFFF_FFFF);
            let disk_guids: Vec<String> = (0..c.n)
                .map(|i| {
                    format!(
                        "11111111-aaaa-bbbb-cccc-{:010x}{i:02x}",
                        c.seed & 0xFF_FFFF_FFFF
                    )
                })
                .collect();

            let mut recs = Vec::new();
            for (i, g) in disk_guids.iter().enumerate() {
                recs.push(ldm_disk_rec(i as u64 + 1, &format!("Disk{}", i + 1), g));
            }
            recs.push(ldm_vol_rec(
                10,
                "Raid5Vol",
                "raid5",
                1,
                (logical_len / 512) as u64,
            ));
            recs.push(ldm_comp_rec(
                11,
                10,
                3,
                c.n as u64,
                (c.chunk_size / 512) as u64,
                c.n as u64,
                "ACTIVE",
            ));
            for i in 0..c.n {
                recs.push(ldm_part_rec(
                    20 + i as u64,
                    0,
                    0,
                    col_sectors,
                    11,
                    i as u64 + 1,
                    Some(i as u8),
                ));
            }

            let mut disk_devs: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(c.n);
            for i in 0..c.n {
                let mut disk = vec![0u8; total_sectors as usize * 512];
                let off = ls as usize * 512;
                disk[off..off + cols[i].len()].copy_from_slice(&cols[i]);
                write_ldm_disk(
                    &mut disk,
                    &disk_guids[i],
                    &group_guid,
                    ls,
                    cs,
                    &recs,
                    c.gpt_sector_size,
                );
                let dev = mem(disk);
                let ph = ldm::read_privhead(&*dev)
                    .ok_or_else(|| format!("PRIVHEAD not found for disk {i}"))?;
                if ph.disk_guid != disk_guids[i] {
                    return Err(format!(
                        "PRIVHEAD disk_guid mismatch: {} != {}",
                        ph.disk_guid, disk_guids[i]
                    ));
                }
                disk_devs.push(dev);
            }

            // Shuffled intact assembly.
            let shuffled: Vec<Arc<dyn BlockDevice>> = c
                .shuffle_order
                .iter()
                .map(|&i| disk_devs[i].clone())
                .collect();
            let groups = ldm::assemble_ldm(&shuffled);
            if groups.len() != 1 || groups[0].volumes.len() != 1 {
                return Err(format!("unexpected LDM groups/volumes: {}", groups.len()));
            }
            let vol = &groups[0].volumes[0];
            if vol.kind != LdmVolumeKind::Raid5 {
                return Err(format!("expected Raid5, got {:?}", vol.kind));
            }
            let intact_dev = vol
                .device
                .as_ref()
                .map_err(|e| format!("intact LDM RAID-5 failed: {e}"))?;
            if read_all(&**intact_dev)? != logical {
                return Err("intact LDM RAID-5 payload mismatch".into());
            }

            // Verify LeftAsymmetric produces different bytes (proves LeftSymmetric rotation).
            let asym_groups = ldm::assemble_ldm_with(&shuffled, ParityLayout::LeftAsymmetric);
            let asym_dev = asym_groups[0].volumes[0]
                .device
                .as_ref()
                .map_err(|e| format!("asym failed: {e}"))?;
            if read_all(&**asym_dev)? == logical {
                return Err("LeftAsymmetric unexpectedly matched LeftSymmetric payload".into());
            }

            // Degraded assembly: remove each member in turn.
            for gone in 0..c.n {
                let deg_devs: Vec<Arc<dyn BlockDevice>> = disk_devs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != gone)
                    .map(|(_, d)| d.clone())
                    .collect();
                let deg_groups = ldm::assemble_ldm(&deg_devs);
                let deg_dev = deg_groups[0].volumes[0]
                    .device
                    .as_ref()
                    .map_err(|e| format!("degraded (missing {gone}) failed: {e}"))?;
                if read_all(&**deg_dev)? != logical {
                    return Err(format!("degraded (missing {gone}) payload mismatch"));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct HostileVblkCase {
    vblk_size: u32,
    vblk_off: u32,
    last_seq: u32,
    bogus_entries: Vec<(u32, u16, u16)>,
    bit_flips: Vec<(usize, u8)>,
    preserve_valid_vol: bool,
    seed: u64,
}

#[test]
fn prop_ldm_hostile_vblk_fragment_fuzzing() {
    check_prop(
        "ldm_hostile_vblk_fragment_fuzzing",
        0x5642_4C4B_4655_5A5A,
        128,
        |rng| {
            let preserve_valid_vol = rng.bool();
            let vblk_size = if preserve_valid_vol {
                128
            } else {
                *rng.choose(&[0u32, 32, 64, 128, 256, 512, 1024, u32::MAX])
            };
            let vblk_off = if preserve_valid_vol {
                512
            } else {
                *rng.choose(&[0u32, 128, 512, 4096, 65536, u32::MAX])
            };
            let extra = rng.range_usize(4, 48);
            let last_seq = if preserve_valid_vol {
                (16 + extra) as u32
            } else {
                *rng.choose(&[0u32, 1, 64, 512, 1 << 19, (1 << 20) + 5, u32::MAX])
            };
            let bogus_entries: Vec<(u32, u16, u16)> = (0..extra)
                .map(|k| {
                    let group = match rng.next_usize(4) {
                        0 => 0x2000 + k as u32, // distinct groups
                        1 => 0x2000,            // shared group (triggers mismatched num)
                        2 => 0x2000 + (k as u32 % 3),
                        _ => rng.next_u64() as u32,
                    };
                    let num = match rng.next_usize(5) {
                        0 => u16::MAX,
                        1 => rng.range_usize(1000, 65535) as u16,
                        2 => 0,
                        3 => rng.range_usize(2, 12) as u16,
                        _ => rng.next_u64() as u16,
                    };
                    let rec = match rng.next_usize(4) {
                        0 => 0,
                        1 => num, // out-of-range rec == num
                        2 => u16::MAX,
                        _ => rng.range_usize(0, 16) as u16,
                    };
                    (group, rec, num)
                })
                .collect();
            let flip_count = if preserve_valid_vol {
                0
            } else {
                rng.range_usize(0, 24)
            };
            let bit_flips: Vec<(usize, u8)> = (0..flip_count)
                .map(|_| (rng.next_usize(32 * KIB), (1u8) << rng.next_usize(8)))
                .collect();
            HostileVblkCase {
                vblk_size,
                vblk_off,
                last_seq,
                bogus_entries,
                bit_flips,
                preserve_valid_vol,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.bogus_entries.len() > 2 {
                let mut s = c.clone();
                s.bogus_entries.truncate(s.bogus_entries.len() / 2);
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let size = 2 * MIB;
            let ls = 256u64;
            let cs = (size / 512) as u64 - 2048;
            let g1 = "22222222-aaaa-bbbb-cccc-000000000001";
            let grp = "88888888-0000-1111-2222-333333333333";
            let payload = pattern(16 * KIB, c.seed);
            let mut disk = vec![0u8; size];
            let data_off = ls as usize * 512;
            disk[data_off..data_off + payload.len()].copy_from_slice(&payload);

            let recs = vec![
                ldm_disk_rec(1, "Disk1", g1),
                ldm_vol_rec(10, "SimpleVol", "gen", 1, (payload.len() / 512) as u64),
                ldm_comp_rec(11, 10, 2, 1, 0, 0, "ACTIVE"),
                ldm_part_rec(12, 0, 0, (payload.len() / 512) as u64, 11, 1, None),
            ];
            write_ldm_disk(&mut disk, g1, grp, ls, cs, &recs, None);

            let vmdb = (cs as usize + OFF_VMDB as usize) * 512;
            if c.preserve_valid_vol {
                let orig_last_seq = u32::from_be_bytes([
                    disk[vmdb + 4],
                    disk[vmdb + 5],
                    disk[vmdb + 6],
                    disk[vmdb + 7],
                ]) as usize;
                let new_last_seq = orig_last_seq + c.bogus_entries.len();
                disk[vmdb + 4..vmdb + 8].copy_from_slice(&(new_last_seq as u32).to_be_bytes());
                for (k, &(group, rec, num)) in c.bogus_entries.iter().enumerate() {
                    let o = vmdb + (orig_last_seq + k) * 128;
                    if o + 128 <= disk.len() {
                        disk[o..o + 4].copy_from_slice(ldm::VBLK_MAGIC);
                        disk[o + 8..o + 12].copy_from_slice(&group.to_be_bytes());
                        disk[o + 0x0C..o + 0x0E].copy_from_slice(&rec.to_be_bytes());
                        disk[o + 0x0E..o + 0x10].copy_from_slice(&num.to_be_bytes());
                    }
                }
                let groups = ldm::assemble_ldm(&[mem(disk)]);
                if groups.len() != 1 || groups[0].volumes.len() != 1 {
                    return Err(format!(
                        "valid volume lost amid hostile fragments: {:?}",
                        groups.len()
                    ));
                }
                let dev = groups[0].volumes[0]
                    .device
                    .as_ref()
                    .map_err(|e| format!("valid volume failed: {e}"))?;
                if read_all(&**dev)? != payload {
                    return Err("valid volume payload corrupted".into());
                }
            } else {
                disk[vmdb + 4..vmdb + 8].copy_from_slice(&c.last_seq.to_be_bytes());
                disk[vmdb + 8..vmdb + 12].copy_from_slice(&c.vblk_size.to_be_bytes());
                disk[vmdb + 12..vmdb + 16].copy_from_slice(&c.vblk_off.to_be_bytes());
                let step = (c.vblk_size as usize).clamp(64, 512);
                let start = vmdb + 512;
                for (k, &(group, rec, num)) in c.bogus_entries.iter().enumerate() {
                    let o = start + k * step;
                    if o + 16 <= disk.len() {
                        disk[o..o + 4].copy_from_slice(ldm::VBLK_MAGIC);
                        disk[o + 8..o + 12].copy_from_slice(&group.to_be_bytes());
                        disk[o + 0x0C..o + 0x0E].copy_from_slice(&rec.to_be_bytes());
                        disk[o + 0x0E..o + 0x10].copy_from_slice(&num.to_be_bytes());
                    }
                }
                for &(rel_off, mask) in &c.bit_flips {
                    let o = vmdb + rel_off;
                    if o < disk.len() {
                        disk[o] ^= mask;
                    }
                }
                // Must never panic or exhaust memory.
                let groups = ldm::assemble_ldm(&[mem(disk)]);
                for g in groups {
                    for v in g.volumes {
                        if let Ok(d) = v.device {
                            let mut probe = vec![0u8; 512];
                            let _ = d.read_at(0, &mut probe);
                        }
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct MirrorStaleCase {
    members: usize,
    fresh_idx: usize,
    stale_states: Vec<&'static str>,
    drop_one_stale: bool,
    apple_seqs: Vec<u64>,
    duplicate_stale_apple: bool,
    shuffle_order: Vec<usize>,
    seed: u64,
}

#[test]
fn prop_ldm_and_apple_raid_mirror_staleness() {
    check_prop(
        "ldm_and_apple_raid_mirror_staleness",
        0x5354_414C_454D_4952,
        64,
        |rng| {
            let members = rng.range_usize(2, 4);
            let fresh_idx = rng.next_usize(members);
            let stale_pool = ["STALE", "NEEDSYNC", "OFFLINE", "RECOVER"];
            let stale_states: Vec<&'static str> = (0..members)
                .map(|i| {
                    if i == fresh_idx {
                        if rng.bool() {
                            "ACTIVE"
                        } else {
                            ""
                        }
                    } else {
                        *rng.choose(&stale_pool)
                    }
                })
                .collect();
            let drop_one_stale = members >= 3 && rng.bool();
            let max_seq = rng.range_u64(20, 500);
            let apple_seqs: Vec<u64> = (0..members)
                .map(|i| {
                    if i == fresh_idx {
                        max_seq
                    } else {
                        rng.range_u64(1, max_seq - 1)
                    }
                })
                .collect();
            let duplicate_stale_apple = rng.bool();
            let mut shuffle_order: Vec<usize> = (0..members).collect();
            rng.shuffle(&mut shuffle_order);
            MirrorStaleCase {
                members,
                fresh_idx,
                stale_states,
                drop_one_stale,
                apple_seqs,
                duplicate_stale_apple,
                shuffle_order,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.members > 2 {
                let mut s = c.clone();
                s.members = 2;
                s.fresh_idx = 1;
                s.stale_states = vec!["STALE", "ACTIVE"];
                s.drop_one_stale = false;
                s.apple_seqs = vec![1, 10];
                s.shuffle_order = vec![0, 1];
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            // --- Part A: Windows LDM mirror staleness ---
            let data = pattern(64 * KIB, c.seed);
            let sectors = (data.len() / 512) as u64;
            let size = 2 * MIB;
            let ls = 256u64;
            let cs = (size / 512) as u64 - 2048;
            let grp = "77777777-1111-2222-3333-444444444444";
            let guids: Vec<String> = (0..c.members)
                .map(|i| format!("33333333-aaaa-bbbb-cccc-0000000000{i:02}"))
                .collect();

            let mut recs = Vec::new();
            for (i, g) in guids.iter().enumerate() {
                recs.push(ldm_disk_rec(i as u64 + 1, &format!("D{i}"), g));
            }
            recs.push(ldm_vol_rec(
                10,
                "MirrorVol",
                "gen",
                c.members as u64,
                sectors,
            ));
            for (i, &state) in c.stale_states.iter().enumerate().take(c.members) {
                let comp_id = 20 + i as u64;
                recs.push(ldm_comp_rec(comp_id, 10, 2, 1, 0, 0, state));
                recs.push(ldm_part_rec(
                    40 + i as u64,
                    0,
                    0,
                    sectors,
                    comp_id,
                    i as u64 + 1,
                    None,
                ));
            }

            let dropped_stale = if c.drop_one_stale {
                (0..c.members).find(|&i| i != c.fresh_idx)
            } else {
                None
            };
            let mut ldm_devs = Vec::new();
            for (i, guid) in guids.iter().enumerate() {
                if dropped_stale == Some(i) {
                    continue;
                }
                let mut disk = vec![0u8; size];
                let off = ls as usize * 512;
                if i == c.fresh_idx {
                    disk[off..off + data.len()].copy_from_slice(&data);
                } else {
                    disk[off..off + data.len()].fill(0xEE ^ (i as u8));
                }
                write_ldm_disk(&mut disk, guid, grp, ls, cs, &recs, None);
                ldm_devs.push(mem(disk));
            }
            let ldm_groups = ldm::assemble_ldm(&ldm_devs);
            if ldm_groups.len() != 1 || ldm_groups[0].volumes.len() != 1 {
                return Err("expected 1 LDM group with 1 mirror volume".into());
            }
            let g = &ldm_groups[0];
            if g.volumes[0].kind != LdmVolumeKind::Mirrored {
                return Err(format!("expected Mirrored, got {:?}", g.volumes[0].kind));
            }
            if !g.warnings.iter().any(|w| w.contains("stale")) {
                return Err(format!("missing LDM stale warning: {:?}", g.warnings));
            }
            let ldm_dev = g.volumes[0]
                .device
                .as_ref()
                .map_err(|e| format!("LDM mirror failed: {e}"))?;
            if read_all(&**ldm_dev)? != data {
                return Err("LDM mirror returned stale bytes instead of fresh copy".into());
            }

            // --- Part B: AppleRAID mirror staleness ---
            let chunk = 32 * KIB as u64;
            let apple_uuids: Vec<String> = (0..c.members)
                .map(|i| format!("0000000{i}-AAAA-BBBB-CCCC-DDDDEEEEFFFF"))
                .collect();
            let set_uuid = "9E6C2A4B-1111-2222-3333-444455556666".to_string();
            let mut apple_devs = Vec::new();
            for &i in &c.shuffle_order {
                let bytes = if i == c.fresh_idx {
                    data.clone()
                } else {
                    vec![0xDD ^ (i as u8); data.len()]
                };
                let info = AppleRaidMember {
                    set_uuid: set_uuid.clone(),
                    member_uuid: apple_uuids[i].clone(),
                    set_name: "MirrorSet".into(),
                    level: AppleRaidLevel::Mirror,
                    chunk_size: chunk,
                    chunk_count: data.len() as u64 / chunk,
                    members: apple_uuids.clone(),
                    sequence: c.apple_seqs[i],
                    header_offset: 0,
                };
                apple_devs.push(mem(build_apple_raid_member_image(&info, &bytes)));
            }
            if c.duplicate_stale_apple {
                // An older clone claiming the SAME member_uuid as the fresh member must lose.
                let clone_info = AppleRaidMember {
                    set_uuid,
                    member_uuid: apple_uuids[c.fresh_idx].clone(),
                    set_name: "MirrorSet".into(),
                    level: AppleRaidLevel::Mirror,
                    chunk_size: chunk,
                    chunk_count: data.len() as u64 / chunk,
                    members: apple_uuids.clone(),
                    sequence: c.apple_seqs[c.fresh_idx] - 1,
                    header_offset: 0,
                };
                apple_devs.insert(
                    0,
                    mem(build_apple_raid_member_image(
                        &clone_info,
                        &vec![0xBA; data.len()],
                    )),
                );
            }
            let sets = apple::assemble_apple_raid(&apple_devs);
            if sets.len() != 1 {
                return Err(format!("expected 1 AppleRAID set, got {}", sets.len()));
            }
            let s = &sets[0];
            if s.info.sequence != c.apple_seqs[c.fresh_idx] {
                return Err(format!(
                    "AppleRAID picked wrong max sequence: {} != {}",
                    s.info.sequence, c.apple_seqs[c.fresh_idx]
                ));
            }
            if !s.warnings.iter().any(|w| w.contains("stale")) {
                return Err(format!("missing AppleRAID stale warning: {:?}", s.warnings));
            }
            let apple_dev = s
                .device
                .as_ref()
                .map_err(|e| format!("AppleRAID mirror failed: {e}"))?;
            if read_all(&**apple_dev)? != data {
                return Err("AppleRAID mirror returned stale bytes instead of fresh copy".into());
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 4: md 0.90 linear bounds & stale event ordering

#[derive(Clone, Debug)]
struct Md090LinearCase {
    chunk_size: usize,
    member_lens: Vec<usize>,
    big_endian: bool,
    seed: u64,
}

#[test]
fn prop_md_v090_linear_bounds() {
    check_prop(
        "md_v090_linear_bounds",
        0x4D44_3039_304C_494E,
        64,
        |rng| {
            let n = rng.range_usize(2, 5);
            let chunk_size = *rng.choose(&[4096usize, 16384, 32768, 65536]);
            let member_lens: Vec<usize> = (0..n)
                .map(|_| {
                    // Arbitrary sector-aligned lengths >= 256 KiB with non-chunk-aligned remainders.
                    let base = rng.range_usize(256, 768) * KIB;
                    let odd_tail = rng.next_usize(128) * 512;
                    base + odd_tail
                })
                .collect();
            Md090LinearCase {
                chunk_size,
                member_lens,
                big_endian: rng.bool(),
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.member_lens.len() > 2 {
                let mut s = c.clone();
                s.member_lens.pop();
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let mut uuid = [0u8; 16];
            SplitMix64::new(c.seed).fill_bytes(&mut uuid);
            let n = c.member_lens.len();
            let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::with_capacity(n);
            let mut expect = Vec::new();
            for (role, &len) in c.member_lens.iter().enumerate() {
                let mut d = pattern(len, c.seed ^ ((role as u64 + 1) * 0x5555));
                let sb_off = md::v090_offset(len as u64)
                    .ok_or_else(|| format!("v090_offset None for len {len}"))?;
                let sb = build_md_v090_sb(
                    uuid,
                    -1,
                    0,
                    c.chunk_size as u32,
                    n as u32,
                    role as u32,
                    (len / 1024) as u32, // deliberately full device size: must NOT be trusted!
                    12,
                    c.big_endian,
                );
                d[sb_off as usize..sb_off as usize + 4096].copy_from_slice(&sb);
                let used = (sb_off / c.chunk_size as u64) * c.chunk_size as u64;
                if used > sb_off {
                    return Err("used exceeded sb_offset".into());
                }
                let dev = mem(d.clone());
                let parsed = md::read_md_superblock(&*dev)
                    .ok_or_else(|| "0.90 superblock not parsed".to_string())?;
                if parsed.version != MdVersion::V0_90 || !parsed.checksum_ok {
                    return Err(format!("bad 0.90 parse: {parsed:?}"));
                }
                if parsed.data_size != used {
                    return Err(format!(
                        "0.90 linear data_size {} != expected rounded sb_offset {}",
                        parsed.data_size, used
                    ));
                }
                expect.extend_from_slice(&d[..used as usize]);
                devs.push(dev);
            }
            let arrays = md::assemble_md(&devs);
            if arrays.len() != 1 {
                return Err(format!("expected 1 array, got {}", arrays.len()));
            }
            let dev = arrays[0]
                .device
                .as_ref()
                .map_err(|e| format!("0.90 linear assemble failed: {e}"))?;
            if dev.len() != expect.len() as u64 {
                return Err(format!(
                    "linear len {} != expected {}",
                    dev.len(),
                    expect.len()
                ));
            }
            let got = read_all(&**dev)?;
            if got != expect {
                return Err("linear payload diverged from expected prefix".into());
            }
            // Reading past dev.len() must return Ok(0) and never expose superblock bytes.
            let mut probe = [0u8; 64];
            if dev
                .read_at(dev.len(), &mut probe)
                .map_err(|e| e.to_string())?
                != 0
            {
                return Err("read_at past linear end returned bytes".into());
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct StaleOrderCase {
    level: RaidLevel,
    n: usize,
    layout: ParityLayout,
    chunk_size: usize,
    stale_roles: Vec<usize>,
    stale_events: Vec<u64>,
    shuffle_order: Vec<usize>,
    seed: u64,
}

#[test]
fn prop_md_stale_member_event_ordering() {
    check_prop(
        "md_stale_member_event_ordering",
        0x5354_414C_4545_5654,
        64,
        |rng| {
            let level = *rng.choose(&[RaidLevel::Raid5, RaidLevel::Raid6]);
            let n = if level == RaidLevel::Raid6 {
                rng.range_usize(4, 6)
            } else {
                rng.range_usize(3, 6)
            };
            let layout = *rng.choose(&ALL_PARITY_LAYOUTS);
            let chunk_size = *rng.choose(&[4096usize, 16384]);
            let tolerated = if level == RaidLevel::Raid6 { 2 } else { 1 };
            // Need at least tolerated + 1 stale roles so the array must force-add >= 1 stale member
            // and ignore >= 1 older stale member.
            let num_stale = rng.range_usize(tolerated + 1, n - 1);
            let mut roles: Vec<usize> = (0..n).collect();
            rng.shuffle(&mut roles);
            let stale_roles = roles[..num_stale].to_vec();

            // Distinct event counts strictly below max_events - 1 (max_events = 1000).
            let mut ev_pool: Vec<u64> = (0..num_stale)
                .map(|i| 10 + (i as u64) * 37 + rng.range_u64(0, 30))
                .collect();
            rng.shuffle(&mut ev_pool);

            let mut shuffle_order: Vec<usize> = (0..n).collect();
            rng.shuffle(&mut shuffle_order);

            StaleOrderCase {
                level,
                n,
                layout,
                chunk_size,
                stale_roles,
                stale_events: ev_pool,
                shuffle_order,
                seed: rng.next_u64(),
            }
        },
        |c| {
            if c.chunk_size > 4096 {
                let mut s = c.clone();
                s.chunk_size = 4096;
                vec![s]
            } else {
                Vec::new()
            }
        },
        |c| {
            let max_events = 1000u64;
            let tolerated = if c.level == RaidLevel::Raid6 { 2 } else { 1 };
            let md_level = if c.level == RaidLevel::Raid6 { 6 } else { 5 };
            let nd = c.n - tolerated;
            let stripes = 3usize;
            let logical = pattern(stripes * nd * c.chunk_size, c.seed);
            let encoded = encode_parity(c.level, c.layout, c.n, c.chunk_size, &logical);

            // Rank stale roles by events descending: the freshest (num_stale - tolerated) roles
            // will be force-added; the oldest `tolerated` roles will remain ignored/missing.
            let mut ranked_stale: Vec<(usize, u64)> = c
                .stale_roles
                .iter()
                .copied()
                .zip(c.stale_events.iter().copied())
                .collect();
            ranked_stale.sort_by_key(|&(_, ev)| std::cmp::Reverse(ev));
            let need_force = ranked_stale.len() - tolerated;
            let forced_roles: Vec<usize> =
                ranked_stale[..need_force].iter().map(|&(r, _)| r).collect();
            let mut ignored_roles: Vec<u32> = ranked_stale[need_force..]
                .iter()
                .map(|&(r, _)| r as u32)
                .collect();
            ignored_roles.sort_unstable();

            let mut uuid = [0u8; 16];
            SplitMix64::new(c.seed ^ 0xBEEF).fill_bytes(&mut uuid);
            let data_offset = 64 * KIB as u64;

            let devs: Vec<Arc<dyn BlockDevice>> = c
                .shuffle_order
                .iter()
                .map(|&role| {
                    let (events, bytes) =
                        if let Some(pos) = c.stale_roles.iter().position(|&r| r == role) {
                            let ev = c.stale_events[pos];
                            if forced_roles.contains(&role) {
                                // Fresher stale member holds valid data.
                                (ev, encoded[role].clone())
                            } else {
                                // Older stale member holds corrupted garbage — must NOT be chosen!
                                (ev, vec![0xE7u8; encoded[role].len()])
                            }
                        } else {
                            (max_events, encoded[role].clone())
                        };
                    let spec = MdV1Spec {
                        uuid,
                        level: md_level,
                        layout: c.layout.md_code(),
                        chunk: c.chunk_size as u64,
                        raid_disks: c.n as u32,
                        role: role as u16,
                        data_offset,
                        data_size: bytes.len() as u64,
                        sb_offset: 4096,
                        events,
                        feature_map: 0,
                        recovery_offset_sectors: 0,
                        reshape_position_sectors: 0,
                    };
                    mem(build_md_v12_image(&spec, &bytes))
                })
                .collect();

            let arrays = md::assemble_md(&devs);
            if arrays.len() != 1 {
                return Err(format!("expected 1 array, got {}", arrays.len()));
            }
            let a = &arrays[0];
            if a.missing != ignored_roles {
                return Err(format!(
                    "expected missing={ignored_roles:?}, got {:?}",
                    a.missing
                ));
            }
            for &r in &forced_roles {
                let needle = format!("using stale member for role {r}");
                if !a.warnings.iter().any(|w| w.contains(&needle)) {
                    return Err(format!("missing warning {needle:?} in {:?}", a.warnings));
                }
            }
            for &r in &ignored_roles {
                let needle = format!("ignoring stale member for role {r}");
                if !a.warnings.iter().any(|w| w.contains(&needle)) {
                    return Err(format!("missing warning {needle:?} in {:?}", a.warnings));
                }
            }
            let dev = a
                .device
                .as_ref()
                .map_err(|e| format!("forced stale assembly failed: {e}"))?;
            if read_all(&**dev)? != logical {
                return Err("forced stale assembly returned wrong bytes".into());
            }
            Ok(())
        },
    );
}

// ------------------------------------------------------------------ Property 5: Stacked LVM-over-md

#[derive(Clone, Debug)]
struct StackedLvmCase {
    version: MdVersion,
    level: RaidLevel,
    n: usize,
    chunk_size: usize,
    extents: usize,
    wrap_mda: bool,
    degraded: bool,
    with_plain_pv: bool,
    seed: u64,
}

#[test]
fn prop_stacked_lvm_over_md_hides_raw_members() {
    check_prop(
        "stacked_lvm_over_md_hides_raw_members",
        0x4C56_4D4F_4E4D_4405,
        64,
        |rng| {
            // End-of-device superblocks (0.90 and 1.0) leave LVM LABELONE visible on raw md members!
            let version = *rng.choose(&[MdVersion::V0_90, MdVersion::V1_0]);
            let level = *rng.choose(&[RaidLevel::Raid0, RaidLevel::Raid1, RaidLevel::Raid5]);
            let n = match level {
                RaidLevel::Raid0 | RaidLevel::Raid1 => rng.range_usize(2, 3),
                RaidLevel::Raid5 => rng.range_usize(3, 4),
                _ => unreachable!(),
            };
            let chunk_size = *rng.choose(&[16384usize, 65536]);
            let extents = rng.range_usize(2, 4);
            let degraded = level != RaidLevel::Raid0 && rng.bool();
            StackedLvmCase {
                version,
                level,
                n,
                chunk_size,
                extents,
                wrap_mda: rng.bool(),
                degraded,
                with_plain_pv: rng.bool(),
                seed: rng.next_u64(),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.with_plain_pv {
                let mut s = c.clone();
                s.with_plain_pv = false;
                out.push(s);
            }
            if c.extents > 2 {
                let mut s = c.clone();
                s.extents = 2;
                out.push(s);
            }
            out
        },
        |c| {
            let ext_bytes = 64 * KIB;
            let lv_payload = pattern(c.extents * ext_bytes, c.seed);
            let pv_uuid = "MMMMMMmmmmNNNNnnnnOOOOooooPPPPpp";
            let vg_txt = single_pv_vg_text(
                "vgmd",
                "DDDDDD-1111-2222-3333-4444-5555-666666",
                "root",
                pv_uuid,
                c.extents as u64,
            );
            let mut pv_img = build_lvm_pv_image(pv_uuid, &vg_txt, &lv_payload, c.wrap_mda);

            // Pad pv_img to a whole number of md stripes.
            let stripe_unit = match c.level {
                RaidLevel::Raid1 => c.chunk_size,
                RaidLevel::Raid0 => c.n * c.chunk_size,
                RaidLevel::Raid5 => (c.n - 1) * c.chunk_size,
                _ => unreachable!(),
            };
            let padded_len = pv_img.len().div_ceil(stripe_unit) * stripe_unit;
            pv_img.resize(padded_len, 0);

            let member_data = match c.level {
                RaidLevel::Raid0 => encode_raid0(c.n, c.chunk_size, &pv_img),
                RaidLevel::Raid1 => vec![pv_img.clone(); c.n],
                RaidLevel::Raid5 => encode_parity(
                    RaidLevel::Raid5,
                    ParityLayout::LeftSymmetric,
                    c.n,
                    c.chunk_size,
                    &pv_img,
                ),
                _ => unreachable!(),
            };

            let mut md_uuid = [0u8; 16];
            SplitMix64::new(c.seed ^ 0x7777).fill_bytes(&mut md_uuid);
            let md_level = match c.level {
                RaidLevel::Raid0 => 0,
                RaidLevel::Raid1 => 1,
                RaidLevel::Raid5 => 5,
                _ => unreachable!(),
            };
            let md_layout = if c.level == RaidLevel::Raid5 { 2 } else { 0 };

            let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::new();
            let mut raw_member_looks_like_pv = false;
            for (role, data) in member_data.iter().enumerate() {
                if c.degraded && role == c.n - 1 {
                    continue;
                }
                let img = match c.version {
                    MdVersion::V1_0 => {
                        let total_len = data.len() + 64 * KIB;
                        let mut buf = vec![0u8; total_len];
                        buf[..data.len()].copy_from_slice(data);
                        let off = md::v10_offset(total_len as u64).unwrap();
                        let spec = MdV1Spec {
                            uuid: md_uuid,
                            level: md_level,
                            layout: md_layout,
                            chunk: if c.level == RaidLevel::Raid1 {
                                0
                            } else {
                                c.chunk_size as u64
                            },
                            raid_disks: c.n as u32,
                            role: role as u16,
                            data_offset: 0,
                            data_size: data.len() as u64,
                            sb_offset: off,
                            events: 15,
                            feature_map: 0,
                            recovery_offset_sectors: 0,
                            reshape_position_sectors: 0,
                        };
                        let sb = build_md_v1_sb(&spec);
                        buf[off as usize..off as usize + 4096].copy_from_slice(&sb);
                        buf
                    }
                    MdVersion::V0_90 => {
                        let total_len = data.len() + 128 * KIB;
                        let mut buf = vec![0u8; total_len];
                        buf[..data.len()].copy_from_slice(data);
                        let off = md::v090_offset(total_len as u64).unwrap();
                        let sb = build_md_v090_sb(
                            md_uuid,
                            md_level,
                            md_layout,
                            if c.level == RaidLevel::Raid1 {
                                0
                            } else {
                                c.chunk_size as u32
                            },
                            c.n as u32,
                            role as u32,
                            (data.len() / 1024) as u32,
                            15,
                            false,
                        );
                        buf[off as usize..off as usize + 4096].copy_from_slice(&sb);
                        buf
                    }
                    _ => unreachable!(),
                };
                let d = mem(img);
                if lvm::read_pv_label(&*d).is_some() {
                    raw_member_looks_like_pv = true;
                }
                devs.push(d);
            }
            if !raw_member_looks_like_pv {
                return Err("test setup error: expected raw md member to show LVM PV label".into());
            }

            let plain_payload = if c.with_plain_pv {
                let p = pattern(2 * ext_bytes, c.seed ^ 0xCAFE);
                let plain_uuid = "PPPPPPppppQQQQqqqqRRRRrrrrSSSSss";
                let plain_txt = single_pv_vg_text(
                    "vgplain",
                    "EEEEEE-1111-2222-3333-4444-5555-666666",
                    "data",
                    plain_uuid,
                    2,
                );
                devs.push(mem(build_lvm_pv_image(plain_uuid, &plain_txt, &p, false)));
                Some(p)
            } else {
                None
            };

            let mut rng = SplitMix64::new(c.seed ^ 0x9999);
            rng.shuffle(&mut devs);

            let vols = assemble_all(&devs);
            let md_vols: Vec<_> = vols.iter().filter(|v| v.kind == MemberKind::Md).collect();
            let lvm_vols: Vec<_> = vols
                .iter()
                .filter(|v| v.kind == MemberKind::LvmPv)
                .collect();

            if md_vols.len() != 1 {
                return Err(format!("expected 1 md volume, got {}", md_vols.len()));
            }
            let expected_lvm_count = if c.with_plain_pv { 2 } else { 1 };
            if lvm_vols.len() != expected_lvm_count {
                return Err(format!(
                    "expected {expected_lvm_count} LVM volume(s), got {}: {:?}",
                    lvm_vols.len(),
                    lvm_vols.iter().map(|v| &v.name).collect::<Vec<_>>()
                ));
            }
            let md_lv = lvm_vols
                .iter()
                .find(|v| v.name == "vgmd/root")
                .ok_or_else(|| "vgmd/root not found".to_string())?;
            if md_lv.warnings.iter().any(|w| w.contains("duplicate PV")) {
                return Err(format!(
                    "raw md member leaked as duplicate PV: {:?}",
                    md_lv.warnings
                ));
            }
            let lv_dev = md_lv
                .device
                .as_ref()
                .map_err(|e| format!("vgmd/root device err: {e}"))?;
            if read_all(&**lv_dev)? != lv_payload {
                return Err("stacked LVM-over-md payload mismatch".into());
            }

            if let Some(expected_plain) = plain_payload {
                let plain_lv = lvm_vols
                    .iter()
                    .find(|v| v.name == "vgplain/data")
                    .ok_or_else(|| "vgplain/data not found".to_string())?;
                let pdev = plain_lv
                    .device
                    .as_ref()
                    .map_err(|e| format!("vgplain/data err: {e}"))?;
                if read_all(&**pdev)? != expected_plain {
                    return Err("plain LVM volume payload mismatch".into());
                }
            }
            Ok(())
        },
    );
}
