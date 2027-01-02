//! Byte-exact assembly tests on synthetic members built by independent encoders.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]

use std::sync::Arc;

use bib_io::{BlockDevice, MemoryBlockDevice};

use crate::apple::{self, AppleRaidLevel, AppleRaidMember, CoreStorageExtent, CoreStorageMap};
use crate::engine::{
    LinearDevice, ParityLayout, Raid10Layout, RaidArrayDevice, RaidGeometry, RaidLevel, RaidMember,
};
use crate::error::RaidError;
use crate::ldm::{self, testgen as lg, LdmVolumeKind};
use crate::lvm::{self, lvm_crc};
use crate::md;
use crate::spaces::{self, Resiliency, SlabGroup, SlabLocation, StorageSpaceLayout};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut v: Vec<u8> = (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    for (i, c) in v.chunks_mut(4096).enumerate() {
        let m = format!("L{i:07}");
        c[..m.len()].copy_from_slice(m.as_bytes());
    }
    v
}

fn mem(v: Vec<u8>) -> Arc<dyn BlockDevice> {
    Arc::new(MemoryBlockDevice::new(v))
}

fn read_all(d: &dyn BlockDevice) -> Vec<u8> {
    let mut v = vec![0u8; d.len() as usize];
    d.read_exact_at(0, &mut v).unwrap();
    v
}

/// Reads in odd-sized pieces that straddle chunk boundaries.
fn read_ragged(d: &dyn BlockDevice) -> Vec<u8> {
    let mut v = vec![0u8; d.len() as usize];
    let mut pos = 0usize;
    let mut step = 1usize;
    while pos < v.len() {
        let n = step.min(v.len() - pos);
        d.read_exact_at(pos as u64, &mut v[pos..pos + n]).unwrap();
        pos += n;
        step = (step * 7 + 3) % 70_001 + 1;
    }
    v
}

/// A member whose reads fail inside `bad`.
struct Flaky {
    inner: MemoryBlockDevice,
    bad: std::ops::Range<u64>,
}

impl BlockDevice for Flaky {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let end = offset + buf.len() as u64;
        if offset < self.bad.end && self.bad.start < end {
            return Err(std::io::Error::other("medium error"));
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

// ---------------------------------------------------------------- independent encoders

/// GF(2^8) multiply by shift-and-add (independent of the engine's tables).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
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

/// md `raid5_compute_sector` (pd, qd, data disks) for one stripe.
fn md_row(level: u32, layout: u32, n: usize, stripe: usize) -> (usize, Option<usize>, Vec<usize>) {
    let s = stripe % n;
    if level == 5 {
        let nd = n - 1;
        let pd = match layout {
            0 | 2 => nd - s,
            1 | 3 => s,
            4 => 0,
            _ => nd,
        };
        let data = (0..nd)
            .map(|dd| match layout {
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
    } else {
        let nd = n - 2;
        let (pd, qd) = match layout {
            0 | 2 => {
                let pd = n - 1 - s;
                (
                    pd,
                    if layout == 0 && pd == n - 1 {
                        0
                    } else {
                        (pd + 1) % n
                    },
                )
            }
            1 | 3 => (s, (s + 1) % n),
            4 => (0, 1),
            _ => (nd, nd + 1),
        };
        let data = (0..nd)
            .map(|dd| match layout {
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
    }
}

/// Encodes `logical` into `n` RAID 5/6 members.
fn encode_parity(level: u32, layout: u32, n: usize, chunk: usize, logical: &[u8]) -> Vec<Vec<u8>> {
    let nd = n - if level == 6 { 2 } else { 1 };
    let stripes = logical.len() / (chunk * nd);
    let mut m = vec![vec![0u8; stripes * chunk]; n];
    for s in 0..stripes {
        let (pd, qd, data) = md_row(level, layout, n, s);
        let row = s * chunk..(s + 1) * chunk;
        for (dd, &disk) in data.iter().enumerate() {
            let src = &logical[(s * nd + dd) * chunk..(s * nd + dd + 1) * chunk];
            m[disk][row.clone()].copy_from_slice(src);
        }
        for i in row.clone() {
            m[pd][i] = data.iter().fold(0, |a, &d| a ^ m[d][i]);
        }
        if let Some(qd) = qd {
            // md syndrome order: start after Q, skip P and Q.
            let d0 = if qd == n - 1 { 0 } else { qd + 1 };
            let order: Vec<usize> = (0..n)
                .map(|k| (d0 + k) % n)
                .filter(|&d| d != pd && d != qd)
                .collect();
            for i in row.clone() {
                m[qd][i] = order
                    .iter()
                    .enumerate()
                    .fold(0, |a, (slot, &d)| a ^ gmul(gpow(slot), m[d][i]));
            }
        }
    }
    m
}

fn members(m: &[Vec<u8>], missing: &[usize]) -> Vec<Option<RaidMember>> {
    m.iter()
        .enumerate()
        .map(|(i, v)| (!missing.contains(&i)).then(|| RaidMember::new(mem(v.clone()), 0)))
        .collect()
}

// ------------------------------------------------------------------------ engine

#[test]
fn raid0_and_raid1_basics() {
    let chunk = 16 * KIB;
    let logical = pattern(3 * 8 * chunk, 1);
    let mut m = vec![Vec::new(); 3];
    for (c, data) in logical.chunks(chunk).enumerate() {
        m[c % 3].extend_from_slice(data);
    }
    let dev = RaidArrayDevice::new(
        RaidGeometry::new(RaidLevel::Raid0, 3, chunk as u64),
        members(&m, &[]),
    )
    .unwrap();
    assert_eq!(read_ragged(&dev), logical);
    assert!(matches!(
        RaidArrayDevice::new(
            RaidGeometry::new(RaidLevel::Raid0, 3, chunk as u64),
            members(&m, &[1])
        ),
        Err(RaidError::TooManyMissing {
            missing: 1,
            tolerated: 0
        })
    ));

    // RAID 1: the first member has a bad range; reads fall back to the mirror.
    let data = pattern(256 * KIB, 2);
    let flaky: Arc<dyn BlockDevice> = Arc::new(Flaky {
        inner: MemoryBlockDevice::new(data.clone()),
        bad: 4096..8192,
    });
    let dev = RaidArrayDevice::new(
        RaidGeometry::new(RaidLevel::Raid1, 2, 0),
        vec![
            Some(RaidMember::new(flaky, 0)),
            Some(RaidMember::new(mem(data.clone()), 0)),
        ],
    )
    .unwrap();
    assert_eq!(read_all(&dev), data);
}

#[test]
fn raid5_left_symmetric_hand_checked_layout() {
    let chunk = 4 * KIB;
    let logical = pattern(6 * chunk, 3);
    let m = encode_parity(5, 2, 3, chunk, &logical);
    let c = |i: usize| &logical[i * chunk..(i + 1) * chunk];
    // stripe 0: D0 D1 P ; stripe 1: D3 P D2 ; stripe 2: P D4 D5
    assert_eq!(&m[0][..chunk], c(0));
    assert_eq!(&m[1][..chunk], c(1));
    assert_eq!(&m[2][chunk..2 * chunk], c(2));
    assert_eq!(&m[0][chunk..2 * chunk], c(3));
    assert_eq!(&m[1][2 * chunk..], c(4));
    assert_eq!(&m[2][2 * chunk..], c(5));
}

#[test]
fn raid5_every_layout_full_and_degraded() {
    let chunk = 8 * KIB;
    for n in [3usize, 4, 5] {
        for layout in 0..=5u32 {
            let logical = pattern(n * (n - 1) * 3 * chunk, u64::from(layout) + 10 * n as u64);
            let m = encode_parity(5, layout, n, chunk, &logical);
            let geom = RaidGeometry::new(RaidLevel::Raid5, n as u32, chunk as u64)
                .with_parity(ParityLayout::from_md(layout).unwrap());
            let full = RaidArrayDevice::new(geom, members(&m, &[])).unwrap();
            assert_eq!(full.len(), logical.len() as u64);
            assert_eq!(read_all(&full), logical, "n={n} layout={layout}");
            for gone in 0..n {
                let deg = RaidArrayDevice::new(geom, members(&m, &[gone])).unwrap();
                assert_eq!(
                    read_ragged(&deg),
                    logical,
                    "n={n} layout={layout} missing={gone}"
                );
            }
            assert!(RaidArrayDevice::new(geom, members(&m, &[0, 1])).is_err());
        }
    }
}

#[test]
fn raid5_reconstructs_around_a_bad_sector() {
    let chunk = 8 * KIB;
    let logical = pattern(4 * 3 * 4 * chunk, 77);
    let m = encode_parity(5, 2, 4, chunk, &logical);
    let mut mm = members(&m, &[]);
    mm[2] = Some(RaidMember::new(
        Arc::new(Flaky {
            inner: MemoryBlockDevice::new(m[2].clone()),
            bad: (chunk as u64)..(chunk as u64 + 1024),
        }),
        0,
    ));
    let dev =
        RaidArrayDevice::new(RaidGeometry::new(RaidLevel::Raid5, 4, chunk as u64), mm).unwrap();
    assert_eq!(read_ragged(&dev), logical);
}

#[test]
fn raid6_every_layout_with_zero_one_and_two_missing() {
    let chunk = 4 * KIB;
    for n in [4usize, 5, 6] {
        for layout in 0..=5u32 {
            let logical = pattern(n * (n - 2) * 2 * chunk, 100 + u64::from(layout) + n as u64);
            let m = encode_parity(6, layout, n, chunk, &logical);
            let geom = RaidGeometry::new(RaidLevel::Raid6, n as u32, chunk as u64)
                .with_parity(ParityLayout::from_md(layout).unwrap());
            let full = RaidArrayDevice::new(geom, members(&m, &[])).unwrap();
            assert_eq!(read_all(&full), logical, "n={n} layout={layout}");
            for a in 0..n {
                let one = RaidArrayDevice::new(geom, members(&m, &[a])).unwrap();
                assert_eq!(read_all(&one), logical, "n={n} layout={layout} missing={a}");
                for b in a + 1..n {
                    let two = RaidArrayDevice::new(geom, members(&m, &[a, b])).unwrap();
                    assert_eq!(
                        read_all(&two),
                        logical,
                        "n={n} layout={layout} missing={a},{b}"
                    );
                }
            }
            assert!(RaidArrayDevice::new(geom, members(&m, &[0, 1, 2])).is_err());
        }
    }
}

#[test]
fn raid4_parity_disk_last() {
    let chunk = 4 * KIB;
    let logical = pattern(3 * 5 * chunk, 9);
    let m = encode_parity(5, 5, 4, chunk, &logical);
    let geom = RaidGeometry::new(RaidLevel::Raid4, 4, chunk as u64);
    for gone in 0..4 {
        let d = RaidArrayDevice::new(geom, members(&m, &[gone])).unwrap();
        assert_eq!(read_all(&d), logical);
    }
}

/// md `raid10_find_phys`, written out independently for the encoder.
fn raid10_encode(
    n: usize,
    near: usize,
    far: usize,
    offset: bool,
    chunk: usize,
    dev_size: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    let mut m = vec![vec![0u8; dev_size]; n];
    let dev_chunks = dev_size / chunk;
    let array_chunks = dev_chunks / far * n / near;
    let stride = if offset {
        1
    } else {
        (array_chunks * near * far).div_ceil(n) / far
    };
    for (c, data) in logical.chunks(chunk).enumerate() {
        let mut chunkno = c * near;
        let mut dev = chunkno % n;
        chunkno /= n;
        if offset {
            chunkno *= far;
        }
        let mut row = chunkno;
        for _ in 0..near {
            let (mut d, mut s) = (dev, row);
            m[d][s * chunk..(s + 1) * chunk].copy_from_slice(data);
            for _ in 1..far {
                d = (d + near) % n;
                s += stride;
                m[d][s * chunk..(s + 1) * chunk].copy_from_slice(data);
            }
            dev += 1;
            if dev >= n {
                dev = 0;
                row += 1;
            }
        }
    }
    m
}

#[test]
fn raid10_near_far_offset_layouts() {
    let chunk = 4 * KIB;
    // Hand-checked: near-2 on 2 disks is a plain mirror.
    let logical = pattern(16 * chunk, 5);
    let m = raid10_encode(2, 2, 1, false, chunk, 16 * chunk, &logical);
    assert_eq!(m[0], logical);
    assert_eq!(m[1], logical);
    // Hand-checked: far-2 on 2 disks: copy 1 of chunk c sits on the other disk in the
    // second half.
    let logical = pattern(8 * chunk, 6);
    let m = raid10_encode(2, 1, 2, false, chunk, 8 * chunk, &logical);
    assert_eq!(&m[0][..chunk], &logical[..chunk]);
    assert_eq!(&m[1][4 * chunk..5 * chunk], &logical[..chunk]);
    assert_eq!(&m[1][..chunk], &logical[chunk..2 * chunk]);
    assert_eq!(&m[0][4 * chunk..5 * chunk], &logical[chunk..2 * chunk]);

    for (n, near, far, offset) in [
        (2usize, 2usize, 1usize, false),
        (3, 2, 1, false),
        (4, 2, 1, false),
        (2, 1, 2, false),
        (3, 1, 2, false),
        (4, 1, 2, true),
        (3, 1, 2, true),
        (4, 2, 2, false),
        (5, 3, 1, false),
    ] {
        let dev_size = 24 * chunk;
        let array = dev_size / chunk / far * n / near * chunk;
        let logical = pattern(array, (n * 10 + near * 3 + far) as u64);
        let m = raid10_encode(n, near, far, offset, chunk, dev_size, &logical);
        let geom = RaidGeometry::new(RaidLevel::Raid10, n as u32, chunk as u64).with_raid10(
            Raid10Layout {
                near: near as u32,
                far: far as u32,
                offset,
            },
        );
        let full = RaidArrayDevice::new(geom, members(&m, &[])).unwrap();
        assert_eq!(full.len(), array as u64);
        assert_eq!(
            read_ragged(&full),
            logical,
            "n={n} near={near} far={far} offset={offset}"
        );
        for gone in 0..n {
            let deg = RaidArrayDevice::new(geom, members(&m, &[gone])).unwrap();
            assert_eq!(
                read_all(&deg),
                logical,
                "missing {gone}: n={n} near={near} far={far}"
            );
        }
    }
}

#[test]
fn geometry_validation() {
    let m = vec![Some(RaidMember::new(mem(vec![0u8; 4096]), 0))];
    assert!(matches!(
        RaidArrayDevice::new(RaidGeometry::new(RaidLevel::Raid5, 1, 4096), m.clone()),
        Err(RaidError::InvalidGeometry(_))
    ));
    assert!(matches!(
        RaidArrayDevice::new(RaidGeometry::new(RaidLevel::Raid0, 1, 1000), m),
        Err(RaidError::InvalidGeometry(_))
    ));
}

// ------------------------------------------------------------------------ md

fn md_member_v12(
    uuid: [u8; 16],
    level: i32,
    layout: u32,
    chunk: u64,
    n: u32,
    role: u16,
    data: &[u8],
    events: u64,
) -> Vec<u8> {
    let data_offset = MIB;
    let mut d = vec![0u8; data_offset + data.len()];
    let sb = md::build_v1(
        uuid,
        level,
        layout,
        chunk,
        n,
        role,
        data_offset as u64,
        data.len() as u64,
        4096,
        events,
    );
    d[4096..8192].copy_from_slice(&sb);
    d[data_offset..].copy_from_slice(data);
    d
}

#[test]
fn md_v12_raid5_auto_assembly_degraded() {
    let chunk = 64 * KIB;
    let logical = pattern(3 * 4 * chunk, 31);
    let m = encode_parity(5, 2, 4, chunk, &logical);
    let uuid = [0x5A; 16];
    let devs: Vec<Arc<dyn BlockDevice>> = m
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(i, data)| {
            mem(md_member_v12(
                uuid,
                5,
                2,
                chunk as u64,
                4,
                i as u16,
                data,
                42,
            ))
        })
        .collect();
    let sb = md::read_md_superblock(&*devs[0]).unwrap();
    assert_eq!(sb.version, md::MdVersion::V1_2);
    assert!(sb.checksum_ok);
    assert_eq!(sb.role, Some(0));
    assert_eq!(sb.data_offset, MIB as u64);
    let arrays = md::assemble_md(&devs);
    assert_eq!(arrays.len(), 1);
    let a = &arrays[0];
    assert_eq!(a.missing, vec![1]);
    assert_eq!(a.name, "host:md0");
    let dev = a.device.as_ref().unwrap();
    assert_eq!(read_all(&**dev), logical);
}

#[test]
fn md_v12_raid6_two_missing_and_stale_member() {
    let chunk = 16 * KIB;
    let logical = pattern(4 * 3 * chunk, 32);
    let m = encode_parity(6, 2, 6, chunk, &logical);
    let uuid = [0x66; 16];
    let mut devs: Vec<Arc<dyn BlockDevice>> = m
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 0 && *i != 4)
        .map(|(i, data)| {
            mem(md_member_v12(
                uuid,
                6,
                2,
                chunk as u64,
                6,
                i as u16,
                data,
                100,
            ))
        })
        .collect();
    // A stale copy of member 0 (old events, garbage data) must be ignored.
    devs.push(mem(md_member_v12(
        uuid,
        6,
        2,
        chunk as u64,
        6,
        0,
        &vec![0xEE; m[0].len()],
        50,
    )));
    let arrays = md::assemble_md(&devs);
    let a = &arrays[0];
    assert_eq!(a.missing, vec![0, 4]);
    assert!(
        a.warnings.iter().any(|w| w.contains("stale")),
        "{:?}",
        a.warnings
    );
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), logical);
}

/// Sets `feature_map` bits (and an optional 64-bit field) in a v1.2 member image and
/// re-signs its superblock.
fn md_set_features(img: &mut [u8], features: u32, field: Option<(usize, u64)>) {
    let sb = &mut img[4096..8192];
    let cur = u32::from_le_bytes(sb[8..12].try_into().unwrap());
    sb[8..12].copy_from_slice(&(cur | features).to_le_bytes());
    if let Some((off, v)) = field {
        sb[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    md::resign_v1(sb);
}

#[test]
fn md_recovering_member_is_missing_past_recovery_offset() {
    let chunk = 16 * KIB;
    let logical = pattern(4 * 3 * chunk, 41);
    let m = encode_parity(5, 2, 4, chunk, &logical);
    let uuid = [0x41; 16];
    let mut imgs: Vec<Vec<u8>> = m
        .iter()
        .enumerate()
        .map(|(i, data)| md_member_v12(uuid, 5, 2, chunk as u64, 4, i as u16, data, 9))
        .collect();
    // Member 2 is being rebuilt: only its first two chunks are in sync; the rest is
    // stale garbage.
    let in_sync = 2 * chunk;
    imgs[2][MIB + in_sync..].fill(0xEE);
    md_set_features(
        &mut imgs[2],
        md::feature::RECOVERY_OFFSET,
        Some((152, (in_sync / 512) as u64)),
    );
    let devs: Vec<Arc<dyn BlockDevice>> = imgs.into_iter().map(mem).collect();
    let sb = md::read_md_superblock(&*devs[2]).unwrap();
    assert!(sb.checksum_ok);
    assert_eq!(sb.recovery_offset, Some(in_sync as u64));
    let a = &md::assemble_md(&devs)[0];
    assert!(a.missing.is_empty());
    assert!(
        a.warnings.iter().any(|w| w.contains("rebuilt")),
        "{:?}",
        a.warnings
    );
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), logical);

    // RAID 1: the recovering mirror is used before its offset, the other one after.
    let data = pattern(256 * KIB, 42);
    let uuid = [0x42; 16];
    let mut a0 = md_member_v12(uuid, 1, 0, 0, 2, 0, &data, 3);
    let a1 = md_member_v12(uuid, 1, 0, 0, 2, 1, &data, 3);
    a0[MIB + 64 * KIB..].fill(0xAB);
    md_set_features(
        &mut a0,
        md::feature::RECOVERY_OFFSET,
        Some((152, (64 * KIB / 512) as u64)),
    );
    let a = &md::assemble_md(&[mem(a0), mem(a1)])[0];
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), data);
}

#[test]
fn md_replacement_prefers_original_member() {
    let data = pattern(128 * KIB, 43);
    let uuid = [0x43; 16];
    let orig = md_member_v12(uuid, 1, 0, 0, 2, 0, &data, 5);
    let other = md_member_v12(uuid, 1, 0, 0, 2, 1, &data, 5);
    // A half-built replacement for role 0 (same events, garbage data) listed first.
    let mut repl = md_member_v12(uuid, 1, 0, 0, 2, 0, &vec![0x77; data.len()], 5);
    md_set_features(
        &mut repl,
        md::feature::REPLACEMENT | md::feature::RECOVERY_OFFSET,
        Some((152, 0)),
    );
    let devs = vec![mem(repl), mem(orig), mem(other)];
    let a = &md::assemble_md(&devs)[0];
    let role0 = a.members[0].as_ref().unwrap();
    assert!(!role0.is_replacement());
    assert!(a.warnings.iter().any(|w| w.contains("replacement")));
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), data);
}

#[test]
fn md_active_reshape_is_refused() {
    let chunk = 16 * KIB;
    let logical = pattern(4 * 3 * chunk, 44);
    let m = encode_parity(5, 2, 4, chunk, &logical);
    let uuid = [0x44; 16];
    let devs: Vec<Arc<dyn BlockDevice>> = m
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let mut img = md_member_v12(uuid, 5, 2, chunk as u64, 4, i as u16, data, 9);
            md_set_features(&mut img, md::feature::RESHAPE_ACTIVE, Some((104, 96)));
            mem(img)
        })
        .collect();
    let a = &md::assemble_md(&devs)[0];
    let err = a.device.as_ref().unwrap_err();
    assert!(err.contains("reshape"), "{err}");
    assert_eq!(
        md::read_md_superblock(&*devs[0]).unwrap().reshape_position,
        Some(96 * 512)
    );
}

#[test]
fn md_raid0_unequal_members_capped_at_smallest() {
    // RAID 0 with `size` = 0 and per-member data sizes of 64 KiB and 128 KiB.
    let chunk = 16 * KIB;
    let uuid = [0x45; 16];
    let small = pattern(64 * KIB, 45);
    let big = pattern(128 * KIB, 46);
    let mut imgs = vec![
        md_member_v12(uuid, 0, 0, chunk as u64, 2, 0, &small, 1),
        md_member_v12(uuid, 0, 0, chunk as u64, 2, 1, &big, 1),
    ];
    for img in &mut imgs {
        // Clear `size` so the per-member data_size is what describes each member.
        img[4096 + 80..4096 + 88].fill(0);
        md::resign_v1(&mut img[4096..8192]);
    }
    // Put the larger member first so it is the "fresh" superblock.
    imgs.swap(0, 1);
    let devs: Vec<Arc<dyn BlockDevice>> = imgs.into_iter().map(mem).collect();
    let a = &md::assemble_md(&devs)[0];
    assert!(
        a.warnings.iter().any(|w| w.contains("unequal")),
        "{:?}",
        a.warnings
    );
    let dev = a.device.as_ref().unwrap();
    assert_eq!(dev.len(), 2 * 64 * KIB as u64);
    let got = read_all(&**dev);
    // First zone: chunks alternate between the two members.
    for c in 0..8 {
        let src = if c % 2 == 0 { &small } else { &big };
        let off = (c / 2) * chunk;
        assert_eq!(
            &got[c * chunk..(c + 1) * chunk],
            &src[off..off + chunk],
            "chunk {c}"
        );
    }
}

#[test]
fn md_v10_raid10_and_v090_raid1() {
    // 1.0: superblock at the end, data from offset 0.
    let chunk = 8 * KIB;
    let dev_size = 16 * chunk;
    let logical = pattern(dev_size / chunk * 3 / 2 * chunk, 33);
    let m = raid10_encode(3, 2, 1, false, chunk, dev_size, &logical);
    let uuid = [0x10; 16];
    let devs: Vec<Arc<dyn BlockDevice>> = m
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let len = data.len() + 64 * KIB;
            let mut d = vec![0u8; len];
            d[..data.len()].copy_from_slice(data);
            let off = md::v10_offset(len as u64).unwrap();
            let sb = md::build_v1(
                uuid,
                10,
                0x102,
                chunk as u64,
                3,
                i as u16,
                0,
                dev_size as u64,
                off,
                7,
            );
            d[off as usize..off as usize + 4096].copy_from_slice(&sb);
            mem(d)
        })
        .collect();
    assert_eq!(
        md::read_md_superblock(&*devs[2]).unwrap().version,
        md::MdVersion::V1_0
    );
    let a = &md::assemble_md(&devs[1..])[0];
    assert_eq!(
        a.geometry.raid10,
        Raid10Layout {
            near: 2,
            far: 1,
            offset: false
        }
    );
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), logical);

    // 0.90 RAID 1, one member missing.
    let data = pattern(512 * KIB, 34);
    let uuid = [0x09; 16];
    let len = data.len() + 128 * KIB;
    let mut d = vec![0u8; len];
    d[..data.len()].copy_from_slice(&data);
    let off = md::v090_offset(len as u64).unwrap() as usize;
    d[off..off + 4096].copy_from_slice(&md::build_v090(
        uuid,
        1,
        0,
        0,
        2,
        1,
        (data.len() / 1024) as u32,
    ));
    let dev = mem(d);
    let sb = md::read_md_superblock(&*dev).unwrap();
    assert_eq!(sb.version, md::MdVersion::V0_90);
    assert!(sb.checksum_ok);
    assert_eq!(sb.events, 7);
    let a = &md::assemble_md(&[dev])[0];
    assert_eq!(a.missing, vec![0]);
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), data);
}

#[test]
fn md_stale_members_force_added_freshest_first() {
    let chunk = 16 * KIB;
    let logical = pattern(4 * 2 * chunk, 35);
    let m = encode_parity(5, 2, 3, chunk, &logical);
    let uuid = [0x77; 16];
    let member = |role: usize, data: &[u8], events| {
        mem(md_member_v12(
            uuid,
            5,
            2,
            chunk as u64,
            3,
            role as u16,
            data,
            events,
        ))
    };
    // Role 0 current; roles 1 and 2 both stale, role 2 fresher (and the true data),
    // role 1 older garbage. Only one stale member may be forced in: the freshest.
    let devs = vec![
        member(0, &m[0], 100),
        member(1, &vec![0xEE; m[1].len()], 40),
        member(2, &m[2], 90),
    ];
    let a = &md::assemble_md(&devs)[0];
    assert!(
        a.warnings
            .iter()
            .any(|w| w.contains("using stale member for role 2")),
        "{:?}",
        a.warnings
    );
    assert_eq!(a.missing, vec![1]);
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), logical);
}

#[test]
fn md_v090_linear_stops_before_superblock() {
    let uuid = [0x0A; 16];
    let chunk = 64 * KIB;
    // Member lengths not multiples of the chunk past the superblock area.
    let lens = [512 * KIB + 100 * KIB, 384 * KIB + 70 * KIB];
    let mut devs: Vec<Arc<dyn BlockDevice>> = Vec::new();
    let mut expect = Vec::new();
    for (i, &len) in lens.iter().enumerate() {
        let mut d = pattern(len, 36 + i as u64);
        let off = md::v090_offset(len as u64).unwrap() as usize;
        d[off..off + 4096].copy_from_slice(&md::build_v090(
            uuid,
            -1,
            0,
            chunk as u32,
            2,
            i as u32,
            (len / 1024) as u32, // whole device: must not be trusted for linear
        ));
        let used = off / chunk * chunk;
        expect.extend_from_slice(&d[..used]);
        devs.push(mem(d));
    }
    let a = &md::assemble_md(&devs)[0];
    let dev = a.device.as_ref().unwrap();
    assert_eq!(dev.len(), expect.len() as u64);
    assert_eq!(read_all(&**dev), expect);
}

// ------------------------------------------------------------------------ LVM

fn dashed(u: &str) -> String {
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

/// A PV: label in sector 1, MDA at 4 KiB, PEs from 1 MiB.
fn build_pv(uuid: &str, text: &str, pe_data: &[u8], wrap: bool) -> Vec<u8> {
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
    // data area list ends at ph+56..72 (zeros); metadata area list:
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
    // Optionally place the text so it wraps around the end of the circular buffer.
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

const PV0: &str = "AAAAAAaaaaBBBBbbbbCCCCccccDDDDdd";
const PV1: &str = "EEEEEEeeeeFFFFffffGGGGggggHHHHhh";

fn vg_text(seqno: u32) -> String {
    format!(
        r#"# Generated by LVM2 version 2.03
vg0 {{
id = "Zq3cL1-vBzz-1Szk-0Tcd-dq2Q-gC0E-ZKYbgT"
seqno = {seqno}
format = "lvm2" # informational
status = ["RESIZEABLE", "READ", "WRITE"]
flags = []
extent_size = 128
max_lv = 0
max_pv = 0
metadata_copies = 0

physical_volumes {{

pv0 {{
id = "{p0}"
device = "/dev/sdb"
status = ["ALLOCATABLE"]
flags = []
dev_size = 8192
pe_start = 2048
pe_count = 48
}}

pv1 {{
id = "{p1}"
device = "/dev/sdc"
status = ["ALLOCATABLE"]
flags = []
dev_size = 8192
pe_start = 2048
pe_count = 48
}}
}}

logical_volumes {{

lin {{
id = "q1w2e3-r4t5-y6u7-i8o9-p0a1-s2d3-f4g5h6"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
creation_time = 1700000000
segment_count = 2

segment1 {{
start_extent = 0
extent_count = 10
type = "striped"
stripe_count = 1

stripes = [
"pv0", 0
]
}}
segment2 {{
start_extent = 10
extent_count = 6
type = "striped"
stripe_count = 1

stripes = [
"pv1", 4
]
}}
}}

str {{
id = "z1x2c3-v4b5-n6m7-q8w9-e0r1-t2y3-u4i5o6"
status = ["READ", "WRITE", "VISIBLE"]
segment_count = 1

segment1 {{
start_extent = 0
extent_count = 8
type = "striped"
stripe_count = 2
stripe_size = 32

stripes = [
"pv0", 10,
"pv1", 20
]
}}
}}
}}
}}
contents = "Text Format Volume Group"
version = 1
description = "Created *after* executing 'lvcreate'"
creation_host = "test"
creation_time = 1700000000
"#,
        p0 = dashed(PV0),
        p1 = dashed(PV1)
    )
}

#[test]
fn lvm_multi_pv_linear_and_striped() {
    let ext = 64 * KIB;
    let lin = pattern(16 * ext, 41);
    let stripe = pattern(8 * ext, 42);
    let mut pe0 = vec![0u8; 48 * ext];
    let mut pe1 = vec![0u8; 48 * ext];
    pe0[..10 * ext].copy_from_slice(&lin[..10 * ext]);
    pe1[4 * ext..10 * ext].copy_from_slice(&lin[10 * ext..]);
    let ss = 16 * KIB;
    for (c, data) in stripe.chunks(ss).enumerate() {
        let (pe, base) = if c % 2 == 0 {
            (&mut pe0, 10 * ext)
        } else {
            (&mut pe1, 20 * ext)
        };
        let o = base + (c / 2) * ss;
        pe[o..o + ss].copy_from_slice(data);
    }
    // pv1 carries an older metadata copy that must lose to seqno 7 (and wraps around the
    // end of its circular metadata area).
    let d0 = mem(build_pv(PV0, &vg_text(7), &pe0, false));
    let d1 = mem(build_pv(
        PV1,
        &vg_text(6).replace("extent_count = 6", "extent_count = 1"),
        &pe1,
        true,
    ));
    let pv = lvm::read_pv_label(&*d1).unwrap();
    assert!(pv.label_crc_ok);
    assert_eq!(pv.metadata_areas, vec![(4096, (MIB - 4096) as u64)]);
    assert!(lvm::read_metadata_text(&*d1, &pv)
        .unwrap()
        .contains("seqno = 6"));

    let vgs = lvm::assemble_lvm(&[d0.clone(), d1]);
    assert_eq!(vgs.len(), 1);
    let vg = &vgs[0];
    assert_eq!(vg.seqno, 7);
    assert_eq!(vg.extent_size, ext as u64);
    assert!(vg.warnings.is_empty(), "{:?}", vg.warnings);
    let lv = |n: &str| vg.lvs.iter().find(|l| l.name == n).unwrap();
    assert_eq!(lv("lin").size, (16 * ext) as u64);
    assert_eq!(read_ragged(&**lv("lin").device.as_ref().unwrap()), lin);
    assert_eq!(read_all(&**lv("str").device.as_ref().unwrap()), stripe);

    // Missing PV: extents on pv0 stay readable, those on pv1 fail.
    let vg = &lvm::assemble_lvm(&[d0])[0];
    assert!(vg.warnings.iter().any(|w| w.contains("missing")));
    let l = vg
        .lvs
        .iter()
        .find(|l| l.name == "lin")
        .unwrap()
        .device
        .as_ref()
        .unwrap();
    let mut b = vec![0u8; 10 * ext];
    l.read_exact_at(0, &mut b).unwrap();
    assert_eq!(b, lin[..10 * ext]);
    assert!(l.read_exact_at(10 * ext as u64, &mut b[..512]).is_err());
}

/// A one-PV VG named `name` with VG UUID `vg_id` and a 4-extent linear LV `lv`.
fn single_pv_vg_text(name: &str, vg_id: &str, pv: &str) -> String {
    format!(
        r#"{name} {{
id = "{vg_id}"
seqno = 1
extent_size = 128
physical_volumes {{
pv0 {{
id = "{p}"
pe_start = 2048
pe_count = 4
}}
}}
logical_volumes {{
lv {{
id = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
segment1 {{
start_extent = 0
extent_count = 4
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
        p = dashed(pv)
    )
}

#[test]
fn lvm_vgs_keyed_by_uuid_and_duplicate_pvs_warned() {
    let a = pattern(4 * 64 * KIB, 51);
    let b = pattern(4 * 64 * KIB, 52);
    let da = mem(build_pv(
        PV0,
        &single_pv_vg_text("vg0", "AAAAAA-1111-2222-3333-4444-5555-666666", PV0),
        &a,
        false,
    ));
    let db = mem(build_pv(
        PV1,
        &single_pv_vg_text("vg0", "BBBBBB-1111-2222-3333-4444-5555-666666", PV1),
        &b,
        false,
    ));
    let vgs = lvm::assemble_lvm(&[da.clone(), db.clone()]);
    assert_eq!(vgs.len(), 2, "same-named VGs must not be merged");
    for vg in &vgs {
        assert!(vg.warnings.iter().any(|w| w.contains("also named")));
        let want = if vg.uuid.starts_with('A') { &a } else { &b };
        assert_eq!(&read_all(&**vg.lvs[0].device.as_ref().unwrap()), want);
    }

    // The same PV seen twice (a cloned disk).
    let vgs = lvm::assemble_lvm(&[da.clone(), da]);
    assert_eq!(vgs.len(), 1);
    assert!(
        vgs[0]
            .warnings
            .iter()
            .any(|w| w.contains("duplicate PV UUID")),
        "{:?}",
        vgs[0].warnings
    );
}

#[test]
fn assemble_all_lvm_on_md_ignores_raw_members() {
    // An md 1.0 RAID 0 (superblock at the end, data from 0, 64 KiB chunks) whose
    // content is an LVM PV: raw member 0 also starts with the PV label and metadata
    // (they fit in chunk 0), but its PE area holds only every other chunk.
    let chunk = 64 * KIB;
    let pe = pattern(4 * 64 * KIB, 53);
    let pv = build_pv(
        PV0,
        &single_pv_vg_text("vgmd", "CCCCCC-1111-2222-3333-4444-5555-666666", PV0),
        &pe,
        false,
    );
    let per_member = pv.len() / 2;
    let uuid = [0x53; 16];
    let devs: Vec<Arc<dyn BlockDevice>> = (0..2usize)
        .map(|role| {
            let len = per_member + 64 * KIB;
            let mut d = vec![0u8; len];
            for (c, data) in pv.chunks(chunk).enumerate().filter(|(c, _)| c % 2 == role) {
                let o = (c / 2) * chunk;
                d[o..o + data.len()].copy_from_slice(data);
            }
            let off = md::v10_offset(len as u64).unwrap();
            let sb = md::build_v1(
                uuid,
                0,
                0,
                chunk as u64,
                2,
                role as u16,
                0,
                per_member as u64,
                off,
                4,
            );
            d[off as usize..off as usize + 4096].copy_from_slice(&sb);
            mem(d)
        })
        .collect();
    assert!(
        lvm::read_pv_label(&*devs[0]).is_some(),
        "raw member looks like a PV"
    );
    let vols = crate::assemble_all(&devs);
    let md_vols: Vec<_> = vols
        .iter()
        .filter(|v| v.kind == crate::MemberKind::Md)
        .collect();
    let lvm_vols: Vec<_> = vols
        .iter()
        .filter(|v| v.kind == crate::MemberKind::LvmPv)
        .collect();
    assert_eq!(md_vols.len(), 1);
    assert_eq!(
        lvm_vols.len(),
        1,
        "{:?}",
        vols.iter().map(|v| &v.name).collect::<Vec<_>>()
    );
    assert_eq!(lvm_vols[0].name, "vgmd/lv");
    assert!(
        lvm_vols[0].warnings.is_empty(),
        "{:?}",
        lvm_vols[0].warnings
    );
    assert_eq!(read_all(&**lvm_vols[0].device.as_ref().unwrap()), pe);
}

#[test]
fn lvm_config_parser_handles_comments_escapes_and_nesting() {
    let c = lvm::parse_config("a { b = \"x\\\"y\" # c\n l = [1, -2, \"z\"] s { n = 5 } }\nv = 1")
        .unwrap();
    let a = c.get("a").unwrap();
    assert_eq!(a.get("b").unwrap().str(), Some("x\"y"));
    assert_eq!(a.get("s").unwrap().get("n").unwrap().int(), Some(5));
    assert!(matches!(a.get("l"), Some(lvm::ConfigValue::List(v)) if v.len() == 3));
    assert!(lvm::parse_config("a { b = ").is_err());
    let deep = "a { ".repeat(100);
    assert!(lvm::parse_config(&deep).is_err());
}

// ------------------------------------------------------------------ Apple

fn apple_member(
    level: AppleRaidLevel,
    idx: usize,
    uuids: &[String],
    chunk: u64,
    data: &[u8],
) -> Vec<u8> {
    apple_member_seq(level, idx, uuids, chunk, data, 3)
}

fn apple_member_seq(
    level: AppleRaidLevel,
    idx: usize,
    uuids: &[String],
    chunk: u64,
    data: &[u8],
    sequence: u64,
) -> Vec<u8> {
    let info = AppleRaidMember {
        set_uuid: "8E6C2A4B-1111-2222-3333-444455556666".into(),
        member_uuid: uuids[idx].clone(),
        set_name: "Archive".into(),
        level,
        chunk_size: chunk,
        chunk_count: data.len() as u64 / chunk,
        members: uuids.to_vec(),
        sequence,
        header_offset: 0,
    };
    let mut d = data.to_vec();
    d.resize(data.len() + 8 * KIB, 0);
    let off = apple::apple_raid_header_offset(d.len() as u64).unwrap() as usize;
    d[off..off + 4096].copy_from_slice(&apple::build_apple_raid_header(&info));
    d
}

#[test]
fn apple_raid_stale_mirror_member_read_last() {
    let uuids: Vec<String> = (0..2)
        .map(|i| format!("0000000{i}-AAAA-BBBB-CCCC-DDDDEEEEFFFF"))
        .collect();
    let chunk = 32 * KIB as u64;
    let data = pattern(256 * KIB, 55);
    let devs = vec![
        mem(apple_member_seq(
            AppleRaidLevel::Mirror,
            0,
            &uuids,
            chunk,
            &vec![0xEE; data.len()],
            4,
        )),
        mem(apple_member_seq(
            AppleRaidLevel::Mirror,
            1,
            &uuids,
            chunk,
            &data,
            9,
        )),
    ];
    let s = &apple::assemble_apple_raid(&devs)[0];
    assert_eq!(s.info.sequence, 9);
    assert!(s.missing.is_empty());
    assert!(
        s.warnings
            .iter()
            .any(|w| w.contains(&uuids[0]) && w.contains("stale")),
        "{:?}",
        s.warnings
    );
    assert_eq!(read_all(&**s.device.as_ref().unwrap()), data);
}

#[test]
fn apple_raid_stripe_mirror_concat() {
    let uuids: Vec<String> = (0..3)
        .map(|i| format!("0000000{i}-AAAA-BBBB-CCCC-DDDDEEEEFFFF"))
        .collect();
    let chunk = 32 * KIB as u64;
    let logical = pattern(3 * 16 * chunk as usize, 51);
    let mut m = vec![Vec::new(); 3];
    for (c, data) in logical.chunks(chunk as usize).enumerate() {
        m[c % 3].extend_from_slice(data);
    }
    // Shuffle device order: assembly must follow AppleRAID-Members.
    let devs: Vec<Arc<dyn BlockDevice>> = [2usize, 0, 1]
        .iter()
        .map(|&i| {
            mem(apple_member(
                AppleRaidLevel::Stripe,
                i,
                &uuids,
                chunk,
                &m[i],
            ))
        })
        .collect();
    let info = apple::read_apple_raid_member(&*devs[0]).unwrap();
    assert_eq!(info.level, AppleRaidLevel::Stripe);
    assert_eq!(info.member_uuid, uuids[2]);
    let sets = apple::assemble_apple_raid(&devs);
    assert_eq!(read_ragged(&**sets[0].device.as_ref().unwrap()), logical);

    let data = pattern(256 * KIB, 52);
    let mirror = mem(apple_member(
        AppleRaidLevel::Mirror,
        1,
        &uuids[..2],
        chunk,
        &data,
    ));
    let s = &apple::assemble_apple_raid(&[mirror])[0];
    assert_eq!(s.missing, vec![uuids[0].clone()]);
    assert_eq!(read_all(&**s.device.as_ref().unwrap()), data);

    let a = pattern(128 * KIB, 53);
    let b = pattern(64 * KIB, 54);
    let devs = vec![
        mem(apple_member(
            AppleRaidLevel::Concat,
            1,
            &uuids[..2],
            chunk,
            &b,
        )),
        mem(apple_member(
            AppleRaidLevel::Concat,
            0,
            &uuids[..2],
            chunk,
            &a,
        )),
    ];
    let s = &apple::assemble_apple_raid(&devs)[0];
    let mut ab = a.clone();
    ab.extend(&b);
    assert_eq!(read_all(&**s.device.as_ref().unwrap()), ab);
}

fn corestorage_header(pv_uuid: [u8; 16], size: u64) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    h[8..10].copy_from_slice(&1u16.to_le_bytes());
    h[10..12].copy_from_slice(&0x0010u16.to_le_bytes());
    h[64..72].copy_from_slice(&size.to_le_bytes());
    h[88..90].copy_from_slice(b"CS");
    h[90..94].copy_from_slice(&1u32.to_le_bytes());
    h[96..100].copy_from_slice(&4096u32.to_le_bytes());
    h[100..104].copy_from_slice(&8192u32.to_le_bytes());
    for i in 0..4 {
        h[104 + i * 8..112 + i * 8].copy_from_slice(&(1 + i as u64 * 100).to_le_bytes());
    }
    h[172..176].copy_from_slice(&2u32.to_le_bytes());
    h[304..320].copy_from_slice(&pv_uuid);
    h[320..336].copy_from_slice(&[0x77; 16]);
    let crc = crate::util::crc32c_raw(0xFFFF_FFFF, &h[8..]);
    h[..4].copy_from_slice(&crc.to_le_bytes());
    h
}

#[test]
fn corestorage_headers_and_fusion_map() {
    let bs = 4096usize;
    let mut ssd = vec![0u8; MIB];
    let mut hdd = vec![0u8; 4 * MIB];
    ssd[..512].copy_from_slice(&corestorage_header([0x01; 16], MIB as u64));
    hdd[..512].copy_from_slice(&corestorage_header([0x02; 16], 4 * MIB as u64));
    let lv = pattern(2 * MIB, 61);
    // Fusion: hot blocks on the SSD, the rest on the HDD, interleaved.
    let extents = vec![
        CoreStorageExtent {
            logical_block: 0,
            block_count: 64,
            pv_index: 0,
            physical_block: 16,
        },
        CoreStorageExtent {
            logical_block: 64,
            block_count: 192,
            pv_index: 1,
            physical_block: 100,
        },
        CoreStorageExtent {
            logical_block: 256,
            block_count: 32,
            pv_index: 0,
            physical_block: 200,
        },
        CoreStorageExtent {
            logical_block: 288,
            block_count: 224,
            pv_index: 1,
            physical_block: 600,
        },
    ];
    for e in &extents {
        let src =
            &lv[e.logical_block as usize * bs..(e.logical_block + e.block_count) as usize * bs];
        let dst = if e.pv_index == 0 { &mut ssd } else { &mut hdd };
        let o = e.physical_block as usize * bs;
        dst[o..o + src.len()].copy_from_slice(src);
    }
    let ssd = mem(ssd);
    let hdd = mem(hdd);
    let pv = apple::read_corestorage_pv(&*hdd).unwrap();
    assert!(pv.checksum_ok);
    assert_eq!(pv.block_size, 4096);
    assert_eq!(pv.pv_uuid, "02020202-0202-0202-0202-020202020202");
    assert_eq!(pv.lvg_uuid, "77777777-7777-7777-7777-777777777777");
    assert_eq!(
        crate::probe_member(&*ssd),
        Some(crate::MemberKind::CoreStorage)
    );
    let map = CoreStorageMap {
        block_size: bs as u64,
        lv_size: lv.len() as u64 + 8192,
        extents,
    };
    let dev = apple::open_corestorage_lv(&map, &[Some(ssd), Some(hdd.clone())]).unwrap();
    let got = read_ragged(&dev);
    assert_eq!(&got[..lv.len()], &lv[..]);
    assert!(got[lv.len()..].iter().all(|&b| b == 0));
    // Without the SSD the HDD-resident runs still read.
    let dev = apple::open_corestorage_lv(&map, &[None, Some(hdd)]).unwrap();
    let mut b = vec![0u8; 4096];
    dev.read_exact_at(64 * 4096, &mut b).unwrap();
    assert_eq!(b, lv[64 * 4096..65 * 4096]);
    assert!(dev.read_exact_at(0, &mut b).is_err());
}

// ------------------------------------------------------------------ LDM

const G1: &str = "11111111-aaaa-bbbb-cccc-000000000001";
const G2: &str = "11111111-aaaa-bbbb-cccc-000000000002";
const G3: &str = "11111111-aaaa-bbbb-cccc-000000000003";
const GROUP: &str = "99999999-0000-1111-2222-333333333333";

struct Ldm {
    disks: Vec<Vec<u8>>,
    spanned: Vec<u8>,
    striped: Vec<u8>,
    mirrored: Vec<u8>,
    raid5: Vec<u8>,
}

fn build_ldm() -> Ldm {
    let size = 8 * MIB;
    let ls = 2048u64; // logical disk start (sectors)
    let cs = (size / 512) as u64 - 2048; // database in the last 1 MiB
    let mut disks = vec![vec![0u8; size]; 3];
    let at = |s: u64| ((ls + s) * 512) as usize;
    // Volume 1: spanned (disk1 1024 sectors + disk2 512 sectors).
    let spanned = pattern(1536 * 512, 71);
    disks[0][at(0)..at(1024)].copy_from_slice(&spanned[..1024 * 512]);
    disks[1][at(0)..at(512)].copy_from_slice(&spanned[1024 * 512..]);
    // Volume 2: striped over 3 disks, 64 KiB stripes, 2048 sectors per column.
    let chunk = 64 * KIB;
    let striped = pattern(3 * 2048 * 512, 72);
    for (c, data) in striped.chunks(chunk).enumerate() {
        let o = at(2048) + (c / 3) * chunk;
        disks[c % 3][o..o + chunk].copy_from_slice(data);
    }
    // Volume 3: mirrored on disks 1 and 3.
    let mirrored = pattern(1024 * 512, 73);
    disks[0][at(4096)..at(5120)].copy_from_slice(&mirrored);
    disks[2][at(4096)..at(5120)].copy_from_slice(&mirrored);
    // Volume 4: RAID-5 over 3 disks. Windows rotates parity left-symmetric (md
    // layout 2, libldm's `raid5_ls`).
    let raid5 = pattern(2 * 2048 * 512, 74);
    let m = encode_parity(5, 2, 3, chunk, &raid5);
    for (i, col) in m.iter().enumerate() {
        disks[i][at(6144)..at(6144) + col.len()].copy_from_slice(col);
    }
    let recs = vec![
        lg::disk(1, "Disk1", G1),
        lg::disk(2, "Disk2", G2),
        lg::disk(3, "Disk3", G3),
        lg::volume(10, "Volume1", "gen", 1, 1536),
        lg::component(11, 10, 2, 2, 0, 0),
        lg::partition(12, 0, 0, 1024, 11, 1, None),
        lg::partition(13, 0, 1024, 512, 11, 2, None),
        lg::volume(20, "Volume2", "gen", 1, 3 * 2048),
        lg::component(21, 20, 1, 3, 128, 3),
        lg::partition(22, 2048, 0, 2048, 21, 1, Some(0)),
        lg::partition(23, 2048, 0, 2048, 21, 2, Some(1)),
        lg::partition(24, 2048, 0, 2048, 21, 3, Some(2)),
        lg::volume(
            30,
            "Volume3 with a rather long name to force VBLK fragmentation",
            "gen",
            2,
            1024,
        ),
        lg::component(31, 30, 2, 1, 0, 0),
        lg::component(32, 30, 2, 1, 0, 0),
        lg::partition(33, 4096, 0, 1024, 31, 1, None),
        lg::partition(34, 4096, 0, 1024, 32, 3, None),
        lg::volume(40, "Volume4", "raid5", 1, 2 * 2048),
        lg::component(41, 40, 3, 3, 128, 3),
        lg::partition(42, 6144, 0, 2048, 41, 1, Some(0)),
        lg::partition(43, 6144, 0, 2048, 41, 2, Some(1)),
        lg::partition(44, 6144, 0, 2048, 41, 3, Some(2)),
    ];
    for (d, g) in disks.iter_mut().zip([G1, G2, G3]) {
        lg::write_ldm(d, g, GROUP, ls, cs, &recs);
    }
    Ldm {
        disks,
        spanned,
        striped,
        mirrored,
        raid5,
    }
}

#[test]
fn ldm_spanned_striped_mirrored_raid5() {
    let l = build_ldm();
    let devs: Vec<Arc<dyn BlockDevice>> = l.disks.iter().cloned().map(mem).collect();
    let ph = ldm::read_privhead(&*devs[1]).unwrap();
    assert_eq!(ph.disk_guid, G2);
    assert_eq!(ph.logical_disk_start, 2048);
    let groups = ldm::assemble_ldm(&devs);
    assert_eq!(groups.len(), 1);
    let g = &groups[0];
    assert_eq!(g.disks.len(), 3);
    assert!(g.disks.iter().all(|d| d.2));
    let vol = |n: &str| g.volumes.iter().find(|v| v.name.starts_with(n)).unwrap();
    assert_eq!(vol("Volume1").kind, LdmVolumeKind::Spanned);
    assert_eq!(vol("Volume1").size, 1536 * 512);
    assert_eq!(
        read_ragged(&**vol("Volume1").device.as_ref().unwrap()),
        l.spanned
    );
    assert_eq!(vol("Volume2").kind, LdmVolumeKind::Striped);
    assert_eq!(
        read_ragged(&**vol("Volume2").device.as_ref().unwrap()),
        l.striped
    );
    assert_eq!(vol("Volume3").kind, LdmVolumeKind::Mirrored);
    assert!(vol("Volume3").name.ends_with("fragmentation"));
    assert_eq!(
        read_all(&**vol("Volume3").device.as_ref().unwrap()),
        l.mirrored
    );
    assert_eq!(vol("Volume4").kind, LdmVolumeKind::Raid5);
    assert_eq!(
        read_all(&**vol("Volume4").device.as_ref().unwrap()),
        l.raid5
    );

    // Disk 2 lost: RAID-5 and the mirror survive.
    let devs = vec![devs[0].clone(), devs[2].clone()];
    let g = &ldm::assemble_ldm(&devs)[0];
    let vol = |n: &str| g.volumes.iter().find(|v| v.name.starts_with(n)).unwrap();
    assert_eq!(
        read_all(&**vol("Volume4").device.as_ref().unwrap()),
        l.raid5
    );
    assert_eq!(
        read_all(&**vol("Volume3").device.as_ref().unwrap()),
        l.mirrored
    );
    assert!(vol("Volume2").device.is_err());
    assert_eq!(crate::assemble_all(&devs).len(), 4);
}

#[test]
fn ldm_raid5_is_left_symmetric() {
    // Hand-checked md left-symmetric rotation for 3 disks: stripe 0 = D0 D1 P,
    // stripe 1 = D3 P D2, stripe 2 = P D4 D5 (data continues after the parity disk).
    assert_eq!(md_row(5, 2, 3, 0), (2, None, vec![0, 1]));
    assert_eq!(md_row(5, 2, 3, 1), (1, None, vec![2, 0]));
    assert_eq!(md_row(5, 2, 3, 2), (0, None, vec![1, 2]));
    let l = build_ldm();
    let devs: Vec<Arc<dyn BlockDevice>> = l.disks.iter().cloned().map(mem).collect();
    let read5 = |layout| {
        let g = &ldm::assemble_ldm_with(&devs, layout)[0];
        let v = g.volumes.iter().find(|v| v.name == "Volume4").unwrap();
        read_all(&**v.device.as_ref().unwrap())
    };
    assert_eq!(read5(ParityLayout::LeftSymmetric), l.raid5);
    assert_ne!(read5(ParityLayout::LeftAsymmetric), l.raid5);
    // Degraded reads reconstruct with the same rotation.
    for gone in 0..3 {
        let devs: Vec<Arc<dyn BlockDevice>> = devs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != gone)
            .map(|(_, d)| d.clone())
            .collect();
        let g = &ldm::assemble_ldm(&devs)[0];
        let v = g.volumes.iter().find(|v| v.name == "Volume4").unwrap();
        assert_eq!(
            read_all(&**v.device.as_ref().unwrap()),
            l.raid5,
            "disk {gone} gone"
        );
    }
}

#[test]
fn ldm_privhead_from_gpt_metadata_partition() {
    let size = 8 * MIB;
    let mut d = vec![0u8; size];
    // Build an LDM disk, then move its PRIVHEAD from sector 6 to the last LBA of a
    // GPT LDM metadata partition far from the end of the disk (out of reach of the
    // disk-end scan).
    let ls = 2048u64;
    let cs = (size / 512) as u64 - 2048;
    lg::write_ldm(&mut d, G1, GROUP, ls, cs, &[lg::disk(1, "Disk1", G1)]);
    let ph = d[6 * 512..7 * 512].to_vec();
    d[6 * 512..7 * 512].fill(0);
    let tail_start = size - 2 * MIB;
    d[tail_start..].fill(0);
    let meta_last = 2047usize;
    d[meta_last * 512..(meta_last + 1) * 512].copy_from_slice(&ph);
    let h = 512;
    d[h..h + 8].copy_from_slice(b"EFI PART");
    d[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
    d[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
    d[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    let e = 2 * 512 + 128; // second entry
    d[e..e + 16].copy_from_slice(&ldm::GPT_LDM_METADATA_TYPE);
    d[e + 32..e + 40].copy_from_slice(&34u64.to_le_bytes());
    d[e + 40..e + 48].copy_from_slice(&(meta_last as u64).to_le_bytes());
    let dev = mem(d);
    let got = ldm::read_privhead(&*dev).unwrap();
    assert_eq!(got.disk_guid, G1);
    assert_eq!(got.logical_disk_start, ls);
}

#[test]
fn ldm_oversized_fragment_counts_are_ignored() {
    let l = build_ldm();
    let mut d = l.disks[0].clone();
    // Overwrite the first VBLK slots with fragments claiming 65535 parts each, in
    // distinct groups: they must be dropped, not allocated.
    let cs = 8 * MIB / 512 - 2048;
    let vmdb = (cs + ldm::OFF_VMDB as usize) * 512;
    let last_seq = u32::from_be_bytes(d[vmdb + 4..vmdb + 8].try_into().unwrap()) as usize;
    // Grow the region with bogus VBLKs after the real ones.
    let extra = 64usize;
    d[vmdb + 4..vmdb + 8].copy_from_slice(&((last_seq + extra) as u32).to_be_bytes());
    for k in 0..extra {
        let o = vmdb + (last_seq + k) * 128;
        d[o..o + 4].copy_from_slice(ldm::VBLK_MAGIC);
        d[o + 8..o + 12].copy_from_slice(&(0x1000 + k as u32).to_be_bytes());
        d[o + 0x0C..o + 0x0E].copy_from_slice(&0u16.to_be_bytes());
        d[o + 0x0E..o + 0x10].copy_from_slice(&u16::MAX.to_be_bytes());
    }
    let devs: Vec<Arc<dyn BlockDevice>> =
        vec![mem(d), mem(l.disks[1].clone()), mem(l.disks[2].clone())];
    let g = &ldm::assemble_ldm(&devs)[0];
    let v = g.volumes.iter().find(|v| v.name == "Volume4").unwrap();
    assert_eq!(read_all(&**v.device.as_ref().unwrap()), l.raid5);
}

#[test]
fn ldm_stale_mirror_component_is_read_last() {
    let size = 4 * MIB;
    let ls = 2048u64;
    let cs = (size / 512) as u64 - 2048;
    let at = |s: u64| ((ls + s) * 512) as usize;
    let data = pattern(256 * 512, 75);
    let mut disks = vec![vec![0u8; size]; 2];
    disks[0][at(0)..at(256)].fill(0xEE); // stale copy listed first
    disks[1][at(0)..at(256)].copy_from_slice(&data);
    let recs = vec![
        lg::disk(1, "Disk1", G1),
        lg::disk(2, "Disk2", G2),
        lg::volume(10, "Volume1", "gen", 2, 256),
        lg::component_with_state(11, 10, 2, 1, 0, 0, "STALE"),
        lg::component(12, 10, 2, 1, 0, 0),
        lg::partition(13, 0, 0, 256, 11, 1, None),
        lg::partition(14, 0, 0, 256, 12, 2, None),
    ];
    for (d, g) in disks.iter_mut().zip([G1, G2]) {
        lg::write_ldm(d, g, GROUP, ls, cs, &recs);
    }
    let devs: Vec<Arc<dyn BlockDevice>> = disks.into_iter().map(mem).collect();
    let g = &ldm::assemble_ldm(&devs)[0];
    let v = &g.volumes[0];
    assert_eq!(v.kind, LdmVolumeKind::Mirrored);
    assert_eq!(read_all(&**v.device.as_ref().unwrap()), data);
    assert!(
        g.warnings.iter().any(|w| w.contains("STALE")),
        "{:?}",
        g.warnings
    );
}

// ------------------------------------------------------------- Storage Spaces

#[test]
fn storage_spaces_simple_mirror_parity() {
    let slab = MIB as u64;
    let il = 64 * KIB as u64;
    let loc = |disk: usize, n: u64| {
        Some(SlabLocation {
            disk,
            offset: n * slab,
        })
    };
    let mut disks = vec![vec![0u8; 4 * MIB]; 3];

    // Simple, 2 columns, 2 slab groups.
    let simple = pattern(4 * MIB, 81);
    let groups = [[(0usize, 0u64), (1, 0)], [(2, 0), (0, 1)]];
    for (gi, g) in groups.iter().enumerate() {
        let part = &simple[gi * 2 * MIB..(gi + 1) * 2 * MIB];
        for (c, data) in part.chunks(il as usize).enumerate() {
            let (disk, s) = g[c % 2];
            let o = (s * slab) as usize + (c / 2) * il as usize;
            disks[disk][o..o + data.len()].copy_from_slice(data);
        }
    }
    let layout = StorageSpaceLayout {
        resiliency: Resiliency::Simple,
        interleave: il,
        slab_size: slab,
        parity: ParityLayout::LeftAsymmetric,
        groups: groups
            .iter()
            .map(|g| SlabGroup {
                columns: g.iter().map(|&(d, s)| vec![loc(d, s)]).collect(),
            })
            .collect(),
    };
    // Mirror, 1 column x 2 copies on disks 1 and 2 (slab 2), disk 1 later lost.
    let mirror = pattern(MIB, 82);
    disks[1][2 * MIB..3 * MIB].copy_from_slice(&mirror);
    disks[2][2 * MIB..3 * MIB].copy_from_slice(&mirror);
    // Parity, 3 columns on slab 3 of each disk.
    let parity = pattern(2 * MIB, 83);
    let cols = encode_parity(5, 0, 3, il as usize, &parity);
    for (d, c) in cols.iter().enumerate() {
        disks[d][3 * MIB..3 * MIB + c.len()].copy_from_slice(c);
    }

    let all: Vec<Option<Arc<dyn BlockDevice>>> =
        disks.iter().cloned().map(|d| Some(mem(d))).collect();
    let dev = spaces::open_storage_space(&layout, &all).unwrap();
    assert_eq!(read_ragged(&dev), simple);

    let mut degraded = all.clone();
    degraded[1] = None;
    let ml = StorageSpaceLayout {
        resiliency: Resiliency::Mirror,
        groups: vec![SlabGroup {
            columns: vec![vec![loc(1, 2), loc(2, 2)]],
        }],
        ..layout.clone()
    };
    assert_eq!(
        read_all(&spaces::open_storage_space(&ml, &degraded).unwrap()),
        mirror
    );
    let pl = StorageSpaceLayout {
        resiliency: Resiliency::Parity,
        groups: vec![SlabGroup {
            columns: (0..3).map(|d| vec![loc(d, 3)]).collect(),
        }],
        ..layout
    };
    assert_eq!(
        read_all(&spaces::open_storage_space(&pl, &all).unwrap()),
        parity
    );
    assert_eq!(
        read_all(&spaces::open_storage_space(&pl, &degraded).unwrap()),
        parity
    );
}

#[test]
fn linear_device_gaps_and_overlaps() {
    let a = mem(vec![1u8; 100]);
    let d = LinearDevice::new(vec![
        crate::Extent {
            logical: 0,
            len: 10,
            dev: Some(a.clone()),
            physical: 0,
        },
        crate::Extent {
            logical: 20,
            len: 10,
            dev: Some(a.clone()),
            physical: 50,
        },
    ])
    .unwrap()
    .with_len(40);
    let got = read_all(&d);
    assert_eq!(&got[..10], &[1; 10]);
    assert_eq!(&got[10..20], &[0; 10]);
    assert_eq!(&got[20..30], &[1; 10]);
    assert_eq!(&got[30..], &[0; 10]);
    assert!(LinearDevice::new(vec![
        crate::Extent {
            logical: 0,
            len: 10,
            dev: Some(a.clone()),
            physical: 0
        },
        crate::Extent {
            logical: 5,
            len: 10,
            dev: Some(a),
            physical: 0
        },
    ])
    .is_err());
}

#[test]
fn linear_device_concat_overflow_returns_err() {
    let a = mem(vec![0u8; 64]);
    let res = LinearDevice::concat(vec![Some((a.clone(), 0, u64::MAX - 10)), Some((a, 0, 100))]);
    assert!(
        matches!(res, Err(crate::RaidError::InvalidGeometry(_))),
        "expected InvalidGeometry on concat overflow, got {res:?}"
    );
}

#[test]
fn md_events_u64_max_does_not_overflow_or_drop_freshest_member() {
    let uuid = [0xAAu8; 16];
    let data_offset = 64 * KIB as u64;
    let data_size = 64 * KIB as u64;
    let fresh_data = pattern(data_size as usize, 901);
    let stale_data = pattern(data_size as usize, 902);

    let make_disk = |role: u16, events: u64, payload: &[u8]| -> Arc<dyn BlockDevice> {
        let mut d = vec![0u8; (data_offset + data_size) as usize];
        let sb = crate::md::build_v1(uuid, 1, 0, 0, 2, role, data_offset, data_size, 4096, events);
        d[4096..8192].copy_from_slice(&sb);
        d[data_offset as usize..].copy_from_slice(payload);
        mem(d)
    };

    // Disk 0 has events == u64::MAX (freshest), disk 1 has u64::MAX - 2 (stale).
    let d0 = make_disk(0, u64::MAX, &fresh_data);
    let d1_stale = make_disk(1, u64::MAX - 2, &stale_data);
    let arrays = crate::md::assemble_md(&[d0.clone(), d1_stale]);
    assert_eq!(arrays.len(), 1);
    let a = &arrays[0];
    assert!(a.members[0].is_some(), "freshest u64::MAX member kept");
    assert!(a.members[1].is_none(), "stale u64::MAX - 2 member excluded");
    assert_eq!(read_all(&**a.device.as_ref().unwrap()), fresh_data);

    // Disk 0 has events == u64::MAX, disk 1 has u64::MAX - 1 (within 1 event -> both active).
    let d1_fresh = make_disk(1, u64::MAX - 1, &fresh_data);
    let arrays2 = crate::md::assemble_md(&[d0, d1_fresh]);
    assert_eq!(arrays2.len(), 1);
    assert!(arrays2[0].members[0].is_some());
    assert!(arrays2[0].members[1].is_some());
    assert_eq!(read_all(&**arrays2[0].device.as_ref().unwrap()), fresh_data);
}

#[test]
fn ldm_missing_partition_vblk_respects_unambiguous_column_index_and_rejects_ambiguous() {
    use crate::ldm::testgen as lg;

    let size = 4 * MIB;
    let ls = 2048u64;
    let cs = (size / 512) as u64 - 2048;
    let chunk = 64 * KIB;
    let col_sectors = 512u64; // 256 KiB per column
    let logical = pattern(2 * (col_sectors as usize) * 512, 777);
    let cols = encode_parity(5, 2, 3, chunk, &logical);

    let guids = [G1, G2, G3];
    let build_disks = |part_recs: Vec<Vec<u8>>| -> Vec<Arc<dyn BlockDevice>> {
        let mut recs = vec![
            lg::disk(1, "Disk1", G1),
            lg::disk(2, "Disk2", G2),
            lg::disk(3, "Disk3", G3),
            lg::volume(40, "Raid5Vol", "raid5", 1, 2 * col_sectors),
            lg::component(41, 40, 3, 3, (chunk / 512) as u64, 3),
        ];
        recs.extend(part_recs);
        (0..3)
            .map(|i| {
                let mut d = vec![0u8; size];
                let off = (ls as usize) * 512;
                d[off..off + cols[i].len()].copy_from_slice(&cols[i]);
                lg::write_ldm(&mut d, guids[i], GROUP, ls, cs, &recs);
                mem(d)
            })
            .collect()
    };

    // 1. Missing partition VBLK for middle column with unambiguous 0-based indices [0, 2].
    let devs_0based = build_disks(vec![
        lg::partition(42, 0, 0, col_sectors, 41, 1, Some(0)),
        lg::partition(44, 0, 0, col_sectors, 41, 3, Some(2)),
    ]);
    let g = &ldm::assemble_ldm(&devs_0based)[0];
    assert!(g.volumes[0].device.is_ok(), "0-based [0,2] must assemble");
    assert_eq!(
        read_all(&**g.volumes[0].device.as_ref().unwrap()),
        logical,
        "0-based [0, 2] must place disk 3 in slot 2 and reconstruct slot 1"
    );

    // 2. Missing partition VBLK for middle column with unambiguous 1-based indices [1, 3].
    let devs_1based = build_disks(vec![
        lg::partition(42, 0, 0, col_sectors, 41, 1, Some(1)),
        lg::partition(44, 0, 0, col_sectors, 41, 3, Some(3)),
    ]);
    let g = &ldm::assemble_ldm(&devs_1based)[0];
    assert!(g.volumes[0].device.is_ok(), "1-based [1,3] must assemble");
    assert_eq!(
        read_all(&**g.volumes[0].device.as_ref().unwrap()),
        logical,
        "1-based [1, 3] must place disk 3 in slot 2 and reconstruct slot 1"
    );

    // 3. Intact 1-based indices [1, 2, 3].
    let devs_1based_all = build_disks(vec![
        lg::partition(42, 0, 0, col_sectors, 41, 1, Some(1)),
        lg::partition(43, 0, 0, col_sectors, 41, 2, Some(2)),
        lg::partition(44, 0, 0, col_sectors, 41, 3, Some(3)),
    ]);
    let g = &ldm::assemble_ldm(&devs_1based_all)[0];
    assert!(g.volumes[0].device.is_ok(), "1-based [1,2,3] must assemble");
    assert_eq!(read_all(&**g.volumes[0].device.as_ref().unwrap()), logical);

    // 4. Ambiguous indices [1, 2] for 3 columns: could be 0-based missing 0 OR 1-based missing 3.
    let devs_ambig = build_disks(vec![
        lg::partition(43, 0, 0, col_sectors, 41, 2, Some(1)),
        lg::partition(44, 0, 0, col_sectors, 41, 3, Some(2)),
    ]);
    let g = &ldm::assemble_ldm(&devs_ambig)[0];
    assert!(
        g.volumes[0].device.is_err(),
        "ambiguous [1, 2] indices for 3 columns must return an error, not guess"
    );

    // 5. Missing column index when a partition VBLK is missing must return an error.
    let devs_noindex = build_disks(vec![
        lg::partition(42, 0, 0, col_sectors, 41, 1, None),
        lg::partition(44, 0, 0, col_sectors, 41, 3, Some(2)),
    ]);
    let g = &ldm::assemble_ldm(&devs_noindex)[0];
    assert!(
        g.volumes[0].device.is_err(),
        "missing column index on degraded LDM RAID-5 must return an error"
    );
}

#[test]
fn ldm_rejects_unbounded_columns_and_u64_overflows() {
    use crate::ldm::testgen as lg;

    let size = 4 * MIB;
    let ls = 2048u64;
    let cs = (size / 512) as u64 - 2048;

    // 1. Crafted PRIVHEAD with config_start = u64::MAX - 5 must not panic on base + OFF_VMDB.
    let mut bad_ph_disk = vec![0u8; size];
    lg::write_ldm(&mut bad_ph_disk, G1, GROUP, ls, cs, &[]);
    bad_ph_disk[6 * 512 + 0x12B..6 * 512 + 0x133].copy_from_slice(&(u64::MAX - 5).to_be_bytes());
    let g_ph = ldm::assemble_ldm(&[mem(bad_ph_disk)]);
    assert_eq!(g_ph.len(), 1);
    assert!(!g_ph[0].warnings.is_empty());

    // 2. Crafted component with huge columns (257, 0x4000_0000, u64::MAX) must fail cleanly without OOM/panic.
    for bad_cols in [0u64, 257, 0x4000_0000, u64::MAX] {
        let mut huge_col_disk = vec![0u8; size];
        let recs = vec![
            lg::disk(1, "Disk1", G1),
            lg::volume(10, "HugeCols", "gen", 1, 1024),
            lg::component(11, 10, 1, 1, 128, bad_cols),
            lg::partition(12, 0, 0, 1024, 11, 1, Some(0)),
        ];
        lg::write_ldm(&mut huge_col_disk, G1, GROUP, ls, cs, &recs);
        let g_col = ldm::assemble_ldm(&[mem(huge_col_disk)]);
        assert_eq!(g_col.len(), 1);
        assert!(
            g_col[0].volumes[0].device.is_err(),
            "columns = {bad_cols} must be rejected"
        );
    }

    // 3. Crafted partition with overflowing vol_offset / size / chunk * 512 must return Err.
    let overflow_sectors = (u64::MAX / 512) + 1;
    let mut ovf_disk = vec![0u8; size];
    let recs_ovf = vec![
        lg::disk(1, "Disk1", G1),
        lg::volume(10, "OvfConcat", "gen", 1, 1024),
        lg::component(11, 10, 2, 1, 0, 0),
        lg::partition(12, 0, overflow_sectors, 1024, 11, 1, None),
        lg::volume(20, "OvfStripe", "gen", 1, 1024),
        lg::component(21, 20, 1, 1, overflow_sectors, 1),
        lg::partition(22, 0, 0, 1024, 21, 1, Some(0)),
    ];
    lg::write_ldm(&mut ovf_disk, G1, GROUP, ls, cs, &recs_ovf);
    let g_ovf = ldm::assemble_ldm(&[mem(ovf_disk)]);
    assert_eq!(g_ovf.len(), 1);
    for v in &g_ovf[0].volumes {
        assert!(
            v.device.is_err(),
            "volume {} should fail on overflow",
            v.name
        );
    }
}
