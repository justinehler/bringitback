//! Lost-partition scanner on synthetic multi-filesystem disks.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use bib_io::{BlockDevice, MemoryBlockDevice};
use bib_partitions::gpt::{self, crc32, Guid};
use bib_partitions::{
    scan_lost_partitions, PartitionScanOptions, RecoveredFsKind, RecoveredPartition, ScanMode,
};

const MIB: usize = 1 << 20;
const SS: usize = 512;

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
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ------------------------------------------------------------------ filesystems

fn ntfs(d: &mut [u8], p: usize, len: usize) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x52, 0x90]);
    put(&mut bs, 3, b"NTFS    ");
    put16(&mut bs, 11, 512);
    bs[13] = 8;
    put64(&mut bs, 0x28, (len / 512 - 1) as u64);
    put64(&mut bs, 0x30, 4);
    put64(&mut bs, 0x38, 2);
    bs[0x40] = 0xF6; // 2^10 = 1024-byte MFT records
    put64(&mut bs, 0x48, 0x1122_3344_5566_7788);
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + len - 512, &bs);
    let mft = p + 4 * 4096;
    for i in 0..4 {
        put(d, mft + i * 1024, b"FILE");
    }
    // $Volume (record 3) with fixups and a $VOLUME_NAME attribute.
    let r = mft + 3 * 1024;
    put16(d, r + 4, 0x30);
    put16(d, r + 6, 3);
    put16(d, r + 0x14, 0x38);
    put16(d, r + 0x30, 0x0007); // update sequence number
    put16(d, r + 0x32, 0); // original bytes of sector 1 end
    put16(d, r + 0x34, 0); // original bytes of sector 2 end
    put16(d, r + 510, 0x0007);
    put16(d, r + 1022, 0x0007);
    let a = r + 0x38;
    let name = utf16("WinData");
    put32(d, a, 0x60);
    put32(d, a + 4, 48);
    put32(d, a + 16, name.len() as u32);
    put16(d, a + 20, 24);
    put(d, a + 24, &name);
    put32(d, a + 48, 0xFFFF_FFFF);
}

fn fat32(d: &mut [u8], p: usize, len: usize) {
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
    put32(&mut bs, 67, 0xABCD_1234);
    put(&mut bs, 71, b"USBSTICK   ");
    put(&mut bs, 82, b"FAT32   ");
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + 6 * 512, &bs);
    put(d, p + 32 * 512, &[0xF8, 0xFF, 0xFF, 0x0F]);
}

fn fat16(d: &mut [u8], p: usize, len: usize) {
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
    put32(&mut bs, 39, 0x0BAD_F00D);
    put(&mut bs, 43, b"OLDFAT16   ");
    put(&mut bs, 54, b"FAT16   ");
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    put(d, p + 4 * 512, &[0xF8, 0xFF, 0xFF, 0xFF]);
}

fn exfat(d: &mut [u8], p: usize, len: usize) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x76, 0x90]);
    put(&mut bs, 3, b"EXFAT   ");
    put64(&mut bs, 64, (p / 512) as u64);
    put64(&mut bs, 72, (len / 512) as u64);
    put32(&mut bs, 80, 128);
    put32(&mut bs, 84, 8);
    put32(&mut bs, 88, 256);
    put32(&mut bs, 92, 900);
    put32(&mut bs, 96, 4);
    put32(&mut bs, 100, 0x5EED_CAFE);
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
    let root = p + 256 * 512 + 2 * 4096;
    d[root] = 0x83;
    d[root + 1] = 6;
    put(d, root + 2, &utf16("EXDATA"));
}

fn ext_sb(group: u16) -> [u8; 1024] {
    let mut sb = [0u8; 1024];
    put32(&mut sb, 0, 256);
    put32(&mut sb, 4, 4096);
    put32(&mut sb, 20, 1);
    put32(&mut sb, 24, 0);
    put32(&mut sb, 32, 1024);
    put32(&mut sb, 40, 64);
    put16(&mut sb, 56, 0xEF53);
    put32(&mut sb, 76, 1);
    put16(&mut sb, 90, group);
    put32(&mut sb, 96, 0x40);
    put(&mut sb, 104, &[0x42; 16]);
    put(&mut sb, 120, b"linuxroot");
    sb
}

fn ext4(d: &mut [u8], p: usize) {
    put(d, p + 1024, &ext_sb(0));
    put(d, p + (1 + 1024) * 1024, &ext_sb(1));
}

fn fletcher(block: &mut [u8]) {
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

fn apfs(d: &mut [u8], p: usize, len: usize) {
    let mut b = vec![0u8; 4096];
    put64(&mut b, 8, 1);
    put64(&mut b, 16, 5);
    put32(&mut b, 24, 0x8000_0001);
    put(&mut b, 32, b"NXSB");
    put32(&mut b, 36, 4096);
    put64(&mut b, 40, (len / 4096) as u64);
    put(&mut b, 72, &[0xA9; 16]);
    put32(&mut b, 104, 8);
    put32(&mut b, 108, 16);
    put64(&mut b, 112, 1);
    put64(&mut b, 120, 9);
    put32(&mut b, 136, 0);
    put32(&mut b, 140, 2);
    fletcher(&mut b);
    put(d, p, &b);
    put(d, p + 2 * 4096, &b);
}

fn hfsplus(d: &mut [u8], p: usize, len: usize) {
    let mut vh = [0u8; 512];
    put(&mut vh, 0, b"H+\0\x04");
    put32be(&mut vh, 16, 0xD00D_FEED);
    put32be(&mut vh, 40, 4096);
    put32be(&mut vh, 44, (len / 4096) as u32);
    put(&mut vh, 104, &[0x77; 8]);
    put32be(&mut vh, 288, 10);
    put(d, p + 1024, &vh);
    put(d, p + len - 1024, &vh);
    let node = p + 10 * 4096;
    d[node + 8] = 1;
    put(d, node + 10, &3u16.to_be_bytes());
    put(d, node + 32, &4096u16.to_be_bytes());
}

fn xfs(d: &mut [u8], p: usize, len: usize) {
    let mut sb = [0u8; 512];
    put(&mut sb, 0, b"XFSB");
    put32be(&mut sb, 4, 4096);
    put64be(&mut sb, 8, (len / 4096) as u64);
    put(&mut sb, 32, &[0x58; 16]);
    put32be(&mut sb, 84, 256);
    put32be(&mut sb, 88, 4);
    put(&mut sb, 102, &512u16.to_be_bytes());
    put(&mut sb, 108, b"xfsvol");
    for ag in 0..4 {
        let o = p + ag * 256 * 4096;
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
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn btrfs(d: &mut [u8], p: usize, len: usize) {
    let mut sb = vec![0u8; 4096];
    put(&mut sb, 32, &[0xB7; 16]);
    put64(&mut sb, 48, 65_536);
    put(&mut sb, 64, b"_BHRfS_M");
    put64(&mut sb, 112, len as u64);
    put32(&mut sb, 144, 4096);
    put64(&mut sb, 0xC9 + 8, len as u64);
    put(&mut sb, 0x12B, b"btrdata");
    let c = crc32c(&sb[32..]);
    put32(&mut sb, 0, c);
    put(d, p + 65_536, &sb);
}

fn f2fs(d: &mut [u8], p: usize, len: usize) {
    let mut sb = [0u8; 1024];
    put32(&mut sb, 0, 0xF2F5_2010);
    put32(&mut sb, 16, 12);
    put64(&mut sb, 36, (len / 4096) as u64);
    put(&mut sb, 108, &[0xF2; 16]);
    put(&mut sb, 124, &utf16("f2fsvol"));
    put32(&mut sb, 76, 16);
    put(d, p + 1024, &sb);
    put(d, p + 4096 + 1024, &sb);
    let mut cp = vec![0u8; 4096];
    put64(&mut cp, 0, 7);
    put32(&mut cp, 164, 4092);
    let mut crc = 0xF2F5_2010u32;
    for &b in &cp[..4092] {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    put32(&mut cp, 4092, crc);
    put(d, p + 16 * 4096, &cp);
}

fn luks2(d: &mut [u8], p: usize, len: usize) {
    let json = format!(
        r#"{{"keyslots":{{}},"tokens":{{}},"segments":{{"0":{{"type":"crypt","offset":"16384","size":"{}","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512}}}},"digests":{{}},"config":{{"json_size":"12288","keyslots_size":"0"}}}}"#,
        len - 16384
    );
    for (off, magic) in [(0usize, b"LUKS\xBA\xBE"), (16384, b"SKUL\xBA\xBE")] {
        let mut h = vec![0u8; 16384];
        put(&mut h, 0, magic);
        put(&mut h, 6, &2u16.to_be_bytes());
        put64be(&mut h, 8, 16384);
        put(&mut h, 24, b"cryptdata");
        put(&mut h, 72, b"sha256");
        put(&mut h, 168, b"6a1f0c2e-1111-2222-3333-444455556666");
        put64be(&mut h, 256, off as u64);
        put(&mut h, 4096, json.as_bytes());
        put(d, p + off, &h);
    }
}

fn luks1(d: &mut [u8], p: usize) {
    put(d, p, b"LUKS\xBA\xBE");
    put(d, p + 6, &1u16.to_be_bytes());
    put(d, p + 8, b"aes");
    put(d, p + 40, b"xts-plain64");
    put(d, p + 72, b"sha256");
    put32be(d, p + 104, 4096);
    put32be(d, p + 108, 64);
    put(d, p + 168, b"0f0f0f0f-aaaa-bbbb-cccc-ddddeeeeffff");
}

fn bitlocker(d: &mut [u8], p: usize, len: usize) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x58, 0x90]);
    put(&mut bs, 3, b"-FVE-FS-");
    put16(&mut bs, 11, 512);
    bs[13] = 8;
    for i in 0..3 {
        put64(&mut bs, 176 + i * 8, ((i + 1) * MIB) as u64);
    }
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    let desc = utf16("BitLocker Vol");
    let entry_len = 8 + desc.len();
    for i in 0..3 {
        let m = p + (i + 1) * MIB;
        put(d, m, b"-FVE-FS-");
        put16(d, m + 10, 2);
        put64(d, m + 16, len as u64);
        put32(d, m + 64, (48 + entry_len) as u32);
        put32(d, m + 68, 1);
        put32(d, m + 72, 48);
        put(d, m + 80, &[0x3C; 16]);
        let e = m + 64 + 48;
        put16(d, e, entry_len as u16);
        put16(d, e + 2, 0x0007);
        put16(d, e + 4, 0x0002);
        put16(d, e + 6, 1);
        put(d, e + 8, &desc);
    }
}

fn iso(d: &mut [u8], p: usize, len: usize) {
    let v = p + 32_768;
    d[v] = 1;
    put(d, v + 1, b"CD001");
    d[v + 6] = 1;
    put(d, v + 40, b"MYDISC                          ");
    put32(d, v + 80, (len / 2048) as u32);
    put16(d, v + 128, 2048);
    d[v + 2048] = 255;
    put(d, v + 2048 + 1, b"CD001");
}

fn udf(d: &mut [u8], p: usize, len: usize) {
    for (i, id) in [b"BEA01", b"NSR02", b"TEA01"].iter().enumerate() {
        put(d, p + 32_768 + i * 2048 + 1, *id);
    }
    let s = |n: usize| p + n * 2048;
    put16(d, s(256), 2);
    put32(d, s(256) + 16, 4 * 2048);
    put32(d, s(256) + 20, 257);
    put16(d, s(257), 5);
    put32(d, s(257) + 188, 300);
    put32(d, s(257) + 192, (len / 2048 - 300) as u32);
    put16(d, s(258), 6);
    let mut lbl = [0u8; 128];
    lbl[0] = 8;
    lbl[1..7].copy_from_slice(b"UDFVOL");
    lbl[127] = 7;
    put(d, s(258) + 84, &lbl);
    put16(d, s(259), 8);
}

fn xdr_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend(s);
    out.resize(out.len().div_ceil(4) * 4, 0);
}

fn nv_pair(name: &str, ty: u32, value: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    xdr_str(&mut body, name.as_bytes());
    body.extend(ty.to_be_bytes());
    body.extend(1u32.to_be_bytes());
    body.extend(value);
    let mut pair = Vec::new();
    pair.extend(((body.len() + 8) as u32).to_be_bytes());
    pair.extend(((body.len() + 8) as u32).to_be_bytes());
    pair.extend(body);
    pair
}

fn nvlist(pairs: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0, 0, 0, 0, 0, 0, 0, 1];
    for p in pairs {
        v.extend(p);
    }
    v.extend([0u8; 8]);
    v
}

fn zfs(d: &mut [u8], p: usize, psize: usize) {
    let asize = (psize - 4 * MIB - 512 * 1024) as u64;
    let mut name = Vec::new();
    xdr_str(&mut name, b"tank");
    let tree = nvlist(&[nv_pair("asize", 8, &asize.to_be_bytes())]);
    let top = nvlist(&[
        nv_pair("version", 8, &5000u64.to_be_bytes()),
        nv_pair("name", 9, &name),
        nv_pair("pool_guid", 8, &0xDEAD_BEEF_0042u64.to_be_bytes()),
        nv_pair("vdev_tree", 19, &tree),
    ]);
    let mut label = vec![1u8, 1, 0, 0];
    label.extend(top);
    for l in [0, 256 * 1024, psize - 512 * 1024, psize - 256 * 1024] {
        put(d, p + l + 16 * 1024, &label);
        put64(d, p + l + 128 * 1024, 0x00BA_B10C);
    }
}

fn refs(d: &mut [u8], p: usize, len: usize) {
    put(d, p + 3, b"ReFS\0\0\0\0");
    put(d, p + 16, b"FSRS");
    put64(d, p + 0x18, (len / 512) as u64);
    put32(d, p + 0x20, 512);
    put32(d, p + 0x24, 8);
    put64(d, p + 0x38, 0x0102_0304_0506_0708);
}

fn ufs2(d: &mut [u8], p: usize, len: usize) {
    let sb = p + 65_536;
    put32(d, sb + 52, 4096);
    put64(d, sb + 1080, (len / 4096) as u64);
    put32(d, sb + 1372, 0x1954_0119);
    put(d, sb + 680, b"ufsvol");
    put32(d, sb + 144, 0x1234);
    put32(d, sb + 148, 0x5678);
}

// ------------------------------------------------------------------ disk layout

struct Expect {
    kind: RecoveredFsKind,
    start: usize,
    len: usize,
    label: Option<&'static str>,
}

const DISK: usize = 80 * MIB;

fn e(
    kind: RecoveredFsKind,
    start_mib: usize,
    len_mib: usize,
    label: Option<&'static str>,
) -> Expect {
    Expect {
        kind,
        start: start_mib * MIB,
        len: len_mib * MIB,
        label,
    }
}

fn layout() -> Vec<Expect> {
    use RecoveredFsKind as K;
    vec![
        e(K::Ntfs, 1, 4, Some("WinData")),
        e(K::Fat32, 5, 4, Some("USBSTICK")),
        e(K::ExFat, 9, 4, Some("EXDATA")),
        e(K::Ext4, 13, 4, Some("linuxroot")),
        e(K::Apfs, 17, 4, None),
        e(K::HfsPlus, 21, 4, None),
        e(K::Xfs, 25, 4, Some("xfsvol")),
        e(K::Btrfs, 29, 4, Some("btrdata")),
        e(K::F2fs, 33, 4, Some("f2fsvol")),
        e(K::Luks2, 37, 4, Some("cryptdata")),
        e(K::BitLocker, 41, 4, Some("BitLocker Vol")),
        e(K::Iso9660, 45, 4, Some("MYDISC")),
        e(K::Zfs, 49, 8, Some("tank")),
        e(K::ReFs, 57, 4, None),
        e(K::Ufs2, 61, 4, Some("ufsvol")),
        e(K::Luks1, 65, 4, None),
        e(K::Fat16, 69, 4, Some("OLDFAT16")),
        e(K::Udf, 73, 4, Some("UDFVOL")),
    ]
}

fn build_disk() -> Vec<u8> {
    let mut d = vec![0u8; DISK];
    for x in layout() {
        let (p, l) = (x.start, x.len);
        use RecoveredFsKind as K;
        match x.kind {
            K::Ntfs => ntfs(&mut d, p, l),
            K::Fat32 => fat32(&mut d, p, l),
            K::ExFat => exfat(&mut d, p, l),
            K::Ext4 => ext4(&mut d, p),
            K::Apfs => apfs(&mut d, p, l),
            K::HfsPlus => hfsplus(&mut d, p, l),
            K::Xfs => xfs(&mut d, p, l),
            K::Btrfs => btrfs(&mut d, p, l),
            K::F2fs => f2fs(&mut d, p, l),
            K::Luks2 => luks2(&mut d, p, l),
            K::BitLocker => bitlocker(&mut d, p, l),
            K::Iso9660 => iso(&mut d, p, l),
            K::Zfs => zfs(&mut d, p, l),
            K::ReFs => refs(&mut d, p, l),
            K::Ufs2 => ufs2(&mut d, p, l),
            K::Luks1 => luks1(&mut d, p),
            K::Fat16 => fat16(&mut d, p, l),
            K::Udf => udf(&mut d, p, l),
            _ => unreachable!(),
        }
    }
    d
}

fn put_mbr_entry(disk: &mut [u8], i: usize, ty: u8, start: u32, count: u32) {
    let o = 446 + i * 16;
    disk[o + 4] = ty;
    disk[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    disk[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
}

/// Writes a GPT (protective MBR, primary and backup) listing `parts` (byte ranges).
fn write_gpt(disk: &mut [u8], parts: &[(usize, usize)]) {
    let sectors = (disk.len() / SS) as u64;
    put_mbr_entry(disk, 0, 0xEE, 1, (sectors - 1) as u32);
    let mut entries = vec![0u8; 128 * 128];
    for (i, (s, l)) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&gpt::LINUX_FILESYSTEM_GUID.0);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&((s / SS) as u64).to_le_bytes());
        e[40..48].copy_from_slice(&(((s + l) / SS - 1) as u64).to_le_bytes());
    }
    let entries_crc = crc32(&entries);
    let header = |my: u64, alt: u64, entry_lba: u64| {
        let mut h = vec![0u8; SS];
        h[0..8].copy_from_slice(gpt::GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(sectors - 34).to_le_bytes());
        h[56..72].copy_from_slice(&Guid([0xAB; 16]).0);
        h[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };
    let last = sectors - 1;
    let backup_array = last - 32;
    disk[SS..2 * SS].copy_from_slice(&header(1, last, 2));
    disk[2 * SS..2 * SS + entries.len()].copy_from_slice(&entries);
    let bo = backup_array as usize * SS;
    disk[bo..bo + entries.len()].copy_from_slice(&entries);
    disk[last as usize * SS..].copy_from_slice(&header(last, 1, backup_array));
}

fn wipe_tables(d: &mut [u8]) {
    let n = d.len();
    d[..MIB].fill(0);
    d[n - MIB..].fill(0);
}

fn scan(d: Vec<u8>, opts: &PartitionScanOptions) -> Vec<RecoveredPartition> {
    let dev = MemoryBlockDevice::new(d);
    let mut calls = 0;
    let r = scan_lost_partitions(&dev, opts, |p| {
        calls += 1;
        assert!(p.bytes_done <= p.bytes_total);
    })
    .unwrap();
    assert!(calls > 0);
    assert!(!r.cancelled);
    r.partitions
}

fn assert_all_found(found: &[RecoveredPartition], expect: &[Expect]) {
    for x in expect {
        let hit = found
            .iter()
            .find(|p| p.offset_bytes == x.start as u64 && p.kind == x.kind)
            .unwrap_or_else(|| {
                panic!(
                    "{:?} at {} MiB not found in {found:#?}",
                    x.kind,
                    x.start / MIB
                )
            });
        assert_eq!(hit.len_bytes, x.len as u64, "{:?} length", x.kind);
        assert_eq!(hit.label.as_deref(), x.label, "{:?} label", x.kind);
        assert!(hit.nested_in.is_none(), "{:?} nested", x.kind);
        assert!(
            hit.confidence >= 50,
            "{:?} confidence {}",
            x.kind,
            hit.confidence
        );
    }
    // Nothing spurious at the top level.
    let top: Vec<_> = found.iter().filter(|p| p.nested_in.is_none()).collect();
    assert_eq!(
        top.len(),
        expect.len(),
        "unexpected extra partitions: {top:#?}"
    );
}

#[test]
fn smart_scan_recovers_every_partition_after_table_wipe() {
    let mut d = build_disk();
    let parts: Vec<_> = layout().iter().map(|x| (x.start, x.len)).collect();
    write_gpt(&mut d, &parts);
    wipe_tables(&mut d);
    let found = scan(d, &PartitionScanOptions::default());
    assert_all_found(&found, &layout());
    assert!(found.iter().all(|p| !p.in_live_table));
    let luks1 = found
        .iter()
        .find(|p| p.kind == RecoveredFsKind::Luks1)
        .unwrap();
    assert!(!luks1.len_exact);
    let ntfs = found
        .iter()
        .find(|p| p.kind == RecoveredFsKind::Ntfs)
        .unwrap();
    assert_eq!(ntfs.uuid.as_deref(), Some("1122334455667788"));
    assert_eq!(ntfs.block_size, Some(4096));
    let ext = found
        .iter()
        .find(|p| p.kind == RecoveredFsKind::Ext4)
        .unwrap();
    assert_eq!(
        ext.uuid.as_deref(),
        Some("42424242-4242-4242-4242-424242424242")
    );
}

#[test]
fn deep_scan_recovers_every_partition_and_merges_internal_copies() {
    let mut d = build_disk();
    wipe_tables(&mut d);
    let found = scan(d, &PartitionScanOptions::deep(512));
    assert_all_found(&found, &layout());
    // Backup structures were seen and merged as extra evidence.
    let ntfs = found
        .iter()
        .find(|p| p.kind == RecoveredFsKind::Ntfs)
        .unwrap();
    assert!(
        ntfs.evidence.iter().any(|e| e == "backup boot sector"),
        "{ntfs:?}"
    );
    let zfs = found
        .iter()
        .find(|p| p.kind == RecoveredFsKind::Zfs)
        .unwrap();
    assert!(zfs.evidence.iter().any(|e| e == "vdev label L3"), "{zfs:?}");
}

#[test]
fn deep_scan_locates_filesystems_whose_first_sectors_are_destroyed() {
    let mut d = build_disk();
    wipe_tables(&mut d);
    let mib = |m: usize| m * MIB;
    d[mib(1)..mib(1) + 512].fill(0); // NTFS boot sector -> backup at the end
    d[mib(13) + 1024..mib(13) + 2048].fill(0); // ext4 primary superblock -> group 1
    d[mib(17)..mib(17) + 4096].fill(0); // APFS block 0 -> checkpoint copy
    d[mib(21) + 1024..mib(21) + 1536].fill(0); // HFS+ primary VH -> alternate
    d[mib(25)..mib(25) + 1024].fill(0); // XFS AG 0 -> secondary superblocks
    d[mib(33) + 1024..mib(33) + 2048].fill(0); // F2FS sb 0 -> sb 1
    d[mib(37)..mib(37) + 16384].fill(0); // LUKS2 primary header -> secondary
    d[mib(9)..mib(9) + 512].fill(0); // exFAT main boot -> backup boot region
    d[mib(5)..mib(5) + 512].fill(0); // FAT32 boot -> backup boot sector
    d[mib(49)..mib(49) + 512 * 1024].fill(0); // ZFS L0+L1 -> L2/L3
    let found = scan(d, &PartitionScanOptions::deep(512));
    assert_all_found(&found, &layout());
}

#[test]
fn live_table_entries_are_flagged_and_can_be_excluded() {
    let mut d = build_disk();
    // Only the first three partitions survive in the (rewritten) table.
    let parts: Vec<_> = layout().iter().take(3).map(|x| (x.start, x.len)).collect();
    write_gpt(&mut d, &parts);
    let all = scan(d.clone(), &PartitionScanOptions::default());
    assert_all_found(&all, &layout());
    assert_eq!(all.iter().filter(|p| p.in_live_table).count(), 3);
    let opts = PartitionScanOptions {
        exclude_live_table: true,
        ..PartitionScanOptions::default()
    };
    let lost = scan(d, &opts);
    assert_eq!(lost.len(), layout().len() - 3);
    assert!(lost.iter().all(|p| p.offset_bytes >= 13 * MIB as u64));
}

#[test]
fn backup_gpt_entry_without_signature_is_reported() {
    let mut d = vec![0u8; 16 * MIB];
    write_gpt(&mut d, &[(MIB, 2 * MIB)]);
    // Primary header gone; the backup GPT still names an (empty) partition.
    d[SS..34 * SS].fill(0);
    let found = scan(d, &PartitionScanOptions::default());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, RecoveredFsKind::Unknown);
    assert_eq!(found[0].offset_bytes, MIB as u64);
    assert_eq!(found[0].len_bytes, 2 * MIB as u64);
}

#[test]
fn stop_flag_cancels() {
    let d = build_disk();
    let flag = Arc::new(AtomicBool::new(true));
    let opts = PartitionScanOptions {
        mode: ScanMode::Deep,
        stop_flag: Some(flag),
        ..PartitionScanOptions::default()
    };
    let dev = MemoryBlockDevice::new(d);
    let r = scan_lost_partitions(&dev, &opts, |_| {}).unwrap();
    assert!(r.cancelled);
}

#[test]
fn random_noise_yields_nothing() {
    let mut d = vec![0u8; 8 * MIB];
    let mut x = 0x1234_5678_9ABC_DEF0u64;
    for b in &mut d {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    let found = scan(d, &PartitionScanOptions::deep(512));
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn recovered_partition_serializes() {
    let mut d = build_disk();
    wipe_tables(&mut d);
    let found = scan(d, &PartitionScanOptions::default());
    let json = serde_json::to_string(&found).unwrap();
    let back: Vec<RecoveredPartition> = serde_json::from_str(&json).unwrap();
    assert_eq!(back, found);
}

/// A disk with one unreadable sector.
struct BadSector {
    inner: MemoryBlockDevice,
    bad: u64,
}

impl BlockDevice for BadSector {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        let end = offset + buf.len() as u64;
        if offset < self.bad + 512 && end > self.bad {
            return Err(std::io::Error::other("injected media error"));
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

#[test]
fn one_bad_sector_does_not_hide_a_scan_window() {
    // An NTFS volume at an offset that is not 64 KiB aligned, and one bad sector in
    // the same 4 MiB deep-scan window.
    let mut d = vec![0u8; 16 << 20];
    let p = (1 << 20) + 3 * 512;
    ntfs(&mut d, p, 4 << 20);
    let dev = BadSector {
        inner: MemoryBlockDevice::new(d),
        bad: 3 << 20,
    };
    let r = scan_lost_partitions(&dev, &PartitionScanOptions::deep(512), |_| {}).unwrap();
    assert!(
        r.partitions
            .iter()
            .any(|x| x.kind == RecoveredFsKind::Ntfs && x.offset_bytes == p as u64),
        "{:#?}",
        r.partitions
    );
    // Only the bad sector itself is unreadable, not the whole window.
    assert_eq!(r.unreadable_bytes, 512);
    assert!(!r.cancelled);

    // A raised stop flag cancels (also during consolidation).
    let stop = Arc::new(AtomicBool::new(true));
    let opts = PartitionScanOptions {
        stop_flag: Some(stop),
        ..PartitionScanOptions::deep(512)
    };
    let r = scan_lost_partitions(&dev, &opts, |_| {}).unwrap();
    assert!(r.cancelled);
}

/// A disk that disappears (ENXIO) for every read past `gone_at`.
struct Disconnected {
    inner: MemoryBlockDevice,
    gone_at: u64,
    failed_reads: std::sync::atomic::AtomicUsize,
}

impl BlockDevice for Disconnected {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset + buf.len() as u64 > self.gone_at {
            self.failed_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            #[cfg(unix)]
            return Err(std::io::Error::from_raw_os_error(6)); // ENXIO
            #[cfg(not(unix))]
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.inner.read_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

#[test]
fn disconnected_device_aborts_the_scan() {
    for opts in [
        PartitionScanOptions::default(),
        PartitionScanOptions::deep(512),
    ] {
        let dev = Disconnected {
            inner: MemoryBlockDevice::new(vec![0u8; 64 << 20]),
            gone_at: 8 << 20,
            failed_reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let r = scan_lost_partitions(&dev, &opts, |_| {});
        let err = r.expect_err("a vanished device must abort the scan");
        assert!(err.to_string().contains("I/O"), "{err}");
        // Aborted at the first fatal error instead of grinding through the rest of the
        // device as zeros (a handful of reads come from table discovery).
        let failed = dev.failed_reads.load(std::sync::atomic::Ordering::Relaxed);
        assert!(failed < 32, "{failed} failed reads");
    }
}

fn bitlocker_to_go(d: &mut [u8], p: usize, len: usize) {
    let mut bs = [0u8; 512];
    put(&mut bs, 0, &[0xEB, 0x58, 0x90]);
    put(&mut bs, 3, b"MSWIN4.1");
    put16(&mut bs, 11, 512);
    bs[13] = 8;
    put16(&mut bs, 14, 32);
    bs[16] = 2;
    bs[21] = 0xF8;
    put32(&mut bs, 32, (len / 512) as u32);
    put32(&mut bs, 36, 64);
    put(&mut bs, 82, b"FAT32   ");
    put(
        &mut bs,
        424,
        &[
            0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3,
            0xD0, 0x01,
        ],
    );
    for i in 0..3 {
        put64(&mut bs, 440 + i * 8, ((i + 1) * MIB) as u64);
    }
    put16(&mut bs, 510, 0xAA55);
    put(d, p, &bs);
    for i in 0..3 {
        let m = p + (i + 1) * MIB;
        put(d, m, b"-FVE-FS-");
        put16(d, m + 10, 2);
        put64(d, m + 16, len as u64);
        put32(d, m + 64, 48);
        put(d, m + 80, &[0x3D; 16]);
    }
}

#[test]
fn bitlocker_to_go_is_recognized() {
    let mut d = vec![0u8; 16 << 20];
    let p = 2 * MIB;
    let len = 8 * MIB;
    bitlocker_to_go(&mut d, p, len);
    for opts in [
        PartitionScanOptions::default(),
        PartitionScanOptions::deep(512),
    ] {
        let found = scan(d.clone(), &opts);
        let hit = found
            .iter()
            .find(|x| x.offset_bytes == p as u64 && x.nested_in.is_none())
            .unwrap_or_else(|| panic!("{found:#?}"));
        assert_eq!(hit.kind, RecoveredFsKind::BitLocker, "{found:#?}");
        assert_eq!(hit.len_bytes, len as u64);
        assert!(
            hit.evidence.iter().any(|e| e.contains("To Go")),
            "{:?}",
            hit.evidence
        );
        assert!(
            !found.iter().any(|x| x.kind == RecoveredFsKind::Fat32),
            "{found:#?}"
        );
    }
}
