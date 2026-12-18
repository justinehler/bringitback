//! End-to-end partition discovery on synthetic disk images.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use bib_io::{BlockDevice, MemoryBlockDevice};
use bib_partitions::gpt::{self, crc32, Guid};
use bib_partitions::{discover_partitions, PartitionScheme, PartitionSource, PartitionTypeHint};

const SS: usize = 512;

fn put_mbr_entry(
    disk: &mut [u8],
    sector_off: usize,
    i: usize,
    status: u8,
    ty: u8,
    start: u32,
    count: u32,
) {
    let o = sector_off + 446 + i * 16;
    disk[o] = status;
    disk[o + 4] = ty;
    disk[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    disk[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
    disk[sector_off + 510] = 0x55;
    disk[sector_off + 511] = 0xAA;
}

struct GptPart {
    ty: Guid,
    first: u64,
    last: u64,
    name: &'static str,
}

/// Writes a GPT (protective MBR, primary and backup) into `disk`.
fn write_gpt(disk: &mut [u8], parts: &[GptPart]) {
    let sectors = (disk.len() / SS) as u64;
    put_mbr_entry(disk, 0, 0, 0, 0xEE, 1, (sectors - 1) as u32);
    let mut entries = vec![0u8; 128 * 128];
    for (i, p) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&p.ty.0);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&p.first.to_le_bytes());
        e[40..48].copy_from_slice(&p.last.to_le_bytes());
        for (j, u) in p.name.encode_utf16().enumerate() {
            e[56 + j * 2..58 + j * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    let array_sectors = entries.len() as u64 / SS as u64;
    let header = |my: u64, alt: u64, entry_lba: u64| {
        let mut h = vec![0u8; SS];
        h[0..8].copy_from_slice(gpt::GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(sectors - 34).to_le_bytes());
        h[56..72].copy_from_slice(&[0xAB; 16]);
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
    disk[SS..2 * SS].copy_from_slice(&header(1, last, 2));
    disk[2 * SS..2 * SS + entries.len()].copy_from_slice(&entries);
    let bo = backup_array as usize * SS;
    disk[bo..bo + entries.len()].copy_from_slice(&entries);
    disk[last as usize * SS..].copy_from_slice(&header(last, 1, backup_array));
}

fn gpt_disk() -> Vec<u8> {
    let mut disk = vec![0u8; 4 << 20];
    write_gpt(
        &mut disk,
        &[
            GptPart {
                ty: gpt::EFI_SYSTEM_GUID,
                first: 40,
                last: 2087,
                name: "EFI",
            },
            GptPart {
                ty: gpt::APFS_PARTITION_TYPE_GUID,
                first: 2088,
                last: 6000,
                name: "Macintosh HD",
            },
            GptPart {
                ty: gpt::LINUX_FILESYSTEM_GUID,
                first: 6001,
                last: 8000,
                name: "",
            },
        ],
    );
    disk
}

#[test]
fn gpt_primary() {
    let dev = MemoryBlockDevice::new(gpt_disk());
    let t = discover_partitions(&dev).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Gpt);
    assert_eq!(t.sector_size, 512);
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    assert_eq!(t.partitions.len(), 3);
    let apfs = &t.partitions[1];
    assert_eq!(apfs.index, 2);
    assert_eq!(apfs.type_hint, PartitionTypeHint::Apfs);
    assert_eq!(apfs.offset_bytes, 2088 * 512);
    assert_eq!(apfs.len_bytes, (6000 - 2088 + 1) * 512);
    assert_eq!(apfs.name.as_deref(), Some("Macintosh HD"));
    assert_eq!(apfs.source, PartitionSource::Primary);
    assert_eq!(t.partitions[0].type_hint, PartitionTypeHint::EfiSystem);
    assert_eq!(
        t.partitions[2].type_hint,
        PartitionTypeHint::LinuxFilesystem
    );
    assert_eq!(t.partitions[2].name, None);
    // Slicing gives a device over exactly the partition.
    let s = apfs.slice(&dev);
    assert_eq!(s.len(), apfs.len_bytes);
    // Serializes for the UI.
    let json = serde_json::to_string(&t).unwrap();
    assert!(json.contains("\"type_hint\":\"apfs\""));
}

#[test]
fn gpt_backup_used_when_primary_destroyed() {
    let mut disk = gpt_disk();
    disk[SS..2 * SS].fill(0);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Gpt);
    assert_eq!(t.partitions.len(), 3);
    assert!(t
        .partitions
        .iter()
        .all(|p| p.source == PartitionSource::Backup));
    assert!(t.warnings.iter().any(|w| w.contains("backup")));
}

#[test]
fn protective_mbr_without_gpt_is_not_reported_as_partitions() {
    let mut disk = gpt_disk();
    disk[SS..2 * SS].fill(0);
    let n = disk.len();
    disk[n - SS..].fill(0);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Gpt);
    assert!(t.partitions.is_empty());
    assert!(t.warnings.iter().any(|w| w.contains("protective MBR")));
}

#[test]
fn mbr_with_ebr_chain() {
    let mut disk = vec![0u8; 8 << 20];
    put_mbr_entry(&mut disk, 0, 0, 0x80, 0x0C, 2048, 4096); // FAT32, bootable
    put_mbr_entry(&mut disk, 0, 1, 0, 0x0F, 8192, 8192); // extended 8192..16384
                                                         // EBR 1 at 8192: logical at +63, next EBR at ext+4096.
    put_mbr_entry(&mut disk, 8192 * SS, 0, 0, 0x83, 63, 2000);
    put_mbr_entry(&mut disk, 8192 * SS, 1, 0, 0x05, 4096, 4096);
    // EBR 2 at 12288: logical at +63, end of chain.
    put_mbr_entry(&mut disk, 12288 * SS, 0, 0, 0x07, 63, 3000);
    disk[440..444].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Mbr);
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    assert_eq!(t.disk_id.as_deref(), Some("DEADBEEF"));
    let got: Vec<_> = t
        .partitions
        .iter()
        .map(|p| {
            (
                p.index,
                p.offset_bytes / 512,
                p.len_bytes / 512,
                p.type_hint,
                p.bootable,
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (1, 2048, 4096, PartitionTypeHint::Fat32, true),
            (
                5,
                8192 + 63,
                2000,
                PartitionTypeHint::LinuxFilesystem,
                false
            ),
            (6, 12288 + 63, 3000, PartitionTypeHint::NtfsOrExfat, false),
        ]
    );
    assert_eq!(t.partitions[0].type_code, "0x0C");
}

#[test]
fn ebr_cycle_is_cut() {
    let mut disk = vec![0u8; 8 << 20];
    put_mbr_entry(&mut disk, 0, 0, 0, 0x05, 8192, 8192);
    put_mbr_entry(&mut disk, 8192 * SS, 0, 0, 0x83, 63, 100);
    put_mbr_entry(&mut disk, 8192 * SS, 1, 0, 0x05, 4096, 4096);
    put_mbr_entry(&mut disk, 12288 * SS, 0, 0, 0x83, 63, 100);
    // Points back to the first EBR.
    put_mbr_entry(&mut disk, 12288 * SS, 1, 0, 0x05, 0, 4096);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.partitions.len(), 2);
    assert!(t.warnings.iter().any(|w| w.contains("loops")));
}

#[test]
fn overlapping_entries_are_not_an_mbr() {
    let mut disk = vec![0u8; 1 << 20];
    put_mbr_entry(&mut disk, 0, 0, 0, 0x83, 100, 1000);
    put_mbr_entry(&mut disk, 0, 1, 0, 0x83, 500, 1000);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::None);
}

#[test]
fn superfloppy_fat_volume_has_no_table() {
    let mut disk = vec![0u8; 1 << 20];
    disk[0] = 0xEB;
    disk[1] = 0x58;
    disk[2] = 0x90;
    disk[3..11].copy_from_slice(b"MSDOS5.0");
    disk[0x52..0x5A].copy_from_slice(b"FAT32   ");
    // Boot code bytes that would look like a partition entry.
    put_mbr_entry(&mut disk, 0, 0, 0, 0x0C, 1, 10);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::None);
    assert!(t.partitions.is_empty());
    assert!(t.warnings.iter().any(|w| w.contains("sector 0")));
}

#[test]
fn blank_and_tiny_devices() {
    let t = discover_partitions(&MemoryBlockDevice::new(vec![0u8; 1 << 20])).unwrap();
    assert_eq!(t.scheme, PartitionScheme::None);
    // Shorter than one sector: an error, never a panic.
    assert!(discover_partitions(&MemoryBlockDevice::new(vec![0u8; 100])).is_err());
}

fn apm_entry(disk: &mut [u8], n: usize, count: u32, start: u32, len: u32, name: &str, ty: &str) {
    let o = n * SS;
    disk[o..o + 2].copy_from_slice(b"PM");
    disk[o + 4..o + 8].copy_from_slice(&count.to_be_bytes());
    disk[o + 8..o + 12].copy_from_slice(&start.to_be_bytes());
    disk[o + 12..o + 16].copy_from_slice(&len.to_be_bytes());
    disk[o + 16..o + 16 + name.len()].copy_from_slice(name.as_bytes());
    disk[o + 48..o + 48 + ty.len()].copy_from_slice(ty.as_bytes());
    disk[o + 88..o + 92].copy_from_slice(&0x3Fu32.to_be_bytes());
}

#[test]
fn apple_partition_map() {
    let mut disk = vec![0u8; 4 << 20];
    disk[0..2].copy_from_slice(b"ER");
    disk[2..4].copy_from_slice(&512u16.to_be_bytes());
    disk[4..8].copy_from_slice(&8192u32.to_be_bytes());
    apm_entry(&mut disk, 1, 4, 1, 63, "Apple", "Apple_partition_map");
    apm_entry(&mut disk, 2, 4, 64, 4000, "Untitled", "Apple_HFS");
    apm_entry(&mut disk, 3, 4, 4064, 100, "", "Apple_Free");
    apm_entry(&mut disk, 4, 4, 4164, 2000, "Linux", "Linux");
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Apm);
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    let got: Vec<_> = t
        .partitions
        .iter()
        .map(|p| {
            (
                p.index,
                p.offset_bytes,
                p.len_bytes,
                p.type_hint,
                p.name.clone(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                2,
                64 * 512,
                4000 * 512,
                PartitionTypeHint::HfsPlus,
                Some("Untitled".into())
            ),
            (
                4,
                4164 * 512,
                2000 * 512,
                PartitionTypeHint::LinuxFilesystem,
                Some("Linux".into())
            ),
        ]
    );
    assert_eq!(t.partitions[0].type_code, "Apple_HFS");
    assert!(t.partitions[0].bootable);
}

#[test]
fn random_garbage_never_panics() {
    let mut x = 0x1234_5678_9ABC_DEF0u64;
    for round in 0..64 {
        let mut disk = vec![0u8; 64 * 1024];
        for b in disk.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        // Sometimes add signatures to reach deeper parsing paths.
        if round % 2 == 0 {
            disk[510] = 0x55;
            disk[511] = 0xAA;
        }
        if round % 3 == 0 {
            disk[0..2].copy_from_slice(b"ER");
            disk[512..514].copy_from_slice(b"PM");
        }
        let _ = discover_partitions(&MemoryBlockDevice::new(disk));
    }
}

#[test]
fn real_mbr_beats_stale_backup_gpt() {
    // The disk was GPT, then repartitioned as MBR: the primary GPT header is gone, the
    // backup GPT at the end survived, and sector 0 is a real MBR.
    let mut disk = gpt_disk();
    disk[..SS].fill(0);
    disk[SS..2 * SS].fill(0);
    put_mbr_entry(&mut disk, 0, 0, 0x80, 0x83, 2048, 4096);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Mbr);
    assert_eq!(t.partitions.len(), 1);
    assert_eq!(t.partitions[0].offset_bytes, 2048 * 512);
    assert!(
        t.warnings.iter().any(|w| w.contains("backup GPT")),
        "{:?}",
        t.warnings
    );

    // A protective MBR with only the backup GPT still uses the GPT.
    let mut disk = gpt_disk();
    disk[SS..2 * SS].fill(0);
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Gpt);
    assert_eq!(t.partitions.len(), 3);
}

#[test]
fn mbr_of_4kn_disk_image_uses_4096_byte_sectors() {
    // An MBR written for 4096-byte sectors, read from an image reporting 512-byte
    // blocks: partition 1 at LBA 256 is 1 MiB in, where an NTFS boot sector sits.
    let mut disk = vec![0u8; 8 << 20];
    put_mbr_entry(&mut disk, 0, 0, 0, 0x07, 256, 512);
    put_mbr_entry(&mut disk, 0, 1, 0, 0x83, 1024, 512);
    disk[(1 << 20) + 3..(1 << 20) + 11].copy_from_slice(b"NTFS    ");
    // ext superblock magic of partition 2 (4 MiB in).
    disk[(4 << 20) + 1080..(4 << 20) + 1082].copy_from_slice(&[0x53, 0xEF]);
    let t = discover_partitions(&MemoryBlockDevice::new(disk.clone())).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Mbr);
    assert_eq!(t.sector_size, 4096);
    assert_eq!(t.partitions[0].offset_bytes, 1 << 20);
    assert_eq!(t.partitions[0].len_bytes, 2 << 20);
    assert_eq!(t.partitions[1].offset_bytes, 4 << 20);
    assert!(
        t.warnings.iter().any(|w| w.contains("4096")),
        "{:?}",
        t.warnings
    );

    // The same table where the 512-byte reading lands on the volumes stays 512.
    let mut d512 = vec![0u8; 8 << 20];
    put_mbr_entry(&mut d512, 0, 0, 0, 0x07, 2048, 4096);
    d512[2048 * 512 + 3..2048 * 512 + 11].copy_from_slice(b"NTFS    ");
    let t = discover_partitions(&MemoryBlockDevice::new(d512)).unwrap();
    assert_eq!(t.sector_size, 512);
    assert_eq!(t.partitions[0].offset_bytes, 2048 * 512);
}

#[test]
fn stray_pm_bytes_do_not_hide_a_real_mbr() {
    // A real MBR, and sector 1 happens to start with "PM" (leftover data): with no
    // driver descriptor and no plausible map it is not an Apple Partition Map.
    let mut disk = vec![0u8; 4 << 20];
    put_mbr_entry(&mut disk, 0, 0, 0x80, 0x83, 2048, 4096);
    apm_entry(
        &mut disk,
        1,
        0x4000_0000,
        77,
        0xFFFF_FFF0,
        "junk",
        "garbage",
    );
    let t = discover_partitions(&MemoryBlockDevice::new(disk.clone())).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Mbr, "{:?}", t.warnings);
    assert_eq!(t.partitions.len(), 1);

    // An "Apple_partition_map" first entry whose map runs off the device is rejected too.
    apm_entry(&mut disk, 1, 2, 1, 63, "Apple", "Apple_partition_map");
    apm_entry(&mut disk, 2, 2, 64, 1 << 30, "Huge", "Apple_HFS");
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Mbr, "{:?}", t.warnings);
}

#[test]
fn apm_without_driver_descriptor_still_found_when_plausible() {
    let mut disk = vec![0u8; 4 << 20];
    apm_entry(&mut disk, 1, 3, 1, 63, "Apple", "Apple_partition_map");
    apm_entry(&mut disk, 2, 3, 64, 4000, "Untitled", "Apple_HFS");
    apm_entry(&mut disk, 3, 3, 4064, 100, "", "Apple_Free");
    let t = discover_partitions(&MemoryBlockDevice::new(disk)).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Apm);
    assert_eq!(t.partitions.len(), 1);
    assert!(t
        .warnings
        .iter()
        .any(|w| w.contains("without a driver descriptor")));
}

#[test]
fn backup_gpt_found_at_alternate_lba_of_cloned_disk() {
    // A 4 MiB GPT disk cloned onto an 8 MiB disk: the backup stays where the original
    // disk ended (the primary's alternate_lba), not at the new physical end.
    let mut disk = gpt_disk();
    disk.resize(8 << 20, 0);
    // Damage the primary entry array so the backup is needed.
    disk[2 * SS..2 * SS + 16].fill(0xFF);
    let t = discover_partitions(&MemoryBlockDevice::new(disk.clone())).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Gpt);
    assert_eq!(t.partitions.len(), 3, "{:?}", t.warnings);
    assert!(t
        .partitions
        .iter()
        .all(|p| p.source == PartitionSource::Backup));
    let g = gpt::read_gpt(&MemoryBlockDevice::new(disk))
        .unwrap()
        .unwrap();
    assert!(g.from_backup);
    assert_eq!(g.header.my_lba, (4 << 20) / SS as u64 - 1);
}

#[test]
fn optical_disc_without_gpt_apm_mbr_reports_optical_toc() {
    use bib_io::images::optical::parse_cue;
    use bib_io::images::OpticalBlockDevice;
    use std::sync::Arc;

    // Single Mode 1/2048 ISO 9660 track wrapped in an OpticalBlockDevice.
    let mut iso = vec![0u8; 64 * 2048];
    let pvd = 16 * 2048;
    iso[pvd] = 1;
    iso[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    iso[pvd + 6] = 1;

    let cue = parse_cue(
        "FILE \"disc.iso\" BINARY\n\
         TRACK 01 MODE1/2048\n\
         INDEX 01 00:00:00\n",
    )
    .unwrap();
    let layout = cue.build_layout(&[iso.len() as u64]).unwrap();
    let dev = OpticalBlockDevice::from_devices(
        layout,
        vec![Arc::new(MemoryBlockDevice::with_block_size(iso, 2048))],
    )
    .unwrap();

    let t = discover_partitions(&dev).unwrap();
    assert_eq!(t.scheme, PartitionScheme::OpticalToc);
    assert_eq!(t.sector_size, 2048);
    assert!(
        t.partitions.is_empty(),
        "OpticalToc must leave partitions empty so multi-session disc-absolute LBAs stay intact"
    );

    // Verify serde names for optical scheme and hints.
    assert_eq!(
        serde_json::to_value(PartitionScheme::OpticalToc).unwrap(),
        "optical_toc"
    );
    assert_eq!(
        serde_json::to_value(PartitionTypeHint::OpticalData).unwrap(),
        "optical_data"
    );
    assert_eq!(
        serde_json::to_value(PartitionTypeHint::OpticalAudio).unwrap(),
        "optical_audio"
    );
    assert_eq!(
        serde_json::to_value(PartitionTypeHint::OpticalVideo).unwrap(),
        "optical_video"
    );
}

#[test]
fn hybrid_mac_pc_optical_disc_preserves_apm() {
    use bib_io::images::optical::parse_cue;
    use bib_io::images::OpticalBlockDevice;
    use std::sync::Arc;

    // Hybrid Mac/PC CD: 2048-byte APM starting at sector 0 + ISO 9660 PVD at sector 16.
    const BS: usize = 2048;
    let total_sectors = 128usize;
    let mut disc = vec![0u8; total_sectors * BS];

    // Block 0: APM Driver Descriptor Record ("ER", block size 2048).
    disc[0..2].copy_from_slice(&0x4552u16.to_be_bytes());
    disc[2..4].copy_from_slice(&(BS as u16).to_be_bytes());
    disc[4..8].copy_from_slice(&(total_sectors as u32).to_be_bytes());

    let put_apm_2k =
        |buf: &mut [u8], blk: usize, total: u32, start: u32, count: u32, name: &str, ty: &str| {
            let o = blk * BS;
            buf[o..o + 2].copy_from_slice(&0x504Du16.to_be_bytes());
            buf[o + 4..o + 8].copy_from_slice(&total.to_be_bytes());
            buf[o + 8..o + 12].copy_from_slice(&start.to_be_bytes());
            buf[o + 12..o + 16].copy_from_slice(&count.to_be_bytes());
            buf[o + 16..o + 16 + name.len()].copy_from_slice(name.as_bytes());
            buf[o + 48..o + 48 + ty.len()].copy_from_slice(ty.as_bytes());
        };
    put_apm_2k(&mut disc, 1, 2, 1, 2, "Apple", "Apple_partition_map");
    put_apm_2k(&mut disc, 2, 2, 32, 64, "MacHybrid", "Apple_HFS");

    // Sector 16: ISO 9660 PVD (PC side of the hybrid disc).
    let pvd = 16 * BS;
    disc[pvd] = 1;
    disc[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    disc[pvd + 6] = 1;

    let cue = parse_cue(
        "FILE \"hybrid.iso\" BINARY\n\
         TRACK 01 MODE1/2048\n\
         INDEX 01 00:00:00\n",
    )
    .unwrap();
    let layout = cue.build_layout(&[disc.len() as u64]).unwrap();
    let dev = OpticalBlockDevice::from_devices(
        layout,
        vec![Arc::new(MemoryBlockDevice::with_block_size(disc, 2048))],
    )
    .unwrap();

    let t = discover_partitions(&dev).unwrap();
    assert_eq!(t.scheme, PartitionScheme::Apm);
    assert_eq!(t.sector_size, 2048);
    assert_eq!(t.partitions.len(), 1);
    assert_eq!(t.partitions[0].name.as_deref(), Some("MacHybrid"));
    assert_eq!(t.partitions[0].type_hint, PartitionTypeHint::HfsPlus);
    assert_eq!(t.partitions[0].offset_bytes, 32 * BS as u64);
    assert_eq!(t.partitions[0].len_bytes, 64 * BS as u64);
}
