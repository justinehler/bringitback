//! GPT disk image writer (protective MBR, primary and backup headers and entry arrays).

use fs_apfs::gpt::{crc32, APFS_PARTITION_TYPE_GUID};

use crate::encode::{put_bytes, put_u32, put_u64};

/// Logical sector size used by generated disks.
pub const SECTOR: u64 = 512;
/// First LBA of the APFS partition (4 KiB aligned, as macOS does).
pub const PARTITION_START_LBA: u64 = 40;
const ENTRIES: usize = 128;
const ENTRY_SIZE: usize = 128;
const ENTRY_SECTORS: u64 = (ENTRIES * ENTRY_SIZE) as u64 / SECTOR;

/// Wraps `container` in a GPT disk with a single APFS partition.
/// Returns the disk bytes; the container starts at `PARTITION_START_LBA * 512`.
pub fn wrap_in_gpt(container: &[u8], disk_guid: [u8; 16], part_guid: [u8; 16]) -> Vec<u8> {
    let part_sectors = (container.len() as u64).div_ceil(SECTOR);
    let total_sectors = PARTITION_START_LBA + part_sectors + ENTRY_SECTORS + 1;
    let mut disk = vec![0u8; (total_sectors * SECTOR) as usize];
    let start = (PARTITION_START_LBA * SECTOR) as usize;
    put_bytes(&mut disk, start, container);

    // Protective MBR.
    let pe = 446;
    disk[pe + 4] = 0xEE;
    put_u32(&mut disk, pe + 8, 1);
    put_u32(
        &mut disk,
        pe + 12,
        (total_sectors - 1).min(0xFFFF_FFFF) as u32,
    );
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let last_lba = total_sectors - 1;
    let first_usable = 2 + ENTRY_SECTORS;
    let last_usable = last_lba - 1 - ENTRY_SECTORS;
    let mut entries = vec![0u8; ENTRIES * ENTRY_SIZE];
    put_bytes(&mut entries, 0, &APFS_PARTITION_TYPE_GUID.0);
    put_bytes(&mut entries, 16, &part_guid);
    put_u64(&mut entries, 32, PARTITION_START_LBA);
    put_u64(&mut entries, 40, PARTITION_START_LBA + part_sectors - 1);
    for (i, u) in "APFS Rescue".encode_utf16().enumerate() {
        entries[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    let entries_crc = crc32(&entries);

    let header = |my: u64, alt: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; SECTOR as usize];
        put_bytes(&mut h, 0, b"EFI PART");
        put_u32(&mut h, 8, 0x0001_0000);
        put_u32(&mut h, 12, 92);
        put_u64(&mut h, 24, my);
        put_u64(&mut h, 32, alt);
        put_u64(&mut h, 40, first_usable);
        put_u64(&mut h, 48, last_usable);
        put_bytes(&mut h, 56, &disk_guid);
        put_u64(&mut h, 72, entries_lba);
        put_u32(&mut h, 80, ENTRIES as u32);
        put_u32(&mut h, 84, ENTRY_SIZE as u32);
        put_u32(&mut h, 88, entries_crc);
        let crc = crc32(&h[..92]);
        put_u32(&mut h, 16, crc);
        h
    };
    let backup_entries_lba = last_lba - ENTRY_SECTORS;
    put_bytes(&mut disk, SECTOR as usize, &header(1, last_lba, 2));
    put_bytes(&mut disk, (2 * SECTOR) as usize, &entries);
    put_bytes(&mut disk, (backup_entries_lba * SECTOR) as usize, &entries);
    put_bytes(
        &mut disk,
        (last_lba * SECTOR) as usize,
        &header(last_lba, 1, backup_entries_lba),
    );
    disk
}
