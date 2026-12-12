---
title: "Lost & formatted partitions"
category: "damaged-encrypted"
order: 2
summary: "How BringItBack recovers missing or deleted partitions across GPT, MBR/EBR, and APM tables, and how to use Smart vs. Deep signature scanning."
---

# Lost & formatted partitions

When you accidentally delete a partition, initialize a disk, or overwrite the start of a drive with a new partition table, the filesystems inside usually survive intact. BringItBack can locate those partitions read-only without rewriting your partition table.

## Partition table recovery

Before scanning raw sectors, BringItBack checks every surviving partition table structure on the disk:

- **GPT (GUID Partition Table):** Reads both the primary GPT at the start of the disk and the **backup GPT** at the very end of the disk. If something wiped the first few megabytes, the backup GPT often still has the exact partition layout.
- **MBR & EBR:** Reads standard Master Boot Record primary partitions as well as Extended Boot Record logical partition chains.
- **APM:** Reads Apple Partition Map tables (common on older PowerPC/classic Mac disks and some optical/disk images).

## Signature-based lost partition scanning

If both primary and backup tables are gone — or a new, smaller partition table replaced the old one — BringItBack scans the drive for filesystem superblocks, boot sectors, and encrypted container headers, cross-checks them (for example verifying `$MFT` records, FAT media bytes, APFS checkpoint copies, or secondary superblocks), and computes each partition's start offset and length.

### Recognized filesystems & containers

The lost-partition scanner recognizes:

- **Apple:** APFS (`NXSB`), HFS+ / HFSX, Classic HFS (`BD` Master Directory Block)
- **Windows:** NTFS, ReFS, exFAT, FAT12 / FAT16 / FAT32, BitLocker
- **Linux:** ext2 / ext3 / ext4, Btrfs, XFS, F2FS, bcachefs, ReiserFS (v3.5/v3.6), JFS, LUKS1 / LUKS2
- **BSD / Pools / Optical:** ZFS vdev labels, UFS1 / UFS2, UDF, ISO 9660

## Smart scan vs. Deep scan

| Mode | CLI flag | How it works | When to use it |
| --- | --- | --- | --- |
| **Smart (default)** | *(none)* | Probes 1 MiB boundaries, classic 63-sector / 2048-sector starts, offsets from any surviving GPT/MBR entries, and boundaries immediately after each found partition. Reads roughly 2% of the disk. | First try on any disk formatted by a modern OS. Usually finishes in seconds to a minute. |
| **Deep** | `--deep` | Reads the whole range sequentially at every `--step` boundary (`512` bytes by default) and also detects **backup superblocks** (NTFS backup boot sector, FAT32/exFAT backup boot, HFS+ alternate header, Classic HFS alternate MDB, ext/Btrfs/XFS/JFS/F2FS/bcachefs backup superblocks, ZFS labels L1–L3, LUKS2 secondary header). | When Smart misses a non-aligned partition, or when the first sectors of a partition were overwritten and only a backup superblock remains. |

## Running a lost-partition scan

### In the desktop app

1. Select the **whole physical drive** (or disk image) instead of an individual partition.
2. Open **Find Lost Partitions** and start with **Smart** mode (switch to **Deep** if your partition doesn't appear).
3. Select a recovered partition to scan its files directly — BringItBack never writes a new partition table to the disk.

### From the CLI

```sh
# Fast alignment-aware scan
bib partitions /dev/disk4

# Deep sector-by-sector scan (also finds partitions via backup superblocks)
bib partitions /dev/disk4 --deep --json

# Limit a deep scan to a specific byte range or larger step
bib partitions /dev/disk4 --deep --step 4K --start 1G --end 500G
```

Add `--include-live` if you want the output to list partitions already present in the live table alongside lost ones.

## What if the partition was quick-formatted?

If you quick-formatted a drive (for example, formatted an NTFS drive as exFAT, or reformatted an APFS drive), the new filesystem sits at the same offset as the old one. In that case:

1. Check `bib partitions --deep` to see if backup superblocks from the old filesystem still exist at the end of the partition.
2. Run a **Full** scan (`-m full`) on the partition so BringItBack mines surviving metadata and runs raw signature carving across unallocated space.
