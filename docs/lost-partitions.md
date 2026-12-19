---
title: "Lost & formatted partitions"
category: "damaged-encrypted"
order: 2
summary: "Recover missing partitions across GPT, MBR/EBR, and APM tables, stitch interrupted partition moves, reconstruct ESD-USB partial overwrites, and recover chkdsk FOUND.000/.CHK files."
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

## Interrupted partition move or resize (`--stitch`)

If a partition tool (GParted, MiniTool, DiskGenius, etc.) lost power or crashed halfway through moving a partition left or right, the partition's bytes are split across two physical regions on disk — one part already copied to the new start offset and the remainder still sitting at the old offset. Running a normal scan against either offset produces corrupt metadata past the interruption point.

BringItBack detects interrupted partition moves (both **Move Left** and **Move Right**, even when old and new regions overlap), locates the exact `pivot_offset` in logarithmic reads, verifies filesystem continuity (NTFS, FAT32, exFAT, ext2/3/4), and wraps the two halves in a virtual read-only `StitchedBlockDevice`:

```sh
# Triage flags interrupted partition moves automatically
bib triage /dev/disk4

# Scan the virtually stitched partition read-only
bib scan /dev/disk4 --stitch -m full -s /Volumes/Backup/stitched.bibscan
```

## Windows Media Creation Tool (`ESD-USB`) partial overwrite (`bib esd`)

Accidentally running Windows Media Creation Tool on an external NTFS backup drive overwrites the first 4–32 GiB with a FAT32 partition labeled `ESD-USB`, destroying the primary NTFS boot sector and the head of `$MFT` — while leaving the rest of the drive (and the NTFS backup boot sector at the end of the volume) intact.

`bib esd` detects the `ESD-USB` layout, computes the exact overwritten prefix from the FAT32 BPB and FAT table, masks out the overwritten zone, recovers NTFS geometry from the backup boot sector (or infers it from surviving structures), and sweeps surviving `$MFT` records, `$I30`/`INDX` blocks, `$UsnJrnl`, `$LogFile`, and VSS catalog blocks beyond the overwritten region:

```sh
# Inspect surviving NTFS structures beyond the ESD-USB overwrite
bib esd /dev/disk4

# Extract surviving non-overwritten files to another drive
bib esd /dev/disk4 -o /Volumes/Backup/ESD-Recovered
```

## Recovering `chkdsk` `FOUND.000` / `.CHK` files (`bib chk`)

When Windows `chkdsk /f` salvages orphaned cluster chains, it writes them into `FOUND.000`, `FOUND.001`, etc. as generic `FILE0000.CHK` blobs — often concatenating multiple unrelated files into a single `.CHK` file when their clusters sat next to each other.

`bib chk` inspects `FOUND.xxx` directories on an NTFS volume, splits concatenated `.CHK` blobs on cluster-aligned internal file headers, trims cluster slack where format lengths are known, extracts embedded metadata (EXIF, OOXML, PDF, ID3v2), and correlates each slice's size, cluster LBA, and timestamps against pre-`chkdsk` `$UsnJrnl`, `$LogFile`, and orphaned `$I30`/`INDX` entries to propose original filenames and paths:

```sh
# Analyze FOUND.000/*.CHK files and show proposed names & evidence
bib chk /dev/disk4

# Extract split and correlated files to another drive
bib chk /dev/disk4 -o /Volumes/Backup/CHK-Recovered
```

## What if the partition was quick-formatted?

If you quick-formatted a drive (for example, formatted an NTFS drive as exFAT, or reformatted an APFS drive), the new filesystem sits at the same offset as the old one. In that case:

1. Check `bib partitions --deep` to see if backup superblocks from the old filesystem still exist at the end of the partition.
2. Run a **Full** scan (`-m full --auto-name --verify`) on the partition so BringItBack mines surviving metadata, verifies carved hits, and derives readable filenames from embedded metadata.
