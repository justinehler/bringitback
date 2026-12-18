---
title: "Supported formats & custom carving"
category: "scanning-recovery"
order: 5
summary: "Complete list of filesystems, disk image containers, encryption schemes, RAID layouts, built-in carving signatures, and custom TOML carving rules."
---

# Supported formats & custom carving

Every parser in BringItBack is written in pure safe Rust (`#![forbid(unsafe_code)]`) and opens sources strictly read-only. Here's the exact list of what the current build supports.

## Filesystems (20)

| Family | Filesystems | Key recovery capabilities |
| --- | --- | --- |
| **Apple** | APFS, HFS+, HFSX, Classic HFS | APFS checkpoints, snapshots, `decmpfs`, streaming orphan reconstruction, FileVault unlock; HFS+ alternate headers, HFS wrappers, journal mining, `decmpfs`; Classic HFS alternate MDB. |
| **Windows** | NTFS, ReFS (v1/v3), exFAT, FAT12 / FAT16 / FAT32 | NTFS MFT, resident/non-resident runs, LZNT1, `$UsnJrnl` & `$LogFile` mining, orphan/format sweep; ReFS checkpoints & Object Table; FAT/exFAT LFN, `NoFatChain`, deleted entries, quick-format fallback. |
| **Linux** | ext2 / ext3 / ext4, Btrfs, XFS (v4/v5), F2FS, bcachefs, ReiserFS (v3.5/v3.6), JFS | Backup superblocks across ext/XFS/JFS/F2FS/bcachefs; `jbd2` & bcachefs journal mining; Btrfs subvolumes, snapshots, zlib/LZO/zstd, multi-device/RAID; XFS `BMA3` & AGI unlinked; ReiserFS S+tree & orphaned leaves. |
| **BSD / Pools / Optical** | ZFS, UFS1 / UFS2, UDF (1.02–2.60), ISO 9660 (Joliet + Rock Ridge), Audio CD (CD-DA) | ZFS vdev label fallback, multi-vdev/mirror/RAID-Z, uberblock `txg` time-travel, snapshots, LZJB/LZ4/gzip/ZLE/zstd, native encryption; BSD UFS superblock fallback; UDF Virtual Allocation Tables (VAT 1.50–2.50 with backward unfinalized recovery & revision history), Sparing Tables, multi-session ISO 9660/UDF, UDF/ISO bridge tree switching, and CD-DA `.wav` extraction (standalone & mixed-mode). |

## Disk image containers & partition tables

- **Partition tables:** GPT (primary + backup), MBR / EBR, Apple Partition Map (APM), Optical TOC (multi-session/mixed-mode), plus signature-based lost partition discovery.
- **Disk images:** Raw (`.img`, `.dd`, `.raw`, `.bin`) and split raw images, Apple `.dmg`, `.sparsebundle`, and `.sparseimage`, VirtualBox `.vdi`, VMware `.vmdk`, Microsoft `.vhd` and `.vhdx`, QEMU `.qcow2`, forensic `.E01` (Expert Witness) and `.aff4`, and optical disc images (`.iso`, `.bin`+`.cue`, `.ccd`+`.img`, Nero `.nrg`, and raw 2352-byte CD-ROM dumps).

## Encryption & multi-disk / RAID

- **Encryption:** APFS FileVault (password & personal recovery key), BitLocker (passphrase & 48-digit recovery password), LUKS1 / LUKS2 (PBKDF2 + Argon2id), VeraCrypt / TrueCrypt (including custom PIM and hidden volumes), native ZFS encryption (passphrase, 64-hex, or raw key), and native bcachefs encryption (passphrase). See [Encrypted volumes](encrypted-volumes.md).
- **Multi-disk & RAID:** Linux `mdadm` RAID 0 / 1 / 4 / 5 / 6 / 10 (including degraded RAID 5/6 parity rebuilds), Linux LVM2, AppleRAID & Core Storage, Windows LDM (dynamic disks) & Storage Spaces, plus Btrfs multi-device and ZFS multi-vdev pools. See [Software RAID & multi-disk pools](raid-and-pools.md).

## Built-in raw signature carving (60+ formats)

When filesystem metadata is missing or wiped, BringItBack's single-pass carver scans for file headers and runs **structural payload validators** to determine the exact file end (rather than blindly grabbing fixed chunks) and check whether the payload is intact.

| Category | Built-in carved formats |
| --- | --- |
| **Photos** | `jpg`, `png`, `gif`, `bmp`, `webp`, `tif`, `heic`, `heif`, `avif`, `psd`, `psb`, `exr`, `procreate` |
| **Camera RAWs** | `cr2`, `cr3`, `dng`, `nef`, `arw`, `raf`, `orf`, `rw2`, `pef`, `srw`, `3fr`, `erf`, `mef` |
| **Video** | `mp4`, `mov`, `m4v`, `3gp`, `mkv`, `webm`, `avi`, `ogv`, `mpg` / `vob` / `vro` (MPEG-1/2 Program Streams, plus fragmented camera MP4/MOV and unfinalized camcorder `DVD-VR` / `VIDEO_TS` / VCD clip reassembly) |
| **Audio & DAW** | `mp3`, `wav`, `flac`, `m4a`, `ogg`, `opus`, `oga`, `flp` (FL Studio), `als` (Ableton Live) |
| **Documents & Creative** | `pdf`, `docx`, `xlsx`, `pptx`, `doc`, `xls`, `ppt`, `rtf`, `odt`, `ods`, `odp`, `odg`, `pages`, `numbers`, `key`, `epub`, `blend` (Blender), `sketch`, `plist` (binary plist), `ole` |
| **Email & Security** | `eml`, `mbox`, `msg`, `pst`, `ost`, `gpg` / `asc` / `sig` (PGP), `kdbx` (KeePass) |
| **Archives** | `zip`, `7z`, `rar`, `tar`, `gz`, `zst`, `xz`, `bz2`, `jar`, `apk` |
| **Databases & Text** | `sqlite` (including deleted-row carving), plus optional plain-text carving (`--text` on the CLI) |

## Custom TOML carving rules

If you need to carve a niche format that isn't built in (CAD files, scientific data, proprietary DAW projects), you can define your own rules in a `.toml` file and pass it via `--rules my-rules.toml` (or load it in the desktop scan settings).

```toml
# Header and footer bytes are hex; ?? matches any single byte.
# max_size accepts plain bytes or KiB/MiB/GiB suffixes (defaults to 64 MiB).
[[rule]]
name          = "Example CAD drawing"
extension     = "cadx"
category      = "document"   # photo, video, audio, document, archive, database, text
mime_type     = "application/x-example-cad"
header_hex    = "43 41 44 58 01 00 ?? ??"
header_offset = 0
footer_hex    = "45 4E 44 43 41 44 58 21"
max_size      = "256 MiB"
```

```sh
bib scan /dev/disk4 -m full --rules my-rules.toml -s /Volumes/Backup/cad.bibscan
```

Notes on custom rules:

- When `footer_hex` is found within `max_size`, the hit gets **Medium** confidence and a validated length. Without a footer (or if the footer isn't found before `max_size`), the hit is clamped to `max_size` with **Low** confidence.
- Custom rule hits never block built-in detectors from carving real files inside the same region.
