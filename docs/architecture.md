---
title: "Architecture"
category: "cli-troubleshooting"
order: 3
summary: "How BringItBack's pure-Rust workspace is layered across block I/O, filesystems, carving, engine, CLI, and desktop UI."
---

# Architecture

BringItBack is a Rust workspace with a Tauri v2 + React desktop app and a standalone CLI (`bib`). All core Rust crates enforce `#![forbid(unsafe_code)]` and use bounds-checked parsers designed to handle damaged or untrusted disk images without panicking.

## Layers

1. **Block I/O, Disk Images & Partitioning (`bib-io`, `bib-partitions`, `bib-crypto`, `bib-raid`)** — Strictly read-only access to physical disks, virtual/forensic image containers, partition tables, encrypted containers, and software RAID arrays.
2. **Filesystem Drivers & Carver (`bib-fs`, `fs-*`, `bib-carver`)** — Read-only parsers for 20 filesystems (including optical UDF/ISO 9660/Audio CD) plus a single-pass format-aware signature carver with structural payload validation.
3. **Engine (`bib-engine`)** — Progressive scanning, resumable SQLite `.bibscan` sessions, TRIM/content verification, duplicate folding, backup diffing, virtual read-only NFSv3 mounting, and safe manifest-backed recovery export.
4. **Interfaces (`bib-cli`, `apps/desktop`)** — Scriptable CLI with `--json` output and cross-platform desktop UI (44 locales, RTL support).

## Crate Breakdown

| Crate | Purpose |
| --- | --- |
| `crates/bib-io` | Read-only `BlockDevice` abstraction (raw devices, partition slices, split raw, VHD/VHDX, QCOW2, VMDK, Apple `.dmg` / `.sparsebundle` / `.sparseimage`, VirtualBox `.vdi`, forensic `.E01` / `.aff4`, optical `.bin`/`.cue`, `.ccd`/`.img`, `.nrg`, and raw 2352-byte CD-ROM), multi-pass `ddrescue`-style `DiskImager` (with optical rescue profile) and resumable mapfiles, and cross-platform SMART health. |
| `crates/bib-partitions` | Partition table discovery (GPT primary + backup, MBR/EBR, APM, Optical TOC) and signature-based lost partition recovery across all supported filesystems and encryption containers. |
| `crates/bib-crypto` | Read-only container decryption for LUKS1/2 (PBKDF2 + Argon2id), BitLocker (passphrase + 48-digit recovery key), VeraCrypt/TrueCrypt, and native key derivation primitives. |
| `crates/bib-raid` | Read-only software RAID and volume assembly (Linux `mdadm` 0/1/4/5/6/10 with degraded parity rebuilds, LVM2, AppleRAID/Core Storage, Windows LDM/Storage Spaces). |
| `crates/bib-fs` | Unified `FilesystemDriver` and `MountedFs` contract, serializable `FsEntry` / `ScanEvent` types, allocation bitmaps, recovery health scoring, and driver conformance tests. |
| `crates/bib-carver` | Single-pass format-aware signature carver (60+ formats incl. MPEG-1/2 PS + custom TOML rules), structural payload validators, JPEG/MP4 repair, cross-platform raster & camera RAW previews, archive peek, SQLite deleted-record carving, raw text/hex search, fragmented camera MP4/MOV reassembly, and unfinalized camcorder DVD-VR/VOB/VCD MPEG-PS clip splitting. |
| `crates/fs-apfs` | Read-only APFS driver (checkpoints, snapshots, object maps, B-trees, Space Manager, `decmpfs`, streaming orphan reconstruction, and FileVault password/PRK unlock). |
| `crates/fs-hfsplus` | Read-only HFS+, HFSX, and Classic HFS driver (alternate headers, HFS wrappers, catalog/extents/attributes B-trees, journal mining, `decmpfs`, streaming orphan sweep). |
| `crates/fs-ntfs` | Read-only NTFS driver (MFT, resident/non-resident runs, LZNT1, `$UsnJrnl` / `$LogFile` mining, streaming orphan/format recovery). |
| `crates/fs-fat` | Read-only FAT12/16/32 & exFAT driver (LFN, contiguous `NoFatChain`, deleted-entry recovery, streaming orphaned folders, quick-format fallback). |
| `crates/fs-ext` | Read-only ext2/3/4 driver (backup superblocks, extent trees, `jbd2` journal transaction mining, streaming orphan inodes). |
| `crates/fs-btrfs` | Read-only Btrfs driver (backup roots, subvolumes/snapshots, zlib/LZO/zstd decompression, multi-device/RAID stripe & parity fallback, streaming CoW generation mining). |
| `crates/fs-xfs` | Read-only XFS v4/v5 driver (AG superblock fallback, `BMA3` btrees, AGI unlinked & streaming directory free-space recovery). |
| `crates/fs-zfs` | Read-only ZFS driver (vdev label fallback, multi-vdev/mirror/RAID-Z layouts, uberblock `txg` time-travel, snapshots, LZJB/LZ4/gzip/ZLE/zstd, streaming dnode sweep, native encryption support). |
| `crates/fs-f2fs` | Read-only F2FS driver (dual superblocks, checkpoint packs, NAT/SIT journals, inline data & dentries). |
| `crates/fs-udf` | Read-only UDF (1.02–2.60, incl. VAT 1.50–2.50 backward recovery & revision history and Sparing Tables), ISO 9660 (Joliet, Rock Ridge, multi-session, and UDF bridge), and Audio CD (CD-DA `.wav`) optical/removable media drivers. |
| `crates/fs-ufs` | Read-only BSD UFS1/UFS2 driver (superblock fallback, direct/indirect blocks, cylinder groups). |
| `crates/fs-refs` | Read-only Windows ReFS (v1/v3) driver (VBR, checkpoints, Object Table & B+ tree traversal, streaming orphan sweep). |
| `crates/fs-bcachefs` | Read-only Linux bcachefs driver (superblock v1/v2, B-trees, extents, LZ4/gzip/zstd compression, journal replay, streaming CoW orphan recovery, native encryption support). |
| `crates/fs-reiserfs` | Read-only ReiserFS (v3.5/v3.6) driver (S+tree traversal, direct/indirect items, streaming orphaned leaf recovery). |
| `crates/fs-jfs` | Read-only IBM JFS driver (backup superblocks, inode allocation maps, `dtpage`/`xtpage` B+trees, streaming orphan recovery). |
| `crates/bib-engine` | Progressive scan orchestrator, resumable SQLite `.bibscan` sessions, recent-session registry, TRIM/content verification, duplicate folding, resumable manifest-backed export, backup diff, archive/Office preview extraction, HTML health reports, and loopback NFSv3 virtual mount. |
| `crates/bib-cli` | Scriptable `bib` CLI (`devices`, `inspect`, `partitions`, `unlock`, `scan`, `list`, `recover`, `mount`, `diff-backup`, `report`, `image`, `search`, `raid`, `dedup`, `repair`, `sessions`, `completions`, `man`) with `--json` output. See [cli.md](cli.md). |
| `apps/desktop` | Cross-platform Tauri v2 + React/TypeScript desktop app (`src-tauri` Rust bridge + React frontend). |
