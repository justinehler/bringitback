---
title: "Architecture"
category: "cli-troubleshooting"
order: 3
summary: "How BringItBack's pure-Rust workspace is layered across block I/O, filesystems, carving, engine, CLI, and desktop UI."
---

# Architecture

BringItBack is a Rust workspace with a Tauri v2 + React desktop app and a standalone CLI (`bib`). All core Rust crates enforce `#![forbid(unsafe_code)]` and use bounds-checked parsers designed to handle damaged or untrusted disk images without panicking.

## Layers

1. **Block I/O, Disk Images & Partitioning (`bib-io`, `bib-partitions`, `bib-crypto`, `bib-raid`)** — Strictly read-only access to physical disks, virtual/forensic image containers (including differencing VM chains and encrypted DMG/`.sparsebundle`/QCOW2-LUKS), partition tables, interrupted partition-move stitching, encrypted containers (including WD USB bridges and interrupted BitLocker), and software RAID/volume assembly with automated geometry detection.
2. **Filesystem Drivers & Carver (`bib-fs`, `fs-*`, `bib-carver`)** — Read-only parsers for 20 filesystems (including multi-device Btrfs/ZFS pools, NTFS `$LogFile`/WOF/VSS/ESD-USB/CHK, and optical UDF/ISO 9660/Audio CD) plus a single-pass signature carver with full-decode payload validation, metadata auto-naming, perceptual hashing, and local photo/video repair & reassembly.
3. **Engine (`bib-engine`)** — 60-second pre-scan triage, progressive scanning, resumable SQLite `.bibscan` sessions, checkpoint diffing, full-decode content verification, exact & perceptual deduplication, mapfile-to-file attribution & targeted sector retry, backup diffing, loopback NFSv3 & WebDAV read-only virtual mounting, and safe manifest-backed recovery export.
4. **Interfaces (`bib-cli`, `apps/desktop`)** — Scriptable CLI with `--json` output and cross-platform desktop UI (44 locales, RTL support).

## Crate Breakdown

| Crate | Purpose |
| --- | --- |
| `crates/bib-io` | Read-only `BlockDevice` abstraction (raw devices, partition slices, split raw, differencing/snapshot VHDX/VMDK/QCOW2 chains, VHD, Apple `.dmg` / `.sparsebundle` / `.sparseimage`, VirtualBox `.vdi`, forensic `.E01` / `.aff4`, optical `.bin`/`.cue`, `.ccd`/`.img`, `.nrg`, and raw 2352-byte CD-ROM), interrupted partition move/resize `StitchedBlockDevice`, multi-pass `ddrescue`-style `DiskImager` (with slow-read skipping, latency-cliff tracking, and optical rescue profile), resumable mapfiles, and cross-platform SMART/SMR health. |
| `crates/bib-partitions` | Partition table discovery (GPT primary + backup, MBR/EBR, APM, Optical TOC) and signature-based lost partition recovery across all supported filesystems and encryption containers. |
| `crates/bib-crypto` | Read-only container decryption for LUKS1/2 (PBKDF2 + Argon2id), BitLocker (passphrase, 48-digit recovery key & interrupted conversion boundary stitching), VeraCrypt/TrueCrypt, mapfile-aware Western Digital USB-bridge encryption (`JMS538S`, `INIC-1607E`, `SW6316`, `OXUF934DS`, `JMS567`/XTS), encrypted disk images (DMG v2 `encrcdsa`, `.sparsebundle`, QCOW2-LUKS), and native key derivation primitives. |
| `crates/bib-raid` | Read-only software RAID and volume assembly: Linux `mdadm` 0/1/4/5/6/10 with degraded parity rebuilds, automated RAID parameter finder (`finder.rs`), full LVM2 (`linear`, `striped`, `zero`, `thin-pool`/`thin` via `dm-thin`, `raid`, `mirror`, `snapshot` via `dm-snap`, `cache`), AppleRAID & auto-assembled Core Storage (single-PV, Fusion Drive, HFS+ FileVault 2), and Windows LDM & auto-assembled Storage Spaces (`SPACEDB` Simple/Mirror/Single & Dual Parity + thin slabs). |
| `crates/bib-fs` | Unified `FilesystemDriver` and `MountedFs` contract, serializable `FsEntry` / `ScanEvent` types, allocation bitmaps, recovery health scoring, and driver conformance tests. |
| `crates/bib-carver` | Single-pass format-aware signature carver (60+ formats incl. MPEG-1/2 PS + custom TOML rules), full-decode structural payload validators, metadata auto-naming (`auto_name.rs`), perceptual image hashing (`dHash`/`pHash`), reference-guided JPEG/HEIC repair, audio-preserving MP4/MOV repair (`AAC`/`LPCM`/`AC-3`/`E-AC-3`/`u-law`/`A-law`), cross-platform raster & camera RAW previews, archive peek, SQLite deleted-record carving (`.db` + `-wal`), raw text/hex search, missing-`moov` fragmented camera MP4/MOV reassembly (GoPro, DJI, Insta360, Sony XAVC, Canon), and unfinalized camcorder DVD-VR/VOB/VCD MPEG-PS clip splitting. |
| `crates/fs-apfs` | Read-only APFS driver (checkpoints, snapshots, object maps, B-trees, Space Manager, `decmpfs`, streaming orphan reconstruction, and FileVault password/PRK unlock). |
| `crates/fs-hfsplus` | Read-only HFS+, HFSX, and Classic HFS driver (alternate headers, HFS wrappers, catalog/extents/attributes B-trees, journal mining, `decmpfs`, streaming orphan sweep). |
| `crates/fs-ntfs` | Read-only NTFS driver (MFT, resident/non-resident runs, LZNT1, WOF / CompactOS `XPRESS`/`LZX` decompression, OneDrive / Cloud Files stub detection, `$UsnJrnl` & `$LogFile` `RSTR`/`RCRD` mining, offline Windows VSS shadow copies, `ESD-USB` partial-overwrite reconstructor, `chkdsk` `FOUND.000`/`.CHK` splitter & journal correlator, streaming orphan/format recovery). |
| `crates/fs-fat` | Read-only FAT12/16/32 & exFAT driver (LFN, contiguous `NoFatChain`, deleted-entry recovery, streaming orphaned folders, quick-format fallback). |
| `crates/fs-ext` | Read-only ext2/3/4 driver (backup superblocks, extent trees, `jbd2` journal transaction mining, streaming orphan inodes). |
| `crates/fs-btrfs` | Read-only Btrfs driver (backup roots, subvolumes/snapshots, zlib/LZO/zstd decompression, multi-device RAID `SINGLE`/`DUP`/`RAID0`/`RAID1`/`RAID1C3`/`RAID1C4`/`RAID10`/`RAID5`/`RAID6` with GF(2^8) P+Q rebuild & `CSUM_TREE` healing, streaming CoW generation mining). |
| `crates/fs-xfs` | Read-only XFS v4/v5 driver (AG superblock fallback, `BMA3` btrees, AGI unlinked & streaming directory free-space recovery). |
| `crates/fs-zfs` | Read-only ZFS driver (vdev label fallback, multi-vdev stripe/mirror/RAID-Z1/Z2/Z3 with GF(2^8) degraded & bitrot healing, uberblock `txg` time-travel, snapshots, LZJB/LZ4/gzip/ZLE/zstd, streaming dnode sweep, native encryption support). |
| `crates/fs-f2fs` | Read-only F2FS driver (dual superblocks, checkpoint packs, NAT/SIT journals, inline data & dentries). |
| `crates/fs-udf` | Read-only UDF (1.02–2.60, incl. VAT 1.50–2.50 backward recovery & revision history and Sparing Tables), ISO 9660 (Joliet, Rock Ridge, multi-session, and UDF bridge), and Audio CD (CD-DA `.wav`) optical/removable media drivers. |
| `crates/fs-ufs` | Read-only BSD UFS1/UFS2 driver (superblock fallback, direct/indirect blocks, cylinder groups). |
| `crates/fs-refs` | Read-only Windows ReFS (v1/v3) driver (VBR, checkpoints, Object Table & B+ tree traversal, streaming orphan sweep). |
| `crates/fs-bcachefs` | Read-only Linux bcachefs driver (superblock v1/v2, B-trees, extents, LZ4/gzip/zstd compression, journal replay, streaming CoW orphan recovery, native encryption support). |
| `crates/fs-reiserfs` | Read-only ReiserFS (v3.5/v3.6) driver (S+tree traversal, direct/indirect items, streaming orphaned leaf recovery). |
| `crates/fs-jfs` | Read-only IBM JFS driver (backup superblocks, inode allocation maps, `dtpage`/`xtpage` B+trees, streaming orphan recovery). |
| `crates/bib-engine` | 60-second pre-scan triage (`triage.rs`), progressive scan orchestrator (incl. multi-device pools, WD bridge, and partition stitching), resumable SQLite `.bibscan` sessions, Checkpoint Diff, recent-session registry, full-decode & TRIM verification, exact & perceptual deduplication, mapfile-to-file overlay & targeted sector retry (`mapfile_overlay.rs`), resumable manifest-backed export, backup diff, archive/Office preview extraction, HTML health reports, and loopback NFSv3 + driver-free WebDAV virtual mount (`webdav.rs`). |
| `crates/bib-cli` | Scriptable `bib` CLI (`devices`, `triage`, `inspect`, `partitions`, `unlock`, `scan`, `list`, `diff`, `recover`, `mount`, `diff-backup`, `report`, `image`, `mapfile`, `search`, `raid`, `video-reassemble`, `sqlite-carve`, `chk`, `esd`, `dedup`, `repair`, `sessions`, `completions`, `man`) with `--json` output. See [cli.md](cli.md). |
| `apps/desktop` | Cross-platform Tauri v2 + React/TypeScript desktop app (`src-tauri` Rust bridge + React frontend). |
