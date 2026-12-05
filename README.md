<div align="center">

<a href="https://ehler.ca/BringItBack">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-horizontal-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/logo-horizontal-light.svg">
    <img alt="BringItBack" src="assets/brand/logo-horizontal-light.svg" width="420">
  </picture>
</a>

<hr>

<p><strong>BringItBack is a free, open-source file and partition recovery tool for macOS, Windows, and Linux.</strong></p>

<p>
  <a href="https://ehler.ca/BringItBack">Website</a> ·
  <a href="https://github.com/justinehler/bringitback/releases">Releases</a> ·
  <a href="https://github.com/justinehler/bringitback/issues">Report an issue</a>
</p>

<p>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-555555?style=flat-square"></a>
  <img alt="Status: prerelease" src="https://img.shields.io/badge/status-prerelease-e09f3e?style=flat-square">
</p>

</div>

---

**BringItBack** recovers deleted files, lost partitions, and data from damaged, encrypted, or multi-disk volumes across **APFS, HFS+/HFSX, Classic HFS, NTFS, exFAT/FAT, ReFS, ext2/3/4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UDF/ISO 9660, and UFS**—plus format-aware raw signature carving when filesystem metadata is gone.

Built as a modern, trustworthy alternative to predatory paywalled recovery apps and terminal-only tools:

* **Strictly read-only:** Source disks and disk images (raw/split, VHD, VHDX, QCOW2, VMDK, Apple `.dmg`, forensic `.E01`) are never modified. Recovery export refuses to write onto the source drive and can emit a SHA-256 verification manifest.
* **Memory-safe core:** Written in pure safe Rust (`#![forbid(unsafe_code)]`) with bounds-checked, panic-free parsers built for untrusted and corrupted disk images.
* **Consumer-simple, power-user-deep:** Clean desktop UI with live progressive scanning, nested folder recovery, non-blocking background recovery, and in-app previews (photos, camera RAW embedded JPEGs, documents, archives, SQLite deleted rows, audio/video)—plus checkpoints/snapshots, SMART health warnings, multi-pass `ddrescue`-style disk imaging, lost partition scanning, LUKS/BitLocker/VeraCrypt unlock, software RAID/LVM assembly, raw disk search, fragmented camera video rebuild, custom TOML carving rules, and a scriptable CLI (`bib`).
* **Honest about hardware limits:** Clearly flags TRIM-zeroed SSD files, failing SMART drives, and hardware-locked encryption instead of wasting hours on an unrecoverable scan.

## Supported Formats

| Category | Supported formats |
| --- | --- |
| **Filesystems** | APFS (plain + FileVault), HFS+ / HFSX, Classic HFS, NTFS, FAT12 / FAT16 / FAT32, exFAT, ReFS, ext2 / ext3 / ext4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS1 / UFS2, UDF, ISO 9660 (Joliet + Rock Ridge) |
| **Encryption** | Apple FileVault (APFS), LUKS1 / LUKS2 (PBKDF2 + Argon2id), BitLocker (passphrase + 48-digit recovery key), VeraCrypt / TrueCrypt |
| **Multi-disk & RAID** | Linux `mdadm` RAID 0 / 1 / 4 / 5 / 6 / 10 (including degraded parity rebuilds), Linux LVM2, AppleRAID / Core Storage, Windows LDM / Storage Spaces |
| **Disk images & partitions** | Raw / split, GPT (including deleted partition recovery), MBR / EBR, APM, QCOW2, VHD / VHDX, VMDK, Apple `.dmg`, forensic `.E01` |

## Architecture

| Crate | Purpose |
| --- | --- |
| `crates/bib-io` | Read-only `BlockDevice` layer (raw devices, partition slices, split images, VHD/VHDX/QCOW2/VMDK/DMG/E01), multi-pass `ddrescue`-style `DiskImager` with resumable mapfiles, and cross-platform SMART health. |
| `crates/bib-partitions` | Partition table discovery (GPT primary + backup, MBR/EBR, APM) and signature-based lost partition recovery. |
| `crates/bib-crypto` | Read-only container decryption for LUKS1/2, BitLocker, and VeraCrypt/TrueCrypt. |
| `crates/bib-raid` | Read-only software RAID and volume assembly (Linux `mdadm` 0/1/4/5/6/10 with degraded parity rebuilds, LVM2, AppleRAID/Core Storage, Windows LDM/Storage Spaces). |
| `crates/bib-fs` | Unified `FilesystemDriver` and `MountedFs` contract, serializable `FsEntry` / `ScanEvent` types, allocation bitmaps, recovery health scoring, and driver conformance tests. |
| `crates/bib-carver` | Single-pass format-aware signature carver (55+ formats + custom TOML rules), JPEG/MP4 repair, cross-platform raster previews, camera RAW previews, archive peek, SQLite deleted-record carving, raw text/hex search, and fragmented camera video reassembly. |
| `crates/fs-apfs` | Read-only APFS driver (checkpoints, snapshots, object maps, B-trees, Space Manager, `decmpfs`, and FileVault password/PRK unlock). |
| `crates/fs-hfsplus` | Read-only HFS+ / HFSX driver (alternate headers, HFS wrappers, catalog/extents/attributes B-trees, journal mining, `decmpfs`). |
| `crates/fs-ntfs` | Read-only NTFS driver (MFT, resident/non-resident runs, LZNT1, `$UsnJrnl` / `$LogFile` mining, orphan/format recovery). |
| `crates/fs-fat` | Read-only FAT12/16/32 & exFAT driver (LFN, contiguous `NoFatChain`, deleted-entry recovery, quick-format fallback). |
| `crates/fs-ext` | Read-only ext2/3/4 driver (backup superblocks, extent trees, `jbd2` journal transaction mining, orphan inodes). |
| `crates/fs-btrfs` | Read-only Btrfs driver (backup roots, subvolumes/snapshots, zlib/LZO/zstd decompression, CoW generation mining). |
| `crates/fs-xfs` | Read-only XFS v4/v5 driver (AG superblock fallback, `BMA3` btrees, AGI unlinked & directory free-space recovery). |
| `crates/fs-zfs` | Read-only ZFS driver (vdev label fallback, uberblock `txg` time-travel, snapshots, LZJB/LZ4/gzip/ZLE/zstd, destroyed datasets). |
| `crates/fs-f2fs` | Read-only F2FS driver (dual superblocks, checkpoint packs, NAT/SIT journals, inline data & dentries). |
| `crates/fs-udf` | Read-only UDF (1.02–2.60) and ISO 9660 (Joliet + Rock Ridge) optical/removable media driver. |
| `crates/fs-ufs` | Read-only BSD UFS1/UFS2 driver (superblock fallback, direct/indirect blocks, cylinder groups). |
| `crates/fs-refs` | Read-only Windows ReFS (v1/v3) driver (VBR, checkpoints, Object Table & B+ tree traversal). |
| `crates/fs-bcachefs` | Read-only Linux bcachefs driver (superblock v1/v2, B-trees, extents, compression, CoW orphan recovery). |
| `crates/fs-reiserfs` | Read-only ReiserFS (v3.5/v3.6) driver (S+tree traversal, direct/indirect items, orphaned leaf recovery). |
| `crates/fs-jfs` | Read-only IBM JFS driver (backup superblocks, inode allocation maps, `dtpage`/`xtpage` B+trees, orphan recovery). |
| `crates/bib-engine` | Progressive scan orchestrator, resumable SQLite `.bibscan` sessions, recent-session registry, TRIM/content verification, content-hash duplicate folding, and safe manifest-backed export. |
| `crates/bib-cli` | Scriptable `bib` CLI (`devices`, `inspect`, `partitions`, `unlock`, `scan`, `list`, `recover`, `image`, `search`, `raid`, `dedup`, `repair`, `sessions`, `completions`, `man`) with `--json` output. See [docs/cli.md](docs/cli.md). |
| `apps/desktop` | Cross-platform Tauri v2 + React/TypeScript desktop app. |

## CLI Quick Start

Full command reference, `--json` automation guide, man pages, and shell completions: **[docs/cli.md](docs/cli.md)**.

```sh
bib devices --smart
bib inspect /path/to/disk.img
bib scan -m deep --verify -s session.bibscan /path/to/disk.img
bib list session.bibscan --deleted-only
bib recover session.bibscan --deleted-only --manifest -o /other-drive/recovered
bib search /path/to/disk.img "invoice-2026" -i
```

## Development

Requires Rust 1.88 or newer.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Inspect an APFS disk image (read-only):

```sh
cargo run -p fs-apfs --example apfs-inspect -- /path/to/disk.img [path/inside/volume]
```

### Real Apple APFS Fixtures

Generate a real macOS APFS disk image with `hdiutil` and `ditto` and run the verification suite against it:

```sh
scripts/generate-macos-fixtures.sh /tmp/bib-apfs-fixtures
BIB_APFS_REAL_IMAGE=/tmp/bib-apfs-fixtures/apfs-real-basic.img cargo test -p fs-apfs
```

Set `BIB_REQUIRE_REAL_IMAGE=1` to fail if the fixture is absent (enabled automatically in macOS CI).

## Downloads & Releases

Tagging `v*` triggers `.github/workflows/release.yml`, building installers and standalone CLI archives for **macOS** (universal `.dmg`), **Windows** (`.exe` / `.msi`), and **Linux** (`.deb`, `.rpm`, `.tar.gz`), along with SHA-256 `checksums.txt`.

## License & Brand

The source code is licensed under the [MIT License](LICENSE). The **BringItBack** name and lifebuoy-drive logo in `assets/brand/` are copyright Justin Ehler and identify official releases from this repository — forks and modified distributions should use their own name and branding.
