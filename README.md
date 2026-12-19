<div align="center">

<a href="https://ehler.ca/BringItBack">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-horizontal-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/logo-horizontal-light.svg">
    <img alt="BringItBack" src="assets/brand/logo-horizontal-light.svg" width="420">
  </picture>
</a>

<hr>

<p><strong>Free, open-source file and partition recovery for macOS, Windows, and Linux.</strong></p>

<p>
  <a href="https://ehler.ca/BringItBack">Website</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="https://github.com/justinehler/bringitback/releases">Releases</a> ·
  <a href="https://github.com/justinehler/bringitback/discussions">Discussions</a> ·
  <a href="https://github.com/justinehler/bringitback/issues">Report an issue</a>
</p>

<p>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-555555?style=flat-square"></a>
  <a href="https://github.com/justinehler/bringitback/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/justinehler/bringitback?label=release&color=2ea44f"></a>
</p>

</div>

---

**BringItBack** recovers deleted files, lost partitions, and data from damaged, encrypted, multi-disk, or optical volumes across **APFS, HFS+/HFSX, Classic HFS, NTFS, exFAT/FAT, ReFS, ext2/3/4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS, UDF/ISO 9660, and Audio CD**, plus raw signature carving when filesystem metadata is gone.

## Why BringItBack?

Good free file recovery software is surprisingly hard to find. Most desktop recovery apps lock actual recovery behind subscriptions or steep paywalls — often after making you sit through a full scan — while the capable open-source tools are mostly command-line utilities that aren't friendly when you're already stressed about lost files.

The filesystem formats and recovery techniques are public; what was missing was putting in the work to wrap a fast, capable recovery engine in a clean desktop app that's straightforward to use. BringItBack exists to fill that gap — free, open-source, and strictly read-only.

- **Strictly read-only:** Source drives and disk images are never modified. Recovery refuses to write back to the source drive, supports resumable exports, and can generate a SHA-256 verification manifest.
- **Desktop app & CLI:** Browse recovered folders as they stream in, compare checkpoints and snapshots with Checkpoint Diff, preview photos, camera RAWs, videos, archives, Office docs, and SQLite tables (or inspect nested disk images directly), or script everything with the `bib` CLI.
- **Built for real failures:** Includes 60-second pre-scan triage, `ddrescue`-style multi-pass imaging with slow-read skipping, latency-cliff auto-pause, mapfile-to-file health attribution and targeted sector retry, lost partition scanning and interrupted partition-move stitching, software RAID assembly with automated geometry detection, encrypted volume unlock, and driver-free read-only virtual mount (loopback NFSv3 on macOS/Linux, loopback WebDAV on Windows).
- **Upfront about drive health & recoverability:** Checks SMART status, flags TRIM-zeroed SSDs, `SD_ERASE` / capacity-spoofed SD cards, SMR drives, OneDrive cloud stubs, and encrypted volumes early, and runs full-decode verification on carved and deleted payloads so you know what is intact, repairable, truncated, or zeroed.

## Supported Formats

| Category | Supported formats |
| --- | --- |
| **Filesystems** | APFS (plain + FileVault), HFS+ / HFSX (incl. Core Storage FileVault 2), Classic HFS, NTFS (incl. `$UsnJrnl`/`$LogFile` mining, CompactOS/WOF decompression, offline VSS shadow copies, `ESD-USB` partial-overwrite reconstruction, `chkdsk` `FOUND.000`/`.CHK` recovery, OneDrive stub detection), FAT12 / FAT16 / FAT32, exFAT, ReFS, ext2 / ext3 / ext4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS1 / UFS2, UDF (1.02–2.60 incl. VAT & Sparing), ISO 9660 (Joliet, Rock Ridge, multi-session & UDF bridge), Audio CD (CD-DA `.wav`) |
| **Encryption** | Apple FileVault (APFS & Core Storage HFS+), LUKS1 / LUKS2 (PBKDF2 + Argon2id), BitLocker (passphrase, 48-digit recovery key & interrupted conversion boundary stitching), VeraCrypt / TrueCrypt, Western Digital USB-bridge hardware decryption (`JMS538S`, `INIC-1607E`, `SW6316`, `OXUF934DS`, `JMS567`/XTS), encrypted Apple `.dmg` (`encrcdsa`) & `.sparsebundle`, encrypted QCOW2-LUKS, native ZFS & bcachefs |
| **Multi-disk & RAID** | Linux `mdadm` RAID 0 / 1 / 4 / 5 / 6 / 10 (degraded parity rebuilds + automated RAID parameter finder), Linux LVM2 (`linear`, `striped`, `zero`, `thin-pool`/`thin`, `raid`, `mirror`, `snapshot`, `cache`), multi-device Btrfs (`SINGLE`/`DUP`/`RAID0`/`RAID1`/`RAID1C3`/`RAID1C4`/`RAID10`/`RAID5`/`RAID6` with P+Q rebuild & `CSUM_TREE` healing), multi-vdev ZFS (stripe, mirror, RAID-Z1/Z2/Z3 with GF(2^8) degraded & bitrot healing), AppleRAID & auto-assembled Core Storage (incl. Fusion Drive), Windows LDM & auto-assembled Storage Spaces (`SPACEDB` Simple/Mirror/Single & Dual Parity + thin slabs) |
| **Disk images & partitions** | Raw / split, GPT (incl. backup GPT & deleted partition recovery), MBR / EBR, APM, Optical TOC, interrupted partition move/resize stitching, QCOW2 / VHDX / VMDK (incl. differencing/snapshot parent chains), VHD, Apple `.dmg` / `.sparsebundle` / `.sparseimage` (plain & encrypted), VirtualBox `.vdi`, forensic `.E01` / `.aff4`, optical `.iso` / `.bin`+`.cue` / `.ccd`+`.img` / `.nrg` |
| **Carving, dedup & repair** | 60+ built-in signatures + custom TOML rules, full-decode payload verification, metadata auto-naming (EXIF, ID3/Vorbis/MP4, OOXML/ODF, PDF), exact SHA-256 & perceptual (`dHash`/`pHash`) photo deduplication, audio-preserving MP4/MOV repair, missing-`moov` fragmented camera video reassembly (GoPro, DJI, Insta360, Sony, Canon) & legacy MPEG-1/2 camcorder clips, reference-guided JPEG & HEIC repair, SQLite deleted-row carving |

## CLI Quick Start

Full command reference, `--json` output guide, man pages, and shell completions are in **[docs/cli.md](docs/cli.md)**.

```sh
bib devices --smart
bib triage /path/to/disk.img
bib inspect /path/to/disk.img
bib scan -m full --verify --auto-name -s session.bibscan /path/to/disk.img
bib list session.bibscan --deleted-only
bib recover session.bibscan --deleted-only --manifest -o /other-drive/recovered
bib mount session.bibscan /tmp/recovered-readonly
bib raid detect disk0.img disk1.img disk2.img
bib search /path/to/disk.img "invoice-2026" -i
```

## Architecture & Development

The recovery core is written in pure safe Rust (`#![forbid(unsafe_code)]`) and split into modular crates for block I/O, partitioning, decryption, RAID, filesystem drivers, carving, and session management, topped by `bib-cli` and a Tauri v2 + React desktop app (`apps/desktop`). See **[docs/architecture.md](docs/architecture.md)** for the full crate breakdown.

Requires Rust 1.88+ (and Node.js / `pnpm` for the desktop UI):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Downloads & Releases

Prebuilt installers and standalone CLI archives for **macOS** (universal `.dmg`, signed & notarized), **Windows** (`.exe` / `.msi`), and **Linux** (`.deb`, `.rpm`, `.tar.gz`) are published on the [Releases](https://github.com/justinehler/bringitback/releases) page along with SHA-256 `checksums.txt`.

## Contributing

Bug reports, real-world filesystem edge cases, pull requests, translations, docs, and forks are all welcome. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for dev setup and a few quick guidelines.

For security vulnerabilities (especially parser issues on untrusted disk images or elevated helper bugs), please see **[SECURITY.md](SECURITY.md)**.

## License & Brand

The source code is licensed under the [MIT License](LICENSE). The **BringItBack** name and lifebuoy-drive logo in `assets/brand/` are copyright Justin Ehler and identify official releases from this repository — forks and modified distributions should use their own name and branding.
