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
  <img alt="Status: prerelease" src="https://img.shields.io/badge/status-prerelease-e09f3e?style=flat-square">
</p>

</div>

---

**BringItBack** recovers deleted files, lost partitions, and data from damaged, encrypted, multi-disk, or optical volumes across **APFS, HFS+/HFSX, Classic HFS, NTFS, exFAT/FAT, ReFS, ext2/3/4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS, UDF/ISO 9660, and Audio CD**, plus raw signature carving when filesystem metadata is gone.

## Why BringItBack?

Good free file recovery software is surprisingly hard to find. Most desktop recovery apps lock actual recovery behind subscriptions or steep paywalls — often after making you sit through a full scan — while the capable open-source tools are mostly command-line utilities that aren't friendly when you're already stressed about lost files.

The filesystem formats and recovery techniques are public; what was missing was putting in the work to wrap a fast, capable recovery engine in a clean desktop app that's straightforward to use. BringItBack exists to fill that gap — free, open-source, and strictly read-only.

- **Strictly read-only:** Source drives and disk images are never modified. Recovery refuses to write back to the source drive, supports resumable exports, and can generate a SHA-256 verification manifest.
- **Desktop app & CLI:** Browse recovered folders as they stream in, preview photos, camera RAWs, videos, archives, Office docs, and SQLite tables before recovering, or script everything with the `bib` CLI.
- **Built for real failures:** Includes `ddrescue`-style multi-pass disk imaging with resumable mapfiles, lost partition scanning, snapshot/checkpoint time travel, software RAID assembly, encrypted volume unlock, and a read-only virtual mount.
- **Upfront about drive health:** Checks SMART status, flags TRIM-zeroed SSD blocks and encrypted volumes early, and verifies recovered payloads so you know what's actually intact.

## Supported Formats

| Category | Supported formats |
| --- | --- |
| **Filesystems** | APFS (plain + FileVault), HFS+ / HFSX, Classic HFS, NTFS, FAT12 / FAT16 / FAT32, exFAT, ReFS, ext2 / ext3 / ext4, Btrfs, XFS, ZFS, F2FS, bcachefs, ReiserFS, JFS, UFS1 / UFS2, UDF (1.02–2.60 incl. VAT & Sparing), ISO 9660 (Joliet, Rock Ridge, multi-session & UDF bridge), Audio CD (CD-DA `.wav`) |
| **Encryption** | Apple FileVault (APFS), LUKS1 / LUKS2 (PBKDF2 + Argon2id), BitLocker (passphrase + 48-digit recovery key), VeraCrypt / TrueCrypt, native ZFS & bcachefs |
| **Multi-disk & RAID** | Linux `mdadm` RAID 0 / 1 / 4 / 5 / 6 / 10 (including degraded parity rebuilds), Linux LVM2, Btrfs multi-device & RAID profiles, ZFS multi-vdev/mirror/RAID-Z, AppleRAID / Core Storage, Windows LDM / Storage Spaces |
| **Disk images & partitions** | Raw / split, GPT (including deleted partition recovery), MBR / EBR, APM, Optical TOC, QCOW2, VHD / VHDX, VMDK, Apple `.dmg` / `.sparsebundle` / `.sparseimage`, VirtualBox `.vdi`, forensic `.E01` / `.aff4`, optical `.iso` / `.bin`+`.cue` / `.ccd`+`.img` / `.nrg` |
| **Raw carving** | 60+ built-in signatures (photos, camera RAWs, video/audio incl. MPEG-1/2 PS `.mpg`/`.vob`/`.vro` camcorder discs, Office/PDF, archives, creative projects, email, SQLite) + custom TOML rules |

## CLI Quick Start

Full command reference, `--json` output guide, man pages, and shell completions are in **[docs/cli.md](docs/cli.md)**.

```sh
bib devices --smart
bib inspect /path/to/disk.img
bib scan -m deep --verify -s session.bibscan /path/to/disk.img
bib list session.bibscan --deleted-only
bib recover session.bibscan --deleted-only --manifest -o /other-drive/recovered
bib mount session.bibscan /tmp/recovered-readonly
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
