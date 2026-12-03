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

**BringItBack** recovers deleted files, formatted partitions, and data from damaged or encrypted volumes across **APFS, NTFS, exFAT/FAT, ext2/3/4, Btrfs, HFS+, and XFS**—plus format-aware raw signature carving when filesystem metadata is gone.

Built as a modern, trustworthy alternative to predatory paywalled recovery apps and terminal-only tools:

* **Strictly read-only:** Source disks are never modified. Recovery export refuses to write onto the source drive.
* **Memory-safe core:** Written in pure safe Rust (`#![forbid(unsafe_code)]`) with bounds-checked, panic-free parsers built for untrusted and corrupted disk images.
* **Consumer-simple, power-user-deep:** Clean desktop UI with live progressive scanning, nested folder recovery, and in-app photo/document/video previews—plus checkpoints, raw carved views, extent maps, hex inspection, disk imaging, and a scriptable CLI.
* **Honest about hardware limits:** Clearly flags TRIM-enabled internal SSDs and hardware-locked encryption instead of wasting hours on an unrecoverable scan.

## Architecture

| Crate | Purpose |
| --- | --- |
| `crates/bib-io` | Read-only `BlockDevice` layer (files, raw devices, partition slices, bad-sector tolerance) and resilient `DiskImager` with JSON bad-sector maps. |
| `crates/bib-partitions` | Partition table discovery for GPT (primary + backup), MBR/EBR chains, and Apple Partition Map (APM). |
| `crates/bib-fs` | Unified `FilesystemDriver` and `MountedFs` contract, serializable `FsEntry` / `ScanEvent` types, allocation bitmaps, recovery health scoring, and driver conformance tests. |
| `crates/bib-carver` | High-throughput, single-pass format-aware signature carver (39+ formats with structural boundary validation), streaming hits, and extent deduplication. |
| `crates/fs-apfs` | Read-only APFS parser & recovery driver (checkpoints, snapshots, object maps, B-trees, Space Manager, `decmpfs`, and encryption). |
| `crates/apfs-testgen` | Deterministic APFS fixture & damage generator for automated testing. |

Additional drivers (`fs-fat`, `fs-ntfs`, `fs-ext`, `fs-btrfs`, `fs-hfsplus`, `fs-xfs`), the orchestrating engine (`bib-engine`), CLI (`bib-cli`), and Tauri v2 desktop app (`apps/desktop`) plug into the same `bib-fs` kernel.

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
