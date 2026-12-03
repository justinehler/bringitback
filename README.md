<img src="assets/icon.svg" width="64" height="64" alt="">

# BringItBack

Free, open-source file and partition recovery for **macOS, Windows and Linux**. BringItBack
finds deleted, lost and damaged files on APFS, FAT, exFAT, NTFS, ext2/3/4, Btrfs, HFS+ and
XFS volumes, rebuilds lost partition tables and carves files by signature when filesystem
metadata is gone. MIT licensed.

BringItBack only ever **reads** the source device. Every on-disk structure is treated as
untrusted: parsers are bounds-checked, loop- and allocation-limited, panic-free and written in
safe Rust (`#![forbid(unsafe_code)]`).

## Workspace

| Crate | Purpose |
| --- | --- |
| `crates/bib-io` | Read-only `BlockDevice` abstraction (files, raw devices, memory, partition slices, bad-sector tolerant reads), cross-platform `DeviceDescriptor` metadata and `DiskImager` (raw imaging with bad-sector skipping, progress, cancellation and a JSON bad-sector map). |
| `crates/bib-partitions` | Partition discovery: GPT (primary + backup, CRC-checked, well-known type GUIDs), MBR with the EBR logical-partition chain (protective/hybrid MBR and superfloppy detection, cycle limits) and the Apple Partition Map, unified by `discover_partitions`. |
| `crates/bib-fs` | **The universal filesystem driver contract**: `FilesystemDriver`, `MountedFs`, `DriverRegistry`, serializable `FsEntry` / `ScanEvent` / `ProbeResult` types, allocation bitmaps and recovery-health scoring, shared extent reading, timestamp conversions and conformance checks. |
| `crates/bib-carver` | Single-pass, format-aware signature carving engine (39 formats with structural size validation), streaming hits, cancellation and dedup against known extents. Carves any `bib-io` device. |
| `crates/fs-apfs` | Read-only, corruption-tolerant APFS implementation (checkpoints, object maps, B-trees, volumes, inodes, xattrs, sparse/compressed files, Space Manager) and the `ApfsDriver` for `bib-fs`. |
| `crates/apfs-testgen` | Deterministic generator of synthetic APFS images and damage scenarios used by the test suite. |

Further filesystem drivers (`fs-fat`, `fs-ntfs`, `fs-ext`, `fs-btrfs`, `fs-hfsplus`, `fs-xfs`)
implement the same `bib-fs` traits; the desktop app (`apps/desktop`, Tauri) drives them through
the engine.

### How a scan works

1. `bib-partitions::discover_partitions` reads the partition table; each partition is sliced
   into its own device with `SliceBlockDevice`.
2. `DriverRegistry::probe_all` asks every driver to recognize the slice, ranked by
   `ProbeConfidence`.
3. The best driver `open`s it; encrypted volumes are `unlock`ed; `history_points` lists
   checkpoints/snapshots/journal states.
4. `scan` streams `ScanEvent`s (batches of `FsEntry`) for live and deleted entries;
   `allocation_bitmap` + `score_extents` grade how intact deleted files are.
5. `read_entry_at` restores content; `bib-carver` carves the remaining free space.

## Development

Requires Rust 1.88 or newer.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Inspect an APFS image (read-only):

```sh
cargo run -p fs-apfs --example apfs-inspect -- /path/to/disk.img [path/inside/volume]
```

### Real Apple APFS fixtures

`scripts/generate-macos-fixtures.sh` builds a small APFS disk image with Apple's own
implementation (`hdiutil`, `ditto`) on macOS, together with a manifest of expected contents.
`crates/fs-apfs/tests/real_apple_image.rs` verifies both the APFS parser and the `ApfsDriver`
against it:

```sh
scripts/generate-macos-fixtures.sh /tmp/bib-apfs-fixtures          # on a Mac
BIB_APFS_REAL_IMAGE=/tmp/bib-apfs-fixtures/apfs-real-basic.img cargo test -p fs-apfs
```

Without an image the test is skipped; set `BIB_REQUIRE_REAL_IMAGE=1` to make a missing image
a failure (macOS CI does this after generating the image). Disk images are never committed.

The synthetic fixtures can be written out for inspection with
`cargo run -p apfs-testgen --example write-fixtures -- test-fixtures/`.

## Releases

Tagging `v*` runs `.github/workflows/release.yml`, which builds the CLI and (once
`apps/desktop` lands) the desktop installers for macOS (universal `.dmg`), Windows (NSIS
`.exe` / `.msi`) and Linux (`.deb`, `.rpm`, `.tar.gz`), and publishes them with a SHA-256
`checksums.txt`.

## License

[MIT](LICENSE)
