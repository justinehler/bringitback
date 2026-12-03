# fs-hfsplus

Read-only, corruption-tolerant HFS+ / HFSX recovery driver for BringItBack (`HfsPlusDriver`, a
`bib_fs::FilesystemDriver` for `FilesystemKind::HfsPlus`).

- **Volume headers:** `H+` and case-sensitive `HX` headers at byte 1024, including HFS+ volumes embedded in an
  HFS wrapper (`BD` master directory block). A wiped or invalid primary header falls back to the alternate header
  1024 bytes before the end of the volume (probe confidence `Medium`).
- **B-trees:** one bounds-checked big-endian reader for the catalog, extents overflow and attributes files (header,
  index, leaf and map nodes; depth, node-count and cycle limits; leaf-chain fallback past damaged index nodes).
- **Metadata:** folder / file / thread records, UTF-16BE names shown NFC, HFS dates (1904 epoch) converted with
  `bib_fs::time`, data and resource forks with more than eight extents through the extents overflow file, symlinks,
  file hard links (`iNode<n>` targets in the private folder), and `com.apple.decmpfs` transparent compression —
  zlib (3/4), LZVN (7/8) and LZFSE, inline or in the resource fork (decoders shared with `fs-apfs`).
- **Health:** deleted entries are scored against the allocation file (MSB-first bitmap).
- **Deleted files:**
  - fast scans carve folder / file records left in the free space of live catalog leaf nodes;
  - deep scans mine the journal — every block list in the circular buffer, not only the active region, with
    checksums verified — for pre-deletion catalog, extents and attributes nodes;
  - deep scans also sweep unreachable / freed nodes of the three B-tree files and all free allocation blocks for
    orphaned leaf nodes, which recovers the old catalog of a quick-formatted volume. Items whose CNID now belongs to
    a different item get distinct ids and `earlier_generation` in `fs_meta`.
  - Recovered items keep the last location they had outside the private folder (macOS moves a busy directory there
    as `temp<cnid>` before deleting it). Lost parent chains end up under `/$Orphans`; thread records rebuild missing
    folders.
- **History:** every journal transaction that touches the catalog is a `journal:<sequence>` history point, scanned
  through an overlay of the journaled catalog nodes up to that transaction.

```sh
cargo run -p fs-hfsplus --example hfs-inspect -- disk.img deep
```

## Tests

`cargo test -p fs-hfsplus` builds synthetic images in memory (`tests/common`): nested live and deleted trees,
multi-level catalogs, overflow extents (data and resource forks), every decmpfs type, hard links, journals in both
byte orders, node slack, freed nodes, a quick format, the alternate header, an HFS wrapper, HFSX, and a corruption
fuzz loop.

`tests/real_macos.rs` checks a genuine Journaled HFS+ image written by macOS. Generate it on a Mac with
`bash tests/fixtures/generate-macos.sh /tmp/bib-hfs-real` and copy `hfs-real.img` and `hfs-real.manifest` to
`/tmp/bib-hfs-real/` (or point `BIB_HFS_REAL_IMAGE` at the image). Images are never committed; without one the test is
skipped unless `BIB_REQUIRE_REAL_IMAGE=1`.
