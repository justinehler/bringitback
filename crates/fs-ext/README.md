# fs-ext

Read-only, corruption-tolerant ext2 / ext3 / ext4 recovery driver for BringItBack (`ExtDriver`, a
`bib_fs::FilesystemDriver` for `FilesystemKind::{Ext4, Ext3, Ext2}`).

- **Superblocks:** primary at byte 1024, classified ext2 / ext3 / ext4 by feature flags; `metadata_csum`
  superblock checksums raise the probe to `Definite`. A wiped or damaged primary falls back to the sparse_super
  backups (groups 1, 3, 5, 7, 9, 25, 27, 49, …). Backups describing a *different* filesystem (quick format) become
  `superblock:<offset>` history points.
- **Metadata:** 32- and 64-byte group descriptors (incl. `meta_bg`), 128/256-byte inodes with nanosecond and epoch
  timestamps, extent trees (index → leaf, uninitialized extents, depth/cycle/work limits), direct + single / double /
  triple indirect block maps, fast symlinks, inline data, linear and HTree directories.
- **Deleted files:**
  - names left in directory `rec_len` slack;
  - an inode-table sweep for released inodes (named through slack entries, else `/$Orphans/#<inode>`) and for
    allocated inodes no directory reaches any more;
  - deleted directory trees, read through their own blocks;
  - JBD2 journal mining (deep scans): every surviving descriptor / data / commit / revoke block of the log, so
    pre-deletion inode-table and directory copies restore ext4 files whose live inode was truncated;
  - a free-space sweep (deep scans) for orphaned directory blocks and extent-tree leaves.
- **Health:** deleted entries are scored against the bitmap assembled from every group's `bg_block_bitmap`.
- **History:** each committed journal transaction is a `journal:<tid>` history point, scanned through an overlay of
  the newest journal copy of every block.

```sh
cargo run -p fs-ext --example ext-inspect -- disk.img deep
```

## Tests

`cargo test -p fs-ext` builds real images with e2fsprogs (`tests/fixtures/generate.sh`: `mkfs.ext2/3/4 -d`,
`e2fsck -D`, and `debugfs` for deletions and genuine JBD2 transactions) into the cargo target directory; binary
images are never committed. Without e2fsprogs those tests are skipped unless `BIB_EXT_REQUIRE_FIXTURES=1`.
