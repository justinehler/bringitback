# fs-reiserfs

Read-only, panic-free ReiserFS v3 recovery driver for BringItBack (the 3.5 and 3.6
on-disk formats). `ReiserDriver` implements the `bib-fs` `FilesystemDriver`
contract for `FilesystemKind::ReiserFs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Every leaf of the S+tree (cycle and level checked) grouped by object; namespace rebuilt from the root directory `(1, 2)` | `Live` |
| Hidden / unreachable | Directory entries without `DEH_Visible`; objects with stat data no directory reaches (placed under the directory they were created in) | `DeletedFast` |
| Orphaned leaves (deep) | Free blocks and the journal area (older copies of tree blocks) swept for formatted leaves that pass every structural check; their items rebuild deleted files and folders, their directory items name them | `DeletedOrphan` |

The sweep runs on the engine's combined carving sweep when offered
(`scan_with_sweep`) and streams folders and files while it runs (an entry first
placed by its creation directory moves when a recovered directory item names it).
Object ids are reused, so swept items are grouped per stat-data version (the 3.6
generation, or the stat-data record itself): different versions of one object id
become separate entries instead of one mixing their items. Deleted content is scored
against the bitmap blocks.

## Formats

* Superblock at 64 KiB (or 8 KiB on old 3.5 volumes); `ReIsErFs`, `ReIsEr2Fs`,
  `ReIsEr3Fs`; block count, root, height, hash (tea / rupasov / r5), label, UUID.
* v1 (3.5) and v2 (3.6) keys, stat data v1 / v2, directory, direct (tails) and
  indirect items. Tails are byte-granular extents into their leaf, so packed
  tails and multi-block files read through one path.

Tested on synthetic 3.6 and 3.5 images plus mutation, truncation and garbage tests.
Reiser4 is not supported; the journal is not replayed (its block copies are only a
recovery source).
