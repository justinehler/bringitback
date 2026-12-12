# fs-f2fs

Read-only, panic-free F2FS (Linux / Android) recovery driver for BringItBack.
`F2fsDriver` implements the `bib-fs` `FilesystemDriver` contract for
`FilesystemKind::F2fs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Root inode → inline dentries and dentry blocks (all hash buckets), node ids resolved through the current checkpoint's NAT (NAT journal first) | `Live` |
| Deleted names | Dentries left in free slots (bitmap bit cleared), validated by the F2FS name hash. The inode is taken from the current NAT, the older checkpoint's NAT or swept node blocks, confirmed by `i_name` / `i_pino`; deleted directories are listed recursively | `DeletedFast` |
| Older checkpoint | The second checkpoint pack is a `HistoryKind::Checkpoint` history point; deep scans add entries that existed then and are gone now | `DeletedCheckpoint` |
| Orphans | Checkpoint orphan list (unlinked while open), NAT-allocated inodes no directory reaches, and stale inode blocks in invalid slots of node segments (placed through `i_pino`) | `DeletedOrphan` |

The node-segment sweep runs after everything metadata alone finds has been streamed;
in `FullWithCarve` scans it shares the engine's single block sweep
(`MountedFs::scan_with_sweep`) instead of reading node segments itself.

Health of deleted entries is scored against the SIT validity maps (SIT journal
first). Content: inline data, direct pointers and direct / indirect / double-indirect
node trees, sparse blocks as holes.

## Robustness

* Both superblock copies (checksummed with `SB_CHKSUM`); both checkpoint packs
  (header and footer CRC and version must agree; torn packs are skipped).
* NAT / SIT blocks chosen through each checkpoint's version bitmaps, so the older
  checkpoint reads its own copies.
* Node walks verify footers (`nid`, `ino`), cap node reads and runs per file, and every
  directory and recursion is bounded.

Tested on synthetic images (`tests/common`) covering both checkpoint packs, compact
and normal summaries, NAT journal overrides, orphan lists and inline / multi-level
data; plus mutation, truncation and garbage tests and a sweep chunk-invariance test.
