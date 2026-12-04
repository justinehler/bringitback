# fs-ufs

Read-only, panic-free UFS1 / UFS2 (BSD Fast File System) recovery driver for
BringItBack. `UfsDriver` implements the `bib-fs` `FilesystemDriver` contract for
`FilesystemKind::Ufs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Inode 2 → `struct direct` directory chunks | `Live` |
| Deleted names | Records folded into the previous record's `d_reclen` (found in slack) and zero-inode chunk heads; the inode is used when it is not live and still matches the recorded type; deleted directories are listed recursively | `DeletedFast` |
| Inode tables (deep) | In-use inodes no directory reaches and freed inodes that still describe a file; orphaned directories name their children and find their parent through `..` | `DeletedOrphan` |

FreeBSD clears a freed inode's mode and block pointers, so on most volumes deleted
records yield names only (health `Unknown`); other implementations and interrupted
deletes leave the pointers intact and the content is recovered and scored against the
cylinder groups' free-fragment maps.

## Formats

* Superblock search at 65536, 8192, 0 and 262144 with FreeBSD's location rule; UFS1
  (`0x011954`) and UFS2 (`0x19540119`) in either byte order.
* UFS1 128-byte and UFS2 256-byte inodes, direct and single / double / triple
  indirect pointers (fragment addressed, tail fragments), fast and slow symlinks.
* Geometry is cross-checked (groups tile the volume, inode tables fit) before any
  loop over groups or inodes.

Tested on synthetic big-endian UFS1 and little-endian UFS2 images plus mutation,
truncation and garbage tests.
