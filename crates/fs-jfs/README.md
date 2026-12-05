# fs-jfs

Read-only, panic-free IBM JFS (Linux JFS / JFS2) recovery driver for BringItBack.
`JfsDriver` implements the `bib-fs` `FilesystemDriver` contract for
`FilesystemKind::Jfs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Fileset inode 2 → `dtroot` / `dtpage` B+-trees (UTF-16LE names, continuation slots); `xtroot` / `xtpage` extent trees | `Live` |
| Deleted names | Heads on directory-page free lists. JFS overwrites the low 16 bits of a freed entry's inode number, so these are names only (health `Unknown`) | `DeletedFast` |
| Inode tables (deep) | Every inode of every extent the IAGs list: freed inodes (`di_nlink == 0`) whose xtree is intact, and allocated inodes no directory reaches | `DeletedOrphan` |
| Free-space sweep (deep) | Inode extents dropped from the IAGs (recognised by the `di_ixpxd` self reference) and leaf `dtpage`s (by their `self` address) in free blocks; orphaned directories name their children and find their parent through `idotdot` | `DeletedOrphan` |

The sweep runs on the engine's combined carving sweep when offered
(`scan_with_sweep`) and streams folders and files while it runs; otherwise the
driver sweeps the free blocks itself. Deleted content is scored against the `dmap`
persistent maps of the block allocation map.

## Formats

* Superblock at `0x8000`, then `0xF000`, then the last 4 KiB of the device.
* Aggregate inode table at `0xB000` (secondary from `s_ait2`); aggregate inode 16
  maps the fileset inode map (control page + IAGs), aggregate inode 2 the block map.
* 512..4096-byte blocks; `JFS_DIR_INDEX` (11 head name units) and legacy (13) leaf
  entries; fast symlinks (inline in the inode) and slow symlinks.

Tested on synthetic images (both superblock fallbacks, internal xtroot → xtpage,
internal dtroot → two dtpages, dropped inode extents, orphaned dtpages, mid-sweep
streaming) and on a real empty volume made by `jfs_mkfs` (jfsutils 1.1.15), plus
mutation, truncation and garbage tests. The JFS log is not replayed.
