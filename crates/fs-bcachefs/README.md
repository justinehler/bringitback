# fs-bcachefs

Read-only, panic-free bcachefs recovery driver for BringItBack. `BcachefsDriver`
implements the `bib-fs` `FilesystemDriver` contract for `FilesystemKind::Bcachefs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Btree roots from the `clean` section, or from the newest journal entry with its dirty range replayed; inodes / dirents / extents merged across bsets; the main subvolume's snapshot chain decides visibility | `Live` |
| Overridden keys | Inode, dirent and extent keys written in an earlier bset (or replaced by the journal) than the whiteouts that deleted them | `DeletedFast` |
| Journal history (deep) | Every jset still in the journal buckets, including transactions older than `last_seq` | `DeletedJournal` |
| Orphaned nodes (deep) | The device swept for btree nodes carrying this filesystem's bset magic that no root reaches (older copy-on-write versions) | `DeletedOrphan` |

Recovered inodes are named by recovered dirents or placed by their directory
backpointer (`bi_dir`). The sweep runs on the engine's combined carving sweep when
offered (`scan_with_sweep`) and streams folders and files while it runs. Deleted
content is scored against an allocation map derived from the live metadata.

## Formats

* Superblock at 4 KiB with backups from the layout; fields `journal` /
  `journal_v2`, `members_v1` / `members_v2`, `crypt`, `clean`, `replicas`, `ext`,
  `downgrade` (others listed). CRC-32C / CRC-64 / xxHash64 superblock, bset and jset
  checksums.
* Packed (node-local `bkey_format`) and unpacked keys; `inode` (old and new varint),
  `inode_v2`, `inode_v3`; dirents (including the casefolded layout); extents with
  `crc32` / `crc64` / `crc128` entries; LZ4, gzip and zstd compression; inline data.
* Encrypted volumes (ChaCha20/Poly1305) report `Locked` until unlocked with their
  passphrase (scrypt, salt `"bcache\0"`, unwrapping the superblock key and checking its
  magic); a key stored in the clear unlocks on open. Btree nodes, journal entries and
  data extents are then Poly1305-verified and decrypted as they are read; extents that
  fail their MAC are refused.

Not supported: data on other member devices, erasure-coded stripes, reflinked
extents (noted in `fs_meta`) and scanning snapshots other than the main
subvolume's. Tested on synthetic clean, unclean and encrypted
images plus mutation, truncation and garbage tests.
