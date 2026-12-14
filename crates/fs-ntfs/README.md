# fs-ntfs

Read-only, panic-free NTFS recovery driver for BringItBack. `NtfsDriver` implements the
`bib-fs` `FilesystemDriver` contract for `FilesystemKind::Ntfs`.

## What it recovers

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Every in-use MFT base record, placed by its `$FILE_NAME` parent reference | `Live` |
| Deleted files and directories | MFT records without the in-use flag: names, nested paths, timestamps, resident data and data runs | `DeletedFast` |
| Quick-formatted / damaged volumes | `ScanMode::DeepMetadata` and above sweep the whole device in 512-byte steps for valid `FILE` records outside the mounted MFT and rebuild their hierarchy | `DeletedOrphan` |
| Change history | `$Extend\$UsnJrnl:$J` (USN V2/V3): one `HistoryKind::Journal` point plus per-file `fs_meta.usn` context | — |

Entries whose parent chain is lost (parent record reused, missing, or a cycle) are
placed under `/$Orphans`. NTFS metadata files (records 0–15 and everything under
`$Extend`) are not emitted. Named streams appear next to their file as `name:stream`.

## Robustness

* Boot sector at sector 0, else the backup copy in the last sector of the volume.
* `$MFT` mapped from record 0's data runs (including extension records listed in its
  `$ATTRIBUTE_LIST`), else from `$MFTMirr`, else read linearly from the boot sector's
  MFT cluster until it stops looking like an MFT.
* Update Sequence Array fixups verified on every `FILE` record and `INDX` block; torn
  records are still parsed tolerantly from the MFT and rejected by the raw sweep.
* Attribute lists and extension records are merged with record, depth and count
  limits; parent chains are cycle-checked.
* Data runs: signed LCN deltas, sparse runs, runs outside the volume turned into holes,
  bytes past the initialized size read as zeros, LZNT1-compressed streams decompressed.
* Deleted entries are scored against `$Bitmap` (`Intact` / `Partial` / `Overwritten`).
  Swept records that were still in use when found score `Unknown` rather than
  `Overwritten`, since their clusters may still belong to them.

EFS-encrypted streams return `BibFsError::Locked`. BitLocker and WOF-compressed
(`WofCompressedData`) content are not decoded.

## Entry ids

* MFT records: the record number.
* Swept records: `1 << 60 | (sequence & 0x7FFF) << 32 | (sequence >> 15) << 31 |
  record` (records below 2^31), so every copy of one incarnation of a record shares a
  single id whatever order the sweep finds them in (the newest LSN wins; equal LSNs go to
  the lowest device offset); `1 << 60 | 1 << 47 | device_offset / 512` when the header
  carries no record number.
* Named streams: the owning file's id `| stream_index << 48`.

## Tests

`tests/common` builds deterministic synthetic volumes (fragmented MFT, resident,
fragmented, sparse, compressed and attribute-list files, ADS, symlink, deleted trees,
reused parent records, `$UsnJrnl`) and damaged variants: zeroed sector 0, damaged
record 0 with and without its mirror, quick format, parent cycles and random
corruption. Set `BIB_NTFS_FUZZ_ROUNDS` to run the corruption test longer.

`tests/prop_ntfs.rs` is a deterministic property / structured-fuzz suite (no extra
dependencies): data runs against a reference decoder, LZNT1 round trips and damaged /
truncated streams (always an error, never zeros), and mutated MFT records, fixups,
attribute lists, `$I30` indexes, `$UsnJrnl`, geometry and swept duplicate records,
each mounted on a read-counting device under a watchdog (no panics, no hangs, bounded
reads). A failure prints its seed; `BIB_PROP_SEED=<n>` varies the seeds and
`BIB_PROP_SCALE=<k>` runs `k` times as many cases.

```sh
cargo test -p fs-ntfs
```
