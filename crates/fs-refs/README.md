# fs-refs

Read-only, panic-free ReFS recovery driver for BringItBack. `RefsDriver` implements
the `bib-fs` `FilesystemDriver` contract for `FilesystemKind::ReFS`.

Microsoft has not published the ReFS format. The layouts used here follow public
reverse-engineering notes (libfsrefs and the ReFS forensics literature) and are
documented field by field in `src/vbr.rs`, `src/meta.rs`, `src/node.rs` and
`src/volume.rs`. **The driver is validated against synthetic images built from those
layouts, not yet against volumes formatted by Windows**; structures that do not
validate (signatures, self block numbers, checksums) are skipped with warnings rather
than misread.

## What it reads

* Boot sector (`ReFS` / `FSRS`, geometry, serial) with the backup in the last sector.
* Superblock (`SUPB`) at block 30 with backups near the end of the volume; two
  checkpoints (`CHKP`), the newest current and the older a history point.
* `MSB+` B+ trees (inner and leaf nodes, index and row layout), CRC-32C and CRC-64
  block-reference checksums.
* Object table → directory tables; directory rows (object id, FILETIMEs, attributes)
  and file rows with embedded attribute tables, resident `$DATA` or cluster runs
  (sparse runs as holes).
* Allocator table cluster bitmaps for health scoring.
* ReFS 1.x (48-byte headers, 16 KiB metadata units, single block references) and
  3.x (80-byte headers, cluster-addressed metadata, four-block references).

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | Root directory object `0x600` of the newest checkpoint | `Live` |
| Deleted rows | Rows left in node data areas without an index entry (stale copies of live rows skipped); deleted directories listed when their table still exists | `DeletedFast` |
| Older checkpoint | History point scan, and deep scans add entries gone since | `DeletedCheckpoint` |
| Orphaned nodes (deep) | `MSB+` leaf nodes in free clusters, placed by their table (directory) id | `DeletedOrphan` |
