# fs-udf

Read-only, panic-free UDF (1.02–2.60) and ISO 9660 (Joliet, Rock Ridge) recovery
driver for BringItBack. `UdfDriver` implements the `bib-fs` `FilesystemDriver`
contract for `FilesystemKind::Udf` and `FilesystemKind::Iso9660`; UDF wins on bridge
discs.

## UDF

* Volume Recognition Sequence (`BEA01` / `NSR02` / `NSR03` / `TEA01`), Anchor Volume
  Descriptor Pointers at 256, N-256 and N-1 for 2048 / 512 / 4096 / 1024-byte sectors,
  main and reserve Volume Descriptor Sequences (PVD, Partition, Logical Volume, VDP
  chains), physical, sparable and metadata (2.50+) partition maps.
* File Set Descriptor, File Entries (tag 261) and Extended File Entries (tag 266),
  short / long / extended allocation descriptors with Allocation Extent Descriptor
  continuations, unrecorded extents as holes, embedded data, symlink path components,
  OSTA Compressed Unicode (8- and 16-bit).
* Descriptor tags are checksum-verified, CRC-checked (reported) and location-checked.

| Source | How | `EntrySource` |
| --- | --- | --- |
| Live tree | FSD root ICB → File Identifier Descriptors | `Live` |
| Deleted names | FIDs with the *deleted* characteristic whose ICB still points at a valid File Entry; deleted directories listed recursively | `DeletedFast` |
| Partition sweep (deep) | File Entries no FID references; orphaned directories name children and find their parent via the parent FID | `DeletedOrphan` |

Deleted entries are scored against the partitions' Space Bitmap Descriptors.

## ISO 9660

Primary and Joliet supplementary descriptors, directory records, multi-extent files
and Rock Ridge (`SP`, `CE`, `NM`, `PX`, `SL`, `TF`, `CL`, `RE`). Names prefer Rock Ridge,
then Joliet, then the primary tree. Everything is live and intact (write-once media).

Tested on synthetic UDF 1.02 / 2.01 / 2.50 (metadata partition) images and ISO 9660
images with Joliet and with Rock Ridge, plus mutation (re-tagged), truncation and
garbage tests.
