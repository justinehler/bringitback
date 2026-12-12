# bib-carver

Single-pass raw file signature carving engine for BringItBack. It finds files by content when filesystem metadata
is missing or damaged, and streams early hits to the UI while a drive is scanned.

- **Memory-safe:** `#![forbid(unsafe_code)]`; the only dependencies are `memchr` and `bib-io`.
- **Single pass:** sequential chunked reads; each candidate position is dispatched on its first byte to a few detectors.
- **Structural validation:** sizes come from walking the format (segments, chunks, boxes, pages, frames, central
  directories), not from guesses. Truncated, corrupt or oversized structures are still reported, but as
  `Confidence::Low` with `size_validated == false`.
- **Streaming:** `Carver::carve_stream` delivers each `CarvedFile` as soon as it is validated, in offset order, with
  progress after every read chunk and cooperative cancellation through `CarveConfig::stop_flag`.
- **Block-aligned by default:** filesystem extents start on block boundaries (4096 bytes by default). `scan_unaligned`
  probes every byte offset for embedded files.
- **Extent dedup:** `ExtentIndex` flags hits that overlap extents already recovered from filesystem metadata, and
  `OverlapPolicy` can drop them.

```rust
use bib_carver::{CarveConfig, Carver};

let disk = std::fs::File::open("/dev/rdisk4")?;
let config = CarveConfig::default();
let summary = Carver::new().carve_stream(
    &disk,
    &config,
    |hit| println!("{} at {:#x}, {} bytes", hit.extension, hit.offset, hit.size),
    |p| eprintln!("{:.1}%", p.fraction() * 100.0),
)?;
```

## Formats

| Family | Output | How the end is found |
| --- | --- | --- |
| JPEG | jpg | Segment walk by length (steps over EXIF thumbnails), entropy scan to EOI |
| PNG | png | IHDR + CRC, chunk walk to IEND + CRC |
| GIF | gif | Extension/image sub-block walk to the `;` trailer |
| WebP, AVI, WAV/RF64 | webp, avi, wav | RIFF size confirmed by a chunk walk (WebP: VP8/VP8L/VP8X bitstream checks, VP8X must hold an image); AVIX continuation for AVI |
| BMP | bmp | DIB header, declared size cross-checked with the pixel array and ICC profile |
| TIFF / RAW | tif, cr2, dng, nef, arw, pef, orf, rw2, srw, 3fr, erf, mef | Furthest extent of all IFDs (chained, SubIFD, EXIF, CR2 RAW IFD, Sony SR2Private), strips, tiles and JPEG previews; vendor by CR2 header, `DNGVersion`, `Make` or MakerNote signature; RW2 raw data without a byte count is estimated and reported unvalidated |
| ISOBMFF | mp4, mov, m4v, m4a, 3gp, heic, heif, avif, cr3 | Top-level box walk (incl. 64-bit sizes); brand + `hdlr` classification |
| Matroska | mkv, webm | EBML DocType + Segment size, or level-1 walk for unknown-size live segments |
| PDF | pdf | Last `%%EOF` that is not followed by an incremental update or linearized section |
| ZIP | zip, docx, xlsx, pptx, pages, numbers, key, epub, odt, ods, odp, odg, procreate, sketch, jar, apk | Local headers, data descriptors, central directory, EOCD/ZIP64 |
| gzip | gz, als | Every member inflated, CRC-32 + length trailer; gzip-wrapped `<Ableton` XML is an Ableton Live set |
| Photoshop | psd, psb | Header, section lengths, `8BIM` resource walk, merged image size |
| Blender | blend | `BLENDER` header (pointer size, endianness, version; Blender 5 large header) and block walk to `ENDB`, `DNA1` required for High |
| FL Studio | flp | `FLhd` + `FLdt` length; event stream must tile the chunk (budgeted) |
| RTF | rtf | Balanced braces with escape handling |
| SQLite | sqlite | Page size x in-header page count (when the header is current) |
| FLAC | flac | STREAMINFO, metadata walk, frame walk; last frame closed by its CRC-16 |
| Ogg | ogg, opus, oga, ogv | CRC-checked page walk until every logical stream reaches EOS |
| MP3 | mp3 | ID3v2 + consistent MPEG frames (+ ID3v1), or a 16+ frame run without a tag |
| E-mail (opt-in) | eml, mbox | RFC 5322 header block with a real-message header; multipart ends at the closing MIME boundary, otherwise at the text end or the next block-aligned message |
| Text (opt-in) | txt, json, xml, html, md, source code, ... | Clean UTF-8 run, ended by zeroed block slack |

Enable the text heuristic by adding `FileCategory::Text` to `CarveConfig::enabled_categories`.

## Pro Pack

Analysis tools that work on carved hits, recovered files or whole devices. All of them read through `ReadAt`,
bound every length they trust, and never panic on hostile input.

| Module | Entry point | What it does |
| --- | --- | --- |
| `validate` | `validate_payload(ext, data)` | Deep structural check of a recovered file: JPEG marker/scan walk to EOI (restart order, zero-filled scans), PNG chunk CRCs + IDAT inflate to the exact image size, ISOBMFF box chain with `stco`/`co64`/`iloc` reachability, PDF `startxref`/xref entries/`%%EOF`, ZIP EOCD/central directory/local headers/member CRCs + package members, SQLite header and schema root pages. Returns `Valid`, `Truncated`, `Corrupt` or `Unsupported`. |
| `raw_thumb` | `extract_raw_preview(reader, max_bytes)` | Largest valid embedded JPEG from CR2, NEF, ARW, DNG, ORF, PEF, RW2 (IFD0/SubIFD/EXIF walk: `0x0201`/`0x0202`, JPEG strips, `JpgFromRaw`), CR3 (`PRVW`/`THMB` boxes, JPEG tracks) and RAF (offsets at 84/88). Lossless sensor JPEG is rejected; the result is trimmed to `FF D9`. |
| `archive_peek` | `peek_archive(reader, max_entries)` | Entry names, sizes and directories of ZIP (central directory incl. ZIP64, or local headers when the end was lost), OOXML/iWork/EPUB detection, TAR (USTAR, GNU long names, PAX) and TAR.GZ (streaming `miniz_oxide`). |
| `sqlite_carve` | `carve_sqlite_deleted(db, wal, max_records)` | Deleted rows from freeblocks (rebuilding the 4 clobbered header bytes from the schema), unallocated space, freelist trunk/leaf pages, orphan pages, and superseded `-wal` frames; maps pages to tables via `sqlite_master`, applies column affinity, and drops stale copies of live rows. |
| `search` | `search_raw(reader, query, opts, on_hit)` | Streaming UTF-8 / UTF-16LE / UTF-16BE (optionally case-insensitive) and hex search with chunk-overlap, `memchr` anchoring, cancellation, hit caps, context bytes and bad-sector tolerance. |
| `custom_rules` | `compile_custom_rules(toml)` -> `CarveConfig::custom_rules` | User signatures in TOML (`header_hex` with `??` wildcards, `header_offset`, `footer_hex`, `max_size`, category, MIME) carved by the normal engine as `SignatureKind::Custom`. |
| `camera_video` | `scan_camera_videos(reader, opts)` | Rebuilds MP4/MOV files whose clusters were interleaved with `.LRV` proxies and other files (GoPro, DJI, Sony, Canon): pairs detached `moov`s with their `ftyp`, then places each cluster by verifying H.264/HEVC NAL framing (or MJPEG sample starts) against the `stco`/`co64`/`stsz`/`stsc` layout, auto-detecting the cluster size. Output is a segment list readable via `read_reassembled_range`, `ReassembledReader` or `export_reassembled`, byte-identical to the original file. |

Confidence in `camera_video` is deliberately conservative: `High` means every video sample was verified and
every fragment boundary was pinned by verified structure. A lone cluster that sits entirely inside one NAL unit
between two fragment boundaries cannot be placed by structure alone; such files are still completed but reported
as `Medium`.

```toml
[[rule]]
name        = "Example CAD drawing"
extension   = "cadx"
category    = "document"
mime_type   = "application/x-example-cad"
header_hex  = "43 41 44 58 ?? 00 0D 0A"
footer_hex  = "45 4E 44 43 41 44 58 21"
max_size    = "256 MiB"
```

The SQLite fixtures in `tests/fixtures/` are real databases produced by `tests/fixtures/make_sqlite_fixtures.py`.

## Workspace integration

`bib-carver` is a member of the BringItBack workspace. Any `bib_io::BlockDevice` can be carved directly:
`dyn BlockDevice` implements `ReadAt` (so `&dyn BlockDevice` and `Arc<dyn BlockDevice>` work), and `DeviceSource`
wraps a concrete device.

```rust,ignore
use std::sync::Arc;
use bib_carver::{CarveConfig, Carver};
use bib_io::{BlockDevice, FileBlockDevice};

let dev: Arc<dyn BlockDevice> = Arc::new(FileBlockDevice::open("disk.img")?);
let summary = Carver::new().carve_stream(dev, &CarveConfig::default(), |hit| println!("{hit:?}"), |_| {})?;
```
