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
| WebP, AVI, WAV/RF64 | webp, avi, wav | RIFF size confirmed by a chunk walk; AVIX continuation for AVI |
| BMP | bmp | DIB header, declared size cross-checked with the pixel array and ICC profile |
| TIFF / RAW | tif, cr2, dng, nef, arw, pef | Furthest extent of all IFDs, strips, tiles and JPEG previews |
| ISOBMFF | mp4, mov, m4v, m4a, 3gp, heic, heif, avif, cr3 | Top-level box walk (incl. 64-bit sizes); brand + `hdlr` classification |
| Matroska | mkv, webm | EBML DocType + Segment size, or level-1 walk for unknown-size live segments |
| PDF | pdf | Last `%%EOF` that is not followed by an incremental update or linearized section |
| ZIP | zip, docx, xlsx, pptx, pages, numbers, key, epub, odt, ods, odp, jar, apk | Local headers, data descriptors, central directory, EOCD/ZIP64 |
| RTF | rtf | Balanced braces with escape handling |
| SQLite | sqlite | Page size x in-header page count (when the header is current) |
| FLAC | flac | STREAMINFO, metadata walk, frame walk; last frame closed by its CRC-16 |
| Ogg | ogg, opus, oga, ogv | CRC-checked page walk until every logical stream reaches EOS |
| MP3 | mp3 | ID3v2 + consistent MPEG frames (+ ID3v1), or a 16+ frame run without a tag |
| Text (opt-in) | txt, json, xml, html, md, source code, ... | Clean UTF-8 run, ended by zeroed block slack |

Enable the text heuristic by adding `FileCategory::Text` to `CarveConfig::enabled_categories`.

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
