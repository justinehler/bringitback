//! Apple Universal Disk Image Format (UDIF) `.dmg` images: `UDZO`, `UDBZ`, `ULFO`,
//! `UDCO`, `UDRO`, `UDRW` and friends.
//!
//! A UDIF image ends with a 512-byte big-endian `koly` trailer that locates an XML
//! property list. Its `resource-fork` → `blkx` array holds one `mish` block table per
//! partition; each table lists chunks mapping a run of 512-byte sectors to a compressed
//! byte range of the data fork:
//!
//! | type         | meaning                                   |
//! |--------------|-------------------------------------------|
//! | `0x00000000` | zero fill                                 |
//! | `0x00000001` | raw (uncompressed) bytes                  |
//! | `0x00000002` | ignored / free space (reads as zeros)     |
//! | `0x80000004` | ADC                                       |
//! | `0x80000005` | zlib                                      |
//! | `0x80000006` | bzip2                                     |
//! | `0x80000007` | LZFSE                                     |
//! | `0x80000008` | LZMA (not supported: clean error on read) |
//! | `0x7FFFFFFE` | comment (no data)                         |
//! | `0xFFFFFFFF` | terminator                                |
//!
//! Compressed chunks are decoded on demand and kept in a small LRU cache. Sectors no
//! chunk covers read as zeros. Encrypted (`encrcdsa`) and segmented images are rejected.

use std::collections::BinaryHeap;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use super::util::{
    add, be_u32, be_u64, corrupt, mul, read_head, read_vec, sub, unsupported, Lru, MAX_TABLE_BYTES,
    MAX_UNIT_BYTES,
};
use crate::codec;
use crate::{BlockDevice, FileBlockDevice, Result};

const SECTOR: u64 = 512;

/// How the bytes of one chunk are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmgChunkKind {
    /// All zeros (`0x00000000`).
    Zero,
    /// Stored uncompressed (`0x00000001`).
    Raw,
    /// Free space, reads as zeros (`0x00000002`).
    Ignored,
    /// Apple Data Compression (`0x80000004`).
    Adc,
    /// zlib (`0x80000005`).
    Zlib,
    /// bzip2 (`0x80000006`).
    Bzip2,
    /// LZFSE (`0x80000007`).
    Lzfse,
    /// LZMA (`0x80000008`): recognized, not decodable.
    Lzma,
}

impl DmgChunkKind {
    fn from_raw(t: u32) -> Result<Option<Self>> {
        Ok(Some(match t {
            0x0000_0000 => Self::Zero,
            0x0000_0001 => Self::Raw,
            0x0000_0002 => Self::Ignored,
            0x8000_0004 => Self::Adc,
            0x8000_0005 => Self::Zlib,
            0x8000_0006 => Self::Bzip2,
            0x8000_0007 => Self::Lzfse,
            0x8000_0008 => Self::Lzma,
            0x7FFF_FFFE | 0xFFFF_FFFF => return Ok(None),
            other => return Err(unsupported(format!("DMG chunk type {other:#010x}"))),
        }))
    }
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    kind: DmgChunkKind,
    /// Virtual byte range `[start, start + len)`.
    start: u64,
    len: u64,
    /// Source byte range in the image file.
    src: u64,
    src_len: u64,
    /// Full uncompressed byte length of the underlying chunk stream.
    decoded_len: u64,
    /// Byte offset within the decoded chunk payload where this slice begins.
    decoded_off: u64,
}

fn slice_chunk(c: &Chunk, sub_start: u64, sub_end: u64) -> Result<Chunk> {
    let shift = sub_start - c.start;
    let new_len = sub_end - sub_start;
    Ok(match c.kind {
        DmgChunkKind::Raw => Chunk {
            kind: c.kind,
            start: sub_start,
            len: new_len,
            src: add(c.src, shift)?,
            src_len: c.src_len.saturating_sub(shift),
            decoded_len: new_len,
            decoded_off: 0,
        },
        DmgChunkKind::Zero | DmgChunkKind::Ignored => Chunk {
            kind: c.kind,
            start: sub_start,
            len: new_len,
            src: c.src,
            src_len: c.src_len,
            decoded_len: new_len,
            decoded_off: 0,
        },
        _ => Chunk {
            kind: c.kind,
            start: sub_start,
            len: new_len,
            src: c.src,
            src_len: c.src_len,
            decoded_len: c.decoded_len,
            decoded_off: add(c.decoded_off, shift)?,
        },
    })
}

/// Sorts chunks by virtual offset and splits any overlapping ranges into strictly
/// disjoint slices (later `blkx`/`mish` entries take precedence over earlier ones,
/// while uncovered prefixes and tails of wider chunks are preserved).
fn normalize_chunks(chunks: Vec<Chunk>) -> Result<Vec<Chunk>> {
    if chunks.len() <= 1 {
        return Ok(chunks);
    }
    let mut ordered: Vec<(usize, Chunk)> = chunks.into_iter().enumerate().collect();
    ordered.sort_by_key(|&(order, c)| (c.start, order));

    let has_overlap = ordered.windows(2).any(|w| match (w.first(), w.get(1)) {
        (Some((_, a)), Some((_, b))) => a.start.saturating_add(a.len) > b.start,
        _ => false,
    });
    if !has_overlap {
        return Ok(ordered.into_iter().map(|(_, c)| c).collect());
    }

    let mut active: BinaryHeap<(usize, u64, usize)> = BinaryHeap::new();
    let mut out: Vec<(usize, Chunk)> = Vec::with_capacity(ordered.len());
    let mut next_idx = 0usize;
    let mut cur = ordered.first().map_or(0, |(_, c)| c.start);

    loop {
        while let Some(&(order, c)) = ordered.get(next_idx) {
            if c.start <= cur {
                active.push((order, c.start.saturating_add(c.len), next_idx));
                next_idx += 1;
            } else {
                break;
            }
        }
        while active.peek().is_some_and(|&(_, end, _)| end <= cur) {
            active.pop();
        }
        let Some(&(top_order, top_end, top_idx)) = active.peek() else {
            if let Some(&(_, next_c)) = ordered.get(next_idx) {
                cur = next_c.start;
                continue;
            }
            break;
        };
        let next_start = ordered.get(next_idx).map_or(u64::MAX, |(_, c)| c.start);
        let seg_end = top_end.min(next_start);
        if seg_end > cur {
            if let Some((_, src_chunk)) = ordered.get(top_idx) {
                let piece = slice_chunk(src_chunk, cur, seg_end)?;
                match out.last_mut() {
                    Some((prev_order, prev))
                        if *prev_order == top_order
                            && prev.start.saturating_add(prev.len) == piece.start =>
                    {
                        prev.len = add(prev.len, piece.len)?;
                        if prev.kind == DmgChunkKind::Raw {
                            prev.decoded_len = prev.len;
                        }
                    }
                    _ => out.push((top_order, piece)),
                }
            }
            cur = seg_end;
        }
    }
    Ok(out.into_iter().map(|(_, c)| c).collect())
}

/// The fields of the `koly` trailer the reader uses.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Koly {
    data_fork_offset: u64,
    segment_count: u32,
    xml_offset: u64,
    xml_length: u64,
    sector_count: u64,
}

pub(crate) fn parse_koly(b: &[u8]) -> Result<Koly> {
    if !b.starts_with(b"koly") {
        return Err(corrupt("DMG trailer signature `koly` not found"));
    }
    Ok(Koly {
        data_fork_offset: be_u64(b, 24)?,
        segment_count: be_u32(b, 60)?,
        xml_offset: be_u64(b, 216)?,
        xml_length: be_u64(b, 224)?,
        sector_count: be_u64(b, 492)?,
    })
}

/// Parses one `mish` block table, appending its chunks.
fn parse_mish(m: &[u8], data_fork: u64, out: &mut Vec<Chunk>) -> Result<()> {
    if !m.starts_with(b"mish") {
        return Err(corrupt("DMG block table signature `mish` not found"));
    }
    let first_sector = be_u64(m, 8)?;
    let data_offset = be_u64(m, 24)?;
    let count = be_u32(m, 200)? as usize;
    let table_end = count
        .checked_mul(40)
        .and_then(|n| n.checked_add(204))
        .ok_or_else(|| corrupt("DMG chunk table length overflows"))?;
    if table_end > m.len() {
        return Err(corrupt("DMG chunk table truncated"));
    }
    let base = add(data_fork, data_offset)?;
    for i in 0..count {
        let c = sub(m, 204 + i * 40, 40)?;
        let Some(kind) = DmgChunkKind::from_raw(be_u32(c, 0)?)? else {
            continue;
        };
        let sector = add(first_sector, be_u64(c, 8)?)?;
        let sectors = be_u64(c, 16)?;
        if sectors == 0 {
            continue;
        }
        let start = mul(sector, SECTOR)?;
        let len = mul(sectors, SECTOR)?;
        let _ = add(start, len)?;
        let compressed = !matches!(
            kind,
            DmgChunkKind::Zero | DmgChunkKind::Raw | DmgChunkKind::Ignored
        );
        if compressed && len > MAX_UNIT_BYTES {
            return Err(corrupt(format!(
                "DMG chunk of {len} bytes exceeds the limit"
            )));
        }
        let src = add(base, be_u64(c, 24)?)?;
        let src_len = be_u64(c, 32)?;
        if kind == DmgChunkKind::Raw && src_len < len {
            return Err(corrupt(format!(
                "DMG raw chunk stores {src_len} bytes, expected at least {len}"
            )));
        }
        out.push(Chunk {
            kind,
            start,
            len,
            src,
            src_len,
            decoded_len: len,
            decoded_off: 0,
        });
    }
    Ok(())
}

/// Extracts every `blkx` table from the XML property list.
fn blkx_tables(xml: &[u8]) -> Result<Vec<Vec<u8>>> {
    let plist = plist::Value::from_reader_xml(Cursor::new(xml))
        .map_err(|e| corrupt(format!("DMG property list: {e}")))?;
    let blkx = plist
        .as_dictionary()
        .and_then(|d| d.get("resource-fork"))
        .and_then(plist::Value::as_dictionary)
        .and_then(|d| d.get("blkx"))
        .and_then(plist::Value::as_array)
        .ok_or_else(|| corrupt("DMG property list has no resource-fork/blkx array"))?;
    Ok(blkx
        .iter()
        .filter_map(|v| {
            v.as_dictionary()?
                .get("Data")?
                .as_data()
                .map(<[u8]>::to_vec)
        })
        .collect())
}

/// A read-only view of the disk inside a UDIF `.dmg`.
pub struct DmgBlockDevice {
    inner: Arc<dyn BlockDevice>,
    size: u64,
    chunks: Vec<Chunk>,
    cache: Lru<Vec<u8>>,
}

impl std::fmt::Debug for DmgBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmgBlockDevice")
            .field("size", &self.size)
            .field("chunks", &self.chunks.len())
            .finish()
    }
}

impl DmgBlockDevice {
    /// Opens a `.dmg` file read-only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Arc::new(FileBlockDevice::open(path)?))
    }

    /// Parses a UDIF image held by `inner`.
    pub fn new(inner: Arc<dyn BlockDevice>) -> Result<Self> {
        let len = inner.len();
        let head: [u8; 8] = read_head(inner.as_ref(), 0)?;
        if &head == b"encrcdsa" {
            return Err(unsupported("encrypted DMG images are not supported"));
        }
        if len < 512 {
            return Err(corrupt("image too small for a DMG trailer"));
        }
        let trailer: [u8; 512] = read_head(inner.as_ref(), len - 512)?;
        let koly = parse_koly(&trailer)?;
        if koly.segment_count > 1 {
            return Err(unsupported(
                "segmented DMG images (.dmgpart) are not supported",
            ));
        }
        if koly.xml_offset == 0 || koly.xml_length == 0 {
            return Err(unsupported(
                "DMG without an XML property list (legacy resource fork) is not supported",
            ));
        }
        let xml = read_vec(
            inner.as_ref(),
            koly.xml_offset,
            koly.xml_length,
            MAX_TABLE_BYTES,
            "DMG property list",
        )?;
        let mut chunks = Vec::new();
        for table in blkx_tables(&xml)? {
            parse_mish(&table, koly.data_fork_offset, &mut chunks)?;
        }
        let chunks = normalize_chunks(chunks)?;
        let end = chunks
            .iter()
            .map(|c| c.start.saturating_add(c.len))
            .max()
            .unwrap_or(0);
        let size = mul(koly.sector_count, SECTOR)?.max(end);
        Ok(Self {
            inner,
            size,
            chunks,
            cache: Lru::new(8),
        })
    }

    /// Number of data chunks (comments and terminators excluded).
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// The distinct chunk encodings used by this image.
    pub fn chunk_kinds(&self) -> Vec<DmgChunkKind> {
        let mut kinds: Vec<DmgChunkKind> = Vec::new();
        for c in &self.chunks {
            if !kinds.contains(&c.kind) {
                kinds.push(c.kind);
            }
        }
        kinds
    }

    fn decode(&self, index: usize, chunk: &Chunk) -> Result<Arc<Vec<u8>>> {
        self.cache.get_or_load(index as u64, || {
            let src = read_vec(
                self.inner.as_ref(),
                chunk.src,
                chunk.src_len,
                MAX_UNIT_BYTES * 2,
                "DMG compressed chunk",
            )?;
            let want =
                usize::try_from(chunk.decoded_len).map_err(|_| corrupt("DMG chunk too large"))?;
            let out = match chunk.kind {
                DmgChunkKind::Adc => codec::adc::decode(&src, want)?,
                DmgChunkKind::Zlib => {
                    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&src, want)
                        .map_err(|e| corrupt(format!("DMG zlib chunk: {e}")))?
                }
                DmgChunkKind::Bzip2 => codec::bzip2::decode(&src, want)?,
                DmgChunkKind::Lzfse => codec::lzfse::decode(&src, want)?,
                DmgChunkKind::Lzma => {
                    return Err(unsupported(
                        "LZMA-compressed DMG chunks (ULMO) are not supported",
                    ))
                }
                DmgChunkKind::Zero | DmgChunkKind::Raw | DmgChunkKind::Ignored => {
                    return Err(corrupt("DMG chunk is not compressed"))
                }
            };
            if out.len() != want {
                return Err(corrupt(format!(
                    "DMG {:?} chunk expanded to {} bytes, expected {want}",
                    chunk.kind,
                    out.len()
                )));
            }
            Ok(out)
        })
    }
}

impl BlockDevice for DmgBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let n = usize::try_from((buf.len() as u64).min(self.size - offset)).unwrap_or(buf.len());
        let mut done = 0usize;
        while done < n {
            let pos = offset + done as u64;
            let idx = self.chunks.partition_point(|c| c.start <= pos);
            let covering = idx
                .checked_sub(1)
                .and_then(|i| Some((i, self.chunks.get(i)?)))
                .filter(|(_, c)| pos < c.start.saturating_add(c.len));
            let remaining = (n - done) as u64;
            let (take, chunk) = match covering {
                Some((i, c)) => (
                    (c.start.saturating_add(c.len) - pos).min(remaining),
                    Some((i, c)),
                ),
                None => {
                    // A gap: zeros up to the next chunk.
                    let next = self.chunks.get(idx).map_or(u64::MAX, |c| c.start);
                    ((next - pos).min(remaining), None)
                }
            };
            let take = usize::try_from(take).unwrap_or(n - done);
            let dst = buf
                .get_mut(done..done + take)
                .ok_or_else(|| corrupt("DMG read split"))?;
            match chunk {
                None => dst.fill(0),
                Some((i, c)) => {
                    let within = pos - c.start;
                    match c.kind {
                        DmgChunkKind::Zero | DmgChunkKind::Ignored => dst.fill(0),
                        DmgChunkKind::Raw => {
                            if add(within, dst.len() as u64)? > c.src_len {
                                return Err(corrupt(format!(
                                    "DMG raw chunk read past declared length ({} bytes)",
                                    c.src_len
                                )));
                            }
                            self.inner.read_exact_at(add(c.src, within)?, dst)?;
                        }
                        _ => {
                            let data = self.decode(i, c)?;
                            super::util::copy_padded(&data, c.decoded_off + within, dst);
                        }
                    }
                }
            }
            done += take;
        }
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, mem, pattern, DmgPart};

    fn sample() -> (Vec<u8>, Vec<DmgPart>) {
        // 6 chunks of 8 sectors each plus a 4-sector gap at the end.
        let mut data = pattern(512 * 52);
        let parts = vec![
            DmgPart::Raw,
            DmgPart::Zero,
            DmgPart::Zlib,
            DmgPart::Adc,
            DmgPart::Ignored,
            DmgPart::Lzfse,
        ];
        data[512 * 8..512 * 16].fill(0);
        data[512 * 32..512 * 40].fill(0);
        data[512 * 48..].fill(0);
        (data, parts)
    }

    #[test]
    fn every_chunk_kind_round_trips() {
        let (data, parts) = sample();
        let img = testgen::dmg(&data, 8, &parts, 48);
        let dev = DmgBlockDevice::new(mem(img)).unwrap();
        assert_eq!(dev.len(), data.len() as u64);
        assert_eq!(dev.chunk_count(), 6);
        assert!(dev.chunk_kinds().contains(&DmgChunkKind::Adc));
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn bzip2_chunks() {
        let data = crate::codec::bzip2::tests::sample_input();
        let sectors = (data.len() / 512) as u64;
        let img = testgen::dmg(&data, sectors, &[DmgPart::Bzip2], sectors);
        let dev = DmgBlockDevice::new(mem(img)).unwrap();
        assert_eq!(dev.chunk_kinds(), vec![DmgChunkKind::Bzip2]);
        assert_reads_match(&dev, &data);
    }

    #[test]
    fn damaged_images_fail_cleanly() {
        let (data, parts) = sample();
        let img = testgen::dmg(&data, 8, &parts, 48);
        // No trailer.
        assert!(DmgBlockDevice::new(mem(img[..img.len() - 1].to_vec())).is_err());
        // Encrypted.
        let mut enc = img.clone();
        enc[..8].copy_from_slice(b"encrcdsa");
        assert_eq!(
            DmgBlockDevice::new(mem(enc)).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        // Corrupted compressed payloads: reads fail, nothing panics.
        let mut bad = img.clone();
        for b in bad[512 * 8 + 10..512 * 8 + 200].iter_mut() {
            *b = b.wrapping_mul(31).wrapping_add(7);
        }
        if let Ok(dev) = DmgBlockDevice::new(mem(bad)) {
            let _ = dev.read_at(0, &mut vec![0u8; data.len()]);
        }
        // Damaged XML.
        let koly_at = img.len() - 512;
        let xml_off = u64::from_be_bytes(img[koly_at + 216..koly_at + 224].try_into().unwrap());
        let mut xml_bad = img.clone();
        xml_bad[xml_off as usize..xml_off as usize + 16].fill(b'!');
        assert!(DmgBlockDevice::new(mem(xml_bad)).is_err());
        for cut in [0usize, 511, 512, 4096, img.len() / 2] {
            assert!(DmgBlockDevice::new(mem(img[..cut].to_vec())).is_err());
        }
    }

    #[test]
    fn raw_chunk_with_short_src_len_is_rejected() {
        let (data, parts) = sample();
        let img = testgen::dmg(&data, 8, &parts, 48);
        let koly_at = img.len() - 512;
        let xml_off =
            u64::from_be_bytes(img[koly_at + 216..koly_at + 224].try_into().unwrap()) as usize;
        let xml_len =
            u64::from_be_bytes(img[koly_at + 224..koly_at + 232].try_into().unwrap()) as usize;
        let mut root =
            plist::Value::from_reader_xml(Cursor::new(&img[xml_off..xml_off + xml_len])).unwrap();
        let blkx = root
            .as_dictionary_mut()
            .unwrap()
            .get_mut("resource-fork")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .get_mut("blkx")
            .unwrap()
            .as_array_mut()
            .unwrap();
        // Part 0 has entry 0 = comment, entry 1 = Raw (8 sectors = 4096 bytes).
        // Shrink its declared CompressedLength (`src_len`) to 512 bytes.
        let dict = blkx[0].as_dictionary_mut().unwrap();
        let mut mish = dict.get("Data").unwrap().as_data().unwrap().to_vec();
        let raw_entry = 204 + 40;
        assert_eq!(
            u32::from_be_bytes(mish[raw_entry..raw_entry + 4].try_into().unwrap()),
            1
        );
        mish[raw_entry + 32..raw_entry + 40].copy_from_slice(&512u64.to_be_bytes());
        dict.insert("Data".into(), plist::Value::Data(mish));

        let mut new_xml = Vec::new();
        root.to_writer_xml(&mut new_xml).unwrap();
        let mut bad = img[..xml_off].to_vec();
        bad.extend_from_slice(&new_xml);
        let mut koly = img[koly_at..].to_vec();
        koly[216..224].copy_from_slice(&(xml_off as u64).to_be_bytes());
        koly[224..232].copy_from_slice(&(new_xml.len() as u64).to_be_bytes());
        bad.extend_from_slice(&koly);

        let err = DmgBlockDevice::new(mem(bad)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn overlapping_blkx_chunks_preserve_wider_chunk_tail_raw_and_compressed() {
        // Construct a minimal valid UDIF DMG with two overlapping pairs:
        // 1) Raw [0..4096) overlapped by Zero [512..1024): tail [1024..4096) must keep Raw bytes.
        // 2) Zlib [4096..8192) overlapped by Raw [4608..5120): both prefix [4096..4608) and
        //    tail [5120..8192) must decode and return the Zlib chunk's bytes.
        let raw_wide = pattern(4096);
        let zlib_wide_plain = pattern(4096)
            .into_iter()
            .map(|b| b ^ 0x5A)
            .collect::<Vec<_>>();
        let zlib_wide_comp = miniz_oxide::deflate::compress_to_vec_zlib(&zlib_wide_plain, 6);
        let raw_overlay = vec![0xE7u8; 512];

        let mut data_fork = Vec::new();
        let off_raw_wide = data_fork.len() as u64;
        data_fork.extend_from_slice(&raw_wide);
        let off_zlib_wide = data_fork.len() as u64;
        data_fork.extend_from_slice(&zlib_wide_comp);
        let off_raw_overlay = data_fork.len() as u64;
        data_fork.extend_from_slice(&raw_overlay);

        let push_entry = |mish: &mut Vec<u8>,
                          ty: u32,
                          sec_start: u64,
                          sec_count: u64,
                          src_off: u64,
                          src_len: u64| {
            mish.extend_from_slice(&ty.to_be_bytes());
            mish.extend_from_slice(&0u32.to_be_bytes());
            mish.extend_from_slice(&sec_start.to_be_bytes());
            mish.extend_from_slice(&sec_count.to_be_bytes());
            mish.extend_from_slice(&src_off.to_be_bytes());
            mish.extend_from_slice(&src_len.to_be_bytes());
        };

        let mut mish = vec![0u8; 204];
        mish[0..4].copy_from_slice(b"mish");
        mish[4..8].copy_from_slice(&1u32.to_be_bytes());
        mish[8..16].copy_from_slice(&0u64.to_be_bytes()); // first_sector = 0
        mish[16..24].copy_from_slice(&16u64.to_be_bytes()); // 16 sectors = 8192 bytes
        mish[24..32].copy_from_slice(&0u64.to_be_bytes()); // data_offset = 0
        mish[200..204].copy_from_slice(&5u32.to_be_bytes()); // 4 data chunks + terminator
        push_entry(&mut mish, 0x0000_0001, 0, 8, off_raw_wide, 4096); // Raw [0..4096)
        push_entry(&mut mish, 0x0000_0000, 1, 1, 0, 0); // Zero [512..1024)
        push_entry(
            &mut mish,
            0x8000_0005,
            8,
            8,
            off_zlib_wide,
            zlib_wide_comp.len() as u64,
        ); // Zlib [4096..8192)
        push_entry(&mut mish, 0x0000_0001, 9, 1, off_raw_overlay, 512); // Raw [4608..5120)
        push_entry(&mut mish, 0xFFFF_FFFF, 0, 0, 0, 0);

        let mut entry = plist::Dictionary::new();
        entry.insert("Data".into(), plist::Value::Data(mish));
        let mut rfork = plist::Dictionary::new();
        rfork.insert(
            "blkx".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(entry)]),
        );
        let mut root = plist::Dictionary::new();
        root.insert("resource-fork".into(), plist::Value::Dictionary(rfork));
        let mut xml = Vec::new();
        plist::Value::Dictionary(root)
            .to_writer_xml(&mut xml)
            .unwrap();

        let xml_off = data_fork.len() as u64;
        let mut img = data_fork;
        img.extend_from_slice(&xml);

        let mut koly = vec![0u8; 512];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        koly[24..32].copy_from_slice(&0u64.to_be_bytes()); // data_fork_offset
        koly[32..40].copy_from_slice(&xml_off.to_be_bytes()); // data_fork_length
        koly[60..64].copy_from_slice(&1u32.to_be_bytes()); // segment_count
        koly[216..224].copy_from_slice(&xml_off.to_be_bytes());
        koly[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
        koly[492..500].copy_from_slice(&16u64.to_be_bytes()); // sector_count
        img.extend_from_slice(&koly);

        let dev = DmgBlockDevice::new(mem(img)).unwrap();
        let mut expected = vec![0u8; 8192];
        expected[0..512].copy_from_slice(&raw_wide[0..512]);
        expected[512..1024].fill(0);
        expected[1024..4096].copy_from_slice(&raw_wide[1024..4096]);
        expected[4096..4608].copy_from_slice(&zlib_wide_plain[0..512]);
        expected[4608..5120].copy_from_slice(&raw_overlay);
        expected[5120..8192].copy_from_slice(&zlib_wide_plain[1024..4096]);

        assert_reads_match(&dev, &expected);
    }
}
