//! Deterministic property tests for the `bib-carver` scanning engine,
//! read-amplification budgets, multi-thread/chunk-size/slice invariance,
//! stop/resume & `ExtentIndex` equivalence, custom rules, raw search, and
//! pipelined fatal-error propagation (Track A3).

#![forbid(unsafe_code)]

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bib_carver::custom_rules::CustomRule;
use bib_carver::search::{SearchOptions, SearchQuery, search_raw};
use bib_carver::{
    CarveConfig, CarvedFile, Carver, CategorySet, Confidence, DeviceSource, ExtentIndex,
    ExtentRange, FileCategory, ReadAt, SignatureKind,
};
use bib_io::{MemoryBlockDevice, SliceBlockDevice};

// ------------------------------------------------------------ SplitMix64 --

/// Zero-dependency, 100% deterministic SplitMix64 PRNG.
#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn gen_range_u64(&mut self, upper: u64) -> u64 {
        debug_assert!(upper > 0);
        self.next_u64() % upper
    }

    fn gen_range_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % (upper as u64)) as usize
    }

    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill_bytes(&mut v);
        v
    }

    fn hex_ascii(&mut self, n: usize) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        (0..n).map(|_| HEX[self.gen_range_usize(16)]).collect()
    }
}

// -------------------------------------------------- Instrumented ReadAt --

/// Counts every byte and call issued through [`ReadAt`].
struct CountingReadAt<R> {
    inner: R,
    bytes_read: AtomicU64,
    read_calls: AtomicU64,
}

impl<R> CountingReadAt<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: AtomicU64::new(0),
            read_calls: AtomicU64::new(0),
        }
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::Relaxed)
    }
}

impl<R: ReadAt> ReadAt for CountingReadAt<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        let n = self.inner.read_at(offset, buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}

/// Injects either localized non-fatal errors (EIO) or fatal disconnect errors (ENXIO).
struct FaultyReadAt<'a> {
    data: &'a [u8],
    bad_ranges: Vec<Range<u64>>,
    fatal: bool,
}

impl<'a> FaultyReadAt<'a> {
    fn non_fatal(data: &'a [u8], bad_ranges: Vec<Range<u64>>) -> Self {
        Self {
            data,
            bad_ranges,
            fatal: false,
        }
    }

    fn fatal_enxio(data: &'a [u8], bad_ranges: Vec<Range<u64>>) -> Self {
        Self {
            data,
            bad_ranges,
            fatal: true,
        }
    }
}

fn make_enxio_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(6) // ENXIO
    }
    #[cfg(not(unix))]
    {
        io::Error::from(io::ErrorKind::BrokenPipe)
    }
}

fn is_expected_enxio(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(6)
    }
    #[cfg(not(unix))]
    {
        err.kind() == io::ErrorKind::BrokenPipe
    }
}

impl ReadAt for FaultyReadAt<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let req_end = offset.saturating_add(buf.len() as u64);
        if self
            .bad_ranges
            .iter()
            .any(|r| offset < r.end && req_end > r.start)
        {
            if self.fatal {
                return Err(make_enxio_error());
            }
            return Err(io::Error::other("simulated localized media read error"));
        }
        self.data.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }
}

// -------------------------------------------------- Compact Valid Builders --

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn build_jpeg(rng: &mut SplitMix64, entropy_len: usize) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    let seg = |out: &mut Vec<u8>, marker: u8, payload: &[u8]| {
        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
    };
    seg(&mut v, 0xE0, b"JFIF\0\x01\x01\x00\x00\x48\x00\x48\x00\x00");
    // Embed a tiny EXIF thumbnail containing its own FF D9 to exercise APP1 skipping.
    let mut exif = b"Exif\0\0MM\0*\0\0\0\x08".to_vec();
    exif.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01, 0xFF, 0xD9]);
    seg(&mut v, 0xE1, &exif);
    let mut dqt = vec![0x00];
    dqt.extend((0..64).map(|_| 1 + (rng.next_u64() % 40) as u8));
    seg(&mut v, 0xDB, &dqt);
    seg(
        &mut v,
        0xC0,
        &[8, 0, 64, 0, 64, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1],
    );
    seg(
        &mut v,
        0xC4,
        &[0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2],
    );
    seg(&mut v, 0xDA, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
    for _ in 0..entropy_len {
        let b = (rng.next_u64() as u8) | 1;
        v.push(b);
        if b == 0xFF {
            v.push(0x00);
        }
    }
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

fn png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(typ);
    out.extend_from_slice(data);
    let c = crc32(&out[start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn build_png(rng: &mut SplitMix64, idat_len: usize) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&32u32.to_be_bytes());
    ihdr.extend_from_slice(&24u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut v, b"IHDR", &ihdr);
    png_chunk(&mut v, b"IDAT", &rng.bytes(idat_len));
    png_chunk(&mut v, b"IEND", &[]);
    v
}

fn boxed(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

fn build_mp4(rng: &mut SplitMix64, mdat_len: usize) -> Vec<u8> {
    let mut ftyp_body = b"isom".to_vec();
    ftyp_body.extend_from_slice(&0x200u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isomiso2mp41");
    let mut v = boxed(b"ftyp", &ftyp_body);
    v.extend(boxed(b"mdat", &rng.bytes(mdat_len)));
    let mut hdlr = vec![0u8; 8];
    hdlr.extend_from_slice(b"vide");
    hdlr.extend_from_slice(&[0u8; 13]);
    let mut mdia = boxed(b"mdhd", &rng.bytes(24));
    mdia.extend(boxed(b"hdlr", &hdlr));
    mdia.extend(boxed(b"minf", &rng.bytes(64)));
    let mut trak = boxed(b"tkhd", &rng.bytes(84));
    trak.extend(boxed(b"mdia", &mdia));
    let mut moov_body = boxed(b"mvhd", &rng.bytes(100));
    moov_body.extend(boxed(b"trak", &trak));
    v.extend(boxed(b"moov", &moov_body));
    v
}

fn build_pdf(rng: &mut SplitMix64, stream_len: usize) -> Vec<u8> {
    let mut v = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let o1 = v.len();
    v.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let o2 = v.len();
    v.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
    let o3 = v.len();
    let content = rng.hex_ascii(stream_len);
    v.extend_from_slice(format!("3 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes());
    v.extend_from_slice(&content);
    v.extend_from_slice(b"\nendstream\nendobj\n");
    let xref = v.len();
    v.extend_from_slice(
        format!(
            "xref\n0 4\n0000000000 65535 f \n{o1:010} 00000 n \n{o2:010} 00000 n \n{o3:010} 00000 n \n"
        )
        .as_bytes(),
    );
    v.extend_from_slice(
        format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    v
}

fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, descriptor) in entries {
        let offset = v.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        let flags: u16 = if descriptor { 0x0008 } else { 0 };
        let (lcrc, lsize) = if descriptor { (0, 0) } else { (crc, size) };
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&flags.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&[0x00, 0x60, 0x21, 0x59]);
        v.extend_from_slice(&lcrc.to_le_bytes());
        v.extend_from_slice(&lsize.to_le_bytes());
        v.extend_from_slice(&lsize.to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
        if descriptor {
            v.extend_from_slice(b"PK\x07\x08");
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&size.to_le_bytes());
            v.extend_from_slice(&size.to_le_bytes());
        }
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&0x031Eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&[0x00, 0x60, 0x21, 0x59]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]);
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = v.len() as u32;
    let cd_size = cd.len() as u32;
    v.extend_from_slice(&cd);
    v.extend_from_slice(b"PK\x05\x06");
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    v.extend_from_slice(&cd_size.to_le_bytes());
    v.extend_from_slice(&cd_offset.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v
}

fn build_sqlite(rng: &mut SplitMix64, pages: u32) -> Vec<u8> {
    let ps = 4096usize;
    let mut v = rng.bytes(ps * pages as usize);
    v[..100].fill(0);
    v[..16].copy_from_slice(b"SQLite format 3\0");
    v[16..18].copy_from_slice(&(ps as u16).to_be_bytes());
    v[18] = 1;
    v[19] = 1;
    v[21] = 64;
    v[22] = 32;
    v[23] = 32;
    v[24..28].copy_from_slice(&7u32.to_be_bytes());
    v[28..32].copy_from_slice(&pages.to_be_bytes());
    v[44..48].copy_from_slice(&4u32.to_be_bytes());
    v[56..60].copy_from_slice(&1u32.to_be_bytes());
    v[92..96].copy_from_slice(&7u32.to_be_bytes());
    v[100] = 0x0D;
    v
}

fn build_rtf(rng: &mut SplitMix64, paragraphs: usize) -> Vec<u8> {
    let mut v = b"{\\rtf1\\ansi{\\fonttbl{\\f0 Helvetica;}}\n\\pard ".to_vec();
    for _ in 0..paragraphs {
        v.extend_from_slice(&rng.hex_ascii(32));
        v.extend_from_slice(b" {\\b bold}\\par\n");
    }
    v.extend_from_slice(b"}\r\n");
    v
}

fn build_random_valid_payload(rng: &mut SplitMix64, kind_idx: usize) -> Vec<u8> {
    match kind_idx % 7 {
        0 => {
            let n = 1800 + rng.gen_range_usize(3000);
            build_jpeg(rng, n)
        }
        1 => {
            let n = 1600 + rng.gen_range_usize(2400);
            build_png(rng, n)
        }
        2 => {
            let n = 1200 + rng.gen_range_usize(2000);
            build_pdf(rng, n)
        }
        3 => {
            let na = 800 + rng.gen_range_usize(1500);
            let nb = 600 + rng.gen_range_usize(1200);
            let a = rng.bytes(na);
            let b = rng.bytes(nb);
            let desc = rng.gen_bool();
            build_zip(&[("alpha.txt", &a, desc), ("dir/beta.bin", &b, false)])
        }
        4 => {
            let n = 2500 + rng.gen_range_usize(3500);
            build_mp4(rng, n)
        }
        5 => {
            let pages = 1 + rng.gen_range_usize(2) as u32;
            build_sqlite(rng, pages)
        }
        _ => {
            let paras = 20 + rng.gen_range_usize(30);
            build_rtf(rng, paras)
        }
    }
}

/// Canonical hit key independent of sequential run-local `id`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HitKey {
    offset: u64,
    size: u64,
    kind: SignatureKind,
    category: FileCategory,
    extension: &'static str,
    confidence: Confidence,
    size_validated: bool,
}

impl From<CarvedFile> for HitKey {
    fn from(h: CarvedFile) -> Self {
        Self {
            offset: h.offset,
            size: h.size,
            kind: h.kind,
            category: h.category,
            extension: h.extension,
            confidence: h.confidence,
            size_validated: h.size_validated,
        }
    }
}

fn assert_strictly_ascending(hits: &[HitKey]) {
    for w in hits.windows(2) {
        assert!(
            w[0].offset < w[1].offset,
            "hits not strictly ascending: {w:?}"
        );
    }
}

// ------------------------------------------ 1. Linear Read Amplification --

/// Writes an adversarial false header into a 512-byte slot.
fn write_adversarial_header(rng: &mut SplitMix64, slot: &mut [u8], family: usize) {
    rng.fill_bytes(slot);
    match family % 10 {
        // %PDF- without %%EOF
        0 => {
            slot[..18].copy_from_slice(b"%PDF-1.7\n1 0 obj\n<");
        }
        // bzip2 false headers: mix block-magic (exercises next_magic budget) and
        // false EOS-magic (wrong combined CRC) headers across 512-byte slots.
        1 => {
            if rng.gen_range_usize(16) == 0 {
                slot[..10]
                    .copy_from_slice(&[b'B', b'Z', b'h', b'9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
            } else {
                slot[..10]
                    .copy_from_slice(&[b'B', b'Z', b'h', b'9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
                // Non-zero combined CRC on an empty stream so EOS fails validation.
                slot[10..14].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
            }
        }
        // xz header with valid CRC32 of flags, no footer
        2 => {
            let flags = [0x00u8, 0x04];
            slot[..6].copy_from_slice(b"\xFD7zXZ\0");
            slot[6..8].copy_from_slice(&flags);
            slot[8..12].copy_from_slice(&crc32(&flags).to_le_bytes());
            // Valid-looking block header size byte
            slot[12] = 0x02;
        }
        // bplist00 with no valid trailer
        3 => {
            slot[..12].copy_from_slice(b"bplist00\xD3\x01\x02\x03");
        }
        // RTF with unclosed braces
        4 => {
            slot[..20].copy_from_slice(b"{\\rtf1\\ansi{\\fonttbl");
        }
        // ZIP local header with data-descriptor flag (csize = 0) and no descriptor
        5 => {
            slot[..4].copy_from_slice(b"PK\x03\x04");
            slot[4..6].copy_from_slice(&20u16.to_le_bytes());
            slot[6..8].copy_from_slice(&0x0008u16.to_le_bytes()); // data descriptor
            slot[8..10].copy_from_slice(&8u16.to_le_bytes()); // deflate
            slot[18..26].fill(0); // csize=0, usize=0
            slot[26..28].copy_from_slice(&7u16.to_le_bytes()); // name_len
            slot[28..30].copy_from_slice(&0u16.to_le_bytes()); // extra_len
            slot[30..37].copy_from_slice(b"doc.bin");
        }
        // Crafted ZIP64 with u64::MAX compressed/uncompressed sizes
        6 => {
            slot[..4].copy_from_slice(b"PK\x03\x04");
            slot[4..6].copy_from_slice(&45u16.to_le_bytes());
            slot[6..8].copy_from_slice(&0u16.to_le_bytes());
            slot[8..10].copy_from_slice(&0u16.to_le_bytes());
            slot[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
            slot[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
            slot[26..28].copy_from_slice(&5u16.to_le_bytes());
            slot[28..30].copy_from_slice(&20u16.to_le_bytes());
            slot[30..35].copy_from_slice(b"z.bin");
            // ZIP64 extra field: id=0x0001, len=16, usize=u64::MAX, csize=u64::MAX-3
            slot[35..37].copy_from_slice(&0x0001u16.to_le_bytes());
            slot[37..39].copy_from_slice(&16u16.to_le_bytes());
            slot[39..47].copy_from_slice(&u64::MAX.to_le_bytes());
            let bad_csize = if rng.gen_bool() {
                u64::MAX
            } else {
                u64::MAX - 3
            };
            slot[47..55].copy_from_slice(&bad_csize.to_le_bytes());
        }
        // ISOBMFF ftyp followed by huge largesize mdat
        7 => {
            slot[..4].copy_from_slice(&24u32.to_be_bytes());
            slot[4..8].copy_from_slice(b"ftyp");
            slot[8..24].copy_from_slice(b"isom\0\0\x02\0isommp41");
            slot[24..28].copy_from_slice(&1u32.to_be_bytes());
            slot[28..32].copy_from_slice(b"mdat");
            slot[32..40].copy_from_slice(&(100u64 << 30).to_be_bytes());
        }
        // SQLite 3 header claiming u32::MAX pages
        8 => {
            slot[..100].fill(0);
            slot[..16].copy_from_slice(b"SQLite format 3\0");
            slot[16..18].copy_from_slice(&4096u16.to_be_bytes());
            slot[18] = 1;
            slot[19] = 1;
            slot[21] = 64;
            slot[22] = 32;
            slot[23] = 32;
            slot[24..28].copy_from_slice(&1u32.to_be_bytes());
            slot[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
            slot[44..48].copy_from_slice(&4u32.to_be_bytes());
            slot[56..60].copy_from_slice(&1u32.to_be_bytes());
            slot[92..96].copy_from_slice(&1u32.to_be_bytes());
            slot[100] = 0x0D;
        }
        // Custom rule header with missing footer
        _ => {
            slot[..5].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
        }
    }
}

#[test]
fn prop_linear_read_amplification_mixed_slabs() {
    let custom_rule = CustomRule {
        name: "AdversarialCustomMixed".into(),
        extension: "acust".into(),
        category: FileCategory::Document,
        mime_type: "application/x-adversarial".into(),
        header_hex: "DE AD BE EF 01".into(),
        header_offset: 0,
        footer_hex: Some("FE ED FA CE 99 88".into()),
        max_size: 64 << 20,
        min_size: 0,
        prefer_over_builtin: false,
    }
    .compile()
    .unwrap();

    let carver = Carver::new().with_scan_threads(1);

    for seed in 0..16u64 {
        let mut rng = SplitMix64::new(0xA301_0000 + seed);
        // 1 MiB slabs normally, 2 MiB on every 4th seed to cover 1–2 MiB range.
        let disk_len = if seed % 4 == 0 { 2 << 20 } else { 1 << 20 };
        let mut disk = vec![0u8; disk_len];
        for off in (0..disk_len).step_by(512) {
            let family = rng.gen_range_usize(10);
            write_adversarial_header(&mut rng, &mut disk[off..off + 512], family);
        }

        let counting = CountingReadAt::new(disk.as_slice());
        let chunk_size = if seed % 2 == 0 {
            256 * 1024
        } else {
            512 * 1024
        };
        let config = CarveConfig {
            block_size: 512,
            read_chunk_size: chunk_size,
            custom_rules: vec![custom_rule.clone()],
            ..CarveConfig::default()
        };

        let summary = if seed % 4 == 0 {
            carver
                .carve_stream_pipelined(&counting, &config, |_| {}, |_| {})
                .unwrap()
        } else {
            carver
                .carve_stream(&counting, &config, |_| {}, |_| {})
                .unwrap()
        };

        assert!(!summary.cancelled, "seed {seed} unexpectedly cancelled");
        let bytes_read = counting.bytes_read();
        let max_allowed = 8 * disk_len as u64;
        assert!(
            bytes_read <= max_allowed,
            "seed {seed}: read amplification exceeded 8x: read {bytes_read} bytes on {disk_len}-byte disk"
        );
    }
}

#[test]
fn prop_linear_read_amplification_single_family_slabs() {
    let custom_rule = CustomRule {
        name: "AdversarialCustomSingle".into(),
        extension: "acust".into(),
        category: FileCategory::Document,
        mime_type: "application/x-adversarial".into(),
        header_hex: "DE AD BE EF 01".into(),
        header_offset: 0,
        footer_hex: Some("FE ED FA CE 99 88".into()),
        max_size: 64 << 20,
        min_size: 0,
        prefer_over_builtin: false,
    }
    .compile()
    .unwrap();

    let carver = Carver::new().with_scan_threads(1);

    // 16 deterministic 1 MiB slabs: guarantees every one of the 10 adversarial
    // families is stress-tested in isolation so none can hide behind another
    // family draining the shared search budget first.
    for seed in 0..16u64 {
        let mut rng = SplitMix64::new(0xA301_8000 + seed);
        let family = (seed as usize) % 10;
        let disk_len = 1 << 20;
        let mut disk = vec![0u8; disk_len];
        for off in (0..disk_len).step_by(512) {
            write_adversarial_header(&mut rng, &mut disk[off..off + 512], family);
        }

        let counting = CountingReadAt::new(disk.as_slice());
        let config = CarveConfig {
            block_size: 512,
            read_chunk_size: 256 * 1024,
            custom_rules: vec![custom_rule.clone()],
            ..CarveConfig::default()
        };

        let summary = carver
            .carve_stream(&counting, &config, |_| {}, |_| {})
            .unwrap();
        assert!(
            !summary.cancelled,
            "seed {seed} family={family} unexpectedly cancelled"
        );
        let bytes_read = counting.bytes_read();
        let max_allowed = 8 * disk_len as u64;
        assert!(
            bytes_read <= max_allowed,
            "seed {seed} family={family}: read amplification exceeded 8x: read {bytes_read} bytes on {disk_len}-byte disk"
        );
    }
}

// --------------------------- 2. Chunk-Size, Multi-Thread & Slice Parity --

#[test]
fn prop_chunk_size_multithread_and_unaligned_slice_invariance() {
    let single = Carver::new().with_scan_threads(1);
    let multi = Carver::new().with_scan_threads(4);
    let chunk_sizes = [64 * 1024, 256 * 1024, 1024 * 1024];

    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA302_0000 + seed);
        // Use a > 1 MiB disk on every 4th seed so 1 MiB chunk boundaries are also straddled.
        let disk_len = if seed % 4 == 0 {
            1152 * 1024
        } else {
            384 * 1024
        };
        let mut disk = rng.bytes(disk_len);

        // Place valid payloads at randomized block-aligned offsets, explicitly
        // straddling 64 KiB, 256 KiB, and (when present) 1 MiB chunk boundaries.
        let mut placed_ranges: Vec<Range<usize>> = Vec::new();
        let boundary_anchors: &[usize] = if disk_len > 1024 * 1024 {
            &[64 * 1024 - 4096, 256 * 1024 - 4096, 1024 * 1024 - 4096]
        } else {
            &[64 * 1024 - 4096, 256 * 1024 - 4096]
        };

        for (idx, &anchor) in boundary_anchors.iter().enumerate() {
            let payload = build_random_valid_payload(&mut rng, idx + seed as usize);
            if anchor + payload.len() <= disk_len {
                disk[anchor..anchor + payload.len()].copy_from_slice(&payload);
                placed_ranges.push(anchor..anchor + payload.len().next_multiple_of(4096));
            }
        }

        // Add additional randomized payloads at non-overlapping 4 KiB-aligned offsets.
        let extra_count = 4 + rng.gen_range_usize(5);
        for i in 0..extra_count {
            let payload = build_random_valid_payload(&mut rng, i + 3 + seed as usize);
            let blocks_needed = payload.len().div_ceil(4096);
            let total_blocks = disk_len / 4096;
            for _ in 0..24 {
                let start_blk = rng.gen_range_usize(total_blocks.saturating_sub(blocks_needed));
                let start = start_blk * 4096;
                let end = start + blocks_needed * 4096;
                if placed_ranges
                    .iter()
                    .all(|r| end <= r.start || start >= r.end)
                {
                    disk[start..start + payload.len()].copy_from_slice(&payload);
                    placed_ranges.push(start..end);
                    break;
                }
            }
        }

        // Baseline: single-threaded, 256 KiB chunk, plain slice.
        let base_cfg = CarveConfig {
            block_size: 4096,
            read_chunk_size: 256 * 1024,
            ..CarveConfig::default()
        };
        let baseline: Vec<HitKey> = single
            .carve(disk.as_slice(), &base_cfg)
            .unwrap()
            .into_iter()
            .map(HitKey::from)
            .collect();
        assert!(
            baseline.len() >= boundary_anchors.len(),
            "seed {seed}: expected at least {} hits, got {}",
            boundary_anchors.len(),
            baseline.len()
        );
        assert_strictly_ascending(&baseline);

        // 1. Multi-thread & chunk-size invariance (including pipelined & observed).
        for &cs in &chunk_sizes {
            let cfg = CarveConfig {
                block_size: 4096,
                read_chunk_size: cs,
                ..CarveConfig::default()
            };
            let h_single: Vec<HitKey> = single
                .carve(disk.as_slice(), &cfg)
                .unwrap()
                .into_iter()
                .map(HitKey::from)
                .collect();
            assert_eq!(h_single, baseline, "seed {seed} single chunk={cs}");

            let h_multi: Vec<HitKey> = multi
                .carve(disk.as_slice(), &cfg)
                .unwrap()
                .into_iter()
                .map(HitKey::from)
                .collect();
            assert_eq!(h_multi, baseline, "seed {seed} multi chunk={cs}");

            let mut h_pipe = Vec::new();
            multi
                .carve_stream_pipelined(
                    disk.as_slice(),
                    &cfg,
                    |h| h_pipe.push(HitKey::from(h)),
                    |_| {},
                )
                .unwrap();
            assert_eq!(h_pipe, baseline, "seed {seed} pipelined chunk={cs}");
        }

        // 2. Unaligned SliceBlockDevice wrapper invariance.
        let unaligned_prefix = 1 + rng.gen_range_usize(4095);
        let unaligned_suffix = 1 + rng.gen_range_usize(511);
        let mut outer = rng.bytes(unaligned_prefix);
        outer.extend_from_slice(&disk);
        outer.extend_from_slice(&rng.bytes(unaligned_suffix));
        let mem = Arc::new(MemoryBlockDevice::new(outer));
        let sliced = SliceBlockDevice::new(mem, unaligned_prefix as u64, disk.len() as u64);
        let dev_src = DeviceSource(sliced);

        let slice_cfg = CarveConfig {
            block_size: 4096,
            read_chunk_size: chunk_sizes[rng.gen_range_usize(chunk_sizes.len())],
            ..CarveConfig::default()
        };
        let mut h_slice = Vec::new();
        multi
            .carve_stream_pipelined(
                &dev_src,
                &slice_cfg,
                |h| h_slice.push(HitKey::from(h)),
                |_| {},
            )
            .unwrap();
        assert_eq!(
            h_slice, baseline,
            "seed {seed} unaligned SliceBlockDevice (prefix={unaligned_prefix})"
        );
    }
}

#[test]
fn prop_unaligned_multithread_candidate_discovery_parity() {
    // Unaligned chunks >= 512 KiB cross `MIN_PARALLEL_POSITIONS` (256 KiB),
    // exercising `parallel_candidates` worker thread splitting.
    let single = Carver::new().with_scan_threads(1);
    let multi = Carver::new().with_scan_threads(4);

    for seed in 0..8u64 {
        let mut rng = SplitMix64::new(0xA302_9000 + seed);
        let disk_len = 1152 * 1024;
        let mut disk = rng.bytes(disk_len);

        // Include a zeroed TRIM region.
        disk[400 * 1024..464 * 1024].fill(0);

        // Place unaligned payloads straddling 256 KiB and 1 MiB boundaries.
        let mut ranges: Vec<Range<usize>> = Vec::new();
        ranges.push(400 * 1024..464 * 1024);
        for (i, anchor) in [
            256 * 1024 - 777,
            512 * 1024 - 133,
            1024 * 1024 - 519,
            12_345 + rng.gen_range_usize(20_000),
            600 * 1024 + rng.gen_range_usize(40_000),
        ]
        .into_iter()
        .enumerate()
        {
            let payload = build_random_valid_payload(&mut rng, i + seed as usize);
            let end = anchor + payload.len();
            if end <= disk_len && ranges.iter().all(|r| end <= r.start || anchor >= r.end) {
                disk[anchor..end].copy_from_slice(&payload);
                ranges.push(anchor..end);
            }
        }

        let skip = Arc::new(ExtentIndex::new([
            ExtentRange::new(100_000, 12_345),
            ExtentRange::new(700_000, 90_000),
        ]));

        let cfg = CarveConfig {
            block_size: 4096,
            scan_unaligned: true,
            read_chunk_size: 1024 * 1024,
            skip_extents: Some(skip),
            min_io_skip_bytes: 64 * 1024,
            ..CarveConfig::default()
        };

        let h1: Vec<HitKey> = single
            .carve(disk.as_slice(), &cfg)
            .unwrap()
            .into_iter()
            .map(HitKey::from)
            .collect();
        let h4: Vec<HitKey> = multi
            .carve(disk.as_slice(), &cfg)
            .unwrap()
            .into_iter()
            .map(HitKey::from)
            .collect();
        assert_eq!(
            h1, h4,
            "seed {seed}: unaligned 1-thread vs 4-thread mismatch"
        );
        assert_strictly_ascending(&h1);
        assert!(h1.len() >= 3, "seed {seed}: expected unaligned hits");
    }
}

// --------------------- 3. Stop/Resume & ExtentIndex Skip Equivalence --

#[test]
fn prop_extent_index_matches_brute_force() {
    for seed in 0..64u64 {
        let mut rng = SplitMix64::new(0xA303_0000 + seed);
        let domain = 4096usize;
        let count = rng.gen_range_usize(48);
        let mut raw_ranges = Vec::with_capacity(count);
        let mut covered = vec![false; domain];

        for _ in 0..count {
            let off = rng.gen_range_usize(domain);
            let len = if rng.gen_range_usize(8) == 0 {
                0
            } else {
                rng.gen_range_usize(200).min(domain - off)
            };
            raw_ranges.push(ExtentRange::new(off as u64, len as u64));
            for slot in &mut covered[off..off + len] {
                *slot = true;
            }
        }

        let idx = ExtentIndex::new(raw_ranges);

        // Coalesced ranges must be strictly disjoint and non-adjacent.
        let coalesced: Vec<ExtentRange> = idx.ranges().collect();
        for w in coalesced.windows(2) {
            assert!(w[0].end() < w[1].offset, "seed {seed}: non-coalesced {w:?}");
        }
        assert_eq!(
            idx.covered_bytes(),
            covered.iter().filter(|&&b| b).count() as u64
        );

        // Check containment on every offset in the domain.
        for (off, &exp) in covered.iter().enumerate() {
            let o = off as u64;
            assert_eq!(idx.contains(o), exp, "seed {seed} off={off}");
            let cr = idx.containing_range(o);
            assert_eq!(cr.is_some(), exp, "seed {seed} containing_range off={off}");
            if let Some((s, e)) = cr {
                assert!(s <= o && o < e);
                assert!(covered[s as usize..e as usize].iter().all(|&b| b));
                if s > 0 {
                    assert!(!covered[s as usize - 1]);
                }
                if (e as usize) < domain {
                    assert!(!covered[e as usize]);
                }
            }
        }

        // Check overlap queries against brute force.
        for _ in 0..40 {
            let o = rng.gen_range_usize(domain - 1);
            let l = (1 + rng.gen_range_usize(511)).min(domain - o);
            let brute = covered[o..o + l].iter().filter(|&&b| b).count() as u64;
            assert_eq!(idx.overlap_bytes(o as u64, l as u64), brute);
            assert_eq!(idx.overlaps(o as u64, l as u64), brute > 0);
            assert_eq!(idx.overlap_bytes(o as u64, 0), 0);
        }

        // Check `next_range_of_min_len_before` against brute force over coalesced ranges.
        for _ in 0..24 {
            let off = rng.gen_range_u64(domain as u64);
            let limit = off + rng.gen_range_u64((domain as u64 - off) + 1);
            let min_len = 1 + rng.gen_range_u64(128);
            let expected = coalesced
                .iter()
                .find(|r| r.end() > off && r.offset < limit && r.len >= min_len)
                .map(|r| (r.offset, r.end()));
            assert_eq!(
                idx.next_range_of_min_len_before(off, limit, min_len),
                expected,
                "seed {seed} off={off} limit={limit} min_len={min_len}"
            );
        }
    }
}

#[test]
fn prop_stop_resume_and_skip_extents_carve_parity() {
    let carver = Carver::new().with_scan_threads(1);
    let block = 4096u64;

    for seed in 0..40u64 {
        let mut rng = SplitMix64::new(0xA303_8000 + seed);
        let disk_len = 320 * 1024;
        let mut disk = vec![0u8; disk_len];

        // Place 6..=10 non-overlapping valid files at 4 KiB-aligned offsets.
        let mut occupied: Vec<Range<usize>> = Vec::new();
        let target_files = 6 + rng.gen_range_usize(5);
        for i in 0..target_files {
            let payload = build_random_valid_payload(&mut rng, i + seed as usize);
            let blks = payload.len().div_ceil(4096);
            let total_blks = disk_len / 4096;
            for _ in 0..32 {
                let b0 = rng.gen_range_usize(total_blks.saturating_sub(blks));
                let s = b0 * 4096;
                let e = s + blks * 4096;
                if occupied.iter().all(|r| e <= r.start || s >= r.end) {
                    disk[s..s + payload.len()].copy_from_slice(&payload);
                    occupied.push(s..e);
                    break;
                }
            }
        }

        // Random skip_extents mixing small (RAM cursor-skipped) and large (I/O-skipped) intervals.
        let n_skip = 3 + rng.gen_range_usize(6);
        let mut skip_ranges = Vec::with_capacity(n_skip);
        for i in 0..n_skip {
            let off = rng.gen_range_usize(disk_len) as u64;
            let len = if i % 2 == 0 {
                // Small interval (< min_io_skip_bytes = 16 KiB) -> ExtentCursor path
                1 + rng.gen_range_u64(12 * 1024)
            } else {
                // Large interval (>= 16 KiB) -> I/O seek skip path
                16 * 1024 + rng.gen_range_u64(32 * 1024)
            };
            let len = len.min(disk_len as u64 - off);
            skip_ranges.push(ExtentRange::new(off, len));
        }
        let skip_index = Arc::new(ExtentIndex::new(skip_ranges));

        // 1. With skip_carved_regions=false, skip_extents must exactly match brute-force
        //    containment filtering on an unskipped scan.
        let no_skip_cfg = CarveConfig {
            block_size: block,
            skip_carved_regions: false,
            read_chunk_size: 64 * 1024,
            ..CarveConfig::default()
        };
        let brute_filtered: Vec<HitKey> = carver
            .carve(disk.as_slice(), &no_skip_cfg)
            .unwrap()
            .into_iter()
            .filter(|h| !skip_index.contains(h.offset))
            .map(HitKey::from)
            .collect();

        let with_skip_no_jump_cfg = CarveConfig {
            skip_extents: Some(Arc::clone(&skip_index)),
            min_io_skip_bytes: 16 * 1024,
            ..no_skip_cfg
        };
        let cursor_skipped: Vec<HitKey> = carver
            .carve(disk.as_slice(), &with_skip_no_jump_cfg)
            .unwrap()
            .into_iter()
            .map(HitKey::from)
            .collect();
        assert_eq!(
            cursor_skipped, brute_filtered,
            "seed {seed}: skip_extents cursor diverged from brute-force containment"
        );

        // 2. Single-pass vs multi-stage stop/resume crash-parity (with skip_carved_regions=true
        //    and skip_extents active).
        let full_cfg = CarveConfig {
            block_size: block,
            skip_carved_regions: true,
            read_chunk_size: 64 * 1024,
            skip_extents: Some(Arc::clone(&skip_index)),
            min_io_skip_bytes: 16 * 1024,
            ..CarveConfig::default()
        };
        let single_pass: Vec<HitKey> = carver
            .carve(disk.as_slice(), &full_cfg)
            .unwrap()
            .into_iter()
            .map(HitKey::from)
            .collect();
        for h in &single_pass {
            assert!(
                !skip_index.contains(h.offset),
                "seed {seed}: hit at {} landed inside skipped interval",
                h.offset
            );
        }

        // Simulate crashes/stops inside `on_hit` every 1..=3 hits and resume from the
        // exact post-hit offset until completion.
        let mut resumed_hits: Vec<HitKey> = Vec::new();
        let mut resume_offset = 0u64;
        let mut stages = 0usize;
        while resume_offset < disk_len as u64 {
            stages += 1;
            assert!(stages <= 64, "seed {seed}: stop/resume failed to terminate");
            let stop_after = 1 + rng.gen_range_usize(3);
            let stage_cfg = CarveConfig {
                start_offset: resume_offset,
                stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                ..full_cfg.clone()
            };
            let mut stage_hits: Vec<HitKey> = Vec::new();
            let summary = carver
                .carve_stream(
                    disk.as_slice(),
                    &stage_cfg,
                    |h| {
                        stage_hits.push(HitKey::from(h));
                        if stage_hits.len() >= stop_after {
                            stage_cfg.request_stop();
                        }
                    },
                    |_| {},
                )
                .unwrap();
            let last_hit = stage_hits.last().cloned();
            resumed_hits.extend(stage_hits);
            if !summary.cancelled {
                break;
            }
            let last = last_hit.expect("stop was triggered inside on_hit");
            resume_offset = if last.size_validated && last.kind != SignatureKind::Custom {
                last.offset
                    .saturating_add(last.size)
                    .checked_next_multiple_of(block)
                    .unwrap_or(u64::MAX)
            } else {
                last.offset.saturating_add(block)
            };
        }
        assert_eq!(
            resumed_hits, single_pass,
            "seed {seed}: multi-stage callback stop/resume diverged from single pass"
        );

        // 3. Also test deterministic range-cut resume across random cut offsets
        //    outside occupied files (like checkpointed block-range recovery).
        let mut cuts: Vec<u64> = (0..3)
            .filter_map(|_| {
                let c = (1 + rng.gen_range_usize((disk_len / 4096) - 1)) * 4096;
                occupied
                    .iter()
                    .all(|r| c <= r.start || c >= r.end)
                    .then_some(c as u64)
            })
            .collect();
        cuts.sort_unstable();
        cuts.dedup();
        let mut bounds = vec![0u64];
        bounds.extend(cuts);
        bounds.push(disk_len as u64);

        let mut partitioned_hits: Vec<HitKey> = Vec::new();
        for w in bounds.windows(2) {
            let part_cfg = CarveConfig {
                start_offset: w[0],
                end_offset: Some(w[1]),
                ..full_cfg.clone()
            };
            partitioned_hits.extend(
                carver
                    .carve(disk.as_slice(), &part_cfg)
                    .unwrap()
                    .into_iter()
                    .map(HitKey::from),
            );
        }
        assert_eq!(
            partitioned_hits, single_pass,
            "seed {seed}: range-partitioned resume diverged from single pass"
        );
    }
}

// --------------------- 4. Custom Rules & Zero-Block Skipping --

#[test]
fn prop_custom_rules_and_zero_block_skipping() {
    let carver = Carver::new().with_scan_threads(1);

    for seed in 0..48u64 {
        let mut rng = SplitMix64::new(0xA304_0000 + seed);

        // Build a custom rule with a non-zero concrete byte in 0..8, so it CANNOT match [0u8; 8].
        let hdr_off = rng.gen_range_u64(5); // 0..=4
        let magic_b0 = 1 + rng.gen_range_usize(254) as u8;
        let magic_b2 = 1 + rng.gen_range_usize(254) as u8;
        let footer_bytes = [
            0xE0 | (rng.next_u32() as u8 & 0x0F),
            0x5A,
            0xA5,
            0x11 + (seed as u8 % 50),
        ];
        let use_footer = rng.gen_bool();
        let prefer = rng.gen_bool();

        let rule = CustomRule {
            name: format!("PropRule_{seed}"),
            extension: "prop".into(),
            category: FileCategory::Document,
            mime_type: "application/x-prop".into(),
            header_hex: format!("{magic_b0:02X} ?? {magic_b2:02X} 7E"),
            header_offset: hdr_off,
            footer_hex: use_footer.then(|| {
                format!(
                    "{:02X} {:02X} {:02X} {:02X}",
                    footer_bytes[0], footer_bytes[1], footer_bytes[2], footer_bytes[3]
                )
            }),
            max_size: 128 * 1024,
            min_size: 16,
            prefer_over_builtin: prefer,
        }
        .compile()
        .unwrap();

        // 1. Pure zero-filled slab: zero-block skipping stays intact -> 0 hits, exactly 1x read.
        let zero_disk = vec![0u8; 256 * 1024];
        let counting_zero = CountingReadAt::new(zero_disk.as_slice());
        let cfg_zero = CarveConfig {
            block_size: 4096,
            read_chunk_size: 64 * 1024,
            custom_rules: vec![rule.clone()],
            ..CarveConfig::default()
        };
        let zero_hits = carver.carve(&counting_zero, &cfg_zero).unwrap();
        assert!(
            zero_hits.is_empty(),
            "seed {seed}: zero slab had false hits"
        );
        assert_eq!(
            counting_zero.bytes_read(),
            zero_disk.len() as u64,
            "seed {seed}: zero-block skipping lost (extra device reads on zero slab)"
        );

        // 2. Custom-rule hit enclosing a built-in payload must NEVER mask the built-in hit.
        let mut disk = vec![0u8; 256 * 1024];
        let custom_at = (2 + rng.gen_range_usize(4)) * 4096;
        let h_start = custom_at + hdr_off as usize;
        disk[h_start] = magic_b0;
        disk[h_start + 1] = 0x42;
        disk[h_start + 2] = magic_b2;
        disk[h_start + 3] = 0x7E;

        // Place a valid built-in payload strictly inside the custom rule's span.
        let builtin_at = custom_at + (2 + rng.gen_range_usize(4)) * 4096;
        let builtin_payload = build_random_valid_payload(&mut rng, seed as usize);
        disk[builtin_at..builtin_at + builtin_payload.len()].copy_from_slice(&builtin_payload);

        let footer_at = (builtin_at + builtin_payload.len()).next_multiple_of(4096) + 512;
        if use_footer {
            disk[footer_at..footer_at + 4].copy_from_slice(&footer_bytes);
        }

        let cfg = CarveConfig {
            block_size: 4096,
            skip_carved_regions: true,
            read_chunk_size: 64 * 1024,
            custom_rules: vec![rule],
            ..CarveConfig::default()
        };
        let hits = carver.carve(disk.as_slice(), &cfg).unwrap();

        let custom_hit = hits
            .iter()
            .find(|h| h.offset == custom_at as u64 && h.kind == SignatureKind::Custom)
            .unwrap_or_else(|| panic!("seed {seed}: missing custom hit at {custom_at}"));
        if use_footer {
            assert!(custom_hit.size_validated);
            assert_eq!(
                custom_hit.size,
                (footer_at + 4 - custom_at) as u64,
                "seed {seed}: custom footer size mismatch"
            );
        } else {
            assert!(!custom_hit.size_validated);
            assert_eq!(custom_hit.size, 128 * 1024);
        }

        let builtin_hit = hits
            .iter()
            .find(|h| h.offset == builtin_at as u64 && h.kind != SignatureKind::Custom)
            .unwrap_or_else(|| {
                panic!(
                    "seed {seed}: custom hit at {custom_at} (size {}) masked embedded built-in at {builtin_at}! hits={hits:?}",
                    custom_hit.size
                )
            });
        assert_eq!(
            builtin_hit.size,
            builtin_payload.len() as u64,
            "seed {seed}: embedded built-in size mismatch"
        );
    }

    // 3. Same-offset priority: `prefer_over_builtin: false` yields to built-in PNG,
    //    while `prefer_over_builtin: true` wins at that offset yet still finds a later built-in.
    let mut rng = SplitMix64::new(0xA304_CAFE);
    let mut disk = vec![0u8; 64 * 1024];
    let png = build_png(&mut rng, 1500);
    let pdf = build_pdf(&mut rng, 1000);
    disk[4096..4096 + png.len()].copy_from_slice(&png);
    disk[16384..16384 + pdf.len()].copy_from_slice(&pdf);

    for prefer in [false, true] {
        let png_shadow = CustomRule {
            name: "PngShadow".into(),
            extension: "shdw".into(),
            category: FileCategory::Document,
            mime_type: "application/x-shadow".into(),
            header_hex: "89 50 4E 47".into(),
            header_offset: 0,
            footer_hex: None,
            max_size: 32 * 1024,
            min_size: 0,
            prefer_over_builtin: prefer,
        }
        .compile()
        .unwrap();
        let cfg = CarveConfig {
            block_size: 4096,
            custom_rules: vec![png_shadow],
            ..CarveConfig::default()
        };
        let hits = carver.carve(disk.as_slice(), &cfg).unwrap();
        let at_4096 = hits.iter().find(|h| h.offset == 4096).unwrap();
        if prefer {
            assert_eq!(at_4096.kind, SignatureKind::Custom);
            assert_eq!(at_4096.extension, "shdw");
        } else {
            assert_eq!(at_4096.kind, SignatureKind::Png);
        }
        let at_16384 = hits.iter().find(|h| h.offset == 16384).unwrap();
        assert_eq!(at_16384.kind, SignatureKind::Pdf);
    }
}

// ------------- 5. Raw Search & Pipelined Fatal Error Propagation --

fn encode_utf16(s: &str, le: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
    }
    out
}

fn brute_find_all(hay: &[u8], needles: &[Vec<u8>], allow_overlapping: bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let plen = needles[0].len();
    let mut i = 0;
    while i + plen <= hay.len() {
        if needles.iter().any(|n| &hay[i..i + plen] == n.as_slice()) {
            out.push((i, plen));
            i += if allow_overlapping { 1 } else { plen };
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn prop_raw_search_accuracy_no_syscall_amplification_and_bad_sectors() {
    for seed in 0..48u64 {
        let mut rng = SplitMix64::new(0xA305_0000 + seed);
        let len = 64 * 1024 + rng.gen_range_usize(64 * 1024);
        // Fill with low-entropy bytes outside ASCII letters/needle space, then inject many needles.
        let mut buf: Vec<u8> = (0..len)
            .map(|_| 0x80 + (rng.next_u64() % 0x40) as u8)
            .collect();

        let chunk_size = [4096usize, 8192, 16384][rng.gen_range_usize(3)];
        let context_bytes = rng.gen_range_usize(97);
        let allow_overlapping = rng.gen_bool();

        let (query, variants): (SearchQuery, Vec<Vec<u8>>) = match seed % 4 {
            0 => (
                SearchQuery::Utf8 {
                    text: "AbA".into(),
                    case_insensitive: true,
                },
                vec![
                    b"aba".to_vec(),
                    b"abA".to_vec(),
                    b"aBa".to_vec(),
                    b"aBA".to_vec(),
                    b"Aba".to_vec(),
                    b"AbA".to_vec(),
                    b"ABa".to_vec(),
                    b"ABA".to_vec(),
                ],
            ),
            1 => (
                SearchQuery::Utf16Le {
                    text: "kEy".into(),
                    case_insensitive: true,
                },
                vec![
                    encode_utf16("key", true),
                    encode_utf16("KEY", true),
                    encode_utf16("KeY", true),
                ],
            ),
            2 => (
                SearchQuery::Utf16Be {
                    text: "Z9x".into(),
                    case_insensitive: false,
                },
                vec![encode_utf16("Z9x", false)],
            ),
            _ => {
                let pat = vec![0xDE, 0xAD, 0xDE];
                (SearchQuery::HexBytes(pat.clone()), vec![pat])
            }
        };

        let plen = variants[0].len();
        // Inject hits straddling chunk boundaries + dense interior hits (including overlaps).
        for boundary in (chunk_size..len.saturating_sub(plen)).step_by(chunk_size) {
            let at = boundary - 1;
            let v = &variants[rng.gen_range_usize(variants.len())];
            buf[at..at + plen].copy_from_slice(v);
        }
        let n_inject = 80 + rng.gen_range_usize(80);
        for _ in 0..n_inject {
            let at = rng.gen_range_usize(len - plen);
            let v = &variants[rng.gen_range_usize(variants.len())];
            buf[at..at + plen].copy_from_slice(v);
        }

        let expected = brute_find_all(&buf, &variants, allow_overlapping);
        assert!(expected.len() >= 40, "seed {seed}: too few hits");

        let counting = CountingReadAt::new(buf.as_slice());
        let opts = SearchOptions {
            chunk_size,
            context_bytes,
            max_hits: 100_000,
            allow_overlapping,
            ..SearchOptions::default()
        };
        let mut hits = Vec::new();
        let summary = search_raw(&counting, &query, &opts, |h| hits.push(h)).unwrap();
        assert_eq!(summary.hits as usize, expected.len(), "seed {seed}");
        assert_eq!(summary.unreadable_bytes, 0);
        assert!(!summary.cancelled && !summary.hit_limit_reached);

        for (hit, &(exp_off, exp_len)) in hits.iter().zip(&expected) {
            assert_eq!(hit.offset, exp_off as u64, "seed {seed}");
            assert_eq!(hit.length, exp_len, "seed {seed}");
            let exp_ctx_start = exp_off.saturating_sub(context_bytes);
            let exp_ctx_end = (exp_off + exp_len + context_bytes).min(len);
            assert_eq!(hit.context_offset, exp_ctx_start as u64, "seed {seed}");
            assert_eq!(
                hit.context.as_slice(),
                &buf[exp_ctx_start..exp_ctx_end],
                "seed {seed} context mismatch at {exp_off}"
            );
            assert_eq!(
                hit.matched(),
                &buf[exp_off..exp_off + exp_len],
                "seed {seed} matched() mismatch at {exp_off}"
            );
        }

        // Context must come from the resident chunk + prev_tail: no per-hit read syscalls!
        let max_chunks = len.div_ceil(chunk_size) as u64;
        assert!(
            counting.read_calls() <= max_chunks + 2,
            "seed {seed}: per-hit read amplification: {} reads for {} hits across {} chunks",
            counting.read_calls(),
            hits.len(),
            max_chunks
        );
    }

    // Bad-sector binary subdivision in both `search_raw` and `Carver::carve_stream`.
    let carver = Carver::new().with_scan_threads(1);
    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA305_9000 + seed);
        let len = 256 * 1024usize;
        let mut buf = vec![0xAAu8; len];
        let needle = b"FINDME_77";

        // Pick 1..=2 distinct bad 4 KiB sectors in the middle of the disk.
        let bad_blk_1 = 4 + rng.gen_range_usize(24);
        let bad_blk_2 = 36 + rng.gen_range_usize(24);
        let mut bad_ranges = Vec::new();
        bad_ranges.push((bad_blk_1 * 4096) as u64..((bad_blk_1 + 1) * 4096) as u64);
        if !rng.gen_bool() {
            bad_ranges.push((bad_blk_2 * 4096) as u64..((bad_blk_2 + 1) * 4096) as u64);
        }

        // Place needles in healthy sectors (before, between, and after bad sectors).
        let healthy_positions = [512usize, 30 * 4096 + 100, 62 * 4096 + 200];
        for &p in &healthy_positions {
            buf[p..p + needle.len()].copy_from_slice(needle);
        }

        let faulty = FaultyReadAt::non_fatal(&buf, bad_ranges.clone());
        let counting = CountingReadAt::new(faulty);
        let opts = SearchOptions {
            chunk_size: len, // single 256 KiB chunk -> 64 sectors of 4 KiB
            context_bytes: 16,
            ..SearchOptions::default()
        };
        let mut found_offs = Vec::new();
        let summary = search_raw(
            &counting,
            &SearchQuery::HexBytes(needle.to_vec()),
            &opts,
            |h| found_offs.push(h.offset),
        )
        .unwrap();

        assert_eq!(
            found_offs,
            healthy_positions
                .iter()
                .map(|&p| p as u64)
                .collect::<Vec<_>>(),
            "seed {seed}: missed healthy hits around bad sectors"
        );
        assert_eq!(
            summary.unreadable_bytes,
            (bad_ranges.len() * 4096) as u64,
            "seed {seed}: unreadable_bytes mismatch"
        );
        // Binary subdivision over 64 sectors with <= 2 bad sectors takes at most ~25 reads,
        // strictly less than 64 linear sector reads.
        assert!(
            counting.read_calls() <= 32,
            "seed {seed}: expected logarithmic binary subdivision, got {} reads",
            counting.read_calls()
        );

        // Also verify `Carver::carve_stream` subdivides a localized bad sector cleanly.
        let mut carve_disk = vec![0u8; 128 * 1024];
        let png = build_png(&mut rng, 1400);
        let pdf = build_pdf(&mut rng, 1000);
        carve_disk[4096..4096 + png.len()].copy_from_slice(&png);
        carve_disk[24 * 4096..24 * 4096 + pdf.len()].copy_from_slice(&pdf);
        let bad_mid = (12 * 4096) as u64..(13 * 4096) as u64;
        let carve_faulty = FaultyReadAt::non_fatal(&carve_disk, vec![bad_mid]);
        let carve_counting = CountingReadAt::new(carve_faulty);
        let carve_cfg = CarveConfig {
            block_size: 4096,
            read_chunk_size: 128 * 1024,
            enabled_categories: CategorySet::default(),
            ..CarveConfig::default()
        };
        let mut carved = Vec::new();
        let c_sum = carver
            .carve_stream(&carve_counting, &carve_cfg, |h| carved.push(h), |_| {})
            .unwrap();
        assert_eq!(c_sum.unreadable_bytes, 4096, "seed {seed}");
        assert!(
            carved
                .iter()
                .any(|h| h.offset == 4096 && h.kind == SignatureKind::Png)
        );
        assert!(
            carved
                .iter()
                .any(|h| h.offset == 24 * 4096 && h.kind == SignatureKind::Pdf)
        );
        assert!(
            carve_counting.read_calls() <= 16,
            "seed {seed}: carver bad-sector subdivision took {} reads",
            carve_counting.read_calls()
        );
    }
}

#[test]
fn prop_pipelined_fatal_enxio_propagation() {
    let carver = Carver::new().with_scan_threads(1);

    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA306_0000 + seed);
        let chunk = if seed % 2 == 0 { 64 * 1024 } else { 128 * 1024 };
        let disk_len = chunk * 8;
        let mut disk = vec![0u8; disk_len];

        // Case A: A large validated ZIP starting in chunk 0 spans across chunk 1 and chunk 2,
        // so `skip_carved_regions` jumps past the prefetched chunk 1. Chunk 1 fails with ENXIO.
        // Note: validating the ZIP in chunk 0 reads chunk 1 via validator `Src` if it falls in
        // chunk 1 — wait: a ZIP stored member only reads the local header (30 bytes in chunk 0)
        // and jumps directly to the central directory past chunk 1! So chunk 1's interior is ONLY
        // touched by the background prefetch thread!
        let start_off = rng.gen_range_usize(4) * 4096;
        let payload_len = chunk * 2 + 16 * 1024 + rng.gen_range_usize(16 * 1024);
        let big_body = rng.bytes(payload_len);
        let zip = build_zip(&[("span.bin", &big_body, false)]);
        disk[start_off..start_off + zip.len()].copy_from_slice(&zip);

        // Inject ENXIO strictly inside chunk 1 (which is prefetched, skipped by the ZIP, and NOT
        // touched by the ZIP's local-header or central-directory reads).
        let bad_chunk1 = chunk as u64..(chunk as u64 + 4096);
        let dev = FaultyReadAt::fatal_enxio(&disk, vec![bad_chunk1]);
        let cfg = CarveConfig {
            block_size: 4096,
            read_chunk_size: chunk,
            skip_carved_regions: true,
            ..CarveConfig::default()
        };

        let mut hits = Vec::new();
        let err = carver
            .carve_stream_pipelined(&dev, &cfg, |h| hits.push(h.offset), |_| {})
            .expect_err("pipelined carve must propagate ENXIO from skipped prefetched chunk");
        assert!(
            is_expected_enxio(&err),
            "seed {seed}: expected ENXIO, got {err:?}"
        );
        assert_eq!(
            hits,
            vec![start_off as u64],
            "seed {seed}: chunk-0 hit should have been delivered before ENXIO abort"
        );

        // Case B: ENXIO on an unskipped chunk in `carve_stream_observed_pipelined`.
        let bad_chunk3 = (3 * chunk) as u64..((3 * chunk) as u64 + 4096);
        let dev2 = FaultyReadAt::fatal_enxio(&disk, vec![bad_chunk3]);
        let mut observed_chunks = 0usize;
        let err2 = carver
            .carve_stream_observed_pipelined(
                &dev2,
                &cfg,
                |_| {},
                |_| {},
                |_, _| observed_chunks += 1,
            )
            .expect_err("observed pipelined carve must propagate ENXIO");
        assert!(
            is_expected_enxio(&err2),
            "seed {seed}: observed expected ENXIO, got {err2:?}"
        );
        assert!(
            observed_chunks >= 1,
            "seed {seed}: expected chunk 0 observed"
        );
    }
}
