//! Synthetic, structurally valid payload builders for carving tests.
//!
//! CRCs are implemented bitwise here, independently of the crate's table
//! driven versions, so the tests cross-check them.

#![allow(dead_code)]

mod formats;
#[allow(unused_imports)]
pub use formats::*;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    pub fn hex(&mut self, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| b"0123456789abcdef"[self.below(16) as usize])
            .collect()
    }
}

// ---------------------------------------------------------------- CRCs

pub fn crc32(data: &[u8]) -> u32 {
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

pub fn ogg_crc(data: &[u8]) -> u32 {
    let mut c = 0u32;
    for &b in data {
        c ^= u32::from(b) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
        }
    }
    c
}

pub fn crc8(data: &[u8]) -> u8 {
    let mut c = 0u8;
    for &b in data {
        c ^= b;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ 0x07
            } else {
                c << 1
            };
        }
    }
    c
}

pub fn crc16(data: &[u8]) -> u16 {
    let mut c = 0u16;
    for &b in data {
        c ^= u16::from(b) << 8;
        for _ in 0..8 {
            c = if c & 0x8000 != 0 {
                (c << 1) ^ 0x8005
            } else {
                c << 1
            };
        }
    }
    c
}

// ---------------------------------------------------------------- JPEG

fn jpeg_segment(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

fn jpeg_entropy(rng: &mut Rng, out: &mut Vec<u8>, len: usize) {
    for i in 0..len {
        let b = rng.next_u64() as u8;
        out.push(b);
        if b == 0xFF {
            out.push(0x00);
        }
        if i > 0 && i % 997 == 0 {
            out.extend_from_slice(&[0xFF, 0xD0 + ((i / 997) % 8) as u8]);
        }
    }
}

fn jpeg_tables(rng: &mut Rng, out: &mut Vec<u8>, w: u16, h: u16) {
    let mut dqt = vec![0x00];
    dqt.extend((0..64).map(|_| 1 + rng.below(50) as u8));
    jpeg_segment(out, 0xDB, &dqt);
    let mut sof = vec![8];
    sof.extend_from_slice(&h.to_be_bytes());
    sof.extend_from_slice(&w.to_be_bytes());
    sof.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    jpeg_segment(out, 0xC0, &sof);
    jpeg_dht(out);
}

fn jpeg_dht(out: &mut Vec<u8>) {
    let mut dht = vec![0x00];
    let counts = [0u8, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    dht.extend_from_slice(&counts);
    dht.extend(0..12u8);
    jpeg_segment(out, 0xC4, &dht);
}

fn jpeg_sos(out: &mut Vec<u8>) {
    jpeg_segment(out, 0xDA, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
}

/// A small complete JPEG, used as an EXIF thumbnail.
pub fn mini_jpeg(rng: &mut Rng) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    jpeg_tables(rng, &mut v, 160, 120);
    jpeg_sos(&mut v);
    jpeg_entropy(rng, &mut v, 1500);
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

/// JPEG with JFIF APP0, an EXIF APP1 that embeds a complete thumbnail JPEG
/// (with its own `FF D9`), and two scans (progressive-style).
pub fn jpeg(rng: &mut Rng) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    jpeg_segment(&mut v, 0xE0, b"JFIF\0\x01\x01\x00\x00\x48\x00\x48\x00\x00");
    let mut exif = b"Exif\0\0MM\0*\0\0\0\x08".to_vec();
    exif.extend(rng.bytes(40));
    exif.extend(mini_jpeg(rng));
    exif.extend(rng.bytes(24));
    jpeg_segment(&mut v, 0xE1, &exif);
    jpeg_tables(rng, &mut v, 1024, 768);
    jpeg_sos(&mut v);
    jpeg_entropy(rng, &mut v, 30_000);
    jpeg_dht(&mut v);
    jpeg_sos(&mut v);
    jpeg_entropy(rng, &mut v, 20_000);
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

// ---------------------------------------------------------------- PNG

fn png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(typ);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

pub fn png(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&64u32.to_be_bytes());
    ihdr.extend_from_slice(&48u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut v, b"IHDR", &ihdr);
    png_chunk(&mut v, b"tEXt", b"Comment\0synthetic test image");
    for _ in 0..3 {
        png_chunk(&mut v, b"IDAT", &rng.bytes(3000));
    }
    png_chunk(&mut v, b"IEND", &[]);
    v
}

// ---------------------------------------------------------------- GIF

fn gif_sub_blocks(rng: &mut Rng, out: &mut Vec<u8>, total: usize) {
    let mut left = total;
    while left > 0 {
        let n = left.min(255);
        out.push(n as u8);
        out.extend(rng.bytes(n));
        left -= n;
    }
    out.push(0);
}

pub fn gif(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"GIF89a".to_vec();
    v.extend_from_slice(&32u16.to_le_bytes());
    v.extend_from_slice(&32u16.to_le_bytes());
    v.extend_from_slice(&[0x81, 0, 0]);
    v.extend(rng.bytes(12)); // global color table, 4 entries
    v.extend_from_slice(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00");
    for _ in 0..3 {
        v.extend_from_slice(&[0x21, 0xF9, 0x04, 0x04, 0x0A, 0x00, 0x00, 0x00]);
        v.extend_from_slice(&[0x2C, 0, 0, 0, 0, 32, 0, 32, 0, 0x00, 0x02]);
        gif_sub_blocks(rng, &mut v, 1200);
    }
    v.extend_from_slice(&[0x21, 0xFE]);
    gif_sub_blocks(rng, &mut v, 40);
    v.push(0x3B);
    v
}

// ---------------------------------------------------------------- RIFF

fn riff_chunk(out: &mut Vec<u8>, id: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(id);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
}

fn riff(form: &[u8; 4], body: Vec<u8>) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
    v.extend_from_slice(form);
    v.extend(body);
    v
}

pub fn webp(rng: &mut Rng) -> Vec<u8> {
    let mut vp8 = vec![0x10, 0x02, 0x00, 0x9D, 0x01, 0x2A];
    vp8.extend_from_slice(&320u16.to_le_bytes());
    vp8.extend_from_slice(&200u16.to_le_bytes());
    vp8.extend(rng.bytes(4991)); // odd -> padded
    let mut body = Vec::new();
    riff_chunk(&mut body, b"VP8 ", &vp8);
    riff(b"WEBP", body)
}

pub fn wav(rng: &mut Rng) -> Vec<u8> {
    let mut body = Vec::new();
    let mut fmt = Vec::new();
    fmt.extend_from_slice(&1u16.to_le_bytes());
    fmt.extend_from_slice(&2u16.to_le_bytes());
    fmt.extend_from_slice(&44100u32.to_le_bytes());
    fmt.extend_from_slice(&(44100u32 * 4).to_le_bytes());
    fmt.extend_from_slice(&4u16.to_le_bytes());
    fmt.extend_from_slice(&16u16.to_le_bytes());
    riff_chunk(&mut body, b"fmt ", &fmt);
    riff_chunk(&mut body, b"LIST", b"INFOISFT\x05\x00\x00\x00test\x00");
    riff_chunk(&mut body, b"data", &rng.bytes(20_001));
    riff(b"WAVE", body)
}

pub fn avi(rng: &mut Rng) -> Vec<u8> {
    let mut hdrl = b"hdrl".to_vec();
    riff_chunk(&mut hdrl, b"avih", &rng.bytes(56));
    let mut movi = b"movi".to_vec();
    for i in 0..10 {
        riff_chunk(&mut movi, b"00dc", &rng.bytes(1000 + i * 37));
    }
    let mut body = Vec::new();
    riff_chunk(&mut body, b"LIST", &hdrl);
    riff_chunk(&mut body, b"LIST", &movi);
    riff_chunk(&mut body, b"idx1", &rng.bytes(160));
    riff(b"AVI ", body)
}

// ---------------------------------------------------------------- BMP / TIFF

pub fn bmp(rng: &mut Rng) -> Vec<u8> {
    let (w, h) = (33u32, 20u32);
    let stride = (w * 24).div_ceil(32) * 4;
    let pixels = stride * h;
    let size = 54 + pixels;
    let mut v = b"BM".to_vec();
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&54u32.to_le_bytes());
    v.extend_from_slice(&40u32.to_le_bytes());
    v.extend_from_slice(&w.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&24u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&pixels.to_le_bytes());
    v.extend_from_slice(&[0; 16]);
    v.extend(rng.bytes(pixels as usize));
    v
}

/// Little-endian TIFF with two out-of-line strips, optionally with a Make tag.
pub fn tiff(rng: &mut Rng, make: Option<&str>) -> Vec<u8> {
    let entries: u32 = if make.is_some() { 10 } else { 9 };
    let ifd_end = 8 + 2 + 12 * entries + 4;
    let offs_at = ifd_end;
    let cnts_at = offs_at + 8;
    let make_at = cnts_at + 8;
    let make_bytes: Vec<u8> = make
        .map(|m| {
            let mut b = m.as_bytes().to_vec();
            b.push(0);
            b
        })
        .unwrap_or_default();
    let strip0 = make_at + make_bytes.len() as u32;
    let strip1 = strip0 + 128;

    let mut v = b"II*\0".to_vec();
    v.extend_from_slice(&8u32.to_le_bytes());
    v.extend_from_slice(&(entries as u16).to_le_bytes());
    let mut entry = |tag: u16, typ: u16, count: u32, value: u32| {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&typ.to_le_bytes());
        v.extend_from_slice(&count.to_le_bytes());
        v.extend_from_slice(&value.to_le_bytes());
    };
    entry(256, 3, 1, 16);
    entry(257, 3, 1, 16);
    entry(258, 3, 1, 8);
    entry(259, 3, 1, 1);
    entry(262, 3, 1, 1);
    if !make_bytes.is_empty() {
        entry(271, 2, make_bytes.len() as u32, make_at);
    }
    entry(273, 4, 2, offs_at);
    entry(277, 3, 1, 1);
    entry(278, 3, 1, 8);
    entry(279, 4, 2, cnts_at);
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&strip0.to_le_bytes());
    v.extend_from_slice(&strip1.to_le_bytes());
    v.extend_from_slice(&128u32.to_le_bytes());
    v.extend_from_slice(&128u32.to_le_bytes());
    v.extend_from_slice(&make_bytes);
    assert_eq!(v.len() as u32, strip0);
    v.extend(rng.bytes(256));
    v
}

// ---------------------------------------------------------------- ISOBMFF

pub fn boxed(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

pub fn ftyp(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
    let mut p = major.to_vec();
    p.extend_from_slice(&0x200u32.to_be_bytes());
    for c in compatible {
        p.extend_from_slice(*c);
    }
    boxed(b"ftyp", &p)
}

fn hdlr(handler: &[u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p.extend_from_slice(handler);
    p.extend_from_slice(&[0u8; 13]);
    boxed(b"hdlr", &p)
}

pub fn moov(rng: &mut Rng, handlers: &[&[u8; 4]]) -> Vec<u8> {
    let mut p = boxed(b"mvhd", &rng.bytes(100));
    for h in handlers {
        let mut mdia = boxed(b"mdhd", &rng.bytes(24));
        mdia.extend(hdlr(h));
        mdia.extend(boxed(b"minf", &rng.bytes(200)));
        let mut trak = boxed(b"tkhd", &rng.bytes(84));
        trak.extend(boxed(b"mdia", &mdia));
        p.extend(boxed(b"trak", &trak));
    }
    boxed(b"moov", &p)
}

pub fn mp4(rng: &mut Rng, major: &[u8; 4], handlers: &[&[u8; 4]]) -> Vec<u8> {
    let mut v = ftyp(major, &[b"isom", b"iso2", b"mp41"]);
    v.extend(boxed(b"free", &[]));
    v.extend(boxed(b"mdat", &rng.bytes(50_000)));
    v.extend(moov(rng, handlers));
    v
}

/// MP4 whose `mdat` uses a 64-bit `largesize` header.
pub fn mp4_largesize(rng: &mut Rng) -> Vec<u8> {
    let mut v = ftyp(b"mp42", &[b"isom", b"mp42"]);
    let data = rng.bytes(30_000);
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(b"mdat");
    v.extend_from_slice(&((data.len() + 16) as u64).to_be_bytes());
    v.extend(data);
    v.extend(moov(rng, &[b"vide", b"soun"]));
    v
}

pub fn mov(rng: &mut Rng, with_ftyp: bool) -> Vec<u8> {
    let mut v = if with_ftyp {
        ftyp(b"qt  ", &[b"qt  "])
    } else {
        Vec::new()
    };
    v.extend(boxed(b"wide", &[]));
    v.extend(boxed(b"mdat", &rng.bytes(40_000)));
    v.extend(moov(rng, &[b"vide"]));
    v
}

pub fn heic(rng: &mut Rng, major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
    let mut v = ftyp(major, compatible);
    let mut meta = vec![0u8; 4];
    meta.extend(hdlr(b"pict"));
    meta.extend(boxed(b"pitm", &[0, 0, 0, 0, 0, 1]));
    meta.extend(boxed(b"iinf", &rng.bytes(60)));
    meta.extend(boxed(b"iloc", &rng.bytes(40)));
    v.extend(boxed(b"meta", &meta));
    v.extend(boxed(b"mdat", &rng.bytes(25_000)));
    v
}

// ---------------------------------------------------------------- Matroska

fn ebml(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    v.push(0x01);
    v.extend_from_slice(&(payload.len() as u64).to_be_bytes()[1..]);
    v.extend_from_slice(payload);
    v
}

pub fn matroska(rng: &mut Rng, doc_type: &str) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&[0x42, 0x86, 0x81, 0x01]);
    header.extend_from_slice(&[0x42, 0xF7, 0x81, 0x01]);
    header.extend_from_slice(&[0x42, 0xF2, 0x81, 0x04]);
    header.extend_from_slice(&[0x42, 0xF3, 0x81, 0x08]);
    header.extend(ebml(&[0x42, 0x82], doc_type.as_bytes()));
    header.extend_from_slice(&[0x42, 0x87, 0x81, 0x04]);
    header.extend_from_slice(&[0x42, 0x85, 0x81, 0x02]);
    let mut v = ebml(&[0x1A, 0x45, 0xDF, 0xA3], &header);
    let mut seg = ebml(&[0x15, 0x49, 0xA9, 0x66], &rng.bytes(40));
    seg.extend(ebml(&[0x16, 0x54, 0xAE, 0x6B], &rng.bytes(120)));
    for _ in 0..4 {
        let mut cluster = vec![0xE7, 0x81, 0x00];
        cluster.extend(ebml(&[0xA3], &rng.bytes(3000)));
        seg.extend(ebml(&[0x1F, 0x43, 0xB6, 0x75], &cluster));
    }
    v.extend(ebml(&[0x18, 0x53, 0x80, 0x67], &seg));
    v
}

// ---------------------------------------------------------------- PDF / RTF

/// PDF with an incremental update: two `%%EOF` markers.
pub fn pdf(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    v.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    v.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
    let content = rng.hex(6000);
    v.extend_from_slice(format!("3 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes());
    v.extend(content);
    v.extend_from_slice(b"\nendstream\nendobj\n");
    let xref = v.len();
    v.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
    v.extend_from_slice(
        format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    v.extend_from_slice(b"4 0 obj\n<< /Producer (incremental update) >>\nendobj\n");
    let xref2 = v.len();
    v.extend_from_slice(b"xref\n4 1\n0000000000 00000 n \n");
    v.extend_from_slice(
        format!("trailer\n<< /Size 5 /Root 1 0 R /Prev {xref} >>\nstartxref\n{xref2}\n%%EOF\n")
            .as_bytes(),
    );
    v
}

pub fn rtf(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0\\fswiss Helvetica;}}\n".to_vec();
    v.extend_from_slice(b"{\\colortbl;\\red255\\green0\\blue0;}\n\\f0\\pard ");
    for _ in 0..200 {
        v.extend(rng.hex(40));
        v.extend_from_slice(b" \\{literal braces\\} and \\\\ backslash {\\b bold}\\par\n");
    }
    v.extend_from_slice(b"}\r\n");
    v
}

// ---------------------------------------------------------------- ZIP

pub struct ZipEntry<'a> {
    pub name: &'a str,
    pub data: Vec<u8>,
    pub descriptor: bool,
}

pub fn zip(entries: &[ZipEntry<'_>]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let offset = v.len() as u32;
        let crc = crc32(&e.data);
        let size = e.data.len() as u32;
        let flags: u16 = if e.descriptor { 0x0008 } else { 0 };
        let (lcrc, lsize) = if e.descriptor { (0, 0) } else { (crc, size) };
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&flags.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // stored
        v.extend_from_slice(&[0x00, 0x60, 0x21, 0x59]); // time/date
        v.extend_from_slice(&lcrc.to_le_bytes());
        v.extend_from_slice(&lsize.to_le_bytes());
        v.extend_from_slice(&lsize.to_le_bytes());
        v.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(e.name.as_bytes());
        v.extend_from_slice(&e.data);
        if e.descriptor {
            v.extend_from_slice(b"PK\x07\x08");
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&size.to_le_bytes());
            v.extend_from_slice(&size.to_le_bytes());
        }
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&0x031Eu16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&[0x00, 0x60, 0x21, 0x59]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 8]); // extra, comment, disk, internal attrs
        central.extend_from_slice(&[0; 4]); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(e.name.as_bytes());
    }
    let cd_offset = v.len() as u32;
    let cd_size = central.len() as u32;
    v.extend(central);
    v.extend_from_slice(b"PK\x05\x06");
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    v.extend_from_slice(&cd_size.to_le_bytes());
    v.extend_from_slice(&cd_offset.to_le_bytes());
    let comment = b"synthetic archive";
    v.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    v.extend_from_slice(comment);
    v
}

pub fn zip_of(rng: &mut Rng, names: &[&str], descriptor: bool) -> Vec<u8> {
    let entries: Vec<ZipEntry<'_>> = names
        .iter()
        .map(|n| ZipEntry {
            name: n,
            data: if *n == "mimetype" {
                b"application/epub+zip".to_vec()
            } else {
                let n = 500 + rng.below(3000) as usize;
                rng.bytes(n)
            },
            descriptor: descriptor && *n != "mimetype",
        })
        .collect();
    zip(&entries)
}

// ---------------------------------------------------------------- SQLite

pub fn sqlite(rng: &mut Rng, page_size: u32, pages: u32) -> Vec<u8> {
    let mut v = rng.bytes((page_size * pages) as usize);
    v[..100].fill(0);
    v[..16].copy_from_slice(b"SQLite format 3\0");
    let ps: u16 = if page_size == 65536 {
        1
    } else {
        page_size as u16
    };
    v[16..18].copy_from_slice(&ps.to_be_bytes());
    v[18] = 1;
    v[19] = 1;
    v[21] = 64;
    v[22] = 32;
    v[23] = 32;
    v[24..28].copy_from_slice(&9u32.to_be_bytes());
    v[28..32].copy_from_slice(&pages.to_be_bytes());
    v[44..48].copy_from_slice(&4u32.to_be_bytes());
    v[56..60].copy_from_slice(&1u32.to_be_bytes());
    v[92..96].copy_from_slice(&9u32.to_be_bytes());
    v[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());
    v[100] = 0x0D;
    v
}

// ---------------------------------------------------------------- Ogg

fn ogg_page(serial: u32, seq: u32, flags: u8, granule: u64, body: &[u8]) -> Vec<u8> {
    let mut segs = Vec::new();
    let mut left = body.len();
    loop {
        let n = left.min(255);
        segs.push(n as u8);
        left -= n;
        if n < 255 {
            break;
        }
    }
    assert!(segs.len() <= 255);
    let mut p = b"OggS\0".to_vec();
    p.push(flags);
    p.extend_from_slice(&granule.to_le_bytes());
    p.extend_from_slice(&serial.to_le_bytes());
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p.push(segs.len() as u8);
    p.extend(segs);
    p.extend_from_slice(body);
    let crc = ogg_crc(&p);
    p[22..26].copy_from_slice(&crc.to_le_bytes());
    p
}

pub fn ogg(rng: &mut Rng, opus: bool) -> Vec<u8> {
    let serial = 0x1234_5678;
    let mut ident = if opus {
        b"OpusHead".to_vec()
    } else {
        b"\x01vorbis".to_vec()
    };
    ident.extend(rng.bytes(23));
    let mut v = ogg_page(serial, 0, 0x02, 0, &ident);
    v.extend(ogg_page(serial, 1, 0x00, 0, &rng.bytes(300)));
    for i in 0..5u32 {
        let flags = if i == 4 { 0x04 } else { 0x00 };
        v.extend(ogg_page(
            serial,
            2 + i,
            flags,
            u64::from(i + 1) * 48_000,
            &rng.bytes(4000 + i as usize * 11),
        ));
    }
    v
}

// ---------------------------------------------------------------- FLAC

fn flac_frame(rng: &mut Rng, number: u8) -> Vec<u8> {
    assert!(number < 128);
    let mut f = vec![0xFF, 0xF8, 0x89, 0x08, number];
    f.push(crc8(&f));
    f.push(0x02); // verbatim subframe
    f.extend(rng.bytes(512)); // 256 x 16-bit samples
    let crc = crc16(&f);
    f.extend_from_slice(&crc.to_be_bytes());
    f
}

pub fn flac(rng: &mut Rng) -> Vec<u8> {
    let frames: Vec<Vec<u8>> = (0..40).map(|n| flac_frame(rng, n)).collect();
    let frame_len = frames[0].len() as u32;
    let total_samples = 40u64 * 256;
    let mut v = b"fLaC".to_vec();
    v.extend_from_slice(&[0x00, 0, 0, 34]);
    v.extend_from_slice(&256u16.to_be_bytes());
    v.extend_from_slice(&256u16.to_be_bytes());
    v.extend_from_slice(&frame_len.to_be_bytes()[1..]);
    v.extend_from_slice(&frame_len.to_be_bytes()[1..]);
    let packed = (44_100u64 << 44) | (15u64 << 36) | total_samples;
    v.extend_from_slice(&packed.to_be_bytes());
    v.extend(rng.bytes(16)); // MD5
    v.extend_from_slice(&[0x84, 0, 0, 20]); // last block: VORBIS_COMMENT
    v.extend(rng.bytes(20));
    for f in frames {
        v.extend(f);
    }
    v
}

// ---------------------------------------------------------------- MP3

fn id3_tag(rng: &mut Rng) -> Vec<u8> {
    let mut frames = b"TIT2".to_vec();
    frames.extend_from_slice(&12u32.to_be_bytes());
    frames.extend_from_slice(&[0, 0, 0]);
    frames.extend_from_slice(b"Synthetic!!");
    frames.extend(rng.bytes(50));
    frames.extend(vec![0u8; 100]); // padding inside the declared size
    let size = frames.len() as u32;
    let mut v = b"ID3\x03\x00\x00".to_vec();
    v.extend_from_slice(&[
        ((size >> 21) & 0x7F) as u8,
        ((size >> 14) & 0x7F) as u8,
        ((size >> 7) & 0x7F) as u8,
        (size & 0x7F) as u8,
    ]);
    v.extend(frames);
    v
}

pub fn mp3(rng: &mut Rng) -> Vec<u8> {
    let mut v = id3_tag(rng);
    for _ in 0..30 {
        v.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        v.extend(rng.bytes(417 - 4));
    }
    v.extend_from_slice(b"TAG");
    v.extend(rng.bytes(125));
    v
}

pub fn id3_flac(rng: &mut Rng) -> Vec<u8> {
    let mut v = id3_tag(rng);
    v.extend(flac(rng));
    v
}

// ---------------------------------------------------------------- Layout

pub struct Expected {
    pub offset: u64,
    pub len: u64,
    pub ext: &'static str,
    pub name: &'static str,
}

/// Places payloads at 4 KiB-aligned offsets inside pseudo-random noise.
pub fn layout(
    rng: &mut Rng,
    total: usize,
    payloads: Vec<(&'static str, &'static str, Vec<u8>)>,
) -> (Vec<u8>, Vec<Expected>) {
    let mut disk = rng.bytes(total);
    let mut expected = Vec::new();
    let mut cursor = 4096 * (1 + rng.below(4) as usize);
    for (name, ext, data) in payloads {
        assert!(cursor + data.len() < total, "disk too small for {name}");
        disk[cursor..cursor + data.len()].copy_from_slice(&data);
        expected.push(Expected {
            offset: cursor as u64,
            len: data.len() as u64,
            ext,
            name,
        });
        cursor = (cursor + data.len()).next_multiple_of(4096) + 4096 * (1 + rng.below(3) as usize);
    }
    (disk, expected)
}
