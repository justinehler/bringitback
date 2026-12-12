//! Builders for the RAW, creative, archive, document, database and vault
//! formats added to the carver.

use super::{Rng, boxed, crc32, ftyp, mini_jpeg, moov, tiff};

/// Raw reflected CRC-32 register update (no inversion), bitwise.
pub fn crc32_raw(mut c: u32, data: &[u8]) -> u32 {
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
    c
}

// ---------------------------------------------------------------- RAW

/// TIFF-structured RAW with a vendor header magic (`IIRO`, `IIU\0`).
pub fn tiff_flavour(rng: &mut Rng, magic: &[u8; 4]) -> Vec<u8> {
    let mut v = tiff(rng, None);
    v[..4].copy_from_slice(magic);
    v
}

/// Canon CR3: `ftyp crx`, `moov` (camera metadata and tracks), the `PRVW`
/// preview `uuid` box and `mdat`.
pub fn cr3(rng: &mut Rng) -> Vec<u8> {
    let mut v = ftyp(b"crx ", &[b"crx ", b"isom"]);
    v.extend(moov(rng, &[b"vide", b"vide"]));
    let mut prvw = vec![
        0xea, 0xf4, 0x2b, 0x5e, 0x1c, 0x98, 0x4b, 0x88, 0xb9, 0xfb, 0xb7, 0xdc, 0x40, 0x6e, 0x4d,
        0x16,
    ];
    prvw.extend(rng.bytes(8));
    prvw.extend(boxed(b"PRVW", &mini_jpeg(rng)));
    v.extend(boxed(b"uuid", &prvw));
    v.extend(boxed(b"mdat", &rng.bytes(30_000)));
    v
}

pub fn raf(rng: &mut Rng) -> Vec<u8> {
    let jpeg = mini_jpeg(rng);
    let mut v = b"FUJIFILMCCD-RAW 0201FF383501".to_vec();
    let mut model = b"X-T3".to_vec();
    model.resize(32, 0);
    v.extend(model);
    v.extend_from_slice(b"0100");
    v.extend(vec![0u8; 20]);
    let jpeg_off = 160u32;
    let cfa_hdr_off = jpeg_off + jpeg.len() as u32 + 12;
    let cfa_hdr_len = 64u32;
    let cfa_off = cfa_hdr_off + cfa_hdr_len + 36;
    let cfa_len = 3000u32;
    for x in [
        jpeg_off,
        jpeg.len() as u32,
        cfa_hdr_off,
        cfa_hdr_len,
        cfa_off,
        cfa_len,
    ] {
        v.extend_from_slice(&x.to_be_bytes());
    }
    v.resize(jpeg_off as usize, 0);
    v.extend(jpeg);
    v.resize(cfa_hdr_off as usize, 0);
    v.extend(rng.bytes(cfa_hdr_len as usize));
    v.resize(cfa_off as usize, 0);
    v.extend(rng.bytes(cfa_len as usize));
    v
}

// ---------------------------------------------------------------- PSD

/// PackBits-encodes one row.
pub fn packbits(row: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in row.chunks(128) {
        out.push((chunk.len() - 1) as u8);
        out.extend_from_slice(chunk);
    }
    out
}

/// An RGB PSD (v1, RLE merged image) or PSB (v2, raw merged image) whose
/// merged image is a horizontal gradient.
pub fn psd(rng: &mut Rng, large: bool) -> Vec<u8> {
    let (w, h, channels) = (40u32, 24u32, 3u16);
    let mut v = b"8BPS".to_vec();
    v.extend_from_slice(&(if large { 2u16 } else { 1 }).to_be_bytes());
    v.extend_from_slice(&[0; 6]);
    v.extend_from_slice(&channels.to_be_bytes());
    v.extend_from_slice(&h.to_be_bytes());
    v.extend_from_slice(&w.to_be_bytes());
    v.extend_from_slice(&8u16.to_be_bytes());
    v.extend_from_slice(&3u16.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // color mode data
    // Image resources: two blocks, one with an odd-length payload.
    let mut ir = Vec::new();
    for (id, len) in [(1005u16, 16usize), (1036, 33)] {
        ir.extend_from_slice(b"8BIM");
        ir.extend_from_slice(&id.to_be_bytes());
        ir.extend_from_slice(&[0, 0]); // empty Pascal name, padded
        ir.extend_from_slice(&(len as u32).to_be_bytes());
        ir.extend(rng.bytes(len));
        if len % 2 == 1 {
            ir.push(0);
        }
    }
    v.extend_from_slice(&(ir.len() as u32).to_be_bytes());
    v.extend(ir);
    // Layer and mask information (opaque).
    let lm = rng.bytes(52);
    if large {
        v.extend_from_slice(&(lm.len() as u64).to_be_bytes());
    } else {
        v.extend_from_slice(&(lm.len() as u32).to_be_bytes());
    }
    v.extend(lm);
    let rows: Vec<Vec<u8>> = (0..channels)
        .flat_map(|c| {
            (0..h).map(move |y| {
                (0..w)
                    .map(|x| (x * 6 + y * 3 + u32::from(c) * 40) as u8)
                    .collect()
            })
        })
        .collect();
    if large {
        v.extend_from_slice(&0u16.to_be_bytes());
        for r in &rows {
            v.extend_from_slice(r);
        }
    } else {
        v.extend_from_slice(&1u16.to_be_bytes());
        let packed: Vec<Vec<u8>> = rows.iter().map(|r| packbits(r)).collect();
        for p in &packed {
            v.extend_from_slice(&(p.len() as u16).to_be_bytes());
        }
        for p in &packed {
            v.extend_from_slice(p);
        }
    }
    v
}

// ---------------------------------------------------------------- EXR

fn exr_attr(v: &mut Vec<u8>, name: &str, typ: &str, value: &[u8]) {
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v.extend_from_slice(typ.as_bytes());
    v.push(0);
    v.extend_from_slice(&(value.len() as u32).to_le_bytes());
    v.extend_from_slice(value);
}

/// A scan-line (ZIP, 16 lines per chunk) or tiled (one level) OpenEXR.
pub fn exr(rng: &mut Rng, tiled: bool) -> Vec<u8> {
    let (w, h) = (20i32, 40i32);
    let mut v = vec![0x76, 0x2F, 0x31, 0x01];
    v.extend_from_slice(&(if tiled { 0x202u32 } else { 2 }).to_le_bytes());
    let mut ch = Vec::new();
    for name in ["B", "G", "R"] {
        ch.extend_from_slice(name.as_bytes());
        ch.push(0);
        ch.extend_from_slice(&1i32.to_le_bytes()); // HALF
        ch.extend_from_slice(&[0, 0, 0, 0]);
        ch.extend_from_slice(&1i32.to_le_bytes());
        ch.extend_from_slice(&1i32.to_le_bytes());
    }
    ch.push(0);
    exr_attr(&mut v, "channels", "chlist", &ch);
    exr_attr(
        &mut v,
        "compression",
        "compression",
        &[if tiled { 0 } else { 3 }],
    );
    let mut bx = Vec::new();
    for x in [0, 0, w - 1, h - 1] {
        bx.extend_from_slice(&x.to_le_bytes());
    }
    exr_attr(&mut v, "dataWindow", "box2i", &bx);
    exr_attr(&mut v, "displayWindow", "box2i", &bx);
    exr_attr(&mut v, "lineOrder", "lineOrder", &[0]);
    exr_attr(&mut v, "pixelAspectRatio", "float", &1f32.to_le_bytes());
    if tiled {
        let mut t = Vec::new();
        t.extend_from_slice(&16u32.to_le_bytes());
        t.extend_from_slice(&16u32.to_le_bytes());
        t.push(0);
        exr_attr(&mut v, "tiles", "tiledesc", &t);
    }
    v.push(0);
    let chunks: Vec<Vec<u8>> = if tiled {
        // 2 x 3 tiles.
        (0..3)
            .flat_map(|ty| (0..2).map(move |tx| (tx, ty)))
            .map(|(tx, ty): (i32, i32)| {
                let mut c = Vec::new();
                for x in [tx, ty, 0, 0] {
                    c.extend_from_slice(&x.to_le_bytes());
                }
                let data = rng.bytes(100 + (tx * 7 + ty) as usize);
                c.extend_from_slice(&(data.len() as u32).to_le_bytes());
                c.extend(data);
                c
            })
            .collect()
    } else {
        (0..3)
            .map(|i| {
                let mut c = (i * 16i32).to_le_bytes().to_vec();
                let data = rng.bytes(200 + i as usize * 13);
                c.extend_from_slice(&(data.len() as u32).to_le_bytes());
                c.extend(data);
                c
            })
            .collect()
    };
    let mut off = (v.len() + chunks.len() * 8) as u64;
    for c in &chunks {
        v.extend_from_slice(&off.to_le_bytes());
        off += c.len() as u64;
    }
    for c in chunks {
        v.extend(c);
    }
    v
}

// ---------------------------------------------------------------- 7z

pub fn sevenz(rng: &mut Rng) -> Vec<u8> {
    let packed = rng.bytes(2500);
    let mut next = vec![0x01, 0x04, 0x06, 0x00];
    next.extend(rng.bytes(60));
    let mut v = vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04];
    let mut start = Vec::new();
    start.extend_from_slice(&(packed.len() as u64).to_le_bytes());
    start.extend_from_slice(&(next.len() as u64).to_le_bytes());
    start.extend_from_slice(&crc32(&next).to_le_bytes());
    v.extend_from_slice(&crc32(&start).to_le_bytes());
    v.extend(start);
    v.extend(packed);
    v.extend(next);
    v
}

// ---------------------------------------------------------------- RAR

fn rar4_block(typ: u8, flags: u16, fields: &[u8]) -> Vec<u8> {
    let size = (7 + fields.len()) as u16;
    let mut body = vec![typ];
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&size.to_le_bytes());
    body.extend_from_slice(fields);
    let mut v = ((crc32(&body) & 0xFFFF) as u16).to_le_bytes().to_vec();
    v.extend(body);
    v
}

pub fn rar4(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"Rar!\x1A\x07\x00".to_vec();
    v.extend(rar4_block(0x73, 0, &[0; 6]));
    for name in ["a.txt", "dir/b.bin"] {
        let data = rng.bytes(700 + name.len() * 31);
        let mut f = Vec::new();
        f.extend_from_slice(&(data.len() as u32).to_le_bytes()); // PACK_SIZE
        f.extend_from_slice(&(data.len() as u32).to_le_bytes()); // UNP_SIZE
        f.push(2); // HOST_OS
        f.extend_from_slice(&crc32(&data).to_le_bytes());
        f.extend_from_slice(&0x5A21_0000u32.to_le_bytes()); // FTIME
        f.push(29); // UNP_VER
        f.push(0x30); // METHOD (store)
        f.extend_from_slice(&(name.len() as u16).to_le_bytes());
        f.extend_from_slice(&0x20u32.to_le_bytes()); // ATTR
        f.extend_from_slice(name.as_bytes());
        v.extend(rar4_block(0x74, 0x8000, &f));
        v.extend(data);
    }
    v.extend(rar4_block(0x7B, 0x4000, &[]));
    v
}

fn vint(mut x: u64) -> Vec<u8> {
    let mut v = Vec::new();
    loop {
        let b = (x & 0x7F) as u8;
        x >>= 7;
        if x == 0 {
            v.push(b);
            return v;
        }
        v.push(b | 0x80);
    }
}

fn rar5_block(typ: u64, flags: u64, extra: &[u8], data_size: Option<u64>) -> Vec<u8> {
    let mut h = vint(typ);
    h.extend(vint(flags));
    if let Some(d) = data_size {
        h.extend(vint(d));
    }
    h.extend_from_slice(extra);
    let mut sized = vint(h.len() as u64);
    sized.extend(h);
    let mut v = crc32(&sized).to_le_bytes().to_vec();
    v.extend(sized);
    v
}

pub fn rar5(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"Rar!\x1A\x07\x01\x00".to_vec();
    v.extend(rar5_block(1, 0, &[0], None));
    for name in ["photo.jpg", "notes.txt"] {
        let data = rng.bytes(900 + name.len() * 17);
        let mut f = vint(0); // file flags
        f.extend(vint(data.len() as u64)); // unpacked size
        f.extend(vint(0x20)); // attributes
        f.extend(vint(0)); // compression info
        f.extend(vint(1)); // host OS
        f.extend(vint(name.len() as u64));
        f.extend_from_slice(name.as_bytes());
        v.extend(rar5_block(2, 2, &f, Some(data.len() as u64)));
        v.extend(data);
    }
    v.extend(rar5_block(5, 0, &[0], None));
    v
}

// ---------------------------------------------------------------- gzip

fn text_blob(rng: &mut Rng, n: usize) -> Vec<u8> {
    let words: [&[u8]; 6] = [
        b"recover ",
        b"photos ",
        b"from ",
        b"apfs ",
        b"disk ",
        b"now\n",
    ];
    let mut v = Vec::new();
    while v.len() < n {
        v.extend_from_slice(words[rng.below(6) as usize]);
    }
    v.truncate(n);
    v
}

fn gzip_member(data: &[u8], name: Option<&str>) -> Vec<u8> {
    let mut v = vec![0x1F, 0x8B, 0x08, if name.is_some() { 0x08 } else { 0 }];
    v.extend_from_slice(&[0, 0, 0, 0, 0, 3]);
    if let Some(n) = name {
        v.extend_from_slice(n.as_bytes());
        v.push(0);
    }
    v.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    v.extend_from_slice(&crc32(data).to_le_bytes());
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v
}

/// Two concatenated gzip members.
pub fn gzip(rng: &mut Rng) -> Vec<u8> {
    let a = text_blob(rng, 20_000);
    let b = rng.bytes(3000);
    let mut v = gzip_member(&a, Some("notes.txt"));
    v.extend(gzip_member(&b, None));
    v
}

// ---------------------------------------------------------------- zstd

fn zstd_frame(rng: &mut Rng, raw: usize) -> Vec<u8> {
    // Single segment, 2-byte FCS (fcs flag 1), checksum.
    let mut v = 0xFD2F_B528u32.to_le_bytes().to_vec();
    v.push(0b0110_0100);
    v.extend_from_slice(&((raw + 64 - 256) as u16).to_le_bytes());
    let raw_hdr = (raw as u32) << 3; // raw block, not last
    v.extend_from_slice(&raw_hdr.to_le_bytes()[..3]);
    v.extend(rng.bytes(raw));
    let rle_hdr = (64u32 << 3) | (1 << 1) | 1; // RLE block, last
    v.extend_from_slice(&rle_hdr.to_le_bytes()[..3]);
    v.push(0x41);
    v.extend(rng.bytes(4)); // content checksum
    v
}

/// Two frames separated by a skippable frame.
pub fn zstd(rng: &mut Rng) -> Vec<u8> {
    let mut v = zstd_frame(rng, 1500);
    v.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    v.extend_from_slice(&12u32.to_le_bytes());
    v.extend(rng.bytes(12));
    v.extend(zstd_frame(rng, 800));
    v
}

// ---------------------------------------------------------------- xz

pub fn xz(rng: &mut Rng) -> Vec<u8> {
    let flags = [0u8, 0x04]; // CRC64 check
    let mut v = vec![0xFD, b'7', b'z', b'X', b'Z', 0];
    v.extend_from_slice(&flags);
    v.extend_from_slice(&crc32(&flags).to_le_bytes());
    // Block header: size byte, flags (1 filter), filter LZMA2 (id 0x21,
    // 1 property byte), padding, CRC32.
    let mut bh = vec![0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00];
    let c = crc32(&bh);
    bh.extend_from_slice(&c.to_le_bytes());
    let comp = rng.bytes(1801);
    let unpadded = bh.len() + comp.len() + 8;
    v.extend_from_slice(&bh);
    v.extend_from_slice(&comp);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v.extend(rng.bytes(8)); // CRC64 of the uncompressed data
    // Index: indicator, record count, (unpadded, uncompressed), padding, CRC.
    let mut ix = vec![0x00];
    ix.extend(vint(1));
    ix.extend(vint(unpadded as u64));
    ix.extend(vint(5000));
    while ix.len() % 4 != 0 {
        ix.push(0);
    }
    let c = crc32(&ix);
    ix.extend_from_slice(&c.to_le_bytes());
    let backward = (ix.len() / 4 - 1) as u32;
    v.extend(ix);
    let mut tail = backward.to_le_bytes().to_vec();
    tail.extend_from_slice(&flags);
    v.extend_from_slice(&crc32(&tail).to_le_bytes());
    v.extend(tail);
    v.extend_from_slice(b"YZ");
    v
}

// ---------------------------------------------------------------- bzip2

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWriter {
    fn put(&mut self, value: u64, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = (self.acc << 1) | ((value >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.acc << (8 - self.n)) as u8);
        }
        self.out
    }
}

/// A bzip2 stream with three blocks of odd bit lengths.
pub fn bzip2(rng: &mut Rng) -> Vec<u8> {
    let mut w = BitWriter {
        out: b"BZh9".to_vec(),
        acc: 0,
        n: 0,
    };
    let mut combined = 0u32;
    for bits in [8000u32 + 3, 4000 + 5, 2000 + 1] {
        let crc = rng.next_u64() as u32;
        combined = combined.rotate_left(1) ^ crc;
        w.put(0x3141_5926_5359, 48);
        w.put(u64::from(crc), 32);
        let mut left = bits;
        while left > 0 {
            let n = left.min(32);
            w.put(rng.next_u64() & ((1u64 << n) - 1), n);
            left -= n;
        }
    }
    w.put(0x1772_4538_5090, 48);
    w.put(u64::from(combined), 32);
    w.finish()
}

// ---------------------------------------------------------------- tar

pub fn tar_header(name: &str, size: u64, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0001750\0");
    h[116..124].copy_from_slice(b"0001750\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"14712345670\0");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// A ustar archive padded to a full 10 KiB record.
pub fn tar(rng: &mut Rng) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&tar_header("docs/", 0, b'5'));
    for (name, len) in [("docs/readme.txt", 700usize), ("docs/image.raw", 3000)] {
        v.extend_from_slice(&tar_header(name, len as u64, b'0'));
        v.extend(rng.bytes(len));
        v.resize(v.len().next_multiple_of(512), 0);
    }
    v.extend(vec![0u8; 1024]);
    v.resize(v.len().next_multiple_of(10_240), 0);
    v
}

// ---------------------------------------------------------------- bplist

/// `{"name": "BringItBack", "n": 42, "list": [1, 2]}`.
pub fn bplist() -> Vec<u8> {
    let mut v = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    let mut obj = |v: &mut Vec<u8>, bytes: &[u8]| {
        offsets.push(v.len() as u8);
        v.extend_from_slice(bytes);
    };
    // 0: dict with 3 pairs: keys 1,2,3 values 4,5,6
    obj(&mut v, &[0xD3, 1, 2, 3, 4, 5, 6]);
    obj(&mut v, b"\x54name");
    obj(&mut v, b"\x51n");
    obj(&mut v, b"\x54list");
    obj(&mut v, b"\x5BBringItBack");
    obj(&mut v, &[0x10, 42]);
    obj(&mut v, &[0xA2, 7, 8]);
    obj(&mut v, &[0x10, 1]);
    obj(&mut v, &[0x10, 2]);
    let table = v.len() as u64;
    v.extend_from_slice(&offsets);
    v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
    v.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    v.extend_from_slice(&0u64.to_be_bytes());
    v.extend_from_slice(&table.to_be_bytes());
    v
}

// ---------------------------------------------------------------- PST

/// A Unicode PST header with a valid partial CRC and `ibFileEof`.
pub fn pst(rng: &mut Rng) -> Vec<u8> {
    let size = 3 * 4096usize;
    let mut v = rng.bytes(size);
    v[..4].copy_from_slice(b"!BDN");
    v[8..10].copy_from_slice(b"SM");
    v[10..12].copy_from_slice(&23u16.to_le_bytes());
    v[184..192].copy_from_slice(&(size as u64).to_le_bytes());
    let crc = crc32_raw(0, &v[8..8 + 471]);
    v[4..8].copy_from_slice(&crc.to_le_bytes());
    v
}

// ---------------------------------------------------------------- OLE2

fn dir_entry(name: &str, typ: u8, start: u32, size: u64, child: u32) -> [u8; 128] {
    let mut e = [0u8; 128];
    let units: Vec<u16> = name.encode_utf16().collect();
    for (i, u) in units.iter().enumerate() {
        e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    e[64..66].copy_from_slice(&(((units.len() + 1) * 2) as u16).to_le_bytes());
    e[66] = typ;
    e[67] = 1; // black
    e[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
    e[72..76].copy_from_slice(&u32::MAX.to_le_bytes());
    e[76..80].copy_from_slice(&child.to_le_bytes());
    e[116..120].copy_from_slice(&start.to_le_bytes());
    e[120..128].copy_from_slice(&size.to_le_bytes());
    e
}

/// A version 3 compound file holding one stream named `stream` of 5
/// sectors, with a trailing free sector that is not part of the file.
pub fn ole2(rng: &mut Rng, stream: &str) -> Vec<u8> {
    // Sectors: 0 = FAT, 1 = directory, 2..7 = stream data.
    let mut h = vec![0u8; 512];
    h[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    h[24..26].copy_from_slice(&0x3Eu16.to_le_bytes());
    h[26..28].copy_from_slice(&3u16.to_le_bytes());
    h[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    h[30..32].copy_from_slice(&9u16.to_le_bytes());
    h[32..34].copy_from_slice(&6u16.to_le_bytes());
    h[44..48].copy_from_slice(&1u32.to_le_bytes());
    h[48..52].copy_from_slice(&1u32.to_le_bytes());
    h[56..60].copy_from_slice(&4096u32.to_le_bytes());
    h[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    h[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 0..109 {
        let val = if i == 0 { 0 } else { u32::MAX };
        h[76 + i * 4..80 + i * 4].copy_from_slice(&val.to_le_bytes());
    }
    let mut fat = vec![0xFFu8; 512];
    let entries = [0xFFFF_FFFDu32, 0xFFFF_FFFE, 3, 4, 5, 6, 0xFFFF_FFFE];
    for (i, e) in entries.iter().enumerate() {
        fat[i * 4..i * 4 + 4].copy_from_slice(&e.to_le_bytes());
    }
    let mut dir = Vec::new();
    dir.extend_from_slice(&dir_entry("Root Entry", 5, 0xFFFF_FFFE, 0, 1));
    dir.extend_from_slice(&dir_entry(stream, 2, 2, 5 * 512, u32::MAX));
    dir.resize(512, 0);
    let mut v = h;
    v.extend(fat);
    v.extend(dir);
    v.extend(rng.bytes(5 * 512));
    v
}

// ---------------------------------------------------------------- KeePass

pub fn kdbx(rng: &mut Rng) -> Vec<u8> {
    let mut v = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    let field = |v: &mut Vec<u8>, id: u8, data: &[u8]| {
        v.push(id);
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(data);
    };
    field(&mut v, 2, &rng.bytes(16));
    field(&mut v, 3, &1u32.to_le_bytes());
    field(&mut v, 4, &rng.bytes(32));
    field(&mut v, 7, &rng.bytes(12));
    field(&mut v, 11, &rng.bytes(80));
    field(&mut v, 0, b"\r\n\r\n");
    v.extend(rng.bytes(64)); // header SHA-256 + HMAC
    for len in [1500usize, 700, 0] {
        v.extend(rng.bytes(32));
        v.extend_from_slice(&(len as u32).to_le_bytes());
        v.extend(rng.bytes(len));
    }
    v
}

// ---------------------------------------------------------------- OpenPGP

fn pgp_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0xC0 | tag];
    let n = body.len();
    if n < 192 {
        v.push(n as u8);
    } else if n < 8384 {
        let m = n - 192;
        v.push((m >> 8) as u8 + 192);
        v.push(m as u8);
    } else {
        v.push(255);
        v.extend_from_slice(&(n as u32).to_be_bytes());
    }
    v.extend_from_slice(body);
    v
}

fn mpi_bytes(rng: &mut Rng, bits: u16) -> Vec<u8> {
    let mut v = bits.to_be_bytes().to_vec();
    let mut b = rng.bytes(usize::from(bits).div_ceil(8));
    b[0] |= 0x80;
    v.extend(b);
    v
}

/// An encrypted message: RSA PKESK + SEIPD with a partial-length body.
pub fn pgp_message(rng: &mut Rng) -> Vec<u8> {
    let mut pk = vec![3];
    pk.extend(rng.bytes(8));
    pk.push(1);
    pk.extend(mpi_bytes(rng, 2048));
    let mut v = pgp_packet(1, &pk);
    // SEIPD (tag 18) with one 1024-byte partial chunk and a final part.
    v.push(0xC0 | 18);
    v.push(224 + 10); // partial: 2^10 bytes
    v.push(1); // version
    v.extend(rng.bytes(1023));
    let tail = rng.bytes(300);
    v.push((((tail.len() - 192) >> 8) + 192) as u8);
    v.push((tail.len() - 192) as u8);
    v.extend(tail);
    v
}

/// A transferable public key: RSA key, user ID, self-signature.
pub fn pgp_public_key(rng: &mut Rng) -> Vec<u8> {
    let mut key = vec![4, 0x65, 0x00, 0x00, 0x00, 1];
    key.extend(mpi_bytes(rng, 2048));
    key.extend(mpi_bytes(rng, 17));
    let mut v = pgp_packet(6, &key);
    v.extend(pgp_packet(13, b"Recovery Test <test@example.org>"));
    let mut sig = vec![4, 0x13, 1, 8];
    let hashed = [5u8, 2, 0x65, 0, 0, 0];
    sig.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
    sig.extend_from_slice(&hashed);
    let unhashed = [9u8, 16, 1, 2, 3, 4, 5, 6, 7, 8];
    sig.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
    sig.extend_from_slice(&unhashed);
    sig.extend_from_slice(&[0xAB, 0xCD]);
    sig.extend(mpi_bytes(rng, 2047));
    v.extend(pgp_packet(2, &sig));
    v
}

pub fn pgp_armor(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"-----BEGIN PGP MESSAGE-----\n\n".to_vec();
    for _ in 0..12 {
        let line: Vec<u8> = (0..64)
            .map(|_| {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                    [rng.below(64) as usize]
            })
            .collect();
        v.extend(line);
        v.push(b'\n');
    }
    v.extend_from_slice(b"=AbCd\n-----END PGP MESSAGE-----\n");
    v
}

// ---------------------------------------------------------------- e-mail

pub fn eml() -> Vec<u8> {
    b"Return-Path: <alice@example.com>\r\n\
Received: from mail.example.com by mx.example.org;\r\n\
\tMon, 1 Jan 2024 10:00:00 +0000\r\n\
From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.org>\r\n\
Subject: Recovered photos\r\n\
Date: Mon, 1 Jan 2024 10:00:00 +0000\r\n\
Message-ID: <1234@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hi Bob,\r\n\r\nThe photos from the trip are back. Caf\xc3\xa9 pictures included.\r\n"
        .to_vec()
}

// ---------------------------------------------------------------- creative

/// Legacy 64-bit little-endian Blender file walked to `ENDB`.
pub fn blend(rng: &mut Rng) -> Vec<u8> {
    let mut v = b"BLENDER-v405".to_vec();
    let block = |v: &mut Vec<u8>, code: &[u8; 4], data: &[u8]| {
        v.extend_from_slice(code);
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&0x7f00_1234_5678u64.to_le_bytes());
        v.extend_from_slice(&7u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(data);
    };
    block(&mut v, b"REND", &rng.bytes(72));
    block(&mut v, b"TEST", &rng.bytes(4000));
    block(&mut v, b"GLOB", &rng.bytes(1104));
    for _ in 0..20 {
        let n = 100 + rng.below(2000) as usize;
        block(&mut v, b"DATA", &rng.bytes(n));
        block(&mut v, b"OB\0\0", &rng.bytes(1300));
    }
    let mut dna = b"SDNANAME".to_vec();
    dna.extend(rng.bytes(3000));
    block(&mut v, b"DNA1", &dna);
    block(&mut v, b"ENDB", &[]);
    v
}

/// FL Studio project: `FLhd` + `FLdt` with a well-formed event stream.
pub fn flp(rng: &mut Rng) -> Vec<u8> {
    let mut ev = vec![199u8];
    let ver = b"21.2.3.4004\0";
    ev.push(ver.len() as u8);
    ev.extend_from_slice(ver);
    for i in 0..500u32 {
        match rng.below(4) {
            0 => ev.extend_from_slice(&[(i % 64) as u8, rng.next_u64() as u8]),
            1 => {
                ev.push(64 + (i % 64) as u8);
                ev.extend_from_slice(&(rng.next_u64() as u16).to_le_bytes());
            }
            2 => {
                ev.push(128 + (i % 64) as u8);
                ev.extend_from_slice(&(rng.next_u64() as u32).to_le_bytes());
            }
            _ => {
                let n = 1 + rng.below(300) as usize;
                ev.push(192 + (i % 64) as u8);
                let mut len = n;
                loop {
                    let b = (len & 0x7F) as u8;
                    len >>= 7;
                    if len == 0 {
                        ev.push(b);
                        break;
                    }
                    ev.push(b | 0x80);
                }
                ev.extend(rng.bytes(n));
            }
        }
    }
    let mut v = b"FLhd".to_vec();
    v.extend_from_slice(&6u32.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(&96u16.to_le_bytes());
    v.extend_from_slice(b"FLdt");
    v.extend_from_slice(&(ev.len() as u32).to_le_bytes());
    v.extend(ev);
    v
}

/// Ableton Live set: gzip-wrapped XML with an `<Ableton>` root.
pub fn als(rng: &mut Rng) -> Vec<u8> {
    let mut xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Ableton MajorVersion=\"5\" MinorVersion=\"12.0_12049\" Creator=\"Ableton Live 12.0\">\n<LiveSet>\n".to_vec();
    for i in 0..300 {
        xml.extend_from_slice(format!("<AudioTrack Id=\"{i}\"><Name Value=\"").as_bytes());
        xml.extend(rng.hex(16));
        xml.extend_from_slice(b"\" /></AudioTrack>\n");
    }
    xml.extend_from_slice(b"</LiveSet>\n</Ableton>\n");
    gzip_member(&xml, None)
}
