//! Deterministic mutation, truncation, round-trip, and hostile-bomb property
//! suites for `bib-carver`'s deep structural validators, BMFF parser, ZIP/ZIP64
//! reader, `archive_peek`, and `sqlite_carve` (Track A5).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use bib_carver::archive_peek::{
    ArchiveKind, ZipArchive, ZipError, dos_time_to_unix, peek_archive, peek_archive_named,
};
use bib_carver::camera_video::{VideoScanOptions, scan_camera_videos};
use bib_carver::repair::repair_mp4;
use bib_carver::sqlite_carve::carve_sqlite_deleted;
use bib_carver::{CarveConfig, Carver, PayloadValidation, validate_payload};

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

    fn gen_range_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % (upper as u64)) as usize
    }

    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        for chunk in v.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        v
    }
}

// ------------------------------------------------------------ CRC & Helpers --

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

fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

fn full_box(typ: &[u8; 4], version: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![version, 0, 0, 0];
    body.extend_from_slice(payload);
    bx(typ, &body)
}

fn encode_varint(mut v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0x7F) as u8);
        v >>= 7;
    }
    out.reverse();
    let last = out.len() - 1;
    for b in &mut out[..last] {
        *b |= 0x80;
    }
    out
}

/// Applies `1..=16` random bit-flips and optional header boundary values (`0`, `1`,
/// `u32::MAX`, `u64::MAX`) to a copy of `data`.
fn mutate_payload(rng: &mut SplitMix64, data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    if out.is_empty() {
        return out;
    }
    let flips = 1 + rng.gen_range_usize(16);
    for _ in 0..flips {
        let idx = rng.gen_range_usize(out.len());
        let bit = 1u8 << rng.gen_range_usize(8);
        out[idx] ^= bit;
    }
    if rng.gen_bool() && out.len() >= 8 {
        let hdr_limit = out.len().min(96);
        let at = rng.gen_range_usize(hdr_limit.saturating_sub(7).max(1));
        match rng.gen_range_usize(4) {
            0 => {
                if at + 4 <= out.len() {
                    out[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
                }
            }
            1 => {
                if at + 4 <= out.len() {
                    let b = if rng.gen_bool() {
                        1u32.to_be_bytes()
                    } else {
                        1u32.to_le_bytes()
                    };
                    out[at..at + 4].copy_from_slice(&b);
                }
            }
            2 => {
                if at + 4 <= out.len() {
                    out[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
                }
            }
            _ => {
                if at + 8 <= out.len() {
                    out[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
                }
            }
        }
    }
    out
}

// -------------------------------------------------- Valid Format Builders --

fn build_valid_jpeg(rng: &mut SplitMix64) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    let seg = |out: &mut Vec<u8>, m: u8, body: &[u8]| {
        out.extend_from_slice(&[0xFF, m]);
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
    };
    seg(&mut v, 0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    seg(&mut v, 0xDB, &[0u8; 65]);
    let w = (16 + rng.gen_range_usize(128)) as u16;
    let h = (16 + rng.gen_range_usize(128)) as u16;
    let mut sof = vec![8];
    sof.extend_from_slice(&h.to_be_bytes());
    sof.extend_from_slice(&w.to_be_bytes());
    sof.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    seg(&mut v, 0xC0, &sof);
    seg(&mut v, 0xC4, &[0u8; 29]);
    seg(&mut v, 0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]);
    let entropy_len = 600 + rng.gen_range_usize(1500);
    let mut rst = 0u8;
    for i in 0..entropy_len {
        let b = (rng.next_u64() as u8) | 1; // avoid 4096-byte zero runs
        v.push(b);
        if b == 0xFF {
            v.push(0x00);
        }
        if i > 0 && i % 300 == 0 {
            v.extend_from_slice(&[0xFF, 0xD0 + rst]);
            rst = (rst + 1) % 8;
        }
    }
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

fn png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let s = out.len();
    out.extend_from_slice(typ);
    out.extend_from_slice(data);
    let c = crc32(&out[s..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn png_expected_len(w: u64, h: u64, interlace: u8) -> usize {
    let row_bytes = |pw: u64| pw * 3; // 8-bit RGB
    if interlace == 0 {
        return (h * (1 + row_bytes(w))) as usize;
    }
    const PASSES: [(u64, u64, u64, u64); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    PASSES
        .iter()
        .map(|&(x0, y0, dx, dy)| {
            let pw = w.saturating_sub(x0).div_ceil(dx);
            let ph = h.saturating_sub(y0).div_ceil(dy);
            if pw == 0 || ph == 0 {
                0
            } else {
                ph * (1 + row_bytes(pw))
            }
        })
        .sum::<u64>() as usize
}

fn build_valid_png(rng: &mut SplitMix64) -> Vec<u8> {
    let w = (8 + rng.gen_range_usize(25)) as u32;
    let h = (8 + rng.gen_range_usize(25)) as u32;
    let interlace = if rng.gen_bool() { 1 } else { 0 };
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, interlace]);
    let raw_len = png_expected_len(u64::from(w), u64::from(h), interlace);
    let mut raw = rng.bytes(raw_len);
    if interlace == 0 {
        let rl = 1 + (w as usize) * 3;
        for r in 0..h as usize {
            raw[r * rl] = (r % 5) as u8;
        }
    } else {
        for b in &mut raw {
            *b %= 5;
        }
    }
    let z = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    png_chunk(&mut v, b"IHDR", &ihdr);
    let split = z.len() / 2;
    png_chunk(&mut v, b"IDAT", &z[..split]);
    png_chunk(&mut v, b"IDAT", &z[split..]);
    png_chunk(&mut v, b"IEND", &[]);
    v
}

fn build_valid_mp4(rng: &mut SplitMix64, with_ftyp: bool, use_co64: bool) -> Vec<u8> {
    let prefix = if with_ftyp {
        bx(b"ftyp", b"isom\0\0\x02\0isommp41")
    } else {
        bx(b"wide", &[])
    };
    let mdat_payload_len = 512 + rng.gen_range_usize(1500);
    let mdat = bx(b"mdat", &rng.bytes(mdat_payload_len));
    let mdat_data_start = (prefix.len() + 8) as u64;
    let n_chunks = 1 + rng.gen_range_usize(4);
    let chunk_box = if use_co64 {
        let mut co64 = vec![0u8; 4];
        co64.extend_from_slice(&(n_chunks as u32).to_be_bytes());
        for i in 0..n_chunks {
            let off = mdat_data_start + ((i * 64) as u64).min(mdat_payload_len as u64 - 1);
            co64.extend_from_slice(&off.to_be_bytes());
        }
        bx(b"co64", &co64)
    } else {
        let mut stco = vec![0u8; 4];
        stco.extend_from_slice(&(n_chunks as u32).to_be_bytes());
        for i in 0..n_chunks {
            let off = mdat_data_start + ((i * 64) as u64).min(mdat_payload_len as u64 - 1);
            stco.extend_from_slice(&(off as u32).to_be_bytes());
        }
        bx(b"stco", &stco)
    };
    let stbl = bx(b"stbl", &[bx(b"stsd", &[0u8; 8]), chunk_box].concat());
    let minf = bx(b"minf", &stbl);
    let mdia = bx(b"mdia", &[bx(b"mdhd", &[0u8; 24]), minf].concat());
    let trak = bx(b"trak", &[bx(b"tkhd", &[0u8; 84]), mdia].concat());
    // Place `moov` at the tail so any strict prefix truncation breaks `moov` or removes it.
    let moov = bx(b"moov", &[bx(b"mvhd", &[0u8; 100]), trak].concat());
    [prefix, mdat, moov].concat()
}

fn build_valid_pdf(rng: &mut SplitMix64) -> Vec<u8> {
    let ver = 4 + rng.gen_range_usize(4);
    let mut v = format!("%PDF-1.{ver}\n").into_bytes();
    v.extend_from_slice(b"%\xE2\xE3\xCF\xD3\n");
    let mut offs = Vec::new();
    let payload: String = (0..64 + rng.gen_range_usize(128))
        .map(|_| (b'a' + (rng.next_u64() % 26) as u8) as char)
        .collect();
    let obj3 = format!(
        "<< /Length {} >>\nstream\n{payload}\nendstream",
        payload.len()
    );
    let bodies: [&str; 3] = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [] /Count 0 >>",
        &obj3,
    ];
    for (i, body) in bodies.iter().enumerate() {
        offs.push(v.len());
        v.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref = v.len();
    v.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
    for o in offs {
        v.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    // End right on `%%EOF` (no trailing newline) so any strict prefix cuts into `%%EOF`.
    v.extend_from_slice(
        format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF").as_bytes(),
    );
    v
}

#[derive(Clone)]
struct ZipSpec {
    name: String,
    data: Vec<u8>,
    deflate: bool,
    encrypted: bool,
    dos_date: u16,
    dos_time: u16,
    ext_mtime: Option<u32>,
}

fn build_zip_with_specs(specs: &[ZipSpec], zip64: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for s in specs {
        let lho = out.len() as u64;
        let (method, payload) = if s.deflate {
            (8u16, miniz_oxide::deflate::compress_to_vec(&s.data, 6))
        } else {
            (0u16, s.data.clone())
        };
        let crc = crc32(&s.data);
        let mut flags = 0x0800u16; // UTF-8
        if s.encrypted {
            flags |= 1;
        }
        let mut local_extra = Vec::new();
        let mut cd_extra = Vec::new();
        if zip64 {
            local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            local_extra.extend_from_slice(&16u16.to_le_bytes());
            local_extra.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            local_extra.extend_from_slice(&(payload.len() as u64).to_le_bytes());

            cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            cd_extra.extend_from_slice(&24u16.to_le_bytes());
            cd_extra.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            cd_extra.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            cd_extra.extend_from_slice(&lho.to_le_bytes());
        }
        if let Some(mt) = s.ext_mtime {
            let mut ext_ts = vec![0x55, 0x54, 5, 0, 1];
            ext_ts.extend_from_slice(&mt.to_le_bytes());
            local_extra.extend_from_slice(&ext_ts);
            cd_extra.extend_from_slice(&ext_ts);
        }

        let (csize32, usize32, lho32) = if zip64 {
            (u32::MAX, u32::MAX, u32::MAX)
        } else {
            (payload.len() as u32, s.data.len() as u32, lho as u32)
        };
        let ver_need: u16 = if zip64 { 45 } else { 20 };

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&ver_need.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&s.dos_time.to_le_bytes());
        out.extend_from_slice(&s.dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&csize32.to_le_bytes());
        out.extend_from_slice(&usize32.to_le_bytes());
        out.extend_from_slice(&(s.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(s.name.as_bytes());
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(&payload);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&ver_need.to_le_bytes());
        cd.extend_from_slice(&ver_need.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&s.dos_time.to_le_bytes());
        cd.extend_from_slice(&s.dos_date.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&csize32.to_le_bytes());
        cd.extend_from_slice(&usize32.to_le_bytes());
        cd.extend_from_slice(&(s.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        let ext_attr: u32 = if s.name.ends_with('/') { 0x10 } else { 0 };
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&lho32.to_le_bytes());
        cd.extend_from_slice(s.name.as_bytes());
        cd.extend_from_slice(&cd_extra);
    }

    let cd_off = out.len() as u64;
    let cd_size = cd.len() as u64;
    out.extend_from_slice(&cd);

    if zip64 {
        let z64_off = out.len() as u64;
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(specs.len() as u64).to_le_bytes());
        out.extend_from_slice(&(specs.len() as u64).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());

        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_off.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    } else {
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&(specs.len() as u16).to_le_bytes());
        out.extend_from_slice(&(specs.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_off as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out
}

fn build_valid_sqlite(rng: &mut SplitMix64) -> Vec<u8> {
    let ps = [512usize, 1024, 4096][rng.gen_range_usize(3)];
    let pages = 2 + rng.gen_range_usize(2);
    let mut d = vec![0u8; ps * pages];
    d[..16].copy_from_slice(b"SQLite format 3\0");
    d[16..18].copy_from_slice(&(ps as u16).to_be_bytes());
    d[18] = 1;
    d[19] = 1;
    d[21] = 64;
    d[22] = 32;
    d[23] = 32;
    let ver = 3 + rng.gen_range_usize(100) as u32;
    d[24..28].copy_from_slice(&ver.to_be_bytes());
    d[28..32].copy_from_slice(&(pages as u32).to_be_bytes());
    d[44..48].copy_from_slice(&4u32.to_be_bytes());
    d[56..60].copy_from_slice(&1u32.to_be_bytes());
    d[92..96].copy_from_slice(&ver.to_be_bytes());
    // sqlite_schema row pointing at page 2.
    let sql = b"CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT)";
    let mut rec = vec![6, 23, 23, 23, 1, (13 + 2 * sql.len()) as u8];
    rec.extend_from_slice(b"tableitemsitems");
    rec.push(2);
    rec.extend_from_slice(sql);
    let mut cell = encode_varint(rec.len() as u64);
    cell.push(1); // rowid
    cell.extend_from_slice(&rec);
    let at = ps - cell.len();
    d[at..ps].copy_from_slice(&cell);
    d[100] = 0x0D;
    d[103..105].copy_from_slice(&1u16.to_be_bytes());
    d[105..107].copy_from_slice(&(at as u16).to_be_bytes());
    d[108..110].copy_from_slice(&(at as u16).to_be_bytes());
    // Page 2 (and optional page 3): valid empty table leaf b-tree pages.
    for p in 1..pages {
        d[p * ps] = 0x0D;
    }
    d
}

// ---------- 1. Valid -> Truncated -> Corrupted Monotonicity & Mutation --

#[test]
fn prop_validator_monotonicity_and_mutation_safety() {
    let start = Instant::now();

    for seed in 0..64u64 {
        let mut rng = SplitMix64::new(0xA501_0000 + seed);

        let readme_len = 120 + rng.gen_range_usize(300);
        let zip_specs = vec![
            ZipSpec {
                name: "readme.txt".into(),
                data: rng.bytes(readme_len),
                deflate: false,
                encrypted: false,
                dos_date: 0x5630,
                dos_time: 0x6734,
                ext_mtime: None,
            },
            ZipSpec {
                name: "data/blob.bin".into(),
                data: b"BringItBack payload ".repeat(12 + rng.gen_range_usize(20)),
                deflate: true,
                encrypted: false,
                dos_date: 0x5630,
                dos_time: 0x6734,
                ext_mtime: Some(1_700_000_000 + seed as u32 * 60),
            },
        ];

        let zip_plain = build_zip_with_specs(&zip_specs, false);
        let zip64 = build_zip_with_specs(&zip_specs, true);

        let use_co64 = rng.gen_bool();
        let cases: [(&str, Vec<u8>); 7] = [
            ("jpg", build_valid_jpeg(&mut rng)),
            ("png", build_valid_png(&mut rng)),
            ("mp4", build_valid_mp4(&mut rng, true, use_co64)),
            ("mov", build_valid_mp4(&mut rng, false, false)),
            ("pdf", build_valid_pdf(&mut rng)),
            (
                "zip",
                if seed % 2 == 0 {
                    zip_plain.clone()
                } else {
                    zip64.clone()
                },
            ),
            ("sqlite", build_valid_sqlite(&mut rng)),
        ];

        for (ext, payload) in cases {
            // 1. Valid input -> Valid
            assert_eq!(
                validate_payload(ext, &payload),
                PayloadValidation::Valid,
                "seed {seed} ext={ext}: constructed valid payload failed validation"
            );

            // 2. Strict prefix truncations at random offsets 0..len -> Truncated or Corrupt (NEVER Valid)
            let len = payload.len();
            let cuts = [
                0usize,
                1,
                rng.gen_range_usize(len.clamp(1, 32)),
                rng.gen_range_usize(len),
                len.saturating_sub(1 + rng.gen_range_usize(16)),
                len - 1,
            ];
            for cut in cuts {
                let res = validate_payload(ext, &payload[..cut]);
                assert!(
                    matches!(
                        res,
                        PayloadValidation::Truncated { .. } | PayloadValidation::Corrupt { .. }
                    ),
                    "seed {seed} ext={ext} cut={cut}/{len}: strict prefix returned {res:?}"
                );
            }

            // 3. Random 1..=16 bit-flips + boundary header values -> zero panics, bounded time
            for _ in 0..3 {
                let mutated = mutate_payload(&mut rng, &payload);
                let res = validate_payload(ext, &mutated);
                assert!(
                    !matches!(res, PayloadValidation::Unsupported),
                    "seed {seed} ext={ext}: mutated input returned Unsupported"
                );
            }
        }

        // 4. SFX-prefixed ZIP and ZIP64 monotonicity & mutation safety.
        let sfx_len = 16 + rng.gen_range_usize(512);
        let mut sfx_stub = vec![0x4Du8; sfx_len];
        sfx_stub[1] = 0x5A; // MZ-style stub
        let mut sfx_zip = sfx_stub;
        sfx_zip.extend_from_slice(if seed % 2 == 0 { &zip_plain } else { &zip64 });

        // Valid SFX parses and round-trips every member via `ZipArchive::parse`.
        let parsed = ZipArchive::parse(&sfx_zip, 0, 100)
            .unwrap_or_else(|e| panic!("seed {seed}: SFX ZIP parse failed: {e}"));
        assert_eq!(parsed.members.len(), zip_specs.len());
        for (m, spec) in parsed.members.iter().zip(&zip_specs) {
            assert_eq!(parsed.read(m, 1 << 20).unwrap(), spec.data);
        }
        // `validate_payload` on non-PK-headed SFX rejects cleanly without panic.
        assert!(matches!(
            validate_payload("zip", &sfx_zip),
            PayloadValidation::Corrupt { .. }
        ));
        // Strict prefix truncation of SFX never passes `parse_strict` or full verify.
        let sfx_cut = rng.gen_range_usize(sfx_zip.len());
        assert!(ZipArchive::parse_strict(&sfx_zip[..sfx_cut]).is_err());
        let sfx_mut = mutate_payload(&mut rng, &sfx_zip);
        let _ = ZipArchive::parse(&sfx_mut, 0, 100);
        let _ = validate_payload("zip", &sfx_mut);
    }

    assert!(
        start.elapsed() < Duration::from_secs(5),
        "validator monotonicity suite took too long: {:?}",
        start.elapsed()
    );
}

// --------------------------- 2. Hostile BMFF moov/stsz Bomb Regression --

fn build_bomb_trak(fixed: u32, count: u32, explicit_overflow: bool) -> Vec<u8> {
    let stsz = if explicit_overflow {
        let mut s = 0u32.to_be_bytes().to_vec();
        s.extend_from_slice(&u32::MAX.to_be_bytes());
        s.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 16]);
        s
    } else {
        [fixed.to_be_bytes(), count.to_be_bytes()].concat()
    };
    let stsc = [1u32, 1, count, 1]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    let stco = [1u32, 64]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    let stbl = [
        full_box(b"stsz", 0, &stsz),
        full_box(b"stsc", 0, &stsc),
        full_box(b"stco", 0, &stco),
    ]
    .concat();
    let hdlr = [[0u8; 4], [0u8; 4], *b"soun"].concat();
    let mdia = [
        full_box(b"hdlr", 0, &hdlr),
        bx(b"minf", &bx(b"stbl", &stbl)),
    ]
    .concat();
    bx(b"trak", &bx(b"mdia", &mdia))
}

#[test]
fn prop_hostile_bmff_moov_stsz_bomb() {
    let carver = Carver::new().with_scan_threads(1);
    let start = Instant::now();

    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA502_0000 + seed);
        let trak_count = 100 + rng.gen_range_usize(40);
        let fixed = 1 + (rng.next_u64() % 8) as u32;
        let sample_count = 20_000_000u32 + (rng.next_u64() % 5_000_000) as u32;

        let mut moov_body = full_box(b"mvhd", 0, &[0u8; 96]);
        for i in 0..trak_count {
            let explicit_overflow = i % 15 == 14;
            moov_body.extend(build_bomb_trak(fixed, sample_count, explicit_overflow));
        }
        let ftyp = bx(b"ftyp", b"mp42\0\0\0\0mp42isom");
        let moov = bx(b"moov", &moov_body);
        let mdat = bx(b"mdat", &vec![0x55u8; 256]);
        let mp4 = if seed % 2 == 0 {
            [ftyp, moov, mdat].concat()
        } else {
            [ftyp, mdat, moov].concat()
        };

        // 1. Deep validator walks all 100+ traks without panic/OOM.
        let _ = validate_payload("mp4", &mp4);

        // 2. Carver parses moov via `bmff::parse_movie` without OOM.
        let mut disk = vec![0u8; (mp4.len() + 4096).next_multiple_of(4096)];
        disk[..mp4.len()].copy_from_slice(&mp4);
        let _ = carver
            .carve(disk.as_slice(), &CarveConfig::default())
            .unwrap();

        // 3. Camera video scanner parses moov without OOM.
        let _ = scan_camera_videos(&disk, &VideoScanOptions::default()).unwrap();

        // 4. MP4 repair parses moov without OOM.
        let _ = repair_mp4(&mp4, None);
    }

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "BMFF moov/stsz bomb regression took {:?}",
        start.elapsed()
    );
}

// ------------------ 3. Hostile ZIP64 Overflow & Deflate Bomb Regression --

#[test]
fn prop_hostile_zip64_overflow_and_deflate_bomb() {
    let carver = Carver::new().with_scan_threads(1);
    let start = Instant::now();

    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA503_0000 + seed);

        // Part A: Crafted ZIP64 with overflowing csize / u64::MAX offsets.
        let hostile_csize =
            [u64::MAX, u64::MAX - 1, u64::MAX - 30, u64::MAX - 100][rng.gen_range_usize(4)];
        let hostile_off = [u64::MAX, u64::MAX - 20, u64::MAX - 1024][rng.gen_range_usize(3)];

        let mut z = Vec::new();
        // Local header with ZIP64 extra field claiming overflowing csize.
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]); // time/date/crc
        z.extend_from_slice(&u32::MAX.to_le_bytes()); // csize -> zip64
        z.extend_from_slice(&u32::MAX.to_le_bytes()); // usize -> zip64
        z.extend_from_slice(&5u16.to_le_bytes()); // name_len
        z.extend_from_slice(&20u16.to_le_bytes()); // extra_len
        z.extend_from_slice(b"a.bin");
        z.extend_from_slice(&0x0001u16.to_le_bytes());
        z.extend_from_slice(&16u16.to_le_bytes());
        z.extend_from_slice(&hostile_csize.to_le_bytes());
        z.extend_from_slice(&hostile_csize.to_le_bytes());
        z.extend_from_slice(b"payload");

        // Central directory header claiming u64::MAX local header offset & csize.
        let cd_off = z.len() as u64;
        let mut cd = Vec::new();
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&45u16.to_le_bytes());
        cd.extend_from_slice(&45u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&[0u8; 8]);
        cd.extend_from_slice(&u32::MAX.to_le_bytes());
        cd.extend_from_slice(&u32::MAX.to_le_bytes());
        cd.extend_from_slice(&5u16.to_le_bytes());
        cd.extend_from_slice(&28u16.to_le_bytes()); // extra
        cd.extend_from_slice(&[0u8; 10]);
        cd.extend_from_slice(&u32::MAX.to_le_bytes()); // lho -> zip64
        cd.extend_from_slice(b"a.bin");
        cd.extend_from_slice(&0x0001u16.to_le_bytes());
        cd.extend_from_slice(&24u16.to_le_bytes());
        cd.extend_from_slice(&hostile_csize.to_le_bytes());
        cd.extend_from_slice(&hostile_csize.to_le_bytes());
        cd.extend_from_slice(&hostile_off.to_le_bytes());
        let cd_size = cd.len() as u64;
        z.extend_from_slice(&cd);

        // ZIP64 EOCD + locator + classic EOCD (optionally with u64::MAX entries/cd_off).
        let z64_off = z.len() as u64;
        let claim_entries = if rng.gen_bool() { u64::MAX } else { 1 };
        let claim_cd_off = if rng.gen_bool() { hostile_off } else { cd_off };
        z.extend_from_slice(b"PK\x06\x06");
        z.extend_from_slice(&44u64.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&45u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&claim_entries.to_le_bytes());
        z.extend_from_slice(&claim_entries.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&claim_cd_off.to_le_bytes());
        z.extend_from_slice(b"PK\x06\x07");
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(if rng.gen_bool() { hostile_off } else { z64_off }).to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes());
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        z.extend_from_slice(&[0xFF; 8]);
        z.extend_from_slice(&0u16.to_le_bytes());

        let _ = carver.carve(z.as_slice(), &CarveConfig::default()).unwrap();
        let _ = validate_payload("zip", &z);
        let _ = peek_archive(&z, 100);
        if let Ok(a) = ZipArchive::parse(&z, 0, 100) {
            for m in &a.members {
                let _ = a.read(m, 64 * 1024);
            }
        }
        assert!(ZipArchive::parse_strict(&z).is_err() || !validate_payload("zip", &z).is_valid());
    }

    // Part B: Deflate zip bomb (4 MiB zeros compressed to ~4 KiB).
    let raw_bomb = vec![0u8; 4 << 20];
    let honest_bomb = build_zip_with_specs(
        &[ZipSpec {
            name: "bomb.bin".into(),
            data: raw_bomb,
            deflate: true,
            encrypted: false,
            dos_date: 0x5630,
            dos_time: 0x6734,
            ext_mtime: None,
        }],
        false,
    );
    assert!(
        honest_bomb.len() < 16 * 1024,
        "bomb should compress tightly"
    );

    // B1. Honest declared size > limit -> rejected with ZipError::TooLarge.
    let archive = ZipArchive::parse(&honest_bomb, 0, 10).unwrap();
    let m = archive.find("bomb.bin").unwrap();
    for limit in [1024usize, 64 * 1024, 1 << 20] {
        assert!(
            matches!(
                archive.read(m, limit),
                Err(ZipError::TooLarge {
                    size: 4_194_304,
                    ..
                })
            ),
            "expected TooLarge for limit={limit}"
        );
    }

    // B2. Lying declared size (claims 32 bytes while stream inflates to 4 MiB) ->
    //     `ZipArchive::read` caps inflation at `declared + 1` and returns Corrupt immediately!
    let mut lying = archive.clone();
    lying.members[0].uncompressed_size = 32;
    assert!(matches!(
        lying.read(&lying.members[0], 1 << 20),
        Err(ZipError::Corrupt(_))
    ));

    // Also rewrite the central directory's uncompressed_size field to 32 bytes directly in the
    // bytes so `validate_payload("zip", ...)` sees the lying zip bomb too.
    let mut lying_bytes = honest_bomb.clone();
    let cd_pos = lying_bytes
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    lying_bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&32u32.to_le_bytes());
    assert!(matches!(
        validate_payload("zip", &lying_bytes),
        PayloadValidation::Corrupt { .. }
    ));

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "ZIP64 overflow / deflate bomb suite took {:?}",
        start.elapsed()
    );
}

// ----------- 4. Hostile SQLite Cyclic Overflow & WAL Commit Bomb --

#[test]
fn prop_hostile_sqlite_cyclic_overflow_and_wal_commit_bomb() {
    let start = Instant::now();

    for seed in 0..32u64 {
        let mut rng = SplitMix64::new(0xA504_0000 + seed);
        let ps = if seed % 2 == 0 { 512usize } else { 4096usize };
        let pages = 6usize;
        let mut db = vec![0u8; ps * pages];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&(ps as u16).to_be_bytes());
        db[18] = 1;
        db[19] = 1;
        db[21] = 64;
        db[22] = 32;
        db[23] = 32;
        db[24..28].copy_from_slice(&5u32.to_be_bytes());
        db[28..32].copy_from_slice(&(pages as u32).to_be_bytes());
        // Cyclic freelist trunk starting at page 5 -> 6 -> 5.
        db[32..36].copy_from_slice(&5u32.to_be_bytes());
        db[36..40].copy_from_slice(&100u32.to_be_bytes());
        db[44..48].copy_from_slice(&4u32.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes());
        db[92..96].copy_from_slice(&5u32.to_be_bytes());

        // Page 1: sqlite_schema pointing at table `t` on page 2.
        let sql = b"CREATE TABLE t(a TEXT, b BLOB)";
        let mut rec = vec![6, 23, 15, 15, 1, (13 + 2 * sql.len()) as u8];
        rec.extend_from_slice(b"tablett");
        rec.push(2);
        rec.extend_from_slice(sql);
        let mut cell = encode_varint(rec.len() as u64);
        cell.push(1);
        cell.extend_from_slice(&rec);
        let at = ps - cell.len();
        db[at..ps].copy_from_slice(&cell);
        db[100] = 0x0D;
        db[103..105].copy_from_slice(&1u16.to_be_bytes());
        db[105..107].copy_from_slice(&(at as u16).to_be_bytes());
        db[108..110].copy_from_slice(&(at as u16).to_be_bytes());

        // Page 2: table leaf with a live cell whose payload spills into a cyclic overflow chain
        // (page 3 -> page 4 -> page 3, or self-loop 3 -> 3).
        let p2 = ps;
        db[p2] = 0x0D;
        let payload_len: u64 = if rng.gen_bool() { 20_000 } else { 1 << 30 };
        let mut spilled = encode_varint(payload_len);
        spilled.push(1); // rowid
        let local_target = (ps - 35).min(ps - 64);
        spilled.resize(spilled.len() + local_target, b'A');
        // Next overflow page pointer = 3
        let ov_ptr_start = spilled.len().saturating_sub(4);
        spilled[ov_ptr_start..ov_ptr_start + 4].copy_from_slice(&3u32.to_be_bytes());
        let cell_at = ps - spilled.len().min(ps - 16);
        let copy_len = spilled.len().min(ps - cell_at);
        db[p2 + cell_at..p2 + cell_at + copy_len].copy_from_slice(&spilled[..copy_len]);
        db[p2 + 3..p2 + 5].copy_from_slice(&1u16.to_be_bytes());
        db[p2 + 5..p2 + 7].copy_from_slice(&(cell_at as u16).to_be_bytes());
        db[p2 + 8..p2 + 10].copy_from_slice(&(cell_at as u16).to_be_bytes());

        // Cyclic overflow pages: 3 -> 4 -> 3 (or 3 -> 3).
        let next_from_3 = if seed % 3 == 0 { 3u32 } else { 4u32 };
        db[2 * ps..2 * ps + 4].copy_from_slice(&next_from_3.to_be_bytes());
        db[3 * ps..3 * ps + 4].copy_from_slice(&3u32.to_be_bytes());

        // Cyclic freelist trunk: 5 -> 6 -> 5.
        db[4 * ps..4 * ps + 4].copy_from_slice(&6u32.to_be_bytes());
        db[4 * ps + 4..4 * ps + 8].copy_from_slice(&2u32.to_be_bytes());
        db[5 * ps..5 * ps + 4].copy_from_slice(&5u32.to_be_bytes());
        db[5 * ps + 4..5 * ps + 8].copy_from_slice(&2u32.to_be_bytes());

        // Craft hostile WAL claiming u32::MAX database pages in commit frames.
        let mut wal = vec![0u8; 32];
        wal[..4].copy_from_slice(&0x377F_0682u32.to_be_bytes());
        wal[8..12].copy_from_slice(&(ps as u32).to_be_bytes());
        let salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        wal[16..24].copy_from_slice(&salt);
        let frame_pages = [u32::MAX, u32::MAX - 1, 2, 0, 999_999];
        for &pg in &frame_pages {
            let mut fh = vec![0u8; 24];
            fh[..4].copy_from_slice(&pg.to_be_bytes());
            fh[4..8].copy_from_slice(&u32::MAX.to_be_bytes()); // hostile commit count
            fh[8..16].copy_from_slice(&salt);
            wal.extend_from_slice(&fh);
            let mut page = vec![0u8; ps];
            page[0] = 0x0D;
            wal.extend_from_slice(&page);
        }

        let r = carve_sqlite_deleted(&db, Some(&wal), 100);
        assert_eq!(r.page_size, ps as u32, "seed {seed}");
        assert!(
            r.pages_scanned <= (pages as u64) + (frame_pages.len() as u64) * 2,
            "seed {seed}: pages_scanned exploded to {}",
            r.pages_scanned
        );

        // Deep validator must also terminate cleanly without panic.
        let _ = validate_payload("sqlite", &db);
    }

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "SQLite cyclic overflow / WAL bomb suite took {:?}",
        start.elapsed()
    );
}

// --------- 5. archive_peek Round-Trip & Bounds Under Mutation --

fn tar_header(name: &str, size: u64, typeflag: u8, mtime: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let name_bytes = name.as_bytes();
    let n = name_bytes.len().min(100);
    h[..n].copy_from_slice(&name_bytes[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0001750\0");
    h[116..124].copy_from_slice(b"0001750\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!(" {key}={val}\n");
    let mut len = body.len() + 1;
    loop {
        let s = format!("{len}{body}");
        if s.len() == len {
            return s.into_bytes();
        }
        len = s.len();
    }
}

struct TarSpec {
    name: String,
    data: Vec<u8>,
    is_dir: bool,
    mtime: i64,
    use_pax: bool,
}

fn build_tar_with_specs(specs: &[TarSpec]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in specs {
        if s.use_pax {
            let mut pax = Vec::new();
            pax.extend_from_slice(&pax_record("path", &s.name));
            pax.extend_from_slice(&pax_record("mtime", &format!("{}.500", s.mtime)));
            pax.extend_from_slice(&pax_record("size", &s.data.len().to_string()));
            out.extend_from_slice(&tar_header("PaxHeader", pax.len() as u64, b'x', 0));
            out.extend_from_slice(&pax);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        let short_name = if s.name.len() > 99 {
            &s.name[..99]
        } else {
            &s.name
        };
        let tf = if s.is_dir { b'5' } else { b'0' };
        let hdr_size = if s.is_dir { 0 } else { s.data.len() as u64 };
        out.extend_from_slice(&tar_header(short_name, hdr_size, tf, s.mtime as u64));
        if !s.is_dir && !s.data.is_empty() {
            out.extend_from_slice(&s.data);
            out.resize(out.len().next_multiple_of(512), 0);
        }
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn build_gzip(data: &[u8], name: Option<&str>, mtime: u32) -> Vec<u8> {
    let flags = if name.is_some() { 0x08 } else { 0 };
    let mut out = vec![0x1F, 0x8B, 8, flags];
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&[0, 3]);
    if let Some(n) = name {
        out.extend_from_slice(n.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[test]
fn prop_archive_peek_roundtrip_and_mutation_bounds() {
    let start = Instant::now();

    for seed in 0..48u64 {
        let mut rng = SplitMix64::new(0xA505_0000 + seed);

        // 1. Randomized ZIP and ZIP64 (with and without SFX prefix).
        let n_zip = 2 + rng.gen_range_usize(4);
        let mut zspecs = Vec::with_capacity(n_zip);
        for i in 0..n_zip {
            let is_dir = i == 0 && rng.gen_bool();
            let name = if is_dir {
                format!("dir_{seed}/")
            } else {
                format!("dir_{seed}/file_{i}.dat")
            };
            let data = if is_dir {
                Vec::new()
            } else {
                let dlen = 32 + rng.gen_range_usize(400);
                rng.bytes(dlen)
            };
            let year_off = (rng.next_u64() % 40) as u16;
            let month = 1 + (rng.next_u64() % 12) as u16;
            let day = 1 + (rng.next_u64() % 28) as u16;
            let dos_date = (year_off << 9) | (month << 5) | day;
            let dos_time = (((rng.next_u64() % 24) as u16) << 11)
                | (((rng.next_u64() % 60) as u16) << 5)
                | (rng.next_u64() % 30) as u16;
            let ext_mtime = rng
                .gen_bool()
                .then(|| 1_500_000_000 + (rng.next_u64() % 200_000_000) as u32);
            zspecs.push(ZipSpec {
                name,
                data,
                deflate: !is_dir && rng.gen_bool(),
                encrypted: !is_dir && rng.gen_bool(),
                dos_date,
                dos_time,
                ext_mtime,
            });
        }

        for is_zip64 in [false, true] {
            let zbytes = build_zip_with_specs(&zspecs, is_zip64);
            let s = peek_archive(&zbytes, 100)
                .unwrap_or_else(|e| panic!("seed {seed} zip64={is_zip64}: {e}"));
            assert_eq!(s.kind, ArchiveKind::Zip);
            assert!(!s.recovered_from_local_headers);
            assert_eq!(s.total_entries, zspecs.len() as u64);
            assert_eq!(s.entries.len(), zspecs.len());
            for (ent, spec) in s.entries.iter().zip(&zspecs) {
                assert_eq!(ent.name, spec.name);
                assert_eq!(ent.uncompressed_size, spec.data.len() as u64);
                assert_eq!(ent.encrypted, spec.encrypted);
                let expected_mod = spec
                    .ext_mtime
                    .map(i64::from)
                    .or_else(|| dos_time_to_unix(spec.dos_date, spec.dos_time));
                assert_eq!(
                    ent.modified, expected_mod,
                    "seed {seed} zip64={is_zip64} modified mismatch"
                );
            }

            // `max_entries` cap is strictly respected.
            let cap = 1 + rng.gen_range_usize(zspecs.len());
            let capped = peek_archive(&zbytes, cap).unwrap();
            assert!(capped.entries.len() <= cap);
            assert_eq!(capped.truncated, zspecs.len() > cap);

            // SFX-prefixed ZIP / ZIP64:
            // (a) Arbitrary MZ stub via `ZipArchive::parse` verifies offsets, flags, and unencrypted reads.
            let stub_len = 64 + rng.gen_range_usize(300);
            let mut sfx = vec![0x4Du8; stub_len];
            sfx[1] = 0x5A;
            sfx.extend_from_slice(&zbytes);
            let a = ZipArchive::parse(&sfx, 0, 100)
                .unwrap_or_else(|e| panic!("seed {seed} sfx zip64={is_zip64}: {e}"));
            assert_eq!(a.members.len(), zspecs.len());
            for (m, spec) in a.members.iter().zip(&zspecs) {
                assert_eq!(m.name, spec.name);
                assert_eq!(m.is_encrypted(), spec.encrypted);
                if !spec.encrypted {
                    assert_eq!(a.read(m, 1 << 20).unwrap(), spec.data);
                } else {
                    assert!(matches!(a.read(m, 1 << 20), Err(ZipError::Encrypted(_))));
                }
            }

            // (b) `PK\x03\x04`-prefixed stub via `peek_archive` exercises CD bias correction.
            let mut pk_stub = vec![0u8; stub_len];
            pk_stub[..4].copy_from_slice(b"PK\x03\x04");
            pk_stub.extend_from_slice(&zbytes);
            let s_pref = peek_archive(&pk_stub, 100).unwrap();
            assert_eq!(s_pref.entries.len(), zspecs.len());
            assert_eq!(s_pref.entries[0].header_offset, stub_len as u64);

            // Mutated / truncated ZIP never panics and obeys `max_entries`.
            let cut = rng.gen_range_usize(zbytes.len());
            if let Ok(sr) = peek_archive(&&zbytes[..cut], cap) {
                assert!(sr.entries.len() <= cap);
            }
            let mutated = mutate_payload(&mut rng, &zbytes);
            if let Ok(sr) = peek_archive(&mutated, cap) {
                assert!(sr.entries.len() <= cap);
            }
        }

        // 2. Randomized TAR (ustar + PAX) and `.tar.gz`.
        let n_tar = 2 + rng.gen_range_usize(3);
        let mut tspecs = Vec::with_capacity(n_tar);
        for i in 0..n_tar {
            let is_dir = i == 0 && rng.gen_bool();
            let use_pax = !is_dir && (i == 1 || rng.gen_bool());
            let name = if is_dir {
                format!("sub_{seed}/")
            } else if use_pax && i == 1 {
                format!("{}/pax_{seed}_{i}.bin", "nested_segment".repeat(8))
            } else {
                format!("sub_{seed}/item_{i}.txt")
            };
            let data = if is_dir {
                Vec::new()
            } else {
                let dlen = 16 + rng.gen_range_usize(700);
                rng.bytes(dlen)
            };
            let mtime = 1_600_000_000 + (rng.next_u64() % 100_000_000) as i64;
            tspecs.push(TarSpec {
                name,
                data,
                is_dir,
                mtime,
                use_pax,
            });
        }
        let tar = build_tar_with_specs(&tspecs);
        let tsum = peek_archive(&tar, 100).unwrap();
        assert_eq!(tsum.kind, ArchiveKind::Tar);
        assert_eq!(tsum.entries.len(), tspecs.len());
        for (ent, spec) in tsum.entries.iter().zip(&tspecs) {
            assert_eq!(ent.name, spec.name);
            assert_eq!(ent.uncompressed_size, spec.data.len() as u64);
            assert_eq!(ent.is_dir, spec.is_dir);
            assert_eq!(ent.modified, Some(spec.mtime));
            assert!(!ent.encrypted);
        }

        let tgz = build_gzip(&tar, Some("bundle.tar"), 1_710_000_000);
        let tgz_sum = peek_archive(&tgz, 100).unwrap();
        assert_eq!(tgz_sum.kind, ArchiveKind::TarGz);
        assert_eq!(tgz_sum.entries.len(), tspecs.len());
        for (ent, spec) in tgz_sum.entries.iter().zip(&tspecs) {
            assert_eq!(ent.name, spec.name);
            assert_eq!(ent.uncompressed_size, spec.data.len() as u64);
            assert_eq!(ent.modified, Some(spec.mtime));
            assert!(!ent.encrypted);
        }
        let tgz_cap = peek_archive(&tgz, 1).unwrap();
        assert!(tgz_cap.entries.len() <= 1);
        assert!(tgz_cap.truncated);

        // 3. Plain `.gz` with `peek_archive` and `peek_archive_named`.
        let plain_body = b"non-tar gzip body line\n".repeat(4 + rng.gen_range_usize(20));
        let has_fname = rng.gen_bool();
        let gz_mtime = if rng.gen_bool() {
            1_650_000_000 + seed as u32 * 37
        } else {
            0
        };
        let stored_name = format!("inner_{seed}.log");
        let gz = build_gzip(
            &plain_body,
            has_fname.then_some(stored_name.as_str()),
            gz_mtime,
        );
        let gz_sum = peek_archive_named(&gz, 10, "archive_fallback.csv.gz").unwrap();
        assert_eq!(gz_sum.kind, ArchiveKind::Gzip);
        assert_eq!(gz_sum.total_entries, 1);
        assert_eq!(gz_sum.entries.len(), 1);
        assert_eq!(gz_sum.entries[0].uncompressed_size, plain_body.len() as u64);
        assert_eq!(
            gz_sum.entries[0].name,
            if has_fname {
                stored_name.as_str()
            } else {
                "archive_fallback.csv"
            }
        );
        assert_eq!(
            gz_sum.entries[0].modified,
            (gz_mtime != 0).then_some(i64::from(gz_mtime))
        );
        assert!(!gz_sum.entries[0].encrypted);

        // Mutated TAR, `.tar.gz`, and `.gz` stay bounded and panic-free.
        for blob in [&tar, &tgz, &gz] {
            let m = mutate_payload(&mut rng, blob);
            if let Ok(sr) = peek_archive_named(&m, 5, "mut.gz") {
                assert!(sr.entries.len() <= 5);
            }
            let cut = rng.gen_range_usize(blob.len());
            if let Ok(sr) = peek_archive_named(&&blob[..cut], 5, "cut.gz") {
                assert!(sr.entries.len() <= 5);
            }
        }
    }

    assert!(
        start.elapsed() < Duration::from_secs(3),
        "archive_peek round-trip & mutation suite took {:?}",
        start.elapsed()
    );
}
