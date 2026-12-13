//! Deterministic property suite of archive and Office previews (Track A9): randomized
//! ZIP (stored, deflated, ZIP64, self-extractor prefixes, lying sizes), TAR (ustar, GNU,
//! pax, hostile lengths), gzip (concatenated, cut short, bombs) and DOCX / XLSX / PPTX
//! packages, plus random byte mutations of all of them.
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod prop_support;

use bib_engine::preview::archive::{list_gzip, list_tar, list_zip, ArchiveFormat, MAX_ENTRIES};
use bib_engine::preview::office::{
    extract_office, OfficeKind, OfficePreview, MAX_COLS, MAX_ROWS, MAX_SHEETS, MAX_SLIDES, MAX_TEXT,
};
use bib_engine::{extract_document_preview, DocumentPreview};
use bib_io::checksum::crc32_ieee as crc32;
use prop_support::Rng;

// ------------------------------------------------------------------ builders

#[derive(Debug, Clone)]
struct Member {
    name: String,
    data: Vec<u8>,
    deflate: bool,
}

fn member(name: &str, data: &[u8], deflate: bool) -> Member {
    Member {
        name: name.into(),
        data: data.to_vec(),
        deflate,
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ZipShape {
    /// Write every size and offset through ZIP64 fields and records.
    zip64: bool,
    /// Bytes of a self-extractor stub in front (offsets not adjusted).
    prefix: usize,
}

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn le64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// A ZIP archive of `members`, plus each member's central directory header offset
/// (to tamper with it).
fn build_zip(members: &[Member], shape: ZipShape) -> (Vec<u8>, Vec<usize>) {
    let mut out = vec![0x4Du8; shape.prefix];
    let base = shape.prefix;
    let mut cd = Vec::new();
    let mut cd_at = Vec::new();
    for m in members {
        let body = if m.deflate {
            miniz_oxide::deflate::compress_to_vec(&m.data, 6)
        } else {
            m.data.clone()
        };
        let method: u16 = if m.deflate { 8 } else { 0 };
        let crc = crc32(&m.data);
        let lho = (out.len() - base) as u64;
        let (c32, u32_, o32) = if shape.zip64 {
            (u32::MAX, u32::MAX, u32::MAX)
        } else {
            (body.len() as u32, m.data.len() as u32, lho as u32)
        };
        let mut lextra = Vec::new();
        if shape.zip64 {
            le16(&mut lextra, 1);
            le16(&mut lextra, 16);
            le64(&mut lextra, m.data.len() as u64);
            le64(&mut lextra, body.len() as u64);
        }
        out.extend_from_slice(b"PK\x03\x04");
        le16(&mut out, 45);
        le16(&mut out, 0x0800);
        le16(&mut out, method);
        le16(&mut out, 0x6000);
        le16(&mut out, 0x5821);
        le32(&mut out, crc);
        le32(&mut out, c32);
        le32(&mut out, u32_);
        le16(&mut out, m.name.len() as u16);
        le16(&mut out, lextra.len() as u16);
        out.extend_from_slice(m.name.as_bytes());
        out.extend_from_slice(&lextra);
        out.extend_from_slice(&body);
        let mut cextra = Vec::new();
        if shape.zip64 {
            le16(&mut cextra, 1);
            le16(&mut cextra, 24);
            le64(&mut cextra, m.data.len() as u64);
            le64(&mut cextra, body.len() as u64);
            le64(&mut cextra, lho);
        }
        cd_at.push(cd.len());
        cd.extend_from_slice(b"PK\x01\x02");
        le16(&mut cd, 45);
        le16(&mut cd, 45);
        le16(&mut cd, 0x0800);
        le16(&mut cd, method);
        le16(&mut cd, 0x6000);
        le16(&mut cd, 0x5821);
        le32(&mut cd, crc);
        le32(&mut cd, c32);
        le32(&mut cd, u32_);
        le16(&mut cd, m.name.len() as u16);
        le16(&mut cd, cextra.len() as u16);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le16(&mut cd, 0);
        le32(&mut cd, if m.name.ends_with('/') { 0x10 } else { 0 });
        le32(&mut cd, o32);
        cd.extend_from_slice(m.name.as_bytes());
        cd.extend_from_slice(&cextra);
    }
    let cd_off = (out.len() - base) as u64;
    let cd_start = out.len();
    out.extend_from_slice(&cd);
    let n = members.len() as u64;
    if shape.zip64 {
        let rec = (out.len() - base) as u64;
        out.extend_from_slice(b"PK\x06\x06");
        le64(&mut out, 44);
        le16(&mut out, 45);
        le16(&mut out, 45);
        le32(&mut out, 0);
        le32(&mut out, 0);
        le64(&mut out, n);
        le64(&mut out, n);
        le64(&mut out, cd.len() as u64);
        le64(&mut out, cd_off);
        out.extend_from_slice(b"PK\x06\x07");
        le32(&mut out, 0);
        le64(&mut out, rec);
        le32(&mut out, 1);
    }
    out.extend_from_slice(b"PK\x05\x06");
    le32(&mut out, 0);
    let (n16, size32, off32) = if shape.zip64 {
        (u16::MAX, u32::MAX, u32::MAX)
    } else {
        (n as u16, cd.len() as u32, cd_off as u32)
    };
    le16(&mut out, n16);
    le16(&mut out, n16);
    le32(&mut out, size32);
    le32(&mut out, off32);
    le16(&mut out, 0);
    (out, cd_at.into_iter().map(|c| c + cd_start).collect())
}

fn zip(members: &[Member]) -> Vec<u8> {
    build_zip(members, ZipShape::default()).0
}

/// One 512-byte tar header (ustar) with a valid checksum.
fn tar_header(name: &str, size_field: &[u8], typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name.as_bytes()[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..124 + size_field.len()].copy_from_slice(size_field);
    h[136..148].copy_from_slice(b"14544264000\0");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn octal_size(n: u64) -> Vec<u8> {
    format!("{n:011o}\0").into_bytes()
}

fn tar_push(out: &mut Vec<u8>, name: &str, data: &[u8], typeflag: u8) {
    out.extend_from_slice(&tar_header(name, &octal_size(data.len() as u64), typeflag));
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
}

fn pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    while format!("{len}{body}").len() != len {
        len += 1;
    }
    format!("{len}{body}")
}

fn gzip_member(data: &[u8], name: Option<&str>) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, if name.is_some() { 0x08 } else { 0 }];
    out.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    out.extend_from_slice(&[0, 3]);
    if let Some(n) = name {
        out.extend_from_slice(n.as_bytes());
        out.push(0);
    }
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn random_text(rng: &mut Rng) -> String {
    const WORDS: [&str; 10] = [
        "alpha",
        "Beta",
        "R&D",
        "<tag>",
        "naïve",
        "日本語",
        "x>y",
        "50%",
        "tab\tbed",
        "\"q\"",
    ];
    let n = rng.range(1, 6);
    (0..n)
        .map(|_| *rng.pick(&WORDS))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ bounds

fn assert_office_bounded(p: &OfficePreview) {
    let mut text = p.title.as_ref().map_or(0, String::len);
    for s in &p.sections {
        text += s.title.as_ref().map_or(0, String::len);
        text += s.paragraphs.iter().map(String::len).sum::<usize>();
    }
    assert!(p.sheets.len() <= MAX_SHEETS);
    for sh in &p.sheets {
        assert!(sh.rows.len() <= MAX_ROWS);
        for r in &sh.rows {
            assert!(r.len() <= MAX_COLS);
            text += r.iter().map(String::len).sum::<usize>();
        }
    }
    // Slide headings ("Slide N: ") are added on top of the text budget.
    assert!(p.sections.len() <= MAX_SLIDES.max(1) + 1 || p.kind != OfficeKind::Presentation);
    assert!(
        text <= MAX_TEXT + 16 * (MAX_SLIDES + 1),
        "{text} bytes of text"
    );
}

fn assert_bounded(doc: &DocumentPreview) {
    match doc {
        DocumentPreview::Archive(a) => {
            assert!(a.entries.len() <= MAX_ENTRIES);
            assert!(a.entries.iter().all(|e| e.path.len() <= 4096));
            assert!(!a
                .entries
                .iter()
                .any(|e| e.path.chars().any(char::is_control)));
        }
        DocumentPreview::Office(o) => assert_office_bounded(o),
    }
}

// ------------------------------------------------------------------ ZIP

#[test]
fn zip_listings_round_trip_every_shape() {
    let mut rng = Rng::new(0xA9_0001);
    for trial in 0..60 {
        let n = rng.range(0, 12) as usize;
        let members: Vec<Member> = (0..n)
            .map(|i| {
                let dir = rng.chance(1, 6);
                let name = if dir {
                    format!("folder{i}/")
                } else {
                    format!(
                        "{}/f{i}.{}",
                        rng.pick(&["a", "b/c", "日本"]),
                        rng.pick(&["txt", "bin"])
                    )
                };
                let len = if dir { 0 } else { rng.below(5000) as usize };
                let data = if rng.chance(1, 2) {
                    rng.bytes(len)
                } else {
                    vec![b'z'; len]
                };
                member(&name, &data, !dir && rng.chance(1, 2))
            })
            .collect();
        let shape = ZipShape {
            zip64: rng.chance(1, 2),
            prefix: if rng.chance(1, 3) {
                rng.range(1, 3000) as usize
            } else {
                0
            },
        };
        let (z, _) = build_zip(&members, shape);
        let p = list_zip(&z, 0).unwrap_or_else(|e| panic!("trial {trial} {shape:?}: {e}"));
        assert_eq!(p.format, ArchiveFormat::Zip);
        assert_eq!(p.total_entries, n as u64, "trial {trial} {shape:?}");
        assert!(!p.truncated && p.warnings.is_empty(), "{p:?}");
        for (e, m) in p.entries.iter().zip(&members) {
            assert_eq!(e.path, m.name);
            assert_eq!(e.size, m.data.len() as u64);
            assert_eq!(e.is_dir, m.name.ends_with('/'));
            // DOS 2024-01-01 12:00:00, read as UTC.
            assert_eq!(e.modified, Some(1_704_110_400_000));
            assert!(!e.encrypted);
        }
        let total: u64 = members.iter().map(|m| m.data.len() as u64).sum();
        assert_eq!(p.total_size, total);
        // Listed from the tail only (central directory and end records).
        if n > 0 && !shape.zip64 && shape.prefix == 0 {
            let cut = z.len() - 22 - members.iter().map(|m| 46 + m.name.len()).sum::<usize>();
            let tail = list_zip(&z[cut..], cut as u64).unwrap();
            assert_eq!(tail.entries, p.entries);
        }
    }
}

#[test]
fn lying_sizes_and_bombs_in_packages_are_refused_not_inflated() {
    let mut rng = Rng::new(0xA9_0002);
    let body = |text: &str| {
        format!(
            "<w:document xmlns:w=\"w\"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>",
            xml_escape(text)
        )
    };
    for trial in 0..24 {
        let text = random_text(&mut rng);
        let mut doc = body(&text).into_bytes();
        let bomb = trial % 8 == 0;
        if bomb {
            // A part padded to 17 MiB of whitespace: over the 16 MiB part limit.
            doc.splice(5..5, std::iter::repeat_n(b' ', 17 << 20));
        }
        let members = vec![
            member("[Content_Types].xml", b"<Types/>", false),
            member("word/document.xml", &doc, true),
        ];
        let (mut z, cd_at) = build_zip(&members, ZipShape::default());
        let lie = rng.below(3);
        let cd = cd_at[1];
        match lie {
            // The central directory claims fewer bytes than the part inflates to.
            1 => z[cd + 24..cd + 28].copy_from_slice(&(rng.below(100) as u32).to_le_bytes()),
            // ...or more.
            2 => {
                let more = doc.len() as u32 + 1 + rng.below(1000) as u32;
                z[cd + 24..cd + 28].copy_from_slice(&more.to_le_bytes());
            }
            _ => {}
        }
        let r = extract_office(&z);
        match (bomb, lie) {
            (false, 0) => {
                let p = r.unwrap();
                assert_eq!(p.sections[0].paragraphs, vec![text.trim().to_string()]);
            }
            _ => assert!(r.is_err(), "trial {trial}: bomb {bomb} lie {lie}"),
        }
        // The listing still works and reports what the directory says.
        let listed = list_zip(&z, 0).unwrap();
        assert_eq!(listed.entries.len(), 2);
    }
}

// ------------------------------------------------------------------ TAR

#[test]
fn tar_listings_round_trip_and_survive_hostile_lengths() {
    let mut rng = Rng::new(0xA9_0003);
    for trial in 0..80 {
        let mut t = Vec::new();
        let mut want: Vec<(String, u64, bool)> = Vec::new();
        for i in 0..rng.range(1, 8) {
            match rng.below(4) {
                0 => {
                    let name = format!("dir{i}/");
                    tar_push(&mut t, &name, b"", b'5');
                    want.push((name, 0, true));
                }
                // A GNU long name.
                1 => {
                    let long =
                        format!("{}/long{i}.bin", "deep/".repeat(rng.range(20, 60) as usize));
                    let mut name = long.clone().into_bytes();
                    name.push(0);
                    tar_push(&mut t, "././@LongLink", &name, b'L');
                    let data = {
                        let n = rng.below(1500) as usize;
                        rng.bytes(n)
                    };
                    tar_push(&mut t, "short", &data, b'0');
                    want.push((long, data.len() as u64, false));
                }
                // A pax header naming the path (Unicode) and the size.
                2 => {
                    let path = format!("pax/日本-{i}.txt");
                    let data = {
                        let n = rng.below(1500) as usize;
                        rng.bytes(n)
                    };
                    let rec =
                        pax_record("path", &path) + &pax_record("size", &data.len().to_string());
                    tar_push(&mut t, "PaxHeader", rec.as_bytes(), b'x');
                    tar_push(&mut t, "ignored", &data, b'0');
                    want.push((path, data.len() as u64, false));
                }
                _ => {
                    let name = format!("f{i}.dat");
                    let data = {
                        let n = rng.below(3000) as usize;
                        rng.bytes(n)
                    };
                    tar_push(&mut t, &name, &data, b'0');
                    want.push((name, data.len() as u64, false));
                }
            }
        }
        let complete = t.len();
        t.extend_from_slice(&[0u8; 1024]);
        let p = list_tar(&t).unwrap_or_else(|e| panic!("trial {trial}: {e}"));
        let got: Vec<(String, u64, bool)> = p
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.size, e.is_dir))
            .collect();
        assert_eq!(got, want, "trial {trial}");
        assert_eq!(p.total_entries, want.len() as u64);
        assert!(!p.truncated, "trial {trial}: {p:?}");
        // The same inside gzip.
        let gz = gzip_member(&t, None);
        let g = list_gzip(&gz, "x.tgz").unwrap();
        assert_eq!(g.format, ArchiveFormat::TarGz);
        assert_eq!(g.entries, p.entries);
        // Cut anywhere: never more than the full listing, marked truncated when a
        // member was cut.
        let cut = rng.usize(complete);
        if let Ok(c) = list_tar(&t[..cut]) {
            assert!(c.entries.len() <= want.len());
            assert!(
                c.truncated || cut.is_multiple_of(512),
                "trial {trial} cut {cut}: {c:?}"
            );
        }
        // A hostile size field after the good members: negative or huge base-256,
        // all-ones octal. Never a panic or an unbounded listing.
        let mut h = t[..complete].to_vec();
        let field: Vec<u8> = match rng.below(3) {
            0 => vec![0xFF; 12],
            1 => {
                let mut f = vec![0x80];
                f.extend(rng.bytes(11));
                f
            }
            _ => b"77777777777\0".to_vec(),
        };
        h.extend_from_slice(&tar_header("evil.bin", &field, b'0'));
        h.extend({
            let n = rng.below(2048) as usize;
            rng.bytes(n)
        });
        if let Ok(e) = list_tar(&h) {
            assert!(e.entries.len() <= want.len() + 1);
            assert!(e.truncated || e.entries.len() == want.len() + 1);
        }
    }
}

// ------------------------------------------------------------------ gzip

#[test]
fn gzip_concatenated_cut_short_and_bombs_are_bounded() {
    let mut rng = Rng::new(0xA9_0004);
    for trial in 0..30 {
        let a = {
            let n = rng.below(20_000) as usize;
            rng.bytes(n)
        };
        let b = {
            let n = rng.below(20_000) as usize;
            rng.bytes(n)
        };
        let mut gz = gzip_member(&a, rng.chance(1, 2).then_some("inner.log"));
        let one = gz.len();
        if rng.chance(1, 2) {
            gz.extend(gzip_member(&b, None));
        }
        let p = list_gzip(&gz, "data.log.gz").unwrap();
        assert_eq!(p.format, ArchiveFormat::Gzip);
        assert_eq!(p.entries.len(), 1);
        assert!(p.entries[0].size >= a.len() as u64, "trial {trial}");
        assert!(["inner.log", "data.log"].contains(&p.entries[0].path.as_str()));
        // Cut inside the first member's deflate stream.
        let cut = rng.range(10, one as u64 - 9) as usize;
        if let Ok(c) = list_gzip(&gz[..cut], "data.log.gz") {
            assert!(c.truncated, "trial {trial} cut {cut}");
        }
    }
    // A bomb: 40 MiB of zeros in 40 KiB. Inflating stops at the carver's cap.
    let gz = gzip_member(&vec![0u8; 40 << 20], None);
    let p = list_gzip(&gz, "zeros.gz").unwrap();
    assert!(p.truncated && !p.warnings.is_empty());
    let t = std::iter::repeat_n(b'a', 34 << 20).collect::<Vec<u8>>();
    let mut tar = Vec::new();
    tar_push(&mut tar, "big.txt", &t, b'0');
    tar_push(&mut tar, "after.txt", b"x", b'0');
    let p = list_gzip(&gzip_member(&tar, None), "big.tgz").unwrap();
    assert_eq!(p.format, ArchiveFormat::TarGz);
    assert!(
        p.truncated,
        "the second member lies past the inflate cap: {p:?}"
    );
}

// ------------------------------------------------------------------ Office

#[test]
fn docx_paragraphs_round_trip_without_entity_expansion() {
    let mut rng = Rng::new(0xA9_0005);
    for trial in 0..40 {
        let paras: Vec<String> = (0..rng.range(1, 12))
            .map(|_| random_text(&mut rng))
            .collect();
        let mut xml = String::from("<?xml version=\"1.0\"?>");
        if rng.chance(1, 2) {
            xml.push_str("<!DOCTYPE w:document [<!ENTITY boom \"BOOM\"><!ENTITY x SYSTEM \"file:///etc/passwd\">]>");
        }
        xml.push_str("<w:document xmlns:w=\"w\"><w:body>");
        for p in &paras {
            xml.push_str(&format!(
                "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                xml_escape(p)
            ));
        }
        xml.push_str("<w:p><w:r><w:t>&boom;&x;</w:t></w:r></w:p></w:body></w:document>");
        let z = zip(&[
            member("[Content_Types].xml", b"<Types/>", false),
            member("word/document.xml", xml.as_bytes(), rng.chance(1, 2)),
        ]);
        let doc = extract_document_preview("report.docx", &z)
            .unwrap()
            .unwrap();
        let DocumentPreview::Office(p) = doc else {
            panic!("trial {trial}: not an office preview");
        };
        assert_eq!(p.kind, OfficeKind::Document);
        let mut want: Vec<String> = paras.iter().map(|p| p.trim().to_string()).collect();
        want.push("&boom;&x;".into());
        assert_eq!(p.sections[0].paragraphs, want, "trial {trial}");
        assert!(!p.truncated);
    }
}

fn column_name(mut c: usize) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b'A' + (c % 26) as u8);
        if c < 26 {
            break;
        }
        c = c / 26 - 1;
    }
    s.reverse();
    String::from_utf8(s).unwrap()
}

#[test]
fn xlsx_sparse_cells_keep_their_coordinates_within_the_caps() {
    let mut rng = Rng::new(0xA9_0006);
    for trial in 0..40 {
        let mut xml = String::from("<worksheet><sheetData>");
        let mut grid: Vec<Vec<String>> = Vec::new();
        let mut cut = false;
        let mut r = 0usize;
        for _ in 0..rng.range(1, 30) {
            r += 1 + {
                let cap = if rng.chance(1, 8) { 120 } else { 4 };
                rng.usize(cap)
            };
            xml.push_str(&format!("<row r=\"{r}\">"));
            let mut c = 0usize;
            let mut row = Vec::new();
            for _ in 0..rng.range(0, 6) {
                c += {
                    let cap = if rng.chance(1, 8) { 40 } else { 3 };
                    rng.usize(cap)
                };
                let v = format!("v{r}_{c}");
                xml.push_str(&format!(
                    "<c r=\"{}{r}\" t=\"inlineStr\"><is><t>{v}</t></is></c>",
                    column_name(c)
                ));
                if c < MAX_COLS {
                    row.resize(c + 1, String::new());
                    row[c] = v;
                } else {
                    cut = true;
                }
                c += 1;
            }
            xml.push_str("</row>");
            if r <= MAX_ROWS {
                grid.resize(r - 1, Vec::new());
                grid.push(row);
            } else {
                cut = true;
                break;
            }
        }
        // Hostile row numbers end the sheet without a panic.
        let hostile = *rng.pick(&[
            "18446744073709551615",
            "18446744073709551616",
            "0",
            "-1",
            "99999999999999999999999",
        ]);
        xml.push_str(&format!(
            "<row r=\"{hostile}\"><c r=\"A1\"><v>9</v></c></row>"
        ));
        xml.push_str("</sheetData></worksheet>");
        let z = zip(&[
            member("[Content_Types].xml", b"<Types/>", false),
            member("xl/workbook.xml", b"<workbook/>", false),
            member("xl/worksheets/sheet1.xml", xml.as_bytes(), true),
        ]);
        let p = extract_office(&z).unwrap();
        assert_office_bounded(&p);
        let sheet = &p.sheets[0];
        assert!(sheet.rows.len() >= grid.len(), "trial {trial}");
        assert_eq!(&sheet.rows[..grid.len()], &grid[..], "trial {trial}");
        if cut {
            assert!(sheet.truncated && p.truncated, "trial {trial}");
        }
    }
}

fn pptx(order: &[usize], slides: usize, sibling_attrs: bool) -> Vec<u8> {
    let mut pres = String::from("<p:presentation xmlns:p=\"p\" xmlns:r=\"r\"><p:sldIdLst>");
    for (k, &s) in order.iter().enumerate() {
        if sibling_attrs {
            // Another namespace's `id` right before the relationship id.
            pres.push_str(&format!(
                "<p:sldId p:id=\"rId{}\" id=\"{}\" r:id=\"rId{}\"/>",
                (s + 1) % slides + 1,
                256 + k,
                s + 1
            ));
        } else {
            pres.push_str(&format!(
                "<p:sldId id=\"{}\" r:id=\"rId{}\"/>",
                256 + k,
                s + 1
            ));
        }
    }
    pres.push_str("</p:sldIdLst></p:presentation>");
    let mut rels = String::from("<Relationships>");
    for s in 0..slides {
        rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Target=\"slides/slide{}.xml\"/>",
            s + 1,
            s + 1
        ));
    }
    rels.push_str("</Relationships>");
    let mut members = vec![
        member("[Content_Types].xml", b"<Types/>", false),
        member("ppt/presentation.xml", pres.as_bytes(), true),
        member("ppt/_rels/presentation.xml.rels", rels.as_bytes(), true),
    ];
    for s in 0..slides {
        let xml = format!(
            "<p:sld xmlns:a=\"a\" xmlns:p=\"p\"><p:cSld><p:spTree><p:sp><p:nvSpPr><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>T{s}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
        );
        members.push(member(
            &format!("ppt/slides/slide{}.xml", s + 1),
            xml.as_bytes(),
            true,
        ));
    }
    zip(&members)
}

#[test]
fn pptx_slides_follow_the_presentation_order() {
    let mut rng = Rng::new(0xA9_0007);
    for trial in 0..40 {
        let n = rng.range(1, 9) as usize;
        let mut order: Vec<usize> = (0..n).collect();
        rng.shuffle(&mut order);
        let p = extract_office(&pptx(&order, n, rng.chance(1, 2))).unwrap();
        let titles: Vec<String> = p
            .sections
            .iter()
            .map(|s| s.title.clone().unwrap())
            .collect();
        let want: Vec<String> = order
            .iter()
            .enumerate()
            .map(|(k, s)| format!("Slide {}: T{s}", k + 1))
            .collect();
        assert_eq!(titles, want, "trial {trial}");
    }
    // The same slide referenced over and over stops at the slide cap.
    let order = vec![0usize; MAX_SLIDES + 50];
    let p = extract_office(&pptx(&order, 1, true)).unwrap();
    assert_eq!(p.sections.len(), MAX_SLIDES);
    assert!(p.truncated);
    assert_office_bounded(&p);
}

// ------------------------------------------------------------------ mutations

#[test]
fn random_mutations_never_panic_and_stay_bounded() {
    let mut rng = Rng::new(0xA9_0008);
    let mut t = Vec::new();
    tar_push(&mut t, "a.txt", b"hello", b'0');
    tar_push(&mut t, "b/", b"", b'5');
    t.extend_from_slice(&[0u8; 1024]);
    let docx = zip(&[
        member("[Content_Types].xml", b"<Types/>", false),
        member(
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>Hi there</w:t></w:r></w:p></w:body></w:document>",
            true,
        ),
    ]);
    let xlsx = zip(&[
        member("[Content_Types].xml", b"<Types/>", false),
        member("xl/workbook.xml", b"<workbook/>", false),
        member(
            "xl/worksheets/sheet1.xml",
            b"<worksheet><sheetData><row r=\"2\"><c r=\"B2\" t=\"inlineStr\"><is><t>x</t></is></c></row></sheetData></worksheet>",
            true,
        ),
    ]);
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("a.docx", docx),
        ("b.xlsx", xlsx),
        ("c.pptx", pptx(&[1, 0, 2], 3, true)),
        (
            "d.zip",
            build_zip(
                &[member("x/y.bin", &[7u8; 900], true)],
                ZipShape {
                    zip64: true,
                    prefix: 100,
                },
            )
            .0,
        ),
        ("e.tar", t.clone()),
        ("f.tgz", gzip_member(&t, Some("f.tar"))),
        ("g.gz", gzip_member(b"plain words", None)),
    ];
    for round in 0..600 {
        let (name, base) = rng.pick(&seeds);
        let mut d = base.clone();
        for _ in 0..rng.range(1, 6) {
            match rng.below(4) {
                0 if !d.is_empty() => {
                    let i = rng.usize(d.len());
                    d[i] ^= 1 << rng.below(8);
                }
                1 if !d.is_empty() => {
                    let i = rng.usize(d.len());
                    d[i] = *rng.pick(&[0x00, 0xFF, 0x80, b'<', b'&']);
                }
                2 => {
                    let cut = rng.usize(d.len() + 1);
                    d.truncate(cut);
                }
                _ => {
                    let i = rng.usize(d.len() + 1);
                    let junk = {
                        let n = rng.range(1, 64) as usize;
                        rng.bytes(n)
                    };
                    d.splice(i..i, junk);
                }
            }
        }
        if let Ok(Some(doc)) = extract_document_preview(name, &d) {
            assert_bounded(&doc);
        }
        let _ = round;
    }
}
