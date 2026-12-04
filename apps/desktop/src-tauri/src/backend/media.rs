//! Lightweight media inspection for previews: image dimensions, audio/video duration and
//! codec, PDF page counts. Everything works on byte ranges read straight from the
//! source; nothing is decoded.

/// Reads `len` bytes at `offset` of the entry being inspected (fewer at the end).
pub type ReadAt<'a> = &'a mut dyn FnMut(u64, usize) -> Option<Vec<u8>>;

fn be16(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_be_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn le16(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Sniffs the MIME type of common raster images from magic bytes, for best-effort
/// previews of misnamed or partially damaged photos.
pub fn sniff_image_mime(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\xFF\xD8\xFF") {
        Some("image/jpeg")
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else if head.starts_with(b"BM") {
        Some("image/bmp")
    } else {
        None
    }
}

/// Width, height and format name of an image from its first bytes.
pub fn image_info(head: &[u8]) -> Option<(u32, u32, &'static str)> {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some((be32(head, 16)?, be32(head, 20)?, "PNG"));
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some((le16(head, 6)?, le16(head, 8)?, "GIF"));
    }
    if head.starts_with(b"BM") {
        let w = le32(head, 18)?;
        let h = le32(head, 22)? as i32;
        return Some((w, h.unsigned_abs(), "BMP"));
    }
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        return match head.get(12..16)? {
            b"VP8 " => Some((le16(head, 26)? & 0x3FFF, le16(head, 28)? & 0x3FFF, "WebP")),
            b"VP8L" => {
                let b = le32(head, 21)?;
                Some(((b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1, "WebP"))
            }
            b"VP8X" => {
                let w = le32(head, 24)? & 0xFF_FFFF;
                let h = le32(head, 27)? & 0xFF_FFFF;
                Some((w + 1, h + 1, "WebP"))
            }
            _ => None,
        };
    }
    if head.starts_with(b"\xFF\xD8") {
        // Walk the JPEG markers up to the first start-of-frame.
        let mut i = 2usize;
        while i + 9 < head.len() {
            if *head.get(i)? != 0xFF {
                i += 1;
                continue;
            }
            let marker = *head.get(i + 1)?;
            if marker == 0xFF || marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker)
            {
                i += if marker == 0xFF { 1 } else { 2 };
                continue;
            }
            let len = be16(head, i + 2)? as usize;
            if len < 2 {
                return None;
            }
            let sof = matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
            if sof {
                return Some((be16(head, i + 7)?, be16(head, i + 5)?, "JPEG"));
            }
            i = i.checked_add(2)?.checked_add(len)?;
        }
        return None;
    }
    None
}

/// Duration, width, height and codec of an MP4/MOV/M4A file, from its `moov` box.
#[derive(Debug, Clone, PartialEq)]
pub struct MovieInfo {
    pub duration_sec: f64,
    pub width: u32,
    pub height: u32,
    pub video_codec: Option<String>,
    pub audio_codec: Option<String>,
}

fn boxes(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        let size = be32(data, pos)? as usize;
        let typ = data.get(pos.checked_add(4)?..pos.checked_add(8)?)?;
        let (hdr, size) = match size {
            1 => (
                16usize,
                usize::try_from(be64(data, pos.checked_add(8)?)?).ok()?,
            ),
            0 => (8usize, data.len().checked_sub(pos)?),
            s => (8usize, s),
        };
        if size < hdr {
            return None;
        }
        let body_start = pos.checked_add(hdr)?;
        let end = pos.checked_add(size)?;
        let body = data.get(body_start..end)?;
        pos = end;
        Some((typ, body))
    })
}

fn find_box<'a>(data: &'a [u8], path: &[&[u8; 4]]) -> Option<&'a [u8]> {
    let (first, rest) = path.split_first()?;
    let (_, body) = boxes(data).find(|(t, _)| t == first)?;
    if rest.is_empty() {
        Some(body)
    } else {
        find_box(body, rest)
    }
}

fn fourcc_name(cc: &[u8]) -> String {
    let s = String::from_utf8_lossy(cc).trim().to_string();
    match s.as_str() {
        "avc1" | "avc3" => "H.264".into(),
        "hvc1" | "hev1" => "HEVC".into(),
        "av01" => "AV1".into(),
        "vp09" => "VP9".into(),
        "mp4a" => "AAC".into(),
        "alac" => "ALAC".into(),
        "ac-3" => "AC-3".into(),
        "ec-3" => "E-AC-3".into(),
        "Opus" => "Opus".into(),
        "fLaC" => "FLAC".into(),
        "mp4v" => "MPEG-4".into(),
        "apcn" | "apch" | "apcs" | "apco" | "ap4h" => "ProRes".into(),
        "jpeg" => "Motion JPEG".into(),
        _ => s,
    }
}

/// Finds and parses the `moov` box by walking the top-level boxes with small reads.
pub fn movie_info(size: u64, read: ReadAt<'_>) -> Option<MovieInfo> {
    let mut pos = 0u64;
    let mut moov: Option<Vec<u8>> = None;
    for _ in 0..64 {
        if pos + 8 > size {
            break;
        }
        let hdr = read(pos, 16)?;
        let mut len = u64::from(be32(&hdr, 0)?);
        let typ = hdr.get(4..8)?;
        let mut hlen = 8;
        if len == 1 {
            len = be64(&hdr, 8)?;
            hlen = 16;
        } else if len == 0 {
            len = size - pos;
        }
        if len < hlen {
            break;
        }
        if typ == b"moov" {
            let body_len = usize::try_from((len - hlen).min(16 << 20)).ok()?;
            moov = Some(read(pos + hlen, body_len)?);
            break;
        }
        pos = pos.checked_add(len)?;
    }
    let moov = moov?;
    let mvhd = find_box(&moov, &[b"mvhd"])?;
    let (timescale, duration) = if mvhd.first() == Some(&1) {
        (be32(mvhd, 20)?, be64(mvhd, 24)?)
    } else {
        (be32(mvhd, 12)?, u64::from(be32(mvhd, 16)?))
    };
    let mut info = MovieInfo {
        duration_sec: if timescale > 0 {
            duration as f64 / f64::from(timescale)
        } else {
            0.0
        },
        width: 0,
        height: 0,
        video_codec: None,
        audio_codec: None,
    };
    for (t, trak) in boxes(&moov) {
        if t != b"trak" {
            continue;
        }
        let handler = find_box(trak, &[b"mdia", b"hdlr"]).and_then(|h| h.get(8..12));
        let codec = find_box(trak, &[b"mdia", b"minf", b"stbl", b"stsd"])
            .and_then(|s| s.get(12..16))
            .map(fourcc_name);
        match handler {
            Some(b"vide") => {
                if let Some(tkhd) = find_box(trak, &[b"tkhd"]) {
                    let base = if tkhd.first() == Some(&1) { 88 } else { 76 };
                    info.width = be32(tkhd, base).unwrap_or(0) >> 16;
                    info.height = be32(tkhd, base + 4).unwrap_or(0) >> 16;
                }
                info.video_codec = info.video_codec.or(codec);
            }
            Some(b"soun") => info.audio_codec = info.audio_codec.or(codec),
            _ => {}
        }
    }
    Some(info)
}

/// Duration (seconds) and codec of a WAV, FLAC or MP3 file from its first bytes.
pub fn audio_info(head: &[u8], size: u64) -> Option<(f64, String)> {
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WAVE") {
        let mut pos = 12usize;
        let mut byte_rate = 0u32;
        let mut format = 0u32;
        while pos + 8 <= head.len() {
            let id = head.get(pos..pos + 4)?;
            let len = le32(head, pos + 4)? as usize;
            if id == b"fmt " {
                format = le16(head, pos + 8)?;
                byte_rate = le32(head, pos + 16)?;
            } else if id == b"data" && byte_rate > 0 {
                let data = (len as u64).min(size.saturating_sub(pos as u64 + 8));
                let codec = if format == 3 { "PCM float" } else { "PCM" };
                return Some((data as f64 / f64::from(byte_rate), codec.into()));
            }
            pos += 8 + len + (len & 1);
        }
        return None;
    }
    if head.starts_with(b"fLaC") {
        // STREAMINFO: sample rate (20 bits) and total samples (36 bits).
        let b = head.get(8 + 10..8 + 18)?;
        let rate = (u32::from(*b.first()?) << 12)
            | (u32::from(*b.get(1)?) << 4)
            | (u32::from(*b.get(2)?) >> 4);
        let total = (u64::from(*b.get(3)? & 0x0F) << 32) | u64::from(be32(b, 4)?);
        if rate == 0 {
            return None;
        }
        return Some((total as f64 / f64::from(rate), "FLAC".into()));
    }
    // MP3: skip an ID3v2 tag, then estimate from the first frame's bitrate.
    let mut start = 0usize;
    if head.starts_with(b"ID3") {
        let s = head.get(6..10)?;
        let tag = s
            .iter()
            .fold(0usize, |a, b| (a << 7) | usize::from(b & 0x7F));
        start = 10 + tag;
    }
    let frame = head.get(start..start + 4)?;
    if frame.first() != Some(&0xFF) || frame.get(1).is_none_or(|b| b & 0xE0 != 0xE0) {
        return None;
    }
    let version = (frame.get(1)? >> 3) & 0x03; // 3 = MPEG-1
    let layer = (frame.get(1)? >> 1) & 0x03; // 1 = layer III
    let idx = usize::from(frame.get(2)? >> 4);
    const V1L3: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const V2L3: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    if layer != 1 {
        return None;
    }
    let kbps = if version == 3 {
        V1L3.get(idx)?
    } else {
        V2L3.get(idx)?
    };
    if *kbps == 0 {
        return None;
    }
    let audio = size.saturating_sub(start as u64);
    Some((
        audio as f64 * 8.0 / (f64::from(*kbps) * 1000.0),
        "MP3".into(),
    ))
}

/// Peak levels (0..1) of 16-bit PCM WAV data, `n` buckets.
pub fn wav_peaks(head: &[u8], n: usize) -> Vec<f64> {
    let Some(data_at) = head.windows(4).position(|w| w == b"data") else {
        return Vec::new();
    };
    let Some(samples) = head.get(data_at + 8..) else {
        return Vec::new();
    };
    let count = samples.len() / 2;
    if count == 0 || n == 0 {
        return Vec::new();
    }
    let per = count.div_ceil(n);
    samples
        .chunks(per * 2)
        .map(|c| {
            c.as_chunks::<2>()
                .0
                .iter()
                .map(|s| f64::from(i16::from_le_bytes(*s).unsigned_abs()) / 32768.0)
                .fold(0.0, f64::max)
        })
        .collect()
}

/// Number of pages in a PDF (`/Type /Page` objects), from its bytes.
pub fn pdf_page_count(data: &[u8]) -> Option<u32> {
    let mut n = 0u32;
    let mut i = 0usize;
    while let Some(p) = data
        .get(i..)
        .and_then(|d| d.windows(5).position(|w| w == b"/Type"))
    {
        let mut j = i + p + 5;
        while data.get(j).is_some_and(|c| c.is_ascii_whitespace()) {
            j += 1;
        }
        if data.get(j..j + 5) == Some(b"/Page")
            && !data.get(j + 5).is_some_and(|c| c.is_ascii_alphanumeric())
        {
            n += 1;
        }
        i = j;
    }
    (n > 0).then_some(n)
}

/// `/Title (...)` from a PDF's info dictionary, when it is plain text.
pub fn pdf_title(data: &[u8]) -> Option<String> {
    let at = data.windows(7).position(|w| w == b"/Title ")? + 7;
    let rest = data.get(at..)?;
    if rest.first() != Some(&b'(') {
        return None;
    }
    let end = rest.iter().position(|&c| c == b')')?;
    let t = String::from_utf8_lossy(rest.get(1..end)?)
        .trim()
        .to_string();
    (!t.is_empty() && t.len() < 200).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_and_gif_sizes() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        assert_eq!(image_info(&png), Some((640, 480, "PNG")));
        let gif = b"GIF89a\x40\x01\xF0\x00";
        assert_eq!(image_info(gif), Some((320, 240, "GIF")));
    }

    #[test]
    fn jpeg_size_from_sof() {
        let mut j = b"\xFF\xD8\xFF\xE0\x00\x04ab".to_vec();
        j.extend_from_slice(b"\xFF\xC0\x00\x11\x08\x01\xE0\x02\x80\x03");
        j.extend_from_slice(&[0; 16]);
        assert_eq!(image_info(&j), Some((640, 480, "JPEG")));
    }

    #[test]
    fn wav_duration() {
        let mut w = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        w.extend_from_slice(&8000u32.to_le_bytes());
        w.extend_from_slice(&16000u32.to_le_bytes());
        w.extend_from_slice(b"\x02\0\x10\0data");
        w.extend_from_slice(&32000u32.to_le_bytes());
        w.extend(vec![0u8; 64]);
        let (d, codec) = audio_info(&w, 44 + 32000).unwrap();
        assert!((d - 2.0).abs() < 1e-9);
        assert_eq!(codec, "PCM");
        assert_eq!(wav_peaks(&w, 4).len(), 4);
    }

    #[test]
    fn mp4_moov() {
        fn bx(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
            let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
            v.extend_from_slice(t);
            v.extend_from_slice(body);
            v
        }
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&600u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&3000u32.to_be_bytes());
        let mut tkhd = vec![0u8; 84];
        tkhd[76..80].copy_from_slice(&(1920u32 << 16).to_be_bytes());
        tkhd[80..84].copy_from_slice(&(1080u32 << 16).to_be_bytes());
        let mut hdlr = vec![0u8; 24];
        hdlr[8..12].copy_from_slice(b"vide");
        let mut stsd = vec![0u8; 16];
        stsd[12..16].copy_from_slice(b"avc1");
        let stbl = bx(b"stbl", &bx(b"stsd", &stsd));
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &[bx(b"hdlr", &hdlr), minf].concat());
        let trak = bx(b"trak", &[bx(b"tkhd", &tkhd), mdia].concat());
        let moov = bx(b"moov", &[bx(b"mvhd", &mvhd), trak].concat());
        let file = [bx(b"ftyp", b"isom\0\0\0\0"), bx(b"mdat", &[1; 100]), moov].concat();
        let size = file.len() as u64;
        let mut read = |o: u64, n: usize| {
            let o = o as usize;
            file.get(o..(o + n).min(file.len())).map(<[u8]>::to_vec)
        };
        let info = movie_info(size, &mut read).unwrap();
        assert!((info.duration_sec - 5.0).abs() < 1e-9);
        assert_eq!((info.width, info.height), (1920, 1080));
        assert_eq!(info.video_codec.as_deref(), Some("H.264"));
    }

    #[test]
    fn pdf_pages() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Pages /Count 2 >>\n2 0 obj << /Type /Page >>\n3 0 obj <</Type/Page/Parent 1 0 R>>\n/Title (Quarterly report)";
        assert_eq!(pdf_page_count(pdf), Some(2));
        assert_eq!(pdf_title(pdf).as_deref(), Some("Quarterly report"));
        assert_eq!(pdf_page_count(b"%PDF-1.7"), None);
    }
}
