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

/// The EXIF thumbnail of a JPEG (the `JPEGInterchangeFormat` of `IFD1`) and the
/// image's EXIF orientation (1-8), from the head of the file: APP1 holds at most 64 KiB
/// and comes before the image data, so the first ~72 KiB always contain it. `None` when
/// the file has no EXIF thumbnail.
pub fn jpeg_exif_thumbnail(head: &[u8]) -> Option<(&[u8], Option<u8>)> {
    if head.get(..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut pos = 2usize;
    for _ in 0..64 {
        if *head.get(pos)? != 0xFF {
            return None;
        }
        let mut m = pos + 1;
        while *head.get(m)? == 0xFF {
            m += 1;
        }
        let marker = *head.get(m)?;
        let seg = m + 1;
        // Start of scan / end of image: no EXIF before the image data.
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            pos = seg;
            continue;
        }
        let len = usize::try_from(be16(head, seg)?).ok()?;
        if len < 2 {
            return None;
        }
        let body = head.get(seg + 2..seg + len)?;
        if marker == 0xE1 && body.starts_with(b"Exif\0\0") {
            return exif_thumbnail(body.get(6..)?);
        }
        pos = seg + len;
    }
    None
}

/// Reads IFD0 (orientation) and IFD1 (thumbnail offset and length) of a TIFF-structured
/// EXIF block.
fn exif_thumbnail(tiff: &[u8]) -> Option<(&[u8], Option<u8>)> {
    let le = match tiff.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |at: usize| if le { le16(tiff, at) } else { be16(tiff, at) };
    let u32_at = |at: usize| if le { le32(tiff, at) } else { be32(tiff, at) };
    let offset = |v: u32| usize::try_from(v).ok().filter(|&o| o < tiff.len());
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd0 = offset(u32_at(4)?)?;
    let n0 = usize::try_from(u16_at(ifd0)?).ok()?.min(512);
    let mut orientation = None;
    for i in 0..n0 {
        let e = ifd0 + 2 + i * 12;
        if u16_at(e)? == 0x0112 {
            orientation = u16_at(e + 8)
                .and_then(|v| u8::try_from(v).ok())
                .filter(|v| (1..=8).contains(v));
        }
    }
    let ifd1 = offset(u32_at(ifd0 + 2 + n0 * 12)?).filter(|&o| o > 0)?;
    let n1 = usize::try_from(u16_at(ifd1)?).ok()?.min(512);
    let (mut start, mut len) = (None, None);
    for i in 0..n1 {
        let e = ifd1 + 2 + i * 12;
        match u16_at(e)? {
            0x0201 => start = u32_at(e + 8),
            0x0202 => len = u32_at(e + 8),
            _ => {}
        }
    }
    let start = usize::try_from(start?).ok()?;
    let end = start.checked_add(usize::try_from(len?).ok()?)?;
    let thumb = tiff.get(start..end)?;
    thumb
        .starts_with(&[0xFF, 0xD8])
        .then_some((thumb, orientation))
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

/// Largest `moov` box read into memory when inspecting an MP4/MOV file.
const MAX_MOOV_BYTES: u64 = 16 << 20;
/// Largest embedded video thumbnail returned from a `moov` box.
const MAX_MOVIE_THUMB_BYTES: usize = 4 << 20;

/// Walks top-level MP4/MOV boxes with small reads and returns the `moov` box body.
fn read_moov_box(size: u64, read: ReadAt<'_>) -> Option<Vec<u8>> {
    let mut pos = 0u64;
    for _ in 0..64 {
        if pos.checked_add(8).is_none_or(|end| end > size) {
            break;
        }
        let hdr = read(pos, 16)?;
        let mut len = u64::from(be32(&hdr, 0)?);
        let typ = hdr.get(4..8)?;
        let mut hlen = 8u64;
        if len == 1 {
            len = be64(&hdr, 8)?;
            hlen = 16;
        } else if len == 0 {
            len = size.checked_sub(pos)?;
        }
        if len < hlen {
            break;
        }
        if typ == b"moov" {
            let body_len = usize::try_from((len - hlen).min(MAX_MOOV_BYTES)).ok()?;
            return read(pos + hlen, body_len);
        }
        pos = pos.checked_add(len)?;
    }
    None
}

/// Finds and parses the `moov` box by walking the top-level boxes with small reads.
pub fn movie_info(size: u64, read: ReadAt<'_>) -> Option<MovieInfo> {
    let moov = read_moov_box(size, read)?;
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

fn extract_covr_from_meta(meta: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    // ISO MP4 `meta` is a FullBox (4-byte version + flags); some QuickTime files omit it.
    let candidates = [meta.get(4..), Some(meta)];
    for children in candidates.into_iter().flatten() {
        let Some(ilst) = find_box(children, &[b"ilst"]) else {
            continue;
        };
        for (t, covr) in boxes(ilst) {
            if t != b"covr" {
                continue;
            }
            for (dt, data_body) in boxes(covr) {
                if dt != b"data" {
                    continue;
                }
                let Some(payload) = data_body.get(8..) else {
                    continue;
                };
                if payload.is_empty() || payload.len() > MAX_MOVIE_THUMB_BYTES {
                    continue;
                }
                let Some(mime) = sniff_image_mime(payload) else {
                    continue;
                };
                if matches!(mime, "image/jpeg" | "image/png") {
                    return Some((mime, payload.to_vec()));
                }
            }
        }
    }
    None
}

fn extract_camera_thm(body: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    // Camera `THM ` / `thmb` atoms either start directly with JPEG SOI or a short header.
    let prefix_end = body.len().min(67);
    let start = body
        .get(..prefix_end)?
        .windows(3)
        .position(|w| w == b"\xFF\xD8\xFF")?;
    let jpeg = body.get(start..)?;
    if jpeg.is_empty() || jpeg.len() > MAX_MOVIE_THUMB_BYTES {
        return None;
    }
    (sniff_image_mime(jpeg) == Some("image/jpeg")).then(|| ("image/jpeg", jpeg.to_vec()))
}

/// Extracts an embedded JPEG/PNG thumbnail from an MP4/MOV `moov` box, if present.
///
/// Checks standard iTunes/MP4 cover art (`moov -> udta -> meta -> ilst -> covr -> data`,
/// plus direct `moov -> meta -> ...`) and camera thumbnail atoms (`moov -> udta -> THM `
/// or `thmb`). Capped at 4 MiB; never decodes video frames.
pub fn movie_thumbnail(size: u64, read: ReadAt<'_>) -> Option<(&'static str, Vec<u8>)> {
    let moov = read_moov_box(size, read)?;
    for (t, udta) in boxes(&moov) {
        if t != b"udta" {
            continue;
        }
        for (ut, child) in boxes(udta) {
            if ut == b"meta" {
                if let Some(found) = extract_covr_from_meta(child) {
                    return Some(found);
                }
            }
        }
    }
    if let Some(meta) = find_box(&moov, &[b"meta"]) {
        if let Some(found) = extract_covr_from_meta(meta) {
            return Some(found);
        }
    }
    for (t, udta) in boxes(&moov) {
        if t != b"udta" {
            continue;
        }
        for (ut, child) in boxes(udta) {
            if ut == b"THM " || ut == b"thmb" {
                if let Some(found) = extract_camera_thm(child) {
                    return Some(found);
                }
            }
        }
    }
    None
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
pub(crate) mod tests {
    use super::*;

    /// A minimal JPEG whose APP1 EXIF block (byte order `bo`) has an orientation in IFD0
    /// and a thumbnail in IFD1.
    pub(crate) fn jpeg_with_exif_thumb(little: bool, orientation: u16, thumb: &[u8]) -> Vec<u8> {
        let w16 = |v: u16| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let w32 = |v: u32| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let mut t = Vec::new();
        t.extend_from_slice(if little { b"II" } else { b"MM" });
        t.extend_from_slice(&w16(42));
        t.extend_from_slice(&w32(8));
        // IFD0: one entry (orientation, SHORT), then the IFD1 offset.
        t.extend_from_slice(&w16(1));
        t.extend_from_slice(&w16(0x0112));
        t.extend_from_slice(&w16(3));
        t.extend_from_slice(&w32(1));
        t.extend_from_slice(&w16(orientation));
        t.extend_from_slice(&[0, 0]);
        let ifd1 = 8 + 2 + 12 + 4;
        t.extend_from_slice(&w32(ifd1));
        // IFD1: thumbnail offset and length, no next IFD.
        let data = ifd1 + 2 + 2 * 12 + 4;
        t.extend_from_slice(&w16(2));
        for (tag, v) in [(0x0201u16, data), (0x0202, thumb.len() as u32)] {
            t.extend_from_slice(&w16(tag));
            t.extend_from_slice(&w16(4));
            t.extend_from_slice(&w32(1));
            t.extend_from_slice(&w32(v));
        }
        t.extend_from_slice(&w32(0));
        t.extend_from_slice(thumb);
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&t);
        let mut f = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0, 0]; // a tiny APP0 first
        f.extend_from_slice(&[0xFF, 0xE1]);
        f.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        f.extend_from_slice(&app1);
        f.extend_from_slice(&[0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
        f
    }

    #[test]
    fn exif_thumbnails_and_orientation_are_found_in_both_byte_orders() {
        let thumb = [0xFF, 0xD8, 0xFF, 0xD9];
        for little in [true, false] {
            let f = jpeg_with_exif_thumb(little, 6, &thumb);
            let (t, o) = jpeg_exif_thumbnail(&f).unwrap();
            assert_eq!(t, thumb);
            assert_eq!(o, Some(6));
        }
        // No EXIF, truncated heads and garbage never panic.
        assert!(jpeg_exif_thumbnail(&[0xFF, 0xD8, 0xFF, 0xDA, 0, 2]).is_none());
        let f = jpeg_with_exif_thumb(true, 1, &thumb);
        for cut in 0..f.len() {
            let _ = jpeg_exif_thumbnail(&f[..cut]);
        }
        assert!(jpeg_exif_thumbnail(b"not a jpeg").is_none());
    }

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

    fn mp4_box(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(t);
        v.extend_from_slice(body);
        v
    }

    fn run_movie_thumb(file: &[u8]) -> Option<(&'static str, Vec<u8>)> {
        let mut read = |o: u64, n: usize| {
            let o = usize::try_from(o).ok()?;
            file.get(o..(o.saturating_add(n)).min(file.len()))
                .map(<[u8]>::to_vec)
        };
        movie_thumbnail(file.len() as u64, &mut read)
    }

    #[test]
    fn mp4_covr_jpeg_and_png_thumbnails() {
        let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9";
        let mut data_body = vec![0, 0, 0, 13, 0, 0, 0, 0];
        data_body.extend_from_slice(jpeg);
        let covr = mp4_box(b"covr", &mp4_box(b"data", &data_body));
        let ilst = mp4_box(b"ilst", &covr);
        let mut meta_body = vec![0u8; 4]; // FullBox version + flags
        meta_body.extend_from_slice(&ilst);
        let udta = mp4_box(b"udta", &mp4_box(b"meta", &meta_body));
        let moov = mp4_box(b"moov", &udta);
        let file = [
            mp4_box(b"ftyp", b"isom\0\0\0\0"),
            mp4_box(b"mdat", &[0; 32]),
            moov,
        ]
        .concat();
        assert_eq!(run_movie_thumb(&file), Some(("image/jpeg", jpeg.to_vec())));

        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x10\x00\x00\x00\x10";
        let mut png_data = vec![0, 0, 0, 14, 0, 0, 0, 0];
        png_data.extend_from_slice(png);
        let covr_png = mp4_box(b"covr", &mp4_box(b"data", &png_data));
        let mut meta_png = vec![0u8; 4];
        meta_png.extend_from_slice(&mp4_box(b"ilst", &covr_png));
        let moov_png = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"meta", &meta_png)));
        let file_png = [mp4_box(b"ftyp", b"mp42\0\0\0\0"), moov_png].concat();
        assert_eq!(
            run_movie_thumb(&file_png),
            Some(("image/png", png.to_vec()))
        );
    }

    #[test]
    fn camera_thm_and_thmb_thumbnails() {
        let jpeg = b"\xFF\xD8\xFF\xE1\x00\x08Exif\x00\x00\xFF\xD9";
        let mut thm_body = vec![0x00, 0x01, 0x00, 0xa0, 0x00, 0x78]; // small camera header
        thm_body.extend_from_slice(jpeg);
        let moov_thm = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"THM ", &thm_body)));
        let file_thm = [mp4_box(b"ftyp", b"mp41\0\0\0\0"), moov_thm].concat();
        assert_eq!(
            run_movie_thumb(&file_thm),
            Some(("image/jpeg", jpeg.to_vec()))
        );

        let moov_thmb = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"thmb", jpeg)));
        let file_thmb = [mp4_box(b"ftyp", b"qt  \0\0\0\0"), moov_thmb].concat();
        assert_eq!(
            run_movie_thumb(&file_thmb),
            Some(("image/jpeg", jpeg.to_vec()))
        );
    }

    #[test]
    fn movie_thumbnail_handles_missing_corrupt_and_oversized_atoms() {
        // Missing moov
        assert_eq!(run_movie_thumb(&mp4_box(b"ftyp", b"isom\0\0\0\0")), None);
        // Empty / truncated header
        assert_eq!(run_movie_thumb(b""), None);
        assert_eq!(run_movie_thumb(b"\x00\x00\x00\x04moov"), None);
        // Corrupt zero-length / invalid box inside moov
        let corrupt_moov = mp4_box(b"moov", b"\x00\x00\x00\x02udta\xFF\xFF\xFF\xFF");
        assert_eq!(run_movie_thumb(&corrupt_moov), None);
        // Non-image payload in covr
        let mut bogus = vec![0u8; 8];
        bogus.extend_from_slice(b"not an image");
        let mut meta = vec![0u8; 4];
        meta.extend_from_slice(&mp4_box(
            b"ilst",
            &mp4_box(b"covr", &mp4_box(b"data", &bogus)),
        ));
        let moov_bogus = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"meta", &meta)));
        assert_eq!(run_movie_thumb(&moov_bogus), None);
        // Oversized (> 4 MiB) payload in covr must be rejected
        let mut huge = vec![0u8; 8 + MAX_MOVIE_THUMB_BYTES + 16];
        huge[8..11].copy_from_slice(b"\xFF\xD8\xFF");
        let mut huge_meta = vec![0u8; 4];
        huge_meta.extend_from_slice(&mp4_box(
            b"ilst",
            &mp4_box(b"covr", &mp4_box(b"data", &huge)),
        ));
        let moov_huge = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"meta", &huge_meta)));
        assert_eq!(run_movie_thumb(&moov_huge), None);
    }
}
