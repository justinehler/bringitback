//! Single-stream compressors: gzip, Zstandard, xz and bzip2.
//!
//! * gzip: every member's deflate stream is inflated (into a small reused
//!   buffer) to find its exact end; the CRC-32 and length trailer must match.
//!   Concatenated members are followed. Gzip-wrapped XML whose root element
//!   is `<Ableton` is reported as an Ableton Live set (`.als`).
//! * zstd: frames are walked block by block (3-byte block headers with sizes)
//!   to the last block and optional checksum; skippable and concatenated
//!   frames are followed.
//! * xz: the first block header CRC is checked, then the stream footer is
//!   found by searching for its flags + `YZ` magic and confirmed through its
//!   CRC, backward size and the index CRC.
//! * bzip2: block and end-of-stream magics are bit-aligned, so they are
//!   found with a bit-level search; the combined CRC of the block CRCs must
//!   equal the one stored after the end-of-stream marker.

use memchr::memmem;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use super::{Detection, Detector, Format, Lead, le32};
use crate::crc::{crc32, crc32_update};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

const GZIP: Format = Format::new(FileCategory::Archive, "gz", "application/gzip");
const ALS: Format = Format::new(FileCategory::Audio, "als", "application/x-ableton-live-set");
/// Decompressed bytes kept from the first member for content classification.
const PEEK_LEN: usize = 512;
const ZSTD: Format = Format::new(FileCategory::Archive, "zst", "application/zstd");
const XZ: Format = Format::new(FileCategory::Archive, "xz", "application/x-xz");
const BZIP2: Format = Format::new(FileCategory::Archive, "bz2", "application/x-bzip2");

// ------------------------------------------------------------------ gzip --

pub(crate) struct Gzip;

/// Length of a gzip member header at `pos`, or `None` if it is not one.
fn gzip_header(src: &mut Src<'_>, pos: u64) -> Option<u64> {
    let h = src.array::<10>(pos)?;
    if h[..3] != [0x1F, 0x8B, 0x08] || h[3] & 0xE0 != 0 || !matches!(h[8], 0 | 2 | 4) {
        return None;
    }
    if h[9] > 13 && h[9] != 255 {
        return None;
    }
    let flags = h[3];
    let mut p = pos + 10;
    if flags & 0x04 != 0 {
        p += 2 + u64::from(src.le16(p)?);
    }
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            // Names and comments are short NUL-terminated strings.
            let z = src.find_byte(p, p + 65_536, 0)?;
            p = z + 1;
        }
    }
    if flags & 0x02 != 0 {
        p += 2;
    }
    Some(p - pos)
}

/// Inflates the raw deflate stream at `pos`; returns `(compressed length,
/// crc32 of the output, output length)`, or `Err(reached)` with how far the
/// input was consumed when the stream is corrupt or truncated.
fn inflate_member(
    src: &mut Src<'_>,
    pos: u64,
    mut peek: Option<&mut Vec<u8>>,
) -> Result<(u64, u32, u64), u64> {
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut out = vec![0u8; 64 * 1024];
    let mut crc = !0u32;
    let mut total = 0u64;
    let mut consumed = 0u64;
    let mut stalls = 0;
    loop {
        if src.cancelled() || stalls > 2 {
            return Err(consumed);
        }
        let input = src.view(pos + consumed, WINDOW_SIZE);
        let eof = input.is_empty();
        let flush = if eof { MZFlush::Finish } else { MZFlush::None };
        let r = inflate(&mut state, input, &mut out, flush);
        consumed += r.bytes_consumed as u64;
        if r.bytes_consumed == 0 && r.bytes_written == 0 {
            stalls += 1;
        }
        crc = crc32_update(crc, &out[..r.bytes_written]);
        if let Some(p) = peek.as_deref_mut()
            && p.len() < PEEK_LEN
        {
            let take = (PEEK_LEN - p.len()).min(r.bytes_written);
            p.extend_from_slice(&out[..take]);
        }
        total += r.bytes_written as u64;
        match r.status {
            Ok(MZStatus::StreamEnd) => return Ok((consumed, !crc, total)),
            Ok(_) | Err(MZError::Buf) if !(eof && r.bytes_written == 0) => {}
            _ => return Err(consumed),
        }
    }
}

impl Detector for Gzip {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Gzip
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x1F])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive, FileCategory::Audio]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 18 && head[..3] == [0x1F, 0x8B, 0x08] && head[3] & 0xE0 == 0
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        let mut members = 0;
        let mut peek = Vec::new();
        while let Some(hlen) = gzip_header(src, pos) {
            let data = pos + hlen;
            let peek_buf = (members == 0).then_some(&mut peek);
            match inflate_member(src, data, peek_buf) {
                Ok((clen, crc, isize)) => {
                    let trailer = data + clen;
                    let Some(t) = src.array::<8>(trailer) else {
                        return gzip_format(&peek).partial(limit);
                    };
                    if le32(&t[0..4]) != crc || le32(&t[4..8]) != isize as u32 {
                        return if members == 0 && clen < 16 {
                            None
                        } else {
                            gzip_format(&peek).partial(trailer + 8)
                        };
                    }
                    pos = trailer + 8;
                    members += 1;
                }
                Err(reached) => {
                    // A stream that breaks almost immediately is not gzip.
                    if members == 0 && reached < 64 && data + reached < limit {
                        return None;
                    }
                    return gzip_format(&peek).partial((data + reached).clamp(1, limit));
                }
            }
            if src.cancelled() {
                return None;
            }
        }
        if members == 0 {
            return None;
        }
        gzip_format(&peek).validated(pos, Confidence::High)
    }
}

/// Classifies a gzip stream by the start of its decompressed content.
fn gzip_format(peek: &[u8]) -> Format {
    let body = peek.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(peek);
    if body.starts_with(b"<?xml") && memmem::find(body, b"<Ableton").is_some() {
        ALS
    } else {
        GZIP
    }
}

// ------------------------------------------------------------------ zstd --

pub(crate) struct Zstd;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const MAX_BLOCK: u64 = 128 * 1024;

enum Frame {
    /// A complete frame of this length.
    Done(u64),
    /// The frame runs past the end of the readable data.
    Truncated,
    /// Not a valid frame.
    Invalid,
}

fn zstd_frame(src: &mut Src<'_>, pos: u64) -> Frame {
    let Some(magic) = src.le32(pos) else {
        return Frame::Invalid;
    };
    if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
        return match src.le32(pos + 4) {
            Some(n) => Frame::Done(8 + u64::from(n)),
            None => Frame::Truncated,
        };
    }
    if magic != ZSTD_MAGIC {
        return Frame::Invalid;
    }
    let Some(fhd) = src.u8(pos + 4) else {
        return Frame::Truncated;
    };
    if fhd & 0x08 != 0 {
        return Frame::Invalid;
    }
    let single = fhd & 0x20 != 0;
    let checksum = fhd & 0x04 != 0;
    let dict = [0u64, 1, 2, 4][usize::from(fhd & 3)];
    let fcs = match fhd >> 6 {
        0 => u64::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut p = pos + 5;
    if !single {
        let Some(wd) = src.u8(p) else {
            return Frame::Truncated;
        };
        if 10 + u32::from(wd >> 3) > 31 {
            return Frame::Invalid;
        }
        p += 1;
    }
    p += dict + fcs;
    let mut blocks = 0u64;
    loop {
        if blocks.is_multiple_of(4096) && src.cancelled() {
            return Frame::Invalid;
        }
        let Some(b) = src.array::<3>(p) else {
            return Frame::Truncated;
        };
        let hdr = u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16;
        let last = hdr & 1 != 0;
        let typ = (hdr >> 1) & 3;
        let size = u64::from(hdr >> 3);
        let stored = match typ {
            0 => size,
            1 => 1,
            2 => size,
            _ => return Frame::Invalid,
        };
        if size > MAX_BLOCK || (typ == 2 && size == 0) {
            return Frame::Invalid;
        }
        p += 3 + stored;
        blocks += 1;
        if last {
            break;
        }
    }
    if checksum {
        p += 4;
    }
    Frame::Done(p - pos)
}

impl Detector for Zstd {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Zstd
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0x28])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 8 && le32(&head[..4]) == ZSTD_MAGIC && head[4] & 0x08 == 0
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        let mut frames = 0;
        loop {
            match zstd_frame(src, pos) {
                Frame::Done(n) => {
                    if pos + n > limit {
                        return ZSTD.partial(limit);
                    }
                    pos += n;
                    frames += 1;
                }
                Frame::Truncated => return (frames > 0).then(|| ZSTD.partial(limit))?,
                Frame::Invalid => break,
            }
        }
        if frames == 0 {
            return None;
        }
        ZSTD.validated(pos, Confidence::High)
    }
}

// -------------------------------------------------------------------- xz --

pub(crate) struct Xz;

const XZ_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];

fn xz_flags_valid(f: [u8; 2]) -> bool {
    f[0] == 0 && matches!(f[1], 0x00 | 0x01 | 0x04 | 0x0A)
}

/// Finds the footer of the stream starting at `pos`; returns the stream
/// end, or `Err(truncated)` when no footer was found.
fn xz_stream(src: &mut Src<'_>, pos: u64) -> Result<u64, bool> {
    let h = src.array::<12>(pos).ok_or(true)?;
    let flags = [h[6], h[7]];
    if h[..6] != XZ_MAGIC || !xz_flags_valid(flags) || le32(&h[8..12]) != crc32(&flags) {
        return Err(false);
    }
    // The first block header (or an index for an empty stream).
    let b0 = src.u8(pos + 12).ok_or(true)?;
    let mut search = pos + 12;
    if b0 != 0 {
        let len = (usize::from(b0) + 1) * 4;
        let bh = src.bytes(pos + 12, len).ok_or(true)?;
        if le32(&bh[len - 4..]) != crc32(&bh[..len - 4]) {
            return Err(false);
        }
        search += len as u64;
    }
    let needle = [flags[0], flags[1], b'Y', b'Z'];
    let limit = src.limit();
    loop {
        let Some(at) = src.find_budgeted(search, limit, &needle) else {
            return Err(true);
        };
        search = at + 1;
        if at < pos + 20 {
            continue;
        }
        let footer = at - 8;
        let Some(f) = src.array::<8>(footer) else {
            continue;
        };
        if le32(&f[0..4]) != crc32(&[f[4], f[5], f[6], f[7], flags[0], flags[1]]) {
            continue;
        }
        let backward = (u64::from(le32(&f[4..8])) + 1) * 4;
        let Some(index) = footer.checked_sub(backward).filter(|i| *i >= pos + 12) else {
            continue;
        };
        if backward > 64 << 20 || src.u8(index) != Some(0) {
            continue;
        }
        let Some(ix) = src.bytes(index, backward as usize) else {
            continue;
        };
        let n = ix.len();
        if le32(&ix[n - 4..]) != crc32(&ix[..n - 4]) {
            continue;
        }
        return Ok(at + 4);
    }
}

impl Detector for Xz {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Xz
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0xFD])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 16 && head[..6] == XZ_MAGIC
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        let mut streams = 0;
        loop {
            match xz_stream(src, pos) {
                Ok(end) => {
                    pos = end;
                    streams += 1;
                }
                Err(true) if streams == 0 => {
                    // Check the header alone before claiming a truncated stream.
                    let h = src.array::<12>(0)?;
                    return (le32(&h[8..12]) == crc32(&h[6..8])).then(|| XZ.partial(limit))?;
                }
                Err(_) if streams == 0 => return None,
                Err(_) => break,
            }
            // Stream padding (multiples of four zero bytes) may separate
            // concatenated streams.
            let mut p = pos;
            while p - pos < 1 << 20 && src.array::<4>(p) == Some([0; 4]) {
                p += 4;
            }
            if src.array::<6>(p) == Some(XZ_MAGIC) {
                pos = p;
            } else {
                break;
            }
        }
        XZ.validated(pos, Confidence::High)
    }
}

// ----------------------------------------------------------------- bzip2 --

pub(crate) struct Bzip2;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
/// A bzip2 block holds at most 900 kB before compression and compresses to
/// barely more in the worst case, so the next block or end-of-stream magic
/// must appear within this many bytes; otherwise the stream is truncated.
const MAX_BLOCK_SPAN: u64 = 2 << 20;
const EOS_MAGIC: u64 = 0x1772_4538_5090;

/// Reads `n <= 57` bits starting at bit `bit`.
fn bits(src: &mut Src<'_>, bit: u64, n: u32) -> Option<u64> {
    let byte = bit / 8;
    let shift = (bit % 8) as u32;
    let raw = src.array::<8>(byte).or_else(|| {
        let mut a = [0u8; 8];
        let got = src.read(byte, &mut a);
        (u64::from(shift + n).div_ceil(8) <= got as u64).then_some(a)
    })?;
    let v = u64::from_be_bytes(raw);
    Some((v << shift) >> (64 - n))
}

/// The bytes of a 48-bit `magic` shifted right by `s` bits, as seen in a
/// 7-byte window, and the 5 fully determined middle bytes.
fn shifted(magic: u64, s: u32) -> [u8; 8] {
    // Place magic at bits [s, s + 48) of a 64-bit big-endian word.
    (magic << (16 - s)).to_be_bytes()
}

/// Finds the next block or end-of-stream magic starting at or after bit
/// `from`. Returns `(bit position, is_eos)`.
fn next_magic(src: &mut Src<'_>, from: u64) -> Option<(u64, bool)> {
    let raw_limit = src.limit().min(from / 8 + MAX_BLOCK_SPAN);
    let mut byte = from / 8;
    let want_total = raw_limit.saturating_sub(byte);
    let granted = src.take_budget(want_total);
    if granted == 0 {
        return None;
    }
    let limit = byte + granted;
    let patterns: [([u8; 8], u32, bool); 16] = std::array::from_fn(|idx| {
        let s = (idx / 2) as u32;
        let eos = idx % 2 == 1;
        let magic = if eos { EOS_MAGIC } else { BLOCK_MAGIC };
        (shifted(magic, s), s, eos)
    });
    while byte < limit {
        if src.cancelled() {
            src.return_budget(limit - byte);
            return None;
        }
        let want = (limit - byte).min(WINDOW_SIZE as u64) as usize;
        let window = src.view(byte, want.max(8));
        if window.len() < 8 {
            src.return_budget(limit - byte);
            return None;
        }
        let mut best: Option<(u64, bool)> = None;
        for (pat, s, eos) in &patterns {
            // Bytes 1..6 of the pattern are fully determined by the magic.
            let needle = &pat[1..6];
            let search_end = match best {
                Some((b, _)) => ((b / 8).saturating_sub(byte) as usize)
                    .saturating_add(7)
                    .min(window.len()),
                None => window.len(),
            };
            for i in memmem::find_iter(&window[..search_end], needle) {
                let Some(start) = i.checked_sub(1) else {
                    continue;
                };
                let bit = (byte + start as u64) * 8 + u64::from(*s);
                if best.is_some_and(|(b, _)| b <= bit) {
                    break;
                }
                if bit < from {
                    continue;
                }
                let need_bytes = (*s + 48).div_ceil(8) as usize;
                if start + need_bytes > window.len() {
                    continue;
                }
                let mut raw = [0u8; 8];
                let copy = (window.len() - start).min(8);
                raw[..copy].copy_from_slice(&window[start..start + copy]);
                let val = (u64::from_be_bytes(raw) << *s) >> 16;
                if val == if *eos { EOS_MAGIC } else { BLOCK_MAGIC } {
                    best = Some((bit, *eos));
                    break;
                }
            }
        }
        if let Some((b, eos)) = best {
            let consumed_end = (b / 8 + 7).min(limit);
            src.return_budget(limit.saturating_sub(consumed_end));
            return Some((b, eos));
        }
        let wlen = window.len();
        if wlen < want || byte + wlen as u64 >= limit {
            return None;
        }
        byte += (wlen - 8) as u64;
    }
    None
}

fn bzip2_stream(src: &mut Src<'_>, pos: u64) -> Result<u64, bool> {
    let h = src.array::<10>(pos).ok_or(true)?;
    if &h[..3] != b"BZh" || !(b'1'..=b'9').contains(&h[3]) {
        return Err(false);
    }
    let first = u64::from_be_bytes([0, 0, h[4], h[5], h[6], h[7], h[8], h[9]]);
    let mut bit = (pos + 4) * 8;
    if first == EOS_MAGIC {
        let stored = bits(src, bit + 48, 32).ok_or(true)?;
        return if stored == 0 {
            Ok(pos + 14)
        } else {
            Err(false)
        };
    }
    if first != BLOCK_MAGIC {
        return Err(false);
    }
    let mut combined = 0u32;
    let mut blocks = 0u64;
    loop {
        let crc = bits(src, bit + 48, 32).ok_or(true)? as u32;
        combined = combined.rotate_left(1) ^ crc;
        blocks += 1;
        if blocks > 1 << 24 {
            return Err(false);
        }
        let (next, eos) = next_magic(src, bit + 48 + 32).ok_or(true)?;
        if eos {
            let stored = bits(src, next + 48, 32).ok_or(true)? as u32;
            if stored != combined {
                return Err(false);
            }
            return Ok((next + 48 + 32).div_ceil(8));
        }
        bit = next;
    }
}

impl Detector for Bzip2 {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Bzip2
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"B")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Archive]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 14
            && &head[..3] == b"BZh"
            && (b'1'..=b'9').contains(&head[3])
            && matches!(
                &head[4..10],
                [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] | [0x17, 0x72, 0x45, 0x38, 0x50, 0x90]
            )
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        let limit = src.limit();
        let mut pos = 0u64;
        let mut streams = 0;
        loop {
            match bzip2_stream(src, pos) {
                Ok(end) => {
                    pos = end;
                    streams += 1;
                }
                Err(false) if streams == 0 => return None,
                Err(true) if streams == 0 => return BZIP2.partial(limit),
                Err(_) => break,
            }
            // pbzip2 and `cat a.bz2 b.bz2` produce concatenated streams.
            match src.array::<10>(pos) {
                Some(h) if &h[..3] == b"BZh" && (b'1'..=b'9').contains(&h[3]) => {}
                _ => break,
            }
        }
        BZIP2.validated(pos, Confidence::High)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    fn gzip_member(data: &[u8]) -> Vec<u8> {
        let mut v = vec![0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 3];
        v.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
        v.extend_from_slice(&crc32(data).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v
    }

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Gzip.detect(&head, src))
    }

    #[test]
    fn ableton_live_sets_are_classified() {
        let mut xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Ableton MajorVersion=\"5\" MinorVersion=\"11.0_433\" Creator=\"Ableton Live 11.3\">\n".to_vec();
        for i in 0..500 {
            xml.extend_from_slice(format!("  <Track Id=\"{i}\" />\n").as_bytes());
        }
        xml.extend_from_slice(b"</Ableton>\n");
        let v = gzip_member(&xml);
        let mut disk = v.clone();
        disk.extend_from_slice(&[0x33; 1000]);
        let d = detect(&disk).unwrap();
        assert_eq!((d.extension, d.size), ("als", v.len() as u64));
        assert_eq!(d.category, FileCategory::Audio);
        assert!(d.size_validated);

        let plain = gzip_member(b"<?xml version=\"1.0\"?><root>not a live set</root>");
        assert_eq!(detect(&plain).unwrap().extension, "gz");
    }
}
