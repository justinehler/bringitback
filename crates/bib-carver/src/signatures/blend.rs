//! Blender `.blend` project files (uncompressed).
//!
//! Legacy files start with a 12-byte header: `BLENDER`, the pointer size
//! (`_` = 4 bytes, `-` = 8 bytes), the byte order (`v` = little, `V` = big)
//! and a three-digit version (`BLENDER-v279`). Blender 5 files use a longer
//! header carrying its own length and a file-format version
//! (`BLENDER17-01v0500`) and 64-bit block lengths.
//!
//! The body is a chain of blocks, each a `BHead` (4-character code, data
//! length, old memory address, SDNA index and element count) followed by its
//! data. The walk follows the chain until the `ENDB` terminator; the `DNA1`
//! block (the struct catalogue every reader needs) must be present for a
//! high-confidence hit. Compressed `.blend` files are gzip or Zstandard
//! streams and are carved by those detectors.

use super::{Detection, Detector, Format, Lead};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Blend;

const BLEND: Format = Format::new(FileCategory::Document, "blend", "application/x-blender");

/// Blocks required before a chain that stops early is still reported.
const MIN_PARTIAL_BLOCKS: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// `code, len:i32, old:ptr, sdna:i32, nr:i32` with 4- or 8-byte pointers.
    Legacy { ptr: u8 },
    /// `code, sdna:i32, old:u64, len:i64, nr:i64` (file-format version 1).
    Large,
}

impl Layout {
    fn head_len(self) -> u64 {
        match self {
            Layout::Legacy { ptr } => 16 + u64::from(ptr),
            Layout::Large => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    len: u64,
    layout: Layout,
    little: bool,
}

/// Parses the file header at the start of `h`.
fn parse_header(h: &[u8]) -> Option<Header> {
    if h.len() < 17 || &h[..7] != b"BLENDER" {
        return None;
    }
    // Legacy: BLENDER[_-][vV]ddd
    if matches!(h[7], b'_' | b'-') && matches!(h[8], b'v' | b'V') {
        if !h[9..12].iter().all(u8::is_ascii_digit) {
            return None;
        }
        return Some(Header {
            len: 12,
            layout: Layout::Legacy {
                ptr: if h[7] == b'_' { 4 } else { 8 },
            },
            little: h[8] == b'v',
        });
    }
    // Large: BLENDER<hh>-<ff>v<vvvv> where hh is the header length.
    let digits = |r: std::ops::Range<usize>| h[r].iter().all(u8::is_ascii_digit);
    if digits(7..9) && h[9] == b'-' && digits(10..12) && h[12] == b'v' && digits(13..17) {
        let hlen = u64::from(h[7] - b'0') * 10 + u64::from(h[8] - b'0');
        let fmt = u32::from(h[10] - b'0') * 10 + u32::from(h[11] - b'0');
        if hlen != 17 || fmt != 1 {
            return None;
        }
        return Some(Header {
            len: hlen,
            layout: Layout::Large,
            little: true,
        });
    }
    None
}

/// A block code: two or four ASCII letters/digits, zero padded (`OB\0\0`,
/// `DATA`, `DNA1`, `ENDB`).
fn valid_code(c: &[u8]) -> bool {
    if !c[0].is_ascii_uppercase() {
        return false;
    }
    let used = c.iter().position(|&b| b == 0).unwrap_or(4);
    used >= 2
        && c[..used]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && c[used..].iter().all(|&b| b == 0)
}

fn rd32(b: &[u8], little: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if little {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    }
}

fn rd64(b: &[u8], little: bool) -> u64 {
    let a: [u8; 8] = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    if little {
        u64::from_le_bytes(a)
    } else {
        u64::from_be_bytes(a)
    }
}

/// `(code, data length, sdna index)` of a block header, or `None` if it is
/// not a plausible one.
fn block(h: &[u8], hdr: Header) -> Option<([u8; 4], u64, u64)> {
    let code: [u8; 4] = h[..4].try_into().ok()?;
    if !valid_code(&code) {
        return None;
    }
    let (len, sdna) = match hdr.layout {
        Layout::Legacy { ptr } => {
            let len = rd32(&h[4..8], hdr.little);
            let at = 8 + usize::from(ptr);
            let sdna = rd32(&h[at..at + 4], hdr.little);
            let nr = rd32(&h[at + 4..at + 8], hdr.little);
            if len > i32::MAX as u32 || nr > i32::MAX as u32 {
                return None;
            }
            (u64::from(len), u64::from(sdna))
        }
        Layout::Large => {
            let sdna = rd32(&h[4..8], hdr.little);
            let len = rd64(&h[16..24], hdr.little);
            let nr = rd64(&h[24..32], hdr.little);
            if len > i64::MAX as u64 || nr > i64::MAX as u64 {
                return None;
            }
            (len, u64::from(sdna))
        }
    };
    // Real SDNA catalogues hold well under 10k structs.
    (sdna < 100_000).then_some((code, len, sdna))
}

impl Detector for Blend {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Blend
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"B")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 17 && head.starts_with(b"BLENDER")
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        let hdr = parse_header(head)?;
        let limit = src.limit();
        let hl = hdr.layout.head_len();
        let mut pos = hdr.len;
        let mut blocks = 0u32;
        let mut dna = false;
        let mut buf = [0u8; 32];
        loop {
            if blocks.is_multiple_of(4096) && src.cancelled() {
                return None;
            }
            let got = src.read(pos, &mut buf[..hl as usize]);
            if got < hl as usize {
                // A chain that runs into the end of the readable data.
                return if blocks > 0 {
                    BLEND.partial(limit)
                } else {
                    None
                };
            }
            let Some((code, len, _)) = block(&buf[..hl as usize], hdr) else {
                // A chain broken after several sound blocks (overwritten
                // mid-file) is kept as a partial recovery.
                return if blocks >= MIN_PARTIAL_BLOCKS {
                    BLEND.partial(pos)
                } else {
                    None
                };
            };
            if blocks == 0 && &code == b"ENDB" {
                return None;
            }
            if &code == b"ENDB" {
                let end = pos + hl;
                let conf = if dna {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                return BLEND.validated(end, conf);
            }
            if &code == b"DNA1" {
                // The catalogue starts with the `SDNA` + `NAME` identifiers.
                if src.array::<8>(pos + hl).as_ref() != Some(b"SDNANAME") {
                    return None;
                }
                dna = true;
            }
            let next = (pos + hl).checked_add(len)?;
            if next > limit {
                return if blocks > 0 {
                    BLEND.partial(limit)
                } else {
                    None
                };
            }
            pos = next;
            blocks += 1;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::source::testing::with_src;

    /// Appends a legacy 64-bit little-endian block.
    fn push_block(v: &mut Vec<u8>, code: &[u8; 4], data: &[u8]) {
        v.extend_from_slice(code);
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&0x7f00_1234_5678u64.to_le_bytes());
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(data);
    }

    /// A minimal legacy `BLENDER-v405` file.
    pub(crate) fn sample() -> Vec<u8> {
        let mut v = b"BLENDER-v405".to_vec();
        push_block(&mut v, b"REND", &[0u8; 72]);
        push_block(&mut v, b"GLOB", &[1u8; 1104]);
        push_block(&mut v, b"SC\0\0", &[2u8; 5000]);
        push_block(&mut v, b"OB\0\0", &[3u8; 1300]);
        push_block(&mut v, b"DATA", &[4u8; 64]);
        let mut dna = b"SDNANAME".to_vec();
        dna.extend_from_slice(&[5u8; 900]);
        push_block(&mut v, b"DNA1", &dna);
        push_block(&mut v, b"ENDB", &[]);
        v
    }

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Blend.detect(&head, src))
    }

    #[test]
    fn walks_blocks_to_endb() {
        let v = sample();
        let mut disk = v.clone();
        disk.extend_from_slice(&[0xAB; 4096]);
        let d = detect(&disk).unwrap();
        assert_eq!(d.size, v.len() as u64);
        assert!(d.size_validated);
        assert_eq!(d.confidence, Confidence::High);
        assert_eq!(d.extension, "blend");
    }

    #[test]
    fn big_endian_and_32_bit_pointers() {
        let mut v = b"BLENDER_V279".to_vec();
        for (code, len) in [(b"REND", 40u32), (b"DNA1", 20), (b"ENDB", 0)] {
            v.extend_from_slice(code);
            v.extend_from_slice(&len.to_be_bytes());
            v.extend_from_slice(&0x1234u32.to_be_bytes());
            v.extend_from_slice(&0u32.to_be_bytes());
            v.extend_from_slice(&1u32.to_be_bytes());
            let mut data = vec![0u8; len as usize];
            if code == b"DNA1" {
                data[..8].copy_from_slice(b"SDNANAME");
            }
            v.extend(data);
        }
        let d = detect(&v).unwrap();
        assert_eq!(d.size, v.len() as u64);
        assert_eq!(d.confidence, Confidence::High);
    }

    #[test]
    fn large_header_format() {
        let mut v = b"BLENDER17-01v0500".to_vec();
        for (code, len) in [(b"REND", 40u64), (b"DNA1", 16), (b"ENDB", 0)] {
            v.extend_from_slice(code);
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0xdead_beefu64.to_le_bytes());
            v.extend_from_slice(&len.to_le_bytes());
            v.extend_from_slice(&1u64.to_le_bytes());
            let mut data = vec![0u8; len as usize];
            if code == b"DNA1" {
                data[..8].copy_from_slice(b"SDNANAME");
            }
            v.extend(data);
        }
        let d = detect(&v).unwrap();
        assert_eq!(d.size, v.len() as u64);
        assert!(d.size_validated);
    }

    #[test]
    fn truncated_and_garbage() {
        let v = sample();
        let cut = &v[..v.len() - 500];
        let d = detect(cut).unwrap();
        assert!(!d.size_validated);
        assert_eq!(d.size, cut.len() as u64);
        // Header followed by garbage.
        let mut g = b"BLENDER-v300".to_vec();
        g.extend_from_slice(&[0xFF; 200]);
        assert!(detect(&g).is_none());
        // Bad version digits.
        let mut bad = v.clone();
        bad[9] = b'x';
        assert!(detect(&bad).is_none());
        // A corrupted block code mid-file (before DNA1) is not reported.
        let mut mid = v.clone();
        mid[12 + 24 + 72] = 0x01;
        assert!(detect(&mid).is_none());
    }
}
