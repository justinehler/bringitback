//! Format detectors and structural size validators.
//!
//! Every detector performs a cheap header check against the first bytes of a
//! candidate (`head`) and only then walks the file structure through a
//! bounded [`Src`] to find the exact end of the file.

use crate::config::CarveConfig;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

mod blend;
mod bmp;
mod bplist;
mod compress;
mod email;
pub(crate) mod exr;
mod flac;
mod flp;
mod gif;
mod isobmff;
mod jpeg;
mod kdbx;
mod matroska;
mod mp3;
mod mpeg_ps;
mod ogg;
mod ole2;
mod pdf;
mod pgp;
mod png;
pub(crate) mod psd;
mod pst;
mod raf;
mod rar;
mod riff;
mod rtf;
mod sevenz;
mod sqlite;
mod tar;
mod text;
mod tiff;
mod zip;

/// Number of bytes at the candidate position handed to detectors as `head`.
/// Shorter only at the very end of the device.
pub(crate) const HEAD_LEN: usize = 64;

/// A validated hit, relative to the candidate position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Detection {
    pub category: FileCategory,
    pub extension: &'static str,
    pub mime: &'static str,
    pub size: u64,
    pub confidence: Confidence,
    pub size_validated: bool,
}

/// Static description of an output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Format {
    pub category: FileCategory,
    pub extension: &'static str,
    pub mime: &'static str,
}

impl Format {
    pub(crate) const fn new(
        category: FileCategory,
        extension: &'static str,
        mime: &'static str,
    ) -> Self {
        Format {
            category,
            extension,
            mime,
        }
    }

    /// A hit whose end was confirmed structurally.
    pub(crate) fn validated(self, size: u64, confidence: Confidence) -> Option<Detection> {
        (size > 0).then_some(Detection {
            category: self.category,
            extension: self.extension,
            mime: self.mime,
            size,
            confidence,
            size_validated: true,
        })
    }

    /// A truncated, corrupt or clamped hit.
    pub(crate) fn partial(self, size: u64) -> Option<Detection> {
        (size > 0).then_some(Detection {
            category: self.category,
            extension: self.extension,
            mime: self.mime,
            size,
            confidence: Confidence::Low,
            size_validated: false,
        })
    }
}

/// Which bytes may start a signature.
pub(crate) enum Lead<'a> {
    /// Only candidates starting with one of these bytes.
    Bytes(&'a [u8]),
    /// Any first byte, but the byte at `offset` must be one of `bytes`
    /// (for magics that are not at offset zero, such as ISOBMFF box types).
    At { offset: usize, bytes: &'a [u8] },
    /// Any first byte.
    Any,
}

pub(crate) trait Detector: Send + Sync {
    fn kind(&self) -> SignatureKind;
    fn lead(&self) -> Lead<'_>;
    /// Categories this detector can report.
    fn categories(&self) -> &'static [FileCategory];
    /// Only probe block-aligned positions, even when scanning unaligned.
    fn aligned_only(&self) -> bool {
        false
    }
    /// Cheap pre-check on `head` run before a [`Src`] is built. Detectors
    /// with [`Lead::Any`] override it so unaligned scans stay fast.
    fn probe(&self, _head: &[u8]) -> bool {
        true
    }
    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection>;
    /// Maximum carved size for this detector under `config`.
    fn max_size(&self, config: &CarveConfig) -> u64 {
        config.max_file_size_for(self.kind())
    }
}

/// All detectors in priority order (first match wins at a position).
pub(crate) fn registry() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(jpeg::Jpeg),
        Box::new(png::Png),
        Box::new(gif::Gif),
        Box::new(riff::WebP),
        Box::new(riff::Avi),
        Box::new(riff::Wav),
        Box::new(bmp::Bmp),
        Box::new(tiff::Tiff),
        Box::new(raf::Raf),
        Box::new(psd::Psd),
        Box::new(blend::Blend),
        Box::new(flp::Flp),
        Box::new(exr::Exr),
        Box::new(isobmff::Isobmff),
        Box::new(matroska::Matroska),
        Box::new(mpeg_ps::MpegPs),
        Box::new(pdf::Pdf),
        Box::new(zip::Zip),
        Box::new(sevenz::SevenZip),
        Box::new(rar::Rar),
        Box::new(compress::Gzip),
        Box::new(compress::Zstd),
        Box::new(compress::Xz),
        Box::new(compress::Bzip2),
        Box::new(ole2::Ole2),
        Box::new(pst::Pst),
        Box::new(kdbx::Kdbx),
        Box::new(bplist::Bplist),
        Box::new(rtf::Rtf),
        Box::new(sqlite::Sqlite),
        Box::new(flac::Flac),
        Box::new(ogg::Ogg),
        Box::new(pgp::Pgp),
        Box::new(mp3::Mp3),
        Box::new(tar::Tar),
        Box::new(email::Email),
        Box::new(text::Text),
    ]
}

#[inline]
pub(crate) fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
pub(crate) fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
pub(crate) fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
pub(crate) fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
pub(crate) fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    /// Every detector must survive arbitrary bytes behind its magic without
    /// panicking, and never report more than is readable.
    #[test]
    fn detectors_survive_garbage() {
        let magics: &[&[u8]] = &[
            b"\xFF\xD8\xFF\xE0",
            b"\xFF\xD8\xFF\xDB",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
            b"GIF89a",
            b"RIFF\x10\x00\x00\x00WEBPVP8 ",
            b"RIFF\x10\x00\x00\x00AVI LIST",
            b"RIFF\x10\x00\x00\x00WAVEfmt ",
            b"RF64\xff\xff\xff\xffWAVEds64",
            b"BM",
            b"II*\x00\x08\x00\x00\x00",
            b"MM\x00*\x00\x00\x00\x08",
            b"\x00\x00\x00\x18ftypisom",
            b"\x00\x00\x00\x08widemdat",
            b"\x1aE\xdf\xa3",
            b"\x00\x00\x01\xBA\x44\x00\x04\x00\x04\x01\x01\x89\xC3\xF8",
            b"\x00\x00\x01\xBA\x21\x00\x01\x00\x01\x80\x00\x01",
            b"%PDF-1.7",
            b"PK\x03\x04\x14\x00",
            b"{\\rtf1",
            b"SQLite format 3\x00",
            b"fLaC\x00\x00\x00\x22",
            b"OggS\x00\x02",
            b"ID3\x03\x00\x00",
            b"\xFF\xFB\x90\x00",
            b"Hello",
            b"FUJIFILMCCD-RAW 0201FF383501X-T3\0\0",
            b"IIRO\x08\x00\x00\x00",
            b"IIU\x00\x08\x00\x00\x00",
            b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03",
            b"\x76\x2F\x31\x01\x02\x00\x00\x00channels\0chlist\0",
            b"7z\xBC\xAF\x27\x1C\x00\x04",
            b"Rar!\x1A\x07\x00",
            b"Rar!\x1A\x07\x01\x00",
            b"\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\x03",
            b"\x28\xB5\x2F\xFD\x04\x00",
            b"\xFD7zXZ\x00\x00\x01",
            b"BZh91AY&SY",
            b"bplist00\xD1",
            b"!BDN\x00\x00\x00\x00SM\x17\x00",
            b"From alice@example.com Mon Jan  1 00:00:00 2024\n",
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5\x01\x00\x04\x00",
            b"\x85\x01\x0C\x03",
            b"\xC6\x33\x04",
            b"-----BEGIN PGP MESSAGE-----\n",
            b"BLENDER-v405REND",
            b"BLENDER_V279",
            b"BLENDER17-01v0500",
            b"FLhd\x06\x00\x00\x00\x00\x00\x0c\x00\x60\x00FLdt",
            b"II*\x00\x10\x00\x00\x00CR\x02\x00",
            b"\x00\x00\x00\x18ftypcrx \x00\x00\x00\x01",
            b"\x00\x00\x00\x1cftypheic\x00\x00\x00\x00",
            b"RIFF\x10\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00",
            b"RIFF\x10\x00\x00\x00WEBPVP8L",
            b"Received: from a by b; Mon, 1 Jan 2024\n",
        ];
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for magic in magics {
            for round in 0..200 {
                let len = 8 + (next() % 3000) as usize;
                let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if round % 3 == 0 {
                    // Sprinkle structure-like bytes to reach deeper code paths.
                    for i in (0..len).step_by(7) {
                        data[i] = [0x00, 0xFF, b'P', 0x01][(next() % 4) as usize];
                    }
                }
                let m = magic.len().min(len);
                data[..m].copy_from_slice(&magic[..m]);
                for det in registry() {
                    let head_len = HEAD_LEN.min(data.len());
                    let head = data[..head_len].to_vec();
                    let r = with_src(&data, 0, u64::MAX, round * 13 % len, |src| {
                        det.detect(&head, src)
                    });
                    if let Some(d) = r {
                        assert!(d.size > 0 && d.size <= len as u64, "{:?}", det.kind());
                    }
                }
            }
        }
    }
}
