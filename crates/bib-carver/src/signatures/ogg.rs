//! Ogg: page walk with per-page CRC verification until every logical stream
//! that began in the file has emitted its end-of-stream page.

use super::{Detection, Detector, Format, Lead, le32};
use crate::crc::OggCrc;
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Ogg;

const OGG: Format = Format::new(FileCategory::Audio, "ogg", "audio/ogg");
const OPUS: Format = Format::new(FileCategory::Audio, "opus", "audio/ogg");
const OGA: Format = Format::new(FileCategory::Audio, "oga", "audio/ogg");
const OGV: Format = Format::new(FileCategory::Video, "ogv", "video/ogg");

const MAX_STREAMS: usize = 64;

struct Stream {
    serial: u32,
    next_seq: u32,
    ended: bool,
}

impl Detector for Ogg {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Ogg
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"O")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Audio, FileCategory::Video]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 28
            && &head[..4] == b"OggS"
            && head[4] == 0
            && head[5] & 0x07 == 0x02
            && le32(&head[18..22]) == 0
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 28
            || &head[..4] != b"OggS"
            || head[4] != 0
            || head[5] & 0x07 != 0x02
            || le32(&head[18..22]) != 0
        {
            return None;
        }
        let nsegs = u64::from(head[26]);
        let codec = src.array::<8>(27 + nsegs).unwrap_or_default();
        let format = if &codec[..7] == b"\x01vorbis" {
            OGG
        } else if &codec == b"OpusHead" {
            OPUS
        } else if &codec[..5] == b"\x7fFLAC" {
            OGA
        } else if &codec[..7] == b"\x80theora" {
            OGV
        } else {
            OGG
        };

        let limit = src.limit();
        let mut streams: Vec<Stream> = Vec::new();
        let mut page = Vec::with_capacity(65_307);
        let mut pos = 0u64;
        let mut pages = 0u64;
        loop {
            if src.cancelled() {
                return None;
            }
            let Some(h) = src.array::<27>(pos) else {
                return finish(format, pos, pages, limit, true);
            };
            if &h[..4] != b"OggS" || h[4] != 0 || h[5] & !0x07 != 0 {
                return finish(format, pos, pages, limit, false);
            }
            let flags = h[5];
            let serial = le32(&h[14..18]);
            let seq = le32(&h[18..22]);
            let stored_crc = le32(&h[22..26]);
            let nsegs = usize::from(h[26]);
            let Some(table) = src.bytes(pos + 27, nsegs) else {
                return finish(format, pos, pages, limit, true);
            };
            let body: u64 = table.iter().map(|&b| u64::from(b)).sum();
            let page_len = 27 + nsegs as u64 + body;
            if pos + page_len > limit {
                return finish(format, pos, pages, limit, true);
            }
            page.resize(page_len as usize, 0);
            if src.read(pos, &mut page) != page.len() {
                return finish(format, pos, pages, limit, true);
            }
            page[22..26].fill(0);
            let mut crc = OggCrc::default();
            crc.update(&page);
            if crc.value() != stored_crc {
                return finish(format, pos, pages, limit, false);
            }

            let bos = flags & 0x02 != 0;
            let eos = flags & 0x04 != 0;
            match streams.iter_mut().find(|s| s.serial == serial) {
                Some(s) => {
                    if bos || s.ended || seq != s.next_seq {
                        return finish(format, pos, pages, limit, false);
                    }
                    s.next_seq = seq.wrapping_add(1);
                    s.ended = eos;
                }
                None => {
                    // A new logical stream may only begin in the BOS group
                    // at the start of the file.
                    let in_bos_group =
                        streams.iter().all(|s| !s.ended) && pages == streams.len() as u64;
                    if !bos || seq != 0 || !in_bos_group || streams.len() >= MAX_STREAMS {
                        return finish(format, pos, pages, limit, false);
                    }
                    streams.push(Stream {
                        serial,
                        next_seq: 1,
                        ended: eos,
                    });
                }
            }
            pos += page_len;
            pages += 1;
            if streams.iter().all(|s| s.ended) {
                return format.validated(pos, Confidence::High);
            }
        }
    }
}

/// The walk stopped before every stream ended.
fn finish(format: Format, pos: u64, pages: u64, limit: u64, ran_out: bool) -> Option<Detection> {
    if pages < 2 {
        return None;
    }
    format.partial(if ran_out { limit } else { pos })
}
