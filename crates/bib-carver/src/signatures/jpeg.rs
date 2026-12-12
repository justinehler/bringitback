//! JPEG: segment walk by length, then entropy-coded data scan for EOI.
//!
//! Walking segments by their length fields steps over APPn payloads, so an
//! EXIF thumbnail (a complete JPEG with its own `FF D9`) inside APP1 never
//! ends the outer image early.

use super::{Detection, Detector, Format, Lead};
use crate::source::{Src, WINDOW_SIZE};
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Jpeg;

const FORMAT: Format = Format::new(FileCategory::Photo, "jpg", "image/jpeg");

impl Detector for Jpeg {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Jpeg
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(&[0xFF])
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Photo]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 4
            && head[..3] == [0xFF, 0xD8, 0xFF]
            && matches!(
                head[3],
                0xE0..=0xEF | 0xDB | 0xC0 | 0xC2 | 0xC4 | 0xDD | 0xFE
            )
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 4 || head[..3] != [0xFF, 0xD8, 0xFF] {
            return None;
        }
        if !matches!(
            head[3],
            0xE0..=0xEF | 0xDB | 0xC0 | 0xC2 | 0xC4 | 0xDD | 0xFE
        ) {
            return None;
        }
        walk(src)
    }
}

enum Stop {
    /// Ran out of readable bytes (device end, size limit or cancellation).
    Truncated,
    /// Bytes at this position cannot belong to a JPEG.
    Corrupt(u64),
}

#[derive(Default)]
struct Seen {
    sof: bool,
    sos: bool,
    tables: bool,
}

fn walk(src: &mut Src<'_>) -> Option<Detection> {
    let mut seen = Seen::default();
    match walk_inner(src, &mut seen) {
        Ok(end) => {
            if !seen.sof {
                return None;
            }
            let conf = if seen.sos && seen.tables {
                Confidence::High
            } else {
                Confidence::Medium
            };
            FORMAT.validated(end, conf)
        }
        Err(_) if src.cancelled() => None,
        Err(Stop::Truncated) if seen.sof => FORMAT.partial(src.limit()),
        Err(Stop::Corrupt(at)) if seen.sof && seen.sos => FORMAT.partial(at),
        Err(_) => None,
    }
}

fn walk_inner(src: &mut Src<'_>, seen: &mut Seen) -> Result<u64, Stop> {
    let limit = src.limit();
    let mut pos: u64 = 2;
    loop {
        if src.cancelled() {
            return Err(Stop::Truncated);
        }
        let b = src.u8(pos).ok_or(Stop::Truncated)?;
        if b != 0xFF {
            return Err(Stop::Corrupt(pos));
        }
        // Skip optional fill bytes before the marker code.
        let mut mpos = pos + 1;
        let marker = loop {
            let m = src.u8(mpos).ok_or(Stop::Truncated)?;
            if m != 0xFF {
                break m;
            }
            mpos += 1;
            if mpos - pos > 64 {
                return Err(Stop::Corrupt(pos));
            }
        };
        let after = mpos + 1;
        match marker {
            0xD9 => {
                return if seen.sos {
                    Ok(after)
                } else {
                    Err(Stop::Corrupt(pos))
                };
            }
            0x01 => {
                pos = after;
                continue;
            }
            0x00 | 0x02..=0xBF | 0xD0..=0xD8 => return Err(Stop::Corrupt(pos)),
            _ => {}
        }
        let len = u64::from(src.be16(after).ok_or(Stop::Truncated)?);
        if len < 2 {
            return Err(Stop::Corrupt(pos));
        }
        match marker {
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                let sof = src.array::<6>(after + 2).ok_or(Stop::Truncated)?;
                let precision = sof[0];
                let width = u16::from_be_bytes([sof[3], sof[4]]);
                let components = u64::from(sof[5]);
                if !(2..=16).contains(&precision)
                    || width == 0
                    || !(1..=4).contains(&components)
                    || len != 8 + 3 * components
                {
                    return Err(Stop::Corrupt(pos));
                }
                seen.sof = true;
            }
            0xC4 | 0xDB => seen.tables = true,
            0xDA => {
                let ns = u64::from(src.u8(after + 2).ok_or(Stop::Truncated)?);
                if !seen.sof || !(1..=4).contains(&ns) || len != 6 + 2 * ns {
                    return Err(Stop::Corrupt(pos));
                }
            }
            _ => {}
        }
        let seg_end = after + len;
        if seg_end > limit {
            return Err(Stop::Truncated);
        }
        if marker == 0xDA {
            seen.sos = true;
            pos = scan_entropy(src, seg_end)?;
        } else {
            pos = seg_end;
        }
    }
}

/// Scans entropy-coded data starting at `pos` and returns the position of the
/// `FF` byte of the next real marker. Stuffed bytes (`FF 00`), restart markers
/// and fill bytes are skipped; any other `FF xx` pair is corruption.
///
/// Stuffed bytes are stepped over inside the current view, so a view is only
/// requested once per window (or when an `FF` falls on its last byte), not
/// once per `FF 00` pair.
fn scan_entropy(src: &mut Src<'_>, mut pos: u64) -> Result<u64, Stop> {
    loop {
        if src.cancelled() {
            return Err(Stop::Truncated);
        }
        let v = src.view(pos, WINDOW_SIZE);
        if v.is_empty() {
            return Err(Stop::Truncated);
        }
        let len = v.len();
        let mut i = 0usize;
        // `Some(ff)`: an `FF` on the last byte of the view.
        let edge = loop {
            let Some(k) = memchr::memchr(0xFF, &v[i..]) else {
                break None;
            };
            let ff = i + k;
            let Some(&next) = v.get(ff + 1) else {
                break Some(ff);
            };
            match next {
                0x00 | 0xD0..=0xD7 => i = ff + 2,
                0xFF => i = ff + 1,
                0xC0..=0xCF | 0xD9..=0xDF | 0xE0..=0xEF | 0xFE => return Ok(pos + ff as u64),
                _ => return Err(Stop::Corrupt(pos + ff as u64)),
            }
        };
        match edge {
            None => pos += len as u64,
            Some(ff) => {
                let ff = pos + ff as u64;
                match src.u8(ff + 1).ok_or(Stop::Truncated)? {
                    0x00 | 0xD0..=0xD7 => pos = ff + 2,
                    0xFF => pos = ff + 1,
                    0xC0..=0xCF | 0xD9..=0xDF | 0xE0..=0xEF | 0xFE => return Ok(ff),
                    _ => return Err(Stop::Corrupt(ff)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    /// The former per-`FF` implementation, as a reference.
    fn reference(src: &mut Src<'_>, mut pos: u64) -> Result<u64, Stop> {
        loop {
            let v = src.view(pos, WINDOW_SIZE);
            if v.is_empty() {
                return Err(Stop::Truncated);
            }
            let Some(i) = memchr::memchr(0xFF, v) else {
                pos += v.len() as u64;
                continue;
            };
            let ff = pos + i as u64;
            let next = src.u8(ff + 1).ok_or(Stop::Truncated)?;
            match next {
                0x00 | 0xD0..=0xD7 => pos = ff + 2,
                0xFF => pos = ff + 1,
                0xC0..=0xCF | 0xD9..=0xDF | 0xE0..=0xEF | 0xFE => return Ok(ff),
                _ => return Err(Stop::Corrupt(ff)),
            }
        }
    }

    fn outcome(r: Result<u64, Stop>) -> (u8, u64) {
        match r {
            Ok(p) => (0, p),
            Err(Stop::Truncated) => (1, 0),
            Err(Stop::Corrupt(p)) => (2, p),
        }
    }

    #[test]
    fn entropy_scan_matches_reference() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..40 {
            // Dense stuffing (FF 00 every few bytes) across several windows,
            // with an `FF` placed on window edges in some rounds.
            let len = WINDOW_SIZE * 2 + (rnd() % 5000) as usize;
            let mut d: Vec<u8> = (0..len).map(|_| (rnd() % 200) as u8).collect();
            let mut i = 0;
            while i + 1 < len {
                if rnd() % 4 == 0 {
                    d[i] = 0xFF;
                    d[i + 1] = match rnd() % 20 {
                        0 => 0xD3,
                        1 => 0xFF,
                        _ => 0x00,
                    };
                }
                i += 2 + (rnd() % 6) as usize;
            }
            if round % 3 == 0 {
                d[WINDOW_SIZE - 1] = 0xFF;
                d[WINDOW_SIZE] = 0x00;
            }
            match round % 4 {
                0 => {
                    let at = len - 10;
                    d[at] = 0xFF;
                    d[at + 1] = 0xD9;
                }
                1 => {
                    let at = WINDOW_SIZE + 77;
                    d[at] = 0xFF;
                    d[at + 1] = 0x42;
                }
                _ => {}
            }
            for cache in [0, 100_000] {
                let new = with_src(&d, 0, u64::MAX, cache, |src| outcome(scan_entropy(src, 3)));
                let old = with_src(&d, 0, u64::MAX, cache, |src| outcome(reference(src, 3)));
                assert_eq!(new, old, "round {round} cache {cache}");
            }
        }
        // An FF as the very last byte is a truncation.
        let d = [1u8, 2, 0xFF];
        assert_eq!(
            with_src(&d, 0, u64::MAX, 0, |src| outcome(scan_entropy(src, 0))),
            (1, 0)
        );
    }
}
