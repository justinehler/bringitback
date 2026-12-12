//! FL Studio project files (`.flp`).
//!
//! The file is two IFF-style chunks: `FLhd` (always 6 bytes: format, channel
//! count, pulses per quarter note) and `FLdt`, whose 32-bit length gives the
//! exact end of the file. When the shared search budget allows it, the event
//! stream inside `FLdt` is walked (byte, word, dword and variable-length
//! events) and must end exactly at the chunk end for a high-confidence hit.

use super::{Detection, Detector, Format, Lead, le16, le32};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Flp;

const FLP: Format = Format::new(FileCategory::Audio, "flp", "application/x-flp");

/// Offset of the event data.
const DATA_START: u64 = 22;

fn header_ok(head: &[u8]) -> bool {
    head.len() >= 22
        && &head[..4] == b"FLhd"
        && le32(&head[4..8]) == 6
        && le16(&head[8..10]) <= 0x0100
        && le16(&head[10..12]) <= 4096
        && (24..=1920).contains(&le16(&head[12..14]))
        && &head[14..18] == b"FLdt"
}

impl Detector for Flp {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Flp
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"F")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Audio]
    }

    fn probe(&self, head: &[u8]) -> bool {
        header_ok(head)
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !header_ok(head) {
            return None;
        }
        let data_len = u64::from(le32(&head[18..22]));
        // Every project starts with at least a version string event.
        if data_len < 8 {
            return None;
        }
        // The first event of every saved project is a small byte event or
        // the FL version text (id 199).
        let first = head.get(22).copied()?;
        if first >= 64 && first != 199 {
            return None;
        }
        let end = DATA_START + data_len;
        let limit = src.limit();
        if end > limit {
            return FLP.partial(limit);
        }
        // Walking the events costs O(data_len): charge it to the run's search
        // budget so dense false headers stay linear in the scan size.
        let granted = src.take_budget(data_len);
        let conf = if granted == data_len {
            let (tiled, reached) = walk_events(src, DATA_START, end);
            src.return_budget(end.saturating_sub(reached.min(end)));
            match tiled {
                Some(true) => Confidence::High,
                Some(false) => return None,
                None => Confidence::Medium,
            }
        } else {
            src.return_budget(granted);
            Confidence::Medium
        };
        FLP.validated(end, conf)
    }
}

/// Walks the event stream in `[start, end)`. Returns `Some(true)` when the
/// events tile the range exactly, `Some(false)` when they do not, `None` if
/// reading failed or the scan was cancelled, together with how far the walk
/// read.
fn walk_events(src: &mut Src<'_>, start: u64, end: u64) -> (Option<bool>, u64) {
    let mut pos = start;
    let r = walk_from(src, &mut pos, end);
    (r, pos)
}

fn walk_from(src: &mut Src<'_>, pos: &mut u64, end: u64) -> Option<bool> {
    let mut events = 0u64;
    while *pos < end {
        if events.is_multiple_of(65_536) && src.cancelled() {
            return None;
        }
        let id = src.u8(*pos)?;
        *pos += 1;
        let len = match id {
            0..=63 => 1,
            64..=127 => 2,
            128..=191 => 4,
            _ => {
                // 7-bit little-endian varint length, at most 4 bytes.
                let mut n = 0u64;
                let mut shift = 0;
                loop {
                    let b = src.u8(*pos)?;
                    *pos += 1;
                    n |= u64::from(b & 0x7F) << shift;
                    if b & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                    if shift > 21 {
                        return Some(false);
                    }
                }
                n
            }
        };
        *pos = pos.saturating_add(len);
        events += 1;
    }
    Some(*pos == end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    fn sample() -> Vec<u8> {
        let mut ev = Vec::new();
        // FLP_Version text event.
        ev.push(199);
        let ver = b"20.8.4.2576\0";
        ev.push(ver.len() as u8);
        ev.extend_from_slice(ver);
        for i in 0..200u32 {
            ev.extend_from_slice(&[(i % 64) as u8, 1]);
            ev.push(64 + (i % 64) as u8);
            ev.extend_from_slice(&(i as u16).to_le_bytes());
            ev.push(128 + (i % 64) as u8);
            ev.extend_from_slice(&i.to_le_bytes());
        }
        // A long text event with a two-byte varint length.
        ev.push(203);
        ev.extend_from_slice(&[0x90, 0x03]);
        ev.extend(std::iter::repeat_n(b'a', 400));
        let mut v = b"FLhd".to_vec();
        v.extend_from_slice(&6u32.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&12u16.to_le_bytes());
        v.extend_from_slice(&96u16.to_le_bytes());
        v.extend_from_slice(b"FLdt");
        v.extend_from_slice(&(ev.len() as u32).to_le_bytes());
        v.extend(ev);
        v
    }

    fn detect(data: &[u8]) -> Option<Detection> {
        let head = data[..data.len().min(64)].to_vec();
        with_src(data, 0, u64::MAX, 0, |src| Flp.detect(&head, src))
    }

    #[test]
    fn exact_size_from_fldt() {
        let v = sample();
        let mut disk = v.clone();
        disk.extend_from_slice(&[0x55; 1000]);
        let d = detect(&disk).unwrap();
        assert_eq!(d.size, v.len() as u64);
        assert_eq!(d.confidence, Confidence::High);
        assert_eq!(d.extension, "flp");
    }

    #[test]
    fn rejects_bad_headers_and_misaligned_events() {
        let v = sample();
        let mut bad = v.clone();
        bad[4] = 7;
        assert!(detect(&bad).is_none());
        let mut ppq = v.clone();
        ppq[12..14].copy_from_slice(&0u16.to_le_bytes());
        assert!(detect(&ppq).is_none());
        // Data length one byte too long: the events no longer tile it.
        let mut off = v.clone();
        let n = le32(&off[18..22]) + 1;
        off[18..22].copy_from_slice(&n.to_le_bytes());
        off.push(0);
        assert!(detect(&off).is_none());
        // Truncated.
        let d = detect(&v[..v.len() - 10]).unwrap();
        assert!(!d.size_validated);
    }
}
