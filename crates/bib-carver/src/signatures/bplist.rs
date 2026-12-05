//! Apple binary property lists (`bplist00`).
//!
//! A binary plist ends with a 32-byte trailer giving the offset-table
//! position, the integer and reference widths and the object count. The
//! trailer is located by searching for its fixed shape and accepted only if
//! the offset table ends exactly where the trailer begins and its entries
//! point inside the object area.

use super::{Detection, Detector, Format, Lead, be64};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Bplist;

const FORMAT: Format = Format::new(FileCategory::Document, "plist", "application/x-bplist");
const MAX_CHECKED_OFFSETS: u64 = 4096;

fn width_ok(w: u8) -> bool {
    matches!(w, 1 | 2 | 4 | 8)
}

fn read_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
}

/// Whether a valid trailer starts at `t`.
fn trailer_at(src: &mut Src<'_>, t: u64) -> bool {
    let Some(tr) = src.array::<32>(t) else {
        return false;
    };
    if tr[..6] != [0; 6] || !width_ok(tr[6]) || !width_ok(tr[7]) {
        return false;
    }
    let int_size = u64::from(tr[6]);
    let num = be64(&tr[8..16]);
    let top = be64(&tr[16..24]);
    let table = be64(&tr[24..32]);
    if num == 0 || num > 1 << 32 || top >= num || table < 9 {
        return false;
    }
    if table.checked_add(num * int_size) != Some(t) {
        return false;
    }
    // Object references must fit the declared reference width.
    if tr[7] < 8 && num > 1u64 << (8 * u32::from(tr[7])) {
        return false;
    }
    let check = num.min(MAX_CHECKED_OFFSETS);
    let Some(raw) = src.bytes(table, (check * int_size) as usize) else {
        return false;
    };
    let offs: Vec<u64> = raw.chunks_exact(int_size as usize).map(read_uint).collect();
    if !offs.iter().all(|&o| (8..table).contains(&o)) {
        return false;
    }
    if num <= MAX_CHECKED_OFFSETS {
        // The top object must start with a known marker.
        let Some(marker) = src.u8(offs[top as usize]) else {
            return false;
        };
        if !matches!(marker >> 4, 0x0..=0x6 | 0x8 | 0xA | 0xC | 0xD) {
            return false;
        }
    }
    true
}

/// Position of the first non-zero byte in `[from, to)` within the shared search budget.
fn first_nonzero(src: &mut Src<'_>, from: u64, to: u64) -> Option<u64> {
    let want = to.min(src.limit()).saturating_sub(from);
    let granted = src.take_budget(want);
    if granted == 0 {
        return None;
    }
    let bound = from + granted;
    let mut pos = from;
    while pos < bound {
        if src.cancelled() {
            src.return_budget(bound - pos);
            return None;
        }
        let v = src.view(pos, (bound - pos).min(1 << 20) as usize);
        if v.is_empty() {
            src.return_budget(bound - pos);
            return None;
        }
        if let Some(i) = v.iter().position(|&b| b != 0) {
            let at = pos + i as u64;
            src.return_budget(bound - at.saturating_add(1).min(bound));
            return Some(at);
        }
        pos += v.len() as u64;
    }
    None
}

impl Detector for Bplist {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Bplist
    }

    fn lead(&self) -> Lead<'_> {
        Lead::Bytes(b"b")
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn probe(&self, head: &[u8]) -> bool {
        head.len() >= 10
            && &head[..8] == b"bplist00"
            && matches!(head[8] >> 4, 0x0..=0x6 | 0x8 | 0xA | 0xC | 0xD)
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if head.len() < 10 || &head[..8] != b"bplist00" {
            return None;
        }
        // The first object follows the header and has a known marker.
        if !matches!(head[8] >> 4, 0x0..=0x6 | 0x8 | 0xA | 0xC | 0xD) {
            return None;
        }
        let limit = src.limit();
        let mut from = 9u64;
        let mut checks = 0u64;
        while let Some(t) = src.find_budgeted(from, limit, &[0u8; 6]) {
            checks += 1;
            if checks.is_multiple_of(65_536) && src.cancelled() {
                return None;
            }
            // A trailer starts with exactly six zero bytes followed by the
            // (non-zero) offset width, so inside a run of zeros only the
            // position six bytes before its end can start one.
            let z = first_nonzero(src, t + 6, limit)?;
            let candidate = z - 6;
            if trailer_at(src, candidate) {
                return FORMAT.validated(candidate + 32, Confidence::High);
            }
            from = z;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::with_src;

    /// `{"a": 256}` with 2-byte offsets whose last entry ends in a zero byte.
    fn plist() -> Vec<u8> {
        let mut v = b"bplist00".to_vec();
        v.extend_from_slice(&[0xD1, 1, 2]); // dict at 8
        v.extend_from_slice(b"\x51a"); // "a" at 11
        v.resize(256, 0x11); // filler
        v.extend_from_slice(&[0x11, 0x01, 0x00]); // int 256 at 256
        let table = v.len() as u64;
        for off in [8u16, 11, 256] {
            v.extend_from_slice(&off.to_be_bytes());
        }
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 1]);
        v.extend_from_slice(&3u64.to_be_bytes());
        v.extend_from_slice(&0u64.to_be_bytes());
        v.extend_from_slice(&table.to_be_bytes());
        v
    }

    #[test]
    fn trailer_found_after_zero_bytes_and_before_zero_padding() {
        let p = plist();
        let mut data = p.clone();
        data.extend(vec![0u8; 3 << 20]);
        let head = data[..64].to_vec();
        let d = with_src(&data, 0, u64::MAX, 4096, |src| Bplist.detect(&head, src)).unwrap();
        assert_eq!(d.size, p.len() as u64);
        assert!(d.size_validated);

        // Without its trailer, a long zero run is crossed quickly and rejected.
        let mut cut = p[..p.len() - 32].to_vec();
        cut.extend(vec![0u8; 8 << 20]);
        let head = cut[..64].to_vec();
        assert!(with_src(&cut, 0, u64::MAX, 4096, |src| Bplist.detect(&head, src)).is_none());
    }
}
