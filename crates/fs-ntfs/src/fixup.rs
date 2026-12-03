//! Update Sequence Array ("multi-sector transfer protection") fixups.
//!
//! NTFS protects every multi-sector structure (`FILE` records, `INDX` blocks, `RCRD`
//! log pages) against torn writes: before writing, the last two bytes of every 512-byte
//! stride are saved in the Update Sequence Array and replaced with the Update Sequence
//! Number. Reading reverses that, and a stride whose last two bytes are not the USN was
//! not written together with the rest of the structure.

use crate::util::{corrupt, u16_at, Result};

/// Fixup stride: NTFS always protects 512-byte units, whatever the sector size.
pub const FIXUP_STRIDE: usize = 512;

/// Outcome of [`apply_fixups`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FixupReport {
    /// Number of 512-byte strides protected by the array.
    pub strides: usize,
    /// Strides whose trailer did not match the update sequence number (torn writes).
    pub mismatches: usize,
}

impl FixupReport {
    /// `true` when every protected stride matched.
    pub fn is_clean(&self) -> bool {
        self.mismatches == 0
    }
}

/// Verifies the signature `magic` and applies the Update Sequence Array of `buf` in
/// place. Structural problems (bad signature, array out of bounds, a stride count that
/// does not fit the buffer) are errors; mismatching strides are counted in the report
/// and still restored from the array.
pub fn apply_fixups(buf: &mut [u8], magic: &[u8; 4]) -> Result<FixupReport> {
    match buf.get(..4) {
        Some(m) if m == magic => {}
        Some(b"BAAD") => return Err(corrupt("record marked BAAD by chkdsk")),
        _ => return Err(corrupt("bad multi-sector structure signature")),
    }
    let usa_ofs = usize::from(u16_at(buf, 4).ok_or_else(|| corrupt("short header"))?);
    let usa_count = usize::from(u16_at(buf, 6).ok_or_else(|| corrupt("short header"))?);
    if usa_count < 2 {
        return Err(corrupt(format!("update sequence count {usa_count}")));
    }
    let strides = usa_count - 1;
    let usa_end = usa_ofs + 2 * usa_count;
    if usa_ofs < 8 || !usa_ofs.is_multiple_of(2) || usa_end > FIXUP_STRIDE - 2 {
        return Err(corrupt(format!("update sequence array at {usa_ofs}")));
    }
    if strides
        .checked_mul(FIXUP_STRIDE)
        .is_none_or(|n| n > buf.len())
    {
        return Err(corrupt(format!(
            "{strides} fixup strides do not fit a {}-byte structure",
            buf.len()
        )));
    }
    let usn = u16_at(buf, usa_ofs).ok_or_else(|| corrupt("short update sequence array"))?;
    let mut report = FixupReport {
        strides,
        mismatches: 0,
    };
    for i in 1..=strides {
        let saved = u16_at(buf, usa_ofs + 2 * i).ok_or_else(|| corrupt("short array"))?;
        let pos = i * FIXUP_STRIDE - 2;
        let Some(trailer) = buf.get_mut(pos..pos + 2) else {
            return Err(corrupt("fixup stride out of bounds"));
        };
        if trailer != usn.to_le_bytes() {
            report.mismatches += 1;
        }
        trailer.copy_from_slice(&saved.to_le_bytes());
    }
    Ok(report)
}

/// The inverse of [`apply_fixups`], used to build test structures: stores each stride's
/// trailer in the array and replaces it with `usn`. `buf` must already contain a header
/// whose array offset and count fit.
pub fn protect(buf: &mut [u8], usn: u16) -> Result<()> {
    let usa_ofs = usize::from(u16_at(buf, 4).ok_or_else(|| corrupt("short header"))?);
    let usa_count = usize::from(u16_at(buf, 6).ok_or_else(|| corrupt("short header"))?);
    if usa_count < 2 || usa_ofs + 2 * usa_count > FIXUP_STRIDE - 2 {
        return Err(corrupt("update sequence array out of bounds"));
    }
    let strides = usa_count - 1;
    if strides * FIXUP_STRIDE > buf.len() {
        return Err(corrupt("fixup strides exceed the buffer"));
    }
    let set = |buf: &mut [u8], at: usize, v: u16| -> Result<()> {
        buf.get_mut(at..at + 2)
            .ok_or_else(|| corrupt("out of bounds"))?
            .copy_from_slice(&v.to_le_bytes());
        Ok(())
    };
    set(buf, usa_ofs, usn)?;
    for i in 1..=strides {
        let pos = i * FIXUP_STRIDE - 2;
        let saved = u16_at(buf, pos).ok_or_else(|| corrupt("out of bounds"))?;
        set(buf, usa_ofs + 2 * i, saved)?;
        set(buf, pos, usn)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn record() -> Vec<u8> {
        let mut r: Vec<u8> = (0..1024u32).map(|i| (i * 7) as u8).collect();
        r[..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r
    }

    #[test]
    fn round_trip_and_torn_detection() {
        let orig = record();
        let mut r = orig.clone();
        protect(&mut r, 0x1234).unwrap();
        assert_eq!(&r[510..512], &0x1234u16.to_le_bytes());
        let mut fixed = r.clone();
        let rep = apply_fixups(&mut fixed, b"FILE").unwrap();
        assert_eq!(
            rep,
            FixupReport {
                strides: 2,
                mismatches: 0
            }
        );
        assert_eq!(&fixed[..0x30], &orig[..0x30]);
        assert_eq!(&fixed[0x36..], &orig[0x36..]);
        // A torn second stride.
        r[1022] ^= 0xFF;
        assert_eq!(apply_fixups(&mut r, b"FILE").unwrap().mismatches, 1);
    }

    #[test]
    fn structural_errors() {
        let mut r = record();
        assert!(apply_fixups(&mut r, b"INDX").is_err());
        r[6..8].copy_from_slice(&9u16.to_le_bytes()); // 8 strides > 1024 bytes
        assert!(apply_fixups(&mut r, b"FILE").is_err());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[4..6].copy_from_slice(&0x1FFu16.to_le_bytes()); // odd
        assert!(apply_fixups(&mut r, b"FILE").is_err());
        r[4..6].copy_from_slice(&0x1FCu16.to_le_bytes()); // overlaps the trailer
        assert!(apply_fixups(&mut r, b"FILE").is_err());
        let mut baad = record();
        baad[..4].copy_from_slice(b"BAAD");
        assert!(apply_fixups(&mut baad, b"FILE").is_err());
        assert!(apply_fixups(&mut [0u8; 3], b"FILE").is_err());
    }
}
