//! Bounds-checked big-endian readers and CRC-32C.
//!
//! Out-of-range reads return `0`; callers check lengths before trusting values.

/// Big-endian `u16` at `off` (`0` when out of range).
pub fn be16(b: &[u8], off: usize) -> u16 {
    b.get(off..off.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or(0)
}

/// Big-endian `u32` at `off` (`0` when out of range).
pub fn be32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0)
}

/// Big-endian `u64` at `off` (`0` when out of range).
pub fn be64(b: &[u8], off: usize) -> u64 {
    b.get(off..off.saturating_add(8))
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

/// Little-endian `u32` at `off` (`0` when out of range).
pub fn le32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

/// Byte at `off` (`0` when out of range).
pub fn u8_at(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

const POLY: u32 = 0x82F6_3B78;

#[allow(clippy::indexing_slicing)] // const fn over a fixed 256-entry table
const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = make_table();

fn update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// The standard CRC-32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    !update(!0, data)
}

/// The XFS metadata checksum of `buf`: CRC-32C with the four bytes at `crc_off`
/// treated as zero (XFS stores the result little-endian at `crc_off`).
pub fn xfs_cksum(buf: &[u8], crc_off: usize) -> u32 {
    let head = buf.get(..crc_off.min(buf.len())).unwrap_or_default();
    let tail = buf.get(crc_off.saturating_add(4)..).unwrap_or_default();
    let mut c = update(!0, head);
    if crc_off.saturating_add(4) <= buf.len() {
        c = update(c, &[0; 4]);
    }
    !update(c, tail)
}

/// Whether the XFS checksum stored at `crc_off` of `buf` is correct.
pub fn verify_cksum(buf: &[u8], crc_off: usize) -> bool {
    crc_off.saturating_add(4) <= buf.len() && xfs_cksum(buf, crc_off) == le32(buf, crc_off)
}

/// Computes and stores the XFS checksum of `buf` at `crc_off` (used by test image
/// builders; the driver itself never writes).
pub fn set_cksum(buf: &mut [u8], crc_off: usize) {
    let c = xfs_cksum(buf, crc_off);
    if let Some(s) = buf.get_mut(crc_off..crc_off.saturating_add(4)) {
        s.copy_from_slice(&c.to_le_bytes());
    }
}

/// Formats a 16-byte UUID as `8-4-4-4-12` lowercase hex.
pub fn format_uuid(u: &[u8; 16]) -> String {
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h.get(..8).unwrap_or_default(),
        h.get(8..12).unwrap_or_default(),
        h.get(12..16).unwrap_or_default(),
        h.get(16..20).unwrap_or_default(),
        h.get(20..).unwrap_or_default()
    )
}

/// Display form of a raw name: valid UTF-8 as-is, other bytes as `%XX`; `/` and NUL
/// are escaped too so names never split paths.
pub fn display_name(raw: &[u8]) -> String {
    let mut s = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '/' => s.push_str("%2F"),
                '\0' => s.push_str("%00"),
                c => s.push(c),
            }
        }
        for b in chunk.invalid() {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Lowercase hex of `b`.
pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parses lowercase/uppercase hex (`None` on odd length or bad digits).
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_helpers() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let mut buf = vec![7u8; 64];
        set_cksum(&mut buf, 8);
        assert!(verify_cksum(&buf, 8));
        buf[20] ^= 1;
        assert!(!verify_cksum(&buf, 8));
        assert!(!verify_cksum(&buf, 62));
        assert_eq!(be32(&[1, 2, 3], 0), 0);
        assert_eq!(be16(&[1, 2, 3], 1), 0x0203);
        assert_eq!(display_name(b"a/b\xff"), "a%2Fb%FF");
        assert_eq!(from_hex(&to_hex(b"xyz")).as_deref(), Some(&b"xyz"[..]));
    }
}
