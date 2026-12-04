//! Bounds-checked integer readers and small text / hex helpers.
//!
//! Out-of-range reads return `0`; callers check lengths before trusting values.

macro_rules! reader {
    ($name:ident, $t:ty, $n:expr, $conv:ident) => {
        #[doc = concat!("`", stringify!($t), "` (", stringify!($conv), ") at `off` (`0` when out of range).")]
        pub fn $name(b: &[u8], off: usize) -> $t {
            b.get(off..off.saturating_add($n))
                .and_then(|s| <[u8; $n]>::try_from(s).ok())
                .map(<$t>::$conv)
                .unwrap_or(0)
        }
    };
}

reader!(le16, u16, 2, from_le_bytes);
reader!(le32, u32, 4, from_le_bytes);
reader!(le64, u64, 8, from_le_bytes);
reader!(be16, u16, 2, from_be_bytes);
reader!(be32, u32, 4, from_be_bytes);
reader!(be64, u64, 8, from_be_bytes);

/// Byte at `off` (`0` when out of range).
pub fn u8_at(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

/// `len` bytes at `off`, clipped to the buffer.
pub fn slice(b: &[u8], off: usize, len: usize) -> &[u8] {
    let start = off.min(b.len());
    let end = off.saturating_add(len).min(b.len());
    b.get(start..end).unwrap_or_default()
}

/// Lowercase hex of `b`.
pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parses hex (`None` on odd length or bad digits).
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 == 1 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Display form of raw bytes: valid UTF-8 as-is, other bytes as `%XX`.
pub fn display_bytes(raw: &[u8]) -> String {
    let mut s = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        s.push_str(chunk.valid());
        for b in chunk.invalid() {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Decodes UTF-16 code units (unpaired surrogates become U+FFFD).
pub fn utf16_units(units: impl IntoIterator<Item = u16>) -> String {
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Decodes UTF-16LE bytes, stopping at the first NUL unit.
pub fn utf16le(b: &[u8]) -> String {
    utf16_units(
        b.chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| {
                u16::from_le_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            })
            .take_while(|&u| u != 0),
    )
}

/// Decodes UTF-16BE bytes, stopping at the first NUL unit.
pub fn utf16be(b: &[u8]) -> String {
    utf16_units(
        b.chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| {
                u16::from_be_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            })
            .take_while(|&u| u != 0),
    )
}

/// Formats 16 bytes as an `8-4-4-4-12` lowercase hex UUID.
pub fn format_uuid(u: &[u8]) -> String {
    let h = to_hex(slice(u, 0, 16));
    format!(
        "{}-{}-{}-{}-{}",
        h.get(..8).unwrap_or_default(),
        h.get(8..12).unwrap_or_default(),
        h.get(12..16).unwrap_or_default(),
        h.get(16..20).unwrap_or_default(),
        h.get(20..).unwrap_or_default()
    )
}

/// Reads exactly `len` bytes at `off` of `dev`, or `None` (short device, I/O error or
/// a length above `max`).
pub fn read_vec(
    dev: &dyn bib_fs::BlockDevice,
    off: u64,
    len: usize,
    max: usize,
) -> Option<Vec<u8>> {
    if len > max || off.checked_add(len as u64)? > dev.len() {
        return None;
    }
    let mut v = vec![0u8; len];
    dev.read_exact_at(off, &mut v).ok()?;
    Some(v)
}
