//! Bounds-checked byte-field readers and small text, hex, UUID, hash and date helpers
//! shared by every parser.
//!
//! # Integer readers
//!
//! Two families, both panic-free:
//!
//! * [`le16`], [`le32`], [`le64`], [`be16`], [`be32`], [`be64`] (and the signed
//!   [`le_i16`], [`le_i32`], [`le_i64`]) return **`0` when the field is out of range**.
//!   Use them after the structure's length has been validated once.
//! * [`try_le16`] ... [`try_be64`] return **`None` when out of range**, for parsers that
//!   must distinguish a zero field from a truncated structure.
//!
//! [`array`] reads any fixed-size field, [`slice`] clips a range to the buffer and
//! [`sub`] returns `None` instead of clipping.
//!
//! # Text and identifiers
//!
//! [`to_hex`] / [`from_hex`], [`utf16le`] / [`utf16be`] (NUL-terminated),
//! [`display_bytes`], [`format_uuid`] (RFC 4122 byte order) and [`format_guid`]
//! (Microsoft mixed-endian GUID), [`sanitize_name`] (a safe single path component).
//!
//! # Hashing and dates
//!
//! [`fnv64`] / [`fnv64_words`] (FNV-1a, stable synthetic ids) and the proleptic
//! Gregorian conversions [`days_from_civil`] / [`civil_from_days`] (Howard Hinnant's
//! algorithms, valid for every `i64` day count that fits the year range).

use std::fmt::Write as _;

/// Reads `N` bytes at `off`, or `None` when the field does not fit in `b`.
#[inline]
pub fn array<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}

macro_rules! readers {
    ($( $zero:ident, $try:ident, $t:ty, $n:expr, $conv:ident );* $(;)?) => {
        $(
            #[doc = concat!("`", stringify!($t), "` (", stringify!($conv),
                ") at `off`; `0` when out of range.")]
            #[inline]
            pub fn $zero(b: &[u8], off: usize) -> $t {
                array::<$n>(b, off).map(<$t>::$conv).unwrap_or(0)
            }

            #[doc = concat!("`", stringify!($t), "` (", stringify!($conv),
                ") at `off`; `None` when out of range.")]
            #[inline]
            pub fn $try(b: &[u8], off: usize) -> Option<$t> {
                array::<$n>(b, off).map(<$t>::$conv)
            }
        )*
    };
}

readers! {
    le16, try_le16, u16, 2, from_le_bytes;
    le32, try_le32, u32, 4, from_le_bytes;
    le64, try_le64, u64, 8, from_le_bytes;
    be16, try_be16, u16, 2, from_be_bytes;
    be32, try_be32, u32, 4, from_be_bytes;
    be64, try_be64, u64, 8, from_be_bytes;
    le_i16, try_le_i16, i16, 2, from_le_bytes;
    le_i32, try_le_i32, i32, 4, from_le_bytes;
    le_i64, try_le_i64, i64, 8, from_le_bytes;
    be_i32, try_be_i32, i32, 4, from_be_bytes;
    be_i64, try_be_i64, i64, 8, from_be_bytes;
}

/// Byte at `off` (`0` when out of range).
#[inline]
pub fn u8_at(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

/// 24-bit little-endian value at `off` (`0` when out of range).
#[inline]
pub fn le24(b: &[u8], off: usize) -> u32 {
    array::<3>(b, off).map_or(0, |[x, y, z]| u32::from_le_bytes([x, y, z, 0]))
}

/// 48-bit little-endian value at `off` (`0` when out of range).
#[inline]
pub fn le48(b: &[u8], off: usize) -> u64 {
    array::<6>(b, off).map_or(0, |[a, c, d, e, f, g]| {
        u64::from_le_bytes([a, c, d, e, f, g, 0, 0])
    })
}

/// `len` bytes at `off`, clipped to the buffer (possibly empty).
#[inline]
pub fn slice(b: &[u8], off: usize, len: usize) -> &[u8] {
    let start = off.min(b.len());
    let end = off.saturating_add(len).min(b.len());
    b.get(start..end).unwrap_or_default()
}

/// Exactly `len` bytes at `off`, or `None` when they do not fit.
#[inline]
pub fn sub(b: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    b.get(off..off.checked_add(len)?)
}

/// Writes `bytes` at `off` in `buf` if they fit (silently ignored otherwise). Handy for
/// building fixtures.
pub fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    if let Some(dst) = off
        .checked_add(bytes.len())
        .and_then(|end| buf.get_mut(off..end))
    {
        dst.copy_from_slice(bytes);
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex of `b`.
pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for &x in b {
        for nib in [x >> 4, x & 15] {
            s.push(char::from(
                HEX.get(usize::from(nib)).copied().unwrap_or(b'0'),
            ));
        }
    }
    s
}

/// Parses hex (either case); `None` on odd length or a bad digit.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|[h, l]| Some((nib(*h)? << 4) | nib(*l)?))
        .collect()
}

/// Display form of raw bytes: valid UTF-8 as-is, every other byte as `%XX`.
pub fn display_bytes(raw: &[u8]) -> String {
    let mut s = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        s.push_str(chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(s, "%{b:02X}");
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

/// Decodes UTF-16LE bytes, stopping at the first NUL unit (a trailing odd byte is
/// ignored).
pub fn utf16le(b: &[u8]) -> String {
    utf16_units(
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0),
    )
}

/// Decodes UTF-16BE bytes, stopping at the first NUL unit (a trailing odd byte is
/// ignored).
pub fn utf16be(b: &[u8]) -> String {
    utf16_units(
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .take_while(|&u| u != 0),
    )
}

/// NUL-terminated (or full-length) Latin-1/ASCII-ish text, lossily decoded and trimmed.
pub fn c_string(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default())
        .trim()
        .to_string()
}

/// Formats the first 16 bytes of `u` (zero-padded if shorter) as an RFC 4122
/// `8-4-4-4-12` lowercase UUID, bytes in stored order (ext4, XFS, Btrfs, APFS, ZFS).
pub fn format_uuid(u: &[u8]) -> String {
    let mut b = [0u8; 16];
    let n = u.len().min(16);
    if let (Some(d), Some(s)) = (b.get_mut(..n), u.get(..n)) {
        d.copy_from_slice(s);
    }
    let h = to_hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        h.get(..8).unwrap_or_default(),
        h.get(8..12).unwrap_or_default(),
        h.get(12..16).unwrap_or_default(),
        h.get(16..20).unwrap_or_default(),
        h.get(20..).unwrap_or_default()
    )
}

/// Formats 16 bytes as a Microsoft mixed-endian GUID (first three fields
/// little-endian), uppercase: `{d1:08X}-{d2:04X}-{d3:04X}-XXXX-XXXXXXXXXXXX` (GPT, NTFS,
/// ReFS, BitLocker, VHDX). Shorter input is zero-padded.
pub fn format_guid(u: &[u8]) -> String {
    let mut b = [0u8; 16];
    let n = u.len().min(16);
    if let (Some(d), Some(s)) = (b.get_mut(..n), u.get(..n)) {
        d.copy_from_slice(s);
    }
    let [a0, a1, a2, a3, b0, b1, c0, c1, rest @ ..] = b;
    let mut s = format!(
        "{:08X}-{:04X}-{:04X}-",
        u32::from_le_bytes([a0, a1, a2, a3]),
        u16::from_le_bytes([b0, b1]),
        u16::from_le_bytes([c0, c1])
    );
    for (i, x) in rest.iter().enumerate() {
        if i == 2 {
            s.push('-');
        }
        let _ = write!(s, "{x:02X}");
    }
    s
}

/// The 16 stored bytes of a mixed-endian GUID string (inverse of [`format_guid`]; case
/// and surrounding braces are ignored).
pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|&c| c != '-')
        .collect();
    let raw: [u8; 16] = from_hex(&hex)?.try_into().ok()?;
    let [a0, a1, a2, a3, b0, b1, c0, c1, r0, r1, r2, r3, r4, r5, r6, r7] = raw;
    Some([
        a3, a2, a1, a0, b1, b0, c1, c0, r0, r1, r2, r3, r4, r5, r6, r7,
    ])
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// 64-bit FNV-1a over several byte strings, each followed by a `0xFF` separator (so
/// `["ab", "c"]` and `["a", "bc"]` differ). Used for stable synthetic entry ids.
pub fn fnv64(parts: &[&[u8]]) -> u64 {
    let mut h = FNV_OFFSET;
    for p in parts {
        for &b in *p {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h ^= 0xFF;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// 64-bit FNV-1a over the little-endian bytes of `words` (no separators).
pub fn fnv64_words(words: &[u64]) -> u64 {
    let mut h = FNV_OFFSET;
    for w in words {
        for b in w.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
    }
    h
}

/// Makes `name` safe as a single path component: `/` becomes `%2F`, NUL `%00`, an
/// empty name becomes `#<id>` and `.` / `..` become `%2E` / `%2E%2E`.
pub fn sanitize_name(name: &str, id: u64) -> String {
    let mut s = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '/' => s.push_str("%2F"),
            '\0' => s.push_str("%00"),
            c => s.push(c),
        }
    }
    match s.as_str() {
        "" => format!("#{id}"),
        "." => "%2E".into(),
        ".." => "%2E%2E".into(),
        _ => s,
    }
}

/// Turns raw on-disk name bytes into a single path component the simple way: invalid
/// UTF-8 is replaced, `/` and NUL become `_`, and an empty / `.` / `..` name becomes
/// `fallback`.
pub fn sanitize_component(raw: &[u8], fallback: &str) -> String {
    let s: String = String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        fallback.to_string()
    } else {
        s
    }
}

/// Days since 1970-01-01 of the proleptic Gregorian date `y-m-d` (`m` 1–12, `d` 1–31;
/// out-of-range months and days are not rejected, they extrapolate). Howard Hinnant's
/// `days_from_civil`.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = i64::from(m);
    let d = i64::from(d);
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let mp = (m + 9).rem_euclid(12); // March = 0
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// The proleptic Gregorian `(year, month 1–12, day 1–31)` of `days` since 1970-01-01.
/// Howard Hinnant's `civil_from_days`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(i64::from(m <= 2));
    (y, m as u32, d as u32)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounds_checked() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(le32(&b, 0), 0x0403_0201);
        assert_eq!(be32(&b, 0), 0x0102_0304);
        assert_eq!(be64(&b, 0), 0x0102_0304_0506_0708);
        assert_eq!(le64(&b, 1), 0);
        assert_eq!(try_le64(&b, 1), None);
        assert_eq!(try_be16(&b, 6), Some(0x0708));
        assert_eq!(le16(&b, usize::MAX), 0);
        assert_eq!(le24(&b, 0), 0x03_0201);
        assert_eq!(le48(&b, 2), 0x0807_0605_0403);
        assert_eq!(le_i16(&[0xFF, 0xFF], 0), -1);
        assert_eq!(u8_at(&b, 9), 0);
        assert_eq!(slice(&b, 6, 10), &[7, 8]);
        assert_eq!(slice(&b, 20, 10), &[] as &[u8]);
        assert_eq!(sub(&b, 6, 3), None);
        let mut buf = [0u8; 4];
        put(&mut buf, 2, &[9, 9]);
        put(&mut buf, 3, &[1, 1]);
        assert_eq!(buf, [0, 0, 9, 9]);
    }

    #[test]
    fn text_and_ids() {
        assert_eq!(to_hex(&[0xde, 0xad, 0x01]), "dead01");
        assert_eq!(from_hex("DEad01"), Some(vec![0xde, 0xad, 0x01]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(utf16le(b"a\0b\0\0\0c\0"), "ab");
        assert_eq!(utf16be(b"\0a\0b"), "ab");
        assert_eq!(utf16le(&[0x00, 0xD8, b'x', 0]), "\u{FFFD}x");
        assert_eq!(display_bytes(b"a\xffb"), "a%FFb");
        assert_eq!(c_string(b" hi \0junk"), "hi");
        let raw: Vec<u8> = (0..16u8).collect();
        assert_eq!(format_uuid(&raw), "00010203-0405-0607-0809-0a0b0c0d0e0f");
        assert_eq!(format_guid(&raw), "03020100-0504-0706-0809-0A0B0C0D0E0F");
        assert_eq!(parse_guid(&format_guid(&raw)).unwrap().to_vec(), raw);
        assert_eq!(
            parse_guid("{4967D63B-2E29-4AD8-8399-F6A339E3D001}").unwrap()[..4],
            [0x3B, 0xD6, 0x67, 0x49]
        );
        assert_eq!(format_uuid(&[1]), "01000000-0000-0000-0000-000000000000");
    }

    #[test]
    fn hashes_and_names() {
        assert_ne!(fnv64(&[b"ab", b"c"]), fnv64(&[b"a", b"bc"]));
        assert_eq!(fnv64_words(&[]), FNV_OFFSET);
        // FNV-1a 64 of "a" is 0xaf63dc4c8601ec8c; with the separator it differs.
        assert_ne!(fnv64(&[b"a"]), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(sanitize_name("a/b", 1), "a%2Fb");
        assert_eq!(sanitize_name("", 7), "#7");
        assert_eq!(sanitize_name("..", 1), "%2E%2E");
        assert_eq!(sanitize_name("x\0y", 1), "x%00y");
        assert_eq!(sanitize_component(b"a/b", "x"), "a_b");
        assert_eq!(sanitize_component(b"..", "x"), "x");
    }

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(days_from_civil(1601, 1, 1), -134_774);
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(
            days_from_civil(2024, 2, 29) + 1,
            days_from_civil(2024, 3, 1)
        );
        for d in (-1_000_000..1_000_000).step_by(997) {
            let (y, m, dd) = civil_from_days(d);
            assert!((1..=12).contains(&m) && (1..=31).contains(&dd));
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        // Extreme inputs do not panic.
        let _ = civil_from_days(i64::MAX);
        let _ = civil_from_days(i64::MIN);
        let _ = days_from_civil(i64::MAX, 12, 31);
        let _ = days_from_civil(i64::MIN, 1, 1);
    }
}
