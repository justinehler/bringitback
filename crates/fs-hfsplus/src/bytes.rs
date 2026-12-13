//! Bounds-checked readers and small helpers: the shared [`bib_io::bytes`] readers in
//! their `Option`-returning form (`None` past the end), plus HFS path joining.

/// Big-endian `u16` at `off`, `None` past the end.
pub(crate) use bib_io::bytes::try_be16 as be16;
/// Big-endian `u32` at `off`, `None` past the end.
pub(crate) use bib_io::bytes::try_be32 as be32;
/// Big-endian `u64` at `off`, `None` past the end.
pub(crate) use bib_io::bytes::try_be64 as be64;
/// Little-endian `u32` at `off`, `None` past the end.
pub(crate) use bib_io::bytes::try_le32 as le32;
/// Little-endian `u64` at `off`, `None` past the end.
pub(crate) use bib_io::bytes::try_le64 as le64;
pub(crate) use bib_io::bytes::{from_hex, to_hex};

/// `parent/name`, with the root written `/`.
pub(crate) fn join(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent.trim_end_matches('/'))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn readers_and_hex() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(be16(&b, 0), Some(0x0102));
        assert_eq!(be32(&b, 1), Some(0x0203_0405));
        assert_eq!(be64(&b, 1), Some(0x0203_0405_0607_0809));
        assert_eq!(le32(&b, 0), Some(0x0403_0201));
        assert_eq!(be64(&b, 2), None);
        assert_eq!(be16(&b, usize::MAX), None);
        assert_eq!(from_hex(&to_hex(&b)).unwrap(), b);
        assert_eq!(from_hex("0g"), None);
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a", "b"), "/a/b");
    }
}
