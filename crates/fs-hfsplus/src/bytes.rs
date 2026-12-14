//! Bounds-checked readers and small helpers: the shared [`bib_io::bytes`] readers in
//! their `Option`-returning form (`None` past the end), plus HFS path joining.

use std::collections::HashMap;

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

/// Live paths handed out during one scan, so no two live entries share a path.
///
/// A damaged catalog can file two live items under one `(parent, name)` key — say a
/// folder record whose CNID was overwritten, next to the folder rebuilt from its
/// thread record under the old CNID. The first claimant keeps the plain name; later
/// ones become `name~id` (bib-fs' convention for colliding names).
#[derive(Debug, Default)]
pub(crate) struct LiveNames {
    held: HashMap<String, u64>,
}

impl LiveNames {
    /// `(name, path)` that live item `id` is emitted under in folder `parent`:
    /// `name` unless another live item already holds `parent/name`. Claiming the same
    /// path again for the same id returns it unchanged.
    pub(crate) fn claim(&mut self, parent: &str, name: &str, id: u64) -> (String, String) {
        let mut candidate = name.to_string();
        let mut round = 0u32;
        loop {
            let path = join(parent, &candidate);
            match self.held.get(&path) {
                Some(&holder) if holder != id => {}
                _ => {
                    self.held.insert(path.clone(), id);
                    return (candidate, path);
                }
            }
            round += 1;
            candidate = if round == 1 {
                format!("{name}~{id}")
            } else {
                format!("{name}~{id}~{round}")
            };
        }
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

    #[test]
    fn colliding_live_names_get_their_id() {
        let mut live = LiveNames::default();
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(live.claim("/", "Docs", 16), s("Docs", "/Docs"));
        assert_eq!(live.claim("/", "Docs", 16), s("Docs", "/Docs"));
        assert_eq!(live.claim("/", "Docs", 17), s("Docs~17", "/Docs~17"));
        assert_eq!(live.claim("/Docs", "a", 18), s("a", "/Docs/a"));
        // Even a real item already named like the fallback cannot collide.
        let mut live = LiveNames::default();
        assert_eq!(live.claim("/", "x~2", 9), s("x~2", "/x~2"));
        assert_eq!(live.claim("/", "x", 1), s("x", "/x"));
        assert_eq!(live.claim("/", "x", 2), s("x~2~2", "/x~2~2"));
    }
}
