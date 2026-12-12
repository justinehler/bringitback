//! Directory blocks: `struct direct` records in 512-byte `DIRBLKSIZ` chunks.
//!
//! Removing a name either folds its record into the previous record's `d_reclen` or,
//! for the first record of a chunk, zeroes `d_ino`. Either way the name stays on disk
//! until the space is reused, so [`parse_chunk`] also returns records found in the
//! slack after each live record's real size.

use bib_io::bytes::{slice, u8_at};

use crate::endian::Endian;

/// Directory chunk size.
pub const DIRBLKSIZ: usize = 512;

/// `d_type` values.
pub mod dtype {
    /// Unknown.
    pub const UNKNOWN: u8 = 0;
    /// Directory.
    pub const DIR: u8 = 4;
    /// Regular file.
    pub const REG: u8 = 8;
    /// Symbolic link.
    pub const LNK: u8 = 10;
    /// Whiteout.
    pub const WHT: u8 = 14;
}

/// One directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Direct {
    /// Inode number (`0` when lost).
    pub ino: u32,
    /// Raw name.
    pub name: Vec<u8>,
    /// `d_type`.
    pub dtype: u8,
    /// Byte offset within the directory.
    pub offset: u64,
    /// `false` for a deleted record.
    pub live: bool,
}

/// `DIRSIZ`: bytes a record with an `n`-byte name needs.
pub fn dirsiz(n: usize) -> usize {
    8 + ((n + 1 + 3) & !3)
}

fn valid_dtype(t: u8) -> bool {
    matches!(t, 0 | 1 | 2 | 4 | 6 | 8 | 10 | 12 | 14)
}

fn name_at(c: &[u8], off: usize, n: usize) -> Option<Vec<u8>> {
    let name = slice(c, off + 8, n);
    if n == 0 || name.len() != n || name.contains(&0) || name.contains(&b'/') {
        return None;
    }
    // Names are NUL-terminated on disk.
    (u8_at(c, off + 8 + n) == 0).then(|| name.to_vec())
}

/// Scans `[from, to)` of chunk `c` for deleted records.
fn slack(c: &[u8], e: Endian, from: usize, to: usize, base: u64, out: &mut Vec<Direct>) {
    let mut p = (from + 3) & !3;
    while p + 8 < to {
        let ino = e.u32(c, p);
        let reclen = usize::from(e.u16(c, p + 4));
        let t = u8_at(c, p + 6);
        let n = usize::from(u8_at(c, p + 7));
        let fits = n > 0 && p + dirsiz(n) <= to && reclen >= dirsiz(n) && reclen & 3 == 0;
        if ino != 0 && fits && valid_dtype(t) && t != dtype::WHT {
            if let Some(name) = name_at(c, p, n) {
                if name != b"." && name != b".." {
                    out.push(Direct {
                        ino,
                        name,
                        dtype: t,
                        offset: base + p as u64,
                        live: false,
                    });
                }
                p += dirsiz(n);
                continue;
            }
        }
        p += 4;
    }
}

/// Parses one 512-byte chunk at directory offset `base`. With `deleted`, records
/// recovered from slack (and zero-inode first records) are included.
pub fn parse_chunk(c: &[u8], e: Endian, base: u64, deleted: bool) -> Vec<Direct> {
    let mut out = Vec::new();
    let len = c.len().min(DIRBLKSIZ);
    let mut off = 0usize;
    while off + 8 <= len {
        let ino = e.u32(c, off);
        let reclen = usize::from(e.u16(c, off + 4));
        let t = u8_at(c, off + 6);
        let n = usize::from(u8_at(c, off + 7));
        if reclen < 8 || reclen & 3 != 0 || off + reclen > len {
            // Damaged chunk: salvage what looks like records in the rest.
            if deleted {
                slack(c, e, off, len, base, &mut out);
            }
            break;
        }
        let used = if n > 0 && dirsiz(n) <= reclen {
            dirsiz(n)
        } else {
            8
        };
        if let Some(name) = (n > 0 && dirsiz(n) <= reclen)
            .then(|| name_at(c, off, n))
            .flatten()
        {
            let dot = name == b"." || name == b"..";
            if ino != 0 && t != dtype::WHT {
                out.push(Direct {
                    ino,
                    name,
                    dtype: t,
                    offset: base + off as u64,
                    live: true,
                });
            } else if ino == 0 && deleted && !dot && valid_dtype(t) {
                out.push(Direct {
                    ino: 0,
                    name,
                    dtype: t,
                    offset: base + off as u64,
                    live: false,
                });
            }
        }
        if deleted && reclen > used {
            slack(c, e, off + used, off + reclen, base, &mut out);
        }
        off += reclen;
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn rec(c: &mut [u8], e: Endian, off: usize, ino: u32, reclen: u16, t: u8, name: &[u8]) {
        c[off..off + 4].copy_from_slice(&e.put32(ino));
        c[off + 4..off + 6].copy_from_slice(&e.put16(reclen));
        c[off + 6] = t;
        c[off + 7] = name.len() as u8;
        c[off + 8..off + 8 + name.len()].copy_from_slice(name);
    }

    #[test]
    fn live_slack_and_zeroed() {
        for e in [Endian::LITTLE, Endian::BIG] {
            let mut c = vec![0u8; 512];
            rec(&mut c, e, 0, 2, 12, dtype::DIR, b".");
            rec(&mut c, e, 12, 2, 12, dtype::DIR, b"..");
            // "keep" absorbs the deleted "gone.txt" after it.
            rec(&mut c, e, 24, 5, 36, dtype::REG, b"keep");
            rec(&mut c, e, 40, 6, 20, dtype::REG, b"gone.txt");
            rec(&mut c, e, 60, 7, 452, dtype::REG, b"last");
            let all = parse_chunk(&c, e, 1024, true);
            let names: Vec<(&[u8], bool)> =
                all.iter().map(|d| (d.name.as_slice(), d.live)).collect();
            assert!(names.contains(&(b"keep".as_slice(), true)));
            assert!(names.contains(&(b"gone.txt".as_slice(), false)));
            assert!(names.contains(&(b"last".as_slice(), true)));
            let gone = all
                .iter()
                .find(|d| !d.live)
                .unwrap_or_else(|| unreachable!());
            assert_eq!(gone.ino, 6);
            assert_eq!(gone.offset, 1064);
            let live = parse_chunk(&c, e, 0, false);
            assert_eq!(
                live.iter()
                    .filter(|d| d.name != b"." && d.name != b"..")
                    .count(),
                2
            );

            // First record of a chunk with a zeroed inode.
            let mut z = vec![0u8; 512];
            rec(&mut z, e, 0, 0, 512, dtype::REG, b"zeroed");
            let d = parse_chunk(&z, e, 0, true);
            assert_eq!(d.len(), 1);
            assert!(!d[0].live && d[0].ino == 0);
            assert!(parse_chunk(&z, e, 0, false).is_empty());
        }
        assert_eq!(dirsiz(1), 12);
        assert_eq!(dirsiz(4), 16);
    }
}
