//! Directory entries: dentry blocks (`struct f2fs_dentry_block`) and inline dentries.
//!
//! Both share one layout: a little-endian slot bitmap, `f2fs_dir_entry` records (hash,
//! inode, name length, file type) and 8-byte name slots. Deleting a name only clears
//! its bitmap bits, so the record and name survive in the free slots until reused;
//! [`parse`] returns those too, validated by the name hash.
//!
//! Directories are hashed in levels of buckets; every data block of a directory is a
//! dentry block regardless of its bucket, so listing reads every mapped block.

use bib_io::bytes::{le16, le32, slice, u8_at};

fn tea_transform(buf: &mut [u32; 4], input: &[u32; 4]) {
    let mut sum = 0u32;
    let (mut b0, mut b1) = (buf[0], buf[1]);
    let [a, b, c, d] = *input;
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            (b1 << 4).wrapping_add(a) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(b),
        );
        b1 = b1.wrapping_add(
            (b0 << 4).wrapping_add(c) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(d),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn str2hashbuf(msg: &[u8], len: usize) -> [u32; 4] {
    let mut out = [0u32; 4];
    let mut pad = (len as u32) | ((len as u32) << 8);
    pad |= pad << 16;
    let mut val = pad;
    let take = len.min(16);
    let mut w = 0usize;
    for i in 0..take {
        if i & 3 == 0 {
            val = pad;
        }
        val = u32::from(msg.get(i).copied().unwrap_or(0)).wrapping_add(val << 8);
        if i & 3 == 3 {
            if let Some(s) = out.get_mut(w) {
                *s = val;
            }
            w += 1;
            val = pad;
        }
    }
    if w < 4 {
        if let Some(s) = out.get_mut(w) {
            *s = val;
        }
        w += 1;
    }
    while w < 4 {
        if let Some(s) = out.get_mut(w) {
            *s = pad;
        }
        w += 1;
    }
    out
}

/// `f2fs_dentry_hash` of a (case-sensitive) name; `0` for `.` and `..`.
pub fn dentry_hash(name: &[u8]) -> u32 {
    if name == b"." || name == b".." {
        return 0;
    }
    let mut buf = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    let mut p = name;
    let mut len = name.len();
    loop {
        let input = str2hashbuf(p, len);
        tea_transform(&mut buf, &input);
        if len <= 16 {
            break;
        }
        len -= 16;
        p = p.get(16..).unwrap_or_default();
    }
    buf[0]
}

/// Bytes of a `f2fs_dir_entry`.
pub const DIR_ENTRY_SIZE: usize = 11;
/// Bytes of a name slot.
pub const SLOT_LEN: usize = 8;
/// Dentries in a 4 KiB dentry block.
pub const NR_DENTRY_IN_BLOCK: usize = 214;
/// Bitmap bytes of a dentry block.
pub const DENTRY_BITMAP_SIZE: usize = 27;
/// Reserved bytes after the bitmap in a dentry block.
pub const DENTRY_RESERVED: usize = 3;

/// File types of dentries.
pub mod ftype {
    /// Unknown.
    pub const UNKNOWN: u8 = 0;
    /// Regular file.
    pub const REG: u8 = 1;
    /// Directory.
    pub const DIR: u8 = 2;
    /// Symbolic link.
    pub const SYMLINK: u8 = 7;
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dentry {
    /// Stored name hash.
    pub hash: u32,
    /// Inode number.
    pub ino: u32,
    /// Raw name.
    pub name: Vec<u8>,
    /// File type.
    pub ftype: u8,
    /// First slot.
    pub slot: usize,
    /// `false` for a deleted entry recovered from free slots.
    pub live: bool,
    /// Stored hash equals the computed name hash.
    pub hash_ok: bool,
}

/// Geometry of a dentry area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Number of slots.
    pub nr: usize,
    /// Bitmap offset.
    pub bitmap: usize,
    /// Bitmap bytes.
    pub bitmap_size: usize,
    /// Offset of the dentry array.
    pub dentries: usize,
    /// Offset of the name slots.
    pub names: usize,
}

impl Layout {
    /// A regular 4 KiB dentry block.
    pub const BLOCK: Layout = Layout {
        nr: NR_DENTRY_IN_BLOCK,
        bitmap: 0,
        bitmap_size: DENTRY_BITMAP_SIZE,
        dentries: DENTRY_BITMAP_SIZE + DENTRY_RESERVED,
        names: DENTRY_BITMAP_SIZE + DENTRY_RESERVED + NR_DENTRY_IN_BLOCK * DIR_ENTRY_SIZE,
    };

    /// The inline dentry area of `len` bytes (`MAX_INLINE_DATA`).
    pub fn inline(len: usize) -> Layout {
        let nr = len * 8 / ((DIR_ENTRY_SIZE + SLOT_LEN) * 8 + 1);
        let bitmap_size = nr.div_ceil(8);
        let reserved = len.saturating_sub((DIR_ENTRY_SIZE + SLOT_LEN) * nr + bitmap_size);
        Layout {
            nr,
            bitmap: 0,
            bitmap_size,
            dentries: bitmap_size + reserved,
            names: bitmap_size + reserved + nr * DIR_ENTRY_SIZE,
        }
    }
}

fn bit(b: &[u8], l: &Layout, i: usize) -> bool {
    u8_at(b, l.bitmap + i / 8) & (1 << (i % 8)) != 0
}

fn read_entry(b: &[u8], l: &Layout, i: usize) -> (u32, u32, usize, u8) {
    let off = l.dentries + i * DIR_ENTRY_SIZE;
    (
        le32(b, off),
        le32(b, off + 4),
        usize::from(le16(b, off + 8)),
        u8_at(b, off + 10),
    )
}

fn plausible_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name.contains(&0)
        && !name.contains(&b'/')
        && std::str::from_utf8(name).is_ok_and(|s| !s.chars().any(char::is_control))
}

/// Parses a dentry area: live entries (bitmap bits set) and, with `deleted`, entries
/// recovered from free slots. `.` and `..` are skipped.
pub fn parse(b: &[u8], l: &Layout, deleted: bool) -> Vec<Dentry> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut claimed = vec![false; l.nr];
    while i < l.nr {
        if !bit(b, l, i) {
            i += 1;
            continue;
        }
        let (hash, ino, len, ft) = read_entry(b, l, i);
        let slots = len.div_ceil(SLOT_LEN).max(1);
        if len == 0 || len > 255 || i + slots > l.nr {
            i += 1;
            continue;
        }
        for c in claimed.iter_mut().skip(i).take(slots) {
            *c = true;
        }
        let name = slice(b, l.names + i * SLOT_LEN, len).to_vec();
        if ino != 0 && name != b"." && name != b".." {
            out.push(Dentry {
                hash,
                ino,
                hash_ok: dentry_hash(&name) == hash,
                name,
                ftype: ft,
                slot: i,
                live: true,
            });
        }
        i += slots;
    }
    if !deleted {
        return out;
    }
    let mut i = 0usize;
    while i < l.nr {
        if claimed.get(i).copied().unwrap_or(true) {
            i += 1;
            continue;
        }
        let (hash, ino, len, ft) = read_entry(b, l, i);
        let slots = len.div_ceil(SLOT_LEN).max(1);
        let fits = len > 0
            && len <= 255
            && i + slots <= l.nr
            && claimed.iter().skip(i).take(slots).all(|c| !c);
        if !fits || ino == 0 || ft > 7 {
            i += 1;
            continue;
        }
        let name = slice(b, l.names + i * SLOT_LEN, len).to_vec();
        let hash_ok = dentry_hash(&name) == hash;
        if (hash_ok || plausible_name(&name)) && name != b"." && name != b".." && !name.is_empty() {
            for c in claimed.iter_mut().skip(i).take(slots) {
                *c = true;
            }
            out.push(Dentry {
                hash,
                ino,
                name,
                ftype: ft,
                slot: i,
                live: false,
                hash_ok,
            });
            i += slots;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn put(b: &mut [u8], l: &Layout, slot: usize, ino: u32, name: &[u8], live: bool) {
        let off = l.dentries + slot * DIR_ENTRY_SIZE;
        b[off..off + 4].copy_from_slice(&dentry_hash(name).to_le_bytes());
        b[off + 4..off + 8].copy_from_slice(&ino.to_le_bytes());
        b[off + 8..off + 10].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[off + 10] = ftype::REG;
        let n = l.names + slot * SLOT_LEN;
        b[n..n + name.len()].copy_from_slice(name);
        if live {
            for s in slot..slot + name.len().div_ceil(SLOT_LEN) {
                b[l.bitmap + s / 8] |= 1 << (s % 8);
            }
        }
    }

    #[test]
    fn hash_basics() {
        assert_eq!(dentry_hash(b"."), 0);
        assert_eq!(dentry_hash(b".."), 0);
        assert_ne!(dentry_hash(b"a"), dentry_hash(b"b"));
        // Long names fold 16 bytes at a time.
        let long = [b'x'; 40];
        assert_ne!(dentry_hash(&long), dentry_hash(&long[..39]));
    }

    #[test]
    fn layouts() {
        let l = Layout::BLOCK;
        assert_eq!(l.names + l.nr * SLOT_LEN, 4096);
        let i = Layout::inline(3488);
        assert_eq!(i.nr, 182);
        assert_eq!(i.bitmap_size, 23);
        assert_eq!(i.names + i.nr * SLOT_LEN, 3488);
    }

    #[test]
    fn live_and_deleted() {
        let l = Layout::BLOCK;
        let mut b = vec![0u8; 4096];
        put(&mut b, &l, 0, 3, b".", true);
        put(&mut b, &l, 1, 3, b"..", true);
        put(&mut b, &l, 2, 10, b"a-long-file-name.txt", true);
        put(&mut b, &l, 5, 11, b"gone.txt", false);
        put(&mut b, &l, 6, 12, b"x", true);
        let live = parse(&b, &l, false);
        assert_eq!(live.len(), 2);
        assert!(live.iter().all(|d| d.hash_ok && d.live));
        let all = parse(&b, &l, true);
        let gone = all.iter().find(|d| !d.live).unwrap();
        assert_eq!(gone.name, b"gone.txt");
        assert_eq!(gone.ino, 11);
        assert_eq!(all.len(), 3);
    }
}
