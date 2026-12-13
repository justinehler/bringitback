//! Keys: `struct bpos`, `struct bkey`, node-local `bkey_format`s and packed keys.
//!
//! A packed key (`format == 0`) stores its fields as a big bit string that starts at
//! the most significant bit of its last 64-bit word and runs towards the first word;
//! the three header bytes (`u64s`, `format`, `type`) sit in the low bits of the first
//! word. Fields are stored relative to the format's `field_offset`.

use bib_io::bytes::{le32, le64, u8_at};

/// Fields of a key, in packing order.
pub const NR_FIELDS: usize = 6;
/// `KEY_FORMAT_CURRENT`: an unpacked `struct bkey` (5 u64s).
pub const KEY_FORMAT_CURRENT: u8 = 1;
/// Size of `struct bkey` in u64s.
pub const BKEY_U64S: usize = 5;

/// Key types (`KEY_TYPE_*`) this driver reads.
pub mod ty {
    /// Deleted.
    pub const DELETED: u8 = 0;
    /// Whiteout.
    pub const WHITEOUT: u8 = 1;
    /// Error.
    pub const ERROR: u8 = 2;
    /// Hash-table whiteout (dirents, xattrs).
    pub const HASH_WHITEOUT: u8 = 4;
    /// Btree node pointer (v1).
    pub const BTREE_PTR: u8 = 5;
    /// Data extent.
    pub const EXTENT: u8 = 6;
    /// Reserved (unwritten) space.
    pub const RESERVATION: u8 = 7;
    /// Inode (v1).
    pub const INODE: u8 = 8;
    /// Inode generation placeholder.
    pub const INODE_GENERATION: u8 = 9;
    /// Directory entry.
    pub const DIRENT: u8 = 10;
    /// Reflink pointer.
    pub const REFLINK_P: u8 = 15;
    /// Inline data extent.
    pub const INLINE_DATA: u8 = 17;
    /// Btree node pointer (v2).
    pub const BTREE_PTR_V2: u8 = 18;
    /// Subvolume.
    pub const SUBVOLUME: u8 = 21;
    /// Snapshot.
    pub const SNAPSHOT: u8 = 22;
    /// Inode (v2).
    pub const INODE_V2: u8 = 23;
    /// Inode (v3).
    pub const INODE_V3: u8 = 29;

    /// Deleted / whiteout keys.
    pub fn is_deletion(t: u8) -> bool {
        matches!(t, DELETED | WHITEOUT | HASH_WHITEOUT | ERROR)
    }

    /// Any inode key.
    pub fn is_inode(t: u8) -> bool {
        matches!(t, INODE | INODE_V2 | INODE_V3)
    }
}

/// A position in a btree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Bpos {
    /// Inode number.
    pub inode: u64,
    /// Offset.
    pub offset: u64,
    /// Snapshot id.
    pub snapshot: u32,
}

impl Bpos {
    /// Decodes the 20-byte little-endian `struct bpos` at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        Self {
            snapshot: le32(b, off),
            offset: le64(b, off + 4),
            inode: le64(b, off + 12),
        }
    }
}

/// An unpacked key header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bkey {
    /// Key type.
    pub ty: u8,
    /// Position.
    pub p: Bpos,
    /// Size in sectors (extents).
    pub size: u32,
    /// Version.
    pub version: (u32, u64),
}

impl Bkey {
    /// First sector of an extent key.
    pub fn start(&self) -> u64 {
        self.p.offset.saturating_sub(u64::from(self.size))
    }
}

/// A node's key format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Format {
    /// Packed key size in u64s (including the header bytes).
    pub key_u64s: u8,
    /// Number of fields used.
    pub nr_fields: u8,
    /// Bits per field.
    pub bits: [u8; NR_FIELDS],
    /// Offset added to each field.
    pub offset: [u64; NR_FIELDS],
}

impl Format {
    /// Decodes the 56-byte `struct bkey_format` at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        let mut f = Format {
            key_u64s: u8_at(b, off),
            nr_fields: u8_at(b, off + 1),
            ..Format::default()
        };
        for i in 0..NR_FIELDS {
            if let Some(x) = f.bits.get_mut(i) {
                *x = u8_at(b, off + 2 + i);
            }
            if let Some(x) = f.offset.get_mut(i) {
                *x = le64(b, off + 8 + 8 * i);
            }
        }
        f
    }

    /// Whether the format is self-consistent (fits its key size, no field wider than
    /// 64 bits).
    pub fn is_valid(&self) -> bool {
        let total: u32 = self.bits.iter().map(|&b| u32::from(b)).sum();
        usize::from(self.nr_fields) <= NR_FIELDS
            && self.key_u64s >= 1
            && usize::from(self.key_u64s) <= BKEY_U64S + 1
            && self.bits.iter().all(|&b| b <= 64)
            && total + 24 <= u32::from(self.key_u64s) * 64
    }

    /// Unpacks the packed key whose first byte is at `off` of `b`.
    pub fn unpack(&self, b: &[u8], off: usize, ty: u8) -> Option<Bkey> {
        let words = usize::from(self.key_u64s);
        let word = |i: usize| -> Option<u64> {
            let o = off.checked_add(i.checked_mul(8)?)?;
            b.get(o..o + 8)
                .and_then(|s| <[u8; 8]>::try_from(s).ok())
                .map(u64::from_le_bytes)
        };
        let mut idx = words.checked_sub(1)?;
        let mut w = word(idx)?;
        let mut avail = 64u32;
        let mut vals = [0u64; NR_FIELDS];
        for (f, val) in vals.iter_mut().enumerate() {
            if f >= usize::from(self.nr_fields) {
                break;
            }
            let bits = u32::from(*self.bits.get(f)?);
            let mut v: u64 = 0;
            let mut need = bits;
            while need > 0 {
                if avail == 0 {
                    idx = idx.checked_sub(1)?;
                    w = word(idx)?;
                    avail = 64;
                }
                let take = need.min(avail);
                let chunk = if take == 64 { w } else { w >> (64 - take) };
                v = if take == 64 {
                    chunk
                } else {
                    (v << take) | chunk
                };
                w = if take == 64 { 0 } else { w << take };
                avail -= take;
                need -= take;
            }
            *val = v.wrapping_add(*self.offset.get(f)?);
        }
        Some(Bkey {
            ty,
            p: Bpos {
                inode: vals[0],
                offset: vals[1],
                snapshot: u32::try_from(vals[2]).ok()?,
            },
            size: u32::try_from(vals[3]).ok()?,
            version: (u32::try_from(vals[4]).ok()?, vals[5]),
        })
    }
}

/// Decodes the unpacked `struct bkey` at `off`.
pub fn parse_unpacked(b: &[u8], off: usize) -> Bkey {
    Bkey {
        ty: u8_at(b, off + 2),
        version: (le32(b, off + 12), le64(b, off + 4)),
        size: le32(b, off + 16),
        p: Bpos::parse(b, off + 20),
    }
}

/// One key read from a bset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVal<'a> {
    /// The key.
    pub k: Bkey,
    /// Its value.
    pub v: &'a [u8],
}

/// Iterates the keys of a bset's key area `d` with node format `fmt`. Stops at the
/// first malformed key.
pub fn keys<'a>(d: &'a [u8], fmt: &Format) -> Vec<KeyVal<'a>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o + 8 <= d.len() {
        let u64s = usize::from(u8_at(d, o));
        if u64s == 0 {
            break;
        }
        let len = u64s * 8;
        let Some(end) = o.checked_add(len).filter(|&e| e <= d.len()) else {
            break;
        };
        let format = u8_at(d, o + 1) & 0x7F;
        let t = u8_at(d, o + 2);
        let (k, klen) = if format == KEY_FORMAT_CURRENT {
            if u64s < BKEY_U64S {
                break;
            }
            (Some(parse_unpacked(d, o)), BKEY_U64S * 8)
        } else if format == 0 && fmt.is_valid() && u64s >= usize::from(fmt.key_u64s) {
            (fmt.unpack(d, o, t), usize::from(fmt.key_u64s) * 8)
        } else {
            break;
        };
        let Some(k) = k else {
            break;
        };
        out.push(KeyVal {
            k,
            v: d.get(o + klen..end).unwrap_or_default(),
        });
        o = end;
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Mirror of the kernel's `bch2_bkey_pack_key` for the test.
    #[allow(clippy::needless_range_loop)]
    fn pack(f: &Format, vals: [u64; 6]) -> Vec<u8> {
        let words = f.key_u64s as usize;
        let mut w = vec![0u64; words];
        let mut idx = words - 1;
        let mut avail = 64u32;
        for i in 0..f.nr_fields as usize {
            let bits = u32::from(f.bits[i]);
            let v = vals[i] - f.offset[i];
            let mut need = bits;
            while need > 0 {
                if avail == 0 {
                    idx -= 1;
                    avail = 64;
                }
                let take = need.min(avail);
                let part = if take == 64 {
                    v
                } else {
                    (v >> (need - take)) & ((1u64 << take) - 1)
                };
                w[idx] |= if take == 64 {
                    part
                } else {
                    part << (avail - take)
                };
                avail -= take;
                need -= take;
            }
        }
        let mut out = Vec::new();
        for x in w {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out
    }

    #[test]
    #[allow(clippy::needless_range_loop)]
    fn packed_round_trip() {
        let f = Format {
            key_u64s: 3,
            nr_fields: 6,
            bits: [13, 40, 0, 7, 0, 30],
            offset: [4096, 0, u64::from(u32::MAX), 0, 0, 5],
        };
        assert!(f.is_valid());
        let vals = [
            4096 + 4321,
            0xAB_CDEF_1234,
            u64::from(u32::MAX),
            100,
            0,
            5 + 999_999,
        ];
        let mut b = pack(&f, vals);
        b[0] = 3;
        b[2] = ty::DIRENT;
        let k = f.unpack(&b, 0, ty::DIRENT).unwrap();
        assert_eq!(k.p.inode, 4096 + 4321);
        assert_eq!(k.p.offset, 0xAB_CDEF_1234);
        assert_eq!(k.p.snapshot, u32::MAX);
        assert_eq!(k.size, 100);
        assert_eq!(k.version, (0, 1_000_004));
        let ks = keys(&b, &f);
        assert_eq!(ks.len(), 1);
        assert_eq!(ks[0].k, k);
    }
}
