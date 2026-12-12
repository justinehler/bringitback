//! Byte-order-aware readers (UFS stores everything in the creating host's order).

use bib_io::bytes::{be16, be32, be64, le16, le32, le64};

/// The byte order of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Endian {
    /// `true` for big-endian.
    pub big: bool,
}

impl Endian {
    /// Little-endian.
    pub const LITTLE: Endian = Endian { big: false };
    /// Big-endian.
    pub const BIG: Endian = Endian { big: true };

    /// `u16` at `off`.
    pub fn u16(self, b: &[u8], off: usize) -> u16 {
        if self.big {
            be16(b, off)
        } else {
            le16(b, off)
        }
    }

    /// `u32` at `off`.
    pub fn u32(self, b: &[u8], off: usize) -> u32 {
        if self.big {
            be32(b, off)
        } else {
            le32(b, off)
        }
    }

    /// `u64` at `off`.
    pub fn u64(self, b: &[u8], off: usize) -> u64 {
        if self.big {
            be64(b, off)
        } else {
            le64(b, off)
        }
    }

    /// `i32` at `off`.
    pub fn i32(self, b: &[u8], off: usize) -> i32 {
        self.u32(b, off) as i32
    }

    /// `i64` at `off`.
    pub fn i64(self, b: &[u8], off: usize) -> i64 {
        self.u64(b, off) as i64
    }

    /// Encodes a `u16`.
    pub fn put16(self, v: u16) -> [u8; 2] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    /// Encodes a `u32`.
    pub fn put32(self, v: u32) -> [u8; 4] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    /// Encodes a `u64`.
    pub fn put64(self, v: u64) -> [u8; 8] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    /// `"big"` or `"little"`.
    pub fn name(self) -> &'static str {
        if self.big {
            "big"
        } else {
            "little"
        }
    }
}
