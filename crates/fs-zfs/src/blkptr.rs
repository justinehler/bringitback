//! Block pointers (`blkptr_t`) and data virtual addresses (`dva_t`).
//!
//! A block pointer is 128 bytes: three DVAs (`vdev`, `offset`, allocated size, gang
//! bit), the property word (logical / physical size, compression, checksum, type,
//! level, byte order, encryption, dedup, embedded), birth txgs, fill count and the
//! checksum of the block it points to. Embedded block pointers carry up to 112 bytes of
//! (compressed) data in place of the DVAs.

use crate::bytes::{put, Endian};
use crate::checksum::Cksum;

/// Size of a block pointer.
pub const BLKPTR_SIZE: usize = 128;
/// Bytes before the first allocatable byte of a vdev (two labels + boot region).
pub const VDEV_LABEL_START: u64 = 4 << 20;
/// Size of a gang header.
pub const GANG_HEADER_SIZE: usize = 512;

/// A data virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Dva {
    /// Top-level vdev id.
    pub vdev: u64,
    /// RAID-Z layout grid (unused).
    pub grid: u8,
    /// Allocated size in bytes (0 for an empty DVA).
    pub asize: u64,
    /// Byte offset within the vdev's allocatable space.
    pub offset: u64,
    /// The DVA points to a gang header.
    pub gang: bool,
}

impl Dva {
    /// Decodes the two words of a DVA.
    pub fn from_words(w0: u64, w1: u64) -> Self {
        Self {
            vdev: (w0 >> 32) & 0x00FF_FFFF,
            grid: ((w0 >> 24) & 0xFF) as u8,
            asize: (w0 & 0x00FF_FFFF) << 9,
            offset: (w1 & !(1 << 63)) << 9,
            gang: w1 >> 63 != 0,
        }
    }

    /// Encodes the two words of a DVA.
    pub fn to_words(&self) -> (u64, u64) {
        let w0 = ((self.vdev & 0x00FF_FFFF) << 32)
            | (u64::from(self.grid) << 24)
            | ((self.asize >> 9) & 0x00FF_FFFF);
        let w1 = ((self.offset >> 9) & !(1 << 63)) | (u64::from(self.gang) << 63);
        (w0, w1)
    }

    /// `true` when both words are zero.
    pub fn is_empty(&self) -> bool {
        self.to_words() == (0, 0)
    }

    /// Byte offset on a single-disk vdev's device.
    pub fn phys(&self) -> Option<u64> {
        self.offset.checked_add(VDEV_LABEL_START)
    }
}

/// A decoded block pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlkPtr {
    /// Raw words in host order (needed for embedded payloads).
    pub words: [u64; 16],
}

/// Property-word accessors.
impl BlkPtr {
    /// Parses 128 bytes in byte order `e`.
    pub fn parse(b: &[u8], e: Endian) -> Self {
        let mut words = [0u64; 16];
        for (i, w) in words.iter_mut().enumerate() {
            *w = e.u64(b, i * 8);
        }
        Self { words }
    }

    /// Encodes to 128 bytes in byte order `e`.
    pub fn encode(&self, e: Endian) -> [u8; BLKPTR_SIZE] {
        let mut out = [0u8; BLKPTR_SIZE];
        for (i, w) in self.words.iter().enumerate() {
            put(&mut out, i * 8, &e.put_u64(*w));
        }
        out
    }

    /// An all-zero (hole) block pointer.
    pub fn hole() -> Self {
        Self { words: [0; 16] }
    }

    fn w(&self, i: usize) -> u64 {
        self.words.get(i).copied().unwrap_or(0)
    }

    fn set_w(&mut self, i: usize, v: u64) {
        if let Some(w) = self.words.get_mut(i) {
            *w = v;
        }
    }

    /// The property word.
    pub fn prop(&self) -> u64 {
        self.w(6)
    }

    /// DVA `i` (0..3).
    pub fn dva(&self, i: usize) -> Dva {
        Dva::from_words(self.w(i * 2), self.w(i * 2 + 1))
    }

    /// Sets DVA `i`.
    pub fn set_dva(&mut self, i: usize, d: Dva) {
        let (a, b) = d.to_words();
        self.set_w(i * 2, a);
        self.set_w(i * 2 + 1, b);
    }

    /// The payload is stored in the block pointer itself.
    pub fn is_embedded(&self) -> bool {
        (self.prop() >> 39) & 1 != 0
    }

    /// A hole (unallocated, reads as zeros).
    pub fn is_hole(&self) -> bool {
        !self.is_embedded() && self.dva(0).is_empty()
    }

    /// Logical (uncompressed) size in bytes.
    pub fn lsize(&self) -> u64 {
        if self.is_embedded() {
            (self.prop() & 0x01FF_FFFF) + 1
        } else {
            ((self.prop() & 0xFFFF) + 1) << 9
        }
    }

    /// Physical (compressed) size in bytes.
    pub fn psize(&self) -> u64 {
        if self.is_embedded() {
            ((self.prop() >> 25) & 0x7F) + 1
        } else {
            (((self.prop() >> 16) & 0xFFFF) + 1) << 9
        }
    }

    /// Compression algorithm.
    pub fn compress(&self) -> u8 {
        ((self.prop() >> 32) & 0x7F) as u8
    }

    /// Checksum algorithm (0 for embedded pointers).
    pub fn checksum(&self) -> u8 {
        if self.is_embedded() {
            0
        } else {
            ((self.prop() >> 40) & 0xFF) as u8
        }
    }

    /// Embedded payload type (`0` = data).
    pub fn embedded_type(&self) -> u8 {
        ((self.prop() >> 40) & 0xFF) as u8
    }

    /// DMU object type of the block.
    pub fn typ(&self) -> u8 {
        ((self.prop() >> 48) & 0xFF) as u8
    }

    /// Indirection level (0 = data).
    pub fn level(&self) -> u8 {
        ((self.prop() >> 56) & 0x1F) as u8
    }

    /// Uses encryption or authentication.
    pub fn uses_crypt(&self) -> bool {
        (self.prop() >> 61) & 1 != 0
    }

    /// Deduplicated.
    pub fn dedup(&self) -> bool {
        (self.prop() >> 62) & 1 != 0
    }

    /// Byte order of the block's contents.
    pub fn byteorder(&self) -> Endian {
        if self.prop() >> 63 != 0 {
            Endian::Little
        } else {
            Endian::Big
        }
    }

    /// Physical birth txg (falls back to the logical birth).
    pub fn phys_birth(&self) -> u64 {
        if self.is_embedded() {
            0
        } else if self.w(9) != 0 {
            self.w(9)
        } else {
            self.w(10)
        }
    }

    /// Logical birth txg.
    pub fn birth(&self) -> u64 {
        self.w(10)
    }

    /// Number of non-hole blocks below this pointer (`BP_GET_FILL`: an encrypted
    /// block's fill word carries the last 4 bytes of its IV).
    pub fn fill(&self) -> u64 {
        if self.is_embedded() || crate::crypt::bp_is_encrypted(self) {
            1
        } else {
            self.w(11)
        }
    }

    /// Checksum of the physical block.
    pub fn cksum(&self) -> Cksum {
        [self.w(12), self.w(13), self.w(14), self.w(15)]
    }

    /// The physical payload of an embedded block pointer (`psize` bytes).
    pub fn embedded_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        for (i, w) in self.words.iter().enumerate() {
            if i == 6 || i == 10 {
                continue;
            }
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.truncate(usize::try_from(self.psize()).unwrap_or(0).min(112));
        out
    }

    /// A short JSON-friendly description.
    pub fn describe(&self) -> serde_json::Value {
        let d = self.dva(0);
        serde_json::json!({
            "vdev": d.vdev,
            "offset": d.offset,
            "asize": d.asize,
            "gang": d.gang,
            "lsize": self.lsize(),
            "psize": self.psize(),
            "compression": crate::compress::name(self.compress()),
            "checksum": crate::checksum::name(self.checksum()),
            "birth": self.birth(),
            "level": self.level(),
            "type": self.typ(),
            "embedded": self.is_embedded(),
            "encrypted": self.uses_crypt(),
        })
    }
}

/// Fields of a regular block pointer (test generators).
#[derive(Debug, Clone, Copy, Default)]
pub struct BpSpec {
    /// Up to three DVAs.
    pub dvas: [Dva; 3],
    /// Logical size (multiple of 512).
    pub lsize: u64,
    /// Physical size (multiple of 512).
    pub psize: u64,
    /// Compression.
    pub compress: u8,
    /// Checksum algorithm.
    pub checksum: u8,
    /// DMU object type.
    pub typ: u8,
    /// Level.
    pub level: u8,
    /// Byte order of the block.
    pub endian: Endian,
    /// Birth txg.
    pub birth: u64,
    /// Fill count.
    pub fill: u64,
    /// Checksum words.
    pub cksum: Cksum,
}

impl BpSpec {
    /// Builds the block pointer.
    pub fn build(&self) -> BlkPtr {
        let mut bp = BlkPtr::hole();
        for (i, d) in self.dvas.iter().enumerate() {
            bp.set_dva(i, *d);
        }
        let prop = ((self.lsize >> 9).saturating_sub(1) & 0xFFFF)
            | (((self.psize >> 9).saturating_sub(1) & 0xFFFF) << 16)
            | (u64::from(self.compress & 0x7F) << 32)
            | (u64::from(self.checksum) << 40)
            | (u64::from(self.typ) << 48)
            | (u64::from(self.level & 0x1F) << 56)
            | (u64::from(self.endian == Endian::Little) << 63);
        bp.set_w(6, prop);
        bp.set_w(10, self.birth);
        bp.set_w(11, self.fill);
        for (i, c) in self.cksum.iter().enumerate() {
            bp.set_w(12 + i, *c);
        }
        bp
    }

    /// Builds an embedded-data block pointer holding `payload` (≤ 112 bytes, already
    /// compressed with `compress`).
    pub fn embedded(
        payload: &[u8],
        lsize: u64,
        compress: u8,
        typ: u8,
        birth: u64,
        e: Endian,
    ) -> BlkPtr {
        let mut bp = BlkPtr::hole();
        let mut padded = payload.to_vec();
        padded.resize(112, 0);
        let mut idx = 0usize;
        for i in 0..16 {
            if i == 6 || i == 10 {
                continue;
            }
            let chunk: [u8; 8] = padded
                .get(idx..idx + 8)
                .and_then(|c| c.try_into().ok())
                .unwrap_or([0; 8]);
            bp.set_w(i, u64::from_le_bytes(chunk));
            idx += 8;
        }
        let prop = (lsize.saturating_sub(1) & 0x01FF_FFFF)
            | (((payload.len() as u64).saturating_sub(1) & 0x7F) << 25)
            | (u64::from(compress & 0x7F) << 32)
            | (1 << 39)
            | (u64::from(typ) << 48)
            | (u64::from(e == Endian::Little) << 63);
        bp.set_w(6, prop);
        bp.set_w(10, birth);
        bp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let spec = BpSpec {
            dvas: [
                Dva {
                    vdev: 0,
                    grid: 0,
                    asize: 4096,
                    offset: 0x12_3400,
                    gang: false,
                },
                Dva::default(),
                Dva::default(),
            ],
            lsize: 131_072,
            psize: 4096,
            compress: crate::compress::kind::LZ4,
            checksum: crate::checksum::kind::FLETCHER_4,
            typ: 19,
            level: 0,
            endian: Endian::Little,
            birth: 42,
            fill: 1,
            cksum: [1, 2, 3, 4],
        };
        let bp = spec.build();
        for e in [Endian::Little, Endian::Big] {
            let back = BlkPtr::parse(&bp.encode(e), e);
            assert_eq!(back, bp);
        }
        assert_eq!(bp.lsize(), 131_072);
        assert_eq!(bp.psize(), 4096);
        assert_eq!(bp.dva(0).asize, 4096);
        assert_eq!(bp.dva(0).phys(), Some(0x12_3400 + VDEV_LABEL_START));
        assert_eq!(bp.compress(), crate::compress::kind::LZ4);
        assert_eq!(bp.checksum(), crate::checksum::kind::FLETCHER_4);
        assert_eq!(bp.typ(), 19);
        assert_eq!(bp.byteorder(), Endian::Little);
        assert_eq!(bp.birth(), 42);
        assert_eq!(bp.phys_birth(), 42);
        assert!(!bp.is_hole());
        assert!(BlkPtr::hole().is_hole());
        let payload: Vec<u8> = (0..100u8).collect();
        let emb = BpSpec::embedded(&payload, 100, 2, 19, 7, Endian::Little);
        assert!(emb.is_embedded());
        assert!(!emb.is_hole());
        assert_eq!(emb.psize(), 100);
        assert_eq!(emb.lsize(), 100);
        assert_eq!(emb.embedded_payload(), payload);
    }
}
