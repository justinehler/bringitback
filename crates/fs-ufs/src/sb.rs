//! The UFS superblock (`struct fs`) and volume geometry.
//!
//! Field offsets follow FreeBSD's `sys/ufs/ffs/fs.h` (identical for UFS1 and UFS2 up
//! to `fs_fsmnt`; UFS2 adds 64-bit sizes and times from offset 1000). Addresses in
//! the superblock and in inodes are in fragments.

use bib_fs::BlockDevice;

use crate::bytes::{read_vec, slice};
use crate::endian::Endian;

/// UFS1 magic.
pub const FS_UFS1_MAGIC: u32 = 0x0001_1954;
/// UFS2 magic.
pub const FS_UFS2_MAGIC: u32 = 0x1954_0119;
/// Offset of `fs_magic`.
pub const MAGIC_OFFSET: usize = 1372;
/// Bytes read for a superblock.
pub const SB_READ: usize = 8192;
/// Standard superblock locations, in FreeBSD search order.
pub const SBLOCK_SEARCH: [u64; 4] = [65536, 8192, 0, 262_144];
/// Number of direct block pointers.
pub const NDADDR: usize = 12;
/// Number of indirect block pointers.
pub const NIADDR: usize = 3;

/// UFS flavour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// UFS1: 32-bit block pointers, 128-byte inodes.
    Ufs1,
    /// UFS2: 64-bit block pointers, 256-byte inodes.
    Ufs2,
}

/// A parsed superblock.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Superblock {
    pub flavor: Flavor,
    pub endian: Endian,
    /// Byte offset the superblock was read from.
    pub location: u64,
    pub sblkno: u32,
    pub cblkno: u32,
    pub iblkno: u32,
    pub dblkno: u32,
    pub old_cgoffset: u32,
    pub old_cgmask: u32,
    pub ncg: u32,
    pub bsize: u32,
    pub fsize: u32,
    pub frag: u32,
    pub fragshift: u32,
    pub sbsize: u32,
    pub nindir: u32,
    pub inopb: u32,
    pub id: [u32; 2],
    pub cssize: u32,
    pub cgsize: u32,
    pub ipg: u32,
    pub fpg: u32,
    pub clean: u8,
    pub volname: String,
    pub last_mount: String,
    pub sblockloc: u64,
    /// Size in fragments.
    pub size: u64,
    pub dsize: u64,
    pub csaddr: u64,
    /// Last write time (Unix seconds).
    pub time: i64,
    pub maxsymlinklen: u32,
    pub ndir: u64,
    pub nbfree: u64,
    pub nifree: u64,
    pub nffree: u64,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default()).into_owned()
}

fn pow2(v: u32) -> bool {
    v != 0 && v & (v - 1) == 0
}

impl Superblock {
    /// Parses `b` (at least 1376 bytes read at byte `location`).
    pub fn parse(b: &[u8], location: u64) -> Result<Self, String> {
        let (flavor, e) = match (
            Endian::LITTLE.u32(b, MAGIC_OFFSET),
            Endian::BIG.u32(b, MAGIC_OFFSET),
        ) {
            (FS_UFS1_MAGIC, _) => (Flavor::Ufs1, Endian::LITTLE),
            (FS_UFS2_MAGIC, _) => (Flavor::Ufs2, Endian::LITTLE),
            (_, FS_UFS1_MAGIC) => (Flavor::Ufs1, Endian::BIG),
            (_, FS_UFS2_MAGIC) => (Flavor::Ufs2, Endian::BIG),
            _ => return Err("no UFS magic".into()),
        };
        let ufs2 = flavor == Flavor::Ufs2;
        let u = |off: usize| e.u32(b, off);
        let sb = Self {
            flavor,
            endian: e,
            location,
            sblkno: u(8),
            cblkno: u(12),
            iblkno: u(16),
            dblkno: u(20),
            old_cgoffset: u(24),
            old_cgmask: u(28),
            ncg: u(44),
            bsize: u(48),
            fsize: u(52),
            frag: u(56),
            fragshift: u(96),
            sbsize: u(104),
            nindir: u(116),
            inopb: u(120),
            id: [u(144), u(148)],
            cssize: u(156),
            cgsize: u(160),
            ipg: u(184),
            fpg: u(188),
            clean: crate::bytes::u8_at(b, 209),
            volname: if ufs2 {
                cstr(slice(b, 680, 32))
            } else {
                String::new()
            },
            last_mount: cstr(slice(b, 212, 468)),
            sblockloc: if ufs2 { e.u64(b, 1000) } else { location },
            size: if ufs2 {
                e.u64(b, 1080)
            } else {
                u64::from(u(36))
            },
            dsize: if ufs2 {
                e.u64(b, 1088)
            } else {
                u64::from(u(40))
            },
            csaddr: if ufs2 {
                e.u64(b, 1096)
            } else {
                u64::from(u(152))
            },
            time: if ufs2 {
                e.i64(b, 1072)
            } else {
                i64::from(e.i32(b, 32))
            },
            maxsymlinklen: u(1320),
            ndir: if ufs2 {
                e.u64(b, 1008)
            } else {
                u64::from(u(192))
            },
            nbfree: if ufs2 {
                e.u64(b, 1016)
            } else {
                u64::from(u(196))
            },
            nifree: if ufs2 {
                e.u64(b, 1024)
            } else {
                u64::from(u(200))
            },
            nffree: if ufs2 {
                e.u64(b, 1032)
            } else {
                u64::from(u(204))
            },
        };
        sb.validate()?;
        Ok(sb)
    }

    fn validate(&self) -> Result<(), String> {
        if !pow2(self.bsize) || !(4096..=65536).contains(&self.bsize) {
            return Err(format!("bad block size {}", self.bsize));
        }
        if !pow2(self.fsize) || self.fsize < 512 || self.fsize > self.bsize {
            return Err(format!("bad fragment size {}", self.fsize));
        }
        if self.bsize / self.fsize != self.frag || !matches!(self.frag, 1 | 2 | 4 | 8) {
            return Err(format!("bad frags per block {}", self.frag));
        }
        if self.fragshift != self.frag.trailing_zeros() {
            return Err("bad fragshift".into());
        }
        if self.ncg == 0 || self.ipg == 0 || self.fpg < self.frag {
            return Err("empty cylinder groups".into());
        }
        if self.inopb == 0 || self.bsize / self.inode_size() != self.inopb {
            return Err(format!("bad inodes per block {}", self.inopb));
        }
        if self.nindir != self.bsize / self.ptr_size() {
            return Err(format!("bad pointers per block {}", self.nindir));
        }
        if !(self.cblkno < self.iblkno && self.iblkno < self.dblkno && self.dblkno <= self.fpg) {
            return Err("cylinder-group layout out of order".into());
        }
        if self.size == 0 || self.sbsize > 65536 || self.cgsize > self.bsize.max(65536) {
            return Err("bad sizes".into());
        }
        // The groups must tile the volume, and each group's inode table must fit
        // between its inode-table start and its first data fragment.
        let fpg = u64::from(self.fpg);
        let groups = self.size.div_ceil(fpg);
        if u64::from(self.ncg) != groups {
            return Err(format!(
                "{} cylinder groups for {} fragments of {} per group",
                self.ncg, self.size, self.fpg
            ));
        }
        let table_frags =
            u64::from(self.ipg).div_ceil(u64::from(self.inopb)) * u64::from(self.frag);
        if table_frags > u64::from(self.dblkno - self.iblkno) {
            return Err(format!("{} inodes per group do not fit", self.ipg));
        }
        Ok(())
    }

    /// Bytes of an on-disk inode.
    pub fn inode_size(&self) -> u32 {
        match self.flavor {
            Flavor::Ufs1 => 128,
            Flavor::Ufs2 => 256,
        }
    }

    /// Bytes of a block pointer.
    pub fn ptr_size(&self) -> u32 {
        match self.flavor {
            Flavor::Ufs1 => 4,
            Flavor::Ufs2 => 8,
        }
    }

    /// Longest symlink stored inline in the inode.
    pub fn max_symlink_len(&self) -> u64 {
        if self.maxsymlinklen > 0 && self.maxsymlinklen <= 120 {
            u64::from(self.maxsymlinklen)
        } else {
            u64::from((NDADDR + NIADDR) as u32 * self.ptr_size())
        }
    }

    /// Filesystem size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.size.saturating_mul(u64::from(self.fsize))
    }

    /// First fragment of cylinder group `c` (`cgbase`).
    pub fn cgbase(&self, c: u32) -> u64 {
        u64::from(self.fpg) * u64::from(c)
    }

    /// Start of cylinder group `c`'s metadata (`cgstart`, with UFS1 staggering).
    pub fn cgstart(&self, c: u32) -> u64 {
        match self.flavor {
            Flavor::Ufs2 => self.cgbase(c),
            Flavor::Ufs1 => self
                .cgbase(c)
                .saturating_add(u64::from(self.old_cgoffset) * u64::from(c & !self.old_cgmask)),
        }
    }

    /// Fragment of cylinder group `c`'s header.
    pub fn cgtod(&self, c: u32) -> u64 {
        self.cgstart(c) + u64::from(self.cblkno)
    }

    /// First fragment of cylinder group `c`'s inode table.
    pub fn cgimin(&self, c: u32) -> u64 {
        self.cgstart(c) + u64::from(self.iblkno)
    }

    /// Byte offset of inode `ino`, if it lies on the volume.
    pub fn inode_offset(&self, ino: u64) -> Option<u64> {
        let ipg = u64::from(self.ipg);
        let cg = u32::try_from(ino / ipg).ok()?;
        if cg >= self.ncg {
            return None;
        }
        let inopb = u64::from(self.inopb);
        let frag = self.cgimin(cg) + ((ino % ipg) / inopb) * u64::from(self.frag);
        frag.checked_mul(u64::from(self.fsize))?
            .checked_add((ino % inopb) * u64::from(self.inode_size()))
    }

    /// Number of inodes.
    pub fn inode_count(&self) -> u64 {
        u64::from(self.ipg) * u64::from(self.ncg)
    }

    /// UFS1 / UFS2.
    pub fn flavor_name(&self) -> &'static str {
        match self.flavor {
            Flavor::Ufs1 => "UFS1",
            Flavor::Ufs2 => "UFS2",
        }
    }

    /// `true` when this copy sits where its flavour expects the primary (FreeBSD's
    /// `ffs_sbget` rule).
    pub fn at_standard_location(&self) -> bool {
        match self.flavor {
            Flavor::Ufs1 => self.location <= 8192,
            Flavor::Ufs2 => self.sblockloc == self.location,
        }
    }

    /// Volume id formatted for display.
    pub fn id_string(&self) -> String {
        format!("{:08x}{:08x}", self.id[0], self.id[1])
    }
}

/// Finds the superblock: the first standard location holding a valid one at its
/// expected place, else the first valid one anywhere in the search list.
pub fn find_superblock(dev: &dyn BlockDevice) -> Option<Superblock> {
    let mut fallback = None;
    for &off in &SBLOCK_SEARCH {
        let len = SB_READ.min(usize::try_from(dev.len().saturating_sub(off)).unwrap_or(0));
        if len < MAGIC_OFFSET + 4 {
            continue;
        }
        let Some(b) = read_vec(dev, off, len, SB_READ) else {
            continue;
        };
        let Ok(sb) = Superblock::parse(&b, off) else {
            continue;
        };
        if sb.at_standard_location() {
            return Some(sb);
        }
        fallback.get_or_insert(sb);
    }
    fallback
}
