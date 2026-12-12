//! UFS1 (`struct ufs1_dinode`, 128 bytes) and UFS2 (`struct ufs2_dinode`, 256 bytes)
//! inodes and their block maps.

use bib_io::bytes::slice;

use crate::sb::{Flavor, Superblock, NDADDR, NIADDR};

/// File type bits of `di_mode`.
pub mod mode {
    /// Type mask.
    pub const FMT: u16 = 0o170_000;
    /// FIFO.
    pub const FIFO: u16 = 0o010_000;
    /// Directory.
    pub const DIR: u16 = 0o040_000;
    /// Regular file.
    pub const REG: u16 = 0o100_000;
    /// Symbolic link.
    pub const LNK: u16 = 0o120_000;
}

/// A timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// Nanoseconds.
    pub nsec: u32,
}

impl Time {
    /// Milliseconds since the Unix epoch (`None` when zero).
    pub fn ms(&self) -> Option<i64> {
        if self.secs == 0 && self.nsec == 0 {
            return None;
        }
        bib_fs::time::from_unix_secs_nanos(self.secs, self.nsec.min(999_999_999))
    }
}

/// A parsed inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Dinode {
    pub ino: u64,
    pub mode: u16,
    pub nlink: i16,
    pub size: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub birthtime: Option<Time>,
    /// Direct block pointers (fragment addresses).
    pub db: [u64; NDADDR],
    /// Single, double and triple indirect pointers.
    pub ib: [u64; NIADDR],
    pub flags: u32,
    /// 512-byte sectors held.
    pub blocks: u64,
    pub gen: u32,
    pub uid: u32,
    pub gid: u32,
    /// Raw bytes of the pointer area (fast symlink targets).
    pub inline: Vec<u8>,
}

impl Dinode {
    /// Parses inode `ino` from its raw bytes.
    pub fn parse(b: &[u8], sb: &Superblock, ino: u64) -> Self {
        let e = sb.endian;
        let mut d = Dinode {
            ino,
            mode: e.u16(b, 0),
            nlink: e.u16(b, 2) as i16,
            ..Dinode::default()
        };
        match sb.flavor {
            Flavor::Ufs1 => {
                d.size = e.u64(b, 8);
                d.atime = Time {
                    secs: i64::from(e.i32(b, 16)),
                    nsec: e.u32(b, 20),
                };
                d.mtime = Time {
                    secs: i64::from(e.i32(b, 24)),
                    nsec: e.u32(b, 28),
                };
                d.ctime = Time {
                    secs: i64::from(e.i32(b, 32)),
                    nsec: e.u32(b, 36),
                };
                for (k, p) in d.db.iter_mut().enumerate() {
                    *p = u64::from(e.u32(b, 40 + 4 * k));
                }
                for (k, p) in d.ib.iter_mut().enumerate() {
                    *p = u64::from(e.u32(b, 88 + 4 * k));
                }
                d.flags = e.u32(b, 100);
                d.blocks = u64::from(e.u32(b, 104));
                d.gen = e.u32(b, 108);
                d.uid = e.u32(b, 112);
                d.gid = e.u32(b, 116);
                d.inline = slice(b, 40, 60).to_vec();
            }
            Flavor::Ufs2 => {
                d.uid = e.u32(b, 4);
                d.gid = e.u32(b, 8);
                d.size = e.u64(b, 16);
                d.blocks = e.u64(b, 24);
                d.atime = Time {
                    secs: e.i64(b, 32),
                    nsec: e.u32(b, 68),
                };
                d.mtime = Time {
                    secs: e.i64(b, 40),
                    nsec: e.u32(b, 64),
                };
                d.ctime = Time {
                    secs: e.i64(b, 48),
                    nsec: e.u32(b, 72),
                };
                let birth = Time {
                    secs: e.i64(b, 56),
                    nsec: e.u32(b, 76),
                };
                d.birthtime = (birth.secs != 0).then_some(birth);
                d.gen = e.u32(b, 80);
                d.flags = e.u32(b, 88);
                for (k, p) in d.db.iter_mut().enumerate() {
                    *p = e.u64(b, 112 + 8 * k);
                }
                for (k, p) in d.ib.iter_mut().enumerate() {
                    *p = e.u64(b, 208 + 8 * k);
                }
                d.inline = slice(b, 112, 120).to_vec();
            }
        }
        d
    }

    /// File type bits.
    pub fn fmt(&self) -> u16 {
        self.mode & mode::FMT
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.fmt() == mode::DIR
    }

    /// Regular file?
    pub fn is_reg(&self) -> bool {
        self.fmt() == mode::REG
    }

    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.fmt() == mode::LNK
    }

    /// A known file type.
    pub fn has_valid_type(&self) -> bool {
        matches!(self.fmt() >> 12, 1 | 2 | 4 | 6 | 8 | 10 | 12)
    }

    /// Any block pointer set.
    pub fn has_pointers(&self) -> bool {
        self.db.iter().chain(self.ib.iter()).any(|&p| p != 0)
    }

    /// A fast symlink (target stored in the pointer area).
    pub fn is_fast_symlink(&self, sb: &Superblock) -> bool {
        self.is_symlink() && self.size < sb.max_symlink_len() && self.blocks == 0
    }

    /// The fast-symlink target.
    pub fn fast_symlink_target(&self) -> Vec<u8> {
        let n = usize::try_from(self.size)
            .unwrap_or(0)
            .min(self.inline.len());
        self.inline.get(..n).unwrap_or_default().to_vec()
    }
}

/// Reads indirect blocks: returns the block of pointers at fragment address `addr`.
pub trait PtrSource {
    /// The pointers stored in the block at fragment `addr` (`None` if unreadable).
    fn pointers(&self, addr: u64) -> Option<Vec<u64>>;
}

/// The mapped blocks of a file: `(logical block, fragment address, byte length)` runs
/// of whole blocks (the last block may be a fragment run).
#[derive(Debug, Clone, Default)]
pub struct BlockMap {
    /// `(first logical block, first fragment, number of blocks)`.
    pub runs: Vec<(u64, u64, u64)>,
    /// Indirect blocks that could not be read or pointed outside the volume.
    pub damaged: u32,
    /// Stopped at a safety limit.
    pub truncated: bool,
}

/// Most runs per file.
pub const MAX_RUNS: usize = 1 << 20;
/// Most indirect blocks read per file.
pub const MAX_INDIRECT_READS: u32 = 1 << 18;

struct Mapper<'a> {
    src: &'a dyn PtrSource,
    sb: &'a Superblock,
    want: u64,
    reads: u32,
    m: BlockMap,
}

impl Mapper<'_> {
    fn valid(&self, p: u64) -> bool {
        p != 0 && p.saturating_add(u64::from(self.sb.frag)) <= self.sb.size
    }

    fn push(&mut self, lbn: u64, p: u64) {
        if lbn >= self.want || p == 0 {
            return;
        }
        if !self.valid(p) {
            self.m.damaged += 1;
            return;
        }
        let frag = u64::from(self.sb.frag);
        if let Some(last) = self.m.runs.last_mut() {
            if last.0 + last.2 == lbn && last.1 + last.2 * frag == p {
                last.2 += 1;
                return;
            }
        }
        if self.m.runs.len() >= MAX_RUNS {
            self.m.truncated = true;
            return;
        }
        self.m.runs.push((lbn, p, 1));
    }

    fn walk(&mut self, p: u64, level: u32, base: u64) {
        if p == 0 || base >= self.want {
            return;
        }
        if !self.valid(p) {
            self.m.damaged += 1;
            return;
        }
        if self.reads >= MAX_INDIRECT_READS {
            self.m.truncated = true;
            return;
        }
        self.reads += 1;
        let Some(ptrs) = self.src.pointers(p) else {
            self.m.damaged += 1;
            return;
        };
        let span = u64::from(self.sb.nindir).saturating_pow(level);
        for (k, &q) in ptrs.iter().enumerate() {
            let at = base.saturating_add((k as u64).saturating_mul(span));
            if at >= self.want {
                break;
            }
            if level == 0 {
                self.push(at, q);
            } else {
                self.walk(q, level - 1, at);
            }
        }
    }
}

/// Maps the data blocks of `d` up to its size.
pub fn map_blocks(src: &dyn PtrSource, sb: &Superblock, d: &Dinode) -> BlockMap {
    let bsize = u64::from(sb.bsize);
    let want = d.size.div_ceil(bsize);
    if want == 0 || d.is_fast_symlink(sb) {
        return BlockMap::default();
    }
    let mut mp = Mapper {
        src,
        sb,
        want,
        reads: 0,
        m: BlockMap::default(),
    };
    for (k, &p) in d.db.iter().enumerate() {
        mp.push(k as u64, p);
    }
    let n = u64::from(sb.nindir);
    let mut base = NDADDR as u64;
    for (level, &p) in d.ib.iter().enumerate() {
        let level = level as u32;
        mp.walk(p, level, base);
        base = base.saturating_add(n.saturating_pow(level + 1));
    }
    mp.m
}
