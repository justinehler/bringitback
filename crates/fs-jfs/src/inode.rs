//! On-disk inodes (`struct dinode`) and the extent B+-tree (`xtroot` / `xtpage`).

use std::collections::HashSet;

use crate::sb::{Pxd, DISIZE, INOSPEREXT};
use bib_io::bytes::{le16, le32, le64, slice, u8_at};

/// The fileset inode allocation map's aggregate inode / every fileset inode's
/// `di_fileset`.
pub const FILESYSTEM_I: u32 = 16;
/// The block allocation map's aggregate inode.
pub const BMAP_I: u32 = 2;
/// The root directory.
pub const ROOT_I: u32 = 2;
/// Offset of the `xtroot` / `dtroot` in a dinode.
pub const ROOT_OFF: usize = 224;
/// Size of the in-inode B+-tree root.
pub const ROOT_LEN: usize = 288;
/// Offset of a fast symlink's target.
pub const FASTSYM_OFF: usize = 256;
/// Largest fast symlink (`IDATASIZE`).
pub const IDATASIZE: usize = 256;

/// B+-tree page flags.
pub mod bt {
    /// The root (in the inode).
    pub const ROOT: u8 = 0x01;
    /// A leaf.
    pub const LEAF: u8 = 0x02;
    /// An internal page.
    pub const INTERNAL: u8 = 0x04;
}

/// `xad` flag: allocated but not recorded (reads as zeros).
pub const XAD_NOTRECORDED: u8 = 0x08;
/// `xad` flag: compressed (never written by Linux).
pub const XAD_COMPRESSED: u8 = 0x04;
/// First data slot of an xtree page.
pub const XTENTRYSTART: usize = 2;
/// Deepest xtree / dtree followed.
pub const MAX_TREE_DEPTH: usize = 16;
/// Most xtree / dtree pages read per inode.
pub const MAX_TREE_PAGES: usize = 1 << 16;

/// A JFS timestamp (`struct timestruc_t`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub sec: u32,
    /// Nanoseconds.
    pub nsec: u32,
}

impl Time {
    fn parse(b: &[u8], off: usize) -> Self {
        Self {
            sec: le32(b, off),
            nsec: le32(b, off + 4),
        }
    }

    /// Milliseconds since the Unix epoch (`None` for an unset time).
    pub fn ms(&self) -> Option<i64> {
        if self.sec == 0 && self.nsec == 0 {
            return None;
        }
        bib_fs::time::from_unix_secs_nanos(i64::from(self.sec), self.nsec.min(999_999_999))
    }
}

/// A parsed `struct dinode`.
#[derive(Debug, Clone, Default)]
pub struct Dinode {
    /// `di_inostamp`.
    pub inostamp: u32,
    /// `di_fileset`.
    pub fileset: u32,
    /// `di_number`.
    pub number: u32,
    /// `di_gen`.
    pub gen: u32,
    /// The inode extent holding this inode.
    pub ixpxd: Pxd,
    /// Size in bytes.
    pub size: u64,
    /// Blocks allocated.
    pub nblocks: u64,
    /// Link count.
    pub nlink: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Mode (low 16 bits: Unix mode; high bits: JFS flags).
    pub mode: u32,
    /// Access time.
    pub atime: Time,
    /// Change time.
    pub ctime: Time,
    /// Modification time.
    pub mtime: Time,
    /// Creation time.
    pub otime: Time,
    /// `di_next_index`.
    pub next_index: u32,
    /// The 288-byte B+-tree root (xtroot or dtroot).
    pub root: Vec<u8>,
    /// The 256-byte inline area (fast symlink target).
    pub inline: Vec<u8>,
}

impl Dinode {
    /// Parses a 512-byte inode image.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            inostamp: le32(b, 0),
            fileset: le32(b, 4),
            number: le32(b, 8),
            gen: le32(b, 12),
            ixpxd: Pxd::parse(b, 16),
            size: le64(b, 24),
            nblocks: le64(b, 32),
            nlink: le32(b, 40),
            uid: le32(b, 44),
            gid: le32(b, 48),
            mode: le32(b, 52),
            atime: Time::parse(b, 56),
            ctime: Time::parse(b, 64),
            mtime: Time::parse(b, 72),
            otime: Time::parse(b, 80),
            next_index: le32(b, 120),
            root: slice(b, ROOT_OFF, ROOT_LEN).to_vec(),
            inline: slice(b, FASTSYM_OFF, IDATASIZE).to_vec(),
        }
    }

    /// The Unix file type bits.
    pub fn fmt(&self) -> u32 {
        self.mode & 0o170_000
    }

    /// Directory.
    pub fn is_dir(&self) -> bool {
        self.fmt() == 0o040_000
    }

    /// Regular file.
    pub fn is_reg(&self) -> bool {
        self.fmt() == 0o100_000
    }

    /// Symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.fmt() == 0o120_000
    }

    /// A symlink whose target is stored in the inode.
    pub fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.size < IDATASIZE as u64
    }

    /// The mode names a real file type.
    pub fn has_valid_type(&self) -> bool {
        matches!(
            self.fmt(),
            0o010_000 | 0o020_000 | 0o040_000 | 0o060_000 | 0o100_000 | 0o120_000 | 0o140_000
        )
    }

    /// The fast symlink target.
    pub fn fast_symlink_target(&self) -> Vec<u8> {
        let n = usize::try_from(self.size)
            .unwrap_or(0)
            .min(self.inline.len());
        self.inline.get(..n).unwrap_or_default().to_vec()
    }

    /// Whether this looks like fileset inode `ino` stored at byte `pos` of the device
    /// (`bsize`-byte blocks): the inode-extent self reference and number must agree.
    pub fn self_consistent(&self, ino: u32, pos: u64, bsize: u32) -> bool {
        if self.fileset != FILESYSTEM_I || self.number != ino || !self.has_valid_type() {
            return false;
        }
        let Some(base) = self.ixpxd.addr.checked_mul(u64::from(bsize)) else {
            return false;
        };
        let rel = u64::from(ino) % INOSPEREXT;
        base.checked_add(rel * DISIZE) == Some(pos)
            && u64::from(self.ixpxd.len) * u64::from(bsize) >= INOSPEREXT * DISIZE
    }
}

/// An extent allocation descriptor (`xad_t`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Xad {
    /// Flags.
    pub flag: u8,
    /// Logical offset in blocks.
    pub off: u64,
    /// Length in blocks.
    pub len: u32,
    /// Address in blocks.
    pub addr: u64,
}

impl Xad {
    /// Decodes the 16 bytes at `off`.
    pub fn parse(b: &[u8], off: usize) -> Self {
        let p = Pxd::parse(b, off + 8);
        Self {
            flag: u8_at(b, off),
            off: (u64::from(u8_at(b, off + 3)) << 32) | u64::from(le32(b, off + 4)),
            len: p.len,
            addr: p.addr,
        }
    }
}

/// Reads B+-tree pages (`bytes` at block `addr`).
pub trait PageSource {
    /// Reads `len` bytes at block `addr`.
    fn page(&self, addr: u64, len: usize) -> Option<Vec<u8>>;
}

/// The data runs of an xtree.
#[derive(Debug, Clone, Default)]
pub struct XtMap {
    /// Leaf descriptors, in tree order.
    pub xads: Vec<Xad>,
    /// Pages that could not be read or did not validate.
    pub damaged: usize,
    /// Stopped at a limit.
    pub truncated: bool,
}

/// The header of an xtree page (`root`: the 288-byte in-inode root).
fn xt_header(b: &[u8]) -> (u8, usize, usize) {
    let flag = u8_at(b, 16);
    let next = usize::from(le16(b, 18));
    let max = usize::from(le16(b, 20));
    (flag, next, max)
}

/// Walks the xtree rooted in `root`, reading child pages through `src`.
pub fn map_xtree(root: &[u8], src: &dyn PageSource) -> XtMap {
    let mut out = XtMap::default();
    let mut seen = HashSet::new();
    walk_xt(root, true, 0, src, &mut seen, &mut out);
    out
}

fn walk_xt(
    page: &[u8],
    is_root: bool,
    depth: usize,
    src: &dyn PageSource,
    seen: &mut HashSet<u64>,
    out: &mut XtMap,
) {
    let (flag, next, max) = xt_header(page);
    let slots = page.len() / 16;
    let cap = if is_root { slots } else { max.min(slots) };
    let end = next.min(cap);
    if flag & (bt::LEAF | bt::INTERNAL) == 0 || next < XTENTRYSTART {
        if next != XTENTRYSTART {
            out.damaged += 1;
        }
        return;
    }
    for i in XTENTRYSTART..end {
        let x = Xad::parse(page, i * 16);
        if flag & bt::LEAF != 0 {
            if out.xads.len() >= 1 << 22 {
                out.truncated = true;
                return;
            }
            out.xads.push(x);
            continue;
        }
        if depth >= MAX_TREE_DEPTH || seen.len() >= MAX_TREE_PAGES {
            out.truncated = true;
            return;
        }
        if x.addr == 0 || !seen.insert(x.addr) {
            out.damaged += 1;
            continue;
        }
        match src.page(x.addr, crate::sb::PSIZE) {
            Some(child) => {
                let (cf, _, cm) = xt_header(&child);
                if cf & bt::ROOT != 0 || cm > 256 || cf & (bt::LEAF | bt::INTERNAL) == 0 {
                    out.damaged += 1;
                    continue;
                }
                walk_xt(&child, false, depth + 1, src, seen, out);
            }
            None => out.damaged += 1,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct NoPages;
    impl PageSource for NoPages {
        fn page(&self, _: u64, _: usize) -> Option<Vec<u8>> {
            None
        }
    }

    #[test]
    fn xad_and_root_leaf() {
        let mut root = vec![0u8; ROOT_LEN];
        root[16] = bt::ROOT | bt::LEAF;
        root[18..20].copy_from_slice(&4u16.to_le_bytes());
        root[20..22].copy_from_slice(&18u16.to_le_bytes());
        for (i, (off, len, addr)) in [(0u64, 2u32, 100u64), (5, 1, 300)].iter().enumerate() {
            let o = (2 + i) * 16;
            root[o + 3] = (off >> 32) as u8;
            root[o + 4..o + 8].copy_from_slice(&(*off as u32).to_le_bytes());
            root[o + 8..o + 12]
                .copy_from_slice(&(len | (((addr >> 32) as u32) << 24)).to_le_bytes());
            root[o + 12..o + 16].copy_from_slice(&(*addr as u32).to_le_bytes());
        }
        let m = map_xtree(&root, &NoPages);
        assert_eq!(m.xads.len(), 2);
        assert_eq!(m.xads[1].off, 5);
        assert_eq!(m.xads[1].addr, 300);
        assert_eq!(m.damaged, 0);
    }
}
