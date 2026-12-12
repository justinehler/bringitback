//! Node blocks: inodes (`struct f2fs_inode`), direct and indirect nodes, their
//! footers, and the logical-block → block-address map of a file.

use bib_io::bytes::{le16, le32, le64, slice, u8_at};

use crate::sb::BLOCK_SIZE;

/// Offset of the node footer in a node block.
pub const FOOTER_OFFSET: usize = 4072;
/// Block address slots in an inode (`DEF_ADDRS_PER_INODE`).
pub const DEF_ADDRS_PER_INODE: usize = 923;
/// Block addresses per direct node / node ids per indirect node.
pub const ADDRS_PER_BLOCK: usize = 1018;
/// Inline xattr slots reserved when the flexible size is not in use.
pub const DEFAULT_INLINE_XATTR_ADDRS: usize = 50;
/// Offset of `i_addr[0]`.
pub const I_ADDR_OFFSET: usize = 360;
/// Offset of `i_nid[0]`.
pub const I_NID_OFFSET: usize = I_ADDR_OFFSET + DEF_ADDRS_PER_INODE * 4;

/// Block address meaning "not allocated".
pub const NULL_ADDR: u32 = 0;
/// Block address meaning "reserved, not yet written".
pub const NEW_ADDR: u32 = 0xFFFF_FFFF;
/// Block address marking a compressed cluster.
pub const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;

/// `i_inline` flags.
pub mod inline {
    /// Inline xattrs at the end of `i_addr`.
    pub const XATTR: u8 = 0x01;
    /// File data stored inline.
    pub const DATA: u8 = 0x02;
    /// Directory entries stored inline.
    pub const DENTRY: u8 = 0x04;
    /// Inline data present.
    pub const DATA_EXIST: u8 = 0x08;
    /// `.` / `..` stored inline.
    pub const DOTS: u8 = 0x10;
    /// Extra attributes at the start of `i_addr`.
    pub const EXTRA_ATTR: u8 = 0x20;
}

/// `i_flags`: fscrypt-encrypted.
pub const F2FS_ENCRYPT_FL: u32 = 0x0000_0800;
/// `i_flags`: compressed.
pub const F2FS_COMPR_FL: u32 = 0x0000_0004;

/// File type bits of `i_mode`.
pub mod mode {
    /// Type mask.
    pub const FMT: u16 = 0o170_000;
    /// Directory.
    pub const DIR: u16 = 0o040_000;
    /// Regular file.
    pub const REG: u16 = 0o100_000;
    /// Symbolic link.
    pub const LNK: u16 = 0o120_000;
}

/// The footer at the end of every node block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Footer {
    /// This node's id.
    pub nid: u32,
    /// Owning inode.
    pub ino: u32,
    /// Flags; `flag >> 3` is the node's offset within its inode's node tree.
    pub flag: u32,
    /// Checkpoint version when written.
    pub cp_ver: u64,
    /// Next block address (roll-forward chain).
    pub next_blkaddr: u32,
}

impl Footer {
    /// Parses the footer of node block `b`.
    pub fn parse(b: &[u8]) -> Self {
        let o = FOOTER_OFFSET;
        Self {
            nid: le32(b, o),
            ino: le32(b, o + 4),
            flag: le32(b, o + 8),
            cp_ver: le64(b, o + 12),
            next_blkaddr: le32(b, o + 20),
        }
    }

    /// Offset of the node within its inode's tree (`0` for the inode itself).
    pub fn ofs(&self) -> u32 {
        self.flag >> 3
    }

    /// `true` when this looks like an inode block.
    pub fn is_inode(&self) -> bool {
        self.nid != 0 && self.nid == self.ino && self.ofs() == 0
    }
}

/// A timestamp: seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Time {
    /// Seconds.
    pub secs: u64,
    /// Nanoseconds.
    pub nsec: u32,
}

impl Time {
    /// Milliseconds since the Unix epoch (`None` for zero / overflow).
    pub fn ms(&self) -> Option<i64> {
        if self.secs == 0 && self.nsec == 0 {
            return None;
        }
        bib_fs::time::from_unix_secs_nanos(i64::try_from(self.secs).ok()?, self.nsec)
    }
}

/// A parsed inode block.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Inode {
    pub mode: u16,
    pub advise: u8,
    pub inline: u8,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub size: u64,
    pub blocks: u64,
    pub atime: Time,
    pub ctime: Time,
    pub mtime: Time,
    pub crtime: Option<Time>,
    pub generation: u32,
    pub current_depth: u32,
    pub xattr_nid: u32,
    pub flags: u32,
    pub pino: u32,
    pub name: Vec<u8>,
    pub dir_level: u8,
    pub extra_isize: u16,
    /// Data block addresses held in the inode.
    pub addrs: Vec<u32>,
    /// Direct, direct, indirect, indirect, double-indirect node ids.
    pub nids: [u32; 5],
    /// Inline data / dentry area (when `inline` has `DATA` or `DENTRY`).
    pub inline_area: Vec<u8>,
    pub footer: Footer,
}

impl Inode {
    /// Parses inode block `b`. `flexible_xattr` is the superblock's
    /// `FLEXIBLE_INLINE_XATTR` feature. Returns `None` when the block cannot be an inode.
    pub fn parse(b: &[u8], flexible_xattr: bool) -> Option<Self> {
        if b.len() < BLOCK_SIZE as usize {
            return None;
        }
        let footer = Footer::parse(b);
        if !footer.is_inode() {
            return None;
        }
        let mode = le16(b, 0);
        let fmt = mode & mode::FMT;
        if fmt == 0 || fmt > 0o140_000 {
            return None;
        }
        let inline_flags = u8_at(b, 3);
        let namelen = le32(b, 88) as usize;
        if namelen > 255 {
            return None;
        }
        let extra_isize = if inline_flags & inline::EXTRA_ATTR != 0 {
            le16(b, I_ADDR_OFFSET)
        } else {
            0
        };
        let extra_slots = usize::from(extra_isize / 4);
        if extra_slots >= DEF_ADDRS_PER_INODE / 2 {
            return None;
        }
        let xattr_slots = if inline_flags & inline::XATTR == 0 {
            0
        } else if flexible_xattr && extra_slots > 0 {
            usize::from(le16(b, I_ADDR_OFFSET + 2)).min(DEF_ADDRS_PER_INODE / 2)
        } else {
            DEFAULT_INLINE_XATTR_ADDRS
        };
        let n_addrs = DEF_ADDRS_PER_INODE.saturating_sub(extra_slots + xattr_slots);
        let addr_at = |k: usize| le32(b, I_ADDR_OFFSET + 4 * k);
        let addrs: Vec<u32> = (extra_slots..extra_slots + n_addrs).map(addr_at).collect();
        let inline_area = if inline_flags & (inline::DATA | inline::DENTRY) != 0 {
            let len = 4 * n_addrs.saturating_sub(1);
            slice(b, I_ADDR_OFFSET + 4 * (extra_slots + 1), len).to_vec()
        } else {
            Vec::new()
        };
        let crtime = (extra_isize >= 24).then(|| Time {
            secs: le64(b, I_ADDR_OFFSET + 12),
            nsec: le32(b, I_ADDR_OFFSET + 20),
        });
        let mut nids = [0u32; 5];
        for (k, n) in nids.iter_mut().enumerate() {
            *n = le32(b, I_NID_OFFSET + 4 * k);
        }
        Some(Self {
            mode,
            advise: u8_at(b, 2),
            inline: inline_flags,
            uid: le32(b, 4),
            gid: le32(b, 8),
            links: le32(b, 12),
            size: le64(b, 16),
            blocks: le64(b, 24),
            atime: Time {
                secs: le64(b, 32),
                nsec: le32(b, 56),
            },
            ctime: Time {
                secs: le64(b, 40),
                nsec: le32(b, 60),
            },
            mtime: Time {
                secs: le64(b, 48),
                nsec: le32(b, 64),
            },
            crtime,
            generation: le32(b, 68),
            current_depth: le32(b, 72),
            xattr_nid: le32(b, 76),
            flags: le32(b, 80),
            pino: le32(b, 84),
            name: slice(b, 92, namelen).to_vec(),
            dir_level: u8_at(b, 347),
            extra_isize,
            addrs,
            nids,
            inline_area,
            footer,
        })
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.mode & mode::FMT == mode::DIR
    }

    /// Regular file?
    pub fn is_reg(&self) -> bool {
        self.mode & mode::FMT == mode::REG
    }

    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.mode & mode::FMT == mode::LNK
    }

    /// Data stored inline?
    pub fn has_inline_data(&self) -> bool {
        self.inline & inline::DATA != 0
    }

    /// Dentries stored inline?
    pub fn has_inline_dentry(&self) -> bool {
        self.inline & inline::DENTRY != 0
    }
}

/// Resolves node ids to node blocks.
pub trait NodeSource {
    /// The node block of `nid` belonging to inode `ino`, if it can be found.
    fn node(&self, nid: u32, ino: u32) -> Option<Vec<u8>>;
}

/// A mapped file: runs of allocated blocks `(first file block, first address,
/// count)`, in file order.
#[derive(Debug, Clone, Default)]
pub struct BlockMap {
    /// Contiguous runs.
    pub runs: Vec<(u64, u32, u32)>,
    /// Node blocks that could not be read or did not match.
    pub damaged: u32,
    /// Mapping stopped at a safety limit.
    pub truncated: bool,
}

impl BlockMap {
    /// Every `(file block, address)` pair.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.runs.iter().flat_map(|&(idx, addr, n)| {
            (0..n).map(move |k| (idx + u64::from(k), addr.wrapping_add(k)))
        })
    }

    fn push(&mut self, idx: u64, addr: u32) {
        if let Some(last) = self.runs.last_mut() {
            if last.0 + u64::from(last.2) == idx && last.1.checked_add(last.2) == Some(addr) {
                last.2 += 1;
                return;
            }
        }
        if self.runs.len() >= MAX_RUNS {
            self.truncated = true;
            return;
        }
        self.runs.push((idx, addr, 1));
    }
}

/// Most runs mapped for one file.
pub const MAX_RUNS: usize = 1 << 20;
/// Most node blocks read while mapping one file (≈ 1 TiB of data).
pub const MAX_NODE_READS: u32 = 1 << 18;

struct Mapper<'a> {
    src: &'a dyn NodeSource,
    ino: u32,
    want: u64,
    reads: u32,
    m: BlockMap,
}

impl Mapper<'_> {
    fn node(&mut self, nid: u32) -> Option<Vec<u8>> {
        if self.reads >= MAX_NODE_READS {
            self.m.truncated = true;
            return None;
        }
        self.reads += 1;
        let b = self.src.node(nid, self.ino);
        if b.is_none() {
            self.m.damaged += 1;
        }
        b
    }

    fn addr(&mut self, idx: u64, addr: u32) {
        if idx < self.want && addr != NULL_ADDR && addr != NEW_ADDR && addr != COMPRESS_ADDR {
            self.m.push(idx, addr);
        }
    }

    /// A node `level` levels above data blocks (0 = direct node) at file block `base`.
    fn walk(&mut self, nid: u32, level: u32, base: u64) {
        if nid == 0 || base >= self.want {
            return;
        }
        let Some(b) = self.node(nid) else { return };
        let per = ADDRS_PER_BLOCK as u64;
        let span = per.pow(level);
        for k in 0..ADDRS_PER_BLOCK {
            let v = le32(&b, 4 * k);
            let at = base + k as u64 * span;
            if at >= self.want {
                break;
            }
            if level == 0 {
                self.addr(at, v);
            } else {
                self.walk(v, level - 1, at);
            }
        }
    }
}

/// Maps the data blocks of `inode` (inode number `ino`) up to its size.
pub fn map_blocks(src: &dyn NodeSource, ino: u32, inode: &Inode) -> BlockMap {
    let want = inode.size.div_ceil(BLOCK_SIZE);
    if inode.has_inline_data() || inode.has_inline_dentry() || want == 0 {
        return BlockMap::default();
    }
    let mut mp = Mapper {
        src,
        ino,
        want,
        reads: 0,
        m: BlockMap::default(),
    };
    let mut idx = 0u64;
    for &a in &inode.addrs {
        mp.addr(idx, a);
        idx += 1;
    }
    let per = ADDRS_PER_BLOCK as u64;
    // Direct, direct, indirect, indirect, double indirect.
    for (k, level) in [0u32, 0, 1, 1, 2].into_iter().enumerate() {
        let nid = inode.nids.get(k).copied().unwrap_or(0);
        mp.walk(nid, level, idx);
        idx += per.pow(level + 1);
    }
    mp.m
}
