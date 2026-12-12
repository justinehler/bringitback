//! The ext2/3/4 superblock: parsing, validation, ext2 / ext3 / ext4 classification and
//! backup superblock discovery.

use bib_fs::FilesystemKind;
use bib_io::BlockDevice;

use bib_io::bytes::{array, c_string, format_uuid, le16, le32, slice, u8_at};
use bib_io::checksum::{crc32c_update, CRC32_INIT};

/// Byte offset of the primary superblock.
pub const SUPERBLOCK_OFFSET: u64 = 1024;
/// Size of the on-disk superblock.
pub const SUPERBLOCK_SIZE: usize = 1024;
/// `s_magic`.
pub const EXT_MAGIC: u16 = 0xEF53;

/// `s_feature_compat` bits.
pub mod compat {
    /// The filesystem has a journal (ext3/ext4).
    pub const HAS_JOURNAL: u32 = 0x0004;
    /// Extended attributes.
    pub const EXT_ATTR: u32 = 0x0008;
    /// Reserved GDT blocks for online growth.
    pub const RESIZE_INODE: u32 = 0x0010;
    /// HTree-indexed directories.
    pub const DIR_INDEX: u32 = 0x0020;
    /// Backup superblocks only in two groups (`s_backup_bgs`).
    pub const SPARSE_SUPER2: u32 = 0x0200;
    /// Orphan file.
    pub const ORPHAN_FILE: u32 = 0x1000;
}

/// `s_feature_incompat` bits.
pub mod incompat {
    /// Compression (never finished upstream).
    pub const COMPRESSION: u32 = 0x0001;
    /// Directory entries record the file type.
    pub const FILETYPE: u32 = 0x0002;
    /// The journal needs recovery.
    pub const RECOVER: u32 = 0x0004;
    /// This is an external journal device, not a filesystem.
    pub const JOURNAL_DEV: u32 = 0x0008;
    /// Meta block groups.
    pub const META_BG: u32 = 0x0010;
    /// Extent-mapped files.
    pub const EXTENTS: u32 = 0x0040;
    /// 64-bit block numbers and group descriptors.
    pub const BIT64: u32 = 0x0080;
    /// Multiple mount protection.
    pub const MMP: u32 = 0x0100;
    /// Flexible block groups.
    pub const FLEX_BG: u32 = 0x0200;
    /// Extended attributes in inodes.
    pub const EA_INODE: u32 = 0x0400;
    /// Data in directory entries.
    pub const DIRDATA: u32 = 0x1000;
    /// Metadata checksum seed in the superblock.
    pub const CSUM_SEED: u32 = 0x2000;
    /// Large directories (3-level HTree, > 2 GiB).
    pub const LARGEDIR: u32 = 0x4000;
    /// Data stored in the inode.
    pub const INLINE_DATA: u32 = 0x8000;
    /// fscrypt encryption.
    pub const ENCRYPT: u32 = 0x10000;
    /// Case-insensitive directories.
    pub const CASEFOLD: u32 = 0x20000;
}

/// `s_feature_ro_compat` bits.
pub mod ro_compat {
    /// Backup superblocks only in groups 0, 1 and powers of 3, 5 and 7.
    pub const SPARSE_SUPER: u32 = 0x0001;
    /// Files larger than 2 GiB.
    pub const LARGE_FILE: u32 = 0x0002;
    /// B-tree directories (never implemented).
    pub const BTREE_DIR: u32 = 0x0004;
    /// `i_blocks` in filesystem blocks.
    pub const HUGE_FILE: u32 = 0x0008;
    /// Group descriptor checksums (`uninit_bg`).
    pub const GDT_CSUM: u32 = 0x0010;
    /// More than 65000 subdirectories.
    pub const DIR_NLINK: u32 = 0x0020;
    /// Large inodes.
    pub const EXTRA_ISIZE: u32 = 0x0040;
    /// Quota.
    pub const QUOTA: u32 = 0x0100;
    /// Clustered allocation.
    pub const BIGALLOC: u32 = 0x0200;
    /// Metadata checksums.
    pub const METADATA_CSUM: u32 = 0x0400;
}

/// Incompatible features an ext3 filesystem may have (everything else means ext4).
const EXT3_INCOMPAT: u32 = incompat::FILETYPE | incompat::RECOVER | incompat::META_BG;
/// Read-only compatible features an ext3 filesystem may have.
const EXT3_RO_COMPAT: u32 = ro_compat::SPARSE_SUPER | ro_compat::LARGE_FILE | ro_compat::BTREE_DIR;

/// Where the superblock in use was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSource {
    /// The primary superblock at byte 1024.
    Primary,
    /// A backup copy at the start of block group `group`.
    Backup {
        /// Block group holding the copy.
        group: u32,
        /// Byte offset of the copy on the device.
        offset: u64,
    },
}

impl SuperblockSource {
    /// Byte offset of this superblock on the device.
    pub fn offset(&self) -> u64 {
        match self {
            SuperblockSource::Primary => SUPERBLOCK_OFFSET,
            SuperblockSource::Backup { offset, .. } => *offset,
        }
    }
}

/// A parsed superblock. Only the fields the driver needs are decoded; `raw` keeps the
/// whole 1 KiB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    /// `s_inodes_count`.
    pub inodes_count: u32,
    /// `s_blocks_count` (64-bit with `INCOMPAT_64BIT`).
    pub blocks_count: u64,
    /// `s_free_blocks_count`.
    pub free_blocks_count: u64,
    /// `s_free_inodes_count`.
    pub free_inodes_count: u32,
    /// `s_first_data_block` (1 for 1 KiB blocks, else 0).
    pub first_data_block: u32,
    /// `s_log_block_size`.
    pub log_block_size: u32,
    /// `s_log_cluster_size` (meaningful with `RO_COMPAT_BIGALLOC`).
    pub log_cluster_size: u32,
    /// `s_blocks_per_group`.
    pub blocks_per_group: u32,
    /// `s_clusters_per_group` (meaningful with `RO_COMPAT_BIGALLOC`).
    pub clusters_per_group: u32,
    /// `s_inodes_per_group`.
    pub inodes_per_group: u32,
    /// `s_mtime` (last mount).
    pub mtime: u32,
    /// `s_wtime` (last write).
    pub wtime: u32,
    /// `s_magic`.
    pub magic: u16,
    /// `s_state`.
    pub state: u16,
    /// `s_creator_os`.
    pub creator_os: u32,
    /// `s_rev_level`.
    pub rev_level: u32,
    /// `s_first_ino` (first non-reserved inode).
    pub first_ino: u32,
    /// `s_inode_size`.
    pub inode_size: u16,
    /// `s_block_group_nr` (group of this copy).
    pub block_group_nr: u16,
    /// `s_feature_compat`.
    pub feature_compat: u32,
    /// `s_feature_incompat`.
    pub feature_incompat: u32,
    /// `s_feature_ro_compat`.
    pub feature_ro_compat: u32,
    /// `s_uuid`.
    pub uuid: [u8; 16],
    /// `s_volume_name`.
    pub volume_name: String,
    /// `s_last_mounted`.
    pub last_mounted: String,
    /// `s_journal_inum`.
    pub journal_inum: u32,
    /// `s_journal_dev`.
    pub journal_dev: u32,
    /// `s_jnl_backup_type`.
    pub jnl_backup_type: u8,
    /// `s_desc_size`.
    pub desc_size_raw: u16,
    /// `s_first_meta_bg`.
    pub first_meta_bg: u32,
    /// `s_mkfs_time`.
    pub mkfs_time: u32,
    /// `s_jnl_blocks` (backup of the journal inode's `i_block`, `i_size_high`, `i_size`).
    pub jnl_blocks: [u8; 68],
    /// `s_checksum`.
    pub checksum: u32,
    /// The raw superblock.
    pub raw: Vec<u8>,
}

impl Superblock {
    /// Parses a 1 KiB superblock (no validation; see [`Superblock::validate`]).
    pub fn parse(b: &[u8]) -> Superblock {
        let incompat = le32(b, 0x60);
        let hi = |lo: u32, off: usize| -> u64 {
            let mut v = u64::from(lo);
            if incompat & incompat::BIT64 != 0 {
                v |= u64::from(le32(b, off)) << 32;
            }
            v
        };
        Superblock {
            inodes_count: le32(b, 0x0),
            blocks_count: hi(le32(b, 0x4), 0x150),
            free_blocks_count: hi(le32(b, 0xC), 0x158),
            free_inodes_count: le32(b, 0x10),
            first_data_block: le32(b, 0x14),
            log_block_size: le32(b, 0x18),
            log_cluster_size: le32(b, 0x1C),
            blocks_per_group: le32(b, 0x20),
            clusters_per_group: le32(b, 0x24),
            inodes_per_group: le32(b, 0x28),
            mtime: le32(b, 0x2C),
            wtime: le32(b, 0x30),
            magic: le16(b, 0x38),
            state: le16(b, 0x3A),
            creator_os: le32(b, 0x48),
            rev_level: le32(b, 0x4C),
            first_ino: le32(b, 0x54),
            inode_size: le16(b, 0x58),
            block_group_nr: le16(b, 0x5A),
            feature_compat: le32(b, 0x5C),
            feature_incompat: incompat,
            feature_ro_compat: le32(b, 0x64),
            uuid: array(b, 0x68).unwrap_or_default(),
            volume_name: c_string(slice(b, 0x78, 16)),
            last_mounted: c_string(slice(b, 0x88, 64)),
            journal_inum: le32(b, 0xE0),
            journal_dev: le32(b, 0xE4),
            jnl_backup_type: u8_at(b, 0xFD),
            desc_size_raw: le16(b, 0xFE),
            first_meta_bg: le32(b, 0x104),
            mkfs_time: le32(b, 0x108),
            jnl_blocks: array(b, 0x10C).unwrap_or([0; 68]),
            checksum: le32(b, 0x3FC),
            raw: b.get(..SUPERBLOCK_SIZE).unwrap_or(b).to_vec(),
        }
    }

    /// Reads and parses the superblock at byte `offset` of `dev`.
    pub fn read_at(dev: &dyn BlockDevice, offset: u64) -> Option<Superblock> {
        let mut b = vec![0u8; SUPERBLOCK_SIZE];
        dev.read_exact_at(offset, &mut b).ok()?;
        Some(Superblock::parse(&b))
    }

    /// Block size in bytes (`1024 << s_log_block_size`), or 0 when out of range.
    pub fn block_size(&self) -> u32 {
        if self.log_block_size <= 6 {
            1024u32 << self.log_block_size
        } else {
            0
        }
    }

    /// `true` with `RO_COMPAT_BIGALLOC` (allocation in multi-block clusters).
    pub fn is_bigalloc(&self) -> bool {
        self.has_ro_compat(ro_compat::BIGALLOC)
    }

    /// Blocks per allocation cluster: `1` without bigalloc, otherwise
    /// `2^(s_log_cluster_size - s_log_block_size)` (`0` if inconsistent; rejected by
    /// [`Superblock::validate`]).
    pub fn cluster_ratio(&self) -> u32 {
        if !self.is_bigalloc() {
            return 1;
        }
        match self.log_cluster_size.checked_sub(self.log_block_size) {
            // ext4 caps clusters at 2^30 bytes; blocks are at least 2^10.
            Some(d) if d <= 20 && self.log_cluster_size <= 20 => 1u32 << d,
            _ => 0,
        }
    }

    /// Allocation unit in bytes: the cluster size with bigalloc, else the block size.
    pub fn cluster_size(&self) -> u64 {
        u64::from(self.block_size()).saturating_mul(u64::from(self.cluster_ratio()))
    }

    /// Allocation-bitmap bits per group: `s_clusters_per_group` with bigalloc, else
    /// `s_blocks_per_group`.
    pub fn bitmap_bits_per_group(&self) -> u32 {
        if self.is_bigalloc() {
            self.clusters_per_group
        } else {
            self.blocks_per_group
        }
    }

    /// Inode record size in bytes (128 for revision 0).
    pub fn inode_size(&self) -> u32 {
        if self.rev_level == 0 {
            128
        } else {
            u32::from(self.inode_size)
        }
    }

    /// First non-reserved inode (11 for revision 0).
    pub fn first_inode(&self) -> u32 {
        if self.rev_level == 0 {
            11
        } else {
            self.first_ino
        }
    }

    /// Group descriptor size (32, or `s_desc_size` with `INCOMPAT_64BIT`).
    pub fn desc_size(&self) -> u32 {
        if self.has_incompat(incompat::BIT64) {
            u32::from(self.desc_size_raw)
        } else {
            32
        }
    }

    /// Number of block groups.
    pub fn group_count(&self) -> u64 {
        let bpg = u64::from(self.blocks_per_group.max(1));
        self.blocks_count
            .saturating_sub(u64::from(self.first_data_block))
            .div_ceil(bpg)
    }

    /// `true` if every bit of `f` is set in `s_feature_compat`.
    pub fn has_compat(&self, f: u32) -> bool {
        self.feature_compat & f == f
    }

    /// `true` if every bit of `f` is set in `s_feature_incompat`.
    pub fn has_incompat(&self, f: u32) -> bool {
        self.feature_incompat & f == f
    }

    /// `true` if every bit of `f` is set in `s_feature_ro_compat`.
    pub fn has_ro_compat(&self, f: u32) -> bool {
        self.feature_ro_compat & f == f
    }

    /// Inodes that are allocated but never linked into the tree: the orphan file and
    /// the quota files.
    pub fn special_inodes(&self) -> Vec<u32> {
        [0x280, 0x240, 0x244, 0x26C]
            .into_iter()
            .map(|off| le32(&self.raw, off))
            .filter(|&i| i != 0)
            .chain([self.journal_inum])
            .collect()
    }

    /// Directory blocks end in a 12-byte checksum tail.
    pub fn has_metadata_csum(&self) -> bool {
        self.has_ro_compat(ro_compat::METADATA_CSUM)
    }

    /// Group descriptors carry checksums and `bg_itable_unused` is meaningful.
    pub fn has_group_csum(&self) -> bool {
        self.has_ro_compat(ro_compat::GDT_CSUM) || self.has_metadata_csum()
    }

    /// The filesystem generation: ext4 if any feature ext3 lacks is present, ext3 if it
    /// has a journal, else ext2.
    pub fn kind(&self) -> FilesystemKind {
        let ext4_only = self.feature_incompat & !EXT3_INCOMPAT != 0
            || self.feature_ro_compat & !EXT3_RO_COMPAT != 0;
        if ext4_only {
            FilesystemKind::Ext4
        } else if self.has_compat(compat::HAS_JOURNAL) {
            FilesystemKind::Ext3
        } else {
            FilesystemKind::Ext2
        }
    }

    /// Formatted `s_uuid`.
    pub fn uuid_string(&self) -> String {
        format_uuid(&self.uuid)
    }

    /// Whether the stored `s_checksum` matches (`None` without `metadata_csum`).
    pub fn checksum_valid(&self) -> Option<bool> {
        if !self.has_metadata_csum() {
            return None;
        }
        let body = self.raw.get(..0x3FC)?;
        Some(crc32c_update(CRC32_INIT, body) == self.checksum)
    }

    /// Checks that the geometry is self-consistent and safe to use. Returns the first
    /// problem found.
    pub fn validate(&self) -> Result<(), String> {
        if self.magic != EXT_MAGIC {
            return Err(format!("bad magic {:#06x}", self.magic));
        }
        let bs = self.block_size();
        if bs == 0 {
            return Err(format!(
                "s_log_block_size {} too large",
                self.log_block_size
            ));
        }
        if self.has_incompat(incompat::JOURNAL_DEV) {
            return Err("external journal device, not a filesystem".into());
        }
        if self.rev_level > 1 {
            return Err(format!("unknown revision {}", self.rev_level));
        }
        if self.is_bigalloc() {
            // One bitmap block per group covers `s_clusters_per_group` clusters of
            // `ratio` blocks each.
            let ratio = self.cluster_ratio();
            if ratio == 0 {
                return Err(format!(
                    "bad s_log_cluster_size {} (block size log {})",
                    self.log_cluster_size, self.log_block_size
                ));
            }
            let cpg = self.clusters_per_group;
            if cpg < 8 || cpg > bs.saturating_mul(8) || cpg & 7 != 0 {
                return Err(format!("bad s_clusters_per_group {cpg}"));
            }
            if cpg.checked_mul(ratio) != Some(self.blocks_per_group) {
                return Err(format!(
                    "s_blocks_per_group {} is not s_clusters_per_group {cpg} x {ratio}",
                    self.blocks_per_group
                ));
            }
            if self.first_data_block != 0 {
                return Err(format!(
                    "bad s_first_data_block {} with bigalloc",
                    self.first_data_block
                ));
            }
        } else if self.blocks_per_group < 8
            || self.blocks_per_group > bs.saturating_mul(8)
            || self.blocks_per_group & 7 != 0
        {
            return Err(format!("bad s_blocks_per_group {}", self.blocks_per_group));
        }
        if self.inodes_per_group == 0 || self.inodes_per_group > bs.saturating_mul(8) {
            return Err(format!("bad s_inodes_per_group {}", self.inodes_per_group));
        }
        if self.first_data_block > 1 {
            return Err(format!("bad s_first_data_block {}", self.first_data_block));
        }
        if self.blocks_count <= u64::from(self.first_data_block) {
            return Err(format!("bad s_blocks_count {}", self.blocks_count));
        }
        if self.blocks_count > 1 << 48 {
            return Err(format!("s_blocks_count {} too large", self.blocks_count));
        }
        let isz = self.inode_size();
        if isz < 128 || isz > bs || !isz.is_power_of_two() {
            return Err(format!("bad s_inode_size {isz}"));
        }
        if self.inodes_count == 0
            || u64::from(self.inodes_count)
                > self
                    .group_count()
                    .saturating_mul(u64::from(self.inodes_per_group))
        {
            return Err(format!("bad s_inodes_count {}", self.inodes_count));
        }
        if self.first_inode() < 3 || self.first_inode() > self.inodes_count {
            return Err(format!("bad s_first_ino {}", self.first_inode()));
        }
        if self.has_incompat(incompat::BIT64) {
            let d = u32::from(self.desc_size_raw);
            if !(32..=1024).contains(&d) || !d.is_power_of_two() {
                return Err(format!("bad s_desc_size {d}"));
            }
        }
        Ok(())
    }
}

/// `true` if group `g` holds a superblock backup (with `sparse_super`, groups 0, 1 and
/// powers of 3, 5 and 7).
pub fn group_has_super(sb: &Superblock, g: u64) -> bool {
    if g == 0 {
        return true;
    }
    if sb.has_compat(compat::SPARSE_SUPER2) {
        let b1 = u64::from(le32(&sb.raw, 0x24C));
        let b2 = u64::from(le32(&sb.raw, 0x250));
        return g == b1 || g == b2;
    }
    if !sb.has_ro_compat(ro_compat::SPARSE_SUPER) {
        return true;
    }
    g == 1 || is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn is_power_of(mut n: u64, base: u64) -> bool {
    if n == 0 {
        return false;
    }
    while n.is_multiple_of(base) {
        n /= base;
    }
    n == 1
}

/// Groups probed for backup superblocks, in order.
pub const BACKUP_GROUPS: &[u32] = &[1, 3, 5, 7, 9, 25, 27, 49, 81, 125, 243, 343];
/// Block sizes probed for backup superblocks.
const BACKUP_BLOCK_SIZES: &[u32] = &[1024, 2048, 4096, 8192, 16384, 32768, 65536];

/// Byte offset of the backup superblock of group `g` for a filesystem with `block_size`
/// and `blocks_per_group` (default mke2fs layout: `first_data_block` is 1 for 1 KiB
/// blocks).
pub fn backup_offset(block_size: u32, blocks_per_group: u32, g: u32) -> Option<u64> {
    let fdb = u64::from(block_size == 1024);
    u64::from(g)
        .checked_mul(u64::from(blocks_per_group))?
        .checked_add(fdb)?
        .checked_mul(u64::from(block_size))
}

/// Every valid backup superblock at the standard locations of any block size, with
/// default group sizes, trying the first `max_groups` of [`BACKUP_GROUPS`]. At most
/// `limit` are returned.
pub fn find_backups(
    dev: &dyn BlockDevice,
    limit: usize,
    max_groups: usize,
) -> Vec<(Superblock, SuperblockSource)> {
    let mut out = Vec::new();
    for &bs in BACKUP_BLOCK_SIZES {
        let bpg = bs.saturating_mul(8);
        for &g in BACKUP_GROUPS.iter().take(max_groups) {
            if out.len() >= limit {
                return out;
            }
            let Some(off) = backup_offset(bs, bpg, g) else {
                break;
            };
            if off.saturating_add(SUPERBLOCK_SIZE as u64) > dev.len() {
                break;
            }
            let Some(sb) = Superblock::read_at(dev, off) else {
                continue;
            };
            if sb.magic != EXT_MAGIC || sb.validate().is_err() {
                continue;
            }
            // The copy must describe the location it was found at.
            let consistent = sb.block_size() == bs
                && sb.blocks_per_group == bpg
                && (sb.rev_level == 0 || u32::from(sb.block_group_nr) == g)
                && backup_offset(sb.block_size(), sb.blocks_per_group, g) == Some(off);
            if consistent {
                out.push((
                    sb,
                    SuperblockSource::Backup {
                        group: g,
                        offset: off,
                    },
                ));
            }
        }
    }
    out
}

/// The superblock to use: the primary one when valid, else the first consistent backup.
pub fn locate(dev: &dyn BlockDevice) -> Option<(Superblock, SuperblockSource)> {
    if let Some(sb) = Superblock::read_at(dev, SUPERBLOCK_OFFSET) {
        if sb.validate().is_ok() {
            return Some((sb, SuperblockSource::Primary));
        }
    }
    find_backups(dev, 1, BACKUP_GROUPS.len()).into_iter().next()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        b[0x0..0x4].copy_from_slice(&2048u32.to_le_bytes());
        b[0x4..0x8].copy_from_slice(&16384u32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes());
        b[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        b[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        b[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());
        b[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
        b[0x78..0x7D].copy_from_slice(b"label");
        b
    }

    #[test]
    fn classification() {
        let mut b = sample();
        let sb = Superblock::parse(&b);
        assert_eq!(sb.validate(), Ok(()));
        assert_eq!(sb.kind(), FilesystemKind::Ext2);
        assert_eq!(sb.block_size(), 1024);
        assert_eq!(sb.group_count(), 2);
        assert_eq!(sb.volume_name, "label");
        b[0x5C] = compat::HAS_JOURNAL as u8;
        assert_eq!(Superblock::parse(&b).kind(), FilesystemKind::Ext3);
        b[0x60] = incompat::EXTENTS as u8;
        assert_eq!(Superblock::parse(&b).kind(), FilesystemKind::Ext4);
        b[0x60] = 0;
        b[0x64] = ro_compat::GDT_CSUM as u8;
        assert_eq!(Superblock::parse(&b).kind(), FilesystemKind::Ext4);
        b[0x38] = 0;
        assert!(Superblock::parse(&b).validate().is_err());
    }

    #[test]
    fn bigalloc_geometry() {
        // 4 KiB blocks, 64 KiB clusters: 32768 clusters (524288 blocks) per group.
        let mut b = sample();
        b[0x4..0x8].copy_from_slice(&(1_048_576u32).to_le_bytes());
        b[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        b[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        b[0x1C..0x20].copy_from_slice(&6u32.to_le_bytes());
        b[0x20..0x24].copy_from_slice(&524_288u32.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&32_768u32.to_le_bytes());
        b[0x64..0x68].copy_from_slice(&ro_compat::BIGALLOC.to_le_bytes());
        let sb = Superblock::parse(&b);
        assert_eq!(sb.validate(), Ok(()));
        assert_eq!(sb.kind(), FilesystemKind::Ext4);
        assert_eq!(sb.cluster_ratio(), 16);
        assert_eq!(sb.cluster_size(), 65_536);
        assert_eq!(sb.group_count(), 2);
        assert_eq!(sb.bitmap_bits_per_group(), 32_768);

        // Inconsistent: blocks_per_group != clusters_per_group * ratio.
        let mut bad = b.clone();
        bad[0x20..0x24].copy_from_slice(&524_280u32.to_le_bytes());
        assert!(Superblock::parse(&bad).validate().is_err());
        // Too many clusters per group for one bitmap block.
        let mut bad = b.clone();
        bad[0x24..0x28].copy_from_slice(&65_536u32.to_le_bytes());
        bad[0x20..0x24].copy_from_slice(&1_048_576u32.to_le_bytes());
        assert!(Superblock::parse(&bad).validate().is_err());
        // Cluster smaller than a block.
        let mut bad = b.clone();
        bad[0x1C..0x20].copy_from_slice(&1u32.to_le_bytes());
        assert!(Superblock::parse(&bad).validate().is_err());
        // Absurd cluster size.
        let mut bad = b;
        bad[0x1C..0x20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Superblock::parse(&bad).validate().is_err());
    }

    #[test]
    fn sparse_groups() {
        let mut b = sample();
        b[0x64] = ro_compat::SPARSE_SUPER as u8;
        let sb = Superblock::parse(&b);
        let with: Vec<u64> = (0..50).filter(|&g| group_has_super(&sb, g)).collect();
        assert_eq!(with, vec![0, 1, 3, 5, 7, 9, 25, 27, 49]);
        assert_eq!(backup_offset(1024, 8192, 1), Some(8193 * 1024));
        assert_eq!(backup_offset(4096, 32768, 3), Some(3 * 32768 * 4096));
    }
}
