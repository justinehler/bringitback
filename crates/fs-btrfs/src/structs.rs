//! On-disk Btrfs structures (little-endian, packed), parsed with bounds checks.
//!
//! Layouts follow `fs/btrfs/uapi/btrfs_tree.h` of the Linux kernel. Every parser takes
//! untrusted bytes and returns `None` (or an error) instead of panicking.

use bib_fs::BibFsError;

use crate::checksum::CsumType;
use bib_io::bytes::{array as bytes, try_le16 as u16_at, try_le32 as u32_at, try_le64 as u64_at};

/// Byte at `off`, or `None` when out of bounds.
pub(crate) fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

/// `Corrupt` error helper.
pub(crate) fn corrupt(msg: impl Into<String>) -> BibFsError {
    BibFsError::Corrupt(msg.into())
}

/// Byte offset of the primary superblock.
pub const SUPER_INFO_OFFSET: u64 = 0x1_0000;
/// Size of a superblock.
pub const SUPER_INFO_SIZE: usize = 4096;
/// Superblock locations: primary (64 KiB) and mirrors (64 MiB, 256 GiB).
pub const SUPER_MIRRORS: [u64; 3] = [0x1_0000, 0x400_0000, 0x40_0000_0000];
/// `"_BHRfS_M"`.
pub const MAGIC: [u8; 8] = *b"_BHRfS_M";
/// Offset of the magic inside the superblock.
pub const MAGIC_OFFSET: usize = 0x40;
/// Size of `btrfs_header`.
pub const HEADER_SIZE: usize = 101;
/// Size of `btrfs_item`.
pub const ITEM_SIZE: usize = 25;
/// Size of `btrfs_key_ptr`.
pub const KEY_PTR_SIZE: usize = 33;
/// Size of `btrfs_disk_key`.
pub const DISK_KEY_SIZE: usize = 17;
/// Maximum tree height (`BTRFS_MAX_LEVEL`).
pub const MAX_LEVEL: u8 = 8;
/// Size of the `sys_chunk_array`.
pub const SYS_CHUNK_ARRAY_SIZE: usize = 2048;
/// Offset of `sys_chunk_array` inside the superblock.
pub const SYS_CHUNK_ARRAY_OFFSET: usize = 0x32b;
/// Offset of `super_roots` inside the superblock.
pub const SUPER_ROOTS_OFFSET: usize = 0xb2b;
/// Size of `btrfs_root_backup`.
pub const ROOT_BACKUP_SIZE: usize = 168;
/// Number of backup roots.
pub const NUM_BACKUP_ROOTS: usize = 4;
/// Size of `btrfs_chunk` without stripes.
pub const CHUNK_SIZE: usize = 48;
/// Size of `btrfs_stripe`.
pub const STRIPE_SIZE: usize = 32;
/// Size of `btrfs_inode_item`.
pub const INODE_ITEM_SIZE: usize = 160;
/// `incompat_flags`: `BTRFS_FEATURE_INCOMPAT_METADATA_UUID`.
pub const INCOMPAT_METADATA_UUID: u64 = 1 << 10;

/// Well-known object ids.
pub mod objectid {
    /// The root tree.
    pub const ROOT_TREE: u64 = 1;
    /// The extent tree.
    pub const EXTENT_TREE: u64 = 2;
    /// The chunk tree.
    pub const CHUNK_TREE: u64 = 3;
    /// The device tree.
    pub const DEV_TREE: u64 = 4;
    /// The default (top-level) filesystem tree.
    pub const FS_TREE: u64 = 5;
    /// Directory in the root tree holding the `default` subvolume link.
    pub const ROOT_TREE_DIR: u64 = 6;
    /// The checksum tree.
    pub const CSUM_TREE: u64 = 7;
    /// Orphan items (deleted subvolumes pending cleanup).
    pub const ORPHAN: u64 = (-5i64) as u64;
    /// Extent checksum items (`BTRFS_EXTENT_CSUM_OBJECTID`).
    pub const EXTENT_CSUM: u64 = (-10i64) as u64;
    /// First objectid for user inodes and subvolumes.
    pub const FIRST_FREE: u64 = 256;
    /// Last objectid usable for subvolumes.
    pub const LAST_FREE: u64 = (-256i64) as u64;
    /// The objectid of chunk items.
    pub const FIRST_CHUNK_TREE: u64 = 256;
    /// `true` for trees holding files and directories (top level and subvolumes).
    pub fn is_fs_tree(id: u64) -> bool {
        id == FS_TREE || (FIRST_FREE..=LAST_FREE).contains(&id)
    }
}

/// Item key types.
pub mod key_type {
    /// `INODE_ITEM`.
    pub const INODE_ITEM: u8 = 1;
    /// `INODE_REF`.
    pub const INODE_REF: u8 = 12;
    /// `INODE_EXTREF`.
    pub const INODE_EXTREF: u8 = 13;
    /// `XATTR_ITEM`.
    pub const XATTR_ITEM: u8 = 24;
    /// `ORPHAN_ITEM`.
    pub const ORPHAN_ITEM: u8 = 48;
    /// `DIR_ITEM`.
    pub const DIR_ITEM: u8 = 84;
    /// `DIR_INDEX`.
    pub const DIR_INDEX: u8 = 96;
    /// `EXTENT_DATA`.
    pub const EXTENT_DATA: u8 = 108;
    /// `EXTENT_CSUM`.
    pub const EXTENT_CSUM: u8 = 128;
    /// `ROOT_ITEM`.
    pub const ROOT_ITEM: u8 = 132;
    /// `ROOT_BACKREF`.
    pub const ROOT_BACKREF: u8 = 144;
    /// `ROOT_REF`.
    pub const ROOT_REF: u8 = 156;
    /// `EXTENT_ITEM`.
    pub const EXTENT_ITEM: u8 = 168;
    /// `METADATA_ITEM` (skinny metadata).
    pub const METADATA_ITEM: u8 = 169;
    /// `BLOCK_GROUP_ITEM`.
    pub const BLOCK_GROUP_ITEM: u8 = 192;
    /// `DEV_EXTENT`.
    pub const DEV_EXTENT: u8 = 204;
    /// `DEV_ITEM`.
    pub const DEV_ITEM: u8 = 216;
    /// `CHUNK_ITEM`.
    pub const CHUNK_ITEM: u8 = 228;
}

/// Block group / chunk type flags.
pub mod chunk_type {
    /// Data.
    pub const DATA: u64 = 1;
    /// System (chunk tree).
    pub const SYSTEM: u64 = 2;
    /// Metadata.
    pub const METADATA: u64 = 4;
    /// RAID0.
    pub const RAID0: u64 = 1 << 3;
    /// RAID1.
    pub const RAID1: u64 = 1 << 4;
    /// DUP.
    pub const DUP: u64 = 1 << 5;
    /// RAID10.
    pub const RAID10: u64 = 1 << 6;
    /// RAID5.
    pub const RAID5: u64 = 1 << 7;
    /// RAID6.
    pub const RAID6: u64 = 1 << 8;
    /// RAID1C3.
    pub const RAID1C3: u64 = 1 << 9;
    /// RAID1C4.
    pub const RAID1C4: u64 = 1 << 10;
    /// Every profile bit.
    pub const PROFILE_MASK: u64 = RAID0 | RAID1 | DUP | RAID10 | RAID5 | RAID6 | RAID1C3 | RAID1C4;
}

/// A `btrfs_disk_key` / `btrfs_key`, ordered as the B-trees order it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Key {
    /// Object id.
    pub objectid: u64,
    /// Item type.
    pub ty: u8,
    /// Type-specific offset.
    pub offset: u64,
}

impl Key {
    /// A key.
    pub fn new(objectid: u64, ty: u8, offset: u64) -> Self {
        Self {
            objectid,
            ty,
            offset,
        }
    }

    /// Parses a disk key at `off`.
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            objectid: u64_at(b, off)?,
            ty: u8_at(b, off.checked_add(8)?)?,
            offset: u64_at(b, off.checked_add(9)?)?,
        })
    }

    /// Encodes the key (17 bytes).
    pub fn encode(&self) -> [u8; DISK_KEY_SIZE] {
        let mut out = [0u8; DISK_KEY_SIZE];
        let src = self
            .objectid
            .to_le_bytes()
            .into_iter()
            .chain(std::iter::once(self.ty))
            .chain(self.offset.to_le_bytes());
        for (d, s) in out.iter_mut().zip(src) {
            *d = s;
        }
        out
    }
}

/// A `btrfs_timespec` converted to the contract's milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timespec {
    /// Seconds since the Unix epoch.
    pub sec: i64,
    /// Nanoseconds.
    pub nsec: u32,
}

impl Timespec {
    fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            sec: u64_at(b, off)? as i64,
            nsec: u32_at(b, off.checked_add(8)?)?,
        })
    }

    /// Milliseconds since the Unix epoch, `None` when unset (all zero) or out of range.
    pub fn to_ms(self) -> Option<i64> {
        if self.sec == 0 && self.nsec == 0 {
            return None;
        }
        bib_fs::time::from_unix_secs_nanos(self.sec, self.nsec.min(999_999_999))
    }
}

/// `btrfs_dev_item` (the fields recovery needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevItem {
    /// Device id.
    pub devid: u64,
    /// Size of the device.
    pub total_bytes: u64,
    /// Bytes allocated to chunks.
    pub bytes_used: u64,
    /// Device UUID.
    pub uuid: [u8; 16],
    /// Filesystem UUID.
    pub fsid: [u8; 16],
}

impl DevItem {
    fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            devid: u64_at(b, off)?,
            total_bytes: u64_at(b, off + 8)?,
            bytes_used: u64_at(b, off + 16)?,
            uuid: bytes::<16>(b, off + 66)?,
            fsid: bytes::<16>(b, off + 82)?,
        })
    }
}

/// One `btrfs_root_backup` (a historical tree-root tuple in the superblock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackupRoot {
    /// Root tree root.
    pub tree_root: u64,
    /// Its generation.
    pub tree_root_gen: u64,
    /// Chunk tree root.
    pub chunk_root: u64,
    /// Its generation.
    pub chunk_root_gen: u64,
    /// Extent tree root.
    pub extent_root: u64,
    /// Its generation.
    pub extent_root_gen: u64,
    /// Top-level FS tree root.
    pub fs_root: u64,
    /// Its generation.
    pub fs_root_gen: u64,
    /// Device tree root.
    pub dev_root: u64,
    /// Checksum tree root.
    pub csum_root: u64,
    /// Filesystem size.
    pub total_bytes: u64,
    /// Bytes used.
    pub bytes_used: u64,
    /// Device count.
    pub num_devices: u64,
    /// Root tree level.
    pub tree_root_level: u8,
    /// Chunk tree level.
    pub chunk_root_level: u8,
    /// Extent tree level.
    pub extent_root_level: u8,
    /// FS tree level.
    pub fs_root_level: u8,
}

impl BackupRoot {
    /// Parses a backup root at `off`.
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        let q = |i: usize| u64_at(b, off + i * 8);
        Some(Self {
            tree_root: q(0)?,
            tree_root_gen: q(1)?,
            chunk_root: q(2)?,
            chunk_root_gen: q(3)?,
            extent_root: q(4)?,
            extent_root_gen: q(5)?,
            fs_root: q(6)?,
            fs_root_gen: q(7)?,
            dev_root: q(8)?,
            csum_root: q(10)?,
            total_bytes: q(12)?,
            bytes_used: q(13)?,
            num_devices: q(14)?,
            tree_root_level: u8_at(b, off + 152)?,
            chunk_root_level: u8_at(b, off + 153)?,
            extent_root_level: u8_at(b, off + 154)?,
            fs_root_level: u8_at(b, off + 155)?,
        })
    }

    /// `true` for an unused slot.
    pub fn is_empty(&self) -> bool {
        self.tree_root == 0 || self.tree_root_gen == 0
    }
}

/// The parts of `btrfs_super_block` the driver uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    /// Filesystem UUID.
    pub fsid: [u8; 16],
    /// Physical address of this copy.
    pub bytenr: u64,
    /// Flags.
    pub flags: u64,
    /// Transaction id of the last commit.
    pub generation: u64,
    /// Logical address of the root tree root.
    pub root: u64,
    /// Logical address of the chunk tree root.
    pub chunk_root: u64,
    /// Logical address of the log tree root.
    pub log_root: u64,
    /// Filesystem size.
    pub total_bytes: u64,
    /// Bytes used.
    pub bytes_used: u64,
    /// Object id of the root tree directory (6).
    pub root_dir_objectid: u64,
    /// Number of devices.
    pub num_devices: u64,
    /// Data block size.
    pub sectorsize: u32,
    /// Tree block size.
    pub nodesize: u32,
    /// Stripe size.
    pub stripesize: u32,
    /// Valid bytes of `sys_chunk_array`.
    pub sys_chunk_array_size: u32,
    /// Generation of the chunk tree root.
    pub chunk_root_generation: u64,
    /// Compatible feature flags.
    pub compat_flags: u64,
    /// Read-only compatible feature flags.
    pub compat_ro_flags: u64,
    /// Incompatible feature flags.
    pub incompat_flags: u64,
    /// Checksum algorithm.
    pub csum_type: CsumType,
    /// Root tree level.
    pub root_level: u8,
    /// Chunk tree level.
    pub chunk_root_level: u8,
    /// This device.
    pub dev_item: DevItem,
    /// Volume label.
    pub label: String,
    /// Metadata UUID (headers carry it instead of `fsid` with `METADATA_UUID`).
    pub metadata_uuid: [u8; 16],
    /// Bootstrap chunk items.
    pub sys_chunk_array: Vec<u8>,
    /// The four backup roots.
    pub backup_roots: [BackupRoot; NUM_BACKUP_ROOTS],
}

impl Superblock {
    /// Parses a 4096-byte superblock (checksum not verified here).
    pub fn parse(b: &[u8]) -> Result<Self, BibFsError> {
        if b.len() < SUPER_INFO_SIZE {
            return Err(corrupt("superblock truncated"));
        }
        if b.get(MAGIC_OFFSET..MAGIC_OFFSET + 8) != Some(&MAGIC[..]) {
            return Err(corrupt("bad superblock magic"));
        }
        let e = || corrupt("superblock truncated");
        let label_raw = b.get(0x12b..0x22b).ok_or_else(e)?;
        let label_len = label_raw.iter().position(|&c| c == 0).unwrap_or(256);
        let label =
            String::from_utf8_lossy(label_raw.get(..label_len).unwrap_or_default()).into_owned();
        let sys_chunk_array_size = u32_at(b, 0xa0).ok_or_else(e)?;
        let sys_len = (sys_chunk_array_size as usize).min(SYS_CHUNK_ARRAY_SIZE);
        let sys_chunk_array = b
            .get(SYS_CHUNK_ARRAY_OFFSET..SYS_CHUNK_ARRAY_OFFSET + sys_len)
            .ok_or_else(e)?
            .to_vec();
        let mut backup_roots = [BackupRoot::default(); NUM_BACKUP_ROOTS];
        for (i, slot) in backup_roots.iter_mut().enumerate() {
            *slot =
                BackupRoot::parse(b, SUPER_ROOTS_OFFSET + i * ROOT_BACKUP_SIZE).ok_or_else(e)?;
        }
        let fsid = bytes::<16>(b, 0x20).ok_or_else(e)?;
        Ok(Self {
            fsid,
            bytenr: u64_at(b, 0x30).ok_or_else(e)?,
            flags: u64_at(b, 0x38).ok_or_else(e)?,
            generation: u64_at(b, 0x48).ok_or_else(e)?,
            root: u64_at(b, 0x50).ok_or_else(e)?,
            chunk_root: u64_at(b, 0x58).ok_or_else(e)?,
            log_root: u64_at(b, 0x60).ok_or_else(e)?,
            total_bytes: u64_at(b, 0x70).ok_or_else(e)?,
            bytes_used: u64_at(b, 0x78).ok_or_else(e)?,
            root_dir_objectid: u64_at(b, 0x80).ok_or_else(e)?,
            num_devices: u64_at(b, 0x88).ok_or_else(e)?,
            sectorsize: u32_at(b, 0x90).ok_or_else(e)?,
            nodesize: u32_at(b, 0x94).ok_or_else(e)?,
            stripesize: u32_at(b, 0x9c).ok_or_else(e)?,
            sys_chunk_array_size,
            chunk_root_generation: u64_at(b, 0xa4).ok_or_else(e)?,
            compat_flags: u64_at(b, 0xac).ok_or_else(e)?,
            compat_ro_flags: u64_at(b, 0xb4).ok_or_else(e)?,
            incompat_flags: u64_at(b, 0xbc).ok_or_else(e)?,
            csum_type: CsumType::from_raw(u16_at(b, 0xc4).ok_or_else(e)?),
            root_level: u8_at(b, 0xc6).ok_or_else(e)?,
            chunk_root_level: u8_at(b, 0xc7).ok_or_else(e)?,
            dev_item: DevItem::parse(b, 0xc9).ok_or_else(e)?,
            label,
            metadata_uuid: bytes::<16>(b, 0x23b).ok_or_else(e)?,
            sys_chunk_array,
            backup_roots,
        })
    }

    /// The UUID tree block headers carry.
    pub fn header_fsid(&self) -> [u8; 16] {
        if self.incompat_flags & INCOMPAT_METADATA_UUID != 0 && self.metadata_uuid != [0; 16] {
            self.metadata_uuid
        } else {
            self.fsid
        }
    }

    /// Checks the geometry fields every other parser relies on.
    pub fn validate(&self) -> Result<(), BibFsError> {
        let pow2 = |v: u32| v != 0 && v.is_power_of_two();
        if !pow2(self.sectorsize) || !(4096..=65536).contains(&self.sectorsize) {
            return Err(corrupt(format!("bad sectorsize {}", self.sectorsize)));
        }
        if !pow2(self.nodesize)
            || !(4096..=65536).contains(&self.nodesize)
            || self.nodesize < self.sectorsize
        {
            return Err(corrupt(format!("bad nodesize {}", self.nodesize)));
        }
        if self.sys_chunk_array_size as usize > SYS_CHUNK_ARRAY_SIZE {
            return Err(corrupt("sys_chunk_array_size too large"));
        }
        if self.root_level >= MAX_LEVEL || self.chunk_root_level >= MAX_LEVEL {
            return Err(corrupt("tree level out of range"));
        }
        if self.root == 0 || self.chunk_root == 0 {
            return Err(corrupt("missing tree roots"));
        }
        Ok(())
    }
}

/// `btrfs_header` of a tree block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Filesystem (or metadata) UUID.
    pub fsid: [u8; 16],
    /// Logical address of this block.
    pub bytenr: u64,
    /// Flags.
    pub flags: u64,
    /// Chunk tree UUID.
    pub chunk_tree_uuid: [u8; 16],
    /// Transaction that wrote this block.
    pub generation: u64,
    /// Tree that owns this block.
    pub owner: u64,
    /// Number of items / key pointers.
    pub nritems: u32,
    /// 0 for leaves.
    pub level: u8,
}

impl Header {
    /// Parses a header.
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            fsid: bytes::<16>(b, 0x20)?,
            bytenr: u64_at(b, 0x30)?,
            flags: u64_at(b, 0x38)?,
            chunk_tree_uuid: bytes::<16>(b, 0x40)?,
            generation: u64_at(b, 0x50)?,
            owner: u64_at(b, 0x58)?,
            nritems: u32_at(b, 0x60)?,
            level: u8_at(b, 0x64)?,
        })
    }
}

/// One stripe of a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stripe {
    /// Device id.
    pub devid: u64,
    /// Physical byte offset on that device.
    pub offset: u64,
    /// Device UUID.
    pub dev_uuid: [u8; 16],
}

/// A `btrfs_chunk`: maps `[logical, logical + length)` onto device stripes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chunk {
    /// Logical start (the key offset).
    pub logical: u64,
    /// Length in bytes.
    pub length: u64,
    /// Owner (extent tree).
    pub owner: u64,
    /// Stripe unit.
    pub stripe_len: u64,
    /// Block group type and profile flags.
    pub ty: u64,
    /// Sector size.
    pub sector_size: u32,
    /// Number of stripes.
    pub num_stripes: u16,
    /// Sub-stripes (RAID10).
    pub sub_stripes: u16,
    /// The stripes.
    pub stripes: Vec<Stripe>,
}

impl Chunk {
    /// Parses a chunk for logical start `logical` at `off`; returns it and its size.
    pub fn parse(b: &[u8], off: usize, logical: u64) -> Option<(Self, usize)> {
        let num_stripes = u16_at(b, off + 44)?;
        if num_stripes == 0 {
            return None;
        }
        let mut stripes = Vec::with_capacity(usize::from(num_stripes));
        for i in 0..usize::from(num_stripes) {
            let s = off + CHUNK_SIZE + i * STRIPE_SIZE;
            stripes.push(Stripe {
                devid: u64_at(b, s)?,
                offset: u64_at(b, s + 8)?,
                dev_uuid: bytes::<16>(b, s + 16)?,
            });
        }
        let chunk = Self {
            logical,
            length: u64_at(b, off)?,
            owner: u64_at(b, off + 8)?,
            stripe_len: u64_at(b, off + 16)?,
            ty: u64_at(b, off + 24)?,
            sector_size: u32_at(b, off + 40)?,
            num_stripes,
            sub_stripes: u16_at(b, off + 46)?,
            stripes,
        };
        Some((chunk, CHUNK_SIZE + usize::from(num_stripes) * STRIPE_SIZE))
    }
}

/// `btrfs_inode_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InodeItem {
    /// Transaction that created the inode.
    pub generation: u64,
    /// Last transaction that changed it.
    pub transid: u64,
    /// File size.
    pub size: u64,
    /// Bytes allocated on disk.
    pub nbytes: u64,
    /// Link count.
    pub nlink: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// POSIX mode.
    pub mode: u32,
    /// Device number.
    pub rdev: u64,
    /// Inode flags.
    pub flags: u64,
    /// Access time.
    pub atime: Timespec,
    /// Change time.
    pub ctime: Timespec,
    /// Modification time.
    pub mtime: Timespec,
    /// Creation (birth) time.
    pub otime: Timespec,
}

/// `S_IFMT` bits.
pub const S_IFMT: u32 = 0o170_000;
/// Directory.
pub const S_IFDIR: u32 = 0o040_000;
/// Regular file.
pub const S_IFREG: u32 = 0o100_000;
/// Symbolic link.
pub const S_IFLNK: u32 = 0o120_000;

impl InodeItem {
    /// Parses an inode item at `off`.
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        if b.len() < off.checked_add(INODE_ITEM_SIZE)? {
            return None;
        }
        Some(Self {
            generation: u64_at(b, off)?,
            transid: u64_at(b, off + 8)?,
            size: u64_at(b, off + 16)?,
            nbytes: u64_at(b, off + 24)?,
            nlink: u32_at(b, off + 40)?,
            uid: u32_at(b, off + 44)?,
            gid: u32_at(b, off + 48)?,
            mode: u32_at(b, off + 52)?,
            rdev: u64_at(b, off + 56)?,
            flags: u64_at(b, off + 64)?,
            atime: Timespec::parse(b, off + 112)?,
            ctime: Timespec::parse(b, off + 124)?,
            mtime: Timespec::parse(b, off + 136)?,
            otime: Timespec::parse(b, off + 148)?,
        })
    }

    /// `true` for directories.
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// `true` for regular files.
    pub fn is_regular(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    /// `true` for symlinks.
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

/// `btrfs_root_item` (the fields recovery needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RootItem {
    /// Generation of the tree root.
    pub generation: u64,
    /// Root directory inode (256).
    pub root_dirid: u64,
    /// Logical address of the tree root.
    pub bytenr: u64,
    /// Bytes used.
    pub bytes_used: u64,
    /// Generation of the last snapshot taken of this root.
    pub last_snapshot: u64,
    /// Flags (`1` = read-only subvolume).
    pub flags: u64,
    /// Reference count (0 once the subvolume is deleted).
    pub refs: u32,
    /// Tree root level.
    pub level: u8,
    /// Subvolume UUID.
    pub uuid: [u8; 16],
    /// UUID of the subvolume this one was snapshotted from.
    pub parent_uuid: [u8; 16],
    /// Received UUID (send/receive).
    pub received_uuid: [u8; 16],
    /// Transaction of the last change.
    pub ctransid: u64,
    /// Transaction of creation.
    pub otransid: u64,
    /// Change time.
    pub ctime: Timespec,
    /// Creation time.
    pub otime: Timespec,
}

/// `BTRFS_ROOT_SUBVOL_RDONLY`.
pub const ROOT_SUBVOL_RDONLY: u64 = 1;

impl RootItem {
    /// Parses a root item (legacy 239-byte items have no UUIDs or times).
    pub fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Self {
            generation: u64_at(b, 160)?,
            root_dirid: u64_at(b, 168)?,
            bytenr: u64_at(b, 176)?,
            bytes_used: u64_at(b, 192)?,
            last_snapshot: u64_at(b, 200)?,
            flags: u64_at(b, 208)?,
            refs: u32_at(b, 216)?,
            level: u8_at(b, 238)?,
            ..Self::default()
        };
        if b.len() >= 375 {
            let generation_v2 = u64_at(b, 239)?;
            if generation_v2 == r.generation {
                r.uuid = bytes::<16>(b, 247)?;
                r.parent_uuid = bytes::<16>(b, 263)?;
                r.received_uuid = bytes::<16>(b, 279)?;
                r.ctransid = u64_at(b, 295)?;
                r.otransid = u64_at(b, 303)?;
                r.ctime = Timespec::parse(b, 327)?;
                r.otime = Timespec::parse(b, 339)?;
            }
        }
        Some(r)
    }

    /// `true` for read-only subvolumes.
    pub fn is_readonly(&self) -> bool {
        self.flags & ROOT_SUBVOL_RDONLY != 0
    }

    /// `true` when this root was created as a snapshot of another subvolume.
    pub fn is_snapshot(&self) -> bool {
        self.parent_uuid != [0; 16]
    }
}

/// `btrfs_root_ref` / `btrfs_root_backref`: where a subvolume is linked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RootRef {
    /// Directory (in the parent tree) that contains the subvolume.
    pub dirid: u64,
    /// Directory index.
    pub sequence: u64,
    /// Name of the subvolume in that directory.
    pub name: Vec<u8>,
}

impl RootRef {
    /// Parses a root ref.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let len = usize::from(u16_at(b, 16)?);
        Some(Self {
            dirid: u64_at(b, 0)?,
            sequence: u64_at(b, 8)?,
            name: b.get(18..18 + len)?.to_vec(),
        })
    }
}

/// One name of an inode (`INODE_REF` / `INODE_EXTREF` / `DIR_INDEX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRef {
    /// Parent directory inode.
    pub parent: u64,
    /// Directory index.
    pub index: u64,
    /// Name bytes.
    pub name: Vec<u8>,
}

/// Parses the packed `btrfs_inode_ref`s of an `INODE_REF` item whose key offset is the
/// parent directory.
pub fn parse_inode_refs(b: &[u8], parent: u64) -> Vec<NameRef> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while let (Some(index), Some(len)) = (u64_at(b, p), u16_at(b, p + 8)) {
        let start = p + 10;
        let Some(name) = b.get(start..start + usize::from(len)) else {
            break;
        };
        out.push(NameRef {
            parent,
            index,
            name: name.to_vec(),
        });
        p = start + usize::from(len);
    }
    out
}

/// Parses the packed `btrfs_inode_extref`s of an `INODE_EXTREF` item.
pub fn parse_inode_extrefs(b: &[u8]) -> Vec<NameRef> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while let (Some(parent), Some(index), Some(len)) =
        (u64_at(b, p), u64_at(b, p + 8), u16_at(b, p + 16))
    {
        let start = p + 18;
        let Some(name) = b.get(start..start + usize::from(len)) else {
            break;
        };
        out.push(NameRef {
            parent,
            index,
            name: name.to_vec(),
        });
        p = start + usize::from(len);
    }
    out
}

/// One `btrfs_dir_item` (also used for `DIR_INDEX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirItem {
    /// What the entry points to: an inode (`INODE_ITEM` key) or a subvolume
    /// (`ROOT_ITEM` key).
    pub location: Key,
    /// Transaction.
    pub transid: u64,
    /// `BTRFS_FT_*` type.
    pub file_type: u8,
    /// Entry name.
    pub name: Vec<u8>,
}

/// `BTRFS_FT_DIR`.
pub const FT_DIR: u8 = 2;

/// Parses the packed dir items of a `DIR_ITEM` / `DIR_INDEX` item.
pub fn parse_dir_items(b: &[u8]) -> Vec<DirItem> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while let (Some(location), Some(transid), Some(data_len), Some(name_len), Some(ty)) = (
        Key::parse(b, p),
        u64_at(b, p + 17),
        u16_at(b, p + 25),
        u16_at(b, p + 27),
        u8_at(b, p + 29),
    ) {
        let start = p + 30;
        let Some(name) = b.get(start..start + usize::from(name_len)) else {
            break;
        };
        out.push(DirItem {
            location,
            transid,
            file_type: ty,
            name: name.to_vec(),
        });
        p = start + usize::from(name_len) + usize::from(data_len);
        if out.len() > 4096 {
            break;
        }
    }
    out
}

/// Compression of an extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Uncompressed.
    None,
    /// zlib (RFC 1950).
    Zlib,
    /// LZO1X in Btrfs' segmented framing.
    Lzo,
    /// Zstandard.
    Zstd,
    /// Unknown algorithm.
    Unknown(u8),
}

impl Compression {
    /// Decodes the on-disk value.
    pub fn from_raw(v: u8) -> Self {
        match v {
            0 => Compression::None,
            1 => Compression::Zlib,
            2 => Compression::Lzo,
            3 => Compression::Zstd,
            x => Compression::Unknown(x),
        }
    }

    /// The on-disk value.
    pub fn raw(self) -> u8 {
        match self {
            Compression::None => 0,
            Compression::Zlib => 1,
            Compression::Lzo => 2,
            Compression::Zstd => 3,
            Compression::Unknown(x) => x,
        }
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Compression::None => "none",
            Compression::Zlib => "zlib",
            Compression::Lzo => "lzo",
            Compression::Zstd => "zstd",
            Compression::Unknown(_) => "unknown",
        }
    }
}

/// `BTRFS_FILE_EXTENT_INLINE`.
pub const FILE_EXTENT_INLINE: u8 = 0;
/// `BTRFS_FILE_EXTENT_REG`.
pub const FILE_EXTENT_REG: u8 = 1;
/// `BTRFS_FILE_EXTENT_PREALLOC`.
pub const FILE_EXTENT_PREALLOC: u8 = 2;
/// Offset of inline data in a file extent item.
pub const FILE_EXTENT_INLINE_DATA_START: usize = 21;
/// Size of a regular file extent item.
pub const FILE_EXTENT_REG_SIZE: usize = 53;

/// Where an extent's bytes live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtentBody {
    /// Data stored in the leaf (possibly compressed).
    Inline(Vec<u8>),
    /// Data in a disk extent; `disk_bytenr == 0` is a hole.
    Regular {
        /// Logical start of the disk extent (0 = hole).
        disk_bytenr: u64,
        /// Size of the disk extent.
        disk_num_bytes: u64,
        /// Offset into the (decompressed) extent.
        offset: u64,
        /// Bytes of file covered.
        num_bytes: u64,
    },
    /// Preallocated, never written: reads as zeros.
    Prealloc {
        /// Logical start of the disk extent.
        disk_bytenr: u64,
        /// Size of the disk extent.
        disk_num_bytes: u64,
        /// Bytes of file covered.
        num_bytes: u64,
    },
}

/// A parsed `EXTENT_DATA` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileExtent {
    /// File offset (the key offset).
    pub file_offset: u64,
    /// Transaction that wrote the extent.
    pub generation: u64,
    /// Decompressed size of the whole extent.
    pub ram_bytes: u64,
    /// Compression.
    pub compression: Compression,
    /// Encryption (unsupported when non-zero).
    pub encryption: u8,
    /// Content location.
    pub body: ExtentBody,
}

impl FileExtent {
    /// Parses an `EXTENT_DATA` item at file offset `file_offset`.
    pub fn parse(b: &[u8], file_offset: u64) -> Option<Self> {
        let generation = u64_at(b, 0)?;
        let ram_bytes = u64_at(b, 8)?;
        let compression = Compression::from_raw(u8_at(b, 16)?);
        let encryption = u8_at(b, 17)?;
        let ty = u8_at(b, 20)?;
        let body = match ty {
            FILE_EXTENT_INLINE => {
                ExtentBody::Inline(b.get(FILE_EXTENT_INLINE_DATA_START..)?.to_vec())
            }
            FILE_EXTENT_REG | FILE_EXTENT_PREALLOC => {
                let disk_bytenr = u64_at(b, 21)?;
                let disk_num_bytes = u64_at(b, 29)?;
                let offset = u64_at(b, 37)?;
                let num_bytes = u64_at(b, 45)?;
                if ty == FILE_EXTENT_REG {
                    ExtentBody::Regular {
                        disk_bytenr,
                        disk_num_bytes,
                        offset,
                        num_bytes,
                    }
                } else {
                    ExtentBody::Prealloc {
                        disk_bytenr,
                        disk_num_bytes,
                        num_bytes,
                    }
                }
            }
            _ => return None,
        };
        Some(Self {
            file_offset,
            generation,
            ram_bytes,
            compression,
            encryption,
            body,
        })
    }

    /// Number of file bytes this extent covers.
    pub fn len(&self) -> u64 {
        match &self.body {
            ExtentBody::Inline(d) => {
                if self.compression == Compression::None {
                    d.len() as u64
                } else {
                    self.ram_bytes
                }
            }
            ExtentBody::Regular { num_bytes, .. } | ExtentBody::Prealloc { num_bytes, .. } => {
                *num_bytes
            }
        }
    }

    /// `true` when the extent covers no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exclusive end within the file.
    pub fn end(&self) -> u64 {
        self.file_offset.saturating_add(self.len())
    }
}

/// `btrfs_extent_item` header: reference count, generation, flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtentItem {
    /// References.
    pub refs: u64,
    /// Allocation transaction.
    pub generation: u64,
    /// `1` = data, `2` = tree block.
    pub flags: u64,
}

impl ExtentItem {
    /// Parses the first 24 bytes of an `EXTENT_ITEM` / `METADATA_ITEM`.
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            refs: u64_at(b, 0)?,
            generation: u64_at(b, 8)?,
            flags: u64_at(b, 16)?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn key_order_and_encoding() {
        let a = Key::new(256, key_type::INODE_ITEM, 0);
        let b = Key::new(256, key_type::INODE_REF, 0);
        let c = Key::new(257, 0, 0);
        assert!(a < b && b < c);
        assert_eq!(Key::parse(&a.encode(), 0), Some(a));
        assert_eq!(Key::parse(&[0u8; 16], 0), None);
    }

    #[test]
    fn packed_names() {
        let mut b = Vec::new();
        for (i, n) in [b"one".as_slice(), b"three"].iter().enumerate() {
            b.extend_from_slice(&(i as u64 + 2).to_le_bytes());
            b.extend_from_slice(&(n.len() as u16).to_le_bytes());
            b.extend_from_slice(n);
        }
        b.push(9); // trailing garbage is ignored
        let refs = parse_inode_refs(&b, 256);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[1].name, b"three");
        assert_eq!(refs[1].index, 3);
        assert!(parse_dir_items(&[0u8; 10]).is_empty());
        assert!(FileExtent::parse(&[0u8; 20], 0).is_none());
        assert!(Chunk::parse(&[0u8; 48], 0, 0).is_none());
        assert!(Superblock::parse(&[0u8; 4096]).is_err());
    }
}
