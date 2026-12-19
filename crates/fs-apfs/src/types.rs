//! Bounds-checked parsers for APFS on-disk structures, following the
//! *Apple File System Reference*.
//!
//! Every `parse` function takes an untrusted byte slice and returns an error (never panics)
//! when the slice is too short or a field is impossible.

use unicode_normalization::UnicodeNormalization;

use crate::error::{Error, Result};
use crate::util::{array, c_string, i32_at, i64_at, slice, u16_at, u32_at, u64_at, u8_at};

// ---------------------------------------------------------------------------------------
// Object header (obj_phys_t)
// ---------------------------------------------------------------------------------------

/// Size of `obj_phys_t`.
pub const OBJ_PHYS_SIZE: usize = 32;
/// Maximum checksum size.
pub const MAX_CKSUM_SIZE: usize = 8;

/// Object type constants (`OBJECT_TYPE_*`) and flags.
pub mod obj_type {
    /// Mask selecting the object type.
    pub const OBJECT_TYPE_MASK: u32 = 0x0000_ffff;
    /// Mask selecting the object flags.
    pub const OBJECT_TYPE_FLAGS_MASK: u32 = 0xffff_0000;
    /// Mask selecting the storage type.
    pub const OBJ_STORAGETYPE_MASK: u32 = 0xc000_0000;
    /// Virtual object (located through an object map).
    pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
    /// Ephemeral object (located through the checkpoint map).
    pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;
    /// Physical object (oid is its block address).
    pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
    /// Object stored without a header.
    pub const OBJ_NOHEADER: u32 = 0x2000_0000;
    /// Encrypted object.
    pub const OBJ_ENCRYPTED: u32 = 0x1000_0000;
    /// Non-persistent object.
    pub const OBJ_NONPERSISTENT: u32 = 0x0800_0000;

    /// Invalid object type.
    pub const INVALID: u32 = 0x0;
    /// Container superblock.
    pub const NX_SUPERBLOCK: u32 = 0x1;
    /// B-tree root node.
    pub const BTREE: u32 = 0x2;
    /// B-tree non-root node.
    pub const BTREE_NODE: u32 = 0x3;
    /// Space manager.
    pub const SPACEMAN: u32 = 0x5;
    /// Space manager chunk-info address block.
    pub const SPACEMAN_CAB: u32 = 0x6;
    /// Space manager chunk-info block.
    pub const SPACEMAN_CIB: u32 = 0x7;
    /// Space manager free-space bitmap.
    pub const SPACEMAN_BITMAP: u32 = 0x8;
    /// Space manager free-space queue.
    pub const SPACEMAN_FREE_QUEUE: u32 = 0x9;
    /// Extent list tree.
    pub const EXTENT_LIST_TREE: u32 = 0xa;
    /// Object map.
    pub const OMAP: u32 = 0xb;
    /// Checkpoint map.
    pub const CHECKPOINT_MAP: u32 = 0xc;
    /// Volume superblock.
    pub const FS: u32 = 0xd;
    /// File-system tree.
    pub const FSTREE: u32 = 0xe;
    /// Extent reference tree.
    pub const BLOCKREFTREE: u32 = 0xf;
    /// Snapshot metadata tree.
    pub const SNAPMETATREE: u32 = 0x10;
    /// Reaper.
    pub const NX_REAPER: u32 = 0x11;
    /// Reaper list.
    pub const NX_REAP_LIST: u32 = 0x12;
    /// Object map snapshot tree.
    pub const OMAP_SNAPSHOT: u32 = 0x13;
    /// EFI jumpstart.
    pub const EFI_JUMPSTART: u32 = 0x14;
    /// Fusion middle tree.
    pub const FUSION_MIDDLE_TREE: u32 = 0x15;
    /// Fusion write-back cache state.
    pub const NX_FUSION_WBC: u32 = 0x16;
    /// Fusion write-back cache list.
    pub const NX_FUSION_WBC_LIST: u32 = 0x17;
    /// Encryption-rolling state.
    pub const ER_STATE: u32 = 0x18;
    /// General-purpose bitmap.
    pub const GBITMAP: u32 = 0x19;
    /// General-purpose bitmap tree.
    pub const GBITMAP_TREE: u32 = 0x1a;
    /// General-purpose bitmap block.
    pub const GBITMAP_BLOCK: u32 = 0x1b;
    /// Encryption-rolling recovery block.
    pub const ER_RECOVERY_BLOCK: u32 = 0x1c;
    /// Snapshot metadata extension.
    pub const SNAP_META_EXT: u32 = 0x1d;
    /// Integrity metadata (sealed volumes).
    pub const INTEGRITY_META: u32 = 0x1e;
    /// File extent tree (sealed volumes).
    pub const FEXT_TREE: u32 = 0x1f;
    /// Reserved.
    pub const RESERVED_20: u32 = 0x20;
    /// Test object.
    pub const TEST: u32 = 0xff;
    /// Container keybag (`'keys'`).
    pub const CONTAINER_KEYBAG: u32 = 0x6b65_7973;
    /// Volume keybag (`'recs'`).
    pub const VOLUME_KEYBAG: u32 = 0x7265_6373;
    /// Media keybag (`'mkey'`).
    pub const MEDIA_KEYBAG: u32 = 0x6d6b_6579;
}

/// Parsed `obj_phys_t` header present at the start of every APFS object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObjPhys {
    /// Stored Fletcher-64 checksum.
    pub cksum: u64,
    /// Object identifier.
    pub oid: u64,
    /// Transaction identifier of the most recent modification.
    pub xid: u64,
    /// Type and flags.
    pub type_and_flags: u32,
    /// Subtype.
    pub subtype: u32,
}

impl ObjPhys {
    /// Parses the 32-byte object header.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "obj_phys_t";
        Ok(Self {
            cksum: u64_at(b, 0, C)?,
            oid: u64_at(b, 8, C)?,
            xid: u64_at(b, 16, C)?,
            type_and_flags: u32_at(b, 24, C)?,
            subtype: u32_at(b, 28, C)?,
        })
    }

    /// Object type without flags.
    pub fn object_type(&self) -> u32 {
        self.type_and_flags & obj_type::OBJECT_TYPE_MASK
    }

    /// Object flags (storage type and others).
    pub fn flags(&self) -> u32 {
        self.type_and_flags & obj_type::OBJECT_TYPE_FLAGS_MASK
    }

    /// Storage type bits (`OBJ_VIRTUAL`, `OBJ_PHYSICAL` or `OBJ_EPHEMERAL`).
    pub fn storage_type(&self) -> u32 {
        self.type_and_flags & obj_type::OBJ_STORAGETYPE_MASK
    }

    /// Returns `true` for virtual objects.
    pub fn is_virtual(&self) -> bool {
        self.storage_type() == obj_type::OBJ_VIRTUAL
    }

    /// Returns `true` for physical objects.
    pub fn is_physical(&self) -> bool {
        self.storage_type() == obj_type::OBJ_PHYSICAL
    }

    /// Returns `true` for ephemeral objects.
    pub fn is_ephemeral(&self) -> bool {
        self.storage_type() == obj_type::OBJ_EPHEMERAL
    }

    /// Returns `true` if the object type is a B-tree root or non-root node.
    pub fn is_btree_node(&self) -> bool {
        matches!(self.object_type(), obj_type::BTREE | obj_type::BTREE_NODE)
    }
}

/// `prange_t`: a range of physical blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PRange {
    /// First block.
    pub start_paddr: i64,
    /// Number of blocks.
    pub block_count: u64,
}

impl PRange {
    fn parse(b: &[u8], off: usize, c: &'static str) -> Result<Self> {
        Ok(Self {
            start_paddr: i64_at(b, off, c)?,
            block_count: u64_at(b, off + 8, c)?,
        })
    }
}

/// Formats a 16-byte UUID in canonical (big-endian textual) form.
pub fn format_uuid(u: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push_str(&format!("{b:02X}"));
    }
    s
}

// ---------------------------------------------------------------------------------------
// Container superblock (nx_superblock_t)
// ---------------------------------------------------------------------------------------

/// `'NXSB'`.
pub const NX_MAGIC: u32 = 0x4253_584e;
/// Maximum number of volumes in a container.
pub const NX_MAX_FILE_SYSTEMS: usize = 100;
/// Number of counters in `nx_counters`.
pub const NX_NUM_COUNTERS: usize = 32;
/// Default block size.
pub const NX_DEFAULT_BLOCK_SIZE: u32 = 4096;
/// Minimum block size.
pub const NX_MINIMUM_BLOCK_SIZE: u32 = 4096;
/// Maximum block size.
pub const NX_MAXIMUM_BLOCK_SIZE: u32 = 65536;
/// Flag on `nx_xp_desc_blocks` / `nx_xp_data_blocks`: area is not contiguous (B-tree).
pub const NX_XP_NONCONTIGUOUS: u32 = 0x8000_0000;
/// Object id of the container superblock.
pub const OID_NX_SUPERBLOCK: u64 = 1;
/// Number of reserved object ids.
pub const OID_RESERVED_COUNT: u64 = 1024;
/// Container incompatible feature: fusion drive.
pub const NX_INCOMPAT_FUSION: u64 = 0x100;
/// Container incompatible feature: APFS version 2.
pub const NX_INCOMPAT_VERSION2: u64 = 0x2;
/// Container flag: software crypto.
pub const NX_CRYPTO_SW: u64 = 0x4;

/// Parsed `nx_superblock_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NxSuperblock {
    /// Object header.
    pub o: ObjPhys,
    /// Magic (`NX_MAGIC`).
    pub magic: u32,
    /// Block size in bytes.
    pub block_size: u32,
    /// Number of blocks in the container.
    pub block_count: u64,
    /// Optional features.
    pub features: u64,
    /// Read-only compatible features.
    pub readonly_compatible_features: u64,
    /// Incompatible features.
    pub incompatible_features: u64,
    /// Container UUID.
    pub uuid: [u8; 16],
    /// Next object identifier to be used.
    pub next_oid: u64,
    /// Next transaction identifier to be used.
    pub next_xid: u64,
    /// Checkpoint descriptor area length (and non-contiguous flag).
    pub xp_desc_blocks: u32,
    /// Checkpoint data area length (and non-contiguous flag).
    pub xp_data_blocks: u32,
    /// Checkpoint descriptor area base address.
    pub xp_desc_base: i64,
    /// Checkpoint data area base address.
    pub xp_data_base: i64,
    /// Next index to use in the descriptor area.
    pub xp_desc_next: u32,
    /// Next index to use in the data area.
    pub xp_data_next: u32,
    /// Index of the first valid item in the descriptor area.
    pub xp_desc_index: u32,
    /// Number of blocks used by this checkpoint in the descriptor area.
    pub xp_desc_len: u32,
    /// Index of the first valid item in the data area.
    pub xp_data_index: u32,
    /// Number of blocks used by this checkpoint in the data area.
    pub xp_data_len: u32,
    /// Ephemeral object id of the space manager.
    pub spaceman_oid: u64,
    /// Physical object id of the container object map.
    pub omap_oid: u64,
    /// Ephemeral object id of the reaper.
    pub reaper_oid: u64,
    /// Test type.
    pub test_type: u32,
    /// Maximum number of volumes.
    pub max_file_systems: u32,
    /// Virtual object ids of the volume superblocks (zero = unused slot).
    pub fs_oid: Vec<u64>,
    /// Counters.
    pub counters: Vec<u64>,
    /// Blocked-out physical range.
    pub blocked_out_prange: PRange,
    /// Eviction mapping tree.
    pub evict_mapping_tree_oid: u64,
    /// Container flags.
    pub flags: u64,
    /// EFI jumpstart physical address.
    pub efi_jumpstart: i64,
    /// Fusion set UUID.
    pub fusion_uuid: [u8; 16],
    /// Container keybag location.
    pub keylocker: PRange,
    /// Ephemeral info.
    pub ephemeral_info: [u64; 4],
    /// Test object id.
    pub test_oid: u64,
    /// Fusion middle tree.
    pub fusion_mt_oid: u64,
    /// Fusion write-back cache.
    pub fusion_wbc_oid: u64,
    /// Fusion write-back cache range.
    pub fusion_wbc: PRange,
    /// Newest mounted APFS version.
    pub newest_mounted_version: u64,
    /// Media keybag location.
    pub mkb_locker: PRange,
}

impl NxSuperblock {
    /// Minimum number of bytes needed to parse the structure.
    pub const SIZE: usize = 1408;

    /// Parses and validates the magic of a container superblock.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "nx_superblock_t";
        let o = ObjPhys::parse(b)?;
        let magic = u32_at(b, 32, C)?;
        if magic != NX_MAGIC {
            return Err(Error::BadMagic {
                context: C,
                expected: NX_MAGIC,
                found: magic,
            });
        }
        let mut fs_oid = Vec::with_capacity(NX_MAX_FILE_SYSTEMS);
        for i in 0..NX_MAX_FILE_SYSTEMS {
            fs_oid.push(u64_at(b, 184 + i * 8, C)?);
        }
        let mut counters = Vec::with_capacity(NX_NUM_COUNTERS);
        for i in 0..NX_NUM_COUNTERS {
            counters.push(u64_at(b, 984 + i * 8, C)?);
        }
        let mut ephemeral_info = [0u64; 4];
        for (i, e) in ephemeral_info.iter_mut().enumerate() {
            *e = u64_at(b, 1312 + i * 8, C)?;
        }
        Ok(Self {
            o,
            magic,
            block_size: u32_at(b, 36, C)?,
            block_count: u64_at(b, 40, C)?,
            features: u64_at(b, 48, C)?,
            readonly_compatible_features: u64_at(b, 56, C)?,
            incompatible_features: u64_at(b, 64, C)?,
            uuid: array(b, 72, C)?,
            next_oid: u64_at(b, 88, C)?,
            next_xid: u64_at(b, 96, C)?,
            xp_desc_blocks: u32_at(b, 104, C)?,
            xp_data_blocks: u32_at(b, 108, C)?,
            xp_desc_base: i64_at(b, 112, C)?,
            xp_data_base: i64_at(b, 120, C)?,
            xp_desc_next: u32_at(b, 128, C)?,
            xp_data_next: u32_at(b, 132, C)?,
            xp_desc_index: u32_at(b, 136, C)?,
            xp_desc_len: u32_at(b, 140, C)?,
            xp_data_index: u32_at(b, 144, C)?,
            xp_data_len: u32_at(b, 148, C)?,
            spaceman_oid: u64_at(b, 152, C)?,
            omap_oid: u64_at(b, 160, C)?,
            reaper_oid: u64_at(b, 168, C)?,
            test_type: u32_at(b, 176, C)?,
            max_file_systems: u32_at(b, 180, C)?,
            fs_oid,
            counters,
            blocked_out_prange: PRange::parse(b, 1240, C)?,
            evict_mapping_tree_oid: u64_at(b, 1256, C)?,
            flags: u64_at(b, 1264, C)?,
            efi_jumpstart: i64_at(b, 1272, C)?,
            fusion_uuid: array(b, 1280, C)?,
            keylocker: PRange::parse(b, 1296, C)?,
            ephemeral_info,
            test_oid: u64_at(b, 1344, C)?,
            fusion_mt_oid: u64_at(b, 1352, C)?,
            fusion_wbc_oid: u64_at(b, 1360, C)?,
            fusion_wbc: PRange::parse(b, 1368, C)?,
            newest_mounted_version: u64_at(b, 1384, C)?,
            mkb_locker: PRange::parse(b, 1392, C)?,
        })
    }

    /// Number of blocks in the checkpoint descriptor area (without the flag bit).
    pub fn desc_blocks(&self) -> u32 {
        self.xp_desc_blocks & !NX_XP_NONCONTIGUOUS
    }

    /// Number of blocks in the checkpoint data area (without the flag bit).
    pub fn data_blocks(&self) -> u32 {
        self.xp_data_blocks & !NX_XP_NONCONTIGUOUS
    }

    /// `true` if the descriptor area is stored as a B-tree rather than contiguously.
    pub fn desc_is_noncontiguous(&self) -> bool {
        self.xp_desc_blocks & NX_XP_NONCONTIGUOUS != 0
    }

    /// `true` if the data area is stored as a B-tree rather than contiguously.
    pub fn data_is_noncontiguous(&self) -> bool {
        self.xp_data_blocks & NX_XP_NONCONTIGUOUS != 0
    }

    /// Descriptor-area slot holding this checkpoint's superblock
    /// (`(xp_desc_index + xp_desc_len - 1) % desc_blocks`).
    pub fn checkpoint_superblock_slot(&self) -> Option<u64> {
        let blocks = u64::from(self.desc_blocks());
        if blocks == 0 || self.xp_desc_len == 0 || self.desc_is_noncontiguous() {
            return None;
        }
        Some((u64::from(self.xp_desc_index) + u64::from(self.xp_desc_len) - 1) % blocks)
    }

    /// Non-zero volume superblock object ids.
    pub fn volume_oids(&self) -> Vec<u64> {
        self.fs_oid.iter().copied().filter(|&o| o != 0).collect()
    }

    /// Basic plausibility checks on geometry fields.
    pub fn validate_geometry(&self) -> Result<()> {
        let bs = self.block_size;
        if !(NX_MINIMUM_BLOCK_SIZE..=NX_MAXIMUM_BLOCK_SIZE).contains(&bs) || !bs.is_power_of_two() {
            return Err(Error::corrupt(format!("implausible block size {bs}")));
        }
        if self.block_count == 0 {
            return Err(Error::corrupt("container has zero blocks"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Checkpoint map (checkpoint_map_phys_t)
// ---------------------------------------------------------------------------------------

/// `cpm_flags`: last checkpoint-map block of a checkpoint.
pub const CHECKPOINT_MAP_LAST: u32 = 0x1;

/// `checkpoint_mapping_t`: location of one ephemeral object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMapping {
    /// Object type.
    pub cpm_type: u32,
    /// Object subtype.
    pub cpm_subtype: u32,
    /// Object size in bytes.
    pub cpm_size: u32,
    /// Volume oid (for volume-specific objects).
    pub cpm_fs_oid: u64,
    /// Ephemeral object id.
    pub cpm_oid: u64,
    /// Physical address in the checkpoint data area.
    pub cpm_paddr: u64,
}

impl CheckpointMapping {
    /// Size of `checkpoint_mapping_t`.
    pub const SIZE: usize = 40;

    /// Parses one mapping.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "checkpoint_mapping_t";
        Ok(Self {
            cpm_type: u32_at(b, 0, C)?,
            cpm_subtype: u32_at(b, 4, C)?,
            cpm_size: u32_at(b, 8, C)?,
            cpm_fs_oid: u64_at(b, 16, C)?,
            cpm_oid: u64_at(b, 24, C)?,
            cpm_paddr: u64_at(b, 32, C)?,
        })
    }
}

/// Parsed `checkpoint_map_phys_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointMapPhys {
    /// Object header.
    pub o: ObjPhys,
    /// Flags (`CHECKPOINT_MAP_LAST`).
    pub flags: u32,
    /// Number of mappings.
    pub count: u32,
    /// The mappings.
    pub mappings: Vec<CheckpointMapping>,
}

impl CheckpointMapPhys {
    /// Parses a checkpoint-map block.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "checkpoint_map_phys_t";
        let o = ObjPhys::parse(b)?;
        let flags = u32_at(b, 32, C)?;
        let count = u32_at(b, 36, C)?;
        let max = b.len().saturating_sub(40) / CheckpointMapping::SIZE;
        if count as usize > max {
            return Err(Error::corrupt(format!(
                "checkpoint map claims {count} entries, block holds at most {max}"
            )));
        }
        let mut mappings = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let e = slice(
                b,
                40 + i * CheckpointMapping::SIZE,
                CheckpointMapping::SIZE,
                C,
            )?;
            mappings.push(CheckpointMapping::parse(e)?);
        }
        Ok(Self {
            o,
            flags,
            count,
            mappings,
        })
    }

    /// `true` if this is the last map block of its checkpoint.
    pub fn is_last(&self) -> bool {
        self.flags & CHECKPOINT_MAP_LAST != 0
    }
}

// ---------------------------------------------------------------------------------------
// Object map (omap_phys_t, omap_key_t, omap_val_t)
// ---------------------------------------------------------------------------------------

/// Object map flag: manually managed.
pub const OMAP_MANUALLY_MANAGED: u32 = 0x1;
/// Object map flag: encrypting.
pub const OMAP_ENCRYPTING: u32 = 0x2;
/// Object map flag: decrypting.
pub const OMAP_DECRYPTING: u32 = 0x4;
/// Object map flag: key rolling.
pub const OMAP_KEYROLLING: u32 = 0x8;
/// Object map flag: crypto generation.
pub const OMAP_CRYPTO_GENERATION: u32 = 0x10;

/// Object map value flag: object deleted.
pub const OMAP_VAL_DELETED: u32 = 0x1;
/// Object map value flag: saved.
pub const OMAP_VAL_SAVED: u32 = 0x2;
/// Object map value flag: encrypted.
pub const OMAP_VAL_ENCRYPTED: u32 = 0x4;
/// Object map value flag: object has no header.
pub const OMAP_VAL_NOHEADER: u32 = 0x8;
/// Object map value flag: crypto generation.
pub const OMAP_VAL_CRYPTO_GENERATION: u32 = 0x10;

/// Parsed `omap_phys_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapPhys {
    /// Object header.
    pub o: ObjPhys,
    /// Flags.
    pub flags: u32,
    /// Number of snapshots.
    pub snap_count: u32,
    /// Type of the mapping tree.
    pub tree_type: u32,
    /// Type of the snapshot tree.
    pub snapshot_tree_type: u32,
    /// Physical oid of the mapping B-tree root.
    pub tree_oid: u64,
    /// Physical oid of the snapshot B-tree root.
    pub snapshot_tree_oid: u64,
    /// Most recent snapshot xid.
    pub most_recent_snap: u64,
    /// Pending revert range start.
    pub pending_revert_min: u64,
    /// Pending revert range end.
    pub pending_revert_max: u64,
}

impl OmapPhys {
    /// Parses an object map header.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "omap_phys_t";
        Ok(Self {
            o: ObjPhys::parse(b)?,
            flags: u32_at(b, 32, C)?,
            snap_count: u32_at(b, 36, C)?,
            tree_type: u32_at(b, 40, C)?,
            snapshot_tree_type: u32_at(b, 44, C)?,
            tree_oid: u64_at(b, 48, C)?,
            snapshot_tree_oid: u64_at(b, 56, C)?,
            most_recent_snap: u64_at(b, 64, C)?,
            pending_revert_min: u64_at(b, 72, C)?,
            pending_revert_max: u64_at(b, 80, C)?,
        })
    }
}

/// `omap_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OmapKey {
    /// Virtual object id.
    pub oid: u64,
    /// Transaction id.
    pub xid: u64,
}

impl OmapKey {
    /// Size on disk.
    pub const SIZE: usize = 16;

    /// Parses an object map key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "omap_key_t";
        Ok(Self {
            oid: u64_at(b, 0, C)?,
            xid: u64_at(b, 8, C)?,
        })
    }
}

/// `omap_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapVal {
    /// Flags (`OMAP_VAL_*`).
    pub flags: u32,
    /// Object size in bytes.
    pub size: u32,
    /// Physical address of the object.
    pub paddr: u64,
}

impl OmapVal {
    /// Size on disk.
    pub const SIZE: usize = 16;

    /// Parses an object map value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "omap_val_t";
        Ok(Self {
            flags: u32_at(b, 0, C)?,
            size: u32_at(b, 4, C)?,
            paddr: u64_at(b, 8, C)?,
        })
    }
}

/// `omap_snapshot_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapSnapshot {
    /// Flags.
    pub flags: u32,
    /// Padding.
    pub pad: u32,
    /// Reserved oid.
    pub oid: u64,
}

impl OmapSnapshot {
    /// Parses an object map snapshot value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "omap_snapshot_t";
        Ok(Self {
            flags: u32_at(b, 0, C)?,
            pad: u32_at(b, 4, C)?,
            oid: u64_at(b, 8, C)?,
        })
    }
}

// ---------------------------------------------------------------------------------------
// B-tree nodes (btree_node_phys_t, btree_info_t, kvloc_t, kvoff_t)
// ---------------------------------------------------------------------------------------

/// Node flag: root node.
pub const BTNODE_ROOT: u16 = 0x0001;
/// Node flag: leaf node.
pub const BTNODE_LEAF: u16 = 0x0002;
/// Node flag: fixed-size keys and values.
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
/// Node flag: hashed (index values carry child hashes).
pub const BTNODE_HASHED: u16 = 0x0008;
/// Node flag: stored without an object header.
pub const BTNODE_NOHEADER: u16 = 0x0010;
/// Node flag: key offsets need to be checked.
pub const BTNODE_CHECK_KOFF_INVAL: u16 = 0x8000;

/// Tree flag: keys are 64-bit integers.
pub const BTREE_UINT64_KEYS: u32 = 0x0001;
/// Tree flag: sequential insert optimisation.
pub const BTREE_SEQUENTIAL_INSERT: u32 = 0x0002;
/// Tree flag: ghost entries allowed.
pub const BTREE_ALLOW_GHOSTS: u32 = 0x0004;
/// Tree flag: ephemeral nodes.
pub const BTREE_EPHEMERAL: u32 = 0x0008;
/// Tree flag: physical nodes.
pub const BTREE_PHYSICAL: u32 = 0x0010;
/// Tree flag: non-persistent.
pub const BTREE_NONPERSISTENT: u32 = 0x0020;
/// Tree flag: keys/values not 8-byte aligned.
pub const BTREE_KV_NONALIGNED: u32 = 0x0040;
/// Tree flag: hashed.
pub const BTREE_HASHED: u32 = 0x0080;
/// Tree flag: nodes without headers.
pub const BTREE_NOHEADER: u32 = 0x0100;

/// Default B-tree node size.
pub const BTREE_NODE_SIZE_DEFAULT: u32 = 4096;
/// Size of `btree_node_phys_t` before `btn_data`.
pub const BTREE_NODE_HEADER_SIZE: usize = 56;
/// Size of `btree_info_t`, stored at the end of root nodes.
pub const BTREE_INFO_SIZE: usize = 40;
/// Marker for an invalid key/value offset (ghost entry).
pub const BTOFF_INVALID: u16 = 0xffff;
/// Size of the hash in hashed index nodes.
pub const BTREE_NODE_HASH_SIZE_MAX: usize = 64;

/// `nloc_t`: offset/length pair within a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NLoc {
    /// Offset.
    pub off: u16,
    /// Length.
    pub len: u16,
}

impl NLoc {
    fn parse(b: &[u8], off: usize, c: &'static str) -> Result<Self> {
        Ok(Self {
            off: u16_at(b, off, c)?,
            len: u16_at(b, off + 2, c)?,
        })
    }
}

/// `kvloc_t`: table-of-contents entry for variable-size keys and values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KvLoc {
    /// Key location (offset from start of key area).
    pub k: NLoc,
    /// Value location (offset back from end of value area).
    pub v: NLoc,
}

impl KvLoc {
    /// Size on disk.
    pub const SIZE: usize = 8;

    /// Parses a `kvloc_t`.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "kvloc_t";
        Ok(Self {
            k: NLoc::parse(b, 0, C)?,
            v: NLoc::parse(b, 4, C)?,
        })
    }
}

/// `kvoff_t`: table-of-contents entry for fixed-size keys and values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KvOff {
    /// Key offset.
    pub k: u16,
    /// Value offset.
    pub v: u16,
}

impl KvOff {
    /// Size on disk.
    pub const SIZE: usize = 4;

    /// Parses a `kvoff_t`.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "kvoff_t";
        Ok(Self {
            k: u16_at(b, 0, C)?,
            v: u16_at(b, 2, C)?,
        })
    }
}

/// Parsed `btree_node_phys_t` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BTreeNodePhys {
    /// Object header.
    pub o: ObjPhys,
    /// Node flags (`BTNODE_*`).
    pub flags: u16,
    /// Level (0 = leaf).
    pub level: u16,
    /// Number of keys.
    pub nkeys: u32,
    /// Table of contents location (relative to `btn_data`).
    pub table_space: NLoc,
    /// Free space location.
    pub free_space: NLoc,
    /// Key free list.
    pub key_free_list: NLoc,
    /// Value free list.
    pub val_free_list: NLoc,
}

impl BTreeNodePhys {
    /// Parses a node header.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "btree_node_phys_t";
        Ok(Self {
            o: ObjPhys::parse(b)?,
            flags: u16_at(b, 32, C)?,
            level: u16_at(b, 34, C)?,
            nkeys: u32_at(b, 36, C)?,
            table_space: NLoc::parse(b, 40, C)?,
            free_space: NLoc::parse(b, 44, C)?,
            key_free_list: NLoc::parse(b, 48, C)?,
            val_free_list: NLoc::parse(b, 52, C)?,
        })
    }

    /// Root node?
    pub fn is_root(&self) -> bool {
        self.flags & BTNODE_ROOT != 0
    }
    /// Leaf node?
    pub fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }
    /// Fixed-size keys and values?
    pub fn is_fixed_kv(&self) -> bool {
        self.flags & BTNODE_FIXED_KV_SIZE != 0
    }
    /// Hashed node?
    pub fn is_hashed(&self) -> bool {
        self.flags & BTNODE_HASHED != 0
    }
}

/// Parsed `btree_info_t` (stored in the last 40 bytes of a root node).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BTreeInfo {
    /// Tree flags (`BTREE_*`).
    pub flags: u32,
    /// Node size in bytes.
    pub node_size: u32,
    /// Key size (0 if variable).
    pub key_size: u32,
    /// Value size (0 if variable).
    pub val_size: u32,
    /// Longest key.
    pub longest_key: u32,
    /// Longest value.
    pub longest_val: u32,
    /// Number of keys in the tree.
    pub key_count: u64,
    /// Number of nodes in the tree.
    pub node_count: u64,
}

impl BTreeInfo {
    /// Parses a `btree_info_t`.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "btree_info_t";
        Ok(Self {
            flags: u32_at(b, 0, C)?,
            node_size: u32_at(b, 4, C)?,
            key_size: u32_at(b, 8, C)?,
            val_size: u32_at(b, 12, C)?,
            longest_key: u32_at(b, 16, C)?,
            longest_val: u32_at(b, 20, C)?,
            key_count: u64_at(b, 24, C)?,
            node_count: u64_at(b, 32, C)?,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Volume superblock (apfs_superblock_t)
// ---------------------------------------------------------------------------------------

/// `'APSB'`.
pub const APFS_MAGIC: u32 = 0x4253_5041;
/// Maximum number of `apfs_modified_by` entries.
pub const APFS_MAX_HIST: usize = 8;
/// Maximum volume name length (bytes).
pub const APFS_VOLNAME_LEN: usize = 256;

/// Volume flag: unencrypted.
pub const APFS_FS_UNENCRYPTED: u64 = 0x1;
/// Volume flag: effaceable.
pub const APFS_FS_RESERVED_2: u64 = 0x2;
/// Volume flag: reserved.
pub const APFS_FS_RESERVED_4: u64 = 0x4;
/// Volume flag: one key for all files.
pub const APFS_FS_ONEKEY: u64 = 0x8;
/// Volume flag: spilled over.
pub const APFS_FS_SPILLEDOVER: u64 = 0x10;
/// Volume flag: run spillover cleaner.
pub const APFS_FS_RUN_SPILLOVER_CLEANER: u64 = 0x20;
/// Volume flag: always check extentref.
pub const APFS_FS_ALWAYS_CHECK_EXTENTREF: u64 = 0x40;
/// Volume flag: previously sealed.
pub const APFS_FS_PREVIOUSLY_SEALED: u64 = 0x80;
/// Volume flag: PFK.
pub const APFS_FS_PFK: u64 = 0x100;
/// Volume flag: unknown.
pub const APFS_FS_UNKNOWN_200: u64 = 0x200;

/// Volume optional feature: defragmentation prerelease.
pub const APFS_FEATURE_DEFRAG_PRERELEASE: u64 = 0x1;
/// Volume optional feature: hard-link map records.
pub const APFS_FEATURE_HARDLINK_MAP_RECORDS: u64 = 0x2;
/// Volume optional feature: defragmentation.
pub const APFS_FEATURE_DEFRAG: u64 = 0x4;
/// Volume optional feature: strict atime.
pub const APFS_FEATURE_STRICTATIME: u64 = 0x8;
/// Volume optional feature: volume-group system inode space.
pub const APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE: u64 = 0x10;

/// Volume incompatible feature: case-insensitive.
pub const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
/// Volume incompatible feature: dataless snapshots.
pub const APFS_INCOMPAT_DATALESS_SNAPS: u64 = 0x2;
/// Volume incompatible feature: encryption rolled.
pub const APFS_INCOMPAT_ENC_ROLLED: u64 = 0x4;
/// Volume incompatible feature: normalization-insensitive.
pub const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
/// Volume incompatible feature: incomplete restore.
pub const APFS_INCOMPAT_INCOMPLETE_RESTORE: u64 = 0x10;
/// Volume incompatible feature: sealed volume.
pub const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;
/// Volume incompatible feature: reserved.
pub const APFS_INCOMPAT_RESERVED_40: u64 = 0x40;

/// Volume roles (`apfs_role`).
pub mod volume_role {
    /// No specific role.
    pub const NONE: u16 = 0x0000;
    /// System volume.
    pub const SYSTEM: u16 = 0x0001;
    /// User home directories.
    pub const USER: u16 = 0x0002;
    /// Recovery.
    pub const RECOVERY: u16 = 0x0004;
    /// Virtual memory.
    pub const VM: u16 = 0x0008;
    /// Preboot.
    pub const PREBOOT: u16 = 0x0010;
    /// Installer.
    pub const INSTALLER: u16 = 0x0020;
    /// Data volume.
    pub const DATA: u16 = 0x0040;
    /// Baseband.
    pub const BASEBAND: u16 = 0x0080;
    /// Update.
    pub const UPDATE: u16 = 0x00c0;
    /// xART.
    pub const XART: u16 = 0x0100;
    /// Hardware.
    pub const HARDWARE: u16 = 0x0140;
    /// Backup.
    pub const BACKUP: u16 = 0x0180;
    /// Enterprise.
    pub const ENTERPRISE: u16 = 0x01c0;
    /// Prelogin.
    pub const PRELOGIN: u16 = 0x0240;
}

/// `wrapped_meta_crypto_state_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WrappedMetaCryptoState {
    /// Major version.
    pub major_version: u16,
    /// Minor version.
    pub minor_version: u16,
    /// Protection flags.
    pub cpflags: u32,
    /// Protection class.
    pub persistent_class: u32,
    /// OS version that created the key.
    pub key_os_version: u32,
    /// Key revision.
    pub key_revision: u16,
}

impl WrappedMetaCryptoState {
    /// Size on disk.
    pub const SIZE: usize = 20;

    fn parse(b: &[u8], off: usize, c: &'static str) -> Result<Self> {
        Ok(Self {
            major_version: u16_at(b, off, c)?,
            minor_version: u16_at(b, off + 2, c)?,
            cpflags: u32_at(b, off + 4, c)?,
            persistent_class: u32_at(b, off + 8, c)?,
            key_os_version: u32_at(b, off + 12, c)?,
            key_revision: u16_at(b, off + 16, c)?,
        })
    }
}

/// `apfs_modified_by_t`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApfsModifiedBy {
    /// Software identifier.
    pub id: String,
    /// Timestamp (ns since 1970).
    pub timestamp: u64,
    /// Last transaction id.
    pub last_xid: u64,
}

impl ApfsModifiedBy {
    /// Size on disk.
    pub const SIZE: usize = 48;

    fn parse(b: &[u8], off: usize, c: &'static str) -> Result<Self> {
        Ok(Self {
            id: c_string(slice(b, off, 32, c)?),
            timestamp: u64_at(b, off + 32, c)?,
            last_xid: u64_at(b, off + 40, c)?,
        })
    }
}

/// Parsed `apfs_superblock_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsSuperblock {
    /// Object header.
    pub o: ObjPhys,
    /// Magic (`APFS_MAGIC`).
    pub magic: u32,
    /// Index of this volume in the container's `nx_fs_oid` array.
    pub fs_index: u32,
    /// Optional features.
    pub features: u64,
    /// Read-only compatible features.
    pub readonly_compatible_features: u64,
    /// Incompatible features.
    pub incompatible_features: u64,
    /// Last unmount time.
    pub unmount_time: u64,
    /// Reserved block count.
    pub fs_reserve_block_count: u64,
    /// Quota block count.
    pub fs_quota_block_count: u64,
    /// Allocated block count.
    pub fs_alloc_count: u64,
    /// Metadata crypto state.
    pub meta_crypto: WrappedMetaCryptoState,
    /// Root file-system tree type.
    pub root_tree_type: u32,
    /// Extent-reference tree type.
    pub extentref_tree_type: u32,
    /// Snapshot metadata tree type.
    pub snap_meta_tree_type: u32,
    /// Physical oid of the volume object map.
    pub omap_oid: u64,
    /// Virtual oid of the file-system tree root.
    pub root_tree_oid: u64,
    /// Physical oid of the extent-reference tree.
    pub extentref_tree_oid: u64,
    /// Physical oid of the snapshot metadata tree.
    pub snap_meta_tree_oid: u64,
    /// Revert-to xid.
    pub revert_to_xid: u64,
    /// Revert-to superblock oid.
    pub revert_to_sblock_oid: u64,
    /// Next file-system object id.
    pub next_obj_id: u64,
    /// Number of regular files.
    pub num_files: u64,
    /// Number of directories.
    pub num_directories: u64,
    /// Number of symlinks.
    pub num_symlinks: u64,
    /// Number of other objects.
    pub num_other_fsobjects: u64,
    /// Number of snapshots.
    pub num_snapshots: u64,
    /// Total blocks allocated.
    pub total_blocks_alloced: u64,
    /// Total blocks freed.
    pub total_blocks_freed: u64,
    /// Volume UUID.
    pub vol_uuid: [u8; 16],
    /// Last modification time.
    pub last_mod_time: u64,
    /// Volume flags.
    pub fs_flags: u64,
    /// Software that formatted the volume.
    pub formatted_by: ApfsModifiedBy,
    /// Software that modified the volume, newest first.
    pub modified_by: Vec<ApfsModifiedBy>,
    /// Volume name.
    pub volname: String,
    /// Next document id.
    pub next_doc_id: u32,
    /// Volume role.
    pub role: u16,
    /// Root-to xid.
    pub root_to_xid: u64,
    /// Encryption-rolling state oid.
    pub er_state_oid: u64,
    /// Clone-info id epoch.
    pub cloneinfo_id_epoch: u64,
    /// Clone-info xid.
    pub cloneinfo_xid: u64,
    /// Snapshot metadata extension oid.
    pub snap_meta_ext_oid: u64,
    /// Volume group id.
    pub volume_group_id: [u8; 16],
    /// Integrity metadata oid (sealed volumes).
    pub integrity_meta_oid: u64,
    /// File-extent tree oid (sealed volumes).
    pub fext_tree_oid: u64,
    /// File-extent tree type.
    pub fext_tree_type: u32,
}

impl ApfsSuperblock {
    /// Minimum number of bytes needed to parse the structure.
    pub const SIZE: usize = 1056;

    /// Parses and validates the magic of a volume superblock.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "apfs_superblock_t";
        let o = ObjPhys::parse(b)?;
        let magic = u32_at(b, 32, C)?;
        if magic != APFS_MAGIC {
            return Err(Error::BadMagic {
                context: C,
                expected: APFS_MAGIC,
                found: magic,
            });
        }
        let mut modified_by = Vec::with_capacity(APFS_MAX_HIST);
        for i in 0..APFS_MAX_HIST {
            modified_by.push(ApfsModifiedBy::parse(b, 320 + i * ApfsModifiedBy::SIZE, C)?);
        }
        Ok(Self {
            o,
            magic,
            fs_index: u32_at(b, 36, C)?,
            features: u64_at(b, 40, C)?,
            readonly_compatible_features: u64_at(b, 48, C)?,
            incompatible_features: u64_at(b, 56, C)?,
            unmount_time: u64_at(b, 64, C)?,
            fs_reserve_block_count: u64_at(b, 72, C)?,
            fs_quota_block_count: u64_at(b, 80, C)?,
            fs_alloc_count: u64_at(b, 88, C)?,
            meta_crypto: WrappedMetaCryptoState::parse(b, 96, C)?,
            root_tree_type: u32_at(b, 116, C)?,
            extentref_tree_type: u32_at(b, 120, C)?,
            snap_meta_tree_type: u32_at(b, 124, C)?,
            omap_oid: u64_at(b, 128, C)?,
            root_tree_oid: u64_at(b, 136, C)?,
            extentref_tree_oid: u64_at(b, 144, C)?,
            snap_meta_tree_oid: u64_at(b, 152, C)?,
            revert_to_xid: u64_at(b, 160, C)?,
            revert_to_sblock_oid: u64_at(b, 168, C)?,
            next_obj_id: u64_at(b, 176, C)?,
            num_files: u64_at(b, 184, C)?,
            num_directories: u64_at(b, 192, C)?,
            num_symlinks: u64_at(b, 200, C)?,
            num_other_fsobjects: u64_at(b, 208, C)?,
            num_snapshots: u64_at(b, 216, C)?,
            total_blocks_alloced: u64_at(b, 224, C)?,
            total_blocks_freed: u64_at(b, 232, C)?,
            vol_uuid: array(b, 240, C)?,
            last_mod_time: u64_at(b, 256, C)?,
            fs_flags: u64_at(b, 264, C)?,
            formatted_by: ApfsModifiedBy::parse(b, 272, C)?,
            modified_by,
            volname: c_string(slice(b, 704, APFS_VOLNAME_LEN, C)?),
            next_doc_id: u32_at(b, 960, C)?,
            role: u16_at(b, 964, C)?,
            root_to_xid: u64_at(b, 968, C)?,
            er_state_oid: u64_at(b, 976, C)?,
            cloneinfo_id_epoch: u64_at(b, 984, C)?,
            cloneinfo_xid: u64_at(b, 992, C)?,
            snap_meta_ext_oid: u64_at(b, 1000, C)?,
            volume_group_id: array(b, 1008, C)?,
            integrity_meta_oid: u64_at(b, 1024, C)?,
            fext_tree_oid: u64_at(b, 1032, C)?,
            fext_tree_type: u32_at(b, 1040, C)?,
        })
    }

    /// `true` if file names are compared case-insensitively.
    pub fn is_case_insensitive(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_CASE_INSENSITIVE != 0
    }

    /// `true` if file names are compared normalization-insensitively.
    pub fn is_normalization_insensitive(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE != 0
    }

    /// `true` if directory records use `j_drec_hashed_key_t` keys.
    pub fn uses_hashed_drec_keys(&self) -> bool {
        self.is_case_insensitive() || self.is_normalization_insensitive()
    }

    /// `true` if the volume is encrypted (software or hardware).
    pub fn is_encrypted(&self) -> bool {
        self.fs_flags & APFS_FS_UNENCRYPTED == 0
    }

    /// `true` for sealed (signed system) volumes.
    pub fn is_sealed(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0
    }
}

// ---------------------------------------------------------------------------------------
// Space manager (spaceman_phys_t, chunk_info_block_t, cib_addr_block_t)
// ---------------------------------------------------------------------------------------

/// Index of the main device in `sm_dev`.
pub const SD_MAIN: usize = 0;
/// Index of the tier-2 (fusion) device in `sm_dev`.
pub const SD_TIER2: usize = 1;
/// Number of devices in `sm_dev`.
pub const SD_COUNT: usize = 2;
/// Number of free queues.
pub const SFQ_COUNT: usize = 3;

/// `spaceman_device_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpacemanDevice {
    /// Blocks on the device.
    pub block_count: u64,
    /// Chunks on the device.
    pub chunk_count: u64,
    /// Chunk-info blocks.
    pub cib_count: u32,
    /// Chunk-info address blocks (0 if the address list points directly at CIBs).
    pub cab_count: u32,
    /// Free blocks.
    pub free_count: u64,
    /// Offset (from the start of the space manager object) of the CIB/CAB address array.
    pub addr_offset: u32,
}

impl SpacemanDevice {
    /// Size on disk.
    pub const SIZE: usize = 48;

    fn parse(b: &[u8], off: usize, c: &'static str) -> Result<Self> {
        Ok(Self {
            block_count: u64_at(b, off, c)?,
            chunk_count: u64_at(b, off + 8, c)?,
            cib_count: u32_at(b, off + 16, c)?,
            cab_count: u32_at(b, off + 20, c)?,
            free_count: u64_at(b, off + 24, c)?,
            addr_offset: u32_at(b, off + 32, c)?,
        })
    }
}

/// `spaceman_free_queue_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpacemanFreeQueue {
    /// Entries in the queue.
    pub count: u64,
    /// Free-queue B-tree.
    pub tree_oid: u64,
    /// Oldest xid in the queue.
    pub oldest_xid: u64,
    /// Node limit.
    pub tree_node_limit: u16,
}

/// Parsed `spaceman_phys_t` (the fields needed to locate allocation bitmaps).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpacemanPhys {
    /// Object header.
    pub o: ObjPhys,
    /// Block size.
    pub block_size: u32,
    /// Blocks per chunk (one bitmap block covers one chunk).
    pub blocks_per_chunk: u32,
    /// Chunks described by one chunk-info block.
    pub chunks_per_cib: u32,
    /// CIBs addressed by one CIB address block.
    pub cibs_per_cab: u32,
    /// Main and tier-2 devices.
    pub dev: [SpacemanDevice; SD_COUNT],
    /// Flags.
    pub flags: u32,
    /// Internal-pool bitmap transaction multiplier.
    pub ip_bm_tx_multiplier: u32,
    /// Internal-pool block count.
    pub ip_block_count: u64,
    /// Internal-pool bitmap size in blocks.
    pub ip_bm_size_in_blocks: u32,
    /// Internal-pool bitmap block count.
    pub ip_bm_block_count: u32,
    /// Internal-pool bitmap base address.
    pub ip_bm_base: u64,
    /// Internal-pool base address.
    pub ip_base: u64,
    /// Reserved block count.
    pub fs_reserve_block_count: u64,
    /// Reserved allocation count.
    pub fs_reserve_alloc_count: u64,
    /// Free queues.
    pub fq: [SpacemanFreeQueue; SFQ_COUNT],
}

impl SpacemanPhys {
    /// Parses a space manager object.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "spaceman_phys_t";
        let o = ObjPhys::parse(b)?;
        let mut fq = [SpacemanFreeQueue::default(); SFQ_COUNT];
        for (i, q) in fq.iter_mut().enumerate() {
            let off = 200 + i * 40;
            *q = SpacemanFreeQueue {
                count: u64_at(b, off, C)?,
                tree_oid: u64_at(b, off + 8, C)?,
                oldest_xid: u64_at(b, off + 16, C)?,
                tree_node_limit: u16_at(b, off + 24, C)?,
            };
        }
        Ok(Self {
            o,
            block_size: u32_at(b, 32, C)?,
            blocks_per_chunk: u32_at(b, 36, C)?,
            chunks_per_cib: u32_at(b, 40, C)?,
            cibs_per_cab: u32_at(b, 44, C)?,
            dev: [
                SpacemanDevice::parse(b, 48, C)?,
                SpacemanDevice::parse(b, 48 + SpacemanDevice::SIZE, C)?,
            ],
            flags: u32_at(b, 144, C)?,
            ip_bm_tx_multiplier: u32_at(b, 148, C)?,
            ip_block_count: u64_at(b, 152, C)?,
            ip_bm_size_in_blocks: u32_at(b, 160, C)?,
            ip_bm_block_count: u32_at(b, 164, C)?,
            ip_bm_base: u64_at(b, 168, C)?,
            ip_base: u64_at(b, 176, C)?,
            fs_reserve_block_count: u64_at(b, 184, C)?,
            fs_reserve_alloc_count: u64_at(b, 192, C)?,
            fq,
        })
    }
}

/// `chunk_info_t`: allocation state of one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfo {
    /// Transaction that last modified the chunk.
    pub xid: u64,
    /// First block of the chunk.
    pub addr: u64,
    /// Blocks in the chunk.
    pub block_count: u32,
    /// Free blocks in the chunk.
    pub free_count: u32,
    /// Bitmap block (0 = chunk entirely free).
    pub bitmap_addr: u64,
}

impl ChunkInfo {
    /// Size on disk.
    pub const SIZE: usize = 32;
}

/// `chunk_info_block_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkInfoBlock {
    /// Object header.
    pub o: ObjPhys,
    /// Index of this CIB.
    pub index: u32,
    /// Chunk infos.
    pub chunks: Vec<ChunkInfo>,
}

impl ChunkInfoBlock {
    /// Parses a chunk-info block.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "chunk_info_block_t";
        let o = ObjPhys::parse(b)?;
        let count = u32_at(b, 36, C)? as usize;
        if count > b.len().saturating_sub(40) / ChunkInfo::SIZE {
            return Err(Error::corrupt(format!(
                "chunk info block claims {count} entries"
            )));
        }
        let mut chunks = Vec::with_capacity(count);
        for i in 0..count {
            let off = 40 + i * ChunkInfo::SIZE;
            chunks.push(ChunkInfo {
                xid: u64_at(b, off, C)?,
                addr: u64_at(b, off + 8, C)?,
                block_count: u32_at(b, off + 16, C)?,
                free_count: u32_at(b, off + 20, C)?,
                bitmap_addr: u64_at(b, off + 24, C)?,
            });
        }
        Ok(Self {
            o,
            index: u32_at(b, 32, C)?,
            chunks,
        })
    }
}

/// `cib_addr_block_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CibAddrBlock {
    /// Object header.
    pub o: ObjPhys,
    /// Index of this CAB.
    pub index: u32,
    /// Addresses of chunk-info blocks.
    pub cib_addrs: Vec<u64>,
}

impl CibAddrBlock {
    /// Parses a CIB address block.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "cib_addr_block_t";
        let o = ObjPhys::parse(b)?;
        let count = u32_at(b, 36, C)? as usize;
        if count > b.len().saturating_sub(40) / 8 {
            return Err(Error::corrupt(format!(
                "CIB address block claims {count} entries"
            )));
        }
        let mut cib_addrs = Vec::with_capacity(count);
        for i in 0..count {
            cib_addrs.push(u64_at(b, 40 + i * 8, C)?);
        }
        Ok(Self {
            o,
            index: u32_at(b, 32, C)?,
            cib_addrs,
        })
    }
}

// ---------------------------------------------------------------------------------------
// File-system records (j_key_t and friends)
// ---------------------------------------------------------------------------------------

/// Mask of the object id in `obj_id_and_type`.
pub const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;
/// Mask of the record type in `obj_id_and_type`.
pub const OBJ_TYPE_MASK: u64 = 0xf000_0000_0000_0000;
/// Shift of the record type in `obj_id_and_type`.
pub const OBJ_TYPE_SHIFT: u32 = 60;

/// File-system record types (`j_obj_types`).
pub mod j_type {
    /// Any type (search wildcard).
    pub const ANY: u8 = 0;
    /// Snapshot metadata.
    pub const SNAP_METADATA: u8 = 1;
    /// Physical extent (extent-reference tree).
    pub const EXTENT: u8 = 2;
    /// Inode.
    pub const INODE: u8 = 3;
    /// Extended attribute.
    pub const XATTR: u8 = 4;
    /// Sibling (hard) link.
    pub const SIBLING_LINK: u8 = 5;
    /// Data stream id.
    pub const DSTREAM_ID: u8 = 6;
    /// Crypto state.
    pub const CRYPTO_STATE: u8 = 7;
    /// File extent.
    pub const FILE_EXTENT: u8 = 8;
    /// Directory record.
    pub const DIR_REC: u8 = 9;
    /// Directory statistics.
    pub const DIR_STATS: u8 = 10;
    /// Snapshot name.
    pub const SNAP_NAME: u8 = 11;
    /// Sibling map.
    pub const SIBLING_MAP: u8 = 12;
    /// File info.
    pub const FILE_INFO: u8 = 13;
    /// Invalid.
    pub const INVALID: u8 = 15;
}

/// Special inode numbers.
pub mod ino {
    /// Invalid.
    pub const INVALID_INO_NUM: u64 = 0;
    /// Parent of the root directory.
    pub const ROOT_DIR_PARENT: u64 = 1;
    /// Root directory.
    pub const ROOT_DIR_INO_NUM: u64 = 2;
    /// Private directory.
    pub const PRIV_DIR_INO_NUM: u64 = 3;
    /// Snapshot directory.
    pub const SNAP_DIR_INO_NUM: u64 = 6;
    /// Purgeable directory.
    pub const PURGEABLE_DIR_INO_NUM: u64 = 7;
    /// First user inode number.
    pub const MIN_USER_INO_NUM: u64 = 16;
}

/// `j_key_t` header shared by every file-system record key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JKey {
    /// Object id (60 bits).
    pub obj_id: u64,
    /// Record type (4 bits, `j_type::*`).
    pub kind: u8,
}

impl JKey {
    /// Size on disk.
    pub const SIZE: usize = 8;

    /// Parses the key header.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let raw = u64_at(b, 0, "j_key_t")?;
        Ok(Self::from_raw(raw))
    }

    /// Splits a raw `obj_id_and_type` value.
    pub fn from_raw(raw: u64) -> Self {
        Self {
            obj_id: raw & OBJ_ID_MASK,
            kind: ((raw & OBJ_TYPE_MASK) >> OBJ_TYPE_SHIFT) as u8,
        }
    }

    /// Packs into `obj_id_and_type`.
    pub fn to_raw(&self) -> u64 {
        (self.obj_id & OBJ_ID_MASK) | (u64::from(self.kind & 0xf) << OBJ_TYPE_SHIFT)
    }
}

/// Extended-field types for inodes (`INO_EXT_TYPE_*`).
pub mod ino_ext {
    /// Snapshot xid.
    pub const SNAP_XID: u8 = 1;
    /// Delta tree oid.
    pub const DELTA_TREE_OID: u8 = 2;
    /// Document id.
    pub const DOCUMENT_ID: u8 = 3;
    /// File name.
    pub const NAME: u8 = 4;
    /// Previous file size.
    pub const PREV_FSIZE: u8 = 5;
    /// Reserved.
    pub const RESERVED_6: u8 = 6;
    /// Finder info.
    pub const FINDER_INFO: u8 = 7;
    /// Data stream.
    pub const DSTREAM: u8 = 8;
    /// Reserved.
    pub const RESERVED_9: u8 = 9;
    /// Directory statistics key.
    pub const DIR_STATS_KEY: u8 = 10;
    /// File-system UUID.
    pub const FS_UUID: u8 = 11;
    /// Reserved.
    pub const RESERVED_12: u8 = 12;
    /// Sparse byte count.
    pub const SPARSE_BYTES: u8 = 13;
    /// Device number.
    pub const RDEV: u8 = 14;
    /// Purgeable flags.
    pub const PURGEABLE_FLAGS: u8 = 15;
    /// Original sync-root id.
    pub const ORIG_SYNC_ROOT_ID: u8 = 16;
}

/// Directory-entry extended field: sibling id.
pub const DREC_EXT_TYPE_SIBLING_ID: u8 = 1;

/// One extended field (`x_field_t` plus its data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XField {
    /// Type (`INO_EXT_TYPE_*` or `DREC_EXT_TYPE_*`).
    pub x_type: u8,
    /// Flags (`XF_*`).
    pub x_flags: u8,
    /// Field data (unpadded).
    pub data: Vec<u8>,
}

/// Parses an `xf_blob_t` (extended-field blob) as used by inodes and directory records.
pub fn parse_xfields(b: &[u8]) -> Result<Vec<XField>> {
    const C: &str = "xf_blob_t";
    if b.is_empty() {
        return Ok(Vec::new());
    }
    let num = u16_at(b, 0, C)? as usize;
    let _used = u16_at(b, 2, C)?;
    let headers_end = 4 + num * 4;
    if headers_end > b.len() {
        return Err(Error::corrupt(format!(
            "xfield blob declares {num} fields but holds {} bytes",
            b.len()
        )));
    }
    let mut out = Vec::with_capacity(num);
    let mut data_off = headers_end;
    for i in 0..num {
        let h = 4 + i * 4;
        let x_type = u8_at(b, h, C)?;
        let x_flags = u8_at(b, h + 1, C)?;
        let size = u16_at(b, h + 2, C)? as usize;
        let data = slice(b, data_off, size, C)?.to_vec();
        out.push(XField {
            x_type,
            x_flags,
            data,
        });
        // Each value occupies its size rounded up to a multiple of 8 bytes.
        data_off = data_off.saturating_add(crate::util::align8(size).unwrap_or(usize::MAX));
    }
    Ok(out)
}

fn find_xfield(fields: &[XField], t: u8) -> Option<&XField> {
    fields.iter().find(|f| f.x_type == t)
}

/// `j_dstream_t`: data stream size information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dstream {
    /// Logical size in bytes.
    pub size: u64,
    /// Allocated size in bytes.
    pub alloced_size: u64,
    /// Default crypto id.
    pub default_crypto_id: u64,
    /// Total bytes written.
    pub total_bytes_written: u64,
    /// Total bytes read.
    pub total_bytes_read: u64,
}

impl Dstream {
    /// Size on disk.
    pub const SIZE: usize = 40;

    /// Parses a `j_dstream_t`.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_dstream_t";
        Ok(Self {
            size: u64_at(b, 0, C)?,
            alloced_size: u64_at(b, 8, C)?,
            default_crypto_id: u64_at(b, 16, C)?,
            total_bytes_written: u64_at(b, 24, C)?,
            total_bytes_read: u64_at(b, 32, C)?,
        })
    }
}

/// File mode type mask.
pub const S_IFMT: u16 = 0o170000;
/// FIFO.
pub const S_IFIFO: u16 = 0o010000;
/// Character device.
pub const S_IFCHR: u16 = 0o020000;
/// Directory.
pub const S_IFDIR: u16 = 0o040000;
/// Block device.
pub const S_IFBLK: u16 = 0o060000;
/// Regular file.
pub const S_IFREG: u16 = 0o100000;
/// Symbolic link.
pub const S_IFLNK: u16 = 0o120000;
/// Socket.
pub const S_IFSOCK: u16 = 0o140000;
/// Whiteout.
pub const S_IFWHT: u16 = 0o160000;

/// BSD flag: file is transparently compressed (decmpfs).
pub const UF_COMPRESSED: u32 = 0x20;

/// Inode internal flags (`INODE_*`).
pub mod inode_flags {
    /// APFS-private inode.
    pub const IS_APFS_PRIVATE: u64 = 0x0000_0001;
    /// Maintain directory statistics.
    pub const MAINTAIN_DIR_STATS: u64 = 0x0000_0002;
    /// Directory statistics origin.
    pub const DIR_STATS_ORIGIN: u64 = 0x0000_0004;
    /// Explicit protection class.
    pub const PROT_CLASS_EXPLICIT: u64 = 0x0000_0008;
    /// Was cloned.
    pub const WAS_CLONED: u64 = 0x0000_0010;
    /// Has security xattr.
    pub const HAS_SECURITY_EA: u64 = 0x0000_0040;
    /// Being truncated.
    pub const BEING_TRUNCATED: u64 = 0x0000_0080;
    /// Has Finder info.
    pub const HAS_FINDER_INFO: u64 = 0x0000_0100;
    /// Sparse.
    pub const IS_SPARSE: u64 = 0x0000_0200;
    /// Was ever cloned.
    pub const WAS_EVER_CLONED: u64 = 0x0000_0400;
    /// Active file trimmed.
    pub const ACTIVE_FILE_TRIMMED: u64 = 0x0000_0800;
    /// Pinned to main tier.
    pub const PINNED_TO_MAIN: u64 = 0x0000_1000;
    /// Pinned to tier 2.
    pub const PINNED_TO_TIER2: u64 = 0x0000_2000;
    /// Has a resource fork.
    pub const HAS_RSRC_FORK: u64 = 0x0000_4000;
    /// Has no resource fork.
    pub const NO_RSRC_FORK: u64 = 0x0000_8000;
    /// Allocation spilled over.
    pub const ALLOCATION_SPILLEDOVER: u64 = 0x0001_0000;
    /// Fast promote.
    pub const FAST_PROMOTE: u64 = 0x0002_0000;
    /// Has uncompressed size.
    pub const HAS_UNCOMPRESSED_SIZE: u64 = 0x0004_0000;
    /// Purgeable.
    pub const IS_PURGEABLE: u64 = 0x0008_0000;
    /// Wants to be purgeable.
    pub const WANTS_TO_BE_PURGEABLE: u64 = 0x0010_0000;
    /// Sync root.
    pub const IS_SYNC_ROOT: u64 = 0x0020_0000;
    /// Snapshot COW exemption.
    pub const SNAPSHOT_COW_EXEMPTION: u64 = 0x0040_0000;
}

/// `j_inode_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InodeKey {
    /// Key header (`obj_id` = inode number).
    pub hdr: JKey,
}

impl InodeKey {
    /// Parses an inode key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            hdr: JKey::parse(b)?,
        })
    }
}

/// `j_inode_val_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InodeVal {
    /// Parent directory id.
    pub parent_id: u64,
    /// Id of the data stream (used as the key of file extents).
    pub private_id: u64,
    /// Creation time (ns since 1970).
    pub create_time: u64,
    /// Content modification time.
    pub mod_time: u64,
    /// Attribute change time.
    pub change_time: u64,
    /// Access time.
    pub access_time: u64,
    /// Internal flags (`INODE_*`).
    pub internal_flags: u64,
    /// Number of children (directories) or hard links (files).
    pub nchildren_or_nlink: i32,
    /// Default protection class.
    pub default_protection_class: u32,
    /// Write generation counter.
    pub write_generation_counter: u32,
    /// BSD flags.
    pub bsd_flags: u32,
    /// Owner uid.
    pub owner: u32,
    /// Group gid.
    pub group: u32,
    /// Mode bits.
    pub mode: u16,
    /// Uncompressed size (when `INODE_HAS_UNCOMPRESSED_SIZE`).
    pub uncompressed_size: u64,
    /// Extended fields.
    pub xfields: Vec<XField>,
}

impl InodeVal {
    /// Minimum size of the fixed part.
    pub const MIN_SIZE: usize = 84;
    /// Offset of the extended fields.
    pub const XFIELDS_OFFSET: usize = 92;

    /// Parses an inode value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_inode_val_t";
        let uncompressed_size = if b.len() >= Self::XFIELDS_OFFSET {
            u64_at(b, 84, C)?
        } else {
            0
        };
        let xfields = match b.get(Self::XFIELDS_OFFSET..) {
            Some(x) if !x.is_empty() => parse_xfields(x)?,
            _ => Vec::new(),
        };
        Ok(Self {
            parent_id: u64_at(b, 0, C)?,
            private_id: u64_at(b, 8, C)?,
            create_time: u64_at(b, 16, C)?,
            mod_time: u64_at(b, 24, C)?,
            change_time: u64_at(b, 32, C)?,
            access_time: u64_at(b, 40, C)?,
            internal_flags: u64_at(b, 48, C)?,
            nchildren_or_nlink: i32_at(b, 56, C)?,
            default_protection_class: u32_at(b, 60, C)?,
            write_generation_counter: u32_at(b, 64, C)?,
            bsd_flags: u32_at(b, 68, C)?,
            owner: u32_at(b, 72, C)?,
            group: u32_at(b, 76, C)?,
            mode: u16_at(b, 80, C)?,
            uncompressed_size,
            xfields,
        })
    }

    /// File name stored in the `INO_EXT_TYPE_NAME` field.
    pub fn name(&self) -> Option<String> {
        find_xfield(&self.xfields, ino_ext::NAME).map(|f| c_string(&f.data))
    }

    /// Data stream (`INO_EXT_TYPE_DSTREAM`).
    pub fn dstream(&self) -> Option<Dstream> {
        find_xfield(&self.xfields, ino_ext::DSTREAM).and_then(|f| Dstream::parse(&f.data).ok())
    }

    /// Device number (`INO_EXT_TYPE_RDEV`).
    pub fn rdev(&self) -> Option<u32> {
        find_xfield(&self.xfields, ino_ext::RDEV).and_then(|f| u32_at(&f.data, 0, "rdev").ok())
    }

    /// Document id (`INO_EXT_TYPE_DOCUMENT_ID`).
    pub fn document_id(&self) -> Option<u32> {
        find_xfield(&self.xfields, ino_ext::DOCUMENT_ID)
            .and_then(|f| u32_at(&f.data, 0, "document id").ok())
    }

    /// Sparse byte count (`INO_EXT_TYPE_SPARSE_BYTES`).
    pub fn sparse_bytes(&self) -> Option<u64> {
        find_xfield(&self.xfields, ino_ext::SPARSE_BYTES)
            .and_then(|f| u64_at(&f.data, 0, "sparse bytes").ok())
    }

    /// Snapshot xid (`INO_EXT_TYPE_SNAP_XID`).
    pub fn snap_xid(&self) -> Option<u64> {
        find_xfield(&self.xfields, ino_ext::SNAP_XID)
            .and_then(|f| u64_at(&f.data, 0, "snap xid").ok())
    }

    /// Previous file size (`INO_EXT_TYPE_PREV_FSIZE`).
    pub fn prev_fsize(&self) -> Option<u64> {
        find_xfield(&self.xfields, ino_ext::PREV_FSIZE)
            .and_then(|f| u64_at(&f.data, 0, "prev fsize").ok())
    }

    /// Finder info (`INO_EXT_TYPE_FINDER_INFO`).
    pub fn finder_info(&self) -> Option<&[u8]> {
        find_xfield(&self.xfields, ino_ext::FINDER_INFO).map(|f| f.data.as_slice())
    }

    /// Purgeable flags (`INO_EXT_TYPE_PURGEABLE_FLAGS`).
    pub fn purgeable_flags(&self) -> Option<u64> {
        find_xfield(&self.xfields, ino_ext::PURGEABLE_FLAGS)
            .and_then(|f| u64_at(&f.data, 0, "purgeable flags").ok())
    }

    /// File type bits of `mode`.
    pub fn file_type(&self) -> u16 {
        self.mode & S_IFMT
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.file_type() == S_IFDIR
    }

    /// Regular file?
    pub fn is_regular(&self) -> bool {
        self.file_type() == S_IFREG
    }

    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.file_type() == S_IFLNK
    }

    /// Transparently compressed (decmpfs)?
    pub fn is_compressed(&self) -> bool {
        self.bsd_flags & UF_COMPRESSED != 0
    }

    /// Size of the data stream in bytes (0 for compressed files, whose data lives in
    /// extended attributes; see [`logical_size`](Self::logical_size)).
    pub fn size(&self) -> u64 {
        self.dstream().map(|d| d.size).unwrap_or(0)
    }

    /// Size as seen by applications: the uncompressed size for transparently compressed
    /// files that record it, otherwise the data stream size.
    pub fn logical_size(&self) -> u64 {
        if self.is_compressed() && self.internal_flags & inode_flags::HAS_UNCOMPRESSED_SIZE != 0 {
            self.uncompressed_size
        } else {
            self.size()
        }
    }
}

/// Mask of the name length in `name_len_and_hash`.
pub const J_DREC_LEN_MASK: u32 = 0x0000_03ff;
/// Mask of the hash in `name_len_and_hash`.
pub const J_DREC_HASH_MASK: u32 = 0xffff_fc00;
/// Shift of the hash in `name_len_and_hash`.
pub const J_DREC_HASH_SHIFT: u32 = 10;

/// `j_drec_key_t`: directory entry key without a name hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrecKey {
    /// Key header (`obj_id` = parent directory).
    pub hdr: JKey,
    /// Entry name.
    pub name: String,
}

impl DrecKey {
    /// Parses a non-hashed directory entry key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_drec_key_t";
        let hdr = JKey::parse(b)?;
        let len = u16_at(b, 8, C)? as usize;
        Ok(Self {
            hdr,
            name: c_string(slice(b, 10, len, C)?),
        })
    }
}

/// `j_drec_hashed_key_t`: directory entry key with a 22-bit name hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrecHashedKey {
    /// Key header (`obj_id` = parent directory).
    pub hdr: JKey,
    /// Name length including the terminating NUL.
    pub name_len: u16,
    /// 22-bit name hash.
    pub hash: u32,
    /// Entry name.
    pub name: String,
}

impl DrecHashedKey {
    /// Parses a hashed directory entry key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_drec_hashed_key_t";
        let hdr = JKey::parse(b)?;
        let lh = u32_at(b, 8, C)?;
        let name_len = (lh & J_DREC_LEN_MASK) as u16;
        let hash = (lh & J_DREC_HASH_MASK) >> J_DREC_HASH_SHIFT;
        Ok(Self {
            hdr,
            name_len,
            hash,
            name: c_string(slice(b, 12, name_len as usize, C)?),
        })
    }
}

/// Either form of directory entry key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyDrecKey {
    /// `j_drec_key_t`.
    Plain(DrecKey),
    /// `j_drec_hashed_key_t`.
    Hashed(DrecHashedKey),
}

impl AnyDrecKey {
    /// Parses a key, using `hashed` to choose the layout. When `hashed` is `None` the
    /// layout is inferred from the bytes.
    pub fn parse(b: &[u8], hashed: Option<bool>) -> Result<Self> {
        match hashed {
            Some(true) => Ok(Self::Hashed(DrecHashedKey::parse(b)?)),
            Some(false) => Ok(Self::Plain(DrecKey::parse(b)?)),
            None => {
                // Hashed keys: 12-byte header, name_len (low 10 bits) == bytes remaining.
                let lh = u32_at(b, 8, "j_drec key")?;
                let hashed_len = (lh & J_DREC_LEN_MASK) as usize;
                if hashed_len > 0 && 12 + hashed_len == b.len() {
                    Ok(Self::Hashed(DrecHashedKey::parse(b)?))
                } else {
                    Ok(Self::Plain(DrecKey::parse(b)?))
                }
            }
        }
    }

    /// Parent directory id.
    pub fn parent_id(&self) -> u64 {
        match self {
            Self::Plain(k) => k.hdr.obj_id,
            Self::Hashed(k) => k.hdr.obj_id,
        }
    }

    /// Entry name.
    pub fn name(&self) -> &str {
        match self {
            Self::Plain(k) => &k.name,
            Self::Hashed(k) => &k.name,
        }
    }

    /// Name hash, if the key is hashed.
    pub fn hash(&self) -> Option<u32> {
        match self {
            Self::Plain(_) => None,
            Self::Hashed(k) => Some(k.hash),
        }
    }
}

/// Directory entry type mask in `flags`.
pub const DREC_TYPE_MASK: u16 = 0x000f;
/// Unknown entry type.
pub const DT_UNKNOWN: u16 = 0;
/// FIFO.
pub const DT_FIFO: u16 = 1;
/// Character device.
pub const DT_CHR: u16 = 2;
/// Directory.
pub const DT_DIR: u16 = 4;
/// Block device.
pub const DT_BLK: u16 = 6;
/// Regular file.
pub const DT_REG: u16 = 8;
/// Symbolic link.
pub const DT_LNK: u16 = 10;
/// Socket.
pub const DT_SOCK: u16 = 12;
/// Whiteout.
pub const DT_WHT: u16 = 14;

/// `j_drec_val_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrecVal {
    /// Inode number the entry refers to.
    pub file_id: u64,
    /// Time the entry was added to the directory.
    pub date_added: u64,
    /// Flags (low four bits: `DT_*` type).
    pub flags: u16,
    /// Extended fields.
    pub xfields: Vec<XField>,
}

impl DrecVal {
    /// Parses a directory entry value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_drec_val_t";
        let xfields = match b.get(18..) {
            Some(x) if !x.is_empty() => parse_xfields(x)?,
            _ => Vec::new(),
        };
        Ok(Self {
            file_id: u64_at(b, 0, C)?,
            date_added: u64_at(b, 8, C)?,
            flags: u16_at(b, 16, C)?,
            xfields,
        })
    }

    /// Entry type (`DT_*`).
    pub fn file_type(&self) -> u16 {
        self.flags & DREC_TYPE_MASK
    }

    /// Sibling id for hard links (`DREC_EXT_TYPE_SIBLING_ID`).
    pub fn sibling_id(&self) -> Option<u64> {
        find_xfield(&self.xfields, DREC_EXT_TYPE_SIBLING_ID)
            .and_then(|f| u64_at(&f.data, 0, "sibling id").ok())
    }
}

/// Mask of the length in `len_and_flags`.
pub const J_FILE_EXTENT_LEN_MASK: u64 = 0x00ff_ffff_ffff_ffff;
/// Mask of the flags in `len_and_flags`.
pub const J_FILE_EXTENT_FLAG_MASK: u64 = 0xff00_0000_0000_0000;
/// Shift of the flags in `len_and_flags`.
pub const J_FILE_EXTENT_FLAG_SHIFT: u32 = 56;
/// File extent flag: crypto id is a tweak.
pub const FEXT_CRYPTO_ID_IS_TWEAK: u8 = 0x1;

/// `j_file_extent_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtentKey {
    /// Key header (`obj_id` = data stream id).
    pub hdr: JKey,
    /// Logical byte offset of the extent within the file.
    pub logical_addr: u64,
}

impl FileExtentKey {
    /// Parses a file extent key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            hdr: JKey::parse(b)?,
            logical_addr: u64_at(b, 8, "j_file_extent_key_t")?,
        })
    }
}

/// `j_file_extent_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtentVal {
    /// Length in bytes (56 bits).
    pub len: u64,
    /// Flags (8 bits).
    pub flags: u8,
    /// First physical block (0 = sparse hole).
    pub phys_block_num: u64,
    /// Crypto id or tweak.
    pub crypto_id: u64,
}

impl FileExtentVal {
    /// Parses a file extent value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_file_extent_val_t";
        let lf = u64_at(b, 0, C)?;
        Ok(Self {
            len: lf & J_FILE_EXTENT_LEN_MASK,
            flags: ((lf & J_FILE_EXTENT_FLAG_MASK) >> J_FILE_EXTENT_FLAG_SHIFT) as u8,
            phys_block_num: u64_at(b, 8, C)?,
            crypto_id: u64_at(b, 16, C)?,
        })
    }
}

/// Extended attribute flag: data stored in a data stream.
pub const XATTR_DATA_STREAM: u16 = 0x0001;
/// Extended attribute flag: data stored inline.
pub const XATTR_DATA_EMBEDDED: u16 = 0x0002;
/// Extended attribute flag: owned by the file system.
pub const XATTR_FILE_SYSTEM_OWNED: u16 = 0x0004;
/// Extended attribute flag: reserved.
pub const XATTR_RESERVED_8: u16 = 0x0008;
/// Maximum size of an embedded extended attribute.
pub const XATTR_MAX_EMBEDDED_SIZE: usize = 3804;
/// Name of the symlink-target attribute.
pub const SYMLINK_EA_NAME: &str = "com.apple.fs.symlink";
/// Name of the decmpfs attribute.
pub const DECMPFS_EA_NAME: &str = "com.apple.decmpfs";
/// Name of the resource-fork attribute.
pub const RESOURCE_FORK_EA_NAME: &str = "com.apple.ResourceFork";

/// `j_xattr_key_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrKey {
    /// Key header (`obj_id` = owning inode).
    pub hdr: JKey,
    /// Attribute name.
    pub name: String,
}

impl XattrKey {
    /// Parses an extended attribute key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_xattr_key_t";
        let hdr = JKey::parse(b)?;
        let len = u16_at(b, 8, C)? as usize;
        Ok(Self {
            hdr,
            name: c_string(slice(b, 10, len, C)?),
        })
    }
}

/// `j_xattr_dstream_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XattrDstream {
    /// Data stream id (key of the attribute's file extents).
    pub xattr_obj_id: u64,
    /// Stream sizes.
    pub dstream: Dstream,
}

/// Payload of an extended attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XattrData {
    /// Data stored inline in the record.
    Embedded(Vec<u8>),
    /// Data stored in a separate data stream.
    Stream(XattrDstream),
}

/// `j_xattr_val_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrVal {
    /// Flags (`XATTR_*`).
    pub flags: u16,
    /// Length of the inline data.
    pub xdata_len: u16,
    /// Attribute payload.
    pub data: XattrData,
}

impl XattrVal {
    /// Parses an extended attribute value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_xattr_val_t";
        let flags = u16_at(b, 0, C)?;
        let xdata_len = u16_at(b, 2, C)?;
        let xdata = slice(b, 4, xdata_len as usize, C)?;
        let data = if flags & XATTR_DATA_STREAM != 0 {
            XattrData::Stream(XattrDstream {
                xattr_obj_id: u64_at(xdata, 0, C)?,
                dstream: Dstream::parse(slice(xdata, 8, Dstream::SIZE, C)?)?,
            })
        } else {
            XattrData::Embedded(xdata.to_vec())
        };
        Ok(Self {
            flags,
            xdata_len,
            data,
        })
    }
}

/// `j_sibling_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiblingLinkKey {
    /// Key header (`obj_id` = inode).
    pub hdr: JKey,
    /// Sibling id.
    pub sibling_id: u64,
}

impl SiblingLinkKey {
    /// Parses a sibling link key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            hdr: JKey::parse(b)?,
            sibling_id: u64_at(b, 8, "j_sibling_key_t")?,
        })
    }
}

/// `j_sibling_val_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingLinkVal {
    /// Parent directory of this hard link.
    pub parent_id: u64,
    /// Name of this hard link.
    pub name: String,
}

impl SiblingLinkVal {
    /// Parses a sibling link value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_sibling_val_t";
        let len = u16_at(b, 8, C)? as usize;
        Ok(Self {
            parent_id: u64_at(b, 0, C)?,
            name: c_string(slice(b, 10, len, C)?),
        })
    }
}

/// `j_sibling_map_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiblingMapKey {
    /// Key header (`obj_id` = sibling id).
    pub hdr: JKey,
}

/// `j_sibling_map_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiblingMapVal {
    /// Inode the sibling id belongs to.
    pub file_id: u64,
}

impl SiblingMapVal {
    /// Parses a sibling map value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            file_id: u64_at(b, 0, "j_sibling_map_val_t")?,
        })
    }
}

/// `j_dstream_id_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DstreamIdKey {
    /// Key header (`obj_id` = stream id).
    pub hdr: JKey,
}

/// `j_dstream_id_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DstreamIdVal {
    /// Reference count.
    pub refcnt: u32,
}

impl DstreamIdVal {
    /// Parses a data stream id value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            refcnt: u32_at(b, 0, "j_dstream_id_val_t")?,
        })
    }
}

/// `j_crypto_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoStateKey {
    /// Key header (`obj_id` = crypto id).
    pub hdr: JKey,
}

/// `j_crypto_val_t` (with its `wrapped_crypto_state_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoStateVal {
    /// Reference count.
    pub refcnt: u32,
    /// Major version.
    pub major_version: u16,
    /// Minor version.
    pub minor_version: u16,
    /// Protection flags.
    pub cpflags: u32,
    /// Protection class.
    pub persistent_class: u32,
    /// OS version that created the key.
    pub key_os_version: u32,
    /// Key revision.
    pub key_revision: u16,
    /// Wrapped key bytes.
    pub persistent_key: Vec<u8>,
}

impl CryptoStateVal {
    /// Parses a crypto state value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_crypto_val_t";
        let key_len = u16_at(b, 22, C)? as usize;
        Ok(Self {
            refcnt: u32_at(b, 0, C)?,
            major_version: u16_at(b, 4, C)?,
            minor_version: u16_at(b, 6, C)?,
            cpflags: u32_at(b, 8, C)?,
            persistent_class: u32_at(b, 12, C)?,
            key_os_version: u32_at(b, 16, C)?,
            key_revision: u16_at(b, 20, C)?,
            persistent_key: slice(b, 24, key_len, C)?.to_vec(),
        })
    }
}

/// `j_snap_metadata_key_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapMetadataKey {
    /// Key header (`obj_id` = snapshot xid).
    pub hdr: JKey,
}

/// `j_snap_metadata_val_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapMetadataVal {
    /// Extent-reference tree of the snapshot.
    pub extentref_tree_oid: u64,
    /// Volume superblock of the snapshot.
    pub sblock_oid: u64,
    /// Creation time.
    pub create_time: u64,
    /// Change time.
    pub change_time: u64,
    /// Inode number.
    pub inum: u64,
    /// Extent-reference tree type.
    pub extentref_tree_type: u32,
    /// Flags.
    pub flags: u32,
    /// Snapshot name.
    pub name: String,
}

impl SnapMetadataVal {
    /// Parses a snapshot metadata value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_snap_metadata_val_t";
        let len = u16_at(b, 48, C)? as usize;
        Ok(Self {
            extentref_tree_oid: u64_at(b, 0, C)?,
            sblock_oid: u64_at(b, 8, C)?,
            create_time: u64_at(b, 16, C)?,
            change_time: u64_at(b, 24, C)?,
            inum: u64_at(b, 32, C)?,
            extentref_tree_type: u32_at(b, 40, C)?,
            flags: u32_at(b, 44, C)?,
            name: c_string(slice(b, 50, len, C)?),
        })
    }
}

/// `j_snap_name_key_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapNameKey {
    /// Key header (`obj_id` = `~0`).
    pub hdr: JKey,
    /// Snapshot name.
    pub name: String,
}

impl SnapNameKey {
    /// Parses a snapshot name key.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_snap_name_key_t";
        let len = u16_at(b, 8, C)? as usize;
        Ok(Self {
            hdr: JKey::parse(b)?,
            name: c_string(slice(b, 10, len, C)?),
        })
    }
}

/// `j_snap_name_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapNameVal {
    /// Snapshot xid.
    pub snap_xid: u64,
}

impl SnapNameVal {
    /// Parses a snapshot name value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            snap_xid: u64_at(b, 0, "j_snap_name_val_t")?,
        })
    }
}

/// `j_dir_stats_val_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirStatsVal {
    /// Number of children.
    pub num_children: u64,
    /// Total size.
    pub total_size: u64,
    /// Chained key.
    pub chained_key: u64,
    /// Generation count.
    pub gen_count: u64,
}

impl DirStatsVal {
    /// Parses a directory statistics value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_dir_stats_val_t";
        Ok(Self {
            num_children: u64_at(b, 0, C)?,
            total_size: u64_at(b, 8, C)?,
            chained_key: u64_at(b, 16, C)?,
            gen_count: u64_at(b, 24, C)?,
        })
    }
}

/// `j_phys_ext_val_t` (extent-reference tree).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysExtVal {
    /// Length in blocks.
    pub len: u64,
    /// Kind.
    pub kind: u8,
    /// Owning object id.
    pub owning_obj_id: u64,
    /// Reference count.
    pub refcnt: i32,
}

/// Mask for the 60-bit block count in `j_phys_ext_val_t::len_and_kind`.
pub const PEXT_LEN_MASK: u64 = 0x0fff_ffff_ffff_ffff;
/// Bit shift of the 4-bit extent kind in `j_phys_ext_val_t::len_and_kind`.
pub const PEXT_KIND_SHIFT: u32 = 60;

impl PhysExtVal {
    /// Parses a physical extent value.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const C: &str = "j_phys_ext_val_t";
        let lk = u64_at(b, 0, C)?;
        Ok(Self {
            len: lk & PEXT_LEN_MASK,
            kind: (lk >> PEXT_KIND_SHIFT) as u8,
            owning_obj_id: u64_at(b, 8, C)?,
            refcnt: i32_at(b, 16, C)?,
        })
    }
}

/// A decoded file-system tree record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsRecord {
    /// Inode.
    Inode(InodeKey, InodeVal),
    /// Directory entry.
    DirRec(AnyDrecKey, DrecVal),
    /// File extent.
    FileExtent(FileExtentKey, FileExtentVal),
    /// Extended attribute.
    Xattr(XattrKey, XattrVal),
    /// Sibling (hard) link.
    SiblingLink(SiblingLinkKey, SiblingLinkVal),
    /// Sibling map.
    SiblingMap(SiblingMapKey, SiblingMapVal),
    /// Data stream id.
    DstreamId(DstreamIdKey, DstreamIdVal),
    /// Crypto state.
    CryptoState(CryptoStateKey, CryptoStateVal),
    /// Snapshot metadata.
    SnapMetadata(SnapMetadataKey, SnapMetadataVal),
    /// Snapshot name.
    SnapName(SnapNameKey, SnapNameVal),
    /// Directory statistics.
    DirStats(JKey, DirStatsVal),
    /// Physical extent (extent-reference tree).
    PhysExtent(JKey, PhysExtVal),
    /// A record of a type this crate does not decode.
    Other {
        /// Key header.
        hdr: JKey,
        /// Raw key bytes.
        key: Vec<u8>,
        /// Raw value bytes.
        val: Vec<u8>,
    },
}

impl FsRecord {
    /// Decodes a key/value pair from a file-system (or snapshot metadata / extent
    /// reference) tree. `hashed_drecs` selects the directory key layout; `None` infers it.
    pub fn parse(key: &[u8], val: &[u8], hashed_drecs: Option<bool>) -> Result<Self> {
        let hdr = JKey::parse(key)?;
        Ok(match hdr.kind {
            j_type::INODE => Self::Inode(InodeKey { hdr }, InodeVal::parse(val)?),
            j_type::DIR_REC => {
                Self::DirRec(AnyDrecKey::parse(key, hashed_drecs)?, DrecVal::parse(val)?)
            }
            j_type::FILE_EXTENT => {
                Self::FileExtent(FileExtentKey::parse(key)?, FileExtentVal::parse(val)?)
            }
            j_type::XATTR => Self::Xattr(XattrKey::parse(key)?, XattrVal::parse(val)?),
            j_type::SIBLING_LINK => {
                Self::SiblingLink(SiblingLinkKey::parse(key)?, SiblingLinkVal::parse(val)?)
            }
            j_type::SIBLING_MAP => {
                Self::SiblingMap(SiblingMapKey { hdr }, SiblingMapVal::parse(val)?)
            }
            j_type::DSTREAM_ID => Self::DstreamId(DstreamIdKey { hdr }, DstreamIdVal::parse(val)?),
            j_type::CRYPTO_STATE => {
                Self::CryptoState(CryptoStateKey { hdr }, CryptoStateVal::parse(val)?)
            }
            j_type::SNAP_METADATA => {
                Self::SnapMetadata(SnapMetadataKey { hdr }, SnapMetadataVal::parse(val)?)
            }
            j_type::SNAP_NAME => Self::SnapName(SnapNameKey::parse(key)?, SnapNameVal::parse(val)?),
            j_type::DIR_STATS => Self::DirStats(hdr, DirStatsVal::parse(val)?),
            j_type::EXTENT => Self::PhysExtent(hdr, PhysExtVal::parse(val)?),
            _ => Self::Other {
                hdr,
                key: key.to_vec(),
                val: val.to_vec(),
            },
        })
    }

    /// The record's key header.
    pub fn header(&self) -> JKey {
        match self {
            Self::Inode(k, _) => k.hdr,
            Self::DirRec(k, _) => JKey {
                obj_id: k.parent_id(),
                kind: j_type::DIR_REC,
            },
            Self::FileExtent(k, _) => k.hdr,
            Self::Xattr(k, _) => k.hdr,
            Self::SiblingLink(k, _) => k.hdr,
            Self::SiblingMap(k, _) => k.hdr,
            Self::DstreamId(k, _) => k.hdr,
            Self::CryptoState(k, _) => k.hdr,
            Self::SnapMetadata(k, _) => k.hdr,
            Self::SnapName(k, _) => k.hdr,
            Self::DirStats(h, _) | Self::PhysExtent(h, _) => *h,
            Self::Other { hdr, .. } => *hdr,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Directory-entry name hashing
// ---------------------------------------------------------------------------------------

/// Normalizes a file name the way APFS does before hashing or comparing:
/// canonical decomposition (NFD), plus simple case folding on case-insensitive volumes.
pub fn normalize_name(name: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        name.chars()
            .flat_map(char::to_lowercase)
            .collect::<String>()
            .nfd()
            .collect()
    } else {
        name.nfd().collect()
    }
}

/// Computes the 22-bit name hash stored in `j_drec_hashed_key_t`: CRC-32C (initial value
/// `!0`, no final inversion) over the UTF-32LE code points of the normalized name, masked
/// to 22 bits. Verified against names hashed by Apple's APFS implementation.
pub fn drec_name_hash(name: &str, case_insensitive: bool) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for c in normalize_name(name, case_insensitive).chars() {
        crc = bib_io::checksum::crc32c_update(crc, &(c as u32).to_le_bytes());
    }
    crc & (J_DREC_HASH_MASK >> J_DREC_HASH_SHIFT)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_check_value() {
        assert_eq!(
            !bib_io::checksum::crc32c_update(0xFFFF_FFFF, b"123456789"),
            0xE306_9283
        );
    }

    #[test]
    fn jkey_roundtrip() {
        let k = JKey {
            obj_id: 0x0123_4567_89ab_cdef & OBJ_ID_MASK,
            kind: j_type::DIR_REC,
        };
        assert_eq!(JKey::from_raw(k.to_raw()), k);
    }

    #[test]
    fn xfields_parse_and_reject() {
        // Two fields: name "a\0" (size 2) and dstream (40 bytes).
        let mut b = vec![];
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&48u16.to_le_bytes());
        b.extend_from_slice(&[ino_ext::NAME, 0, 2, 0]);
        b.extend_from_slice(&[ino_ext::DSTREAM, 0, 40, 0]);
        b.extend_from_slice(b"a\0\0\0\0\0\0\0");
        let mut ds = vec![0u8; 40];
        ds[0] = 123;
        b.extend_from_slice(&ds);
        let f = parse_xfields(&b).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(c_string(&f[0].data), "a");
        assert_eq!(Dstream::parse(&f[1].data).unwrap().size, 123);
        // Truncate: must error, not panic.
        for n in 0..b.len() {
            let _ = parse_xfields(&b[..n]);
        }
        let bogus = [0xff, 0xff, 0, 0];
        assert!(parse_xfields(&bogus).is_err());
    }

    #[test]
    fn short_inputs_never_panic() {
        let data = vec![0xA5u8; 2048];
        for n in 0..data.len() {
            let b = &data[..n];
            let _ = ObjPhys::parse(b);
            let _ = NxSuperblock::parse(b);
            let _ = ApfsSuperblock::parse(b);
            let _ = CheckpointMapPhys::parse(b);
            let _ = OmapPhys::parse(b);
            let _ = BTreeNodePhys::parse(b);
            let _ = BTreeInfo::parse(b);
            let _ = InodeVal::parse(b);
            let _ = DrecVal::parse(b);
            let _ = XattrVal::parse(b);
            let _ = CryptoStateVal::parse(b);
            let _ = SnapMetadataVal::parse(b);
            for kind in 0..16u64 {
                let mut k = b.to_vec();
                if k.len() >= 8 {
                    k[..8].copy_from_slice(&((kind << 60) | 5).to_le_bytes());
                }
                let _ = FsRecord::parse(&k, b, None);
                let _ = FsRecord::parse(&k, b, Some(true));
                let _ = FsRecord::parse(&k, b, Some(false));
            }
        }
    }

    #[test]
    fn phys_ext_val_uses_60_4_len_and_kind_split() {
        let mut b = [0u8; 20];
        let len = (1u64 << 56) | 4;
        let lk = (1u64 << PEXT_KIND_SHIFT) | len;
        b[0..8].copy_from_slice(&lk.to_le_bytes());
        b[8..16].copy_from_slice(&42u64.to_le_bytes());
        b[16..20].copy_from_slice(&1i32.to_le_bytes());
        let p = PhysExtVal::parse(&b).unwrap();
        assert_eq!(p.kind, 1);
        assert_eq!(p.len, len);
        assert_eq!(p.owning_obj_id, 42);
        assert_eq!(p.refcnt, 1);
    }
}
