//! Dnodes (`dnode_phys_t`) and object sets (`objset_phys_t`).

use crate::blkptr::{BlkPtr, BLKPTR_SIZE};
use crate::bytes::{put, Endian};

/// Size of one dnode slot.
pub const DNODE_SIZE: usize = 512;
/// Offset of the first block pointer in a dnode.
pub const DNODE_CORE: usize = 64;
/// Size of an `objset_phys_t` with user/group/project accounting dnodes.
pub const OBJSET_PHYS_SIZE: usize = 4096;
/// Smallest accepted `objset_phys_t` (meta dnode + ZIL header + type).
pub const OBJSET_PHYS_MIN: usize = 1024;

/// `dmu_object_type_t` values.
pub mod ot {
    /// Free dnode slot.
    pub const NONE: u8 = 0;
    /// MOS object directory.
    pub const OBJECT_DIRECTORY: u8 = 1;
    /// Array of object numbers.
    pub const OBJECT_ARRAY: u8 = 2;
    /// Packed nvlist.
    pub const PACKED_NVLIST: u8 = 3;
    /// Space map.
    pub const SPACE_MAP: u8 = 8;
    /// Dnode array.
    pub const DNODE: u8 = 10;
    /// Object set.
    pub const OBJSET: u8 = 11;
    /// DSL directory.
    pub const DSL_DIR: u8 = 12;
    /// DSL child-directory map.
    pub const DSL_DIR_CHILD_MAP: u8 = 13;
    /// DSL snapshot-name map.
    pub const DSL_DS_SNAP_MAP: u8 = 14;
    /// DSL properties.
    pub const DSL_PROPS: u8 = 15;
    /// DSL dataset.
    pub const DSL_DATASET: u8 = 16;
    /// Legacy znode bonus.
    pub const ZNODE: u8 = 17;
    /// Regular file contents.
    pub const PLAIN_FILE_CONTENTS: u8 = 19;
    /// Directory ZAP.
    pub const DIRECTORY_CONTENTS: u8 = 20;
    /// ZPL master node.
    pub const MASTER_NODE: u8 = 21;
    /// ZPL unlinked set.
    pub const UNLINKED_SET: u8 = 22;
    /// ZVOL data.
    pub const ZVOL: u8 = 23;
    /// ZVOL properties.
    pub const ZVOL_PROP: u8 = 24;
    /// System attribute bonus.
    pub const SA: u8 = 44;
    /// SA master node.
    pub const SA_MASTER_NODE: u8 = 45;
    /// SA attribute registry.
    pub const SA_ATTR_REGISTRATION: u8 = 46;
    /// SA layouts.
    pub const SA_ATTR_LAYOUTS: u8 = 47;
    /// Flag of the "new" encoded object types.
    pub const NEWTYPE: u8 = 0x80;
    /// New type: metadata.
    pub const NEWTYPE_METADATA: u8 = 0x40;
    /// New type: encrypted.
    pub const NEWTYPE_ENCRYPTED: u8 = 0x20;
    /// `DMU_OTN_ZAP_METADATA`.
    pub const ZAP_METADATA: u8 = 0x80 | 0x40 | 4;
    /// `DMU_OTN_ZAP_DATA`.
    pub const ZAP_DATA: u8 = 0x80 | 4;
}

/// Byte-swap class of a new-style object type, if any.
pub fn newtype_bswap(t: u8) -> Option<u8> {
    (t & ot::NEWTYPE != 0).then_some(t & 0x1F)
}

/// `dnode_phys_t` flag: the dnode has a spill block pointer.
pub const DNODE_FLAG_SPILL_BLKPTR: u8 = 4;

/// A decoded dnode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnode {
    /// Object type.
    pub typ: u8,
    /// log2 of the indirect block size.
    pub indblkshift: u8,
    /// Number of levels of the block tree.
    pub nlevels: u8,
    /// Number of block pointers in the dnode (1–3).
    pub nblkptr: u8,
    /// Type of the bonus buffer.
    pub bonustype: u8,
    /// Checksum algorithm of its blocks.
    pub checksum: u8,
    /// Compression of its blocks.
    pub compress: u8,
    /// Flags.
    pub flags: u8,
    /// Data block size in 512-byte sectors.
    pub datablkszsec: u16,
    /// Used length of the bonus buffer.
    pub bonuslen: u16,
    /// Extra 512-byte slots (large dnodes).
    pub extra_slots: u8,
    /// Highest block id.
    pub maxblkid: u64,
    /// Space used.
    pub used: u64,
    /// The block pointers.
    pub blkptr: Vec<BlkPtr>,
    /// The bonus buffer (`bonuslen` bytes).
    pub bonus: Vec<u8>,
    /// Spill block pointer, if any.
    pub spill: Option<BlkPtr>,
    /// Byte order of the dnode block.
    pub endian: Endian,
}

impl Dnode {
    /// Parses a dnode at the start of `b` (one or more 512-byte slots). Returns `None`
    /// for free slots and structurally impossible dnodes.
    pub fn parse(b: &[u8], e: Endian) -> Option<Self> {
        let core = b.get(..DNODE_SIZE)?;
        let typ = *core.first()?;
        if typ == ot::NONE {
            return None;
        }
        let indblkshift = *core.get(1)?;
        let nlevels = *core.get(2)?;
        let nblkptr = *core.get(3)?;
        let extra_slots = *core.get(12)?;
        let slots = 1 + usize::from(extra_slots);
        if !(1..=3).contains(&nblkptr) {
            return None;
        }
        if nlevels == 0 || nlevels > 7 || indblkshift > 17 || slots > 32 {
            return None;
        }
        let total = slots * DNODE_SIZE;
        let full = b.get(..total).unwrap_or(core);
        let flags = *core.get(7)?;
        let bonuslen = e.u16(core, 10);
        let mut blkptr = Vec::with_capacity(usize::from(nblkptr));
        for i in 0..usize::from(nblkptr) {
            let off = DNODE_CORE + i * BLKPTR_SIZE;
            blkptr.push(BlkPtr::parse(full.get(off..off + BLKPTR_SIZE)?, e));
        }
        let bonus_off = DNODE_CORE + usize::from(nblkptr) * BLKPTR_SIZE;
        let has_spill = flags & DNODE_FLAG_SPILL_BLKPTR != 0;
        let spill_off = full.len().checked_sub(BLKPTR_SIZE)?;
        let bonus_max = if has_spill { spill_off } else { full.len() }.checked_sub(bonus_off)?;
        let bonus = full
            .get(bonus_off..bonus_off + usize::from(bonuslen).min(bonus_max))
            .unwrap_or_default()
            .to_vec();
        let spill = has_spill.then(|| BlkPtr::parse(full.get(spill_off..).unwrap_or_default(), e));
        Some(Self {
            typ,
            indblkshift,
            nlevels,
            nblkptr,
            bonustype: *core.get(4)?,
            checksum: *core.get(5)?,
            compress: *core.get(6)?,
            flags,
            datablkszsec: e.u16(core, 8),
            bonuslen,
            extra_slots,
            maxblkid: e.u64(core, 16),
            used: e.u64(core, 24),
            blkptr,
            bonus,
            spill,
            endian: e,
        })
    }

    /// Data block size in bytes.
    pub fn data_block_size(&self) -> u64 {
        u64::from(self.datablkszsec) << 9
    }

    /// Number of 512-byte slots.
    pub fn slots(&self) -> usize {
        1 + usize::from(self.extra_slots)
    }

    /// Encodes the dnode (test generators). The buffer is `slots() * 512` bytes.
    pub fn encode(&self) -> Vec<u8> {
        let e = self.endian;
        let mut b = vec![0u8; self.slots() * DNODE_SIZE];
        put(
            &mut b,
            0,
            &[
                self.typ,
                self.indblkshift,
                self.nlevels,
                self.nblkptr,
                self.bonustype,
                self.checksum,
                self.compress,
                self.flags,
            ],
        );
        put(&mut b, 8, &e.put_u16(self.datablkszsec));
        put(&mut b, 10, &e.put_u16(self.bonuslen));
        put(&mut b, 12, &[self.extra_slots]);
        put(&mut b, 16, &e.put_u64(self.maxblkid));
        put(&mut b, 24, &e.put_u64(self.used));
        for (i, bp) in self.blkptr.iter().enumerate() {
            put(&mut b, DNODE_CORE + i * BLKPTR_SIZE, &bp.encode(e));
        }
        let bonus_off = DNODE_CORE + usize::from(self.nblkptr) * BLKPTR_SIZE;
        put(&mut b, bonus_off, &self.bonus);
        if let Some(s) = &self.spill {
            let off = b.len() - BLKPTR_SIZE;
            put(&mut b, off, &s.encode(e));
        }
        b
    }
}

/// `dmu_objset_type_t` values.
pub mod ost {
    /// No type.
    pub const NONE: u64 = 0;
    /// Meta object set.
    pub const META: u64 = 1;
    /// ZFS POSIX layer (a filesystem).
    pub const ZFS: u64 = 2;
    /// ZFS volume.
    pub const ZVOL: u64 = 3;
}

/// A decoded `objset_phys_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjsetPhys {
    /// The meta dnode (object 0's dnode array).
    pub meta_dnode: Dnode,
    /// Object set type.
    pub os_type: u64,
    /// Flags.
    pub flags: u64,
    /// Portable MAC is non-zero (encrypted object set).
    pub has_mac: bool,
}

impl ObjsetPhys {
    /// Parses an object set block.
    pub fn parse(b: &[u8], e: Endian) -> Option<Self> {
        if b.len() < OBJSET_PHYS_MIN {
            return None;
        }
        let meta_dnode = Dnode::parse(b.get(..DNODE_SIZE)?, e)?;
        let has_mac = b.get(720..784).is_some_and(|m| m.iter().any(|&x| x != 0));
        Some(Self {
            meta_dnode,
            os_type: e.u64(b, 704),
            flags: e.u64(b, 712),
            has_mac,
        })
    }

    /// Encodes an object set block of [`OBJSET_PHYS_SIZE`] bytes (test generators).
    pub fn encode(&self) -> Vec<u8> {
        let e = self.meta_dnode.endian;
        let mut b = vec![0u8; OBJSET_PHYS_SIZE];
        put(&mut b, 0, &self.meta_dnode.encode());
        put(&mut b, 704, &e.put_u64(self.os_type));
        put(&mut b, 712, &e.put_u64(self.flags));
        b
    }
}
