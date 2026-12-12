//! Apple Partition Map parsing.
//!
//! Block 0 holds the driver descriptor record (signature `ER`, big-endian block size and
//! count). The partition map follows from block 1: one `PM` entry per block, each giving
//! the number of map entries, the partition's start and length in blocks, its name and
//! its type string (`Apple_HFS`, `Apple_Free`, ...).

use bib_io::BlockDevice;

use crate::error::Result;
use crate::util::{c_str, slice, u16_be, u32_be};
use crate::PartitionTypeHint;

/// Driver descriptor signature `ER`.
pub const APM_DDR_SIGNATURE: u16 = 0x4552;
/// Partition map entry signature `PM`.
pub const APM_ENTRY_SIGNATURE: u16 = 0x504D;
/// Maximum number of map entries read.
pub const MAX_APM_ENTRIES: u32 = 256;
/// `pmPartStatus` bit: the partition is bootable.
pub const APM_STATUS_BOOTABLE: u32 = 0x0000_0008;

/// One partition map entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApmEntry {
    /// 1-based entry number in the map (entry 1 is usually the map itself).
    pub number: u32,
    /// Total number of entries in the map, as recorded in this entry.
    pub map_entries: u32,
    /// First block of the partition (in [`Apm::block_size`] units).
    pub start_block: u32,
    /// Length in blocks.
    pub block_count: u32,
    /// Partition name.
    pub name: String,
    /// Partition type string, e.g. `Apple_HFS`.
    pub partition_type: String,
    /// `pmPartStatus` flags.
    pub status: u32,
}

impl ApmEntry {
    /// Parses a map entry; `None` if the `PM` signature is missing.
    pub fn parse(number: u32, b: &[u8]) -> Result<Option<Self>> {
        const C: &str = "APM entry";
        if u16_be(b, 0, C)? != APM_ENTRY_SIGNATURE {
            return Ok(None);
        }
        Ok(Some(Self {
            number,
            map_entries: u32_be(b, 4, C)?,
            start_block: u32_be(b, 8, C)?,
            block_count: u32_be(b, 12, C)?,
            name: c_str(slice(b, 16, 32, C)?),
            partition_type: c_str(slice(b, 48, 32, C)?),
            status: u32_be(b, 88, C)?,
        }))
    }

    /// `true` for bookkeeping entries that are not partitions (free space, the map).
    pub fn is_bookkeeping(&self) -> bool {
        matches!(
            self.partition_type.as_str(),
            "Apple_Free" | "Apple_partition_map" | "Apple_Void" | "Apple_Scratch"
        )
    }
}

/// Maps an APM partition type string to a [`PartitionTypeHint`].
pub fn type_hint_for_apm_type(t: &str) -> PartitionTypeHint {
    use PartitionTypeHint as H;
    match t {
        "Apple_HFS" | "Apple_HFSX" => H::HfsPlus,
        "Apple_APFS" => H::Apfs,
        "Apple_Boot" | "Apple_Boot_RAID" => H::AppleBoot,
        "Apple_CoreStorage" => H::AppleCoreStorage,
        "Apple_partition_map" => H::PartitionMap,
        "Linux" | "Apple_UNIX_SVR2" => H::LinuxFilesystem,
        "Linux_LVM" => H::LinuxLvm,
        "Linux_RAID" => H::LinuxRaid,
        "Linux_swap" | "Swap" => H::LinuxSwap,
        "Windows_NTFS" => H::NtfsOrExfat,
        "DOS_FAT_12" => H::Fat12,
        "DOS_FAT_16" => H::Fat16,
        "DOS_FAT_32" | "Windows_FAT_32" => H::Fat32,
        t if t.starts_with("Apple_Driver") || t == "Apple_Patches" => H::AppleDriver,
        _ => H::Unknown,
    }
}

/// A parsed Apple Partition Map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apm {
    /// Block size of the map (from the driver descriptor, default 512).
    pub block_size: u32,
    /// `true` when a valid `ER` driver descriptor (signature and a 512 / 1024 / 2048 /
    /// 4096-byte block size) was found in block 0.
    pub has_driver_descriptor: bool,
    /// Every map entry, including bookkeeping entries.
    pub entries: Vec<ApmEntry>,
}

/// Reads the Apple Partition Map of `dev`. Returns `Ok(None)` if there is none.
///
/// With a valid `ER` driver descriptor in block 0 the map is read leniently (a damaged
/// map still yields what survives). Without one, two `PM` bytes at offset 512 are not
/// enough (they would shadow a real MBR): the first entry must be the
/// `Apple_partition_map` entry, its entry count must be plausible and every entry must
/// be present and lie inside the device.
pub fn read_apm(dev: &dyn BlockDevice) -> Result<Option<Apm>> {
    if dev.len() < 1024 {
        return Ok(None);
    }
    let mut block0 = [0u8; 512];
    dev.read_exact_at(0, &mut block0)?;
    let declared = u32::from(u16_be(&block0, 2, "APM driver descriptor")?);
    let ddr = u16_be(&block0, 0, "APM driver descriptor")? == APM_DDR_SIGNATURE
        && matches!(declared, 512 | 1024 | 2048 | 4096);
    let mut strides = Vec::new();
    if ddr {
        strides.push(declared);
    }
    if !strides.contains(&512) {
        strides.push(512);
    }
    for stride in strides {
        if let Some(apm) = read_map(dev, stride, ddr)? {
            return Ok(Some(apm));
        }
    }
    Ok(None)
}

fn read_map(dev: &dyn BlockDevice, block_size: u32, ddr: bool) -> Result<Option<Apm>> {
    let bs = u64::from(block_size);
    let mut buf = vec![0u8; block_size as usize];
    if bs.saturating_mul(2) > dev.len() {
        return Ok(None);
    }
    dev.read_exact_at(bs, &mut buf)?;
    let Some(first) = ApmEntry::parse(1, &buf)? else {
        return Ok(None);
    };
    let count = first.map_entries.clamp(1, MAX_APM_ENTRIES);
    let mut entries = vec![first];
    for n in 2..=count {
        let off = bs * u64::from(n);
        if off.saturating_add(bs) > dev.len() || dev.read_exact_at(off, &mut buf).is_err() {
            break;
        }
        match ApmEntry::parse(n, &buf)? {
            Some(e) => entries.push(e),
            None => break,
        }
    }
    if !ddr && !plausible_without_ddr(&entries, dev.len() / bs) {
        return Ok(None);
    }
    Ok(Some(Apm {
        block_size,
        has_driver_descriptor: ddr,
        entries,
    }))
}

/// Structural checks for a map with no driver descriptor to vouch for it.
fn plausible_without_ddr(entries: &[ApmEntry], dev_blocks: u64) -> bool {
    let Some(first) = entries.first() else {
        return false;
    };
    first.partition_type == "Apple_partition_map"
        && (1..=MAX_APM_ENTRIES).contains(&first.map_entries)
        && entries.len() as u64 == u64::from(first.map_entries)
        && entries.iter().all(|e| {
            e.map_entries == first.map_entries
                && e.start_block > 0
                && u64::from(e.start_block) + u64::from(e.block_count) <= dev_blocks
        })
}
