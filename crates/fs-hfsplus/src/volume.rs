//! The HFS+ / HFSX volume header, its alternate copy, and the HFS wrapper that can
//! embed an HFS+ volume (TN1150, "Volume Header" and "HFS Wrapper").

use bib_io::BlockDevice;

use crate::bytes::{be16, be32, be64};

/// Byte offset of the volume header (and of an HFS wrapper's master directory block)
/// from the start of the volume.
pub const HEADER_OFFSET: u64 = 1024;
/// Size of the volume header structure.
pub const HEADER_SIZE: usize = 512;
/// `'H+'`: HFS Plus.
pub const SIG_HFSPLUS: u16 = 0x482B;
/// `'HX'`: HFSX (HFS Plus with optional case-sensitive names).
pub const SIG_HFSX: u16 = 0x4858;
/// `'BD'`: an HFS (standard) master directory block.
pub const SIG_HFS: u16 = 0x4244;

/// Volume attribute bits (`attributes`).
pub mod attr {
    /// The volume was cleanly unmounted.
    pub const UNMOUNTED: u32 = 1 << 8;
    /// The volume has bad blocks recorded in the extents file.
    pub const SPARED_BLOCKS: u32 = 1 << 9;
    /// CNIDs have wrapped and may be reused.
    pub const CNIDS_REUSED: u32 = 1 << 12;
    /// The volume is journaled.
    pub const JOURNALED: u32 = 1 << 13;
    /// The volume is software-locked.
    pub const SOFTWARE_LOCK: u32 = 1 << 15;
}

/// One extent: `block_count` allocation blocks starting at `start_block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extent {
    /// First allocation block.
    pub start_block: u32,
    /// Number of allocation blocks.
    pub block_count: u32,
}

/// Parses an `HFSPlusExtentRecord` (8 extents, 64 bytes), stopping at the first empty
/// extent.
pub fn parse_extent_record(b: &[u8], off: usize) -> Option<Vec<Extent>> {
    let mut v = Vec::with_capacity(8);
    for i in 0..8 {
        let start_block = be32(b, off + i * 8)?;
        let block_count = be32(b, off + i * 8 + 4)?;
        if block_count == 0 {
            break;
        }
        v.push(Extent {
            start_block,
            block_count,
        });
    }
    Some(v)
}

/// `HFSPlusForkData`: a fork's size and its first eight extents.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForkData {
    /// Logical size in bytes.
    pub logical_size: u64,
    /// Clump size (allocation hint).
    pub clump_size: u32,
    /// Allocation blocks used by the whole fork (including overflow extents).
    pub total_blocks: u32,
    /// The first (up to eight) extents.
    pub extents: Vec<Extent>,
}

/// Size of `HFSPlusForkData`.
pub const FORK_DATA_SIZE: usize = 80;

impl ForkData {
    /// Parses the 80-byte structure at `off`.
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            logical_size: be64(b, off)?,
            clump_size: be32(b, off + 8)?,
            total_blocks: be32(b, off + 12)?,
            extents: parse_extent_record(b, off + 16)?,
        })
    }

    /// Blocks described by the inline extents.
    pub fn inline_blocks(&self) -> u64 {
        self.extents.iter().map(|e| u64::from(e.block_count)).sum()
    }

    /// `true` if the fork has more blocks than its inline extents describe (the rest
    /// is in the extents overflow file).
    pub fn needs_overflow(&self) -> bool {
        u64::from(self.total_blocks) > self.inline_blocks()
    }
}

/// The HFS+ / HFSX volume header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeHeader {
    /// `'H+'` or `'HX'`.
    pub signature: u16,
    /// 4 for HFS+, 5 for HFSX.
    pub version: u16,
    /// Volume attribute bits ([`attr`]).
    pub attributes: u32,
    /// Implementation that last mounted the volume (`'10.0'`, `'HFSJ'`, `'fsck'`).
    pub last_mounted_version: u32,
    /// Allocation block of the journal info block (journaled volumes).
    pub journal_info_block: u32,
    /// Creation date (**local time**, seconds since 1904).
    pub create_date: u32,
    /// Last modification date (UTC seconds since 1904).
    pub modify_date: u32,
    /// Last backup date.
    pub backup_date: u32,
    /// Last consistency check date.
    pub checked_date: u32,
    /// Number of files.
    pub file_count: u32,
    /// Number of folders (excluding the root).
    pub folder_count: u32,
    /// Allocation block size in bytes.
    pub block_size: u32,
    /// Allocation blocks in the volume.
    pub total_blocks: u32,
    /// Free allocation blocks.
    pub free_blocks: u32,
    /// Next CNID to be assigned.
    pub next_catalog_id: u32,
    /// Mount write count.
    pub write_count: u32,
    /// Finder info words; 6 and 7 are the 64-bit volume identifier.
    pub finder_info: [u32; 8],
    /// The allocation (bitmap) file.
    pub allocation_file: ForkData,
    /// The extents overflow B-tree.
    pub extents_file: ForkData,
    /// The catalog B-tree.
    pub catalog_file: ForkData,
    /// The attributes B-tree.
    pub attributes_file: ForkData,
    /// The startup file.
    pub startup_file: ForkData,
}

impl VolumeHeader {
    /// Parses a volume header from its 512 bytes (no validation beyond length).
    pub fn parse(b: &[u8]) -> Option<Self> {
        let mut finder_info = [0u32; 8];
        for (i, w) in finder_info.iter_mut().enumerate() {
            *w = be32(b, 80 + i * 4)?;
        }
        Some(Self {
            signature: be16(b, 0)?,
            version: be16(b, 2)?,
            attributes: be32(b, 4)?,
            last_mounted_version: be32(b, 8)?,
            journal_info_block: be32(b, 12)?,
            create_date: be32(b, 16)?,
            modify_date: be32(b, 20)?,
            backup_date: be32(b, 24)?,
            checked_date: be32(b, 28)?,
            file_count: be32(b, 32)?,
            folder_count: be32(b, 36)?,
            block_size: be32(b, 40)?,
            total_blocks: be32(b, 44)?,
            free_blocks: be32(b, 48)?,
            next_catalog_id: be32(b, 64)?,
            write_count: be32(b, 68)?,
            finder_info,
            allocation_file: ForkData::parse(b, 112)?,
            extents_file: ForkData::parse(b, 192)?,
            catalog_file: ForkData::parse(b, 272)?,
            attributes_file: ForkData::parse(b, 352)?,
            startup_file: ForkData::parse(b, 432)?,
        })
    }

    /// Reads and parses the header at device byte `off`.
    pub fn read_at(dev: &dyn BlockDevice, off: u64) -> Option<Self> {
        let mut b = [0u8; HEADER_SIZE];
        dev.read_exact_at(off, &mut b).ok()?;
        Self::parse(&b)
    }

    /// `true` for the HFSX signature.
    pub fn is_hfsx(&self) -> bool {
        self.signature == SIG_HFSX
    }

    /// `true` if the volume is journaled.
    pub fn is_journaled(&self) -> bool {
        self.attributes & attr::JOURNALED != 0 && self.journal_info_block != 0
    }

    /// Size of the volume in bytes.
    pub fn volume_bytes(&self) -> u64 {
        u64::from(self.total_blocks) * u64::from(self.block_size)
    }

    /// The 64-bit volume identifier (Finder info words 6–7), if set.
    pub fn volume_id(&self) -> Option<u64> {
        let id = (u64::from(self.finder_info[6]) << 32) | u64::from(self.finder_info[7]);
        (id != 0).then_some(id)
    }

    /// Checks that the header is self-consistent. `dev_len` is the number of bytes
    /// available from the start of the volume (the volume may be smaller, never much
    /// larger).
    pub fn validate(&self, dev_len: u64) -> Result<(), String> {
        match (self.signature, self.version) {
            (SIG_HFSPLUS, 4) | (SIG_HFSX, 5) => {}
            // Some tools write version 4 on HFSX; accept it.
            (SIG_HFSX, 4) => {}
            (s, v) => return Err(format!("signature {s:#06x} version {v}")),
        }
        let bs = self.block_size;
        if !(512..=(1 << 24)).contains(&bs) || !bs.is_power_of_two() {
            return Err(format!("invalid block size {bs}"));
        }
        if self.total_blocks < 8 {
            return Err(format!("only {} allocation blocks", self.total_blocks));
        }
        if self.free_blocks > self.total_blocks {
            return Err("more free blocks than blocks".into());
        }
        if self.catalog_file.logical_size == 0 || self.catalog_file.extents.is_empty() {
            return Err("empty catalog file".into());
        }
        for (name, f) in [
            ("allocation", &self.allocation_file),
            ("extents", &self.extents_file),
            ("catalog", &self.catalog_file),
            ("attributes", &self.attributes_file),
        ] {
            for e in &f.extents {
                if u64::from(e.start_block) + u64::from(e.block_count)
                    > u64::from(self.total_blocks)
                {
                    return Err(format!("{name} file extent past the end of the volume"));
                }
            }
            if f.logical_size > u64::from(f.total_blocks) * u64::from(bs) {
                return Err(format!("{name} file larger than its allocation"));
            }
        }
        // Allow a truncated image, but not a volume claiming far more than the device
        // holds.
        if dev_len > 0 && self.volume_bytes() / 2 > dev_len {
            return Err(format!(
                "volume of {} bytes on a device of {dev_len} bytes",
                self.volume_bytes()
            ));
        }
        Ok(())
    }
}

/// Where a usable volume header was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSource {
    /// The primary header at volume byte 1024.
    Primary,
    /// The alternate header 1024 bytes before the end of the volume.
    Alternate {
        /// Device byte offset of the alternate header.
        offset: u64,
    },
}

impl HeaderSource {
    /// Stable name for reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            HeaderSource::Primary => "primary",
            HeaderSource::Alternate { .. } => "alternate",
        }
    }
}

/// An HFS wrapper master directory block that embeds an HFS+ volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrapper {
    /// Wrapper volume name.
    pub name: String,
    /// Device byte offset of the embedded HFS+ volume.
    pub embed_offset: u64,
    /// Length of the embedded volume in bytes.
    pub embed_len: u64,
}

impl Wrapper {
    /// Parses an HFS master directory block (`'BD'`) that embeds an HFS+ or HFSX volume.
    pub fn parse(mdb: &[u8]) -> Option<Self> {
        let embed = be16(mdb, 124)?;
        if be16(mdb, 0)? != SIG_HFS || (embed != SIG_HFSPLUS && embed != SIG_HFSX) {
            return None;
        }
        let al_blk_size = be32(mdb, 20)?;
        if al_blk_size == 0 || al_blk_size % 512 != 0 {
            return None;
        }
        let al_bl_st = u64::from(be16(mdb, 28)?);
        let start = u64::from(be16(mdb, 126)?);
        let count = u64::from(be16(mdb, 128)?);
        if count == 0 {
            return None;
        }
        let name_len = usize::from(*mdb.get(36)?).min(27);
        let name: String = mdb
            .get(37..37 + name_len)?
            .iter()
            .map(|&c| mac_roman(c))
            .collect();
        Some(Self {
            name,
            embed_offset: al_bl_st * 512 + start * u64::from(al_blk_size),
            embed_len: count * u64::from(al_blk_size),
        })
    }
}

/// Mac OS Roman → char (ASCII and a replacement for the high half, enough for names).
fn mac_roman(c: u8) -> char {
    if c.is_ascii() && !c.is_ascii_control() {
        char::from(c)
    } else {
        '\u{FFFD}'
    }
}

/// A located volume header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// The header.
    pub header: VolumeHeader,
    /// Which copy it came from.
    pub source: HeaderSource,
    /// Device byte offset of the volume's allocation block 0 (non-zero inside an HFS
    /// wrapper).
    pub base: u64,
    /// The HFS wrapper, if any.
    pub wrapper: Option<Wrapper>,
    /// Why the primary header was not used, if it was not.
    pub primary_error: Option<String>,
}

/// Finds the volume header: the primary at byte 1024 (inside an HFS wrapper if one is
/// present), else the alternate 1024 bytes before the end of the volume / device.
pub fn locate(dev: &dyn BlockDevice) -> Option<Located> {
    let dev_len = dev.len();
    let mut first = [0u8; HEADER_SIZE];
    let primary_read = dev.read_exact_at(HEADER_OFFSET, &mut first).is_ok();
    let mut base = 0u64;
    let mut wrapper = None;
    let mut span = dev_len;
    let mut primary_error = None;
    if primary_read {
        if let Some(w) = Wrapper::parse(&first) {
            base = w.embed_offset;
            span = w.embed_len.min(dev_len.saturating_sub(base));
            wrapper = Some(w);
        }
        let hdr = if base == 0 {
            VolumeHeader::parse(&first)
        } else {
            VolumeHeader::read_at(dev, base.saturating_add(HEADER_OFFSET))
        };
        if let Some(h) = hdr {
            match h.validate(span) {
                Ok(()) => {
                    return Some(Located {
                        header: h,
                        source: HeaderSource::Primary,
                        base,
                        wrapper,
                        primary_error: None,
                    })
                }
                Err(e) => primary_error = Some(e),
            }
        }
    } else {
        primary_error = Some("unreadable".into());
    }
    // Alternate header: 1024 bytes before the end of the (embedded) volume. The device
    // may be larger than the volume, so also try sector-aligned ends of the device.
    let mut candidates = Vec::new();
    let end = base.saturating_add(span);
    candidates.push(end.saturating_sub(HEADER_OFFSET));
    candidates.push((end & !511).saturating_sub(HEADER_OFFSET));
    candidates.push((end & !4095).saturating_sub(HEADER_OFFSET));
    candidates.dedup();
    for off in candidates {
        if off <= base.saturating_add(HEADER_OFFSET) {
            continue;
        }
        if let Some(h) = VolumeHeader::read_at(dev, off) {
            // The volume ends at the alternate header + 1024; it cannot extend further.
            if h.validate(off + HEADER_OFFSET - base).is_ok() {
                return Some(Located {
                    header: h,
                    source: HeaderSource::Alternate { offset: off },
                    base,
                    wrapper,
                    primary_error: primary_error.or_else(|| Some("not found".into())),
                });
            }
        }
    }
    None
}

/// The primary header if it carries an HFS+ / HFSX signature, even if invalid (for
/// low-confidence probing).
pub fn raw_primary(dev: &dyn BlockDevice) -> Option<VolumeHeader> {
    VolumeHeader::read_at(dev, HEADER_OFFSET)
        .filter(|h| h.signature == SIG_HFSPLUS || h.signature == SIG_HFSX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_parse() {
        let mut mdb = [0u8; 512];
        mdb[0..2].copy_from_slice(&SIG_HFS.to_be_bytes());
        mdb[20..24].copy_from_slice(&4096u32.to_be_bytes());
        mdb[28..30].copy_from_slice(&16u16.to_be_bytes());
        mdb[36] = 3;
        mdb[37..40].copy_from_slice(b"Wra");
        mdb[124..126].copy_from_slice(&SIG_HFSPLUS.to_be_bytes());
        mdb[126..128].copy_from_slice(&14u16.to_be_bytes());
        mdb[128..130].copy_from_slice(&100u16.to_be_bytes());
        let w = Wrapper::parse(&mdb).unwrap();
        assert_eq!(w.embed_offset, 16 * 512 + 14 * 4096);
        assert_eq!(w.embed_len, 100 * 4096);
        assert_eq!(w.name, "Wra");
        // HFSX ('HX') wrappers must also be accepted.
        mdb[124..126].copy_from_slice(&SIG_HFSX.to_be_bytes());
        let wx = Wrapper::parse(&mdb).unwrap();
        assert_eq!(wx.embed_offset, w.embed_offset);
        assert_eq!(wx.embed_len, w.embed_len);
        mdb[124] = 0;
        assert!(Wrapper::parse(&mdb).is_none());
    }

    #[test]
    fn header_rejects_garbage() {
        let h = VolumeHeader::parse(&[0u8; 512]).unwrap();
        assert!(h.validate(1 << 20).is_err());
        assert!(VolumeHeader::parse(&[0u8; 100]).is_none());
    }
}
