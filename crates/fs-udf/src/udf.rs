//! UDF volume structure (ECMA-167 parts 3 and 4 as profiled by OSTA UDF 1.02–2.60).

use bib_fs::tree::push_run;
use bib_fs::{BlockBitmap, BlockDevice, ExtentRun};
use bib_io::bytes::{le16, le32, le64, slice, u8_at};

use crate::desc::{
    ad_type, dstring, parse_ads, read_vec, regid_ident, tag, timestamp, Ad, LbAddr, LongAd, Tag,
};

/// Byte offset of the Volume Recognition Sequence.
pub const VRS_OFFSET: u64 = 32768;
/// Sector sizes tried, most common first.
pub const SECTOR_SIZES: [u64; 4] = [2048, 512, 4096, 1024];
/// Most descriptors read from one Volume Descriptor Sequence.
pub const MAX_VDS: u64 = 256;
/// Most allocation extent descriptors followed for one entry.
pub const MAX_AED: usize = 4096;
/// Most allocation descriptors per entry.
pub const MAX_ADS: usize = 1 << 20;

/// File characteristics of a FID.
pub mod fid_char {
    /// Hidden.
    pub const HIDDEN: u8 = 0x01;
    /// Directory.
    pub const DIRECTORY: u8 = 0x02;
    /// Deleted.
    pub const DELETED: u8 = 0x04;
    /// Parent directory entry.
    pub const PARENT: u8 = 0x08;
    /// Metadata (stream directory etc.).
    pub const METADATA: u8 = 0x10;
}

/// ICB file types.
pub mod file_type {
    /// Directory.
    pub const DIRECTORY: u8 = 4;
    /// Regular file (random-access bytes).
    pub const FILE: u8 = 5;
    /// Symbolic link.
    pub const SYMLINK: u8 = 12;
    /// Stream directory.
    pub const STREAM_DIR: u8 = 13;
    /// Metadata partition file.
    pub const METADATA: u8 = 250;
    /// Metadata mirror file.
    pub const METADATA_MIRROR: u8 = 251;
}

/// One Volume Recognition Sequence identifier.
pub fn vrs(dev: &dyn BlockDevice, sector: u64) -> Vec<String> {
    let step = sector.max(2048);
    let mut out = Vec::new();
    for i in 0..64 {
        let Some(b) = read_vec(dev, VRS_OFFSET + i * step, 7, 7) else {
            break;
        };
        let id = String::from_utf8_lossy(slice(&b, 1, 5)).into_owned();
        if !matches!(
            id.as_str(),
            "BEA01" | "NSR02" | "NSR03" | "TEA01" | "CD001" | "BOOT2" | "CDW02"
        ) {
            break;
        }
        let end = id == "TEA01";
        out.push(id);
        if end {
            break;
        }
    }
    out
}

/// A Partition Descriptor.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Partition {
    pub number: u16,
    pub flags: u16,
    pub contents: String,
    pub access_type: u32,
    /// First sector.
    pub start: u32,
    /// Length in sectors.
    pub length: u32,
    /// Unallocated space bitmap: (byte length, partition-relative block).
    pub bitmap: Option<(u32, u32)>,
    pub vds_number: u32,
}

/// A partition map of the Logical Volume Descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartMap {
    /// Type 1: a physical partition.
    Physical {
        /// Partition number.
        number: u16,
    },
    /// Sparable partition (read as physical; sparing tables are not applied).
    Sparable {
        /// Partition number.
        number: u16,
    },
    /// Metadata partition (UDF 2.50+).
    Metadata {
        /// Underlying partition number.
        number: u16,
        /// Metadata file location.
        file: u32,
        /// Metadata mirror file location.
        mirror: u32,
    },
    /// Virtual (VAT) or unknown partition.
    Unsupported {
        /// Partition type identifier.
        ident: String,
    },
}

/// The volume descriptors that matter for reading.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Vds {
    pub volume_id: String,
    pub volume_set_id: String,
    pub recorded: Option<i64>,
    pub partitions: Vec<Partition>,
    pub lv_id: String,
    pub block_size: u32,
    pub domain: String,
    pub udf_revision: u16,
    pub fsd: LongAd,
    pub maps: Vec<PartMap>,
    pub has_lvd: bool,
}

fn parse_vds(dev: &dyn BlockDevice, ss: u64, loc: u32, len: u32) -> Vds {
    let mut v = Vds::default();
    let mut sector = u64::from(loc);
    let mut remaining = (u64::from(len) / ss).clamp(1, MAX_VDS);
    let mut hops = 0;
    let mut steps = 0;
    while remaining > 0 && steps < MAX_VDS {
        steps += 1;
        remaining -= 1;
        let Some(b) = read_vec(dev, sector * ss, ss as usize, ss as usize) else {
            break;
        };
        let Some(t) = Tag::parse(&b).filter(|t| t.checksum_ok) else {
            sector += 1;
            continue;
        };
        match t.id {
            tag::PVD => {
                v.volume_id = dstring(slice(&b, 24, 32));
                v.volume_set_id = dstring(slice(&b, 72, 128));
                v.recorded = timestamp(&b, 376);
            }
            tag::PD => {
                let number = le16(&b, 22);
                let vds_number = le32(&b, 16);
                let bm_len = le32(&b, 56 + 8);
                let bm_pos = le32(&b, 56 + 12);
                let p = Partition {
                    number,
                    flags: le16(&b, 20),
                    contents: regid_ident(&b, 24),
                    access_type: le32(&b, 184),
                    start: le32(&b, 188),
                    length: le32(&b, 192),
                    bitmap: (bm_len & 0x3FFF_FFFF != 0).then_some((bm_len & 0x3FFF_FFFF, bm_pos)),
                    vds_number,
                };
                // Keep the prevailing (highest sequence number) descriptor.
                match v.partitions.iter_mut().find(|x| x.number == number) {
                    Some(x) if x.vds_number <= vds_number => *x = p,
                    Some(_) => {}
                    None => v.partitions.push(p),
                }
            }
            tag::LVD => {
                v.has_lvd = true;
                v.lv_id = dstring(slice(&b, 84, 128));
                v.block_size = le32(&b, 212);
                v.domain = regid_ident(&b, 216);
                v.udf_revision = le16(&b, 216 + 24);
                v.fsd = LongAd::parse(&b, 248);
                let n = le32(&b, 268).min(64);
                let mut off = 440usize;
                let end = 440 + (le32(&b, 264) as usize).min(b.len().saturating_sub(440));
                v.maps.clear();
                for _ in 0..n {
                    let ty = u8_at(&b, off);
                    let ml = usize::from(u8_at(&b, off + 1));
                    if ml < 6 || off + ml > end {
                        break;
                    }
                    let map = match ty {
                        1 => PartMap::Physical {
                            number: le16(&b, off + 4),
                        },
                        2 => {
                            let ident = regid_ident(&b, off + 4);
                            let number = le16(&b, off + 38);
                            if ident.contains("Metadata") {
                                PartMap::Metadata {
                                    number,
                                    file: le32(&b, off + 40),
                                    mirror: le32(&b, off + 44),
                                }
                            } else if ident.contains("Sparable") {
                                PartMap::Sparable { number }
                            } else {
                                PartMap::Unsupported { ident }
                            }
                        }
                        _ => PartMap::Unsupported {
                            ident: format!("type {ty}"),
                        },
                    };
                    v.maps.push(map);
                    off += ml;
                }
            }
            tag::VDP if hops < 8 => {
                hops += 1;
                sector = u64::from(le32(&b, 24));
                remaining = (u64::from(le32(&b, 20)) / ss).clamp(1, MAX_VDS);
                continue;
            }
            tag::TD => break,
            _ => {}
        }
        sector += 1;
    }
    v
}

/// A located UDF volume.
#[derive(Debug, Clone)]
pub struct Anchor {
    /// Sector size.
    pub sector: u64,
    /// Sector holding the anchor used.
    pub location: u64,
    /// Main VDS extent (bytes, sector).
    pub main: (u32, u32),
    /// Reserve VDS extent.
    pub reserve: (u32, u32),
    /// Anchor CRC verified.
    pub crc_ok: bool,
}

/// Finds an Anchor Volume Descriptor Pointer at sector 256, N-256 or N-1 for each
/// candidate sector size.
pub fn find_anchor(dev: &dyn BlockDevice) -> Option<Anchor> {
    for ss in SECTOR_SIZES {
        let n = dev.len() / ss;
        if n < 257 {
            continue;
        }
        for loc in [256, n.saturating_sub(256), n - 1] {
            let Some(b) = read_vec(dev, loc * ss, ss as usize, ss as usize) else {
                continue;
            };
            let Ok(l32) = u32::try_from(loc) else {
                continue;
            };
            if let Some(t) = Tag::expect(&b, tag::AVDP, Some(l32)) {
                return Some(Anchor {
                    sector: ss,
                    location: loc,
                    main: (le32(&b, 16), le32(&b, 20)),
                    reserve: (le32(&b, 24), le32(&b, 28)),
                    crc_ok: t.crc_ok,
                });
            }
        }
    }
    None
}

/// A parsed (Extended) File Entry.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct FileEntry {
    pub addr: LbAddr,
    pub extended: bool,
    pub file_type: u8,
    pub icb_flags: u16,
    pub uid: u32,
    pub gid: u32,
    pub permissions: u32,
    pub link_count: u16,
    pub info_len: u64,
    pub blocks_recorded: u64,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub attr_time: Option<i64>,
    pub ctime: Option<i64>,
    pub unique_id: u64,
    /// Allocation descriptors (or embedded data).
    pub ad_bytes: Vec<u8>,
    pub crc_ok: bool,
}

impl FileEntry {
    /// Parses a File Entry (tag 261) or Extended File Entry (tag 266) block at `addr`.
    pub fn parse(b: &[u8], addr: LbAddr) -> Option<Self> {
        let t = Tag::parse(b)?;
        if !t.checksum_ok || !(t.id == tag::FE || t.id == tag::EFE) || t.location != addr.lbn {
            return None;
        }
        let ext = t.id == tag::EFE;
        let (l_ea_off, base) = if ext { (208, 216) } else { (168, 176) };
        let l_ea = le32(b, l_ea_off) as usize;
        let l_ad = le32(b, l_ea_off + 4) as usize;
        let start = base + l_ea.min(b.len());
        let ad_bytes = slice(b, start, l_ad).to_vec();
        let mut fe = Self {
            addr,
            extended: ext,
            file_type: u8_at(b, 16 + 11),
            icb_flags: le16(b, 16 + 18),
            uid: le32(b, 36),
            gid: le32(b, 40),
            permissions: le32(b, 44),
            link_count: le16(b, 48),
            info_len: le64(b, 56),
            crc_ok: t.crc_ok,
            ad_bytes,
            ..Self::default()
        };
        if ext {
            fe.blocks_recorded = le64(b, 72);
            fe.atime = timestamp(b, 80);
            fe.mtime = timestamp(b, 92);
            fe.ctime = timestamp(b, 104);
            fe.attr_time = timestamp(b, 116);
            fe.unique_id = le64(b, 200);
        } else {
            fe.blocks_recorded = le64(b, 64);
            fe.atime = timestamp(b, 72);
            fe.mtime = timestamp(b, 84);
            fe.attr_time = timestamp(b, 96);
            fe.unique_id = le64(b, 160);
        }
        Some(fe)
    }

    /// Allocation descriptor flavour (ICB flags bits 0–2).
    pub fn ad_flavour(&self) -> u16 {
        self.icb_flags & 7
    }

    /// Data embedded in the entry.
    pub fn is_embedded(&self) -> bool {
        self.ad_flavour() == ad_type::EMBEDDED
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.file_type == file_type::DIRECTORY || self.file_type == file_type::STREAM_DIR
    }
}

/// A File Identifier Descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fid {
    /// File characteristics.
    pub chars: u8,
    /// Decoded name (empty for the parent entry).
    pub name: String,
    /// ICB of the named entry.
    pub icb: LongAd,
    /// Byte offset within the directory.
    pub offset: u64,
    /// File version number.
    pub version: u16,
}

impl Fid {
    /// Deleted?
    pub fn is_deleted(&self) -> bool {
        self.chars & fid_char::DELETED != 0
    }

    /// Parent (`..`) entry?
    pub fn is_parent(&self) -> bool {
        self.chars & fid_char::PARENT != 0
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.chars & fid_char::DIRECTORY != 0
    }
}

/// Parses every FID in directory content `b`. Damaged descriptors are skipped by
/// resynchronising on the next 4-byte boundary.
pub fn parse_fids(b: &[u8]) -> Vec<Fid> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 38 <= b.len() {
        let rest = b.get(off..).unwrap_or_default();
        let ok = Tag::parse(rest).is_some_and(|t| t.id == tag::FID && t.checksum_ok);
        if !ok {
            off += 4;
            continue;
        }
        let l_fi = usize::from(u8_at(rest, 19));
        let l_iu = usize::from(le16(rest, 36));
        let total = (38 + l_iu + l_fi).div_ceil(4) * 4;
        if off + 38 + l_iu + l_fi > b.len() {
            break;
        }
        out.push(Fid {
            chars: u8_at(rest, 18),
            name: crate::desc::cs0(slice(rest, 38 + l_iu, l_fi)),
            icb: LongAd::parse(rest, 20),
            offset: off as u64,
            version: le16(rest, 16),
        });
        off += total;
    }
    out
}

/// Decodes UDF symlink path components (ECMA-167 4/14.16).
pub fn decode_symlink(b: &[u8]) -> Vec<u8> {
    let mut parts: Vec<String> = Vec::new();
    let mut absolute = false;
    let mut off = 0usize;
    while off + 4 <= b.len() {
        let ty = u8_at(b, off);
        let l = usize::from(u8_at(b, off + 1));
        let comp = slice(b, off + 4, l);
        match ty {
            1 | 2 => {
                absolute = true;
                parts.clear();
            }
            3 => parts.push("..".into()),
            4 => parts.push(".".into()),
            5 => parts.push(crate::desc::cs0(comp)),
            _ => {}
        }
        off += 4 + l;
    }
    let mut s = parts.join("/");
    if absolute {
        s.insert(0, '/');
    }
    s.into_bytes()
}

/// The parsed, device-independent description of a UDF volume.
#[derive(Debug, Clone)]
pub struct UdfMeta {
    /// The anchor used.
    pub anchor: Anchor,
    /// Recognition sequence identifiers.
    pub vrs: Vec<String>,
    /// Volume descriptors.
    pub vds: Vds,
    /// Metadata partition map: `(first metadata block, first physical block,
    /// blocks)`, partition-relative.
    pub meta_extents: Vec<(u64, u64, u64)>,
    /// Problems found while opening.
    pub warnings: Vec<String>,
}

impl UdfMeta {
    /// Locates and parses the volume on `dev`.
    pub fn open(dev: &dyn BlockDevice) -> Result<Self, String> {
        let anchor = find_anchor(dev).ok_or("no UDF anchor")?;
        let ss = anchor.sector;
        let vrs = vrs(dev, ss);
        let mut warnings = Vec::new();
        let mut vds = parse_vds(dev, ss, anchor.main.1, anchor.main.0);
        if !vds.has_lvd || vds.partitions.is_empty() {
            warnings.push("main volume descriptor sequence unusable; using the reserve".into());
            vds = parse_vds(dev, ss, anchor.reserve.1, anchor.reserve.0);
        }
        if !vds.has_lvd || vds.partitions.is_empty() {
            return Err("no logical volume or partition descriptor".into());
        }
        if vds.block_size == 0 || u64::from(vds.block_size) != ss {
            warnings.push(format!(
                "logical block size {} differs from sector size {ss}; using {ss}",
                vds.block_size
            ));
        }
        if vds.maps.is_empty() {
            vds.maps.push(PartMap::Physical {
                number: vds.partitions.first().map_or(0, |p| p.number),
            });
        }
        let mut m = Self {
            anchor,
            vrs,
            vds,
            meta_extents: Vec::new(),
            warnings,
        };
        let (ext, warn) = UdfVolume { dev, meta: &m }.metadata_partition();
        m.meta_extents = ext;
        m.warnings.extend(warn);
        Ok(m)
    }
}

/// A UDF volume: its description plus the device it lives on.
#[derive(Clone, Copy)]
pub struct UdfVolume<'a> {
    /// The device.
    pub dev: &'a dyn BlockDevice,
    /// The description.
    pub meta: &'a UdfMeta,
}

impl std::fmt::Debug for UdfVolume<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdfVolume")
            .field("meta", self.meta)
            .finish()
    }
}

impl std::ops::Deref for UdfVolume<'_> {
    type Target = UdfMeta;

    fn deref(&self) -> &UdfMeta {
        self.meta
    }
}

impl UdfVolume<'_> {
    fn metadata_partition(&self) -> (Vec<(u64, u64, u64)>, Vec<String>) {
        let mut warnings = Vec::new();
        let Some((number, file, mirror)) = self.vds.maps.iter().find_map(|m| match m {
            PartMap::Metadata {
                number,
                file,
                mirror,
            } => Some((*number, *file, *mirror)),
            _ => None,
        }) else {
            return (Vec::new(), warnings);
        };
        let Some(phys_ref) = self.vds.maps.iter().position(|m| {
            matches!(m, PartMap::Physical { number: n } | PartMap::Sparable { number: n } if *n == number)
        }) else {
            warnings.push("metadata partition without its physical partition".into());
            return (Vec::new(), warnings);
        };
        let phys_ref = u16::try_from(phys_ref).unwrap_or(0);
        for loc in [file, mirror] {
            let addr = LbAddr {
                lbn: loc,
                part: phys_ref,
            };
            let Some(fe) = self.read_fe(addr) else {
                warnings.push(format!("metadata file at block {loc} unreadable"));
                continue;
            };
            let (ext, _) = self.extents(&fe);
            let bs = self.block_size();
            let Some(pstart) = self.part_start(phys_ref) else {
                break;
            };
            let out: Vec<(u64, u64, u64)> = ext
                .iter()
                .filter_map(|e| {
                    let p = e.phys_offset?;
                    Some((
                        e.logical_offset / bs,
                        (p / bs).saturating_sub(pstart),
                        e.len.div_ceil(bs),
                    ))
                })
                .collect();
            if !out.is_empty() {
                return (out, warnings);
            }
        }
        (Vec::new(), warnings)
    }

    /// The device.
    pub fn dev(&self) -> &dyn BlockDevice {
        self.dev
    }

    /// Logical block (= sector) size.
    pub fn block_size(&self) -> u64 {
        self.anchor.sector
    }

    fn partition(&self, number: u16) -> Option<&Partition> {
        self.vds.partitions.iter().find(|p| p.number == number)
    }

    /// First sector of the physical partition behind map `part`.
    pub fn part_start(&self, part: u16) -> Option<u64> {
        self.part_sectors(part).map(|(start, _)| start)
    }

    /// Sectors `(first, count)` of the physical partition behind map `part`.
    pub fn part_sectors(&self, part: u16) -> Option<(u64, u64)> {
        match self.vds.maps.get(usize::from(part))? {
            PartMap::Physical { number }
            | PartMap::Sparable { number }
            | PartMap::Metadata { number, .. } => self
                .partition(*number)
                .map(|p| (u64::from(p.start), u64::from(p.length))),
            PartMap::Unsupported { .. } => None,
        }
    }

    /// Device sector of logical block `a`.
    pub fn sector_of(&self, a: LbAddr) -> Option<u64> {
        let map = self.vds.maps.get(usize::from(a.part))?;
        let lbn = u64::from(a.lbn);
        match map {
            PartMap::Physical { number } | PartMap::Sparable { number } => {
                let p = self.partition(*number)?;
                (lbn < u64::from(p.length)).then(|| u64::from(p.start) + lbn)
            }
            PartMap::Metadata { number, .. } => {
                let p = self.partition(*number)?;
                let &(m, phys, _) = self
                    .meta_extents
                    .iter()
                    .find(|&&(m, _, n)| lbn >= m && lbn < m + n)?;
                let rel = phys + (lbn - m);
                (rel < u64::from(p.length)).then(|| u64::from(p.start) + rel)
            }
            PartMap::Unsupported { .. } => None,
        }
    }

    /// Reads logical block `a`.
    pub fn read_block(&self, a: LbAddr) -> Option<Vec<u8>> {
        let s = self.sector_of(a)?;
        let bs = self.block_size();
        read_vec(self.dev(), s.checked_mul(bs)?, bs as usize, bs as usize)
    }

    /// Reads and validates the (Extended) File Entry at `a`.
    pub fn read_fe(&self, a: LbAddr) -> Option<FileEntry> {
        FileEntry::parse(&self.read_block(a)?, a)
    }

    /// Content extents of `fe` (sector-resolved; holes for unrecorded extents), and
    /// the number of damaged descriptors.
    pub fn extents(&self, fe: &FileEntry) -> (Vec<ExtentRun>, u32) {
        let bs = self.block_size();
        let mut out = Vec::new();
        let mut damaged = 0u32;
        let mut logical = 0u64;
        let flavour = fe.ad_flavour();
        let mut pending = parse_ads(&fe.ad_bytes, flavour, fe.addr.part);
        let mut aeds = 0usize;
        let mut count = 0usize;
        let mut i = 0usize;
        while i < pending.len() {
            let Some(ad) = pending.get(i).copied() else {
                break;
            };
            i += 1;
            count += 1;
            if count > MAX_ADS || logical >= fe.info_len {
                break;
            }
            if ad.kind == 3 {
                aeds += 1;
                if aeds > MAX_AED {
                    damaged += 1;
                    break;
                }
                match self
                    .read_block(ad.loc)
                    .filter(|b| Tag::parse(b).is_some_and(|t| t.id == tag::AED && t.checksum_ok))
                {
                    Some(b) => {
                        let l_ad = le32(&b, 20) as usize;
                        pending = parse_ads(slice(&b, 24, l_ad), flavour, ad.loc.part);
                        i = 0;
                    }
                    None => {
                        damaged += 1;
                        break;
                    }
                }
                continue;
            }
            let len = u64::from(ad.len);
            let phys = if ad.kind == 0 {
                match self.sector_of(ad.loc) {
                    Some(s) => Some(s * bs),
                    None => {
                        damaged += 1;
                        None
                    }
                }
            } else {
                None
            };
            push_run(&mut out, logical, phys, len);
            logical = logical.saturating_add(len);
        }
        (out, damaged)
    }

    /// Reads up to `max` bytes of `fe`'s content.
    pub fn read_content(&self, fe: &FileEntry, max: u64) -> Vec<u8> {
        let len = fe.info_len.min(max);
        if fe.is_embedded() {
            let n = usize::try_from(len).unwrap_or(0).min(fe.ad_bytes.len());
            return fe.ad_bytes.get(..n).unwrap_or_default().to_vec();
        }
        let (ext, _) = self.extents(fe);
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        let n = bib_fs::read_from_extents(self.dev(), &ext, fe.info_len, 0, &mut buf).unwrap_or(0);
        buf.truncate(n);
        buf
    }

    /// Root directory ICB and the file set identifier from the File Set Descriptor.
    pub fn file_set(&self) -> Option<(LbAddr, String, Option<i64>)> {
        let a = self.vds.fsd.loc;
        let b = self.read_block(a)?;
        Tag::expect(&b, tag::FSD, Some(a.lbn))?;
        let root = LongAd::parse(&b, 400).loc;
        Some((root, dstring(slice(&b, 304, 32)), timestamp(&b, 16)))
    }

    /// Allocation map of every physical partition with a Space Bitmap Descriptor
    /// (one bit per block, set = in use); `None` when no partition has one.
    pub fn bitmap(&self) -> Option<BlockBitmap> {
        let bs = self.block_size();
        let with_bitmap = self.vds.partitions.iter().filter(|p| p.bitmap.is_some());
        let first = with_bitmap.clone().map(|p| u64::from(p.start)).min()?;
        let end = with_bitmap
            .map(|p| u64::from(p.start) + u64::from(p.length))
            .max()?;
        let mut bm = BlockBitmap::new_bounded(
            first.checked_mul(bs)?,
            u32::try_from(bs).ok()?,
            end - first,
            true,
            self.dev().len(),
        )
        .ok()?;
        let mut any = false;
        for p in &self.vds.partitions {
            let Some((len, pos)) = p.bitmap else { continue };
            let start = u64::from(p.start);
            let Some(b) = read_vec(
                self.dev(),
                (start + u64::from(pos)) * bs,
                (len as usize).min(64 << 20),
                64 << 20,
            ) else {
                continue;
            };
            if Tag::expect(&b, tag::SBD, Some(pos)).is_none() {
                continue;
            }
            let bits = u64::from(le32(&b, 16)).min(u64::from(p.length));
            let nbytes = (le32(&b, 20) as usize).min(b.len().saturating_sub(24));
            let inv: Vec<u8> = slice(&b, 24, nbytes).iter().map(|x| !x).collect();
            bm.copy_lsb_bytes(start - first, bits, &inv);
            any = true;
        }
        any.then_some(bm)
    }

    /// Partition references that hold files (everything but unsupported maps).
    pub fn readable_parts(&self) -> Vec<(u16, u64)> {
        self.vds
            .maps
            .iter()
            .enumerate()
            .filter_map(|(i, m)| {
                let len = match m {
                    PartMap::Physical { number } | PartMap::Sparable { number } => {
                        u64::from(self.partition(*number)?.length)
                    }
                    PartMap::Metadata { .. } => self
                        .meta_extents
                        .iter()
                        .map(|&(m, _, n)| m + n)
                        .max()
                        .unwrap_or(0),
                    PartMap::Unsupported { .. } => return None,
                };
                Some((u16::try_from(i).ok()?, len))
            })
            .collect()
    }

    /// The single allocation-descriptor type that applies to `ad` (for diagnostics).
    pub fn ad_kind_name(ad: &Ad) -> &'static str {
        match ad.kind {
            0 => "recorded",
            1 => "allocated",
            2 => "sparse",
            _ => "continuation",
        }
    }
}
