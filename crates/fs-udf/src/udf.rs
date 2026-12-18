//! UDF volume structure (ECMA-167 parts 3 and 4 as profiled by OSTA UDF 1.02–2.60).

use std::collections::{HashMap, HashSet};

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
/// Maximum sectors scanned backward from end of media/partition to locate a VAT ICB.
pub const VAT_SCAN_WINDOW: u64 = 4096;
/// Maximum VAT revisions followed via `prev_vat_icb`.
pub const MAX_VAT_REVISIONS: usize = 64;
/// Maximum byte length of a single VAT file.
pub const MAX_VAT_BYTES: u64 = 16 << 20;
/// Maximum byte length of a single Sparing Table.
pub const MAX_SPARING_TABLE_BYTES: usize = 1 << 20;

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
    /// Virtual Allocation Table (UDF 2.00+).
    pub const VAT: u8 = 248;
    /// Metadata partition file.
    pub const METADATA: u8 = 250;
    /// Metadata mirror file.
    pub const METADATA_MIRROR: u8 = 251;
}

/// One Volume Recognition Sequence identifier.
pub fn vrs(dev: &dyn BlockDevice, sector: u64) -> Vec<String> {
    vrs_at(dev, sector, 0)
}

/// Volume Recognition Sequence identifiers starting at `session_start_lba`.
pub fn vrs_at(dev: &dyn BlockDevice, sector: u64, session_start_lba: u64) -> Vec<String> {
    let step = sector.max(2048);
    let base = session_start_lba
        .saturating_mul(sector)
        .saturating_add(VRS_OFFSET);
    let mut out = Vec::new();
    for i in 0..64 {
        let Some(off) = base.checked_add(i * step) else {
            break;
        };
        let Some(b) = read_vec(dev, off, 7, 7) else {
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
    /// Sparable partition (UDF 1.50+, packet-level defect sparing).
    Sparable {
        /// Partition number.
        number: u16,
        /// Packet length in logical blocks (typically 32 for CD-RW, 16 for DVD-RW).
        packet_len: u16,
        /// Size of each sparing table in bytes.
        table_size: u32,
        /// Disc-absolute sector locations of redundant sparing tables (up to 4).
        table_locs: Vec<u32>,
    },
    /// Virtual partition (UDF 1.50+ write-once CD-R / DVD-R with VAT).
    Virtual {
        /// Underlying physical partition number.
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
    /// Unknown partition type.
    Unsupported {
        /// Partition type identifier.
        ident: String,
    },
}

/// One discovered Virtual Allocation Table revision (UDF 1.50 or 2.00+).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VatRevision {
    /// Disc-absolute sector where this VAT's ICB (File Entry) is recorded.
    pub icb_sector: u32,
    /// 1-based chronological revision number (1 = oldest discovered, N = newest).
    pub revision_num: u32,
    /// Timestamp from the VAT's File Entry (ms since Unix epoch), if valid.
    pub timestamp: Option<i64>,
    /// Virtual LBN -> physical partition-relative LBN mapping (`0xFFFF_FFFF` = unmapped).
    pub entries: Vec<u32>,
    /// Logical volume identifier from the VAT header (UDF 2.00+), if present.
    pub lv_id: String,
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
                                let packet_len = le16(&b, off + 40);
                                let n_tables = usize::from(u8_at(&b, off + 42)).min(4);
                                let table_size = le32(&b, off + 44);
                                let mut table_locs = Vec::with_capacity(n_tables);
                                for k in 0..n_tables {
                                    let loc_off = off + 48 + k * 4;
                                    if loc_off + 4 <= off + ml {
                                        table_locs.push(le32(&b, loc_off));
                                    }
                                }
                                PartMap::Sparable {
                                    number,
                                    packet_len,
                                    table_size,
                                    table_locs,
                                }
                            } else if ident.contains("Virtual") {
                                PartMap::Virtual { number }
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

/// Finds an Anchor Volume Descriptor Pointer at sector 256, N-256, N-1, or 512 for each
/// candidate sector size.
pub fn find_anchor(dev: &dyn BlockDevice) -> Option<Anchor> {
    find_anchor_at(dev, 0, None)
}

/// Finds an Anchor Volume Descriptor Pointer for a session starting at `session_start_lba`
/// (and optionally ending at `session_end_lba`).
pub fn find_anchor_at(
    dev: &dyn BlockDevice,
    session_start_lba: u64,
    session_end_lba: Option<u64>,
) -> Option<Anchor> {
    let sizes: &[u64] = if session_start_lba > 0 {
        &[2048]
    } else {
        &SECTOR_SIZES
    };
    for &ss in sizes {
        let dev_sectors = dev.len() / ss;
        let end = session_end_lba.unwrap_or(dev_sectors).min(dev_sectors);
        if end <= session_start_lba {
            continue;
        }
        let mut candidates: Vec<u64> = Vec::with_capacity(4);
        if let Some(a256) = session_start_lba.checked_add(256) {
            if a256 < dev_sectors {
                candidates.push(a256);
            }
        }
        if end >= session_start_lba.saturating_add(256) {
            let n256 = end.saturating_sub(256);
            if n256 >= session_start_lba && n256 < dev_sectors && !candidates.contains(&n256) {
                candidates.push(n256);
            }
        }
        let last = end.saturating_sub(1);
        if last >= session_start_lba && last < dev_sectors && !candidates.contains(&last) {
            candidates.push(last);
        }
        if session_start_lba == 0 && 512 < dev_sectors && !candidates.contains(&512) {
            candidates.push(512);
        }
        for loc in candidates {
            let Some(off) = loc.checked_mul(ss) else {
                continue;
            };
            let Some(b) = read_vec(dev, off, ss as usize, ss as usize) else {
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
        Self::parse_with_alt_loc(b, addr, None)
    }

    /// Parses a File Entry allowing an alternate recorded `TagLocation` (e.g. physical
    /// LBN on UDF 1.50 Virtual Partitions).
    pub fn parse_with_alt_loc(b: &[u8], addr: LbAddr, alt_loc: Option<u32>) -> Option<Self> {
        let t = Tag::parse(b)?;
        let loc_ok = t.location == addr.lbn || alt_loc.is_some_and(|alt| t.location == alt);
        if !t.checksum_ok || !(t.id == tag::FE || t.id == tag::EFE) || !loc_ok {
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
    /// Disc-absolute starting LBA of the session containing this volume (`0` for single-session).
    pub session_start_lba: u64,
    /// Recognition sequence identifiers.
    pub vrs: Vec<String>,
    /// Volume descriptors.
    pub vds: Vds,
    /// Sparable partition packet remapping: `packet_base_lbn -> mapped_disc_sector`.
    pub sparing_map: HashMap<u32, u32>,
    /// Sparable partition packet length in logical blocks (`0` if unused).
    pub sparing_packet_len: u32,
    /// Active Virtual Allocation Table entries (`virtual_lbn -> physical_lbn`).
    pub vat_entries: Vec<u32>,
    /// All discovered VAT revisions in chronological order (oldest first, newest last).
    pub vat_history: Vec<VatRevision>,
    /// Disc-absolute sector of the currently active VAT ICB, if any.
    pub active_vat_sector: Option<u32>,
    /// Metadata partition map: `(first metadata block, first physical block,
    /// blocks)`, partition-relative.
    pub meta_extents: Vec<(u64, u64, u64)>,
    /// Problems found while opening.
    pub warnings: Vec<String>,
}

/// A parsed UDF Sparing Table copy.
struct ParsedSparingTable {
    crc_ok: bool,
    seq: u32,
    entries: Vec<(u32, u32)>,
}

/// Parses a single Sparing Table buffer at disc sector `loc`.
fn parse_sparing_table(b: &[u8], loc: u32) -> Option<ParsedSparingTable> {
    if b.len() < 56 {
        return None;
    }
    let t = Tag::parse(b)?;
    if t.id != 0 || !t.checksum_ok || t.location != loc {
        return None;
    }
    let ident = regid_ident(b, 16);
    if !ident.contains("Sparing Table") {
        return None;
    }
    let count = usize::from(le16(b, 48));
    let seq = le32(b, 52);
    let max_entries = b.len().saturating_sub(56) / 8;
    let take = count.min(max_entries);
    let mut entries = Vec::with_capacity(take);
    for i in 0..take {
        let off = 56 + i * 8;
        let orig_lbn = le32(b, off);
        let mapped_sector = le32(b, off + 4);
        // 0xFFFF_FFFF = available spare packet, 0xFFFF_FFF0 = defective spare packet.
        if orig_lbn >= 0xFFFF_FFF0 {
            continue;
        }
        entries.push((orig_lbn, mapped_sector));
    }
    Some(ParsedSparingTable {
        crc_ok: t.crc_ok,
        seq,
        entries,
    })
}

/// Loads sparing tables for any [`PartMap::Sparable`] in `vds.maps`.
fn load_sparing_tables(
    dev: &dyn BlockDevice,
    ss: u64,
    maps: &[PartMap],
) -> (HashMap<u32, u32>, u32, Vec<String>) {
    let mut sparing_map = HashMap::new();
    let mut sparing_packet_len = 0u32;
    let mut warnings = Vec::new();
    for m in maps {
        let PartMap::Sparable {
            packet_len,
            table_size,
            table_locs,
            ..
        } = m
        else {
            continue;
        };
        if *packet_len > 0 {
            sparing_packet_len = u32::from(*packet_len);
        }
        let read_len = usize::try_from((*table_size).max(ss as u32))
            .unwrap_or(ss as usize)
            .min(MAX_SPARING_TABLE_BYTES);
        let mut best: Option<ParsedSparingTable> = None;
        for &loc in table_locs {
            if loc == 0 {
                continue;
            }
            let Some(off) = u64::from(loc).checked_mul(ss) else {
                continue;
            };
            let Some(b) = read_vec(dev, off, read_len, MAX_SPARING_TABLE_BYTES) else {
                continue;
            };
            if let Some(parsed) = parse_sparing_table(&b, loc) {
                if best
                    .as_ref()
                    .is_none_or(|b| (parsed.crc_ok, parsed.seq) > (b.crc_ok, b.seq))
                {
                    best = Some(parsed);
                }
            }
        }
        match best {
            Some(table) => {
                for (orig, mapped) in table.entries {
                    sparing_map.insert(orig, mapped);
                }
            }
            None if !table_locs.is_empty() => {
                warnings.push("sparable partition sparing tables unreadable".into());
            }
            None => {}
        }
    }
    (sparing_map, sparing_packet_len, warnings)
}

/// Reads the content of a VAT File Entry located in the physical partition starting at
/// `part_start`, without requiring `Partition::length` (which may be unfinalized).
fn read_vat_fe_content(
    dev: &dyn BlockDevice,
    ss: u64,
    part_start: u64,
    fe: &FileEntry,
) -> Option<Vec<u8>> {
    let len = usize::try_from(fe.info_len.min(MAX_VAT_BYTES)).ok()?;
    if fe.is_embedded() {
        let n = len.min(fe.ad_bytes.len());
        return Some(fe.ad_bytes.get(..n).unwrap_or_default().to_vec());
    }
    let flavour = fe.ad_flavour();
    let mut pending = parse_ads(&fe.ad_bytes, flavour, fe.addr.part);
    let mut aeds = 0usize;
    let mut i = 0usize;
    let mut out = Vec::with_capacity(len);
    let dev_sectors = dev.len() / ss.max(1);
    while i < pending.len() && out.len() < len {
        let Some(ad) = pending.get(i).copied() else {
            break;
        };
        i += 1;
        if ad.kind == 3 {
            aeds += 1;
            if aeds > MAX_AED {
                break;
            }
            let sector = part_start.checked_add(u64::from(ad.loc.lbn))?;
            if sector >= dev_sectors {
                break;
            }
            let b = read_vec(dev, sector.checked_mul(ss)?, ss as usize, ss as usize)?;
            if !Tag::parse(&b).is_some_and(|t| t.id == tag::AED && t.checksum_ok) {
                break;
            }
            let l_ad = le32(&b, 20) as usize;
            pending = parse_ads(slice(&b, 24, l_ad), flavour, ad.loc.part);
            i = 0;
            continue;
        }
        let take = (ad.len as usize).min(len - out.len());
        if ad.kind == 0 {
            let sector = part_start.checked_add(u64::from(ad.loc.lbn))?;
            let off = sector.checked_mul(ss)?;
            let chunk = read_vec(dev, off, take, MAX_VAT_BYTES as usize)?;
            out.extend_from_slice(&chunk);
        } else {
            out.resize(out.len().saturating_add(take), 0);
        }
    }
    (out.len() == len).then_some(out)
}

/// Attempts to parse a VAT ICB (UDF 2.00+ `file_type == 248` or UDF 1.50 `file_type == 0 | 5`
/// with `*UDF Virtual Alloc Tbl` trailer) at partition-relative `phys_lbn`.
/// Returns `(VatRevision { revision_num: 0, .. }, prev_vat_icb)`.
fn parse_vat_icb(
    dev: &dyn BlockDevice,
    ss: u64,
    part_start: u64,
    phys_ref: u16,
    phys_lbn: u32,
    sector_buf: Option<&[u8]>,
) -> Option<(VatRevision, u32)> {
    let owned;
    let b = match sector_buf {
        Some(buf) => buf,
        None => {
            let sector = part_start.checked_add(u64::from(phys_lbn))?;
            owned = read_vec(dev, sector.checked_mul(ss)?, ss as usize, ss as usize)?;
            &owned
        }
    };
    let addr = LbAddr {
        lbn: phys_lbn,
        part: phys_ref,
    };
    let fe = FileEntry::parse(b, addr)?;
    let icb_sector = u32::try_from(part_start.checked_add(u64::from(phys_lbn))?).ok()?;
    let timestamp = fe.mtime.or(fe.ctime).or(fe.attr_time);

    if fe.file_type == file_type::VAT {
        if fe.info_len < 152 || fe.info_len > MAX_VAT_BYTES {
            return None;
        }
        let data = read_vat_fe_content(dev, ss, part_start, &fe)?;
        if data.len() < 152 {
            return None;
        }
        let header_len = usize::from(le16(&data, 0));
        if header_len < 152 || header_len > data.len() {
            return None;
        }
        let lv_id = dstring(slice(&data, 4, 128));
        let prev_vat_icb = le32(&data, 132);
        let entries: Vec<u32> = data
            .get(header_len..)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        return Some((
            VatRevision {
                icb_sector,
                revision_num: 0,
                timestamp,
                entries,
                lv_id,
            },
            prev_vat_icb,
        ));
    }

    if matches!(fe.file_type, 0 | file_type::FILE) {
        if fe.info_len < 36 || fe.info_len > MAX_VAT_BYTES || !(fe.info_len - 36).is_multiple_of(4)
        {
            return None;
        }
        let data = read_vat_fe_content(dev, ss, part_start, &fe)?;
        if data.len() < 36 {
            return None;
        }
        let trailer = data.len() - 36;
        if regid_ident(&data, trailer) != "*UDF Virtual Alloc Tbl" {
            return None;
        }
        let prev_vat_icb = le32(&data, trailer + 32);
        let entries: Vec<u32> = data
            .get(..trailer)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        return Some((
            VatRevision {
                icb_sector,
                revision_num: 0,
                timestamp,
                entries,
                lv_id: String::new(),
            },
            prev_vat_icb,
        ));
    }

    None
}

/// Discovers the newest valid VAT ICB by scanning backward from the end of recorded media
/// (capped at [`VAT_SCAN_WINDOW`] sectors) and walks its `prev_vat_icb` chain.
fn discover_vat(
    dev: &dyn BlockDevice,
    ss: u64,
    vds: &Vds,
    session_end_lba: Option<u64>,
) -> (Vec<u32>, Vec<VatRevision>, Option<u32>, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(part_num) = vds.maps.iter().find_map(|m| match m {
        PartMap::Virtual { number } => Some(*number),
        _ => None,
    }) else {
        return (Vec::new(), Vec::new(), None, warnings);
    };
    let Some(p) = vds.partitions.iter().find(|p| p.number == part_num) else {
        warnings.push("virtual partition without its underlying physical partition".into());
        return (Vec::new(), Vec::new(), None, warnings);
    };
    let phys_ref = vds
        .maps
        .iter()
        .position(|m| {
            matches!(
                m,
                PartMap::Physical { number: n } | PartMap::Sparable { number: n, .. } if *n == part_num
            )
        })
        .and_then(|i| u16::try_from(i).ok())
        .unwrap_or(0);

    let dev_sectors = dev.len() / ss.max(1);
    let p_start = u64::from(p.start);

    // Candidate end sectors to scan backward from (highest priority first).
    let mut ends: Vec<u64> = Vec::new();
    if let Some(se) = session_end_lba {
        let clamped = se.min(dev_sectors);
        if clamped > p_start {
            ends.push(clamped);
        }
    } else {
        if let Some(layout) = dev.optical_layout() {
            for s in layout.sessions.iter().rev() {
                if let Some(last_data) = layout
                    .tracks
                    .iter()
                    .rev()
                    .find(|t| t.session == s.number && t.mode.is_data())
                {
                    let e = last_data.end_lba().min(dev_sectors);
                    if e > p_start && !ends.contains(&e) {
                        ends.push(e);
                    }
                }
            }
        }
        if p.length != 0 && p.length != 0xFFFF_FFFF {
            let pe = p_start.saturating_add(u64::from(p.length)).min(dev_sectors);
            if pe > p_start && !ends.contains(&pe) {
                ends.push(pe);
            }
        }
        if dev_sectors > p_start && !ends.contains(&dev_sectors) {
            ends.push(dev_sectors);
        }
    }

    const CHUNK_SECTORS: u64 = 64;
    let ss_usize = ss as usize;
    let mut found: Option<(u32, VatRevision, u32)> = None;

    'outer: for end_s in ends {
        let low = end_s.saturating_sub(VAT_SCAN_WINDOW).max(p_start);
        let mut hi = end_s;
        while hi > low {
            let lo = hi.saturating_sub(CHUNK_SECTORS).max(low);
            let count = (hi - lo) as usize;
            let bytes = count.saturating_mul(ss_usize);
            if let Some(off) = lo.checked_mul(ss) {
                if let Some(chunk) = read_vec(dev, off, bytes, bytes) {
                    for idx in (0..count).rev() {
                        let sector = lo + idx as u64;
                        let Ok(phys_lbn) = u32::try_from(sector - p_start) else {
                            continue;
                        };
                        let sec_slice = slice(&chunk, idx * ss_usize, ss_usize);
                        let is_fe_tag = Tag::parse(sec_slice).is_some_and(|t| {
                            t.checksum_ok
                                && (t.id == tag::FE || t.id == tag::EFE)
                                && t.location == phys_lbn
                        });
                        if !is_fe_tag {
                            continue;
                        }
                        if let Some((rev, prev)) =
                            parse_vat_icb(dev, ss, p_start, phys_ref, phys_lbn, Some(sec_slice))
                        {
                            found = Some((phys_lbn, rev, prev));
                            break 'outer;
                        }
                    }
                }
            }
            hi = lo;
        }
    }

    let Some((first_lbn, first_rev, mut prev_icb)) = found else {
        warnings.push("virtual partition VAT ICB not found".into());
        return (Vec::new(), Vec::new(), None, warnings);
    };

    let mut seen: HashSet<u32> = HashSet::from([first_lbn]);
    let mut chain: Vec<VatRevision> = vec![first_rev];

    while chain.len() < MAX_VAT_REVISIONS && prev_icb != 0xFFFF_FFFF {
        if !seen.insert(prev_icb) {
            break;
        }
        let Some(sector) = p_start.checked_add(u64::from(prev_icb)) else {
            break;
        };
        if sector >= dev_sectors {
            break;
        }
        match parse_vat_icb(dev, ss, p_start, phys_ref, prev_icb, None) {
            Some((rev, next_prev)) => {
                chain.push(rev);
                prev_icb = next_prev;
            }
            None => break,
        }
    }

    // Order chronologically: oldest = revision 1, newest = revision N.
    chain.reverse();
    for (i, rev) in chain.iter_mut().enumerate() {
        rev.revision_num = (i + 1) as u32;
    }

    let (active_entries, active_sector) = match chain.last() {
        Some(newest) => (newest.entries.clone(), Some(newest.icb_sector)),
        None => (Vec::new(), None),
    };
    (active_entries, chain, active_sector, warnings)
}

impl UdfMeta {
    /// Locates and parses the volume on `dev`.
    pub fn open(dev: &dyn BlockDevice) -> Result<Self, String> {
        Self::open_at_session(dev, 0, None)
    }

    /// Locates and parses a UDF volume for a specific optical session starting at
    /// `session_start_lba` (and optionally ending at `session_end_lba`).
    pub fn open_at_session(
        dev: &dyn BlockDevice,
        session_start_lba: u64,
        session_end_lba: Option<u64>,
    ) -> Result<Self, String> {
        let anchor =
            find_anchor_at(dev, session_start_lba, session_end_lba).ok_or("no UDF anchor")?;
        let ss = anchor.sector;
        let mut vrs_ids = vrs_at(dev, ss, session_start_lba);
        if vrs_ids.is_empty() && session_start_lba > 0 {
            vrs_ids = vrs(dev, ss);
        }
        let vrs = vrs_ids;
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

        let (sparing_map, sparing_packet_len, spare_warn) = load_sparing_tables(dev, ss, &vds.maps);
        warnings.extend(spare_warn);

        let (vat_entries, vat_history, active_vat_sector, vat_warn) =
            discover_vat(dev, ss, &vds, session_end_lba);
        warnings.extend(vat_warn);
        if let Some(newest) = vat_history.last() {
            if !newest.lv_id.is_empty() {
                vds.lv_id = newest.lv_id.clone();
            }
        }

        let mut m = Self {
            anchor,
            session_start_lba,
            vrs,
            vds,
            sparing_map,
            sparing_packet_len,
            vat_entries,
            vat_history,
            active_vat_sector,
            meta_extents: Vec::new(),
            warnings,
        };
        let (ext, warn) = UdfVolume { dev, meta: &m }.metadata_partition();
        m.meta_extents = ext;
        m.warnings.extend(warn);
        Ok(m)
    }

    /// Discovers UDF sessions on `dev`, returning `(session_start_lba, UdfMeta)` pairs
    /// ordered from oldest session to newest session.
    pub fn discover_sessions(dev: &dyn BlockDevice) -> Vec<(u64, Self)> {
        let mut sessions: Vec<(u64, Self)> = Vec::new();
        let mut seen_anchors: HashSet<u64> = HashSet::new();
        if let Some(layout) = dev.optical_layout() {
            let mut spans: Vec<(u64, u64)> = Vec::new();
            for s in &layout.sessions {
                let first_data = layout
                    .tracks
                    .iter()
                    .find(|t| t.session == s.number && t.mode.is_data());
                let last_data = layout
                    .tracks
                    .iter()
                    .rev()
                    .find(|t| t.session == s.number && t.mode.is_data());
                if let (Some(first), Some(last)) = (first_data, last_data) {
                    spans.push((first.start_lba, last.end_lba()));
                }
            }
            if !spans.is_empty() {
                for (start_lba, end_lba) in spans {
                    if let Ok(m) = Self::open_at_session(dev, start_lba, Some(end_lba)) {
                        if seen_anchors.insert(m.anchor.location) {
                            sessions.push((start_lba, m));
                        }
                    }
                }
            }
        }
        if sessions.is_empty() {
            if let Ok(m) = Self::open(dev) {
                sessions.push((0, m));
            }
        }
        sessions.sort_by_key(|(start, _)| *start);
        sessions
    }

    /// Returns a cloned [`UdfMeta`] switched to the historical VAT revision recorded at
    /// `icb_sector`, if present in [`Self::vat_history`].
    pub fn with_vat(&self, icb_sector: u32) -> Option<Self> {
        let rev = self
            .vat_history
            .iter()
            .find(|r| r.icb_sector == icb_sector)?;
        let mut copy = self.clone();
        copy.vat_entries = rev.entries.clone();
        copy.active_vat_sector = Some(rev.icb_sector);
        if !rev.lv_id.is_empty() {
            copy.vds.lv_id = rev.lv_id.clone();
        }
        Some(copy)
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
            matches!(
                m,
                PartMap::Physical { number: n } | PartMap::Sparable { number: n, .. }
                    if *n == number
            )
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

    /// Returns the VAT-mapped physical partition-relative LBN for a virtual block, if any.
    fn vat_mapped_lbn(&self, a: LbAddr) -> Option<u32> {
        match self.vds.maps.get(usize::from(a.part))? {
            PartMap::Virtual { .. } => {
                let &mapped = self.vat_entries.get(usize::try_from(a.lbn).ok()?)?;
                (mapped != 0xFFFF_FFFF).then_some(mapped)
            }
            _ => None,
        }
    }

    /// First sector of the physical partition behind map `part`.
    pub fn part_start(&self, part: u16) -> Option<u64> {
        self.part_sectors(part).map(|(start, _)| start)
    }

    /// Sectors `(first, count)` of the physical partition behind map `part`.
    pub fn part_sectors(&self, part: u16) -> Option<(u64, u64)> {
        match self.vds.maps.get(usize::from(part))? {
            PartMap::Physical { number }
            | PartMap::Sparable { number, .. }
            | PartMap::Virtual { number }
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
            PartMap::Physical { number } => {
                let p = self.partition(*number)?;
                (p.length == 0xFFFF_FFFF || lbn < u64::from(p.length))
                    .then(|| u64::from(p.start).checked_add(lbn))
                    .flatten()
            }
            PartMap::Sparable {
                number, packet_len, ..
            } => {
                let p = self.partition(*number)?;
                if p.length != 0xFFFF_FFFF && lbn >= u64::from(p.length) {
                    return None;
                }
                let pl = u64::from(*packet_len).max(u64::from(self.sparing_packet_len));
                if pl > 0 && !self.sparing_map.is_empty() {
                    let off_in_pkt = lbn % pl;
                    let packet_base = lbn - off_in_pkt;
                    if let Ok(base32) = u32::try_from(packet_base) {
                        if let Some(&mapped) = self.sparing_map.get(&base32) {
                            return u64::from(mapped).checked_add(off_in_pkt);
                        }
                    }
                }
                u64::from(p.start).checked_add(lbn)
            }
            PartMap::Virtual { number } => {
                let p = self.partition(*number)?;
                let idx = usize::try_from(lbn).ok()?;
                let &mapped = self.vat_entries.get(idx)?;
                if mapped == 0xFFFF_FFFF {
                    return None;
                }
                u64::from(p.start).checked_add(u64::from(mapped))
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
        let alt_loc = self.vat_mapped_lbn(a);
        FileEntry::parse_with_alt_loc(&self.read_block(a)?, a, alt_loc)
    }

    /// Content extents of `fe` (sector-resolved; holes for unrecorded extents), and
    /// the number of damaged descriptors.
    pub fn extents(&self, fe: &FileEntry) -> (Vec<ExtentRun>, u32) {
        let bs = self.block_size().max(1);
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
            if ad.kind != 0 {
                push_run(&mut out, logical, None, len);
                logical = logical.saturating_add(len);
                continue;
            }
            let needs_per_block = match self.vds.maps.get(usize::from(ad.loc.part)) {
                Some(PartMap::Sparable { .. }) => !self.sparing_map.is_empty(),
                Some(PartMap::Virtual { .. } | PartMap::Metadata { .. }) => true,
                _ => false,
            };
            if needs_per_block && len > bs {
                let mut rem = len;
                let mut blk = 0u32;
                while rem > 0 {
                    let Some(lbn) = ad.loc.lbn.checked_add(blk) else {
                        damaged += 1;
                        break;
                    };
                    let take = rem.min(bs);
                    let loc = LbAddr {
                        lbn,
                        part: ad.loc.part,
                    };
                    let phys = match self.sector_of(loc) {
                        Some(s) => s.checked_mul(bs),
                        None => {
                            damaged += 1;
                            None
                        }
                    };
                    push_run(&mut out, logical, phys, take);
                    logical = logical.saturating_add(take);
                    rem -= take;
                    let Some(next_blk) = blk.checked_add(1) else {
                        if rem > 0 {
                            damaged += 1;
                        }
                        break;
                    };
                    blk = next_blk;
                }
            } else {
                let phys = match self.sector_of(ad.loc) {
                    Some(s) => s.checked_mul(bs),
                    None => {
                        damaged += 1;
                        None
                    }
                };
                push_run(&mut out, logical, phys, len);
                logical = logical.saturating_add(len);
            }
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
        let t = Tag::parse(&b)?;
        let alt_loc = self.vat_mapped_lbn(a);
        let loc_ok = t.location == a.lbn || alt_loc.is_some_and(|alt| t.location == alt);
        if t.id != tag::FSD || !t.checksum_ok || !loc_ok {
            return None;
        }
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
            let want = (len as usize).min(64 << 20);
            let sparable_part = (!self.sparing_map.is_empty())
                .then(|| {
                    self.vds
                        .maps
                        .iter()
                        .position(|m| {
                            matches!(m, PartMap::Sparable { number, .. } if *number == p.number)
                        })
                        .and_then(|i| u16::try_from(i).ok())
                })
                .flatten();
            let b = match sparable_part {
                Some(part) => {
                    let bs_usize = usize::try_from(bs).unwrap_or(0);
                    if bs_usize == 0 {
                        continue;
                    }
                    let blocks = (want as u64).div_ceil(bs);
                    let mut buf = Vec::with_capacity(want);
                    let mut ok = true;
                    for i in 0..blocks {
                        let Ok(i32_off) = u32::try_from(i) else {
                            ok = false;
                            break;
                        };
                        let Some(lbn) = pos.checked_add(i32_off) else {
                            ok = false;
                            break;
                        };
                        let Some(sec) = self.sector_of(LbAddr { lbn, part }) else {
                            ok = false;
                            break;
                        };
                        let take = (want - buf.len()).min(bs_usize);
                        let Some(off) = sec.checked_mul(bs) else {
                            ok = false;
                            break;
                        };
                        let Some(chunk) = read_vec(self.dev(), off, take, bs_usize) else {
                            ok = false;
                            break;
                        };
                        buf.extend_from_slice(&chunk);
                    }
                    if !ok {
                        continue;
                    }
                    buf
                }
                None => {
                    let Some(off) = start
                        .checked_add(u64::from(pos))
                        .and_then(|s| s.checked_mul(bs))
                    else {
                        continue;
                    };
                    let Some(buf) = read_vec(self.dev(), off, want, 64 << 20) else {
                        continue;
                    };
                    buf
                }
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
                    PartMap::Physical { number } | PartMap::Sparable { number, .. } => {
                        u64::from(self.partition(*number)?.length)
                    }
                    PartMap::Virtual { .. } => self.vat_entries.len() as u64,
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
