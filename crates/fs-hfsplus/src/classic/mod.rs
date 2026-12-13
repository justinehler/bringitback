//! Classic HFS ("Mac OS Standard", signature `'BD'`): the master directory block, its
//! 512-byte B-trees with 8-bit key lengths, MacRoman names, catalog folder / file /
//! thread records, data-fork mapping through the extents overflow file and the volume
//! bitmap (Inside Macintosh: Files, chapter 2; TN1150 "HFS Wrapper").
//!
//! An MDB whose `drEmbedSigWord` is `'H+'` / `'HX'` is an HFS *wrapper* around an HFS+
//! volume and is handled by [`crate::volume`]; everything here concerns pure HFS
//! volumes. [`mounted`] turns an opened [`ClassicVolume`] into a [`bib_fs::MountedFs`].

pub mod mounted;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use bib_fs::{BibFsError, BlockBitmap, ExtentRun};
use bib_io::BlockDevice;

use crate::btree::{split_record_classic, BTree, Node, KIND_LEAF};
use crate::bytes::{be16, be32};
use crate::catalog::{CNID_CATALOG, CNID_EXTENTS, CNID_FIRST_USER, CNID_ROOT, CNID_ROOT_PARENT};
use crate::fs::{trim_runs, Geometry, FORK_DATA, FORK_RSRC};
use crate::volume::{Extent, HeaderSource, SIG_HFS, SIG_HFSPLUS, SIG_HFSX};

/// Byte offset of the master directory block.
pub const MDB_OFFSET: u64 = 1024;
/// Size of the MDB structure we read (one sector).
pub const MDB_SIZE: usize = 512;
/// Node size of every classic HFS B-tree.
pub const NODE_SIZE: usize = 512;
/// Longest classic HFS file name.
pub const MAX_NAME: usize = 31;
/// Longest classic HFS volume name.
pub const MAX_VOLUME_NAME: usize = 27;

/// Catalog record types (`cdrType`, the high byte of the first word).
pub mod rec_type {
    /// Folder record (`cdrDirRec`).
    pub const FOLDER: u8 = 1;
    /// File record (`cdrFilRec`).
    pub const FILE: u8 = 2;
    /// Folder thread record (`cdrThdRec`).
    pub const FOLDER_THREAD: u8 = 3;
    /// File thread record (`cdrFThdRec`).
    pub const FILE_THREAD: u8 = 4;
}

const FOLDER_SIZE: usize = 70;
const FILE_SIZE: usize = 102;
const THREAD_SIZE: usize = 46;
/// Earliest creation date accepted for carved records (1980, as for HFS+).
const MIN_PLAUSIBLE_DATE: u32 = 2_398_291_200;

/// MacRoman high half (0x80..=0xFF) → Unicode.
const MAC_ROMAN_HIGH: [char; 128] = [
    'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', //
    'ê', 'ë', 'í', 'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü', //
    '†', '°', '¢', '£', '§', '•', '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', //
    '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏', 'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø', //
    '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{A0}', 'À', 'Ã', 'Õ', 'Œ', 'œ', //
    '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€', '‹', '›', 'ﬁ', 'ﬂ', //
    '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô', //
    '\u{F8FF}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
];

/// One MacRoman byte → Unicode.
pub fn mac_roman_char(c: u8) -> char {
    if c.is_ascii() {
        char::from(c)
    } else {
        MAC_ROMAN_HIGH
            .get(usize::from(c - 0x80))
            .copied()
            .unwrap_or('\u{FFFD}')
    }
}

/// Decodes a MacRoman name for display. A `/` (legal in HFS names) is shown as `:`
/// (illegal in HFS names), as the Mac OS X kernel does, and control characters as
/// U+FFFD.
pub fn decode_mac_roman(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            b'/' => ':',
            c if c < 0x20 || c == 0x7F => '\u{FFFD}',
            c => mac_roman_char(c),
        })
        .collect()
}

/// Encodes `s` as MacRoman (`None` if a character has no MacRoman form).
pub fn encode_mac_roman(s: &str) -> Option<Vec<u8>> {
    s.chars()
        .map(|ch| {
            if ch.is_ascii() {
                u8::try_from(u32::from(ch)).ok()
            } else {
                MAC_ROMAN_HIGH
                    .iter()
                    .position(|&m| m == ch)
                    .and_then(|i| u8::try_from(i + 0x80).ok())
            }
        })
        .collect()
}

/// Parses a classic extent record (three `(start, count)` pairs of 16-bit values),
/// stopping at the first empty extent.
pub fn parse_ext_rec(b: &[u8], off: usize) -> Option<Vec<Extent>> {
    let mut v = Vec::with_capacity(3);
    for i in 0..3 {
        let start = be16(b, off + i * 4)?;
        let count = be16(b, off + i * 4 + 2)?;
        if count == 0 {
            break;
        }
        v.push(Extent {
            start_block: u32::from(start),
            block_count: u32::from(count),
        });
    }
    Some(v)
}

fn ext_blocks(e: &[Extent]) -> u64 {
    e.iter().map(|x| u64::from(x.block_count)).sum()
}

/// The master directory block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mdb {
    /// `'BD'`.
    pub signature: u16,
    /// Creation date (local time, seconds since 1904).
    pub create_date: u32,
    /// Last modification date (local time).
    pub modify_date: u32,
    /// Volume attributes (`drAtrb`).
    pub attributes: u16,
    /// Files in the root folder.
    pub root_files: u16,
    /// First sector of the volume bitmap.
    pub vbm_start: u16,
    /// Allocation blocks in the volume.
    pub total_blocks: u16,
    /// Allocation block size in bytes (a multiple of 512).
    pub block_size: u32,
    /// Default clump size.
    pub clump_size: u32,
    /// First sector of allocation block 0.
    pub alloc_start: u16,
    /// Next unused CNID.
    pub next_cnid: u32,
    /// Free allocation blocks.
    pub free_blocks: u16,
    /// Volume name (decoded).
    pub name: String,
    /// Last backup date.
    pub backup_date: u32,
    /// Mount write count.
    pub write_count: u32,
    /// Folders in the root folder.
    pub root_dirs: u16,
    /// Files on the volume.
    pub file_count: u32,
    /// Folders on the volume.
    pub dir_count: u32,
    /// Finder info words.
    pub finder_info: [u32; 8],
    /// Embedded volume signature (`'H+'` / `'HX'` for a wrapper, else 0).
    pub embed_sig: u16,
    /// Extents overflow file size.
    pub xt_size: u32,
    /// Extents overflow file extents.
    pub xt_extents: Vec<Extent>,
    /// Catalog file size.
    pub ct_size: u32,
    /// Catalog file first extents.
    pub ct_extents: Vec<Extent>,
}

/// MDB attribute: cleanly unmounted.
pub const ATTR_UNMOUNTED: u16 = 1 << 8;
/// MDB attribute: software lock.
pub const ATTR_SOFTWARE_LOCK: u16 = 1 << 15;

impl Mdb {
    /// Parses an MDB (no validation beyond length).
    pub fn parse(b: &[u8]) -> Option<Self> {
        let name_len = usize::from(*b.get(36)?).min(MAX_VOLUME_NAME);
        let mut finder_info = [0u32; 8];
        for (i, w) in finder_info.iter_mut().enumerate() {
            *w = be32(b, 92 + i * 4)?;
        }
        Some(Self {
            signature: be16(b, 0)?,
            create_date: be32(b, 2)?,
            modify_date: be32(b, 6)?,
            attributes: be16(b, 10)?,
            root_files: be16(b, 12)?,
            vbm_start: be16(b, 14)?,
            total_blocks: be16(b, 18)?,
            block_size: be32(b, 20)?,
            clump_size: be32(b, 24)?,
            alloc_start: be16(b, 28)?,
            next_cnid: be32(b, 30)?,
            free_blocks: be16(b, 34)?,
            name: decode_mac_roman(b.get(37..37 + name_len)?),
            backup_date: be32(b, 64)?,
            write_count: be32(b, 70)?,
            root_dirs: be16(b, 82)?,
            file_count: be32(b, 84)?,
            dir_count: be32(b, 88)?,
            finder_info,
            embed_sig: be16(b, 124)?,
            xt_size: be32(b, 130)?,
            xt_extents: parse_ext_rec(b, 134)?,
            ct_size: be32(b, 146)?,
            ct_extents: parse_ext_rec(b, 150)?,
        })
    }

    /// Reads and parses the MDB at device byte `off`.
    pub fn read_at(dev: &dyn BlockDevice, off: u64) -> Option<Self> {
        let mut b = [0u8; MDB_SIZE];
        dev.read_exact_at(off, &mut b).ok()?;
        Self::parse(&b)
    }

    /// `true` for an HFS wrapper embedding an HFS+ / HFSX volume.
    pub fn is_wrapper(&self) -> bool {
        self.embed_sig == SIG_HFSPLUS || self.embed_sig == SIG_HFSX
    }

    /// Where allocation blocks live.
    pub fn geometry(&self) -> Geometry {
        Geometry {
            base: u64::from(self.alloc_start) * 512,
            block_size: self.block_size,
            total_blocks: u32::from(self.total_blocks),
        }
    }

    /// Size of the volume in bytes (allocation area plus the two trailing sectors that
    /// hold the alternate MDB).
    pub fn volume_bytes(&self) -> u64 {
        u64::from(self.alloc_start) * 512
            + u64::from(self.total_blocks) * u64::from(self.block_size)
            + 1024
    }

    /// The 64-bit volume identifier (Finder info words 6–7), if set.
    pub fn volume_id(&self) -> Option<u64> {
        let id = (u64::from(self.finder_info[6]) << 32) | u64::from(self.finder_info[7]);
        (id != 0).then_some(id)
    }

    /// Checks that this is a self-consistent pure HFS MDB. `dev_len` is the number of
    /// bytes available from the start of the volume (`0`: unknown).
    pub fn validate(&self, dev_len: u64) -> Result<(), String> {
        if self.signature != SIG_HFS {
            return Err(format!("signature {:#06x}", self.signature));
        }
        if self.is_wrapper() {
            return Err("HFS wrapper around an HFS+ volume".into());
        }
        let bs = self.block_size;
        if bs == 0 || !bs.is_multiple_of(512) || bs > 1 << 24 {
            return Err(format!("invalid allocation block size {bs}"));
        }
        if self.total_blocks < 4 {
            return Err(format!("only {} allocation blocks", self.total_blocks));
        }
        if self.free_blocks > self.total_blocks {
            return Err("more free blocks than blocks".into());
        }
        if self.vbm_start < 3 || self.alloc_start <= self.vbm_start {
            return Err(format!(
                "bitmap at sector {} and allocation blocks at sector {}",
                self.vbm_start, self.alloc_start
            ));
        }
        let bitmap_sectors = u64::from(self.total_blocks).div_ceil(4096);
        if u64::from(self.vbm_start) + bitmap_sectors > u64::from(self.alloc_start) {
            return Err("volume bitmap overlaps the allocation blocks".into());
        }
        if self.ct_size == 0 || self.ct_extents.is_empty() {
            return Err("empty catalog file".into());
        }
        if self.xt_size == 0 || self.xt_extents.is_empty() {
            return Err("empty extents overflow file".into());
        }
        for (name, ext) in [("catalog", &self.ct_extents), ("extents", &self.xt_extents)] {
            if ext
                .iter()
                .any(|e| e.start_block + e.block_count > u32::from(self.total_blocks))
            {
                return Err(format!("{name} file extent past the end of the volume"));
            }
        }
        if u64::from(self.xt_size) > ext_blocks(&self.xt_extents) * u64::from(bs) {
            return Err("extents file larger than its allocation".into());
        }
        if !self.ct_size.is_multiple_of(512) || !self.xt_size.is_multiple_of(512) {
            return Err("B-tree file size is not a whole number of nodes".into());
        }
        if dev_len > 0 && self.volume_bytes() / 2 > dev_len {
            return Err(format!(
                "volume of {} bytes on a device of {dev_len} bytes",
                self.volume_bytes()
            ));
        }
        Ok(())
    }
}

/// A located classic MDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassicLocated {
    /// The MDB.
    pub mdb: Mdb,
    /// Which copy it came from.
    pub source: HeaderSource,
    /// Why the primary MDB was not used, if it was not.
    pub primary_error: Option<String>,
}

/// `true` if the primary MDB is a valid *pure* classic HFS MDB.
pub fn primary_is_classic(dev: &dyn BlockDevice) -> bool {
    Mdb::read_at(dev, MDB_OFFSET).is_some_and(|m| m.validate(dev.len()).is_ok())
}

/// Finds a pure classic HFS MDB: the primary at byte 1024, else the alternate in the
/// second-to-last sector of the volume / device. `None` for HFS wrappers.
pub fn locate(dev: &dyn BlockDevice) -> Option<ClassicLocated> {
    let dev_len = dev.len();
    let primary = Mdb::read_at(dev, MDB_OFFSET);
    let primary_error = match &primary {
        Some(m) if m.is_wrapper() => return None,
        Some(m) => match m.validate(dev_len) {
            Ok(()) => {
                return Some(ClassicLocated {
                    mdb: m.clone(),
                    source: HeaderSource::Primary,
                    primary_error: None,
                })
            }
            Err(e) => Some(e),
        },
        None => Some("unreadable".to_string()),
    };
    // Only fall back to the alternate when the primary is at least an HFS MDB or
    // unreadable/blank, so other filesystems are not misread.
    if let Some(m) = &primary {
        if m.signature != SIG_HFS && m.signature != 0 {
            return None;
        }
    }
    let mut candidates = vec![dev_len.saturating_sub(1024)];
    if let Some(m) = primary.as_ref().filter(|m| m.signature == SIG_HFS) {
        candidates.push(m.volume_bytes().saturating_sub(1024));
    }
    candidates.push((dev_len & !511).saturating_sub(1024));
    candidates.push((dev_len & !4095).saturating_sub(1024));
    candidates.dedup();
    for off in candidates {
        if off <= MDB_OFFSET || off.saturating_add(MDB_SIZE as u64) > dev_len {
            continue;
        }
        if let Some(m) = Mdb::read_at(dev, off) {
            if m.validate(off + 1024).is_ok() {
                return Some(ClassicLocated {
                    mdb: m,
                    source: HeaderSource::Alternate { offset: off },
                    primary_error: primary_error.or_else(|| Some("not found".into())),
                });
            }
        }
    }
    None
}

/// A classic catalog key: parent CNID plus MacRoman name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ClassicKey {
    /// Parent folder CNID (the item itself for thread records).
    pub parent_id: u32,
    /// MacRoman name bytes.
    pub name: Vec<u8>,
}

impl ClassicKey {
    /// Parses a catalog key (with its 8-bit length field). Returns the key and its
    /// total size.
    pub fn parse(k: &[u8]) -> Option<(Self, usize)> {
        let key_len = usize::from(*k.first()?);
        if key_len < 6 {
            return None;
        }
        let parent_id = be32(k, 2)?;
        let n = usize::from(*k.get(6)?);
        if n > MAX_NAME || 6 + n > key_len {
            return None;
        }
        let name = k.get(7..7 + n)?.to_vec();
        Some((Self { parent_id, name }, 1 + key_len))
    }

    /// Display form of the name.
    pub fn display_name(&self) -> String {
        decode_mac_roman(&self.name)
    }
}

/// `cdrDirRec`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassicFolder {
    /// Folder flags.
    pub flags: u16,
    /// Items directly inside.
    pub valence: u16,
    /// Folder CNID.
    pub folder_id: u32,
    /// Creation date (local seconds since 1904).
    pub create: u32,
    /// Modification date.
    pub modify: u32,
    /// Backup date.
    pub backup: u32,
    /// Finder `frFlags`.
    pub finder_flags: u16,
}

/// One fork of a `cdrFilRec`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassicFork {
    /// Logical end of file.
    pub logical: u32,
    /// Physical (allocated) length.
    pub physical: u32,
    /// First three extents.
    pub extents: Vec<Extent>,
}

impl ClassicFork {
    /// Allocation blocks of the whole fork.
    pub fn total_blocks(&self, block_size: u32) -> u64 {
        if block_size == 0 {
            return 0;
        }
        u64::from(self.physical).div_ceil(u64::from(block_size))
    }
}

/// `cdrFilRec`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassicFile {
    /// File flags (bit 0: locked, bit 1: thread record exists).
    pub flags: u8,
    /// Finder file type.
    pub file_type: u32,
    /// Finder creator.
    pub creator: u32,
    /// Finder flags.
    pub finder_flags: u16,
    /// File CNID.
    pub file_id: u32,
    /// Data fork.
    pub data: ClassicFork,
    /// Resource fork.
    pub rsrc: ClassicFork,
    /// Creation date (local seconds since 1904).
    pub create: u32,
    /// Modification date.
    pub modify: u32,
    /// Backup date.
    pub backup: u32,
}

/// `cdrThdRec` / `cdrFThdRec`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassicThread {
    /// Folder (rather than file) thread.
    pub folder: bool,
    /// Parent CNID of the item.
    pub parent_id: u32,
    /// The item's MacRoman name.
    pub name: Vec<u8>,
}

/// A classic catalog leaf record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassicRecord {
    /// Folder.
    Folder(ClassicFolder),
    /// File.
    File(ClassicFile),
    /// Folder or file thread.
    Thread(ClassicThread),
}

impl ClassicRecord {
    /// Parses record data (after the key). `strict` also requires the reserved byte
    /// after the type to be zero (for carving).
    pub fn parse(d: &[u8], strict: bool) -> Option<Self> {
        let ty = *d.first()?;
        if strict && *d.get(1)? != 0 {
            return None;
        }
        match ty {
            rec_type::FOLDER => {
                d.get(..FOLDER_SIZE)?;
                Some(Self::Folder(ClassicFolder {
                    flags: be16(d, 2)?,
                    valence: be16(d, 4)?,
                    folder_id: be32(d, 6)?,
                    create: be32(d, 10)?,
                    modify: be32(d, 14)?,
                    backup: be32(d, 18)?,
                    finder_flags: be16(d, 30)?,
                }))
            }
            rec_type::FILE => {
                d.get(..FILE_SIZE)?;
                Some(Self::File(ClassicFile {
                    flags: *d.get(2)?,
                    file_type: be32(d, 4)?,
                    creator: be32(d, 8)?,
                    finder_flags: be16(d, 12)?,
                    file_id: be32(d, 20)?,
                    data: ClassicFork {
                        logical: be32(d, 26)?,
                        physical: be32(d, 30)?,
                        extents: parse_ext_rec(d, 74)?,
                    },
                    rsrc: ClassicFork {
                        logical: be32(d, 36)?,
                        physical: be32(d, 40)?,
                        extents: parse_ext_rec(d, 86)?,
                    },
                    create: be32(d, 44)?,
                    modify: be32(d, 48)?,
                    backup: be32(d, 52)?,
                }))
            }
            rec_type::FOLDER_THREAD | rec_type::FILE_THREAD => {
                d.get(..THREAD_SIZE)?;
                let n = usize::from(*d.get(14)?);
                if n > MAX_NAME {
                    return None;
                }
                Some(Self::Thread(ClassicThread {
                    folder: ty == rec_type::FOLDER_THREAD,
                    parent_id: be32(d, 10)?,
                    name: d.get(15..15 + n)?.to_vec(),
                }))
            }
            _ => None,
        }
    }

    /// Size of the record data.
    pub fn data_size(&self) -> usize {
        match self {
            Self::Folder(_) => FOLDER_SIZE,
            Self::File(_) => FILE_SIZE,
            Self::Thread(_) => THREAD_SIZE,
        }
    }

    /// CNID of a folder or file record.
    pub fn cnid(&self) -> Option<u32> {
        match self {
            Self::Folder(f) => Some(f.folder_id),
            Self::File(f) => Some(f.file_id),
            Self::Thread(_) => None,
        }
    }

    /// Creation date of a folder or file record.
    pub fn create_date(&self) -> u32 {
        match self {
            Self::Folder(f) => f.create,
            Self::File(f) => f.create,
            Self::Thread(_) => 0,
        }
    }

    /// Newest of the record's dates.
    pub fn newest(&self) -> u32 {
        match self {
            Self::Folder(f) => f.create.max(f.modify).max(f.backup),
            Self::File(f) => f.create.max(f.modify).max(f.backup),
            Self::Thread(_) => 0,
        }
    }
}

/// Parses one keyed catalog leaf record starting at `off` of `buf`. Returns the key,
/// the record and the record's total length.
pub fn parse_record_at(
    buf: &[u8],
    off: usize,
    strict: bool,
) -> Option<(ClassicKey, ClassicRecord, usize)> {
    let rest = buf.get(off..)?;
    let (key, klen) = ClassicKey::parse(rest)?;
    let data_off = klen + (klen & 1);
    let rec = ClassicRecord::parse(rest.get(data_off..)?, strict)?;
    let total = data_off + rec.data_size();
    Some((key, rec, total))
}

/// A classic extents overflow record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassicOverflow {
    /// Fork type ([`FORK_DATA`] / [`FORK_RSRC`]).
    pub fork_type: u8,
    /// File CNID.
    pub file_id: u32,
    /// First file allocation block described.
    pub start_block: u32,
    /// The extents.
    pub extents: Vec<Extent>,
}

impl ClassicOverflow {
    /// Parses one extents-overflow leaf record.
    pub fn parse(rec: &[u8]) -> Option<Self> {
        let (k, d) = split_record_classic(rec)?;
        if *k.first()? != 7 {
            return None;
        }
        let fork_type = *k.get(1)?;
        if fork_type != FORK_DATA && fork_type != FORK_RSRC {
            return None;
        }
        Some(Self {
            fork_type,
            file_id: be32(k, 2)?,
            start_block: u32::from(be16(k, 6)?),
            extents: parse_ext_rec(d, 0)?,
        })
    }
}

/// Limits used to judge carved classic records.
#[derive(Debug, Clone, Copy)]
pub struct ClassicPlausibility {
    /// Allocation blocks in the volume.
    pub total_blocks: u32,
    /// Allocation block size.
    pub block_size: u32,
}

fn plausible_date(d: u32) -> bool {
    d == 0 || d >= MIN_PLAUSIBLE_DATE
}

fn name_ok(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= MAX_NAME && n.iter().all(|&c| c >= 0x20 && c != b':' && c != 0x7F)
}

impl ClassicPlausibility {
    fn fork_ok(&self, f: &ClassicFork) -> bool {
        let bs = u64::from(self.block_size);
        f.logical <= f.physical
            && u64::from(f.physical) % bs.max(1) == 0
            && ext_blocks(&f.extents) * bs <= u64::from(f.physical)
            && (f.physical == 0 || !f.extents.is_empty())
            && u64::from(f.physical) <= u64::from(self.total_blocks) * bs
            && f.extents
                .iter()
                .all(|e| e.start_block + e.block_count <= self.total_blocks)
    }

    /// Strict validation of a record found outside the live tree.
    pub fn record_ok(&self, key: &ClassicKey, rec: &ClassicRecord) -> bool {
        match rec {
            ClassicRecord::Folder(f) => {
                name_ok(&key.name)
                    && key.parent_id >= CNID_ROOT_PARENT
                    && (key.parent_id == CNID_ROOT_PARENT) == (f.folder_id == CNID_ROOT)
                    && (f.folder_id == CNID_ROOT || f.folder_id >= CNID_FIRST_USER)
                    && f.folder_id != key.parent_id
                    && f.create != 0
                    && plausible_date(f.create)
                    && plausible_date(f.modify)
            }
            ClassicRecord::File(f) => {
                name_ok(&key.name)
                    && key.parent_id >= CNID_ROOT
                    && f.file_id >= CNID_FIRST_USER
                    && f.file_id != key.parent_id
                    && f.create != 0
                    && plausible_date(f.create)
                    && plausible_date(f.modify)
                    && self.fork_ok(&f.data)
                    && self.fork_ok(&f.rsrc)
            }
            ClassicRecord::Thread(t) => {
                key.name.is_empty()
                    && key.parent_id >= CNID_ROOT
                    && t.parent_id >= CNID_ROOT_PARENT
                    && t.parent_id != key.parent_id
                    && name_ok(&t.name)
            }
        }
    }
}

/// Overflow records keyed by `(file id, fork type)` and start block.
pub type OverflowMap = HashMap<(u32, u8), BTreeMap<u32, Vec<Extent>>>;

/// Most extents-overflow records loaded from the live tree.
const MAX_OVERFLOW_RECORDS: usize = 1 << 20;

/// An opened classic HFS volume.
pub struct ClassicVolume {
    dev: Arc<dyn BlockDevice>,
    located: ClassicLocated,
    geo: Geometry,
    catalog: BTree,
    extents_tree: Option<BTree>,
    overflow: OverflowMap,
    warnings: Vec<String>,
    bitmap: Mutex<Option<Arc<BlockBitmap>>>,
}

impl std::fmt::Debug for ClassicVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassicVolume")
            .field("mdb", &self.located.mdb)
            .field("source", &self.located.source)
            .finish()
    }
}

impl ClassicVolume {
    /// Opens the classic HFS volume on `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self, BibFsError> {
        let located = locate(dev.as_ref())
            .ok_or_else(|| BibFsError::Corrupt("no usable HFS master directory block".into()))?;
        Self::open_located(dev, located)
    }

    /// Opens the volume described by `located`.
    pub fn open_located(
        dev: Arc<dyn BlockDevice>,
        located: ClassicLocated,
    ) -> Result<Self, BibFsError> {
        let mdb = &located.mdb;
        let geo = mdb.geometry();
        let mut warnings = Vec::new();
        if let (HeaderSource::Alternate { offset }, Some(e)) =
            (located.source, &located.primary_error)
        {
            warnings.push(format!(
                "primary master directory block unusable ({e}); using the alternate at byte {offset}"
            ));
        }
        let mut xt_runs = Vec::new();
        geo.push_runs(&mdb.xt_extents, 0, &mut xt_runs);
        let xt_size = u64::from(mdb.xt_size);
        let extents_tree = match BTree::open_classic(
            Arc::clone(&dev),
            Arc::new(trim_runs(xt_runs, xt_size)),
            xt_size,
        ) {
            Ok(t) => Some(t),
            Err(e) => {
                warnings.push(format!("extents overflow file unusable: {e}"));
                None
            }
        };
        let mut overflow = OverflowMap::new();
        if let Some(t) = &extents_tree {
            let mut w = Vec::new();
            let mut n = 0usize;
            'leaves: for leaf in t.leaf_nodes(&mut w) {
                let Ok(bytes) = t.read_node(leaf) else {
                    continue;
                };
                let Ok(node) = Node::parse(&bytes) else {
                    continue;
                };
                if node.desc.kind != KIND_LEAF {
                    continue;
                }
                for i in 0..node.len() {
                    if let Some(r) = node.record(i).and_then(ClassicOverflow::parse) {
                        overflow
                            .entry((r.file_id, r.fork_type))
                            .or_default()
                            .entry(r.start_block)
                            .or_insert(r.extents);
                        n += 1;
                        if n >= MAX_OVERFLOW_RECORDS {
                            break 'leaves;
                        }
                    }
                }
            }
            warnings.extend(w.into_iter().map(|w| format!("extents overflow: {w}")));
        }
        let ct_fork = ClassicFork {
            logical: mdb.ct_size,
            physical: mdb.ct_size,
            extents: mdb.ct_extents.clone(),
        };
        let (ct_runs, incomplete) =
            fork_runs_of(&geo, &overflow, None, CNID_CATALOG, FORK_DATA, &ct_fork);
        if incomplete {
            warnings.push("catalog file extents incomplete".into());
        }
        let ct_size = u64::from(mdb.ct_size);
        let catalog = BTree::open_classic(Arc::clone(&dev), Arc::new(ct_runs), ct_size)
            .map_err(|e| BibFsError::Corrupt(format!("catalog B-tree: {e}")))?;
        Ok(Self {
            dev,
            located,
            geo,
            catalog,
            extents_tree,
            overflow,
            warnings,
            bitmap: Mutex::new(None),
        })
    }

    /// The device.
    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.dev
    }

    /// The MDB in use.
    pub fn mdb(&self) -> &Mdb {
        &self.located.mdb
    }

    /// Where the MDB was found.
    pub fn located(&self) -> &ClassicLocated {
        &self.located
    }

    /// Allocation geometry.
    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// Problems found while opening.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The catalog B-tree.
    pub fn catalog(&self) -> &BTree {
        &self.catalog
    }

    /// The extents overflow B-tree, if usable.
    pub fn extents_tree(&self) -> Option<&BTree> {
        self.extents_tree.as_ref()
    }

    /// Live extents overflow records.
    pub fn overflow(&self) -> &OverflowMap {
        &self.overflow
    }

    /// Limits for carved records.
    pub fn plausibility(&self) -> ClassicPlausibility {
        ClassicPlausibility {
            total_blocks: self.geo.total_blocks,
            block_size: self.geo.block_size,
        }
    }

    /// The volume name.
    pub fn volume_name(&self) -> Option<String> {
        let n = &self.located.mdb.name;
        (!n.is_empty()).then(|| n.clone())
    }

    /// Content runs of a fork: inline extents, then overflow records (live, then
    /// `extra`), trimmed to the logical size. The flag is `true` when the overflow
    /// chain is incomplete.
    pub fn fork_runs(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &ClassicFork,
        use_live: bool,
        extra: Option<&BTreeMap<u32, Vec<Extent>>>,
    ) -> (Vec<ExtentRun>, bool) {
        let empty = OverflowMap::new();
        let live = if use_live { &self.overflow } else { &empty };
        fork_runs_of(&self.geo, live, extra, cnid, fork_type, fork)
    }

    /// The volume bitmap (cached): one bit per allocation block, MSB first.
    pub fn allocation_bitmap(&self) -> Result<Arc<BlockBitmap>, BibFsError> {
        let mut guard = self
            .bitmap
            .lock()
            .map_err(|_| BibFsError::Other("bitmap cache poisoned".into()))?;
        if let Some(b) = guard.as_ref() {
            return Ok(Arc::clone(b));
        }
        let total = u64::from(self.geo.total_blocks);
        let mut bm = BlockBitmap::new_bounded(
            self.geo.base,
            self.geo.block_size,
            total,
            false,
            self.dev.len(),
        )?;
        let total = bm.block_count();
        let need = usize::try_from(total.div_ceil(8)).unwrap_or(0);
        let mut buf = vec![0u8; need];
        let start = u64::from(self.located.mdb.vbm_start) * 512;
        let got = self.dev.read_at(start, &mut buf).unwrap_or(0);
        let mut run_start: Option<u64> = None;
        for (i, &byte) in buf.iter().take(got).enumerate() {
            for bit in 0..8u64 {
                let b = i as u64 * 8 + bit;
                if b >= total {
                    break;
                }
                let set = byte & (0x80 >> bit) != 0;
                match (set, run_start) {
                    (true, None) => run_start = Some(b),
                    (false, Some(s)) => {
                        bm.set_range(s, b - s, true);
                        run_start = None;
                    }
                    _ => {}
                }
            }
        }
        let covered = (got as u64 * 8).min(total);
        if let Some(s) = run_start {
            bm.set_range(s, covered - s, true);
        }
        if covered < total {
            bm.set_range(covered, total - covered, true);
        }
        let bm = Arc::new(bm);
        *guard = Some(Arc::clone(&bm));
        Ok(bm)
    }
}

/// Fork mapping shared by the volume and catalog bootstrap.
fn fork_runs_of(
    geo: &Geometry,
    live: &OverflowMap,
    extra: Option<&BTreeMap<u32, Vec<Extent>>>,
    cnid: u32,
    fork_type: u8,
    fork: &ClassicFork,
) -> (Vec<ExtentRun>, bool) {
    let mut out = Vec::new();
    let mut fb = geo.push_runs(&fork.extents, 0, &mut out);
    let want = fork.total_blocks(geo.block_size);
    let mut incomplete = false;
    if fb < want && cnid != CNID_EXTENTS {
        let live = live.get(&(cnid, fork_type));
        let mut steps = 0usize;
        while fb < want && steps < MAX_OVERFLOW_RECORDS {
            steps += 1;
            let key = u32::try_from(fb).unwrap_or(u32::MAX);
            let ext = live
                .and_then(|m| m.get(&key))
                .or_else(|| extra.and_then(|m| m.get(&key)));
            match ext {
                Some(e) if !e.is_empty() => fb = geo.push_runs(e, fb, &mut out),
                _ => {
                    incomplete = true;
                    break;
                }
            }
        }
    }
    (trim_runs(out, u64::from(fork.logical)), incomplete)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn mac_roman_round_trip() {
        let all: Vec<u8> = (0x20u8..=0xFF).filter(|&c| c != 0x7F).collect();
        let s: String = all.iter().map(|&c| mac_roman_char(c)).collect();
        assert_eq!(encode_mac_roman(&s).unwrap(), all);
        assert_eq!(decode_mac_roman(b"Caf\x8e"), "Café");
        assert_eq!(decode_mac_roman(b"a/b"), "a:b");
        assert_eq!(mac_roman_char(0xF0), '\u{F8FF}');
        assert_eq!(mac_roman_char(0xDB), '€');
    }

    #[test]
    fn key_and_record_limits() {
        let mut k = vec![8u8, 0, 0, 0, 0, 2, 2, b'h', b'i'];
        let (key, len) = ClassicKey::parse(&k).unwrap();
        assert_eq!(
            (key.parent_id, key.display_name(), len),
            (2, "hi".into(), 9)
        );
        k[6] = 3;
        assert!(ClassicKey::parse(&k).is_none());
        assert!(ClassicKey::parse(&[5, 0, 0, 0, 0, 2]).is_none());
        let mut thread = vec![0u8; THREAD_SIZE];
        thread[0] = rec_type::FOLDER_THREAD;
        thread[10..14].copy_from_slice(&2u32.to_be_bytes());
        thread[14] = 40;
        assert!(ClassicRecord::parse(&thread, false).is_none());
        thread[14] = 1;
        thread[15] = b'x';
        assert!(matches!(
            ClassicRecord::parse(&thread, true),
            Some(ClassicRecord::Thread(ClassicThread { folder: true, .. }))
        ));
        thread[1] = 1;
        assert!(ClassicRecord::parse(&thread, true).is_none());
    }

    #[test]
    fn mdb_rejects_wrapper_and_garbage() {
        assert!(Mdb::parse(&[0u8; 512]).unwrap().validate(1 << 20).is_err());
        let mut m = Mdb {
            signature: SIG_HFS,
            vbm_start: 3,
            alloc_start: 5,
            total_blocks: 100,
            block_size: 512,
            ct_size: 512,
            ct_extents: vec![Extent {
                start_block: 0,
                block_count: 1,
            }],
            xt_size: 512,
            xt_extents: vec![Extent {
                start_block: 1,
                block_count: 1,
            }],
            ..Mdb::default()
        };
        assert!(m.validate(1 << 20).is_ok());
        m.embed_sig = SIG_HFSPLUS;
        assert!(m.validate(1 << 20).is_err());
        m.embed_sig = 0;
        m.block_size = 1000;
        assert!(m.validate(1 << 20).is_err());
    }
}
