//! Catalog B-tree keys and records (TN1150, "Catalog File"): folders, files, folder and
//! file threads, UTF-16BE names and HFS timestamps.

use unicode_normalization::UnicodeNormalization;

use crate::bytes::{be16, be32};
use crate::volume::{ForkData, FORK_DATA_SIZE};

/// Parent of the root folder.
pub const CNID_ROOT_PARENT: u32 = 1;
/// The root folder.
pub const CNID_ROOT: u32 = 2;
/// The extents overflow file.
pub const CNID_EXTENTS: u32 = 3;
/// The catalog file.
pub const CNID_CATALOG: u32 = 4;
/// The bad allocation block file.
pub const CNID_BAD_BLOCKS: u32 = 5;
/// The allocation file.
pub const CNID_ALLOCATION: u32 = 6;
/// The startup file.
pub const CNID_STARTUP: u32 = 7;
/// The attributes file.
pub const CNID_ATTRIBUTES: u32 = 8;
/// First CNID available to user files and folders.
pub const CNID_FIRST_USER: u32 = 16;

/// Folder record type.
pub const REC_FOLDER: u16 = 1;
/// File record type.
pub const REC_FILE: u16 = 2;
/// Folder thread record type.
pub const REC_FOLDER_THREAD: u16 = 3;
/// File thread record type.
pub const REC_FILE_THREAD: u16 = 4;
/// Size of `HFSPlusCatalogFolder`.
pub const FOLDER_REC_SIZE: usize = 88;
/// Size of `HFSPlusCatalogFile`.
pub const FILE_REC_SIZE: usize = 248;

/// `UF_COMPRESSED` in `ownerFlags`: the file is decmpfs-compressed.
pub const UF_COMPRESSED: u8 = 0x20;

/// File type bits of `fileMode`.
pub mod mode {
    /// Type mask.
    pub const S_IFMT: u16 = 0o170000;
    /// Directory.
    pub const S_IFDIR: u16 = 0o040000;
    /// Regular file.
    pub const S_IFREG: u16 = 0o100000;
    /// Symbolic link.
    pub const S_IFLNK: u16 = 0o120000;
}

/// Name of the hidden folder holding hard-link targets (four NULs, then the text).
pub const PRIVATE_DIR_NAME: &str = "\0\0\0\0HFS+ Private Data";
/// Name of the hidden folder holding directory hard-link targets.
pub const DIR_PRIVATE_DIR_NAME: &str = ".HFS+ Private Directory Data\r";
/// File type of a file hard link (`'hlnk'`).
pub const HLNK_TYPE: u32 = 0x686C_6E6B;
/// Creator of a file hard link (`'hfs+'`).
pub const HFSPLUS_CREATOR: u32 = 0x6866_732B;

/// A catalog key: parent CNID plus UTF-16 name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CatalogKey {
    /// Parent folder CNID (the folder itself for thread records).
    pub parent_id: u32,
    /// Name in UTF-16 code units.
    pub name: Vec<u16>,
}

impl CatalogKey {
    /// Parses a key (with its 16-bit length field). Returns the key and its total size.
    pub fn parse(k: &[u8]) -> Option<(Self, usize)> {
        let key_len = usize::from(be16(k, 0)?);
        if !(6..=516).contains(&key_len) {
            return None;
        }
        let parent_id = be32(k, 2)?;
        let n = usize::from(be16(k, 6)?);
        if n > 255 || 6 + 2 * n > key_len {
            return None;
        }
        let mut name = Vec::with_capacity(n);
        for i in 0..n {
            name.push(be16(k, 8 + 2 * i)?);
        }
        Some((Self { parent_id, name }, 2 + key_len))
    }

    /// Display form of the name.
    pub fn display_name(&self) -> String {
        decode_name(&self.name)
    }
}

/// Decodes an HFS+ name for display: UTF-16 (stored decomposed) → NFC, with an on-disk
/// `/` shown as `:` (the kernel's POSIX view swaps the two) and NULs shown as `␀`.
pub fn decode_name(units: &[u16]) -> String {
    let s: String = char::decode_utf16(units.iter().copied())
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .map(|c| match c {
            '/' => ':',
            '\0' => '\u{2400}',
            c => c,
        })
        .collect();
    s.nfc().collect()
}

/// UTF-16 units of `s`.
pub fn encode_name(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `HFSPlusBSDInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BsdInfo {
    /// Owner uid.
    pub owner_id: u32,
    /// Group gid.
    pub group_id: u32,
    /// Admin (system) flags.
    pub admin_flags: u8,
    /// Owner (user) flags (`UF_*`).
    pub owner_flags: u8,
    /// POSIX mode.
    pub file_mode: u16,
    /// `iNodeNum` / `linkCount` / `rawDevice`.
    pub special: u32,
}

impl BsdInfo {
    fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            owner_id: be32(b, off)?,
            group_id: be32(b, off + 4)?,
            admin_flags: *b.get(off + 8)?,
            owner_flags: *b.get(off + 9)?,
            file_mode: be16(b, off + 10)?,
            special: be32(b, off + 12)?,
        })
    }
}

/// Dates shared by folder and file records (seconds since 1904, UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dates {
    /// Creation.
    pub create: u32,
    /// Content modification.
    pub content_mod: u32,
    /// Attribute modification.
    pub attribute_mod: u32,
    /// Access.
    pub access: u32,
    /// Backup.
    pub backup: u32,
}

impl Dates {
    fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            create: be32(b, 12)?,
            content_mod: be32(b, 16)?,
            attribute_mod: be32(b, 20)?,
            access: be32(b, 24)?,
            backup: be32(b, 28)?,
        })
    }

    /// The newest of the dates (to rank versions of a record).
    pub fn newest(&self) -> u32 {
        self.content_mod.max(self.attribute_mod).max(self.create)
    }
}

/// `HFSPlusCatalogFolder`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderRec {
    /// Flags.
    pub flags: u16,
    /// Number of direct children.
    pub valence: u32,
    /// The folder's CNID.
    pub folder_id: u32,
    /// Dates.
    pub dates: Dates,
    /// Permissions.
    pub bsd: BsdInfo,
}

/// `HFSPlusCatalogFile`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileRec {
    /// Flags.
    pub flags: u16,
    /// The file's CNID.
    pub file_id: u32,
    /// Dates.
    pub dates: Dates,
    /// Permissions.
    pub bsd: BsdInfo,
    /// Finder file type.
    pub file_type: u32,
    /// Finder creator.
    pub creator: u32,
    /// Data fork.
    pub data: ForkData,
    /// Resource fork.
    pub rsrc: ForkData,
}

impl FileRec {
    /// `true` if the file is decmpfs-compressed.
    pub fn is_compressed(&self) -> bool {
        self.bsd.owner_flags & UF_COMPRESSED != 0
    }

    /// `true` for a file hard link (the content lives in an `iNode<n>` file).
    pub fn is_hard_link(&self) -> bool {
        self.file_type == HLNK_TYPE && self.creator == HFSPLUS_CREATOR
    }

    /// `true` for a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.bsd.file_mode & mode::S_IFMT == mode::S_IFLNK
    }
}

/// A thread record: maps a CNID to its parent and name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThreadRec {
    /// `true` for a folder thread.
    pub folder: bool,
    /// Parent CNID.
    pub parent_id: u32,
    /// Name in UTF-16 code units.
    pub name: Vec<u16>,
}

/// A catalog leaf record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogRecord {
    /// A folder.
    Folder(FolderRec),
    /// A file.
    File(FileRec),
    /// A folder or file thread.
    Thread(ThreadRec),
}

impl CatalogRecord {
    /// Parses record data (after the key).
    pub fn parse(d: &[u8]) -> Option<Self> {
        match be16(d, 0)? {
            REC_FOLDER => {
                if d.len() < FOLDER_REC_SIZE {
                    return None;
                }
                Some(Self::Folder(FolderRec {
                    flags: be16(d, 2)?,
                    valence: be32(d, 4)?,
                    folder_id: be32(d, 8)?,
                    dates: Dates::parse(d)?,
                    bsd: BsdInfo::parse(d, 32)?,
                }))
            }
            REC_FILE => {
                if d.len() < FILE_REC_SIZE {
                    return None;
                }
                Some(Self::File(FileRec {
                    flags: be16(d, 2)?,
                    file_id: be32(d, 8)?,
                    dates: Dates::parse(d)?,
                    bsd: BsdInfo::parse(d, 32)?,
                    file_type: be32(d, 48)?,
                    creator: be32(d, 52)?,
                    data: ForkData::parse(d, 88)?,
                    rsrc: ForkData::parse(d, 88 + FORK_DATA_SIZE)?,
                }))
            }
            t @ (REC_FOLDER_THREAD | REC_FILE_THREAD) => {
                let parent_id = be32(d, 4)?;
                let n = usize::from(be16(d, 8)?);
                if n > 255 {
                    return None;
                }
                let mut name = Vec::with_capacity(n);
                for i in 0..n {
                    name.push(be16(d, 10 + 2 * i)?);
                }
                Some(Self::Thread(ThreadRec {
                    folder: t == REC_FOLDER_THREAD,
                    parent_id,
                    name,
                }))
            }
            _ => None,
        }
    }

    /// Size of the record data in bytes.
    pub fn data_size(&self) -> usize {
        match self {
            Self::Folder(_) => FOLDER_REC_SIZE,
            Self::File(_) => FILE_REC_SIZE,
            Self::Thread(t) => 10 + 2 * t.name.len(),
        }
    }

    /// The CNID the record describes (for threads: the key's parent id, supplied by
    /// the caller).
    pub fn cnid(&self) -> Option<u32> {
        match self {
            Self::Folder(f) => Some(f.folder_id),
            Self::File(f) => Some(f.file_id),
            Self::Thread(_) => None,
        }
    }
}

/// Earliest plausible timestamp (1980-01-01) in HFS seconds.
const MIN_PLAUSIBLE_DATE: u32 = 2_398_291_200;

/// `0` (unset) or 1980 onwards (HFS dates end in 2040).
fn plausible_date(d: u32) -> bool {
    d == 0 || d >= MIN_PLAUSIBLE_DATE
}

/// Limits used to judge carved records.
#[derive(Debug, Clone, Copy)]
pub struct Plausibility {
    /// Allocation blocks in the volume.
    pub total_blocks: u32,
    /// Allocation block size.
    pub block_size: u32,
}

impl Plausibility {
    fn fork_ok(&self, f: &ForkData) -> bool {
        let blocks: u64 = f.inline_blocks();
        if u64::from(f.total_blocks) < blocks {
            return false;
        }
        if f.logical_size > u64::from(f.total_blocks) * u64::from(self.block_size) {
            return false;
        }
        f.extents.iter().all(|e| {
            u64::from(e.start_block) + u64::from(e.block_count) <= u64::from(self.total_blocks)
        })
    }

    /// Strict validation of a record found outside the live tree (node slack, freed
    /// nodes, free space, journal), so random bytes are not reported as files.
    pub fn record_ok(&self, key: &CatalogKey, rec: &CatalogRecord) -> bool {
        match rec {
            CatalogRecord::Folder(f) => {
                !key.name.is_empty()
                    && key.parent_id >= CNID_ROOT_PARENT
                    && (f.folder_id == CNID_ROOT || f.folder_id >= CNID_FIRST_USER)
                    && f.folder_id != key.parent_id
                    && f.valence < (1 << 24)
                    && plausible_date(f.dates.create)
                    && plausible_date(f.dates.content_mod)
                    && f.dates.create != 0
                    && matches!(f.bsd.file_mode & mode::S_IFMT, 0 | mode::S_IFDIR)
                    && name_ok(&key.name)
            }
            CatalogRecord::File(f) => {
                !key.name.is_empty()
                    && key.parent_id >= CNID_ROOT
                    && f.file_id >= CNID_FIRST_USER
                    && f.file_id != key.parent_id
                    && plausible_date(f.dates.create)
                    && plausible_date(f.dates.content_mod)
                    && f.dates.create != 0
                    && f.bsd.file_mode & mode::S_IFMT != mode::S_IFDIR
                    && self.fork_ok(&f.data)
                    && self.fork_ok(&f.rsrc)
                    && name_ok(&key.name)
            }
            CatalogRecord::Thread(t) => {
                key.name.is_empty()
                    && key.parent_id >= CNID_ROOT
                    && t.parent_id >= CNID_ROOT_PARENT
                    && t.parent_id != key.parent_id
                    && !t.name.is_empty()
                    && name_ok(&t.name)
            }
        }
    }
}

/// Names must be valid UTF-16 without control characters (except the NULs of the
/// private folder name).
fn name_ok(units: &[u16]) -> bool {
    char::decode_utf16(units.iter().copied()).all(|c| match c {
        Ok(c) => c == '\0' || c == '\r' || !c.is_control(),
        Err(_) => false,
    })
}

/// Parses one keyed leaf record starting at `off` of `buf` (used for carving). Returns
/// the key, the record and the record's total length.
pub fn parse_record_at(buf: &[u8], off: usize) -> Option<(CatalogKey, CatalogRecord, usize)> {
    let rest = buf.get(off..)?;
    let (key, klen) = CatalogKey::parse(rest)?;
    let data_off = klen + (klen & 1);
    let rec = CatalogRecord::parse(rest.get(data_off..)?)?;
    let total = data_off + rec.data_size();
    Some((key, rec, total))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        // "e" + combining acute (NFD, as HFS+ stores it) → NFC "é".
        assert_eq!(decode_name(&[0x65, 0x301]), "\u{e9}");
        assert_eq!(decode_name(&encode_name("a/b")), "a:b");
        assert_eq!(decode_name(&[0xD800]), "\u{FFFD}");
        assert!(name_ok(&encode_name(PRIVATE_DIR_NAME)));
        assert!(!name_ok(&[0x7]));
    }

    #[test]
    fn key_parse_limits() {
        let mut k = vec![0u8, 10, 0, 0, 0, 2, 0, 2, 0, b'a', 0, b'b'];
        let (key, len) = CatalogKey::parse(&k).unwrap();
        assert_eq!(
            (key.parent_id, key.display_name(), len),
            (2, "ab".into(), 12)
        );
        k[7] = 3; // name longer than the key
        assert!(CatalogKey::parse(&k).is_none());
        assert!(CatalogKey::parse(&[0, 2]).is_none());
    }
}
