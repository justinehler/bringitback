//! Typed attribute values.

use crate::util::{slice, u16_at, u32_at, u64_at, u8_at, utf16le};

/// `$FILE_NAME` namespaces.
pub mod namespace {
    /// Case-sensitive POSIX name.
    pub const POSIX: u8 = 0;
    /// Long Win32 name (a separate DOS name exists).
    pub const WIN32: u8 = 1;
    /// 8.3 DOS name (a separate Win32 name exists).
    pub const DOS: u8 = 2;
    /// A name valid in both the Win32 and DOS namespaces.
    pub const WIN32_AND_DOS: u8 = 3;
}

/// How preferable a name in `ns` is for display (higher is better): Win32 names first,
/// then POSIX, then 8.3 DOS-only names.
pub fn namespace_rank(ns: u8) -> u8 {
    match ns {
        namespace::WIN32 | namespace::WIN32_AND_DOS => 3,
        namespace::POSIX => 2,
        namespace::DOS => 1,
        _ => 0,
    }
}

/// `$STANDARD_INFORMATION` (raw FILETIMEs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StandardInformation {
    /// Creation time.
    pub created: u64,
    /// Content modification time.
    pub modified: u64,
    /// MFT record change time.
    pub mft_modified: u64,
    /// Last access time.
    pub accessed: u64,
    /// DOS file attributes (`FILE_ATTRIBUTE_*`).
    pub file_attributes: u32,
}

/// Parses `$STANDARD_INFORMATION`.
pub fn parse_standard_information(v: &[u8]) -> Option<StandardInformation> {
    Some(StandardInformation {
        created: u64_at(v, 0x00)?,
        modified: u64_at(v, 0x08)?,
        mft_modified: u64_at(v, 0x10)?,
        accessed: u64_at(v, 0x18)?,
        file_attributes: u32_at(v, 0x20)?,
    })
}

/// `$FILE_NAME` (also the key of `$I30` index entries).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileName {
    /// File reference of the parent directory.
    pub parent_ref: u64,
    /// Creation time (FILETIME).
    pub created: u64,
    /// Modification time (FILETIME).
    pub modified: u64,
    /// MFT change time (FILETIME).
    pub mft_modified: u64,
    /// Access time (FILETIME).
    pub accessed: u64,
    /// Allocated size as of the last name update.
    pub allocated_size: u64,
    /// Real size as of the last name update.
    pub real_size: u64,
    /// DOS file attributes.
    pub flags: u32,
    /// Namespace ([`namespace`]).
    pub namespace: u8,
    /// The name.
    pub name: String,
}

/// Size of the fixed part of `$FILE_NAME`.
pub const FILE_NAME_HEADER: usize = 0x42;

/// Parses `$FILE_NAME`.
pub fn parse_file_name(v: &[u8]) -> Option<FileName> {
    let len = usize::from(u8_at(v, 0x40)?);
    let name = utf16le(slice(v, FILE_NAME_HEADER, len * 2)?);
    Some(FileName {
        parent_ref: u64_at(v, 0x00)?,
        created: u64_at(v, 0x08)?,
        modified: u64_at(v, 0x10)?,
        mft_modified: u64_at(v, 0x18)?,
        accessed: u64_at(v, 0x20)?,
        allocated_size: u64_at(v, 0x28)?,
        real_size: u64_at(v, 0x30)?,
        flags: u32_at(v, 0x38)?,
        namespace: u8_at(v, 0x41)?,
        name,
    })
}

/// One `$ATTRIBUTE_LIST` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrListEntry {
    /// Attribute type.
    pub type_code: u32,
    /// First VCN of the attribute instance.
    pub start_vcn: u64,
    /// Record holding the attribute instance.
    pub record_ref: u64,
    /// Attribute id.
    pub attr_id: u16,
    /// Attribute name.
    pub name: String,
}

/// Most entries parsed from one attribute list.
pub const MAX_ATTR_LIST_ENTRIES: usize = 65_536;

/// Parses an `$ATTRIBUTE_LIST` value, stopping at the first malformed entry.
pub fn parse_attribute_list(v: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while out.len() < MAX_ATTR_LIST_ENTRIES {
        let (Some(type_code), Some(len)) = (u32_at(v, off), u16_at(v, off + 4)) else {
            break;
        };
        let len = usize::from(len);
        if type_code == 0 || type_code == crate::record::attr_type::END || len < 0x1A {
            break;
        }
        let Some(e) = slice(v, off, len) else {
            break;
        };
        let name_len = usize::from(u8_at(e, 6).unwrap_or(0));
        let name_off = usize::from(u8_at(e, 7).unwrap_or(0));
        let name = if name_len == 0 {
            String::new()
        } else {
            match slice(e, name_off, name_len * 2) {
                Some(n) => utf16le(n),
                None => break,
            }
        };
        out.push(AttrListEntry {
            type_code,
            start_vcn: u64_at(e, 0x08).unwrap_or(0),
            record_ref: u64_at(e, 0x10).unwrap_or(0),
            attr_id: u16_at(e, 0x18).unwrap_or(0),
            name,
        });
        off += len;
    }
    out
}

/// `$VOLUME_INFORMATION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeInformation {
    /// NTFS major version.
    pub major: u8,
    /// NTFS minor version.
    pub minor: u8,
    /// Volume flags (`0x0001` = dirty).
    pub flags: u16,
}

/// Parses `$VOLUME_INFORMATION`.
pub fn parse_volume_information(v: &[u8]) -> Option<VolumeInformation> {
    Some(VolumeInformation {
        major: u8_at(v, 0x08)?,
        minor: u8_at(v, 0x09)?,
        flags: u16_at(v, 0x0A)?,
    })
}

/// Reparse tag of symbolic links.
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// Reparse tag of junctions / mount points.
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// Reparse tag of Windows Overlay Filter (WOF / CompactOS / WIMBoot).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
/// Reparse tag of legacy OneDrive placeholders.
pub const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;
/// Base reparse tag for Windows Cloud Files placeholders (`0x9000_001A` .. `0x9000_F01A`).
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
/// Cloud Files placeholder variant 1.
pub const IO_REPARSE_TAG_CLOUD_1: u32 = 0x9000_101A;
/// Cloud Files placeholder variant 2.
pub const IO_REPARSE_TAG_CLOUD_2: u32 = 0x9000_201A;
/// Cloud Files placeholder variant 3.
pub const IO_REPARSE_TAG_CLOUD_3: u32 = 0x9000_301A;
/// Cloud Files placeholder variant 4.
pub const IO_REPARSE_TAG_CLOUD_4: u32 = 0x9000_401A;
/// Cloud Files placeholder variant 5.
pub const IO_REPARSE_TAG_CLOUD_5: u32 = 0x9000_501A;
/// Cloud Files placeholder variant 6.
pub const IO_REPARSE_TAG_CLOUD_6: u32 = 0x9000_601A;
/// Cloud Files placeholder variant 7.
pub const IO_REPARSE_TAG_CLOUD_7: u32 = 0x9000_701A;
/// Cloud Files placeholder variant 8.
pub const IO_REPARSE_TAG_CLOUD_8: u32 = 0x9000_801A;
/// Cloud Files placeholder variant 9.
pub const IO_REPARSE_TAG_CLOUD_9: u32 = 0x9000_901A;
/// Cloud Files placeholder variant A.
pub const IO_REPARSE_TAG_CLOUD_A: u32 = 0x9000_A01A;
/// Cloud Files placeholder variant B.
pub const IO_REPARSE_TAG_CLOUD_B: u32 = 0x9000_B01A;
/// Cloud Files placeholder variant C.
pub const IO_REPARSE_TAG_CLOUD_C: u32 = 0x9000_C01A;
/// Cloud Files placeholder variant D.
pub const IO_REPARSE_TAG_CLOUD_D: u32 = 0x9000_D01A;
/// Cloud Files placeholder variant E.
pub const IO_REPARSE_TAG_CLOUD_E: u32 = 0x9000_E01A;
/// Cloud Files placeholder variant F.
pub const IO_REPARSE_TAG_CLOUD_F: u32 = 0x9000_F01A;
/// Mask matching all `IO_REPARSE_TAG_CLOUD*` tags (`(tag & MASK) == IO_REPARSE_TAG_CLOUD`).
pub const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;

/// DOS file attribute: file data is not immediately available locally (offline).
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
/// DOS file attribute: cloud placeholder recalled on open.
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
/// DOS file attribute: cloud placeholder recalled on data access (OneDrive Files On-Demand).
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// WOF `WOF_CURRENT_VERSION` (`1`).
pub const WOF_VERSION_1: u32 = 1;
/// WOF `WOF_PROVIDER_FILE` (`2`, CompactOS / system-compressed file provider).
pub const WOF_PROVIDER_FILE: u32 = 2;
/// WOF `FILE_PROVIDER_CURRENT_VERSION` (`1`).
pub const FILE_PROVIDER_VERSION_1: u32 = 1;

/// Compression algorithm encoded in a WOF file-provider reparse point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WofAlgorithm {
    /// MS-XCA XPRESS Huffman with 4 KiB chunks (`0`).
    Xpress4K = 0,
    /// LZX with 32 KiB chunks (`1`).
    Lzx = 1,
    /// MS-XCA XPRESS Huffman with 8 KiB chunks (`2`).
    Xpress8K = 2,
    /// MS-XCA XPRESS Huffman with 16 KiB chunks (`3`).
    Xpress16K = 3,
}

impl WofAlgorithm {
    /// Decodes a `FileProviderCompressionAlgorithm` integer.
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Xpress4K),
            1 => Some(Self::Lzx),
            2 => Some(Self::Xpress8K),
            3 => Some(Self::Xpress16K),
            _ => None,
        }
    }

    /// Uncompressed chunk size in bytes.
    pub fn chunk_size(self) -> usize {
        match self {
            Self::Xpress4K => 4 * 1024,
            Self::Xpress8K => 8 * 1024,
            Self::Xpress16K => 16 * 1024,
            Self::Lzx => 32 * 1024,
        }
    }

    /// Stable lowercase identifier for metadata reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xpress4K => "xpress4k",
            Self::Lzx => "lzx",
            Self::Xpress8K => "xpress8k",
            Self::Xpress16K => "xpress16k",
        }
    }
}

/// Parsed WOF file-provider reparse payload (`IO_REPARSE_TAG_WOF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WofInfo {
    /// `WofVersion` (expected `1`).
    pub wof_version: u32,
    /// `WofProvider` (expected `2` = `WOF_PROVIDER_FILE`).
    pub wof_provider: u32,
    /// `FileProviderVersion` (expected `1`).
    pub file_provider_version: u32,
    /// Compression algorithm.
    pub algorithm: WofAlgorithm,
}

/// Parses the WOF file-provider reparse payload from a `$REPARSE_POINT` attribute value.
pub fn parse_wof_reparse_point(v: &[u8]) -> Option<WofInfo> {
    let tag = u32_at(v, 0)?;
    if tag != IO_REPARSE_TAG_WOF {
        return None;
    }
    let data_len = usize::from(u16_at(v, 4)?);
    if data_len < 16 || v.len() < 8 + 16 {
        return None;
    }
    let wof_version = u32_at(v, 8)?;
    let wof_provider = u32_at(v, 12)?;
    let file_provider_version = u32_at(v, 16)?;
    let algo_raw = u32_at(v, 20)?;
    if wof_version != WOF_VERSION_1
        || wof_provider != WOF_PROVIDER_FILE
        || file_provider_version != FILE_PROVIDER_VERSION_1
    {
        return None;
    }
    let algorithm = WofAlgorithm::from_u32(algo_raw)?;
    Some(WofInfo {
        wof_version,
        wof_provider,
        file_provider_version,
        algorithm,
    })
}

/// Returns `true` if `tag` is a Windows Cloud Files or OneDrive reparse tag.
pub fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD || tag == IO_REPARSE_TAG_ONEDRIVE
}

/// Returns a short provider label for a cloud reparse tag (`"onedrive"` or `"cloud_files"`).
pub fn cloud_provider_name(tag: u32) -> Option<&'static str> {
    if tag == IO_REPARSE_TAG_ONEDRIVE {
        Some("onedrive")
    } else if (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD {
        Some("cloud_files")
    } else {
        None
    }
}

/// Returns `true` if `file_attributes` carries `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` or
/// `FILE_ATTRIBUTE_OFFLINE`.
pub fn has_cloud_offline_attrs(file_attributes: u32) -> bool {
    (file_attributes & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE)) != 0
}

/// Returns `true` when an NTFS file looks like an online-only OneDrive / Cloud Files
/// placeholder stub: it carries a cloud reparse tag (or recall/offline attributes paired
/// with a cloud reparse tag) AND has no local allocated `$DATA` extents.
pub fn is_cloud_only_stub(
    reparse: Option<&ReparsePoint>,
    file_attributes: u32,
    has_local_data: bool,
) -> bool {
    let has_cloud_tag = reparse.is_some_and(|r| is_cloud_reparse_tag(r.tag));
    if !has_cloud_tag {
        return false;
    }
    !has_local_data || has_cloud_offline_attrs(file_attributes)
}

/// A `$REPARSE_POINT` value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReparsePoint {
    /// Reparse tag.
    pub tag: u32,
    /// Link target for symbolic links and junctions.
    pub target: Option<String>,
    /// Parsed WOF file-provider metadata when `tag == IO_REPARSE_TAG_WOF`.
    pub wof: Option<WofInfo>,
}

/// Parses `$REPARSE_POINT`.
pub fn parse_reparse_point(v: &[u8]) -> Option<ReparsePoint> {
    let tag = u32_at(v, 0)?;
    let path_base = match tag {
        IO_REPARSE_TAG_SYMLINK => Some(0x14),
        IO_REPARSE_TAG_MOUNT_POINT => Some(0x10),
        _ => None,
    };
    let target = path_base.and_then(|base| {
        let name = |o: usize, l: usize| {
            let (off, len) = (usize::from(u16_at(v, o)?), usize::from(u16_at(v, l)?));
            let s = utf16le(slice(v, base + off, len)?);
            (!s.is_empty()).then_some(s)
        };
        // Prefer the print name; fall back to the substitute name.
        name(0x0C, 0x0E).or_else(|| name(0x08, 0x0A))
    });
    let wof = parse_wof_reparse_point(v);
    Some(ReparsePoint { tag, target, wof })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn file_name_bounds() {
        let mut v = vec![0u8; FILE_NAME_HEADER + 6];
        v[0x40] = 3;
        v[0x41] = namespace::WIN32;
        v[0x42..].copy_from_slice(&[b'a', 0, b'b', 0, b'c', 0]);
        assert_eq!(parse_file_name(&v).unwrap().name, "abc");
        v[0x40] = 4;
        assert!(parse_file_name(&v).is_none());
        assert!(namespace_rank(namespace::WIN32) > namespace_rank(namespace::DOS));
        assert!(namespace_rank(namespace::POSIX) > namespace_rank(namespace::DOS));
    }

    #[test]
    fn attribute_list_stops_on_garbage() {
        assert!(parse_attribute_list(&[0xFF; 64]).is_empty());
        let mut e = vec![0u8; 0x20];
        e[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        e[4..6].copy_from_slice(&0x20u16.to_le_bytes());
        e[0x10..0x18].copy_from_slice(&42u64.to_le_bytes());
        let mut v = e.clone();
        v.extend_from_slice(&[0x80, 0, 0, 0, 0xFF, 0xFF]);
        let l = parse_attribute_list(&v);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].record_ref, 42);
    }

    #[test]
    fn parses_wof_reparse_point() {
        let mut v = vec![0u8; 24];
        v[0..4].copy_from_slice(&IO_REPARSE_TAG_WOF.to_le_bytes());
        v[4..6].copy_from_slice(&16u16.to_le_bytes());
        v[8..12].copy_from_slice(&WOF_VERSION_1.to_le_bytes());
        v[12..16].copy_from_slice(&WOF_PROVIDER_FILE.to_le_bytes());
        v[16..20].copy_from_slice(&FILE_PROVIDER_VERSION_1.to_le_bytes());
        v[20..24].copy_from_slice(&(WofAlgorithm::Lzx as u32).to_le_bytes());
        let rp = parse_reparse_point(&v).unwrap();
        assert_eq!(rp.tag, IO_REPARSE_TAG_WOF);
        let wof = rp.wof.unwrap();
        assert_eq!(wof.algorithm, WofAlgorithm::Lzx);
        assert_eq!(wof.algorithm.chunk_size(), 32 * 1024);

        // Unknown provider is rejected.
        v[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_reparse_point(&v).unwrap().wof.is_none());
    }

    #[test]
    fn detects_cloud_and_onedrive_stubs() {
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_CLOUD));
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_CLOUD_1));
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_CLOUD_F));
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_ONEDRIVE));
        assert!(!is_cloud_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(!is_cloud_reparse_tag(IO_REPARSE_TAG_WOF));

        let rp = ReparsePoint {
            tag: IO_REPARSE_TAG_CLOUD_3,
            target: None,
            wof: None,
        };
        assert!(is_cloud_only_stub(Some(&rp), 0, false));
        assert!(is_cloud_only_stub(
            Some(&rp),
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            true
        ));
        assert!(is_cloud_only_stub(Some(&rp), FILE_ATTRIBUTE_OFFLINE, true));
        assert!(!is_cloud_only_stub(Some(&rp), 0x20, true));
        assert!(!is_cloud_only_stub(None, FILE_ATTRIBUTE_OFFLINE, false));
    }
}
