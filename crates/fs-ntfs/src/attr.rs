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

/// A `$REPARSE_POINT` value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReparsePoint {
    /// Reparse tag.
    pub tag: u32,
    /// Link target for symbolic links and junctions.
    pub target: Option<String>,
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
    Some(ReparsePoint { tag, target })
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
}
