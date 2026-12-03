//! The update sequence number (USN) change journal, `$Extend\$UsnJrnl:$J`.
//!
//! `$J` is a sparse stream of `USN_RECORD_V2` / `USN_RECORD_V3` records, 8-byte aligned
//! and never crossing a 4 KiB page; the unused tail of a page is zero-filled. Old
//! records are released by turning the start of the stream into a sparse hole.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::record::{ref_record, ref_sequence};
use crate::util::{filetime_ms, slice, u16_at, u32_at, u64_at, utf16le};

/// Most records parsed from one journal.
pub const MAX_USN_RECORDS: usize = 1 << 20;
/// Largest record accepted.
const MAX_RECORD_LEN: usize = 0x1_0000;

/// `USN_REASON_*` flags.
pub mod reason {
    /// Data overwritten.
    pub const DATA_OVERWRITE: u32 = 0x0000_0001;
    /// Data extended.
    pub const DATA_EXTEND: u32 = 0x0000_0002;
    /// Data truncated.
    pub const DATA_TRUNCATION: u32 = 0x0000_0004;
    /// File or directory created.
    pub const FILE_CREATE: u32 = 0x0000_0100;
    /// File or directory deleted.
    pub const FILE_DELETE: u32 = 0x0000_0200;
    /// Renamed: this record carries the old name.
    pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
    /// Renamed: this record carries the new name.
    pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
    /// Basic information (times, attributes) changed.
    pub const BASIC_INFO_CHANGE: u32 = 0x0000_8000;
    /// Hard link added or removed.
    pub const HARD_LINK_CHANGE: u32 = 0x0001_0000;
    /// Named stream added, removed or renamed.
    pub const STREAM_CHANGE: u32 = 0x0020_0000;
    /// The file was closed.
    pub const CLOSE: u32 = 0x8000_0000;
}

const REASON_NAMES: &[(u32, &str)] = &[
    (0x0000_0001, "data_overwrite"),
    (0x0000_0002, "data_extend"),
    (0x0000_0004, "data_truncation"),
    (0x0000_0010, "named_data_overwrite"),
    (0x0000_0020, "named_data_extend"),
    (0x0000_0040, "named_data_truncation"),
    (0x0000_0100, "file_create"),
    (0x0000_0200, "file_delete"),
    (0x0000_0400, "ea_change"),
    (0x0000_0800, "security_change"),
    (0x0000_1000, "rename_old_name"),
    (0x0000_2000, "rename_new_name"),
    (0x0000_4000, "indexable_change"),
    (0x0000_8000, "basic_info_change"),
    (0x0001_0000, "hard_link_change"),
    (0x0002_0000, "compression_change"),
    (0x0004_0000, "encryption_change"),
    (0x0008_0000, "object_id_change"),
    (0x0010_0000, "reparse_point_change"),
    (0x0020_0000, "stream_change"),
    (0x0040_0000, "transacted_change"),
    (0x0080_0000, "integrity_change"),
    (0x8000_0000, "close"),
];

/// Names of the reason flags set in `r`.
pub fn reason_names(r: u32) -> Vec<&'static str> {
    REASON_NAMES
        .iter()
        .filter(|(bit, _)| r & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// One journal record (V2 or V3; V3 128-bit ids are truncated to their NTFS low half).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    /// Record format major version (2 or 3).
    pub major: u16,
    /// MFT reference of the file.
    pub file_ref: u64,
    /// MFT reference of the parent directory.
    pub parent_ref: u64,
    /// Update sequence number (byte offset in `$J`).
    pub usn: i64,
    /// FILETIME of the change.
    pub timestamp: u64,
    /// `USN_REASON_*` flags.
    pub reason: u32,
    /// File attributes.
    pub file_attributes: u32,
    /// File name at the time of the change.
    pub name: String,
}

/// Parses every plausible record in `buf`, resynchronizing on 8-byte boundaries after
/// zero padding or damage.
pub fn parse_usn_records(buf: &[u8], max: usize) -> Vec<UsnRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= buf.len() && out.len() < max.min(MAX_USN_RECORDS) {
        let len = u32_at(buf, pos).map_or(0, |l| l as usize);
        match parse_one(buf, pos, len) {
            Some(r) => {
                out.push(r);
                pos += len.div_ceil(8) * 8;
            }
            None => pos += 8,
        }
    }
    out
}

fn parse_one(buf: &[u8], pos: usize, len: usize) -> Option<UsnRecord> {
    if !(0x3C..=MAX_RECORD_LEN).contains(&len) || !len.is_multiple_of(8) {
        return None;
    }
    let r = slice(buf, pos, len)?;
    let major = u16_at(r, 4)?;
    let (file_ref, parent_ref, base) = match major {
        2 => (u64_at(r, 0x08)?, u64_at(r, 0x10)?, 0x18),
        3 if len >= 0x4C => (u64_at(r, 0x08)?, u64_at(r, 0x18)?, 0x28),
        _ => return None,
    };
    let name_len = usize::from(u16_at(r, base + 0x20)?);
    let name_off = usize::from(u16_at(r, base + 0x22)?);
    if name_off < base + 0x24 || !name_len.is_multiple_of(2) {
        return None;
    }
    let name = utf16le(slice(r, name_off, name_len)?);
    let usn = u64_at(r, base)? as i64;
    if usn < 0 {
        return None;
    }
    Some(UsnRecord {
        major,
        file_ref,
        parent_ref,
        usn,
        timestamp: u64_at(r, base + 0x08)?,
        reason: u32_at(r, base + 0x10)?,
        file_attributes: u32_at(r, base + 0x1C)?,
        name,
    })
}

/// What the journal says about one file (one record number + sequence number).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileHistory {
    /// Every reason flag seen.
    pub reasons: u32,
    /// Newest USN.
    pub last_usn: i64,
    /// FILETIME of the newest record.
    pub last_timestamp: u64,
    /// FILETIME of the deletion, if the journal saw one.
    pub deleted_at: Option<u64>,
    /// FILETIME of the creation, if the journal saw one.
    pub created_at: Option<u64>,
    /// Names the file had before renames, oldest first.
    pub old_names: Vec<String>,
    /// Name in the newest record.
    pub last_name: String,
    /// Parent reference in the newest record.
    pub last_parent_ref: u64,
    /// Number of records.
    pub records: u32,
}

impl FileHistory {
    /// JSON summary for `fs_meta`.
    pub fn to_json(&self) -> Value {
        json!({
            "reasons": reason_names(self.reasons),
            "last_usn": self.last_usn,
            "last_change_ms": filetime_ms(self.last_timestamp),
            "deleted_ms": self.deleted_at.and_then(filetime_ms),
            "created_ms": self.created_at.and_then(filetime_ms),
            "previous_names": self.old_names,
            "last_name": self.last_name,
            "last_parent_record": ref_record(self.last_parent_ref),
            "records": self.records,
        })
    }
}

/// A parsed journal, indexed by file.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    /// Records parsed.
    pub record_count: usize,
    /// Lowest USN seen.
    pub first_usn: i64,
    /// Highest USN seen.
    pub last_usn: i64,
    /// Newest timestamp (FILETIME).
    pub last_timestamp: u64,
    /// Oldest timestamp (FILETIME).
    pub first_timestamp: u64,
    /// Per-file history keyed by `(record, sequence)`.
    pub files: HashMap<(u64, u16), FileHistory>,
}

/// Most names remembered per file.
const MAX_OLD_NAMES: usize = 16;

impl Journal {
    /// Indexes `records`.
    pub fn build(records: &[UsnRecord]) -> Self {
        let mut j = Journal {
            record_count: records.len(),
            first_usn: i64::MAX,
            first_timestamp: u64::MAX,
            ..Journal::default()
        };
        let mut sorted: Vec<&UsnRecord> = records.iter().collect();
        sorted.sort_by_key(|r| r.usn);
        for r in sorted {
            j.first_usn = j.first_usn.min(r.usn);
            j.last_usn = j.last_usn.max(r.usn);
            j.first_timestamp = j.first_timestamp.min(r.timestamp);
            j.last_timestamp = j.last_timestamp.max(r.timestamp);
            let key = (ref_record(r.file_ref), ref_sequence(r.file_ref));
            let h = j.files.entry(key).or_default();
            h.records = h.records.saturating_add(1);
            h.reasons |= r.reason;
            if r.reason & reason::RENAME_OLD_NAME != 0
                && h.old_names.len() < MAX_OLD_NAMES
                && h.old_names.last() != Some(&r.name)
            {
                h.old_names.push(r.name.clone());
            }
            if r.reason & reason::FILE_DELETE != 0 {
                h.deleted_at = Some(r.timestamp);
            }
            if r.reason & reason::FILE_CREATE != 0 && h.created_at.is_none() {
                h.created_at = Some(r.timestamp);
            }
            h.last_usn = r.usn;
            h.last_timestamp = r.timestamp;
            h.last_name = r.name.clone();
            h.last_parent_ref = r.parent_ref;
        }
        if records.is_empty() {
            j.first_usn = 0;
            j.first_timestamp = 0;
        }
        j
    }

    /// History of the file in record `record` whose current sequence number is
    /// `sequence` (also matching the pre-deletion sequence of a freed record).
    pub fn lookup(&self, record: u64, sequence: u16, in_use: bool) -> Option<&FileHistory> {
        self.files.get(&(record, sequence)).or_else(|| {
            (!in_use)
                .then(|| self.files.get(&(record, sequence.wrapping_sub(1))))
                .flatten()
        })
    }
}

/// Builds a `USN_RECORD_V2` (used by tests and fixture generators).
pub fn encode_v2(
    file_ref: u64,
    parent_ref: u64,
    usn: i64,
    timestamp: u64,
    reason: u32,
    name: &str,
) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_len = units.len() * 2;
    let len = (0x3C + name_len).div_ceil(8) * 8;
    let mut r = vec![0u8; len];
    let mut put = |off: usize, bytes: &[u8]| {
        if let Some(d) = r.get_mut(off..off + bytes.len()) {
            d.copy_from_slice(bytes);
        }
    };
    put(0, &(len as u32).to_le_bytes());
    put(4, &2u16.to_le_bytes());
    put(0x08, &file_ref.to_le_bytes());
    put(0x10, &parent_ref.to_le_bytes());
    put(0x18, &usn.to_le_bytes());
    put(0x20, &timestamp.to_le_bytes());
    put(0x28, &reason.to_le_bytes());
    put(0x38, &(name_len as u16).to_le_bytes());
    put(0x3A, &0x3Cu16.to_le_bytes());
    for (i, u) in units.iter().enumerate() {
        put(0x3C + 2 * i, &u.to_le_bytes());
    }
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_v2_with_padding_and_garbage() {
        let a = encode_v2(
            (3 << 48) | 40,
            5,
            0,
            130_000_000_000_000_000,
            reason::FILE_CREATE,
            "a.txt",
        );
        let b = encode_v2(
            (3 << 48) | 40,
            5,
            4096,
            130_000_000_100_000_000,
            reason::FILE_DELETE | reason::CLOSE,
            "a.txt",
        );
        let mut buf = a.clone();
        buf.resize(4096, 0);
        buf.extend_from_slice(&b);
        buf.extend_from_slice(&[0xFF; 24]);
        let recs = parse_usn_records(&buf, 100);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].usn, 4096);
        let j = Journal::build(&recs);
        let h = j.lookup(40, 4, false).unwrap();
        assert!(h.deleted_at.is_some() && h.created_at.is_some());
        assert_eq!(
            reason_names(h.reasons),
            vec!["file_create", "file_delete", "close"]
        );
        assert!(j.lookup(40, 4, true).is_none());
        assert!(parse_usn_records(&[0xAB; 1000], 10).is_empty());
    }

    #[test]
    fn parses_v3() {
        let name: Vec<u8> = "b.txt".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (0x4C + name.len()).div_ceil(8) * 8;
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        r[0x08..0x10].copy_from_slice(&((7u64 << 48) | 99).to_le_bytes());
        r[0x18..0x20].copy_from_slice(&5u64.to_le_bytes());
        r[0x28..0x30].copy_from_slice(&800i64.to_le_bytes());
        r[0x30..0x38].copy_from_slice(&131_000_000_000_000_000u64.to_le_bytes());
        r[0x38..0x3C].copy_from_slice(&reason::FILE_DELETE.to_le_bytes());
        r[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[0x4A..0x4C].copy_from_slice(&0x4Cu16.to_le_bytes());
        r[0x4C..0x4C + name.len()].copy_from_slice(&name);
        let recs = parse_usn_records(&r, 10);
        assert_eq!(recs.len(), 1);
        let x = &recs[0];
        assert_eq!((x.major, x.usn, x.name.as_str()), (3, 800, "b.txt"));
        assert_eq!((ref_record(x.file_ref), ref_sequence(x.file_ref)), (99, 7));
        assert_eq!(ref_record(x.parent_ref), 5);
        assert_eq!(x.reason, reason::FILE_DELETE);
    }
}
