//! NTFS `$LogFile` (`RSTR` / `RCRD`) transaction journal parser and forensic miner.
//!
//! `$LogFile` (MFT record 2) is the NTFS Write-Ahead Log managed by the Log File Service
//! (LFS). Its unnamed `$DATA` stream consists of:
//! - Two restart pages (`RSTR`, primary and secondary) carrying page geometry, active
//!   client records, and the baseline log sequence number (`current_lsn`).
//! - Record pages (`RCRD`) storing chained `LFS_RECORD_HEADER` entries that may cross page
//!   boundaries and wrap around the circular log area.
//!
//! Each `LfsClientRecord` payload begins with an `NTFS_LOG_RECORD_HEADER` specifying
//! redo/undo operation codes and payload offsets. Mining both redo and undo payloads
//! recovers deleted or overwritten `$FILE_NAME` attributes (parent MFT reference,
//! filename, timestamps, file size) and attribute fragments even after an MFT slot has
//! been reused.

use std::collections::{HashMap, HashSet, VecDeque};

use bib_io::BlockDevice;
use serde_json::{json, Value};

use crate::attr::{namespace_rank, parse_file_name, FileName};
use crate::boot::BootSector;
use crate::fixup::apply_fixups;
use crate::mft::{read_non_resident, Mft};
use crate::record::{attr_type, ref_record, ref_sequence, AttrBody, ParseOptions};
use crate::util::{corrupt, filetime_ms, slice, u16_at, u32_at, u64_at, u8_at, utf16le, Result};

/// Signature of a `$LogFile` restart page.
pub const RSTR_MAGIC: &[u8; 4] = b"RSTR";
/// Signature of a `$LogFile` log record page.
pub const RCRD_MAGIC: &[u8; 4] = b"RCRD";
/// Default `$LogFile` page size (4 KiB).
pub const DEFAULT_PAGE_SIZE: usize = 4096;
/// Maximum `$LogFile` size read from disk (64 MiB).
pub const MAX_LOGFILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum LFS records walked in one `$LogFile`.
pub const MAX_LOG_RECORDS: usize = 512 * 1024;
/// Maximum payload bytes assembled for a single multi-page LFS record.
pub const MAX_RECORD_PAYLOAD: usize = 256 * 1024;
/// Maximum recovered `$FILE_NAME` entries retained.
pub const MAX_RECOVERED_NAMES: usize = 131_072;
/// Maximum attribute fragments retained.
pub const MAX_ATTR_FRAGMENTS: usize = 65_536;
/// Size of `LFS_RECORD_HEADER`.
pub const LFS_RECORD_HEADER_SIZE: usize = 0x30;
/// Minimum size of `NTFS_LOG_RECORD_HEADER`.
pub const NTFS_LOG_HEADER_SIZE: usize = 0x28;
/// `LFS_RECORD_TYPE`: client log record.
pub const LFS_RECORD_TYPE_CLIENT: u32 = 1;
/// `LFS_RECORD_TYPE`: client restart record.
pub const LFS_RECORD_TYPE_RESTART: u32 = 2;

/// NTFS `$LogFile` redo/undo operation codes (`NTFS_LOG_OPERATION`).
pub mod op {
    /// No operation (`0x00`).
    pub const NOOP: u16 = 0x00;
    /// Compensation log record (`0x01`).
    pub const COMPENSATION_LOG_RECORD: u16 = 0x01;
    /// Initialize MFT file record segment (`0x02`).
    pub const INITIALIZE_FILE_RECORD_SEGMENT: u16 = 0x02;
    /// Deallocate MFT file record segment (`0x03`).
    pub const DEALLOCATE_FILE_RECORD_SEGMENT: u16 = 0x03;
    /// Write end of file record segment (`0x04`).
    pub const WRITE_END_OF_FILE_RECORD_SEGMENT: u16 = 0x04;
    /// Create attribute (`0x05`).
    pub const CREATE_ATTRIBUTE: u16 = 0x05;
    /// Delete attribute (`0x06`).
    pub const DELETE_ATTRIBUTE: u16 = 0x06;
    /// Update resident value (`0x07`).
    pub const UPDATE_RESIDENT_VALUE: u16 = 0x07;
    /// Update non-resident value (`0x08`).
    pub const UPDATE_NON_RESIDENT_VALUE: u16 = 0x08;
    /// Update mapping pairs (`0x09`).
    pub const UPDATE_MAPPING_PAIRS: u16 = 0x09;
    /// Add `$INDEX_ROOT` entry (`0x0B`).
    pub const ADD_INDEX_ENTRY_ROOT: u16 = 0x0B;
    /// Delete `$INDEX_ROOT` entry (`0x0C`).
    pub const DELETE_INDEX_ENTRY_ROOT: u16 = 0x0C;
    /// Add `$INDEX_ALLOCATION` entry (`0x0D`).
    pub const ADD_INDEX_ENTRY_ALLOCATION: u16 = 0x0D;
    /// Delete `$INDEX_ALLOCATION` entry (`0x0E`).
    pub const DELETE_INDEX_ENTRY_ALLOCATION: u16 = 0x0E;
    /// Update `$FILE_NAME` in `$INDEX_ROOT` (`0x17`).
    pub const UPDATE_FILE_NAME_ROOT: u16 = 0x17;
    /// Update `$FILE_NAME` in `$INDEX_ALLOCATION` (`0x18`).
    pub const UPDATE_FILE_NAME_ALLOCATION: u16 = 0x18;

    /// Human-readable name for a log operation code.
    pub fn name(code: u16) -> &'static str {
        match code {
            NOOP => "Noop",
            COMPENSATION_LOG_RECORD => "CompensationLogRecord",
            INITIALIZE_FILE_RECORD_SEGMENT => "InitializeFileRecordSegment",
            DEALLOCATE_FILE_RECORD_SEGMENT => "DeallocateFileRecordSegment",
            WRITE_END_OF_FILE_RECORD_SEGMENT => "WriteEndOfFileRecordSegment",
            CREATE_ATTRIBUTE => "CreateAttribute",
            DELETE_ATTRIBUTE => "DeleteAttribute",
            UPDATE_RESIDENT_VALUE => "UpdateResidentValue",
            UPDATE_NON_RESIDENT_VALUE => "UpdateNonResidentValue",
            UPDATE_MAPPING_PAIRS => "UpdateMappingPairs",
            ADD_INDEX_ENTRY_ROOT => "AddIndexEntryRoot",
            DELETE_INDEX_ENTRY_ROOT => "DeleteIndexEntryRoot",
            ADD_INDEX_ENTRY_ALLOCATION => "AddIndexEntryAllocation",
            DELETE_INDEX_ENTRY_ALLOCATION => "DeleteIndexEntryAllocation",
            UPDATE_FILE_NAME_ROOT => "UpdateFileNameRoot",
            UPDATE_FILE_NAME_ALLOCATION => "UpdateFileNameAllocation",
            _ => "Other",
        }
    }
}

/// One LFS client record inside an `RSTR` restart area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartClient {
    /// Oldest LSN required by this client.
    pub oldest_lsn: u64,
    /// Client's own restart LSN.
    pub client_restart_lsn: u64,
    /// Sequence number of the client slot.
    pub seq_number: u16,
    /// Client name (typically `"NTFS"`).
    pub name: String,
}

/// Parsed `RSTR` restart page header and `LFS_RESTART_AREA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartArea {
    /// Page index this restart area came from (`0` = primary, `1` = secondary).
    pub page_index: usize,
    /// System page size in bytes.
    pub system_page_size: u32,
    /// Log page size in bytes (typically 4096).
    pub log_page_size: u32,
    /// LFS major version.
    pub major_version: i16,
    /// LFS minor version.
    pub minor_version: i16,
    /// Baseline current LSN recorded in the restart area.
    pub current_lsn: u64,
    /// Number of client slots.
    pub log_clients: u16,
    /// Restart flags (`0x0002` = cleanly unmounted on NTFS 3.1+).
    pub flags: u16,
    /// Sequence number bit width.
    pub seq_number_bits: u32,
    /// Total `$LogFile` size in bytes recorded by LFS.
    pub file_size: u64,
    /// Length of `LFS_RECORD_HEADER` (normally `0x30`).
    pub record_header_length: u16,
    /// Byte offset inside each `RCRD` page where log records start (normally `0x40`).
    pub log_page_data_offset: u16,
    /// Parsed client records.
    pub clients: Vec<RestartClient>,
}

/// Parsed `LFS_RECORD_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfsRecordHeader {
    /// Log Sequence Number of this record.
    pub this_lsn: u64,
    /// Previous LSN for the same client/transaction.
    pub client_previous_lsn: u64,
    /// Next LSN to undo in the transaction.
    pub client_undo_next_lsn: u64,
    /// Payload length in bytes.
    pub client_data_length: u32,
    /// Client sequence number.
    pub client_seq_number: u16,
    /// Client table index.
    pub client_index: u16,
    /// Record type (`1` = client record, `2` = client restart).
    pub record_type: u32,
    /// Transaction ID.
    pub transaction_id: u32,
    /// Flags (`0x0001` = spans multiple pages).
    pub flags: u16,
}

/// Parsed `NTFS_LOG_RECORD_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsLogRecordHeader {
    /// Redo operation code ([`op`]).
    pub redo_op: u16,
    /// Undo operation code ([`op`]).
    pub undo_op: u16,
    /// Redo data offset relative to start of `NTFS_LOG_RECORD_HEADER`.
    pub redo_offset: u16,
    /// Redo data length in bytes.
    pub redo_length: u16,
    /// Undo data offset relative to start of `NTFS_LOG_RECORD_HEADER`.
    pub undo_offset: u16,
    /// Undo data length in bytes.
    pub undo_length: u16,
    /// Index into the Open Attribute Table.
    pub target_attribute: u16,
    /// Number of LCNs following the fixed header.
    pub lcns_to_follow: u16,
    /// Byte offset within target MFT record segment.
    pub record_offset: u16,
    /// Byte offset within target attribute.
    pub attribute_offset: u16,
    /// 512-byte cluster block offset within the target cluster.
    pub cluster_block_offset: u16,
    /// Target Virtual Cluster Number (e.g., VCN within `$MFT` or directory `$I30`).
    pub target_vcn: u64,
    /// Logical Cluster Numbers associated with the target page.
    pub lcns: Vec<u64>,
}

/// A `$FILE_NAME` recovered from a `$LogFile` transaction record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredLogFileName {
    /// LSN of the enclosing LFS record.
    pub lsn: u64,
    /// Transaction ID.
    pub transaction_id: u32,
    /// Operation code that carried this `$FILE_NAME` ([`op`]).
    pub op_code: u16,
    /// `true` when extracted from the undo payload (e.g. deleted/overwritten state).
    pub is_undo: bool,
    /// MFT record number of the file, when known (from index entry `file_ref` or MFT VCN).
    pub mft_record: Option<u64>,
    /// Full 64-bit MFT file reference (record + sequence), when present in an index entry.
    pub file_ref: Option<u64>,
    /// Extracted `$FILE_NAME` value.
    pub file_name: FileName,
}

impl RecoveredLogFileName {
    /// Serializes a compact JSON summary for `FsEntry::fs_meta`.
    pub fn to_json(&self) -> Value {
        json!({
            "lsn": self.lsn,
            "transaction_id": self.transaction_id,
            "operation": op::name(self.op_code),
            "is_undo": self.is_undo,
            "name": self.file_name.name,
            "parent_record": ref_record(self.file_name.parent_ref),
            "parent_sequence": ref_sequence(self.file_name.parent_ref),
            "real_size": self.file_name.real_size,
            "created_ms": filetime_ms(self.file_name.created),
            "modified_ms": filetime_ms(self.file_name.modified),
        })
    }
}

/// An attribute payload fragment recovered from a `$LogFile` redo/undo record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeFragment {
    /// LSN of the enclosing LFS record.
    pub lsn: u64,
    /// Operation code ([`op`]).
    pub op_code: u16,
    /// `true` when extracted from the undo payload.
    pub is_undo: bool,
    /// Target MFT record number if inferred from VCN/block offset.
    pub mft_record: Option<u64>,
    /// NTFS attribute type code (`0x30`, `0x80`, etc.) if parsed from an attribute header.
    pub attr_type: Option<u32>,
    /// Target VCN from `NTFS_LOG_RECORD_HEADER`.
    pub target_vcn: u64,
    /// Target LCNs recorded in the log header.
    pub lcns: Vec<u64>,
    /// Raw fragment bytes (capped to keep memory bounded).
    pub data: Vec<u8>,
}

/// Result of mining an NTFS `$LogFile`.
#[derive(Debug, Clone, Default)]
pub struct LogFileAnalysis {
    /// Best (newest valid) `RSTR` restart area found, if any.
    pub restart: Option<RestartArea>,
    /// Number of valid `RCRD` pages fixed up and scanned.
    pub pages_parsed: usize,
    /// Number of distinct LFS log records walked.
    pub records_parsed: usize,
    /// Every `$FILE_NAME` extracted from transaction redo/undo records.
    pub recovered_names: Vec<RecoveredLogFileName>,
    /// Index of recovered `$FILE_NAME` entries by MFT record number (newest LSN first).
    pub by_record: HashMap<u64, Vec<usize>>,
    /// Attribute fragments recovered from MFT/attribute operations.
    pub attribute_fragments: Vec<AttributeFragment>,
    /// Non-fatal warnings encountered during parsing.
    pub warnings: Vec<String>,
}

impl LogFileAnalysis {
    /// Returns the best recovered `$FILE_NAME` for `mft_record` (preferring Win32/POSIX
    /// namespaces and higher LSNs).
    pub fn best_name_for_record(&self, mft_record: u64) -> Option<&RecoveredLogFileName> {
        let indices = self.by_record.get(&mft_record)?;
        indices
            .iter()
            .filter_map(|&idx| self.recovered_names.get(idx))
            .max_by_key(|r| (namespace_rank(r.file_name.namespace), r.lsn))
    }

    /// Returns all recovered names associated with `mft_record`.
    pub fn names_for_record(&self, mft_record: u64) -> Vec<&RecoveredLogFileName> {
        self.by_record
            .get(&mft_record)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|&idx| self.recovered_names.get(idx))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Parses one `RSTR` restart page in place (applying USA fixups).
pub fn parse_restart_page(page: &mut [u8], page_index: usize) -> Result<RestartArea> {
    let report = apply_fixups(page, RSTR_MAGIC)?;
    if !report.is_clean() {
        return Err(corrupt("torn RSTR restart page (fixup mismatch)"));
    }
    let system_page_size = u32_at(page, 0x10).ok_or_else(|| corrupt("short RSTR header"))?;
    let log_page_size = u32_at(page, 0x14).ok_or_else(|| corrupt("short RSTR header"))?;
    if !log_page_size.is_power_of_two() || !(512..=65_536).contains(&log_page_size) {
        return Err(corrupt(format!(
            "invalid RSTR log_page_size {log_page_size}"
        )));
    }
    let restart_offset = usize::from(u16_at(page, 0x18).ok_or_else(|| corrupt("short RSTR"))?);
    let minor_version = u16_at(page, 0x1A).unwrap_or(0) as i16;
    let major_version = u16_at(page, 0x1C).unwrap_or(0) as i16;
    let area = page
        .get(restart_offset..)
        .ok_or_else(|| corrupt("RSTR restart_offset out of bounds"))?;
    if area.len() < 0x28 {
        return Err(corrupt("short LFS_RESTART_AREA"));
    }
    let current_lsn = u64_at(area, 0x00).unwrap_or(0);
    let log_clients = u16_at(area, 0x08).unwrap_or(0);
    let flags = u16_at(area, 0x0E).unwrap_or(0);
    let seq_number_bits = u32_at(area, 0x10).unwrap_or(0);
    let client_array_offset = usize::from(u16_at(area, 0x16).unwrap_or(0));
    let file_size = u64_at(area, 0x18).unwrap_or(0);
    let record_header_length = u16_at(area, 0x24).unwrap_or(LFS_RECORD_HEADER_SIZE as u16);
    let log_page_data_offset = u16_at(area, 0x26).unwrap_or(0x40);

    let mut clients = Vec::new();
    let max_clients = usize::from(log_clients).min(16);
    for i in 0..max_clients {
        let c_off = client_array_offset.saturating_add(i.saturating_mul(160));
        let Some(c) = slice(area, c_off, 160) else {
            break;
        };
        let oldest_lsn = u64_at(c, 0x00).unwrap_or(0);
        let client_restart_lsn = u64_at(c, 0x08).unwrap_or(0);
        let seq_number = u16_at(c, 0x14).unwrap_or(0);
        let name_bytes = usize::try_from(u32_at(c, 0x1C).unwrap_or(0))
            .unwrap_or(0)
            .min(128);
        let name = slice(c, 0x20, name_bytes)
            .map(utf16le)
            .unwrap_or_default()
            .trim_end_matches('\0')
            .to_string();
        clients.push(RestartClient {
            oldest_lsn,
            client_restart_lsn,
            seq_number,
            name,
        });
    }

    Ok(RestartArea {
        page_index,
        system_page_size,
        log_page_size,
        major_version,
        minor_version,
        current_lsn,
        log_clients,
        flags,
        seq_number_bits,
        file_size,
        record_header_length,
        log_page_data_offset,
        clients,
    })
}

/// Parses an `LFS_RECORD_HEADER` (48 bytes) from `buf`.
pub fn parse_lfs_record_header(buf: &[u8]) -> Option<LfsRecordHeader> {
    if buf.len() < LFS_RECORD_HEADER_SIZE {
        return None;
    }
    let this_lsn = u64_at(buf, 0x00)?;
    let record_type = u32_at(buf, 0x20)?;
    if this_lsn == 0
        || (record_type != LFS_RECORD_TYPE_CLIENT && record_type != LFS_RECORD_TYPE_RESTART)
    {
        return None;
    }
    Some(LfsRecordHeader {
        this_lsn,
        client_previous_lsn: u64_at(buf, 0x08)?,
        client_undo_next_lsn: u64_at(buf, 0x10)?,
        client_data_length: u32_at(buf, 0x18)?,
        client_seq_number: u16_at(buf, 0x1C)?,
        client_index: u16_at(buf, 0x1E)?,
        record_type,
        transaction_id: u32_at(buf, 0x24)?,
        flags: u16_at(buf, 0x28)?,
    })
}

/// Parses an `NTFS_LOG_RECORD_HEADER` from a client record's payload.
pub fn parse_ntfs_log_header(payload: &[u8]) -> Option<NtfsLogRecordHeader> {
    if payload.len() < NTFS_LOG_HEADER_SIZE {
        return None;
    }
    let redo_op = u16_at(payload, 0x00)?;
    let undo_op = u16_at(payload, 0x02)?;
    let redo_offset = u16_at(payload, 0x04)?;
    let redo_length = u16_at(payload, 0x06)?;
    let undo_offset = u16_at(payload, 0x08)?;
    let undo_length = u16_at(payload, 0x0A)?;
    let target_attribute = u16_at(payload, 0x0C)?;
    let lcns_to_follow = u16_at(payload, 0x0E)?;
    let record_offset = u16_at(payload, 0x10)?;
    let attribute_offset = u16_at(payload, 0x12)?;
    let cluster_block_offset = u16_at(payload, 0x14)?;
    let target_vcn = u64_at(payload, 0x18)?;

    let mut lcns = Vec::new();
    let count = usize::from(lcns_to_follow).min(64);
    for i in 0..count {
        if let Some(lcn) = u64_at(payload, 0x20 + i * 8) {
            lcns.push(lcn);
        } else {
            break;
        }
    }

    Some(NtfsLogRecordHeader {
        redo_op,
        undo_op,
        redo_offset,
        redo_length,
        undo_offset,
        undo_length,
        target_attribute,
        lcns_to_follow,
        record_offset,
        attribute_offset,
        cluster_block_offset,
        target_vcn,
        lcns,
    })
}

/// Reads `$LogFile` (MFT record 2) from an NTFS volume and mines its transactions.
///
/// Returns `Ok(None)` when record 2 is missing or has no `$DATA` stream.
pub fn read_logfile(
    dev: &dyn BlockDevice,
    boot: &BootSector,
    mft: &Mft,
) -> Result<Option<LogFileAnalysis>> {
    let Ok(rec) = mft.read_record(dev, crate::driver::rec::LOGFILE, ParseOptions::FULL) else {
        return Ok(None);
    };
    let Some(data_attr) = rec.attrs(attr_type::DATA).find(|a| a.name.is_empty()) else {
        return Ok(None);
    };
    let raw = match &data_attr.body {
        AttrBody::Resident { value, .. } => value.clone().unwrap_or_default(),
        AttrBody::NonResident(nr) => {
            if nr.real_size == 0 {
                return Ok(None);
            }
            let cap = nr.real_size.min(MAX_LOGFILE_BYTES);
            let mut bounded_nr = nr.clone();
            bounded_nr.real_size = cap;
            bounded_nr.initialized_size = bounded_nr.initialized_size.min(cap);
            read_non_resident(dev, boot, &bounded_nr, MAX_LOGFILE_BYTES)?
        }
    };
    if raw.len() < DEFAULT_PAGE_SIZE {
        return Ok(None);
    }
    Ok(Some(parse_logfile(
        &raw,
        boot.cluster_size,
        boot.mft_record_size,
    )))
}

/// Parses raw concatenated `$LogFile` `RCRD` pages (e.g. surviving pages carved during
/// partial-overwrite ESD recovery where the leading `RSTR` restart pages were destroyed).
pub fn parse_logfile_rcrd_pages(
    data: &[u8],
    cluster_size: u32,
    mft_record_size: u32,
) -> LogFileAnalysis {
    parse_logfile_inner(data, cluster_size, mft_record_size, true)
}

/// Parses raw `$LogFile` stream bytes and extracts transaction metadata, deleted/overwritten
/// `$FILE_NAME` entries, and attribute fragments.
pub fn parse_logfile(data: &[u8], cluster_size: u32, mft_record_size: u32) -> LogFileAnalysis {
    parse_logfile_inner(data, cluster_size, mft_record_size, false)
}

fn rcrd_page_last_lsn(page: &[u8]) -> u64 {
    u64_at(page, 0x08)
        .filter(|&v| v != 0)
        .or_else(|| u64_at(page, 0x20).filter(|&v| v != 0))
        .unwrap_or(0)
}

fn parse_logfile_inner(
    data: &[u8],
    cluster_size: u32,
    mft_record_size: u32,
    rcrd_only: bool,
) -> LogFileAnalysis {
    let mut analysis = LogFileAnalysis::default();
    if data.len() < 512 {
        return analysis;
    }

    // 1. Parse primary & secondary RSTR restart pages (unless explicitly parsing loose RCRD pages).
    let mut best_restart: Option<RestartArea> = None;
    let probe_stride = if rcrd_only {
        DEFAULT_PAGE_SIZE.min(data.len())
    } else {
        detect_restart_page_size(data)
    };
    if !rcrd_only {
        for idx in 0..2usize {
            let start = idx.saturating_mul(probe_stride);
            let Some(src) = slice(data, start, probe_stride) else {
                continue;
            };
            if src.get(..4) != Some(&RSTR_MAGIC[..]) {
                continue;
            }
            let mut page = src.to_vec();
            match parse_restart_page(&mut page, idx) {
                Ok(area) => {
                    if best_restart
                        .as_ref()
                        .is_none_or(|cur| area.current_lsn >= cur.current_lsn)
                    {
                        best_restart = Some(area);
                    }
                }
                Err(e) => analysis
                    .warnings
                    .push(format!("$LogFile RSTR page {idx} unusable: {e}")),
            }
        }
    }

    let page_size = best_restart
        .as_ref()
        .map_or(probe_stride, |r| r.log_page_size as usize)
        .clamp(512, 65_536);
    let data_offset = best_restart
        .as_ref()
        .map_or(0x40usize, |r| usize::from(r.log_page_data_offset))
        .clamp(0x28, page_size.saturating_sub(8));
    let hdr_len = best_restart
        .as_ref()
        .map_or(LFS_RECORD_HEADER_SIZE, |r| {
            usize::from(r.record_header_length)
        })
        .clamp(LFS_RECORD_HEADER_SIZE, 128);
    analysis.restart = best_restart;

    // 2. Fix up all RCRD pages (including pages 0 & 1 when loose RCRD pages are passed
    // without leading RSTR restart pages).
    let num_pages = data.len() / page_size;
    if num_pages == 0 {
        return analysis;
    }
    let mut fixed_pages: Vec<Option<Vec<u8>>> = vec![None; num_pages];
    for (p, slot) in fixed_pages.iter_mut().enumerate() {
        let Some(src) = slice(data, p * page_size, page_size) else {
            break;
        };
        if src.get(..4) != Some(&RCRD_MAGIC[..]) {
            continue;
        }
        let mut buf = src.to_vec();
        match apply_fixups(&mut buf, RCRD_MAGIC) {
            Ok(rep) if rep.is_clean() => {
                analysis.pages_parsed += 1;
                *slot = Some(buf);
            }
            _ => {}
        }
    }

    let leading_rcrd = rcrd_only
        || fixed_pages.first().and_then(Option::as_ref).is_some()
        || fixed_pages.get(1).and_then(Option::as_ref).is_some();

    // Determine the circular ring start page: standard NTFS reserves pages 0..2 for RSTR
    // and pages 2..4 as tail-copy buffer pages, starting the ring at page 4 when num_pages > 4.
    // Loose carved RCRD buffers without leading RSTR pages start at page 0.
    let ring_start = if leading_rcrd {
        0
    } else if num_pages > 4 {
        4
    } else {
        2
    };

    // Order pre-ring pages first, then ring pages by ascending `last_lsn` so a wrapped
    // multi-page record ending on `ring_start` (page 4) is walked from its starting page
    // before `ring_start` is walked.
    let mut walk_order: Vec<usize> = Vec::with_capacity(num_pages);
    for p in 0..ring_start.min(num_pages) {
        if fixed_pages.get(p).and_then(Option::as_ref).is_some() {
            walk_order.push(p);
        }
    }
    let mut ring_pages: Vec<(u64, usize)> = (ring_start..num_pages)
        .filter_map(|p| {
            let page = fixed_pages.get(p).and_then(Option::as_ref)?;
            Some((rcrd_page_last_lsn(page), p))
        })
        .collect();
    if ring_pages.iter().any(|(lsn, _)| *lsn > 0) {
        ring_pages.sort_by_key(|&(lsn, p)| (lsn == 0, lsn, p));
    }
    walk_order.extend(ring_pages.into_iter().map(|(_, p)| p));

    // Track per-page starting offset (in case a multi-page record continued onto a page).
    let mut page_cursor: Vec<usize> = vec![data_offset; num_pages];
    let mut visit_count: Vec<u8> = vec![0; num_pages];
    let mut worklist: VecDeque<usize> = walk_order.into_iter().collect();
    let mut seen_lsns: HashSet<u64> = HashSet::new();

    // 3. Walk LFS_RECORD_HEADER chains across RCRD pages.
    while let Some(start_page) = worklist.pop_front() {
        if analysis.records_parsed >= MAX_LOG_RECORDS {
            break;
        }
        if fixed_pages
            .get(start_page)
            .and_then(Option::as_ref)
            .is_none()
        {
            continue;
        }
        if let Some(vc) = visit_count.get_mut(start_page) {
            if *vc >= 2 {
                continue;
            }
            *vc += 1;
        }
        let mut off = page_cursor.get(start_page).copied().unwrap_or(data_offset);
        let mut page_steps = 0usize;
        while off + hdr_len <= page_size && analysis.records_parsed < MAX_LOG_RECORDS {
            page_steps += 1;
            if page_steps > page_size / 8 {
                break;
            }
            let Some(page_bytes) = fixed_pages.get(start_page).and_then(Option::as_ref) else {
                break;
            };
            let Some(hdr_slice) = slice(page_bytes, off, hdr_len) else {
                break;
            };
            let Some(hdr) = parse_lfs_record_header(hdr_slice) else {
                break;
            };
            let payload_len = usize::try_from(hdr.client_data_length).unwrap_or(usize::MAX);
            if payload_len > MAX_RECORD_PAYLOAD {
                break;
            }
            let payload_start = off + hdr_len;
            let mut payload = Vec::with_capacity(payload_len.min(65_536));
            let first_take = payload_len.min(page_size.saturating_sub(payload_start));
            if let Some(part) = slice(page_bytes, payload_start, first_take) {
                payload.extend_from_slice(part);
            } else {
                break;
            }

            let mut end_page = start_page;
            let mut end_off = payload_start + first_take;
            let mut ok = true;
            if payload.len() < payload_len {
                // Multi-page record: continue across sequential RCRD pages with ring wrap.
                let mut cur_page = start_page;
                let mut hops = 0usize;
                let max_hops =
                    MAX_RECORD_PAYLOAD.div_ceil(page_size.saturating_sub(data_offset).max(1)) + 2;
                while payload.len() < payload_len {
                    hops += 1;
                    if hops > max_hops {
                        ok = false;
                        break;
                    }
                    cur_page = next_rcrd_page(cur_page, ring_start, num_pages);
                    if cur_page == start_page {
                        ok = false;
                        break;
                    }
                    let Some(next_bytes) = fixed_pages.get(cur_page).and_then(Option::as_ref)
                    else {
                        ok = false;
                        break;
                    };
                    let need = payload_len - payload.len();
                    let avail = page_size.saturating_sub(data_offset);
                    let take = need.min(avail);
                    let Some(part) = slice(next_bytes, data_offset, take) else {
                        ok = false;
                        break;
                    };
                    payload.extend_from_slice(part);
                    end_page = cur_page;
                    end_off = data_offset + take;
                    if payload.len() < payload_len {
                        // This intermediate page is completely consumed by the continuation.
                        if let Some(c) = page_cursor.get_mut(cur_page) {
                            *c = page_size;
                        }
                    } else if let Some(c) = page_cursor.get_mut(cur_page) {
                        let next_start = align8(end_off).min(page_size);
                        *c = next_start;
                        // If a wrapped record landed on a page we already walked (e.g. when
                        // `last_lsn` was absent), revisit it from `next_start` so trailing
                        // records on that page are never dropped.
                        if next_start < page_size && visit_count.get(cur_page).copied() == Some(1) {
                            worklist.push_back(cur_page);
                        }
                    }
                }
            }

            if !ok {
                break;
            }

            if seen_lsns.insert(hdr.this_lsn) {
                analysis.records_parsed += 1;
                if hdr.record_type == LFS_RECORD_TYPE_CLIENT {
                    mine_client_record(
                        &hdr,
                        &payload,
                        cluster_size,
                        mft_record_size,
                        &mut analysis,
                    );
                }
            }

            if end_page != start_page {
                // We crossed onto a later page; done with `start_page`.
                break;
            }
            let next_off = align8(end_off);
            if next_off <= off {
                break;
            }
            off = next_off;
        }
    }

    analysis
}

fn detect_restart_page_size(data: &[u8]) -> usize {
    if data.get(..4) == Some(&RSTR_MAGIC[..]) {
        if let Some(sz) = u32_at(data, 0x14) {
            let sz = sz as usize;
            if sz.is_power_of_two() && (512..=65_536).contains(&sz) && sz <= data.len() {
                return sz;
            }
        }
    }
    DEFAULT_PAGE_SIZE.min(data.len())
}

fn next_rcrd_page(cur: usize, ring_start: usize, num_pages: usize) -> usize {
    if cur + 1 < num_pages {
        cur + 1
    } else {
        ring_start
    }
}

fn align8(v: usize) -> usize {
    (v + 7) & !7
}

fn infer_mft_record(
    target_vcn: u64,
    cluster_block_offset: u16,
    cluster_size: u32,
    mft_record_size: u32,
) -> Option<u64> {
    let cs = u64::from(cluster_size.max(512));
    let rs = u64::from(mft_record_size.max(256));
    let byte_off = target_vcn
        .checked_mul(cs)?
        .checked_add(u64::from(cluster_block_offset).saturating_mul(512))?;
    Some(byte_off / rs)
}

fn mine_client_record(
    lfs: &LfsRecordHeader,
    payload: &[u8],
    cluster_size: u32,
    mft_record_size: u32,
    analysis: &mut LogFileAnalysis,
) {
    let Some(ntfs) = parse_ntfs_log_header(payload) else {
        return;
    };
    let redo_slice = extract_op_slice(payload, ntfs.redo_offset, ntfs.redo_length);
    let undo_slice = extract_op_slice(payload, ntfs.undo_offset, ntfs.undo_length);

    if let Some(data) = redo_slice {
        mine_op_payload(
            lfs,
            &ntfs,
            ntfs.redo_op,
            false,
            data,
            cluster_size,
            mft_record_size,
            analysis,
        );
    }
    if let Some(data) = undo_slice {
        mine_op_payload(
            lfs,
            &ntfs,
            ntfs.undo_op,
            true,
            data,
            cluster_size,
            mft_record_size,
            analysis,
        );
    }
}

fn extract_op_slice(payload: &[u8], offset: u16, length: u16) -> Option<&[u8]> {
    let len = usize::from(length);
    if len == 0 {
        return None;
    }
    slice(payload, usize::from(offset), len)
}

#[allow(clippy::too_many_arguments)]
fn mine_op_payload(
    lfs: &LfsRecordHeader,
    ntfs: &NtfsLogRecordHeader,
    op_code: u16,
    is_undo: bool,
    data: &[u8],
    cluster_size: u32,
    mft_record_size: u32,
    analysis: &mut LogFileAnalysis,
) {
    match op_code {
        op::ADD_INDEX_ENTRY_ROOT
        | op::DELETE_INDEX_ENTRY_ROOT
        | op::ADD_INDEX_ENTRY_ALLOCATION
        | op::DELETE_INDEX_ENTRY_ALLOCATION => {
            if let Some((file_ref, fname)) = parse_logged_index_entry(data) {
                let rec = ref_record(file_ref);
                push_recovered_name(
                    analysis,
                    RecoveredLogFileName {
                        lsn: lfs.this_lsn,
                        transaction_id: lfs.transaction_id,
                        op_code,
                        is_undo,
                        mft_record: Some(rec),
                        file_ref: Some(file_ref),
                        file_name: fname,
                    },
                );
            }
        }
        op::UPDATE_FILE_NAME_ROOT | op::UPDATE_FILE_NAME_ALLOCATION => {
            if let Some((file_ref, fname)) = parse_logged_index_entry(data) {
                push_recovered_name(
                    analysis,
                    RecoveredLogFileName {
                        lsn: lfs.this_lsn,
                        transaction_id: lfs.transaction_id,
                        op_code,
                        is_undo,
                        mft_record: Some(ref_record(file_ref)),
                        file_ref: Some(file_ref),
                        file_name: fname,
                    },
                );
            } else if let Some(fname) = parse_valid_file_name(data) {
                let rec = infer_mft_record(
                    ntfs.target_vcn,
                    ntfs.cluster_block_offset,
                    cluster_size,
                    mft_record_size,
                );
                push_recovered_name(
                    analysis,
                    RecoveredLogFileName {
                        lsn: lfs.this_lsn,
                        transaction_id: lfs.transaction_id,
                        op_code,
                        is_undo,
                        mft_record: rec,
                        file_ref: None,
                        file_name: fname,
                    },
                );
            } else {
                push_fragment(analysis, lfs, ntfs, op_code, is_undo, None, None, data);
            }
        }
        op::CREATE_ATTRIBUTE | op::DELETE_ATTRIBUTE => {
            let rec = infer_mft_record(
                ntfs.target_vcn,
                ntfs.cluster_block_offset,
                cluster_size,
                mft_record_size,
            );
            let a_type = u32_at(data, 0);
            if a_type == Some(attr_type::FILE_NAME) && u8_at(data, 8) == Some(0) {
                if let Some(fname) = parse_resident_file_name_attr(data) {
                    push_recovered_name(
                        analysis,
                        RecoveredLogFileName {
                            lsn: lfs.this_lsn,
                            transaction_id: lfs.transaction_id,
                            op_code,
                            is_undo,
                            mft_record: rec,
                            file_ref: None,
                            file_name: fname,
                        },
                    );
                }
            }
            push_fragment(analysis, lfs, ntfs, op_code, is_undo, rec, a_type, data);
        }
        op::INITIALIZE_FILE_RECORD_SEGMENT | op::DEALLOCATE_FILE_RECORD_SEGMENT => {
            let rec = infer_mft_record(
                ntfs.target_vcn,
                ntfs.cluster_block_offset,
                cluster_size,
                mft_record_size,
            );
            // If the payload embeds resident attributes (either starting with a FILE header
            // or a raw attribute list), scan them for `$FILE_NAME` attributes.
            extract_names_from_record_fragment(data, lfs, op_code, is_undo, rec, analysis);
            push_fragment(analysis, lfs, ntfs, op_code, is_undo, rec, None, data);
        }
        _ => {}
    }
}

fn parse_logged_index_entry(data: &[u8]) -> Option<(u64, FileName)> {
    if data.len() < 0x10 + crate::attr::FILE_NAME_HEADER {
        return None;
    }
    let file_ref = u64_at(data, 0)?;
    let key_len = usize::from(u16_at(data, 10)?);
    let key_slice = slice(data, 0x10, key_len)?;
    let fname = parse_valid_file_name(key_slice)?;
    Some((file_ref, fname))
}

fn parse_resident_file_name_attr(attr_bytes: &[u8]) -> Option<FileName> {
    let vlen = usize::try_from(u32_at(attr_bytes, 0x10)?).ok()?;
    let voff = usize::from(u16_at(attr_bytes, 0x14)?);
    let val = slice(attr_bytes, voff, vlen)?;
    parse_valid_file_name(val)
}

fn parse_valid_file_name(bytes: &[u8]) -> Option<FileName> {
    let fname = parse_file_name(bytes)?;
    if fname.name.is_empty() || fname.namespace > 3 {
        return None;
    }
    if fname.name.chars().any(|c| c == '\0') {
        return None;
    }
    Some(fname)
}

fn extract_names_from_record_fragment(
    data: &[u8],
    lfs: &LfsRecordHeader,
    op_code: u16,
    is_undo: bool,
    mft_record: Option<u64>,
    analysis: &mut LogFileAnalysis,
) {
    let mut off = if data.get(..4) == Some(&crate::record::FILE_MAGIC[..]) {
        let ao = usize::from(u16_at(data, 0x14).unwrap_or(0));
        if ao >= 0x28 && ao < data.len() {
            ao
        } else {
            return;
        }
    } else {
        0
    };
    let mut steps = 0usize;
    while off + 0x18 <= data.len() && steps < 32 {
        steps += 1;
        let Some(ty) = u32_at(data, off) else {
            break;
        };
        if ty == attr_type::END || ty == 0 {
            break;
        }
        let Some(len) = u32_at(data, off + 4).and_then(|l| usize::try_from(l).ok()) else {
            break;
        };
        if len < 0x18 || !len.is_multiple_of(8) || off + len > data.len() {
            break;
        }
        if ty == attr_type::FILE_NAME && u8_at(data, off + 8) == Some(0) {
            if let Some(attr_slice) = slice(data, off, len) {
                if let Some(fname) = parse_resident_file_name_attr(attr_slice) {
                    push_recovered_name(
                        analysis,
                        RecoveredLogFileName {
                            lsn: lfs.this_lsn,
                            transaction_id: lfs.transaction_id,
                            op_code,
                            is_undo,
                            mft_record,
                            file_ref: None,
                            file_name: fname,
                        },
                    );
                }
            }
        }
        off += len;
    }
}

fn push_recovered_name(analysis: &mut LogFileAnalysis, item: RecoveredLogFileName) {
    if analysis.recovered_names.len() >= MAX_RECOVERED_NAMES {
        return;
    }
    let idx = analysis.recovered_names.len();
    if let Some(rec) = item.mft_record {
        analysis.by_record.entry(rec).or_default().push(idx);
    }
    analysis.recovered_names.push(item);
}

#[allow(clippy::too_many_arguments)]
fn push_fragment(
    analysis: &mut LogFileAnalysis,
    lfs: &LfsRecordHeader,
    ntfs: &NtfsLogRecordHeader,
    op_code: u16,
    is_undo: bool,
    mft_record: Option<u64>,
    attr_type: Option<u32>,
    data: &[u8],
) {
    if analysis.attribute_fragments.len() >= MAX_ATTR_FRAGMENTS {
        return;
    }
    analysis.attribute_fragments.push(AttributeFragment {
        lsn: lfs.this_lsn,
        op_code,
        is_undo,
        mft_record,
        attr_type,
        target_vcn: ntfs.target_vcn,
        lcns: ntfs.lcns.clone(),
        data: data
            .get(..data.len().min(4096))
            .unwrap_or_default()
            .to_vec(),
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::fixup::protect;

    fn build_rstr_page(page_size: usize, current_lsn: u64, file_size: u64) -> Vec<u8> {
        let mut p = vec![0u8; page_size];
        p[0..4].copy_from_slice(RSTR_MAGIC);
        p[4..6].copy_from_slice(&0x1Eu16.to_le_bytes()); // usa_ofs
        let usa_count = (page_size / 512 + 1) as u16;
        p[6..8].copy_from_slice(&usa_count.to_le_bytes());
        p[0x10..0x14].copy_from_slice(&(page_size as u32).to_le_bytes());
        p[0x14..0x18].copy_from_slice(&(page_size as u32).to_le_bytes());
        let restart_off: u16 = 0x38;
        p[0x18..0x1A].copy_from_slice(&restart_off.to_le_bytes());
        p[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes()); // minor
        p[0x1C..0x1E].copy_from_slice(&1u16.to_le_bytes()); // major
        let a = usize::from(restart_off);
        p[a..a + 8].copy_from_slice(&current_lsn.to_le_bytes());
        p[a + 8..a + 10].copy_from_slice(&1u16.to_le_bytes()); // 1 client
        p[a + 0x10..a + 0x14].copy_from_slice(&40u32.to_le_bytes());
        p[a + 0x16..a + 0x18].copy_from_slice(&0x30u16.to_le_bytes()); // client_array_offset
        p[a + 0x18..a + 0x20].copy_from_slice(&file_size.to_le_bytes());
        p[a + 0x24..a + 0x26].copy_from_slice(&(LFS_RECORD_HEADER_SIZE as u16).to_le_bytes());
        p[a + 0x26..a + 0x28].copy_from_slice(&0x40u16.to_le_bytes());
        let c = a + 0x30;
        p[c..c + 8].copy_from_slice(&0x1000u64.to_le_bytes());
        p[c + 8..c + 16].copy_from_slice(&current_lsn.to_le_bytes());
        p[c + 0x1C..c + 0x20].copy_from_slice(&8u32.to_le_bytes());
        let ntfs_utf16: Vec<u8> = "NTFS".encode_utf16().flat_map(u16::to_le_bytes).collect();
        p[c + 0x20..c + 0x28].copy_from_slice(&ntfs_utf16);
        protect(&mut p, 0x0042).unwrap();
        p
    }

    fn build_fn_bytes(parent_ref: u64, name: &str, real_size: u64) -> Vec<u8> {
        let mut v = vec![0u8; 0x42];
        v[0..8].copy_from_slice(&parent_ref.to_le_bytes());
        let ts = 133_200_000_000_000_000u64;
        v[8..16].copy_from_slice(&ts.to_le_bytes());
        v[16..24].copy_from_slice(&ts.to_le_bytes());
        v[0x28..0x30].copy_from_slice(&real_size.to_le_bytes());
        v[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
        v[0x40] = name.encode_utf16().count() as u8;
        v[0x41] = 3; // WIN32_AND_DOS
        v.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    fn build_index_entry(file_ref: u64, fn_bytes: &[u8]) -> Vec<u8> {
        let len = align8(0x10 + fn_bytes.len());
        let mut e = vec![0u8; len];
        e[0..8].copy_from_slice(&file_ref.to_le_bytes());
        e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(fn_bytes.len() as u16).to_le_bytes());
        e[0x10..0x10 + fn_bytes.len()].copy_from_slice(fn_bytes);
        e
    }

    fn build_resident_fn_attr(fn_bytes: &[u8]) -> Vec<u8> {
        let len = align8(0x18 + fn_bytes.len());
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&attr_type::FILE_NAME.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = 0; // resident
        a[0x10..0x14].copy_from_slice(&(fn_bytes.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x18..0x18 + fn_bytes.len()].copy_from_slice(fn_bytes);
        a
    }

    fn build_ntfs_log_payload(
        redo_op: u16,
        undo_op: u16,
        redo_data: &[u8],
        undo_data: &[u8],
        target_vcn: u64,
        cluster_block_offset: u16,
    ) -> Vec<u8> {
        let redo_off = 0x28usize;
        let undo_off = align8(redo_off + redo_data.len());
        let total = align8(undo_off + undo_data.len());
        let mut p = vec![0u8; total];
        p[0..2].copy_from_slice(&redo_op.to_le_bytes());
        p[2..4].copy_from_slice(&undo_op.to_le_bytes());
        p[4..6].copy_from_slice(&(redo_off as u16).to_le_bytes());
        p[6..8].copy_from_slice(&(redo_data.len() as u16).to_le_bytes());
        p[8..10].copy_from_slice(&(undo_off as u16).to_le_bytes());
        p[10..12].copy_from_slice(&(undo_data.len() as u16).to_le_bytes());
        p[0x14..0x16].copy_from_slice(&cluster_block_offset.to_le_bytes());
        p[0x18..0x20].copy_from_slice(&target_vcn.to_le_bytes());
        p[redo_off..redo_off + redo_data.len()].copy_from_slice(redo_data);
        p[undo_off..undo_off + undo_data.len()].copy_from_slice(undo_data);
        p
    }

    fn build_lfs_record(lsn: u64, tx_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; LFS_RECORD_HEADER_SIZE + payload.len()];
        r[0..8].copy_from_slice(&lsn.to_le_bytes());
        r[0x18..0x1C].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        r[0x20..0x24].copy_from_slice(&LFS_RECORD_TYPE_CLIENT.to_le_bytes());
        r[0x24..0x28].copy_from_slice(&tx_id.to_le_bytes());
        r[LFS_RECORD_HEADER_SIZE..].copy_from_slice(payload);
        r
    }

    fn init_rcrd_page(page_size: usize) -> Vec<u8> {
        let mut p = vec![0u8; page_size];
        p[0..4].copy_from_slice(RCRD_MAGIC);
        p[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        let usa_count = (page_size / 512 + 1) as u16;
        p[6..8].copy_from_slice(&usa_count.to_le_bytes());
        p[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
        p
    }

    #[test]
    fn parses_rstr_and_mines_multipage_rcrd_transactions() {
        let ps = 4096usize;
        let total_pages = 6usize;
        let mut log = Vec::new();
        // Primary RSTR (older LSN) and Secondary RSTR (newer LSN).
        log.extend_from_slice(&build_rstr_page(ps, 0x10_000, (total_pages * ps) as u64));
        log.extend_from_slice(&build_rstr_page(ps, 0x20_000, (total_pages * ps) as u64));

        // Page 2 & 3: unused/zero buffer pages; Page 4 & 5: RCRD pages with a multi-page record!
        log.extend_from_slice(&vec![0u8; 2 * ps]);

        let mut p4 = init_rcrd_page(ps);
        let mut p5 = init_rcrd_page(ps);

        // Record 1 on page 4: DeleteIndexEntryAllocation with deleted $FILE_NAME in undo!
        let fn1 = build_fn_bytes((1u64 << 48) | 20, "deleted_tax_return.pdf", 8192);
        let ie1 = build_index_entry((2u64 << 48) | 55, &fn1);
        let pl1 = build_ntfs_log_payload(
            op::DELETE_INDEX_ENTRY_ALLOCATION,
            op::ADD_INDEX_ENTRY_ALLOCATION,
            &[],
            &ie1,
            0,
            0,
        );
        let rec1 = build_lfs_record(0x20_100, 1, &pl1);
        let off1 = 0x40;
        p4[off1..off1 + rec1.len()].copy_from_slice(&rec1);

        // Record 2 on page 4: DeleteAttribute of $FILE_NAME on MFT record 77 (VCN 19, block_off 2 -> (19*4096 + 2*512)/1024 = 77)
        let fn2 = build_fn_bytes((1u64 << 48) | 5, "reused_slot.docx", 4096);
        let attr2 = build_resident_fn_attr(&fn2);
        let pl2 = build_ntfs_log_payload(
            op::DELETE_ATTRIBUTE,
            op::CREATE_ATTRIBUTE,
            &[],
            &attr2,
            19,
            2,
        );
        let rec2 = build_lfs_record(0x20_200, 2, &pl2);
        let off2 = align8(off1 + rec1.len());
        p4[off2..off2 + rec2.len()].copy_from_slice(&rec2);

        // Record 3 starts near end of page 4 and spans into page 5!
        let fn3 = build_fn_bytes((1u64 << 48) | 20, "spanned_across_pages.jpg", 12345);
        let ie3 = build_index_entry((1u64 << 48) | 88, &fn3);
        // Pad redo data to force spanning across page 4 -> page 5.
        let big_pad = vec![0xAAu8; ps - (align8(off2 + rec2.len()) + LFS_RECORD_HEADER_SIZE) + 128];
        let pl3 = build_ntfs_log_payload(
            op::ADD_INDEX_ENTRY_ROOT,
            op::DELETE_INDEX_ENTRY_ROOT,
            &big_pad,
            &ie3,
            0,
            0,
        );
        let rec3 = build_lfs_record(0x20_300, 3, &pl3);
        let off3 = align8(off2 + rec2.len());
        let first_part = ps - off3;
        p4[off3..ps].copy_from_slice(&rec3[..first_part]);
        let rem = &rec3[first_part..];
        p5[0x40..0x40 + rem.len()].copy_from_slice(rem);

        protect(&mut p4, 0x0077).unwrap();
        protect(&mut p5, 0x0078).unwrap();
        log.extend_from_slice(&p4);
        log.extend_from_slice(&p5);

        let analysis = parse_logfile(&log, 4096, 1024);
        let restart = analysis.restart.as_ref().unwrap();
        assert_eq!(restart.page_index, 1);
        assert_eq!(restart.current_lsn, 0x20_000);
        assert_eq!(restart.clients[0].name, "NTFS");
        assert_eq!(analysis.pages_parsed, 2);
        assert_eq!(analysis.records_parsed, 3);

        let r55 = analysis.best_name_for_record(55).unwrap();
        assert_eq!(r55.file_name.name, "deleted_tax_return.pdf");
        assert_eq!(ref_record(r55.file_name.parent_ref), 20);
        assert_eq!(r55.file_name.real_size, 8192);
        assert!(r55.is_undo);

        let r77 = analysis.best_name_for_record(77).unwrap();
        assert_eq!(r77.file_name.name, "reused_slot.docx");
        assert_eq!(ref_record(r77.file_name.parent_ref), 5);

        let r88 = analysis.best_name_for_record(88).unwrap();
        assert_eq!(r88.file_name.name, "spanned_across_pages.jpg");
        assert_eq!(r88.file_name.real_size, 12345);
    }

    #[test]
    fn parses_loose_rcrd_pages_without_rstr_header() {
        let ps = 4096usize;
        let mut p0 = init_rcrd_page(ps);
        let mut p1 = init_rcrd_page(ps);

        let fn0 = build_fn_bytes((1u64 << 48) | 5, "surviving_page0.txt", 1024);
        let ie0 = build_index_entry((1u64 << 48) | 101, &fn0);
        let pl0 = build_ntfs_log_payload(
            op::DELETE_INDEX_ENTRY_ROOT,
            op::ADD_INDEX_ENTRY_ROOT,
            &[],
            &ie0,
            0,
            0,
        );
        let rec0 = build_lfs_record(0x30_100, 1, &pl0);
        p0[0x40..0x40 + rec0.len()].copy_from_slice(&rec0);

        let fn1 = build_fn_bytes((1u64 << 48) | 5, "surviving_page1.pdf", 2048);
        let ie1 = build_index_entry((1u64 << 48) | 102, &fn1);
        let pl1 = build_ntfs_log_payload(
            op::DELETE_INDEX_ENTRY_ROOT,
            op::ADD_INDEX_ENTRY_ROOT,
            &[],
            &ie1,
            0,
            0,
        );
        let rec1 = build_lfs_record(0x30_200, 2, &pl1);
        p1[0x40..0x40 + rec1.len()].copy_from_slice(&rec1);

        protect(&mut p0, 0x0011).unwrap();
        protect(&mut p1, 0x0012).unwrap();

        let mut loose = Vec::new();
        loose.extend_from_slice(&p0);
        loose.extend_from_slice(&p1);

        for analysis in [
            parse_logfile(&loose, 4096, 1024),
            parse_logfile_rcrd_pages(&loose, 4096, 1024),
        ] {
            assert_eq!(analysis.pages_parsed, 2);
            assert_eq!(analysis.records_parsed, 2);
            assert_eq!(
                analysis.best_name_for_record(101).unwrap().file_name.name,
                "surviving_page0.txt"
            );
            assert_eq!(
                analysis.best_name_for_record(102).unwrap().file_name.name,
                "surviving_page1.pdf"
            );
        }
    }

    #[test]
    fn circular_ring_wrap_from_last_page_onto_ring_start_recovers_trailing_records() {
        let ps = 4096usize;
        let total_pages = 6usize;

        for set_last_lsn in [true, false] {
            let mut log = Vec::new();
            log.extend_from_slice(&build_rstr_page(ps, 0x40_000, (total_pages * ps) as u64));
            log.extend_from_slice(&build_rstr_page(ps, 0x40_500, (total_pages * ps) as u64));
            // Pages 2 & 3: tail-copy buffer (empty).
            log.extend_from_slice(&vec![0u8; 2 * ps]);

            let mut p4 = init_rcrd_page(ps);
            let mut p5 = init_rcrd_page(ps);
            if set_last_lsn {
                // Page 5 is older (0x40_100), page 4 wrapped around and is newer (0x40_200).
                p5[0x08..0x10].copy_from_slice(&0x40_100u64.to_le_bytes());
                p4[0x08..0x10].copy_from_slice(&0x40_200u64.to_le_bytes());
            }

            // Record A starts on page 5 and wraps onto page 4 (`0x40..`).
            let fn_a = build_fn_bytes((1u64 << 48) | 5, "wrapped_span.bin", 9000);
            let ie_a = build_index_entry((1u64 << 48) | 201, &fn_a);
            let pad_a = vec![0xCCu8; ps - (0x40 + LFS_RECORD_HEADER_SIZE) + 160];
            let pl_a = build_ntfs_log_payload(
                op::ADD_INDEX_ENTRY_ROOT,
                op::DELETE_INDEX_ENTRY_ROOT,
                &pad_a,
                &ie_a,
                0,
                0,
            );
            let rec_a = build_lfs_record(0x40_100, 10, &pl_a);
            let first_part = ps - 0x40;
            p5[0x40..ps].copy_from_slice(&rec_a[..first_part]);
            let rem_a = &rec_a[first_part..];
            p4[0x40..0x40 + rem_a.len()].copy_from_slice(rem_a);

            // Record B sits on page 4 immediately AFTER Record A's wrapped tail!
            let fn_b = build_fn_bytes((1u64 << 48) | 5, "after_wrap_on_page4.docx", 4321);
            let ie_b = build_index_entry((1u64 << 48) | 202, &fn_b);
            let pl_b = build_ntfs_log_payload(
                op::DELETE_INDEX_ENTRY_ROOT,
                op::ADD_INDEX_ENTRY_ROOT,
                &[],
                &ie_b,
                0,
                0,
            );
            let rec_b = build_lfs_record(0x40_200, 11, &pl_b);
            let off_b = align8(0x40 + rem_a.len());
            p4[off_b..off_b + rec_b.len()].copy_from_slice(&rec_b);

            protect(&mut p4, 0x0081).unwrap();
            protect(&mut p5, 0x0082).unwrap();
            log.extend_from_slice(&p4);
            log.extend_from_slice(&p5);

            let analysis = parse_logfile(&log, 4096, 1024);
            assert_eq!(analysis.records_parsed, 2, "set_last_lsn={set_last_lsn}");
            assert_eq!(
                analysis.best_name_for_record(201).unwrap().file_name.name,
                "wrapped_span.bin"
            );
            assert_eq!(
                analysis.best_name_for_record(202).unwrap().file_name.name,
                "after_wrap_on_page4.docx"
            );
        }
    }

    #[test]
    fn corrupt_logfile_is_bounded_and_panic_free() {
        let garbage = vec![0xFFu8; 32 * 1024];
        let analysis = parse_logfile(&garbage, 4096, 1024);
        assert!(analysis.restart.is_none());
        assert_eq!(analysis.records_parsed, 0);
        assert!(analysis.recovered_names.is_empty());
    }
}
