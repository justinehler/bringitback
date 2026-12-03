//! Merging a base record and its extension records into one file with named streams.

use std::collections::HashSet;

use crate::attr::{
    namespace_rank, parse_attribute_list, parse_file_name, parse_reparse_point,
    parse_standard_information, FileName, ReparsePoint, StandardInformation,
};
use crate::record::{
    attr_flags, attr_type, flags, ref_record, ref_sequence, AttrBody, MftRecord, NonResident,
};
use crate::runs::DataRun;
use crate::util::Result;

/// Most extension records merged into one file.
pub const MAX_EXTENSIONS: usize = 256;
/// Most `$FILE_NAME` attributes kept per file.
const MAX_NAMES: usize = 64;
/// Most streams kept per file.
pub const MAX_STREAMS: usize = 1024;

/// Where a record lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordLoc {
    /// Slot `n` of the mounted MFT.
    Index(u64),
    /// Found at this device byte offset by the orphaned-record sweep.
    Offset(u64),
}

/// One `$DATA` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Stream name; empty for the default stream.
    pub name: String,
    /// The value is stored inside the record.
    pub resident: bool,
    /// Logical size in bytes.
    pub size: u64,
    /// Allocated size in bytes.
    pub allocated: u64,
    /// Initialized size in bytes (bytes past it read as zeros).
    pub initialized: u64,
    /// Runs of every instance, sorted by VCN.
    pub runs: Vec<DataRun>,
    /// Attribute flags ([`attr_flags`]).
    pub flags: u16,
    /// `log2` of the compression unit in clusters.
    pub compression_unit: u16,
    /// Record holding the resident value (or the first instance).
    pub data_record: RecordLoc,
    /// Attribute id of that instance.
    pub attr_id: u16,
    /// Problems decoding the runs.
    pub runs_error: Option<String>,
}

impl Stream {
    /// LZNT1-compressed.
    pub fn compressed(&self) -> bool {
        self.flags & attr_flags::COMPRESSED != 0 && self.compression_unit != 0
    }

    /// EFS-encrypted.
    pub fn encrypted(&self) -> bool {
        self.flags & attr_flags::ENCRYPTED != 0
    }

    /// Marked sparse.
    pub fn sparse(&self) -> bool {
        self.flags & attr_flags::SPARSE != 0
    }
}

/// A file assembled from its base record and extension records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    /// MFT record number of the base record.
    pub record: u64,
    /// Where the base record was read.
    pub loc: RecordLoc,
    /// Base record sequence number.
    pub sequence: u16,
    /// Base record header flags.
    pub flags: u16,
    /// Hard link count.
    pub link_count: u16,
    /// `$LogFile` sequence number of the base record.
    pub lsn: u64,
    /// Every `$FILE_NAME`.
    pub names: Vec<FileName>,
    /// `$STANDARD_INFORMATION`.
    pub si: Option<StandardInformation>,
    /// `$DATA` streams; the default (unnamed) stream first when present.
    pub streams: Vec<Stream>,
    /// `$REPARSE_POINT`.
    pub reparse: Option<ReparsePoint>,
    /// Extension records merged in.
    pub extensions: Vec<u64>,
    /// Non-fatal problems.
    pub problems: Vec<String>,
}

impl FileInfo {
    /// The record is in use.
    pub fn in_use(&self) -> bool {
        self.flags & flags::IN_USE != 0
    }

    /// The record is a directory.
    pub fn is_dir(&self) -> bool {
        self.flags & flags::DIRECTORY != 0
    }

    /// The best display name: Win32 over POSIX over DOS-only 8.3 names.
    pub fn best_name(&self) -> Option<&FileName> {
        let mut best: Option<&FileName> = None;
        for n in &self.names {
            if best.is_none_or(|b| namespace_rank(n.namespace) > namespace_rank(b.namespace)) {
                best = Some(n);
            }
        }
        best
    }

    /// The default `$DATA` stream.
    pub fn default_stream(&self) -> Option<&Stream> {
        self.streams.iter().find(|s| s.name.is_empty())
    }
}

/// `true` when an extension or child holding `reference` belongs to a record whose
/// current sequence number is `current` (NTFS bumps the sequence number when it frees a
/// record, so a deleted record may be one ahead of the references to it).
pub fn sequence_matches(reference: u64, current: u16, current_in_use: bool) -> bool {
    let s = ref_sequence(reference);
    s == 0 || s == current || (!current_in_use && s.wrapping_add(1) == current)
}

/// Merges `base` (record `number`, read at `loc`) with its extension records.
///
/// * `fetch` returns the record with a given number (from the same MFT or sweep group).
/// * `known_extensions` lists extension records found by scanning headers, which are
///   merged even when the attribute list is damaged.
/// * `read_list` reads a non-resident `$ATTRIBUTE_LIST` value.
pub fn merge_file(
    base: &MftRecord,
    number: u64,
    loc: RecordLoc,
    fetch: &mut dyn FnMut(u64) -> Option<(RecordLoc, MftRecord)>,
    known_extensions: &[u64],
    read_list: &mut dyn FnMut(&NonResident) -> Result<Vec<u8>>,
) -> FileInfo {
    let mut problems = Vec::new();
    if let Some(e) = &base.attr_error {
        problems.push(e.clone());
    }
    if !base.fixups.is_clean() {
        problems.push(format!("{} torn sectors", base.fixups.mismatches));
    }
    // Extension records named by the attribute list, then any found by header scan.
    let mut ext_numbers: Vec<u64> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::from([number]);
    if let Some(list) = base.attrs(attr_type::ATTRIBUTE_LIST).next() {
        let value = match &list.body {
            AttrBody::Resident { value, .. } => Ok(value.clone().unwrap_or_default()),
            AttrBody::NonResident(nr) => read_list(nr),
        };
        match value {
            Ok(v) => {
                for e in parse_attribute_list(&v) {
                    let r = ref_record(e.record_ref);
                    if seen.insert(r) {
                        ext_numbers.push(r);
                    }
                }
            }
            Err(e) => problems.push(format!("attribute list unreadable: {e}")),
        }
    }
    for &r in known_extensions {
        if seen.insert(r) {
            ext_numbers.push(r);
        }
    }
    if ext_numbers.len() > MAX_EXTENSIONS {
        problems.push(format!(
            "{} extension records; only {MAX_EXTENSIONS} merged",
            ext_numbers.len()
        ));
        ext_numbers.truncate(MAX_EXTENSIONS);
    }
    let mut records: Vec<(RecordLoc, MftRecord)> = Vec::new();
    let mut extensions = Vec::new();
    for r in ext_numbers {
        match fetch(r) {
            Some((l, ext))
                if ext.header.is_extension()
                    && ref_record(ext.header.base_ref) == number
                    && sequence_matches(
                        ext.header.base_ref,
                        base.header.sequence,
                        base.header.in_use(),
                    ) =>
            {
                extensions.push(r);
                records.push((l, ext));
            }
            Some(_) => problems.push(format!("record {r} is not an extension of this file")),
            None => problems.push(format!("extension record {r} unreadable")),
        }
    }

    let mut si = None;
    let mut names: Vec<FileName> = Vec::new();
    let mut reparse = None;
    // (name, instances)
    let mut data: Vec<(String, Vec<Instance>)> = Vec::new();
    let all = std::iter::once((loc, base)).chain(records.iter().map(|(l, r)| (*l, r)));
    for (l, rec) in all {
        for a in &rec.attributes {
            match a.type_code {
                attr_type::STANDARD_INFORMATION if si.is_none() => {
                    si = a.value().and_then(parse_standard_information);
                }
                attr_type::FILE_NAME if names.len() < MAX_NAMES => {
                    if let Some(f) = a.value().and_then(parse_file_name) {
                        if !names.contains(&f) {
                            names.push(f);
                        }
                    }
                }
                attr_type::REPARSE_POINT if reparse.is_none() => {
                    reparse = a.value().and_then(parse_reparse_point);
                }
                attr_type::DATA => {
                    let inst = (l, a.id, a.flags, a.body.clone());
                    if let Some((_, v)) = data.iter_mut().find(|(n, _)| *n == a.name) {
                        v.push(inst);
                    } else if data.len() < MAX_STREAMS {
                        data.push((a.name.clone(), vec![inst]));
                    }
                }
                _ => {}
            }
        }
    }
    let mut streams: Vec<Stream> = data
        .into_iter()
        .filter_map(|(name, insts)| build_stream(name, insts, &mut problems))
        .collect();
    streams.sort_by_key(|s| !s.name.is_empty());
    FileInfo {
        record: number,
        loc,
        sequence: base.header.sequence,
        flags: base.header.flags,
        link_count: base.header.link_count,
        lsn: base.header.lsn,
        names,
        si,
        streams,
        reparse,
        extensions,
        problems,
    }
}

/// One attribute instance of a stream: (record, attribute id, flags, body).
type Instance = (RecordLoc, u16, u16, AttrBody);

fn build_stream(
    name: String,
    mut insts: Vec<Instance>,
    problems: &mut Vec<String>,
) -> Option<Stream> {
    // A resident instance is the whole stream.
    if let Some((l, id, fl, AttrBody::Resident { len, .. })) = insts
        .iter()
        .find(|(_, _, _, b)| matches!(b, AttrBody::Resident { .. }))
    {
        return Some(Stream {
            name,
            resident: true,
            size: u64::from(*len),
            allocated: u64::from(*len),
            initialized: u64::from(*len),
            runs: Vec::new(),
            flags: *fl,
            compression_unit: 0,
            data_record: *l,
            attr_id: *id,
            runs_error: None,
        });
    }
    insts.sort_by_key(|(_, _, _, b)| match b {
        AttrBody::NonResident(n) => n.start_vcn,
        AttrBody::Resident { .. } => 0,
    });
    let mut first: Option<(RecordLoc, u16, u16, NonResident)> = None;
    let mut runs = Vec::new();
    let mut runs_error = None;
    let mut next_vcn = 0u64;
    for (l, id, fl, body) in insts {
        let AttrBody::NonResident(nr) = body else {
            continue;
        };
        if nr.start_vcn != next_vcn && first.is_some() {
            problems.push(format!(
                "stream {name:?}: instance at VCN {} after {next_vcn}",
                nr.start_vcn
            ));
        }
        if let Some(e) = &nr.runs_error {
            runs_error.get_or_insert_with(|| e.clone());
        }
        next_vcn = nr.last_vcn.saturating_add(1);
        runs.extend(nr.runs.iter().copied());
        if first.is_none() && nr.start_vcn == 0 {
            first = Some((l, id, fl, nr));
        }
    }
    let Some((l, id, fl, nr)) = first else {
        problems.push(format!("stream {name:?} lacks its first instance"));
        return None;
    };
    runs.sort_by_key(|r| r.vcn);
    runs.dedup();
    Some(Stream {
        name,
        resident: false,
        size: nr.real_size,
        allocated: nr.allocated_size,
        initialized: nr.initialized_size.min(nr.real_size),
        runs,
        flags: fl,
        compression_unit: nr.compression_unit,
        data_record: l,
        attr_id: id,
        runs_error,
    })
}
