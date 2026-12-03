//! MFT `FILE` records and attribute headers.

use crate::fixup::{apply_fixups, FixupReport};
use crate::runs::{decode_runs, DataRun};
use crate::util::{corrupt, slice, u16_at, u32_at, u64_at, u8_at, utf16le, Result};

/// Signature of an MFT record.
pub const FILE_MAGIC: &[u8; 4] = b"FILE";
/// Most attributes parsed from one record.
pub const MAX_ATTRIBUTES: usize = 512;

/// Record header flags.
pub mod flags {
    /// The record is in use (cleared when the file is deleted).
    pub const IN_USE: u16 = 0x0001;
    /// The record describes a directory (has a `$I30` index).
    pub const DIRECTORY: u16 = 0x0002;
    /// The record is in `$Extend`.
    pub const EXTEND: u16 = 0x0004;
    /// The record has a view index other than `$I30`.
    pub const VIEW_INDEX: u16 = 0x0008;
}

/// Attribute type codes.
pub mod attr_type {
    /// `$STANDARD_INFORMATION`.
    pub const STANDARD_INFORMATION: u32 = 0x10;
    /// `$ATTRIBUTE_LIST`.
    pub const ATTRIBUTE_LIST: u32 = 0x20;
    /// `$FILE_NAME`.
    pub const FILE_NAME: u32 = 0x30;
    /// `$OBJECT_ID`.
    pub const OBJECT_ID: u32 = 0x40;
    /// `$SECURITY_DESCRIPTOR`.
    pub const SECURITY_DESCRIPTOR: u32 = 0x50;
    /// `$VOLUME_NAME`.
    pub const VOLUME_NAME: u32 = 0x60;
    /// `$VOLUME_INFORMATION`.
    pub const VOLUME_INFORMATION: u32 = 0x70;
    /// `$DATA`.
    pub const DATA: u32 = 0x80;
    /// `$INDEX_ROOT`.
    pub const INDEX_ROOT: u32 = 0x90;
    /// `$INDEX_ALLOCATION`.
    pub const INDEX_ALLOCATION: u32 = 0xA0;
    /// `$BITMAP`.
    pub const BITMAP: u32 = 0xB0;
    /// `$REPARSE_POINT`.
    pub const REPARSE_POINT: u32 = 0xC0;
    /// End-of-attributes marker.
    pub const END: u32 = 0xFFFF_FFFF;
}

/// Attribute header flags.
pub mod attr_flags {
    /// LZNT1-compressed.
    pub const COMPRESSED: u16 = 0x0001;
    /// EFS-encrypted.
    pub const ENCRYPTED: u16 = 0x4000;
    /// Sparse.
    pub const SPARSE: u16 = 0x8000;
}

/// Record number (low 48 bits) of an MFT file reference.
pub fn ref_record(file_ref: u64) -> u64 {
    file_ref & 0x0000_FFFF_FFFF_FFFF
}

/// Sequence number (high 16 bits) of an MFT file reference.
pub fn ref_sequence(file_ref: u64) -> u16 {
    (file_ref >> 48) as u16
}

/// The fixed header of a `FILE` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecordHeader {
    /// `$LogFile` sequence number of the last change.
    pub lsn: u64,
    /// Reuse counter of this record slot.
    pub sequence: u16,
    /// Number of hard links (`$FILE_NAME` attributes in directory indexes).
    pub link_count: u16,
    /// Offset of the first attribute.
    pub attrs_offset: u16,
    /// [`flags`].
    pub flags: u16,
    /// Bytes of the record in use.
    pub bytes_in_use: u32,
    /// Allocated record size.
    pub bytes_allocated: u32,
    /// File reference of the base record (`0` for base records).
    pub base_ref: u64,
    /// The record's own number (NTFS 3.1+ only).
    pub record_number: Option<u32>,
}

impl RecordHeader {
    /// The in-use flag.
    pub fn in_use(&self) -> bool {
        self.flags & flags::IN_USE != 0
    }

    /// The directory flag.
    pub fn is_dir(&self) -> bool {
        self.flags & flags::DIRECTORY != 0
    }

    /// `true` for extension records (attributes belonging to another base record).
    /// The full reference is tested: extensions of record 0 (`$MFT`) carry only a
    /// sequence number.
    pub fn is_extension(&self) -> bool {
        self.base_ref != 0
    }
}

/// A non-resident attribute's header and runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NonResident {
    /// First VCN described by this attribute instance.
    pub start_vcn: u64,
    /// Last VCN described by this attribute instance.
    pub last_vcn: u64,
    /// Decoded runs (empty when not decoded or malformed).
    pub runs: Vec<DataRun>,
    /// Why the runs could not be decoded, if they could not.
    pub runs_error: Option<String>,
    /// `log2` of the compression unit in clusters (`0` = uncompressed).
    pub compression_unit: u16,
    /// Allocated size in bytes (valid in the first instance only).
    pub allocated_size: u64,
    /// Real (logical) size in bytes (valid in the first instance only).
    pub real_size: u64,
    /// Initialized size in bytes (valid in the first instance only).
    pub initialized_size: u64,
}

/// An attribute's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrBody {
    /// Value stored inside the record.
    Resident {
        /// The value (`None` when not retained by a lean parse).
        value: Option<Vec<u8>>,
        /// Length of the value in bytes.
        len: u32,
    },
    /// Value stored in clusters described by data runs.
    NonResident(NonResident),
}

/// One attribute of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// [`attr_type`] code.
    pub type_code: u32,
    /// Attribute (stream) name; empty for the unnamed attribute.
    pub name: String,
    /// [`attr_flags`].
    pub flags: u16,
    /// Attribute instance id, unique within the file.
    pub id: u16,
    /// Content.
    pub body: AttrBody,
}

impl Attribute {
    /// The resident value, if resident and retained.
    pub fn value(&self) -> Option<&[u8]> {
        match &self.body {
            AttrBody::Resident { value, .. } => value.as_deref(),
            AttrBody::NonResident(_) => None,
        }
    }

    /// The non-resident header, if non-resident.
    pub fn non_resident(&self) -> Option<&NonResident> {
        match &self.body {
            AttrBody::NonResident(n) => Some(n),
            AttrBody::Resident { .. } => None,
        }
    }
}

/// How strictly a record is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Reject torn records (fixup mismatches), records whose attribute chain does not
    /// end cleanly and records whose allocated size differs from the buffer. Used when
    /// sweeping raw space for records, where any doubt means "not a record".
    pub strict: bool,
    /// Keep resident values only for the small attributes recovery needs
    /// (`$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST`, `$FILE_NAME`, `$VOLUME_*`,
    /// `$REPARSE_POINT`) and decode runs only for `$ATTRIBUTE_LIST`, `$DATA` and
    /// `$INDEX_ALLOCATION`, bounding memory while cataloguing a whole MFT.
    pub lean: bool,
}

impl ParseOptions {
    /// Tolerant parse that keeps everything.
    pub const FULL: Self = Self {
        strict: false,
        lean: false,
    };
    /// Tolerant, memory-bounded parse.
    pub const LEAN: Self = Self {
        strict: false,
        lean: true,
    };
    /// Strict, memory-bounded parse.
    pub const STRICT_LEAN: Self = Self {
        strict: true,
        lean: true,
    };
}

fn keeps_value(type_code: u32) -> bool {
    matches!(
        type_code,
        attr_type::STANDARD_INFORMATION
            | attr_type::ATTRIBUTE_LIST
            | attr_type::FILE_NAME
            | attr_type::VOLUME_NAME
            | attr_type::VOLUME_INFORMATION
            | attr_type::REPARSE_POINT
    )
}

fn keeps_runs(type_code: u32) -> bool {
    matches!(
        type_code,
        attr_type::ATTRIBUTE_LIST | attr_type::DATA | attr_type::INDEX_ALLOCATION
    )
}

/// A parsed `FILE` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftRecord {
    /// Header fields.
    pub header: RecordHeader,
    /// Attributes in on-disk order.
    pub attributes: Vec<Attribute>,
    /// Fixup outcome.
    pub fixups: FixupReport,
    /// Description of the first malformed attribute (parsing stopped there), if any.
    pub attr_error: Option<String>,
}

impl MftRecord {
    /// Applies fixups to `buf` in place and parses it as a `FILE` record.
    pub fn parse(buf: &mut [u8], opts: ParseOptions) -> Result<Self> {
        let fixups = apply_fixups(buf, FILE_MAGIC)?;
        if opts.strict && !fixups.is_clean() {
            return Err(corrupt("torn record (fixup mismatch)"));
        }
        let buf: &[u8] = buf;
        let usa_ofs = u16_at(buf, 4).unwrap_or(0);
        let usa_count = u16_at(buf, 6).unwrap_or(0);
        let attrs_offset = u16_at(buf, 0x14).ok_or_else(|| corrupt("short record"))?;
        let bytes_in_use = u32_at(buf, 0x18).ok_or_else(|| corrupt("short record"))?;
        let bytes_allocated = u32_at(buf, 0x1C).ok_or_else(|| corrupt("short record"))?;
        let header = RecordHeader {
            lsn: u64_at(buf, 0x08).unwrap_or(0),
            sequence: u16_at(buf, 0x10).unwrap_or(0),
            link_count: u16_at(buf, 0x12).unwrap_or(0),
            attrs_offset,
            flags: u16_at(buf, 0x16).unwrap_or(0),
            bytes_in_use,
            bytes_allocated,
            base_ref: u64_at(buf, 0x20).unwrap_or(0),
            record_number: if usa_ofs >= 0x30 {
                u32_at(buf, 0x2C)
            } else {
                None
            },
        };
        let usa_end = usize::from(usa_ofs) + 2 * usize::from(usa_count);
        let ao = usize::from(attrs_offset);
        if ao < 0x18 || !ao.is_multiple_of(8) || ao < usa_end || ao >= buf.len() {
            return Err(corrupt(format!("attribute offset {attrs_offset:#x}")));
        }
        let in_use = usize::try_from(bytes_in_use).unwrap_or(usize::MAX);
        if opts.strict
            && (in_use > buf.len()
                || in_use <= ao
                || usize::try_from(bytes_allocated).ok() != Some(buf.len()))
        {
            return Err(corrupt("record sizes inconsistent"));
        }
        let end = in_use.clamp(ao, buf.len());
        let mut attributes = Vec::new();
        let mut attr_error = None;
        let mut off = ao;
        let mut terminated = false;
        while attributes.len() < MAX_ATTRIBUTES {
            let Some(type_code) = u32_at(buf, off) else {
                attr_error = Some(format!("attribute header at {off:#x} truncated"));
                break;
            };
            if type_code == attr_type::END {
                terminated = true;
                break;
            }
            match parse_attribute(buf, off, end, opts.lean) {
                Ok((attr, len)) => {
                    attributes.push(attr);
                    off += len;
                }
                Err(e) => {
                    attr_error = Some(format!("attribute at {off:#x}: {e}"));
                    break;
                }
            }
        }
        if opts.strict && (!terminated || attributes.is_empty()) {
            return Err(corrupt(
                attr_error.unwrap_or_else(|| "unterminated attribute chain".into()),
            ));
        }
        Ok(Self {
            header,
            attributes,
            fixups,
            attr_error,
        })
    }

    /// Attributes of type `type_code`.
    pub fn attrs(&self, type_code: u32) -> impl Iterator<Item = &Attribute> {
        self.attributes
            .iter()
            .filter(move |a| a.type_code == type_code)
    }
}

/// Parses the attribute at `off`, which must end at or before `end`. Returns the
/// attribute and its length.
fn parse_attribute(buf: &[u8], off: usize, end: usize, lean: bool) -> Result<(Attribute, usize)> {
    let type_code = u32_at(buf, off).ok_or_else(|| corrupt("truncated"))?;
    let len = usize::try_from(u32_at(buf, off + 4).ok_or_else(|| corrupt("truncated"))?)
        .map_err(|_| corrupt("length"))?;
    if len < 0x18 || !len.is_multiple_of(8) || off.checked_add(len).is_none_or(|e| e > end) {
        return Err(corrupt(format!("invalid length {len}")));
    }
    let a = slice(buf, off, len).ok_or_else(|| corrupt("out of bounds"))?;
    let non_resident = u8_at(a, 8).unwrap_or(0);
    let name_len = usize::from(u8_at(a, 9).unwrap_or(0));
    let name_off = usize::from(u16_at(a, 0x0A).unwrap_or(0));
    let name = if name_len == 0 {
        String::new()
    } else {
        utf16le(slice(a, name_off, name_len * 2).ok_or_else(|| corrupt("name out of bounds"))?)
    };
    let flags = u16_at(a, 0x0C).unwrap_or(0);
    let id = u16_at(a, 0x0E).unwrap_or(0);
    let body = match non_resident {
        0 => {
            let vlen = u32_at(a, 0x10).ok_or_else(|| corrupt("truncated"))?;
            let voff = usize::from(u16_at(a, 0x14).ok_or_else(|| corrupt("truncated"))?);
            let v = slice(a, voff, usize::try_from(vlen).unwrap_or(usize::MAX))
                .ok_or_else(|| corrupt("resident value out of bounds"))?;
            AttrBody::Resident {
                value: (!lean || keeps_value(type_code)).then(|| v.to_vec()),
                len: vlen,
            }
        }
        1 => {
            if len < 0x40 {
                return Err(corrupt("non-resident header too short"));
            }
            let start_vcn = u64_at(a, 0x10).unwrap_or(0);
            let last_vcn = u64_at(a, 0x18).unwrap_or(0);
            let runs_off = usize::from(u16_at(a, 0x20).unwrap_or(0));
            let (runs, runs_error) = if lean && !keeps_runs(type_code) {
                (Vec::new(), None)
            } else {
                match a.get(runs_off..).filter(|_| runs_off >= 0x40) {
                    None => (Vec::new(), Some("mapping pairs out of bounds".to_string())),
                    Some(bytes) => match decode_runs(bytes, start_vcn) {
                        Ok(r) => (r, None),
                        Err(e) => (Vec::new(), Some(e.to_string())),
                    },
                }
            };
            AttrBody::NonResident(NonResident {
                start_vcn,
                last_vcn,
                runs,
                runs_error,
                compression_unit: u16_at(a, 0x22).unwrap_or(0),
                allocated_size: u64_at(a, 0x28).unwrap_or(0),
                real_size: u64_at(a, 0x30).unwrap_or(0),
                initialized_size: u64_at(a, 0x38).unwrap_or(0),
            })
        }
        other => return Err(corrupt(format!("non-resident flag {other}"))),
    };
    Ok((
        Attribute {
            type_code,
            name,
            flags,
            id,
            body,
        },
        len,
    ))
}
