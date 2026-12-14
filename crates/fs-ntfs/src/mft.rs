//! Locating and reading the Master File Table.
//!
//! The `$MFT` file describes itself: record 0's unnamed `$DATA` attribute maps the whole
//! table, which can be fragmented (and, when very fragmented, continued in extension
//! records listed in record 0's `$ATTRIBUTE_LIST`). When record 0 is unreadable, the copy
//! in `$MFTMirr` is used; when both are gone, the table is read linearly from the boot
//! sector's MFT cluster until it stops looking like an MFT.

use std::collections::HashSet;

use bib_fs::{read_from_extents, BibFsError, ExtentRun};
use bib_io::BlockDevice;

use crate::attr::parse_attribute_list;
use crate::boot::BootSector;
use crate::record::{attr_type, ref_record, MftRecord, NonResident, ParseOptions, FILE_MAGIC};
use crate::runs::{runs_to_extents, DataRun};
use crate::util::{corrupt, Result};

/// Most extension records followed for `$MFT`'s own attribute list.
const MAX_MFT_EXTENSIONS: usize = 4096;
/// Largest attribute list read (`$ATTRIBUTE_LIST` values are at most 256 KiB on disk).
pub const MAX_ATTR_LIST_BYTES: u64 = 1024 * 1024;
/// Consecutive non-records that end a linear MFT scan.
const LINEAR_GAP_LIMIT: u64 = 1024;

/// How the MFT map was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MftSource {
    /// From `$MFT` record 0.
    Primary,
    /// From the copy of record 0 in `$MFTMirr`.
    Mirror,
    /// Record 0 and its mirror are unusable: the table is assumed contiguous from the
    /// boot sector's MFT cluster.
    Linear,
}

impl MftSource {
    /// Stable name for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            MftSource::Primary => "mft",
            MftSource::Mirror => "mftmirr",
            MftSource::Linear => "linear",
        }
    }
}

/// The byte map of the `$MFT` stream.
#[derive(Debug, Clone)]
pub struct Mft {
    /// Record size in bytes.
    pub record_size: u32,
    /// Device extents of the stream, sorted.
    pub extents: Vec<ExtentRun>,
    /// Stream size in bytes (record count × record size).
    pub size: u64,
    /// How the map was found.
    pub source: MftSource,
    /// Problems found while locating the table.
    pub warnings: Vec<String>,
}

impl Mft {
    /// Number of record slots.
    pub fn record_count(&self) -> u64 {
        self.size / u64::from(self.record_size.max(1))
    }

    /// First record slot at or after `index` that the map places on the device (`None`
    /// past the last one): slots in holes of the map hold nothing to read.
    pub fn next_mapped_record(&self, index: u64) -> Option<u64> {
        let rs = u64::from(self.record_size.max(1));
        let off = index.checked_mul(rs).filter(|&o| o < self.size)?;
        let i = self.extents.partition_point(|e| e.logical_end() <= off);
        let e = self
            .extents
            .get(i..)?
            .iter()
            .find(|e| e.phys_offset.is_some())?;
        let start = e.logical_offset.max(off);
        (start < self.size).then_some(start / rs)
    }

    /// Reads the raw (not fixed-up) bytes of record `index`.
    pub fn read_raw(&self, dev: &dyn BlockDevice, index: u64) -> Result<Vec<u8>> {
        let rs = u64::from(self.record_size);
        let off = index
            .checked_mul(rs)
            .filter(|o| o.saturating_add(rs) <= self.size)
            .ok_or_else(|| BibFsError::NotFound(format!("MFT record {index}")))?;
        let mut buf = vec![0u8; self.record_size as usize];
        read_from_extents(dev, &self.extents, self.size, off, &mut buf)?;
        Ok(buf)
    }

    /// Reads, fixes up and parses record `index`.
    pub fn read_record(
        &self,
        dev: &dyn BlockDevice,
        index: u64,
        opts: ParseOptions,
    ) -> Result<MftRecord> {
        let mut buf = self.read_raw(dev, index)?;
        MftRecord::parse(&mut buf, opts)
    }

    /// Reads raw records starting at `first` into `buf` (a multiple of the record size);
    /// returns the number of bytes filled.
    pub fn read_chunk(&self, dev: &dyn BlockDevice, first: u64, buf: &mut [u8]) -> Result<usize> {
        let off = first.saturating_mul(u64::from(self.record_size));
        Ok(read_from_extents(dev, &self.extents, self.size, off, buf)?)
    }

    /// Physical byte ranges `(offset, len)` holding the table.
    pub fn physical_ranges(&self) -> Vec<(u64, u64)> {
        self.extents
            .iter()
            .filter_map(|e| Some((e.phys_offset?, e.len)))
            .collect()
    }

    /// Locates the MFT of the volume described by `boot`.
    pub fn locate(dev: &dyn BlockDevice, boot: &BootSector) -> Self {
        let mut warnings = Vec::new();
        for (lcn, source) in [
            (boot.mft_lcn, MftSource::Primary),
            (boot.mftmirr_lcn, MftSource::Mirror),
        ] {
            match Self::from_record0(dev, boot, lcn, source) {
                Ok(mut m) => {
                    warnings.append(&mut m.warnings);
                    m.warnings = warnings;
                    return m;
                }
                Err(e) => warnings.push(format!(
                    "{} record 0 at cluster {lcn} unusable: {e}",
                    if source == MftSource::Primary {
                        "$MFT"
                    } else {
                        "$MFTMirr"
                    }
                )),
            }
        }
        let mut m = Self::linear(dev, boot);
        warnings.push(format!(
            "reading the MFT linearly from cluster {}: {} record slots",
            boot.mft_lcn,
            m.record_count()
        ));
        m.warnings = warnings;
        m
    }

    fn from_record0(
        dev: &dyn BlockDevice,
        boot: &BootSector,
        lcn: u64,
        source: MftSource,
    ) -> Result<Self> {
        let rs = boot.mft_record_size;
        let off = boot
            .cluster_offset(lcn)
            .ok_or_else(|| corrupt("MFT cluster overflows"))?;
        let mut buf = vec![0u8; rs as usize];
        dev.read_exact_at(off, &mut buf)?;
        let rec = MftRecord::parse(&mut buf, ParseOptions::FULL)?;
        if !rec.header.in_use() || rec.header.is_extension() {
            return Err(corrupt("record 0 is not an in-use base record"));
        }
        if rec.header.record_number.is_some_and(|n| n != 0) {
            return Err(corrupt("record 0 carries another record number"));
        }
        let mut pieces: Vec<NonResident> = data_pieces(&rec);
        let first = pieces
            .iter()
            .find(|p| p.start_vcn == 0)
            .cloned()
            .ok_or_else(|| corrupt("record 0 has no non-resident $DATA"))?;
        let total_clusters = boot.total_clusters();
        let size = first.real_size.min(boot.volume_bytes());
        if size < u64::from(rs) * 4 {
            return Err(corrupt(format!(
                "implausible $MFT size {}",
                first.real_size
            )));
        }
        let mut warnings = Vec::new();
        let build = |pieces: &[NonResident]| {
            let runs: Vec<DataRun> = pieces.iter().flat_map(|p| p.runs.iter().copied()).collect();
            runs_to_extents(&runs, boot.cluster_size, size, size, total_clusters)
        };
        // A very fragmented $MFT continues its runs in extension records.
        if let Some(list) = rec.attrs(attr_type::ATTRIBUTE_LIST).next() {
            let partial = Mft {
                record_size: rs,
                extents: build(&pieces).extents,
                size,
                source,
                warnings: Vec::new(),
            };
            let value = match &list.body {
                crate::record::AttrBody::Resident { value, .. } => {
                    value.clone().unwrap_or_default()
                }
                crate::record::AttrBody::NonResident(nr) => {
                    read_non_resident(dev, boot, nr, MAX_ATTR_LIST_BYTES)?
                }
            };
            let mut seen = HashSet::from([0u64]);
            for e in parse_attribute_list(&value) {
                let r = ref_record(e.record_ref);
                if e.type_code != attr_type::DATA || !e.name.is_empty() || !seen.insert(r) {
                    continue;
                }
                if seen.len() > MAX_MFT_EXTENSIONS {
                    warnings.push("too many $MFT extension records".into());
                    break;
                }
                match partial.read_record(dev, r, ParseOptions::FULL) {
                    Ok(ext)
                        if ext.header.is_extension() && ref_record(ext.header.base_ref) == 0 =>
                    {
                        pieces.extend(data_pieces(&ext));
                    }
                    Ok(_) => warnings.push(format!("$MFT extension record {r} has another base")),
                    Err(e) => warnings.push(format!("$MFT extension record {r}: {e}")),
                }
            }
        }
        pieces.sort_by_key(|p| p.start_vcn);
        let map = build(&pieces);
        if map.invalid_runs > 0 {
            warnings.push(format!(
                "{} $MFT runs point outside the volume",
                map.invalid_runs
            ));
        }
        let first_phys = map.extents.first().and_then(|e| e.phys_offset);
        if first_phys != boot.cluster_offset(boot.mft_lcn) {
            if source == MftSource::Primary {
                return Err(corrupt("record 0 does not map the MFT's own first cluster"));
            }
            warnings.push("$MFTMirr's record 0 disagrees with the boot sector".into());
        }
        let mut extents = map.extents;
        let readable_end = clip_to_device(&mut extents, dev.len());
        if extents.is_empty() {
            return Err(corrupt("record 0 maps no clusters on the device"));
        }
        // Nothing past the last mapped byte can hold a record: a `$DATA` size (and a
        // boot sector) claiming far more than the device holds does not make the scan
        // walk billions of empty slots.
        if readable_end < size {
            warnings.push(format!(
                "$MFT claims {size} bytes but maps only {readable_end} on the device"
            ));
        }
        let size = size.min(readable_end);
        Ok(Self {
            record_size: rs,
            extents,
            size,
            source,
            warnings,
        })
    }

    fn linear(dev: &dyn BlockDevice, boot: &BootSector) -> Self {
        let rs = u64::from(boot.mft_record_size);
        let start = boot.cluster_offset(boot.mft_lcn).unwrap_or(0);
        let end = boot.volume_bytes().min(dev.len());
        let mut last_valid: Option<u64> = None;
        let mut index = 0u64;
        let chunk_records = (1024 * 1024 / rs).max(1);
        let mut buf = vec![0u8; (chunk_records * rs) as usize];
        'outer: loop {
            let off = start.saturating_add(index.saturating_mul(rs));
            if off.saturating_add(rs) > end {
                break;
            }
            let avail = ((end - off) / rs).min(chunk_records);
            let Some(chunk) = buf.get_mut(..(avail * rs) as usize) else {
                break;
            };
            if dev.read_exact_at(off, chunk).is_err() {
                chunk.fill(0);
            }
            for (i, rec) in chunk.chunks_exact(rs as usize).enumerate() {
                let idx = index + i as u64;
                if rec.get(..4) == Some(&FILE_MAGIC[..]) || rec.get(..4) == Some(b"BAAD") {
                    // A record numbered for another slot means the table was fragmented
                    // here: stop, and leave the rest to the orphaned-record sweep.
                    let usa_ofs = crate::util::u16_at(rec, 4).unwrap_or(0);
                    let number = crate::util::u32_at(rec, 0x2C);
                    if usa_ofs >= 0x30 && number.is_some_and(|n| u64::from(n) != idx) {
                        break 'outer;
                    }
                    last_valid = Some(idx);
                } else if idx.saturating_sub(last_valid.map_or(0, |l| l + 1)) >= LINEAR_GAP_LIMIT {
                    break 'outer;
                }
            }
            index += avail;
        }
        let size = last_valid.map_or(0, |l| (l + 1) * rs);
        Self {
            record_size: boot.mft_record_size,
            extents: vec![ExtentRun {
                logical_offset: 0,
                phys_offset: Some(start),
                len: size,
            }],
            size,
            source: MftSource::Linear,
            warnings: Vec::new(),
        }
    }
}

/// Keeps only the device-backed parts of `extents` (holes read as zeros anyway, and a
/// boot sector claiming more clusters than the device holds lets runs map clusters that
/// do not exist). Returns the logical end of the last byte left on the device.
fn clip_to_device(extents: &mut Vec<ExtentRun>, dev_len: u64) -> u64 {
    let mut end = 0u64;
    extents.retain_mut(|e| match e.phys_offset {
        Some(p) if p < dev_len => {
            e.len = e.len.min(dev_len - p);
            end = end.max(e.logical_end());
            e.len > 0
        }
        _ => false,
    });
    end
}

/// The unnamed `$DATA` pieces of a record.
fn data_pieces(rec: &MftRecord) -> Vec<NonResident> {
    rec.attrs(attr_type::DATA)
        .filter(|a| a.name.is_empty())
        .filter_map(|a| a.non_resident().cloned())
        .collect()
}

/// Reads a whole non-resident attribute value (first instance only), up to `cap` bytes.
pub fn read_non_resident(
    dev: &dyn BlockDevice,
    boot: &BootSector,
    nr: &NonResident,
    cap: u64,
) -> Result<Vec<u8>> {
    if nr.real_size > cap {
        return Err(BibFsError::LimitExceeded(format!(
            "attribute of {} bytes",
            nr.real_size
        )));
    }
    let map = runs_to_extents(
        &nr.runs,
        boot.cluster_size,
        nr.real_size,
        nr.initialized_size,
        boot.total_clusters(),
    );
    let mut out = vec![0u8; nr.real_size as usize];
    read_from_extents(dev, &map.extents, nr.real_size, 0, &mut out)?;
    Ok(out)
}
