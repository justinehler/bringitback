//! Data runs ("mapping pairs") of non-resident attributes.
//!
//! Each run starts with a header byte whose low nibble is the size of the run-length
//! field and whose high nibble is the size of the LCN-delta field. The length is
//! unsigned; the delta is signed and relative to the previous run's LCN. A run with no
//! delta field is sparse (reads as zeros). A zero header byte ends the list.

use bib_fs::ExtentRun;

use crate::util::{corrupt, Result};

/// Largest number of runs decoded for one attribute.
pub const MAX_RUNS: usize = 1 << 20;

/// One decoded run, in clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataRun {
    /// First virtual cluster number covered by the run.
    pub vcn: u64,
    /// Length in clusters.
    pub clusters: u64,
    /// First logical cluster on the volume, `None` for a sparse run.
    pub lcn: Option<u64>,
}

impl DataRun {
    /// Exclusive end VCN.
    pub fn end_vcn(&self) -> u64 {
        self.vcn.saturating_add(self.clusters)
    }
}

fn read_le(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

/// Decodes a mapping-pairs array whose first run starts at `start_vcn`.
///
/// Decoding stops at the terminating zero byte or the end of `bytes`. Malformed runs
/// (zero length, oversized fields, negative or overflowing LCNs) are errors.
pub fn decode_runs(bytes: &[u8], start_vcn: u64) -> Result<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut vcn = start_vcn;
    let mut lcn: i64 = 0;
    while let Some(&header) = bytes.get(pos) {
        if header == 0 {
            break;
        }
        if runs.len() >= MAX_RUNS {
            return Err(corrupt("too many data runs"));
        }
        let len_n = usize::from(header & 0x0F);
        let off_n = usize::from(header >> 4);
        if len_n == 0 || len_n > 8 || off_n > 8 {
            return Err(corrupt(format!("invalid data run header {header:#04x}")));
        }
        let len_bytes = bytes
            .get(pos + 1..pos + 1 + len_n)
            .ok_or_else(|| corrupt("truncated data run"))?;
        let clusters = read_le(len_bytes);
        if clusters == 0 {
            return Err(corrupt("zero-length data run"));
        }
        let off_start = pos + 1 + len_n;
        let run_lcn = if off_n == 0 {
            None
        } else {
            let off_bytes = bytes
                .get(off_start..off_start + off_n)
                .ok_or_else(|| corrupt("truncated data run"))?;
            let raw = read_le(off_bytes);
            let shift = 64 - 8 * off_n as u32;
            let delta = if shift == 0 {
                raw as i64
            } else {
                ((raw << shift) as i64) >> shift
            };
            lcn = lcn
                .checked_add(delta)
                .filter(|&l| l >= 0)
                .ok_or_else(|| corrupt("data run LCN out of range"))?;
            Some(lcn as u64)
        };
        runs.push(DataRun {
            vcn,
            clusters,
            lcn: run_lcn,
        });
        vcn = vcn
            .checked_add(clusters)
            .ok_or_else(|| corrupt("data run VCN overflows"))?;
        pos = off_start + off_n;
    }
    Ok(runs)
}

/// Encodes runs (in VCN order, contiguous) as a mapping-pairs array, terminated.
pub fn encode_runs(runs: &[DataRun]) -> Vec<u8> {
    fn min_unsigned(v: u64) -> usize {
        (1..=8)
            .find(|&n| n == 8 || v < (1u64 << (8 * n)))
            .unwrap_or(8)
    }
    fn min_signed(v: i64) -> usize {
        (1..=8)
            .find(|&n| {
                if n == 8 {
                    return true;
                }
                let lim = 1i64 << (8 * n - 1);
                v >= -lim && v < lim
            })
            .unwrap_or(8)
    }
    let mut out = Vec::new();
    let mut prev: i64 = 0;
    for r in runs {
        let ln = min_unsigned(r.clusters);
        let (on, delta) = match r.lcn {
            Some(l) => {
                let d = (l as i64).wrapping_sub(prev);
                prev = l as i64;
                (min_signed(d), d)
            }
            None => (0, 0),
        };
        out.push(((on as u8) << 4) | ln as u8);
        out.extend_from_slice(r.clusters.to_le_bytes().get(..ln).unwrap_or_default());
        out.extend_from_slice(delta.to_le_bytes().get(..on).unwrap_or_default());
    }
    out.push(0);
    out
}

/// Byte-level mapping of a stream built from its runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamMap {
    /// Content extents, sorted, clipped to the stream size (rounded up to a cluster);
    /// bytes past the initialized size are sparse.
    pub extents: Vec<ExtentRun>,
    /// Runs that pointed outside the volume and were turned into holes.
    pub invalid_runs: usize,
}

/// Converts runs to byte extents.
///
/// * `size` — the stream's real size; runs past it (rounded up to a cluster) are dropped.
/// * `initialized` — bytes at or past this offset read as zeros (made sparse).
/// * `total_clusters` — runs reaching past the volume become holes and are counted.
pub fn runs_to_extents(
    runs: &[DataRun],
    cluster_size: u32,
    size: u64,
    initialized: u64,
    total_clusters: u64,
) -> StreamMap {
    let cs = u64::from(cluster_size.max(1));
    let limit = size.div_ceil(cs).saturating_mul(cs);
    let init = initialized.min(size);
    let mut map = StreamMap::default();
    let mut sorted: Vec<&DataRun> = runs.iter().collect();
    sorted.sort_by_key(|r| r.vcn);
    let mut prev_end = 0u64;
    for r in sorted {
        let (Some(logical), Some(len)) = (r.vcn.checked_mul(cs), r.clusters.checked_mul(cs)) else {
            continue;
        };
        if logical >= limit || logical < prev_end {
            continue;
        }
        let len = len.min(limit - logical);
        prev_end = logical + len;
        let phys = match r.lcn {
            None => None,
            Some(l) if l.saturating_add(r.clusters) > total_clusters => {
                map.invalid_runs += 1;
                None
            }
            Some(l) => l.checked_mul(cs),
        };
        // Split at the initialized size: everything past it reads as zeros.
        match phys {
            Some(p) if logical + len > init => {
                if logical < init {
                    map.extents.push(ExtentRun {
                        logical_offset: logical,
                        phys_offset: Some(p),
                        len: init - logical,
                    });
                }
                // The slack of the final cluster past the real size is not content.
                let start = logical.max(init);
                if start < size {
                    map.extents.push(ExtentRun {
                        logical_offset: start,
                        phys_offset: None,
                        len: logical + len - start,
                    });
                }
            }
            _ => map.extents.push(ExtentRun {
                logical_offset: logical,
                phys_offset: phys,
                len,
            }),
        }
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn decodes_signed_deltas_and_sparse() {
        // 0x21: 1-byte length, 2-byte offset. 0x01: sparse. 0x11 negative delta.
        let bytes = [
            0x21, 0x10, 0x00, 0x01, // 16 clusters at LCN 256
            0x01, 0x08, // 8 sparse clusters
            0x11, 0x04, 0xF0, // 4 clusters at 256 - 16 = 240
            0x00,
        ];
        let runs = decode_runs(&bytes, 0).unwrap();
        assert_eq!(
            runs,
            vec![
                DataRun {
                    vcn: 0,
                    clusters: 16,
                    lcn: Some(256)
                },
                DataRun {
                    vcn: 16,
                    clusters: 8,
                    lcn: None
                },
                DataRun {
                    vcn: 24,
                    clusters: 4,
                    lcn: Some(240)
                },
            ]
        );
        assert_eq!(decode_runs(&encode_runs(&runs), 0).unwrap(), runs);
    }

    #[test]
    fn rejects_malformed() {
        assert!(decode_runs(&[0x10, 0x00], 0).is_err()); // zero length field size
        assert!(decode_runs(&[0x11, 0x00, 0x05], 0).is_err()); // zero length
        assert!(decode_runs(&[0x11, 0x01, 0xFF], 0).is_err()); // negative LCN
        assert!(decode_runs(&[0x31, 0x01, 0x00], 0).is_err()); // truncated
        assert!(decode_runs(&[0x19, 0x01], 0).is_err()); // 9-byte length
        assert_eq!(decode_runs(&[], 7).unwrap(), vec![]);
    }

    #[test]
    fn extents_clip_and_split() {
        let runs = [
            DataRun {
                vcn: 0,
                clusters: 2,
                lcn: Some(10),
            },
            DataRun {
                vcn: 2,
                clusters: 1,
                lcn: None,
            },
            DataRun {
                vcn: 3,
                clusters: 10,
                lcn: Some(50),
            },
            DataRun {
                vcn: 13,
                clusters: 1,
                lcn: Some(5000),
            },
        ];
        let m = runs_to_extents(&runs, 4096, 4 * 4096 + 1, 3 * 4096 + 100, 1000);
        assert_eq!(
            m.extents,
            vec![
                ExtentRun {
                    logical_offset: 0,
                    phys_offset: Some(40960),
                    len: 8192
                },
                ExtentRun {
                    logical_offset: 8192,
                    phys_offset: None,
                    len: 4096
                },
                ExtentRun {
                    logical_offset: 12288,
                    phys_offset: Some(50 * 4096),
                    len: 100
                },
                ExtentRun {
                    logical_offset: 12388,
                    phys_offset: None,
                    len: 2 * 4096 - 100
                },
            ]
        );
        let m = runs_to_extents(&runs, 4096, 20 * 4096, 20 * 4096, 1000);
        assert_eq!(m.invalid_runs, 1);
        assert_eq!(m.extents.last().unwrap().phys_offset, None);
    }
}
