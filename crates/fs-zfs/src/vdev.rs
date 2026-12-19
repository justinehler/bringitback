//! Vdev geometry and multi-device pool topology: which bytes of which member disks hold
//! a DVA, mirror failover, and RAID-Z1/Z2/Z3 parity reconstruction.
//!
//! A pool is a stripe of top-level vdevs (`vdev_tree.id`, `vdev_children` in the label
//! configuration); each top-level vdev is a plain `disk`, a `mirror` (every child holds
//! a full copy) or a `raidz` (each block is split into data columns plus `nparity`
//! parity columns spread round-robin across the children).
//!
//! [`PoolTopology`] routes every DVA `(vdev, offset, asize)` to its top-level vdev:
//!
//! * `disk`: reads `offset + 4 MiB` from the single leaf device;
//! * `mirror`: reads from surviving children in order, failing over on I/O error or
//!   checksum mismatch (silent bitrot);
//! * `raidz`: [`raidz_map`] reproduces OpenZFS `vdev_raidz_map_alloc`; reads data
//!   columns directly when healthy, reconstructs up to `nparity` missing disks via
//!   OpenZFS GF(2^8) Reed-Solomon (`P`, `Q`, `R` over polynomial `0x11d`), and performs
//!   combinatorial parity reconstruction when a surviving disk returns silently
//!   corrupted bytes.
//!
//! [`VdevLayout`] is retained for single-disk label inspection and backward
//! compatibility.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

use bib_fs::{BibFsError, BlockDevice};
use serde_json::{json, Value};

use crate::blkptr::{Dva, VDEV_LABEL_START};
use crate::checksum::Verify;
use crate::nvlist::NvList;

/// Maximum top-level vdevs accepted from untrusted label metadata.
pub const MAX_TOP_VDEVS: u64 = 4096;
/// Maximum child disks in one mirror or RAID-Z vdev (GF(2^8) exponents repeat at 255).
pub const MAX_VDEV_CHILDREN: usize = 255;
/// Maximum logical/physical block size read through a vdev.
const MAX_VDEV_BLOCK: u64 = 32 << 20;
/// Maximum combinatorial bitrot recovery attempts per RAID-Z block read.
const MAX_RAIDZ_COMB_ATTEMPTS: usize = 512;

/// Kind of the top-level vdev this disk belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VdevKind {
    /// A single disk (or file).
    Disk,
    /// An n-way mirror.
    Mirror {
        /// Number of children.
        children: u64,
    },
    /// RAID-Z with `nparity` parity columns.
    RaidZ {
        /// Number of children (columns).
        children: u64,
        /// 1, 2 or 3.
        nparity: u64,
    },
    /// Anything else (`draid`, `replacing`, `spare`, ...).
    Other(String),
}

impl VdevKind {
    /// Short name (`"disk"`, `"mirror"`, `"raidz2"`, ...).
    pub fn name(&self) -> String {
        match self {
            VdevKind::Disk => "disk".into(),
            VdevKind::Mirror { .. } => "mirror".into(),
            VdevKind::RaidZ { nparity, .. } => format!("raidz{nparity}"),
            VdevKind::Other(s) => s.clone(),
        }
    }
}

/// Geometry of the opened disk within its pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdevLayout {
    /// Id of the top-level vdev this disk belongs to (the `vdev` field of its DVAs).
    pub top_id: u64,
    /// Number of top-level vdevs in the pool.
    pub vdev_children: u64,
    /// Kind of the top-level vdev.
    pub kind: VdevKind,
    /// Sector shift.
    pub ashift: u64,
    /// This disk's index among the children of a mirror / raidz.
    pub member_index: Option<u64>,
    /// GUID of this disk.
    pub guid: Option<u64>,
    /// GUIDs of the children of a mirror / raidz, in column order.
    pub children_guids: Vec<u64>,
    /// Device paths recorded for the children (to name missing members).
    pub children_paths: Vec<Option<String>>,
}

impl Default for VdevLayout {
    fn default() -> Self {
        Self {
            top_id: 0,
            vdev_children: 1,
            kind: VdevKind::Disk,
            ashift: 9,
            member_index: None,
            guid: None,
            children_guids: Vec::new(),
            children_paths: Vec::new(),
        }
    }
}

/// One column of a RAID-Z row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaidzCol {
    /// Child (member disk) index.
    pub child: u64,
    /// Byte offset within the child's allocatable space (add 4 MiB for the device).
    pub offset: u64,
    /// Bytes in this column.
    pub size: u64,
    /// A parity column (P, Q, R) rather than data.
    pub parity: bool,
}

/// The columns of a RAID-Z block (`vdev_raidz_map_alloc`): `nparity` parity columns
/// first, then the data columns in logical order.
pub fn raidz_map(offset: u64, psize: u64, dcols: u64, nparity: u64, ashift: u64) -> Vec<RaidzCol> {
    let mut out = Vec::new();
    if dcols == 0 || nparity >= dcols || ashift > 20 {
        return out;
    }
    let unit = 1u64 << ashift;
    let b = offset >> ashift;
    let s = psize.div_ceil(unit);
    let data_cols = dcols - nparity;
    let q = s / data_cols;
    let r = s - q * data_cols;
    let bc = if r == 0 { 0 } else { r + nparity };
    let (acols, scols) = if q == 0 {
        (bc, dcols.min(bc.div_ceil(nparity + 1) * (nparity + 1)))
    } else {
        (dcols, dcols)
    };
    let f = b % dcols;
    let o = (b / dcols) << ashift;
    for c in 0..scols {
        let mut col = f + c;
        let mut coff = o;
        if col >= dcols {
            col -= dcols;
            coff += unit;
        }
        let size = if c >= acols {
            0
        } else if c < bc {
            (q + 1) << ashift
        } else {
            q << ashift
        };
        out.push(RaidzCol {
            child: col,
            offset: coff,
            size,
            parity: c < nparity,
        });
    }
    // RAID-Z1 alternates which column holds parity every 1 MiB of address space.
    if nparity == 1 && offset & (1 << 20) != 0 {
        if let [a, b, ..] = out.as_mut_slice() {
            std::mem::swap(&mut a.child, &mut b.child);
            std::mem::swap(&mut a.offset, &mut b.offset);
        }
    }
    out
}

impl VdevLayout {
    /// Parses the label configuration of the opened disk.
    pub fn from_config(config: &NvList) -> Self {
        let mut l = Self::default();
        let Some(vt) = config.list("vdev_tree") else {
            return l;
        };
        l.top_id = vt.u64("id").unwrap_or(0);
        l.vdev_children = config.u64("vdev_children").unwrap_or(1).max(1);
        l.ashift = vt
            .u64("ashift")
            .filter(|a| (9..=16).contains(a))
            .unwrap_or(9);
        l.guid = config.u64("guid");
        let ty = vt.str("type").unwrap_or("disk");
        let children = vt.lists("children").unwrap_or_default();
        l.children_guids = children
            .iter()
            .map(|c| c.u64("guid").unwrap_or(0))
            .collect();
        l.children_paths = children
            .iter()
            .map(|c| c.str("path").map(str::to_string))
            .collect();
        l.member_index = l
            .guid
            .and_then(|g| l.children_guids.iter().position(|&c| c == g))
            .map(|i| i as u64);
        let n = children.len() as u64;
        l.kind = match ty {
            "disk" | "file" => VdevKind::Disk,
            "mirror" => VdevKind::Mirror { children: n },
            "raidz" => VdevKind::RaidZ {
                children: n,
                nparity: vt.u64("nparity").unwrap_or(1).clamp(1, 3),
            },
            other => VdevKind::Other(other.to_string()),
        };
        l
    }

    /// Details for the UI.
    pub fn describe(&self) -> Value {
        json!({
            "type": self.kind.name(),
            "top_level_vdev": self.top_id,
            "top_level_vdevs": self.vdev_children,
            "ashift": self.ashift,
            "member_index": self.member_index,
            "members": self.children_guids.len(),
            "nparity": match self.kind { VdevKind::RaidZ { nparity, .. } => Some(nparity), _ => None },
        })
    }

    fn other_members(&self) -> String {
        let me = self.member_index;
        let names: Vec<String> = self
            .children_paths
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i as u64) != me)
            .map(|(i, p)| match p {
                Some(p) => format!("#{i} ({p})"),
                None => format!("#{i}"),
            })
            .collect();
        names.join(", ")
    }

    /// Actionable warnings about pool members this disk alone cannot replace.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.vdev_children > 1 {
            out.push(format!(
                "pool stripes data across {} top-level vdevs and this disk is vdev {}; blocks \
                 on the other vdevs are unreadable until their member disks are attached \
                 (files touching them are reported damaged)",
                self.vdev_children, self.top_id
            ));
        }
        match &self.kind {
            VdevKind::RaidZ { children, nparity } => out.push(format!(
                "this disk is member {} of a {children}-disk raidz{nparity}; only blocks whose \
                 data columns sit on this disk (and single-sector blocks) are readable. \
                 Attach the other members ({}) for full recovery",
                self.member_index
                    .map(|i| format!("#{i}"))
                    .unwrap_or_else(|| "?".into()),
                self.other_members()
            )),
            VdevKind::Other(t) => out.push(format!(
                "top-level vdev type {t:?} is not supported; reads are attempted as a plain disk"
            )),
            VdevKind::Disk | VdevKind::Mirror { .. } => {}
        }
        out
    }

    /// Reads `len` physical bytes of `dva` from `dev` (this member disk).
    pub fn read(&self, dev: &dyn BlockDevice, dva: &Dva, len: u64) -> Result<Vec<u8>, BibFsError> {
        let corrupt = |m: String| BibFsError::Corrupt(m);
        if dva.vdev != self.top_id {
            return Err(BibFsError::Unsupported(format!(
                "block on top-level vdev {} (this disk is vdev {} of {}): attach that pool \
                 member disk to read it",
                dva.vdev, self.top_id, self.vdev_children
            )));
        }
        let buf_len = usize::try_from(len).map_err(|_| corrupt("block size".into()))?;
        let read_at = |phys: u64, n: u64| -> Result<Vec<u8>, BibFsError> {
            if phys.saturating_add(n) > dev.len() {
                return Err(corrupt(format!(
                    "DVA {:#x} is beyond the device",
                    dva.offset
                )));
            }
            let mut b = vec![0u8; usize::try_from(n).map_err(|_| corrupt("size".into()))?];
            dev.read_exact_at(phys, &mut b)?;
            Ok(b)
        };
        let VdevKind::RaidZ { children, nparity } = self.kind else {
            let phys = dva
                .offset
                .checked_add(VDEV_LABEL_START)
                .ok_or_else(|| corrupt("DVA offset overflows".into()))?;
            return read_at(phys, len);
        };
        let me = self.member_index.ok_or_else(|| {
            BibFsError::Unsupported("this disk is not listed among its raidz members".into())
        })?;
        let cols = raidz_map(dva.offset, len, children, nparity, self.ashift);
        let data: Vec<&RaidzCol> = cols.iter().filter(|c| !c.parity && c.size > 0).collect();
        if data.is_empty() {
            return Err(corrupt(format!(
                "raidz block {:#x} has no data",
                dva.offset
            )));
        }
        let mut out = Vec::with_capacity(buf_len);
        if data.iter().all(|c| c.child == me) {
            for c in &data {
                out.extend(read_at(c.offset.saturating_add(VDEV_LABEL_START), c.size)?);
            }
        } else if let (true, Some(p)) = (
            data.len() == 1,
            cols.iter()
                .find(|c| c.parity && c.child == me && c.size > 0),
        ) {
            // One data column: every parity column (P, Q and R) equals it.
            out = read_at(p.offset.saturating_add(VDEV_LABEL_START), p.size)?;
        } else {
            let mut need: Vec<u64> = data.iter().map(|c| c.child).filter(|&c| c != me).collect();
            need.sort_unstable();
            need.dedup();
            return Err(BibFsError::Unsupported(format!(
                "raidz block {:#x} is striped across members {:?}; attach them to read it",
                dva.offset, need
            )));
        }
        out.truncate(buf_len);
        if out.len() < buf_len {
            return Err(corrupt(format!("raidz block {:#x} is short", dva.offset)));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// OpenZFS GF(2^8) arithmetic (primitive polynomial 0x11d) & RAID-Z parity math
// ---------------------------------------------------------------------------

/// Multiplies `x` by 2 in GF(2^8) modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
#[inline]
fn gf_mul2(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1d
    } else {
        shifted
    }
}

/// Multiplies `x` by 4 in GF(2^8) modulo `0x11d`.
#[inline]
fn gf_mul4(x: u8) -> u8 {
    gf_mul2(gf_mul2(x))
}

/// Precomputed exp/log tables for GF(2^8) with generator 2 and polynomial `0x11d`.
struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

impl GfTables {
    fn get() -> &'static Self {
        static TABLES: OnceLock<GfTables> = OnceLock::new();
        TABLES.get_or_init(|| {
            let mut exp = [0u8; 512];
            let mut log = [0u8; 256];
            let mut x = 1u8;
            for i in 0..255usize {
                if let Some(slot) = exp.get_mut(i) {
                    *slot = x;
                }
                if let Some(slot) = exp.get_mut(i + 255) {
                    *slot = x;
                }
                if let Some(slot) = log.get_mut(usize::from(x)) {
                    *slot = i as u8;
                }
                x = gf_mul2(x);
            }
            if let Some(slot) = exp.get_mut(510) {
                *slot = 1;
            }
            if let Some(slot) = exp.get_mut(511) {
                *slot = 2;
            }
            Self { exp, log }
        })
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let la = usize::from(self.log.get(usize::from(a)).copied().unwrap_or(0));
        let lb = usize::from(self.log.get(usize::from(b)).copied().unwrap_or(0));
        self.exp.get(la + lb).copied().unwrap_or(0)
    }

    #[inline]
    fn inv(&self, a: u8) -> Option<u8> {
        if a == 0 {
            return None;
        }
        let la = usize::from(self.log.get(usize::from(a)).copied().unwrap_or(0));
        self.exp.get(255 - la).copied()
    }

    /// Coefficient for parity row `parity_row` (`0` = P, `1` = Q, `2` = R) and column
    /// exponent `exp` (`acols - 1 - col`).
    #[inline]
    fn parity_coeff(&self, parity_row: usize, exp: usize) -> u8 {
        match parity_row {
            0 => 1,
            1 => self.exp.get(exp % 255).copied().unwrap_or(1),
            2 => self
                .exp
                .get((exp.saturating_mul(2)) % 255)
                .copied()
                .unwrap_or(1),
            _ => 0,
        }
    }
}

/// Computes OpenZFS RAID-Z parity columns (`P`, optionally `Q`, optionally `R`) from
/// active data columns in logical column order (`firstdatacol..acols`).
///
/// Matches OpenZFS `vdev_raidz_generate_parity_{p,pq,pqr}`: shorter trailing data
/// columns are treated as zero-padded to `p_len` (the length of the first data column).
pub fn raidz_generate_parity(data_cols: &[&[u8]], nparity: usize) -> Vec<Vec<u8>> {
    if nparity == 0 || nparity > 3 {
        return Vec::new();
    }
    let Some(first) = data_cols.first() else {
        return Vec::new();
    };
    let p_len = first.len();
    let mut p = first.to_vec();
    let mut q = if nparity >= 2 {
        first.to_vec()
    } else {
        Vec::new()
    };
    let mut r = if nparity >= 3 {
        first.to_vec()
    } else {
        Vec::new()
    };

    for col in data_cols.get(1..).unwrap_or_default() {
        for i in 0..p_len {
            let v = col.get(i).copied().unwrap_or(0);
            if let Some(pb) = p.get_mut(i) {
                *pb ^= v;
            }
            if nparity >= 2 {
                if let Some(qb) = q.get_mut(i) {
                    *qb = gf_mul2(*qb) ^ v;
                }
            }
            if nparity >= 3 {
                if let Some(rb) = r.get_mut(i) {
                    *rb = gf_mul4(*rb) ^ v;
                }
            }
        }
    }

    match nparity {
        1 => vec![p],
        2 => vec![p, q],
        3 => vec![p, q, r],
        _ => Vec::new(),
    }
}

/// Inverts a `k x k` matrix (`1 <= k <= 3`) over GF(2^8). Returns `None` if singular.
fn gf_invert_small(gf: &GfTables, k: usize, mat: &[[u8; 3]; 3]) -> Option<[[u8; 3]; 3]> {
    if k == 0 || k > 3 {
        return None;
    }
    let mut a = *mat;
    let mut inv = [[0u8; 3]; 3];
    for i in 0..k {
        if let Some(row) = inv.get_mut(i) {
            if let Some(cell) = row.get_mut(i) {
                *cell = 1;
            }
        }
    }
    for col in 0..k {
        // Find non-zero pivot in column `col` at or below row `col`.
        let pivot_row =
            (col..k).find(|&r| a.get(r).and_then(|row| row.get(col)).copied().unwrap_or(0) != 0)?;
        if pivot_row != col {
            a.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let pivot = a
            .get(col)
            .and_then(|row| row.get(col))
            .copied()
            .unwrap_or(0);
        let pivot_inv = gf.inv(pivot)?;
        for j in 0..k {
            if let Some(cell) = a.get_mut(col).and_then(|row| row.get_mut(j)) {
                *cell = gf.mul(*cell, pivot_inv);
            }
            if let Some(cell) = inv.get_mut(col).and_then(|row| row.get_mut(j)) {
                *cell = gf.mul(*cell, pivot_inv);
            }
        }
        for r in 0..k {
            if r == col {
                continue;
            }
            let factor = a.get(r).and_then(|row| row.get(col)).copied().unwrap_or(0);
            if factor == 0 {
                continue;
            }
            for j in 0..k {
                let a_cj = a.get(col).and_then(|row| row.get(j)).copied().unwrap_or(0);
                if let Some(cell) = a.get_mut(r).and_then(|row| row.get_mut(j)) {
                    *cell ^= gf.mul(factor, a_cj);
                }
                let i_cj = inv
                    .get(col)
                    .and_then(|row| row.get(j))
                    .copied()
                    .unwrap_or(0);
                if let Some(cell) = inv.get_mut(r).and_then(|row| row.get_mut(j)) {
                    *cell ^= gf.mul(factor, i_cj);
                }
            }
        }
    }
    Some(inv)
}

/// Reconstructs the concatenated logical data columns of a RAID-Z stripe from the
/// available columns (`available.len() == col_sizes.len() == acols`).
///
/// Columns `0..nparity` are parity (`P`, `Q`, `R`), and columns `nparity..acols` are
/// data columns in logical order. Up to `nparity` missing data columns are reconstructed
/// using any available subset of parity columns of equal cardinality.
pub fn raidz_reconstruct(
    nparity: usize,
    col_sizes: &[usize],
    available: &[Option<&[u8]>],
) -> Result<Vec<u8>, BibFsError> {
    let acols = col_sizes.len();
    if nparity == 0
        || nparity > 3
        || acols <= nparity
        || available.len() != acols
        || acols - nparity > MAX_VDEV_CHILDREN
    {
        return Err(BibFsError::Corrupt("invalid RAID-Z stripe geometry".into()));
    }
    let p_len = col_sizes.first().copied().unwrap_or(0);
    if p_len as u64 > MAX_VDEV_BLOCK {
        return Err(BibFsError::LimitExceeded(
            "RAID-Z column size exceeds limit".into(),
        ));
    }

    let mut missing_data: Vec<usize> = Vec::new();
    for c in nparity..acols {
        if available.get(c).and_then(|o| *o).is_none() {
            missing_data.push(c);
        }
    }
    let total_data_len: usize = col_sizes
        .get(nparity..acols)
        .unwrap_or_default()
        .iter()
        .copied()
        .sum();
    if total_data_len as u64 > MAX_VDEV_BLOCK {
        return Err(BibFsError::LimitExceeded(
            "RAID-Z assembled block size exceeds limit".into(),
        ));
    }

    // Fast path: all data columns present.
    if missing_data.is_empty() {
        let mut out = Vec::with_capacity(total_data_len);
        for c in nparity..acols {
            let sz = col_sizes.get(c).copied().unwrap_or(0);
            let buf = available
                .get(c)
                .and_then(|o| *o)
                .ok_or_else(|| BibFsError::Corrupt("missing RAID-Z data column".into()))?;
            let slice = buf
                .get(..sz)
                .ok_or_else(|| BibFsError::Corrupt("short RAID-Z data column".into()))?;
            out.extend_from_slice(slice);
        }
        return Ok(out);
    }

    let k = missing_data.len();
    if k > nparity {
        return Err(BibFsError::Unsupported(format!(
            "cannot reconstruct {k} missing RAID-Z data columns with nparity={nparity}"
        )));
    }
    let mut par_rows: Vec<usize> = Vec::with_capacity(k);
    for p in 0..nparity {
        if available.get(p).and_then(|o| *o).is_some() {
            par_rows.push(p);
            if par_rows.len() == k {
                break;
            }
        }
    }
    if par_rows.len() < k {
        return Err(BibFsError::Unsupported(format!(
            "insufficient RAID-Z parity columns ({} available, need {k})",
            par_rows.len()
        )));
    }

    let gf = GfTables::get();
    let mut mat = [[0u8; 3]; 3];
    for (r_idx, &p_row) in par_rows.iter().enumerate() {
        for (j_idx, &u_col) in missing_data.iter().enumerate() {
            let exp = acols - 1 - u_col;
            if let Some(cell) = mat.get_mut(r_idx).and_then(|row| row.get_mut(j_idx)) {
                *cell = gf.parity_coeff(p_row, exp);
            }
        }
    }
    let inv = gf_invert_small(gf, k, &mat)
        .ok_or_else(|| BibFsError::Corrupt("singular RAID-Z Vandermonde matrix".into()))?;

    // Compute syndromes S[r] = Parity[par_rows[r]] ^ sum_{present data c} coeff(p_row, e(c)) * D[c].
    let mut syndromes: Vec<Vec<u8>> = Vec::with_capacity(k);
    for &p_row in &par_rows {
        let pbuf = available
            .get(p_row)
            .and_then(|o| *o)
            .ok_or_else(|| BibFsError::Corrupt("missing RAID-Z parity column".into()))?;
        let pslice = pbuf
            .get(..p_len)
            .ok_or_else(|| BibFsError::Corrupt("short RAID-Z parity column".into()))?;
        syndromes.push(pslice.to_vec());
    }
    for c in nparity..acols {
        let Some(dbuf) = available.get(c).and_then(|o| *o) else {
            continue;
        };
        let sz = col_sizes.get(c).copied().unwrap_or(0).min(p_len);
        let dslice = dbuf
            .get(..sz)
            .ok_or_else(|| BibFsError::Corrupt("short RAID-Z data column".into()))?;
        let exp = acols - 1 - c;
        for (r_idx, &p_row) in par_rows.iter().enumerate() {
            let coeff = gf.parity_coeff(p_row, exp);
            let Some(syn) = syndromes.get_mut(r_idx) else {
                continue;
            };
            if coeff == 1 {
                for (sb, &db) in syn.iter_mut().zip(dslice.iter()) {
                    *sb ^= db;
                }
            } else {
                for (sb, &db) in syn.iter_mut().zip(dslice.iter()) {
                    *sb ^= gf.mul(coeff, db);
                }
            }
        }
    }

    // Solve for each missing data column: D[u_j][i] = XOR_{r=0..k} inv[j][r] * S[r][i].
    let mut recovered: Vec<Vec<u8>> = Vec::with_capacity(k);
    for (j_idx, &u_col) in missing_data.iter().enumerate() {
        let sz = col_sizes.get(u_col).copied().unwrap_or(0);
        let mut col_out = vec![0u8; sz];
        for r_idx in 0..k {
            let factor = inv
                .get(j_idx)
                .and_then(|row| row.get(r_idx))
                .copied()
                .unwrap_or(0);
            if factor == 0 {
                continue;
            }
            let Some(syn) = syndromes.get(r_idx) else {
                continue;
            };
            if factor == 1 {
                for (dst, &sb) in col_out.iter_mut().zip(syn.iter()) {
                    *dst ^= sb;
                }
            } else {
                for (dst, &sb) in col_out.iter_mut().zip(syn.iter()) {
                    *dst ^= gf.mul(factor, sb);
                }
            }
        }
        recovered.push(col_out);
    }

    // Assemble all data columns in logical order.
    let mut out = Vec::with_capacity(total_data_len);
    let mut rec_pos = 0usize;
    for c in nparity..acols {
        let sz = col_sizes.get(c).copied().unwrap_or(0);
        if let Some(dbuf) = available.get(c).and_then(|o| *o) {
            let slice = dbuf
                .get(..sz)
                .ok_or_else(|| BibFsError::Corrupt("short RAID-Z data column".into()))?;
            out.extend_from_slice(slice);
        } else {
            let rec = recovered
                .get(rec_pos)
                .ok_or_else(|| BibFsError::Corrupt("internal RAID-Z recovery mismatch".into()))?;
            rec_pos += 1;
            out.extend_from_slice(rec);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Multi-vdev & multi-disk pool topology
// ---------------------------------------------------------------------------

/// One leaf disk slot in a top-level vdev (`None` when the disk is missing/degraded).
#[derive(Clone)]
pub struct LeafMember {
    /// Child index within the top-level vdev (`0` for a plain `disk` vdev).
    pub index: u64,
    /// Leaf vdev GUID from the label configuration.
    pub guid: Option<u64>,
    /// Recorded device path from the label configuration (if present).
    pub path: Option<String>,
    /// Attached block device (`None` if missing).
    pub dev: Option<Arc<dyn BlockDevice>>,
}

impl std::fmt::Debug for LeafMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafMember")
            .field("index", &self.index)
            .field("guid", &self.guid)
            .field("path", &self.path)
            .field("attached", &self.dev.is_some())
            .finish()
    }
}

/// One top-level vdev in a pool (routed by `Dva.vdev == id`).
#[derive(Debug, Clone)]
pub struct TopVdev {
    /// Top-level vdev index (`vdev_tree.id`).
    pub id: u64,
    /// Top-level vdev GUID (`top_guid` / `vdev_tree.guid`).
    pub guid: Option<u64>,
    /// Geometry kind (`Disk`, `Mirror`, `RaidZ`, `Other`).
    pub kind: VdevKind,
    /// Sector shift (`ashift`).
    pub ashift: u64,
    /// Leaf disk slots in column order.
    pub members: Vec<LeafMember>,
}

impl TopVdev {
    /// Number of leaf slots that currently have an attached device.
    pub fn attached_count(&self) -> usize {
        self.members.iter().filter(|m| m.dev.is_some()).count()
    }

    /// Number of leaf slots missing their device.
    pub fn missing_count(&self) -> usize {
        self.members.iter().filter(|m| m.dev.is_none()).count()
    }

    /// `true` when at least one leaf member is missing.
    pub fn is_degraded(&self) -> bool {
        self.missing_count() > 0
    }

    /// Human-readable description of missing leaf slots.
    fn missing_summary(&self) -> String {
        let names: Vec<String> = self
            .members
            .iter()
            .filter(|m| m.dev.is_none())
            .map(|m| match (&m.path, m.guid) {
                (Some(p), _) => format!("#{} ({p})", m.index),
                (None, Some(g)) => format!("#{} (guid {g:016x})", m.index),
                (None, None) => format!("#{}", m.index),
            })
            .collect();
        names.join(", ")
    }

    /// Reads `len` physical bytes of `dva` from this top-level vdev, verifying the
    /// result via `verify` and automatically failing over (mirror) or reconstructing
    /// (RAID-Z1/Z2/Z3 degraded + combinatorial bitrot healing) when needed.
    pub fn read_verified(
        &self,
        dva: &Dva,
        len: u64,
        verify: &dyn Fn(&[u8]) -> Verify,
    ) -> Result<Vec<u8>, BibFsError> {
        if len > MAX_VDEV_BLOCK {
            return Err(BibFsError::LimitExceeded(format!(
                "vdev read of {len} bytes"
            )));
        }
        let buf_len =
            usize::try_from(len).map_err(|_| BibFsError::Corrupt("block size overflow".into()))?;
        match &self.kind {
            VdevKind::Disk | VdevKind::Other(_) => self.read_single_disk(dva, buf_len, verify),
            VdevKind::Mirror { .. } => self.read_mirror(dva, buf_len, verify),
            VdevKind::RaidZ { children, nparity } => {
                self.read_raidz(dva, len, buf_len, *children, *nparity, verify)
            }
        }
    }

    fn read_leaf(dev: &dyn BlockDevice, offset: u64, len: usize) -> Result<Vec<u8>, BibFsError> {
        let phys = offset
            .checked_add(VDEV_LABEL_START)
            .ok_or_else(|| BibFsError::Corrupt("DVA offset overflows".into()))?;
        if phys.saturating_add(len as u64) > dev.len() {
            return Err(BibFsError::Corrupt(format!(
                "DVA {offset:#x} is beyond the device"
            )));
        }
        let mut buf = vec![0u8; len];
        dev.read_exact_at(phys, &mut buf)?;
        Ok(buf)
    }

    fn read_single_disk(
        &self,
        dva: &Dva,
        len: usize,
        verify: &dyn Fn(&[u8]) -> Verify,
    ) -> Result<Vec<u8>, BibFsError> {
        let dev = self
            .members
            .iter()
            .find_map(|m| m.dev.as_deref())
            .ok_or_else(|| {
                BibFsError::Unsupported(format!(
                    "top-level vdev {} ({}) is missing its disk ({})",
                    self.id,
                    self.kind.name(),
                    self.missing_summary()
                ))
            })?;
        let raw = Self::read_leaf(dev, dva.offset, len)?;
        match verify(&raw) {
            Verify::Ok | Verify::Unchecked => Ok(raw),
            Verify::Mismatch => Err(BibFsError::Corrupt(format!(
                "checksum mismatch on vdev {} at offset {:#x}",
                self.id, dva.offset
            ))),
        }
    }

    fn read_mirror(
        &self,
        dva: &Dva,
        len: usize,
        verify: &dyn Fn(&[u8]) -> Verify,
    ) -> Result<Vec<u8>, BibFsError> {
        let mut tried = 0usize;
        let mut last_err: Option<BibFsError> = None;
        for member in &self.members {
            let Some(dev) = member.dev.as_deref() else {
                continue;
            };
            tried += 1;
            match Self::read_leaf(dev, dva.offset, len) {
                Ok(raw) => match verify(&raw) {
                    Verify::Ok | Verify::Unchecked => return Ok(raw),
                    Verify::Mismatch => {
                        last_err = Some(BibFsError::Corrupt(format!(
                            "checksum mismatch on mirror vdev {} member #{} at offset {:#x}",
                            self.id, member.index, dva.offset
                        )));
                    }
                },
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if tried == 0 {
            return Err(BibFsError::Unsupported(format!(
                "mirror vdev {} has no attached members ({})",
                self.id,
                self.missing_summary()
            )));
        }
        Err(last_err.unwrap_or_else(|| {
            BibFsError::Corrupt(format!(
                "all attached mirror vdev {} members failed at offset {:#x}",
                self.id, dva.offset
            ))
        }))
    }

    fn read_raidz(
        &self,
        dva: &Dva,
        len: u64,
        buf_len: usize,
        children: u64,
        nparity: u64,
        verify: &dyn Fn(&[u8]) -> Verify,
    ) -> Result<Vec<u8>, BibFsError> {
        let np = usize::try_from(nparity).unwrap_or(0);
        if children == 0
            || children as usize > MAX_VDEV_CHILDREN
            || np == 0
            || np > 3
            || nparity >= children
        {
            return Err(BibFsError::Corrupt(format!(
                "invalid raidz geometry on vdev {} (children={children}, nparity={nparity})",
                self.id
            )));
        }
        let cols = raidz_map(dva.offset, len, children, nparity, self.ashift);
        let active: Vec<RaidzCol> = cols.into_iter().filter(|c| c.size > 0).collect();
        let acols = active.len();
        if acols <= np {
            return Err(BibFsError::Corrupt(format!(
                "raidz block {:#x} on vdev {} has no data columns",
                dva.offset, self.id
            )));
        }
        let data_count = acols - np;
        let mut col_sizes: Vec<usize> = Vec::with_capacity(acols);
        for c in &active {
            if c.size > MAX_VDEV_BLOCK {
                return Err(BibFsError::LimitExceeded(format!(
                    "raidz column size {} exceeds limit",
                    c.size
                )));
            }
            let sz = usize::try_from(c.size)
                .map_err(|_| BibFsError::Corrupt("raidz column size overflow".into()))?;
            col_sizes.push(sz);
        }

        let read_col = |col: &RaidzCol, sz: usize| -> Option<Vec<u8>> {
            let member = self.members.get(usize::try_from(col.child).ok()?)?;
            let dev = member.dev.as_deref()?;
            Self::read_leaf(dev, col.offset, sz).ok()
        };

        // Step 1: Fast path — read all data columns first.
        let mut col_bufs: Vec<Option<Vec<u8>>> = vec![None; acols];
        let mut missing_data = 0usize;
        for c in np..acols {
            let Some(col) = active.get(c) else {
                continue;
            };
            let sz = col_sizes.get(c).copied().unwrap_or(0);
            if let Some(buf) = read_col(col, sz) {
                if let Some(slot) = col_bufs.get_mut(c) {
                    *slot = Some(buf);
                }
            } else {
                missing_data += 1;
            }
        }
        if missing_data == 0 {
            let refs: Vec<Option<&[u8]>> = col_bufs.iter().map(|b| b.as_deref()).collect();
            if let Ok(mut assembled) = raidz_reconstruct(np, &col_sizes, &refs) {
                assembled.truncate(buf_len);
                if assembled.len() == buf_len {
                    match verify(&assembled) {
                        Verify::Ok | Verify::Unchecked => return Ok(assembled),
                        Verify::Mismatch => {
                            // Silent bitrot on at least one data column: fall through to
                            // parity read + combinatorial reconstruction.
                        }
                    }
                }
            }
        }

        // Step 2: Read all available parity columns (0..np).
        for p in 0..np {
            let Some(col) = active.get(p) else {
                continue;
            };
            let sz = col_sizes.get(p).copied().unwrap_or(0);
            if let Some(buf) = read_col(col, sz) {
                if let Some(slot) = col_bufs.get_mut(p) {
                    *slot = Some(buf);
                }
            }
        }

        let present_indices: Vec<usize> = col_bufs
            .iter()
            .enumerate()
            .filter_map(|(idx, b)| b.is_some().then_some(idx))
            .collect();
        if present_indices.len() < data_count {
            let mut missing_children: Vec<u64> = active
                .iter()
                .enumerate()
                .filter(|(idx, _)| col_bufs.get(*idx).and_then(|o| o.as_ref()).is_none())
                .map(|(_, c)| c.child)
                .collect();
            missing_children.sort_unstable();
            missing_children.dedup();
            return Err(BibFsError::Unsupported(format!(
                "raidz{np} block {:#x} on vdev {} cannot be reconstructed (missing members {:?})",
                dva.offset, self.id, missing_children
            )));
        }

        // Step 3: Degraded reconstruction using all currently readable columns.
        if missing_data > 0 {
            let refs: Vec<Option<&[u8]>> = col_bufs.iter().map(|b| b.as_deref()).collect();
            if let Ok(mut assembled) = raidz_reconstruct(np, &col_sizes, &refs) {
                assembled.truncate(buf_len);
                if assembled.len() == buf_len {
                    match verify(&assembled) {
                        Verify::Ok | Verify::Unchecked => return Ok(assembled),
                        Verify::Mismatch => {}
                    }
                }
            }
        }

        // Step 4: Combinatorial bitrot healing — hypothesize 1..=max_extra_bad
        // silently corrupted columns among the surviving columns and verify checksum.
        let already_missing = acols - present_indices.len();
        let max_extra_bad = np.saturating_sub(already_missing);
        let mut attempts = 0usize;
        let try_drop = |drop_cols: &[usize], attempts: &mut usize| -> Option<Vec<u8>> {
            if *attempts >= MAX_RAIDZ_COMB_ATTEMPTS {
                return None;
            }
            // When no columns were missing, dropping only parity columns reproduces Step 1.
            if already_missing == 0 && drop_cols.iter().all(|&c| c < np) {
                return None;
            }
            *attempts += 1;
            let refs: Vec<Option<&[u8]>> = col_bufs
                .iter()
                .enumerate()
                .map(|(idx, b)| {
                    if drop_cols.contains(&idx) {
                        None
                    } else {
                        b.as_deref()
                    }
                })
                .collect();
            let mut assembled = raidz_reconstruct(np, &col_sizes, &refs).ok()?;
            assembled.truncate(buf_len);
            if assembled.len() == buf_len && matches!(verify(&assembled), Verify::Ok) {
                Some(assembled)
            } else {
                None
            }
        };

        let n_pres = present_indices.len();
        if max_extra_bad >= 1 {
            for i in 0..n_pres {
                if let Some(&c0) = present_indices.get(i) {
                    if let Some(ok) = try_drop(&[c0], &mut attempts) {
                        return Ok(ok);
                    }
                }
            }
        }
        if max_extra_bad >= 2 {
            for i in 0..n_pres {
                for j in (i + 1)..n_pres {
                    if let (Some(&c0), Some(&c1)) = (present_indices.get(i), present_indices.get(j))
                    {
                        if let Some(ok) = try_drop(&[c0, c1], &mut attempts) {
                            return Ok(ok);
                        }
                    }
                }
            }
        }
        if max_extra_bad >= 3 {
            for i in 0..n_pres {
                for j in (i + 1)..n_pres {
                    for k in (j + 1)..n_pres {
                        if let (Some(&c0), Some(&c1), Some(&c2)) = (
                            present_indices.get(i),
                            present_indices.get(j),
                            present_indices.get(k),
                        ) {
                            if let Some(ok) = try_drop(&[c0, c1, c2], &mut attempts) {
                                return Ok(ok);
                            }
                        }
                    }
                }
            }
        }

        Err(BibFsError::Corrupt(format!(
            "checksum mismatch on raidz{np} vdev {} at offset {:#x} after parity reconstruction",
            self.id, dva.offset
        )))
    }

    /// Usable byte capacity of this top-level vdev (aligned down to `label_size`).
    pub fn usable_bytes(&self, label_size: u64) -> u64 {
        let mask = !(label_size - 1);
        let lens: Vec<u64> = self
            .members
            .iter()
            .filter_map(|m| m.dev.as_ref().map(|d| d.len() & mask))
            .collect();
        match &self.kind {
            VdevKind::Disk | VdevKind::Other(_) => lens.first().copied().unwrap_or(0),
            VdevKind::Mirror { .. } => lens.into_iter().max().unwrap_or(0),
            VdevKind::RaidZ { children, nparity } => {
                let per_disk = lens.into_iter().min().unwrap_or(0);
                per_disk.saturating_mul(children.saturating_sub(*nparity))
            }
        }
    }

    /// JSON description of this top-level vdev.
    pub fn describe(&self) -> Value {
        let members: Vec<Value> = self
            .members
            .iter()
            .map(|m| {
                json!({
                    "index": m.index,
                    "guid": m.guid.map(|g| format!("{g:016x}")),
                    "path": m.path,
                    "attached": m.dev.is_some(),
                })
            })
            .collect();
        json!({
            "id": self.id,
            "guid": self.guid.map(|g| format!("{g:016x}")),
            "type": self.kind.name(),
            "ashift": self.ashift,
            "nparity": match self.kind { VdevKind::RaidZ { nparity, .. } => Some(nparity), _ => None },
            "members_total": self.members.len(),
            "members_attached": self.attached_count(),
            "members_missing": self.missing_count(),
            "degraded": self.is_degraded(),
            "members": members,
        })
    }
}

/// Complete multi-vdev pool topology assembled from member disk labels.
#[derive(Debug, Clone, Default)]
pub struct PoolTopology {
    /// Expected number of top-level vdevs in the pool (`vdev_children`).
    pub expected_top_vdevs: u64,
    /// Known top-level vdevs indexed by `vdev_tree.id` (`Dva.vdev`).
    pub top_vdevs: BTreeMap<u64, TopVdev>,
    /// Highest label `txg` observed per `(pool_guid, top_vdev_id)` so a higher-txg
    /// member label replaces a stale earlier-seen `vdev_tree` while preserving already
    /// attached devices.
    best_txg: HashMap<(Option<u64>, u64), u64>,
}

/// Checks whether a `vdev_tree` child nvlist (or a nested `replacing`/`spare` child)
/// contains `leaf_guid`.
fn child_matches_guid(child: &NvList, leaf_guid: u64) -> bool {
    if child.u64("guid") == Some(leaf_guid) {
        return true;
    }
    if let Some(grandkids) = child.lists("children") {
        return grandkids.iter().any(|g| g.u64("guid") == Some(leaf_guid));
    }
    false
}

/// Parses a single top-level `vdev_tree` nvlist into a [`TopVdev`] (with all member
/// devices initially `None`).
fn parse_top_vdev(
    vt: &NvList,
    fallback_top_guid: Option<u64>,
    fallback_leaf_guid: Option<u64>,
) -> TopVdev {
    let id = vt.u64("id").unwrap_or(0).min(MAX_TOP_VDEVS);
    let guid = vt.u64("guid").or(fallback_top_guid);
    let ashift = vt
        .u64("ashift")
        .filter(|a| (9..=16).contains(a))
        .unwrap_or(9);
    let ty = vt.str("type").unwrap_or("disk");
    let raw_children = vt.lists("children").unwrap_or_default();
    let bounded_len = raw_children.len().min(MAX_VDEV_CHILDREN);
    let children = raw_children.get(..bounded_len).unwrap_or_default();

    let (kind, members) = match ty {
        "disk" | "file" => (
            VdevKind::Disk,
            vec![LeafMember {
                index: 0,
                guid: vt.u64("guid").or(fallback_leaf_guid),
                path: vt.str("path").map(str::to_string),
                dev: None,
            }],
        ),
        "mirror" => {
            let mems = children
                .iter()
                .enumerate()
                .map(|(i, c)| LeafMember {
                    index: i as u64,
                    guid: c.u64("guid"),
                    path: c.str("path").map(str::to_string),
                    dev: None,
                })
                .collect();
            (
                VdevKind::Mirror {
                    children: children.len() as u64,
                },
                mems,
            )
        }
        "raidz" => {
            let nparity = vt.u64("nparity").unwrap_or(1).clamp(1, 3);
            let mems = children
                .iter()
                .enumerate()
                .map(|(i, c)| LeafMember {
                    index: i as u64,
                    guid: c.u64("guid"),
                    path: c.str("path").map(str::to_string),
                    dev: None,
                })
                .collect();
            (
                VdevKind::RaidZ {
                    children: children.len() as u64,
                    nparity,
                },
                mems,
            )
        }
        other => {
            let mems = if children.is_empty() {
                vec![LeafMember {
                    index: 0,
                    guid: vt.u64("guid").or(fallback_leaf_guid),
                    path: vt.str("path").map(str::to_string),
                    dev: None,
                }]
            } else {
                children
                    .iter()
                    .enumerate()
                    .map(|(i, c)| LeafMember {
                        index: i as u64,
                        guid: c.u64("guid"),
                        path: c.str("path").map(str::to_string),
                        dev: None,
                    })
                    .collect()
            };
            (VdevKind::Other(other.to_string()), mems)
        }
    };

    TopVdev {
        id,
        guid,
        kind,
        ashift,
        members,
    }
}

impl PoolTopology {
    /// Fallback topology for a single device with no valid label configuration.
    pub fn single_disk(dev: Arc<dyn BlockDevice>) -> Self {
        let mut top_vdevs = BTreeMap::new();
        top_vdevs.insert(
            0,
            TopVdev {
                id: 0,
                guid: None,
                kind: VdevKind::Disk,
                ashift: 9,
                members: vec![LeafMember {
                    index: 0,
                    guid: None,
                    path: None,
                    dev: Some(dev),
                }],
            },
        );
        Self {
            expected_top_vdevs: 1,
            top_vdevs,
            best_txg: HashMap::new(),
        }
    }

    /// Inserts `parsed` for `parsed.id`, or replaces the existing `TopVdev` when
    /// `label_txg` is strictly greater than the highest `txg` previously seen for
    /// `(pool_guid, parsed.id)`, carrying over any already-attached leaf devices by GUID.
    fn merge_top_vdev(
        &mut self,
        pool_guid: Option<u64>,
        label_txg: u64,
        mut parsed: TopVdev,
    ) -> &mut TopVdev {
        let top_id = parsed.id;
        let key = (pool_guid, top_id);
        let replace = match self.top_vdevs.get(&top_id) {
            None => true,
            Some(_) => self
                .best_txg
                .get(&key)
                .copied()
                .is_none_or(|prev| label_txg > prev),
        };
        if replace {
            if let Some(old) = self.top_vdevs.remove(&top_id) {
                let mut by_guid: HashMap<u64, Arc<dyn BlockDevice>> = HashMap::new();
                let mut unkeyed: Option<Arc<dyn BlockDevice>> = None;
                for m in old.members {
                    if let Some(d) = m.dev {
                        if let Some(g) = m.guid {
                            by_guid.insert(g, d);
                        } else if unkeyed.is_none() {
                            unkeyed = Some(d);
                        }
                    }
                }
                for m in &mut parsed.members {
                    if let Some(g) = m.guid {
                        if let Some(d) = by_guid.remove(&g) {
                            m.dev = Some(d);
                        }
                    }
                }
                if let Some(d) = unkeyed {
                    if matches!(parsed.kind, VdevKind::Disk | VdevKind::Other(_)) {
                        if let Some(first) = parsed.members.first_mut() {
                            if first.dev.is_none() {
                                first.dev = Some(d);
                            }
                        }
                    }
                }
            }
            self.best_txg.insert(key, label_txg);
            self.top_vdevs.insert(top_id, parsed);
        }
        self.top_vdevs.entry(top_id).or_insert_with(|| TopVdev {
            id: top_id,
            guid: None,
            kind: VdevKind::Disk,
            ashift: 9,
            members: Vec::new(),
        })
    }

    /// Registers a member disk from its decoded label `config` into this topology.
    ///
    /// Returns `Ok(true)` if the device was attached to a leaf slot, `Ok(false)` if that
    /// leaf slot already had an attached device (duplicate disk), or `Err(reason)` if no
    /// matching slot could be found.
    pub fn add_member_from_config(
        &mut self,
        config: &NvList,
        dev: Arc<dyn BlockDevice>,
    ) -> Result<bool, String> {
        let vdev_children = config
            .u64("vdev_children")
            .unwrap_or(1)
            .clamp(1, MAX_TOP_VDEVS);
        self.expected_top_vdevs = self.expected_top_vdevs.max(vdev_children);
        let Some(vt) = config.list("vdev_tree") else {
            // Config has no vdev_tree: attach as fallback vdev 0 disk if empty.
            let entry = self.top_vdevs.entry(0).or_insert_with(|| TopVdev {
                id: 0,
                guid: config.u64("top_guid"),
                kind: VdevKind::Disk,
                ashift: 9,
                members: vec![LeafMember {
                    index: 0,
                    guid: config.u64("guid"),
                    path: None,
                    dev: None,
                }],
            });
            if let Some(m) = entry.members.first_mut() {
                if m.dev.is_some() {
                    return Ok(false);
                }
                m.dev = Some(dev);
                return Ok(true);
            }
            return Err("config has no vdev_tree".into());
        };

        let pool_guid = config.u64("pool_guid");
        let label_txg = config.u64("txg").unwrap_or(0);
        let leaf_guid = config.u64("guid").or_else(|| vt.u64("guid"));
        let top_guid = config.u64("top_guid").or_else(|| vt.u64("guid"));

        // Handle MOS/root-style vdev_tree (`type == "root"` with top-level vdevs in `children`).
        if vt.str("type") == Some("root") {
            let tops = vt.lists("children").unwrap_or_default();
            let cap = tops.len().min(MAX_TOP_VDEVS as usize);
            let mut attached = false;
            let mut duplicate = false;
            for (idx, child_vt) in tops.get(..cap).unwrap_or_default().iter().enumerate() {
                let mut parsed = parse_top_vdev(child_vt, None, None);
                if child_vt.u64("id").is_none() {
                    parsed.id = idx as u64;
                }
                let entry = self.merge_top_vdev(pool_guid, label_txg, parsed);
                if let Some(lg) = leaf_guid {
                    if let Some(slot) = entry.members.iter_mut().find(|m| m.guid == Some(lg)) {
                        if slot.dev.is_some() {
                            duplicate = true;
                        } else {
                            slot.dev = Some(Arc::clone(&dev));
                            attached = true;
                        }
                    }
                }
            }
            self.expected_top_vdevs = self.expected_top_vdevs.max(cap as u64);
            if attached {
                return Ok(true);
            }
            if duplicate {
                return Ok(false);
            }
            return Err("device guid not found in root vdev_tree".into());
        }

        let parsed = parse_top_vdev(vt, top_guid, leaf_guid);
        let top_id = parsed.id;
        let entry = self.merge_top_vdev(pool_guid, label_txg, parsed);

        // First try matching exact leaf GUID among the top-level vdev's members.
        if let Some(lg) = leaf_guid {
            if let Some(slot) = entry.members.iter_mut().find(|m| m.guid == Some(lg)) {
                if slot.dev.is_some() {
                    return Ok(false);
                }
                slot.dev = Some(dev);
                return Ok(true);
            }
            // Check nested `replacing`/`spare` children in the label's `vdev_tree`.
            if let Some(raw_children) = vt.lists("children") {
                if let Some(pos) = raw_children.iter().position(|c| child_matches_guid(c, lg)) {
                    if let Some(slot) = entry.members.get_mut(pos) {
                        if slot.dev.is_some() {
                            return Ok(false);
                        }
                        slot.dev = Some(dev);
                        return Ok(true);
                    }
                }
            }
        }

        // Single-disk / unknown top-level vdev fallback when label omitted matching guid.
        if matches!(entry.kind, VdevKind::Disk | VdevKind::Other(_)) {
            if let Some(slot) = entry.members.first_mut() {
                if slot.dev.is_some() {
                    return Ok(false);
                }
                slot.dev = Some(dev);
                return Ok(true);
            }
        }

        Err(format!(
            "leaf guid {:?} does not match any child of top-level vdev {top_id}",
            leaf_guid
        ))
    }

    /// Number of top-level vdevs currently missing completely (no member disk attached
    /// and not even seen in any label).
    pub fn missing_top_vdev_ids(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for id in 0..self.expected_top_vdevs {
            match self.top_vdevs.get(&id) {
                None => out.push(id),
                Some(tv) if tv.attached_count() == 0 => out.push(id),
                Some(_) => {}
            }
        }
        out
    }

    /// Total number of missing leaf members across all known top-level vdevs, plus
    /// 1 for each completely missing top-level vdev.
    pub fn missing_member_count(&self) -> usize {
        let mut missing = 0usize;
        for id in 0..self.expected_top_vdevs {
            match self.top_vdevs.get(&id) {
                None => missing += 1,
                Some(tv) => missing += tv.missing_count(),
            }
        }
        missing
    }

    /// Total number of attached leaf devices across all top-level vdevs.
    pub fn attached_member_count(&self) -> usize {
        self.top_vdevs.values().map(TopVdev::attached_count).sum()
    }

    /// Total number of expected leaf members (known slots + 1 per unseen top-level vdev).
    pub fn expected_member_count(&self) -> usize {
        let mut total = 0usize;
        for id in 0..self.expected_top_vdevs {
            match self.top_vdevs.get(&id) {
                None => total += 1,
                Some(tv) => total += tv.members.len().max(1),
            }
        }
        total
    }

    /// `true` if any top-level vdev or leaf member is missing.
    pub fn is_degraded(&self) -> bool {
        self.missing_member_count() > 0
    }

    /// Total usable byte capacity across all known top-level vdevs.
    pub fn total_usable_bytes(&self, label_size: u64) -> u64 {
        self.top_vdevs.values().fold(0u64, |acc, tv| {
            acc.saturating_add(tv.usable_bytes(label_size))
        })
    }

    /// Routes `dva` to its top-level vdev (`dva.vdev`) and reads/verifies `len` physical
    /// bytes, performing mirror failover or RAID-Z reconstruction as needed.
    pub fn read_verified(
        &self,
        dva: &Dva,
        len: u64,
        verify: &dyn Fn(&[u8]) -> Verify,
    ) -> Result<Vec<u8>, BibFsError> {
        let Some(tv) = self.top_vdevs.get(&dva.vdev) else {
            let present: Vec<u64> = self.top_vdevs.keys().copied().collect();
            return Err(BibFsError::Unsupported(format!(
                "block on top-level vdev {} (attached vdevs: {:?} of {}): attach that pool \
                 member disk to read it",
                dva.vdev, present, self.expected_top_vdevs
            )));
        };
        tv.read_verified(dva, len, verify)
    }

    /// Actionable topology and degradation warnings for a multi-device open.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let missing_tops = self.missing_top_vdev_ids();
        if !missing_tops.is_empty() {
            out.push(format!(
                "pool stripes data across {} top-level vdevs, but vdev(s) {:?} are missing; \
                 blocks on missing vdevs are unreadable until their disks are attached",
                self.expected_top_vdevs, missing_tops
            ));
        }
        for tv in self.top_vdevs.values() {
            let missing = tv.missing_count();
            let total = tv.members.len();
            match &tv.kind {
                VdevKind::Mirror { .. } if missing > 0 && missing < total => {
                    out.push(format!(
                        "top-level vdev {} (mirror) is degraded: {missing} of {total} members \
                         missing ({}); reading from surviving member(s)",
                        tv.id,
                        tv.missing_summary()
                    ));
                }
                VdevKind::RaidZ { nparity, .. } if missing > 0 => {
                    if (missing as u64) <= *nparity {
                        out.push(format!(
                            "top-level vdev {} (raidz{nparity}) is degraded: {missing} of {total} \
                             members missing ({}); reconstructing data via parity",
                            tv.id,
                            tv.missing_summary()
                        ));
                    } else {
                        out.push(format!(
                            "top-level vdev {} (raidz{nparity}) is missing {missing} of {total} \
                             members ({}) which exceeds parity ({nparity}); blocks spanning \
                             missing members cannot be reconstructed",
                            tv.id,
                            tv.missing_summary()
                        ));
                    }
                }
                VdevKind::Other(t) => {
                    out.push(format!(
                        "top-level vdev {} type {t:?} is not supported; reads are attempted as a \
                         plain disk",
                        tv.id
                    ));
                }
                _ => {}
            }
        }
        out
    }

    /// JSON description of the pool topology for `ProbeResult::details`.
    pub fn describe(&self) -> Value {
        let vdevs: Vec<Value> = self.top_vdevs.values().map(TopVdev::describe).collect();
        json!({
            "expected_top_level_vdevs": self.expected_top_vdevs,
            "attached_top_level_vdevs": self.top_vdevs.values().filter(|v| v.attached_count() > 0).count(),
            "missing_top_level_vdevs": self.missing_top_vdev_ids(),
            "attached_members": self.attached_member_count(),
            "expected_members": self.expected_member_count(),
            "missing_members": self.missing_member_count(),
            "degraded": self.is_degraded(),
            "vdevs": vdevs,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::nvlist::NvValue;
    use bib_io::MemoryBlockDevice;

    #[test]
    fn raidz_geometry_matches_vdev_raidz_map_alloc() {
        // raidz1, 3 disks, ashift 9: a 4-sector block at sector 7.
        let cols = raidz_map(7 << 9, 4 * 512, 3, 1, 9);
        // s = 4, q = 2, r = 0 → bc = 0, all three columns of 2 sectors.
        assert_eq!(cols.len(), 3);
        assert!(cols[0].parity && !cols[1].parity && !cols[2].parity);
        assert_eq!(cols.iter().map(|c| c.size).sum::<u64>(), 6 * 512);
        // f = 7 % 3 = 1, o = (7 / 3) << 9 = 1024.
        assert_eq!((cols[0].child, cols[0].offset), (1, 1024));
        assert_eq!((cols[1].child, cols[1].offset), (2, 1024));
        assert_eq!((cols[2].child, cols[2].offset), (0, 1024 + 512));
        // A 1-sector block: parity + one data column (scols rounded to nparity + 1).
        let cols = raidz_map(9 << 9, 512, 4, 1, 9);
        assert_eq!(cols.len(), 2);
        assert_eq!((cols[0].size, cols[1].size), (512, 512));
        // raidz2, 6 disks, ashift 12, 5 sectors: q = 1, r = 1 → bc = 3.
        let cols = raidz_map(0, 5 * 4096, 6, 2, 12);
        assert_eq!(cols.len(), 6);
        let sizes: Vec<u64> = cols.iter().map(|c| c.size / 4096).collect();
        assert_eq!(sizes, vec![2, 2, 2, 1, 1, 1]);
        assert_eq!(cols.iter().filter(|c| c.parity).count(), 2);
        // The RAID-Z1 1 MiB parity swap.
        let a = raidz_map(0, 2048, 3, 1, 9);
        let b = raidz_map(1 << 20, 2048, 3, 1, 9);
        let f = ((1u64 << 20) >> 9) % 3;
        assert_eq!(a[0].child, 0);
        assert_eq!(b[1].child, f);
        assert!(raidz_map(0, 512, 2, 2, 9).is_empty());
    }

    fn layout(kind: &str, member: u64) -> VdevLayout {
        let kids: Vec<NvList> = (0..3u64)
            .map(|i| {
                NvList::default()
                    .with("guid", NvValue::U64(100 + i))
                    .with("path", NvValue::Str(format!("/dev/sd{i}")))
            })
            .collect();
        let vt = NvList::default()
            .with("type", NvValue::Str(kind.into()))
            .with("id", NvValue::U64(0))
            .with("ashift", NvValue::U64(9))
            .with("nparity", NvValue::U64(1))
            .with("children", NvValue::ListArray(kids));
        let cfg = NvList::default()
            .with("guid", NvValue::U64(100 + member))
            .with("vdev_children", NvValue::U64(1))
            .with("vdev_tree", NvValue::List(vt));
        VdevLayout::from_config(&cfg)
    }

    #[test]
    fn raidz_member_reads_what_it_can_and_names_what_it_needs() {
        let l = layout("raidz", 1);
        assert_eq!(l.member_index, Some(1));
        assert_eq!(l.kind.name(), "raidz1");
        assert!(l.warnings()[0].contains("member #1 of a 3-disk raidz1"));
        assert!(l.warnings()[0].contains("/dev/sd0"));
        let mut img = vec![0u8; (VDEV_LABEL_START as usize) + (1 << 20)];
        let payload: Vec<u8> = (0..512u32).map(|i| (i * 3) as u8).collect();
        // Sector 1: f = 1 → parity on child 1 (us), data on child 2.
        let parity_here = Dva {
            asize: 1024,
            offset: 512,
            ..Dva::default()
        };
        let cols = raidz_map(512, 512, 3, 1, 9);
        assert_eq!((cols[0].child, cols[1].child), (1, 2));
        let p = (VDEV_LABEL_START + cols[0].offset) as usize;
        img[p..p + 512].copy_from_slice(&payload);
        // Sector 3: f = 0 → parity on child 0, data on child 1 (us).
        let data_here = Dva {
            asize: 1024,
            offset: 3 * 512,
            ..Dva::default()
        };
        let cols = raidz_map(3 * 512, 512, 3, 1, 9);
        assert_eq!(cols[1].child, 1);
        let d = (VDEV_LABEL_START + cols[1].offset) as usize;
        img[d..d + 512].copy_from_slice(&payload);
        let dev = MemoryBlockDevice::new(img);
        assert_eq!(l.read(&dev, &parity_here, 512).unwrap(), payload);
        assert_eq!(l.read(&dev, &data_here, 512).unwrap(), payload);
        // Sector 2 (f = 2): parity on 2, data on 0: neither here.
        let elsewhere = Dva {
            asize: 1024,
            offset: 2 * 512,
            ..Dva::default()
        };
        let e = l.read(&dev, &elsewhere, 512).unwrap_err().to_string();
        assert!(e.contains("attach") && e.contains("[0]"), "{e}");
        // A 4-sector block spans members: names the others.
        let wide = Dva {
            asize: 6 * 512,
            offset: 0,
            ..Dva::default()
        };
        assert!(l.read(&dev, &wide, 2048).is_err());
        // Another top-level vdev.
        let other = Dva {
            vdev: 1,
            asize: 512,
            offset: 0,
            ..Dva::default()
        };
        let e = l.read(&dev, &other, 512).unwrap_err().to_string();
        assert!(e.contains("top-level vdev 1"), "{e}");
    }

    #[test]
    fn mirrors_and_disks_read_in_place() {
        let l = layout("mirror", 2);
        assert_eq!(l.kind, VdevKind::Mirror { children: 3 });
        assert!(l.warnings().is_empty());
        let mut img = vec![0u8; (VDEV_LABEL_START as usize) + 8192];
        img[VDEV_LABEL_START as usize + 1024] = 0xEE;
        let dev = MemoryBlockDevice::new(img);
        let dva = Dva {
            asize: 512,
            offset: 1024,
            ..Dva::default()
        };
        assert_eq!(l.read(&dev, &dva, 512).unwrap()[0], 0xEE);
        assert_eq!(
            VdevLayout::default().read(&dev, &dva, 512).unwrap()[0],
            0xEE
        );
    }

    fn gf_mul_ref(mut a: u8, mut b: u8) -> u8 {
        let mut res = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                res ^= a;
            }
            a = gf_mul2(a);
            b >>= 1;
        }
        res
    }

    #[test]
    fn gf256_tables_match_reference_and_invert() {
        let gf = GfTables::get();
        // All 255 nonzero elements appear once in exp[0..255].
        let mut seen = [false; 256];
        for i in 0..255 {
            let v = gf.exp[i];
            assert_ne!(v, 0);
            assert!(!seen[v as usize], "duplicate exp at {i}");
            seen[v as usize] = true;
            assert_eq!(gf.exp[i + 255], v);
            assert_eq!(gf.log[v as usize], i as u8);
        }
        for a in 0u8..=255 {
            if a == 0 {
                assert_eq!(gf.inv(0), None);
            } else {
                let inv = gf.inv(a).unwrap();
                assert_eq!(gf.mul(a, inv), 1);
            }
            for b in 0u8..=255 {
                assert_eq!(gf.mul(a, b), gf_mul_ref(a, b));
            }
        }
    }

    /// Helper: writes a RAID-Z block across `dcols` disk images using OpenZFS geometry
    /// and parity generation (`raidz_map` + `raidz_generate_parity`).
    fn write_raidz_block(
        disks: &mut [Vec<u8>],
        offset: u64,
        payload: &[u8],
        nparity: u64,
        ashift: u64,
    ) {
        let dcols = disks.len() as u64;
        let unit = 1usize << ashift;
        let padded_len = payload.len().div_ceil(unit) * unit;
        let mut padded = payload.to_vec();
        padded.resize(padded_len, 0);

        let cols = raidz_map(offset, payload.len() as u64, dcols, nparity, ashift);
        let active: Vec<RaidzCol> = cols.into_iter().filter(|c| c.size > 0).collect();
        let np = nparity as usize;
        let mut data_slices: Vec<&[u8]> = Vec::new();
        let mut pos = 0usize;
        for c in &active[np..] {
            let sz = c.size as usize;
            data_slices.push(&padded[pos..pos + sz]);
            pos += sz;
        }
        let parity_bufs = raidz_generate_parity(&data_slices, np);
        for (p_idx, pbuf) in parity_bufs.iter().enumerate() {
            let c = active[p_idx];
            let at = (VDEV_LABEL_START + c.offset) as usize;
            disks[c.child as usize][at..at + pbuf.len()].copy_from_slice(pbuf);
        }
        for (d_idx, dbuf) in data_slices.iter().enumerate() {
            let c = active[np + d_idx];
            let at = (VDEV_LABEL_START + c.offset) as usize;
            disks[c.child as usize][at..at + dbuf.len()].copy_from_slice(dbuf);
        }
    }

    fn make_raidz_top_devs(
        devs: &[Option<Arc<dyn BlockDevice>>],
        nparity: u64,
        ashift: u64,
    ) -> TopVdev {
        let members = devs
            .iter()
            .enumerate()
            .map(|(i, dev)| LeafMember {
                index: i as u64,
                guid: Some(1000 + i as u64),
                path: Some(format!("/dev/sd{i}")),
                dev: dev.clone(),
            })
            .collect();
        TopVdev {
            id: 0,
            guid: Some(999),
            kind: VdevKind::RaidZ {
                children: devs.len() as u64,
                nparity,
            },
            ashift,
            members,
        }
    }

    #[test]
    fn raidz1_z2_z3_reconstruct_all_erasure_and_bitrot_patterns() {
        use crate::bytes::Endian;
        use crate::checksum;

        let disk_len = (VDEV_LABEL_START as usize) + (1 << 20) + 65_536;
        // Test across RAID-Z1 (3 disks), RAID-Z2 (4 disks), RAID-Z3 (5 disks & 6 disks),
        // including unequal bigcols/shortcols AND offsets above/below the 1 MiB swap.
        struct RaidzCase {
            dcols: usize,
            nparity: u64,
            ashift: u64,
            offsets: &'static [u64],
            sizes: &'static [usize],
        }
        let cases = [
            RaidzCase {
                dcols: 3,
                nparity: 1,
                ashift: 9,
                offsets: &[0, 7 << 9, 1 << 20, (1 << 20) + 1536],
                sizes: &[512, 1536, 2048, 4096],
            },
            RaidzCase {
                dcols: 4,
                nparity: 2,
                ashift: 9,
                offsets: &[0, 5 << 9, 1 << 20],
                sizes: &[512, 1536, 3072, 4096],
            },
            RaidzCase {
                dcols: 5,
                nparity: 3,
                ashift: 9,
                offsets: &[0, 11 << 9, 4096],
                sizes: &[512, 1024, 2560, 4096, 6144],
            },
            RaidzCase {
                dcols: 6,
                nparity: 3,
                ashift: 12,
                offsets: &[0, 3 << 12],
                sizes: &[512, 4096, 20480],
            },
        ];

        for c in &cases {
            let RaidzCase {
                dcols,
                nparity,
                ashift,
                offsets,
                sizes,
            } = *c;
            for &off in offsets {
                for &sz in sizes {
                    let payload: Vec<u8> = (0..sz)
                        .map(|i| {
                            ((i as u64).wrapping_mul(131).wrapping_add(off ^ nparity) & 0xFF) as u8
                        })
                        .collect();
                    let expected_ck = checksum::fletcher4(&payload, Endian::Little);
                    let verify = |raw: &[u8]| {
                        checksum::verify(
                            checksum::kind::FLETCHER_4,
                            raw,
                            Endian::Little,
                            &expected_ck,
                            false,
                        )
                    };
                    let dva = Dva {
                        vdev: 0,
                        offset: off,
                        asize: sz as u64,
                        ..Dva::default()
                    };

                    let mut disks = vec![vec![0u8; disk_len]; dcols];
                    write_raidz_block(&mut disks, off, &payload, nparity, ashift);

                    // Wrap each disk in Arc once so degraded variants share memory with zero cloning!
                    let all_devs: Vec<Option<Arc<dyn BlockDevice>>> =
                        disks
                            .iter()
                            .map(|b| {
                                Some(Arc::new(MemoryBlockDevice::new(b.clone()))
                                    as Arc<dyn BlockDevice>)
                            })
                            .collect();

                    // 1. Healthy read.
                    let tv = make_raidz_top_devs(&all_devs, nparity, ashift);
                    assert_eq!(tv.read_verified(&dva, sz as u64, &verify).unwrap(), payload);

                    // 2. Every single-disk missing pattern.
                    for m0 in 0..dcols {
                        let mut deg = all_devs.clone();
                        deg[m0] = None;
                        let tv = make_raidz_top_devs(&deg, nparity, ashift);
                        assert_eq!(
                            tv.read_verified(&dva, sz as u64, &verify).unwrap(),
                            payload,
                            "dcols={dcols} np={nparity} off={off:#x} sz={sz} missing=[{m0}]"
                        );
                    }

                    // 3. Every 2-disk missing pattern (RAID-Z2 / RAID-Z3).
                    if nparity >= 2 {
                        for m0 in 0..dcols {
                            for m1 in (m0 + 1)..dcols {
                                let mut deg = all_devs.clone();
                                deg[m0] = None;
                                deg[m1] = None;
                                let tv = make_raidz_top_devs(&deg, nparity, ashift);
                                assert_eq!(
                                    tv.read_verified(&dva, sz as u64, &verify).unwrap(),
                                    payload,
                                    "dcols={dcols} np={nparity} off={off:#x} sz={sz} missing=[{m0},{m1}]"
                                );
                            }
                        }
                    }

                    // 4. Every 3-disk missing pattern (RAID-Z3).
                    if nparity >= 3 {
                        for m0 in 0..dcols {
                            for m1 in (m0 + 1)..dcols {
                                for m2 in (m1 + 1)..dcols {
                                    let mut deg = all_devs.clone();
                                    deg[m0] = None;
                                    deg[m1] = None;
                                    deg[m2] = None;
                                    let tv = make_raidz_top_devs(&deg, nparity, ashift);
                                    assert_eq!(
                                        tv.read_verified(&dva, sz as u64, &verify).unwrap(),
                                        payload,
                                        "dcols={dcols} np={nparity} off={off:#x} sz={sz} missing=[{m0},{m1},{m2}]"
                                    );
                                }
                            }
                        }
                    }

                    // 5. Silent bitrot on any 1 disk (all disks present) heals via checksum!
                    for bad in 0..dcols {
                        let mut bad_img = disks[bad].clone();
                        let cols = raidz_map(off, sz as u64, dcols as u64, nparity, ashift);
                        for col in &cols {
                            if col.child == bad as u64 && col.size > 0 {
                                let at = (VDEV_LABEL_START + col.offset) as usize;
                                bad_img[at] ^= 0xFF;
                                bad_img[at + 17] ^= 0x55;
                            }
                        }
                        let mut rotted_devs = all_devs.clone();
                        rotted_devs[bad] = Some(Arc::new(MemoryBlockDevice::new(bad_img)));
                        let tv = make_raidz_top_devs(&rotted_devs, nparity, ashift);
                        assert_eq!(
                            tv.read_verified(&dva, sz as u64, &verify).unwrap(),
                            payload,
                            "bitrot dcols={dcols} np={nparity} off={off:#x} sz={sz} bad={bad}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn mirror_failover_heals_missing_and_bitrotted_legs() {
        use crate::bytes::Endian;
        use crate::checksum;

        let payload: Vec<u8> = (0..4096u32).map(|i| (i * 7 + 13) as u8).collect();
        let ck = checksum::fletcher4(&payload, Endian::Little);
        let verify = |raw: &[u8]| {
            checksum::verify(checksum::kind::FLETCHER_4, raw, Endian::Little, &ck, false)
        };
        let mut good_img = vec![0u8; (VDEV_LABEL_START as usize) + 16384];
        let at = (VDEV_LABEL_START as usize) + 4096;
        good_img[at..at + 4096].copy_from_slice(&payload);
        let mut bad_img = good_img.clone();
        bad_img[at + 123] ^= 0x80; // silent bitrot on leg 0

        let tv = TopVdev {
            id: 0,
            guid: Some(50),
            kind: VdevKind::Mirror { children: 2 },
            ashift: 9,
            members: vec![
                LeafMember {
                    index: 0,
                    guid: Some(51),
                    path: Some("/dev/sda".into()),
                    dev: Some(Arc::new(MemoryBlockDevice::new(bad_img))),
                },
                LeafMember {
                    index: 1,
                    guid: Some(52),
                    path: Some("/dev/sdb".into()),
                    dev: Some(Arc::new(MemoryBlockDevice::new(good_img))),
                },
            ],
        };
        let dva = Dva {
            vdev: 0,
            offset: 4096,
            asize: 4096,
            ..Dva::default()
        };
        assert_eq!(tv.read_verified(&dva, 4096, &verify).unwrap(), payload);
    }

    #[test]
    fn higher_txg_member_label_replaces_stale_vdev_tree_preserving_attached_devices() {
        let make_cfg = |txg: u64, member_guid: u64, child_guids: &[u64]| {
            let kids: Vec<NvList> = child_guids
                .iter()
                .enumerate()
                .map(|(i, &g)| {
                    NvList::default()
                        .with("guid", NvValue::U64(g))
                        .with("path", NvValue::Str(format!("/dev/sd{i}")))
                })
                .collect();
            let vt = NvList::default()
                .with("type", NvValue::Str("raidz".into()))
                .with("id", NvValue::U64(0))
                .with("ashift", NvValue::U64(9))
                .with("nparity", NvValue::U64(1))
                .with("children", NvValue::ListArray(kids));
            NvList::default()
                .with("pool_guid", NvValue::U64(0xCAFE_BABE))
                .with("txg", NvValue::U64(txg))
                .with("guid", NvValue::U64(member_guid))
                .with("vdev_children", NvValue::U64(1))
                .with("vdev_tree", NvValue::List(vt))
        };

        let dev_a: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(vec![b'A'; 4096]));
        let dev_b: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(vec![b'B'; 4096]));
        let dev_c: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(vec![b'C'; 4096]));

        let mut topo = PoolTopology::default();
        // 1. Stale member label (txg = 100) arrives first with old child order [10, 99, 30].
        assert_eq!(
            topo.add_member_from_config(&make_cfg(100, 10, &[10, 99, 30]), Arc::clone(&dev_a)),
            Ok(true)
        );
        // 2. Newer member label (txg = 200) arrives with updated order/replacement [30, 20, 10].
        assert_eq!(
            topo.add_member_from_config(&make_cfg(200, 20, &[30, 20, 10]), Arc::clone(&dev_b)),
            Ok(true)
        );
        // 3. Even older label (txg = 50) arrives last and must NOT downgrade the txg=200 tree.
        assert_eq!(
            topo.add_member_from_config(&make_cfg(50, 30, &[10, 99, 30]), Arc::clone(&dev_c)),
            Ok(true)
        );

        let tv = topo.top_vdevs.get(&0).unwrap();
        let guids: Vec<Option<u64>> = tv.members.iter().map(|m| m.guid).collect();
        assert_eq!(guids, vec![Some(30), Some(20), Some(10)]);
        assert_eq!(tv.attached_count(), 3);

        // Verify each attached device landed in its txg=200 slot (including carried-over dev_a!).
        let mut b = [0u8; 1];
        tv.members[0]
            .dev
            .as_ref()
            .unwrap()
            .read_exact_at(0, &mut b)
            .unwrap();
        assert_eq!(b[0], b'C');
        tv.members[1]
            .dev
            .as_ref()
            .unwrap()
            .read_exact_at(0, &mut b)
            .unwrap();
        assert_eq!(b[0], b'B');
        tv.members[2]
            .dev
            .as_ref()
            .unwrap()
            .read_exact_at(0, &mut b)
            .unwrap();
        assert_eq!(b[0], b'A');
    }
}
