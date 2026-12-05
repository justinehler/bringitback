//! Vdev geometry: which bytes of which member disk hold a DVA.
//!
//! A pool is a stripe of top-level vdevs (`vdev_tree.id`, `vdev_children` in the label
//! configuration); each top-level vdev is a plain `disk`, a `mirror` (every child holds
//! a full copy) or a `raidz` (each block is split into data columns plus `nparity`
//! parity columns spread round-robin across the children).
//!
//! [`VdevLayout`] is parsed from the label of the opened disk and reads a DVA from it:
//!
//! * `disk` / `mirror`: the bytes sit at `offset + 4 MiB` on this disk;
//! * `raidz`: [`raidz_map`] reproduces `vdev_raidz_map_alloc`; a block is readable from
//!   this one member when every data column lives on it, or when the block has a
//!   single data column (any parity column of a one-column row is a copy of it, for
//!   RAID-Z1, Z2 and Z3 alike);
//! * any other top-level vdev, or columns on other members: an
//!   [`BibFsError::Unsupported`] error that names the member disks to attach.

use bib_fs::{BibFsError, BlockDevice};
use serde_json::{json, Value};

use crate::blkptr::{Dva, VDEV_LABEL_START};
use crate::nvlist::NvList;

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
}
