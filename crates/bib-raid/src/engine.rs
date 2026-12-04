//! The striping / mirroring / parity engine shared by every RAID format.
//!
//! [`RaidArrayDevice`] serves reads of an array described by a [`RaidGeometry`] from its
//! member devices. Missing members (or members that fail a read) are reconstructed:
//!
//! * RAID 1 / RAID 10: the next copy is used.
//! * RAID 4 / RAID 5: XOR of the remaining data and parity chunks of the stripe.
//! * RAID 6: P (XOR) and Q (Reed–Solomon over GF(2^8), generator 2, polynomial 0x11D)
//!   recover any one or two missing chunks of a stripe.
//!
//! Layouts follow Linux md (`drivers/md/raid5.c`, `raid10.c`): RAID 5 left/right
//! symmetric/asymmetric and parity-first/last, RAID 6 with the same rotations and md's
//! syndrome ordering, RAID 10 near/far/offset copies. [`LinearDevice`] concatenates
//! members (md linear, LVM linear, LDM spanned, AppleRAID concat).

use std::sync::Arc;

use bib_io::BlockDevice;
use serde::{Deserialize, Serialize};

use crate::error::{RaidError, Result};
use crate::gf;

/// RAID level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RaidLevel {
    /// Concatenation.
    Linear,
    /// Striping.
    Raid0,
    /// Mirroring.
    Raid1,
    /// Striping with a dedicated parity disk.
    Raid4,
    /// Striping with rotating parity.
    Raid5,
    /// Striping with two rotating parities (P + Q).
    Raid6,
    /// Striped mirrors (md near/far/offset).
    Raid10,
}

/// RAID 5 / RAID 6 parity placement (md layout numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParityLayout {
    /// md `ALGORITHM_LEFT_ASYMMETRIC` (0).
    LeftAsymmetric,
    /// md `ALGORITHM_RIGHT_ASYMMETRIC` (1).
    RightAsymmetric,
    /// md `ALGORITHM_LEFT_SYMMETRIC` (2), the md default.
    LeftSymmetric,
    /// md `ALGORITHM_RIGHT_SYMMETRIC` (3).
    RightSymmetric,
    /// md `ALGORITHM_PARITY_0` (4): parity on the first disk(s).
    ParityFirst,
    /// md `ALGORITHM_PARITY_N` (5): parity on the last disk(s) (RAID 4).
    ParityLast,
}

impl ParityLayout {
    /// Decodes an md layout number.
    pub fn from_md(n: u32) -> Option<Self> {
        Some(match n {
            0 => Self::LeftAsymmetric,
            1 => Self::RightAsymmetric,
            2 => Self::LeftSymmetric,
            3 => Self::RightSymmetric,
            4 => Self::ParityFirst,
            5 => Self::ParityLast,
            _ => return None,
        })
    }

    /// md layout number.
    pub fn md_code(self) -> u32 {
        match self {
            Self::LeftAsymmetric => 0,
            Self::RightAsymmetric => 1,
            Self::LeftSymmetric => 2,
            Self::RightSymmetric => 3,
            Self::ParityFirst => 4,
            Self::ParityLast => 5,
        }
    }
}

/// RAID 10 copy placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Raid10Layout {
    /// Near copies (adjacent chunks).
    pub near: u32,
    /// Far copies (each in its own far section of every device).
    pub far: u32,
    /// "Offset" layout: far copies in the next chunk row instead of a far section.
    pub offset: bool,
}

impl Raid10Layout {
    /// Decodes an md RAID 10 layout word (`near | far << 8 | offset << 16`).
    pub fn from_md(layout: u32) -> Self {
        Self {
            near: (layout & 0xFF).max(1),
            far: ((layout >> 8) & 0xFF).max(1),
            offset: layout & 0x1_0000 != 0,
        }
    }

    /// md layout word.
    pub fn md_code(self) -> u32 {
        self.near | (self.far << 8) | if self.offset { 0x1_0000 } else { 0 }
    }

    fn copies(self) -> u64 {
        u64::from(self.near) * u64::from(self.far)
    }
}

/// Everything needed to map array offsets to member offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidGeometry {
    /// RAID level.
    pub level: RaidLevel,
    /// Number of member slots (including missing ones).
    pub raid_disks: u32,
    /// Chunk (stripe unit) size in bytes; ignored for RAID 1 and linear.
    pub chunk_size: u64,
    /// Parity placement for RAID 4/5/6.
    pub parity: ParityLayout,
    /// Copy placement for RAID 10.
    pub raid10: Raid10Layout,
    /// Bytes of each member used for array data (`None` = smallest present member).
    pub member_size: Option<u64>,
}

impl RaidGeometry {
    /// A geometry with md defaults (left-symmetric parity, 2 near copies, 512 KiB chunks).
    pub fn new(level: RaidLevel, raid_disks: u32, chunk_size: u64) -> Self {
        Self {
            level,
            raid_disks,
            chunk_size,
            parity: if level == RaidLevel::Raid4 {
                ParityLayout::ParityLast
            } else {
                ParityLayout::LeftSymmetric
            },
            raid10: Raid10Layout {
                near: 2,
                far: 1,
                offset: false,
            },
            member_size: None,
        }
    }

    /// Builder: parity layout.
    pub fn with_parity(mut self, p: ParityLayout) -> Self {
        self.parity = p;
        self
    }

    /// Builder: RAID 10 layout.
    pub fn with_raid10(mut self, l: Raid10Layout) -> Self {
        self.raid10 = l;
        self
    }

    /// Builder: bytes used on each member.
    pub fn with_member_size(mut self, s: u64) -> Self {
        self.member_size = Some(s);
        self
    }

    fn parity_disks(&self) -> u32 {
        match self.level {
            RaidLevel::Raid4 | RaidLevel::Raid5 => 1,
            RaidLevel::Raid6 => 2,
            _ => 0,
        }
    }

    /// Array size for members holding `member` bytes each (linear: use the member list).
    pub fn array_size(&self, member: u64) -> u64 {
        let n = u64::from(self.raid_disks);
        let chunk = self.chunk_size.max(1);
        let chunks = member / chunk;
        match self.level {
            RaidLevel::Linear => member.saturating_mul(n),
            RaidLevel::Raid1 => member,
            RaidLevel::Raid0 => chunks * chunk * n,
            RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6 => {
                chunks * chunk * n.saturating_sub(u64::from(self.parity_disks()))
            }
            RaidLevel::Raid10 => {
                let l = self.raid10;
                let per_far = chunks / u64::from(l.far);
                per_far * n / u64::from(l.near) * chunk
            }
        }
    }

    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(RaidError::InvalidGeometry(m.to_string()));
        let n = self.raid_disks;
        if n == 0 || n > 256 {
            return bad("member count must be 1..=256");
        }
        let striped = !matches!(self.level, RaidLevel::Linear | RaidLevel::Raid1);
        if striped
            && (self.chunk_size < 512 || self.chunk_size > 1 << 30 || self.chunk_size & 511 != 0)
        {
            return bad("chunk size must be a multiple of 512 bytes up to 1 GiB");
        }
        let min = match self.level {
            RaidLevel::Raid4 | RaidLevel::Raid5 => 2,
            RaidLevel::Raid6 => 3,
            RaidLevel::Raid10 => 2,
            _ => 1,
        };
        if n < min {
            return bad("too few members for this level");
        }
        if self.level == RaidLevel::Raid10 {
            let l = self.raid10;
            if l.near == 0 || l.far == 0 || l.copies() > u64::from(n) {
                return bad("RAID 10 copies exceed the member count");
            }
        }
        Ok(())
    }
}

/// One member of an array: a device and the byte range holding array data.
#[derive(Debug, Clone)]
pub struct RaidMember {
    /// The member device.
    pub dev: Arc<dyn BlockDevice>,
    /// Offset of the array data on the member.
    pub data_offset: u64,
    /// Length of the data area (`None` = to the end of the device).
    pub data_size: Option<u64>,
}

impl RaidMember {
    /// A member whose array data starts at `data_offset`.
    pub fn new(dev: Arc<dyn BlockDevice>, data_offset: u64) -> Self {
        Self {
            dev,
            data_offset,
            data_size: None,
        }
    }

    fn avail(&self) -> u64 {
        let rest = self.dev.len().saturating_sub(self.data_offset);
        self.data_size.map_or(rest, |s| s.min(rest))
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if off.saturating_add(buf.len() as u64) > self.avail() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read beyond the member's data area",
            ));
        }
        self.dev.read_exact_at(self.data_offset + off, buf)
    }
}

/// Where the data of one chunk lives inside a parity stripe.
struct ParityRow {
    /// Disk of each data chunk (index = data chunk number within the stripe).
    data: Vec<usize>,
    p: usize,
    q: Option<usize>,
    /// Syndrome (Q coefficient) index of each disk, `usize::MAX` for P/Q.
    slot: Vec<usize>,
}

/// An assembled array, readable as one device.
pub struct RaidArrayDevice {
    geom: RaidGeometry,
    members: Vec<Option<RaidMember>>,
    member_size: u64,
    len: u64,
    block_size: u32,
}

impl std::fmt::Debug for RaidArrayDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaidArrayDevice")
            .field("geometry", &self.geom)
            .field("missing", &self.missing_members())
            .field("len", &self.len)
            .finish()
    }
}

impl RaidArrayDevice {
    /// Assembles an array from `members` (one slot per role; `None` = missing).
    ///
    /// Fails when the geometry is invalid or too many members are missing for the level
    /// to serve every byte.
    pub fn new(geom: RaidGeometry, members: Vec<Option<RaidMember>>) -> Result<Self> {
        geom.validate()?;
        if members.len() != geom.raid_disks as usize {
            return Err(RaidError::InvalidGeometry(format!(
                "{} member slots for {} RAID disks",
                members.len(),
                geom.raid_disks
            )));
        }
        let present: Vec<&RaidMember> = members.iter().flatten().collect();
        let missing = members.len() - present.len();
        let tolerated = match geom.level {
            RaidLevel::Linear | RaidLevel::Raid0 => 0,
            RaidLevel::Raid1 => members.len().saturating_sub(1),
            RaidLevel::Raid4 | RaidLevel::Raid5 => 1,
            RaidLevel::Raid6 => 2,
            // Whether a RAID 10 survives depends on which members are gone; checked per read.
            RaidLevel::Raid10 => members.len().saturating_sub(1),
        };
        if missing > tolerated {
            return Err(RaidError::TooManyMissing { missing, tolerated });
        }
        let smallest = present.iter().map(|m| m.avail()).min().unwrap_or(0);
        // The superblock's data size wins; a truncated member then fails (and is reconstructed)
        // only where it is actually short.
        let member_size = geom.member_size.unwrap_or(smallest);
        let len = if geom.level == RaidLevel::Linear {
            return Err(RaidError::InvalidGeometry(
                "use LinearDevice for concatenation".into(),
            ));
        } else {
            geom.array_size(member_size)
        };
        let block_size = present
            .iter()
            .map(|m| m.dev.block_size())
            .max()
            .unwrap_or(512);
        Ok(Self {
            geom,
            members,
            member_size,
            len,
            block_size,
        })
    }

    /// The geometry in use.
    pub fn geometry(&self) -> &RaidGeometry {
        &self.geom
    }

    /// Indices of missing member slots.
    pub fn missing_members(&self) -> Vec<usize> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_none())
            .map(|(i, _)| i)
            .collect()
    }

    /// Bytes used on each member.
    pub fn member_size(&self) -> u64 {
        self.member_size
    }

    fn read_member(&self, disk: usize, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
        match self.members.get(disk).and_then(Option::as_ref) {
            Some(m) => m.read(off, buf),
            None => Err(missing_err(disk)),
        }
    }

    fn parity_row(&self, stripe: u64) -> ParityRow {
        let n = self.geom.raid_disks as usize;
        let s = (stripe % n as u64) as usize;
        let raid6 = self.geom.level == RaidLevel::Raid6;
        let nd = n - if raid6 { 2 } else { 1 };
        let mut data = Vec::with_capacity(nd);
        let (p, q) = if raid6 {
            let (p, q) = match self.geom.parity {
                ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => {
                    let p = n - 1 - s;
                    (p, (p + 1) % n)
                }
                ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => (s, (s + 1) % n),
                ParityLayout::ParityFirst => (0, 1),
                ParityLayout::ParityLast => (n - 2, n - 1),
            };
            for dd in 0..nd {
                let disk = match self.geom.parity {
                    ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => (p + 2 + dd) % n,
                    ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                        if p == n - 1 {
                            dd + 1
                        } else if dd >= p {
                            dd + 2
                        } else {
                            dd
                        }
                    }
                    ParityLayout::ParityFirst => dd + 2,
                    ParityLayout::ParityLast => dd,
                };
                data.push(disk);
            }
            (p, Some(q))
        } else {
            let p = match self.geom.parity {
                ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => n - 1 - s,
                ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => s,
                ParityLayout::ParityFirst => 0,
                ParityLayout::ParityLast => n - 1,
            };
            for dd in 0..nd {
                let disk = match self.geom.parity {
                    ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => (p + 1 + dd) % n,
                    ParityLayout::LeftAsymmetric | ParityLayout::RightAsymmetric => {
                        if dd >= p {
                            dd + 1
                        } else {
                            dd
                        }
                    }
                    ParityLayout::ParityFirst => dd + 1,
                    ParityLayout::ParityLast => dd,
                };
                data.push(disk);
            }
            (p, None)
        };
        // md's syndrome order: walk the disks starting after Q, skipping P and Q.
        let mut slot = vec![usize::MAX; n];
        if let Some(q) = q {
            let d0 = if q == n - 1 { 0 } else { q + 1 };
            let mut c = 0;
            for k in 0..n {
                let i = (d0 + k) % n;
                if i != p && i != q {
                    if let Some(x) = slot.get_mut(i) {
                        *x = c;
                    }
                    c += 1;
                }
            }
        }
        ParityRow { data, p, q, slot }
    }

    /// Reads `buf.len()` bytes at `off` of data chunk `disk` of `row`, reconstructing from
    /// the other chunks of the stripe if the member is missing or unreadable.
    fn read_parity_chunk(
        &self,
        row: &ParityRow,
        disk: usize,
        off: u64,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        let first_err = match self.read_member(disk, off, buf) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        let n = self.geom.raid_disks as usize;
        let len = buf.len();
        // Read every other member of the stripe; remember which ones failed.
        let mut chunks: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
        for d in 0..n {
            if d == disk {
                chunks.push(None);
                continue;
            }
            let mut v = vec![0u8; len];
            chunks.push(self.read_member(d, off, &mut v).ok().map(|()| v));
        }
        let lost: Vec<usize> = (0..n)
            .filter(|&d| chunks.get(d).is_some_and(Option::is_none))
            .collect();
        let data_lost: Vec<usize> = lost
            .iter()
            .copied()
            .filter(|d| *d != row.p && Some(*d) != row.q)
            .collect();
        let p_ok = !lost.contains(&row.p);
        let q_ok = row.q.is_some_and(|q| !lost.contains(&q));
        let get = |d: usize| chunks.get(d).and_then(Option::as_ref);

        // Single missing data chunk with P available: XOR.
        if data_lost.len() == 1 && p_ok {
            buf.fill(0);
            for d in 0..n {
                if d == disk || Some(d) == row.q {
                    continue;
                }
                if let Some(c) = get(d) {
                    gf::xor_into(buf, c);
                }
            }
            return Ok(());
        }
        let Some(q) = row.q.filter(|_| q_ok) else {
            return Err(unrecoverable(disk, first_err));
        };
        let qbuf = get(q).ok_or_else(|| unrecoverable(disk, std::io::Error::other("Q")))?;
        let slot_of = |d: usize| row.slot.get(d).copied().unwrap_or(usize::MAX);
        // Q' = Q xor sum of g^slot * D over the surviving data chunks.
        let mut qx = qbuf.clone();
        let mut px = get(row.p).cloned();
        for &d in &row.data {
            if data_lost.contains(&d) {
                continue;
            }
            let Some(c) = get(d) else {
                return Err(unrecoverable(disk, std::io::Error::other("stripe")));
            };
            gf::mul_xor_into(&mut qx, c, gf::exp(slot_of(d)));
            if let Some(p) = px.as_mut() {
                gf::xor_into(p, c);
            }
        }
        match (data_lost.as_slice(), px) {
            // One data chunk lost together with P: D = Q' / g^slot.
            ([x], _) if *x == disk => {
                gf::scale(&mut qx, gf::inv(gf::exp(slot_of(disk))));
                buf.copy_from_slice(&qx);
                Ok(())
            }
            // Two data chunks lost, P and Q present.
            ([x, y], Some(pxy)) if *x == disk || *y == disk => {
                let other = if *x == disk { *y } else { *x };
                let a = gf::exp(slot_of(disk));
                let b = gf::exp(slot_of(other));
                // D_disk = (Qxy ^ g^b * Pxy) / (g^a ^ g^b)
                let mut t = pxy.clone();
                gf::scale(&mut t, b);
                gf::xor_into(&mut t, &qx);
                gf::scale(&mut t, gf::inv(a ^ b));
                buf.copy_from_slice(&t);
                Ok(())
            }
            _ => Err(unrecoverable(disk, first_err)),
        }
    }

    fn raid10_copies(&self, chunk: u64) -> Vec<(usize, u64)> {
        let n = u64::from(self.geom.raid_disks);
        let l = self.geom.raid10;
        let csz = self.geom.chunk_size;
        let dev_chunks = self.member_size / csz;
        let stride = if l.offset {
            1
        } else {
            // md calc_sectors(): chunks used per device, divided into far sections.
            let array_chunks = dev_chunks / u64::from(l.far) * n / u64::from(l.near);
            (array_chunks * l.copies()).div_ceil(n) / u64::from(l.far)
        };
        let c = chunk * u64::from(l.near);
        let mut dev = c % n;
        let mut base = c / n;
        if l.offset {
            base *= u64::from(l.far);
        }
        let mut out = Vec::with_capacity(l.copies() as usize);
        for _ in 0..l.near {
            let (mut d, mut s) = (dev, base);
            out.push((d as usize, s));
            for _ in 1..l.far {
                d = (d + u64::from(l.near)) % n;
                s += stride;
                out.push((d as usize, s));
            }
            dev += 1;
            if dev >= n {
                dev = 0;
                base += 1;
            }
        }
        out
    }

    /// Serves `buf` from one chunk: `lchunk` is the logical chunk number.
    fn read_chunk(&self, lchunk: u64, within: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let csz = self.geom.chunk_size;
        let n = u64::from(self.geom.raid_disks);
        match self.geom.level {
            RaidLevel::Raid0 => {
                let disk = (lchunk % n) as usize;
                self.read_member(disk, (lchunk / n) * csz + within, buf)
            }
            RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6 => {
                let nd = n - u64::from(self.geom.parity_disks());
                let stripe = lchunk / nd;
                let dd = (lchunk % nd) as usize;
                let row = self.parity_row(stripe);
                let disk = row.data.get(dd).copied().unwrap_or(0);
                self.read_parity_chunk(&row, disk, stripe * csz + within, buf)
            }
            RaidLevel::Raid10 => {
                let mut last = missing_err(0);
                for (disk, dchunk) in self.raid10_copies(lchunk) {
                    match self.read_member(disk, dchunk * csz + within, buf) {
                        Ok(()) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            RaidLevel::Raid1 | RaidLevel::Linear => Err(std::io::Error::other("not striped")),
        }
    }
}

fn missing_err(disk: usize) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("RAID member {disk} is missing"),
    )
}

fn unrecoverable(disk: usize, cause: std::io::Error) -> std::io::Error {
    std::io::Error::other(format!(
        "RAID member {disk} unreadable ({cause}) and the stripe cannot be reconstructed"
    ))
}

impl BlockDevice for RaidArrayDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let Some(buf) = buf.get_mut(..want) else {
            return Ok(0);
        };
        if self.geom.level == RaidLevel::Raid1 {
            let mut last = missing_err(0);
            for m in self.members.iter().flatten() {
                match m.read(offset, buf) {
                    Ok(()) => return Ok(want),
                    Err(e) => last = e,
                }
            }
            return Err(last);
        }
        let csz = self.geom.chunk_size;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let lchunk = pos / csz;
            let within = pos % csz;
            let n = ((csz - within) as usize).min(want - done);
            let Some(part) = buf.get_mut(done..done + n) else {
                break;
            };
            self.read_chunk(lchunk, within, part)?;
            done += n;
        }
        Ok(done)
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn block_size(&self) -> u32 {
        self.block_size
    }
}

/// One piece of a [`LinearDevice`].
#[derive(Debug, Clone)]
pub struct Extent {
    /// Byte offset of this piece in the logical device.
    pub logical: u64,
    /// Length in bytes.
    pub len: u64,
    /// Backing device (`None` = missing: reads fail).
    pub dev: Option<Arc<dyn BlockDevice>>,
    /// Byte offset on the backing device.
    pub physical: u64,
}

/// One member of [`LinearDevice::concat`]: device, data offset, data length.
pub type ConcatPart = (Arc<dyn BlockDevice>, u64, u64);

/// A logical device stitched together from extents of other devices (concatenation,
/// LVM linear segments, LDM spanned volumes, CoreStorage and Storage Spaces maps).
pub struct LinearDevice {
    extents: Vec<Extent>,
    len: u64,
}

impl std::fmt::Debug for LinearDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinearDevice")
            .field("extents", &self.extents.len())
            .field("len", &self.len)
            .finish()
    }
}

impl LinearDevice {
    /// Builds a device from extents (sorted by logical offset; gaps read as zeros).
    pub fn new(mut extents: Vec<Extent>) -> Result<Self> {
        extents.retain(|e| e.len > 0);
        extents.sort_by_key(|e| e.logical);
        let mut end = 0u64;
        for e in &extents {
            if e.logical < end {
                return Err(RaidError::InvalidGeometry(format!(
                    "overlapping extents at logical offset {}",
                    e.logical
                )));
            }
            end = e
                .logical
                .checked_add(e.len)
                .ok_or_else(|| RaidError::InvalidGeometry("extent overflows".into()))?;
        }
        Ok(Self { extents, len: end })
    }

    /// Concatenates whole devices.
    pub fn concat(devs: Vec<Option<ConcatPart>>) -> Result<Self> {
        let mut logical = 0u64;
        let mut ext = Vec::new();
        for (i, d) in devs.into_iter().enumerate() {
            let Some((dev, off, len)) = d else {
                return Err(RaidError::TooManyMissing {
                    missing: i + 1,
                    tolerated: 0,
                });
            };
            ext.push(Extent {
                logical,
                len,
                dev: Some(dev),
                physical: off,
            });
            logical += len;
        }
        Self::new(ext)
    }

    /// Extends the device to at least `len` bytes; the tail reads as zeros.
    pub fn with_len(mut self, len: u64) -> Self {
        self.len = self.len.max(len);
        self
    }

    /// The extents.
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }
}

impl BlockDevice for LinearDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bib_io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.len - offset) as usize;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let idx = self.extents.partition_point(|e| e.logical + e.len <= pos);
            let rest = want - done;
            let Some(part) = buf.get_mut(done..done + rest) else {
                break;
            };
            match self.extents.get(idx) {
                Some(e) if e.logical <= pos => {
                    let within = pos - e.logical;
                    let n = ((e.len - within) as usize).min(rest);
                    let Some(part) = part.get_mut(..n) else {
                        break;
                    };
                    match &e.dev {
                        Some(d) => d.read_exact_at(e.physical + within, part)?,
                        None => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                format!("extent at logical offset {} has no device", e.logical),
                            ))
                        }
                    }
                    done += n;
                }
                next => {
                    // A gap before the next extent reads as zeros.
                    let gap_end = next.map_or(self.len, |e| e.logical);
                    let n = ((gap_end - pos) as usize).min(rest);
                    if let Some(z) = part.get_mut(..n) {
                        z.fill(0);
                    }
                    done += n.max(1);
                }
            }
        }
        Ok(done.min(want))
    }
    fn len(&self) -> u64 {
        self.len
    }
}
