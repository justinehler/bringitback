//! ISO 9660 / ECMA-119 with Joliet (UCS-2 supplementary volume descriptors) and Rock
//! Ridge (SUSP / RRIP system-use entries).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bib_fs::BlockDevice;

use bib_io::bytes::{le16, le32, slice, u8_at, utf16be};

use crate::desc::read_vec;

/// Sector of the first volume descriptor.
pub const VD_START: u64 = 16;
/// Volume descriptor size.
pub const SECTOR: u64 = 2048;
/// Most volume descriptors read.
pub const MAX_VDS: u64 = 64;
/// Most continuation areas followed per record.
pub const MAX_CE: usize = 16;
/// Maximum number of ISO 9660 sessions discovered on a single disc.
pub const MAX_SESSIONS: usize = 64;
/// Bounded window (in sectors) scanned after each session's `volume_space` when
/// discovering multi-session plain `.iso` images without a CUE sheet.
const FALLBACK_SCAN_WINDOW: u64 = 256;

/// Directory record file flags.
pub mod flags {
    /// Hidden.
    pub const HIDDEN: u8 = 0x01;
    /// Directory.
    pub const DIRECTORY: u8 = 0x02;
    /// Associated file.
    pub const ASSOCIATED: u8 = 0x04;
    /// Not the final record of a multi-extent file.
    pub const MULTI_EXTENT: u8 = 0x80;
}

/// A directory record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirRecord {
    /// First logical block of the extent.
    pub extent: u32,
    /// Data length.
    pub size: u32,
    /// Recording time (ms since the Unix epoch).
    pub recorded: Option<i64>,
    /// File flags.
    pub flags: u8,
    /// Raw file identifier.
    pub ident: Vec<u8>,
    /// System use area.
    pub system_use: Vec<u8>,
    /// Byte offset of the record on the device.
    pub offset: u64,
    /// Extended attribute record length (blocks before the data).
    pub ext_attr_len: u8,
    /// Interleave unit size (0 = not interleaved).
    pub unit_size: u8,
}

impl DirRecord {
    /// Parses the record at the start of `b` (recorded at device byte `offset`).
    pub fn parse(b: &[u8], offset: u64) -> Option<Self> {
        let len = usize::from(u8_at(b, 0));
        if len < 34 || len > b.len() {
            return None;
        }
        let id_len = usize::from(u8_at(b, 32));
        if 33 + id_len > len {
            return None;
        }
        let su_start = 33 + id_len + usize::from(id_len & 1 == 0);
        Some(Self {
            ext_attr_len: u8_at(b, 1),
            extent: le32(b, 2),
            size: le32(b, 10),
            recorded: record_time(slice(b, 18, 7)),
            flags: u8_at(b, 25),
            unit_size: u8_at(b, 26),
            ident: slice(b, 33, id_len).to_vec(),
            system_use: slice(b, su_start, len.saturating_sub(su_start)).to_vec(),
            offset,
        })
    }

    /// `.` or `..`.
    pub fn is_dot(&self) -> bool {
        self.ident == [0] || self.ident == [1]
    }

    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.flags & flags::DIRECTORY != 0
    }
}

/// The 7-byte directory-record time → ms.
pub fn record_time(b: &[u8]) -> Option<i64> {
    let year = 1900 + i64::from(u8_at(b, 0));
    let (mo, d) = (u32::from(u8_at(b, 1)), u32::from(u8_at(b, 2)));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let (h, mi, s) = (
        i64::from(u8_at(b, 3)),
        i64::from(u8_at(b, 4)),
        i64::from(u8_at(b, 5)),
    );
    let tz = i64::from(u8_at(b, 6) as i8);
    let secs =
        bib_fs::time::days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + s - tz * 15 * 60;
    secs.checked_mul(1000)
}

/// The 17-byte decimal volume time → ms.
pub fn dec_time(b: &[u8]) -> Option<i64> {
    let digits = |o: usize, n: usize| -> Option<i64> {
        std::str::from_utf8(slice(b, o, n))
            .ok()?
            .parse::<i64>()
            .ok()
    };
    let year = digits(0, 4)?;
    let mo = u32::try_from(digits(4, 2)?).ok()?;
    let d = u32::try_from(digits(6, 2)?).ok()?;
    if year == 0 || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let secs = bib_fs::time::days_from_civil(year, mo, d) * 86_400
        + digits(8, 2)? * 3600
        + digits(10, 2)? * 60
        + digits(12, 2)?
        - i64::from(u8_at(b, 16) as i8) * 15 * 60;
    secs.checked_mul(1000)?.checked_add(digits(14, 2)? * 10)
}

/// A primary or supplementary volume descriptor.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct VolDesc {
    pub sector: u64,
    pub joliet: bool,
    pub volume_id: String,
    pub system_id: String,
    pub volume_space: u32,
    pub block_size: u16,
    pub root: DirRecord,
    pub created: Option<i64>,
    pub modified: Option<i64>,
}

/// The volume descriptors of an ISO 9660 volume.
#[derive(Debug, Clone, Default)]
pub struct IsoVolume {
    /// Disc-absolute starting LBA of this session (`0` for the first/only session).
    pub session_start_lba: u64,
    /// Primary volume descriptor.
    pub pvd: VolDesc,
    /// Joliet supplementary descriptor.
    pub joliet: Option<VolDesc>,
    /// Rock Ridge in use on the primary tree (bytes to skip in each system-use area).
    pub rock_ridge: Option<u8>,
    /// Boot record present (El Torito).
    pub bootable: bool,
}

fn a_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .trim_end_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string()
}

fn parse_vd(b: &[u8], sector: u64, joliet: bool) -> Option<VolDesc> {
    let block_size = le16(b, 128);
    if !matches!(block_size, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let root = DirRecord::parse(slice(b, 156, 34), sector * SECTOR + 156)?;
    let text = |o: usize, n: usize| {
        if joliet {
            utf16be(slice(b, o, n))
                .trim_end_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_string()
        } else {
            a_string(slice(b, o, n))
        }
    };
    Some(VolDesc {
        sector,
        joliet,
        volume_id: text(40, 32),
        system_id: text(8, 32),
        volume_space: le32(b, 80),
        block_size,
        root,
        created: dec_time(slice(b, 813, 17)),
        modified: dec_time(slice(b, 830, 17)),
    })
}

impl IsoVolume {
    /// Reads the volume descriptor set at LBA 0.
    pub fn open(dev: &dyn BlockDevice) -> Option<Self> {
        Self::open_at(dev, 0)
    }

    /// Reads the volume descriptor set for a session starting at disc-absolute
    /// `session_start_lba`. All directory record extents remain disc-absolute.
    pub fn open_at(dev: &dyn BlockDevice, session_start_lba: u64) -> Option<Self> {
        let mut v = IsoVolume {
            session_start_lba,
            ..IsoVolume::default()
        };
        let mut have_pvd = false;
        let vd_base = session_start_lba.checked_add(VD_START)?;
        for i in 0..MAX_VDS {
            let s = vd_base.checked_add(i)?;
            let off = s.checked_mul(SECTOR)?;
            let b = read_vec(dev, off, SECTOR as usize, SECTOR as usize)?;
            if slice(&b, 1, 5) != b"CD001" {
                break;
            }
            match u8_at(&b, 0) {
                0 => v.bootable = true,
                1 if !have_pvd => {
                    v.pvd = parse_vd(&b, s, false)?;
                    have_pvd = true;
                }
                2 if v.joliet.is_none() => {
                    let esc = slice(&b, 88, 3);
                    if matches!(esc, b"%/@" | b"%/C" | b"%/E") {
                        v.joliet = parse_vd(&b, s, true);
                    }
                }
                255 => break,
                _ => {}
            }
        }
        if !have_pvd {
            return None;
        }
        // Rock Ridge: the root's "." record starts its system use with "SP".
        let bs = u64::from(v.pvd.block_size);
        if let Some(root_off) = u64::from(v.pvd.root.extent).checked_mul(bs) {
            if let Some(b) = read_vec(dev, root_off, SECTOR as usize, SECTOR as usize) {
                if let Some(dot) = DirRecord::parse(&b, 0) {
                    let su = &dot.system_use;
                    if slice(su, 0, 2) == b"SP" && slice(su, 4, 2) == [0xBE, 0xEF] {
                        v.rock_ridge = Some(u8_at(su, 6));
                    }
                }
            }
        }
        Some(v)
    }

    /// Discovers all ISO 9660 sessions on `dev`, ordered ascending by `session_start_lba`
    /// (Session 1, Session 2, ...). The last element is the newest/live session.
    pub fn discover_sessions(dev: &dyn BlockDevice) -> Vec<Self> {
        let dev_sectors = dev.len() / SECTOR;
        let mut initial_candidates: BTreeSet<u64> = BTreeSet::new();
        initial_candidates.insert(0);
        if let Some(layout) = dev.optical_layout() {
            for lba in layout.data_session_start_lbas() {
                initial_candidates.insert(lba);
            }
        }

        let mut found: BTreeMap<u64, Self> = BTreeMap::new();
        for lba in initial_candidates {
            if found.len() >= MAX_SESSIONS {
                break;
            }
            if let Some(vol) = Self::open_at(dev, lba) {
                found.insert(lba, vol);
            }
        }

        // Bounded fallback probing after each session's `volume_space` so multi-session
        // plain `.iso` files work even without a `.cue` sheet.
        const CD_GAPS: [u64; 4] = [6750, 6900, 11250, 11400];
        const CHUNK_SECTORS: u64 = 64;
        let mut probed_anchors: HashSet<u64> = HashSet::new();

        loop {
            if found.len() >= MAX_SESSIONS {
                break;
            }
            let mut next_anchors: Vec<(u64, u64)> = Vec::new();
            for (&start, vol) in &found {
                let vs = u64::from(vol.pvd.volume_space);
                if vs == 0 {
                    continue;
                }
                for anchor in [vs, start.saturating_add(vs)] {
                    if anchor > start
                        && anchor.saturating_add(VD_START) < dev_sectors
                        && probed_anchors.insert(anchor)
                    {
                        next_anchors.push((start, anchor));
                    }
                }
            }
            if next_anchors.is_empty() {
                break;
            }

            let mut added_any = false;
            for (prev_start, anchor) in next_anchors {
                if found.len() >= MAX_SESSIONS {
                    break;
                }
                let mut probe_lbas: Vec<u64> = Vec::new();
                probe_lbas.push(anchor);
                let aligned16 = anchor.div_ceil(16).saturating_mul(16);
                if aligned16 != anchor {
                    probe_lbas.push(aligned16);
                }
                for gap in CD_GAPS {
                    probe_lbas.push(anchor.saturating_add(gap));
                }

                // Also scan a small bounded window after `anchor` for PVD signatures.
                let scan_end = anchor
                    .saturating_add(VD_START)
                    .saturating_add(FALLBACK_SCAN_WINDOW)
                    .min(dev_sectors);
                let mut cur = anchor;
                while cur < scan_end {
                    let count = CHUNK_SECTORS.min(scan_end - cur);
                    let bytes = (count as usize).saturating_mul(SECTOR as usize);
                    if let Some(off) = cur.checked_mul(SECTOR) {
                        if let Some(buf) = read_vec(dev, off, bytes, bytes) {
                            for i in 0..count as usize {
                                let sec = slice(&buf, i * SECTOR as usize, 7);
                                if sec == b"\x01CD001\x01" {
                                    let pvd_sec = cur + i as u64;
                                    if let Some(sess_start) = pvd_sec.checked_sub(VD_START) {
                                        if sess_start > prev_start
                                            && !probe_lbas.contains(&sess_start)
                                        {
                                            probe_lbas.push(sess_start);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    cur = cur.saturating_add(count);
                }

                for cand in probe_lbas {
                    if found.len() >= MAX_SESSIONS {
                        break;
                    }
                    if cand <= prev_start
                        || found.contains_key(&cand)
                        || cand.saturating_add(VD_START) >= dev_sectors
                    {
                        continue;
                    }
                    if let Some(vol) = Self::open_at(dev, cand) {
                        // A genuine subsequent ISO session places its root directory at or
                        // after the session start LBA (avoiding false positives from an
                        // embedded `.iso` file stored inside an earlier session).
                        if u64::from(vol.pvd.root.extent) >= cand && vol.pvd.volume_space > 0 {
                            found.insert(cand, vol);
                            added_any = true;
                        }
                    }
                }
            }
            if !added_any {
                break;
            }
        }

        found.into_values().collect()
    }
}

/// Rock Ridge attributes of one record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RockRidge {
    /// Alternate name (`NM`).
    pub name: Option<Vec<u8>>,
    /// POSIX mode (`PX`).
    pub mode: Option<u32>,
    /// Link count.
    pub nlink: Option<u32>,
    /// Owner.
    pub uid: Option<u32>,
    /// Group.
    pub gid: Option<u32>,
    /// Symlink target (`SL`).
    pub symlink: Option<Vec<u8>>,
    /// Creation time.
    pub created: Option<i64>,
    /// Modification time.
    pub modified: Option<i64>,
    /// Access time.
    pub accessed: Option<i64>,
    /// Child link (`CL`): the relocated directory's extent.
    pub child_link: Option<u32>,
    /// Relocated directory (`RE`): hidden at this position.
    pub relocated: bool,
}

/// Parses the SUSP entries of `su` (after `skip` bytes), following `CE` continuation
/// areas on `dev`.
pub fn rock_ridge(dev: &dyn BlockDevice, bs: u64, su: &[u8], skip: u8) -> RockRidge {
    let mut rr = RockRidge::default();
    let mut area = slice(su, usize::from(skip), su.len()).to_vec();
    let mut name: Vec<u8> = Vec::new();
    let mut have_name = false;
    let mut link: Vec<u8> = Vec::new();
    let mut link_component: Vec<u8> = Vec::new();
    let mut have_link = false;
    let mut ce_count = 0usize;
    loop {
        let mut next: Option<(u64, usize)> = None;
        let mut off = 0usize;
        while off + 4 <= area.len() {
            let sig = slice(&area, off, 2);
            let len = usize::from(u8_at(&area, off + 2));
            if len < 4 || off + len > area.len() {
                break;
            }
            let e = slice(&area, off, len);
            match sig {
                b"ST" => break,
                b"CE" => {
                    let blk = u64::from(le32(e, 4));
                    let o = u64::from(le32(e, 12));
                    let l = le32(e, 20) as usize;
                    next = Some((blk * bs + o, l.min(SECTOR as usize)));
                }
                b"NM" => {
                    let f = u8_at(e, 4);
                    if f & 0x06 == 0 {
                        name.extend_from_slice(slice(e, 5, len - 5));
                        have_name = true;
                    }
                }
                b"PX" => {
                    rr.mode = Some(le32(e, 4));
                    rr.nlink = Some(le32(e, 12));
                    rr.uid = Some(le32(e, 20));
                    rr.gid = Some(le32(e, 28));
                }
                b"SL" => {
                    have_link = true;
                    let mut p = 5usize;
                    while p + 2 <= len {
                        let cf = u8_at(e, p);
                        let cl = usize::from(u8_at(e, p + 1));
                        let content = slice(e, p + 2, cl);
                        if cf & 0x08 != 0 {
                            link.clear();
                            link.push(b'/');
                        } else {
                            if cf & 0x02 != 0 {
                                link_component.extend_from_slice(b".");
                            } else if cf & 0x04 != 0 {
                                link_component.extend_from_slice(b"..");
                            } else {
                                link_component.extend_from_slice(content);
                            }
                            if cf & 0x01 == 0 {
                                if !link.is_empty() && link.last() != Some(&b'/') {
                                    link.push(b'/');
                                }
                                link.append(&mut link_component);
                            }
                        }
                        p += 2 + cl;
                    }
                }
                b"TF" => {
                    let f = u8_at(e, 4);
                    let long = f & 0x80 != 0;
                    let step = if long { 17 } else { 7 };
                    let mut p = 5usize;
                    let mut stamp = |bit: u8| -> Option<i64> {
                        if f & bit == 0 {
                            return None;
                        }
                        let t = slice(e, p, step);
                        p += step;
                        if long {
                            dec_time(t)
                        } else {
                            record_time(t)
                        }
                    };
                    rr.created = stamp(0x01);
                    rr.modified = stamp(0x02);
                    rr.accessed = stamp(0x04);
                }
                b"CL" => rr.child_link = Some(le32(e, 4)),
                b"RE" => rr.relocated = true,
                _ => {}
            }
            off += len;
        }
        match next {
            Some((at, len)) if ce_count < MAX_CE => {
                ce_count += 1;
                match read_vec(dev, at, len, SECTOR as usize) {
                    Some(b) => area = b,
                    None => break,
                }
            }
            _ => break,
        }
    }
    if have_name {
        rr.name = Some(name);
    }
    if have_link {
        rr.symlink = Some(link);
    }
    rr
}

/// Display name of a record: Joliet UCS-2 or ISO d-characters, without the `;1`
/// version suffix or a trailing `.`.
pub fn record_name(ident: &[u8], joliet: bool) -> String {
    let mut s = if joliet {
        utf16be(ident)
    } else {
        String::from_utf8_lossy(ident).into_owned()
    };
    if let Some(i) = s.rfind(';') {
        if s.get(i + 1..)
            .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        {
            s.truncate(i);
        }
    }
    if s.ends_with('.') && s.len() > 1 {
        s.pop();
    }
    s
}

/// Reads every record of the directory extent `[extent, extent + size)`.
pub fn read_dir(
    dev: &dyn BlockDevice,
    bs: u64,
    extent: u32,
    size: u32,
    max: u64,
) -> Vec<DirRecord> {
    let len = u64::from(size).min(max);
    let base = u64::from(extent) * bs;
    let Some(data) = read_vec(dev, base, usize::try_from(len).unwrap_or(0), max as usize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let rl = usize::from(u8_at(&data, off));
        if rl == 0 {
            // Records never span sectors: continue at the next one.
            off = (off / SECTOR as usize + 1) * SECTOR as usize;
            continue;
        }
        let sector_end = (off / SECTOR as usize + 1) * SECTOR as usize;
        match DirRecord::parse(
            slice(&data, off, rl.min(sector_end - off)),
            base + off as u64,
        ) {
            Some(r) => out.push(r),
            None => {
                off = sector_end;
                continue;
            }
        }
        off += rl;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_times() {
        assert_eq!(record_name(b"README.TXT;1", false), "README.TXT");
        assert_eq!(record_name(b"NOEXT.;1", false), "NOEXT");
        assert_eq!(
            record_name(&[0, b'a', 0x65, 0xE5, 0, b';', 0, b'1'], true),
            "a日"
        );
        assert_eq!(
            record_time(&[124, 1, 2, 3, 4, 5, 4]),
            Some(1_704_164_645_000 - 3_600_000)
        );
        assert_eq!(dec_time(b"2024010203040512\x00"), Some(1_704_164_645_120));
        assert_eq!(dec_time(&[b'0'; 17]), None);
    }
}
