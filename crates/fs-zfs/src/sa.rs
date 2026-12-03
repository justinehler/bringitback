//! ZPL file attributes: System Attributes (`DMU_OT_SA` bonus buffers described by the
//! SA registry and layouts) and the legacy `znode_phys_t` bonus.

use std::collections::HashMap;

use bib_fs::BibFsError;

use crate::bytes::{put, Endian};
use crate::dnode::{ot, Dnode};
use crate::pool::Pool;
use crate::zap;

/// `SA_MAGIC`.
pub const SA_MAGIC: u32 = 0x2F_505A;
/// Size of the legacy `znode_phys_t`.
pub const ZNODE_PHYS_SIZE: usize = 264;

/// Default ZPL attribute table (`zfs_attr_table`): name and fixed length (0 = variable).
pub const ZPL_ATTRS: &[(&str, u16)] = &[
    ("ZPL_ATIME", 16),
    ("ZPL_MTIME", 16),
    ("ZPL_CTIME", 16),
    ("ZPL_CRTIME", 16),
    ("ZPL_GEN", 8),
    ("ZPL_MODE", 8),
    ("ZPL_SIZE", 8),
    ("ZPL_PARENT", 8),
    ("ZPL_LINKS", 8),
    ("ZPL_XATTR", 8),
    ("ZPL_RDEV", 8),
    ("ZPL_FLAGS", 8),
    ("ZPL_UID", 8),
    ("ZPL_GID", 8),
    ("ZPL_PAD", 32),
    ("ZPL_ZNODE_ACL", 88),
    ("ZPL_DACL_COUNT", 8),
    ("ZPL_SYMLINK", 0),
    ("ZPL_SCANSTAMP", 32),
    ("ZPL_DACL_ACES", 0),
    ("ZPL_DXATTR", 0),
    ("ZPL_PROJID", 8),
];

/// Registered attributes and layouts of one object set.
#[derive(Debug, Clone, Default)]
pub struct SaTable {
    /// attribute number → (name, fixed length or 0).
    pub attrs: HashMap<u16, (String, u16)>,
    /// layout number → attribute numbers.
    pub layouts: HashMap<u64, Vec<u16>>,
}

impl SaTable {
    /// The default ZPL attribute numbering, with no layouts.
    pub fn defaults() -> Self {
        let attrs = ZPL_ATTRS
            .iter()
            .enumerate()
            .map(|(i, (n, l))| (i as u16, (n.to_string(), *l)))
            .collect();
        Self {
            attrs,
            layouts: HashMap::new(),
        }
    }

    /// Loads the registry and layouts of the SA master node `sa_obj`.
    pub fn load(pool: &Pool, meta: &Dnode, sa_obj: u64) -> Result<Self, BibFsError> {
        let mut t = Self::defaults();
        let master = pool
            .dnode(meta, sa_obj)?
            .ok_or_else(|| BibFsError::Corrupt("SA master node missing".into()))?;
        let mz = zap::read(pool, &master)?;
        if let Some(reg) = mz.get("REGISTRY") {
            if let Some(dn) = pool.dnode(meta, reg)? {
                for e in zap::read(pool, &dn)?.entries {
                    let Some(v) = e.value() else { continue };
                    let num = (v & 0xFFFF) as u16;
                    let len = ((v >> 24) & 0xFFFF) as u16;
                    t.attrs.insert(num, (e.name_str(), len));
                }
            }
        }
        if let Some(lay) = mz.get("LAYOUTS") {
            if let Some(dn) = pool.dnode(meta, lay)? {
                for e in zap::read(pool, &dn)?.entries {
                    let Ok(num) = e.name_str().parse::<u64>() else {
                        continue;
                    };
                    t.layouts
                        .insert(num, e.values.iter().map(|&v| v as u16).collect());
                }
            }
        }
        Ok(t)
    }

    /// Attribute number of `name`.
    pub fn num(&self, name: &str) -> Option<u16> {
        self.attrs
            .iter()
            .find(|(_, (n, _))| n == name)
            .map(|(k, _)| *k)
    }
}

/// A `(seconds, nanoseconds)` timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ts {
    /// Seconds since the Unix epoch.
    pub sec: u64,
    /// Nanoseconds.
    pub nsec: u64,
}

impl Ts {
    /// Milliseconds since the Unix epoch (`None` when unset or out of range).
    pub fn to_ms(self) -> Option<i64> {
        if self.sec == 0 && self.nsec == 0 {
            return None;
        }
        let secs = i64::try_from(self.sec).ok()?;
        bib_fs::time::from_unix_secs_nanos(secs, (self.nsec % 1_000_000_000) as u32)
    }
}

/// File attributes common to both bonus formats.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Znode {
    /// Access time.
    pub atime: Ts,
    /// Modification time.
    pub mtime: Ts,
    /// Change time.
    pub ctime: Ts,
    /// Creation time.
    pub crtime: Ts,
    /// Generation (txg the object was created in).
    pub gen: u64,
    /// POSIX mode.
    pub mode: u64,
    /// Size in bytes.
    pub size: u64,
    /// Parent directory object.
    pub parent: u64,
    /// Link count.
    pub links: u64,
    /// Extended attribute directory object.
    pub xattr: u64,
    /// Device number.
    pub rdev: u64,
    /// ZFS flags.
    pub flags: u64,
    /// Owner.
    pub uid: u64,
    /// Group.
    pub gid: u64,
    /// Project id.
    pub projid: u64,
    /// Symlink target stored in the bonus / SA.
    pub symlink: Option<Vec<u8>>,
    /// `true` for SA, `false` for legacy znodes.
    pub sa: bool,
}

/// `S_IFMT`.
pub const S_IFMT: u64 = 0o170_000;
/// `S_IFDIR`.
pub const S_IFDIR: u64 = 0o040_000;
/// `S_IFREG`.
pub const S_IFREG: u64 = 0o100_000;
/// `S_IFLNK`.
pub const S_IFLNK: u64 = 0o120_000;
/// `ZFS_XATTR` object flag: an extended-attribute directory or file.
pub const ZFS_XATTR: u64 = 0x1;

impl Znode {
    /// A directory.
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// A regular file.
    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    /// A symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    /// An extended-attribute directory or attribute file (`ZFS_XATTR` flag).
    pub fn is_xattr(&self) -> bool {
        self.flags & ZFS_XATTR != 0
    }
}

fn ts(b: &[u8], off: usize, e: Endian) -> Ts {
    Ts {
        sec: e.u64(b, off),
        nsec: e.u64(b, off + 8),
    }
}

/// Parses the bonus buffer of a ZPL object (SA or legacy znode).
pub fn parse_bonus(dn: &Dnode, table: &SaTable) -> Option<Znode> {
    match dn.bonustype {
        ot::SA => parse_sa(&dn.bonus, dn.endian, table),
        ot::ZNODE => parse_znode(&dn.bonus, dn.endian),
        _ => None,
    }
}

/// Parses a legacy `znode_phys_t` bonus.
pub fn parse_znode(b: &[u8], e: Endian) -> Option<Znode> {
    if b.len() < ZNODE_PHYS_SIZE {
        return None;
    }
    let mut z = Znode {
        atime: ts(b, 0, e),
        mtime: ts(b, 16, e),
        ctime: ts(b, 32, e),
        crtime: ts(b, 48, e),
        gen: e.u64(b, 64),
        mode: e.u64(b, 72),
        size: e.u64(b, 80),
        parent: e.u64(b, 88),
        links: e.u64(b, 96),
        xattr: e.u64(b, 104),
        rdev: e.u64(b, 112),
        flags: e.u64(b, 120),
        uid: e.u64(b, 128),
        gid: e.u64(b, 136),
        ..Znode::default()
    };
    if z.is_symlink() {
        let n = usize::try_from(z.size).ok()?;
        z.symlink = b
            .get(ZNODE_PHYS_SIZE..ZNODE_PHYS_SIZE.checked_add(n)?)
            .map(<[u8]>::to_vec);
    }
    Some(z)
}

/// Parses an SA bonus buffer.
pub fn parse_sa(b: &[u8], e: Endian, table: &SaTable) -> Option<Znode> {
    let magic = e.u32(b, 0);
    let e = if magic == SA_MAGIC {
        e
    } else if magic == SA_MAGIC.swap_bytes() {
        e.swapped()
    } else {
        return None;
    };
    let info = e.u16(b, 4);
    let layout = u64::from(info & 0x3FF);
    let hdr = usize::from((info >> 10) & 0x3F) * 8;
    if hdr < 8 {
        return None;
    }
    let attrs = table.layouts.get(&layout)?;
    let mut z = Znode {
        sa: true,
        ..Znode::default()
    };
    let mut off = hdr;
    let mut var = 0usize;
    for &a in attrs {
        let (name, fixed) = table.attrs.get(&a)?;
        let len = if *fixed != 0 {
            usize::from(*fixed)
        } else {
            let l = usize::from(e.u16(b, 6 + var * 2));
            var += 1;
            l
        };
        let data = b.get(off..off.checked_add(len)?);
        let u = || e.u64(b, off);
        match name.as_str() {
            "ZPL_ATIME" => z.atime = ts(b, off, e),
            "ZPL_MTIME" => z.mtime = ts(b, off, e),
            "ZPL_CTIME" => z.ctime = ts(b, off, e),
            "ZPL_CRTIME" => z.crtime = ts(b, off, e),
            "ZPL_GEN" => z.gen = u(),
            "ZPL_MODE" => z.mode = u(),
            "ZPL_SIZE" => z.size = u(),
            "ZPL_PARENT" => z.parent = u(),
            "ZPL_LINKS" => z.links = u(),
            "ZPL_XATTR" => z.xattr = u(),
            "ZPL_RDEV" => z.rdev = u(),
            "ZPL_FLAGS" => z.flags = u(),
            "ZPL_UID" => z.uid = u(),
            "ZPL_GID" => z.gid = u(),
            "ZPL_PROJID" => z.projid = u(),
            "ZPL_SYMLINK" => z.symlink = data.map(<[u8]>::to_vec),
            _ => {}
        }
        off = off.checked_add(len.div_ceil(8) * 8)?;
    }
    Some(z)
}

/// Encoders used by test image generators.
pub mod encode {
    use super::*;

    /// The ZPL "full" layout used by `zfs_sa_upgrade` for regular files and dirs:
    /// MODE SIZE GEN UID GID PARENT FLAGS ATIME MTIME CTIME CRTIME LINKS (+ SYMLINK).
    pub fn layout(symlink: bool) -> Vec<u16> {
        let mut v = vec![5, 6, 4, 12, 13, 7, 11, 0, 1, 2, 3, 8];
        if symlink {
            v.push(17);
        }
        v
    }

    /// An SA bonus for layout number `layout_num` (whose attributes are [`layout`]).
    pub fn sa_bonus(z: &Znode, layout_num: u16, e: Endian) -> Vec<u8> {
        let sym = z.symlink.clone();
        let attrs = layout(sym.is_some());
        let hdr = 8usize;
        let mut b = vec![0u8; hdr];
        put(&mut b, 0, &e.put_u32(SA_MAGIC));
        put(&mut b, 4, &e.put_u16(layout_num | ((hdr / 8) as u16) << 10));
        if let Some(s) = &sym {
            put(&mut b, 6, &e.put_u16(s.len() as u16));
        }
        for a in attrs {
            let mut add = |bytes: &[u8]| {
                b.extend_from_slice(bytes);
                b.resize(b.len().div_ceil(8) * 8, 0);
            };
            let t = |t: Ts| [e.put_u64(t.sec), e.put_u64(t.nsec)].concat();
            match a {
                0 => add(&t(z.atime)),
                1 => add(&t(z.mtime)),
                2 => add(&t(z.ctime)),
                3 => add(&t(z.crtime)),
                4 => add(&e.put_u64(z.gen)),
                5 => add(&e.put_u64(z.mode)),
                6 => add(&e.put_u64(z.size)),
                7 => add(&e.put_u64(z.parent)),
                8 => add(&e.put_u64(z.links)),
                11 => add(&e.put_u64(z.flags)),
                12 => add(&e.put_u64(z.uid)),
                13 => add(&e.put_u64(z.gid)),
                17 => add(sym.as_deref().unwrap_or_default()),
                _ => {}
            }
        }
        b
    }

    /// A legacy `znode_phys_t` bonus (with an inline symlink target).
    pub fn znode_bonus(z: &Znode, e: Endian) -> Vec<u8> {
        let mut b = vec![0u8; ZNODE_PHYS_SIZE];
        let t = |b: &mut Vec<u8>, off: usize, t: Ts| {
            put(b, off, &e.put_u64(t.sec));
            put(b, off + 8, &e.put_u64(t.nsec));
        };
        t(&mut b, 0, z.atime);
        t(&mut b, 16, z.mtime);
        t(&mut b, 32, z.ctime);
        t(&mut b, 48, z.crtime);
        for (off, v) in [
            (64, z.gen),
            (72, z.mode),
            (80, z.size),
            (88, z.parent),
            (96, z.links),
            (104, z.xattr),
            (112, z.rdev),
            (120, z.flags),
            (128, z.uid),
            (136, z.gid),
        ] {
            put(&mut b, off, &e.put_u64(v));
        }
        if let Some(s) = &z.symlink {
            b.extend_from_slice(s);
        }
        b
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sa_and_znode_roundtrip() {
        let z = Znode {
            atime: Ts { sec: 1, nsec: 2 },
            mtime: Ts {
                sec: 1_700_000_000,
                nsec: 250_000_000,
            },
            ctime: Ts { sec: 5, nsec: 6 },
            crtime: Ts { sec: 7, nsec: 8 },
            gen: 5,
            mode: S_IFLNK | 0o777,
            size: 11,
            parent: 34,
            links: 1,
            uid: 1000,
            gid: 1000,
            symlink: Some(b"target/file".to_vec()),
            sa: true,
            ..Znode::default()
        };
        let mut table = SaTable::defaults();
        table.layouts.insert(3, encode::layout(true));
        for e in [Endian::Little, Endian::Big] {
            let b = encode::sa_bonus(&z, 3, e);
            assert_eq!(parse_sa(&b, e, &table).unwrap(), z);
            // Reader with the wrong byte order still detects the swap via SA_MAGIC.
            assert_eq!(parse_sa(&b, e.swapped(), &table).unwrap(), z);
            let mut legacy = z.clone();
            legacy.sa = false;
            let lb = encode::znode_bonus(&legacy, e);
            assert_eq!(parse_znode(&lb, e).unwrap(), legacy);
        }
        assert_eq!(z.mtime.to_ms(), Some(1_700_000_000_250));
        assert!(z.is_symlink());
    }
}
