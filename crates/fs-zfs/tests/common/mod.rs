//! Deterministic generator of synthetic single-vdev ZFS pool images for tests.
//!
//! The image is a 16.5 MiB vdev (`ashift` 9, three 4 MiB metaslabs) with all four
//! labels, an XDR pool configuration and an uberblock ring holding txgs 3–7. Every txg
//! rewrites all metadata (MOS, DSL, every object set) copy-on-write at fresh addresses,
//! with two ditto copies of each metadata block; file data blocks are written once and
//! shared between txgs, exactly like ZFS. Nothing is ever overwritten, so older trees
//! stay on disk; the final space maps mark only what txg 7 and the snapshot reference.
//!
//! Timeline of pool `tank` (datasets `tank` (SA attributes), `tank/home` (legacy
//! znodes), `tank/scratch` (destroyed in txg 6), optionally `tank/secret` (encrypted)):
//!
//! | txg | change |
//! |-----|--------|
//! | 3 | pool created: `/docs/readme.txt`, `/notes.md`, `/ancient.txt`, `home:/user/profile.txt` |
//! | 4 | `/ancient.txt` deleted; added photos (gzip), FatZAP `/big`, 3-level `/docs/report.txt`, sparse, zstd, gang, embedded, symlink; `tank/scratch`; snapshot `tank@snap1` |
//! | 5 | `/docs/old/nested.bin`, `/docs/temp.txt`, `/unlinked.tmp` (only in the unlinked set) |
//! | 6 | `/docs/old/`, `/docs/report.txt`, `/photos/beach.jpg`, `home:/user/profile.txt` deleted; `tank/scratch` destroyed; `/docs/new.txt` reuses report's object number |
//! | 7 | `/final.txt` added |
//!
//! With `encrypted_dataset`, `tank/secret` (aes-256-gcm, `keyformat=passphrase`,
//! [`SECRET_PASSPHRASE`]) and `tank/vault` (aes-128-ccm, `keyformat=raw`,
//! [`VAULT_KEY_HEX`]) are written exactly like ZFS native encryption: encrypted
//! object types are AES-sealed under HKDF-SHA512 block keys (dnode blocks with only
//! their SA bonus buffers encrypted, the rest authenticated), every block pointer
//! carries the crypt bit, salt, IV and MAC, and the DSL crypto key objects hold the
//! wrapped master keys.
//!
//! The txg-3 uberblock is then cleared from every ring (as if the ring had rotated), so
//! `/ancient.txt` survives only as a stale dnode block in free space.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod codecs;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use fs_zfs::blkptr::{BlkPtr, BpSpec, Dva, VDEV_LABEL_START};
use fs_zfs::bytes::{put, Endian};
use fs_zfs::checksum::{self, kind as ck};
use fs_zfs::compress::kind as cz;
use fs_zfs::crypt::{self, KeyObject, MasterKey};
use fs_zfs::dnode::{ost, ot, Dnode, ObjsetPhys};
use fs_zfs::label::{self, Uberblock, LABEL_SIZE, UB_RING_OFFSET};
use fs_zfs::nvlist::{NvList, NvValue};
use fs_zfs::sa::{self, Ts, Znode};
use fs_zfs::spacemap::{encode_one_word, SmType};
use fs_zfs::zap;

pub const MIB: u64 = 1 << 20;
pub const ASIZE: u64 = 12 * MIB;
pub const IMAGE_LEN: u64 = VDEV_LABEL_START + ASIZE + 2 * LABEL_SIZE;
pub const MS_SHIFT: u64 = 22;
pub const ASHIFT: u64 = 9;
pub const META_BS: usize = 16384;
pub const BASE_TIME: u64 = 1_700_000_000;
pub const POOL_GUID: u64 = 0x1234_5678_9ABC_DEF0;
pub const VDEV_GUID: u64 = 0x0FED_CBA9_8765_4321;
pub const FINAL_TXG: u64 = 7;
pub const FIRST_TXG: u64 = 3;
const FINAL_RESERVE: u64 = 3 * MIB;

/// MOS object numbers.
pub mod mos {
    pub const OBJDIR: u64 = 1;
    pub const CONFIG: u64 = 2;
    pub const FFR: u64 = 3;
    pub const FFW: u64 = 4;
    pub const FDESC: u64 = 5;
    pub const ROOT_DIR: u64 = 6;
    pub const ROOT_CHILDREN: u64 = 7;
    pub const TANK_HEAD: u64 = 8;
    pub const TANK_SNAPS: u64 = 9;
    pub const HOME_DIR: u64 = 10;
    pub const HOME_HEAD: u64 = 11;
    pub const HOME_CHILDREN: u64 = 12;
    pub const SNAP1: u64 = 13;
    pub const HOME_SNAPS: u64 = 14;
    pub const MS_ARRAY: u64 = 15;
    pub const SM0: u64 = 16;
    pub const MOS_DIR: u64 = 19;
    pub const SECRET_DIR: u64 = 20;
    pub const SECRET_HEAD: u64 = 21;
    pub const SECRET_KEY: u64 = 22;
    pub const SCRATCH_DIR: u64 = 23;
    pub const SCRATCH_HEAD: u64 = 24;
    pub const SCRATCH_CHILDREN: u64 = 25;
    pub const SCRATCH_SNAPS: u64 = 26;
    pub const SECRET_CHILDREN: u64 = 27;
    pub const SECRET_SNAPS: u64 = 28;
    pub const VAULT_DIR: u64 = 29;
    pub const VAULT_HEAD: u64 = 30;
    pub const VAULT_KEY: u64 = 31;
    pub const VAULT_CHILDREN: u64 = 32;
    pub const VAULT_SNAPS: u64 = 33;
}

/// Passphrase of `tank/secret`.
pub const SECRET_PASSPHRASE: &str = "correct horse battery staple";
/// `pbkdf2salt` / `pbkdf2iters` of `tank/secret`.
pub const SECRET_PBKDF2_SALT: u64 = 0x0123_4567_89AB_CDEF;
pub const SECRET_PBKDF2_ITERS: u64 = 1000;
/// Raw wrapping key of `tank/vault` (`keyformat=raw`), in hex.
pub const VAULT_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

pub const ROOT_OBJ: u64 = 34;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comp {
    Off,
    Lz4,
    Lzjb,
    Gzip,
    Zstd,
    Zle,
}

#[derive(Debug, Clone)]
pub struct FileSpec {
    pub data: Vec<u8>,
    pub bs: usize,
    pub comp: Comp,
    /// Block indexes stored as holes (must be all-zero in `data`).
    pub holes: Vec<usize>,
    pub embedded: bool,
    pub gang: bool,
}

impl FileSpec {
    pub fn new(data: Vec<u8>, bs: usize, comp: Comp) -> Self {
        Self {
            data,
            bs,
            comp,
            holes: Vec::new(),
            embedded: false,
            gang: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Kind {
    Dir,
    File(FileSpec),
    Symlink(String),
}

#[derive(Debug, Clone)]
pub struct Obj {
    pub gen: u64,
    pub parent: u64,
    pub name: String,
    pub kind: Kind,
}

/// The namespace of one ZPL dataset.
#[derive(Debug, Clone)]
pub struct Fs {
    pub objs: BTreeMap<u64, Obj>,
    pub unlinked: Vec<u64>,
    pub legacy: bool,
    pub next_obj: u64,
}

impl Fs {
    pub fn new(legacy: bool, gen: u64) -> Self {
        let mut objs = BTreeMap::new();
        objs.insert(
            ROOT_OBJ,
            Obj {
                gen,
                parent: ROOT_OBJ,
                name: String::new(),
                kind: Kind::Dir,
            },
        );
        Self {
            objs,
            unlinked: Vec::new(),
            legacy,
            next_obj: ROOT_OBJ + 1,
        }
    }

    pub fn lookup(&self, path: &str) -> Option<u64> {
        let mut cur = ROOT_OBJ;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            cur = *self
                .objs
                .iter()
                .find(|(o, ob)| {
                    ob.parent == cur
                        && ob.name == comp
                        && **o != ROOT_OBJ
                        && !self.unlinked.contains(o)
                })?
                .0;
        }
        Some(cur)
    }

    fn split(path: &str) -> (String, String) {
        let p = path.trim_start_matches('/');
        match p.rfind('/') {
            Some(i) => (p[..i].to_string(), p[i + 1..].to_string()),
            None => (String::new(), p.to_string()),
        }
    }

    pub fn add(&mut self, path: &str, kind: Kind, gen: u64) -> u64 {
        let obj = self.next_obj;
        self.next_obj += 1;
        self.add_at(obj, path, kind, gen);
        obj
    }

    pub fn add_at(&mut self, obj: u64, path: &str, kind: Kind, gen: u64) {
        let (dir, name) = Self::split(path);
        let parent = self
            .lookup(&dir)
            .unwrap_or_else(|| panic!("no parent for {path}"));
        self.objs.insert(
            obj,
            Obj {
                gen,
                parent,
                name,
                kind,
            },
        );
    }

    pub fn mkdir(&mut self, path: &str, gen: u64) -> u64 {
        self.add(path, Kind::Dir, gen)
    }

    /// Removes `path` and everything below it.
    pub fn remove(&mut self, path: &str) {
        let obj = self.lookup(path).unwrap_or_else(|| panic!("no {path}"));
        let mut stack = vec![obj];
        while let Some(o) = stack.pop() {
            let kids: Vec<u64> = self
                .objs
                .iter()
                .filter(|(k, v)| v.parent == o && **k != ROOT_OBJ)
                .map(|(k, _)| *k)
                .collect();
            stack.extend(kids);
            self.objs.remove(&o);
        }
    }

    pub fn rename(&mut self, from: &str, to: &str) {
        let obj = self.lookup(from).unwrap();
        let (dir, name) = Self::split(to);
        let parent = self.lookup(&dir).unwrap();
        let o = self.objs.get_mut(&obj).unwrap();
        o.parent = parent;
        o.name = name;
    }

    pub fn children(&self, dir: u64) -> Vec<(u64, &Obj)> {
        self.objs
            .iter()
            .filter(|(k, v)| v.parent == dir && **k != ROOT_OBJ && !self.unlinked.contains(k))
            .map(|(k, v)| (*k, v))
            .collect()
    }
}

/// Deterministic pseudo-random bytes.
pub fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Compressible text.
pub fn text(seed: u64, n: usize) -> Vec<u8> {
    let words = [
        "zfs",
        "pool",
        "txg",
        "uberblock",
        "dnode",
        "recover",
        "bring",
        "it",
        "back",
        "snapshot",
        "block",
        "copy",
    ];
    let mut out = Vec::with_capacity(n + 16);
    let mut x = seed | 1;
    while out.len() < n {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.extend_from_slice(words[(x >> 33) as usize % words.len()].as_bytes());
        out.push(if (x >> 20).is_multiple_of(9) {
            b'\n'
        } else {
            b' '
        });
    }
    out.truncate(n);
    out
}

/// Ownership of an allocation (for the final space maps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tag {
    /// Metadata written in a txg for an object set (`dir`, `txg`), or the MOS (`dir` 0).
    Meta(u64, u64),
    /// Data of file (`dir`, `obj`, `gen`).
    Data(u64, u64, u64),
}

pub struct Writer {
    pub img: Vec<u8>,
    pub next: u64,
    pub e: Endian,
    pub txg: u64,
    pub tag: Tag,
    pub allocs: Vec<(u64, u64, Tag)>,
    pub fuzzable: bool,
    pub no_checksums: bool,
    /// Master key of the encrypted dataset being written: encrypted object types are
    /// sealed, every block pointer is marked `BP_USES_CRYPT`.
    pub crypt: Option<Arc<MasterKey>>,
    iv_counter: u64,
    data_cache: HashMap<(u64, u64, u64), Vec<BlkPtr>>,
}

fn round512(n: usize) -> usize {
    n.div_ceil(512).max(1) * 512
}

impl Writer {
    pub fn new(e: Endian) -> Self {
        Self {
            img: vec![0; IMAGE_LEN as usize],
            next: 0,
            e,
            txg: 0,
            tag: Tag::Meta(0, 0),
            allocs: Vec::new(),
            fuzzable: false,
            no_checksums: false,
            crypt: None,
            iv_counter: 0,
            data_cache: HashMap::new(),
        }
    }

    fn alloc(&mut self, size: u64) -> u64 {
        let off = self.next;
        self.next += size;
        assert!(self.next <= ASIZE, "image full");
        self.allocs.push((off, size, self.tag));
        off
    }

    fn write_phys(&mut self, dva_off: u64, data: &[u8]) {
        let p = (VDEV_LABEL_START + dva_off) as usize;
        self.img[p..p + data.len()].copy_from_slice(data);
    }

    pub fn compress(comp: Comp, logical: &[u8]) -> (u8, Vec<u8>) {
        let c = match comp {
            Comp::Off => None,
            Comp::Lz4 => Some((cz::LZ4, codecs::lz4_zfs_compress(logical))),
            Comp::Lzjb => codecs::lzjb_compress(logical).map(|v| (cz::LZJB, v)),
            Comp::Gzip => Some((
                cz::GZIP_1 + 5,
                miniz_oxide::deflate::compress_to_vec_zlib(logical, 6),
            )),
            Comp::Zstd => {
                let f = ruzstd::encoding::compress_to_vec(
                    logical,
                    ruzstd::encoding::CompressionLevel::Fastest,
                );
                Some((cz::ZSTD, codecs::zstd_zfs_frame(&f, 3)))
            }
            Comp::Zle => Some((cz::ZLE, codecs::zle_compress(logical, 64))),
        };
        match c {
            Some((k, v)) if v.len() <= logical.len() - logical.len() / 8 => (k, v),
            _ => (cz::OFF, logical.to_vec()),
        }
    }

    /// Writes one block; returns its block pointer.
    pub fn block(
        &mut self,
        logical: &[u8],
        typ: u8,
        level: u8,
        comp: Comp,
        cksum: u8,
        copies: usize,
    ) -> BlkPtr {
        assert!(logical.len().is_multiple_of(512) && !logical.is_empty());
        let (comp, cksum) = if self.fuzzable && (typ != ot::PLAIN_FILE_CONTENTS || level > 0) {
            (Comp::Off, ck::OFF)
        } else if self.no_checksums {
            (comp, ck::OFF)
        } else {
            (comp, cksum)
        };
        let key = self.crypt.clone();
        // Dnode blocks of encrypted datasets are never compressed.
        let comp = if key.is_some() && typ == ot::DNODE {
            Comp::Off
        } else {
            comp
        };
        let (k, mut phys) = Self::compress(comp, logical);
        phys.resize(round512(phys.len()), 0);
        let psize = phys.len() as u64;
        let mut sealed = None;
        // Indirect blocks carry the hash of their children's MACs, other unencrypted
        // types an HMAC of their physical bytes (object sets carry theirs inside).
        let auth_mac = key.as_ref().and_then(|key| {
            if level > 0 {
                Some(crypt::indirect_mac(logical, self.e, crypt::KEY_VERSION))
            } else if !crypt::ot_is_encrypted(typ) && typ != ot::OBJSET {
                Some(key.block_mac(&phys))
            } else {
                None
            }
        });
        if let Some(key) = key
            .as_ref()
            .filter(|_| level == 0 && crypt::ot_is_encrypted(typ))
        {
            self.iv_counter += 1;
            let salt = (0x5A17_0000_0000_0000 | key.dir_obj).to_le_bytes();
            let mut iv = [0u8; 12];
            iv[..8].copy_from_slice(&self.iv_counter.to_le_bytes());
            iv[8..].copy_from_slice(&(0xC0DE_0000 | self.txg as u32).to_le_bytes());
            let mac = key.encrypt_block(typ, salt, iv, &mut phys, self.e).unwrap();
            sealed = Some((salt, iv, mac));
        }
        // The third DVA of an encrypted block holds its salt and IV.
        let copies = if sealed.is_some() {
            copies.min(2)
        } else {
            copies
        };
        let mut dvas = [Dva::default(); 3];
        for d in dvas.iter_mut().take(copies) {
            let off = self.alloc(psize);
            self.write_phys(off, &phys);
            *d = Dva {
                vdev: 0,
                grid: 0,
                asize: psize,
                offset: off,
                gang: false,
            };
        }
        let mut bp = BpSpec {
            dvas,
            lsize: logical.len() as u64,
            psize,
            compress: k,
            checksum: cksum,
            typ,
            level,
            endian: self.e,
            birth: self.txg,
            fill: 1,
            cksum: checksum::compute(cksum, &phys, self.e).unwrap_or([0; 4]),
        }
        .build();
        if key.is_some() {
            self.seal_bp(&mut bp, cksum, typ, sealed, auth_mac);
        }
        bp
    }

    /// Stores the crypt bit, salt, IV and MAC of a block pointer in an encrypted
    /// dataset, folding its checksum the way `zio_checksum_handle_crypt` does.
    fn seal_bp(
        &self,
        bp: &mut BlkPtr,
        cksum: u8,
        typ: u8,
        sealed: Option<([u8; 8], [u8; 12], [u8; 16])>,
        auth_mac: Option<[u8; 16]>,
    ) {
        let e = self.e;
        let word = |b: &[u8]| {
            let a: [u8; 8] = b.try_into().unwrap();
            match e {
                Endian::Little => u64::from_le_bytes(a),
                Endian::Big => u64::from_be_bytes(a),
            }
        };
        bp.words[6] |= 1 << 61; // BP_USES_CRYPT
        if typ != ot::OBJSET {
            let folded = crypt::crypt_checksum(cksum, &bp.cksum());
            bp.words[12] = folded[0];
            bp.words[13] = folded[1];
            let mac = auth_mac.unwrap_or([0; 16]);
            bp.words[14] = word(&mac[..8]);
            bp.words[15] = word(&mac[8..]);
        }
        if let Some((salt, iv, mac)) = sealed {
            assert_eq!(bp.words[4], 0, "third DVA in use");
            bp.words[4] = word(&salt);
            bp.words[5] = word(&iv[..8]);
            let a: [u8; 4] = iv[8..].try_into().unwrap();
            let iv2 = match e {
                Endian::Little => u32::from_le_bytes(a),
                Endian::Big => u32::from_be_bytes(a),
            };
            bp.words[11] = (u64::from(iv2) << 32) | (bp.words[11] & 0xFFFF_FFFF);
            bp.words[14] = word(&mac[..8]);
            bp.words[15] = word(&mac[8..]);
        }
    }

    /// Writes `logical` (uncompressed) as a gang block of two children.
    pub fn gang_block(&mut self, logical: &[u8], typ: u8) -> BlkPtr {
        let half = logical.len() / 2;
        let mut kids = Vec::new();
        for part in [&logical[..half], &logical[half..]] {
            kids.push(self.block(part, typ, 0, Comp::Off, ck::FLETCHER_4, 1));
        }
        let hdr_off = self.alloc(512);
        let mut hdr = vec![0u8; 512];
        for (i, k) in kids.iter().enumerate() {
            put(&mut hdr, i * 128, &k.encode(self.e));
        }
        checksum::seal_embedded(&mut hdr, &[0, hdr_off, self.txg, 0], self.e);
        self.write_phys(hdr_off, &hdr);
        BpSpec {
            dvas: [
                Dva {
                    vdev: 0,
                    grid: 0,
                    asize: 512 + logical.len() as u64,
                    offset: hdr_off,
                    gang: true,
                },
                Dva::default(),
                Dva::default(),
            ],
            lsize: logical.len() as u64,
            psize: logical.len() as u64,
            compress: cz::OFF,
            checksum: ck::FLETCHER_4,
            typ,
            level: 0,
            endian: self.e,
            birth: self.txg,
            fill: 1,
            cksum: checksum::fletcher4(logical, self.e),
        }
        .build()
    }

    /// Writes an object's blocks and indirect tree; returns a dnode skeleton.
    pub fn object(
        &mut self,
        l0: Vec<BlkPtr>,
        typ: u8,
        bs: usize,
        nblkptr: u8,
        copies: usize,
    ) -> Dnode {
        let maxblkid = l0.iter().rposition(|b| !b.is_hole()).unwrap_or(0) as u64;
        let mut level_bps: Vec<BlkPtr> = l0;
        level_bps.truncate(maxblkid as usize + 1);
        let indblkshift = 14u8;
        let epb = 1usize << (indblkshift - 7);
        let mut nlevels = 1u8;
        while level_bps.len() > usize::from(nblkptr) {
            let mut up = Vec::new();
            for chunk in level_bps.chunks(epb) {
                if chunk.iter().all(BlkPtr::is_hole) {
                    up.push(BlkPtr::hole());
                    continue;
                }
                let mut buf = vec![0u8; 1 << indblkshift];
                for (i, bp) in chunk.iter().enumerate() {
                    put(&mut buf, i * 128, &bp.encode(self.e));
                }
                let fill: u64 = chunk.iter().map(BlkPtr::fill).sum();
                let mut bp = self.block(&buf, typ, nlevels, Comp::Lz4, ck::FLETCHER_4, copies);
                bp.words[11] = fill;
                up.push(bp);
            }
            level_bps = up;
            nlevels += 1;
        }
        level_bps.resize(usize::from(nblkptr), BlkPtr::hole());
        Dnode {
            typ,
            indblkshift,
            nlevels,
            nblkptr,
            bonustype: 0,
            checksum: ck::FLETCHER_4,
            compress: cz::LZ4,
            flags: 1,
            datablkszsec: (bs / 512) as u16,
            bonuslen: 0,
            extra_slots: 0,
            maxblkid,
            used: 0,
            blkptr: level_bps,
            bonus: Vec::new(),
            spill: None,
            endian: self.e,
        }
    }

    /// A metadata object holding `blocks` of `bs` bytes each.
    pub fn meta_object(&mut self, blocks: &[Vec<u8>], typ: u8, bs: usize) -> Dnode {
        let l0: Vec<BlkPtr> = blocks
            .iter()
            .map(|b| {
                let mut b = b.clone();
                b.resize(bs, 0);
                self.block(&b, typ, 0, Comp::Lz4, ck::FLETCHER_4, 2)
            })
            .collect();
        self.object(l0, typ, bs, 1, 2)
    }

    /// A ZAP object (MicroZAP when possible unless `fat`).
    pub fn zap(&mut self, typ: u8, entries: &[(Vec<u8>, u8, Vec<u64>)], fat: bool) -> Dnode {
        let micro_ok = !fat
            && entries.len() < 2000
            && entries
                .iter()
                .all(|(n, il, v)| n.len() <= 50 && *il == 8 && v.len() == 1);
        if micro_ok {
            let bs = (64 * (entries.len() + 1)).next_power_of_two().max(512);
            let ents: Vec<(String, u64)> = entries
                .iter()
                .map(|(n, _, v)| (String::from_utf8(n.clone()).unwrap(), v[0]))
                .collect();
            let refs: Vec<(&str, u64)> = ents.iter().map(|(n, v)| (n.as_str(), *v)).collect();
            let b = zap::encode::micro(&refs, bs, self.e);
            self.meta_object(&[b], typ, bs)
        } else {
            let blocks = zap::encode::fat(entries, META_BS, self.e, 0);
            self.meta_object(&blocks, typ, META_BS)
        }
    }

    /// Writes the dnode array and object set block; returns the object set's bp.
    pub fn objset(&mut self, dnodes: &BTreeMap<u64, Dnode>, os_type: u64) -> BlkPtr {
        let per = META_BS / 512;
        let max = dnodes.keys().max().copied().unwrap_or(0) as usize;
        let nblocks = max / per + 1;
        let mut l0 = Vec::new();
        for b in 0..nblocks {
            let mut buf = vec![0u8; META_BS];
            let mut any = false;
            for slot in 0..per {
                if let Some(d) = dnodes.get(&((b * per + slot) as u64)) {
                    put(&mut buf, slot * 512, &d.encode());
                    any = true;
                }
            }
            l0.push(if any {
                self.block(&buf, ot::DNODE, 0, Comp::Lz4, ck::FLETCHER_4, 2)
            } else {
                BlkPtr::hole()
            });
        }
        let meta = self.object(l0, ot::DNODE, META_BS, 3, 2);
        let mut os = ObjsetPhys {
            meta_dnode: meta,
            os_type,
            flags: 0,
            has_mac: false,
        }
        .encode();
        if let Some(key) = &self.crypt {
            key.seal_objset(&mut os, self.e);
        }
        self.block(&os, ot::OBJSET, 0, Comp::Lz4, ck::FLETCHER_4, 3)
    }

    /// Data blocks of a file, written once per (dir, obj, gen).
    fn file_blocks(&mut self, dir: u64, obj: u64, gen: u64, f: &FileSpec) -> Vec<BlkPtr> {
        if let Some(v) = self.data_cache.get(&(dir, obj, gen)) {
            return v.clone();
        }
        let saved = (self.tag, self.txg);
        self.tag = Tag::Data(dir, obj, gen);
        self.txg = gen;
        let n = f.data.len().div_ceil(f.bs).max(1);
        let mut out = Vec::new();
        for i in 0..n {
            let mut blk =
                f.data[(i * f.bs).min(f.data.len())..((i + 1) * f.bs).min(f.data.len())].to_vec();
            if f.holes.contains(&i) {
                out.push(BlkPtr::hole());
                continue;
            }
            blk.resize(f.bs, 0);
            assert!(
                self.crypt.is_none() || !(f.embedded || f.gang),
                "encrypted datasets store neither embedded nor gang blocks here"
            );
            let bp = if f.embedded {
                let (k, phys) = Self::compress(Comp::Lz4, &blk);
                assert!(phys.len() <= 112, "embedded payload too large");
                BpSpec::embedded(
                    &phys,
                    blk.len() as u64,
                    k,
                    ot::PLAIN_FILE_CONTENTS,
                    gen,
                    self.e,
                )
            } else if f.gang {
                self.gang_block(&blk, ot::PLAIN_FILE_CONTENTS)
            } else {
                self.block(&blk, ot::PLAIN_FILE_CONTENTS, 0, f.comp, ck::FLETCHER_4, 1)
            };
            out.push(bp);
        }
        self.tag = saved.0;
        self.txg = saved.1;
        self.data_cache.insert((dir, obj, gen), out.clone());
        out
    }
}

fn ts(sec: u64, nsec: u64) -> Ts {
    Ts { sec, nsec }
}

fn time_of(gen: u64, obj: u64) -> Ts {
    ts(BASE_TIME + gen * 3600 + obj, obj * 1_000_000)
}

/// Writes a ZPL object set for `fs`; returns its bp.
pub fn write_fs(w: &mut Writer, dir: u64, fs: &Fs) -> BlkPtr {
    let e = w.e;
    let mut dnodes: BTreeMap<u64, Dnode> = BTreeMap::new();
    // System objects.
    let mut master: Vec<(Vec<u8>, u8, Vec<u64>)> = vec![
        (b"VERSION".to_vec(), 8, vec![if fs.legacy { 4 } else { 5 }]),
        (b"ROOT".to_vec(), 8, vec![ROOT_OBJ]),
        (b"DELETE_QUEUE".to_vec(), 8, vec![3]),
        (b"normalization".to_vec(), 8, vec![0]),
        (b"utf8only".to_vec(), 8, vec![0]),
        (b"casesensitivity".to_vec(), 8, vec![0]),
    ];
    if !fs.legacy {
        master.push((b"SA_ATTRS".to_vec(), 8, vec![2]));
        let sam = w.zap(
            ot::SA_MASTER_NODE,
            &[
                (b"REGISTRY".to_vec(), 8, vec![4]),
                (b"LAYOUTS".to_vec(), 8, vec![5]),
            ],
            false,
        );
        dnodes.insert(2, sam);
        let reg: Vec<(Vec<u8>, u8, Vec<u64>)> = sa::ZPL_ATTRS
            .iter()
            .enumerate()
            .map(|(i, (n, l))| {
                (
                    n.as_bytes().to_vec(),
                    8,
                    vec![(i as u64) | (u64::from(*l) << 24)],
                )
            })
            .collect();
        dnodes.insert(4, w.zap(ot::SA_ATTR_REGISTRATION, &reg, false));
        let lay = vec![
            (
                b"2".to_vec(),
                2,
                sa::encode::layout(false)
                    .iter()
                    .map(|&x| u64::from(x))
                    .collect(),
            ),
            (
                b"3".to_vec(),
                2,
                sa::encode::layout(true)
                    .iter()
                    .map(|&x| u64::from(x))
                    .collect(),
            ),
        ];
        dnodes.insert(5, w.zap(ot::SA_ATTR_LAYOUTS, &lay, true));
    }
    dnodes.insert(1, w.zap(ot::MASTER_NODE, &master, false));
    let dq: Vec<(Vec<u8>, u8, Vec<u64>)> = fs
        .unlinked
        .iter()
        .map(|o| (format!("{o:x}").into_bytes(), 8, vec![*o]))
        .collect();
    dnodes.insert(3, w.zap(ot::UNLINKED_SET, &dq, false));
    for (&obj, o) in &fs.objs {
        let unlinked = fs.unlinked.contains(&obj);
        let kids = fs.children(obj);
        let mut z = Znode {
            atime: time_of(o.gen, obj + 7),
            mtime: time_of(o.gen, obj),
            ctime: time_of(o.gen, obj + 1),
            crtime: time_of(o.gen, obj),
            gen: o.gen,
            parent: o.parent,
            links: if unlinked { 0 } else { 1 },
            uid: 1000,
            gid: 1000,
            sa: !fs.legacy,
            ..Znode::default()
        };
        let mut dn = match &o.kind {
            Kind::Dir => {
                z.mode = sa::S_IFDIR | 0o755;
                z.size = kids.len() as u64 + 2;
                z.links = 2 + kids
                    .iter()
                    .filter(|(_, k)| matches!(k.kind, Kind::Dir))
                    .count() as u64;
                let ents: Vec<(Vec<u8>, u8, Vec<u64>)> = kids
                    .iter()
                    .map(|(ko, k)| {
                        let dt: u64 = match k.kind {
                            Kind::Dir => 4,
                            Kind::File(_) => 8,
                            Kind::Symlink(_) => 10,
                        };
                        (k.name.clone().into_bytes(), 8, vec![(dt << 60) | ko])
                    })
                    .collect();
                let fat = kids.len() > 100;
                w.zap(ot::DIRECTORY_CONTENTS, &ents, fat)
            }
            Kind::File(f) => {
                z.mode = sa::S_IFREG | 0o644;
                z.size = f.data.len() as u64;
                let l0 = w.file_blocks(dir, obj, o.gen, f);
                w.object(l0, ot::PLAIN_FILE_CONTENTS, f.bs, 1, 2)
            }
            Kind::Symlink(t) => {
                z.mode = sa::S_IFLNK | 0o777;
                z.size = t.len() as u64;
                z.symlink = Some(t.clone().into_bytes());
                let mut d = w.object(vec![BlkPtr::hole()], ot::PLAIN_FILE_CONTENTS, 512, 1, 2);
                d.maxblkid = 0;
                d
            }
        };
        if fs.legacy {
            dn.bonustype = ot::ZNODE;
            dn.bonus = sa::encode::znode_bonus(&z, e);
        } else {
            dn.bonustype = ot::SA;
            dn.bonus = sa::encode::sa_bonus(&z, if z.symlink.is_some() { 3 } else { 2 }, e);
        }
        dn.bonuslen = dn.bonus.len() as u16;
        dnodes.insert(obj, dn);
    }
    w.objset(&dnodes, ost::ZFS)
}

fn bonus_obj(w: &Writer, typ: u8, bonustype: u8, bonus: Vec<u8>) -> Dnode {
    Dnode {
        typ,
        indblkshift: 14,
        nlevels: 1,
        nblkptr: 1,
        bonustype,
        checksum: ck::FLETCHER_4,
        compress: cz::LZ4,
        flags: 1,
        datablkszsec: 1,
        bonuslen: bonus.len() as u16,
        extra_slots: 0,
        maxblkid: 0,
        used: 0,
        blkptr: vec![BlkPtr::hole()],
        bonus,
        spill: None,
        endian: w.e,
    }
}

fn dsl_dir(w: &Writer, head: u64, parent: u64, children: u64) -> Dnode {
    let e = w.e;
    let mut b = vec![0u8; 256];
    put(&mut b, 0, &e.put_u64(BASE_TIME));
    put(&mut b, 8, &e.put_u64(head));
    put(&mut b, 16, &e.put_u64(parent));
    put(&mut b, 32, &e.put_u64(children));
    bonus_obj(w, ot::DSL_DIR, ot::DSL_DIR, b)
}

#[allow(clippy::too_many_arguments)]
fn dsl_dataset(
    w: &Writer,
    dir: u64,
    snaps: u64,
    prev: u64,
    ctime: u64,
    ctxg: u64,
    guid: u64,
    bp: &BlkPtr,
) -> Dnode {
    let e = w.e;
    let mut b = vec![0u8; 320];
    put(&mut b, 0, &e.put_u64(dir));
    put(&mut b, 8, &e.put_u64(prev));
    put(&mut b, 32, &e.put_u64(snaps));
    put(&mut b, 48, &e.put_u64(ctime));
    put(&mut b, 56, &e.put_u64(ctxg));
    put(&mut b, 112, &e.put_u64(guid));
    put(&mut b, 128, &bp.encode(e));
    bonus_obj(w, ot::DSL_DATASET, ot::DSL_DATASET, b)
}

/// Options of a generated pool.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub endian: Endian,
    pub encrypted_dataset: bool,
    /// Metadata blocks uncompressed and without checksums, so mutations reach parsers.
    pub fuzzable: bool,
    /// No block (data included) carries a checksum: only the MACs of the encrypted
    /// datasets protect their blocks, so mutations reach the MAC checks.
    pub no_checksums: bool,
    /// Clears `BP_USES_CRYPT` on the encrypted datasets' object set block pointers
    /// (their checksums stay valid): a cleartext downgrade of an encrypted dataset.
    pub strip_objset_crypt: bool,
    /// Hostile space maps: every one claims a 1 GiB `smp_length`, metaslab 1 shares
    /// metaslab 0's space map object, and metaslab 2's space map claims 2^40 blocks
    /// (all holes past its first).
    pub hostile_space_maps: bool,
    /// Hostile DSL graph in the final txg: `tank/evil` and [`SHARED_DSL_DIRS`] child
    /// directories all share one child-directory ZAP (listing those children) and one
    /// head dataset whose snapshot-name ZAP lists [`SHARED_DSL_SNAPS`] snapshots.
    pub shared_dsl_zaps: bool,
}

/// Child directories of `tank/evil` with [`Options::shared_dsl_zaps`].
pub const SHARED_DSL_DIRS: u64 = 300;
/// Snapshots in the shared snapshot-name ZAP with [`Options::shared_dsl_zaps`].
pub const SHARED_DSL_SNAPS: u64 = 1500;
/// First MOS object of the [`Options::shared_dsl_zaps`] graph.
const SHARED_DSL_BASE: u64 = 1000;

impl Default for Options {
    fn default() -> Self {
        Self {
            endian: Endian::Little,
            encrypted_dataset: false,
            fuzzable: false,
            no_checksums: false,
            strip_objset_crypt: false,
            hostile_space_maps: false,
            shared_dsl_zaps: false,
        }
    }
}

/// A generated image plus what tests need to know about it.
pub struct Fixture {
    pub image: Vec<u8>,
    /// Live files: path → content.
    pub live: BTreeMap<String, Vec<u8>>,
    /// Deleted files: path → content.
    pub deleted: BTreeMap<String, Vec<u8>>,
    /// Content of `/ancient.txt` (only recoverable by the dnode sweep).
    pub ancient: Vec<u8>,
    /// MOS root block pointer per txg.
    pub roots: BTreeMap<u64, BlkPtr>,
    /// Data block pointers per tank file path (as of its last txg).
    pub file_bps: BTreeMap<String, Vec<BlkPtr>>,
    /// Label offsets of the uberblock slot of each txg (in every label).
    pub ub_slots: BTreeMap<u64, Vec<u64>>,
    /// Every allocation `(DVA offset, size, owner)`.
    pub allocs: Vec<(u64, u64, Tag)>,
    /// Files of the encrypted datasets (with `encrypted_dataset`): path → content.
    pub encrypted: BTreeMap<String, Vec<u8>>,
}

struct State {
    tank: Fs,
    home: Fs,
    scratch: Option<Fs>,
    encrypted: Vec<EncDataset>,
    snap1: Option<BlkPtr>,
}

/// A natively encrypted child dataset of `tank` (its own encryption root).
struct EncDataset {
    name: &'static str,
    dir: u64,
    head: u64,
    children: u64,
    snaps: u64,
    key_obj: u64,
    guid: u64,
    fs: Fs,
    obj: KeyObject,
    key: Arc<MasterKey>,
}

/// Wrapping key of a passphrase (`PBKDF2-HMAC-SHA1`, salt as 8 little-endian bytes).
pub fn passphrase_wrapping_key(pass: &str, salt: u64, iters: u64) -> [u8; 32] {
    let k = bib_crypto::kdf::pbkdf2(
        bib_crypto::kdf::Prf::Sha1,
        pass.as_bytes(),
        &salt.to_le_bytes(),
        iters as u32,
        32,
    )
    .unwrap();
    k[..].try_into().unwrap()
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// A key object for an encryption root `dir`, with the master key wrapped by `wkey`.
#[allow(clippy::too_many_arguments)]
fn key_object(
    suite: u64,
    guid: u64,
    dir: u64,
    keyformat: u64,
    pbkdf2: Option<(u64, u64)>,
    wkey: &[u8; 32],
    seed: u8,
) -> (KeyObject, Arc<MasterKey>) {
    let (_, keylen) = crypt::suite_params(suite).unwrap();
    let master: Vec<u8> = (0..keylen as u8)
        .map(|i| i.wrapping_mul(37) ^ seed)
        .collect();
    let hmac: [u8; 64] = std::array::from_fn(|i| (i as u8).wrapping_mul(11) ^ seed ^ 0x5C);
    let mut obj = KeyObject {
        suite,
        guid,
        version: crypt::KEY_VERSION,
        iv: std::array::from_fn(|i| seed ^ (0xA0 + i as u8)),
        root_ddobj: dir,
        keyformat: Some(keyformat),
        pbkdf2_salt: pbkdf2.map(|p| p.0),
        pbkdf2_iters: pbkdf2.map(|p| p.1),
        ..KeyObject::default()
    };
    let (m, h, mac) = crypt::wrap_master_key(&obj, wkey, &master, &hmac).unwrap();
    obj.master = m;
    obj.hmac = h;
    obj.mac = mac;
    let key = Arc::new(MasterKey::from_raw(suite, &master, &hmac, dir).unwrap());
    (obj, key)
}

/// The ZAP of a DSL crypto key object.
fn key_zap(k: &KeyObject) -> Vec<(Vec<u8>, u8, Vec<u64>)> {
    let bytes = |v: &[u8]| v.iter().map(|&b| u64::from(b)).collect::<Vec<u64>>();
    let mut out = vec![
        (b"DSL_CRYPTO_SUITE".to_vec(), 8, vec![k.suite]),
        (b"DSL_CRYPTO_GUID".to_vec(), 8, vec![k.guid]),
        (b"DSL_CRYPTO_VERSION".to_vec(), 8, vec![k.version]),
        (b"DSL_CRYPTO_IV".to_vec(), 1, bytes(&k.iv)),
        (b"DSL_CRYPTO_MAC".to_vec(), 1, bytes(&k.mac)),
        (b"DSL_CRYPTO_MASTER_KEY_1".to_vec(), 1, bytes(&k.master)),
        (b"DSL_CRYPTO_HMAC_KEY_1".to_vec(), 1, bytes(&k.hmac)),
        (b"DSL_CRYPTO_ROOT_DDOBJ".to_vec(), 8, vec![k.root_ddobj]),
    ];
    if let Some(f) = k.keyformat {
        out.push((b"keyformat".to_vec(), 8, vec![f]));
    }
    if let Some(v) = k.pbkdf2_salt {
        out.push((b"pbkdf2salt".to_vec(), 8, vec![v]));
    }
    if let Some(v) = k.pbkdf2_iters {
        out.push((b"pbkdf2iters".to_vec(), 8, vec![v]));
    }
    out
}

fn encrypted_datasets(fixture: &mut Fixture) -> Vec<EncDataset> {
    let mut secret = Fs::new(false, 3);
    let hidden = text(99, 700);
    secret.add(
        "hidden.txt",
        Kind::File(FileSpec::new(hidden.clone(), 1024, Comp::Off)),
        3,
    );
    secret.mkdir("plans", 3);
    let plans = text(98, 9000);
    secret.add(
        "plans/q3.md",
        Kind::File(FileSpec::new(plans.clone(), 4096, Comp::Lz4)),
        3,
    );
    let (sobj, skey) = key_object(
        crypt::suite::AES_256_GCM,
        0x5EC,
        mos::SECRET_DIR,
        crypt::keyformat::PASSPHRASE,
        Some((SECRET_PBKDF2_SALT, SECRET_PBKDF2_ITERS)),
        &passphrase_wrapping_key(SECRET_PASSPHRASE, SECRET_PBKDF2_SALT, SECRET_PBKDF2_ITERS),
        0x11,
    );
    let mut vault = Fs::new(false, 3);
    let ledger: Vec<u8> = (0..6000u32).map(|i| (i * 7 % 251) as u8).collect();
    vault.add(
        "ledger.bin",
        Kind::File(FileSpec::new(ledger.clone(), 2048, Comp::Off)),
        3,
    );
    let (vobj, vkey) = key_object(
        crypt::suite::AES_128_CCM,
        0x7A07,
        mos::VAULT_DIR,
        crypt::keyformat::RAW,
        None,
        &hex32(VAULT_KEY_HEX),
        0x22,
    );
    fixture
        .encrypted
        .insert("/tank/secret/hidden.txt".into(), hidden);
    fixture
        .encrypted
        .insert("/tank/secret/plans/q3.md".into(), plans);
    fixture
        .encrypted
        .insert("/tank/vault/ledger.bin".into(), ledger);
    vec![
        EncDataset {
            name: "secret",
            dir: mos::SECRET_DIR,
            head: mos::SECRET_HEAD,
            children: mos::SECRET_CHILDREN,
            snaps: mos::SECRET_SNAPS,
            key_obj: mos::SECRET_KEY,
            guid: 0xEEEE,
            fs: secret,
            obj: sobj,
            key: skey,
        },
        EncDataset {
            name: "vault",
            dir: mos::VAULT_DIR,
            head: mos::VAULT_HEAD,
            children: mos::VAULT_CHILDREN,
            snaps: mos::VAULT_SNAPS,
            key_obj: mos::VAULT_KEY,
            guid: 0xFFFF,
            fs: vault,
            obj: vobj,
            key: vkey,
        },
    ]
}

fn config(o: &Options, txg: u64) -> NvList {
    let vdev = NvList::default()
        .with("type", NvValue::Str("disk".into()))
        .with("id", NvValue::U64(0))
        .with("guid", NvValue::U64(VDEV_GUID))
        .with(
            "path",
            NvValue::Str("/dev/disk/by-id/bib-test-part1".into()),
        )
        .with("whole_disk", NvValue::U64(1))
        .with("metaslab_array", NvValue::U64(mos::MS_ARRAY))
        .with("metaslab_shift", NvValue::U64(MS_SHIFT))
        .with("ashift", NvValue::U64(ASHIFT))
        .with("asize", NvValue::U64(ASIZE))
        .with("is_log", NvValue::U64(0))
        .with("create_txg", NvValue::U64(4));
    let mut feats = NvList::default()
        .with("com.delphix:hole_birth", NvValue::Bool(true))
        .with("com.delphix:embedded_data", NvValue::Bool(true));
    if o.encrypted_dataset {
        feats = feats.with("com.datto:encryption", NvValue::Bool(true));
    }
    NvList::default()
        .with("version", NvValue::U64(5000))
        .with("name", NvValue::Str("tank".into()))
        .with("state", NvValue::U64(0))
        .with("txg", NvValue::U64(txg))
        .with("pool_guid", NvValue::U64(POOL_GUID))
        .with("errata", NvValue::U64(0))
        .with("hostname", NvValue::Str("bib-test".into()))
        .with("top_guid", NvValue::U64(VDEV_GUID))
        .with("guid", NvValue::U64(VDEV_GUID))
        .with("vdev_children", NvValue::U64(1))
        .with("vdev_tree", NvValue::List(vdev))
        .with("features_for_read", NvValue::List(feats))
}

/// Writes the MOS of txg `w.txg`; returns its root bp.
fn write_txg(
    w: &mut Writer,
    o: &Options,
    st: &mut State,
    final_alloc: Option<&[(u64, u64)]>,
) -> BlkPtr {
    let txg = w.txg;
    let e = w.e;
    w.tag = Tag::Meta(mos::ROOT_DIR, txg);
    let tank_bp = write_fs(w, mos::ROOT_DIR, &st.tank);
    if txg == 4 {
        st.snap1 = Some(tank_bp);
    }
    w.tag = Tag::Meta(mos::HOME_DIR, txg);
    let home_bp = write_fs(w, mos::HOME_DIR, &st.home);
    let scratch_bp = st.scratch.as_ref().map(|s| {
        w.tag = Tag::Meta(mos::SCRATCH_DIR, txg);
        write_fs(w, mos::SCRATCH_DIR, s)
    });
    let mut encrypted_bps = Vec::new();
    for ds in &st.encrypted {
        w.tag = Tag::Meta(ds.dir, txg);
        w.crypt = Some(Arc::clone(&ds.key));
        let mut bp = write_fs(w, ds.dir, &ds.fs);
        w.crypt = None;
        assert!(bp.uses_crypt());
        if o.strip_objset_crypt {
            bp.words[6] &= !(1 << 61);
        }
        encrypted_bps.push(bp);
    }
    w.tag = Tag::Meta(0, txg);
    let mut d: BTreeMap<u64, Dnode> = BTreeMap::new();
    let objdir = vec![
        (b"root_dataset".to_vec(), 8, vec![mos::ROOT_DIR]),
        (b"config".to_vec(), 8, vec![mos::CONFIG]),
        (b"features_for_read".to_vec(), 8, vec![mos::FFR]),
        (b"features_for_write".to_vec(), 8, vec![mos::FFW]),
        (b"feature_descriptions".to_vec(), 8, vec![mos::FDESC]),
        (b"creation_version".to_vec(), 8, vec![5000]),
    ];
    d.insert(mos::OBJDIR, w.zap(ot::OBJECT_DIRECTORY, &objdir, true));
    let packed = fs_zfs::nvlist::pack(&config(o, txg));
    let mut cfg = w.meta_object(
        std::slice::from_ref(&packed),
        ot::PACKED_NVLIST,
        round512(packed.len()),
    );
    cfg.bonustype = 4;
    cfg.bonus = e.put_u64(packed.len() as u64).to_vec();
    cfg.bonuslen = 8;
    d.insert(mos::CONFIG, cfg);
    let ffr = vec![
        (b"com.delphix:hole_birth".to_vec(), 8, vec![1]),
        (b"com.delphix:embedded_data".to_vec(), 8, vec![1]),
    ];
    d.insert(mos::FFR, w.zap(ot::ZAP_METADATA, &ffr, false));
    d.insert(mos::FFW, w.zap(ot::ZAP_METADATA, &[], false));
    d.insert(mos::FDESC, w.zap(ot::ZAP_METADATA, &[], false));
    // DSL: tank (root dir) with children home, scratch?, secret?, $MOS.
    let mut kids = vec![
        (b"home".to_vec(), 8, vec![mos::HOME_DIR]),
        (b"$MOS".to_vec(), 8, vec![mos::MOS_DIR]),
    ];
    if st.scratch.is_some() {
        kids.push((b"scratch".to_vec(), 8, vec![mos::SCRATCH_DIR]));
    }
    for ds in &st.encrypted {
        kids.push((ds.name.as_bytes().to_vec(), 8, vec![ds.dir]));
    }
    if o.shared_dsl_zaps && final_alloc.is_some() {
        let base = SHARED_DSL_BASE;
        let (zap_obj, snaps_obj) = (base + SHARED_DSL_DIRS + 1, base + SHARED_DSL_DIRS + 2);
        let (head_obj, snap_obj) = (base + SHARED_DSL_DIRS + 3, base + SHARED_DSL_DIRS + 4);
        kids.push((b"evil".to_vec(), 8, vec![base]));
        for i in 0..=SHARED_DSL_DIRS {
            d.insert(base + i, dsl_dir(w, head_obj, mos::ROOT_DIR, zap_obj));
        }
        let children: Vec<(Vec<u8>, u8, Vec<u64>)> = (1..=SHARED_DSL_DIRS)
            .map(|i| (format!("c{i}").into_bytes(), 8, vec![base + i]))
            .collect();
        d.insert(zap_obj, w.zap(ot::DSL_DIR_CHILD_MAP, &children, false));
        let snaps: Vec<(Vec<u8>, u8, Vec<u64>)> = (0..SHARED_DSL_SNAPS)
            .map(|i| (format!("s{i}").into_bytes(), 8, vec![snap_obj]))
            .collect();
        d.insert(snaps_obj, w.zap(ot::DSL_DS_SNAP_MAP, &snaps, false));
        d.insert(
            head_obj,
            dsl_dataset(w, base, snaps_obj, 0, BASE_TIME, 3, 0xE111, &tank_bp),
        );
        d.insert(
            snap_obj,
            dsl_dataset(w, base, 0, 0, BASE_TIME, 3, 0xE112, &tank_bp),
        );
    }
    d.insert(
        mos::ROOT_DIR,
        dsl_dir(w, mos::TANK_HEAD, 0, mos::ROOT_CHILDREN),
    );
    d.insert(
        mos::ROOT_CHILDREN,
        w.zap(ot::DSL_DIR_CHILD_MAP, &kids, false),
    );
    let snaps: Vec<(Vec<u8>, u8, Vec<u64>)> = st
        .snap1
        .iter()
        .map(|_| (b"snap1".to_vec(), 8, vec![mos::SNAP1]))
        .collect();
    d.insert(mos::TANK_SNAPS, w.zap(ot::DSL_DS_SNAP_MAP, &snaps, false));
    let prev = if st.snap1.is_some() { mos::SNAP1 } else { 0 };
    d.insert(
        mos::TANK_HEAD,
        dsl_dataset(
            w,
            mos::ROOT_DIR,
            mos::TANK_SNAPS,
            prev,
            BASE_TIME,
            3,
            0xAAAA,
            &tank_bp,
        ),
    );
    if let Some(s) = st.snap1 {
        d.insert(
            mos::SNAP1,
            dsl_dataset(w, mos::ROOT_DIR, 0, 0, BASE_TIME + 4 * 3600, 4, 0xBBBB, &s),
        );
    }
    d.insert(
        mos::HOME_DIR,
        dsl_dir(w, mos::HOME_HEAD, mos::ROOT_DIR, mos::HOME_CHILDREN),
    );
    d.insert(mos::HOME_CHILDREN, w.zap(ot::DSL_DIR_CHILD_MAP, &[], false));
    d.insert(mos::HOME_SNAPS, w.zap(ot::DSL_DS_SNAP_MAP, &[], false));
    d.insert(
        mos::HOME_HEAD,
        dsl_dataset(
            w,
            mos::HOME_DIR,
            mos::HOME_SNAPS,
            0,
            BASE_TIME,
            3,
            0xCCCC,
            &home_bp,
        ),
    );
    d.insert(mos::MOS_DIR, dsl_dir(w, 0, mos::ROOT_DIR, 0));
    if let Some(bp) = scratch_bp {
        d.insert(
            mos::SCRATCH_DIR,
            dsl_dir(w, mos::SCRATCH_HEAD, mos::ROOT_DIR, mos::SCRATCH_CHILDREN),
        );
        d.insert(
            mos::SCRATCH_CHILDREN,
            w.zap(ot::DSL_DIR_CHILD_MAP, &[], false),
        );
        d.insert(mos::SCRATCH_SNAPS, w.zap(ot::DSL_DS_SNAP_MAP, &[], false));
        d.insert(
            mos::SCRATCH_HEAD,
            dsl_dataset(
                w,
                mos::SCRATCH_DIR,
                mos::SCRATCH_SNAPS,
                0,
                BASE_TIME + 4 * 3600,
                4,
                0xDDDD,
                &bp,
            ),
        );
    }
    for (ds, bp) in st.encrypted.iter().zip(&encrypted_bps) {
        // A zapified DSL directory naming its crypto key object.
        let mut dir = w.zap(
            ot::ZAP_METADATA,
            &[(b"com.datto:crypto_key_obj".to_vec(), 8, vec![ds.key_obj])],
            false,
        );
        let plain = dsl_dir(w, ds.head, mos::ROOT_DIR, ds.children);
        dir.bonustype = ot::DSL_DIR;
        dir.bonus = plain.bonus;
        dir.bonuslen = 256;
        d.insert(ds.dir, dir);
        d.insert(ds.children, w.zap(ot::DSL_DIR_CHILD_MAP, &[], false));
        d.insert(ds.snaps, w.zap(ot::DSL_DS_SNAP_MAP, &[], false));
        d.insert(
            ds.head,
            dsl_dataset(w, ds.dir, ds.snaps, 0, BASE_TIME, 3, ds.guid, bp),
        );
        d.insert(
            ds.key_obj,
            w.zap(ot::ZAP_METADATA, &key_zap(&ds.obj), false),
        );
    }
    // Space maps: real ones in the final txg, empty before.
    let ms_count = (ASIZE >> MS_SHIFT) as usize;
    let mut sm_entries: Vec<Vec<(SmType, u64, u64)>> = vec![Vec::new(); ms_count];
    if let Some(ranges) = final_alloc {
        for &(off, len) in ranges {
            let mut o = off;
            let end = off + len;
            while o < end {
                let ms = (o >> MS_SHIFT) as usize;
                let ms_end = ((ms as u64) + 1) << MS_SHIFT;
                let stop = end.min(ms_end);
                let mut unit = (o - ((ms as u64) << MS_SHIFT)) >> ASHIFT;
                let mut run = (stop - o).div_ceil(1 << ASHIFT);
                while run > 0 {
                    let r = run.min(0x8000);
                    sm_entries[ms].push((SmType::Alloc, unit, r));
                    unit += r;
                    run -= r;
                }
                o = stop;
            }
        }
    }
    let mut ms_arr = vec![0u8; 512];
    for (i, ents) in sm_entries.iter().enumerate() {
        let obj = mos::SM0 + i as u64;
        let listed = if o.hostile_space_maps && i == 1 {
            mos::SM0
        } else {
            obj
        };
        put(&mut ms_arr, i * 8, &e.put_u64(listed));
        let words = encode_one_word(ents);
        let mut bytes: Vec<u8> = words.iter().flat_map(|x| e.put_u64(*x)).collect();
        let len = bytes.len() as u64;
        if bytes.is_empty() {
            bytes.resize(512, 0);
        }
        let bs = round512(bytes.len()).min(4096);
        let blocks: Vec<Vec<u8>> = bytes.chunks(bs).map(<[u8]>::to_vec).collect();
        let mut sm = w.meta_object(&blocks, ot::SPACE_MAP, bs);
        sm.bonustype = 7;
        let mut bonus = vec![0u8; 24];
        put(&mut bonus, 0, &e.put_u64(obj));
        put(&mut bonus, 8, &e.put_u64(len));
        if o.hostile_space_maps {
            put(&mut bonus, 8, &e.put_u64(1 << 30));
            if i == 2 {
                sm.maxblkid = 1 << 40;
            }
        }
        sm.bonus = bonus;
        sm.bonuslen = 24;
        d.insert(obj, sm);
    }
    d.insert(
        mos::MS_ARRAY,
        w.meta_object(&[ms_arr], ot::OBJECT_ARRAY, 512),
    );
    w.objset(&d, ost::META)
}

/// Builds the standard fixture.
pub fn build(o: Options) -> Fixture {
    let mut w = Writer::new(o.endian);
    w.fuzzable = o.fuzzable;
    w.no_checksums = o.no_checksums;
    let mut live: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut deleted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut roots = BTreeMap::new();
    // txg 3: pool creation.
    let mut tank = Fs::new(false, 3);
    tank.mkdir("docs", 3);
    let readme = text(1, 1200);
    tank.add(
        "docs/readme.txt",
        Kind::File(FileSpec::new(readme.clone(), 1536, Comp::Off)),
        3,
    );
    let notes = text(2, 8000);
    let notes_obj = tank.add(
        "notes.md",
        Kind::File(FileSpec::new(notes.clone(), 4096, Comp::Lzjb)),
        3,
    );
    let ancient = text(3, 3000);
    let ancient_obj = tank.add(
        "ancient.txt",
        Kind::File(FileSpec::new(ancient.clone(), 3072, Comp::Off)),
        3,
    );
    let mut home = Fs::new(true, 3);
    home.mkdir("user", 3);
    let profile = text(4, 5000);
    home.add(
        "user/profile.txt",
        Kind::File(FileSpec::new(profile.clone(), 2048, Comp::Lz4)),
        3,
    );
    let mut st = State {
        tank,
        home,
        scratch: None,
        encrypted: Vec::new(),
        snap1: None,
    };
    let mut fixture = Fixture {
        image: Vec::new(),
        live: BTreeMap::new(),
        deleted: BTreeMap::new(),
        ancient: ancient.clone(),
        roots: BTreeMap::new(),
        file_bps: BTreeMap::new(),
        ub_slots: BTreeMap::new(),
        allocs: Vec::new(),
        encrypted: BTreeMap::new(),
    };
    if o.encrypted_dataset {
        st.encrypted = encrypted_datasets(&mut fixture);
    }
    let mut ubs: Vec<Uberblock> = Vec::new();
    let mut commit =
        |w: &mut Writer, st: &mut State, txg: u64, final_alloc: Option<&[(u64, u64)]>| {
            w.txg = txg;
            let bp = write_txg(w, &o, st, final_alloc);
            roots.insert(txg, bp);
            ubs.push(Uberblock {
                label: 0,
                slot: 0,
                offset: 0,
                endian: o.endian,
                version: 5000,
                txg,
                guid_sum: POOL_GUID.wrapping_add(VDEV_GUID),
                timestamp: BASE_TIME + txg * 3600,
                rootbp: bp,
                checkpoint_txg: 0,
            });
        };
    commit(&mut w, &mut st, 3, None);
    // txg 4.
    st.tank.remove("ancient.txt");
    st.tank.mkdir("photos", 4);
    let beach: Vec<u8> = (0..20_000u32)
        .map(|i| ((i / 7) % 61) as u8 ^ ((i % 13) as u8))
        .collect();
    let beach_obj = st.tank.add(
        "photos/beach.jpg",
        Kind::File(FileSpec::new(beach.clone(), 4096, Comp::Gzip)),
        4,
    );
    st.tank.mkdir("big", 4);
    let mut big = BTreeMap::new();
    for i in 0..120u64 {
        let name = format!("file-with-a-long-name-for-the-fat-zap-number-{i:03}.dat");
        let data = text(1000 + i, 100 + i as usize);
        st.tank.add(
            &format!("big/{name}"),
            Kind::File(FileSpec::new(data.clone(), 512, Comp::Off)),
            4,
        );
        big.insert(format!("/tank/big/{name}"), data);
    }
    let report = text(5, 300 * 512 - 100);
    let report_obj = st.tank.add(
        "docs/report.txt",
        Kind::File(FileSpec::new(report.clone(), 512, Comp::Lz4)),
        4,
    );
    let mut sparse = vec![0u8; 301 * 4096 - 500];
    sparse[..4096].copy_from_slice(&noise(6, 4096));
    sparse[4096..8192].copy_from_slice(&text(7, 4096));
    let tail = noise(8, sparse.len() - 300 * 4096);
    let sl = sparse.len();
    sparse[300 * 4096..sl].copy_from_slice(&tail);
    let mut sp = FileSpec::new(sparse.clone(), 4096, Comp::Off);
    sp.holes = (2..300).collect();
    st.tank.add("sparse.bin", Kind::File(sp), 4);
    let zlog = text(9, 8192 + 3000);
    st.tank.add(
        "zstd.log",
        Kind::File(FileSpec::new(zlog.clone(), 8192, Comp::Zstd)),
        4,
    );
    let zle: Vec<u8> = (0..4096u32)
        .map(|i| {
            if (i / 200) % 2 == 0 {
                0
            } else {
                (i % 251) as u8
            }
        })
        .collect();
    st.tank.add(
        "zle.bin",
        Kind::File(FileSpec::new(zle.clone(), 4096, Comp::Zle)),
        4,
    );
    let gang = noise(10, 4096);
    let mut gs = FileSpec::new(gang.clone(), 4096, Comp::Off);
    gs.gang = true;
    st.tank.add("gang.bin", Kind::File(gs), 4);
    let tiny = b"tiny file stored inside its block pointer (embedded_data)\n".to_vec();
    let mut ts_ = FileSpec::new(tiny.clone(), 512, Comp::Lz4);
    ts_.embedded = true;
    st.tank.add("tiny.txt", Kind::File(ts_), 4);
    st.tank
        .add("link", Kind::Symlink("docs/readme.txt".into()), 4);
    let mut scratch = Fs::new(false, 4);
    let tmp = text(11, 2500);
    scratch.add(
        "tmp.dat",
        Kind::File(FileSpec::new(tmp.clone(), 4096, Comp::Lz4)),
        4,
    );
    st.scratch = Some(scratch);
    commit(&mut w, &mut st, 4, None);
    // txg 5.
    st.tank.mkdir("docs/old", 5);
    let nested = text(12, 3 * 4096 - 10);
    let nested_obj = st.tank.add(
        "docs/old/nested.bin",
        Kind::File(FileSpec::new(nested.clone(), 4096, Comp::Lz4)),
        5,
    );
    let temp = text(13, 900);
    st.tank.add(
        "docs/temp.txt",
        Kind::File(FileSpec::new(temp.clone(), 1024, Comp::Off)),
        5,
    );
    let unl = text(14, 1500);
    let uobj = st.tank.add(
        "unlinked.tmp",
        Kind::File(FileSpec::new(unl.clone(), 1536, Comp::Off)),
        5,
    );
    st.tank.unlinked.push(uobj);
    commit(&mut w, &mut st, 5, None);
    // txg 6.
    st.tank.remove("docs/old");
    st.tank.remove("docs/report.txt");
    st.tank.remove("photos/beach.jpg");
    st.home.remove("user/profile.txt");
    st.scratch = None;
    let newtxt = text(15, 700);
    st.tank.add_at(
        report_obj,
        "docs/new.txt",
        Kind::File(FileSpec::new(newtxt.clone(), 1024, Comp::Off)),
        6,
    );
    commit(&mut w, &mut st, 6, None);
    // txg 7 (final): space maps cover everything still referenced.
    let final_start = w.next;
    let finaltxt = text(16, 400);
    st.tank.add(
        "final.txt",
        Kind::File(FileSpec::new(finaltxt.clone(), 512, Comp::Off)),
        7,
    );
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let live_keys: Vec<(u64, u64, u64)> = st
        .tank
        .objs
        .iter()
        .map(|(o, x)| (mos::ROOT_DIR, *o, x.gen))
        .chain(st.home.objs.iter().map(|(o, x)| (mos::HOME_DIR, *o, x.gen)))
        .collect();
    for &(off, len, tag) in &w.allocs {
        let keep = match tag {
            Tag::Meta(dir, txg) => dir == mos::ROOT_DIR && txg == 4,
            Tag::Data(dir, obj, gen) => {
                live_keys.contains(&(dir, obj, gen))
                    || (dir == mos::ROOT_DIR && gen <= 4 && obj != ancient_obj)
            }
        };
        if keep {
            ranges.push((off, len));
        }
    }
    ranges.push((final_start, FINAL_RESERVE));
    ranges.sort_unstable();
    commit(&mut w, &mut st, FINAL_TXG, Some(&ranges));
    assert!(
        w.next <= final_start + FINAL_RESERVE,
        "final txg exceeded its reservation"
    );
    // Labels and uberblock rings.
    let offsets = label::label_offsets(IMAGE_LEN);
    let cfg = config(&o, FINAL_TXG);
    for off in offsets.into_iter().flatten() {
        let region = label::encode_label_config(&cfg, off, o.endian);
        let at = (off + label::NVLIST_OFFSET) as usize;
        w.img[at..at + region.len()].copy_from_slice(&region);
        for ub in &ubs {
            if ub.txg == FIRST_TXG {
                continue; // rotated out of the ring
            }
            let slot = ub.txg % 128;
            let abs = off + UB_RING_OFFSET + slot * 1024;
            let b = label::encode_uberblock(ub, 1024, abs);
            w.img[abs as usize..abs as usize + 1024].copy_from_slice(&b);
            fixture.ub_slots.entry(ub.txg).or_default().push(abs);
        }
    }
    // Expected contents.
    live.insert("/tank/docs/readme.txt".into(), readme);
    live.insert("/tank/notes.md".into(), notes);
    live.insert("/tank/sparse.bin".into(), sparse);
    live.insert("/tank/zstd.log".into(), zlog);
    live.insert("/tank/zle.bin".into(), zle);
    live.insert("/tank/gang.bin".into(), gang);
    live.insert("/tank/tiny.txt".into(), tiny);
    live.insert("/tank/docs/temp.txt".into(), temp);
    live.insert("/tank/docs/new.txt".into(), newtxt);
    live.insert("/tank/final.txt".into(), finaltxt);
    live.extend(big);
    deleted.insert("/tank/docs/old/nested.bin".into(), nested);
    deleted.insert("/tank/docs/report.txt".into(), report);
    deleted.insert("/tank/photos/beach.jpg".into(), beach);
    deleted.insert("/tank/home/user/profile.txt".into(), profile);
    deleted.insert("/tank/scratch/tmp.dat".into(), tmp);
    deleted.insert("unlinked.tmp".into(), unl);
    for (path, obj, gen) in [
        ("/tank/docs/old/nested.bin", nested_obj, 5),
        ("/tank/photos/beach.jpg", beach_obj, 4),
        ("/tank/docs/report.txt", report_obj, 4),
        ("/tank/notes.md", notes_obj, 3),
        ("/ancient.txt", ancient_obj, 3),
    ] {
        if let Some(bps) = w.data_cache.get(&(mos::ROOT_DIR, obj, gen)) {
            fixture.file_bps.insert(path.to_string(), bps.clone());
        }
    }
    fixture.allocs = w.allocs.clone();
    fixture.image = w.img;
    fixture.live = live;
    fixture.deleted = deleted;
    fixture.roots = roots;
    fixture
}

/// Byte offset of the DVA-0 copy of a block.
pub fn phys(bp: &BlkPtr, i: usize) -> usize {
    (VDEV_LABEL_START + bp.dva(i).offset) as usize
}
