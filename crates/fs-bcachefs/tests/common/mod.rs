//! Synthetic bcachefs images: 512-byte sectors, 4 KiB blocks, 16 KiB btree nodes,
//! 64 KiB buckets, 256 buckets (16 MiB), CRC-32C metadata checksums.
//!
//! ```text
//! sector 7 / 8 / 136   layout, superblock, backup superblock
//! buckets 3, 4         journal (jsets 10, 18, 19, 20)
//! bucket 5             live nodes: extents leaf (2 bsets), inodes interior -> two
//!                      leaves (leaf B has 2 bsets), dirents leaf (packed keys,
//!                      2 bsets), subvolumes, snapshots
//! bucket 20            orphaned old dirents / inodes / extents leaves
//! buckets 10..         data
//!
//! /docs/readme.txt     crc32 entry, uncompressed
//! /docs/big.bin        plain + lz4 (crc32) + zstd (crc64, partial) + gzip (crc128)
//! /docs/inline.txt     inline data
//! /docs/link           symlink (inline target)
//! /docs/v1.txt v2.txt  inode v1 / v2 keys
//! /photos/a.jpg ...    three files
//! /docs/old.txt        deleted: dirent, inode and extent overridden in bset 2
//! journal_new.txt      only in the journal (replayed when unclean)
//! ancient.txt          only in an old journal entry (seq 10 < last_seq 18)
//! orphans              /docs/lost_photo.jpg, /old_dir/inner.txt
//! ```
//!
//! [`Variant::Encrypted`] is the clean image encrypted like bcachefs does it: the
//! superblock's `crypt` field holds the master key wrapped under scrypt([`PASSPHRASE`])
//! (N 2^10, r 8, p 1), every btree node and jset is ChaCha20-encrypted and
//! Poly1305-authenticated (`chacha20_poly1305_80`), and every data extent is sealed in
//! place behind a `crc64` (`_80`) or `crc128` (`_128`) entry carrying its nonce and
//! MAC, with a distinct key version per extent.

#![allow(dead_code, clippy::indexing_slicing, clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use fs_bcachefs::crypt::{self, Key as CryptKey};

pub const SECTOR: usize = 512;
pub const BLOCK: usize = 4096;
pub const NODE: usize = 16384;
pub const BUCKET: usize = 65536;
pub const NBUCKETS: usize = 256;
pub const ROOT: u64 = 4096;
pub const SNAP: u32 = u32::MAX;
pub const UUID: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
pub const USER_UUID: [u8; 16] = [
    0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x46, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78,
];
pub const T0_NS: u64 = 1_700_000_000_000_000_000;
pub const ORPHAN_BUCKET: usize = 20;
/// Passphrase of [`Variant::Encrypted`].
pub const PASSPHRASE: &str = "correct horse battery staple";
/// Master key of [`Variant::Encrypted`].
pub const MASTER_KEY: [u8; 32] = [
    0x5c, 0x11, 0xa7, 0x3e, 0x90, 0x2b, 0x48, 0xd6, 0x07, 0xfe, 0x61, 0xc3, 0x3a, 0x85, 0x1f, 0x72,
    0xe4, 0x29, 0x9b, 0x50, 0xcd, 0x16, 0x63, 0xaa, 0x38, 0xf1, 0x0e, 0x87, 0x4d, 0xb2, 0x75, 0xc9,
];
/// scrypt parameters (log2 N, log2 r, log2 p) of [`Variant::Encrypted`].
pub const SCRYPT_LOG2: (u16, u16, u16) = (10, 3, 0);

thread_local! {
    /// Master key while an encrypted image is being built.
    static SEAL: RefCell<Option<CryptKey>> = const { RefCell::new(None) };
}

fn sealing() -> Option<CryptKey> {
    SEAL.with(|s| s.borrow().clone())
}

/// The user key of `pass` (`derive_passphrase`: scrypt, salt `"bcache\0"`).
pub fn user_key(pass: &str) -> [u8; 32] {
    let (n, r, p) = SCRYPT_LOG2;
    let k = bib_crypto::kdf::scrypt(
        pass.as_bytes(),
        b"bcache\0",
        u32::from(n),
        1 << r,
        1 << p,
        32,
    )
    .unwrap();
    k[..].try_into().unwrap()
}

/// `bch_sb` magic.
const MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca, 0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
];

// Key types.
const T_DELETED: u8 = 0;
const T_WHITEOUT: u8 = 1;
const T_HASH_WHITEOUT: u8 = 4;
const T_EXTENT: u8 = 6;
const T_INODE: u8 = 8;
const T_DIRENT: u8 = 10;
const T_INLINE: u8 = 17;
const T_BTREE_PTR_V2: u8 = 18;
const T_SUBVOL: u8 = 21;
const T_SNAPSHOT: u8 = 22;
const T_INODE_V2: u8 = 23;
const T_INODE_V3: u8 = 29;

// Btree ids.
const B_EXTENTS: u8 = 0;
const B_INODES: u8 = 1;
const B_DIRENTS: u8 = 2;
const B_SUBVOLS: u8 = 8;
const B_SNAPSHOTS: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// Clean unmount: roots in the superblock, no replay.
    Clean,
    /// Unclean: roots and new keys in the journal.
    Unclean,
    /// Clean, with a `crypt` field (encrypted).
    Encrypted,
    /// [`Variant::Encrypted`] with the extents of `/docs/readme.txt` (inode 4098) left
    /// unsealed (plain CRC entries): data no real encrypted volume holds.
    EncryptedUnsealedExtent,
    /// Clean, with subvolumes: the root subvolume (1) moved to snapshot `SNAP - 4`
    /// (a child of `SNAP`) whose extent key overrides `/docs/big.bin` sectors 8..24;
    /// `/snap` is a snapshot subvolume (3, snapshot `SNAP - 3`, also a child of `SNAP`)
    /// and `/sub` a separate subvolume (2, snapshot `SNAP - 2`, root inode 4200)
    /// holding `inside.txt` (inode 4201).
    Subvolumes,
    /// Clean, with inode number 4110 reused: `/docs/old.txt` (generation 7) is deleted
    /// and `/docs/new.txt` (generation 8, [`REUSED`]) takes its number in bset 2.
    ReusedInode,
}

/// Contents of `/docs/new.txt` in [`Variant::ReusedInode`].
pub const REUSED: &[u8] = b"a new file that took over inode number 4110";

/// Bytes `/docs/big.bin` holds at sectors 8..24 in [`Variant::Subvolumes`].
pub fn override_data() -> Vec<u8> {
    pattern(201, 16 * 512)
}

/// Contents of `/sub/inside.txt` in [`Variant::Subvolumes`].
pub const INSIDE: &[u8] = b"a file inside a separate subvolume\n";

pub struct Fixture {
    pub image: Vec<u8>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub variant: Variant,
}

pub fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            ((i as u32).wrapping_mul(7) ^ (i as u32 >> 9)).wrapping_add(u32::from(seed) * 59) as u8
        })
        .collect()
}

// ---------------------------------------------------------------- checksums

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

// ---------------------------------------------------------------- keys

#[derive(Debug, Clone)]
pub struct Key {
    pub ty: u8,
    pub inode: u64,
    pub offset: u64,
    pub snapshot: u32,
    pub size: u32,
    pub val: Vec<u8>,
    pub packed: bool,
    /// `bversion.lo`.
    pub version: u64,
}

pub fn key(ty: u8, inode: u64, offset: u64, val: Vec<u8>) -> Key {
    Key {
        ty,
        inode,
        offset,
        snapshot: SNAP,
        size: 0,
        val,
        packed: false,
        version: 0,
    }
}

fn pad8(mut v: Vec<u8>) -> Vec<u8> {
    v.resize(v.len().div_ceil(8) * 8, 0);
    v
}

/// Node-local format used by the dirents leaf.
#[derive(Clone, Copy)]
struct Fmt {
    key_u64s: u8,
    bits: [u8; 6],
    offset: [u64; 6],
}

const FMT_ZERO: Fmt = Fmt {
    key_u64s: 5,
    bits: [64, 64, 32, 32, 32, 64],
    offset: [0; 6],
};

const FMT_DIRENTS: Fmt = Fmt {
    key_u64s: 3,
    bits: [16, 40, 0, 0, 0, 0],
    offset: [ROOT, 0, SNAP as u64, 0, 0, 0],
};

fn fmt_bytes(f: &Fmt) -> Vec<u8> {
    let mut b = vec![0u8; 56];
    b[0] = f.key_u64s;
    b[1] = 6;
    b[2..8].copy_from_slice(&f.bits);
    for i in 0..6 {
        b[8 + 8 * i..16 + 8 * i].copy_from_slice(&f.offset[i].to_le_bytes());
    }
    b
}

#[allow(clippy::needless_range_loop)]
fn pack_fields(f: &Fmt, vals: [u64; 6]) -> Vec<u8> {
    let words = f.key_u64s as usize;
    let mut w = vec![0u64; words];
    let mut idx = words - 1;
    let mut avail = 64u32;
    for i in 0..6 {
        let bits = u32::from(f.bits[i]);
        let v = vals[i] - f.offset[i];
        let mut need = bits;
        while need > 0 {
            if avail == 0 {
                idx -= 1;
                avail = 64;
            }
            let take = need.min(avail);
            let part = if take == 64 {
                v
            } else {
                (v >> (need - take)) & ((1u64 << take) - 1)
            };
            w[idx] |= if take == 64 {
                part
            } else {
                part << (avail - take)
            };
            avail -= take;
            need -= take;
        }
    }
    let mut out = Vec::new();
    for x in w {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

/// Encodes a key (unpacked `struct bkey`, or packed with `fmt`).
fn enc_key(k: &Key, fmt: &Fmt) -> Vec<u8> {
    let val = pad8(k.val.clone());
    if k.packed {
        let mut b = pack_fields(
            fmt,
            [
                k.inode,
                k.offset,
                u64::from(k.snapshot),
                u64::from(k.size),
                0,
                k.version,
            ],
        );
        b[0] = (fmt.key_u64s as usize + val.len() / 8) as u8;
        b[1] = 0;
        b[2] = k.ty;
        b.extend_from_slice(&val);
        return b;
    }
    let mut b = vec![0u8; 40];
    b[0] = (5 + val.len() / 8) as u8;
    b[1] = 1;
    b[2] = k.ty;
    b[4..12].copy_from_slice(&k.version.to_le_bytes());
    b[16..20].copy_from_slice(&k.size.to_le_bytes());
    b[20..24].copy_from_slice(&k.snapshot.to_le_bytes());
    b[24..32].copy_from_slice(&k.offset.to_le_bytes());
    b[32..40].copy_from_slice(&k.inode.to_le_bytes());
    b.extend_from_slice(&val);
    b
}

fn bset_magic() -> u64 {
    u64::from_le_bytes(UUID[..8].try_into().unwrap()) ^ 0x9013_5c78_b99e_07f5
}

fn jset_magic() -> u64 {
    u64::from_le_bytes(UUID[..8].try_into().unwrap()) ^ 0x2452_35c1_a362_5032
}

fn put_bpos(b: &mut [u8], o: usize, inode: u64, offset: u64, snap: u32) {
    b[o..o + 4].copy_from_slice(&snap.to_le_bytes());
    b[o + 4..o + 12].copy_from_slice(&offset.to_le_bytes());
    b[o + 12..o + 20].copy_from_slice(&inode.to_le_bytes());
}

/// A btree node with `bsets` (oldest first), all with journal sequence `jseq + i`.
fn btree_node(btree: u8, level: u8, seq: u64, jseq: u64, fmt: &Fmt, bsets: &[Vec<Key>]) -> Vec<u8> {
    let mut b = vec![0u8; NODE];
    b[16..24].copy_from_slice(&bset_magic().to_le_bytes());
    let flags: u64 = u64::from(btree & 0xF)
        | (u64::from(level) << 4)
        | (1 << 8)
        | (u64::from(btree >> 4) << 9)
        | (7 << 32);
    b[24..32].copy_from_slice(&flags.to_le_bytes());
    put_bpos(&mut b, 32, 0, 0, 0);
    put_bpos(&mut b, 52, u64::MAX, u64::MAX, u32::MAX);
    b[80..136].copy_from_slice(&fmt_bytes(fmt));
    let mut off = 0usize;
    for (i, keys) in bsets.iter().enumerate() {
        let mut data = Vec::new();
        for k in keys {
            data.extend_from_slice(&enc_key(k, fmt));
        }
        let (csum_at, bset_at) = if i == 0 { (0, 136) } else { (off, off + 16) };
        b[bset_at..bset_at + 8].copy_from_slice(&seq.to_le_bytes());
        b[bset_at + 8..bset_at + 16].copy_from_slice(&(jseq + i as u64).to_le_bytes());
        let seal = sealing();
        let csum_type: u32 = if seal.is_some() { 3 } else { 5 };
        let bflags: u32 = csum_type | (((bset_at / SECTOR) as u32) << 16);
        b[bset_at + 16..bset_at + 20].copy_from_slice(&bflags.to_le_bytes());
        b[bset_at + 20..bset_at + 22].copy_from_slice(&1300u16.to_le_bytes());
        b[bset_at + 22..bset_at + 24].copy_from_slice(&((data.len() / 8) as u16).to_le_bytes());
        let end = bset_at + 24 + data.len();
        b[bset_at + 24..end].copy_from_slice(&data);
        let from = if i == 0 { 16 } else { bset_at };
        if let Some(k) = seal {
            // bset_encrypt, then csum_vstruct over the ciphertext.
            let nonce = crypt::btree_nonce(seq, jseq + i as u64, csum_at as u64);
            let mut n = nonce;
            if i == 0 {
                k.crypt(n, &mut b[24..136]);
                n = crypt::nonce_add(n, 128);
            }
            k.crypt(n, &mut b[bset_at + 24..end]);
            let (lo, hi) = k.mac(3, nonce, &b[from..end]).unwrap();
            b[csum_at..csum_at + 8].copy_from_slice(&lo.to_le_bytes());
            b[csum_at + 8..csum_at + 16].copy_from_slice(&hi.to_le_bytes());
            off = end.div_ceil(BLOCK) * BLOCK;
            continue;
        }
        let c = crc32c(&b[from..end]);
        b[csum_at..csum_at + 8].copy_from_slice(&u64::from(c).to_le_bytes());
        off = end.div_ceil(BLOCK) * BLOCK;
    }
    b
}

// ---------------------------------------------------------------- values

fn varint(v: u64) -> Vec<u8> {
    let bits = 64 - (v | 1).leading_zeros();
    let n = bits.div_ceil(7) as usize;
    if n < 9 {
        let x = (v << n) | ((1u64 << (n - 1)) - 1);
        x.to_le_bytes()[..n].to_vec()
    } else {
        let mut o = vec![0xFF];
        o.extend_from_slice(&v.to_le_bytes());
        o
    }
}

pub struct InodeSpec {
    pub inum: u64,
    pub mode: u16,
    pub size: u64,
    pub nlink: u32,
    pub dir: u64,
    pub version: u8,
    pub generation: u64,
}

fn times(inum: u64) -> [u64; 4] {
    let t = T0_NS + inum * 1_000_000_000;
    [t + 3_000_000, t + 2_000_000, t + 1_000_000, t]
}

/// An inode key (v1 / v2 / v3).
pub fn inode_key(s: &InodeSpec) -> Key {
    let [at, ct, mt, ot] = times(s.inum);
    let sectors = s.size.div_ceil(512);
    let common_tail = |v: &mut Vec<u8>, with_size: bool| {
        for t in [at, ct, mt, ot] {
            v.extend(varint(t));
            v.extend(varint(0));
        }
        if with_size {
            v.extend(varint(s.size));
            v.extend(varint(sectors));
        }
        for x in [
            1000u64,
            1000,
            u64::from(s.nlink),
            s.generation,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ] {
            v.extend(varint(x));
        }
        v.extend(varint(s.dir));
        v.extend(varint(0x1234));
        v.extend(varint(if s.mode & 0o170_000 == 0o040_000 {
            1
        } else {
            0
        }));
        v.extend(varint(0));
    };
    let (ty, val) = match s.version {
        1 => {
            let mut v = vec![0u8; 14];
            v[0..8].copy_from_slice(&0x5eedu64.to_le_bytes());
            let flags: u32 = (25 << 24) | (1 << 31);
            v[8..12].copy_from_slice(&flags.to_le_bytes());
            v[12..14].copy_from_slice(&s.mode.to_le_bytes());
            common_tail(&mut v, true);
            (T_INODE, v)
        }
        2 => {
            let mut v = vec![0u8; 26];
            v[0..8].copy_from_slice(&3u64.to_le_bytes());
            v[8..16].copy_from_slice(&0x5eedu64.to_le_bytes());
            let flags: u64 = 25 << 24;
            v[16..24].copy_from_slice(&flags.to_le_bytes());
            v[24..26].copy_from_slice(&s.mode.to_le_bytes());
            common_tail(&mut v, true);
            (T_INODE_V2, v)
        }
        _ => {
            let mut v = vec![0u8; 48];
            v[0..8].copy_from_slice(&3u64.to_le_bytes());
            v[8..16].copy_from_slice(&0x5eedu64.to_le_bytes());
            let flags: u64 = (23 << 24) | (6 << 31) | (u64::from(s.mode) << 36);
            v[16..24].copy_from_slice(&flags.to_le_bytes());
            v[24..32].copy_from_slice(&sectors.to_le_bytes());
            v[32..40].copy_from_slice(&s.size.to_le_bytes());
            v[40..48].copy_from_slice(&1u64.to_le_bytes());
            common_tail(&mut v, false);
            (T_INODE_V3, v)
        }
    };
    key(ty, 0, s.inum, pad8(val))
}

pub fn dirent_key(dir: u64, hash: u64, target: u64, d_type: u8, name: &str) -> Key {
    let mut v = target.to_le_bytes().to_vec();
    v.push(d_type);
    v.extend_from_slice(name.as_bytes());
    key(T_DIRENT, dir, hash, pad8(v))
}

fn ptr(sector: u64) -> u64 {
    1 | (sector << 4)
}

/// Extent value for plain data at `sector` (optionally behind a no-compression crc32).
fn extent_val_plain(sector: u64, with_crc: Option<u32>) -> Vec<u8> {
    let mut v = Vec::new();
    if let Some(sectors) = with_crc {
        let lo: u32 = 2 | ((sectors - 1) << 2) | ((sectors - 1) << 9) | (5 << 24);
        let w = u64::from(lo) | (0xDEAD_BEEFu64 << 32);
        v.extend_from_slice(&w.to_le_bytes());
    }
    v.extend_from_slice(&ptr(sector).to_le_bytes());
    v
}

#[derive(Clone, Copy)]
enum Crc {
    C32,
    C64,
    C128,
}

fn extent_val_compressed(
    sector: u64,
    kind: Crc,
    csize: u32,
    usize_: u32,
    offset: u32,
    codec: u8,
) -> Vec<u8> {
    let mut v = Vec::new();
    match kind {
        Crc::C32 => {
            let lo: u32 = 2
                | ((csize - 1) << 2)
                | ((usize_ - 1) << 9)
                | (offset << 16)
                | (codec as u32) << 28;
            v.extend_from_slice(&u64::from(lo).to_le_bytes());
        }
        Crc::C64 => {
            let w: u64 = 4
                | (u64::from(csize - 1) << 3)
                | (u64::from(usize_ - 1) << 12)
                | (u64::from(offset) << 21)
                | (u64::from(codec) << 44);
            v.extend_from_slice(&w.to_le_bytes());
            v.extend_from_slice(&0u64.to_le_bytes());
        }
        Crc::C128 => {
            let w: u64 = 8
                | (u64::from(csize - 1) << 4)
                | (u64::from(usize_ - 1) << 17)
                | (u64::from(offset) << 30)
                | (u64::from(codec) << 60);
            v.extend_from_slice(&w.to_le_bytes());
            v.extend_from_slice(&[0u8; 16]);
        }
    }
    v.extend_from_slice(&ptr(sector).to_le_bytes());
    v
}

fn extent(inum: u64, start: u64, sectors: u32, val: Vec<u8>, ty: u8) -> Key {
    let mut k = key(ty, inum, start + u64::from(sectors), val);
    k.size = sectors;
    k
}

fn lz4_compress(src: &[u8]) -> Vec<u8> {
    // Greedy LZ4 block encoder (spec end-of-block rules).
    fn put_len(out: &mut Vec<u8>, mut n: usize) {
        while n >= 255 {
            out.push(255);
            n -= 255;
        }
        out.push(n as u8);
    }
    fn seq(out: &mut Vec<u8>, lits: &[u8], m: Option<(usize, usize)>) {
        let ll = lits.len();
        let ml = m.map(|(_, l)| l - 4).unwrap_or(0);
        out.push(((ll.min(15) as u8) << 4) | (ml.min(15) as u8));
        if ll >= 15 {
            put_len(out, ll - 15);
        }
        out.extend_from_slice(lits);
        if let Some((off, _)) = m {
            out.extend_from_slice(&(off as u16).to_le_bytes());
            if ml >= 15 {
                put_len(out, ml - 15);
            }
        }
    }
    let n = src.len();
    let mut out = Vec::new();
    let mut table = vec![usize::MAX; 1 << 14];
    let (mut anchor, mut i) = (0usize, 0usize);
    let rd = |p: usize| u32::from_le_bytes(src[p..p + 4].try_into().unwrap());
    if n > 12 {
        while i <= n - 12 {
            let v = rd(i);
            let h = (v.wrapping_mul(2_654_435_761) >> 18) as usize;
            let cand = table[h];
            table[h] = i;
            if cand != usize::MAX && i - cand <= 65_535 && rd(cand) == v {
                let mut len = 4;
                while i + len < n - 5 && src[cand + len] == src[i + len] {
                    len += 1;
                }
                seq(&mut out, &src[anchor..i], Some((i - cand, len)));
                i += len;
                anchor = i;
            } else {
                i += 1;
            }
        }
    }
    seq(&mut out, &src[anchor..], None);
    out
}

fn btree_ptr_val(sector: u64, seq: u64) -> Vec<u8> {
    let mut v = vec![0u8; 40];
    v[8..16].copy_from_slice(&seq.to_le_bytes());
    v[16..18].copy_from_slice(&((NODE / SECTOR) as u16).to_le_bytes());
    v.extend_from_slice(&ptr(sector).to_le_bytes());
    v
}

/// A `bkey_i` (unpacked key + value) as stored in journal / clean entries.
fn bkey_i(k: &Key) -> Vec<u8> {
    enc_key(k, &FMT_ZERO)
}

fn jset_entry(ty: u8, btree: u8, level: u8, data: &[u8]) -> Vec<u8> {
    let mut e = vec![0u8; 8];
    e[0..2].copy_from_slice(&((data.len() / 8) as u16).to_le_bytes());
    e[2] = btree;
    e[3] = level;
    e[4] = ty;
    e.extend_from_slice(data);
    e
}

fn jset(seq: u64, last_seq: u64, entries: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = entries.concat();
    let mut j = vec![0u8; 56];
    j[16..24].copy_from_slice(&jset_magic().to_le_bytes());
    j[24..32].copy_from_slice(&seq.to_le_bytes());
    j[32..36].copy_from_slice(&1300u32.to_le_bytes());
    j[36..40].copy_from_slice(&5u32.to_le_bytes());
    j[40..44].copy_from_slice(&((body.len() / 8) as u32).to_le_bytes());
    j[48..56].copy_from_slice(&last_seq.to_le_bytes());
    j.extend_from_slice(&body);
    if let Some(k) = sealing() {
        j[36..40].copy_from_slice(&3u32.to_le_bytes());
        let nonce = crypt::journal_nonce(seq);
        k.crypt(nonce, &mut j[44..]);
        let (lo, hi) = k.mac(3, nonce, &j[16..]).unwrap();
        j[0..8].copy_from_slice(&lo.to_le_bytes());
        j[8..16].copy_from_slice(&hi.to_le_bytes());
        return j;
    }
    let c = crc32c(&j[16..]);
    j[0..8].copy_from_slice(&u64::from(c).to_le_bytes());
    j
}

/// Encrypts the stored sectors of extent `k` in `img` (`bch2_encrypt_bio` under
/// `extent_nonce`) and rewrites its value as one sealed `crc64` (Poly1305/80) or, for
/// a `crc128` value, `crc128` (Poly1305/128) entry plus the pointer.
pub fn seal_extent(img: &mut [u8], key: &CryptKey, k: &mut Key, version: u64, nonce: u32) {
    use fs_bcachefs::values::{extent_entries, Entry};
    let mut stored = (k.size, k.size, 0u32, 0u8);
    let mut sector = None;
    for e in extent_entries(&k.val) {
        match e {
            Entry::Crc {
                csize,
                usize,
                offset,
                compression,
                ..
            } => stored = (csize, usize, offset, compression),
            Entry::Ptr { offset, .. } => sector = Some(offset),
            Entry::Other => {}
        }
    }
    let wide = k.val.len() == 32;
    let (cs, us, off, codec) = stored;
    let compressed = codec != 0 && codec != 5;
    let n = crypt::extent_nonce((0, version), if compressed { codec } else { 0 }, us, nonce);
    let sector = sector.unwrap();
    let at = sector as usize * SECTOR;
    let region = &mut img[at..at + cs as usize * SECTOR];
    key.crypt(n, region);
    let ty = if wide { 4 } else { 3 };
    let (lo, hi) = key.mac(ty, n, region).unwrap();
    let mut v = Vec::new();
    if wide {
        let w: u64 = 8
            | (u64::from(cs - 1) << 4)
            | (u64::from(us - 1) << 17)
            | (u64::from(off) << 30)
            | (u64::from(nonce) << 43)
            | (4u64 << 56)
            | (u64::from(codec) << 60);
        v.extend_from_slice(&w.to_le_bytes());
        v.extend_from_slice(&lo.to_le_bytes());
        v.extend_from_slice(&hi.to_le_bytes());
    } else {
        assert!(hi <= 0xFFFF);
        let w: u64 = 4
            | (u64::from(cs - 1) << 3)
            | (u64::from(us - 1) << 12)
            | (u64::from(off) << 21)
            | (u64::from(nonce) << 30)
            | (3u64 << 40)
            | (u64::from(codec) << 44)
            | (hi << 48);
        v.extend_from_slice(&w.to_le_bytes());
        v.extend_from_slice(&lo.to_le_bytes());
    }
    v.extend_from_slice(&ptr(sector).to_le_bytes());
    k.val = v;
    k.version = version;
}

fn sb_field(ty: u32, body: &[u8]) -> Vec<u8> {
    let body = pad8(body.to_vec());
    let mut f = vec![0u8; 8];
    f[0..4].copy_from_slice(&((8 + body.len()) as u32 / 8).to_le_bytes());
    f[4..8].copy_from_slice(&ty.to_le_bytes());
    f.extend_from_slice(&body);
    f
}

fn superblock(offset_sector: u64, clean: Option<&[u8]>, crypt: Option<&[u8; 40]>) -> Vec<u8> {
    let mut fields = Vec::new();
    // members_v1: one device.
    let mut m = vec![0u8; 56];
    m[0..16].copy_from_slice(&[7u8; 16]);
    m[16..24].copy_from_slice(&(NBUCKETS as u64).to_le_bytes());
    m[24..26].copy_from_slice(&3u16.to_le_bytes());
    m[26..28].copy_from_slice(&((BUCKET / SECTOR) as u16).to_le_bytes());
    m[32..40].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    fields.extend(sb_field(1, &m));
    let mut j = Vec::new();
    for b in [3u64, 4] {
        j.extend_from_slice(&b.to_le_bytes());
    }
    fields.extend(sb_field(0, &j));
    fields.extend(sb_field(7, &[1, 0, 0, 0, 0, 0, 0, 0]));
    if let Some(c) = clean {
        let mut body = vec![0u8; 16];
        body[8..16].copy_from_slice(&20u64.to_le_bytes());
        body.extend_from_slice(c);
        fields.extend(sb_field(6, &body));
    }
    if let Some(key) = crypt {
        // flags (KDF scrypt), kdf_flags (log2 N / r / p), bch_encrypted_key.
        let (n, r, p) = SCRYPT_LOG2;
        let mut body = vec![0u8; 16];
        body[8..16].copy_from_slice(
            &(u64::from(n) | (u64::from(r) << 16) | (u64::from(p) << 32)).to_le_bytes(),
        );
        body.extend_from_slice(key);
        fields.extend(sb_field(2, &body));
    }
    fields.extend(sb_field(13, &[0u8; 8]));
    fields.extend(sb_field(14, &[]));
    let mut b = vec![0u8; 752];
    b[16..18].copy_from_slice(&((1u16 << 10) | 20).to_le_bytes());
    b[18..20].copy_from_slice(&(1u16 << 10).to_le_bytes());
    b[24..40].copy_from_slice(&MAGIC);
    b[40..56].copy_from_slice(&UUID);
    b[56..72].copy_from_slice(&USER_UUID);
    b[72..80].copy_from_slice(b"testbcfs");
    b[104..112].copy_from_slice(&offset_sector.to_le_bytes());
    b[112..120].copy_from_slice(&42u64.to_le_bytes());
    b[120..122].copy_from_slice(&((BLOCK / SECTOR) as u16).to_le_bytes());
    b[122] = 0;
    b[123] = 1;
    b[124..128].copy_from_slice(&((fields.len() / 8) as u32).to_le_bytes());
    b[140..144].copy_from_slice(&1u32.to_le_bytes());
    let clean_bit = u64::from(clean.is_some());
    let flags0: u64 =
        1 | (clean_bit << 1) | (5 << 2) | (((NODE / SECTOR) as u64) << 12) | (5 << 40) | (5 << 44);
    b[144..152].copy_from_slice(&flags0.to_le_bytes());
    // Layout.
    b[240..256].copy_from_slice(&MAGIC);
    b[257] = 7;
    b[258] = 2;
    b[264..272].copy_from_slice(&8u64.to_le_bytes());
    b[272..280].copy_from_slice(&136u64.to_le_bytes());
    b.extend_from_slice(&fields);
    let c = crc32c(&b[16..]);
    b[0..8].copy_from_slice(&u64::from(c).to_le_bytes());
    b
}

fn node_sector(slot: usize) -> u64 {
    ((5 * BUCKET + slot * NODE) / SECTOR) as u64
}

fn data_sector(bucket: usize, block: usize) -> u64 {
    ((bucket * BUCKET + block * BLOCK) / SECTOR) as u64
}

pub fn build(variant: Variant) -> Fixture {
    let encrypted = matches!(
        variant,
        Variant::Encrypted | Variant::EncryptedUnsealedExtent
    );
    SEAL.with(|s| *s.borrow_mut() = encrypted.then(|| CryptKey::new(&MASTER_KEY)));
    let fx = build_inner(variant);
    SEAL.with(|s| *s.borrow_mut() = None);
    fx
}

/// A cleartext (CRC-32C, unauthenticated) dirents leaf with sequence `seq`, as
/// someone without the key could forge it.
pub fn cleartext_dirents_leaf(seq: u64, entries: &[(u64, u64, u64, u8, &str)]) -> Vec<u8> {
    assert!(sealing().is_none());
    let keys: Vec<Key> = entries
        .iter()
        .map(|&(dir, hash, target, d_type, name)| dirent_key(dir, hash, target, d_type, name))
        .collect();
    btree_node(B_DIRENTS, 0, seq, 100, &FMT_ZERO, &[keys])
}

/// Byte offset of live node `slot` (4: the dirents leaf, sequence `0xD1`).
pub fn node_offset(slot: usize) -> usize {
    node_sector(slot) as usize * SECTOR
}

fn build_inner(variant: Variant) -> Fixture {
    let seal = sealing();
    let unsealed = (variant == Variant::EncryptedUnsealedExtent).then_some(4098u64);
    let subvols = variant == Variant::Subvolumes;
    let reused = variant == Variant::ReusedInode;
    let mut next_version = 0x1_0000u64;
    // Seals the data extents among `keys` of an encrypted image (a no-op otherwise).
    let mut seal_keys = |img: &mut Vec<u8>, keys: Vec<Key>| -> Vec<Key> {
        keys.into_iter()
            .map(|mut k| {
                if unsealed == Some(k.inode) {
                    return k;
                }
                if let (Some(key), T_EXTENT) = (&seal, k.ty) {
                    next_version += 1;
                    // Exercise the CRC nonce (a keystream offset) on some extents.
                    let nonce = if next_version.is_multiple_of(3) { 5 } else { 0 };
                    seal_extent(img, key, &mut k, next_version, nonce);
                }
                k
            })
            .collect()
    };
    let mut img = vec![0u8; NBUCKETS * BUCKET];
    let mut files = BTreeMap::new();
    let put = |img: &mut Vec<u8>, sector: u64, data: &[u8]| {
        let o = sector as usize * SECTOR;
        img[o..o + data.len()].copy_from_slice(data);
    };
    const DIR: u16 = 0o040_755;
    const REG: u16 = 0o100_644;
    const LNK: u16 = 0o120_777;

    // ---- Data.
    let readme = b"bcachefs readme: checksummed, uncompressed.\n".repeat(20);
    put(&mut img, data_sector(10, 0), &readme);
    files.insert("/docs/readme.txt".to_string(), readme.clone());

    let big_size = 56 * 512 - 300;
    let big = pattern(9, big_size);
    // e1: plain, sectors 0..16.
    put(&mut img, data_sector(11, 0), &big[..16 * 512]);
    // e2: lz4, sectors 16..32.
    let lz = lz4_compress(&big[16 * 512..32 * 512]);
    let lz_cs = lz.len().div_ceil(512) as u32;
    put(&mut img, data_sector(12, 0), &lz);
    // e3: zstd, 24 sectors uncompressed, live part = [8, 24) -> file sectors 32..48.
    let mut z_plain = pattern(77, 8 * 512);
    z_plain.extend_from_slice(&big[32 * 512..48 * 512]);
    let zf = ruzstd::encoding::compress_to_vec(
        &z_plain[..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let mut z = (zf.len() as u32).to_le_bytes().to_vec();
    z.extend_from_slice(&zf);
    let z_cs = z.len().div_ceil(512) as u32;
    put(&mut img, data_sector(13, 0), &z);
    // e4: gzip (raw deflate), sectors 48..56.
    let mut g_plain = big[48 * 512..].to_vec();
    g_plain.resize(8 * 512, 0);
    let g = miniz_oxide::deflate::compress_to_vec(&g_plain, 6);
    let g_cs = g.len().div_ceil(512) as u32;
    put(&mut img, data_sector(14, 0), &g);
    files.insert("/docs/big.bin".to_string(), big.clone());

    let inline = b"tiny inline file stored in the extents btree\n\0\0\0\0\0".to_vec();
    files.insert("/docs/inline.txt".to_string(), inline[..46].to_vec());
    let target = b"readme.txt".to_vec();
    let v1 = b"inode v1 with new varints".to_vec();
    put(&mut img, data_sector(10, 2), &v1);
    files.insert("/docs/v1.txt".to_string(), v1.clone());
    let v2 = b"inode v2".to_vec();
    put(&mut img, data_sector(10, 3), &v2);
    files.insert("/docs/v2.txt".to_string(), v2.clone());
    let mut photos = Vec::new();
    for (k, n) in ["a.jpg", "b.jpg", "c.jpg"].iter().enumerate() {
        let d = pattern(30 + k as u8, 3000 + k * 100);
        put(&mut img, data_sector(16, k), &d);
        files.insert(format!("/photos/{n}"), d.clone());
        photos.push((4103 + k as u64, *n, d));
    }
    let old = pattern(110, 2000);
    put(&mut img, data_sector(17, 0), &old);
    files.insert("old".to_string(), old.clone());
    let jnew = b"written after the last btree update".to_vec();
    files.insert("journal_new".to_string(), jnew.clone());
    let ancient = pattern(112, 1500);
    put(&mut img, data_sector(18, 0), &ancient);
    files.insert("ancient".to_string(), ancient.clone());

    // ---- Extents leaf (slot 0): bset 1 has old.txt's extent, bset 2 deletes it.
    let mut ex1 = vec![
        extent(
            4098,
            0,
            2,
            extent_val_plain(data_sector(10, 0), Some(8)),
            T_EXTENT,
        ),
        extent(
            4099,
            0,
            16,
            extent_val_plain(data_sector(11, 0), None),
            T_EXTENT,
        ),
        extent(
            4099,
            16,
            16,
            extent_val_compressed(data_sector(12, 0), Crc::C32, lz_cs, 16, 0, 3),
            T_EXTENT,
        ),
        extent(
            4099,
            32,
            16,
            extent_val_compressed(data_sector(13, 0), Crc::C64, z_cs, 24, 8, 4),
            T_EXTENT,
        ),
        extent(
            4099,
            48,
            8,
            extent_val_compressed(data_sector(14, 0), Crc::C128, g_cs, 8, 0, 2),
            T_EXTENT,
        ),
        extent(4100, 0, 1, inline.clone(), T_INLINE),
        extent(4101, 0, 1, target.clone(), T_INLINE),
    ];
    for (inum, _, d) in &photos {
        let k = inum - 4103;
        ex1.push(extent(
            *inum,
            0,
            d.len().div_ceil(512) as u32,
            extent_val_plain(data_sector(16, k as usize), None),
            T_EXTENT,
        ));
    }
    ex1.push(extent(
        4106,
        0,
        1,
        extent_val_plain(data_sector(10, 2), None),
        T_EXTENT,
    ));
    ex1.push(extent(
        4107,
        0,
        1,
        extent_val_plain(data_sector(10, 3), None),
        T_EXTENT,
    ));
    ex1.push(extent(
        4110,
        0,
        4,
        extent_val_plain(data_sector(17, 0), None),
        T_EXTENT,
    ));
    if subvols {
        let ov = override_data();
        put(&mut img, data_sector(40, 0), &ov);
        let mut k = extent(
            4099,
            8,
            16,
            extent_val_plain(data_sector(40, 0), None),
            T_EXTENT,
        );
        k.snapshot = SNAP - 4;
        ex1.push(k);
        put(&mut img, data_sector(41, 0), INSIDE);
        let mut k = extent(
            4201,
            0,
            1,
            extent_val_plain(data_sector(41, 0), None),
            T_EXTENT,
        );
        k.snapshot = SNAP - 2;
        ex1.push(k);
    }
    let ex1 = seal_keys(&mut img, ex1);
    // old.txt's extent is deleted in bset 2 (and, with `reused`, its inode number
    // gets a new one-sector extent first: keys sort by end position).
    let mut del = extent(4110, 0, 4, Vec::new(), T_WHITEOUT);
    del.size = 0;
    let ex2 = if reused {
        put(&mut img, data_sector(42, 0), REUSED);
        let mut v = seal_keys(
            &mut img,
            vec![extent(
                4110,
                0,
                1,
                extent_val_plain(data_sector(42, 0), None),
                T_EXTENT,
            )],
        );
        v.push(del);
        v
    } else {
        vec![del]
    };
    let extents_node = btree_node(B_EXTENTS, 0, 0xE1, 100, &FMT_ZERO, &[ex1, ex2]);

    // ---- Inodes: interior (slot 1) -> leaf A (slot 2), leaf B (slot 3, 2 bsets).
    let ino = |inum: u64, mode: u16, size: u64, nlink: u32, dir: u64, version: u8| {
        inode_key(&InodeSpec {
            inum,
            mode,
            size,
            nlink,
            dir,
            version,
            generation: 7,
        })
    };
    let leaf_a = vec![
        ino(ROOT, DIR, 0, 0, 0, 3),
        ino(4097, DIR, 0, 0, ROOT, 3),
        ino(4098, REG, readme.len() as u64, 0, 4097, 3),
        ino(4099, REG, big_size as u64, 0, 4097, 3),
    ];
    let mut leaf_b1 = vec![
        ino(4100, REG, 46, 0, 4097, 3),
        ino(4101, LNK, target.len() as u64, 0, 4097, 3),
        ino(4102, DIR, 0, 0, ROOT, 3),
    ];
    for (inum, _, d) in &photos {
        leaf_b1.push(ino(*inum, REG, d.len() as u64, 0, 4102, 3));
    }
    leaf_b1.push(ino(4106, REG, v1.len() as u64, 0, 4097, 1));
    leaf_b1.push(ino(4107, REG, v2.len() as u64, 0, 4097, 2));
    leaf_b1.push(ino(4110, REG, old.len() as u64, 0, 4097, 3));
    if subvols {
        let mut d = ino(4200, DIR, 0, 0, 0, 3);
        d.snapshot = SNAP - 2;
        let mut f = ino(4201, REG, INSIDE.len() as u64, 0, 4200, 3);
        f.snapshot = SNAP - 2;
        leaf_b1.push(d);
        leaf_b1.push(f);
    }
    let leaf_b2 = if reused {
        vec![inode_key(&InodeSpec {
            inum: 4110,
            mode: REG,
            size: REUSED.len() as u64,
            nlink: 0,
            dir: 4097,
            version: 3,
            generation: 8,
        })]
    } else {
        vec![key(T_DELETED, 0, 4110, Vec::new())]
    };
    let ia = btree_node(B_INODES, 0, 0xA1, 100, &FMT_ZERO, &[leaf_a]);
    let ib = btree_node(B_INODES, 0, 0xB1, 100, &FMT_ZERO, &[leaf_b1, leaf_b2]);
    let mut pa = key(T_BTREE_PTR_V2, 0, 4099, btree_ptr_val(node_sector(2), 0xA1));
    pa.snapshot = SNAP;
    let mut pb = key(
        T_BTREE_PTR_V2,
        u64::MAX,
        u64::MAX,
        btree_ptr_val(node_sector(3), 0xB1),
    );
    pb.snapshot = u32::MAX;
    let interior = btree_node(B_INODES, 1, 0x11, 100, &FMT_ZERO, &[vec![pa, pb]]);

    // ---- Dirents leaf (slot 4): packed keys; bset 2 whiteouts old.txt.
    let mut d1 = vec![
        dirent_key(ROOT, 0x100, 4097, 4, "docs"),
        dirent_key(ROOT, 0x200, 4102, 4, "photos"),
        dirent_key(4097, 0x110, 4098, 8, "readme.txt"),
        dirent_key(4097, 0x120, 4099, 8, "big.bin"),
        dirent_key(4097, 0x130, 4100, 8, "inline.txt"),
        dirent_key(4097, 0x140, 4101, 10, "link"),
        dirent_key(4097, 0x150, 4106, 8, "v1.txt"),
        dirent_key(4097, 0x160, 4107, 8, "v2.txt"),
        dirent_key(4097, 0x170, 4110, 8, "old.txt"),
    ];
    for (k, (inum, n, _)) in photos.iter().enumerate() {
        d1.push(dirent_key(4102, 0x300 + k as u64, *inum, 8, n));
    }
    for k in d1.iter_mut() {
        k.packed = true;
    }
    // Another snapshot's view (not an ancestor of the main subvolume): ignored.
    let mut other = dirent_key(4097, 0x180, 4098, 8, "snapshot_only.txt");
    other.snapshot = SNAP - 1;
    d1.push(other);
    if subvols {
        d1.push(dirent_key(ROOT, 0x700, 2, 16, "sub"));
        d1.push(dirent_key(ROOT, 0x710, 3, 16, "snap"));
        let mut inside = dirent_key(4200, 0x720, 4201, 8, "inside.txt");
        inside.snapshot = SNAP - 2;
        d1.push(inside);
    }
    let mut wo = key(T_HASH_WHITEOUT, 4097, 0x170, Vec::new());
    wo.packed = true;
    let mut d2 = vec![wo];
    if reused {
        let mut n = dirent_key(4097, 0x190, 4110, 8, "new.txt");
        n.packed = true;
        d2.push(n);
    }
    let dirents_node = btree_node(B_DIRENTS, 0, 0xD1, 100, &FMT_DIRENTS, &[d1, d2]);

    // ---- Subvolumes (slot 5) and snapshots (slot 6).
    let subvol = |id: u64, snap: u32, root: u64| {
        let mut sv = vec![0u8; 16];
        sv[4..8].copy_from_slice(&snap.to_le_bytes());
        sv[8..16].copy_from_slice(&root.to_le_bytes());
        let mut k = key(T_SUBVOL, 0, id, sv);
        k.snapshot = 0;
        k
    };
    let snapshot = |id: u32, parent: u32, subvol: u32| {
        let mut sn = vec![0u8; 24];
        sn[4..8].copy_from_slice(&parent.to_le_bytes());
        sn[16..20].copy_from_slice(&subvol.to_le_bytes());
        let mut k = key(T_SNAPSHOT, 0, u64::from(id), sn);
        k.snapshot = 0;
        k
    };
    let (svks, snks) = if subvols {
        (
            vec![
                subvol(1, SNAP - 4, ROOT),
                subvol(2, SNAP - 2, 4200),
                subvol(3, SNAP - 3, ROOT),
            ],
            vec![
                snapshot(SNAP - 4, SNAP, 1),
                snapshot(SNAP - 3, SNAP, 3),
                snapshot(SNAP - 2, 0, 2),
                snapshot(SNAP, 0, 0),
            ],
        )
    } else {
        (vec![subvol(1, SNAP, ROOT)], vec![snapshot(SNAP, 0, 1)])
    };
    let subvols_node = btree_node(B_SUBVOLS, 0, 0x51, 100, &FMT_ZERO, &[svks]);
    let snapshots_node = btree_node(B_SNAPSHOTS, 0, 0x52, 100, &FMT_ZERO, &[snks]);

    for (slot, n) in [
        (0usize, &extents_node),
        (1, &interior),
        (2, &ia),
        (3, &ib),
        (4, &dirents_node),
        (5, &subvols_node),
        (6, &snapshots_node),
    ] {
        put(&mut img, node_sector(slot), n);
    }

    // ---- Orphaned old leaves (bucket 20).
    let lost = pattern(120, 5000);
    put(&mut img, data_sector(30, 0), &lost);
    files.insert("lost".to_string(), lost.clone());
    let inner = b"inline data of a file in a deleted directory".to_vec();
    files.insert("inner".to_string(), inner.clone());
    let od = btree_node(
        B_DIRENTS,
        0,
        0x0D,
        50,
        &FMT_ZERO,
        &[vec![
            dirent_key(ROOT, 0x400, 4121, 4, "old_dir"),
            dirent_key(4097, 0x410, 4120, 8, "lost_photo.jpg"),
            dirent_key(4121, 0x420, 4122, 8, "inner.txt"),
        ]],
    );
    let oi = btree_node(
        B_INODES,
        0,
        0x0E,
        50,
        &FMT_ZERO,
        &[vec![
            ino(4120, REG, lost.len() as u64, 0, 4097, 3),
            ino(4121, DIR, 0, 0, ROOT, 3),
            ino(4122, REG, inner.len() as u64, 0, 4121, 2),
        ]],
    );
    let oe = btree_node(
        B_EXTENTS,
        0,
        0x0F,
        50,
        &FMT_ZERO,
        &[seal_keys(
            &mut img,
            vec![
                extent(
                    4120,
                    0,
                    10,
                    extent_val_plain(data_sector(30, 0), None),
                    T_EXTENT,
                ),
                extent(4122, 0, 1, inner.clone(), T_INLINE),
            ],
        )],
    );
    let ob = (ORPHAN_BUCKET * BUCKET / SECTOR) as u64;
    put(&mut img, ob, &od);
    put(&mut img, ob + 32, &oi);
    put(&mut img, ob + 64, &oe);

    // ---- Roots.
    let root_entry = |btree: u8, level: u8, slot: usize, seq: u64| {
        let mut k = key(
            T_BTREE_PTR_V2,
            u64::MAX,
            u64::MAX,
            btree_ptr_val(node_sector(slot), seq),
        );
        k.snapshot = u32::MAX;
        jset_entry(1, btree, level, &bkey_i(&k))
    };
    let roots = vec![
        root_entry(B_EXTENTS, 0, 0, 0xE1),
        root_entry(B_INODES, 1, 1, 0x11),
        root_entry(B_DIRENTS, 0, 4, 0xD1),
        root_entry(B_SUBVOLS, 0, 5, 0x51),
        root_entry(B_SNAPSHOTS, 0, 6, 0x52),
    ];

    // ---- Journal: seq 10 (old history), 18, 19, 20 (newest, last_seq 18).
    let keys_entry = |btree: u8, keys: &[Key]| {
        let data: Vec<u8> = keys.iter().flat_map(bkey_i).collect();
        jset_entry(0, btree, 0, &data)
    };
    let j10 = jset(
        10,
        5,
        &[
            keys_entry(
                B_DIRENTS,
                &[dirent_key(4097, 0x500, 4112, 8, "ancient.txt")],
            ),
            keys_entry(
                B_INODES,
                &[ino(4112, REG, ancient.len() as u64, 0, 4097, 3)],
            ),
            keys_entry(
                B_EXTENTS,
                &seal_keys(
                    &mut img,
                    vec![extent(
                        4112,
                        0,
                        3,
                        extent_val_plain(data_sector(18, 0), None),
                        T_EXTENT,
                    )],
                ),
            ),
        ],
    );
    let mut j20_entries = roots.clone();
    j20_entries.push(keys_entry(
        B_DIRENTS,
        &[dirent_key(4097, 0x600, 4111, 8, "journal_new.txt")],
    ));
    j20_entries.push(keys_entry(
        B_INODES,
        &[ino(4111, REG, jnew.len() as u64, 0, 4097, 3)],
    ));
    j20_entries.push(keys_entry(
        B_EXTENTS,
        &[extent(4111, 0, 1, jnew.clone(), T_INLINE)],
    ));
    let j18 = jset(18, 10, &roots);
    let j19 = jset(19, 18, &roots);
    let j20 = jset(20, 18, &j20_entries);
    let mut jpos = 3 * BUCKET;
    for j in [&j10, &j18, &j19, &j20] {
        img[jpos..jpos + j.len()].copy_from_slice(j);
        jpos += j.len().div_ceil(BLOCK) * BLOCK;
    }

    // ---- Superblocks and layout.
    let clean_body: Option<Vec<u8>> = match variant {
        Variant::Unclean => None,
        _ => Some(roots.concat()),
    };
    let wrapped = seal
        .is_some()
        .then(|| crypt::wrap_key(&UUID, &user_key(PASSPHRASE), &MASTER_KEY));
    let sb = superblock(8, clean_body.as_deref(), wrapped.as_ref());
    put(&mut img, 8, &sb);
    let sb2 = superblock(136, clean_body.as_deref(), wrapped.as_ref());
    put(&mut img, 136, &sb2);
    let layout = sb[240..752].to_vec();
    put(&mut img, 7, &layout[..512]);
    Fixture {
        image: img,
        files,
        variant,
    }
}
