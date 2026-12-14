//! Deterministic property-based and structure-aware fuzz tests for the APFS driver.
//!
//! Every case is generated from a seed by the small [`SplitMix64`] PRNG below, so a
//! failure reproduces exactly (the seed is part of every assertion message) and the suite
//! needs no extra dependencies. The properties:
//!
//! 1. Mutating container superblocks, checkpoint descriptors and maps, object-map and
//!    file-system B-tree nodes, the space manager and keybags (bit flips, length fields
//!    blown up to `u32::MAX` / `u64::MAX`, misaligned writes, zeroed headers, pointer
//!    confusion, truncated images) never panics, never hangs and keeps device reads
//!    bounded through `open`, both scan depths, the allocation bitmap and entry reads.
//! 2. Self-referential and 2/3-node cycles in B-tree child pointers, object-map
//!    mappings and directory parent chains always terminate.
//! 3. `decmpfs` files (zlib, LZVN, LZFSE, uncompressed; inline and resource fork)
//!    round-trip bit for bit. Damaged streams fail cleanly: zlib (which carries a
//!    checksum) never returns damaged data, truncation never returns wrong data, and the
//!    unchecked formats never return more or less than the file's size. Lying sizes
//!    (up to `u64::MAX`) never overflow a buffer, and compressed formats never return
//!    anything but real file data under them.
//! 4. FileVault volumes return exact plaintext with the right password or recovery key
//!    (randomized sizes, alignments and tweaks); wrong credentials and tampered keybags
//!    fail cleanly, and an unlock that succeeds always yields the exact plaintext.
//! 5. Orphaned-metadata recovery does not depend on the order leaves are found in (for
//!    histories that agree on one folder hierarchy) or on checkpoint slot order; it ends
//!    on every inode's newest version, re-sends an entry only when it improves (or
//!    follows its parent), keeps the stream consistent even when versions disagree
//!    cyclically, and never leaks orphans between volumes.
#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod common;

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use bib_fs::conformance::{check_stream_events, ChunkedSweep, TestMountedExt};
use bib_fs::stream::{content_fingerprint, is_orphan_path};
use bib_fs::{
    BibFsError, EntryKind, EntrySource, FilesystemDriver, FsEntry, MountedFs, ScanEvent, ScanMode,
    ScanOptions, UnlockCredentials, ORPHAN_DIR,
};
use common::{align8, encode_omap_phys, encode_vol_sb, put_obj, put_u16, put_u32, put_u64, BS};
use fs_apfs::checksum::set_block_checksum;
use fs_apfs::crypto::{aes_wrap, pbkdf2_sha256, XtsKey};
use fs_apfs::decmpfs::DECMPFS_CHUNK_SIZE;
use fs_apfs::keybag::{
    encode_key_blob, KeyBlob, APFS_KEYBAG_VERSION, KB_TAG_VOLUME_KEY,
    KB_TAG_VOLUME_PASSPHRASE_HINT, KB_TAG_VOLUME_UNLOCK_RECORDS, PERSONAL_RECOVERY_KEY_UUID,
};
use fs_apfs::types::{
    ino, ino_ext, inode_flags, j_type, obj_type, InodeVal, JKey, APFS_FS_ONEKEY,
    BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTOFF_INVALID, BTREE_INFO_SIZE,
    BTREE_NODE_HEADER_SIZE, CHECKPOINT_MAP_LAST, DECMPFS_EA_NAME, FEXT_CRYPTO_ID_IS_TWEAK,
    NX_MAGIC, OMAP_VAL_ENCRYPTED, RESOURCE_FORK_EA_NAME, SYMLINK_EA_NAME, S_IFDIR, S_IFLNK,
    S_IFREG, UF_COMPRESSED, XATTR_DATA_EMBEDDED, XATTR_DATA_STREAM,
};
use fs_apfs::volume::{reader_from_decmpfs, ResourceFork};
use fs_apfs::{ApfsDriver, BlockDevice, MemoryBlockDevice};

// ---------------------------------------------------------------------------------------
// Deterministic randomness
// ---------------------------------------------------------------------------------------

/// SplitMix64 (Steele, Lea and Flood), the seeding generator of the xoshiro family:
/// tiny, fast and statistically sound enough for test-case generation.
#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value in `0..n` (`0` when `n == 0`).
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    fn index(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }

    /// Value in `lo..=hi`.
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.index(i + 1);
            v.swap(i, j);
        }
    }

    fn pick<T: Copy>(&mut self, s: &[T]) -> T {
        s[self.index(s.len())]
    }
}

/// File content of `len` bytes in one of several shapes (incompressible, constant,
/// text-like, short repeating patterns, text with noise).
fn payload(rng: &mut SplitMix64, len: usize) -> Vec<u8> {
    const WORDS: &[&[u8]] = &[
        b"apfs ",
        b"inode ",
        b"extent ",
        b"volume ",
        b"the ",
        b"recovery ",
        b"checkpoint ",
        b"\n",
        b"0123456789 ",
        b"object map ",
    ];
    match rng.below(5) {
        0 => rng.bytes(len),
        1 => vec![rng.next_u64() as u8; len],
        2 | 4 => {
            let noisy = rng.chance(50);
            let mut out = Vec::with_capacity(len + 16);
            while out.len() < len {
                out.extend_from_slice(rng.pick(WORDS));
                if noisy && rng.chance(10) {
                    out.push(rng.next_u64() as u8);
                }
            }
            out.truncate(len);
            out
        }
        _ => {
            let n = 1 + rng.index(24);
            let pat = rng.bytes(n);
            pat.iter().copied().cycle().take(len).collect()
        }
    }
}

// ---------------------------------------------------------------------------------------
// Bounded I/O and hang detection
// ---------------------------------------------------------------------------------------

/// Device reads permitted per byte of image (whole-image passes) before a run counts as
/// unbounded I/O: open, both scan depths (each sweeping the container once), history
/// scans, the bitmap and entry reads stay far below this.
const READ_PASSES: u64 = 48;
/// Largest single read request accepted (a request this big means a size field was
/// trusted without a bound).
const MAX_REQUEST: u64 = 64 << 20;

/// A [`MemoryBlockDevice`] that counts what is read from it and fails every read once a
/// byte budget is spent, so a runaway I/O loop ends (and is reported) instead of hanging.
struct CountingBlockDevice {
    inner: MemoryBlockDevice,
    budget: u64,
    bytes: AtomicU64,
    calls: AtomicU64,
    max_request: AtomicU64,
    tripped: AtomicBool,
}

impl CountingBlockDevice {
    fn new(image: Vec<u8>, budget: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBlockDevice::new(image),
            budget,
            bytes: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            max_request: AtomicU64::new(0),
            tripped: AtomicBool::new(false),
        })
    }

    fn stats(&self) -> IoStats {
        IoStats {
            bytes: self.bytes.load(Ordering::Relaxed),
            calls: self.calls.load(Ordering::Relaxed),
            max_request: self.max_request.load(Ordering::Relaxed),
        }
    }
}

impl BlockDevice for CountingBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.max_request
            .fetch_max(buf.len() as u64, Ordering::Relaxed);
        if self.bytes.load(Ordering::Relaxed) > self.budget {
            self.tripped.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("read budget exhausted"));
        }
        let n = self.inner.read_at(offset, buf)?;
        self.bytes.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct IoStats {
    bytes: u64,
    calls: u64,
    max_request: u64,
}

/// Runs `f` on its own thread and fails the test if it has not finished within
/// `limit`: an infinite loop becomes a test failure instead of a hung test run. Panics
/// inside `f` propagate unchanged.
fn watchdog<F: FnOnce() + Send + 'static>(label: &str, limit: Duration, f: F) {
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name(label.to_string())
        .spawn(move || {
            f();
            let _ = tx.send(());
        })
        .unwrap();
    match rx.recv_timeout(limit) {
        Ok(()) => handle.join().unwrap(),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(p) = handle.join() {
                std::panic::resume_unwind(p);
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("{label}: still running after {limit:?} (hang)")
        }
    }
}

const WATCHDOG: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------------------
// On-disk record encoders
// ---------------------------------------------------------------------------------------

type Rec = (Vec<u8>, Vec<u8>);

const BASE_TIME: u64 = 1_700_000_000_000_000_000;

fn jkey(obj_id: u64, kind: u8) -> u64 {
    JKey { obj_id, kind }.to_raw()
}

/// One inode record (`j_inode_key_t` / `j_inode_val_t` with name and data-stream
/// extended fields).
#[derive(Debug, Clone)]
struct Ino {
    id: u64,
    parent: u64,
    private_id: u64,
    name: Option<String>,
    mode: u16,
    /// Data-stream size (`None`: no `INO_EXT_TYPE_DSTREAM` field).
    size: Option<u64>,
    internal_flags: u64,
    bsd_flags: u32,
    uncompressed_size: u64,
    change_time: u64,
}

impl Ino {
    fn dir(id: u64, parent: u64, name: &str) -> Self {
        Self {
            id,
            parent,
            private_id: id,
            name: Some(name.to_string()),
            mode: S_IFDIR | 0o755,
            size: None,
            internal_flags: 0,
            bsd_flags: 0,
            uncompressed_size: 0,
            change_time: BASE_TIME,
        }
    }

    fn file(id: u64, parent: u64, name: &str, size: u64) -> Self {
        Self {
            mode: S_IFREG | 0o644,
            size: Some(size),
            ..Self::dir(id, parent, name)
        }
    }

    /// A transparently compressed file of `len` uncompressed bytes.
    fn compressed(id: u64, parent: u64, name: &str, len: u64) -> Self {
        Self {
            size: None,
            bsd_flags: UF_COMPRESSED,
            internal_flags: inode_flags::HAS_UNCOMPRESSED_SIZE,
            uncompressed_size: len,
            ..Self::file(id, parent, name, 0)
        }
    }

    fn symlink(id: u64, parent: u64, name: &str) -> Self {
        Self {
            mode: S_IFLNK | 0o755,
            size: None,
            ..Self::dir(id, parent, name)
        }
    }

    fn record(&self) -> Rec {
        let key = jkey(self.id, j_type::INODE).to_le_bytes().to_vec();
        let mut xfields: Vec<(u8, Vec<u8>)> = Vec::new();
        if let Some(name) = &self.name {
            let mut nb = name.as_bytes().to_vec();
            nb.push(0);
            xfields.push((ino_ext::NAME, nb));
        }
        if let Some(sz) = self.size {
            let mut ds = vec![0u8; 40];
            put_u64(&mut ds, 0, sz);
            put_u64(&mut ds, 8, sz.div_ceil(BS as u64).saturating_mul(BS as u64));
            xfields.push((ino_ext::DSTREAM, ds));
        }
        let mut xf_data = Vec::new();
        for (_, d) in &xfields {
            xf_data.extend_from_slice(d);
            xf_data.resize(align8(xf_data.len()), 0);
        }
        let xf_off = InodeVal::XFIELDS_OFFSET;
        let mut val = vec![0u8; xf_off + 4 + xfields.len() * 4 + xf_data.len()];
        put_u64(&mut val, 0, self.parent);
        put_u64(&mut val, 8, self.private_id);
        put_u64(&mut val, 16, BASE_TIME);
        put_u64(&mut val, 24, BASE_TIME);
        put_u64(&mut val, 32, self.change_time);
        put_u64(&mut val, 40, BASE_TIME);
        put_u64(&mut val, 48, self.internal_flags);
        put_u32(&mut val, 56, 1);
        put_u32(&mut val, 68, self.bsd_flags);
        put_u16(&mut val, 80, self.mode);
        put_u64(&mut val, 84, self.uncompressed_size);
        put_u16(&mut val, xf_off, xfields.len() as u16);
        put_u16(&mut val, xf_off + 2, xf_data.len() as u16);
        for (i, (t, d)) in xfields.iter().enumerate() {
            let h = xf_off + 4 + i * 4;
            val[h] = *t;
            put_u16(&mut val, h + 2, d.len() as u16);
        }
        let data_start = xf_off + 4 + xfields.len() * 4;
        val[data_start..].copy_from_slice(&xf_data);
        (key, val)
    }
}

/// `j_file_extent` record: `len` bytes of stream `stream` at `logical`, stored at block
/// `phys`, encrypted with tweak base `crypto_id` (0: unencrypted).
fn extent_rec(stream: u64, logical: u64, len: u64, phys: u64, crypto_id: u64) -> Rec {
    let mut key = vec![0u8; 16];
    put_u64(&mut key, 0, jkey(stream, j_type::FILE_EXTENT));
    put_u64(&mut key, 8, logical);
    let mut val = vec![0u8; 24];
    let flags = if crypto_id != 0 {
        u64::from(FEXT_CRYPTO_ID_IS_TWEAK) << 56
    } else {
        0
    };
    put_u64(&mut val, 0, len | flags);
    put_u64(&mut val, 8, phys);
    put_u64(&mut val, 16, crypto_id);
    (key, val)
}

fn xattr_key(ino: u64, name: &str) -> Vec<u8> {
    let mut key = jkey(ino, j_type::XATTR).to_le_bytes().to_vec();
    key.extend_from_slice(&(name.len() as u16 + 1).to_le_bytes());
    key.extend_from_slice(name.as_bytes());
    key.push(0);
    key
}

fn xattr_embedded(ino: u64, name: &str, data: &[u8]) -> Rec {
    let mut val = vec![0u8; 4];
    put_u16(&mut val, 0, XATTR_DATA_EMBEDDED);
    put_u16(&mut val, 2, data.len() as u16);
    val.extend_from_slice(data);
    (xattr_key(ino, name), val)
}

fn xattr_stream(ino: u64, name: &str, stream: u64, size: u64) -> Rec {
    let mut val = vec![0u8; 4 + 48];
    put_u16(&mut val, 0, XATTR_DATA_STREAM);
    put_u16(&mut val, 2, 48);
    put_u64(&mut val, 4, stream);
    put_u64(&mut val, 12, size);
    put_u64(&mut val, 20, size.div_ceil(BS as u64) * BS as u64);
    (xattr_key(ino, name), val)
}

fn phys_ext_rec(start: u64, blocks: u64, owner: u64) -> Rec {
    let key = jkey(start, j_type::EXTENT).to_le_bytes().to_vec();
    let mut val = vec![0u8; 20];
    put_u64(&mut val, 0, blocks);
    put_u64(&mut val, 8, owner);
    put_u32(&mut val, 16, 1);
    (key, val)
}

/// File-system tree key order: object id, record type, then the type's own key.
fn rec_order(a: &Rec, b: &Rec) -> CmpOrdering {
    let head = |k: &[u8]| {
        let raw = u64::from_le_bytes(k[..8].try_into().unwrap());
        (raw & 0x0fff_ffff_ffff_ffff, raw >> 60)
    };
    let (ha, hb) = (head(&a.0), head(&b.0));
    ha.cmp(&hb).then_with(|| {
        if ha.1 == u64::from(j_type::FILE_EXTENT) && a.0.len() >= 16 && b.0.len() >= 16 {
            let la = u64::from_le_bytes(a.0[8..16].try_into().unwrap());
            let lb = u64::from_le_bytes(b.0[8..16].try_into().unwrap());
            la.cmp(&lb)
        } else {
            a.0[8..].cmp(&b.0[8..])
        }
    })
}

// ---------------------------------------------------------------------------------------
// Node encoders
// ---------------------------------------------------------------------------------------

/// A variable-size B-tree node (file-system, extent-reference trees): a leaf when
/// `level == 0`, otherwise an index node whose values are 8-byte child object ids.
fn var_node(
    oid: u64,
    xid: u64,
    storage_and_subtype: (u32, u32),
    is_root: bool,
    level: u16,
    entries: &[Rec],
) -> Vec<u8> {
    let (storage, subtype) = storage_and_subtype;
    let mut b = vec![0u8; BS];
    let otype = if is_root {
        obj_type::BTREE
    } else {
        obj_type::BTREE_NODE
    } | storage;
    put_obj(&mut b, oid, xid, otype, subtype);
    let flags = if level == 0 { BTNODE_LEAF } else { 0 } | if is_root { BTNODE_ROOT } else { 0 };
    let toc_len = entries.len().div_ceil(8).max(1) * 64;
    let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
    let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
    let mut koff = 0usize;
    let mut voff = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        b[key_area + koff..key_area + koff + k.len()].copy_from_slice(k);
        let new_voff = voff + align8(v.len());
        b[val_end - new_voff..val_end - new_voff + v.len()].copy_from_slice(v);
        let t = BTREE_NODE_HEADER_SIZE + i * 8;
        put_u16(&mut b, t, koff as u16);
        put_u16(&mut b, t + 2, k.len() as u16);
        put_u16(&mut b, t + 4, new_voff as u16);
        put_u16(&mut b, t + 6, v.len() as u16);
        koff += align8(k.len());
        voff = new_voff;
    }
    assert!(key_area + koff <= val_end - voff, "node {oid} overflows");
    put_u16(&mut b, 32, flags);
    put_u16(&mut b, 34, level);
    put_u32(&mut b, 36, entries.len() as u32);
    put_u16(&mut b, 42, toc_len as u16);
    put_u16(&mut b, 44, koff as u16);
    put_u16(&mut b, 46, (val_end - voff - (key_area + koff)) as u16);
    put_u16(&mut b, 48, BTOFF_INVALID);
    put_u16(&mut b, 52, BTOFF_INVALID);
    if is_root {
        put_u32(&mut b, val_end + 4, BS as u32);
        put_u64(&mut b, val_end + 24, entries.len() as u64);
        put_u64(&mut b, val_end + 32, 1);
    }
    set_block_checksum(&mut b);
    b
}

/// One object-map entry: `(oid, xid, flags, paddr)`.
type OmapEntry = (u64, u64, u32, u64);

/// A physical object-map B-tree node (fixed 16-byte keys and values). Leaves map
/// `(oid, xid)` to `(flags, size, paddr)`; index nodes map to 8-byte child addresses.
fn omap_node(paddr: u64, xid: u64, is_root: bool, level: u16, entries: &[OmapEntry]) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    let otype = if is_root {
        obj_type::BTREE
    } else {
        obj_type::BTREE_NODE
    } | obj_type::OBJ_PHYSICAL;
    put_obj(&mut b, paddr, xid, otype, obj_type::OMAP);
    let flags = BTNODE_FIXED_KV_SIZE
        | if level == 0 { BTNODE_LEAF } else { 0 }
        | if is_root { BTNODE_ROOT } else { 0 };
    let toc_len = entries.len().max(1) * 4;
    let key_area = BTREE_NODE_HEADER_SIZE + toc_len;
    let val_end = BS - if is_root { BTREE_INFO_SIZE } else { 0 };
    for (i, &(oid, mxid, oflags, target)) in entries.iter().enumerate() {
        put_u64(&mut b, key_area + i * 16, oid);
        put_u64(&mut b, key_area + i * 16 + 8, mxid);
        let voff = (i + 1) * 16;
        if level == 0 {
            put_u32(&mut b, val_end - voff, oflags);
            put_u32(&mut b, val_end - voff + 4, BS as u32);
            put_u64(&mut b, val_end - voff + 8, target);
        } else {
            put_u64(&mut b, val_end - voff, target);
        }
        let t = BTREE_NODE_HEADER_SIZE + i * 4;
        put_u16(&mut b, t, (i * 16) as u16);
        put_u16(&mut b, t + 2, voff as u16);
    }
    let used_keys = entries.len() * 16;
    let used_vals = entries.len() * 16;
    put_u16(&mut b, 32, flags);
    put_u16(&mut b, 34, level);
    put_u32(&mut b, 36, entries.len() as u32);
    put_u16(&mut b, 42, toc_len as u16);
    put_u16(&mut b, 44, used_keys as u16);
    put_u16(
        &mut b,
        46,
        (val_end - used_vals - (key_area + used_keys)) as u16,
    );
    put_u16(&mut b, 48, BTOFF_INVALID);
    put_u16(&mut b, 52, BTOFF_INVALID);
    if is_root {
        put_u32(&mut b, val_end, 1);
        put_u32(&mut b, val_end + 4, BS as u32);
        put_u32(&mut b, val_end + 8, 16);
        put_u32(&mut b, val_end + 12, 16);
        put_u64(&mut b, val_end + 24, entries.len() as u64);
        put_u64(&mut b, val_end + 32, 1);
    }
    set_block_checksum(&mut b);
    b
}

// ---------------------------------------------------------------------------------------
// Container image builder
// ---------------------------------------------------------------------------------------

/// Kinds of on-disk structures, for targeted mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Region {
    NxSuperblock,
    CheckpointMap,
    Spaceman,
    ChunkInfo,
    Bitmap,
    OmapPhys,
    OmapNode,
    FsIndex,
    FsLeaf,
    VolumeSb,
    Keybag,
    Orphan,
    Data,
}

const ALL_REGIONS: &[Region] = &[
    Region::NxSuperblock,
    Region::CheckpointMap,
    Region::Spaceman,
    Region::ChunkInfo,
    Region::Bitmap,
    Region::OmapPhys,
    Region::OmapNode,
    Region::FsIndex,
    Region::FsLeaf,
    Region::VolumeSb,
    Region::Keybag,
    Region::Orphan,
    Region::Data,
];

/// Interesting field offsets of each structure (sizes, counts, offsets, pointers).
fn hot_offsets(r: Region) -> &'static [usize] {
    const NODE: &[usize] = &[
        24, 28, 32, 34, 36, 40, 42, 44, 46, 48, 50, 52, 56, 58, 60, 62, 64, 66, 68, 70, 4056, 4060,
        4064, 4068, 4072, 4080, 4088,
    ];
    match r {
        Region::NxSuperblock => &[
            8, 16, 24, 32, 36, 40, 88, 96, 104, 108, 112, 120, 128, 132, 136, 140, 144, 148, 152,
            160, 168, 180, 184, 192, 1296, 1304,
        ],
        Region::CheckpointMap => &[16, 24, 32, 36, 40, 44, 48, 56, 64, 72, 80, 88, 104, 112],
        Region::Spaceman => &[8, 32, 36, 40, 44, 48, 56, 64, 68, 72, 80, 200, 208, 2048],
        Region::ChunkInfo => &[24, 32, 36, 40, 48, 56, 60, 64, 72],
        Region::OmapPhys => &[24, 32, 36, 40, 44, 48, 56, 64],
        Region::VolumeSb => &[
            8, 24, 32, 36, 56, 116, 120, 124, 128, 136, 144, 152, 176, 264, 704,
        ],
        Region::Keybag => &[24, 32, 34, 36, 48, 64, 66, 72, 76, 80, 90, 120, 160],
        Region::Bitmap | Region::Data => &[0, 8, 64, 512, 4000],
        Region::OmapNode | Region::FsIndex | Region::FsLeaf | Region::Orphan => NODE,
    }
}

/// An image under construction: 4 KiB blocks, a bump allocator, and a record of where
/// each structure lives (and how it is encrypted) for targeted mutation.
struct Img {
    buf: Vec<u8>,
    next: u64,
    regions: Vec<(Region, u64)>,
    crypt: HashMap<u64, (XtsKey, u64)>,
    free: HashSet<u64>,
}

const TOTAL_BLOCKS: usize = 256;
const DESC_BASE: u64 = 1;
const DESC_BLOCKS: u32 = 8;
const DATA_BASE: u64 = 9;
const DATA_BLOCKS: u32 = 4;
const FIRST_ALLOC: u64 = 16;
const SPACEMAN_OID: u64 = 0x400;
const NX_UUID: [u8; 16] = *b"PropApfsContainr";
/// Where the chunk-info address array lives in the space manager object.
const SM_ADDR_OFFSET: usize = 0x800;

impl Img {
    fn new(blocks: usize) -> Self {
        Self {
            buf: vec![0u8; blocks * BS],
            next: FIRST_ALLOC,
            regions: Vec::new(),
            crypt: HashMap::new(),
            free: HashSet::new(),
        }
    }

    fn blocks(&self) -> u64 {
        (self.buf.len() / BS) as u64
    }

    fn alloc(&mut self) -> u64 {
        let p = self.next;
        assert!(p < self.blocks(), "image full");
        self.next += 1;
        p
    }

    fn alloc_n(&mut self, n: u64) -> u64 {
        let p = self.next;
        assert!(p + n <= self.blocks(), "image full");
        self.next += n;
        p
    }

    fn put(&mut self, paddr: u64, data: &[u8]) {
        let off = paddr as usize * BS;
        self.buf[off..off + data.len()].copy_from_slice(data);
    }

    fn put_region(&mut self, region: Region, paddr: u64, data: &[u8]) {
        self.put(paddr, data);
        self.regions.push((region, paddr));
    }

    /// Writes a metadata block, encrypted with `key` (tweak: its physical block) when
    /// given.
    fn put_node(&mut self, region: Region, paddr: u64, data: &[u8], key: Option<&XtsKey>) {
        match key {
            Some(k) => {
                let mut b = data.to_vec();
                k.encrypt(&mut b, paddr * (BS as u64 / 512)).unwrap();
                self.put_region(region, paddr, &b);
                self.crypt
                    .insert(paddr, (k.clone(), paddr * (BS as u64 / 512)));
            }
            None => self.put_region(region, paddr, data),
        }
    }

    /// Writes file data (padded to whole blocks) at `phys`, encrypted with `key` and tweak
    /// base `tweak_block` when given. Returns the number of blocks used.
    fn put_data(&mut self, phys: u64, data: &[u8], key: Option<(&XtsKey, u64)>) -> u64 {
        let mut b = data.to_vec();
        b.resize(data.len().div_ceil(BS).max(1) * BS, 0);
        if let Some((k, tweak_block)) = key {
            k.encrypt(&mut b, tweak_block * (BS as u64 / 512)).unwrap();
        }
        let n = (b.len() / BS) as u64;
        self.put(phys, &b);
        for i in 0..n {
            self.regions.push((Region::Data, phys + i));
        }
        n
    }

    /// Allocates and writes file data; returns its first block.
    fn data(&mut self, data: &[u8]) -> u64 {
        let p = self.alloc_n(data.len().div_ceil(BS).max(1) as u64);
        self.put_data(p, data, None);
        p
    }
}

/// Writes an object map (a single root leaf, or leaves under a root index node) and its
/// `omap_phys_t`; returns the latter's address.
fn write_omap(img: &mut Img, xid: u64, mut entries: Vec<OmapEntry>, leaf_cap: usize) -> u64 {
    entries.sort_by_key(|e| (e.0, e.1));
    let tree = if entries.len() <= leaf_cap {
        let p = img.alloc();
        img.put_region(Region::OmapNode, p, &omap_node(p, xid, true, 0, &entries));
        p
    } else {
        let mut index = Vec::new();
        for chunk in entries.chunks(leaf_cap) {
            let p = img.alloc();
            img.put_region(Region::OmapNode, p, &omap_node(p, xid, false, 0, chunk));
            index.push((chunk[0].0, chunk[0].1, 0, p));
        }
        let p = img.alloc();
        img.put_region(Region::OmapNode, p, &omap_node(p, xid, true, 1, &index));
        p
    };
    let phys = img.alloc();
    img.put_region(Region::OmapPhys, phys, &encode_omap_phys(phys, xid, tree));
    phys
}

/// A volume to write.
#[derive(Clone)]
struct Vol {
    name: String,
    oid: u64,
    root_oid: u64,
    uuid: [u8; 16],
    index: u32,
    records: Vec<Rec>,
    leaf_cap: usize,
    /// Volume encryption key (FileVault): tree nodes are encrypted with it.
    vek: Option<XtsKey>,
    /// Extra mappings `(oid, xid, paddr)` in the volume's object map (stale versions of
    /// nodes, which attribute orphaned leaves to this volume).
    extra_omap: Vec<(u64, u64, u64)>,
}

impl Vol {
    fn new(name: &str, index: u32) -> Self {
        let mut uuid = *b"PropApfsVolume00";
        uuid[15] = b'0' + index as u8;
        Self {
            name: name.to_string(),
            oid: 1024 + u64::from(index) * 16,
            root_oid: 4096 + u64::from(index) * 4096,
            uuid,
            index,
            records: vec![Ino::dir(ino::ROOT_DIR_INO_NUM, ino::ROOT_DIR_PARENT, "root").record()],
            leaf_cap: usize::MAX,
            vek: None,
            extra_omap: Vec::new(),
        }
    }
}

/// Writes a volume's file-system tree, object map and superblock at `xid`; returns the
/// superblock's address.
fn write_volume(img: &mut Img, v: &Vol, xid: u64) -> u64 {
    let mut recs = v.records.clone();
    recs.sort_by(rec_order);
    let fs = (obj_type::OBJ_VIRTUAL, obj_type::FSTREE);
    let enc = if v.vek.is_some() {
        OMAP_VAL_ENCRYPTED
    } else {
        0
    };
    let mut omap: Vec<OmapEntry> = Vec::new();
    let cap = v.leaf_cap.max(1);
    if recs.len() <= cap {
        let p = img.alloc();
        let node = var_node(v.root_oid, xid, fs, true, 0, &recs);
        img.put_node(Region::FsLeaf, p, &node, v.vek.as_ref());
        omap.push((v.root_oid, xid, enc, p));
    } else {
        let mut index = Vec::new();
        for (i, chunk) in recs.chunks(cap).enumerate() {
            let oid = v.root_oid + 1 + i as u64;
            let p = img.alloc();
            let node = var_node(oid, xid, fs, false, 0, chunk);
            img.put_node(Region::FsLeaf, p, &node, v.vek.as_ref());
            index.push((chunk[0].0.clone(), oid.to_le_bytes().to_vec()));
            omap.push((oid, xid, enc, p));
        }
        let p = img.alloc();
        let node = var_node(v.root_oid, xid, fs, true, 1, &index);
        img.put_node(Region::FsIndex, p, &node, v.vek.as_ref());
        omap.push((v.root_oid, xid, enc, p));
    }
    omap.extend(v.extra_omap.iter().map(|&(o, x, p)| (o, x, 0, p)));
    let omap_phys = write_omap(img, xid, omap, 6);
    let mut sb = encode_vol_sb(v.oid, xid, v.index, omap_phys, v.root_oid, v.uuid, &v.name);
    if v.vek.is_some() {
        put_u64(&mut sb, 264, APFS_FS_ONEKEY);
        set_block_checksum(&mut sb);
    }
    let p = img.alloc();
    img.put_region(Region::VolumeSb, p, &sb);
    p
}

/// A checkpoint: its volumes `(oid, superblock address)` and descriptor-ring slot pair.
struct Checkpoint {
    xid: u64,
    vols: Vec<(u64, u64)>,
    slot: u32,
    keylocker: Option<u64>,
}

/// Space manager blocks shared by every checkpoint of an image.
struct SpaceBlocks {
    cib: u64,
    bitmap: u64,
}

fn alloc_space(img: &mut Img) -> SpaceBlocks {
    SpaceBlocks {
        cib: img.alloc(),
        bitmap: img.alloc(),
    }
}

/// Writes checkpoint `cp` (container object map, space manager, checkpoint map and
/// superblock in descriptor slots `slot` and `slot + 1`); returns the superblock.
fn write_checkpoint(img: &mut Img, cp: &Checkpoint, space: &SpaceBlocks) -> Vec<u8> {
    let entries: Vec<OmapEntry> = cp.vols.iter().map(|&(o, p)| (o, cp.xid, 0, p)).collect();
    let omap = write_omap(img, cp.xid, entries, 6);
    let total = img.blocks();

    // Space manager (ephemeral, in the checkpoint data area).
    let sm_paddr = DATA_BASE + u64::from(cp.slot / 2) % u64::from(DATA_BLOCKS);
    let mut sm = vec![0u8; BS];
    put_obj(
        &mut sm,
        SPACEMAN_OID,
        cp.xid,
        obj_type::SPACEMAN | obj_type::OBJ_EPHEMERAL,
        0,
    );
    put_u32(&mut sm, 32, BS as u32);
    put_u32(&mut sm, 36, (BS * 8) as u32);
    put_u32(&mut sm, 40, ((BS - 40) / 32) as u32);
    put_u32(&mut sm, 44, ((BS - 40) / 8) as u32);
    put_u64(&mut sm, 48, total);
    put_u64(&mut sm, 56, 1);
    put_u32(&mut sm, 64, 1);
    put_u32(&mut sm, 68, 0);
    put_u64(&mut sm, 72, 0);
    put_u32(&mut sm, 80, SM_ADDR_OFFSET as u32);
    put_u64(&mut sm, SM_ADDR_OFFSET, space.cib);
    set_block_checksum(&mut sm);
    img.put_region(Region::Spaceman, sm_paddr, &sm);

    // Checkpoint map listing the space manager.
    let cpm_paddr = DESC_BASE + u64::from(cp.slot);
    let mut cpm = vec![0u8; BS];
    put_obj(
        &mut cpm,
        cpm_paddr,
        cp.xid,
        obj_type::CHECKPOINT_MAP | obj_type::OBJ_PHYSICAL,
        0,
    );
    put_u32(&mut cpm, 32, CHECKPOINT_MAP_LAST);
    put_u32(&mut cpm, 36, 1);
    put_u32(&mut cpm, 40, obj_type::SPACEMAN | obj_type::OBJ_EPHEMERAL);
    put_u32(&mut cpm, 48, BS as u32);
    put_u64(&mut cpm, 64, SPACEMAN_OID);
    put_u64(&mut cpm, 72, sm_paddr);
    set_block_checksum(&mut cpm);
    img.put_region(Region::CheckpointMap, cpm_paddr, &cpm);

    let mut nx = vec![0u8; BS];
    put_obj(
        &mut nx,
        1,
        cp.xid,
        obj_type::NX_SUPERBLOCK | obj_type::OBJ_EPHEMERAL,
        0,
    );
    put_u32(&mut nx, 32, NX_MAGIC);
    put_u32(&mut nx, 36, BS as u32);
    put_u64(&mut nx, 40, total);
    nx[72..88].copy_from_slice(&NX_UUID);
    put_u64(&mut nx, 88, 1 << 20);
    put_u64(&mut nx, 96, cp.xid + 1);
    put_u32(&mut nx, 104, DESC_BLOCKS);
    put_u32(&mut nx, 108, DATA_BLOCKS);
    put_u64(&mut nx, 112, DESC_BASE);
    put_u64(&mut nx, 120, DATA_BASE);
    put_u32(&mut nx, 128, (cp.slot + 2) % DESC_BLOCKS);
    put_u32(&mut nx, 132, 0);
    put_u32(&mut nx, 136, cp.slot);
    put_u32(&mut nx, 140, 2);
    put_u32(&mut nx, 144, (cp.slot / 2) % DATA_BLOCKS);
    put_u32(&mut nx, 148, 1);
    put_u64(&mut nx, 152, SPACEMAN_OID);
    put_u64(&mut nx, 160, omap);
    put_u32(&mut nx, 180, 100);
    for (i, (oid, _)) in cp.vols.iter().enumerate() {
        put_u64(&mut nx, 184 + i * 8, *oid);
    }
    if let Some(k) = cp.keylocker {
        put_u64(&mut nx, 1296, k);
        put_u64(&mut nx, 1304, 1);
    }
    set_block_checksum(&mut nx);
    img.put_region(Region::NxSuperblock, cpm_paddr + 1, &nx);
    nx
}

/// Writes the chunk-info block and bitmap (every block below the allocator's high-water
/// mark allocated, except those in `img.free`) and block 0 (a copy of `newest`).
fn finish(img: &mut Img, space: &SpaceBlocks, newest: &[u8]) {
    let total = img.blocks();
    let mut bitmap = vec![0u8; BS];
    let mut used = 0u32;
    for b in 0..img.next.min(total) {
        if !img.free.contains(&b) {
            bitmap[(b / 8) as usize] |= 1 << (b % 8);
            used += 1;
        }
    }
    img.put_region(Region::Bitmap, space.bitmap, &bitmap);
    let mut cib = vec![0u8; BS];
    put_obj(
        &mut cib,
        space.cib,
        1,
        obj_type::SPACEMAN_CIB | obj_type::OBJ_PHYSICAL,
        0,
    );
    put_u32(&mut cib, 32, 0);
    put_u32(&mut cib, 36, 1);
    put_u64(&mut cib, 40, 1);
    put_u64(&mut cib, 48, 0);
    put_u32(&mut cib, 56, total as u32);
    put_u32(&mut cib, 60, total as u32 - used);
    put_u64(&mut cib, 64, space.bitmap);
    set_block_checksum(&mut cib);
    img.put_region(Region::ChunkInfo, space.cib, &cib);
    img.put_region(Region::NxSuperblock, 0, newest);
}

// ---------------------------------------------------------------------------------------
// FileVault keybags
// ---------------------------------------------------------------------------------------

/// Native encryption settings of one volume.
#[derive(Clone)]
struct Enc {
    password: String,
    recovery_key: Option<String>,
    vek: [u8; 32],
    kek: [u8; 32],
    iterations: u64,
    user_uuid: [u8; 16],
}

impl Enc {
    fn new(rng: &mut SplitMix64, password: &str, recovery_key: Option<&str>) -> Self {
        let mut vek = [0u8; 32];
        let mut kek = [0u8; 32];
        rng.fill(&mut vek);
        rng.fill(&mut kek);
        let mut user_uuid = *b"PropApfsCryptUsr";
        user_uuid[15] = rng.next_u64() as u8;
        Self {
            password: password.to_string(),
            recovery_key: recovery_key.map(str::to_string),
            vek,
            kek,
            iterations: 64,
            user_uuid,
        }
    }

    fn xts(&self) -> XtsKey {
        XtsKey::new(&self.vek).unwrap()
    }
}

/// Keybag entries `(uuid, tag, data)`.
type KbEntries = Vec<([u8; 16], u16, Vec<u8>)>;

fn kek_blob(user: [u8; 16], secret: &str, e: &Enc, salt: &[u8]) -> Vec<u8> {
    let mut dk = [0u8; 32];
    pbkdf2_sha256(secret.as_bytes(), salt, e.iterations, &mut dk).unwrap();
    let blob = KeyBlob {
        uuid: user,
        flags: [0; 8],
        wrapped: aes_wrap(&dk, &e.kek).unwrap(),
        iterations: e.iterations,
        kdf_salt: salt.to_vec(),
        hmac_valid: true,
    };
    encode_key_blob(&blob, &[0x5A; 8], true)
}

/// The plaintext entries of a volume keybag (password and recovery-key KEK records and
/// a hint) and of its container keybag share (wrapped VEK and volume keybag location).
fn keybag_entries(vol_uuid: [u8; 16], e: &Enc, vol_kb: u64) -> (KbEntries, KbEntries) {
    let mut vol: KbEntries = vec![(
        e.user_uuid,
        KB_TAG_VOLUME_UNLOCK_RECORDS,
        kek_blob(e.user_uuid, &e.password, e, b"salt-for-user-01"),
    )];
    if let Some(prk) = &e.recovery_key {
        vol.push((
            PERSONAL_RECOVERY_KEY_UUID,
            KB_TAG_VOLUME_UNLOCK_RECORDS,
            kek_blob(PERSONAL_RECOVERY_KEY_UUID, prk, e, b"salt-for-prk-002"),
        ));
    }
    vol.push((
        e.user_uuid,
        KB_TAG_VOLUME_PASSPHRASE_HINT,
        b"the usual".to_vec(),
    ));
    let vek = KeyBlob {
        uuid: vol_uuid,
        flags: [0; 8],
        wrapped: aes_wrap(&e.kek, &e.vek).unwrap(),
        iterations: 0,
        kdf_salt: Vec::new(),
        hmac_valid: true,
    };
    let mut range = vec![0u8; 16];
    put_u64(&mut range, 0, vol_kb);
    put_u64(&mut range, 8, 1);
    let container = vec![
        (
            vol_uuid,
            KB_TAG_VOLUME_KEY,
            encode_key_blob(&vek, &[0x3C; 8], false),
        ),
        (vol_uuid, KB_TAG_VOLUME_UNLOCK_RECORDS, range),
    ];
    (vol, container)
}

/// A plaintext keybag object (`kb_locker_t`) of type `otype` at `paddr`.
fn keybag_block(paddr: u64, xid: u64, otype: u32, entries: &KbEntries) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    put_obj(&mut b, paddr, xid, otype, 0);
    put_u16(&mut b, 32, APFS_KEYBAG_VERSION);
    put_u16(&mut b, 34, entries.len() as u16);
    let mut off = 48;
    for (u, tag, data) in entries {
        b[off..off + 16].copy_from_slice(u);
        put_u16(&mut b, off + 16, *tag);
        put_u16(&mut b, off + 18, data.len() as u16);
        b[off + 24..off + 24 + data.len()].copy_from_slice(data);
        off = (off + 24 + data.len()).div_ceil(16) * 16;
    }
    put_u32(&mut b, 36, (off - 48) as u32);
    set_block_checksum(&mut b);
    b
}

/// Writes an encrypted keybag (AES-XTS keyed by `uuid`) and records its key so
/// mutations can decrypt, damage and re-encrypt it.
fn put_keybag(img: &mut Img, paddr: u64, uuid: &[u8; 16], plain: &[u8]) {
    let key = XtsKey::from_uuid(uuid).unwrap();
    img.put_node(Region::Keybag, paddr, plain, Some(&key));
}

/// Writes the keybags of the encrypted volumes `vols` (`(volume uuid, settings)`);
/// returns the container keybag's address.
fn write_keybags(img: &mut Img, xid: u64, vols: &[([u8; 16], Enc)]) -> u64 {
    let ckb = img.alloc();
    let mut container: KbEntries = Vec::new();
    for (uuid, e) in vols {
        let vkb = img.alloc();
        let (vol, cont) = keybag_entries(*uuid, e, vkb);
        put_keybag(
            img,
            vkb,
            uuid,
            &keybag_block(vkb, xid, obj_type::VOLUME_KEYBAG, &vol),
        );
        container.extend(cont);
    }
    put_keybag(
        img,
        ckb,
        &NX_UUID,
        &keybag_block(ckb, xid, obj_type::CONTAINER_KEYBAG, &container),
    );
    ckb
}

/// Adds an encrypted file (data encrypted with the volume key at tweak base
/// `tweak_block`) to `vol`.
fn add_encrypted_file(
    img: &mut Img,
    vol: &mut Vol,
    file: (u64, u64, &str),
    content: &[u8],
    tweak_block: Option<u64>,
) {
    let (id, parent, name) = file;
    vol.records
        .push(Ino::file(id, parent, name, content.len() as u64).record());
    if content.is_empty() {
        return;
    }
    let key = vol.vek.clone().unwrap();
    let blocks = content.len().div_ceil(BS) as u64;
    let phys = img.alloc_n(blocks);
    let tweak = tweak_block.unwrap_or(phys);
    img.put_data(phys, content, Some((&key, tweak)));
    vol.records
        .push(extent_rec(id, 0, blocks * BS as u64, phys, tweak));
}

// ---------------------------------------------------------------------------------------
// Compression codecs (encoders for test data; the driver has only decoders)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Zlib,
    Lzvn,
    /// LZFSE stream made of `bvx-` and `bvxn` blocks.
    Lzfse,
    Uncompressed,
}

impl Codec {
    /// `(inline, resource fork)` decmpfs compression types.
    fn types(self) -> (u32, u32) {
        match self {
            Codec::Zlib => (3, 4),
            Codec::Lzvn => (7, 8),
            Codec::Lzfse => (11, 12),
            Codec::Uncompressed => (9, 10),
        }
    }

    /// `true` if the format detects damage itself (zlib's Adler-32).
    fn self_checking(self) -> bool {
        self == Codec::Zlib
    }
}

const CODECS: &[Codec] = &[Codec::Zlib, Codec::Lzvn, Codec::Lzfse, Codec::Uncompressed];

fn emit_literals(out: &mut Vec<u8>, lits: &[u8]) {
    for chunk in lits.chunks(271) {
        if chunk.len() <= 15 {
            out.push(0xE0 | chunk.len() as u8);
        } else {
            out.push(0xE0);
            out.push((chunk.len() - 16) as u8);
        }
        out.extend_from_slice(chunk);
    }
}

/// A greedy LZVN encoder: literal runs, `lrg_d` matches (16-bit distance) continued by
/// `sml_m` / `lrg_m` previous-distance matches, then the end-of-stream opcode.
fn lzvn_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    let mut table: HashMap<[u8; 4], usize> = HashMap::new();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        let mut found = None;
        if i + 4 <= src.len() {
            let k = [src[i], src[i + 1], src[i + 2], src[i + 3]];
            if let Some(&j) = table.get(&k) {
                let d = i - j;
                if d <= 0xFFFF {
                    let mut m = 0usize;
                    while i + m < src.len() && src[j + m] == src[i + m] && m < 10 + 3 * 271 {
                        m += 1;
                    }
                    if m >= 3 {
                        found = Some((d, m));
                    }
                }
            }
            table.insert(k, i);
        }
        let Some((d, m)) = found else {
            i += 1;
            continue;
        };
        emit_literals(&mut out, &src[lit_start..i]);
        let first = m.min(10);
        out.push((((first - 3) as u8) << 3) | 7);
        out.extend_from_slice(&(d as u16).to_le_bytes());
        let mut rest = m - first;
        while rest > 0 {
            if rest <= 15 {
                out.push(0xF0 | rest as u8);
                rest = 0;
            } else {
                let k = rest.min(271);
                out.push(0xF0);
                out.push((k - 16) as u8);
                rest -= k;
            }
        }
        i += m;
        lit_start = i;
    }
    emit_literals(&mut out, &src[lit_start..]);
    out.push(0x06);
    out.extend_from_slice(&[0u8; 7]);
    out
}

/// An LZFSE stream: the data split into a raw (`bvx-`) block and an LZVN (`bvxn`)
/// block, then the end-of-stream block.
fn lzfse_encode(src: &[u8], split: usize) -> Vec<u8> {
    let split = split.min(src.len());
    let mut out = Vec::new();
    if split > 0 {
        out.extend_from_slice(b"bvx-");
        out.extend_from_slice(&(split as u32).to_le_bytes());
        out.extend_from_slice(&src[..split]);
    }
    if split < src.len() {
        let payload = lzvn_encode(&src[split..]);
        out.extend_from_slice(b"bvxn");
        out.extend_from_slice(&((src.len() - split) as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
    }
    out.extend_from_slice(b"bvx$");
    out
}

/// Compresses one decmpfs unit (an inline payload or one 64 KiB chunk); sometimes
/// stores it uncompressed behind the format's "raw" marker byte, as Apple does for
/// incompressible data.
fn compress_unit(codec: Codec, data: &[u8], allow_raw: bool, rng: &mut SplitMix64) -> Vec<u8> {
    let raw_marker = allow_raw && !data.is_empty() && rng.chance(15);
    match codec {
        Codec::Zlib if raw_marker => [&[0xFF][..], data].concat(),
        Codec::Zlib => miniz_oxide::deflate::compress_to_vec_zlib(data, rng.range(1, 9) as u8),
        Codec::Lzvn if raw_marker => [&[0x06][..], data].concat(),
        Codec::Lzvn => lzvn_encode(data),
        Codec::Lzfse if raw_marker => [&[0xCC][..], data].concat(),
        Codec::Lzfse => lzfse_encode(data, rng.index(data.len() + 1)),
        Codec::Uncompressed if raw_marker => [&[0xCC][..], data].concat(),
        Codec::Uncompressed => data.to_vec(),
    }
}

/// `com.apple.decmpfs` value: header plus (for inline types) the compressed payload.
fn decmpfs_xattr(ctype: u32, size: u64, inline: &[u8]) -> Vec<u8> {
    let mut x = vec![0u8; 16];
    put_u32(&mut x, 0, fs_apfs::decmpfs::DECMPFS_MAGIC);
    put_u32(&mut x, 4, ctype);
    put_u64(&mut x, 8, size);
    x.extend_from_slice(inline);
    x
}

/// A resource fork holding independently compressed chunks: the classic resource-fork
/// layout for zlib (type 4), a little-endian offset table otherwise.
fn build_rsrc(codec: Codec, chunks: &[Vec<u8>]) -> Vec<u8> {
    if codec == Codec::Zlib {
        let data_off = 0x100usize;
        let table = data_off + 4;
        let header_len = 4 + 8 * chunks.len();
        let mut out = vec![0u8; table + header_len];
        out[..4].copy_from_slice(&(data_off as u32).to_be_bytes());
        put_u32(&mut out, table, chunks.len() as u32);
        let mut rel = header_len;
        for (i, c) in chunks.iter().enumerate() {
            put_u32(&mut out, table + 4 + i * 8, rel as u32);
            put_u32(&mut out, table + 8 + i * 8, c.len() as u32);
            rel += c.len();
        }
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    } else {
        let n = chunks.len();
        let mut out = vec![0u8; (n + 1) * 4];
        let mut off = (n + 1) * 4;
        for (i, c) in chunks.iter().enumerate() {
            put_u32(&mut out, i * 4, off as u32);
            off += c.len();
        }
        put_u32(&mut out, n * 4, off as u32);
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }
}

/// A compressed file: its decmpfs attribute and (resource-fork types) resource fork.
struct Compressed {
    xattr: Vec<u8>,
    rsrc: Option<Vec<u8>>,
}

/// Largest compressed payload kept inline in the decmpfs attribute.
const MAX_INLINE: usize = 3000;

fn compress_file(
    codec: Codec,
    data: &[u8],
    prefer_inline: bool,
    rng: &mut SplitMix64,
) -> Compressed {
    compress_file_with(codec, data, prefer_inline, true, rng)
}

/// [`compress_file`], optionally never storing a unit behind the "raw" marker (whose
/// payload no format can check).
fn compress_file_with(
    codec: Codec,
    data: &[u8],
    prefer_inline: bool,
    allow_raw: bool,
    rng: &mut SplitMix64,
) -> Compressed {
    let (inline_type, rsrc_type) = codec.types();
    if prefer_inline && data.len() <= DECMPFS_CHUNK_SIZE as usize {
        let unit = compress_unit(codec, data, allow_raw, rng);
        if unit.len() <= MAX_INLINE {
            return Compressed {
                xattr: decmpfs_xattr(inline_type, data.len() as u64, &unit),
                rsrc: None,
            };
        }
    }
    let chunks: Vec<Vec<u8>> = data
        .chunks(DECMPFS_CHUNK_SIZE as usize)
        .map(|c| compress_unit(codec, c, allow_raw, rng))
        .collect();
    Compressed {
        xattr: decmpfs_xattr(rsrc_type, data.len() as u64, &[]),
        rsrc: Some(build_rsrc(codec, &chunks)),
    }
}

/// Adds a compressed file to `vol`: inode, decmpfs attribute and (when needed) a
/// resource fork stored in its own data stream (`stream`).
fn add_compressed_file(
    img: &mut Img,
    vol: &mut Vol,
    file: (u64, u64, &str),
    len: u64,
    c: &Compressed,
    stream: u64,
) {
    let (id, parent, name) = file;
    vol.records
        .push(Ino::compressed(id, parent, name, len).record());
    vol.records
        .push(xattr_embedded(id, DECMPFS_EA_NAME, &c.xattr));
    if let Some(rsrc) = &c.rsrc {
        vol.records.push(xattr_stream(
            id,
            RESOURCE_FORK_EA_NAME,
            stream,
            rsrc.len() as u64,
        ));
        let phys = img.data(rsrc);
        vol.records.push(extent_rec(
            stream,
            0,
            (rsrc.len().div_ceil(BS) * BS) as u64,
            phys,
            0,
        ));
    }
}

// ---------------------------------------------------------------------------------------
// The rich fixture: two checkpoints, a plain and an encrypted volume, compressed files,
// orphans, a space manager
// ---------------------------------------------------------------------------------------

/// A built image, where its structures live, and what reading it should return.
struct Fixture {
    image: Vec<u8>,
    regions: Vec<(Region, u64)>,
    crypt: HashMap<u64, (XtsKey, u64)>,
    /// Live file path -> content (encrypted volumes after unlocking).
    files: BTreeMap<String, Vec<u8>>,
    password: Option<String>,
}

impl Fixture {
    fn from(img: Img, files: BTreeMap<String, Vec<u8>>, password: Option<String>) -> Self {
        Self {
            image: img.buf,
            regions: img.regions,
            crypt: img.crypt,
            files,
            password,
        }
    }
}

const TEXT64K_LZFSE: &[u8] = include_bytes!("data/text64k.lzfse");

/// The 64 KiB input of `data/text64k.lzfse` (see `lzfse_apple_vectors.rs`).
fn text64k() -> Vec<u8> {
    let mut s = Vec::new();
    for i in 0..1200u64 {
        s.extend_from_slice(
            format!(
                "line {i:05}: the quick brown fox jumps over the lazy dog {}\n",
                i * i % 97
            )
            .as_bytes(),
        );
    }
    s.truncate(65536);
    s
}

const RICH_PASSWORD: &str = "correct horse battery";
const RICH_PRK: &str = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX";

/// The rich fixture. `heavy` adds full-size resource forks (Apple's 64 KiB LZFSE vector,
/// ~95 KiB LZVN and ~80 KiB zlib forks); the light variant used for fuzzing keeps one
/// two-chunk zlib fork and small LZVN / LZFSE forks so each mutated image stays cheap.
fn rich_fixture(seed: u64, heavy: bool) -> Fixture {
    let mut rng = SplitMix64::new(seed);
    let mut img = Img::new(if heavy { 160 } else { 80 });
    let space = alloc_space(&mut img);
    let mut files = BTreeMap::new();

    let enc = Enc::new(&mut rng, RICH_PASSWORD, Some(RICH_PRK));
    let keylocker = write_keybags(&mut img, 20, &[(Vol::new("Beta", 1).uuid, enc.clone())]);

    // --- Older checkpoint (xid 20): Alpha holds a file deleted later.
    let mut alpha_old = Vol::new("Alpha", 0);
    alpha_old.leaf_cap = 3;
    alpha_old
        .records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Docs").record());
    let old_data = payload(&mut rng, 3000);
    let old_phys = img.data(&old_data);
    alpha_old
        .records
        .push(Ino::file(30, 16, "old_only.txt", old_data.len() as u64).record());
    alpha_old
        .records
        .push(extent_rec(30, 0, BS as u64, old_phys, 0));
    let mut beta = Vol::new("Beta", 1);
    beta.vek = Some(enc.xts());
    beta.records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Secret").record());
    let n = 5000 + rng.index(3000);
    let diary = payload(&mut rng, n);
    add_encrypted_file(&mut img, &mut beta, (17, 16, "diary.txt"), &diary, None);
    let notes = payload(&mut rng, 700);
    let tweak = 900_000 + rng.below(1000);
    add_encrypted_file(
        &mut img,
        &mut beta,
        (18, 16, "notes.bin"),
        &notes,
        Some(tweak),
    );
    files.insert("/Beta/Secret/diary.txt".to_string(), diary);
    files.insert("/Beta/Secret/notes.bin".to_string(), notes);

    let a_old_sb = write_volume(&mut img, &alpha_old, 20);
    let b_old_sb = write_volume(&mut img, &beta, 20);
    write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 20,
            vols: vec![(alpha_old.oid, a_old_sb), (beta.oid, b_old_sb)],
            slot: 0,
            keylocker: Some(keylocker),
        },
        &space,
    );

    // --- Live checkpoint (xid 21).
    let mut alpha = Vol::new("Alpha", 0);
    alpha.leaf_cap = 4;
    alpha
        .records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Docs").record());
    alpha.records.push(Ino::dir(17, 16, "Sub").record());
    let n = 1 + rng.index(3 * BS);
    let plain = payload(&mut rng, n);
    let phys = img.data(&plain);
    alpha
        .records
        .push(Ino::file(20, 16, "plain.bin", plain.len() as u64).record());
    alpha.records.push(extent_rec(
        20,
        0,
        (plain.len().div_ceil(BS) * BS) as u64,
        phys,
        0,
    ));
    files.insert("/Alpha/Docs/plain.bin".to_string(), plain);

    // Sparse: block 0 and block 2 written, block 1 a hole.
    let a = payload(&mut rng, BS);
    let c = payload(&mut rng, BS / 2 + 3);
    let pa = img.data(&a);
    let pc = img.data(&c);
    alpha
        .records
        .push(Ino::file(21, 17, "sparse.bin", (2 * BS + c.len()) as u64).record());
    alpha.records.push(extent_rec(21, 0, BS as u64, pa, 0));
    alpha
        .records
        .push(extent_rec(21, 2 * BS as u64, BS as u64, pc, 0));
    let mut sparse = a.clone();
    sparse.extend_from_slice(&vec![0u8; BS]);
    sparse.extend_from_slice(&c);
    files.insert("/Alpha/Docs/Sub/sparse.bin".to_string(), sparse);

    // Compressed: inline zlib, LZVN resource fork, Apple LZFSE (bvx2) resource fork,
    // classic zlib resource fork.
    let n = 900 + rng.index(2000);
    let inline = payload(&mut rng, n);
    let ci = Compressed {
        xattr: decmpfs_xattr(
            3,
            inline.len() as u64,
            &miniz_oxide::deflate::compress_to_vec_zlib(&inline, 6),
        ),
        rsrc: None,
    };
    add_compressed_file(
        &mut img,
        &mut alpha,
        (22, 16, "inline.z"),
        inline.len() as u64,
        &ci,
        0,
    );
    files.insert("/Alpha/Docs/inline.z".to_string(), inline);

    let lz = if heavy {
        text64k()
            .into_iter()
            .chain(payload(&mut rng, 30_000))
            .collect::<Vec<u8>>()
    } else {
        let n = 3000 + rng.index(6000);
        payload(&mut rng, n)
    };
    let cl = compress_file(Codec::Lzvn, &lz, false, &mut rng);
    add_compressed_file(
        &mut img,
        &mut alpha,
        (23, 17, "fork.lzvn"),
        lz.len() as u64,
        &cl,
        1023,
    );
    files.insert("/Alpha/Docs/Sub/fork.lzvn".to_string(), lz);

    let (fse, fse_data) = if heavy {
        let c = Compressed {
            xattr: decmpfs_xattr(12, 65536, &[]),
            rsrc: Some(build_rsrc(Codec::Lzfse, &[TEXT64K_LZFSE.to_vec()])),
        };
        (c, text64k())
    } else {
        let n = 2000 + rng.index(5000);
        let d = payload(&mut rng, n);
        (compress_file(Codec::Lzfse, &d, false, &mut rng), d)
    };
    add_compressed_file(
        &mut img,
        &mut alpha,
        (24, 16, "apple.lzfse"),
        fse_data.len() as u64,
        &fse,
        1024,
    );
    files.insert("/Alpha/Docs/apple.lzfse".to_string(), fse_data);

    let n = if heavy {
        70_000 + rng.index(20_000)
    } else {
        DECMPFS_CHUNK_SIZE as usize + 1 + rng.index(3000)
    };
    let zf = if heavy {
        payload(&mut rng, n)
    } else {
        let k = 1 + rng.index(40);
        let pat = rng.bytes(k);
        pat.iter().copied().cycle().take(n).collect()
    };
    let cz = compress_file(Codec::Zlib, &zf, false, &mut rng);
    add_compressed_file(
        &mut img,
        &mut alpha,
        (27, 16, "fork.zlib"),
        zf.len() as u64,
        &cz,
        1027,
    );
    files.insert("/Alpha/Docs/fork.zlib".to_string(), zf);

    alpha
        .records
        .push(Ino::symlink(25, ino::ROOT_DIR_INO_NUM, "link").record());
    alpha
        .records
        .push(xattr_embedded(25, SYMLINK_EA_NAME, b"Docs/plain.bin\0"));
    alpha
        .records
        .push(Ino::file(26, ino::ROOT_DIR_INO_NUM, "empty.txt", 0).record());
    files.insert("/Alpha/empty.txt".to_string(), Vec::new());

    // Orphans (free blocks): a deleted folder with a file, and an extent-reference leaf
    // for a file whose extents are gone.
    let gone = payload(&mut rng, 1500);
    let gone_phys = img.data(&gone);
    img.free.insert(gone_phys);
    let orphan = var_node(
        77_000,
        19,
        (obj_type::OBJ_VIRTUAL, obj_type::FSTREE),
        false,
        0,
        &[
            Ino::dir(40, ino::ROOT_DIR_INO_NUM, "Trash").record(),
            Ino::file(41, 40, "gone.txt", gone.len() as u64).record(),
            extent_rec(41, 0, BS as u64, gone_phys, 0),
            Ino::file(42, 40, "refonly.bin", 10).record(),
        ],
    );
    let op = img.alloc();
    img.free.insert(op);
    img.put_region(Region::Orphan, op, &orphan);
    let refs = var_node(
        op + 1,
        19,
        (obj_type::OBJ_PHYSICAL, obj_type::BLOCKREFTREE),
        false,
        0,
        &[phys_ext_rec(gone_phys, 1, 42)],
    );
    let rp = img.alloc();
    img.free.insert(rp);
    img.put_region(Region::Orphan, rp, &refs);

    let a_sb = write_volume(&mut img, &alpha, 21);
    let b_sb = write_volume(&mut img, &beta, 21);
    let newest = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 21,
            vols: vec![(alpha.oid, a_sb), (beta.oid, b_sb)],
            slot: 2,
            keylocker: Some(keylocker),
        },
        &space,
    );
    finish(&mut img, &space, &newest);
    Fixture::from(img, files, Some(RICH_PASSWORD.to_string()))
}

/// A 64-block container with one volume (a folder, a file and a compressed file), an
/// orphaned leaf and a space manager: cheap enough to open hundreds of variants of.
fn small_fixture(seed: u64) -> Fixture {
    let mut rng = SplitMix64::new(seed);
    let mut img = Img::new(64);
    let space = alloc_space(&mut img);
    let mut v = Vol::new("Small", 0);
    v.leaf_cap = 3;
    v.records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Dir").record());
    let n = 1 + rng.index(2 * BS);
    let data = payload(&mut rng, n);
    let phys = img.data(&data);
    v.records
        .push(Ino::file(17, 16, "f.bin", n as u64).record());
    v.records
        .push(extent_rec(17, 0, (n.div_ceil(BS) * BS) as u64, phys, 0));
    let n = 1 + rng.index(3000);
    let cdata = payload(&mut rng, n);
    let c = compress_file(Codec::Lzvn, &cdata, false, &mut rng);
    add_compressed_file(&mut img, &mut v, (18, 16, "c.lzvn"), n as u64, &c, 1018);
    let orphan = var_node(
        77_000,
        8,
        (obj_type::OBJ_VIRTUAL, obj_type::FSTREE),
        false,
        0,
        &[
            Ino::dir(40, ino::ROOT_DIR_INO_NUM, "Gone").record(),
            Ino::file(41, 40, "g.bin", 100).record(),
            extent_rec(41, 0, BS as u64, phys, 0),
        ],
    );
    let op = img.alloc();
    img.free.insert(op);
    img.put_region(Region::Orphan, op, &orphan);
    let sb = write_volume(&mut img, &v, 9);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 9,
            vols: vec![(v.oid, sb)],
            slot: 0,
            keylocker: None,
        },
        &space,
    );
    finish(&mut img, &space, &nx);
    let mut files = BTreeMap::new();
    files.insert("/Small/Dir/f.bin".to_string(), data);
    files.insert("/Small/Dir/c.lzvn".to_string(), cdata);
    Fixture::from(img, files, None)
}

// ---------------------------------------------------------------------------------------
// Driver helpers
// ---------------------------------------------------------------------------------------

fn creds(password: Option<&str>, recovery_key: Option<&str>) -> UnlockCredentials {
    UnlockCredentials {
        password: password.map(str::to_string),
        recovery_key: recovery_key.map(str::to_string),
    }
}

fn open(image: Vec<u8>) -> Box<dyn MountedFs> {
    ApfsDriver::new()
        .open(Arc::new(MemoryBlockDevice::new(image)))
        .unwrap()
}

/// Every emitted entry, in emission order.
fn emitted(events: &[ScanEvent]) -> Vec<FsEntry> {
    events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::EntriesBatch(b) => Some(b.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Reads a whole entry with randomly sized `read_entry_at` calls.
fn read_entry(
    fs: &dyn MountedFs,
    e: &FsEntry,
    rng: &mut SplitMix64,
) -> Result<Vec<u8>, BibFsError> {
    let len = usize::try_from(e.size).unwrap();
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let want = (1 + rng.index(3 * BS)).min(len - done);
        let n = fs.read_entry_at(e, done as u64, &mut out[done..done + want])?;
        assert!(n <= want, "{}: read returned {n} > {want}", e.path);
        if n == 0 {
            return Err(BibFsError::Corrupt(format!(
                "{}: short read at {done}",
                e.path
            )));
        }
        done += n;
    }
    let mut tail = [0u8; 8];
    assert_eq!(
        fs.read_entry_at(e, e.size, &mut tail)?,
        0,
        "{}: data past the size",
        e.path
    );
    Ok(out)
}

/// Exercises every read path of a (possibly damaged) image through a
/// [`CountingBlockDevice`]: probe, open, info, history (and history scans), the
/// allocation bitmap, both scan depths, entry reads at awkward offsets and, with a
/// password, a wrong and a right unlock. Fails on panics (by propagating them), on stream
/// contract violations, on reads beyond the buffer or past an entry's end, and on
/// unbounded I/O.
fn exercise(label: &str, image: Vec<u8>, password: Option<&str>) -> IoStats {
    let len = image.len() as u64;
    let budget = READ_PASSES * len.max(64 * BS as u64) + (8 << 20);
    let dev = CountingBlockDevice::new(image, budget);
    let driver = ApfsDriver::new();
    let _ = driver.probe(dev.as_ref());
    let mut problems: Vec<String> = Vec::new();
    if let Ok(mut fs) = driver.open(Arc::clone(&dev) as Arc<dyn BlockDevice>) {
        let _ = fs.info();
        if let Ok(Some(bm)) = fs.allocation_bitmap() {
            let _ = bm.block_size();
            let _ = bm.is_range_allocated(0, len.max(1));
            let _ = bm.is_range_allocated(len / 2, 1);
            let _ = bm.is_range_allocated(u64::MAX - 4096, 8192);
        }
        let points = fs.history_points().unwrap_or_default();
        // The newest point is the live state, scanned below.
        for p in points.iter().skip(1).take(3) {
            let mut opts = ScanOptions::new(ScanMode::FastOnly);
            opts.history_id = Some(p.id.clone());
            let out = fs.scan_latest(&opts);
            problems.extend(
                check_stream_events(&out.events)
                    .into_iter()
                    .map(|e| format!("history {}: {e}", p.id)),
            );
        }
        // A deep scan starts with the same live-tree walk as a fast one and emits
        // everything it does (fast scans run above, on history points, and after unlock).
        scan_and_read(fs.as_ref(), ScanMode::DeepMetadata, &mut problems);
        if let Some(pw) = password {
            if fs.unlock(&creds(Some(pw), None)).is_ok() {
                scan_and_read(fs.as_ref(), ScanMode::FastOnly, &mut problems);
            }
        }
        let mut raw = [0u8; 64];
        let _ = fs.read_raw_bytes(u64::MAX - 10, &mut raw);
        let _ = fs.read_raw_bytes(len, &mut raw);
    }
    let stats = dev.stats();
    assert!(
        !dev.tripped.load(Ordering::Relaxed),
        "{label}: unbounded I/O: {} bytes in {} reads (budget {budget})",
        stats.bytes,
        stats.calls
    );
    assert!(
        stats.max_request <= MAX_REQUEST,
        "{label}: a single read of {} bytes",
        stats.max_request
    );
    assert!(problems.is_empty(), "{label}: {problems:#?}");
    stats
}

fn scan_and_read(fs: &dyn MountedFs, mode: ScanMode, problems: &mut Vec<String>) {
    let out = fs.scan_latest(&ScanOptions::new(mode));
    problems.extend(
        check_stream_events(&out.events)
            .into_iter()
            .map(|e| format!("{mode:?}: {e}")),
    );
    let mut buf = vec![0u8; 3 * BS + 17];
    for e in out.entries.iter().take(32) {
        for off in [0, e.size.saturating_sub(1), e.size, u64::MAX - 5] {
            if let Ok(n) = fs.read_entry_at(e, off, &mut buf) {
                if n > buf.len() {
                    problems.push(format!("{}: read returned {n} bytes", e.path));
                }
                if e.kind == EntryKind::File && n as u64 > e.size.saturating_sub(off) {
                    problems.push(format!(
                        "{}: read of {n} bytes at {off} past size {}",
                        e.path, e.size
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Structure-aware mutation
// ---------------------------------------------------------------------------------------

/// Values that blow up length, count, offset and pointer fields.
fn explosive(rng: &mut SplitMix64, width: usize, own: u64, other: u64, blocks: u64) -> u64 {
    let v = match rng.below(14) {
        0 => 0,
        1 => 1,
        2 => u64::MAX,
        3 => u64::from(u32::MAX),
        4 => u64::from(u16::MAX),
        5 => 0x8000_0000,
        6 => 1 << 63,
        7 => own,
        8 => other,
        9 => blocks,
        10 => blocks + 1,
        11 => (BS as u64) - 1,
        12 => 0x7FFF,
        _ => rng.next_u64(),
    };
    match width {
        1 => v & 0xFF,
        2 => v & 0xFFFF,
        4 => v & 0xFFFF_FFFF,
        _ => v,
    }
}

fn write_le(b: &mut [u8], off: usize, width: usize, v: u64) {
    let bytes = v.to_le_bytes();
    for (i, byte) in bytes.iter().take(width).enumerate() {
        if let Some(d) = b.get_mut(off + i) {
            *d = *byte;
        }
    }
}

/// Damages one block of `region`: decrypts it first when it is encrypted (so the
/// damage is structural rather than random ciphertext), applies one mutation, then
/// usually repairs its checksum (so the damage reaches the parsers) and re-encrypts it.
fn mutate_block(fx: &Fixture, img: &mut [u8], rng: &mut SplitMix64, region: Region) -> String {
    let blocks: Vec<u64> = fx
        .regions
        .iter()
        .filter(|(r, _)| *r == region)
        .map(|&(_, p)| p)
        .collect();
    if blocks.is_empty() {
        return String::new();
    }
    let paddr = rng.pick(&blocks);
    let other = fx.regions[rng.index(fx.regions.len())].1;
    let off = paddr as usize * BS;
    let mut b = img[off..off + BS].to_vec();
    let crypt = fx.crypt.get(&paddr).filter(|_| rng.chance(85));
    if let Some((k, unit)) = crypt {
        k.decrypt(&mut b, *unit).unwrap();
    }
    let hot = hot_offsets(region);
    let desc = match rng.below(7) {
        0 => {
            let n = 1 + rng.below(4);
            for _ in 0..n {
                let at = if rng.chance(60) {
                    rng.pick(hot) + rng.index(8)
                } else {
                    rng.index(BS)
                };
                if let Some(x) = b.get_mut(at) {
                    *x ^= 1 << rng.below(8);
                }
            }
            format!("{n} bit flips")
        }
        1 | 2 => {
            let width = rng.pick(&[1usize, 2, 4, 8]);
            let mut at = rng.pick(hot);
            if rng.chance(30) {
                at += 1 + rng.index(7);
            }
            let v = explosive(rng, width, paddr, other, (fx.image.len() / BS) as u64);
            write_le(&mut b, at, width, v);
            format!("u{} {v:#x} at {at}", width * 8)
        }
        3 => {
            let (s, e) = rng.pick(&[(0usize, 32usize), (32, 56), (0, 56), (24, 32)]);
            b[s..e].fill(0);
            format!("zeroed {s}..{e}")
        }
        4 => {
            let at = if rng.chance(50) {
                rng.pick(hot)
            } else {
                rng.index(BS)
            };
            let n = (1 + rng.index(64)).min(BS - at.min(BS));
            if at < BS {
                rng.fill(&mut b[at..at + n]);
            }
            format!("{n} random bytes at {at}")
        }
        5 => {
            let at = rng.pick(hot) & !7;
            let v = rng.pick(&[paddr, other, 0, 1, u64::MAX, paddr + 1]);
            write_le(&mut b, at, 8, v);
            format!("pointer {v:#x} at {at}")
        }
        _ => {
            let from = other as usize * BS;
            b.copy_from_slice(&fx.image[from..from + BS]);
            format!("replaced by block {other}")
        }
    };
    if rng.chance(75) {
        set_block_checksum(&mut b);
    }
    if let Some((k, unit)) = crypt {
        k.encrypt(&mut b, *unit).unwrap();
    }
    img[off..off + BS].copy_from_slice(&b);
    format!("{region:?}@{paddr}: {desc}")
}

/// A mutated copy of `fx.image`: one to three structural mutations in `regions`, and
/// sometimes a truncation.
fn mutated(fx: &Fixture, rng: &mut SplitMix64, regions: &[Region]) -> (Vec<u8>, String) {
    let mut img = fx.image.clone();
    let mut what = Vec::new();
    for _ in 0..1 + rng.below(3) {
        let r = rng.pick(regions);
        what.push(mutate_block(fx, &mut img, rng, r));
    }
    if rng.chance(8) {
        let cut = if rng.chance(50) {
            rng.index(img.len() / BS) * BS
        } else {
            rng.index(img.len())
        };
        img.truncate(cut);
        what.push(format!("truncated to {cut}"));
    }
    (img, what.join("; "))
}

// ---------------------------------------------------------------------------------------
// Property 0: the generator itself
// ---------------------------------------------------------------------------------------

#[test]
fn splitmix64_matches_reference_and_is_deterministic() {
    // Reference outputs of SplitMix64 seeded with 0 and 1234567.
    let mut r = SplitMix64::new(0);
    assert_eq!(r.next_u64(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(r.next_u64(), 0x6E78_9E6A_A1B9_65F4);
    let mut r = SplitMix64::new(1_234_567);
    assert_eq!(r.next_u64(), 6_457_827_717_110_365_317);
    assert_eq!(r.next_u64(), 3_203_168_211_198_807_973);
    let a: Vec<u64> = (0..64)
        .map({
            let mut r = SplitMix64::new(99);
            move |_| r.next_u64()
        })
        .collect();
    let b: Vec<u64> = (0..64)
        .map({
            let mut r = SplitMix64::new(99);
            move |_| r.next_u64()
        })
        .collect();
    assert_eq!(a, b);
    let mut r = SplitMix64::new(7);
    let mut v: Vec<u32> = (0..50).collect();
    r.shuffle(&mut v);
    let mut sorted = v.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..50).collect::<Vec<u32>>());
    assert_ne!(v, sorted);
}

// ---------------------------------------------------------------------------------------
// Baseline: the fixtures are valid and read back exactly
// ---------------------------------------------------------------------------------------

#[test]
fn rich_fixture_reads_back_exactly() {
    watchdog("rich_fixture_reads_back_exactly", WATCHDOG, || {
        for seed in 0..2u64 {
            let fx = rich_fixture(0xF1_0000 + seed, seed == 0);
            let stats = exercise(
                &format!("pristine seed {seed}"),
                fx.image.clone(),
                fx.password.as_deref(),
            );
            assert!(stats.bytes > 0);

            let mut fs = open(fx.image.clone());
            assert!(fs.info().encrypted, "seed {seed}");
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
            out.result.as_ref().unwrap();
            let by_path: HashMap<&str, &FsEntry> =
                out.entries.iter().map(|e| (e.path.as_str(), e)).collect();
            let mut rng = SplitMix64::new(seed);
            for (path, want) in &fx.files {
                if path.starts_with("/Beta") {
                    continue;
                }
                let e = by_path
                    .get(path.as_str())
                    .unwrap_or_else(|| panic!("seed {seed}: {path} missing"));
                assert_eq!(
                    &read_entry(fs.as_ref(), e, &mut rng).unwrap(),
                    want,
                    "seed {seed}: {path}"
                );
            }
            // Deleted and orphaned entries are recovered too.
            for want in ["/Alpha/Docs/old_only.txt", "/Alpha/Trash/gone.txt"] {
                assert!(
                    by_path.contains_key(want),
                    "seed {seed}: {want} not recovered"
                );
            }
            let gone = by_path["/Alpha/Trash/gone.txt"];
            assert!(gone.deleted);
            assert_eq!(read_entry(fs.as_ref(), gone, &mut rng).unwrap().len(), 1500);
            assert_eq!(by_path["/Alpha/link"].kind, EntryKind::Symlink);

            fs.unlock(&creds(Some(RICH_PASSWORD), None)).unwrap();
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
            for (path, want) in fx.files.iter().filter(|(p, _)| p.starts_with("/Beta")) {
                let e = out
                    .entries
                    .iter()
                    .find(|e| &e.path == path)
                    .unwrap_or_else(|| panic!("seed {seed}: {path} missing after unlock"));
                assert_eq!(
                    &read_entry(fs.as_ref(), e, &mut rng).unwrap(),
                    want,
                    "seed {seed}: {path}"
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------------------
// Property 1: structure-aware mutation never panics, hangs or reads without bound
// ---------------------------------------------------------------------------------------

/// Mutates the light rich fixture `rounds` times within `regions` and exercises each
/// result (unlocking the encrypted volume too when `unlock`).
fn fuzz_regions(
    name: &'static str,
    seed: u64,
    rounds: u64,
    regions: &'static [Region],
    unlock: bool,
) {
    watchdog(name, WATCHDOG, move || {
        let fx = rich_fixture(seed, false);
        let mut rng = SplitMix64::new(seed ^ 0xA5A5_5A5A);
        let password = fx.password.as_deref().filter(|_| unlock);
        for round in 0..rounds {
            let (img, what) = mutated(&fx, &mut rng, regions);
            let label = format!("{name} seed {seed:#x} round {round}: {what}");
            exercise(&label, img, password);
        }
    });
}

#[test]
fn fuzz_container_superblock_and_checkpoints() {
    fuzz_regions(
        "fuzz_container_superblock_and_checkpoints",
        0x5EED_0001,
        40,
        &[Region::NxSuperblock, Region::CheckpointMap],
        false,
    );
}

#[test]
fn fuzz_object_maps() {
    fuzz_regions(
        "fuzz_object_maps",
        0x5EED_0002,
        40,
        &[Region::OmapPhys, Region::OmapNode, Region::VolumeSb],
        false,
    );
}

#[test]
fn fuzz_fs_trees_and_orphans() {
    fuzz_regions(
        "fuzz_fs_trees_and_orphans",
        0x5EED_0003,
        48,
        &[
            Region::FsIndex,
            Region::FsLeaf,
            Region::Orphan,
            Region::Data,
        ],
        false,
    );
}

#[test]
fn fuzz_space_manager_and_keybags() {
    fuzz_regions(
        "fuzz_space_manager_and_keybags",
        0x5EED_0004,
        36,
        &[
            Region::Spaceman,
            Region::ChunkInfo,
            Region::Bitmap,
            Region::Keybag,
        ],
        true,
    );
}

#[test]
fn fuzz_everything_at_once() {
    fuzz_regions(
        "fuzz_everything_at_once",
        0x5EED_0005,
        40,
        ALL_REGIONS,
        true,
    );
}

#[test]
fn truncated_and_zeroed_images_fail_cleanly() {
    watchdog("truncated_and_zeroed_images_fail_cleanly", WATCHDOG, || {
        let fx = small_fixture(0x7C7);
        let len = fx.image.len();
        let mut rng = SplitMix64::new(0x7C7);
        let mut cuts = vec![
            0,
            1,
            31,
            32,
            36,
            512,
            BS - 1,
            BS,
            BS + 1,
            2 * BS,
            len / 2,
            len - 1,
        ];
        for _ in 0..6 {
            cuts.push(rng.index(len));
        }
        for cut in cuts {
            exercise(
                &format!("cut at {cut}"),
                fx.image[..cut].to_vec(),
                fx.password.as_deref(),
            );
        }
        // Zeroed block 0 (recovery from the checkpoint ring), zeroed ring, zeroed
        // headers of every metadata block, all-0xFF and random images.
        let mut z = fx.image.clone();
        z[..BS].fill(0);
        let stats = exercise("block 0 zeroed", z.clone(), None);
        assert!(stats.calls > 0);
        z[BS..9 * BS].fill(0);
        exercise("block 0 and ring zeroed", z, None);
        let mut h = fx.image.clone();
        for &(r, p) in &fx.regions {
            if r != Region::Data && r != Region::Bitmap {
                h[p as usize * BS..p as usize * BS + 56].fill(0);
            }
        }
        exercise("every header zeroed", h, fx.password.as_deref());
        exercise("all 0xFF", vec![0xFF; len], None);
        exercise("random", rng.bytes(len), None);
    });
}

#[test]
fn explosive_superblock_fields_stay_bounded() {
    // Every hot superblock field (both block 0 and the live checkpoint copy) set to
    // explosive values, with a valid checksum, one field at a time.
    watchdog("explosive_superblock_fields_stay_bounded", WATCHDOG, || {
        let fx = small_fixture(0xB16);
        let nx_blocks: Vec<u64> = fx
            .regions
            .iter()
            .filter(|(r, _)| *r == Region::NxSuperblock)
            .map(|&(_, p)| p)
            .collect();
        let values = [0u64, 1, u64::MAX, 1 << 20, 0x7FFF_FFFF, 0x8000_0001];
        for &off in hot_offsets(Region::NxSuperblock) {
            for &v in &values {
                let mut img = fx.image.clone();
                for &p in &nx_blocks {
                    let b = &mut img[p as usize * BS..(p as usize + 1) * BS];
                    let width = if matches!(off, 36 | 104 | 108 | 128..=148 | 180) {
                        4
                    } else {
                        8
                    };
                    write_le(b, off, width, v);
                    set_block_checksum(b);
                }
                exercise(&format!("nxsb[{off}] = {v:#x}"), img, None);
            }
        }
    });
}

// ---------------------------------------------------------------------------------------
// Property 2: cycles always terminate
// ---------------------------------------------------------------------------------------

/// A one-volume image whose file-system tree is given node by node: `(oid, level,
/// is_root, entries)`, every node mapped by the volume object map. The tree's root is
/// `nodes[0]`.
/// One file-system tree node: `(oid, level, is_root, entries)`.
type GraphNode = (u64, u16, bool, Vec<Rec>);

fn graph_image(nodes: &[GraphNode], omap_extra: Vec<OmapEntry>) -> Vec<u8> {
    let mut img = Img::new(64);
    let space = alloc_space(&mut img);
    let xid = 9;
    let mut omap: Vec<OmapEntry> = Vec::new();
    for (oid, level, is_root, entries) in nodes {
        let p = img.alloc();
        let node = var_node(
            *oid,
            xid,
            (obj_type::OBJ_VIRTUAL, obj_type::FSTREE),
            *is_root,
            *level,
            entries,
        );
        img.put_region(Region::FsLeaf, p, &node);
        omap.push((*oid, xid, 0, p));
    }
    omap.extend(omap_extra);
    let omap_phys = write_omap(&mut img, xid, omap, 64);
    let v = Vol::new("Cyc", 0);
    let sb = encode_vol_sb(v.oid, xid, 0, omap_phys, nodes[0].0, v.uuid, "Cyc");
    let sbp = img.alloc();
    img.put_region(Region::VolumeSb, sbp, &sb);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid,
            vols: vec![(v.oid, sbp)],
            slot: 0,
            keylocker: None,
        },
        &space,
    );
    finish(&mut img, &space, &nx);
    img.buf
}

fn index_entry(first_obj: u64, child: u64) -> Rec {
    (
        jkey(first_obj, j_type::INODE).to_le_bytes().to_vec(),
        child.to_le_bytes().to_vec(),
    )
}

#[test]
fn btree_child_pointer_cycles_terminate() {
    watchdog("btree_child_pointer_cycles_terminate", WATCHDOG, || {
        let root_dir = Ino::dir(ino::ROOT_DIR_INO_NUM, ino::ROOT_DIR_PARENT, "root").record();
        let leaf = |oid: u64| -> GraphNode {
            (
                oid,
                0,
                false,
                vec![root_dir.clone(), Ino::file(20, 2, "f", 0).record()],
            )
        };
        let mut rng = SplitMix64::new(0xC1C1E);
        let mut cases: Vec<(String, Vec<GraphNode>)> = vec![
            (
                "self loop".into(),
                vec![(500, 1, true, vec![index_entry(1, 500)])],
            ),
            (
                "self loop at level 0 claim".into(),
                vec![(500, 0, true, vec![index_entry(1, 500)])],
            ),
            (
                "two-node cycle".into(),
                vec![
                    (500, 2, true, vec![index_entry(1, 501)]),
                    (501, 1, false, vec![index_entry(1, 500)]),
                ],
            ),
            (
                "three-node cycle".into(),
                vec![
                    (500, 3, true, vec![index_entry(1, 501)]),
                    (501, 2, false, vec![index_entry(1, 502)]),
                    (502, 1, false, vec![index_entry(1, 500)]),
                ],
            ),
            (
                "cycle beside a valid leaf".into(),
                vec![
                    (
                        500,
                        2,
                        true,
                        vec![index_entry(1, 501), index_entry(30, 503)],
                    ),
                    (
                        501,
                        1,
                        false,
                        vec![index_entry(1, 510), index_entry(2, 500)],
                    ),
                    leaf(510),
                    (
                        503,
                        1,
                        false,
                        vec![index_entry(30, 503), index_entry(31, 501)],
                    ),
                ],
            ),
            (
                "equal levels pointing at each other".into(),
                vec![
                    (500, 1, true, vec![index_entry(1, 501), index_entry(2, 502)]),
                    (501, 1, false, vec![index_entry(1, 502)]),
                    (502, 1, false, vec![index_entry(1, 501)]),
                ],
            ),
            (
                "fan-in diamond".into(),
                vec![
                    (500, 2, true, vec![index_entry(1, 501), index_entry(2, 502)]),
                    (
                        501,
                        1,
                        false,
                        vec![index_entry(1, 510), index_entry(2, 510)],
                    ),
                    (
                        502,
                        1,
                        false,
                        vec![index_entry(1, 510), index_entry(3, 510)],
                    ),
                    leaf(510),
                ],
            ),
        ];
        // Random graphs: 2..6 index nodes with random levels (some beyond the depth
        // limit) and random child pointers, plus one real leaf.
        for g in 0..24 {
            let n = 2 + rng.index(5);
            let mut nodes = Vec::new();
            for i in 0..n {
                let level = rng.pick(&[1u16, 1, 2, 3, 0, 40, u16::MAX]);
                let kids: Vec<Rec> = (0..1 + rng.index(4))
                    .map(|k| index_entry(k as u64 + 1, 500 + rng.below(n as u64 + 1)))
                    .collect();
                nodes.push((500 + i as u64, level, i == 0, kids));
            }
            nodes.push(leaf(500 + n as u64));
            cases.push((format!("random graph {g}"), nodes));
        }
        for (name, nodes) in cases {
            let img = graph_image(&nodes, Vec::new());
            exercise(&format!("btree {name}"), img.clone(), None);
            let fs = open(img);
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
            let ids: Vec<u64> = emitted(&out.events).iter().map(|e| e.id).collect();
            let unique: HashSet<u64> = ids.iter().copied().collect();
            assert!(
                ids.len() < 4 * unique.len().max(1) + 8,
                "{name}: {} emissions",
                ids.len()
            );
        }
    });
}

#[test]
fn object_map_cycles_terminate() {
    watchdog("object_map_cycles_terminate", WATCHDOG, || {
        let root_dir = Ino::dir(ino::ROOT_DIR_INO_NUM, ino::ROOT_DIR_PARENT, "root").record();
        let base = graph_image(&[(500, 0, true, vec![root_dir])], Vec::new());
        let fx_regions = {
            // Find the volume object map's root node and the container's.
            let mut v = Vec::new();
            for p in 0..(base.len() / BS) as u64 {
                let b = &base[p as usize * BS..(p as usize + 1) * BS];
                let t = u32::from_le_bytes(b[24..28].try_into().unwrap());
                let st = u32::from_le_bytes(b[28..32].try_into().unwrap());
                if t & 0xFFFF == obj_type::BTREE && st == obj_type::OMAP {
                    v.push(p);
                }
            }
            v
        };
        assert_eq!(
            fx_regions.len(),
            2,
            "one volume and one container object map"
        );
        let mut rng = SplitMix64::new(0x0CC);
        for round in 0..40 {
            let mut img = base.clone();
            let target = rng.pick(&fx_regions);
            let len = img.len();
            let off = target as usize * BS;
            let b = &mut img[off..off + BS];
            let desc = match rng.below(5) {
                0 => {
                    // Root becomes an index node pointing at itself.
                    let node = omap_node(target, 9, true, 1, &[(1, 1, 0, target)]);
                    b.copy_from_slice(&node);
                    "self-referencing omap index".to_string()
                }
                1 => {
                    // Two index nodes pointing at each other (the second overwrites
                    // block 15, unused).
                    let other = 15u64;
                    b.copy_from_slice(&omap_node(target, 9, true, 2, &[(1, 1, 0, other)]));
                    let o = other as usize * BS;
                    if o + BS <= len {
                        let n = omap_node(other, 9, false, 1, &[(1, 1, 0, target)]);
                        img[o..o + BS].copy_from_slice(&n);
                    }
                    "two omap index nodes in a cycle".to_string()
                }
                2 => {
                    // Mappings that point object ids at object-map nodes and
                    // superblocks (type confusion loops).
                    let entries: Vec<OmapEntry> = (0..4)
                        .map(|i| (500 + i, 9, 0, rng.pick(&fx_regions)))
                        .chain([(1024, 9, 0, 0), (1024, 10, 0, target)])
                        .collect();
                    b.copy_from_slice(&omap_node(target, 9, true, 0, &entries));
                    "mappings into object-map nodes".to_string()
                }
                3 => {
                    let level = rng.pick(&[1u16, 7, 40, u16::MAX]);
                    let kids: Vec<OmapEntry> =
                        (0..3).map(|i| (i, 1, 0, rng.pick(&fx_regions))).collect();
                    b.copy_from_slice(&omap_node(target, 9, true, level, &kids));
                    format!("index at level {level} into object maps")
                }
                _ => {
                    let mut entries: Vec<OmapEntry> = (0..6)
                        .map(|_| {
                            (
                                rng.range(1, 2000),
                                rng.range(1, 12),
                                0,
                                rng.pick(&fx_regions),
                            )
                        })
                        .collect();
                    entries.sort_by_key(|e| (e.0, e.1));
                    b.copy_from_slice(&omap_node(target, 9, true, 0, &entries));
                    "random mappings into object maps".to_string()
                }
            };
            exercise(
                &format!("omap round {round}: {desc} at {target}"),
                img,
                None,
            );
        }
    });
}

/// A one-volume image whose live tree holds `inodes`, plus orphaned leaves (free
/// blocks) holding `orphans`.
fn tree_image(inodes: &[Ino], orphans: &[Vec<Ino>]) -> Vec<u8> {
    let mut img = Img::new(80);
    let space = alloc_space(&mut img);
    let mut v = Vol::new("Loops", 0);
    v.leaf_cap = 20;
    v.records.extend(inodes.iter().map(Ino::record));
    for (i, leaf) in orphans.iter().enumerate() {
        let recs: Vec<Rec> = leaf.iter().map(Ino::record).collect();
        let node = var_node(
            90_000 + i as u64,
            5,
            (obj_type::OBJ_VIRTUAL, obj_type::FSTREE),
            false,
            0,
            &recs,
        );
        let p = img.alloc();
        img.free.insert(p);
        img.put_region(Region::Orphan, p, &node);
    }
    let sb = write_volume(&mut img, &v, 9);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 9,
            vols: vec![(v.oid, sb)],
            slot: 0,
            keylocker: None,
        },
        &space,
    );
    finish(&mut img, &space, &nx);
    img.buf
}

#[test]
fn directory_parent_cycles_terminate() {
    watchdog("directory_parent_cycles_terminate", WATCHDOG, || {
        let mut cases: Vec<(String, Vec<Ino>, Vec<Vec<Ino>>)> = vec![
            ("self parent".into(), vec![Ino::dir(20, 20, "me")], vec![]),
            (
                "two-cycle".into(),
                vec![
                    Ino::dir(20, 21, "a"),
                    Ino::dir(21, 20, "b"),
                    Ino::file(22, 21, "f", 0),
                ],
                vec![],
            ),
            (
                "three-cycle".into(),
                vec![
                    Ino::dir(20, 22, "a"),
                    Ino::dir(21, 20, "b"),
                    Ino::dir(22, 21, "c"),
                    Ino::file(23, 22, "f", 0),
                ],
                vec![],
            ),
            (
                "root inside a cycle".into(),
                vec![
                    Ino::dir(ino::ROOT_DIR_INO_NUM, 20, "root2"),
                    Ino::dir(20, 2, "x"),
                ],
                vec![],
            ),
            (
                "orphan two-cycle".into(),
                vec![],
                vec![vec![Ino::dir(300, 301, "oa"), Ino::dir(301, 300, "ob")]],
            ),
            (
                "orphan cycle across leaves".into(),
                vec![],
                vec![
                    vec![Ino::dir(300, 302, "oa"), Ino::file(310, 300, "f1", 0)],
                    vec![Ino::dir(301, 300, "ob")],
                    vec![Ino::dir(302, 301, "oc"), Ino::file(311, 302, "f2", 0)],
                ],
            ),
            (
                "orphan self parent".into(),
                vec![],
                vec![vec![Ino::dir(300, 300, "self")]],
            ),
            (
                "orphan points into live cycle".into(),
                vec![Ino::dir(20, 21, "a"), Ino::dir(21, 20, "b")],
                vec![vec![Ino::file(300, 20, "into_cycle", 0)]],
            ),
        ];
        // Chains deeper than the placement limits (live and orphaned).
        let deep: Vec<Ino> = (0..320u64)
            .map(|i| Ino::dir(1000 + i, if i == 0 { 2 } else { 999 + i }, &format!("d{i}")))
            .collect();
        cases.push(("320-deep live chain".into(), deep, vec![]));
        let deep_orphans: Vec<Vec<Ino>> = (0..300u64)
            .collect::<Vec<_>>()
            .chunks(20)
            .map(|c| {
                c.iter()
                    .map(|&i| Ino::dir(5000 + i, 5001 + i, &format!("o{i}")))
                    .collect()
            })
            .collect();
        cases.push(("300-deep orphan chain".into(), vec![], deep_orphans));
        let mut rng = SplitMix64::new(0xD1C);
        for g in 0..10 {
            let n = 3 + rng.index(10);
            let inodes: Vec<Ino> = (0..n as u64)
                .map(|i| {
                    let parent = 20 + rng.below(n as u64 + 1);
                    if rng.chance(70) {
                        Ino::dir(20 + i, parent, &format!("g{i}"))
                    } else {
                        Ino::file(20 + i, parent, &format!("g{i}"), 0)
                    }
                })
                .collect();
            let orphans = vec![(0..n as u64)
                .map(|i| Ino::dir(400 + i, 400 + rng.below(n as u64 + 1), &format!("r{i}")))
                .collect()];
            cases.push((format!("random parent graph {g}"), inodes, orphans));
        }
        for (name, inodes, orphans) in cases {
            let img = tree_image(&inodes, &orphans);
            exercise(&format!("parents {name}"), img.clone(), None);
            let fs = open(img);
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
            out.result.as_ref().unwrap();
            for e in &out.entries {
                assert!(
                    e.path.len() < 64 * 1024,
                    "{name}: path of {} bytes",
                    e.path.len()
                );
                let depth = e.path.matches('/').count();
                assert!(depth <= 4096 + 8, "{name}: depth {depth}");
            }
            // Every live inode of the volume is emitted exactly once in the final view.
            let ids: HashSet<u64> = out.entries.iter().map(|e| e.id & ((1 << 56) - 1)).collect();
            for i in &inodes {
                assert!(ids.contains(&i.id), "{name}: inode {} lost", i.id);
            }
        }
    });
}

// ---------------------------------------------------------------------------------------
// Property 3: decmpfs round trips and damage
// ---------------------------------------------------------------------------------------

/// Builds the reader of a compressed file through the public API, with the resource
/// fork either embedded or in extents on a device (at a random block alignment).
fn decmpfs_reader(
    c: &Compressed,
    embedded: bool,
    rng: &mut SplitMix64,
) -> fs_apfs::Result<fs_apfs::volume::FileReader> {
    let dev_blocks = 2 + c.rsrc.as_ref().map_or(0, |r| r.len().div_ceil(BS)) + 2;
    let mut disk = vec![0u8; dev_blocks * BS];
    let rsrc = match &c.rsrc {
        None => None,
        Some(r) if embedded => Some(ResourceFork::Embedded(r.clone())),
        Some(r) => {
            // Split the fork into one or two extents at block granularity.
            let start = 1 + rng.below(2);
            let off = start as usize * BS;
            disk[off..off + r.len()].copy_from_slice(r);
            let blocks = r.len().div_ceil(BS) as u64;
            let mut ext = Vec::new();
            let split = if blocks > 1 && rng.chance(50) {
                rng.range(1, blocks - 1)
            } else {
                blocks
            };
            ext.push(fs_apfs::volume::FileExtent {
                logical_addr: 0,
                len: split * BS as u64,
                phys_block_num: start,
                crypto_id: 0,
                flags: 0,
            });
            if split < blocks {
                ext.push(fs_apfs::volume::FileExtent {
                    logical_addr: split * BS as u64,
                    len: (blocks - split) * BS as u64,
                    phys_block_num: start + split,
                    crypto_id: 0,
                    flags: 0,
                });
            }
            Some(ResourceFork::Extents(ext, r.len() as u64))
        }
    };
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(disk));
    reader_from_decmpfs(dev, BS as u32, None, &c.xattr, rsrc)
}

fn read_reader(
    r: &fs_apfs::volume::FileReader,
    size: usize,
    rng: &mut SplitMix64,
) -> fs_apfs::Result<Vec<u8>> {
    let mut out = vec![0u8; size];
    let mut done = 0;
    while done < size {
        let want = (1 + rng.index(80_000)).min(size - done);
        let n = r.read_at(done as u64, &mut out[done..done + want])?;
        assert!(n <= want);
        if n == 0 {
            return Err(fs_apfs::Error::Corrupt("short read".into()));
        }
        done += n;
    }
    Ok(out)
}

#[test]
fn decmpfs_round_trips_bit_for_bit() {
    watchdog("decmpfs_round_trips_bit_for_bit", WATCHDOG, || {
        let mut rng = SplitMix64::new(0xDEC0);
        for case in 0..72u64 {
            let codec = CODECS[(case % 4) as usize];
            let len = match rng.below(4) {
                0 => rng.index(64),
                1 => rng.index(4000),
                2 => rng.index(70_000),
                _ => 60_000 + rng.index(80_000),
            };
            let data = payload(&mut rng, len);
            let inline = rng.chance(50);
            let c = compress_file(codec, &data, inline, &mut rng);
            let embedded = rng.chance(30);
            let label = format!(
                "case {case}: {codec:?} {len} bytes, {}",
                if c.rsrc.is_none() {
                    "inline"
                } else if embedded {
                    "embedded fork"
                } else {
                    "fork extents"
                }
            );
            let r =
                decmpfs_reader(&c, embedded, &mut rng).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(r.size(), len as u64, "{label}");
            let back = read_reader(&r, len, &mut rng).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(back == data, "{label}: content differs");
            assert_eq!(r.read_at(len as u64, &mut [0u8; 16]).unwrap(), 0, "{label}");
            assert_eq!(r.read_at(u64::MAX, &mut [0u8; 16]).unwrap(), 0, "{label}");
            // Random windows.
            for _ in 0..4 {
                if len == 0 {
                    break;
                }
                let at = rng.index(len);
                let n = 1 + rng.index(len - at);
                let mut buf = vec![0u8; n];
                assert_eq!(r.read_at(at as u64, &mut buf).unwrap(), n, "{label}");
                assert!(buf == data[at..at + n], "{label}: window {at}+{n}");
            }
        }
    });
}

#[test]
fn decmpfs_round_trips_through_the_driver() {
    watchdog("decmpfs_round_trips_through_the_driver", WATCHDOG, || {
        for seed in 0..4u64 {
            let mut rng = SplitMix64::new(0xD21 + seed);
            let mut img = Img::new(TOTAL_BLOCKS);
            let space = alloc_space(&mut img);
            let mut v = Vol::new("Comp", 0);
            v.leaf_cap = 3;
            let mut want = BTreeMap::new();
            for i in 0..5u64 {
                let codec = CODECS[rng.index(4)];
                let len = if rng.chance(40) {
                    rng.index(3000)
                } else {
                    rng.index(140_000)
                };
                let data = payload(&mut rng, len);
                let c = compress_file(codec, &data, rng.chance(50), &mut rng);
                let name = format!("f{i}.{codec:?}");
                add_compressed_file(
                    &mut img,
                    &mut v,
                    (100 + i, 2, &name),
                    len as u64,
                    &c,
                    2000 + i,
                );
                want.insert(format!("/Comp/{name}"), data);
            }
            let sb = write_volume(&mut img, &v, 9);
            let nx = write_checkpoint(
                &mut img,
                &Checkpoint {
                    xid: 9,
                    vols: vec![(v.oid, sb)],
                    slot: 0,
                    keylocker: None,
                },
                &space,
            );
            finish(&mut img, &space, &nx);
            let fs = open(img.buf);
            let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
            for (path, data) in &want {
                let e = out
                    .entries
                    .iter()
                    .find(|e| &e.path == path)
                    .unwrap_or_else(|| panic!("seed {seed}: {path}"));
                assert_eq!(e.size, data.len() as u64, "seed {seed}: {path}");
                let back = read_entry(fs.as_ref(), e, &mut rng)
                    .unwrap_or_else(|e| panic!("seed {seed}: {path}: {e}"));
                assert!(&back == data, "seed {seed}: {path} differs");
            }
        }
    });
}

#[test]
fn corrupted_decmpfs_streams_fail_or_stay_exact() {
    watchdog(
        "corrupted_decmpfs_streams_fail_or_stay_exact",
        WATCHDOG,
        || {
            let mut rng = SplitMix64::new(0xBAD_DEC);
            for case in 0..160u64 {
                let codec = CODECS[(case % 3) as usize];
                let cap = if rng.chance(60) { 2500 } else { 70_000 };
                let len = 1 + rng.index(cap);
                let data = payload(&mut rng, len);
                let inline = rng.chance(50);
                let mut c =
                    compress_file_with(codec, &data, inline, !codec.self_checking(), &mut rng);
                let truncate = rng.chance(40);
                // Damage the compressed bytes: the inline payload or the fork.
                let (target, start): (&mut Vec<u8>, usize) = match c.rsrc.as_mut() {
                    Some(r) => (r, 0),
                    None => (&mut c.xattr, 16),
                };
                if target.len() <= start {
                    continue;
                }
                let what = if truncate {
                    let cut = start + rng.index(target.len() - start);
                    target.truncate(cut);
                    format!("truncated to {cut}")
                } else {
                    let flips = 1 + rng.below(3);
                    for _ in 0..flips {
                        let at = start + rng.index(target.len() - start);
                        target[at] ^= 1 << rng.below(8);
                    }
                    format!("{flips} bit flips")
                };
                let label = format!("case {case}: {codec:?} {len} bytes ({what})");
                let Ok(r) = decmpfs_reader(&c, rng.chance(50), &mut rng) else {
                    continue;
                };
                match read_reader(&r, len, &mut rng) {
                    Err(_) => {}
                    Ok(back) => {
                        // Truncation can only drop data; zlib's checksum catches any flip.
                        // Formats without integrity checks may decode flipped literals, but
                        // never more or fewer bytes than the file holds.
                        if truncate || codec.self_checking() {
                            assert!(back == data, "{label}: silently returned damaged data");
                        } else {
                            assert_eq!(back.len(), len, "{label}");
                        }
                    }
                }
                let mut buf = vec![0u8; 70_000];
                if let Ok(n) = r.read_at(0, &mut buf) {
                    assert!(n <= len.min(buf.len()), "{label}: read {n}");
                }
            }
        },
    );
}

#[test]
fn decmpfs_size_lies_fail_cleanly() {
    watchdog("decmpfs_size_lies_fail_cleanly", WATCHDOG, || {
        let mut rng = SplitMix64::new(0x512E);
        let lies = |real: u64| {
            [
                u64::MAX,
                u64::MAX - 1,
                1 << 63,
                1 << 40,
                (1 << 26) + 1,
                1 << 26,
                real + 1,
                real.saturating_sub(1),
                real * 2 + 7,
                0,
            ]
        };
        for case in 0..16u64 {
            let codec = CODECS[(case % 4) as usize];
            let len = 1 + rng.index(if case % 2 == 0 { 2500 } else { 80_000 });
            let data = payload(&mut rng, len);
            let c = compress_file(codec, &data, case % 2 == 0, &mut rng);
            for lie in lies(len as u64) {
                let mut lying = Compressed {
                    xattr: c.xattr.clone(),
                    rsrc: c.rsrc.clone(),
                };
                put_u64(&mut lying.xattr, 8, lie);
                let label = format!("case {case}: {codec:?} {len} bytes claiming {lie}");
                let Ok(r) = decmpfs_reader(&lying, rng.chance(50), &mut rng) else {
                    continue;
                };
                assert_eq!(r.size(), lie, "{label}");
                // Bounded whole-file reads refuse huge claims instead of allocating.
                if lie > 1 << 24 {
                    assert!(r.read_to_end(1 << 24).is_err(), "{label}");
                }
                for off in [0, lie / 2, lie.saturating_sub(1), u64::MAX - 1] {
                    let mut buf = vec![0u8; 1 + rng.index(70_000)];
                    if let Ok(n) = r.read_at(off, &mut buf) {
                        assert!(n <= buf.len(), "{label}: {n} bytes");
                        // (Uncompressed units are excluded: a unit one byte longer than
                        // its claimed size reads as marker byte plus data.)
                        if codec != Codec::Uncompressed
                            && lie != len as u64
                            && off < len as u64
                            && n > 0
                        {
                            // Whatever is returned is real file data.
                            let end = (off as usize + n).min(len);
                            assert!(
                                buf[..end - off as usize] == data[off as usize..end],
                                "{label}: garbage at {off}"
                            );
                        }
                    }
                }
                if lie == 0 {
                    assert_eq!(r.read_to_end(1 << 20).unwrap(), Vec::<u8>::new(), "{label}");
                }
            }
        }
        // Through the driver: inode and header both claim u64::MAX bytes.
        let mut img = Img::new(64);
        let space = alloc_space(&mut img);
        let mut v = Vol::new("Lies", 0);
        let data = payload(&mut rng, 5000);
        for (i, codec) in CODECS.iter().enumerate() {
            let mut c = compress_file(*codec, &data, i % 2 == 0, &mut rng);
            put_u64(&mut c.xattr, 8, u64::MAX);
            add_compressed_file(
                &mut img,
                &mut v,
                (100 + i as u64, 2, &format!("lie{i}")),
                u64::MAX,
                &c,
                3000 + i as u64,
            );
        }
        let sb = write_volume(&mut img, &v, 9);
        let nx = write_checkpoint(
            &mut img,
            &Checkpoint {
                xid: 9,
                vols: vec![(v.oid, sb)],
                slot: 0,
                keylocker: None,
            },
            &space,
        );
        finish(&mut img, &space, &nx);
        exercise("driver size lies", img.buf.clone(), None);
        let fs = open(img.buf);
        let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
        let mut n_files = 0;
        for e in out.entries.iter().filter(|e| e.name.starts_with("lie")) {
            n_files += 1;
            let mut buf = vec![0u8; 65536];
            let r = fs.read_entry_at(e, 0, &mut buf);
            assert!(r.is_err(), "{}: {r:?}", e.path);
            assert!(fs
                .read_entry_at(e, u64::MAX - 3, &mut buf)
                .map_or(true, |n| n <= 3));
        }
        assert_eq!(n_files, 4);
    });
}

// ---------------------------------------------------------------------------------------
// Property 4: FileVault
// ---------------------------------------------------------------------------------------

/// A container with one encrypted volume holding `files` (name, content, explicit
/// tweak base or none) under `/Vault/Box`, plus an unencrypted volume.
fn vault_image(
    rng: &mut SplitMix64,
    enc: &Enc,
    files: &[(String, Vec<u8>, Option<u64>)],
) -> Fixture {
    let mut img = Img::new(96);
    let space = alloc_space(&mut img);
    let mut vault = Vol::new("Vault", 0);
    vault.vek = Some(enc.xts());
    vault.leaf_cap = 2 + rng.index(4);
    let keylocker = write_keybags(&mut img, 7, &[(vault.uuid, enc.clone())]);
    vault
        .records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Box").record());
    let mut want = BTreeMap::new();
    for (i, (name, content, tweak)) in files.iter().enumerate() {
        if rng.chance(30) {
            img.alloc();
        }
        add_encrypted_file(
            &mut img,
            &mut vault,
            (100 + i as u64, 16, name),
            content,
            *tweak,
        );
        want.insert(format!("/Vault/Box/{name}"), content.clone());
    }
    let mut open_vol = Vol::new("Open", 1);
    open_vol
        .records
        .push(Ino::file(20, 2, "readme", 0).record());
    let sb = write_volume(&mut img, &vault, 7);
    let sb2 = write_volume(&mut img, &open_vol, 7);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 7,
            vols: vec![(vault.oid, sb), (open_vol.oid, sb2)],
            slot: 0,
            keylocker: Some(keylocker),
        },
        &space,
    );
    finish(&mut img, &space, &nx);
    Fixture::from(img, want, Some(enc.password.clone()))
}

fn random_password(rng: &mut SplitMix64) -> String {
    const CHARS: &[char] = &['a', 'Z', '0', ' ', '-', '!', 'é', 'ß', '密', '🔑', 'q', 'x'];
    (0..1 + rng.index(20)).map(|_| rng.pick(CHARS)).collect()
}

fn random_prk(rng: &mut SplitMix64) -> String {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let groups: Vec<String> = (0..6)
        .map(|_| (0..4).map(|_| rng.pick(ALNUM) as char).collect())
        .collect();
    groups.join("-")
}

/// Scans an unlocked filesystem and checks every expected file byte for byte.
fn assert_plaintext(
    label: &str,
    fs: &dyn MountedFs,
    want: &BTreeMap<String, Vec<u8>>,
    rng: &mut SplitMix64,
) {
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
    out.result.as_ref().unwrap();
    for (path, data) in want {
        let e = out
            .entries
            .iter()
            .find(|e| &e.path == path)
            .unwrap_or_else(|| panic!("{label}: {path} missing"));
        let back = read_entry(fs, e, rng).unwrap_or_else(|err| panic!("{label}: {path}: {err}"));
        assert!(&back == data, "{label}: {path} differs");
    }
}

#[test]
fn filevault_correct_credentials_recover_exact_plaintext() {
    watchdog(
        "filevault_correct_credentials_recover_exact_plaintext",
        WATCHDOG,
        || {
            for seed in 0..8u64 {
                let mut rng = SplitMix64::new(0xF11E_0000 + seed);
                let password = random_password(&mut rng);
                let prk = random_prk(&mut rng);
                let enc = Enc::new(&mut rng, &password, Some(&prk));
                let files: Vec<(String, Vec<u8>, Option<u64>)> = (0..2 + rng.index(4))
                    .map(|i| {
                        let len = match rng.below(4) {
                            0 => 0,
                            1 => 1 + rng.index(511),
                            2 => rng.range(1, 3) as usize * BS,
                            _ => 1 + rng.index(4 * BS),
                        };
                        let tweak = rng.chance(50).then(|| rng.range(1, 1 << 40));
                        (format!("file{i}.bin"), payload(&mut rng, len), tweak)
                    })
                    .collect();
                let fx = vault_image(&mut rng, &enc, &files);
                let label = format!("seed {seed}");

                let mut fs = open(fx.image.clone());
                let info = fs.info();
                assert!(info.encrypted, "{label}");
                let ei = info.encryption_info.as_ref().unwrap();
                assert!(
                    ei.unlockable_with_password && ei.unlockable_with_recovery_key,
                    "{label}"
                );
                assert!(ei.hardware_locked_reason.is_none(), "{label}");
                // Locked: names are hidden and content is refused.
                let locked = fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly));
                assert!(
                    !locked
                        .entries
                        .iter()
                        .any(|e| e.path.starts_with("/Vault/Box/")),
                    "{label}"
                );
                // Wrong credentials fail cleanly and leave the volume locked.
                for wrong in [
                    creds(Some(&format!("{password}x")), None),
                    creds(Some(""), None),
                    creds(
                        Some(
                            &password
                                [..password.len() - password.chars().last().unwrap().len_utf8()],
                        ),
                        None,
                    ),
                    creds(None, Some("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")),
                    creds(None, Some(&prk[..prk.len() - 1])),
                ] {
                    match fs.unlock(&wrong) {
                        Err(BibFsError::BadCredentials) => {}
                        other => panic!("{label}: wrong credentials {wrong:?} gave {other:?}"),
                    }
                }
                assert!(fs.unlock(&creds(None, None)).is_err(), "{label}");
                assert!(
                    !fs.scan_latest(&ScanOptions::new(ScanMode::FastOnly))
                        .entries
                        .iter()
                        .any(|e| e.path.starts_with("/Vault/Box/")),
                    "{label}: still locked"
                );
                fs.unlock(&creds(Some(&password), None))
                    .unwrap_or_else(|e| panic!("{label}: password: {e}"));
                assert_plaintext(&label, fs.as_ref(), &fx.files, &mut rng);

                // The recovery key, in any of the forms people type it.
                let variants = [
                    prk.clone(),
                    prk.to_lowercase(),
                    prk.replace('-', ""),
                    format!("  {}  ", prk.replace('-', " ")),
                ];
                let variant = &variants[seed as usize % variants.len()];
                let mut fs = open(fx.image.clone());
                fs.unlock(&creds(None, Some(variant)))
                    .unwrap_or_else(|e| panic!("{label}: recovery key {variant:?}: {e}"));
                assert_plaintext(&label, fs.as_ref(), &fx.files, &mut rng);
            }
        },
    );
}

/// Decrypts keybag block `paddr` of `fx`, lets `f` edit the plaintext, repairs the
/// checksum and re-encrypts it.
fn edit_keybag(fx: &Fixture, img: &mut [u8], paddr: u64, f: impl FnOnce(&mut [u8])) {
    let (k, unit) = &fx.crypt[&paddr];
    let off = paddr as usize * BS;
    let mut b = img[off..off + BS].to_vec();
    k.decrypt(&mut b, *unit).unwrap();
    f(&mut b);
    set_block_checksum(&mut b);
    k.encrypt(&mut b, *unit).unwrap();
    img[off..off + BS].copy_from_slice(&b);
}

/// Byte ranges `(start, len, tag)` of the entries' data in a plaintext keybag block.
fn keybag_entry_ranges(b: &[u8]) -> Vec<(usize, usize, u16)> {
    let n = u16::from_le_bytes([b[34], b[35]]) as usize;
    let mut off = 48;
    let mut out = Vec::new();
    for _ in 0..n.min(16) {
        if off + 24 > b.len() {
            break;
        }
        let tag = u16::from_le_bytes([b[off + 16], b[off + 17]]);
        let len = u16::from_le_bytes([b[off + 18], b[off + 19]]) as usize;
        out.push((off + 24, len.min(b.len().saturating_sub(off + 24)), tag));
        off = (off + 24 + len).div_ceil(16) * 16;
    }
    out
}

#[test]
fn filevault_tampering_never_unlocks_with_a_wrong_key() {
    watchdog(
        "filevault_tampering_never_unlocks_with_a_wrong_key",
        WATCHDOG,
        || {
            let mut rng = SplitMix64::new(0x7A4B);
            let password = "tamper-proof";
            let enc = Enc::new(&mut rng, password, Some(RICH_PRK));
            let files: Vec<(String, Vec<u8>, Option<u64>)> = vec![
                ("a.txt".into(), payload(&mut rng, 3000), None),
                ("b.bin".into(), payload(&mut rng, 2 * BS + 5), Some(77)),
            ];
            let fx = vault_image(&mut rng, &enc, &files);
            let keybags: Vec<u64> = fx
                .regions
                .iter()
                .filter(|(r, _)| *r == Region::Keybag)
                .map(|&(_, p)| p)
                .collect();
            assert_eq!(keybags.len(), 2);
            let mut unlocked_after_tamper = 0;
            for round in 0..64u64 {
                let mut img = fx.image.clone();
                let kb = rng.pick(&keybags);
                let what = match rng.below(6) {
                    0 => {
                        // Raw ciphertext damage: the checksum must reject it.
                        let off = kb as usize * BS + rng.index(BS);
                        img[off] ^= 1 << rng.below(8);
                        "ciphertext bit flip".to_string()
                    }
                    1 | 2 => {
                        // Flip bits inside one entry's data (wrapped keys, salts, DER).
                        let mut what = String::new();
                        edit_keybag(&fx, &mut img, kb, |b| {
                            let ranges = keybag_entry_ranges(b);
                            let (s, l, tag) = ranges[rng.index(ranges.len())];
                            if l > 0 {
                                let at = s + rng.index(l);
                                b[at] ^= 1 << rng.below(8);
                                what = format!("entry tag {tag} byte {}", at - s);
                            }
                        });
                        what
                    }
                    3 => {
                        // Header fields: version, entry count, byte count, entry lengths.
                        let at = rng.pick(&[32usize, 34, 36, 66, 82]);
                        let v = rng.pick(&[0u64, 1, 0xFFFF, u64::from(u32::MAX), 3]);
                        edit_keybag(&fx, &mut img, kb, |b| {
                            write_le(b, at, if at == 36 { 4 } else { 2 }, v)
                        });
                        format!("header[{at}] = {v:#x}")
                    }
                    4 => {
                        // Swap entry UUIDs / tags (records of the wrong user or volume).
                        edit_keybag(&fx, &mut img, kb, |b| {
                            b[48 + rng.index(16)] ^= 0x40;
                            let t = 48 + 16;
                            b[t] = rng.pick(&[1u8, 2, 3, 4, 5, 6, 0xFF]);
                        });
                        "uuid/tag change".to_string()
                    }
                    _ => {
                        // Random bytes over an entry.
                        edit_keybag(&fx, &mut img, kb, |b| {
                            let ranges = keybag_entry_ranges(b);
                            let (s, l, _) = ranges[rng.index(ranges.len())];
                            let n = l.min(1 + rng.index(16));
                            let at = s + rng.index(l.saturating_sub(n) + 1);
                            rng.fill(&mut b[at..at + n]);
                        });
                        "random entry bytes".to_string()
                    }
                };
                let label = format!("round {round}: keybag {kb}: {what}");
                exercise(&label, img.clone(), Some(password));
                let mut fs = open(img);
                let _ = fs.info();
                let _ = fs.unlock(&creds(Some("wrong"), None));
                for c in [creds(Some(password), None), creds(None, Some(RICH_PRK))] {
                    if fs.unlock(&c).is_ok() {
                        // Unlocking succeeded: the key must be the real one.
                        unlocked_after_tamper += 1;
                        assert_plaintext(&label, fs.as_ref(), &fx.files, &mut rng);
                        break;
                    }
                }
            }
            // Some damage (hint text, the unused record, HMACs) leaves the keys intact.
            assert!(unlocked_after_tamper > 0);
        },
    );
}

#[test]
fn filevault_structured_key_blob_attacks() {
    watchdog("filevault_structured_key_blob_attacks", WATCHDOG, || {
        let mut rng = SplitMix64::new(0x4B1B);
        let password = "pw";
        let enc = Enc::new(&mut rng, password, None);
        let content = payload(&mut rng, 900);
        let fx = vault_image(&mut rng, &enc, &[("x".into(), content, None)]);
        let mut vault_uuid = *b"PropApfsVolume00";
        vault_uuid[15] = b'0';
        let vkb = fx
            .regions
            .iter()
            .filter(|(r, _)| *r == Region::Keybag)
            .map(|&(_, p)| p)
            .max()
            .unwrap();
        // Rebuild the volume keybag around a hand-made KEK blob.
        let salt = b"salt-for-user-01";
        let mut dk = [0u8; 32];
        pbkdf2_sha256(password.as_bytes(), salt, enc.iterations, &mut dk).unwrap();
        let good = KeyBlob {
            uuid: enc.user_uuid,
            flags: [0; 8],
            wrapped: aes_wrap(&dk, &enc.kek).unwrap(),
            iterations: enc.iterations,
            kdf_salt: salt.to_vec(),
            hmac_valid: true,
        };
        let variants: Vec<(&str, KeyBlob, bool)> = vec![
            ("intact", good.clone(), true),
            (
                "iterations 0",
                KeyBlob {
                    iterations: 0,
                    ..good.clone()
                },
                false,
            ),
            (
                "iterations over the cap",
                KeyBlob {
                    iterations: 50_000_001,
                    ..good.clone()
                },
                false,
            ),
            (
                "iterations u64::MAX",
                KeyBlob {
                    iterations: u64::MAX,
                    ..good.clone()
                },
                false,
            ),
            (
                "iterations off by one",
                KeyBlob {
                    iterations: enc.iterations + 1,
                    ..good.clone()
                },
                false,
            ),
            (
                "empty salt",
                KeyBlob {
                    kdf_salt: Vec::new(),
                    ..good.clone()
                },
                false,
            ),
            (
                "other salt",
                KeyBlob {
                    kdf_salt: b"salt-for-user-02".to_vec(),
                    ..good.clone()
                },
                false,
            ),
            (
                "hardware flag",
                KeyBlob {
                    flags: [0x10, 0, 0, 0, 0, 0, 0, 0],
                    ..good.clone()
                },
                false,
            ),
            (
                "short wrapped key",
                KeyBlob {
                    wrapped: good.wrapped[..16].to_vec(),
                    ..good.clone()
                },
                false,
            ),
            (
                "long wrapped key",
                KeyBlob {
                    wrapped: [good.wrapped.clone(), vec![0; 8]].concat(),
                    ..good.clone()
                },
                false,
            ),
            (
                "odd wrapped key",
                KeyBlob {
                    wrapped: good.wrapped[..39].to_vec(),
                    ..good.clone()
                },
                false,
            ),
            (
                "wrapped key bit flip",
                KeyBlob {
                    wrapped: {
                        let mut w = good.wrapped.clone();
                        w[20] ^= 1;
                        w
                    },
                    ..good.clone()
                },
                false,
            ),
            (
                "IV bit flip",
                KeyBlob {
                    wrapped: {
                        let mut w = good.wrapped.clone();
                        w[0] ^= 0x80;
                        w
                    },
                    ..good.clone()
                },
                false,
            ),
            (
                "all-zero wrapped key",
                KeyBlob {
                    wrapped: vec![0; 40],
                    ..good.clone()
                },
                false,
            ),
            (
                "AES-128 flag on a 256-bit key",
                KeyBlob {
                    flags: [0x02, 0, 0, 0, 0, 0, 0, 0],
                    ..good.clone()
                },
                false,
            ),
        ];
        for (name, blob, expect_unlock) in variants {
            for with_kdf in [true, false] {
                let der = encode_key_blob(&blob, &[0x5A; 8], with_kdf);
                let mut ders = vec![der.clone()];
                if !with_kdf {
                    ders.truncate(1);
                }
                // DER-level damage: truncation, long-form lengths, bogus tags.
                let mut t = der.clone();
                t.truncate(der.len() / 2);
                ders.push(t);
                let mut l = der.clone();
                l[1] = 0x84;
                ders.push(l);
                let mut l2 = der.clone();
                l2[1] = 0xFF;
                ders.push(l2);
                let mut tg = der.clone();
                tg[0] = 0x31;
                ders.push(tg);
                for (k, d) in ders
                    .into_iter()
                    .enumerate()
                    .take(if with_kdf { 5 } else { 1 })
                {
                    let mut img = fx.image.clone();
                    let entries: KbEntries = vec![(enc.user_uuid, KB_TAG_VOLUME_UNLOCK_RECORDS, d)];
                    let block = keybag_block(vkb, 7, obj_type::VOLUME_KEYBAG, &entries);
                    let key = XtsKey::from_uuid(&vault_uuid).unwrap();
                    let mut b = block;
                    key.encrypt(&mut b, vkb * 8).unwrap();
                    img[vkb as usize * BS..(vkb as usize + 1) * BS].copy_from_slice(&b);
                    let label = format!("{name} (kdf {with_kdf}, variant {k})");
                    let mut fs = open(img);
                    let r = fs.unlock(&creds(Some(password), None));
                    if expect_unlock && with_kdf && k == 0 {
                        r.as_ref().unwrap_or_else(|e| panic!("{label}: {e}"));
                    }
                    // Failing is fine (damaged records may also be reported as corrupt);
                    // succeeding means the right key.
                    if r.is_ok() {
                        assert_plaintext(&label, fs.as_ref(), &fx.files, &mut rng);
                    }
                }
            }
        }
    });
}

#[test]
fn filevault_encrypted_metadata_damage_is_contained() {
    watchdog(
        "filevault_encrypted_metadata_damage_is_contained",
        WATCHDOG,
        || {
            let mut rng = SplitMix64::new(0xE11C);
            let enc = Enc::new(&mut rng, "meta", Some(RICH_PRK));
            let files: Vec<(String, Vec<u8>, Option<u64>)> = (0..8)
                .map(|i| {
                    let n = 100 + rng.index(5000);
                    (format!("m{i}"), payload(&mut rng, n), None)
                })
                .collect();
            let fx = vault_image(&mut rng, &enc, &files);
            for round in 0..36u64 {
                let (img, what) = mutated(
                    &fx,
                    &mut rng,
                    &[
                        Region::FsLeaf,
                        Region::FsIndex,
                        Region::OmapNode,
                        Region::Keybag,
                    ],
                );
                exercise(
                    &format!("encrypted metadata round {round}: {what}"),
                    img,
                    Some("meta"),
                );
            }
        },
    );
}

#[test]
fn hardware_bound_keys_report_why_instead_of_unlocking() {
    let mut rng = SplitMix64::new(0x5EC);
    let enc = Enc::new(&mut rng, "pw", None);
    let content = payload(&mut rng, 100);
    let fx = vault_image(&mut rng, &enc, &[("h".into(), content, None)]);
    let vkb = fx
        .regions
        .iter()
        .filter(|(r, _)| *r == Region::Keybag)
        .map(|&(_, p)| p)
        .max()
        .unwrap();
    let mut img = fx.image.clone();
    let blob = KeyBlob {
        uuid: enc.user_uuid,
        flags: [0x10, 0, 0, 0, 0, 0, 0, 0],
        wrapped: rng.bytes(40),
        iterations: 0,
        kdf_salt: Vec::new(),
        hmac_valid: true,
    };
    edit_keybag(&fx, &mut img, vkb, |b| {
        let entries: KbEntries = vec![(
            enc.user_uuid,
            KB_TAG_VOLUME_UNLOCK_RECORDS,
            encode_key_blob(&blob, &[0x5A; 8], false),
        )];
        b.copy_from_slice(&keybag_block(vkb, 7, obj_type::VOLUME_KEYBAG, &entries));
    });
    let mut fs = open(img);
    let info = fs.info();
    let ei = info.encryption_info.unwrap();
    assert!(!ei.unlockable_with_password);
    assert!(ei.hardware_locked_reason.is_some());
    assert!(matches!(
        fs.unlock(&creds(Some("pw"), None)),
        Err(BibFsError::Locked(_))
    ));
}

// ---------------------------------------------------------------------------------------
// Property 5: orphan recovery is order-independent, monotonic and volume-isolated
// ---------------------------------------------------------------------------------------

/// One version of an orphaned inode.
#[derive(Debug, Clone)]
struct Version {
    ino: Ino,
    xid: u64,
    extents: Vec<Rec>,
}

/// Generated orphan history: per owner (`0` = VolA, `1` = VolB, `2` = unattributable)
/// a list of versions; leaves group versions of one owner and xid.
struct OrphanPlan {
    versions: Vec<(usize, Version)>,
    /// Data blocks written once (fixed positions).
    data: Vec<(u64, Vec<u8>)>,
}

const OWNER_PREFIX: [&str; 3] = ["A-", "B-", "U-"];

/// Random orphan history. With `acyclic`, a directory's versions only ever name
/// directories with smaller inode numbers as parent, so the versions agree on one folder
/// hierarchy and the recovered tree is uniquely determined; otherwise versions may
/// disagree cyclically (`a` in `b` at one transaction, `b` in `a` at another).
fn orphan_plan(rng: &mut SplitMix64, data_base: u64, acyclic: bool) -> OrphanPlan {
    let mut versions = Vec::new();
    let mut data = Vec::new();
    let mut next_data = data_base;
    for (owner, prefix) in OWNER_PREFIX.iter().enumerate() {
        let n = 3 + rng.index(5);
        // Inode numbers overlap between owners on purpose.
        let inos: Vec<u64> = (0..n as u64).map(|i| 100 + i).collect();
        let dirs: Vec<u64> = inos.iter().copied().filter(|_| rng.chance(40)).collect();
        for &id in &inos {
            let is_dir = dirs.contains(&id);
            let mut xids: Vec<u64> = (2..9).collect();
            rng.shuffle(&mut xids);
            let n_versions = 1 + rng.index(3);
            for &xid in xids.iter().take(n_versions) {
                let allowed: Vec<u64> = dirs
                    .iter()
                    .copied()
                    .filter(|&d| d != id && !(acyclic && is_dir && d > id))
                    .collect();
                let parent = match rng.below(4) {
                    0 => ino::ROOT_DIR_INO_NUM,
                    1 => 900 + rng.below(3), // never found
                    _ if allowed.is_empty() => ino::ROOT_DIR_INO_NUM,
                    _ => allowed[rng.index(allowed.len())],
                };
                let name = rng.chance(75).then(|| format!("{prefix}{id}-x{xid}"));
                let mut extents = Vec::new();
                let mut ino_rec = if is_dir {
                    Ino::dir(id, parent, "")
                } else {
                    let len = rng.range(1, 2 * BS as u64);
                    let blocks = len.div_ceil(BS as u64);
                    if rng.chance(85) {
                        let content = payload(rng, len as usize);
                        let p = next_data;
                        next_data += blocks;
                        data.push((p, content));
                        extents.push(extent_rec(id, 0, blocks * BS as u64, p, 0));
                    }
                    Ino::file(id, parent, "", len)
                };
                ino_rec.name = name;
                ino_rec.change_time = BASE_TIME + xid;
                versions.push((
                    owner,
                    Version {
                        ino: ino_rec,
                        xid,
                        extents,
                    },
                ));
            }
        }
    }
    OrphanPlan { versions, data }
}

/// Leaves `(owner, xid, records)`: versions of one owner and xid, at most three
/// inodes per leaf.
fn plan_leaves(plan: &OrphanPlan) -> Vec<(usize, u64, Vec<Rec>)> {
    let mut groups: BTreeMap<(usize, u64), Vec<&Version>> = BTreeMap::new();
    for (owner, v) in &plan.versions {
        groups.entry((*owner, v.xid)).or_default().push(v);
    }
    let mut leaves = Vec::new();
    for ((owner, xid), vs) in groups {
        for chunk in vs.chunks(3) {
            let mut recs: Vec<Rec> = Vec::new();
            for v in chunk {
                recs.push(v.ino.record());
                recs.extend(v.extents.iter().cloned());
            }
            recs.sort_by(rec_order);
            leaves.push((owner, xid, recs));
        }
    }
    leaves
}

/// A two-volume image with the plan's orphan leaves at the given block positions
/// (`positions[i]` holds leaf `i`). Leaf oids of VolA / VolB are stale entries of that
/// volume's object map; unattributable leaves use oids no map knows.
fn orphan_image(
    plan: &OrphanPlan,
    leaves: &[(usize, u64, Vec<Rec>)],
    positions: &[u64],
) -> Vec<u8> {
    let mut img = Img::new(TOTAL_BLOCKS);
    let space = alloc_space(&mut img);
    let dummy = img.alloc();
    let mut a = Vol::new("VolA", 0);
    let mut b = Vol::new("VolB", 1);
    for (i, (owner, xid, _)) in leaves.iter().enumerate() {
        let oid = 70_000 + i as u64;
        match owner {
            0 => a.extra_omap.push((oid, *xid, dummy)),
            1 => b.extra_omap.push((oid, *xid, dummy)),
            _ => {}
        }
    }
    let sa = write_volume(&mut img, &a, 10);
    let sb = write_volume(&mut img, &b, 10);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 10,
            vols: vec![(a.oid, sa), (b.oid, sb)],
            slot: 0,
            keylocker: None,
        },
        &space,
    );
    for (p, content) in &plan.data {
        img.put_data(*p, content, None);
        img.free.insert(*p);
    }
    for (i, ((_, xid, recs), &p)) in leaves.iter().zip(positions).enumerate() {
        let node = var_node(
            70_000 + i as u64,
            *xid,
            (obj_type::OBJ_VIRTUAL, obj_type::FSTREE),
            false,
            0,
            recs,
        );
        img.put_region(Region::Orphan, p, &node);
        img.free.insert(p);
    }
    img.next = img
        .next
        .max(positions.iter().max().copied().unwrap_or(0) + 1);
    finish(&mut img, &space, &nx);
    img.buf
}

/// What a re-sent orphan must never lose (the user-visible part of the driver's
/// `EmittedOrphan` order): its version (real record, valid over stale, newer
/// transaction), then its content, then its own placement (a real name, a resolved
/// parent, a place in the volume tree). How its ancestors are named is not part of it:
/// an entry follows its parent wherever the parent goes.
type Quality = ((bool, bool, u64), (bool, u64, usize), (bool, bool, bool));

fn quality(e: &FsEntry) -> Quality {
    let meta_bool = |k: &str| e.fs_meta.get(k).and_then(|v| v.as_bool()) == Some(true);
    if meta_bool("synthetic") {
        return ((false, false, 0), (false, 0, 0), (false, false, false));
    }
    (
        (
            true,
            !meta_bool("stale_record"),
            e.fs_meta.get("xid").and_then(|v| v.as_u64()).unwrap_or(0),
        ),
        (
            !meta_bool("content_lost"),
            e.extents.iter().map(|x| x.len).sum(),
            e.extents.len(),
        ),
        (
            !e.name.starts_with('#'),
            e.parent_id.is_some(),
            !is_orphan_path(&e.path),
        ),
    )
}

/// Checks that every re-sent orphan strictly improves on its previous emission (or
/// keeps its quality while changing content or placement), never downgrading or
/// re-sending an identical version.
fn assert_monotonic(label: &str, events: &[ScanEvent]) {
    let mut last: HashMap<u64, FsEntry> = HashMap::new();
    for e in emitted(events) {
        let is_orphan = e.fs_meta.get("orphan").and_then(|v| v.as_bool()) == Some(true)
            || e.fs_meta.get("synthetic").and_then(|v| v.as_bool()) == Some(true);
        if let Some(prev) = last.get(&e.id) {
            assert!(is_orphan, "{label}: non-orphan {} re-sent", e.path);
            let (q0, q1) = (quality(prev), quality(&e));
            match q1.cmp(&q0) {
                CmpOrdering::Greater => {}
                CmpOrdering::Less => panic!(
                    "{label}: {} downgraded from {} ({q0:?}) to {} ({q1:?})",
                    e.id, prev.path, e.path
                ),
                CmpOrdering::Equal => {
                    let changed = prev.path != e.path
                        || prev.parent_id != e.parent_id
                        || content_fingerprint(prev.size, &prev.extents, q0.0 .2)
                            != content_fingerprint(e.size, &e.extents, q1.0 .2);
                    assert!(changed, "{label}: {} re-sent unchanged", e.path);
                }
            }
        }
        last.insert(e.id, e);
    }
}

/// The final state of a scan, without what legitimately depends on discovery order:
/// where the leaves happened to be (`carved_from_block`), and synthetic `#<ino>`
/// placeholder folders left empty (a version found early may need a placeholder for its
/// parent before a newer version moves it elsewhere; a stream cannot retract an entry).
fn final_view(entries: &[FsEntry]) -> BTreeMap<u64, String> {
    let parents: HashSet<u64> = entries.iter().filter_map(|e| e.parent_id).collect();
    entries
        .iter()
        .filter(|e| {
            e.fs_meta.get("synthetic").and_then(|v| v.as_bool()) != Some(true)
                || parents.contains(&e.id)
        })
        .map(|e| {
            let mut meta = e.fs_meta.clone();
            if let Some(o) = meta.as_object_mut() {
                o.remove("carved_from_block");
            }
            (
                e.id,
                format!(
                    "{}|{}|{:?}|{:?}|{}|{:?}|{}|{:?}|{:?}|{}",
                    e.path,
                    e.name,
                    e.parent_id,
                    e.kind,
                    e.size,
                    e.extents,
                    e.deleted,
                    e.source,
                    e.health,
                    meta
                ),
            )
        })
        .collect()
}

/// Volume isolation: entries of VolA (slot 1) carry only `A-` names, of VolB (slot 2)
/// only `B-` names, the fallback pool only `U-` names; paths stay in their volume and
/// parents in their slot.
fn assert_isolated(label: &str, entries: &[FsEntry]) {
    for e in entries {
        let slot = e.id >> 56;
        if let Some(p) = e.parent_id {
            assert_eq!(
                p >> 56,
                slot,
                "{label}: {} has a parent in another volume",
                e.path
            );
        }
        let named = !e.name.starts_with('#') && e.source == EntrySource::DeletedOrphan;
        let (prefix, roots): (&str, [String; 2]) = match slot {
            1 => ("A-", ["/VolA".into(), format!("{ORPHAN_DIR}/VolA")]),
            2 => ("B-", ["/VolB".into(), format!("{ORPHAN_DIR}/VolB")]),
            _ => (
                "U-",
                [
                    format!("{ORPHAN_DIR}/Orphaned"),
                    format!("{ORPHAN_DIR}/Orphaned"),
                ],
            ),
        };
        if named {
            assert!(
                e.name.starts_with(prefix),
                "{label}: {} (slot {slot}) leaked",
                e.path
            );
        }
        assert!(
            roots
                .iter()
                .any(|r| e.path == *r || e.path.starts_with(&format!("{r}/"))),
            "{label}: {} (slot {slot}) outside its volume",
            e.path
        );
        for other in OWNER_PREFIX.iter().filter(|p| **p != prefix) {
            assert!(
                !e.path.split('/').any(|c| c.starts_with(other)),
                "{label}: {} mixes volumes",
                e.path
            );
        }
    }
}

/// The newest version of each `(owner, inode)`: what recovery must converge to.
fn newest_versions(plan: &OrphanPlan) -> HashMap<(usize, u64), &Version> {
    let mut best: HashMap<(usize, u64), &Version> = HashMap::new();
    for (owner, v) in &plan.versions {
        let e = best.entry((*owner, v.ino.id)).or_insert(v);
        if v.xid > e.xid {
            *e = v;
        }
    }
    best
}

/// Scans one placement of an orphan history with a deep scan and a fused sweep (random
/// chunk sizes), checks the stream contract, monotonic emissions, volume isolation and
/// convergence to each inode's newest version, and returns the final view of the deep
/// scan (asserting the fused scan's is the same when the history has a `unique_answer`).
fn scan_orphan_image(
    label: &str,
    plan: &OrphanPlan,
    image: Vec<u8>,
    unique_answer: bool,
    rng: &mut SplitMix64,
) -> BTreeMap<u64, String> {
    let dev: Arc<dyn BlockDevice> = Arc::new(MemoryBlockDevice::new(image));
    let fs = ApfsDriver::new().open(Arc::clone(&dev)).unwrap();

    let deep = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    deep.result.as_ref().unwrap();
    let problems = check_stream_events(&deep.events);
    assert!(problems.is_empty(), "{label}: {problems:#?}");
    assert_monotonic(label, &deep.events);
    assert_isolated(label, &deep.entries);

    let sizes: Vec<usize> = (0..1 + rng.index(3))
        .map(|_| BS * rng.range(1, 40) as usize)
        .collect();
    let mut sweep = ChunkedSweep::new(dev.as_ref(), sizes.clone());
    let fused = fs.scan_latest_with_sweep(&ScanOptions::new(ScanMode::FullWithCarve), &mut sweep);
    fused.result.as_ref().unwrap();
    let problems = check_stream_events(&fused.events);
    assert!(
        problems.is_empty(),
        "{label} chunks {sizes:?}: {problems:#?}"
    );
    assert_monotonic(&format!("{label} fused"), &fused.events);
    assert_isolated(&format!("{label} fused"), &fused.entries);

    // Every attributable inode converges to its newest version, whatever the order.
    for scan in [&deep.entries, &fused.entries] {
        for ((owner, id), v) in newest_versions(plan) {
            let slot = match owner {
                0 => 1u64,
                1 => 2,
                _ => continue,
            };
            let eid = (slot << 56) | id;
            let Some(e) = scan.iter().find(|e| e.id == eid) else {
                panic!("{label}: owner {owner} inode {id} not recovered");
            };
            assert_eq!(
                e.fs_meta.get("xid").and_then(|x| x.as_u64()),
                Some(v.xid),
                "{label}: {} is not the newest version",
                e.path
            );
            if let Some(name) = &v.ino.name {
                assert_eq!(&e.name, name, "{label}");
            }
        }
    }
    let view = final_view(&deep.entries);
    if unique_answer {
        assert_eq!(
            view,
            final_view(&fused.entries),
            "{label}: deep and fused scans differ"
        );
    }
    view
}

#[test]
fn orphan_recovery_is_discovery_order_independent() {
    watchdog(
        "orphan_recovery_is_discovery_order_independent",
        WATCHDOG,
        || {
            for seed in 0..8u64 {
                let mut rng = SplitMix64::new(0x0D0E_0000 + seed);
                let plan = orphan_plan(&mut rng, 150, true);
                let leaves = plan_leaves(&plan);
                let mut slots: Vec<u64> = (64..64 + leaves.len() as u64 * 2).collect();
                let mut reference: Option<BTreeMap<u64, String>> = None;
                for perm in 0..3 {
                    rng.shuffle(&mut slots);
                    let positions: Vec<u64> = slots[..leaves.len()].to_vec();
                    let label = format!("seed {seed} perm {perm}");
                    let image = orphan_image(&plan, &leaves, &positions);
                    let view = scan_orphan_image(&label, &plan, image, true, &mut rng);
                    match &reference {
                        None => reference = Some(view),
                        Some(r) => {
                            let diff: Vec<_> = r
                                .iter()
                                .filter(|(k, v)| view.get(k) != Some(v))
                                .map(|(k, v)| format!("{k}: {v}\n   vs {:?}", view.get(k)))
                                .chain(
                                    view.keys()
                                        .filter(|k| !r.contains_key(k))
                                        .map(|k| format!("extra {k}")),
                                )
                                .collect();
                            assert!(
                                diff.is_empty(),
                                "{label}: result depends on leaf order:\n{}",
                                diff.join("\n")
                            );
                        }
                    }
                }
            }
        },
    );
}

#[test]
fn orphan_parent_cycles_keep_the_stream_consistent() {
    // Versions that disagree cyclically about which folder contains which have no
    // single right answer, but every order must still give a consistent, monotonic,
    // volume-isolated stream that ends on the newest version of every inode.
    watchdog(
        "orphan_parent_cycles_keep_the_stream_consistent",
        WATCHDOG,
        || {
            for seed in 0..6u64 {
                let mut rng = SplitMix64::new(0xC7C1_0000 + seed);
                let plan = orphan_plan(&mut rng, 150, false);
                let leaves = plan_leaves(&plan);
                let mut slots: Vec<u64> = (64..64 + leaves.len() as u64 * 2).collect();
                for perm in 0..2 {
                    rng.shuffle(&mut slots);
                    let positions: Vec<u64> = slots[..leaves.len()].to_vec();
                    let image = orphan_image(&plan, &leaves, &positions);
                    let label = format!("cyclic seed {seed} perm {perm}");
                    scan_orphan_image(&label, &plan, image, false, &mut rng);
                }
            }
        },
    );
}

#[test]
fn checkpoint_slot_order_does_not_matter() {
    watchdog("checkpoint_slot_order_does_not_matter", WATCHDOG, || {
        let mut rng = SplitMix64::new(0xC4EC);
        for round in 0..4u64 {
            let xids = [30u64, 31, 32];
            let mut views: Vec<(Vec<u64>, BTreeMap<String, String>)> = Vec::new();
            let mut slot_order: Vec<u32> = vec![0, 2, 4];
            for _ in 0..3 {
                rng.shuffle(&mut slot_order);
                let mut img = Img::new(160);
                let space = alloc_space(&mut img);
                let mut newest = Vec::new();
                for (k, &xid) in xids.iter().enumerate() {
                    let mut v = Vol::new("Hist", 0);
                    for f in 0..=k as u64 {
                        v.records
                            .push(Ino::file(20 + f, 2, &format!("f{f}-r{round}"), 0).record());
                    }
                    // A file that only the oldest checkpoint has.
                    if k == 0 {
                        v.records.push(Ino::file(99, 2, "only-in-30", 0).record());
                    }
                    let sb = write_volume(&mut img, &v, xid);
                    let nx = write_checkpoint(
                        &mut img,
                        &Checkpoint {
                            xid,
                            vols: vec![(v.oid, sb)],
                            slot: slot_order[k],
                            keylocker: None,
                        },
                        &space,
                    );
                    if xid == 32 {
                        newest = nx;
                    }
                }
                finish(&mut img, &space, &newest);
                let fs = open(img.buf);
                let points = fs.history_points().unwrap();
                let seq: Vec<u64> = points.iter().map(|p| p.sequence).collect();
                let mut per_point = BTreeMap::new();
                for p in &points {
                    let mut opts = ScanOptions::new(ScanMode::FastOnly);
                    opts.history_id = Some(p.id.clone());
                    let out = fs.scan_latest(&opts);
                    out.result.as_ref().unwrap();
                    let mut paths: Vec<String> = out
                        .entries
                        .iter()
                        .map(|e| format!("{}:{}", e.path, e.deleted))
                        .collect();
                    paths.sort();
                    per_point.insert(p.id.clone(), paths.join(","));
                }
                let live = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
                let mut paths: Vec<String> = live
                    .entries
                    .iter()
                    .map(|e| format!("{}:{}", e.path, e.deleted))
                    .collect();
                paths.sort();
                per_point.insert("live+deep".into(), paths.join(","));
                assert_eq!(
                    fs.info().details["xid"],
                    32,
                    "round {round}: newest checkpoint not mounted"
                );
                views.push((seq, per_point));
            }
            let (s0, v0) = &views[0];
            assert_eq!(s0, &vec![30, 31, 32], "round {round}");
            for (s, v) in &views[1..] {
                assert_eq!(s, s0, "round {round}");
                assert_eq!(v, v0, "round {round}: history depends on slot order");
            }
            assert!(
                v0["live+deep"].contains("only-in-30:true"),
                "round {round}: {v0:?}"
            );
        }
    });
}

// ---------------------------------------------------------------------------------------
// Regressions for bugs these properties found
// ---------------------------------------------------------------------------------------

#[test]
fn lost_root_record_does_not_orphan_the_stream() {
    // The leaf holding the volume's root inode (2) is unreadable: its children still
    // belong at `/<volume>/...`, but must not name a parent entry that is never sent.
    let mut img = Img::new(48);
    let space = alloc_space(&mut img);
    let mut v = Vol::new("NoRoot", 0);
    v.records.clear();
    v.records
        .push(Ino::dir(16, ino::ROOT_DIR_INO_NUM, "Docs").record());
    v.records.push(Ino::file(17, 16, "a.txt", 0).record());
    v.records
        .push(Ino::file(18, ino::ROOT_DIR_INO_NUM, "top.txt", 0).record());
    let sb = write_volume(&mut img, &v, 9);
    let nx = write_checkpoint(
        &mut img,
        &Checkpoint {
            xid: 9,
            vols: vec![(v.oid, sb)],
            slot: 0,
            keylocker: None,
        },
        &space,
    );
    finish(&mut img, &space, &nx);
    exercise("lost root record", img.buf.clone(), None);
    let fs = open(img.buf);
    for mode in [ScanMode::FastOnly, ScanMode::DeepMetadata] {
        let out = fs.scan_latest(&ScanOptions::new(mode));
        out.result.as_ref().unwrap();
        assert_eq!(
            check_stream_events(&out.events),
            Vec::<String>::new(),
            "{mode:?}"
        );
        let top = out.entries.iter().find(|e| e.name == "top.txt").unwrap();
        assert_eq!(top.path, "/NoRoot/top.txt");
        assert_eq!(top.parent_id, None);
        let a = out.entries.iter().find(|e| e.name == "a.txt").unwrap();
        assert_eq!(a.path, "/NoRoot/Docs/a.txt");
        assert!(a.parent_id.is_some());
    }
}

#[test]
fn damaged_keybag_record_does_not_block_a_good_one() {
    // Two password records: the first is damaged (an impossible PBKDF2 iteration
    // count), the second is the user's. Unlocking must skip the first, not give up.
    let mut rng = SplitMix64::new(0xDA3A);
    let enc = Enc::new(&mut rng, "second user", None);
    let content = payload(&mut rng, 3000);
    let fx = vault_image(&mut rng, &enc, &[("x".into(), content, None)]);
    let vkb = fx
        .regions
        .iter()
        .filter(|(r, _)| *r == Region::Keybag)
        .map(|&(_, p)| p)
        .max()
        .unwrap();
    let salt = b"salt-for-user-01";
    for bad_iterations in [0, 50_000_001, u64::MAX] {
        let damaged = KeyBlob {
            uuid: *b"PropApfsCryptBad",
            flags: [0; 8],
            wrapped: rng.bytes(40),
            iterations: bad_iterations,
            kdf_salt: salt.to_vec(),
            hmac_valid: true,
        };
        let mut img = fx.image.clone();
        edit_keybag(&fx, &mut img, vkb, |b| {
            let good = keybag_entries([0; 16], &enc, 0).0.remove(0);
            let entries: KbEntries = vec![
                (
                    damaged.uuid,
                    KB_TAG_VOLUME_UNLOCK_RECORDS,
                    encode_key_blob(&damaged, &[0x5A; 8], true),
                ),
                good,
            ];
            b.copy_from_slice(&keybag_block(vkb, 7, obj_type::VOLUME_KEYBAG, &entries));
        });
        let mut fs = open(img);
        fs.unlock(&creds(Some("second user"), None))
            .unwrap_or_else(|e| panic!("iterations {bad_iterations}: {e}"));
        assert_plaintext("damaged first record", fs.as_ref(), &fx.files, &mut rng);
        let mut fs = open(fx.image.clone());
        assert!(fs.unlock(&creds(Some("first user"), None)).is_err());
    }
}

#[test]
fn orphans_follow_their_parent_and_never_fall_out_of_the_tree() {
    // Found in block order: at xid 3, folder 100 "Docs" holds a.txt and b.txt sits at
    // the root; 27 unrelated files (9 leaves) push the rest into a later flush; at
    // xid 8, folder 100 has lost its name and b.txt names a folder that is gone.
    let v = |id: u64, parent: u64, name: Option<&str>, xid: u64, dir: bool| {
        let mut ino = if dir {
            Ino::dir(id, parent, "")
        } else {
            Ino::file(id, parent, "", 0)
        };
        ino.name = name.map(str::to_string);
        (
            0usize,
            Version {
                ino,
                xid,
                extents: Vec::new(),
            },
        )
    };
    let mut versions = vec![
        v(100, ino::ROOT_DIR_INO_NUM, Some("A-Docs"), 3, true),
        v(101, 100, Some("A-a.txt"), 3, false),
        v(102, ino::ROOT_DIR_INO_NUM, Some("A-b.txt"), 3, false),
        v(100, ino::ROOT_DIR_INO_NUM, None, 8, true),
        v(102, 950, Some("A-b.txt"), 8, false),
    ];
    for i in 0..27 {
        versions.push(v(
            200 + i,
            ino::ROOT_DIR_INO_NUM,
            Some(&format!("A-f{i}")),
            4,
            false,
        ));
    }
    let plan = OrphanPlan {
        versions,
        data: Vec::new(),
    };
    let leaves = plan_leaves(&plan);
    let positions: Vec<u64> = (0..leaves.len() as u64).map(|i| 64 + 2 * i).collect();
    let image = orphan_image(&plan, &leaves, &positions);
    let mut rng = SplitMix64::new(1);
    scan_orphan_image("regression", &plan, image.clone(), true, &mut rng);
    let fs = open(image);
    let out = fs.scan_latest(&ScanOptions::new(ScanMode::DeepMetadata));
    let path_of = |ino: u64| {
        out.entries
            .iter()
            .find(|e| e.id == (1 << 56) | ino)
            .map(|e| e.path.clone())
            .unwrap()
    };
    assert_eq!(path_of(100), "/VolA/#100");
    assert_eq!(path_of(101), "/VolA/#100/A-a.txt");
    assert_eq!(path_of(102), "/VolA/A-b.txt");
}
