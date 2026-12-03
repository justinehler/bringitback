//! Volume model: an in-memory file tree that is serialized into an APFS file-system
//! tree (inodes, directory records, extents, xattrs, sibling links) on every commit.

use std::collections::BTreeMap;

use fs_apfs::crypto::XtsKey;
use fs_apfs::types::{
    drec_name_hash, ino, ino_ext, inode_flags, j_type, obj_type, JKey, APFS_FS_ONEKEY,
    APFS_FS_UNENCRYPTED, APFS_INCOMPAT_CASE_INSENSITIVE, APFS_INCOMPAT_NORMALIZATION_INSENSITIVE,
    APFS_MAGIC, BTREE_KV_NONALIGNED, BTREE_SEQUENTIAL_INSERT, DECMPFS_EA_NAME,
    DREC_EXT_TYPE_SIBLING_ID, DT_DIR, DT_LNK, DT_REG, FEXT_CRYPTO_ID_IS_TWEAK, OBJ_ID_MASK,
    RESOURCE_FORK_EA_NAME, SYMLINK_EA_NAME, UF_COMPRESSED, XATTR_DATA_EMBEDDED, XATTR_DATA_STREAM,
    XATTR_FILE_SYSTEM_OWNED, XATTR_MAX_EMBEDDED_SIZE,
};

use crate::builder::{ContainerBuilder, TreeLayout};
use crate::encode::{
    align8, finish_object, put_bytes, put_obj_header, put_u16, put_u32, put_u64, TreeParams,
};

/// (sort key, key bytes, value bytes) of one file-system record.
type SortableRecord = ((u64, u8, Vec<u8>), Vec<u8>, Vec<u8>);

const BASE_TIME: u64 = 1_767_225_600_000_000_000; // 2026-01-01T00:00:00Z in ns

/// How file data is laid out on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// One contiguous extent.
    Contiguous,
    /// `n` extents separated by unallocated gaps.
    Fragmented(usize),
}

/// Transparent-compression algorithm for [`VolumeBuilder::add_compressed_file_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgo {
    /// zlib (decmpfs types 3 and 4).
    Zlib,
    /// LZFSE (decmpfs types 11 and 12).
    Lzfse,
}

/// Native-encryption settings of a volume (see [`VolumeBuilder::encrypt`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionModel {
    /// Password of the volume's crypto user.
    pub password: String,
    /// Personal recovery key, if one is set up.
    pub recovery_key: Option<String>,
    /// Passphrase hint.
    pub hint: Option<String>,
    /// KEK records are wrapped by hardware (Secure Enclave) rather than a password.
    pub hardware_bound: bool,
    /// Volume encryption key (XTS-AES-128 key pair).
    pub vek: [u8; 32],
    /// Key encryption key.
    pub kek: [u8; 32],
    /// PBKDF2 iterations.
    pub iterations: u64,
    /// UUID of the password crypto user.
    pub user_uuid: [u8; 16],
}

/// A snapshot of a volume (see [`VolumeBuilder::snapshot`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotModel {
    /// Transaction the snapshot captures.
    pub xid: u64,
    /// Physical block of the captured volume superblock.
    pub sb_paddr: u64,
    /// Name.
    pub name: String,
}

/// One allocated data extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentModel {
    /// Logical byte offset.
    pub logical: u64,
    /// Length in bytes (multiple of the block size except possibly the last).
    pub len: u64,
    /// First physical block (0 = explicit sparse hole).
    pub phys: u64,
}

/// A data stream (file content or large xattr).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamModel {
    /// Stream id (key of the file extents).
    pub id: u64,
    /// Logical size.
    pub size: u64,
    /// Extents in logical order.
    pub extents: Vec<ExtentModel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum XattrModel {
    Embedded(Vec<u8>, u16),
    Stream(StreamModel),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Symlink,
}

/// One inode of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InodeModel {
    id: u64,
    kind: Kind,
    /// (parent, name, sibling id) for each link; the first is the primary link.
    links: Vec<(u64, String, Option<u64>)>,
    stream: Option<StreamModel>,
    xattrs: BTreeMap<String, XattrModel>,
    bsd_flags: u32,
    internal_flags: u64,
    uncompressed_size: u64,
    sparse_bytes: u64,
}

/// Result of serializing a volume in one commit.
#[derive(Debug, Clone)]
pub struct VolumeWrite {
    /// Physical address of the volume superblock.
    pub superblock_paddr: u64,
    /// File-system tree layout.
    pub fs_tree: TreeLayout,
    /// Volume object-map tree layout.
    pub omap_tree: TreeLayout,
    /// Volume `omap_phys_t` address.
    pub omap_phys: u64,
}

/// An APFS volume under construction.
#[derive(Debug, Clone)]
pub struct VolumeBuilder {
    /// Volume name.
    pub name: String,
    /// Case-insensitive name comparisons (otherwise normalization-insensitive).
    pub case_insensitive: bool,
    /// Virtual oid of the volume superblock.
    pub vol_oid: u64,
    /// Virtual oid of the file-system tree root.
    pub root_tree_oid: u64,
    /// Index in `nx_fs_oid`.
    pub fs_index: u32,
    /// Volume UUID.
    pub uuid: [u8; 16],
    /// Maximum records per fs-tree leaf (small values force deep trees).
    pub max_leaf_records: usize,
    /// Maximum children per fs-tree index node.
    pub max_index_records: usize,
    /// Maximum entries per volume object-map leaf.
    pub omap_max_leaf_entries: usize,
    /// Keep superseded object-map entries (as if a snapshot retained them).
    pub keep_omap_history: bool,
    next_id: u64,
    inodes: BTreeMap<u64, InodeModel>,
    omap_history: Vec<(u64, u64, u64)>,
    encryption: Option<EncryptionModel>,
    snapshots: Vec<SnapshotModel>,
    last_commit: Option<(u64, u64)>,
    last_omap_entries: Vec<(u64, u64, u64)>,
}

impl VolumeBuilder {
    /// Creates an empty volume with root and private directories.
    pub fn new(cb: &mut ContainerBuilder, name: &str, case_insensitive: bool) -> Self {
        let vol_oid = cb.alloc_oid();
        let root_tree_oid = cb.alloc_oid();
        let mut uuid = *b"APFSRescue-Vol00";
        uuid[15] = (vol_oid & 0xff) as u8;
        let mut v = Self {
            name: name.to_owned(),
            case_insensitive,
            vol_oid,
            root_tree_oid,
            fs_index: 0,
            uuid,
            max_leaf_records: usize::MAX,
            max_index_records: usize::MAX,
            omap_max_leaf_entries: usize::MAX,
            keep_omap_history: false,
            next_id: ino::MIN_USER_INO_NUM,
            inodes: BTreeMap::new(),
            omap_history: Vec::new(),
            encryption: None,
            snapshots: Vec::new(),
            last_commit: None,
            last_omap_entries: Vec::new(),
        };
        for (id, n) in [
            (ino::ROOT_DIR_INO_NUM, "root"),
            (ino::PRIV_DIR_INO_NUM, "private-dir"),
        ] {
            v.inodes.insert(
                id,
                InodeModel {
                    id,
                    kind: Kind::Dir,
                    links: vec![(ino::ROOT_DIR_PARENT, n.to_owned(), None)],
                    stream: None,
                    xattrs: BTreeMap::new(),
                    bsd_flags: 0,
                    internal_flags: 0,
                    uncompressed_size: 0,
                    sparse_bytes: 0,
                },
            );
        }
        v
    }

    /// Turns on native (FileVault-style, one-key) encryption with a password crypto
    /// user and, optionally, a personal recovery key. Must be called before any content
    /// is added: data, file-system tree nodes and keybags are then written encrypted.
    pub fn encrypt(&mut self, password: &str, recovery_key: Option<&str>) {
        assert!(
            self.inodes.len() <= 2,
            "enable encryption before adding content"
        );
        let mut vek = [0u8; 32];
        let mut kek = [0u8; 32];
        vek.copy_from_slice(&crate::random_bytes(0x5EC0 + self.vol_oid, 32));
        kek.copy_from_slice(&crate::random_bytes(0x0CEC + self.vol_oid, 32));
        let mut user_uuid = *b"BIB-crypto-user0";
        user_uuid[15] = (self.vol_oid & 0xff) as u8;
        self.encryption = Some(EncryptionModel {
            password: password.to_owned(),
            recovery_key: recovery_key.map(str::to_owned),
            hint: Some("the usual".into()),
            hardware_bound: false,
            vek,
            kek,
            iterations: 1000,
            user_uuid,
        });
    }

    /// Like [`encrypt`](Self::encrypt), but every KEK record is wrapped by a hardware
    /// key, as on the internal disk of an Apple silicon Mac: no password can unlock it.
    pub fn encrypt_hardware_bound(&mut self) {
        self.encrypt("unused", None);
        if let Some(e) = self.encryption.as_mut() {
            e.hardware_bound = true;
        }
    }

    /// The volume's encryption settings, if encrypted.
    pub fn encryption(&self) -> Option<&EncryptionModel> {
        self.encryption.as_ref()
    }

    fn xts(&self) -> Option<XtsKey> {
        self.encryption
            .as_ref()
            .map(|e| XtsKey::new(&e.vek).expect("32-byte VEK"))
    }

    /// Writes file data at `phys`, encrypting it when the volume is encrypted.
    fn write_data(&self, cb: &mut ContainerBuilder, phys: u64, data: &[u8]) {
        match self.xts() {
            None => cb.write_at_block(phys, data),
            Some(k) => {
                let bs = cb.block_size() as usize;
                let mut buf = data.to_vec();
                buf.resize(data.len().div_ceil(bs) * bs, 0);
                k.encrypt(&mut buf, phys * (bs as u64 / 512))
                    .expect("block-aligned buffer");
                cb.write_at_block(phys, &buf);
            }
        }
    }

    /// Captures the state of the last commit as a snapshot named `name`, as
    /// `tmutil localsnapshot` would: the snapshot keeps that commit's tree, object-map
    /// entries and data alive. Returns the snapshot's transaction id.
    pub fn snapshot(&mut self, cb: &mut ContainerBuilder, name: &str) -> u64 {
        let (xid, sb_paddr) = self.last_commit.expect("commit before taking a snapshot");
        self.snapshots.push(SnapshotModel {
            xid,
            sb_paddr,
            name: name.to_owned(),
        });
        self.keep_omap_history = true;
        let last = self.last_omap_entries.clone();
        self.omap_history.extend(last);
        cb.pin_last_commit();
        xid
    }

    /// Snapshots taken so far.
    pub fn snapshots(&self) -> &[SnapshotModel] {
        &self.snapshots
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.inodes.values().find_map(|i| {
            i.links
                .iter()
                .any(|(p, n, _)| *p == parent && n == name)
                .then_some(i.id)
        })
    }

    fn split(path: &str) -> Vec<&str> {
        path.split('/').filter(|c| !c.is_empty()).collect()
    }

    /// Inode number of `path`, if it exists.
    pub fn lookup(&self, path: &str) -> Option<u64> {
        let mut cur = ino::ROOT_DIR_INO_NUM;
        for c in Self::split(path) {
            cur = self.child(cur, c)?;
        }
        Some(cur)
    }

    fn new_inode(&mut self, parent: u64, name: &str, kind: Kind) -> u64 {
        assert!(self.child(parent, name).is_none(), "{name} already exists");
        let id = self.alloc_id();
        self.inodes.insert(
            id,
            InodeModel {
                id,
                kind,
                links: vec![(parent, name.to_owned(), None)],
                stream: None,
                xattrs: BTreeMap::new(),
                bsd_flags: 0,
                internal_flags: 0,
                uncompressed_size: 0,
                sparse_bytes: 0,
            },
        );
        id
    }

    /// Creates a directory (and any missing parents); returns its inode number.
    pub fn mkdir(&mut self, path: &str) -> u64 {
        let mut cur = ino::ROOT_DIR_INO_NUM;
        for c in Self::split(path) {
            cur = match self.child(cur, c) {
                Some(id) => id,
                None => self.new_inode(cur, c, Kind::Dir),
            };
        }
        cur
    }

    fn parent_and_name(&mut self, path: &str) -> (u64, String) {
        let parts = Self::split(path);
        let (name, dirs) = parts.split_last().expect("non-empty path");
        let parent = self.mkdir(&dirs.join("/"));
        (parent, (*name).to_owned())
    }

    /// Writes `data` to fresh blocks and returns the stream description.
    fn write_stream(
        &mut self,
        cb: &mut ContainerBuilder,
        id: u64,
        data: &[u8],
        layout: Layout,
    ) -> StreamModel {
        let bs = u64::from(cb.block_size());
        let blocks = (data.len() as u64).div_ceil(bs);
        let pieces = match layout {
            Layout::Contiguous => 1,
            Layout::Fragmented(n) => (n as u64).clamp(1, blocks.max(1)),
        };
        let mut extents = Vec::new();
        let mut logical_block = 0u64;
        for p in 0..pieces {
            let n = blocks / pieces + u64::from(p < blocks % pieces);
            if n == 0 {
                continue;
            }
            if p > 0 {
                cb.skip_blocks(1 + p % 3);
            }
            let phys = cb.alloc_blocks(n);
            let start = (logical_block * bs) as usize;
            let end = ((logical_block + n) * bs).min(data.len() as u64) as usize;
            self.write_data(cb, phys, &data[start..end]);
            extents.push(ExtentModel {
                logical: logical_block * bs,
                len: n * bs,
                phys,
            });
            logical_block += n;
        }
        StreamModel {
            id,
            size: data.len() as u64,
            extents,
        }
    }

    /// Adds a regular file with the given contents and on-disk layout.
    pub fn add_file(
        &mut self,
        cb: &mut ContainerBuilder,
        path: &str,
        data: &[u8],
        layout: Layout,
    ) -> u64 {
        let (parent, name) = self.parent_and_name(path);
        let id = self.new_inode(parent, &name, Kind::File);
        let stream = self.write_stream(cb, id, data, layout);
        if let Some(i) = self.inodes.get_mut(&id) {
            i.stream = Some(stream);
        }
        id
    }

    /// Adds a sparse file of `size` bytes whose only data are `chunks` at block-aligned
    /// offsets. The first hole is recorded as an explicit extent with physical block 0;
    /// later holes are simply missing extents.
    pub fn add_sparse_file(
        &mut self,
        cb: &mut ContainerBuilder,
        path: &str,
        size: u64,
        chunks: &[(u64, Vec<u8>)],
    ) -> u64 {
        let bs = u64::from(cb.block_size());
        let (parent, name) = self.parent_and_name(path);
        let id = self.new_inode(parent, &name, Kind::File);
        let mut extents = Vec::new();
        let mut mapped = 0;
        for (i, (off, data)) in chunks.iter().enumerate() {
            assert_eq!(off % bs, 0, "sparse chunks must be block aligned");
            if i == 0 && *off > 0 {
                extents.push(ExtentModel {
                    logical: 0,
                    len: *off,
                    phys: 0,
                });
            }
            let n = (data.len() as u64).div_ceil(bs);
            let phys = cb.alloc_blocks(n);
            self.write_data(cb, phys, data);
            extents.push(ExtentModel {
                logical: *off,
                len: n * bs,
                phys,
            });
            mapped += n * bs;
        }
        if let Some(i) = self.inodes.get_mut(&id) {
            i.stream = Some(StreamModel { id, size, extents });
            i.internal_flags |= inode_flags::IS_SPARSE;
            i.sparse_bytes = size.saturating_sub(mapped);
        }
        id
    }

    /// Adds a zlib-compressed (decmpfs) file. Data up to 3 KiB compressed is stored inline
    /// (type 3); larger data goes to a resource fork (type 4) in 64 KiB chunks.
    pub fn add_compressed_file(
        &mut self,
        cb: &mut ContainerBuilder,
        path: &str,
        data: &[u8],
    ) -> u64 {
        self.add_compressed_file_with(cb, path, data, CompressionAlgo::Zlib)
    }

    /// Adds a transparently compressed file using `algo`. Data up to 3 KiB compressed
    /// is stored inline in `com.apple.decmpfs`; larger data goes to a resource fork in
    /// independently compressed 64 KiB chunks.
    pub fn add_compressed_file_with(
        &mut self,
        cb: &mut ContainerBuilder,
        path: &str,
        data: &[u8],
        algo: CompressionAlgo,
    ) -> u64 {
        if algo == CompressionAlgo::Lzfse {
            return self.add_lzfse_file(cb, path, data);
        }
        let (parent, name) = self.parent_and_name(path);
        let id = self.new_inode(parent, &name, Kind::File);
        let whole = miniz_oxide::deflate::compress_to_vec_zlib(data, 9);
        let mut hdr = vec![0u8; 16];
        put_bytes(&mut hdr, 0, b"fpmc");
        put_u64(&mut hdr, 8, data.len() as u64);
        if whole.len() + 16 <= 3000 {
            put_u32(&mut hdr, 4, 3);
            hdr.extend_from_slice(&whole);
            self.set_xattr_raw(cb, id, DECMPFS_EA_NAME, &hdr, XATTR_FILE_SYSTEM_OWNED);
        } else {
            put_u32(&mut hdr, 4, 4);
            // Resource fork: 256-byte header, 4-byte length, block table, chunk data.
            let chunks: Vec<Vec<u8>> = data
                .chunks(0x10000)
                .map(|c| miniz_oxide::deflate::compress_to_vec_zlib(c, 9))
                .collect();
            let table_len = 4 + chunks.len() * 8;
            let mut fork = vec![0u8; 0x100 + 4 + table_len];
            fork[0..4].copy_from_slice(&0x100u32.to_be_bytes());
            put_u32(&mut fork, 0x104, chunks.len() as u32);
            let mut off = table_len;
            for (i, c) in chunks.iter().enumerate() {
                put_u32(&mut fork, 0x108 + i * 8, off as u32);
                put_u32(&mut fork, 0x10c + i * 8, c.len() as u32);
                off += c.len();
            }
            for c in &chunks {
                fork.extend_from_slice(c);
            }
            let data_len = (fork.len() - 0x104) as u32;
            fork[0x100..0x104].copy_from_slice(&data_len.to_be_bytes());
            fork[8..12].copy_from_slice(&data_len.to_be_bytes());
            self.set_xattr_raw(cb, id, DECMPFS_EA_NAME, &hdr, XATTR_FILE_SYSTEM_OWNED);
            self.set_xattr_raw(cb, id, RESOURCE_FORK_EA_NAME, &fork, 0);
        }
        if let Some(i) = self.inodes.get_mut(&id) {
            i.bsd_flags |= UF_COMPRESSED;
            i.internal_flags |= inode_flags::HAS_UNCOMPRESSED_SIZE;
            i.uncompressed_size = data.len() as u64;
        }
        id
    }

    fn add_lzfse_file(&mut self, cb: &mut ContainerBuilder, path: &str, data: &[u8]) -> u64 {
        let lzfse = |d: &[u8]| {
            let mut out = Vec::new();
            lzfse_rust::encode_bytes(d, &mut out).expect("LZFSE encoding");
            out
        };
        let (parent, name) = self.parent_and_name(path);
        let id = self.new_inode(parent, &name, Kind::File);
        let whole = lzfse(data);
        let mut hdr = vec![0u8; 16];
        put_bytes(&mut hdr, 0, b"fpmc");
        put_u64(&mut hdr, 8, data.len() as u64);
        if whole.len() + 16 <= 3000 {
            put_u32(&mut hdr, 4, 11);
            hdr.extend_from_slice(&whole);
            self.set_xattr_raw(cb, id, DECMPFS_EA_NAME, &hdr, XATTR_FILE_SYSTEM_OWNED);
        } else {
            put_u32(&mut hdr, 4, 12);
            // Resource fork: chunk_count + 1 little-endian offsets, then the chunks.
            let chunks: Vec<Vec<u8>> = data.chunks(0x10000).map(lzfse).collect();
            let mut fork = vec![0u8; (chunks.len() + 1) * 4];
            let mut off = fork.len();
            for (i, c) in chunks.iter().enumerate() {
                put_u32(&mut fork, i * 4, off as u32);
                off += c.len();
            }
            put_u32(&mut fork, chunks.len() * 4, off as u32);
            for c in &chunks {
                fork.extend_from_slice(c);
            }
            self.set_xattr_raw(cb, id, DECMPFS_EA_NAME, &hdr, XATTR_FILE_SYSTEM_OWNED);
            self.set_xattr_raw(cb, id, RESOURCE_FORK_EA_NAME, &fork, 0);
        }
        if let Some(i) = self.inodes.get_mut(&id) {
            i.bsd_flags |= UF_COMPRESSED;
            i.internal_flags |= inode_flags::HAS_UNCOMPRESSED_SIZE;
            i.uncompressed_size = data.len() as u64;
        }
        id
    }

    /// Creates a symbolic link.
    pub fn symlink(&mut self, cb: &mut ContainerBuilder, path: &str, target: &str) -> u64 {
        let (parent, name) = self.parent_and_name(path);
        let id = self.new_inode(parent, &name, Kind::Symlink);
        let mut t = target.as_bytes().to_vec();
        t.push(0);
        self.set_xattr_raw(cb, id, SYMLINK_EA_NAME, &t, XATTR_FILE_SYSTEM_OWNED);
        id
    }

    /// Adds a hard link `new_path` to the existing file `existing`.
    pub fn hardlink(&mut self, existing: &str, new_path: &str) -> u64 {
        let id = self.lookup(existing).expect("hard link target exists");
        let (parent, name) = self.parent_and_name(new_path);
        let s1 = self.alloc_id();
        let s2 = self.alloc_id();
        let inode = self.inodes.get_mut(&id).expect("inode");
        if let Some(first) = inode.links.first_mut() {
            first.2 = Some(s1);
        }
        inode.links.push((parent, name, Some(s2)));
        id
    }

    fn set_xattr_raw(
        &mut self,
        cb: &mut ContainerBuilder,
        id: u64,
        name: &str,
        value: &[u8],
        flags: u16,
    ) {
        let model = if value.len() <= XATTR_MAX_EMBEDDED_SIZE {
            XattrModel::Embedded(value.to_vec(), flags)
        } else {
            let sid = self.alloc_id();
            XattrModel::Stream(self.write_stream(cb, sid, value, Layout::Contiguous))
        };
        if let Some(i) = self.inodes.get_mut(&id) {
            i.xattrs.insert(name.to_owned(), model);
        }
    }

    /// Sets an extended attribute (inline up to 3804 bytes, otherwise in a data stream).
    pub fn set_xattr(&mut self, cb: &mut ContainerBuilder, path: &str, name: &str, value: &[u8]) {
        let id = self.lookup(path).expect("xattr target exists");
        self.set_xattr_raw(cb, id, name, value, 0);
    }

    /// Removes `path` (recursively). Data blocks are marked free but left intact.
    pub fn remove(&mut self, cb: &mut ContainerBuilder, path: &str) {
        let Some(id) = self.lookup(path) else { return };
        let children: Vec<u64> = self
            .inodes
            .values()
            .filter(|i| i.links.iter().any(|(p, _, _)| *p == id))
            .map(|i| i.id)
            .collect();
        for c in children {
            let child_path = {
                let name = self.inodes[&c]
                    .links
                    .iter()
                    .find(|(p, _, _)| *p == id)
                    .map(|l| l.1.clone())
                    .unwrap_or_default();
                format!("{}/{}", path.trim_end_matches('/'), name)
            };
            self.remove(cb, &child_path);
        }
        if let Some(inode) = self.inodes.remove(&id) {
            if !self.snapshots.is_empty() {
                // A snapshot still references the data: its blocks stay allocated.
                return;
            }
            let free = |s: &StreamModel, cb: &mut ContainerBuilder| {
                let bs = u64::from(cb.block_size());
                for e in &s.extents {
                    if e.phys != 0 {
                        cb.free_blocks(e.phys, e.len.div_ceil(bs));
                    }
                }
            };
            if let Some(s) = &inode.stream {
                free(s, cb);
            }
            for x in inode.xattrs.values() {
                if let XattrModel::Stream(s) = x {
                    free(s, cb);
                }
            }
        }
    }

    /// Physical extents of the file at `path`.
    pub fn file_extents(&self, path: &str) -> Vec<ExtentModel> {
        self.lookup(path)
            .and_then(|id| self.inodes.get(&id))
            .and_then(|i| i.stream.as_ref())
            .map(|s| s.extents.clone())
            .unwrap_or_default()
    }

    fn records(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut recs: Vec<SortableRecord> = Vec::new();
        let mut push = |hdr: JKey, secondary: Vec<u8>, key: Vec<u8>, val: Vec<u8>| {
            recs.push(((hdr.obj_id, hdr.kind, secondary), key, val));
        };
        let jkey = |obj_id: u64, kind: u8| -> Vec<u8> {
            JKey { obj_id, kind }.to_raw().to_le_bytes().to_vec()
        };
        for inode in self.inodes.values() {
            let id = inode.id;
            let children = self
                .inodes
                .values()
                .flat_map(|i| i.links.iter())
                .filter(|(p, _, _)| *p == id)
                .count() as i32;
            // --- inode record
            let (parent, name, _) =
                inode
                    .links
                    .first()
                    .cloned()
                    .unwrap_or((1, String::new(), None));
            let mode: u16 = match inode.kind {
                Kind::Dir => 0o040755,
                Kind::File => 0o100644,
                Kind::Symlink => 0o120755,
            };
            let mut xf: Vec<(u8, u8, Vec<u8>)> = Vec::new();
            let mut nm = name.as_bytes().to_vec();
            nm.push(0);
            xf.push((ino_ext::NAME, 0x02, nm));
            if let Some(s) = &inode.stream {
                let mut ds = vec![0u8; 40];
                put_u64(&mut ds, 0, s.size);
                let alloced: u64 = s
                    .extents
                    .iter()
                    .filter(|e| e.phys != 0)
                    .map(|e| e.len)
                    .sum();
                put_u64(&mut ds, 8, alloced);
                xf.push((ino_ext::DSTREAM, 0x20, ds));
            }
            if inode.sparse_bytes > 0 {
                xf.push((
                    ino_ext::SPARSE_BYTES,
                    0x20,
                    inode.sparse_bytes.to_le_bytes().to_vec(),
                ));
            }
            let mut val = vec![0u8; 92];
            put_u64(&mut val, 0, parent);
            put_u64(&mut val, 8, id);
            let t = BASE_TIME + id * 1_000_000_000;
            for off in [16, 24, 32, 40] {
                put_u64(&mut val, off, t);
            }
            put_u64(&mut val, 48, inode.internal_flags);
            let n = if inode.kind == Kind::Dir {
                children
            } else {
                inode.links.len() as i32
            };
            put_u32(&mut val, 56, n as u32);
            put_u32(&mut val, 68, inode.bsd_flags);
            put_u32(&mut val, 72, 501);
            put_u32(&mut val, 76, 20);
            put_u16(&mut val, 80, mode);
            put_u64(&mut val, 84, inode.uncompressed_size);
            val.extend(encode_xfields(&xf));
            push(
                JKey {
                    obj_id: id,
                    kind: j_type::INODE,
                },
                vec![],
                jkey(id, j_type::INODE),
                val,
            );

            // --- directory records and sibling links
            for (p, n, sib) in &inode.links {
                if *p == ino::ROOT_DIR_PARENT {
                    continue;
                }
                let hash = drec_name_hash(n, self.case_insensitive);
                let len = n.len() + 1;
                let mut key = jkey(*p, j_type::DIR_REC);
                key.extend_from_slice(&(((hash << 10) | len as u32).to_le_bytes()));
                key.extend_from_slice(n.as_bytes());
                key.push(0);
                let mut dv = vec![0u8; 18];
                put_u64(&mut dv, 0, id);
                put_u64(&mut dv, 8, t);
                let dt = match inode.kind {
                    Kind::Dir => DT_DIR,
                    Kind::File => DT_REG,
                    Kind::Symlink => DT_LNK,
                };
                put_u16(&mut dv, 16, dt);
                if let Some(s) = sib {
                    dv.extend(encode_xfields(&[(
                        DREC_EXT_TYPE_SIBLING_ID,
                        0,
                        s.to_le_bytes().to_vec(),
                    )]));
                    let mut sk = jkey(id, j_type::SIBLING_LINK);
                    sk.extend_from_slice(&s.to_le_bytes());
                    let mut sv = vec![0u8; 10];
                    put_u64(&mut sv, 0, *p);
                    put_u16(&mut sv, 8, len as u16);
                    sv.extend_from_slice(n.as_bytes());
                    sv.push(0);
                    push(
                        JKey {
                            obj_id: id,
                            kind: j_type::SIBLING_LINK,
                        },
                        s.to_be_bytes().to_vec(),
                        sk,
                        sv,
                    );
                    push(
                        JKey {
                            obj_id: *s,
                            kind: j_type::SIBLING_MAP,
                        },
                        vec![],
                        jkey(*s, j_type::SIBLING_MAP),
                        id.to_le_bytes().to_vec(),
                    );
                }
                let mut secondary = hash.to_be_bytes().to_vec();
                secondary.extend_from_slice(n.as_bytes());
                push(
                    JKey {
                        obj_id: *p,
                        kind: j_type::DIR_REC,
                    },
                    secondary,
                    key,
                    dv,
                );
            }

            // --- data stream
            let encrypted = self.encryption.is_some();
            if let Some(s) = &inode.stream {
                stream_records(s, encrypted, &mut push, &jkey);
            }
            // --- extended attributes
            for (name, x) in &inode.xattrs {
                let mut key = jkey(id, j_type::XATTR);
                key.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
                key.extend_from_slice(name.as_bytes());
                key.push(0);
                let val = match x {
                    XattrModel::Embedded(v, flags) => {
                        let mut out = vec![0u8; 4];
                        put_u16(&mut out, 0, XATTR_DATA_EMBEDDED | flags);
                        put_u16(&mut out, 2, v.len() as u16);
                        out.extend_from_slice(v);
                        out
                    }
                    XattrModel::Stream(s) => {
                        let mut out = vec![0u8; 4 + 48];
                        put_u16(&mut out, 0, XATTR_DATA_STREAM);
                        put_u16(&mut out, 2, 48);
                        put_u64(&mut out, 4, s.id);
                        put_u64(&mut out, 12, s.size);
                        put_u64(&mut out, 20, s.extents.iter().map(|e| e.len).sum());
                        stream_records(s, encrypted, &mut push, &jkey);
                        out
                    }
                };
                push(
                    JKey {
                        obj_id: id,
                        kind: j_type::XATTR,
                    },
                    name.as_bytes().to_vec(),
                    key,
                    val,
                );
            }
        }
        recs.sort_by(|a, b| a.0.cmp(&b.0));
        recs.into_iter().map(|(_, k, v)| (k, v)).collect()
    }

    /// Serializes the volume for transaction `xid`.
    pub(crate) fn write(
        &mut self,
        cb: &mut ContainerBuilder,
        xid: u64,
        meta: &mut Vec<u64>,
    ) -> VolumeWrite {
        let bs = cb.block_size() as usize;
        let params = TreeParams {
            storage: obj_type::OBJ_VIRTUAL,
            subtype: obj_type::FSTREE,
            // As written by newfs_apfs for file-system trees.
            tree_flags: BTREE_SEQUENTIAL_INSERT | BTREE_KV_NONALIGNED,
            fixed: None,
            block_size: bs,
        };
        let records = self.records();
        let fs_tree = cb.write_tree(
            &params,
            xid,
            Some(self.root_tree_oid),
            records,
            self.max_leaf_records,
            self.max_index_records,
            meta,
        );
        if let Some(k) = self.xts() {
            // Encrypted volumes store their file-system tree nodes encrypted (tweak =
            // physical block); the object map flags each mapping `OMAP_VAL_ENCRYPTED`.
            for &(_, paddr, _) in &fs_tree.nodes {
                let off = (paddr as usize) * bs;
                let mut block = cb.bytes()[off..off + bs].to_vec();
                k.encrypt(&mut block, paddr * (bs as u64 / 512))
                    .expect("block-sized buffer");
                cb.write_at_block(paddr, &block);
            }
        }
        let mut entries: Vec<(u64, u64, u64)> = fs_tree
            .nodes
            .iter()
            .map(|&(oid, paddr, _)| (oid, xid, paddr))
            .collect();
        self.last_omap_entries = entries.clone();
        if self.keep_omap_history {
            self.omap_history.extend(entries.iter().copied());
            entries = self.omap_history.clone();
        }
        let omap_flags = if self.encryption.is_some() {
            fs_apfs::types::OMAP_VAL_ENCRYPTED
        } else {
            0
        };
        let (omap_phys, omap_tree) =
            cb.write_omap_flags(xid, entries, self.omap_max_leaf_entries, omap_flags, meta);
        let extentref = self.write_extentref_tree(cb, xid, meta);
        let snapmeta = self.write_snapmeta_tree(cb, xid, meta);

        let sb_paddr = cb.alloc_blocks(1);
        meta.push(sb_paddr);
        let mut b = vec![0u8; bs];
        put_obj_header(&mut b, self.vol_oid, xid, obj_type::FS, 0);
        put_u32(&mut b, 32, APFS_MAGIC);
        put_u32(&mut b, 36, self.fs_index);
        let incompat = if self.case_insensitive {
            APFS_INCOMPAT_CASE_INSENSITIVE
        } else {
            APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
        };
        put_u64(&mut b, 56, incompat);
        put_u64(&mut b, 64, BASE_TIME + xid);
        put_u32(&mut b, 116, obj_type::BTREE | obj_type::OBJ_VIRTUAL);
        put_u32(&mut b, 120, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u32(&mut b, 124, obj_type::BTREE | obj_type::OBJ_PHYSICAL);
        put_u64(&mut b, 128, omap_phys);
        put_u64(&mut b, 136, self.root_tree_oid);
        put_u64(&mut b, 144, extentref);
        put_u64(&mut b, 152, snapmeta);
        put_u64(&mut b, 176, self.next_id);
        let count = |k: &Kind| {
            self.inodes
                .values()
                .filter(|i| &i.kind == k && i.id >= ino::MIN_USER_INO_NUM)
                .count() as u64
        };
        put_u64(&mut b, 184, count(&Kind::File));
        put_u64(&mut b, 192, count(&Kind::Dir));
        put_u64(&mut b, 200, count(&Kind::Symlink));
        put_bytes(&mut b, 240, &self.uuid);
        put_u64(&mut b, 256, BASE_TIME + xid);
        put_u64(&mut b, 216, self.snapshots.len() as u64);
        put_u64(
            &mut b,
            264,
            if self.encryption.is_some() {
                APFS_FS_ONEKEY
            } else {
                APFS_FS_UNENCRYPTED
            },
        );
        put_bytes(&mut b, 272, b"apfs-testgen (APFS Rescue)");
        put_u64(&mut b, 272 + 32, BASE_TIME);
        put_u64(&mut b, 272 + 40, 1);
        let name = self.name.as_bytes();
        put_bytes(&mut b, 704, &name[..name.len().min(255)]);
        finish_object(&mut b);
        cb.write_at_block(sb_paddr, &b);
        self.last_commit = Some((xid, sb_paddr));
        VolumeWrite {
            superblock_paddr: sb_paddr,
            fs_tree,
            omap_tree,
            omap_phys,
        }
    }
}

impl VolumeBuilder {
    /// Writes the extent-reference tree: one `j_phys_ext` record per allocated extent,
    /// mapping physical blocks to the data stream that owns them.
    fn write_extentref_tree(
        &self,
        cb: &mut ContainerBuilder,
        xid: u64,
        meta: &mut Vec<u64>,
    ) -> u64 {
        let bs = u64::from(cb.block_size());
        let mut recs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        let mut add = |s: &StreamModel| {
            for e in s.extents.iter().filter(|e| e.phys != 0) {
                recs.insert(e.phys, (e.len.div_ceil(bs), s.id));
            }
        };
        for i in self.inodes.values() {
            if let Some(s) = &i.stream {
                add(s);
            }
            for x in i.xattrs.values() {
                if let XattrModel::Stream(s) = x {
                    add(s);
                }
            }
        }
        let kv: Vec<(Vec<u8>, Vec<u8>)> = recs
            .into_iter()
            .map(|(phys, (blocks, owner))| {
                let k = JKey {
                    obj_id: phys,
                    kind: j_type::EXTENT,
                }
                .to_raw()
                .to_le_bytes()
                .to_vec();
                let mut v = vec![0u8; 20];
                put_u64(&mut v, 0, blocks | (1 << 60)); // kind APFS_KIND_NEW
                put_u64(&mut v, 8, owner);
                put_u32(&mut v, 16, 1);
                (k, v)
            })
            .collect();
        cb.write_physical_tree(xid, obj_type::BLOCKREFTREE, kv, meta)
    }

    /// Writes the snapshot metadata tree (`j_snap_metadata` and `j_snap_name` records).
    fn write_snapmeta_tree(&self, cb: &mut ContainerBuilder, xid: u64, meta: &mut Vec<u64>) -> u64 {
        let mut kv: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for s in &self.snapshots {
            let k = JKey {
                obj_id: s.xid,
                kind: j_type::SNAP_METADATA,
            }
            .to_raw()
            .to_le_bytes()
            .to_vec();
            let mut v = vec![0u8; 50];
            put_u64(&mut v, 8, s.sb_paddr);
            put_u64(&mut v, 16, BASE_TIME + s.xid * 1_000_000_000);
            put_u64(&mut v, 24, BASE_TIME + s.xid * 1_000_000_000);
            put_u16(&mut v, 48, (s.name.len() + 1) as u16);
            v.extend_from_slice(s.name.as_bytes());
            v.push(0);
            kv.push((k, v));
        }
        let mut names: Vec<(Vec<u8>, Vec<u8>)> = self
            .snapshots
            .iter()
            .map(|s| {
                let mut k = JKey {
                    obj_id: OBJ_ID_MASK,
                    kind: j_type::SNAP_NAME,
                }
                .to_raw()
                .to_le_bytes()
                .to_vec();
                k.extend_from_slice(&((s.name.len() + 1) as u16).to_le_bytes());
                k.extend_from_slice(s.name.as_bytes());
                k.push(0);
                (k, s.xid.to_le_bytes().to_vec())
            })
            .collect();
        names.sort();
        kv.extend(names);
        cb.write_physical_tree(xid, obj_type::SNAPMETATREE, kv, meta)
    }
}

fn stream_records<F, J>(s: &StreamModel, encrypted: bool, push: &mut F, jkey: &J)
where
    F: FnMut(JKey, Vec<u8>, Vec<u8>, Vec<u8>),
    J: Fn(u64, u8) -> Vec<u8>,
{
    for e in &s.extents {
        let mut k = jkey(s.id, j_type::FILE_EXTENT);
        k.extend_from_slice(&e.logical.to_le_bytes());
        let mut v = vec![0u8; 24];
        put_u64(&mut v, 0, e.len);
        put_u64(&mut v, 8, e.phys);
        if encrypted && e.phys != 0 {
            // One-key volumes: the tweak is the extent's first block at write time.
            put_u64(
                &mut v,
                0,
                e.len | (u64::from(FEXT_CRYPTO_ID_IS_TWEAK) << 56),
            );
            put_u64(&mut v, 16, e.phys);
        }
        push(
            JKey {
                obj_id: s.id,
                kind: j_type::FILE_EXTENT,
            },
            e.logical.to_be_bytes().to_vec(),
            k,
            v,
        );
    }
    push(
        JKey {
            obj_id: s.id,
            kind: j_type::DSTREAM_ID,
        },
        vec![],
        jkey(s.id, j_type::DSTREAM_ID),
        1u32.to_le_bytes().to_vec(),
    );
}

fn encode_xfields(fields: &[(u8, u8, Vec<u8>)]) -> Vec<u8> {
    let used: usize = fields.iter().map(|f| align8(f.2.len())).sum();
    let mut out = vec![0u8; 4 + fields.len() * 4];
    put_u16(&mut out, 0, fields.len() as u16);
    put_u16(&mut out, 2, used as u16);
    for (i, (t, f, d)) in fields.iter().enumerate() {
        out[4 + i * 4] = *t;
        out[5 + i * 4] = *f;
        put_u16(&mut out, 6 + i * 4, d.len() as u16);
    }
    for (_, _, d) in fields {
        let start = out.len();
        out.extend_from_slice(d);
        out.resize(start + align8(d.len()), 0);
    }
    out
}
