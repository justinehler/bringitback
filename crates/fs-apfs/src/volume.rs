//! High-level, read-only access to one APFS volume: superblock, directory tree, inodes,
//! extended attributes and file contents.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::btree::{read_object_block, BTree, NodeSource, Walk};
use crate::container::ApfsContainer;
use crate::crypto::{aes_unwrap, XtsKey, XTS_UNIT};
use crate::decmpfs::{self, Compression, DecmpfsHeader, DECMPFS_CHUNK_SIZE};
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::keybag::VolumeKey;
use crate::omap::Omap;
use crate::types::{
    ino, j_type, normalize_name, obj_type, AnyDrecKey, ApfsSuperblock, CryptoStateVal, FsRecord,
    InodeVal, JKey, XattrData, XattrDstream, XattrKey, XattrVal, APFS_FS_ONEKEY, DECMPFS_EA_NAME,
    FEXT_CRYPTO_ID_IS_TWEAK, RESOURCE_FORK_EA_NAME, SYMLINK_EA_NAME,
};
use crate::util::{block_offset, c_string};

/// Default cap for whole-file reads into memory (1 GiB).
pub const DEFAULT_MAX_READ: u64 = 1 << 30;

/// An inode with its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inode {
    /// Inode number (object id).
    pub id: u64,
    /// Decoded inode value.
    pub val: InodeVal,
}

impl std::ops::Deref for Inode {
    type Target = InodeVal;
    fn deref(&self) -> &InodeVal {
        &self.val
    }
}

/// A directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Directory containing the entry.
    pub parent_id: u64,
    /// Entry name.
    pub name: String,
    /// Inode number the entry refers to.
    pub file_id: u64,
    /// Time the entry was added (ns since 1970).
    pub date_added: u64,
    /// Entry type (`DT_*`).
    pub file_type: u16,
    /// Stored name hash (hashed-key volumes only).
    pub name_hash: Option<u32>,
    /// Sibling id (hard links).
    pub sibling_id: Option<u64>,
}

impl DirEntry {
    /// Directory?
    pub fn is_dir(&self) -> bool {
        self.file_type == crate::types::DT_DIR
    }
    /// Regular file?
    pub fn is_file(&self) -> bool {
        self.file_type == crate::types::DT_REG
    }
    /// Symbolic link?
    pub fn is_symlink(&self) -> bool {
        self.file_type == crate::types::DT_LNK
    }
}

/// An extended attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xattr {
    /// Attribute name.
    pub name: String,
    /// Flags (`XATTR_*`).
    pub flags: u16,
    /// Payload location.
    pub data: XattrData,
}

/// One file extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtent {
    /// Logical byte offset within the stream.
    pub logical_addr: u64,
    /// Length in bytes.
    pub len: u64,
    /// First physical block (0 = sparse hole).
    pub phys_block_num: u64,
    /// Crypto id.
    pub crypto_id: u64,
    /// Flags.
    pub flags: u8,
}

/// Compares the `(obj_id, type)` prefix of a file-system key with a target.
fn cmp_jkey(key: &[u8], obj_id: u64, kind: Option<u8>) -> Ordering {
    match JKey::parse(key) {
        Ok(h) => match h.obj_id.cmp(&obj_id) {
            Ordering::Equal => match kind {
                Some(k) => h.kind.cmp(&k),
                None => Ordering::Equal,
            },
            o => o,
        },
        Err(_) => Ordering::Less,
    }
}

/// One snapshot of a volume (`j_snap_metadata_val_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Transaction id the snapshot captures.
    pub xid: u64,
    /// Snapshot name.
    pub name: String,
    /// Physical address of the snapshot's volume superblock.
    pub sblock_oid: u64,
    /// Creation time (ns since 1970).
    pub create_time: u64,
    /// Change time (ns since 1970).
    pub change_time: u64,
    /// Snapshot flags.
    pub flags: u32,
}

/// A read-only APFS volume. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ApfsVolume {
    container: ApfsContainer,
    fs_oid: u64,
    sb_paddr: u64,
    sb: Arc<ApfsSuperblock>,
    omap: Option<Arc<Omap>>,
    fs_tree: Option<BTree>,
    open_error: Option<String>,
    tree_xid: u64,
    key: Option<Arc<VolumeKey>>,
    snapshot: Option<Arc<SnapshotInfo>>,
}

impl ApfsVolume {
    /// Opens the volume whose superblock has virtual object id `fs_oid`.
    ///
    /// The superblock must be readable. If the volume's object map or file-system tree
    /// cannot be opened (for example because the volume is encrypted and locked), the
    /// volume still opens so its metadata can be inspected; tree accessors then return
    /// the error. Encrypted volumes become readable once their key was registered with
    /// [`ApfsContainer::unlock_volume`].
    pub fn open(container: ApfsContainer, fs_oid: u64) -> Result<Self> {
        let xid = container.xid();
        let mapping = container
            .resolve_virtual(fs_oid)?
            .filter(|m| !m.is_deleted())
            .ok_or_else(|| Error::NotFound(format!("volume superblock {fs_oid} at xid {xid}")))?;
        Self::open_at(container, mapping.paddr, Some(xid))
    }

    /// Opens the volume whose superblock is at physical block `paddr` (for example a
    /// volume superblock found by carving when the container object map is lost). The
    /// file-system tree is resolved at `tree_xid` (default: the superblock's own xid)
    /// through the volume object map named in the superblock.
    pub fn open_at(container: ApfsContainer, paddr: u64, tree_xid: Option<u64>) -> Result<Self> {
        let bs = container.block_size();
        let dev = Arc::clone(container.device());
        let block = read_object_block(
            dev.as_ref(),
            bs,
            paddr,
            container.verifies_checksums(),
            "apfs_superblock_t",
        )?;
        let sb = ApfsSuperblock::parse(&block)?;
        if sb.o.object_type() != obj_type::FS {
            return Err(Error::UnexpectedType {
                context: "apfs_superblock_t",
                expected: obj_type::FS,
                found: sb.o.type_and_flags,
            });
        }
        let verify = container.verifies_checksums();
        let omap = Omap::open(Arc::clone(&dev), bs, sb.omap_oid, verify)
            .map(Arc::new)
            .map_err(|e| format!("volume object map: {e}"));
        let xid = tree_xid.unwrap_or(sb.o.xid);
        Ok(Self::assemble(
            container, sb.o.oid, paddr, sb, omap, xid, None,
        ))
    }

    fn assemble(
        container: ApfsContainer,
        fs_oid: u64,
        sb_paddr: u64,
        sb: ApfsSuperblock,
        omap: std::result::Result<Arc<Omap>, String>,
        tree_xid: u64,
        snapshot: Option<Arc<SnapshotInfo>>,
    ) -> Self {
        let bs = container.block_size();
        let dev = Arc::clone(container.device());
        let verify = container.verifies_checksums();
        let key = if sb.is_encrypted() {
            container.volume_key(&sb.vol_uuid)
        } else {
            None
        };
        let (omap, fs_tree, open_error) = match omap {
            Err(e) => (None, None, Some(e)),
            Ok(omap) => {
                let source = if sb.root_tree_type & obj_type::OBJ_STORAGETYPE_MASK
                    == obj_type::OBJ_PHYSICAL
                {
                    NodeSource::Physical
                } else {
                    NodeSource::Virtual {
                        omap: Arc::clone(&omap),
                        xid: tree_xid,
                        crypto: key.as_ref().map(|k| Arc::new(k.xts().clone())),
                    }
                };
                match BTree::open(Arc::clone(&dev), bs, source, sb.root_tree_oid, verify) {
                    Ok(t) => (Some(omap), Some(t), None),
                    Err(e) => {
                        let why = if sb.is_encrypted() && key.is_none() {
                            format!("volume is encrypted and locked: {e}")
                        } else {
                            format!("file-system tree: {e}")
                        };
                        (Some(omap), None, Some(why))
                    }
                }
            }
        };
        Self {
            container,
            fs_oid,
            sb_paddr,
            sb: Arc::new(sb),
            omap,
            fs_tree,
            open_error,
            tree_xid,
            key,
            snapshot,
        }
    }

    /// Re-opens the volume (for example after its key was registered).
    pub fn reopen(&self) -> Self {
        Self::assemble(
            self.container.clone(),
            self.fs_oid,
            self.sb_paddr,
            (*self.sb).clone(),
            self.omap
                .clone()
                .ok_or_else(|| self.open_error.clone().unwrap_or_default()),
            self.tree_xid,
            self.snapshot.clone(),
        )
    }

    /// Transaction id at which the file-system tree is resolved.
    pub fn tree_xid(&self) -> u64 {
        self.tree_xid
    }

    /// The snapshot this view shows, if it is a snapshot view.
    pub fn snapshot_info(&self) -> Option<&SnapshotInfo> {
        self.snapshot.as_deref()
    }

    /// `true` if the volume is encrypted and its key is available.
    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    /// The unlocked volume key, if any.
    pub fn key(&self) -> Option<&Arc<VolumeKey>> {
        self.key.as_ref()
    }

    /// The container this volume belongs to.
    pub fn container(&self) -> &ApfsContainer {
        &self.container
    }

    /// Virtual object id of the volume superblock.
    pub fn fs_oid(&self) -> u64 {
        self.fs_oid
    }

    /// Physical address of the volume superblock.
    pub fn superblock_paddr(&self) -> u64 {
        self.sb_paddr
    }

    /// The volume superblock.
    pub fn superblock(&self) -> &ApfsSuperblock {
        &self.sb
    }

    /// Volume name.
    pub fn name(&self) -> &str {
        &self.sb.volname
    }

    /// Volume UUID.
    pub fn uuid(&self) -> [u8; 16] {
        self.sb.vol_uuid
    }

    /// Volume role (`volume_role::*`).
    pub fn role(&self) -> u16 {
        self.sb.role
    }

    /// `true` if names compare case-insensitively.
    pub fn is_case_insensitive(&self) -> bool {
        self.sb.is_case_insensitive()
    }

    /// `true` if the volume is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.sb.is_encrypted()
    }

    /// The volume object map.
    pub fn omap(&self) -> Result<&Arc<Omap>> {
        self.omap.as_ref().ok_or_else(|| self.unavailable())
    }

    fn unavailable(&self) -> Error {
        let msg = self
            .open_error
            .clone()
            .unwrap_or_else(|| "volume tree unavailable".into());
        if self.sb.is_encrypted() && self.key.is_none() {
            Error::Locked(msg)
        } else {
            Error::Corrupt(msg)
        }
    }

    /// The file-system B-tree.
    pub fn fs_tree(&self) -> Result<&BTree> {
        self.fs_tree.as_ref().ok_or_else(|| self.unavailable())
    }

    fn hashed(&self) -> Option<bool> {
        Some(self.sb.uses_hashed_drec_keys())
    }

    /// Visits every record of the file-system tree in key order.
    pub fn for_each_record<V>(&self, mut visit: V) -> Result<()>
    where
        V: FnMut(FsRecord) -> Result<Walk>,
    {
        let hashed = self.hashed();
        self.fs_tree()?
            .for_each(|k, v| visit(FsRecord::parse(k, v, hashed)?))
    }

    /// Visits every decodable record, skipping damaged nodes and undecodable records.
    /// Returns the errors encountered.
    pub fn for_each_record_tolerant<V>(&self, mut visit: V) -> Result<crate::btree::NodeErrors>
    where
        V: FnMut(FsRecord) -> Result<Walk>,
    {
        let hashed = self.hashed();
        let mut bad = Vec::new();
        let mut errors =
            self.fs_tree()?
                .for_each_tolerant(|k, v| match FsRecord::parse(k, v, hashed) {
                    Ok(r) => visit(r),
                    Err(e) => {
                        bad.push((0, e));
                        Ok(Walk::Continue)
                    }
                })?;
        errors.extend(bad);
        Ok(errors)
    }

    /// All records whose key object id is `obj_id` (optionally of one record type).
    pub fn records(&self, obj_id: u64, kind: Option<u8>) -> Result<Vec<FsRecord>> {
        let hashed = self.hashed();
        let mut out = Vec::new();
        self.fs_tree()?.scan(
            |k| cmp_jkey(k, obj_id, kind),
            |k, v| {
                out.push(FsRecord::parse(k, v, hashed)?);
                Ok(Walk::Continue)
            },
        )?;
        Ok(out)
    }

    /// Reads inode `id`.
    pub fn inode(&self, id: u64) -> Result<Option<Inode>> {
        let hit = self
            .fs_tree()?
            .lookup(|k| cmp_jkey(k, id, Some(j_type::INODE)))?;
        match hit {
            Some((_, v)) => Ok(Some(Inode {
                id,
                val: InodeVal::parse(&v)?,
            })),
            None => Ok(None),
        }
    }

    /// The root directory inode.
    pub fn root(&self) -> Result<Inode> {
        self.inode(ino::ROOT_DIR_INO_NUM)?
            .ok_or_else(|| Error::NotFound("root directory inode".into()))
    }

    /// Lists the entries of directory `dir_id`.
    pub fn read_dir(&self, dir_id: u64) -> Result<Vec<DirEntry>> {
        let hashed = self.hashed();
        let mut out = Vec::new();
        self.fs_tree()?.scan(
            |k| cmp_jkey(k, dir_id, Some(j_type::DIR_REC)),
            |k, v| {
                let key = AnyDrecKey::parse(k, hashed)?;
                let val = crate::types::DrecVal::parse(v)?;
                out.push(DirEntry {
                    parent_id: key.parent_id(),
                    name: key.name().to_owned(),
                    file_id: val.file_id,
                    date_added: val.date_added,
                    file_type: val.file_type(),
                    name_hash: key.hash(),
                    sibling_id: val.sibling_id(),
                });
                Ok(Walk::Continue)
            },
        )?;
        Ok(out)
    }

    /// Finds `name` in directory `dir_id`, honouring the volume's case and
    /// normalization sensitivity.
    pub fn lookup(&self, dir_id: u64, name: &str) -> Result<Option<DirEntry>> {
        let entries = self.read_dir(dir_id)?;
        if let Some(e) = entries.iter().find(|e| e.name == name) {
            return Ok(Some(e.clone()));
        }
        let ci = self.sb.is_case_insensitive();
        let want = normalize_name(name, ci);
        Ok(entries
            .into_iter()
            .find(|e| normalize_name(&e.name, ci) == want))
    }

    /// Resolves a `/`-separated path from the root directory to an inode.
    pub fn resolve_path(&self, path: &str) -> Result<Option<Inode>> {
        let mut id = ino::ROOT_DIR_INO_NUM;
        for (depth, comp) in path
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .enumerate()
        {
            if depth > 4096 {
                return Err(Error::LimitExceeded("path too deep".into()));
            }
            if comp == ".." {
                if id != ino::ROOT_DIR_INO_NUM {
                    id = self
                        .inode(id)?
                        .map(|i| i.parent_id)
                        .ok_or_else(|| Error::NotFound(format!("inode {id}")))?;
                }
                continue;
            }
            match self.lookup(id, comp)? {
                Some(e) => id = e.file_id,
                None => return Ok(None),
            }
        }
        self.inode(id)
    }

    /// Builds the path of inode `id` by following parent links (best effort).
    pub fn path_of(&self, id: u64) -> Result<String> {
        let mut parts = Vec::new();
        let mut cur = id;
        let mut guard = 0;
        while cur != ino::ROOT_DIR_INO_NUM && cur != ino::ROOT_DIR_PARENT {
            guard += 1;
            if guard > 4096 {
                return Err(Error::LimitExceeded("parent chain too long".into()));
            }
            let inode = self
                .inode(cur)?
                .ok_or_else(|| Error::NotFound(format!("inode {cur}")))?;
            parts.push(inode.name().unwrap_or_else(|| format!("#{cur}")));
            cur = inode.parent_id;
        }
        parts.reverse();
        Ok(format!("/{}", parts.join("/")))
    }

    /// File extents of data stream `stream_id` (an inode's `private_id`), ordered by
    /// logical address.
    pub fn extents(&self, stream_id: u64) -> Result<Vec<FileExtent>> {
        let mut out = Vec::new();
        self.fs_tree()?.scan(
            |k| cmp_jkey(k, stream_id, Some(j_type::FILE_EXTENT)),
            |k, v| {
                let key = crate::types::FileExtentKey::parse(k)?;
                let val = crate::types::FileExtentVal::parse(v)?;
                out.push(FileExtent {
                    logical_addr: key.logical_addr,
                    len: val.len,
                    phys_block_num: val.phys_block_num,
                    crypto_id: val.crypto_id,
                    flags: val.flags,
                });
                Ok(Walk::Continue)
            },
        )?;
        out.sort_by_key(|e| e.logical_addr);
        Ok(out)
    }

    /// Extended attributes of inode `id`.
    pub fn xattrs(&self, id: u64) -> Result<Vec<Xattr>> {
        let mut out = Vec::new();
        self.fs_tree()?.scan(
            |k| cmp_jkey(k, id, Some(j_type::XATTR)),
            |k, v| {
                let key = XattrKey::parse(k)?;
                let val = XattrVal::parse(v)?;
                out.push(Xattr {
                    name: key.name,
                    flags: val.flags,
                    data: val.data,
                });
                Ok(Walk::Continue)
            },
        )?;
        Ok(out)
    }

    /// Reads the value of extended attribute `name` of inode `id` (up to `max_len` bytes).
    pub fn read_xattr(&self, id: u64, name: &str, max_len: u64) -> Result<Option<Vec<u8>>> {
        let Some(x) = self.xattrs(id)?.into_iter().find(|x| x.name == name) else {
            return Ok(None);
        };
        match x.data {
            XattrData::Embedded(b) => Ok(Some(b)),
            XattrData::Stream(s) => Ok(Some(self.stream_reader(&s)?.read_to_end(max_len)?)),
        }
    }

    fn stream_reader(&self, s: &XattrDstream) -> Result<ExtentReader> {
        self.extent_reader(self.extents(s.xattr_obj_id)?, s.dstream.size)
    }

    /// Target of symbolic link `id`.
    pub fn read_link(&self, id: u64) -> Result<Option<String>> {
        Ok(self
            .read_xattr(id, SYMLINK_EA_NAME, 4096)?
            .map(|b| c_string(&b)))
    }

    /// Opens inode `id` for reading. Transparently compressed files are decompressed.
    pub fn open_file(&self, id: u64) -> Result<FileReader> {
        let inode = self
            .inode(id)?
            .ok_or_else(|| Error::NotFound(format!("inode {id}")))?;
        self.open_inode(&inode)
    }

    /// Opens an already-read inode for reading.
    pub fn open_inode(&self, inode: &Inode) -> Result<FileReader> {
        if inode.is_compressed() {
            if let Some(hdr) = self.read_xattr(inode.id, DECMPFS_EA_NAME, 1 << 24)? {
                return self.open_compressed(inode, &hdr);
            }
        }
        let size = inode.dstream().map(|d| d.size).unwrap_or(0);
        let extents = if inode.dstream().is_some() {
            self.extents(inode.private_id)?
        } else {
            Vec::new()
        };
        self.stream_from_extents(extents, size)
    }

    fn open_compressed(&self, inode: &Inode, xattr: &[u8]) -> Result<FileReader> {
        let header = DecmpfsHeader::parse(xattr)?;
        let rsrc = if header.compression().uses_resource_fork() {
            let x = self
                .xattrs(inode.id)?
                .into_iter()
                .find(|x| x.name == RESOURCE_FORK_EA_NAME)
                .ok_or_else(|| Error::corrupt("compressed file without resource fork"))?;
            Some(match x.data {
                XattrData::Stream(s) => {
                    ResourceFork::Extents(self.extents(s.xattr_obj_id)?, s.dstream.size)
                }
                XattrData::Embedded(b) => ResourceFork::Embedded(b),
            })
        } else {
            None
        };
        self.open_compressed_parts(xattr, rsrc)
    }

    /// Opens a transparently compressed file from its `com.apple.decmpfs` attribute
    /// value and, for resource-fork compression types, its resource fork. Used for
    /// inodes reconstructed by carving, whose records are no longer in any tree.
    pub fn open_compressed_parts(
        &self,
        xattr: &[u8],
        rsrc: Option<ResourceFork>,
    ) -> Result<FileReader> {
        let header = DecmpfsHeader::parse(xattr)?;
        let rsrc = match rsrc {
            Some(ResourceFork::Extents(ext, size)) if header.compression().uses_resource_fork() => {
                Some(self.extent_reader(ext, size)?)
            }
            Some(ResourceFork::Embedded(b)) => Some(ExtentReader::from_bytes(b)),
            _ => None,
        };
        compressed_reader(xattr, rsrc)
    }

    /// Reads the whole content of inode `id` into memory (capped at `max_len` bytes).
    pub fn read_file(&self, id: u64, max_len: u64) -> Result<Vec<u8>> {
        self.open_file(id)?.read_to_end(max_len)
    }

    /// Lists the volume's snapshots `(xid, name)` from the snapshot metadata tree.
    pub fn snapshots(&self) -> Result<Vec<(u64, String)>> {
        Ok(self
            .snapshot_list()?
            .into_iter()
            .map(|s| (s.xid, s.name))
            .collect())
    }

    /// Lists the volume's snapshots, oldest first.
    pub fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>> {
        if self.sb.snap_meta_tree_oid == 0 {
            return Ok(Vec::new());
        }
        let source = if self.sb.snap_meta_tree_type & obj_type::OBJ_STORAGETYPE_MASK
            == obj_type::OBJ_PHYSICAL
        {
            NodeSource::Physical
        } else {
            NodeSource::Virtual {
                omap: Arc::clone(self.omap()?),
                xid: self.tree_xid,
                crypto: None,
            }
        };
        let tree = BTree::open(
            Arc::clone(self.container.device()),
            self.container.block_size(),
            source,
            self.sb.snap_meta_tree_oid,
            self.container.verifies_checksums(),
        )?;
        let mut out = Vec::new();
        tree.for_each_tolerant(|k, v| {
            if let Ok(FsRecord::SnapMetadata(key, val)) = FsRecord::parse(k, v, None) {
                out.push(SnapshotInfo {
                    xid: key.hdr.obj_id,
                    name: val.name,
                    sblock_oid: val.sblock_oid,
                    create_time: val.create_time,
                    change_time: val.change_time,
                    flags: val.flags,
                });
            }
            Ok(Walk::Continue)
        })?;
        out.sort_by_key(|s| s.xid);
        Ok(out)
    }

    /// Opens a read-only view of the volume as captured by the snapshot with
    /// transaction id `snap_xid`. The snapshot's superblock is read from its physical
    /// copy; its file-system tree is resolved through this volume's object map, which
    /// retains every mapping a snapshot still needs.
    pub fn open_snapshot(&self, snap_xid: u64) -> Result<Self> {
        let info = self
            .snapshot_list()?
            .into_iter()
            .find(|s| s.xid == snap_xid)
            .ok_or_else(|| Error::NotFound(format!("snapshot with xid {snap_xid}")))?;
        let block = read_object_block(
            self.container.device().as_ref(),
            self.container.block_size(),
            info.sblock_oid,
            self.container.verifies_checksums(),
            "snapshot apfs_superblock_t",
        )?;
        let sb = ApfsSuperblock::parse(&block)?;
        let omap = self
            .omap()
            .cloned()
            .map_err(|e| format!("volume object map: {e}"));
        Ok(Self::assemble(
            self.container.clone(),
            self.fs_oid,
            info.sblock_oid,
            sb,
            omap,
            snap_xid,
            Some(Arc::new(info)),
        ))
    }

    /// Builds a reader over `extents` of a stream of `size` bytes, decrypting with the
    /// volume key when the volume is encrypted.
    pub fn stream_from_extents(&self, extents: Vec<FileExtent>, size: u64) -> Result<FileReader> {
        Ok(FileReader {
            inner: ReaderKind::Plain(self.extent_reader(extents, size)?),
        })
    }

    fn extent_reader(&self, extents: Vec<FileExtent>, size: u64) -> Result<ExtentReader> {
        let crypto = match &self.key {
            None if self.sb.is_encrypted() => {
                return Err(Error::Locked(format!(
                    "volume {:?} is encrypted and locked",
                    self.sb.volname
                )))
            }
            None => None,
            Some(k) => Some(Arc::new(self.extent_crypto(k, &extents))),
        };
        Ok(ExtentReader {
            dev: Arc::clone(self.container.device()),
            block_size: self.container.block_size(),
            extents,
            size,
            crypto,
        })
    }

    /// Keys for the extents of one stream: the volume key, plus per-file keys from
    /// `APFS_TYPE_CRYPTO_STATE` records on volumes that do not use a single key.
    fn extent_crypto(&self, key: &Arc<VolumeKey>, extents: &[FileExtent]) -> ExtentCrypto {
        let mut per_file = HashMap::new();
        if self.sb.fs_flags & APFS_FS_ONEKEY == 0 {
            for e in extents.iter().take(64) {
                if e.flags & FEXT_CRYPTO_ID_IS_TWEAK != 0
                    || e.crypto_id == 0
                    || per_file.contains_key(&e.crypto_id)
                {
                    continue;
                }
                if let Some(k) = self.per_file_key(key, e.crypto_id) {
                    per_file.insert(e.crypto_id, Arc::new(k));
                }
            }
        }
        ExtentCrypto {
            volume: Arc::clone(key),
            per_file,
        }
    }

    /// Unwraps the per-file key of crypto state `crypto_id` with the volume key.
    fn per_file_key(&self, key: &VolumeKey, crypto_id: u64) -> Option<XtsKey> {
        let recs = self.records(crypto_id, Some(j_type::CRYPTO_STATE)).ok()?;
        recs.into_iter().find_map(|r| match r {
            FsRecord::CryptoState(_, CryptoStateVal { persistent_key, .. }) => {
                let raw = key.raw();
                let kek = raw.get(..32).unwrap_or(raw);
                let unwrapped = aes_unwrap(kek, &persistent_key).ok()??;
                XtsKey::new(&unwrapped).ok()
            }
            _ => None,
        })
    }
}

/// Builds the reader of a compressed file from its `com.apple.decmpfs` value and (for
/// resource-fork types) a reader of its resource fork.
fn compressed_reader(xattr: &[u8], rsrc: Option<ExtentReader>) -> Result<FileReader> {
    let header = DecmpfsHeader::parse(xattr)?;
    let kind = header.compression();
    let size = header.uncompressed_size;
    if !kind.uses_resource_fork() {
        let max_inline = 1u64 << 26;
        if size > max_inline {
            return Err(Error::LimitExceeded(format!(
                "inline compressed size {size}"
            )));
        }
        let payload = xattr
            .get(decmpfs::DECMPFS_HEADER_SIZE..)
            .unwrap_or_default();
        let data = if size == 0 {
            Vec::new()
        } else {
            decmpfs::decode_unit(kind, payload, size as usize)?
        };
        return Ok(FileReader {
            inner: ReaderKind::Inline(Arc::new(data)),
        });
    }
    let rsrc = rsrc.ok_or_else(|| Error::corrupt("compressed file without resource fork"))?;
    let chunk_count = usize::try_from(size.div_ceil(DECMPFS_CHUNK_SIZE))
        .map_err(|_| Error::LimitExceeded("compressed file too large".into()))?;
    if chunk_count > 1 << 24 {
        return Err(Error::LimitExceeded(format!(
            "{chunk_count} compressed chunks"
        )));
    }
    let mut prefix = vec![0u8; 16];
    let n = rsrc.read_at(0, &mut prefix)?;
    prefix.truncate(n);
    let table_len = decmpfs::resource_fork_table_len(kind, chunk_count, &prefix)?;
    if table_len as u64 > rsrc.size {
        return Err(Error::corrupt("resource fork shorter than its chunk table"));
    }
    let mut table = vec![0u8; table_len];
    rsrc.read_exact(0, &mut table)?;
    let chunks = decmpfs::resource_fork_chunks(kind, &table, rsrc.size, chunk_count)?;
    Ok(FileReader {
        inner: ReaderKind::Chunked(Box::new(ChunkedReader {
            rsrc,
            kind,
            size,
            chunks,
            cache: Mutex::new(None),
        })),
    })
}

/// Opens a stream described by explicit extents, outside any volume tree (for inodes
/// reconstructed by carving). With `key`, extents are decrypted as on a one-key
/// (FileVault) volume: the extent's `crypto_id` is the XTS tweak base.
pub fn reader_from_extents(
    dev: Arc<dyn BlockDevice>,
    block_size: u32,
    extents: Vec<FileExtent>,
    size: u64,
    key: Option<Arc<VolumeKey>>,
) -> FileReader {
    FileReader {
        inner: ReaderKind::Plain(ExtentReader {
            dev,
            block_size,
            extents,
            size,
            crypto: key.map(|volume| {
                Arc::new(ExtentCrypto {
                    volume,
                    per_file: HashMap::new(),
                })
            }),
        }),
    }
}

/// Opens a compressed file from its `com.apple.decmpfs` value and resource fork,
/// outside any volume tree (see [`reader_from_extents`]).
pub fn reader_from_decmpfs(
    dev: Arc<dyn BlockDevice>,
    block_size: u32,
    key: Option<Arc<VolumeKey>>,
    xattr: &[u8],
    rsrc: Option<ResourceFork>,
) -> Result<FileReader> {
    let rsrc = match rsrc {
        Some(ResourceFork::Extents(ext, size)) => {
            match reader_from_extents(dev, block_size, ext, size, key).inner {
                ReaderKind::Plain(r) => Some(r),
                _ => None,
            }
        }
        Some(ResourceFork::Embedded(b)) => Some(ExtentReader::from_bytes(b)),
        None => None,
    };
    compressed_reader(xattr, rsrc)
}

/// Where a compressed file's resource fork lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceFork {
    /// Stored inline in the extended attribute.
    Embedded(Vec<u8>),
    /// Stored in a data stream: extents and logical size.
    Extents(Vec<FileExtent>, u64),
}

/// Keys used to decrypt one stream.
#[derive(Debug)]
struct ExtentCrypto {
    volume: Arc<VolumeKey>,
    per_file: HashMap<u64, Arc<XtsKey>>,
}

impl ExtentCrypto {
    /// Key and first XTS unit of extent `e`. One-key volumes (macOS FileVault) use the
    /// volume key with the extent's `crypto_id` as tweak base; per-file keys use the
    /// extent's physical block as tweak base.
    fn for_extent(&self, e: &FileExtent, units_per_block: u64) -> (&XtsKey, u64) {
        match self.per_file.get(&e.crypto_id) {
            Some(k) => (k, e.phys_block_num.saturating_mul(units_per_block)),
            None => {
                let base = if e.crypto_id != 0 {
                    e.crypto_id
                } else {
                    e.phys_block_num
                };
                (self.volume.xts(), base.saturating_mul(units_per_block))
            }
        }
    }
}

/// Reads a data stream described by file extents.
#[derive(Debug, Clone)]
struct ExtentReader {
    dev: Arc<dyn BlockDevice>,
    block_size: u32,
    extents: Vec<FileExtent>,
    size: u64,
    crypto: Option<Arc<ExtentCrypto>>,
}

impl ExtentReader {
    /// A stream held in memory (embedded resource fork). Byte 0 of the backing device is
    /// padding so the single extent can start at "block" 1 with a 1-byte block size
    /// (block 0 would denote a sparse hole).
    fn from_bytes(b: Vec<u8>) -> Self {
        let size = b.len() as u64;
        let mut backing = Vec::with_capacity(b.len() + 1);
        backing.push(0);
        backing.extend_from_slice(&b);
        Self {
            dev: Arc::new(crate::io::MemoryBlockDevice::new(backing)),
            block_size: 1,
            extents: vec![FileExtent {
                logical_addr: 0,
                len: size,
                phys_block_num: 1,
                crypto_id: 0,
                flags: 0,
            }],
            size,
            crypto: None,
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let end = offset.saturating_add(buf.len() as u64).min(self.size);
        let mut pos = offset;
        while pos < end {
            let dst_off = (pos - offset) as usize;
            let idx = self.extents.partition_point(|e| e.logical_addr <= pos);
            let ext = idx.checked_sub(1).and_then(|i| self.extents.get(i));
            let (chunk_end, phys) = match ext {
                Some(e) if pos < e.logical_addr.saturating_add(e.len) => {
                    let ce = e.logical_addr.saturating_add(e.len).min(end);
                    (ce, Some((e, pos - e.logical_addr)))
                }
                _ => {
                    // Hole until the next extent (or end).
                    let next = self.extents.get(idx).map(|e| e.logical_addr).unwrap_or(end);
                    (next.min(end).max(pos + 1), None)
                }
            };
            let n = (chunk_end - pos) as usize;
            let Some(dst) = buf.get_mut(dst_off..dst_off + n) else {
                break;
            };
            match phys {
                Some((e, within)) if e.phys_block_num != 0 => {
                    let base = block_offset(e.phys_block_num, self.block_size)?;
                    match &self.crypto {
                        None => {
                            let off = base
                                .checked_add(within)
                                .ok_or_else(|| Error::corrupt("extent offset overflows"))?;
                            self.dev.read_exact_at(off, dst)?;
                        }
                        Some(c) => self.read_decrypted(c, e, base, within, dst)?,
                    }
                }
                _ => dst.fill(0),
            }
            pos = chunk_end;
        }
        Ok((end - offset) as usize)
    }

    /// Reads `dst.len()` bytes at byte `within` of encrypted extent `e` (whose data
    /// starts at device offset `base`): whole 512-byte XTS units are read and decrypted.
    fn read_decrypted(
        &self,
        c: &ExtentCrypto,
        e: &FileExtent,
        base: u64,
        within: u64,
        dst: &mut [u8],
    ) -> Result<()> {
        const MAX_UNITS_PER_READ: u64 = 2048; // 1 MiB of ciphertext at a time
        let unit = XTS_UNIT as u64;
        let units_per_block = u64::from(self.block_size) / unit;
        let (key, first_unit) = c.for_extent(e, units_per_block);
        let mut done = 0usize;
        while done < dst.len() {
            let pos = within + done as u64;
            let u0 = pos / unit;
            let want_end = within + dst.len() as u64;
            let u1 = want_end.div_ceil(unit).min(u0 + MAX_UNITS_PER_READ);
            let mut cipher = vec![0u8; ((u1 - u0) * unit) as usize];
            let off = base
                .checked_add(u0 * unit)
                .ok_or_else(|| Error::corrupt("extent offset overflows"))?;
            self.dev.read_exact_at(off, &mut cipher)?;
            key.decrypt(&mut cipher, first_unit.wrapping_add(u0))?;
            let skip = (pos - u0 * unit) as usize;
            let n = (cipher.len() - skip).min(dst.len() - done);
            if let (Some(d), Some(s)) = (dst.get_mut(done..done + n), cipher.get(skip..skip + n)) {
                d.copy_from_slice(s);
            }
            done += n;
        }
        Ok(())
    }

    fn read_exact(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let n = self.read_at(offset, buf)?;
        if n != buf.len() {
            return Err(Error::corrupt("stream shorter than expected"));
        }
        Ok(())
    }

    fn read_to_end(&self, max_len: u64) -> Result<Vec<u8>> {
        if self.size > max_len {
            return Err(Error::LimitExceeded(format!(
                "stream of {} bytes exceeds read limit {max_len}",
                self.size
            )));
        }
        let mut out = vec![0u8; self.size as usize];
        self.read_exact(0, &mut out)?;
        Ok(out)
    }
}

#[derive(Debug)]
struct ChunkedReader {
    rsrc: ExtentReader,
    kind: Compression,
    size: u64,
    chunks: Vec<(u64, u64)>,
    cache: Mutex<Option<(usize, Arc<Vec<u8>>)>>,
}

impl ChunkedReader {
    fn chunk(&self, idx: usize) -> Result<Arc<Vec<u8>>> {
        if let Ok(guard) = self.cache.lock() {
            if let Some((i, data)) = guard.as_ref() {
                if *i == idx {
                    return Ok(Arc::clone(data));
                }
            }
        }
        let &(off, len) = self
            .chunks
            .get(idx)
            .ok_or_else(|| Error::corrupt("chunk index out of range"))?;
        if len > 2 * DECMPFS_CHUNK_SIZE + 64 {
            return Err(Error::corrupt(format!("compressed chunk of {len} bytes")));
        }
        let mut src = vec![0u8; len as usize];
        self.rsrc.read_exact(off, &mut src)?;
        let start = idx as u64 * DECMPFS_CHUNK_SIZE;
        let expected = (self.size - start).min(DECMPFS_CHUNK_SIZE) as usize;
        let data = Arc::new(decmpfs::decode_unit(self.kind, &src, expected)?);
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((idx, Arc::clone(&data)));
        }
        Ok(data)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let end = offset.saturating_add(buf.len() as u64).min(self.size);
        let mut pos = offset;
        while pos < end {
            let idx = (pos / DECMPFS_CHUNK_SIZE) as usize;
            let chunk = self.chunk(idx)?;
            let within = (pos % DECMPFS_CHUNK_SIZE) as usize;
            let n = ((end - pos) as usize).min(chunk.len().saturating_sub(within));
            if n == 0 {
                return Err(Error::corrupt("empty decompressed chunk"));
            }
            let dst_off = (pos - offset) as usize;
            if let (Some(d), Some(s)) = (
                buf.get_mut(dst_off..dst_off + n),
                chunk.get(within..within + n),
            ) {
                d.copy_from_slice(s);
            }
            pos += n as u64;
        }
        Ok((end - offset) as usize)
    }
}

#[derive(Debug)]
enum ReaderKind {
    Plain(ExtentReader),
    Inline(Arc<Vec<u8>>),
    Chunked(Box<ChunkedReader>),
}

/// Random-access reader for one file's contents.
#[derive(Debug)]
pub struct FileReader {
    inner: ReaderKind,
}

impl FileReader {
    /// Logical file size in bytes.
    pub fn size(&self) -> u64 {
        match &self.inner {
            ReaderKind::Plain(r) => r.size,
            ReaderKind::Inline(d) => d.len() as u64,
            ReaderKind::Chunked(c) => c.size,
        }
    }

    /// Approximate memory held by this reader (decoded data and tables), for cache
    /// budgeting.
    pub fn cached_bytes(&self) -> usize {
        match &self.inner {
            ReaderKind::Plain(r) => r.extents.len() * std::mem::size_of::<FileExtent>(),
            ReaderKind::Inline(d) => d.len(),
            ReaderKind::Chunked(c) => {
                DECMPFS_CHUNK_SIZE as usize
                    + c.chunks.len() * std::mem::size_of::<(u64, u64)>()
                    + c.rsrc.extents.len() * std::mem::size_of::<FileExtent>()
            }
        }
    }

    /// `true` if the file is transparently compressed.
    pub fn is_compressed(&self) -> bool {
        !matches!(self.inner, ReaderKind::Plain(_))
    }

    /// File extents (empty for compressed files).
    pub fn extents(&self) -> &[FileExtent] {
        match &self.inner {
            ReaderKind::Plain(r) => &r.extents,
            _ => &[],
        }
    }

    /// Reads up to `buf.len()` bytes at `offset`; returns the number of bytes read
    /// (0 at end of file). Sparse holes read as zeros.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match &self.inner {
            ReaderKind::Plain(r) => r.read_at(offset, buf),
            ReaderKind::Inline(d) => {
                let Ok(start) = usize::try_from(offset) else {
                    return Ok(0);
                };
                let Some(src) = d.get(start..) else {
                    return Ok(0);
                };
                let n = src.len().min(buf.len());
                if let (Some(dst), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                    dst.copy_from_slice(s);
                }
                Ok(n)
            }
            ReaderKind::Chunked(c) => c.read_at(offset, buf),
        }
    }

    /// Reads the whole file, failing if it is larger than `max_len` bytes.
    pub fn read_to_end(&self, max_len: u64) -> Result<Vec<u8>> {
        let size = self.size();
        if size > max_len {
            return Err(Error::LimitExceeded(format!(
                "file of {size} bytes exceeds read limit {max_len}"
            )));
        }
        let mut out = vec![0u8; size as usize];
        let mut pos = 0usize;
        while pos < out.len() {
            let n = self.read_at(pos as u64, out.get_mut(pos..).unwrap_or_default())?;
            if n == 0 {
                return Err(Error::corrupt("file shorter than its recorded size"));
            }
            pos += n;
        }
        Ok(out)
    }
}
