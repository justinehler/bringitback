//! Object map (omap) resolution: virtual object id + transaction id -> physical address.

use std::cmp::Ordering;
use std::sync::Arc;

use crate::btree::{read_object_block, BTree, NodeErrors, NodeSource, Walk};
use crate::error::{Error, Result};
use crate::io::BlockDevice;
use crate::types::{obj_type, OmapKey, OmapPhys, OmapVal, OMAP_VAL_DELETED, OMAP_VAL_ENCRYPTED};

/// One `(oid, xid) -> paddr` object map entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapMapping {
    /// Virtual object id.
    pub oid: u64,
    /// Transaction id at which this version was written.
    pub xid: u64,
    /// Value flags (`OMAP_VAL_*`).
    pub flags: u32,
    /// Object size in bytes.
    pub size: u32,
    /// Physical address.
    pub paddr: u64,
}

impl OmapMapping {
    fn from_kv(k: &[u8], v: &[u8]) -> Result<Self> {
        let key = OmapKey::parse(k)?;
        let val = OmapVal::parse(v)?;
        Ok(Self {
            oid: key.oid,
            xid: key.xid,
            flags: val.flags,
            size: val.size,
            paddr: val.paddr,
        })
    }

    /// `true` if this mapping records a deletion.
    pub fn is_deleted(&self) -> bool {
        self.flags & OMAP_VAL_DELETED != 0
    }

    /// `true` if the mapped object is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.flags & OMAP_VAL_ENCRYPTED != 0
    }
}

fn cmp_omap_key(key: &[u8], oid: u64, xid: u64) -> Ordering {
    match OmapKey::parse(key) {
        Ok(k) => (k.oid, k.xid).cmp(&(oid, xid)),
        // Unparseable keys sort first so they are skipped rather than misrouting the search.
        Err(_) => Ordering::Less,
    }
}

/// A container or volume object map.
#[derive(Debug, Clone)]
pub struct Omap {
    phys: OmapPhys,
    paddr: u64,
    tree: BTree,
}

impl Omap {
    /// Opens the object map whose `omap_phys_t` lives at physical address `paddr`.
    pub fn open(
        dev: Arc<dyn BlockDevice>,
        block_size: u32,
        paddr: u64,
        verify: bool,
    ) -> Result<Self> {
        let block = read_object_block(dev.as_ref(), block_size, paddr, verify, "omap_phys_t")?;
        let phys = OmapPhys::parse(&block)?;
        if phys.o.object_type() != obj_type::OMAP {
            return Err(Error::UnexpectedType {
                context: "omap_phys_t",
                expected: obj_type::OMAP,
                found: phys.o.type_and_flags,
            });
        }
        let tree = BTree::open(dev, block_size, NodeSource::Physical, phys.tree_oid, verify)?;
        if tree.root().phys.is_fixed_kv()
            && (tree.info().key_size as usize != OmapKey::SIZE
                || tree.info().val_size as usize != OmapVal::SIZE)
        {
            return Err(Error::corrupt(format!(
                "object map tree has key/value sizes {}/{}",
                tree.info().key_size,
                tree.info().val_size
            )));
        }
        Ok(Self { phys, paddr, tree })
    }

    /// The `omap_phys_t` header.
    pub fn phys(&self) -> &OmapPhys {
        &self.phys
    }

    /// Physical address of the `omap_phys_t`.
    pub fn paddr(&self) -> u64 {
        self.paddr
    }

    /// The mapping B-tree.
    pub fn tree(&self) -> &BTree {
        &self.tree
    }

    /// Finds the newest mapping of `oid` whose xid is `<= max_xid`.
    pub fn lookup(&self, oid: u64, max_xid: u64) -> Result<Option<OmapMapping>> {
        let hit = self.tree.lookup_le(|k| cmp_omap_key(k, oid, max_xid))?;
        match hit {
            Some((k, v)) => {
                let m = OmapMapping::from_kv(&k, &v)?;
                Ok((m.oid == oid && m.xid <= max_xid).then_some(m))
            }
            None => Ok(None),
        }
    }

    /// Lists every recorded version of `oid`, oldest first.
    pub fn versions(&self, oid: u64) -> Result<Vec<OmapMapping>> {
        let mut out = Vec::new();
        self.tree.scan(
            |k| match OmapKey::parse(k) {
                Ok(key) => key.oid.cmp(&oid),
                Err(_) => Ordering::Less,
            },
            |k, v| {
                out.push(OmapMapping::from_kv(k, v)?);
                Ok(Walk::Continue)
            },
        )?;
        Ok(out)
    }

    /// Lists every `(oid, xid) -> paddr` entry in the map, including historical versions.
    pub fn entries(&self) -> Result<Vec<OmapMapping>> {
        let mut out = Vec::new();
        self.tree.for_each(|k, v| {
            out.push(OmapMapping::from_kv(k, v)?);
            Ok(Walk::Continue)
        })?;
        Ok(out)
    }

    /// Like [`entries`](Self::entries) but skips damaged subtrees, returning what could be
    /// read together with the errors encountered.
    pub fn entries_tolerant(&self) -> Result<(Vec<OmapMapping>, NodeErrors)> {
        let mut out = Vec::new();
        let errors = self.tree.for_each_tolerant(|k, v| {
            if let Ok(m) = OmapMapping::from_kv(k, v) {
                out.push(m);
            }
            Ok(Walk::Continue)
        })?;
        Ok((out, errors))
    }
}
