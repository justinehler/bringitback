//! Records of one filesystem tree (the top-level tree or a subvolume / snapshot),
//! collected from a live walk, an old generation or orphaned leaves.
//!
//! Inserts are *versioned* by the generation of the leaf they came from, so records
//! merged from many stale leaves keep the newest version of every key.

use std::collections::{BTreeMap, HashMap};

use crate::structs::{
    key_type, parse_dir_items, parse_inode_extrefs, parse_inode_refs, ExtentBody, FileExtent,
    InodeItem, Key, NameRef, RootItem,
};

/// Inode number of a subvolume's root directory.
pub const ROOT_DIR_INO: u64 = 256;
/// Most extents kept per inode.
const MAX_EXTENTS_PER_INODE: usize = 1 << 20;

/// A record and the generation of the leaf it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned<T> {
    /// Leaf generation.
    pub gen: u64,
    /// The record.
    pub val: T,
}

fn put<K: std::hash::Hash + Eq, T>(map: &mut HashMap<K, Versioned<T>>, k: K, gen: u64, val: T) {
    match map.get(&k) {
        Some(old) if old.gen >= gen => {}
        _ => {
            map.insert(k, Versioned { gen, val });
        }
    }
}

/// A directory entry that links a subvolume into this tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubvolLink {
    /// Directory containing the link.
    pub dir: u64,
    /// Link name.
    pub name: Vec<u8>,
    /// Subvolume tree id.
    pub subvol: u64,
}

/// Inodes, names and extents of one filesystem tree.
#[derive(Debug, Clone, Default)]
pub struct TreeData {
    /// Inode items by inode number.
    pub inodes: HashMap<u64, Versioned<InodeItem>>,
    /// First `INODE_REF` / `INODE_EXTREF` name of each inode.
    pub refs: HashMap<u64, Versioned<NameRef>>,
    /// Names from `DIR_INDEX` / `DIR_ITEM` entries, by child inode.
    pub dir_names: HashMap<u64, Versioned<NameRef>>,
    /// Subvolumes linked into directories of this tree.
    pub subvol_links: Vec<SubvolLink>,
    /// File extents by inode, then file offset.
    pub extents: HashMap<u64, BTreeMap<u64, Versioned<FileExtent>>>,
    /// Damaged nodes or records skipped.
    pub damaged: u64,
    /// The first few problems.
    pub errors: Vec<String>,
    /// The walk stopped at the node limit: the tree is listed partially.
    pub capped: bool,
    /// Root item of the tree, when read through the root tree.
    pub root: Option<RootItem>,
}

impl TreeData {
    /// Adds one leaf item read from a leaf of generation `gen`.
    pub fn add(&mut self, gen: u64, key: &Key, data: &[u8]) {
        match key.ty {
            key_type::INODE_ITEM => match InodeItem::parse(data, 0) {
                Some(i) => put(&mut self.inodes, key.objectid, gen, i),
                None => self.damaged += 1,
            },
            key_type::INODE_REF => {
                if let Some(r) = parse_inode_refs(data, key.offset).into_iter().next() {
                    put(&mut self.refs, key.objectid, gen, r);
                }
            }
            key_type::INODE_EXTREF => {
                if !self.refs.contains_key(&key.objectid) {
                    if let Some(r) = parse_inode_extrefs(data).into_iter().next() {
                        put(&mut self.refs, key.objectid, gen, r);
                    }
                }
            }
            key_type::DIR_INDEX | key_type::DIR_ITEM => {
                for d in parse_dir_items(data) {
                    match d.location.ty {
                        key_type::INODE_ITEM => {
                            let index = if key.ty == key_type::DIR_INDEX {
                                key.offset
                            } else {
                                0
                            };
                            let r = NameRef {
                                parent: key.objectid,
                                index,
                                name: d.name,
                            };
                            put(&mut self.dir_names, d.location.objectid, gen, r);
                        }
                        key_type::ROOT_ITEM
                            if key.ty == key_type::DIR_INDEX
                                && self.subvol_links.len() < 1 << 16 =>
                        {
                            self.subvol_links.push(SubvolLink {
                                dir: key.objectid,
                                name: d.name,
                                subvol: d.location.objectid,
                            });
                        }
                        _ => {}
                    }
                }
            }
            key_type::EXTENT_DATA => match FileExtent::parse(data, key.offset) {
                Some(e) => {
                    let list = self.extents.entry(key.objectid).or_default();
                    if list.len() < MAX_EXTENTS_PER_INODE {
                        match list.get(&key.offset) {
                            Some(old) if old.gen >= gen => {}
                            _ => {
                                list.insert(key.offset, Versioned { gen, val: e });
                            }
                        }
                    }
                }
                None => self.damaged += 1,
            },
            _ => {}
        }
    }

    /// The inode item of `ino`.
    pub fn inode(&self, ino: u64) -> Option<&InodeItem> {
        self.inodes.get(&ino).map(|v| &v.val)
    }

    /// The best known name of `ino`: its inode ref, else a directory entry.
    pub fn name(&self, ino: u64) -> Option<&NameRef> {
        self.refs
            .get(&ino)
            .or_else(|| self.dir_names.get(&ino))
            .map(|v| &v.val)
    }

    /// The extents of `ino` sorted by file offset.
    pub fn file_extents(&self, ino: u64) -> Vec<FileExtent> {
        self.extents
            .get(&ino)
            .map(|m| m.values().map(|v| v.val.clone()).collect())
            .unwrap_or_default()
    }

    /// Every inode number that has any record (inode item, name or extents).
    pub fn known_inodes(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .inodes
            .keys()
            .chain(self.refs.keys())
            .chain(self.dir_names.keys())
            .chain(self.extents.keys())
            .copied()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Number of inodes.
    pub fn len(&self) -> usize {
        self.inodes.len()
    }

    /// `true` when no inode is known.
    pub fn is_empty(&self) -> bool {
        self.inodes.is_empty()
    }
}

/// Sorts extents and removes overlaps (the earlier extent wins; an overlapping
/// uncompressed extent is trimmed instead of dropped). Extents starting at or after
/// `size` are dropped when `size` is known.
pub fn normalize_extents(mut list: Vec<FileExtent>, size: Option<u64>) -> Vec<FileExtent> {
    list.sort_by_key(|e| e.file_offset);
    let mut out: Vec<FileExtent> = Vec::with_capacity(list.len());
    let mut prev_end = 0u64;
    for mut e in list {
        if e.is_empty() {
            continue;
        }
        if let Some(sz) = size {
            if e.file_offset >= sz {
                continue;
            }
        }
        if e.file_offset < prev_end {
            if e.end() <= prev_end {
                continue;
            }
            let cut = prev_end - e.file_offset;
            match &mut e.body {
                ExtentBody::Regular {
                    disk_bytenr,
                    offset,
                    num_bytes,
                    ..
                } if e.compression == crate::structs::Compression::None || *disk_bytenr == 0 => {
                    *offset = offset.saturating_add(cut);
                    *num_bytes -= cut;
                }
                ExtentBody::Prealloc { num_bytes, .. } => *num_bytes -= cut,
                _ => continue,
            }
            e.file_offset = prev_end;
        }
        prev_end = e.end();
        out.push(e);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::structs::Compression;

    fn reg(off: u64, len: u64) -> FileExtent {
        FileExtent {
            file_offset: off,
            generation: 1,
            ram_bytes: len,
            compression: Compression::None,
            encryption: 0,
            body: ExtentBody::Regular {
                disk_bytenr: 1 << 20,
                disk_num_bytes: len,
                offset: 0,
                num_bytes: len,
            },
        }
    }

    #[test]
    fn versioned_inserts_keep_newest() {
        let mut t = TreeData::default();
        let mut item = vec![0u8; 160];
        item[16] = 10; // size
        t.add(5, &Key::new(300, key_type::INODE_ITEM, 0), &item);
        item[16] = 20;
        t.add(3, &Key::new(300, key_type::INODE_ITEM, 0), &item);
        assert_eq!(t.inode(300).unwrap().size, 10);
        item[16] = 30;
        t.add(7, &Key::new(300, key_type::INODE_ITEM, 0), &item);
        assert_eq!(t.inode(300).unwrap().size, 30);
        t.add(7, &Key::new(301, key_type::INODE_ITEM, 0), &item[..20]);
        assert_eq!(t.damaged, 1);
    }

    #[test]
    fn overlaps_are_trimmed() {
        let v = normalize_extents(
            vec![reg(4096, 8192), reg(0, 8192), reg(100_000, 10)],
            Some(20_000),
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].file_offset, 8192);
        assert_eq!(v[1].len(), 4096);
    }
}
