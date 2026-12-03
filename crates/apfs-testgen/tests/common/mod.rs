#![allow(dead_code)]

use std::sync::Arc;

use apfs_testgen::Fixture;
use fs_apfs::{ApfsContainer, ApfsVolume, BlockDevice, OpenOptions};

pub fn open(dev: impl BlockDevice + 'static) -> ApfsContainer {
    ApfsContainer::open_with(Arc::new(dev), OpenOptions::default()).expect("container opens")
}

pub fn volume(c: &ApfsContainer, f: &Fixture) -> ApfsVolume {
    let v = c.volume(0).expect("volume opens");
    assert_eq!(v.name(), f.volume_name);
    v
}

/// Checks every expected directory, file, symlink, hard link and xattr.
pub fn verify_live_contents(v: &ApfsVolume, f: &Fixture) {
    for d in &f.dirs {
        let i = v
            .resolve_path(d)
            .unwrap()
            .unwrap_or_else(|| panic!("dir {d} missing"));
        assert!(i.is_dir(), "{d} is a directory");
    }
    for (p, data) in &f.files {
        let i = v
            .resolve_path(p)
            .unwrap()
            .unwrap_or_else(|| panic!("file {p} missing"));
        assert!(i.is_regular(), "{p} is a file");
        let r = v.open_inode(&i).unwrap();
        assert_eq!(r.size(), data.len() as u64, "size of {p}");
        assert_eq!(i.logical_size(), data.len() as u64, "logical size of {p}");
        let got = r.read_to_end(1 << 30).unwrap();
        assert!(got == *data, "contents of {p} differ");
        // Unaligned random-access reads agree with the whole-file read.
        if data.len() > 10_000 {
            let mut buf = vec![0u8; 5000];
            let n = r.read_at(4321, &mut buf).unwrap();
            assert_eq!(n, 5000);
            assert_eq!(&buf[..], &data[4321..9321]);
        }
    }
    for (p, target) in &f.symlinks {
        let i = v.resolve_path(p).unwrap().unwrap();
        assert!(i.is_symlink());
        assert_eq!(v.read_link(i.id).unwrap().as_deref(), Some(target.as_str()));
    }
    for (a, b) in &f.hardlinks {
        let ia = v.resolve_path(a).unwrap().unwrap();
        let ib = v.resolve_path(b).unwrap().unwrap();
        assert_eq!(ia.id, ib.id);
        assert_eq!(ia.nchildren_or_nlink, 2);
        let names: Vec<_> = v
            .records(ia.id, Some(fs_apfs::types::j_type::SIBLING_LINK))
            .unwrap()
            .into_iter()
            .filter_map(|r| match r {
                fs_apfs::types::FsRecord::SiblingLink(_, val) => Some(val.name),
                _ => None,
            })
            .collect();
        assert_eq!(names.len(), 2);
    }
    for ((p, name), value) in &f.xattrs {
        let i = v.resolve_path(p).unwrap().unwrap();
        assert_eq!(
            v.read_xattr(i.id, name, 1 << 20).unwrap().as_deref(),
            Some(&value[..])
        );
    }
}
