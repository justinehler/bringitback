//! Contract checks every driver's test-suite should run.
//!
//! ```ignore
//! let problems = bib_fs::conformance::check_entries(&entries);
//! assert!(problems.is_empty(), "{problems:#?}");
//! bib_fs::conformance::probe_garbage(&MyDriver);
//! ```

use std::collections::{HashMap, HashSet};

use bib_io::MemoryBlockDevice;

use crate::driver::FilesystemDriver;
use crate::types::{EntryKind, FsEntry};

/// Checks the [`FsEntry`] conventions over all entries emitted by one scan and returns a
/// description of every violation (empty when conforming):
/// unique ids, parents that exist and are directories, absolute paths ending in the
/// name, child paths under their parent's path, sorted non-overlapping extents within
/// `size`, and a JSON object (or null) in `fs_meta`.
pub fn check_entries(entries: &[FsEntry]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut by_id: HashMap<u64, &FsEntry> = HashMap::new();
    for e in entries {
        if by_id.insert(e.id, e).is_some() {
            problems.push(format!("duplicate id {} ({})", e.id, e.path));
        }
    }
    let mut seen_paths = HashSet::new();
    for e in entries {
        if !e.path.starts_with('/') {
            problems.push(format!("id {}: path {:?} is not absolute", e.id, e.path));
        }
        if !e.path.ends_with(e.name.as_str()) {
            problems.push(format!(
                "id {}: path {:?} does not end with name {:?}",
                e.id, e.path, e.name
            ));
        }
        if !e.deleted && !seen_paths.insert(e.path.as_str()) {
            problems.push(format!("live path {:?} appears twice", e.path));
        }
        if let Some(pid) = e.parent_id {
            match by_id.get(&pid) {
                None => problems.push(format!("id {}: parent {pid} was not emitted", e.id)),
                Some(p) => {
                    if p.kind != EntryKind::Directory {
                        problems.push(format!("id {}: parent {pid} is not a directory", e.id));
                    }
                    if !e
                        .path
                        .starts_with(&format!("{}/", p.path.trim_end_matches('/')))
                    {
                        problems.push(format!(
                            "id {}: path {:?} is not under parent path {:?}",
                            e.id, e.path, p.path
                        ));
                    }
                }
            }
        }
        let mut prev_end = 0u64;
        for x in &e.extents {
            if x.logical_offset < prev_end {
                problems.push(format!("id {}: extents unsorted or overlapping", e.id));
                break;
            }
            prev_end = x.logical_end();
        }
        if e.kind == EntryKind::File {
            if let Some(last) = e.extents.last() {
                // Allow the final allocation unit to extend past the logical size.
                if last.logical_offset >= e.size.max(1) {
                    problems.push(format!(
                        "id {}: extent at {} starts beyond size {}",
                        e.id, last.logical_offset, e.size
                    ));
                }
            }
        }
        if !(e.fs_meta.is_object() || e.fs_meta.is_null()) {
            problems.push(format!("id {}: fs_meta is not an object", e.id));
        }
    }
    problems
}

/// Probes `driver` against zeroed, patterned and pseudo-random devices of several sizes
/// (including ones smaller than a sector). The driver passes if this returns (it must
/// not panic); the results are returned for further assertions.
pub fn probe_garbage(driver: &dyn FilesystemDriver) -> Vec<bool> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::new();
    for &size in &[0usize, 1, 511, 512, 4096, 65_536, 1 << 20] {
        for pattern in 0..3 {
            let data: Vec<u8> = (0..size)
                .map(|i| match pattern {
                    0 => 0,
                    1 => (i % 251) as u8,
                    _ => {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    }
                })
                .collect();
            out.push(driver.probe(&MemoryBlockDevice::new(data)).is_some());
        }
    }
    out
}
