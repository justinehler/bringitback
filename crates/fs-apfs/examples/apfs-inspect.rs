//! Minimal read-only inspector: `cargo run -p fs-apfs --example apfs-inspect -- IMAGE [PATH]`.
//!
//! Prints the container checkpoints and volumes (with their snapshots), then lists the
//! directory tree (or the given path) of every readable volume. Encrypted volumes are
//! unlocked with the password in `$BIB_APFS_PASSWORD`, if set.

use fs_apfs::{ApfsContainer, ApfsVolume, FileBlockDevice, Walk};

fn walk(vol: &ApfsVolume, dir: u64, prefix: &str, depth: usize) -> fs_apfs::Result<()> {
    if depth > 64 {
        return Ok(());
    }
    let mut entries = vol.read_dir(dir)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for e in entries {
        let path = format!("{prefix}/{}", e.name);
        match vol.inode(e.file_id)? {
            Some(i) if i.is_dir() => {
                println!("{path}/");
                walk(vol, e.file_id, &path, depth + 1)?;
            }
            Some(i) => {
                let comp = if i.is_compressed() {
                    " (compressed)"
                } else {
                    ""
                };
                println!("{path}  [{} bytes]{comp}", i.logical_size());
            }
            None => println!("{path}  [missing inode {}]", e.file_id),
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let image = args.next().ok_or("usage: apfs-inspect IMAGE [PATH]")?;
    let path = args.next();
    let container = ApfsContainer::open(FileBlockDevice::open(&image)?)?;
    println!(
        "container at offset {} ({:?}), block size {}, {} blocks, mounted xid {}",
        container.offset(),
        container.location(),
        container.block_size(),
        container.block_count(),
        container.xid()
    );
    for cp in container.checkpoints() {
        println!(
            "  checkpoint xid {} slot {:?} maps_valid {} ({} ephemeral objects)",
            cp.xid,
            cp.desc_slot,
            cp.maps_valid,
            cp.mappings.len()
        );
    }
    for vol in container.volumes() {
        let vol = match vol {
            Ok(v) => v,
            Err(e) => {
                println!("volume error: {e}");
                continue;
            }
        };
        let vol = match std::env::var("BIB_APFS_PASSWORD") {
            Ok(pw) if vol.is_encrypted() => {
                match container.unlock_volume(&vol.uuid(), &pw, false) {
                    Ok(()) => println!("unlocked volume {:?}", vol.name()),
                    Err(e) => println!("cannot unlock volume {:?}: {e}", vol.name()),
                }
                vol.reopen()
            }
            _ => vol,
        };
        let sb = vol.superblock();
        println!(
            "volume {:?} role {:#x} files {} dirs {} encrypted {} case-insensitive {}",
            vol.name(),
            vol.role(),
            sb.num_files,
            sb.num_directories,
            vol.is_encrypted(),
            vol.is_case_insensitive()
        );
        for snap in vol.snapshot_list().unwrap_or_default() {
            println!("  snapshot {:?} at xid {}", snap.name, snap.xid);
        }
        if let Err(e) = vol.fs_tree() {
            println!("  tree unavailable: {e}");
        }
        if let Some(p) = &path {
            match vol.resolve_path(p)? {
                Some(i) => println!("{p}: {i:#?}"),
                None => println!("{p}: not found"),
            }
            continue;
        }
        let mut count = 0usize;
        if vol.fs_tree().is_ok() {
            vol.for_each_record(|_| {
                count += 1;
                Ok(Walk::Continue)
            })?;
            println!("  {count} file-system records");
            walk(&vol, 2, "", 0)?;
        }
    }
    Ok(())
}
