//! Writes every synthetic fixture to a directory for manual inspection:
//! `cargo run -p apfs-testgen --example write-fixtures -- OUT_DIR`.

use apfs_testgen::fixtures;

fn main() -> std::io::Result<()> {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "test-fixtures".into());
    std::fs::create_dir_all(&out)?;
    let all = [
        ("standard", fixtures::standard()),
        ("standard-raw-container", fixtures::standard_raw_container()),
        ("multi-checkpoint", fixtures::multi_checkpoint()),
        ("orphaned-leaves", fixtures::orphaned_leaves()),
        ("quick-formatted", fixtures::quick_formatted()),
        (
            "corrupted-container-omap",
            fixtures::corrupted_container_omap(),
        ),
        ("corrupted-volume-omap", fixtures::corrupted_volume_omap()),
        ("bad-sectors", fixtures::bad_sectors()),
    ];
    for (name, f) in all {
        let path = format!("{out}/{name}.img");
        f.write_to(&path)?;
        println!(
            "{path}: {} bytes, container at {}",
            f.image.len(),
            f.container_offset
        );
    }
    Ok(())
}
