//! Interoperability with images written by QEMU's `qemu-img`.
//!
//! Converts a raw test disk into every format `qemu-img` can write (VHD fixed/dynamic,
//! VHDX fixed/dynamic, QCOW2 v2/v3 with and without compression, VMDK monolithicSparse,
//! streamOptimized, monolithicFlat and twoGbMaxExtentSparse; VDI dynamic and static) and
//! checks that `open_image` detects each one and reads back exactly the original bytes.
//!
//! Uses `$QEMU_IMG` or `qemu-img` from `PATH`; skipped (with a note) when neither exists.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use bib_io::{open_image, BlockDevice, ImageFormat};

fn qemu_img() -> Option<PathBuf> {
    let candidate = std::env::var_os("QEMU_IMG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("qemu-img"));
    Command::new(&candidate)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| candidate)
}

fn disk(len: usize) -> Vec<u8> {
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut v: Vec<u8> = (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if (i / 5000) % 4 == 0 {
                x as u8
            } else {
                (i % 253) as u8
            }
        })
        .collect();
    // Sparse holes of several sizes, including whole clusters/blocks/grains.
    v[1 << 20..3 << 20].fill(0);
    v[(5 << 20) + 123..(5 << 20) + 70_000].fill(0);
    v
}

fn convert(qemu: &Path, raw: &Path, out: &Path, fmt: &str, opts: &[&str]) {
    let status = Command::new(qemu)
        .args(["convert", "-q", "-f", "raw", "-O", fmt])
        .args(opts)
        .arg(raw)
        .arg(out)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "qemu-img convert to {fmt} {opts:?} failed"
    );
}

fn check(dev: &dyn BlockDevice, expect: &[u8], what: &str) {
    // qemu-img may round VHD sizes up to a CHS geometry; the extra tail must be zero.
    assert!(dev.len() >= expect.len() as u64, "{what}: too short");
    let mut all = vec![0u8; dev.len() as usize];
    dev.read_exact_at(0, &mut all).unwrap();
    assert!(all[..expect.len()] == *expect, "{what}: payload differs");
    assert!(
        all[expect.len()..].iter().all(|&b| b == 0),
        "{what}: tail not zero"
    );
    // Unaligned reads straddling cluster / grain / block boundaries.
    for &(off, n) in &[
        (65_535usize, 3usize),
        (1 << 20, 4097),
        ((2 << 20) - 7, 20),
        (4_194_301, 9000),
    ] {
        let mut b = vec![0u8; n];
        dev.read_exact_at(off as u64, &mut b).unwrap();
        assert!(b == all[off..off + n], "{what}: read at {off}+{n}");
    }
}

#[test]
fn reads_images_written_by_qemu_img() {
    let Some(qemu) = qemu_img() else {
        eprintln!("qemu-img not found (set QEMU_IMG); skipping interoperability test");
        return;
    };
    let dir = std::env::temp_dir().join(format!("bib-io-qemu-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = disk(8 << 20);
    let raw = dir.join("disk.raw");
    std::fs::write(&raw, &data).unwrap();

    let cases: &[(&str, &str, &[&str], ImageFormat)] = &[
        (
            "dyn.vhd",
            "vpc",
            &["-o", "subformat=dynamic"],
            ImageFormat::Vhd,
        ),
        (
            "fixed.vhd",
            "vpc",
            &["-o", "subformat=fixed"],
            ImageFormat::Vhd,
        ),
        (
            "dyn.vhdx",
            "vhdx",
            &["-o", "subformat=dynamic"],
            ImageFormat::Vhdx,
        ),
        (
            "fixed.vhdx",
            "vhdx",
            &["-o", "subformat=fixed"],
            ImageFormat::Vhdx,
        ),
        (
            "small-blocks.vhdx",
            "vhdx",
            &["-o", "block_size=1M,log_size=1M"],
            ImageFormat::Vhdx,
        ),
        (
            "v2.qcow2",
            "qcow2",
            &["-o", "compat=0.10"],
            ImageFormat::Qcow2,
        ),
        (
            "v3.qcow2",
            "qcow2",
            &["-o", "compat=1.1,cluster_size=4096"],
            ImageFormat::Qcow2,
        ),
        (
            "v3c.qcow2",
            "qcow2",
            &["-c", "-o", "compat=1.1"],
            ImageFormat::Qcow2,
        ),
        (
            "v2c.qcow2",
            "qcow2",
            &["-c", "-o", "compat=0.10,cluster_size=2M"],
            ImageFormat::Qcow2,
        ),
        (
            "sparse.vmdk",
            "vmdk",
            &["-o", "subformat=monolithicSparse"],
            ImageFormat::Vmdk,
        ),
        (
            "stream.vmdk",
            "vmdk",
            &["-o", "subformat=streamOptimized"],
            ImageFormat::Vmdk,
        ),
        (
            "flat.vmdk",
            "vmdk",
            &["-o", "subformat=monolithicFlat"],
            ImageFormat::Vmdk,
        ),
        (
            "split.vmdk",
            "vmdk",
            &["-o", "subformat=twoGbMaxExtentSparse"],
            ImageFormat::Vmdk,
        ),
        ("dyn.vdi", "vdi", &[], ImageFormat::Vdi),
        ("static.vdi", "vdi", &["-o", "static=on"], ImageFormat::Vdi),
    ];
    for (name, fmt, opts, expect_format) in cases {
        let out = dir.join(name);
        convert(&qemu, &raw, &out, fmt, opts);
        let (dev, format) = open_image(&out).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(format, *expect_format, "{name}");
        check(dev.as_ref(), &data, name);
        eprintln!(
            "ok: {name} ({} bytes on disk)",
            std::fs::metadata(&out).unwrap().len()
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
