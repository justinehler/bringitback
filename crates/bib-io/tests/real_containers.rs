//! Checks the Apple sparse and AFF4 readers against images written by the real tools.
//! Skipped (with a note) unless the fixture directories are given:
//!
//! * `BIB_APPLE_SPARSE_DIR`: images made by `hdiutil` on macOS:
//!   - `disk.img`: a raw 24 MiB + 1536-byte disk of random bytes with zeroed ranges;
//!   - `img.sparseimage` (`hdiutil convert -format UDSP disk.img`);
//!   - `bundle.sparsebundle` and `smallb.sparsebundle` (`-format UDSB`, the latter with
//!     `-imagekey sparse-band-size=2048`);
//!   - `holes.sparsebundle`: a blank 64 MiB bundle with 1 MiB bands where bands 0, 3, 26,
//!     40 and 63 hold `BAND%05d` at `band * 1 MiB + 4096 * (band % 7)`;
//!   - `mid.sparseimage`: a blank 4 GiB image where bands 0..2100 (written out of order)
//!     hold `BAND%05d` at `band * 1 MiB + 512 * (band % 7)`, forcing two overflow index
//!     blocks.
//! * `BIB_AFF4_REFERENCE_DIR`: a checkout of <https://github.com/aff4/ReferenceImages>
//!   (Evimetry-written Standard v1.0 and pre-standard containers).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::PathBuf;

use bib_io::images::{Aff4BlockDevice, SparseImageBlockDevice};
use bib_io::{open_image, BlockDevice, ImageFormat};

fn dir(var: &str) -> Option<PathBuf> {
    let d = std::env::var_os(var).map(PathBuf::from);
    if d.is_none() {
        eprintln!("{var} not set; skipping real-image test");
    }
    d
}

fn read_all(dev: &dyn BlockDevice) -> Vec<u8> {
    let mut v = vec![0u8; dev.len() as usize];
    dev.read_exact_at(0, &mut v).unwrap();
    v
}

fn marker(dev: &dyn BlockDevice, at: u64, band: u64) {
    let mut b = [0u8; 9];
    dev.read_exact_at(at, &mut b).unwrap();
    assert_eq!(
        b,
        *format!("BAND{band:05}").as_bytes(),
        "marker of band {band}"
    );
}

#[test]
fn reads_hdiutil_sparse_images_and_bundles() {
    let Some(d) = dir("BIB_APPLE_SPARSE_DIR") else {
        return;
    };
    let disk = std::fs::read(d.join("disk.img")).unwrap();
    for (name, fmt) in [
        ("img.sparseimage", ImageFormat::SparseImage),
        ("bundle.sparsebundle", ImageFormat::SparseBundle),
        ("smallb.sparsebundle", ImageFormat::SparseBundle),
    ] {
        let (dev, got) = open_image(&d.join(name)).unwrap();
        assert_eq!(got, fmt, "{name}");
        assert!(read_all(dev.as_ref()) == disk, "{name}: content differs");
    }

    let (dev, fmt) = open_image(&d.join("holes.sparsebundle")).unwrap();
    assert_eq!(fmt, ImageFormat::SparseBundle);
    assert_eq!(dev.len(), 64 << 20);
    for band in [0u64, 3, 26, 40, 63] {
        marker(dev.as_ref(), (band << 20) + 4096 * (band % 7), band);
    }
    let mut hole = vec![1u8; 1 << 20];
    dev.read_exact_at(1 << 20, &mut hole).unwrap();
    assert!(hole.iter().all(|&b| b == 0));

    let mid = SparseImageBlockDevice::open(d.join("mid.sparseimage")).unwrap();
    assert_eq!(mid.len(), 4 << 30);
    assert_eq!(mid.info().index_blocks, 3);
    assert_eq!(mid.info().allocated_bands, 2100);
    assert!(!mid.info().truncated);
    for band in 0..2100u64 {
        marker(&mid, (band << 20) + 512 * (band % 7), band);
    }
    let mut hole = vec![1u8; 1 << 20];
    mid.read_exact_at(3000 << 20, &mut hole).unwrap();
    assert!(hole.iter().all(|&b| b == 0));
}

/// SHA-1, for comparing whole images against independently computed digests.
fn sha1(data: &[u8]) -> String {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let whole = data.len() / 64 * 64;
    let mut tail = data[whole..].to_vec();
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in data[..whole].chunks(64).chain(tail.chunks(64)) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[test]
fn sha1_vector() {
    assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
}

#[test]
fn reads_aff4_reference_images() {
    let Some(d) = dir("BIB_AFF4_REFERENCE_DIR") else {
        return;
    };
    // Whole-image digests from an independent model of the containers whose decoded
    // image streams reproduce each container's own `aff4:hash` values. The maps mix
    // Snappy image streams with aff4:Zero, SymbolicStreamFF/61 (pre-standard `#FF`,
    // `SymbolicStream#61`), UnreadableData and UnknownData regions.
    for (file, pre_standard, digest) in [
        (
            "AFF4Std/Base-Linear.aff4",
            false,
            "7d3d27f667f95f7ec5b9d32121622c0f4b60b48d",
        ),
        (
            "AFF4Std/Base-Linear-ReadError.aff4",
            false,
            "e04f6c32b2041fec7d8a8170ab11b927e9f382b9",
        ),
        (
            "AFF4Std/Base-Allocated.aff4",
            false,
            "8135d83891f8d754eb9cf56724b1c32d07d77adb",
        ),
        (
            "AFF4PreStd/Base-Linear.af4",
            true,
            "5d5f183ae7355b8dc8938b67aab77c0215c29ab4",
        ),
    ] {
        let path = d.join(file);
        let (dev, fmt) = open_image(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(fmt, ImageFormat::Aff4, "{file}");
        assert_eq!(dev.len(), 268_435_456, "{file}");
        assert_eq!(sha1(&read_all(dev.as_ref())), digest, "{file}");
        let aff4 = Aff4BlockDevice::open(&path).unwrap();
        assert!(aff4.info().mapped, "{file}");
        assert_eq!(aff4.info().pre_standard, pre_standard, "{file}");
        assert_eq!(aff4.info().streams.len(), 1, "{file}");
        assert_eq!(aff4.info().streams[0].chunk_size, 32768, "{file}");
    }
}
