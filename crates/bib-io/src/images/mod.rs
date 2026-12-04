//! Read-only virtual, backup and forensic disk image formats.
//!
//! Every reader implements [`BlockDevice`] over the *virtual* disk, never writes to the
//! image, bounds-checks every on-disk structure and fails with a clean
//! [`std::io::Error`] (`InvalidData` for damage, `Unsupported` for valid images using a
//! feature we do not read, such as encryption or a parent/backing image) instead of
//! panicking.
//!
//! | format                    | reader                    |
//! |---------------------------|---------------------------|
//! | raw `.img` / `.dd` / ...  | [`FileBlockDevice`]       |
//! | split raw `.001`, `.partNN` | [`SplitRawBlockDevice`] |
//! | VHD (fixed, dynamic)      | [`VhdBlockDevice`]        |
//! | VHDX (fixed, dynamic)     | [`VhdxBlockDevice`]       |
//! | QCOW2 v2/v3 (+ deflate/zstd) | [`Qcow2BlockDevice`]   |
//! | VMDK (sparse, streamOptimized, flat descriptors) | [`VmdkBlockDevice`] |
//! | UDIF `.dmg` (raw, zero, ADC, zlib, bzip2, LZFSE) | [`DmgBlockDevice`] |
//! | EnCase / EWF `.E01` (single and multi-segment) | [`E01BlockDevice`] |
//!
//! [`open_image_auto`] picks the right reader from the file's magic numbers (and, for
//! split images, its name).

mod codec;
pub mod dmg;
pub mod e01;
pub mod qcow2;
pub mod raw_split;
mod util;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;

#[cfg(test)]
pub(crate) mod testgen;

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{BlockDevice, FileBlockDevice, Result};

pub use dmg::{DmgBlockDevice, DmgChunkKind};
pub use e01::{E01BlockDevice, E01Info};
pub use qcow2::{Qcow2BlockDevice, Qcow2Compression};
pub use raw_split::{ConcatBlockDevice, SplitRawBlockDevice};
pub use vhd::{VhdBlockDevice, VhdDiskType};
pub use vhdx::VhdxBlockDevice;
pub use vmdk::{VmdkBlockDevice, VmdkLayout};

/// A disk image container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    /// A plain sector-by-sector copy (`.img`, `.dd`, `.raw`, `.iso`, uncompressed `.dmg`).
    Raw,
    /// A raw image split across numbered files (`.001`, `.002`, ... or `.partNN`).
    SplitRaw,
    /// Microsoft VHD.
    Vhd,
    /// Microsoft VHDX.
    Vhdx,
    /// QEMU QCOW2.
    Qcow2,
    /// VMware VMDK.
    Vmdk,
    /// Apple UDIF disk image with a `koly` trailer.
    UdifDmg,
    /// EnCase / Expert Witness Format forensic image (`.E01`, `.E02`, ...).
    E01,
}

impl ImageFormat {
    /// A short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            ImageFormat::Raw => "Raw image",
            ImageFormat::SplitRaw => "Split raw image",
            ImageFormat::Vhd => "VHD",
            ImageFormat::Vhdx => "VHDX",
            ImageFormat::Qcow2 => "QCOW2",
            ImageFormat::Vmdk => "VMDK",
            ImageFormat::UdifDmg => "Apple disk image (UDIF)",
            ImageFormat::E01 => "EnCase forensic image (E01)",
        }
    }
}

/// Identifies an image from its first and last 512 bytes (`head`, `tail`) and total
/// length. Split images are recognized by name, not content; see [`detect_image_format`].
pub fn detect_format_from_bytes(head: &[u8], tail: &[u8], len: u64) -> ImageFormat {
    if head.starts_with(&qcow2::MAGIC) {
        return ImageFormat::Qcow2;
    }
    if head.starts_with(&e01::MAGIC) {
        return ImageFormat::E01;
    }
    if head.starts_with(b"vhdxfile") {
        return ImageFormat::Vhdx;
    }
    if head.starts_with(&vmdk::SPARSE_MAGIC) || vmdk::is_descriptor(head) {
        return ImageFormat::Vmdk;
    }
    if tail.starts_with(b"koly") && len >= 512 {
        return ImageFormat::UdifDmg;
    }
    // A VHD footer must also pass its checksum; dynamic disks keep a copy at offset 0.
    if vhd::parse_footer_lenient(tail).is_some() || vhd::parse_footer(head).is_ok() {
        return ImageFormat::Vhd;
    }
    ImageFormat::Raw
}

fn head_and_tail(dev: &dyn BlockDevice) -> Result<([u8; 512], [u8; 512])> {
    let head: [u8; 512] = util::read_head(dev, 0)?;
    let tail: [u8; 512] = util::read_head(dev, dev.len().saturating_sub(512))?;
    Ok((head, tail))
}

/// Identifies the format of the image file at `path`.
pub fn detect_image_format(path: &Path) -> Result<ImageFormat> {
    if raw_split::looks_split(path) {
        return Ok(ImageFormat::SplitRaw);
    }
    let file = FileBlockDevice::open(path)?;
    let (head, tail) = head_and_tail(&file)?;
    Ok(detect_format_from_bytes(&head, &tail, file.len()))
}

/// Opens the image at `path` with the right reader and reports its format.
///
/// Raw images (and `.dmg` files without a `koly` trailer, which are uncompressed) are
/// served directly by [`FileBlockDevice`]. Encrypted DMGs and images that need a
/// parent/backing image fail with [`std::io::ErrorKind::Unsupported`].
pub fn open_image(path: &Path) -> Result<(Arc<dyn BlockDevice>, ImageFormat)> {
    let format = detect_image_format(path)?;
    let dev: Arc<dyn BlockDevice> = match format {
        ImageFormat::SplitRaw => Arc::new(SplitRawBlockDevice::open(path)?),
        ImageFormat::Vmdk => Arc::new(VmdkBlockDevice::open(path)?),
        ImageFormat::E01 => Arc::new(E01BlockDevice::open(path)?),
        ImageFormat::Raw => {
            let file = FileBlockDevice::open(path)?;
            let head: [u8; 8] = util::read_head(&file, 0)?;
            if &head == b"encrcdsa" {
                return Err(util::unsupported("encrypted DMG images are not supported"));
            }
            Arc::new(file)
        }
        other => open_device_as(Arc::new(FileBlockDevice::open(path)?), other)?,
    };
    Ok((dev, format))
}

/// Opens the image at `path` with the reader its contents call for (see [`open_image`]).
pub fn open_image_auto(path: &Path) -> Result<Arc<dyn BlockDevice>> {
    open_image(path).map(|(dev, _)| dev)
}

/// Detects the format of an already-open device and wraps it with the matching reader.
/// Split images, multi-segment E01 images and VMDK descriptors that reference other
/// files need a path: use
/// [`open_image`] for those.
pub fn open_device_auto(dev: Arc<dyn BlockDevice>) -> Result<(Arc<dyn BlockDevice>, ImageFormat)> {
    let (head, tail) = head_and_tail(dev.as_ref())?;
    let format = detect_format_from_bytes(&head, &tail, dev.len());
    Ok((open_device_as(dev, format)?, format))
}

fn open_device_as(dev: Arc<dyn BlockDevice>, format: ImageFormat) -> Result<Arc<dyn BlockDevice>> {
    Ok(match format {
        ImageFormat::Raw | ImageFormat::SplitRaw => dev,
        ImageFormat::Vhd => Arc::new(VhdBlockDevice::new(dev)?),
        ImageFormat::Vhdx => Arc::new(VhdxBlockDevice::new(dev)?),
        ImageFormat::Qcow2 => Arc::new(Qcow2BlockDevice::new(dev)?),
        ImageFormat::Vmdk => Arc::new(VmdkBlockDevice::new(dev)?),
        ImageFormat::UdifDmg => Arc::new(DmgBlockDevice::new(dev)?),
        ImageFormat::E01 => Arc::new(E01BlockDevice::new(dev)?),
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use testgen::{pattern, scratch_dir, DmgPart, QcowMode};

    #[test]
    fn open_image_auto_detects_every_format() {
        let dir = scratch_dir("auto");
        let data = pattern(1 << 20);
        let mut zeroed = data.clone();
        zeroed[..4096].fill(0);
        let cases: Vec<(&str, Vec<u8>, ImageFormat, Vec<u8>)> = vec![
            ("disk.img", data.clone(), ImageFormat::Raw, data.clone()),
            ("plain.dmg", data.clone(), ImageFormat::Raw, data.clone()),
            (
                "fixed.vhd",
                testgen::vhd_fixed(&data),
                ImageFormat::Vhd,
                data.clone(),
            ),
            (
                "dyn.vhd",
                testgen::vhd_dynamic(&data, 1 << 16, &[]),
                ImageFormat::Vhd,
                data.clone(),
            ),
            (
                "disk.vhdx",
                testgen::vhdx(&data, 1 << 20, 512),
                ImageFormat::Vhdx,
                data.clone(),
            ),
            (
                "disk.qcow2",
                testgen::qcow2(&data, 16, 3, QcowMode::Deflate),
                ImageFormat::Qcow2,
                data.clone(),
            ),
            (
                "sparse.vmdk",
                testgen::vmdk_sparse(&data, 128, false),
                ImageFormat::Vmdk,
                data.clone(),
            ),
            (
                "stream.vmdk",
                testgen::vmdk_sparse(&zeroed, 128, true),
                ImageFormat::Vmdk,
                zeroed.clone(),
            ),
            (
                "disk.dmg",
                testgen::dmg(&data, 1024, &[DmgPart::Zlib, DmgPart::Raw], 2048),
                ImageFormat::UdifDmg,
                data.clone(),
            ),
            (
                "evidence.E01",
                testgen::e01(&data, 64, usize::MAX).remove(0),
                ImageFormat::E01,
                data.clone(),
            ),
        ];
        for (name, bytes, format, expect) in cases {
            let path = dir.join(name);
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(detect_image_format(&path).unwrap(), format, "{name}");
            let (dev, got) = open_image(&path).unwrap();
            assert_eq!(got, format, "{name}");
            testgen::assert_reads_match(dev.as_ref(), &expect);
            let auto = open_image_auto(&path).unwrap();
            assert_eq!(auto.len(), expect.len() as u64);
            let (mem_dev, mem_fmt) = open_device_auto(testgen::mem(bytes)).unwrap();
            assert_eq!(mem_fmt, format, "{name} (in memory)");
            assert_eq!(mem_dev.len(), expect.len() as u64);
        }

        // Split raw.
        for (i, chunk) in data.chunks(300_000).enumerate() {
            std::fs::write(dir.join(format!("split.dd.{:03}", i + 1)), chunk).unwrap();
        }
        let (dev, fmt) = open_image(&dir.join("split.dd.001")).unwrap();
        assert_eq!(fmt, ImageFormat::SplitRaw);
        testgen::assert_reads_match(dev.as_ref(), &data);
        // A lone `.001` with no siblings is just a raw image.
        std::fs::write(dir.join("lone.001"), &data[..4096]).unwrap();
        assert_eq!(
            detect_image_format(&dir.join("lone.001")).unwrap(),
            ImageFormat::Raw
        );

        // Encrypted DMG and broken images are clean errors.
        let mut enc = data[..8192].to_vec();
        enc[..8].copy_from_slice(b"encrcdsa");
        std::fs::write(dir.join("secret.dmg"), &enc).unwrap();
        assert_eq!(
            open_image_auto(&dir.join("secret.dmg")).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        let mut broken = testgen::qcow2(&data, 16, 3, QcowMode::Raw);
        broken.truncate(100);
        std::fs::write(dir.join("broken.qcow2"), &broken).unwrap();
        assert!(open_image_auto(&dir.join("broken.qcow2")).is_err());
        assert!(open_image_auto(&dir.join("missing.img")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn detection_from_bytes() {
        let z = [0u8; 512];
        assert_eq!(
            detect_format_from_bytes(b"QFI\xFB....", &z, 1024),
            ImageFormat::Qcow2
        );
        assert_eq!(
            detect_format_from_bytes(b"KDMV", &z, 1024),
            ImageFormat::Vmdk
        );
        assert_eq!(
            detect_format_from_bytes(b"# Disk DescriptorFile\nversion=1", &z, 1024),
            ImageFormat::Vmdk
        );
        assert_eq!(
            detect_format_from_bytes(b"vhdxfile", &z, 1024),
            ImageFormat::Vhdx
        );
        assert_eq!(
            detect_format_from_bytes(&z, b"koly", 1024),
            ImageFormat::UdifDmg
        );
        assert_eq!(
            detect_format_from_bytes(b"EVF\x09\x0d\x0a\xff\x00\x01\x01\x00", &z, 1024),
            ImageFormat::E01
        );
        // A `conectix` string with a bad checksum is not taken for a VHD.
        assert_eq!(
            detect_format_from_bytes(&z, b"conectix", 1024),
            ImageFormat::Raw
        );
        assert_eq!(detect_format_from_bytes(&z, &z, 1024), ImageFormat::Raw);
        assert_eq!(detect_format_from_bytes(&[], &[], 0), ImageFormat::Raw);
    }
}
