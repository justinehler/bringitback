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
//! | Apple `.sparsebundle` (directory of bands, Time Machine) | [`SparseBundleBlockDevice`] |
//! | Apple `.sparseimage` (`sprs`) | [`SparseImageBlockDevice`] |
//! | VirtualBox `.vdi` (fixed, dynamic) | [`VdiBlockDevice`] |
//! | AFF4 `.aff4` (Standard v1.0 and pre-standard; stored, deflate, Snappy, LZ4) | [`Aff4BlockDevice`] |
//! | Optical disc images (`.bin`/`.cue`, `.ccd`/`.img`, `.nrg`, raw 2352-byte CD) | [`OpticalBlockDevice`] |
//!
//! [`open_image_auto`] picks the right reader from the file's magic numbers (and, for
//! split images, sparse bundles and optical cue/ccd descriptors, its name or layout).

pub mod aff4;
pub mod dmg;
pub mod e01;
pub mod optical;
pub mod qcow2;
pub mod raw_split;
pub mod sparsebundle;
pub mod sparseimage;
mod util;
pub mod vdi;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;

#[cfg(test)]
pub(crate) mod testgen;

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{BlockDevice, FileBlockDevice, Result};

pub use aff4::{Aff4BlockDevice, Aff4Compression, Aff4Info, Aff4StreamInfo};
pub use dmg::{DmgBlockDevice, DmgChunkKind};
pub use e01::{E01BlockDevice, E01Info};
pub use optical::{
    OpticalBlockDevice, OpticalLayout, OpticalSession, OpticalTrack, SectorGeometry, TrackMode,
};
pub use qcow2::{Qcow2BlockDevice, Qcow2Compression};
pub use raw_split::{ConcatBlockDevice, SplitRawBlockDevice};
pub use sparsebundle::{SparseBundleBlockDevice, SparseBundleInfo};
pub use sparseimage::{SparseImageBlockDevice, SparseImageInfo};
pub use vdi::{VdiBlockDevice, VdiImageType, VdiInfo};
pub use vhd::{VhdBlockDevice, VhdDiskType};
pub use vhdx::{VhdxBlockDevice, VhdxParentLocator};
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
    /// Apple sparse bundle: a `.sparsebundle` directory of band files.
    SparseBundle,
    /// Apple sparse image (`.sparseimage`, `sprs`).
    SparseImage,
    /// VirtualBox VDI.
    Vdi,
    /// AFF4 forensic container.
    Aff4,
    /// Optical disc image with a `.cue` sheet and `.bin`/`.wav` track file(s).
    CueBin,
    /// CloneCD optical disc image (`.ccd` + `.img`).
    CloneCd,
    /// Nero Burning ROM optical disc image (`.nrg`).
    NeroNrg,
    /// Raw 2352-byte CD-ROM image detected by consecutive sector sync headers.
    RawOptical2352,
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
            ImageFormat::SparseBundle => "Apple sparse bundle",
            ImageFormat::SparseImage => "Apple sparse image",
            ImageFormat::Vdi => "VirtualBox VDI",
            ImageFormat::Aff4 => "AFF4 forensic image",
            ImageFormat::CueBin => "Optical disc image (CUE/BIN)",
            ImageFormat::CloneCd => "CloneCD optical image (CCD/IMG)",
            ImageFormat::NeroNrg => "Nero optical image (NRG)",
            ImageFormat::RawOptical2352 => "Raw 2352-byte CD-ROM image",
        }
    }
}

/// Identifies an image from its first and last 512 bytes (`head`, `tail`) and total
/// length. Split images and sparse bundles are recognized by name and layout, not
/// content; see [`detect_image_format`].
pub fn detect_format_from_bytes(head: &[u8], tail: &[u8], len: u64) -> ImageFormat {
    if head.starts_with(&qcow2::MAGIC) {
        return ImageFormat::Qcow2;
    }
    if head.starts_with(&e01::MAGIC) {
        return ImageFormat::E01;
    }
    if head.starts_with(&sparseimage::MAGIC) {
        return ImageFormat::SparseImage;
    }
    if vdi::has_signature(head) {
        return ImageFormat::Vdi;
    }
    if aff4::looks_like_aff4(head, tail) {
        return ImageFormat::Aff4;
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
    if optical::looks_like_nrg_footer(tail, len) {
        return ImageFormat::NeroNrg;
    }
    ImageFormat::Raw
}

fn head_and_tail(dev: &dyn BlockDevice) -> Result<([u8; 512], [u8; 512])> {
    let head: [u8; 512] = util::read_head(dev, 0)?;
    let tail: [u8; 512] = util::read_head(dev, dev.len().saturating_sub(512))?;
    Ok((head, tail))
}

/// Identifies the format of the image at `path`: a file, or a `.sparsebundle` directory
/// (or a file inside one).
pub fn detect_image_format(path: &Path) -> Result<ImageFormat> {
    if sparsebundle::bundle_root(path).is_some() {
        return Ok(ImageFormat::SparseBundle);
    }
    if path.is_dir() {
        return Err(crate::invalid_input(format!(
            "{} is a directory, not a disk image or sparse bundle",
            path.display()
        )));
    }
    if raw_split::looks_split(path) {
        return Ok(ImageFormat::SplitRaw);
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("cue") && optical::looks_like_cue_file(path)? {
            return Ok(ImageFormat::CueBin);
        }
        if ext.eq_ignore_ascii_case("ccd") && optical::looks_like_ccd_file(path)? {
            return Ok(ImageFormat::CloneCd);
        }
    }
    let file = FileBlockDevice::open(path)?;
    let (head, tail) = head_and_tail(&file)?;
    let mut fmt = detect_format_from_bytes(&head, &tail, file.len());
    if fmt == ImageFormat::NeroNrg && !optical::looks_like_nrg_device(&file, &tail)? {
        fmt = ImageFormat::Raw;
    }
    if fmt == ImageFormat::Raw
        && file.len() >= u64::from(optical::OPTICAL_RAW_SECTOR_SIZE) * 2
        && file
            .len()
            .is_multiple_of(u64::from(optical::OPTICAL_RAW_SECTOR_SIZE))
    {
        let cd_head: [u8; 2368] = util::read_head(&file, 0)?;
        if optical::looks_like_raw_2352_cd(&cd_head, file.len()) {
            return Ok(ImageFormat::RawOptical2352);
        }
    }
    Ok(fmt)
}

/// Opens the image at `path` with the right reader and reports its format.
///
/// Raw images (and `.dmg` files without a `koly` trailer, which are uncompressed) are
/// served directly by [`FileBlockDevice`]. Differencing / backing-file chains for VHDX,
/// VMDK and QCOW2 are resolved relative to each image's directory. Encrypted DMGs fail
/// with [`std::io::ErrorKind::Unsupported`].
pub fn open_image(path: &Path) -> Result<(Arc<dyn BlockDevice>, ImageFormat)> {
    let mut guard = util::ChainGuard::new();
    open_image_chain(path, &mut guard)
}

pub(crate) fn open_image_chain(
    path: &Path,
    guard: &mut util::ChainGuard,
) -> Result<(Arc<dyn BlockDevice>, ImageFormat)> {
    let format = detect_image_format(path)?;
    let dev: Arc<dyn BlockDevice> = match format {
        ImageFormat::SplitRaw => Arc::new(SplitRawBlockDevice::open(path)?),
        ImageFormat::SparseBundle => Arc::new(SparseBundleBlockDevice::open(path)?),
        ImageFormat::Vhdx => Arc::new(VhdxBlockDevice::open_chain(path, guard)?),
        ImageFormat::Qcow2 => Arc::new(Qcow2BlockDevice::open_chain(path, guard)?),
        ImageFormat::Vmdk => Arc::new(VmdkBlockDevice::open_chain(path, guard)?),
        ImageFormat::E01 => Arc::new(E01BlockDevice::open(path)?),
        ImageFormat::CueBin => Arc::new(OpticalBlockDevice::open_cue(path)?),
        ImageFormat::CloneCd => Arc::new(OpticalBlockDevice::open_ccd(path)?),
        ImageFormat::NeroNrg => Arc::new(OpticalBlockDevice::open_nrg(path)?),
        ImageFormat::RawOptical2352 => Arc::new(OpticalBlockDevice::open_raw_2352(Arc::new(
            FileBlockDevice::open(path)?,
        ))?),
        ImageFormat::Raw => {
            let canon = guard.enter(path)?;
            let file = FileBlockDevice::open(&canon)?;
            let head: [u8; 8] = util::read_head(&file, 0)?;
            if &head == b"encrcdsa" {
                return Err(util::unsupported("encrypted DMG images are not supported"));
            }
            Arc::new(file)
        }
        other => {
            let canon = guard.enter(path)?;
            open_device_as(Arc::new(FileBlockDevice::open(&canon)?), other)?
        }
    };
    Ok((dev, format))
}

/// Opens the image at `path` with the reader its contents call for (see [`open_image`]).
pub fn open_image_auto(path: &Path) -> Result<Arc<dyn BlockDevice>> {
    open_image(path).map(|(dev, _)| dev)
}

/// Detects the format of an already-open device and wraps it with the matching reader.
/// Split images, sparse bundles, multi-segment E01 images and VMDK descriptors that
/// reference other files need a path: use [`open_image`] for those.
pub fn open_device_auto(dev: Arc<dyn BlockDevice>) -> Result<(Arc<dyn BlockDevice>, ImageFormat)> {
    let (head, tail) = head_and_tail(dev.as_ref())?;
    let mut format = detect_format_from_bytes(&head, &tail, dev.len());
    if format == ImageFormat::NeroNrg && !optical::looks_like_nrg_device(dev.as_ref(), &tail)? {
        format = ImageFormat::Raw;
    }
    if format == ImageFormat::Raw
        && dev.len() >= u64::from(optical::OPTICAL_RAW_SECTOR_SIZE) * 2
        && dev
            .len()
            .is_multiple_of(u64::from(optical::OPTICAL_RAW_SECTOR_SIZE))
    {
        let cd_head: [u8; 2368] = util::read_head(dev.as_ref(), 0)?;
        if optical::looks_like_raw_2352_cd(&cd_head, dev.len()) {
            format = ImageFormat::RawOptical2352;
        }
    }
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
        ImageFormat::SparseImage => Arc::new(SparseImageBlockDevice::new(dev)?),
        ImageFormat::Vdi => Arc::new(VdiBlockDevice::new(dev)?),
        ImageFormat::Aff4 => Arc::new(Aff4BlockDevice::new(dev)?),
        ImageFormat::NeroNrg => Arc::new(OpticalBlockDevice::from_nrg_device(dev)?),
        ImageFormat::RawOptical2352 => Arc::new(OpticalBlockDevice::open_raw_2352(dev)?),
        ImageFormat::SparseBundle => {
            return Err(crate::invalid_input(
                "a sparse bundle is a directory of band files: open it by path",
            ))
        }
        ImageFormat::CueBin | ImageFormat::CloneCd => {
            return Err(crate::invalid_input(
                "CUE/BIN and CloneCD optical images reference companion files: open them by path",
            ))
        }
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use testgen::{pattern, scratch_dir, Aff4Opts, BundleOpts, DmgPart, QcowMode, VdiKind};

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
            (
                "disk.sparseimage",
                testgen::sparseimage(&zeroed, 8, true),
                ImageFormat::SparseImage,
                zeroed.clone(),
            ),
            (
                "dyn.vdi",
                testgen::vdi(&zeroed, 1 << 16, VdiKind::Dynamic),
                ImageFormat::Vdi,
                zeroed.clone(),
            ),
            (
                "fixed.vdi",
                testgen::vdi(&data, 1 << 16, VdiKind::Fixed),
                ImageFormat::Vdi,
                data.clone(),
            ),
            (
                "evidence.aff4",
                testgen::aff4(
                    &zeroed,
                    &Aff4Opts {
                        map: true,
                        ..Aff4Opts::default()
                    },
                ),
                ImageFormat::Aff4,
                zeroed.clone(),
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

        // Sparse bundle: by its directory, or by a file inside it.
        let bundle = testgen::sparsebundle(
            &dir,
            "tm.sparsebundle",
            &zeroed,
            8192,
            BundleOpts::default(),
        );
        for p in [
            bundle.clone(),
            bundle.join("Info.plist"),
            bundle.join("bands").join("1"),
        ] {
            assert_eq!(detect_image_format(&p).unwrap(), ImageFormat::SparseBundle);
            let (dev, fmt) = open_image(&p).unwrap();
            assert_eq!(fmt, ImageFormat::SparseBundle);
            testgen::assert_reads_match(dev.as_ref(), &zeroed);
        }
        // Any other directory is a clean error.
        assert_eq!(
            open_image(&dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );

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
        assert_eq!(
            detect_format_from_bytes(b"sprs\0\0\0\x03", &z, 1024),
            ImageFormat::SparseImage
        );
        let mut vdi = [0u8; 512];
        vdi[0x40..0x44].copy_from_slice(&vdi::SIGNATURE.to_le_bytes());
        assert_eq!(detect_format_from_bytes(&vdi, &z, 1024), ImageFormat::Vdi);
        assert_eq!(
            detect_format_from_bytes(b"PK\x03\x04....container.description", &z, 1024),
            ImageFormat::Raw
        );
        assert_eq!(
            detect_format_from_bytes(b"PK\x03\x04....aff4://1234", &z, 1024),
            ImageFormat::Aff4
        );
        assert_eq!(
            detect_format_from_bytes(b"PK\x03\x04....", b"..aff4://vol\0", 1024),
            ImageFormat::Aff4
        );
        // A sparse bundle cannot be opened from bytes alone.
        assert!(open_device_as(testgen::mem(vec![0u8; 1024]), ImageFormat::SparseBundle).is_err());
        // A `conectix` string with a bad checksum is not taken for a VHD.
        assert_eq!(
            detect_format_from_bytes(&z, b"conectix", 1024),
            ImageFormat::Raw
        );
        assert_eq!(detect_format_from_bytes(&z, &z, 1024), ImageFormat::Raw);
        assert_eq!(detect_format_from_bytes(&[], &[], 0), ImageFormat::Raw);
    }
}
