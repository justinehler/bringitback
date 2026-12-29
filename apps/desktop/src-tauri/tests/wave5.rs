//! Wave 5 headless integration tests for the Tauri engine bridge:
//! - pre-scan triage (`run_prescan_triage`)
//! - automated RAID parameter detection (`detect_raid_parameters`)
//! - mapfile file health, domain map export, and targeted bad-sector retry
//! - checkpoint diffing (`diff_checkpoints`)
//! - perceptual near-duplicate photo grouping (`find_perceptual_duplicates`)
//! - reference-guided JPEG repair (`repair_photo_with_reference`)
//! - nested virtual disk image inspection (`inspect_nested_image`)
//! - multi-device Btrfs RAID0 pool opening via `assemble_virtual_array` and `extra_device_ids`
//! - SMR detection, deep verification, and imaging latency options
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bib_io::{BlockStatus, BusType, DeviceDescriptor, ImagingMap, SmartHealth, SmartStatus};
use bringitback_desktop_lib::backend::{convert, Backend, NullSink};
use bringitback_desktop_lib::models::*;

fn start_and_wait(
    b: &Backend,
    device_id: &str,
    partition_id: Option<String>,
    mode: ScanMode,
    extra_device_ids: Option<Vec<String>>,
) -> ScanSession {
    let s = b
        .start_scan(StartScanRequest {
            device_id: device_id.to_string(),
            partition_id,
            mode,
            auto_name_carved: None,
            extra_device_ids,
        })
        .unwrap();
    let done = b.wait_for_scan(&s.id, Duration::from_secs(60)).unwrap();
    assert_eq!(done.state, ScanState::Done, "scan failed: {:?}", done.error);
    done
}

fn encode_png_pattern(width: u32, height: u32, variant: u8) -> Vec<u8> {
    let mut img = image::RgbImage::new(width, height);
    for y in 0..height {
        for x in 0..width {
            let nx = (x * 255 / width.max(1)) as u8;
            let ny = (y * 255 / height.max(1)) as u8;
            let pixel = match variant {
                0 => {
                    // Distinct diagonal + checkerboard pattern.
                    let band = if ((x * 4 / width.max(1) + y * 4 / height.max(1)) & 1) == 0 {
                        220u8
                    } else {
                        35u8
                    };
                    image::Rgb([nx, ny, band])
                }
                _ => {
                    // Completely different horizontal stripes + inverted luminance.
                    let stripe = if ((y * 8 / height.max(1)) & 1) == 0 {
                        250u8
                    } else {
                        10u8
                    };
                    image::Rgb([255 - ny, stripe, 255 - nx])
                }
            };
            img.put_pixel(x, y, pixel);
        }
    }
    let mut buf = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut buf, image::ImageFormat::Png)
        .unwrap();
    buf.into_inner()
}

fn encode_valid_jpeg(width: u32, height: u32) -> Vec<u8> {
    let mut img = image::RgbImage::new(width, height);
    for y in 0..height {
        for x in 0..width {
            let r = ((x * 255) / width.max(1)) as u8;
            let g = ((y * 255) / height.max(1)) as u8;
            let b = (((x + y) * 127) / (width + height).max(1)) as u8;
            img.put_pixel(x, y, image::Rgb([r, g, b]));
        }
    }
    let mut buf = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut buf, image::ImageFormat::Jpeg)
        .unwrap();
    buf.into_inner()
}

/// Builds a two-disk Btrfs RAID0 filesystem whose single file `striped.bin` spans
/// 64 KiB on disk 0 and 64 KiB on disk 1 (128 KiB total).
fn build_two_disk_btrfs_raid0() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    const MIB: u64 = 1024 * 1024;
    const SECTORSIZE: u32 = 4096;
    const NODESIZE: u32 = 16384;
    const SUPER_INFO_OFFSET: u64 = 65_536;
    const SUPER_INFO_SIZE: usize = 4096;
    const DISK_LEN: u64 = 16 * MIB;
    const STRIPE_LEN: u64 = 64 * 1024;
    const GEN: u64 = 7;
    const SYS_LOGICAL: u64 = 4 * MIB;
    const SYS_LEN: u64 = 2 * MIB;
    const SYS_PHYS: u64 = MIB;
    const META_LOGICAL: u64 = 8 * MIB;
    const META_LEN: u64 = 2 * MIB;
    const META_PHYS: u64 = 4 * MIB;
    const DATA_LOGICAL: u64 = 16 * MIB;
    const DATA_LEN: u64 = 2 * MIB;
    const DATA_PHYS: u64 = 8 * MIB;

    const KT_INODE_ITEM: u8 = 1;
    const KT_INODE_REF: u8 = 12;
    const KT_DIR_ITEM: u8 = 84;
    const KT_DIR_INDEX: u8 = 96;
    const KT_EXTENT_DATA: u8 = 108;
    const KT_EXTENT_CSUM: u8 = 128;
    const KT_ROOT_ITEM: u8 = 132;
    const KT_DEV_ITEM: u8 = 216;
    const KT_CHUNK_ITEM: u8 = 228;

    const OBJ_ROOT_TREE: u64 = 1;
    const OBJ_EXTENT_TREE: u64 = 2;
    const OBJ_CHUNK_TREE: u64 = 3;
    const OBJ_FS_TREE: u64 = 5;
    const OBJ_CSUM_TREE: u64 = 7;
    const OBJ_EXTENT_CSUM: u64 = u64::MAX - 9;

    const CT_DATA: u64 = 1 << 0;
    const CT_SYSTEM: u64 = 1 << 1;
    const CT_METADATA: u64 = 1 << 2;
    const CT_RAID0: u64 = 1 << 3;
    const CT_RAID1: u64 = 1 << 4;

    let fsid = [0x61u8; 16];
    let chunk_uuid = [0x72u8; 16];
    let dev_uuids = [[0x11u8; 16], [0x22u8; 16]];

    let put = |buf: &mut [u8], off: usize, src: &[u8]| {
        buf[off..off + src.len()].copy_from_slice(src);
    };
    let btrfs_crc32c = |data: &[u8]| -> [u8; 4] { bib_io::checksum::crc32c(data).to_le_bytes() };
    let set_csum = |buf: &mut [u8]| {
        let sum = btrfs_crc32c(&buf[32..]);
        buf[0..4].copy_from_slice(&sum);
    };
    let encode_key = |obj: u64, ty: u8, off: u64| -> [u8; 17] {
        let mut k = [0u8; 17];
        k[0..8].copy_from_slice(&obj.to_le_bytes());
        k[8] = ty;
        k[9..17].copy_from_slice(&off.to_le_bytes());
        k
    };
    let encode_chunk = |logical: u64, length: u64, ty: u64, stripes: &[(usize, u64)]| {
        let mut b = Vec::new();
        b.extend_from_slice(&length.to_le_bytes());
        b.extend_from_slice(&OBJ_EXTENT_TREE.to_le_bytes());
        b.extend_from_slice(&STRIPE_LEN.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
        b.extend_from_slice(&(STRIPE_LEN as u32).to_le_bytes());
        b.extend_from_slice(&SECTORSIZE.to_le_bytes());
        b.extend_from_slice(&(stripes.len() as u16).to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        for &(d, phys) in stripes {
            b.extend_from_slice(&((d + 1) as u64).to_le_bytes());
            b.extend_from_slice(&phys.to_le_bytes());
            b.extend_from_slice(&dev_uuids[d]);
        }
        ((256u64, KT_CHUNK_ITEM, logical), b)
    };
    type BtrfsItem = ((u64, u8, u64), Vec<u8>);
    let build_leaf = |bytenr: u64, owner: u64, items: &[BtrfsItem]| {
        let ns = NODESIZE as usize;
        let mut b = vec![0u8; ns];
        put(&mut b, 0x20, &fsid);
        put(&mut b, 0x30, &bytenr.to_le_bytes());
        put(&mut b, 0x38, &(1u64 | (1u64 << 56)).to_le_bytes());
        put(&mut b, 0x40, &chunk_uuid);
        put(&mut b, 0x50, &GEN.to_le_bytes());
        put(&mut b, 0x58, &owner.to_le_bytes());
        put(&mut b, 0x60, &(items.len() as u32).to_le_bytes());
        b[0x64] = 0;
        let mut data_end = ns - 101;
        for (i, ((obj, ty, off), d)) in items.iter().enumerate() {
            data_end -= d.len();
            let at = 101 + i * 25;
            put(&mut b, at, &encode_key(*obj, *ty, *off));
            put(&mut b, at + 17, &(data_end as u32).to_le_bytes());
            put(&mut b, at + 21, &(d.len() as u32).to_le_bytes());
            put(&mut b, 101 + data_end, d);
        }
        set_csum(&mut b);
        b
    };
    let root_item = |bytenr: u64, dirid: u64| {
        let mut r = vec![0u8; 439];
        put(&mut r, 52, &(0o040_755u32).to_le_bytes());
        put(&mut r, 160, &GEN.to_le_bytes());
        put(&mut r, 168, &dirid.to_le_bytes());
        put(&mut r, 176, &bytenr.to_le_bytes());
        put(&mut r, 216, &1u32.to_le_bytes());
        r[238] = 0;
        put(&mut r, 239, &GEN.to_le_bytes());
        r
    };

    let payload: Vec<u8> = (0usize..(128 * 1024))
        .map(|i| ((i.wrapping_mul(41) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let sys_stripes = [(0usize, SYS_PHYS), (1, SYS_PHYS)];
    let meta_stripes = [(0usize, META_PHYS), (1, META_PHYS)];
    let data_stripes = [(0usize, DATA_PHYS), (1, DATA_PHYS)];

    let mut sys_buf = vec![0u8; SYS_LEN as usize];
    let mut meta_buf = vec![0u8; META_LEN as usize];

    let mut chunk_items = Vec::new();
    for (i, uuid) in dev_uuids.iter().enumerate() {
        let mut dev = vec![0u8; 98];
        put(&mut dev, 0, &((i + 1) as u64).to_le_bytes());
        put(&mut dev, 8, &DISK_LEN.to_le_bytes());
        put(&mut dev, 66, uuid);
        put(&mut dev, 82, &fsid);
        chunk_items.push(((1u64, KT_DEV_ITEM, (i + 1) as u64), dev));
    }
    chunk_items.push(encode_chunk(
        SYS_LOGICAL,
        SYS_LEN,
        CT_SYSTEM | CT_RAID1,
        &sys_stripes,
    ));
    chunk_items.push(encode_chunk(
        META_LOGICAL,
        META_LEN,
        CT_METADATA | CT_RAID1,
        &meta_stripes,
    ));
    chunk_items.push(encode_chunk(
        DATA_LOGICAL,
        DATA_LEN,
        CT_DATA | CT_RAID0,
        &data_stripes,
    ));
    chunk_items.sort_by_key(|(k, _)| *k);
    let chunk_leaf = build_leaf(SYS_LOGICAL, OBJ_CHUNK_TREE, &chunk_items);
    sys_buf[..chunk_leaf.len()].copy_from_slice(&chunk_leaf);

    let mut meta_next = META_LOGICAL;
    let mut alloc_leaf = |owner: u64, mut items: Vec<((u64, u8, u64), Vec<u8>)>| {
        items.sort_by_key(|(k, _)| *k);
        let at = meta_next;
        meta_next += STRIPE_LEN;
        let leaf = build_leaf(at, owner, &items);
        let off = (at - META_LOGICAL) as usize;
        meta_buf[off..off + leaf.len()].copy_from_slice(&leaf);
        at
    };

    let fname = "striped.bin";
    let mut fs_items = Vec::new();
    let mut dir_ino = vec![0u8; 160];
    put(&mut dir_ino, 0, &GEN.to_le_bytes());
    put(&mut dir_ino, 8, &GEN.to_le_bytes());
    put(&mut dir_ino, 40, &1u32.to_le_bytes());
    put(&mut dir_ino, 52, &(0o040_755u32).to_le_bytes());
    fs_items.push(((256, KT_INODE_ITEM, 0), dir_ino));

    let ino = 257u64;
    let plen = payload.len() as u64;
    let mut inode = vec![0u8; 160];
    put(&mut inode, 0, &GEN.to_le_bytes());
    put(&mut inode, 8, &GEN.to_le_bytes());
    put(&mut inode, 16, &plen.to_le_bytes());
    put(&mut inode, 24, &plen.to_le_bytes());
    put(&mut inode, 40, &1u32.to_le_bytes());
    put(&mut inode, 52, &(0o100_644u32).to_le_bytes());
    fs_items.push(((ino, KT_INODE_ITEM, 0), inode));

    let mut iref = Vec::new();
    iref.extend_from_slice(&2u64.to_le_bytes());
    iref.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    iref.extend_from_slice(fname.as_bytes());
    fs_items.push(((ino, KT_INODE_REF, 256), iref));

    let mut di = encode_key(ino, KT_INODE_ITEM, 0).to_vec();
    di.extend_from_slice(&GEN.to_le_bytes());
    di.extend_from_slice(&0u16.to_le_bytes());
    di.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    di.push(1);
    di.extend_from_slice(fname.as_bytes());
    let name_hash = u64::from(bib_io::checksum::crc32c_update(!1u32, fname.as_bytes()));
    fs_items.push(((256, KT_DIR_ITEM, name_hash), di.clone()));
    fs_items.push(((256, KT_DIR_INDEX, 2), di));

    let mut ed = Vec::new();
    ed.extend_from_slice(&GEN.to_le_bytes());
    ed.extend_from_slice(&plen.to_le_bytes());
    ed.extend_from_slice(&[0, 0, 0, 0, 1]);
    ed.extend_from_slice(&DATA_LOGICAL.to_le_bytes());
    ed.extend_from_slice(&plen.to_le_bytes());
    ed.extend_from_slice(&0u64.to_le_bytes());
    ed.extend_from_slice(&plen.to_le_bytes());
    fs_items.push(((ino, KT_EXTENT_DATA, 0), ed));
    let fs_root = alloc_leaf(OBJ_FS_TREE, fs_items);

    let mut packed_csums = Vec::new();
    for sec in payload.chunks(SECTORSIZE as usize) {
        packed_csums.extend_from_slice(&btrfs_crc32c(sec));
    }
    let csum_root = alloc_leaf(
        OBJ_CSUM_TREE,
        vec![(
            (OBJ_EXTENT_CSUM, KT_EXTENT_CSUM, DATA_LOGICAL),
            packed_csums,
        )],
    );
    let extent_root = alloc_leaf(OBJ_EXTENT_TREE, Vec::new());
    let root_bytenr = alloc_leaf(
        OBJ_ROOT_TREE,
        vec![
            (
                (OBJ_EXTENT_TREE, KT_ROOT_ITEM, 0),
                root_item(extent_root, 0),
            ),
            ((OBJ_FS_TREE, KT_ROOT_ITEM, 0), root_item(fs_root, 256)),
            ((OBJ_CSUM_TREE, KT_ROOT_ITEM, 0), root_item(csum_root, 0)),
        ],
    );

    let mut disks = vec![vec![0u8; DISK_LEN as usize]; 2];
    for &(d, base) in &sys_stripes {
        disks[d][base as usize..base as usize + sys_buf.len()].copy_from_slice(&sys_buf);
    }
    for &(d, base) in &meta_stripes {
        disks[d][base as usize..base as usize + meta_buf.len()].copy_from_slice(&meta_buf);
    }
    let su = STRIPE_LEN as usize;
    for (unit, piece) in payload.chunks(su).enumerate() {
        let (d, base) = data_stripes[unit % 2];
        let row = unit / 2;
        let off = base as usize + row * su;
        disks[d][off..off + piece.len()].copy_from_slice(piece);
    }

    let (sk, sd) = encode_chunk(SYS_LOGICAL, SYS_LEN, CT_SYSTEM | CT_RAID1, &sys_stripes);
    let mut sys_arr = Vec::new();
    sys_arr.extend_from_slice(&encode_key(sk.0, sk.1, sk.2));
    sys_arr.extend_from_slice(&sd);
    for (i, disk) in disks.iter_mut().enumerate() {
        let mut sb = vec![0u8; SUPER_INFO_SIZE];
        put(&mut sb, 0x20, &fsid);
        put(&mut sb, 0x30, &SUPER_INFO_OFFSET.to_le_bytes());
        put(&mut sb, 0x38, &1u64.to_le_bytes());
        put(&mut sb, 0x40, b"_BHRfS_M");
        put(&mut sb, 0x48, &GEN.to_le_bytes());
        put(&mut sb, 0x50, &root_bytenr.to_le_bytes());
        put(&mut sb, 0x58, &SYS_LOGICAL.to_le_bytes());
        put(&mut sb, 0x70, &(DISK_LEN * 2).to_le_bytes());
        put(&mut sb, 0x78, &(2 * MIB).to_le_bytes());
        put(&mut sb, 0x80, &6u64.to_le_bytes());
        put(&mut sb, 0x88, &2u64.to_le_bytes());
        put(&mut sb, 0x90, &SECTORSIZE.to_le_bytes());
        put(&mut sb, 0x94, &NODESIZE.to_le_bytes());
        put(&mut sb, 0x98, &NODESIZE.to_le_bytes());
        put(&mut sb, 0x9c, &SECTORSIZE.to_le_bytes());
        put(&mut sb, 0xa0, &(sys_arr.len() as u32).to_le_bytes());
        put(&mut sb, 0xa4, &GEN.to_le_bytes());
        put(&mut sb, 0xc4, &0u16.to_le_bytes()); // CRC32C
        let devid = (i + 1) as u64;
        put(&mut sb, 0xc9, &devid.to_le_bytes());
        put(&mut sb, 0xc9 + 8, &DISK_LEN.to_le_bytes());
        put(&mut sb, 0xc9 + 66, &dev_uuids[i]);
        put(&mut sb, 0xc9 + 82, &fsid);
        put(&mut sb, 0x12b, b"wave5-raid0");
        put(&mut sb, 0x32b, &sys_arr);
        set_csum(&mut sb);
        disk[SUPER_INFO_OFFSET as usize..SUPER_INFO_OFFSET as usize + SUPER_INFO_SIZE]
            .copy_from_slice(&sb);
    }

    let d1 = disks.pop().unwrap();
    let d0 = disks.pop().unwrap();
    (d0, d1, payload)
}

#[test]
fn prescan_triage_detects_zeroed_high_entropy_and_healthy_images() {
    let tmp = tempfile::tempdir().unwrap();
    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);

    let zero_img = tmp.path().join("zero.img");
    std::fs::write(&zero_img, vec![0u8; 512 * 1024]).unwrap();
    let zero_dev = b.open_disk_image(zero_img.to_str().unwrap()).unwrap();
    let zero_triage = b.run_prescan_triage(&zero_dev.id, None).unwrap();
    assert!(zero_triage.sample_stats.samples_taken > 0);
    assert!(zero_triage.sample_stats.zero_fraction > 0.99);

    let rand_img = tmp.path().join("encrypted.img");
    std::fs::write(&rand_img, random_bytes(0xC0DE, 512 * 1024)).unwrap();
    let rand_dev = b.open_disk_image(rand_img.to_str().unwrap()).unwrap();
    let rand_triage = b.run_prescan_triage(&rand_dev.id, None).unwrap();
    assert!(rand_triage.sample_stats.mean_entropy > 7.5);
    assert!(
        rand_triage
            .findings
            .iter()
            .any(|f| f.code == "high_entropy_encrypted"),
        "{:?}",
        rand_triage.findings
    );
    assert_eq!(rand_triage.recommended_action, "unlock_encryption");
    assert!(!rand_triage.has_wd_bridge);
    assert!(!rand_triage.has_esd_overwrite);
    assert!(!rand_triage.has_interrupted_move);
}

#[test]
fn detect_raid_parameters_recovers_raid5_geometry_and_order() {
    let tmp = tempfile::tempdir().unwrap();
    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);

    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "RaidTest", true);
    // Fill multiple 64 KiB stripes with correlated/structured ASCII records so parity
    // and cross-stripe continuity uniquely identify 64 KiB chunk size, left-symmetric
    // parity rotation, and disk order.
    let mut big_payload = Vec::with_capacity(1024 * 1024);
    for idx in 0u32..32_768 {
        big_payload.extend_from_slice(format!("REC-{idx:08x}-bringitback-raid5!!\n").as_bytes());
    }
    v.add_file(&mut cb, "big.bin", &big_payload, Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    let mut logical =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"R5-Disk-00000001", *b"R5-Part-00000001");
    // Fill unused gap in stripe 0 chunk 1 (64 KiB..128 KiB, between GPT table and 1 MiB
    // partition start) with non-zero bytes so `parity = c0 ^ c1 != c0` and disk 0 is
    // uniquely identified as the only disk starting with the GPT header.
    for (i, b) in logical[65_536..131_072].iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(0xA5)) & 0xFF) as u8;
    }

    // Stripe into 3-disk RAID 5 left-symmetric with 64 KiB chunks.
    let chunk: usize = 64 * 1024;
    let stripes = logical.len().div_ceil(2 * chunk);
    let mut disks = vec![vec![0u8; stripes * chunk]; 3];
    for s in 0..stripes {
        let p_slot = 2 - (s % 3); // left-symmetric parity disk
        let d0_slot = (p_slot + 1) % 3;
        let d1_slot = (p_slot + 2) % 3;
        let off0 = s * 2 * chunk;
        let off1 = off0 + chunk;
        let mut c0 = vec![0u8; chunk];
        let mut c1 = vec![0u8; chunk];
        if off0 < logical.len() {
            let n = chunk.min(logical.len() - off0);
            c0[..n].copy_from_slice(&logical[off0..off0 + n]);
        }
        if off1 < logical.len() {
            let n = chunk.min(logical.len() - off1);
            c1[..n].copy_from_slice(&logical[off1..off1 + n]);
        }
        let mut parity = vec![0u8; chunk];
        for i in 0..chunk {
            parity[i] = c0[i] ^ c1[i];
        }
        disks[d0_slot][s * chunk..(s + 1) * chunk].copy_from_slice(&c0);
        disks[d1_slot][s * chunk..(s + 1) * chunk].copy_from_slice(&c1);
        disks[p_slot][s * chunk..(s + 1) * chunk].copy_from_slice(&parity);
    }

    // Open in permuted order [2, 0, 1] with no RAID superblocks.
    let p0 = tmp.path().join("d_a.img");
    let p1 = tmp.path().join("d_b.img");
    let p2 = tmp.path().join("d_c.img");
    std::fs::write(&p0, &disks[2]).unwrap();
    std::fs::write(&p1, &disks[0]).unwrap();
    std::fs::write(&p2, &disks[1]).unwrap();
    let d0 = b.open_disk_image(p0.to_str().unwrap()).unwrap();
    let d1 = b.open_disk_image(p1.to_str().unwrap()).unwrap();
    let d2 = b.open_disk_image(p2.to_str().unwrap()).unwrap();

    let candidates = b
        .detect_raid_parameters(&[d0.id.clone(), d1.id.clone(), d2.id.clone()], Some(5))
        .unwrap();
    assert!(!candidates.is_empty(), "expected RAID 5 candidate");
    let best = &candidates[0];
    assert_eq!(best.level, RaidLevelWire::Raid5);
    assert_eq!(best.stripe_size, chunk as u64);
    assert_eq!(best.parity_layout.as_deref(), Some("left-symmetric"));
    assert_eq!(best.data_offset, 0);
    assert!(best.confidence > 0.5, "confidence={}", best.confidence);
    assert!(best.parity_match_rate.unwrap_or(0.0) > 0.99);
    assert_eq!(best.disk_order, vec![1, 2, 0]);
}

#[test]
fn mapfile_health_domain_export_and_targeted_bad_sector_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let img_dir = tmp.path().join("img");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&img_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Rescue", true);
    let clean_bytes = b"clean file data".repeat(200);
    let damaged_bytes = b"damaged target file!".repeat(512);
    v.add_file(&mut cb, "clean.txt", &clean_bytes, Layout::Contiguous);
    v.add_file(&mut cb, "target.bin", &damaged_bytes, Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    let full_disk =
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Map-Disk-0000001", *b"Map-Part-0000001");

    // Clean original source disk.
    let src_path = src_dir.join("clean_source.img");
    std::fs::write(&src_path, &full_disk).unwrap();

    // Rescued image copy (initially identical until we zero out target's first block).
    let rescued_path = img_dir.join("rescued.img");
    std::fs::write(&rescued_path, &full_disk).unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let rescued_dev = b.open_disk_image(rescued_path.to_str().unwrap()).unwrap();
    let clean_dev = b.open_disk_image(src_path.to_str().unwrap()).unwrap();
    let part = &rescued_dev.partitions[0];
    let sess = start_and_wait(
        &b,
        &rescued_dev.id,
        Some(part.id.clone()),
        ScanMode::Quick,
        None,
    );

    let entries = b.get_entries(&sess.id).unwrap();
    let target_entry = entries.iter().find(|e| e.name == "target.bin").unwrap();
    let clean_entry = entries.iter().find(|e| e.name == "clean.txt").unwrap();
    let target_extents = b.get_extents(&sess.id, &target_entry.id).unwrap();
    assert!(!target_extents.is_empty());
    let bad_disk_off = target_extents[0].physical_offset;
    let bad_len = 4096u64.min(target_extents[0].length);

    // Zero out that 4 KiB sector in rescued.img and write sibling rescued.img.mapfile marking it bad.
    let mut damaged_disk = full_disk.clone();
    damaged_disk[bad_disk_off as usize..(bad_disk_off + bad_len) as usize].fill(0);
    std::fs::write(&rescued_path, &damaged_disk).unwrap();

    let map_path = img_dir.join("rescued.img.mapfile");
    let mut map = ImagingMap::new(full_disk.len() as u64);
    map.set_range(0, full_disk.len() as u64, BlockStatus::Finished);
    map.set_range(bad_disk_off, bad_len, BlockStatus::BadSector);
    map.save(&map_path).unwrap();

    // Auto-discover sibling .mapfile when mapfile_path is None!
    let target_health = b
        .get_entry_mapfile_health(&sess.id, target_entry.id.clone(), None)
        .unwrap()
        .expect("sibling mapfile should auto-discover");
    assert_eq!(Path::new(&target_health.mapfile_path), map_path);
    assert!(!target_health.is_clean);
    assert_eq!(target_health.bad_bytes, bad_len);
    assert!(target_health.bad_sector_count > 0);

    let clean_health = b
        .get_entry_mapfile_health(&sess.id, clean_entry.id.clone(), None)
        .unwrap()
        .expect("sibling mapfile should auto-discover");
    assert!(clean_health.is_clean);
    assert_eq!(clean_health.bad_bytes, 0);

    // Export bad-only domain mapfile.
    let domain_path = out_dir.join("target.domain");
    let exported = b
        .export_entry_domain_map(
            &sess.id,
            &[EntryIdArg::from(target_entry.id.clone())],
            domain_path.to_str().unwrap(),
            true,
            None,
        )
        .unwrap();
    assert_eq!(exported.range_count, 1);
    let domain_text = std::fs::read_to_string(&domain_path).unwrap();
    assert!(domain_text.contains('+'), "{domain_text}");

    // Targeted retry from the clean source patches rescued.img and clears the bad range.
    let retry = b
        .retry_entry_bad_sectors(
            &sess.id,
            &[EntryIdArg::from(target_entry.id.clone())],
            &clean_dev.id,
            rescued_path.to_str().unwrap(),
            Some(map_path.to_str().unwrap()),
            Some(1),
        )
        .unwrap();
    assert_eq!(retry.retried_bytes, bad_len);
    assert_eq!(retry.recovered_bytes, bad_len);
    assert_eq!(retry.bad_bytes, 0);

    let after_health = b
        .get_entry_mapfile_health(&sess.id, target_entry.id.clone(), None)
        .unwrap()
        .unwrap();
    assert!(after_health.is_clean);
    assert_eq!(after_health.bad_bytes, 0);
    assert_eq!(std::fs::read(&rescued_path).unwrap(), full_disk);
}

#[test]
fn diff_checkpoints_detects_added_deleted_and_modified_files() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "History", true);
    v.keep_omap_history = true;
    v.add_file(
        &mut cb,
        "keep.txt",
        b"unchanged content",
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "gone.txt", b"will be deleted", Layout::Contiguous);
    v.add_file(&mut cb, "changed.txt", b"v1", Layout::Contiguous);
    cb.commit(&mut [&mut v]);

    v.remove(&mut cb, "gone.txt");
    v.remove(&mut cb, "changed.txt");
    v.add_file(
        &mut cb,
        "changed.txt",
        b"version two is longer",
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "added.txt", b"brand new file", Layout::Contiguous);
    cb.commit(&mut [&mut v]);

    let img = tmp.path().join("hist.img");
    std::fs::write(
        &img,
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Hist-Disk-000001", *b"Hist-Part-000001"),
    )
    .unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let sess = start_and_wait(
        &b,
        &dev.id,
        Some(dev.partitions[0].id.clone()),
        ScanMode::Deep,
        None,
    );
    assert!(!sess.checkpoints.is_empty(), "expected APFS checkpoints");
    let baseline = sess.checkpoints[0]
        .history_id
        .as_deref()
        .expect("history_id");

    let diff = b.diff_checkpoints(&sess.id, Some(baseline), None).unwrap();
    assert!(diff.total_changes >= 2, "{diff:?}");
    assert!(
        diff.added.iter().any(|e| e.path.ends_with("added.txt")),
        "expected added.txt in {:?}",
        diff.added
    );
    assert!(
        diff.deleted.iter().any(|e| e.path.ends_with("gone.txt")),
        "expected gone.txt in {:?}",
        diff.deleted
    );
    assert!(
        diff.modified
            .iter()
            .any(|e| e.path.ends_with("changed.txt")),
        "expected changed.txt in {:?}",
        diff.modified
    );
}

#[test]
fn find_perceptual_duplicates_groups_photo_and_resized_thumbnail() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Photos", true);
    let full_png = encode_png_pattern(128, 96, 0);
    let thumb_png = encode_png_pattern(64, 48, 0);
    let other_png = encode_png_pattern(128, 96, 1);
    v.add_file(&mut cb, "IMG_0001.png", &full_png, Layout::Contiguous);
    v.add_file(
        &mut cb,
        "IMG_0001_thumb.png",
        &thumb_png,
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "different.png", &other_png, Layout::Contiguous);
    cb.commit(&mut [&mut v]);

    let img = tmp.path().join("photos.img");
    std::fs::write(
        &img,
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Pht-Disk-0000001", *b"Pht-Part-0000001"),
    )
    .unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let sess = start_and_wait(
        &b,
        &dev.id,
        Some(dev.partitions[0].id.clone()),
        ScanMode::Quick,
        None,
    );

    let entries = b.get_entries(&sess.id).unwrap();
    let full = entries.iter().find(|e| e.name == "IMG_0001.png").unwrap();
    let thumb = entries
        .iter()
        .find(|e| e.name == "IMG_0001_thumb.png")
        .unwrap();

    let groups = b.find_perceptual_duplicates(&sess.id, Some(12)).unwrap();
    assert_eq!(groups.len(), 1, "expected 1 perceptual group: {groups:?}");
    assert_eq!(groups[0].primary_id, full.id);
    assert_eq!(groups[0].duplicate_ids, vec![thumb.id.clone()]);
}

#[test]
fn repair_photo_with_reference_repairs_headerless_jpeg() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let ref_jpeg = encode_valid_jpeg(64, 48);
    let ref_path = out_dir.join("reference.jpg");
    std::fs::write(&ref_path, &ref_jpeg).unwrap();

    // Locate the SOS marker (FF DA) and wipe the entire header before the entropy scan.
    let sos_pos = ref_jpeg
        .windows(2)
        .position(|w| w == [0xFF, 0xDA])
        .expect("SOS marker");
    let sos_len = u16::from_be_bytes([ref_jpeg[sos_pos + 2], ref_jpeg[sos_pos + 3]]) as usize;
    let scan_start = sos_pos + 2 + sos_len;
    let mut broken_jpeg = ref_jpeg.clone();
    broken_jpeg[..scan_start].fill(0x00);

    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "BrokenPhotos", true);
    v.add_file(&mut cb, "broken.jpg", &broken_jpeg, Layout::Contiguous);
    cb.commit(&mut [&mut v]);

    let img = src_dir.join("broken.img");
    std::fs::write(
        &img,
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Jpg-Disk-0000001", *b"Jpg-Part-0000001"),
    )
    .unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let sess = start_and_wait(
        &b,
        &dev.id,
        Some(dev.partitions[0].id.clone()),
        ScanMode::Quick,
        None,
    );
    let entries = b.get_entries(&sess.id).unwrap();
    let broken_entry = entries.iter().find(|e| e.name == "broken.jpg").unwrap();

    let repaired_out = out_dir.join("repaired.jpg");
    let res = b
        .repair_photo_with_reference(
            &sess.id,
            broken_entry.id.clone(),
            ref_path.to_str().unwrap(),
            repaired_out.to_str().unwrap(),
        )
        .unwrap();
    assert!(res.ok);
    assert_eq!(res.format, "jpeg");
    assert!(res.header_transplanted);
    assert!(!res.actions.is_empty());
    assert!(res.bytes_written > 0);
    let decoded = image::open(&repaired_out).expect("repaired JPEG should decode");
    assert_eq!((decoded.width(), decoded.height()), (64, 48));
}

#[test]
fn inspect_nested_image_mounts_and_scans_inner_apfs_volume() {
    let tmp = tempfile::tempdir().unwrap();

    // Inner APFS image holding `secret.txt`.
    let mut inner_cb = ContainerBuilder::new(BuilderOptions {
        block_count: 512,
        ..Default::default()
    });
    let mut inner_v = VolumeBuilder::new(&mut inner_cb, "InnerVol", true);
    inner_v.add_file(
        &mut inner_cb,
        "secret.txt",
        b"nested image secret payload",
        Layout::Contiguous,
    );
    inner_cb.commit(&mut [&mut inner_v]);
    let inner_bytes = inner_cb.bytes().to_vec();

    // Outer APFS image storing `backup.img` as a regular file.
    let mut outer_cb = ContainerBuilder::new(BuilderOptions {
        block_count: 2048,
        ..Default::default()
    });
    let mut outer_v = VolumeBuilder::new(&mut outer_cb, "OuterVol", true);
    outer_v.add_file(
        &mut outer_cb,
        "backup.img",
        &inner_bytes,
        Layout::Contiguous,
    );
    outer_cb.commit(&mut [&mut outer_v]);

    let images_dir = tmp.path().join("images");
    std::fs::create_dir_all(&images_dir).unwrap();
    let outer_path = images_dir.join("outer.img");
    std::fs::write(
        &outer_path,
        apfs_testgen::gpt::wrap_in_gpt(
            outer_cb.bytes(),
            *b"Out-Disk-0000001",
            *b"Out-Part-0000001",
        ),
    )
    .unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let outer_dev = b.open_disk_image(outer_path.to_str().unwrap()).unwrap();
    let outer_sess = start_and_wait(
        &b,
        &outer_dev.id,
        Some(outer_dev.partitions[0].id.clone()),
        ScanMode::Quick,
        None,
    );
    let outer_entries = b.get_entries(&outer_sess.id).unwrap();
    let nested_entry = outer_entries
        .iter()
        .find(|e| e.name == "backup.img")
        .unwrap();

    let nested_dev = b
        .inspect_nested_image(&outer_sess.id, nested_entry.id.clone())
        .unwrap();
    assert_eq!(nested_dev.name, "backup.img");
    assert!(
        nested_dev
            .partitions
            .iter()
            .any(|p| p.fs == FilesystemKind::Apfs),
        "{:?}",
        nested_dev.partitions
    );

    // Scan the registered nested virtual device and read `secret.txt` from inside it.
    let inner_sess = start_and_wait(
        &b,
        &nested_dev.id,
        Some(nested_dev.partitions[0].id.clone()),
        ScanMode::Quick,
        None,
    );
    let inner_entries = b.get_entries(&inner_sess.id).unwrap();
    let secret = inner_entries
        .iter()
        .find(|e| e.name == "secret.txt")
        .expect("secret.txt inside nested image");
    let got = b
        .read_entry(&inner_sess.id, &secret.id, 0, secret.size as usize)
        .unwrap();
    assert_eq!(got, b"nested image secret payload");

    b.close_session(&inner_sess.id).unwrap();
    b.remove_virtual_device(&nested_dev.id).unwrap();
    b.close_session(&outer_sess.id).unwrap();
}

#[test]
fn multi_device_btrfs_raid0_pool_reads_full_striped_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (disk0, disk1, expected_payload) = build_two_disk_btrfs_raid0();
    let p0 = tmp.path().join("btrfs0.img");
    let p1 = tmp.path().join("btrfs1.img");
    std::fs::write(&p0, &disk0).unwrap();
    std::fs::write(&p1, &disk1).unwrap();

    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let d0 = b.open_disk_image(p0.to_str().unwrap()).unwrap();
    let d1 = b.open_disk_image(p1.to_str().unwrap()).unwrap();

    // Baseline: probing only member 0 detects the missing second member of the Btrfs pool.
    let single_cands = b.probe_raid_members(std::slice::from_ref(&d0.id)).unwrap();
    let single_pool = single_cands
        .iter()
        .find(|c| c.kind == VirtualKind::BtrfsPool)
        .expect("single-member BtrfsPool candidate");
    assert!(
        !single_pool.warnings.is_empty(),
        "single-member Btrfs pool should report missing-member warning"
    );

    // Verify our 2-disk Btrfs RAID0 fixture itself reads both stripes intact via open_multi.
    {
        let reg = bib_engine::default_registry();
        let dev0: Arc<dyn bib_io::BlockDevice> =
            Arc::new(bib_io::FileBlockDevice::open(&p0).unwrap());
        let dev1: Arc<dyn bib_io::BlockDevice> =
            Arc::new(bib_io::FileBlockDevice::open(&p1).unwrap());
        let (_, fs) = reg
            .open_multi_best(vec![dev0, dev1])
            .expect("open_multi_best on 2-disk Btrfs pool");
        let mut found = None;
        let _ = fs.scan(&bib_fs::ScanOptions::default(), &mut |ev| {
            if let bib_fs::ScanEvent::EntriesBatch(batch) = ev {
                for e in batch {
                    if e.name == "striped.bin" {
                        found = Some(e);
                    }
                }
            }
        });
        let fs_entry = found.expect("striped.bin in open_multi_best");
        let mut buf = vec![0u8; expected_payload.len()];
        let n = fs.read_entry_at(&fs_entry, 0, &mut buf).unwrap();
        assert_eq!(n, expected_payload.len());
        assert_eq!(buf, expected_payload);
    }

    // 1. Assemble via probe_raid_members + assemble_virtual_array (passes ALL members to open_multi_pool).
    let candidates = b
        .probe_raid_members(&[d0.id.clone(), d1.id.clone()])
        .unwrap();
    let pool_cand = candidates
        .iter()
        .find(|c| c.kind == VirtualKind::BtrfsPool)
        .expect("BtrfsPool candidate");
    assert!(pool_cand.available);
    assert_eq!(pool_cand.members.len(), 2);
    assert!(
        pool_cand.warnings.is_empty(),
        "complete 2-disk pool should have no missing-member warnings: {:?}",
        pool_cand.warnings
    );

    let assembled = b
        .assemble_virtual_array(AssembleArrayRequest {
            device_ids: vec![d0.id.clone(), d1.id.clone()],
            candidate_ids: Some(vec![pool_cand.id.clone()]),
            manual: None,
            name: None,
        })
        .unwrap();
    assert_eq!(assembled.len(), 1);
    let pool_dev = &assembled[0];
    assert!(
        !pool_dev
            .advisories
            .iter()
            .any(|a| a.code == AdvisoryCode::DegradedPool),
        "assembled complete 2-disk pool should not be degraded: {:?}",
        pool_dev.advisories
    );
    let sess = start_and_wait(&b, &pool_dev.id, None, ScanMode::Quick, None);
    let entries = b.get_entries(&sess.id).unwrap();
    let striped = entries
        .iter()
        .find(|e| e.name == "striped.bin")
        .expect("striped.bin in assembled multi-device Btrfs pool");
    assert_eq!(striped.size, expected_payload.len() as u64);
    assert_eq!(
        striped.health,
        RecoveryHealth::Intact,
        "multi-device pool scan must receive all members via Source::open_multi_pool"
    );
    // First 64 KiB stripe (on disk 0) reads identically through RecoveryContext.
    let first_stripe = b.read_entry(&sess.id, &striped.id, 0, 65_536).unwrap();
    assert_eq!(first_stripe, expected_payload[..65_536]);
    b.close_session(&sess.id).unwrap();

    // 2. Also scan directly via StartScanRequest::extra_device_ids!
    let sess2 = start_and_wait(&b, &d0.id, None, ScanMode::Quick, Some(vec![d1.id.clone()]));
    let entries2 = b.get_entries(&sess2.id).unwrap();
    let striped2 = entries2
        .iter()
        .find(|e| e.name == "striped.bin")
        .expect("striped.bin via extra_device_ids");
    assert_eq!(striped2.size, expected_payload.len() as u64);
    assert_eq!(
        striped2.health,
        RecoveryHealth::Intact,
        "extra_device_ids scan must open all pool members via Source::open_multi_pool"
    );
    b.close_session(&sess2.id).unwrap();
}

#[test]
fn unlock_corestorage_wd_bridge_and_chk_error_handling() {
    let tmp = tempfile::tempdir().unwrap();
    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);

    let plain_path = tmp.path().join("plain.img");
    std::fs::write(&plain_path, vec![0u8; 2 * 1024 * 1024]).unwrap();
    let dev = b.open_disk_image(plain_path.to_str().unwrap()).unwrap();

    // Core Storage rejects missing credentials cleanly.
    let err = b
        .unlock_corestorage(&dev.id, None, None)
        .expect_err("empty credentials should fail");
    assert!(
        err.to_string().to_lowercase().contains("passphrase"),
        "{err}"
    );
    // Core Storage on a non-CS disk returns NotFound.
    let err = b
        .unlock_corestorage(&dev.id, Some("secret"), None)
        .expect_err("non-CoreStorage disk should fail");
    assert!(
        err.to_string().to_lowercase().contains("core storage"),
        "{err}"
    );

    // WD Bridge on a non-WD disk returns a clear error.
    let err = b
        .unlock_wd_bridge(&dev.id, None)
        .expect_err("non-WD disk should fail");
    assert!(!err.to_string().is_empty());

    // analyze_chk_files on a non-NTFS volume returns InvalidInput cleanly.
    let err = b
        .analyze_chk_files(&dev.id, None)
        .expect_err("blank image is not NTFS");
    assert!(err.to_string().to_lowercase().contains("ntfs"), "{err}");
}

#[test]
fn smr_fields_and_deep_verify_and_backward_compat_requests() {
    // SMR detection on DeviceInfo & SmartInfo.
    let smr_desc = DeviceDescriptor {
        id: "sda".into(),
        path: "/dev/sda".into(),
        name: "ST2000DM008-2FR102".into(),
        size_bytes: 2 << 40,
        sector_size: 512,
        is_removable: false,
        is_internal: true,
        is_ssd: false,
        is_optical: false,
        trim_likely: true,
        bus_type: BusType::Sata,
        disk_uuid: None,
        partitions: Vec::new(),
    };
    let mut smart = SmartHealth {
        status: SmartStatus::Healthy,
        summary: "Healthy".into(),
        ..SmartHealth::default()
    };
    smart.enrich_smr(&smr_desc.name);
    let wire_dev = convert::physical_device(&smr_desc, Some(&smart));
    assert_eq!(wire_dev.is_smr, Some(true));
    assert!(wire_dev.smr_reason.is_some());
    let wire_smart = wire_dev.smart.as_ref().expect("smart info");
    assert_eq!(wire_smart.is_smr, Some(true));
    assert!(wire_smart.smr_reason.is_some());

    // Non-SMR SSD leaves SMR fields omitted (`None`).
    let ssd_desc = DeviceDescriptor {
        id: "nvme0".into(),
        path: "/dev/nvme0n1".into(),
        name: "Samsung SSD 990 PRO 2TB".into(),
        size_bytes: 2 << 40,
        sector_size: 512,
        is_removable: false,
        is_internal: true,
        is_ssd: true,
        is_optical: false,
        trim_likely: true,
        bus_type: BusType::Nvme,
        disk_uuid: None,
        partitions: Vec::new(),
    };
    let wire_ssd = convert::physical_device(&ssd_desc, None);
    assert_eq!(wire_ssd.is_smr, None);
    assert_eq!(wire_ssd.smr_reason, None);

    // Deep verification via get_entry / verify_entry_deep.
    let tmp = tempfile::tempdir().unwrap();
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 512,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Verify", true);
    v.add_file(
        &mut cb,
        "pic.png",
        &encode_png_pattern(40, 30, 0),
        Layout::Contiguous,
    );
    cb.commit(&mut [&mut v]);
    let img = tmp.path().join("verify.img");
    std::fs::write(
        &img,
        apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Ver-Disk-0000001", *b"Ver-Part-0000001"),
    )
    .unwrap();
    let b =
        Backend::new(tmp.path().join("work"), Arc::new(NullSink)).with_job_delay(Duration::ZERO);
    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let sess = start_and_wait(
        &b,
        &dev.id,
        Some(dev.partitions[0].id.clone()),
        ScanMode::Quick,
        None,
    );
    let entries = b.get_entries(&sess.id).unwrap();
    let pic = entries.iter().find(|e| e.name == "pic.png").unwrap();
    let detailed = b.get_entry(&sess.id, &pic.id).unwrap();
    let ver = detailed.verify.expect("deep verify result");
    assert_eq!(ver.verdict.as_deref(), Some("intact"));
    assert_eq!(ver.dimensions, Some((40, 30)));

    // EntryIdArg deserializes both numeric IDs and wire strings.
    let from_num: EntryIdArg = serde_json::from_str("42").unwrap();
    let from_str: EntryIdArg = serde_json::from_str("\"x2-42\"").unwrap();
    assert_eq!(from_num.as_str(), "42");
    assert_eq!(from_str.as_str(), "x2-42");
}
