//! Reads real Apple disk images made by `hdiutil`.
//!
//! Set `BIB_DMG_REAL_DIR` to a directory holding `payload.cdr` (any raw image) and the
//! output of `hdiutil convert payload.cdr -format <F> -o <F>.dmg` for
//! `F` in `UDZO UDBZ ULFO UDCO UDRO UDRW ULMO`. Skipped (with a note) when unset.
//! Images are never committed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::PathBuf;

use bib_io::{open_image, ImageFormat};

#[test]
fn reads_hdiutil_images_byte_for_byte() {
    let Some(dir) = std::env::var_os("BIB_DMG_REAL_DIR").map(PathBuf::from) else {
        eprintln!("BIB_DMG_REAL_DIR not set; skipping real DMG test");
        return;
    };
    let payload = std::fs::read(dir.join("payload.cdr")).unwrap();
    for (name, format, readable) in [
        ("UDZO.dmg", ImageFormat::UdifDmg, true),  // zlib
        ("UDBZ.dmg", ImageFormat::UdifDmg, true),  // bzip2
        ("ULFO.dmg", ImageFormat::UdifDmg, true),  // LZFSE
        ("UDCO.dmg", ImageFormat::UdifDmg, true),  // ADC
        ("UDRO.dmg", ImageFormat::UdifDmg, true),  // raw, read-only
        ("UDRW.dmg", ImageFormat::Raw, true),      // read/write: plain bytes, no trailer
        ("ULMO.dmg", ImageFormat::UdifDmg, false), // LZMA: clean Unsupported error
    ] {
        let path = dir.join(name);
        if !path.exists() {
            eprintln!("{name}: missing, skipped");
            continue;
        }
        let (dev, got) = open_image(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got, format, "{name}");
        assert!(dev.len() >= payload.len() as u64, "{name}: too short");
        let mut buf = vec![0u8; payload.len()];
        let res = dev.read_exact_at(0, &mut buf);
        if readable {
            res.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(buf == payload, "{name}: bytes differ");
            let mut odd = vec![0u8; 70_001];
            dev.read_exact_at(1_048_570, &mut odd).unwrap();
            assert!(
                odd == payload[1_048_570..1_048_570 + 70_001],
                "{name}: unaligned read"
            );
        } else {
            assert_eq!(
                res.unwrap_err().kind(),
                std::io::ErrorKind::Unsupported,
                "{name}"
            );
        }
        eprintln!("ok: {name}");
    }
}
