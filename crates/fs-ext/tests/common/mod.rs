//! Shared helpers of the fs-ext integration tests: the e2fsprogs-built fixture images
//! (`tests/fixtures/generate.sh`).
//!
//! The images are built on first use into the cargo target directory (about a second;
//! rebuilt when the script changes) and are never committed. Without `mkfs.ext4`,
//! `debugfs`, `e2fsck` and `python3` the image tests are skipped, unless
//! `BIB_EXT_REQUIRE_FIXTURES=1` (set it in CI), in which case they fail.
//! `BIB_EXT_FIXTURES=DIR` uses images generated elsewhere.
#![allow(dead_code, clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

static FIXTURES: OnceLock<Option<PathBuf>> = OnceLock::new();

/// The generated fixture directory, building it when missing or stale.
pub fn fixtures() -> Option<&'static Path> {
    FIXTURES
        .get_or_init(|| {
            if let Ok(dir) = std::env::var("BIB_EXT_FIXTURES") {
                return Some(PathBuf::from(dir));
            }
            let script =
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/generate.sh");
            let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fs-ext-fixtures");
            let stamp = sha(&std::fs::read(&script).unwrap());
            let stamp_file = out.join("generate.sh.sha256");
            if out.join("manifest.tsv").is_file()
                && std::fs::read_to_string(&stamp_file).ok().as_deref() == Some(stamp.as_str())
            {
                return Some(out);
            }
            let status = Command::new("bash").arg(&script).arg(&out).status();
            match status {
                Ok(s) if s.success() => {
                    std::fs::write(&stamp_file, &stamp).unwrap();
                    Some(out)
                }
                other => {
                    let required = std::env::var("BIB_EXT_REQUIRE_FIXTURES").as_deref() == Ok("1");
                    assert!(!required, "fixture generation failed: {other:?}");
                    eprintln!("skipping ext image tests: fixture generation failed ({other:?})");
                    None
                }
            }
        })
        .as_deref()
}

/// Returns early from a test when the fixtures cannot be generated.
macro_rules! need_fixtures {
    () => {
        if $crate::common::fixtures().is_none() {
            return;
        }
    };
}

pub fn fixture_dir() -> &'static Path {
    fixtures().expect("fixtures were checked with need_fixtures!")
}

pub fn image(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(format!("{name}.img"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Lowercase hex SHA-256.
pub fn sha(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
