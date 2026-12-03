//! The LZFSE decoder against streams produced by Apple's own encoder
//! (`compression_tool -encode -a lzfse` on macOS 27.2): a `bvx2` block (compressed
//! literals and matches), a `bvxn` block (LZVN, used by the encoder for small inputs)
//! and a `bvx-` block (incompressible data).
//!
//! The inputs were generated with Python on the Mac; their SHA-256 digests are recorded
//! here, and the 64 KiB text input is regenerated exactly.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fs_apfs::decmpfs::{decode_unit, Compression};
use fs_apfs::lzfse;
use sha2::{Digest, Sha256};

fn hex(d: &[u8]) -> String {
    Sha256::digest(d)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `b"".join(("line %05d: the quick brown fox jumps over the lazy dog %d\n" % (i, i*i % 97)).encode() for i in range(1200))[:65536]`
fn text64k() -> Vec<u8> {
    let mut s = Vec::new();
    for i in 0..1200u64 {
        s.extend_from_slice(
            format!(
                "line {i:05}: the quick brown fox jumps over the lazy dog {}\n",
                i * i % 97
            )
            .as_bytes(),
        );
    }
    s.truncate(65536);
    s
}

const VECTORS: &[(&str, &[u8], usize, &str)] = &[
    (
        "text64k (bvx2)",
        include_bytes!("data/text64k.lzfse"),
        65536,
        "f1a069ce577ce8a36e4dc19cb32a7cf97022a4b3b0eb6ea2d1e81bfb3ea65fed",
    ),
    (
        "mixed20k (bvx2)",
        include_bytes!("data/mixed20k.lzfse"),
        20000,
        "dfa314ebc950ac5f4ecf5fe454c921ca7707cda5dc62e06deba4282d6185f3fc",
    ),
    (
        "small (bvxn)",
        include_bytes!("data/small.lzfse"),
        1000,
        "a3d37c0b61d08d0b1e639f24cef9dd380633ff77886b63652ab5956e5ef13fd4",
    ),
    (
        "rand1k (bvx-)",
        include_bytes!("data/rand1k.lzfse"),
        1000,
        "1b31beaf84012a063348da1c7d6c8ccaacee8ffccc78858cba0c842c3348e5e6",
    ),
];

#[test]
fn apple_encoded_streams_decode_exactly() {
    for (name, data, len, sha) in VECTORS {
        let out = lzfse::decode(data, *len).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&hex(&out), sha, "{name}");
        // Through decmpfs, as an inline (type 11) and a resource-fork (type 12) unit.
        for kind in [Compression::LzfseInline, Compression::LzfseResource] {
            assert_eq!(decode_unit(kind, data, *len).unwrap(), out, "{name}");
        }
        // Wrong expected sizes are rejected.
        assert!(lzfse::decode(data, len - 1).is_err(), "{name}");
        assert!(lzfse::decode(data, len + 1).is_err(), "{name}");
    }
    assert_eq!(
        lzfse::decode(VECTORS[0].1, 65536).unwrap(),
        text64k(),
        "regenerated input matches byte for byte"
    );
}

#[test]
fn damaged_apple_streams_fail_cleanly() {
    for (name, data, len, _) in VECTORS {
        for cut in (0..data.len()).step_by(7) {
            let _ = lzfse::decode(&data[..cut], *len);
        }
        let mut x = 0x9E37_79B9u32;
        for _ in 0..2000 {
            let mut d = data.to_vec();
            for _ in 0..1 + x % 4 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let i = (x as usize) % d.len();
                d[i] ^= (x >> 8) as u8 | 1;
            }
            let r = lzfse::decode(&d, *len);
            if let Ok(out) = r {
                assert_eq!(out.len(), *len, "{name}");
            }
        }
    }
}
