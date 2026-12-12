//! Bounded Zstandard decoding on top of the pure-Rust `ruzstd` crate.
//!
//! Every helper bounds both the decoded output (`max_len`) and the decoder's window
//! (`max_window`), so a hostile frame cannot make the caller allocate more than it asked
//! for. Concatenated frames are decoded in order, skippable frames are skipped and
//! trailing zero padding (as left by filesystems that round compressed extents up to a
//! sector) ends the stream cleanly.
//!
//! [`decode`] / [`decode_exact`] are strict (any damage is an
//! [`std::io::ErrorKind::InvalidData`] error); [`decode_partial`] keeps whatever decoded
//! before the damage, which is what a recovery tool wants for a partly overwritten
//! extent; [`frame_reader`] streams one frame through [`std::io::Read`].

use std::io::{self, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::StreamingDecoder;

use super::{CorruptExt, Error, Result};

/// Default largest window accepted from a frame header (128 MiB: the zstd format's
/// `--long` ceiling, used by ZFS and bcachefs). Btrfs never exceeds 8 MiB.
pub const DEFAULT_MAX_WINDOW: u64 = 1 << 27;

/// Most frames decoded from one input (each frame costs at least a few bytes, so this
/// only stops pathological inputs made of thousands of empty frames).
pub const MAX_FRAMES: usize = 1 << 16;

/// The outcome of [`decode_partial`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Partial {
    /// Everything decoded (at most `max_len` bytes).
    pub data: Vec<u8>,
    /// `true` when every frame decoded cleanly and the output fit in `max_len`.
    pub complete: bool,
    /// Why decoding stopped early, if it did.
    pub error: Option<String>,
}

/// Decodes every frame of `src` into at most `max_len` bytes (window up to
/// [`DEFAULT_MAX_WINDOW`]). Damage, or output beyond `max_len`, is an error.
pub fn decode(src: &[u8], max_len: usize) -> Result<Vec<u8>> {
    decode_with_window(src, max_len, DEFAULT_MAX_WINDOW)
}

/// [`decode`] with an explicit window limit.
pub fn decode_with_window(src: &[u8], max_len: usize, max_window: u64) -> Result<Vec<u8>> {
    let p = decode_partial(src, max_len, max_window);
    match p.error {
        Some(e) => Err(Error::corrupt(format!("zstd: {e}"))),
        None => Ok(p.data),
    }
}

/// Decodes `src`, which must expand to exactly `expected_len` bytes.
pub fn decode_exact(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let out = decode(src, expected_len)?;
    if out.len() != expected_len {
        return Err(Error::corrupt(format!(
            "zstd: decoded {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// Decodes as much of `src` as possible into at most `max_len` bytes. Never fails:
/// damage sets `complete = false` and records the reason, keeping the bytes decoded
/// before it.
pub fn decode_partial(src: &[u8], max_len: usize, max_window: u64) -> Partial {
    let mut input: &[u8] = src;
    let mut out: Vec<u8> = Vec::new();
    let mut frames = 0usize;
    let fail = |mut data: Vec<u8>, msg: String| {
        data.truncate(max_len);
        Partial {
            data,
            complete: false,
            error: Some(msg),
        }
    };
    while !input.is_empty() {
        if frames > 0 && input.iter().all(|&b| b == 0) {
            break; // zero padding after the last frame
        }
        if frames >= MAX_FRAMES {
            return fail(out, format!("more than {MAX_FRAMES} frames"));
        }
        frames += 1;
        match StreamingDecoder::new_with_max_window_size(&mut input, max_window) {
            Ok(dec) => {
                let room = max_len.saturating_sub(out.len());
                let mut limited = dec.take((room as u64).saturating_add(1));
                if let Err(e) = limited.read_to_end(&mut out) {
                    return fail(out, e.to_string());
                }
                if out.len() > max_len {
                    return fail(out, format!("output exceeds the {max_len}-byte limit"));
                }
            }
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                let skip = usize::try_from(length).unwrap_or(usize::MAX);
                let Some(rest) = input.get(skip..) else {
                    return fail(out, "truncated skippable frame".into());
                };
                input = rest;
            }
            Err(e) => return fail(out, e.to_string()),
        }
    }
    Partial {
        data: out,
        complete: true,
        error: None,
    }
}

/// A streaming reader over the first frame of `source`, with the window bounded by
/// `max_window`. Bound the output yourself (e.g. with [`Read::take`]).
pub fn frame_reader<'a, R: Read + 'a>(source: R, max_window: u64) -> Result<impl Read + 'a> {
    StreamingDecoder::new_with_max_window_size(source, max_window)
        .map_err(|e| io::Error::corrupt(format!("zstd frame header: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn compress(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    #[test]
    fn frames_padding_skippable_and_bounds() {
        let a: Vec<u8> = (0..50_000u32).map(|i| (i % 7) as u8).collect();
        let b = b"second frame".to_vec();
        let mut src = compress(&a);
        // A skippable frame between the two.
        src.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        src.extend_from_slice(&3u32.to_le_bytes());
        src.extend_from_slice(b"xyz");
        src.extend_from_slice(&compress(&b));
        src.extend_from_slice(&[0u8; 100]);
        let mut both = a.clone();
        both.extend_from_slice(&b);
        assert_eq!(decode(&src, 1 << 20).unwrap(), both);
        assert_eq!(decode_exact(&src, both.len()).unwrap(), both);
        assert!(decode_exact(&src, both.len() + 1).is_err());
        // Too small a bound fails strictly but keeps a prefix in partial mode.
        assert!(decode(&src, 1000).is_err());
        let p = decode_partial(&src, 1000, DEFAULT_MAX_WINDOW);
        assert!(!p.complete);
        assert_eq!(p.data, a[..1000]);
        // Damage after the first frame keeps the first frame.
        let first = compress(&a);
        let mut damaged = first.clone();
        damaged.extend_from_slice(b"garbage!");
        let p = decode_partial(&damaged, 1 << 20, DEFAULT_MAX_WINDOW);
        assert!(!p.complete);
        assert_eq!(p.data, a);
        // Streaming reader.
        let mut r = frame_reader(&first[..], DEFAULT_MAX_WINDOW).unwrap();
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        assert_eq!(v, a);
    }

    #[test]
    fn hostile_inputs_fail_cleanly() {
        for bad in [
            &[][..],
            &[0x28, 0xB5, 0x2F, 0xFD][..],
            &[0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF][..],
            b"not zstd at all",
        ] {
            let _ = decode(bad, 1 << 20);
            let _ = decode_partial(bad, 1 << 20, 1 << 20);
        }
        assert!(decode(b"not zstd", 100).is_err());
        assert_eq!(decode(&[], 100).unwrap(), Vec::<u8>::new());
    }
}
