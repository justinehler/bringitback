//! OpenPGP data: binary packet streams (`.gpg`, `.pgp`, `.sig`) and
//! ASCII-armored blocks (`.asc`).
//!
//! A binary stream must start with a fully validated key, signature or
//! session-key packet whose algorithm-specific fields (MPIs, OIDs, S2K
//! specifiers) fill the packet exactly. The walker then follows packet
//! headers (old and new format, including partial body lengths) until the
//! next byte is not a packet, and requires the stream to be coherent: an
//! encrypted message needs its encrypted data packet, a key needs a user ID
//! or subkey. Armored blocks run from `-----BEGIN PGP <label>-----` to the
//! matching `-----END PGP <label>-----` line.

use super::{Detection, Detector, Format, Lead};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};

pub(crate) struct Pgp;

const ENCRYPTED: Format = Format::new(FileCategory::Document, "gpg", "application/pgp-encrypted");
const KEYS: Format = Format::new(FileCategory::Document, "gpg", "application/pgp-keys");
const SIGNATURE: Format = Format::new(FileCategory::Document, "sig", "application/pgp-signature");
const ARMOR_MSG: Format = Format::new(FileCategory::Document, "asc", "application/pgp-encrypted");
const ARMOR_KEY: Format = Format::new(FileCategory::Document, "asc", "application/pgp-keys");
const ARMOR_SIG: Format = Format::new(FileCategory::Document, "asc", "application/pgp-signature");

const MAX_PACKETS: usize = 1 << 20;
/// First packets are small; anything larger is not a header packet.
const MAX_FIRST_PACKET: u64 = 64 * 1024;

/// Lead bytes of the accepted first packets (tags 1, 2, 3, 5, 6) in old
/// format (length types 0-2) and new format, plus `-` for armor.
const LEADS: &[u8] = &[
    0x84, 0x85, 0x86, 0x88, 0x89, 0x8A, 0x8C, 0x8D, 0x8E, 0x94, 0x95, 0x96, 0x98, 0x99, 0x9A, 0xC1,
    0xC2, 0xC3, 0xC5, 0xC6, b'-',
];

/// A packet header: tag, header length, body length (`None` when the body
/// runs to the end of the data), and whether the length is partial.
#[derive(Debug, Clone, Copy)]
struct Header {
    tag: u8,
    hlen: u64,
    len: Option<u64>,
    partial: bool,
}

fn new_len(src: &mut Src<'_>, at: u64) -> Option<(u64, u64, bool)> {
    let b0 = u64::from(src.u8(at)?);
    Some(match b0 {
        0..=191 => (1, b0, false),
        192..=223 => (
            2,
            ((b0 - 192) << 8) + u64::from(src.u8(at + 1)?) + 192,
            false,
        ),
        255 => (5, u64::from(src.be32(at + 1)?), false),
        _ => (1, 1u64 << (b0 & 0x1F), true),
    })
}

fn header(src: &mut Src<'_>, at: u64) -> Option<Header> {
    let b = src.u8(at)?;
    if b & 0x80 == 0 {
        return None;
    }
    if b & 0x40 != 0 {
        let tag = b & 0x3F;
        let (n, len, partial) = new_len(src, at + 1)?;
        if partial && !matches!(tag, 8 | 9 | 11 | 18 | 20) {
            return None;
        }
        Some(Header {
            tag,
            hlen: 1 + n,
            len: Some(len),
            partial,
        })
    } else {
        let tag = (b >> 2) & 0x0F;
        let (n, len) = match b & 3 {
            0 => (1, u64::from(src.u8(at + 1)?)),
            1 => (2, u64::from(src.be16(at + 1)?)),
            2 => (4, u64::from(src.be32(at + 1)?)),
            _ => (0, u64::MAX),
        };
        Some(Header {
            tag,
            hlen: 1 + n,
            len: (n > 0).then_some(len),
            partial: false,
        })
    }
}

fn pk_algo(a: u8) -> bool {
    matches!(a, 1..=3 | 16..=19 | 22 | 25..=28)
}

/// Bytes taken by an MPI at `p` within `body`.
fn mpi(body: &[u8], p: usize) -> Option<usize> {
    let bits = usize::from(u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]));
    let n = 2 + bits.div_ceil(8);
    (bits > 0 && p + n <= body.len()).then_some(n)
}

/// Bytes taken by a length-prefixed OID at `p`.
fn oid(body: &[u8], p: usize) -> Option<usize> {
    let n = usize::from(*body.get(p)?);
    (matches!(n, 3..=10) && p + 1 + n <= body.len()).then_some(1 + n)
}

/// Parses the algorithm-specific public key material; returns its length.
fn key_material(algo: u8, body: &[u8], mut p: usize) -> Option<usize> {
    let start = p;
    match algo {
        1..=3 => {
            p += mpi(body, p)?;
            p += mpi(body, p)?;
        }
        16 | 20 => {
            for _ in 0..3 {
                p += mpi(body, p)?;
            }
        }
        17 => {
            for _ in 0..4 {
                p += mpi(body, p)?;
            }
        }
        19 | 22 => {
            p += oid(body, p)?;
            p += mpi(body, p)?;
        }
        18 => {
            p += oid(body, p)?;
            p += mpi(body, p)?;
            let kdf = usize::from(*body.get(p)?);
            if kdf != 3 || p + 1 + kdf > body.len() {
                return None;
            }
            p += 1 + kdf;
        }
        25 => p += 32,
        26 => p += 57,
        27 => p += 32,
        28 => p += 57,
        _ => return None,
    }
    (p <= body.len()).then_some(p - start)
}

/// Largest plausible first packet of each type.
fn max_first_len(tag: u8) -> u64 {
    match tag {
        1 => 2100,
        3 => 96,
        6 => 4096,
        _ => 8192,
    }
}

/// Validates the fixed leading fields of a first packet from `head` alone.
fn quick_valid(tag: u8, b: &[u8]) -> bool {
    let at = |i: usize| b.get(i).copied();
    match tag {
        1 => at(0) == Some(3) && at(9).is_some_and(pk_algo),
        3 => at(0) == Some(4) && at(1).is_some_and(|a| matches!(a, 1..=4 | 7..=13)),
        5 | 6 => at(0) == Some(4) && at(5).is_some_and(pk_algo),
        2 => {
            at(0) == Some(4)
                && at(2).is_some_and(pk_algo)
                && at(3).is_some_and(|h| matches!(h, 1..=3 | 8..=11))
        }
        _ => false,
    }
}

/// Validates the body of the first packet.
fn first_packet_valid(tag: u8, body: &[u8]) -> bool {
    match tag {
        // Public-key encrypted session key, version 3.
        1 => {
            if body.len() < 12 || body[0] != 3 || !pk_algo(body[9]) {
                return false;
            }
            let rest = 10;
            match body[9] {
                1 | 2 => mpi(body, rest) == Some(body.len() - rest),
                16 | 20 => mpi(body, rest)
                    .and_then(|a| mpi(body, rest + a).map(|b| a + b))
                    .is_some_and(|n| rest + n == body.len()),
                18 => mpi(body, rest).is_some_and(|a| {
                    body.get(rest + a)
                        .is_some_and(|&k| rest + a + 1 + usize::from(k) == body.len())
                }),
                _ => false,
            }
        }
        // Symmetric-key encrypted session key, version 4.
        3 => {
            if body.len() < 4 || body[0] != 4 || !matches!(body[1], 1..=4 | 7..=13) {
                return false;
            }
            let s2k = match body[2] {
                0 => 2,
                1 => 10,
                3 => 11,
                _ => return false,
            };
            if !matches!(body[3], 1..=3 | 8..=11) {
                return false;
            }
            let rest = body.len().checked_sub(2 + s2k);
            // An optional encrypted session key follows (algo + key).
            rest.is_some_and(|r| r == 0 || (17..=65).contains(&r))
        }
        // Public key: version 4 (time, algorithm, key material).
        6 | 5 => {
            if body.len() < 8 || body[0] != 4 || !pk_algo(body[5]) {
                return false;
            }
            let Some(n) = key_material(body[5], body, 6) else {
                return false;
            };
            // Public keys end exactly; secret keys continue with S2K usage.
            if tag == 6 {
                6 + n == body.len()
            } else {
                6 + n < body.len() && matches!(body[6 + n], 0 | 253..=255)
            }
        }
        // Signature, version 4.
        2 => {
            if body.len() < 12 || body[0] != 4 || !pk_algo(body[2]) {
                return false;
            }
            if !matches!(body[1], 0x00..=0x02 | 0x10..=0x13 | 0x18 | 0x19 | 0x1F | 0x20 | 0x28 | 0x30 | 0x40 | 0x50)
                || !matches!(body[3], 1..=3 | 8..=11)
            {
                return false;
            }
            let hashed = usize::from(u16::from_be_bytes([body[4], body[5]]));
            let u = 6 + hashed;
            let Some(&[a, b]) = body.get(u..u + 2) else {
                return false;
            };
            let unhashed = usize::from(u16::from_be_bytes([a, b]));
            let mut p = u + 2 + unhashed + 2;
            if p > body.len() {
                return false;
            }
            match body[2] {
                1..=3 => mpi(body, p).is_some_and(|n| p + n == body.len()),
                17 | 19 | 22 => {
                    let Some(a) = mpi(body, p) else {
                        return false;
                    };
                    p += a;
                    mpi(body, p).is_some_and(|n| p + n == body.len())
                }
                27 => p + 64 == body.len(),
                28 => p + 114 == body.len(),
                _ => false,
            }
        }
        _ => false,
    }
}

fn armor(src: &mut Src<'_>, head: &[u8]) -> Option<Detection> {
    const BEGIN: &[u8] = b"-----BEGIN PGP ";
    if !head.starts_with(BEGIN) {
        return None;
    }
    let rest = &head[BEGIN.len()..];
    let close = rest.windows(5).position(|w| w == b"-----")?;
    let label = &rest[..close];
    let (format, end_label): (Format, &[u8]) = match label {
        b"MESSAGE" => (ARMOR_MSG, b"MESSAGE"),
        b"PUBLIC KEY BLOCK" => (ARMOR_KEY, b"PUBLIC KEY BLOCK"),
        b"PRIVATE KEY BLOCK" => (ARMOR_KEY, b"PRIVATE KEY BLOCK"),
        b"SIGNATURE" => (ARMOR_SIG, b"SIGNATURE"),
        b"SIGNED MESSAGE" => (ARMOR_SIG, b"SIGNATURE"),
        _ => return None,
    };
    let line_end = BEGIN.len() + close + 5;
    if !matches!(head.get(line_end), Some(b'\n' | b'\r')) {
        return None;
    }
    // ASCII-armored PGP blocks contain only printable ASCII headers and Base64 lines.
    // Reject binary false positives immediately without scanning forward.
    if head[line_end..]
        .iter()
        .any(|&b| !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')))
    {
        return None;
    }
    let mut needle = b"-----END PGP ".to_vec();
    needle.extend_from_slice(end_label);
    needle.extend_from_slice(b"-----");
    let limit = src.limit();
    let Some(at) = src.find_budgeted(line_end as u64, limit, &needle) else {
        return format.partial(limit);
    };
    let mut end = at + needle.len() as u64;
    if src.u8(end) == Some(b'\r') {
        end += 1;
    }
    if src.u8(end) == Some(b'\n') {
        end += 1;
    }
    format.validated(end, Confidence::High)
}

fn header_from_slice(head: &[u8]) -> Option<Header> {
    let b = *head.first()?;
    if b & 0x80 == 0 {
        return None;
    }
    if b & 0x40 != 0 {
        let tag = b & 0x3F;
        let b0 = u64::from(*head.get(1)?);
        let (n, len, partial) = match b0 {
            0..=191 => (1, b0, false),
            192..=223 => (2, ((b0 - 192) << 8) + u64::from(*head.get(2)?) + 192, false),
            255 => {
                let s = head.get(2..6)?;
                (
                    5,
                    u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])),
                    false,
                )
            }
            _ => (1, 1u64 << (b0 & 0x1F), true),
        };
        if partial && !matches!(tag, 8 | 9 | 11 | 18 | 20) {
            return None;
        }
        Some(Header {
            tag,
            hlen: 1 + n,
            len: Some(len),
            partial,
        })
    } else {
        let tag = (b >> 2) & 0x0F;
        let (n, len) = match b & 3 {
            0 => (1, u64::from(*head.get(1)?)),
            1 => {
                let s = head.get(1..3)?;
                (2, u64::from(u16::from_be_bytes([s[0], s[1]])))
            }
            2 => {
                let s = head.get(1..5)?;
                (4, u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
            }
            _ => (0, u64::MAX),
        };
        Some(Header {
            tag,
            hlen: 1 + n,
            len: (n > 0).then_some(len),
            partial: false,
        })
    }
}

impl Detector for Pgp {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Pgp
    }

    fn lead(&self) -> Lead<'_> {
        // Twenty possible first bytes, probed only at block boundaries (see
        // `aligned_only`) so unaligned scans stay fast. OpenPGP files start
        // on a block like any other file.
        Lead::Bytes(LEADS)
    }

    fn aligned_only(&self) -> bool {
        true
    }

    fn probe(&self, head: &[u8]) -> bool {
        let Some(&b0) = head.first() else {
            return false;
        };
        if !LEADS.contains(&b0) {
            return false;
        }
        if b0 == b'-' {
            return head.starts_with(b"-----BEGIN PGP ");
        }
        let Some(first) = header_from_slice(head) else {
            return false;
        };
        if !matches!(first.tag, 1 | 2 | 3 | 5 | 6) || first.partial {
            return false;
        }
        let Some(len) = first.len else {
            return false;
        };
        if !(4..=max_first_len(first.tag)).contains(&len) {
            return false;
        }
        head.get(first.hlen as usize..)
            .is_some_and(|q| quick_valid(first.tag, q))
    }

    fn categories(&self) -> &'static [FileCategory] {
        &[FileCategory::Document]
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        if !self.probe(head) {
            return None;
        }
        if head.first() == Some(&b'-') {
            return armor(src, head);
        }
        let first = header(src, 0)?;
        if !matches!(first.tag, 1 | 2 | 3 | 5 | 6) || first.partial {
            return None;
        }
        let len = first.len?;
        if !(4..=max_first_len(first.tag)).contains(&len) {
            return None;
        }
        // Cheap checks on the bytes already in `head` before reading on.
        let quick = head.get(first.hlen as usize..)?;
        if !quick_valid(first.tag, quick) {
            return None;
        }
        let body = src.bytes(first.hlen, len as usize)?;
        if !first_packet_valid(first.tag, &body) {
            return None;
        }

        let limit = src.limit();
        let mut pos = first.hlen + len;
        let kind = Stream::of(first.tag);
        let mut packets = 1usize;
        let mut has_user = false;
        loop {
            if packets >= MAX_PACKETS || (packets.is_multiple_of(4096) && src.cancelled()) {
                return None;
            }
            let Some(h) = header(src, pos) else {
                break;
            };
            if !kind.allows(h.tag) {
                break;
            }
            let data_packet = matches!(h.tag, 9 | 18 | 20);
            let Some(mut body_len) = h.len else {
                // Indeterminate length: the packet runs to the end.
                return (data_packet || has_user).then(|| kind.format().partial(limit))?;
            };
            let mut p = pos + h.hlen;
            if !data_packet {
                // Every non-data packet is validated before it is accepted.
                if h.partial || body_len > MAX_FIRST_PACKET {
                    break;
                }
                let Some(body) = src.bytes(p, body_len as usize) else {
                    break;
                };
                if !packet_valid(h.tag, &body) {
                    break;
                }
                has_user |= matches!(h.tag, 13 | 14 | 17);
                pos = p + body_len;
                packets += 1;
                continue;
            }
            // Partial body lengths chain until a definite length.
            let mut partial = h.partial;
            let mut parts = 0;
            while partial {
                p = p.checked_add(body_len)?;
                if p >= limit {
                    return kind.format().partial(limit);
                }
                let (n, l, more) = new_len(src, p)?;
                p += n;
                body_len = l;
                partial = more;
                parts += 1;
                if parts > 1 << 22 {
                    return None;
                }
            }
            let next = p.checked_add(body_len)?;
            if next > limit {
                return kind.format().partial(limit);
            }
            // The encrypted data packet ends a message.
            return kind.format().validated(next, Confidence::High);
        }
        match kind {
            Stream::Message => None,
            Stream::Keys if !has_user => None,
            _ => kind.format().validated(pos, Confidence::Medium),
        }
    }
}

/// What a binary packet stream holds, from its first packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// Session keys followed by encrypted data.
    Message,
    /// Transferable public or secret keys.
    Keys,
    /// Detached signatures.
    Signatures,
}

impl Stream {
    fn of(tag: u8) -> Stream {
        match tag {
            1 | 3 => Stream::Message,
            5 | 6 => Stream::Keys,
            _ => Stream::Signatures,
        }
    }

    fn allows(self, tag: u8) -> bool {
        match self {
            Stream::Message => matches!(tag, 1 | 3 | 9 | 18 | 20),
            Stream::Keys => matches!(tag, 2 | 5 | 6 | 7 | 12 | 13 | 14 | 17),
            Stream::Signatures => tag == 2,
        }
    }

    fn format(self) -> Format {
        match self {
            Stream::Message => ENCRYPTED,
            Stream::Keys => KEYS,
            Stream::Signatures => SIGNATURE,
        }
    }
}

/// Validates a packet following the first one.
fn packet_valid(tag: u8, body: &[u8]) -> bool {
    match tag {
        1 | 2 | 3 | 5 | 6 => first_packet_valid(tag, body),
        // Secret / public subkeys share the key layouts.
        7 => first_packet_valid(5, body),
        14 => first_packet_valid(6, body),
        // User ID: printable UTF-8.
        13 => {
            !body.is_empty()
                && std::str::from_utf8(body).is_ok_and(|s| s.chars().all(|c| !c.is_control()))
        }
        // User attribute: subpackets, at least one byte.
        17 => !body.is_empty(),
        // Trust packets are tiny.
        12 => (1..=2).contains(&body.len()),
        _ => false,
    }
}
