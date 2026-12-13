//! The journal: `struct jset` entries in the journal buckets listed by the superblock.
//!
//! Each jset is written at a block boundary inside a journal bucket; its magic is
//! derived from the filesystem UUID and its checksum covers everything after the
//! checksum field. Entries hold btree keys (`btree_keys`) and btree roots
//! (`btree_root`). On encrypted volumes everything from `_read_clock` (byte 44) on is
//! ChaCha20-encrypted under [`crate::crypt::journal_nonce`] and the checksum is a
//! Poly1305 MAC of the ciphertext.

use bib_io::bytes::{le32, le64};

use crate::crypt::{self, Key};
use crate::csum;
use crate::fs::read_vec;
use crate::sb::{parse_jset_entries, JsetEntry, Superblock};

/// Size of the jset header.
pub const JSET_HEADER: usize = 56;
/// `encrypted_start`: the first encrypted byte of a jset.
pub const ENCRYPTED_START: usize = 44;
/// Most jsets kept.
pub const MAX_JSETS: usize = 1 << 16;

/// One journal entry set.
#[derive(Debug, Clone)]
pub struct Jset {
    /// Sequence number.
    pub seq: u64,
    /// Oldest sequence number still needed when it was written.
    pub last_seq: u64,
    /// Byte offset on the device.
    pub offset: u64,
    /// Entries.
    pub entries: Vec<JsetEntry>,
    /// Its sequence number is in the superblock's journal blacklist: it was never
    /// committed, so it is neither a root source nor replayed (history only).
    pub blacklisted: bool,
}

fn round_up(x: u64, to: u64) -> u64 {
    x.div_ceil(to.max(1)).saturating_mul(to.max(1))
}

/// Journal read results.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    /// Valid jsets, sorted by sequence.
    pub jsets: Vec<Jset>,
    /// Candidates rejected by their checksum (or MAC).
    pub bad: usize,
    /// Encrypted jsets skipped for want of the key.
    pub locked: usize,
    /// Cleartext jsets rejected on a passphrase-protected volume (unauthenticated).
    pub unauthenticated: usize,
}

/// Reads every valid jset in the journal buckets of `sb` (bucket size `bucket` bytes,
/// block size `block` bytes), decrypting with `key` on encrypted volumes. With
/// `require_mac` (a passphrase-protected volume) a jset must be ChaCha20/Poly1305
/// sealed: its checksum type is not authenticated, so a cleartext one is forged.
pub fn read_journal(
    dev: &dyn bib_fs::BlockDevice,
    sb: &Superblock,
    bucket: u64,
    block: u64,
    key: Option<&Key>,
    require_mac: bool,
) -> Journal {
    let mut locked = 0usize;
    let mut unauthenticated = 0usize;
    let magic = sb.jset_magic();
    let mut out: Vec<Jset> = Vec::new();
    let mut bad = 0usize;
    if bucket == 0 || block == 0 {
        return Journal::default();
    }
    for &b in &sb.journal_buckets {
        let Some(start) = b.checked_mul(bucket) else {
            continue;
        };
        let end = start.saturating_add(bucket).min(dev.len());
        let mut pos = start;
        while pos.saturating_add(JSET_HEADER as u64) <= end && out.len() < MAX_JSETS {
            let Some(h) = read_vec(dev, pos, JSET_HEADER, JSET_HEADER) else {
                break;
            };
            if le64(&h, 16) != magic {
                pos += block;
                continue;
            }
            let u64s = u64::from(le32(&h, 40));
            let size = JSET_HEADER as u64 + u64s * 8;
            if pos + size > end {
                pos += block;
                continue;
            }
            let Some(mut j) = read_vec(dev, pos, size as usize, bucket as usize) else {
                pos += block;
                continue;
            };
            let flags = le32(&j, 36);
            let ty = (flags & 0xF) as u8;
            let ok = if crypt::is_encryption(ty) {
                let Some(k) = key else {
                    locked += 1;
                    pos += round_up(size, block);
                    continue;
                };
                let nonce = crypt::journal_nonce(le64(&j, 24));
                let ok = k.verify(
                    ty,
                    nonce,
                    j.get(16..).unwrap_or_default(),
                    le64(&j, 0),
                    le64(&j, 8),
                );
                if ok == Some(true) {
                    if let Some(body) = j.get_mut(ENCRYPTED_START..) {
                        k.crypt(nonce, body);
                    }
                }
                ok
            } else if require_mac {
                unauthenticated += 1;
                pos += block;
                continue;
            } else {
                csum::verify(
                    ty,
                    j.get(16..).unwrap_or_default(),
                    le64(&j, 0),
                    le64(&j, 8),
                )
            };
            if ok == Some(false) || flags & (1 << 4) != 0 {
                bad += 1;
                pos += block;
                continue;
            }
            let seq = le64(&j, 24);
            out.push(Jset {
                seq,
                blacklisted: sb.seq_blacklisted(seq),
                last_seq: le64(&j, 48),
                offset: pos,
                entries: parse_jset_entries(j.get(JSET_HEADER..).unwrap_or_default()),
            });
            pos += round_up(size, block);
        }
    }
    out.sort_by_key(|j| j.seq);
    out.dedup_by_key(|j| j.seq);
    Journal {
        jsets: out,
        bad,
        locked,
        unauthenticated,
    }
}
