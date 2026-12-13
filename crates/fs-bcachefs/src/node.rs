//! Btree nodes (`struct btree_node`): header, key format and the bsets written into
//! the node over time.
//!
//! The first bset follows the 136-byte header; each later one is a
//! `btree_node_entry` (16-byte checksum + bset) starting at the next block boundary.
//! Every bset of a node carries the node's sequence number; a bset with another
//! sequence number, a bad checksum or no room ends the node (stale or torn writes).
//!
//! On encrypted volumes the node header after the magic (flags, keys range, format)
//! and every bset's keys are ChaCha20-encrypted under [`crate::crypt::btree_nonce`]
//! and authenticated by Poly1305: without the key, or when the first bset's MAC
//! fails, the node is unreadable.

use crate::bkey::{keys, Bpos, Format, KeyVal};
use crate::crypt::{self, Key};
use crate::csum;
use bib_io::bytes::{le16, le32, le64};

/// Size of the node header before the first bset.
pub const HEADER: usize = 136;
/// Size of a bset header.
pub const BSET_HEADER: usize = 24;

/// One bset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bset {
    /// First key byte within the node.
    pub start: usize,
    /// End of the keys.
    pub end: usize,
    /// Journal sequence of its newest key.
    pub journal_seq: u64,
    /// Checksum verified (`None`: not verifiable).
    pub csum_ok: Option<bool>,
}

/// A parsed btree node.
#[derive(Debug, Clone)]
pub struct Node {
    /// Byte offset on the device.
    pub offset: u64,
    /// Btree id.
    pub btree_id: u32,
    /// Level (0 = leaf).
    pub level: u8,
    /// Node sequence number (shared by its bsets).
    pub seq: u64,
    /// Smallest key.
    pub min_key: Bpos,
    /// Largest key.
    pub max_key: Bpos,
    /// Key format.
    pub format: Format,
    /// Bsets, oldest first.
    pub bsets: Vec<Bset>,
    /// The node image.
    pub data: Vec<u8>,
}

/// Btree ids.
pub mod id {
    /// Extents.
    pub const EXTENTS: u32 = 0;
    /// Inodes.
    pub const INODES: u32 = 1;
    /// Directory entries.
    pub const DIRENTS: u32 = 2;
    /// Extended attributes.
    pub const XATTRS: u32 = 3;
    /// Subvolumes.
    pub const SUBVOLUMES: u32 = 8;
    /// Snapshots.
    pub const SNAPSHOTS: u32 = 9;

    /// Display name.
    pub fn name(i: u32) -> &'static str {
        match i {
            0 => "extents",
            1 => "inodes",
            2 => "dirents",
            3 => "xattrs",
            4 => "alloc",
            5 => "quotas",
            6 => "stripes",
            7 => "reflink",
            8 => "subvolumes",
            9 => "snapshots",
            10 => "lru",
            11 => "freespace",
            12 => "need_discard",
            13 => "backpointers",
            14 => "bucket_gens",
            15 => "snapshot_trees",
            16 => "deleted_inodes",
            17 => "logged_ops",
            18 => "rebalance_work",
            19 => "subvolume_children",
            20 => "accounting",
            _ => "unknown",
        }
    }
}

fn round_up(x: usize, to: usize) -> Option<usize> {
    let to = to.max(1);
    x.checked_add(to - 1).map(|v| v / to * to)
}

/// Whether `b` starts with a btree node header carrying `magic`.
pub fn has_magic(b: &[u8], magic: u64) -> bool {
    b.len() >= 24 && le64(b, 16) == magic
}

/// Checks the MAC of an encrypted bset (`mac_from..end`, checksum at `csum_at`) and
/// decrypts it: for the first bset (`offset` 0) the node header too.
fn decrypt_bset(
    b: &mut [u8],
    key: &Key,
    ty: u8,
    bset: usize,
    csum_at: usize,
    end: usize,
    offset: usize,
) -> bool {
    let seq = le64(b, bset);
    let jseq = le64(b, bset + 8);
    let nonce = crypt::btree_nonce(seq, jseq, offset as u64);
    let ok = key.verify(
        ty,
        nonce,
        b.get(csum_at + 16..end).unwrap_or_default(),
        le64(b, csum_at),
        le64(b, csum_at + 8),
    );
    if ok != Some(true) {
        return false;
    }
    let mut nonce = nonce;
    if offset == 0 {
        // `flags` up to the first bset: 112 bytes, then the keys two blocks on.
        if let Some(h) = b.get_mut(24..HEADER) {
            key.crypt(nonce, h);
        }
        nonce = crypt::nonce_add(nonce, ((HEADER - 24) as u64).div_ceil(64) * 64);
    }
    if let Some(d) = b.get_mut(bset + BSET_HEADER..end) {
        key.crypt(nonce, d);
    }
    true
}

/// How node images are read and verified.
#[derive(Clone, Copy)]
pub struct ReadCtx<'a> {
    /// The filesystem's bset magic.
    pub magic: u64,
    /// Filesystem block size in bytes.
    pub block: usize,
    /// Master key of an unlocked encrypted volume.
    pub key: Option<&'a Key>,
    /// Accept only ChaCha20/Poly1305-sealed bsets. Set on volumes unlocked with a
    /// passphrase: every btree node is written encrypted there, and the bset's
    /// checksum type is not authenticated, so a bset claiming a cleartext checksum
    /// (`none`, CRC-32C, ...) is forged and must not bypass the MAC.
    pub require_mac: bool,
    /// Blacklisted journal sequence ranges `[start, end)`: a later bset written
    /// under one was never committed and is ignored.
    pub blacklist: &'a [(u64, u64)],
}

impl std::fmt::Debug for ReadCtx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadCtx")
            .field("magic", &self.magic)
            .field("block", &self.block)
            .field("key", &self.key.is_some())
            .field("require_mac", &self.require_mac)
            .field("blacklist", &self.blacklist)
            .finish()
    }
}

impl ReadCtx<'_> {
    fn blacklisted(&self, seq: u64) -> bool {
        self.blacklist.iter().any(|&(s, e)| seq >= s && seq < e)
    }
}

/// Parses the node image `b` read from byte `offset` (see [`ReadCtx`]).
pub fn parse_node(mut b: Vec<u8>, offset: u64, ctx: &ReadCtx<'_>) -> Option<Node> {
    let (magic, block, key) = (ctx.magic, ctx.block, ctx.key);
    if !has_magic(&b, magic) || b.len() < HEADER + BSET_HEADER {
        return None;
    }
    // The first bset's header is in the clear; its checksum type says whether the
    // node header is encrypted.
    let first_flags = le32(&b, HEADER + 16);
    let first_ty = (first_flags & 0xF) as u8;
    if ctx.require_mac && !crypt::is_encryption(first_ty) {
        // A cleartext node on a passphrase-protected volume: unauthenticated.
        return None;
    }
    let first_end = HEADER + BSET_HEADER + usize::from(le16(&b, HEADER + 22)) * 8;
    if crypt::is_encryption(first_ty)
        && (first_end > b.len() || !decrypt_bset(&mut b, key?, first_ty, HEADER, 0, first_end, 0))
    {
        return None;
    }
    let flags = le64(&b, 24);
    let btree_id = (flags & 0xF) as u32 | ((((flags >> 9) & 0xFFFF) as u32) << 4);
    let level = ((flags >> 4) & 0xF) as u8;
    let format = Format::parse(&b, 80);
    if !format.is_valid() {
        return None;
    }
    let seq = le64(&b, HEADER);
    let mut bsets = Vec::new();
    // First bset.
    if first_flags & (1 << 4) != 0 {
        // Big-endian bsets are not supported.
        return None;
    }
    let u64s = usize::from(le16(&b, HEADER + 22));
    let end = HEADER + BSET_HEADER + u64s * 8;
    if end > b.len() {
        return None;
    }
    let ty = (first_flags & 0xF) as u8;
    let csum_ok = if crypt::is_encryption(ty) {
        Some(true)
    } else {
        csum::verify(
            ty,
            b.get(16..end).unwrap_or_default(),
            le64(&b, 0),
            le64(&b, 8),
        )
    };
    bsets.push(Bset {
        start: HEADER + BSET_HEADER,
        end,
        journal_seq: le64(&b, HEADER + 8),
        csum_ok,
    });
    let mut off = round_up(end, block)?;
    while off + 16 + BSET_HEADER <= b.len() && bsets.len() < 1024 {
        let bs = off + 16;
        if le64(&b, bs) != seq {
            break;
        }
        let fl = le32(&b, bs + 16);
        let n = usize::from(le16(&b, bs + 22));
        let e = bs + BSET_HEADER + n * 8;
        if e > b.len() || fl & (1 << 4) != 0 {
            break;
        }
        let ty = (fl & 0xF) as u8;
        let jseq = le64(&b, bs + 8);
        if crypt::is_encryption(ty) {
            match key {
                Some(k) if decrypt_bset(&mut b, k, ty, bs, off, e, off) => {
                    if !ctx.blacklisted(jseq) {
                        bsets.push(Bset {
                            start: bs + BSET_HEADER,
                            end: e,
                            journal_seq: jseq,
                            csum_ok: Some(true),
                        });
                    }
                    off = round_up(e, block)?;
                    continue;
                }
                _ => break,
            }
        }
        if ctx.require_mac {
            break;
        }
        let ok = csum::verify(
            ty,
            b.get(bs..e).unwrap_or_default(),
            le64(&b, off),
            le64(&b, off + 8),
        );
        if ok == Some(false) {
            break;
        }
        if !ctx.blacklisted(jseq) {
            bsets.push(Bset {
                start: bs + BSET_HEADER,
                end: e,
                journal_seq: jseq,
                csum_ok: ok,
            });
        }
        off = round_up(e, block)?;
    }
    Some(Node {
        offset,
        btree_id,
        level,
        seq,
        min_key: Bpos::parse(&b, 32),
        max_key: Bpos::parse(&b, 52),
        format,
        bsets,
        data: b,
    })
}

impl Node {
    /// The keys of bset `i`.
    pub fn bset_keys(&self, i: usize) -> Vec<KeyVal<'_>> {
        match self.bsets.get(i) {
            Some(s) => keys(
                self.data.get(s.start..s.end).unwrap_or_default(),
                &self.format,
            ),
            None => Vec::new(),
        }
    }

    /// `true` when the first bset's checksum failed.
    pub fn first_csum_bad(&self) -> bool {
        self.bsets.first().is_some_and(|s| s.csum_ok == Some(false))
    }
}
