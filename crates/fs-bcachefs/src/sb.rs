//! The bcachefs superblock (`struct bch_sb`), its layout and variable-length fields.
//!
//! The primary superblock is at sector 8 (byte 4096) with the layout at sector 7;
//! backups are listed in the layout (`sb_offset[]`). The magic UUID sits at byte 24.

use bib_io::bytes::{format_uuid, le16, le32, le64, slice, u8_at};

use crate::csum;
use crate::fs::read_vec;

/// Original bcache / bcachefs magic (`c68573f6-4e1a-45ca-8265-f57f48ba6d81`).
pub const BCACHE_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca, 0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
];
/// bcachefs-specific magic (`c68573f6-66ce-90a9-d96a-60cf803df7ef`).
pub const BCHFS_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9, 0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
];
/// Primary superblock sector.
pub const SB_SECTOR: u64 = 8;
/// Layout sector.
pub const LAYOUT_SECTOR: u64 = 7;
/// Offset of the variable-length fields.
pub const FIELDS_OFF: usize = 752;
/// Largest superblock read.
pub const MAX_SB_BYTES: usize = 1 << 20;
/// `JSET_MAGIC`.
pub const JSET_MAGIC: u64 = 0x2452_35c1_a362_5032;
/// `BSET_MAGIC`.
pub const BSET_MAGIC: u64 = 0x9013_5c78_b99e_07f5;
/// `BCH_KEY_MAGIC` ("bch**key").
pub const BCH_KEY_MAGIC: u64 = u64::from_le_bytes(*b"bch**key");

/// Superblock field types.
pub mod field {
    /// Journal buckets (v1).
    pub const JOURNAL: u32 = 0;
    /// Members (v1).
    pub const MEMBERS_V1: u32 = 1;
    /// Encryption key.
    pub const CRYPT: u32 = 2;
    /// Replicas (v0).
    pub const REPLICAS_V0: u32 = 3;
    /// Quota.
    pub const QUOTA: u32 = 4;
    /// Disk groups.
    pub const DISK_GROUPS: u32 = 5;
    /// Clean shutdown section.
    pub const CLEAN: u32 = 6;
    /// Replicas.
    pub const REPLICAS: u32 = 7;
    /// Journal sequence blacklist.
    pub const JOURNAL_SEQ_BLACKLIST: u32 = 8;
    /// Journal buckets (v2).
    pub const JOURNAL_V2: u32 = 9;
    /// Counters.
    pub const COUNTERS: u32 = 10;
    /// Members (v2).
    pub const MEMBERS_V2: u32 = 11;
    /// Errors.
    pub const ERRORS: u32 = 12;
    /// Extended superblock.
    pub const EXT: u32 = 13;
    /// Downgrade table.
    pub const DOWNGRADE: u32 = 14;

    /// Display name.
    pub fn name(t: u32) -> &'static str {
        match t {
            JOURNAL => "journal",
            MEMBERS_V1 => "members_v1",
            CRYPT => "crypt",
            REPLICAS_V0 => "replicas_v0",
            QUOTA => "quota",
            DISK_GROUPS => "disk_groups",
            CLEAN => "clean",
            REPLICAS => "replicas",
            JOURNAL_SEQ_BLACKLIST => "journal_seq_blacklist",
            JOURNAL_V2 => "journal_v2",
            COUNTERS => "counters",
            MEMBERS_V2 => "members_v2",
            ERRORS => "errors",
            EXT => "ext",
            DOWNGRADE => "downgrade",
            15 => "recovery_passes",
            _ => "unknown",
        }
    }
}

/// A member device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Member {
    /// Device UUID.
    pub uuid: [u8; 16],
    /// Buckets.
    pub nbuckets: u64,
    /// First usable bucket.
    pub first_bucket: u16,
    /// Bucket size in sectors.
    pub bucket_size: u16,
    /// Last mount (seconds).
    pub last_mount: u64,
}

impl Member {
    fn parse(b: &[u8], off: usize) -> Self {
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(b, off, 16).get(..16).unwrap_or(&[0u8; 16]));
        Self {
            uuid,
            nbuckets: le64(b, off + 16),
            first_bucket: le16(b, off + 24),
            bucket_size: le16(b, off + 26),
            last_mount: le64(b, off + 32),
        }
    }
}

/// Encryption parameters from the `crypt` field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Crypt {
    /// KDF type (0 = scrypt).
    pub kdf: u8,
    /// scrypt N, r, p (all base-2 logarithms).
    pub scrypt: (u16, u16, u16),
    /// The master key is wrapped with a passphrase.
    pub passphrase: bool,
    /// `bch_encrypted_key`: magic + master key, encrypted under the user key (or in
    /// the clear when `passphrase` is false).
    pub key: [u8; 40],
}

impl std::fmt::Debug for Crypt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crypt")
            .field("kdf", &self.kdf)
            .field("scrypt", &self.scrypt)
            .field("passphrase", &self.passphrase)
            .finish_non_exhaustive()
    }
}

/// A `jset_entry` (journal entry or clean-section entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsetEntry {
    /// Entry type (`BCH_JSET_ENTRY_*`).
    pub ty: u8,
    /// Btree id.
    pub btree_id: u8,
    /// Level (btree roots).
    pub level: u8,
    /// Payload (keys, as unpacked `bkey_i`s).
    pub data: Vec<u8>,
}

/// `BCH_JSET_ENTRY_btree_keys`.
pub const JSET_BTREE_KEYS: u8 = 0;
/// `BCH_JSET_ENTRY_btree_root`.
pub const JSET_BTREE_ROOT: u8 = 1;

/// Parses a run of `jset_entry`s.
pub fn parse_jset_entries(b: &[u8]) -> Vec<JsetEntry> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o + 8 <= b.len() && out.len() < 1 << 16 {
        let u64s = usize::from(le16(b, o));
        let Some(end) = (o + 8).checked_add(u64s * 8).filter(|&e| e <= b.len()) else {
            break;
        };
        out.push(JsetEntry {
            ty: u8_at(b, o + 4),
            btree_id: u8_at(b, o + 2),
            level: u8_at(b, o + 3),
            data: b.get(o + 8..end).unwrap_or_default().to_vec(),
        });
        o = end;
    }
    out
}

/// A parsed superblock.
#[derive(Debug, Clone)]
pub struct Superblock {
    /// Byte offset it was read from.
    pub offset: u64,
    /// The magic matched the newer bcachefs UUID.
    pub new_magic: bool,
    /// On-disk version.
    pub version: u16,
    /// Oldest version present.
    pub version_min: u16,
    /// Internal UUID.
    pub uuid: [u8; 16],
    /// User-visible UUID.
    pub user_uuid: [u8; 16],
    /// Label.
    pub label: String,
    /// Sequence number.
    pub seq: u64,
    /// Block size in sectors.
    pub block_size: u16,
    /// This device's index.
    pub dev_idx: u8,
    /// Devices in the filesystem.
    pub nr_devices: u8,
    /// Time base (in time units).
    pub time_base_lo: i64,
    /// Nanoseconds per time unit.
    pub time_precision: u32,
    /// `flags[0..7]`.
    pub flags: [u64; 7],
    /// Last write time (seconds).
    pub write_time: u64,
    /// Features.
    pub features: [u64; 2],
    /// Checksum type of the superblock.
    pub csum_type: u8,
    /// Checksum verified (`None`: not verifiable).
    pub csum_ok: Option<bool>,
    /// Layout: superblock sectors.
    pub sb_offsets: Vec<u64>,
    /// Layout: largest superblock (log2 sectors).
    pub sb_max_size_bits: u8,
    /// Field types present (in order).
    pub fields: Vec<u32>,
    /// Members.
    pub members: Vec<Member>,
    /// Journal buckets of this device.
    pub journal_buckets: Vec<u64>,
    /// Encryption.
    pub crypt: Option<Crypt>,
    /// The clean section: `(journal_seq, entries)`.
    pub clean: Option<(u64, Vec<JsetEntry>)>,
    /// `journal_seq_blacklist`: journal sequence ranges `[start, end)` that were never
    /// committed (their jsets and the bsets written under them are ignored).
    pub journal_seq_blacklist: Vec<(u64, u64)>,
}

fn bits(v: u64, lo: u32, hi: u32) -> u64 {
    (v >> lo) & ((1u64 << (hi - lo)) - 1)
}

impl Superblock {
    /// Parses a superblock image (at least the fixed part plus its fields).
    pub fn parse(b: &[u8], offset: u64) -> Option<Self> {
        if b.len() < FIELDS_OFF {
            return None;
        }
        let magic = slice(b, 24, 16);
        let new_magic = magic == BCHFS_MAGIC;
        if magic != BCACHE_MAGIC && !new_magic {
            return None;
        }
        let u64s = le32(b, 124) as usize;
        let end = FIELDS_OFF.checked_add(u64s.checked_mul(8)?)?;
        if end > b.len() || end > MAX_SB_BYTES {
            return None;
        }
        let block_size = le16(b, 120);
        if block_size == 0 || !block_size.is_power_of_two() || block_size > 1024 {
            return None;
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(b, 40, 16).get(..16)?);
        let mut user_uuid = [0u8; 16];
        user_uuid.copy_from_slice(slice(b, 56, 16).get(..16)?);
        let label_raw = slice(b, 72, 32);
        let lend = label_raw
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(label_raw.len());
        let mut flags = [0u64; 7];
        for (i, f) in flags.iter_mut().enumerate() {
            *f = le64(b, 144 + 8 * i);
        }
        let csum_type = bits(flags[0], 2, 8) as u8;
        let csum_ok = csum::verify(csum_type, slice(b, 16, end - 16), le64(b, 0), le64(b, 8));
        let nr_sb = usize::from(u8_at(b, 240 + 16 + 2)).min(61);
        let sb_offsets = (0..nr_sb).map(|i| le64(b, 240 + 24 + 8 * i)).collect();
        let mut sb = Self {
            offset,
            new_magic,
            version: le16(b, 16),
            version_min: le16(b, 18),
            uuid,
            user_uuid,
            label: String::from_utf8_lossy(label_raw.get(..lend).unwrap_or_default()).into_owned(),
            seq: le64(b, 112),
            block_size,
            dev_idx: u8_at(b, 122),
            nr_devices: u8_at(b, 123),
            time_base_lo: le64(b, 128) as i64,
            time_precision: le32(b, 140),
            flags,
            write_time: le64(b, 200),
            features: [le64(b, 208), le64(b, 216)],
            csum_type,
            csum_ok,
            sb_offsets,
            sb_max_size_bits: u8_at(b, 240 + 17),
            fields: Vec::new(),
            members: Vec::new(),
            journal_buckets: Vec::new(),
            crypt: None,
            clean: None,
            journal_seq_blacklist: Vec::new(),
        };
        sb.parse_fields(slice(b, FIELDS_OFF, end - FIELDS_OFF));
        Some(sb)
    }

    fn parse_fields(&mut self, f: &[u8]) {
        let mut o = 0usize;
        while o + 8 <= f.len() && self.fields.len() < 256 {
            let u64s = le32(f, o) as usize;
            let t = le32(f, o + 4);
            let Some(end) = u64s
                .checked_mul(8)
                .and_then(|n| o.checked_add(n))
                .filter(|&e| e <= f.len() && e >= o + 8)
            else {
                break;
            };
            self.fields.push(t);
            let body = slice(f, o, end - o);
            match t {
                field::JOURNAL => {
                    self.journal_buckets.extend(
                        (8..body.len())
                            .step_by(8)
                            .map(|k| le64(body, k))
                            .take(1 << 16),
                    );
                }
                field::JOURNAL_V2 => {
                    for k in (8..body.len()).step_by(16) {
                        let (s, n) = (le64(body, k), le64(body, k + 8));
                        for x in 0..n.min(1 << 16) {
                            if self.journal_buckets.len() >= 1 << 16 {
                                break;
                            }
                            self.journal_buckets.push(s.saturating_add(x));
                        }
                    }
                }
                field::MEMBERS_V1 => {
                    for k in (8..body.len()).step_by(56).take(64) {
                        if k + 56 <= body.len() {
                            self.members.push(Member::parse(body, k));
                        }
                    }
                }
                field::MEMBERS_V2 => {
                    let mb = usize::from(le16(body, 8));
                    if mb >= 40 {
                        let mut k = 16;
                        while k + mb <= body.len() && self.members.len() < 64 {
                            self.members.push(Member::parse(body, k));
                            k += mb;
                        }
                    }
                }
                field::CRYPT => {
                    let fl = le64(body, 8);
                    let kdf = le64(body, 16);
                    let mut key = [0u8; 40];
                    for (d, s) in key.iter_mut().zip(slice(body, 24, 40)) {
                        *d = *s;
                    }
                    self.crypt = Some(Crypt {
                        key,
                        kdf: bits(fl, 0, 4) as u8,
                        scrypt: (
                            bits(kdf, 0, 16) as u16,
                            bits(kdf, 16, 32) as u16,
                            bits(kdf, 32, 48) as u16,
                        ),
                        passphrase: le64(body, 24) != BCH_KEY_MAGIC,
                    });
                }
                field::JOURNAL_SEQ_BLACKLIST => {
                    for k in (8..body.len()).step_by(16).take(1 << 12) {
                        let (start, end) = (le64(body, k), le64(body, k + 8));
                        if start < end {
                            self.journal_seq_blacklist.push((start, end));
                        }
                    }
                }
                field::CLEAN => {
                    self.clean = Some((
                        le64(body, 16),
                        parse_jset_entries(slice(body, 24, body.len().saturating_sub(24))),
                    ));
                }
                _ => {}
            }
            o = end;
        }
    }

    /// Block size in bytes.
    pub fn block_bytes(&self) -> u64 {
        u64::from(self.block_size) * 512
    }

    /// Btree node size in sectors.
    pub fn btree_node_sectors(&self) -> u64 {
        bits(self.flags[0], 12, 28)
    }

    /// Whether journal sequence number `seq` is blacklisted (never committed).
    pub fn seq_blacklisted(&self, seq: u64) -> bool {
        self.journal_seq_blacklist
            .iter()
            .any(|&(start, end)| seq >= start && seq < end)
    }

    /// `BCH_SB_CLEAN`.
    pub fn clean_flag(&self) -> bool {
        self.flags[0] & 2 != 0
    }

    /// Metadata checksum type.
    pub fn meta_csum_type(&self) -> u8 {
        bits(self.flags[0], 40, 44) as u8
    }

    /// This device's member entry.
    pub fn member(&self) -> Option<&Member> {
        self.members.get(usize::from(self.dev_idx))
    }

    /// Bucket size in sectors (from the member entry).
    pub fn bucket_sectors(&self) -> u64 {
        self.member().map_or(0, |m| u64::from(m.bucket_size))
    }

    /// Device size in bytes from the member entry.
    pub fn device_bytes(&self) -> u64 {
        self.member().map_or(0, |m| {
            m.nbuckets
                .saturating_mul(u64::from(m.bucket_size))
                .saturating_mul(512)
        })
    }

    /// The first 8 bytes of the internal UUID, little endian (base of the magics).
    fn magic_base(&self) -> u64 {
        u64::from_le_bytes(self.uuid[..8].try_into().unwrap_or([0u8; 8]))
    }

    /// Magic of this filesystem's btree nodes.
    pub fn bset_magic(&self) -> u64 {
        self.magic_base() ^ BSET_MAGIC
    }

    /// Magic of this filesystem's journal entries.
    pub fn jset_magic(&self) -> u64 {
        self.magic_base() ^ JSET_MAGIC
    }

    /// Converts an inode timestamp to ms since the Unix epoch.
    pub fn time_ms(&self, t: u64) -> Option<i64> {
        if t == 0 {
            return None;
        }
        let units = i128::from(t).checked_add(i128::from(self.time_base_lo))?;
        let ns = units.checked_mul(i128::from(self.time_precision.max(1)))?;
        bib_fs::time::from_unix_nanos(ns)
    }

    /// Display UUID (the user-visible one).
    pub fn uuid_string(&self) -> String {
        format_uuid(&self.user_uuid)
    }

    /// Version as `major.minor`.
    pub fn version_string(&self) -> String {
        format!("{}.{}", self.version >> 10, self.version & 0x3FF)
    }

    /// Field names present.
    pub fn field_names(&self) -> Vec<&'static str> {
        self.fields.iter().map(|&t| field::name(t)).collect()
    }
}

/// Reads and parses a superblock at byte `off`.
pub fn read_sb_at(dev: &dyn bib_fs::BlockDevice, off: u64) -> Option<Superblock> {
    let head = read_vec(dev, off, FIELDS_OFF, FIELDS_OFF)?;
    let magic = slice(&head, 24, 16);
    if magic != BCACHE_MAGIC && magic != BCHFS_MAGIC {
        return None;
    }
    let u64s = le32(&head, 124) as usize;
    let len = FIELDS_OFF.checked_add(u64s.checked_mul(8)?)?;
    if len > MAX_SB_BYTES {
        return None;
    }
    let b = read_vec(dev, off, len, MAX_SB_BYTES)?;
    Superblock::parse(&b, off)
}

/// Finds a superblock: the primary, then the layout's backups, then common default
/// backup positions. A copy with a verified checksum is preferred.
pub fn find_superblock(dev: &dyn bib_fs::BlockDevice) -> Option<Superblock> {
    let mut first: Option<Superblock> = None;
    let primary = read_sb_at(dev, SB_SECTOR * 512);
    if let Some(sb) = primary {
        if sb.csum_ok != Some(false) {
            return Some(sb);
        }
        first = Some(sb);
    }
    let mut spots: Vec<u64> = Vec::new();
    if let Some(l) = read_vec(dev, LAYOUT_SECTOR * 512, 512, 512) {
        if slice(&l, 0, 16) == BCACHE_MAGIC || slice(&l, 0, 16) == BCHFS_MAGIC {
            let n = usize::from(u8_at(&l, 18)).min(61);
            spots.extend((0..n).map(|i| le64(&l, 24 + 8 * i)));
        }
    }
    if let Some(f) = &first {
        spots.extend(f.sb_offsets.iter().copied());
    }
    for bits in [7u64, 8, 9, 10, 11, 12] {
        spots.push(SB_SECTOR + (1 << bits));
    }
    let mut seen = std::collections::HashSet::new();
    for s in spots {
        if s == SB_SECTOR || !seen.insert(s) {
            continue;
        }
        let Some(off) = s.checked_mul(512) else {
            continue;
        };
        if let Some(sb) = read_sb_at(dev, off) {
            if sb.csum_ok != Some(false) {
                return Some(sb);
            }
            if first.is_none() {
                first = Some(sb);
            }
        }
    }
    first
}
