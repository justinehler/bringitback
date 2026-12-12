//! Backup diff: "recover only what is missing from my backup".
//!
//! [`diff_backup`] walks an existing backup folder and finds which files of a scan
//! session already exist there **by content**, whatever their names or folders:
//!
//! 1. The session's files are bucketed by size.
//! 2. The backup is walked (bounded depth and file count, symbolic links never
//!    followed, cancellable); only regular files whose size equals some session file's
//!    size are kept as candidates. Nothing else is read.
//! 3. For each size shared by both sides, a SHA-256 of the first 64 KiB is computed for
//!    the backup candidates and then for the session files of those sizes (read from
//!    the source in on-disk order, whatever their size, so a spinning disk reads
//!    forward). Files of at most 64 KiB are then decided; larger ones get a full SHA-256
//!    only when their prefix hash collides, continuing the prefix hash instead of
//!    reading the prefix again.
//!
//! A session file is "matched" when a backup file has byte-identical content; every
//! other file (including ones that cannot be read) is "missing" and can be recovered
//! with [`export_entries`](crate::export_entries) using
//! [`BackupDiffResult::missing_entry_ids`].

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{EngineError, Result};
use crate::preview::RecoveryContext;
use crate::session::ContentLocation;

/// Bytes hashed for the quick prefix comparison.
pub const PREFIX_BYTES: usize = 64 << 10;
const CHUNK: usize = 1 << 20;
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// Options of [`diff_backup`].
#[derive(Debug, Clone)]
pub struct BackupDiffOptions {
    /// Only consider deleted files of the session.
    pub deleted_only: bool,
    /// Deepest folder level walked below the backup root.
    pub max_depth: usize,
    /// Most backup entries (files and folders) walked.
    pub max_files: u64,
    /// Cooperative cancellation.
    pub stop_flag: Arc<AtomicBool>,
}

impl Default for BackupDiffOptions {
    fn default() -> Self {
        Self {
            deleted_only: false,
            max_depth: 128,
            max_files: 20_000_000,
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Phase of a running diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDiffPhase {
    /// Walking the backup folder.
    #[default]
    Walking,
    /// Hashing candidates.
    Hashing,
    /// Finished.
    Done,
}

/// Progress of [`diff_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupDiffProgress {
    /// Current phase.
    pub phase: BackupDiffPhase,
    /// Backup files seen.
    pub files_walked: u64,
    /// Backup files whose size matches a session file.
    pub candidates: u64,
    /// Size buckets hashed / to hash.
    pub buckets_done: u64,
    /// Size buckets to hash.
    pub buckets_total: u64,
    /// Bytes hashed so far (backup and source).
    pub bytes_hashed: u64,
    /// File being looked at.
    pub current: String,
}

/// Outcome of [`diff_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupDiffResult {
    /// Session files whose exact content exists in the backup (sorted).
    pub matched_entry_ids: Vec<i64>,
    /// Their total size.
    pub matched_bytes: u64,
    /// Session files not found in the backup.
    pub missing_entry_count: u64,
    /// Their total size.
    pub missing_bytes: u64,
    /// The missing files (sorted): pass them to `export_entries`.
    pub missing_entry_ids: Vec<i64>,
    /// Regular files walked in the backup.
    pub backup_files_indexed: u64,
    /// Backup files whose size matched a session file (the only ones read).
    pub backup_candidates: u64,
    /// Bytes read and hashed (backup and source).
    pub bytes_hashed: u64,
    /// Session files that could not be read (counted as missing).
    pub unreadable_entries: u64,
    /// Backup files or folders that could not be read.
    pub backup_errors: u64,
    /// `true` when the walk hit `max_files` or `max_depth` (some backup files unseen).
    pub walk_truncated: bool,
    /// Session files read because a backup file had the same size (the others were
    /// decided without reading anything).
    #[serde(default)]
    pub same_size_candidates: u64,
}

type Digest32 = [u8; 32];

struct Walker<'a, 'p> {
    opts: &'a BackupDiffOptions,
    sizes: &'a HashSet<u64>,
    progress: &'a mut (dyn FnMut(&BackupDiffProgress) + 'p),
    prog: BackupDiffProgress,
    last: Instant,
    candidates: HashMap<u64, Vec<PathBuf>>,
    errors: u64,
    truncated: bool,
}

impl Walker<'_, '_> {
    fn tick(&mut self, current: &Path) {
        if self.last.elapsed() >= PROGRESS_EVERY {
            self.prog.current = current.to_string_lossy().into_owned();
            (self.progress)(&self.prog);
            self.last = Instant::now();
        }
    }

    fn walk(&mut self, root: &Path) -> Result<()> {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
        let mut seen = 0u64;
        while let Some((dir, depth)) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(_) => {
                    self.errors += 1;
                    continue;
                }
            };
            for ent in rd {
                if self.opts.stop_flag.load(Ordering::Relaxed) {
                    return Err(EngineError::Cancelled);
                }
                let Ok(ent) = ent else {
                    self.errors += 1;
                    continue;
                };
                seen += 1;
                if seen > self.opts.max_files {
                    self.truncated = true;
                    return Ok(());
                }
                // `DirEntry::file_type` never follows a symbolic link.
                let Ok(ft) = ent.file_type() else {
                    self.errors += 1;
                    continue;
                };
                let path = ent.path();
                if ft.is_dir() {
                    if depth + 1 > self.opts.max_depth {
                        self.truncated = true;
                    } else {
                        stack.push((path, depth + 1));
                    }
                } else if ft.is_file() {
                    self.prog.files_walked += 1;
                    match std::fs::symlink_metadata(&path) {
                        Ok(m) if m.is_file() => {
                            if self.sizes.contains(&m.len()) {
                                self.prog.candidates += 1;
                                self.candidates
                                    .entry(m.len())
                                    .or_default()
                                    .push(path.clone());
                            }
                        }
                        Ok(_) => {}
                        Err(_) => self.errors += 1,
                    }
                    self.tick(&path);
                }
                // Symbolic links, sockets, devices: skipped.
            }
        }
        Ok(())
    }
}

/// SHA-256 of a backup file's first `limit` bytes (`None` when unreadable or when it
/// is no longer a regular file of `expect` bytes).
fn hash_file(
    path: &Path,
    limit: u64,
    expect: u64,
    stop: &AtomicBool,
    hashed: &mut u64,
) -> Option<Digest32> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() != expect {
        return None;
    }
    let f = File::open(path).ok()?;
    let mut r = f.take(limit);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK.min(usize::try_from(limit).unwrap_or(CHUNK)).max(1)];
    let mut total = 0u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let n = r.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n)?);
        total += n as u64;
    }
    *hashed += total;
    (total == limit.min(expect)).then(|| h.finalize().into())
}

/// Feeds bytes `from..to` of a session entry's content (read from the source) into
/// `h`. `Ok(false)` when the content ends early (it cannot equal a complete backup
/// file).
#[allow(clippy::too_many_arguments)]
fn hash_entry_range(
    ctx: &RecoveryContext,
    loc: &ContentLocation,
    from: u64,
    to: u64,
    h: &mut Sha256,
    buf: &mut [u8],
    stop: &AtomicBool,
    hashed: &mut u64,
) -> Result<bool> {
    let mut off = from;
    while off < to {
        if stop.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        let take = usize::try_from(to - off)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(dst) = buf.get_mut(..take) else {
            return Ok(false);
        };
        let n = ctx.read_location(loc, off, dst)?;
        if n == 0 {
            return Ok(false);
        }
        h.update(dst.get(..n).unwrap_or_default());
        off += n as u64;
        *hashed += n as u64;
    }
    Ok(true)
}

/// A session file whose prefix hash matched a backup file's: the hash state after the
/// prefix, to be continued over the rest of the content.
struct Collision {
    id: i64,
    size: u64,
    prefix: Digest32,
    state: Sha256,
}

/// Counts size buckets as their last session file is decided.
struct BucketTally {
    remaining: HashMap<u64, usize>,
}

impl BucketTally {
    fn done_one(&mut self, size: u64, prog: &mut BackupDiffProgress) {
        if let Some(n) = self.remaining.get_mut(&size) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                prog.buckets_done += 1;
            }
        }
    }
}

/// Compares the session behind `ctx` with the backup folder `backup_dir`. See the
/// [module documentation](self).
pub fn diff_backup(
    ctx: &RecoveryContext,
    backup_dir: &Path,
    opts: &BackupDiffOptions,
    progress: &mut dyn FnMut(&BackupDiffProgress),
) -> Result<BackupDiffResult> {
    let meta = std::fs::metadata(backup_dir).map_err(|e| {
        EngineError::NotFound(format!("backup folder {}: {e}", backup_dir.display()))
    })?;
    if !meta.is_dir() {
        return Err(EngineError::InvalidArgument(format!(
            "{} is not a folder",
            backup_dir.display()
        )));
    }
    let stop = Arc::clone(&opts.stop_flag);
    let files = ctx.session().file_sizes_with_phys(opts.deleted_only)?;
    let mut by_size: HashMap<u64, Vec<i64>> = HashMap::new();
    for &(id, size, _) in &files {
        by_size.entry(size).or_default().push(id);
    }
    let sizes: HashSet<u64> = by_size.keys().copied().collect();

    // 1. Walk the backup, keeping size-matching candidates only.
    let mut walker = Walker {
        opts,
        sizes: &sizes,
        progress,
        prog: BackupDiffProgress::default(),
        last: Instant::now(),
        candidates: HashMap::new(),
        errors: 0,
        truncated: false,
    };
    (walker.progress)(&walker.prog);
    walker.walk(backup_dir)?;
    let Walker {
        progress,
        mut prog,
        candidates,
        errors: mut backup_errors,
        truncated: walk_truncated,
        ..
    } = walker;

    // 2a. Prefix hashes of the backup candidates, bucket by bucket in size order.
    let mut buckets: Vec<(u64, Vec<PathBuf>)> = candidates.into_iter().collect();
    buckets.sort_by_key(|(size, _)| *size);
    prog.phase = BackupDiffPhase::Hashing;
    prog.buckets_total = buckets.len() as u64;
    progress(&prog);
    let mut last = Instant::now();
    let mut matched: HashSet<i64> = HashSet::new();
    let mut unreadable = 0u64;
    let mut hashed = 0u64;
    let mut backup_prefix: HashMap<u64, HashMap<Digest32, Vec<PathBuf>>> = HashMap::new();
    let mut tally = BucketTally {
        remaining: HashMap::new(),
    };
    for (size, paths) in buckets {
        if stop.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        let Some(ids) = by_size.get(&size) else {
            continue;
        };
        if size == 0 {
            // Every empty file has the same (empty) content.
            matched.extend(ids.iter().copied());
            prog.buckets_done += 1;
            continue;
        }
        let prefix_len = (PREFIX_BYTES as u64).min(size);
        let mut bucket: HashMap<Digest32, Vec<PathBuf>> = HashMap::new();
        for p in paths {
            match hash_file(&p, prefix_len, size, &stop, &mut hashed) {
                Some(d) => {
                    if last.elapsed() >= PROGRESS_EVERY {
                        prog.bytes_hashed = hashed;
                        prog.current = p.to_string_lossy().into_owned();
                        progress(&prog);
                        last = Instant::now();
                    }
                    bucket.entry(d).or_default().push(p);
                }
                None => {
                    if stop.load(Ordering::Relaxed) {
                        return Err(EngineError::Cancelled);
                    }
                    backup_errors += 1;
                }
            }
        }
        if bucket.is_empty() {
            prog.buckets_done += 1;
            continue;
        }
        tally.remaining.insert(size, ids.len());
        backup_prefix.insert(size, bucket);
    }

    // 2b. Prefix hashes of the session files of those sizes, in on-disk order.
    let mut work: Vec<(u64, i64, u64)> = files
        .iter()
        .filter(|(_, size, _)| backup_prefix.contains_key(size))
        .map(|&(id, size, phys)| (phys.unwrap_or(u64::MAX), id, size))
        .collect();
    work.sort_unstable();
    let same_size_candidates = work.len() as u64;
    let mut buf = vec![0u8; CHUNK];
    let mut collisions: Vec<Collision> = Vec::new();
    for &(_, id, size) in &work {
        let prefix_len = (PREFIX_BYTES as u64).min(size);
        let mut state = Sha256::new();
        let read = ctx.session().content_location(id).and_then(|loc| {
            hash_entry_range(
                ctx,
                &loc,
                0,
                prefix_len,
                &mut state,
                &mut buf,
                &stop,
                &mut hashed,
            )
        });
        match read {
            Ok(true) => {}
            Err(EngineError::Cancelled) => return Err(EngineError::Cancelled),
            Ok(false) | Err(_) => {
                unreadable += 1;
                tally.done_one(size, &mut prog);
                continue;
            }
        }
        let prefix: Digest32 = state.clone().finalize().into();
        let collides = backup_prefix
            .get(&size)
            .is_some_and(|b| b.contains_key(&prefix));
        if collides && size <= PREFIX_BYTES as u64 {
            matched.insert(id);
        } else if collides {
            collisions.push(Collision {
                id,
                size,
                prefix,
                state,
            });
            continue;
        }
        tally.done_one(size, &mut prog);
        if last.elapsed() >= PROGRESS_EVERY {
            prog.bytes_hashed = hashed;
            progress(&prog);
            last = Instant::now();
        }
    }

    // 2c. Prefix collisions on larger files: full hashes (session side continuing the
    // prefix state; backup side computed lazily and once per file).
    let mut backup_full: HashMap<PathBuf, Option<Digest32>> = HashMap::new();
    for c in collisions {
        let Collision {
            id,
            size,
            prefix,
            mut state,
        } = c;
        let prefix_len = (PREFIX_BYTES as u64).min(size);
        let read = ctx.session().content_location(id).and_then(|loc| {
            hash_entry_range(
                ctx,
                &loc,
                prefix_len,
                size,
                &mut state,
                &mut buf,
                &stop,
                &mut hashed,
            )
        });
        match read {
            Ok(true) => {
                let full: Digest32 = state.finalize().into();
                let same_prefix = backup_prefix
                    .get(&size)
                    .and_then(|b| b.get(&prefix))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                for p in same_prefix {
                    let bf = match backup_full.get(p) {
                        Some(d) => *d,
                        None => {
                            let d = hash_file(p, size, size, &stop, &mut hashed);
                            backup_full.insert(p.clone(), d);
                            d
                        }
                    };
                    if stop.load(Ordering::Relaxed) {
                        return Err(EngineError::Cancelled);
                    }
                    if bf == Some(full) {
                        matched.insert(id);
                        break;
                    }
                }
            }
            Err(EngineError::Cancelled) => return Err(EngineError::Cancelled),
            Ok(false) | Err(_) => unreadable += 1,
        }
        tally.done_one(size, &mut prog);
        if last.elapsed() >= PROGRESS_EVERY {
            prog.bytes_hashed = hashed;
            progress(&prog);
            last = Instant::now();
        }
    }

    // 3. Tally.
    let mut result = BackupDiffResult {
        backup_files_indexed: prog.files_walked,
        backup_candidates: prog.candidates,
        bytes_hashed: hashed,
        unreadable_entries: unreadable,
        backup_errors,
        walk_truncated,
        same_size_candidates,
        ..BackupDiffResult::default()
    };
    for &(id, size, _) in &files {
        if matched.contains(&id) {
            result.matched_entry_ids.push(id);
            result.matched_bytes = result.matched_bytes.saturating_add(size);
        } else {
            result.missing_entry_ids.push(id);
            result.missing_bytes = result.missing_bytes.saturating_add(size);
        }
    }
    result.matched_entry_ids.sort_unstable();
    result.missing_entry_ids.sort_unstable();
    result.missing_entry_count = result.missing_entry_ids.len() as u64;
    prog.phase = BackupDiffPhase::Done;
    prog.bytes_hashed = hashed;
    prog.current.clear();
    progress(&prog);
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::devices::Source;
    use crate::scanner::{ScanMode, ScanStatus};
    use crate::session::{ScanMeta, ScanSession};
    use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};

    /// A context over an image holding carved hits with the given contents.
    fn ctx_with(contents: &[Vec<u8>]) -> (RecoveryContext, Vec<i64>) {
        let mut img = Vec::new();
        let mut hits = Vec::new();
        for c in contents {
            let off = img.len() as u64 + 4096;
            img.resize(off as usize, 0);
            img.extend(c);
            hits.push((off, c.len() as u64));
        }
        img.resize(img.len() + 4096, 0);
        let source =
            Source::from_device("mem", Arc::new(bib_io::MemoryBlockDevice::new(img))).unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: "mem".into(),
                source_size: source.len(),
                target: spec,
                mode: ScanMode::CarveOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 0,
                updated_at: 0,
                finished_at: None,
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        let carved: Vec<(CarvedFile, u64)> = hits
            .iter()
            .enumerate()
            .map(|(i, &(offset, size))| {
                (
                    CarvedFile {
                        id: i as u64 + 1,
                        kind: SignatureKind::Jpeg,
                        category: FileCategory::Photo,
                        extension: "jpg",
                        mime_type: "image/jpeg",
                        offset,
                        size,
                        confidence: Confidence::High,
                        size_validated: true,
                        suggested_name: format!("f{i}.jpg"),
                        overlaps_known_extent: false,
                        known_extent_overlap_bytes: 0,
                    },
                    0,
                )
            })
            .collect();
        let entries = session.insert_carved(&carved).unwrap();
        let mut ids: Vec<i64> = entries
            .into_iter()
            .filter(|e| e.kind == bib_fs::EntryKind::File)
            .map(|e| e.id)
            .collect();
        ids.sort_unstable();
        let ctx = RecoveryContext::with_source(&crate::default_registry(), session, source, None)
            .unwrap();
        (ctx, ids)
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn matches_by_content_and_rejects_same_size_different_content() {
        let small = pattern(3000, 1);
        let big = pattern(200_000, 2);
        // Same size and same first 64 KiB as `big`, different tail: needs the full hash.
        let mut big_twin = big.clone();
        *big_twin.last_mut().unwrap() ^= 0xFF;
        let missing = pattern(5000, 3);
        let (ctx, ids) = ctx_with(&[small.clone(), big.clone(), big_twin.clone(), missing]);
        assert_eq!(ids.len(), 4);

        let backup = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(backup.path().join("deep/er")).unwrap();
        // Renamed and moved: still matches.
        std::fs::write(backup.path().join("deep/er/renamed.bin"), small).unwrap();
        std::fs::write(backup.path().join("big.jpg"), big).unwrap();
        // Same size as `missing`, different content: must not match.
        std::fs::write(backup.path().join("decoy.bin"), pattern(5000, 99)).unwrap();
        // Unrelated sizes are never read.
        std::fs::write(backup.path().join("other.txt"), b"unrelated").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", backup.path().join("link-out")).unwrap();

        let mut phases = Vec::new();
        let r = diff_backup(
            &ctx,
            backup.path(),
            &BackupDiffOptions::default(),
            &mut |p| phases.push(p.phase),
        )
        .unwrap();
        assert_eq!(r.matched_entry_ids, vec![ids[0], ids[1]]);
        assert_eq!(r.matched_bytes, 3000 + 200_000);
        assert_eq!(r.missing_entry_count, 2);
        assert_eq!(r.missing_entry_ids, vec![ids[2], ids[3]]);
        assert_eq!(r.missing_bytes, 200_000 + 5000);
        assert_eq!(r.backup_files_indexed, 4);
        assert_eq!(r.backup_candidates, 3);
        assert_eq!(r.unreadable_entries, 0);
        // `small`, `big`, `big_twin` and `missing` share a size with a backup file.
        assert_eq!(r.same_size_candidates, 4);
        assert!(!r.walk_truncated);
        assert_eq!(phases.last(), Some(&BackupDiffPhase::Done));
    }

    #[test]
    fn cancellation_stops_the_diff() {
        let (ctx, _) = ctx_with(&[pattern(100, 1)]);
        let backup = tempfile::tempdir().unwrap();
        for i in 0..20 {
            std::fs::write(backup.path().join(format!("{i}.bin")), pattern(100, 1)).unwrap();
        }
        let opts = BackupDiffOptions::default();
        opts.stop_flag.store(true, Ordering::Relaxed);
        let err = diff_backup(&ctx, backup.path(), &opts, &mut |_| {}).unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));

        // Cancelled from the progress callback, during the walk.
        let opts = BackupDiffOptions::default();
        let flag = Arc::clone(&opts.stop_flag);
        let err = diff_backup(&ctx, backup.path(), &opts, &mut |_| {
            flag.store(true, Ordering::Relaxed)
        })
        .unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));
    }

    #[test]
    fn walk_limits_and_bad_roots() {
        let (ctx, _) = ctx_with(&[pattern(10, 1)]);
        let backup = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(backup.path().join("a/b/c")).unwrap();
        std::fs::write(backup.path().join("a/b/c/x.bin"), pattern(10, 1)).unwrap();
        let opts = BackupDiffOptions {
            max_depth: 1,
            ..BackupDiffOptions::default()
        };
        let r = diff_backup(&ctx, backup.path(), &opts, &mut |_| {}).unwrap();
        assert!(r.walk_truncated);
        assert!(r.matched_entry_ids.is_empty());
        let r = diff_backup(
            &ctx,
            backup.path(),
            &BackupDiffOptions::default(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(r.matched_entry_ids.len(), 1);
        let file = backup.path().join("a/b/c/x.bin");
        assert!(diff_backup(&ctx, &file, &BackupDiffOptions::default(), &mut |_| {}).is_err());
        assert!(diff_backup(
            &ctx,
            &backup.path().join("nope"),
            &BackupDiffOptions::default(),
            &mut |_| {}
        )
        .is_err());
    }
}
