//! A randomized model of the scan lifecycle: seeded sequences of 50 IPC-level steps
//! (start, pause, resume, cancel, wait, switch checkpoints, browse, preview, save, load,
//! close) against one synthetic APFS disk. Every step runs under a 5 s watchdog and is
//! checked against what the session's state allows, so a hang, a panic, a stuck
//! `running` state or a listing that disagrees with the viewport fails with the seed and
//! step that caused it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::error::BridgeError;
use bringitback_desktop_lib::models::*;

const STEPS: usize = 50;
/// Seeds per run; `BIB_MODEL_SEEDS=200` explores more.
const DEFAULT_SEEDS: u64 = 6;
const WATCHDOG: Duration = Duration::from_secs(5);
/// What `wait_for_scan` may take inside one step (under the watchdog).
const SETTLE: Duration = Duration::from_secs(4);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A plain PNG signature and header followed by random data: enough to classify.
fn png(seed: u64, len: usize) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x40\x00\x00\x00\x30\x08\x02\x00\x00\x00\x00\x00\x00\x00"
        .to_vec();
    v.extend(random_bytes(seed, len));
    v
}

/// Live `Pictures/a.png`, `Docs/notes.md`; `Old/gone.png` exists only at the first
/// checkpoint.
fn disk() -> Vec<u8> {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Model", true);
    v.keep_omap_history = true;
    v.add_file(
        &mut cb,
        "Pictures/a.png",
        &png(1, 20_000),
        Layout::Contiguous,
    );
    v.add_file(
        &mut cb,
        "Docs/notes.md",
        &b"model notes\n".repeat(300),
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "Old/gone.png", &png(2, 9_000), Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Old");
    cb.commit(&mut [&mut v]);
    apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Model-Disk-00001", *b"Model-Part-00001")
}

struct Quiet;

impl EventSink for Quiet {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, _: &RecoveryProgress) {}
    fn imaging_progress(&self, _: &ImagingProgress) {}
}

/// Runs `f` on its own thread; fails the test if it panics or takes longer than the
/// watchdog allows.
fn step<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(WATCHDOG) {
        Ok(v) => v,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: hung for {WATCHDOG:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: panicked"),
    }
}

fn code(r: &Result<impl Sized, BridgeError>) -> &'static str {
    r.as_ref().err().map_or("ok", BridgeError::code)
}

fn live(state: ScanState) -> bool {
    matches!(state, ScanState::Running | ScanState::Paused)
}

fn all_files() -> ViewportRequest {
    ViewportRequest {
        scope: ViewportScope::All,
        search: None,
        categories: Vec::new(),
        health: Vec::new(),
        hide_duplicates: true,
        sort: ViewportSort::Name,
        descending: false,
        offset: 0,
        limit: 0,
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Start(ScanMode),
    Pause,
    Resume,
    Cancel,
    Wait,
    Checkpoint,
    Latest,
    Browse,
    Preview,
    Save,
    Load,
    Close,
}

const OPS: [Op; 13] = [
    Op::Start(ScanMode::Quick),
    Op::Start(ScanMode::Deep),
    Op::Pause,
    Op::Resume,
    Op::Cancel,
    Op::Wait,
    Op::Checkpoint,
    Op::Latest,
    Op::Browse,
    Op::Preview,
    Op::Save,
    Op::Load,
    Op::Close,
];

struct Model {
    b: Backend,
    device: String,
    partition: String,
    dir: PathBuf,
    /// Sessions the model believes are open.
    open: Vec<String>,
    /// Sessions closed during the run: every call on them must say `notFound`.
    closed: Vec<String>,
    /// `.bibscan` files saved so far.
    saved: Vec<PathBuf>,
    /// Scans asked to pause that haven't been seen to settle since.
    pausing: Vec<String>,
}

impl Model {
    fn snap(&self, id: &str, ctx: &str) -> ScanSession {
        let b = self.b.clone();
        let id2 = id.to_string();
        step(&format!("{ctx}: session"), move || b.session(&id2))
            .unwrap_or_else(|e| panic!("{ctx}: open session {id} is gone: {e:?}"))
    }

    fn settle(&mut self, id: &str, ctx: &str) -> ScanSession {
        let b = self.b.clone();
        let id2 = id.to_string();
        let s = step(&format!("{ctx}: wait"), move || {
            b.wait_for_scan(&id2, SETTLE)
        })
        .unwrap();
        assert_ne!(
            s.state,
            ScanState::Running,
            "{ctx}: still running after {SETTLE:?}"
        );
        self.pausing.retain(|p| p != id);
        s
    }

    fn pick(&self, rng: &mut Rng) -> Option<String> {
        // Now and then aim at a closed session, which must be refused cleanly.
        if !self.closed.is_empty() && rng.below(8) == 0 {
            return Some(self.closed[rng.below(self.closed.len())].clone());
        }
        (!self.open.is_empty()).then(|| self.open[rng.below(self.open.len())].clone())
    }

    /// Listing and viewport agree once nothing is writing to the session.
    fn check_listing(&self, id: &str, ctx: &str) {
        let b = self.b.clone();
        let id2 = id.to_string();
        let (listed, view, summary) = step(&format!("{ctx}: browse"), move || {
            (
                b.get_entries(&id2),
                b.query_viewport(&id2, all_files()),
                b.get_view_summary(&id2),
            )
        });
        let listed = listed.unwrap_or_else(|e| panic!("{ctx}: get_entries: {e:?}"));
        let view = view.unwrap_or_else(|e| panic!("{ctx}: query_viewport: {e:?}"));
        summary.unwrap_or_else(|e| panic!("{ctx}: get_view_summary: {e:?}"));
        let state = self.snap(id, ctx).state;
        if live(state) {
            return;
        }
        let files = listed.iter().filter(|e| e.kind == EntryKind::File).count();
        assert_eq!(
            view.total as usize, files,
            "{ctx}: viewport total vs listed files ({state:?})"
        );
        let mut ids: Vec<&str> = listed.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "{ctx}: duplicate ids in the listing");
        for e in &view.entries {
            assert!(
                ids.binary_search(&e.id.as_str()).is_ok(),
                "{ctx}: viewport row {} isn't listed",
                e.name
            );
        }
    }

    fn run(&mut self, rng: &mut Rng, n: usize) {
        let op = OPS[rng.below(OPS.len())];
        let ctx = format!("step {n} {op:?}");
        match op {
            Op::Start(mode) => {
                if self.open.len() >= 3 {
                    let victim = self.open.remove(0);
                    self.close(&victim, &ctx);
                }
                let states: Vec<(String, ScanState)> = self
                    .open
                    .iter()
                    .map(|id| (id.clone(), self.snap(id, &ctx).state))
                    .collect();
                let active: Vec<&String> = states
                    .iter()
                    .filter(|(_, st)| live(*st))
                    .map(|(id, _)| id)
                    .collect();
                // A paused scan can't finish on its own (only this driver resumes it), so
                // its presence pins the outcome; a running one may finish in between.
                let pinned = states.iter().any(|(_, st)| *st == ScanState::Paused);
                let b = self.b.clone();
                let req = StartScanRequest {
                    device_id: self.device.clone(),
                    partition_id: Some(self.partition.clone()),
                    mode,
                };
                let s = step(&ctx, move || b.start_scan(req))
                    .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
                if active.contains(&&s.id) {
                    // One live scan per partition: a second start returns it.
                } else {
                    assert!(!pinned, "{ctx}: started a duplicate of a paused scan");
                    assert!(!self.open.contains(&s.id), "{ctx}: reused a finished scan");
                    self.open.push(s.id);
                }
            }
            Op::Pause | Op::Resume | Op::Cancel => {
                let Some(id) = self.pick(rng) else { return };
                let b = self.b.clone();
                let id2 = id.clone();
                let r = step(&ctx, move || match op {
                    Op::Pause => b.pause_scan(&id2),
                    Op::Resume => b.resume_scan(&id2),
                    _ => b.cancel_scan(&id2),
                });
                if self.closed.contains(&id) {
                    assert_eq!(code(&r), "notFound", "{ctx}: on a closed scan");
                    return;
                }
                // Only this driver resumes, so a refusal pins the state down; a pause
                // lands asynchronously, so a resume may beat it and see `running`.
                let after = self.snap(&id, &ctx).state;
                match (op, code(&r)) {
                    (Op::Pause, "invalidInput") => {
                        assert_ne!(after, ScanState::Running, "{ctx}: refused while running");
                    }
                    (Op::Resume, "invalidInput") if !self.pausing.contains(&id) => {
                        assert_ne!(after, ScanState::Paused, "{ctx}: refused while paused");
                    }
                    (Op::Resume, "invalidInput") => {}
                    (Op::Pause, "ok") => self.pausing.push(id.clone()),
                    (_, "ok") => self.pausing.retain(|p| *p != id),
                    (_, other) => panic!("{ctx}: unexpected {other}: {r:?}"),
                }
                if matches!(op, Op::Cancel) {
                    let s = self.settle(&id, &ctx);
                    assert!(
                        !live(s.state),
                        "{ctx}: a cancelled scan settled as {:?}",
                        s.state
                    );
                }
            }
            Op::Wait => {
                if let Some(id) = self.pick(rng) {
                    if self.closed.contains(&id) {
                        return;
                    }
                    let s = self.settle(&id, &ctx);
                    if s.state == ScanState::Done {
                        assert!(s.finished_at.is_some(), "{ctx}: done without an end time");
                    }
                }
            }
            Op::Checkpoint | Op::Latest => {
                let Some(id) = self.pick(rng) else { return };
                let xid = if matches!(op, Op::Latest) || self.closed.contains(&id) {
                    None
                } else {
                    let cps = self.snap(&id, &ctx).checkpoints;
                    if cps.is_empty() {
                        None
                    } else {
                        Some(cps[rng.below(cps.len())].xid)
                    }
                };
                let b = self.b.clone();
                let id2 = id.clone();
                let r = step(&ctx, move || b.set_checkpoint(&id2, xid));
                if self.closed.contains(&id) {
                    assert_eq!(code(&r), "notFound", "{ctx}: on a closed scan");
                    return;
                }
                match r {
                    Ok(s) => assert_eq!(s.active_checkpoint, xid, "{ctx}: active checkpoint"),
                    // A history point can be refused while the scan still writes.
                    Err(e) => assert!(
                        matches!(e.code(), "busy" | "invalidInput" | "notFound" | "engine"),
                        "{ctx}: {e:?}"
                    ),
                }
                self.check_listing(&id, &ctx);
            }
            Op::Browse => {
                let Some(id) = self.pick(rng) else { return };
                if self.closed.contains(&id) {
                    let b = self.b.clone();
                    let r = step(&ctx, move || b.get_entries(&id));
                    assert_eq!(code(&r), "notFound", "{ctx}: on a closed scan");
                    return;
                }
                self.check_listing(&id, &ctx);
            }
            Op::Preview => {
                let Some(id) = self.pick(rng) else { return };
                let b = self.b.clone();
                let r = step(&ctx, move || {
                    let entries = b.get_entries(&id)?;
                    let mut out = Vec::new();
                    for e in entries.iter().filter(|e| e.kind == EntryKind::File) {
                        out.push((
                            code(&b.get_preview(&id, &e.id)),
                            code(&b.read_entry(&id, &e.id, 0, 64)),
                        ));
                    }
                    Ok::<_, BridgeError>(out)
                });
                // Never a panic or a hang; files of a finished scan always open.
                if let Ok(codes) = r {
                    for (p, read) in codes {
                        assert!(
                            matches!(p, "ok" | "notFound" | "busy"),
                            "{ctx}: preview {p}"
                        );
                        assert!(
                            matches!(read, "ok" | "notFound" | "busy" | "io" | "engine"),
                            "{ctx}: read {read}"
                        );
                    }
                }
            }
            Op::Save => {
                let Some(id) = self.pick(rng) else { return };
                let path = self.dir.join(format!("s{n}.bibscan"));
                let b = self.b.clone();
                let p = path.to_str().unwrap().to_string();
                let id2 = id.clone();
                let r = step(&ctx, move || b.save_session(&id2, &p));
                if self.closed.contains(&id) {
                    assert_eq!(code(&r), "notFound", "{ctx}: on a closed scan");
                } else if r.is_ok() {
                    assert!(path.is_file(), "{ctx}: saved nothing");
                    self.saved.push(path);
                }
            }
            Op::Load => {
                if self.saved.is_empty() {
                    return;
                }
                if self.open.len() >= 3 {
                    let victim = self.open.remove(0);
                    self.close(&victim, &ctx);
                }
                let path = self.saved[rng.below(self.saved.len())].clone();
                let b = self.b.clone();
                let s = step(&ctx, move || b.load_session(path.to_str().unwrap()))
                    .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
                // A file that is already open (and maybe resumed) returns that session;
                // a fresh load never starts scanning by itself.
                if !self.open.contains(&s.id) {
                    assert_ne!(s.state, ScanState::Running, "{ctx}: a loaded scan runs");
                    self.open.push(s.id.clone());
                }
                self.check_listing(&s.id, &ctx);
            }
            Op::Close => {
                if self.open.is_empty() {
                    return;
                }
                let id = self.open.remove(rng.below(self.open.len()));
                self.close(&id, &ctx);
            }
        }
    }

    fn close(&mut self, id: &str, ctx: &str) {
        let b = self.b.clone();
        let id2 = id.to_string();
        step(&format!("{ctx}: close"), move || b.close_session(&id2))
            .unwrap_or_else(|e| panic!("{ctx}: close: {e:?}"));
        let b = self.b.clone();
        let id2 = id.to_string();
        let r = step(&format!("{ctx}: closed"), move || b.session(&id2));
        assert_eq!(code(&r), "notFound", "{ctx}: a closed scan still answers");
        self.closed.push(id.to_string());
    }
}

#[test]
fn random_lifecycles_never_hang_panic_or_leave_a_scan_running() {
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("model.img");
    std::fs::write(&img, disk()).unwrap();
    let seeds = std::env::var("BIB_MODEL_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_SEEDS);
    for i in 1..=seeds {
        let seed = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(i);
        let dir = tmp.path().join(format!("seed-{seed:x}"));
        std::fs::create_dir_all(&dir).unwrap();
        let b = Backend::new(dir.join("work"), std::sync::Arc::new(Quiet))
            .with_job_delay(Duration::ZERO);
        let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
        let mut m = Model {
            partition: dev.partitions[0].id.clone(),
            device: dev.id,
            b,
            dir,
            open: Vec::new(),
            closed: Vec::new(),
            saved: Vec::new(),
            pausing: Vec::new(),
        };
        let mut rng = Rng(seed);
        for n in 0..STEPS {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.run(&mut rng, n)))
                .unwrap_or_else(|p| {
                    std::panic::resume_unwind(Box::new(format!(
                        "seed {seed:#x}: {}",
                        p.downcast_ref::<String>()
                            .cloned()
                            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                            .unwrap_or_default()
                    )))
                });
        }
        // Every scan settles, and quitting stops whatever is left within the grace period.
        for id in m.open.clone() {
            let s = m.settle(&id, "final");
            if s.state == ScanState::Paused {
                let b = m.b.clone();
                step("final cancel", move || b.cancel_scan(&id)).unwrap();
            }
        }
        let b = m.b.clone();
        assert!(
            step("shutdown", move || b
                .shutdown_and_wait(Duration::from_secs(3))),
            "seed {seed:#x}: shutdown left workers running"
        );
    }
}
