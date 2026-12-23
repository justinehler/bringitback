//! Randomized properties of the preview worker pool behind `bib-preview://`:
//! - a queued full preview (high priority) always runs before queued thumbnails
//!   (high lane FIFO, low thumbnail lane LIFO so the most recently scrolled-to tiles win);
//! - a thumbnail burst over the queue cap sheds the oldest stale queued requests first,
//!   each answered with `503` + `Retry-After` while full previews keep running;
//! - a panicking job answers `500` (or is contained by the pool) and never costs a
//!   worker or a thumbnail slot.
//!
//! Every wait is bounded so a deadlock fails the test instead of hanging CI.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Barrier, Mutex, Once};
use std::time::{Duration, Instant};

use bringitback_desktop_lib::preview::{
    busy_response, guarded, PreviewResponse, WorkerPool, MAX_CONCURRENT_PREVIEWS, MAX_QUEUED_THUMBS,
};

const WATCHDOG: Duration = Duration::from_secs(10);

/// xorshift64*: deterministic, so a failing seed reproduces.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// Keeps intentional `boom` panics out of the test output; others still print.
fn quiet_intentional_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info
                .payload()
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
                .unwrap_or("");
            if !msg.starts_with("boom") {
                default(info);
            }
        }));
    });
}

fn recv<T>(rx: &Receiver<T>, what: &str) -> T {
    match rx.recv_timeout(WATCHDOG) {
        Ok(v) => v,
        Err(RecvTimeoutError::Timeout) => panic!("watchdog: {what} never happened"),
        Err(RecvTimeoutError::Disconnected) => panic!("{what}: channel closed"),
    }
}

/// Blocks every worker of `pool` until the returned sender is dropped or fed.
fn block_workers(pool: &WorkerPool) -> Vec<Sender<()>> {
    let (started_tx, started_rx) = channel();
    let mut gates = Vec::new();
    for _ in 0..pool.workers() {
        let (gate_tx, gate_rx) = channel::<()>();
        let started = started_tx.clone();
        pool.execute(move || {
            let _ = started.send(());
            let _ = gate_rx.recv_timeout(WATCHDOG);
        });
        gates.push(gate_tx);
    }
    for _ in 0..pool.workers() {
        recv(&started_rx, "a worker picking up its gate job");
    }
    gates
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    High,
    Low,
}

#[test]
fn queued_full_previews_always_run_before_queued_thumbnails() {
    for seed in 1..=40u64 {
        let mut rng = Rng::new(seed);
        let pool = WorkerPool::new(1, "prop-order");
        let gates = block_workers(&pool);
        let order = Arc::new(Mutex::new(Vec::new()));
        let (done_tx, done_rx) = channel();
        let n = 1 + rng.below(40) as usize;
        let mut submitted = Vec::new();
        for i in 0..n {
            let lane = if rng.chance(50) {
                Lane::High
            } else {
                Lane::Low
            };
            submitted.push((lane, i));
            let order = Arc::clone(&order);
            let done = done_tx.clone();
            let job = move || {
                order.lock().unwrap().push((lane, i));
                let _ = done.send(());
            };
            match lane {
                Lane::High => pool.execute(job),
                Lane::Low => pool.execute_low_bounded(job, || panic!("never shed below the cap")),
            }
        }
        drop(gates);
        for _ in 0..n {
            recv(&done_rx, "a queued job running");
        }
        let got = order.lock().unwrap().clone();
        let mut want: Vec<(Lane, usize)> = submitted
            .iter()
            .copied()
            .filter(|(l, _)| *l == Lane::High)
            .collect();
        // Low-priority thumbnails execute LIFO so the most recently visible grid tiles
        // are decoded before stale off-screen requests.
        want.extend(
            submitted
                .iter()
                .rev()
                .copied()
                .filter(|(l, _)| *l == Lane::Low),
        );
        assert_eq!(
            got, want,
            "seed {seed}: highs first in FIFO order, thumbnails in LIFO order"
        );
    }
}

#[test]
fn thumbnail_overflow_sheds_oldest_requests_with_503_while_full_previews_run() {
    for seed in 1..=12u64 {
        let mut rng = Rng::new(seed);
        let pool = WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "prop-shed");
        let slots = pool.low_slots();
        assert!(
            slots >= 1 && slots < pool.workers(),
            "full previews keep reserved workers"
        );

        // Fill every thumbnail slot with a running job, then submit MAX_QUEUED_THUMBS + extra.
        let (started_tx, started_rx) = channel();
        let mut gates = Vec::new();
        for _ in 0..slots {
            let (gate_tx, gate_rx) = channel::<()>();
            let started = started_tx.clone();
            pool.execute_low_bounded(
                move || {
                    let _ = started.send(());
                    let _ = gate_rx.recv_timeout(WATCHDOG);
                },
                || panic!("a running slot is never shed"),
            );
            gates.push(gate_tx);
        }
        for _ in 0..slots {
            recv(&started_rx, "a thumbnail slot starting");
        }

        let extra = 1 + rng.below(20) as usize;
        let total = MAX_QUEUED_THUMBS + extra;
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_ids: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let shed_ids: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let responses: Arc<Mutex<Vec<PreviewResponse>>> = Arc::new(Mutex::new(Vec::new()));
        let (ran_tx, ran_rx) = channel();
        for id in 0..total {
            let ran = Arc::clone(&ran);
            let ran_ids = Arc::clone(&ran_ids);
            let shed_ids = Arc::clone(&shed_ids);
            let responses = Arc::clone(&responses);
            let tx = ran_tx.clone();
            pool.execute_low_bounded(
                move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                    ran_ids.lock().unwrap().push(id);
                    let _ = tx.send(());
                },
                move || {
                    shed_ids.lock().unwrap().push(id);
                    responses
                        .lock()
                        .unwrap()
                        .push(busy_response(Some("tauri://localhost")));
                },
            );
        }
        assert_eq!(pool.load(), (0, MAX_QUEUED_THUMBS, slots));

        // The oldest `extra` queued thumbnails (0..extra) are shed immediately with 503.
        let shed = responses.lock().unwrap();
        assert_eq!(shed.len(), extra, "seed {seed}");
        assert_eq!(
            *shed_ids.lock().unwrap(),
            (0..extra).collect::<Vec<_>>(),
            "seed {seed}: oldest queued thumbnails shed first"
        );
        for r in shed.iter() {
            assert_eq!(r.status, 503);
            assert_eq!(r.header("Retry-After"), Some("1"));
            assert_eq!(r.header("Cache-Control"), Some("no-store"));
            assert_eq!(
                r.header("Access-Control-Allow-Origin"),
                Some("tauri://localhost")
            );
        }
        drop(shed);

        // Full previews still start at once on the reserved workers.
        let (high_tx, high_rx) = channel();
        let t0 = Instant::now();
        pool.execute(move || {
            let _ = high_tx.send(t0.elapsed());
        });
        let waited = recv(&high_rx, "a full preview during a thumbnail storm");
        assert!(waited < Duration::from_secs(2), "seed {seed}: {waited:?}");

        drop(gates);
        for _ in 0..MAX_QUEUED_THUMBS {
            recv(&ran_rx, "a queued thumbnail running");
        }
        assert_eq!(ran.load(Ordering::SeqCst), MAX_QUEUED_THUMBS);
        let mut executed = ran_ids.lock().unwrap().clone();
        executed.sort_unstable();
        assert_eq!(
            executed,
            (extra..total).collect::<Vec<_>>(),
            "seed {seed}: newest queued thumbnails survive and run"
        );
    }
}

#[test]
fn panics_answer_500_and_never_cost_a_worker_or_a_thumbnail_slot() {
    quiet_intentional_panics();
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed);
        let pool = WorkerPool::new(MAX_CONCURRENT_PREVIEWS, "prop-panic");
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let (done_tx, done_rx) = channel();
        let n = 20 + rng.below(40) as usize;
        let mut expect_500 = 0usize;
        let mut answered = 0usize;
        for i in 0..n {
            let lane = if rng.chance(50) {
                Lane::High
            } else {
                Lane::Low
            };
            let kind = rng.below(3); // 0: ok, 1: panics inside `serve`, 2: raw panic
            let statuses = Arc::clone(&statuses);
            let done = done_tx.clone();
            let job = move || {
                let _signal = Signal(done);
                if kind == 2 {
                    panic!("boom: raw panic in job {i}");
                }
                let r = guarded(|| {
                    if kind == 1 {
                        panic!("boom: decoder bug in job {i}");
                    }
                    PreviewResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    }
                });
                statuses.lock().unwrap().push(r.status);
            };
            match kind {
                1 => {
                    expect_500 += 1;
                    answered += 1;
                }
                0 => answered += 1,
                _ => {}
            }
            match lane {
                Lane::High => pool.execute(job),
                Lane::Low => pool.execute_low_bounded(job, || panic!("never shed below the cap")),
            }
        }
        for _ in 0..n {
            recv(&done_rx, "a job finishing (or unwinding)");
        }
        let got = statuses.lock().unwrap().clone();
        assert_eq!(got.len(), answered, "seed {seed}");
        assert_eq!(got.iter().filter(|&&s| s == 500).count(), expect_500);
        assert!(got.iter().all(|&s| s == 200 || s == 500));

        // Capacity is intact: every worker runs at once, and every thumbnail slot.
        assert_concurrency(&pool, pool.workers(), Lane::High);
        assert_concurrency(&pool, pool.low_slots(), Lane::Low);
        let start = Instant::now();
        while pool.load() != (0, 0, 0) {
            assert!(
                start.elapsed() < WATCHDOG,
                "pool never drained: {:?}",
                pool.load()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Sends on drop, so a job that panics still reports that it ended.
struct Signal(Sender<()>);

impl Drop for Signal {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// `n` jobs on `lane` must all be running at the same time.
fn assert_concurrency(pool: &WorkerPool, n: usize, lane: Lane) {
    let barrier = Arc::new(Barrier::new(n + 1));
    let (done_tx, done_rx) = channel();
    for _ in 0..n {
        let barrier = Arc::clone(&barrier);
        let done = done_tx.clone();
        let job = move || {
            barrier.wait();
            let _ = done.send(());
        };
        match lane {
            Lane::High => pool.execute(job),
            Lane::Low => pool.execute_low_bounded(job, || panic!("never shed")),
        }
    }
    let (met_tx, met_rx) = channel();
    let waiter = Arc::clone(&barrier);
    std::thread::spawn(move || {
        waiter.wait();
        let _ = met_tx.send(());
    });
    recv(&met_rx, &format!("{n} {lane:?} jobs running at once"));
    for _ in 0..n {
        recv(&done_rx, "a concurrency probe finishing");
    }
}
