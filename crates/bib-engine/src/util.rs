//! Small shared helpers.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Stores a `u64` in an SQLite `INTEGER` without loss (two's-complement bit cast).
pub(crate) fn u64_to_db(v: u64) -> i64 {
    i64::from_ne_bytes(v.to_ne_bytes())
}

/// Inverse of [`u64_to_db`].
pub(crate) fn db_to_u64(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

/// Clamps a size or offset into an SQLite `INTEGER` (values are never negative).
pub(crate) fn size_to_db(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Reads a size or offset back from SQLite.
pub(crate) fn db_to_size(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Cap subprocess stdout so a runaway tool cannot OOM device enumeration.
const MAX_COMMAND_STDOUT: u64 = 16 << 20;

/// Runs `program args...` and returns its stdout when it exits successfully within
/// `timeout`. Missing programs, failures and timeouts all yield `None` (device
/// enumeration degrades gracefully in sandboxes).
pub(crate) fn run_command(program: &str, args: &[&str], timeout: Duration) -> Option<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(MAX_COMMAND_STDOUT).read_to_end(&mut out);
        out
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                // Do not block forever on reader.join() if a grandchild inherited stdout.
                return None;
            }
        }
    };
    let status = status?;
    if !status.success() {
        return None;
    }
    reader.join().ok()
}

/// Formats a byte count for humans (`1.5 GB`), using decimal units like Finder and
/// Explorer.
pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut unit = 0usize;
    while v >= 1000.0 && unit + 1 < UNITS.len() {
        v /= 1000.0;
        unit += 1;
    }
    let u = UNITS.get(unit).copied().unwrap_or("B");
    if unit == 0 {
        format!("{n} B")
    } else if v >= 100.0 {
        format!("{v:.0} {u}")
    } else {
        format!("{v:.1} {u}")
    }
}

/// `N` bytes of secret randomness without `unsafe`: `/dev/urandom` on Unix, always
/// mixed (SHA-256) with the standard library's OS-seeded `RandomState` keys, the
/// process id and high-resolution clocks, so a missing `/dev/urandom` (or Windows,
/// where std seeds `RandomState` from the OS generator) still yields unpredictable
/// output.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    use sha2::{Digest, Sha256};
    use std::hash::{BuildHasher, Hasher};
    #[cfg(unix)]
    let (os, have_os) = {
        let mut os = [0u8; 64];
        let ok = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut os))
            .is_ok();
        (os, ok)
    };
    #[cfg(not(unix))]
    let (os, have_os) = ([0u8; 64], false);
    let mut out = [0u8; N];
    let mut counter = 0u64;
    let mut filled = 0usize;
    while filled < N {
        let mut h = Sha256::new();
        h.update(b"bib-random-v1");
        if have_os {
            h.update(os);
        }
        // Each `RandomState` draws fresh OS-seeded keys (per thread, incremented).
        for _ in 0..4 {
            let mut s = std::collections::hash_map::RandomState::new().build_hasher();
            s.write_u64(counter);
            h.update(s.finish().to_le_bytes());
        }
        h.update(std::process::id().to_le_bytes());
        h.update(counter.to_le_bytes());
        if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
            h.update(d.as_nanos().to_le_bytes());
        }
        let local = 0u8;
        h.update((std::ptr::addr_of!(local) as usize).to_le_bytes());
        h.update(format!("{:?}", std::thread::current().id()).as_bytes());
        let d = h.finalize();
        for b in d.iter() {
            if let Some(slot) = out.get_mut(filled) {
                *slot = *b;
                filled += 1;
            } else {
                break;
            }
        }
        counter += 1;
    }
    out
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Constant-time equality of two byte slices of the same length (`false` when the
/// lengths differ).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_round_trip() {
        for v in [0u64, 1, u64::MAX, 1 << 63, (5 << 56) | 42] {
            assert_eq!(db_to_u64(u64_to_db(v)), v);
        }
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1_500_000), "1.5 MB");
        assert_eq!(format_bytes(250_000_000_000), "250 GB");
    }
}
