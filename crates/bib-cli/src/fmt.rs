//! Terminal formatting helpers.

use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

pub use bib_engine::format_bytes as bytes;

/// `1234567` → `1,234,567`.
pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Milliseconds since the Unix epoch → `YYYY-MM-DD HH:MM` (UTC).
pub fn date(ms: Option<i64>) -> String {
    let Some(ms) = ms else {
        return "-".into();
    };
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        sod / 3600,
        sod % 3600 / 60
    )
}

/// A single-line progress display on stderr, shown only on a terminal.
pub struct Progress {
    enabled: bool,
    last: Option<Instant>,
    width: usize,
}

impl Progress {
    pub fn new(quiet: bool) -> Self {
        Self {
            enabled: !quiet && std::io::stderr().is_terminal(),
            last: None,
            width: 0,
        }
    }

    /// Redraws the line (at most ten times a second unless `force`).
    pub fn update(&mut self, line: &str, force: bool) {
        if !self.enabled {
            return;
        }
        if !force
            && self
                .last
                .is_some_and(|t| t.elapsed() < Duration::from_millis(100))
        {
            return;
        }
        self.last = Some(Instant::now());
        let line: String = line.chars().take(118).collect();
        let pad = self.width.saturating_sub(line.chars().count());
        self.width = line.chars().count();
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r{line}{}", " ".repeat(pad));
        let _ = err.flush();
    }

    /// Clears the line.
    pub fn finish(&mut self) {
        if self.enabled && self.width > 0 {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r{}\r", " ".repeat(self.width));
            let _ = err.flush();
            self.width = 0;
        }
    }
}

/// `45.2%` of `done/total`, or empty when the total is unknown.
pub fn percent(done: u64, total: u64) -> String {
    if total == 0 {
        String::new()
    } else {
        format!("{:5.1}%", done as f64 * 100.0 / total as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(count(0), "0");
        assert_eq!(count(1234567), "1,234,567");
        assert_eq!(count(999), "999");
        assert_eq!(date(Some(0)), "1970-01-01 00:00");
        assert_eq!(date(Some(1_767_225_600_000)), "2026-01-01 00:00");
        assert_eq!(date(Some(951_782_400_000 + 3_723_000)), "2000-02-29 01:02");
        assert_eq!(date(None), "-");
        assert_eq!(percent(1, 4), " 25.0%");
    }
}
