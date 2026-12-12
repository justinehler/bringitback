//! Offline HTML health and recoverability report.
//!
//! [`build_report`] summarizes a scan session: the source (device, partition,
//! filesystem, optional S.M.A.R.T. health), how many files are intact, partially or
//! fully overwritten (counts and bytes), a per-category and a per-folder breakdown, and
//! advisories (failing drive, TRIM, incomplete scan, ...). [`render_html`] turns it into
//! one self-contained HTML file: no scripts, fonts, images or other external resources
//! (a Content-Security-Policy forbids them all), print-ready through `@media print`, and
//! every value that came from the scanned disk (file names, paths, labels) is
//! HTML-escaped. [`write_report`] stores it atomically.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use bib_io::{SmartHealth, SmartStatus};
use serde::{Deserialize, Serialize};

use crate::category::EntryCategory;
use crate::error::{EngineError, Result};
use crate::scanner::{describe_target, ScanMode, ScanStatus};
use crate::session::{ScanSession, TallyGroup};
use crate::util::format_bytes;

/// Files and bytes by recovery health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HealthTally {
    /// Files counted.
    pub files: u64,
    /// Their total size.
    pub bytes: u64,
    /// Files believed fully intact.
    pub intact_files: u64,
    /// Bytes of intact files.
    pub intact_bytes: u64,
    /// Partly overwritten files.
    pub partial_files: u64,
    /// Bytes of partly overwritten files.
    pub partial_bytes: u64,
    /// Fully overwritten files.
    pub overwritten_files: u64,
    /// Bytes of fully overwritten files.
    pub overwritten_bytes: u64,
    /// Files of unknown health.
    pub unknown_files: u64,
    /// Bytes of files of unknown health.
    pub unknown_bytes: u64,
    /// Deleted files among them.
    pub deleted_files: u64,
    /// Bytes of deleted files.
    pub deleted_bytes: u64,
}

impl HealthTally {
    /// Share of bytes that are intact or of unknown (not known to be damaged) health,
    /// in percent (100 for an empty tally).
    pub fn recoverable_pct(&self) -> f64 {
        if self.bytes == 0 {
            return 100.0;
        }
        let good = self.intact_bytes.saturating_add(self.unknown_bytes);
        (good as f64 / self.bytes as f64 * 100.0).clamp(0.0, 100.0)
    }
}

/// The scanned source.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SourceSummary {
    /// Device node or image path.
    pub path: String,
    /// Size of the source in bytes.
    pub size: u64,
    /// What was scanned (`partition 2`, `the whole device`).
    pub target: String,
    /// Size of the scanned target.
    pub target_size: u64,
    /// Filesystem name, when one was recognized.
    pub filesystem: Option<String>,
    /// Volume label.
    pub label: Option<String>,
    /// Allocation block size.
    pub block_size: Option<u32>,
    /// `true` for an encrypted volume.
    pub encrypted: bool,
    /// Scan mode.
    pub scan_mode: String,
    /// Scan status.
    pub scan_status: String,
    /// Scan start, ms since the epoch.
    pub started_at: i64,
    /// Scan end, ms since the epoch.
    pub finished_at: Option<i64>,
}

/// One row of a breakdown table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakdownRow {
    /// Category name or folder path.
    pub label: String,
    /// The numbers.
    pub tally: HealthTally,
}

/// Severity of an advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryLevel {
    /// Something to act on before anything else.
    Critical,
    /// Worth knowing before recovering.
    Warning,
    /// Context.
    Info,
}

/// A recommendation or finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// Severity.
    pub level: AdvisoryLevel,
    /// Plain-language message.
    pub message: String,
}

/// Everything shown in the report (also serializable as JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Report title.
    pub title: String,
    /// When the report was generated, ms since the epoch.
    pub generated_at_ms: i64,
    /// Version of the tool.
    pub tool_version: String,
    /// Session file, if saved.
    pub session_path: Option<String>,
    /// The scanned source.
    pub source: SourceSummary,
    /// Drive health, when it could be read.
    pub smart: Option<SmartHealth>,
    /// Totals over every file.
    pub totals: HealthTally,
    /// Folders found.
    pub folders_found: u64,
    /// Raw carved files (without names).
    pub carved_files: u64,
    /// Per-category breakdown.
    pub categories: Vec<BreakdownRow>,
    /// Per-folder breakdown (files directly in each folder), largest first.
    pub folders: Vec<BreakdownRow>,
    /// `true` when more folders exist than are listed.
    pub folders_truncated: bool,
    /// Scan warnings (bounded).
    pub warnings: Vec<String>,
    /// Warnings not listed.
    pub warnings_omitted: u64,
    /// Findings and recommendations, most severe first.
    pub advisories: Vec<Advisory>,
}

/// Options of [`build_report`].
#[derive(Debug, Clone, Default)]
pub struct ReportOptions {
    /// Report title (default: `Recovery report`).
    pub title: Option<String>,
    /// Drive health read by the caller (e.g. with `bib_io::read_smart_health`).
    pub smart: Option<SmartHealth>,
    /// Folder rows to list (default 200, at most 5,000).
    pub max_folders: usize,
    /// Fixed generation time (tests); default now.
    pub generated_at_ms: Option<i64>,
}

const MAX_WARNINGS: usize = 50;

fn mode_name(m: ScanMode) -> &'static str {
    match m {
        ScanMode::FastOnly => "Fast",
        ScanMode::DeepMetadata => "Deep",
        ScanMode::FullWithCarve => "Full (deep + carving)",
        ScanMode::CarveOnly => "Carving only",
    }
}

fn status_name(s: ScanStatus) -> String {
    match serde_json::to_value(s) {
        Ok(serde_json::Value::String(v)) => v.replace('_', " "),
        _ => "unknown".into(),
    }
}

/// Gathers the report data from `session`.
pub fn build_report(session: &ScanSession, opts: &ReportOptions) -> Result<HealthReport> {
    let meta = session
        .scan_meta()?
        .ok_or_else(|| EngineError::InvalidArgument("the session holds no scan".into()))?;
    let volume = session.volume()?;
    let stats = session.get_stats()?;
    let source = SourceSummary {
        path: meta.source_path.clone(),
        size: meta.source_size,
        target: describe_target(&meta.target),
        target_size: meta.target.len_bytes,
        filesystem: volume.as_ref().map(|v| v.kind.display_name().to_string()),
        label: volume.as_ref().and_then(|v| v.label.clone()),
        block_size: volume.as_ref().map(|v| v.block_size).filter(|&b| b > 0),
        encrypted: volume.as_ref().is_some_and(|v| v.encrypted),
        scan_mode: mode_name(meta.metadata_mode.unwrap_or(meta.mode)).into(),
        scan_status: status_name(meta.status),
        started_at: meta.started_at,
        finished_at: meta.finished_at,
    };
    let totals = session
        .health_tallies(TallyGroup::All, 1)?
        .into_iter()
        .next()
        .map(|(_, _, t)| t)
        .unwrap_or_default();
    let categories = session
        .health_tallies(TallyGroup::Category, 64)?
        .into_iter()
        .map(|(name, _, tally)| BreakdownRow {
            label: name
                .as_deref()
                .and_then(EntryCategory::parse)
                .map(|c| capitalize(c.as_str()))
                .unwrap_or_else(|| "Other".into()),
            tally,
        })
        .collect();
    let max_folders = match opts.max_folders {
        0 => 200,
        n => n.min(5_000),
    };
    let folder_rows = session.health_tallies(TallyGroup::Folder, max_folders as u64 + 1)?;
    let folders_truncated = folder_rows.len() > max_folders;
    let mut folders = Vec::new();
    for (_, parent, tally) in folder_rows.into_iter().take(max_folders) {
        let label = match parent {
            Some(id) => session
                .get_entry(id)?
                .map(|e| {
                    if e.path.is_empty() {
                        "/".into()
                    } else {
                        e.path
                    }
                })
                .unwrap_or_else(|| format!("(folder #{id})")),
            None => "(top level)".into(),
        };
        folders.push(BreakdownRow { label, tally });
    }
    let all_warnings = session.warnings()?;
    let warnings_omitted = all_warnings.len().saturating_sub(MAX_WARNINGS) as u64;
    let warnings: Vec<String> = all_warnings.into_iter().take(MAX_WARNINGS).collect();
    let content = session.content_status_counts()?;
    let advisories = advisories(&meta, opts.smart.as_ref(), &totals, &content, &source);
    Ok(HealthReport {
        title: opts
            .title
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "Recovery report".into()),
        generated_at_ms: opts.generated_at_ms.unwrap_or_else(crate::util::now_ms),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        session_path: session.path().map(|p| p.to_string_lossy().into_owned()),
        source,
        smart: opts.smart.clone(),
        totals,
        folders_found: stats.folders,
        carved_files: stats.carved_files,
        categories,
        folders,
        folders_truncated,
        warnings,
        warnings_omitted,
        advisories,
    })
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn advisories(
    meta: &crate::session::ScanMeta,
    smart: Option<&SmartHealth>,
    totals: &HealthTally,
    content: &std::collections::HashMap<String, u64>,
    source: &SourceSummary,
) -> Vec<Advisory> {
    let mut out = Vec::new();
    let mut push = |level, message: String| out.push(Advisory { level, message });
    if let Some(s) = smart {
        match s.status {
            SmartStatus::Failing => push(
                AdvisoryLevel::Critical,
                format!(
                    "The drive reports it is failing ({}). Image it first (bib image) and \
                     recover from the image to avoid losing more data.",
                    s.summary
                ),
            ),
            SmartStatus::Warning => push(
                AdvisoryLevel::Warning,
                format!(
                    "The drive shows signs of wear ({}). Consider imaging it before a long \
                     recovery.",
                    s.summary
                ),
            ),
            _ => {}
        }
    }
    if meta.status != ScanStatus::Completed {
        push(
            AdvisoryLevel::Warning,
            format!(
                "The scan is {}: the numbers below cover only what was found so far. \
                 Resume it to complete the picture.",
                status_name(meta.status)
            ),
        );
    }
    if meta.mode.carves() && !meta.carve_done {
        push(
            AdvisoryLevel::Warning,
            "Signature carving did not finish: files without surviving names may still be \
             found by resuming the scan."
                .into(),
        );
    }
    let zeroed = content.get("zeroed_trim").copied().unwrap_or(0);
    if zeroed > 0 {
        push(
            AdvisoryLevel::Warning,
            format!(
                "{zeroed} deleted file(s) read back as zeros: the SSD most likely erased them \
                 with TRIM, and their content cannot be recovered from this drive."
            ),
        );
    }
    if totals.overwritten_files > 0 {
        push(
            AdvisoryLevel::Warning,
            format!(
                "{} file(s) ({}) are fully overwritten; recovering them yields other data.",
                totals.overwritten_files,
                format_bytes(totals.overwritten_bytes)
            ),
        );
    }
    if totals.partial_files > 0 {
        push(
            AdvisoryLevel::Info,
            format!(
                "{} file(s) ({}) are partly overwritten and may open with damage.",
                totals.partial_files,
                format_bytes(totals.partial_bytes)
            ),
        );
    }
    if source.encrypted {
        push(
            AdvisoryLevel::Info,
            "The volume is encrypted: keep the password or recovery key at hand to read file \
             contents."
                .into(),
        );
    }
    if totals.files > 0 {
        push(
            AdvisoryLevel::Info,
            "Recover to a different drive than the one being scanned, so recovered files \
             cannot overwrite what is still to be recovered."
                .into(),
        );
    }
    out.sort_by_key(|a| a.level);
    out
}

// ---------------------------------------------------------------------- HTML

/// Escapes text for HTML element content and quoted attribute values.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Control characters (other than whitespace) have no business in a report.
            c if c.is_control() && !matches!(c, '\n' | '\t') => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// `YYYY-MM-DD HH:MM UTC` of a Unix ms timestamp.
fn fmt_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60
    )
}

fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0).clamp(0.0, 100.0)
    }
}

/// A stacked health bar (widths are computed numbers, never user text).
fn bar(t: &HealthTally) -> String {
    let segs = [
        ("ok", t.intact_bytes),
        ("unk", t.unknown_bytes),
        ("part", t.partial_bytes),
        ("over", t.overwritten_bytes),
    ];
    let mut s = String::from("<div class=\"bar\" role=\"img\" aria-label=\"");
    let _ = write!(s, "{:.0}% recoverable\">", t.recoverable_pct());
    for (class, bytes) in segs {
        let w = pct(bytes, t.bytes);
        if w > 0.0 {
            let _ = write!(s, "<span class=\"{class}\" style=\"width:{w:.2}%\"></span>");
        }
    }
    s.push_str("</div>");
    s
}

fn tally_cells(t: &HealthTally) -> String {
    format!(
        "<td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
         <td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
         <td class=\"num\">{:.0}%</td><td class=\"barcell\">{}</td>",
        t.files,
        escape_html(&format_bytes(t.bytes)),
        t.intact_files,
        t.partial_files,
        t.overwritten_files,
        t.deleted_files,
        t.recoverable_pct(),
        bar(t)
    )
}

const TABLE_HEAD: &str = "<th class=\"num\">Files</th><th class=\"num\">Size</th>\
<th class=\"num\">Intact</th><th class=\"num\">Partial</th><th class=\"num\">Overwritten</th>\
<th class=\"num\">Deleted</th><th class=\"num\">Recoverable</th><th>Health</th>";

const CSS: &str = r#"
:root{--ink:#16181d;--muted:#5c6370;--line:#e3e5e9;--bg:#ffffff;--panel:#f6f7f9;
--ok:#2f8f5b;--unk:#9aa3ae;--part:#d49a1c;--over:#c8453a;--crit:#b3261e;--warn:#9a6700;--info:#2c5fa8}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 32px 64px}
h1{font-size:26px;line-height:1.2;margin:0 0 6px;letter-spacing:-.01em}
h2{font-size:16px;margin:40px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);font-size:12.5px;margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:24px}
.tile{background:var(--panel);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.tile .v{font-size:22px;font-weight:600;margin-top:2px;font-variant-numeric:tabular-nums}
.tile .s{color:var(--muted);font-size:12.5px;font-variant-numeric:tabular-nums}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 24px;margin:0}
dl.kv dt{color:var(--muted)}
dl.kv dd{margin:0;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-size:12px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.03em}
td.path{overflow-wrap:anywhere;max-width:340px}
.num{text-align:right;white-space:nowrap}
.barcell{width:140px}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line);min-width:100px}
.bar span{display:block;height:100%}
.ok{background:var(--ok)}.unk{background:var(--unk)}.part{background:var(--part)}.over{background:var(--over)}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--muted);font-size:12.5px;margin-top:10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
ul.adv{list-style:none;padding:0;margin:0}
ul.adv li{padding:10px 14px;border-radius:8px;margin-bottom:8px;background:var(--panel);border-left:4px solid var(--info)}
ul.adv li.critical{border-left-color:var(--crit)}
ul.adv li.warning{border-left-color:var(--warn)}
ul.adv b{display:inline-block;min-width:72px;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
ul.warn{margin:0;padding-left:18px;color:var(--muted);font-size:13px}
ul.warn li{overflow-wrap:anywhere}
.note{color:var(--muted);font-size:12.5px;margin-top:8px}
footer{margin-top:48px;color:var(--muted);font-size:12px}
@media (max-width:640px){main{padding:24px 16px}.barcell{display:none}}
@media print{
 @page{margin:14mm}
 body{font-size:11px}
 main{max-width:none;padding:0}
 h2{break-after:avoid;margin-top:24px}
 tr,.tile,ul.adv li{break-inside:avoid}
 .tile,ul.adv li{background:none;border:1px solid var(--line)}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
"#;

/// Renders `report` as one self-contained HTML document.
pub fn render_html(report: &HealthReport) -> String {
    let e = escape_html;
    let t = &report.totals;
    let mut h = String::with_capacity(32 << 10);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
    );
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str("<meta name=\"referrer\" content=\"no-referrer\">");
    let _ = write!(h, "<title>{}</title>", e(&report.title));
    let _ = write!(h, "<style>{CSS}</style></head><body><main>");

    // Header.
    let _ = write!(h, "<h1>{}</h1>", e(&report.title));
    let _ = write!(
        h,
        "<p class=\"meta\">{} · {} · BringItBack {}</p>",
        e(&report.source.path),
        e(&fmt_time(report.generated_at_ms)),
        e(&report.tool_version)
    );

    // Key numbers.
    h.push_str("<div class=\"grid\">");
    let tile = |h: &mut String, k: &str, v: String, s: String| {
        let _ = write!(
            h,
            "<div class=\"tile\"><div class=\"k\">{}</div><div class=\"v\">{}</div>\
             <div class=\"s\">{}</div></div>",
            e(k),
            e(&v),
            e(&s)
        );
    };
    tile(
        &mut h,
        "Files found",
        t.files.to_string(),
        format_bytes(t.bytes),
    );
    tile(
        &mut h,
        "Recoverable",
        format!("{:.0}%", t.recoverable_pct()),
        "of bytes intact or undamaged".into(),
    );
    tile(
        &mut h,
        "Intact",
        t.intact_files.to_string(),
        format_bytes(t.intact_bytes),
    );
    tile(
        &mut h,
        "Partial",
        t.partial_files.to_string(),
        format_bytes(t.partial_bytes),
    );
    tile(
        &mut h,
        "Overwritten",
        t.overwritten_files.to_string(),
        format_bytes(t.overwritten_bytes),
    );
    tile(
        &mut h,
        "Deleted",
        t.deleted_files.to_string(),
        format_bytes(t.deleted_bytes),
    );
    h.push_str("</div>");
    h.push_str(&bar(t).replace(
        "class=\"bar\"",
        "class=\"bar\" style=\"margin-top:16px;height:10px\"",
    ));
    h.push_str(
        "<div class=\"legend\"><span><i class=\"ok\"></i>Intact</span>\
         <span><i class=\"unk\"></i>Unknown</span><span><i class=\"part\"></i>Partial</span>\
         <span><i class=\"over\"></i>Overwritten</span></div>",
    );

    // Advisories.
    if !report.advisories.is_empty() {
        h.push_str("<h2>Advisories</h2><ul class=\"adv\">");
        for a in &report.advisories {
            let (class, label) = match a.level {
                AdvisoryLevel::Critical => ("critical", "Critical"),
                AdvisoryLevel::Warning => ("warning", "Warning"),
                AdvisoryLevel::Info => ("info", "Note"),
            };
            let _ = write!(
                h,
                "<li class=\"{class}\"><b>{label}</b> {}</li>",
                e(&a.message)
            );
        }
        h.push_str("</ul>");
    }

    // Source.
    let s = &report.source;
    h.push_str("<h2>Source</h2><dl class=\"kv\">");
    let kv = |h: &mut String, k: &str, v: &str| {
        let _ = write!(h, "<dt>{}</dt><dd>{}</dd>", e(k), e(v));
    };
    kv(&mut h, "Device or image", &s.path);
    kv(&mut h, "Size", &format_bytes(s.size));
    kv(
        &mut h,
        "Scanned",
        &format!(
            "{} ({})",
            capitalize(&s.target),
            format_bytes(s.target_size)
        ),
    );
    kv(
        &mut h,
        "Filesystem",
        s.filesystem.as_deref().unwrap_or("not recognized"),
    );
    if let Some(l) = &s.label {
        kv(&mut h, "Volume label", l);
    }
    if let Some(b) = s.block_size {
        kv(&mut h, "Block size", &format!("{b} bytes"));
    }
    kv(&mut h, "Encrypted", if s.encrypted { "yes" } else { "no" });
    kv(
        &mut h,
        "Scan",
        &format!("{} · {}", s.scan_mode, s.scan_status),
    );
    kv(&mut h, "Started", &fmt_time(s.started_at));
    if let Some(f) = s.finished_at {
        kv(&mut h, "Finished", &fmt_time(f));
    }
    kv(&mut h, "Folders found", &report.folders_found.to_string());
    kv(&mut h, "Carved files", &report.carved_files.to_string());
    if let Some(p) = &report.session_path {
        kv(&mut h, "Session", p);
    }
    h.push_str("</dl>");

    // Drive health.
    h.push_str("<h2>Drive health (S.M.A.R.T.)</h2>");
    match &report.smart {
        Some(sm) => {
            h.push_str("<dl class=\"kv\">");
            let status = match sm.status {
                SmartStatus::Healthy => "Healthy",
                SmartStatus::Warning => "Warning",
                SmartStatus::Failing => "Failing",
                SmartStatus::Unknown => "Unavailable",
            };
            kv(&mut h, "Status", status);
            kv(&mut h, "Summary", &sm.summary);
            let opt = |v: Option<u64>| v.map(|v| v.to_string());
            for (k, v) in [
                ("Temperature", sm.temperature_c.map(|t| format!("{t} °C"))),
                ("Power-on hours", opt(sm.power_on_hours)),
                ("Reallocated sectors", opt(sm.reallocated_sectors)),
                ("Pending sectors", opt(sm.pending_sectors)),
                ("Uncorrectable", opt(sm.uncorrectable_sectors)),
                ("Media errors (NVMe)", opt(sm.nvme_media_errors)),
                ("Wear (NVMe)", sm.nvme_wear_pct.map(|w| format!("{w}%"))),
            ] {
                if let Some(v) = v {
                    kv(&mut h, k, &v);
                }
            }
            h.push_str("</dl>");
        }
        None => h.push_str(
            "<p class=\"note\">Not read (disk images have none; use --smart on a drive).</p>",
        ),
    }

    // Categories.
    h.push_str("<h2>By category</h2>");
    if report.categories.is_empty() {
        h.push_str("<p class=\"note\">No files were found.</p>");
    } else {
        let _ = write!(
            h,
            "<table><thead><tr><th>Category</th>{TABLE_HEAD}</tr></thead><tbody>"
        );
        for r in &report.categories {
            let _ = write!(
                h,
                "<tr><td>{}</td>{}</tr>",
                e(&r.label),
                tally_cells(&r.tally)
            );
        }
        h.push_str("</tbody></table>");
    }

    // Folders.
    h.push_str("<h2>By folder</h2>");
    if report.folders.is_empty() {
        h.push_str("<p class=\"note\">No files were found.</p>");
    } else {
        let _ = write!(
            h,
            "<table><thead><tr><th>Folder</th>{TABLE_HEAD}</tr></thead><tbody>"
        );
        for r in &report.folders {
            let _ = write!(
                h,
                "<tr><td class=\"path\">{}</td>{}</tr>",
                e(&r.label),
                tally_cells(&r.tally)
            );
        }
        h.push_str("</tbody></table>");
        h.push_str("<p class=\"note\">Files directly in each folder, largest first.");
        if report.folders_truncated {
            let _ = write!(
                h,
                " Only the first {} folders are listed.",
                report.folders.len()
            );
        }
        h.push_str("</p>");
    }

    // Warnings.
    if !report.warnings.is_empty() {
        h.push_str("<h2>Scan warnings</h2><ul class=\"warn\">");
        for w in &report.warnings {
            let _ = write!(h, "<li>{}</li>", e(w));
        }
        h.push_str("</ul>");
        if report.warnings_omitted > 0 {
            let _ = write!(
                h,
                "<p class=\"note\">{} more warnings are stored in the session.</p>",
                report.warnings_omitted
            );
        }
    }

    let _ = write!(
        h,
        "<footer>Generated by BringItBack {} on {}. The source was opened read-only.</footer>",
        e(&report.tool_version),
        e(&fmt_time(report.generated_at_ms))
    );
    h.push_str("</main></body></html>\n");
    h
}

/// Builds the report of `session` and writes it to `path` (through a temporary file in
/// the same folder, renamed into place, so a crash never leaves half a report).
/// Returns the report data.
pub fn write_report(
    session: &ScanSession,
    opts: &ReportOptions,
    path: &Path,
) -> Result<HealthReport> {
    let report = build_report(session, opts)?;
    let html = render_html(&report);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| EngineError::InvalidArgument("the report path has no file name".into()))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        if let Err(e) = f.write_all(html.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::devices::Source;
    use crate::session::ScanMeta;
    use bib_carver::{CarvedFile, Confidence, FileCategory, SignatureKind};
    use std::sync::Arc;

    fn session_with(names: &[(&str, u64)]) -> ScanSession {
        let source = Source::from_device(
            "mem",
            Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 1 << 20])),
        )
        .unwrap();
        let spec = source.target(None).unwrap().spec;
        let mut session = ScanSession::in_memory().unwrap();
        session
            .put_scan_meta(&ScanMeta {
                source_path: "/dev/<b>disk9</b>".into(),
                source_size: source.len(),
                target: spec,
                mode: ScanMode::CarveOnly,
                history_id: None,
                status: ScanStatus::Completed,
                started_at: 1_700_000_000_000,
                updated_at: 0,
                finished_at: Some(1_700_000_100_000),
                metadata_mode: None,
                carve_done: true,
                carve_checkpoint: 0,
                carve_total: 0,
                error: None,
            })
            .unwrap();
        let carved: Vec<(CarvedFile, u64)> = names
            .iter()
            .enumerate()
            .map(|(i, &(name, size))| {
                (
                    CarvedFile {
                        id: i as u64 + 1,
                        kind: SignatureKind::Jpeg,
                        category: FileCategory::Photo,
                        extension: "jpg",
                        mime_type: "image/jpeg",
                        offset: (i as u64 + 1) * 4096,
                        size,
                        confidence: Confidence::High,
                        size_validated: true,
                        suggested_name: name.to_string(),
                        overlaps_known_extent: false,
                        known_extent_overlap_bytes: 0,
                    },
                    0,
                )
            })
            .collect();
        session.insert_carved(&carved).unwrap();
        session
    }

    #[test]
    fn escaping_covers_every_special_character() {
        assert_eq!(
            escape_html(r#"<script>alert(1)</script>&"'"#),
            "&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;&#39;"
        );
        assert_eq!(escape_html("a\u{1b}[31mb"), "a\u{FFFD}[31mb");
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_time(1_700_000_000_000), "2023-11-14 22:13 UTC");
    }

    #[test]
    fn report_counts_and_escapes_hostile_names() {
        let hostile = "<script>alert(1)</script>.jpg";
        let mut session = session_with(&[
            (hostile, 4096),
            ("\"><img src=x onerror=alert(2)>.jpg", 1000),
            ("ok.jpg", 2048),
        ]);
        let report = build_report(
            &session,
            &ReportOptions {
                title: Some("Report <for> \"Bob\"".into()),
                generated_at_ms: Some(1_700_000_000_000),
                ..ReportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.totals.files, 3);
        assert_eq!(report.totals.bytes, 4096 + 1000 + 2048);
        assert_eq!(report.categories.len(), 1);
        assert_eq!(report.categories[0].label, "Photo");
        assert!(!report.folders.is_empty());

        // Hostile text reaches the report through warnings and folder paths too.
        session.add_warning("<script>alert(3)</script>").unwrap();
        let mut report = build_report(
            &session,
            &ReportOptions {
                title: Some("Report <for> \"Bob\"".into()),
                generated_at_ms: Some(1_700_000_000_000),
                ..ReportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.warnings,
            vec!["<script>alert(3)</script>".to_string()]
        );
        report.folders.push(BreakdownRow {
            label: format!("/Users/x/{hostile}/\"><svg onload=alert(4)>"),
            tally: report.totals,
        });

        let html = render_html(&report);
        assert!(html.contains("&lt;script&gt;alert(3)&lt;/script&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.jpg"));
        assert!(!html.contains("<svg"));
        assert!(html.starts_with("<!DOCTYPE html>"));
        // No live markup from disk data, anywhere.
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<b>disk9"));
        assert!(html.contains("/dev/&lt;b&gt;disk9&lt;/b&gt;"));
        assert!(html.contains("Report &lt;for&gt; &quot;Bob&quot;"));
        // Self-contained: no external fetches of any kind.
        for needle in ["http://", "https://", "@import", "url(", "<link", "<iframe"] {
            assert!(!html.contains(needle), "{needle}");
        }
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("@media print"));
        // Balanced document.
        assert_eq!(
            html.matches("<table>").count(),
            html.matches("</table>").count()
        );
        assert!(html.trim_end().ends_with("</html>"));
    }

    #[test]
    fn write_report_is_atomic_and_complete() {
        let session = session_with(&[("a.jpg", 10)]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.html");
        write_report(&session, &ReportOptions::default(), &path).unwrap();
        let html = std::fs::read_to_string(&path).unwrap();
        assert!(html.contains("Recovery report"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn advisories_flag_a_failing_drive_first() {
        let session = session_with(&[("a.jpg", 10)]);
        let smart = SmartHealth {
            status: SmartStatus::Failing,
            recommend_image_first: true,
            summary: "5 <pending> sectors".into(),
            ..SmartHealth::default()
        };
        let report = build_report(
            &session,
            &ReportOptions {
                smart: Some(smart),
                ..ReportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.advisories[0].level, AdvisoryLevel::Critical);
        let html = render_html(&report);
        assert!(html.contains("5 &lt;pending&gt; sectors"));
    }
}
