//! `bib sqlite-carve`: recover deleted rows from a SQLite database, `-wal` file, or disk
//! image.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bib_carver::sqlite_carve::{
    carve_sqlite_deleted, RecordSource, SqliteCarveResult, SqliteDeletedRecord, SqliteTableSchema,
    SqliteValue,
};
use bib_carver::{CarveConfig, Carver, CategorySet, FileCategory, ReadAt};
use bib_engine::{EngineError, Source};
use bib_io::{BlockDevice, SliceBlockDevice};
use clap::Args;
use serde::Serialize;

use crate::{fmt, print_json, CliResult};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: [u8; 4] = [0x37, 0x7F, 0x06, 0x82];
const WAL_MAGIC_BE: [u8; 4] = [0x37, 0x7F, 0x06, 0x83];

#[derive(Args)]
pub struct SqliteCarveArgs {
    /// SQLite database file, `-wal` file, or disk image / device containing SQLite databases
    source: PathBuf,
    /// Explicit SQLite `-wal` journal file (auto-detected next to a `.sqlite`/`.db` file
    /// when omitted)
    #[arg(long, value_name = "WAL_FILE")]
    wal: Option<PathBuf>,
    /// Maximum number of deleted rows to return
    #[arg(long, short = 'n', default_value_t = 500)]
    limit: usize,
    /// Byte offset in the source to start from (e.g. 0, 1M, 0x2000)
    #[arg(long, default_value = "0", value_parser = fmt::parse_size)]
    offset: u64,
    /// Byte length of the slice to inspect (default: to end of source)
    #[arg(long, value_parser = fmt::parse_size)]
    length: Option<u64>,
    /// JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct TableJson {
    name: String,
    root_page: u32,
    columns: Vec<String>,
    column_types: Vec<String>,
}

#[derive(Serialize)]
struct RecordJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    database_offset: Option<u64>,
    table: String,
    page_num: u32,
    offset: u64,
    rowid: Option<i64>,
    source: &'static str,
    from_wal: bool,
    header_reconstructed: bool,
    values: Vec<serde_json::Value>,
}

#[derive(Serialize)]
struct SqliteCarveReport {
    source: PathBuf,
    databases_scanned: usize,
    page_size: u32,
    text_encoding: &'static str,
    pages_scanned: u64,
    freelist_pages: u64,
    wal_frames: u64,
    truncated: bool,
    tables: Vec<TableJson>,
    records: Vec<RecordJson>,
    warnings: Vec<String>,
}

fn source_label(s: RecordSource) -> &'static str {
    match s {
        RecordSource::Freeblock => "freeblock",
        RecordSource::UnallocatedSpace => "unallocated_space",
        RecordSource::FreelistPage => "freelist_page",
        RecordSource::SupersededPage => "superseded_page",
    }
}

fn encoding_label(enc: u32) -> &'static str {
    match enc {
        1 => "UTF-8",
        2 => "UTF-16LE",
        3 => "UTF-16BE",
        _ => "unknown",
    }
}

fn value_to_json(v: &SqliteValue) -> serde_json::Value {
    match v {
        SqliteValue::Null => serde_json::Value::Null,
        SqliteValue::Integer(n) => serde_json::json!(n),
        SqliteValue::Real(f) => serde_json::json!(f),
        SqliteValue::Text(s) => serde_json::json!(s),
        SqliteValue::Blob(bytes) => {
            let preview_len = bytes.len().min(64);
            let hex: String = bytes
                .get(..preview_len)
                .unwrap_or_default()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            serde_json::json!({
                "blob_len": bytes.len(),
                "hex": hex,
                "truncated": bytes.len() > preview_len,
            })
        }
    }
}

fn format_value_human(v: &SqliteValue) -> String {
    match v {
        SqliteValue::Null => "NULL".into(),
        SqliteValue::Integer(n) => n.to_string(),
        SqliteValue::Real(f) => format!("{f}"),
        SqliteValue::Text(s) => {
            let clean: String = s
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            fmt::ellipsize(&clean, 48)
        }
        SqliteValue::Blob(bytes) => format!("<blob {} B>", bytes.len()),
    }
}

fn convert_table(t: &SqliteTableSchema) -> TableJson {
    TableJson {
        name: t.name.clone(),
        root_page: t.root_page,
        columns: t.columns.clone(),
        column_types: t.column_types.clone(),
    }
}

fn convert_record(r: &SqliteDeletedRecord, db_offset: Option<u64>) -> RecordJson {
    RecordJson {
        database_offset: db_offset,
        table: r.table_name.clone(),
        page_num: r.page_num,
        offset: r.offset,
        rowid: r.rowid,
        source: source_label(r.source),
        from_wal: r.from_wal,
        header_reconstructed: r.header_reconstructed,
        values: r.values.iter().map(value_to_json).collect(),
    }
}

fn sibling_wal(db_path: &Path) -> Option<PathBuf> {
    let mut os = db_path.as_os_str().to_owned();
    os.push("-wal");
    let candidate = PathBuf::from(os);
    candidate.is_file().then_some(candidate)
}

fn sibling_db_for_wal(wal_path: &Path) -> Option<PathBuf> {
    let s = wal_path.to_str()?;
    let stem = s.strip_suffix("-wal")?;
    let candidate = PathBuf::from(stem);
    candidate.is_file().then_some(candidate)
}

fn carve_single_db(
    db: &dyn ReadAt,
    wal: Option<&dyn ReadAt>,
    limit: usize,
    db_offset: Option<u64>,
    report: &mut SqliteCarveReport,
) {
    let res: SqliteCarveResult = carve_sqlite_deleted(db, wal, limit);
    report.databases_scanned += 1;
    if report.page_size == 0 {
        report.page_size = res.page_size;
        report.text_encoding = encoding_label(res.text_encoding);
    }
    report.pages_scanned += res.pages_scanned;
    report.freelist_pages += res.freelist_pages;
    report.wal_frames += res.wal_frames;
    report.truncated |= res.truncated;
    for t in &res.tables {
        if !report.tables.iter().any(|x| x.name == t.name) {
            report.tables.push(convert_table(t));
        }
    }
    for r in &res.records {
        report.records.push(convert_record(r, db_offset));
    }
    report.warnings.extend(res.warnings);
}

pub fn sqlite_carve(a: SqliteCarveArgs) -> CliResult {
    let source = Source::open(&a.source)?;
    let full_dev = source.device();
    let total_len = BlockDevice::len(full_dev.as_ref());
    if a.offset > total_len {
        return Err(EngineError::InvalidArgument(format!(
            "--offset {} is past end of source ({})",
            a.offset,
            fmt::bytes(total_len)
        )));
    }
    let slice_len = match a.length {
        Some(l) => l.min(total_len.saturating_sub(a.offset)),
        None => total_len.saturating_sub(a.offset),
    };
    let slice: Arc<dyn BlockDevice> = if a.offset == 0 && slice_len == total_len {
        Arc::clone(&full_dev)
    } else {
        Arc::new(SliceBlockDevice::new(
            Arc::clone(&full_dev),
            a.offset,
            slice_len,
        ))
    };

    let mut head = [0u8; 16];
    let head_read = BlockDevice::read_at(slice.as_ref(), 0, &mut head).unwrap_or(0);
    let head_slice = head.get(..head_read).unwrap_or_default();

    let mut report = SqliteCarveReport {
        source: a.source.clone(),
        databases_scanned: 0,
        page_size: 0,
        text_encoding: "unknown",
        pages_scanned: 0,
        freelist_pages: 0,
        wal_frames: 0,
        truncated: false,
        tables: Vec::new(),
        records: Vec::new(),
        warnings: Vec::new(),
    };

    let limit = a.limit.max(1);

    if head_slice == SQLITE_MAGIC {
        let wal_path = a
            .wal
            .clone()
            .or_else(|| (a.offset == 0 && a.length.is_none()).then(|| sibling_wal(&a.source))?);
        let wal_src = wal_path.as_deref().map(Source::open).transpose()?;
        let wal_dev = wal_src.as_ref().map(Source::device);
        carve_single_db(
            &slice,
            wal_dev.as_ref().map(|d| d as &dyn ReadAt),
            limit,
            (a.offset > 0).then_some(a.offset),
            &mut report,
        );
    } else if head_slice.len() >= 4
        && (head_slice.get(..4) == Some(&WAL_MAGIC_LE)
            || head_slice.get(..4) == Some(&WAL_MAGIC_BE))
    {
        if let Some(db_path) = sibling_db_for_wal(&a.source) {
            let db_src = Source::open(&db_path)?;
            let db_dev = db_src.device();
            carve_single_db(
                &db_dev,
                Some(&slice as &dyn ReadAt),
                limit,
                None,
                &mut report,
            );
        } else {
            report.warnings.push(
                "input is a SQLite -wal file without a matching sibling database file; \
                 pass the main database file with `--wal <this-file>`"
                    .into(),
            );
        }
    } else {
        // Disk image or container file: locate embedded SQLite databases within the slice.
        let mut categories = CategorySet::empty();
        categories.insert(FileCategory::Database);
        let cfg = CarveConfig {
            enabled_categories: categories,
            ..CarveConfig::default()
        };
        let mut hits = Vec::new();
        let _summary = Carver::new().carve_stream(
            &slice,
            &cfg,
            |hit| {
                if hit.extension == "sqlite" {
                    hits.push(hit);
                }
            },
            |_| {},
        )?;
        let mut remaining = limit;
        for hit in hits {
            if remaining == 0 {
                report.truncated = true;
                break;
            }
            let db_slice: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(
                Arc::clone(&slice),
                hit.offset,
                hit.size,
            ));
            let before = report.records.len();
            carve_single_db(
                &db_slice,
                None,
                remaining,
                Some(a.offset.saturating_add(hit.offset)),
                &mut report,
            );
            let added = report.records.len().saturating_sub(before);
            remaining = remaining.saturating_sub(added);
        }
        if report.databases_scanned == 0 {
            report
                .warnings
                .push("no SQLite 3 database header found in source range".into());
        }
    }

    if a.json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }

    if report.databases_scanned == 0 {
        println!("No SQLite databases found in {}.", a.source.display());
        for w in &report.warnings {
            println!("  warning: {w}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "SQLite carve: {} ({} database(s), page size {} B, {}, {} page(s) scanned, {} freelist, {} WAL frames)",
        a.source.display(),
        report.databases_scanned,
        report.page_size,
        report.text_encoding,
        fmt::count(report.pages_scanned),
        fmt::count(report.freelist_pages),
        fmt::count(report.wal_frames)
    );

    if report.records.is_empty() {
        println!("No deleted SQLite rows found.");
    } else {
        println!(
            "Recovered {} deleted row(s){}:",
            fmt::count(report.records.len() as u64),
            if report.truncated {
                " (limit reached; pass --limit to see more)"
            } else {
                ""
            }
        );

        let col_map: BTreeMap<&str, &[String]> = report
            .tables
            .iter()
            .map(|t| (t.name.as_str(), t.columns.as_slice()))
            .collect();

        let mut by_table: BTreeMap<&str, Vec<&RecordJson>> = BTreeMap::new();
        for rec in &report.records {
            by_table.entry(rec.table.as_str()).or_default().push(rec);
        }

        for (table, rows) in by_table {
            let cols = col_map.get(table).copied().unwrap_or(&[]);
            println!("\nTable {table} ({} row(s)):", rows.len());
            if !cols.is_empty() {
                println!("  columns: {}", cols.join(", "));
            }
            for r in rows {
                let rowid = r.rowid.map_or_else(|| "-".into(), |id| id.to_string());
                let wal_tag = if r.from_wal { " [WAL]" } else { "" };
                let vals: Vec<String> = r.values.iter().map(format_json_value_human).collect();
                println!(
                    "  rowid={rowid:<6} page={:<5} {:<17}{wal_tag} | {}",
                    r.page_num,
                    r.source,
                    vals.join(" | ")
                );
            }
        }
    }

    for w in &report.warnings {
        println!("warning: {w}");
    }

    Ok(ExitCode::SUCCESS)
}

fn format_json_value_human(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "NULL".into(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => format_value_human(&SqliteValue::Text(s.clone())),
        serde_json::Value::Object(map) => {
            if let Some(len) = map.get("blob_len").and_then(serde_json::Value::as_u64) {
                format!("<blob {len} B>")
            } else {
                fmt::ellipsize(&v.to_string(), 48)
            }
        }
        serde_json::Value::Array(_) => fmt::ellipsize(&v.to_string(), 48),
    }
}
