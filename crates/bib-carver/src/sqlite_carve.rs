//! SQLite deleted-record carving.
//!
//! When SQLite deletes a row it does not erase it (unless `secure_delete` is
//! on): the cell is unlinked from its page and its space becomes a
//! *freeblock* (or part of the page's *unallocated* gap), and pages emptied
//! by large deletes go to the *freelist* intact. Only the first four bytes
//! of each deleted cell are overwritten with the freeblock link and size,
//! which destroys the payload-length and rowid varints and, for small
//! records, the start of the record header.
//!
//! [`carve_sqlite_deleted`] reads the schema from `sqlite_master` (page 1) to
//! map b-tree pages to tables and column lists, then recovers records from:
//!
//! * freeblocks and unallocated space of live table-leaf pages, rebuilding
//!   the clobbered record header from the table's column count and the
//!   freeblock size;
//! * freelist trunk and leaf pages, and pages no b-tree references;
//! * superseded page versions: database pages replaced by a newer `-wal`
//!   frame and older WAL frames of the same page.
//!
//! Every record is validated against SQLite's serial-type rules, the table's
//! column count and declared types, and de-duplicated against the live rows,
//! so stale copies of rows that still exist are not reported as deleted.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use crate::reader::ReadAt;
use crate::util::{be16_at, be32_at, read_exact_vec};

/// A decoded SQLite value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqliteValue {
    /// SQL `NULL`.
    Null,
    /// A signed integer.
    Integer(i64),
    /// An IEEE 754 double.
    Real(f64),
    /// Text, decoded from the database text encoding.
    Text(String),
    /// A BLOB.
    Blob(Vec<u8>),
}

/// Where a carved record was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordSource {
    /// A freeblock inside a table-leaf page.
    Freeblock,
    /// The unallocated gap between a page's cell pointers and cell content.
    UnallocatedSpace,
    /// A freelist trunk/leaf page, or a page no b-tree references.
    FreelistPage,
    /// A cell of an older version of a page (a database page superseded by
    /// a WAL frame, or an older WAL frame).
    SupersededPage,
}

/// A recovered deleted (or superseded) row.
#[derive(Debug, Clone, PartialEq)]
pub struct SqliteDeletedRecord {
    /// Table the record belongs to (by page ownership or schema match).
    pub table_name: String,
    /// Page number the record was found on.
    pub page_num: u32,
    /// Absolute byte offset of the record's cell in the database file, or in
    /// the WAL file when [`Self::from_wal`] is set.
    pub offset: u64,
    /// Column values, one per table column (`INTEGER PRIMARY KEY` columns
    /// hold the rowid when it survived).
    pub values: Vec<SqliteValue>,
    /// The rowid, when the cell header survived.
    pub rowid: Option<i64>,
    /// Where the record was found.
    pub source: RecordSource,
    /// The record was found in a WAL frame.
    pub from_wal: bool,
    /// The record header was partially overwritten and reconstructed.
    pub header_reconstructed: bool,
}

/// A table described by `sqlite_master`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTableSchema {
    /// Table name.
    pub name: String,
    /// Root page of the table b-tree.
    pub root_page: u32,
    /// Stored column names, in record order.
    pub columns: Vec<String>,
    /// Declared column types (may be empty strings).
    pub column_types: Vec<String>,
    /// Index of the `INTEGER PRIMARY KEY` (rowid alias) column.
    pub rowid_alias: Option<usize>,
}

/// Result of [`carve_sqlite_deleted`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SqliteCarveResult {
    /// Database page size in bytes (0 if the header is invalid).
    pub page_size: u32,
    /// Text encoding: 1 UTF-8, 2 UTF-16LE, 3 UTF-16BE.
    pub text_encoding: u32,
    /// Tables from the schema (including `sqlite_master`).
    pub tables: Vec<SqliteTableSchema>,
    /// Recovered records.
    pub records: Vec<SqliteDeletedRecord>,
    /// Page versions examined (database and WAL).
    pub pages_scanned: u64,
    /// Freelist pages found.
    pub freelist_pages: u64,
    /// WAL frames read.
    pub wal_frames: u64,
    /// `max_records` was reached.
    pub truncated: bool,
    /// Problems encountered (invalid header, unreadable pages, ...).
    pub warnings: Vec<String>,
}

/// Carves deleted records from a SQLite database and, optionally, its
/// `-wal` file. At most `max_records` records are returned.
pub fn carve_sqlite_deleted(
    db: &dyn ReadAt,
    wal: Option<&dyn ReadAt>,
    max_records: usize,
) -> SqliteCarveResult {
    let mut result = SqliteCarveResult::default();
    let Some(file) = DbFile::open(db, wal, &mut result.warnings) else {
        result
            .warnings
            .push("not a valid SQLite 3 database header".into());
        return result;
    };
    result.page_size = file.page_size as u32;
    result.text_encoding = u32::from(file.enc);
    result.wal_frames = file.wal_frames.len() as u64;
    let mut c = Ctx {
        file,
        tables: Vec::new(),
        page_table: HashMap::new(),
        index_roots: Vec::new(),
        live_rows: HashMap::new(),
        live_values: HashSet::new(),
        seen: HashMap::new(),
        out: Vec::new(),
        max: max_records,
        truncated: false,
        pages_scanned: 0,
        overflow_budget: Cell::new(MAX_OVERFLOW_PER_PAGE),
    };
    c.load_schema();
    c.index_live_rows();
    let freelist = c.freelist(&mut result.warnings);
    result.freelist_pages = freelist.len() as u64;

    // Older page versions first: they keep intact cells (with rowids) of
    // rows that the current versions only hold as clobbered freeblocks.
    let mut superseded: Vec<u32> = c.file.wal_latest.keys().copied().collect();
    superseded.sort_unstable();
    for pg in superseded {
        if let Some(page) = c.file.db_page(pg) {
            let base = c.file.db_offset(pg);
            c.carve_page(&page, pg, base, false, Mode::Historical);
        }
    }
    let latest: HashSet<u64> = c.file.wal_latest.values().copied().collect();
    let wal_frames = c.file.wal_frames.clone();
    for (pg, off) in wal_frames {
        if latest.contains(&off) {
            continue;
        }
        if let Some(page) = c.file.wal_page_at(off) {
            c.carve_page(&page, pg, off, true, Mode::Historical);
        }
    }
    // Pages that exist: the database file's, then committed WAL pages past
    // its end (never a range taken from a header field, which can claim
    // billions of pages).
    let mut wal_only: Vec<u32> = c
        .file
        .wal_latest
        .keys()
        .copied()
        .filter(|&p| p > c.file.file_pages && p <= c.file.page_count)
        .collect();
    wal_only.sort_unstable();
    let existing = (1..=c.file.file_pages.min(c.file.page_count)).chain(wal_only);
    for pg in existing {
        if c.truncated {
            break;
        }
        let Some((page, base, from_wal)) = c.file.page(pg) else {
            continue;
        };
        let mode = match freelist.get(&pg) {
            Some(FreeKind::Trunk(n)) => Mode::Trunk(*n),
            Some(FreeKind::Leaf) => Mode::Freelist,
            None => match c.page_table.get(&pg) {
                Some(PageRole::Leaf(t)) => Mode::Live(*t),
                Some(PageRole::Interior) => continue,
                None => Mode::Freelist,
            },
        };
        c.carve_page(&page, pg, base, from_wal, mode);
    }

    result.pages_scanned = c.pages_scanned;
    result.truncated = c.truncated;
    result.tables = c.tables.iter().map(|t| t.schema.clone()).collect();
    result.records = c.out;
    result
}

// --------------------------------------------------------------- file ----

struct DbFile<'a> {
    db: &'a dyn ReadAt,
    wal: Option<&'a dyn ReadAt>,
    page_size: usize,
    usable: usize,
    enc: u8,
    page_count: u32,
    /// Whole pages in the database file itself.
    file_pages: u32,
    /// Latest committed WAL frame (data offset) per page.
    wal_latest: HashMap<u32, u64>,
    /// Every WAL frame: (page number, data offset).
    wal_frames: Vec<(u32, u64)>,
}

impl<'a> DbFile<'a> {
    fn open(
        db: &'a dyn ReadAt,
        wal: Option<&'a dyn ReadAt>,
        warnings: &mut Vec<String>,
    ) -> Option<Self> {
        let h = read_exact_vec(db, 0, 100)?;
        if &h[..16] != b"SQLite format 3\0" {
            return None;
        }
        let page_size = page_size_from_header(be16_at(&h, 16)?)?;
        let usable = page_size.checked_sub(usize::from(h[20]))?;
        if usable < 480 {
            return None;
        }
        let enc = match be32_at(&h, 56)? {
            0 | 1 => 1,
            2 => 2,
            3 => 3,
            _ => return None,
        };
        let file_pages = (db.len() / page_size as u64).min(u64::from(u32::MAX)) as u32;
        let mut f = DbFile {
            db,
            wal,
            page_size,
            usable,
            enc,
            page_count: file_pages,
            file_pages,
            wal_latest: HashMap::new(),
            wal_frames: Vec::new(),
        };
        if let Some(w) = wal {
            f.load_wal(w, warnings);
        }
        Some(f)
    }

    fn load_wal(&mut self, w: &dyn ReadAt, warnings: &mut Vec<String>) {
        let Some(h) = read_exact_vec(w, 0, 32) else {
            warnings.push("WAL file is too short".into());
            return;
        };
        let magic = be32_at(&h, 0).unwrap_or(0);
        if magic & !1 != 0x377f_0682 {
            warnings.push("WAL file has an invalid magic number".into());
            return;
        }
        let ps = be32_at(&h, 8).unwrap_or(0) as usize;
        let ps = if ps == 1 { 65536 } else { ps };
        if ps != self.page_size {
            warnings.push("WAL page size differs from the database".into());
            return;
        }
        let salt = (be32_at(&h, 16), be32_at(&h, 20));
        let frame = 24 + ps as u64;
        let n = (w.len().saturating_sub(32) / frame).min(1_000_000);
        let mut pending: Vec<(u32, u64)> = Vec::new();
        for i in 0..n {
            let off = 32 + i * frame;
            let Some(fh) = read_exact_vec(w, off, 24) else {
                break;
            };
            let pg = be32_at(&fh, 0).unwrap_or(0);
            if pg == 0 {
                continue;
            }
            let data = off + 24;
            self.wal_frames.push((pg, data));
            if (be32_at(&fh, 8), be32_at(&fh, 12)) != salt {
                // A frame from an earlier WAL generation: historical only.
                continue;
            }
            pending.push((pg, data));
            let commit = be32_at(&fh, 4).unwrap_or(0);
            if commit != 0 {
                for (p, d) in pending.drain(..) {
                    self.wal_latest.insert(p, d);
                }
                self.page_count = self.page_count.max(commit);
            }
        }
        // A commit frame's database size is only a claim: no page past the
        // file and the frames actually present can exist.
        let wal_max = self.wal_frames.iter().map(|&(p, _)| p).max().unwrap_or(0);
        self.page_count = self.page_count.min(self.file_pages.max(wal_max));
    }

    fn db_offset(&self, pg: u32) -> u64 {
        u64::from(pg - 1) * self.page_size as u64
    }

    fn db_page(&self, pg: u32) -> Option<Vec<u8>> {
        if pg == 0 {
            return None;
        }
        read_exact_vec(self.db, self.db_offset(pg), self.page_size)
    }

    fn wal_page_at(&self, off: u64) -> Option<Vec<u8>> {
        read_exact_vec(self.wal?, off, self.page_size)
    }

    /// The current version of a page: `(bytes, absolute offset, from_wal)`.
    fn page(&self, pg: u32) -> Option<(Vec<u8>, u64, bool)> {
        if let Some(&off) = self.wal_latest.get(&pg)
            && let Some(p) = self.wal_page_at(off)
        {
            return Some((p, off, true));
        }
        self.db_page(pg).map(|p| (p, self.db_offset(pg), false))
    }
}

// ------------------------------------------------------------- records ---

/// Page size encoded at header offset 16 (1 means 65 536), if valid.
pub(crate) fn page_size_from_header(raw: u16) -> Option<usize> {
    match raw {
        1 => Some(65_536),
        p if p.is_power_of_two() && p >= 512 => Some(usize::from(p)),
        _ => None,
    }
}

/// Reads a SQLite varint at `p`; returns `(value, length in bytes)`.
pub(crate) fn varint(b: &[u8], p: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let byte = *b.get(p + i)?;
        if i == 8 {
            return Some(((v << 8) | u64::from(byte), 9));
        }
        v = (v << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

fn varint_len(v: u64) -> usize {
    match v {
        0..=0x7f => 1,
        0x80..=0x3fff => 2,
        0x4000..=0x1f_ffff => 3,
        0x20_0000..=0xfff_ffff => 4,
        _ => 5,
    }
}

/// Length of a record value of serial type `st` (`None` for the reserved
/// types 10 and 11).
pub(crate) fn serial_len(st: u64) -> Option<usize> {
    Some(match st {
        0 | 8 | 9 => 0,
        1..=4 => st as usize,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => return None,
        n => usize::try_from((n - 12) / 2).ok()?,
    })
}

fn decode_text(b: &[u8], enc: u8) -> Option<String> {
    match enc {
        1 => std::str::from_utf8(b).ok().map(str::to_owned),
        _ => {
            if !b.len().is_multiple_of(2) {
                return None;
            }
            let units = b.chunks(2).map(|p| {
                if enc == 2 {
                    u16::from_le_bytes([p[0], p[1]])
                } else {
                    u16::from_be_bytes([p[0], p[1]])
                }
            });
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
    }
}

fn decode_value(st: u64, b: &[u8], enc: u8) -> Option<SqliteValue> {
    let int = |b: &[u8]| {
        let neg = b.first().is_some_and(|x| x & 0x80 != 0);
        let mut v: i64 = if neg { -1 } else { 0 };
        for &x in b {
            v = (v << 8) | i64::from(x);
        }
        v
    };
    Some(match st {
        0 => SqliteValue::Null,
        1..=6 => SqliteValue::Integer(int(b)),
        7 => {
            let f = f64::from_be_bytes(b.try_into().ok()?);
            if f.is_nan() {
                return None;
            }
            SqliteValue::Real(f)
        }
        8 => SqliteValue::Integer(0),
        9 => SqliteValue::Integer(1),
        n if n >= 12 && n % 2 == 0 => SqliteValue::Blob(b.to_vec()),
        n if n >= 13 => SqliteValue::Text(decode_text(b, enc)?),
        _ => return None,
    })
}

/// Maximum columns accepted in a record.
const MAX_COLUMNS: usize = 2000;
/// Largest record payload reassembled from a cell and its overflow chain.
const MAX_CELL_PAYLOAD: usize = 16 << 20;
/// Overflow bytes read for all the cells of one page together.
const MAX_OVERFLOW_PER_PAGE: u64 = 32 << 20;

/// Parses a record header at `p` whose serial types are all present.
/// Returns serial types and the offset just past the header.
fn record_header(b: &[u8], p: usize, limit: usize) -> Option<(Vec<u64>, usize)> {
    let (h, hl) = varint(b, p)?;
    let h = usize::try_from(h).ok()?;
    if h < hl + 1 || h > hl + 9 * MAX_COLUMNS {
        return None;
    }
    let end = p.checked_add(h)?;
    if end > limit {
        return None;
    }
    let mut q = p + hl;
    let mut serials = Vec::new();
    while q < end {
        let (st, l) = varint(b, q)?;
        serial_len(st)?;
        serials.push(st);
        q += l;
    }
    (q == end).then_some((serials, end))
}

/// Decodes the body for `serials` starting at `p`; returns values and end.
fn record_body(
    b: &[u8],
    p: usize,
    serials: &[u64],
    limit: usize,
    enc: u8,
) -> Option<(Vec<SqliteValue>, usize)> {
    let mut q = p;
    let mut values = Vec::with_capacity(serials.len());
    for &st in serials {
        let n = serial_len(st)?;
        let e = q.checked_add(n)?;
        if e > limit {
            return None;
        }
        values.push(decode_value(st, b.get(q..e)?, enc)?);
        q = e;
    }
    Some((values, q))
}

// -------------------------------------------------------------- schema ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Affinity {
    Integer,
    Text,
    Real,
    Blob,
    Numeric,
}

fn affinity(decl: &str) -> Affinity {
    let d = decl.to_ascii_uppercase();
    if d.contains("INT") {
        Affinity::Integer
    } else if d.contains("CHAR") || d.contains("CLOB") || d.contains("TEXT") {
        Affinity::Text
    } else if d.contains("BLOB") || d.trim().is_empty() {
        Affinity::Blob
    } else if d.contains("REAL") || d.contains("FLOA") || d.contains("DOUB") {
        Affinity::Real
    } else {
        Affinity::Numeric
    }
}

struct Table {
    schema: SqliteTableSchema,
    affinities: Vec<Affinity>,
    /// Internal tables are not matched against pages of unknown ownership.
    internal: bool,
}

impl Table {
    fn new(schema: SqliteTableSchema) -> Self {
        let affinities = schema.column_types.iter().map(|t| affinity(t)).collect();
        let internal = schema.name.starts_with("sqlite_") && schema.name != "sqlite_master";
        Table {
            schema,
            affinities,
            internal,
        }
    }

    fn ncols(&self) -> usize {
        self.schema.columns.len()
    }
}

/// Splits `s` on top-level commas (outside parentheses and quotes).
fn split_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '[') => quote = Some(']'),
            (None, '(') => depth += 1,
            (None, ')') => depth -= 1,
            (None, ',') if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// First identifier of `s` (quoted or bare) and the remainder.
fn take_ident(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    let first = s.chars().next()?;
    let close = match first {
        '"' => '"',
        '`' => '`',
        '[' => ']',
        '\'' => '\'',
        _ => {
            let end = s
                .find(|c: char| c.is_whitespace() || c == '(')
                .unwrap_or(s.len());
            return Some((s[..end].to_owned(), &s[end..]));
        }
    };
    let rest = &s[first.len_utf8()..];
    let end = rest.find(close)?;
    Some((rest[..end].to_owned(), &rest[end + close.len_utf8()..]))
}

const CONSTRAINT_WORDS: &[&str] = &[
    "CONSTRAINT",
    "PRIMARY",
    "NOT",
    "NULL",
    "UNIQUE",
    "CHECK",
    "DEFAULT",
    "COLLATE",
    "REFERENCES",
    "GENERATED",
    "AS",
];

/// Parses `CREATE TABLE ... ( ... )` into a schema. Returns `None` for
/// `WITHOUT ROWID` and virtual tables (their rows live in index b-trees).
fn parse_create_table(name: &str, root: u32, sql: &str) -> Option<SqliteTableSchema> {
    let upper = sql.to_ascii_uppercase();
    if !upper.trim_start().starts_with("CREATE") || upper.contains("VIRTUAL TABLE") {
        return None;
    }
    let open = sql.find('(')?;
    let close = sql.rfind(')')?;
    if close <= open {
        return None;
    }
    let tail = upper[close + 1..].replace(char::is_whitespace, "");
    if tail.contains("WITHOUTROWID") {
        return None;
    }
    let mut columns = Vec::new();
    let mut types = Vec::new();
    let mut alias = None;
    let mut table_pk: Option<Vec<String>> = None;
    for def in split_top_level(&sql[open + 1..close]) {
        let def = def.trim();
        if def.is_empty() {
            continue;
        }
        let first_word = def
            .split(|c: char| c.is_whitespace() || c == '(')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if matches!(
            first_word.as_str(),
            "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
        ) {
            let du = def.to_ascii_uppercase();
            if let Some(pk) = du.find("PRIMARY KEY")
                && let Some(o) = def[pk..].find('(')
                && let Some(rel_c) = def[pk + o + 1..].find(')')
            {
                let cols = &def[pk + o + 1..pk + o + 1 + rel_c];
                table_pk = Some(
                    split_top_level(cols)
                        .iter()
                        .filter_map(|c| take_ident(c).map(|(n, _)| n))
                        .collect(),
                );
            }
            continue;
        }
        let (col, rest) = take_ident(def)?;
        let rest_upper = rest.to_ascii_uppercase();
        let words: Vec<&str> = rest.split_whitespace().collect();
        let mut ty = Vec::new();
        for w in &words {
            let wu = w.to_ascii_uppercase();
            if CONSTRAINT_WORDS
                .iter()
                .any(|k| wu.starts_with(k) && wu.len() == k.len())
            {
                break;
            }
            ty.push(*w);
        }
        let ty = ty.join(" ");
        // Virtual generated columns are not stored in the record.
        let generated = rest_upper.contains("GENERATED ALWAYS")
            || rest_upper.split_whitespace().any(|w| w == "AS");
        if generated && !rest_upper.contains("STORED") {
            continue;
        }
        if ty.eq_ignore_ascii_case("INTEGER")
            && rest_upper.contains("PRIMARY KEY")
            && !rest_upper.contains("PRIMARY KEY DESC")
        {
            alias = Some(columns.len());
        }
        columns.push(col);
        types.push(ty);
    }
    if alias.is_none()
        && let Some(pk) = table_pk
        && pk.len() == 1
        && let Some(i) = columns.iter().position(|c| c.eq_ignore_ascii_case(&pk[0]))
        && types[i].eq_ignore_ascii_case("INTEGER")
    {
        alias = Some(i);
    }
    if columns.is_empty() {
        return None;
    }
    Some(SqliteTableSchema {
        name: name.to_owned(),
        root_page: root,
        columns,
        column_types: types,
        rowid_alias: alias,
    })
}

// ---------------------------------------------------------------- carve --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A live table-leaf page of the given table: free space only.
    Live(usize),
    /// A free or orphaned page: every cell plus free space.
    Freelist,
    /// A freelist trunk page holding `n` leaf pointers.
    Trunk(u32),
    /// An older version of a page: every cell plus free space.
    Historical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreeKind {
    Trunk(u32),
    Leaf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageRole {
    Leaf(usize),
    Interior,
}

struct Ctx<'a> {
    file: DbFile<'a>,
    tables: Vec<Table>,
    page_table: HashMap<u32, PageRole>,
    index_roots: Vec<u32>,
    /// Live rows: (table, rowid) -> values key.
    live_rows: HashMap<(usize, i64), String>,
    /// Live rows by values only (for records whose rowid was clobbered).
    live_values: HashSet<(usize, String)>,
    /// Carved records by (table, values key) -> index in `out`.
    seen: HashMap<(usize, String), usize>,
    out: Vec<SqliteDeletedRecord>,
    max: usize,
    truncated: bool,
    pages_scanned: u64,
    /// Overflow bytes the cells of the current page may still read.
    overflow_budget: Cell<u64>,
}

/// A candidate record recovered from a byte range.
struct Found {
    table: usize,
    start: usize,
    end: usize,
    values: Vec<SqliteValue>,
    rowid: Option<i64>,
    reconstructed: bool,
}

fn printable_text(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let bad = s
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    bad * 10 <= s.chars().count()
}

impl Ctx<'_> {
    fn enc(&self) -> u8 {
        self.file.enc
    }

    /// Payload bytes stored locally in a table-leaf cell for payload `p`.
    fn local_payload(&self, p: usize) -> usize {
        let u = self.file.usable;
        let x = u - 35;
        if p <= x {
            return p;
        }
        let m = ((u - 12) * 32 / 255) - 23;
        let k = m + (p - m) % (u - 4);
        if k <= x { k } else { m }
    }

    /// Reads a complete cell payload at `pos` (following overflow pages,
    /// whose numbers are appended to `chain`).
    fn cell_payload(
        &self,
        page: &[u8],
        pos: usize,
        plen: usize,
        chain: &mut Vec<u32>,
    ) -> Option<(Vec<u8>, usize)> {
        if plen > MAX_CELL_PAYLOAD {
            return None;
        }
        let local = self.local_payload(plen);
        let local_end = pos.checked_add(local)?;
        let mut payload = page.get(pos..local_end)?.to_vec();
        if local == plen {
            return Some((payload, local_end));
        }
        let mut next = be32_at(page, local_end)?;
        let mut seen = HashSet::new();
        // Each overflow page carries `usable - 4` bytes: a longer chain is
        // corrupt (or cyclic through distinct page numbers).
        let max_pages = (plen - local).div_ceil(self.file.usable - 4);
        while payload.len() < plen {
            if next == 0
                || next > self.file.page_count
                || seen.len() >= max_pages
                || !seen.insert(next)
            {
                return None;
            }
            let take = (plen - payload.len()).min(self.file.usable - 4);
            let left = self.overflow_budget.get();
            if left < take as u64 {
                return None;
            }
            self.overflow_budget.set(left - take as u64);
            chain.push(next);
            let ov = self.file.page(next)?.0;
            payload.extend_from_slice(ov.get(4..4 + take)?);
            next = be32_at(&ov, 0)?;
        }
        Some((payload, local_end + 4))
    }

    /// Parses an intact table-leaf cell at `pos`: rowid, values and the end
    /// of the local cell.
    fn parse_cell(
        &self,
        page: &[u8],
        pos: usize,
        limit: usize,
        chain: &mut Vec<u32>,
    ) -> Option<(i64, Vec<SqliteValue>, usize)> {
        let (plen, l1) = varint(page, pos)?;
        let (rowid, l2) = varint(page, pos + l1)?;
        let plen = usize::try_from(plen).ok()?;
        let (payload, end) = self.cell_payload(page, pos + l1 + l2, plen, chain)?;
        if end > limit {
            return None;
        }
        let (serials, hdr_end) = record_header(&payload, 0, payload.len())?;
        let (values, body_end) =
            record_body(&payload, hdr_end, &serials, payload.len(), self.enc())?;
        if body_end != payload.len() {
            return None;
        }
        Some((rowid as i64, values, end))
    }

    /// Scores `values` as a row of `table`; `None` rejects. `lenient`
    /// accepts any typing (for cells known to be records, since SQLite is
    /// dynamically typed); otherwise only `n / 5` type mismatches are
    /// tolerated.
    fn score(
        &self,
        table: usize,
        values: &[SqliteValue],
        exact_count: bool,
        lenient: bool,
    ) -> Option<i32> {
        let t = &self.tables[table];
        let n = t.ncols();
        if values.is_empty() || values.len() > n || (exact_count && values.len() != n) {
            return None;
        }
        let mut score = 0i32;
        let mut mismatches = 0usize;
        let mut informative = 0usize;
        for (i, v) in values.iter().enumerate() {
            let aff = t.affinities.get(i).copied().unwrap_or(Affinity::Blob);
            let alias = t.schema.rowid_alias == Some(i);
            match v {
                SqliteValue::Null => {
                    if alias {
                        score += 2;
                    }
                }
                SqliteValue::Integer(_) => {
                    informative += 1;
                    match aff {
                        Affinity::Integer | Affinity::Numeric | Affinity::Real => score += 2,
                        Affinity::Blob => score += 1,
                        Affinity::Text => mismatches += 1,
                    }
                }
                SqliteValue::Real(_) => {
                    informative += 1;
                    match aff {
                        Affinity::Real | Affinity::Numeric => score += 2,
                        Affinity::Blob => score += 1,
                        _ => mismatches += 1,
                    }
                }
                SqliteValue::Text(s) => {
                    if !lenient && !printable_text(s) {
                        return None;
                    }
                    informative += 1;
                    match aff {
                        Affinity::Text => score += 3,
                        Affinity::Blob | Affinity::Numeric => score += 1,
                        _ => mismatches += 1,
                    }
                }
                SqliteValue::Blob(_) => {
                    informative += 1;
                    match aff {
                        Affinity::Blob => score += 2,
                        _ => mismatches += 1,
                    }
                }
            }
        }
        let budget = if lenient { n } else { n / 5 };
        if informative == 0 || mismatches > budget {
            return None;
        }
        Some(score - 3 * mismatches as i32)
    }

    fn candidate_tables(&self, mode: Mode) -> Vec<usize> {
        match mode {
            Mode::Live(t) => vec![t],
            _ => (0..self.tables.len())
                .filter(|&i| !self.tables[i].internal)
                .collect(),
        }
    }

    fn load_schema(&mut self) {
        self.tables.push(Table::new(SqliteTableSchema {
            name: "sqlite_master".into(),
            root_page: 1,
            columns: ["type", "name", "tbl_name", "rootpage", "sql"]
                .map(String::from)
                .to_vec(),
            column_types: ["TEXT", "TEXT", "TEXT", "INTEGER", "TEXT"]
                .map(String::from)
                .to_vec(),
            rowid_alias: None,
        }));
        let mut rows = Vec::new();
        self.walk_tree(1, &mut |_, _, values| rows.push(values));
        for v in rows {
            let (Some(SqliteValue::Text(ty)), Some(SqliteValue::Text(name))) =
                (v.first(), v.get(1))
            else {
                continue;
            };
            let root = match v.get(3) {
                Some(SqliteValue::Integer(r)) => u32::try_from(*r).unwrap_or(0),
                _ => 0,
            };
            let Some(SqliteValue::Text(sql)) = v.get(4) else {
                continue;
            };
            if root == 0 || root > self.file.page_count {
                continue;
            }
            if ty != "table" {
                if ty == "index" {
                    self.index_roots.push(root);
                }
                continue;
            }
            if let Some(schema) = parse_create_table(name, root, sql) {
                self.tables.push(Table::new(schema));
            }
        }
    }

    /// Walks a table b-tree, calling `f(page, rowid, values)` for each row.
    fn walk_tree(&mut self, root: u32, f: &mut dyn FnMut(u32, i64, Vec<SqliteValue>)) {
        let table_idx = self.tables.iter().position(|t| t.schema.root_page == root);
        let mut stack = vec![(root, 0u32)];
        let mut visited = HashSet::new();
        while let Some((pg, depth)) = stack.pop() {
            if pg == 0 || pg > self.file.page_count || depth > 40 || !visited.insert(pg) {
                continue;
            }
            let Some((page, _, _)) = self.file.page(pg) else {
                continue;
            };
            self.overflow_budget.set(MAX_OVERFLOW_PER_PAGE);
            let hdr = if pg == 1 { 100 } else { 0 };
            let Some(&kind) = page.get(hdr) else {
                continue;
            };
            let ncell = usize::from(be16_at(&page, hdr + 3).unwrap_or(0));
            match kind {
                0x05 | 0x02 => {
                    self.page_table.insert(pg, PageRole::Interior);
                    for i in 0..ncell {
                        if let Some(ptr) = be16_at(&page, hdr + 12 + 2 * i)
                            && let Some(child) = be32_at(&page, usize::from(ptr))
                        {
                            stack.push((child, depth + 1));
                        }
                    }
                    if let Some(right) = be32_at(&page, hdr + 8) {
                        stack.push((right, depth + 1));
                    }
                }
                0x0A => {
                    self.page_table.insert(pg, PageRole::Interior);
                }
                0x0D => {
                    if let Some(t) = table_idx {
                        self.page_table.insert(pg, PageRole::Leaf(t));
                    }
                    let mut chain = Vec::new();
                    for i in 0..ncell {
                        let Some(ptr) = be16_at(&page, hdr + 8 + 2 * i) else {
                            break;
                        };
                        if let Some((rowid, values, _)) =
                            self.parse_cell(&page, usize::from(ptr), self.file.usable, &mut chain)
                        {
                            f(pg, rowid, values);
                        }
                    }
                    for ov in chain {
                        self.page_table.entry(ov).or_insert(PageRole::Interior);
                    }
                }
                _ => {}
            }
        }
    }

    /// Pads short (pre-`ALTER TABLE`) records and applies REAL affinity:
    /// SQLite stores whole REAL values as integers and converts them back on
    /// read.
    fn normalize(&self, table: usize, values: &mut Vec<SqliteValue>) {
        let t = &self.tables[table];
        pad(values, t.ncols());
        for (v, aff) in values.iter_mut().zip(&t.affinities) {
            if let (SqliteValue::Integer(i), Affinity::Real) = (&*v, aff) {
                *v = SqliteValue::Real(*i as f64);
            }
        }
    }

    fn values_key(&self, table: usize, values: &[SqliteValue]) -> String {
        let alias = self.tables[table].schema.rowid_alias;
        let mut key = String::new();
        for (i, v) in values.iter().enumerate() {
            if Some(i) == alias {
                continue;
            }
            key.push_str(&format!("{v:?}\u{1f}"));
        }
        key
    }

    fn index_live_rows(&mut self) {
        for t in 1..self.tables.len() {
            let root = self.tables[t].schema.root_page;
            let mut rows = Vec::new();
            self.walk_tree(root, &mut |_, rowid, values| rows.push((rowid, values)));
            for (rowid, mut values) in rows {
                self.normalize(t, &mut values);
                let key = self.values_key(t, &values);
                self.live_values.insert((t, key.clone()));
                self.live_rows.insert((t, rowid), key);
            }
        }
        // Index b-trees hold no rowid-table records.
        for root in std::mem::take(&mut self.index_roots) {
            self.walk_tree(root, &mut |_, _, _| {});
        }
        // Schema rows are live too.
        let mut rows = Vec::new();
        self.walk_tree(1, &mut |_, rowid, values| rows.push((rowid, values)));
        for (rowid, values) in rows {
            let key = self.values_key(0, &values);
            self.live_values.insert((0, key.clone()));
            self.live_rows.insert((0, rowid), key);
        }
    }

    fn freelist(&self, warnings: &mut Vec<String>) -> HashMap<u32, FreeKind> {
        let mut out = HashMap::new();
        let Some((p1, _, _)) = self.file.page(1) else {
            return out;
        };
        let mut trunk = be32_at(&p1, 32).unwrap_or(0);
        let declared = be32_at(&p1, 36).unwrap_or(0);
        while trunk != 0 {
            if trunk > self.file.page_count || out.contains_key(&trunk) {
                warnings.push(format!(
                    "freelist trunk page {trunk} is invalid or repeated"
                ));
                break;
            }
            let Some((page, _, _)) = self.file.page(trunk) else {
                break;
            };
            let n = be32_at(&page, 4)
                .unwrap_or(0)
                .min((self.file.usable as u32 - 8) / 4);
            out.insert(trunk, FreeKind::Trunk(n));
            for i in 0..n as usize {
                if let Some(leaf) = be32_at(&page, 8 + 4 * i)
                    && leaf != 0
                    && leaf <= self.file.page_count
                {
                    out.entry(leaf).or_insert(FreeKind::Leaf);
                }
            }
            trunk = be32_at(&page, 0).unwrap_or(0);
        }
        if out.len() as u64 != u64::from(declared) {
            warnings.push(format!(
                "freelist holds {} pages but the header declares {declared}",
                out.len()
            ));
        }
        out
    }

    fn carve_page(&mut self, page: &[u8], pg: u32, base: u64, from_wal: bool, mode: Mode) {
        if self.truncated {
            return;
        }
        self.pages_scanned += 1;
        self.overflow_budget.set(MAX_OVERFLOW_PER_PAGE);
        let usable = self.file.usable.min(page.len());
        let hdr = if pg == 1 { 100 } else { 0 };
        let tables = self.candidate_tables(mode);
        if tables.is_empty() {
            return;
        }
        let historical_source = match mode {
            Mode::Historical => RecordSource::SupersededPage,
            _ => RecordSource::FreelistPage,
        };
        if let Mode::Trunk(n) = mode {
            let start = (8 + 4 * n as usize).min(usable);
            let found = self.scan_intact(page, start, usable, &tables);
            self.emit_all(found, pg, base, from_wal, RecordSource::FreelistPage);
            return;
        }
        if page.get(hdr) != Some(&0x0D) {
            if !matches!(mode, Mode::Live(_)) {
                let found = self.scan_intact(page, hdr, usable, &tables);
                self.emit_all(found, pg, base, from_wal, RecordSource::FreelistPage);
            }
            return;
        }
        let ncell = usize::from(be16_at(page, hdr + 3).unwrap_or(0));
        let content = match be16_at(page, hdr + 5).unwrap_or(0) {
            0 => 65536,
            c => usize::from(c),
        }
        .min(usable);
        let ptr_end = (hdr + 8 + 2 * ncell).min(usable);
        // Cells of free/historical pages are deleted (or stale) rows.
        if !matches!(mode, Mode::Live(_)) {
            let mut found = Vec::new();
            for i in 0..ncell {
                let Some(ptr) = be16_at(page, hdr + 8 + 2 * i).map(usize::from) else {
                    break;
                };
                if ptr < ptr_end || ptr >= usable {
                    continue;
                }
                if let Some((rowid, values, end)) =
                    self.parse_cell(page, ptr, usable, &mut Vec::new())
                    && let Some(t) = self.best_table(&tables, &values, true)
                {
                    found.push(Found {
                        table: t,
                        start: ptr,
                        end,
                        values,
                        rowid: Some(rowid),
                        reconstructed: false,
                    });
                }
            }
            self.emit_all(found, pg, base, from_wal, historical_source);
        }
        // Freeblock chain.
        let mut fb = usize::from(be16_at(page, hdr + 1).unwrap_or(0));
        let mut hops = 0;
        while fb != 0 && hops < 1000 {
            hops += 1;
            let size = usize::from(be16_at(page, fb + 2).unwrap_or(0));
            let next = usize::from(be16_at(page, fb).unwrap_or(0));
            if fb < ptr_end || size < 4 || fb + size > usable {
                break;
            }
            let found = self.recover_region(page, fb, fb + size, &tables, false);
            self.emit_all(found, pg, base, from_wal, RecordSource::Freeblock);
            if next != 0 && next <= fb {
                break;
            }
            fb = next;
        }
        // Unallocated gap.
        if ptr_end < content {
            let found = self.recover_unallocated(page, ptr_end, content, &tables);
            self.emit_all(found, pg, base, from_wal, RecordSource::UnallocatedSpace);
        }
    }

    fn best_table(&self, tables: &[usize], values: &[SqliteValue], lenient: bool) -> Option<usize> {
        let exact = tables.len() > 1;
        tables
            .iter()
            .filter_map(|&t| self.score(t, values, exact, lenient).map(|s| (s, t)))
            .max_by_key(|(s, t)| (*s, std::cmp::Reverse(*t)))
            .map(|(_, t)| t)
    }

    /// Scans `[from, to)` for intact table-leaf cells.
    fn scan_intact(&self, page: &[u8], from: usize, to: usize, tables: &[usize]) -> Vec<Found> {
        let mut out = Vec::new();
        let mut q = from;
        while q + 4 < to {
            if page[q] == 0 {
                q += 1;
                continue;
            }
            if let Some(f) = self.intact_cell_at(page, q, to, tables) {
                q = f.end;
                out.push(f);
            } else {
                q += 1;
            }
        }
        out
    }

    fn intact_cell_at(&self, page: &[u8], q: usize, to: usize, tables: &[usize]) -> Option<Found> {
        let (plen, l1) = varint(page, q)?;
        let (rowid, l2) = varint(page, q + l1)?;
        if plen < 2
            || plen as usize > self.file.usable - 35
            || rowid == 0
            || rowid > i64::MAX as u64
        {
            return None;
        }
        let p = q + l1 + l2;
        let end = p.checked_add(plen as usize)?;
        if end > to {
            return None;
        }
        let (serials, hdr_end) = record_header(page, p, end)?;
        let (values, body_end) = record_body(page, hdr_end, &serials, end, self.enc())?;
        if body_end != end {
            return None;
        }
        let t = self.best_table(tables, &values, false)?;
        Some(Found {
            table: t,
            start: q,
            end,
            values,
            rowid: Some(rowid as i64),
            reconstructed: false,
        })
    }

    /// Recovers deleted cells packed from `s` (a clobbered cell start) to
    /// `e`.
    fn recover_region(
        &self,
        page: &[u8],
        s: usize,
        e: usize,
        tables: &[usize],
        guessed: bool,
    ) -> Vec<Found> {
        let mut out = Vec::new();
        let mut cursor = s;
        let mut guessed = guessed;
        while cursor + 6 <= e {
            match self.recover_clobbered(page, cursor, e, tables, guessed) {
                Some(f) => {
                    cursor = f.end;
                    out.push(f);
                    guessed = true;
                }
                None => break,
            }
        }
        out
    }

    /// Unallocated space: zeros, then deleted cells that were at the start
    /// of the cell content area (each with its own clobbered header), and
    /// possibly older intact cell images.
    fn recover_unallocated(
        &self,
        page: &[u8],
        from: usize,
        to: usize,
        tables: &[usize],
    ) -> Vec<Found> {
        let mut out = Vec::new();
        let mut q = from;
        while q + 6 <= to {
            let Some(nz) = page[q..to].iter().position(|b| *b != 0) else {
                break;
            };
            let first = q + nz;
            if let Some(f) = self.intact_cell_at(page, first, to, tables) {
                q = f.end;
                out.push(f);
                continue;
            }
            // A deleted cell starts with a clobbered [next u16][size u16]
            // header whose first bytes may be zero.
            let mut hit = None;
            for start in first.saturating_sub(3).max(q)..=first {
                let size = usize::from(be16_at(page, start + 2).unwrap_or(0));
                if size >= 6 && start + size <= to {
                    let found = self.recover_region(page, start, to, tables, true);
                    if !found.is_empty() {
                        hit = Some(found);
                        break;
                    }
                }
            }
            if let Some(found) = hit {
                q = found.last().map_or(first + 1, |f| f.end);
                out.extend(found);
                continue;
            }
            q = first + 1;
        }
        out
    }

    /// Recovers one deleted cell starting at `s` whose first four bytes were
    /// overwritten by a freeblock header. When `s` is only a guess, a record
    /// must end exactly where its freeblock header says, or be fully
    /// determined by intact serial types.
    fn recover_clobbered(
        &self,
        page: &[u8],
        s: usize,
        e: usize,
        tables: &[usize],
        guessed: bool,
    ) -> Option<Found> {
        let enc = self.enc();
        let hinted = usize::from(be16_at(page, s + 2).unwrap_or(0));
        let mut ends = Vec::new();
        if hinted >= 6 && s + hinted <= e {
            ends.push(s + hinted);
        }
        ends.push(e);
        // Later cells coalesced into this freeblock carry their own sizes;
        // the first such header bounds this cell.
        if hinted == e - s {
            for q in s + 6..e.saturating_sub(4) {
                let sz = usize::from(be16_at(page, q + 2).unwrap_or(0));
                if sz >= 6 && q + sz == e {
                    ends.push(q);
                    break;
                }
            }
        }
        let mut best: Option<(i32, Found)> = None;
        let mut consider = |score: i32, f: Found| {
            if best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, f));
            }
        };
        for &t in tables {
            let table = &self.tables[t];
            let n = table.ncols();
            if n == 0 {
                continue;
            }
            // k = bytes of payload-length + rowid varints before the record.
            for k in 2..=6usize {
                if k >= 4 {
                    // Record header intact.
                    let p = s + k;
                    let Some((serials, hdr_end)) = record_header(page, p, e) else {
                        continue;
                    };
                    if serials.len() != n && !(serials.len() < n && tables.len() == 1) {
                        continue;
                    }
                    let Some((values, end)) = record_body(page, hdr_end, &serials, e, enc) else {
                        continue;
                    };
                    let plen = end - p;
                    if varint_len(plen as u64) >= k || (guessed && !ends.contains(&end)) {
                        continue;
                    }
                    if let Some(sc) = self.score(t, &values, false, false) {
                        let bonus = if ends.contains(&end) { 3 } else { 0 };
                        consider(
                            sc + bonus,
                            Found {
                                table: t,
                                start: s,
                                end,
                                values,
                                rowid: None,
                                reconstructed: false,
                            },
                        );
                    }
                    continue;
                }
                // The header-length byte and the first `lost` serial types
                // were overwritten (each assumed to be one byte).
                let lost = 3 - k;
                if lost > n {
                    continue;
                }
                let mut q = s + 4;
                let mut serials = Vec::with_capacity(n);
                let mut ok = true;
                for _ in lost..n {
                    match varint(page, q) {
                        Some((st, l)) if serial_len(st).is_some() && q + l <= e => {
                            serials.push(st);
                            q += l;
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                let hdr_len = q - (s + k);
                if hdr_len > 127 {
                    continue;
                }
                let body_start = q;
                let known: usize = serials.iter().filter_map(|st| serial_len(*st)).sum();
                let try_lost = |lost_types: Vec<u64>, inferred: bool| {
                    let reconstructed = true;
                    let mut all = lost_types;
                    all.extend_from_slice(&serials);
                    let (values, end) = record_body(page, body_start, &all, e, enc)?;
                    let plen = end - (s + k);
                    // The payload-length varint must fit the k-1 bytes left
                    // after a one-byte (or longer) rowid.
                    if varint_len(plen as u64) >= k {
                        return None;
                    }
                    // An inferred serial type is only trusted when the record
                    // then ends exactly at a freeblock boundary.
                    if (guessed || inferred) && !ends.contains(&end) {
                        return None;
                    }
                    let sc = self.score(t, &values, false, false)?;
                    let bonus = if ends.contains(&end) { 3 } else { 0 };
                    Some((
                        sc + bonus,
                        Found {
                            table: t,
                            start: s,
                            end,
                            values,
                            rowid: None,
                            reconstructed,
                        },
                    ))
                };
                if lost == 0 {
                    if let Some((sc, f)) = try_lost(Vec::new(), false) {
                        consider(sc, f);
                    }
                    continue;
                }
                // One lost serial type: infer it from the space left before
                // each plausible end, or assume a zero-length value.
                let aff = table.affinities.first().copied().unwrap_or(Affinity::Blob);
                let mut sizes: Vec<usize> = ends
                    .iter()
                    .filter_map(|&end| end.checked_sub(body_start + known))
                    .collect();
                sizes.push(0);
                sizes.sort_unstable();
                sizes.dedup();
                for u in sizes {
                    let st = match (u, aff) {
                        (0, _) => 0,
                        (8, Affinity::Real) => 7,
                        (1..=4, _) => u as u64,
                        (6, _) => 5,
                        (8, _) => 6,
                        (_, Affinity::Text) => 13 + 2 * u as u64,
                        (_, Affinity::Blob) => 12 + 2 * u as u64,
                        _ => 13 + 2 * u as u64,
                    };
                    if let Some((sc, f)) = try_lost(vec![st], u != 0) {
                        consider(sc, f);
                    }
                }
            }
        }
        best.map(|(_, f)| f)
    }

    fn emit_all(
        &mut self,
        found: Vec<Found>,
        pg: u32,
        base: u64,
        from_wal: bool,
        source: RecordSource,
    ) {
        for f in found {
            if self.truncated {
                return;
            }
            let mut values = f.values;
            let t = f.table;
            self.normalize(t, &mut values);
            if let (Some(alias), Some(rowid)) = (self.tables[t].schema.rowid_alias, f.rowid)
                && values.get(alias) == Some(&SqliteValue::Null)
            {
                values[alias] = SqliteValue::Integer(rowid);
            }
            let key = self.values_key(t, &values);
            // Skip copies of rows that still exist.
            if let Some(r) = f.rowid {
                if self.live_rows.get(&(t, r)) == Some(&key) {
                    continue;
                }
            } else if self.live_values.contains(&(t, key.clone())) {
                continue;
            }
            let rec = SqliteDeletedRecord {
                table_name: self.tables[t].schema.name.clone(),
                page_num: pg,
                offset: base + f.start as u64,
                values,
                rowid: f.rowid,
                source,
                from_wal,
                header_reconstructed: f.reconstructed,
            };
            match self.seen.get(&(t, key.clone())) {
                Some(&i) => {
                    // Keep the most complete copy.
                    if self.out[i].rowid.is_none() && rec.rowid.is_some() {
                        self.out[i] = rec;
                    }
                }
                None => {
                    if self.out.len() >= self.max {
                        self.truncated = true;
                        return;
                    }
                    self.seen.insert((t, key), self.out.len());
                    self.out.push(rec);
                }
            }
        }
    }
}

fn pad(values: &mut Vec<SqliteValue>, n: usize) {
    while values.len() < n {
        values.push(SqliteValue::Null);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_and_serials() {
        assert_eq!(varint(&[0x7f], 0), Some((127, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
        assert_eq!(varint(&[0xff; 9], 0), Some((u64::MAX, 9)));
        assert_eq!(varint(&[0x81], 0), None);
        assert_eq!(serial_len(10), None);
        assert_eq!(serial_len(13 + 2 * 5), Some(5));
        assert_eq!(serial_len(12 + 2 * 4), Some(4));
        assert_eq!(decode_value(1, &[0xff], 1), Some(SqliteValue::Integer(-1)));
        assert_eq!(
            decode_value(5, &[0, 0, 0, 1, 0, 0], 1),
            Some(SqliteValue::Integer(65536))
        );
        assert_eq!(decode_value(9, &[], 1), Some(SqliteValue::Integer(1)));
        assert_eq!(
            decode_value(13 + 4, &[0, b'h', 0, b'i'], 3),
            Some(SqliteValue::Text("hi".into()))
        );
        assert!(decode_value(7, &f64::NAN.to_be_bytes(), 1).is_none());
    }

    #[test]
    fn create_table_parsing() {
        let t = parse_create_table(
            "t",
            2,
            "CREATE TABLE \"t\" (id INTEGER PRIMARY KEY AUTOINCREMENT, [first name] VARCHAR(20) NOT NULL, \
             `note` TEXT DEFAULT 'a,b', amount NUMERIC(10, 2), g INT AS (id * 2), s TEXT GENERATED ALWAYS AS (note) STORED, \
             CONSTRAINT c CHECK (amount > 0), FOREIGN KEY (id) REFERENCES x(y))",
        )
        .unwrap();
        assert_eq!(t.columns, vec!["id", "first name", "note", "amount", "s"]);
        assert_eq!(t.column_types[1], "VARCHAR(20)");
        assert_eq!(t.column_types[3], "NUMERIC(10, 2)");
        assert_eq!(t.rowid_alias, Some(0));
        let t = parse_create_table("u", 3, "CREATE TABLE u(a INTEGER, b, PRIMARY KEY(a))").unwrap();
        assert_eq!(t.rowid_alias, Some(0));
        assert_eq!(t.column_types[1], "");
        assert!(
            parse_create_table("w", 4, "CREATE TABLE w(a PRIMARY KEY, b) WITHOUT ROWID").is_none()
        );
        assert!(parse_create_table("v", 5, "CREATE VIRTUAL TABLE v USING fts5(a)").is_none());
    }

    #[test]
    fn hostile_primary_key_constraint_does_not_panic() {
        for sql in [
            "CREATE TABLE t (a INT, PRIMARY KEY) x(",
            "CREATE TABLE t (a INT, PRIMARY KEY) x()",
            "CREATE TABLE t (a INT, PRIMARY KEY) x(a))",
        ] {
            let t = parse_create_table("t", 2, sql).expect("should parse column a without panic");
            assert_eq!(t.columns, vec!["a"]);
        }
    }

    #[test]
    fn invalid_inputs_do_not_panic() {
        let r = carve_sqlite_deleted(&vec![0u8; 100], None, 10);
        assert!(r.records.is_empty());
        assert!(!r.warnings.is_empty());
        let mut db = vec![0u8; 8192];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&4096u16.to_be_bytes());
        db[100] = 0x0D;
        let mut state = 0x1234_5678u64;
        for b in db[108..].iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
        let junk_wal = vec![0x37u8; 5000];
        let r = carve_sqlite_deleted(&db, Some(&junk_wal), 10);
        assert_eq!(r.page_size, 4096);
    }

    /// A database of `pages` 512-byte pages: page 1 an empty table leaf.
    fn tiny_db(pages: usize) -> Vec<u8> {
        let ps = 512usize;
        let mut db = vec![0u8; ps * pages];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&512u16.to_be_bytes());
        db[18] = 1;
        db[19] = 1;
        db[21] = 64;
        db[22] = 32;
        db[23] = 32;
        db[28..32].copy_from_slice(&(pages as u32).to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes());
        db[100] = 0x0D;
        db[105..107].copy_from_slice(&512u16.to_be_bytes());
        db
    }

    #[test]
    fn hostile_wal_commit_sizes_stay_bounded() {
        let db = tiny_db(2);
        let mut wal = vec![0u8; 32];
        wal[..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
        wal[8..12].copy_from_slice(&512u32.to_be_bytes());
        wal[16..24].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2]);
        for pg in [u32::MAX, 3, 7] {
            let mut fh = vec![0u8; 24];
            fh[..4].copy_from_slice(&pg.to_be_bytes());
            // Each commit claims the database now has 4 billion pages.
            fh[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
            fh[8..16].copy_from_slice(&wal[16..24]);
            wal.extend_from_slice(&fh);
            let mut page = vec![0u8; 512];
            page[0] = 0x0D;
            wal.extend_from_slice(&page);
        }
        let t = std::time::Instant::now();
        let r = carve_sqlite_deleted(&db, Some(&wal), 100);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(r.wal_frames, 3);
        // Pages 1-2 from the file, then the three WAL pages.
        assert!(r.pages_scanned <= 5, "{}", r.pages_scanned);
        let mut w = Vec::new();
        let f = DbFile::open(&db, Some(&wal), &mut w).unwrap();
        assert_eq!(f.page_count, u32::MAX, "clamped to the highest WAL page");
        assert_eq!(f.file_pages, 2);
    }

    fn ctx(file: DbFile<'_>) -> Ctx<'_> {
        Ctx {
            file,
            tables: Vec::new(),
            page_table: HashMap::new(),
            index_roots: Vec::new(),
            live_rows: HashMap::new(),
            live_values: HashSet::new(),
            seen: HashMap::new(),
            out: Vec::new(),
            max: 10,
            truncated: false,
            pages_scanned: 0,
            overflow_budget: Cell::new(MAX_OVERFLOW_PER_PAGE),
        }
    }

    #[test]
    fn overflow_chains_are_bounded() {
        // 2000-byte payload: 476 bytes local, then three 508-byte overflow pages.
        let mut db = tiny_db(6);
        let link = |db: &mut Vec<u8>, pg: usize, next: u32| {
            db[(pg - 1) * 512..(pg - 1) * 512 + 4].copy_from_slice(&next.to_be_bytes());
        };
        let mut page = vec![0u8; 512];
        page[476..480].copy_from_slice(&2u32.to_be_bytes());
        let mut w = Vec::new();

        // A proper chain 2 -> 3 -> 4.
        link(&mut db, 2, 3);
        link(&mut db, 3, 4);
        link(&mut db, 4, 0);
        let c = ctx(DbFile::open(&db, None, &mut w).unwrap());
        let mut chain = Vec::new();
        let (payload, end) = c.cell_payload(&page, 0, 2000, &mut chain).unwrap();
        assert_eq!((payload.len(), end), (2000, 480));
        assert_eq!(chain, vec![2, 3, 4]);

        // A cycle 2 -> 3 -> 2 ends at once.
        link(&mut db, 3, 2);
        let c = ctx(DbFile::open(&db, None, &mut w).unwrap());
        assert!(c.cell_payload(&page, 0, 2000, &mut Vec::new()).is_none());

        // Absurd payload lengths are refused before any page is read.
        assert!(c.cell_payload(&page, 0, 1 << 30, &mut Vec::new()).is_none());

        // The per-page overflow budget caps the bytes all cells may pull in.
        link(&mut db, 3, 4);
        let c = ctx(DbFile::open(&db, None, &mut w).unwrap());
        c.overflow_budget.set(1000);
        assert!(c.cell_payload(&page, 0, 2000, &mut Vec::new()).is_none());
    }
}
