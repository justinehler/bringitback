//! Text previews of Office Open XML documents (`.docx`, `.xlsx`, `.pptx`), pure Rust.
//!
//! The package is read through the bounded, CRC-checked ZIP reader of
//! [`bib_carver::archive_peek::ZipArchive`] (at most [`MAX_INFLATED`] bytes inflated
//! per document, failed parts included) and its parts with a tiny XML tag/text scanner: no DTDs, no external entities and no entity
//! expansion beyond the five predefined entities and character references, so a
//! hostile document cannot expand or reach outside the package. Output is bounded:
//! at most [`MAX_TEXT`] bytes of text, [`MAX_ROWS`] × [`MAX_COLS`] cells per sheet,
//! [`MAX_SHEETS`] sheets and [`MAX_SLIDES`] slides.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use bib_carver::archive_peek::{ZipArchive, ZipError};

use super::archive::{zip_error, MAX_INFLATED, MAX_INPUT};
use crate::error::{EngineError, Result};

/// Most text extracted from one document (256 KiB).
pub const MAX_TEXT: usize = 256 << 10;
/// Rows kept per sheet.
pub const MAX_ROWS: usize = 200;
/// Columns kept per row.
pub const MAX_COLS: usize = 50;
/// Sheets read from a workbook.
pub const MAX_SHEETS: usize = 16;
/// Slides read from a presentation.
pub const MAX_SLIDES: usize = 200;
/// Largest XML part inflated (16 MiB).
const MAX_PART: usize = 16 << 20;
/// Most members read from the package directory.
const MAX_MEMBERS: usize = 10_000;
/// Most shared strings kept.
const MAX_SHARED: usize = 200_000;

/// Which Office application wrote the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfficeKind {
    /// Word (`.docx`).
    Document,
    /// Excel (`.xlsx`).
    Spreadsheet,
    /// PowerPoint (`.pptx`).
    Presentation,
}

/// A run of paragraphs under an optional heading (a Word heading or a slide title).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OfficeSection {
    /// Heading text, if any.
    pub title: Option<String>,
    /// Paragraph texts, in order.
    pub paragraphs: Vec<String>,
}

/// One worksheet's cells (row-major, bounded).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SheetPreview {
    /// Sheet name.
    pub name: String,
    /// Rows of cell texts; missing cells are empty strings.
    pub rows: Vec<Vec<String>>,
    /// `true` when rows or columns were cut.
    pub truncated: bool,
}

/// The text preview of an Office Open XML document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficePreview {
    /// Document kind.
    pub kind: OfficeKind,
    /// `dc:title` from the document properties.
    pub title: Option<String>,
    /// Sections (Word: split at headings; PowerPoint: one per slide).
    pub sections: Vec<OfficeSection>,
    /// Worksheets (Excel only).
    pub sheets: Vec<SheetPreview>,
    /// `true` when any limit cut the preview.
    pub truncated: bool,
    /// Problems met while reading.
    pub warnings: Vec<String>,
}

fn bad(msg: impl Into<String>) -> EngineError {
    EngineError::InvalidArgument(msg.into())
}

// ---------------------------------------------------------------------- XML scanner

/// One XML token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Xml<'a> {
    /// `<name attr="v">` (or self-closing `<name/>`).
    Start {
        name: &'a str,
        attrs: &'a str,
        empty: bool,
    },
    /// `</name>`.
    End { name: &'a str },
    /// Character data (entities decoded).
    Text(String),
}

/// A forward-only scanner over well-formed-enough XML. Malformed input ends the scan
/// instead of failing it.
pub(crate) struct XmlScanner<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> XmlScanner<'a> {
    pub(crate) fn new(s: &'a str) -> Self {
        Self { s, pos: 0 }
    }
}

/// Decodes the predefined entities and character references; anything else is kept
/// literally (no general entity expansion).
pub(crate) fn unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(rest.get(..amp).unwrap_or_default());
        let after = rest.get(amp..).unwrap_or_default();
        // Entities are short: look for the `;` within the next few characters only.
        let semi = after
            .char_indices()
            .take(12)
            .find(|&(_, c)| c == ';')
            .map(|(i, _)| i);
        let decoded = semi.and_then(|semi| {
            let ent = after.get(1..semi)?;
            let c = match ent {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let num = ent.strip_prefix('#')?;
                    let v = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => num.parse::<u32>().ok()?,
                    };
                    char::from_u32(v).filter(|c| !c.is_control() || matches!(c, '\t' | '\n'))?
                }
            };
            Some((c, semi + 1))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = after.get(len..).unwrap_or_default();
            }
            None => {
                out.push('&');
                rest = after.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// The value of attribute `key` in `attrs`.
pub(crate) fn attr(attrs: &str, key: &str) -> Option<String> {
    let mut rest = attrs;
    loop {
        let eq = rest.find('=')?;
        let name = rest.get(..eq)?.trim();
        let after = rest.get(eq + 1..)?.trim_start();
        let quote = after.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let body = after.get(1..)?;
        let close = body.find(quote)?;
        let value = body.get(..close)?;
        // A prefixed key (`r:id`) matches exactly that attribute, so another
        // namespace's `id` (`foo:id`) can never stand in for the relationship id; a
        // bare key matches on the local name.
        let hit = if key.contains(':') {
            name == key
        } else {
            local(name) == key
        };
        if hit {
            return Some(unescape(value));
        }
        rest = body.get(close + 1..)?;
    }
}

/// The local part of a qualified name (`w:t` → `t`).
pub(crate) fn local(name: &str) -> &str {
    name.rsplit_once(':').map(|(_, l)| l).unwrap_or(name)
}

impl<'a> Iterator for XmlScanner<'a> {
    type Item = Xml<'a>;

    fn next(&mut self) -> Option<Xml<'a>> {
        loop {
            let rest = self.s.get(self.pos..)?;
            if rest.is_empty() {
                return None;
            }
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                self.pos += end;
                return Some(Xml::Text(unescape(rest.get(..end)?)));
            }
            if let Some(body) = rest.strip_prefix("<![CDATA[") {
                let end = body.find("]]>")?;
                self.pos += 9 + end + 3;
                return Some(Xml::Text(body.get(..end)?.to_string()));
            }
            if rest.starts_with("<!--") {
                let end = rest.find("-->")?;
                self.pos += end + 3;
                continue;
            }
            if rest.starts_with("<?") {
                let end = rest.find("?>")?;
                self.pos += end + 2;
                continue;
            }
            if rest.starts_with("<!") {
                // DOCTYPE and friends: skipped whole (an internal subset is never
                // interpreted, so no entity can be defined).
                let mut depth = 0usize;
                let mut end = None;
                for (i, c) in rest.char_indices() {
                    match c {
                        '[' => depth += 1,
                        ']' => depth = depth.saturating_sub(1),
                        '>' if depth == 0 => {
                            end = Some(i);
                            break;
                        }
                        _ => {}
                    }
                }
                self.pos += end? + 1;
                continue;
            }
            // A tag: find its closing '>' outside quoted attribute values.
            let mut quote: Option<char> = None;
            let mut end = None;
            for (i, c) in rest.char_indices().skip(1) {
                match (quote, c) {
                    (Some(q), c) if c == q => quote = None,
                    (Some(_), _) => {}
                    (None, '"' | '\'') => quote = Some(c),
                    (None, '>') => {
                        end = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            let end = end?;
            self.pos += end + 1;
            let inner = rest.get(1..end)?;
            if let Some(name) = inner.strip_prefix('/') {
                return Some(Xml::End { name: name.trim() });
            }
            let (inner, empty) = match inner.strip_suffix('/') {
                Some(i) => (i, true),
                None => (inner, false),
            };
            let split = inner
                .find(|c: char| c.is_whitespace())
                .unwrap_or(inner.len());
            return Some(Xml::Start {
                name: inner.get(..split)?,
                attrs: inner.get(split..)?,
                empty,
            });
        }
    }
}

// ---------------------------------------------------------------------- budget

/// Text budget shared by every part of one document.
#[derive(Debug)]
struct Budget {
    left: usize,
    cut: bool,
}

impl Budget {
    fn new() -> Self {
        Self {
            left: MAX_TEXT,
            cut: false,
        }
    }

    /// Takes `s` (cut to the remaining budget); `None` once the budget is spent.
    fn take(&mut self, s: String) -> Option<String> {
        if self.left == 0 {
            self.cut = true;
            return None;
        }
        if s.len() <= self.left {
            self.left -= s.len();
            return Some(s);
        }
        let mut cut = self.left;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        self.left = 0;
        self.cut = true;
        Some(s.get(..cut).unwrap_or_default().to_string())
    }
}

// ---------------------------------------------------------------------- package

struct Package<'a> {
    zip: ZipArchive<'a>,
    warnings: Vec<String>,
    /// Bytes inflated so far (bounded by [`MAX_INFLATED`]).
    inflated: usize,
    /// The budget-exhausted warning was given.
    budget_warned: bool,
}

impl<'a> Package<'a> {
    fn open(data: &'a [u8]) -> Result<Self> {
        if data.len() > MAX_INPUT {
            return Err(bad("document over the 16 MiB preview limit"));
        }
        let zip = ZipArchive::parse(data, 0, MAX_MEMBERS).map_err(zip_error)?;
        let warnings = zip.warnings.clone();
        Ok(Self {
            zip,
            warnings,
            inflated: 0,
            budget_warned: false,
        })
    }

    fn has(&self, name: &str) -> bool {
        self.zip.find(name).is_some()
    }

    /// A part as text (UTF-8, or UTF-16 with a BOM); `None` when missing.
    fn part(&mut self, name: &str) -> Option<String> {
        let m = self.zip.find(name)?.clone();
        let budget = MAX_INFLATED.saturating_sub(self.inflated);
        if budget == 0 {
            if !self.budget_warned {
                self.budget_warned = true;
                self.warnings.push(format!(
                    "preview stopped after inflating {} MiB of document parts",
                    MAX_INFLATED >> 20
                ));
            }
            return None;
        }
        let limit = MAX_PART.min(budget);
        match self.zip.read(&m, limit) {
            Ok(bytes) => {
                self.inflated = self.inflated.saturating_add(bytes.len());
                Some(decode_text(&bytes))
            }
            Err(e) => {
                // A part that fails after inflating (a lying size, a bad CRC) still
                // spends what it may have inflated, so repeated references to a broken
                // part cannot multiply the work.
                if matches!(e, ZipError::Corrupt(_)) {
                    let spent = usize::try_from(m.uncompressed_size)
                        .map_or(limit, |n| n.saturating_add(1).min(limit));
                    self.inflated = self.inflated.saturating_add(spent);
                }
                self.warnings.push(e.to_string());
                None
            }
        }
    }

    /// Relationship id → target part name (resolved against `base_dir`).
    fn rels(&mut self, rels_part: &str, base_dir: &str) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let Some(xml) = self.part(rels_part) else {
            return out;
        };
        for t in XmlScanner::new(&xml) {
            if let Xml::Start { name, attrs, .. } = t {
                if local(name) == "Relationship" {
                    if let (Some(id), Some(target)) = (attr(attrs, "Id"), attr(attrs, "Target")) {
                        out.insert(id, resolve(base_dir, &target));
                    }
                }
            }
        }
        out
    }

    /// Members matching `dir/<prefix><n>.xml`, in numeric order.
    fn numbered(&self, dir: &str, prefix: &str) -> Vec<String> {
        let mut v: Vec<(u64, String)> = self
            .zip
            .members
            .iter()
            .filter_map(|m| {
                let rest = m.name.strip_prefix(dir)?.strip_prefix(prefix)?;
                let n = rest.strip_suffix(".xml")?.parse::<u64>().ok()?;
                Some((n, m.name.clone()))
            })
            .collect();
        v.sort();
        v.into_iter().map(|(_, n)| n).collect()
    }
}

fn decode_text(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(
            &rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect::<Vec<_>>(),
        ),
        [0xFE, 0xFF, rest @ ..] => String::from_utf16_lossy(
            &rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect::<Vec<_>>(),
        ),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Resolves a relationship target against the folder of its source part.
fn resolve(base_dir: &str, target: &str) -> String {
    if let Some(abs) = target.strip_prefix('/') {
        return normalize(abs.split('/').collect());
    }
    let mut parts: Vec<&str> = base_dir.split('/').collect();
    parts.extend(target.split('/'));
    normalize(parts)
}

fn normalize(parts: Vec<&str>) -> String {
    let mut out: Vec<&str> = Vec::new();
    for p in parts {
        match p {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out.join("/")
}

/// Which kind of Office document a package is, from its parts.
fn detect(pkg: &Package<'_>) -> Option<OfficeKind> {
    if pkg.has("word/document.xml") {
        Some(OfficeKind::Document)
    } else if pkg.has("xl/workbook.xml") {
        Some(OfficeKind::Spreadsheet)
    } else if pkg.has("ppt/presentation.xml") {
        Some(OfficeKind::Presentation)
    } else {
        None
    }
}

/// `true` when `data` is a ZIP package holding a Word, Excel or PowerPoint document.
pub fn is_office_package(data: &[u8]) -> bool {
    Package::open(data)
        .ok()
        .is_some_and(|p| detect(&p).is_some())
}

/// Extracts a structured text preview of a `.docx`, `.xlsx` or `.pptx` document.
pub fn extract_office(data: &[u8]) -> Result<OfficePreview> {
    let mut pkg = Package::open(data)?;
    let kind = detect(&pkg).ok_or_else(|| bad("not a Word, Excel or PowerPoint document"))?;
    let mut budget = Budget::new();
    let title = pkg.part("docProps/core.xml").and_then(|xml| {
        let mut in_title = false;
        for t in XmlScanner::new(&xml) {
            match t {
                Xml::Start { name, empty, .. } if local(name) == "title" => in_title = !empty,
                Xml::Text(s) if in_title => {
                    let s = s.trim().to_string();
                    return (!s.is_empty()).then_some(s);
                }
                Xml::End { name } if local(name) == "title" => in_title = false,
                _ => {}
            }
        }
        None
    });
    let title = title.and_then(|t| budget.take(t));
    let mut sections = Vec::new();
    let mut sheets = Vec::new();
    let mut truncated = false;
    match kind {
        OfficeKind::Document => {
            let xml = pkg
                .part("word/document.xml")
                .ok_or_else(|| bad("word/document.xml cannot be read"))?;
            sections = docx_sections(&xml, &mut budget);
        }
        OfficeKind::Spreadsheet => {
            let shared = pkg
                .part("xl/sharedStrings.xml")
                .map(|x| shared_strings(&x))
                .unwrap_or_default();
            let rels = pkg.rels("xl/_rels/workbook.xml.rels", "xl");
            let mut list: Vec<(String, String)> = Vec::new();
            if let Some(wb) = pkg.part("xl/workbook.xml") {
                for t in XmlScanner::new(&wb) {
                    if let Xml::Start { name, attrs, .. } = t {
                        if local(name) == "sheet" {
                            let n = attr(attrs, "name").unwrap_or_default();
                            if let Some(target) = attr(attrs, "r:id").and_then(|id| rels.get(&id)) {
                                list.push((n, target.clone()));
                            }
                        }
                    }
                }
            }
            if list.is_empty() {
                list = pkg
                    .numbered("xl/worksheets/", "sheet")
                    .into_iter()
                    .enumerate()
                    .map(|(i, p)| (format!("Sheet{}", i + 1), p))
                    .collect();
            }
            if list.len() > MAX_SHEETS {
                truncated = true;
                list.truncate(MAX_SHEETS);
            }
            for (name, part) in list {
                let Some(xml) = pkg.part(&part) else {
                    continue;
                };
                sheets.push(sheet_rows(name, &xml, &shared, &mut budget));
            }
            truncated |= sheets.iter().any(|s| s.truncated);
        }
        OfficeKind::Presentation => {
            let rels = pkg.rels("ppt/_rels/presentation.xml.rels", "ppt");
            let mut order: Vec<String> = Vec::new();
            if let Some(p) = pkg.part("ppt/presentation.xml") {
                for t in XmlScanner::new(&p) {
                    if let Xml::Start { name, attrs, .. } = t {
                        if local(name) == "sldId" {
                            if let Some(target) = attr(attrs, "r:id").and_then(|id| rels.get(&id)) {
                                order.push(target.clone());
                            }
                        }
                    }
                }
            }
            if order.is_empty() {
                order = pkg.numbered("ppt/slides/", "slide");
            }
            if order.len() > MAX_SLIDES {
                truncated = true;
                order.truncate(MAX_SLIDES);
            }
            for (i, part) in order.iter().enumerate() {
                let Some(xml) = pkg.part(part) else {
                    continue;
                };
                sections.push(slide_section(i + 1, &xml, &mut budget));
                if budget.left == 0 {
                    truncated |= i + 1 < order.len();
                    break;
                }
            }
        }
    }
    Ok(OfficePreview {
        kind,
        title,
        sections,
        sheets,
        truncated: truncated || budget.cut,
        warnings: pkg.warnings,
    })
}

/// Word body: paragraphs of `w:t` runs, split into sections at headings.
fn docx_sections(xml: &str, budget: &mut Budget) -> Vec<OfficeSection> {
    let mut sections = vec![OfficeSection::default()];
    let mut para = String::new();
    let mut style: Option<String> = None;
    // Paragraphs nest (text boxes inside a paragraph): the outer ones wait here.
    let mut outer: Vec<(String, Option<String>)> = Vec::new();
    let mut in_text = false;
    let mut in_para = false;
    for t in XmlScanner::new(xml) {
        match t {
            Xml::Start { name, attrs, empty } => match local(name) {
                "p" if !empty => {
                    if in_para && outer.len() < 64 {
                        outer.push((std::mem::take(&mut para), style.take()));
                    }
                    in_para = true;
                    para.clear();
                    style = None;
                }
                "pStyle" => style = attr(attrs, "val"),
                // `w:delText` (deleted tracked changes) has another local name.
                "t" if !empty => in_text = true,
                "tab" if in_para => para.push('\t'),
                "br" | "cr" if in_para => para.push('\n'),
                _ => {}
            },
            Xml::Text(s) if in_text => para.push_str(&s),
            Xml::End { name } => match local(name) {
                "t" => in_text = false,
                "tc" if in_para => para.push('\t'),
                "p" => {
                    let text = para.trim().to_string();
                    let heading = style.as_deref().is_some_and(|s| {
                        let s = s.to_ascii_lowercase();
                        s.starts_with("heading") || s == "title"
                    });
                    match outer.pop() {
                        Some((p, st)) => {
                            para = p;
                            style = st;
                        }
                        None => {
                            in_para = false;
                            para.clear();
                        }
                    }
                    if text.is_empty() {
                        continue;
                    }
                    let Some(text) = budget.take(text) else {
                        break;
                    };
                    if heading {
                        sections.push(OfficeSection {
                            title: Some(text),
                            paragraphs: Vec::new(),
                        });
                    } else if let Some(sec) = sections.last_mut() {
                        sec.paragraphs.push(text);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    sections.retain(|s| s.title.is_some() || !s.paragraphs.is_empty());
    sections
}

/// `xl/sharedStrings.xml`: one string per `si` (its `t` runs joined).
fn shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut bytes = 0usize;
    for t in XmlScanner::new(xml) {
        match t {
            Xml::Start { name, empty, .. } => match local(name) {
                "si" if !empty => {
                    in_si = true;
                    cur.clear();
                }
                "si" => out.push(String::new()),
                // Phonetic runs (furigana) are not part of the cell value.
                "rPh" if !empty => in_rph = true,
                "t" if !empty && in_si && !in_rph => in_t = true,
                _ => {}
            },
            Xml::Text(s) if in_t => {
                if bytes < MAX_TEXT * 4 {
                    bytes += s.len();
                    cur.push_str(&s);
                }
            }
            Xml::End { name } => match local(name) {
                "t" => in_t = false,
                "rPh" => in_rph = false,
                "si" => {
                    in_si = false;
                    out.push(std::mem::take(&mut cur));
                    if out.len() >= MAX_SHARED {
                        break;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    out
}

/// Zero-based column of a cell reference (`"C7"` → 2).
fn column_of(r: &str) -> Option<usize> {
    let letters: String = r.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    let mut n = 0usize;
    for c in letters.chars() {
        n = n * 26 + (c.to_ascii_uppercase() as usize - 'A' as usize + 1);
    }
    n.checked_sub(1)
}

/// Rows of one worksheet, bounded to [`MAX_ROWS`] × [`MAX_COLS`].
fn sheet_rows(name: String, xml: &str, shared: &[String], budget: &mut Budget) -> SheetPreview {
    let mut sheet = SheetPreview {
        name,
        ..SheetPreview::default()
    };
    let mut row: Vec<String> = Vec::new();
    let mut row_idx: Option<usize> = None;
    let mut next_row = 0usize;
    let mut col: usize = 0;
    let mut next_col = 0usize;
    let mut cell_type = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut in_cell = false;
    let mut stop = false;
    for t in XmlScanner::new(xml) {
        if stop {
            break;
        }
        match t {
            Xml::Start { name, attrs, empty } => match local(name) {
                "row" => {
                    let r = attr(attrs, "r")
                        .and_then(|r| r.parse::<usize>().ok())
                        .and_then(|r| r.checked_sub(1))
                        .unwrap_or(next_row);
                    row_idx = Some(r);
                    next_row = r.saturating_add(1);
                    next_col = 0;
                    row.clear();
                    if empty {
                        row_idx = None;
                    }
                }
                "c" => {
                    col = attr(attrs, "r")
                        .and_then(|r| column_of(&r))
                        .unwrap_or(next_col);
                    next_col = col + 1;
                    cell_type = attr(attrs, "t").unwrap_or_default();
                    value.clear();
                    in_cell = !empty;
                }
                "v" | "t" if in_cell && !empty => in_value = true,
                _ => {}
            },
            Xml::Text(s) if in_value => value.push_str(&s),
            Xml::End { name } => match local(name) {
                "v" | "t" => in_value = false,
                "c" => {
                    in_cell = false;
                    if col >= MAX_COLS {
                        sheet.truncated = true;
                        continue;
                    }
                    let text = match cell_type.as_str() {
                        "s" => value
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|i| shared.get(i))
                            .cloned()
                            .unwrap_or_default(),
                        "b" => match value.trim() {
                            "1" => "TRUE".into(),
                            "0" => "FALSE".into(),
                            other => other.to_string(),
                        },
                        _ => value.clone(),
                    };
                    let Some(text) = budget.take(text) else {
                        stop = true;
                        continue;
                    };
                    if row.len() <= col {
                        row.resize(col + 1, String::new());
                    }
                    if let Some(slot) = row.get_mut(col) {
                        *slot = text;
                    }
                }
                "row" => {
                    let Some(r) = row_idx.take() else {
                        continue;
                    };
                    if r >= MAX_ROWS {
                        sheet.truncated = true;
                        stop = true;
                        continue;
                    }
                    // Fill skipped (empty) rows so positions stay faithful.
                    while sheet.rows.len() < r {
                        sheet.rows.push(Vec::new());
                    }
                    sheet.rows.push(std::mem::take(&mut row));
                }
                _ => {}
            },
            _ => {}
        }
    }
    sheet
}

/// One slide: the title placeholder's text and every other paragraph.
fn slide_section(n: usize, xml: &str, budget: &mut Budget) -> OfficeSection {
    let mut sec = OfficeSection::default();
    let mut para = String::new();
    let mut in_text = false;
    let mut shape_depth = 0usize;
    let mut shape_title = false;
    let mut shape_paras: Vec<String> = Vec::new();
    let mut title: Option<String> = None;
    for t in XmlScanner::new(xml) {
        match t {
            Xml::Start { name, attrs, empty } => match (local(name), name) {
                ("sp", _) if !empty => {
                    shape_depth += 1;
                    if shape_depth == 1 {
                        shape_title = false;
                        shape_paras.clear();
                    }
                }
                ("ph", _) => {
                    if matches!(attr(attrs, "type").as_deref(), Some("title" | "ctrTitle")) {
                        shape_title = true;
                    }
                }
                ("p", n) if n.starts_with("a:") || !n.contains(':') => para.clear(),
                ("t", _) if !empty => in_text = true,
                ("br", _) => para.push('\n'),
                _ => {}
            },
            Xml::Text(s) if in_text => para.push_str(&s),
            Xml::End { name } => match (local(name), name) {
                ("t", _) => in_text = false,
                ("p", n) if n.starts_with("a:") || !n.contains(':') => {
                    let text = para.trim().to_string();
                    if text.is_empty() {
                        continue;
                    }
                    let Some(text) = budget.take(text) else {
                        break;
                    };
                    if shape_depth > 0 {
                        shape_paras.push(text);
                    } else {
                        sec.paragraphs.push(text);
                    }
                }
                ("sp", _) => {
                    shape_depth = shape_depth.saturating_sub(1);
                    if shape_depth == 0 {
                        if shape_title && title.is_none() {
                            title = Some(shape_paras.join(" "));
                        } else {
                            sec.paragraphs.append(&mut shape_paras);
                        }
                        shape_paras.clear();
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    sec.paragraphs.append(&mut shape_paras);
    sec.title = Some(match title {
        Some(t) => format!("Slide {n}: {t}"),
        None => format!("Slide {n}"),
    });
    sec
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::super::archive::tests::zip;
    use super::*;

    pub(crate) fn docx() -> Vec<u8> {
        let doc = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Quarterly &amp; Annual</w:t></w:r></w:p>
<w:p><w:r><w:t xml:space="preserve">Revenue grew </w:t></w:r><w:r><w:t>12%</w:t></w:r><w:del><w:r><w:delText>DELETED</w:delText></w:r></w:del></w:p>
<w:p><w:r><w:t>Tab</w:t><w:tab/><w:t>bed &#x263A; &lt;ok&gt;</w:t></w:r></w:p>
<w:p/>
<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>Next</w:t></w:r></w:p>
<w:p><w:r><w:t><![CDATA[raw <cdata>]]></w:t></w:r></w:p>
</w:body></w:document>"#;
        let core = r#"<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Board Report</dc:title></cp:coreProperties>"#;
        zip(&[
            ("[Content_Types].xml", b"<Types/>", false),
            ("docProps/core.xml", core.as_bytes(), true),
            ("word/document.xml", doc.as_bytes(), true),
        ])
    }

    pub(crate) fn xlsx() -> Vec<u8> {
        let wb = r#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="rId1"/><sheet name="Empty" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let rels = r#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>"#;
        let ss = r#"<sst><si><t>Item</t></si><si><r><t>Co</t></r><r><t>st</t></r></si><si><t>Rent</t></si></sst>"#;
        let s1 = r#"<worksheet><sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
<row r="3"><c r="A3" t="s"><v>2</v></c><c r="B3"><v>1500.5</v></c><c r="D3" t="b"><v>1</v></c><c r="E3" t="inlineStr"><is><t>inline</t></is></c></row>
</sheetData></worksheet>"#;
        let s2 = r#"<worksheet><sheetData/></worksheet>"#;
        zip(&[
            ("[Content_Types].xml", b"<Types/>", false),
            ("xl/workbook.xml", wb.as_bytes(), true),
            ("xl/_rels/workbook.xml.rels", rels.as_bytes(), true),
            ("xl/sharedStrings.xml", ss.as_bytes(), true),
            ("xl/worksheets/sheet1.xml", s1.as_bytes(), true),
            ("xl/worksheets/sheet2.xml", s2.as_bytes(), true),
        ])
    }

    pub(crate) fn pptx() -> Vec<u8> {
        let pres = r#"<p:presentation xmlns:p="p" xmlns:r="r"><p:sldIdLst><p:sldId id="257" r:id="rId3"/><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let rels = r#"<Relationships><Relationship Id="rId2" Target="slides/slide1.xml"/><Relationship Id="rId3" Target="slides/slide2.xml"/></Relationships>"#;
        let slide = |title: &str, body: &str| {
            format!(
                r#"<p:sld xmlns:a="a" xmlns:p="p"><p:cSld><p:spTree>
<p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>
<p:sp><p:txBody><a:p><a:r><a:t>{body}</a:t></a:r></a:p><a:p><a:r><a:t>second</a:t></a:r></a:p></p:txBody></p:sp>
</p:spTree></p:cSld></p:sld>"#
            )
        };
        let s1 = slide("Intro", "Welcome");
        let s2 = slide("Agenda", "Topics");
        zip(&[
            ("ppt/presentation.xml", pres.as_bytes(), true),
            ("ppt/_rels/presentation.xml.rels", rels.as_bytes(), true),
            ("ppt/slides/slide1.xml", s1.as_bytes(), true),
            ("ppt/slides/slide2.xml", s2.as_bytes(), true),
        ])
    }

    #[test]
    fn xml_scanner_tokens_and_entities() {
        let toks: Vec<Xml<'_>> = XmlScanner::new(
            r#"<?xml?><!DOCTYPE x [<!ENTITY e "boom">]><a k='v>'>x&amp;&e;&#65;<b/></a>"#,
        )
        .collect();
        assert_eq!(
            toks,
            vec![
                Xml::Start {
                    name: "a",
                    attrs: " k='v>'",
                    empty: false
                },
                Xml::Text("x&&e;A".into()),
                Xml::Start {
                    name: "b",
                    attrs: "",
                    empty: true
                },
                Xml::End { name: "a" },
            ]
        );
        assert_eq!(
            attr(r#" w:val="Heading1" x='2'"#, "val").as_deref(),
            Some("Heading1")
        );
        assert_eq!(attr(r#" x='2'"#, "x").as_deref(), Some("2"));
        // A prefixed key is matched exactly: another namespace's `id` never wins.
        assert_eq!(
            attr(r#" foo:id="evil" r:id="rId1""#, "r:id").as_deref(),
            Some("rId1")
        );
        assert_eq!(attr(r#" id="7""#, "r:id"), None);
        assert_eq!(unescape("&#0;&#xFFFFFFFF;&bogus"), "&#0;&#xFFFFFFFF;&bogus");
        // Unterminated markup ends the scan without panicking.
        assert_eq!(XmlScanner::new("<a").count(), 0);
        assert_eq!(XmlScanner::new("<!-- never closed").count(), 0);
    }

    #[test]
    fn docx_sections_and_paragraphs() {
        let p = extract_office(&docx()).unwrap();
        assert_eq!(p.kind, OfficeKind::Document);
        assert_eq!(p.title.as_deref(), Some("Board Report"));
        assert_eq!(p.sections.len(), 2);
        assert_eq!(p.sections[0].title.as_deref(), Some("Quarterly & Annual"));
        assert_eq!(
            p.sections[0].paragraphs,
            vec![
                "Revenue grew 12%".to_string(),
                "Tab\tbed ☺ <ok>".to_string()
            ]
        );
        assert_eq!(p.sections[1].title.as_deref(), Some("Next"));
        assert_eq!(p.sections[1].paragraphs, vec!["raw <cdata>".to_string()]);
        assert!(!p.truncated);
    }

    #[test]
    fn xlsx_sheets_resolve_shared_strings() {
        let p = extract_office(&xlsx()).unwrap();
        assert_eq!(p.kind, OfficeKind::Spreadsheet);
        assert_eq!(p.sheets.len(), 2);
        let s = &p.sheets[0];
        assert_eq!(s.name, "Budget");
        assert_eq!(s.rows.len(), 3);
        assert_eq!(s.rows[0], vec!["Item", "Cost"]);
        assert!(s.rows[1].is_empty());
        assert_eq!(s.rows[2], vec!["Rent", "1500.5", "", "TRUE", "inline"]);
        assert_eq!(p.sheets[1].name, "Empty");
        assert!(p.sheets[1].rows.is_empty());
        assert_eq!(column_of("AA10"), Some(26));
        assert_eq!(column_of("1"), None);
    }

    #[test]
    fn pptx_slides_in_presentation_order() {
        let p = extract_office(&pptx()).unwrap();
        assert_eq!(p.kind, OfficeKind::Presentation);
        assert_eq!(p.sections.len(), 2);
        // presentation.xml lists slide2 first.
        assert_eq!(p.sections[0].title.as_deref(), Some("Slide 1: Agenda"));
        assert_eq!(p.sections[0].paragraphs, vec!["Topics", "second"]);
        assert_eq!(p.sections[1].title.as_deref(), Some("Slide 2: Intro"));
    }

    #[test]
    fn text_and_grid_limits_hold() {
        // A sheet far over every limit.
        let mut rows = String::from("<worksheet><sheetData>");
        for r in 1..=400 {
            rows.push_str(&format!("<row r=\"{r}\">"));
            for c in 0..60usize {
                let letter = |n: usize| (b'A' + n as u8) as char;
                let col = if c < 26 {
                    letter(c).to_string()
                } else {
                    format!("{}{}", letter(c / 26 - 1), letter(c % 26))
                };
                rows.push_str(&format!(
                    "<c r=\"{col}{r}\" t=\"inlineStr\"><is><t>{}</t></is></c>",
                    "x".repeat(40)
                ));
            }
            rows.push_str("</row>");
        }
        rows.push_str("</sheetData></worksheet>");
        let z = zip(&[
            ("xl/workbook.xml", b"<workbook/>", false),
            ("xl/worksheets/sheet1.xml", rows.as_bytes(), true),
        ]);
        let p = extract_office(&z).unwrap();
        assert!(p.truncated);
        let s = &p.sheets[0];
        assert!(s.rows.len() <= MAX_ROWS);
        assert!(s.rows.iter().all(|r| r.len() <= MAX_COLS));
        let text: usize = s.rows.iter().flatten().map(String::len).sum();
        assert!(text <= MAX_TEXT);

        // A huge Word body stops at MAX_TEXT.
        let mut body = String::from("<w:document><w:body>");
        for _ in 0..20_000 {
            body.push_str(&format!(
                "<w:p><w:r><w:t>{}</w:t></w:r></w:p>",
                "y".repeat(30)
            ));
        }
        body.push_str("</w:body></w:document>");
        let z = zip(&[("word/document.xml", body.as_bytes(), true)]);
        let p = extract_office(&z).unwrap();
        assert!(p.truncated);
        let total: usize = p
            .sections
            .iter()
            .flat_map(|s| &s.paragraphs)
            .map(String::len)
            .sum();
        assert!(total <= MAX_TEXT);
    }

    #[test]
    fn non_office_and_corrupt_packages_are_refused() {
        let z = zip(&[("a.txt", b"x", false)]);
        assert!(!is_office_package(&z));
        assert!(extract_office(&z).is_err());
        assert!(extract_office(b"not a zip").is_err());
        // A document part that fails its CRC: a warning-free error, never a panic.
        let mut d = docx();
        let pos = d.windows(9).position(|w| w == b"word/docu").unwrap();
        let data_at = pos + "word/document.xml".len();
        d[data_at + 2] ^= 0x55;
        assert!(extract_office(&d).is_err());
    }
    #[test]
    fn a_part_failing_its_crc_is_not_inflated_past_the_budget() {
        let content = vec![b'a'; 3 << 20];
        let mut z = zip(&[("ppt/slides/slide1.xml", &content, true)]);
        // Break the CRC in the local and the central header.
        let crc = bib_io::checksum::crc32_ieee(&content).to_le_bytes();
        let at: Vec<usize> = z
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == crc)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 2);
        for i in at {
            z[i] ^= 0xFF;
        }
        let mut pkg = Package::open(&z).unwrap();
        for _ in 0..200 {
            assert!(pkg.part("ppt/slides/slide1.xml").is_none());
            assert!(pkg.inflated <= MAX_INFLATED);
        }
        // Only the reads that fit the remaining budget inflated anything; the rest
        // were refused up front.
        let inflations = pkg.warnings.iter().filter(|w| w.contains("CRC")).count();
        assert!(inflations > 0);
        assert!(
            inflations <= MAX_INFLATED / content.len(),
            "{inflations} inflations"
        );
        assert_eq!(pkg.warnings.len(), 200);
    }
}
