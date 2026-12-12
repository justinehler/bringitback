//! User-defined signature rules.
//!
//! Power users and support staff can teach the carver formats it does not
//! know (project files of niche audio, CAD or scientific applications) with
//! a small TOML file:
//!
//! ```toml
//! # Header bytes may use ?? wildcards; sizes accept KiB/MiB/GiB suffixes.
//! [[rule]]
//! name        = "Example CAD drawing"
//! extension   = "cadx"
//! category    = "document"   # photo, video, document, archive, audio, database, text
//! mime_type   = "application/x-example-cad"
//! header_hex  = "43 41 44 58 01 00 ?? ??"
//! header_offset = 0
//! footer_hex  = "45 4E 44 43 41 44 58 21"
//! max_size    = "256 MiB"
//! ```
//!
//! Rules are compiled with [`compile_custom_rules`] (or
//! [`CustomRule::compile`]) and handed to the carver through
//! [`crate::CarveConfig::custom_rules`]. A hit whose footer is found is
//! reported with [`Confidence::Medium`] and a validated size; without a
//! footer (or when it is not found within `max_size`) the hit is clamped to
//! `max_size` (or the end of the source) with [`Confidence::Low`]. `max_size`
//! defaults to [`DEFAULT_CUSTOM_MAX_SIZE`] (64 MiB).
//!
//! Footer searches share one I/O budget per carving run (linear in the scan
//! size), so a common header whose footer is missing cannot make the carver
//! re-read `max_size` bytes at every match; once the budget is spent, hits
//! are clamped as if no footer was found. Custom hits never make the carver
//! skip the region they span, so built-in detectors still carve the real
//! files inside it.
//!
//! ```
//! use bib_carver::{CarveConfig, Carver};
//! use bib_carver::custom_rules::compile_custom_rules;
//!
//! let rules = compile_custom_rules(r#"
//!     [[rule]]
//!     name = "Demo"
//!     extension = "demo"
//!     category = "document"
//!     mime_type = "application/x-demo"
//!     header_hex = "DE 40 ?? 01"
//!     footer_hex = "0D 0E"
//!     max_size = 4096
//! "#).unwrap();
//! let mut disk = vec![0u8; 16384];
//! disk[4096..4100].copy_from_slice(&[0xDE, 0x40, 0x77, 0x01]);
//! disk[4200..4202].copy_from_slice(&[0x0D, 0x0E]);
//! let config = CarveConfig { custom_rules: rules, ..CarveConfig::default() };
//! let hits = Carver::new().carve(disk.as_slice(), &config).unwrap();
//! assert_eq!(hits.len(), 1);
//! assert_eq!((hits[0].offset, hits[0].size, hits[0].extension), (4096, 106, "demo"));
//! ```

use std::fmt;
use std::sync::Arc;

use crate::config::CarveConfig;
use crate::search::parse_hex_bytes;
use crate::signatures::{Detection, Detector, Lead};
use crate::source::Src;
use crate::types::{Confidence, FileCategory, SignatureKind};
use crate::util::intern;

/// `max_size` of a rule that does not set one: 64 MiB.
pub const DEFAULT_CUSTOM_MAX_SIZE: u64 = 64 << 20;

/// A user-defined signature rule, as written in TOML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRule {
    /// Human-readable format name.
    pub name: String,
    /// File extension for carved hits, without the dot.
    pub extension: String,
    /// Category used for filtering and grouping.
    pub category: FileCategory,
    /// MIME type for carved hits.
    pub mime_type: String,
    /// Header bytes in hex; `??` matches any byte.
    pub header_hex: String,
    /// Offset of the header from the start of the file.
    pub header_offset: u64,
    /// Optional footer bytes in hex; the file ends after the first footer
    /// found after the header.
    pub footer_hex: Option<String>,
    /// Maximum file size in bytes (and the clamp when no footer is found).
    /// [`DEFAULT_CUSTOM_MAX_SIZE`] when the TOML omits it.
    pub max_size: u64,
    /// Minimum file size; footers that would end the file earlier are
    /// skipped. Defaults to 0.
    pub min_size: u64,
    /// Try this rule before the built-in detectors at each position.
    /// Defaults to `false`, so built-in, structurally validated formats win.
    pub prefer_over_builtin: bool,
}

/// A rule that failed to parse or compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// 1-based line in the TOML source, when known.
    pub line: Option<usize>,
    /// What went wrong.
    pub message: String,
}

impl RuleError {
    fn new(line: Option<usize>, message: impl Into<String>) -> Self {
        RuleError {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(l) => write!(f, "custom rule error on line {l}: {}", self.message),
            None => write!(f, "custom rule error: {}", self.message),
        }
    }
}

impl std::error::Error for RuleError {}

/// Header offsets beyond this are rejected (the carver reads the header
/// through its bounded window).
const MAX_HEADER_OFFSET: u64 = 1 << 20;

/// A compiled rule, ready for [`crate::CarveConfig::custom_rules`]. Cheap to
/// clone.
#[derive(Clone)]
pub struct CompiledRule(Arc<Inner>);

struct Inner {
    name: &'static str,
    extension: &'static str,
    mime: &'static str,
    category: FileCategory,
    header: Vec<Option<u8>>,
    header_offset: u64,
    footer: Option<Vec<u8>>,
    max_size: u64,
    min_size: u64,
    prefer: bool,
    /// Index of the first concrete header byte, and that byte.
    lead_index: usize,
    lead_byte: [u8; 1],
}

impl fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRule")
            .field("name", &self.0.name)
            .field("extension", &self.0.extension)
            .field("header_offset", &self.0.header_offset)
            .field("header_len", &self.0.header.len())
            .field("has_footer", &self.0.footer.is_some())
            .field("max_size", &self.0.max_size)
            .finish()
    }
}

impl CompiledRule {
    /// The rule's name.
    pub fn name(&self) -> &'static str {
        self.0.name
    }

    /// Extension reported for hits.
    pub fn extension(&self) -> &'static str {
        self.0.extension
    }

    /// Category reported for hits.
    pub fn category(&self) -> FileCategory {
        self.0.category
    }

    /// Whether the rule runs before the built-in detectors.
    pub fn prefer_over_builtin(&self) -> bool {
        self.0.prefer
    }

    /// Whether a candidate whose first `n` bytes are all zero could still
    /// match the header (every concrete header byte inside those `n` bytes
    /// is zero). When no enabled rule can, the scanner keeps skipping
    /// zero-filled blocks with a single comparison.
    pub(crate) fn may_match_zero_prefix(&self, n: usize) -> bool {
        let off = usize::try_from(self.0.header_offset).unwrap_or(usize::MAX);
        self.0
            .header
            .iter()
            .enumerate()
            .all(|(i, p)| off.saturating_add(i) >= n || p.is_none_or(|b| b == 0))
    }
}

fn parse_header_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let mut out = Vec::new();
    let compact: String = s
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | ',' | '_'))
        .map(|t| {
            t.strip_prefix("0x")
                .or_else(|| t.strip_prefix("0X"))
                .unwrap_or(t)
        })
        .collect();
    let chars: Vec<char> = compact.chars().collect();
    if !chars.len().is_multiple_of(2) {
        return Err("header_hex has an odd number of digits".into());
    }
    for pair in chars.chunks(2) {
        if pair == ['?', '?'] {
            out.push(None);
        } else {
            let hi = pair[0].to_digit(16);
            let lo = pair[1].to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push(Some((h * 16 + l) as u8)),
                _ => return Err(format!("invalid header byte {}{}", pair[0], pair[1])),
            }
        }
    }
    Ok(out)
}

impl CustomRule {
    /// Validates and compiles the rule.
    ///
    /// # Errors
    ///
    /// Returns a [`RuleError`] for an empty or invalid header, a header with
    /// no concrete byte, an invalid footer, a zero `max_size`, a header
    /// offset above 1 MiB, or an empty name or extension.
    pub fn compile(&self) -> Result<CompiledRule, RuleError> {
        let err = |m: String| RuleError::new(None, format!("rule {:?}: {m}", self.name));
        if self.name.trim().is_empty() {
            return Err(RuleError::new(None, "rule name is empty"));
        }
        let ext = self.extension.trim().trim_start_matches('.');
        if ext.is_empty() || ext.contains(['/', '\\']) {
            return Err(err("extension is empty or contains a path separator".into()));
        }
        let header = parse_header_pattern(&self.header_hex).map_err(err)?;
        if header.is_empty() {
            return Err(err("header_hex is empty".into()));
        }
        let Some(lead_index) = header.iter().position(Option::is_some) else {
            return Err(err("header_hex needs at least one concrete byte".into()));
        };
        let footer = match &self.footer_hex {
            Some(f) if !f.trim().is_empty() => {
                Some(parse_hex_bytes(f).map_err(|e| err(format!("footer_hex: {e}")))?)
            }
            _ => None,
        };
        if self.max_size == 0 {
            return Err(err("max_size must be greater than zero".into()));
        }
        if self.header_offset > MAX_HEADER_OFFSET {
            return Err(err("header_offset must be at most 1 MiB".into()));
        }
        let lead_byte = [header[lead_index].unwrap_or(0)];
        Ok(CompiledRule(Arc::new(Inner {
            name: intern(self.name.trim()),
            extension: intern(&ext.to_ascii_lowercase()),
            mime: intern(if self.mime_type.trim().is_empty() {
                "application/octet-stream"
            } else {
                self.mime_type.trim()
            }),
            category: self.category,
            header,
            header_offset: self.header_offset,
            footer,
            max_size: self.max_size,
            min_size: self.min_size,
            prefer: self.prefer_over_builtin,
            lead_index,
            lead_byte,
        })))
    }
}

/// Parses a category name (`photo`/`image`, `video`, `document`,
/// `archive`, `audio`, `database`, `text`).
pub fn parse_category(s: &str) -> Option<FileCategory> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "photo" | "photos" | "image" | "images" => FileCategory::Photo,
        "video" | "videos" => FileCategory::Video,
        "document" | "documents" | "doc" => FileCategory::Document,
        "archive" | "archives" => FileCategory::Archive,
        "audio" | "music" => FileCategory::Audio,
        "database" | "databases" | "db" => FileCategory::Database,
        "text" => FileCategory::Text,
        _ => return None,
    })
}

const fn category_slice(c: FileCategory) -> &'static [FileCategory] {
    match c {
        FileCategory::Photo => &[FileCategory::Photo],
        FileCategory::Video => &[FileCategory::Video],
        FileCategory::Document => &[FileCategory::Document],
        FileCategory::Archive => &[FileCategory::Archive],
        FileCategory::Audio => &[FileCategory::Audio],
        FileCategory::Database => &[FileCategory::Database],
        FileCategory::Text => &[FileCategory::Text],
    }
}

impl Detector for CompiledRule {
    fn kind(&self) -> SignatureKind {
        SignatureKind::Custom
    }

    fn lead(&self) -> Lead<'_> {
        let at = self.0.header_offset as usize + self.0.lead_index;
        if at == 0 {
            Lead::Bytes(&self.0.lead_byte)
        } else {
            Lead::At {
                offset: at,
                bytes: &self.0.lead_byte,
            }
        }
    }

    fn categories(&self) -> &'static [FileCategory] {
        category_slice(self.0.category)
    }

    fn probe(&self, head: &[u8]) -> bool {
        let at = self.0.header_offset as usize + self.0.lead_index;
        head.get(at).is_none_or(|b| *b == self.0.lead_byte[0])
    }

    fn max_size(&self, config: &CarveConfig) -> u64 {
        self.0
            .max_size
            .min(config.max_file_size_for(SignatureKind::Custom))
    }

    fn detect(&self, head: &[u8], src: &mut Src<'_>) -> Option<Detection> {
        let r = &self.0;
        let hlen = r.header.len();
        let hoff = r.header_offset as usize;
        let owned;
        let bytes: &[u8] = match head.get(hoff..hoff + hlen) {
            Some(b) => b,
            None => {
                owned = src.bytes(r.header_offset, hlen)?;
                &owned
            }
        };
        if !bytes
            .iter()
            .zip(&r.header)
            .all(|(b, p)| p.is_none_or(|p| p == *b))
        {
            return None;
        }
        let header_end = r.header_offset + hlen as u64;
        let limit = src.limit();
        if limit < header_end.max(r.min_size) {
            return None;
        }
        let detection = |size: u64, confidence: Confidence, validated: bool| {
            (size > 0).then_some(Detection {
                category: r.category,
                extension: r.extension,
                mime: r.mime,
                size,
                confidence,
                size_validated: validated,
            })
        };
        if let Some(footer) = &r.footer {
            let from = header_end.max(r.min_size.saturating_sub(footer.len() as u64));
            // Charged to the run's search budget: a common header with a missing footer
            // must not turn into `headers × max_size` bytes of reads.
            if let Some(at) = src.find_budgeted(from, limit, footer) {
                return detection(at + footer.len() as u64, Confidence::Medium, true);
            }
        }
        detection(limit, Confidence::Low, false)
    }
}

/// Parses rules from TOML (`[[rule]]` tables; `[[rules]]` is accepted too).
///
/// The parser supports the subset of TOML these files need: array-of-table
/// headers, `key = value` pairs with basic/literal strings, integers
/// (decimal, `0x` hex, `_` separators), booleans and `#` comments.
///
/// # Errors
///
/// Returns a [`RuleError`] with the offending line for syntax errors,
/// unknown keys, missing required keys and invalid values.
pub fn parse_custom_rules(toml: &str) -> Result<Vec<CustomRule>, RuleError> {
    let mut tables: Vec<(usize, Vec<Pair>)> = Vec::new();
    for (i, raw) in toml.lines().enumerate() {
        let line_no = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[[") {
            let name = rest
                .strip_suffix("]]")
                .ok_or_else(|| RuleError::new(Some(line_no), "unterminated table header"))?
                .trim();
            if name != "rule" && name != "rules" {
                return Err(RuleError::new(
                    Some(line_no),
                    format!("unknown table [[{name}]] (expected [[rule]])"),
                ));
            }
            tables.push((line_no, Vec::new()));
            continue;
        }
        if line.starts_with('[') {
            return Err(RuleError::new(
                Some(line_no),
                "use [[rule]] array tables for each rule",
            ));
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| RuleError::new(Some(line_no), "expected key = value"))?;
        let key = key.trim().trim_matches('"').to_owned();
        let value = parse_value(value.trim()).map_err(|m| RuleError::new(Some(line_no), m))?;
        let Some((_, table)) = tables.last_mut() else {
            return Err(RuleError::new(
                Some(line_no),
                "key outside of a [[rule]] table",
            ));
        };
        if table.iter().any(|(_, k, _)| *k == key) {
            return Err(RuleError::new(
                Some(line_no),
                format!("duplicate key {key:?}"),
            ));
        }
        table.push((line_no, key, value));
    }
    tables
        .into_iter()
        .map(|(line, kv)| rule_from_table(line, kv))
        .collect()
}

/// Parses and compiles rules in one step.
///
/// # Errors
///
/// See [`parse_custom_rules`] and [`CustomRule::compile`].
pub fn compile_custom_rules(toml: &str) -> Result<Vec<CompiledRule>, RuleError> {
    parse_custom_rules(toml)?
        .iter()
        .map(CustomRule::compile)
        .collect()
}

/// `(line, key, value)` of one TOML assignment.
type Pair = (usize, String, Value);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Str(String),
    Int(i128),
    Bool(bool),
}

fn strip_comment(line: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if in_basic => escaped = true,
            '"' if !in_literal => in_basic = !in_basic,
            '\'' if !in_basic => in_literal = !in_literal,
            '#' if !in_basic && !in_literal => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_value(v: &str) -> Result<Value, String> {
    if let Some(body) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = body.chars();
        loop {
            match chars.next() {
                None => return Err("unterminated string".into()),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let c = u32::from_str_radix(&hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or("invalid \\u escape")?;
                        out.push(c);
                    }
                    _ => return Err("invalid escape in string".into()),
                },
                Some(c) => out.push(c),
            }
        }
        if !chars.as_str().trim().is_empty() {
            return Err("unexpected text after string".into());
        }
        return Ok(Value::Str(out));
    }
    if let Some(body) = v.strip_prefix('\'') {
        let (s, rest) = body.split_once('\'').ok_or("unterminated string")?;
        if !rest.trim().is_empty() {
            return Err("unexpected text after string".into());
        }
        return Ok(Value::Str(s.to_owned()));
    }
    match v {
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        _ => {}
    }
    parse_int(v)
        .map(Value::Int)
        .ok_or_else(|| format!("unsupported value {v:?}"))
}

fn parse_int(v: &str) -> Option<i128> {
    let clean: String = v.chars().filter(|c| *c != '_').collect();
    let (neg, digits) = match clean.strip_prefix('-') {
        Some(d) => (true, d.to_owned()),
        None => (false, clean.trim_start_matches('+').to_owned()),
    };
    let n = if let Some(h) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i128::from_str_radix(h, 16).ok()?
    } else if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        digits.parse().ok()?
    } else {
        return None;
    };
    Some(if neg { -n } else { n })
}

/// Parses `"64 MiB"`, `"1.5GB"`, `"4096"` (binary multiples for both
/// spellings).
fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '_'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: f64 = num.replace('_', "").parse().ok()?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        "t" | "tb" | "tib" => 1 << 40,
        _ => return None,
    };
    let v = num * mult as f64;
    (v.is_finite() && v >= 0.0 && v < u64::MAX as f64).then_some(v as u64)
}

fn rule_from_table(line: usize, kv: Vec<Pair>) -> Result<CustomRule, RuleError> {
    let mut name = None;
    let mut extension = None;
    let mut category = None;
    let mut mime_type = None;
    let mut header_hex = None;
    let mut header_offset = 0u64;
    let mut footer_hex = None;
    let mut max_size = None;
    let mut min_size = 0u64;
    let mut prefer = false;
    for (l, key, value) in kv {
        let bad = |what: &str| RuleError::new(Some(l), format!("{key} must be {what}"));
        let string = |v: &Value| match v {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(bad("a string")),
        };
        let size = |v: &Value| match v {
            Value::Int(n) => u64::try_from(*n).map_err(|_| bad("a non-negative size")),
            Value::Str(s) => parse_size(s).ok_or_else(|| bad("a size such as \"64 MiB\"")),
            Value::Bool(_) => Err(bad("a size")),
        };
        match key.as_str() {
            "name" => name = Some(string(&value)?),
            "extension" => extension = Some(string(&value)?),
            "category" => {
                let s = string(&value)?;
                category = Some(parse_category(&s).ok_or_else(|| {
                    bad("one of photo, video, document, archive, audio, database, text")
                })?);
            }
            "mime_type" | "mime" => mime_type = Some(string(&value)?),
            "header_hex" | "header" => header_hex = Some(string(&value)?),
            "header_offset" => header_offset = size(&value)?,
            "footer_hex" | "footer" => footer_hex = Some(string(&value)?),
            "max_size" => max_size = Some(size(&value)?),
            "min_size" => min_size = size(&value)?,
            "prefer_over_builtin" => {
                prefer = match value {
                    Value::Bool(b) => b,
                    _ => return Err(bad("true or false")),
                }
            }
            _ => return Err(RuleError::new(Some(l), format!("unknown key {key:?}"))),
        }
    }
    let missing =
        |k: &str| RuleError::new(Some(line), format!("rule is missing required key {k:?}"));
    Ok(CustomRule {
        name: name.ok_or_else(|| missing("name"))?,
        extension: extension.ok_or_else(|| missing("extension"))?,
        category: category.unwrap_or(FileCategory::Document),
        mime_type: mime_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        header_hex: header_hex.ok_or_else(|| missing("header_hex"))?,
        header_offset,
        footer_hex,
        max_size: max_size.unwrap_or(DEFAULT_CUSTOM_MAX_SIZE),
        min_size,
        prefer_over_builtin: prefer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
# Ableton-style project container (synthetic)
[[rule]]
name = "Ableton Live Set"        # trailing comment
extension = ".ALS"
category = "audio"
mime_type = 'application/x-ableton-live-set'
header_hex = "AB 1E 70 4E ?? 00"
footer_hex = "0xAB1E_E0F0"
max_size = "1 MiB"
min_size = 0x10

[[rule]]
name = "Magic at 8 # not a comment"
extension = "m8"
header_hex = "4D:38:21"
header_offset = 8
max_size = 4_096
prefer_over_builtin = true
"#;

    #[test]
    fn parses_rules() {
        let rules = parse_custom_rules(RULES).unwrap();
        assert_eq!(rules.len(), 2);
        let a = &rules[0];
        assert_eq!(a.name, "Ableton Live Set");
        assert_eq!(a.category, FileCategory::Audio);
        assert_eq!(a.mime_type, "application/x-ableton-live-set");
        assert_eq!(a.max_size, 1 << 20);
        assert_eq!(a.min_size, 16);
        assert_eq!(a.footer_hex.as_deref(), Some("0xAB1E_E0F0"));
        let b = &rules[1];
        assert_eq!(b.name, "Magic at 8 # not a comment");
        assert_eq!(b.header_offset, 8);
        assert_eq!(b.category, FileCategory::Document);
        assert!(b.prefer_over_builtin);
        let compiled: Vec<_> = rules.iter().map(|r| r.compile().unwrap()).collect();
        assert_eq!(compiled[0].extension(), "als");
        assert!(matches!(compiled[1].lead(), Lead::At { offset: 8, .. }));
        assert!(matches!(compiled[0].lead(), Lead::Bytes(&[0xAB])));
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            ("name = \"x\"", Some(1)),
            ("[[rule]]\nname = \"x\"\nbogus = 1", Some(3)),
            ("[[rule]]\nname = \"x\"\nheader_hex=\"00\"", Some(1)),
            ("[[rule]]\nname = \"x\nextension=\"y\"", Some(2)),
            ("[[rule]]\ncategory = \"spreadsheet\"", Some(2)),
            ("[[rule]]\nmax_size = \"12 parsecs\"", Some(2)),
            ("[table]", Some(1)),
            ("[[rule]]\nname=\"a\"\nname=\"b\"", Some(3)),
        ];
        for (src, line) in cases {
            let e = parse_custom_rules(src).unwrap_err();
            assert_eq!(e.line, line, "{src:?}: {e}");
        }
        let base = CustomRule {
            name: "x".into(),
            extension: "x".into(),
            category: FileCategory::Document,
            mime_type: String::new(),
            header_hex: "?? ??".into(),
            header_offset: 0,
            footer_hex: None,
            max_size: 10,
            min_size: 0,
            prefer_over_builtin: false,
        };
        assert!(base.compile().is_err(), "all-wildcard header");
        let ok = CustomRule {
            header_hex: "?? 41".into(),
            ..base.clone()
        };
        assert!(ok.compile().is_ok());
        assert!(
            CustomRule {
                header_hex: "4".into(),
                ..base.clone()
            }
            .compile()
            .is_err()
        );
        assert!(
            CustomRule {
                header_hex: "zz".into(),
                ..base.clone()
            }
            .compile()
            .is_err()
        );
        assert!(
            CustomRule {
                header_hex: "41".into(),
                max_size: 0,
                ..base.clone()
            }
            .compile()
            .is_err()
        );
        assert!(
            CustomRule {
                header_hex: "41".into(),
                footer_hex: Some("q".into()),
                ..base.clone()
            }
            .compile()
            .is_err()
        );
        assert!(
            CustomRule {
                header_hex: "41".into(),
                extension: "a/b".into(),
                ..base
            }
            .compile()
            .is_err()
        );
    }

    #[test]
    fn max_size_defaults_to_64_mib() {
        let rules =
            parse_custom_rules("[[rule]]\nname = \"x\"\nextension = \"y\"\nheader_hex = \"00 01\"")
                .unwrap();
        assert_eq!(rules[0].max_size, DEFAULT_CUSTOM_MAX_SIZE);
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("64 MiB"), Some(64 << 20));
        assert_eq!(parse_size("1.5GB"), Some(3 << 29));
        assert_eq!(parse_size("2 k"), Some(2048));
        assert_eq!(parse_size("x"), None);
        assert_eq!(parse_int("0x1_0"), Some(16));
        assert_eq!(parse_int("-3"), Some(-3));
        assert_eq!(parse_int("1.0"), None);
    }
}
