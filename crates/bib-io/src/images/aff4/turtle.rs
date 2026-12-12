//! A small, tolerant RDF Turtle reader for AFF4 `information.turtle` metadata.
//!
//! It understands what AFF4 writers (Evimetry, pyaff4, libaff4, aff4imager) emit:
//! `@prefix` / `PREFIX` / `@base` directives, IRIs, prefixed names (including the empty
//! prefix `:`), `a`, string literals (short and long, with escapes, datatypes and
//! language tags), bare numbers and booleans, blank-node property lists `[ ... ]`,
//! collections `( ... )`, and `;` / `,` lists. A statement it cannot parse is skipped up
//! to the next `.`, so one damaged statement does not hide the rest of the graph.
//!
//! Hostile input is bounded on every axis: nesting depth ([`MAX_DEPTH`]), token count
//! ([`MAX_TOKENS`]), triple count ([`MAX_TRIPLES`]) and the total bytes of expanded
//! subject / predicate / object text ([`MAX_GRAPH_BYTES`]). The last one matters
//! because prefix expansion multiplies: a 10 KiB file declaring a 4 KiB `@prefix` and
//! using it thousands of times would otherwise expand to gigabytes.

use std::collections::HashMap;

/// An RDF term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Term {
    /// An IRI (prefixed names are expanded when their prefix is declared).
    Iri(String),
    /// A literal's lexical value (datatype and language dropped).
    Literal(String),
    /// A blank node.
    Blank(String),
}

impl Term {
    /// The IRI, literal value or blank-node label.
    pub(crate) fn text(&self) -> &str {
        match self {
            Term::Iri(s) | Term::Literal(s) | Term::Blank(s) => s,
        }
    }
}

/// One `subject predicate object` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Triple {
    pub(crate) subject: String,
    pub(crate) predicate: String,
    pub(crate) object: Term,
}

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
/// Deepest `[ ... ]` / `( ... )` nesting followed.
pub(crate) const MAX_DEPTH: usize = 32;
/// Most triples produced from one document.
pub(crate) const MAX_TRIPLES: usize = 1_000_000;
/// Most tokens read from one document (the rest is ignored).
pub(crate) const MAX_TOKENS: usize = 1 << 20;
/// Most bytes of expanded subject, predicate and object text produced from one
/// document (prefix-expansion bombs stop here).
pub(crate) const MAX_GRAPH_BYTES: usize = 32 << 20;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Iri(String),
    /// A prefixed name, keyword, number or boolean: anything bare.
    Bare(String),
    Str(String),
    Punct(char),
    /// `^^`
    Datatype,
    /// `@prefix`, `@base` or a language tag.
    At(String),
}

fn tokenize(text: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut it = text.char_indices().peekable();
    while let Some(&(i, c)) = it.peek() {
        if toks.len() >= MAX_TOKENS {
            break;
        }
        match c {
            c if c.is_whitespace() => {
                it.next();
            }
            '#' => {
                for (_, c) in it.by_ref() {
                    if c == '\n' || c == '\r' {
                        break;
                    }
                }
            }
            '<' => {
                it.next();
                let mut s = String::new();
                for (_, c) in it.by_ref() {
                    if c == '>' {
                        break;
                    }
                    s.push(c);
                }
                toks.push(Tok::Iri(s));
            }
            '"' | '\'' => {
                it.next();
                let long = text
                    .get(i..)
                    .is_some_and(|r| r.starts_with(if c == '"' { "\"\"\"" } else { "'''" }));
                if long {
                    it.next();
                    it.next();
                }
                let mut s = String::new();
                let mut quotes = 0usize;
                while let Some((_, ch)) = it.next() {
                    if ch == '\\' {
                        quotes = 0;
                        match it.next().map(|(_, e)| e) {
                            Some('n') => s.push('\n'),
                            Some('t') => s.push('\t'),
                            Some('r') => s.push('\r'),
                            Some('b') => s.push('\u{8}'),
                            Some('f') => s.push('\u{c}'),
                            Some(u @ ('u' | 'U')) => {
                                let n = if u == 'u' { 4 } else { 8 };
                                let hex: String =
                                    (0..n).filter_map(|_| it.next().map(|(_, h)| h)).collect();
                                if let Some(ch) =
                                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                                {
                                    s.push(ch);
                                }
                            }
                            Some(other) => s.push(other),
                            None => break,
                        }
                        continue;
                    }
                    if ch == c {
                        if !long {
                            break;
                        }
                        quotes += 1;
                        if quotes == 3 {
                            s.truncate(s.len().saturating_sub(2));
                            break;
                        }
                        s.push(ch);
                        continue;
                    }
                    quotes = 0;
                    s.push(ch);
                }
                toks.push(Tok::Str(s));
            }
            '^' => {
                it.next();
                if it.peek().is_some_and(|&(_, c)| c == '^') {
                    it.next();
                }
                toks.push(Tok::Datatype);
            }
            '@' => {
                it.next();
                let mut s = String::new();
                while let Some(&(_, c)) = it.peek() {
                    if c.is_alphanumeric() || c == '-' {
                        s.push(c);
                        it.next();
                    } else {
                        break;
                    }
                }
                toks.push(Tok::At(s));
            }
            ';' | ',' | '[' | ']' | '(' | ')' => {
                it.next();
                toks.push(Tok::Punct(c));
            }
            '.' if !text
                .get(i + 1..)
                .and_then(|r| r.chars().next())
                .is_some_and(|n| n.is_ascii_digit()) =>
            {
                it.next();
                toks.push(Tok::Punct('.'));
            }
            _ => {
                let mut s = String::new();
                while let Some(&(_, c)) = it.peek() {
                    if c.is_whitespace()
                        || matches!(
                            c,
                            ';' | ',' | '[' | ']' | '(' | ')' | '<' | '"' | '\'' | '^' | '#'
                        )
                    {
                        break;
                    }
                    s.push(c);
                    it.next();
                }
                // A trailing `.` ends the statement rather than the name.
                let mut dots = 0;
                while s.ends_with('.') {
                    s.pop();
                    dots += 1;
                }
                if !s.is_empty() {
                    toks.push(Tok::Bare(s));
                }
                for _ in 0..dots {
                    toks.push(Tok::Punct('.'));
                }
            }
        }
    }
    toks
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    prefixes: HashMap<String, String>,
    base: String,
    blank: usize,
    triples: Vec<Triple>,
    /// Bytes of triple text produced so far (see [`MAX_GRAPH_BYTES`]).
    bytes: usize,
    /// Set once a budget is spent: parsing stops.
    exhausted: bool,
}

type PResult<T> = std::result::Result<T, ()>;

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::Punct(c)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn iri(&self, raw: &str) -> String {
        if raw.contains(':') || self.base.is_empty() {
            raw.to_owned()
        } else {
            format!("{}{raw}", self.base)
        }
    }

    fn expand(&self, name: &str) -> String {
        match name.split_once(':') {
            Some((prefix, local)) => match self.prefixes.get(prefix) {
                // A single expansion beyond the whole budget is refused outright (it
                // could never be emitted).
                Some(ns) if ns.len().saturating_add(local.len()) > MAX_GRAPH_BYTES => String::new(),
                Some(ns) => format!("{ns}{local}"),
                None => name.to_owned(),
            },
            None => name.to_owned(),
        }
    }

    fn fresh_blank(&mut self) -> String {
        self.blank += 1;
        format!("_:b{}", self.blank)
    }

    /// Charges `n` bytes of produced text against [`MAX_GRAPH_BYTES`].
    fn charge(&mut self, n: usize) -> PResult<()> {
        match self.bytes.checked_add(n) {
            Some(total) if total <= MAX_GRAPH_BYTES => {
                self.bytes = total;
                Ok(())
            }
            _ => {
                self.exhausted = true;
                Err(())
            }
        }
    }

    fn emit(&mut self, subject: &str, predicate: &str, object: Term) -> PResult<()> {
        if self.triples.len() >= MAX_TRIPLES {
            self.exhausted = true;
            return Err(());
        }
        self.charge(
            subject
                .len()
                .saturating_add(predicate.len())
                .saturating_add(object.text().len()),
        )?;
        self.triples.push(Triple {
            subject: subject.to_owned(),
            predicate: predicate.to_owned(),
            object,
        });
        Ok(())
    }

    fn term(&mut self, depth: usize) -> PResult<Term> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        match self.next().ok_or(())? {
            Tok::Iri(s) => Ok(Term::Iri(self.iri(&s))),
            Tok::Bare(s) if s.starts_with("_:") => Ok(Term::Blank(s)),
            Tok::Bare(s) if s.contains(':') => Ok(Term::Iri(self.expand(&s))),
            Tok::Bare(s) => Ok(Term::Literal(s)),
            Tok::Str(s) => {
                match self.peek() {
                    Some(Tok::Datatype) => {
                        self.pos += 1;
                        match self.next() {
                            Some(Tok::Iri(_) | Tok::Bare(_)) => {}
                            _ => return Err(()),
                        }
                    }
                    Some(Tok::At(_)) => self.pos += 1,
                    _ => {}
                }
                Ok(Term::Literal(s))
            }
            Tok::Punct('[') => {
                let label = self.fresh_blank();
                if !self.eat(']') {
                    self.predicate_objects(&label, depth + 1)?;
                    if !self.eat(']') {
                        return Err(());
                    }
                }
                Ok(Term::Blank(label))
            }
            Tok::Punct('(') => {
                while !self.eat(')') {
                    self.term(depth + 1)?;
                }
                Ok(Term::Blank(self.fresh_blank()))
            }
            _ => Err(()),
        }
    }

    fn predicate_objects(&mut self, subject: &str, depth: usize) -> PResult<()> {
        loop {
            let predicate = match self.next().ok_or(())? {
                Tok::Bare(s) if s == "a" => RDF_TYPE.to_owned(),
                Tok::Iri(s) => self.iri(&s),
                Tok::Bare(s) if s.contains(':') => self.expand(&s),
                _ => return Err(()),
            };
            loop {
                let object = self.term(depth)?;
                self.emit(subject, &predicate, object)?;
                if !self.eat(',') {
                    break;
                }
            }
            if !self.eat(';') {
                return Ok(());
            }
            while self.eat(';') {}
            if matches!(self.peek(), Some(Tok::Punct('.' | ']')) | None) {
                return Ok(());
            }
        }
    }

    fn directive(&mut self, keyword: &str) -> PResult<()> {
        let k = keyword.to_ascii_lowercase();
        if k == "prefix" {
            let name = match self.next().ok_or(())? {
                Tok::Bare(n) if n.ends_with(':') => n.trim_end_matches(':').to_owned(),
                _ => return Err(()),
            };
            let Tok::Iri(iri) = self.next().ok_or(())? else {
                return Err(());
            };
            let iri = self.iri(&iri);
            self.charge(name.len().saturating_add(iri.len()))?;
            self.prefixes.insert(name, iri);
        } else if k == "base" {
            let Tok::Iri(iri) = self.next().ok_or(())? else {
                return Err(());
            };
            self.base = iri;
        } else {
            return Err(());
        }
        Ok(())
    }

    fn statement(&mut self) -> PResult<()> {
        match self.peek().cloned().ok_or(())? {
            Tok::At(k) => {
                self.pos += 1;
                self.directive(&k)?;
                if !self.eat('.') {
                    return Err(());
                }
                Ok(())
            }
            Tok::Bare(k) if k.eq_ignore_ascii_case("prefix") || k.eq_ignore_ascii_case("base") => {
                self.pos += 1;
                self.directive(&k)?;
                self.eat('.');
                Ok(())
            }
            _ => {
                let subject = match self.term(0)? {
                    Term::Iri(s) | Term::Blank(s) => s,
                    Term::Literal(_) => return Err(()),
                };
                // `[ ... ] .` alone is a complete statement.
                if !self.eat('.') {
                    self.predicate_objects(&subject, 0)?;
                    if !self.eat('.') {
                        return Err(());
                    }
                }
                Ok(())
            }
        }
    }
}

/// Parses `text` into triples, skipping statements that fail to parse.
pub(crate) fn parse(text: &str) -> Vec<Triple> {
    let mut p = Parser {
        toks: tokenize(text),
        pos: 0,
        prefixes: HashMap::new(),
        base: String::new(),
        blank: 0,
        triples: Vec::new(),
        bytes: 0,
        exhausted: false,
    };
    while p.pos < p.toks.len() {
        let start = p.pos;
        if p.statement().is_err() {
            if p.exhausted {
                break;
            }
            // Resynchronize after the next `.` (at least one token forward).
            p.pos = start + 1;
            while let Some(t) = p.next() {
                if t == Tok::Punct('.') {
                    break;
                }
            }
        }
    }
    p.triples
}

/// The local name of an IRI (after its last `#`, or else its last `/`), lower-cased with
/// underscores removed, so `aff4:chunkSize` (Standard) and `aff4:chunk_size` (pre-standard)
/// compare equal.
pub(crate) fn norm_local(iri: &str) -> String {
    let local = match iri.rfind('#') {
        Some(i) => iri.get(i + 1..).unwrap_or_default(),
        None => iri.rsplit(['/', ':']).next().unwrap_or(iri),
    };
    local
        .chars()
        .filter(|&c| c != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// An indexed view of a parsed graph.
#[derive(Debug, Default)]
pub(crate) struct Graph {
    /// subject -> [(normalized predicate, object)]
    by_subject: HashMap<String, Vec<(String, Term)>>,
    order: Vec<String>,
}

impl Graph {
    pub(crate) fn add(&mut self, triples: Vec<Triple>) {
        for t in triples {
            let pred = if t.predicate == RDF_TYPE {
                "type".to_owned()
            } else {
                norm_local(&t.predicate)
            };
            let entry = self.by_subject.entry(t.subject.clone()).or_default();
            if entry.is_empty() {
                self.order.push(t.subject);
            }
            entry.push((pred, t.object));
        }
    }

    /// Subjects in first-seen order.
    pub(crate) fn subjects(&self) -> &[String] {
        &self.order
    }

    /// Objects of `subject` for a normalized predicate name (see [`norm_local`]).
    pub(crate) fn values<'a>(
        &'a self,
        subject: &str,
        pred: &'a str,
    ) -> impl Iterator<Item = &'a Term> + 'a {
        self.by_subject
            .get(subject)
            .into_iter()
            .flatten()
            .filter(move |(p, _)| p == pred)
            .map(|(_, o)| o)
    }

    /// The first value of a predicate, as text.
    pub(crate) fn first<'a>(&'a self, subject: &str, pred: &'a str) -> Option<&'a str> {
        self.values(subject, pred).next().map(Term::text)
    }

    /// The first value of a predicate parsed as an unsigned integer.
    pub(crate) fn u64(&self, subject: &str, pred: &str) -> Option<u64> {
        self.values(subject, pred)
            .find_map(|t| t.text().trim().parse().ok())
    }

    /// The normalized local names of the subject's `rdf:type`s.
    pub(crate) fn types(&self, subject: &str) -> Vec<String> {
        self.values(subject, "type")
            .map(|t| norm_local(t.text()))
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
@prefix :      <aff4://volume-1> .
@prefix rdf:   <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix xsd:   <http://www.w3.org/2001/XMLSchema#> .
PREFIX aff4: <http://aff4.org/Schema#>

# A comment with "quotes" and <angles>.
<aff4://stream-1>
        a                          aff4:ImageStream ;
        aff4:chunkSize             "32768"^^xsd:int ;
        aff4:chunksInSegment       2048 ;
        aff4:compressionMethod     <http://code.google.com/p/snappy/> ;
        aff4:hash                  "fbac"^^aff4:SHA1 , "d582"^^<http://aff4.org/Schema#MD5> ;
        aff4:notes                 """multi
line "quoted" text""" , 'single \'esc\' \u0041'@en ;
        aff4:size                  "3964928"^^xsd:long ;
        aff4:stored                : ;
        aff4:blank                 [ aff4:inner "x" ; aff4:deeper [ a aff4:Thing ] ] ;
        aff4:list                  ( 1 2.5 "three" ) ;
        .

:       a                  aff4:ZipVolume ;
        aff4:contains      <aff4://stream-1> .
this is not turtle at all .
<aff4://after-garbage> aff4:chunk_size "512" .
"#;

    #[test]
    fn parses_aff4_turtle() {
        let triples = parse(SAMPLE);
        let mut g = Graph::default();
        g.add(triples);
        let s = "aff4://stream-1";
        assert_eq!(g.types(s), vec!["imagestream"]);
        assert_eq!(g.u64(s, "chunksize"), Some(32768));
        assert_eq!(g.u64(s, "chunksinsegment"), Some(2048));
        assert_eq!(g.u64(s, "size"), Some(3_964_928));
        assert_eq!(
            g.first(s, "compressionmethod"),
            Some("http://code.google.com/p/snappy/")
        );
        assert_eq!(g.values(s, "hash").count(), 2);
        let notes: Vec<&str> = g.values(s, "notes").map(Term::text).collect();
        assert_eq!(notes, vec!["multi\nline \"quoted\" text", "single 'esc' A"]);
        assert_eq!(g.first(s, "stored"), Some("aff4://volume-1"));
        assert_eq!(g.types("aff4://volume-1"), vec!["zipvolume"]);
        // The garbage statement is skipped; the next one is still read.
        assert_eq!(g.u64("aff4://after-garbage", "chunksize"), Some(512));
        assert!(g.subjects().iter().any(|s| s.starts_with("_:b")));
    }

    #[test]
    fn hostile_input_is_bounded() {
        // Deep nesting, unterminated strings and IRIs, stray punctuation: no panic.
        let deep = format!("<a:s> <a:p> {} .", "[ <a:p> ".repeat(10_000));
        for text in [
            deep.as_str(),
            "\"unterminated",
            "<unterminated",
            "@prefix x <a:b> .",
            ". ; , ] ) ( [",
            "<a:s> <a:p> \"x\"^^",
            "<a:s> a",
            "'''",
            "\\u",
            "<a:s> <a:p> \"\\u12\" .",
        ] {
            let _ = parse(text);
        }
        assert_eq!(norm_local("http://aff4.org/Schema#chunk_Size"), "chunksize");

        // A prefix-expansion bomb: a 4 KiB namespace used 100 000 times in a few
        // hundred KiB of text must stay within the byte budget.
        let mut bomb = format!("@prefix p: <a:{}> .\n<a:s> <a:q> ", "x".repeat(4096));
        bomb.push_str(&vec!["p:y"; 100_000].join(" , "));
        bomb.push_str(" .\n");
        let triples = parse(&bomb);
        let total: usize = triples
            .iter()
            .map(|t| t.subject.len() + t.predicate.len() + t.object.text().len())
            .sum();
        assert!(total <= MAX_GRAPH_BYTES, "{total}");
        assert!(triples.len() < 100_000);
        // Token flood: bounded.
        let flood = ";".repeat(MAX_TOKENS + 10);
        assert!(tokenize(&flood).len() <= MAX_TOKENS);
        assert_eq!(norm_local("http://code.google.com/p/snappy/"), "");
        assert_eq!(norm_local("aff4:Map"), "map");
    }
}
