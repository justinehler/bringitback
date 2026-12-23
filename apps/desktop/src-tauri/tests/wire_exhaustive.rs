//! The IPC wire against the TypeScript side, read from the source tree:
//! - every command `bridge.ts` calls is registered in `lib.rs` and defined as a
//!   `#[tauri::command]`, and nothing is registered that the UI can't call;
//! - real values from a scanned disk serialize to exactly the fields `types.ts` declares
//!   (every required field present, nothing undeclared, so no ghost fields);
//! - string enums serialize to exactly the TypeScript literal unions;
//! - TypeScript-shaped viewport requests deserialize with the documented defaults.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use apfs_testgen::{random_bytes, BuilderOptions, ContainerBuilder, Layout, VolumeBuilder};
use bringitback_desktop_lib::backend::{Backend, EventSink};
use bringitback_desktop_lib::models::*;
use serde_json::Value;

fn source(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Removes `//` and `/* */` comments outside string literals.
fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            out.push(c as char);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1] as char);
                i += 1;
            } else if c == q {
                quote = None;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        } else {
            if matches!(c, b'"' | b'\'' | b'`') {
                quote = Some(c);
            }
            out.push(c as char);
        }
        i += 1;
    }
    out
}

/// Splits `text` at `sep` where no bracket is open.
fn split_top(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '{' | '[' | '(' | '<' => depth += 1,
            '}' | ']' | ')' | '>' => depth -= 1,
            _ if c == sep && depth == 0 => {
                parts.push(&text[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The text inside the first balanced `{ … }` of `text`.
fn braces(text: &str) -> &str {
    let open = text.find('{').expect("an object type");
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced braces in {text}");
}

/// Field name -> (optional, type text) of an object type body.
type Fields = BTreeMap<String, (bool, String)>;

fn fields(body: &str) -> Fields {
    split_top(body, ';')
        .into_iter()
        .filter_map(|f| {
            let f = f.trim();
            let colon = f.find(':')?;
            let name = f[..colon].trim();
            let (name, optional) = match name.strip_suffix('?') {
                Some(n) => (n, true),
                None => (name, false),
            };
            Some((
                name.to_string(),
                (optional, f[colon + 1..].trim().to_string()),
            ))
        })
        .collect()
}

/// String literals of a `"a" | "b"` union.
fn literals(text: &str) -> BTreeSet<String> {
    split_top(text, '|')
        .into_iter()
        .map(|l| {
            l.trim()
                .strip_prefix('"')
                .and_then(|l| l.strip_suffix('"'))
                .unwrap_or_else(|| panic!("not a string literal: {l}"))
                .to_string()
        })
        .collect()
}

struct Ts(String);

impl Ts {
    fn load() -> Self {
        Self(strip_comments(&source("../src/api/types.ts")))
    }

    /// The text after `export <kw> <name>` (up to the end of the file).
    fn decl(&self, kw: &str, name: &str) -> &str {
        let head = format!("export {kw} {name}");
        let mut from = 0;
        loop {
            let at = self.0[from..]
                .find(&head)
                .unwrap_or_else(|| panic!("types.ts has no `{head}`"))
                + from;
            let rest = &self.0[at + head.len()..];
            if rest.starts_with(|c: char| !c.is_alphanumeric() && c != '_') {
                return rest;
            }
            from = at + head.len();
        }
    }

    fn interface(&self, name: &str) -> Fields {
        let rest = self.decl("interface", name);
        let mut out = fields(braces(rest));
        let head = &rest[..rest.find('{').unwrap()];
        if let Some(parents) = head.trim().strip_prefix("extends") {
            for p in parents.split(',') {
                out.extend(self.interface(p.trim()));
            }
        }
        out
    }

    /// The right-hand side of `export type <name> = …;`.
    fn alias(&self, name: &str) -> &str {
        let rest = self.decl("type", name);
        let rest = rest.trim_start().strip_prefix('=').expect("a type alias");
        split_top(rest, ';')[0].trim()
    }

    /// The members of an object union, by their `kind` (or `type`) literal.
    fn union(&self, name: &str, tag: &str) -> BTreeMap<String, Fields> {
        split_top(self.alias(name), '|')
            .into_iter()
            .filter(|m| !m.trim().is_empty())
            .map(|m| {
                let f = fields(braces(m));
                let kind = literals(&f[tag].1).into_iter().next().unwrap();
                (kind, f)
            })
            .collect()
    }
}

/// Asserts `v` is an object with every required field of `f` and no field `f` lacks.
fn same_shape(v: &Value, f: &Fields, ctx: &str) {
    let obj = v
        .as_object()
        .unwrap_or_else(|| panic!("{ctx}: not an object: {v}"));
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let undeclared: Vec<&&str> = keys.iter().filter(|k| !f.contains_key(**k)).collect();
    assert!(
        undeclared.is_empty(),
        "{ctx}: fields types.ts doesn't declare: {undeclared:?}"
    );
    let missing: Vec<&String> = f
        .iter()
        .filter(|(k, (optional, _))| !optional && !keys.contains(k.as_str()))
        .map(|(k, _)| k)
        .collect();
    assert!(
        missing.is_empty(),
        "{ctx}: required fields missing: {missing:?}"
    );
}

fn inline(f: &Fields, field: &str) -> Fields {
    fields(braces(&f[field].1))
}

/* --------------------------------- commands -------------------------------- */

/// Names passed to `call(…)` / `call<T>(…)` in `bridge.ts`.
fn bridge_commands() -> BTreeSet<String> {
    let src = strip_comments(&source("../src/api/bridge.ts"));
    let mut out = BTreeSet::new();
    let mut from = 0;
    while let Some(at) = src[from..].find("call") {
        let at = at + from;
        from = at + 4;
        let before = src[..at].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.') {
            continue;
        }
        let mut rest = src[at + 4..].trim_start();
        if rest.starts_with('<') {
            let mut depth = 0;
            let end = rest
                .char_indices()
                .find(|&(_, c)| {
                    match c {
                        '<' => depth += 1,
                        '>' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .unwrap()
                .0;
            rest = rest[end + 1..].trim_start();
        }
        let Some(rest) = rest.strip_prefix('(') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('"') else {
            continue;
        };
        out.insert(rest[..rest.find('"').unwrap()].to_string());
    }
    out
}

/// Commands in `lib.rs`'s `generate_handler![…]`.
fn registered_commands() -> BTreeSet<String> {
    let src = strip_comments(&source("src/lib.rs"));
    let start = src.find("generate_handler![").expect("generate_handler!");
    let block = &src[start..start + src[start..].find(']').unwrap()];
    block
        .split("commands::")
        .skip(1)
        .map(|s| {
            s.chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        })
        .collect()
}

/// Functions marked `#[tauri::command]` in `commands.rs`.
fn defined_commands() -> BTreeSet<String> {
    let src = strip_comments(&source("src/commands.rs"));
    src.split("#[tauri::command]")
        .skip(1)
        .map(|s| {
            let at = s.find("fn ").expect("a command fn") + 3;
            s[at..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        })
        .collect()
}

#[test]
fn every_bridge_call_is_a_registered_command_and_every_command_is_called() {
    let bridge = bridge_commands();
    let registered = registered_commands();
    let defined = defined_commands();
    assert!(
        bridge.len() > 40,
        "parsed only {} bridge calls",
        bridge.len()
    );
    let diff = |a: &BTreeSet<String>, b: &BTreeSet<String>| -> Vec<String> {
        a.difference(b).cloned().collect()
    };
    assert_eq!(
        diff(&bridge, &registered),
        Vec::<String>::new(),
        "called, not registered"
    );
    assert_eq!(
        diff(&registered, &bridge),
        Vec::<String>::new(),
        "registered, never called"
    );
    assert_eq!(
        diff(&registered, &defined),
        Vec::<String>::new(),
        "registered, not a command"
    );
    assert_eq!(
        diff(&defined, &registered),
        Vec::<String>::new(),
        "a command, not registered"
    );
}

/* ----------------------------------- enums ---------------------------------- */

/// Serializes every variant (listed exhaustively: a new variant fails to compile here)
/// and compares with the TypeScript literals.
macro_rules! literals_of {
    ($ty:ident: $($v:ident),+ $(,)?) => {{
        #[allow(dead_code)]
        fn exhaustive(x: $ty) {
            match x {
                $($ty::$v)|+ => {}
            }
        }
        [$($ty::$v),+]
            .iter()
            .map(|v| serde_json::to_value(v).unwrap().as_str().unwrap().to_string())
            .collect::<BTreeSet<String>>()
    }};
}

#[test]
fn string_enums_match_the_typescript_unions() {
    let ts = Ts::load();
    let alias = |name: &str| literals(ts.alias(name));
    assert_eq!(literals_of!(ScanMode: Quick, Deep), alias("ScanMode"));
    assert_eq!(
        literals_of!(ScanState: Running, Paused, Done, Cancelled, Failed),
        alias("ScanState")
    );
    assert_eq!(
        literals_of!(RecoveryHealth: Intact, Partial, Overwritten, Unknown),
        alias("RecoveryHealth")
    );
    assert_eq!(
        literals_of!(
            FileCategory: Photo,
            Video,
            Document,
            Archive,
            Audio,
            Database,
            Text,
            Code,
            Other
        ),
        alias("FileCategory")
    );
    assert_eq!(
        literals_of!(ViewportSort: Name, Size, Modified, Health, Category, Source),
        alias("ViewportSort")
    );
    assert_eq!(
        literals_of!(SourceTier: Live, DeletedRecord, Checkpoint, Snapshot, Orphan, Carved),
        alias("SourceTier")
    );
    assert_eq!(
        literals_of!(ViewportDateBasis: Modified, Deleted),
        alias("ViewportDateBasis")
    );
    assert_eq!(
        literals_of!(ViewportGroupBy: Parent, Extension),
        alias("ViewportGroupBy")
    );
    assert_eq!(
        literals_of!(
            JobKind: Recovery,
            Imaging,
            PartitionScan,
            RawSearch,
            VideoRebuild,
            DuplicateScan,
            BackupDiff
        ),
        alias("JobKind")
    );
    assert_eq!(
        literals_of!(JobState: Running, Done, Cancelled, Failed),
        alias("JobState")
    );
    assert_eq!(
        literals_of!(ConflictStrategy: KeepBoth, Skip, Overwrite),
        alias("ConflictStrategy")
    );
    assert_eq!(
        literals_of!(ContentStatus: Verified, HeaderMismatch, ZeroedTrim, Unreadable),
        alias("ContentStatus")
    );
    assert_eq!(
        literals_of!(PreviewKind: Image, Text, Pdf, Video, Audio, None),
        alias("PreviewKind")
    );
    assert_eq!(
        literals_of!(
            PhaseKey: Mount,
            Metadata,
            Deleted,
            Checkpoints,
            Orphans,
            Carving,
            Finalizing
        ),
        literals(&ts.interface("ScanPhase")["key"].1)
    );
    assert_eq!(
        literals_of!(CheckpointKind: Checkpoint, Snapshot, Session, Tree, Vss),
        literals(&ts.interface("CheckpointInfo")["kind"].1)
    );
    assert_eq!(
        literals_of!(EntryKind: File, Folder),
        literals(&ts.interface("FsEntry")["kind"].1)
    );
}

/* ------------------------------ viewport requests ---------------------------- */

#[test]
fn typescript_viewport_requests_deserialize_with_their_defaults() {
    let ts = Ts::load();
    let declared: BTreeSet<String> = ts.interface("ViewportRequest").into_keys().collect();
    // The smallest request the UI may send.
    let r: ViewportRequest =
        serde_json::from_str(r#"{"scope":{"kind":"folder","parentId":null},"sort":"name"}"#)
            .unwrap();
    assert!(matches!(r.scope, ViewportScope::Folder { parent_id: None }));
    assert!(r.hide_duplicates, "duplicates are hidden unless asked");
    assert!(!r.descending && r.offset == 0 && r.limit == 0 && r.search.is_none());
    assert!(r.categories.is_empty() && r.health.is_empty() && r.sources.is_empty());
    assert!(r.min_size.is_none() && r.max_size.is_none() && r.extensions.is_empty());
    assert!(r.date_basis == ViewportDateBasis::Modified && r.date_from.is_none());
    assert!(r.date_to.is_none() && r.only_ids.is_none());
    assert!(!r.hide_system && !r.only_verified && !r.only_deleted && !r.fold_duplicates);
    assert!(!r.skip_count && r.after_id.is_none());
    // Every declared field, spelled as TypeScript spells it.
    let full = serde_json::json!({
        "scope": {"kind": "folder", "parentId": "e7"},
        "search": "IMG",
        "categories": ["photo", "video"],
        "health": ["partial"],
        "sources": ["deletedRecord", "carved"],
        "minSize": 10,
        "maxSize": 2_000_000,
        "dateBasis": "deleted",
        "dateFrom": -86_400_000,
        "dateTo": 1_700_000_000_000i64,
        "extensions": [".JPG", "png"],
        "hideSystem": true,
        "onlyVerified": true,
        "onlyDeleted": true,
        "onlyIds": ["e7", "x3-9"],
        "excludeIds": ["e9"],
        "hideDuplicates": false,
        "foldDuplicates": true,
        "sort": "source",
        "descending": true,
        "offset": 20,
        "limit": 5,
        "skipCount": true,
        "afterId": "e42",
    });
    let sent: BTreeSet<String> = full.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        sent, declared,
        "the test sends every field types.ts declares"
    );
    let r: ViewportRequest = serde_json::from_value(full).unwrap();
    assert!(matches!(&r.scope, ViewportScope::Folder { parent_id: Some(p) } if p == "e7"));
    assert_eq!(r.categories, [FileCategory::Photo, FileCategory::Video]);
    assert_eq!(r.health, [RecoveryHealth::Partial]);
    assert!(!r.hide_duplicates && r.descending && r.fold_duplicates);
    assert_eq!(
        (r.offset, r.limit, r.search.as_deref()),
        (20, 5, Some("IMG"))
    );
    assert!(r.skip_count && r.after_id.as_deref() == Some("e42"));
    assert_eq!(r.sources, [SourceTier::DeletedRecord, SourceTier::Carved]);
    assert_eq!((r.min_size, r.max_size), (Some(10), Some(2_000_000)));
    assert_eq!(r.date_basis, ViewportDateBasis::Deleted);
    assert_eq!(
        (r.date_from, r.date_to),
        (Some(-86_400_000), Some(1_700_000_000_000))
    );
    assert_eq!(r.extensions, [".JPG", "png"]);
    assert!(r.hide_system && r.only_verified && r.only_deleted);
    assert_eq!(
        r.only_ids.as_deref(),
        Some(&["e7".to_string(), "x3-9".into()][..])
    );
    assert_eq!(r.exclude_ids, ["e9"]);
    assert_eq!(r.sort, ViewportSort::Source);
    let r: ViewportRequest = serde_json::from_value(serde_json::json!({
        "scope": {"kind": "subtree", "rootId": "x2-5"},
        "sort": "name",
    }))
    .unwrap();
    assert!(matches!(&r.scope, ViewportScope::Subtree { root_id } if root_id == "x2-5"));
    // Every scope kind types.ts declares deserializes.
    let scopes = ts.union("ViewportScope", "kind");
    assert_eq!(scopes.len(), 6, "{:?}", scopes.keys());
    for kind in scopes.keys() {
        let mut scope = serde_json::json!({ "kind": kind });
        for field in scopes[kind].keys() {
            if field != "kind" {
                scope[field] = Value::from("7");
            }
        }
        let r: ViewportRequest =
            serde_json::from_value(serde_json::json!({"scope": scope, "sort": "name"}))
                .unwrap_or_else(|e| panic!("scope {kind}: {e}"));
        assert_eq!(
            serde_json::to_value(&r.scope).unwrap()["kind"],
            Value::from(kind.as_str())
        );
    }
    let tl: ViewportTimelineRequest = serde_json::from_value(serde_json::json!({
        "query": {"scope": {"kind": "all"}, "sort": "name"},
        "validFromMs": 0,
        "validToMs": 10,
        "edges": [0, 5],
    }))
    .unwrap();
    let declared: BTreeSet<String> = ts
        .interface("ViewportTimelineRequest")
        .into_keys()
        .collect();
    assert_eq!(
        declared,
        ["query", "validFromMs", "validToMs", "edges"]
            .map(String::from)
            .into_iter()
            .collect()
    );
    assert_eq!(
        (tl.valid_from_ms, tl.valid_to_ms, tl.edges),
        (0, 10, vec![0, 5])
    );
    for kind in ["all", "deleted", "carved", "folders"] {
        let r: ViewportRequest =
            serde_json::from_value(serde_json::json!({"scope": {"kind": kind}, "sort": "size"}))
                .unwrap();
        assert_eq!(
            serde_json::to_value(&r.scope).unwrap()["kind"],
            Value::from(kind)
        );
    }
    // Mistyped requests are refused, not guessed at.
    for bad in [
        r#"{"scope":{"kind":"everything"},"sort":"name"}"#,
        r#"{"scope":{"kind":"all"},"sort":"date"}"#,
        r#"{"scope":{"kind":"all"}}"#,
    ] {
        assert!(
            serde_json::from_str::<ViewportRequest>(bad).is_err(),
            "{bad}"
        );
    }
}

/* ------------------------------- scanned values ------------------------------ */

struct Quiet;

impl EventSink for Quiet {
    fn scan_event(&self, _: &str, _: &ScanEvent) {}
    fn recovery_progress(&self, _: &RecoveryProgress) {}
    fn imaging_progress(&self, _: &ImagingProgress) {}
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A structurally valid 64x48 PNG with a random IDAT payload.
fn png(seed: u64, idat: usize) -> Vec<u8> {
    let chunk = |out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let c = crc32(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    };
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = 64u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&48u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut v, b"IHDR", &ihdr);
    chunk(&mut v, b"IDAT", &random_bytes(seed, idat));
    chunk(&mut v, b"IEND", &[]);
    v
}

fn disk() -> Vec<u8> {
    let mut cb = ContainerBuilder::new(BuilderOptions {
        block_count: 1024,
        keep_omap_history: true,
        ..Default::default()
    });
    let mut v = VolumeBuilder::new(&mut cb, "Wire", true);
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
        &b"# Wire\n\nnotes\n".repeat(200),
        Layout::Contiguous,
    );
    v.add_file(&mut cb, "Old/gone.png", &png(2, 9_000), Layout::Contiguous);
    cb.commit(&mut [&mut v]);
    v.remove(&mut cb, "Old");
    cb.commit(&mut [&mut v]);
    apfs_testgen::gpt::wrap_in_gpt(cb.bytes(), *b"Wire-Disk-000001", *b"Wire-Part-000001")
}

#[test]
fn scanned_values_serialize_to_exactly_the_declared_typescript_fields() {
    let ts = Ts::load();
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("wire.img");
    std::fs::write(&img, disk()).unwrap();
    let b = Backend::new(tmp.path().join("work"), Arc::new(Quiet)).with_job_delay(Duration::ZERO);

    let dev = b.open_disk_image(img.to_str().unwrap()).unwrap();
    let dv = serde_json::to_value(&dev).unwrap();
    let device = ts.interface("DeviceInfo");
    same_shape(&dv, &device, "DeviceInfo");
    same_shape(&dv["trim"], &inline(&device, "trim"), "DeviceInfo.trim");
    let partition = ts.interface("PartitionInfo");
    for p in dv["partitions"].as_array().unwrap() {
        same_shape(p, &partition, "PartitionInfo");
    }

    let started = b
        .start_scan(StartScanRequest {
            device_id: dev.id.clone(),
            partition_id: Some(dev.partitions[0].id.clone()),
            mode: ScanMode::Deep,
            auto_name_carved: None,
            extra_device_ids: None,
        })
        .unwrap();
    let session = b
        .wait_for_scan(&started.id, Duration::from_secs(60))
        .unwrap();
    assert_eq!(session.state, ScanState::Done);
    let sv = serde_json::to_value(&session).unwrap();
    let scan = ts.interface("ScanSession");
    same_shape(&sv, &scan, "ScanSession");
    same_shape(&sv["phase"], &ts.interface("ScanPhase"), "ScanPhase");
    same_shape(&sv["counts"], &ts.interface("ScanCounts"), "ScanCounts");
    same_shape(
        &sv["carved"],
        &ts.interface("CarvedSummary"),
        "CarvedSummary",
    );
    same_shape(&sv["map"], &inline(&scan, "map"), "ScanSession.map");
    let checkpoints = sv["checkpoints"].as_array().unwrap();
    assert!(!checkpoints.is_empty(), "the fixture has history");
    for c in checkpoints {
        same_shape(c, &ts.interface("CheckpointInfo"), "CheckpointInfo");
    }

    let fs_entry = ts.interface("FsEntry");
    let entries = b.get_entries(&session.id).unwrap();
    assert!(
        entries.iter().any(|e| e.deleted),
        "a deleted entry is listed"
    );
    for e in &entries {
        let ev = serde_json::to_value(e).unwrap();
        same_shape(&ev, &fs_entry, &format!("FsEntry {}", e.name));
        for ghost in ["dimensions", "exif", "serial"] {
            assert!(ev.get(ghost).is_none(), "FsEntry.{ghost} is back");
        }
    }

    let page = b.get_entries_page(&session.id, 0, 2).unwrap();
    same_shape(
        &serde_json::to_value(&page).unwrap(),
        &ts.interface("EntriesPage"),
        "EntriesPage",
    );

    let viewport = b
        .query_viewport(
            &session.id,
            serde_json::from_str(r#"{"scope":{"kind":"all"},"sort":"name"}"#).unwrap(),
        )
        .unwrap();
    let vv = serde_json::to_value(&viewport).unwrap();
    same_shape(&vv, &ts.interface("ViewportResult"), "ViewportResult");
    for e in vv["entries"].as_array().unwrap() {
        same_shape(e, &fs_entry, "ViewportResult.entries");
    }

    let all_files: ViewportRequest =
        serde_json::from_str(r#"{"scope":{"kind":"all"},"sort":"name"}"#).unwrap();
    let ids = serde_json::to_value(
        b.query_viewport_ids(&session.id, all_files.clone())
            .unwrap(),
    )
    .unwrap();
    same_shape(
        &ids,
        &ts.interface("ViewportIdsResult"),
        "ViewportIdsResult",
    );
    assert!(!ids["ids"].as_array().unwrap().is_empty());
    let kinds = ids["kinds"].as_array().unwrap();
    assert!(kinds.iter().all(|k| k == "file" || k == "folder"));
    for by in [ViewportGroupBy::Parent, ViewportGroupBy::Extension] {
        let groups = b
            .query_viewport_groups(&session.id, all_files.clone(), by)
            .unwrap();
        assert!(!groups.is_empty());
        for g in groups {
            same_shape(
                &serde_json::to_value(&g).unwrap(),
                &ts.interface("ViewportGroup"),
                "ViewportGroup",
            );
        }
    }
    let tl = b
        .query_viewport_timeline(
            &session.id,
            ViewportTimelineRequest {
                query: all_files,
                valid_from_ms: 0,
                valid_to_ms: i64::MAX,
                edges: vec![0],
            },
        )
        .unwrap();
    same_shape(
        &serde_json::to_value(&tl).unwrap(),
        &ts.interface("ViewportTimelineResult"),
        "ViewportTimelineResult",
    );

    let summary = serde_json::to_value(b.get_view_summary(&session.id).unwrap()).unwrap();
    let declared = ts.interface("ViewSummary");
    same_shape(&summary, &declared, "ViewSummary");
    let by_category = inline(&declared, "byCategory");
    for c in summary["byCategory"].as_array().unwrap() {
        same_shape(c, &by_category, "ViewSummary.byCategory");
    }
    let timeline = inline(&declared, "timeline");
    for m in summary["timeline"].as_array().unwrap() {
        same_shape(m, &timeline, "ViewSummary.timeline");
    }

    // Previews: each payload matches the union member its `kind` names.
    let union = ts.union("PreviewPayload", "kind");
    let mut kinds = BTreeSet::new();
    for e in entries.iter().filter(|e| e.kind == EntryKind::File) {
        let pv = serde_json::to_value(b.get_preview(&session.id, &e.id).unwrap()).unwrap();
        let kind = pv["kind"].as_str().unwrap().to_string();
        let member = union
            .get(&kind)
            .unwrap_or_else(|| panic!("PreviewPayload kind {kind} isn't in types.ts"));
        same_shape(
            &pv,
            member,
            &format!("PreviewPayload::{kind} of {}", e.name),
        );
        kinds.insert(kind);
    }
    assert!(
        kinds.contains("image") && kinds.contains("text"),
        "previews seen: {kinds:?}"
    );
    assert!(b.shutdown_and_wait(Duration::from_secs(3)));
}
