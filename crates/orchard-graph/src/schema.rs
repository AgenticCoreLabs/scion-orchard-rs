//! The database as the company knows it: the tables of the store, what they mean, how they
//! hang together, which code uses them, and who vouches for it.
//!
//! The rules are those of `src/graph/schema.mjs` of the JavaScript version. The caller hands
//! in a snapshot that holds only what the asker may read (`GraphSnapshot::keep_paths`).
//!
//! Three parts hand the meanings on: `context_meanings` (into the context of a piece),
//! `meanings_of_change` (what a change did to them) and `ended_checks` (whom to tell).

use crate::schema_parse::{
    column_sig, foreign_of, key_name_tables, mark_in, named_def, parse_schema, same, Column, Table,
};
use crate::alerts::affected_by;
use crate::build::ensure_graph;
use crate::reader::read_text;
use crate::types::{mask_text_str, sha256_bytes, GraphSnapshot, Node, Reading};
use orchard_core::change::ChangeRecord;
use orchard_core::content::get_bytes;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::ledger::read_ledger;
use orchard_core::registry::{load_checked_register, Register};
use orchard_core::store::Store;
use regex::Regex;
use orchard_core::tree::FlatFile;
use serde::Serialize;
use serde_json::{json, Value as Json};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::OnceLock;

pub const SCHEMA_LOG: &str = "schema";
pub const SCHEMA_CERTIFY: &str = "schema-certify";
const FILES_MAX: usize = 2000;
const LIST_DEFAULT: usize = 200;
const LIST_MAX: usize = 2000;
const USED_MAX: usize = 100;

#[derive(Clone)]
struct Said {
    text: String,
    path: String,
    line: usize,
}

struct Col {
    c: Column,
    path: String,
    line: usize,
    defs: Vec<Said>,
}

pub(crate) struct Tab {
    /// Its columns are kept in `columns`, with the file of each; `t.columns` is the same list.
    pub(crate) t: Table,
    columns: Vec<Col>,
    pub(crate) files: Vec<(String, usize)>,
    defs: Vec<Said>,
}

struct Tables {
    all: BTreeMap<String, Tab>,
    stopped: bool,
}

fn line_at(text: &str, pos: usize) -> usize {
    text.as_bytes()[..pos.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1
}

/// The SQL inside a string of a program: from its CREATE to the quote that ends the string.
fn sql_inside(slice: &str) -> Option<String> {
    static FROM: OnceLock<Regex> = OnceLock::new();
    static TAIL: OnceLock<Regex> = OnceLock::new();
    let from = FROM.get_or_init(|| Regex::new(r"(?i)\bcreate\s").expect("a fixed pattern")).find(slice)?.start();
    let tail = TAIL.get_or_init(|| Regex::new(r##"["'`]+[#\s]*$"##).expect("a fixed pattern"));
    Some(tail.replace(&slice[from..], "").to_string())
}

fn take(all: &mut BTreeMap<String, Tab>, one: &TableAt, path: &str) {
    let t = one.t.clone();
    let at = (path.to_string(), one.line);
    let columns: Vec<Col> = t
        .columns
        .iter()
        .zip(&one.columns)
        .map(|(c, line)| Col { c: c.clone(), path: path.to_string(), line: *line, defs: Vec::new() })
        .collect();
    let Some(have) = all.get_mut(&t.name.to_lowercase()) else {
        all.insert(t.name.to_lowercase(), Tab { t, columns, files: vec![at], defs: Vec::new() });
        return;
    };
    if t.here && !have.t.here {
        have.t.here = true;
        have.t.name = t.name.clone();
        have.t.kind = t.kind.clone();
        have.files.insert(0, at);
    } else {
        have.files.push(at);
    }
    for c in columns {
        if !have.columns.iter().any(|x| same(&x.c.name, &c.c.name)) {
            have.t.columns.push(c.c.clone());
            have.columns.push(c);
        }
    }
    for f in t.foreign {
        if !f.columns.iter().all(|c| foreign_of(&have.t, c).is_some()) {
            have.t.foreign.push(f);
        }
    }
    if !t.query.is_empty() {
        if !have.t.query.is_empty() {
            have.t.query.push('\n');
        }
        have.t.query.push_str(&t.query);
    }
    for s in t.sources {
        if !have.t.sources.iter().any(|x| same(&x.name, &s.name)) {
            have.t.sources.push(s);
        }
    }
    for m in t.metrics {
        if !have.t.metrics.iter().any(|x| same(&x.name, &m.name)) {
            have.t.metrics.push(m);
        }
    }
    if have.t.key.is_empty() {
        have.t.key = t.key;
    }
    if have.t.meaning.is_none() {
        have.t.meaning = t.meaning;
    }
}

fn text_of(store: &Store, snap: &GraphSnapshot, path: &str) -> Result<Option<String>> {
    let Some(meta) = snap.files.get(path) else { return Ok(None) };
    let Some(bytes) = get_bytes(&store.files, &meta.hash)? else { return Ok(None) };
    Ok(String::from_utf8(bytes).ok().map(|t| mask_text_str(&t).0))
}

/// The light snapshot holds no readings: then the whole one, with the same files and no more.
fn with_readings<'a>(store: &Store, snap: &'a GraphSnapshot) -> Result<Cow<'a, GraphSnapshot>> {
    if !snap.readings.is_empty() || snap.files.is_empty() {
        return Ok(Cow::Borrowed(snap));
    }
    let mut full = ensure_graph(store, &snap.line)?;
    full.keep_paths(&|p| snap.files.contains_key(p));
    Ok(Cow::Owned(full))
}

/// Does this file say anything about a table?
fn says(reading: &Reading) -> bool {
    reading.refs.iter().any(|r| matches!(r.kind.as_str(), "table" | "key-to" | "key-name" | "defines"))
}

/// The files that say something about a table, by their path; true: there were more.
fn table_files(snap: &GraphSnapshot) -> (Vec<&String>, bool) {
    let mut all: Vec<&String> = snap.readings.iter().filter(|(_, r)| says(r)).map(|(p, _)| p).take(FILES_MAX + 1).collect();
    let stopped = all.len() > FILES_MAX;
    all.truncate(FILES_MAX);
    (all, stopped)
}

/// The tables as the files are at the head of the line.
fn read_tables(store: &Store, snap: &GraphSnapshot) -> Result<Tables> {
    let (paths, stopped) = table_files(snap);
    let mut files = Vec::new();
    for path in paths {
        if let Some(reading) = snap.readings.get(path) {
            files.push((path.as_str(), Rc::new(file_says(path, reading, &|| text_of(store, snap, path))?)));
        }
    }
    Ok(Tables { all: merged(&files), stopped })
}

/// A table as one file has it, with the line it stands on and the line of each column.
struct TableAt {
    t: Table,
    line: usize,
    columns: Vec<usize>,
}

/// All that one file says about tables.
struct FileSays {
    tables: Vec<TableAt>,
    defs: Vec<(String, Option<String>, Said)>,
}

fn file_says(path: &str, reading: &Reading, text_of: &dyn Fn() -> Result<Option<String>>) -> Result<FileSays> {
    let mut out = FileSays { tables: Vec::new(), defs: Vec::new() };
    if reading.language.as_deref() == Some("sql") {
        let Some(text) = text_of()? else { return Ok(out) };
        let got = parse_schema(&text);
        let line_of = |pos: usize| line_at(&text, pos);
        for t in got.tables {
            out.tables.push(TableAt { line: line_of(t.pos), columns: t.columns.iter().map(|c| line_of(c.pos)).collect(), t });
        }
        for d in got.defs {
            let said = Said { text: d.text, path: path.to_string(), line: line_of(d.pos) };
            out.defs.push((d.table, Some(d.column), said));
        }
        return Ok(out);
    }
    for r in reading.refs.iter().filter(|r| r.kind == "defines") {
        if let Some((_, text)) = mark_in(&r.text).and_then(|(_, rest)| named_def(&rest)) {
            out.defs.push((r.name.clone(), r.as_name.clone(), Said { text, path: path.to_string(), line: r.line }));
        }
    }
    let mut text: Option<Option<String>> = None;
    for p in reading.pieces.iter().filter(|p| p.kind == "table") {
        if text.is_none() {
            text = Some(text_of()?);
        }
        let found = text
            .as_ref()
            .and_then(|t| t.as_deref())
            .and_then(|t| t.get(p.start..p.end))
            .and_then(sql_inside)
            .and_then(|sql| parse_schema(&sql).tables.into_iter().find(|t| same(&t.name, &p.name)));
        let t = found.unwrap_or_else(|| Table {
            name: p.name.clone(),
            kind: "table".to_string(),
            here: true,
            ..Table::default()
        });
        out.tables.push(TableAt { line: p.line, columns: vec![p.line; t.columns.len()], t });
    }
    Ok(out)
}

/// The tables of these files together: a table may be made in one file and changed in another.
fn merged(files: &[(&str, Rc<FileSays>)]) -> BTreeMap<String, Tab> {
    let mut all: BTreeMap<String, Tab> = BTreeMap::new();
    for (path, says) in files {
        for t in &says.tables {
            take(&mut all, t, path);
        }
    }
    for (table, column, said) in files.iter().flat_map(|(_, says)| says.defs.iter().cloned()) {
        let whole = column.as_ref().map(|c| format!("{table}.{c}").to_lowercase()).filter(|k| all.contains_key(k));
        if let Some(key) = whole {
            if let Some(t) = all.get_mut(&key) {
                t.defs.push(said);
            }
            continue;
        }
        let Some(t) = all.get_mut(&table.to_lowercase()) else { continue };
        match column {
            None => t.defs.push(said),
            Some(name) => {
                if let Some(c) = t.columns.iter_mut().find(|c| same(&c.c.name, &name)) {
                    c.defs.push(said);
                }
            }
        }
    }
    all
}

struct To {
    table: String,
    column: Option<String>,
    how: &'static str,
    score: i32,
}

fn points_to(all: &BTreeMap<String, Tab>, t: &Tab, name: &str) -> Option<To> {
    if let Some((table, column)) = foreign_of(&t.t, name) {
        let other = all.get(&table.to_lowercase());
        return Some(To {
            table: other.map_or(table, |o| o.t.name.clone()),
            column: column.or_else(|| other.filter(|o| o.t.key.len() == 1).map(|o| o.t.key[0].clone())),
            how: "declared",
            score: 95,
        });
    }
    let own = t.t.name.to_lowercase();
    let other = key_name_tables(name).into_iter().filter(|n| *n != own).find_map(|n| all.get(&n))?;
    let find = |want: &str| other.columns.iter().find(|c| same(&c.c.name, want)).map(|c| c.c.name.clone());
    Some(To { table: other.t.name.clone(), column: find("id").or_else(|| find(name)), how: "by its name", score: 60 })
}

fn meaning(own: &Option<String>, defs: &[Said]) -> Option<String> {
    own.clone().or_else(|| defs.first().map(|d| d.text.clone()))
}

/// JavaScript compares texts by their UTF-16 units; so does the mark.
pub(crate) fn js_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// What a person vouches for, as one text, and its hash. The query of a view is part of it: a
/// view that says "the last 90 days" in words and counts 60 is not what was checked.
pub(crate) fn mark_of(t: &Tab) -> String {
    let said = |own: &Option<String>, defs: &[Said]| meaning(own, defs).unwrap_or_default();
    let mut lines = vec![format!("{} {}", t.t.kind, t.t.name), format!("= {}", said(&t.t.meaning, &t.defs))];
    let mut columns: Vec<&Col> = t.columns.iter().collect();
    columns.sort_by(|a, b| js_order(&a.c.name, &b.c.name));
    for c in columns {
        let personal = if c.c.personal { " PERSONAL" } else { "" };
        lines.push(format!("{}{personal} = {}", column_sig(&t.t, &c.c), said(&c.c.meaning, &c.defs)));
    }
    let mut metrics: Vec<_> = t.t.metrics.iter().collect();
    metrics.sort_by(|a, b| js_order(&a.name, &b.name));
    lines.extend(metrics.iter().map(|m| format!("metric {} = {}", m.name, m.formula)));
    let mut reads: Vec<&str> = t.t.sources.iter().map(|s| s.name.as_str()).collect();
    reads.sort_by(|a, b| js_order(a, b));
    lines.extend(reads.iter().map(|r| format!("reads {r}")));
    if !t.t.query.is_empty() {
        lines.push(format!("made by {}", t.t.query));
    }
    hex::encode(sha256_bytes(lines.join("\n").as_bytes()))
}

pub(crate) struct Vouch {
    id: String,
    path: String,
    mark: String,
    who: String,
    at: i64,
}

pub(crate) fn vouches(store: &Store) -> Result<BTreeMap<String, Vouch>> {
    let mut out = BTreeMap::new();
    for e in read_ledger(store, SCHEMA_LOG)? {
        let table = e.payload.get("table").and_then(|v| v.as_str()).map(str::to_lowercase);
        let (Some(table), Some(Value::Bool(yes)), Some(Value::Bytes(mark))) = (table, e.payload.get("yes"), e.payload.get("mark")) else {
            continue;
        };
        if e.kind != SCHEMA_CERTIFY {
            continue;
        }
        if *yes {
            let path = e.payload.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            out.insert(table, Vouch { id: e.id.clone(), path, mark: hex::encode(mark), who: e.who.clone(), at: e.at });
        } else {
            out.remove(&table);
        }
    }
    Ok(out)
}

fn vouched(all: &BTreeMap<String, Vouch>, register: &Register, t: &Tab) -> Json {
    match all.get(&t.t.name.to_lowercase()) {
        None => json!({ "state": "no", "by": null, "at": null }),
        Some(v) => json!({
            "state": if v.mark == mark_of(t) { "yes" } else { "out of date" },
            "by": register.person_of(&v.who),
            "at": v.at,
        }),
    }
}

/// Does a person vouch for this table now?
pub fn is_vouched(store: &Store, table: &str) -> Result<bool> {
    Ok(vouches(store)?.contains_key(&table.to_lowercase()))
}

pub fn schema_list(store: &Store, register: &Register, snap: &GraphSnapshot, limit: Option<usize>) -> Result<Json> {
    let got = read_tables(store, snap)?;
    let who = vouches(store)?;
    let limit = limit.filter(|n| *n >= 1).unwrap_or(LIST_DEFAULT).min(LIST_MAX);
    let mut tables: Vec<&Tab> = got.all.values().collect();
    tables.sort_by(|a, b| js_order(&a.t.name.to_lowercase(), &b.t.name.to_lowercase()));
    let rows: Vec<Json> = tables
        .iter()
        .take(limit)
        .map(|t| {
            json!({
                "name": t.t.name,
                "kind": t.t.kind,
                "path": t.files[0].0,
                "line": t.files[0].1,
                "columns": t.columns.len(),
                "meaning": meaning(&t.t.meaning, &t.defs),
                "personal": t.columns.iter().any(|c| c.c.personal),
                "certified": vouched(&who, register, t)["state"],
            })
        })
        .collect();
    Ok(json!({ "line": snap.line, "tables": rows, "leftOut": tables.len() - rows.len(), "stopped": got.stopped }))
}

pub fn schema_show(store: &Store, register: &Register, snap: &GraphSnapshot, table: &str) -> Result<Json> {
    if table.is_empty() || table.len() > 400 {
        return fail(ErrorCode::Usage, "name the table, such as orders");
    }
    let got = read_tables(store, snap)?;
    let all = &got.all;
    let Some(t) = all.get(&table.to_lowercase()) else {
        let short: String = table.chars().take(120).collect();
        return fail(ErrorCode::Unknown, format!("there is no table \"{short}\" on the line \"{}\" that you may read", snap.line));
    };
    let told = |defs: &[Said]| -> Vec<Json> {
        defs.iter().map(|d| json!({ "text": d.text, "path": d.path, "line": d.line })).collect()
    };
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let mut plain = 0usize;
    let mut columns: Vec<Json> = Vec::new();
    for c in &t.columns {
        let to = points_to(all, t, &c.c.name);
        let key = t.t.key.iter().any(|k| same(k, &c.c.name));
        match &to {
            Some(x) if !same(&x.table, &t.t.name) => {
                targets.insert(x.table.to_lowercase());
            }
            None if !key => plain += 1,
            _ => {}
        }
        columns.push(json!({
            "name": c.c.name,
            "type": c.c.sql_type,
            "key": key,
            "required": c.c.required,
            "unique": c.c.unique,
            "personal": c.c.personal,
            "meaning": meaning(&c.c.meaning, &c.defs),
            "definitions": told(&c.defs),
            "to": to.map(|x| json!({ "table": x.table, "column": x.column, "how": x.how, "score": x.score })),
            "path": c.path,
            "line": c.line,
        }));
    }
    let mut from: Vec<(String, Json)> = Vec::new();
    for other in all.values() {
        for c in &other.columns {
            if let Some(to) = points_to(all, other, &c.c.name).filter(|x| same(&x.table, &t.t.name)) {
                from.push((
                    format!("{}.{}", other.t.name, c.c.name).to_lowercase(),
                    json!({ "table": other.t.name, "column": c.c.name, "to": to.column, "how": to.how, "score": to.score }),
                ));
            }
        }
    }
    from.sort_by(|a, b| js_order(&a.0, &b.0));
    let ids: BTreeSet<&str> = snap
        .nodes
        .values()
        .filter(|n| n.kind == "table" && same(&n.name, &t.t.name))
        .map(|n| n.id.as_str())
        .collect();
    let users: BTreeSet<&str> = snap
        .links
        .iter()
        .filter(|l| l.kind == "queries" && ids.contains(l.to.as_str()))
        .map(|l| l.from.as_str())
        .collect();
    let mut used: Vec<_> = users.iter().filter_map(|id| snap.node(id)).collect();
    used.sort_by(|a, b| js_order(&a.place(), &b.place()));
    Ok(json!({
        "line": snap.line,
        "name": t.t.name,
        "kind": t.t.kind,
        "files": t.files.iter().map(|(p, l)| json!({ "path": p, "line": l })).collect::<Vec<_>>(),
        "meaning": meaning(&t.t.meaning, &t.defs),
        "definitions": told(&t.defs),
        "columns": columns,
        "metrics": t.t.metrics.iter().map(|m| json!({ "name": m.name, "formula": m.formula })).collect::<Vec<_>>(),
        "reads": t.t.sources.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
        "from": from.into_iter().map(|x| x.1).collect::<Vec<_>>(),
        "bridge": targets.len() >= 2 && plain <= 2,
        "usedBy": used.iter().take(USED_MAX).map(|n| json!({ "place": n.place(), "kind": n.kind, "line": n.line })).collect::<Vec<_>>(),
        "leftOut": used.len().saturating_sub(USED_MAX),
        "certified": vouched(&vouches(store)?, register, t),
        "mark": mark_of(t),
        "stopped": got.stopped,
    }))
}

/// The day (UTC) of a time in milliseconds, as 2026-12-31.
pub fn day(ms: i64) -> String {
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

// ── the meanings in the context of a piece ─────────────────────────────────

/// Does a person vouch for it now: "yes", "no" or "out of date", who (the person word) and when.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub checked: &'static str,
    pub by: Option<String>,
    pub at: Option<i64>,
}

pub(crate) fn check_of(all: &BTreeMap<String, Vouch>, register: &Register, t: &Tab) -> Check {
    match all.get(&t.t.name.to_lowercase()) {
        None => Check { checked: "no", by: None, at: None },
        Some(v) => Check {
            checked: if v.mark == mark_of(t) { "yes" } else { "out of date" },
            by: register.person_of(&v.who).map(str::to_string),
            at: Some(v.at),
        },
    }
}

impl Check {
    pub(crate) fn text(&self) -> String {
        if self.checked == "no" {
            return "NOT CHECKED: no person has checked it yet.".to_string();
        }
        let who = format!("{} on {}", self.by.as_deref().unwrap_or("a person"), day(self.at.unwrap_or(0)));
        if self.checked == "yes" {
            format!("CHECKED by {who}.")
        } else {
            format!("OUT OF DATE: checked by {who}, and changed since. Ask a person before you rely on it.")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextMeaning {
    pub table: String,
    pub kind: String,
    pub path: String,
    pub line: usize,
    pub meaning: Option<String>,
    #[serde(flatten)]
    pub check: Check,
}

#[derive(Default)]
pub struct ContextMeanings {
    pub text: String,
    pub meanings: Vec<ContextMeaning>,
    pub left_out: usize,
}

const HEAD: &str = "== what the data means ==\n";
const MEANING_TABLES: usize = 20;
/// Names of tables without a meaning in one context.
const SILENT_MAX: usize = 8;

/// The tables among the ranked pieces, the nearest first. A column stands for its table.
pub fn tables_among<'a>(ranked: impl Iterator<Item = &'a Node>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in ranked {
        let name = match n.kind.as_str() {
            "table" => n.name.as_str(),
            "column" => n.qual.rsplit_once('.').map_or("", |x| x.0),
            _ => "",
        };
        if !name.is_empty() && !out.iter().any(|x| same(x, name)) {
            out.push(name.to_string());
        }
        if out.len() >= MEANING_TABLES {
            break;
        }
    }
    out
}

/// What these tables mean, each with whether a person checked it, in at most `room` bytes. An
/// AI that gets only the columns guesses the rest.
pub fn context_meanings(store: &Store, snap: &GraphSnapshot, tables: &[String], room: usize) -> Result<ContextMeanings> {
    let mut out = ContextMeanings::default();
    let snap = &*with_readings(store, snap)?;
    let got = read_tables(store, snap)?;
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let checks = vouches(store)?;
    let mut body = String::new();
    let mut silent: Vec<&str> = Vec::new();
    let fits = |body: &mut String, text: String| -> bool {
        let ok = HEAD.len() + body.len() + text.len() <= room;
        if ok {
            body.push_str(&text);
        }
        ok
    };
    for t in tables.iter().filter_map(|n| got.all.get(&n.to_lowercase())) {
        let check = check_of(&checks, &register, t);
        let said = meaning(&t.t.meaning, &t.defs);
        let columns: Vec<(&Col, Option<String>)> =
            t.columns.iter().map(|c| (c, meaning(&c.c.meaning, &c.defs))).filter(|(c, m)| m.is_some() || c.c.personal).collect();
        if said.is_none() && t.t.metrics.is_empty() && columns.is_empty() && check.checked == "no" {
            silent.push(&t.t.name);
            continue;
        }
        let (path, line) = &t.files[0];
        // The meaning and its check are one block: no meaning is shown without its check.
        let block = format!(
            "{} ({}, {path}:{line}): {}\n    {}\n",
            t.t.name,
            t.t.kind,
            said.as_deref().unwrap_or("no meaning is written for it"),
            check.text()
        );
        if !fits(&mut body, block) {
            out.left_out += 1;
            continue;
        }
        for m in &t.t.metrics {
            fits(&mut body, format!("    metric {} = {}\n", m.name, m.formula));
        }
        for (c, m) in columns {
            let words: Vec<String> = m.into_iter().chain(c.c.personal.then(|| "personal data".to_string())).collect();
            fits(&mut body, format!("    column {}: {}\n", c.c.name, words.join("; ")));
        }
        out.meanings.push(ContextMeaning { table: t.t.name.clone(), kind: t.t.kind.clone(), path: path.clone(), line: *line, meaning: said, check });
    }
    if !silent.is_empty() {
        let more = silent.len().saturating_sub(SILENT_MAX);
        let rest = if more > 0 { format!(" and {more} more") } else { String::new() };
        silent.truncate(SILENT_MAX);
        fits(&mut body, format!("No meaning is written for: {}{rest}. Do not guess it: ask a person.\n", silent.join(", ")));
    }
    if !body.is_empty() {
        out.text = format!("{HEAD}{body}");
    }
    Ok(out)
}

// ── what a change did to the meanings ───────────────────────────────────────

const USERS_MAX: usize = 20;
pub(crate) const ENTRIES_MAX: usize = 400;

pub(crate) type Files = BTreeMap<String, FlatFile>;
type PathAndHash = (String, String);
type Around = (BTreeMap<String, Tab>, BTreeMap<String, Tab>);

/// The files as they were at some change. What a file says is worked out once for each content,
/// so that a walk over many changes costs little more than a look at the head.
pub(crate) struct Past<'a> {
    store: &'a Store,
    snap: &'a GraphSnapshot,
    seen: RefCell<HashMap<PathAndHash, Option<Rc<FileSays>>>>,
}

impl<'a> Past<'a> {
    pub(crate) fn new(store: &'a Store, snap: &'a GraphSnapshot) -> Self {
        Past { store, snap, seen: RefCell::default() }
    }

    fn text(&self, hash: &str) -> Result<Option<String>> {
        Ok(get_bytes(&self.store.files, hash)?.and_then(|b| String::from_utf8(b).ok()))
    }

    /// What the reader finds in one content; None when it is not text or not here.
    pub(crate) fn reading(&self, path: &str, hash: &str) -> Result<Option<Cow<'a, Reading>>> {
        // The graph has the reading of the content the file has now.
        let kept = self.snap.files.get(path).filter(|f| f.hash == hash).and_then(|_| self.snap.readings.get(path));
        Ok(match kept {
            Some(r) => Some(Cow::Borrowed(r)),
            None => self.text(hash)?.map(|t| Cow::Owned(read_text(path, &t))),
        })
    }

    /// What one content says about tables; None when it says nothing.
    fn says(&self, path: &str, hash: &str) -> Result<Option<Rc<FileSays>>> {
        let key = (path.to_string(), hash.to_string());
        if let Some(known) = self.seen.borrow().get(&key) {
            return Ok(known.clone());
        }
        let said = match self.reading(path, hash)?.filter(|r| says(r)) {
            Some(r) => Some(Rc::new(file_says(path, &r, &|| Ok(self.text(hash)?.map(|t| mask_text_str(&t).0)))?)),
            None => None,
        };
        self.seen.borrow_mut().insert(key, said.clone());
        Ok(said)
    }

    fn tables(&self, files: &Files, paths: &BTreeSet<&str>) -> Result<BTreeMap<String, Tab>> {
        let mut all = Vec::new();
        for path in paths {
            if let Some(f) = files.get(*path) {
                all.extend(self.says(path, &f.hash)?.map(|s| (*path, s)));
            }
        }
        Ok(merged(&all))
    }

    /// The tables of the files the line names now, and of the paths in `extra`, as they were in
    /// these files.
    pub(crate) fn tables_at(&self, files: &Files, extra: &[&str]) -> Result<BTreeMap<String, Tab>> {
        let named = table_files(self.snap).0;
        self.tables(files, &named.into_iter().map(String::as_str).chain(extra.iter().copied()).collect())
    }

    /// The tables just before a change and just after it, or None when the change touched no
    /// file that says anything about a table. The files the change did not touch are the ones
    /// the line names now, each as it was at that change.
    fn around(&self, ch: &ChangeRecord, before: &Files, after: &Files, may: &dyn Fn(&str) -> bool) -> Result<Option<Around>> {
        let mut paths = around_files(self, ch, before, after, may)?;
        if paths.is_empty() {
            return Ok(None);
        }
        paths.extend(table_files(self.snap).0.into_iter().map(String::as_str));
        Ok(Some((self.tables(before, &paths)?, self.tables(after, &paths)?)))
    }
}

/// The files a change touched that say something about a table, before it or after it.
pub(crate) fn around_files<'c>(past: &Past<'_>, ch: &'c ChangeRecord, before: &Files, after: &Files, may: &dyn Fn(&str) -> bool) -> Result<BTreeSet<&'c str>> {
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    for e in ch.entries.iter().take(ENTRIES_MAX).filter(|e| may(&e.path)) {
        for f in [before.get(&e.path), after.get(&e.path)].into_iter().flatten() {
            if past.says(&e.path, &f.hash)?.is_some() {
                paths.insert(&e.path);
            }
        }
    }
    Ok(paths)
}

/// The files before a change (none before the first one).
pub(crate) fn files_before(store: &Store, ch: &ChangeRecord) -> Result<Files> {
    ch.parents.first().map_or_else(|| Ok(Files::new()), |p| store.files_at(Some(p)))
}

type Words = (Option<String>, Vec<(String, String)>, Vec<(String, String)>);

/// The words written beside a table. The same for no table and for no words.
fn words_of(t: Option<&Tab>) -> Words {
    let Some(t) = t else { return Words::default() };
    (
        meaning(&t.t.meaning, &t.defs),
        t.columns.iter().filter_map(|c| Some((c.c.name.to_lowercase(), meaning(&c.c.meaning, &c.defs)?))).collect(),
        t.t.metrics.iter().map(|m| (m.name.to_lowercase(), m.formula.clone())).collect(),
    )
}

/// One table whose meaning a change touched.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedMeaning {
    pub table: String,
    pub kind: String,
    pub path: String,
    pub line: usize,
    /// What it meant before the change and after it (None: no words, or the table is gone).
    pub before: Option<String>,
    pub after: Option<String>,
    pub gone: bool,
    /// False: the words stayed, and what the table holds or counts changed.
    pub reworded: bool,
    /// A person had checked it as it was, and this change ended that.
    pub made: bool,
    /// The check as it stands now ("yes": somebody checked it again since).
    #[serde(flatten)]
    pub check: Check,
    pub used_by: Vec<String>,
    pub left_out: usize,
}

/// What a change did to the meanings: the checked ones first. A table that nobody checked is
/// told only when its words changed. `may` says which paths the asker may read.
pub fn meanings_of_change(store: &Store, snap: &GraphSnapshot, change: &str, may: &dyn Fn(&str) -> bool) -> Result<Vec<ChangedMeaning>> {
    let Some(ch) = store.change(change)? else { return Ok(Vec::new()) };
    let snap = &*with_readings(store, snap)?;
    let around = Past::new(store, snap).around(&ch, &files_before(store, &ch)?, &store.files_at(Some(&ch.id))?, may)?;
    let Some((before, after)) = around else { return Ok(Vec::new()) };
    let head = read_tables(store, snap)?.all;
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let checks = vouches(store)?;
    let mut out = Vec::new();
    for (key, b) in &before {
        let a = after.get(key);
        let mark = mark_of(b);
        if a.is_some_and(|a| mark_of(a) == mark) {
            continue;
        }
        let row = checks.get(key);
        let reworded = words_of(a) != words_of(Some(b));
        if row.is_none() && !reworded {
            continue;
        }
        let mut users: Vec<String> = Vec::new();
        let mut left_out = 0;
        for node in table_nodes(snap, key) {
            let got = affected_by(snap, &node.id, None, Some(USERS_MAX), None, &[], false)?;
            left_out += got.left_out;
            for r in got.rows {
                if !users.contains(&r.node.place) {
                    users.push(r.node.place);
                }
            }
        }
        let mut check = check_of(&checks, &register, head.get(key).unwrap_or(b));
        if row.is_some() && !head.contains_key(key) {
            check.checked = "out of date";
        }
        let shown = a.unwrap_or(b);
        out.push(ChangedMeaning {
            table: shown.t.name.clone(),
            kind: shown.t.kind.clone(),
            path: shown.files[0].0.clone(),
            line: shown.files[0].1,
            before: meaning(&b.t.meaning, &b.defs),
            after: a.and_then(|a| meaning(&a.t.meaning, &a.defs)),
            gone: a.is_none(),
            reworded,
            made: row.is_some_and(|r| r.mark == mark),
            check,
            used_by: users,
            left_out,
        });
    }
    out.sort_by(|x, y| y.made.cmp(&x.made).then_with(|| js_order(&x.table.to_lowercase(), &y.table.to_lowercase())));
    Ok(out)
}

fn table_nodes<'a>(snap: &'a GraphSnapshot, key: &str) -> Vec<&'a Node> {
    snap.nodes.values().filter(|n| n.kind == "table" && n.name.to_lowercase() == key).collect()
}

// ── whom to tell that a check is out of date ────────────────────────────────

pub(crate) const NOTICE_LINE: &str = "main";
pub(crate) const NOTICE_CHANGES: usize = 30;
pub(crate) const NOTICE_MS: i64 = 30 * 86_400_000;

/// A check that a change made out of date, for the person who made the check. It holds ids
/// only: no name of a table, no path, no content.
#[derive(Debug, Clone, Serialize)]
pub struct EndedCheck {
    pub kind: &'static str,
    pub what: &'static str,
    /// "<node id>@<change id>"; the id of the check itself (r_…) when the table is gone.
    pub name: String,
    pub date: i64,
    pub ask: Vec<String>,
}

/// The checks of `person` that a change of the last 30 days made out of date, oldest first.
/// It goes by itself when somebody checks the table again. Nothing for the maker of the change
/// and nothing about a file the person may not read (`may`).
pub fn ended_checks(store: &Store, person: &str, now: i64, may: &dyn Fn(&str) -> bool) -> Result<Vec<EndedCheck>> {
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let mut open = vouches(store)?;
    open.retain(|_, v| register.person_of(&v.who) == Some(person));
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let snap = ensure_graph(store, NOTICE_LINE)?;
    let past = Past::new(store, &snap);
    let mut files = store.files_at(snap.head.as_deref())?;
    let head = past.tables(&files, &table_files(&snap).0.into_iter().map(String::as_str).collect())?;
    open.retain(|name, v| head.get(name).is_none_or(|t| mark_of(t) != v.mark));
    let mut out = Vec::new();
    let mut cur = snap.head.clone();
    for _ in 0..NOTICE_CHANGES {
        let Some(ch) = cur.as_deref().filter(|_| !open.is_empty()).map(|id| store.change(id)).transpose()?.flatten() else { break };
        if now >= ch.time + NOTICE_MS {
            break;
        }
        let older = files_before(store, &ch)?;
        if let Some((before, after)) = past.around(&ch, &older, &files, &|_| true)? {
            let ended: Vec<String> = open
                .iter()
                .filter(|(name, v)| before.get(*name).is_some_and(|b| mark_of(b) == v.mark) && after.get(*name).is_none_or(|a| mark_of(a) != v.mark))
                .map(|(name, _)| name.clone())
                .collect();
            for name in ended {
                let Some(v) = open.remove(&name) else { continue };
                let author = register.person_of(&ch.author);
                let node = table_nodes(&snap, &name).into_iter().next();
                if author == Some(person) || !may(node.map_or(v.path.as_str(), |n| n.path.as_str())) {
                    continue;
                }
                out.push(EndedCheck {
                    kind: "to-know",
                    what: "checked-meaning-changed",
                    name: format!("{}@{}", node.map_or(v.id.as_str(), |n| n.id.as_str()), ch.id),
                    date: ch.time,
                    ask: author.map(str::to_string).into_iter().collect(),
                });
            }
        }
        files = older;
        cur = ch.parents.first().cloned();
    }
    out.sort_by(|a, b| a.date.cmp(&b.date).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}
