//! What a database file (.sql) says: its tables and views, their columns and keys, how the
//! tables hang together, and the business words written beside them.
//!
//! This file follows `src/graph/schema-parse.mjs` of the JavaScript version step by step; the
//! rules (comments with `@business-def`, `@metric`, `@pii`, and what is not done) are written
//! there. Both must give the same answer for the same text: change them together.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const TABLES_MAX: usize = 5000;
pub const COLUMNS_MAX: usize = 2000;
pub const MEANING_MAX: usize = 500;

#[derive(Debug, Clone, Default)]
pub struct Column {
    pub name: String,
    pub sql_type: String,
    pub pos: usize,
    pub end: usize,
    pub required: bool,
    pub unique: bool,
    pub meaning: Option<String>,
    pub personal: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Foreign {
    pub columns: Vec<String>,
    pub table: String,
    pub to: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Source {
    pub name: String,
    pub pos: usize,
}

#[derive(Debug, Clone)]
pub struct Metric {
    pub name: String,
    pub formula: String,
}

#[derive(Debug, Clone, Default)]
pub struct Table {
    pub name: String,
    pub kind: String,
    pub pos: usize,
    pub end: usize,
    pub columns: Vec<Column>,
    pub key: Vec<String>,
    pub foreign: Vec<Foreign>,
    pub sources: Vec<Source>,
    /// The text a view is made by, without comments and spacing, or "".
    pub query: String,
    pub meaning: Option<String>,
    pub metrics: Vec<Metric>,
    /// False when the file only adds to the table (`ALTER TABLE ... ADD`).
    pub here: bool,
    pub(crate) alone: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Def {
    pub table: String,
    pub column: String,
    pub text: String,
    pub pos: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Schema {
    pub tables: Vec<Table>,
    pub others: Vec<(usize, usize)>,
    pub defs: Vec<Def>,
    pub stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum T {
    Word,
    Quoted,
    Str,
    Num,
    Sign,
}

#[derive(Debug, Clone)]
struct Tok {
    t: T,
    v: String,
    pos: usize,
    end: usize,
}

struct Note<'a> {
    pos: usize,
    text: &'a str,
}

/// White space as a JavaScript pattern counts it.
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
}
fn word_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c as u32 >= 0x80
}
fn word_part(c: char) -> bool {
    word_start(c) || c.is_ascii_digit() || c == '$'
}
fn at(text: &str, i: usize) -> Option<char> {
    text.get(i..).and_then(|s| s.chars().next())
}
/// The index of `what` at or behind `from`, or `n`.
fn seek(text: &str, what: &str, from: usize) -> Option<usize> {
    text.get(from..).and_then(|s| s.find(what)).map(|k| k + from)
}

fn scan(text: &str) -> (Vec<Tok>, Vec<Note<'_>>) {
    let b = text.as_bytes();
    let n = b.len();
    let mut toks = Vec::new();
    let mut notes = Vec::new();
    let mut i = 0usize;
    while i < n {
        let c = at(text, i).unwrap_or(' ');
        let next = b.get(i + 1).copied();
        if is_space(c) {
            i += c.len_utf8();
        } else if c == '-' && next == Some(b'-') {
            let e = seek(text, "\n", i).unwrap_or(n);
            notes.push(Note { pos: i, text: &text[i + 2..e] });
            i = e;
        } else if c == '/' && next == Some(b'*') {
            let e = seek(text, "*/", i + 2);
            notes.push(Note { pos: i, text: &text[i + 2..e.unwrap_or(n)] });
            i = e.map_or(n, |e| e + 2);
        } else if c == '\'' {
            let e = string_end(text, i, n);
            let inner = &text[i + 1..(i + 1).max(e - 1)];
            toks.push(Tok { t: T::Str, v: inner.replace("''", "'"), pos: i, end: e });
            i = e;
        } else if c == '"' || c == '`' || (c == '[' && at(text, i + 1).is_some_and(word_start)) {
            let close = if c == '[' { "]" } else if c == '"' { "\"" } else { "`" };
            let e = seek(text, close, i + 1).unwrap_or(n);
            let end = n.min(e + 1);
            toks.push(Tok { t: T::Quoted, v: text[i + 1..e].to_string(), pos: i, end });
            i = end;
        } else if let Some(tag) = if c == '$' { dollar_tag(text, i) } else { None } {
            let end = seek(text, tag, i + tag.len()).map_or(n, |e| e + tag.len());
            toks.push(Tok { t: T::Str, v: String::new(), pos: i, end });
            i = end;
        } else if word_start(c) {
            let mut e = i + c.len_utf8();
            while let Some(d) = at(text, e).filter(|d| word_part(*d)) {
                e += d.len_utf8();
            }
            toks.push(Tok { t: T::Word, v: text[i..e].to_string(), pos: i, end: e });
            i = e;
        } else if c.is_ascii_digit() {
            let mut e = i + 1;
            while e < n && (b[e].is_ascii_digit() || b[e] == b'.') {
                e += 1;
            }
            toks.push(Tok { t: T::Num, v: text[i..e].to_string(), pos: i, end: e });
            i = e;
        } else {
            let e = i + c.len_utf8();
            toks.push(Tok { t: T::Sign, v: c.to_string(), pos: i, end: e });
            i = e;
        }
    }
    (toks, notes)
}

fn string_end(text: &str, i: usize, n: usize) -> usize {
    let b = text.as_bytes();
    let mut k = i + 1;
    while k < n {
        if b[k] != b'\'' {
            k += 1;
            continue;
        }
        if b.get(k + 1) == Some(&b'\'') {
            k += 2;
            continue;
        }
        let mut slashes = 0usize;
        while k > i + 1 + slashes && b[k - 1 - slashes] == b'\\' {
            slashes += 1;
        }
        let after = at(text, k + 1).unwrap_or(';');
        if slashes % 2 == 1 && !is_space(after) && !matches!(after, ',' | ')' | ';') {
            k += 1;
            continue;
        }
        return k + 1;
    }
    n
}

fn dollar_tag(text: &str, i: usize) -> Option<&str> {
    let b = text.as_bytes();
    let mut e = i + 1;
    while e < b.len() && e - i < 64 && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
        e += 1;
    }
    if b.get(e) != Some(&b'$') || b[i + 1].is_ascii_digit() {
        return None;
    }
    Some(&text[i..e + 1])
}

// ── small helpers on tokens ─────────────────────────────────────────────────

struct Toks(Vec<Tok>);

impl Toks {
    fn low(&self, k: usize) -> String {
        self.0.get(k).filter(|t| t.t == T::Word).map(|t| t.v.to_lowercase()).unwrap_or_default()
    }
    fn is(&self, k: usize, word: &str) -> bool {
        self.0.get(k).is_some_and(|t| t.t == T::Word && t.v.to_lowercase() == word)
    }
    fn any(&self, k: usize, words: &[&str]) -> bool {
        words.contains(&self.low(k).as_str())
    }
    fn sign(&self, k: usize, v: &str) -> bool {
        self.0.get(k).is_some_and(|t| t.t == T::Sign && t.v == v)
    }
    fn name(&self, k: usize) -> bool {
        self.0.get(k).is_some_and(|t| matches!(t.t, T::Word | T::Quoted) && !t.v.is_empty())
    }
    fn text(&self, k: usize) -> Option<&str> {
        self.0.get(k).filter(|t| t.t == T::Str).map(|t| t.v.as_str())
    }
    /// "public.users" at k: the name and the index behind it.
    fn name_at(&self, k: usize, end: usize) -> Option<(String, usize)> {
        if k >= end || !self.name(k) {
            return None;
        }
        let mut name = self.0[k].v.clone();
        let mut next = k + 1;
        while next + 1 < end && self.sign(next, ".") && self.name(next + 1) {
            name.push('.');
            name.push_str(&self.0[next + 1].v);
            next += 2;
        }
        Some((name, next))
    }
    fn closing(&self, k: usize, end: usize) -> usize {
        let mut depth = 0i32;
        for j in k..end {
            if self.sign(j, "(") {
                depth += 1;
            } else if self.sign(j, ")") {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
        }
        end
    }
    fn parts(&self, a: usize, b: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut from = a;
        let mut depth = 0i32;
        for j in a..b {
            if self.sign(j, "(") {
                depth += 1;
            } else if self.sign(j, ")") {
                depth -= 1;
            } else if depth == 0 && self.sign(j, ",") {
                if j > from {
                    out.push((from, j));
                }
                from = j + 1;
            }
        }
        if b > from {
            out.push((from, b));
        }
        out
    }
    fn name_list(&self, k: usize, end: usize) -> (Vec<String>, usize) {
        if !self.sign(k, "(") {
            return (Vec::new(), k);
        }
        let close = self.closing(k, end);
        let names = self
            .parts(k + 1, close)
            .into_iter()
            .filter(|(a, _)| self.name(*a))
            .map(|(a, _)| self.0[a].v.clone())
            .collect();
        (names, end.min(close + 1))
    }
    fn joined(&self, a: usize, b: usize) -> String {
        let mut out = String::new();
        for k in a..b {
            let t = &self.0[k];
            let before = if k > a { self.0.get(k - 1) } else { None };
            if t.t != T::Sign && before.is_some_and(|p| p.t != T::Sign || p.v == ")") {
                out.push(' ');
            }
            if t.t == T::Str {
                out.push_str(&format!("'{}'", t.v));
            } else {
                out.push_str(&t.v);
            }
        }
        out
    }
    /// The index of the first "(" at or behind k, or `end`.
    fn open_from(&self, mut k: usize, end: usize) -> usize {
        while k < end && !self.sign(k, "(") {
            k += 1;
        }
        k
    }
}

const AFTER_TYPE: &[&str] = &[
    "not", "null", "default", "primary", "unique", "references", "check", "constraint", "collate",
    "generated", "auto_increment", "autoincrement", "identity", "comment", "on", "key", "as",
    "encode", "storage", "invisible", "visible", "options", "masking", "tag", "with", "first",
    "after",
];
const NOT_A_COLUMN: &[&str] = &[
    "constraint", "primary", "foreign", "unique", "check", "exclude", "index", "key", "fulltext",
    "spatial", "like", "period",
];
const BEFORE_TABLE: &[&str] = &[
    "or", "replace", "global", "local", "temp", "temporary", "unlogged", "external", "transient",
    "foreign", "virtual", "materialized", "recursive", "secure", "force", "algorithm", "definer",
    "sql", "security", "invoker", "undefined", "merge", "temptable", "hybrid", "dynamic", "iceberg",
];
const DATA_WORDS: &[&str] = &[
    "select", "insert", "replace", "update", "delete", "with", "truncate", "merge",
];

pub fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn meaning_of(text: &str) -> Option<String> {
    let s = text.split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        None
    } else {
        Some(s.chars().take(MEANING_MAX).collect())
    }
}

fn read_part(k: &Toks, a: usize, b: usize, table: &mut Table) {
    let mut i = a;
    if k.is(i, "constraint") {
        i += if k.name(i + 1) && !k.any(i + 1, NOT_A_COLUMN) { 2 } else { 1 };
    }
    let w = k.low(i);
    if w == "primary" && k.is(i + 1, "key") {
        let (names, _) = k.name_list(k.open_from(i + 2, b), b);
        if !names.is_empty() && table.key.is_empty() {
            table.key = names;
        }
        return;
    }
    if w == "foreign" && k.is(i + 1, "key") {
        let (names, next) = k.name_list(k.open_from(i + 2, b), b);
        if !names.is_empty() && k.is(next, "references") {
            if let Some((to, after)) = k.name_at(next + 1, b) {
                let (list, _) = k.name_list(after, b);
                table.foreign.push(Foreign { columns: names, table: to, to: list });
            }
        }
        return;
    }
    if w == "unique" {
        let (names, _) = k.name_list(k.open_from(i + 1, b), b);
        if names.len() == 1 {
            table.alone.push(names[0].clone());
        }
        return;
    }
    if NOT_A_COLUMN.contains(&w.as_str()) {
        let plain = matches!(w.as_str(), "key" | "index" | "period")
            && k.0.get(i + 1).is_some_and(|t| t.t == T::Word)
            && !k.sign(i + 2, "(")
            && i == a;
        if !plain {
            return;
        }
    }
    if i >= b || !k.name(i) || table.columns.len() >= COLUMNS_MAX {
        return;
    }
    let mut column = Column {
        name: k.0[i].v.clone(),
        pos: k.0[i].pos,
        end: k.0[b - 1].end,
        ..Column::default()
    };
    let mut j = i + 1;
    while j < b && !k.any(j, AFTER_TYPE) {
        if k.sign(j, "(") {
            j = k.closing(j, b);
        }
        j += 1;
    }
    j = j.min(b);
    column.sql_type = k.joined(i + 1, j).to_uppercase();
    while j < b {
        if k.sign(j, "(") {
            j = k.closing(j, b) + 1;
            continue;
        }
        let word = k.low(j);
        if word == "not" && k.is(j + 1, "null") {
            column.required = true;
            j += 1;
        } else if word == "primary" && k.is(j + 1, "key") {
            if table.key.is_empty() {
                table.key = vec![column.name.clone()];
            }
            j += 1;
        } else if word == "unique" {
            column.unique = true;
        } else if word == "comment" && k.text(j + 1).is_some() {
            column.meaning = k.text(j + 1).and_then(meaning_of);
            j += 1;
        } else if word == "references" {
            if let Some((to, after)) = k.name_at(j + 1, b) {
                let (list, next) = k.name_list(after, b);
                table.foreign.push(Foreign { columns: vec![column.name.clone()], table: to, to: list });
                j = next - 1;
            }
        }
        j += 1;
    }
    if !table.columns.iter().any(|c| same(&c.name, &column.name)) {
        table.columns.push(column);
    }
}

struct Work {
    out: Schema,
    by_name: HashMap<String, usize>,
    /// COMMENT ON …: is it a column, its name, its text
    said: Vec<(bool, String, String)>,
}

impl Work {
    fn find(&self, name: &str) -> Option<usize> {
        self.by_name.get(&name.to_lowercase()).copied()
    }
    fn add(&mut self, table: Table) -> Option<usize> {
        let key = table.name.to_lowercase();
        if let Some(i) = self.by_name.get(&key) {
            return Some(*i);
        }
        if self.out.tables.len() >= TABLES_MAX {
            self.out.stopped = true;
            return None;
        }
        self.out.tables.push(table);
        self.by_name.insert(key, self.out.tables.len() - 1);
        Some(self.out.tables.len() - 1)
    }
    /// The table and the column that "orders.status" names.
    fn column_named(&self, name: &str) -> Option<(usize, usize)> {
        let (t, c) = name.rsplit_once('.').filter(|(t, _)| !t.is_empty())?;
        let ti = self.find(t)?;
        let ci = self.out.tables[ti].columns.iter().position(|x| same(&x.name, c))?;
        Some((ti, ci))
    }
}

pub fn parse_schema(text: &str) -> Schema {
    let (toks, notes) = scan(text);
    let k = Toks(toks);
    let mut w = Work { out: Schema::default(), by_name: HashMap::new(), said: Vec::new() };
    let n = k.0.len();
    let mut a = 0usize;
    while a < n {
        let mut b = a;
        while b < n && !k.sign(b, ";") {
            b += 1;
        }
        if b > a {
            statement(&k, a, b, &mut w);
        }
        a = b + 1;
    }
    for (is_column, name, meaning) in std::mem::take(&mut w.said) {
        if is_column {
            if let Some((t, c)) = w.column_named(&name) {
                let c = &mut w.out.tables[t].columns[c];
                c.meaning.get_or_insert(meaning);
            }
        } else if let Some(t) = w.find(&name) {
            w.out.tables[t].meaning.get_or_insert(meaning);
        }
    }
    read_words(text, &k, &notes, &mut w);
    for t in &mut w.out.tables {
        for c in &mut t.columns {
            if t.key.iter().any(|x| same(x, &c.name)) {
                c.required = true;
            }
            if (t.key.len() == 1 && same(&t.key[0], &c.name)) || t.alone.iter().any(|x| same(x, &c.name)) {
                c.unique = true;
            }
        }
    }
    w.out
}

fn statement(k: &Toks, a: usize, b: usize, s: &mut Work) {
    let first = k.low(a);
    let pos = k.0[a].pos;
    let end = k.0[b - 1].end;
    if DATA_WORDS.contains(&first.as_str()) || k.sign(a, "(") {
        s.out.others.push((pos, end));
        return;
    }
    if first == "comment" && k.is(a + 1, "on") {
        let what = k.low(a + 2);
        let Some((name, next)) = k.name_at(a + 3, b) else { return };
        if !k.is(next, "is") {
            return;
        }
        if let Some(meaning) = k.text(next + 1).and_then(meaning_of) {
            if matches!(what.as_str(), "table" | "view" | "column") {
                s.said.push((what == "column", name, meaning));
            }
        }
        return;
    }
    if first == "alter" && k.is(a + 1, "table") {
        alter_table(k, a, b, s);
        return;
    }
    if first != "create" {
        return;
    }
    let mut i = a + 1;
    while i < b
        && (k.any(i, BEFORE_TABLE)
            || k.sign(i, "=")
            || k.sign(i, "@")
            || (k.0[i].t != T::Word && i > a + 1 && k.0[i].t != T::Sign)
            || (k.sign(i - 1, "@") && k.name(i)))
    {
        i += 1;
    }
    let what = k.low(i);
    if what != "table" && what != "view" {
        return;
    }
    i += 1;
    while i < b && k.any(i, &["if", "not", "exists"]) {
        i += 1;
    }
    let Some((name, next)) = k.name_at(i, b) else { return };
    let fresh = Table { name, kind: what.clone(), pos, end, here: true, ..Table::default() };
    let Some(ti) = s.add(fresh) else { return };
    let table = &mut s.out.tables[ti];
    if !table.here {
        table.here = true;
        table.pos = pos;
        table.end = end;
        table.kind = what.clone();
    } else if table.pos != pos {
        return;
    }
    i = next;
    if what == "table" && k.sign(i, "(") {
        let close = k.closing(i, b);
        for (x, y) in k.parts(i + 1, close) {
            read_part(k, x, y, table);
        }
        i = close + 1;
    }
    while i < b {
        if k.is(i, "as") {
            if i + 1 < b {
                table.sources.extend(names_read(k, i + 1, b));
                table.query = k.joined(i + 1, b);
            }
            break;
        }
        if k.is(i, "comment") {
            let v = if k.sign(i + 1, "=") { i + 2 } else { i + 1 };
            if v < b {
                if let Some(t) = k.text(v) {
                    table.meaning = meaning_of(t);
                }
            }
        }
        i += 1;
    }
}

fn alter_table(k: &Toks, a: usize, b: usize, s: &mut Work) {
    let mut i = a + 2;
    while i < b && k.any(i, &["if", "exists", "only"]) {
        i += 1;
    }
    let Some((name, next)) = k.name_at(i, b) else { return };
    let mut table = s.find(&name);
    for (x, y) in k.parts(next, b) {
        if !k.is(x, "add") {
            continue;
        }
        let mut j = x + 1;
        if k.is(j, "column") {
            j += 1;
        }
        while j < y && k.any(j, &["if", "not", "exists"]) {
            j += 1;
        }
        if j >= y {
            continue;
        }
        if table.is_none() {
            table = s.add(Table {
                name: name.clone(),
                kind: "table".to_string(),
                pos: k.0[a].pos,
                end: k.0[b - 1].end,
                ..Table::default()
            });
        }
        let Some(ti) = table else { return };
        let t = &mut s.out.tables[ti];
        if k.sign(j, "(") {
            let close = k.closing(j, y);
            for (p, q) in k.parts(j + 1, close) {
                read_part(k, p, q, t);
            }
        } else {
            read_part(k, j, y, t);
        }
    }
}

fn names_read(k: &Toks, a: usize, b: usize) -> Vec<Source> {
    let mut own: HashSet<String> = HashSet::new();
    for i in a..b.saturating_sub(2) {
        if k.name(i) && k.is(i + 1, "as") && k.sign(i + 2, "(") {
            own.insert(k.0[i].v.to_lowercase());
        }
    }
    let mut out: Vec<Source> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut take = |i: usize| -> usize {
        let Some((name, next)) = k.name_at(i, b) else { return i };
        if k.sign(next, "(") {
            return next;
        }
        let key = name.to_lowercase();
        if !own.contains(&key) && !k.any(i, &["lateral", "select"]) && seen.insert(key) {
            out.push(Source { name, pos: k.0[i].pos });
        }
        next
    };
    for i in a..b {
        if k.is(i, "join") {
            take(i + 1);
        }
        if !k.is(i, "from") || (i > a && k.is(i - 1, "distinct")) {
            continue;
        }
        let mut j = if k.is(i + 1, "only") { i + 2 } else { i + 1 };
        while j < b && k.name(j) {
            j = take(j);
            if k.is(j, "as") {
                j += 2;
            } else if k.name(j) && k.sign(j + 1, ",") {
                j += 1;
            }
            if !k.sign(j, ",") {
                break;
            }
            j += 1;
        }
    }
    out
}

// ── the business words in the comments ──────────────────────────────────────

/// One line of a text that may hold a mark: its word and the rest of the line.
pub fn mark_in(line: &str) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"@(business-def|metric|pii)(?:$|([^A-Za-z0-9_-].*)$)").expect("a fixed pattern")
    });
    let line = line.trim_end_matches(['\r', '\n']);
    let m = re.captures(line)?;
    let blank = |c: char| c == ' ' || c == '\t';
    let rest = m.get(2).map_or("", |x| x.as_str()).trim_start_matches(blank);
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    Some((m[1].to_string(), rest.trim_matches(is_space).to_string()))
}

/// "orders.status: Where it is now" -> ("orders.status", "Where it is now")
pub fn named_def(rest: &str) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^([A-Za-z_][A-Za-z0-9_$]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)*)[ \t]*:[ \t]+(.+)$").expect("a fixed pattern")
    });
    re.captures(rest).map(|m| (m[1].to_string(), m[2].trim_matches(is_space).to_string()))
}

fn metric_of(rest: &str) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t]*(.+)$").expect("a fixed pattern")
    });
    re.captures(rest).map(|m| (m[1].to_string(), m[2].to_string()))
}

fn read_words(text: &str, k: &Toks, notes: &[Note<'_>], w: &mut Work) {
    // Every column in the order of the file: (its position, its table, its place there).
    let mut columns: Vec<(usize, usize, usize)> = Vec::new();
    let mut starts: HashMap<usize, usize> = HashMap::new();
    for (ti, t) in w.out.tables.iter().enumerate() {
        starts.insert(t.pos, ti);
        columns.extend(t.columns.iter().enumerate().map(|(ci, c)| (c.pos, ti, ci)));
    }
    columns.sort_by_key(|c| c.0);
    let mut at_col = 0usize;
    let mut at_tok = 0usize;
    for note in notes {
        while at_col < columns.len() && columns[at_col].0 < note.pos {
            at_col += 1;
        }
        while at_tok < k.0.len() && k.0[at_tok].pos < note.pos {
            at_tok += 1;
        }
        if !note.text.contains('@') {
            continue;
        }
        let spot = spot_of(text, k, note, at_tok, at_col, &columns, &starts, &w.out.tables);
        for line in note.text.split('\n') {
            let Some((mark, rest)) = mark_in(line) else { continue };
            if mark == "pii" {
                let named = if rest.is_empty() { None } else { w.column_named(&rest) };
                if let Some((t, c)) = named.or(spot.and_then(|(t, c)| c.map(|c| (t, c)))) {
                    w.out.tables[t].columns[c].personal = true;
                }
            } else if mark == "metric" {
                if let (Some((name, formula)), Some((t, _))) = (metric_of(&rest), spot) {
                    let t = &mut w.out.tables[t];
                    if !t.metrics.iter().any(|x| same(&x.name, &name)) {
                        t.metrics.push(Metric { name, formula: meaning_of(&formula).unwrap_or_default() });
                    }
                }
            } else if !rest.is_empty() {
                let named = named_def(&rest);
                if let Some((name, said)) = &named {
                    if let Some(t) = w.find(name) {
                        w.out.tables[t].meaning = meaning_of(said);
                        continue;
                    }
                    if let Some((t, c)) = w.column_named(name) {
                        w.out.tables[t].columns[c].meaning = meaning_of(said);
                        continue;
                    }
                    if let Some((t, c)) = name.rsplit_once('.') {
                        w.out.defs.push(Def {
                            table: t.to_string(),
                            column: c.to_string(),
                            text: meaning_of(said).unwrap_or_default(),
                            pos: note.pos,
                        });
                        continue;
                    }
                }
                match spot {
                    Some((t, Some(c))) => w.out.tables[t].columns[c].meaning = meaning_of(&rest),
                    Some((t, None)) => w.out.tables[t].meaning = meaning_of(&rest),
                    None => {}
                }
            }
        }
    }
}

/// What a comment stands beside: a table, and the column of it when it is one.
#[allow(clippy::too_many_arguments)]
fn spot_of(
    text: &str,
    k: &Toks,
    note: &Note<'_>,
    at_tok: usize,
    at_col: usize,
    columns: &[(usize, usize, usize)],
    starts: &HashMap<usize, usize>,
    tables: &[Table],
) -> Option<(usize, Option<usize>)> {
    let before = at_col.checked_sub(1).map(|i| columns[i]);
    if let Some((pos, t, c)) = before {
        if !text[pos..note.pos].contains('\n') {
            return Some((t, Some(c)));
        }
    }
    let inside = |t: usize| tables[t].pos < note.pos && note.pos < tables[t].end;
    if let Some((_, t, c)) = columns.get(at_col).copied().filter(|x| inside(x.1)) {
        return Some((t, Some(c)));
    }
    if let Some((_, t, _)) = before.filter(|x| inside(x.1)) {
        return Some((t, None));
    }
    k.0.get(at_tok).and_then(|t| starts.get(&t.pos)).map(|t| (*t, None))
}

// ── what the readers and the commands ask of a table ────────────────────────

/// The declared key of one column: the table and the column it names.
pub fn foreign_of(table: &Table, name: &str) -> Option<(String, Option<String>)> {
    table.foreign.iter().find_map(|f| {
        let i = f.columns.iter().position(|c| same(c, name))?;
        Some((f.table.clone(), f.to.get(i).cloned()))
    })
}

pub fn column_sig(table: &Table, c: &Column) -> String {
    let key = table.key.iter().any(|k| same(k, &c.name));
    let mut out = vec![format!("{} {}", c.name, c.sql_type).trim().to_string()];
    if key {
        out.push("PRIMARY KEY".to_string());
    } else if c.required {
        out.push("NOT NULL".to_string());
    }
    if !key && c.unique {
        out.push("UNIQUE".to_string());
    }
    if let Some((t, col)) = foreign_of(table, &c.name) {
        out.push(format!("REFERENCES {t}{}", col.map(|x| format!("({x})")).unwrap_or_default()));
    }
    out.join(" ")
}

pub fn table_sig(t: &Table) -> String {
    let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
    if names.is_empty() {
        format!("{} {}", t.kind, t.name)
    } else {
        format!("{} {} ({})", t.kind, t.name, names.join(", "))
    }
}

/// customer_id, customerId, CUSTOMER_ID -> customer, customers, customeres.
pub fn key_name_tables(name: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    static HUMP: OnceLock<Regex> = OnceLock::new();
    static ENDS_Y: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(.*[A-Za-z0-9])(?:_id|_ID|_Id|Id|ID)$").expect("a fixed pattern"));
    let hump = HUMP.get_or_init(|| Regex::new(r"([a-z0-9])([A-Z])").expect("a fixed pattern"));
    let ends_y = ENDS_Y.get_or_init(|| Regex::new(r"[^aeiou]y$").expect("a fixed pattern"));
    let Some(m) = re.captures(name) else { return Vec::new() };
    let base = hump.replace_all(&m[1], "${1}_${2}").to_lowercase();
    if base.len() < 2 {
        return Vec::new();
    }
    let mut out = vec![base.clone(), format!("{base}s"), format!("{base}es")];
    if ends_y.is_match(&base) {
        out.push(format!("{}ies", &base[..base.len() - 1]));
    }
    out
}
