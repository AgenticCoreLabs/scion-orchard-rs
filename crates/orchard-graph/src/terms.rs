//! The business words of the company ("active customer") and what they mean here. The rules are
//! those of `src/truth/terms.mjs` and `src/graph/terms.mjs` of the JavaScript version.
//!
//! A PAGE FOR EACH WORD. A business word has one page: a Markdown file under the folder `terms/`
//! at the top of the store. It is a file like every other, so its history, the votes on a change
//! and the rights on a folder are the ones the store has already. At its top stand the keys,
//! between two "---" lines: `term` (the word), `owner` (the person who says what it means, and the
//! only one who may check it), `tables` (the tables and views that hold it) and `code` (the pieces
//! that work it out, as PATH::NAME or PATH). The meaning is the text below the keys, up to the
//! next heading; a title over it is skipped. A file with no key `term` is no page of a word.
//!
//! WHAT A CHECK COVERS. The word, its meaning, its owner, each table it names (all that the check
//! of a table covers, so also the query of a view) and each piece of code it names (its whole
//! lines, from its decorators to its end). When one of them changes, the check is out of date by itself. White space in code does not count.
//!
//! WHO SEES WHAT. Whether a check holds is worked out from every file; what is shown is only what
//! the asker may read (`may`).
//!
//! The record of a check, in the log "schema": `term-certify { term, path, mark, yes, why }`.

use crate::build::ensure_graph;
use crate::schema::{
    around_files, check_of, files_before, js_order, mark_of, vouches, Check, EndedCheck, Files, Past, Tab,
    ENTRIES_MAX, NOTICE_CHANGES, NOTICE_LINE, NOTICE_MS, SCHEMA_LOG,
};
use crate::types::{sha256_bytes, GraphSnapshot};
use orchard_core::change::ChangeRecord;
use orchard_core::content::get_bytes;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::ledger::read_ledger;
use orchard_core::registry::{load_checked_register, Register};
use orchard_core::store::Store;
use serde::Serialize;
use serde_json::{json, Value as Json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

pub const TERM_CERTIFY: &str = "term-certify";
const TERMS_DIR: &str = "terms/";
/// Characters of a word.
const TERM_MAX: usize = 200;
/// Tables, and pieces of code, of one page.
const LINKS_MAX: usize = 50;
const PAGES_MAX: usize = 2000;

type May<'a> = &'a dyn Fn(&str) -> bool;

// ── the page of a word ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TermPage {
    pub path: String,
    pub term: String,
    pub owner: Option<String>,
    pub tables: Vec<String>,
    pub code: Vec<String>,
    pub meaning: Option<String>,
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{c}' | '\u{b}')
}

fn one_line(text: &str) -> String {
    text.split(is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The word as it is looked up: small letters, single spaces.
pub fn term_key(name: &str) -> String {
    one_line(name).to_lowercase()
}

/// A word can be named in a list, so it holds no comma and no bracket.
fn good_term(name: &str) -> bool {
    let n = name.encode_utf16().count();
    n > 0 && n <= TERM_MAX && !name.chars().any(|c| matches!(c, ',' | '[' | ']' | '\u{7f}') || c < ' ')
}

enum Top {
    One(String),
    List(Vec<String>),
}

fn plain(text: &str) -> String {
    let t = text.trim();
    let quoted = |q: char| t.len() >= 2 && t.starts_with(q) && t.ends_with(q);
    if quoted('"') || quoted('\'') { t[1..t.len() - 1].to_string() } else { t.to_string() }
}

/// The keys between the two "---" lines, and the number of the line after them. None when there
/// is no such block, or a line of it is neither a key nor an item of a list.
fn read_top(lines: &[&str]) -> Option<(BTreeMap<String, Top>, usize)> {
    if lines.first()?.trim() != "---" {
        return None;
    }
    let end = lines.iter().take(1001).enumerate().skip(1).find(|(_, l)| l.trim() == "---")?.0;
    let mut keys: BTreeMap<String, Top> = BTreeMap::new();
    let mut list: Option<String> = None;
    for raw in &lines[1..end] {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(item) = raw.trim_start().strip_prefix('-').filter(|r| r.starts_with(char::is_whitespace)) {
            match list.as_ref().and_then(|k| keys.get_mut(k)) {
                Some(Top::List(all)) => all.push(plain(item)),
                _ => return None,
            }
            continue;
        }
        let (key, value) = raw.split_once(':')?;
        let good = key.len() <= 40 && key.starts_with(|c: char| c.is_ascii_alphabetic()) && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !good {
            return None;
        }
        let value = value.trim();
        list = None;
        let said = if value.is_empty() {
            list = Some(key.to_string());
            Top::List(Vec::new())
        } else if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            Top::List(inner.split(',').map(plain).filter(|x| !x.is_empty()).collect())
        } else {
            Top::One(plain(value))
        };
        keys.insert(key.to_string(), said);
    }
    Some((keys, end + 1))
}

fn names_in(v: Option<&Top>) -> Vec<String> {
    let raw: Vec<String> = match v {
        None => Vec::new(),
        Some(Top::List(l)) => l.clone(),
        Some(Top::One(t)) => t.split(',').map(str::to_string).collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for name in raw.iter().map(|r| one_line(r)) {
        if !name.is_empty() && !out.iter().any(|x| x.to_lowercase() == name.to_lowercase()) {
            out.push(name);
        }
    }
    out
}

fn is_heading(raw: &str) -> bool {
    let indent = raw.chars().take_while(|c| *c == ' ').count();
    let rest = &raw[indent..];
    let signs = rest.chars().take_while(|c| *c == '#').count();
    indent <= 3 && (1..=6).contains(&signs) && (rest.len() == signs || rest[signs..].starts_with([' ', '\t']))
}

pub fn read_term_page(path: &str, text: &str) -> Option<TermPage> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let (keys, body) = read_top(&lines)?;
    let one = |key: &str| match keys.get(key) {
        Some(Top::One(t)) => one_line(t),
        _ => String::new(),
    };
    if !keys.contains_key("term") {
        return None;
    }
    let mut said: Vec<&str> = Vec::new();
    let mut title = false;
    for raw in &lines[body..] {
        if is_heading(raw) {
            if title || !said.is_empty() {
                break;
            }
            title = true;
        } else if !one_line(raw).is_empty() {
            said.push(raw);
        }
    }
    Some(TermPage {
        path: path.to_string(),
        term: one("term"),
        owner: Some(one("owner")).filter(|o| !o.is_empty()),
        tables: names_in(keys.get("tables")),
        code: names_in(keys.get("code")),
        meaning: Some(one_line(&said.join(" "))).filter(|m| !m.is_empty()),
    })
}

// ── the words at one state of the store ─────────────────────────────────────

#[derive(Clone)]
struct Link {
    kind: &'static str,
    name: String,
    mark: Option<String>,
    files: Vec<(String, usize)>,
}

struct Word {
    key: String,
    /// The first by path is the one the rest was read from; a second one is a problem.
    pages: Vec<Rc<TermPage>>,
    links: Vec<Link>,
    problems: Vec<String>,
    /// None while the page has a problem: then no check of it holds.
    mark: Option<String>,
}

type Words = BTreeMap<String, Word>;

fn sha(text: &str) -> String {
    hex::encode(sha256_bytes(text.as_bytes()))
}

/// The first line of a piece with the decorators (Python) or attributes (Rust) that stand over it.
/// They change what the code does, so a check covers them.
fn first_line(path: &str, lines: &[&str], line: usize) -> usize {
    let sign = if path.ends_with(".py") || path.ends_with(".pyi") { "@" } else if path.ends_with(".rs") { "#[" } else { return line };
    let indent = |l: &str| l.len() - l.trim_start().len();
    let own = lines.get(line - 1).map_or(0, |l| indent(l));
    let mut first = line;
    for at in (1..line).rev().take(60) {
        let l = lines[at - 1];
        let text = l.trim();
        if indent(l) == own && text.starts_with(sign) {
            first = at;
        } else if text.is_empty() || (indent(l) <= own && !text.starts_with([')', ']', '}'])) {
            break;
        }
    }
    first
}

/// The pages read so far, by the path and the content of their file. None: it is no page.
type PagesRead = HashMap<(String, String), Option<Rc<TermPage>>>;

/// Reads the words at any change of the line. What a content says is worked out once.
struct Reader<'a> {
    store: &'a Store,
    past: Past<'a>,
    pages: RefCell<PagesRead>,
}

impl<'a> Reader<'a> {
    fn new(store: &'a Store, full: &'a GraphSnapshot) -> Self {
        Reader { store, past: Past::new(store, full), pages: RefCell::default() }
    }

    fn text(&self, hash: &str) -> Result<Option<String>> {
        Ok(get_bytes(&self.store.files, hash)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    fn page(&self, path: &str, hash: &str) -> Result<Option<Rc<TermPage>>> {
        let key = (path.to_string(), hash.to_string());
        if let Some(known) = self.pages.borrow().get(&key) {
            return Ok(known.clone());
        }
        let page = self.text(hash)?.and_then(|t| read_term_page(path, &t)).map(Rc::new);
        self.pages.borrow_mut().insert(key, page.clone());
        Ok(page)
    }

    fn code_at(&self, files: &Files, name: &str) -> Result<Link> {
        let none = Link { kind: "code", name: name.to_string(), mark: None, files: Vec::new() };
        let (path, qual) = name.split_once("::").map_or((name, None), |(p, q)| (p, Some(q)));
        let Some(f) = files.get(path) else { return Ok(none) };
        let Some(text) = self.text(&f.hash)? else { return Ok(none) };
        let Some(qual) = qual else {
            return Ok(Link { mark: Some(sha(&one_line(&text))), files: vec![(path.to_string(), 1)], ..none });
        };
        let Some(reading) = self.past.reading(path, &f.hash)? else { return Ok(none) };
        let hashed = format!("#{qual}");
        let piece = reading.pieces.iter().find(|p| p.qual == qual).or_else(|| reading.pieces.iter().find(|p| p.qual == hashed));
        let Some(piece) = piece else { return Ok(none) };
        // Whole lines, so that the JavaScript version has the same fingerprint.
        let lines: Vec<&str> = text.split('\n').collect();
        let from = first_line(path, &lines, piece.line);
        let body = lines.get(from - 1..piece.end_line.min(lines.len())).unwrap_or_default().join("\n");
        Ok(Link { mark: Some(sha(&one_line(&body))), files: vec![(path.to_string(), piece.line)], ..none })
    }

    fn solve(&self, files: &Files, key: &str, pages: Vec<Rc<TermPage>>, tables: &BTreeMap<String, Tab>) -> Result<Word> {
        let page = pages[0].clone();
        let mut links = Vec::new();
        for name in page.tables.iter().take(LINKS_MAX) {
            let t = tables.get(&name.to_lowercase());
            links.push(Link { kind: "table", name: t.map_or(name.clone(), |t| t.t.name.clone()), mark: t.map(mark_of), files: t.map_or(Vec::new(), |t| t.files.clone()) });
        }
        for name in page.code.iter().take(LINKS_MAX) {
            links.push(self.code_at(files, name)?);
        }
        let mut problems = Vec::new();
        if !good_term(&page.term) {
            problems.push(format!("the word has 1 to {TERM_MAX} characters, and no comma or bracket"));
        }
        if pages.len() > 1 {
            problems.push("more than one page is about this word; keep one".to_string());
        }
        if page.owner.is_none() {
            problems.push("the page names no owner; add the key \"owner\" with the person who says what the word means".to_string());
        }
        if page.meaning.is_none() {
            problems.push("the page says no meaning; write it below the keys".to_string());
        }
        if page.tables.len() > LINKS_MAX || page.code.len() > LINKS_MAX {
            problems.push(format!("the page names more than {LINKS_MAX} tables or pieces of code"));
        }
        let mark = if problems.is_empty() && links.iter().all(|l| l.mark.is_some()) {
            let mut lines: Vec<String> = links
                .iter()
                .map(|l| format!("{} {} {}", l.kind, if l.kind == "table" { l.name.to_lowercase() } else { l.name.clone() }, l.mark.as_deref().unwrap_or("")))
                .collect();
            lines.sort_by(|a, b| js_order(a, b));
            let mut all = vec![format!("term {}", term_key(&page.term)), format!("= {}", page.meaning.as_deref().unwrap_or("")), format!("owner {}", page.owner.as_deref().unwrap_or(""))];
            all.extend(lines);
            Some(sha(&all.join("\n")))
        } else {
            None
        };
        Ok(Word { key: key.to_string(), pages, links, problems, mark })
    }

    /// The words as these files say them. `extra`: paths that a change touched.
    fn at(&self, files: &Files, extra: &[&str]) -> Result<Words> {
        let mut pages: BTreeMap<String, Vec<Rc<TermPage>>> = BTreeMap::new();
        for (path, f) in files.range(TERMS_DIR.to_string()..).take_while(|(p, _)| p.starts_with(TERMS_DIR)).filter(|(p, _)| p.ends_with(".md")).take(PAGES_MAX) {
            if let Some(page) = self.page(path, &f.hash)? {
                pages.entry(term_key(&page.term)).or_default().push(page);
            }
        }
        let tables = if pages.values().any(|p| !p[0].tables.is_empty()) { self.past.tables_at(files, extra)? } else { BTreeMap::new() };
        pages.into_iter().map(|(key, pages)| Ok((key.clone(), self.solve(files, &key, pages, &tables)?))).collect()
    }

    /// The words before a change and after it, or None when it touched none of them: no page, no
    /// file that says anything about a table, no code that a page names.
    fn around(&self, ch: &ChangeRecord, before: &Files, after: &Files) -> Result<Option<(Words, Words)>> {
        if !has_pages(before) && !has_pages(after) {
            return Ok(None);
        }
        let touched: Vec<&str> = ch.entries.iter().take(ENTRIES_MAX).map(|e| e.path.as_str()).collect();
        let (b, a) = (self.at(before, &touched)?, self.at(after, &touched)?);
        let code: BTreeSet<&str> = b.values().chain(a.values()).flat_map(|w| &w.pages[0].code).map(|n| n.split_once("::").map_or(n.as_str(), |x| x.0)).collect();
        let near = touched.iter().any(|p| p.starts_with(TERMS_DIR) || code.contains(p)) || !around_files(&self.past, ch, before, after, &|_| true)?.is_empty();
        Ok(near.then_some((b, a)))
    }
}

fn has_pages(files: &Files) -> bool {
    files.range(TERMS_DIR.to_string()..).next().is_some_and(|(p, _)| p.starts_with(TERMS_DIR))
}

struct TermVouch {
    id: String,
    path: String,
    mark: String,
    who: String,
    at: i64,
}

fn term_vouches(store: &Store) -> Result<BTreeMap<String, TermVouch>> {
    let mut out = BTreeMap::new();
    for e in read_ledger(store, SCHEMA_LOG)?.into_iter().filter(|e| e.kind == TERM_CERTIFY) {
        let text = |k: &str| e.payload.get(k).and_then(|v| v.as_str());
        let (Some(term), Some(path), Some(Value::Bool(yes)), Some(Value::Bytes(mark))) = (text("term"), text("path"), e.payload.get("yes"), e.payload.get("mark")) else {
            continue;
        };
        if *yes {
            out.insert(term_key(term), TermVouch { id: e.id.clone(), path: path.to_string(), mark: hex::encode(mark), who: e.who.clone(), at: e.at });
        } else {
            out.remove(&term_key(term));
        }
    }
    Ok(out)
}

/// Does somebody vouch for this word now (also when the check is out of date)?
pub fn is_term_vouched(store: &Store, term: &str) -> Result<bool> {
    Ok(term_vouches(store)?.contains_key(&term_key(term)))
}

fn check_of_word(all: &BTreeMap<String, TermVouch>, register: &Register, key: &str, mark: Option<&str>) -> Check {
    match all.get(key) {
        None => Check { checked: "no", by: None, at: None },
        Some(v) => Check {
            checked: if mark == Some(v.mark.as_str()) { "yes" } else { "out of date" },
            by: register.person_of(&v.who).map(str::to_string),
            at: Some(v.at),
        },
    }
}

/// A link as an asker sees it: a table or code they may not read is "not there".
struct SeenLink {
    kind: &'static str,
    name: String,
    at: Option<(String, usize)>,
}

struct Seen<'a> {
    page: &'a TermPage,
    links: Vec<SeenLink>,
    problems: Vec<String>,
    whole: bool,
}

fn seen_by<'a>(word: &'a Word, may: May<'_>) -> Option<Seen<'a>> {
    let n = word.pages.iter().position(|p| may(&p.path))?;
    let page = &word.pages[n];
    let mut links = Vec::new();
    for l in word.links.iter().filter(|_| n == 0) {
        let there = l.mark.is_some() && l.files.iter().all(|f| may(&f.0));
        let named = if l.kind == "table" { &page.tables } else { &page.code };
        // Not there for the asker: the name as the page writes it, and nothing more.
        let written = named.iter().find(|x| x.to_lowercase() == l.name.to_lowercase()).unwrap_or(&l.name);
        links.push(SeenLink { kind: l.kind, name: if there { l.name.clone() } else { written.clone() }, at: if there { l.files.first().cloned() } else { None } });
    }
    let mut problems = word.problems.clone();
    problems.extend(links.iter().filter(|l| l.at.is_none()).map(|l| format!("the {} \"{}\" is not there, or not yours to read", l.kind, l.name)));
    let whole = n == 0 && problems.is_empty();
    Some(Seen { page, links, problems, whole })
}

/// Everything at the head of a line, read with full knowledge.
struct Known {
    full: GraphSnapshot,
    files: Files,
}

impl Known {
    fn open(store: &Store, line: &str) -> Result<Known> {
        let full = ensure_graph(store, line)?;
        let files = store.files_at(full.head.as_deref())?;
        Ok(Known { full, files })
    }
}

fn register_of(store: &Store) -> Result<Register> {
    load_checked_register(&store.records, &store.id, &store.genesis.owner)
}

// ── the asks ────────────────────────────────────────────────────────────────

pub fn term_list(store: &Store, line: &str, may: May<'_>) -> Result<Json> {
    let known = Known::open(store, line)?;
    let (checks, register) = (term_vouches(store)?, register_of(store)?);
    let mut terms = Vec::new();
    for word in Reader::new(store, &known.full).at(&known.files, &[])?.values() {
        let Some(seen) = seen_by(word, may) else { continue };
        let check = check_of_word(&checks, &register, &word.key, word.mark.as_deref());
        terms.push(json!({ "term": seen.page.term, "owner": seen.page.owner, "path": seen.page.path, "meaning": seen.page.meaning, "certified": check.checked, "problems": seen.problems }));
    }
    Ok(json!({ "line": known.full.line, "terms": terms }))
}

pub fn term_show(store: &Store, line: &str, term: &str, may: May<'_>) -> Result<Json> {
    if term.trim().is_empty() || term.encode_utf16().count() > 400 {
        return fail(ErrorCode::Usage, "name the business word, such as \"active customer\"");
    }
    let known = Known::open(store, line)?;
    let words = Reader::new(store, &known.full).at(&known.files, &[])?;
    let Some((word, seen)) = words.get(&term_key(term)).and_then(|w| Some((w, seen_by(w, may)?))) else {
        let short: String = term.chars().take(120).collect();
        return fail(ErrorCode::Unknown, format!("there is no business word \"{short}\" on the line \"{line}\" that you may read (orchard term list)"));
    };
    let check = check_of_word(&term_vouches(store)?, &register_of(store)?, &word.key, word.mark.as_deref());
    let links: Vec<Json> = seen
        .links
        .iter()
        .map(|l| json!({ "kind": l.kind, "name": l.name, "there": l.at.is_some(), "path": l.at.as_ref().map(|a| &a.0), "line": l.at.as_ref().map(|a| a.1) }))
        .collect();
    Ok(json!({
        "line": known.full.line,
        "term": seen.page.term,
        "owner": seen.page.owner,
        "path": seen.page.path,
        "meaning": seen.page.meaning,
        "links": links,
        "problems": seen.problems,
        "certified": { "state": check.checked, "by": check.by, "at": check.at },
        "mark": if seen.whole { word.mark.clone() } else { None },
    }))
}

// ── the words in the context of a piece ─────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct ContextTerm {
    pub term: String,
    pub owner: Option<String>,
    pub path: String,
    pub meaning: Option<String>,
    pub tables: Vec<String>,
    pub code: Vec<String>,
    #[serde(flatten)]
    pub check: Check,
}

#[derive(Default)]
pub struct ContextTerms {
    pub text: String,
    pub terms: Vec<ContextTerm>,
    pub left_out: usize,
}

const HEAD: &str = "== what the business words mean ==\n";

/// The words that name one of these tables or pieces, each with the check of its owner, in at
/// most `room` bytes.
pub fn context_terms(store: &Store, snap: &GraphSnapshot, tables: &[String], places: &[String], room: usize) -> Result<ContextTerms> {
    let mut out = ContextTerms::default();
    if !snap.files.keys().any(|p| p.starts_with(TERMS_DIR)) {
        return Ok(out);
    }
    let may = |p: &str| snap.files.contains_key(p);
    let known = Known::open(store, &snap.line)?;
    let (checks, register) = (term_vouches(store)?, register_of(store)?);
    let near: BTreeSet<String> = tables.iter().map(|t| format!("table {}", t.to_lowercase())).chain(places.iter().map(|p| format!("code {p}"))).collect();
    let mut body = String::new();
    for word in Reader::new(store, &known.full).at(&known.files, &[])?.values() {
        let Some(seen) = seen_by(word, &may) else { continue };
        let page = seen.page;
        let is_near = |l: &SeenLink| near.contains(&format!("{} {}", l.kind, if l.kind == "table" { l.name.to_lowercase() } else { l.name.clone() }));
        if !near.contains(&format!("code {}", page.path)) && !seen.links.iter().any(|l| l.at.is_some() && is_near(l)) {
            continue;
        }
        let names = |kind: &str| -> Vec<String> { seen.links.iter().filter(|l| l.at.is_some() && l.kind == kind).map(|l| l.name.clone()).collect() };
        let (held, code) = (names("table"), names("code"));
        let mut place = Vec::new();
        if !held.is_empty() {
            place.push(format!("held in: {}", held.join(", ")));
        }
        if !code.is_empty() {
            place.push(format!("worked out by: {}", code.join(", ")));
        }
        let check = check_of_word(&checks, &register, &word.key, word.mark.as_deref());
        // The meaning and its check are one block: no meaning is shown without its check.
        let block = format!(
            "{} ({}, owner: {}): {}\n    {}\n{}",
            page.term,
            page.path,
            page.owner.as_deref().unwrap_or("nobody"),
            page.meaning.as_deref().unwrap_or("no meaning is written for it"),
            check.text(),
            if place.is_empty() { String::new() } else { format!("    {}\n", place.join("; ")) }
        );
        if HEAD.len() + body.len() + block.len() > room {
            out.left_out += 1;
            continue;
        }
        body.push_str(&block);
        out.terms.push(ContextTerm { term: page.term.clone(), owner: page.owner.clone(), path: page.path.clone(), meaning: page.meaning.clone(), tables: held, code, check });
    }
    if !body.is_empty() {
        out.text = format!("{HEAD}{body}");
    }
    Ok(out)
}

// ── what a change did to the words ──────────────────────────────────────────

/// One business word that a change touched.
#[derive(Debug, Clone, Serialize)]
pub struct ChangedTerm {
    pub term: String,
    pub path: String,
    pub owner: Option<String>,
    /// The meaning on the page before the change and after it.
    pub before: Option<String>,
    pub after: Option<String>,
    pub gone: bool,
    /// Its owner had checked it as it was, and this change ended that.
    pub made: bool,
    /// What the change touched: "its meaning", "the table active_customers", …
    pub because: Vec<String>,
    /// The check as it stands now ("yes": its owner checked it again since).
    #[serde(flatten)]
    pub check: Check,
}

fn causes(b: &Word, a: &Word, may: May<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let (was, is) = (&b.pages[0], &a.pages[0]);
    if was.meaning != is.meaning {
        out.push("its meaning".to_string());
    }
    if was.owner != is.owner {
        out.push("its owner".to_string());
    }
    if a.pages.len() > 1 && b.pages.len() == 1 {
        out.push("a second page about it".to_string());
    }
    let marks = |w: &Word| -> BTreeMap<String, Link> { w.links.iter().map(|l| (format!("{} {}", l.kind, l.name.to_lowercase()), l.clone())).collect() };
    let (before, after) = (marks(b), marks(a));
    let mut hidden = false;
    for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let (x, y) = (before.get(key), after.get(key));
        if let (Some(x), Some(y)) = (x, y) {
            if x.mark == y.mark {
                continue;
            }
        }
        let Some(l) = y.or(x) else { continue };
        if [x, y].into_iter().flatten().all(|l| l.files.iter().all(|f| may(&f.0))) {
            out.push(format!("the {} {}", l.kind, l.name));
        } else {
            hidden = true;
        }
    }
    if hidden {
        out.push("something you may not read".to_string());
    }
    out
}

/// What a change did to the words: the checked ones first. A word that nobody checked is told
/// only when its meaning changed.
pub fn terms_of_change(store: &Store, line: &str, change: &str, may: May<'_>) -> Result<Vec<ChangedTerm>> {
    let mut out = Vec::new();
    let Some(ch) = store.change(change)? else { return Ok(out) };
    let (older, newer) = (files_before(store, &ch)?, store.files_at(Some(&ch.id))?);
    if !has_pages(&older) {
        return Ok(out);
    }
    let known = Known::open(store, line)?;
    let reader = Reader::new(store, &known.full);
    let Some((before, after)) = reader.around(&ch, &older, &newer)? else { return Ok(out) };
    let head = reader.at(&known.files, &[])?;
    let (checks, register) = (term_vouches(store)?, register_of(store)?);
    for (key, b) in &before {
        let a = after.get(key);
        if a.is_some_and(|a| a.mark.is_some() && a.mark == b.mark) {
            continue;
        }
        let (was, page) = (&b.pages[0], &a.unwrap_or(b).pages[0]);
        if !may(&was.path) || !may(&page.path) {
            continue;
        }
        let row = checks.get(key);
        if row.is_none() && a.is_some() && page.meaning == was.meaning {
            continue;
        }
        let because = a.map_or_else(|| vec!["its page is gone".to_string()], |a| causes(b, a, may));
        if because.is_empty() {
            continue;
        }
        out.push(ChangedTerm {
            term: page.term.clone(),
            path: page.path.clone(),
            owner: page.owner.clone(),
            before: was.meaning.clone(),
            after: a.and(page.meaning.clone()),
            gone: a.is_none(),
            made: row.is_some_and(|r| Some(&r.mark) == b.mark.as_ref()),
            because,
            check: check_of_word(&checks, &register, key, head.get(key).and_then(|w| w.mark.as_deref())),
        });
    }
    out.sort_by(|x, y| y.made.cmp(&x.made).then_with(|| js_order(&term_key(&x.term), &term_key(&y.term))));
    Ok(out)
}

/// The words that `person` checked and that a change of the last 30 days made out of date: the
/// same notice as for a table (`schema::ended_checks`), with the node of the page.
pub fn ended_term_checks(store: &Store, person: &str, now: i64, may: May<'_>) -> Result<Vec<EndedCheck>> {
    let register = register_of(store)?;
    let mut open = term_vouches(store)?;
    open.retain(|_, v| register.person_of(&v.who) == Some(person));
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let known = Known::open(store, NOTICE_LINE)?;
    let reader = Reader::new(store, &known.full);
    let head = reader.at(&known.files, &[])?;
    open.retain(|key, v| head.get(key).is_none_or(|w| w.mark.as_ref() != Some(&v.mark)));
    let mut out = Vec::new();
    let mut files = known.files.clone();
    let mut cur = known.full.head.clone();
    for _ in 0..NOTICE_CHANGES {
        let Some(ch) = cur.as_deref().filter(|_| !open.is_empty()).map(|id| store.change(id)).transpose()?.flatten() else { break };
        if now >= ch.time + NOTICE_MS {
            break;
        }
        let older = files_before(store, &ch)?;
        if let Some((before, after)) = reader.around(&ch, &older, &files)? {
            let holds = |w: Option<&Word>, mark: &str| w.is_some_and(|w| w.mark.as_deref() == Some(mark));
            let ended: Vec<String> = open.iter().filter(|(k, v)| holds(before.get(*k), &v.mark) && !holds(after.get(*k), &v.mark)).map(|(k, _)| k.clone()).collect();
            for key in ended {
                let Some(v) = open.remove(&key) else { continue };
                let author = register.person_of(&ch.author);
                let path = head.get(&key).map_or(v.path.as_str(), |w| w.pages[0].path.as_str());
                if author == Some(person) || !may(path) {
                    continue;
                }
                out.push(EndedCheck {
                    kind: "to-know",
                    what: "checked-meaning-changed",
                    name: format!("{}@{}", known.full.id_at(path, "").unwrap_or(&v.id), ch.id),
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

// ── what the phase of a playbook waits for ──────────────────────────────────

/// Whether one meaning is checked now, on the line main. The state and the two people only: no
/// meaning, no path.
#[derive(Debug, Clone, Serialize)]
pub struct MeaningNow {
    pub name: String,
    pub ok: bool,
    /// "yes", "out of date", "no", "not found" or "cannot be read".
    pub state: &'static str,
    /// "term" or "table".
    pub kind: Option<&'static str>,
    pub by: Option<String>,
    pub at: Option<i64>,
    pub owner: Option<String>,
}

/// Looks each name up as a business word, else as a table. A meaning that is not found or that
/// cannot be read never counts as checked.
pub fn meanings_now(store: &Store, names: &[String]) -> Vec<MeaningNow> {
    let none = |name: &String, state| MeaningNow { name: name.clone(), ok: false, state, kind: None, by: None, at: None, owner: None };
    look_up(store, names).unwrap_or_else(|_| names.iter().map(|n| none(n, "cannot be read")).collect())
}

fn look_up(store: &Store, names: &[String]) -> Result<Vec<MeaningNow>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let known = Known::open(store, "main")?;
    let reader = Reader::new(store, &known.full);
    let words = reader.at(&known.files, &[])?;
    let tables = reader.past.tables_at(&known.files, &[])?;
    let (term_checks, table_checks, register) = (term_vouches(store)?, vouches(store)?, register_of(store)?);
    Ok(names
        .iter()
        .map(|name| {
            let (kind, check, owner) = if let Some(w) = words.get(&term_key(name)) {
                (Some("term"), check_of_word(&term_checks, &register, &w.key, w.mark.as_deref()), w.pages[0].owner.clone())
            } else if let Some(t) = tables.get(&one_line(name).to_lowercase()) {
                (Some("table"), check_of(&table_checks, &register, t), None)
            } else {
                (None, Check { checked: "not found", by: None, at: None }, None)
            };
            MeaningNow { name: name.clone(), ok: check.checked == "yes", state: check.checked, kind, by: check.by, at: check.at, owner }
        })
        .collect())
}
