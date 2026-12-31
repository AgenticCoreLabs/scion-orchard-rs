//! The reader of database files (.sql, .ddl), and of the CREATE TABLE texts inside programs.
//! It gives the same pieces and refs as `src/graph/reader/sql.mjs` of the JavaScript version.

use super::code::line_starts;
use super::file_piece;
use crate::schema_parse::{column_sig, foreign_of, key_name_tables, parse_schema, same, table_sig};
use crate::types::{sha256_bytes as sha256, Piece, Reading, Ref};
use regex::Regex;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

struct Collector<'a> {
    text: &'a str,
    starts: Vec<usize>,
    pieces: Vec<Piece>,
    refs: Vec<Ref>,
    taken: HashMap<String, usize>,
}

impl Collector<'_> {
    fn line_of(&self, pos: usize) -> usize {
        self.starts.partition_point(|s| *s <= pos).max(1)
    }
    fn piece(&mut self, kind: &str, name: &str, base: String, parent: Option<String>, span: Range<usize>, sig: String) -> String {
        let Range { start, end } = span;
        let n = self.taken.entry(base.clone()).or_insert(0);
        *n += 1;
        let qual = if *n > 1 { format!("{base}#{n}") } else { base };
        self.pieces.push(Piece {
            kind: kind.to_string(),
            name: name.to_string(),
            qual: qual.clone(),
            parent,
            start,
            end,
            line: self.line_of(start),
            end_line: self.line_of(end.saturating_sub(1).max(start)),
            sig,
            body: sha256(&self.text.as_bytes()[start..end]),
            exported: true,
        });
        qual
    }
    fn refer(&mut self, kind: &str, from: &str, name: &str, pos: usize, as_name: Option<String>, on: Option<String>) {
        let line = self.line_of(pos);
        let from_byte = self.starts.get(line - 1).copied().unwrap_or(0);
        let text = self.text[from_byte..].lines().next().unwrap_or("").trim().chars().take(180).collect();
        self.refs.push(Ref {
            kind: kind.to_string(),
            from: from.to_string(),
            name: name.to_string(),
            module: None,
            line,
            text,
            as_name,
            on,
            re: false,
        });
    }
}

pub fn read_sql(path: &str, text: &str) -> Reading {
    let mut c = Collector {
        text,
        starts: line_starts(text),
        pieces: vec![file_piece(path, text)],
        refs: Vec::new(),
        taken: HashMap::new(),
    };
    let got = parse_schema(text);
    for t in &got.tables {
        let mut parent = None;
        if t.here {
            let qual = c.piece("table", &t.name, t.name.clone(), None, t.pos..t.end, table_sig(t));
            c.refer("table", &qual, &t.name, t.pos, None, None);
            for s in &t.sources {
                c.refer("sql", &qual, &s.name, s.pos, None, None);
            }
            parent = Some(qual);
        }
        for col in &t.columns {
            let base = format!("{}.{}", t.name, col.name);
            let qual = c.piece("column", &col.name, base, parent.clone(), col.pos..col.end, column_sig(t, col));
            if let Some((table, column)) = foreign_of(t, &col.name) {
                c.refer("key-to", &qual, &table, col.pos, column, None);
            } else {
                for name in key_name_tables(&col.name) {
                    if !same(&name, &t.name) {
                        c.refer("key-name", &qual, &name, col.pos, None, Some(col.name.clone()));
                    }
                }
            }
        }
    }
    for d in &got.defs {
        c.refer("defines", "", &d.table, d.pos, Some(d.column.clone()), None);
    }
    for (a, b) in &got.others {
        for name in tables_used(&text[*a..*b]) {
            c.refer("sql", "", &name, *a, None, None);
        }
    }
    let problems = if got.stopped {
        vec![crate::types::Problem {
            line: 1,
            what: "this file holds more tables than the reader looks at; the rest is left out".to_string(),
        }]
    } else {
        Vec::new()
    };
    Reading {
        language: Some("sql".to_string()),
        pieces: c.pieces,
        refs: c.refs,
        keys: serde_json::Value::Object(Default::default()),
        problems,
    }
}

/// The tables a statement reads or writes, each once.
fn tables_used(sql: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    static WITH: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:from|join|into|update|truncate(?:\s+table)?)\s+(?:only\s+)?["`\[]?([A-Za-z_][A-Za-z0-9_$.]*)["`\]]?"#).expect("a fixed pattern")
    });
    let with = WITH.get_or_init(|| Regex::new(r"(?i)([A-Za-z_]\w*)\s+as\s*\(").expect("a fixed pattern"));
    let own: Vec<String> = with.captures_iter(sql).map(|m| m[1].to_lowercase()).collect();
    let mut out: Vec<String> = Vec::new();
    for m in re.captures_iter(sql) {
        let low = m[1].to_lowercase();
        if matches!(low.as_str(), "select" | "set" | "lateral" | "unnest" | "values") || own.contains(&low) {
            continue;
        }
        if !out.contains(&m[1].to_string()) {
            out.push(m[1].to_string());
        }
    }
    out
}

/// The CREATE TABLE texts that stand in a string of a program: one `table` piece each.
pub fn embedded_tables(text: &str, pieces: &mut Vec<Piece>, refs: &mut Vec<Ref>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?i)(["'`])\s*create\s+(?:(?:global|local|temp|temporary|unlogged)\s+)*table\s+(?:if\s+not\s+exists\s+)?(?:\\?["`\[])?([A-Za-z_][A-Za-z0-9_$.]*)"#).expect("a fixed pattern")
    });
    let mut c = Collector { text, starts: line_starts(text), pieces: Vec::new(), refs: Vec::new(), taken: HashMap::new() };
    for m in re.captures_iter(text) {
        let (Some(open), Some(name)) = (m.get(1), m.get(2)) else { continue };
        // The string ends at the next quote of its kind (a triple quote: at the next triple).
        let q = open.as_str();
        let triple = q.repeat(3);
        let long = text[..open.end()].ends_with(&triple);
        let mark: &str = if long { &triple } else { q };
        let end = text[name.end()..].find(mark).map_or(text.len(), |k| name.end() + k + mark.len());
        let start = if long { open.end() - 3 } else { open.start() };
        let from = super::code::enclosing_piece(pieces, c.line_of(start));
        let parent = if from.is_empty() { None } else { Some(from) };
        let base = format!("table {}", name.as_str());
        let qual = c.piece("table", name.as_str(), base.clone(), parent, start..end, base);
        c.refer("table", &qual, name.as_str(), start, None, None);
        if let Some(p) = c.pieces.last_mut() {
            p.exported = false;
        }
    }
    pieces.extend(c.pieces);
    refs.extend(c.refs);
}
